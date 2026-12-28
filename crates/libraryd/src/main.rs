//! A library serves a local catalog and immutable PDF and EPUB files.
//! SQLite commits records and receipts. The blob store retains file bytes.
//! A Lotus watcher supplies peer admission and snapshot pointers.

mod catalog;
mod federation;
mod http;
mod mcp;
mod web;

use std::{
    collections::{BTreeSet, HashMap},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use iroh::{Endpoint, endpoint::presets, protocol::Router, tls::CaTlsConfig};
use iroh_blobs::store::{
    GcConfig,
    fs::{FsStore, options::Options},
};
use library_client::Digest;
use service_runtime::{Relay, Snapshot};
use tokio::sync::{Semaphore, watch};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use crate::{
    catalog::Catalog,
    federation::{Gate, Peers, Sessions},
};

#[derive(Parser)]
#[command(version = version::VERSION, long_version = version::LONG_VERSION)]
struct Args {
    #[arg(long, env = "LIBRARY_STATE_DIR")]
    state_dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the library.
    Serve(Box<Serve>),
    /// Issue a writer token and print it once.
    Issue { writer: service_ledger::ClientName },
    /// Revoke a writer token.
    Revoke { writer: service_ledger::ClientName },
    /// Withdraw the local copy of a file from another library. Stop the daemon first.
    Remove { digest: Digest },
    /// Rebuild the metadata index. Stop the daemon first.
    RebuildIndex,
}

#[derive(clap::Args)]
struct Serve {
    #[arg(long)]
    name: service_ledger::ClientName,
    #[arg(long)]
    socket: Option<PathBuf>,
    #[arg(long, default_value = "none")]
    relay: Relay,
    #[arg(long)]
    takeover: bool,
    #[arg(long, default_value = "127.0.0.1:8090")]
    listen: Vec<SocketAddr>,
    #[arg(long)]
    allow: Vec<ipnet::IpNet>,
    #[arg(long)]
    host: Vec<String>,
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    #[arg(long, default_value_t = 256 * 1024 * 1024)]
    reserve_bytes: u64,
}

struct State {
    root: PathBuf,
    staging: PathBuf,
    retention: tokio::sync::RwLock<()>,
    endpoint: Endpoint,
    device: lotus_auth::DeviceKey,
    catalog: Catalog,
    blobs: FsStore,
    peers: watch::Receiver<Snapshot<Peers>>,
    sessions: Sessions,
    verified_snapshots: Mutex<BTreeSet<Digest>>,
    fetches: Mutex<HashMap<Digest, watch::Receiver<Option<FetchResult>>>>,
    fetch_slots: Semaphore,
    upload_slots: Semaphore,
    space: Mutex<u64>,
    reserve_bytes: u64,
}

#[derive(Clone, Copy)]
enum FetchResult {
    Ready,
    Unavailable,
    Full,
}

#[derive(Debug, thiserror::Error)]
#[error("the library has insufficient storage")]
struct DiskFull;

fn is_disk_full(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<DiskFull>() ||
        cause.downcast_ref::<std::io::Error>().is_some_and(|err| err.kind() == std::io::ErrorKind::StorageFull)
        || cause.downcast_ref::<catalog::Error>().is_some_and(|err| matches!(
            err, catalog::Error::Sql(rusqlite::Error::SqliteFailure(code, _)) if code.code == rusqlite::ErrorCode::DiskFull
        )))
}

struct Reservation<'a> {
    bytes: u64,
    space: &'a Mutex<u64>,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        *self.space.lock().expect("reservation lock must not poison") -= self.bytes;
    }
}

impl State {
    fn reserve(&self, bytes: u64) -> Result<Reservation<'_>> {
        let mut reserved = self.space.lock().expect("reservation lock must not poison");
        let disk = rustix::fs::statvfs(&self.root)?;
        let free = disk.f_bavail.saturating_mul(disk.f_frsize);
        if free
            < self
                .reserve_bytes
                .saturating_add(*reserved)
                .saturating_add(bytes)
        {
            return Err(DiskFull.into());
        }
        *reserved += bytes;
        Ok(Reservation {
            bytes,
            space: &self.space,
        })
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();
    std::fs::create_dir_all(&args.state_dir)?;
    let root = args.state_dir.canonicalize()?;
    let tokens = root.join("writers");
    std::fs::create_dir_all(&tokens)?;
    match args.command {
        Command::Serve(config) => serve(root, *config).await,
        Command::Issue { writer } => issue(&tokens.join(writer.as_ref())),
        Command::Revoke { writer } => Ok(std::fs::remove_file(tokens.join(writer.as_ref()))?),
        Command::RebuildIndex => {
            let _lock = state_lock(&root)?;
            open_catalog(&root)?.rebuild_index()?;
            Ok(())
        }
        Command::Remove { digest } => {
            let _lock = state_lock(&root)?;
            let catalog = open_catalog(&root)?;
            if let Some(id) = catalog.owner(digest)? {
                anyhow::bail!("record {id} has this file; delete the record instead");
            }
            anyhow::ensure!(catalog.has(digest)?, "the library does not serve this file");
            if catalog.sources(digest)?.len() <= 1 {
                tracing::warn!(%digest, "removing the last known source");
            }
            let blobs = open_blobs(&root).await?;
            catalog.remove(digest)?;
            blobs.tags().delete(format!("document/{digest}")).await?;
            blobs.sync_db().await?;
            blobs.shutdown().await?;
            Ok(())
        }
    }
}

fn state_lock(root: &Path) -> Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(root.join("lock"))?;
    file.try_lock().context("library state is already open")?;
    Ok(file)
}

fn issue(path: &Path) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let secret: [u8; 32] = rand::random();
    let token = secret
        .iter()
        .fold(String::with_capacity(64), |mut token, byte| {
            use std::fmt::Write;
            write!(token, "{byte:02x}").expect("a String accepts text");
            token
        });
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    std::io::Write::write_all(
        &mut file,
        blake3::hash(token.as_bytes()).to_hex().as_bytes(),
    )?;
    file.sync_all()?;
    let writer = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("invalid writer name")?;
    println!("{writer}.{token}");
    Ok(())
}

fn key(root: &Path) -> Result<iroh::SecretKey> {
    Ok(lotus_auth::load_or_create(&root.join("endpoint.key"))?)
}

fn open_catalog(root: &Path) -> Result<Catalog> {
    Ok(Catalog::open(
        &root.join("catalog.sqlite"),
        key(root)?.public().to_z32(),
    )?)
}

async fn open_blobs(root: &Path) -> Result<FsStore> {
    let dir = root.join("blobs");
    let mut options = Options::new(&dir);
    options.gc = Some(GcConfig {
        interval: std::time::Duration::from_secs(30),
        add_protected: None,
    });
    Ok(FsStore::load_with_opts(dir.join("blobs.db"), options).await?)
}

async fn serve(root: PathBuf, config: Serve) -> Result<()> {
    let _lock = state_lock(&root)?;
    let http_config = http::Config::new(&config)?;
    let mut listeners = Vec::with_capacity(config.listen.len());
    for address in &config.listen {
        listeners.push(
            tokio::net::TcpListener::bind(address)
                .await
                .with_context(|| format!("binding library HTTP listener at {address}"))?,
        );
    }
    let client = config
        .socket
        .map_or_else(Client::discover, |path| Ok(Client::new(path)))?;
    let secret = key(&root)?;
    let catalog = Catalog::open(&root.join("catalog.sqlite"), secret.public().to_z32())?;
    let staging_base = root.join("staging");
    std::fs::create_dir_all(&staging_base)?;
    for entry in std::fs::read_dir(&staging_base)? {
        let entry = entry?;
        if entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(b"transfer-")
        {
            std::fs::remove_dir_all(entry.path())?;
        }
    }
    let staging = tempfile::Builder::new()
        .prefix("transfer-")
        .tempdir_in(staging_base)?;
    let blobs = open_blobs(&root).await?;
    let device = lotus_auth::DeviceKey::from_secret(secret.clone());
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .ca_tls_config(CaTlsConfig::system())
        .relay_mode(config.relay.mode())
        .bind()
        .await?;
    let (peer_tx, peers) = watch::channel(Snapshot::Unread);
    let state = Arc::new(State {
        root,
        staging: staging.path().to_path_buf(),
        retention: tokio::sync::RwLock::new(()),
        endpoint: endpoint.clone(),
        device,
        catalog,
        blobs,
        peers,
        sessions: Sessions::default(),
        verified_snapshots: Mutex::default(),
        fetches: Mutex::default(),
        fetch_slots: Semaphore::new(4),
        upload_slots: Semaphore::new(4),
        space: Mutex::new(0),
        reserve_bytes: config.reserve_bytes,
    });
    for hash in state.catalog.inventory(state.catalog.origin())? {
        if !state.blobs.blobs().has(federation::blob_hash(hash)).await? {
            tracing::warn!(%hash, "removing missing file from inventory");
            state.catalog.remove(hash)?;
        }
    }
    let cancel = CancellationToken::new();
    let gate = Gate::new(Arc::clone(&state), cancel.clone());
    let router = Router::builder(endpoint.clone())
        .accept(iroh_blobs::ALPN, gate)
        .spawn();
    let relays =
        service_runtime::relays::start(&config.relay, &client, &endpoint, None, &cancel).await;
    let tasks = [
        tokio::spawn(federation::follow(client.clone(), peer_tx, cancel.clone())),
        tokio::spawn(federation::publishing(
            Arc::clone(&state),
            client,
            config.name,
            config.takeover,
            cancel.clone(),
        )),
        tokio::spawn(federation::maintain_sessions(
            Arc::clone(&state),
            cancel.clone(),
        )),
        tokio::spawn(federation::sync(Arc::clone(&state), cancel.clone())),
        tokio::spawn(federation::revoke_sessions(
            Arc::clone(&state),
            cancel.clone(),
        )),
        tokio::spawn(federation::maintenance(Arc::clone(&state), cancel.clone())),
    ];
    for listener in &listeners {
        tracing::info!(address = %listener.local_addr()?, endpoint = %endpoint.id().to_z32(), "serving library");
    }
    let stop = cancel.clone();
    let signal = tokio::spawn(async move {
        if let Err(error) = interrupted().await {
            tracing::error!(%error, "listening for shutdown");
        }
        stop.cancel();
    });
    let outcome = futures::future::try_join_all(
        listeners
            .into_iter()
            .map(|listener| http::serve(listener, http_config.clone(), &state, cancel.clone())),
    )
    .await;
    cancel.cancel();
    signal.abort();
    router.shutdown().await?;
    for task in tasks {
        task.await?;
    }
    if let Some(relays) = relays {
        relays.await?;
    }
    state.blobs.shutdown().await?;
    outcome.map(|_| ())
}

use lotus_sdk::Client;

async fn interrupted() -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result?,
        _ = terminate.recv() => {}
    }
    Ok(())
}
