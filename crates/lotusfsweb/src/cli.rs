//! The `lotusfsweb` command: its arguments, and what each subcommand does.
//!
//! Here rather than in the binary so a test can make the endpoint the
//! command would: [`execute`] is everything `main` does but read the
//! arguments, set up logging and listen for signals.

use std::{
    future::Future,
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
};

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use filer_client::key;
use filer_client::proto::{Mode, VolumeName};
use filer_ledger::{ClientName, Ledger, Volume};
use iroh::{
    Endpoint, RelayMode, SecretKey,
    endpoint::{default_relay_mode, presets},
    tls::CaTlsConfig,
};
use tokio::net::TcpListener;

use crate::DuplicateVolume;

/// The directory under the user's state directory the server keeps its
/// key in by default. Its own, not `lotusfs`'s: two endpoints running at
/// once under one key take each other's traffic.
const STATE_DIR_NAME: &str = "iroh-lotus-fsweb";

/// The file the server's endpoint key is kept in, under its state directory.
const SECRET_FILENAME: &str = "client-secret";

#[derive(Debug, Parser)]
#[command(name = "lotusfsweb", version = version::VERSION, long_version = version::LONG_VERSION)]
#[command(about = "Serves a web view onto volumes served by an iroh-lotus filer")]
pub struct Cli {
    #[command(subcommand)]
    command: Command,

    /// Where the server keeps its endpoint key (default: iroh-lotus-fsweb
    /// under the user's state directory, or their local data directory
    /// where the platform has none)
    #[arg(long, env = "LOTUS_FSWEB_STATE_DIR", global = true)]
    state_dir: Option<PathBuf>,

    /// Which relay infrastructure the iroh endpoint uses
    #[arg(long, value_enum, env = "LOTUS_FSWEB_RELAY", default_value_t = Relay::N0, global = true)]
    relay: Relay,

    /// The lotus daemon's state directory, where its control socket is,
    /// for a volume given by name (default: $XDG_STATE_DIR/iroh-lotus, or
    /// /var/lib/lotus when only that exists)
    #[arg(long, env = "LOTUS_STATE_DIR", global = true)]
    lotus_state_dir: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Prints this server's endpoint id, creating its key if need be
    #[command(
        long_about = "Prints this server's endpoint id, creating its key if need be.\n\n\
        The id is all a filer knows the server by: an operator lists it under \
        each volume's `allowed_clients` in the ledger, with the mode it may \
        have. Everyone who reaches the pages acts as this one client."
    )]
    Id,
    /// Allows this server on a volume, in the ledger of the lotusd beside it
    #[command(
        long_about = "Allows this server on a volume, in the ledger of the lotusd beside it.\n\n\
        Lists this server's endpoint id under the volume's `allowed_clients`, \
        as an operator would, under --name. A server listed already keeps its \
        names and is given --mode under each. Everyone who reaches the pages \
        acts with what this grants. The filer sees the change once the ledger \
        reaches its node, which may take a moment."
    )]
    Enroll(EnrollArgs),
    /// Serves the pages, in the foreground
    Serve(ServeArgs),
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("shown").required(true).multiple(true).args(["volumes", "tickets"])
))]
struct ServeArgs {
    /// The address to serve on
    #[arg(
        long,
        short,
        default_value = "127.0.0.1:8081",
        env = "LOTUS_FSWEB_LISTEN"
    )]
    listen: SocketAddr,

    /// Each volume to show: its name, for the filer the local lotusd's
    /// ledger lists, or a ticket from `lotusfs ticket`
    #[arg(env = "LOTUS_FSWEB_VOLUMES", value_delimiter = ',')]
    volumes: Vec<Volume>,

    /// What LOTUS_FSWEB_VOLUMES was called before it took names, read only
    /// when it is unset, so an environment file can carry both across an
    /// upgrade.
    #[arg(long, hide = true, env = "LOTUS_FSWEB_TICKETS", value_delimiter = ',')]
    tickets: Vec<Volume>,
}

impl ServeArgs {
    /// The volumes to show: those given as volumes, or failing any, as
    /// tickets.
    fn shown(self) -> Vec<Volume> {
        match self.volumes.is_empty() {
            true => self.tickets,
            false => self.volumes,
        }
    }
}

#[derive(Debug, Args)]
struct EnrollArgs {
    /// The volume to be allowed on
    volume: VolumeName,
    /// What this server may do: ro to read, rw to read and write
    #[arg(long, value_parser = filer_ledger::parse_mode, default_value = "ro")]
    mode: Mode,
    /// The name to list this server under (default: this machine's
    /// hostname, then `-web`)
    #[arg(long)]
    name: Option<ClientName>,
}

/// The relay infrastructure the endpoint binds with, as `--relay` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Relay {
    /// No relays: direct connections only
    None,
    /// The n0 public relay network
    N0,
}

/// Why the command failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no state directory found; pass --state-dir to set one")]
    NoStateDir,
    #[error(transparent)]
    Key(#[from] key::KeyError),
    #[error("binding the endpoint")]
    Bind(#[source] iroh::endpoint::BindError),
    #[error(transparent)]
    Volumes(#[from] DuplicateVolume),
    #[error(transparent)]
    Ledger(#[from] filer_ledger::Error),
    #[error("this machine's hostname makes no client name; pass --name")]
    NoClientName,
    #[error("could not listen on {addr}")]
    Listen {
        addr: SocketAddr,
        #[source]
        source: io::Error,
    },
    #[error("serving")]
    Serve(#[source] io::Error),
    #[error("writing the output")]
    Output(#[source] io::Error),
}

/// The key in `cli`'s state directory, created there on first use.
async fn secret_key(cli: &Cli) -> Result<SecretKey, Error> {
    let state_dir = cli
        .state_dir
        .clone()
        .or_else(|| dirs::state_dir().map(|dir| dir.join(STATE_DIR_NAME)))
        .or_else(|| dirs::data_local_dir().map(|dir| dir.join(STATE_DIR_NAME)))
        .ok_or(Error::NoStateDir)?;
    Ok(key::load_or_create(&state_dir.join(SECRET_FILENAME)).await?)
}

/// The endpoint the command dials from, identified by the key in `cli`'s
/// state directory — created there on first use.
pub async fn endpoint(cli: &Cli) -> Result<Endpoint, Error> {
    bind(cli.relay, secret_key(cli).await?).await
}

async fn bind(relay: Relay, secret: SecretKey) -> Result<Endpoint, Error> {
    Endpoint::builder(presets::Minimal)
        .ca_tls_config(CaTlsConfig::system())
        .relay_mode(match relay {
            Relay::None => RelayMode::Disabled,
            Relay::N0 => default_relay_mode(),
        })
        .secret_key(secret)
        .bind()
        .await
        .map_err(Error::Bind)
}

/// Carries out the command `cli` asks for, printing what it prints to
/// `out`. A server serves until `shutdown` resolves.
pub async fn execute(
    cli: Cli,
    out: &mut impl Write,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Error> {
    // Only serving binds an endpoint: one bound under the key of a server
    // already running takes its traffic.
    let secret = secret_key(&cli).await?;
    let lotus_state_dir = cli.lotus_state_dir;
    let ledger = || Ledger::in_state_dir(lotus_state_dir.clone());
    match cli.command {
        Command::Id => writeln!(out, "{}", secret.public().to_z32()).map_err(Error::Output),
        Command::Enroll(args) => enroll(ledger, secret.public(), args, out).await,
        Command::Serve(args) => {
            let endpoint = bind(cli.relay, secret).await?;
            let done = serve(&endpoint, &ledger, args, shutdown).await;
            endpoint.close().await;
            done
        }
    }
}

async fn enroll(
    ledger: impl FnOnce() -> Result<Ledger, filer_ledger::Error>,
    id: iroh::EndpointId,
    args: EnrollArgs,
    out: &mut impl Write,
) -> Result<(), Error> {
    let name = args
        .name
        .or_else(|| ClientName::of_host("-web"))
        .ok_or(Error::NoClientName)?;
    let enrolled = ledger()?.enroll(&args.volume, id, &name, args.mode).await?;
    writeln!(out, "{}: {enrolled}", args.volume).map_err(Error::Output)
}

async fn serve(
    endpoint: &Endpoint,
    ledger: impl Fn() -> Result<Ledger, filer_ledger::Error>,
    args: ServeArgs,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Error> {
    let id = endpoint.id().to_z32();
    let listen = args.listen;
    let sessions = args
        .shown()
        .into_iter()
        .map(|volume| volume.session(endpoint.clone(), &ledger))
        .collect::<Result<Vec<_>, _>>()?;
    let router = crate::router(endpoint, sessions)?;
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|source| Error::Listen {
            addr: listen,
            source,
        })?;
    tracing::info!(listen = %listen, %id, "serving http://{}", listen);
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(Error::Serve)
}

#[cfg(test)]
mod tests {
    use clap::error::ErrorKind;

    use super::*;

    fn serve(args: &[&str]) -> Result<ServeArgs, clap::Error> {
        Cli::try_parse_from(
            ["lotusfsweb", "serve"]
                .into_iter()
                .chain(args.iter().copied()),
        )
        .map(|cli| match cli.command {
            Command::Serve(args) => args,
            other => panic!("parsed as {other:?}"),
        })
    }

    fn named(names: &[&str]) -> Vec<Volume> {
        names.iter().map(|name| name.parse().unwrap()).collect()
    }

    #[test]
    fn serving_nothing_is_a_usage_error() {
        assert_eq!(
            serve(&[]).unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn the_old_tickets_are_read_only_when_no_volume_is_given() {
        assert_eq!(
            serve(&["--tickets", "old"]).unwrap().shown(),
            named(&["old"])
        );
        assert_eq!(
            serve(&["new,other", "--tickets", "old"]).unwrap().shown(),
            named(&["new", "other"])
        );
    }
}
