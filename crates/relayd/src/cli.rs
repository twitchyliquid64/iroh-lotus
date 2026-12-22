//! The `relayd` command: its arguments, and the action of each subcommand.
//! `relayd run` runs the relay. `relayd allow NAME DEVICE` writes
//! `relays.allowed_clients.NAME`.
//! [`execute`] does all that `main` does, except to read the arguments, set
//! up logging and listen for signals.

use std::{
    future::Future,
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
};

use clap::{Args, Parser, Subcommand, ValueEnum};
use iroh::RelayUrl;
use lotus_auth::DeviceId;
use lotus_sdk::Client;
use relay_ledger::Ledger;
use service_ledger::ClientName;

use crate::{Certificate, Relayd};

/// The default state directory, under the state directory of the user.
const STATE_DIR_NAME: &str = "iroh-lotus-relayd";

#[derive(Debug, Parser)]
#[command(name = "relayd", version = version::VERSION, long_version = version::LONG_VERSION)]
#[command(about = "Runs an iroh relay for the servers and clients of an iroh-lotus ledger")]
pub struct Cli {
    #[command(subcommand)]
    command: Command,

    /// The state directory of the lotus daemon, which contains its control
    /// socket (default: $XDG_STATE_DIR/iroh-lotus, or /var/lib/lotus if only
    /// that exists)
    #[arg(long, env = "LOTUS_STATE_DIR", global = true)]
    lotus_state_dir: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Runs the relay, in the foreground
    Run(Box<RunArgs>),
    /// Lets a device use the relays of the cluster, as `relays.allowed_clients.NAME`
    #[command(long_about = "Lets a device use the relays of the cluster.\n\n\
        The relays already admit every server in the ledger, and every device \
        in the `allowed_clients` of a volume or a repository. This command is \
        for all other clients.")]
    Allow(AllowArgs),
}

/// Where the certificate of the relay comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Tls {
    /// No TLS: plain HTTP only. For tests and for a relay behind a TLS proxy
    None,
    /// From Let's Encrypt, for the host of --url
    Acme,
    /// From --cert and --key, read again when they change
    Files,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// The URL where clients dial this relay, as listed in the ledger
    #[arg(long, env = "LOTUS_RELAYD_URL")]
    url: RelayUrl,

    /// The name of this relay in `relays.servers` (default: the hostname of
    /// this machine)
    #[arg(long, env = "LOTUS_RELAYD_NAME")]
    name: Option<ClientName>,

    /// The address of the plain HTTP server
    #[arg(long, env = "LOTUS_RELAYD_HTTP_BIND", default_value = "[::]:80")]
    http_bind: SocketAddr,

    /// The address of the HTTPS server
    #[arg(long, env = "LOTUS_RELAYD_HTTPS_BIND", default_value = "[::]:443")]
    https_bind: SocketAddr,

    /// Where the certificate comes from
    #[arg(long, value_enum, env = "LOTUS_RELAYD_TLS", default_value_t = Tls::Acme)]
    tls: Tls,

    /// The contact address for Let's Encrypt
    #[arg(long, env = "LOTUS_RELAYD_ACME_CONTACT", required_if_eq("tls", "acme"))]
    acme_contact: Option<String>,

    /// Use the staging CA of Let's Encrypt
    #[arg(long)]
    acme_staging: bool,

    /// The certificate chain, as PEM
    #[arg(long, env = "LOTUS_RELAYD_CERT", required_if_eq("tls", "files"))]
    cert: Option<PathBuf>,

    /// The private key, as PEM
    #[arg(long, env = "LOTUS_RELAYD_KEY", required_if_eq("tls", "files"))]
    key: Option<PathBuf>,

    /// Run QUIC address discovery on this UDP address. Needs TLS
    #[arg(long, env = "LOTUS_RELAYD_QUIC_BIND")]
    quic_bind: Option<SocketAddr>,

    /// The address of the Prometheus metrics
    #[arg(long, env = "LOTUS_RELAYD_METRICS", default_value = "127.0.0.1:9090")]
    metrics_addr: SocketAddr,

    /// The address of the JSON status page, `/status`
    #[arg(long, env = "LOTUS_RELAYD_STATUS", default_value = "127.0.0.1:3341")]
    status_addr: SocketAddr,

    /// The state directory of relayd: the ACME cache (default:
    /// iroh-lotus-relayd under the state directory of the user)
    #[arg(long, env = "LOTUS_RELAYD_STATE_DIR")]
    state_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct AllowArgs {
    /// The name under which to list the device
    name: ClientName,
    /// The device id, as `lotusfs id` or `lotus-git id` prints it
    device: DeviceId,
}

/// The reason why the command failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no state directory found; pass --state-dir to set one")]
    NoStateDir,
    #[error("no lotus state directory found; pass --lotus-state-dir to set one")]
    NoLotusStateDir,
    #[error("this machine's hostname makes no relay name; pass --name")]
    NoName,
    #[error("--url has no host for the certificate")]
    NoHost,
    #[error("QUIC address discovery needs TLS")]
    QuicWithoutTls,
    #[error(transparent)]
    Relayd(#[from] crate::Error),
    #[error(transparent)]
    Ledger(#[from] relay_ledger::Error),
    #[error("writing the output")]
    Output(#[source] io::Error),
}

/// Does the command in `cli` and prints its output to `out`. The relay runs
/// until `shutdown` resolves.
pub async fn execute(
    cli: Cli,
    out: &mut impl Write,
    shutdown: impl Future<Output = ()>,
) -> Result<(), Error> {
    let client = cli
        .lotus_state_dir
        .or_else(lotus_sdk::find_state_dir)
        .map(Client::in_state_dir)
        .ok_or(Error::NoLotusStateDir)?;
    match cli.command {
        Command::Run(args) => run(client, *args, shutdown).await,
        Command::Allow(args) => {
            let written = Ledger::new(client).enroll(&args.name, args.device).await?;
            let outcome = match written {
                true => "allowed",
                false => "already allowed",
            };
            writeln!(out, "{}: {outcome}", args.name).map_err(Error::Output)
        }
    }
}

async fn run(
    client: Client,
    args: RunArgs,
    shutdown: impl Future<Output = ()>,
) -> Result<(), Error> {
    let name = args
        .name
        .or_else(|| ClientName::of_host(""))
        .ok_or(Error::NoName)?;
    let certificate = match args.tls {
        Tls::None => None,
        Tls::Files => Some(Certificate::Files {
            cert: args.cert.expect("clap requires --cert with --tls files"),
            key: args.key.expect("clap requires --key with --tls files"),
        }),
        Tls::Acme => {
            let state_dir = args
                .state_dir
                .or_else(|| dirs::state_dir().map(|dir| dir.join(STATE_DIR_NAME)))
                .or_else(|| dirs::data_local_dir().map(|dir| dir.join(STATE_DIR_NAME)))
                .ok_or(Error::NoStateDir)?;
            Some(Certificate::Acme {
                domains: vec![args.url.host_str().ok_or(Error::NoHost)?.to_owned()],
                contact: args
                    .acme_contact
                    .expect("clap requires --acme-contact with --tls acme"),
                cache: state_dir.join("acme"),
                production: !args.acme_staging,
            })
        }
    };
    let relayd = Relayd::new(client, name, args.url, args.http_bind)
        .with_metrics(args.metrics_addr)
        .with_status(args.status_addr);
    let relayd = match (certificate, args.quic_bind) {
        (None, Some(_)) => return Err(Error::QuicWithoutTls),
        (None, None) => relayd,
        (Some(certificate), quic) => {
            let relayd = relayd.with_tls(args.https_bind, certificate);
            match quic {
                Some(bind) => relayd.with_quic(bind),
                None => relayd,
            }
        }
    };
    let handle = relayd.spawn().await?;
    tracing::info!(
        http = ?handle.http_addr(),
        https = ?handle.https_addr(),
        status = ?handle.status_addr(),
        "relay running"
    );
    shutdown.await;
    handle.shutdown().await;
    Ok(())
}
