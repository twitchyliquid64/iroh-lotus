//! The `filerd` command: its arguments, and the action of each subcommand.
//!
//! This is in the library, not in the binary, so that a test can run the
//! command as an operator does, in the test process. [`execute`] does all
//! that `main` does, except to read the arguments, set up logging and
//! listen for signals.

use std::{
    future::Future,
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
    time::Duration,
};

use clap::{Args, Parser, Subcommand};
use filer_ledger::{ClientName, Ledger};
use filer_proto::VolumeName;
use lotus_auth::KeyError;
use service_runtime::Relay;

use crate::{Backing, DEFAULT_MIRROR_INTERVAL, DEFAULT_SETTLE, Filer};
use iroh::{Endpoint, endpoint::presets, tls::CaTlsConfig};
use lotus_sdk::Client;

/// The default directory for the filer key, under the state directory of
/// the user.
const STATE_DIR_NAME: &str = "iroh-lotus-filer";

/// The file for the endpoint key of the filer, under its state directory.
const SECRET_FILENAME: &str = "filer-secret";

#[derive(Debug, Parser)]
#[command(name = "filerd", version = version::VERSION, long_version = version::LONG_VERSION)]
#[command(about = "Serves volumes of files over iroh, announced in an iroh-lotus ledger")]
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
    /// Runs the filer in the foreground
    Run(RunArgs),
    /// Prints the ticket that a client uses to mount a volume
    #[command(
        long_about = "Prints the ticket of a volume, for a client that has no local lotusd.\n\n\
        The command reads the ledger. Thus it works on any node of the \
        cluster, after a filer has claimed the volume. The ticket contains the \
        address of the filer and no secret. The filer admits a client by its \
        device id (`lotusfs id`), which must be listed under the \
        `allowed_clients` of the volume.\n\n\
        A client on a node of the cluster needs no ticket. It gives the name \
        of the volume, finds the filer in the ledger, and follows the filer \
        when the filer moves. A ticket contains the address of the filer at \
        this time."
    )]
    Ticket(TicketArgs),
}

#[derive(Debug, Args)]
struct RunArgs {
    /// A volume to serve, as NAME=DIRECTORY. Repeat for more volumes, or
    /// separate them with commas
    #[arg(
        long = "volume",
        short,
        value_name = "NAME=DIRECTORY",
        value_parser = parse_volume,
        required_unless_present = "replicas",
        env = "LOTUS_FILER_VOLUMES",
        value_delimiter = ','
    )]
    volumes: Vec<(VolumeName, PathBuf)>,

    /// A volume of another filer to hold a copy of, as NAME=DIRECTORY.
    /// Repeat for more volumes, or separate them with commas.
    ///
    /// The filer that serves the volume makes DIRECTORY the same as the
    /// volume: it removes from DIRECTORY all that the volume does not have.
    /// This filer serves the copy read-only to the clients of the volume.
    #[arg(
        long = "replica",
        value_name = "NAME=DIRECTORY",
        value_parser = parse_volume,
        env = "LOTUS_FILER_REPLICAS",
        value_delimiter = ','
    )]
    replicas: Vec<(VolumeName, PathBuf)>,

    /// The name under which the ledger lists this filer as a replica
    /// (default: the hostname of this machine)
    #[arg(long, env = "LOTUS_FILER_REPLICA_NAME", value_name = "NAME")]
    replica_name: Option<ClientName>,

    /// The time, in seconds, from the end of one copy of the volumes to
    /// their replicas to the start of the next
    #[arg(long, value_name = "SECONDS", value_parser = parse_seconds, default_value_t = DEFAULT_MIRROR_INTERVAL.as_secs_f64())]
    mirror_interval: f64,

    /// The directory for the endpoint key of the filer (default:
    /// iroh-lotus-filer under the state directory of the user, or under the
    /// local data directory if the platform has no state directory)
    #[arg(long, env = "LOTUS_FILER_STATE_DIR")]
    state_dir: Option<PathBuf>,

    /// The relays that the iroh endpoint uses: `none` (only direct
    /// connections), `n0` (the n0 public relay network), `ledger` (the relays
    /// in the ledger of the local lotusd), or the http(s) URL of your own
    /// relay server
    #[arg(long, env = "LOTUS_FILER_RELAY", default_value_t = Relay::N0)]
    relay: Relay,

    /// Bind the UDP socket of the iroh endpoint to this address, not to
    /// `0.0.0.0:0` and `[::]:0`. Repeat for one address per IP family
    #[arg(long, env = "LOTUS_FILER_BIND", value_delimiter = ',')]
    bind: Vec<SocketAddr>,

    /// Claim volumes that the ledger lists under a different filer, one
    /// time, at start.
    ///
    /// Without this flag, the filer does not change or serve such a volume.
    /// Only an operator decides to move a volume between filers.
    #[arg(long)]
    takeover: bool,

    /// The time, in seconds, that the address of the endpoint must stay the
    /// same after a change before the filer writes it to the ledger
    #[arg(long, value_name = "SECONDS", value_parser = parse_seconds, default_value_t = DEFAULT_SETTLE.as_secs_f64())]
    settle: f64,
}

#[derive(Debug, Args)]
struct TicketArgs {
    /// The volume for the ticket
    #[arg(value_parser = parse_volume_name)]
    volume: VolumeName,
}

/// Reads a length of time in seconds, for clap.
fn parse_seconds(text: &str) -> Result<f64, String> {
    text.parse::<f64>()
        .ok()
        .filter(|seconds| Duration::try_from_secs_f64(*seconds).is_ok())
        .ok_or_else(|| format!("`{text}` is not a number of seconds"))
}

/// Reads the name of a volume, for clap.
fn parse_volume_name(name: &str) -> Result<VolumeName, String> {
    VolumeName::try_new(name).map_err(|_| {
        format!("`{name}` is not a volume name: lowercase letters, digits, `-` and `_` only")
    })
}

/// Reads a `NAME=DIRECTORY` volume, for clap.
fn parse_volume(text: &str) -> Result<(VolumeName, PathBuf), String> {
    let (name, path) = text
        .split_once('=')
        .ok_or("expected NAME=DIRECTORY".to_owned())?;
    Ok((parse_volume_name(name)?, PathBuf::from(path)))
}

/// The reason why the command failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no state directory found; pass --state-dir to set one")]
    NoStateDir,
    #[error("no lotus state directory found; pass --lotus-state-dir to set one")]
    NoLotusStateDir,
    #[error("this machine's hostname makes no replica name; pass --replica-name")]
    NoReplicaName,
    #[error("volume {volume} is listed twice")]
    DuplicateVolume { volume: VolumeName },
    #[error("volume {volume}: opening the directory {}", path.display())]
    OpenVolume {
        volume: VolumeName,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error("binding the endpoint to the addresses given")]
    BindAddr(#[source] iroh::endpoint::InvalidSocketAddr),
    #[error("binding the endpoint")]
    Bind(#[source] iroh::endpoint::BindError),
    #[error("writing the output")]
    Output(#[source] io::Error),
    #[error(transparent)]
    Ledger(#[from] filer_ledger::Error),
    #[error("encoding the ticket")]
    Ticket(#[source] filer_client::TicketError),
}

/// Does the command in `cli` and prints its output to `out`. A filer runs
/// until `shutdown` resolves.
pub async fn execute(
    cli: Cli,
    out: &mut impl Write,
    shutdown: impl Future<Output = ()>,
) -> Result<(), Error> {
    let lotus_state_dir = cli
        .lotus_state_dir
        .or_else(lotus_sdk::find_state_dir)
        .ok_or(Error::NoLotusStateDir)?;
    let client = Client::in_state_dir(&lotus_state_dir);

    match cli.command {
        Command::Run(args) => run(client, args, shutdown).await,
        Command::Ticket(args) => ticket(client, args, out).await,
    }
}

/// Prints the ticket for a volume, with the data that the ledger lists. It
/// needs only the local lotusd, so it runs on any node, not only on the
/// node of the filer.
async fn ticket(client: Client, args: TicketArgs, out: &mut impl Write) -> Result<(), Error> {
    let ticket = Ledger::new(client).ticket(&args.volume).await?;
    writeln!(out, "{}", ticket.encode().map_err(Error::Ticket)?).map_err(Error::Output)
}

/// Serves the given volumes until `shutdown` resolves.
async fn run(
    client: Client,
    args: RunArgs,
    shutdown: impl Future<Output = ()>,
) -> Result<(), Error> {
    let replica_name = match args.replicas.is_empty() {
        true => None,
        false => Some(
            args.replica_name
                .or_else(|| ClientName::of_host(""))
                .ok_or(Error::NoReplicaName)?,
        ),
    };
    let served = args.volumes.into_iter().map(|volume| (volume, false));
    let copies = args.replicas.into_iter().map(|volume| (volume, true));
    let volumes = served.chain(copies).try_fold(
        Vec::<(VolumeName, Backing, bool)>::new(),
        |mut volumes, ((volume, path), replica)| {
            if volumes.iter().any(|(listed, ..)| *listed == volume) {
                return Err(Error::DuplicateVolume { volume });
            }
            match Backing::open(&path) {
                Ok(backing) => {
                    tracing::info!(%volume, path = %path.display(), replica, "serving volume");
                    volumes.push((volume, backing, replica));
                    Ok(volumes)
                }
                Err(source) => Err(Error::OpenVolume {
                    volume,
                    path,
                    source,
                }),
            }
        },
    )?;

    let state_dir = args
        .state_dir
        .or_else(|| dirs::state_dir().map(|dir| dir.join(STATE_DIR_NAME)))
        .or_else(|| dirs::data_local_dir().map(|dir| dir.join(STATE_DIR_NAME)))
        .ok_or(Error::NoStateDir)?;

    let secret = lotus_auth::load_or_create(&state_dir.join(SECRET_FILENAME))?;
    let builder = Endpoint::builder(presets::Minimal)
        .ca_tls_config(CaTlsConfig::system())
        .relay_mode(args.relay.mode())
        .secret_key(secret)
        .alpns(filer_proto::Framing::alpns());
    let builder = if args.bind.is_empty() {
        builder
    } else {
        args.bind
            .iter()
            .try_fold(builder.clear_ip_transports(), |builder, addr| {
                builder.bind_addr(*addr)
            })
            .map_err(Error::BindAddr)?
    };
    let endpoint = builder.bind().await.map_err(Error::Bind)?;
    // A server needs no relay token: the relays admit it by its id.
    let relays_cancel = tokio_util::sync::CancellationToken::new();
    let relays =
        service_runtime::relays::start(&args.relay, &client, &endpoint, None, &relays_cancel).await;
    tracing::info!(
        socket = %client.socket_path().display(),
        "Endpoint ID: {}",
        endpoint.id().to_z32()
    );

    let handle = volumes
        .into_iter()
        .fold(
            Filer::new(client, endpoint.clone()),
            |filer, (volume, backing, replica)| match (&replica_name, replica) {
                (Some(name), true) => filer.with_replica(volume, backing, name.clone()),
                _ => filer.with_volume(volume, backing),
            },
        )
        .with_mirror_interval(Duration::from_secs_f64(args.mirror_interval))
        .with_takeover(args.takeover)
        .with_settle(Duration::from_secs_f64(args.settle))
        .spawn();

    shutdown.await;
    handle.shutdown().await;
    relays_cancel.cancel();
    if let Some(relays) = relays
        && let Err(e) = relays.await
        && e.is_panic()
    {
        std::panic::resume_unwind(e.into_panic());
    }
    endpoint.close().await;
    Ok(())
}
