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
use filer_client::{Relay, key};
use filer_ledger::Ledger;
use filer_proto::VolumeName;

use crate::{Backing, DEFAULT_SETTLE, Filer};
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
    #[command(long_about = "Prints the ticket a client mounts a volume with.\n\n\
        Read from the ledger, so it works on any node of the cluster once a \
        filer has claimed the volume. The ticket says where the filer is and \
        nothing more: a client is admitted by its endpoint id (`lotusfs id`), \
        which must be listed under the volume's `allowed_clients`.\n\n\
        A client on a node of the cluster needs no ticket: given the volume's \
        name, it finds the filer in the ledger, and follows it when it moves. \
        A ticket is for a client with no lotusd beside it, and names the \
        filer where it is now.")]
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
        required = true,
        env = "LOTUS_FILER_VOLUMES",
        value_delimiter = ','
    )]
    volumes: Vec<(VolumeName, PathBuf)>,

    /// The directory for the endpoint key of the filer (default:
    /// iroh-lotus-filer under the state directory of the user, or under the
    /// local data directory if the platform has no state directory)
    #[arg(long, env = "LOTUS_FILER_STATE_DIR")]
    state_dir: Option<PathBuf>,

    /// The relays that the iroh endpoint uses: `none` (only direct
    /// connections), `n0` (the n0 public relay network), or the http(s) URL
    /// of your own relay server
    #[arg(long, env = "LOTUS_FILER_RELAY", default_value_t = Relay::N0)]
    relay: Relay,

    /// Bind the UDP socket of the iroh endpoint to this address, not to
    /// 0.0.0.0:0 and [::]:0. Repeat for one address per IP family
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
    Key(#[from] key::KeyError),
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

/// Prints the ticket for a volume, with the data that the ledger lists.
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
    let volumes = args.volumes.into_iter().try_fold(
        Vec::<(VolumeName, Backing)>::new(),
        |mut volumes, (volume, path)| {
            if volumes.iter().any(|(listed, _)| *listed == volume) {
                return Err(Error::DuplicateVolume { volume });
            }
            match Backing::open(&path) {
                Ok(backing) => {
                    tracing::info!(%volume, path = %path.display(), "serving volume");
                    volumes.push((volume, backing));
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

    let secret = key::load_or_create(&state_dir.join(SECRET_FILENAME)).await?;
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
    tracing::info!(
        socket = %client.socket_path().display(),
        "Endpoint ID: {}",
        endpoint.id().to_z32()
    );

    let handle = volumes
        .into_iter()
        .fold(
            Filer::new(client, endpoint.clone()),
            |filer, (volume, backing)| filer.with_volume(volume, backing),
        )
        .with_takeover(args.takeover)
        .with_settle(Duration::from_secs_f64(args.settle))
        .spawn();

    shutdown.await;
    handle.shutdown().await;
    endpoint.close().await;
    Ok(())
}
