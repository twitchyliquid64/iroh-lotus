//! The `lotusfsweb` command: its arguments, and the actions of each
//! subcommand.
//!  - `id` prints the device id of the server. An operator lists this id
//!    under the `allowed_clients` of a volume.
//!  - `enroll` lists the id itself, through the local lotusd. The default
//!    name is the hostname followed by `-web`.
//!  - `serve VOLUME…` serves the pages for the volumes, each given by name
//!    or by ticket. It keeps one `Session` per volume. At start, it refuses
//!    a volume that is given two times.
//!
//! This code is in the library and not in the binary, so a test can make
//! the same endpoint as the command. [`execute`] does all that `main` does,
//! except to read the arguments, set up logging and listen for signals.

use std::{
    future::Future,
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
};

use clap::{ArgGroup, Args, Parser, Subcommand};
use filer_client::DeviceKey;
use filer_client::proto::{Mode, VolumeName};
use filer_ledger::{ClientName, Ledger, Volume};
use iroh::{Endpoint, endpoint::presets, tls::CaTlsConfig};
use lotus_auth::{DeviceId, KeyError};
use service_runtime::Relay;
use tokio::net::TcpListener;

use crate::DuplicateVolume;

/// The default directory for the device key of the server, in the state
/// directory of the user. It is not the device of `lotusfs`: everyone who
/// reaches the pages acts as this device, so an operator grants it apart.
/// A filer gives a device listed under two names the lower mode of both.
const STATE_DIR_NAME: &str = "iroh-lotus-fsweb";

/// The file that contains the device key of the server, in its state
/// directory.
const SECRET_FILENAME: &str = "client-secret";

#[derive(Debug, Parser)]
#[command(name = "lotusfsweb", version = version::VERSION, long_version = version::LONG_VERSION)]
#[command(about = "Serves a web view onto volumes served by an iroh-lotus filer")]
pub struct Cli {
    #[command(subcommand)]
    command: Command,

    /// The directory for the device key of the server (default:
    /// iroh-lotus-fsweb in the state directory of the user, or in the local
    /// data directory if the platform has no state directory)
    #[arg(long, env = "LOTUS_FSWEB_STATE_DIR", global = true)]
    state_dir: Option<PathBuf>,

    /// The relays that the iroh endpoint uses: `none` (direct connections
    /// only), `n0` (the n0 public relay network), `ledger` (the relays in the
    /// ledger of the local lotusd), or the http(s) URL of your own relay
    /// server
    #[arg(long, env = "LOTUS_FSWEB_RELAY", default_value_t = Relay::N0, global = true)]
    relay: Relay,

    /// The state directory of the lotus daemon, which contains its control
    /// socket. Used for a volume given by name (default:
    /// $XDG_STATE_DIR/iroh-lotus, or /var/lib/lotus if only that exists)
    #[arg(long, env = "LOTUS_STATE_DIR", global = true)]
    lotus_state_dir: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Prints the device id of this server. Creates its key if necessary
    #[command(
        long_about = "Prints the device id of this server. Creates its key if necessary.\n\n\
        A filer knows the server only by this id. An operator lists the id \
        under the `allowed_clients` of each volume in the ledger, with a mode. \
        Everyone who reaches the pages acts as this one client."
    )]
    Id,
    /// Gives this server access to a volume, in the ledger of the local lotusd
    #[command(
        long_about = "Gives this server access to a volume, in the ledger of the local \
        lotusd.\n\n\
        Lists the device id of this server under the `allowed_clients` of the \
        volume, with the name --name. If the server is already listed, it \
        keeps its names, and each name gets the mode --mode. Everyone who \
        reaches the pages has this access. The filer applies the change when \
        the ledger reaches its node. This can take a moment."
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

    /// Each volume to show: its name, to find the filer in the ledger of the
    /// local lotusd, or a ticket from `lotusfs ticket`
    #[arg(env = "LOTUS_FSWEB_VOLUMES", value_delimiter = ',')]
    volumes: Vec<Volume>,

    /// The old name of LOTUS_FSWEB_VOLUMES, from before it accepted volume
    /// names. It is read only if LOTUS_FSWEB_VOLUMES is not set, so an
    /// environment file can contain both during an upgrade.
    #[arg(long, hide = true, env = "LOTUS_FSWEB_TICKETS", value_delimiter = ',')]
    tickets: Vec<Volume>,
}

impl ServeArgs {
    /// The volumes to show: the volumes given as volumes, or if there are
    /// none, the volumes given as tickets.
    fn shown(self) -> Vec<Volume> {
        match self.volumes.is_empty() {
            true => self.tickets,
            false => self.volumes,
        }
    }
}

#[derive(Debug, Args)]
struct EnrollArgs {
    /// The volume to give this server access to
    volume: VolumeName,
    /// The access of this server: ro to read, rw to read and write
    #[arg(long, value_parser = filer_ledger::parse_mode, default_value = "ro")]
    mode: Mode,
    /// The name under which to list this server (default: the hostname of
    /// this machine, then `-web`)
    #[arg(long)]
    name: Option<ClientName>,
}

/// The reason that the command failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no state directory found; pass --state-dir to set one")]
    NoStateDir,
    #[error(transparent)]
    Key(#[from] KeyError),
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

/// The device key in the state directory of `cli`. It is created there on
/// first use.
pub fn device(cli: &Cli) -> Result<DeviceKey, Error> {
    let state_dir = cli
        .state_dir
        .clone()
        .or_else(|| dirs::state_dir().map(|dir| dir.join(STATE_DIR_NAME)))
        .or_else(|| dirs::data_local_dir().map(|dir| dir.join(STATE_DIR_NAME)))
        .ok_or(Error::NoStateDir)?;
    Ok(DeviceKey::load_or_create(&state_dir.join(SECRET_FILENAME))?)
}

/// An endpoint from which the command dials, with a fresh key that lives in
/// memory only. Its connections speak for the [`device`] of `cli`.
pub async fn endpoint(cli: &Cli) -> Result<Endpoint, Error> {
    bind(&cli.relay).await
}

async fn bind(relay: &Relay) -> Result<Endpoint, Error> {
    Endpoint::builder(presets::Minimal)
        .ca_tls_config(CaTlsConfig::system())
        .relay_mode(relay.mode())
        .secret_key(lotus_auth::endpoint_key())
        .bind()
        .await
        .map_err(Error::Bind)
}

/// Runs the command in `cli`, and prints to `out`. A server runs until
/// `shutdown` resolves.
pub async fn execute(
    cli: Cli,
    out: &mut impl Write,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Error> {
    let device = device(&cli)?;
    let lotus_state_dir = cli.lotus_state_dir;
    let ledger = || Ledger::in_state_dir(lotus_state_dir.clone());
    match cli.command {
        Command::Id => writeln!(out, "{}", device.id()).map_err(Error::Output),
        Command::Enroll(args) => enroll(ledger, device.id(), args, out).await,
        Command::Serve(args) => {
            let endpoint = bind(&cli.relay).await?;
            let relays_cancel = tokio_util::sync::CancellationToken::new();
            let relays = match &cli.relay {
                Relay::Ledger => {
                    service_runtime::relays::start(
                        &cli.relay,
                        ledger()?.client(),
                        &endpoint,
                        Some(device.clone()),
                        &relays_cancel,
                    )
                    .await
                }
                _ => None,
            };
            let done = serve(&endpoint, &device, &ledger, args, shutdown).await;
            relays_cancel.cancel();
            if let Some(relays) = relays
                && let Err(e) = relays.await
                && e.is_panic()
            {
                std::panic::resume_unwind(e.into_panic());
            }
            endpoint.close().await;
            done
        }
    }
}

async fn enroll(
    ledger: impl FnOnce() -> Result<Ledger, filer_ledger::Error>,
    id: DeviceId,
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
    device: &DeviceKey,
    ledger: impl Fn() -> Result<Ledger, filer_ledger::Error>,
    args: ServeArgs,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Error> {
    let id = device.id();
    let listen = args.listen;
    let sessions = args
        .shown()
        .into_iter()
        .map(|volume| volume.session(endpoint.clone(), device.clone(), &ledger))
        .collect::<Result<Vec<_>, _>>()?;
    let router = crate::router(id, sessions)?;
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
