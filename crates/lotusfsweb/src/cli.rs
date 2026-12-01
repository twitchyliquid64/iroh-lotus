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

use clap::{Args, Parser, Subcommand, ValueEnum};
use filer_client::{Ticket, key};
use iroh::{
    Endpoint, RelayMode,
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
    /// Serves the pages, in the foreground
    Serve(ServeArgs),
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// The address to serve on
    #[arg(
        long,
        short,
        default_value = "127.0.0.1:8081",
        env = "LOTUS_FSWEB_LISTEN"
    )]
    listen: SocketAddr,

    /// The ticket of each volume to show, from `filerd ticket`
    #[arg(required = true, env = "LOTUS_FSWEB_TICKETS", value_delimiter = ',')]
    tickets: Vec<Ticket>,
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

/// The endpoint the command dials from, identified by the key in `cli`'s
/// state directory — created there on first use.
pub async fn endpoint(cli: &Cli) -> Result<Endpoint, Error> {
    let state_dir = cli
        .state_dir
        .clone()
        .or_else(|| dirs::state_dir().map(|dir| dir.join(STATE_DIR_NAME)))
        .or_else(|| dirs::data_local_dir().map(|dir| dir.join(STATE_DIR_NAME)))
        .ok_or(Error::NoStateDir)?;
    let secret = key::load_or_create(&state_dir.join(SECRET_FILENAME)).await?;
    Endpoint::builder(presets::Minimal)
        .ca_tls_config(CaTlsConfig::system())
        .relay_mode(match cli.relay {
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
    let endpoint = endpoint(&cli).await?;
    let done = match cli.command {
        Command::Id => writeln!(out, "{}", endpoint.id().to_z32()).map_err(Error::Output),
        Command::Serve(args) => serve(endpoint.clone(), args, shutdown).await,
    };
    endpoint.close().await;
    done
}

async fn serve(
    endpoint: Endpoint,
    args: ServeArgs,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Error> {
    let id = endpoint.id().to_z32();
    let router = crate::router(endpoint, args.tickets)?;
    let listener = TcpListener::bind(args.listen)
        .await
        .map_err(|source| Error::Listen {
            addr: args.listen,
            source,
        })?;
    tracing::info!(listen = %args.listen, %id, "serving http://{}", args.listen);
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(Error::Serve)
}
