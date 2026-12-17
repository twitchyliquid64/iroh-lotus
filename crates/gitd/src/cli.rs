//! The `gitd` command: its arguments, and the action of each subcommand.
//!
//! This is in the library, so that a test can run the command as an
//! operator does, in the test process. [`execute`] does all that `main`
//! does, except to read the arguments, set up logging and listen for
//! signals.

use std::{
    future::Future,
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
    time::Duration,
};

use clap::{Args, Parser, Subcommand};
use git_proto::{RepoName, Repos};
use iroh::{Endpoint, endpoint::presets, tls::CaTlsConfig};
use lotus_auth::KeyError;
use lotus_sdk::Client;
use service_ledger::{ClientName, Ledger};
use service_runtime::Relay;

use crate::{DEFAULT_GIT_LIMIT, DEFAULT_MIRROR_INTERVAL, DEFAULT_SETTLE, Gitd, Helper};

/// The default state directory, under the state directory of the user.
const STATE_DIR_NAME: &str = "iroh-lotus-gitd";

/// The file for the endpoint key of gitd, under its state directory.
const SECRET_FILENAME: &str = "gitd-secret";

#[derive(Debug, Parser)]
#[command(name = "gitd", version = version::VERSION, long_version = version::LONG_VERSION)]
#[command(about = "Serves git repositories over iroh, announced in an iroh-lotus ledger")]
pub struct Cli {
    #[command(subcommand)]
    command: Command,

    /// The state directory of the lotus daemon, which contains its control
    /// socket (default: $XDG_STATE_DIR/iroh-lotus, or /var/lib/lotus if only
    /// that exists)
    #[arg(long, env = "LOTUS_STATE_DIR", global = true)]
    lotus_state_dir: Option<PathBuf>,

    /// The state directory of gitd: its endpoint key, and the HOME of git
    /// (default: iroh-lotus-gitd under the state directory of the user)
    #[arg(long, env = "LOTUS_GITD_STATE_DIR", global = true)]
    state_dir: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Serves the repositories below a root, in the foreground
    Run(RunArgs),
    /// Prints the endpoint id of this gitd, which `lotus-git create --on` takes
    Id,
    /// Prints the ticket that a client uses to reach a repository
    Ticket(TicketArgs),
}

#[derive(Debug, Args)]
struct RunArgs {
    /// The directory below which the repositories are: `a/b` is
    /// ROOT/a/b.git
    #[arg(long, env = "LOTUS_GITD_ROOT")]
    root: PathBuf,

    /// A repository of another gitd to hold a copy of. Repeat for more, or
    /// separate them with commas. gitd makes it if it does not exist
    #[arg(long = "replica", env = "LOTUS_GITD_REPLICAS", value_delimiter = ',')]
    replicas: Vec<RepoName>,

    /// The name under which the ledger lists this gitd as a replica
    /// (default: the hostname of this machine)
    #[arg(long, env = "LOTUS_GITD_REPLICA_NAME", value_name = "NAME")]
    replica_name: Option<ClientName>,

    /// The time, in seconds, from one push of all repositories to their
    /// replicas to the next
    #[arg(long, value_name = "SECONDS", value_parser = parse_seconds, default_value_t = DEFAULT_MIRROR_INTERVAL.as_secs_f64())]
    mirror_interval: f64,

    /// The directory that contains `git-remote-lotus`, which the push to a
    /// replica runs (default: the PATH of gitd)
    #[arg(long, env = "LOTUS_GITD_HELPER_DIR")]
    helper_dir: Option<PathBuf>,

    /// The git program
    #[arg(long, env = "LOTUS_GITD_GIT", default_value = "git")]
    git: PathBuf,

    /// The maximum number of git processes at the same time
    #[arg(long, env = "LOTUS_GITD_GIT_LIMIT", default_value_t = DEFAULT_GIT_LIMIT)]
    git_limit: usize,

    /// The relays that the iroh endpoint uses: `none`, `n0`, `ledger` (the
    /// relays in the ledger of the local lotusd), or the http(s) URL of your
    /// own relay server
    #[arg(long, env = "LOTUS_GITD_RELAY", default_value_t = Relay::N0)]
    relay: Relay,

    /// Bind the UDP socket of the iroh endpoint to this address. Repeat for
    /// one address per IP family
    #[arg(long, env = "LOTUS_GITD_BIND", value_delimiter = ',')]
    bind: Vec<SocketAddr>,

    /// Claim repositories that the ledger lists under another gitd, one
    /// time, at start
    #[arg(long)]
    takeover: bool,

    /// The time, in seconds, that the address of the endpoint must stay the
    /// same after a change before gitd writes it to the ledger
    #[arg(long, value_name = "SECONDS", value_parser = parse_seconds, default_value_t = DEFAULT_SETTLE.as_secs_f64())]
    settle: f64,
}

#[derive(Debug, Args)]
struct TicketArgs {
    /// The repository for the ticket
    repo: RepoName,
}

/// Reads a length of time in seconds, for clap.
fn parse_seconds(text: &str) -> Result<f64, String> {
    text.parse::<f64>()
        .ok()
        .filter(|seconds| Duration::try_from_secs_f64(*seconds).is_ok())
        .ok_or_else(|| format!("`{text}` is not a number of seconds"))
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
    #[error("making the root {}", path.display())]
    Root {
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
    Ledger(#[from] service_ledger::Error),
    #[error("encoding the ticket")]
    Ticket(#[source] service_ledger::TicketError),
}

/// Does the command in `cli` and prints its output to `out`. gitd runs until
/// `shutdown` resolves.
pub async fn execute(
    cli: Cli,
    out: &mut impl Write,
    shutdown: impl Future<Output = ()>,
) -> Result<(), Error> {
    let state_dir = cli
        .state_dir
        .or_else(|| dirs::state_dir().map(|dir| dir.join(STATE_DIR_NAME)))
        .or_else(|| dirs::data_local_dir().map(|dir| dir.join(STATE_DIR_NAME)))
        .ok_or(Error::NoStateDir)?;
    let lotus_state_dir = cli.lotus_state_dir.or_else(lotus_sdk::find_state_dir);
    let client = || {
        lotus_state_dir
            .as_ref()
            .map(Client::in_state_dir)
            .ok_or(Error::NoLotusStateDir)
    };
    match cli.command {
        Command::Run(args) => run(client()?, state_dir, args, shutdown).await,
        Command::Id => {
            let secret = lotus_auth::load_or_create(&state_dir.join(SECRET_FILENAME))?;
            writeln!(out, "{}", secret.public().to_z32()).map_err(Error::Output)
        }
        Command::Ticket(args) => {
            let ticket = Ledger::<Repos>::new(client()?).ticket(&args.repo).await?;
            writeln!(out, "{}", ticket.encode().map_err(Error::Ticket)?).map_err(Error::Output)
        }
    }
}

/// Serves the repositories until `shutdown` resolves.
async fn run(
    client: Client,
    state_dir: PathBuf,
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
    std::fs::create_dir_all(&args.root).map_err(|source| Error::Root {
        path: args.root.clone(),
        source,
    })?;
    let home = state_dir.join("home");
    std::fs::create_dir_all(&home).map_err(|source| Error::Root {
        path: home.clone(),
        source,
    })?;

    let key = state_dir.join(SECRET_FILENAME);
    let secret = lotus_auth::load_or_create(&key)?;
    let builder = Endpoint::builder(presets::Minimal)
        .ca_tls_config(CaTlsConfig::system())
        .relay_mode(args.relay.mode())
        .secret_key(secret)
        .alpns(vec![git_proto::ALPN.to_vec()]);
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
        root = %args.root.display(),
        "Endpoint ID: {}",
        endpoint.id().to_z32()
    );

    let helper = Helper {
        dir: args.helper_dir,
        key,
        relay: args.relay.to_string(),
        home: state_dir.join("helper"),
    };
    let gitd = Gitd::new(client, endpoint.clone(), args.root, home)
        .with_git(args.git)
        .with_git_limit(args.git_limit)
        .with_helper(helper)
        .with_mirror_interval(Duration::from_secs_f64(args.mirror_interval))
        .with_takeover(args.takeover)
        .with_settle(Duration::from_secs_f64(args.settle));
    let gitd = args
        .replicas
        .into_iter()
        .fold(gitd, |gitd, repo| match &replica_name {
            Some(name) => gitd.with_replica(repo, name.clone()),
            None => gitd,
        });
    let handle = gitd.spawn().await;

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
