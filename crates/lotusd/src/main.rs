use std::{net::SocketAddr, os::unix::fs::PermissionsExt, path::PathBuf, process::ExitCode};

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use iroh::{
    Endpoint,
    address_lookup::{AddrFilter, DnsAddressLookup, PkarrPublisher, PkarrResolver},
    endpoint::presets,
    tls::CaTlsConfig,
};
use lotusd::{
    Core, IfInitialized, Server, bootstrap, invite::Invite, ip_family, peer_ingress::Protocol,
    relay::Relay,
};
use render::{ColorChoice, Entry, Render};
use tokio::net::UnixListener;
use tokio::runtime::Builder;
use tokio::signal::unix::SignalKind;
use tracing_subscriber::EnvFilter;

/// The users that can connect to the control socket: owner and group.
const LOCAL_SOCK_MODE: u32 = 0o660;

#[derive(Parser)]
#[command(name = "lotusd", version = lotusd::VERSION, long_version = version::LONG_VERSION)]
#[command(about = "The iroh-lotus daemon")]
struct Cli {
    #[command(subcommand)]
    command: Command,

    #[command(flatten)]
    global_args: GlobalArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Generate shell completion script
    #[command(long_about = "Generates a shell completion script for lotusd.\n\
        The shells are bash, zsh, elvish and fish.\n\n   \
           source <(lotusd completions bash)")]
    Completions(CompletionsArgs),
    /// Runs the daemon in the foreground
    Run(RunArgs),
    /// Initializes a new cluster
    Init(InitArgs),
    /// Joins an existing cluster with an invite from `lotusctl invite`
    #[command(
        long_about = "Joins an existing cluster with an invite from `lotusctl invite`.\n\n\
        The command makes the keys of this node, dials the node that made the \
        invite, and pulls the whole chain. Then it waits until the inviting \
        node admits it: that node trusts the key of this node and lists its \
        endpoint. Then the command exits. Run `lotusd run` to serve. If a join \
        fails, only the keys stay on disk, and the next join replaces them."
    )]
    Bootstrap(BootstrapArgs),
    /// Inspects what this node has on disk
    #[command(subcommand)]
    Debug(DebugCommand),
}

/// The inspection subcommands. They are read-only: they do not change the ledger.
#[derive(Debug, Subcommand)]
enum DebugCommand {
    /// Prints the canonical chain, from the oldest envelope still held to head
    Chain(ChainArgs),
}

/// The arguments for the debug chain subcommand.
#[derive(Debug, Args)]
struct ChainArgs {
    /// Print at most this many envelopes, counted back from the head
    #[arg(long, short = 'n')]
    limit: Option<u32>,

    /// When to colour the output
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto)]
    color: ColorChoice,
}

/// The arguments for the run subcommand.
#[derive(Debug, clap::Args)]
struct RunArgs {
    /// Keep at least this many of the newest envelopes when compacting.
    ///
    /// The _lotus_min_keep_minutes floor of the ledger always applies. This
    /// setting can only keep more envelopes.
    #[arg(long, env = "LOTUS_KEEP_ENVELOPES", default_value_t = lotusd::DEFAULT_KEEP_ENVELOPES)]
    keep_envelopes: std::num::NonZeroU32,

    /// A direct address where this node is reachable that the endpoint
    /// cannot find itself, such as a forwarded port on a public address.
    /// It goes into the ledger listing of this node and into its invites.
    /// Repeat for more addresses, or separate them with commas
    #[arg(
        long,
        env = "LOTUS_ADVERTISE",
        value_name = "IP:PORT",
        value_delimiter = ','
    )]
    advertise: Vec<SocketAddr>,
}

/// The arguments for the completions subcommand.
#[derive(Debug, clap::Args)]
struct CompletionsArgs {
    /// The shell type for a CLI completion script should be printed
    #[arg(value_parser)]
    shell: Shell,
}

/// The arguments for the init subcommand.
#[derive(Debug, clap::Args)]
struct InitArgs {
    /// Re-initialize the cluster even if this state directory is already initialized.
    ///
    /// Init is potentially destructive to data if this is set.
    #[arg(long = "overwrite_existing")]
    overwrite_existing: bool,
}

/// The arguments for the bootstrap subcommand.
#[derive(Debug, clap::Args)]
struct BootstrapArgs {
    /// The invite, as `lotusctl invite` printed it on the inviting node
    #[arg(value_parser = parse_invite)]
    invite: Invite,

    /// Join even if this state directory is already initialized.
    ///
    /// Destructive: the join replaces the cluster that is already in this directory.
    #[arg(long = "overwrite_existing")]
    overwrite_existing: bool,
}

/// Reads an invite, for clap.
fn parse_invite(text: &str) -> Result<Invite, String> {
    Invite::decode(text).map_err(|e| e.to_string())
}

/// Shared arguments for all subcommands.
#[derive(Debug, Args)]
pub struct GlobalArgs {
    /// Override the directory where state is stored (default: $XDG_STATE_DIR/iroh-lotus)
    #[arg(long, alias = "sd", env = "LOTUS_STATE_DIR", global = true)]
    state_dir: Option<PathBuf>,

    /// The relays that the iroh endpoint uses: `none` (direct connections
    /// only), `n0` (the n0 public relay network), `ledger` (the relays that
    /// `relays.servers` in the ledger lists), or the http(s) URL of a relay
    /// server that you run
    ///
    /// Relays carry traffic. `--addr-discovery` controls whether other
    /// nodes can find this node. With relays on, this node registers with a
    /// home relay, and the home relay appears in the ledger listing of this
    /// node. This node can also dial peers through their listed relays.
    /// With relays off, this node can do neither, and it reaches peers only
    /// by direct addresses.
    #[arg(long, global = true, env = "LOTUS_RELAY", default_value_t = Relay::N0)]
    relay: Relay,

    /// The address-discovery service that the iroh endpoint publishes to
    /// and uses to resolve peers
    #[arg(long, value_enum, global = true, env = "LOTUS_ADDR_DISCOVERY", default_value_t = AddrDiscovery::None)]
    addr_discovery: AddrDiscovery,

    /// Bind the UDP socket of the iroh endpoint to this address, instead of
    /// 0.0.0.0:0 and [::]:0. Repeat for one address for each IP family.
    ///
    /// The endpoint does not use an IP family that is not given: no socket,
    /// probes, relay connections or port mapping. It does not advertise or
    /// dial addresses of that family. `--bind [::]:0` runs IPv6 only.
    #[arg(long, global = true, env = "LOTUS_BIND", value_delimiter = ',')]
    bind: Vec<SocketAddr>,
}

/// The address-discovery service that an endpoint uses, as set by
/// `--addr-discovery`.
///
/// Discovery finds a peer again when its ledger listing is stale (for
/// example, after a restart on a new port). Publishing has a privacy cost:
/// with `n0`, the reachability of this node is in public DNS under its
/// endpoint id. This is its relay URL, or its direct addresses if relays
/// are off. A node that must not be in public DNS uses `none` and uses
/// only its ledger listing. Such a node also cannot *resolve* peers, so it
/// depends on peers to keep their listings current.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AddrDiscovery {
    /// Publish nothing, resolve nothing: reach peers only at the addresses
    /// in the ledger
    None,
    /// The public pkarr/DNS service of n0
    N0,
}

impl GlobalArgs {
    /// EndpointBuilder returns an iroh endpoint builder, configured by
    /// `--relay`, `--addr-discovery` and `--bind`. The builder trusts the
    /// CA store of the host for relay, pkarr and DNS-over-HTTPS TLS.
    ///
    /// Fails if two `--bind` addresses are of the same family, or if the CA
    /// store cannot be read.
    pub fn endpoint_builder(&self) -> Result<iroh::endpoint::Builder, MainError> {
        let builder = ip_family::bind(
            Endpoint::builder(presets::Minimal).relay_mode(self.relay.mode()),
            CaTlsConfig::system(),
            &self.bind,
        )
        .map_err(MainError::BindAddr)?;
        Ok(match self.addr_discovery {
            AddrDiscovery::None => builder,
            AddrDiscovery::N0 => {
                // By default, the n0 publisher does not put direct
                // addresses in public DNS. Without relays, that filter
                // makes the record empty, and a peer with a stale listing
                // cannot find this node again. The direct addresses are the
                // only route to this node, so publish them.
                let publisher = match self.relay {
                    Relay::None => PkarrPublisher::n0_dns().addr_filter(AddrFilter::unfiltered()),
                    Relay::N0 | Relay::Url(_) | Relay::Ledger => PkarrPublisher::n0_dns(),
                };
                builder
                    .address_lookup(publisher)
                    .address_lookup(PkarrResolver::n0_dns())
                    .address_lookup(DnsAddressLookup::n0_dns())
            }
        })
    }

    /// StateDir returns the directory where daemon state is stored: the `--state-dir`
    /// override (or `LOTUS_STATE_DIR`) when given, otherwise `iroh-lotus` under the
    /// platform state directory (`$XDG_STATE_HOME`, falling back to `~/.local/state`,
    /// on Linux).
    ///
    /// Fails only when no home directory can be determined.
    pub fn state_dir(&self) -> Result<PathBuf, MainError> {
        self.state_dir
            .clone()
            .or_else(|| {
                dirs::state_dir()
                    .or_else(dirs::data_local_dir)
                    .map(|dir| dir.join("iroh-lotus"))
            })
            .ok_or_else(|| {
                MainError::Other(
                    "no state directory found; pass --state-dir to set one".to_string(),
                )
            })
    }

    /// The path to the local control socket.
    pub fn local_sock_path(&self) -> Result<PathBuf, MainError> {
        self.state_dir().map(|sd| sd.join("local.sock"))
    }
}

fn main() -> ExitCode {
    let runtime = Builder::new_multi_thread()
        .name("lotusd")
        .thread_name("lotusd-worker")
        .thread_stack_size(8 * 1024 * 1024)
        .enable_all()
        .build()
        .unwrap();

    let res = runtime.block_on(async_main());
    drop(runtime);

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e:?}");
            ExitCode::FAILURE
        }
    }
}

async fn async_main() -> Result<(), MainError> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();

    // Handle all non-run commands
    match &cli.command {
        Command::Completions(args) => {
            let mut cmd = Cli::command();
            let name = cmd.get_name().to_string();
            clap_complete::generate(args.shell, &mut cmd, name, &mut std::io::stdout());
        }
        Command::Run(_) => {}
        Command::Init(a) => {
            let core = Core::create_in_state_dir(
                cli.global_args.state_dir()?,
                if a.overwrite_existing {
                    IfInitialized::Overwrite
                } else {
                    IfInitialized::Fail
                },
            )
            .await
            .map_err(MainError::Init)?;

            println!("Initialized cluster {core}");
        }
        Command::Bootstrap(a) => {
            let state_dir = cli.global_args.state_dir()?;
            let keys = Core::prepare_join(
                state_dir.clone(),
                if a.overwrite_existing {
                    IfInitialized::Overwrite
                } else {
                    IfInitialized::Fail
                },
            )
            .await
            .map_err(MainError::Init)?;
            tracing::info!("Node ID:     {}", keys.key_id().to_hex().as_ref());
            tracing::info!("Endpoint ID: {}", keys.iroh_secret().public().to_z32());

            // Bind with the ALPNs of the daemon, although nothing is
            // served yet. The inviting node lists this endpoint when it
            // admits it. A dial from that node must then fail because no
            // node accepts, not because the handshake fails.
            let endpoint = cli
                .global_args
                .endpoint_builder()?
                .secret_key(keys.iroh_secret().clone())
                .alpns(Protocol::alpns())
                .bind()
                .await
                .map_err(MainError::Bind)?;
            let joined = bootstrap::join(state_dir, &keys, &a.invite, &endpoint).await;
            endpoint.close().await;
            let joined = joined.map_err(MainError::Join)?;

            println!(
                "Joined cluster {} (admitted by {}); run `lotusd run` to serve",
                joined.core,
                joined.admitted.to_hex().as_ref()
            );
        }
        Command::Debug(DebugCommand::Chain(args)) => {
            let core = Core::init_with_state_dir(cli.global_args.state_dir()?)
                .await
                .map_err(MainError::Init)?;
            let chain: Vec<Entry> = core
                .canonical_chain(args.limit, None)
                .map_err(MainError::Storage)?
                .into_iter()
                .map(|(digest, entry)| {
                    Entry::new(digest, entry.envelope)
                        .with_stored_at(Some(entry.stored_at.naive_utc().and_utc()))
                })
                .collect();

            print!(
                "{}",
                Render::new()
                    .with_palette(args.color.palette(&std::io::stdout()))
                    .with_header(core.to_string())
                    .with_root(core.root())
                    .with_head(core.head())
                    .chain(&chain)
            );
        }
    }

    // Handle run
    if let Command::Run(run) = cli.command {
        let core = Core::init_with_state_dir(cli.global_args.state_dir()?)
            .await
            .map_err(MainError::Init)?;
        tracing::info!("core initialized: {core}");

        let local_path = cli.global_args.local_sock_path()?;
        if let Err(e) = std::fs::remove_file(&local_path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(MainError::IO(e, "socket already in use"));
        }
        let listener =
            UnixListener::bind(&local_path).map_err(|e| MainError::IO(e, "listening to socket"))?;
        // `bind` uses the umask, so this chmod removes access from other
        // users. Until the chmod, the 0750 state-dir prevents their access.
        std::fs::set_permissions(&local_path, PermissionsExt::from_mode(LOCAL_SOCK_MODE))
            .map_err(|e| MainError::IO(e, "setting socket permissions"))?;
        tracing::info!("Control-socket listening on {}", local_path.display());
        tracing::info!("Node ID:     {}", core.key_id().to_hex().as_ref());
        tracing::info!("Endpoint ID: {}", core.iroh_secret().public().to_z32());

        let endpoint = cli
            .global_args
            .endpoint_builder()?
            .secret_key(core.iroh_secret().clone())
            .alpns(Protocol::alpns())
            .bind()
            .await
            .map_err(MainError::Bind)?;

        let serv = Server::new(core, listener)
            .map_err(MainError::Init)?
            .with_endpoint(endpoint)
            .with_advertise(run.advertise.iter().copied());
        let serv = match cli.global_args.relay {
            Relay::Ledger => serv.with_ledger_relays(),
            _ => serv,
        };
        let (serv, join_hnd) = serv.with_keep_envelopes(run.keep_envelopes).run().await;

        let mut sig_int = tokio::signal::unix::signal(SignalKind::interrupt()).unwrap();
        sig_int.recv().await;
        if serv.shutdown().await.is_ok() {
            let _ = join_hnd.await;
        }
    }

    Ok(())
}

/// An error at the top level of the daemon.
#[derive(Debug)]
pub enum MainError {
    IO(std::io::Error, &'static str),
    Init(lotusd::InitError),
    /// The iroh endpoint could not be bound.
    Bind(iroh::endpoint::BindError),
    /// The `--bind` addresses could not all be bound together, or the CA
    /// store could not be read.
    BindAddr(ip_family::BindError),
    /// The join did not complete.
    Join(bootstrap::JoinError),
    /// The envelope log could not be read.
    Storage(storage::sqlite::Error),
    Other(String),
}
