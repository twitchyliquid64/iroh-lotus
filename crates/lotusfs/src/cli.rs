//! The `lotusfs` command: its arguments, and what each subcommand does.
//!
//! Here rather than in the binary so a test can run the command as a user
//! would, in its own process: [`execute`] is everything `main` does but
//! read the arguments, set up logging and listen for signals.

use std::{
    fmt,
    future::Future,
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use clap::{Args, Parser, Subcommand, ValueEnum};
use filer_client::{CopyError, Session, TicketError, key};
use filer_ledger::{ClientName, Ledger, Volume};
use filer_proto::{
    Mode, VolumeName,
    fs::{
        Attr, Create, Errno, Fsync, Kind, Lookup, MAX_IO_LEN, Mkdir, Name, NodeId, Read, Request,
        SetAttr, Unlink,
    },
};
use iroh::{
    Endpoint, RelayMode, SecretKey,
    endpoint::{default_relay_mode, presets},
    tls::CaTlsConfig,
};
use tokio::io::AsyncRead;

/// The directory under the user's state directory the client keeps its key
/// in by default.
const STATE_DIR_NAME: &str = "iroh-lotus-fs";

/// The file the client's endpoint key is kept in, under its state directory.
const SECRET_FILENAME: &str = "client-secret";

#[derive(Debug, Parser)]
#[command(name = "lotusfs", version = version::VERSION, long_version = version::LONG_VERSION)]
#[command(about = "Mounts and reads volumes served by an iroh-lotus filer")]
pub struct Cli {
    #[command(subcommand)]
    command: Command,

    /// Where the client keeps its endpoint key (default: iroh-lotus-fs
    /// under the user's state directory, or their local data directory
    /// where the platform has none)
    #[arg(long, env = "LOTUS_FS_STATE_DIR", global = true)]
    state_dir: Option<PathBuf>,

    /// Which relay infrastructure the iroh endpoint uses
    #[arg(long, value_enum, env = "LOTUS_FS_RELAY", default_value_t = Relay::N0, global = true)]
    relay: Relay,

    /// The lotus daemon's state directory, where its control socket is,
    /// for a volume given by name (default: $XDG_STATE_DIR/iroh-lotus, or
    /// /var/lib/lotus when only that exists)
    #[arg(long, env = "LOTUS_STATE_DIR", global = true)]
    lotus_state_dir: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Prints this client's endpoint id, creating its key if need be
    #[command(
        long_about = "Prints this client's endpoint id, creating its key if need be.\n\n\
        The id is all a filer knows a client by: an operator lists it under \
        the volume's `allowed_clients` in the ledger, with the mode it may \
        have."
    )]
    Id,
    /// Allows this client on a volume, in the ledger of the lotusd beside it
    #[command(
        long_about = "Allows this client on a volume, in the ledger of the lotusd beside it.\n\n\
        Lists this client's endpoint id under the volume's `allowed_clients`, \
        as an operator would, under --name. A client listed already keeps its \
        names and is given --mode under each. The filer sees the change once \
        the ledger reaches its node, which may take a moment."
    )]
    Enroll(EnrollArgs),
    /// Prints a ticket for a volume, for a client with no lotusd beside it
    #[command(
        long_about = "Prints a ticket for a volume, for a client with no lotusd beside it.\n\n\
        Read from the ledger of the lotusd beside this one. A client given the \
        ticket in place of the volume's name needs no lotusd, but dials the \
        filer where it is now: one that moves, or a volume another filer takes \
        over, leaves the ticket behind."
    )]
    Ticket(TicketArgs),
    #[command(flatten)]
    Op(Op),
}

/// The commands that reach a volume, and so its filer.
#[derive(Debug, Subcommand)]
enum Op {
    /// Mounts a volume at a directory, in the foreground
    Mount(MountArgs),
    /// Lists a directory of a volume, or describes a file
    Ls(PathArgs),
    /// Writes a file of a volume to standard output
    Cat(PathArgs),
    /// Writes standard input, or a local file, to a file of a volume
    #[command(
        long_about = "Writes standard input, or a local file, to a file of a volume.\n\n\
        The file is created where it is missing and truncated where it is not, \
        as a shell's `>` would. A path naming a directory takes a local file \
        under its own name, as `cp` would. A write cut off part way leaves the \
        file holding what arrived."
    )]
    Put(PutArgs),
    /// Makes a directory of a volume
    #[command(long_about = "Makes a directory of a volume.\n\n\
        With --parents, the directories leading to it are made too where \
        they are missing, and one already there is no failure, as \
        `mkdir -p` would.")]
    Mkdir(MkdirArgs),
    /// Removes a file or symlink of a volume
    #[command(long_about = "Removes a file or symlink of a volume.\n\n\
        A directory is refused, as `rm` without -r would refuse it; a symlink \
        is removed itself, never what it points at.")]
    Rm(PathArgs),
}

#[derive(Debug, Args)]
struct EnrollArgs {
    /// The volume to be allowed on
    volume: VolumeName,
    /// What this client may do: ro to read, rw to read and write
    #[arg(long, value_parser = filer_ledger::parse_mode, default_value = "ro")]
    mode: Mode,
    /// The name to list this client under (default: this machine's
    /// hostname)
    #[arg(long)]
    name: Option<ClientName>,
}

#[derive(Debug, Args)]
struct TicketArgs {
    /// The volume to print a ticket for
    volume: VolumeName,
}

#[derive(Debug, Args)]
struct MountArgs {
    /// The volume: its name, for the filer the local lotusd's ledger
    /// lists, or a ticket from `lotusfs ticket`
    volume: Volume,
    /// The directory to mount it at
    mountpoint: PathBuf,
}

#[derive(Debug, Args)]
struct PathArgs {
    /// The volume: its name, for the filer the local lotusd's ledger
    /// lists, or a ticket from `lotusfs ticket`
    volume: Volume,
    /// The path inside the volume
    #[arg(default_value = "/")]
    path: String,
}

#[derive(Debug, Args)]
struct PutArgs {
    /// The volume: its name, for the filer the local lotusd's ledger
    /// lists, or a ticket from `lotusfs ticket`
    volume: Volume,
    /// The path inside the volume to write to
    path: String,
    /// The local file to copy; standard input when absent or `-`
    file: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct MkdirArgs {
    /// The volume: its name, for the filer the local lotusd's ledger
    /// lists, or a ticket from `lotusfs ticket`
    volume: Volume,
    /// The path inside the volume of the directory to make
    path: String,
    /// Make missing parent directories too, and accept one already there
    #[arg(short, long)]
    parents: bool,
}

/// Where `put` reads what it writes.
#[derive(Debug, Clone)]
pub enum Origin {
    Stdin,
    File(PathBuf),
}

impl Origin {
    fn new(file: Option<PathBuf>) -> Self {
        match file {
            Some(path) if path != Path::new("-") => Origin::File(path),
            _ => Origin::Stdin,
        }
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Origin::Stdin => f.write_str("standard input"),
            Origin::File(path) => write!(f, "{}", path.display()),
        }
    }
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
    Filer(#[from] filer_client::Error),
    #[error(transparent)]
    Ledger(#[from] filer_ledger::Error),
    #[error("encoding the ticket")]
    Ticket(#[source] TicketError),
    #[error("this machine's hostname makes no client name; pass --name")]
    NoClientName,
    #[error("{path} is a directory")]
    IsDir { path: String },
    #[error("writing the output")]
    Output(#[source] io::Error),
    #[error("reading {origin}")]
    Input {
        origin: Origin,
        #[source]
        source: io::Error,
    },
    #[error("{} has no name a volume can hold", .0.display())]
    Unnamed(PathBuf),
    #[cfg(target_os = "linux")]
    #[error("mounting at {}", mountpoint.display())]
    Mount {
        mountpoint: PathBuf,
        #[source]
        source: io::Error,
    },
    #[cfg(target_os = "linux")]
    #[error(
        "{} was detached, but something still has it open; it goes away when that does",
        mountpoint.display()
    )]
    StillInUse { mountpoint: PathBuf },
    #[cfg(not(target_os = "linux"))]
    #[error(
        "mounting is only built for Linux so far; `ls`, `cat`, `put`, `mkdir` and `rm` work here"
    )]
    MountUnsupported,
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

/// Carries out the command `cli` asks for, reading what it reads from
/// standard input from `stdin` and printing what it prints to `out`. A
/// mount stays until `shutdown` resolves.
pub async fn execute(
    cli: Cli,
    stdin: impl AsyncRead + Unpin,
    out: &mut impl Write,
    shutdown: impl Future<Output = ()>,
) -> Result<(), Error> {
    // Only an op binds an endpoint: one bound under the key of a client
    // already running takes its traffic.
    let secret = secret_key(&cli).await?;
    let lotus_state_dir = cli.lotus_state_dir;
    let ledger = || Ledger::in_state_dir(lotus_state_dir.clone());
    let op = match cli.command {
        Command::Id => {
            return writeln!(out, "{}", secret.public().to_z32()).map_err(Error::Output);
        }
        Command::Enroll(args) => return enroll(&ledger()?, secret.public(), args, out).await,
        Command::Ticket(args) => {
            let ticket = ledger()?.ticket(&args.volume).await?;
            return writeln!(out, "{}", ticket.encode().map_err(Error::Ticket)?)
                .map_err(Error::Output);
        }
        Command::Op(op) => op,
    };

    let endpoint = bind(cli.relay, secret).await?;
    let session = |volume: Volume| volume.session(endpoint.clone(), ledger);
    let done = async {
        match op {
            Op::Ls(args) => ls(session(args.volume)?, &args.path, out).await,
            Op::Cat(args) => cat(session(args.volume)?, &args.path, out).await,
            Op::Put(args) => {
                put(
                    session(args.volume)?,
                    &args.path,
                    Origin::new(args.file),
                    stdin,
                )
                .await
            }
            Op::Mkdir(args) => mkdir(session(args.volume)?, &args.path, args.parents).await,
            Op::Rm(args) => rm(session(args.volume)?, &args.path).await,
            Op::Mount(args) => mount(session(args.volume)?, args.mountpoint, shutdown).await,
        }
    }
    .await;
    endpoint.close().await;
    done
}

async fn enroll(
    ledger: &Ledger,
    id: iroh::EndpointId,
    args: EnrollArgs,
    out: &mut impl Write,
) -> Result<(), Error> {
    let name = args
        .name
        .or_else(|| ClientName::of_host(""))
        .ok_or(Error::NoClientName)?;
    let enrolled = ledger.enroll(&args.volume, id, &name, args.mode).await?;
    writeln!(out, "{}: {enrolled}", args.volume).map_err(Error::Output)
}

/// One line of a listing: kind and permissions, size, name.
fn line(attr: &Attr, name: &str) -> String {
    let kind = match attr.kind {
        Kind::File => '-',
        Kind::Dir => 'd',
        Kind::Symlink => 'l',
    };
    format!("{kind}{:04o} {:>12} {name}", attr.mode, attr.size)
}

async fn ls(session: Session, path: &str, out: &mut impl Write) -> Result<(), Error> {
    let attr = session.walk(path).await?;
    let lines = match attr.kind {
        Kind::Dir => session
            .list(attr.node)
            .await?
            .iter()
            .map(|entry| line(&entry.attr, entry.name.as_str()))
            .collect(),
        Kind::File | Kind::Symlink => vec![line(&attr, path)],
    };
    lines
        .iter()
        .try_for_each(|line| writeln!(out, "{line}"))
        .map_err(Error::Output)
}

async fn cat(session: Session, path: &str, out: &mut impl Write) -> Result<(), Error> {
    let attr = session.walk(path).await?;
    if attr.kind == Kind::Dir {
        return Err(Error::IsDir {
            path: path.to_owned(),
        });
    }
    let mut offset = 0;
    loop {
        let data = session
            .data(Request::Read(Read {
                node: attr.node,
                offset,
                len: MAX_IO_LEN,
            }))
            .await?;
        if data.is_empty() {
            return out.flush().map_err(Error::Output);
        }
        out.write_all(&data).map_err(Error::Output)?;
        offset += data.len() as u64;
    }
}

/// The file to write to: an entry of a directory, or a directory to take
/// a local file under its own name.
enum Target {
    Entry { parent: Attr, name: Name },
    Dir(Attr),
}

/// `path` as the directory it is in and its last segment, which is empty
/// for the root.
fn split_last(path: &str) -> (&str, &str) {
    let trimmed = path.trim_end_matches('/');
    trimmed.rsplit_once('/').unwrap_or(("", trimmed))
}

/// Resolves `path` to where `put` writes.
async fn target(session: &Session, path: &str) -> Result<Target, Error> {
    let (parent, last) = split_last(path);
    let parent = session.walk(parent).await?;
    if last.is_empty() {
        return Ok(Target::Dir(parent));
    }
    let name = Name::try_new(last).map_err(|_| filer_client::Error::Op(Errno::Invalid))?;
    let found = session
        .attr(Request::Lookup(Lookup {
            parent: parent.node,
            name: name.clone(),
        }))
        .await;
    match found {
        Ok(attr) if attr.kind == Kind::Dir => Ok(Target::Dir(attr)),
        Ok(_) => Ok(Target::Entry { parent, name }),
        Err(e) if e.errno() == Some(Errno::NotFound) => Ok(Target::Entry { parent, name }),
        Err(e) => Err(e.into()),
    }
}

async fn put(
    session: Session,
    path: &str,
    origin: Origin,
    stdin: impl AsyncRead + Unpin,
) -> Result<(), Error> {
    let read_err = |source| Error::Input {
        origin: origin.clone(),
        source,
    };
    // Opened before the volume is touched, so a missing local file
    // changes nothing there.
    let (input, mode): (Box<dyn AsyncRead + Unpin>, u32) = match &origin {
        Origin::Stdin => (Box::new(stdin), 0o644),
        Origin::File(file) => {
            let opened = tokio::fs::File::open(file).await.map_err(read_err)?;
            let meta = opened.metadata().await.map_err(read_err)?;
            if meta.is_dir() {
                return Err(read_err(io::ErrorKind::IsADirectory.into()));
            }
            (Box::new(opened), meta.permissions().mode() & 0o7777)
        }
    };

    let (parent, name) = match (target(&session, path).await?, &origin) {
        (Target::Entry { parent, name }, _) => (parent, name),
        (Target::Dir(dir), Origin::File(file)) => (
            dir,
            file.file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| Name::try_new(name).ok())
                .ok_or_else(|| Error::Unnamed(file.clone()))?,
        ),
        (Target::Dir(_), Origin::Stdin) => {
            return Err(Error::IsDir {
                path: path.to_owned(),
            });
        }
    };

    let node = session
        .attr(Request::Create(Create {
            parent: parent.node,
            name,
            mode,
            exclusive: false,
        }))
        .await?
        .node;
    session
        .attr(Request::SetAttr(SetAttr {
            node,
            mode: None,
            size: Some(0),
            atime: None,
            mtime: None,
        }))
        .await?;
    session.write_all(node, input).await.map_err(|e| match e {
        CopyError::Read(source) => read_err(source),
        CopyError::Filer(e) => Error::Filer(e),
    })?;
    session
        .done(Request::Fsync(Fsync { node }))
        .await
        .map_err(Error::Filer)
}

/// The permissions a directory `mkdir` makes is given, as `mkdir` gives
/// one under the usual umask.
const DIR_MODE: u32 = 0o755;

async fn mkdir(session: Session, path: &str, parents: bool) -> Result<(), Error> {
    let names = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| Name::try_new(segment).map_err(|_| filer_client::Error::Op(Errno::Invalid)))
        .collect::<Result<Vec<_>, _>>()?;
    let Some((last, leading)) = names.split_last() else {
        // The root is always there.
        return match parents {
            true => Ok(()),
            false => Err(filer_client::Error::Op(Errno::Exists).into()),
        };
    };
    let mut at = session.walk("").await?;
    if !parents {
        for name in leading {
            at = lookup(&session, at.node, name).await?;
        }
        return session
            .attr(make_dir(at.node, last.clone()))
            .await
            .map(drop)
            .map_err(Error::Filer);
    }
    for name in &names {
        at = ensure_dir(&session, at.node, name).await?;
    }
    Ok(())
}

fn make_dir(parent: NodeId, name: Name) -> Request {
    Request::Mkdir(Mkdir {
        parent,
        name,
        mode: DIR_MODE,
    })
}

async fn lookup(session: &Session, parent: NodeId, name: &Name) -> Result<Attr, Error> {
    session
        .attr(Request::Lookup(Lookup {
            parent,
            name: name.clone(),
        }))
        .await
        .map_err(Error::Filer)
}

/// The directory `name` in `parent`, made if it is missing.
async fn ensure_dir(session: &Session, parent: NodeId, name: &Name) -> Result<Attr, Error> {
    let found = match lookup(session, parent, name).await {
        Err(Error::Filer(e)) if e.errno() == Some(Errno::NotFound) => {
            match session.attr(make_dir(parent, name.clone())).await {
                // Made by someone else since the lookup.
                Err(e) if e.errno() == Some(Errno::Exists) => lookup(session, parent, name).await,
                made => made.map_err(Error::Filer),
            }
        }
        found => found,
    }?;
    match found.kind {
        Kind::Dir => Ok(found),
        Kind::File | Kind::Symlink => Err(filer_client::Error::Op(Errno::NotDir).into()),
    }
}

async fn rm(session: Session, path: &str) -> Result<(), Error> {
    let is_dir = || Error::IsDir {
        path: path.to_owned(),
    };
    let (parent, last) = split_last(path);
    if last.is_empty() {
        return Err(is_dir());
    }
    let name = Name::try_new(last).map_err(|_| filer_client::Error::Op(Errno::Invalid))?;
    let parent = session.walk(parent).await?;
    session
        .done(Request::Unlink(Unlink {
            parent: parent.node,
            name,
        }))
        .await
        .map_err(|e| match e.errno() {
            Some(Errno::IsDir) => is_dir(),
            _ => Error::Filer(e),
        })
}

#[cfg(target_os = "linux")]
async fn mount(
    session: Session,
    mountpoint: PathBuf,
    shutdown: impl Future<Output = ()>,
) -> Result<(), Error> {
    // Dialled before mounting, so a volume that leads nowhere, or a filer
    // that does not permit this client, fails here and not on first use.
    let mode = session.connect().await?;
    let volume = session.volume().clone();
    let mounted = crate::fuse::mount(
        tokio::runtime::Handle::current(),
        std::sync::Arc::new(session),
        mode,
        &mountpoint,
    )
    .map_err(|source| Error::Mount {
        mountpoint: mountpoint.clone(),
        source,
    })?;
    eprintln!("{volume} mounted at {} ({mode})", mountpoint.display());

    shutdown.await;
    tokio::task::spawn_blocking(move || mounted.umount_and_join())
        .await
        .expect("unmounting does not panic")
        .map_err(|source| match source.kind() {
            io::ErrorKind::ResourceBusy => Error::StillInUse { mountpoint },
            _ => Error::Mount { mountpoint, source },
        })
}

#[cfg(not(target_os = "linux"))]
async fn mount(_: Session, _: PathBuf, _: impl Future<Output = ()>) -> Result<(), Error> {
    Err(Error::MountUnsupported)
}
