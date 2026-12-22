//! The `lotusfs` command: its arguments, and the actions of each subcommand.
//!
//! A command names a volume by name or by ticket (the `Volume` of
//! `filer-ledger`). The command finds a name through the local lotusd. `id`,
//! `enroll` and `ticket` do not connect to a filer. Each other command binds
//! a fresh endpoint that the device key vouches for. Thus a mount and a
//! `put` of one device run at the same time.
//!
//! `put` writes standard input with [`Session::write_all`]. It writes local
//! files, given as arguments or in the list of `--from`, with the `push` of
//! `filer-client`. It checks each local path before it changes the volume.
//! `--delete` is the sweep of that push.
//!
//! `chmod` accepts only an octal mode, and there is no `chown`, because the
//! protocol does not send ownership. `cat --json` reads all of the file
//! before it prints.
//!
//! This code is in the library and not in the binary, so a test can run the
//! command as a user does, in the test process. [`execute`] does all that
//! `main` does, except to read the arguments, set up logging and listen for
//! signals.

use std::{
    ffi::OsStr,
    fmt,
    future::Future,
    io::{self, Write},
    num::NonZeroUsize,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Component, Path, PathBuf},
    pin::pin,
};

use clap::{Args, Parser, Subcommand};
use filer_client::{
    CopyError, DeviceKey, Session, TicketError,
    push::{self, DIR_MODE, Plan, Segments, spelled},
};
use filer_ledger::{ClientName, Ledger, Volume};
use filer_proto::{
    Mode, VolumeName,
    fs::{
        Attr, Create, Errno, Fsync, GetAttr, Kind, Lookup, MAX_IO_LEN, Mkdir, Name, NodeId, Read,
        Request, Rmdir, SetAttr, Unlink,
    },
};
use futures::TryStreamExt;
use iroh::{Endpoint, endpoint::presets, tls::CaTlsConfig};
use lotus_auth::{DeviceId, KeyError};
use service_runtime::Relay;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::report::{
    self, Action, At, Contents, Enrollment, Entry, Failure, Format, Identity, Listing, Made, Perms,
    Pushed, Removed, Report, Step, TicketFor,
};

/// The default directory for the device key, in the state directory of the user.
const STATE_DIR_NAME: &str = "iroh-lotus-fs";

/// The file that contains the device key of the client, in its state directory.
const SECRET_FILENAME: &str = "client-secret";

#[derive(Debug, Parser)]
#[command(name = "lotusfs", version = version::VERSION, long_version = version::LONG_VERSION)]
#[command(about = "Mounts and reads volumes served by an iroh-lotus filer")]
pub struct Cli {
    #[command(subcommand)]
    command: Command,

    /// The directory for the device key of the client (default:
    /// iroh-lotus-fs in the state directory of the user, or in the local data
    /// directory if the platform has no state directory)
    #[arg(long, env = "LOTUS_FS_STATE_DIR", global = true)]
    state_dir: Option<PathBuf>,

    /// The relays that the iroh endpoint uses: `none` (direct connections
    /// only), `n0` (the n0 public relay network), `ledger` (the relays in the
    /// ledger of the local lotusd), or the http(s) URL of your own relay
    /// server
    #[arg(long, env = "LOTUS_FS_RELAY", default_value_t = Relay::N0, global = true)]
    relay: Relay,

    /// The state directory of the lotus daemon, which contains its control
    /// socket. Used for a volume given by name (default:
    /// $XDG_STATE_DIR/iroh-lotus, or /var/lib/lotus if only that exists)
    #[arg(long, env = "LOTUS_STATE_DIR", global = true)]
    lotus_state_dir: Option<PathBuf>,

    /// Print the report of the command as one line of JSON, and a failure
    /// as a JSON object on standard error
    #[arg(long, global = true)]
    json: bool,
}

impl Cli {
    /// The format in which the command prints its reports.
    pub fn format(&self) -> Format {
        match self.json {
            true => Format::Json,
            false => Format::Text,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Prints the device id of this client. Creates its key if necessary
    #[command(
        long_about = "Prints the device id of this client. Creates its key if necessary.\n\n\
        A filer knows a client only by this id. An operator lists the id under \
        the `allowed_clients` of a volume in the ledger, with a mode. Each \
        command connects from a new endpoint that the device key vouches for. \
        Thus many commands and mounts of one device can run at the same time."
    )]
    Id,
    /// Gives this client access to a volume, in the ledger of the local lotusd
    #[command(
        long_about = "Gives this client access to a volume, in the ledger of the local \
        lotusd.\n\n\
        Lists the device id of this client under the `allowed_clients` of the \
        volume, with the name --name. If the client is already listed, it \
        keeps its names, and each name gets the mode --mode. The filer applies \
        the change when the ledger reaches its node. This can take a moment."
    )]
    Enroll(EnrollArgs),
    /// Prints a ticket for a volume, for a client that has no local lotusd
    #[command(
        long_about = "Prints a ticket for a volume, for a client that has no local lotusd.\n\n\
        The command reads the ledger of the local lotusd. A client that uses \
        the ticket in place of the volume name needs no lotusd. The ticket \
        contains the address of the filer at this time. If the filer moves, or \
        a different filer takes over the volume, print a new ticket."
    )]
    Ticket(TicketArgs),
    #[command(flatten)]
    Op(Op),
}

/// The commands that connect to a volume, and thus to its filer.
#[derive(Debug, Subcommand)]
enum Op {
    /// Mounts a volume at a directory, in the foreground
    Mount(MountArgs),
    /// Lists a directory of a volume, or describes a file
    Ls(PathArgs),
    /// Writes a file of a volume to standard output
    #[command(long_about = "Writes a file of a volume to standard output.\n\n\
        With --json, the command prints one JSON object that describes the \
        file and contains its contents. The contents are text if they are \
        UTF-8 (`encoding: utf8`), and base64 if they are not (`encoding: \
        base64`). The command reads the whole file before it prints.")]
    Cat(PathArgs),
    /// Writes standard input, or local files, to files of a volume
    #[command(
        long_about = "Writes standard input, or local files, to files of a volume.\n\n\
        Without local files, `put` writes standard input to PATH. It creates \
        the file if the file does not exist, and truncates the file if it \
        exists, as `>` does in a shell. If the write stops before the end, the \
        file contains the data that arrived.\n\n\
        With local files, `put` copies them as it copies a list (see --from). \
        One file goes to PATH, or into PATH under its own name if PATH is a \
        directory, as `cp` does. Two or more files go into the directory PATH \
        under their own names. `put` refuses a local directory, and it refuses \
        two files that have the same name.\n\n\
        With --from, PATH is a directory, and the list names the local files: \
        one path on each line, or NUL-separated paths with -0. The paths are \
        relative to FILE (default: the current directory), as with \
        --files-from of rsync. Example: `find . -type f | lotusfs put --from - \
        VOLUME DIR`. Each file goes to the same path below PATH. `put` makes \
        the necessary directories, as `mkdir -p` does. If the list names a \
        directory, `put` makes the directory and does not copy its contents.\n\n\
        `put` checks every path in the list before it changes the volume. It \
        hashes each file and offers the file to the filer. It sends only the \
        files that the filer does not have. The filer writes a file next to \
        its destination, and moves the file over the destination when the file \
        is complete. Thus a file that is cut off leaves the old file. If the \
        filer has the file, `put` sets only the mode and the modification \
        time, if they are different. `put` hashes and writes --jobs files at \
        the same time, over one connection. The first failure stops the \
        remaining work.\n\n\
        `put` prints each file that it writes and each directory that it \
        makes. With --json, it prints one line of JSON for every file, with an \
        `action`: `wrote`, `touched` or `kept`.\n\n\
        With --delete, `put` first removes from the directory PATH each file, \
        symlink and directory that the list does not name. It removes a \
        directory with its contents. It also removes a node that has a \
        different kind than the list needs at its path. An empty list empties \
        PATH. `put` prints each removal as `removed PATH`, or with --json as a \
        line `{\"removed\": PATH}`."
    )]
    Put(PutArgs),
    /// Makes a directory of a volume
    #[command(long_about = "Makes a directory of a volume.\n\n\
        With --parents, the command also makes the parent directories that do \
        not exist, and it accepts a directory that exists, as `mkdir -p` does.")]
    Mkdir(MkdirArgs),
    /// Removes a file or symlink of a volume
    #[command(long_about = "Removes a file or symlink of a volume.\n\n\
        The command refuses a directory, as `rm` without -r does. It removes a \
        symlink, never the target of the symlink.")]
    Rm(PathArgs),
    /// Removes an empty directory of a volume
    Rmdir(PathArgs),
    /// Changes the permissions of a file or directory of a volume
    #[command(
        long_about = "Changes the permissions of a file or directory of a volume.\n\n\
        The mode is octal, as in `chmod 644`. There is no chown, because the \
        protocol does not send ownership."
    )]
    Chmod(ChmodArgs),
}

#[derive(Debug, Args)]
struct EnrollArgs {
    /// The volume to give this client access to
    volume: VolumeName,
    /// The access of this client: ro to read, rw to read and write
    #[arg(long, value_parser = filer_ledger::parse_mode, default_value = "ro")]
    mode: Mode,
    /// The name under which to list this client (default: the hostname of
    /// this machine)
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
    /// The volume: its name, to find the filer in the ledger of the local
    /// lotusd, or a ticket from `lotusfs ticket`
    volume: Volume,
    /// The directory at which to mount the volume
    mountpoint: PathBuf,
}

#[derive(Debug, Args)]
struct PathArgs {
    /// The volume: its name, to find the filer in the ledger of the local
    /// lotusd, or a ticket from `lotusfs ticket`
    volume: Volume,
    /// The path inside the volume
    #[arg(default_value = "/")]
    path: String,
}

#[derive(Debug, Args)]
struct PutArgs {
    /// The volume: its name, to find the filer in the ledger of the local
    /// lotusd, or a ticket from `lotusfs ticket`
    volume: Volume,
    /// The path inside the volume to write to
    path: String,
    /// The local files to copy. If there are none, or the only one is `-`,
    /// copies standard input. With --from, the one local directory that the
    /// listed paths are relative to
    files: Vec<PathBuf>,
    /// Copy the local files listed in LIST (`-` for standard input) into
    /// the directory PATH
    #[arg(long, value_name = "LIST")]
    from: Option<PathBuf>,
    /// The list separates its paths with NUL, as `find -print0` writes them
    #[arg(short = '0', long, requires = "from")]
    null: bool,
    /// Remove from the directory PATH everything that the list does not name
    #[arg(long, requires = "from")]
    delete: bool,
    /// The number of local files to hash and write at the same time
    #[arg(short, long, default_value = "32")]
    jobs: NonZeroUsize,
}

#[derive(Debug, Args)]
struct MkdirArgs {
    /// The volume: its name, to find the filer in the ledger of the local
    /// lotusd, or a ticket from `lotusfs ticket`
    volume: Volume,
    /// The path inside the volume of the directory to make
    path: String,
    /// Also make missing parent directories, and accept a directory that
    /// exists
    #[arg(short, long)]
    parents: bool,
}

#[derive(Debug, Args)]
struct ChmodArgs {
    /// The volume: its name, to find the filer in the ledger of the local
    /// lotusd, or a ticket from `lotusfs ticket`
    volume: Volume,
    /// The permissions to set, in octal, for example 644 or 0755
    mode: Perms,
    /// The path inside the volume
    path: String,
}

/// The source from which `put` reads the data that it writes.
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
    Filer(#[from] filer_client::Error),
    #[error(transparent)]
    Ledger(#[from] filer_ledger::Error),
    #[error("encoding the ticket")]
    Ticket(#[source] TicketError),
    #[error("this machine's hostname makes no client name; pass --name")]
    NoClientName,
    #[error("{path} is a directory")]
    IsDir { path: String },
    #[error("the root of a volume cannot be removed")]
    RemoveRoot,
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
    #[error("{} is not a relative path a volume can hold", .0.display())]
    Unlistable(PathBuf),
    #[error("--from takes one local directory the listed paths are relative to, not several")]
    ManyBases,
    #[error("standard input (`-`) can only be put alone")]
    StdinAmongFiles,
    #[error("{} and {} would both be put at {to}", first.display(), second.display())]
    Collides {
        to: String,
        first: PathBuf,
        second: PathBuf,
    },
    #[error("putting {path}")]
    Listed {
        path: String,
        #[source]
        source: Box<Error>,
    },
    #[error("removing {path}")]
    Removing {
        path: String,
        #[source]
        source: filer_client::Error,
    },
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
    #[error("mounting is only built for Linux so far; the other commands work here")]
    MountUnsupported,
}

impl From<push::Error> for Error {
    fn from(error: push::Error) -> Self {
        match error {
            push::Error::Filer(e) => Error::Filer(e),
            push::Error::Read { local, source } => Error::Input {
                origin: Origin::File(local),
                source,
            },
            push::Error::Putting { path, source } => Error::Listed {
                path,
                source: Box::new(Error::from(*source)),
            },
            push::Error::Removing { path, source } => Error::Removing { path, source },
        }
    }
}

impl Error {
    /// The error that the filer sent if it refused the operation.
    pub fn errno(&self) -> Option<Errno> {
        match self {
            Error::Filer(e) => e.errno(),
            Error::IsDir { .. } => Some(Errno::IsDir),
            Error::Listed { source, .. } => source.errno(),
            Error::Removing { source, .. } => source.errno(),
            _ => None,
        }
    }

    /// Writes the failure to `out` in `format`. The text format writes the
    /// error and each cause on a separate line.
    pub fn report(&self, format: Format, out: &mut impl Write) -> io::Result<()> {
        match format {
            Format::Text => {
                writeln!(out, "Error: {self}")?;
                std::iter::successors(std::error::Error::source(self), |e| e.source())
                    .try_for_each(|cause| writeln!(out, "  caused by: {cause}"))
            }
            Format::Json => report::json(out, &Failure::new(self, self.errno())),
        }
    }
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

/// Runs the command in `cli`. It reads standard input from `stdin` and
/// prints to `out`. A mount stays until `shutdown` resolves.
pub async fn execute(
    cli: Cli,
    stdin: impl AsyncRead + Unpin,
    out: &mut impl Write,
    shutdown: impl Future<Output = ()>,
) -> Result<(), Error> {
    let device = device(&cli)?;
    let format = cli.format();
    let lotus_state_dir = cli.lotus_state_dir;
    let ledger = || Ledger::in_state_dir(lotus_state_dir.clone());
    let op = match cli.command {
        Command::Id => {
            let id = Identity {
                device: device.id().to_z32(),
            };
            return show(out, format, &id);
        }
        Command::Enroll(args) => {
            let enrolled = enroll(&ledger()?, device.id(), args).await?;
            return show(out, format, &enrolled);
        }
        Command::Ticket(args) => {
            let ticket = ledger()?.ticket(&args.volume).await?;
            let ticket = TicketFor {
                ticket: ticket.encode().map_err(Error::Ticket)?,
                volume: args.volume,
            };
            return show(out, format, &ticket);
        }
        Command::Op(op) => op,
    };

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
    let session = |volume: Volume| volume.session(endpoint.clone(), device.clone(), ledger);
    let done = async {
        match op {
            Op::Ls(args) => show(out, format, &ls(session(args.volume)?, &args.path).await?),
            Op::Cat(args) => cat(session(args.volume)?, &args.path, format, out).await,
            Op::Put(PutArgs {
                volume,
                path,
                files,
                from,
                null,
                delete,
                jobs,
            }) => {
                let session = session(volume)?;
                let stdin_named = |file: &PathBuf| file.as_path() == Path::new("-");
                match (from, files.as_slice()) {
                    (Some(_), [_, _, ..]) => Err(Error::ManyBases),
                    (Some(list), base) => {
                        let listed = Listed {
                            origin: Origin::new(Some(list)),
                            separator: if null { b'\0' } else { b'\n' },
                            base: base.first().cloned().unwrap_or_else(|| PathBuf::from(".")),
                        };
                        let plan = plan_listed(&listed, &path, stdin).await?;
                        let options = match delete {
                            true => push::Options::new(jobs).with_sweep(segments(&path)?),
                            false => push::Options::new(jobs),
                        };
                        push(session, plan, options, format, out).await
                    }
                    (None, []) => show(out, format, &put_stdin(session, &path, stdin).await?),
                    (None, [file]) if stdin_named(file) => {
                        show(out, format, &put_stdin(session, &path, stdin).await?)
                    }
                    (None, files) if files.iter().any(stdin_named) => Err(Error::StdinAmongFiles),
                    (None, files) => {
                        let plan = plan_files(&session, &path, files).await?;
                        push(session, plan, push::Options::new(jobs), format, out).await
                    }
                }
            }
            Op::Mkdir(args) => show(
                out,
                format,
                &mkdir(session(args.volume)?, &args.path, args.parents).await?,
            ),
            Op::Rm(args) => show(out, format, &rm(session(args.volume)?, &args.path).await?),
            Op::Rmdir(args) => show(
                out,
                format,
                &rmdir(session(args.volume)?, &args.path).await?,
            ),
            Op::Chmod(args) => show(
                out,
                format,
                &chmod(session(args.volume)?, &args.path, args.mode).await?,
            ),
            Op::Mount(args) => {
                mount(
                    session(args.volume)?,
                    args.mountpoint,
                    format,
                    out,
                    shutdown,
                )
                .await
            }
        }
    }
    .await;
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

/// Prints `report` to `out` in `format`.
fn show(out: &mut impl Write, format: Format, report: &impl Report) -> Result<(), Error> {
    report::emit(out, format, report).map_err(Error::Output)
}

async fn enroll(ledger: &Ledger, id: DeviceId, args: EnrollArgs) -> Result<Enrollment, Error> {
    let name = args
        .name
        .or_else(|| ClientName::of_host(""))
        .ok_or(Error::NoClientName)?;
    let enrolled = ledger.enroll(&args.volume, id, &name, args.mode).await?;
    Ok(Enrollment {
        volume: args.volume,
        enrolled,
    })
}

/// Returns `path` from the root of the volume: `/`, then its segments.
fn absolute(path: &str) -> String {
    let segments: Vec<_> = path.split('/').filter(|s| !s.is_empty()).collect();
    format!("/{}", segments.join("/"))
}

async fn ls(session: Session, path: &str) -> Result<Listing, Error> {
    let attr = session.walk(path).await?;
    let entries = match attr.kind {
        Kind::Dir => session
            .list(attr.node)
            .await?
            .iter()
            .map(|entry| Entry {
                name: entry.name.to_string(),
                node: (&entry.attr).into(),
            })
            .collect(),
        Kind::File | Kind::Symlink => vec![Entry {
            name: path.to_owned(),
            node: (&attr).into(),
        }],
    };
    Ok(Listing(entries))
}

async fn cat(
    session: Session,
    path: &str,
    format: Format,
    out: &mut impl Write,
) -> Result<(), Error> {
    let attr = session.walk(path).await?;
    if attr.kind == Kind::Dir {
        return Err(Error::IsDir {
            path: path.to_owned(),
        });
    }
    match format {
        Format::Text => copy_out(&session, attr.node, out).await,
        Format::Json => {
            let mut content = Vec::new();
            copy_out(&session, attr.node, &mut content).await?;
            let contents = Contents {
                path: absolute(path),
                node: (&attr).into(),
                content: content.into(),
            };
            report::json(out, &contents).map_err(Error::Output)
        }
    }
}

/// Copies the file `node` to `out`, until the end of the file.
async fn copy_out(session: &Session, node: NodeId, out: &mut impl Write) -> Result<(), Error> {
    let mut offset = 0;
    loop {
        let data = session
            .data(Request::Read(Read {
                node,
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

/// The file to write to. It is an entry of a directory, or a directory into
/// which a local file goes under its own name.
enum Target {
    Entry { parent: Attr, name: Name },
    Dir,
}

/// Splits `path` into its directory and its last segment. The last segment
/// is empty for the root.
fn split_last(path: &str) -> (&str, &str) {
    let trimmed = path.trim_end_matches('/');
    trimmed.rsplit_once('/').unwrap_or(("", trimmed))
}

/// Resolves `path` to the location where `put` writes.
async fn target(session: &Session, path: &str) -> Result<Target, Error> {
    let (parent, last) = split_last(path);
    let parent = session.walk(parent).await?;
    if last.is_empty() {
        return Ok(Target::Dir);
    }
    let name = Name::try_new(last).map_err(|_| filer_client::Error::Op(Errno::Invalid))?;
    let found = session
        .attr(Request::Lookup(Lookup {
            parent: parent.node,
            name: name.clone(),
        }))
        .await;
    match found {
        Ok(attr) if attr.kind == Kind::Dir => Ok(Target::Dir),
        Ok(_) => Ok(Target::Entry { parent, name }),
        Err(e) if e.errno() == Some(Errno::NotFound) => Ok(Target::Entry { parent, name }),
        Err(e) => Err(e.into()),
    }
}

/// Writes standard input to the file `path`.
async fn put_stdin(
    session: Session,
    path: &str,
    stdin: impl AsyncRead + Unpin,
) -> Result<At, Error> {
    let Target::Entry { parent, name } = target(&session, path).await? else {
        return Err(Error::IsDir {
            path: path.to_owned(),
        });
    };
    let attr = write_file(&session, parent.node, name, 0o644, stdin, &Origin::Stdin).await?;
    Ok(At {
        path: absolute(path),
        node: (&attr).into(),
    })
}

/// Writes `input`, read from `origin`, to `name` in `parent`. If the file
/// does not exist, it is created with `mode`. If it exists, it is truncated.
/// Returns the attributes of the file after the write.
async fn write_file(
    session: &Session,
    parent: NodeId,
    name: Name,
    mode: u32,
    input: impl AsyncRead + Unpin,
    origin: &Origin,
) -> Result<Attr, Error> {
    let node = session
        .attr(Request::Create(Create {
            parent,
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
        CopyError::Read(source) => Error::Input {
            origin: origin.clone(),
            source,
        },
        CopyError::Filer(e) => Error::Filer(e),
    })?;
    session.done(Request::Fsync(Fsync { node })).await?;
    Ok(session.attr(Request::GetAttr(GetAttr { node })).await?)
}

/// The source of the list for `put --from`, and the format of its entries.
struct Listed {
    origin: Origin,
    separator: u8,
    /// The local directory that the listed paths are relative to.
    base: PathBuf,
}

/// Splits `path`, a path inside the volume, into its names.
fn segments(path: &str) -> Result<Segments, Error> {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| Name::try_new(segment).map_err(|_| filer_client::Error::Op(Errno::Invalid)))
        .collect::<Result<_, _>>()
        .map_err(Error::Filer)
}

/// Reads the list and checks each path in it against the local
/// filesystem. It does not change the volume.
async fn plan_listed(
    listed: &Listed,
    dest: &str,
    stdin: impl AsyncRead + Unpin,
) -> Result<Plan, Error> {
    let read_err = |origin: &Origin| {
        let origin = origin.clone();
        move |source| Error::Input { origin, source }
    };
    let text = match &listed.origin {
        Origin::Stdin => {
            let mut text = Vec::new();
            let mut stdin = stdin;
            stdin
                .read_to_end(&mut text)
                .await
                .map_err(read_err(&listed.origin))?;
            text
        }
        Origin::File(list) => tokio::fs::read(list)
            .await
            .map_err(read_err(&listed.origin))?,
    };
    let dest = segments(dest)?;

    let mut plan = Plan::new(&dest);
    for entry in text
        .split(|b| *b == listed.separator)
        .filter(|e| !e.is_empty())
    {
        let entry = Path::new(OsStr::from_bytes(entry));
        let to = [dest.clone(), relative(entry)?].concat();
        let local = listed.base.join(entry);
        let meta = tokio::fs::metadata(&local)
            .await
            .map_err(read_err(&Origin::File(local.clone())))?;
        if meta.is_dir() {
            plan.add_dir(to);
        } else {
            plan.add_file(local, to, permissions(&meta));
        }
    }
    Ok(plan)
}

/// Checks each of `files` against the local filesystem, then sets the
/// destination of each file:
///  - If there is one file and `path` is not a directory, the file goes to
///    `path`.
///  - Otherwise, each file goes into the directory `path` under its own name.
///
/// The only query to the volume is the type of `path`.
async fn plan_files(session: &Session, path: &str, files: &[PathBuf]) -> Result<Plan, Error> {
    let mut found = Vec::new();
    for file in files {
        let read_err = |source| Error::Input {
            origin: Origin::File(file.clone()),
            source,
        };
        let meta = tokio::fs::metadata(file).await.map_err(read_err)?;
        if meta.is_dir() {
            return Err(read_err(io::ErrorKind::IsADirectory.into()));
        }
        let name = file
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| Name::try_new(name).ok())
            .ok_or_else(|| Error::Unnamed(file.clone()))?;
        found.push((file, name, meta));
    }

    let dest = segments(path)?;
    let into_dir = match files {
        [_] => matches!(target(session, path).await?, Target::Dir),
        _ => true,
    };
    let (dir, at) = match dest.split_last() {
        Some((name, dir)) if !into_dir => (dir.to_vec(), Some(name.clone())),
        _ => (dest.clone(), None),
    };
    let mut plan = Plan::new(&dir);
    for (file, name, meta) in found {
        let to = [dir.clone(), vec![at.clone().unwrap_or(name)]].concat();
        if let Some(taken) = plan.local(&to)
            && taken != file
        {
            return Err(Error::Collides {
                to: spelled(&to),
                first: taken.to_owned(),
                second: file.clone(),
            });
        }
        plan.add_file(file.clone(), to, permissions(&meta));
    }
    Ok(plan)
}

/// The permission bits of the local file that `meta` describes.
fn permissions(meta: &std::fs::Metadata) -> u32 {
    meta.permissions().mode() & 0o7777
}

/// Does `plan` on the volume of `session`, and prints each step when the
/// step is done.
async fn push(
    session: Session,
    plan: Plan,
    options: push::Options,
    format: Format,
    out: &mut impl Write,
) -> Result<(), Error> {
    let mut steps = pin!(push::push(&session, plan, options));
    while let Some(step) = steps.try_next().await? {
        let step = match step {
            push::Step::Removed { path } => Step::Removed(Removed {
                removed: spelled(&path),
            }),
            push::Step::Made { path, attr } => Step::Made(Made {
                path: spelled(&path),
                created: true,
                node: (&attr).into(),
            }),
            push::Step::File { path, action, attr } | push::Step::Link { path, action, attr } => {
                Step::File(Pushed {
                    path: spelled(&path),
                    action: match action {
                        push::Action::Wrote => Action::Wrote,
                        push::Action::Touched => Action::Touched,
                        push::Action::Kept => Action::Kept,
                    },
                    node: (&attr).into(),
                })
            }
        };
        show(out, format, &step)?;
    }
    Ok(())
}

/// Splits a listed path into its names, without `.`.
fn relative(entry: &Path) -> Result<Segments, Error> {
    let unlistable = || Error::Unlistable(entry.to_owned());
    entry
        .components()
        .filter(|component| *component != Component::CurDir)
        .map(|component| match component {
            Component::Normal(segment) => segment
                .to_str()
                .and_then(|segment| Name::try_new(segment).ok())
                .ok_or_else(unlistable),
            _ => Err(unlistable()),
        })
        .collect()
}

async fn mkdir(session: Session, path: &str, parents: bool) -> Result<Made, Error> {
    let names = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| Name::try_new(segment).map_err(|_| filer_client::Error::Op(Errno::Invalid)))
        .collect::<Result<Vec<_>, _>>()?;
    let made = |(attr, created): (Attr, bool)| Made {
        path: absolute(path),
        created,
        node: (&attr).into(),
    };
    let root = session.walk("").await?;
    let Some((last, leading)) = names.split_last() else {
        // The root always exists.
        return match parents {
            true => Ok(made((root, false))),
            false => Err(filer_client::Error::Op(Errno::Exists).into()),
        };
    };
    let mut at = root;
    if !parents {
        for name in leading {
            at = session.lookup(at.node, name).await?;
        }
        let attr = session
            .attr(Request::Mkdir(Mkdir {
                parent: at.node,
                name: last.clone(),
                mode: DIR_MODE,
            }))
            .await?;
        return Ok(made((attr, true)));
    }
    let mut created = false;
    for name in &names {
        (at, created) = session.ensure_dir(at.node, name, DIR_MODE).await?;
    }
    Ok(made((at, created)))
}

/// Returns the last segment of `path` as a name, and the directory that
/// contains it. Returns `None` for the root.
async fn entry(session: &Session, path: &str) -> Result<Option<(Attr, Name)>, Error> {
    let (parent, last) = split_last(path);
    if last.is_empty() {
        return Ok(None);
    }
    let name = Name::try_new(last).map_err(|_| filer_client::Error::Op(Errno::Invalid))?;
    Ok(Some((session.walk(parent).await?, name)))
}

async fn rm(session: Session, path: &str) -> Result<Removed, Error> {
    let is_dir = || Error::IsDir {
        path: path.to_owned(),
    };
    let (parent, name) = entry(&session, path).await?.ok_or_else(is_dir)?;
    session
        .done(Request::Unlink(Unlink {
            parent: parent.node,
            name,
        }))
        .await
        .map_err(|e| match e.errno() {
            Some(Errno::IsDir) => is_dir(),
            _ => Error::Filer(e),
        })?;
    Ok(Removed {
        removed: absolute(path),
    })
}

async fn rmdir(session: Session, path: &str) -> Result<Removed, Error> {
    let (parent, name) = entry(&session, path).await?.ok_or(Error::RemoveRoot)?;
    session
        .done(Request::Rmdir(Rmdir {
            parent: parent.node,
            name,
        }))
        .await?;
    Ok(Removed {
        removed: absolute(path),
    })
}

async fn chmod(session: Session, path: &str, mode: Perms) -> Result<At, Error> {
    let node = session.walk(path).await?.node;
    let attr = session
        .attr(Request::SetAttr(SetAttr {
            node,
            mode: Some(mode.bits()),
            size: None,
            atime: None,
            mtime: None,
        }))
        .await?;
    Ok(At {
        path: absolute(path),
        node: (&attr).into(),
    })
}

#[cfg(target_os = "linux")]
async fn mount(
    session: Session,
    mountpoint: PathBuf,
    format: Format,
    out: &mut impl Write,
    shutdown: impl Future<Output = ()>,
) -> Result<(), Error> {
    // Dial before the mount. Then a volume that cannot be found, or a filer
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
    match format {
        Format::Text => eprintln!("{volume} mounted at {} ({mode})", mountpoint.display()),
        Format::Json => report::json(out, &report::Mounted::new(&volume, &mountpoint, mode))
            .and_then(|()| out.flush())
            .map_err(Error::Output)?,
    }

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
async fn mount(
    _: Session,
    _: PathBuf,
    _: Format,
    _: &mut impl Write,
    _: impl Future<Output = ()>,
) -> Result<(), Error> {
    Err(Error::MountUnsupported)
}
