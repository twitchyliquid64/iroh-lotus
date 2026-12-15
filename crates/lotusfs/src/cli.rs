//! The `lotusfs` command: its arguments, and the actions of each subcommand.
//!
//! This code is in the library and not in the binary, so a test can run the
//! command as a user does, in the test process. [`execute`] does all that
//! `main` does, except to read the arguments, set up logging and listen for
//! signals.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fmt,
    future::Future,
    io::{self, Write},
    num::NonZeroUsize,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
    pin::pin,
};

use clap::{Args, Parser, Subcommand};
use filer_client::{CopyError, Relay, Session, TicketError, key};
use filer_ledger::{ClientName, Ledger, Volume};
use filer_proto::{
    Mode, VolumeName,
    fs::{
        Attr, Create, DirEntry, Errno, Fsync, GetAttr, Kind, Lookup, MAX_IO_LEN, Mkdir, Name,
        NodeId, Read, Request, Rmdir, SetAttr, Time, Unlink,
    },
    push::{Digest, MAX_OFFERS, Offer, Put, Verdict},
};
use futures::{StreamExt, TryStreamExt, future::BoxFuture, stream};
use iroh::{Endpoint, SecretKey, endpoint::presets, tls::CaTlsConfig};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::mpsc,
};

use crate::report::{
    self, Action, At, Contents, Enrollment, Entry, Failure, Format, Identity, Listing, Made, Perms,
    Pushed, Removed, Report, Step, TicketFor,
};

/// The default directory for the client key, in the state directory of the user.
const STATE_DIR_NAME: &str = "iroh-lotus-fs";

/// The file that contains the endpoint key of the client, in its state directory.
const SECRET_FILENAME: &str = "client-secret";

#[derive(Debug, Parser)]
#[command(name = "lotusfs", version = version::VERSION, long_version = version::LONG_VERSION)]
#[command(about = "Mounts and reads volumes served by an iroh-lotus filer")]
pub struct Cli {
    #[command(subcommand)]
    command: Command,

    /// The directory for the endpoint key of the client (default:
    /// iroh-lotus-fs in the state directory of the user, or in the local data
    /// directory if the platform has no state directory)
    #[arg(long, env = "LOTUS_FS_STATE_DIR", global = true)]
    state_dir: Option<PathBuf>,

    /// The relays that the iroh endpoint uses: `none` (direct connections
    /// only), `n0` (the n0 public relay network), or the http(s) URL of your
    /// own relay server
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
    /// Prints the endpoint id of this client. Creates its key if necessary
    #[command(
        long_about = "Prints this client's endpoint id, creating its key if need be.\n\n\
        The id is all a filer knows a client by: an operator lists it under \
        the volume's `allowed_clients` in the ledger, with the mode it may \
        have."
    )]
    Id,
    /// Gives this client access to a volume, in the ledger of the local lotusd
    #[command(
        long_about = "Allows this client on a volume, in the ledger of the lotusd beside it.\n\n\
        Lists this client's endpoint id under the volume's `allowed_clients`, \
        as an operator would, under --name. A client listed already keeps its \
        names and is given --mode under each. The filer sees the change once \
        the ledger reaches its node, which may take a moment."
    )]
    Enroll(EnrollArgs),
    /// Prints a ticket for a volume, for a client that has no local lotusd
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

/// The commands that connect to a volume, and thus to its filer.
#[derive(Debug, Subcommand)]
enum Op {
    /// Mounts a volume at a directory, in the foreground
    Mount(MountArgs),
    /// Lists a directory of a volume, or describes a file
    Ls(PathArgs),
    /// Writes a file of a volume to standard output
    #[command(long_about = "Writes a file of a volume to standard output.\n\n\
        With --json, the file is described and its contents carried in one \
        JSON object: as text where they are UTF-8 (`encoding: utf8`), base64 \
        otherwise (`encoding: base64`), read whole before anything is printed.")]
    Cat(PathArgs),
    /// Writes standard input, or local files, to files of a volume
    #[command(
        long_about = "Writes standard input, or local files, to files of a volume.\n\n\
        Standard input is written to PATH: created where it is missing and \
        truncated where it is not, as a shell's `>` would. A write cut off \
        part way leaves the file holding what arrived.\n\n\
        Local files are put as a list is with --from, below: one given alone \
        goes to PATH, or into it under its own name where PATH is a \
        directory, as `cp` would; several go into the directory PATH under \
        their own names. A local directory is refused, never copied whole, \
        and so are two files of one name.\n\n\
        With --from, PATH is a directory and the local files are the ones a \
        list names, one path per line (NUL-separated with -0), relative to \
        FILE (default: the current directory), as rsync's --files-from reads \
        it: `find . -type f | lotusfs put --from - VOLUME DIR`. Each goes to \
        the same path under PATH, directories along the way made as `mkdir \
        -p` would. Each file is hashed and offered to the filer, and only \
        one the filer does not already hold is sent, written beside its \
        destination and moved over it once whole, so one cut off leaves \
        what was there; one it holds has its mode and modification time set \
        where they differ. --jobs files are hashed, and written, at once, \
        over one connection. A listed directory is made, never copied \
        whole. Every listed path is checked before the volume is touched; \
        the first failure stops the rest. Each file written and directory \
        made is printed as it is; under --json every file is, as a line of \
        JSON each, with `action` saying what was done: `wrote`, `touched` \
        or `kept`.\n\n\
        With --delete, the directory PATH is left holding the list and \
        nothing else: a file, symlink or directory under it that the list \
        does not name is removed, a directory with all it holds, before \
        anything is written. So is what stands where the list needs a \
        different kind of node. An empty list empties PATH. Each removal is \
        printed as `removed PATH`; under --json, as a line `{\"removed\": \
        PATH}`."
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
    /// Removes an empty directory of a volume
    Rmdir(PathArgs),
    /// Changes the permissions of a file or directory of a volume
    #[command(
        long_about = "Changes the permissions of a file or directory of a volume.\n\n\
        The mode is octal, as `chmod 644` takes it; ownership does not travel, \
        so there is no chown."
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

    /// Returns the failure as a failure to put `path` in a batch.
    fn at(self, path: String) -> Self {
        Error::Listed {
            path,
            source: Box::new(self),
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

/// The key in the state directory of `cli`. It is created there on first use.
async fn secret_key(cli: &Cli) -> Result<SecretKey, Error> {
    let state_dir = cli
        .state_dir
        .clone()
        .or_else(|| dirs::state_dir().map(|dir| dir.join(STATE_DIR_NAME)))
        .or_else(|| dirs::data_local_dir().map(|dir| dir.join(STATE_DIR_NAME)))
        .ok_or(Error::NoStateDir)?;
    Ok(key::load_or_create(&state_dir.join(SECRET_FILENAME)).await?)
}

/// The endpoint from which the command dials. The key in the state directory
/// of `cli` identifies it. The key is created there on first use.
pub async fn endpoint(cli: &Cli) -> Result<Endpoint, Error> {
    bind(&cli.relay, secret_key(cli).await?).await
}

async fn bind(relay: &Relay, secret: SecretKey) -> Result<Endpoint, Error> {
    Endpoint::builder(presets::Minimal)
        .ca_tls_config(CaTlsConfig::system())
        .relay_mode(relay.mode())
        .secret_key(secret)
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
    // Only an op binds an endpoint. If this command binds an endpoint with
    // the key of a running client, the new endpoint takes the traffic of
    // that client.
    let secret = secret_key(&cli).await?;
    let format = cli.format();
    let lotus_state_dir = cli.lotus_state_dir;
    let ledger = || Ledger::in_state_dir(lotus_state_dir.clone());
    let op = match cli.command {
        Command::Id => {
            let id = Identity {
                endpoint_id: secret.public().to_z32(),
            };
            return show(out, format, &id);
        }
        Command::Enroll(args) => {
            let enrolled = enroll(&ledger()?, secret.public(), args).await?;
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

    let endpoint = bind(&cli.relay, secret).await?;
    let session = |volume: Volume| volume.session(endpoint.clone(), ledger);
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
                        let sweep = delete.then(|| segments(&path)).transpose()?;
                        push(session, plan, sweep, jobs, format, out).await
                    }
                    (None, []) => show(out, format, &put_stdin(session, &path, stdin).await?),
                    (None, [file]) if stdin_named(file) => {
                        show(out, format, &put_stdin(session, &path, stdin).await?)
                    }
                    (None, files) if files.iter().any(stdin_named) => Err(Error::StdinAmongFiles),
                    (None, files) => {
                        let plan = plan_files(&session, &path, files).await?;
                        push(session, plan, None, jobs, format, out).await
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
    endpoint.close().await;
    done
}

/// Prints `report` to `out` in `format`.
fn show(out: &mut impl Write, format: Format, report: &impl Report) -> Result<(), Error> {
    report::emit(out, format, report).map_err(Error::Output)
}

async fn enroll(
    ledger: &Ledger,
    id: iroh::EndpointId,
    args: EnrollArgs,
) -> Result<Enrollment, Error> {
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

/// A path inside the volume, as the names from the root to it.
type Segments = Vec<Name>;

fn spelled(segments: &[Name]) -> String {
    absolute(
        &segments
            .iter()
            .map(Name::as_ref)
            .collect::<Vec<&str>>()
            .join("/"),
    )
}

/// One local file that `put` writes, and its destination.
struct Upload {
    local: PathBuf,
    to: Segments,
    mode: u32,
}

/// The plan that `put` makes from its local files: the directories that
/// must exist, and the files to write into them.
struct Plan {
    /// Each directory that a file goes into, and each listed directory, with
    /// all their parent directories. A parent sorts before its contents. The
    /// root is not included, because it always exists.
    dirs: BTreeSet<Segments>,
    /// Keyed by destination, so a file that is listed two times is written once.
    files: BTreeMap<Segments, Upload>,
}

impl Plan {
    /// A plan that puts files into the directory `dir`.
    fn new(dir: &[Name]) -> Self {
        Self {
            dirs: leading(dir)
                .chain((!dir.is_empty()).then(|| dir.to_vec()))
                .collect(),
            files: BTreeMap::new(),
        }
    }

    /// Adds the local file `local`, with the metadata `meta`, to the plan, to
    /// put at `to`.
    fn file(&mut self, local: PathBuf, to: Segments, meta: &std::fs::Metadata) {
        self.dirs.extend(leading(&to));
        let mode = meta.permissions().mode() & 0o7777;
        self.files.insert(to.clone(), Upload { local, to, mode });
    }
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
            plan.dirs.extend(leading(&to));
            if !to.is_empty() {
                plan.dirs.insert(to);
            }
        } else {
            plan.file(local, to, &meta);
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
        if let Some(taken) = plan.files.get(&to)
            && taken.local != *file
        {
            return Err(Error::Collides {
                to: spelled(&to),
                first: taken.local.clone(),
                second: file.clone(),
            });
        }
        plan.file(file.clone(), to, &meta);
    }
    Ok(plan)
}

/// The parent directories of `segments`, without the root.
fn leading(segments: &[Name]) -> impl Iterator<Item = Segments> + '_ {
    (1..segments.len()).map(|len| segments[..len].to_vec())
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

/// The maximum number of batches of offers that are sent and not yet answered.
const OFFERS_IN_FLIGHT: usize = 4;

/// Does `plan`:
///  1. Removes from the directory `sweep`, if there is one, each node that
///     the plan does not put there.
///  2. Makes the directories that the plan needs.
///  3. Offers the files to the filer by digest.
///  4. Writes the files that the filer does not have.
///
/// It prints each step when the step is done.
async fn push(
    session: Session,
    plan: Plan,
    sweep: Option<Segments>,
    jobs: NonZeroUsize,
    format: Format,
    out: &mut impl Write,
) -> Result<(), Error> {
    // Check before any change, so a filer that does not support offers is not
    // changed.
    session.require(1).await?;
    if let Some(dir) = sweep {
        sweep_dir(&session, &plan, dir, jobs, format, out).await?;
    }
    let Plan { dirs, files } = plan;
    let nodes = make_dirs(&session, dirs, jobs, format, out).await?;

    let (session, nodes) = (&session, &nodes);
    let steps = stream::iter(files.into_values())
        .map(hash)
        .buffer_unordered(jobs.get())
        .ready_chunks(MAX_OFFERS as usize)
        .map(|batch| offer(session, nodes, batch))
        .buffer_unordered(OFFERS_IN_FLIGHT)
        .map_ok(|verdicts| stream::iter(verdicts.into_iter().map(Ok)))
        .try_flatten()
        .map_ok(|(hashed, verdict)| settle(session, nodes, hashed, verdict))
        .try_buffer_unordered(jobs.get());
    // The first failure stops all other steps, also the steps in progress.
    // A put that is stopped leaves the old file as it was.
    let mut steps = pin!(steps);
    while let Some(step) = steps.try_next().await? {
        show(out, format, &Step::File(step))?;
    }
    Ok(())
}

/// Removes from the directory `dest` each node that `plan` does not put
/// there, and each node of a different kind than the plan needs at its
/// path. It does nothing if `dest` does not exist.
async fn sweep_dir(
    session: &Session,
    plan: &Plan,
    dest: Segments,
    jobs: NonZeroUsize,
    format: Format,
    out: &mut impl Write,
) -> Result<(), Error> {
    let Some(dir) = existing_dir(session, &dest).await? else {
        return Ok(());
    };
    let (removed, mut reports) = mpsc::unbounded_channel();
    let sweeper = Sweeper {
        session,
        plan,
        jobs,
        removed,
    };
    // The sweeper is dropped when the sweep ends, which ends the reports.
    let swept = async move { sweeper.dir(dir, dest).await };
    let printed = async {
        while let Some(removed) = reports.recv().await {
            show(out, format, &Step::Removed(removed))?;
        }
        Ok(())
    };
    let (swept, printed) = tokio::join!(swept, printed);
    swept.and(printed)
}

/// The node of the directory at `path`. Returns `None` if nothing is there,
/// or if the node there is not a directory.
async fn existing_dir(session: &Session, path: &[Name]) -> Result<Option<NodeId>, Error> {
    let mut at = session.walk("").await?;
    for name in path {
        at = match lookup(session, at.node, name).await {
            Err(Error::Filer(e)) if e.errno() == Some(Errno::NotFound) => return Ok(None),
            found => found?,
        };
    }
    Ok((at.kind == Kind::Dir).then_some(at.node))
}

/// Removes from a volume the nodes that a plan does not put there.
struct Sweeper<'a> {
    session: &'a Session,
    plan: &'a Plan,
    jobs: NonZeroUsize,
    /// Gets each node when it is removed.
    removed: mpsc::UnboundedSender<Removed>,
}

impl Sweeper<'_> {
    /// Sweeps the entries of the directory `dir`, which is at `at`, with
    /// `jobs` entries at the same time.
    fn dir(&self, dir: NodeId, at: Segments) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            let entries = self
                .session
                .list(dir)
                .await
                .map_err(|source| Error::Removing {
                    path: spelled(&at),
                    source,
                })?;
            stream::iter(entries)
                .map(|entry| self.entry(dir, entry, &at))
                .buffer_unordered(self.jobs.get())
                .try_collect()
                .await
        })
    }

    /// Sweeps one entry of the directory `parent`, which is at `at`. It
    /// keeps a node that the plan puts there, and sweeps the contents of a
    /// directory that it keeps. It removes all other nodes. It empties a
    /// directory before it removes the directory.
    async fn entry(&self, parent: NodeId, entry: DirEntry, at: &[Name]) -> Result<(), Error> {
        let DirEntry { name, attr } = entry;
        let to = [at, std::slice::from_ref(&name)].concat();
        let request = match attr.kind {
            Kind::Dir if self.plan.dirs.contains(&to) => return self.dir(attr.node, to).await,
            Kind::Dir => {
                self.dir(attr.node, to.clone()).await?;
                Request::Rmdir(Rmdir { parent, name })
            }
            Kind::File | Kind::Symlink if self.plan.files.contains_key(&to) => return Ok(()),
            Kind::File | Kind::Symlink => Request::Unlink(Unlink { parent, name }),
        };
        let path = spelled(&to);
        match self.session.done(request).await {
            Ok(()) => {
                // This fails only if the printer already stopped on its own failure.
                let _ = self.removed.send(Removed { removed: path });
                Ok(())
            }
            // Another client removed the node first.
            Err(e) if e.errno() == Some(Errno::NotFound) => Ok(()),
            Err(source) => Err(Error::Removing { path, source }),
        }
    }
}

/// Makes each missing directory in `dirs`, one level at a time, with `jobs`
/// directories at the same time in each level. Returns the node of each
/// directory.
async fn make_dirs(
    session: &Session,
    dirs: BTreeSet<Segments>,
    jobs: NonZeroUsize,
    format: Format,
    out: &mut impl Write,
) -> Result<BTreeMap<Segments, NodeId>, Error> {
    let root = session.walk("").await?;
    let mut nodes = BTreeMap::from([(Segments::new(), root.node)]);
    let mut levels: BTreeMap<usize, Vec<Segments>> = BTreeMap::new();
    dirs.into_iter()
        .for_each(|dir| levels.entry(dir.len()).or_default().push(dir));
    for level in levels.into_values() {
        let made: Vec<(Segments, Attr, bool)> = stream::iter(level)
            .map(|dir| {
                let (name, leading) = dir.split_last().expect("the root is never planned");
                let parent = nodes[leading];
                let name = name.clone();
                async move {
                    let (attr, created) = ensure_dir(session, parent, &name)
                        .await
                        .map_err(|e| e.at(spelled(&dir)))?;
                    Ok::<_, Error>((dir, attr, created))
                }
            })
            .buffer_unordered(jobs.get())
            .try_collect()
            .await?;
        for (dir, attr, created) in made {
            if created {
                let made = Made {
                    path: spelled(&dir),
                    created,
                    node: (&attr).into(),
                };
                show(out, format, &Step::Made(made))?;
            }
            nodes.insert(dir, attr.node);
        }
    }
    Ok(nodes)
}

/// A file of the list, after it was read and hashed.
struct Hashed {
    upload: Upload,
    size: u64,
    mtime: Time,
    digest: Digest,
}

/// Reads all of the file that `upload` names, to get its digest.
async fn hash(upload: Upload) -> Result<Hashed, Error> {
    let local = upload.local.clone();
    let read_err = |source| Error::Input {
        origin: Origin::File(local.clone()),
        source,
    };
    let hashed = tokio::task::spawn_blocking({
        let local = upload.local.clone();
        move || {
            let mut file = std::fs::File::open(&local)?;
            let meta = file.metadata()?;
            let digest = blake3::Hasher::new().update_reader(&mut file)?.finalize();
            io::Result::Ok((meta, digest))
        }
    })
    .await
    .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()));
    let (meta, digest) = hashed.map_err(read_err)?;
    Ok(Hashed {
        size: meta.len(),
        mtime: Time {
            secs: meta.mtime(),
            nanos: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
        },
        digest: digest.into(),
        upload,
    })
}

/// Offers a batch of hashed files. Pairs each file with the verdict of the
/// filer about the file at its destination.
async fn offer(
    session: &Session,
    nodes: &BTreeMap<Segments, NodeId>,
    batch: Vec<Result<Hashed, Error>>,
) -> Result<Vec<(Hashed, Verdict)>, Error> {
    let batch = batch.into_iter().collect::<Result<Vec<_>, _>>()?;
    let offers = batch
        .iter()
        .map(|hashed| {
            let (parent, name) = destination(nodes, &hashed.upload);
            Offer {
                parent,
                name,
                size: hashed.size,
                digest: hashed.digest,
            }
        })
        .collect();
    let verdicts = session.offers(offers).await?;
    Ok(batch.into_iter().zip(verdicts).collect())
}

/// The directory into which a file of the list goes, and its name there.
fn destination(nodes: &BTreeMap<Segments, NodeId>, upload: &Upload) -> (NodeId, Name) {
    let (name, leading) = upload.to.split_last().expect("a file is never the root");
    (nodes[leading], name.clone())
}

/// Makes the file of `hashed` on the volume the same as the local file. It
/// does only the work that `verdict` makes necessary.
async fn settle(
    session: &Session,
    nodes: &BTreeMap<Segments, NodeId>,
    hashed: Hashed,
    verdict: Verdict,
) -> Result<Pushed, Error> {
    let path = spelled(&hashed.upload.to);
    let mode = hashed.upload.mode;
    let settled = async {
        match verdict {
            Verdict::Same(attr) if attr.mode & 0o7777 == mode && attr.mtime == hashed.mtime => {
                Ok((Action::Kept, attr))
            }
            Verdict::Same(attr) => session
                .attr(Request::SetAttr(SetAttr {
                    node: attr.node,
                    mode: Some(mode),
                    size: None,
                    atime: None,
                    mtime: Some(hashed.mtime),
                }))
                .await
                .map(|attr| (Action::Touched, attr))
                .map_err(Error::Filer),
            Verdict::Differs(_) | Verdict::Missing(_) => {
                let (parent, name) = destination(nodes, &hashed.upload);
                let put = Put {
                    parent,
                    name,
                    size: hashed.size,
                    mode,
                    mtime: hashed.mtime,
                };
                let local = &hashed.upload.local;
                session
                    .put(put, async || tokio::fs::File::open(local).await)
                    .await
                    .map(|attr| (Action::Wrote, attr))
                    .map_err(|e| match e {
                        CopyError::Read(source) => Error::Input {
                            origin: Origin::File(local.clone()),
                            source,
                        },
                        CopyError::Filer(e) => Error::Filer(e),
                    })
            }
            Verdict::Refused(errno) => Err(Error::Filer(filer_client::Error::Op(errno))),
        }
    };
    let (action, attr) = settled.await.map_err(|e| e.at(path.clone()))?;
    Ok(Pushed {
        path,
        action,
        node: (&attr).into(),
    })
}

/// The permissions of a directory that `mkdir` makes. These are the
/// permissions that `mkdir` gives with the usual umask.
const DIR_MODE: u32 = 0o755;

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
            at = lookup(&session, at.node, name).await?;
        }
        let attr = session.attr(make_dir(at.node, last.clone())).await?;
        return Ok(made((attr, true)));
    }
    let mut created = false;
    for name in &names {
        (at, created) = ensure_dir(&session, at.node, name).await?;
    }
    Ok(made((at, created)))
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

/// Returns the directory `name` in `parent`, and whether this call made it.
/// Makes the directory if it is missing.
async fn ensure_dir(session: &Session, parent: NodeId, name: &Name) -> Result<(Attr, bool), Error> {
    let (found, created) = match lookup(session, parent, name).await {
        Err(Error::Filer(e)) if e.errno() == Some(Errno::NotFound) => {
            match session.attr(make_dir(parent, name.clone())).await {
                // Another client made the directory after the lookup.
                Err(e) if e.errno() == Some(Errno::Exists) => {
                    (lookup(session, parent, name).await?, false)
                }
                made => (made?, true),
            }
        }
        found => (found?, false),
    };
    match found.kind {
        Kind::Dir => Ok((found, created)),
        Kind::File | Kind::Symlink => Err(filer_client::Error::Op(Errno::NotDir).into()),
    }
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
