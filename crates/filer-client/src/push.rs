//! Makes a directory of a volume hold a set of local files, as rsync does.
//!
//! A [`Plan`] names the local files and their destinations. [`push`] does
//! the plan over one [`Session`]:
//!  1. With [`Options::with_sweep`], it removes from one directory each node
//!     that the plan does not put there.
//!  2. It makes the directories that the plan needs, one level at a time.
//!  3. It makes the symlinks of the plan.
//!  4. It hashes the files and offers them to the filer by digest.
//!  5. It writes the files that the filer does not have. If the filer has
//!     the contents, it sets only the mode and modification time, and only
//!     if they are different.
//!
//! [`Options::with_sweep`] is the `--delete` of `lotusfs put`. A plan can
//! also contain symlinks and directory modes. No `lotusfs` command makes a
//! plan with these. `filerd` does, for the copy to a replica.
//!
//! The push reads the local files through a [`Source`]. The default source
//! opens each path as it is given. `filerd` gives the directory of its
//! volume as the source, so that the push reads below the root of the
//! volume.
//!
//! The steps are a stream. The work goes on only while the stream is
//! polled. To stop the work, drop the stream. A put that is stopped leaves
//! the old file as it was.
//!
//! The futures of the push are boxed, and they borrow nothing across a put.
//! Thus the push is `Send`, and a caller can spawn it. For the same reason,
//! [`Session::put`] takes a plain closure, not an `AsyncFn`.

use std::{
    collections::BTreeMap,
    fmt, io,
    num::NonZeroUsize,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
    task::Poll,
};

use filer_proto::{
    fs::{
        Attr, DirEntry, Errno, Kind, Name, NodeId, ReadLink, Request, Rmdir, SetAttr, Symlink,
        Time, Unlink,
    },
    push::{Digest, MAX_OFFERS, Offer, Put, Verdict},
};
use futures::{FutureExt, Stream, StreamExt, TryStreamExt, future::BoxFuture, stream};
use tokio::sync::mpsc;

use crate::{CopyError, Session, session};

/// A path inside a volume, as the names from the root to it.
pub type Segments = Vec<Name>;

/// The permissions of a directory that a push makes. These are the
/// permissions that `mkdir` gives with the usual umask.
pub const DIR_MODE: u32 = 0o755;

/// The maximum number of batches of offers that are sent and not yet answered.
const OFFERS_IN_FLIGHT: usize = 4;

/// Returns `segments` as text: `/`, then the names with `/` between them.
pub fn spelled(segments: &[Name]) -> String {
    let names: Vec<&str> = segments.iter().map(Name::as_str).collect();
    format!("/{}", names.join("/"))
}

/// The parent directories of `segments`, without the root.
fn leading(segments: &[Name]) -> impl Iterator<Item = Segments> + '_ {
    (1..segments.len()).map(|len| segments[..len].to_vec())
}

/// One local file that a push writes, and its destination.
#[derive(Debug, Clone)]
struct Upload {
    local: PathBuf,
    to: Segments,
    mode: u32,
}

/// The directories that must exist on a volume, and the local files to
/// write into them.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// Each directory that a file goes into, and each added directory, with
    /// all their parent directories. A parent sorts before its contents. The
    /// root is not included, because it always exists. A directory with a
    /// mode gets those permission bits. A directory without a mode keeps the
    /// bits that it has, or gets [`DIR_MODE`] when the push makes it.
    dirs: BTreeMap<Segments, Option<u32>>,
    /// Keyed by destination, so a file that is added two times is written once.
    files: BTreeMap<Segments, Upload>,
    /// The target of each symlink.
    links: BTreeMap<Segments, String>,
}

impl Plan {
    /// A plan that needs the directory `dir`.
    pub fn new(dir: &[Name]) -> Self {
        let mut plan = Self::default();
        plan.add_dir(dir.to_vec());
        plan
    }

    /// Adds the directory `to`, and its parents, to the plan.
    pub fn add_dir(&mut self, to: Segments) {
        self.add_parents(&to);
        if !to.is_empty() {
            self.dirs.entry(to).or_default();
        }
    }

    /// Adds the directory `to`, and its parents, to the plan. The directory
    /// gets the permission bits `mode`. The mode of the root never changes.
    pub fn add_dir_with_mode(&mut self, to: Segments, mode: u32) {
        self.add_parents(&to);
        if !to.is_empty() {
            self.dirs.insert(to, Some(mode));
        }
    }

    /// Adds a symlink at `to` that points to `target`. The push replaces a
    /// file or a symlink that is at `to`.
    pub fn add_symlink(&mut self, to: Segments, target: String) {
        self.add_parents(&to);
        self.links.insert(to, target);
    }

    fn add_parents(&mut self, to: &[Name]) {
        leading(to).for_each(|dir| {
            self.dirs.entry(dir).or_default();
        });
    }

    /// Returns true if the plan puts a file or a symlink at `to`.
    fn holds(&self, to: &[Name]) -> bool {
        self.files.contains_key(to) || self.links.contains_key(to)
    }

    /// Adds the local file `local` to the plan, to put at `to` with the
    /// permission bits `mode`. It replaces a file that was added at `to`.
    pub fn add_file(&mut self, local: PathBuf, to: Segments, mode: u32) {
        self.add_parents(&to);
        self.files.insert(to.clone(), Upload { local, to, mode });
    }

    /// The local file that the plan puts at `to`.
    pub fn local(&self, to: &[Name]) -> Option<&Path> {
        self.files.get(to).map(|upload| upload.local.as_path())
    }
}

/// The size, modification time and contents of a local file, at one read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Described {
    pub size: u64,
    pub mtime: Time,
    pub digest: Digest,
}

/// Where a push reads the local files of its plan. The calls block.
pub trait Source: fmt::Debug + Send + Sync {
    /// Opens the local file `local` to read it.
    fn open(&self, local: &Path) -> io::Result<std::fs::File>;

    /// Describes the local file `local`. The default reads all of the file.
    /// A source that already knows the digest can return it without a read.
    fn describe(&self, local: &Path) -> io::Result<Described> {
        let mut file = self.open(local)?;
        let meta = file.metadata()?;
        let digest = blake3::Hasher::new().update_reader(&mut file)?.finalize();
        Ok(Described {
            size: meta.len(),
            mtime: Time {
                secs: meta.mtime(),
                nanos: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
            },
            digest: digest.into(),
        })
    }
}

/// The source that opens each path as it is given, relative to the current
/// directory.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ambient;

impl Source for Ambient {
    fn open(&self, local: &Path) -> io::Result<std::fs::File> {
        std::fs::File::open(local)
    }
}

/// How a push does its plan.
#[derive(Debug, Clone)]
pub struct Options {
    jobs: NonZeroUsize,
    sweep: Option<Segments>,
    source: Arc<dyn Source>,
}

impl Options {
    /// Hashes `jobs` files at the same time, and writes `jobs` files at
    /// the same time.
    pub fn new(jobs: NonZeroUsize) -> Self {
        Self {
            jobs,
            sweep: None,
            source: Arc::new(Ambient),
        }
    }

    /// Removes from the directory `dir` each node that the plan does not
    /// put there, and each node of a different kind than the plan needs at
    /// its path, before the push writes anything. A directory is emptied
    /// before it is removed.
    ///
    /// The sweep is a walk by the client with the operations `ReadDir`,
    /// `Unlink` and `Rmdir`. Thus it does not need a protocol revision.
    pub fn with_sweep(mut self, dir: Segments) -> Self {
        self.sweep = Some(dir);
        self
    }

    /// Reads the local files of the plan through `source`.
    pub fn with_source(mut self, source: Arc<dyn Source>) -> Self {
        self.source = source;
        self
    }
}

/// The action that a push did on a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Sent the file. The filer had different contents, or no file.
    Wrote,
    /// Set the mode and modification time. The filer already had the contents.
    Touched,
    /// No action. The filer already had the file as it is.
    Kept,
}

/// One completed step of a push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The sweep removed the node at `path`.
    Removed { path: Segments },
    /// The push made the directory at `path`. A directory that was already
    /// there is not a step.
    Made { path: Segments, attr: Attr },
    /// The symlink at `path` is as the plan wants it. The action is never
    /// [`Action::Touched`].
    Link {
        path: Segments,
        action: Action,
        attr: Attr,
    },
    /// The file at `path` is as the plan wants it.
    File {
        path: Segments,
        action: Action,
        attr: Attr,
    },
}

/// The reason why a push stopped.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Filer(#[from] session::Error),
    #[error("reading {}", local.display())]
    Read {
        local: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("putting {path}")]
    Putting {
        path: String,
        #[source]
        source: Box<Error>,
    },
    #[error("removing {path}")]
    Removing {
        path: String,
        #[source]
        source: session::Error,
    },
}

impl Error {
    /// The failure that the filer reported, if it refused an operation.
    pub fn errno(&self) -> Option<Errno> {
        match self {
            Error::Filer(e) | Error::Removing { source: e, .. } => e.errno(),
            Error::Putting { source, .. } => source.errno(),
            Error::Read { .. } => None,
        }
    }

    /// Returns the failure as a failure to put `path`.
    fn at(self, path: String) -> Self {
        Error::Putting {
            path,
            source: Box::new(self),
        }
    }
}

/// Does `plan` on the volume of `session`. See the [module](self).
///
/// The stream gives each step when the step is done. The files are given in
/// the order in which they finish. The first failure is the last item: it
/// stops all other work, also the puts in progress.
pub fn push(
    session: &Session,
    plan: Plan,
    options: Options,
) -> impl Stream<Item = Result<Step, Error>> + '_ {
    let (steps, mut done) = mpsc::unbounded_channel();
    // The type makes the work `Send` here, and not where a caller spawns it.
    let work: BoxFuture<'_, Result<(), Error>> = Box::pin(drive(session, plan, options, steps));
    let mut work = Some(work);
    let mut failure = None;
    stream::poll_fn(move |cx| {
        if let Some(running) = work.as_mut()
            && let Poll::Ready(result) = running.as_mut().poll(cx)
        {
            failure = result.err();
            // This drops the sender, so the steps end after the last one.
            work = None;
        }
        match done.poll_recv(cx) {
            Poll::Ready(Some(step)) => Poll::Ready(Some(Ok(step))),
            Poll::Ready(None) => Poll::Ready(failure.take().map(Err)),
            Poll::Pending => Poll::Pending,
        }
    })
}

/// Where the work of a push reports its steps.
#[derive(Debug, Clone)]
struct Steps(mpsc::UnboundedSender<Step>);

impl Steps {
    fn tell(&self, step: Step) {
        // The stream of the push owns the receiver and this work, so the
        // receiver is there while the work runs.
        let _ = self.0.send(step);
    }
}

async fn drive(
    session: &Session,
    plan: Plan,
    options: Options,
    steps: mpsc::UnboundedSender<Step>,
) -> Result<(), Error> {
    let steps = Steps(steps);
    let jobs = options.jobs.get();
    // Check before any change, so a filer that does not support offers is not
    // changed.
    if let Some(dest) = options.sweep
        && let Some(dir) = existing_dir(session, &dest).await?
    {
        let sweeper = Sweeper {
            session,
            plan: &plan,
            jobs,
            steps: &steps,
        };
        sweeper.dir(dir, dest).await?;
    }
    let Plan { dirs, files, links } = plan;
    let nodes = make_dirs(session, dirs, jobs, &steps).await?;

    let (nodes, source) = (&nodes, &options.source);
    stream::iter(links)
        .map(|(to, target)| link(session, nodes, to, target).boxed())
        .buffer_unordered(jobs)
        .try_for_each(|step| {
            steps.tell(step);
            std::future::ready(Ok(()))
        })
        .await?;
    stream::iter(files.into_values())
        .map(|upload| hash(source, upload).boxed())
        .buffer_unordered(jobs)
        .ready_chunks(MAX_OFFERS as usize)
        .map(|batch| offer(session, nodes, batch).boxed())
        .buffer_unordered(OFFERS_IN_FLIGHT)
        .map_ok(|verdicts| stream::iter(verdicts.into_iter().map(Ok)))
        .try_flatten()
        .map_ok(|(hashed, verdict)| settle(session, nodes, source, hashed, verdict).boxed())
        .try_buffer_unordered(jobs)
        .try_for_each(|step| {
            steps.tell(step);
            std::future::ready(Ok(()))
        })
        .await
}

/// The node of the directory at `path`. Returns `None` if nothing is there,
/// or if the node there is not a directory.
async fn existing_dir(session: &Session, path: &[Name]) -> Result<Option<NodeId>, Error> {
    let mut at = session.walk("").await?;
    for name in path {
        at = match session.lookup(at.node, name).await {
            Err(e) if e.errno() == Some(Errno::NotFound) => return Ok(None),
            found => found?,
        };
    }
    Ok((at.kind == Kind::Dir).then_some(at.node))
}

/// Removes from a volume the nodes that a plan does not put there.
struct Sweeper<'a> {
    session: &'a Session,
    plan: &'a Plan,
    jobs: usize,
    steps: &'a Steps,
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
                .map(|entry| self.entry(dir, entry, &at).boxed())
                .buffer_unordered(self.jobs)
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
            Kind::Dir if self.plan.dirs.contains_key(&to) => return self.dir(attr.node, to).await,
            Kind::Dir => {
                self.dir(attr.node, to.clone()).await?;
                Request::Rmdir(Rmdir { parent, name })
            }
            Kind::File | Kind::Symlink if self.plan.holds(&to) => return Ok(()),
            Kind::File | Kind::Symlink => Request::Unlink(Unlink { parent, name }),
        };
        match self.session.done(request).await {
            Ok(()) => {
                self.steps.tell(Step::Removed { path: to });
                Ok(())
            }
            // Another client removed the node first.
            Err(e) if e.errno() == Some(Errno::NotFound) => Ok(()),
            Err(source) => Err(Error::Removing {
                path: spelled(&to),
                source,
            }),
        }
    }
}

/// Makes each missing directory in `dirs`, one level at a time, with `jobs`
/// directories at the same time in each level. Returns the node of each
/// directory.
async fn make_dirs(
    session: &Session,
    dirs: BTreeMap<Segments, Option<u32>>,
    jobs: usize,
    steps: &Steps,
) -> Result<BTreeMap<Segments, NodeId>, Error> {
    let root = session.walk("").await?;
    let mut nodes = BTreeMap::from([(Segments::new(), root.node)]);
    let mut levels: BTreeMap<usize, Vec<(Segments, Option<u32>)>> = BTreeMap::new();
    dirs.into_iter()
        .for_each(|dir| levels.entry(dir.0.len()).or_default().push(dir));
    for level in levels.into_values() {
        let made: Vec<(Segments, Attr, bool)> = stream::iter(level)
            .map(|(dir, mode)| {
                let (name, leading) = dir.split_last().expect("the root is never planned");
                let parent = nodes[leading];
                let name = name.clone();
                async move {
                    let made = async {
                        let (attr, created) = session
                            .ensure_dir(parent, &name, mode.unwrap_or(DIR_MODE))
                            .await?;
                        match mode {
                            Some(mode) if attr.mode & 0o7777 != mode => session
                                .attr(Request::SetAttr(SetAttr {
                                    node: attr.node,
                                    mode: Some(mode),
                                    size: None,
                                    atime: None,
                                    mtime: None,
                                }))
                                .await
                                .map(|attr| (attr, created)),
                            _ => Ok((attr, created)),
                        }
                    };
                    match made.await {
                        Ok((attr, created)) => Ok((dir, attr, created)),
                        Err(e) => Err(Error::Filer(e).at(spelled(&dir))),
                    }
                }
            })
            .buffer_unordered(jobs)
            .try_collect()
            .await?;
        for (dir, attr, created) in made {
            nodes.insert(dir.clone(), attr.node);
            if created {
                steps.tell(Step::Made { path: dir, attr });
            }
        }
    }
    Ok(nodes)
}

/// Makes the symlink at `to` point to `target`. It replaces a file, or a
/// symlink with a different target, that is at `to`.
async fn link(
    session: &Session,
    nodes: &BTreeMap<Segments, NodeId>,
    to: Segments,
    target: String,
) -> Result<Step, Error> {
    let (name, leading) = to.split_last().expect("a symlink is never the root");
    let parent = nodes[leading];
    let linked = async {
        match session.lookup(parent, name).await {
            Ok(attr) if attr.kind == Kind::Symlink => {
                let held = session
                    .link_target(Request::ReadLink(ReadLink { node: attr.node }))
                    .await?;
                if held == target {
                    return Ok((Action::Kept, attr));
                }
            }
            Ok(attr) if attr.kind == Kind::Dir => return Err(session::Error::Op(Errno::IsDir)),
            Ok(_) => {}
            Err(e) if e.errno() == Some(Errno::NotFound) => {
                return make_link(session, parent, name, target).await;
            }
            Err(e) => return Err(e),
        }
        // The protocol has no operation that replaces a node with a symlink.
        let unlink = Request::Unlink(Unlink {
            parent,
            name: name.clone(),
        });
        match session.done(unlink).await {
            Err(e) if e.errno() != Some(Errno::NotFound) => Err(e),
            _ => make_link(session, parent, name, target).await,
        }
    };
    match linked.await {
        Ok((action, attr)) => Ok(Step::Link {
            path: to,
            action,
            attr,
        }),
        Err(e) => Err(Error::Filer(e).at(spelled(&to))),
    }
}

async fn make_link(
    session: &Session,
    parent: NodeId,
    name: &Name,
    target: String,
) -> Result<(Action, Attr), session::Error> {
    session
        .attr(Request::Symlink(Symlink {
            parent,
            name: name.clone(),
            target,
        }))
        .await
        .map(|attr| (Action::Wrote, attr))
}

/// A file of the plan, after it was read and hashed.
struct Hashed {
    upload: Upload,
    size: u64,
    mtime: Time,
    digest: Digest,
}

/// Runs `work`, which blocks, and gives its failure the path `local`.
async fn blocking<T: Send + 'static>(
    local: &Path,
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, Error> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
        .map_err(|source| Error::Read {
            local: local.to_owned(),
            source,
        })
}

/// Describes the file that `upload` names, to get its digest.
async fn hash(source: &Arc<dyn Source>, upload: Upload) -> Result<Hashed, Error> {
    let (source, local) = (Arc::clone(source), upload.local.clone());
    let Described {
        size,
        mtime,
        digest,
    } = blocking(&upload.local, move || source.describe(&local)).await?;
    Ok(Hashed {
        upload,
        size,
        mtime,
        digest,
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

/// The directory into which a file of the plan goes, and its name there.
fn destination(nodes: &BTreeMap<Segments, NodeId>, upload: &Upload) -> (NodeId, Name) {
    let (name, leading) = upload.to.split_last().expect("a file is never the root");
    (nodes[leading], name.clone())
}

/// Makes the file of `hashed` on the volume the same as the local file. It
/// does only the work that `verdict` makes necessary.
async fn settle(
    session: &Session,
    nodes: &BTreeMap<Segments, NodeId>,
    source: &Arc<dyn Source>,
    hashed: Hashed,
    verdict: Verdict,
) -> Result<Step, Error> {
    let (parent, name) = destination(nodes, &hashed.upload);
    let Hashed {
        upload: Upload { local, to, mode },
        size,
        mtime,
        ..
    } = hashed;
    let put = Put {
        parent,
        name,
        size,
        mode,
        mtime,
    };
    match settled(session, Arc::clone(source), local, put, verdict).await {
        Ok((action, attr)) => Ok(Step::File {
            path: to,
            action,
            attr,
        }),
        Err(e) => Err(e.at(spelled(&to))),
    }
}

/// Does the work that `verdict` makes necessary for the file of `put`,
/// whose contents are in the local file `local`.
async fn settled(
    session: &Session,
    source: Arc<dyn Source>,
    local: PathBuf,
    put: Put,
    verdict: Verdict,
) -> Result<(Action, Attr), Error> {
    match verdict {
        Verdict::Same(attr) if attr.mode & 0o7777 == put.mode && attr.mtime == put.mtime => {
            Ok((Action::Kept, attr))
        }
        Verdict::Same(attr) => session
            .attr(Request::SetAttr(SetAttr {
                node: attr.node,
                mode: Some(put.mode),
                size: None,
                atime: None,
                mtime: Some(put.mtime),
            }))
            .await
            .map(|attr| (Action::Touched, attr))
            .map_err(Error::Filer),
        Verdict::Differs(_) | Verdict::Missing(_) => {
            // The future borrows nothing, so that the push is `Send`.
            let open = {
                let local = local.clone();
                move || {
                    let (source, local) = (Arc::clone(&source), local.clone());
                    async move {
                        tokio::task::spawn_blocking(move || source.open(&local))
                            .await
                            .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
                            .map(tokio::fs::File::from_std)
                    }
                }
            };
            session
                .put(put, open)
                .await
                .map(|attr| (Action::Wrote, attr))
                .map_err(|e| match e {
                    CopyError::Read(source) => Error::Read { local, source },
                    CopyError::Filer(e) => Error::Filer(e),
                })
        }
        Verdict::Refused(errno) => Err(Error::Filer(session::Error::Op(errno))),
    }
}
