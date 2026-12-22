//! The directory of a volume, and the protocol operations on it.
//!
//! Each path that the filer opens for a client resolves below the root of
//! the volume. The root is a [`Dir`], and a path cannot go out of a [`Dir`]:
//! not with `..`, and not through a symlink that a client made. The filer
//! never follows a symlink that is the last component of a path. A client
//! names files by [`NodeId`] and [`Name`], never by path.
//!
//! The id of a node is its inode number on the backing filesystem. Thus the
//! id stays valid after the connection and the filer stop. Filesystems give
//! a freed number immediately to the next file. Thus the id also contains a
//! generation. On Linux, the generation is the creation time of the file. A
//! file matches an id only if the number and the generation both match. This
//! is only as reliable as the creation time:
//!  - On a filesystem that does not record creation times, the generation
//!    is 0.
//!  - If two files get the same number within one tick of the filesystem
//!    clock, the filer cannot tell them apart.
//!
//! The generation also contains the [`Salt`] of the filer. Each filer has a
//! different salt for each volume. Thus an id from one filer matches no file
//! on another filer, although the two filesystems give out the same numbers.
//! A client that moves to another filer gets [`Errno::Stale`] for each id
//! that it has, and looks up the files again. The root is the same id on
//! every filer.
//!
//! To change an id back into a file, the filer must know the location of the
//! file. The filer records the parent and the name of each node when a
//! lookup or a listing finds it. This record is the only state here, and the
//! filer can lose it. An id that is not in the record, or whose recorded
//! location now contains a different file, gets [`Errno::Stale`]. The client
//! then looks up the file again.
//!
//! All operations block. Callers run them outside the async runtime.

use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt, SystemTimeSpec};
use cap_std::{
    ambient_authority,
    fs::{
        Dir, DirBuilder, DirBuilderExt, FileExt, Metadata, MetadataExt, OpenOptions,
        OpenOptionsExt, Permissions, PermissionsExt,
    },
};
use filer_client::push::{Described, Plan, Segments, Source};
use filer_proto::{
    VolumeName,
    fs::{
        Attr, ByteBuf, Create, DirEntry, DirPage, Done, Errno, Fsync, GetAttr, Kind, Lookup,
        MAX_DIR_PAGE, MAX_IO_LEN, MAX_TARGET_LEN, Mkdir, Name, NodeId, Read, ReadDir, ReadLink,
        Rename, Reply, Request, Rmdir, SetAttr, Symlink, Time, Unlink, Write,
    },
    push::{Differs, Digest, MAX_OFFERS, Missing, Offer, Offers, OffersResponse, Put, Verdict},
};

/// The permission bits that a client can set.
const MODE_MASK: u32 = 0o7777;

/// The maximum depth of a recorded location below the root. A deeper
/// location is treated as a loop in the record, not as a path.
const MAX_DEPTH: usize = 4096;

/// The suffix of the file that a put writes to until the put is complete.
/// The file name is `.<random>` followed by this suffix, next to the
/// destination.
pub const PARTIAL_SUFFIX: &str = ".lotusfs-part";

/// The suffix of the file that `lotusfsweb` writes an upload to until the
/// upload is complete. `lotusfsweb` writes it through the protocol, so here
/// it is a file like all others, except to [`Backing::plan`].
const WEB_PARTIAL_SUFFIX: &str = ".lotusfsweb-part";

/// The value that a filer mixes into the generation of each id of a volume.
/// See the [module](self).
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct Salt(u64);

impl Salt {
    /// The salt of `volume` on the filer with the endpoint id `filer`. It is
    /// the same after a restart, so the ids of a filer stay valid.
    pub fn derive(filer: &[u8; 32], volume: &VolumeName) -> Self {
        // The id has a fixed length, so the two parts cannot run together.
        let hash = blake3::Hasher::new_derive_key("lotus filerd 2026-12 node id salt")
            .update(filer)
            .update(volume.as_str().as_bytes())
            .finalize();
        let (head, _) = hash
            .as_bytes()
            .split_first_chunk()
            .expect("a hash is longer than a u64");
        Self(u64::from_le_bytes(*head))
    }
}

/// The location where a node was last found.
#[derive(Debug, Clone)]
struct Place {
    parent: NodeId,
    name: Name,
}

/// A directory served as a volume.
#[derive(Debug)]
pub struct Backing {
    root: Dir,
    /// The inode number of the root. It is swapped with 1, so that the root
    /// is always [`NodeId::ROOT`], whatever number the filesystem gives it.
    root_ino: u64,
    /// The filesystem of the root. The filer does not serve files on other
    /// filesystems.
    dev: u64,
    salt: Salt,
    /// Never pruned. An entry is a few dozen bytes. An entry for a removed
    /// file uses only that memory.
    places: Mutex<HashMap<NodeId, Place>>,
    /// The digests of the contents of files, at the time of the hash. Never
    /// pruned, as with `places`.
    digests: Mutex<HashMap<NodeId, (Stamp, Digest)>>,
}

/// The values that identify the contents of a file between two hashes. Each
/// write changes the ctime, and nobody can set a ctime back.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct Stamp {
    size: u64,
    mtime: Time,
    ctime: Time,
}

impl From<&Attr> for Stamp {
    fn from(attr: &Attr) -> Self {
        Self {
            size: attr.size,
            mtime: attr.mtime,
            ctime: attr.ctime,
        }
    }
}

/// A put that is in progress: the partial file next to its destination.
/// When it is dropped, the partial file is removed, unless it was moved into
/// place.
#[derive(Debug)]
pub struct Partial {
    /// The destination directory. It stays open, so that the filer does not
    /// resolve a path again for the partial file or for its rename.
    dir: Dir,
    parent: NodeId,
    temp: String,
    name: Name,
    done: bool,
}

impl Drop for Partial {
    fn drop(&mut self) {
        // One unlink, on the thread that drops it.
        if !self.done
            && let Err(error) = self.dir.remove_file(&self.temp)
        {
            tracing::warn!(%error, temp = %self.temp, "removing a partial put");
        }
    }
}

impl Backing {
    /// Opens the directory at `path` to serve it. The ids have no salt
    /// until [`with_salt`](Self::with_salt) sets one.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let root = Dir::open_ambient_dir(path, ambient_authority())?;
        let meta = root.dir_metadata()?;
        Ok(Self {
            root_ino: meta.ino(),
            dev: meta.dev(),
            salt: Salt::default(),
            root,
            places: Mutex::new(HashMap::new()),
            digests: Mutex::new(HashMap::new()),
        })
    }

    /// Mixes `salt` into each id. Set it before the first operation: an id
    /// that was given out under a different salt is stale.
    pub fn with_salt(mut self, salt: Salt) -> Self {
        self.salt = salt;
        self
    }

    /// Does `request`.
    pub fn handle(&self, request: Request) -> Reply {
        let outcome = match request {
            Request::Lookup(r) => self.lookup(r).map(Reply::Attr),
            Request::GetAttr(r) => self.get_attr(r).map(Reply::Attr),
            Request::SetAttr(r) => self.set_attr(r).map(Reply::Attr),
            Request::ReadDir(r) => self.read_dir(r).map(Reply::Dir),
            Request::Read(r) => self.read(r).map(Reply::Data),
            Request::Write(r) => self.write(r).map(done),
            Request::Create(r) => self.create(r).map(Reply::Attr),
            Request::Mkdir(r) => self.mkdir(r).map(Reply::Attr),
            Request::Unlink(r) => self.unlink(r).map(done),
            Request::Rmdir(r) => self.rmdir(r).map(done),
            Request::Rename(r) => self.rename(r).map(done),
            Request::Symlink(r) => self.symlink(r).map(Reply::Attr),
            Request::ReadLink(r) => self.read_link(r).map(Reply::Link),
            Request::Fsync(r) => self.fsync(r).map(done),
            Request::Offers(r) => self.offers(r).map(Reply::Offers),
            // The bytes of the put follow it on the stream. The caller must
            // read them: see `begin_put`.
            Request::Put(_) => Err(Errno::Invalid),
        };
        outcome.unwrap_or_else(Reply::Error)
    }

    fn places(&self) -> std::sync::MutexGuard<'_, HashMap<NodeId, Place>> {
        self.places
            .lock()
            .expect("nothing panics while holding the places")
    }

    fn digests(&self) -> std::sync::MutexGuard<'_, HashMap<NodeId, (Stamp, Digest)>> {
        self.digests
            .lock()
            .expect("nothing panics while holding the digests")
    }

    /// The id of the node that `meta` describes.
    fn node(&self, meta: &Metadata) -> NodeId {
        let generation = generation(meta) ^ self.salt.0;
        match meta.ino() {
            ino if ino == self.root_ino => NodeId::ROOT,
            ino if ino == NodeId::ROOT.ino() => NodeId::new(self.root_ino, generation),
            ino => NodeId::new(ino, generation),
        }
    }

    /// The protocol attributes of the node that `meta` describes.
    fn attr(&self, meta: &Metadata) -> Result<Attr, Errno> {
        if meta.dev() != self.dev {
            return Err(Errno::CrossDevice);
        }
        let kind = if meta.is_dir() {
            Kind::Dir
        } else if meta.is_file() {
            Kind::File
        } else if meta.is_symlink() {
            Kind::Symlink
        } else {
            return Err(Errno::Unsupported);
        };
        let time = |secs, nanos: i64| Time {
            secs,
            nanos: u32::try_from(nanos).unwrap_or(0),
        };
        Ok(Attr {
            node: self.node(meta),
            kind,
            size: meta.size(),
            mode: meta.mode() & MODE_MASK,
            nlink: u32::try_from(meta.nlink()).unwrap_or(u32::MAX),
            atime: time(meta.atime(), meta.atime_nsec()),
            mtime: time(meta.mtime(), meta.mtime_nsec()),
            ctime: time(meta.ctime(), meta.ctime_nsec()),
        })
    }

    /// Reads the metadata of the node at `path`. It does not follow a
    /// symlink at `path`.
    ///
    /// It reads through the parent directory, by the name only. Only
    /// metadata that is read by one name contains the creation time, which
    /// makes the generation. If the filer read metadata in a different way,
    /// one file would get two ids.
    fn stat(&self, path: impl AsRef<Path>) -> io::Result<Metadata> {
        let path = path.as_ref();
        match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
                self.root.open_dir(parent)?.symlink_metadata(name)
            }
            _ => self.root.symlink_metadata(path),
        }
    }

    /// The path from the root to the location where `node` was last found.
    fn remembered(&self, node: NodeId) -> Result<PathBuf, Errno> {
        let places = self.places();
        let names =
            std::iter::successors(Some(node), |at| places.get(at).map(|place| place.parent))
                .take_while(|at| *at != NodeId::ROOT)
                .take(MAX_DEPTH + 1)
                .map(|at| places.get(&at).map(|place| place.name.as_str()))
                .collect::<Option<Vec<_>>>()
                .filter(|names| names.len() <= MAX_DEPTH)
                .ok_or(Errno::Stale)?;
        Ok(if names.is_empty() {
            PathBuf::from(".")
        } else {
            names.into_iter().rev().collect()
        })
    }

    /// The path and the current metadata of `node`. It first checks that the
    /// node at the path is still `node`.
    fn find(&self, node: NodeId) -> Result<(PathBuf, Metadata), Errno> {
        let path = self.remembered(node)?;
        let found = self.stat(&path).ok().filter(|meta| self.node(meta) == node);
        match found {
            Some(meta) => Ok((path, meta)),
            None => {
                self.places().remove(&node);
                Err(Errno::Stale)
            }
        }
    }

    /// The path of `name` in the directory `parent`.
    fn child(&self, parent: NodeId, name: &Name) -> Result<PathBuf, Errno> {
        let (dir, meta) = self.find(parent)?;
        if !meta.is_dir() {
            return Err(Errno::NotDir);
        }
        Ok(dir.join(name.as_str()))
    }

    /// Returns the attributes of the node at `name` in `parent`, from `meta`.
    /// It records that location for the node.
    fn enter(&self, parent: NodeId, name: Name, meta: &Metadata) -> Result<Attr, Errno> {
        let attr = self.attr(meta)?;
        if attr.node != NodeId::ROOT {
            self.places().insert(attr.node, Place { parent, name });
        }
        Ok(attr)
    }

    /// Opens the file `node`. It does not follow a symlink that replaced the file.
    fn open_file(
        &self,
        node: NodeId,
        options: &mut OpenOptions,
    ) -> Result<cap_std::fs::File, Errno> {
        let (path, meta) = self.find(node)?;
        if meta.is_dir() {
            return Err(Errno::IsDir);
        }
        if !meta.is_file() {
            return Err(Errno::Invalid);
        }
        let file = self
            .root
            .open_with(&path, options.follow(FollowSymlinks::No))
            .map_err(errno)?;
        // The path was checked a short time before. Also check the opened
        // file, because the name can go to a different file in between.
        // Check by number only: the metadata of an open file does not
        // contain the value that the generation comes from.
        match file.metadata() {
            Ok(opened) if opened.ino() == meta.ino() && opened.dev() == meta.dev() => Ok(file),
            Ok(_) => Err(Errno::Stale),
            Err(e) => Err(errno(e)),
        }
    }

    fn lookup(&self, r: Lookup) -> Result<Attr, Errno> {
        let path = self.child(r.parent, &r.name)?;
        let meta = self.stat(&path).map_err(errno)?;
        self.enter(r.parent, r.name, &meta)
    }

    fn get_attr(&self, r: GetAttr) -> Result<Attr, Errno> {
        let (_, meta) = self.find(r.node)?;
        self.attr(&meta)
    }

    fn set_attr(&self, r: SetAttr) -> Result<Attr, Errno> {
        let (path, meta) = self.find(r.node)?;
        // Each change here uses the path, and would follow a symlink to its
        // target.
        if meta.is_symlink() {
            return Err(Errno::Unsupported);
        }
        let atime = r.atime.map(time_spec).transpose()?;
        let mtime = r.mtime.map(time_spec).transpose()?;

        if let Some(size) = r.size {
            self.open_file(r.node, OpenOptions::new().write(true))?
                .set_len(size)
                .map_err(errno)?;
        }
        if let Some(mode) = r.mode {
            self.root
                .set_permissions(&path, Permissions::from_mode(mode & MODE_MASK))
                .map_err(errno)?;
        }
        if atime.is_some() || mtime.is_some() {
            self.root.set_times(&path, atime, mtime).map_err(errno)?;
        }
        self.get_attr(GetAttr { node: r.node })
    }

    fn read_dir(&self, r: ReadDir) -> Result<DirPage, Errno> {
        let (path, meta) = self.find(r.node)?;
        if !meta.is_dir() {
            return Err(Errno::NotDir);
        }
        let limit = r.limit.clamp(1, MAX_DIR_PAGE) as usize;

        // Read and sort all of the directory for each page. The cursor is a
        // name, so no state is kept between pages, and the cost of a page
        // is the size of the directory. Leave out an entry that cannot be
        // read, or whose name the protocol cannot send.
        let mut entries = self
            .root
            .read_dir(&path)
            .map_err(errno)?
            .filter_map(Result::ok)
            .filter_map(|entry| Name::try_new(entry.file_name().into_string().ok()?).ok())
            .filter(|name| r.after.as_ref().is_none_or(|after| name > after))
            .collect::<Vec<_>>();
        entries.sort_unstable();

        let more = entries.len() > limit;
        let entries = entries
            .into_iter()
            .take(limit)
            .filter_map(|name| {
                let meta = self.stat(path.join(name.as_str())).ok()?;
                let attr = self.enter(r.node, name.clone(), &meta).ok()?;
                Some(DirEntry { name, attr })
            })
            .collect();
        Ok(DirPage { entries, more })
    }

    fn read(&self, r: Read) -> Result<ByteBuf, Errno> {
        let file = self.open_file(r.node, OpenOptions::new().read(true))?;
        let mut data = vec![0; r.len.min(MAX_IO_LEN) as usize];
        let mut filled = 0;
        while filled < data.len() {
            let at = r.offset.checked_add(filled as u64).ok_or(Errno::Invalid)?;
            match file.read_at(&mut data[filled..], at) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(errno(e)),
            }
        }
        data.truncate(filled);
        Ok(ByteBuf::from(data))
    }

    fn write(&self, r: Write) -> Result<(), Errno> {
        if r.data.len() > MAX_IO_LEN as usize {
            return Err(Errno::Invalid);
        }
        self.open_file(r.node, OpenOptions::new().write(true))?
            .write_all_at(&r.data, r.offset)
            .map_err(errno)
    }

    fn create(&self, r: Create) -> Result<Attr, Errno> {
        let path = self.child(r.parent, &r.name)?;
        let mut options = OpenOptions::new();
        options
            .write(true)
            .mode(r.mode & MODE_MASK)
            .follow(FollowSymlinks::No);
        if r.exclusive {
            options.create_new(true);
        } else {
            options.create(true);
        }
        self.root.open_with(&path, &options).map_err(errno)?;
        let meta = self.stat(&path).map_err(errno)?;
        self.enter(r.parent, r.name, &meta)
    }

    fn mkdir(&self, r: Mkdir) -> Result<Attr, Errno> {
        let path = self.child(r.parent, &r.name)?;
        let mut builder = DirBuilder::new();
        builder.mode(r.mode & MODE_MASK);
        self.root.create_dir_with(&path, &builder).map_err(errno)?;
        let meta = self.stat(&path).map_err(errno)?;
        self.enter(r.parent, r.name, &meta)
    }

    fn unlink(&self, r: Unlink) -> Result<(), Errno> {
        let path = self.child(r.parent, &r.name)?;
        let meta = self.stat(&path).map_err(errno)?;
        if meta.is_dir() {
            return Err(Errno::IsDir);
        }
        self.root.remove_file(&path).map_err(errno)?;
        // If other links remain, only the recorded location is wrong, and
        // `find` detects that itself.
        if meta.nlink() <= 1 {
            self.places().remove(&self.node(&meta));
        }
        Ok(())
    }

    fn rmdir(&self, r: Rmdir) -> Result<(), Errno> {
        let path = self.child(r.parent, &r.name)?;
        let meta = self.stat(&path).map_err(errno)?;
        if !meta.is_dir() {
            return Err(Errno::NotDir);
        }
        self.root.remove_dir(&path).map_err(errno)?;
        self.places().remove(&self.node(&meta));
        Ok(())
    }

    fn rename(&self, r: Rename) -> Result<(), Errno> {
        let from = self.child(r.parent, &r.name)?;
        let to = self.child(r.new_parent, &r.new_name)?;
        let meta = self.stat(&from).map_err(errno)?;
        self.root.rename(&from, &self.root, &to).map_err(errno)?;
        // The record keeps each node below a moved directory by its parent.
        // Thus a change to the location of the directory moves all of them.
        self.enter(r.new_parent, r.new_name, &meta).map(|_| ())
    }

    fn symlink(&self, r: Symlink) -> Result<Attr, Errno> {
        if r.target.is_empty() || r.target.len() > MAX_TARGET_LEN || r.target.contains('\0') {
            return Err(Errno::Invalid);
        }
        let path = self.child(r.parent, &r.name)?;
        // Store the target as given, absolute or relative. The client
        // resolves it. The filer never follows it.
        self.root
            .symlink_contents(&r.target, &path)
            .map_err(errno)?;
        let meta = self.stat(&path).map_err(errno)?;
        self.enter(r.parent, r.name, &meta)
    }

    fn read_link(&self, r: ReadLink) -> Result<String, Errno> {
        let (path, meta) = self.find(r.node)?;
        if !meta.is_symlink() {
            return Err(Errno::Invalid);
        }
        self.root
            .read_link_contents(&path)
            .map_err(errno)?
            .into_os_string()
            .into_string()
            .map_err(|_| Errno::Unsupported)
    }

    fn fsync(&self, r: Fsync) -> Result<(), Errno> {
        self.open_file(r.node, OpenOptions::new().read(true))?
            .sync_all()
            .map_err(errno)
    }

    fn offers(&self, r: Offers) -> Result<OffersResponse, Errno> {
        if r.offers.len() > MAX_OFFERS as usize {
            return Err(Errno::Invalid);
        }
        let verdicts = r
            .offers
            .into_iter()
            .map(|offer| self.verdict(offer).unwrap_or_else(Verdict::Refused))
            .collect();
        Ok(OffersResponse { verdicts })
    }

    /// The verdict for `offer`: the node at its destination, compared with
    /// the offer.
    fn verdict(&self, offer: Offer) -> Result<Verdict, Errno> {
        let path = self.child(offer.parent, &offer.name)?;
        let meta = match self.stat(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Verdict::Missing(Missing {}));
            }
            Err(e) => return Err(errno(e)),
        };
        let attr = self.enter(offer.parent, offer.name, &meta)?;
        let digest = match attr.kind {
            Kind::Dir => return Err(Errno::IsDir),
            Kind::File if attr.size == offer.size => Some(self.digest(&attr)?),
            Kind::File | Kind::Symlink => None,
        };
        Ok(match digest {
            Some(digest) if digest == offer.digest => Verdict::Same(attr),
            digest => Verdict::Differs(Differs { attr, digest }),
        })
    }

    /// The digest of the file that `attr` describes. It hashes the file
    /// again only if the file changed after the last hash.
    fn digest(&self, attr: &Attr) -> Result<Digest, Errno> {
        let stamp = Stamp::from(attr);
        if let Some((known, digest)) = self.digests().get(&attr.node)
            && *known == stamp
        {
            return Ok(*digest);
        }
        let mut file = self.open_file(attr.node, OpenOptions::new().read(true))?;
        let digest = blake3::Hasher::new()
            .update_reader(&mut file)
            .map_err(errno)?
            .finalize()
            .into();
        // Keep the digest only if nothing wrote to the file during the read.
        let after = self.get_attr(GetAttr { node: attr.node })?;
        if Stamp::from(&after) == stamp {
            self.digests().insert(attr.node, (stamp, digest));
        }
        Ok(digest)
    }

    /// Starts `put`. It opens the partial file for the bytes, next to the
    /// destination.
    pub fn begin_put(&self, put: &Put) -> Result<(Partial, std::fs::File), Errno> {
        let (path, meta) = self.find(put.parent)?;
        if !meta.is_dir() {
            return Err(Errno::NotDir);
        }
        match self.stat(path.join(put.name.as_str())) {
            Ok(there) if there.is_dir() => return Err(Errno::IsDir),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(errno(e)),
        }
        let dir = self.root.open_dir_nofollow(&path).map_err(errno)?;
        let opened = dir.dir_metadata().map_err(errno)?;
        if opened.ino() != meta.ino() || opened.dev() != meta.dev() {
            return Err(Errno::Stale);
        }
        let temp = format!(".{:016x}{PARTIAL_SUFFIX}", rand::random::<u64>());
        // Make it writable, whatever its final mode. The final mode is set last.
        let file = dir
            .open_with(
                &temp,
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .follow(FollowSymlinks::No),
            )
            .map_err(errno)?
            .into_std();
        let partial = Partial {
            dir,
            parent: put.parent,
            temp,
            name: put.name.clone(),
            done: false,
        };
        Ok((partial, file))
    }

    /// Finishes a put. All of its bytes are in `file` and they hash to
    /// `digest`. It sets the mode and mtime of `put`, makes the file
    /// durable, and moves it into place over the old node.
    pub fn finish_put(
        &self,
        mut partial: Partial,
        file: std::fs::File,
        put: &Put,
        digest: Digest,
    ) -> Result<Attr, Errno> {
        let mtime = system_time(put.mtime)?;
        file.set_times(std::fs::FileTimes::new().set_modified(mtime))
            .map_err(errno)?;
        let mode = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(
            put.mode & MODE_MASK,
        );
        file.set_permissions(mode).map_err(errno)?;
        file.sync_all().map_err(errno)?;
        partial
            .dir
            .rename(&partial.temp, &partial.dir, partial.name.as_str())
            .map_err(errno)?;
        partial.done = true;
        let meta = partial
            .dir
            .symlink_metadata(partial.name.as_str())
            .map_err(errno)?;
        let attr = self.enter(partial.parent, partial.name.clone(), &meta)?;
        self.digests()
            .insert(attr.node, (Stamp::from(&attr), digest));
        Ok(attr)
    }
}

impl Backing {
    /// A plan that makes another volume the same as this directory: each
    /// directory, file and symlink that the filer serves, with its mode.
    ///
    /// The local paths of the plan are relative to the root. Read them
    /// through this backing, which is a [`Source`]. The plan does not
    /// contain a file that a put or an upload has not completed.
    ///
    /// The directory can change during the walk. A node that goes away is
    /// left out. Other failures fail the plan: a plan that lacks a part of
    /// the directory would remove that part from the other volume.
    pub fn plan(&self) -> io::Result<Plan> {
        let mut plan = Plan::default();
        let mut pending = vec![(PathBuf::from("."), Segments::new())];
        while let Some((dir, at)) = pending.pop() {
            let entries = match self.root.read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for entry in entries {
                let name = entry?.file_name();
                let Some(name) = name.into_string().ok().and_then(|n| Name::try_new(n).ok()) else {
                    continue;
                };
                let unfinished = [PARTIAL_SUFFIX, WEB_PARTIAL_SUFFIX].iter().any(|suffix| {
                    name.as_str().starts_with('.') && name.as_str().ends_with(suffix)
                });
                if unfinished {
                    continue;
                }
                let path = dir.join(name.as_str());
                let meta = match self.stat(&path) {
                    Ok(meta) => meta,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                // A node that the filer does not serve.
                let Ok(attr) = self.attr(&meta) else {
                    continue;
                };
                let to = [at.as_slice(), std::slice::from_ref(&name)].concat();
                match attr.kind {
                    Kind::Dir => {
                        plan.add_dir_with_mode(to.clone(), attr.mode);
                        pending.push((path, to));
                    }
                    Kind::File => plan.add_file(path, to, attr.mode),
                    Kind::Symlink => match self.root.read_link_contents(&path) {
                        Ok(target) => {
                            if let Ok(target) = target.into_os_string().into_string() {
                                plan.add_symlink(to, target);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e),
                    },
                }
            }
        }
        Ok(plan)
    }
}

/// Reads the files of a [plan](Backing::plan) below the root, and never
/// through a symlink that replaced a file after the plan was made.
impl Source for Backing {
    fn open(&self, local: &Path) -> io::Result<std::fs::File> {
        self.root
            .open_with(
                local,
                OpenOptions::new().read(true).follow(FollowSymlinks::No),
            )
            .map(cap_std::fs::File::into_std)
    }

    /// Uses the digest that the filer remembers for the file, if the file
    /// did not change.
    fn describe(&self, local: &Path) -> io::Result<Described> {
        let regular = |meta: &Metadata| match self.attr(meta) {
            Ok(attr) if attr.kind == Kind::File => Ok(attr),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a file of the volume",
            )),
        };
        let attr = regular(&self.stat(local)?)?;
        let stamp = Stamp::from(&attr);
        let described = |digest| Described {
            size: attr.size,
            mtime: attr.mtime,
            digest,
        };
        if let Some((known, digest)) = self.digests().get(&attr.node)
            && *known == stamp
        {
            return Ok(described(*digest));
        }
        let mut file = Source::open(self, local)?;
        let digest = blake3::Hasher::new()
            .update_reader(&mut file)?
            .finalize()
            .into();
        // Keep the digest only if nothing wrote to the file during the read.
        let after = regular(&self.stat(local)?)?;
        if after.node == attr.node && Stamp::from(&after) == stamp {
            self.digests().insert(attr.node, (stamp, digest));
        }
        Ok(described(digest))
    }
}

/// The generation of the file that `meta` describes. It tells apart the
/// files that had the same inode number. It is the creation time in
/// nanoseconds, or 0 if there is no creation time.
///
/// Only metadata that is read by path contains a creation time. The
/// metadata of an open file does not. Thus each id comes from the metadata
/// of a path. Otherwise one file would get two ids.
///
/// Only on Linux. On Linux, a freed number goes immediately to the next
/// file, and a creation time never changes. On macOS, both are different:
/// APFS does not reuse numbers, and if you set the modification time of a
/// file before its creation time, the creation time also moves back.
#[cfg(target_os = "linux")]
fn generation(meta: &Metadata) -> u64 {
    meta.created()
        .ok()
        .and_then(|born| born.into_std().duration_since(UNIX_EPOCH).ok())
        .map_or(0, |since| {
            u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
        })
}

#[cfg(not(target_os = "linux"))]
fn generation(_: &Metadata) -> u64 {
    0
}

fn done(_: ()) -> Reply {
    Reply::Done(Done {})
}

/// The time in `time`, in the format to set it on the filesystem.
fn time_spec(time: Time) -> Result<SystemTimeSpec, Errno> {
    system_time(time).map(|at| SystemTimeSpec::Absolute(cap_std::time::SystemTime::from_std(at)))
}

/// The time in `time`.
fn system_time(time: Time) -> Result<SystemTime, Errno> {
    if time.nanos >= 1_000_000_000 {
        return Err(Errno::Invalid);
    }
    let since = Duration::new(time.secs.unsigned_abs(), 0);
    let at: Option<SystemTime> = if time.secs >= 0 {
        UNIX_EPOCH.checked_add(since)
    } else {
        UNIX_EPOCH.checked_sub(since)
    };
    at.and_then(|at| at.checked_add(Duration::new(0, time.nanos)))
        .ok_or(Errno::Invalid)
}

/// The wire error for a failure of the backing filesystem.
pub(crate) fn errno(error: io::Error) -> Errno {
    use io::ErrorKind as K;
    match error.kind() {
        K::NotFound => Errno::NotFound,
        K::AlreadyExists => Errno::Exists,
        K::NotADirectory => Errno::NotDir,
        K::IsADirectory => Errno::IsDir,
        K::DirectoryNotEmpty => Errno::NotEmpty,
        K::PermissionDenied | K::ReadOnlyFilesystem => Errno::Access,
        K::InvalidInput | K::InvalidFilename => Errno::Invalid,
        K::StorageFull | K::QuotaExceeded => Errno::NoSpace,
        K::FileTooLarge => Errno::TooLarge,
        K::CrossesDevices => Errno::CrossDevice,
        K::Unsupported => Errno::Unsupported,
        _ => {
            tracing::debug!(%error, "the backing filesystem failed");
            Errno::Io
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    const ROOT: NodeId = NodeId::ROOT;

    /// A volume on a new directory. Its parent contains a file that no
    /// client must ever get to.
    struct Volume {
        outside: TempDir,
        backing: Backing,
    }

    impl Volume {
        fn new() -> Self {
            let outside = TempDir::new().unwrap();
            std::fs::write(outside.path().join("secret"), b"keep out").unwrap();
            std::fs::create_dir(outside.path().join("volume")).unwrap();
            let backing = Backing::open(outside.path().join("volume")).unwrap();
            Self { outside, backing }
        }

        /// The directory of the volume, for direct access without the filer.
        fn dir(&self) -> PathBuf {
            self.outside.path().join("volume")
        }

        fn attr(&self, request: Request) -> Result<Attr, Errno> {
            match self.backing.handle(request) {
                Reply::Attr(attr) => Ok(attr),
                Reply::Error(errno) => Err(errno),
                other => panic!("expected attributes, got {other:?}"),
            }
        }

        fn done(&self, request: Request) -> Result<(), Errno> {
            match self.backing.handle(request) {
                Reply::Done(_) => Ok(()),
                Reply::Error(errno) => Err(errno),
                other => panic!("expected done, got {other:?}"),
            }
        }

        fn lookup(&self, parent: NodeId, name: &str) -> Result<Attr, Errno> {
            self.attr(Request::Lookup(Lookup {
                parent,
                name: n(name),
            }))
        }

        fn create(&self, parent: NodeId, name: &str) -> Attr {
            self.attr(Request::Create(Create {
                parent,
                name: n(name),
                mode: 0o644,
                exclusive: true,
            }))
            .unwrap()
        }

        fn mkdir(&self, parent: NodeId, name: &str) -> Attr {
            self.attr(Request::Mkdir(Mkdir {
                parent,
                name: n(name),
                mode: 0o755,
            }))
            .unwrap()
        }

        fn write(&self, node: NodeId, offset: u64, data: &[u8]) -> Result<(), Errno> {
            self.done(Request::Write(Write {
                node,
                offset,
                data: ByteBuf::from(data.to_vec()),
            }))
        }

        fn read(&self, node: NodeId, offset: u64, len: u32) -> Result<Vec<u8>, Errno> {
            match self
                .backing
                .handle(Request::Read(Read { node, offset, len }))
            {
                Reply::Data(data) => Ok(data.into_vec()),
                Reply::Error(errno) => Err(errno),
                other => panic!("expected data, got {other:?}"),
            }
        }

        fn list(&self, node: NodeId, after: Option<&str>, limit: u32) -> DirPage {
            match self.backing.handle(Request::ReadDir(ReadDir {
                node,
                after: after.map(n),
                limit,
            })) {
                Reply::Dir(page) => page,
                other => panic!("expected a listing, got {other:?}"),
            }
        }

        fn rename(&self, parent: NodeId, name: &str, to: NodeId, new: &str) -> Result<(), Errno> {
            self.done(Request::Rename(Rename {
                parent,
                name: n(name),
                new_parent: to,
                new_name: n(new),
            }))
        }

        fn symlink(&self, name: &str, target: &str) -> Attr {
            self.attr(Request::Symlink(Symlink {
                parent: ROOT,
                name: n(name),
                target: target.to_owned(),
            }))
            .unwrap()
        }
    }

    fn n(name: &str) -> Name {
        Name::try_new(name).unwrap()
    }

    fn names(page: &DirPage) -> Vec<&str> {
        page.entries.iter().map(|e| e.name.as_str()).collect()
    }

    #[test]
    fn the_root_is_node_one() {
        let v = Volume::new();
        let attr = v.attr(Request::GetAttr(GetAttr { node: ROOT })).unwrap();
        assert_eq!(attr.node, ROOT);
        assert_eq!(attr.kind, Kind::Dir);
    }

    #[test]
    fn a_file_is_created_written_and_read_back() {
        let v = Volume::new();
        let file = v.create(ROOT, "notes");
        assert_eq!((file.kind, file.size, file.mode), (Kind::File, 0, 0o644));

        v.write(file.node, 0, b"hello world").unwrap();
        v.write(file.node, 6, b"there").unwrap();

        assert_eq!(v.read(file.node, 0, 100).unwrap(), b"hello there");
        assert_eq!(v.read(file.node, 6, 3).unwrap(), b"the");
        assert_eq!(v.read(file.node, 50, 10).unwrap(), b"");
        assert_eq!(v.lookup(ROOT, "notes").unwrap().size, 11);
        assert_eq!(
            std::fs::read(v.dir().join("notes")).unwrap(),
            b"hello there"
        );
    }

    /// A file is the same node, whatever operation finds it. This is true in
    /// the root, where paths have a different spelling, and below it.
    #[test]
    fn a_file_has_one_id_by_every_route() {
        let v = Volume::new();
        let dir = v.mkdir(ROOT, "dir");
        for parent in [ROOT, dir.node] {
            let created = v.create(parent, "notes");
            let listed = v.list(parent, None, 10);
            let listed = listed
                .entries
                .iter()
                .find(|entry| entry.name.as_str() == "notes")
                .unwrap();
            let got = v
                .attr(Request::GetAttr(GetAttr { node: created.node }))
                .unwrap();

            assert_eq!(v.lookup(parent, "notes").unwrap().node, created.node);
            assert_eq!(listed.attr.node, created.node);
            assert_eq!(got.node, created.node);
        }
    }

    #[test]
    fn creating_over_a_name_is_refused_only_when_exclusive() {
        let v = Volume::new();
        let first = v.create(ROOT, "notes");
        let create = |exclusive| {
            v.attr(Request::Create(Create {
                parent: ROOT,
                name: n("notes"),
                mode: 0o600,
                exclusive,
            }))
        };

        assert_eq!(create(true), Err(Errno::Exists));
        assert_eq!(create(false).unwrap().node, first.node);
    }

    #[test]
    fn nodes_are_found_through_nested_directories() {
        let v = Volume::new();
        let a = v.mkdir(ROOT, "a");
        let b = v.mkdir(a.node, "b");
        let file = v.create(b.node, "deep");
        v.write(file.node, 0, b"x").unwrap();

        assert_eq!(std::fs::read(v.dir().join("a/b/deep")).unwrap(), b"x");
        assert_eq!(v.lookup(b.node, "deep").unwrap().node, file.node);
        assert_eq!(v.lookup(ROOT, "missing"), Err(Errno::NotFound));
        assert_eq!(v.lookup(file.node, "x"), Err(Errno::NotDir));
    }

    #[test]
    fn a_listing_pages_in_name_order() {
        let v = Volume::new();
        for name in ["c", "a", "e", "b", "d"] {
            v.create(ROOT, name);
        }

        let first = v.list(ROOT, None, 2);
        assert_eq!((names(&first), first.more), (vec!["a", "b"], true));
        let second = v.list(ROOT, Some("b"), 2);
        assert_eq!((names(&second), second.more), (vec!["c", "d"], true));
        let last = v.list(ROOT, Some("d"), 2);
        assert_eq!((names(&last), last.more), (vec!["e"], false));
    }

    #[test]
    fn a_listing_makes_its_entries_known() {
        let v = Volume::new();
        std::fs::write(v.dir().join("already-there"), b"data").unwrap();

        let page = v.list(ROOT, None, 10);
        let entry = &page.entries[0];
        assert_eq!(entry.attr.size, 4);
        assert_eq!(v.read(entry.attr.node, 0, 10).unwrap(), b"data");
    }

    #[test]
    fn a_rename_keeps_the_node_and_what_is_under_it() {
        let v = Volume::new();
        let dir = v.mkdir(ROOT, "old");
        let file = v.create(dir.node, "inside");
        v.write(file.node, 0, b"kept").unwrap();
        let elsewhere = v.mkdir(ROOT, "elsewhere");

        v.rename(ROOT, "old", elsewhere.node, "new").unwrap();

        assert_eq!(v.lookup(ROOT, "old"), Err(Errno::NotFound));
        assert_eq!(v.lookup(elsewhere.node, "new").unwrap().node, dir.node);
        assert_eq!(v.read(file.node, 0, 10).unwrap(), b"kept");
        assert_eq!(
            std::fs::read(v.dir().join("elsewhere/new/inside")).unwrap(),
            b"kept"
        );
    }

    #[test]
    fn a_removed_node_is_stale() {
        let v = Volume::new();
        let file = v.create(ROOT, "gone");
        let dir = v.mkdir(ROOT, "dir");

        v.done(Request::Unlink(Unlink {
            parent: ROOT,
            name: n("gone"),
        }))
        .unwrap();
        v.done(Request::Rmdir(Rmdir {
            parent: ROOT,
            name: n("dir"),
        }))
        .unwrap();

        assert_eq!(v.read(file.node, 0, 1), Err(Errno::Stale));
        assert_eq!(v.lookup(dir.node, "x"), Err(Errno::Stale));
        assert_eq!(v.lookup(ROOT, "gone"), Err(Errno::NotFound));
    }

    #[test]
    fn removing_refuses_the_wrong_kind_and_a_full_directory() {
        let v = Volume::new();
        let dir = v.mkdir(ROOT, "dir");
        v.create(dir.node, "inside");
        v.create(ROOT, "file");
        let unlink = |name| {
            v.done(Request::Unlink(Unlink {
                parent: ROOT,
                name: n(name),
            }))
        };
        let rmdir = |name| {
            v.done(Request::Rmdir(Rmdir {
                parent: ROOT,
                name: n(name),
            }))
        };

        assert_eq!(unlink("dir"), Err(Errno::IsDir));
        assert_eq!(rmdir("file"), Err(Errno::NotDir));
        assert_eq!(rmdir("dir"), Err(Errno::NotEmpty));
    }

    /// A filer that restarted has lost all recorded locations. The ids are
    /// still valid after the client looks up the files again.
    #[test]
    fn an_id_unknown_after_a_restart_is_stale_until_looked_up_again() {
        let v = Volume::new();
        let file = v.create(ROOT, "notes");
        v.write(file.node, 0, b"still here").unwrap();

        let restarted = Volume {
            backing: Backing::open(v.dir()).unwrap(),
            outside: v.outside,
        };
        assert_eq!(restarted.read(file.node, 0, 10), Err(Errno::Stale));
        assert_eq!(restarted.lookup(ROOT, "notes").unwrap().node, file.node);
        assert_eq!(restarted.read(file.node, 0, 10).unwrap(), b"still here");
    }

    /// An id from one filer is stale on another filer that serves the same
    /// files, also after that filer found the file. The root is the same.
    #[test]
    fn an_id_of_another_filer_is_stale() {
        let salt = |filer: u8| Salt::derive(&[filer; 32], &VolumeName::try_new("scratch").unwrap());
        let open = |v: &Volume, filer: u8| Backing::open(v.dir()).unwrap().with_salt(salt(filer));
        let v = Volume::new();
        v.create(ROOT, "notes");

        let lookup = |backing: &Backing| match backing.handle(Request::Lookup(Lookup {
            parent: ROOT,
            name: Name::try_new("notes").unwrap(),
        })) {
            Reply::Attr(attr) => attr.node,
            other => panic!("{other:?}"),
        };
        let (first, second) = (open(&v, 1), open(&v, 2));
        let (on_first, on_second) = (lookup(&first), lookup(&second));
        assert_ne!(on_first, on_second);
        let get = |backing: &Backing, node| backing.handle(Request::GetAttr(GetAttr { node }));
        assert_eq!(get(&second, on_first), Reply::Error(Errno::Stale));
        assert!(matches!(get(&second, on_second), Reply::Attr(_)));

        // The same filer, after a restart, gives the same id.
        assert_eq!(lookup(&open(&v, 1)), on_first);
    }

    /// A filer has a different salt for each of its volumes.
    #[test]
    fn a_salt_is_of_one_filer_and_one_volume() {
        let volume = |name: &str| VolumeName::try_new(name).unwrap();
        let salt = Salt::derive(&[1; 32], &volume("scratch"));
        assert_eq!(salt, Salt::derive(&[1; 32], &volume("scratch")));
        assert_ne!(salt, Salt::derive(&[2; 32], &volume("scratch")));
        assert_ne!(salt, Salt::derive(&[1; 32], &volume("other")));
    }

    /// If a name goes to a different file without the filer, an old id does
    /// not get to the new file.
    #[test]
    fn an_id_does_not_follow_its_name_to_another_file() {
        let v = Volume::new();
        let file = v.create(ROOT, "notes");

        // Create it while the first file still exists, so that the two
        // files cannot have the same inode number.
        std::fs::write(v.dir().join("other"), b"another file").unwrap();
        std::fs::rename(v.dir().join("other"), v.dir().join("notes")).unwrap();

        assert_eq!(v.read(file.node, 0, 100), Err(Errno::Stale));
    }

    /// The same test, where the filesystem gives the freed inode number to
    /// the new file. Linux filesystems do this immediately.
    #[test]
    fn an_id_does_not_reach_the_next_file_given_its_inode_number() {
        let v = Volume::new();
        let file = v.create(ROOT, "notes");
        if file.node.generation() == 0 {
            // There are no creation times here, so the two files cannot be told apart.
            return;
        }

        std::fs::remove_file(v.dir().join("notes")).unwrap();
        // This is longer than one tick of the clock of all filesystems.
        std::thread::sleep(Duration::from_millis(50));
        std::fs::write(v.dir().join("notes"), b"another file").unwrap();

        assert_eq!(v.read(file.node, 0, 100), Err(Errno::Stale));
        let found = v.lookup(ROOT, "notes").unwrap();
        assert_ne!(found.node, file.node);
        assert_eq!(v.read(found.node, 0, 100).unwrap(), b"another file");
    }

    #[test]
    fn attributes_are_set_one_at_a_time() {
        let v = Volume::new();
        let file = v.create(ROOT, "notes");
        v.write(file.node, 0, b"hello world").unwrap();
        let set = |change: SetAttr| v.attr(Request::SetAttr(change)).unwrap();
        let unchanged = SetAttr {
            node: file.node,
            mode: None,
            size: None,
            atime: None,
            mtime: None,
        };

        assert_eq!(
            set(SetAttr {
                size: Some(5),
                ..unchanged
            })
            .size,
            5
        );
        assert_eq!(v.read(file.node, 0, 100).unwrap(), b"hello");
        assert_eq!(
            set(SetAttr {
                mode: Some(0o600),
                ..unchanged
            })
            .mode,
            0o600
        );
        let at = Time {
            secs: 1_000_000,
            nanos: 5,
        };
        let attr = set(SetAttr {
            mtime: Some(at),
            ..unchanged
        });
        assert_eq!((attr.mtime, attr.size, attr.mode), (at, 5, 0o600));
    }

    #[test]
    fn a_symlink_is_stored_and_read_back_but_never_followed() {
        let v = Volume::new();
        let link = v.symlink("link", "/etc/passwd");
        assert_eq!(link.kind, Kind::Symlink);

        assert_eq!(
            v.backing
                .handle(Request::ReadLink(ReadLink { node: link.node })),
            Reply::Link("/etc/passwd".to_owned())
        );
        assert_eq!(v.read(link.node, 0, 10), Err(Errno::Invalid));
        assert_eq!(v.write(link.node, 0, b"x"), Err(Errno::Invalid));
    }

    /// The escape that a read-write client could try: make a symlink that
    /// points out of the volume, then go through it.
    #[test]
    fn a_symlink_out_of_the_volume_leads_nowhere() {
        let v = Volume::new();
        let up = v.symlink("up", "..");
        let abs = v.symlink("abs", v.outside.path().to_str().unwrap());

        for link in [up.node, abs.node] {
            assert_eq!(v.lookup(link, "secret"), Err(Errno::NotDir));
            assert_eq!(
                v.attr(Request::Create(Create {
                    parent: link,
                    name: n("planted"),
                    mode: 0o644,
                    exclusive: false,
                })),
                Err(Errno::NotDir)
            );
        }
        assert!(!v.outside.path().join("planted").exists());
    }

    /// The same escape, but the client wins the race: a directory that the
    /// filer knows is replaced, without the filer, by a symlink that points
    /// out of the volume.
    #[test]
    fn a_directory_swapped_for_a_symlink_out_is_not_walked() {
        let v = Volume::new();
        let dir = v.mkdir(ROOT, "dir");
        let inner = v.mkdir(dir.node, "inner");

        std::fs::remove_dir(v.dir().join("dir/inner")).unwrap();
        std::fs::remove_dir(v.dir().join("dir")).unwrap();
        std::os::unix::fs::symlink(v.outside.path(), v.dir().join("dir")).unwrap();

        // If the filer detects the swap, the result is stale. If the
        // symlink got the inode number of the directory within one tick,
        // the result is that the node is not a directory.
        assert!(matches!(
            v.lookup(dir.node, "secret"),
            Err(Errno::Stale | Errno::NotDir)
        ));
        assert_eq!(v.lookup(inner.node, "x"), Err(Errno::Stale));
        assert!(matches!(
            v.read(dir.node, 0, 10),
            Err(Errno::Stale | Errno::Invalid)
        ));
    }

    fn verdict(v: &Volume, name: &str, contents: &[u8]) -> Verdict {
        match v.backing.handle(Request::Offers(Offers {
            offers: vec![Offer {
                parent: ROOT,
                name: n(name),
                size: contents.len() as u64,
                digest: Digest::of(contents),
            }],
        })) {
            Reply::Offers(mut response) => response.verdicts.remove(0),
            other => panic!("expected verdicts, got {other:?}"),
        }
    }

    /// The digest that a filer records is of the contents at the time of the
    /// hash. The filer detects a rewrite that it did not do, also if the
    /// rewrite sets the size and modification time back.
    #[test]
    fn a_remembered_digest_does_not_outlive_its_contents() {
        let v = Volume::new();
        let at = v.dir().join("notes");
        std::fs::write(&at, b"aaaa").unwrap();
        assert!(matches!(verdict(&v, "notes", b"aaaa"), Verdict::Same(_)));

        let mtime = std::fs::metadata(&at).unwrap().modified().unwrap();
        // Wait longer than one tick of the clock of all filesystems, so that the ctime changes.
        std::thread::sleep(Duration::from_millis(50));
        std::fs::write(&at, b"bbbb").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&at)
            .unwrap()
            .set_modified(mtime)
            .unwrap();

        assert!(
            matches!(
                verdict(&v, "notes", b"aaaa"),
                Verdict::Differs(Differs { digest: Some(d), .. }) if d == Digest::of(b"bbbb")
            ),
            "the old digest was trusted"
        );
    }

    #[test]
    fn an_offer_where_no_directory_is_is_refused() {
        let v = Volume::new();
        let file = v.create(ROOT, "file");
        let refused = v.backing.handle(Request::Offers(Offers {
            offers: vec![Offer {
                parent: file.node,
                name: n("inside"),
                size: 0,
                digest: Digest::of(b""),
            }],
        }));
        assert_eq!(
            refused,
            Reply::Offers(OffersResponse {
                verdicts: vec![Verdict::Refused(Errno::NotDir)]
            })
        );
    }

    #[test]
    fn a_put_given_up_on_leaves_no_partial() {
        let v = Volume::new();
        let put = Put {
            parent: ROOT,
            name: n("notes"),
            size: 1,
            mode: 0o644,
            mtime: Time { secs: 0, nanos: 0 },
        };
        let (partial, _file) = v.backing.begin_put(&put).unwrap();
        assert_eq!(std::fs::read_dir(v.dir()).unwrap().count(), 1);

        drop(partial);

        assert_eq!(std::fs::read_dir(v.dir()).unwrap().count(), 0);
    }

    #[test]
    fn an_oversized_write_is_refused() {
        let v = Volume::new();
        let file = v.create(ROOT, "big");
        let data = vec![0; MAX_IO_LEN as usize + 1];
        assert_eq!(v.write(file.node, 0, &data), Err(Errno::Invalid));
    }
}
