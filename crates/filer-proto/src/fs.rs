//! The filesystem operations of a connection, after the filer sends a welcome.
//!
//! Each operation is one bidirectional stream. The client opens the stream,
//! sends one [`Request`] frame, and reads one [`Reply`] frame. Streams are
//! independent, so operations run concurrently and no operation waits for
//! another.
//!
//! The set of operations is the set that a FUSE filesystem needs, without
//! open and release.
//!
//! The filer keeps no state per connection. Each operation names its file by
//! the [`NodeId`] of the file. There is no open and no handle. Thus a client
//! that reconnects continues with the ids that it has. If the filer does not
//! know an id, it replies [`Errno::Stale`]. The client then looks up the file
//! again from a directory that it still knows. The root is the last fallback.
//!
//! The protocol does not send ownership. The filer serves all clients as one
//! local user. A client shows the files that it mounts as owned by the user
//! that mounted them.

use cbor2::Cbor;
use nutype::nutype;

use crate::push::{Offers, OffersResponse, Put};
/// File contents on the wire, as one byte string.
pub use serde_bytes::ByteBuf;

/// The maximum number of bytes that one [`Read`] returns or one [`Write`] contains.
pub const MAX_IO_LEN: u32 = 512 * 1024;

/// The maximum number of entries in one [`DirPage`].
pub const MAX_DIR_PAGE: u32 = 1024;

/// The maximum length of a [`Name`], in bytes.
pub const MAX_NAME_LEN: usize = 255;

/// The maximum length of the target of a symlink, in bytes.
pub const MAX_TARGET_LEN: usize = 4096;

/// A file, directory or symlink on a volume.
///
/// The id does not change while the file exists, across connections and
/// filer restarts. Otherwise the id is opaque: a client only compares ids and
/// sends them back to the filer. An id is valid only on the filer that gave
/// it. On another filer that serves the volume, each id except
/// [`ROOT`](Self::ROOT) gets [`Errno::Stale`].
///
/// The id has two parts, as a FUSE inode has. After a file is removed, its
/// number can go to a new file. The generation makes the new file different
/// from the old file. Thus if a client keeps an id after its file is removed,
/// the id gets [`Errno::Stale`] and does not get to the new file.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId {
    #[cbor(key = 1)]
    ino: u64,
    #[cbor(key = 2)]
    generation: u64,
}

impl NodeId {
    /// The root directory of the volume.
    pub const ROOT: NodeId = NodeId::new(1, 0);

    /// The id with the number `ino` and the generation `generation`.
    pub const fn new(ino: u64, generation: u64) -> Self {
        Self { ino, generation }
    }

    /// The number of the id. At one time, no two files on a volume have the same number.
    pub const fn ino(self) -> u64 {
        self.ino
    }

    /// Tells apart the files that had this number at different times, and
    /// the files of different filers.
    pub const fn generation(self) -> u64 {
        self.generation
    }
}

/// The name of one entry in a directory. A name is not empty, has no `/` or
/// NUL, and is not `.` or `..`. Thus a name is never a path. Decoding
/// validates the name, so no request that decodes can contain a path.
///
/// A name must be UTF-8. The filer does not serve a file whose name is not UTF-8.
#[nutype(
    validate(predicate = |name| {
        !name.is_empty()
            && name.len() <= MAX_NAME_LEN
            && name != "."
            && name != ".."
            && !name.bytes().any(|b| b == b'/' || b == 0)
    }),
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        AsRef,
        Display,
        Serialize,
        Deserialize
    )
)]
pub struct Name(String);

impl Name {
    /// The name as text.
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

/// The kind of a node. The filer does not serve other kinds that a directory
/// can contain, such as devices, sockets and fifos.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    File,
    Dir,
    Symlink,
}

/// A point in time, as seconds and nanoseconds since the Unix epoch.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    #[cbor(key = 1)]
    pub secs: i64,
    #[cbor(key = 2)]
    pub nanos: u32,
}

/// The attributes of a node, as the filer knows them.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct Attr {
    #[cbor(key = 1)]
    pub node: NodeId,
    #[cbor(key = 2)]
    pub kind: Kind,
    /// The length in bytes. For a symlink, the length of the target.
    #[cbor(key = 3)]
    pub size: u64,
    /// Only the permission bits. The maximum is `0o7777`.
    #[cbor(key = 4)]
    pub mode: u32,
    #[cbor(key = 5)]
    pub nlink: u32,
    #[cbor(key = 6)]
    pub atime: Time,
    #[cbor(key = 7)]
    pub mtime: Time,
    #[cbor(key = 8)]
    pub ctime: Time,
}

/// Finds `name` in the directory `parent`. The reply is [`Reply::Attr`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Lookup {
    #[cbor(key = 1)]
    pub parent: NodeId,
    #[cbor(key = 2)]
    pub name: Name,
}

/// Gets the attributes of `node`. The reply is [`Reply::Attr`].
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct GetAttr {
    #[cbor(key = 1)]
    pub node: NodeId,
}

/// Changes the attributes of `node` that are set here. The other attributes
/// do not change. The reply is [`Reply::Attr`], with the node after the change.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct SetAttr {
    #[cbor(key = 1)]
    pub node: NodeId,
    /// The permission bits.
    #[cbor(key = 2)]
    pub mode: Option<u32>,
    /// The length to truncate or extend a file to.
    #[cbor(key = 3)]
    pub size: Option<u64>,
    #[cbor(key = 4)]
    pub atime: Option<Time>,
    #[cbor(key = 5)]
    pub mtime: Option<Time>,
}

/// Lists the directory `node`, in name order. The reply is [`Reply::Dir`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct ReadDir {
    #[cbor(key = 1)]
    pub node: NodeId,
    /// The last name of the previous page. The listing continues after this
    /// name. `None` starts at the beginning. The cursor is a name, so a
    /// listing continues correctly when the directory changes.
    #[cbor(key = 2)]
    pub after: Option<Name>,
    /// The maximum number of entries to return. The limit is [`MAX_DIR_PAGE`].
    #[cbor(key = 3)]
    pub limit: u32,
}

/// Reads a maximum of `len` bytes of the file `node`, from `offset`. The
/// reply is [`Reply::Data`]. It is shorter than `len` only at the end of the
/// file.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct Read {
    #[cbor(key = 1)]
    pub node: NodeId,
    #[cbor(key = 2)]
    pub offset: u64,
    /// The limit is [`MAX_IO_LEN`].
    #[cbor(key = 3)]
    pub len: u32,
}

/// Writes `data` into the file `node` at `offset`. It writes all of `data` or
/// none of it. The reply is [`Reply::Done`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Write {
    #[cbor(key = 1)]
    pub node: NodeId,
    #[cbor(key = 2)]
    pub offset: u64,
    /// A maximum of [`MAX_IO_LEN`] bytes.
    #[cbor(key = 3)]
    pub data: ByteBuf,
}

/// Creates the file `name` in `parent`, or finds the file that is already
/// there. The reply is [`Reply::Attr`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Create {
    #[cbor(key = 1)]
    pub parent: NodeId,
    #[cbor(key = 2)]
    pub name: Name,
    #[cbor(key = 3)]
    pub mode: u32,
    /// Refuse with [`Errno::Exists`] if the name is already used.
    #[cbor(key = 4)]
    pub exclusive: bool,
}

/// Creates the directory `name` in `parent`. The reply is [`Reply::Attr`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Mkdir {
    #[cbor(key = 1)]
    pub parent: NodeId,
    #[cbor(key = 2)]
    pub name: Name,
    #[cbor(key = 3)]
    pub mode: u32,
}

/// Removes the file or symlink `name` from `parent`. The reply is
/// [`Reply::Done`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Unlink {
    #[cbor(key = 1)]
    pub parent: NodeId,
    #[cbor(key = 2)]
    pub name: Name,
}

/// Removes the empty directory `name` from `parent`. The reply is
/// [`Reply::Done`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Rmdir {
    #[cbor(key = 1)]
    pub parent: NodeId,
    #[cbor(key = 2)]
    pub name: Name,
}

/// Moves `name` in `parent` to `new_name` in `new_parent`. It replaces the
/// node that is already there. The node keeps its id. The reply is
/// [`Reply::Done`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Rename {
    #[cbor(key = 1)]
    pub parent: NodeId,
    #[cbor(key = 2)]
    pub name: Name,
    #[cbor(key = 3)]
    pub new_parent: NodeId,
    #[cbor(key = 4)]
    pub new_name: Name,
}

/// Creates the symlink `name` in `parent`, which points to `target`. The
/// filer stores the target and never follows it. The reply is
/// [`Reply::Attr`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Symlink {
    #[cbor(key = 1)]
    pub parent: NodeId,
    #[cbor(key = 2)]
    pub name: Name,
    /// A maximum of [`MAX_TARGET_LEN`] bytes.
    #[cbor(key = 3)]
    pub target: String,
}

/// Reads the target of the symlink `node`. The reply is [`Reply::Link`].
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct ReadLink {
    #[cbor(key = 1)]
    pub node: NodeId,
}

/// Writes the contents of the file `node` to stable storage. The reply is
/// [`Reply::Done`].
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct Fsync {
    #[cbor(key = 1)]
    pub node: NodeId,
}

/// One operation on a volume.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Lookup(Lookup),
    GetAttr(GetAttr),
    SetAttr(SetAttr),
    ReadDir(ReadDir),
    Read(Read),
    Write(Write),
    Create(Create),
    Mkdir(Mkdir),
    Unlink(Unlink),
    Rmdir(Rmdir),
    Rename(Rename),
    Symlink(Symlink),
    ReadLink(ReadLink),
    Fsync(Fsync),
    Offers(Offers),
    /// The only operation whose stream is not one frame in each direction.
    /// Its stream contains the bytes of the file after the request, then a
    /// [`Sealed`](crate::push::Sealed) frame. See [`push`](crate::push).
    Put(Put),
}

impl Request {
    /// Returns true if the operation changes the volume. Such an operation
    /// needs [`Mode::ReadWrite`](crate::Mode::ReadWrite).
    pub fn mutates(&self) -> bool {
        match self {
            Request::Lookup(_)
            | Request::GetAttr(_)
            | Request::ReadDir(_)
            | Request::Read(_)
            | Request::ReadLink(_)
            | Request::Offers(_) => false,
            Request::SetAttr(_)
            | Request::Write(_)
            | Request::Create(_)
            | Request::Mkdir(_)
            | Request::Unlink(_)
            | Request::Rmdir(_)
            | Request::Rename(_)
            | Request::Symlink(_)
            | Request::Fsync(_)
            | Request::Put(_) => true,
        }
    }
}

/// One entry of a directory listing.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct DirEntry {
    #[cbor(key = 1)]
    pub name: Name,
    #[cbor(key = 2)]
    pub attr: Attr,
}

/// One page of a directory listing.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct DirPage {
    #[cbor(key = 1)]
    pub entries: Vec<DirEntry>,
    /// True if there are more names after the last name on this page.
    #[cbor(key = 2)]
    pub more: bool,
}

/// The reply to a [`Request`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Attr(Attr),
    Dir(DirPage),
    Data(ByteBuf),
    Link(String),
    Done(Done),
    Error(Errno),
    Offers(OffersResponse),
}

/// The operation was done and has no data to return.
#[derive(Debug, Copy, Clone, Default, Cbor, PartialEq, Eq)]
pub struct Done {}

/// The reason why an operation was refused or failed.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Errno {
    /// No entry has that name.
    NotFound,
    /// The name is already used.
    Exists,
    /// The node is not a directory, but the operation needs a directory.
    NotDir,
    /// The node is a directory, but the operation cannot use a directory.
    IsDir,
    /// The directory is not empty.
    NotEmpty,
    /// The filer does not know the node id, or the node of the id was removed.
    /// Look up the node again.
    Stale,
    /// The client has only read permission.
    ReadOnly,
    /// The local user of the filer does not have permission for this operation on the file.
    Access,
    /// The request is not valid for the node that it names.
    Invalid,
    /// The volume is full.
    NoSpace,
    /// The file would be larger than the maximum file size of the volume.
    TooLarge,
    /// The operation would get to a different filesystem that is mounted
    /// inside the volume. The filer does not serve that filesystem.
    CrossDevice,
    /// The filer does not support this operation, or does not support it on
    /// this kind of node.
    Unsupported,
    /// The storage of the filer failed.
    Io,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{read_frame, write_frame};

    #[test]
    fn a_name_is_never_a_path() {
        assert!(Name::try_new("notes.txt").is_ok());
        assert!(Name::try_new("..hidden").is_ok());
        assert!(Name::try_new("").is_err());
        assert!(Name::try_new(".").is_err());
        assert!(Name::try_new("..").is_err());
        assert!(Name::try_new("a/b").is_err());
        assert!(Name::try_new("a\0b").is_err());
        assert!(Name::try_new("a".repeat(MAX_NAME_LEN + 1)).is_err());
    }

    #[tokio::test]
    async fn requests_and_replies_roundtrip() {
        let request = Request::Write(Write {
            node: NodeId::new(7, 1),
            offset: 3,
            data: ByteBuf::from(vec![0, 1, 2, 255]),
        });
        let reply = Reply::Dir(DirPage {
            entries: vec![DirEntry {
                name: Name::try_new("a").unwrap(),
                attr: Attr {
                    node: NodeId::new(9, 2),
                    kind: Kind::Symlink,
                    size: 4,
                    mode: 0o777,
                    nlink: 1,
                    atime: Time { secs: 1, nanos: 2 },
                    mtime: Time { secs: -3, nanos: 4 },
                    ctime: Time { secs: 5, nanos: 6 },
                },
            }],
            more: true,
        });

        let mut buf = Vec::new();
        write_frame(&mut buf, &request).await.unwrap();
        write_frame(&mut buf, &reply).await.unwrap();
        write_frame(&mut buf, &Reply::Done(Done {})).await.unwrap();
        write_frame(&mut buf, &Reply::Error(Errno::Stale))
            .await
            .unwrap();

        let mut reader = buf.as_slice();
        assert_eq!(
            read_frame::<Request, _>(&mut reader).await.unwrap(),
            request
        );
        assert_eq!(read_frame::<Reply, _>(&mut reader).await.unwrap(), reply);
        assert_eq!(
            read_frame::<Reply, _>(&mut reader).await.unwrap(),
            Reply::Done(Done {})
        );
        assert_eq!(
            read_frame::<Reply, _>(&mut reader).await.unwrap(),
            Reply::Error(Errno::Stale)
        );
    }

    /// File contents are sent as one byte string, not an array of integers.
    #[test]
    fn data_is_a_byte_string() {
        let data = vec![200u8; 1000];
        let encoded = wire::encode(&Reply::Data(ByteBuf::from(data))).unwrap();
        assert!(encoded.len() < 1020, "{} bytes", encoded.len());
    }

    #[tokio::test]
    async fn a_request_naming_a_path_does_not_decode() {
        #[derive(Cbor)]
        struct RawLookup {
            #[cbor(key = 1)]
            parent: u64,
            #[cbor(key = 2)]
            name: String,
        }
        #[derive(Cbor)]
        #[serde(rename_all = "snake_case")]
        enum RawRequest {
            Lookup(RawLookup),
        }
        let mut buf = Vec::new();
        write_frame(
            &mut buf,
            &RawRequest::Lookup(RawLookup {
                parent: 1,
                name: "../etc".to_owned(),
            }),
        )
        .await
        .unwrap();

        assert!(read_frame::<Request, _>(&mut buf.as_slice()).await.is_err());
    }
}
