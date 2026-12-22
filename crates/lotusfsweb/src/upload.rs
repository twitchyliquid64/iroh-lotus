//! Writes the files from a browser form into a directory.
//!
//! Each file is written under a temporary name in the destination
//! directory, `.<random>.lotusfsweb-part`. When all of the file has arrived,
//! it is fsynced and then renamed over its destination name. Thus an upload
//! that stops before it completes (for example, a closed tab or a lost
//! connection) does not change the file that was there. The editor saves
//! a file in the same way ([`replace`]).
//!
//! The form is a plain form, outside htmx, because a large file takes longer
//! than the 60 s that htmx gives a request.

use std::{io, pin::pin, sync::Arc};

use axum::extract::multipart::{Field, Multipart};
use filer_client::{
    CopyError, Session,
    proto::fs::{Attr, Create, Errno, Fsync, Kind, Lookup, Name, NodeId, Rename, Request, Unlink},
};
use tokio::{io::AsyncRead, runtime::Handle};
use tokio_stream::StreamExt;
use tokio_util::io::StreamReader;

use crate::Error;

/// The form field that contains the files.
pub const FIELD: &str = "file";

/// The suffix of the name of a file that is not yet complete.
pub const PARTIAL_SUFFIX: &str = ".lotusfsweb-part";

/// The permissions of a new file. These are the permissions that the `>` of
/// a shell gives with the usual umask.
pub const FILE_MODE: u32 = 0o644;

/// Finds `name` in the directory `parent`.
pub async fn lookup(session: &Session, parent: NodeId, name: &Name) -> Result<Attr, Error> {
    session
        .attr(Request::Lookup(Lookup {
            parent,
            name: name.clone(),
        }))
        .await
        .map_err(Error::Filer)
}

/// Finds `name` in the directory `parent`, if the entry exists.
pub async fn find(session: &Session, parent: NodeId, name: &Name) -> Result<Option<Attr>, Error> {
    match lookup(session, parent, name).await {
        Ok(attr) => Ok(Some(attr)),
        Err(Error::Filer(e)) if e.errno() == Some(Errno::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// A file that is not yet complete, under its temporary name. If it is
/// dropped before it is [`kept`](Self::keep), it is removed. This is true
/// for all causes of a stopped upload, also an abandoned request: hyper
/// drops the request future when the browser disconnects, and no code runs
/// after that. Thus the `Drop` spawns the unlink.
struct Partial {
    session: Arc<Session>,
    parent: NodeId,
    node: NodeId,
    /// `None` after the file is kept.
    name: Option<Name>,
}

impl Partial {
    /// Creates an empty file in `parent` with the permissions `mode`.
    async fn create(session: Arc<Session>, parent: NodeId, mode: u32) -> Result<Self, Error> {
        let name = Name::try_new(format!(".{:016x}{PARTIAL_SUFFIX}", rand::random::<u64>()))
            .expect("a dot, hex digits and a suffix are a name");
        let node = session
            .attr(Request::Create(Create {
                parent,
                name: name.clone(),
                mode,
                exclusive: true,
            }))
            .await?
            .node;
        Ok(Self {
            session,
            parent,
            node,
            name: Some(name),
        })
    }

    /// Moves the file to `name` in the same directory, and replaces the
    /// entry that is there.
    async fn keep(mut self, name: &Name) -> Result<(), Error> {
        let partial = self.name.clone().expect("kept once, by value");
        self.session
            .done(Request::Rename(Rename {
                parent: self.parent,
                name: partial,
                new_parent: self.parent,
                new_name: name.clone(),
            }))
            .await?;
        self.name = None;
        Ok(())
    }
}

impl Drop for Partial {
    fn drop(&mut self) {
        let Some(name) = self.name.take() else {
            return;
        };
        // If there is no runtime, the process is stopping. The file stays.
        let Ok(runtime) = Handle::try_current() else {
            return;
        };
        let session = self.session.clone();
        let parent = self.parent;
        runtime.spawn(async move {
            let removed = session
                .done(Request::Unlink(Unlink {
                    parent,
                    name: name.clone(),
                }))
                .await;
            if let Err(error) = removed {
                tracing::warn!(%name, %error, "an unfinished upload was left behind");
            }
        });
    }
}

/// Writes each file in `form` into the directory `dir`, under the name that
/// the browser gave it. Returns the names of the files.
pub async fn receive(
    session: &Arc<Session>,
    dir: NodeId,
    mut form: Multipart,
) -> Result<Vec<Name>, Error> {
    let mut stored = Vec::new();
    let failed = loop {
        let field = match form.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break None,
            Err(e) => break Some(Error::Upload(io::Error::other(e))),
        };
        // A file input with no file chosen still submits a part, with no name.
        let file_name = field.file_name().unwrap_or_default();
        if field.name() != Some(FIELD) || file_name.is_empty() {
            continue;
        }
        let Ok(name) = Name::try_new(file_name) else {
            break Some(Error::Invalid(format!(
                "`{file_name}` is not a name a file can have"
            )));
        };
        match store(session, dir, &name, field).await {
            Ok(()) => stored.push(name),
            Err(e) => break Some(e),
        }
    };
    match failed {
        None if stored.is_empty() => Err(Error::Invalid("no file was chosen".into())),
        None => Ok(stored),
        Some(error) if stored.is_empty() => Err(error),
        Some(error) => Err(Error::Halfway {
            done: format!("uploaded {}", listed(&stored)),
            source: Box::new(error),
        }),
    }
}

/// Returns `names` as a list in a sentence.
pub fn listed(names: &[Name]) -> String {
    names
        .iter()
        .map(Name::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Writes the data of `field` to `name` in `dir`.
async fn store(
    session: &Arc<Session>,
    dir: NodeId,
    name: &Name,
    field: Field<'_>,
) -> Result<(), Error> {
    let body = StreamReader::new(field.map(|chunk| chunk.map_err(io::Error::other)));
    replace(session, dir, name, pin!(body)).await
}

/// Writes all of `body` to `name` in `dir`, and replaces a file or symlink
/// that is there. The new file gets the permissions of a replaced file.
pub async fn replace(
    session: &Arc<Session>,
    dir: NodeId,
    name: &Name,
    body: impl AsyncRead + Unpin,
) -> Result<(), Error> {
    let mode = match find(session, dir, name).await? {
        Some(attr) if attr.kind == Kind::Dir => {
            return Err(Error::Invalid(format!("{name} is a directory")));
        }
        Some(attr) if attr.kind == Kind::File => attr.mode,
        Some(_) | None => FILE_MODE,
    };
    let partial = Partial::create(session.clone(), dir, mode).await?;
    session
        .write_all(partial.node, body)
        .await
        .map_err(|e| match e {
            CopyError::Read(source) => Error::Upload(source),
            CopyError::Filer(e) => Error::Filer(e),
        })?;
    session
        .done(Request::Fsync(Fsync { node: partial.node }))
        .await?;
    partial.keep(name).await
}
