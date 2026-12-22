//! A session is a connection to one volume on one filer. The session
//! reconnects each time the connection is lost.
//!
//! The session asks its locator for the address of the filer before each
//! dial. Thus a session follows a filer that moves. On each new connection,
//! the session signs a delegation from the device to the endpoint, for the
//! ALPN of the connection.
//!
//! The filer keeps no state per connection. When a session loses its
//! connection, the next operation dials again and continues with the same
//! node ids. An operation that is cut off before it was sent is sent again
//! on a new connection. If the connection is lost after an operation was
//! sent, the filer may or may not have done the operation:
//!  - An operation that changes nothing is sent again.
//!  - An operation that changes something is reported as failed. The
//!    caller decides what to do.
//!  - A put ([`Session::put`]) is the exception. It is the only operation
//!    that changes something and that the session does again. It starts
//!    again from a new `open`, because a put replaces all of the file or
//!    nothing.

use std::{io, time::Duration};

use filer_proto::VolumeName;
use filer_proto::{
    Close, FrameError, Framing, Hello, Mode, Welcome,
    fs::{
        Attr, ByteBuf, DirEntry, DirPage, Errno, Kind, Lookup, MAX_DIR_PAGE, MAX_IO_LEN, Mkdir,
        Name, NodeId, ReadDir, Reply, Request, Write,
    },
    link::{Link, Outbound},
    push::{Offer, Offers, Put, Sealed, Verdict},
    read_frame, write_frame,
};
use iroh::{
    Endpoint,
    endpoint::{ConnectOptions, Connection, ConnectionError},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    sync::Mutex,
    time::timeout,
};

use lotus_auth::{AuthError, DeviceKey};

use crate::{Locate, LocateError};

/// The time the filer has to send its close reason after it closes the connection.
const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// The reason why an operation did not return the requested result.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("finding the filer")]
    Locate(#[source] LocateError),
    #[error("signing the delegation for the connection")]
    Delegate(#[source] AuthError),
    #[error("connecting to the filer")]
    Connect(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The filer closed the connection, with this reason.
    #[error("the filer refused: {}", String::from_utf8_lossy(.0.reason()))]
    Refused(Close),
    /// The connection was lost for a reason outside the protocol.
    #[error("the connection to the filer was lost")]
    Lost(#[source] ConnectionError),
    #[error("talking to the filer")]
    Frame(#[source] FrameError),
    /// The filer did the operation and the operation failed.
    #[error("the filer answered {0:?}")]
    Op(Errno),
    /// The filer sent a reply that is not valid for the operation.
    #[error("the filer answered out of turn")]
    Unexpected,
    /// The filer is older than the operation and does not support it.
    #[error("the filer speaks protocol revision {has}; this needs {needs}: upgrade filerd")]
    Outdated { has: u32, needs: u32 },
}

impl Error {
    /// The failure that the filer reported for the operation. Returns `None`
    /// for other errors.
    pub fn errno(&self) -> Option<Errno> {
        match self {
            Error::Op(errno) => Some(*errno),
            _ => None,
        }
    }
}

/// The reason why a copy into a file of a volume stopped.
#[derive(Debug, thiserror::Error)]
pub enum CopyError {
    /// The source of the copy could not be read.
    #[error("reading what to write")]
    Read(#[source] io::Error),
    #[error(transparent)]
    Filer(#[from] Error),
}

/// The way an attempt at a put failed before it got a reply.
enum PutCut {
    /// The source of the put could not be read.
    Read(io::Error),
    Cut(Error),
}

/// Sends the header of `put`, `put.size` bytes of `input` and their digest,
/// and then ends the stream. If this fails, `send` is dropped without a
/// digest, and thus reset. The filer then never moves the received bytes
/// into place.
async fn send_put(
    mut send: Outbound,
    put: &Put,
    input: impl AsyncRead + Unpin,
) -> Result<(), PutCut> {
    write_frame(&mut send, &Request::Put(put.clone()))
        .await
        .map_err(|e| PutCut::Cut(Error::Frame(e)))?;
    let mut hasher = blake3::Hasher::new();
    let mut body = input.take(put.size);
    let mut buf = vec![0; MAX_IO_LEN as usize];
    loop {
        let n = body.read(&mut buf).await.map_err(PutCut::Read)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        send.write_all(&buf[..n])
            .await
            .map_err(|e| PutCut::Cut(Error::Frame(FrameError::Io(e))))?;
    }
    if body.limit() > 0 {
        return Err(PutCut::Read(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the file shrank while it was being put",
        )));
    }
    let sealed = Sealed {
        digest: hasher.finalize().into(),
    };
    write_frame(&mut send, &sealed)
        .await
        .map_err(|e| PutCut::Cut(Error::Frame(e)))?;
    send.finish()
        .await
        .map_err(|e| PutCut::Cut(Error::Frame(FrameError::Io(e))))
}

/// The way an attempt at an operation failed before it got a reply.
struct Cut {
    error: Error,
    /// True if the request possibly got to the filer.
    sent: bool,
}

/// One volume on one filer.
#[derive(Debug)]
pub struct Session {
    endpoint: Endpoint,
    device: DeviceKey,
    volume: VolumeName,
    locate: Box<dyn Locate>,
    /// The current connection and its welcome. It is `None` before the first
    /// use and after the connection is lost.
    link: Mutex<Option<(Link, Welcome)>>,
}

impl Session {
    /// A session for `volume`. It dials from `endpoint` to the filer address
    /// that `locate` gives, and speaks for `device`: each connection carries
    /// a fresh delegation from `device` to `endpoint`. It does not dial until
    /// a connection is necessary. See [`connect`](Self::connect).
    pub fn new(
        endpoint: Endpoint,
        device: DeviceKey,
        volume: VolumeName,
        locate: impl Locate + 'static,
    ) -> Self {
        Self {
            endpoint,
            device,
            volume,
            locate: Box::new(locate),
            link: Mutex::new(None),
        }
    }

    /// The volume of the session.
    pub fn volume(&self) -> &VolumeName {
        &self.volume
    }

    /// Makes sure that there is a connection, and returns the permissions
    /// that the filer gives on it.
    pub async fn connect(&self) -> Result<Mode, Error> {
        self.welcome().await.map(|welcome| welcome.mode)
    }

    /// Makes sure that there is a connection, and returns the welcome from
    /// the filer: its permissions and its protocol revision.
    pub async fn welcome(&self) -> Result<Welcome, Error> {
        self.link().await.map(|(_, welcome)| welcome)
    }

    /// Makes sure that there is a connection, and returns the framing of
    /// its streams.
    pub async fn framing(&self) -> Result<Framing, Error> {
        self.link().await.map(|(link, _)| link.framing())
    }

    /// Fails if the filer does not support protocol revision `needs`.
    pub async fn require(&self, needs: u32) -> Result<(), Error> {
        match self.welcome().await?.revision() {
            has if has < needs => Err(Error::Outdated { has, needs }),
            _ => Ok(()),
        }
    }

    /// The current connection. If there is no connection, it dials and gets
    /// a welcome first.
    async fn link(&self) -> Result<(Link, Welcome), Error> {
        let mut held = self.link.lock().await;
        if let Some((link, welcome)) = held.as_ref()
            && link.connection().close_reason().is_none()
        {
            return Ok((link.clone(), *welcome));
        }
        let filer = service_ledger::Locate::locate(&*self.locate, &self.volume)
            .await
            .map_err(Error::Locate)?;
        relay_ledger::vouch(&self.endpoint, &self.device, &filer).await;
        // The filer selects the first ALPN that it supports. An older filer selects plain.
        let [preferred, fallbacks @ ..] = Framing::ALL;
        let options = ConnectOptions::new()
            .with_additional_alpns(fallbacks.map(|f| f.alpn().to_vec()).to_vec());
        let conn = self
            .endpoint
            .connect_with_opts(filer, preferred.alpn(), options)
            .await
            .map_err(|e| Error::Connect(Box::new(e)))?
            .await
            .map_err(|e| Error::Connect(Box::new(e)))?;
        let link = Link::new(conn).map_err(|e| Error::Connect(Box::new(e)))?;
        let hello = Hello {
            volume: self.volume.clone(),
            delegation: lotus_auth::delegate(
                &self.device,
                self.endpoint.id(),
                link.framing().alpn(),
                lotus_auth::TTL,
                std::time::SystemTime::now(),
            )
            .map_err(Error::Delegate)?,
        };
        let welcome = Self::greet(&link, &hello).await?;
        tracing::debug!(
            volume = %self.volume,
            mode = %welcome.mode,
            revision = welcome.revision(),
            framing = %link.framing(),
            "connected to the filer"
        );
        *held = Some((link.clone(), welcome));
        Ok((link, welcome))
    }

    /// Sends the hello and reads the welcome from the filer.
    async fn greet(link: &Link, hello: &Hello) -> Result<Welcome, Error> {
        let conn = link.connection();
        let greeted = async {
            let (mut send, mut recv) = link.open().await.map_err(lost)?;
            write_frame(&mut send, hello).await.map_err(Error::Frame)?;
            send.finish()
                .await
                .map_err(|e| Error::Frame(FrameError::Io(e)))?;
            read_frame::<Welcome, _>(&mut recv)
                .await
                .map_err(Error::Frame)
        };
        match greeted.await {
            Ok(welcome) => Ok(welcome),
            // A filer refuses by closing the connection. Here, that shows as
            // a broken stream. The close contains the reason.
            Err(error) => Err(match timeout(CLOSE_GRACE, conn.closed()).await {
                Ok(closed) => lost(closed),
                Err(_) => error,
            }),
        }
    }

    /// Forgets `conn` as the current connection, unless a different
    /// connection already replaced it.
    async fn drop_link(&self, conn: &Connection) {
        let mut held = self.link.lock().await;
        if held
            .as_ref()
            .is_some_and(|(link, _)| link.connection().stable_id() == conn.stable_id())
        {
            *held = None;
        }
    }

    /// Makes one attempt at `request` over the current connection.
    async fn attempt(&self, request: &Request) -> Result<Reply, Cut> {
        let unsent = |error| Cut { error, sent: false };
        let (link, _) = self.link().await.map_err(unsent)?;
        let conn = link.connection();
        let (mut send, mut recv) = match link.open().await {
            Ok(stream) => stream,
            Err(e) => {
                self.drop_link(conn).await;
                return Err(unsent(lost(e)));
            }
        };
        let answered = async {
            write_frame(&mut send, request).await?;
            send.finish().await.map_err(FrameError::Io)?;
            read_frame::<Reply, _>(&mut recv).await
        };
        match answered.await {
            Ok(reply) => Ok(reply),
            Err(error) => {
                // If only the stream broke, the connection stays open. If
                // the connection broke, the connection has the reason.
                let error = match conn.close_reason() {
                    Some(closed) => {
                        self.drop_link(conn).await;
                        lost(closed)
                    }
                    None => Error::Frame(error),
                };
                Err(Cut { error, sent: true })
            }
        }
    }

    /// Does `request` and returns the reply from the filer, which can be a
    /// [`Reply::Error`].
    pub async fn call(&self, request: Request) -> Result<Reply, Error> {
        match self.attempt(&request).await {
            Ok(reply) => Ok(reply),
            Err(Cut { sent, error }) if sent && request.mutates() => Err(error),
            Err(Cut { error, .. }) => {
                tracing::debug!(%error, "retrying on a fresh connection");
                self.attempt(&request).await.map_err(|cut| cut.error)
            }
        }
    }

    /// Does a request whose reply is the attributes of a node.
    pub async fn attr(&self, request: Request) -> Result<Attr, Error> {
        match self.call(request).await? {
            Reply::Attr(attr) => Ok(attr),
            other => Err(unexpected(other)),
        }
    }

    /// Does a request whose reply has no data.
    pub async fn done(&self, request: Request) -> Result<(), Error> {
        match self.call(request).await? {
            Reply::Done(_) => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    /// Does a request whose reply is file contents.
    pub async fn data(&self, request: Request) -> Result<ByteBuf, Error> {
        match self.call(request).await? {
            Reply::Data(data) => Ok(data),
            other => Err(unexpected(other)),
        }
    }

    /// Does a request whose reply is the target of a symlink.
    pub async fn link_target(&self, request: Request) -> Result<String, Error> {
        match self.call(request).await? {
            Reply::Link(target) => Ok(target),
            other => Err(unexpected(other)),
        }
    }

    /// Does a request whose reply is a page of a listing.
    pub async fn dir_page(&self, request: Request) -> Result<DirPage, Error> {
        match self.call(request).await? {
            Reply::Dir(page) => Ok(page),
            other => Err(unexpected(other)),
        }
    }

    /// All entries of the directory `node`, in name order.
    pub async fn list(&self, node: NodeId) -> Result<Vec<DirEntry>, Error> {
        let mut entries: Vec<DirEntry> = Vec::new();
        loop {
            let page = self
                .dir_page(Request::ReadDir(ReadDir {
                    node,
                    after: entries.last().map(|entry| entry.name.clone()),
                    limit: MAX_DIR_PAGE,
                }))
                .await?;
            // A page that has no entries but says that more follow would cause an endless loop.
            let more = page.more && !page.entries.is_empty();
            entries.extend(page.entries);
            if !more {
                return Ok(entries);
            }
        }
    }

    /// What the filer has at the destination of each of `offers`, in the
    /// same order. A maximum of [`MAX_OFFERS`](filer_proto::push::MAX_OFFERS).
    pub async fn offers(&self, offers: Vec<Offer>) -> Result<Vec<Verdict>, Error> {
        let count = offers.len();
        match self.call(Request::Offers(Offers { offers })).await? {
            Reply::Offers(response) if response.verdicts.len() == count => Ok(response.verdicts),
            other => Err(unexpected(other)),
        }
    }

    /// Writes all of the file that `put` names, from the reader that `open`
    /// returns. It sends exactly `put.size` bytes. The filer moves the file
    /// into place only after it gets all the bytes. If the connection is
    /// lost during the put, the put is sent again one time, from a new
    /// `open`. A put replaces all of the file or nothing, so two puts have
    /// the same result as one.
    pub async fn put<R, Opening>(
        &self,
        put: Put,
        // Not an `AsyncFn`: with that, a future that holds a put is not `Send`.
        open: impl Fn() -> Opening,
    ) -> Result<Attr, CopyError>
    where
        R: AsyncRead + Unpin,
        Opening: Future<Output = io::Result<R>>,
    {
        let reply = match self.attempt_put(&put, &open).await {
            Err(PutCut::Cut(error)) => {
                tracing::debug!(%error, "putting again on a fresh connection");
                self.attempt_put(&put, &open).await
            }
            first => first,
        };
        match reply {
            Ok(Reply::Attr(attr)) => Ok(attr),
            Ok(other) => Err(unexpected(other).into()),
            Err(PutCut::Read(e)) => Err(CopyError::Read(e)),
            Err(PutCut::Cut(e)) => Err(e.into()),
        }
    }

    /// Makes one attempt at `put` over the current connection.
    async fn attempt_put<R, Opening>(
        &self,
        put: &Put,
        open: &impl Fn() -> Opening,
    ) -> Result<Reply, PutCut>
    where
        R: AsyncRead + Unpin,
        Opening: Future<Output = io::Result<R>>,
    {
        let input = open().await.map_err(PutCut::Read)?;
        let (link, _) = self.link().await.map_err(PutCut::Cut)?;
        let conn = link.connection();
        let (send, mut recv) = match link.open().await {
            Ok(stream) => stream,
            Err(e) => {
                self.drop_link(conn).await;
                return Err(PutCut::Cut(lost(e)));
            }
        };
        let unsent = match send_put(send, put, input).await {
            Ok(()) => None,
            Err(PutCut::Cut(e)) => Some(e),
            Err(read @ PutCut::Read(_)) => return Err(read),
        };
        // A filer that refuses during the put stops the stream and replies
        // immediately. Thus read the reply, also if not all bytes were sent.
        match read_frame::<Reply, _>(&mut recv).await {
            Ok(reply) => Ok(reply),
            Err(error) => Err(PutCut::Cut(match conn.close_reason() {
                Some(closed) => {
                    self.drop_link(conn).await;
                    lost(closed)
                }
                None => unsent.unwrap_or(Error::Frame(error)),
            })),
        }
    }

    /// Writes all of `input` into the file `node` from the start of the
    /// file, one request at a time. Returns the number of bytes written.
    /// The bytes of the file after that point do not change. Each request
    /// contains a maximum of [`MAX_IO_LEN`] bytes. `lotusfs put` from
    /// standard input and an upload of `lotusfsweb` both write through this
    /// function.
    pub async fn write_all(
        &self,
        node: NodeId,
        mut input: impl AsyncRead + Unpin,
    ) -> Result<u64, CopyError> {
        let mut offset = 0;
        loop {
            let mut chunk = Vec::new();
            (&mut input)
                .take(MAX_IO_LEN.into())
                .read_to_end(&mut chunk)
                .await
                .map_err(CopyError::Read)?;
            if chunk.is_empty() {
                return Ok(offset);
            }
            let len = chunk.len() as u64;
            self.done(Request::Write(Write {
                node,
                offset,
                data: ByteBuf::from(chunk),
            }))
            .await?;
            offset += len;
        }
    }

    /// Finds the node at `path`, which is a `/`-separated path from the root.
    /// It skips empty segments, so `/a//b/` is `a/b`. A segment that is not
    /// a name, such as `..`, gives [`Errno::Invalid`].
    pub async fn walk(&self, path: &str) -> Result<Attr, Error> {
        let mut at = self
            .attr(Request::GetAttr(filer_proto::fs::GetAttr {
                node: NodeId::ROOT,
            }))
            .await?;
        for segment in path.split('/').filter(|segment| !segment.is_empty()) {
            let name = Name::try_new(segment).map_err(|_| Error::Op(Errno::Invalid))?;
            at = self
                .attr(Request::Lookup(Lookup {
                    parent: at.node,
                    name,
                }))
                .await?;
        }
        Ok(at)
    }

    /// Finds `name` in the directory `parent`.
    pub async fn lookup(&self, parent: NodeId, name: &Name) -> Result<Attr, Error> {
        self.attr(Request::Lookup(Lookup {
            parent,
            name: name.clone(),
        }))
        .await
    }

    /// Returns the directory `name` in `parent`, and whether this call made
    /// it. Makes the directory with the permission bits `mode` if it is
    /// missing. A node there that is not a directory gives [`Errno::NotDir`].
    pub async fn ensure_dir(
        &self,
        parent: NodeId,
        name: &Name,
        mode: u32,
    ) -> Result<(Attr, bool), Error> {
        let make = Request::Mkdir(Mkdir {
            parent,
            name: name.clone(),
            mode,
        });
        let (found, created) = match self.lookup(parent, name).await {
            Err(e) if e.errno() == Some(Errno::NotFound) => match self.attr(make).await {
                // Another client made the directory after the lookup.
                Err(e) if e.errno() == Some(Errno::Exists) => {
                    (self.lookup(parent, name).await?, false)
                }
                made => (made?, true),
            },
            found => (found?, false),
        };
        match found.kind {
            Kind::Dir => Ok((found, created)),
            Kind::File | Kind::Symlink => Err(Error::Op(Errno::NotDir)),
        }
    }
}

/// The error for a closed connection. If the filer gave a protocol close
/// code, the error is that reason. Otherwise, the error is the loss itself.
fn lost(closed: ConnectionError) -> Error {
    match &closed {
        ConnectionError::ApplicationClosed(close) => {
            Close::from_code(close.error_code.into_inner())
                .map_or(Error::Lost(closed), Error::Refused)
        }
        _ => Error::Lost(closed),
    }
}

fn unexpected(reply: Reply) -> Error {
    match reply {
        Reply::Error(errno) => Error::Op(errno),
        _ => Error::Unexpected,
    }
}
