//! A session: one volume on one filer, over a connection that is remade
//! as often as it has to be.
//!
//! The filer keeps nothing per connection, so a session that loses its
//! connection loses nothing with it: the next operation dials again and
//! carries on with the node ids it had. What cannot be papered over is an
//! operation cut off after it was sent — the filer may or may not have
//! carried it out. One that changes nothing is sent again; one that does
//! is reported as failed, for the caller to decide about.

use std::{io, time::Duration};

use filer_proto::VolumeName;
use filer_proto::{
    Close, FrameError, Framing, Hello, Mode, Welcome,
    fs::{
        Attr, ByteBuf, DirEntry, DirPage, Errno, Lookup, MAX_DIR_PAGE, MAX_IO_LEN, Name, NodeId,
        ReadDir, Reply, Request, Write,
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

use crate::{Locate, LocateError};

/// How long the filer gets to say why it hung up, once it has.
const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// Why an operation did not come back with what was asked for.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("finding the filer")]
    Locate(#[source] LocateError),
    #[error("connecting to the filer")]
    Connect(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The filer hung up on the connection, for the reason it gave.
    #[error("the filer refused: {}", String::from_utf8_lossy(.0.reason()))]
    Refused(Close),
    /// The connection went away for no reason of the protocol's.
    #[error("the connection to the filer was lost")]
    Lost(#[source] ConnectionError),
    #[error("talking to the filer")]
    Frame(#[source] FrameError),
    /// The filer carried the operation out and it failed.
    #[error("the filer answered {0:?}")]
    Op(Errno),
    /// The filer answered with something the operation does not end in.
    #[error("the filer answered out of turn")]
    Unexpected,
    /// The filer predates the operation.
    #[error("the filer speaks protocol revision {has}; this needs {needs}: upgrade filerd")]
    Outdated { has: u32, needs: u32 },
}

impl Error {
    /// The failure the filer reported for the operation, when that is
    /// what this is.
    pub fn errno(&self) -> Option<Errno> {
        match self {
            Error::Op(errno) => Some(*errno),
            _ => None,
        }
    }
}

/// Why copying into a file of a volume stopped.
#[derive(Debug, thiserror::Error)]
pub enum CopyError {
    /// What was being copied could not be read.
    #[error("reading what to write")]
    Read(#[source] io::Error),
    #[error(transparent)]
    Filer(#[from] Error),
}

/// How an attempt at a put failed short of an answer.
enum PutCut {
    /// What was being put could not be read.
    Read(io::Error),
    Cut(Error),
}

/// Sends `put`'s header, `put.size` bytes of `input` and their digest,
/// and ends the stream. Failing, `send` is dropped unsealed, so reset: the
/// filer never puts in place what it got.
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

/// How an attempt at an operation failed short of an answer.
struct Cut {
    error: Error,
    /// Whether the request may have reached the filer.
    sent: bool,
}

/// One volume on one filer.
#[derive(Debug)]
pub struct Session {
    endpoint: Endpoint,
    volume: VolumeName,
    locate: Box<dyn Locate>,
    /// The connection in use and how it was welcomed; `None` until first
    /// needed and after it is lost.
    link: Mutex<Option<(Link, Welcome)>>,
}

impl Session {
    /// A session for `volume`, dialling from `endpoint` wherever `locate`
    /// says its filer is. Nothing is dialled until it is needed; see
    /// [`connect`](Self::connect).
    pub fn new(endpoint: Endpoint, volume: VolumeName, locate: impl Locate + 'static) -> Self {
        Self {
            endpoint,
            volume,
            locate: Box::new(locate),
            link: Mutex::new(None),
        }
    }

    /// The volume the session is for.
    pub fn volume(&self) -> &VolumeName {
        &self.volume
    }

    /// Makes sure there is a connection, and says what the filer permits
    /// on it.
    pub async fn connect(&self) -> Result<Mode, Error> {
        self.welcome().await.map(|welcome| welcome.mode)
    }

    /// Makes sure there is a connection, and gives the filer's welcome on
    /// it: what it permits, and what it speaks.
    pub async fn welcome(&self) -> Result<Welcome, Error> {
        self.link().await.map(|(_, welcome)| welcome)
    }

    /// Makes sure there is a connection, and says what its streams carry
    /// the protocol in.
    pub async fn framing(&self) -> Result<Framing, Error> {
        self.link().await.map(|(link, _)| link.framing())
    }

    /// Fails unless the filer speaks protocol revision `needs`.
    pub async fn require(&self, needs: u32) -> Result<(), Error> {
        match self.welcome().await?.revision() {
            has if has < needs => Err(Error::Outdated { has, needs }),
            _ => Ok(()),
        }
    }

    /// The connection in use, dialled and welcomed first where there is
    /// none.
    async fn link(&self) -> Result<(Link, Welcome), Error> {
        let mut held = self.link.lock().await;
        if let Some((link, welcome)) = held.as_ref()
            && link.connection().close_reason().is_none()
        {
            return Ok((link.clone(), *welcome));
        }
        let filer = self
            .locate
            .locate(&self.volume)
            .await
            .map_err(Error::Locate)?;
        // The filer picks the first it speaks: an older one, plain.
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
        let welcome = Self::greet(&link, &self.volume).await?;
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

    /// Names the volume and reads the filer's welcome.
    async fn greet(link: &Link, volume: &VolumeName) -> Result<Welcome, Error> {
        let conn = link.connection();
        let greeted = async {
            let (mut send, mut recv) = link.open().await.map_err(lost)?;
            write_frame(
                &mut send,
                &Hello {
                    volume: volume.clone(),
                },
            )
            .await
            .map_err(Error::Frame)?;
            send.finish()
                .await
                .map_err(|e| Error::Frame(FrameError::Io(e)))?;
            read_frame::<Welcome, _>(&mut recv)
                .await
                .map_err(Error::Frame)
        };
        match greeted.await {
            Ok(welcome) => Ok(welcome),
            // A filer that refuses says so by closing, which reads here as
            // a broken stream; the close itself has the reason.
            Err(error) => Err(match timeout(CLOSE_GRACE, conn.closed()).await {
                Ok(closed) => lost(closed),
                Err(_) => error,
            }),
        }
    }

    /// Forgets `conn` as the connection in use, unless another already
    /// took its place.
    async fn drop_link(&self, conn: &Connection) {
        let mut held = self.link.lock().await;
        if held
            .as_ref()
            .is_some_and(|(link, _)| link.connection().stable_id() == conn.stable_id())
        {
            *held = None;
        }
    }

    /// One attempt at `request` over the connection in use.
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
                // A stream that broke on its own leaves the connection
                // standing; one that broke because the connection did
                // has the reason there.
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

    /// Carries out `request`, whatever the filer answers — an
    /// [`Reply::Error`] included.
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

    /// Carries out a request that ends in a node's attributes.
    pub async fn attr(&self, request: Request) -> Result<Attr, Error> {
        match self.call(request).await? {
            Reply::Attr(attr) => Ok(attr),
            other => Err(unexpected(other)),
        }
    }

    /// Carries out a request that ends in nothing.
    pub async fn done(&self, request: Request) -> Result<(), Error> {
        match self.call(request).await? {
            Reply::Done(_) => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    /// Carries out a request that ends in file contents.
    pub async fn data(&self, request: Request) -> Result<ByteBuf, Error> {
        match self.call(request).await? {
            Reply::Data(data) => Ok(data),
            other => Err(unexpected(other)),
        }
    }

    /// Carries out a request that ends in a symlink's target.
    pub async fn link_target(&self, request: Request) -> Result<String, Error> {
        match self.call(request).await? {
            Reply::Link(target) => Ok(target),
            other => Err(unexpected(other)),
        }
    }

    /// Carries out a request that ends in a page of a listing.
    pub async fn dir_page(&self, request: Request) -> Result<DirPage, Error> {
        match self.call(request).await? {
            Reply::Dir(page) => Ok(page),
            other => Err(unexpected(other)),
        }
    }

    /// Every entry of the directory `node`, in name order.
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
            // A page that says more follow and brings none would never end.
            let more = page.more && !page.entries.is_empty();
            entries.extend(page.entries);
            if !more {
                return Ok(entries);
            }
        }
    }

    /// What the filer holds where each of `offers` would go, in their
    /// order. [`MAX_OFFERS`](filer_proto::push::MAX_OFFERS) at most.
    pub async fn offers(&self, offers: Vec<Offer>) -> Result<Vec<Verdict>, Error> {
        self.require(1).await?;
        let count = offers.len();
        match self.call(Request::Offers(Offers { offers })).await? {
            Reply::Offers(response) if response.verdicts.len() == count => Ok(response.verdicts),
            other => Err(unexpected(other)),
        }
    }

    /// Writes the file `put` names whole, from what `open` gives: exactly
    /// `put.size` bytes of it, which the filer puts in place only once
    /// they are all in. A put cut off with its connection is made again
    /// once, from a fresh `open`: it replaces the file whole or not at
    /// all, so making it twice is making it once.
    pub async fn put<R: AsyncRead + Unpin>(
        &self,
        put: Put,
        open: impl AsyncFn() -> io::Result<R>,
    ) -> Result<Attr, CopyError> {
        self.require(1).await?;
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

    /// One attempt at `put` over the connection in use.
    async fn attempt_put<R: AsyncRead + Unpin>(
        &self,
        put: &Put,
        open: &impl AsyncFn() -> io::Result<R>,
    ) -> Result<Reply, PutCut> {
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
        // A filer that refuses part way stops the stream and answers at
        // once, so its answer is read whether or not the bytes all went.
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

    /// Writes everything `input` holds into the file `node` from its
    /// start, a request at a time, and says how many bytes that was.
    /// What the file held past them stays.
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

    /// Finds the node at `path`, a `/`-separated walk down from the root.
    /// Empty segments are skipped, so `/a//b/` is `a/b`; a segment that is
    /// no name — `..` — is [`Errno::Invalid`].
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
}

/// What a connection ending is called: the filer's reason where it gave
/// one of the protocol's, the loss itself otherwise.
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
