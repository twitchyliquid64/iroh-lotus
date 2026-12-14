//! A filer connection's streams, in the [`Framing`] its ALPN says.
//!
//! Every stream of a [`Link`] comes as an [`Outbound`] and an [`Inbound`]
//! that carry the protocol as the framing says, so nothing above them
//! knows whether it is compressed. An [`Outbound`] may hold written bytes
//! back until it is flushed, so it ends only by [`Outbound::finish`],
//! which sends them first, or [`Outbound::reset`]; one dropped unended is
//! reset, so the far side sees a broken stream rather than one that ends
//! early as though whole.

use std::{
    fmt, io,
    pin::Pin,
    task::{Context, Poll},
};

use iroh::endpoint::{ClosedStream, Connection, ConnectionError, RecvStream, SendStream, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{Framing, lz4};

/// The code a stream dropped unended is reset with.
const ABANDONED: VarInt = VarInt::from_u32(0);

/// A connection opened under an ALPN other than the [`Framing`]s'.
#[derive(Debug, thiserror::Error)]
#[error("the connection was opened under {:?}, no ALPN of the filer protocol", String::from_utf8_lossy(.0))]
pub struct UnknownAlpn(Vec<u8>);

/// A filer connection, with the framing its streams carry.
#[derive(Debug, Clone)]
pub struct Link {
    conn: Connection,
    framing: Framing,
}

impl Link {
    /// The link over `conn`, framed as the ALPN it was opened under says.
    pub fn new(conn: Connection) -> Result<Self, UnknownAlpn> {
        match Framing::of_alpn(conn.alpn()) {
            Some(framing) => Ok(Self { conn, framing }),
            None => Err(UnknownAlpn(conn.alpn().to_vec())),
        }
    }

    /// The connection underneath.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// What its streams carry the protocol in.
    pub fn framing(&self) -> Framing {
        self.framing
    }

    /// Opens a stream.
    pub async fn open(&self) -> Result<(Outbound, Inbound), ConnectionError> {
        self.conn.open_bi().await.map(|halves| self.frame(halves))
    }

    /// Accepts the next stream the other side opens.
    pub async fn accept(&self) -> Result<(Outbound, Inbound), ConnectionError> {
        self.conn.accept_bi().await.map(|halves| self.frame(halves))
    }

    fn frame(&self, (send, recv): (SendStream, RecvStream)) -> (Outbound, Inbound) {
        let (tx, rx) = match self.framing {
            Framing::Plain => (Tx::Plain(send), Rx::Plain(recv)),
            Framing::Lz4 => (
                Tx::Lz4(Box::new(lz4::writer(send))),
                Rx::Lz4(Box::new(lz4::reader(recv))),
            ),
        };
        (Outbound { tx, ended: false }, Inbound(rx))
    }
}

/// The sending half of a stream.
///
/// Ends by [`finish`](Self::finish) or [`reset`](Self::reset); dropped
/// without either, it is reset.
#[must_use = "a stream dropped without `finish` is reset"]
pub struct Outbound {
    tx: Tx,
    /// Finished or reset, so dropping it does nothing more.
    ended: bool,
}

enum Tx {
    Plain(SendStream),
    Lz4(Box<lz4::Writer<SendStream>>),
}

impl Tx {
    fn writer(&mut self) -> Pin<&mut (dyn AsyncWrite + Send + Unpin)> {
        match self {
            Tx::Plain(send) => Pin::new(send),
            Tx::Lz4(writer) => Pin::new(writer.as_mut()),
        }
    }

    /// The stream itself, past whatever the framing holds back.
    fn stream(&mut self) -> &mut SendStream {
        match self {
            Tx::Plain(send) => send,
            Tx::Lz4(writer) => writer.get_mut().get_mut().get_mut(),
        }
    }
}

impl Outbound {
    /// Sends everything written and ends the stream there.
    pub async fn finish(mut self) -> io::Result<()> {
        self.flush().await?;
        self.ended = true;
        self.tx.stream().finish().map_err(io::Error::other)
    }

    /// Abandons the stream: the far side sees it broken, with `code`, and
    /// whatever was not yet sent never is.
    pub fn reset(mut self, code: VarInt) {
        self.ended = true;
        // Failing only on a stream that has already ended, as this is now.
        let _ = self.tx.stream().reset(code);
    }
}

impl Drop for Outbound {
    fn drop(&mut self) {
        if !self.ended {
            // Failing only on a stream that has already ended.
            let _ = self.tx.stream().reset(ABANDONED);
        }
    }
}

impl AsyncWrite for Outbound {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().tx.writer().poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().tx.writer().poll_flush(cx)
    }

    /// Flushes and finishes, as [`finish`](Outbound::finish) does.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let shut = this.tx.writer().poll_shutdown(cx);
        if let Poll::Ready(Ok(())) = shut {
            this.ended = true;
        }
        shut
    }
}

impl fmt::Debug for Outbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Outbound")
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

/// The receiving half of a stream.
pub struct Inbound(Rx);

enum Rx {
    Plain(RecvStream),
    Lz4(Box<lz4::Reader<RecvStream>>),
}

impl Inbound {
    /// Asks the far side to send nothing more, with `code`. Whatever it
    /// had sent and was not yet read is dropped.
    pub fn stop(&mut self, code: VarInt) -> Result<(), ClosedStream> {
        match &mut self.0 {
            Rx::Plain(recv) => recv.stop(code),
            Rx::Lz4(reader) => reader.get_mut().get_mut().stop(code),
        }
    }
}

impl AsyncRead for Inbound {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            Rx::Plain(recv) => Pin::new(recv).poll_read(cx, buf),
            Rx::Lz4(reader) => Pin::new(reader.as_mut()).poll_read(cx, buf),
        }
    }
}

impl fmt::Debug for Inbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inbound").finish_non_exhaustive()
    }
}
