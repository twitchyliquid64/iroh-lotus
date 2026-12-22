//! The streams of a filer connection, in the [`Framing`] that its ALPN selects.
//!
//! Each stream of a [`Link`] is an [`Outbound`] and an [`Inbound`]. These
//! apply the framing, so the layers above them do not know if the stream is
//! compressed.
//!
//! An [`Outbound`] can keep written bytes until a flush. Thus an
//! [`Outbound`] ends only by one of these:
//!  - [`Outbound::finish`], which first sends the kept bytes.
//!  - [`Outbound::reset`].
//!
//! If you drop an [`Outbound`] that has not ended, it is reset. Thus the
//! other side sees a broken stream, not a stream that ends early and looks
//! complete. The send stream of iroh (noq) does the opposite: a drop
//! finishes the stream. If the framing still keeps written bytes at that
//! time, the other side gets a stream that ends cleanly but is truncated.

use std::{
    fmt, io,
    pin::Pin,
    task::{Context, Poll},
};

use iroh::endpoint::{ClosedStream, Connection, ConnectionError, RecvStream, SendStream, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{Framing, lz4};

/// The reset code for a stream that is dropped before it ends.
const ABANDONED: VarInt = VarInt::from_u32(0);

/// A connection with an ALPN that is not the ALPN of a [`Framing`].
#[derive(Debug, thiserror::Error)]
#[error("the connection was opened under {:?}, no ALPN of the filer protocol", String::from_utf8_lossy(.0))]
pub struct UnknownAlpn(Vec<u8>);

/// A filer connection, with the framing of its streams.
#[derive(Debug, Clone)]
pub struct Link {
    conn: Connection,
    framing: Framing,
}

impl Link {
    /// The link over `conn`, with the framing that the ALPN of `conn` selects.
    pub fn new(conn: Connection) -> Result<Self, UnknownAlpn> {
        match Framing::of_alpn(conn.alpn()) {
            Some(framing) => Ok(Self { conn, framing }),
            None => Err(UnknownAlpn(conn.alpn().to_vec())),
        }
    }

    /// The underlying connection.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// The framing of the streams.
    pub fn framing(&self) -> Framing {
        self.framing
    }

    /// Opens a stream.
    pub async fn open(&self) -> Result<(Outbound, Inbound), ConnectionError> {
        self.conn.open_bi().await.map(|halves| self.frame(halves))
    }

    /// Accepts the next stream that the other side opens.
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
/// It ends by [`finish`](Self::finish) or [`reset`](Self::reset). If you drop
/// it without one of these, it is reset.
#[must_use = "a stream dropped without `finish` is reset"]
pub struct Outbound {
    tx: Tx,
    /// The stream is finished or reset, so a drop does nothing.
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

    /// The underlying stream, below the bytes that the framing keeps.
    fn stream(&mut self) -> &mut SendStream {
        match self {
            Tx::Plain(send) => send,
            Tx::Lz4(writer) => writer.get_mut().get_mut().get_mut(),
        }
    }
}

impl Outbound {
    /// Sends all written bytes, then ends the stream.
    pub async fn finish(mut self) -> io::Result<()> {
        self.flush().await?;
        self.ended = true;
        self.tx.stream().finish().map_err(io::Error::other)
    }

    /// Abandons the stream. The other side sees a broken stream with `code`.
    /// Bytes that were not sent yet are never sent.
    pub fn reset(mut self, code: VarInt) {
        self.ended = true;
        // This fails only on a stream that has already ended. This stream has now ended.
        let _ = self.tx.stream().reset(code);
    }
}

impl Drop for Outbound {
    fn drop(&mut self) {
        if !self.ended {
            // This fails only on a stream that has already ended.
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

    /// Flushes and finishes the stream, as [`finish`](Outbound::finish) does.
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
    /// Tells the other side, with `code`, to stop sending. Bytes that it sent
    /// and that were not read yet are dropped.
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
