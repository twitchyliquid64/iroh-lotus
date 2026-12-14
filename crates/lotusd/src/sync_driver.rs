//! Drives the sans-io sync session machines over a real transport.
//!
//! The machines of the [`sync`] crate emit effects. This module is the thin
//! async layer that resolves them:
//!  - `Send` writes the message to the transport through the framing codec.
//!  - `Ask` and `Ingest` go to the [`SyncCore`] of the session and return
//!    its result. In the daemon, this is the server actor through a
//!    [`ServerHandle`]. During bootstrap, it is a bare [`Core`].
//!  - The driver reads the next frame only after the effect queue is empty.
//!    This is the driver contract. The machines panic if it is broken.
//!
//! The transport is any `AsyncRead + AsyncWrite`: a duplex pipe in tests,
//! or an iroh stream between machines. This module also controls time: if
//! a peer sends nothing for longer than [`FRAME_TIMEOUT`], the session
//! fails. The session does not stay open.

use std::{collections::VecDeque, time::Duration};

use sync::{Codec, Effect, Input, PullOutcome, Puller, ServeOutcome};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use tokio_util::{
    bytes::BytesMut,
    codec::{Decoder, Encoder},
};
use wire::{Envelope, EnvelopeDigest};

use crate::{ChainError, Core, RequestError, ServerHandle, VERSION};

/// The maximum time between frames from a peer. After this time, the
/// session fails.
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(30);

/// The reason that a sync session ended without an outcome.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    /// The server actor is gone. No local query is possible.
    #[error("the server is shutting down")]
    ServerGone,
    /// A frame could not be read, written, or decoded.
    #[error("framing")]
    Frame(#[from] sync::Error),
    /// The peer broke the protocol. Close the connection and lower the
    /// score of the peer.
    #[error("peer breach")]
    Breach(#[source] sync::Breach),
    /// A query against the local chain failed. This is a local fault,
    /// never a fault of the peer.
    #[error("answering a sync query")]
    Answer(#[source] ChainError),
    /// The chain refused the envelopes of the peer. This is a fault of the
    /// peer, unless the root cause is a storage error.
    #[error("ingesting the peer's envelopes")]
    Ingest(#[source] ChainError),
    /// The peer closed the stream between frames. This is normal for a
    /// served session: if `Hello` shows the puller that it needs nothing,
    /// the puller closes without another frame.
    #[error("peer closed the stream mid-session")]
    PeerClosed,
    /// The peer closed the stream inside a frame.
    #[error("the stream ended mid-frame")]
    Truncated,
    /// The peer sent nothing for longer than [`FRAME_TIMEOUT`].
    #[error("peer went silent")]
    TimedOut,
}

/// The chain that a session uses. It resolves the `Ask` and `Ingest`
/// effects of the session.
///
/// Implemented on:
///  - `&ServerHandle`. Every session in the running daemon goes through
///    the mainloop.
///  - `&mut Core`, for a node that has no server yet. Bootstrap pulls the
///    chain before the node can serve.
pub trait SyncCore {
    /// The canonical head of this side.
    fn head(&mut self) -> impl Future<Output = Result<EnvelopeDigest, SyncError>>;

    /// Answers one machine query against the chain.
    fn answer(
        &mut self,
        query: sync::Query,
    ) -> impl Future<Output = Result<sync::Answer, SyncError>>;

    /// Inserts a run of envelopes, parents first, into the chain.
    fn ingest(&mut self, run: Vec<Envelope>) -> impl Future<Output = Result<(), SyncError>>;
}

impl SyncCore for &ServerHandle {
    async fn head(&mut self) -> Result<EnvelopeDigest, SyncError> {
        ServerHandle::head(self)
            .await
            .map_err(|()| SyncError::ServerGone)
    }

    async fn answer(&mut self, query: sync::Query) -> Result<sync::Answer, SyncError> {
        self.sync_answer(query)
            .await
            .map_err(|err| err.classify(SyncError::Answer))
    }

    async fn ingest(&mut self, run: Vec<Envelope>) -> Result<(), SyncError> {
        self.insert(run)
            .await
            .map(|_| ())
            .map_err(|err| err.classify(SyncError::Ingest))
    }
}

impl SyncCore for &mut Core {
    async fn head(&mut self) -> Result<EnvelopeDigest, SyncError> {
        Ok(Core::head(self))
    }

    async fn answer(&mut self, query: sync::Query) -> Result<sync::Answer, SyncError> {
        self.sync_answer(query)
            .map_err(|err| SyncError::Answer(ChainError::Storage(err)))
    }

    async fn ingest(&mut self, run: Vec<Envelope>) -> Result<(), SyncError> {
        self.insert(run).map(|_| ()).map_err(SyncError::Ingest)
    }
}

/// The result of a session, and the software version that the peer
/// reported. The version is kept for all outcomes: if the puller is
/// already current, a served session ends in [`SyncError::PeerClosed`]
/// after both sides sent `Hello`.
#[derive(Debug)]
pub struct Finished<O> {
    pub outcome: Result<O, SyncError>,
    /// `None` if the peer did not send a version, or if the session ended
    /// before the `Hello` of the peer.
    pub peer_software: Option<String>,
}

/// Pulls this node up to date from the peer on `transport`.
pub async fn pull<T, C>(transport: T, mut core: C) -> Finished<PullOutcome>
where
    T: AsyncRead + AsyncWrite + Unpin,
    C: SyncCore,
{
    let head = match core.head().await {
        Ok(head) => head,
        Err(e) => return Finished::before_hello(e),
    };
    let (mut puller, opening) = Puller::new(head, Some(VERSION.to_owned()));
    let outcome = drive(transport, core, |input| puller.handle(input), Some(opening)).await;
    Finished {
        outcome,
        peer_software: puller.peer_software().map(str::to_owned),
    }
}

/// Serves the pull of the peer on `transport`.
pub async fn serve<T, C>(transport: T, mut core: C) -> Finished<ServeOutcome>
where
    T: AsyncRead + AsyncWrite + Unpin,
    C: SyncCore,
{
    let head = match core.head().await {
        Ok(head) => head,
        Err(e) => return Finished::before_hello(e),
    };
    let mut server = sync::Server::new(head, Some(VERSION.to_owned()));
    let outcome = drive(transport, core, |input| server.handle(input), None).await;
    Finished {
        outcome,
        peer_software: server.peer_software().map(str::to_owned),
    }
}

impl<O> Finished<O> {
    fn before_hello(error: SyncError) -> Self {
        Self {
            outcome: Err(error),
            peer_software: None,
        }
    }
}

/// The effect loop for both session types. It resolves all pending effects
/// in order, and then reads the next frame from the peer.
async fn drive<T, C, O>(
    mut transport: T,
    mut core: C,
    mut machine: impl FnMut(Input) -> Vec<Effect<O>>,
    opening: Option<Effect<O>>,
) -> Result<O, SyncError>
where
    T: AsyncRead + AsyncWrite + Unpin,
    C: SyncCore,
{
    let mut codec = Codec;
    let mut inbound = BytesMut::new();
    let mut outbound = BytesMut::new();
    let mut effects: VecDeque<Effect<O>> = opening.into_iter().collect();

    loop {
        let Some(effect) = effects.pop_front() else {
            let frame = timeout(
                FRAME_TIMEOUT,
                next_frame(&mut transport, &mut codec, &mut inbound),
            )
            .await
            .map_err(|_| SyncError::TimedOut)??;
            let Some(message) = frame else {
                return Err(SyncError::PeerClosed);
            };
            effects.extend(machine(Input::Message(message)));
            continue;
        };

        match effect {
            Effect::Send(message) => {
                codec.encode(message, &mut outbound)?;
                transport
                    .write_all(&outbound)
                    .await
                    .map_err(sync::Error::Io)?;
                outbound.clear();
                transport.flush().await.map_err(sync::Error::Io)?;
            }
            Effect::Ask(query) => {
                let answer = core.answer(query).await?;
                effects.extend(machine(Input::Answer(answer)));
            }
            Effect::Ingest(run) => {
                core.ingest(run).await?;
                effects.extend(machine(Input::Ingested));
            }
            Effect::Done(outcome) => return Ok(outcome),
            Effect::Violation(breach) => return Err(SyncError::Breach(breach)),
        }
    }
}

impl RequestError {
    /// Converts an actor error into a session error. A gone server has its
    /// own variant. A chain error uses the variant that `chain` gives for
    /// the effect that caused it.
    fn classify(self, chain: impl FnOnce(ChainError) -> SyncError) -> SyncError {
        match self {
            RequestError::ServerGone => SyncError::ServerGone,
            RequestError::Chain(err) => chain(err),
        }
    }
}

/// Reads one frame from the transport. Returns `None` if the peer closed
/// the stream cleanly between frames.
async fn next_frame<T>(
    transport: &mut T,
    codec: &mut Codec,
    inbound: &mut BytesMut,
) -> Result<Option<sync::Message>, SyncError>
where
    T: AsyncRead + Unpin,
{
    loop {
        if let Some(message) = codec.decode(inbound)? {
            return Ok(Some(message));
        }
        let read = transport.read_buf(inbound).await.map_err(sync::Error::Io)?;
        if read == 0 {
            return if inbound.is_empty() {
                Ok(None)
            } else {
                Err(SyncError::Truncated)
            };
        }
    }
}
