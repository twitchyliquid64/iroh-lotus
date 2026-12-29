//! One connection to a peer, for both the dialling side and the accepting
//! side: the streams on the connection and the function of each stream.
//!
//! - A bi-stream that the peer opens is a pull session. This node serves it.
//! - A bi-stream that this side opens is a pull by this node. This node
//!   runs it when the peer announces a head that is not the head of this node.
//! - A uni-stream contains one [`Announce`] frame and nothing else.
//!
//! The ingress and the egress share this logic. The egress sends the
//! announces, and the ingress receives them.
//!
//! Each session runs on its own task, so a long pull does not delay the
//! next announce. The `Link` tracks the sessions. From the result of
//! each session, it decides whether to close the connection.
//!
//! Only one pull runs at a time. All announces that arrive during a pull
//! cause one more pull after it, not a queue of pulls.
//!
//! A link is *synced* after this node learns, on this connection, that its
//! log contains the head of the peer: a pull succeeded, or the peer
//! announced the head of this node. The link stays synced until the
//! connection ends. [`SyncedLinks`] counts the synced links of the ingress
//! and the egress together. The egress uses the count to answer a sync
//! request: see [`peer_egress`](crate::peer_egress).

use std::{io, ops::ControlFlow, time::Duration};

use iroh::endpoint::{Connection, ConnectionError, RecvStream, SendStream};
use sync::{Announce, Codec, Message, PullOutcome, ServeOutcome};
use tokio::{sync::watch, task::JoinSet, time::timeout};
use tokio_util::{
    bytes::BytesMut,
    codec::{Decoder, Encoder},
};
use tracing::Instrument;
use wire::EnvelopeDigest;

use crate::{
    ServerHandle,
    peer_ingress::CloseReason,
    sync_driver::{self, Finished, SyncError},
};

/// The maximum number of bytes on an announce stream. One frame is a length
/// prefix, a tag and a digest, so a stream near this size is not an announce.
pub const ANNOUNCE_MAX_LEN: usize = 256;

/// The maximum time to write or read an announce. After this time, the
/// peer is considered stuck.
pub const ANNOUNCE_TIMEOUT: Duration = Duration::from_secs(10);

/// The reason that an announce did not get to the peer.
#[derive(Debug, thiserror::Error)]
pub enum AnnounceError {
    #[error("opening the announce stream")]
    Open(#[source] ConnectionError),
    #[error("encoding the announce")]
    Encode(#[source] sync::Error),
    #[error("writing the announce")]
    Write(#[source] io::Error),
    #[error("the peer did not take the announce in time")]
    TimedOut,
}

/// The number of connections on which this node is synced with the peer.
/// All links of a daemon share one counter.
#[derive(Debug, Clone)]
pub(crate) struct SyncedLinks(watch::Sender<usize>);

impl SyncedLinks {
    pub(crate) fn new() -> Self {
        Self(watch::Sender::new(0))
    }

    /// A channel that has the current count.
    pub(crate) fn watch(&self) -> watch::Receiver<usize> {
        self.0.subscribe()
    }

    /// Counts one more synced link, until the result drops.
    pub(crate) fn enter(&self) -> SyncedLink {
        self.0.send_modify(|count| *count += 1);
        SyncedLink(self.0.clone())
    }
}

/// One synced link in the count of [`SyncedLinks`]. The link leaves the
/// count when this drops, which is when the connection ends.
#[derive(Debug)]
pub(crate) struct SyncedLink(watch::Sender<usize>);

impl Drop for SyncedLink {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

/// The result of one session on the connection.
#[derive(Debug)]
pub(crate) enum Session {
    Served(Finished<ServeOutcome>),
    Pulled(Finished<PullOutcome>),
    /// The stream for the pull could not be opened. The connection is
    /// closing and reports its own error.
    PullNotOpened(ConnectionError),
}

/// Whether a pull is running, and whether one more pull must run after it.
///
/// All announces that arrive during a pull cause only one more pull, not a
/// queue of pulls. One session after the current session gets all the
/// heads that they announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pull {
    Idle,
    Running,
    RunningAgain,
}

/// The sessions on one connection, and the state that decides when to
/// open a session.
#[derive(Debug)]
pub(crate) struct Link {
    conn: Connection,
    server: ServerHandle,
    sessions: JoinSet<Session>,
    pull: Pull,
    /// The software version in the latest `Hello` from the peer.
    peer_software: Option<String>,
    links: SyncedLinks,
    /// Present after this link synced.
    synced: Option<SyncedLink>,
}

impl Link {
    pub(crate) fn new(conn: Connection, server: ServerHandle, links: SyncedLinks) -> Self {
        Self {
            conn,
            server,
            sessions: JoinSet::new(),
            pull: Pull::Idle,
            peer_software: None,
            links,
            synced: None,
        }
    }

    /// Records that the log of this node contains the head of the peer.
    fn mark_synced(&mut self) {
        if self.synced.is_none() {
            self.synced = Some(self.links.enter());
        }
    }

    /// The software version that the peer reported last, if a session on
    /// this connection received it.
    pub(crate) fn peer_software(&self) -> Option<&str> {
        self.peer_software.as_deref()
    }

    /// Serves the pull the peer opened on this stream pair.
    pub(crate) fn serve(&mut self, send: SendStream, recv: RecvStream) {
        let server = self.server.clone();
        self.sessions.spawn(
            async move {
                // Dropping the send half finishes the stream, so the peer
                // sees a clean end for all session results.
                Session::Served(sync_driver::serve(tokio::io::join(recv, send), &server).await)
            }
            .in_current_span(),
        );
    }

    /// Reads the announce on `recv`. If the head of the peer is not the
    /// head of this node, starts a pull.
    pub(crate) async fn on_announce(&mut self, mut recv: RecvStream) -> ControlFlow<CloseReason> {
        let bytes = match timeout(ANNOUNCE_TIMEOUT, recv.read_to_end(ANNOUNCE_MAX_LEN)).await {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "reading peer announce");
                return ControlFlow::Break(CloseReason::Breach);
            }
            Err(_) => {
                tracing::warn!("peer announce did not arrive in time");
                return ControlFlow::Break(CloseReason::Breach);
            }
        };
        let announced = match decode_announce(&bytes) {
            Ok(announce) => announce,
            Err(reason) => {
                tracing::warn!(%reason, "peer sent a malformed announce");
                return ControlFlow::Break(CloseReason::Breach);
            }
        };

        let Ok(ours) = self.server.head().await else {
            return ControlFlow::Break(CloseReason::ShuttingDown);
        };
        if announced.head == ours {
            tracing::debug!("peer announced the head we stand at");
            self.mark_synced();
        } else {
            tracing::info!(
                head = announced.head.to_hex().as_ref(),
                "peer announced a new head"
            );
            self.pull();
        }
        ControlFlow::Continue(())
    }

    /// Tells the peer that the head of this node is now `head`.
    pub(crate) async fn announce(&self, head: EnvelopeDigest) -> Result<(), AnnounceError> {
        let mut send = self.conn.open_uni().await.map_err(AnnounceError::Open)?;
        let mut frame = BytesMut::new();
        Codec
            .encode(Message::Announce(Announce { head }), &mut frame)
            .map_err(AnnounceError::Encode)?;
        timeout(ANNOUNCE_TIMEOUT, async {
            send.write_all(&frame).await?;
            send.finish().map_err(io::Error::other)
        })
        .await
        .map_err(|_| AnnounceError::TimedOut)?
        .map_err(AnnounceError::Write)
    }

    /// Opens a pull now. If a pull is already running, marks one more pull
    /// to run after it.
    pub(crate) fn pull(&mut self) {
        self.pull = match self.pull {
            Pull::Idle => {
                self.spawn_pull();
                Pull::Running
            }
            Pull::Running | Pull::RunningAgain => Pull::RunningAgain,
        };
    }

    fn spawn_pull(&mut self) {
        let conn = self.conn.clone();
        let server = self.server.clone();
        self.sessions.spawn(
            async move {
                let (send, recv) = match conn.open_bi().await {
                    Ok(streams) => streams,
                    Err(e) => return Session::PullNotOpened(e),
                };
                Session::Pulled(sync_driver::pull(tokio::io::join(recv, send), &server).await)
            }
            .in_current_span(),
        );
    }

    /// The next session that ends, or `None` if no session is running. Use
    /// it with [`settle`](Self::settle). In a `select!`, write
    /// `Some(session) = link.next_session()`.
    pub(crate) async fn next_session(&mut self) -> Option<Session> {
        match self.sessions.join_next().await? {
            Ok(session) => Some(session),
            Err(e) => {
                if e.is_panic() {
                    tracing::error!(error = %e, "peer session panicked");
                }
                // A cancelled session means that the link is closing. Do not log it.
                None
            }
        }
    }

    /// Records the result of a session. Returns whether the connection must
    /// close because of it, with the close reason if it must.
    pub(crate) fn settle(&mut self, session: Session) -> ControlFlow<CloseReason> {
        let was_pull = !matches!(session, Session::Served(_));
        let software = match &session {
            Session::Served(finished) => finished.peer_software.as_ref(),
            Session::Pulled(finished) => finished.peer_software.as_ref(),
            Session::PullNotOpened(_) => None,
        };
        if let Some(software) = software {
            self.peer_software = Some(software.clone());
        }
        let flow = match session {
            Session::Served(Finished {
                outcome: Ok(outcome),
                ..
            }) => {
                tracing::info!(?outcome, "served pull");
                ControlFlow::Continue(())
            }
            // Normal: from `Hello`, the peer found that it needed nothing.
            Session::Served(Finished {
                outcome: Err(SyncError::PeerClosed),
                ..
            }) => {
                tracing::debug!("peer parted between frames");
                ControlFlow::Continue(())
            }
            Session::Served(Finished {
                outcome: Err(e), ..
            }) => {
                let reason = close_reason(&e);
                tracing::warn!(error = %e, ?reason, "closing peer connection");
                ControlFlow::Break(reason)
            }
            Session::Pulled(Finished {
                outcome: Ok(outcome),
                ..
            }) => {
                // Both outcomes mean that the log of this node contains the
                // head of the peer.
                if matches!(
                    outcome,
                    PullOutcome::Synced { .. } | PullOutcome::AlreadyCurrent
                ) {
                    self.mark_synced();
                }
                match &outcome {
                    PullOutcome::Synced { .. } => tracing::info!(?outcome, "pulled from peer"),
                    PullOutcome::AlreadyCurrent => tracing::debug!("pulled: already current"),
                    // Nothing to do until checkpoint sync exists.
                    PullOutcome::NoCommonHistory => {
                        tracing::warn!("peer shares no history with us")
                    }
                }
                ControlFlow::Continue(())
            }
            Session::Pulled(Finished {
                outcome: Err(e), ..
            }) => {
                let reason = close_reason(&e);
                tracing::warn!(error = %e, ?reason, "closing peer connection");
                ControlFlow::Break(reason)
            }
            Session::PullNotOpened(e) => {
                tracing::debug!(error = %e, "could not open a pull stream");
                ControlFlow::Continue(())
            }
        };

        if was_pull {
            self.pull = match self.pull {
                Pull::RunningAgain if flow.is_continue() => {
                    self.spawn_pull();
                    Pull::Running
                }
                _ => Pull::Idle,
            };
        }
        flow
    }
}

/// Finds the side at fault for a session error. A gone server and a failed
/// answer are local faults. All other errors are faults of the peer.
fn close_reason(e: &SyncError) -> CloseReason {
    match e {
        SyncError::ServerGone => CloseReason::ShuttingDown,
        SyncError::Answer(_) => CloseReason::Local,
        _ => CloseReason::Breach,
    }
}

/// Decodes the one frame on an announce stream.
fn decode_announce(bytes: &[u8]) -> Result<Announce, String> {
    let mut buf = BytesMut::from(bytes);
    let message = Codec
        .decode(&mut buf)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "stream ended inside the frame".to_owned())?;
    if !buf.is_empty() {
        return Err("more than one frame on the announce stream".to_owned());
    }
    match message {
        Message::Announce(announce) => Ok(announce),
        other => Err(format!("expected Announce, got {}", other.kind())),
    }
}
