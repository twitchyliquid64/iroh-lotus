//! Joining a cluster from nothing: the protocol between a blank node and
//! the node that invited it, and the code for both sides.
//!
//! The joiner opens one connection under [`ALPN`]. Its first bi-stream is
//! the control stream. On the control stream:
//!
//! 1. The joiner sends [`Join`]: the token from the invite and the public
//!    key of the joiner. The sponsor redeems the token. A token can be
//!    redeemed one time only, and only before it expires. The sponsor
//!    replies with [`Welcome`] that contains the root envelope, or with
//!    [`Refused`]. If the root of the sponsor is a compaction cut, the
//!    `Welcome` also contains the checkpoint of the state at the root. The
//!    digest in the invite pins only the envelope. The joiner trusts the
//!    checkpoint because the sponsor vouches for it.
//! 2. The joiner checks that the root is the root that the invite pinned.
//!    It opens its chain on that root, and pulls the remaining envelopes
//!    over a second bi-stream. This is an ordinary [`sync`] session, and
//!    the sponsor serves it.
//! 3. After that, the sponsor admits the joiner: it trusts the key of the
//!    joiner and then lists the endpoint of the joiner, with only the
//!    signature of the sponsor ([`Core::admit`](crate::Core::admit)). Then
//!    the sponsor sends [`Admitted`] with the digest of the envelope that
//!    admitted the joiner. If the join fails before this step, the ledger
//!    does not change.
//! 4. The joiner pulls one more time, over a third bi-stream. It checks
//!    that the admission is on its current chain.
//!
//! The token is only a bearer secret. iroh already encrypts the connection
//! and authenticates the endpoint of the sponsor, so the joiner can only
//! communicate with the node that the invite named. The only function of
//! the token is to tell the sponsor which invite this is.
//!
//! The joiner side uses a bare [`Core`], because there is no server yet.
//! It uses the same [`sync_driver`] as the daemon.

use std::{
    io,
    time::{Duration, Instant},
};

use cbor2::Cbor;
use iroh::{
    Endpoint, EndpointAddr,
    endpoint::{ConnectError, Connection, ConnectionError, SendStream},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use wire::{Envelope, EnvelopeDigest, Key, KeyId, PublicKey, msg::FullCheckpoint};

use crate::{
    AdmitError, CannotSignAlone, ChainError, Core, InitError, NodeKeys, ServerHandle,
    invite::{self, Invite, Token},
    ip_family,
    peer_ingress::CloseReason,
    sync_driver::{self, SyncError},
};

/// The ALPN of the bootstrap connection that a joiner opens.
pub const ALPN: &[u8] = b"iroh-lotus/bootstrap/1";

/// The protocol version of this build. The peer version must match exactly.
///
/// Version 2 added the checkpoint of a compacted root to [`Welcome`].
pub const PROTOCOL_VERSION: u32 = 2;

/// The maximum time that each side waits for the other side to complete
/// one step of the control stream. After this time, the join fails.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(30);

/// The first frame from the joiner.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Join {
    /// Must equal [`PROTOCOL_VERSION`] exactly.
    #[cbor(key = 1)]
    pub version: u32,
    #[cbor(key = 2)]
    pub token: Token,
    /// The key that the joiner signs with. The sponsor adds it to the
    /// trusted keys.
    #[cbor(key = 3)]
    pub key: PublicKey,
}

/// The reply of the sponsor to a valid [`Join`]: the root envelope for
/// the chain of the joiner.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Welcome {
    #[cbor(key = 1)]
    pub root: Envelope,
    /// The checkpoint of the state at `root`, if compaction moved the root
    /// of the sponsor past the `Init`. An `Init` contains its own state, so
    /// for an `Init` root this is `None`.
    ///
    /// The invite pins the digest of `root`, which verifies only the
    /// envelope. The joiner trusts the checkpoint because the sponsor sends
    /// it, the same as the root.
    #[cbor(key = 2)]
    pub state: Option<FullCheckpoint>,
}

/// The reply of the sponsor when the join cannot continue. Ends the session.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Refused {
    /// Text for the operator at the terminal of the joiner. Code must not
    /// parse it.
    #[cbor(key = 1)]
    pub reason: String,
}

/// The message from the sponsor that the joiner is now in the ledger, with
/// the envelope that added it.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Admitted {
    #[cbor(key = 1)]
    pub digest: EnvelopeDigest,
}

/// A frame on the control stream.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Message {
    Join(Join),
    // Boxed only because of size: a Welcome contains an envelope and
    // possibly a checkpoint, so it is much larger than the other variants.
    // Box does not change the wire format.
    Welcome(Box<Welcome>),
    Refused(Refused),
    Admitted(Admitted),
}

impl Message {
    fn kind(&self) -> &'static str {
        match self {
            Message::Join(_) => "Join",
            Message::Welcome(_) => "Welcome",
            Message::Refused(_) => "Refused",
            Message::Admitted(_) => "Admitted",
        }
    }
}

/// The reason that a control-stream frame could not be sent or received.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("stream")]
    Io(#[source] io::Error),
    #[error("a frame of {len} bytes exceeds the {}-byte cap", sync::MAX_FRAME_LEN)]
    TooLarge { len: u64 },
    #[error("message codec")]
    Wire(#[source] wire::Error),
    #[error("the stream ended between frames")]
    Closed,
}

impl From<io::Error> for FrameError {
    fn from(err: io::Error) -> Self {
        FrameError::Io(err)
    }
}

impl From<wire::Error> for FrameError {
    fn from(err: wire::Error) -> Self {
        FrameError::Wire(err)
    }
}

/// Writes one length-prefixed frame, in the same format as the sync wire.
async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &Message,
) -> Result<(), FrameError> {
    let body = wire::encode(message)?;
    let len = u32::try_from(body.len())
        .ok()
        .filter(|&len| len <= sync::MAX_FRAME_LEN)
        .ok_or(FrameError::TooLarge {
            len: body.len() as u64,
        })?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads one frame. Returns [`FrameError::Closed`] if the peer finished the
/// stream cleanly between frames.
async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Message, FrameError> {
    let mut prefix = [0u8; 4];
    match reader.read_exact(&mut prefix).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(FrameError::Closed),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(prefix);
    if len > sync::MAX_FRAME_LEN {
        return Err(FrameError::TooLarge { len: len.into() });
    }
    let mut body = vec![0u8; len as usize];
    reader.read_exact(&mut body).await?;
    Ok(wire::decode(&body)?)
}

/// Waits at most [`STEP_TIMEOUT`] for one step of the control stream.
async fn step<T, E>(what: impl Future<Output = Result<T, E>>) -> Result<T, StepError<E>>
where
    E: core::error::Error + 'static,
{
    timeout(STEP_TIMEOUT, what)
        .await
        .map_err(|_| StepError::TimedOut)?
        .map_err(StepError::Failed)
}

/// A step of the control stream that did not complete.
#[derive(Debug, thiserror::Error)]
pub enum StepError<E: core::error::Error + 'static> {
    #[error(transparent)]
    Failed(E),
    #[error("the peer did not answer within {STEP_TIMEOUT:?}")]
    TimedOut,
}

// ---------------------------------------------------------------------
// The invite records of the sponsor.

/// The invites that a running node issued and that are not redeemed yet.
/// They are in memory only: a restart deletes them. This is correct for a
/// short-lived secret.
#[derive(Debug, Default)]
pub(crate) struct Invites {
    pending: Vec<Pending>,
}

#[derive(Debug)]
struct Pending {
    token: Token,
    weight: u32,
    expires: Instant,
    /// The root in the invite. Compaction must not prune it while the
    /// invite can still be redeemed.
    root: EnvelopeDigest,
}

/// The result of a redeemed token for the joiner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Redeemed {
    /// The weight that the sponsor gives to the key of the joiner.
    pub(crate) weight: u32,
}

impl Invites {
    /// Records a new invite. It is valid for `ttl` from `now`, and admits
    /// one node at `weight` to the chain with root `root`.
    pub(crate) fn issue(
        &mut self,
        token: Token,
        weight: u32,
        ttl: Duration,
        now: Instant,
        root: EnvelopeDigest,
    ) {
        self.prune(now);
        self.pending.push(Pending {
            token,
            weight,
            expires: now.checked_add(ttl).unwrap_or(now),
            root,
        });
    }

    /// Consumes the invite of `token`. The comparison with each pending
    /// token takes constant time, so a failed match takes the same time,
    /// whichever token it failed against.
    pub(crate) fn redeem(&mut self, token: &Token, now: Instant) -> Result<Redeemed, RedeemError> {
        let found = self
            .pending
            .iter()
            .enumerate()
            .fold(None, |found, (i, pending)| {
                if pending.token.matches(token) {
                    Some(i)
                } else {
                    found
                }
            });
        let outcome = match found {
            None => Err(RedeemError::Unknown),
            Some(i) => {
                let pending = self.pending.remove(i);
                if pending.expires <= now {
                    Err(RedeemError::Expired)
                } else {
                    Ok(Redeemed {
                        weight: pending.weight,
                    })
                }
            }
        };
        self.prune(now);
        outcome
    }

    fn prune(&mut self, now: Instant) {
        self.pending.retain(|pending| pending.expires > now);
    }

    /// The roots in the pending invites. Compaction must keep them: the
    /// [`Welcome`] for a redeemed invite must contain the root that the
    /// invite pinned.
    pub(crate) fn pinned_roots(&self, now: Instant) -> std::collections::BTreeSet<EnvelopeDigest> {
        self.pending
            .iter()
            .filter(|pending| pending.expires > now)
            .map(|pending| pending.root)
            .collect()
    }

    /// The number of pending invites.
    #[cfg(test)]
    fn pending(&self) -> usize {
        self.pending.len()
    }
}

/// The reason that a token could not be redeemed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RedeemError {
    /// The invite is not known: it was never issued, it was already used,
    /// or it expired and was pruned.
    #[error("the invite is not one this node issued, or was used already")]
    Unknown,
    #[error("the invite has expired")]
    Expired,
}

/// The reason that a node could not issue or accept an invite.
#[derive(Debug, thiserror::Error)]
pub enum InviteError {
    #[error("this node serves no peers, so nothing could dial it")]
    NoEndpoint,
    /// An admission has the signature of one node only, and the signature
    /// of this node alone is not sufficient.
    #[error("this node cannot admit a peer alone")]
    CannotSignAlone(#[source] CannotSignAlone),
    #[error(transparent)]
    Redeem(RedeemError),
    #[error("reading the ledger")]
    Chain(#[source] ChainError),
    #[error("the OS could not supply entropy for a token")]
    Entropy(#[source] rand::rngs::SysError),
    #[error("the server is shutting down")]
    ServerGone,
}

// ---------------------------------------------------------------------
// The sponsor side of a join.

/// The reason that a served join ended without an admission.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("accepting the control stream")]
    Accept(#[source] StepError<ConnectionError>),
    #[error("on the control stream")]
    Frame(#[source] StepError<FrameError>),
    #[error("expected {expected}, got {got}")]
    Unexpected {
        expected: &'static str,
        got: &'static str,
    },
    #[error("joiner speaks protocol version {theirs}, this node speaks {PROTOCOL_VERSION}")]
    Version { theirs: u32 },
    #[error("the invite could not be redeemed")]
    Invite(#[source] InviteError),
    #[error("serving the joiner's pull")]
    Sync(#[source] SyncError),
    #[error("admitting the joiner")]
    Admit(#[source] AdmitError),
}

impl ServeError {
    /// The side at fault, as a close code.
    fn close_reason(&self) -> CloseReason {
        match self {
            ServeError::Invite(InviteError::ServerGone)
            | ServeError::Admit(AdmitError::ServerGone) => CloseReason::ShuttingDown,
            ServeError::Invite(_)
            | ServeError::Admit(_)
            | ServeError::Sync(SyncError::Answer(_)) => CloseReason::Local,
            _ => CloseReason::Breach,
        }
    }
}

/// Serves the connection of one joiner to completion, then closes it.
pub(crate) async fn serve(server: &ServerHandle, conn: &Connection) {
    match serve_join(server, conn).await {
        Ok(node) => {
            tracing::info!(%node, "admitted a node by invite");
            conn.close(0u32.into(), b"joined");
        }
        Err(e) => {
            tracing::warn!(error = %e, "join failed");
            e.close_reason().close(conn);
        }
    }
}

async fn serve_join(server: &ServerHandle, conn: &Connection) -> Result<KeyId, ServeError> {
    let (mut send, mut recv) = step(conn.accept_bi()).await.map_err(ServeError::Accept)?;

    let join = match step(read_frame(&mut recv))
        .await
        .map_err(ServeError::Frame)?
    {
        Message::Join(join) => join,
        other => {
            return Err(ServeError::Unexpected {
                expected: "Join",
                got: other.kind(),
            });
        }
    };
    if join.version != PROTOCOL_VERSION {
        refuse(&mut send, "protocol version mismatch").await;
        return Err(ServeError::Version {
            theirs: join.version,
        });
    }

    let welcome = match server.redeem_invite(join.token).await {
        Ok(welcome) => welcome,
        Err(e) => {
            refuse(&mut send, &e.to_string()).await;
            return Err(ServeError::Invite(e));
        }
    };
    step(write_frame(
        &mut send,
        &Message::Welcome(Box::new(Welcome {
            root: welcome.root,
            state: welcome.state,
        })),
    ))
    .await
    .map_err(ServeError::Frame)?;

    serve_pull(server, conn).await?;

    let key = Key::new(join.key, welcome.weight);
    let node = key.id();
    let digest = match server.admit(key, EndpointAddr::new(conn.remote_id())).await {
        Ok(digest) => digest,
        Err(e) => {
            refuse(&mut send, &format!("admission refused: {e}")).await;
            return Err(ServeError::Admit(e));
        }
    };
    step(write_frame(
        &mut send,
        &Message::Admitted(Admitted { digest }),
    ))
    .await
    .map_err(ServeError::Frame)?;

    serve_pull(server, conn).await?;

    // The joiner finishes the control stream after it checks its
    // admission. Only after that does this side close the connection: a
    // close that races the last frame of the pull would drop that frame.
    match step(read_frame(&mut recv)).await {
        Err(StepError::Failed(FrameError::Closed | FrameError::Io(_))) => Ok(node),
        Err(e) => Err(ServeError::Frame(e)),
        Ok(other) => Err(ServeError::Unexpected {
            expected: "the end of the control stream",
            got: other.kind(),
        }),
    }
}

/// Serves the pull that the joiner opens on its next bi-stream.
async fn serve_pull(server: &ServerHandle, conn: &Connection) -> Result<(), ServeError> {
    let (send, recv) = step(conn.accept_bi()).await.map_err(ServeError::Accept)?;
    match sync_driver::serve(tokio::io::join(recv, send), server)
        .await
        .outcome
    {
        Ok(_) => Ok(()),
        // Normal: if the joiner is already at the head of this node, it
        // finds this from `Hello` and closes without another frame.
        Err(SyncError::PeerClosed) => Ok(()),
        Err(e) => Err(ServeError::Sync(e)),
    }
}

/// Sends the joiner the reason that the join stops, and waits until the
/// joiner reads it. The connection closes immediately after. If the close
/// races the frame, the joiner gets no reason. Best effort only: the
/// session ends in all cases.
async fn refuse(send: &mut SendStream, reason: &str) {
    let refused = Message::Refused(Refused {
        reason: reason.to_owned(),
    });
    let delivered = async {
        write_frame(send, &refused).await?;
        send.finish().map_err(io::Error::other)?;
        send.stopped().await.map_err(io::Error::other)?;
        Ok::<_, FrameError>(())
    };
    if let Err(e) = step(delivered).await {
        tracing::debug!(error = %e, "could not tell the joiner why it was refused");
    }
}

/// The data that a redeemed invite gives the joiner. The mainloop collects it.
#[derive(Debug, Clone)]
pub(crate) struct Welcomed {
    pub(crate) root: Envelope,
    /// The checkpoint at the root, if the root is not an `Init`.
    pub(crate) state: Option<FullCheckpoint>,
    pub(crate) weight: u32,
}

// ---------------------------------------------------------------------
// The joiner side.

/// The reason that a join did not make a cluster on disk.
#[derive(Debug, thiserror::Error)]
pub enum JoinError {
    #[error(
        "the invite is format version {theirs}; this build speaks version {}",
        invite::VERSION
    )]
    InviteVersion { theirs: u32 },
    #[error("connecting to the sponsor")]
    Connect(#[source] ConnectError),
    #[error("opening a stream to the sponsor")]
    Open(#[source] StepError<ConnectionError>),
    #[error("on the control stream")]
    Frame(#[source] StepError<FrameError>),
    #[error("the sponsor refused: {0}")]
    Refused(String),
    #[error("expected {expected}, got {got}")]
    Unexpected {
        expected: &'static str,
        got: &'static str,
    },
    #[error("the sponsor sent root {got}, but the invite pinned {expected}")]
    RootMismatch { expected: String, got: String },
    #[error("the root envelope does not digest")]
    Undigestable(#[source] wire::Error),
    #[error("initializing the cluster on disk")]
    Init(#[source] InitError),
    #[error("pulling the chain")]
    Sync(#[source] SyncError),
    #[error("the sponsor shares no history with the root it handed over")]
    NoCommonHistory,
    #[error("the admission the sponsor announced is not on the chain")]
    AdmissionMissing,
    #[error("reading the chain after the join")]
    Chain(#[source] ChainError),
    #[error("the chain does not trust the sponsor's key")]
    SponsorNotTrusted,
    #[error("the chain does not trust this node's key after admission")]
    NotTrusted,
}

/// The result of a completed join.
#[derive(Debug)]
pub struct Joined {
    /// The cluster, open and current, ready for `lotusd run`.
    pub core: Core,
    /// The envelope that admitted this node.
    pub admitted: EnvelopeDigest,
}

/// Joins the cluster that `invite` names. Writes the chain to `state_dir`,
/// next to the keys that [`Core::prepare_join`] wrote there.
///
/// `endpoint` must be bound with the iroh secret of `keys`: the sponsor
/// lists the endpoint that dialled it, and the daemon must later serve on
/// that same endpoint.
pub async fn join(
    state_dir: std::path::PathBuf,
    keys: &NodeKeys,
    invite: &Invite,
    endpoint: &Endpoint,
) -> Result<Joined, JoinError> {
    if invite.version != invite::VERSION {
        return Err(JoinError::InviteVersion {
            theirs: invite.version,
        });
    }
    debug_assert_eq!(
        endpoint.id(),
        keys.iroh_secret().public(),
        "the endpoint must be the one the daemon will serve on"
    );

    let conn = endpoint
        .connect(
            ip_family::reachable(endpoint, invite.endpoint.clone()),
            ALPN,
        )
        .await
        .map_err(JoinError::Connect)?;
    let (mut send, mut recv) = step(conn.open_bi()).await.map_err(JoinError::Open)?;

    step(write_frame(
        &mut send,
        &Message::Join(Join {
            version: PROTOCOL_VERSION,
            token: invite.token,
            key: keys.public_key(),
        }),
    ))
    .await
    .map_err(JoinError::Frame)?;

    let welcome = match step(read_frame(&mut recv))
        .await
        .map_err(JoinError::Frame)?
    {
        Message::Welcome(welcome) => *welcome,
        Message::Refused(refused) => return Err(JoinError::Refused(refused.reason)),
        other => {
            return Err(JoinError::Unexpected {
                expected: "Welcome",
                got: other.kind(),
            });
        }
    };
    let got = welcome.root.digest().map_err(JoinError::Undigestable)?;
    if got != invite.root {
        return Err(JoinError::RootMismatch {
            expected: invite.root.to_hex().as_ref().to_owned(),
            got: got.to_hex().as_ref().to_owned(),
        });
    }

    let mut core = Core::join_in_state_dir(state_dir, welcome.root, welcome.state)
        .await
        .map_err(JoinError::Init)?;
    pull(&conn, &mut core).await?;

    let admitted = match step(read_frame(&mut recv))
        .await
        .map_err(JoinError::Frame)?
    {
        Message::Admitted(admitted) => admitted.digest,
        Message::Refused(refused) => return Err(JoinError::Refused(refused.reason)),
        other => {
            return Err(JoinError::Unexpected {
                expected: "Admitted",
                got: other.kind(),
            });
        }
    };
    pull(&conn, &mut core).await?;

    if !core.contains(admitted).map_err(JoinError::Chain)? {
        return Err(JoinError::AdmissionMissing);
    }
    let trusted = core.trusted_keys().map_err(JoinError::Chain)?;
    if !trusted.contains_key(&invite.sponsor) {
        return Err(JoinError::SponsorNotTrusted);
    }
    if !trusted.contains_key(&keys.key_id()) {
        return Err(JoinError::NotTrusted);
    }

    // Finish the stream, do not drop it: the sponsor reads a clean end as
    // a completed join. The close code has the same meaning.
    if let Err(e) = send.finish() {
        tracing::debug!(error = %e, "finishing the control stream");
    }
    conn.close(0u32.into(), b"joined");
    Ok(Joined { core, admitted })
}

/// Pulls all envelopes that the sponsor has after the head of this core,
/// over a new bi-stream.
async fn pull(conn: &Connection, core: &mut Core) -> Result<(), JoinError> {
    let (send, recv) = step(conn.open_bi()).await.map_err(JoinError::Open)?;
    match sync_driver::pull(tokio::io::join(recv, send), core)
        .await
        .outcome
        .map_err(JoinError::Sync)?
    {
        sync::PullOutcome::Synced { .. } | sync::PullOutcome::AlreadyCurrent => Ok(()),
        sync::PullOutcome::NoCommonHistory => Err(JoinError::NoCommonHistory),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(byte: u8) -> EnvelopeDigest {
        EnvelopeDigest::from_bytes([byte; 32])
    }

    fn token(byte: u8) -> Token {
        Token::from_bytes([byte; 32])
    }

    #[test]
    fn a_token_redeems_once() {
        let now = Instant::now();
        let mut invites = Invites::default();
        invites.issue(token(1), 3, Duration::from_secs(60), now, root(0));

        assert_eq!(invites.redeem(&token(1), now), Ok(Redeemed { weight: 3 }));
        assert_eq!(invites.redeem(&token(1), now), Err(RedeemError::Unknown));
        assert_eq!(invites.pending(), 0);
    }

    #[test]
    fn an_unknown_token_is_unknown_and_changes_nothing() {
        let now = Instant::now();
        let mut invites = Invites::default();
        invites.issue(token(1), 1, Duration::from_secs(60), now, root(0));

        assert_eq!(invites.redeem(&token(2), now), Err(RedeemError::Unknown));
        assert_eq!(invites.pending(), 1);
    }

    #[test]
    fn an_expired_token_says_so_once_then_is_gone() {
        let now = Instant::now();
        let mut invites = Invites::default();
        invites.issue(token(1), 1, Duration::from_secs(10), now, root(0));
        let later = now + Duration::from_secs(10);

        assert_eq!(invites.redeem(&token(1), later), Err(RedeemError::Expired));
        assert_eq!(invites.redeem(&token(1), later), Err(RedeemError::Unknown));
    }

    #[test]
    fn issuing_prunes_what_expired() {
        let now = Instant::now();
        let mut invites = Invites::default();
        invites.issue(token(1), 1, Duration::from_secs(1), now, root(0));
        invites.issue(
            token(2),
            1,
            Duration::from_secs(60),
            now + Duration::from_secs(5),
            root(0),
        );
        assert_eq!(invites.pending(), 1);
    }

    #[tokio::test]
    async fn control_frames_round_trip() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        let sent = Message::Admitted(Admitted {
            digest: EnvelopeDigest::from_bytes([4; 32]),
        });
        write_frame(&mut a, &sent).await.unwrap();
        assert_eq!(read_frame(&mut b).await.unwrap(), sent);

        drop(a);
        assert!(matches!(read_frame(&mut b).await, Err(FrameError::Closed)));
    }
}
