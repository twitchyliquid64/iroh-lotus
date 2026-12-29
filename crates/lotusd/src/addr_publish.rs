//! The address-publishing actor. It keeps the `_lotus_nodes` listing of
//! this node the same as the address where its endpoint is reachable.
//!
//! [`peer_egress`](crate::peer_egress) reads the listings. This actor is
//! the only component that writes the listing of this node.
//!
//! The actor is level-triggered, like the egress. These events wake it:
//!  - The address of the endpoint changes.
//!  - The listing changes in the ledger (a reorg, or another node rewrites it).
//!  - The trusted key set changes, so a write that failed before can
//!    possibly succeed now.
//!
//! Every wake starts the same round of steps:
//!  1. The actor sends the current address of the endpoint to the mainloop.
//!     [`Core::listing`](crate::Core::listing) compares it with the ledger.
//!     A wake that finds no change stops here, and costs one read.
//!  2. If the listing is stale, the actor waits until the node is synced
//!     with at least one peer
//!     ([`ServerHandle::sync`](crate::ServerHandle::sync)). If a synced
//!     connection is up, this step is immediate.
//!  3. After the sync, the actor sends the address that the endpoint has at
//!     that time. [`Core::advertise`](crate::Core::advertise) compares
//!     again and writes.
//!
//! Step 2 is necessary because a write onto a stale head makes a fork. A
//! node that was offline (a laptop that was asleep) gets a new address
//! before it gets the envelopes that it missed. If it writes then, its one
//! envelope competes with the first envelope that it missed. If the write
//! wins the fork, all the writes that the node missed are lost.
//!
//! The sync is the first sync with any peer after the node connects
//! again. It does not prove that the peer has all envelopes of the
//! cluster: see [`peer_egress`](crate::peer_egress).
//!
//! The sync has no time limit. While no peer is reachable, the listing
//! stays stale ([`PublishState::AwaitingSync`]). This loses nothing: an
//! envelope gets to other nodes only through a peer, so a write that no
//! peer receives helps no node to find this one. If the ledger lists no
//! other node, the sync returns immediately.
//!
//! A wake during the sync starts the round again, so a listing that
//! changed in the meantime is not written from an old comparison.
//!
//! The actor maintains the transports only for the endpoint that the
//! ledger already names. A delisted node stays delisted, and a node that is
//! listed under another endpoint id does not change: see
//! [`Core::advertise`](crate::Core::advertise). [`PublishState`] is the
//! state of the listing, which `lotusctl status` reports.
//!
//! The address comes from `Endpoint::watch_addr`. The addresses of
//! `--advertise` are added to it before the actor sees it.
//!
//! The address of an endpoint changes frequently: each interface or relay
//! event changes it. Each publish is a signed envelope on a permanent chain.
//! Thus a wake starts a settle timer and does not publish immediately. When
//! the timer fires, the publish uses the address at that time.
//!
//! The actor never awaits the mainloop, in its loop or in the subscription
//! before the loop, because the mainloop awaits *this actor* on shutdown
//! and for a status query. Thus the publish runs on its own task and sends
//! its outcome back to the actor.

use std::{fmt, pin::Pin, time::Duration};

use iroh::{EndpointAddr, Watcher};
use state::{CLUSTER_NODES_KEY, TRUSTED_KEYS_KEY};
use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{Sleep, sleep},
};
use wire::{
    KeyId,
    msg::NamespaceKey,
    subkey::{Subkey, SubkeyPath},
};

use crate::{
    AdvertiseError, Advertised, CannotSignAlone, ChangeFilter, Core, Listing, Responder,
    SubscriptionHandle, server::WeakServerHandle,
};

/// The time that the address must stay the same after a change before it
/// is published. Each publish is a signed envelope on a permanent chain, so
/// this time is long: a connection that is unstable for a minute costs one
/// envelope, not one envelope for each change. During this time, peers
/// can still find a node with a stale listing by its endpoint id, through
/// discovery.
pub const DEFAULT_SETTLE: Duration = Duration::from_secs(60);

/// The status of the listing of this node, as known to the actor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishState {
    /// No comparison has been done yet.
    Unchecked,
    /// The ledger lists the address that the endpoint reports.
    Published,
    /// The address changed. A publish is in progress, or will start when
    /// the address settles.
    Pending,
    /// The listing is stale. The actor waits to sync with a peer before it
    /// writes, because a write onto a stale head makes a fork.
    AwaitingSync,
    /// The ledger does not list this node, so there is no listing to keep.
    NotListed,
    /// The ledger lists this node under another endpoint id, so this
    /// endpoint does not keep the listing.
    OtherEndpoint(iroh::EndpointId),
    /// The listing is stale and this node cannot sign the update alone.
    CannotSign(CannotSignAlone),
    /// The last publish failed for the given reason. The actor tries again
    /// on the next wake.
    Failed(String),
}

impl fmt::Display for PublishState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PublishState::Unchecked => f.write_str("not checked yet"),
            PublishState::Published => f.write_str("published"),
            PublishState::Pending => f.write_str("pending"),
            PublishState::AwaitingSync => f.write_str("waiting to sync with a peer"),
            PublishState::NotListed => f.write_str("not listed in the cluster"),
            PublishState::OtherEndpoint(id) => {
                write!(f, "listed under another endpoint, {}", id.to_z32())
            }
            PublishState::CannotSign(reason) => write!(f, "cannot sign the update: {reason}"),
            PublishState::Failed(reason) => write!(f, "failed: {reason}"),
        }
    }
}

#[derive(Debug)]
enum PublishMsg {
    Shutdown(Responder<(), ()>),
    State(Responder<PublishState, ()>),
    /// The mainloop compared the listing with the address.
    Checked(Result<Listing, AdvertiseError>),
    /// The sync wait with this number ended. `Err` if the server is stopping.
    Synced(u64, Result<(), ()>),
    /// The mainloop answered the write.
    Landed(Result<Advertised, AdvertiseError>),
}

/// The address-publishing actor, before it is spawned.
///
/// Generic over the watcher, not an [`iroh::Endpoint`], so that a test can
/// replace the addresses that the endpoint reports.
#[derive(Debug)]
pub(crate) struct AddrPublish<W> {
    addr: W,
    server: WeakServerHandle,
    /// The id of this node. This is the key of the entry that the actor keeps.
    node: KeyId,
    settle: Duration,
}

impl<W> AddrPublish<W>
where
    W: Watcher<Value = EndpointAddr> + Send + Unpin + 'static,
{
    pub(crate) fn new(addr: W, server: WeakServerHandle, node: KeyId) -> Self {
        Self {
            addr,
            server,
            node,
            settle: DEFAULT_SETTLE,
        }
    }

    /// The time that the address must stay the same before it is published.
    pub(crate) fn with_settle(mut self, settle: Duration) -> Self {
        self.settle = settle;
        self
    }

    /// Starts the actor on its own task. Returns the handle that the server
    /// uses to control it.
    ///
    /// The subscription is registered here, on the core that the caller
    /// still holds. The actor does not ask the mainloop for it after the
    /// start: if the actor awaits the mainloop before it serves its own
    /// channel, and the mainloop calls the actor first, they deadlock. Also,
    /// the subscription is in place before the mainloop receives its first
    /// message, so no change can be missed.
    pub(crate) fn spawn(self, core: &Core) -> AddrPublishHandle {
        let ledger = core.subscribe(Self::filter(self.node));
        let (tx, rx) = mpsc::channel(8);
        let join = tokio::spawn(self.run(tx.clone(), rx, ledger));
        AddrPublishHandle { tx, join }
    }

    async fn run(
        mut self,
        tx: mpsc::Sender<PublishMsg>,
        mut cmd: mpsc::Receiver<PublishMsg>,
        mut ledger: SubscriptionHandle,
    ) {
        let mut state = PublishState::Unchecked;
        let mut round = Round::default();
        let mut timer = Settle::default();
        // The first check runs immediately: the listing can be stale from
        // before this node started.
        timer.arm(Duration::ZERO);

        loop {
            tokio::select! {
                // Commands have priority over wakes, so an address that
                // changes continuously does not delay a shutdown.
                biased;

                msg = cmd.recv() => match msg {
                    Some(PublishMsg::Shutdown(r)) => {
                        round.abandon();
                        return r.respond(Ok(()));
                    }
                    Some(PublishMsg::State(r)) => r.respond(Ok(state.clone())),
                    Some(PublishMsg::Checked(Ok(Listing::Stale))) => {
                        if state != PublishState::AwaitingSync {
                            tracing::info!("this node's listed address is stale; syncing with a peer before the update");
                        }
                        state = PublishState::AwaitingSync;
                        round.await_sync(&self.server, &tx);
                    }
                    Some(PublishMsg::Checked(checked)) => {
                        // A listing that is not stale needs no write, so it
                        // settles as an advertise that kept the listing.
                        let kept = checked.map(|listing| {
                            listing.kept().expect("the arm above takes a stale listing")
                        });
                        state = Self::settle_outcome(kept);
                        if round.landed() {
                            timer.arm(self.settle);
                        }
                    }
                    Some(PublishMsg::Synced(wait, Ok(()))) if round.awaits(wait) => {
                        state = PublishState::Pending;
                        round.write(&self.server, &tx, self.addr.get());
                    }
                    Some(PublishMsg::Synced(wait, Err(()))) if round.awaits(wait) => {
                        state = Self::settle_outcome(Err(AdvertiseError::ServerGone));
                        if round.landed() {
                            timer.arm(self.settle);
                        }
                    }
                    // A wait that a later wake replaced.
                    Some(PublishMsg::Synced(..)) => {}
                    Some(PublishMsg::Landed(outcome)) => {
                        state = Self::settle_outcome(outcome);
                        if round.landed() {
                            timer.arm(self.settle);
                        }
                    }
                    // The server dropped this actor: the server is stopping.
                    None => return,
                },
                () = timer.fired() => {
                    let addr = self.addr.get();
                    if round.check(&self.server, &tx, addr) {
                        state = Self::in_progress(state);
                    }
                }
                moved = self.addr.updated() => match moved {
                    Ok(_) => {
                        state = Self::in_progress(state);
                        timer.arm(self.settle);
                    }
                    // The endpoint is gone. The address cannot change again.
                    Err(_) => return,
                },
                changed = ledger.next() => match changed {
                    Some(_) => timer.arm(self.settle),
                    // The core is gone. The listing cannot change again.
                    None => return,
                },
            }
        }
    }

    /// The state while a round runs. A node that waits to sync stays in
    /// that state through a new check, because the check does not end the
    /// wait: `status` must not show a different state for a moment.
    fn in_progress(state: PublishState) -> PublishState {
        match state {
            PublishState::AwaitingSync => PublishState::AwaitingSync,
            _ => PublishState::Pending,
        }
    }

    /// The changes that wake the actor: the listing of this node, and the
    /// trusted key set, which controls whether the node can write a listing.
    fn filter(node: KeyId) -> ChangeFilter {
        let nodes = NamespaceKey::try_new(CLUSTER_NODES_KEY).expect("the reserved key is static");
        let keys = NamespaceKey::try_new(TRUSTED_KEYS_KEY).expect("the reserved key is static");
        let own = SubkeyPath::try_new(vec![Subkey::Key(node.to_hex().as_ref().to_owned())])
            .expect("one segment is not empty");
        ChangeFilter::path(nodes, own).and_namespace(keys)
    }

    /// Returns the state after a publish outcome, and logs the outcome at
    /// the applicable level.
    fn settle_outcome(outcome: Result<Advertised, AdvertiseError>) -> PublishState {
        match outcome {
            Ok(Advertised::Unchanged) => PublishState::Published,
            Ok(Advertised::Written(digest)) => {
                tracing::info!(envelope = %digest.to_hex().as_ref(), "published this node's address");
                PublishState::Published
            }
            Ok(Advertised::NotListed) => {
                tracing::debug!("this node is not listed in the cluster; not publishing");
                PublishState::NotListed
            }
            Ok(Advertised::OtherEndpoint(id)) => {
                tracing::warn!(
                    listed = %id.fmt_short(),
                    "the ledger lists this node under another endpoint id; not publishing"
                );
                PublishState::OtherEndpoint(id)
            }
            Ok(Advertised::CannotSign(reason)) => {
                tracing::warn!(%reason, "this node's listed address is stale and it cannot update it alone");
                PublishState::CannotSign(reason)
            }
            Err(e) => {
                tracing::warn!(error = %e, "publishing this node's address");
                PublishState::Failed(e.to_string())
            }
        }
    }
}

/// The settle timer. It is not armed until a wake arms it. A wake does not
/// change a timer that is already armed. Thus an address that changes
/// continuously is published once in each period, not never.
#[derive(Default)]
struct Settle(Option<Pin<Box<Sleep>>>);

impl Settle {
    fn arm(&mut self, after: Duration) {
        if self.0.is_none() {
            self.0 = Some(Box::pin(sleep(after)));
        }
    }

    /// Resolves when the armed timer fires, and disarms it. If the timer is
    /// not armed, never resolves.
    async fn fired(&mut self) {
        match &mut self.0 {
            Some(timer) => {
                timer.as_mut().await;
                self.0 = None;
            }
            None => std::future::pending().await,
        }
    }
}

/// The step of a round that is in progress.
#[derive(Debug, Default)]
enum Step {
    #[default]
    Idle,
    /// The mainloop compares the listing with the address.
    Checking,
    /// The task that waits for a sync with a peer.
    AwaitingSync(JoinHandle<()>),
    /// The mainloop writes the listing.
    Writing,
}

/// One round at a time: check, sync, write. Merges the wakes that arrive
/// during a round.
///
/// A wake during the check or the write causes only one more round, after
/// the current round completes. A wake during the sync wait starts the
/// round again immediately: the wait can be long, and the listing or the
/// address can change during it.
#[derive(Debug, Default)]
struct Round {
    step: Step,
    again: bool,
    /// The number of the last sync wait. A message from an earlier wait is
    /// ignored.
    waits: u64,
}

impl Round {
    /// Starts a round with the check of `addr`. If a check or a write is in
    /// progress, records that one more round is necessary after it.
    /// Returns whether a round was started.
    fn check(
        &mut self,
        server: &WeakServerHandle,
        tx: &mpsc::Sender<PublishMsg>,
        addr: EndpointAddr,
    ) -> bool {
        match std::mem::take(&mut self.step) {
            Step::Idle => {}
            Step::AwaitingSync(wait) => wait.abort(),
            busy @ (Step::Checking | Step::Writing) => {
                self.step = busy;
                self.again = true;
                return false;
            }
        }
        self.step = Step::Checking;
        let server = server.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            let checked = match server.upgrade() {
                Some(server) => server.listing(addr).await,
                None => Err(AdvertiseError::ServerGone),
            };
            // This fails only if the actor is gone. Then no caller waits
            // for the answer.
            let _ = tx.send(PublishMsg::Checked(checked)).await;
        });
        true
    }

    /// Waits for a sync with a peer, on its own task.
    fn await_sync(&mut self, server: &WeakServerHandle, tx: &mpsc::Sender<PublishMsg>) {
        self.waits += 1;
        let wait = self.waits;
        let server = server.clone();
        let tx = tx.clone();
        self.step = Step::AwaitingSync(tokio::spawn(async move {
            // The strong handle drops at the end of this statement, before
            // the wait. The wait can last until a peer is reachable, and a
            // strong handle keeps the server running.
            let answer = match server.upgrade() {
                Some(server) => Some(server.request_sync().await),
                None => None,
            };
            let synced = match answer {
                // A dropped sender means that the egress is gone.
                Some(answer) => answer.await.unwrap_or(Err(())),
                None => Err(()),
            };
            // This fails only if the actor is gone.
            let _ = tx.send(PublishMsg::Synced(wait, synced)).await;
        }));
    }

    /// Whether the round waits for the sync wait number `wait`.
    fn awaits(&self, wait: u64) -> bool {
        matches!(self.step, Step::AwaitingSync(_)) && self.waits == wait
    }

    /// Sends `addr` to the mainloop to write.
    fn write(
        &mut self,
        server: &WeakServerHandle,
        tx: &mpsc::Sender<PublishMsg>,
        addr: EndpointAddr,
    ) {
        self.step = Step::Writing;
        let server = server.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            let outcome = match server.upgrade() {
                Some(server) => server.advertise(addr).await,
                None => Err(AdvertiseError::ServerGone),
            };
            // This fails only if the actor is gone.
            let _ = tx.send(PublishMsg::Landed(outcome)).await;
        });
    }

    /// Records that the round completed. Returns whether one more round is
    /// necessary.
    fn landed(&mut self) -> bool {
        self.step = Step::Idle;
        std::mem::take(&mut self.again)
    }

    /// Stops the sync wait, if one is in progress.
    fn abandon(&mut self) {
        if let Step::AwaitingSync(wait) = std::mem::take(&mut self.step) {
            wait.abort();
        }
    }
}

/// The handle that the server uses for its address-publishing actor.
#[derive(Debug)]
pub(crate) struct AddrPublishHandle {
    tx: mpsc::Sender<PublishMsg>,
    join: JoinHandle<()>,
}

impl AddrPublishHandle {
    /// Stops the actor and waits for it to exit. If the actor is already
    /// gone, this is not an error: the actor stopped for its own reason, and
    /// the outcome is the same.
    pub(crate) async fn shutdown(self) {
        let (send, recv) = Responder::channel();
        let _ = self.tx.send(PublishMsg::Shutdown(send)).await;
        let _ = recv.await;
        if let Err(e) = self.join.await
            && e.is_panic()
        {
            tracing::error!(error = %e, "address publisher panicked");
        }
    }

    /// The status of the listing of this node.
    pub(crate) async fn state(&self) -> Result<PublishState, ()> {
        let (send, recv) = Responder::channel();
        let _ = self.tx.send(PublishMsg::State(send)).await;
        recv.await.map_err(|_| ())?
    }
}
