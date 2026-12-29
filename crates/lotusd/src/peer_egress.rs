//! The peer-egress actor. It keeps a connection open to each other node
//! that the ledger lists, and updates the connections when the list changes.
//!
//! This actor handles outbound connections only. It is the counterpart of
//! [`peer_ingress`](crate::peer_ingress).
//!
//! The actor is level-triggered, not edge-triggered. A subscription on the
//! `_lotus_nodes` namespace tells *that* the set changed. It does not tell
//! the value of each entry before and after. A subscriber that is late is
//! woken one time for many merged movements. Thus each wake reads the full
//! namespace again and compares the set with the connection table:
//!  - The actor dials entries that are not in the table.
//!  - The actor closes connections for entries that are no longer in the set.
//!  - The actor sends the new address to an entry whose address changed.
//!
//! Reorgs, merged wakes and many fast edits all use this same step.
//!
//! There is one task for each peer. The task owns the connection to that
//! peer and dials it again with backoff. Over each connection, the task
//! announces the head of this node when the head moves. A second
//! subscription gives the head to all peer tasks. An announce is one
//! `sync::Announce` on a uni-stream. If the head of the peer is different,
//! the peer pulls back over the same connection, and the task serves that
//! pull.
//!
//! The task also pulls one time on connect. From this pull, it learns the
//! software version of the peer (`software` in [`PeerState::Connected`],
//! which `lotusctl status` and the `/peers` page of `lotusweb` show).
//! Without this pull, a peer that is in sync never opens a session.
//!
//! The actor also answers sync requests
//! ([`ServerHandle::sync`](crate::ServerHandle::sync)). A request is
//! answered while at least one connection to a peer is synced: on that
//! connection, this node learned that its log contains the head of the
//! peer (see [`peer_link`](crate::peer_link)). The connection can be one
//! that this actor dialled or one that the ingress accepted. A request
//! starts no pull. This is a weaker promise than a pull at the time of the
//! request: the peer can be behind the other nodes, and it can have a new
//! envelope that it did not announce yet. It is sufficient to stop a node
//! that was offline from a write before it reconnects, because a
//! connection does not survive the time offline.
//!
//! If no connection is synced, the request waits, and each peer task that
//! waits in backoff dials immediately. If the ledger lists no other node,
//! there is no peer to sync with, and the request is answered immediately.
//! A request has no time limit: while no peer is reachable, it stays open.
//! The [address publisher](crate::addr_publish) uses a request before each
//! write.
//!
//! `route` in [`PeerState::Connected`] follows the selected path of the
//! connection (`paths_stream`): direct, relay, or a custom transport.
//!
//! The actor never awaits the mainloop, in its loop or in the subscriptions
//! before the loop, because the mainloop awaits *this actor* on shutdown
//! and for a status query. Thus a read of the ledger runs on its own task
//! and sends its result back to the actor.

use std::{collections::BTreeMap, fmt, net::SocketAddr, ops::ControlFlow, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayUrl, TransportAddr,
    endpoint::{Connection, Path, PathList},
};
use state::CLUSTER_NODES_KEY;
use tokio::{
    sync::{mpsc, watch},
    task::{Id, JoinHandle, JoinSet},
    time::{Instant, sleep, timeout},
};
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;
use wire::{EnvelopeDigest, KeyId, msg::NamespaceKey};

use crate::{
    ChangeFilter, Core, RequestError, Responder, ServerHandle, SubscriptionHandle, ip_family,
    peer_ingress::CloseReason,
    peer_link::{Link, SyncedLinks},
    server::WeakServerHandle,
};

/// The first wait after a dial fails. Each subsequent failure doubles it.
pub const BACKOFF_BASE: Duration = Duration::from_secs(1);

/// The maximum wait between dials of a peer that has been unreachable for
/// less than the first threshold in [`BACKOFF_SLOW`].
pub const BACKOFF_MAX: Duration = Duration::from_secs(60);

/// The wait between dials of a peer that has been unreachable for a long
/// time. Each pair is a threshold and the wait after that threshold. Both
/// values increase through the list.
pub const BACKOFF_SLOW: [(Duration, Duration); 3] = [
    (Duration::from_secs(30 * 60), Duration::from_secs(5 * 60)),
    (Duration::from_secs(60 * 60), Duration::from_secs(10 * 60)),
    (
        Duration::from_secs(2 * 60 * 60),
        Duration::from_secs(15 * 60),
    ),
];

/// The time that peer tasks have to close their connections on shutdown.
/// After this time, they are aborted.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// The status of the connection to a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerState {
    /// A dial is in progress. `attempt` is the number of failures before it.
    Dialing { attempt: u32 },
    /// The connection is up. `software` is the version in the `Hello` of
    /// the peer. It is `None` until a session receives it, or if the peer
    /// does not send it. `route` is the path that iroh selected. It is
    /// `None` if iroh has not selected a path.
    Connected {
        software: Option<String>,
        route: Option<Route>,
    },
    /// The last dial failed. The task waits before the next dial.
    Backoff { attempt: u32 },
}

impl fmt::Display for PeerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerState::Dialing { attempt: 0 } => f.write_str("dialing"),
            PeerState::Dialing { attempt } => write!(f, "dialing (retry {attempt})"),
            PeerState::Connected { software, route } => {
                f.write_str("connected")?;
                if let Some(route) = route {
                    write!(f, " ({route})")?;
                }
                if let Some(software) = software {
                    write!(f, ", running {software}")?;
                }
                Ok(())
            }
            PeerState::Backoff { attempt } => write!(f, "backoff after {attempt} failures"),
        }
    }
}

/// The path that the traffic of a connection uses to get to its peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// Directly to the address of the peer, with or without holepunching.
    Direct(SocketAddr),
    /// Through a relay server.
    Relay(RelayUrl),
    /// Over a custom transport. lotusd never binds one, but an endpoint
    /// that a caller gives to lotusd (for example, in tests) can. The value
    /// is the address as iroh formats it: its type is public only with an
    /// unstable feature.
    ///
    /// The in-memory network of the tests is a custom transport. Thus only
    /// a test over loopback UDP sees [`Route::Direct`].
    Custom(String),
}

impl Route {
    /// The route of the selected path in `paths`, if there is one.
    fn selected(paths: &PathList<'_>) -> Option<Self> {
        paths
            .iter()
            .find(Path::is_selected)
            .and_then(|path| match path.remote_addr() {
                TransportAddr::Ip(addr) => Some(Route::Direct(*addr)),
                TransportAddr::Relay(url) => Some(Route::Relay(url.clone())),
                TransportAddr::Custom(addr) => Some(Route::Custom(addr.to_string())),
                // `TransportAddr` is non-exhaustive. This build cannot
                // describe a route of an unknown kind.
                _ => None,
            })
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Route::Direct(addr) => write!(f, "direct {addr}"),
            Route::Relay(url) => write!(f, "relay {url}"),
            Route::Custom(addr) => write!(f, "custom {addr}"),
        }
    }
}

/// One peer, as known to the egress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStatus {
    /// The id of the node in the cluster. This is its key in `_lotus_nodes`.
    pub node: KeyId,
    /// The address of the node in the ledger.
    pub addr: EndpointAddr,
    pub state: PeerState,
}

#[derive(Debug)]
enum EgressMsg {
    Shutdown(Responder<(), ()>),
    Peers(Responder<Vec<PeerStatus>, ()>),
    /// A sync request. The actor keeps the responder until a connection
    /// is synced.
    Sync(Responder<(), ()>),
    /// The result of the ledger read by the refresh task.
    Desired(Result<BTreeMap<KeyId, EndpointAddr>, RequestError>),
}

/// The peer-egress actor, before it is spawned.
#[derive(Debug)]
pub(crate) struct PeerEgress {
    endpoint: Endpoint,
    server: WeakServerHandle,
    /// The id of this node. The actor never dials the entry of this node.
    node: KeyId,
    links: SyncedLinks,
}

/// A peer in the table: the task that keeps its connection, and the
/// channels that the actor uses to communicate with the task.
#[derive(Debug)]
struct Peer {
    /// The address to dial. The task reads the current value at each dial.
    addr: watch::Sender<EndpointAddr>,
    state: watch::Receiver<PeerState>,
    cancel: CancellationToken,
    /// The task in the set for this peer. If a peer is replaced under the
    /// same node id, it gets a new task. The exit of the old task must not
    /// be taken as the exit of the new task.
    task: Id,
}

impl PeerEgress {
    pub(crate) fn new(
        endpoint: Endpoint,
        server: WeakServerHandle,
        node: KeyId,
        links: SyncedLinks,
    ) -> Self {
        Self {
            endpoint,
            server,
            node,
            links,
        }
    }

    /// Starts the actor on its own task. Returns the handle that the server
    /// uses to control it.
    ///
    /// The subscriptions are registered here, on the core that the caller
    /// still holds. The actor does not ask the mainloop for them after the
    /// start: if the actor awaits the mainloop before it serves its own
    /// channel, and the mainloop calls the actor first, they deadlock. Also,
    /// the subscriptions are in place before the mainloop receives its
    /// first message, so no change can be missed.
    pub(crate) fn spawn(self, core: &Core) -> PeerEgressHandle {
        let key = NamespaceKey::try_new(CLUSTER_NODES_KEY).expect("the reserved key is static");
        let nodes = core.subscribe(ChangeFilter::namespace(key));
        let heads = core.subscribe(ChangeFilter::head());
        let (tx, rx) = mpsc::channel(8);
        let join = tokio::spawn(self.run(tx.clone(), rx, nodes, heads));
        PeerEgressHandle { tx, join }
    }

    async fn run(
        self,
        tx: mpsc::Sender<EgressMsg>,
        mut cmd: mpsc::Receiver<EgressMsg>,
        mut nodes: SubscriptionHandle,
        mut heads: SubscriptionHandle,
    ) {
        // The initial value is the head when the subscription opened. Each
        // later movement arrives as a notification, so no stale head is
        // announced.
        let (head, _) = watch::channel(heads.opened_at());

        let mut peer_table: BTreeMap<KeyId, Peer> = BTreeMap::new();
        let mut peer_conn_tasks: JoinSet<KeyId> = JoinSet::new();
        let cancel = CancellationToken::new();
        let mut gate = SyncGate::new(&self.links);
        let mut synced = self.links.watch();
        let mut refresh = Refresh::default();
        refresh.request(&self.server, &tx);

        loop {
            tokio::select! {
                // Commands have priority over wakes, so a namespace that
                // changes continuously does not delay a shutdown.
                biased;

                msg = cmd.recv() => match msg {
                    Some(EgressMsg::Shutdown(r)) => {
                        Self::stop(peer_conn_tasks, cancel).await;
                        r.respond(Ok(()));
                        return;
                    }
                    Some(EgressMsg::Peers(r)) => r.respond(Ok(Self::statuses(&peer_table))),
                    Some(EgressMsg::Sync(r)) => gate.request(r, peer_table.len()),
                    Some(EgressMsg::Desired(Ok(desired))) => {
                        self.reconcile(
                            desired,
                            &mut peer_table,
                            &mut peer_conn_tasks,
                            &cancel,
                            &head,
                            &gate,
                        );
                        gate.listed = true;
                        gate.settle(peer_table.len());
                        refresh.landed(&self.server, &tx);
                    }
                    Some(EgressMsg::Desired(Err(RequestError::ServerGone))) => {
                        return Self::stop(peer_conn_tasks, cancel).await;
                    }
                    Some(EgressMsg::Desired(Err(RequestError::Chain(e)))) => {
                        // Keep the current table: the last set that was read
                        // is the best estimate until the ledger can be read.
                        tracing::warn!(error = %e, "reading cluster nodes");
                        refresh.landed(&self.server, &tx);
                    }
                    // The server dropped this actor: the server is stopping.
                    None => return Self::stop(peer_conn_tasks, cancel).await,
                },
                changed = nodes.next() => match changed {
                    Some(_) => refresh.request(&self.server, &tx),
                    // The core is gone. The set cannot change again.
                    None => return Self::stop(peer_conn_tasks, cancel).await,
                },
                moved = heads.next() => match moved {
                    Some(moved) => {
                        head.send_replace(moved.head);
                    }
                    None => return Self::stop(peer_conn_tasks, cancel).await,
                },
                // Remove finished peer tasks. A peer task ends only when the actor
                // stops it. If the table entry names a different task, the peer was
                // replaced, and the entry belongs to the new task: keep it.
                Some(res) = peer_conn_tasks.join_next_with_id() => match res {
                    Ok((id, node)) => {
                        if peer_table.get(&node).is_some_and(|peer| peer.task == id) {
                            peer_table.remove(&node);
                            // The last peer can be gone now.
                            gate.settle(peer_table.len());
                        }
                    }
                    Err(e) if e.is_panic() => {
                        tracing::error!(error = %e, "peer task panicked");
                    }
                    Err(_) => {}
                },
                // The actor holds a sender, so this channel never closes.
                Ok(()) = synced.changed() => gate.settle(peer_table.len()),
            }
        }
    }

    /// Makes the table agree with `desired`.
    ///
    /// If the endpoint id of a peer changed, the peer is a different machine
    /// under the same node id. The old task is cancelled and a new task is
    /// spawned. If the transport addresses of a peer changed, the peer is
    /// the same machine at a new location. It keeps its connection, and the
    /// next dial uses the new addresses.
    fn reconcile(
        &self,
        desired: BTreeMap<KeyId, EndpointAddr>,
        table: &mut BTreeMap<KeyId, Peer>,
        tasks: &mut JoinSet<KeyId>,
        cancel: &CancellationToken,
        head: &watch::Sender<EnvelopeDigest>,
        gate: &SyncGate,
    ) {
        let desired: BTreeMap<KeyId, EndpointAddr> = desired
            .into_iter()
            .filter(|(node, addr)| *node != self.node && addr.id != self.endpoint.id())
            .map(|(node, addr)| (node, ip_family::reachable(&self.endpoint, addr)))
            .collect();

        let gone: Vec<KeyId> = table
            .keys()
            .filter(|node| !desired.contains_key(node))
            .copied()
            .collect();
        for node in gone {
            if let Some(peer) = table.get(&node) {
                tracing::info!(%node, "node removed from cluster");
                peer.cancel.cancel();
            }
        }

        for (node, addr) in desired {
            match table.get(&node) {
                Some(peer) if peer.addr.borrow().id == addr.id => {
                    let moved = peer.addr.send_if_modified(|current| {
                        let changed = *current != addr;
                        if changed {
                            *current = addr;
                        }
                        changed
                    });
                    if moved {
                        tracing::info!(%node, "node addresses changed");
                    }
                }
                Some(peer) => {
                    tracing::info!(%node, "node re-keyed its endpoint");
                    peer.cancel.cancel();
                    let peer = self.spawn_peer(node, addr, tasks, cancel, head, gate);
                    table.insert(node, peer);
                }
                None => {
                    tracing::info!(%node, "node added to cluster");
                    let peer = self.spawn_peer(node, addr, tasks, cancel, head, gate);
                    table.insert(node, peer);
                }
            }
        }
    }

    /// Starts the task that keeps the connection to `node`.
    fn spawn_peer(
        &self,
        node: KeyId,
        addr: EndpointAddr,
        tasks: &mut JoinSet<KeyId>,
        cancel: &CancellationToken,
        head: &watch::Sender<EnvelopeDigest>,
        gate: &SyncGate,
    ) -> Peer {
        let (addr_tx, addr_rx) = watch::channel(addr);
        let (state_tx, state_rx) = watch::channel(PeerState::Dialing { attempt: 0 });
        let cancel = cancel.child_token();
        let span = tracing::info_span!("peer", %node);
        let task = tasks
            .spawn(
                maintain(PeerTask {
                    endpoint: self.endpoint.clone(),
                    server: self.server.clone(),
                    node,
                    addr: addr_rx,
                    head: head.subscribe(),
                    state: state_tx,
                    cancel: cancel.clone(),
                    dial: gate.dial.subscribe(),
                    links: self.links.clone(),
                })
                .instrument(span),
            )
            .id();
        Peer {
            addr: addr_tx,
            state: state_rx,
            cancel,
            task,
        }
    }

    fn statuses(table: &BTreeMap<KeyId, Peer>) -> Vec<PeerStatus> {
        table
            .iter()
            .map(|(node, peer)| PeerStatus {
                node: *node,
                addr: peer.addr.borrow().clone(),
                state: peer.state.borrow().clone(),
            })
            .collect()
    }

    /// Ends all peer tasks. Aborts the tasks that do not stop in time.
    async fn stop(mut tasks: JoinSet<KeyId>, cancel: CancellationToken) {
        cancel.cancel();
        let drained = timeout(SHUTDOWN_GRACE, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tracing::warn!(
                lingering = tasks.len(),
                "aborting peer tasks that did not close in time"
            );
            tasks.shutdown().await;
        }
    }
}

/// Merges reads of the ledger. Only one read is in progress at a time. All
/// wakes that arrive during a read cause only one more read, after the
/// current read completes.
#[derive(Debug, Default)]
struct Refresh {
    in_flight: bool,
    again: bool,
}

impl Refresh {
    /// Starts a read. If a read is in progress, records that one more read
    /// is necessary after it completes.
    fn request(&mut self, server: &WeakServerHandle, tx: &mpsc::Sender<EgressMsg>) {
        if self.in_flight {
            self.again = true;
            return;
        }
        self.in_flight = true;
        let server = server.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            let desired = match server.upgrade() {
                Some(server) => server.peer_addresses().await,
                None => Err(RequestError::ServerGone),
            };
            // This fails only if the actor is gone. Then no caller waits
            // for the answer.
            let _ = tx.send(EgressMsg::Desired(desired)).await;
        });
    }

    /// Records that the read completed. Starts the next read, if one is
    /// necessary.
    fn landed(&mut self, server: &WeakServerHandle, tx: &mpsc::Sender<EgressMsg>) {
        self.in_flight = false;
        if std::mem::take(&mut self.again) {
            self.request(server, tx);
        }
    }
}

/// The sync requests that wait for an answer.
#[derive(Debug)]
struct SyncGate {
    /// The number of synced connections, of the ingress and the egress.
    synced: watch::Receiver<usize>,
    /// Changes when a request must wait. Each peer task that waits in
    /// backoff watches it, and dials.
    dial: watch::Sender<u64>,
    waiting: Vec<Responder<(), ()>>,
    /// Whether the first read of the listed nodes completed. Before it, an
    /// empty table does not mean that the ledger lists no other node.
    listed: bool,
}

impl SyncGate {
    fn new(links: &SyncedLinks) -> Self {
        Self {
            synced: links.watch(),
            dial: watch::Sender::new(0),
            waiting: Vec::new(),
            listed: false,
        }
    }

    /// Adds a request. `peers` is the number of peers in the table. If the
    /// request must wait, tells the peer tasks to dial.
    fn request(&mut self, r: Responder<(), ()>, peers: usize) {
        // A caller that stopped waiting must not collect here.
        self.waiting.retain(|waiter| !waiter.is_closed());
        self.waiting.push(r);
        self.settle(peers);
        if !self.waiting.is_empty() {
            self.dial
                .send_modify(|asked| *asked = asked.wrapping_add(1));
        }
    }

    /// Answers all requests if a connection is synced. Also answers them
    /// if the ledger lists no other node: no peer can hold an envelope that
    /// this node does not have.
    fn settle(&mut self, peers: usize) {
        let alone = self.listed && peers == 0;
        if alone || *self.synced.borrow() > 0 {
            self.waiting.drain(..).for_each(|r| r.respond(Ok(())));
        }
    }
}

/// The channels and handles of the task that keeps the connection to one
/// peer.
#[derive(Debug)]
struct PeerTask {
    endpoint: Endpoint,
    server: WeakServerHandle,
    node: KeyId,
    addr: watch::Receiver<EndpointAddr>,
    head: watch::Receiver<EnvelopeDigest>,
    state: watch::Sender<PeerState>,
    cancel: CancellationToken,
    /// Changes when a sync request waits for a connection.
    dial: watch::Receiver<u64>,
    links: SyncedLinks,
}

/// Keeps the connection to one peer until cancelled. It dials, holds the
/// connection until it drops, and dials again with backoff.
async fn maintain(task: PeerTask) -> KeyId {
    let PeerTask {
        endpoint,
        server,
        node,
        mut addr,
        mut head,
        state,
        cancel,
        mut dial,
        links,
    } = task;
    let mut attempt: u32 = 0;
    // The last time that the peer was reachable: when the task started, or
    // when a connection ended.
    let mut last_up = Instant::now();
    loop {
        let target = addr.borrow_and_update().clone();
        state.send_replace(PeerState::Dialing { attempt });
        let dialled = tokio::select! {
            dialled = endpoint.connect(target, sync::ALPN) => dialled,
            () = cancel.cancelled() => return node,
        };

        match dialled {
            Ok(conn) => {
                attempt = 0;
                state.send_replace(PeerState::Connected {
                    software: None,
                    route: None,
                });
                tracing::info!("connected to peer");
                // The server is about to be dropped.
                let Some(server) = server.upgrade() else {
                    return node;
                };
                if hold(conn, server, &mut head, &state, &cancel, &links)
                    .await
                    .is_break()
                {
                    return node;
                }
                last_up = Instant::now();
            }
            Err(e) => {
                tracing::debug!(error = %e, attempt, "dialling peer");
            }
        }

        // A lost connection waits as a failed dial does. Otherwise, a peer
        // that accepts and then drops the connection causes a busy loop.
        attempt = attempt.saturating_add(1);
        state.send_replace(PeerState::Backoff { attempt });
        tokio::select! {
            () = sleep(backoff(attempt, last_up.elapsed())) => {}
            // Try a new address immediately.
            changed = addr.changed() => if changed.is_err() {
                return node;
            },
            // A sync request waits for one peer, so dial now. `attempt`
            // stays, so the next wait is not shorter.
            asked = dial.changed() => if asked.is_err() {
                return node;
            },
            () = cancel.cancelled() => return node,
        }
    }
}

/// Holds `conn` until it closes or the peer is cancelled. A cancel returns
/// `Break`, and this function closes the connection with the reason.
///
/// Announces the head of this node when it moves. The first announce is
/// the current head, so a peer that was disconnected gets current
/// immediately. Serves the pulls that the peer opens in reply. Also pulls
/// one time on connect. This pull makes this node current, and from its
/// `Hello`s, `state` gets the software version of the peer. Without it, a
/// peer that is already at the head of this node never opens a session.
///
/// `links` counts this connection as synced after a pull succeeds.
async fn hold(
    conn: Connection,
    server: ServerHandle,
    head: &mut watch::Receiver<EnvelopeDigest>,
    state: &watch::Sender<PeerState>,
    cancel: &CancellationToken,
    links: &SyncedLinks,
) -> ControlFlow<()> {
    let mut link = Link::new(conn.clone(), server, links.clone());
    // Copy the value first: do not hold the watch guard across the await.
    let current = *head.borrow_and_update();
    if let Err(e) = link.announce(current).await {
        tracing::debug!(error = %e, "announcing head on connect");
    }
    link.pull();
    let mut paths = conn.paths_stream();
    loop {
        let flow = tokio::select! {
            bi = conn.accept_bi() => match bi {
                Ok((send, recv)) => {
                    link.serve(send, recv);
                    ControlFlow::Continue(())
                }
                Err(e) => {
                    tracing::info!(reason = %e, "peer connection lost");
                    return ControlFlow::Continue(());
                }
            },
            moved = head.changed() => match moved {
                Ok(()) => {
                    let moved = *head.borrow_and_update();
                    if let Err(e) = link.announce(moved).await {
                        tracing::debug!(error = %e, "announcing head");
                    }
                    ControlFlow::Continue(())
                }
                // The egress is gone, so this task stops too.
                Err(_) => ControlFlow::Break(CloseReason::ShuttingDown),
            },
            Some(session) = link.next_session() => {
                let flow = link.settle(session);
                let software = link.peer_software();
                state.send_if_modified(|state| match state {
                    PeerState::Connected { software: known, .. } if known.as_deref() != software => {
                        *known = software.map(str::to_owned);
                        true
                    }
                    _ => false,
                });
                flow
            }
            // This stream ends with the connection. The `closed` arm below
            // handles that.
            Some(paths) = paths.next() => {
                let selected = Route::selected(&paths);
                state.send_if_modified(|state| match state {
                    PeerState::Connected { route, .. } if *route != selected => {
                        tracing::debug!(route = ?selected, "peer route changed");
                        *route = selected;
                        true
                    }
                    _ => false,
                });
                ControlFlow::Continue(())
            }
            closed = conn.closed() => {
                tracing::info!(reason = ?closed, "peer connection lost");
                return ControlFlow::Continue(());
            }
            () = cancel.cancelled() => ControlFlow::Break(CloseReason::Removed),
        };
        if let ControlFlow::Break(reason) = flow {
            reason.close(&conn);
            return match reason {
                // Closed because a session failed: dial again.
                CloseReason::Breach | CloseReason::Local => ControlFlow::Continue(()),
                _ => ControlFlow::Break(()),
            };
        }
    }
}

/// The wait before dial number `attempt + 1` of a peer that was last
/// reachable `down_for` ago.
///
/// The wait doubles from [`BACKOFF_BASE`] up to [`BACKOFF_MAX`]. If the
/// peer has been down for longer than a [`BACKOFF_SLOW`] threshold, the
/// wait is the wait for that threshold.
fn backoff(attempt: u32, down_for: Duration) -> Duration {
    BACKOFF_SLOW
        .iter()
        .rev()
        .find(|(threshold, _)| down_for >= *threshold)
        .map_or_else(
            || {
                // More doublings after the cap only cause overflow, so stop there.
                let doublings = attempt.saturating_sub(1).min(16);
                BACKOFF_BASE.saturating_mul(1 << doublings).min(BACKOFF_MAX)
            },
            |(_, wait)| *wait,
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    #[test]
    fn backoff_doubles_to_the_cap_while_recently_down() {
        let waits: Vec<_> = (1..=8).map(|n| backoff(n, MIN)).collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60].map(Duration::from_secs),);
    }

    #[test]
    fn backoff_slows_in_tiers_the_longer_a_peer_is_down() {
        let waits: Vec<_> = [29, 30, 59, 60, 119, 120, 60 * 24 * 90]
            .into_iter()
            .map(|mins| backoff(u32::MAX, MIN * mins).as_secs() / 60)
            .collect();
        assert_eq!(waits, [1, 5, 5, 10, 10, 15, 15]);
    }

    type Answer = tokio::sync::oneshot::Receiver<Result<(), ()>>;

    /// A gate after the first read of the listed nodes, and the count of
    /// synced connections that it watches.
    fn listed_gate() -> (SyncGate, SyncedLinks) {
        let links = SyncedLinks::new();
        let mut gate = SyncGate::new(&links);
        gate.listed = true;
        (gate, links)
    }

    /// Adds a request to `gate`, with `peers` in the table.
    fn request(gate: &mut SyncGate, peers: usize) -> Answer {
        let (r, answer) = Responder::channel();
        gate.request(r, peers);
        answer
    }

    fn answered(answer: &mut Answer) -> bool {
        matches!(answer.try_recv(), Ok(Ok(())))
    }

    #[test]
    fn a_sync_request_with_no_other_node_listed_is_answered_at_once() {
        let (mut gate, _links) = listed_gate();

        let mut answer = request(&mut gate, 0);

        assert!(answered(&mut answer));
    }

    #[test]
    fn a_sync_request_waits_for_the_first_read_of_the_listed_nodes() {
        let links = SyncedLinks::new();
        let mut gate = SyncGate::new(&links);
        // The table is empty because it was not read, not because the
        // ledger lists no other node.
        let mut answer = request(&mut gate, 0);
        assert!(!answered(&mut answer));

        gate.listed = true;
        gate.settle(0);

        assert!(answered(&mut answer));
    }

    #[test]
    fn a_sync_request_waits_for_a_synced_connection() {
        let (mut gate, links) = listed_gate();

        let mut answer = request(&mut gate, 1);
        assert!(!answered(&mut answer));

        let _link = links.enter();
        gate.settle(1);
        assert!(answered(&mut answer));
    }

    #[test]
    fn a_sync_request_is_answered_at_once_while_a_connection_is_synced() {
        let (mut gate, links) = listed_gate();
        let _link = links.enter();

        let mut answer = request(&mut gate, 1);

        assert!(answered(&mut answer));
    }

    #[test]
    fn a_sync_request_waits_again_after_the_synced_connection_ends() {
        let (mut gate, links) = listed_gate();
        drop(links.enter());

        let mut answer = request(&mut gate, 1);

        assert!(!answered(&mut answer));
    }

    #[test]
    fn one_synced_connection_answers_all_the_sync_requests_that_wait() {
        let (mut gate, links) = listed_gate();
        let mut first = request(&mut gate, 1);
        let mut second = request(&mut gate, 1);

        let _link = links.enter();
        gate.settle(1);

        assert!(answered(&mut first));
        assert!(answered(&mut second));
    }

    #[test]
    fn the_count_of_synced_connections_follows_each_connection() {
        let links = SyncedLinks::new();
        let count = links.watch();

        let first = links.enter();
        let second = links.enter();
        assert_eq!(*count.borrow(), 2);

        drop(first);
        assert_eq!(*count.borrow(), 1);
        drop(second);
        assert_eq!(*count.borrow(), 0);
    }

    #[test]
    fn a_sync_request_that_waits_tells_the_peer_tasks_to_dial() {
        let (mut gate, _links) = listed_gate();
        let dial = gate.dial.subscribe();

        let _answer = request(&mut gate, 1);

        assert!(dial.has_changed().unwrap());
    }

    #[test]
    fn a_sync_request_that_is_answered_at_once_starts_no_dial() {
        let (mut gate, links) = listed_gate();
        let _link = links.enter();
        let dial = gate.dial.subscribe();

        let _answer = request(&mut gate, 1);

        assert!(!dial.has_changed().unwrap());
    }

    #[test]
    fn a_sync_request_that_its_caller_dropped_is_removed() {
        let (mut gate, _links) = listed_gate();
        drop(request(&mut gate, 1));
        drop(request(&mut gate, 1));

        let _kept = request(&mut gate, 1);

        assert_eq!(gate.waiting.len(), 1);
    }

    #[test]
    fn a_sync_request_is_answered_when_the_last_peer_leaves() {
        let (mut gate, _links) = listed_gate();
        let mut answer = request(&mut gate, 1);

        gate.settle(0);

        assert!(answered(&mut answer));
    }
}

/// The handle that the server uses for its egress actor.
#[derive(Debug)]
pub(crate) struct PeerEgressHandle {
    tx: mpsc::Sender<EgressMsg>,
    join: JoinHandle<()>,
}

impl PeerEgressHandle {
    /// Closes all peer connections and waits for the actor to exit. If the
    /// actor is already gone, this is not an error: the actor stopped for
    /// its own reason, and the outcome is the same.
    pub(crate) async fn shutdown(self) {
        let (send, recv) = Responder::channel();
        let _ = self.tx.send(EgressMsg::Shutdown(send)).await;
        let _ = recv.await;
        if let Err(e) = self.join.await
            && e.is_panic()
        {
            tracing::error!(error = %e, "peer egress panicked");
        }
    }

    /// Gives a sync request to the actor. The actor answers on `r` when a
    /// connection is synced, so this returns before the answer. If the
    /// actor is gone, `r` drops, and the caller sees that.
    pub(crate) async fn sync(&self, r: Responder<(), ()>) {
        let _ = self.tx.send(EgressMsg::Sync(r)).await;
    }

    /// All peers in the table, with the status of each connection.
    pub(crate) async fn peers(&self) -> Result<Vec<PeerStatus>, ()> {
        let (send, recv) = Responder::channel();
        let _ = self.tx.send(EgressMsg::Peers(send)).await;
        recv.await.map_err(|_| ())?
    }
}
