//! The server actor: one mainloop task that owns the [`Core`]. Other code
//! reaches it only through the messages that a [`ServerHandle`] sends.
//!
//! Each connection on the local control socket gets its own task and its
//! own handle, so a slow client does not block the mainloop.
//!
//! The mainloop spawns the child actors on the iroh endpoint:
//! [`peer_ingress`](crate::peer_ingress), [`peer_egress`](crate::peer_egress)
//! and [`addr_publish`](crate::addr_publish). They hold a weak handle,
//! because the mainloop exits when all strong handles are gone.
//!
//! The invite tokens are only in the memory of the mainloop. They expire,
//! and each token can be redeemed one time. The mainloop refuses to issue
//! an invite if this node cannot sign an admission alone.
//!
//! Compaction runs on the mainloop. An hourly pass moves the oldest
//! envelope forward with [`Core::compact`], but only if enough envelopes
//! are prunable. [`ServerHandle::compact`] (`lotusctl compact`) does the
//! same immediately, however few envelopes are prunable. See
//! [`Core::compact`] for the envelopes that compaction always keeps.

use core::fmt;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    num::NonZeroU32,
    ops::ControlFlow,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use iroh::{Endpoint, EndpointAddr, Watcher};
use lotusd_rpc as rpc;
use state::Insert;
use storage::{LogEntry, NodeKind, StoredAt, ValueMeta};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{mpsc, oneshot},
    task::JoinHandle,
};
use wire::{
    Envelope, EnvelopeDigest, KeyId, Msg,
    msg::{
        AmendNamespaceKey, AmendOp, DeleteNamespace, IncrementDecrement, Namespace, SetNamespace,
        SetNamespaceKey,
    },
};

use crate::{
    AdmitError, AdvertiseError, Advertised, ChainError, ChangeFilter, ChangeSelector, CompactError,
    Compacted, Core, InitError, Listing, Responder, SubscriptionHandle, VERSION,
    addr_publish::{AddrPublish, AddrPublishHandle, PublishState},
    bootstrap::{InviteError, Invites, Welcomed},
    invite::{self, Invite, Token},
    ip_family::IpFamily,
    peer_egress::{PeerEgress, PeerEgressHandle, PeerState, PeerStatus, Route},
    peer_ingress::{PeerIngress, PeerIngressHandle},
    peer_link::SyncedLinks,
    relay_follow,
};

/// The maximum time that an invite is valid. A token is a bearer secret.
/// If it is valid for longer than the operator remembers it, it is a
/// forgotten secret.
pub const MAX_INVITE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// The number of newest envelopes that compaction keeps, whatever their
/// age. [`Server::with_keep_envelopes`] can change it.
pub const DEFAULT_KEEP_ENVELOPES: NonZeroU32 = NonZeroU32::new(32).unwrap();

/// The interval at which the mainloop looks for envelopes to prune.
const COMPACT_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// The minimum number of prunable envelopes for the periodic pass to prune.
/// A sweep for fewer envelopes costs more than it saves. A
/// [`ServerHandle::compact`] prunes eagerly instead.
const COMPACT_MIN_PRUNE: u64 = 40;

/// A newly issued invite, and the time for which the sponsor accepts it.
/// `ttl` is the granted time, capped at `MAX_INVITE_TTL`, not a clock
/// value. The invite records enforce this value, so report this value.
#[derive(Debug, Clone)]
pub struct Issued {
    pub invite: Invite,
    pub ttl: Duration,
}

#[derive(Debug)]
enum ServerMsg {
    Shutdown(Responder<(), ()>),
    ChainRange(Responder<rpc::ChainRange, ()>),
    Envelopes(
        rpc::EnvelopeSelector,
        Responder<Vec<(EnvelopeDigest, LogEntry)>, ChainError>,
    ),
    Insert(Vec<Envelope>, Responder<Insert, ChainError>),
    SyncAnswer(sync::Query, Responder<sync::Answer, ChainError>),
    Subscribe(ChangeFilter, Responder<SubscriptionHandle, ()>),
    Contains(EnvelopeDigest, Responder<bool, ChainError>),
    Watchers(Responder<usize, ()>),
    WatchOrphaned(
        EnvelopeDigest,
        Responder<Option<SubscriptionHandle>, ChainError>,
    ),
    PeerConnections(Responder<usize, ()>),
    PeerAddresses(Responder<BTreeMap<KeyId, EndpointAddr>, ChainError>),
    NodeNames(Responder<BTreeMap<KeyId, String>, ChainError>),
    Peers(Responder<Vec<PeerStatus>, ()>),
    Identity(Responder<Identity, ()>),
    Read(rpc::Read, Responder<rpc::ValueAt, ChainError>),
    Query(rpc::Query, Responder<rpc::Queried, ChainError>),
    Namespaces(Responder<rpc::NamespaceList, ChainError>),
    WeakWrite(
        WeakWrite,
        Option<EnvelopeDigest>,
        Responder<Option<rpc::Written>, ChainError>,
    ),
    Compact(Responder<Compacted, CompactError>),
    CreateInvite(u32, Duration, Responder<Issued, InviteError>),
    RedeemInvite(Token, Responder<Welcomed, InviteError>),
    Admit(
        wire::Key,
        EndpointAddr,
        Responder<EnvelopeDigest, AdmitError>,
    ),
    Listing(EndpointAddr, Responder<Listing, AdvertiseError>),
    Advertise(EndpointAddr, Responder<Advertised, AdvertiseError>),
    Published(Responder<Option<PublishState>, ()>),
    /// The egress answers on the responder, possibly much later.
    Sync(Responder<(), ()>),
    OrphanCount(Responder<u64, ChainError>),
}

/// A write that a local client requests. This node signs it onto its
/// current head. These are the weak writes of the control protocol, in one
/// type so that the mainloop and the handle serve them through one path.
#[derive(Debug, Clone)]
pub enum WeakWrite {
    Set(rpc::WeakSet),
    Push(rpc::WeakPush),
    Delete(rpc::WeakDelete),
    Increment(rpc::WeakIncrement),
    DeleteMatching(rpc::WeakDeleteMatching),
}

impl From<rpc::WeakDeleteMatching> for WeakWrite {
    fn from(delete: rpc::WeakDeleteMatching) -> Self {
        WeakWrite::DeleteMatching(delete)
    }
}

impl From<rpc::WeakSet> for WeakWrite {
    fn from(set: rpc::WeakSet) -> Self {
        WeakWrite::Set(set)
    }
}

impl From<rpc::WeakPush> for WeakWrite {
    fn from(push: rpc::WeakPush) -> Self {
        WeakWrite::Push(push)
    }
}

impl From<rpc::WeakDelete> for WeakWrite {
    fn from(delete: rpc::WeakDelete) -> Self {
        WeakWrite::Delete(delete)
    }
}

impl From<rpc::WeakIncrement> for WeakWrite {
    fn from(increment: rpc::WeakIncrement) -> Self {
        WeakWrite::Increment(increment)
    }
}

impl WeakWrite {
    /// The ledger message for this write, chained onto `prev`.
    ///
    /// With a path, the message is the nested form. Without a path, it is
    /// the whole-namespace form. An amend without a path applies to the
    /// whole value of the namespace. The ledger allows this when that value
    /// is one array or one integer.
    fn message(self, prev: EnvelopeDigest) -> Msg {
        match self {
            WeakWrite::Set(rpc::WeakSet {
                key,
                path: Some(path),
                value,
            }) => Msg::SetNamespaceKey(SetNamespaceKey {
                prev,
                key,
                path,
                value: Some(value),
            }),
            WeakWrite::Set(rpc::WeakSet {
                key,
                path: None,
                value,
            }) => Msg::SetNamespace(SetNamespace {
                prev,
                key,
                namespace: Namespace { value },
            }),
            WeakWrite::Push(rpc::WeakPush { key, path, value }) => {
                Msg::AmendNamespaceKey(AmendNamespaceKey {
                    prev,
                    key,
                    path,
                    op: AmendOp::AppendEntry(value),
                })
            }
            WeakWrite::Delete(rpc::WeakDelete {
                key,
                path: Some(path),
            }) => Msg::SetNamespaceKey(SetNamespaceKey {
                prev,
                key,
                path,
                value: None,
            }),
            WeakWrite::Delete(rpc::WeakDelete { key, path: None }) => {
                Msg::DeleteNamespace(DeleteNamespace { prev, key })
            }
            WeakWrite::Increment(rpc::WeakIncrement {
                key,
                path,
                delta,
                min,
                max,
            }) => Msg::AmendNamespaceKey(AmendNamespaceKey {
                prev,
                key,
                path,
                op: AmendOp::IncrementDecrement(IncrementDecrement { delta, min, max }),
            }),
            WeakWrite::DeleteMatching(rpc::WeakDeleteMatching {
                key,
                path,
                predicate,
            }) => Msg::AmendNamespaceKey(AmendNamespaceKey {
                prev,
                key,
                path,
                op: AmendOp::DeleteMatching(predicate),
            }),
        }
    }
}

/// The identity of a running node: its id in the cluster, and the endpoint
/// that it serves peers on, if it has one.
#[derive(Debug, Clone)]
pub struct Identity {
    pub node: KeyId,
    /// The id of the endpoint and its current reachable addresses. An
    /// operator compares this with the ledger entry for this node.
    pub endpoint: Option<EndpointAddr>,
    /// The IP families that the endpoint has bound sockets for. `None` if
    /// there is no endpoint or no IP socket.
    pub ip_family: Option<IpFamily>,
}

/// The server actor, encapsulates all running/server state.
#[derive(Debug)]
pub struct Server {
    core: Core,
    local_sock: UnixListener,
    /// The caller binds the endpoint, so a test can connect many nodes in
    /// any configuration. Without an endpoint, the node has no peers: local
    /// control works, but the node serves nothing over the network.
    endpoint: Option<Endpoint>,
    peer_connection_limit: Option<usize>,
    advertise_settle: Option<Duration>,
    advertise: Arc<[SocketAddr]>,
    ledger_relays: bool,
    keep_envelopes: NonZeroU32,
}

/// The address of `endpoint`, with the `advertise` addresses added to its
/// direct addresses.
fn advertised(addr: EndpointAddr, advertise: &[SocketAddr]) -> EndpointAddr {
    advertise
        .iter()
        .fold(addr, |addr, ip| addr.with_ip_addr(*ip))
}

impl Server {
    pub fn new(core: Core, local_sock: UnixListener) -> Result<Self, InitError> {
        Ok(Self {
            core,
            local_sock,
            endpoint: None,
            peer_connection_limit: None,
            advertise_settle: None,
            advertise: Arc::from([]),
            ledger_relays: false,
            keep_envelopes: DEFAULT_KEEP_ENVELOPES,
        })
    }

    /// Serves peers on `endpoint`. The endpoint must be bound with the ALPNs
    /// that [`Protocol::alpns`] lists. If not, the handshake refuses peers
    /// that use those protocols.
    ///
    /// [`Protocol::alpns`]: crate::peer_ingress::Protocol::alpns
    pub fn with_endpoint(mut self, endpoint: Endpoint) -> Self {
        self.endpoint = Some(endpoint);
        self
    }

    /// Sets the maximum number of peer connections that are served at the
    /// same time. Overrides
    /// [`DEFAULT_CONNECTION_LIMIT`](crate::peer_ingress::DEFAULT_CONNECTION_LIMIT).
    pub fn with_peer_connection_limit(mut self, limit: usize) -> Self {
        self.peer_connection_limit = Some(limit);
        self
    }

    /// Sets the time that the address of the endpoint must stay the same
    /// after a change before the node publishes it to the ledger. Overrides
    /// [`DEFAULT_SETTLE`](crate::addr_publish::DEFAULT_SETTLE).
    pub fn with_advertise_settle(mut self, settle: Duration) -> Self {
        self.advertise_settle = Some(settle);
        self
    }

    /// Adds `addrs` to the direct addresses of this node, in its ledger
    /// listing, its invites and its status. They are addresses where an
    /// operator knows the node is reachable, such as a forwarded port, that
    /// the endpoint cannot find by itself.
    pub fn with_advertise(mut self, addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.advertise = addrs.into_iter().collect();
        self
    }

    /// Keeps the relays of the endpoint the same as `relays.servers` in the
    /// ledger. The endpoint must be bound with no relays of its own.
    pub fn with_ledger_relays(mut self) -> Self {
        self.ledger_relays = true;
        self
    }

    /// Sets the number of newest envelopes that compaction keeps, whatever
    /// their age. Overrides [`DEFAULT_KEEP_ENVELOPES`]. The min-keep-minutes
    /// floor of the ledger always applies. This setting can only keep more.
    pub fn with_keep_envelopes(mut self, keep: NonZeroU32) -> Self {
        self.keep_envelopes = keep;
        self
    }

    /// Consumes the initialized server and starts an async task for its mainloop, returning
    /// a handle that can be used to query and control the server.
    ///
    /// This function spawns the peer ingress, the peer egress and the
    /// address publisher of this node as children of the mainloop. On each
    /// exit path, the mainloop stops them before it returns.
    pub async fn run(self) -> (ServerHandle, JoinHandle<()>) {
        let Self {
            mut core,
            local_sock,
            endpoint,
            peer_connection_limit,
            advertise_settle,
            advertise,
            ledger_relays,
            keep_envelopes,
        } = self;
        let (hnd_tx, mut hnd_recv) = mpsc::channel(8);
        let handle = ServerHandle(hnd_tx);
        let weak = handle.downgrade();

        // The two actors count their synced connections together.
        let links = SyncedLinks::new();
        let ingress = endpoint.clone().map(|ep| {
            let ingress = PeerIngress::new(ep, weak.clone(), links.clone());
            match peer_connection_limit {
                Some(limit) => ingress.with_connection_limit(limit),
                None => ingress,
            }
            .spawn()
        });
        // Both get the core to register their subscriptions on. Neither
        // can await the mainloop before it serves its own channel, because
        // the mainloop also awaits them.
        let egress = endpoint
            .clone()
            .map(|ep| PeerEgress::new(ep, weak.clone(), core.key_id(), links).spawn(&core));
        let publisher = endpoint.as_ref().map(|ep| {
            let extra = Arc::clone(&advertise);
            let addr = ep.watch_addr().map(move |addr| advertised(addr, &extra));
            let publisher = AddrPublish::new(addr, weak.clone(), core.key_id());
            match advertise_settle {
                Some(settle) => publisher.with_settle(settle),
                None => publisher,
            }
            .spawn(&core)
        });

        let relays = endpoint
            .as_ref()
            .filter(|_| ledger_relays)
            .map(|ep| relay_follow::spawn(ep.clone(), weak.clone(), &core));

        let join_hnd = tokio::spawn(async move {
            let mut peers = Peers {
                ingress,
                egress,
                publisher,
                endpoint,
                advertise,
                relays,
            };
            let mut invites = Invites::default();
            let mut compact = tokio::time::interval(COMPACT_INTERVAL);
            compact.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    // Control messages have priority over new connections, so a socket
                    // that accepts continuously does not delay a shutdown.
                    biased;

                    msg = hnd_recv.recv() => {
                        // All handles are dropped: no caller can send messages now.
                        let Some(msg) = msg else {
                            return peers.close().await;
                        };
                        if let ControlFlow::Break(r) = Self::handle_message(&mut core, &peers, &mut invites, keep_envelopes, msg).await {
                            // Shutdown. Respond on r when the shutdown is complete.
                            peers.close().await;
                            r.respond(Ok(()));
                            return;
                        }
                    }
                    conn = local_sock.accept() => match conn {
                        // Serve on its own task with its own handle, so the mainloop does not block
                        Ok((stream, _addr)) => match weak.upgrade() {
                            Some(handle) => {
                                tokio::spawn(Self::handle_connection(handle, stream));
                            }
                            // The server is about to be dropped
                            None => drop(stream),
                        },
                        Err(e) => tracing::warn!(error = %e, "accepting local connection"),
                    },
                    // Lazy by design: the pass prunes only when enough
                    // envelopes are prunable to justify a sweep. `lotusctl
                    // compact` prunes eagerly.
                    _ = compact.tick() => {
                        let pinned = invites.pinned_roots(Instant::now());
                        match core.compact(keep_envelopes, COMPACT_MIN_PRUNE, &pinned).await {
                            Ok(compacted) if compacted.pruned > 0 => {
                                tracing::info!(
                                    pruned = compacted.pruned,
                                    oldest = %compacted.to.to_hex().as_ref(),
                                    "compacted the envelope log",
                                );
                            }
                            Ok(_) => {}
                            Err(e) => tracing::warn!(error = %e, "compaction failed"),
                        }
                    }
                }
            }
        });

        (handle, join_hnd)
    }

    /// Routes one message to its handler, and gives each handler the components that it needs.
    ///
    /// Handlers take `&mut Core`, not `&Core`: the SQLite connection is `Send` but not `Sync`,
    /// so the spawned mainloop can hold only a unique borrow of the core across an await.
    async fn handle_message(
        core: &mut Core,
        peers: &Peers,
        invites: &mut Invites,
        keep_envelopes: NonZeroU32,
        msg: ServerMsg,
    ) -> ControlFlow<Responder<(), ()>> {
        match msg {
            ServerMsg::Shutdown(r) => return ControlFlow::Break(r),
            ServerMsg::ChainRange(r) => Self::handle_chain_range(core, r).await,
            ServerMsg::Envelopes(select, r) => r.respond(Self::read_envelopes(core, select)),
            // Both run to completion here on the mainloop. The guarantee
            // depends on the order of chain advances and registrations.
            // Thus neither can go to a task that could change that order.
            ServerMsg::Insert(envelopes, r) => r.respond(core.insert(envelopes)),
            ServerMsg::SyncAnswer(query, r) => {
                r.respond(core.sync_answer(query).map_err(ChainError::Storage));
            }
            ServerMsg::Subscribe(filter, r) => r.respond(Ok(core.subscribe(filter))),
            ServerMsg::Contains(digest, r) => r.respond(core.contains(digest)),
            ServerMsg::Watchers(r) => r.respond(Ok(core.subscriptions().count())),
            ServerMsg::WatchOrphaned(digest, r) => r.respond(core.watch_orphaned(digest)),
            ServerMsg::PeerConnections(r) => r.handle(peers.connections()).await,
            ServerMsg::PeerAddresses(r) => r.respond(core.peer_addresses()),
            ServerMsg::NodeNames(r) => r.respond(core.node_names()),
            ServerMsg::Peers(r) => r.handle(peers.statuses()).await,
            ServerMsg::Identity(r) => r.respond(Ok(Identity {
                node: core.key_id(),
                endpoint: peers.addr(),
                ip_family: peers.endpoint.as_ref().and_then(IpFamily::of),
            })),
            ServerMsg::Read(read, r) => r.respond(
                core.read(&read.key, read.path.as_ref())
                    .map(|(head, value)| rpc::ValueAt { head, value })
                    .map_err(ChainError::Storage),
            ),
            ServerMsg::Query(query, r) => r.respond(
                core.meta(&query.key, query.path.as_ref())
                    .map(|(head, meta)| rpc::Queried {
                        head,
                        meta: meta.map(|meta| value_meta(meta, query.kind)),
                    })
                    .map_err(ChainError::Storage),
            ),
            ServerMsg::Namespaces(r) => r.respond(
                core.namespaces()
                    .map(|(head, namespaces)| rpc::NamespaceList {
                        head,
                        namespaces: namespaces
                            .into_iter()
                            .map(|(key, kind)| rpc::NamespaceEntry {
                                key,
                                shape: shape(kind),
                            })
                            .collect(),
                    })
                    .map_err(ChainError::Storage),
            ),
            // On the mainloop for the same reason as `Insert`: the write is
            // signed onto the current head of the core.
            ServerMsg::WeakWrite(_, Some(head), r) if head != core.head() => r.respond(Ok(None)),
            ServerMsg::WeakWrite(write, _, r) => r.respond(
                core.sign_write(|prev| write.message(prev))
                    .map(|(digest, insert)| {
                        Some(rpc::Written {
                            digest,
                            head: core.head(),
                            outcome: outcome(insert),
                        })
                    }),
            ),
            ServerMsg::Compact(r) => {
                // Eager: prune all envelopes outside the policy, however few.
                let pinned = invites.pinned_roots(Instant::now());
                r.respond(core.compact(keep_envelopes, 1, &pinned).await);
            }
            ServerMsg::CreateInvite(weight, ttl, r) => {
                r.respond(Self::create_invite(core, peers, invites, weight, ttl));
            }
            ServerMsg::RedeemInvite(token, r) => r.respond(
                invites
                    .redeem(&token, Instant::now())
                    .map_err(InviteError::Redeem)
                    .and_then(|redeemed| {
                        core.welcome_root()
                            .map(|(root, state)| Welcomed {
                                root,
                                state,
                                weight: redeemed.weight,
                            })
                            .map_err(InviteError::Chain)
                    }),
            ),
            // On the mainloop, as all writes are: both envelopes are signed
            // onto the current head of the core before other code runs.
            ServerMsg::Admit(key, addr, r) => r.respond(core.admit(key, &addr)),
            ServerMsg::Listing(addr, r) => r.respond(core.listing(&addr)),
            ServerMsg::Advertise(addr, r) => r.respond(core.advertise(&addr)),
            ServerMsg::Published(r) => r.handle(peers.published()).await,
            // The mainloop only passes the request on. The answer can take
            // until a peer is reachable, and the mainloop must not wait.
            ServerMsg::Sync(r) => peers.sync(r).await,
            ServerMsg::OrphanCount(r) => {
                r.respond(core.orphan_count().map_err(ChainError::Storage));
            }
        }

        ControlFlow::Continue(())
    }

    /// Issues an invite that admits one node at `weight`, valid for `ttl`.
    ///
    /// Refused immediately if this node cannot sign the admission alone.
    /// Otherwise, the joiner pulls the full chain and only then finds that
    /// no node can admit it.
    fn create_invite(
        core: &Core,
        peers: &Peers,
        invites: &mut Invites,
        weight: u32,
        ttl: Duration,
    ) -> Result<Issued, InviteError> {
        let endpoint = peers.addr().ok_or(InviteError::NoEndpoint)?;
        core.signs_alone()
            .map_err(InviteError::Chain)?
            .map_err(InviteError::CannotSignAlone)?;

        let ttl = ttl.min(MAX_INVITE_TTL);
        let token = Token::from_bytes(crate::core::draw_token().map_err(InviteError::Entropy)?);
        invites.issue(token, weight, ttl, Instant::now(), core.root());

        let expires_at = SystemTime::now()
            .checked_add(ttl)
            .and_then(|at| at.duration_since(UNIX_EPOCH).ok())
            .map_or(i64::MAX, |since| {
                i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
            });
        Ok(Issued {
            invite: Invite {
                version: invite::VERSION,
                sponsor: core.key_id(),
                endpoint,
                root: core.root(),
                token,
                expires_at_millis: expires_at,
            },
            ttl,
        })
    }

    /// Reads the range of the chain that the core holds.
    async fn handle_chain_range(core: &mut Core, r: Responder<rpc::ChainRange, ()>) {
        r.handle(async move {
            Ok(rpc::ChainRange {
                root: core.root(),
                head: core.head(),
            })
        })
        .await
    }

    /// Reads the log entries that `select` selects.
    ///
    /// This function converts a `since` window into a cutoff time, by the
    /// clock of this node. The times in the log came only from this clock.
    /// If a window is too large to subtract, it goes back further than any
    /// log. This is the same as a request for the full log.
    fn read_envelopes(
        core: &Core,
        select: rpc::EnvelopeSelector,
    ) -> Result<Vec<(EnvelopeDigest, LogEntry)>, ChainError> {
        match select {
            rpc::EnvelopeSelector::Chain(walk) => {
                core.canonical_chain(walk.limit, walk.since().and_then(StoredAt::ago))
            }
            rpc::EnvelopeSelector::Digests(digests) => core.envelopes(digests),
            rpc::EnvelopeSelector::Orphans(_) => core.orphans(),
        }
        .map_err(ChainError::Storage)
    }

    /// Serves one client on the local control socket.
    ///
    /// One connection has one request. When this function returns, it drops
    /// the stream, and this ends the stream of responses.
    async fn handle_connection(handle: ServerHandle, mut stream: UnixStream) {
        if let Err(e) = rpc::serve(&mut stream, &mut Rpc(handle)).await {
            tracing::warn!(error = %e, "serving local connection");
        }
    }
}

/// Converts a mainloop write error into a control socket failure.
fn write_failure(error: RequestError) -> rpc::Failure {
    match error {
        RequestError::Chain(ChainError::Apply(reason)) => {
            rpc::Failure::rejected(reason.to_string())
        }
        other => rpc::Failure::internal(other.to_string()),
    }
}

/// The result of an insert, in the format of the control protocol.
fn outcome(insert: Insert) -> rpc::WriteOutcome {
    match insert {
        Insert::Extended => rpc::WriteOutcome::Extended,
        Insert::Reorged { from } => rpc::WriteOutcome::Reorged(rpc::Reorged { from }),
        Insert::Unchanged => rpc::WriteOutcome::Unchanged,
        Insert::Duplicate => rpc::WriteOutcome::Duplicate,
    }
}

/// The type of value at the root of a namespace, in the format of the
/// control protocol.
fn shape(kind: NodeKind) -> rpc::Shape {
    match kind {
        NodeKind::Leaf => rpc::Shape::Leaf,
        NodeKind::Array => rpc::Shape::Array,
        NodeKind::Map => rpc::Shape::Map,
    }
}

/// The metadata of the value at a queried path, in the format of the
/// control protocol. The keys of a map are always read, because the same
/// index scan counts them. They are sent only if the query requests them.
fn value_meta(meta: ValueMeta, kind: rpc::QueryKind) -> rpc::ValueMeta {
    match meta {
        ValueMeta::Leaf => rpc::ValueMeta::Leaf,
        ValueMeta::Array { len } => rpc::ValueMeta::Array(rpc::Len { len }),
        ValueMeta::Map { keys } => rpc::ValueMeta::Map(rpc::MapMeta {
            len: u64::try_from(keys.len()).expect("a Vec's length fits a u64"),
            keys: matches!(kind, rpc::QueryKind::Keys).then_some(keys),
        }),
    }
}

/// The network components of the mainloop: the actors that it owns and
/// the endpoint that they share.
#[derive(Debug)]
struct Peers {
    ingress: Option<PeerIngressHandle>,
    egress: Option<PeerEgressHandle>,
    publisher: Option<AddrPublishHandle>,
    endpoint: Option<Endpoint>,
    advertise: Arc<[SocketAddr]>,
    relays: Option<JoinHandle<()>>,
}

impl Peers {
    /// The address of the endpoint, with the advertised addresses.
    fn addr(&self) -> Option<EndpointAddr> {
        self.endpoint
            .as_ref()
            .map(|ep| advertised(ep.addr(), &self.advertise))
    }

    /// The number of connected peers. Zero if there is no endpoint.
    async fn connections(&self) -> Result<usize, ()> {
        match &self.ingress {
            Some(ingress) => ingress.connections().await,
            None => Ok(0),
        }
    }

    /// All peers that the egress keeps. Empty if there is no endpoint.
    async fn statuses(&self) -> Result<Vec<PeerStatus>, ()> {
        match &self.egress {
            Some(egress) => egress.peers().await,
            None => Ok(Vec::new()),
        }
    }

    /// The status of the listing of this node. `None` if there is no
    /// endpoint to list.
    async fn published(&self) -> Result<Option<PublishState>, ()> {
        match &self.publisher {
            Some(publisher) => publisher.state().await.map(Some),
            None => Ok(None),
        }
    }

    /// Gives a sync request to the egress, which answers on `r`. Without an
    /// endpoint, the node has no peer to sync with, and the request is
    /// answered immediately.
    async fn sync(&self, r: Responder<(), ()>) {
        match &self.egress {
            Some(egress) => egress.sync(r).await,
            None => r.respond(Ok(())),
        }
    }

    /// Stops the actors, then closes the endpoint. Keep this order: if the
    /// endpoint closes first, the actors lose it while they still use it.
    async fn close(&mut self) {
        if let Some(relays) = self.relays.take() {
            relays.abort();
        }
        if let Some(publisher) = self.publisher.take() {
            publisher.shutdown().await;
        }
        if let Some(egress) = self.egress.take() {
            egress.shutdown().await;
        }
        if let Some(ingress) = self.ingress.take() {
            ingress.shutdown().await;
        }
        if let Some(endpoint) = self.endpoint.take() {
            endpoint.close().await;
        }
    }
}

/// Answers local control requests. It gets the necessary data from the server.
///
/// Holds a handle, not the core: it runs outside the mainloop, so it must
/// get the state that it reports through the same actor messages that all
/// other callers use.
struct Rpc(ServerHandle);

impl rpc::Handler for Rpc {
    async fn handle(
        &mut self,
        request: rpc::Request,
        responses: &mut rpc::Responses<'_>,
    ) -> Result<(), rpc::Error> {
        match request {
            rpc::Request::GetVersion(_) => {
                responses
                    .send(rpc::Response::Version(VERSION.to_owned()))
                    .await
            }
            rpc::Request::GetChainRange(_) => {
                let range = self
                    .0
                    .chain_range()
                    .await
                    .map_err(|()| rpc::Failure::internal("the server is shutting down"))?;
                responses.send(rpc::Response::ChainRange(range)).await
            }
            rpc::Request::GetStatus(_) => {
                let status = self.status().await?;
                responses.send(rpc::Response::Status(status)).await
            }
            rpc::Request::GetEnvelopes(get) => self.envelopes(get.select, responses).await,
            rpc::Request::Watch(watch) => self.watch(watch.selector, responses).await,
            rpc::Request::Read(read) => {
                let value = self
                    .0
                    .read(read)
                    .await
                    .map_err(|err| rpc::Failure::internal(err.to_string()))?;
                responses.send(rpc::Response::Value(value)).await
            }
            rpc::Request::Query(query) => {
                let queried = self
                    .0
                    .query(query)
                    .await
                    .map_err(|err| rpc::Failure::internal(err.to_string()))?;
                responses.send(rpc::Response::Queried(queried)).await
            }
            rpc::Request::ListNamespaces(_) => {
                let list = self
                    .0
                    .namespaces()
                    .await
                    .map_err(|err| rpc::Failure::internal(err.to_string()))?;
                responses.send(rpc::Response::Namespaces(list)).await
            }
            rpc::Request::WeakSet(set) => self.write(set, responses).await,
            rpc::Request::SetAtHead(set) => {
                let written = self
                    .0
                    .write_if_head(set.set.into(), Some(set.head))
                    .await
                    .map_err(write_failure)?
                    .ok_or_else(|| {
                        rpc::Failure::rejected("the canonical head moved before the write")
                    })?;
                responses.send(rpc::Response::Written(written)).await
            }
            rpc::Request::WeakPush(push) => self.write(push, responses).await,
            rpc::Request::WeakDelete(delete) => self.write(delete, responses).await,
            rpc::Request::WeakIncrement(increment) => self.write(increment, responses).await,
            rpc::Request::WeakDeleteMatching(delete) => self.write(delete, responses).await,
            rpc::Request::Compact(_) => {
                let compacted = self
                    .0
                    .compact()
                    .await
                    .map_err(|err| rpc::Failure::internal(err.to_string()))?;
                responses
                    .send(rpc::Response::Compacted(rpc::Compacted {
                        from: compacted.from,
                        to: compacted.to,
                        pruned: compacted.pruned,
                    }))
                    .await
            }
            rpc::Request::CreateInvite(create) => {
                let Issued { invite, ttl } = self
                    .0
                    .create_invite(create.weight, Duration::from_millis(create.ttl_millis))
                    .await
                    .map_err(|err| match err {
                        InviteError::ServerGone | InviteError::Chain(_) => {
                            rpc::Failure::internal(err.to_string())
                        }
                        other => rpc::Failure::rejected(other.to_string()),
                    })?;
                let text = invite
                    .encode()
                    .map_err(|e| rpc::Failure::internal(format!("encoding the invite: {e}")))?;
                responses
                    .send(rpc::Response::Invite(rpc::InviteCode {
                        text,
                        expires_in_millis: u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX),
                    }))
                    .await
            }
        }
    }
}

impl Rpc {
    /// Collects all the data that `status` reports.
    ///
    /// Uses many requests to the mainloop, not one: these reads do not need
    /// to be consistent with each other. A status is an approximate view,
    /// not a snapshot.
    async fn status(&self) -> Result<rpc::NodeStatus, rpc::Error> {
        let gone = || rpc::Failure::internal("the server is shutting down");
        let identity = self.0.identity().await.map_err(|()| gone())?;
        let chain = self.0.chain_range().await.map_err(|()| gone())?;
        let peers = self.0.peers().await.map_err(|()| gone())?;
        let inbound = self.0.peer_connections().await.map_err(|()| gone())?;
        let published = self.0.published().await.map_err(|()| gone())?;
        // Names are optional: if the listing cannot be read, log it and
        // return the remaining status.
        let mut names = self.0.node_names().await.unwrap_or_else(|error| {
            tracing::warn!(%error, "reading node names for status");
            BTreeMap::new()
        });
        // Also optional, for the same reason.
        let orphans = self
            .0
            .orphan_count()
            .await
            .inspect_err(|error| tracing::warn!(%error, "counting orphans for status"))
            .ok();

        Ok(rpc::NodeStatus {
            version: VERSION.to_owned(),
            node: identity.node,
            name: names.remove(&identity.node),
            endpoint: identity.endpoint.map(|addr| rpc::EndpointInfo {
                id: addr.id.to_z32(),
                addrs: addr.addrs.iter().map(ToString::to_string).collect(),
                ip_family: identity.ip_family.map(|family| match family {
                    IpFamily::Dual => rpc::IpFamily::Dual,
                    IpFamily::Ipv6 => rpc::IpFamily::Ipv6,
                    IpFamily::Ipv4 => rpc::IpFamily::Ipv4,
                }),
            }),
            chain,
            peers: peers
                .into_iter()
                .map(|peer| rpc::PeerInfo {
                    node: peer.node,
                    name: names.remove(&peer.node),
                    endpoint: peer.addr.id.to_z32(),
                    state: match peer.state {
                        PeerState::Dialing { attempt } => {
                            rpc::PeerState::Dialing(rpc::Attempt { attempt })
                        }
                        PeerState::Connected { software, route } => {
                            rpc::PeerState::Connected(rpc::Connected {
                                version: software,
                                route: route.map(|route| match route {
                                    Route::Direct(addr) => rpc::Route::Direct(rpc::Direct {
                                        addr: addr.to_string(),
                                    }),
                                    Route::Relay(url) => rpc::Route::Relay(rpc::Relay {
                                        url: url.to_string(),
                                    }),
                                    Route::Custom(addr) => rpc::Route::Custom(rpc::Custom { addr }),
                                }),
                            })
                        }
                        PeerState::Backoff { attempt } => {
                            rpc::PeerState::Backoff(rpc::Attempt { attempt })
                        }
                    },
                })
                .collect(),
            // No user reads a count of connections larger than a u32.
            inbound: u32::try_from(inbound).unwrap_or(u32::MAX),
            published: published.map(|state| match state {
                PublishState::Unchecked => rpc::Published::Unchecked(rpc::Unchecked {}),
                PublishState::Published => rpc::Published::Published(rpc::Unchecked {}),
                PublishState::Pending => rpc::Published::Pending(rpc::Unchecked {}),
                PublishState::AwaitingSync => rpc::Published::AwaitingSync(rpc::Unchecked {}),
                PublishState::NotListed => rpc::Published::NotListed(rpc::Unchecked {}),
                PublishState::OtherEndpoint(id) => {
                    rpc::Published::OtherEndpoint(rpc::OtherEndpoint {
                        endpoint: id.to_z32(),
                    })
                }
                PublishState::CannotSign(reason) => rpc::Published::CannotSign(rpc::Reason {
                    reason: reason.to_string(),
                }),
                PublishState::Failed(reason) => rpc::Published::Failed(rpc::Reason { reason }),
            }),
            orphans,
        })
    }

    /// Signs `write` onto the chain and replies with the result.
    async fn write(
        &self,
        write: impl Into<WeakWrite>,
        responses: &mut rpc::Responses<'_>,
    ) -> Result<(), rpc::Error> {
        let written = self.0.weak_write(write).await.map_err(write_failure)?;
        responses.send(rpc::Response::Written(written)).await
    }

    /// Streams the envelopes that `select` selects, one response frame for
    /// each envelope.
    ///
    /// Reads them in one request to the mainloop, then writes them. One
    /// frame for each envelope keeps a long chain below the frame size
    /// limit. The stream is split into frames, not the read.
    async fn envelopes(
        &self,
        select: rpc::EnvelopeSelector,
        responses: &mut rpc::Responses<'_>,
    ) -> Result<(), rpc::Error> {
        let envelopes = self
            .0
            .envelopes(select)
            .await
            .map_err(|err| rpc::Failure::internal(err.to_string()))?;

        for (digest, entry) in envelopes {
            responses
                .send(rpc::Response::Envelope(rpc::EnvelopeFrame::new(
                    digest,
                    entry.envelope,
                    entry.stored_at.timestamp_millis(),
                )))
                .await?;
        }
        Ok(())
    }

    /// Streams the changes that `selector` selects, until the client closes
    /// the connection or the daemon stops.
    ///
    /// The return ends the stream: the connection closes, and the
    /// subscription drops and deregisters itself.
    async fn watch(
        &self,
        selector: rpc::WatchSelector,
        responses: &mut rpc::Responses<'_>,
    ) -> Result<(), rpc::Error> {
        let mut subscription = match self.subscribe(selector).await? {
            Watching::Subscribed(subscription) => subscription,
            // No more events can occur for it. Send this and return.
            Watching::AlreadyOrphaned(digest) => {
                return responses
                    .send(rpc::Response::Watch(rpc::WatchEvent::AlreadyOrphaned(
                        digest,
                    )))
                    .await;
            }
        };

        while let Some(notification) = subscription.next().await {
            responses
                .send(rpc::Response::Watch(rpc::WatchEvent::Changed(
                    notification.to_wire(),
                )))
                .await?;
        }
        Ok(())
    }

    /// Registers `selector`. For an orphan selector, it uses the check that
    /// makes the registration race-free.
    async fn subscribe(&self, selector: rpc::WatchSelector) -> Result<Watching, rpc::Error> {
        let gone = || rpc::Failure::internal("the server is shutting down");

        match selector {
            rpc::WatchSelector::Orphaned(digest) => Ok(self
                .0
                .watch_orphaned(digest)
                .await
                .map_err(|err| rpc::Failure::internal(err.to_string()))?
                .map_or(Watching::AlreadyOrphaned(digest), Watching::Subscribed)),
            other => Ok(Watching::Subscribed(
                self.0
                    .subscribe(ChangeSelector::from(other))
                    .await
                    .map_err(|()| gone())?,
            )),
        }
    }
}

/// The result of a watch registration.
enum Watching {
    Subscribed(SubscriptionHandle),
    /// The requested envelope is already off the chain.
    AlreadyOrphaned(EnvelopeDigest),
}

/// A handle to a running lotusd server.
#[derive(Debug, Clone)]
pub struct ServerHandle(mpsc::Sender<ServerMsg>);

/// A handle that does not keep the server running.
///
/// The mainloop exits when all [`ServerHandle`]s are gone. Thus each object
/// that the mainloop owns must hold this handle and upgrade it when it has
/// work. A strong handle there makes a reference cycle that cannot break.
#[derive(Debug, Clone)]
pub(crate) struct WeakServerHandle(mpsc::WeakSender<ServerMsg>);

impl WeakServerHandle {
    /// A strong handle, or `None` if the server is already gone.
    pub(crate) fn upgrade(&self) -> Option<ServerHandle> {
        self.0.upgrade().map(ServerHandle)
    }
}

#[allow(clippy::result_unit_err)]
impl ServerHandle {
    /// A handle that does not keep the server running.
    pub(crate) fn downgrade(&self) -> WeakServerHandle {
        WeakServerHandle(self.0.downgrade())
    }

    /// Issues a server shutdown. If the server is running, this future resolves with
    /// an Ok value when the shutdown is complete. If the server is not running or is
    /// in a broken state, an Err value is returned immediately.
    pub async fn shutdown(&self) -> Result<(), ()> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Shutdown(send)).await;
        match recv.await {
            Ok(v) => v,
            Err(_) => Err(()),
        }
    }

    /// Reads the range of the chain that this node holds.
    ///
    /// This one read gets both ends. [`head`](Self::head) and
    /// [`root`](Self::root) are helpers that use it. If you read them
    /// separately, the chain can move between the two reads.
    pub async fn chain_range(&self) -> Result<rpc::ChainRange, ()> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::ChainRange(send)).await;
        match recv.await {
            Ok(Ok(v)) => Ok(v),
            _ => Err(()),
        }
    }

    /// Reads the current HEAD.
    pub async fn head(&self) -> Result<EnvelopeDigest, ()> {
        self.chain_range().await.map(|range| range.head)
    }

    /// Reads the oldest envelope that this node still holds. This is the
    /// root of the chain, until compaction moves it forward.
    pub async fn root(&self) -> Result<EnvelopeDigest, ()> {
        self.chain_range().await.map(|range| range.root)
    }

    /// Reads the envelopes that `select` selects from the log of the node.
    pub async fn envelopes(
        &self,
        select: rpc::EnvelopeSelector,
    ) -> Result<Vec<(EnvelopeDigest, LogEntry)>, RequestError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Envelopes(select, send)).await;
        Self::answer(recv.await)
    }

    /// Ingests a run of envelopes, parents first. Wakes each subscriber
    /// whose filter selects the head movement.
    ///
    /// The run must be continuous, as [`Chain::insert_batch`] requires: each
    /// envelope chains onto the envelope before it, and the parent of the
    /// first envelope is already stored.
    ///
    /// [`Chain::insert_batch`]: state::Chain::insert_batch
    pub async fn insert(
        &self,
        envelopes: impl IntoIterator<Item = Envelope>,
    ) -> Result<Insert, RequestError> {
        let (send, recv) = Responder::channel();
        let _ = self
            .0
            .send(ServerMsg::Insert(envelopes.into_iter().collect(), send))
            .await;
        Self::answer(recv.await)
    }

    /// Answers one sync-machine query against the chain of this node. The
    /// sync driver uses this to resolve an `Effect::Ask`.
    ///
    /// [`Effect::Ask`]: sync::Effect::Ask
    pub async fn sync_answer(&self, query: sync::Query) -> Result<sync::Answer, RequestError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::SyncAnswer(query, send)).await;
        Self::answer(recv.await)
    }

    /// Registers a subscription for the changes that `filter` selects.
    ///
    /// Also accepts a bare [`ChangeSelector`], to watch for one type of
    /// change. The registration occurs on the mainloop, so the chain cannot
    /// move past the head that the subscription
    /// [opened at](SubscriptionHandle::opened_at) before the registration.
    ///
    /// [`ChangeSelector`]: crate::ChangeSelector
    pub async fn subscribe(
        &self,
        filter: impl Into<ChangeFilter>,
    ) -> Result<SubscriptionHandle, ()> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Subscribe(filter.into(), send)).await;
        match recv.await {
            Ok(Ok(subscription)) => Ok(subscription),
            _ => Err(()),
        }
    }

    /// The number of subscriptions registered on the core.
    ///
    /// Each local watch holds one subscription, so this is the number of
    /// clients that currently get chain notifications.
    pub async fn watchers(&self) -> Result<usize, ()> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Watchers(send)).await;
        match recv.await {
            Ok(Ok(count)) => Ok(count),
            _ => Err(()),
        }
    }

    /// The number of peers connected to the endpoint of this node.
    ///
    /// Zero if the server was started without an endpoint.
    pub async fn peer_connections(&self) -> Result<usize, ()> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::PeerConnections(send)).await;
        match recv.await {
            Ok(Ok(count)) => Ok(count),
            _ => Err(()),
        }
    }

    /// The address of each node that the cluster lists, from the ledger at
    /// the current head.
    pub async fn peer_addresses(&self) -> Result<BTreeMap<KeyId, EndpointAddr>, RequestError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::PeerAddresses(send)).await;
        Self::answer(recv.await)
    }

    /// The name of each node that has a name in the cluster listing.
    pub async fn node_names(&self) -> Result<BTreeMap<KeyId, String>, RequestError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::NodeNames(send)).await;
        Self::answer(recv.await)
    }

    /// The identity of this node: its id, and the endpoint that it serves
    /// peers on.
    pub async fn identity(&self) -> Result<Identity, ()> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Identity(send)).await;
        match recv.await {
            Ok(Ok(identity)) => Ok(identity),
            _ => Err(()),
        }
    }

    /// All nodes that the egress keeps a connection to, with the status of
    /// each.
    ///
    /// Empty if the server was started without an endpoint.
    pub async fn peers(&self) -> Result<Vec<PeerStatus>, ()> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Peers(send)).await;
        match recv.await {
            Ok(Ok(peers)) => Ok(peers),
            _ => Err(()),
        }
    }

    /// Whether `digest` is on the canonical chain.
    ///
    /// O(chain) in the daemon: this walks from the head back to the root.
    pub async fn contains(&self, digest: EnvelopeDigest) -> Result<bool, RequestError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Contains(digest, send)).await;
        Self::answer(recv.await)
    }

    /// Registers a subscription that fires when `digest` leaves the
    /// canonical chain. Returns `None` if the envelope is already not on
    /// the chain.
    ///
    /// `None` is a valid answer, not a failure: an envelope that is already
    /// off the chain cannot leave it again, so there is no event to wait
    /// for. The check and the registration use one request to the
    /// mainloop, so no reorg can occur between them.
    pub async fn watch_orphaned(
        &self,
        digest: EnvelopeDigest,
    ) -> Result<Option<SubscriptionHandle>, RequestError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::WatchOrphaned(digest, send)).await;
        Self::answer(recv.await)
    }

    /// Reads the value at the location in `read`, at the current head of
    /// the core.
    pub async fn read(&self, read: rpc::Read) -> Result<rpc::ValueAt, RequestError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Read(read, send)).await;
        Self::answer(recv.await)
    }

    /// Returns the metadata of the value at the location in `query`: its
    /// size, and the keys of a map. Uses the current head of the core, and
    /// does not read the value.
    pub async fn query(&self, query: rpc::Query) -> Result<rpc::Queried, RequestError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Query(query, send)).await;
        Self::answer(recv.await)
    }

    /// Lists all namespaces in the ledger and the shape of the value of
    /// each, at the current head of the core.
    pub async fn namespaces(&self) -> Result<rpc::NamespaceList, RequestError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Namespaces(send)).await;
        Self::answer(recv.await)
    }

    /// Signs `write` into an envelope with the key of the node and inserts
    /// it onto the current head. Wakes each subscriber whose filter selects
    /// the movement. The peer connections then announce it, the same as all
    /// other head movements.
    pub async fn weak_write(
        &self,
        write: impl Into<WeakWrite>,
    ) -> Result<rpc::Written, RequestError> {
        Ok(self
            .write_if_head(write.into(), None)
            .await?
            .expect("a write without a precondition has a result"))
    }

    async fn write_if_head(
        &self,
        write: WeakWrite,
        head: Option<EnvelopeDigest>,
    ) -> Result<Option<rpc::Written>, RequestError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::WeakWrite(write, head, send)).await;
        Self::answer(recv.await)
    }

    /// Prunes the envelope log outside the retention policy of the daemon.
    /// The prune is eager: it removes all eligible envelopes, however few.
    /// The policy always keeps:
    ///  - The newest envelopes.
    ///  - The envelopes inside the min-keep floor of the ledger.
    ///  - The roots that pending invites pinned.
    pub async fn compact(&self) -> Result<Compacted, CompactError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Compact(send)).await;
        recv.await.map_err(|_| CompactError::ServerGone)?
    }

    /// Issues an invite that admits one node at `weight`, valid for `ttl`
    /// (capped at `MAX_INVITE_TTL`). The token is only in the memory of
    /// the mainloop.
    pub async fn create_invite(&self, weight: u32, ttl: Duration) -> Result<Issued, InviteError> {
        let (send, recv) = Responder::channel();
        let _ = self
            .0
            .send(ServerMsg::CreateInvite(weight, ttl, send))
            .await;
        recv.await.map_err(|_| InviteError::ServerGone)?
    }

    /// Consumes the invite of `token`. Returns the data for the joiner: the
    /// root to build on and the weight of its key.
    pub(crate) async fn redeem_invite(&self, token: Token) -> Result<Welcomed, InviteError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::RedeemInvite(token, send)).await;
        recv.await.map_err(|_| InviteError::ServerGone)?
    }

    /// Trusts `key` and lists `addr` under its id, signed by this node. See
    /// [`Core::admit`]. Returns the digest of the listing.
    pub async fn admit(
        &self,
        key: wire::Key,
        addr: EndpointAddr,
    ) -> Result<EnvelopeDigest, AdmitError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Admit(key, addr, send)).await;
        recv.await.map_err(|_| AdmitError::ServerGone)?
    }

    /// Compares the listing of this node with `addr`, and writes nothing.
    /// See [`Core::listing`].
    pub async fn listing(&self, addr: EndpointAddr) -> Result<Listing, AdvertiseError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Listing(addr, send)).await;
        recv.await.map_err(|_| AdvertiseError::ServerGone)?
    }

    /// Returns when this node is synced with at least one peer: on one
    /// connection, the node learned that its log contains the head of the
    /// peer. Returns immediately if such a connection is up, or if the
    /// ledger lists no other node. There is no time limit: while no peer
    /// is reachable, this does not return. See
    /// [`peer_egress`](crate::peer_egress) for the limits of this promise.
    ///
    /// Use this before an automatic write. A node that was offline has no
    /// synced connection, and a write onto its stale head makes a fork
    /// that can remove the writes of other nodes.
    pub async fn sync(&self) -> Result<(), ()> {
        self.request_sync().await.await.map_err(|_| ())?
    }

    /// Starts a [`sync`](Self::sync) and returns the channel that gets its
    /// answer. A caller that the mainloop owns uses this: it drops its
    /// strong handle before it waits, so the wait does not keep the server
    /// running.
    pub(crate) async fn request_sync(&self) -> oneshot::Receiver<Result<(), ()>> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Sync(send)).await;
        recv
    }

    /// The number of orphans in the log: the envelopes that are not on the
    /// canonical chain. See [`Core::orphans`].
    pub async fn orphan_count(&self) -> Result<u64, RequestError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::OrphanCount(send)).await;
        Self::answer(recv.await)
    }

    /// Makes the listing of this node agree with `addr`. See
    /// [`Core::advertise`].
    pub async fn advertise(&self, addr: EndpointAddr) -> Result<Advertised, AdvertiseError> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Advertise(addr, send)).await;
        recv.await.map_err(|_| AdvertiseError::ServerGone)?
    }

    /// The status of the listing of this node. `None` if the node serves
    /// no endpoint.
    pub async fn published(&self) -> Result<Option<PublishState>, ()> {
        let (send, recv) = Responder::channel();
        let _ = self.0.send(ServerMsg::Published(send)).await;
        recv.await.map_err(|_| ())?
    }

    /// Unwraps the result from a responder. A dropped sender means that the
    /// server is gone.
    fn answer<T>(
        received: Result<Result<T, ChainError>, oneshot::error::RecvError>,
    ) -> Result<T, RequestError> {
        match received {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(err)) => Err(RequestError::Chain(err)),
            Err(_) => Err(RequestError::ServerGone),
        }
    }
}

/// The reason that a request for the chain could not be answered.
#[derive(Debug)]
pub enum RequestError {
    /// The server is not running, or is stopping.
    ServerGone,
    /// The chain refused the request, or could not answer it.
    Chain(ChainError),
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestError::ServerGone => f.write_str("the server is not running"),
            RequestError::Chain(_) => f.write_str("the chain could not answer"),
        }
    }
}

impl core::error::Error for RequestError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            RequestError::ServerGone => None,
            RequestError::Chain(err) => Some(err),
        }
    }
}
