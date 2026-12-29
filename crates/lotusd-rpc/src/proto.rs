//! The wire types: the requests that a client can send, and the responses
//! that it gets.
//!
//! Request payloads are structs and not bare variants. Thus a method can get
//! a new field without a change to its shape.

use core::fmt;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use cbor2::Cbor;
use chrono::{DateTime, Utc};
use wire::{
    Envelope, EnvelopeDigest, VerificationStatus,
    keys::KeyId,
    msg::{NamespaceKey, Predicate, Value},
    subkey::SubkeyPath,
};

/// A request on the local control socket.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    /// See [`GetVersion`].
    GetVersion(GetVersion),
    /// See [`GetChainRange`].
    GetChainRange(GetChainRange),
    /// See [`GetStatus`].
    GetStatus(GetStatus),
    /// See [`GetEnvelopes`].
    GetEnvelopes(GetEnvelopes),
    /// See [`Watch`].
    Watch(Watch),
    /// See [`Read`].
    Read(Read),
    /// See [`ListNamespaces`].
    ListNamespaces(ListNamespaces),
    /// See [`Query`].
    Query(Query),
    /// See [`WeakSet`].
    WeakSet(WeakSet),
    /// See [`WeakPush`].
    WeakPush(WeakPush),
    /// See [`WeakDelete`].
    WeakDelete(WeakDelete),
    /// See [`WeakIncrement`].
    WeakIncrement(WeakIncrement),
    /// See [`WeakDeleteMatching`].
    WeakDeleteMatching(WeakDeleteMatching),
    /// See [`CreateInvite`].
    CreateInvite(CreateInvite),
    /// See [`Compact`].
    Compact(Compact),
    /// See [`SetAtHead`].
    SetAtHead(SetAtHead),
}

/// Asks the daemon for an invite. An invite is one word that a blank node
/// uses with `lotusd bootstrap` to join the cluster. The daemon keeps the
/// token of the invite until the token is redeemed or until `ttl_millis`
/// pass, whichever occurs first.
///
/// The response is one [`InviteCode`]. The daemon refuses the request as
/// [`FailureKind::Rejected`] if it serves no peers, or if it cannot sign an
/// admission with its own key only.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct CreateInvite {
    /// The trust weight of the key of the joining node.
    #[cbor(key = 1)]
    pub weight: u32,
    /// The time that the invite stays valid, on the daemon's clock. The daemon
    /// sets a maximum on this value.
    #[cbor(key = 2)]
    pub ttl_millis: u64,
}

/// Answers [`CreateInvite`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct InviteCode {
    /// The invite, ready to paste into `lotusd bootstrap`.
    #[cbor(key = 1)]
    pub text: String,
    /// The time that the invite stays valid after the daemon issued it, after
    /// the daemon applies its maximum.
    #[cbor(key = 2)]
    pub expires_in_millis: u64,
}

/// Asks the daemon for the value at a path in a namespace, at the current
/// canonical head of the daemon.
///
/// The response is one [`ValueAt`]. The daemon reads the head and the value
/// under one borrow of the chain, so the value is the value at that head.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Read {
    #[cbor(key = 1)]
    pub key: NamespaceKey,
    /// The path within the namespace, or `None` for its whole value.
    #[cbor(key = 2)]
    pub path: Option<SubkeyPath>,
}

/// Answers [`Read`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct ValueAt {
    /// The canonical head at which the daemon read the value.
    #[cbor(key = 1)]
    pub head: EnvelopeDigest,
    /// The value at the path. `None` if the ledger does not hold the
    /// namespace, or if the path does not reach a value inside it.
    #[cbor(key = 2)]
    pub value: Option<Value>,
}

/// Asks the daemon about the structure at a path, not the value: the number
/// of entries in a container, and the keys of a map.
///
/// The response tells the shape of the value, never the values inside it.
/// Thus the count of a map of ten thousand entries is one small response. A
/// [`Read`] would return the whole namespace.
///
/// The response is one [`Queried`]. The daemon reads the head and the response
/// under one borrow of the chain, so the response is correct for that head.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Query {
    #[cbor(key = 1)]
    pub key: NamespaceKey,
    /// The path within the namespace, or `None` for its whole value.
    #[cbor(key = 2)]
    pub path: Option<SubkeyPath>,
    #[cbor(key = 3)]
    pub kind: QueryKind,
}

/// How much of a container a [`Query`] asks about.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QueryKind {
    /// The number of entries in the container, and no data about the entries.
    Len,
    /// The keys of a map, and the count. For an array, the response is only
    /// the length, because the keys of an array are `0..len`.
    Keys,
}

/// Answers [`Query`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Queried {
    /// The canonical head at which the daemon read the response.
    #[cbor(key = 1)]
    pub head: EnvelopeDigest,
    /// The structure at the path. `None` if the ledger does not hold the
    /// namespace, or if the path does not reach a value inside it.
    #[cbor(key = 2)]
    pub meta: Option<ValueMeta>,
}

/// The structure at a queried path. It never contains the values.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ValueMeta {
    /// A single value: a string, an integer, a bool, or a trusted key.
    /// It has no entries to count or name. Use a [`Read`] to get it.
    Leaf,
    /// An array, and the number of its entries.
    Array(Len),
    /// A map: the number of its entries, and their keys if the query
    /// asked for them.
    Map(MapMeta),
}

impl ValueMeta {
    /// Returns the number of entries in the container. Returns `None` for a
    /// leaf, because a leaf has no entries (which is different from zero).
    pub fn entries(&self) -> Option<u64> {
        match self {
            ValueMeta::Leaf => None,
            ValueMeta::Array(Len { len }) => Some(*len),
            ValueMeta::Map(MapMeta { len, .. }) => Some(*len),
        }
    }

    /// Returns the shape at the path.
    pub fn shape(&self) -> Shape {
        match self {
            ValueMeta::Leaf => Shape::Leaf,
            ValueMeta::Array(_) => Shape::Array,
            ValueMeta::Map(_) => Shape::Map,
        }
    }
}

/// The number of entries in a container.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct Len {
    #[cbor(key = 1)]
    pub len: u64,
}

/// A map, with the data that the query asked for.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct MapMeta {
    #[cbor(key = 1)]
    pub len: u64,
    /// The entry keys, in key order. `None` if the query asked only for the
    /// length. This is different from a map with no entries.
    #[cbor(key = 2)]
    pub keys: Option<Vec<String>>,
}

/// Asks the daemon for all namespaces in the ledger, and the shape of the
/// value of each namespace.
///
/// The response is one [`NamespaceList`]. The daemon reads the head and the
/// list under one borrow of the chain, so the list is correct for that head.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct ListNamespaces {}

/// Answers [`ListNamespaces`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct NamespaceList {
    /// The canonical head at which the daemon read the list.
    #[cbor(key = 1)]
    pub head: EnvelopeDigest,
    /// All namespaces in the ledger, in key order.
    #[cbor(key = 2)]
    pub namespaces: Vec<NamespaceEntry>,
}

/// One namespace of a [`NamespaceList`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct NamespaceEntry {
    #[cbor(key = 1)]
    pub key: NamespaceKey,
    #[cbor(key = 2)]
    pub shape: Shape,
}

/// The structure of the value at the root of a namespace. It tells whether
/// a path can go into the value. It does not tell the leaf type.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Shape {
    /// A single value: a string, an integer, a bool, or a trusted key.
    /// A path cannot go inside a leaf.
    Leaf,
    Array,
    Map,
}

impl fmt::Display for Shape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Shape::Leaf => f.write_str("leaf"),
            Shape::Array => f.write_str("array"),
            Shape::Map => f.write_str("map"),
        }
    }
}

/// Asks the daemon to write `value` at `path` in `key`. The daemon signs the
/// write with its own key and chains it onto its current head.
///
/// The write is "weak" because it has no precondition. The daemon puts it on
/// its current head when the request arrives. The write has the signature of
/// one node only, so a fork with more weight can replace it. The chain refuses
/// writes that the rules of the ledger do not allow, as a
/// [`FailureKind::Rejected`]. Examples are a path into a namespace that the
/// ledger does not hold, or a reserved namespace with the wrong shape.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct WeakSet {
    #[cbor(key = 1)]
    pub key: NamespaceKey,
    /// The path within the namespace to set, or `None` to set the whole
    /// namespace. If the ledger does not hold the namespace, `None` creates it.
    #[cbor(key = 2)]
    pub path: Option<SubkeyPath>,
    #[cbor(key = 3)]
    pub value: Value,
}

/// Applies a set only if the canonical head still equals `head`.
/// Returns [`FailureKind::Rejected`] if the head moved before the write.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct SetAtHead {
    #[cbor(key = 1)]
    pub head: EnvelopeDigest,
    #[cbor(key = 2)]
    pub set: WeakSet,
}

/// Asks the daemon to append `value` to the array at `path` in `key`. If there
/// is no path, the array is the whole value of the namespace. The daemon signs
/// and chains the write as for a [`WeakSet`].
///
/// If the path is in an existing map and has no value, the daemon creates an
/// array with one entry at the path. The daemon refuses all other values that
/// are not arrays.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct WeakPush {
    #[cbor(key = 1)]
    pub key: NamespaceKey,
    #[cbor(key = 2)]
    pub path: Option<SubkeyPath>,
    #[cbor(key = 3)]
    pub value: Value,
}

/// Asks the daemon to clear the value at `path` in `key`. If there is no path,
/// the daemon deletes the whole namespace. The daemon signs and chains the
/// write as for a [`WeakSet`]. The daemon refuses to clear a value that does
/// not exist.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct WeakDelete {
    #[cbor(key = 1)]
    pub key: NamespaceKey,
    #[cbor(key = 2)]
    pub path: Option<SubkeyPath>,
}

/// Asks the daemon to add `delta` to the integer at `path` in `key`. If there
/// is no path, the integer is the whole value of the namespace. The daemon
/// clamps the sum to `min` and `max`, if they are set. The daemon signs and
/// chains the write as for a [`WeakSet`]. The integer must exist.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct WeakIncrement {
    #[cbor(key = 1)]
    pub key: NamespaceKey,
    #[cbor(key = 2)]
    pub path: Option<SubkeyPath>,
    /// A negative value decrements.
    #[cbor(key = 3)]
    pub delta: i64,
    #[cbor(key = 4)]
    pub min: Option<i64>,
    #[cbor(key = 5)]
    pub max: Option<i64>,
}

/// Asks the daemon to remove each entry that `predicate` matches from the map
/// or array at `path` in `key`. If there is no path, the container is the
/// whole value of the namespace. The daemon signs and chains the write as for
/// a [`WeakSet`]. The container must exist. It is not an error if no entry
/// matches.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct WeakDeleteMatching {
    #[cbor(key = 1)]
    pub key: NamespaceKey,
    #[cbor(key = 2)]
    pub path: Option<SubkeyPath>,
    #[cbor(key = 3)]
    pub predicate: Predicate,
}

/// The response to all weak writes: [`WeakSet`], [`WeakPush`], [`WeakDelete`],
/// [`WeakIncrement`] and [`WeakDeleteMatching`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Written {
    /// The digest of the signed envelope that contains the write.
    #[cbor(key = 1)]
    pub digest: EnvelopeDigest,
    /// The canonical head after the write.
    #[cbor(key = 2)]
    pub head: EnvelopeDigest,
    #[cbor(key = 3)]
    pub outcome: WriteOutcome,
}

/// The effect of a write on the canonical head. This is [`state::Insert`] in
/// the format of the control protocol.
///
/// [`state::Insert`]: https://docs.rs/state
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WriteOutcome {
    /// The head moved forward onto the new envelope.
    Extended,
    /// The canonical chain changed to a different branch and abandoned `from`.
    Reorged(Reorged),
    /// The head did not move: the envelope lost its fork.
    Unchanged,
    /// The envelope was already in the log and the head did not move.
    Duplicate,
}

impl fmt::Display for WriteOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteOutcome::Extended => f.write_str("extended"),
            WriteOutcome::Reorged(Reorged { from }) => {
                write!(f, "reorged from {}", from.to_hex().as_ref())
            }
            WriteOutcome::Unchanged => f.write_str("unchanged"),
            WriteOutcome::Duplicate => f.write_str("duplicate"),
        }
    }
}

/// The head that a reorg abandoned.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Reorged {
    #[cbor(key = 1)]
    pub from: EnvelopeDigest,
}

/// Asks the daemon to prune envelopes outside its retention policy, now.
/// The periodic pass of the daemon waits until enough envelopes are eligible.
/// This request always keeps the envelopes that the policy keeps:
///  - the newest envelopes,
///  - the envelopes within the min-keep-minutes floor of the ledger,
///  - the roots that pending invites pin.
///
/// Answered with one [`Compacted`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Compact {}

/// The response to [`Compact`]: the change to the oldest held envelope.
#[derive(Debug, Clone, Copy, Cbor, PartialEq, Eq)]
pub struct Compacted {
    /// The oldest envelope before the compaction.
    #[cbor(key = 1)]
    pub from: EnvelopeDigest,
    /// The oldest envelope after the compaction. It is `from` if no envelope
    /// was eligible.
    #[cbor(key = 2)]
    pub to: EnvelopeDigest,
    /// The number of envelopes that were pruned (removed from the log).
    #[cbor(key = 3)]
    pub pruned: u64,
}

/// Asks the daemon for its version.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct GetVersion {}

/// Asks the daemon for the part of the chain that it holds.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct GetChainRange {}

/// Asks the daemon for its identity, the part of the chain that it holds, and
/// the state of its peers. The one response contains all data that `status`
/// prints.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct GetStatus {}

/// Answers [`GetStatus`]. It contains all the data that `lotusctl status`
/// prints: the identity, the endpoint, the chain range, the kept peers (each
/// with its route), the inbound count, and the name that `_lotus_nodes` gives
/// to this node and to each peer, if a name is set.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct NodeStatus {
    #[cbor(key = 1)]
    pub version: String,
    /// The id of the node in the cluster. This is the id of its signing key.
    #[cbor(key = 2)]
    pub node: KeyId,
    /// The iroh endpoint on which the node serves peers. `None` if the node
    /// runs without an endpoint.
    #[cbor(key = 3)]
    pub endpoint: Option<EndpointInfo>,
    #[cbor(key = 4)]
    pub chain: ChainRange,
    /// All nodes to which the daemon keeps a connection, in node id order.
    #[cbor(key = 5)]
    pub peers: Vec<PeerInfo>,
    /// The number of connections from peers that the daemon serves.
    #[cbor(key = 6)]
    pub inbound: u32,
    /// Tells if the ledger entry for this node contains the address that the
    /// endpoint reports. `None` if the node runs without an endpoint.
    #[cbor(key = 7)]
    pub published: Option<Published>,
    /// The name of this node in the cluster listing. `None` if the listing
    /// sets no name, or if the daemon is too old to send the name.
    #[cbor(key = 8)]
    pub name: Option<String>,
    /// The number of orphans in the log of the daemon: the envelopes that
    /// are not on the canonical chain. Each is a write that lost a fork.
    /// [`EnvelopeSelector::Orphans`] reads them. `None` if the daemon is
    /// too old to send the number.
    #[cbor(key = 9)]
    pub orphans: Option<u64>,
}

/// The state of the `_lotus_nodes` entry for the daemon, compared with the
/// address that its endpoint reports.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Published {
    /// The daemon has not compared them yet.
    Unchecked(Unchecked),
    /// The ledger contains the address that the endpoint reports.
    Published(Unchecked),
    /// The address changed. The update of the entry is pending or in progress.
    Pending(Unchecked),
    /// The entry is stale, and the daemon waits to sync with a peer before
    /// it writes the update. A write before the sync can make a fork.
    AwaitingSync(Unchecked),
    /// The ledger does not list this node.
    NotListed(Unchecked),
    /// The ledger lists this node under a different endpoint id (in z-base-32).
    /// Thus this endpoint does not update the entry.
    OtherEndpoint(OtherEndpoint),
    /// The entry is stale, and the node cannot sign the update with its own
    /// key only.
    CannotSign(Reason),
    /// The last update failed. The daemon tries it again.
    Failed(Reason),
}

impl fmt::Display for Published {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Published::Unchecked(_) => f.write_str("not checked yet"),
            Published::Published(_) => f.write_str("published"),
            Published::Pending(_) => f.write_str("pending"),
            Published::AwaitingSync(_) => f.write_str("waiting to sync with a peer"),
            Published::NotListed(_) => f.write_str("not listed in the cluster"),
            Published::OtherEndpoint(OtherEndpoint { endpoint }) => {
                write!(f, "listed under another endpoint, {endpoint}")
            }
            Published::CannotSign(Reason { reason }) => {
                write!(f, "cannot sign the update: {reason}")
            }
            Published::Failed(Reason { reason }) => write!(f, "failed: {reason}"),
        }
    }
}

/// A state that contains no data. It is a struct so that it can get fields
/// in the future.
#[derive(Debug, Clone, Cbor, Default, PartialEq, Eq)]
pub struct Unchecked {}

/// The endpoint id that an entry contains in place of the endpoint id of the
/// daemon, in z-base-32.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct OtherEndpoint {
    #[cbor(key = 1)]
    pub endpoint: String,
}

/// The reason for a state, for a person to read.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Reason {
    #[cbor(key = 1)]
    pub reason: String,
}

/// An iroh endpoint in the format of the control protocol: the endpoint id in
/// z-base-32, and each transport address in the `kind:addr` format of iroh.
/// These are strings and not iroh types, so a client does not need iroh to
/// read a status.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct EndpointInfo {
    #[cbor(key = 1)]
    pub id: String,
    #[cbor(key = 2)]
    pub addrs: Vec<String>,
    /// The IP families for which the endpoint has bound sockets. `None` if it
    /// has none, or if the daemon is too old to send this field.
    #[cbor(key = 3)]
    pub ip_family: Option<IpFamily>,
}

/// The IP families for which an endpoint has bound sockets.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IpFamily {
    Dual,
    Ipv6,
    Ipv4,
}

impl fmt::Display for IpFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            IpFamily::Dual => "dual",
            IpFamily::Ipv6 => "ipv6",
            IpFamily::Ipv4 => "ipv4",
        })
    }
}

/// One peer to which the daemon keeps a connection.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct PeerInfo {
    /// The node id of the peer, as `_lotus_nodes` lists it.
    #[cbor(key = 1)]
    pub node: KeyId,
    /// The endpoint id of the peer in the ledger, in z-base-32.
    #[cbor(key = 2)]
    pub endpoint: String,
    #[cbor(key = 3)]
    pub state: PeerState,
    /// The name of the peer in the cluster listing. `None` if the listing
    /// sets no name, or if the daemon is too old to send the name.
    #[cbor(key = 4)]
    pub name: Option<String>,
}

/// The state of the connection to a peer.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PeerState {
    /// A dial is in progress. `attempt` is the number of failures before it.
    Dialing(Attempt),
    /// The connection is up.
    Connected(Connected),
    /// The last dial failed. The daemon waits before the next dial.
    Backoff(Attempt),
}

impl fmt::Display for PeerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerState::Dialing(Attempt { attempt: 0 }) => f.write_str("dialing"),
            PeerState::Dialing(Attempt { attempt }) => write!(f, "dialing (retry {attempt})"),
            PeerState::Connected(connected) => connected.fmt(f),
            PeerState::Backoff(Attempt { attempt }) => {
                write!(f, "backing off after {attempt} failed dials")
            }
        }
    }
}

/// The number of dials that failed.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Attempt {
    #[cbor(key = 1)]
    pub attempt: u32,
}

/// A connected peer.
#[derive(Debug, Clone, Cbor, Default, PartialEq, Eq)]
pub struct Connected {
    /// The software version that the peer reports. `None` if the peer has not
    /// sent its version yet, if it does not send it, or if the daemon is too
    /// old to ask for it.
    #[cbor(key = 1)]
    pub version: Option<String>,
    /// The path of the traffic of the connection. `None` if iroh has not
    /// selected a path, or if the daemon is too old to send this field.
    #[cbor(key = 2)]
    pub route: Option<Route>,
}

impl fmt::Display for Connected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("connected")?;
        if let Some(route) = &self.route {
            write!(f, " ({route})")?;
        }
        if let Some(version) = &self.version {
            write!(f, ", running {version}")?;
        }
        Ok(())
    }
}

/// The path of the traffic of a connection to its peer.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    /// Directly to the address of the peer.
    Direct(Direct),
    /// Through a relay server.
    Relay(Relay),
    /// Over a custom transport.
    Custom(Custom),
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Route::Direct(Direct { addr }) => write!(f, "direct {addr}"),
            Route::Relay(Relay { url }) => write!(f, "relay {url}"),
            Route::Custom(Custom { addr }) => write!(f, "custom {addr}"),
        }
    }
}

/// A direct path.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Direct {
    /// The socket address of the peer, as `ip:port`.
    #[cbor(key = 1)]
    pub addr: String,
}

/// A path over a custom transport.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Custom {
    /// The address of the peer on that transport.
    #[cbor(key = 1)]
    pub addr: String,
}

/// A relayed path.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Relay {
    /// The URL of the relay server.
    #[cbor(key = 1)]
    pub url: String,
}

/// Asks the daemon for envelopes that it holds.
///
/// The response is one [`Response::Envelope`] for each envelope and nothing
/// else. If a client asks for envelopes that the node does not hold, the
/// stream ends without them.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct GetEnvelopes {
    #[cbor(key = 1)]
    pub select: EnvelopeSelector,
}

impl GetEnvelopes {
    /// Asks for the whole canonical chain that the node still holds.
    pub fn chain() -> Self {
        Self {
            select: EnvelopeSelector::Chain(ChainWalk::default()),
        }
    }

    /// Asks for the newest `limit` envelopes of the canonical chain.
    pub fn newest(limit: u32) -> Self {
        Self::walk(ChainWalk::default().with_limit(limit))
    }

    /// Asks for the envelopes that the node stored within the last `since`.
    pub fn since(since: Duration) -> Self {
        Self::walk(ChainWalk::default().with_since(since))
    }

    /// Asks for the part of the canonical chain that `walk` describes.
    pub fn walk(walk: ChainWalk) -> Self {
        Self {
            select: EnvelopeSelector::Chain(walk),
        }
    }

    /// Asks for the orphans: the envelopes in the log of the node that are
    /// not on the canonical chain.
    pub fn orphans() -> Self {
        Self {
            select: EnvelopeSelector::Orphans(Orphans {}),
        }
    }

    /// Asks for exactly these envelopes.
    pub fn digests(digests: impl IntoIterator<Item = EnvelopeDigest>) -> Self {
        Self {
            select: EnvelopeSelector::Digests(digests.into_iter().collect()),
        }
    }
}

/// The envelopes that a [`GetEnvelopes`] asks for.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeSelector {
    /// The canonical chain, oldest first.
    Chain(ChainWalk),
    /// Only these envelopes, in the requested order, at any position in the
    /// log. This includes orphans. The response does not include digests
    /// that the node does not hold, and does not report them.
    Digests(Vec<EnvelopeDigest>),
    /// The orphans: the envelopes in the log that are not on the canonical
    /// chain. Each is a write that lost a fork. The order is by fork point,
    /// oldest first, and a parent is before its children. The node holds an
    /// orphan until compaction prunes it.
    Orphans(Orphans),
}

/// The selector for the orphans. It is a struct so that it can get fields
/// in the future.
#[derive(Debug, Copy, Clone, Cbor, Default, PartialEq, Eq)]
pub struct Orphans {}

/// How much of the canonical chain to send.
///
/// The two bounds are counted back from the head. Both bounds can be set.
/// The walk stops at the first bound that it reaches.
#[derive(Debug, Copy, Clone, Cbor, Default, PartialEq, Eq)]
pub struct ChainWalk {
    /// The maximum number of envelopes, counted back from the head. `None`
    /// for all envelopes that the node still holds.
    #[cbor(key = 1)]
    pub limit: Option<u32>,
    /// Only envelopes that the node stored within this number of milliseconds
    /// before now, by the clock of the node. `None` for all envelopes in its
    /// log.
    ///
    /// This is a window and not an instant because the clock is the clock of
    /// the daemon. An absolute time from a client would be on a different
    /// clock, which the daemon does not read.
    #[cbor(key = 2)]
    pub since_millis: Option<u64>,
}

impl ChainWalk {
    /// Stops the walk after `limit` envelopes.
    pub fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Stops the walk at the envelopes that the node stored more than `since`
    /// ago. A window larger than a `u64` of milliseconds saturates. The
    /// saturated value goes back further than any log.
    pub fn with_since(mut self, since: Duration) -> Self {
        self.since_millis = Some(u64::try_from(since.as_millis()).unwrap_or(u64::MAX));
        self
    }

    /// Returns the window of this walk, if it has a window.
    pub fn since(&self) -> Option<Duration> {
        self.since_millis.map(Duration::from_millis)
    }
}

/// One envelope of a [`GetEnvelopes`] response.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct EnvelopeFrame {
    /// The digest under which the node holds this envelope. A client can
    /// derive it from the envelope. The node sends it so that the client
    /// does not have to encode the envelope again to get the digest.
    #[cbor(key = 1)]
    pub digest: EnvelopeDigest,
    #[cbor(key = 2)]
    pub envelope: Envelope,
    /// The result of the signature verification on the sending node. It is
    /// not part of the canonical encoding of the envelope, so it is sent
    /// next to the envelope.
    #[cbor(key = 3)]
    pub verification: Verification,
    /// The time at which the log of the sending node first stored the
    /// envelope, in milliseconds since the unix epoch on the clock of that
    /// node.
    ///
    /// This is only for an operator who reads a log. Different nodes have
    /// different values, so no decision may use it. The time of the ledger
    /// is the signed timestamp inside the envelope.
    #[cbor(key = 4)]
    pub stored_at_millis: i64,
}

impl EnvelopeFrame {
    /// Returns the frame that contains `envelope` as the node holds it, with
    /// the verification status and the time that the log first stored it.
    pub fn new(digest: EnvelopeDigest, envelope: Envelope, stored_at_millis: i64) -> Self {
        Self {
            digest,
            verification: Verification::from(envelope.verification_status()),
            envelope,
            stored_at_millis,
        }
    }

    /// Returns the time at which the sending node first stored this envelope,
    /// as a datetime. Returns `None` only if a datetime cannot hold the
    /// number. A log does not make such a number, so the peer sent an
    /// invalid value.
    ///
    /// The datetime is always UTC, because the value is sent as milliseconds
    /// since the epoch. The code that shows it can convert it to the time
    /// zone of the reader.
    pub fn stored_at(&self) -> Option<DateTime<Utc>> {
        DateTime::from_timestamp_millis(self.stored_at_millis)
    }

    /// Returns the envelope as the sending node holds it. The verification
    /// status is put back into the envelope. Thus a reader sees the result
    /// from that node, and not an unchecked envelope.
    pub fn into_parts(self) -> (EnvelopeDigest, Envelope) {
        let mut envelope = self.envelope;
        envelope.set_verification_status(self.verification.into());
        (self.digest, envelope)
    }
}

/// The result of the signature verification of an envelope on the node that
/// holds it.
///
/// This is a copy of [`wire::VerificationStatus`], which is never sent on the
/// ledger wire. It is the result that a node calculated for an envelope. The
/// envelope does not contain it.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    /// The signatures are not checked yet.
    Unchecked,
    /// The signatures of these keys did not verify.
    Failed(BTreeSet<KeyId>),
    /// All signatures verified. The value is their total weight.
    AllMatched(u32),
}

impl From<&VerificationStatus> for Verification {
    fn from(status: &VerificationStatus) -> Self {
        match status {
            VerificationStatus::Unchecked => Verification::Unchecked,
            VerificationStatus::Failed { failing_key_ids } => {
                Verification::Failed(failing_key_ids.clone())
            }
            VerificationStatus::AllMatched { total_weight } => {
                Verification::AllMatched(*total_weight)
            }
        }
    }
}

impl From<Verification> for VerificationStatus {
    fn from(verification: Verification) -> Self {
        match verification {
            Verification::Unchecked => VerificationStatus::Unchecked,
            Verification::Failed(failing_key_ids) => VerificationStatus::Failed { failing_key_ids },
            Verification::AllMatched(total_weight) => {
                VerificationStatus::AllMatched { total_weight }
            }
        }
    }
}

/// Asks the daemon to report each movement of the chain that `selector`
/// selects, until the connection is dropped.
///
/// A watch has one selector. A connection contains one request, so a client
/// that watches more than one thing opens more than one connection.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Watch {
    #[cbor(key = 1)]
    pub selector: WatchSelector,
}

/// The changes that a [`Watch`] asks to receive.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WatchSelector {
    /// Each movement of the canonical head, for all changes.
    Head,
    /// A change at any location in a namespace.
    Namespace(NamespaceKey),
    /// A change to the value at a path in a namespace.
    Path(WatchPath),
    /// The removal of one envelope from the canonical chain.
    Orphaned(EnvelopeDigest),
}

/// The path that a [`WatchSelector::Path`] watches.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct WatchPath {
    #[cbor(key = 1)]
    pub key: NamespaceKey,
    #[cbor(key = 2)]
    pub path: SubkeyPath,
}

/// One frame of the response to a [`Watch`].
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WatchEvent {
    /// The chain moved in a way that the watch selects.
    Changed(Changed),
    /// A digest that the watch asked about is already removed from the chain.
    /// An orphaned envelope never comes back, so there are no more events and
    /// the stream ends here.
    AlreadyOrphaned(EnvelopeDigest),
}

/// One movement of the chain, as the daemon reports it to a watcher.
///
/// If a movement occurs while the watcher does not read, the daemon merges it
/// into the next movement. Thus `from` is the head in the last report to the
/// watcher, and not always the head immediately before `head`.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Changed {
    /// The head of the chain before these changes.
    #[cbor(key = 1)]
    pub from: EnvelopeDigest,
    /// The head of the chain now.
    #[cbor(key = 2)]
    pub head: EnvelopeDigest,
    /// The changes, by namespace. This contains all changes of the movement,
    /// not only the part that the selector selected.
    #[cbor(key = 3)]
    pub changes: BTreeMap<NamespaceKey, NamespaceChange>,
    /// The envelopes that the movement removed from the canonical chain.
    #[cbor(key = 4)]
    pub orphaned: BTreeSet<EnvelopeDigest>,
}

/// The changes inside one namespace.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NamespaceChange {
    /// The namespace was written, removed, or amended at its root.
    Whole,
    /// Only these paths changed. No path here is a prefix of another path.
    Paths(BTreeSet<SubkeyPath>),
}

/// One frame of the response to a request.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    /// Answers [`GetVersion`].
    Version(String),
    /// Answers [`GetChainRange`].
    ChainRange(ChainRange),
    /// Answers [`GetStatus`].
    Status(NodeStatus),
    /// Answers [`GetEnvelopes`], once for each envelope sent.
    Envelope(EnvelopeFrame),
    /// Answers [`Watch`], once for each movement of the chain.
    Watch(WatchEvent),
    /// Answers [`Read`].
    Value(ValueAt),
    /// Answers [`ListNamespaces`].
    Namespaces(NamespaceList),
    /// Answers [`Query`].
    Queried(Queried),
    /// Answers all weak writes: [`WeakSet`] and the related requests.
    Written(Written),
    /// Answers [`CreateInvite`].
    Invite(InviteCode),
    /// Answers [`Compact`].
    Compacted(Compacted),
    /// Ends the stream. The daemon could not serve the request completely.
    Failed(Failure),
}

impl Response {
    /// Returns the name of this variant. Used to report a response that does
    /// not match the request.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Response::Version(_) => "version",
            Response::ChainRange(_) => "chain range",
            Response::Status(_) => "status",
            Response::Envelope(_) => "envelope",
            Response::Watch(_) => "watch event",
            Response::Value(_) => "value",
            Response::Namespaces(_) => "namespace listing",
            Response::Queried(_) => "query answer",
            Response::Written(_) => "write outcome",
            Response::Invite(_) => "invite",
            Response::Compacted(_) => "compaction",
            Response::Failed(_) => "failure",
        }
    }
}

/// The part of the chain that a node holds: all envelopes from `root` to `head`.
///
/// The daemon reads the two ends in one read, so `root` is never after the
/// `head` that it arrives with. Two separate reads could occur in the middle
/// of a compaction.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct ChainRange {
    /// The oldest envelope that the node still holds. Compaction moves it
    /// forward.
    #[cbor(key = 1)]
    pub root: EnvelopeDigest,
    /// The current canonical head of the node.
    #[cbor(key = 2)]
    pub head: EnvelopeDigest,
}

/// The reason that the daemon could not serve a request.
///
/// This type is intentionally general. The internal error types of the daemon
/// are not part of the protocol, and a client can only act on the category.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Failure {
    #[cbor(key = 1)]
    pub kind: FailureKind,
    /// For an operator to read. A client must not parse it.
    #[cbor(key = 2)]
    pub message: String,
}

impl Failure {
    /// The daemon failed while it served a request that it understood.
    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            kind: FailureKind::Internal,
            message: message.into(),
        }
    }

    /// The daemon does not serve this request. The daemon is an older build
    /// than the client, or it could not decode the request.
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self {
            kind: FailureKind::Unsupported,
            message: message.into(),
        }
    }

    /// The daemon understood the request, and the chain refused the request.
    pub fn rejected(message: impl Into<String>) -> Self {
        Self {
            kind: FailureKind::Rejected,
            message: message.into(),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// The category of a [`Failure`].
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// The daemon could not do the request.
    Internal,
    /// The daemon does not serve this request.
    Unsupported,
    /// The chain refused the request. The same request gets the same
    /// response again. The request must change.
    Rejected,
}
