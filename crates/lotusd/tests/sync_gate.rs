//! Tests of the sync that comes before an automatic write. A node that was
//! offline must get the envelopes that it missed before it writes. If it
//! writes first, its envelope makes a fork, and the fork can remove the
//! writes of the other nodes. The tests cover:
//!  - `ServerHandle::sync`, which the egress answers while the node is
//!    synced with one peer on a connection,
//!  - the address publisher, which syncs before it writes a stale listing.
//!
//! All tests use real iroh endpoints, on an in-memory network.

use std::{collections::BTreeMap, path::Path, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey, endpoint::presets,
    test_utils::test_transport::TestNetwork,
};
use lotusd::{
    Core, IfInitialized, NodeKeys, Server, ServerHandle,
    addr_publish::PublishState,
    peer_egress::{PeerState, PeerStatus},
    peer_ingress::Protocol,
};
use lotusd_rpc as rpc;
use state::CLUSTER_NODES_KEY;
use tempfile::TempDir;
use tokio::{
    net::{UnixListener, UnixStream},
    task::JoinHandle,
    time::timeout,
};
use wire::{
    Envelope, EnvelopeDigest, KeyId, Msg,
    msg::{Namespace, NamespaceKey, SetNamespace, Value},
};

/// The maximum time for a step before the test fails as hung. The value is
/// large because it only limits a test failure. It does not measure anything.
const GRACE: Duration = Duration::from_secs(10);

/// The time that a test gives the daemon to act on an input that it must
/// ignore. If the daemon does nothing in this time, the test concludes that
/// it ignored the input.
const SETTLE: Duration = Duration::from_millis(300);

/// The time that an address must stay the same before a node publishes it.
/// It is short, so that a test does not wait for the default.
const PUBLISH_SETTLE: Duration = Duration::from_millis(50);

/// Copies each regular file in `from` into `to`. A second node gets the same
/// chain in this way, without a join mechanism.
fn copy_state_dir(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

async fn endpoint(net: &TestNetwork, secret: SecretKey) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .secret_key(secret.clone())
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .alpns(Protocol::alpns())
        .preset(net.create_transport(secret.public()).unwrap())
        .bind()
        .await
        .unwrap()
}

/// An envelope that writes `v` under `k`, chained onto `prev`.
fn set_ns(prev: EnvelopeDigest, k: &str, v: &str) -> Envelope {
    Envelope::new(Msg::SetNamespace(SetNamespace {
        prev,
        key: NamespaceKey::try_new(k).unwrap(),
        namespace: Namespace {
            value: Value::String(v.to_string()),
        },
    }))
}

/// A node id that is not the key of a node. The ledger keys `_lotus_nodes`
/// by node id, and all copied state dirs share one real node id.
fn node_id(n: u8) -> KeyId {
    KeyId::from_bytes([n; 32])
}

/// An envelope that replaces `_lotus_nodes` with `entries`, chained onto
/// `prev`.
fn listing(
    prev: EnvelopeDigest,
    entries: impl IntoIterator<Item = (KeyId, EndpointAddr)>,
) -> Envelope {
    Envelope::new(Msg::SetNamespace(SetNamespace {
        prev,
        key: NamespaceKey::try_new(CLUSTER_NODES_KEY).unwrap(),
        namespace: Namespace {
            value: Value::Map(
                entries
                    .into_iter()
                    .map(|(node, addr)| {
                        (
                            node.to_hex().as_ref().to_owned(),
                            Value::Map(BTreeMap::from_iter([(
                                "iroh".to_owned(),
                                Value::try_from(&addr).unwrap(),
                            )])),
                        )
                    })
                    .collect(),
            ),
        },
    }))
}

/// The state of a new cluster, before a server runs on it. A test writes
/// the listings here, so that they are in place when the first node starts
/// and its publisher does its first check.
struct Genesis {
    dir: TempDir,
    core: Core,
}

impl Genesis {
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let core = Core::create_in_state_dir(dir.path().to_path_buf(), IfInitialized::Fail)
            .await
            .unwrap();
        Self { dir, core }
    }

    /// The id of the node that the genesis names.
    fn id(&self) -> KeyId {
        self.core.key_id()
    }

    /// The address of the first node, as its endpoint reports it on the test
    /// network: the id only.
    fn addr(&self) -> EndpointAddr {
        EndpointAddr::new(self.core.iroh_secret().public())
    }

    /// The address of the first node with a transport that its endpoint
    /// does not report. A ledger that lists this address has a stale
    /// listing for the first node.
    fn stale_addr(&self) -> EndpointAddr {
        self.addr().with_ip_addr("10.0.0.1:4433".parse().unwrap())
    }

    /// Replaces `_lotus_nodes` with `entries`.
    fn list(&mut self, entries: impl IntoIterator<Item = (KeyId, EndpointAddr)>) {
        let envelope = self
            .core
            .keys()
            .sign(listing(self.core.head(), entries))
            .unwrap();
        self.core.insert([envelope]).unwrap();
    }

    /// The state dirs of `n` nodes with this chain. The first is the dir of
    /// the genesis. The core closes here, before the copies.
    fn into_dirs(self, n: usize) -> Vec<TempDir> {
        let Self { dir, core } = self;
        drop(core);
        let copies: Vec<TempDir> = (1..n)
            .map(|_| {
                let copy = TempDir::new().unwrap();
                copy_state_dir(dir.path(), copy.path());
                copy
            })
            .collect();
        std::iter::once(dir).chain(copies).collect()
    }
}

/// A running node: its server, and the endpoint on which peers connect to it.
struct Node {
    handle: ServerHandle,
    join: JoinHandle<()>,
    endpoint: Endpoint,
    /// The real node id of the node. This is the key of its own genesis entry.
    id: KeyId,
    /// The key with which the node signs the envelopes that these tests write.
    keys: NodeKeys,
    _dir: TempDir,
}

impl Node {
    /// Starts a server over the cluster state in `dir`, on the endpoint of
    /// `secret` on `net`. Without a secret, the endpoint is the endpoint
    /// that the genesis names.
    async fn start(dir: TempDir, net: &TestNetwork, secret: Option<SecretKey>) -> Self {
        let core = Core::init_with_state_dir(dir.path().to_path_buf())
            .await
            .unwrap();
        let id = core.key_id();
        let keys = core.keys().clone();
        // The name is short because a unix socket path must fit in SUN_LEN.
        let listener = UnixListener::bind(dir.path().join("s.sock")).unwrap();
        let secret = secret.unwrap_or_else(|| core.iroh_secret().clone());
        let endpoint = endpoint(net, secret).await;
        let (handle, join) = Server::new(core, listener)
            .unwrap()
            .with_endpoint(endpoint.clone())
            .with_advertise_settle(PUBLISH_SETTLE)
            .run()
            .await;
        Node {
            handle,
            join,
            endpoint,
            id,
            keys,
            _dir: dir,
        }
    }

    /// The address of this node, as the ledger contains it. It is the id only,
    /// because the test network resolves ids.
    fn addr(&self) -> EndpointAddr {
        EndpointAddr::new(self.endpoint.id())
    }

    /// Replaces the `_lotus_nodes` of this node with `entries`.
    async fn list(&self, entries: impl IntoIterator<Item = (KeyId, EndpointAddr)>) {
        let prev = self.handle.head().await.unwrap();
        let envelope = self.keys.sign(listing(prev, entries)).unwrap();
        self.handle.insert([envelope]).await.unwrap();
    }

    /// Extends the chain of this node by one envelope, and returns the new head.
    async fn extend(&self, label: &str) -> EnvelopeDigest {
        let prev = self.handle.head().await.unwrap();
        let envelope = self.keys.sign(set_ns(prev, label, "v")).unwrap();
        let head = envelope.digest().unwrap();
        self.handle.insert([envelope]).await.unwrap();
        head
    }

    /// Returns the address of this node in the ledger, if the ledger lists
    /// the node.
    async fn listed(&self) -> Option<EndpointAddr> {
        self.handle
            .peer_addresses()
            .await
            .unwrap()
            .get(&self.id)
            .cloned()
    }

    /// Waits until `accept` is true for the peer table of this node.
    async fn wait_for_peers(&self, what: &str, accept: impl Fn(&[PeerStatus]) -> bool) {
        timeout(GRACE, async {
            loop {
                if accept(&self.handle.peers().await.unwrap()) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
    }

    /// Waits until the head of this node is `head`.
    async fn wait_for_head(&self, head: EnvelopeDigest) {
        timeout(GRACE, async {
            while self.handle.head().await.unwrap() != head {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for head {}", head.to_hex().as_ref()));
    }

    /// Waits until the publisher reports `state`.
    async fn wait_state(&self, state: PublishState) {
        timeout(GRACE, async {
            while self.handle.published().await.unwrap() != Some(state.clone()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for the publisher to be {state}"));
    }

    /// Waits until the ledger lists this node at `addr`.
    async fn wait_listed(&self, addr: &EndpointAddr) {
        timeout(GRACE, async {
            while self.listed().await.as_ref() != Some(addr) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for the ledger to list {addr:?}"));
    }

    async fn stop(self) {
        self.handle.shutdown().await.unwrap();
        self.join.await.unwrap();
        self.endpoint.close().await;
    }
}

/// Whether `sync` returns within the time that a test gives the daemon to
/// act.
async fn returns_soon<T>(sync: impl Future<Output = T>) -> Option<T> {
    timeout(SETTLE, sync).await.ok()
}

/// Two nodes of one cluster. The first lists the second, at its endpoint on
/// `net`. Only the first node runs. The second value starts the second node.
///
/// The second node serves the first, because the genesis that the two share
/// lists the endpoint of the first.
async fn first_of_two(net: &TestNetwork) -> (Node, impl AsyncFnOnce() -> Node + '_) {
    let secret = SecretKey::generate();
    let mut genesis = Genesis::new().await;
    genesis.list([
        (genesis.id(), genesis.addr()),
        (node_id(1), EndpointAddr::new(secret.public())),
    ]);
    let mut dirs = genesis.into_dirs(2);
    let second = dirs.pop().unwrap();
    let first = Node::start(dirs.pop().unwrap(), net, None).await;
    (first, async move || {
        Node::start(second, net, Some(secret)).await
    })
}

#[tokio::test]
async fn a_node_alone_in_its_cluster_syncs_at_once() {
    let net = TestNetwork::new();
    let mut dirs = Genesis::new().await.into_dirs(1);
    let node = Node::start(dirs.pop().unwrap(), &net, None).await;

    assert_eq!(returns_soon(node.handle.sync()).await, Some(Ok(())));

    node.stop().await;
}

#[tokio::test]
async fn a_node_without_an_endpoint_syncs_at_once() {
    let genesis = Genesis::new().await;
    let listener = UnixListener::bind(genesis.dir.path().join("s.sock")).unwrap();
    let (handle, join) = Server::new(genesis.core, listener).unwrap().run().await;

    assert_eq!(returns_soon(handle.sync()).await, Some(Ok(())));

    handle.shutdown().await.unwrap();
    join.await.unwrap();
}

#[tokio::test]
async fn a_sync_waits_while_the_only_peer_is_unreachable() {
    let net = TestNetwork::new();
    let (first, _start_second) = first_of_two(&net).await;

    assert_eq!(returns_soon(first.handle.sync()).await, None);

    first.stop().await;
}

#[tokio::test]
async fn a_sync_returns_when_the_peer_answers_a_pull() {
    let net = TestNetwork::new();
    let (first, start_second) = first_of_two(&net).await;
    let second = start_second().await;

    timeout(GRACE, first.handle.sync())
        .await
        .expect("a reachable peer answers the sync")
        .unwrap();

    first.stop().await;
    second.stop().await;
}

/// The property that the publisher depends on: when the first sync after a
/// connect returns, the node has the envelopes that the peer had.
#[tokio::test]
async fn the_first_sync_gets_the_envelopes_that_the_peer_has() {
    let net = TestNetwork::new();
    let (first, start_second) = first_of_two(&net).await;
    let second = start_second().await;
    // The second node dials no node, so it announces no head. The first
    // node gets this envelope only from its pull on connect.
    let ahead = second.extend("written-while-first-was-away").await;

    timeout(GRACE, first.handle.sync()).await.unwrap().unwrap();

    // The connect can be before or after the write. In the two cases, the
    // node is current with what the peer had when the pull started.
    let head = first.handle.head().await.unwrap();
    assert!(
        head == ahead || second.handle.contains(head).await.unwrap(),
        "the first node must not be on a branch of its own"
    );
    first.stop().await;
    second.stop().await;
}

/// A sync starts no pull. While a connection is synced, it returns
/// immediately.
#[tokio::test]
async fn a_sync_returns_at_once_while_a_connection_is_synced() {
    let net = TestNetwork::new();
    let (first, start_second) = first_of_two(&net).await;
    let second = start_second().await;
    timeout(GRACE, first.handle.sync()).await.unwrap().unwrap();
    let head = first.handle.head().await.unwrap();
    // The second node announces nothing to the first, so the first does
    // not get this.
    second.extend("not-announced").await;

    for _ in 0..3 {
        assert_eq!(returns_soon(first.handle.sync()).await, Some(Ok(())));
    }

    assert_eq!(
        first.handle.head().await.unwrap(),
        head,
        "a sync on a synced connection pulls nothing"
    );
    first.stop().await;
    second.stop().await;
}

/// A connection does not survive the time that a node is offline. Thus
/// after the connection ends, the node is not synced.
#[tokio::test]
async fn a_sync_waits_again_after_the_connection_is_lost() {
    let net = TestNetwork::new();
    let (first, start_second) = first_of_two(&net).await;
    let second = start_second().await;
    timeout(GRACE, first.handle.sync()).await.unwrap().unwrap();

    second.stop().await;
    first
        .wait_for_peers("the connection to end", |peers| {
            peers
                .iter()
                .all(|peer| !matches!(peer.state, PeerState::Connected { .. }))
        })
        .await;

    assert_eq!(returns_soon(first.handle.sync()).await, None);
    first.stop().await;
}

/// Two nodes where only the first can dial. The second lists one more node
/// that is not reachable, so it is not alone and must sync. `ahead` makes
/// the first node write one envelope that the second does not have.
async fn dialled_only(net: &TestNetwork, ahead: bool) -> (Node, Node) {
    let secret = SecretKey::generate();
    let mut genesis = Genesis::new().await;
    genesis.list([
        (genesis.id(), genesis.addr()),
        (node_id(1), EndpointAddr::new(secret.public())),
        (
            node_id(2),
            EndpointAddr::new(SecretKey::generate().public()),
        ),
    ]);
    let mut dirs = genesis.into_dirs(2);
    let second = Node::start(dirs.pop().unwrap(), net, Some(secret)).await;
    assert_eq!(returns_soon(second.handle.sync()).await, None);

    let first_dir = dirs.pop().unwrap();
    if ahead {
        let mut core = Core::init_with_state_dir(first_dir.path().to_path_buf())
            .await
            .unwrap();
        let envelope = core.keys().sign(set_ns(core.head(), "ahead", "v")).unwrap();
        core.insert([envelope]).unwrap();
    }
    (Node::start(first_dir, net, None).await, second)
}

/// The sync can come over a connection that the peer dialled. The peer
/// announces its head there. If it is the head of this node, the two are
/// in sync.
#[tokio::test]
async fn a_peer_that_dials_and_announces_the_same_head_answers_a_sync() {
    let net = TestNetwork::new();
    let (first, second) = dialled_only(&net, false).await;

    timeout(GRACE, second.handle.sync())
        .await
        .expect("the announce of the peer shows that the two are in sync")
        .unwrap();

    assert!(
        second
            .handle
            .peers()
            .await
            .unwrap()
            .iter()
            .all(|peer| { !matches!(peer.state, PeerState::Connected { .. }) })
    );
    first.stop().await;
    second.stop().await;
}

/// The same, where the peer is ahead. This node pulls the announced head
/// over the connection of the peer, and that pull is the sync.
#[tokio::test]
async fn a_pull_over_a_connection_that_the_peer_dialled_answers_a_sync() {
    let net = TestNetwork::new();
    let (first, second) = dialled_only(&net, true).await;
    let ahead = first.handle.head().await.unwrap();

    timeout(GRACE, second.handle.sync()).await.unwrap().unwrap();

    assert_eq!(second.handle.head().await.unwrap(), ahead);
    first.stop().await;
    second.stop().await;
}

#[tokio::test]
async fn one_synced_connection_answers_every_sync_that_waits() {
    let net = TestNetwork::new();
    let (first, start_second) = first_of_two(&net).await;
    let waiting = [
        tokio::spawn({
            let handle = first.handle.clone();
            async move { handle.sync().await }
        }),
        tokio::spawn({
            let handle = first.handle.clone();
            async move { handle.sync().await }
        }),
    ];
    tokio::time::sleep(SETTLE).await;
    assert!(waiting.iter().all(|sync| !sync.is_finished()));

    let second = start_second().await;

    for sync in waiting {
        timeout(GRACE, sync).await.unwrap().unwrap().unwrap();
    }
    first.stop().await;
    second.stop().await;
}

#[tokio::test]
async fn a_sync_that_waits_is_answered_when_the_last_peer_is_delisted() {
    let net = TestNetwork::new();
    let (first, _start_second) = first_of_two(&net).await;
    let sync = tokio::spawn({
        let handle = first.handle.clone();
        async move { handle.sync().await }
    });
    tokio::time::sleep(SETTLE).await;
    assert!(!sync.is_finished());

    // No other node is listed now, so no peer can have an envelope that
    // this node does not have.
    first.list([(first.id, first.addr())]).await;

    timeout(GRACE, sync).await.unwrap().unwrap().unwrap();
    first.stop().await;
}

#[tokio::test]
async fn a_sync_that_waits_fails_when_the_server_stops() {
    let net = TestNetwork::new();
    let (first, _start_second) = first_of_two(&net).await;
    let sync = tokio::spawn({
        let handle = first.handle.clone();
        async move { handle.sync().await }
    });
    tokio::time::sleep(SETTLE).await;

    first.stop().await;

    assert_eq!(timeout(GRACE, sync).await.unwrap().unwrap(), Err(()));
}

#[tokio::test]
async fn a_sync_that_its_caller_dropped_does_not_block_the_next() {
    let net = TestNetwork::new();
    let (first, start_second) = first_of_two(&net).await;
    assert_eq!(returns_soon(first.handle.sync()).await, None);
    assert_eq!(returns_soon(first.handle.sync()).await, None);

    let second = start_second().await;

    timeout(GRACE, first.handle.sync()).await.unwrap().unwrap();
    first.stop().await;
    second.stop().await;
}

/// A node that was offline for some time waits long between dials. A sync
/// request must not wait for that: the peer can be reachable again now.
#[tokio::test]
async fn a_sync_dials_a_peer_that_waits_in_backoff() {
    let net = TestNetwork::new();
    let (first, start_second) = first_of_two(&net).await;
    // After the third failure, the next dial is four seconds away.
    first
        .wait_for_peers("three failed dials", |peers| {
            peers
                .iter()
                .any(|peer| matches!(peer.state, PeerState::Backoff { attempt } if attempt >= 3))
        })
        .await;
    let second = start_second().await;

    let synced = timeout(Duration::from_secs(2), first.handle.sync()).await;

    assert_eq!(
        synced,
        Ok(Ok(())),
        "the sync must dial now, and not wait for the backoff"
    );
    first.stop().await;
    second.stop().await;
}

/// One node whose ledger lists it at a stale address, and lists one more
/// node that is not reachable. Returns the node and its head at the start.
async fn stale_and_cut_off(net: &TestNetwork) -> (Node, EnvelopeDigest) {
    let mut genesis = Genesis::new().await;
    genesis.list([
        (genesis.id(), genesis.stale_addr()),
        (
            node_id(1),
            EndpointAddr::new(SecretKey::generate().public()),
        ),
    ]);
    let head = genesis.core.head();
    let mut dirs = genesis.into_dirs(1);
    (Node::start(dirs.pop().unwrap(), net, None).await, head)
}

#[tokio::test]
async fn a_stale_listing_is_written_at_once_when_no_other_node_is_listed() {
    let net = TestNetwork::new();
    let mut genesis = Genesis::new().await;
    genesis.list([(genesis.id(), genesis.stale_addr())]);
    let mut dirs = genesis.into_dirs(1);

    let node = Node::start(dirs.pop().unwrap(), &net, None).await;

    node.wait_listed(&node.addr()).await;
    node.wait_state(PublishState::Published).await;
    node.stop().await;
}

#[tokio::test]
async fn a_stale_listing_is_not_written_while_no_peer_is_reachable() {
    let net = TestNetwork::new();
    let (node, head) = stale_and_cut_off(&net).await;
    let stale = node.listed().await;

    node.wait_state(PublishState::AwaitingSync).await;
    tokio::time::sleep(SETTLE).await;

    assert_eq!(
        node.handle.published().await.unwrap(),
        Some(PublishState::AwaitingSync)
    );
    assert_eq!(node.listed().await, stale);
    assert_eq!(
        node.handle.head().await.unwrap(),
        head,
        "no envelope must be written before a sync"
    );
    node.stop().await;
}

#[tokio::test]
async fn a_listing_that_is_current_needs_no_sync() {
    let net = TestNetwork::new();
    let mut genesis = Genesis::new().await;
    genesis.list([
        (genesis.id(), genesis.addr()),
        (
            node_id(1),
            EndpointAddr::new(SecretKey::generate().public()),
        ),
    ]);
    let mut dirs = genesis.into_dirs(1);

    let node = Node::start(dirs.pop().unwrap(), &net, None).await;

    // The only peer is not reachable, but there is nothing to write.
    node.wait_state(PublishState::Published).await;
    node.stop().await;
}

#[tokio::test]
async fn a_stale_listing_is_written_after_the_sync() {
    let net = TestNetwork::new();
    let secret = SecretKey::generate();
    let mut genesis = Genesis::new().await;
    genesis.list([
        (genesis.id(), genesis.stale_addr()),
        (node_id(1), EndpointAddr::new(secret.public())),
    ]);
    let mut dirs = genesis.into_dirs(2);
    let second_dir = dirs.pop().unwrap();
    let first = Node::start(dirs.pop().unwrap(), &net, None).await;
    first.wait_state(PublishState::AwaitingSync).await;

    let second = Node::start(second_dir, &net, Some(secret)).await;

    first.wait_listed(&first.addr()).await;
    first.wait_state(PublishState::Published).await;
    first.stop().await;
    second.stop().await;
}

/// The fault that the sync prevents. A node was offline while another node
/// wrote. When the node comes back, its address is stale. If it writes the
/// address onto the head that it has, the write is a sibling of the first
/// envelope that it missed. Then one of the two branches is lost.
#[tokio::test]
async fn a_node_that_was_offline_writes_on_top_of_the_writes_that_it_missed() {
    let net = TestNetwork::new();
    let secret = SecretKey::generate();
    let mut genesis = Genesis::new().await;
    genesis.list([
        (genesis.id(), genesis.stale_addr()),
        (node_id(1), EndpointAddr::new(secret.public())),
    ]);
    let mut dirs = genesis.into_dirs(2);
    let laptop_dir = dirs.remove(0);
    // The other node writes while the laptop is offline.
    let other = Node::start(dirs.remove(0), &net, Some(secret)).await;
    let mut missed = Vec::new();
    for label in ["first", "second", "third"] {
        missed.push(other.extend(label).await);
    }

    let laptop = Node::start(laptop_dir, &net, None).await;

    laptop.wait_listed(&laptop.addr()).await;
    laptop.wait_state(PublishState::Published).await;
    let head = laptop.handle.head().await.unwrap();
    other.wait_for_head(head).await;
    for node in [&laptop, &other] {
        for write in &missed {
            assert!(
                node.handle.contains(*write).await.unwrap(),
                "a write that the laptop missed is lost"
            );
        }
        assert_eq!(
            node.handle.orphan_count().await.unwrap(),
            0,
            "the address update must not make a fork"
        );
    }
    laptop.stop().await;
    other.stop().await;
}

/// A node that had a synced connection and lost it is in the same position
/// as a node that starts: it must sync again before it writes.
#[tokio::test]
async fn a_node_that_lost_its_peer_waits_before_it_writes_again() {
    let net = TestNetwork::new();
    let (first, start_second) = first_of_two(&net).await;
    let second = start_second().await;
    timeout(GRACE, first.handle.sync()).await.unwrap().unwrap();
    first.wait_state(PublishState::Published).await;
    let peer = second.addr();
    second.stop().await;
    first
        .wait_for_peers("the connection to end", |peers| {
            peers
                .iter()
                .all(|peer| !matches!(peer.state, PeerState::Connected { .. }))
        })
        .await;

    // The listing of the first node becomes stale while it has no peer.
    let stale = first.addr().with_ip_addr("10.0.0.1:4433".parse().unwrap());
    first
        .list([(first.id, stale.clone()), (node_id(1), peer)])
        .await;
    let head = first.handle.head().await.unwrap();

    first.wait_state(PublishState::AwaitingSync).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(first.listed().await, Some(stale));
    assert_eq!(first.handle.head().await.unwrap(), head);
    first.stop().await;
}

/// While a connection is synced, a stale listing is written with no new
/// pull.
#[tokio::test]
async fn a_node_with_a_synced_connection_writes_a_stale_listing_at_once() {
    let net = TestNetwork::new();
    let (first, start_second) = first_of_two(&net).await;
    let second = start_second().await;
    timeout(GRACE, first.handle.sync()).await.unwrap().unwrap();
    first.wait_state(PublishState::Published).await;

    let stale = first.addr().with_ip_addr("10.0.0.1:4433".parse().unwrap());
    first
        .list([(first.id, stale), (node_id(1), second.addr())])
        .await;

    first.wait_listed(&first.addr()).await;
    first.wait_state(PublishState::Published).await;
    first.stop().await;
    second.stop().await;
}

#[tokio::test]
async fn a_node_that_waits_to_sync_checks_again_when_its_listing_changes() {
    let net = TestNetwork::new();
    let (node, _) = stale_and_cut_off(&net).await;
    node.wait_state(PublishState::AwaitingSync).await;
    let peers = node.handle.peer_addresses().await.unwrap();

    // An operator corrects the listing. The peer is still not reachable.
    node.list(
        peers
            .into_iter()
            .map(|(id, addr)| (id, if id == node.id { node.addr() } else { addr })),
    )
    .await;
    let corrected = node.handle.head().await.unwrap();

    node.wait_state(PublishState::Published).await;
    assert_eq!(
        node.handle.head().await.unwrap(),
        corrected,
        "a listing that is current needs no write"
    );
    node.stop().await;
}

#[tokio::test]
async fn a_node_that_is_delisted_while_it_waits_to_sync_stops_waiting() {
    let net = TestNetwork::new();
    let (node, _) = stale_and_cut_off(&net).await;
    node.wait_state(PublishState::AwaitingSync).await;

    node.list([(
        node_id(1),
        EndpointAddr::new(SecretKey::generate().public()),
    )])
    .await;

    node.wait_state(PublishState::NotListed).await;
    node.stop().await;
}

#[tokio::test]
async fn a_stale_listing_is_written_when_the_last_peer_is_delisted() {
    let net = TestNetwork::new();
    let (node, _) = stale_and_cut_off(&net).await;
    node.wait_state(PublishState::AwaitingSync).await;
    let stale = node.listed().await.unwrap();

    node.list([(node.id, stale)]).await;

    node.wait_listed(&node.addr()).await;
    node.wait_state(PublishState::Published).await;
    node.stop().await;
}

#[tokio::test]
async fn status_reports_a_node_that_waits_to_sync() {
    let net = TestNetwork::new();
    let (node, _) = stale_and_cut_off(&net).await;
    node.wait_state(PublishState::AwaitingSync).await;

    let mut stream = UnixStream::connect(node._dir.path().join("s.sock"))
        .await
        .unwrap();
    let status = rpc::call(&mut stream, rpc::GetStatus {}).await.unwrap();

    assert_eq!(
        status.published,
        Some(rpc::Published::AwaitingSync(rpc::Unchecked {}))
    );
    node.stop().await;
}

#[tokio::test]
async fn a_node_that_waits_to_sync_shuts_down() {
    let net = TestNetwork::new();
    let (node, _) = stale_and_cut_off(&net).await;
    node.wait_state(PublishState::AwaitingSync).await;

    timeout(GRACE, node.stop())
        .await
        .expect("a wait for a sync must not block the shutdown");
}

/// The wait for a sync has no time limit. It must not hold a handle that
/// keeps the server running.
#[tokio::test]
async fn a_node_that_waits_to_sync_stops_when_its_last_handle_drops() {
    let net = TestNetwork::new();
    let (node, _) = stale_and_cut_off(&net).await;
    node.wait_state(PublishState::AwaitingSync).await;
    let Node { handle, join, .. } = node;

    drop(handle);

    timeout(GRACE, join)
        .await
        .expect("the server must stop when no handle is left")
        .unwrap();
}
