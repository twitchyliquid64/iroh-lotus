//! Tests of a daemon that follows the `_lotus_nodes` namespace. The daemon:
//!  - dials the nodes that the ledger lists,
//!  - drops the nodes that the ledger stops listing,
//!  - continues to work when the ledger changes them,
//!  - announces its head over the connections that it keeps, so listed peers
//!    pull it.
//!
//! All tests use real iroh endpoints, on an in-memory network. Tests of the
//! transport use real loopback sockets.

use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    time::Duration,
};

use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey, endpoint::presets,
    test_utils::test_transport::TestNetwork,
};
use lotusd::{
    Core, IfInitialized, NodeKeys, Server, ServerHandle,
    peer_egress::{PeerState, PeerStatus, Route},
    peer_ingress::Protocol,
};
use state::CLUSTER_NODES_KEY;
use tempfile::TempDir;
use tokio::{net::UnixListener, task::JoinHandle, time::timeout};
use wire::{
    Envelope, EnvelopeDigest, KeyId, Msg,
    msg::{Namespace, NamespaceKey, SetNamespace, Value},
};

/// The maximum time for a step before the test fails as hung. The value is
/// large because it only limits a test failure. It does not measure anything.
const GRACE: Duration = Duration::from_secs(10);

/// The time that a test gives the actor to act on an input that it must
/// ignore. If the actor does nothing in this time, the test concludes that
/// it ignored the input.
const SETTLE: Duration = Duration::from_millis(300);

/// Copies each regular file in `from` into `to`. A second node gets the same
/// genesis in this way, without a join mechanism.
fn copy_state_dir(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

/// The network on which the endpoints of a test communicate.
enum Net {
    /// An in-memory network. Nodes dial by id only.
    Memory(TestNetwork),
    /// UDP on 127.0.0.1. Nodes dial the address that an endpoint reports.
    Loopback,
}

impl Net {
    async fn endpoint(&self, secret: SecretKey) -> Endpoint {
        let builder = Endpoint::builder(presets::Minimal)
            .secret_key(secret.clone())
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .alpns(Protocol::alpns());
        let builder = match self {
            Net::Memory(network) => {
                builder.preset(network.create_transport(secret.public()).unwrap())
            }
            Net::Loopback => builder
                .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .unwrap(),
        };
        builder.bind().await.unwrap()
    }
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

/// The `_lotus_nodes` value that lists `entries`.
fn cluster_nodes(entries: impl IntoIterator<Item = (KeyId, EndpointAddr)>) -> Value {
    Value::Map(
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
    )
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
    /// `secret` on `net`.
    async fn start(dir: TempDir, net: &Net, secret: Option<SecretKey>) -> Self {
        let core = Core::init_with_state_dir(dir.path().to_path_buf())
            .await
            .unwrap();
        let id = core.key_id();
        let keys = core.keys().clone();
        // The name is short because a unix socket path must fit in SUN_LEN.
        let listener = UnixListener::bind(dir.path().join("s.sock")).unwrap();
        let secret = secret.unwrap_or_else(|| core.iroh_secret().clone());
        let endpoint = net.endpoint(secret).await;
        let (handle, join) = Server::new(core, listener)
            .unwrap()
            .with_endpoint(endpoint.clone())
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
    ///
    /// Over IP, the node also publishes its own address when it starts. If that
    /// write takes the same parent, the chain keeps only one of the two. Thus
    /// this writes again until its envelope is canonical.
    async fn list(&self, entries: impl IntoIterator<Item = (KeyId, EndpointAddr)>) {
        let value = cluster_nodes(entries);
        timeout(GRACE, async {
            loop {
                let prev = self.handle.head().await.unwrap();
                let envelope = self
                    .keys
                    .sign(Envelope::new(Msg::SetNamespace(SetNamespace {
                        prev,
                        key: NamespaceKey::try_new(CLUSTER_NODES_KEY).unwrap(),
                        namespace: Namespace {
                            value: value.clone(),
                        },
                    })))
                    .unwrap();
                let digest = envelope.digest().unwrap();
                self.handle.insert([envelope]).await.unwrap();
                if self.handle.contains(digest).await.unwrap() {
                    return;
                }
            }
        })
        .await
        .expect("the listing must become canonical");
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

    /// Extends the chain of this node by one envelope, and returns the new head.
    async fn extend(&self, label: &str) -> EnvelopeDigest {
        let prev = self.handle.head().await.unwrap();
        let envelope = self.keys.sign(set_ns(prev, label, "v")).unwrap();
        let head = envelope.digest().unwrap();
        self.handle.insert([envelope]).await.unwrap();
        head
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

    /// Waits until this node serves at least `n` inbound connections.
    ///
    /// Use this for a node that its peers also dial. After the gossip sends
    /// the list of the peers, the peers connect to each other. Thus the exact
    /// count changes.
    async fn wait_for_at_least_connections(&self, n: usize) {
        timeout(GRACE, async {
            while self.handle.peer_connections().await.unwrap() < n {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("expected at least {n} inbound connections"));
    }

    /// Waits until this node serves `n` inbound connections.
    async fn wait_for_connections(&self, n: usize) {
        timeout(GRACE, async {
            while self.handle.peer_connections().await.unwrap() != n {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("expected {n} inbound connections"));
    }
}

/// `n` nodes of one cluster on one network. No node lists another node yet.
///
/// The first node runs on the endpoint that the genesis names. Thus all copies
/// of that genesis already list it. It is also the only node that can open a
/// connection before a listing is written, because a node serves only the
/// peers that its own ledger names. The other nodes get new keys. The copied
/// state dirs share the genesis key, and two endpoints with one id cannot
/// identify each other.
async fn cluster(n: usize) -> Vec<Node> {
    cluster_on(n, Net::Memory(TestNetwork::new())).await
}

/// [`cluster`], on `net`.
async fn cluster_on(n: usize, net: Net) -> Vec<Node> {
    let dirs: Vec<TempDir> = (0..n).map(|_| TempDir::new().unwrap()).collect();
    {
        // The core drops here. This closes its store before the copies.
        Core::create_in_state_dir(dirs[0].path().to_path_buf(), IfInitialized::Fail)
            .await
            .unwrap();
    }
    for dir in &dirs[1..] {
        copy_state_dir(dirs[0].path(), dir.path());
    }

    let mut nodes = Vec::with_capacity(n);
    for (i, dir) in dirs.into_iter().enumerate() {
        let secret = (i > 0).then(SecretKey::generate);
        nodes.push(Node::start(dir, &net, secret).await);
    }
    nodes
}

fn connected_to(peers: &[PeerStatus], node: KeyId, endpoint: &Endpoint) -> bool {
    peers.iter().any(|p| {
        p.node == node
            && p.addr.id == endpoint.id()
            && matches!(p.state, PeerState::Connected { .. })
    })
}

#[tokio::test]
async fn a_node_listed_in_the_ledger_is_dialled() {
    let nodes = cluster(2).await;
    let (a, b) = (&nodes[0], &nodes[1]);
    assert!(a.handle.peers().await.unwrap().is_empty());

    a.list([(node_id(1), b.addr())]).await;

    a.wait_for_peers("a connected to b", |peers| {
        connected_to(peers, node_id(1), &b.endpoint)
    })
    .await;
    b.wait_for_connections(1).await;
    // A listing has one direction. b lists no node, so b dials no node.
    assert!(b.handle.peers().await.unwrap().is_empty());
}

/// Two endpoints on one host connect directly over UDP, and the peer state
/// shows a direct route.
#[tokio::test]
async fn a_peer_reached_over_ip_is_routed_direct() {
    let nodes = cluster_on(2, Net::Loopback).await;
    let (a, b) = (&nodes[0], &nodes[1]);

    a.list([(node_id(1), b.endpoint.addr())]).await;

    a.wait_for_peers("a routed direct to b", |peers| {
        peers.iter().any(|p| {
            matches!(
                &p.state,
                PeerState::Connected { route: Some(Route::Direct(addr)), .. }
                    if addr.ip() == Ipv4Addr::LOCALHOST
            )
        })
    })
    .await;
}

#[tokio::test]
async fn a_node_delisted_has_its_connection_closed() {
    let nodes = cluster(2).await;
    let (a, b) = (&nodes[0], &nodes[1]);
    a.list([(node_id(1), b.addr())]).await;
    b.wait_for_connections(1).await;

    a.list([]).await;

    a.wait_for_peers("a to forget b", |peers| peers.is_empty())
        .await;
    b.wait_for_connections(0).await;
}

#[tokio::test]
async fn a_nodes_own_entries_are_never_dialled() {
    let nodes = cluster(2).await;
    let (a, b) = (&nodes[0], &nodes[1]);

    // The two ways in which a node can be listed as itself: under its own node
    // id, or under a different id but at its own endpoint.
    a.list([(a.id, b.addr()), (node_id(1), a.addr())]).await;

    tokio::time::sleep(SETTLE).await;
    assert!(a.handle.peers().await.unwrap().is_empty());
    assert_eq!(a.handle.peer_connections().await.unwrap(), 0);
    assert_eq!(b.handle.peer_connections().await.unwrap(), 0);
}

/// Same endpoint, new transport addresses: the node moved. The connection to
/// it is kept, and is not dialled again.
#[tokio::test]
async fn changed_addresses_keep_the_connection() {
    let nodes = cluster(2).await;
    let (a, b) = (&nodes[0], &nodes[1]);
    a.list([(node_id(1), b.addr())]).await;
    b.wait_for_connections(1).await;

    let moved = b.addr().with_ip_addr("127.0.0.1:4433".parse().unwrap());
    a.list([(node_id(1), moved.clone())]).await;

    a.wait_for_peers("a to learn b's new address", |peers| {
        peers.iter().any(|p| p.addr == moved)
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert!(connected_to(
        &a.handle.peers().await.unwrap(),
        node_id(1),
        &b.endpoint
    ));
    assert_eq!(b.handle.peer_connections().await.unwrap(), 1);
}

/// Same node id, different endpoint: this is a different machine. The old
/// connection closes and the daemon dials the new endpoint.
#[tokio::test]
async fn a_rekeyed_node_is_redialled() {
    let nodes = cluster(3).await;
    let (a, b, c) = (&nodes[0], &nodes[1], &nodes[2]);
    a.list([(node_id(1), b.addr())]).await;
    b.wait_for_connections(1).await;

    a.list([(node_id(1), c.addr())]).await;

    a.wait_for_peers("a connected to c", |peers| {
        peers.len() == 1 && connected_to(peers, node_id(1), &c.endpoint)
    })
    .await;
    c.wait_for_connections(1).await;
    b.wait_for_connections(0).await;
}

#[tokio::test]
async fn a_node_added_later_is_dialled_alongside() {
    let nodes = cluster(3).await;
    let (a, b, c) = (&nodes[0], &nodes[1], &nodes[2]);
    a.list([(node_id(1), b.addr())]).await;
    b.wait_for_connections(1).await;

    a.list([(node_id(1), b.addr()), (node_id(2), c.addr())])
        .await;

    a.wait_for_peers("a connected to c", |peers| {
        connected_to(peers, node_id(2), &c.endpoint)
    })
    .await;
    // Read immediately after c connects. A new dial of b has a backoff of at
    // least one second, so it would still be pending and would not show as
    // connected. A count of inbound connections at b does not show this: b
    // and c dial each other when they pull the list that a wrote. Thus the
    // count of b goes to two, whatever a does.
    assert!(
        connected_to(&a.handle.peers().await.unwrap(), node_id(1), &b.endpoint),
        "a dropped the connection it had to b when c was added"
    );
    c.wait_for_at_least_connections(1).await;
}

#[tokio::test]
async fn shutdown_closes_the_connections_the_egress_keeps() {
    let mut nodes = cluster(2).await;
    let b = nodes.pop().unwrap();
    let a = nodes.pop().unwrap();
    a.list([(node_id(1), b.addr())]).await;
    b.wait_for_connections(1).await;

    timeout(GRACE, a.handle.shutdown())
        .await
        .expect("shutdown should not hang on kept connections")
        .unwrap();
    timeout(GRACE, a.join).await.unwrap().unwrap();

    b.wait_for_connections(0).await;
}

#[tokio::test]
async fn a_node_without_an_endpoint_keeps_no_peers() {
    let dir = TempDir::new().unwrap();
    let core = Core::create_in_state_dir(dir.path().to_path_buf(), IfInitialized::Fail)
        .await
        .unwrap();
    let listener = UnixListener::bind(dir.path().join("s.sock")).unwrap();
    let (handle, _join) = Server::new(core, listener).unwrap().run().await;

    assert!(handle.peers().await.unwrap().is_empty());
}

/// The full gossip path. A listed peer receives the new head over the
/// connection to it. The peer finds that the head is different from its own
/// head, and pulls it over the same connection.
#[tokio::test]
async fn a_new_head_is_announced_and_pulled_by_the_listed_peer() {
    let nodes = cluster(2).await;
    let (a, b) = (&nodes[0], &nodes[1]);
    a.list([(node_id(1), b.addr())]).await;
    b.wait_for_connections(1).await;
    // The listing moved the head of a. Wait until b has that head before the
    // measurement.
    b.wait_for_head(a.handle.head().await.unwrap()).await;

    let head = a.extend("cfg").await;

    b.wait_for_head(head).await;
    // The pull went in the other direction over the connection that a
    // dialled. b dialled no node, and a serves no inbound connection.
    assert!(b.handle.peers().await.unwrap().is_empty());
    assert_eq!(a.handle.peer_connections().await.unwrap(), 0);
}

/// A peer that connects late receives the current head when it connects. Thus
/// it does not wait for the next change.
#[tokio::test]
async fn a_peer_is_caught_up_on_connect() {
    let nodes = cluster(2).await;
    let (a, b) = (&nodes[0], &nodes[1]);
    a.extend("early").await;
    a.extend("earlier-still").await;

    a.list([(node_id(1), b.addr())]).await;

    b.wait_for_head(a.handle.head().await.unwrap()).await;
}

/// One list, shared by gossip, makes a full mesh. Each node dials all other
/// nodes, so a change on one node gets to all nodes.
#[tokio::test]
async fn a_change_anywhere_in_the_mesh_reaches_everyone() {
    let nodes = cluster(3).await;
    let (a, b, c) = (&nodes[0], &nodes[1], &nodes[2]);

    // The nodes are listed under ids that are not the key of a node. Each node
    // finds its own entry by endpoint id, skips it, and dials the other two.
    a.list([
        (node_id(0), a.addr()),
        (node_id(1), b.addr()),
        (node_id(2), c.addr()),
    ])
    .await;
    let listed = a.handle.head().await.unwrap();
    b.wait_for_head(listed).await;
    c.wait_for_head(listed).await;
    for node in [a, b, c] {
        node.wait_for_peers("two peers connected", |peers| {
            peers.len() == 2
                && peers
                    .iter()
                    .all(|p| matches!(p.state, PeerState::Connected { .. }))
        })
        .await;
    }

    let from_b = b.extend("by-b").await;
    a.wait_for_head(from_b).await;
    c.wait_for_head(from_b).await;

    let from_c = c.extend("by-c").await;
    a.wait_for_head(from_c).await;
    b.wait_for_head(from_c).await;
}

/// Many fast changes need only the necessary number of pulls, not one pull
/// for each change. The peer still gets the last change.
#[tokio::test]
async fn a_burst_of_changes_lands_the_peer_on_the_last() {
    let nodes = cluster(2).await;
    let (a, b) = (&nodes[0], &nodes[1]);
    a.list([(node_id(1), b.addr())]).await;
    b.wait_for_connections(1).await;

    let mut head = a.handle.head().await.unwrap();
    for i in 0..5 {
        head = a.extend(&format!("burst{i}")).await;
    }

    b.wait_for_head(head).await;
}
