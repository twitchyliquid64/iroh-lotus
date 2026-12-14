//! Tests of daemons that connect to each other over real iroh endpoints on an
//! in-memory network. The tests cover the accept path of the ingress actor,
//! its limits, and its part in the lifecycle of the server.

use std::{collections::BTreeMap, path::Path, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey,
    endpoint::{Connection, presets},
    test_utils::test_transport::TestNetwork,
};
use lotusd::{
    Core, IfInitialized, NodeKeys, Server, ServerHandle,
    peer_ingress::Protocol,
    sync_driver::{self, SyncError},
};
use state::CLUSTER_NODES_KEY;
use sync::PullOutcome;
use tempfile::TempDir;
use tokio::{net::UnixListener, task::JoinHandle, time::timeout};
use wire::{
    Envelope, EnvelopeDigest, KeyId, Msg,
    msg::{Namespace, NamespaceKey, SetNamespace, Value},
};

/// The maximum time for a step before the test fails as hung. The value is
/// large because it only limits a test failure. It does not measure anything.
const GRACE: Duration = Duration::from_secs(10);

/// A write onto `prev`, signed by the one node key of the cluster. The two
/// nodes here run from a copy of the same state dir.
fn set_ns(keys: &NodeKeys, prev: EnvelopeDigest, k: &str, v: &str) -> Envelope {
    keys.sign(Envelope::new(Msg::SetNamespace(SetNamespace {
        prev,
        key: NamespaceKey::try_new(k).unwrap(),
        namespace: Namespace {
            value: Value::String(v.to_string()),
        },
    })))
    .unwrap()
}

/// A linear sequence of `n` envelopes, chained onto `prev`.
fn run_of(keys: &NodeKeys, prev: EnvelopeDigest, label: &str, n: usize) -> Vec<Envelope> {
    let mut cursor = prev;
    (0..n)
        .map(|i| {
            let envelope = set_ns(keys, cursor, &format!("{label}{i}"), "v");
            cursor = envelope.digest().unwrap();
            envelope
        })
        .collect()
}

/// The `cluster-nodes` value that lists `entries`.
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

/// Copies each regular file in `from` into `to`. A second node gets the same
/// genesis in this way, without a join mechanism.
fn copy_state_dir(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

/// An endpoint on `network` only: no sockets, no relay, and the address
/// lookup of the network. Thus peers dial each other by id only.
async fn endpoint(network: &TestNetwork, secret: SecretKey) -> Endpoint {
    let transport = network.create_transport(secret.public()).unwrap();
    Endpoint::builder(presets::Minimal)
        .preset(transport)
        .secret_key(secret)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .alpns(Protocol::alpns())
        .bind()
        .await
        .unwrap()
}

/// A running node: its server, and the endpoint on which peers connect to it.
struct Node {
    handle: ServerHandle,
    join: JoinHandle<()>,
    endpoint: Endpoint,
    _dir: TempDir,
}

impl Node {
    /// Starts a server over the cluster state in `dir`. The server serves
    /// peers on the endpoint of `secret` on `network`.
    async fn start(
        dir: TempDir,
        network: &TestNetwork,
        secret: SecretKey,
        peer_limit: Option<usize>,
    ) -> Self {
        let core = Core::init_with_state_dir(dir.path().to_path_buf())
            .await
            .unwrap();
        // The name is short because a unix socket path must fit in SUN_LEN.
        let listener = UnixListener::bind(dir.path().join("s.sock")).unwrap();
        let endpoint = endpoint(network, secret).await;
        let server = Server::new(core, listener)
            .unwrap()
            .with_endpoint(endpoint.clone());
        let server = match peer_limit {
            Some(limit) => server.with_peer_connection_limit(limit),
            None => server,
        };
        let (handle, join) = server.run().await;
        Node {
            handle,
            join,
            endpoint,
            _dir: dir,
        }
    }

    /// Replaces the `cluster-nodes` of this node with `entries`.
    async fn list(
        &self,
        keys: &NodeKeys,
        entries: impl IntoIterator<Item = (KeyId, EndpointAddr)>,
    ) {
        let prev = self.handle.head().await.unwrap();
        let envelope = keys
            .sign(Envelope::new(Msg::SetNamespace(SetNamespace {
                prev,
                key: NamespaceKey::try_new(CLUSTER_NODES_KEY).unwrap(),
                namespace: Namespace {
                    value: cluster_nodes(entries),
                },
            })))
            .unwrap();
        self.handle.insert([envelope]).await.unwrap();
    }

    /// The address of this node, as the ledger contains it. It is the id only,
    /// because the test network resolves ids.
    fn addr(&self) -> EndpointAddr {
        EndpointAddr::new(self.endpoint.id())
    }

    /// Pulls from `other` over a new connection. Returns nothing if `other`
    /// refused a step of the pull.
    async fn try_pull(&self, other: &Node) -> Option<PullOutcome> {
        let conn = self
            .endpoint
            .connect(other.endpoint.id(), sync::ALPN)
            .await
            .ok()?;
        let (send, recv) = conn.open_bi().await.ok()?;
        sync_driver::pull(tokio::io::join(recv, send), &self.handle)
            .await
            .outcome
            .ok()
    }

    /// Opens a sync connection to `other`, as a puller does.
    async fn connect(&self, other: &Node) -> Connection {
        self.endpoint
            .connect(other.endpoint.id(), sync::ALPN)
            .await
            .unwrap()
    }

    /// Pulls from `other` over one stream of `conn`.
    async fn pull_over(&self, conn: &Connection) -> Result<PullOutcome, SyncError> {
        let (send, recv) = conn.open_bi().await.unwrap();
        sync_driver::pull(tokio::io::join(recv, send), &self.handle)
            .await
            .outcome
    }

    /// Waits until `other` serves `n` connections. The accept completes after
    /// the handshake returns to the dialler.
    async fn wait_for_peers(&self, n: usize) {
        timeout(GRACE, async {
            while self.handle.peer_connections().await.unwrap() != n {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("expected {n} peer connections"));
    }
}

/// Two nodes of one cluster, with the genesis head and the key with which
/// the two nodes sign. The first node gets `a_limit` as its maximum number of
/// peer connections.
///
/// Here `b` dials, so `b` runs on the endpoint that the genesis lists. A node
/// serves only the peers that its own ledger names, and the genesis names the
/// founding node under its own iroh key. The copied state dirs share that
/// key, so `a` gets a new key. Two endpoints with one id cannot identify each
/// other.
async fn cluster_pair(a_limit: Option<usize>) -> (Node, Node, EnvelopeDigest, NodeKeys) {
    let (mut nodes, genesis, keys) = cluster(2, a_limit).await;
    let b = nodes.pop().unwrap();
    let a = nodes.pop().unwrap();
    (a, b, genesis, keys)
}

/// `n` nodes of one cluster, with the genesis head and the key with which all
/// nodes sign. The first node gets `a_limit` as its maximum number of peer
/// connections.
///
/// Only the second node runs on the endpoint that the genesis lists. In these
/// tests, it is the node that dials. A node serves only the peers that its
/// own ledger names, and the genesis names the founding node under its own
/// iroh key. The copied state dirs share that key, so each other node gets a
/// new key, because two endpoints with one id cannot identify each other.
/// Thus each other node is a peer that the ledger does not list.
async fn cluster(n: usize, a_limit: Option<usize>) -> (Vec<Node>, EnvelopeDigest, NodeKeys) {
    let dirs: Vec<TempDir> = (0..n).map(|_| TempDir::new().unwrap()).collect();
    let (genesis, keys, listed) = {
        let core = Core::create_in_state_dir(dirs[0].path().to_path_buf(), IfInitialized::Fail)
            .await
            .unwrap();
        (core.head(), core.keys().clone(), core.iroh_secret().clone())
        // The core drops here. This closes its store before the copies.
    };
    for dir in &dirs[1..] {
        copy_state_dir(dirs[0].path(), dir.path());
    }

    let network = TestNetwork::new();
    let mut nodes = Vec::with_capacity(n);
    for (i, dir) in dirs.into_iter().enumerate() {
        let secret = match i {
            1 => listed.clone(),
            _ => SecretKey::generate(),
        };
        let limit = (i == 0).then_some(a_limit).flatten();
        nodes.push(Node::start(dir, &network, secret, limit).await);
    }
    (nodes, genesis, keys)
}

#[tokio::test]
async fn a_behind_node_pulls_over_iroh() {
    let (a, b, genesis, keys) = cluster_pair(None).await;
    a.handle
        .insert(run_of(&keys, genesis, "a", 3))
        .await
        .unwrap();

    let conn = b.connect(&a).await;
    let pulled = b.pull_over(&conn).await.unwrap();

    let head = a.handle.head().await.unwrap();
    assert_eq!(pulled, PullOutcome::Synced { head, ingested: 3 });
    assert_eq!(b.handle.head().await.unwrap(), head);
}

/// One connection, many sessions. Each pull has its own stream, and the
/// server serves the streams in sequence. The connection stays open after
/// all sessions end.
#[tokio::test]
async fn one_connection_serves_pull_after_pull() {
    let (a, b, genesis, keys) = cluster_pair(None).await;
    let conn = b.connect(&a).await;

    a.handle
        .insert(run_of(&keys, genesis, "a", 2))
        .await
        .unwrap();
    let first = b.pull_over(&conn).await.unwrap();
    let second = b.pull_over(&conn).await.unwrap();

    let head = a.handle.head().await.unwrap();
    assert_eq!(first, PullOutcome::Synced { head, ingested: 2 });
    assert_eq!(second, PullOutcome::AlreadyCurrent);

    a.handle
        .insert(run_of(&keys, head, "more", 1))
        .await
        .unwrap();
    let third = b.pull_over(&conn).await.unwrap();
    assert_eq!(
        third,
        PullOutcome::Synced {
            head: a.handle.head().await.unwrap(),
            ingested: 1
        }
    );
}

#[tokio::test]
async fn peer_connections_counts_the_peers_being_served() {
    let (a, b, _genesis, _keys) = cluster_pair(None).await;
    assert_eq!(a.handle.peer_connections().await.unwrap(), 0);

    let conn = b.connect(&a).await;
    a.wait_for_peers(1).await;

    drop(conn);
    a.wait_for_peers(0).await;
}

#[tokio::test]
async fn a_node_without_an_endpoint_has_no_peers() {
    let dir = TempDir::new().unwrap();
    let core = Core::create_in_state_dir(dir.path().to_path_buf(), IfInitialized::Fail)
        .await
        .unwrap();
    let listener = UnixListener::bind(dir.path().join("s.sock")).unwrap();
    let (handle, _join) = Server::new(core, listener).unwrap().run().await;

    assert_eq!(handle.peer_connections().await.unwrap(), 0);
}

/// Above the maximum, the server refuses the handshake. The dialler never
/// gets a connection on which to open streams.
#[tokio::test]
async fn connections_over_the_limit_are_refused() {
    let (a, b, _genesis, _keys) = cluster_pair(Some(1)).await;

    let _held = b.connect(&a).await;
    a.wait_for_peers(1).await;

    let refused = timeout(GRACE, b.endpoint.connect(a.endpoint.id(), sync::ALPN))
        .await
        .expect("a refusal should come back promptly");
    assert!(refused.is_err(), "second connection should be refused");
}

/// A shutdown with a peer in the middle of a connection still completes, and
/// closes the endpoint.
#[tokio::test]
async fn shutdown_completes_with_a_live_peer_connection() {
    let (a, b, _genesis, _keys) = cluster_pair(None).await;
    let conn = b.connect(&a).await;
    a.wait_for_peers(1).await;

    // Open a stream and send nothing. The server side stays in the session
    // and waits for our first frame.
    let _idle = conn.open_bi().await.unwrap();

    timeout(GRACE, a.handle.shutdown())
        .await
        .expect("shutdown should not hang on a live peer")
        .unwrap();
    timeout(GRACE, a.join).await.unwrap().unwrap();
    assert!(a.endpoint.is_closed());

    // The peer finds that the connection is closed, and does not hang.
    assert!(timeout(GRACE, conn.closed()).await.is_ok());
}

#[tokio::test]
async fn dropping_the_last_handle_closes_the_endpoint() {
    let (a, _b, _genesis, _keys) = cluster_pair(None).await;
    let Node {
        handle,
        join,
        endpoint,
        _dir,
    } = a;

    drop(handle);
    timeout(GRACE, join)
        .await
        .expect("mainloop should exit once every handle is gone")
        .unwrap();
    assert!(endpoint.is_closed());
}

/// The server does not serve a peer that the ledger does not list. The chain
/// of the cluster goes only to the nodes that the ledger names, not to all
/// nodes that ask for it.
#[tokio::test]
async fn an_unlisted_peer_cannot_pull() {
    let (mut nodes, genesis, keys) = cluster(3, None).await;
    let stranger = nodes.pop().unwrap();
    let a = nodes.swap_remove(0);
    a.handle
        .insert(run_of(&keys, genesis, "a", 3))
        .await
        .unwrap();

    assert!(
        stranger.try_pull(&a).await.is_none(),
        "an unlisted peer should not be served"
    );
    assert_eq!(
        stranger.handle.head().await.unwrap(),
        genesis,
        "the stranger learnt nothing"
    );
    // The server also does not keep refused connections open.
    a.wait_for_peers(0).await;
}

/// The same endpoint, when it is listed. The server refused the unlisted peer
/// because it was not a member, not because of how it asked.
#[tokio::test]
async fn a_peer_the_ledger_lists_is_served() {
    let (mut nodes, genesis, keys) = cluster(3, None).await;
    let stranger = nodes.pop().unwrap();
    let a = nodes.swap_remove(0);
    a.handle
        .insert(run_of(&keys, genesis, "a", 3))
        .await
        .unwrap();
    a.list(&keys, [(KeyId::from_bytes([1; 32]), stranger.addr())])
        .await;

    let head = a.handle.head().await.unwrap();
    assert_eq!(
        stranger.try_pull(&a).await,
        Some(PullOutcome::Synced { head, ingested: 4 })
    );
}

/// The server reads membership at each accept, not only once. If the ledger
/// stops listing a node, the server refuses the node when it connects again.
#[tokio::test]
async fn a_delisted_peer_is_refused_on_its_next_connection() {
    let (a, b, genesis, keys) = cluster_pair(None).await;
    a.handle
        .insert(run_of(&keys, genesis, "a", 2))
        .await
        .unwrap();
    let head = a.handle.head().await.unwrap();
    assert_eq!(
        b.try_pull(&a).await,
        Some(PullOutcome::Synced { head, ingested: 2 })
    );

    a.list(&keys, []).await;

    assert!(
        b.try_pull(&a).await.is_none(),
        "a delisted peer should not be served"
    );
    assert_eq!(
        b.handle.head().await.unwrap(),
        head,
        "b did not get the write that delisted it"
    );
}
