//! End-to-end tests of `lotusctl status`. They run the real CLI binary over a
//! real control socket, against a real daemon. The daemon runs alone, and also
//! with a peer that it keeps a connection to over an in-memory iroh network.

use std::{path::Path, process::Stdio, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey, endpoint::presets,
    test_utils::test_transport::TestNetwork,
};
use lotusd::{
    Core, IfInitialized, NodeKeys, Server, ServerHandle, peer_egress::PeerState,
    peer_ingress::Protocol,
};
use state::{CLUSTER_NODES_KEY, NODE_NAME_FIELD};
use tempfile::TempDir;
use tokio::{net::UnixListener, process::Command, task::JoinHandle, time::timeout};
use wire::{
    Envelope, EnvelopeDigest, KeyId, Msg,
    msg::{Namespace, NamespaceKey, SetNamespace, Value},
};

/// The time limit for a step, after which the step is hung. The limit is
/// large because it only bounds a test failure. It does not measure anything.
const GRACE: Duration = Duration::from_secs(20);

/// The output of `lotusctl --state-dir dir <args>`, and whether it succeeded.
async fn run(dir: &TempDir, args: &[&str]) -> (bool, String) {
    let out = timeout(
        GRACE,
        Command::new(env!("CARGO_BIN_EXE_lotusctl"))
            .arg("--state-dir")
            .arg(dir.path())
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the CLI binary is built alongside this test")
            .wait_with_output(),
    )
    .await
    .expect("the CLI did not exit")
    .expect("waiting on the CLI");

    (
        out.status.success(),
        String::from_utf8(out.stdout).expect("the CLI writes text"),
    )
}

/// The same, but the test fails on a non-zero exit.
async fn output(dir: &TempDir, args: &[&str]) -> String {
    let (ok, text) = run(dir, args).await;
    assert!(ok, "lotusctl {args:?} failed, printing {text}");
    text
}

/// Copies every regular file in `from` into `to`. This gives a second node
/// the same genesis without a join mechanism.
fn copy_state_dir(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

/// An endpoint only on `network`, dialled by id only.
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

/// A running node, on the socket that `lotusctl --state-dir dir` uses.
struct Node {
    dir: TempDir,
    handle: ServerHandle,
    _join: JoinHandle<()>,
    endpoint: Option<Endpoint>,
    /// The key that signs the envelopes that these tests write.
    keys: NodeKeys,
    id: KeyId,
    genesis: EnvelopeDigest,
}

impl Node {
    /// Starts a daemon over the cluster state in `dir`, on an endpoint on
    /// `network` if `network` is given.
    ///
    /// If `secret` is `None`, the node uses the endpoint that its own genesis
    /// names. Thus the ledgers of its peers already list it. A node serves
    /// only the peers that its ledger names. If the ledger named neither
    /// endpoint of a pair, the pair could never connect.
    /// The copied state dirs share that key, so a second node must supply
    /// its own key.
    async fn start(dir: TempDir, network: Option<&TestNetwork>, secret: Option<SecretKey>) -> Self {
        let core = Core::init_with_state_dir(dir.path().to_path_buf())
            .await
            .unwrap();
        let (id, genesis) = (core.key_id(), core.root());
        let keys = core.keys().clone();
        let listener = UnixListener::bind(dir.path().join("local.sock")).unwrap();
        let secret = secret.unwrap_or_else(|| core.iroh_secret().clone());
        let endpoint = match network {
            Some(network) => Some(endpoint(network, secret).await),
            None => None,
        };
        let server = Server::new(core, listener).unwrap();
        let server = match &endpoint {
            Some(endpoint) => server.with_endpoint(endpoint.clone()),
            None => server,
        };
        let (handle, join) = server.run().await;
        Node {
            dir,
            handle,
            _join: join,
            endpoint,
            keys,
            id,
            genesis,
        }
    }

    fn endpoint(&self) -> &Endpoint {
        self.endpoint.as_ref().expect("started with an endpoint")
    }

    /// Lists `entries` as this node's `cluster-nodes`.
    async fn list(&self, entries: impl IntoIterator<Item = (KeyId, EndpointAddr)>) {
        self.list_named(entries.into_iter().map(|(node, addr)| (node, addr, None)))
            .await;
    }

    /// Lists `entries` as this node's `cluster-nodes`, each under its given
    /// name, if it has one.
    async fn list_named(
        &self,
        entries: impl IntoIterator<Item = (KeyId, EndpointAddr, Option<&str>)>,
    ) {
        let prev = self.handle.head().await.unwrap();
        let value = Value::Map(
            entries
                .into_iter()
                .map(|(node, addr, name)| {
                    (
                        node.to_hex().as_ref().to_owned(),
                        Value::Map(
                            [("iroh".to_owned(), Value::try_from(&addr).unwrap())]
                                .into_iter()
                                .chain(name.map(|name| {
                                    (NODE_NAME_FIELD.to_owned(), Value::String(name.to_owned()))
                                }))
                                .collect(),
                        ),
                    )
                })
                .collect(),
        );
        let envelope = self
            .keys
            .sign(Envelope::new(Msg::SetNamespace(SetNamespace {
                prev,
                key: NamespaceKey::try_new(CLUSTER_NODES_KEY).unwrap(),
                namespace: Namespace { value },
            })))
            .unwrap();
        self.handle.insert([envelope]).await.unwrap();
    }

    /// Waits until each peer that this node keeps has sent its software
    /// version and has a route. The pull on connect gets the version, and
    /// path selection sets the route. Both complete after the connection.
    async fn wait_for_peer_software(&self) {
        timeout(GRACE, async {
            while !self.handle.peers().await.unwrap().iter().all(|peer| {
                matches!(
                    peer.state,
                    PeerState::Connected {
                        software: Some(_),
                        route: Some(_)
                    }
                )
            }) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("every peer to say what it runs");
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

/// A fresh single-node cluster.
async fn alone() -> Node {
    let dir = TempDir::new().unwrap();
    Core::create_in_state_dir(dir.path().to_path_buf(), IfInitialized::Fail)
        .await
        .unwrap();
    Node::start(dir, None, None).await
}

/// Two nodes of one cluster on one network. The first node keeps a
/// connection to the second.
async fn pair() -> (Node, Node) {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    {
        // The core is dropped here, which closes its store before the copy.
        Core::create_in_state_dir(dir_a.path().to_path_buf(), IfInitialized::Fail)
            .await
            .unwrap();
    }
    copy_state_dir(dir_a.path(), dir_b.path());

    let network = TestNetwork::new();
    let a = Node::start(dir_a, Some(&network), None).await;
    let b = Node::start(dir_b, Some(&network), Some(SecretKey::generate())).await;
    a.list([(
        KeyId::from_bytes([1; 32]),
        EndpointAddr::new(b.endpoint().id()),
    )])
    .await;
    b.wait_for_connections(1).await;
    a.wait_for_peer_software().await;
    (a, b)
}

fn hex(digest: EnvelopeDigest) -> String {
    digest.to_hex().as_ref().to_string()
}

#[tokio::test]
async fn status_names_the_node_and_the_chain_it_holds() {
    let node = alone().await;

    let text = output(&node.dir, &["status"]).await;

    assert!(
        text.contains(&format!("version    {}\n", lotusd::VERSION)),
        "got {text}"
    );
    assert!(
        text.contains(&format!("node id    {}\n", node.id.to_hex().as_ref())),
        "got {text}"
    );
    assert!(
        text.contains(&format!("root       {}\n", hex(node.genesis))),
        "got {text}"
    );
    assert!(
        text.contains(&format!("head       {}\n", hex(node.genesis))),
        "got {text}"
    );
}

#[tokio::test]
async fn status_says_when_the_node_serves_no_peers() {
    let node = alone().await;

    let text = output(&node.dir, &["status"]).await;

    assert!(
        text.contains("endpoint   none (not serving peers)\n"),
        "got {text}"
    );
    assert!(text.contains("inbound    0 connections\n"), "got {text}");
    assert!(text.contains("peers      0 kept\n"), "got {text}");
}

/// The node that dials lists its peer as connected. The dialled node counts
/// the connection as inbound and keeps no connections of its own.
#[tokio::test]
async fn status_shows_each_side_of_a_kept_connection() {
    let (a, b) = pair().await;

    let a_text = output(&a.dir, &["status"]).await;
    let b_text = output(&b.dir, &["status"]).await;

    assert!(
        a_text.contains(&format!("endpoint   {}\n", a.endpoint().id().to_z32())),
        "got {a_text}"
    );
    assert!(
        a_text.contains(&format!(
            "peers      1 kept\n\n\
             \x20 node id  {}\n\
             \x20 endpoint {}\n\
             \x20 state    connected\n\
             \x20 route    custom ",
            KeyId::from_bytes([1; 32]).to_hex().as_ref(),
            b.endpoint().id().to_z32(),
        )),
        "got {a_text}"
    );
    // The peer's stanza is at the end of the output, so this is the version
    // line of the peer, not of the node.
    assert!(
        a_text.ends_with(&format!("\n  version  {}\n", lotusd::VERSION)),
        "got {a_text}"
    );
    assert!(
        a_text.contains("inbound    0 connections\n"),
        "got {a_text}"
    );
    // The listing state depends on whether the publisher checked after the
    // fixture listed the nodes again. Thus the test checks only that a
    // listing line exists.
    assert!(a_text.contains("\nlisting    "), "got {a_text}");

    assert!(b_text.contains("inbound    1 connection\n"), "got {b_text}");
    assert!(b_text.contains("peers      0 kept\n"), "got {b_text}");
}

/// The output shows the name that the cluster listing gives a node, beside
/// the node. This applies to this node and to each peer.
#[tokio::test]
async fn status_shows_the_names_the_cluster_gives_its_nodes() {
    let (a, b) = pair().await;
    let peer = KeyId::from_bytes([1; 32]);
    a.list_named([
        (a.id, EndpointAddr::new(a.endpoint().id()), Some("alpha")),
        (peer, EndpointAddr::new(b.endpoint().id()), Some("bravo")),
    ])
    .await;

    let text = output(&a.dir, &["status"]).await;
    assert!(text.contains("\nname       alpha\n"), "got {text}");
    assert!(
        text.contains(&format!(
            "\n  node id  {}\n  name     bravo\n  endpoint {}\n",
            peer.to_hex().as_ref(),
            b.endpoint().id().to_z32(),
        )),
        "got {text}"
    );

    let json = output(&a.dir, &["--format", "json", "status"]).await;
    let json: serde_json::Value = serde_json::from_str(&json).expect("one JSON document");
    assert_eq!(json["name"], "alpha");
    assert_eq!(json["peers"][0]["name"], "bravo");
}

#[tokio::test]
async fn status_renders_json_when_asked() {
    let (a, b) = pair().await;

    let text = output(&a.dir, &["--format", "json", "status"]).await;
    let json: serde_json::Value = serde_json::from_str(&text).expect("one JSON document");

    assert_eq!(json["version"], lotusd::VERSION);
    assert_eq!(json["endpoint"]["id"], a.endpoint().id().to_z32());
    assert_eq!(json["inbound"], 0);
    assert!(json["published"].is_object(), "got {json}");
    assert_eq!(json["peers"].as_array().map(Vec::len), Some(1));
    assert_eq!(json["peers"][0]["endpoint"], b.endpoint().id().to_z32());
    let connected = &json["peers"][0]["state"]["connected"];
    assert_eq!(connected["version"], lotusd::VERSION, "got {json}");
    assert!(
        connected["route"]["custom"]["addr"].is_string(),
        "got {json}"
    );
}
