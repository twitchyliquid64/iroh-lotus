//! End-to-end tests of `lotusctl get` and the write commands. They run the
//! real CLI binary over a real control socket, against a real daemon. The
//! daemon runs alone, and also as a pair of nodes, so that a write on one node
//! is read back from the other.

use std::{collections::BTreeMap, path::Path, process::Stdio, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey, endpoint::presets,
    test_utils::test_transport::TestNetwork,
};
use lotus_sdk::rpc;
use lotusd::{Core, IfInitialized, NodeKeys, Server, ServerHandle, peer_ingress::Protocol};
use state::CLUSTER_NODES_KEY;
use tempfile::TempDir;
use tokio::{net::UnixListener, process::Command, task::JoinHandle, time::timeout};
use wire::{
    Envelope, EnvelopeDigest, KeyId, Msg,
    keys::{Ed25519PublicKey, Key, PublicKey},
    msg::{Namespace, NamespaceKey, SetNamespace, Value},
};

/// The time limit for a step, after which the step is hung. The limit is
/// large because it only bounds a test failure. It does not measure anything.
const GRACE: Duration = Duration::from_secs(20);

/// The output of `lotusctl --state-dir dir <args>`, and whether it succeeded.
async fn run(dir: &TempDir, args: &[&str]) -> (bool, String, String) {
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
        String::from_utf8(out.stderr).expect("the CLI writes text"),
    )
}

/// The same, but the test fails on a non-zero exit.
async fn output(dir: &TempDir, args: &[&str]) -> String {
    let (ok, text, err) = run(dir, args).await;
    assert!(ok, "lotusctl {args:?} failed, printing {text}{err}");
    text
}

/// The same, as one JSON document.
async fn json(dir: &TempDir, args: &[&str]) -> serde_json::Value {
    let text = output(dir, &[&["--format", "json"], args].concat()).await;
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("not one JSON document ({e}): {text}"))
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
        let genesis = core.root();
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
            genesis,
        }
    }

    fn endpoint(&self) -> &Endpoint {
        self.endpoint.as_ref().expect("started with an endpoint")
    }

    /// Lists `entries` as this node's `cluster-nodes`.
    async fn list(&self, entries: impl IntoIterator<Item = (KeyId, EndpointAddr)>) {
        let prev = self.handle.head().await.unwrap();
        let value = Value::Map(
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

    /// The value of `namespace` at `path`, read from the daemon directly, not
    /// through the CLI. Thus a test sees the type of the value, not the
    /// output format of `get`.
    async fn stored(&self, namespace: &str, path: Option<&str>) -> Option<Value> {
        self.handle
            .read(rpc::Read {
                key: NamespaceKey::try_new(namespace).unwrap(),
                path: path.map(|path| path.parse().unwrap()),
            })
            .await
            .unwrap()
            .value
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

    /// Waits until the head of this node is `head`.
    async fn wait_for_head(&self, head: &str) {
        timeout(GRACE, async {
            while hex(self.handle.head().await.unwrap()) != head {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for head {head}"));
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

/// Two nodes of one cluster on one network. Each node keeps a connection to
/// the other, so a head change on one node reaches both.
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
    a.list([
        (
            KeyId::from_bytes([1; 32]),
            EndpointAddr::new(a.endpoint().id()),
        ),
        (
            KeyId::from_bytes([2; 32]),
            EndpointAddr::new(b.endpoint().id()),
        ),
    ])
    .await;
    b.wait_for_connections(1).await;
    // B pulls the listing over that connection, then dials A.
    a.wait_for_connections(1).await;
    (a, b)
}

fn hex(digest: EnvelopeDigest) -> String {
    digest.to_hex().as_ref().to_string()
}

/// A digest as `--format json` writes it.
fn json_digest(digest: EnvelopeDigest) -> serde_json::Value {
    serde_json::to_value(digest).unwrap()
}

/// The digest `field` of a JSON document, in hex.
fn digest_in(json: &serde_json::Value, field: &str) -> String {
    hex(serde_json::from_value(json[field].clone())
        .unwrap_or_else(|e| panic!("{field} is not a digest ({e}): {json}")))
}

#[tokio::test]
async fn reading_what_is_not_set_says_so() {
    let node = alone().await;

    let text = output(&node.dir, &["get", "cfg"]).await;

    assert_eq!(
        text,
        format!("head   {}\nvalue  — (not set)\n", hex(node.genesis))
    );

    let json = json(&node.dir, &["get", "cfg"]).await;
    assert_eq!(json["head"], json_digest(node.genesis));
    assert_eq!(json["value"], serde_json::Value::Null);
}

/// The global options are global. They parse after the subcommand and its
/// arguments, not only before it, and they apply from that position.
#[tokio::test]
async fn the_global_options_may_trail_the_subcommand() {
    let node = alone().await;
    json(&node.dir, &["set", "cfg", r#"{"port": 80}"#]).await;

    // Only --state-dir points these commands at the node. Thus, if the
    // command reaches the daemon, the CLI read the option from the end.
    let text = output(
        &node.dir,
        &["get", "cfg", "port", "--format", "json", "--color", "never"],
    )
    .await;
    let read: serde_json::Value =
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("not JSON ({e}): {text}"));
    assert_eq!(read["value"], 80);

    // If an option is in both positions, the one after the subcommand wins.
    // Clap propagates a global from the deepest level that names it.
    let text = output(
        &node.dir,
        &["--format", "json", "get", "cfg", "--format", "text"],
    )
    .await;
    assert!(
        text.starts_with("head   "),
        "expected text output, got {text}"
    );
}

/// `list` names each namespace in the ledger, at the head where it was read,
/// with the shape of the value of each namespace.
#[tokio::test]
async fn list_names_every_namespace_and_its_shape() {
    let node = alone().await;
    json(&node.dir, &["set", "cfg", r#"{"port": 80}"#]).await;
    json(&node.dir, &["set", "hosts", r#"["a.example"]"#]).await;
    let written = json(&node.dir, &["set", "region", "\"eu\""]).await;
    let head = digest_in(&written, "head");

    let listed = json(&node.dir, &["list"]).await;
    assert_eq!(digest_in(&listed, "head"), head);
    assert_eq!(
        listed["namespaces"],
        serde_json::json!([
            // The reserved namespaces that the genesis installs are listed
            // in key order, as all other namespaces are.
            {"key": "_lotus_min_envelope_signatures", "shape": "leaf"},
            {"key": "_lotus_nodes", "shape": "map"},
            {"key": "_lotus_trusted_keys", "shape": "map"},
            {"key": "cfg", "shape": "map"},
            {"key": "hosts", "shape": "array"},
            {"key": "region", "shape": "leaf"},
        ])
    );

    let text = output(&node.dir, &["list"]).await;
    assert_eq!(
        text,
        format!(
            "head  {head}\n\
             _lotus_min_envelope_signatures  leaf\n\
             _lotus_nodes                    map\n\
             _lotus_trusted_keys             map\n\
             cfg                             map\n\
             hosts                           array\n\
             region                          leaf\n"
        )
    );
}

/// `len` reports the size of the value at a path, and `keys` names its
/// entries. Each reports the head where it read the value.
#[tokio::test]
async fn len_and_keys_report_a_container_without_its_values() {
    let node = alone().await;
    let written = json(
        &node.dir,
        &["set", "cfg", r#"{"servers": ["a.example", "b.example"]}"#],
    )
    .await;
    let head = digest_in(&written, "head");

    let counted = json(&node.dir, &["len", "cfg", "servers"]).await;
    assert_eq!(digest_in(&counted, "head"), head);
    assert_eq!(counted["shape"], "array");
    assert_eq!(counted["len"], 2);

    let listed = json(&node.dir, &["keys", "cfg"]).await;
    assert_eq!(digest_in(&listed, "head"), head);
    assert_eq!(listed["keys"], serde_json::json!(["servers"]));

    // The keys of an array are the indices from 0 to its length minus one.
    let listed = json(&node.dir, &["keys", "cfg", "servers"]).await;
    assert_eq!(listed["keys"], serde_json::json!(["0", "1"]));

    assert_eq!(
        output(&node.dir, &["len", "cfg", "servers"]).await,
        format!("head   {head}\nshape  array\nlen    2\n")
    );
    assert_eq!(
        output(&node.dir, &["keys", "cfg", "servers"]).await,
        format!("head  {head}\n0\n1\n")
    );
}

/// A leaf has no entries and no keys. For a path with no value, the output
/// says so, and does not report an empty container.
#[tokio::test]
async fn len_and_keys_tell_a_leaf_and_a_missing_path_apart() {
    let node = alone().await;
    let written = json(&node.dir, &["set", "cfg", r#"{"port": 80}"#]).await;
    let head = digest_in(&written, "head");

    let counted = json(&node.dir, &["len", "cfg", "port"]).await;
    assert_eq!(counted["shape"], "leaf");
    assert_eq!(counted["len"], serde_json::Value::Null);
    assert_eq!(
        output(&node.dir, &["keys", "cfg", "port"]).await,
        format!("head  {head}\n— (a leaf has no keys)\n")
    );

    let counted = json(&node.dir, &["len", "cfg", "nope"]).await;
    assert_eq!(counted["shape"], serde_json::Value::Null);
    assert_eq!(counted["len"], serde_json::Value::Null);
    assert_eq!(
        output(&node.dir, &["len", "cfg", "nope"]).await,
        format!("head   {head}\nshape  — (not set)\n")
    );
    assert_eq!(
        json(&node.dir, &["keys", "missing"]).await["keys"],
        serde_json::Value::Null
    );
}

/// A deleted namespace is removed from the listing.
#[tokio::test]
async fn list_drops_a_deleted_namespace() {
    let node = alone().await;
    json(&node.dir, &["set", "cfg", "7"]).await;
    let keys = |listed: &serde_json::Value| -> Vec<String> {
        listed["namespaces"]
            .as_array()
            .expect("an array of namespaces")
            .iter()
            .map(|entry| entry["key"].as_str().expect("a key").to_owned())
            .collect()
    };
    assert!(keys(&json(&node.dir, &["list"]).await).contains(&"cfg".to_owned()));

    json(&node.dir, &["unset", "cfg"]).await;
    assert!(!keys(&json(&node.dir, &["list"]).await).contains(&"cfg".to_owned()));
}

/// A namespace that is written whole reads back whole, and by path.
#[tokio::test]
async fn a_namespace_written_by_set_reads_back() {
    let node = alone().await;

    let written = json(
        &node.dir,
        &[
            "set",
            "cfg",
            r#"{"servers": [{"host": "a.example", "port": 80}], "on": true}"#,
        ],
    )
    .await;
    assert_eq!(written["outcome"], "extended");
    let head = digest_in(&written, "head");
    assert_eq!(digest_in(&written, "envelope"), head);
    assert_ne!(head, hex(node.genesis));

    let read = json(&node.dir, &["get", "cfg"]).await;
    assert_eq!(digest_in(&read, "head"), head);
    assert_eq!(
        read["value"],
        serde_json::json!({"servers": [{"host": "a.example", "port": 80}], "on": true})
    );

    let text = output(&node.dir, &["get", "cfg", "servers[0].host"]).await;
    assert_eq!(text, format!("head   {head}\nvalue  \"a.example\"\n"));

    let text = output(&node.dir, &["get", "cfg", "servers[0].port"]).await;
    assert_eq!(text, format!("head   {head}\nvalue  80\n"));
}

/// A write at a path replaces only that value.
#[tokio::test]
async fn set_at_a_path_replaces_one_value() {
    let node = alone().await;
    json(&node.dir, &["set", "cfg", r#"{"host": "a", "port": 80}"#]).await;

    let text = output(&node.dir, &["set", "cfg", "port", "443"]).await;
    assert!(text.contains("outcome   extended\n"), "got {text}");

    let read = json(&node.dir, &["get", "cfg"]).await;
    assert_eq!(read["value"], serde_json::json!({"host": "a", "port": 443}));
}

/// The value is JSON only. A string must be quoted. A bare word is refused;
/// the CLI does not guess.
#[tokio::test]
async fn a_value_is_always_json() {
    let node = alone().await;

    json(&node.dir, &["set", "cfg", "\"hello\""]).await;
    assert_eq!(json(&node.dir, &["get", "cfg"]).await["value"], "hello");

    json(&node.dir, &["set", "cfg", "\"7\""]).await;
    assert_eq!(json(&node.dir, &["get", "cfg"]).await["value"], "7");

    json(&node.dir, &["set", "cfg", "7"]).await;
    assert_eq!(json(&node.dir, &["get", "cfg"]).await["value"], 7);

    let (ok, _out, err) = run(&node.dir, &["set", "cfg", "hello"]).await;
    assert!(!ok, "a bare word should be refused");
    assert!(err.contains("is not JSON"), "got {err}");
    assert_eq!(json(&node.dir, &["get", "cfg"]).await["value"], 7);
}

/// The tagged form writes and reads every value type by name.
#[tokio::test]
async fn the_tagged_form_round_trips() {
    let node = alone().await;

    json(
        &node.dir,
        &[
            "set",
            "cfg",
            "--tagged",
            r#"{"type": "array", "value": [{"type": "int", "value": 1}]}"#,
        ],
    )
    .await;

    let read = json(&node.dir, &["get", "cfg", "--tagged"]).await;
    assert_eq!(
        read["value"],
        serde_json::json!({"type": "array", "value": [{"type": "int", "value": 1}]})
    );
    let read = json(&node.dir, &["get", "cfg"]).await;
    assert_eq!(read["value"], serde_json::json!([1]));
}

/// Plain JSON has no form for a trusted key. A trusted key is written in the
/// tagged form, and the ledger stores it as a key, not as a map with the
/// same fields.
#[tokio::test]
async fn the_tagged_form_writes_a_key() {
    let node = alone().await;
    let key = Key::new(
        PublicKey::Ed25519(Ed25519PublicKey::from_bytes([0xab; 32])),
        7,
    )
    .with_metadata(BTreeMap::from([(
        "operator".to_string(),
        "alice".to_string(),
    )]));
    let tagged = serde_json::json!({
        "type": "key",
        "value": {
            "public_key": {"type": "ed25519", "value": "ab".repeat(32)},
            "weight": 7,
            "metadata": {"operator": "alice"},
        },
    });

    json(&node.dir, &["set", "cfg", "--tagged", &tagged.to_string()]).await;

    assert_eq!(node.stored("cfg", None).await, Some(Value::Key(key)));
    assert_eq!(
        json(&node.dir, &["get", "cfg", "--tagged"]).await["value"],
        tagged
    );
}

/// If the output of `get --tagged` is given to `set --tagged`, it writes the
/// same value. The test copies a namespace that contains every value type,
/// and the schema for it, exactly to a new name. The copy must conform to
/// the copied schema.
#[tokio::test]
async fn what_the_tagged_form_reads_writes_back_exactly() {
    let node = alone().await;
    let key = |byte: u8| {
        serde_json::json!({
            "type": "key",
            "value": {
                "public_key": {"type": "ed25519", "value": format!("{byte:02x}").repeat(32)},
                "weight": 3,
                "metadata": {"operator": "alice"},
            },
        })
    };
    let original = serde_json::json!({"type": "map", "value": {
        "admin": key(0xab),
        "servers": {"type": "array", "value": [
            {"type": "map", "value": {
                "host": {"type": "string", "value": "a.example"},
                "port": {"type": "int", "value": 443},
            }},
            {"type": "map", "value": {
                "host": {"type": "string", "value": "ünïcode"},
            }},
        ]},
        "offset": {"type": "int", "value": i64::MIN},
        "on": {"type": "bool", "value": false},
        "tags": {"type": "map", "value": {}},
        "empty": {"type": "array", "value": []},
        "blank": {"type": "string", "value": ""},
    }});
    let schema = r#"{
        "type": "struct",
        "description": "a namespace of every type",
        "fields": {
            "admin": {"type": "key"},
            "servers": {"type": "array", "items": {
                "type": "struct",
                "fields": {
                    "host": {"type": "string", "min_len": 1},
                    "port": {"type": "int", "min": 1, "max": 65535}
                },
                "required": ["host"]
            }},
            "offset": {"type": "int"},
            "on": {"type": "bool"},
            "tags": {"type": "map", "values": {"type": "string"}},
            "empty": {"type": "array"},
            "blank": {"type": "string", "max_len": 0}
        },
        "required": ["admin", "servers"]
    }"#;
    json(
        &node.dir,
        &["set", "cfg", "--tagged", &original.to_string()],
    )
    .await;
    json(
        &node.dir,
        &["set", "_lotus_schema", &format!(r#"{{"cfg": {schema}}}"#)],
    )
    .await;

    let dumped_schema = json(&node.dir, &["get", "_lotus_schema", "cfg", "--tagged"]).await;
    let dumped = json(&node.dir, &["get", "cfg", "--tagged"]).await;
    assert_eq!(dumped["value"], original);

    json(
        &node.dir,
        &[
            "set",
            "_lotus_schema",
            "copy",
            "--tagged",
            &dumped_schema["value"].to_string(),
        ],
    )
    .await;
    json(
        &node.dir,
        &["set", "copy", "--tagged", &dumped["value"].to_string()],
    )
    .await;

    let copied_schema = node.stored("_lotus_schema", Some("copy")).await;
    assert!(copied_schema.is_some());
    assert_eq!(
        copied_schema,
        node.stored("_lotus_schema", Some("cfg")).await
    );
    assert_eq!(
        node.stored("copy", None).await,
        node.stored("cfg", None).await
    );
    assert_eq!(
        json(&node.dir, &["get", "copy", "--tagged"]).await["value"],
        original
    );

    let (ok, _, err) = run(&node.dir, &["set", "copy", "on", "1"]).await;
    assert!(!ok, "the copied schema should refuse an int for `on`");
    assert!(err.contains("schema"), "got {err}");
}

/// An Ed25519 key of `byte` repeated, and its text form in the CLI.
fn ed25519(byte: u8) -> (PublicKey, String) {
    let key = PublicKey::Ed25519(Ed25519PublicKey::from_bytes([byte; 32]));
    let text = key.to_string();
    (key, text)
}

/// `set-key` writes a key in its printed form, without tagged JSON.
#[tokio::test]
async fn set_key_writes_a_key() {
    let node = alone().await;
    let (public_key, text) = ed25519(0xab);
    json(&node.dir, &["set", "cfg", "{}"]).await;

    let written = json(
        &node.dir,
        &[
            "set-key",
            "cfg",
            "signer",
            &text,
            "--weight",
            "7",
            "--meta",
            "operator=alice",
            "--meta",
            "note=a=b",
        ],
    )
    .await;
    assert_eq!(written["outcome"], "extended");

    let key = Key::new(public_key, 7).with_metadata(BTreeMap::from([
        ("operator".to_string(), "alice".to_string()),
        ("note".to_string(), "a=b".to_string()),
    ]));
    assert_eq!(
        node.stored("cfg", Some("signer")).await,
        Some(Value::Key(key))
    );
}

/// A key that does not parse is refused before anything is sent.
#[tokio::test]
async fn set_key_refuses_what_is_not_a_key() {
    let node = alone().await;

    for bad in [
        "ab".repeat(32),
        "ed25519:abab".to_string(),
        format!("rsa:{}", "ab".repeat(32)),
    ] {
        let (ok, _out, err) = run(&node.dir, &["set-key", "cfg", &bad, "--weight", "1"]).await;
        assert!(!ok, "`{bad}` should be refused");
        assert!(err.contains("is not a public key"), "got {err}");
    }
    assert_eq!(node.stored("cfg", None).await, None);
    assert_eq!(node.handle.head().await.unwrap(), node.genesis);
}

/// A value that the ledger cannot store is refused before anything is sent.
#[tokio::test]
async fn a_value_the_ledger_cannot_hold_is_refused() {
    let node = alone().await;

    for bad in ["null", "1.5", "[null]", r#"{"a": 1e30}"#] {
        let (ok, _out, err) = run(&node.dir, &["set", "cfg", bad]).await;
        assert!(!ok, "`{bad}` should be refused");
        assert!(err.contains("Error"), "got {err}");
    }
    assert_eq!(
        json(&node.dir, &["get", "cfg"]).await["value"],
        serde_json::Value::Null
    );
}

/// A write that the chain refuses is reported, and the head does not change.
#[tokio::test]
async fn a_write_the_chain_refuses_fails() {
    let node = alone().await;

    let (ok, _out, err) = run(&node.dir, &["set", "cfg", "port", "443"]).await;
    assert!(!ok);
    assert!(err.contains("Rejected"), "got {err}");

    let read = json(&node.dir, &["get", "cfg"]).await;
    assert_eq!(read["head"], json_digest(node.genesis));
}

/// A write on one node is announced to its peer. The peer pulls it and reads
/// it back at the same head.
#[tokio::test]
async fn a_write_on_one_node_is_read_from_its_peer() {
    let (a, b) = pair().await;

    let written = json(&a.dir, &["set", "cfg", r#"{"host": "a.example"}"#]).await;
    let head = digest_in(&written, "head");
    b.wait_for_head(&head).await;

    let read = json(&b.dir, &["get", "cfg", "host"]).await;
    assert_eq!(digest_in(&read, "head"), head);
    assert_eq!(read["value"], "a.example");

    // The same in the other direction, onto the head that both nodes now share.
    let written = json(&b.dir, &["set", "cfg", "host", "\"b.example\""]).await;
    let head = digest_in(&written, "head");
    a.wait_for_head(&head).await;

    let read = json(&a.dir, &["get", "cfg"]).await;
    assert_eq!(read["value"], serde_json::json!({"host": "b.example"}));
}

/// `append` appends, `increment` adds within bounds, and `unset` removes a
/// value or the whole namespace.
#[tokio::test]
async fn append_increment_and_unset_edit_in_place() {
    let node = alone().await;
    let value = async |path: &[&str]| {
        json(&node.dir, &[&["get", "cfg"], path].concat()).await["value"].clone()
    };

    json(&node.dir, &["set", "cfg", r#"{"n": 1, "tags": []}"#]).await;

    let text = output(&node.dir, &["append", "cfg", "tags", "\"a\""]).await;
    assert!(text.contains("outcome   extended\n"), "got {text}");
    json(&node.dir, &["append", "cfg", "tags", "2"]).await;
    assert_eq!(value(&["tags"]).await, serde_json::json!(["a", 2]));

    json(&node.dir, &["increment", "cfg", "n", "5"]).await;
    assert_eq!(value(&["n"]).await, 6);
    json(&node.dir, &["increment", "cfg", "n", "-10", "--min", "0"]).await;
    assert_eq!(value(&["n"]).await, 0);
    json(&node.dir, &["increment", "cfg", "n", "9", "--max", "3"]).await;
    assert_eq!(value(&["n"]).await, 3);

    json(&node.dir, &["unset", "cfg", "tags[0]"]).await;
    assert_eq!(value(&[]).await, serde_json::json!({"n": 3, "tags": [2]}));

    let written = json(&node.dir, &["unset", "cfg"]).await;
    assert_eq!(written["outcome"], "extended");
    let read = json(&node.dir, &["get", "cfg"]).await;
    assert_eq!(read["head"], written["head"]);
    assert_eq!(read["value"], serde_json::Value::Null);
}

/// An edit that the ledger cannot apply is reported as rejected.
#[tokio::test]
async fn an_edit_the_chain_refuses_fails() {
    let node = alone().await;
    json(&node.dir, &["set", "cfg", r#"{"n": 1}"#]).await;

    for args in [
        &["append", "cfg", "n", "1"][..],
        &["increment", "cfg", "missing", "1"],
        &["unset", "cfg", "missing"],
        &["unset", "gone"],
    ] {
        let (ok, _out, err) = run(&node.dir, args).await;
        assert!(!ok, "{args:?} should be refused");
        assert!(err.contains("Rejected"), "{args:?} got {err}");
    }
    assert_eq!(
        json(&node.dir, &["get", "cfg"]).await["value"],
        serde_json::json!({"n": 1})
    );
}

/// The value is always the last argument. Thus one argument writes the whole
/// namespace, and with two arguments the first is a path.
#[tokio::test]
async fn a_write_names_its_path_before_its_value() {
    let node = alone().await;

    json(&node.dir, &["set", "cfg", r#"{"port": 80}"#]).await;
    assert_eq!(
        json(&node.dir, &["get", "cfg"]).await["value"],
        serde_json::json!({"port": 80})
    );

    json(&node.dir, &["set", "cfg", "port", "443"]).await;
    assert_eq!(json(&node.dir, &["get", "cfg", "port"]).await["value"], 443);

    // A path that is not valid is refused. It is not read as a value.
    let (ok, _out, err) = run(&node.dir, &["set", "cfg", "port[", "443"]).await;
    assert!(!ok, "an unparseable path should be refused");
    assert!(err.contains("is not a path"), "got {err}");
}

/// `delete` removes the entries that meet every condition. `PATH=VALUE`
/// matches a field of an entry, and `=VALUE` matches the entry itself.
#[tokio::test]
async fn delete_removes_the_entries_that_match() {
    let node = alone().await;
    json(
        &node.dir,
        &[
            "set",
            "cfg",
            r#"{"nodes": [{"id": "web-1", "on": true}, {"id": "web-2", "on": true}], "xs": [1, 7, 3]}"#,
        ],
    )
    .await;

    json(
        &node.dir,
        &["delete", "cfg", "nodes", "--where", r#"id="web-1""#],
    )
    .await;
    assert_eq!(
        json(&node.dir, &["get", "cfg", "nodes"]).await["value"],
        serde_json::json!([{"id": "web-2", "on": true}])
    );

    json(&node.dir, &["delete", "cfg", "xs", "--where", "=7"]).await;
    assert_eq!(
        json(&node.dir, &["get", "cfg", "xs"]).await["value"],
        serde_json::json!([1, 3])
    );

    // Every condition must hold. A delete that matches nothing is still
    // written to the chain.
    let written = json(
        &node.dir,
        &[
            "delete",
            "cfg",
            "nodes",
            "--where",
            r#"id="web-2""#,
            "--where",
            "on=false",
        ],
    )
    .await;
    assert_eq!(written["outcome"], "extended");
    assert_eq!(
        json(&node.dir, &["get", "cfg", "nodes"]).await["value"],
        serde_json::json!([{"id": "web-2", "on": true}])
    );

    // A condition that is not [PATH]=VALUE is refused before anything is
    // sent. Clap refuses a delete with no condition.
    let (ok, _out, err) = run(&node.dir, &["delete", "cfg", "nodes", "--where", "id"]).await;
    assert!(!ok);
    assert!(err.contains("is not [PATH]=VALUE"), "got {err}");
    let (ok, _out, _err) = run(&node.dir, &["delete", "cfg", "nodes"]).await;
    assert!(!ok, "a delete with no --where should be refused");
}
