//! Tests of a node that keeps its own `cluster-nodes` entry the same as the
//! addresses at which its endpoint is reachable. The tests cover the writes
//! and refusals of `Core::advertise`, and the daemon that does these updates
//! automatically over a real endpoint.

use std::{collections::BTreeMap, time::Duration};

use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey, TransportAddr, endpoint::presets};
use lotusd::{Advertised, Core, IfInitialized, Server, ServerHandle, addr_publish::PublishState};
use state::{CLUSTER_NODES_KEY, MIN_ENVELOPE_WEIGHT_KEY};
use tempfile::TempDir;
use tokio::{net::UnixListener, task::JoinHandle, time::timeout};
use wire::{
    Envelope, EnvelopeDigest, Msg,
    msg::{Namespace, NamespaceKey, SetNamespace, SetNamespaceKey, Value},
    subkey::{Subkey, SubkeyPath},
};

/// The maximum time for a step before the test fails as hung. The value is
/// large because it only limits a test failure. It does not measure anything.
const GRACE: Duration = Duration::from_secs(10);

/// The time that a test gives the daemon to act on an input that it must
/// ignore. If the daemon does nothing in this time, the test concludes that
/// it ignored the input.
const SETTLE: Duration = Duration::from_millis(300);

async fn core() -> (TempDir, Core) {
    let dir = TempDir::new().unwrap();
    let core = Core::create_in_state_dir(dir.path().to_path_buf(), IfInitialized::Fail)
        .await
        .unwrap();
    (dir, core)
}

fn nodes_key() -> NamespaceKey {
    NamespaceKey::try_new(CLUSTER_NODES_KEY).unwrap()
}

/// An address for the endpoint of this node, with one transport.
fn with_transport(core: &Core, port: u16) -> EndpointAddr {
    with_transports(core, [port])
}

/// An address for the endpoint of this node, with one IP transport for each
/// port.
fn with_transports(core: &Core, ports: impl IntoIterator<Item = u16>) -> EndpointAddr {
    EndpointAddr::from_parts(
        core.iroh_secret().public(),
        ports
            .into_iter()
            .map(|port| TransportAddr::Ip(([10, 0, 0, 1], port).into())),
    )
}

/// An address for the endpoint of this node, with one relay for each number.
/// A relay entry is longer than an IP address entry. Thus a larger change is
/// written entry by entry, and not as one array.
fn with_relays(core: &Core, relays: impl IntoIterator<Item = u16>) -> EndpointAddr {
    EndpointAddr::from_parts(
        core.iroh_secret().public(),
        relays.into_iter().map(|relay| {
            TransportAddr::Relay(
                format!("https://relay-{relay:02}.example./")
                    .parse()
                    .unwrap(),
            )
        }),
    )
}

/// Returns the envelopes that the chain added after `head`, oldest first.
fn written_since(core: &Core, head: EnvelopeDigest) -> Vec<Envelope> {
    core.canonical_chain(None, None)
        .unwrap()
        .into_iter()
        .skip_while(|(digest, _)| *digest != head)
        .skip(1)
        .map(|(_, entry)| entry.envelope)
        .collect()
}

/// Returns the path that each envelope writes, in human-readable form.
fn written_paths(envelopes: &[Envelope]) -> Vec<String> {
    envelopes
        .iter()
        .map(|envelope| match envelope.payload() {
            Msg::SetNamespaceKey(set) => set.path.to_string(),
            Msg::AmendNamespaceKey(amend) => amend
                .path
                .as_ref()
                .expect("a listing amend names a path")
                .to_string(),
            other => panic!("unexpected message {other:?}"),
        })
        .collect()
}

/// Returns the size of a sequence of envelopes when stored and gossiped.
fn written_bytes(envelopes: &[Envelope]) -> usize {
    envelopes
        .iter()
        .map(|envelope| wire::encode(envelope).unwrap().len())
        .sum()
}

/// Returns the path of the transport array of this node, in human-readable
/// form.
fn addrs_path(core: &Core) -> String {
    format!("{}.iroh.addrs", core.key_id().to_hex().as_ref())
}

/// Returns the `iroh` address of this node in the ledger, if the ledger lists
/// the node.
fn listed(core: &Core) -> Option<EndpointAddr> {
    core.peer_addresses().unwrap().get(&core.key_id()).cloned()
}

/// Returns the whole `cluster-nodes` entry of this node.
fn own_entry(core: &Core) -> Option<Value> {
    let path = SubkeyPath::try_new(vec![Subkey::Key(
        core.key_id().to_hex().as_ref().to_owned(),
    )])
    .unwrap();
    core.read(&nodes_key(), Some(&path)).unwrap().1
}

#[tokio::test]
async fn an_address_the_ledger_already_lists_is_not_rewritten() {
    let (_dir, mut core) = core().await;
    let head = core.head();
    let listed_now = listed(&core).unwrap();

    assert_eq!(core.advertise(&listed_now).unwrap(), Advertised::Unchanged);
    assert_eq!(core.head(), head, "no envelope must be written");
}

#[tokio::test]
async fn a_moved_address_is_written_as_one_envelope() {
    let (_dir, mut core) = core().await;
    let head = core.head();
    let moved = with_transport(&core, 1);

    let Advertised::Written(digest) = core.advertise(&moved).unwrap() else {
        panic!("expected a write");
    };

    assert_eq!(core.head(), digest);
    assert_ne!(head, digest);
    assert_eq!(listed(&core), Some(moved));
}

#[tokio::test]
async fn advertising_rewrites_only_the_iroh_field() {
    let (_dir, mut core) = core().await;
    let id = core.key_id().to_hex().as_ref().to_owned();
    let path = SubkeyPath::try_new(vec![Subkey::Key(id), Subkey::Key("label".to_owned())]).unwrap();
    core.sign_write(|prev| {
        Msg::SetNamespaceKey(SetNamespaceKey {
            prev,
            key: nodes_key(),
            path,
            value: Some(Value::String("rack 3".to_owned())),
        })
    })
    .unwrap();

    core.advertise(&with_transport(&core, 2)).unwrap();

    let Some(Value::Map(entry)) = own_entry(&core) else {
        panic!("the entry must still be a map");
    };
    assert_eq!(
        entry.get("label"),
        Some(&Value::String("rack 3".to_owned()))
    );
    assert_eq!(listed(&core), Some(with_transport(&core, 2)));
}

#[tokio::test]
async fn a_delisted_node_does_not_relist_itself() {
    let (_dir, mut core) = core().await;
    core.sign_write(|prev| {
        Msg::SetNamespace(SetNamespace {
            prev,
            key: nodes_key(),
            namespace: Namespace {
                value: Value::Map(BTreeMap::new()),
            },
        })
    })
    .unwrap();
    let head = core.head();

    assert_eq!(
        core.advertise(&with_transport(&core, 3)).unwrap(),
        Advertised::NotListed
    );
    assert_eq!(core.head(), head);
    assert_eq!(listed(&core), None);
}

#[tokio::test]
async fn a_listing_under_another_endpoint_is_left_alone() {
    let (_dir, mut core) = core().await;
    let other = SecretKey::generate().public();
    let id = core.key_id().to_hex().as_ref().to_owned();
    let path = SubkeyPath::try_new(vec![Subkey::Key(id), Subkey::Key("iroh".to_owned())]).unwrap();
    core.sign_write(|prev| {
        Msg::SetNamespaceKey(SetNamespaceKey {
            prev,
            key: nodes_key(),
            path,
            value: Some(Value::try_from(&EndpointAddr::new(other)).unwrap()),
        })
    })
    .unwrap();
    let head = core.head();

    assert_eq!(
        core.advertise(&with_transport(&core, 4)).unwrap(),
        Advertised::OtherEndpoint(other)
    );
    assert_eq!(core.head(), head);
    assert_eq!(listed(&core), Some(EndpointAddr::new(other)));
}

#[tokio::test]
async fn a_node_that_cannot_sign_alone_leaves_the_listing_stale() {
    let (_dir, mut core) = core().await;
    // The founding key has weight 2. A floor above 2 makes each write with
    // one signature insufficient. This includes the write that would lower
    // the floor again.
    core.sign_write(|prev| {
        Msg::SetNamespace(SetNamespace {
            prev,
            key: NamespaceKey::try_new(MIN_ENVELOPE_WEIGHT_KEY).unwrap(),
            namespace: Namespace {
                value: Value::Int(3),
            },
        })
    })
    .unwrap();
    let head = core.head();
    let stale = listed(&core).unwrap();

    let outcome = core.advertise(&with_transport(&core, 5)).unwrap();

    assert!(
        matches!(outcome, Advertised::CannotSign(_)),
        "got {outcome:?}"
    );
    assert_eq!(core.head(), head);
    assert_eq!(listed(&core), Some(stale));
}

/// A daemon on an endpoint bound to its own iroh key, on the loopback and LAN
/// addresses of this machine. Only in this setup does the endpoint report
/// transports that the genesis does not list yet.
struct Node {
    handle: ServerHandle,
    join: JoinHandle<()>,
    endpoint: Endpoint,
    id: wire::KeyId,
    /// The key with which the node signs the envelopes that these tests write.
    keys: lotusd::NodeKeys,
    _dir: TempDir,
}

impl Node {
    async fn start() -> Self {
        Self::advertising([]).await
    }

    /// Starts a node that adds `advertise` to its direct addresses.
    async fn advertising(advertise: impl IntoIterator<Item = std::net::SocketAddr>) -> Self {
        let (dir, core) = core().await;
        drop(core);
        let core = Core::init_with_state_dir(dir.path().to_path_buf())
            .await
            .unwrap();
        let id = core.key_id();
        let keys = core.keys().clone();
        // The name is short because a unix socket path must fit in SUN_LEN.
        let listener = UnixListener::bind(dir.path().join("s.sock")).unwrap();
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(core.iroh_secret().clone())
            .relay_mode(RelayMode::Disabled)
            .alpns(lotusd::peer_ingress::Protocol::alpns())
            .bind()
            .await
            .unwrap();
        let (handle, join) = Server::new(core, listener)
            .unwrap()
            .with_endpoint(endpoint.clone())
            .with_advertise_settle(Duration::from_millis(50))
            .with_advertise(advertise)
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

    /// Returns the address that the endpoint reports now.
    fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Waits until the endpoint reports at least one transport.
    async fn wait_for_transports(&self) -> EndpointAddr {
        timeout(GRACE, async {
            loop {
                let addr = self.addr();
                if !addr.addrs.is_empty() {
                    return addr;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a local endpoint reports its interface addresses")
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

    /// Replaces the `cluster-nodes` of this node with `entries`.
    async fn list(&self, entries: impl IntoIterator<Item = (wire::KeyId, EndpointAddr)>) {
        let prev = self.handle.head().await.unwrap();
        let envelope = Envelope::new(Msg::SetNamespace(SetNamespace {
            prev,
            key: nodes_key(),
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
        }));
        let envelope = self.keys.sign(envelope).unwrap();
        self.handle.insert([envelope]).await.unwrap();
    }

    async fn stop(self) {
        self.handle.shutdown().await.unwrap();
        self.join.await.unwrap();
        self.endpoint.close().await;
    }
}

#[tokio::test]
async fn a_daemon_publishes_the_address_its_endpoint_reports() {
    let node = Node::start().await;
    let addr = node.wait_for_transports().await;

    node.wait_listed(&addr).await;
    node.wait_state(PublishState::Published).await;

    node.stop().await;
}

#[tokio::test]
async fn an_advertised_address_is_listed_and_invited_with() {
    let forwarded: std::net::SocketAddr = "203.0.113.7:4433".parse().unwrap();
    let node = Node::advertising([forwarded]).await;
    let addr = node.wait_for_transports().await.with_ip_addr(forwarded);

    node.wait_listed(&addr).await;
    let invite = node
        .handle
        .create_invite(1, Duration::from_secs(60))
        .await
        .unwrap();
    assert!(invite.invite.endpoint.ip_addrs().any(|ip| *ip == forwarded));

    node.stop().await;
}

#[tokio::test]
async fn a_listing_rewritten_under_the_daemon_is_published_again() {
    let node = Node::start().await;
    let addr = node.wait_for_transports().await;
    node.wait_listed(&addr).await;

    node.list([(node.id, EndpointAddr::new(node.endpoint.id()))])
        .await;

    node.wait_listed(&addr).await;
    node.stop().await;
}

#[tokio::test]
async fn a_daemon_delisted_stays_delisted() {
    let node = Node::start().await;
    let addr = node.wait_for_transports().await;
    node.wait_listed(&addr).await;

    node.list([]).await;

    node.wait_state(PublishState::NotListed).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(node.listed().await, None);
    node.stop().await;
}

#[tokio::test]
async fn a_daemon_listed_under_another_endpoint_leaves_it() {
    let node = Node::start().await;
    let addr = node.wait_for_transports().await;
    node.wait_listed(&addr).await;
    let other = EndpointAddr::new(SecretKey::generate().public());

    node.list([(node.id, other.clone())]).await;

    node.wait_state(PublishState::OtherEndpoint(other.id)).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(node.listed().await, Some(other));
    node.stop().await;
}

#[tokio::test]
async fn a_daemon_without_an_endpoint_publishes_nothing() {
    let (dir, core) = core().await;
    let head = core.head();
    let listener = UnixListener::bind(dir.path().join("s.sock")).unwrap();
    let (handle, join) = Server::new(core, listener).unwrap().run().await;

    tokio::time::sleep(SETTLE).await;

    assert_eq!(handle.published().await.unwrap(), None);
    assert_eq!(handle.head().await.unwrap(), head);
    handle.shutdown().await.unwrap();
    join.await.unwrap();
}

#[tokio::test]
async fn a_transport_that_moved_is_written_over_where_it_stands() {
    let (_dir, mut core) = core().await;
    core.advertise(&with_transports(&core, 1000..1004)).unwrap();
    let head = core.head();
    let moved = with_transports(&core, [9999, 1001, 1002, 1003]);

    core.advertise(&moved).unwrap();

    // The entries are in transport order, so the lowest port is first.
    assert_eq!(
        written_paths(&written_since(&core, head)),
        [format!("{}[0]", addrs_path(&core))],
        "only the entry that moved is written, and never the endpoint id",
    );
    assert_eq!(listed(&core), Some(moved));
}

#[tokio::test]
async fn a_transport_gained_is_appended() {
    let (_dir, mut core) = core().await;
    core.advertise(&with_transports(&core, 1000..1003)).unwrap();
    let head = core.head();
    let gained = with_transports(&core, 1000..1004);

    core.advertise(&gained).unwrap();

    let written = written_since(&core, head);
    assert_eq!(written_paths(&written), [addrs_path(&core)]);
    assert!(
        matches!(written[0].payload(), Msg::AmendNamespaceKey(_)),
        "the array is amended, not restated: {:?}",
        written[0].payload(),
    );
    assert_eq!(listed(&core), Some(gained));
}

#[tokio::test]
async fn a_transport_lost_is_dropped_where_it_stood() {
    let (_dir, mut core) = core().await;
    core.advertise(&with_transports(&core, 1000..1004)).unwrap();
    let head = core.head();
    let lost = with_transports(&core, 1000..1003);

    core.advertise(&lost).unwrap();

    let written = written_since(&core, head);
    assert_eq!(
        written_paths(&written),
        [format!("{}[3]", addrs_path(&core))]
    );
    let Msg::SetNamespaceKey(set) = written[0].payload() else {
        panic!("expected the entry to be cleared");
    };
    assert_eq!(set.value, None);
    assert_eq!(listed(&core), Some(lost));
}

#[tokio::test]
async fn an_address_that_moved_wholesale_is_written_as_one_array() {
    let (_dir, mut core) = core().await;
    core.advertise(&with_transports(&core, 1000..1004)).unwrap();
    let head = core.head();
    let moved = with_transports(&core, 2000..2004);

    core.advertise(&moved).unwrap();

    // Four separate entry writes would need four envelopes. An envelope is
    // larger than the entries that it saves.
    let written = written_since(&core, head);
    assert_eq!(written_paths(&written), [addrs_path(&core)]);
    let Msg::SetNamespaceKey(set) = written[0].payload() else {
        panic!("expected the array to be written whole");
    };
    assert!(
        matches!(&set.value, Some(Value::Array(entries)) if entries.len() == 4),
        "got {:?}",
        set.value,
    );
    assert_eq!(listed(&core), Some(moved));
}

#[tokio::test]
async fn a_run_of_edits_is_written_gains_first_then_losses() {
    let (_dir, mut core) = core().await;
    core.advertise(&with_relays(&core, 0..10)).unwrap();
    let head = core.head();
    // One relay moves and a different relay is removed. Two edits are still
    // smaller than a new write of the eight relays that stay.
    let moved = with_relays(&core, (1..9).chain([99]));

    core.advertise(&moved).unwrap();

    let path = addrs_path(&core);
    assert_eq!(
        written_paths(&written_since(&core, head)),
        [format!("{path}[0]"), format!("{path}[9]")],
        "the highest index is dropped last, so no earlier edit shifts it",
    );
    assert_eq!(listed(&core), Some(moved));
}

/// Returns the cost to advertise the transports `to` over an entry of
/// `from`: the bytes of all envelopes that the advertise needs.
async fn cost_of_move(
    from: impl IntoIterator<Item = u16>,
    to: impl IntoIterator<Item = u16>,
) -> usize {
    let (_dir, mut core) = core().await;
    core.advertise(&with_transports(&core, from)).unwrap();
    let head = core.head();
    core.advertise(&with_transports(&core, to)).unwrap();
    written_bytes(&written_since(&core, head))
}

#[tokio::test]
async fn editing_one_transport_costs_less_than_writing_the_array() {
    let one = cost_of_move(1000..1004, [9999, 1001, 1002, 1003]).await;
    let all = cost_of_move(1000..1004, 2000..2004).await;

    assert!(
        one < all,
        "one transport moving must cost less than all four: {one} against {all}",
    );
}
