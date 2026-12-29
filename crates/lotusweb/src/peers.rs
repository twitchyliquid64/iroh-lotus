//! The peers page. It shows the identity of this node on the network, and its
//! connection to each other node that the cluster lists. It shows the same
//! data that `lotusctl status` prints.
//!
//! Each peer, and the listing of this node, has a dot. The colour of the dot
//! shows the state:
//!  - Green: up.
//!  - Amber: in progress.
//!  - Red: the last attempt failed.
//!  - Grey: there is nothing to attempt.
//!
//! For a peer, green is connected, amber is dialing, and red is backing off
//! after a failed dial. The route of the traffic to a connected peer is next
//! to its dot: direct, relay, or a custom transport.
//!
//! The pane polls itself every 5 s, so the dots change without a reload. It
//! also polls after a failure, so the page recovers when the daemon recovers.

use lotus_sdk::{
    KeyId, NamespaceKey, NodeStatus, Subkey,
    rpc::{
        Attempt, Connected, Custom, Direct, EndpointInfo, OtherEndpoint, PeerInfo, PeerState,
        Published, Reason, Relay, Route,
    },
};
use maud::{Markup, html};

use crate::{Location, chain, view};

/// The URL of the peers page.
pub const PEERS_URL: &str = "/peers";

/// The interval at which the page fetches itself again.
const POLL: &str = "every 5s";

/// The namespace that lists the nodes of the cluster. `state` reserves this name.
const CLUSTER_NODES_KEY: &str = "_lotus_nodes";

/// The number of characters of an endpoint id to show. A hover shows the full id.
const SHORT_ENDPOINT: usize = 12;

/// A state, as its dot shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Health {
    /// Up: connected or published.
    Up,
    /// In progress: a dial is in progress, or an update is pending.
    Pending,
    /// The last attempt failed.
    Down,
    /// There is nothing to attempt.
    Idle,
}

impl Health {
    fn class(self) -> &'static str {
        match self {
            Health::Up => "dot up",
            Health::Pending => "dot pending",
            Health::Down => "dot down",
            Health::Idle => "dot idle",
        }
    }
}

impl From<&PeerState> for Health {
    fn from(state: &PeerState) -> Self {
        match state {
            PeerState::Connected(_) => Health::Up,
            PeerState::Dialing(_) => Health::Pending,
            PeerState::Backoff(_) => Health::Down,
        }
    }
}

impl From<&Published> for Health {
    fn from(published: &Published) -> Self {
        match published {
            Published::Published(_) => Health::Up,
            Published::Unchecked(_) | Published::Pending(_) | Published::AwaitingSync(_) => {
                Health::Pending
            }
            Published::NotListed(_) | Published::OtherEndpoint(_) => Health::Idle,
            Published::CannotSign(_) | Published::Failed(_) => Health::Down,
        }
    }
}

/// Puts `inner` inside the element that polls for the page again. The poll
/// swaps the whole pane. Thus polling continues after a failure, and the page
/// recovers when the daemon recovers.
pub fn polling(inner: Markup) -> Markup {
    html! {
        section.peers hx-get=(PEERS_URL) hx-trigger=(POLL) {
            (inner)
        }
    }
}

/// The peers page: this node, then each peer that it keeps a connection to.
pub fn pane(status: &NodeStatus) -> Markup {
    let connected = status
        .peers
        .iter()
        .filter(|peer| matches!(peer.state, PeerState::Connected(_)))
        .count();
    let head = &status.chain.head;
    html! {
        header.pane-head {
            h1 { "Peers" }
            span.badge { (connected) " of " (status.peers.len()) " connected" }
            span.head title=(head.to_hex().as_ref()) {
                "head " a href=(chain::CHAIN_URL) hx-get=(chain::CHAIN_URL) hx-push-url="true" {
                    code { (view::short(head)) }
                }
            }
        }
        (this_node(status))
        h2 { "Cluster" }
        (peers(status))
    }
}

/// The identity of this node, its addresses, and whether the listing of the
/// node in the cluster shows these addresses.
fn this_node(status: &NodeStatus) -> Markup {
    html! {
        h2 { "This node" }
        dl.status {
            @if let Some(name) = &status.name {
                dt { "name" }
                dd { (name) }
            }
            dt { "node id" }
            dd { (node(&status.node)) }
            @match &status.endpoint {
                None => {
                    dt { "endpoint" }
                    dd.absent { "none — not serving peers" }
                }
                Some(endpoint) => (endpoint_rows(endpoint, status.published.as_ref())),
            }
            dt { "inbound" }
            dd { (status.inbound) " " (if status.inbound == 1 { "connection" } else { "connections" }) }
            dt { "chain" }
            dd {
                "root " code title=(status.chain.root.to_hex().as_ref()) { (view::short(&status.chain.root)) }
                " · head " code title=(status.chain.head.to_hex().as_ref()) { (view::short(&status.chain.head)) }
            }
            // Shown only when there is a loss to act on.
            @if let Some(orphans) = status.orphans.filter(|orphans| *orphans > 0) {
                dt { "orphans" }
                dd {
                    (dot(Health::Down)) (orphans) " lost " (if orphans == 1 { "write" } else { "writes" })
                    " — list with " code { "lotusctl chain --orphans" }
                }
            }
            dt { "version" }
            dd { (status.version) }
        }
    }
}

fn endpoint_rows(endpoint: &EndpointInfo, published: Option<&Published>) -> Markup {
    html! {
        dt { "endpoint" }
        dd { code { (endpoint.id) } }
        dt { "addresses" }
        dd {
            @if endpoint.addrs.is_empty() { span.absent { "none known yet" } }
            @for addr in &endpoint.addrs { code.addr { (addr) } }
        }
        @if let Some(family) = endpoint.ip_family {
            dt { "ip family" }
            dd { (family) }
        }
        @if let Some(published) = published {
            dt { "listing" }
            dd { (dot(published.into())) (listing(published)) }
        }
    }
}

/// The listing of this node, in words.
fn listing(published: &Published) -> Markup {
    html! {
        @match published {
            Published::Unchecked(_) => "not checked yet",
            Published::Published(_) => "published",
            Published::Pending(_) => "address moved; update pending",
            Published::AwaitingSync(_) => "address moved; waiting to sync with a peer before the update",
            Published::NotListed(_) => "not listed in the cluster",
            Published::OtherEndpoint(OtherEndpoint { endpoint }) => {
                "listed under another endpoint, " code { (endpoint) }
            }
            Published::CannotSign(Reason { reason }) => {
                "stale, and this node cannot sign the update: " (reason)
            }
            Published::Failed(Reason { reason }) => { "update failed, retrying: " (reason) }
        }
    }
}

/// The table of peers, or the reason that there are none.
fn peers(status: &NodeStatus) -> Markup {
    html! {
        @if status.endpoint.is_none() {
            p.empty { "This daemon runs without an endpoint, so it keeps no peers." }
        } @else if status.peers.is_empty() {
            p.empty { "No other node is listed in the cluster." }
        } @else {
            table.entries.peers {
                thead { tr { th { "State" } th { "Route" } th { "Node" } th { "Version" } th { "Endpoint" } } }
                tbody {
                    @for peer in &status.peers { (row(peer)) }
                }
            }
        }
    }
}

fn row(peer: &PeerInfo) -> Markup {
    let short: String = peer.endpoint.chars().take(SHORT_ENDPOINT).collect();
    html! {
        tr {
            td.state { (dot((&peer.state).into())) (state(&peer.state)) }
            td.route {
                @match &peer.state {
                    PeerState::Connected(Connected { route: Some(route), .. }) => (self::route(route)),
                    _ => span.absent { "—" },
                }
            }
            td.name {
                @if let Some(name) = &peer.name { span.node-name { (name) } " " }
                (node(&peer.node))
            }
            td.version {
                @match &peer.state {
                    PeerState::Connected(Connected { version: Some(version), .. }) => code { (version) },
                    _ => span.absent { "—" },
                }
            }
            td.endpoint { code title=(peer.endpoint) { (short) } }
        }
    }
}

/// The connection to a peer, in words.
fn state(state: &PeerState) -> String {
    match state {
        PeerState::Connected(_) => "connected".into(),
        PeerState::Dialing(Attempt { attempt: 0 }) => "dialing".into(),
        PeerState::Dialing(Attempt { attempt }) => format!("dialing, retry {attempt}"),
        PeerState::Backoff(Attempt { attempt }) => format!(
            "backing off after {attempt} failed {}",
            if *attempt == 1 { "dial" } else { "dials" }
        ),
    }
}

/// The path of a connection: direct, relay or custom, and the address it uses.
fn route(route: &Route) -> Markup {
    html! {
        @match route {
            Route::Direct(Direct { addr }) => { "direct " code.addr { (addr) } }
            Route::Relay(Relay { url }) => { "relay " code.addr { (url) } }
            Route::Custom(Custom { addr }) => { "custom " code.addr { (addr) } }
        }
    }
}

fn dot(health: Health) -> Markup {
    html! { span class=(health.class()) aria-hidden="true" {} }
}

/// A short node id that links to its entry in the cluster listing. A hover
/// shows the full id.
fn node(id: &KeyId) -> Markup {
    let hex = id.to_hex();
    let short: String = hex.as_ref().chars().take(SHORT_ENDPOINT).collect();
    let listing = NamespaceKey::try_new(CLUSTER_NODES_KEY)
        .map(|key| Location::namespace(key).child(Subkey::Key(hex.as_ref().to_owned())))
        .expect("the reserved key is a namespace name");
    let url = listing.url();
    html! {
        a href=(url) hx-get=(url) hx-push-url="true" title=(hex.as_ref()) { code { (short) } }
    }
}

#[cfg(test)]
mod tests {
    use lotus_sdk::{ChainRange, EnvelopeDigest, IpFamily, rpc::Unchecked};

    use super::*;

    fn status(endpoint: bool, peers: Vec<PeerInfo>, published: Option<Published>) -> NodeStatus {
        NodeStatus {
            version: "0.0.0-test".into(),
            node: KeyId::from_bytes([1; 32]),
            endpoint: endpoint.then(|| EndpointInfo {
                id: "endpointzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".into(),
                addrs: vec!["ip:192.0.2.1:7000".into()],
                ip_family: Some(IpFamily::Dual),
            }),
            chain: ChainRange {
                root: EnvelopeDigest::from_bytes([2; 32]),
                head: EnvelopeDigest::from_bytes([3; 32]),
            },
            peers,
            inbound: 1,
            published,
            name: None,
            orphans: None,
        }
    }

    fn peer(byte: u8, state: PeerState) -> PeerInfo {
        PeerInfo {
            node: KeyId::from_bytes([byte; 32]),
            endpoint: format!("peer{byte}xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
            state,
            name: None,
        }
    }

    #[test]
    fn names_are_shown_where_the_cluster_sets_them() {
        let named = PeerInfo {
            name: Some("bravo".into()),
            ..peer(4, PeerState::Connected(Connected::default()))
        };
        let page = pane(&NodeStatus {
            name: Some("alpha".into()),
            ..status(
                true,
                vec![named, peer(5, PeerState::Connected(Connected::default()))],
                None,
            )
        })
        .into_string();

        assert!(page.contains("<dt>name</dt><dd>alpha</dd>"), "{page}");
        assert!(
            page.contains(r#"<span class="node-name">bravo</span>"#),
            "{page}"
        );
        assert_eq!(page.matches("node-name").count(), 1, "{page}");
    }

    #[test]
    fn a_connected_peer_shows_the_version_it_runs() {
        let page = pane(&status(
            true,
            vec![
                peer(
                    4,
                    PeerState::Connected(Connected {
                        version: Some("1.2.3".into()),
                        route: None,
                    }),
                ),
                peer(5, PeerState::Backoff(Attempt { attempt: 1 })),
            ],
            None,
        ))
        .into_string();

        assert!(
            page.contains(r#"<td class="version"><code>1.2.3</code></td>"#),
            "{page}"
        );
        assert!(
            page.contains(r#"<td class="version"><span class="absent">—</span></td>"#),
            "{page}"
        );
    }

    #[test]
    fn a_connected_peer_shows_whether_its_route_is_direct_or_relayed() {
        let connected = |route| {
            PeerState::Connected(Connected {
                version: None,
                route: Some(route),
            })
        };
        let page = pane(&status(
            true,
            vec![
                peer(
                    4,
                    connected(Route::Direct(Direct {
                        addr: "192.0.2.4:7000".into(),
                    })),
                ),
                peer(
                    5,
                    connected(Route::Relay(Relay {
                        url: "https://relay.example/".into(),
                    })),
                ),
                peer(6, PeerState::Dialing(Attempt { attempt: 0 })),
            ],
            None,
        ))
        .into_string();

        for cell in [
            r#"<td class="route">direct <code class="addr">192.0.2.4:7000</code></td>"#,
            r#"<td class="route">relay <code class="addr">https://relay.example/</code></td>"#,
            r#"<td class="route"><span class="absent">—</span></td>"#,
        ] {
            assert!(page.contains(cell), "no `{cell}` in {page}");
        }
    }

    #[test]
    fn an_unnamed_node_shows_no_name_row() {
        let page = pane(&status(true, vec![], None)).into_string();
        assert!(!page.contains("<dt>name</dt>"), "{page}");
    }

    #[test]
    fn each_peer_wears_the_dot_its_state_calls_for() {
        let page = pane(&status(
            true,
            vec![
                peer(4, PeerState::Connected(Connected::default())),
                peer(5, PeerState::Dialing(Attempt { attempt: 0 })),
                peer(6, PeerState::Backoff(Attempt { attempt: 3 })),
            ],
            Some(Published::Published(Unchecked {})),
        ))
        .into_string();

        assert!(page.contains("1 of 3 connected"), "{page}");
        for (dot, words) in [
            ("dot up", "connected"),
            ("dot pending", "dialing"),
            ("dot down", "backing off after 3 failed dials"),
        ] {
            let cell = format!(r#"<span class="{dot}" aria-hidden="true"></span>{words}<"#);
            assert!(page.contains(&cell), "no `{cell}` in {page}");
        }
    }

    #[test]
    fn a_peer_links_to_its_listing_in_the_cluster() {
        let page = pane(&status(
            true,
            vec![peer(4, PeerState::Connected(Connected::default()))],
            None,
        ))
        .into_string();
        let id = KeyId::from_bytes([4; 32]);
        let hex = id.to_hex();
        assert!(
            page.contains(&format!(r#"href="/ns/_lotus_nodes/{}""#, hex.as_ref())),
            "{page}"
        );
    }

    #[test]
    fn the_listing_is_coloured_by_where_it_stands() {
        for (published, dot) in [
            (Published::Published(Unchecked {}), "dot up"),
            (Published::Pending(Unchecked {}), "dot pending"),
            (Published::AwaitingSync(Unchecked {}), "dot pending"),
            (Published::NotListed(Unchecked {}), "dot idle"),
            (
                Published::Failed(Reason {
                    reason: "no quorum".into(),
                }),
                "dot down",
            ),
        ] {
            let page = pane(&status(true, vec![], Some(published))).into_string();
            assert!(page.contains(dot), "no `{dot}` in {page}");
        }
    }

    #[test]
    fn a_listing_that_waits_for_a_sync_says_so() {
        let page = pane(&status(
            true,
            vec![],
            Some(Published::AwaitingSync(Unchecked {})),
        ))
        .into_string();
        assert!(
            page.contains("waiting to sync with a peer before the update"),
            "{page}"
        );
    }

    #[test]
    fn lost_writes_are_shown_with_the_command_that_lists_them() {
        for (orphans, words) in [(1, "1 lost write "), (3, "3 lost writes ")] {
            let page = pane(&NodeStatus {
                orphans: Some(orphans),
                ..status(true, vec![], None)
            })
            .into_string();
            assert!(page.contains("<dt>orphans</dt>"), "{page}");
            assert!(page.contains(words), "no `{words}` in {page}");
            assert!(page.contains("lotusctl chain --orphans"), "{page}");
        }
    }

    #[test]
    fn a_node_that_lost_no_write_shows_no_orphans() {
        for orphans in [None, Some(0)] {
            let page = pane(&NodeStatus {
                orphans,
                ..status(true, vec![], None)
            })
            .into_string();
            assert!(!page.contains("orphans"), "{page}");
        }
    }

    #[test]
    fn a_node_without_an_endpoint_says_why_it_has_no_peers() {
        let page = pane(&status(false, vec![], None)).into_string();
        assert!(page.contains("not serving peers"), "{page}");
        assert!(page.contains("keeps no peers"), "{page}");
        assert!(!page.contains("<table"), "{page}");
    }

    #[test]
    fn a_node_alone_in_the_cluster_says_so() {
        let page = pane(&status(true, vec![], None)).into_string();
        assert!(page.contains("No other node is listed"), "{page}");
    }
}
