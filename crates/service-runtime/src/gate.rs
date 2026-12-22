//! The parts of a gate that every service shares: the check of the
//! delegation in a handshake, the judgment of a device against the ledger,
//! and the loop that accepts connections.
//!
//! A client connects with a short-lived endpoint key and presents a
//! delegation from its device key ([`authenticate`]). From then on, the
//! gate judges the connection by the device ([`judge`]), at the handshake
//! and again on each change to the ledger ([`revoked`]):
//!  - If the device is removed, or its mode decreases from read-write, the
//!    gate closes the connection.
//!  - If a change does not alter the grant of the device, the connection
//!    stays open.
//!
//! The ledger state is the last known good ([`View`]). Thus a restart of the
//! local daemon neither closes nor refuses clients. A gate that has never
//! read the ledger admits nobody.
//!
//! For an item that this server holds a copy of ([`Role::Replica`]), the
//! server that the ledger names for the item gets read-write: the device
//! whose key is the endpoint that the ledger names. The devices that the
//! ledger permits on the item get read-only, also those with a read-write
//! grant.

use core::future::Future;
use std::time::{Duration, SystemTime};

use iroh::{Endpoint, EndpointId, endpoint::Connection};
use lotus_auth::{AuthError, DeviceId, Mode, Policy, Signed};
use service_ledger::Service;
use tokio::{task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

use crate::{publish::Role, view::View};

/// The maximum number of client connections that a server serves at the
/// same time. The gate refuses more connections at the handshake.
pub const DEFAULT_CONNECTION_LIMIT: usize = 256;

/// The time that open connections have to close on shutdown. After this
/// time, their tasks are aborted.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Who is on the other side of a connection.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Peer {
    /// The device that the delegation speaks for.
    pub device: DeviceId,
    /// The endpoint that iroh authenticated.
    pub endpoint: EndpointId,
}

/// Checks the delegation that the client of `conn` presented, for the
/// remote id and the ALPN of `conn`, with `Policy::CONNECTION`. Returns the
/// peer on the other side.
pub fn authenticate(conn: &Connection, delegation: &Signed) -> Result<Peer, AuthError> {
    let endpoint = conn.remote_id();
    lotus_auth::verify(
        delegation,
        endpoint,
        conn.alpn(),
        SystemTime::now(),
        Policy::CONNECTION,
    )
    .map(|device| Peer { device, endpoint })
}

/// The reason to refuse or close a connection.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Denial {
    /// The device has no permission on the item that it named. A server
    /// also gives this for an unknown item, so that the reply does not show
    /// which items exist.
    NotPermitted,
    /// The server cannot serve the item now: it has never read the ledger,
    /// or the ledger assigns the item to another server.
    Unavailable,
    /// The device had permission when it connected. Now it has none, or less.
    Revoked,
}

/// The mode of `peer` on `name`, from the ledger in `view`, for the server
/// with endpoint id `me`, which has `role` on the item. Otherwise, the
/// reason to refuse the peer.
///
/// An item that the ledger does not list and a device that the ledger does
/// not permit get the same refusal. This check comes before the check that
/// the ledger gives this server its role. Thus only a permitted device learns
/// if this server serves the item.
pub fn judge<S: Service>(
    role: &Role,
    view: &View<S>,
    me: EndpointId,
    name: &S::Name,
    peer: Peer,
) -> Result<Mode, Denial> {
    let entries = view.get().ok_or(Denial::Unavailable)?;
    let entry = entries.get(name).ok_or(Denial::NotPermitted)?;
    let granted = || {
        entry
            .allowed
            .grant(peer.device)
            .map(|grant| grant.mode)
            .ok_or(Denial::NotPermitted)
    };
    let (mode, holds_role) = match role {
        Role::Primary => (granted()?, entry.claim.is(me)),
        // The server of the item writes the copy. A server's device is the
        // key of the endpoint that the ledger names.
        Role::Replica(_) if entry.claim.is(peer.device.public()) => {
            (Mode::ReadWrite, entry.is_replica(me))
        }
        Role::Replica(_) => (granted()?.min(Mode::ReadOnly), entry.is_replica(me)),
    };
    match holds_role {
        true => Ok(mode),
        false => Err(Denial::Unavailable),
    }
}

/// The reason to close a connection that was accepted with mode `held`, from
/// the ledger in `view`. Returns `None` if the connection can stay open.
pub fn revoked<S: Service>(
    role: &Role,
    view: &View<S>,
    me: EndpointId,
    name: &S::Name,
    peer: Peer,
    held: Mode,
) -> Option<Denial> {
    view.get()?;
    match judge::<S>(role, view, me, name, peer) {
        Ok(mode) if mode >= held => None,
        Ok(_) | Err(Denial::NotPermitted) => Some(Denial::Revoked),
        Err(reason) => Some(reason),
    }
}

/// Accepts connections on `endpoint` until `cancel` is cancelled or the
/// endpoint closes, and runs `serve` for each on its own task. At most
/// `limit` connections are served at the same time; more are refused.
///
/// When the loop ends, it waits for the open connections to close. After a
/// fixed time, it aborts the tasks that still run.
///
/// `serve` gets the connection after the QUIC handshake. Handshake failures
/// are logged and dropped: the UDP socket of the endpoint receives all data
/// that the network sends to it, requested or not.
pub async fn accept<F, Fut>(endpoint: Endpoint, limit: usize, cancel: CancellationToken, serve: F)
where
    F: Fn(Connection) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut conns: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            biased;

            () = cancel.cancelled() => return stop(conns).await,
            // Remove finished connections, so that `conns.len()` is the live count.
            Some(res) = conns.join_next() => {
                if let Err(e) = res && e.is_panic() {
                    tracing::error!(error = %e, "client connection task panicked");
                }
            }
            incoming = endpoint.accept() => {
                // A different task closed the endpoint.
                let Some(incoming) = incoming else {
                    return stop(conns).await;
                };
                if conns.len() >= limit {
                    tracing::debug!(remote = ?incoming.remote_addr(), "refusing client: at connection limit");
                    incoming.refuse();
                    continue;
                }
                let accepting = match incoming.accept() {
                    Ok(accepting) => accepting,
                    Err(e) => {
                        tracing::debug!(error = %e, "accepting client connection");
                        continue;
                    }
                };
                let serve = serve.clone();
                // The handshake runs on the task, so a slow client does not
                // hold up the loop.
                conns.spawn(async move {
                    match accepting.await {
                        Ok(conn) => serve(conn).await,
                        Err(e) => tracing::debug!(error = %e, "client handshake failed"),
                    }
                });
            }
        }
    }
}

/// Waits for the task of each connection, and aborts the tasks that do not
/// end in time. The tasks hold the cancelled token, and close when it is
/// cancelled.
async fn stop(mut conns: JoinSet<()>) {
    let drained = timeout(SHUTDOWN_GRACE, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        tracing::warn!(
            lingering = conns.len(),
            "aborting client connections that did not close in time"
        );
        conns.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, sync::Arc};

    use iroh::EndpointAddr;
    use lotus_sdk::Value;
    use service_ledger::{ALLOWED_CLIENTS, Claim, ENDPOINT, Entry};

    use super::*;
    use crate::view::Snapshot;

    #[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
    struct Things;

    impl Service for Things {
        type Name = String;
        const NAMESPACE: &'static str = "things";
        const TICKET_PREFIX: &'static str = "thing1";
        const SERVER: &'static str = "thinger";
        const ITEM: &'static str = "thing";
    }

    fn id(seed: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[seed; 32]).public()
    }

    /// A peer whose device and endpoint differ, as for a client.
    fn client(seed: u8) -> Peer {
        Peer {
            device: DeviceId::from_public(id(seed)),
            endpoint: id(seed + 100),
        }
    }

    /// A server, whose endpoint is its own device.
    fn server(seed: u8) -> Peer {
        Peer {
            device: DeviceId::from_public(id(seed)),
            endpoint: id(seed),
        }
    }

    fn item() -> String {
        "scratch".to_owned()
    }

    /// A view of one item, `scratch`, that `owner` claims and that permits
    /// the devices of `clients`.
    fn view(owner: EndpointId, clients: &[(u8, &str)]) -> View<Things> {
        let allowed: Value = clients
            .iter()
            .map(|(seed, mode)| {
                (
                    format!("c{seed}"),
                    service_ledger::client(
                        client(*seed).device,
                        service_ledger::parse_mode(mode).unwrap(),
                    ),
                )
            })
            .collect();
        let namespace = Value::from_iter([(
            "scratch",
            Value::Map(BTreeMap::from([
                (
                    ENDPOINT.to_owned(),
                    Value::try_from(&EndpointAddr::new(owner)).unwrap(),
                ),
                (ALLOWED_CLIENTS.to_owned(), allowed),
            ])),
        )]);
        Snapshot::Fresh(Arc::new(Entry::all::<Things>(Some(&namespace))))
    }

    fn primary(view: &View<Things>, me: EndpointId, peer: Peer) -> Result<Mode, Denial> {
        judge::<Things>(&Role::Primary, view, me, &item(), peer)
    }

    #[test]
    fn a_listed_device_is_admitted_at_its_mode_from_any_endpoint() {
        let view = view(id(1), &[(2, "rw"), (3, "ro")]);
        assert_eq!(primary(&view, id(1), client(2)), Ok(Mode::ReadWrite));
        assert_eq!(primary(&view, id(1), client(3)), Ok(Mode::ReadOnly));
        let other_endpoint = Peer {
            endpoint: id(77),
            ..client(2)
        };
        assert_eq!(primary(&view, id(1), other_endpoint), Ok(Mode::ReadWrite));
    }

    #[test]
    fn an_unlisted_device_and_an_unknown_item_are_refused_alike() {
        let view = view(id(1), &[(2, "rw")]);
        assert_eq!(primary(&view, id(1), client(9)), Err(Denial::NotPermitted));
        assert_eq!(
            judge::<Things>(&Role::Primary, &view, id(1), &"other".to_owned(), client(2)),
            Err(Denial::NotPermitted)
        );
    }

    #[test]
    fn another_servers_item_is_unavailable_to_its_clients_only() {
        let view = view(id(7), &[(2, "rw")]);
        assert_eq!(primary(&view, id(1), client(2)), Err(Denial::Unavailable));
        assert_eq!(primary(&view, id(1), client(9)), Err(Denial::NotPermitted));
    }

    #[test]
    fn a_gate_that_never_read_the_ledger_admits_nobody() {
        assert_eq!(
            primary(&Snapshot::Unread, id(1), client(2)),
            Err(Denial::Unavailable)
        );
    }

    #[test]
    fn a_stale_view_still_judges() {
        let Snapshot::Fresh(entries) = view(id(1), &[(2, "rw")]) else {
            unreachable!("the view is fresh")
        };
        let stale = Snapshot::Stale(entries);
        assert_eq!(primary(&stale, id(1), client(2)), Ok(Mode::ReadWrite));
        assert_eq!(primary(&stale, id(1), client(9)), Err(Denial::NotPermitted));
    }

    fn replicated(owner: EndpointId, replica: EndpointId, clients: &[(u8, &str)]) -> View<Things> {
        let Snapshot::Fresh(entries) = view(owner, clients) else {
            unreachable!("the view is fresh")
        };
        let mut entry = entries[&item()].clone();
        entry.replicas = Some(BTreeMap::from([(
            "attic".to_owned(),
            Claim::Endpoint(EndpointAddr::new(replica)),
        )]));
        Snapshot::Fresh(Arc::new(BTreeMap::from([(item(), entry)])))
    }

    fn attic() -> Role {
        Role::Replica("attic".parse().unwrap())
    }

    #[test]
    fn a_replica_lets_only_the_items_server_write() {
        let view = replicated(id(1), id(5), &[(2, "rw"), (3, "ro")]);
        let judged = |peer| judge::<Things>(&attic(), &view, id(5), &item(), peer);
        assert_eq!(judged(server(1)), Ok(Mode::ReadWrite));
        assert_eq!(judged(client(2)), Ok(Mode::ReadOnly));
        assert_eq!(judged(client(3)), Ok(Mode::ReadOnly));
        assert_eq!(judged(client(9)), Err(Denial::NotPermitted));
    }

    #[test]
    fn a_replica_the_ledger_does_not_list_is_unavailable() {
        let view = replicated(id(1), id(6), &[(2, "rw")]);
        let judged = |peer| judge::<Things>(&attic(), &view, id(5), &item(), peer);
        assert_eq!(judged(server(1)), Err(Denial::Unavailable));
        assert_eq!(judged(client(2)), Err(Denial::Unavailable));
        assert_eq!(judged(client(9)), Err(Denial::NotPermitted));
    }

    /// After a takeover, the old server of the item cannot write the copy.
    #[test]
    fn a_replica_hangs_up_on_a_server_that_lost_the_item() {
        let moved = replicated(id(7), id(5), &[(2, "rw")]);
        assert_eq!(
            revoked::<Things>(&attic(), &moved, id(5), &item(), server(1), Mode::ReadWrite),
            Some(Denial::Revoked)
        );
    }

    #[test]
    fn a_connection_stays_while_its_grant_does() {
        let stays = |view: &View<Things>| {
            revoked::<Things>(
                &Role::Primary,
                view,
                id(1),
                &item(),
                client(2),
                Mode::ReadOnly,
            )
        };
        assert_eq!(stays(&view(id(1), &[(2, "ro")])), None);
        assert_eq!(stays(&view(id(1), &[(2, "ro"), (3, "rw")])), None);
        assert_eq!(stays(&view(id(1), &[(2, "rw")])), None);
        assert_eq!(stays(&Snapshot::Unread), None);
    }

    #[test]
    fn a_connection_is_hung_up_on_when_its_grant_goes_or_narrows() {
        let held = Mode::ReadWrite;
        let closed = |view: &View<Things>| {
            revoked::<Things>(&Role::Primary, view, id(1), &item(), client(2), held)
        };
        assert_eq!(closed(&view(id(1), &[(3, "rw")])), Some(Denial::Revoked));
        assert_eq!(closed(&view(id(1), &[(2, "ro")])), Some(Denial::Revoked));
        assert_eq!(
            closed(&view(id(7), &[(2, "rw")])),
            Some(Denial::Unavailable)
        );
    }
}
