//! The publisher. It claims the items of this server in the ledger. It keeps
//! the listed address of each item the same as the current address of the
//! endpoint.
//!
//! The publisher is the only writer of the `endpoint` field of an item. In
//! the same way, the address publisher of `lotusd` is the only writer of the
//! listing of its node, and the two have the same design. The publisher is
//! level-triggered. Each wake (a ledger change, a change of the items, or a
//! settled endpoint address) does one read of the namespace and the writes
//! that make the namespace correct.
//!
//! The publisher claims an item that names no server. It does not change or
//! serve an item that names a different server. The first server that
//! writes the field serves the item. Only an operator can change that, in
//! one of two ways:
//!  - Clear the field.
//!  - Start this server with a takeover. The takeover applies only to the
//!    first reconcile of each item that the server has at start. Thus two
//!    servers that both have a takeover cannot move an item between them
//!    again and again.
//!
//! For an item that this server is a replica of, the publisher keeps the
//! entry of the server in the `replicas` of the item, under the name of the
//! replica, by the same rules. It does not list an item that no server
//! listed: a replica is a copy of an item that exists.
//!
//! On its first reconcile, the publisher makes the schema of the namespace
//! in `_lotus_schema` the schema of this server. It replaces a different
//! schema, such as that of an older server, one time. Thus two server
//! versions do not replace the schema again and again.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    pin::Pin,
    time::Duration,
};

use iroh::{EndpointAddr, EndpointId, Watcher};
use lotus_sdk::{
    Client, SubkeyPath, Value,
    schema::SCHEMA_KEY,
    wire::msg::{ADDRS, NamespaceKey},
};
use service_ledger::{
    Claim, ClientName, ENDPOINT, Entry, REPLICAS, Service, entry_path, namespace, schema,
    schema_path,
};
use tokio::{
    sync::watch,
    time::{Sleep, sleep},
};
use tokio_util::sync::CancellationToken;

use crate::view::View;

/// The time that the address must stay the same after a change before the
/// publisher publishes it. Each publish is a signed envelope on a permanent
/// chain.
pub const DEFAULT_SETTLE: Duration = Duration::from_secs(60);

/// What a server does with an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    /// The server serves the item. The ledger names it in the `endpoint` of
    /// the item.
    Primary,
    /// The server holds a copy of the item, which the server that serves the
    /// item writes. The ledger lists it under this name in the `replicas` of
    /// the item.
    Replica(ClientName),
}

/// The status of the listing of an item, from the last reconcile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// The ledger names this server, at the address that its endpoint reports.
    Published,
    /// The ledger lists this server as a replica of the item, at the
    /// address that its endpoint reports.
    Replica,
    /// The ledger does not list the item, so there is nothing to be a
    /// replica of.
    Unlisted,
    /// The ledger names a different server.
    Other(EndpointId),
    /// The ledger contains a value that is not a valid server.
    Unreadable(String),
    /// The write that was to correct the listing failed.
    Failed(String),
}

impl fmt::Display for Standing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Standing::Published => f.write_str("published"),
            Standing::Replica => f.write_str("published as a replica"),
            Standing::Unlisted => f.write_str("no server has listed it"),
            Standing::Other(id) => write!(f, "claimed by another server, {}", id.to_z32()),
            Standing::Unreadable(why) => {
                write!(f, "claimed by an endpoint that does not read: {why}")
            }
            Standing::Failed(why) => write!(f, "failed: {why}"),
        }
    }
}

/// The action of one reconcile on one item.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Leave(Standing),
    Write { path: SubkeyPath, value: Value },
}

/// The step that makes the listing of `name` agree with `addr`, given the
/// `entry` that the ledger has for the item.
///
/// The step writes the smallest possible value. A nested write does not
/// create missing parents on its path. Thus:
///  - If the entry does not exist, the step writes all of the entry.
///  - If the entry exists, the step sets only the field, or only the
///    transports.
fn step<S: Service>(
    name: &S::Name,
    entry: Option<&Entry>,
    addr: &EndpointAddr,
    listed: &BTreeMap<String, Value>,
    takeover: bool,
) -> Step {
    let claim = || Step::Write {
        path: entry_path::<S>(name, [ENDPOINT]),
        value: Value::Map(listed.clone()),
    };
    match entry.map(|entry| &entry.claim) {
        None => Step::Write {
            path: entry_path::<S>(name, []),
            value: Value::from_iter([(ENDPOINT, Value::Map(listed.clone()))]),
        },
        Some(Claim::Unclaimed) => claim(),
        Some(Claim::Endpoint(held)) if held == addr => Step::Leave(Standing::Published),
        Some(Claim::Endpoint(held)) if held.id == addr.id => Step::Write {
            path: entry_path::<S>(name, [ENDPOINT, ADDRS]),
            value: listed
                .get(ADDRS)
                .cloned()
                .expect("an endpoint address is written with its transports"),
        },
        Some(Claim::Endpoint(_) | Claim::Unreadable(_)) if takeover => claim(),
        Some(Claim::Endpoint(held)) => Step::Leave(Standing::Other(held.id)),
        Some(Claim::Unreadable(why)) => Step::Leave(Standing::Unreadable(why.clone())),
    }
}

/// The step that makes the listing of this server as the replica `replica`
/// of `name` agree with `addr`. It writes the smallest possible value, as
/// [`step`] does.
fn replica_step<S: Service>(
    name: &S::Name,
    replica_name: &str,
    entry: Option<&Entry>,
    addr: &EndpointAddr,
    listed: &BTreeMap<String, Value>,
    takeover: bool,
) -> Step {
    let Some(entry) = entry else {
        return Step::Leave(Standing::Unlisted);
    };
    let replica = || Value::from_iter([(ENDPOINT, Value::Map(listed.clone()))]);
    let list = || Step::Write {
        path: entry_path::<S>(name, [REPLICAS, replica_name]),
        value: replica(),
    };
    let Some(replicas) = &entry.replicas else {
        return Step::Write {
            path: entry_path::<S>(name, [REPLICAS]),
            value: Value::from_iter([(replica_name, replica())]),
        };
    };
    match replicas.get(replica_name) {
        None => list(),
        Some(Claim::Unclaimed) => Step::Write {
            path: entry_path::<S>(name, [REPLICAS, replica_name, ENDPOINT]),
            value: Value::Map(listed.clone()),
        },
        Some(Claim::Endpoint(held)) if held == addr => Step::Leave(Standing::Replica),
        Some(Claim::Endpoint(held)) if held.id == addr.id => Step::Write {
            path: entry_path::<S>(name, [REPLICAS, replica_name, ENDPOINT, ADDRS]),
            value: listed
                .get(ADDRS)
                .cloned()
                .expect("an endpoint address is written with its transports"),
        },
        Some(Claim::Endpoint(_) | Claim::Unreadable(_)) if takeover => list(),
        Some(Claim::Endpoint(held)) => Step::Leave(Standing::Other(held.id)),
        Some(Claim::Unreadable(why)) => Step::Leave(Standing::Unreadable(why.clone())),
    }
}

/// Shows if the publisher must still check the schema of the namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchemaCheck {
    Due,
    Done,
}

/// The items of a server and its role on each.
pub type Roles<S> = BTreeMap<<S as Service>::Name, Role>;

/// The status of the listing of each item of a server.
pub type Standings<S> = BTreeMap<<S as Service>::Name, Standing>;

/// The publisher, before it runs.
pub struct Publisher<S: Service, W> {
    pub client: Client,
    /// The items of the server. The publisher reconciles when they change.
    /// They are a watch, so a server can find items while it runs. A server
    /// whose items never change can drop the sender.
    pub roles: watch::Receiver<Roles<S>>,
    pub addr: W,
    pub view: watch::Receiver<View<S>>,
    pub settle: Duration,
    pub takeover: bool,
    pub standings: watch::Sender<Standings<S>>,
}

impl<S, W> Publisher<S, W>
where
    S: Service,
    W: Watcher<Value = EndpointAddr> + Send + Unpin + 'static,
{
    /// Runs the publisher until `cancel` is cancelled, the endpoint closes,
    /// or the view ends.
    pub async fn run(mut self, cancel: CancellationToken) {
        let mut timer = Settle::default();
        let mut roles_open = true;
        let mut state = State::<S> {
            schema: SchemaCheck::Due,
            takeover: if self.takeover {
                self.roles.borrow().keys().cloned().collect()
            } else {
                BTreeSet::new()
            },
            standings: self.standings.clone(),
        };

        loop {
            tokio::select! {
                biased;

                () = cancel.cancelled() => return,
                () = timer.fired() => {}
                moved = self.addr.updated() => match moved {
                    Ok(_) => {
                        timer.arm(self.settle);
                        continue;
                    }
                    // The endpoint is closed. The address cannot change again.
                    Err(_) => return,
                },
                changed = self.view.changed() => {
                    // The task of the view ended, so the server is stopping.
                    if changed.is_err() {
                        return;
                    }
                    if !self.view.borrow_and_update().is_fresh() {
                        continue;
                    }
                }
                changed = self.roles.changed(), if roles_open => {
                    // A server whose items never change drops the sender.
                    if changed.is_err() {
                        roles_open = false;
                        continue;
                    }
                    self.roles.borrow_and_update();
                }
            }
            tokio::select! {
                () = cancel.cancelled() => return,
                () = self.reconcile(&mut state) => {}
            }
        }
    }

    /// Reads the namespace and does the writes that correct the listing of
    /// each item. A failure is logged, and the next wake tries again.
    async fn reconcile(&mut self, state: &mut State<S>) {
        if state.schema == SchemaCheck::Due {
            state.schema = self.ensure_schema().await;
        }

        let addr = self.addr.get();
        let listed = match Value::try_from(&addr) {
            Ok(Value::Map(listed)) => listed,
            Ok(_) => unreachable!("an endpoint address is written as a map"),
            Err(error) => {
                tracing::warn!(%error, "this endpoint's address has no ledger encoding");
                return;
            }
        };
        let held = match self.client.read(namespace::<S>(), None).await {
            Ok(at) => at.value,
            Err(error) => {
                tracing::warn!(%error, namespace = S::NAMESPACE, "reading the items the ledger lists");
                return;
            }
        };

        let roles = self.roles.borrow().clone();
        let Some(held) = held else {
            // No item is listed yet. There is no map for the entry, so
            // write all of the namespace. The write wakes the publisher
            // again, and then it lists the replicas.
            let (served, copies): (Vec<_>, Vec<_>) =
                roles.iter().partition(|(_, role)| **role == Role::Primary);
            copies
                .into_iter()
                .for_each(|(name, _)| state.stands(name, Standing::Unlisted));
            if served.is_empty() {
                return;
            }
            let entries = served.iter().map(|(name, _)| {
                (
                    name.as_ref(),
                    Value::from_iter([(ENDPOINT, Value::Map(listed.clone()))]),
                )
            });
            let outcome = self
                .client
                .set(namespace::<S>(), None, Value::from_iter(entries))
                .await;
            served.into_iter().for_each(|(name, _)| {
                state.landed(name, Standing::Published, outcome.as_ref().map(|_| ()))
            });
            return;
        };

        for (name, role) in roles.iter() {
            let entry = Entry::find::<S>(Some(&held), name);
            let takeover = state.takeover.contains(name);
            let (step, reached) = match role {
                Role::Primary => (
                    step::<S>(name, entry.as_ref(), &addr, &listed, takeover),
                    Standing::Published,
                ),
                Role::Replica(replica) => (
                    replica_step::<S>(
                        name,
                        replica.as_str(),
                        entry.as_ref(),
                        &addr,
                        &listed,
                        takeover,
                    ),
                    Standing::Replica,
                ),
            };
            match step {
                Step::Leave(standing) => state.stands(name, standing),
                Step::Write { path, value } => {
                    let outcome = self.client.set(namespace::<S>(), path, value).await;
                    state.landed(name, reached, outcome.as_ref().map(|_| ()));
                }
            }
        }
        state.forget(&roles);
    }

    /// Makes the schema of the namespace in the ledger the schema of this
    /// server. It replaces a different schema that is there, such as the
    /// schema of an older server. It does this one time, at start. Thus two
    /// server versions do not replace the schema again and again.
    async fn ensure_schema(&self) -> SchemaCheck {
        let key = NamespaceKey::try_new(SCHEMA_KEY).expect("the reserved key is static");
        let wanted = schema::<S>();
        let held = match self.client.read(key.clone(), None).await {
            Ok(at) => at.value,
            Err(error) => {
                tracing::warn!(%error, "reading the ledger's schemas");
                return SchemaCheck::Due;
            }
        };
        let installed = match held {
            None => {
                self.client
                    .set(key, None, Value::from_iter([(S::NAMESPACE, wanted)]))
                    .await
            }
            Some(Value::Map(schemas)) => match schemas.get(S::NAMESPACE) {
                None => self.client.set(key, schema_path::<S>(), wanted).await,
                Some(held) if *held == wanted => return SchemaCheck::Done,
                Some(_) => {
                    tracing::info!(
                        namespace = S::NAMESPACE,
                        "the ledger holds a different schema for the namespace; replacing it"
                    );
                    self.client.set(key, schema_path::<S>(), wanted).await
                }
            },
            Some(_) => {
                tracing::warn!("the ledger's schemas are not a map; leaving them");
                return SchemaCheck::Done;
            }
        };
        match installed {
            Ok(_) => {
                tracing::info!(namespace = S::NAMESPACE, "installed the schema");
                SchemaCheck::Done
            }
            // A new attempt gets the same result: the data in the namespace
            // does not conform. An operator must correct it.
            Err(error) if error.is_rejected() => {
                tracing::error!(%error, namespace = S::NAMESPACE, "the ledger refused the schema; running without it");
                SchemaCheck::Done
            }
            Err(error) => {
                tracing::warn!(%error, namespace = S::NAMESPACE, "installing the schema");
                SchemaCheck::Due
            }
        }
    }
}

/// The state that the publisher keeps from one reconcile to the next.
struct State<S: Service> {
    schema: SchemaCheck,
    /// The items that still need a takeover.
    takeover: BTreeSet<S::Name>,
    /// The last status of each item. Thus a status is logged when it
    /// changes, not on each wake.
    standings: watch::Sender<Standings<S>>,
}

impl<S: Service> State<S> {
    /// Forgets the status of the items that the server no longer has.
    fn forget(&mut self, roles: &Roles<S>) {
        self.standings.send_if_modified(|standings| {
            let before = standings.len();
            standings.retain(|name, _| roles.contains_key(name));
            standings.len() != before
        });
    }

    /// Records the outcome of a write for `name`.
    fn landed(
        &mut self,
        name: &S::Name,
        reached: Standing,
        outcome: Result<(), &lotus_sdk::Error>,
    ) {
        self.stands(
            name,
            match outcome {
                Ok(()) => reached,
                Err(error) => Standing::Failed(error.to_string()),
            },
        );
    }

    /// Records the status of `name`, and logs it if it changed.
    fn stands(&mut self, name: &S::Name, standing: Standing) {
        if matches!(standing, Standing::Published | Standing::Replica) {
            self.takeover.remove(name);
        }
        if self.standings.borrow().get(name) == Some(&standing) {
            return;
        }
        let item = S::ITEM;
        match &standing {
            Standing::Published => tracing::info!(item, %name, "listed under this server"),
            Standing::Replica => {
                tracing::info!(item, %name, "listed with this server as a replica")
            }
            other => tracing::warn!(item, %name, standing = %other, "not serving"),
        }
        self.standings.send_modify(|standings| {
            standings.insert(name.clone(), standing);
        });
    }
}

/// The settle timer. It is not armed until a wake arms it. A wake that finds
/// it armed does not change it. Thus an address that changes continuously is
/// published one time per window, and not never.
#[derive(Default)]
struct Settle(Option<Pin<Box<Sleep>>>);

impl Settle {
    fn arm(&mut self, after: Duration) {
        if self.0.is_none() {
            self.0 = Some(Box::pin(sleep(after)));
        }
    }

    /// Resolves when the armed timer fires, and disarms it. If the timer is
    /// not armed, it never resolves.
    async fn fired(&mut self) {
        match &mut self.0 {
            Some(timer) => {
                timer.as_mut().await;
                self.0 = None;
            }
            None => std::future::pending().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use iroh::TransportAddr;
    use service_ledger::AllowList;

    use super::*;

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

    fn addr(seed: u8, port: u16) -> EndpointAddr {
        EndpointAddr::from_parts(
            id(seed),
            [TransportAddr::Ip(
                format!("192.0.2.1:{port}").parse().unwrap(),
            )],
        )
    }

    fn listed(addr: &EndpointAddr) -> BTreeMap<String, Value> {
        match Value::try_from(addr).unwrap() {
            Value::Map(listed) => listed,
            other => panic!("expected a map, got {other:?}"),
        }
    }

    fn volume() -> String {
        "scratch".to_owned()
    }

    fn entry(claim: Claim) -> Entry {
        Entry {
            claim,
            allowed: AllowList::default(),
            replicas: None,
        }
    }

    fn step_for(entry: Option<&Entry>, ours: &EndpointAddr, takeover: bool) -> Step {
        step::<Things>(&volume(), entry, ours, &listed(ours), takeover)
    }

    #[test]
    fn an_unlisted_volume_is_written_whole() {
        let ours = addr(1, 1);
        assert_eq!(
            step_for(None, &ours, false),
            Step::Write {
                path: "scratch".parse().unwrap(),
                value: Value::from_iter([(ENDPOINT, Value::Map(listed(&ours)))]),
            }
        );
    }

    #[test]
    fn an_unclaimed_volume_is_claimed_at_its_endpoint_field() {
        let ours = addr(1, 1);
        assert_eq!(
            step_for(Some(&entry(Claim::Unclaimed)), &ours, false),
            Step::Write {
                path: "scratch.endpoint".parse().unwrap(),
                value: Value::Map(listed(&ours)),
            }
        );
    }

    #[test]
    fn a_volume_listed_where_the_endpoint_is_stays() {
        let ours = addr(1, 1);
        assert_eq!(
            step_for(Some(&entry(Claim::Endpoint(ours.clone()))), &ours, false),
            Step::Leave(Standing::Published)
        );
    }

    #[test]
    fn a_moved_address_rewrites_the_transports_alone() {
        let ours = addr(1, 2);
        assert_eq!(
            step_for(Some(&entry(Claim::Endpoint(addr(1, 1)))), &ours, false),
            Step::Write {
                path: "scratch.endpoint.addrs".parse().unwrap(),
                value: listed(&ours).remove(ADDRS).unwrap(),
            }
        );
    }

    #[test]
    fn another_filers_volume_is_left_alone() {
        let ours = addr(1, 1);
        assert_eq!(
            step_for(Some(&entry(Claim::Endpoint(addr(2, 1)))), &ours, false),
            Step::Leave(Standing::Other(id(2)))
        );
        assert!(matches!(
            step_for(
                Some(&entry(Claim::Unreadable("bad".to_owned()))),
                &ours,
                false
            ),
            Step::Leave(Standing::Unreadable(_))
        ));
    }

    fn replica_step_for(entry: Option<&Entry>, ours: &EndpointAddr) -> Step {
        replica_step::<Things>(&volume(), "attic", entry, ours, &listed(ours), false)
    }

    fn with_replicas(replicas: impl IntoIterator<Item = (&'static str, Claim)>) -> Entry {
        Entry {
            replicas: Some(
                replicas
                    .into_iter()
                    .map(|(name, claim)| (name.to_owned(), claim))
                    .collect(),
            ),
            ..entry(Claim::Endpoint(addr(9, 1)))
        }
    }

    #[test]
    fn a_replica_does_not_list_a_volume_that_nobody_serves() {
        assert_eq!(
            replica_step_for(None, &addr(1, 1)),
            Step::Leave(Standing::Unlisted)
        );
    }

    #[test]
    fn a_replica_lists_itself_under_its_name_alone() {
        let ours = addr(1, 1);
        let replica = Value::from_iter([(ENDPOINT, Value::Map(listed(&ours)))]);
        assert_eq!(
            replica_step_for(Some(&entry(Claim::Endpoint(addr(9, 1)))), &ours),
            Step::Write {
                path: "scratch.replicas".parse().unwrap(),
                value: Value::from_iter([("attic", replica.clone())]),
            }
        );
        assert_eq!(
            replica_step_for(
                Some(&with_replicas([("cellar", Claim::Endpoint(addr(2, 1)))])),
                &ours
            ),
            Step::Write {
                path: "scratch.replicas.attic".parse().unwrap(),
                value: replica,
            }
        );
    }

    #[test]
    fn a_listed_replica_keeps_its_transports_current() {
        let ours = addr(1, 2);
        assert_eq!(
            replica_step_for(
                Some(&with_replicas([("attic", Claim::Endpoint(ours.clone()))])),
                &ours
            ),
            Step::Leave(Standing::Replica)
        );
        assert_eq!(
            replica_step_for(
                Some(&with_replicas([("attic", Claim::Endpoint(addr(1, 1)))])),
                &ours
            ),
            Step::Write {
                path: "scratch.replicas.attic.endpoint.addrs".parse().unwrap(),
                value: listed(&ours).remove(ADDRS).unwrap(),
            }
        );
    }

    #[test]
    fn a_replica_name_that_another_filer_holds_is_left_alone() {
        assert_eq!(
            replica_step_for(
                Some(&with_replicas([("attic", Claim::Endpoint(addr(2, 1)))])),
                &addr(1, 1)
            ),
            Step::Leave(Standing::Other(id(2)))
        );
    }

    #[test]
    fn a_takeover_claims_another_filers_volume() {
        let ours = addr(1, 1);
        assert_eq!(
            step_for(Some(&entry(Claim::Endpoint(addr(2, 1)))), &ours, true),
            Step::Write {
                path: "scratch.endpoint".parse().unwrap(),
                value: Value::Map(listed(&ours)),
            }
        );
    }
}
