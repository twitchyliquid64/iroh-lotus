//! The publisher. It claims the volumes of this filer in the ledger. It keeps
//! the listed address of each volume the same as the current address of the
//! endpoint.
//!
//! The publisher is the only writer of the `endpoint` field of a volume. In
//! the same way, the address publisher of `lotusd` is the only writer of the
//! listing of its node, and the two have the same design. The publisher is
//! level-triggered. Each wake (a ledger change, or a settled endpoint
//! address) does one read of the namespace and the writes that make the
//! namespace correct.
//!
//! The publisher claims a volume that names no filer. It does not change or
//! serve a volume that names a different filer. The first filer that writes
//! the field serves the volume. Only an operator can change that, in one of
//! two ways:
//!  - Clear the field.
//!  - Start this filer with a takeover. The takeover applies only to the
//!    first reconcile. Thus two filers that both have a takeover cannot
//!    move the volume between them again and again.
//!
//! For a volume that this filer is a replica of, the publisher keeps the
//! entry of the filer in the `replicas` of the volume, under the name of
//! the replica, by the same rules. It does not list a volume that no filer
//! listed: a replica is a copy of a volume that exists.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use filer_proto::VolumeName;
use iroh::{EndpointAddr, EndpointId, Watcher};
use lotus_sdk::{
    Client, SubkeyPath, Value,
    schema::SCHEMA_KEY,
    wire::msg::{ADDRS, NamespaceKey},
};
use tokio::{
    sync::watch,
    time::{Sleep, sleep},
};
use tokio_util::sync::CancellationToken;

use crate::{
    Role,
    ledger::{self, Claim, ENDPOINT, Entry, REPLICAS},
    view::View,
};

/// The time that the address must stay the same after a change before the
/// publisher publishes it. Each publish is a signed envelope on a permanent
/// chain.
pub const DEFAULT_SETTLE: Duration = Duration::from_secs(60);

/// The status of the listing of a volume, from the last reconcile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// The ledger names this filer, at the address that its endpoint reports.
    Published,
    /// The ledger lists this filer as a replica of the volume, at the
    /// address that its endpoint reports.
    Replica,
    /// The ledger does not list the volume, so there is nothing to be a
    /// replica of.
    Unlisted,
    /// The ledger names a different filer.
    Other(EndpointId),
    /// The ledger contains a value that is not a valid filer.
    Unreadable(String),
    /// The write that was to correct the listing failed.
    Failed(String),
}

impl fmt::Display for Standing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Standing::Published => f.write_str("published"),
            Standing::Replica => f.write_str("published as a replica"),
            Standing::Unlisted => f.write_str("no filer has listed the volume"),
            Standing::Other(id) => write!(f, "claimed by another filer, {}", id.to_z32()),
            Standing::Unreadable(why) => {
                write!(f, "claimed by an endpoint that does not read: {why}")
            }
            Standing::Failed(why) => write!(f, "failed: {why}"),
        }
    }
}

/// The action of one reconcile on one volume.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Leave(Standing),
    Write { path: SubkeyPath, value: Value },
}

/// The step that makes the listing of `volume` agree with `addr`, given the
/// `entry` that the ledger has for the volume.
///
/// The step writes the smallest possible value. A nested write does not
/// create missing parents on its path. Thus:
///  - If the entry does not exist, the step writes all of the entry.
///  - If the entry exists, the step sets only the field, or only the
///    transports.
fn step(
    volume: &VolumeName,
    entry: Option<&Entry>,
    addr: &EndpointAddr,
    listed: &BTreeMap<String, Value>,
    takeover: bool,
) -> Step {
    let claim = || Step::Write {
        path: ledger::entry_path(volume, [ENDPOINT]),
        value: Value::Map(listed.clone()),
    };
    match entry.map(|entry| &entry.claim) {
        None => Step::Write {
            path: ledger::entry_path(volume, []),
            value: Value::from_iter([(ENDPOINT, Value::Map(listed.clone()))]),
        },
        Some(Claim::Unclaimed) => claim(),
        Some(Claim::Endpoint(held)) if held == addr => Step::Leave(Standing::Published),
        Some(Claim::Endpoint(held)) if held.id == addr.id => Step::Write {
            path: ledger::entry_path(volume, [ENDPOINT, ADDRS]),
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

/// The step that makes the listing of this filer as the replica `name` of
/// `volume` agree with `addr`. It writes the smallest possible value, as
/// [`step`] does.
fn replica_step(
    volume: &VolumeName,
    name: &str,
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
        path: ledger::entry_path(volume, [REPLICAS, name]),
        value: replica(),
    };
    let Some(replicas) = &entry.replicas else {
        return Step::Write {
            path: ledger::entry_path(volume, [REPLICAS]),
            value: Value::from_iter([(name, replica())]),
        };
    };
    match replicas.get(name) {
        None => list(),
        Some(Claim::Unclaimed) => Step::Write {
            path: ledger::entry_path(volume, [REPLICAS, name, ENDPOINT]),
            value: Value::Map(listed.clone()),
        },
        Some(Claim::Endpoint(held)) if held == addr => Step::Leave(Standing::Replica),
        Some(Claim::Endpoint(held)) if held.id == addr.id => Step::Write {
            path: ledger::entry_path(volume, [REPLICAS, name, ENDPOINT, ADDRS]),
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

/// Shows if the publisher must still check the `filers` schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchemaCheck {
    Due,
    Done,
}

/// The publisher, before it runs.
pub(crate) struct Publisher<W> {
    pub(crate) client: Client,
    pub(crate) volumes: Arc<[VolumeName]>,
    pub(crate) roles: Arc<BTreeMap<VolumeName, Role>>,
    pub(crate) addr: W,
    pub(crate) view: watch::Receiver<View>,
    pub(crate) settle: Duration,
    pub(crate) takeover: bool,
    pub(crate) standings: watch::Sender<BTreeMap<VolumeName, Standing>>,
}

impl<W> Publisher<W>
where
    W: Watcher<Value = EndpointAddr> + Send + Unpin + 'static,
{
    pub(crate) async fn run(mut self, cancel: CancellationToken) {
        let mut timer = Settle::default();
        let mut state = State {
            schema: SchemaCheck::Due,
            takeover: if self.takeover {
                self.volumes.iter().cloned().collect()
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
                    // The task of the view ended, so the filer is stopping.
                    if changed.is_err() {
                        return;
                    }
                    if *self.view.borrow_and_update() == View::Unreadable {
                        continue;
                    }
                }
            }
            tokio::select! {
                () = cancel.cancelled() => return,
                () = self.reconcile(&mut state) => {}
            }
        }
    }

    /// Reads the namespace and does the writes that correct the listing of
    /// each volume. A failure is logged, and the next wake tries again.
    async fn reconcile(&mut self, state: &mut State) {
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
        let namespace = match self.client.read(ledger::namespace(), None).await {
            Ok(at) => at.value,
            Err(error) => {
                tracing::warn!(%error, "reading the volumes the ledger lists");
                return;
            }
        };

        let roles = Arc::clone(&self.roles);
        let Some(namespace) = namespace else {
            // No volume is listed yet. There is no map for the entry, so
            // write all of the namespace. The write wakes the publisher
            // again, and then it lists the replicas.
            let (served, copies): (Vec<_>, Vec<_>) =
                roles.iter().partition(|(_, role)| **role == Role::Primary);
            copies
                .into_iter()
                .for_each(|(volume, _)| state.stands(volume, Standing::Unlisted));
            if served.is_empty() {
                return;
            }
            let entries = served.iter().map(|(volume, _)| {
                (
                    volume.as_str(),
                    Value::from_iter([(ENDPOINT, Value::Map(listed.clone()))]),
                )
            });
            let outcome = self
                .client
                .set(ledger::namespace(), None, Value::from_iter(entries))
                .await;
            served.into_iter().for_each(|(volume, _)| {
                state.landed(volume, Standing::Published, outcome.as_ref().map(|_| ()))
            });
            return;
        };

        for (volume, role) in roles.iter() {
            let entry = Entry::find(Some(&namespace), volume);
            let takeover = state.takeover.contains(volume);
            let (step, reached) = match role {
                Role::Primary => (
                    step(volume, entry.as_ref(), &addr, &listed, takeover),
                    Standing::Published,
                ),
                Role::Replica(name) => (
                    replica_step(
                        volume,
                        name.as_str(),
                        entry.as_ref(),
                        &addr,
                        &listed,
                        takeover,
                    ),
                    Standing::Replica,
                ),
            };
            match step {
                Step::Leave(standing) => state.stands(volume, standing),
                Step::Write { path, value } => {
                    let outcome = self.client.set(ledger::namespace(), path, value).await;
                    state.landed(volume, reached, outcome.as_ref().map(|_| ()));
                }
            }
        }
    }

    /// Makes the schema of the `filers` namespace in the ledger the schema
    /// of this filer. It replaces a different schema that is there, such as
    /// the schema of an older filer. It does this one time, at start. Thus
    /// two filer versions do not replace the schema again and again.
    async fn ensure_schema(&self) -> SchemaCheck {
        let key = NamespaceKey::try_new(SCHEMA_KEY).expect("the reserved key is static");
        let wanted = ledger::schema();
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
                    .set(key, None, Value::from_iter([(ledger::NAMESPACE, wanted)]))
                    .await
            }
            Some(Value::Map(schemas)) => match schemas.get(ledger::NAMESPACE) {
                None => {
                    self.client
                        .set(key, ledger::entry_schema_path(), wanted)
                        .await
                }
                Some(held) if *held == wanted => return SchemaCheck::Done,
                Some(_) => {
                    tracing::info!(
                        namespace = ledger::NAMESPACE,
                        "the ledger holds a different schema for the volumes namespace; replacing it"
                    );
                    self.client
                        .set(key, ledger::entry_schema_path(), wanted)
                        .await
                }
            },
            Some(_) => {
                tracing::warn!("the ledger's schemas are not a map; leaving them");
                return SchemaCheck::Done;
            }
        };
        match installed {
            Ok(_) => {
                tracing::info!(
                    namespace = ledger::NAMESPACE,
                    "installed the volumes schema"
                );
                SchemaCheck::Done
            }
            // A new attempt gets the same result: the data in the namespace
            // does not conform. An operator must correct it.
            Err(error) if error.is_rejected() => {
                tracing::error!(%error, "the ledger refused the volumes schema; running without it");
                SchemaCheck::Done
            }
            Err(error) => {
                tracing::warn!(%error, "installing the volumes schema");
                SchemaCheck::Due
            }
        }
    }
}

/// The state that the publisher keeps from one reconcile to the next.
struct State {
    schema: SchemaCheck,
    /// The volumes that still need a takeover.
    takeover: BTreeSet<VolumeName>,
    /// The last status of each volume. Thus a status is logged when it
    /// changes, not on each wake.
    standings: watch::Sender<BTreeMap<VolumeName, Standing>>,
}

impl State {
    /// Records the outcome of a write for `volume`.
    fn landed(
        &mut self,
        volume: &VolumeName,
        reached: Standing,
        outcome: Result<(), &lotus_sdk::Error>,
    ) {
        self.stands(
            volume,
            match outcome {
                Ok(()) => reached,
                Err(error) => Standing::Failed(error.to_string()),
            },
        );
    }

    /// Records the status of `volume`, and logs it if it changed.
    fn stands(&mut self, volume: &VolumeName, standing: Standing) {
        if matches!(standing, Standing::Published | Standing::Replica) {
            self.takeover.remove(volume);
        }
        if self.standings.borrow().get(volume) == Some(&standing) {
            return;
        }
        match &standing {
            Standing::Published => tracing::info!(%volume, "volume listed under this filer"),
            Standing::Replica => {
                tracing::info!(%volume, "volume listed with this filer as a replica")
            }
            other => tracing::warn!(%volume, standing = %other, "not serving volume"),
        }
        self.standings.send_modify(|standings| {
            standings.insert(volume.clone(), standing);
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

    use super::*;
    use crate::ledger::AllowList;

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

    fn volume() -> VolumeName {
        VolumeName::try_new("scratch").unwrap()
    }

    fn entry(claim: Claim) -> Entry {
        Entry {
            claim,
            allowed: AllowList::default(),
            replicas: None,
        }
    }

    fn step_for(entry: Option<&Entry>, ours: &EndpointAddr, takeover: bool) -> Step {
        step(&volume(), entry, ours, &listed(ours), takeover)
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
        replica_step(&volume(), "attic", entry, ours, &listed(ours), false)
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
