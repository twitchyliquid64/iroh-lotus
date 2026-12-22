//! The access gate of the relay, and the follower that keeps it current.
//!
//! The gate judges each connection once, when it connects, against the last
//! known good [`Admitted`]: a read-only lookup. The follower reads the
//! namespaces that decide who is admitted (`_lotus_nodes`, `relays`,
//! `filers` and `repos`), builds a new set on each change, and disconnects
//! every connection whose admission the new set no longer holds
//! (`Clients::disconnect`).

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
    time::SystemTime,
};

use iroh::EndpointId;
use iroh_relay::server::{Access, AccessControl, ClientRequest, ConnectionId, clients::Clients};
use lotus_sdk::{Client, Value};
use relay_ledger::{Admission, Admitted};
use service_runtime::{Snapshot, view::follow};
use tokio::{sync::watch, task::JoinSet};
use tokio_util::sync::CancellationToken;

/// What the relay knows of who it admits.
pub type View = Snapshot<Admitted>;

/// One admitted connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Connected {
    pub endpoint: EndpointId,
    pub admission: Admission,
}

/// The connections that the gate admitted, by connection id.
pub(crate) type Connections = Arc<Mutex<HashMap<ConnectionId, Connected>>>;

/// The access control of the relay.
#[derive(Debug)]
pub(crate) struct Gate {
    pub(crate) view: watch::Receiver<View>,
    pub(crate) connections: Connections,
}

impl AccessControl for Gate {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let endpoint = request.endpoint_id();
        let token = request.auth_token();
        let judged = match &*self.view.borrow() {
            Snapshot::Unread => {
                tracing::debug!(endpoint = %endpoint.fmt_short(), "refusing: the ledger was never read");
                return Access::Deny {
                    reason: Some("the relay has not read the ledger yet".to_owned()),
                };
            }
            Snapshot::Fresh(admitted) | Snapshot::Stale(admitted) => {
                admitted.judge(endpoint, token.as_deref(), SystemTime::now())
            }
        };
        match judged {
            Ok(admission) => {
                tracing::debug!(endpoint = %endpoint.fmt_short(), ?admission, "admitted");
                self.connections
                    .lock()
                    .expect("no code panics while it holds the lock")
                    .insert(
                        request.connection_id(),
                        Connected {
                            endpoint,
                            admission,
                        },
                    );
                Access::Allow
            }
            Err(refusal) => {
                tracing::debug!(endpoint = %endpoint.fmt_short(), %refusal, "refused");
                Access::Deny {
                    reason: Some(refusal.to_string()),
                }
            }
        }
    }

    fn on_disconnect(&self, _endpoint: EndpointId, connection: ConnectionId) {
        self.connections
            .lock()
            .expect("no code panics while it holds the lock")
            .remove(&connection);
    }
}

/// Follows the namespaces that decide who is admitted, and publishes the
/// set on `view`. A set is fresh only if every namespace is fresh; it is
/// unread until every namespace was read once.
pub(crate) async fn follow_admitted(
    client: Client,
    view: watch::Sender<View>,
    cancel: CancellationToken,
) {
    let mut tasks = JoinSet::new();
    let mut parts: Vec<(String, watch::Receiver<Snapshot<Option<Value>>>)> =
        relay_ledger::watched()
            .map(|key| {
                let (tx, rx) = watch::channel(Snapshot::Unread);
                tasks.spawn(follow(
                    client.clone(),
                    key.clone(),
                    |value: Option<&Value>| value.cloned(),
                    tx,
                    cancel.clone(),
                ));
                (key.to_string(), rx)
            })
            .collect();
    loop {
        let snapshots: Vec<(String, Snapshot<Option<Value>>)> = parts
            .iter_mut()
            .map(|(name, rx)| (name.clone(), rx.borrow_and_update().clone()))
            .collect();
        view.send_if_modified(|held| {
            let next = combine(&snapshots);
            let changed = *held != next;
            *held = next;
            changed
        });
        let changes = parts.iter_mut().map(|(_, rx)| Box::pin(rx.changed()));
        tokio::select! {
            () = cancel.cancelled() => break,
            (changed, _, _) = futures::future::select_all(changes) => {
                if changed.is_err() {
                    break;
                }
            }
        }
    }
    tasks.shutdown().await;
}

/// The admitted set of the namespace snapshots.
fn combine(snapshots: &[(String, Snapshot<Option<Value>>)]) -> View {
    let read: Option<Vec<(&str, &Option<Value>)>> = snapshots
        .iter()
        .map(|(name, snapshot)| snapshot.get().map(|value| (name.as_str(), value)))
        .collect();
    let Some(read) = read else {
        return Snapshot::Unread;
    };
    let admitted = Arc::new(Admitted::of(
        read.into_iter()
            .filter_map(|(name, value)| value.as_ref().map(|value| (name, value))),
    ));
    match snapshots.iter().all(|(_, snapshot)| snapshot.is_fresh()) {
        true => Snapshot::Fresh(admitted),
        false => Snapshot::Stale(admitted),
    }
}

/// Disconnects each connection that the view no longer admits, on every
/// change of the view.
pub(crate) async fn revoke(
    mut view: watch::Receiver<View>,
    connections: Connections,
    clients: Clients,
    cancel: CancellationToken,
) {
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            changed = view.changed() => if changed.is_err() { return },
        }
        let admitted = match &*view.borrow_and_update() {
            Snapshot::Unread => continue,
            Snapshot::Fresh(admitted) | Snapshot::Stale(admitted) => Arc::clone(admitted),
        };
        let gone: Vec<(ConnectionId, Connected)> = connections
            .lock()
            .expect("no code panics while it holds the lock")
            .iter()
            .filter(|(_, connected)| !admitted.holds(connected.endpoint, connected.admission))
            .map(|(id, connected)| (*id, *connected))
            .collect();
        gone.into_iter().for_each(|(id, connected)| {
            tracing::info!(endpoint = %connected.endpoint.fmt_short(), admission = ?connected.admission, "revoking");
            clients.disconnect(connected.endpoint, Some(id));
        });
    }
}

/// The connections now, each with the place in the ledger that admits it.
pub(crate) fn listing(view: &View, connections: &Connections) -> Vec<(Connected, Option<String>)> {
    let connections: BTreeMap<_, _> = connections
        .lock()
        .expect("no code panics while it holds the lock")
        .iter()
        .map(|(id, connected)| (id.to_string(), *connected))
        .collect();
    connections
        .into_values()
        .map(|connected| {
            let label = view
                .get()
                .and_then(|admitted| admitted.label(connected.endpoint, connected.admission))
                .map(str::to_owned);
            (connected, label)
        })
        .collect()
}
