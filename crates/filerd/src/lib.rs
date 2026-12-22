//! The filer daemon. It serves volumes of files to clients directly over
//! iroh, on its own endpoint: the endpoint has its own key, in the state
//! directory of the filer. It writes the data that the cluster needs about
//! the volumes to the ledger of the local lotusd.
//!
//! The filer configuration ([`Backing`]) sets which volumes the filer serves
//! and their directories on disk. The filer announces the volumes in the
//! ledger. The entry of each volume in the `filers` namespace gives the
//! endpoint of the filer and its addresses. An operator, or a client that
//! enrolls itself, writes to the ledger which devices can connect
//! ([`ledger`]). The filer gets to the ledger only through the control
//! socket of the local daemon, with `lotus-sdk`. A client reads the ledger
//! only to find the filer, and only if a lotusd runs next to the client.
//!
//! A filer serves a volume, or holds a copy of a volume that a different
//! filer serves ([`Role`]). It serves a copy read-only.
//!
//! There are four tasks. They share one copy of the ledger data, the last
//! known good state of the namespace:
//!
//!  - The view follows the `filers` namespace ([`View`]).
//!  - The publisher (the `Publisher` of `service-runtime`) claims the
//!    volumes of the filer and keeps their listed addresses current. It
//!    never overwrites the claim of a different filer, except one time at
//!    start with a takeover. At start, it also makes the schema of the
//!    namespace in `_lotus_schema` the schema of this build.
//!  - The gate accepts clients and limits each client to the permission
//!    that the ledger gives its device. It does the operations of the
//!    clients on the directory of the volume.
//!  - The mirror copies each volume that the filer serves to the replicas
//!    of the volume.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use filer_client::Filers;
use filer_ledger::ClientName;
use filer_proto::VolumeName;
use iroh::Endpoint;
use lotus_sdk::Client;
pub use service_runtime::{DEFAULT_CONNECTION_LIMIT, DEFAULT_SETTLE, Role, Snapshot, Standing};
use service_runtime::{Publisher, view::follow_entries};
use tokio::{sync::watch, task::JoinSet};
use tokio_util::sync::CancellationToken;

pub mod backing;
pub use backing::{Backing, PARTIAL_SUFFIX, Salt};

pub mod cli;
pub use filer_ledger as ledger;

mod mirror;
pub use mirror::DEFAULT_MIRROR_INTERVAL;

mod serve;

/// The ledger data about the volumes: the entries of the `filers` namespace.
pub type View = service_runtime::View<Filers>;

/// A volume of a filer: its directory, and what the filer does with it.
#[derive(Debug, Clone)]
pub(crate) struct Served {
    pub(crate) backing: Arc<Backing>,
    pub(crate) role: Role,
}

/// A filer that is not started yet.
#[derive(Debug)]
pub struct Filer {
    client: Client,
    endpoint: Endpoint,
    volumes: BTreeMap<VolumeName, Served>,
    mirror_interval: Duration,
    settle: Duration,
    takeover: bool,
    connection_limit: usize,
}

impl Filer {
    /// A filer that announces itself through the daemon at `client` and
    /// serves on `endpoint`. `endpoint` must be bound with the ALPNs of the
    /// framings that the filer serves ([`filer_proto::Framing::alpns`]). Its
    /// key is long-lived: the ledger names the filer by its endpoint id. The
    /// filer is also its own device when it writes to a replica.
    pub fn new(client: Client, endpoint: Endpoint) -> Self {
        Self {
            client,
            endpoint,
            volumes: BTreeMap::new(),
            mirror_interval: DEFAULT_MIRROR_INTERVAL,
            settle: DEFAULT_SETTLE,
            takeover: false,
            connection_limit: DEFAULT_CONNECTION_LIMIT,
        }
    }

    /// Serves the directory of `backing` as the volume `name`. The ids of
    /// the volume get the [`Salt`] of this filer.
    pub fn with_volume(self, name: VolumeName, backing: Backing) -> Self {
        self.with_role(name, backing, Role::Primary)
    }

    /// Holds a copy of the volume `name` in the directory of `backing`, and
    /// lists this filer in the ledger as the replica `replica` of the
    /// volume. The filer that serves the volume writes the copy: it removes
    /// from the directory all that the volume does not have.
    pub fn with_replica(self, name: VolumeName, backing: Backing, replica: ClientName) -> Self {
        self.with_role(name, backing, Role::Replica(replica))
    }

    fn with_role(mut self, name: VolumeName, backing: Backing, role: Role) -> Self {
        let salt = Salt::derive(self.endpoint.id().as_bytes(), &name);
        let backing = Arc::new(backing.with_salt(salt));
        self.volumes.insert(name, Served { backing, role });
        self
    }

    /// The time from the end of one copy of the volumes to their replicas
    /// to the start of the next.
    pub fn with_mirror_interval(mut self, interval: Duration) -> Self {
        self.mirror_interval = interval;
        self
    }

    /// The time that the address of the endpoint must stay the same before
    /// the filer publishes it.
    pub fn with_settle(mut self, settle: Duration) -> Self {
        self.settle = settle;
        self
    }

    /// Claims volumes that the ledger assigns to a different filer. It does
    /// this one time, at start.
    pub fn with_takeover(mut self, takeover: bool) -> Self {
        self.takeover = takeover;
        self
    }

    /// Sets the maximum number of client connections that are served at the
    /// same time.
    pub fn with_connection_limit(mut self, limit: usize) -> Self {
        self.connection_limit = limit;
        self
    }

    /// Starts the tasks of the filer. Returns the handle that stops the filer.
    pub fn spawn(self) -> FilerHandle {
        let roles = self
            .volumes
            .iter()
            .map(|(volume, served)| (volume.clone(), served.role.clone()))
            .collect();
        // The volumes of a filer are fixed, so the sender is dropped and
        // the publisher never sees a change of them.
        let (_, roles) = watch::channel(roles);
        let primaries: BTreeMap<VolumeName, Arc<Backing>> = self
            .volumes
            .iter()
            .filter(|(_, served)| served.role == Role::Primary)
            .map(|(volume, served)| (volume.clone(), Arc::clone(&served.backing)))
            .collect();
        let cancel = CancellationToken::new();
        let (view_tx, view) = watch::channel(Snapshot::Unread);
        let (standings_tx, standings) = watch::channel(BTreeMap::new());

        let mut tasks = JoinSet::new();
        tasks.spawn(follow_entries::<Filers>(
            self.client.clone(),
            view_tx,
            cancel.clone(),
        ));
        tasks.spawn(
            Publisher::<Filers, _> {
                client: self.client,
                roles,
                addr: self.endpoint.watch_addr(),
                view: view.clone(),
                settle: self.settle,
                takeover: self.takeover,
                standings: standings_tx,
            }
            .run(cancel.clone()),
        );
        if !primaries.is_empty() {
            tasks.spawn(
                mirror::Mirror {
                    endpoint: self.endpoint.clone(),
                    volumes: primaries,
                    view: view.clone(),
                    interval: self.mirror_interval,
                }
                .run(cancel.clone()),
            );
        }
        tasks.spawn(
            serve::Gate {
                endpoint: self.endpoint,
                volumes: Arc::new(self.volumes),
                view: view.clone(),
                limit: self.connection_limit,
            }
            .run(cancel.clone()),
        );

        FilerHandle {
            cancel,
            tasks,
            view,
            standings,
        }
    }
}

/// A running filer.
#[derive(Debug)]
pub struct FilerHandle {
    cancel: CancellationToken,
    tasks: JoinSet<()>,
    view: watch::Receiver<View>,
    standings: watch::Receiver<BTreeMap<VolumeName, Standing>>,
}

impl FilerHandle {
    /// The status of the listing of each volume at the last reconcile. A
    /// volume that is not reconciled yet is not in the map.
    pub fn standings(&self) -> watch::Receiver<BTreeMap<VolumeName, Standing>> {
        self.standings.clone()
    }

    /// The ledger data from the last read by the filer, kept while the
    /// ledger cannot be read.
    pub fn view(&self) -> watch::Receiver<View> {
        self.view.clone()
    }

    /// Stops the filer, closes the client connections, and waits for the
    /// tasks to end. The caller must close the endpoint.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        while let Some(res) = self.tasks.join_next().await {
            if let Err(e) = res
                && e.is_panic()
            {
                tracing::error!(error = %e, "filer task panicked");
            }
        }
    }
}
