//! The filer daemon. It serves volumes of files to clients directly over
//! iroh. It writes the data that the cluster needs about the volumes to the
//! ledger of the local lotusd.
//!
//! The filer configuration ([`Backing`]) sets which volumes the filer serves
//! and their directories on disk. The filer announces the volumes in the
//! ledger. The entry of each volume in the `filers` namespace gives the
//! endpoint of the filer and its addresses. An operator writes to the ledger
//! which clients can connect ([`ledger`]). The filer gets to the ledger only
//! through the control socket of the local daemon. A client reads the ledger
//! only to find the filer, and only if a lotusd runs next to the client.
//!
//! There are three tasks. They share one copy of the ledger data:
//!
//!  - The view follows the `filers` namespace ([`View`]).
//!  - The publisher claims the volumes of the filer and keeps their listed
//!    addresses current.
//!  - The gate accepts clients and limits each client to the permission
//!    that the ledger gives its endpoint id. It does the operations of the
//!    clients on the directory of the volume.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use filer_proto::VolumeName;
use iroh::Endpoint;
use lotus_sdk::Client;
use tokio::{sync::watch, task::JoinSet};
use tokio_util::sync::CancellationToken;

pub mod backing;
pub use backing::{Backing, PARTIAL_SUFFIX, Salt};

pub mod cli;
pub use filer_ledger as ledger;

mod publish;
pub use publish::{DEFAULT_SETTLE, Standing};

mod serve;
pub use serve::DEFAULT_CONNECTION_LIMIT;

mod view;
pub use view::View;

/// A filer that is not started yet.
#[derive(Debug)]
pub struct Filer {
    client: Client,
    endpoint: Endpoint,
    volumes: BTreeMap<VolumeName, Arc<Backing>>,
    settle: Duration,
    takeover: bool,
    connection_limit: usize,
}

impl Filer {
    /// A filer that announces itself through the daemon at `client` and
    /// serves on `endpoint`. `endpoint` must be bound with the ALPNs of the
    /// framings that the filer serves ([`filer_proto::Framing::alpns`]).
    pub fn new(client: Client, endpoint: Endpoint) -> Self {
        Self {
            client,
            endpoint,
            volumes: BTreeMap::new(),
            settle: DEFAULT_SETTLE,
            takeover: false,
            connection_limit: DEFAULT_CONNECTION_LIMIT,
        }
    }

    /// Serves the directory of `backing` as the volume `name`. The ids of
    /// the volume get the [`Salt`] of this filer.
    pub fn with_volume(mut self, name: VolumeName, backing: Backing) -> Self {
        let salt = Salt::derive(self.endpoint.id().as_bytes(), &name);
        self.volumes.insert(name, Arc::new(backing.with_salt(salt)));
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
        let volumes: Arc<[VolumeName]> = self.volumes.keys().cloned().collect();
        let cancel = CancellationToken::new();
        let (view_tx, view) = watch::channel(View::Unreadable);
        let (standings_tx, standings) = watch::channel(BTreeMap::new());

        let mut tasks = JoinSet::new();
        tasks.spawn(view::run(
            self.client.clone(),
            Arc::clone(&volumes),
            view_tx,
            cancel.clone(),
        ));
        tasks.spawn(
            publish::Publisher {
                client: self.client,
                volumes,
                addr: self.endpoint.watch_addr(),
                view: view.clone(),
                settle: self.settle,
                takeover: self.takeover,
                standings: standings_tx,
            }
            .run(cancel.clone()),
        );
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

    /// The ledger data from the last read by the filer.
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
