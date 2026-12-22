//! The mirror. It copies each volume that this filer serves to the replicas
//! that the ledger lists for the volume.
//!
//! A copy is a [push] of the directory of the volume,
//! with a sweep of the root of the replica. Thus the replica gets what the
//! directory has, and loses what the directory does not have. The mirror
//! copies by state and keeps no log: a copy that fails changes nothing that
//! the next copy does not correct.
//!
//! The mirror is a client of the replica, with the endpoint of this filer.
//! The replica lets only the filer that the ledger names for the volume
//! write to it.
//!
//! The mirror copies at start, then one time in each interval, and when
//! the replicas of the ledger change. A replica is not a snapshot: the
//! mirror copies the files one at a time, while clients write. The mirror
//! also copies an empty directory. Thus if the directory of the volume is
//! empty on the filer (for example, its disk is not mounted), the copy
//! empties the replica.

use std::{collections::BTreeMap, num::NonZeroUsize, pin::pin, sync::Arc, time::Duration};

use filer_client::{
    DeviceKey, Session,
    push::{self, Options, Plan, Segments, Source, Step},
};
use filer_proto::{Mode, VolumeName};
use futures::TryStreamExt;
use iroh::{Endpoint, EndpointAddr};
use tokio::{sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;

use crate::{View, backing::Backing};

/// The time from the end of one copy of the volumes to the start of the next.
pub const DEFAULT_MIRROR_INTERVAL: Duration = Duration::from_secs(300);

/// The number of files that a copy hashes, and writes, at the same time.
const JOBS: NonZeroUsize = NonZeroUsize::new(8).expect("8 is not zero");

/// A replica of a volume, by its name in the ledger.
type Replica = (VolumeName, String);

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("walking the directory of the volume")]
    Plan(#[source] std::io::Error),
    #[error(transparent)]
    Session(#[from] filer_client::Error),
    #[error(
        "the replica does not let this filer write; it reads another filer as serving the volume"
    )]
    ReadOnly,
    #[error(transparent)]
    Push(#[from] push::Error),
}

/// The changes that one copy made on a replica.
#[derive(Debug, Default, PartialEq, Eq)]
struct Tally {
    written: u64,
    removed: u64,
}

/// The mirror, before it runs.
pub(crate) struct Mirror {
    pub(crate) endpoint: Endpoint,
    /// The volumes that this filer serves, without those it is a replica of.
    pub(crate) volumes: BTreeMap<VolumeName, Arc<Backing>>,
    pub(crate) view: watch::Receiver<View>,
    pub(crate) interval: Duration,
}

impl Mirror {
    pub(crate) async fn run(mut self, cancel: CancellationToken) {
        // A session follows no ledger. It is made again when the address
        // of its replica changes.
        let mut sessions: BTreeMap<Replica, (EndpointAddr, Session)> = BTreeMap::new();
        loop {
            let targets = self.targets();
            sessions.retain(|replica, (addr, _)| targets.get(replica) == Some(addr));
            tokio::select! {
                () = cancel.cancelled() => return,
                () = self.pass(&targets, &mut sessions) => {}
            }
            let next = Instant::now() + self.interval;
            loop {
                tokio::select! {
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep_until(next) => break,
                    changed = self.view.changed() => {
                        // The task of the view ended, so the filer is stopping.
                        if changed.is_err() {
                            return;
                        }
                        self.view.borrow_and_update();
                        if self.targets() != targets {
                            break;
                        }
                    }
                }
            }
        }
    }

    /// The replicas to copy to, from the last read of the ledger: those of
    /// the volumes that the ledger assigns to this filer.
    fn targets(&self) -> BTreeMap<Replica, EndpointAddr> {
        let view = self.view.borrow();
        let Some(entries) = view.get() else {
            return BTreeMap::new();
        };
        let me = self.endpoint.id();
        self.volumes
            .keys()
            .filter_map(|volume| entries.get(volume).map(|entry| (volume, entry)))
            .filter(|(_, entry)| entry.claim.is(me))
            .flat_map(|(volume, entry)| {
                entry
                    .replicas()
                    .filter(move |(_, addr)| addr.id != me)
                    .map(move |(name, addr)| ((volume.clone(), name.to_owned()), addr.clone()))
            })
            .collect()
    }

    /// Copies each volume to its replicas. A failure is logged, and the
    /// next pass tries again.
    async fn pass(
        &self,
        targets: &BTreeMap<Replica, EndpointAddr>,
        sessions: &mut BTreeMap<Replica, (EndpointAddr, Session)>,
    ) {
        // One walk of a volume serves all its replicas.
        let mut plans: BTreeMap<&VolumeName, Plan> = BTreeMap::new();
        for (replica, addr) in targets {
            let (volume, name) = replica;
            let backing = &self.volumes[volume];
            let (_, session) = sessions.entry(replica.clone()).or_insert_with(|| {
                // The filer is its own device: a replica gives write access
                // to the endpoint that the ledger names for the volume.
                let device = DeviceKey::from_secret(self.endpoint.secret_key().clone());
                let session =
                    Session::new(self.endpoint.clone(), device, volume.clone(), addr.clone());
                (addr.clone(), session)
            });
            let copied = async {
                let plan = match plans.get(volume) {
                    Some(plan) => plan.clone(),
                    None => {
                        let plan = plan(backing).await?;
                        plans.insert(volume, plan.clone());
                        plan
                    }
                };
                copy(session, backing, plan).await
            };
            match copied.await {
                Ok(tally) if tally == Tally::default() => {
                    tracing::debug!(%volume, replica = %name, "replica is current");
                }
                Ok(Tally { written, removed }) => {
                    tracing::info!(%volume, replica = %name, written, removed, "copied volume to replica");
                }
                Err(error) => {
                    let error: &dyn std::error::Error = &error;
                    tracing::warn!(%volume, replica = %name, error, "copying volume to replica");
                }
            }
        }
    }
}

async fn plan(backing: &Arc<Backing>) -> Result<Plan, Error> {
    let backing = Arc::clone(backing);
    tokio::task::spawn_blocking(move || backing.plan())
        .await
        .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
        .map_err(Error::Plan)
}

/// Makes the volume of `session` the same as `plan`, which is of `backing`.
async fn copy(session: &Session, backing: &Arc<Backing>, plan: Plan) -> Result<Tally, Error> {
    if session.connect().await? < Mode::ReadWrite {
        return Err(Error::ReadOnly);
    }
    let source: Arc<dyn Source> = Arc::<Backing>::clone(backing);
    let options = Options::new(JOBS)
        .with_sweep(Segments::new())
        .with_source(source);
    let mut steps = pin!(push::push(session, plan, options));
    let mut tally = Tally::default();
    while let Some(step) = steps.try_next().await? {
        match step {
            Step::Removed { .. } => tally.removed += 1,
            Step::Made { .. } => tally.written += 1,
            Step::File { action, .. } | Step::Link { action, .. } => {
                if action != push::Action::Kept {
                    tally.written += 1;
                }
            }
        }
    }
    Ok(tally)
}
