//! The ledger data from the last read by the filer. A watch keeps it current.
//!
//! One task follows the `filers` namespace on the local daemon. It publishes
//! the data about the volumes of this filer. All other parts read that data:
//! the gate uses it to judge connections, and the publisher wakes when it
//! changes.

use std::{collections::BTreeMap, convert::Infallible, sync::Arc, time::Duration};

use filer_proto::VolumeName;
use lotus_sdk::{Client, WatchEvent, WatchSelector};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::ledger::{self, Entry};

/// The time to wait before the task follows the ledger again after a failure.
const RETRY: Duration = Duration::from_secs(2);

/// The ledger data about the volumes of this filer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum View {
    /// The ledger cannot be read now. No data is known, so no new
    /// permission is given.
    Unreadable,
    /// The entries of the volumes that the ledger lists, from the last read.
    Read(Arc<BTreeMap<VolumeName, Entry>>),
}

#[derive(Debug, thiserror::Error)]
enum FollowError {
    #[error(transparent)]
    Daemon(#[from] lotus_sdk::Error),
    #[error("the daemon ended the watch")]
    Ended,
}

/// Follows the ledger until it is cancelled, and publishes each read on `view`.
pub(crate) async fn run(
    client: Client,
    volumes: Arc<[VolumeName]>,
    view: watch::Sender<View>,
    cancel: CancellationToken,
) {
    loop {
        let lost = tokio::select! {
            () = cancel.cancelled() => return,
            followed = follow(&client, &volumes, &view) => match followed {
                Err(lost) => lost,
                Ok(never) => match never {},
            },
        };
        tracing::warn!(error = %lost, "lost the ledger; refusing new connections until it is back");
        view.send_if_modified(|view| {
            let changed = *view != View::Unreadable;
            *view = View::Unreadable;
            changed
        });
        tokio::select! {
            () = cancel.cancelled() => return,
            () = tokio::time::sleep(RETRY) => {}
        }
    }
}

/// Publishes a read for each change of the namespace, until the daemon stops
/// replying.
async fn follow(
    client: &Client,
    volumes: &[VolumeName],
    view: &watch::Sender<View>,
) -> Result<Infallible, FollowError> {
    // Open the watch before the first read. Thus a change between the two
    // arrives as an event and is not missed.
    let mut watch = client
        .watch(WatchSelector::Namespace(ledger::namespace()))
        .await?;
    loop {
        let at = client.read(ledger::namespace(), None).await?;
        let read = View::Read(Arc::new(
            volumes
                .iter()
                .filter_map(|volume| {
                    Entry::find(at.value.as_ref(), volume).map(|entry| (volume.clone(), entry))
                })
                .collect(),
        ));
        view.send_if_modified(|view| {
            let changed = *view != read;
            *view = read;
            changed
        });
        match watch.next().await? {
            Some(WatchEvent::Changed(_)) => {}
            Some(WatchEvent::AlreadyOrphaned(_)) | None => return Err(FollowError::Ended),
        }
    }
}
