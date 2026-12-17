//! The last known good state of a namespace. A watch keeps it current.
//!
//! One task follows a namespace on the local daemon and publishes each read.
//! If the daemon goes away, the task keeps the last value it read, marks it
//! stale and logs a warning; the service keeps judging with it. A service
//! that has never read the ledger admits nobody. The value lives in memory
//! only.

use std::{collections::BTreeMap, convert::Infallible, sync::Arc, time::Duration};

use lotus_sdk::{Client, NamespaceKey, Value, WatchEvent, WatchSelector};
use service_ledger::{Entry, Service, namespace};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// The time to wait before the task follows the ledger again after a failure.
const RETRY: Duration = Duration::from_secs(2);

/// What a service knows of a namespace.
#[derive(Debug)]
pub enum Snapshot<T> {
    /// The ledger was never read. Nothing is known, so nothing is permitted.
    Unread,
    /// The last read, and the ledger can be read now.
    Fresh(Arc<T>),
    /// The last read, from before the ledger became unreadable.
    Stale(Arc<T>),
}

impl<T> Snapshot<T> {
    /// The last value read, fresh or stale. Returns `None` if the ledger was
    /// never read.
    pub fn get(&self) -> Option<&T> {
        match self {
            Snapshot::Unread => None,
            Snapshot::Fresh(value) | Snapshot::Stale(value) => Some(value),
        }
    }

    /// Returns true if the ledger could be read at the last attempt.
    pub fn is_fresh(&self) -> bool {
        matches!(self, Snapshot::Fresh(_))
    }

    fn staled(&self) -> Self {
        match self {
            Snapshot::Unread => Snapshot::Unread,
            Snapshot::Fresh(value) | Snapshot::Stale(value) => Snapshot::Stale(Arc::clone(value)),
        }
    }
}

impl<T> Clone for Snapshot<T> {
    fn clone(&self) -> Self {
        match self {
            Snapshot::Unread => Snapshot::Unread,
            Snapshot::Fresh(value) => Snapshot::Fresh(Arc::clone(value)),
            Snapshot::Stale(value) => Snapshot::Stale(Arc::clone(value)),
        }
    }
}

impl<T: PartialEq> PartialEq for Snapshot<T> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Snapshot::Unread, Snapshot::Unread) => true,
            (Snapshot::Fresh(a), Snapshot::Fresh(b)) | (Snapshot::Stale(a), Snapshot::Stale(b)) => {
                a == b
            }
            _ => false,
        }
    }
}

/// The entries of the namespace of `S`, by name.
pub type View<S> = Snapshot<BTreeMap<<S as Service>::Name, Entry>>;

#[derive(Debug, thiserror::Error)]
enum FollowError {
    #[error(transparent)]
    Daemon(#[from] lotus_sdk::Error),
    #[error("the daemon ended the watch")]
    Ended,
}

/// Follows `namespace` until it is cancelled, and publishes `parse` of each
/// read on `snapshot`.
pub async fn follow<T, F>(
    client: Client,
    namespace: NamespaceKey,
    parse: F,
    snapshot: watch::Sender<Snapshot<T>>,
    cancel: CancellationToken,
) where
    T: PartialEq,
    F: Fn(Option<&Value>) -> T,
{
    loop {
        let lost = tokio::select! {
            () = cancel.cancelled() => return,
            followed = follow_once(&client, &namespace, &parse, &snapshot) => match followed {
                Err(lost) => lost,
                Ok(never) => match never {},
            },
        };
        snapshot.send_if_modified(|held| {
            let staled = held.staled();
            let changed = *held != staled;
            if changed {
                tracing::warn!(%namespace, error = %lost, "lost the ledger; judging with the last known good state");
            }
            *held = staled;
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
async fn follow_once<T: PartialEq>(
    client: &Client,
    namespace: &NamespaceKey,
    parse: impl Fn(Option<&Value>) -> T,
    snapshot: &watch::Sender<Snapshot<T>>,
) -> Result<Infallible, FollowError> {
    // Open the watch before the first read. Thus a change between the two
    // arrives as an event and is not missed.
    let mut watch = client
        .watch(WatchSelector::Namespace(namespace.clone()))
        .await?;
    loop {
        let at = client.read(namespace.clone(), None).await?;
        let read = Snapshot::Fresh(Arc::new(parse(at.value.as_ref())));
        snapshot.send_if_modified(|held| {
            let changed = *held != read;
            if changed && !held.is_fresh() && held.get().is_some() {
                tracing::info!(%namespace, "the ledger is back");
            }
            *held = read;
            changed
        });
        match watch.next().await? {
            Some(WatchEvent::Changed(_)) => {}
            Some(WatchEvent::AlreadyOrphaned(_)) | None => return Err(FollowError::Ended),
        }
    }
}

/// Follows the namespace of `S` until it is cancelled, and publishes its
/// entries on `view`.
pub async fn follow_entries<S: Service>(
    client: Client,
    view: watch::Sender<View<S>>,
    cancel: CancellationToken,
) {
    follow(client, namespace::<S>(), Entry::all::<S>, view, cancel).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stale_snapshot_keeps_its_value() {
        let fresh = Snapshot::Fresh(Arc::new(7));
        assert_eq!(fresh.staled().get(), Some(&7));
        assert!(!fresh.staled().is_fresh());
        assert_eq!(Snapshot::<u8>::Unread.staled().get(), None);
    }
}
