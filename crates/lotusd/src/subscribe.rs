//! Subscriptions to the changes of the chain.
//!
//! A subscriber registers a [`ChangeFilter`] with the core. The core wakes
//! the subscriber each time the canonical head moves in a way that the
//! filter selects. The subscriber gets a [`ChangeNotification`]: the old
//! head, the new head, and the [`ChangeSet`](state::ChangeSet) between
//! them. The notification never contains the values. To get the values,
//! the subscriber reads them.
//!
//! Two rules control the design:
//!  - Publishing occurs on the mainloop task that owns the core, so no code
//!    here can block or await. A slow subscriber must never delay the chain.
//!  - A subscriber that stops reading must have a bounded cost. Thus the
//!    notifications merge into one pending change set for each
//!    subscription, and do not go into a queue. A subscriber that is late
//!    loses the sequence of the movements, but always knows that they
//!    occurred.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use lotusd_rpc as rpc;
use state::{Change, Movement};
use thunderdome::{Arena, Index};
use tokio::sync::mpsc;
use wire::{EnvelopeDigest, msg::NamespaceKey, subkey::SubkeyPath};

/// One type of change that a subscriber watches for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeSelector {
    /// All movements of the canonical head, whatever they changed.
    Head,
    /// Any change at any location under a namespace.
    Namespace(NamespaceKey),
    /// A change to the value at a path in a namespace. Matches in both
    /// directions: a write below the path, and a write above the path that
    /// also changes the path.
    Path {
        /// The namespace that contains the path.
        key: NamespaceKey,
        /// The path in the namespace.
        path: SubkeyPath,
    },
    /// One envelope leaves the canonical chain. This occurs when a reorg
    /// moves the chain to a branch that does not include the envelope.
    ///
    /// Fires one time only: an orphaned envelope never returns to the chain.
    /// Thus a subscriber that watches an envelope gets all the data there
    /// is, and can drop its handle. This is not the same as compaction: a
    /// pruned envelope is still an ancestor of the head, but the node no
    /// longer holds it.
    Orphaned(EnvelopeDigest),
}

impl ChangeSelector {
    /// Whether `movement` selects this selector. The caller gives only a
    /// movement that occurred, so [`ChangeSelector::Head`] does not need
    /// to check more.
    fn selects(&self, movement: &Movement) -> bool {
        match self {
            ChangeSelector::Head => true,
            ChangeSelector::Namespace(key) => movement.changes.touches(key, None),
            ChangeSelector::Path { key, path } => movement.changes.touches(key, Some(path)),
            ChangeSelector::Orphaned(digest) => movement.orphaned.contains(digest),
        }
    }
}

/// The changes that one subscription watches.
///
/// Never empty: a filter that selects nothing makes a subscription that
/// never fires. Thus each constructor starts with one selector, and the
/// `and_` builders add more selectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeFilter {
    first: ChangeSelector,
    rest: Vec<ChangeSelector>,
}

impl ChangeFilter {
    /// Every movement of the canonical head.
    pub fn head() -> Self {
        Self::of(ChangeSelector::Head)
    }

    /// Any change under `key`.
    pub fn namespace(key: NamespaceKey) -> Self {
        Self::of(ChangeSelector::Namespace(key))
    }

    /// Changes to the value at `path` in `key`.
    pub fn path(key: NamespaceKey, path: SubkeyPath) -> Self {
        Self::of(ChangeSelector::Path { key, path })
    }

    /// The envelope `digest` leaves the canonical chain.
    pub fn orphaned(digest: EnvelopeDigest) -> Self {
        Self::of(ChangeSelector::Orphaned(digest))
    }

    /// Also any change under `key`.
    pub fn and_namespace(self, key: NamespaceKey) -> Self {
        self.and(ChangeSelector::Namespace(key))
    }

    /// Also changes to the value at `path` in `key`.
    pub fn and_path(self, key: NamespaceKey, path: SubkeyPath) -> Self {
        self.and(ChangeSelector::Path { key, path })
    }

    /// Also the envelope `digest` leaves the canonical chain.
    pub fn and_orphaned(self, digest: EnvelopeDigest) -> Self {
        self.and(ChangeSelector::Orphaned(digest))
    }

    /// All selectors of this filter.
    pub fn selectors(&self) -> impl Iterator<Item = &ChangeSelector> {
        core::iter::once(&self.first).chain(&self.rest)
    }

    /// The selectors that `movement` matched. A woken subscriber uses this
    /// to find which of its selectors fired.
    pub fn matched<'a>(
        &'a self,
        movement: &'a Movement,
    ) -> impl Iterator<Item = &'a ChangeSelector> {
        self.selectors()
            .filter(|selector| selector.selects(movement))
    }

    /// Whether any selector matched.
    pub fn matches(&self, movement: &Movement) -> bool {
        self.selectors().any(|selector| selector.selects(movement))
    }

    fn of(selector: ChangeSelector) -> Self {
        Self {
            first: selector,
            rest: Vec::new(),
        }
    }

    fn and(mut self, selector: ChangeSelector) -> Self {
        self.rest.push(selector);
        self
    }
}

impl From<rpc::WatchSelector> for ChangeSelector {
    fn from(selector: rpc::WatchSelector) -> Self {
        match selector {
            rpc::WatchSelector::Head => ChangeSelector::Head,
            rpc::WatchSelector::Namespace(key) => ChangeSelector::Namespace(key),
            rpc::WatchSelector::Path(rpc::WatchPath { key, path }) => {
                ChangeSelector::Path { key, path }
            }
            rpc::WatchSelector::Orphaned(digest) => ChangeSelector::Orphaned(digest),
        }
    }
}

impl From<ChangeSelector> for ChangeFilter {
    fn from(selector: ChangeSelector) -> Self {
        Self::of(selector)
    }
}

/// The data that a subscriber gets when it is woken.
///
/// One notification can include many movements of the head. If a subscriber
/// was not reading when the chain moved, it gets the movements merged, not
/// in a queue. Thus `from` is the head in the last notification to the
/// subscriber, and `movement` contains all changes since then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeNotification {
    /// The head of the chain before these changes.
    pub from: EnvelopeDigest,
    /// The current head of the chain.
    pub head: EnvelopeDigest,
    /// All changes, not only the changes that the filter selected. Use
    /// [`ChangeFilter::matched`] to find which selectors fired.
    pub movement: Movement,
}

impl ChangeNotification {
    /// The notification in the format of the control protocol.
    ///
    /// The protocol has its own types, and does not encode the types of the
    /// daemon. The structure of a [`ChangeSet`] is internal. If it changes,
    /// a client must not need a rebuild.
    ///
    /// [`ChangeSet`]: state::ChangeSet
    pub fn to_wire(&self) -> rpc::Changed {
        rpc::Changed {
            from: self.from,
            head: self.head,
            changes: self
                .movement
                .changes
                .iter()
                .map(|(key, change)| {
                    let change = match change {
                        Change::Whole => rpc::NamespaceChange::Whole,
                        Change::Paths(paths) => rpc::NamespaceChange::Paths(paths.clone()),
                    };
                    (key.clone(), change)
                })
                .collect(),
            orphaned: self.movement.orphaned.clone(),
        }
    }
}

/// A registered subscription to the changes of the chain.
///
/// Dropping the handle deregisters the subscription: the core stops
/// matching against its filter and stops collecting changes for it. Thus a
/// subscriber that goes away (for example, a closed control connection or a
/// cancelled task) costs nothing after that time. The handle is not
/// `Clone`, because the notifications have one reader. To share a handle,
/// put it in an `Arc`. Then the deregistration occurs when the last owner
/// drops it.
#[derive(Debug)]
pub struct SubscriptionHandle {
    id: Index,
    opened_at: EnvelopeDigest,
    inner: Arc<SubscriptionInner>,
    wake: mpsc::Receiver<()>,
    registry: Weak<Mutex<Registry>>,
}

impl SubscriptionHandle {
    /// The head of the chain when this subscription was registered.
    ///
    /// The head did not move between the read of this head and the
    /// registration. Thus a subscriber that reads the state at this head
    /// gets a notification for each later change.
    pub fn opened_at(&self) -> EnvelopeDigest {
        self.opened_at
    }

    /// The filter of this subscription.
    pub fn filter(&self) -> &ChangeFilter {
        &self.inner.filter
    }

    /// The next notification, or `None` after the core is gone.
    ///
    /// Cancel-safe: `next` checks for a pending notification before it
    /// waits. Thus if a cancelled `next` drops a wake, no notification is
    /// lost.
    pub async fn next(&mut self) -> Option<ChangeNotification> {
        loop {
            if let Some(notification) = self.inner.take() {
                return Some(notification);
            }
            // A wake with no pending notification is normal: the publisher
            // merges before it wakes, so an earlier wake can already have
            // delivered the changes for this wake.
            self.wake.recv().await?;
        }
    }
}

impl Drop for SubscriptionHandle {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            lock(&registry).subscribers.remove(self.id);
        }
    }
}

/// The subscriptions that a core publishes to.
///
/// Each subscription that this returns shares the registry. Thus a dropped
/// subscription deregisters itself without a request through the mainloop.
#[derive(Debug, Default)]
pub struct Subscriptions(Arc<Mutex<Registry>>);

impl Subscriptions {
    /// Registers `filter`, with `opened_at` as its start head.
    pub fn register(&self, filter: ChangeFilter, opened_at: EnvelopeDigest) -> SubscriptionHandle {
        // One wake has the same effect as ten: a wake only signals that a
        // change is pending. The pending change set contains the details.
        let (wake, rx) = mpsc::channel(1);
        let inner = Arc::new(SubscriptionInner {
            filter,
            pending: Mutex::new(None),
        });

        let id = lock(&self.0).subscribers.insert(Subscriber {
            inner: Arc::clone(&inner),
            wake,
        });

        SubscriptionHandle {
            id,
            opened_at,
            inner,
            wake: rx,
            registry: Arc::downgrade(&self.0),
        }
    }

    /// Wakes each subscription whose filter selects `movement`.
    ///
    /// Called only when the head moved, from `from` to `head`. Never blocks
    /// and never awaits: the mainloop publishes. For a subscriber that is not
    /// reading, the changes only collect.
    pub fn publish(&self, from: EnvelopeDigest, head: EnvelopeDigest, movement: &Movement) {
        lock(&self.0)
            .subscribers
            .iter()
            .map(|(_, subscriber)| subscriber)
            .filter(|subscriber| subscriber.inner.filter.matches(movement))
            .for_each(|subscriber| subscriber.push(from, head, movement));
    }

    /// The number of registered subscriptions.
    pub fn count(&self) -> usize {
        lock(&self.0).subscribers.len()
    }
}

/// All registered subscriptions.
///
/// An arena, not a map: the only operations are register and deregister.
/// The arena indices are generational, so the index of an earlier
/// subscription cannot remove a later subscription that uses the same slot.
#[derive(Debug, Default)]
struct Registry {
    subscribers: Arena<Subscriber>,
}

/// One subscription, as the publisher holds it.
///
/// The sender of the wake channel is here, not in the shared
/// [`SubscriptionInner`], so that it closes when the core goes away. Then
/// the handle holds a receiver with no senders. This stops
/// [`SubscriptionHandle::next`], so it does not wait for a chain that
/// cannot advance.
#[derive(Debug)]
struct Subscriber {
    inner: Arc<SubscriptionInner>,
    wake: mpsc::Sender<()>,
}

/// The data that a [`SubscriptionHandle`] and its publisher share.
#[derive(Debug)]
struct SubscriptionInner {
    filter: ChangeFilter,
    /// The changes since the last read by the subscriber. They are merged,
    /// not queued, so a subscriber that stops reading costs one change set,
    /// for any length of time.
    pending: Mutex<Option<ChangeNotification>>,
}

impl SubscriptionInner {
    fn take(&self) -> Option<ChangeNotification> {
        lock(&self.pending).take()
    }
}

impl Subscriber {
    /// Merges a movement into the pending changes and wakes the subscriber.
    fn push(&self, from: EnvelopeDigest, head: EnvelopeDigest, movement: &Movement) {
        // Merge before the wake, so the woken subscriber always finds all
        // the changes for the wake.
        {
            let mut pending = lock(&self.inner.pending);
            if let Some(accumulated) = pending.as_mut() {
                // `from` stays at the start of the oldest unread movement.
                accumulated.head = head;
                accumulated.movement.merge(movement);
            } else {
                *pending = Some(ChangeNotification {
                    from,
                    head,
                    movement: movement.clone(),
                });
            }
        }

        // A full channel already holds a wake, which has the same meaning.
        // A closed channel means that the subscriber is in drop and will
        // deregister.
        let _ = self.wake.try_send(());
    }
}

/// Locks `mutex`. If the lock is poisoned, gets the guard from it.
///
/// No code here holds a lock across an await or leaves partly updated data.
/// Thus a panic in other code cannot leave inconsistent data here.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use wire::{
        Msg,
        msg::{SetNamespace, SetNamespaceKey, Value},
        subkey::Subkey,
    };

    use super::*;

    fn digest(byte: u8) -> EnvelopeDigest {
        EnvelopeDigest::from_bytes([byte; 32])
    }

    fn key(k: &str) -> NamespaceKey {
        NamespaceKey::try_new(k).unwrap()
    }

    fn keys(segments: &[&str]) -> SubkeyPath {
        SubkeyPath::try_new(
            segments
                .iter()
                .map(|k| Subkey::Key((*k).to_string()))
                .collect(),
        )
        .unwrap()
    }

    /// The movement that a whole-namespace write to `k` makes.
    fn wrote_namespace(k: &str) -> Movement {
        let mut movement = Movement::default();
        movement.changes.record(&Msg::SetNamespace(SetNamespace {
            prev: digest(0),
            key: key(k),
            namespace: wire::msg::Namespace {
                value: Value::Int(1),
            },
        }));
        movement
    }

    /// The movement that a write to `path` in `k` makes.
    fn wrote_path(k: &str, path: SubkeyPath) -> Movement {
        let mut movement = Movement::default();
        movement
            .changes
            .record(&Msg::SetNamespaceKey(SetNamespaceKey {
                prev: digest(0),
                key: key(k),
                path,
                value: Some(Value::Int(1)),
            }));
        movement
    }

    /// The movement that a reorg past the envelope at `byte` makes.
    fn orphaned(byte: u8) -> Movement {
        Movement {
            orphaned: [digest(byte)].into(),
            ..Movement::default()
        }
    }

    #[tokio::test]
    async fn a_namespace_subscription_is_woken_by_a_change_under_it() {
        let subscriptions = Subscriptions::default();
        let mut subscription = subscriptions.register(ChangeFilter::namespace(key("a")), digest(1));

        subscriptions.publish(digest(1), digest(2), &wrote_path("a", keys(&["host"])));

        let notification = subscription.next().await.unwrap();
        assert_eq!(notification.from, digest(1));
        assert_eq!(notification.head, digest(2));
        assert!(notification.movement.changes.touches(&key("a"), None));
    }

    /// This is the purpose of path selectors: a write to a different path in
    /// the same namespace does not wake the subscriber.
    #[tokio::test]
    async fn a_path_subscription_sleeps_through_a_sibling_write() {
        let subscriptions = Subscriptions::default();
        let mut subscription =
            subscriptions.register(ChangeFilter::path(key("a"), keys(&["host"])), digest(1));

        subscriptions.publish(digest(1), digest(2), &wrote_path("a", keys(&["port"])));

        // No change is pending, and no wake is sent. Dropping the publisher
        // ends the wait.
        drop(subscriptions);
        assert!(subscription.next().await.is_none());
    }

    /// A subscriber gets notifications only when the head moves, so an
    /// empty change set also wakes it.
    #[tokio::test]
    async fn a_head_subscription_is_woken_by_any_movement() {
        let subscriptions = Subscriptions::default();
        let mut subscription = subscriptions.register(ChangeFilter::head(), digest(1));

        subscriptions.publish(digest(1), digest(2), &Movement::default());

        assert_eq!(subscription.next().await.unwrap().head, digest(2));
    }

    #[tokio::test]
    async fn a_filter_reports_which_of_its_selectors_fired() {
        let subscriptions = Subscriptions::default();
        let filter = ChangeFilter::namespace(key("a")).and_namespace(key("b"));
        let mut subscription = subscriptions.register(filter, digest(1));

        subscriptions.publish(digest(1), digest(2), &wrote_namespace("b"));

        let notification = subscription.next().await.unwrap();
        let matched: Vec<_> = subscription
            .filter()
            .matched(&notification.movement)
            .collect();
        assert_eq!(matched, [&ChangeSelector::Namespace(key("b"))]);
    }

    /// A subscriber that was not reading gets the movements merged into one
    /// notification that includes all of them, not a queue to read through.
    #[tokio::test]
    async fn movements_merge_while_a_subscriber_is_not_reading() {
        let subscriptions = Subscriptions::default();
        let mut subscription = subscriptions.register(ChangeFilter::head(), digest(1));

        subscriptions.publish(digest(1), digest(2), &wrote_namespace("a"));
        subscriptions.publish(digest(2), digest(3), &wrote_namespace("b"));
        subscriptions.publish(digest(3), digest(4), &wrote_namespace("c"));

        let notification = subscription.next().await.unwrap();
        // Includes all movements, not only the last.
        assert_eq!(notification.from, digest(1));
        assert_eq!(notification.head, digest(4));
        assert!(notification.movement.changes.touches(&key("a"), None));
        assert!(notification.movement.changes.touches(&key("b"), None));
        assert!(notification.movement.changes.touches(&key("c"), None));

        // Read: the earlier changes are not delivered twice.
        drop(subscriptions);
        assert!(subscription.next().await.is_none());
    }

    #[tokio::test]
    async fn an_orphan_subscription_is_woken_when_its_envelope_leaves() {
        let subscriptions = Subscriptions::default();
        let mut subscription = subscriptions.register(ChangeFilter::orphaned(digest(7)), digest(1));

        subscriptions.publish(digest(1), digest(2), &orphaned(7));

        let notification = subscription.next().await.unwrap();
        assert!(notification.movement.orphaned.contains(&digest(7)));
    }

    /// An orphaned envelope that is not watched does not wake the subscriber.
    #[tokio::test]
    async fn an_orphan_subscription_sleeps_through_another_envelope_leaving() {
        let subscriptions = Subscriptions::default();
        let mut subscription = subscriptions.register(ChangeFilter::orphaned(digest(7)), digest(1));

        subscriptions.publish(digest(1), digest(2), &orphaned(8));

        drop(subscriptions);
        assert!(subscription.next().await.is_none());
    }

    /// A change that orphans nothing also does not wake it, however much
    /// state it changed.
    #[tokio::test]
    async fn an_orphan_subscription_sleeps_through_an_ordinary_write() {
        let subscriptions = Subscriptions::default();
        let mut subscription = subscriptions.register(ChangeFilter::orphaned(digest(7)), digest(1));

        subscriptions.publish(digest(1), digest(2), &wrote_namespace("a"));

        drop(subscriptions);
        assert!(subscription.next().await.is_none());
    }

    /// While the subscriber is not reading, orphans collect together with
    /// the changes.
    #[tokio::test]
    async fn orphans_merge_while_a_subscriber_is_not_reading() {
        let subscriptions = Subscriptions::default();
        let mut subscription = subscriptions.register(ChangeFilter::head(), digest(1));

        subscriptions.publish(digest(1), digest(2), &orphaned(7));
        subscriptions.publish(digest(2), digest(3), &wrote_namespace("a"));
        subscriptions.publish(digest(3), digest(4), &orphaned(8));

        let notification = subscription.next().await.unwrap();
        assert_eq!(
            notification.movement.orphaned,
            [digest(7), digest(8)].into()
        );
        assert!(notification.movement.changes.touches(&key("a"), None));
    }

    #[tokio::test]
    async fn dropping_a_subscription_deregisters_it() {
        let subscriptions = Subscriptions::default();
        let one = subscriptions.register(ChangeFilter::head(), digest(1));
        let two = subscriptions.register(ChangeFilter::namespace(key("a")), digest(1));
        assert_eq!(subscriptions.count(), 2);

        drop(one);
        assert_eq!(subscriptions.count(), 1);

        drop(two);
        assert_eq!(subscriptions.count(), 0);
    }

    /// Deregistration must work when the publisher is gone: the core can go
    /// away first.
    #[tokio::test]
    async fn a_subscription_outliving_the_publisher_drops_cleanly() {
        let subscriptions = Subscriptions::default();
        let subscription = subscriptions.register(ChangeFilter::head(), digest(1));

        drop(subscriptions);
        drop(subscription);
    }

    /// A notification that was pending when the publisher went away is
    /// still delivered. After that, the subscription ends.
    #[tokio::test]
    async fn a_pending_notification_survives_the_publisher() {
        let subscriptions = Subscriptions::default();
        let mut subscription = subscriptions.register(ChangeFilter::head(), digest(1));

        subscriptions.publish(digest(1), digest(2), &wrote_namespace("a"));
        drop(subscriptions);

        assert_eq!(subscription.next().await.unwrap().head, digest(2));
        assert!(subscription.next().await.is_none());
    }
}
