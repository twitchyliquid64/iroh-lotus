//! The storage for ledger state.
//!
//! [`Storage`] is a content-addressed version store. The store keeps each
//! version of the state under the digest of the envelope that produced it.
//! The store has no concept of a *current* head. The caller decides which
//! chain is important. Thus many ledgers can use one backend at the same
//! time, and they share the entries that they have in common. Examples:
//!  - A chain and the rewrite that recovers from it.
//!  - Forks that are compared with each other.
//!  - An old position that is kept open for reads.
//!
//! Versions accumulate until [`retain`](Storage::retain) prunes them.
//!
//! The store also keeps the envelope log. The log contains the envelopes,
//! stored by digest and indexed by parent through
//! [`children`](Storage::children). The log stamps each envelope with a
//! [`StoredAt`]: the time when *this* node first saw the envelope. Fork
//! resolution walks the log, and a node gossips from the log. Versions are
//! only the result of applying the log, and the store can derive a pruned
//! version from the log again. Versions contain only namespaces. The config
//! of the ledger is also ordinary namespace data under a reserved key. The
//! store does not keep it separately.
//!
//! The interface is namespace-granular and path-granular on purpose. A
//! backend can keep state on disk and load only the data that an envelope
//! changes. Thus, to apply a message costs O(path), not O(state).
//!
//! Validation occurs above this crate. The caller validates
//! [`NamespaceOp::Delete`], [`NamespaceOp::SetAt`], and
//! [`NamespaceOp::AmendAt`] against [`Storage::resolve`] before it sends
//! them. Thus backends apply them mechanically. Every backend must pass the
//! [`conformance`] suite, so two backends cannot disagree about the result
//! of a commit.
//!
//! The crate has two backends. [`MemStorage`] keeps all state in memory.
//! `SqliteStorage` keeps it in an SQLite file, and is behind the default
//! feature `sqlite`. A crate that needs only the pure helpers in [`value`]
//! turns the default features off, and builds no SQLite.

use wire::{
    Envelope, EnvelopeDigest,
    msg::{AmendOp, Namespace, NamespaceKey, Value},
    subkey::{Subkey, SubkeyPath},
};

pub mod conformance;
mod log;
mod mem;
#[cfg(feature = "sqlite")]
pub mod sqlite;
pub mod value;

pub use log::{LogEntry, StoredAt};
pub use mem::MemStorage;
#[cfg(feature = "sqlite")]
pub use sqlite::SqliteStorage;

/// The kind of a node in the value tree of a namespace, without its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    /// A [`Value::Map`].
    Map,
    /// A [`Value::Array`].
    Array,
    /// Any other [`Value`]. A walk cannot go through it.
    Leaf,
}

/// The contents of a node as a count or as names, not materialized. A
/// reader uses this to get the size or the keys of a container without the
/// values in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueMeta {
    /// A leaf contains nothing that a path can address.
    Leaf,
    /// The number of entries in an array. Its keys are `0..len`.
    Array { len: u64 },
    /// A map's entry keys, in key order.
    Map { keys: Vec<String> },
}

/// How far a walk down the value tree of a namespace got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// Every segment resolved. Contains the kind of the terminal node.
    Node(NodeKind),
    /// The walk stopped early: the segment at `depth` addressed nothing.
    /// `at` is the kind of the container where the walk stopped. The shape
    /// of the segment matched it. If not, the result is a
    /// [`Resolution::Mismatch`].
    Missing { depth: usize, at: NodeKind },
    /// The walk stopped early: the segment at `depth` does not fit the
    /// node that it reached. The segment is a key into a non-map, an index
    /// into a non-array, or a step through a leaf.
    Mismatch { depth: usize },
}

/// The single namespace write that a commit contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamespaceOp {
    /// Writes a whole namespace, creating or overwriting it.
    Put(NamespaceKey, Namespace),
    /// Removes a namespace. Pre-validated: the namespace exists in the
    /// parent version.
    Delete(NamespaceKey),
    /// Sets or clears one value nested in a namespace. Its siblings do not
    /// change. Pre-validated with [`Storage::resolve`]:
    ///  - The namespace exists.
    ///  - Every parent resolves.
    ///  - The shapes match.
    ///  - A missing terminal is always a new key set into a map.
    SetAt {
        key: NamespaceKey,
        path: SubkeyPath,
        /// The value to write, or `None` to remove the value at `path`.
        /// When an array element is removed, the later indices move down.
        value: Option<Value>,
    },
    /// Amends one value nested in a namespace in place. Its siblings do not
    /// change. Pre-validated with [`Storage::resolve`] and
    /// [`Storage::value_at`]:
    ///  - The namespace exists.
    ///  - Every parent resolves.
    ///  - The path addresses a value that the op can amend:
    ///     - For [`AmendOp::AppendEntry`], an array, or a missing key
    ///       under a map.
    ///     - For [`AmendOp::IncrementDecrement`], an integer whose sum
    ///       clamps or stays in `i64`. The bounds are not inverted.
    ///     - For [`AmendOp::DeleteMatching`], a map or array. The predicate
    ///       can match none of its entries.
    AmendAt {
        key: NamespaceKey,
        /// The path to the value to amend, or `None` to amend the whole
        /// value of the namespace.
        path: Option<SubkeyPath>,
        op: AmendOp,
    },
}

/// A storage backend for the log of messages and the state at each of their
/// digests.
///
/// Implementations only store. The caller decides if an envelope can
/// apply. This keeps every backend in agreement. Two contracts follow:
///
/// - The pre-validated contract on [`NamespaceOp`]: an op that does not
///   fit the version it is applied to is a broken invariant, never an
///   error.
/// - A head that the store does not hold is also a broken invariant. The
///   exception is [`contains_version`](Storage::contains_version), the
///   existence check that a ledger uses when it opens. A ledger must only
///   use the store it was opened from. [`retain`](Storage::retain) must
///   keep every head that is still in use.
pub trait Storage {
    type Error: core::error::Error + Send + Sync + 'static;

    /// Whether the store holds an envelope with the given digest.
    fn contains_version(&self, head: EnvelopeDigest) -> Result<bool, Self::Error>;

    /// Walks `path` from the root of the namespace stored under `key` in
    /// the version at `head`. Returns `None` if that version does not
    /// contain the namespace. The empty path resolves to the root.
    ///
    /// The apply path uses this method. The default materializes the
    /// namespace and walks it in memory. A backend that stores the tree
    /// decomposed should override it with an O(path) lookup.
    fn resolve(
        &self,
        head: EnvelopeDigest,
        key: &NamespaceKey,
        path: &[Subkey],
    ) -> Result<Option<Resolution>, Self::Error> {
        Ok(self
            .namespace(head, key)?
            .map(|namespace| value::resolve(&namespace.value, path)))
    }

    /// Materializes the value at `path` in the namespace stored under
    /// `key` in the version at `head`. Returns `None` if that version does
    /// not contain the namespace or the path stops early. The empty path
    /// materializes the whole value of the namespace.
    ///
    /// The apply path uses this method where the kinds from
    /// [`resolve`](Storage::resolve) are not sufficient. For example, an
    /// increment must read the integer that it amends. The default
    /// materializes the namespace and walks it in memory. A backend that
    /// stores the tree decomposed should override it with an
    /// O(path + value) lookup.
    fn value_at(
        &self,
        head: EnvelopeDigest,
        key: &NamespaceKey,
        path: &[Subkey],
    ) -> Result<Option<Value>, Self::Error> {
        Ok(self
            .namespace(head, key)?
            .and_then(|namespace| value::walk(&namespace.value, path).cloned()))
    }

    /// Returns the contents of the value at `path` in the namespace stored
    /// under `key` in the version at `head`. Returns `None` if that version
    /// does not contain the namespace or the path stops early. The empty
    /// path addresses the whole value of the namespace.
    ///
    /// This is [`value_at`](Storage::value_at) for a reader that wants the
    /// size or the keys of a container, not the container. The method
    /// materializes nothing below the addressed node.
    ///
    /// The default materializes the namespace and walks it in memory. A
    /// backend that stores the tree decomposed should override it.
    fn meta_at(
        &self,
        head: EnvelopeDigest,
        key: &NamespaceKey,
        path: &[Subkey],
    ) -> Result<Option<ValueMeta>, Self::Error> {
        Ok(self
            .namespace(head, key)?
            .and_then(|namespace| value::walk(&namespace.value, path).map(value::meta)))
    }

    /// Materializes the whole namespace stored under `key` in the version
    /// at `head`. The cost is O(namespace). Reads and checkpoints use it.
    /// The apply path never needs it.
    fn namespace(
        &self,
        head: EnvelopeDigest,
        key: &NamespaceKey,
    ) -> Result<Option<Namespace>, Self::Error>;

    /// Streams every namespace in the version at `head`, in key order.
    fn namespaces(
        &self,
        head: EnvelopeDigest,
    ) -> impl Iterator<Item = Result<(NamespaceKey, Namespace), Self::Error>>;

    /// Streams the key of every namespace in the version at `head`, in
    /// key order.
    ///
    /// The default materializes each namespace to get its key. A backend
    /// that stores the keys separately from their values should override
    /// it.
    fn namespace_keys(
        &self,
        head: EnvelopeDigest,
    ) -> impl Iterator<Item = Result<NamespaceKey, Self::Error>> {
        self.namespaces(head).map(|entry| entry.map(|(key, _)| key))
    }

    /// Derives the version at `head` by applying `op` to the version at
    /// `parent`. The operation is atomic: a crash must never leave a
    /// half-written version. The parent version does not change, because
    /// other ledgers can use it.
    fn commit(
        &mut self,
        parent: EnvelopeDigest,
        head: EnvelopeDigest,
        op: NamespaceOp,
    ) -> Result<(), Self::Error>;

    /// Installs `namespaces` as the version at `head`. This is the `Init`
    /// that opens a chain. Versions of other chains do not change.
    fn install(
        &mut self,
        head: EnvelopeDigest,
        namespaces: impl IntoIterator<Item = (NamespaceKey, Namespace)>,
    ) -> Result<(), Self::Error>;

    /// Drops every version whose head is not in `keep`. This garbage
    /// collection limits the growth of a store. Data that a kept version
    /// shares with a pruned version must stay. The envelope log is not a
    /// version, and this method does not change it. Compaction prunes the
    /// log.
    fn retain(&mut self, keep: &[EnvelopeDigest]) -> Result<(), Self::Error>;

    /// Stores `envelope` in the log under `digest`. The method indexes it
    /// under its `prev` for [`children`](Storage::children) and stamps it
    /// with the time when the node first saw it.
    ///
    /// The backend must persist the whole [`Envelope`], with its
    /// verification status. The status is *not* part of the canonical CBOR
    /// encoding of the envelope, and not part of its digest. A backend that
    /// keeps envelopes as encoded bytes must store the status with them and
    /// attach it again on read. Fork resolution uses the status. If the
    /// status resets to `Unchecked` on a round-trip, a different fork can
    /// win after a restart. A second store under the same digest replaces
    /// the record. A caller does this to upgrade the status after it
    /// verifies the envelope.
    ///
    /// The [`StoredAt`] does not change when the record is replaced. It
    /// records when this node first saw the envelope, not when the record
    /// was last written. If the status is upgraded an hour later, the
    /// envelope must not look an hour younger. The value is only local
    /// bookkeeping. See [`StoredAt`] for why no consensus decision may use
    /// it.
    fn put_envelope(
        &mut self,
        digest: EnvelopeDigest,
        envelope: Envelope,
    ) -> Result<(), Self::Error>;

    /// The envelope stored under `digest` and the time when the log first
    /// stored it. Returns `None` if the log does not contain the envelope.
    fn logged_envelope(&self, digest: EnvelopeDigest) -> Result<Option<LogEntry>, Self::Error>;

    /// The envelope stored under `digest`, exactly as stored, with its
    /// verification status. Returns `None` if the log does not contain the
    /// envelope.
    ///
    /// Use this for reads that do not need the arrival time. All reads on
    /// the apply path are of this type.
    fn envelope(&self, digest: EnvelopeDigest) -> Result<Option<Envelope>, Self::Error> {
        Ok(self.logged_envelope(digest)?.map(|entry| entry.envelope))
    }

    /// Removes the envelope stored under `digest` from the log, and removes
    /// it from the [`children`](Storage::children) index of its parent. If
    /// the envelope is not stored, this method does nothing.
    ///
    /// Use this for envelopes that are proven never to be canonical.
    /// Rejection is deterministic, so the log does not need to keep them.
    fn remove_envelope(&mut self, digest: EnvelopeDigest) -> Result<(), Self::Error>;

    /// The digests of every stored envelope whose `prev` is `parent`, in
    /// ascending digest order. Fork resolution uses the order: the first
    /// child is the preferred winner of the fork.
    fn children(
        &self,
        parent: EnvelopeDigest,
    ) -> impl Iterator<Item = Result<EnvelopeDigest, Self::Error>>;

    /// The `prev` of the envelope stored under `digest`. Returns `None` if
    /// the log does not contain the envelope, or if the envelope has no
    /// parent (an `Init`).
    ///
    /// This is one step of a chain walk, and a walk has many steps. The
    /// default reads and decodes the whole envelope for one field. A
    /// backend that keeps `prev` separately from the envelope should
    /// override this with a lookup that reads nothing else.
    fn parent(&self, digest: EnvelopeDigest) -> Result<Option<EnvelopeDigest>, Self::Error> {
        Ok(self
            .envelope(digest)?
            .and_then(|envelope| envelope.payload().prev_digest().copied()))
    }
}
