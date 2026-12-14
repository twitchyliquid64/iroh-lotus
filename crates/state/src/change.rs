//! The changes that a head movement made.
//!
//! A [`ChangeSet`] is a summary of the namespaces and paths that a run of
//! envelopes touched. A [`ChangeDiffer`] derives a change set from the log,
//! reorgs included. Callers use the summary to find the state that they must
//! read again. The summary is intentionally not a diff of values.

use std::collections::{BTreeMap, BTreeSet};

use storage::Storage;
use wire::{Envelope, EnvelopeDigest, Msg, msg::NamespaceKey, subkey::SubkeyPath};

use crate::Error;

/// The changes inside one namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The namespace was written, removed, or amended at its root. Thus any
    /// value under it can be different.
    Whole,
    /// Only these paths were touched. The set is never empty: a namespace
    /// that was not touched is not in the [`ChangeSet`]. No path in the set
    /// is a prefix of another path. The set keeps the shallowest path and
    /// drops the deeper paths that the shallowest path covers.
    Paths(BTreeSet<SubkeyPath>),
}

/// The namespaces and paths that a run of envelopes touched.
///
/// The set is an over-approximation, and it must stay one:
///  - A value that is written with its current value still appears here.
///  - An append records the array, not the index that it created.
///
/// Reorgs are summarised in the same way. The set contains the changes of
/// the branch that was left and of the branch that was taken, because a
/// reader must examine both again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangeSet(BTreeMap<NamespaceKey, Change>);

impl ChangeSet {
    /// Whether nothing was touched.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the changes in `key`, or `None` if `key` did not change.
    pub fn get(&self, key: &NamespaceKey) -> Option<&Change> {
        self.0.get(key)
    }

    /// Returns each namespace that was touched and its changes, in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&NamespaceKey, &Change)> {
        self.0.iter()
    }

    /// Whether the value at `path` in `key` may have changed. If `path` is
    /// `None`, the question is about the whole namespace.
    ///
    /// Paths match in both directions. A write to `servers[0].host` is a
    /// change to a watcher of `servers`. A replacement of all of `servers`
    /// is a change to a watcher of `servers[0].host`. A path does not match
    /// only if it diverges from every recorded path, for example a sibling
    /// path in the same namespace.
    pub fn touches(&self, key: &NamespaceKey, path: Option<&SubkeyPath>) -> bool {
        match (self.0.get(key), path) {
            (None, _) => false,
            (Some(Change::Whole), _) | (Some(Change::Paths(_)), None) => true,
            (Some(Change::Paths(paths)), Some(path)) => {
                paths.iter().any(|touched| overlaps(touched, path))
            }
        }
    }

    /// Records everything `msg` touches.
    pub fn record(&mut self, msg: &Msg) {
        match msg {
            Msg::Init(init) => init
                .state
                .namespaces
                .keys()
                .for_each(|key| self.touch(key, None)),
            Msg::SetNamespace(set) => self.touch(&set.key, None),
            Msg::DeleteNamespace(del) => self.touch(&del.key, None),
            Msg::SetNamespaceKey(set) => self.touch(&set.key, Some(&set.path)),
            // An amend without a path changes the whole value of the namespace.
            Msg::AmendNamespaceKey(amend) => self.touch(&amend.key, amend.path.as_ref()),
        }
    }

    /// Folds `other` into this set.
    pub fn merge(&mut self, other: &ChangeSet) {
        other.0.iter().for_each(|(key, change)| match change {
            Change::Whole => self.touch(key, None),
            Change::Paths(paths) => paths.iter().for_each(|path| self.touch(key, Some(path))),
        });
    }

    /// Records a change to `path` in `key`. `None` records a change to the
    /// whole namespace, which replaces the paths already recorded under it.
    fn touch(&mut self, key: &NamespaceKey, path: Option<&SubkeyPath>) {
        let Some(path) = path else {
            self.0.insert(key.clone(), Change::Whole);
            return;
        };
        // The new entry starts with the path, not empty, so `Paths` is never
        // empty, not even for a moment. The arm below then finds that the
        // path is already covered and does not change it.
        match self
            .0
            .entry(key.clone())
            .or_insert_with(|| Change::Paths([path.clone()].into()))
        {
            Change::Whole => {}
            Change::Paths(paths) if paths.iter().any(|touched| covers(touched, path)) => {}
            Change::Paths(paths) => {
                paths.retain(|touched| !covers(path, touched));
                paths.insert(path.clone());
            }
        }
    }
}

/// Whether two paths address overlapping state: one path is a prefix of the
/// other, or the paths are equal.
fn overlaps(a: &SubkeyPath, b: &SubkeyPath) -> bool {
    a.as_ref().iter().zip(b.as_ref()).all(|(a, b)| a == b)
}

/// Whether `a` covers `b`: all the state that `b` addresses is under `a`, or
/// the paths are equal. If `a` is recorded, a record of `b` adds nothing.
fn covers(a: &SubkeyPath, b: &SubkeyPath) -> bool {
    a.as_ref().len() <= b.as_ref().len() && overlaps(a, b)
}

/// The result of one movement of the canonical head.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Movement {
    /// The envelopes that a reorg removed from the canonical path. Empty if
    /// the head only moved forward.
    ///
    /// An envelope in this set never returns to the chain. Fork resolution
    /// ranks siblings by `(weight, digest)`. Both values are fixed when an
    /// envelope is stored, and the sibling that won is still in the log.
    /// Thus the result of that fork cannot change, and the result of a fork
    /// among the descendants of the envelope cannot change.
    pub orphaned: BTreeSet<EnvelopeDigest>,
    /// The changes of the movement. The set includes the changes of the
    /// branch that was left and of the branch that was taken.
    pub changes: ChangeSet,
}

impl Movement {
    /// Folds a later movement into this one, so that one movement describes
    /// both. A reader that missed movements uses this to catch up in one step.
    ///
    /// Orphans accumulate. This is exact, not approximate, because an
    /// envelope never returns to the chain. That rule holds only while the
    /// verification status of a stored envelope is never raised in place.
    /// [`Storage::put_envelope`] permits a caller to do this. If a caller
    /// does, a loser can get more weight than the sibling that won. Then an
    /// envelope that one movement orphaned can be canonical again after the
    /// next movement.
    ///
    /// [`Storage::put_envelope`]: storage::Storage::put_envelope
    pub fn merge(&mut self, next: &Movement) {
        self.changes.merge(&next.changes);
        self.orphaned.extend(&next.orphaned);
    }

    /// Whether the movement did not change or orphan anything.
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty() && self.orphaned.is_empty()
    }
}

/// Derives the [`Movement`] between two canonical heads.
///
/// Open the differ at the head before a run of envelopes is ingested. Then
/// diff it against the head after the run. Thus a caller keeps a differ
/// across [`Chain::insert_batch`](crate::Chain::insert_batch) and diffs
/// after the insert.
///
/// The differ walks the two heads back through the log together until they
/// reach their last common envelope. It records all envelopes above that
/// envelope on the two sides: the changes that leaving the old branch undoes,
/// and the changes that taking the new branch makes. Because the differ walks
/// both sides together, the cost is the distance to the common envelope, not
/// the length of the chain. In the usual case, the head only moved forward,
/// and the walk stops when the new branch reaches the old head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeDiffer {
    from: EnvelopeDigest,
}

impl ChangeDiffer {
    /// Opens a differ at `from`, the head before the ingest.
    pub fn opened_at(from: EnvelopeDigest) -> Self {
        Self { from }
    }

    /// The head at which this differ was opened.
    pub fn from(&self) -> EnvelopeDigest {
        self.from
    }

    /// Returns the movement from the head at which this differ was opened
    /// to `to`.
    ///
    /// The two heads must be on the same chain. If their branches have no
    /// common ancestor in the log, the result is [`Error::Diverged`],
    /// because the envelopes between the heads are not known.
    pub fn diff<S: Storage>(
        &self,
        storage: &S,
        to: EnvelopeDigest,
    ) -> Result<Movement, Error<S::Error>> {
        let mut undone = Branch::opened(self.from);
        let mut made = Branch::opened(to);

        let meet = loop {
            if let Some(meet) = undone.meet(&made) {
                break meet;
            }
            // Both sides step in each round. If neither side can step, the
            // two branches reached the end of the log with no common envelope.
            let undone_moved = undone.step(storage)?;
            let made_moved = made.step(storage)?;
            if !undone_moved && !made_moved {
                return Err(Error::Diverged {
                    from: self.from,
                    to,
                });
            }
        };

        // The undone walk is the orphan list. Those envelopes were on the
        // canonical path, and the new canonical path does not include them.
        let mut movement = Movement::default();
        undone.above(meet).for_each(|(digest, envelope)| {
            movement.orphaned.insert(digest);
            movement.changes.record(envelope.payload());
        });
        made.above(meet)
            .for_each(|(_, envelope)| movement.changes.record(envelope.payload()));
        Ok(movement)
    }
}

/// The position of the walk of a branch down the log.
#[derive(Debug, Clone, Copy)]
enum Cursor {
    /// The digest to read next.
    At(EnvelopeDigest),
    /// The walk cannot continue. The value is the stop position: `None` at
    /// the root, or the digest that is not in the log.
    End(Option<EnvelopeDigest>),
}

/// One side of the walk: the envelopes from a head down to the current
/// position of the walk, head first.
#[derive(Debug)]
struct Branch {
    walked: Vec<(EnvelopeDigest, Envelope)>,
    cursor: Cursor,
    reached: BTreeSet<EnvelopeDigest>,
}

impl Branch {
    fn opened(head: EnvelopeDigest) -> Self {
        Self {
            walked: Vec::new(),
            cursor: Cursor::At(head),
            reached: BTreeSet::from([head]),
        }
    }

    /// The digests that this branch has reached, head first, read or not.
    fn reached(&self) -> impl Iterator<Item = EnvelopeDigest> {
        self.walked
            .iter()
            .map(|(digest, _)| *digest)
            .chain(match self.cursor {
                Cursor::At(digest) | Cursor::End(Some(digest)) => Some(digest),
                Cursor::End(None) => None,
            })
    }

    /// The nearest digest that both branches have reached, after they meet.
    ///
    /// Each digest that the branches share is a common ancestor, and the
    /// ancestors form one path. Thus the first shared digest that this branch
    /// reached is also the nearest for the other branch.
    fn meet(&self, other: &Self) -> Option<EnvelopeDigest> {
        self.reached().find(|digest| other.reached.contains(digest))
    }

    /// Reads the envelope at the cursor and moves to its parent. Returns
    /// `false` when the walk cannot continue.
    fn step<S: Storage>(&mut self, storage: &S) -> Result<bool, Error<S::Error>> {
        let Cursor::At(digest) = self.cursor else {
            return Ok(false);
        };
        // If the log does not contain the digest, the walk stops at the
        // digest and keeps it. The other branch can still reach the same
        // envelope and make it the meeting point.
        let Some(envelope) = storage.envelope(digest).map_err(Error::Storage)? else {
            self.cursor = Cursor::End(Some(digest));
            return Ok(false);
        };

        self.cursor = match envelope.payload().prev_digest() {
            Some(prev) => {
                self.reached.insert(*prev);
                Cursor::At(*prev)
            }
            None => Cursor::End(None),
        };
        self.walked.push((digest, envelope));
        Ok(matches!(self.cursor, Cursor::At(_)))
    }

    /// The envelopes that this branch walked above `meet`. These are all
    /// that the branch adds to the change set.
    fn above(&self, meet: EnvelopeDigest) -> impl Iterator<Item = (EnvelopeDigest, &Envelope)> {
        self.walked
            .iter()
            .take_while(move |(digest, _)| *digest != meet)
            .map(|(digest, envelope)| (*digest, envelope))
    }
}

#[cfg(test)]
mod tests {
    use storage::MemStorage;
    use wire::{
        Msg,
        msg::{
            AmendNamespaceKey, AmendOp, DeleteNamespace, FullCheckpoint, IncrementDecrement,
            InitMsg, Namespace, SetNamespace, SetNamespaceKey, Value,
        },
        subkey::Subkey,
    };

    use super::*;
    use crate::Chain;

    fn key(k: &str) -> NamespaceKey {
        NamespaceKey::try_new(k).unwrap()
    }

    fn path(segments: impl IntoIterator<Item = Subkey>) -> SubkeyPath {
        SubkeyPath::try_new(segments.into_iter().collect()).unwrap()
    }

    /// A path of map keys. This is the usual case in these tests.
    fn keys(segments: &[&str]) -> SubkeyPath {
        path(segments.iter().map(|k| Subkey::Key((*k).to_string())))
    }

    fn digest(envelope: &Envelope) -> EnvelopeDigest {
        envelope.digest().unwrap()
    }

    /// A namespace with enough depth that paths resolve inside it.
    fn tree() -> Namespace {
        Namespace {
            value: Value::Map(BTreeMap::from([
                ("host".to_string(), Value::String("one".to_string())),
                ("port".to_string(), Value::Int(1)),
                (
                    "tags".to_string(),
                    Value::Array(vec![Value::String("x".to_string())]),
                ),
            ])),
        }
    }

    /// A namespace nested two levels deep, so `b.c` and `b` are both
    /// writable paths inside it.
    fn nested() -> Namespace {
        Namespace {
            value: Value::Map(BTreeMap::from([(
                "b".to_string(),
                Value::Map(BTreeMap::from([
                    ("c".to_string(), Value::Int(1)),
                    ("d".to_string(), Value::Int(2)),
                ])),
            )])),
        }
    }

    fn set_ns(prev: EnvelopeDigest, k: &str, namespace: Namespace) -> Envelope {
        Envelope::new(Msg::SetNamespace(SetNamespace {
            prev,
            key: key(k),
            namespace,
        }))
    }

    /// A namespace that contains one string. The fork tests use it because
    /// only the written key is important to them.
    fn set_str(prev: EnvelopeDigest, k: &str, v: &str) -> Envelope {
        set_ns(
            prev,
            k,
            Namespace {
                value: Value::String(v.to_string()),
            },
        )
    }

    fn set_key(prev: EnvelopeDigest, k: &str, path: SubkeyPath, value: Option<Value>) -> Envelope {
        Envelope::new(Msg::SetNamespaceKey(SetNamespaceKey {
            prev,
            key: key(k),
            path,
            value,
        }))
    }

    fn amend(prev: EnvelopeDigest, k: &str, path: Option<SubkeyPath>, op: AmendOp) -> Envelope {
        Envelope::new(Msg::AmendNamespaceKey(AmendNamespaceKey {
            prev,
            key: key(k),
            path,
            op,
        }))
    }

    fn delete(prev: EnvelopeDigest, k: &str) -> Envelope {
        Envelope::new(Msg::DeleteNamespace(DeleteNamespace { prev, key: key(k) }))
    }

    fn genesis(namespaces: impl IntoIterator<Item = (NamespaceKey, Namespace)>) -> Envelope {
        Envelope::new(Msg::Init(InitMsg {
            state: FullCheckpoint {
                namespaces: namespaces.into_iter().collect(),
            },
        }))
    }

    fn setup() -> (MemStorage, Chain) {
        let mut store = MemStorage::default();
        let chain = Chain::init(&mut store, genesis([])).unwrap();
        (store, chain)
    }

    /// Splits two sibling envelopes into (winner, loser) by the fork rule:
    /// equal (zero) signature weight, so the higher digest wins.
    fn ranked(a: Envelope, b: Envelope) -> (Envelope, Envelope) {
        if digest(&a) > digest(&b) {
            (a, b)
        } else {
            (b, a)
        }
    }

    /// Ingests a run of envelopes and returns the changes of the head
    /// movement. A caller keeps a differ across an insert in the same way.
    fn ingest(
        store: &mut MemStorage,
        chain: &mut Chain,
        envelopes: impl IntoIterator<Item = Envelope>,
    ) -> ChangeSet {
        movement(store, chain, envelopes).changes
    }

    /// The same, but returns the whole movement for the tests that examine
    /// the orphans.
    fn movement(
        store: &mut MemStorage,
        chain: &mut Chain,
        envelopes: impl IntoIterator<Item = Envelope>,
    ) -> Movement {
        let differ = ChangeDiffer::opened_at(chain.head());
        chain.insert_batch(store, envelopes).unwrap();
        differ.diff(store, chain.head()).unwrap()
    }

    /// The change set for a namespace written whole.
    fn whole(k: &str) -> (NamespaceKey, Change) {
        (key(k), Change::Whole)
    }

    fn paths(k: &str, paths: impl IntoIterator<Item = SubkeyPath>) -> (NamespaceKey, Change) {
        (key(k), Change::Paths(paths.into_iter().collect()))
    }

    fn expect(entries: impl IntoIterator<Item = (NamespaceKey, Change)>) -> ChangeSet {
        ChangeSet(entries.into_iter().collect())
    }

    #[test]
    fn a_head_that_did_not_move_changed_nothing() {
        let (store, chain) = setup();
        let differ = ChangeDiffer::opened_at(chain.head());

        assert_eq!(
            differ.diff(&store, chain.head()).unwrap(),
            Movement::default()
        );
    }

    #[test]
    fn writing_a_namespace_changes_the_whole_of_it() {
        let (mut store, mut chain) = setup();
        let envelope = set_ns(chain.head(), "a", tree());

        let changes = ingest(&mut store, &mut chain, [envelope]);

        assert_eq!(changes, expect([whole("a")]));
        // The namespace was written whole, so every path in it can be changed.
        assert!(changes.touches(&key("a"), None));
        assert!(changes.touches(&key("a"), Some(&keys(&["host"]))));
        assert!(!changes.touches(&key("b"), None));
    }

    #[test]
    fn deleting_a_namespace_changes_the_whole_of_it() {
        let (mut store, mut chain) = setup();
        let write = set_ns(chain.head(), "a", tree());
        chain.insert(&mut store, write).unwrap();
        let envelope = delete(chain.head(), "a");

        assert_eq!(
            ingest(&mut store, &mut chain, [envelope]),
            expect([whole("a")])
        );
    }

    /// This case is the reason to record paths: a write inside a namespace
    /// is not a change to its siblings.
    #[test]
    fn writing_a_key_changes_only_the_path_it_addresses() {
        let (mut store, mut chain) = setup();
        let write = set_ns(chain.head(), "a", tree());
        chain.insert(&mut store, write).unwrap();
        let envelope = set_key(
            chain.head(),
            "a",
            keys(&["host"]),
            Some(Value::String("two".to_string())),
        );

        let changes = ingest(&mut store, &mut chain, [envelope]);

        assert_eq!(changes, expect([paths("a", [keys(&["host"])])]));
        assert!(changes.touches(&key("a"), Some(&keys(&["host"]))));
        // A sibling path in the same namespace is not touched.
        assert!(!changes.touches(&key("a"), Some(&keys(&["port"]))));
        // Paths match in both directions: above the write, and below it.
        assert!(changes.touches(&key("a"), None));
        assert!(changes.touches(&key("a"), Some(&keys(&["host", "inner"]))));
    }

    #[test]
    fn clearing_a_key_changes_its_path() {
        let (mut store, mut chain) = setup();
        let write = set_ns(chain.head(), "a", tree());
        chain.insert(&mut store, write).unwrap();
        let envelope = set_key(chain.head(), "a", keys(&["host"]), None);

        assert_eq!(
            ingest(&mut store, &mut chain, [envelope]),
            expect([paths("a", [keys(&["host"])])])
        );
    }

    /// Array indices separate paths the same way map keys do.
    #[test]
    fn writing_an_index_leaves_its_siblings_untouched() {
        let (mut store, mut chain) = setup();
        let write = set_ns(chain.head(), "a", tree());
        chain.insert(&mut store, write).unwrap();
        let envelope = set_key(
            chain.head(),
            "a",
            path([Subkey::Key("tags".to_string()), Subkey::Index(0)]),
            Some(Value::String("y".to_string())),
        );

        let changes = ingest(&mut store, &mut chain, [envelope]);

        assert!(changes.touches(
            &key("a"),
            Some(&path([Subkey::Key("tags".to_string()), Subkey::Index(0)]))
        ));
        assert!(!changes.touches(
            &key("a"),
            Some(&path([Subkey::Key("tags".to_string()), Subkey::Index(1)]))
        ));
        // The array that contains the written index is above it, so it matches.
        assert!(changes.touches(&key("a"), Some(&keys(&["tags"]))));
    }

    #[test]
    fn an_amend_changes_the_path_it_amends() {
        let (mut store, mut chain) = setup();
        let write = set_ns(chain.head(), "a", tree());
        chain.insert(&mut store, write).unwrap();
        let envelope = amend(
            chain.head(),
            "a",
            Some(keys(&["tags"])),
            AmendOp::AppendEntry(Value::String("y".to_string())),
        );

        let changes = ingest(&mut store, &mut chain, [envelope]);

        assert_eq!(changes, expect([paths("a", [keys(&["tags"])])]));
        assert!(!changes.touches(&key("a"), Some(&keys(&["host"]))));
    }

    /// An amend without a path changes the value of the namespace itself, so
    /// there is no path to record.
    #[test]
    fn a_pathless_amend_changes_the_whole_namespace() {
        let (mut store, mut chain) = setup();
        let write = set_ns(
            chain.head(),
            "n",
            Namespace {
                value: Value::Int(1),
            },
        );
        chain.insert(&mut store, write).unwrap();
        let envelope = amend(
            chain.head(),
            "n",
            None,
            AmendOp::IncrementDecrement(IncrementDecrement::new(1)),
        );

        assert_eq!(
            ingest(&mut store, &mut chain, [envelope]),
            expect([whole("n")])
        );
    }

    #[test]
    fn a_batch_unions_what_every_envelope_touched() {
        let (mut store, mut chain) = setup();
        let write = set_ns(chain.head(), "a", tree());
        chain.insert(&mut store, write).unwrap();

        let first = set_key(
            chain.head(),
            "a",
            keys(&["host"]),
            Some(Value::String("two".to_string())),
        );
        let second = set_key(digest(&first), "a", keys(&["port"]), Some(Value::Int(2)));
        let third = set_str(digest(&second), "b", "1");

        assert_eq!(
            ingest(&mut store, &mut chain, [first, second, third]),
            expect([paths("a", [keys(&["host"]), keys(&["port"])]), whole("b"),])
        );
    }

    /// Two envelopes in one run write different namespaces. Both are changes,
    /// and neither hides the other.
    #[test]
    fn two_envelopes_touching_different_namespaces_both_count() {
        let (mut store, mut chain) = setup();
        let first = set_str(chain.head(), "a", "1");
        let second = set_str(digest(&first), "b", "2");

        let changes = ingest(&mut store, &mut chain, [first, second]);

        assert_eq!(changes, expect([whole("a"), whole("b")]));
        assert!(changes.touches(&key("a"), None));
        assert!(changes.touches(&key("b"), None));
    }

    /// A write above a recorded path replaces it. `n.b` covers all the state
    /// that `n.b.c` addresses, so a record of both adds nothing to the
    /// shallower path.
    #[test]
    fn a_shallower_path_absorbs_the_deeper_one_recorded_before_it() {
        let (mut store, mut chain) = setup();
        let write = set_ns(chain.head(), "n", nested());
        chain.insert(&mut store, write).unwrap();

        let first = set_key(chain.head(), "n", keys(&["b", "c"]), Some(Value::Int(9)));
        let second = set_key(
            digest(&first),
            "n",
            keys(&["b"]),
            Some(Value::Map(BTreeMap::new())),
        );

        let changes = ingest(&mut store, &mut chain, [first, second]);

        assert_eq!(changes, expect([paths("n", [keys(&["b"])])]));
        // The replacement loses nothing: the deeper path still shows as changed.
        assert!(changes.touches(&key("n"), Some(&keys(&["b", "c"]))));
        assert!(changes.touches(&key("n"), Some(&keys(&["b", "d"]))));
    }

    /// The same, in the opposite order: a path that a shallower recorded
    /// path covers is not recorded beside it.
    #[test]
    fn a_deeper_path_recorded_after_a_shallower_one_adds_nothing() {
        let (mut store, mut chain) = setup();
        let write = set_ns(chain.head(), "n", nested());
        chain.insert(&mut store, write).unwrap();

        let first = set_key(
            chain.head(),
            "n",
            keys(&["b"]),
            Some(Value::Map(BTreeMap::from([(
                "c".to_string(),
                Value::Int(1),
            )]))),
        );
        let second = set_key(digest(&first), "n", keys(&["b", "c"]), Some(Value::Int(9)));

        assert_eq!(
            ingest(&mut store, &mut chain, [first, second]),
            expect([paths("n", [keys(&["b"])])])
        );
    }

    /// A namespace written whole replaces the paths recorded for it. After
    /// that, no path under it can be excluded.
    #[test]
    fn a_whole_write_absorbs_the_paths_recorded_beside_it() {
        let (mut store, mut chain) = setup();
        let write = set_ns(chain.head(), "a", tree());
        chain.insert(&mut store, write).unwrap();

        let first = set_key(
            chain.head(),
            "a",
            keys(&["host"]),
            Some(Value::String("two".to_string())),
        );
        let second = set_ns(digest(&first), "a", tree());

        let changes = ingest(&mut store, &mut chain, [first, second]);

        assert_eq!(changes, expect([whole("a")]));
        assert!(changes.touches(&key("a"), Some(&keys(&["port"]))));
    }

    /// A fork that loses does not move the head, so no value that a reader
    /// already has is changed.
    #[test]
    fn a_losing_fork_changes_nothing() {
        let (mut store, mut chain) = setup();
        let (winner, loser) = ranked(
            set_str(chain.head(), "a", "1"),
            set_str(chain.head(), "b", "2"),
        );
        chain.insert(&mut store, winner).unwrap();

        assert!(ingest(&mut store, &mut chain, [loser]).is_empty());
    }

    /// A reorg includes the branch that was left and the branch that was
    /// taken. The write of the loser is rolled back, which is a change for
    /// each reader of that value.
    #[test]
    fn a_reorg_covers_both_the_branch_left_and_the_branch_taken() {
        let (mut store, mut chain) = setup();
        let (winner, loser) = ranked(
            set_str(chain.head(), "a", "1"),
            set_str(chain.head(), "b", "2"),
        );
        chain.insert(&mut store, loser).unwrap();

        assert_eq!(
            ingest(&mut store, &mut chain, [winner]),
            expect([whole("a"), whole("b")])
        );
    }

    /// A fork below the head undoes every envelope above it. The envelope
    /// that the branches share is not a change. Only the envelopes above it
    /// are changes.
    #[test]
    fn a_deep_reorg_undoes_every_envelope_above_the_fork() {
        let (mut store, mut chain) = setup();
        let base = set_str(chain.head(), "base", "0");
        chain.insert(&mut store, base.clone()).unwrap();

        let (winner, loser) = ranked(
            set_str(digest(&base), "a", "1"),
            set_str(digest(&base), "b", "2"),
        );
        let tail = set_str(digest(&loser), "c", "3");
        chain.insert_batch(&mut store, [loser, tail]).unwrap();

        let changes = ingest(&mut store, &mut chain, [winner.clone()]);

        assert_eq!(chain.head(), digest(&winner));
        assert_eq!(changes, expect([whole("a"), whole("b"), whole("c")]));
        // The fork point is common to the two branches, so it did not move.
        assert!(!changes.touches(&key("base"), None));
    }

    /// A deep fork that loses moves nothing, for any number of envelopes on
    /// that fork.
    #[test]
    fn a_deep_losing_fork_changes_nothing() {
        let (mut store, mut chain) = setup();
        let base = set_str(chain.head(), "base", "0");
        chain.insert(&mut store, base.clone()).unwrap();

        let (winner, loser) = ranked(
            set_str(digest(&base), "a", "1"),
            set_str(digest(&base), "b", "2"),
        );
        chain.insert(&mut store, winner).unwrap();
        let tail = set_str(digest(&loser), "c", "3");

        assert!(ingest(&mut store, &mut chain, [loser, tail]).is_empty());
    }

    /// Moving forward takes nothing off the chain.
    #[test]
    fn a_fast_forward_orphans_nothing() {
        let (mut store, mut chain) = setup();
        let first = set_str(chain.head(), "a", "1");
        let second = set_str(digest(&first), "b", "2");

        let movement = movement(&mut store, &mut chain, [first, second]);

        assert!(movement.orphaned.is_empty());
        assert!(!movement.changes.is_empty());
    }

    #[test]
    fn a_reorg_orphans_the_branch_left_behind() {
        let (mut store, mut chain) = setup();
        let (winner, loser) = ranked(
            set_str(chain.head(), "a", "1"),
            set_str(chain.head(), "b", "2"),
        );
        chain.insert(&mut store, loser.clone()).unwrap();

        let movement = movement(&mut store, &mut chain, [winner.clone()]);

        assert_eq!(movement.orphaned, BTreeSet::from([digest(&loser)]));
        // The winner was added to the chain. It did not leave the chain.
        assert!(!movement.orphaned.contains(&digest(&winner)));
    }

    /// All envelopes above the fork are removed, not only the tip that was
    /// the head.
    #[test]
    fn a_deep_reorg_orphans_every_envelope_above_the_fork() {
        let (mut store, mut chain) = setup();
        let base = set_str(chain.head(), "base", "0");
        chain.insert(&mut store, base.clone()).unwrap();

        let (winner, loser) = ranked(
            set_str(digest(&base), "a", "1"),
            set_str(digest(&base), "b", "2"),
        );
        let tail = set_str(digest(&loser), "c", "3");
        chain
            .insert_batch(&mut store, [loser.clone(), tail.clone()])
            .unwrap();

        let movement = movement(&mut store, &mut chain, [winner]);

        assert_eq!(
            movement.orphaned,
            BTreeSet::from([digest(&loser), digest(&tail)])
        );
        // The fork point stayed canonical all the time.
        assert!(!movement.orphaned.contains(&digest(&base)));
    }

    /// A fork that never won was never on the chain, so it orphans nothing.
    #[test]
    fn a_losing_fork_orphans_nothing() {
        let (mut store, mut chain) = setup();
        let (winner, loser) = ranked(
            set_str(chain.head(), "a", "1"),
            set_str(chain.head(), "b", "2"),
        );
        chain.insert(&mut store, winner).unwrap();

        assert_eq!(
            movement(&mut store, &mut chain, [loser]),
            Movement::default()
        );
    }

    /// Two chains in one store have no common ancestor, so the distance
    /// between their heads is not known.
    #[test]
    fn heads_of_different_chains_diverge() {
        let mut store = MemStorage::default();
        let one = Chain::init(&mut store, genesis([])).unwrap();
        let two = Chain::init(&mut store, genesis([(key("a"), tree())])).unwrap();

        let err = ChangeDiffer::opened_at(one.head())
            .diff(&store, two.head())
            .unwrap_err();

        assert!(matches!(
            err,
            Error::Diverged { from, to } if from == one.head() && to == two.head()
        ));
    }
}
