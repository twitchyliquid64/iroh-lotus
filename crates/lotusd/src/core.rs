//! The initialized internals for a lotus node: the [`Core`], which is the
//! cluster as this node has it on disk.
//!
//! A fork has one winner, and the write of each envelope on the other
//! branch is lost: no node applies it again. The core reports each lost
//! write, so that the loss is never silent:
//!  - [`Core::insert`] logs a warning for each envelope that a reorg
//!    removed from the chain, and for each new envelope that arrived on a
//!    losing fork.
//!  - [`Core::orphans`] lists the envelopes in the log that are not on the
//!    canonical chain, until compaction prunes them.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fmt,
    num::NonZeroU32,
    path::{Path, PathBuf},
    time::Duration,
};

use ed25519_zebra::SigningKey;
use iroh::SecretKey;
use rand::{TryRng, rngs::SysRng};
use state::{
    CLUSTER_NODES_KEY, Chain, ChangeDiffer, Insert, Ledger, MIN_ENVELOPE_SIGNATURES_KEY,
    TRUSTED_KEYS_KEY,
};
use storage::{LogEntry, NodeKind, Resolution, SqliteStorage, Storage, StoredAt, ValueMeta};
use tokio::{fs, io::AsyncWriteExt};
use wire::{
    Envelope, EnvelopeDigest, Key, KeyId, Msg, Signature,
    keys::{Ed25519PublicKey, Ed25519Signature, PublicKey},
    msg::{
        ADDRS, AmendNamespaceKey, AmendOp, FullCheckpoint, InitMsg, Namespace, NamespaceKey,
        SetNamespaceKey, Value,
    },
    subkey::{Subkey, SubkeyPath},
};

use crate::{ChangeFilter, SubscriptionHandle, Subscriptions};

pub const SQLITE_DB_FILENAME: &str = "db.sqlite";
pub const OLDEST_ENVELOPE_FILENAME: &str = "oldest_envelope";
pub const SIGNING_KEY_FILENAME: &str = "node.ed25519";
pub const IROH_SECRET_FILENAME: &str = "node.iroh";

/// The weight of the key that a new cluster starts with.
const ROOT_KEY_WEIGHT: u32 = 2;

/// The error that an advance of the chain can return, on the backend of
/// this node.
pub type ChainError = state::Error<storage::sqlite::Error>;

/// The initialized internals of lotusd: the on-disk cluster. It contains the
/// store, the chain and the keys of this node.
///
/// The [`Server`](crate::Server) owns the core on its mainloop task. During
/// a join there is no server yet, so [`bootstrap`](crate::bootstrap) uses a
/// bare core.
#[derive(Debug)]
#[allow(dead_code)]
pub struct Core {
    storage: SqliteStorage,
    /// Never given out as mutable: the core does all advances of the head,
    /// so that one location can report what changed.
    chain: Chain,
    oldest: EnvelopeDigest,
    state_dir: PathBuf,
    keys: NodeKeys,
    subscriptions: Subscriptions,
    /// The number of orphans in the log, if nothing changed the log after
    /// the last count. `status` reads the count often, and a count walks
    /// the log.
    orphan_count: Option<u64>,
}

impl fmt::Display for Core {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at head {}",
            self.state_dir.display(),
            self.chain.head().to_hex().as_ref()
        )
    }
}

/// The action of [`Core::create_in_state_dir`] if the state directory
/// already contains an initialized cluster.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum IfInitialized {
    /// Do not change the existing cluster, and fail.
    Fail,
    /// Initialize over it. This can destroy the existing ledger.
    Overwrite,
}

impl Core {
    pub async fn init_with_state_dir(state_dir: PathBuf) -> Result<Self, InitError> {
        let mut storage =
            SqliteStorage::open(state_dir.join(SQLITE_DB_FILENAME)).map_err(InitError::Storage)?;

        let oldest_envelope = fs::read(state_dir.join(OLDEST_ENVELOPE_FILENAME))
            .await
            .map_err(|e| InitError::IO(e, "reading oldest-envelope"))?;
        let oldest = <[u8; 32]>::try_from(oldest_envelope.as_slice())
            .map(EnvelopeDigest::from_bytes)
            .map_err(|_| InitError::OldestDigestLength(oldest_envelope.len()))?;

        let chain = Chain::open(&mut storage, oldest).map_err(InitError::Chain)?;
        let keys = NodeKeys::load(&state_dir).await?;

        Ok(Self {
            storage,
            chain,
            oldest,
            state_dir,
            keys,
            subscriptions: Subscriptions::default(),
            orphan_count: None,
        })
    }

    /// Initializes a new cluster in `state_dir`: generates the keys of this
    /// node and commits the genesis envelope. Returns the open cluster, the
    /// same as [`Core::init_with_state_dir`] returns it on the next start.
    pub async fn create_in_state_dir(
        state_dir: PathBuf,
        if_initialized: IfInitialized,
    ) -> Result<Self, InitError> {
        create_state_dir(&state_dir).await?;

        Self::refuse_initialized(&state_dir, if_initialized).await?;

        let keys = NodeKeys::generate(&state_dir).await?;
        let trusted = Key::new(keys.public_key(), ROOT_KEY_WEIGHT);
        let key_id = trusted.id();

        let envelope = Envelope::new(Msg::Init(InitMsg {
            state: FullCheckpoint {
                namespaces: BTreeMap::from_iter([
                    (
                        NamespaceKey::try_new(TRUSTED_KEYS_KEY)
                            .expect("the reserved key is static"),
                        Namespace {
                            value: Value::Map(BTreeMap::from_iter([(
                                key_id.to_hex().as_ref().to_owned(),
                                Value::Key(trusted),
                            )])),
                        },
                    ),
                    (
                        NamespaceKey::try_new(CLUSTER_NODES_KEY)
                            .expect("the reserved key is static"),
                        Namespace {
                            value: Value::Map(BTreeMap::from_iter([(
                                key_id.to_hex().as_ref().to_owned(),
                                Value::Map(BTreeMap::from_iter([(
                                    "iroh".to_string(),
                                    Value::try_from(&iroh::EndpointAddr::from_parts(
                                        keys.iroh_secret().public(),
                                        BTreeSet::new(),
                                    ))
                                    .expect("infallible converting a valid EndpointAddr"),
                                )])),
                            )])),
                        },
                    ),
                    (
                        NamespaceKey::try_new(MIN_ENVELOPE_SIGNATURES_KEY)
                            .expect("the reserved key is static"),
                        Namespace {
                            value: Value::Int(1),
                        },
                    ),
                ]),
            },
        }));
        let envelope = keys.sign(envelope).map_err(InitError::Wire)?;

        let mut storage =
            SqliteStorage::open(state_dir.join(SQLITE_DB_FILENAME)).map_err(InitError::Storage)?;
        let chain = Chain::init(&mut storage, envelope).map_err(InitError::Chain)?;
        let oldest = chain.root();

        // Write this only after the genesis is durable, so the file never
        // names an envelope that is not in the store.
        write_oldest(&state_dir, oldest)
            .await
            .map_err(|e| InitError::IO(e, "writing oldest-envelope"))?;

        Ok(Self {
            storage,
            chain,
            oldest,
            state_dir,
            keys,
            subscriptions: Subscriptions::default(),
            orphan_count: None,
        })
    }

    /// Writes the keys of a node to `state_dir`, without a chain. This is the
    /// first part of a join to an existing cluster, before the node
    /// communicates with the cluster. [`Core::join_in_state_dir`] is the
    /// second part.
    ///
    /// The directory stays uninitialized: if the join fails after this
    /// step, it can be tried again, and the new attempt generates new keys.
    pub async fn prepare_join(
        state_dir: PathBuf,
        if_initialized: IfInitialized,
    ) -> Result<NodeKeys, InitError> {
        create_state_dir(&state_dir).await?;
        Self::refuse_initialized(&state_dir, if_initialized).await?;

        NodeKeys::generate(&state_dir).await
    }

    /// Initializes the state of this node in `state_dir` with the given root
    /// envelope and state, which the node got during bootstrap. This is the
    /// second phase of a `Core` initialization from a bootstrap. It follows
    /// [`Core::prepare_join`].
    ///
    /// Without a state, the root is an `Init`, which contains its own
    /// state. With a state, the root is a compaction cut, and the chain
    /// opens from the cut and the checkpoint ([`Chain::adopt`]).
    ///
    /// [`Chain::adopt`]: state::Chain::adopt
    pub async fn join_in_state_dir(
        state_dir: PathBuf,
        root: Envelope,
        state: Option<FullCheckpoint>,
    ) -> Result<Self, InitError> {
        let keys = NodeKeys::load(&state_dir).await?;
        let mut storage =
            SqliteStorage::open(state_dir.join(SQLITE_DB_FILENAME)).map_err(InitError::Storage)?;
        let chain = match state {
            None => Chain::init(&mut storage, root),
            Some(state) => Chain::adopt(&mut storage, root, &state),
        }
        .map_err(InitError::Chain)?;
        let oldest = chain.root();

        // Write this only after the root is durable, so the file never
        // names an envelope that is not in the store.
        write_oldest(&state_dir, oldest)
            .await
            .map_err(|e| InitError::IO(e, "writing oldest-envelope"))?;

        Ok(Self {
            storage,
            chain,
            oldest,
            state_dir,
            keys,
            subscriptions: Subscriptions::default(),
            orphan_count: None,
        })
    }

    /// Fails if `state_dir` already contains a cluster and `if_initialized`
    /// is `Fail`.
    async fn refuse_initialized(
        state_dir: &Path,
        if_initialized: IfInitialized,
    ) -> Result<(), InitError> {
        if if_initialized == IfInitialized::Fail
            && fs::try_exists(state_dir.join(OLDEST_ENVELOPE_FILENAME))
                .await
                .map_err(|e| InitError::IO(e, "reading oldest-envelope"))?
        {
            return Err(InitError::AlreadyInitialized(state_dir.to_path_buf()));
        }
        Ok(())
    }

    /// The canonical head of this core.
    pub fn head(&self) -> EnvelopeDigest {
        self.chain.head()
    }

    /// Ingests a run of envelopes, parents first. Tells each matching
    /// subscriber what the head movement changed.
    ///
    /// This is the only path that advances the chain. All guarantees to
    /// subscribers depend on this: if the head moved in other code, no
    /// subscriber would get a notification.
    ///
    /// Logs a warning for each write that is lost because of the run: an
    /// envelope that a reorg removed from the chain, and a new envelope of
    /// the run that is on a losing fork.
    pub fn insert(
        &mut self,
        envelopes: impl IntoIterator<Item = Envelope>,
    ) -> Result<Insert, ChainError> {
        let run: Vec<Envelope> = envelopes.into_iter().collect();
        let arrivals = self.arrivals(&run);
        let differ = ChangeDiffer::opened_at(self.chain.head());
        let insert = self.chain.insert_batch(&mut self.storage, run);
        self.orphan_count = None;

        // Publish before the refusal is returned, and always publish: if the
        // chain refuses a run part of the way, it keeps the valid prefix that
        // it already stored. Thus the head can move although this fails.
        let head = self.chain.head();
        let orphaned = if head == differ.from() {
            BTreeSet::new()
        } else {
            let movement = differ.diff(&self.storage, head)?;
            self.subscriptions.publish(differ.from(), head, &movement);
            movement.orphaned
        };
        self.report_lost(&orphaned, &arrivals);
        insert
    }

    /// The envelopes of `run` that the log does not contain yet, and the
    /// parent of the run. Read this before the run is inserted.
    ///
    /// An envelope that has no digest is left out: the chain refuses it.
    fn arrivals(&self, run: &[Envelope]) -> Arrivals {
        Arrivals {
            below: run
                .first()
                .and_then(|first| first.payload().prev_digest().copied()),
            new: run
                .iter()
                .filter_map(|envelope| envelope.digest().ok())
                // On a storage error, the envelope is not reported. The
                // insert returns the error.
                .filter(|digest| matches!(self.logged(*digest), Ok(false)))
                .collect(),
        }
    }

    /// Whether the log contains the envelope `digest`.
    fn logged(&self, digest: EnvelopeDigest) -> Result<bool, storage::sqlite::Error> {
        Ok(self.storage.envelope(digest)?.is_some())
    }

    /// Logs a warning for each lost write of one insert: the envelopes in
    /// `orphaned`, and the envelopes of `arrivals` that the log now holds
    /// off the canonical chain.
    ///
    /// A failure to read the log here is logged and not returned: the
    /// insert already completed, and its result must get to the caller.
    fn report_lost(&self, orphaned: &BTreeSet<EnvelopeDigest>, arrivals: &Arrivals) {
        let lost_forks = match self.lost_forks(arrivals) {
            Ok(lost) => lost,
            Err(error) => {
                tracing::warn!(%error, "finding the envelopes on a losing fork");
                Vec::new()
            }
        };
        let lost = orphaned
            .iter()
            .map(|digest| (*digest, "a reorg removed the envelope from the chain"))
            .chain(
                lost_forks
                    .into_iter()
                    .filter(|digest| !orphaned.contains(digest))
                    .map(|digest| (digest, "the envelope arrived on a losing fork")),
            )
            .collect::<Vec<_>>();

        lost.iter()
            .take(MAX_LOST_REPORTS)
            .for_each(|(digest, cause)| match self.storage.envelope(*digest) {
                Ok(Some(envelope)) => {
                    let (namespace, path) = target(envelope.payload());
                    tracing::warn!(
                        envelope = %digest.to_hex().as_ref(),
                        signers = %signers(&envelope),
                        own = envelope.signatures().contains_key(&self.key_id()),
                        namespace = namespace.map(tracing::field::display),
                        path = path.map(tracing::field::display),
                        cause,
                        "a write is lost",
                    );
                }
                Ok(None) => {}
                Err(error) => tracing::warn!(%error, "reading a lost envelope"),
            });
        if lost.len() > MAX_LOST_REPORTS {
            tracing::warn!(
                more = lost.len() - MAX_LOST_REPORTS,
                "more writes are lost: list them with `lotusctl chain --orphans`",
            );
        }
    }

    /// The envelopes of `arrivals` that the log holds off the canonical
    /// chain.
    ///
    /// The run of an insert is one line of envelopes above `below`. Thus
    /// the walk from the head stops at `below`: the envelopes of the run
    /// that are canonical are all above it. If `below` is not canonical,
    /// the walk goes to the end of the log. This occurs only when a losing
    /// branch grows.
    fn lost_forks(
        &self,
        arrivals: &Arrivals,
    ) -> Result<Vec<EnvelopeDigest>, storage::sqlite::Error> {
        if arrivals.new.is_empty() {
            return Ok(Vec::new());
        }
        let canonical: HashSet<EnvelopeDigest> = self.walk_canonical(|walk| {
            walk.take_while(|digest| Some(*digest) != arrivals.below)
                .collect()
        })?;
        arrivals
            .new
            .iter()
            .filter(|digest| !canonical.contains(digest))
            .filter_map(|digest| match self.logged(*digest) {
                Ok(true) => Some(Ok(*digest)),
                // The chain refused it, so it is not in the log.
                Ok(false) => None,
                Err(error) => Some(Err(error)),
            })
            .collect()
    }

    /// The envelopes in the log that are not on the canonical chain: the
    /// orphans. Each is a lost write, because a fork has one winner.
    ///
    /// The order is by fork point, oldest first. Below one fork point, a
    /// parent is before its children. The log keeps an orphan until
    /// compaction moves the oldest envelope past its fork point.
    pub fn orphans(&self) -> Result<Vec<(EnvelopeDigest, LogEntry)>, storage::sqlite::Error> {
        self.orphan_digests()?
            .into_iter()
            .filter_map(|digest| {
                self.storage
                    .logged_envelope(digest)
                    .map(|found| found.map(|entry| (digest, entry)))
                    .transpose()
            })
            .collect()
    }

    /// The number of [`orphans`](Self::orphans). Counted one time for each
    /// change of the log.
    pub fn orphan_count(&mut self) -> Result<u64, storage::sqlite::Error> {
        if let Some(count) = self.orphan_count {
            return Ok(count);
        }
        let count = u64::try_from(self.orphan_digests()?.len()).expect("a Vec's length fits a u64");
        self.orphan_count = Some(count);
        Ok(count)
    }

    /// The digests of [`orphans`](Self::orphans), in the same order.
    ///
    /// O(log): this walks the canonical path and reads the children of each
    /// envelope on it.
    fn orphan_digests(&self) -> Result<Vec<EnvelopeDigest>, storage::sqlite::Error> {
        let canonical: Vec<EnvelopeDigest> = self.walk_canonical(|walk| walk.collect())?;
        let on_chain: HashSet<EnvelopeDigest> = canonical.iter().copied().collect();
        let mut orphans = Vec::new();
        // A stack, so that each branch is listed parents first. The children
        // go on in reverse, so the lowest digest comes off first.
        let mut pending = Vec::new();
        for fork in canonical.iter().rev() {
            pending.extend(self.off_chain_children(*fork, &on_chain)?);
            while let Some(digest) = pending.pop() {
                orphans.push(digest);
                pending.extend(self.off_chain_children(digest, &on_chain)?);
            }
        }
        Ok(orphans)
    }

    /// The children of `parent` that are not on the canonical chain, highest
    /// digest first.
    fn off_chain_children(
        &self,
        parent: EnvelopeDigest,
        on_chain: &HashSet<EnvelopeDigest>,
    ) -> Result<Vec<EnvelopeDigest>, storage::sqlite::Error> {
        let mut children = self
            .storage
            .children(parent)
            .filter(|child| !child.as_ref().is_ok_and(|child| on_chain.contains(child)))
            .collect::<Result<Vec<_>, _>>()?;
        children.reverse();
        Ok(children)
    }

    /// The value at `path` in the namespace under `key`, and the head that
    /// it was read at. Without a path, the value of the full namespace.
    /// `None` if the ledger has no such namespace, or if no value is at the
    /// path in it.
    ///
    /// One borrow gets both, so the value is the value at that head.
    pub fn read(
        &self,
        key: &NamespaceKey,
        path: Option<&SubkeyPath>,
    ) -> Result<(EnvelopeDigest, Option<Value>), storage::sqlite::Error> {
        let head = self.chain.head();
        let path = path.map_or(&[][..], |path| path.as_ref().as_slice());
        Ok((head, self.storage.value_at(head, key, path)?))
    }

    /// The metadata of the value at `path` in the namespace under `key` (the
    /// number of entries, and the keys of a map), and the head that it was
    /// read at. `None` where [`read`](Self::read) reads nothing.
    ///
    /// One borrow gets both, as in [`read`](Self::read). Reads no value
    /// below `path`. A client that requests a length or a key list gets
    /// this, not the namespace.
    pub fn meta(
        &self,
        key: &NamespaceKey,
        path: Option<&SubkeyPath>,
    ) -> Result<(EnvelopeDigest, Option<ValueMeta>), storage::sqlite::Error> {
        let head = self.chain.head();
        let path = path.map_or(&[][..], |path| path.as_ref().as_slice());
        Ok((head, self.storage.meta_at(head, key, path)?))
    }

    /// All namespaces in the ledger, each with the kind of value at its
    /// root, and the head that they were read at.
    ///
    /// One borrow gets all of it, as in [`read`](Self::read). The cost does
    /// not depend on the size of the namespaces: this lists the keys and
    /// gets the kind of each root, so it does not materialize a value tree.
    pub fn namespaces(
        &self,
    ) -> Result<(EnvelopeDigest, Vec<(NamespaceKey, NodeKind)>), storage::sqlite::Error> {
        let head = self.chain.head();
        let namespaces = self
            .storage
            .namespace_keys(head)
            .map(|key| {
                let key = key?;
                let kind = match self.storage.resolve(head, &key, &[])? {
                    Some(Resolution::Node(kind)) => kind,
                    // The empty path goes nowhere, and the key came from
                    // this same head.
                    other => unreachable!("a listed namespace resolves at its root, got {other:?}"),
                };
                Ok((key, kind))
            })
            .collect::<Result<_, storage::sqlite::Error>>()?;
        Ok((head, namespaces))
    }

    /// Signs the message that `build` makes for the current head with the
    /// key of this node, and inserts it through [`insert`]. All local writes
    /// get to the chain through this function.
    ///
    /// Weak: the message chains onto the current head of the core, with no
    /// precondition on the previous state, and has one signature. Returns
    /// the digest of the envelope and the result of the insert.
    ///
    /// [`insert`]: Self::insert
    pub fn sign_write(
        &mut self,
        build: impl FnOnce(EnvelopeDigest) -> Msg,
    ) -> Result<(EnvelopeDigest, Insert), ChainError> {
        let msg = build(self.chain.head());
        let envelope = self
            .keys
            .sign(Envelope::new(msg))
            .map_err(ChainError::Wire)?;
        let digest = envelope.digest().map_err(ChainError::Wire)?;
        let insert = self.insert([envelope])?;
        Ok((digest, insert))
    }

    /// Registers a subscription for the changes that `filter` selects.
    ///
    /// The same borrow reads the start head and registers the subscription,
    /// so the head cannot move between them. A subscriber that reads the
    /// state at [`SubscriptionHandle::opened_at`] gets a notification for
    /// each later change.
    pub fn subscribe(&self, filter: ChangeFilter) -> SubscriptionHandle {
        self.subscriptions.register(filter, self.chain.head())
    }

    /// Whether `digest` is on the canonical chain of this core.
    ///
    /// O(chain): it walks back from the head, one envelope at a time. A
    /// woken watcher uses this to confirm a notification.
    pub fn contains(&self, digest: EnvelopeDigest) -> Result<bool, ChainError> {
        self.chain.contains(&self.storage, digest)
    }

    /// Registers a subscription that fires when `digest` leaves the
    /// canonical chain. Returns `None` if the envelope is not on the chain
    /// at the start.
    ///
    /// The check and the registration occur under one borrow. This is the
    /// reason that the function is here: with separate steps, the envelope
    /// can become orphaned between them. Then the subscription waits for an
    /// event that already occurred.
    pub fn watch_orphaned(
        &self,
        digest: EnvelopeDigest,
    ) -> Result<Option<SubscriptionHandle>, ChainError> {
        Ok(self
            .contains(digest)?
            .then(|| self.subscribe(ChangeFilter::orphaned(digest))))
    }

    /// The subscriptions registered on this core.
    pub fn subscriptions(&self) -> &Subscriptions {
        &self.subscriptions
    }

    /// The oldest stored envelope.
    pub fn root(&self) -> EnvelopeDigest {
        self.oldest
    }

    /// Prunes envelopes outside the retention policy of this node, and moves
    /// the oldest envelope forward. The policy keeps:
    ///  - The newest `keep_envelopes` on the canonical path.
    ///  - All envelopes held for less than the [`MIN_KEEP_MINUTES_KEY`]
    ///    floor of the chain, by the clock of this node. The floor promises
    ///    how long *this node* holds an envelope.
    ///  - All envelopes back to each digest in `pinned`. These are the
    ///    roots that pending invites promise to a joiner.
    ///
    /// Prunes only if at least `min_prune` envelopes are eligible, so that
    /// a periodic pass does not do a sweep for one stale envelope.
    ///
    /// The prune is [`Chain::compact`]: it removes the log entries and the
    /// versions below a cut on the canonical path. The `oldest_envelope`
    /// file records the cut durably *before* the prune. If the node crashes
    /// during a prune, it reopens at the cut, and the next pass completes
    /// the prune.
    ///
    /// A peer whose head is older than the cut gets `NoCommonHistory` from
    /// sync. It recovers when it joins again with an invite.
    ///
    /// [`MIN_KEEP_MINUTES_KEY`]: state::MIN_KEEP_MINUTES_KEY
    /// [`Chain::compact`]: state::Chain::compact
    pub async fn compact(
        &mut self,
        keep_envelopes: NonZeroU32,
        min_prune: u64,
        pinned: &BTreeSet<EnvelopeDigest>,
    ) -> Result<Compacted, CompactError> {
        let minutes = self
            .chain
            .min_keep_minutes(&self.storage)
            .map_err(|e| CompactError::Chain(ChainError::Storage(e)))?;
        let cutoff = StoredAt::ago(Duration::from_secs(u64::from(minutes) * 60));
        self.compact_before(cutoff, keep_envelopes, min_prune, pinned)
            .await
    }

    /// The part of [`compact`](Self::compact) that does not use the clock.
    /// The caller converts the floor to a cutoff: envelopes stored at or
    /// after the cutoff are kept, and `None` keeps all envelopes. `compact`
    /// is the production caller. This function is public so that a test
    /// can compact without waiting for the floor to pass.
    pub async fn compact_before(
        &mut self,
        cutoff: Option<StoredAt>,
        keep_envelopes: NonZeroU32,
        min_prune: u64,
        pinned: &BTreeSet<EnvelopeDigest>,
    ) -> Result<Compacted, CompactError> {
        let from = self.oldest;

        // The canonical path, newest first, as digest and arrival time. It
        // goes as far back as the log goes. An interrupted prune can leave
        // log entries below the root.
        let mut path = Vec::new();
        let mut next = Some(self.chain.head());
        while let Some(digest) = next {
            let Some(entry) = self
                .storage
                .logged_envelope(digest)
                .map_err(|e| CompactError::Chain(ChainError::Storage(e)))?
            else {
                break;
            };
            next = entry.envelope.payload().prev_digest().copied();
            path.push((digest, entry.stored_at));
        }

        let unchanged = Compacted {
            from,
            to: from,
            pruned: 0,
        };
        let Some((cut, eligible)) = choose_cut(&path, keep_envelopes, cutoff, pinned) else {
            return Ok(unchanged);
        };
        if eligible < min_prune {
            return Ok(unchanged);
        }

        // Make the new root durable before the prune: if the chain reopens
        // during a prune, its root must never be a pruned envelope.
        write_oldest(&self.state_dir, cut)
            .await
            .map_err(CompactError::IO)?;
        self.oldest = cut;

        // A prune removes the dead branches below the cut.
        self.orphan_count = None;
        let pruned = self
            .chain
            .compact(&mut self.storage, cut)
            .map_err(CompactError::Chain)?;
        Ok(Compacted {
            from,
            to: cut,
            pruned,
        })
    }

    /// The canonical chain, oldest envelope first. It contains at most
    /// `limit` envelopes, counted back from the head, and no envelopes
    /// older than `since`.
    ///
    /// Walks back from the head by `prev` and stops where the log stops.
    /// Thus an unbounded walk starts at the oldest envelope that this node
    /// still has. This is the root of the chain, until compaction moves it.
    ///
    /// `since` stops the walk, and does not filter it. This makes the
    /// result a contiguous run: envelopes get to the log parents first, so
    /// on one chain the times only increase. Thus all envelopes before the
    /// first envelope that is too old are also too old.
    pub fn canonical_chain(
        &self,
        limit: Option<u32>,
        since: Option<StoredAt>,
    ) -> Result<Vec<(EnvelopeDigest, LogEntry)>, storage::sqlite::Error> {
        let limit = limit.map_or(usize::MAX, |limit| limit as usize);
        let mut chain = Vec::new();
        let mut next = Some(self.chain.head());

        // Terminates without a seen-set: a digest includes the digest of its
        // parent, so a cycle needs a hash collision.
        while let Some(digest) = next.filter(|_| chain.len() < limit) {
            let Some(entry) = self.storage.logged_envelope(digest)? else {
                break;
            };
            if since.is_some_and(|since| entry.stored_at < since) {
                break;
            }
            next = entry.envelope.payload().prev_digest().copied();
            chain.push((digest, entry));
        }

        chain.reverse();
        Ok(chain)
    }

    /// The envelopes stored under `digests`, in the requested order.
    ///
    /// Reads the log, not the canonical chain: an envelope on a losing fork
    /// is returned the same as all other envelopes. Digests that are not in
    /// the log are left out, so the result can have fewer entries than
    /// `digests`.
    pub fn envelopes(
        &self,
        digests: impl IntoIterator<Item = EnvelopeDigest>,
    ) -> Result<Vec<(EnvelopeDigest, LogEntry)>, storage::sqlite::Error> {
        digests
            .into_iter()
            .filter_map(|digest| {
                self.storage
                    .logged_envelope(digest)
                    .map(|found| found.map(|entry| (digest, entry)))
                    .transpose()
            })
            .collect()
    }

    /// The keys of this node: the signing key, and the key that peers dial.
    pub fn keys(&self) -> &NodeKeys {
        &self.keys
    }

    /// The key that this node signs ledger envelopes with.
    pub fn signing_key(&self) -> &SigningKey {
        self.keys.signing_key()
    }

    /// The secret key that identifies the iroh endpoint of this node.
    pub fn iroh_secret(&self) -> &SecretKey {
        self.keys.iroh_secret()
    }

    /// The id of the key of this node in the trusted key set of the ledger.
    pub fn key_id(&self) -> KeyId {
        self.keys.key_id()
    }

    /// The address of each node that the cluster lists, keyed by node id.
    /// Reads the reserved `_lotus_nodes` namespace at the current head.
    pub fn peer_addresses(&self) -> Result<BTreeMap<KeyId, iroh::EndpointAddr>, ChainError> {
        self.chain
            .ledger()
            .peer_addresses(&self.storage)
            .map_err(ChainError::from)
    }

    /// The name of each node that has a name in the cluster listing, keyed
    /// by node id. Reads the reserved `_lotus_nodes` namespace at the
    /// current head.
    pub fn node_names(&self) -> Result<BTreeMap<KeyId, String>, ChainError> {
        Ok(self
            .chain
            .ledger()
            .cluster_nodes(&self.storage)
            .map_err(ChainError::from)?
            .into_iter()
            .filter_map(|(id, node)| node.name.map(|name| (id, name)))
            .collect())
    }

    /// The root envelope of the chain of this node. A joining node gets it
    /// to build on.
    pub fn root_envelope(&self) -> Result<Envelope, storage::sqlite::Error> {
        Ok(self
            .storage
            .envelope(self.oldest)?
            .expect("the oldest-envelope file names an envelope the store holds"))
    }

    /// The data that a joining node gets to build on: the root envelope
    /// and, if compaction moved the root past the `Init`, the checkpoint of
    /// the state at the root. One borrow reads both, so a compaction cannot
    /// occur between the two reads.
    pub fn welcome_root(&self) -> Result<(Envelope, Option<FullCheckpoint>), ChainError> {
        let root = self.root_envelope().map_err(ChainError::Storage)?;
        let state = match root.payload() {
            Msg::Init(_) => None,
            _ => Some(
                Ledger::open(&self.storage, self.oldest)?
                    .checkpoint(&self.storage)
                    .map_err(ChainError::Storage)?,
            ),
        };
        Ok((root, state))
    }

    /// The keys that the ledger trusts at the current head.
    pub fn trusted_keys(&self) -> Result<BTreeMap<KeyId, Key>, ChainError> {
        self.chain
            .ledger()
            .trusted_keys(&self.storage)
            .map_err(ChainError::from)
    }

    /// Returns `Ok(())` if the key of this node alone can sign an envelope that
    /// the ledger accepts.
    pub fn signs_alone(&self) -> Result<Result<(), CannotSignAlone>, ChainError> {
        let ledger = self.chain.ledger();
        let weight = self
            .trusted_keys()?
            .get(&self.key_id())
            .map_or(0, Key::weight);
        let min_weight = ledger.min_envelope_weight(&self.storage)?;
        let min_signatures = ledger.min_envelope_signatures(&self.storage)?;
        Ok(if weight < min_weight {
            Err(CannotSignAlone::Weight {
                own: weight,
                min: min_weight,
            })
        } else if min_signatures > 1 {
            Err(CannotSignAlone::Signatures {
                min: min_signatures,
            })
        } else {
            Ok(())
        })
    }

    /// Admits a node to the cluster. It trusts `key` under its own id, then
    /// lists `addr` under that id in `_lotus_nodes`. Each step is one
    /// envelope signed by this node. Returns the digest of the listing. The
    /// joiner watches for this digest, because it is the last envelope.
    ///
    /// Two writes, not one: a message changes only one namespace. The trust
    /// is first, so an envelope that the new node signs between the two
    /// writes already verifies.
    pub fn admit(
        &mut self,
        key: Key,
        addr: &iroh::EndpointAddr,
    ) -> Result<EnvelopeDigest, AdmitError> {
        let id = key.id().to_hex().as_ref().to_owned();
        let entry = |namespace: &str, value: Value| {
            let key = NamespaceKey::try_new(namespace).expect("the reserved key is static");
            let path = SubkeyPath::try_new(vec![Subkey::Key(id.clone())])
                .expect("one segment is not empty");
            move |prev| {
                Msg::SetNamespaceKey(SetNamespaceKey {
                    prev,
                    key,
                    path,
                    value: Some(value),
                })
            }
        };
        let listing = Value::Map(BTreeMap::from_iter([(
            "iroh".to_owned(),
            Value::try_from(addr).map_err(AdmitError::Addr)?,
        )]));

        self.sign_write(entry(TRUSTED_KEYS_KEY, Value::Key(key)))
            .map_err(AdmitError::Chain)?;
        let (digest, _) = self
            .sign_write(entry(CLUSTER_NODES_KEY, listing))
            .map_err(AdmitError::Chain)?;
        Ok(digest)
    }

    /// Makes the `_lotus_nodes` listing of this node agree with `addr`, the
    /// current reachable address of its endpoint.
    ///
    /// Compares and writes under one borrow. Thus the write chains onto the
    /// state that was compared, and the indices in an edit apply to that
    /// state. Only the transports under the `iroh` field of the entry are
    /// written, usually only the transports that changed: see
    /// `advertise_batch`. All other data under this node stays.
    ///
    /// Only maintains the transports of the endpoint that the ledger
    /// already names:
    ///  - A node that the ledger does not list stays unlisted.
    ///  - A node that is listed under a different endpoint id does not
    ///    change.
    ///
    /// The operator decides which endpoint a node is and whether the node
    /// is listed, and this function must not undo that decision. Otherwise,
    /// a daemon started on a copied state directory with a new key takes
    /// the entry of the original node.
    ///
    /// This function does not check that the node is in sync with its
    /// peers. A write onto a stale head makes a fork, and the fork can
    /// remove the writes of other nodes. Thus the
    /// [address publisher](crate::addr_publish) reads
    /// [`listing`](Self::listing) first, and syncs before it calls this
    /// function.
    pub fn advertise(&mut self, addr: &iroh::EndpointAddr) -> Result<Advertised, AdvertiseError> {
        if let Some(kept) = self.listing(addr)?.kept() {
            return Ok(kept);
        }

        let batch = self.advertise_batch(addr)?;
        let digest = batch
            .last()
            .expect("a run carries the whole write at the least")
            .digest()
            .map_err(wire_err)?;
        self.insert(batch).map_err(AdvertiseError::Chain)?;
        Ok(Advertised::Written(digest))
    }

    /// Compares the `_lotus_nodes` listing of this node with `addr`, and
    /// writes nothing. [`Listing::Stale`] means that
    /// [`advertise`](Self::advertise) writes for the same address at the
    /// same head.
    pub fn listing(&self, addr: &iroh::EndpointAddr) -> Result<Listing, AdvertiseError> {
        let listed = self.peer_addresses().map_err(AdvertiseError::Chain)?;
        let Some(current) = listed.get(&self.key_id()) else {
            return Ok(Listing::NotListed);
        };
        if current == addr {
            return Ok(Listing::Current);
        }
        if current.id != addr.id {
            return Ok(Listing::OtherEndpoint(current.id));
        }
        Ok(match self.signs_alone().map_err(AdvertiseError::Chain)? {
            Ok(()) => Listing::Stale,
            Err(reason) => Listing::CannotSign(reason),
        })
    }

    /// The run of envelopes that changes the listed transports of this node
    /// to the transports of `addr`. This is the smaller of two runs: a
    /// write of the full array, or edits to the entries that changed.
    ///
    /// The endpoint id is never written. [`advertise`](Self::advertise)
    /// refuses a listing under a different id, so the id in the ledger is
    /// already correct. A rewrite that included the id would only use more
    /// bytes.
    ///
    /// An address usually changes one transport at a time. An edit contains
    /// one entry, but a rewrite contains all entries. But each edit is a
    /// separate signed envelope. If many edits are necessary, they cost more
    /// than the entries that they save. Thus both runs are built, and the
    /// smaller run is used. The size is measured, not estimated.
    fn advertise_batch(&self, addr: &iroh::EndpointAddr) -> Result<Vec<Envelope>, AdvertiseError> {
        let wanted = addr
            .addrs
            .iter()
            .map(Value::try_from)
            .collect::<Result<Vec<_>, _>>()
            .map_err(AdvertiseError::Addr)?;
        let whole = self.sign_updates([Update::Transports(wanted.clone())])?;
        let Some(edits) = self
            .transport_edits(&wanted)?
            .filter(|edits| !edits.is_empty())
        else {
            return Ok(whole);
        };
        let edited = self.sign_updates(edits)?;
        Ok(if batch_bytes(&edited)? < batch_bytes(&whole)? {
            edited
        } else {
            whole
        })
    }

    /// The edits that change the listed transports of this node to
    /// `wanted`. An entry that the listing no longer needs is replaced with
    /// a missing entry. The remaining entries are dropped or appended.
    /// `None` if the listing has no array to edit. Then only a full write
    /// can repair it.
    ///
    /// Entries are compared in their stored form, not in their parsed form.
    /// Thus an entry for a transport that this build does not know is
    /// replaced, the same as a full write does. A duplicate entry is
    /// replaced for the same reason.
    fn transport_edits(&self, wanted: &[Value]) -> Result<Option<Vec<Update>>, AdvertiseError> {
        let key = NamespaceKey::try_new(CLUSTER_NODES_KEY).expect("the reserved key is static");
        let path = self.listing_path([Subkey::Key(ADDRS.to_owned())]);
        let listed = self
            .storage
            .value_at(self.head(), &key, path.as_ref())
            .map_err(|e| AdvertiseError::Chain(ChainError::Storage(e)))?;
        let Some(Value::Array(listed)) = listed else {
            return Ok(None);
        };

        // The entries that the listing keeps stay at their indices. All
        // other indices are spare: they are written over or dropped.
        let mut kept = HashSet::new();
        let spare = listed
            .iter()
            .enumerate()
            .filter(|(_, entry)| !(wanted.contains(entry) && kept.insert(*entry)))
            .map(|(index, _)| u32::try_from(index))
            .collect::<Result<Vec<_>, _>>();
        // Do not edit a listing that is longer than an index can address.
        let Ok(spare) = spare else {
            return Ok(None);
        };
        let missing = wanted
            .iter()
            .filter(|entry| !listed.contains(entry))
            .cloned()
            .collect::<Vec<_>>();

        let paired = spare.len().min(missing.len());
        let appended = missing[paired..].iter().cloned().map(Update::Append);
        let replaced = spare[..paired]
            .iter()
            .zip(&missing[..paired])
            .map(|(&index, entry)| Update::Replace(index, entry.clone()));
        // Highest index first, so a drop never moves an index that a later
        // edit uses.
        let dropped = spare[paired..].iter().rev().copied().map(Update::Drop);

        // Additions before removals. Thus each listing that a peer can read
        // between the envelopes contains a superset of the addresses where
        // this node is reachable. An incomplete run leaves the node
        // reachable, never unreachable.
        Ok(Some(appended.chain(replaced).chain(dropped).collect()))
    }

    /// Signs `updates` into a run, parents first. Each envelope chains onto
    /// the envelope before it, and the first envelope chains onto the
    /// current head.
    ///
    /// The envelopes are signed, not only described, so that runs can be
    /// compared by their real size in bytes.
    fn sign_updates(
        &self,
        updates: impl IntoIterator<Item = Update>,
    ) -> Result<Vec<Envelope>, AdvertiseError> {
        updates
            .into_iter()
            .try_fold((self.head(), Vec::new()), |(prev, mut batch), update| {
                let envelope = self
                    .keys
                    .sign(Envelope::new(self.advertise_msg(prev, update)))
                    .map_err(wire_err)?;
                let next = envelope.digest().map_err(wire_err)?;
                batch.push(envelope);
                Ok((next, batch))
            })
            .map(|(_, batch)| batch)
    }

    /// The message for `update`, chained onto `prev`.
    fn advertise_msg(&self, prev: EnvelopeDigest, update: Update) -> Msg {
        let key = || NamespaceKey::try_new(CLUSTER_NODES_KEY).expect("the reserved key is static");
        let addrs = || Subkey::Key(ADDRS.to_owned());
        let set = |path, value| {
            Msg::SetNamespaceKey(SetNamespaceKey {
                prev,
                key: key(),
                path,
                value,
            })
        };
        match update {
            Update::Transports(entries) => {
                set(self.listing_path([addrs()]), Some(Value::Array(entries)))
            }
            Update::Replace(index, entry) => set(
                self.listing_path([addrs(), Subkey::Index(index)]),
                Some(entry),
            ),
            Update::Drop(index) => set(self.listing_path([addrs(), Subkey::Index(index)]), None),
            Update::Append(entry) => Msg::AmendNamespaceKey(AmendNamespaceKey {
                prev,
                key: key(),
                path: Some(self.listing_path([addrs()])),
                op: AmendOp::AppendEntry(entry),
            }),
        }
    }

    /// The path to the `iroh` field of the `_lotus_nodes` entry of this
    /// node, followed by `below`.
    fn listing_path(&self, below: impl IntoIterator<Item = Subkey>) -> SubkeyPath {
        SubkeyPath::try_new(
            [
                Subkey::Key(self.key_id().to_hex().as_ref().to_owned()),
                Subkey::Key("iroh".to_owned()),
            ]
            .into_iter()
            .chain(below)
            .collect(),
        )
        .expect("two segments are not empty")
    }

    /// Answers one sync-machine query against the chain of this node. This
    /// is the core side of the `Effect::Ask` contract of the `sync` crate.
    pub fn sync_answer(&self, query: sync::Query) -> Result<sync::Answer, storage::sqlite::Error> {
        match query {
            sync::Query::ContainsEnvelope(digest) => self
                .storage
                .envelope(digest)
                .map(|stored| sync::Answer::Contains(stored.is_some())),
            sync::Query::Locator => self
                .walk_canonical(|walk| sync::locator::sample(walk))
                .map(sync::Answer::Locator),
            sync::Query::SplitPoint(entries) => self
                .walk_canonical(|walk| sync::locator::split(&entries, walk))
                .map(sync::Answer::SplitPoint),
            sync::Query::Segment { after } => self.segment(after).map(sync::Answer::Segment),
        }
    }

    /// Streams the canonical path, newest first, into `consume`, as digests
    /// only. It does not materialize the path or decode an envelope: each
    /// step is one [`Storage::parent`] column read. This runs on the
    /// mainloop, so the maximum cost is O(chain) steps. A heavier operation
    /// here stops all other callers. A storage failure ends the walk early
    /// and is returned as the error. The result of `consume` is discarded.
    fn walk_canonical<T>(
        &self,
        consume: impl FnOnce(&mut dyn Iterator<Item = EnvelopeDigest>) -> T,
    ) -> Result<T, storage::sqlite::Error> {
        let mut failure = None;
        let mut walk = std::iter::successors(Some(self.chain.head()), |&at| {
            match self.storage.parent(at) {
                Ok(parent) => parent,
                Err(err) => {
                    failure = Some(err);
                    None
                }
            }
        });
        let out = consume(&mut walk);
        match failure {
            None => Ok(out),
            Some(err) => Err(err),
        }
    }

    /// The canonical path immediately after `after`, parents first, within
    /// the sync segment budgets. Empty if `after` is the head, or if `after`
    /// is no longer on the canonical path. Thus a reorg during a session
    /// ends a stream early, not incorrectly.
    fn segment(&self, after: EnvelopeDigest) -> Result<Vec<Envelope>, storage::sqlite::Error> {
        let newer = self.walk_canonical(|walk| {
            let mut newer = Vec::new();
            for digest in walk {
                if digest == after {
                    return Some(newer);
                }
                newer.push(digest);
            }
            None
        })?;
        let Some(newer) = newer else {
            return Ok(Vec::new());
        };

        let mut budget = sync::SEGMENT_BYTE_BUDGET as usize;
        let mut segment = Vec::new();
        for digest in newer
            .into_iter()
            .rev()
            .take(sync::MAX_BATCH_ENVELOPES as usize)
        {
            let envelope = self
                .storage
                .envelope(digest)?
                .expect("the canonical walk visits only stored envelopes");
            let cost = wire::encode(&envelope)
                .expect("a stored envelope re-encodes")
                .len();
            // Always include the first envelope, whatever its size. If it
            // is excluded, the stream ends early and sync stops at this
            // point permanently. An oversize frame at least fails with a
            // clear error.
            if !segment.is_empty() && cost > budget {
                break;
            }
            budget = budget.saturating_sub(cost);
            segment.push(envelope);
        }
        Ok(segment)
    }
}

/// Loads the node's ledger signing key from `state_dir`.
async fn load_signing_key(state_dir: &Path) -> Result<SigningKey, InitError> {
    load_secret(
        state_dir.join(SIGNING_KEY_FILENAME),
        "reading signing-key",
        InitError::SigningKeyLength,
    )
    .await
    .map(SigningKey::from)
}

/// Loads the node's iroh secret key from `state_dir`.
async fn load_iroh_secret(state_dir: &Path) -> Result<SecretKey, InitError> {
    load_secret(
        state_dir.join(IROH_SECRET_FILENAME),
        "reading iroh-secret",
        InitError::IrohSecretLength,
    )
    .await
    .map(|secret| SecretKey::from_bytes(&secret))
}

/// Reads the 32 bytes of key material at `path`. If the file has a different
/// length, returns the error from `wrong_length`.
async fn load_secret(
    path: PathBuf,
    reading: &'static str,
    wrong_length: impl FnOnce(PathBuf, usize) -> InitError,
) -> Result<[u8; 32], InitError> {
    let bytes = fs::read(&path)
        .await
        .map_err(|e| InitError::IO(e, reading))?;

    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| wrong_length(path, bytes.len()))
}

/// The two keys of a node. [`Core`] uses them, and [`Core::prepare_join`]
/// writes them before there is a chain.
#[derive(Debug, Clone)]
pub struct NodeKeys {
    /// The only key that this node signs ledger envelopes with.
    signing_key: SigningKey,
    /// The only key that identifies the iroh endpoint of this node. It is
    /// not related to the ledger: peers dial it, the trusted key set never
    /// names it, and it signs no envelope.
    iroh_secret: SecretKey,
}

impl NodeKeys {
    /// Reads both keys from `state_dir`.
    async fn load(state_dir: &Path) -> Result<Self, InitError> {
        Ok(Self {
            signing_key: load_signing_key(state_dir).await?,
            iroh_secret: load_iroh_secret(state_dir).await?,
        })
    }

    /// Generates two new keys and saves them under `state_dir`. They replace
    /// the keys that were there: a node has exactly one of each. The keys
    /// are returned as read back from disk, so a core is the same on all
    /// paths.
    ///
    /// Does not use `SigningKey::new`: ed25519-zebra uses the rand_core 0.6
    /// traits, but the workspace uses rand 0.10, so no RNG here satisfies
    /// it. `new` only fills 32 bytes and calls `from`, as `load` does.
    async fn generate(state_dir: &Path) -> Result<Self, InitError> {
        write_secret(
            &state_dir.join(SIGNING_KEY_FILENAME),
            &draw_secret()?,
            ("creating signing-key", "saving signing-key"),
        )
        .await?;
        write_secret(
            &state_dir.join(IROH_SECRET_FILENAME),
            &draw_secret()?,
            ("creating iroh-secret", "saving iroh-secret"),
        )
        .await?;
        Self::load(state_dir).await
    }

    /// The key that this node signs ledger envelopes with.
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// The public part of the signing key, in the form that the key set of
    /// the ledger uses.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::Ed25519(Ed25519PublicKey::from_bytes(
            self.signing_key.verification_key().into(),
        ))
    }

    /// The id of this node in the ledger.
    pub fn key_id(&self) -> KeyId {
        self.public_key().id()
    }

    /// The secret that identifies the iroh endpoint of this node.
    pub fn iroh_secret(&self) -> &SecretKey {
        &self.iroh_secret
    }

    /// Signs `envelope` with the key of this node and attaches the signature.
    ///
    /// All parts of the envelope except its signatures must already be set,
    /// timestamps included, because the signed digest covers them.
    pub fn sign(&self, envelope: Envelope) -> Result<Envelope, wire::Error> {
        let digest = envelope.signature_digest()?;
        let signature = Signature::Ed25519(Ed25519Signature::from_bytes(
            self.signing_key.sign(digest.as_bytes()).to_bytes(),
        ));
        Ok(envelope.with_signature(self.key_id(), signature))
    }
}

/// The reason that a node could not be admitted.
#[derive(Debug, thiserror::Error)]
pub enum AdmitError {
    #[error("the endpoint address has no ledger encoding")]
    Addr(#[source] wire::msg::AddrError),
    #[error("writing the admission")]
    Chain(#[source] ChainError),
    #[error("the server is shutting down")]
    ServerGone,
}

/// One change to the listed transports of this node. Each change is one
/// envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Update {
    /// Writes the full transport array.
    Transports(Vec<Value>),
    /// Writes over the entry at this index.
    Replace(u32, Value),
    /// Drops the entry at this index. The entries after it move down.
    Drop(u32),
    /// Appends an entry to the transport array.
    Append(Value),
}

/// The size of a run of envelopes when stored and gossiped: the canonical
/// encoding of each envelope, signatures included, because a peer receives
/// that.
fn batch_bytes(batch: &[Envelope]) -> Result<usize, AdvertiseError> {
    batch.iter().try_fold(0, |total, envelope| {
        Ok(total + wire::encode(envelope).map_err(wire_err)?.len())
    })
}

/// Converts an encoding failure into an advertisement error.
fn wire_err(e: wire::Error) -> AdvertiseError {
    AdvertiseError::Chain(ChainError::Wire(e))
}

/// The maximum number of lost writes that one insert logs, one line for
/// each. A deep reorg can remove many envelopes. `lotusctl chain --orphans`
/// lists all of them.
const MAX_LOST_REPORTS: usize = 32;

/// The envelopes of a run that were not in the log before the insert of
/// the run.
#[derive(Debug)]
struct Arrivals {
    /// The parent of the first envelope of the run.
    below: Option<EnvelopeDigest>,
    new: Vec<EnvelopeDigest>,
}

/// The namespace and the path that `msg` writes, for a log line. An `Init`
/// writes no single namespace.
fn target(msg: &Msg) -> (Option<&NamespaceKey>, Option<&SubkeyPath>) {
    match msg {
        Msg::Init(_) => (None, None),
        Msg::SetNamespace(set) => (Some(&set.key), None),
        Msg::DeleteNamespace(delete) => (Some(&delete.key), None),
        Msg::SetNamespaceKey(set) => (Some(&set.key), Some(&set.path)),
        Msg::AmendNamespaceKey(amend) => (Some(&amend.key), amend.path.as_ref()),
    }
}

/// The ids of the keys that signed `envelope`, for a log line.
fn signers(envelope: &Envelope) -> String {
    envelope
        .signatures()
        .keys()
        .map(|id| id.to_hex().as_ref().to_owned())
        .collect::<Vec<_>>()
        .join(",")
}

/// The `_lotus_nodes` listing of this node, compared with an address. This
/// is the result of [`Core::listing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listing {
    /// The ledger lists this address.
    Current,
    /// The ledger lists other transports for this endpoint, and this node
    /// can sign the update alone.
    Stale,
    /// The ledger does not list this node.
    NotListed,
    /// The ledger lists this node under the given endpoint id.
    OtherEndpoint(iroh::EndpointId),
    /// The listing is stale, but the signature of this node alone is not
    /// sufficient for the update.
    CannotSign(CannotSignAlone),
}

impl Listing {
    /// The result of an advertise that writes nothing for this listing.
    /// `None` for a stale listing, which needs a write.
    pub fn kept(self) -> Option<Advertised> {
        match self {
            Listing::Current => Some(Advertised::Unchanged),
            Listing::Stale => None,
            Listing::NotListed => Some(Advertised::NotListed),
            Listing::OtherEndpoint(id) => Some(Advertised::OtherEndpoint(id)),
            Listing::CannotSign(reason) => Some(Advertised::CannotSign(reason)),
        }
    }
}

/// The result of [`Core::advertise`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Advertised {
    /// The ledger already listed this address.
    Unchanged,
    /// The listing was updated. Contains the digest of the last envelope of
    /// the update, which can have more than one envelope.
    Written(EnvelopeDigest),
    /// The ledger does not list this node, so there is no listing to update.
    NotListed,
    /// The ledger lists this node under the given endpoint id, not the
    /// endpoint id that it serves on. Thus this endpoint does not keep the
    /// listing.
    OtherEndpoint(iroh::EndpointId),
    /// The listing is stale, but the signature of this node alone is not
    /// sufficient for the update.
    CannotSign(CannotSignAlone),
}

/// The reason that [`Core::advertise`] could not run.
#[derive(Debug, thiserror::Error)]
pub enum AdvertiseError {
    #[error("the endpoint address has no ledger encoding")]
    Addr(#[source] wire::msg::AddrError),
    #[error("reading or writing the listing")]
    Chain(#[source] ChainError),
    #[error("the server is shutting down")]
    ServerGone,
}

/// The reason that an envelope signed only by this node does not apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CannotSignAlone {
    #[error("this node's key weighs {own}, below the ledger's floor of {min}")]
    Weight { own: u32, min: u32 },
    #[error("the ledger requires {min} signatures per envelope")]
    Signatures { min: u32 },
}

/// Gets 32 random bytes for an invite token, from the same source as a key.
pub(crate) fn draw_token() -> Result<[u8; 32], rand::rngs::SysError> {
    let mut token = [0u8; 32];
    SysRng.try_fill_bytes(&mut token)?;
    Ok(token)
}

/// Gets 32 random bytes of key material.
///
/// Gets them directly from the OS, not through a userspace generator. This
/// is one 32-byte read, so the speed of ThreadRng gives no benefit, and
/// ThreadRng keeps PRNG state that exists after the key.
fn draw_secret() -> Result<[u8; 32], InitError> {
    let mut secret = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut secret)
        .map_err(InitError::Entropy)?;
    Ok(secret)
}

/// Creates the state directory, with mode 0750 on unix: the group needs
/// traverse permission to get to the control socket in it.
async fn create_state_dir(state_dir: &Path) -> Result<(), InitError> {
    fs::create_dir_all(state_dir)
        .await
        .map_err(|e| InitError::IO(e, "creating state-dir"))?;
    // Set the mode here: `create_dir_all` uses the umask.
    #[cfg(unix)]
    fs::set_permissions(
        state_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o750),
    )
    .await
    .map_err(|e| InitError::IO(e, "setting state-dir permissions"))?;
    Ok(())
}

/// The result of a compaction pass on the envelope log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compacted {
    /// The oldest envelope before the pass.
    pub from: EnvelopeDigest,
    /// The oldest envelope after the pass. It is `from` if the pass did not
    /// move it.
    pub to: EnvelopeDigest,
    /// The number of envelopes pruned (removed from the log).
    pub pruned: u64,
}

/// The reason that a compaction pass failed.
#[derive(Debug, thiserror::Error)]
pub enum CompactError {
    #[error("pruning the chain")]
    Chain(#[source] ChainError),
    /// The new root could not be recorded. Nothing was pruned.
    #[error("recording the new oldest envelope")]
    IO(#[source] std::io::Error),
    /// The server is not running, or is stopping.
    #[error("the server is shutting down")]
    ServerGone,
}

/// The point where compaction cuts the canonical path (the oldest envelope
/// that it keeps), and the number of envelopes after the cut. `None` if
/// there are no envelopes to cut. `path` is the canonical walk, newest
/// first, with the time when this node first stored each entry.
///
/// An envelope is kept if one or more of these conditions is true:
///  - It is one of the newest `keep_envelopes`.
///  - It was stored at or after `cutoff`. `None` keeps all envelopes.
///  - The walk has not yet passed a digest in `pinned`. If a pinned digest
///    is not on the path, the full path is kept until the invite that
///    pins it expires.
///
/// Envelopes arrive parents first, so the times on the path only decrease.
/// After the first envelope that fails all conditions, all remaining
/// envelopes also fail.
fn choose_cut(
    path: &[(EnvelopeDigest, StoredAt)],
    keep_envelopes: NonZeroU32,
    cutoff: Option<StoredAt>,
    pinned: &BTreeSet<EnvelopeDigest>,
) -> Option<(EnvelopeDigest, u64)> {
    let cutoff = cutoff?;
    let keep = keep_envelopes.get() as usize;
    let mut unseen = pinned.clone();
    for (index, &(digest, stored_at)) in path.iter().enumerate() {
        let pins = unseen.remove(&digest);
        if pins || !unseen.is_empty() || index < keep || stored_at >= cutoff {
            continue;
        }
        // `index >= 1`: the head is always kept, because `keep_envelopes`
        // is at least one.
        let (cut, _) = path[index - 1];
        return Some((cut, (path.len() - index) as u64));
    }
    None
}

/// Durably records `oldest` as the digest that the chain reopens from. The
/// value is written to a file next to the final name, then renamed over it.
/// Thus a crash leaves the old value or the new value, never a truncated
/// value.
async fn write_oldest(state_dir: &Path, oldest: EnvelopeDigest) -> Result<(), std::io::Error> {
    let staged = state_dir.join(format!("{OLDEST_ENVELOPE_FILENAME}.next"));
    let mut file = fs::File::create(&staged).await?;
    file.write_all(oldest.as_bytes()).await?;
    // `write_all` only queues the bytes. `sync_all` waits, so the rename
    // cannot occur before the content is written.
    file.sync_all().await?;
    drop(file);
    fs::rename(&staged, state_dir.join(OLDEST_ENVELOPE_FILENAME)).await
}

/// Writes key material to `path`. Reports the two possible failures with
/// the given labels.
async fn write_secret(
    path: &Path,
    secret: &[u8; 32],
    (creating, saving): (&'static str, &'static str),
) -> Result<(), InitError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    // Create with mode 0600. Do not create with wider permissions and then
    // restrict them: a secret key must never be group- or world-readable, not
    // even for the duration of one write. `mode` is the unix-only inherent
    // method of tokio, not `OpenOptionsExt`.
    #[cfg(unix)]
    options.mode(0o600);

    let mut file = options
        .open(path)
        .await
        .map_err(|e| InitError::IO(e, creating))?;
    file.write_all(secret)
        .await
        .map_err(|e| InitError::IO(e, saving))?;

    // `write_all` only queues the bytes onto the tokio blocking pool, and a
    // dropped `File` never waits for them. Without this, the next read can
    // find the file empty, or truncated to nothing on a rewrite. `sync_all`
    // waits, and makes the key durable against a crash: a node that loses
    // this file loses the endpoint that peers dial.
    file.sync_all().await.map_err(|e| InitError::IO(e, saving))
}

#[derive(Debug)]
pub enum InitError {
    /// An I/O error.
    IO(std::io::Error, &'static str),
    /// The state directory already contains a cluster. Contains that directory.
    AlreadyInitialized(PathBuf),
    /// The OS could not supply entropy for a new key.
    Entropy(rand::rngs::SysError),
    /// The genesis envelope could not be encoded to be signed.
    Wire(wire::Error),
    /// The signing key file was not exactly 32 bytes. Contains its path and length.
    SigningKeyLength(PathBuf, usize),
    /// The iroh secret file was not exactly 32 bytes. Contains its path and length.
    IrohSecretLength(PathBuf, usize),
    /// The oldest-envelope file was not exactly 32 bytes. Contains its length.
    OldestDigestLength(usize),
    /// An error occurred initializing the sqlite database.
    Storage(storage::sqlite::Error),
    /// Error when replaying the chain back to head.
    Chain(state::Error<storage::sqlite::Error>),
}

impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InitError::IO(_, what) => write!(f, "{what}"),
            InitError::AlreadyInitialized(dir) => {
                write!(f, "{} already holds a cluster", dir.display())
            }
            InitError::Entropy(_) => f.write_str("the OS could not supply entropy for a key"),
            InitError::Wire(_) => f.write_str("encoding the genesis envelope"),
            InitError::SigningKeyLength(path, len) => {
                write!(f, "{} holds {len} bytes, not a 32-byte key", path.display())
            }
            InitError::IrohSecretLength(path, len) => {
                write!(
                    f,
                    "{} holds {len} bytes, not a 32-byte secret",
                    path.display()
                )
            }
            InitError::OldestDigestLength(len) => {
                write!(
                    f,
                    "the oldest-envelope file holds {len} bytes, not a 32-byte digest"
                )
            }
            InitError::Storage(_) => f.write_str("opening the store"),
            InitError::Chain(_) => f.write_str("opening the chain"),
        }
    }
}

impl core::error::Error for InitError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            InitError::IO(err, _) => Some(err),
            InitError::Entropy(err) => Some(err),
            InitError::Wire(err) => Some(err),
            InitError::Storage(err) => Some(err),
            InitError::Chain(err) => Some(err),
            InitError::AlreadyInitialized(_)
            | InitError::SigningKeyLength(..)
            | InitError::IrohSecretLength(..)
            | InitError::OldestDigestLength(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(byte: u8) -> EnvelopeDigest {
        EnvelopeDigest::from_bytes([byte; 32])
    }

    fn at(millis: i64) -> StoredAt {
        StoredAt::from_timestamp_millis(millis).unwrap()
    }

    const KEEP_TWO: NonZeroU32 = NonZeroU32::new(2).unwrap();

    /// A canonical path, newest first: digests 9, 8, …, stored one
    /// millisecond apart. The newest is at `newest` millis.
    fn path(len: u8, newest: i64) -> Vec<(EnvelopeDigest, StoredAt)> {
        (0..len)
            .map(|n| (digest(9 - n), at(newest - i64::from(n))))
            .collect()
    }

    #[test]
    fn the_newest_envelopes_are_kept_by_count() {
        // All envelopes are old. Only the count condition keeps envelopes.
        let cut = choose_cut(&path(5, 1_000), KEEP_TWO, Some(at(2_000)), &BTreeSet::new());
        assert_eq!(cut, Some((digest(8), 3)));
    }

    #[test]
    fn young_envelopes_are_kept_past_the_count() {
        // The three newest are at or after the cutoff, so the time condition
        // keeps more envelopes than the count condition.
        let cut = choose_cut(&path(5, 1_000), KEEP_TWO, Some(at(998)), &BTreeSet::new());
        assert_eq!(cut, Some((digest(7), 2)));
    }

    #[test]
    fn a_pinned_digest_holds_the_walk_open() {
        let pinned = BTreeSet::from([digest(6)]);
        let cut = choose_cut(&path(5, 1_000), KEEP_TWO, Some(at(2_000)), &pinned);
        assert_eq!(cut, Some((digest(6), 1)), "the pin itself is kept");
    }

    #[test]
    fn a_pin_that_never_turns_up_keeps_everything() {
        let pinned = BTreeSet::from([digest(0xEE)]);
        assert_eq!(
            choose_cut(&path(5, 1_000), KEEP_TWO, Some(at(2_000)), &pinned),
            None
        );
    }

    #[test]
    fn no_cutoff_keeps_everything() {
        assert_eq!(
            choose_cut(&path(5, 1_000), KEEP_TWO, None, &BTreeSet::new()),
            None
        );
    }

    #[test]
    fn a_path_within_the_count_has_no_cut() {
        assert_eq!(
            choose_cut(&path(2, 1_000), KEEP_TWO, Some(at(2_000)), &BTreeSet::new()),
            None
        );
    }
}
