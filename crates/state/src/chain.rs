//! Fork resolution over the envelopes that a node has seen.

use std::collections::HashSet;

use storage::Storage;
use wire::{Envelope, EnvelopeDigest, Msg, msg::FullCheckpoint};

use crate::{ApplyError, Error, Ledger};

/// The canonical path through the envelopes to the latest state.
///
/// A [`Ledger`] replays a sequence of envelopes (log messages) exactly to
/// get a state. A [`Chain`] can also handle a parent envelope that has more
/// than one child envelope. This is a fork in the chain.
///
/// Deterministic rules select the winner at each fork:
///  1. The highest verified signature weight wins.
///  2. If the weights are equal, the highest digest wins.
///
/// If a winning envelope fails to apply, the chain discards it and its
/// children, and the walk returns the failure as its error. The chain does
/// not adopt a losing sibling in its place until the next walk.
///
/// A switch between branches is cheap because the store keeps the versions
/// of the two branches. The ledger opens again at the fork point and applies
/// only the envelopes that it did not apply before. All durable data is in
/// the store. The chain itself is only a cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    root: EnvelopeDigest,
    ledger: Ledger,
}

/// The effect of [`Chain::insert`] on the canonical head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insert {
    /// The head moved forward. The old head is an ancestor of the new head.
    Extended,
    /// The canonical chain switched branches and left `from`.
    Reorged {
        /// The head that the chain left.
        from: EnvelopeDigest,
    },
    /// The head did not move because the envelope is on a losing fork.
    Unchanged,
    /// The envelope was already in the log of the store, *and* the head did
    /// not move. Another chain that shares the store can store a duplicate
    /// that this cursor has not folded in yet. Such a duplicate reports the
    /// movement instead.
    Duplicate,
}

impl Chain {
    /// Opens a chain from the `Init` envelope that starts it. Stores the
    /// envelope and installs its checkpoint.
    pub fn init<S: Storage>(
        storage: &mut S,
        mut envelope: Envelope,
    ) -> Result<Self, Error<S::Error>> {
        let ledger = Ledger::init(storage, &envelope)?;
        let root = ledger.head();

        // Genesis has no parent, so its signatures are verified against
        // the key set that genesis itself installs. This is circular: the
        // operator decides to trust a root. The chain cannot prove it.
        let status = ledger.verify_envelope(storage, &envelope)?;
        envelope.set_verification_status(status);

        storage
            .put_envelope(root, envelope)
            .map_err(Error::Storage)?;
        Ok(Self { root, ledger })
    }

    /// Reopens the chain rooted at `root`, and derives the canonical head
    /// again from the envelopes in the log of the store. A node uses this to
    /// continue after a restart.
    ///
    /// The root is an `Init` until [`compact`](Self::compact) moves it.
    /// After that, the root is the cut. The cut can be any envelope that has
    /// a version in the store. That version is the state that all pruned
    /// envelopes folded down to. If the log does not contain the envelope of
    /// the root, or the store does not contain its version, the result is
    /// [`Error::UnknownHead`].
    pub fn open<S: Storage>(
        storage: &mut S,
        root: EnvelopeDigest,
    ) -> Result<Self, Error<S::Error>> {
        storage
            .envelope(root)
            .map_err(Error::Storage)?
            .ok_or(Error::UnknownHead(root))?;
        let mut chain = Self {
            root,
            ledger: Ledger::open(storage, root)?,
        };
        chain.ledger = chain.canonicalize(storage)?;
        Ok(chain)
    }

    /// Opens a chain with `envelope` as the oldest message, and `state` as
    /// its state.
    ///
    /// The envelope is stored with the status that it arrived with, and is
    /// not verified. The key set that could verify it is at its parent, and
    /// compaction pruned the parent. The status of a root decides nothing.
    /// Only children compete at forks, and they verify against the checkpoint.
    pub fn adopt<S: Storage>(
        storage: &mut S,
        envelope: Envelope,
        state: &FullCheckpoint,
    ) -> Result<Self, Error<S::Error>> {
        if matches!(envelope.payload(), Msg::Init(_)) {
            return Err(Error::Apply(ApplyError::UnexpectedInit));
        }
        let ledger = Ledger::adopt(storage, &envelope, state)?;
        let root = ledger.head();

        storage
            .put_envelope(root, envelope)
            .map_err(Error::Storage)?;
        Ok(Self { root, ledger })
    }

    /// Prunes all envelopes strictly older than `cut`. On success, returns
    /// the number of envelopes removed from the log. The head does not move.
    ///
    /// `cut` must be an envelope on the canonical path below the head. If it
    /// is not, the result is [`Error::Diverged`].
    ///
    /// Compaction also deletes the dead fork branches and the state at all
    /// pruned envelopes.
    pub fn compact<S: Storage>(
        &mut self,
        storage: &mut S,
        cut: EnvelopeDigest,
    ) -> Result<u64, Error<S::Error>> {
        // The canonical path head..cut. These versions must stay.
        let mut keep = vec![self.head()];
        while let Some(&at) = keep.last().filter(|&&at| at != cut) {
            match storage.parent(at).map_err(Error::Storage)? {
                Some(parent) => keep.push(parent),
                None => {
                    return Err(Error::Diverged {
                        from: self.head(),
                        to: cut,
                    });
                }
            }
        }

        // The ancestors of the cut, nearest first, down to the oldest
        // envelope in the log. The deepest can be a digest that is not in
        // the log, because a parent hop gets the digest before the log is read.
        let mut ancestors = Vec::new();
        let mut at = cut;
        while let Some(parent) = storage.parent(at).map_err(Error::Storage)? {
            ancestors.push(parent);
            at = parent;
        }
        let on_path: HashSet<EnvelopeDigest> = ancestors.iter().copied().chain([cut]).collect();

        // Remove the oldest ancestor first, and its dead branches before it.
        // Then, after an interruption, the cut can still reach each envelope
        // that is still to be removed: by parent hops to an ancestor, then by
        // the children index. The children index stays after the parent
        // envelope that is its key is removed.
        let mut pruned = 0u64;
        for (index, &ancestor) in ancestors.iter().enumerate().rev() {
            let children: Vec<EnvelopeDigest> = storage
                .children(ancestor)
                .collect::<Result<_, _>>()
                .map_err(Error::Storage)?;
            for child in children {
                if !on_path.contains(&child) {
                    pruned += remove_subtree(storage, child)?;
                }
            }
            let stored = index + 1 < ancestors.len()
                || storage
                    .envelope(ancestor)
                    .map_err(Error::Storage)?
                    .is_some();
            if stored {
                storage.remove_envelope(ancestor).map_err(Error::Storage)?;
                pruned += 1;
            }
        }

        storage.retain(&keep).map_err(Error::Storage)?;
        self.root = cut;
        Ok(pruned)
    }

    /// Stores `envelope` in the log and derives the canonical head again.
    ///
    /// The version of the parent must be in the store. Sync sends parents
    /// first, so an unknown or pruned parent is refused as
    /// [`Error::UnknownParent`], and the envelope is not buffered.
    /// Validation occurs at the boundary. The envelope is applied on a trial
    /// ledger at the version of its parent. If the apply fails, the envelope
    /// is refused and not stored, and the failure is the error. A lost fork
    /// is not an error. The result is [`Insert::Unchanged`].
    ///
    /// After an insert, the chain is always at the canonical head of all
    /// envelopes in the log. An envelope that is already stored still
    /// starts the walk. Thus a cursor that is behind a shared store catches
    /// up, and does not report [`Insert::Duplicate`] forever.
    pub fn insert<S: Storage>(
        &mut self,
        storage: &mut S,
        envelope: Envelope,
    ) -> Result<Insert, Error<S::Error>> {
        self.insert_batch(storage, [envelope])
    }

    /// Stores a linear run of envelopes, parents first, in the log. Then
    /// derives the canonical head again one time, at the end. This is one
    /// walk per batch, not one walk per envelope. Sync must use this method.
    ///
    /// The run must be continuous:
    ///  - Each envelope chains onto the envelope before it. A gap is refused
    ///    as [`ApplyError::ChainMismatch`].
    ///  - The version of the first parent must be in the store, as for
    ///    [`insert`](Self::insert).
    ///
    /// The run can start at any envelope that has a version, on a losing
    /// branch too.
    ///
    /// Validation advances one trial ledger across the run. Thus a refusal
    /// keeps the valid prefix:
    ///  - All envelopes before the fault are stored. The fault and the
    ///    envelopes after it are not stored.
    ///  - The walk still runs before the error returns, so the head is never
    ///    behind the stored envelopes.
    ///
    /// The walk itself can also refuse. If a stored envelope wins its fork
    /// but fails to apply, the walk removes it from the log, and its failure
    /// is the error. The head stays where it was until the next walk.
    /// Envelopes that are already in the log are folded in and not validated
    /// again, because the walk judges stored envelopes. [`Insert::Duplicate`]
    /// means a non-empty run of only duplicates that did not move the head.
    /// An empty run only walks again.
    pub fn insert_batch<S: Storage>(
        &mut self,
        storage: &mut S,
        envelopes: impl IntoIterator<Item = Envelope>,
    ) -> Result<Insert, Error<S::Error>> {
        let stored = self.store_batch(storage, envelopes);

        let from = self.ledger.head();
        self.ledger = self.canonicalize(storage)?;
        let all_duplicates = stored?;

        let head = self.ledger.head();
        Ok(if head != from {
            if descends(storage, head, from)? {
                Insert::Extended
            } else {
                Insert::Reorged { from }
            }
        } else if all_duplicates {
            Insert::Duplicate
        } else {
            Insert::Unchanged
        })
    }

    /// Validates and stores a linear run of envelopes. Returns whether
    /// the run was non-empty and every envelope was already in the log.
    ///
    /// `trial` becomes `None` at a stored envelope that this run cannot
    /// use as a base. This occurs if its version was pruned and no parent
    /// version is available to derive it again, or if it no longer applies.
    /// The walk handles this case, and it is not a refusal. Only a *new*
    /// envelope after it changes the missing base into
    /// [`Error::UnknownParent`].
    fn store_batch<S: Storage>(
        &self,
        storage: &mut S,
        envelopes: impl IntoIterator<Item = Envelope>,
    ) -> Result<bool, Error<S::Error>> {
        let mut trial: Option<Ledger> = None;
        let mut last: Option<EnvelopeDigest> = None;
        let mut all_duplicates = true;

        for mut envelope in envelopes {
            let Some(prev) = envelope.payload().prev_digest().copied() else {
                return Err(Error::Apply(ApplyError::UnexpectedInit));
            };
            if let Some(expected) = last.filter(|&expected| expected != prev) {
                return Err(Error::Apply(ApplyError::ChainMismatch {
                    expected,
                    found: prev,
                }));
            }
            let digest = envelope.digest()?;
            last = Some(digest);

            let stored = storage.envelope(digest).map_err(Error::Storage)?.is_some();
            all_duplicates &= stored;

            // The ledger at `prev`, the state of the parent. It supplies the
            // config and trusted key set that verify the signatures.
            let parent = match trial.take() {
                Some(ledger) => Some(ledger),
                None => storage
                    .contains_version(prev)
                    .map_err(Error::Storage)?
                    .then(|| Ledger::open(storage, prev))
                    .transpose()?,
            };
            if !stored && let Some(parent) = parent {
                let status = parent.verify_envelope(storage, &envelope)?;
                envelope.set_verification_status(status);
            }

            if storage.contains_version(digest).map_err(Error::Storage)? {
                // A version at the digest means that the envelope applied
                // before. A digest identifies its content, so the version
                // can only be the result of this envelope.
                //
                // Put it in the log only if it was verified. If the version
                // of the parent was pruned, no key set is available to verify
                // against. An envelope stored as `Unchecked` would then rank
                // at zero permanently, because nothing can recover a weight
                // after its parent is gone. If the log is not changed, this
                // is a no-op, not a downgrade.
                if !stored && parent.is_some() {
                    storage
                        .put_envelope(digest, envelope)
                        .map_err(Error::Storage)?;
                }
                trial = Some(Ledger::open(storage, digest)?);
                continue;
            }

            let Some(mut ledger) = parent else {
                if stored {
                    continue;
                }
                return Err(Error::UnknownParent(prev));
            };
            match ledger.apply(storage, &envelope) {
                Ok(()) => {
                    if !stored {
                        storage
                            .put_envelope(digest, envelope)
                            .map_err(Error::Storage)?;
                    }
                    trial = Some(ledger);
                }
                Err(ApplyError::Storage(err)) => return Err(Error::Storage(err)),
                Err(err) if !stored => return Err(err.into()),
                // Ignored intentionally. The walk judges and removes a
                // stored envelope that no longer applies, as if the envelope
                // had arrived through another chain.
                Err(_) => {}
            }
        }
        Ok(last.is_some() && all_duplicates)
    }

    /// The canonical head: the tip that fork resolution currently selects.
    pub fn head(&self) -> EnvelopeDigest {
        self.ledger.head()
    }

    /// The ledger at the canonical head.
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// The digest of the root envelope of this chain. This is the `Init`
    /// that started the chain, until [`compact`](Self::compact) moves the
    /// root to a cut.
    pub fn root(&self) -> EnvelopeDigest {
        self.root
    }

    /// Whether `digest` is on the canonical path. The method walks back from
    /// the head to the root, which is O(chain) in envelope reads.
    ///
    /// A digest that was never in the log returns `false`, the same as a
    /// digest that lost a fork. For a reader, the two cases are the same.
    pub fn contains<S: Storage>(
        &self,
        storage: &S,
        digest: EnvelopeDigest,
    ) -> Result<bool, Error<S::Error>> {
        descends(storage, self.head(), digest)
    }

    /// The compaction floor that applies at the canonical head. Config is
    /// namespace data, so it follows the canonical branch, as all other
    /// state does.
    pub fn min_keep_minutes<S: Storage>(&self, storage: &S) -> Result<u32, S::Error> {
        self.ledger.min_keep_minutes(storage)
    }

    /// The canonical state as a checkpoint, which can open a rewritten
    /// chain. This is the only read that is O(state): to build the
    /// checkpoint, every namespace streams through memory.
    pub fn checkpoint<S: Storage>(&self, storage: &S) -> Result<FullCheckpoint, S::Error> {
        self.ledger.checkpoint(storage)
    }

    /// Walks the canonical path down from the root, one [`step`](Self::step)
    /// at a time.
    fn canonicalize<S: Storage>(&self, storage: &mut S) -> Result<Ledger, Error<S::Error>> {
        let mut ledger = Ledger::open(storage, self.root)?;
        while let Some(next) = self.step(storage, &ledger)? {
            ledger = next;
        }
        Ok(ledger)
    }

    /// One canonical step down from `ledger`: the winning child, or `None`
    /// at a tip.
    ///
    /// The winner is the child with the highest verified signature weight.
    /// If the weights are equal, the numerically higher digest wins. The step
    /// never examines the siblings. If the winner fails to apply, the step
    /// removes it from the log, and the failure is the error of the walk.
    fn step<S: Storage>(
        &self,
        storage: &mut S,
        ledger: &Ledger,
    ) -> Result<Option<Ledger>, Error<S::Error>> {
        // Collected because the envelope reads below use the store again.
        let children: Vec<EnvelopeDigest> = storage
            .children(ledger.head())
            .collect::<Result<_, _>>()
            .map_err(Error::Storage)?;

        let candidates: Vec<(u32, EnvelopeDigest, Envelope)> = children
            .into_iter()
            .map(|child| {
                storage.envelope(child).map_err(Error::Storage).map(|env| {
                    let envelope = env.expect("children indexes only stored envelopes");
                    let weight = envelope.verification_status().signature_weight();
                    (weight, child, envelope)
                })
            })
            .collect::<Result<_, _>>()?;

        let Some((_, child, envelope)) = candidates
            .into_iter()
            .max_by_key(|(weight, digest, _)| (*weight, *digest))
        else {
            return Ok(None);
        };

        // A version at the child means that the child applied before. A
        // digest identifies its content, so the version can only be the
        // result of this envelope.
        if storage.contains_version(child).map_err(Error::Storage)? {
            return Ok(Some(Ledger::open(storage, child)?));
        }

        let mut candidate = *ledger;
        match candidate.apply(storage, &envelope) {
            Ok(()) => Ok(Some(candidate)),
            Err(ApplyError::Storage(err)) => Err(Error::Storage(err)),
            // Deterministic rejection: this envelope can never be canonical.
            // Remove it before the error returns. If not, every later walk
            // refuses it again and stops at it.
            Err(err) => {
                storage.remove_envelope(child).map_err(Error::Storage)?;
                Err(err.into())
            }
        }
    }
}

/// Whether `ancestor` is on the path from `digest` back to the root.
fn descends<S: Storage>(
    storage: &S,
    digest: EnvelopeDigest,
    ancestor: EnvelopeDigest,
) -> Result<bool, Error<S::Error>> {
    let mut cursor = Some(digest);
    while let Some(current) = cursor {
        if current == ancestor {
            return Ok(true);
        }
        cursor = storage
            .envelope(current)
            .map_err(Error::Storage)?
            .and_then(|envelope| envelope.payload().prev_digest().copied());
    }
    Ok(false)
}

/// Removes `root` and every stored descendant from the log, children before
/// their parent. After an interruption, the children index of the parent of
/// each remaining envelope must still name that envelope. Returns the number
/// of envelopes removed.
fn remove_subtree<S: Storage>(
    storage: &mut S,
    root: EnvelopeDigest,
) -> Result<u64, Error<S::Error>> {
    let mut removed = 0;
    let mut stack = vec![(root, false)];
    while let Some((at, expanded)) = stack.pop() {
        if expanded {
            storage.remove_envelope(at).map_err(Error::Storage)?;
            removed += 1;
            continue;
        }
        stack.push((at, true));
        let children: Vec<EnvelopeDigest> = storage
            .children(at)
            .collect::<Result<_, _>>()
            .map_err(Error::Storage)?;
        stack.extend(children.into_iter().map(|child| (child, false)));
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use ed25519_zebra::SigningKey;
    use storage::MemStorage;
    use wire::{
        Msg, VerificationStatus,
        keys::{Ed25519PublicKey, Ed25519Signature, Key, PublicKey, Signature},
        msg::{
            DeleteNamespace, FullCheckpoint, InitMsg, Namespace, NamespaceKey, SetNamespace, Value,
        },
    };

    use super::*;
    use crate::{MIN_KEEP_MINUTES_KEY, TRUSTED_KEYS_KEY};

    fn key(k: &str) -> NamespaceKey {
        NamespaceKey::try_new(k).unwrap()
    }

    fn ns(v: &str) -> Namespace {
        Namespace {
            value: Value::String(v.to_string()),
        }
    }

    fn init() -> Envelope {
        Envelope::new(Msg::Init(InitMsg {
            state: FullCheckpoint::default(),
        }))
    }

    fn set(prev: EnvelopeDigest, k: &str, v: &str) -> Envelope {
        Envelope::new(Msg::SetNamespace(SetNamespace {
            prev,
            key: key(k),
            namespace: ns(v),
        }))
    }

    fn delete(prev: EnvelopeDigest, k: &str) -> Envelope {
        Envelope::new(Msg::DeleteNamespace(DeleteNamespace { prev, key: key(k) }))
    }

    fn setup() -> (MemStorage, Chain) {
        let mut store = MemStorage::default();
        let chain = Chain::init(&mut store, init()).unwrap();
        (store, chain)
    }

    fn digest(envelope: &Envelope) -> EnvelopeDigest {
        envelope.digest().unwrap()
    }

    fn public_key(signing: &SigningKey) -> PublicKey {
        PublicKey::Ed25519(Ed25519PublicKey::from_bytes(
            signing.verification_key().into(),
        ))
    }

    /// Signs the signature digest of `envelope` and files the signature under
    /// the key id of the signer. A new signature never changes that digest,
    /// so this function can be called any number of times.
    fn sign(envelope: Envelope, signing: &SigningKey) -> Envelope {
        let digest = envelope.signature_digest().unwrap();
        let signature = Signature::Ed25519(Ed25519Signature::from_bytes(
            signing.sign(digest.as_bytes()).to_bytes(),
        ));
        envelope.with_signature(public_key(signing).id(), signature)
    }

    /// A chain with a genesis that already trusts `keys`.
    fn signed_setup(keys: impl IntoIterator<Item = Key>) -> (MemStorage, Chain) {
        let trusted = Value::Map(
            keys.into_iter()
                .map(|key| (key.id().to_hex().as_ref().to_string(), Value::Key(key)))
                .collect(),
        );
        let mut store = MemStorage::default();
        let chain = Chain::init(
            &mut store,
            Envelope::new(Msg::Init(InitMsg {
                state: FullCheckpoint {
                    namespaces: [(key(TRUSTED_KEYS_KEY), Namespace { value: trusted })]
                        .into_iter()
                        .collect(),
                },
            })),
        )
        .unwrap();
        (store, chain)
    }

    /// The status is computed before the envelope is persisted, so the
    /// walk reads a weight, not an `Unchecked` placeholder.
    #[test]
    fn inserting_persists_the_verification_status() {
        let alice = SigningKey::from([1u8; 32]);
        let (mut store, mut chain) = signed_setup([Key::new(public_key(&alice), 3)]);

        let envelope = set(chain.head(), "a", "1");
        let signed = sign(envelope.clone(), &alice);
        let digest = digest(&signed);
        chain.insert(&mut store, signed).unwrap();

        assert_eq!(
            store
                .envelope(digest)
                .unwrap()
                .unwrap()
                .verification_status(),
            &VerificationStatus::AllMatched { total_weight: 3 }
        );
    }

    /// Genesis is verified against the key set that genesis itself installs.
    #[test]
    fn init_verifies_against_its_own_checkpoint() {
        let (store, chain) = signed_setup([]);
        assert_eq!(
            store
                .envelope(chain.root())
                .unwrap()
                .unwrap()
                .verification_status(),
            &VerificationStatus::AllMatched { total_weight: 0 }
        );
    }

    /// At a fork, the heavier envelope wins, whatever the order of the
    /// digests. Signature weight has priority over the tiebreak.
    #[test]
    fn the_heavier_fork_wins_regardless_of_digest() {
        let alice = SigningKey::from([1u8; 32]);
        let (mut store, mut chain) = signed_setup([Key::new(public_key(&alice), 3)]);
        let head = chain.head();

        let heavy_unsigned = set(head, "a", "heavy");
        let heavy = sign(heavy_unsigned.clone(), &alice);

        // Make the unsigned sibling win the digest tiebreak over the signed
        // sibling. A walk without weights would select the unsigned sibling,
        // so the signed sibling can win only by weight.
        let light = (0..64)
            .map(|n| set(head, "a", &format!("light{n}")))
            .find(|light| digest(light) > digest(&heavy))
            .expect("some sibling digest exceeds the signed one's");

        chain.insert(&mut store, light).unwrap();
        chain.insert(&mut store, heavy.clone()).unwrap();

        assert_eq!(chain.head(), digest(&heavy));
        assert_eq!(
            chain.ledger().namespace(&store, &key("a")).unwrap(),
            Some(ns("heavy"))
        );
    }

    /// A signature that does not verify causes a refusal. The envelope does
    /// not get zero weight: it never goes into the log, so it cannot compete
    /// at a fork. The error names the keys that failed.
    #[test]
    fn a_failed_signature_is_refused() {
        let alice = SigningKey::from([1u8; 32]);
        let mallory = SigningKey::from([9u8; 32]);
        let (mut store, mut chain) = signed_setup([Key::new(public_key(&alice), 3)]);
        let head = chain.head();

        let signed = sign(set(head, "a", "1"), &mallory);
        let digest = digest(&signed);

        let refused = chain.insert(&mut store, signed).unwrap_err();
        assert!(
            matches!(
                &refused,
                Error::Apply(ApplyError::InvalidSignatures { failing_key_ids })
                    if *failing_key_ids == [public_key(&mallory).id()].into()
            ),
            "got {refused:?}",
        );

        assert_eq!(chain.head(), head, "the head stayed where it stood");
        assert!(
            store.envelope(digest).unwrap().is_none(),
            "a refused envelope is not stored",
        );
    }

    /// If an envelope that is already in the log arrives again, its stored
    /// status must not change. A copy from a peer arrives `Unchecked`. If the
    /// chain stored that copy, the weight of the envelope would silently
    /// become zero.
    #[test]
    fn re_inserting_does_not_downgrade_a_stored_status() {
        let alice = SigningKey::from([1u8; 32]);
        let (mut store, mut chain) = signed_setup([Key::new(public_key(&alice), 3)]);

        let envelope = set(chain.head(), "a", "1");
        let signed = sign(envelope.clone(), &alice);
        let d = digest(&signed);
        chain.insert(&mut store, signed.clone()).unwrap();

        let mut peer_copy = signed;
        peer_copy.set_verification_status(VerificationStatus::Unchecked);
        assert_eq!(
            chain.insert(&mut store, peer_copy).unwrap(),
            Insert::Duplicate
        );

        assert_eq!(
            store.envelope(d).unwrap().unwrap().verification_status(),
            &VerificationStatus::AllMatched { total_weight: 3 }
        );
    }

    /// Compaction can prune the version that the weight of an envelope came
    /// from. If the envelope arrives again after that, it cannot be verified.
    /// Thus the chain does not put it into the log, not even at zero weight.
    #[test]
    fn an_envelope_that_cannot_be_verified_is_not_stored() {
        let alice = SigningKey::from([1u8; 32]);
        let (mut store, mut chain) = signed_setup([Key::new(public_key(&alice), 3)]);
        let root = chain.head();

        let a = set(root, "a", "1");
        let a = sign(a.clone(), &alice);
        chain.insert(&mut store, a.clone()).unwrap();

        let b = set(digest(&a), "b", "2");
        let b = sign(b.clone(), &alice);
        let bd = digest(&b);
        chain.insert(&mut store, b.clone()).unwrap();

        // Compaction keeps the root and the tip. It removes the middle
        // version, and it also removes the envelope of the tip from the log.
        store.retain(&[root, bd]).unwrap();
        store.remove_envelope(bd).unwrap();
        assert!(!store.contains_version(digest(&a)).unwrap());

        let mut peer_copy = b;
        peer_copy.set_verification_status(VerificationStatus::Unchecked);
        chain.insert(&mut store, peer_copy).unwrap();

        assert!(
            store.envelope(bd).unwrap().is_none(),
            "an unverifiable envelope must not enter the log"
        );
        // This is the cost of the refusal. The envelope of the tip is not in
        // the log, so the walk cannot reach the tip. The head moves back to
        // the last envelope in the log.
        assert_eq!(chain.head(), digest(&a));
    }

    /// A chain replayed from the wire has no verification statuses, so
    /// `replay` must verify each envelope itself. If not, a chain that met
    /// its thresholds when it was written refuses to replay: each envelope
    /// fails the minimum that it met before.
    #[test]
    fn replay_verifies_envelopes_it_receives_unverified() {
        let alice = SigningKey::from([1u8; 32]);
        let (mut store, mut chain) = signed_setup([Key::new(public_key(&alice), 3)]);

        let floor = Envelope::new(Msg::SetNamespace(SetNamespace {
            prev: chain.head(),
            key: key(crate::MIN_ENVELOPE_WEIGHT_KEY),
            namespace: Namespace {
                value: Value::Int(3),
            },
        }));
        chain.insert(&mut store, floor.clone()).unwrap();

        let next = set(chain.head(), "a", "1");
        let next = sign(next.clone(), &alice);
        chain.insert(&mut store, next.clone()).unwrap();
        assert_eq!(chain.head(), digest(&next));

        // This is what a peer receives. The envelopes are decoded from the
        // wire, so every status is `Unchecked` again.
        let root = store.envelope(chain.root()).unwrap().unwrap();
        let received: Vec<Envelope> = [&root, &floor, &next]
            .into_iter()
            .map(|envelope| wire::decode(&wire::encode(envelope).unwrap()).unwrap())
            .collect();
        assert_eq!(
            received[2].verification_status(),
            &VerificationStatus::Unchecked
        );

        let mut fresh = MemStorage::default();
        let replayed = Ledger::replay(&mut fresh, received.iter()).unwrap();
        assert_eq!(replayed.head(), chain.head());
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

    /// The namespace key that a `SetNamespace` envelope writes.
    fn key_of(envelope: &Envelope) -> NamespaceKey {
        match envelope.payload() {
            Msg::SetNamespace(set) => set.key.clone(),
            _ => unreachable!("test envelopes are SetNamespace"),
        }
    }

    fn has(store: &MemStorage, chain: &Chain, k: &NamespaceKey) -> bool {
        chain.ledger().namespace(store, k).unwrap().is_some()
    }

    #[test]
    fn insert_extends_the_chain() {
        let (mut store, mut chain) = setup();
        let envelope = set(chain.head(), "a", "1");

        assert_eq!(
            chain.insert(&mut store, envelope.clone()).unwrap(),
            Insert::Extended
        );
        assert_eq!(chain.head(), digest(&envelope));
        assert!(has(&store, &chain, &key("a")));
    }

    /// Of two children of one parent, the higher digest wins. If the loser
    /// arrives second, it changes nothing.
    #[test]
    fn a_losing_fork_leaves_the_head_alone() {
        let (mut store, mut chain) = setup();
        let (winner, loser) = ranked(set(chain.head(), "a", "1"), set(chain.head(), "b", "2"));

        chain.insert(&mut store, winner.clone()).unwrap();
        assert_eq!(
            chain.insert(&mut store, loser.clone()).unwrap(),
            Insert::Unchanged
        );

        assert_eq!(chain.head(), digest(&winner));
        assert!(has(&store, &chain, &key_of(&winner)));
        assert!(!has(&store, &chain, &key_of(&loser)));
    }

    /// If the winner arrives second, it reorgs the head. The write of the
    /// loser is rolled back, and the write of the winner replaces it.
    #[test]
    fn a_winning_fork_reorgs_the_head() {
        let (mut store, mut chain) = setup();
        let (winner, loser) = ranked(set(chain.head(), "a", "1"), set(chain.head(), "b", "2"));

        chain.insert(&mut store, loser.clone()).unwrap();
        assert_eq!(
            chain.insert(&mut store, winner.clone()).unwrap(),
            Insert::Reorged {
                from: digest(&loser)
            }
        );

        assert_eq!(chain.head(), digest(&winner));
        assert!(has(&store, &chain, &key_of(&winner)));
        assert!(!has(&store, &chain, &key_of(&loser)));
    }

    /// One winning digest at the fork wins over any number of descendants on
    /// the other side. Chain length is not a factor.
    #[test]
    fn a_longer_losing_branch_stays_losing() {
        let (mut store, mut chain) = setup();
        let (winner, loser) = ranked(set(chain.head(), "a", "1"), set(chain.head(), "b", "2"));

        chain.insert(&mut store, loser.clone()).unwrap();
        let tail = set(digest(&loser), "c", "3");
        assert_eq!(
            chain.insert(&mut store, tail.clone()).unwrap(),
            Insert::Extended
        );

        assert_eq!(
            chain.insert(&mut store, winner.clone()).unwrap(),
            Insert::Reorged {
                from: digest(&tail)
            }
        );
        assert_eq!(chain.head(), digest(&winner));

        // More envelopes on the losing branch change nothing…
        let more = set(digest(&tail), "d", "4");
        assert_eq!(chain.insert(&mut store, more).unwrap(), Insert::Unchanged);

        // …but the winning branch extends normally.
        let next = set(chain.head(), "e", "5");
        assert_eq!(
            chain.insert(&mut store, next.clone()).unwrap(),
            Insert::Extended
        );
        assert_eq!(chain.head(), digest(&next));
    }

    /// Sync sends parents first from the intersection point. Thus a parent
    /// that is not in the log is a protocol violation, not a gap to buffer.
    #[test]
    fn an_unknown_parent_is_rejected() {
        let (mut store, mut chain) = setup();
        let parent = set(chain.head(), "a", "1");
        let child = set(digest(&parent), "b", "2");

        let err = chain.insert(&mut store, child.clone()).unwrap_err();
        assert!(matches!(err, Error::UnknownParent(p) if p == digest(&parent)));
        assert_eq!(
            store.envelope(digest(&child)).unwrap(),
            None,
            "never stored"
        );
        assert_eq!(chain.head(), chain.root(), "head must not move");

        // If they are delivered in order, both are stored.
        chain.insert(&mut store, parent).unwrap();
        assert_eq!(
            chain.insert(&mut store, child.clone()).unwrap(),
            Insert::Extended
        );
        assert_eq!(chain.head(), digest(&child));
    }

    /// If the state of the parent is available, an envelope that fails to
    /// apply is refused with the failure as the error, and is not stored.
    #[test]
    fn an_invalid_envelope_is_refused_at_the_door() {
        let (mut store, mut chain) = setup();
        // Deleting a namespace that doesn't exist fails validation.
        let bad = delete(chain.head(), "nope");

        let err = chain.insert(&mut store, bad.clone()).unwrap_err();
        assert!(matches!(
            err,
            Error::Apply(ApplyError::UnknownNamespace(k)) if k == key("nope")
        ));

        assert_eq!(store.envelope(digest(&bad)).unwrap(), None, "never stored");
        assert_eq!(chain.head(), chain.root(), "head must not move");
    }

    /// A trial apply cannot use a parent with a pruned version. Thus the
    /// children of that parent are refused, not stored without validation.
    #[test]
    fn a_pruned_parent_refuses_new_children() {
        let (mut store, mut chain) = setup();
        let parent = set(chain.head(), "a", "1");
        chain.insert(&mut store, parent.clone()).unwrap();

        // Prune all versions except the root. The parent stays only in the
        // log.
        store.retain(&[chain.root()]).unwrap();

        let child = set(digest(&parent), "b", "2");
        assert!(matches!(
            chain.insert(&mut store, child.clone()).unwrap_err(),
            Error::UnknownParent(p) if p == digest(&parent)
        ));
        assert_eq!(
            store.envelope(digest(&child)).unwrap(),
            None,
            "never stored"
        );
        assert_eq!(chain.head(), digest(&parent), "head must not move");
    }

    /// `insert` stores only validated envelopes, but the walk still checks.
    /// An invalid envelope can get into the log by another route and win its
    /// fork. The walk then removes it and returns its failure as the error.
    /// Only the next walk adopts the remaining sibling.
    #[test]
    fn the_walk_drops_an_invalid_envelope_from_the_log() {
        let (mut store, mut chain) = setup();
        let bad = delete(chain.head(), "nope");
        store.put_envelope(digest(&bad), bad.clone()).unwrap();

        // Try values until the valid sibling loses the digest tiebreak. Then
        // the walk must judge `bad` before it gets to the valid sibling.
        let good = (0..)
            .map(|i| set(chain.head(), "a", &format!("v{i}")))
            .find(|e| digest(e) < digest(&bad))
            .expect("some value hashes below bad");

        let err = chain.insert(&mut store, good.clone()).unwrap_err();
        assert!(matches!(
            err,
            Error::Apply(ApplyError::UnknownNamespace(k)) if k == key("nope")
        ));
        assert_eq!(store.envelope(digest(&bad)).unwrap(), None, "dropped");
        assert_eq!(chain.head(), chain.root(), "walk aborted at the fault");

        // `good` was stored before the fault. The next walk gets to it.
        assert_eq!(
            chain.insert_batch(&mut store, core::iter::empty()).unwrap(),
            Insert::Extended
        );
        assert_eq!(chain.head(), digest(&good));
    }

    #[test]
    fn a_duplicate_is_reported_and_ignored() {
        let (mut store, mut chain) = setup();
        let envelope = set(chain.head(), "a", "1");

        chain.insert(&mut store, envelope.clone()).unwrap();
        assert_eq!(
            chain.insert(&mut store, envelope.clone()).unwrap(),
            Insert::Duplicate
        );
        assert_eq!(chain.head(), digest(&envelope));

        // The Init of the chain itself is also refused, not deduplicated.
        // Init envelopes never go through insert.
        assert!(matches!(
            chain.insert(&mut store, init()),
            Err(Error::Apply(ApplyError::UnexpectedInit))
        ));
    }

    /// Two chains share a store. An envelope that one chain stores is a
    /// duplicate in the log of the other chain. But a cursor that is behind
    /// must still fold it in, and not stay stale behind [`Insert::Duplicate`].
    #[test]
    fn a_duplicate_still_advances_a_lagging_chain() {
        let mut store = MemStorage::default();
        let mut leader = Chain::init(&mut store, init()).unwrap();
        let mut follower = Chain::init(&mut store, init()).unwrap();

        let envelope = set(leader.head(), "a", "1");
        leader.insert(&mut store, envelope.clone()).unwrap();
        assert_eq!(follower.head(), follower.root(), "not folded in yet");

        assert_eq!(
            follower.insert(&mut store, envelope.clone()).unwrap(),
            Insert::Extended
        );
        assert_eq!(follower.head(), leader.head());

        // After the cursor catches up, the same envelope is a true duplicate.
        assert_eq!(
            follower.insert(&mut store, envelope).unwrap(),
            Insert::Duplicate
        );
    }

    /// A *different* `Init` starts a different chain. It cannot be folded
    /// into this chain.
    #[test]
    fn a_second_init_is_rejected() {
        let (mut store, mut chain) = setup();
        let foreign = Envelope::new(Msg::Init(InitMsg {
            state: FullCheckpoint {
                namespaces: [(key("x"), ns("1"))].into_iter().collect(),
            },
        }));

        assert!(matches!(
            chain.insert(&mut store, foreign),
            Err(Error::Apply(ApplyError::UnexpectedInit))
        ));
    }

    #[test]
    fn a_batch_extends_the_chain_in_one_call() {
        let (mut store, mut chain) = setup();
        let a = set(chain.head(), "a", "1");
        let b = set(digest(&a), "b", "2");
        let c = set(digest(&b), "c", "3");

        assert_eq!(
            chain.insert_batch(&mut store, [a, b, c.clone()]).unwrap(),
            Insert::Extended
        );
        assert_eq!(chain.head(), digest(&c));
        assert!(has(&store, &chain, &key("a")));
        assert!(has(&store, &chain, &key("c")));
    }

    /// A batch must be linear. An envelope that does not chain onto the
    /// envelope before it is refused, even if it would be a legal fork
    /// alone.
    #[test]
    fn a_batch_with_a_gap_is_refused() {
        let (mut store, mut chain) = setup();
        let a = set(chain.head(), "a", "1");
        // This envelope chains onto the root, not onto `a`.
        let stray = set(chain.head(), "x", "9");

        let err = chain
            .insert_batch(&mut store, [a.clone(), stray.clone()])
            .unwrap_err();
        assert!(matches!(
            err,
            Error::Apply(ApplyError::ChainMismatch { expected, found })
                if expected == digest(&a) && found == chain.root()
        ));

        assert_eq!(chain.head(), digest(&a), "prefix is kept and canonical");
        assert_eq!(
            store.envelope(digest(&stray)).unwrap(),
            None,
            "never stored"
        );
    }

    /// A refusal in the middle of a batch keeps the valid prefix. All
    /// envelopes before the fault are stored and canonical. The fault and
    /// its descendants are never stored.
    #[test]
    fn a_refused_batch_keeps_its_valid_prefix() {
        let (mut store, mut chain) = setup();
        let a = set(chain.head(), "a", "1");
        let bad = delete(digest(&a), "nope");
        let tail = set(digest(&bad), "c", "3");

        let err = chain
            .insert_batch(&mut store, [a.clone(), bad.clone(), tail.clone()])
            .unwrap_err();
        assert!(matches!(
            err,
            Error::Apply(ApplyError::UnknownNamespace(k)) if k == key("nope")
        ));

        assert_eq!(chain.head(), digest(&a), "prefix is canonical");
        assert_eq!(store.envelope(digest(&bad)).unwrap(), None, "never stored");
        assert_eq!(store.envelope(digest(&tail)).unwrap(), None, "never stored");
    }

    /// A batch can extend a losing branch. All envelopes are stored, and the
    /// head does not move.
    #[test]
    fn a_losing_batch_leaves_the_head_alone() {
        let (mut store, mut chain) = setup();
        let (winner, loser) = ranked(set(chain.head(), "a", "1"), set(chain.head(), "b", "2"));
        chain.insert(&mut store, winner.clone()).unwrap();

        let tail = set(digest(&loser), "c", "3");
        assert_eq!(
            chain
                .insert_batch(&mut store, [loser, tail.clone()])
                .unwrap(),
            Insert::Unchanged
        );
        assert_eq!(chain.head(), digest(&winner));
        assert!(store.envelope(digest(&tail)).unwrap().is_some(), "stored");
    }

    #[test]
    fn a_winning_batch_reorgs_the_head() {
        let (mut store, mut chain) = setup();
        let (winner, loser) = ranked(set(chain.head(), "a", "1"), set(chain.head(), "b", "2"));
        chain.insert(&mut store, loser.clone()).unwrap();

        let next = set(digest(&winner), "c", "3");
        assert_eq!(
            chain
                .insert_batch(&mut store, [winner, next.clone()])
                .unwrap(),
            Insert::Reorged {
                from: digest(&loser)
            }
        );
        assert_eq!(chain.head(), digest(&next));
    }

    /// Duplicates in a run are silently skipped, and the new tail decides
    /// the result. Only a run of only duplicates that did not move the head
    /// reports [`Insert::Duplicate`].
    #[test]
    fn a_batch_resumes_past_duplicates() {
        let (mut store, mut chain) = setup();
        let a = set(chain.head(), "a", "1");
        chain.insert(&mut store, a.clone()).unwrap();
        let b = set(digest(&a), "b", "2");

        assert_eq!(
            chain
                .insert_batch(&mut store, [a.clone(), b.clone()])
                .unwrap(),
            Insert::Extended
        );
        assert_eq!(chain.head(), digest(&b));

        assert_eq!(
            chain.insert_batch(&mut store, [a, b]).unwrap(),
            Insert::Duplicate
        );
    }

    /// An empty batch only walks again. It stores nothing, but a cursor that
    /// is behind a shared store still catches up.
    #[test]
    fn an_empty_batch_just_rewalks() {
        let mut store = MemStorage::default();
        let mut leader = Chain::init(&mut store, init()).unwrap();
        let mut follower = Chain::init(&mut store, init()).unwrap();

        assert_eq!(
            follower
                .insert_batch(&mut store, core::iter::empty())
                .unwrap(),
            Insert::Unchanged
        );

        leader
            .insert(&mut store, set(leader.head(), "a", "1"))
            .unwrap();
        assert_eq!(
            follower
                .insert_batch(&mut store, core::iter::empty())
                .unwrap(),
            Insert::Extended
        );
        assert_eq!(follower.head(), leader.head());
    }

    /// One batch gives the same result as the same envelopes inserted one
    /// at a time. The batch is an optimization, not new semantics.
    #[test]
    fn a_batch_matches_one_at_a_time_insertion() {
        let root = digest(&init());
        let a = set(root, "a", "1");
        let b = set(digest(&a), "b", "2");
        let c = set(digest(&b), "c", "3");
        let envelopes = [a, b, c];

        let (mut batch_store, mut batched) = setup();
        batched
            .insert_batch(&mut batch_store, envelopes.clone())
            .unwrap();

        let (mut loop_store, mut stepwise) = setup();
        envelopes.into_iter().for_each(|envelope| {
            stepwise.insert(&mut loop_store, envelope).unwrap();
        });

        assert_eq!(batched.head(), stepwise.head());
        assert_eq!(
            batched.checkpoint(&batch_store).unwrap(),
            stepwise.checkpoint(&loop_store).unwrap()
        );
    }

    fn set_minutes(prev: EnvelopeDigest, minutes: i64) -> Envelope {
        Envelope::new(Msg::SetNamespace(SetNamespace {
            prev,
            key: key(MIN_KEEP_MINUTES_KEY),
            namespace: Namespace {
                value: Value::Int(minutes),
            },
        }))
    }

    /// Config is namespace data, as all other data is. It follows the
    /// canonical branch, so a reorg can change the config that applies.
    #[test]
    fn config_follows_the_canonical_branch() {
        let (mut store, mut chain) = setup();
        let (winner, loser) = ranked(
            set_minutes(chain.head(), 100),
            set_minutes(chain.head(), 200),
        );
        let minutes = |envelope: &Envelope| match envelope.payload() {
            Msg::SetNamespace(set) => match set.namespace.value {
                Value::Int(minutes) => u32::try_from(minutes).unwrap(),
                _ => unreachable!("both envelopes set an integer"),
            },
            _ => unreachable!("both envelopes are SetNamespace"),
        };

        chain.insert(&mut store, loser.clone()).unwrap();
        assert_eq!(chain.min_keep_minutes(&store).unwrap(), minutes(&loser));

        chain.insert(&mut store, winner.clone()).unwrap();
        assert_eq!(chain.head(), digest(&winner));
        assert_eq!(chain.min_keep_minutes(&store).unwrap(), minutes(&winner));
    }

    /// All durable data is in the store. Thus a chain reopened from only its
    /// root digest is at exactly the same position as the original.
    #[test]
    fn open_rederives_the_canonical_head() {
        let (mut store, mut chain) = setup();
        let (winner, loser) = ranked(set(chain.head(), "a", "1"), set(chain.head(), "b", "2"));
        chain.insert(&mut store, loser).unwrap();
        chain.insert(&mut store, winner).unwrap();
        chain
            .insert(&mut store, set_minutes(chain.head(), 42))
            .unwrap();

        let reopened = Chain::open(&mut store, chain.root()).unwrap();
        assert_eq!(reopened.head(), chain.head());
        assert_eq!(reopened.ledger(), chain.ledger());
        assert_eq!(reopened.min_keep_minutes(&store).unwrap(), 42);
    }

    /// A reopen works when versions in the middle of the chain were pruned.
    /// The chain derives the versions that `retain` removed again from the
    /// envelope log.
    #[test]
    fn open_rebuilds_pruned_versions_from_the_log() {
        let (mut store, mut chain) = setup();
        let first = set(chain.head(), "a", "1");
        chain.insert(&mut store, first.clone()).unwrap();
        let second = set(chain.head(), "b", "2");
        chain.insert(&mut store, second).unwrap();

        // Keep only the root. The two applied versions are derived again.
        storage::Storage::retain(&mut store, &[chain.root()]).unwrap();

        let reopened = Chain::open(&mut store, chain.root()).unwrap();
        assert_eq!(reopened.head(), chain.head());
        assert!(has(&store, &reopened, &key("a")));
        assert!(has(&store, &reopened, &key("b")));
    }

    /// Convergence: each arrival order of the same envelopes, parents first,
    /// ends at the same head with the same state. Sync depends on this
    /// property.
    #[test]
    fn arrival_order_does_not_matter() {
        let root = digest(&init());
        let a = set(root, "a", "1");
        let b = set(root, "b", "2");
        let c = set(digest(&a), "c", "3");
        let envelopes = [a, b, c];

        // Each order that delivers `a` before its child `c`.
        let outcomes: Vec<_> = [[0, 1, 2], [0, 2, 1], [1, 0, 2]]
            .iter()
            .map(|order| {
                let (mut store, mut chain) = setup();
                order.iter().for_each(|&i| {
                    chain.insert(&mut store, envelopes[i].clone()).unwrap();
                });
                (chain.head(), chain.checkpoint(&store).unwrap())
            })
            .collect();

        assert!(outcomes.windows(2).all(|pair| pair[0] == pair[1]));
    }

    /// A linear chain to compact: the store, the chain, and the canonical
    /// digests, oldest first, with the root at index 0.
    fn compactable() -> (MemStorage, Chain, Vec<EnvelopeDigest>) {
        let (mut store, mut chain) = setup();
        let mut path = vec![chain.root()];
        for (k, v) in [("a", "1"), ("b", "2"), ("c", "3"), ("d", "4")] {
            let envelope = set(chain.head(), k, v);
            path.push(digest(&envelope));
            chain.insert(&mut store, envelope).unwrap();
        }
        (store, chain, path)
    }

    #[test]
    fn compact_prunes_the_log_and_versions_below_the_cut() {
        let (mut store, mut chain, path) = compactable();

        let pruned = chain.compact(&mut store, path[3]).unwrap();

        assert_eq!(pruned, 3);
        for &gone in &path[..3] {
            assert!(store.envelope(gone).unwrap().is_none());
            assert!(!store.contains_version(gone).unwrap());
        }
        for &kept in &path[3..] {
            assert!(store.envelope(kept).unwrap().is_some());
            assert!(store.contains_version(kept).unwrap());
        }
        // The versions above the cut keep the state from below the cut.
        assert_eq!(
            chain.ledger().namespace(&store, &key("a")).unwrap(),
            Some(ns("1"))
        );
    }

    /// A restart reopens from the cut, and the chain continues to advance
    /// from there.
    #[test]
    fn a_compacted_chain_reopens_at_the_cut() {
        let (mut store, mut chain, path) = compactable();
        chain.compact(&mut store, path[3]).unwrap();

        let mut reopened = Chain::open(&mut store, path[3]).unwrap();
        assert_eq!(reopened.root(), path[3]);
        assert_eq!(reopened.head(), chain.head());

        reopened
            .insert(&mut store, set(reopened.head(), "e", "5"))
            .unwrap();
        assert_eq!(
            reopened.ledger().namespace(&store, &key("e")).unwrap(),
            Some(ns("5"))
        );
    }

    #[test]
    fn compact_at_the_root_prunes_nothing() {
        let (mut store, mut chain, path) = compactable();
        assert_eq!(chain.compact(&mut store, chain.root()).unwrap(), 0);
        assert!(path.iter().all(|&d| store.envelope(d).unwrap().is_some()));
    }

    /// All envelopes below the cut are removed, dead branches included: the
    /// losing sibling and its child.
    #[test]
    fn compact_prunes_dead_branches_below_the_cut() {
        let (mut store, mut chain) = setup();
        let (winner, loser) = ranked(set(chain.head(), "a", "1"), set(chain.head(), "a", "2"));
        chain.insert(&mut store, loser.clone()).unwrap();
        chain.insert(&mut store, winner.clone()).unwrap();
        let stale = set(digest(&loser), "z", "9");
        chain.insert(&mut store, stale.clone()).unwrap();
        let next = set(digest(&winner), "b", "2");
        chain.insert(&mut store, next.clone()).unwrap();

        let pruned = chain.compact(&mut store, digest(&next)).unwrap();

        // The loser, its child, the winner, and the root.
        assert_eq!(pruned, 4);
        for gone in [digest(&loser), digest(&stale), digest(&winner)] {
            assert!(store.envelope(gone).unwrap().is_none());
        }
        assert_eq!(chain.head(), digest(&next));
        assert!(store.envelope(digest(&next)).unwrap().is_some());
    }

    /// A fork above the cut is still live. Its envelope stays, and only its
    /// version is removed. If the fork wins a walk, the version is derived
    /// again.
    #[test]
    fn a_fork_above_the_cut_survives_the_prune() {
        let (mut store, mut chain, path) = compactable();
        let loser = (0..64)
            .map(|n| set(path[3], "d", &format!("other{n}")))
            .find(|candidate| digest(candidate) < path[4])
            .expect("some sibling digest falls below the canonical one");
        chain.insert(&mut store, loser.clone()).unwrap();
        assert_eq!(chain.head(), path[4], "the fixture's tip must keep winning");

        chain.compact(&mut store, path[3]).unwrap();

        assert!(store.envelope(digest(&loser)).unwrap().is_some());
        assert!(!store.contains_version(digest(&loser)).unwrap());
    }

    #[test]
    fn compact_refuses_a_cut_off_the_canonical_path() {
        let (mut store, mut chain, _) = compactable();
        let stranger = EnvelopeDigest::from_bytes([0xee; 32]);
        assert!(matches!(
            chain.compact(&mut store, stranger),
            Err(Error::Diverged { .. })
        ));
    }

    /// An envelope that chains onto pruned history is refused immediately:
    /// no version is available to validate it against.
    #[test]
    fn inserting_below_the_horizon_is_refused() {
        let (mut store, mut chain, path) = compactable();
        chain.compact(&mut store, path[3]).unwrap();

        let late = set(path[1], "late", "9");
        assert!(matches!(
            chain.insert(&mut store, late),
            Err(Error::UnknownParent(parent)) if parent == path[1]
        ));
    }

    #[test]
    fn compact_can_cut_at_the_head() {
        let (mut store, mut chain, _) = compactable();
        let pruned = chain.compact(&mut store, chain.head()).unwrap();
        assert_eq!(pruned, 4);

        let reopened = Chain::open(&mut store, chain.head()).unwrap();
        assert_eq!(reopened.head(), chain.head());
        assert_eq!(
            reopened.ledger().namespace(&store, &key("a")).unwrap(),
            Some(ns("1"))
        );
    }

    /// After an interrupted prune, the cut can still reach all remaining
    /// envelopes. Thus a reopen at the cut and a second compaction finish
    /// the prune.
    #[test]
    fn an_interrupted_prune_resumes() {
        let (mut store, _chain, path) = compactable();
        // This is the result of a crash just after the oldest removal: the
        // root is removed, and its descendant is still in the log.
        store.remove_envelope(path[0]).unwrap();

        let mut reopened = Chain::open(&mut store, path[2]).unwrap();
        let pruned = reopened.compact(&mut store, path[2]).unwrap();

        assert_eq!(pruned, 1);
        assert!(store.envelope(path[1]).unwrap().is_none());
    }

    #[test]
    fn compact_twice_prunes_nothing_more() {
        let (mut store, mut chain, path) = compactable();
        assert_eq!(chain.compact(&mut store, path[3]).unwrap(), 3);
        assert_eq!(chain.compact(&mut store, path[3]).unwrap(), 0);
    }

    /// The cut envelope and the checkpoint of its state open a chain at
    /// exactly that state, and the chain continues to advance. A joiner
    /// uses this to join a chain when no node has the start of the chain.
    #[test]
    fn adopt_resumes_from_a_cut_and_checkpoint() {
        let (store, chain, path) = compactable();
        let cut = path[3];
        let handed_over = store.envelope(cut).unwrap().unwrap();
        let checkpoint = Ledger::open(&store, cut)
            .unwrap()
            .checkpoint(&store)
            .unwrap();

        let mut fresh = MemStorage::default();
        let mut joined = Chain::adopt(&mut fresh, handed_over, &checkpoint).unwrap();
        assert_eq!(joined.root(), cut);
        assert_eq!(joined.head(), cut);
        assert_eq!(joined.ledger().checkpoint(&fresh).unwrap(), checkpoint);

        // The remainder of the chain arrives as in any sync.
        let tail = store.envelope(path[4]).unwrap().unwrap();
        joined.insert(&mut fresh, tail).unwrap();
        assert_eq!(joined.head(), chain.head());
    }

    /// An `Init` contains its own state. If an `Init` were adopted with a
    /// different checkpoint, the checkpoint would hide that state.
    #[test]
    fn adopt_refuses_an_init_envelope() {
        let mut store = MemStorage::default();
        assert!(matches!(
            Chain::adopt(&mut store, init(), &FullCheckpoint::default()),
            Err(Error::Apply(ApplyError::UnexpectedInit))
        ));
    }

    /// Validation at the boundary also applies to adoption. A checkpoint
    /// cannot add a reserved value that an update would be refused for.
    #[test]
    fn adopt_rejects_an_invalid_reserved_value() {
        let (store, _, path) = compactable();
        let handed_over = store.envelope(path[1]).unwrap().unwrap();
        let bad = FullCheckpoint {
            namespaces: [(key(crate::MIN_KEEP_MINUTES_KEY), ns("garbage"))]
                .into_iter()
                .collect(),
        };

        let mut fresh = MemStorage::default();
        assert!(matches!(
            Chain::adopt(&mut fresh, handed_over, &bad),
            Err(Error::Apply(ApplyError::InvalidValue { .. }))
        ));
    }
}
