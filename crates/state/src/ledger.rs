//! The state that a chain of envelopes folds down to.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use storage::{NamespaceOp, NodeKind, Resolution, Storage, ValueMeta};
use wire::{
    Envelope, EnvelopeDigest, Msg, VerificationStatus,
    keys::{Key, KeyId},
    msg::{
        AmendNamespaceKey, AmendOp, FullCheckpoint, Namespace, NamespaceKey, SetNamespaceKey, Value,
    },
    subkey::{Subkey, SubkeyPath},
};

use schema::{Local, Standing, parse_set};

use crate::{ApplyError, Error, Schema, SchemaSetError, TrustedKeysError, ValueError};

/// The reserved namespace that contains the minimum number of minutes that
/// every node must keep a message before compaction can remove it. Writes
/// are validated: the value must be a [`Value::Int`] that is positive and
/// fits a `u32`. If the namespace is absent, [`DEFAULT_MIN_KEEP_MINUTES`]
/// applies.
///
/// The check that enough time has passed MUST use a local time source,
/// a signed timestamp, or both.
pub const MIN_KEEP_MINUTES_KEY: &str = "_lotus_min_keep_minutes";

/// The compaction floor that applies if a chain never set
/// [`MIN_KEEP_MINUTES_KEY`]: five days.
pub const DEFAULT_MIN_KEEP_MINUTES: u32 = 5 * 24 * 60;

/// The reserved namespace that contains the minimum verified signature
/// weight that an envelope must have to apply. Writes are validated: the
/// value must be a [`Value::Int`] that is non-negative and fits a `u32`. If
/// the namespace is absent or zero, no weight is required.
///
/// The threshold that applies is the threshold at the *parent* of an
/// envelope. Thus an increase applies only to the envelopes after it. If
/// the threshold is more than the trusted key set can supply, the chain
/// accepts no more envelopes. The ledger does not override the operator here.
pub const MIN_ENVELOPE_WEIGHT_KEY: &str = "_lotus_min_envelope_weight";

/// The reserved namespace that contains the minimum number of distinct
/// keys that must have verifiably signed an envelope for it to apply.
/// Writes are validated: the value must be a [`Value::Int`] that is
/// non-negative and fits a `u32`. If the namespace is absent or zero, no
/// signatures are required.
///
/// The count is of distinct keys, not of signatures: a key that signs two
/// times does not meet a threshold of two. Weight and count are separate
/// settings. One heavy signer can have more weight than two light signers,
/// but it does not replace them in the count.
pub const MIN_ENVELOPE_SIGNATURES_KEY: &str = "_lotus_min_envelope_signatures";

/// The reserved namespace that contains the keys that the ledger verifies
/// signatures against: a [`Value::Map`] from the id of a key to the
/// [`Value::Key`] that the id names. Writes are validated: every entry must
/// be a key filed under its own id. If the namespace is absent, no key is
/// trusted.
///
/// The set is a map, not an array. Thus the key of a signature is one
/// O(path) lookup, and one key can be added or revoked without a rewrite of
/// the set.
///
/// The weight of a signer is read from the set at the *parent* of an
/// envelope, and the `prev` of the envelope fixes that parent. Thus the
/// weight of an envelope is the same on every node and never becomes stale.
pub const TRUSTED_KEYS_KEY: &str = "_lotus_trusted_keys";

/// The reserved namespace that describes the nodes that the cluster knows:
/// a [`Value::Map`] from the key id of a node, in hex, to a map. That map
/// contains at least the iroh address of the node under `iroh`. Writes are
/// validated.
pub const CLUSTER_NODES_KEY: &str = "_lotus_nodes";

/// The reserved namespace that contains the schemas for other namespaces:
/// a [`Value::Map`] from the name of a namespace to its [`Schema`], written
/// as a value. Writes are validated in two ways:
///  - Every entry must be a schema.
///  - The namespace that an added or changed entry names must already
///    conform to the schema.
///
/// Thus a namespace with a schema conforms to it at every head. If this
/// namespace is absent, or has no entry for a namespace, that namespace has
/// no requirements.
///
/// Because of this invariant, [`Ledger::apply`] judges a nested write
/// (`SetNamespaceKey`, `AmendNamespaceKey`) from the path that the write
/// changes: `Schema::check_set` and `Schema::check_amend`, over a
/// `Standing` view of the store. It does not materialize the namespace,
/// which can be hundreds of MB. A write to this namespace reads whole
/// namespaces, but only the namespaces whose entries it adds or changes.
/// The other whole reads are a write of a whole namespace, which carries
/// its value, and a nested write that its path cannot judge.
///
/// The schema that applies is the schema at the *parent* of an envelope.
/// An absent namespace conforms to all schemas. The reserved `_lotus_`
/// namespaces keep their built-in rules: an entry that names one of them is
/// refused.
pub const SCHEMA_KEY: &str = schema::SCHEMA_KEY;

/// The field in the [`CLUSTER_NODES_KEY`] entry of a node that contains the
/// name of the node for people.
///
/// The field is read leniently and never validated: a value that is not a
/// non-empty string is not a name. Validation would refuse writes that
/// older nodes, which do not know the field, accept. That causes a chain
/// split.
pub const NODE_NAME_FIELD: &str = "name";

/// One node, as the cluster lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterNode {
    /// The address of the node.
    pub addr: iroh::EndpointAddr,
    /// The name of the node for people, if its entry has one.
    pub name: Option<String>,
}

/// The ledger at a position in the chain.
///
/// A ledger is a cursor: it contains only its head. The state is in the
/// [`Storage`] that each operation gets, and the storage addresses state by
/// head. Thus many ledgers can use one store at the same time, and a copy
/// of a ledger forks the chain in place. An apply touches only the state
/// that the envelope addresses, never the whole state. The config of the
/// ledger is also state, stored under reserved `_lotus_` namespaces.
///
/// Use a ledger only with the store that it was opened from. A store
/// treats an unknown head as a broken invariant, not as an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ledger {
    head: EnvelopeDigest,
}

impl Ledger {
    /// Opens a ledger from the `Init` envelope that starts a chain, and
    /// installs the namespaces of its checkpoint in `storage`. Chains that
    /// are already in the store do not change.
    pub fn init<S: Storage>(storage: &mut S, envelope: &Envelope) -> Result<Self, Error<S::Error>> {
        match envelope.payload() {
            Msg::Init(init) => {
                Self::validate_checkpoint(&init.state)?;

                let head = envelope.digest()?;
                storage
                    .install(head, init.state.namespaces.clone())
                    .map_err(Error::Storage)?;
                Ok(Self { head })
            }
            _ => Err(Error::NotInit),
        }
    }

    /// Reopens a ledger at `head`. Any version in the store works. Thus an
    /// old head opens a historical view, which a caller can read and can
    /// extend as a fork.
    pub fn open<S: Storage>(storage: &S, head: EnvelopeDigest) -> Result<Self, Error<S::Error>> {
        storage
            .contains_version(head)
            .map_err(Error::Storage)?
            .then_some(Self { head })
            .ok_or(Error::UnknownHead(head))
    }

    /// Opens a ledger at the digest of `envelope`, and installs `state` into
    /// storage. The ledger then starts from this head and state without the
    /// rest of the chain.
    pub fn adopt<S: Storage>(
        storage: &mut S,
        envelope: &Envelope,
        state: &FullCheckpoint,
    ) -> Result<Self, Error<S::Error>> {
        Self::validate_checkpoint(state)?;

        let head = envelope.digest()?;
        storage
            .install(head, state.namespaces.clone())
            .map_err(Error::Storage)?;
        Ok(Self { head })
    }

    /// Replays a whole chain into `storage`, `Init` envelope first.
    pub fn replay<'a, S: Storage>(
        storage: &mut S,
        envelopes: impl IntoIterator<Item = &'a Envelope>,
    ) -> Result<Self, Error<S::Error>> {
        let mut envelopes = envelopes.into_iter();
        let mut ledger = envelopes
            .next()
            .ok_or(Error::EmptyChain)
            .and_then(|envelope| Self::init(storage, envelope))?;

        envelopes.try_for_each(|envelope| {
            let status = ledger.verify_envelope(storage, envelope)?;
            let mut envelope = envelope.clone();
            envelope.set_verification_status(status);
            ledger.apply(storage, &envelope)
        })?;
        Ok(ledger)
    }

    /// Advances the ledger by one envelope.
    ///
    /// The envelope must chain onto the current [`head`](Ledger::head). All
    /// validation occurs before the single commit, so a rejected envelope
    /// cannot apply partially. The version at the previous head stays,
    /// because other ledgers can be at it.
    ///
    /// The envelope must already be validated and have a validation status,
    /// for example from an earlier call to verify_envelope.
    pub fn apply<S: Storage>(
        &mut self,
        storage: &mut S,
        envelope: &Envelope,
    ) -> Result<(), ApplyError<S::Error>> {
        let msg = envelope.payload();
        let prev = msg.prev_digest().ok_or(ApplyError::UnexpectedInit)?;

        if prev != &self.head {
            return Err(ApplyError::ChainMismatch {
                expected: self.head,
                found: *prev,
            });
        }
        let head = envelope.digest()?;

        self.check_sig_thresholds(storage, envelope)?;

        let op = match msg {
            // Unreachable: Init is the only variant without a prev digest,
            // and the check above already rejected it.
            Msg::Init(_) => return Err(ApplyError::UnexpectedInit),
            Msg::SetNamespace(set) => NamespaceOp::Put(set.key.clone(), set.namespace.clone()),
            Msg::SetNamespaceKey(set) => self.validate_set_key(storage, set)?,
            Msg::AmendNamespaceKey(amend) => self.validate_amend_key(storage, amend)?,
            Msg::DeleteNamespace(del) => {
                self.resolve(storage, &del.key, &[])?
                    .ok_or_else(|| ApplyError::UnknownNamespace(del.key.clone()))?;
                NamespaceOp::Delete(del.key.clone())
            }
        };

        self.validate_result(storage, &op)?;

        storage
            .commit(self.head, head, op)
            .map_err(ApplyError::Storage)?;
        self.head = head;
        Ok(())
    }

    /// Checks a `SetNamespaceKey` against the store, and returns the op that
    /// commits it. This method writes nothing.
    ///
    /// Every step of the path must already exist. The only thing that a set
    /// can create is a new leaf under an existing map. Thus a path with a typo
    /// is refused, and it does not silently make a second copy of the data
    /// beside the real data.
    fn validate_set_key<S: Storage>(
        &self,
        storage: &S,
        set: &SetNamespaceKey,
    ) -> Result<NamespaceOp, ApplyError<S::Error>> {
        let miss = |miss: Miss| miss.into_error(&set.key, &set.path);
        let last = set.path.as_ref().len() - 1;

        let resolution = self
            .resolve(storage, &set.key, set.path.as_ref())?
            .ok_or_else(|| ApplyError::UnknownNamespace(set.key.clone()))?;

        match resolution {
            // The path addresses an existing value: a set overwrites it, and
            // a clear removes it.
            Resolution::Node(_) => {}
            // The only legal absence: a new key set into a map. The shape of
            // the segment matched the map. If it did not, this would be Mismatch.
            Resolution::Missing {
                depth,
                at: NodeKind::Map,
            } if depth == last && set.value.is_some() => {}
            Resolution::Missing { .. } => return Err(miss(Miss::NotFound)),
            Resolution::Mismatch { .. } => return Err(miss(Miss::TypeMismatch)),
        }

        Ok(NamespaceOp::SetAt {
            key: set.key.clone(),
            path: set.path.clone(),
            value: set.value.clone(),
        })
    }

    /// Checks an `AmendNamespaceKey` against the store, and returns the op
    /// that commits it. This method writes nothing.
    ///
    ///  - An append goes onto an existing array, or creates a one-entry array
    ///    as a new key under an existing map. It creates nothing else, the
    ///    same as [`validate_set_key`](Ledger::validate_set_key).
    ///  - An increment goes only onto an existing integer. Its bounds must
    ///    not be inverted, and the sum must clamp or stay inside `i64`.
    ///  - A delete-matching goes onto an existing map or array. It can match
    ///    none of the entries: it is idempotent by design.
    ///  - An amend without a path amends the value of the namespace itself.
    fn validate_amend_key<S: Storage>(
        &self,
        storage: &S,
        amend: &AmendNamespaceKey,
    ) -> Result<NamespaceOp, ApplyError<S::Error>> {
        let segments = amend.path.as_ref().map_or(&[][..], |path| path.as_ref());
        // An amend without a path resolves the root, which always exists.
        // Thus a Missing or Mismatch walked at least one segment.
        let miss = |miss: Miss| {
            let path = amend
                .path
                .as_ref()
                .expect("Missing and Mismatch resolutions walk at least one segment");
            miss.into_error(&amend.key, path)
        };
        let cannot_amend = || ApplyError::AmendTypeMismatch {
            key: amend.key.clone(),
            path: amend.path.clone(),
        };
        let last = segments.len().checked_sub(1);

        let resolution = self
            .resolve(storage, &amend.key, segments)?
            .ok_or_else(|| ApplyError::UnknownNamespace(amend.key.clone()))?;

        match (&amend.op, resolution) {
            (AmendOp::AppendEntry(_), Resolution::Node(NodeKind::Array)) => {}
            // The only legal absence: an append that creates its array as a
            // new key under an existing map.
            (
                AmendOp::AppendEntry(_),
                Resolution::Missing {
                    depth,
                    at: NodeKind::Map,
                },
            ) if Some(depth) == last => {}
            (AmendOp::AppendEntry(_), Resolution::Node(_)) => return Err(cannot_amend()),
            (AmendOp::IncrementDecrement(inc), Resolution::Node(NodeKind::Leaf)) => {
                if let (Some(min), Some(max)) = (inc.min, inc.max)
                    && min > max
                {
                    return Err(ApplyError::InvalidBounds {
                        key: amend.key.clone(),
                        path: amend.path.clone(),
                    });
                }
                // A leaf is not sufficient. The resolution cannot tell an
                // integer from a string, so read the value itself.
                let value = storage
                    .value_at(self.head, &amend.key, segments)
                    .map_err(ApplyError::Storage)?;
                match value {
                    Some(Value::Int(n)) => {
                        let sum = inc.apply(n).ok_or_else(|| ApplyError::Overflow {
                            key: amend.key.clone(),
                            path: amend.path.clone(),
                        })?;
                        // Only a root increment can change a value that a
                        // namespace rule judges. All current rules apply
                        // to namespaces whose root is a leaf.
                        if segments.is_empty() {
                            Self::validate_value(&amend.key, &Value::Int(sum))?;
                        }
                    }
                    _ => return Err(cannot_amend()),
                }
            }
            (AmendOp::IncrementDecrement(_), Resolution::Node(_)) => return Err(cannot_amend()),
            (AmendOp::DeleteMatching(_), Resolution::Node(NodeKind::Map | NodeKind::Array)) => {}
            (AmendOp::DeleteMatching(_), Resolution::Node(NodeKind::Leaf)) => {
                return Err(cannot_amend());
            }
            (_, Resolution::Missing { .. }) => return Err(miss(Miss::NotFound)),
            (_, Resolution::Mismatch { .. }) => return Err(miss(Miss::TypeMismatch)),
        }

        Ok(NamespaceOp::AmendAt {
            key: amend.key.clone(),
            path: amend.path.clone(),
            op: amend.op.clone(),
        })
    }

    fn resolve<S: Storage>(
        &self,
        storage: &S,
        key: &NamespaceKey,
        path: &[Subkey],
    ) -> Result<Option<Resolution>, ApplyError<S::Error>> {
        storage
            .resolve(self.head, key, path)
            .map_err(ApplyError::Storage)
    }

    /// The digest of the most recently applied envelope.
    pub fn head(&self) -> EnvelopeDigest {
        self.head
    }

    /// The compaction floor that applies at the position of the ledger, read
    /// from the reserved [`MIN_KEEP_MINUTES_KEY`] namespace.
    /// [`DEFAULT_MIN_KEEP_MINUTES`] applies if the namespace is absent. It
    /// also applies, as a precaution, if the namespace contains an invalid
    /// value that validation did not see. Nodes must not split because of
    /// a malformed floor.
    pub fn min_keep_minutes<S: Storage>(&self, storage: &S) -> Result<u32, S::Error> {
        let key = NamespaceKey::try_new(MIN_KEEP_MINUTES_KEY).expect("the reserved key is static");
        Ok(self
            .namespace(storage, &key)?
            .and_then(|namespace| parse_min_keep(&namespace.value))
            .unwrap_or(DEFAULT_MIN_KEEP_MINUTES))
    }

    /// Returns the set of trusted keys at this state, from the reserved
    /// [`TRUSTED_KEYS_KEY`] namespace. If the namespace is absent, the set
    /// is empty.
    ///
    /// A set that is present but unreadable is an error, not an empty set.
    /// This is different from [`min_keep_minutes`](Self::min_keep_minutes),
    /// which has a safe default. A default here would give every envelope
    /// zero weight. That would silently disable verification at the time
    /// the config enables it. Validation refuses malformed sets at the
    /// boundary. Thus this error occurs only for a set that a writer wrote
    /// without these rules.
    pub fn trusted_keys<S: Storage>(
        &self,
        storage: &S,
    ) -> Result<BTreeMap<KeyId, Key>, ApplyError<S::Error>> {
        let key = NamespaceKey::try_new(TRUSTED_KEYS_KEY).expect("the reserved key is static");
        self.namespace(storage, &key)
            .map_err(ApplyError::Storage)?
            .map_or_else(
                || Ok(BTreeMap::new()),
                |namespace| {
                    parse_trusted_keys(&namespace.value).map_err(|reason| {
                        ApplyError::InvalidValue {
                            key: key.clone(),
                            reason: ValueError::TrustedKeys(reason),
                        }
                    })
                },
            )
    }

    /// The minimum verified signature weight that an envelope must have to
    /// apply at this position, from the reserved [`MIN_ENVELOPE_WEIGHT_KEY`]
    /// namespace. If the namespace is absent, no weight is required.
    pub fn min_envelope_weight<S: Storage>(
        &self,
        storage: &S,
    ) -> Result<u32, ApplyError<S::Error>> {
        self.threshold(
            storage,
            MIN_ENVELOPE_WEIGHT_KEY,
            ValueError::MinEnvelopeWeight,
        )
    }

    /// The minimum number of distinct keys that must have verifiably signed
    /// an envelope for it to apply at this position, from the reserved
    /// [`MIN_ENVELOPE_SIGNATURES_KEY`] namespace. If the namespace is absent,
    /// no signatures are required.
    pub fn min_envelope_signatures<S: Storage>(
        &self,
        storage: &S,
    ) -> Result<u32, ApplyError<S::Error>> {
        self.threshold(
            storage,
            MIN_ENVELOPE_SIGNATURES_KEY,
            ValueError::MinEnvelopeSignatures,
        )
    }

    /// Returns the address of each node that the cluster knows, from the
    /// reserved [`CLUSTER_NODES_KEY`] namespace. If the namespace is absent,
    /// the cluster knows no nodes.
    ///
    /// See [`cluster_nodes`](Self::cluster_nodes) for the error conditions.
    pub fn peer_addresses<S: Storage>(
        &self,
        storage: &S,
    ) -> Result<BTreeMap<KeyId, iroh::EndpointAddr>, ApplyError<S::Error>> {
        Ok(self
            .cluster_nodes(storage)?
            .into_iter()
            .map(|(id, node)| (id, node.addr))
            .collect())
    }

    /// Returns each node that the cluster knows, from the reserved
    /// [`CLUSTER_NODES_KEY`] namespace. If the namespace is absent, the
    /// cluster knows no nodes.
    ///
    /// A set that is present but unreadable is an error, not an empty set.
    /// Validation refuses malformed sets at the boundary. Thus this error
    /// occurs only for a set that a writer wrote without these rules.
    pub fn cluster_nodes<S: Storage>(
        &self,
        storage: &S,
    ) -> Result<BTreeMap<KeyId, ClusterNode>, ApplyError<S::Error>> {
        let key = NamespaceKey::try_new(CLUSTER_NODES_KEY).expect("the reserved key is static");
        self.namespace(storage, &key)
            .map_err(ApplyError::Storage)?
            .map_or_else(
                || Ok(BTreeMap::new()),
                |namespace| {
                    parse_cluster_nodes(&namespace.value).map_err(|reason| {
                        ApplyError::InvalidValue {
                            key: key.clone(),
                            reason: ValueError::ClusterNodes(reason),
                        }
                    })
                },
            )
    }

    /// Reads a `u32` threshold out of a reserved namespace.
    ///
    /// An absent namespace means no threshold. A namespace that is present
    /// but unreadable is an error, never a silent zero. A guard that
    /// disables itself when its own value is corrupt is not a guard. The
    /// reason is the same as for [`trusted_keys`](Self::trusted_keys).
    fn threshold<S: Storage>(
        &self,
        storage: &S,
        namespace: &'static str,
        reason: ValueError,
    ) -> Result<u32, ApplyError<S::Error>> {
        let key = NamespaceKey::try_new(namespace).expect("the reserved key is static");
        self.namespace(storage, &key)
            .map_err(ApplyError::Storage)?
            .map_or(Ok(0), |namespace| {
                parse_threshold(&namespace.value).ok_or(ApplyError::InvalidValue {
                    key: key.clone(),
                    reason,
                })
            })
    }

    /// Refuses an envelope if its signatures did not verify, or if it does
    /// not meet the thresholds that apply here.
    ///
    /// The thresholds are read from this ledger, which is the parent of the
    /// envelope. Thus they are the thresholds that applied when the envelope
    /// was written, not the current thresholds of a node.
    fn check_sig_thresholds<S: Storage>(
        &self,
        storage: &S,
        envelope: &Envelope,
    ) -> Result<(), ApplyError<S::Error>> {
        let status = envelope.verification_status();
        // Refuse envelopes that have invalid signatures.
        if let VerificationStatus::Failed { failing_key_ids } = status {
            return Err(ApplyError::InvalidSignatures {
                failing_key_ids: failing_key_ids.clone(),
            });
        }

        let found = status.signature_weight();
        let required = self.min_envelope_weight(storage)?;
        if found < required {
            return Err(ApplyError::InsufficientWeight { required, found });
        }

        let found = envelope.verified_signers();
        let required = self.min_envelope_signatures(storage)?;
        if found < required {
            return Err(ApplyError::InsufficientSignatures { required, found });
        }

        Ok(())
    }

    /// Verifies the signatures of `envelope` against the trusted key set, and
    /// returns the verification result for fork resolution.
    ///
    /// The set of valid keys is read from the state at the parent envelope.
    ///
    /// If one signature does not verify, or names a key that is not in the
    /// set, the envelope fails completely, because
    /// [`VerificationStatus::AllMatched`] states that all signatures matched.
    /// An envelope with no signatures is checked and has zero weight. This is
    /// not the same as unchecked.
    pub fn verify_envelope<S: Storage>(
        &self,
        storage: &S,
        envelope: &Envelope,
    ) -> Result<VerificationStatus, ApplyError<S::Error>> {
        // Genesis has no parent. Its signatures are verified against the
        // key set that genesis itself installs, so the ledger is at the
        // envelope itself.
        let parent = match envelope.payload().prev_digest() {
            Some(prev) => *prev,
            None => envelope.digest()?,
        };
        if parent != self.head {
            return Err(ApplyError::ChainMismatch {
                expected: self.head,
                found: parent,
            });
        }

        let signatures = envelope.signatures();
        if signatures.is_empty() {
            return Ok(VerificationStatus::AllMatched { total_weight: 0 });
        }

        let keys = self.trusted_keys(storage)?;
        let digest = envelope.signature_digest()?;

        let failing_key_ids: BTreeSet<KeyId> = signatures
            .iter()
            .filter(|(key_id, signature)| {
                !keys
                    .get(*key_id)
                    .is_some_and(|key| key.verify(signature, &digest).is_ok())
            })
            .map(|(key_id, _)| *key_id)
            .collect();
        if !failing_key_ids.is_empty() {
            return Ok(VerificationStatus::Failed { failing_key_ids });
        }

        // The structure permits one signature per key, so a key cannot
        // increase the total by signing two times.
        let total: u64 = signatures
            .keys()
            .filter_map(|key_id| keys.get(key_id))
            .map(|key| u64::from(key.weight()))
            .sum();

        // Saturating: the config of the ledger sets the weights. But a
        // wrapped total would resolve forks differently in a release build
        // and in a debug build.
        Ok(VerificationStatus::AllMatched {
            total_weight: u32::try_from(total).unwrap_or(u32::MAX),
        })
    }

    /// The rule for the values that the namespace `key` can contain, if the
    /// namespace has a rule.
    ///
    /// Only the reserved namespaces have rules. The other namespaces must
    /// conform to the [`Schema`] that the ledger has for them, if any.
    fn rule(key: &NamespaceKey) -> Option<Rule> {
        match key.as_ref() {
            MIN_KEEP_MINUTES_KEY => Some(|value| {
                parse_min_keep(value)
                    .map(|_| ())
                    .ok_or(ValueError::MinKeepMinutes)
            }),
            MIN_ENVELOPE_WEIGHT_KEY => Some(|value| {
                parse_threshold(value)
                    .map(|_| ())
                    .ok_or(ValueError::MinEnvelopeWeight)
            }),
            MIN_ENVELOPE_SIGNATURES_KEY => Some(|value| {
                parse_threshold(value)
                    .map(|_| ())
                    .ok_or(ValueError::MinEnvelopeSignatures)
            }),
            TRUSTED_KEYS_KEY => Some(|value| {
                parse_trusted_keys(value)
                    .map(|_| ())
                    .map_err(ValueError::TrustedKeys)
            }),
            CLUSTER_NODES_KEY => Some(|value| {
                parse_cluster_nodes(value)
                    .map(|_| ())
                    .map_err(ValueError::ClusterNodes)
            }),
            SCHEMA_KEY => Some(|value| parse_set(value).map(|_| ()).map_err(ValueError::Schema)),
            _ => None,
        }
    }

    /// Validates the whole value that `key` would contain after a write.
    fn validate_value<E>(key: &NamespaceKey, value: &Value) -> Result<(), ApplyError<E>> {
        Self::rule(key)
            .map_or(Ok(()), |rule| rule(value))
            .map_err(|reason| ApplyError::InvalidValue {
                key: key.clone(),
                reason,
            })
    }

    /// Validates a whole checkpoint at the boundary: genesis, or a cut that
    /// is being adopted. Thus a checkpoint cannot add state that an update
    /// would be refused for. The method checks:
    ///  - every reserved namespace against its rule.
    ///  - every namespace that has a schema against that schema.
    fn validate_checkpoint<E>(state: &FullCheckpoint) -> Result<(), ApplyError<E>> {
        state
            .namespaces
            .iter()
            .try_for_each(|(key, namespace)| Self::validate_value(key, &namespace.value))?;

        let Some((schema_key, schemas)) = state.namespaces.get_key_value(SCHEMA_KEY) else {
            return Ok(());
        };
        parse_set(&schemas.value)
            .map_err(|reason| ApplyError::InvalidValue {
                key: schema_key.clone(),
                reason: ValueError::Schema(reason),
            })?
            .iter()
            .try_for_each(|(key, schema)| {
                state
                    .namespaces
                    .get(key)
                    .map_or(Ok(()), |namespace| conforms(key, schema, &namespace.value))
            })
    }

    /// Validates the value that a write would give its namespace. A reserved
    /// namespace is checked against its rule. Other namespaces are checked
    /// against their schemas.
    ///
    /// The rule of a reserved namespace checks whole values, so a nested
    /// write materializes the result. This is O(namespace), which is
    /// acceptable for the small config of the ledger. A schema is checked
    /// along the path of the write. A namespace with no rule and no schema
    /// is not read.
    fn validate_result<S: Storage>(
        &self,
        storage: &S,
        op: &NamespaceOp,
    ) -> Result<(), ApplyError<S::Error>> {
        let key = match op {
            NamespaceOp::Put(key, _)
            | NamespaceOp::SetAt { key, .. }
            | NamespaceOp::AmendAt { key, .. } => key,
            // The result is absent. Every rule and every schema allows this.
            NamespaceOp::Delete(_) => return Ok(()),
        };

        if key.as_ref() == SCHEMA_KEY {
            let result = self.result_of(storage, op)?;
            let schemas = parse_set(&result).map_err(|reason| ApplyError::InvalidValue {
                key: key.clone(),
                reason: ValueError::Schema(reason),
            })?;
            return self.validate_schema_change(storage, &schemas);
        }
        if Self::rule(key).is_some() {
            let result = self.result_of(storage, op)?;
            return Self::validate_value(key, &result);
        }
        let Some(schema) = self.schema(storage, key)? else {
            return Ok(());
        };
        // A nested write is checked from its path. It never materializes the
        // namespace around it, because the namespace can be much larger than
        // the values that the write touches.
        let standing = StandingAt {
            storage,
            head: self.head,
            key,
        };
        let judged = match op {
            NamespaceOp::SetAt { path, value, .. } => {
                schema.check_set(path, value.as_ref(), &standing)
            }
            NamespaceOp::AmendAt { path, op, .. } => {
                schema.check_amend(path.as_ref(), op, &standing)
            }
            NamespaceOp::Put(..) | NamespaceOp::Delete(_) => Ok(Local::Whole),
        }
        .map_err(ApplyError::Storage)?;

        match judged {
            Local::Judged(verdict) => verdict.map_err(|violation| ApplyError::SchemaViolation {
                key: key.clone(),
                violation,
            }),
            Local::Whole => {
                let result = self.result_of(storage, op)?;
                conforms(key, &schema, &result)
            }
        }
    }

    /// Checks each namespace whose schema a write to [`SCHEMA_KEY`] adds or
    /// changes. The method checks the namespace, as it is at this ledger,
    /// against the new schema.
    ///
    /// The method skips entries that did not change: their namespaces
    /// conformed when the entry was written and at every write after that.
    fn validate_schema_change<S: Storage>(
        &self,
        storage: &S,
        schemas: &BTreeMap<NamespaceKey, Schema>,
    ) -> Result<(), ApplyError<S::Error>> {
        // Read leniently: an entry that does not parse is read as absent.
        // Thus its replacement is checked as a new entry.
        let standing: BTreeMap<NamespaceKey, Schema> = match storage
            .value_at(self.head, &schema_key(), &[])
            .map_err(ApplyError::Storage)?
        {
            Some(Value::Map(entries)) => entries
                .iter()
                .filter_map(|(key, schema)| {
                    Some((
                        NamespaceKey::try_new(key.as_str()).ok()?,
                        Schema::parse(schema).ok()?,
                    ))
                })
                .collect(),
            _ => BTreeMap::new(),
        };

        schemas
            .iter()
            .filter(|(key, schema)| standing.get(*key) != Some(*schema))
            .try_for_each(|(key, schema)| {
                self.namespace(storage, key)
                    .map_err(ApplyError::Storage)?
                    .map_or(Ok(()), |namespace| conforms(key, schema, &namespace.value))
            })
    }

    /// The schema for the namespace `key`, if the ledger has one.
    ///
    /// An absent entry means no schema. An entry that is present but
    /// unreadable is an error, never a silent pass. The reason is the same
    /// as for [`trusted_keys`](Self::trusted_keys).
    pub fn schema<S: Storage>(
        &self,
        storage: &S,
        key: &NamespaceKey,
    ) -> Result<Option<Schema>, ApplyError<S::Error>> {
        let unreadable = |reason| ApplyError::InvalidValue {
            key: schema_key(),
            reason: ValueError::Schema(reason),
        };
        let entry = [Subkey::Key(key.to_string())];

        // Resolve the entry before the read. A schema set that is not a map
        // has no entries. If the read returned "no schema" for it, every
        // write would pass.
        match self.resolve(storage, &schema_key(), &entry)? {
            None | Some(Resolution::Missing { .. }) => Ok(None),
            Some(Resolution::Mismatch { .. }) => Err(unreadable(SchemaSetError::NotAMap)),
            Some(Resolution::Node(_)) => storage
                .value_at(self.head, &schema_key(), &entry)
                .map_err(ApplyError::Storage)?
                .map(|schema| Schema::parse(&schema))
                .transpose()
                .map_err(|error| {
                    unreadable(SchemaSetError::Invalid {
                        namespace: key.to_string(),
                        error,
                    })
                }),
        }
    }

    /// The value that `op` would give its namespace. Do not use for a
    /// delete, which leaves no value.
    fn result_of<'a, S: Storage>(
        &self,
        storage: &S,
        op: &'a NamespaceOp,
    ) -> Result<Cow<'a, Value>, ApplyError<S::Error>> {
        match op {
            NamespaceOp::Put(_, namespace) => Ok(Cow::Borrowed(&namespace.value)),
            NamespaceOp::SetAt { key, path, value } => {
                let mut result = self.standing_value(storage, key)?;
                storage::value::set_at(&mut result, path, value.clone());
                Ok(Cow::Owned(result))
            }
            NamespaceOp::AmendAt { key, path, op } => {
                let mut result = self.standing_value(storage, key)?;
                storage::value::amend_at(&mut result, path.as_ref(), op.clone());
                Ok(Cow::Owned(result))
            }
            NamespaceOp::Delete(_) => unreachable!("a delete leaves no value to judge"),
        }
    }

    /// The value that a nested write will change. O(namespace).
    fn standing_value<S: Storage>(
        &self,
        storage: &S,
        key: &NamespaceKey,
    ) -> Result<Value, ApplyError<S::Error>> {
        Ok(self
            .namespace(storage, key)
            .map_err(ApplyError::Storage)?
            .expect("a nested write is pre-validated: the namespace exists")
            .value)
    }

    /// The namespace stored under `key`, if the ledger has one.
    ///
    /// Materializes the whole namespace.
    pub fn namespace<S: Storage>(
        &self,
        storage: &S,
        key: &NamespaceKey,
    ) -> Result<Option<Namespace>, S::Error> {
        storage.namespace(self.head, key)
    }

    /// Every namespace in the ledger, in key order.
    pub fn namespaces<S: Storage>(
        &self,
        storage: &S,
    ) -> impl Iterator<Item = Result<(NamespaceKey, Namespace), S::Error>> {
        storage.namespaces(self.head)
    }

    /// The key of every namespace in the ledger, in key order.
    ///
    /// [`namespaces`](Self::namespaces) materializes each value. This method
    /// returns only the keys and reads no values.
    pub fn namespace_keys<S: Storage>(
        &self,
        storage: &S,
    ) -> impl Iterator<Item = Result<NamespaceKey, S::Error>> {
        storage.namespace_keys(self.head)
    }

    /// The state of the ledger as a checkpoint, which can open a rewritten
    /// chain. This is the only read that is O(state): to build the
    /// checkpoint, every namespace streams through memory.
    pub fn checkpoint<S: Storage>(&self, storage: &S) -> Result<FullCheckpoint, S::Error> {
        Ok(FullCheckpoint {
            namespaces: storage.namespaces(self.head).collect::<Result<_, _>>()?,
        })
    }
}

/// A valid compaction floor: a positive integer that fits a `u32`.
/// Validation and the read use the same function, so the floor that applies
/// is the floor that the read returns.
fn parse_min_keep(value: &Value) -> Option<u32> {
    match value {
        Value::Int(minutes) => u32::try_from(*minutes).ok().filter(|&minutes| minutes > 0),
        _ => None,
    }
}

/// Reads a threshold: a non-negative integer that fits a `u32`. Zero is
/// legal and means the threshold is not in force.
fn parse_threshold(value: &Value) -> Option<u32> {
    match value {
        Value::Int(n) => u32::try_from(*n).ok(),
        _ => None,
    }
}

/// Reads the trusted key set: a map from a key's hex id to the key.
///
/// Returns an error for all other values:
///  - a value that is not a map.
///  - an entry that is not a key.
///  - a key filed under an id that it does not derive to.
///
/// The last check makes the map key trustworthy. If a key were filed under
/// the id of a different key, the signatures that name the key could not
/// find it. Signatures that the key did not make could find it.
fn parse_trusted_keys(value: &Value) -> Result<BTreeMap<KeyId, Key>, TrustedKeysError> {
    let Value::Map(entries) = value else {
        return Err(TrustedKeysError::NotAMap);
    };
    entries
        .iter()
        .map(|(id, entry)| {
            let Value::Key(key) = entry else {
                return Err(TrustedKeysError::NotAKey { id: id.clone() });
            };
            let derived = key.id();
            (id.as_str() == derived.to_hex().as_ref())
                .then(|| (derived, key.clone()))
                .ok_or_else(|| TrustedKeysError::IdMismatch {
                    id: id.clone(),
                    derived,
                })
        })
        .collect()
}

/// Parses the set of cluster nodes: a map from the key id of a node to
/// metadata about the node, including its network address.
///
/// Ids must have the one spelling that `KeyId::to_hex` writes. Two spellings
/// of one id are two entries in the ledger, but one key here, and the
/// second entry would silently replace the first.
fn parse_cluster_nodes(value: &Value) -> Result<BTreeMap<KeyId, ClusterNode>, String> {
    let Value::Map(entries) = value else {
        return Err("not a map".to_string());
    };
    entries
        .iter()
        .map(|(id, entry)| {
            let node_id = KeyId::from_hex(id).map_err(|e| format!("{id}: {e}"))?;
            if id.as_str() != node_id.to_hex().as_ref() {
                return Err(format!("{id}: not the canonical spelling of a key id"));
            }
            Ok((node_id, {
                let Value::Map(inner) = entry else {
                    return Err(format!("{id}: not a map"));
                };
                let Some(iroh) = inner.get("iroh") else {
                    return Err(format!("{id}: missing or invalid `iroh` value"));
                };
                ClusterNode {
                    addr: iroh::EndpointAddr::try_from(iroh).map_err(|e| format!("{id}: {e}"))?,
                    name: match inner.get(NODE_NAME_FIELD) {
                        Some(Value::String(name)) if !name.is_empty() => Some(name.clone()),
                        _ => None,
                    },
                }
            }))
        })
        .collect()
}

/// One namespace at a head, read one path at a time.
struct StandingAt<'a, S> {
    storage: &'a S,
    head: EnvelopeDigest,
    key: &'a NamespaceKey,
}

impl<S: Storage> Standing for StandingAt<'_, S> {
    type Error = S::Error;

    fn len(&self, path: &[Subkey]) -> Result<Option<u64>, S::Error> {
        Ok(match self.storage.meta_at(self.head, self.key, path)? {
            Some(ValueMeta::Array { len }) => Some(len),
            // usize to u64 is lossless on every target Rust supports.
            Some(ValueMeta::Map { keys }) => Some(keys.len() as u64),
            Some(ValueMeta::Leaf) | None => None,
        })
    }

    fn contains(&self, path: &[Subkey]) -> Result<bool, S::Error> {
        Ok(matches!(
            self.storage.resolve(self.head, self.key, path)?,
            Some(Resolution::Node(_))
        ))
    }

    fn value(&self, path: &[Subkey]) -> Result<Option<Value>, S::Error> {
        self.storage.value_at(self.head, self.key, path)
    }
}

fn schema_key() -> NamespaceKey {
    NamespaceKey::try_new(SCHEMA_KEY).expect("the reserved key is static")
}

/// Checks `value`, the whole value of the namespace `key`, against `schema`.
fn conforms<E>(key: &NamespaceKey, schema: &Schema, value: &Value) -> Result<(), ApplyError<E>> {
    schema
        .check(value)
        .map_err(|violation| ApplyError::SchemaViolation {
            key: key.clone(),
            violation,
        })
}

/// The rule of a reserved namespace: it checks the value, and gives the
/// reason when the value fails.
type Rule = fn(&Value) -> Result<(), ValueError>;

/// The reason that a path walk stopped early. It has no context. The caller
/// adds the namespace and path.
enum Miss {
    NotFound,
    TypeMismatch,
}

impl Miss {
    fn into_error<E>(self, key: &NamespaceKey, path: &SubkeyPath) -> ApplyError<E> {
        let (key, path) = (key.clone(), path.clone());
        match self {
            Miss::NotFound => ApplyError::UnknownPath { key, path },
            Miss::TypeMismatch => ApplyError::PathTypeMismatch { key, path },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use ed25519_zebra::SigningKey;
    use storage::MemStorage;
    use wire::{
        keys::{Ed25519PublicKey, Ed25519Signature, PublicKey, Signature},
        msg::{
            AddrError, DeleteNamespace, IncrementDecrement, InitMsg, Match, Predicate, SetNamespace,
        },
    };

    use super::*;

    /// Every namespace at the head of the ledger, for asserts on the whole
    /// state.
    fn state(store: &MemStorage, ledger: &Ledger) -> Vec<(NamespaceKey, Namespace)> {
        ledger.namespaces(store).collect::<Result<_, _>>().unwrap()
    }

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

    fn setup(envelope: &Envelope) -> (MemStorage, Ledger) {
        let mut store = MemStorage::default();
        let ledger = Ledger::init(&mut store, envelope).unwrap();
        (store, ledger)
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

    fn map(entries: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
        Value::Map(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    fn path(segments: impl IntoIterator<Item = Subkey>) -> SubkeyPath {
        SubkeyPath::try_new(segments.into_iter().collect()).unwrap()
    }

    fn sub(k: &str) -> Subkey {
        Subkey::Key(k.to_string())
    }

    /// A namespace whose value is
    /// `{"a": {"b": "1"}, "count": 5, "list": ["x", "y"]}`.
    fn nested() -> Namespace {
        Namespace {
            value: map([
                ("a", map([("b", Value::String("1".into()))])),
                ("count", Value::Int(5)),
                (
                    "list",
                    Value::Array(vec![Value::String("x".into()), Value::String("y".into())]),
                ),
            ]),
        }
    }

    /// A store and a ledger that contain [`nested`] under namespace `n`.
    fn nested_ledger() -> (MemStorage, Ledger) {
        setup(&Envelope::new(Msg::Init(InitMsg {
            state: FullCheckpoint {
                namespaces: [(key("n"), nested())].into_iter().collect(),
            },
        })))
    }

    fn set_key(prev: EnvelopeDigest, p: SubkeyPath, value: Option<Value>) -> Envelope {
        Envelope::new(Msg::SetNamespaceKey(SetNamespaceKey {
            prev,
            key: key("n"),
            path: p,
            value,
        }))
    }

    /// Reads the value that a path addresses, for asserts.
    fn at(store: &MemStorage, ledger: &Ledger, p: &[Subkey]) -> Option<Value> {
        let namespace = ledger.namespace(store, &key("n")).unwrap()?;
        p.iter()
            .try_fold(&namespace.value, |value, segment| match (value, segment) {
                (Value::Map(map), Subkey::Key(k)) => map.get(k),
                (Value::Array(array), Subkey::Index(index)) => array.get(*index as usize),
                _ => None,
            })
            .cloned()
    }

    #[test]
    fn init_opens_at_the_checkpoint() {
        let envelope = init();
        let (store, ledger) = setup(&envelope);

        assert_eq!(ledger.head(), envelope.digest().unwrap());
        assert_eq!(ledger.namespaces(&store).count(), 0);
    }

    /// An `Init` that contains state opens the ledger with that state. Thus
    /// a compacted or rewritten chain can continue.
    #[test]
    fn init_carries_its_state_across() {
        let (store, ledger) = setup(&Envelope::new(Msg::Init(InitMsg {
            state: FullCheckpoint {
                namespaces: [(key("a"), ns("1"))].into_iter().collect(),
            },
        })));

        assert_eq!(ledger.namespace(&store, &key("a")).unwrap(), Some(ns("1")));
    }

    #[test]
    fn init_rejects_a_non_init_envelope() {
        let mut store = MemStorage::default();
        let envelope = set(EnvelopeDigest::from_bytes([0xab; 32]), "a", "1");
        assert!(matches!(
            Ledger::init(&mut store, &envelope),
            Err(Error::NotInit)
        ));
    }

    /// A second chain opened in the same store must not change the first
    /// chain. This is the reason that the store does not own a head.
    #[test]
    fn init_leaves_other_chains_alone() {
        let (mut store, first) = setup(&Envelope::new(Msg::Init(InitMsg {
            state: FullCheckpoint {
                namespaces: [(key("old"), ns("1"))].into_iter().collect(),
            },
        })));

        let second = Ledger::init(&mut store, &init()).unwrap();

        assert_eq!(first.namespace(&store, &key("old")).unwrap(), Some(ns("1")));
        assert_eq!(second.namespace(&store, &key("old")).unwrap(), None);
    }

    #[test]
    fn open_resumes_at_a_head() {
        let (mut store, mut ledger) = setup(&init());
        ledger
            .apply(&mut store, &set(ledger.head(), "a", "1"))
            .unwrap();

        let reopened = Ledger::open(&store, ledger.head()).unwrap();
        assert_eq!(reopened, ledger);
        assert_eq!(
            reopened.namespace(&store, &key("a")).unwrap(),
            Some(ns("1"))
        );
    }

    #[test]
    fn open_rejects_an_unknown_head() {
        let store = MemStorage::default();
        let head = EnvelopeDigest::from_bytes([0xab; 32]);

        assert!(matches!(
            Ledger::open(&store, head),
            Err(Error::UnknownHead(h)) if h == head
        ));
    }

    /// When a ledger advances, the version at its old head stays. The old
    /// head still opens, as a historical view of the chain.
    #[test]
    fn an_old_head_stays_readable() {
        let opening = init();
        let (mut store, mut ledger) = setup(&opening);
        ledger
            .apply(&mut store, &set(ledger.head(), "a", "1"))
            .unwrap();

        let past = Ledger::open(&store, opening.digest().unwrap()).unwrap();
        assert_eq!(past.namespace(&store, &key("a")).unwrap(), None);
        assert_eq!(ledger.namespace(&store, &key("a")).unwrap(), Some(ns("1")));
    }

    /// A copy of a ledger forks the chain. The two cursors advance from the
    /// same head, in one store, and do not interfere with each other.
    #[test]
    fn forked_ledgers_share_one_store() {
        let (mut store, mut left) = setup(&init());
        let mut right = left;

        left.apply(&mut store, &set(left.head(), "a", "1")).unwrap();
        right
            .apply(&mut store, &set(right.head(), "b", "2"))
            .unwrap();

        assert_eq!(left.namespace(&store, &key("a")).unwrap(), Some(ns("1")));
        assert_eq!(left.namespace(&store, &key("b")).unwrap(), None);
        assert_eq!(right.namespace(&store, &key("b")).unwrap(), Some(ns("2")));
        assert_eq!(right.namespace(&store, &key("a")).unwrap(), None);
    }

    #[test]
    fn apply_sets_a_namespace_and_advances_the_head() {
        let init = init();
        let (mut store, mut ledger) = setup(&init);

        let set = set(ledger.head(), "a", "1");
        ledger.apply(&mut store, &set).unwrap();

        assert_eq!(ledger.namespace(&store, &key("a")).unwrap(), Some(ns("1")));
        assert_eq!(ledger.head(), set.digest().unwrap());
        assert_ne!(ledger.head(), init.digest().unwrap());
    }

    #[test]
    fn set_overwrites_a_namespace_wholesale() {
        let (mut store, mut ledger) = setup(&init());

        let first = set(ledger.head(), "a", "1");
        ledger.apply(&mut store, &first).unwrap();
        let second = set(ledger.head(), "a", "2");
        ledger.apply(&mut store, &second).unwrap();

        assert_eq!(ledger.namespace(&store, &key("a")).unwrap(), Some(ns("2")));
        assert_eq!(ledger.namespaces(&store).count(), 1);
    }

    #[test]
    fn apply_deletes_a_namespace() {
        let (mut store, mut ledger) = setup(&init());

        let set = set(ledger.head(), "a", "1");
        ledger.apply(&mut store, &set).unwrap();
        let delete = delete(ledger.head(), "a");
        ledger.apply(&mut store, &delete).unwrap();

        assert_eq!(ledger.namespace(&store, &key("a")).unwrap(), None);
        assert_eq!(ledger.head(), delete.digest().unwrap());
    }

    /// This is the purpose of the chain: an envelope that does not point at
    /// the head is refused. Thus a gap or a fork cannot be folded in without
    /// detection.
    #[test]
    fn apply_rejects_an_envelope_that_skips_the_head() {
        let (mut store, mut ledger) = setup(&init());
        let head = ledger.head();

        let orphan = set(EnvelopeDigest::from_bytes([0xab; 32]), "a", "1");
        let err = ledger.apply(&mut store, &orphan).unwrap_err();

        assert!(matches!(
            err,
            ApplyError::ChainMismatch { expected, found }
                if expected == head && found == EnvelopeDigest::from_bytes([0xab; 32])
        ));
        assert_eq!(ledger.head(), head, "head must not move");
        assert_eq!(
            ledger.namespaces(&store).count(),
            0,
            "state must not change"
        );
    }

    /// A replay of the same envelope fails the second time. Its `prev`
    /// points at the previous head, not at the current head.
    #[test]
    fn apply_is_not_idempotent() {
        let (mut store, mut ledger) = setup(&init());

        let set = set(ledger.head(), "a", "1");
        ledger.apply(&mut store, &set).unwrap();
        assert!(matches!(
            ledger.apply(&mut store, &set),
            Err(ApplyError::ChainMismatch { .. })
        ));
    }

    #[test]
    fn apply_rejects_a_second_init() {
        let opening = init();
        let (mut store, mut ledger) = setup(&opening);

        assert!(matches!(
            ledger.apply(&mut store, &init()),
            Err(ApplyError::UnexpectedInit)
        ));
        assert_eq!(ledger.head(), opening.digest().unwrap());
    }

    /// A delete of a value that does not exist is a malformed message, not
    /// a no-op. Two nodes must always agree about whether an envelope applied.
    #[test]
    fn delete_rejects_an_unknown_namespace() {
        let (mut store, mut ledger) = setup(&init());
        let head = ledger.head();

        let delete = delete(head, "nope");
        let err = ledger.apply(&mut store, &delete).unwrap_err();

        assert!(matches!(err, ApplyError::UnknownNamespace(k) if k == key("nope")));
        assert_eq!(ledger.head(), head, "head must not move");
    }

    #[test]
    fn replay_folds_a_whole_chain() {
        let init = init();
        let a = set(init.digest().unwrap(), "a", "1");
        let b = set(a.digest().unwrap(), "b", "2");
        let delete_a = delete(b.digest().unwrap(), "a");
        let chain = [init, a, b, delete_a];

        let mut store = MemStorage::default();
        let replayed = Ledger::replay(&mut store, &chain).unwrap();

        assert_eq!(replayed.namespace(&store, &key("a")).unwrap(), None);
        assert_eq!(
            replayed.namespace(&store, &key("b")).unwrap(),
            Some(ns("2"))
        );
        assert_eq!(replayed.head(), chain.last().unwrap().digest().unwrap());

        // The result is the same as one envelope at a time.
        let mut stepwise_store = MemStorage::default();
        let stepwise = chain
            .iter()
            .skip(1)
            .try_fold(
                Ledger::init(&mut stepwise_store, &chain[0]).unwrap(),
                |mut ledger, envelope| ledger.apply(&mut stepwise_store, envelope).map(|()| ledger),
            )
            .unwrap();
        assert_eq!(stepwise, replayed);
        assert_eq!(state(&stepwise_store, &stepwise), state(&store, &replayed));
    }

    #[test]
    fn set_key_writes_a_nested_value() {
        let (mut store, mut ledger) = nested_ledger();
        let envelope = set_key(
            ledger.head(),
            path([sub("a"), sub("b")]),
            Some(Value::String("2".into())),
        );
        ledger.apply(&mut store, &envelope).unwrap();

        assert_eq!(
            at(&store, &ledger, &[sub("a"), sub("b")]),
            Some(Value::String("2".into()))
        );
        assert_eq!(ledger.head(), envelope.digest().unwrap());
    }

    /// Only the addressed value changes. Its siblings do not change. This is
    /// the purpose of the message, instead of a new copy of the namespace.
    #[test]
    fn set_key_leaves_the_rest_of_the_namespace_alone() {
        let (mut store, mut ledger) = nested_ledger();
        let before = at(&store, &ledger, &[sub("list")]);

        ledger
            .apply(
                &mut store,
                &set_key(
                    ledger.head(),
                    path([sub("a"), sub("b")]),
                    Some(Value::Int(9)),
                ),
            )
            .unwrap();

        assert_eq!(at(&store, &ledger, &[sub("list")]), before);
    }

    /// A key that does not exist yet is created, if its parent map exists.
    #[test]
    fn set_key_adds_a_new_leaf_to_an_existing_map() {
        let (mut store, mut ledger) = nested_ledger();
        ledger
            .apply(
                &mut store,
                &set_key(
                    ledger.head(),
                    path([sub("a"), sub("new")]),
                    Some(Value::Bool(true)),
                ),
            )
            .unwrap();

        assert_eq!(
            at(&store, &ledger, &[sub("a"), sub("new")]),
            Some(Value::Bool(true))
        );
    }

    #[test]
    fn set_key_clears_a_value_when_given_none() {
        let (mut store, mut ledger) = nested_ledger();
        ledger
            .apply(
                &mut store,
                &set_key(ledger.head(), path([sub("a"), sub("b")]), None),
            )
            .unwrap();

        assert_eq!(at(&store, &ledger, &[sub("a"), sub("b")]), None);
        assert_eq!(at(&store, &ledger, &[sub("a")]), Some(map([])));
    }

    #[test]
    fn set_key_replaces_an_array_element_by_index() {
        let (mut store, mut ledger) = nested_ledger();
        ledger
            .apply(
                &mut store,
                &set_key(
                    ledger.head(),
                    path([sub("list"), Subkey::Index(1)]),
                    Some(Value::String("z".into())),
                ),
            )
            .unwrap();

        assert_eq!(
            at(&store, &ledger, &[sub("list")]),
            Some(Value::Array(vec![
                Value::String("x".into()),
                Value::String("z".into()),
            ]))
        );
    }

    /// A clear of an element makes the array shorter. Later indices move
    /// down.
    #[test]
    fn set_key_removes_an_array_element_when_given_none() {
        let (mut store, mut ledger) = nested_ledger();
        ledger
            .apply(
                &mut store,
                &set_key(ledger.head(), path([sub("list"), Subkey::Index(0)]), None),
            )
            .unwrap();

        assert_eq!(
            at(&store, &ledger, &[sub("list")]),
            Some(Value::Array(vec![Value::String("y".into())]))
        );
    }

    /// A set creates nothing along the path. An intermediate that does not
    /// exist is refused, not created. Thus a typo cannot make a second copy
    /// of the data next to the real data.
    #[test]
    fn set_key_refuses_to_create_intermediates() {
        let (mut store, mut ledger) = nested_ledger();
        let head = ledger.head();
        let before = ledger.namespace(&store, &key("n")).unwrap();

        let err = ledger
            .apply(
                &mut store,
                &set_key(head, path([sub("nope"), sub("b")]), Some(Value::Int(1))),
            )
            .unwrap_err();

        assert!(matches!(err, ApplyError::UnknownPath { key: k, path: p }
            if k == key("n") && p == path([sub("nope"), sub("b")])));
        assert_eq!(ledger.namespace(&store, &key("n")).unwrap(), before);
        assert_eq!(ledger.head(), head);
    }

    #[test]
    fn set_key_rejects_a_path_of_the_wrong_shape() {
        let (mut store, mut ledger) = nested_ledger();
        let head = ledger.head();

        // A key into an array.
        let err = ledger
            .apply(
                &mut store,
                &set_key(head, path([sub("list"), sub("x")]), Some(Value::Int(1))),
            )
            .unwrap_err();
        assert!(matches!(err, ApplyError::PathTypeMismatch { .. }));

        // An index into a map.
        let err = ledger
            .apply(
                &mut store,
                &set_key(
                    head,
                    path([sub("a"), Subkey::Index(0)]),
                    Some(Value::Int(1)),
                ),
            )
            .unwrap_err();
        assert!(matches!(err, ApplyError::PathTypeMismatch { .. }));

        // A step through a leaf.
        let err = ledger
            .apply(
                &mut store,
                &set_key(
                    head,
                    path([sub("a"), sub("b"), sub("deeper")]),
                    Some(Value::Int(1)),
                ),
            )
            .unwrap_err();
        assert!(matches!(err, ApplyError::PathTypeMismatch { .. }));
    }

    #[test]
    fn set_key_rejects_clearing_what_is_not_there() {
        let (mut store, mut ledger) = nested_ledger();
        let head = ledger.head();

        let err = ledger
            .apply(
                &mut store,
                &set_key(head, path([sub("a"), sub("gone")]), None),
            )
            .unwrap_err();
        assert!(matches!(err, ApplyError::UnknownPath { .. }));

        let err = ledger
            .apply(
                &mut store,
                &set_key(head, path([sub("list"), Subkey::Index(9)]), None),
            )
            .unwrap_err();
        assert!(matches!(err, ApplyError::UnknownPath { .. }));

        assert_eq!(ledger.head(), head, "head must not move");
    }

    #[test]
    fn set_key_rejects_an_unknown_namespace() {
        let (mut store, mut ledger) = nested_ledger();
        let envelope = Envelope::new(Msg::SetNamespaceKey(SetNamespaceKey {
            prev: ledger.head(),
            key: key("absent"),
            path: path([sub("a")]),
            value: Some(Value::Int(1)),
        }));

        assert!(matches!(
            ledger.apply(&mut store, &envelope),
            Err(ApplyError::UnknownNamespace(k)) if k == key("absent")
        ));
    }

    /// A rejected envelope does not change the *store*, and not only the
    /// caches of the ledger. A reopen at the same head must give the same
    /// result.
    #[test]
    fn a_rejected_envelope_leaves_the_store_untouched() {
        let (mut store, mut ledger) = nested_ledger();
        let head = ledger.head();

        ledger
            .apply(&mut store, &set_key(head, path([sub("nope")]), None))
            .unwrap_err();

        let reopened = Ledger::open(&store, head).unwrap();
        assert_eq!(reopened.head(), head);
        assert_eq!(
            reopened.namespace(&store, &key("n")).unwrap(),
            Some(nested())
        );
    }

    /// `replay` returns the crate error. A failure in the middle of the
    /// chain keeps the specific `ApplyError` as its source, and does not
    /// flatten it.
    #[test]
    fn replay_wraps_apply_errors() {
        let init = init();
        let orphan = set(EnvelopeDigest::from_bytes([0xab; 32]), "a", "1");

        let mut store = MemStorage::default();
        let err = Ledger::replay(&mut store, &[init, orphan]).unwrap_err();
        assert!(matches!(
            err,
            Error::Apply(ApplyError::ChainMismatch { .. })
        ));

        // The error chain is available through `source()`, not only the
        // variant.
        let source = core::error::Error::source(&err).unwrap();
        assert!(source.downcast_ref::<ApplyError<Infallible>>().is_some());
    }

    #[test]
    fn replay_rejects_an_empty_chain() {
        let mut store = MemStorage::default();
        assert!(matches!(
            Ledger::replay(&mut store, &[]),
            Err(Error::EmptyChain)
        ));
    }

    fn amend(prev: EnvelopeDigest, p: SubkeyPath, op: AmendOp) -> Envelope {
        Envelope::new(Msg::AmendNamespaceKey(AmendNamespaceKey {
            prev,
            key: key("n"),
            path: Some(p),
            op,
        }))
    }

    /// An amend of the whole value of namespace `k`, with no path.
    fn amend_root(prev: EnvelopeDigest, k: &str, op: AmendOp) -> Envelope {
        Envelope::new(Msg::AmendNamespaceKey(AmendNamespaceKey {
            prev,
            key: key(k),
            path: None,
            op,
        }))
    }

    fn append(v: &str) -> AmendOp {
        AmendOp::AppendEntry(Value::String(v.to_string()))
    }

    fn inc(delta: i64) -> AmendOp {
        AmendOp::IncrementDecrement(IncrementDecrement::new(delta))
    }

    fn delete_matching(matches: impl IntoIterator<Item = Match>) -> AmendOp {
        AmendOp::DeleteMatching(Predicate::try_new(matches.into_iter().collect()).unwrap())
    }

    /// A ledger with an `n` namespace that contains `servers`, an array of
    /// `{id, up}` maps.
    fn servers_ledger() -> (MemStorage, Ledger) {
        setup(&Envelope::new(Msg::Init(InitMsg {
            state: FullCheckpoint {
                namespaces: [(
                    key("n"),
                    Namespace {
                        value: Value::Map(
                            [(
                                "servers".to_string(),
                                Value::Array(vec![server("a", true), server("b", false)]),
                            )]
                            .into(),
                        ),
                    },
                )]
                .into_iter()
                .collect(),
            },
        })))
    }

    fn server(id: &str, up: bool) -> Value {
        Value::Map(
            [
                ("id".to_string(), Value::String(id.into())),
                ("up".to_string(), Value::Bool(up)),
            ]
            .into(),
        )
    }

    fn id_is(id: &str) -> Match {
        Match::at(path([sub("id")]), Value::String(id.into()))
    }

    /// An entry is found by its contents, not by its position. There is no
    /// index to resolve, and later entries move down.
    #[test]
    fn amend_delete_matching_removes_array_entries_by_content() {
        let (mut store, mut ledger) = servers_ledger();
        let envelope = amend(
            ledger.head(),
            path([sub("servers")]),
            delete_matching([id_is("a")]),
        );
        ledger.apply(&mut store, &envelope).unwrap();

        assert_eq!(
            at(&store, &ledger, &[sub("servers")]),
            Some(Value::Array(vec![server("b", false)]))
        );
        assert_eq!(ledger.head(), envelope.digest().unwrap());
    }

    /// One entry must meet every condition.
    #[test]
    fn amend_delete_matching_requires_every_condition() {
        let (mut store, mut ledger) = servers_ledger();
        let up = |up: bool| Match::at(path([sub("up")]), Value::Bool(up));

        ledger
            .apply(
                &mut store,
                &amend(
                    ledger.head(),
                    path([sub("servers")]),
                    delete_matching([id_is("a"), up(false)]),
                ),
            )
            .unwrap();
        assert_eq!(
            at(&store, &ledger, &[sub("servers")]),
            Some(Value::Array(vec![server("a", true), server("b", false)])),
            "no entry is both a and down"
        );

        ledger
            .apply(
                &mut store,
                &amend(
                    ledger.head(),
                    path([sub("servers")]),
                    delete_matching([id_is("b"), up(false)]),
                ),
            )
            .unwrap();
        assert_eq!(
            at(&store, &ledger, &[sub("servers")]),
            Some(Value::Array(vec![server("a", true)]))
        );
    }

    /// If nothing matches, it is not an error. The envelope applies and the
    /// head moves, and the state does not change.
    #[test]
    fn amend_delete_matching_is_idempotent() {
        let (mut store, mut ledger) = servers_ledger();
        let before = at(&store, &ledger, &[sub("servers")]);
        let envelope = amend(
            ledger.head(),
            path([sub("servers")]),
            delete_matching([id_is("nobody")]),
        );

        ledger.apply(&mut store, &envelope).unwrap();

        assert_eq!(at(&store, &ledger, &[sub("servers")]), before);
        assert_eq!(ledger.head(), envelope.digest().unwrap());
    }

    /// The entries of a map are matched by their values. With no path, the
    /// container is the root of the namespace.
    #[test]
    fn amend_delete_matching_removes_map_entries_and_root_entries() {
        let (mut store, mut ledger) = nested_ledger();
        ledger
            .apply(
                &mut store,
                &amend(
                    ledger.head(),
                    path([sub("a")]),
                    delete_matching([Match::entry(Value::String("1".into()))]),
                ),
            )
            .unwrap();
        assert_eq!(
            at(&store, &ledger, &[sub("a")]),
            Some(Value::Map(BTreeMap::new()))
        );

        ledger
            .apply(
                &mut store,
                &amend_root(
                    ledger.head(),
                    "n",
                    delete_matching([Match::entry(Value::Map(BTreeMap::new()))]),
                ),
            )
            .unwrap();
        assert_eq!(at(&store, &ledger, &[sub("a")]), None);
        assert!(at(&store, &ledger, &[sub("list")]).is_some());
    }

    /// The simplest predicate has no path: the entry itself must equal a
    /// leaf. The namespace is one bare array, and the amend has no path.
    #[test]
    fn amend_delete_matching_removes_a_leaf_entry_from_a_root_array() {
        let (mut store, mut ledger) = setup(&Envelope::new(Msg::Init(InitMsg {
            state: FullCheckpoint {
                namespaces: [(
                    key("test"),
                    Namespace {
                        value: Value::Array(vec![Value::Int(2), Value::Int(3), Value::Int(4)]),
                    },
                )]
                .into_iter()
                .collect(),
            },
        })));

        ledger
            .apply(
                &mut store,
                &amend_root(
                    ledger.head(),
                    "test",
                    delete_matching([Match::entry(Value::Int(3))]),
                ),
            )
            .unwrap();

        assert_eq!(
            ledger.namespace(&store, &key("test")).unwrap(),
            Some(Namespace {
                value: Value::Array(vec![Value::Int(2), Value::Int(4)])
            })
        );
    }

    /// The container must be a map or an array. A leaf has no entries to
    /// match.
    #[test]
    fn amend_delete_matching_rejects_a_leaf_target() {
        let (mut store, mut ledger) = nested_ledger();
        let head = ledger.head();
        let p = path([sub("a"), sub("b")]);

        let err = ledger
            .apply(
                &mut store,
                &amend(head, p.clone(), delete_matching([id_is("a")])),
            )
            .unwrap_err();

        assert!(
            matches!(err, ApplyError::AmendTypeMismatch { key: k, path: pp }
            if k == key("n") && pp.as_ref() == Some(&p))
        );
        assert_eq!(ledger.head(), head, "head must not move");

        let (mut store, mut ledger) = root_ledger();
        let head = ledger.head();
        let err = ledger
            .apply(
                &mut store,
                &amend_root(head, "total", delete_matching([id_is("a")])),
            )
            .unwrap_err();
        assert!(
            matches!(err, ApplyError::AmendTypeMismatch { key: k, path: None }
            if k == key("total"))
        );
    }

    /// The amend is idempotent for the entries, not for the container. A
    /// path that addresses nothing is still refused.
    #[test]
    fn amend_delete_matching_rejects_a_missing_container() {
        let (mut store, mut ledger) = nested_ledger();
        let head = ledger.head();
        let p = path([sub("nope")]);

        let err = ledger
            .apply(
                &mut store,
                &amend(head, p.clone(), delete_matching([id_is("a")])),
            )
            .unwrap_err();

        assert!(matches!(err, ApplyError::UnknownPath { key: k, path: pp }
            if k == key("n") && pp == p));
        assert_eq!(ledger.head(), head, "head must not move");
    }

    /// A key is a leaf. Thus a write through a key and an amend of a key are
    /// not legal. Validation refuses both, and they are never stored.
    #[test]
    fn a_key_cannot_be_descended_into_or_amended() {
        let (mut store, mut ledger) = nested_ledger();

        let signer = Value::Key(wire::keys::Key::new(
            PublicKey::Ed25519(Ed25519PublicKey::from_bytes([0xab; 32])),
            1,
        ));
        let envelope = set_key(ledger.head(), path([sub("signer")]), Some(signer.clone()));
        ledger.apply(&mut store, &envelope).unwrap();
        assert_eq!(at(&store, &ledger, &[sub("signer")]), Some(signer));

        let head = ledger.head();
        let err = ledger
            .apply(
                &mut store,
                &set_key(
                    head,
                    path([sub("signer"), sub("weight")]),
                    Some(Value::Int(9)),
                ),
            )
            .unwrap_err();
        assert!(matches!(err, ApplyError::PathTypeMismatch { .. }));

        let err = ledger
            .apply(&mut store, &amend(head, path([sub("signer")]), inc(1)))
            .unwrap_err();
        assert!(matches!(err, ApplyError::AmendTypeMismatch { .. }));

        assert_eq!(ledger.head(), head);
    }

    #[test]
    fn amend_appends_to_an_existing_array() {
        let (mut store, mut ledger) = nested_ledger();
        let envelope = amend(ledger.head(), path([sub("list")]), append("z"));
        ledger.apply(&mut store, &envelope).unwrap();

        assert_eq!(
            at(&store, &ledger, &[sub("list")]),
            Some(Value::Array(vec![
                Value::String("x".into()),
                Value::String("y".into()),
                Value::String("z".into()),
            ]))
        );
        assert_eq!(ledger.head(), envelope.digest().unwrap());
    }

    /// An append at a path with no value creates the array as a new key under
    /// an existing map. This is the same as the one legal absence for
    /// `SetNamespaceKey`.
    #[test]
    fn amend_append_creates_a_missing_array() {
        let (mut store, mut ledger) = nested_ledger();
        ledger
            .apply(
                &mut store,
                &amend(ledger.head(), path([sub("a"), sub("fresh")]), append("z")),
            )
            .unwrap();

        assert_eq!(
            at(&store, &ledger, &[sub("a"), sub("fresh")]),
            Some(Value::Array(vec![Value::String("z".into())]))
        );
    }

    #[test]
    fn amend_append_rejects_a_non_array_target() {
        // A leaf and a map.
        for p in [path([sub("a"), sub("b")]), path([sub("a")])] {
            let (mut store, mut ledger) = nested_ledger();
            let head = ledger.head();

            let err = ledger
                .apply(&mut store, &amend(head, p.clone(), append("z")))
                .unwrap_err();

            assert!(
                matches!(err, ApplyError::AmendTypeMismatch { key: k, path: pp }
                if k == key("n") && pp.as_ref() == Some(&p))
            );
            assert_eq!(ledger.head(), head, "head must not move");
        }
    }

    /// Only a new map key is created. A missing intermediate or a missing
    /// array index is refused, as all other absences are.
    #[test]
    fn amend_append_rejects_other_absences() {
        for p in [
            path([sub("nope"), sub("deeper")]),
            path([sub("list"), Subkey::Index(9)]),
        ] {
            let (mut store, mut ledger) = nested_ledger();
            let head = ledger.head();

            let err = ledger
                .apply(&mut store, &amend(head, p.clone(), append("z")))
                .unwrap_err();

            assert!(matches!(err, ApplyError::UnknownPath { key: k, path: pp }
                if k == key("n") && pp == p));
            assert_eq!(ledger.head(), head, "head must not move");
        }
    }

    #[test]
    fn amend_increments_and_decrements_an_integer() {
        let (mut store, mut ledger) = nested_ledger();

        ledger
            .apply(
                &mut store,
                &amend(ledger.head(), path([sub("count")]), inc(3)),
            )
            .unwrap();
        assert_eq!(at(&store, &ledger, &[sub("count")]), Some(Value::Int(8)));

        ledger
            .apply(
                &mut store,
                &amend(ledger.head(), path([sub("count")]), inc(-10)),
            )
            .unwrap();
        assert_eq!(at(&store, &ledger, &[sub("count")]), Some(Value::Int(-2)));
    }

    /// A store and a ledger that contain a root-array namespace `tags` and a
    /// root-integer namespace `total`. Each of these namespaces contains
    /// only its one value.
    fn root_ledger() -> (MemStorage, Ledger) {
        setup(&Envelope::new(Msg::Init(InitMsg {
            state: FullCheckpoint {
                namespaces: [
                    (
                        key("tags"),
                        Namespace {
                            value: Value::Array(vec![Value::String("x".into())]),
                        },
                    ),
                    (
                        key("total"),
                        Namespace {
                            value: Value::Int(5),
                        },
                    ),
                ]
                .into_iter()
                .collect(),
            },
        })))
    }

    /// With no path, the append goes onto the whole value of the namespace,
    /// which is an array.
    #[test]
    fn amend_append_extends_a_root_array() {
        let (mut store, mut ledger) = root_ledger();
        let envelope = amend_root(ledger.head(), "tags", append("y"));
        ledger.apply(&mut store, &envelope).unwrap();

        assert_eq!(
            ledger.namespace(&store, &key("tags")).unwrap(),
            Some(Namespace {
                value: Value::Array(vec![Value::String("x".into()), Value::String("y".into())]),
            })
        );
        assert_eq!(ledger.head(), envelope.digest().unwrap());
    }

    /// With no path, the increment changes the whole value of the namespace,
    /// which is an integer.
    #[test]
    fn amend_increment_amends_a_root_integer() {
        let (mut store, mut ledger) = root_ledger();
        ledger
            .apply(&mut store, &amend_root(ledger.head(), "total", inc(3)))
            .unwrap();

        assert_eq!(
            ledger.namespace(&store, &key("total")).unwrap(),
            Some(Namespace {
                value: Value::Int(8)
            })
        );
    }

    /// The root always exists, so the only possible refusal is for its
    /// shape. An append needs a root array, and an increment needs a root
    /// integer.
    #[test]
    fn amend_root_rejects_the_wrong_shape() {
        let cases = [
            ("total", append("y")),
            ("tags", inc(1)),
            ("n", append("y")),
            ("n", inc(1)),
        ];
        for (k, op) in cases {
            let (mut store, mut ledger) = match k {
                "n" => nested_ledger(),
                _ => root_ledger(),
            };
            let head = ledger.head();

            let err = ledger
                .apply(&mut store, &amend_root(head, k, op))
                .unwrap_err();

            assert!(
                matches!(err, ApplyError::AmendTypeMismatch { key: kk, path: None }
                if kk == key(k))
            );
            assert_eq!(ledger.head(), head, "head must not move");
        }
    }

    /// A root increment can change the reserved floor. Thus the rules of
    /// the namespace must check the sum, as they check all other writes.
    #[test]
    fn amend_increment_validates_the_reserved_floor() {
        let (mut store, mut ledger) = setup(&init());
        ledger
            .apply(&mut store, &set_minutes(ledger.head(), Value::Int(42)))
            .unwrap();

        let bump = amend_root(ledger.head(), MIN_KEEP_MINUTES_KEY, inc(10));
        ledger.apply(&mut store, &bump).unwrap();
        assert_eq!(ledger.min_keep_minutes(&store).unwrap(), 52);

        // A sum that the rules refuse, zero or less, never applies.
        let head = ledger.head();
        let err = ledger
            .apply(
                &mut store,
                &amend_root(head, MIN_KEEP_MINUTES_KEY, inc(-52)),
            )
            .unwrap_err();
        assert!(matches!(
            err,
            ApplyError::InvalidValue { key: k, .. } if k == key(MIN_KEEP_MINUTES_KEY)
        ));
        assert_eq!(ledger.head(), head, "head must not move");
        assert_eq!(ledger.min_keep_minutes(&store).unwrap(), 52);

        // If a bound clamps the sum inside the rules, the same delta applies.
        ledger
            .apply(
                &mut store,
                &amend_root(
                    ledger.head(),
                    MIN_KEEP_MINUTES_KEY,
                    AmendOp::IncrementDecrement(IncrementDecrement::new(-52).with_min(1)),
                ),
            )
            .unwrap();
        assert_eq!(ledger.min_keep_minutes(&store).unwrap(), 1);
    }

    /// A bound applies only when the sum crosses it. `count` starts at 5.
    #[test]
    fn amend_increment_clamps_to_the_bounds() {
        let cases = [
            (IncrementDecrement::new(3).with_min(0).with_max(10), 8),
            (IncrementDecrement::new(100).with_max(10), 10),
            (IncrementDecrement::new(-100).with_min(0), 0),
            (IncrementDecrement::new(-100).with_max(10), -95),
        ];
        for (inc, expected) in cases {
            let (mut store, mut ledger) = nested_ledger();
            ledger
                .apply(
                    &mut store,
                    &amend(
                        ledger.head(),
                        path([sub("count")]),
                        AmendOp::IncrementDecrement(inc),
                    ),
                )
                .unwrap();

            assert_eq!(
                at(&store, &ledger, &[sub("count")]),
                Some(Value::Int(expected))
            );
        }
    }

    /// A sum outside `i64` still applies if a bound on that side clamps it.
    /// Only an overflow without a clamp is refused.
    #[test]
    fn amend_increment_clamps_an_overflowing_sum() {
        let cases = [
            (IncrementDecrement::new(i64::MAX).with_max(10), 10),
            (IncrementDecrement::new(i64::MIN).with_min(0), 0),
        ];
        for (inc, expected) in cases {
            let (mut store, mut ledger) = nested_ledger();
            ledger
                .apply(
                    &mut store,
                    &amend(
                        ledger.head(),
                        path([sub("count")]),
                        AmendOp::IncrementDecrement(inc),
                    ),
                )
                .unwrap();

            assert_eq!(
                at(&store, &ledger, &[sub("count")]),
                Some(Value::Int(expected))
            );
        }
    }

    /// A bound on the other side of the range does not clamp the sum. The
    /// overflow is still refused.
    #[test]
    fn amend_increment_rejects_overflow_the_bounds_cannot_catch() {
        let (mut store, mut ledger) = nested_ledger();
        let head = ledger.head();

        let err = ledger
            .apply(
                &mut store,
                &amend(
                    head,
                    path([sub("count")]),
                    AmendOp::IncrementDecrement(IncrementDecrement::new(i64::MAX).with_min(0)),
                ),
            )
            .unwrap_err();

        assert!(matches!(err, ApplyError::Overflow { .. }));
        assert_eq!(ledger.head(), head, "head must not move");
    }

    /// Inverted bounds are a malformed message. The ledger refuses them
    /// before it reads from the store.
    #[test]
    fn amend_increment_rejects_inverted_bounds() {
        let (mut store, mut ledger) = nested_ledger();
        let head = ledger.head();

        let err = ledger
            .apply(
                &mut store,
                &amend(
                    head,
                    path([sub("count")]),
                    AmendOp::IncrementDecrement(
                        IncrementDecrement::new(1).with_min(10).with_max(0),
                    ),
                ),
            )
            .unwrap_err();

        assert!(matches!(err, ApplyError::InvalidBounds { key: k, path: p }
            if k == key("n") && p == Some(path([sub("count")]))));
        assert_eq!(ledger.head(), head, "head must not move");
        assert_eq!(at(&store, &ledger, &[sub("count")]), Some(Value::Int(5)));
    }

    /// An increment of a value that does not exist is refused. The value is
    /// never created from zero.
    #[test]
    fn amend_increment_rejects_a_missing_path() {
        let (mut store, mut ledger) = nested_ledger();
        let head = ledger.head();

        let err = ledger
            .apply(
                &mut store,
                &amend(head, path([sub("a"), sub("gone")]), inc(1)),
            )
            .unwrap_err();

        assert!(matches!(err, ApplyError::UnknownPath { .. }));
        assert_eq!(ledger.head(), head, "head must not move");
    }

    #[test]
    fn amend_increment_rejects_a_non_integer_target() {
        // A string leaf, a map, and an array.
        for p in [
            path([sub("a"), sub("b")]),
            path([sub("a")]),
            path([sub("list")]),
        ] {
            let (mut store, mut ledger) = nested_ledger();
            let head = ledger.head();

            let err = ledger
                .apply(&mut store, &amend(head, p.clone(), inc(1)))
                .unwrap_err();

            assert!(
                matches!(err, ApplyError::AmendTypeMismatch { key: k, path: pp }
                if k == key("n") && pp.as_ref() == Some(&p))
            );
            assert_eq!(ledger.head(), head, "head must not move");
        }
    }

    /// A delta that would move the value outside `i64` is refused before the
    /// commit. Thus every node agrees that the envelope did not apply.
    #[test]
    fn amend_increment_rejects_overflow() {
        for delta in [i64::MAX, i64::MIN] {
            let (mut store, mut ledger) = nested_ledger();
            let head = ledger.head();

            // count is 5: +MAX overflows. -6 makes it -1, and then +MIN underflows.
            if delta == i64::MIN {
                ledger
                    .apply(&mut store, &amend(head, path([sub("count")]), inc(-6)))
                    .unwrap();
            }
            let head = ledger.head();

            let err = ledger
                .apply(&mut store, &amend(head, path([sub("count")]), inc(delta)))
                .unwrap_err();

            assert!(matches!(err, ApplyError::Overflow { key: k, path: p }
                if k == key("n") && p == Some(path([sub("count")]))));
            assert_eq!(ledger.head(), head, "head must not move");
        }
    }

    #[test]
    fn amend_rejects_a_path_of_the_wrong_shape() {
        let (mut store, mut ledger) = nested_ledger();
        let head = ledger.head();

        // A key into an array, in the middle of the path.
        let err = ledger
            .apply(
                &mut store,
                &amend(
                    head,
                    path([sub("list"), sub("x"), sub("deeper")]),
                    append("z"),
                ),
            )
            .unwrap_err();
        assert!(matches!(err, ApplyError::PathTypeMismatch { .. }));

        // An index into a map.
        let err = ledger
            .apply(
                &mut store,
                &amend(head, path([sub("a"), Subkey::Index(0)]), inc(1)),
            )
            .unwrap_err();
        assert!(matches!(err, ApplyError::PathTypeMismatch { .. }));
    }

    #[test]
    fn amend_rejects_an_unknown_namespace() {
        let (mut store, mut ledger) = nested_ledger();
        let envelope = Envelope::new(Msg::AmendNamespaceKey(AmendNamespaceKey {
            prev: ledger.head(),
            key: key("absent"),
            path: Some(path([sub("a")])),
            op: inc(1),
        }));

        assert!(matches!(
            ledger.apply(&mut store, &envelope),
            Err(ApplyError::UnknownNamespace(k)) if k == key("absent")
        ));
    }

    fn trusted_key(byte: u8, weight: u32) -> Key {
        Key::new(
            PublicKey::Ed25519(Ed25519PublicKey::from_bytes([byte; 32])),
            weight,
        )
    }

    fn set_keys(prev: EnvelopeDigest, value: Value) -> Envelope {
        Envelope::new(Msg::SetNamespace(SetNamespace {
            prev,
            key: key(TRUSTED_KEYS_KEY),
            namespace: Namespace { value },
        }))
    }

    fn hex_id(key: &Key) -> String {
        key.id().to_hex().as_ref().to_string()
    }

    /// The key set in its stored form: each key filed under its own hex id.
    fn keys_map(keys: impl IntoIterator<Item = Key>) -> Value {
        Value::Map(
            keys.into_iter()
                .map(|key| (hex_id(&key), Value::Key(key)))
                .collect(),
        )
    }

    /// The key set is namespace data under a reserved key, with a version
    /// for each position. Thus an envelope is verified against the set at
    /// its parent, not the set at the current head of the node.
    #[test]
    fn trusted_keys_read_the_reserved_namespace() {
        let (mut store, mut ledger) = setup(&init());
        let before = ledger.head();
        assert!(ledger.trusted_keys(&store).unwrap().is_empty());

        let alice = trusted_key(0xaa, 3);
        let bob = trusted_key(0xbb, 1);
        ledger
            .apply(
                &mut store,
                &set_keys(ledger.head(), keys_map([alice.clone(), bob.clone()])),
            )
            .unwrap();

        let keys = ledger.trusted_keys(&store).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys.get(&alice.id()), Some(&alice));
        assert_eq!(keys.get(&bob.id()).map(Key::weight), Some(1));

        // The old head still has the set that applied at that head.
        let past = Ledger::open(&store, before).unwrap();
        assert!(past.trusted_keys(&store).unwrap().is_empty());

        // After a delete of the namespace, no key is trusted.
        ledger
            .apply(&mut store, &delete(ledger.head(), TRUSTED_KEYS_KEY))
            .unwrap();
        assert!(ledger.trusted_keys(&store).unwrap().is_empty());
    }

    /// Updates to the reserved key set are validated at apply. A value that
    /// is not a map of keys filed under their own ids is refused before the
    /// commit.
    #[test]
    fn apply_rejects_an_invalid_trusted_key_set() {
        let alice = trusted_key(0xaa, 1);
        let bob_id = hex_id(&trusted_key(0xbb, 1));
        let mismatch = |id: &str| TrustedKeysError::IdMismatch {
            id: id.to_string(),
            derived: alice.id(),
        };
        let upper = hex_id(&alice).to_uppercase();
        let truncated = hex_id(&alice)[..32].to_string();

        // Each case names the reason for its refusal. Thus a rule that
        // refuses every value for the wrong reason still fails the test.
        let invalid = [
            (Value::String("alice".into()), TrustedKeysError::NotAMap),
            (
                Value::Array(vec![Value::Key(alice.clone())]),
                TrustedKeysError::NotAMap,
            ),
            (Value::Key(alice.clone()), TrustedKeysError::NotAMap),
            // An entry that is not a key.
            (
                map([("id", Value::Int(1))]),
                TrustedKeysError::NotAKey {
                    id: "id".to_string(),
                },
            ),
            // A key filed under the id of a different key.
            (
                Value::Map([(bob_id.clone(), Value::Key(alice.clone()))].into()),
                mismatch(&bob_id),
            ),
            // A key filed under an id that is not hex.
            (
                Value::Map([("alice".to_string(), Value::Key(alice.clone()))].into()),
                mismatch("alice"),
            ),
            // The correct id, but not in the canonical lowercase-hex form.
            // Two spellings of one id would be two entries in the map.
            (
                Value::Map([(upper.clone(), Value::Key(alice.clone()))].into()),
                mismatch(&upper),
            ),
            // The correct id, truncated.
            (
                Value::Map([(truncated.clone(), Value::Key(alice.clone()))].into()),
                mismatch(&truncated),
            ),
        ];

        for (value, reason) in invalid {
            let (mut store, mut ledger) = setup(&init());
            let head = ledger.head();

            let err = ledger
                .apply(&mut store, &set_keys(head, value))
                .unwrap_err();

            assert!(
                matches!(
                    &err,
                    ApplyError::InvalidValue { key: k, reason: r }
                        if *k == key(TRUSTED_KEYS_KEY)
                            && *r == ValueError::TrustedKeys(reason.clone())
                ),
                "expected {reason:?}, got {err:?}"
            );
            assert_eq!(ledger.head(), head, "head must not move");
            assert!(ledger.trusted_keys(&store).unwrap().is_empty());
        }
    }

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from([seed; 32])
    }

    fn public_key(signing: &SigningKey) -> PublicKey {
        PublicKey::Ed25519(Ed25519PublicKey::from_bytes(
            signing.verification_key().into(),
        ))
    }

    /// Signs the signature digest of `envelope` with `signing`, and files the
    /// signature under the key id of the signer. This is the id that the
    /// trusted set files the key under. A new signature never changes that
    /// digest, so this function can be called any number of times.
    fn sign(envelope: Envelope, signing: &SigningKey) -> Envelope {
        let digest = envelope.signature_digest().unwrap();
        let signature = Signature::Ed25519(Ed25519Signature::from_bytes(
            signing.sign(digest.as_bytes()).to_bytes(),
        ));
        envelope.with_signature(public_key(signing).id(), signature)
    }

    /// A ledger with a trusted set that contains `keys`, and an envelope
    /// that chains onto the ledger and is ready for signatures.
    fn verifying_ledger(keys: impl IntoIterator<Item = Key>) -> (MemStorage, Ledger) {
        let (mut store, mut ledger) = setup(&init());
        ledger
            .apply(&mut store, &set_keys(ledger.head(), keys_map(keys)))
            .unwrap();
        (store, ledger)
    }

    fn unsigned(prev: EnvelopeDigest) -> Envelope {
        set(prev, "n", "1")
    }

    /// An envelope with no signatures is checked and has zero weight. This
    /// is not the same as an envelope that was never checked.
    #[test]
    fn an_unsigned_envelope_verifies_at_zero_weight() {
        let (store, ledger) = verifying_ledger([]);
        assert_eq!(
            ledger
                .verify_envelope(&store, &unsigned(ledger.head()))
                .unwrap(),
            VerificationStatus::AllMatched { total_weight: 0 }
        );
    }

    /// The weights come from the key set at the parent.
    #[test]
    fn signatures_are_weighted_by_their_keys() {
        let alice = signing_key(1);
        let bob = signing_key(2);
        let (store, ledger) = verifying_ledger([
            Key::new(public_key(&alice), 3),
            Key::new(public_key(&bob), 4),
        ]);

        let envelope = unsigned(ledger.head());
        let one = sign(envelope.clone(), &alice);
        assert_eq!(
            ledger.verify_envelope(&store, &one).unwrap(),
            VerificationStatus::AllMatched { total_weight: 3 }
        );

        let both = sign(one, &bob);
        assert_eq!(
            ledger.verify_envelope(&store, &both).unwrap(),
            VerificationStatus::AllMatched { total_weight: 7 }
        );
    }

    /// A second signature from the same key replaces the first signature.
    /// It does not add a signature, so extra signatures cannot multiply the
    /// weight of a key.
    #[test]
    fn a_key_signing_twice_counts_once() {
        let alice = signing_key(1);
        let (store, ledger) = verifying_ledger([Key::new(public_key(&alice), 3)]);

        let envelope = unsigned(ledger.head());
        let padded = sign(sign(envelope, &alice), &alice);

        assert_eq!(padded.signatures().len(), 1);
        assert_eq!(
            ledger.verify_envelope(&store, &padded).unwrap(),
            VerificationStatus::AllMatched { total_weight: 3 }
        );
    }

    /// `AllMatched` states that every signature matched. Thus a signature
    /// that does not match fails the envelope. It does not only add zero
    /// weight.
    #[test]
    fn one_bad_signature_fails_the_envelope() {
        let alice = signing_key(1);
        let mallory = signing_key(9);
        let (store, ledger) = verifying_ledger([Key::new(public_key(&alice), 3)]);
        let envelope = unsigned(ledger.head());

        // A key that is not in the set.
        let unknown = sign(envelope.clone(), &mallory);
        assert_eq!(
            ledger.verify_envelope(&store, &unknown).unwrap(),
            VerificationStatus::Failed {
                failing_key_ids: [public_key(&mallory).id()].into()
            }
        );

        // A trusted key, but a signature over different data.
        let elsewhere = sign(set(ledger.head(), "other", "1"), &alice);
        let forged = envelope.clone().with_signature(
            public_key(&alice).id(),
            *elsewhere.signatures().values().next().unwrap(),
        );
        assert_eq!(
            ledger.verify_envelope(&store, &forged).unwrap(),
            VerificationStatus::Failed {
                failing_key_ids: [public_key(&alice).id()].into()
            }
        );

        // One good signature does not make one bad signature acceptable.
        // The error names only the bad signature.
        let mixed = sign(sign(envelope.clone(), &alice), &mallory);
        assert_eq!(
            ledger.verify_envelope(&store, &mixed).unwrap(),
            VerificationStatus::Failed {
                failing_key_ids: [public_key(&mallory).id()].into()
            }
        );
    }

    /// If a byte of a valid signature changes in transit, the signature is
    /// forged, not weak:
    ///  - The apply is refused immediately.
    ///  - The error names the key whose signature no longer verifies.
    ///  - The ledger does not move.
    #[test]
    fn apply_refuses_an_envelope_whose_signature_was_tampered_with() {
        let alice = signing_key(1);
        let (mut store, mut ledger) = verifying_ledger([Key::new(public_key(&alice), 3)]);
        let head = ledger.head();

        let signed = sign(unsigned(head), &alice);
        assert_eq!(
            ledger.verify_envelope(&store, &signed).unwrap(),
            VerificationStatus::AllMatched { total_weight: 3 },
            "the signature being corrupted has to be a good one first",
        );

        // The same key over the same bytes, with one bit of the signature
        // flipped. A peer can do this to an envelope in transit.
        let Signature::Ed25519(signature) = *signed.signatures().values().next().unwrap();
        let mut bytes = *signature.as_bytes();
        bytes[0] ^= 1;
        let mut tampered = signed.with_signature(
            public_key(&alice).id(),
            Signature::Ed25519(Ed25519Signature::from_bytes(bytes)),
        );

        let status = ledger.verify_envelope(&store, &tampered).unwrap();
        assert_eq!(
            status,
            VerificationStatus::Failed {
                failing_key_ids: [public_key(&alice).id()].into()
            }
        );

        tampered.set_verification_status(status);
        let refused = ledger.apply(&mut store, &tampered).unwrap_err();
        assert!(
            matches!(
                &refused,
                ApplyError::InvalidSignatures { failing_key_ids }
                    if *failing_key_ids == [public_key(&alice).id()].into()
            ),
            "got {refused:?}",
        );
        assert_eq!(ledger.head(), head, "the head stayed where it stood");
    }

    /// The config of the ledger sets the weights, so the total can overflow.
    /// The total must clamp, not wrap. If it wraps, the same fork resolves
    /// differently in a release build.
    #[test]
    fn an_overflowing_total_weight_saturates() {
        let alice = signing_key(1);
        let bob = signing_key(2);
        let (store, ledger) = verifying_ledger([
            Key::new(public_key(&alice), u32::MAX),
            Key::new(public_key(&bob), u32::MAX),
        ]);

        let envelope = unsigned(ledger.head());
        let both = sign(sign(envelope.clone(), &alice), &bob);

        assert_eq!(
            ledger.verify_envelope(&store, &both).unwrap(),
            VerificationStatus::AllMatched {
                total_weight: u32::MAX
            }
        );
    }

    /// An unreadable key set is an error, not a silent zero. Verification
    /// does not guess the intended contents of a corrupt set.
    #[test]
    fn verifying_against_an_unreadable_key_set_errors() {
        let alice = signing_key(1);
        let (mut store, ledger) = verifying_ledger([Key::new(public_key(&alice), 3)]);

        let envelope = unsigned(ledger.head());
        let signed = sign(envelope.clone(), &alice);

        // Installed directly into the store, as an implementation that did
        // not enforce the rules would store it.
        store
            .install(
                ledger.head(),
                [(
                    key(TRUSTED_KEYS_KEY),
                    Namespace {
                        value: Value::String("alice".into()),
                    },
                )],
            )
            .unwrap();

        let err = ledger.verify_envelope(&store, &signed).unwrap_err();
        assert!(matches!(
            err,
            ApplyError::InvalidValue {
                reason: ValueError::TrustedKeys(TrustedKeysError::NotAMap),
                ..
            }
        ));
    }

    /// The revocation of a key applies to the envelopes after it, not to
    /// earlier envelopes. An envelope is always verified at its own parent.
    #[test]
    fn revoking_a_key_only_affects_envelopes_after_it() {
        let alice = signing_key(1);
        let (mut store, mut ledger) = verifying_ledger([Key::new(public_key(&alice), 3)]);

        let before = unsigned(ledger.head());
        let signed_before = sign(before.clone(), &alice);
        assert_eq!(
            ledger.verify_envelope(&store, &signed_before).unwrap(),
            VerificationStatus::AllMatched { total_weight: 3 }
        );

        ledger
            .apply(&mut store, &set_keys(ledger.head(), keys_map([])))
            .unwrap();

        // Signed by the same key, but the envelope chains onto the revocation.
        let after = unsigned(ledger.head());
        let signed_after = sign(after.clone(), &alice);
        assert_eq!(
            ledger.verify_envelope(&store, &signed_after).unwrap(),
            VerificationStatus::Failed {
                failing_key_ids: [public_key(&alice).id()].into()
            }
        );
    }

    /// A ledger that is not at the parent of the envelope refuses the
    /// verification immediately. A ledger that moved on has a key set that
    /// never applied to the envelope, so a weight from that set would be
    /// false.
    #[test]
    fn verifying_from_the_wrong_position_is_refused() {
        let alice = signing_key(1);
        let (mut store, mut ledger) = verifying_ledger([Key::new(public_key(&alice), 3)]);

        let parent = ledger.head();
        let envelope = unsigned(parent);
        let signed = sign(envelope.clone(), &alice);

        ledger
            .apply(&mut store, &set(parent, "elsewhere", "1"))
            .unwrap();
        let moved_on = ledger.head();

        let err = ledger.verify_envelope(&store, &signed).unwrap_err();
        assert!(matches!(
            err,
            ApplyError::ChainMismatch { expected, found }
                if expected == moved_on && found == parent
        ));
    }

    /// A set that a reader cannot read is an error, not an empty set. Such a
    /// set comes from a writer that did not enforce the rules. An empty set
    /// as a fallback would give every envelope zero weight.
    #[test]
    fn reading_an_unreadable_key_set_is_an_error() {
        let alice = trusted_key(0xaa, 3);
        let (mut store, ledger) = setup(&Envelope::new(Msg::Init(InitMsg {
            state: FullCheckpoint {
                namespaces: [(key("n"), ns("1"))].into_iter().collect(),
            },
        })));

        // Installed directly into the store, past the boundary, as a
        // different implementation with less strict rules would do.
        store
            .install(
                ledger.head(),
                [(
                    key(TRUSTED_KEYS_KEY),
                    Namespace {
                        value: Value::Map(
                            [(hex_id(&trusted_key(0xbb, 1)), Value::Key(alice.clone()))].into(),
                        ),
                    },
                )],
            )
            .unwrap();

        let err = ledger.trusted_keys(&store).unwrap_err();
        assert!(matches!(
            err,
            ApplyError::InvalidValue {
                reason: ValueError::TrustedKeys(TrustedKeysError::IdMismatch { .. }),
                ..
            }
        ));
    }

    /// An empty set is legal. A chain can revoke every key and keep the
    /// namespace.
    #[test]
    fn an_empty_trusted_key_set_is_valid() {
        let (mut store, mut ledger) = setup(&init());
        ledger
            .apply(&mut store, &set_keys(ledger.head(), keys_map([])))
            .unwrap();
        assert!(ledger.trusted_keys(&store).unwrap().is_empty());
    }

    /// The id that a key is filed under must be exactly the id that the key
    /// derives to, in lowercase hex. [`KeyId::to_hex`] produces this form.
    #[test]
    fn a_key_is_filed_under_its_own_lowercase_hex_id() {
        let alice = trusted_key(0xaa, 3);
        let id = hex_id(&alice);

        assert_eq!(id.len(), 64);
        assert!(
            id.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );

        let (mut store, mut ledger) = setup(&init());
        ledger
            .apply(
                &mut store,
                &set_keys(
                    ledger.head(),
                    Value::Map([(id, Value::Key(alice.clone()))].into()),
                ),
            )
            .unwrap();

        assert_eq!(
            ledger.trusted_keys(&store).unwrap().get(&alice.id()),
            Some(&alice)
        );
    }

    /// This is the purpose of the map form: a write by path rotates one key,
    /// and the remainder of the set does not change.
    #[test]
    fn a_key_can_be_added_and_revoked_by_path() {
        let (mut store, mut ledger) = setup(&init());
        let alice = trusted_key(0xaa, 3);
        let bob = trusted_key(0xbb, 1);
        ledger
            .apply(
                &mut store,
                &set_keys(ledger.head(), keys_map([alice.clone()])),
            )
            .unwrap();

        ledger
            .apply(
                &mut store,
                &set_key_in(
                    ledger.head(),
                    TRUSTED_KEYS_KEY,
                    path([sub(&hex_id(&bob))]),
                    Some(Value::Key(bob.clone())),
                ),
            )
            .unwrap();
        assert_eq!(ledger.trusted_keys(&store).unwrap().len(), 2);

        ledger
            .apply(
                &mut store,
                &set_key_in(
                    ledger.head(),
                    TRUSTED_KEYS_KEY,
                    path([sub(&hex_id(&alice))]),
                    None,
                ),
            )
            .unwrap();
        let keys = ledger.trusted_keys(&store).unwrap();
        assert_eq!(keys.keys().copied().collect::<Vec<_>>(), vec![bob.id()]);
    }

    /// The same rule checks a nested write and a whole-value write. If not,
    /// a write by path could silently make the set unreadable, and an
    /// unreadable set gives every envelope zero weight.
    #[test]
    fn a_nested_write_cannot_corrupt_the_trusted_key_set() {
        let alice = trusted_key(0xaa, 3);
        let bob_id = hex_id(&trusted_key(0xbb, 1));
        let upper = hex_id(&alice).to_uppercase();
        let mismatch = |id: &str| TrustedKeysError::IdMismatch {
            id: id.to_string(),
            derived: alice.id(),
        };

        let corrupting = [
            // Invalid data in place of a key.
            (
                path([sub(&hex_id(&alice))]),
                Some(Value::Int(1)),
                TrustedKeysError::NotAKey { id: hex_id(&alice) },
            ),
            // A key filed under an id that it does not derive to.
            (
                path([sub(&bob_id)]),
                Some(Value::Key(alice.clone())),
                mismatch(&bob_id),
            ),
            // Its own id in uppercase. The id is correct, but the spelling is not.
            (
                path([sub(&upper)]),
                Some(Value::Key(alice.clone())),
                mismatch(&upper),
            ),
        ];

        for (p, value, reason) in corrupting {
            let (mut store, mut ledger) = setup(&init());
            ledger
                .apply(
                    &mut store,
                    &set_keys(ledger.head(), keys_map([alice.clone()])),
                )
                .unwrap();
            let head = ledger.head();

            let err = ledger
                .apply(&mut store, &set_key_in(head, TRUSTED_KEYS_KEY, p, value))
                .unwrap_err();

            assert!(
                matches!(
                    &err,
                    ApplyError::InvalidValue { key: k, reason: r }
                        if *k == key(TRUSTED_KEYS_KEY)
                            && *r == ValueError::TrustedKeys(reason.clone())
                ),
                "expected {reason:?}, got {err:?}"
            );
            assert_eq!(ledger.head(), head, "head must not move");
            assert_eq!(ledger.trusted_keys(&store).unwrap().len(), 1);
        }
    }

    /// The same check on the amend path. An append onto a key is already
    /// refused as a shape error. But an append under a *new* id has a legal
    /// shape: it creates a one-entry array in the place of a key. Only the
    /// rule of the namespace finds that error.
    #[test]
    fn a_nested_amend_cannot_corrupt_the_trusted_key_set() {
        let alice = trusted_key(0xaa, 3);
        let amend_keys = |prev, p| {
            Envelope::new(Msg::AmendNamespaceKey(AmendNamespaceKey {
                prev,
                key: key(TRUSTED_KEYS_KEY),
                path: Some(p),
                op: append("x"),
            }))
        };

        let (mut store, mut ledger) = setup(&init());
        ledger
            .apply(
                &mut store,
                &set_keys(ledger.head(), keys_map([alice.clone()])),
            )
            .unwrap();
        let head = ledger.head();

        // An append onto the key itself: a leaf is not an array.
        let err = ledger
            .apply(&mut store, &amend_keys(head, path([sub(&hex_id(&alice))])))
            .unwrap_err();
        assert!(matches!(err, ApplyError::AmendTypeMismatch { .. }));

        // An append under an id with no value: the shape is legal, and the
        // rule refuses it.
        let err = ledger
            .apply(
                &mut store,
                &amend_keys(head, path([sub(&hex_id(&trusted_key(0xbb, 1)))])),
            )
            .unwrap_err();
        assert!(matches!(
            err,
            ApplyError::InvalidValue { key: k, .. } if k == key(TRUSTED_KEYS_KEY)
        ));

        assert_eq!(ledger.head(), head, "head must not move");
        assert_eq!(ledger.trusted_keys(&store).unwrap().len(), 1);
    }

    fn set_key_in(prev: EnvelopeDigest, k: &str, p: SubkeyPath, value: Option<Value>) -> Envelope {
        Envelope::new(Msg::SetNamespaceKey(SetNamespaceKey {
            prev,
            key: key(k),
            path: p,
            value,
        }))
    }

    fn set_reserved(prev: EnvelopeDigest, k: &str, value: Value) -> Envelope {
        Envelope::new(Msg::SetNamespace(SetNamespace {
            prev,
            key: key(k),
            namespace: Namespace { value },
        }))
    }

    fn node_key(byte: u8) -> KeyId {
        KeyId::from_bytes([byte; 32])
    }

    /// A node id in the form that the namespace files it under: the one
    /// spelling that [`KeyId::to_hex`] writes.
    fn node_id(byte: u8) -> String {
        node_key(byte).to_hex().as_ref().to_string()
    }

    /// An endpoint id, in the spelling that an address uses.
    fn node_z32(seed: u8) -> String {
        iroh::SecretKey::from_bytes(&[seed; 32]).public().to_z32()
    }

    fn endpoint(seed: u8) -> iroh::EndpointAddr {
        iroh::EndpointAddr::from_parts(
            iroh::SecretKey::from_bytes(&[seed; 32]).public(),
            [iroh::TransportAddr::Ip("192.0.2.1:4433".parse().unwrap())],
        )
    }

    /// An iroh address, in the form that `wire` writes into a value.
    fn iroh_addr(seed: u8) -> Value {
        Value::try_from(&endpoint(seed)).unwrap()
    }

    /// The data that the cluster has about one node: an address, and any
    /// other data that the node publishes.
    fn node(seed: u8) -> Value {
        map([("iroh", iroh_addr(seed))])
    }

    /// The node set in its stored form: each node filed under its hex key id.
    fn nodes(entries: impl IntoIterator<Item = (String, Value)>) -> Value {
        Value::Map(entries.into_iter().collect())
    }

    fn set_nodes(prev: EnvelopeDigest, value: Value) -> Envelope {
        set_reserved(prev, CLUSTER_NODES_KEY, value)
    }

    /// The reason a write to the node set was refused.
    fn refusal(err: &ApplyError<Infallible>) -> &str {
        match err {
            ApplyError::InvalidValue {
                key: k,
                reason: ValueError::ClusterNodes(reason),
            } if *k == key(CLUSTER_NODES_KEY) => reason,
            other => panic!("expected a _lotus_nodes refusal, got {other:?}"),
        }
    }

    /// A node must have an address. The ledger does not read the other data
    /// that the node publishes, and keeps it unchanged.
    #[test]
    fn cluster_nodes_accepts_a_node_with_an_address() {
        let (mut store, mut ledger) = setup(&init());
        let value = nodes([
            (node_id(0xaa), node(1)),
            (
                node_id(0xbb),
                map([
                    ("iroh", iroh_addr(2)),
                    ("name", Value::String("bob".into())),
                    ("since", Value::Int(7)),
                ]),
            ),
        ]);

        ledger
            .apply(&mut store, &set_nodes(ledger.head(), value.clone()))
            .unwrap();

        assert_eq!(
            ledger
                .namespace(&store, &key(CLUSTER_NODES_KEY))
                .unwrap()
                .map(|namespace| namespace.value),
            Some(value),
        );
        // The reader returns the same data that validation accepts.
        assert_eq!(
            ledger.peer_addresses(&store).unwrap(),
            BTreeMap::from([(node_key(0xaa), endpoint(1)), (node_key(0xbb), endpoint(2)),]),
        );
    }

    /// The name of a node is read if it is a non-empty string. Other values
    /// are not a name. They are never refused, so writes from before the
    /// field existed still apply.
    #[test]
    fn cluster_nodes_reads_a_name_where_one_is_set() {
        let (mut store, mut ledger) = setup(&init());
        let entry = |seed, name: Option<Value>| {
            Value::Map(
                [("iroh".to_string(), iroh_addr(seed))]
                    .into_iter()
                    .chain(name.map(|name| (NODE_NAME_FIELD.to_string(), name)))
                    .collect(),
            )
        };
        let value = nodes([
            (node_id(0xaa), entry(1, Some(Value::String("alice".into())))),
            (node_id(0xbb), entry(2, None)),
            (node_id(0xcc), entry(3, Some(Value::String(String::new())))),
            (node_id(0xdd), entry(4, Some(Value::Int(7)))),
        ]);

        ledger
            .apply(&mut store, &set_nodes(ledger.head(), value))
            .unwrap();

        let names: BTreeMap<_, _> = ledger
            .cluster_nodes(&store)
            .unwrap()
            .into_iter()
            .map(|(id, node)| (id, node.name))
            .collect();
        assert_eq!(
            names,
            BTreeMap::from([
                (node_key(0xaa), Some("alice".to_string())),
                (node_key(0xbb), None),
                (node_key(0xcc), None),
                (node_key(0xdd), None),
            ]),
        );
    }

    /// An empty set is legal. A cluster that knows no nodes yet is not
    /// corrupt.
    #[test]
    fn cluster_nodes_accepts_an_empty_set() {
        let (mut store, mut ledger) = setup(&init());

        ledger
            .apply(&mut store, &set_nodes(ledger.head(), map([])))
            .unwrap();
    }

    /// Every way that a whole-value write can give the namespace a value
    /// that no reader can use. Each write is refused before it is stored.
    #[test]
    fn apply_rejects_an_invalid_cluster_nodes_set() {
        let id = node_id(0xaa);
        let bad_addr = |addrs: Value| {
            map([
                ("endpoint_id", Value::String(node_z32(1))),
                ("addrs", addrs),
            ])
        };
        let invalid = [
            // The namespace itself must be a map of nodes, and nothing else.
            (Value::String("nodes".into()), "not a map".to_string()),
            (Value::Int(1), "not a map".to_string()),
            (Value::Array(vec![]), "not a map".to_string()),
            // Filed under a value that is not a key id.
            (
                nodes([("nope".to_string(), node(1))]),
                format!("nope: {}", KeyId::from_hex("nope").unwrap_err()),
            ),
            (
                nodes([(node_id(0xaa).replace('a', "z"), node(1))]),
                format!(
                    "{}: {}",
                    node_id(0xaa).replace('a', "z"),
                    KeyId::from_hex(node_id(0xaa).replace('a', "z")).unwrap_err(),
                ),
            ),
            // Its own id in uppercase. The id is correct, but the spelling is
            // not, and the reader would fold both spellings into one entry.
            (
                nodes([(node_id(0xaa).to_uppercase(), node(1))]),
                format!(
                    "{}: not the canonical spelling of a key id",
                    node_id(0xaa).to_uppercase(),
                ),
            ),
            (
                nodes([
                    (node_id(0xaa), node(1)),
                    (node_id(0xaa).to_uppercase(), node(2)),
                ]),
                format!(
                    "{}: not the canonical spelling of a key id",
                    node_id(0xaa).to_uppercase(),
                ),
            ),
            // A node is a map of the data about it.
            (
                nodes([(id.clone(), Value::String("192.0.2.1:4433".into()))]),
                format!("{id}: not a map"),
            ),
            // A known node with no address.
            (
                nodes([(id.clone(), map([("name", Value::String("alice".into()))]))]),
                format!("{id}: missing or invalid `iroh` value"),
            ),
            // An invalid address, at three depths: not a map, an unreadable
            // id, and an unreadable transport.
            (
                nodes([(id.clone(), map([("iroh", Value::Int(1))]))]),
                format!("{id}: {}", AddrError::NotAMap("endpoint address")),
            ),
            (
                nodes([(
                    id.clone(),
                    map([(
                        "iroh",
                        map([
                            ("endpoint_id", Value::String("nope".into())),
                            ("addrs", Value::Array(vec![])),
                        ]),
                    )]),
                )]),
                format!("{id}: {}", AddrError::BadEndpointId("nope".into())),
            ),
            (
                nodes([(
                    id.clone(),
                    map([(
                        "iroh",
                        bad_addr(Value::Array(vec![map([
                            ("type", Value::String("ip".into())),
                            // A host with no port is not a socket address.
                            ("addr", Value::String("192.0.2.1".into())),
                        ])])),
                    )]),
                )]),
                format!(
                    "{id}: {}",
                    AddrError::BadAddr {
                        kind: "ip".into(),
                        text: "192.0.2.1".into(),
                    },
                ),
            ),
        ];

        for (value, reason) in invalid {
            let (mut store, mut ledger) = setup(&init());
            let head = ledger.head();

            let err = ledger
                .apply(&mut store, &set_nodes(head, value))
                .unwrap_err();

            assert_eq!(refusal(&err), reason);
            assert_eq!(ledger.head(), head, "head must not move");
            assert_eq!(
                ledger.namespace(&store, &key(CLUSTER_NODES_KEY)).unwrap(),
                None,
                "nothing may be stored",
            );
        }
    }

    /// The same rule checks a nested write and a whole-value write. A write
    /// by path must not leave a node that the cluster cannot reach.
    #[test]
    fn a_nested_write_cannot_corrupt_the_cluster_nodes() {
        let id = node_id(0xaa);
        let corrupting = [
            // Invalid data in place of the address.
            (
                path([sub(&id), sub("iroh")]),
                Some(Value::Int(1)),
                format!("{id}: {}", AddrError::NotAMap("endpoint address")),
            ),
            // The address is cleared, so no one can reach the node.
            (
                path([sub(&id), sub("iroh")]),
                None,
                format!("{id}: missing or invalid `iroh` value"),
            ),
            // A write inside the address: the id inside the address is
            // still checked.
            (
                path([sub(&id), sub("iroh"), sub("endpoint_id")]),
                Some(Value::Int(1)),
                format!("{id}: {}", AddrError::MissingField("endpoint_id")),
            ),
            // A whole node under an invalid id.
            (
                path([sub("nope")]),
                Some(node(2)),
                format!("nope: {}", KeyId::from_hex("nope").unwrap_err()),
            ),
            // A second spelling of an id that is already in the set. If it
            // were stored, the reader would fold the two entries into one.
            (
                path([sub(&node_id(0xaa).to_uppercase())]),
                Some(node(2)),
                format!(
                    "{}: not the canonical spelling of a key id",
                    node_id(0xaa).to_uppercase(),
                ),
            ),
            // A node that has only metadata.
            (
                path([sub(&node_id(0xbb))]),
                Some(map([("name", Value::String("bob".into()))])),
                format!("{}: missing or invalid `iroh` value", node_id(0xbb)),
            ),
        ];

        for (p, value, reason) in corrupting {
            let (mut store, mut ledger) = setup(&init());
            let stored = nodes([(id.clone(), node(1))]);
            ledger
                .apply(&mut store, &set_nodes(ledger.head(), stored.clone()))
                .unwrap();
            let head = ledger.head();

            let err = ledger
                .apply(&mut store, &set_key_in(head, CLUSTER_NODES_KEY, p, value))
                .unwrap_err();

            assert_eq!(refusal(&err), reason);
            assert_eq!(ledger.head(), head, "head must not move");
            assert_eq!(
                ledger
                    .namespace(&store, &key(CLUSTER_NODES_KEY))
                    .unwrap()
                    .map(|namespace| namespace.value),
                Some(stored),
                "the set must be left as it was",
            );
        }
    }

    /// The same check on the amend path. Here the shape of the write is
    /// legal, and only the rule of the namespace finds the bad result.
    #[test]
    fn a_nested_amend_cannot_corrupt_the_cluster_nodes() {
        let id = node_id(0xaa);
        let amend_nodes_with = |prev, p, op| {
            Envelope::new(Msg::AmendNamespaceKey(AmendNamespaceKey {
                prev,
                key: key(CLUSTER_NODES_KEY),
                path: Some(p),
                op,
            }))
        };
        let amend_nodes = |prev, p| amend_nodes_with(prev, p, append("x"));

        let (mut store, mut ledger) = setup(&init());
        let stored = nodes([(id.clone(), node(1))]);
        ledger
            .apply(&mut store, &set_nodes(ledger.head(), stored.clone()))
            .unwrap();
        let head = ledger.head();

        // An append onto the endpoint id: a leaf is not an array.
        let err = ledger
            .apply(
                &mut store,
                &amend_nodes(head, path([sub(&id), sub("iroh"), sub("endpoint_id")])),
            )
            .unwrap_err();
        assert!(matches!(err, ApplyError::AmendTypeMismatch { .. }));

        // An append onto the transport list: the append is legal, but the
        // address is unreadable.
        let err = ledger
            .apply(
                &mut store,
                &amend_nodes(head, path([sub(&id), sub("iroh"), sub("addrs")])),
            )
            .unwrap_err();
        assert_eq!(
            refusal(&err),
            format!("{id}: {}", AddrError::NotAMap("transport address")),
        );

        // An append under an id with no value: the shape is legal, but it
        // creates a one-entry array in the place of a node.
        let fresh = node_id(0xbb);
        let err = ledger
            .apply(&mut store, &amend_nodes(head, path([sub(&fresh)])))
            .unwrap_err();
        assert_eq!(refusal(&err), format!("{fresh}: not a map"));

        // A delete-matching removes the address from the node by its
        // contents. The delete on a map is legal, but no one can reach the
        // node after it.
        let err = ledger
            .apply(
                &mut store,
                &amend_nodes_with(
                    head,
                    path([sub(&id)]),
                    delete_matching([Match::entry(iroh_addr(1))]),
                ),
            )
            .unwrap_err();
        assert_eq!(
            refusal(&err),
            format!("{id}: missing or invalid `iroh` value")
        );

        assert_eq!(ledger.head(), head, "head must not move");
        assert_eq!(
            ledger
                .namespace(&store, &key(CLUSTER_NODES_KEY))
                .unwrap()
                .map(|namespace| namespace.value),
            Some(stored),
        );
    }

    /// This is the purpose of the check above: every id in a stored set is
    /// read as its own entry. Thus another spelling of the id of a node can
    /// never replace that node.
    #[test]
    fn every_stored_node_reads_back() {
        let (mut store, mut ledger) = setup(&init());
        let stored = nodes([(node_id(0xaa), node(1)), (node_id(0xbb), node(2))]);

        ledger
            .apply(&mut store, &set_nodes(ledger.head(), stored.clone()))
            .unwrap();

        let Value::Map(entries) = stored else {
            unreachable!("the set is a map");
        };
        assert_eq!(ledger.peer_addresses(&store).unwrap().len(), entries.len());
    }

    /// An absent namespace is not corrupt. A cluster can forget every node
    /// that it knew.
    #[test]
    fn the_cluster_nodes_namespace_can_be_deleted() {
        let (mut store, mut ledger) = setup(&init());
        ledger
            .apply(
                &mut store,
                &set_nodes(ledger.head(), nodes([(node_id(0xaa), node(1))])),
            )
            .unwrap();

        ledger
            .apply(&mut store, &delete(ledger.head(), CLUSTER_NODES_KEY))
            .unwrap();

        assert_eq!(
            ledger.namespace(&store, &key(CLUSTER_NODES_KEY)).unwrap(),
            None,
        );
        // An absent namespace is the empty set, not an error.
        assert!(ledger.peer_addresses(&store).unwrap().is_empty());
    }

    /// Validation at the boundary also applies to genesis. A checkpoint
    /// cannot install a node set that an update would be refused for.
    #[test]
    fn init_rejects_an_invalid_cluster_nodes_set() {
        let mut store = MemStorage::default();
        let envelope = Envelope::new(Msg::Init(InitMsg {
            state: FullCheckpoint {
                namespaces: [(
                    key(CLUSTER_NODES_KEY),
                    Namespace {
                        value: nodes([(node_id(0xaa), map([("name", Value::String("a".into()))]))]),
                    },
                )]
                .into_iter()
                .collect(),
            },
        }));

        assert!(matches!(
            Ledger::init(&mut store, &envelope),
            Err(Error::Apply(ApplyError::InvalidValue {
                reason: ValueError::ClusterNodes(_),
                ..
            })),
        ));
    }

    /// The two thresholds are read from their reserved namespaces. By
    /// default they require nothing. They have a version for each position,
    /// as all other config does.
    #[test]
    fn thresholds_read_their_reserved_namespaces() {
        let alice = signing_key(1);
        let bob = signing_key(2);

        for namespace in [MIN_ENVELOPE_WEIGHT_KEY, MIN_ENVELOPE_SIGNATURES_KEY] {
            let read = |store: &MemStorage, ledger: &Ledger| {
                if namespace == MIN_ENVELOPE_WEIGHT_KEY {
                    ledger.min_envelope_weight(store).unwrap()
                } else {
                    ledger.min_envelope_signatures(store).unwrap()
                }
            };

            let (mut store, mut ledger) = verifying_ledger([
                Key::new(public_key(&alice), 3),
                Key::new(public_key(&bob), 1),
            ]);
            let before = ledger.head();
            assert_eq!(read(&store, &ledger), 0, "{namespace} defaults to nothing");

            ledger
                .apply(
                    &mut store,
                    &set_reserved(ledger.head(), namespace, Value::Int(2)),
                )
                .unwrap();
            assert_eq!(read(&store, &ledger), 2);

            // The old head still has the value that applied at that head.
            let past = Ledger::open(&store, before).unwrap();
            assert_eq!(read(&store, &past), 0);

            // A delete of the namespace must meet the threshold that the
            // namespace set. The minimum applies to the envelope that
            // removes it.
            let removal = delete(ledger.head(), namespace);
            let signed = verified(&store, &ledger, sign(sign(removal.clone(), &alice), &bob));
            ledger.apply(&mut store, &signed).unwrap();
            assert_eq!(read(&store, &ledger), 0);
        }
    }

    /// Zero is legal: the threshold is present but does not apply. A value
    /// that is not a non-negative `u32` is refused at apply.
    #[test]
    fn apply_rejects_an_invalid_threshold() {
        let cases = [
            (MIN_ENVELOPE_WEIGHT_KEY, ValueError::MinEnvelopeWeight),
            (
                MIN_ENVELOPE_SIGNATURES_KEY,
                ValueError::MinEnvelopeSignatures,
            ),
        ];
        let invalid = [
            Value::String("two".into()),
            Value::Int(-1),
            Value::Int(i64::from(u32::MAX) + 1),
            Value::Bool(true),
            map([]),
        ];

        for (namespace, reason) in cases {
            // Zero is a legal threshold, unlike the compaction floor.
            let (mut store, mut ledger) = setup(&init());
            ledger
                .apply(
                    &mut store,
                    &set_reserved(ledger.head(), namespace, Value::Int(0)),
                )
                .unwrap();

            for value in invalid.clone() {
                let (mut store, mut ledger) = setup(&init());
                let head = ledger.head();

                let err = ledger
                    .apply(&mut store, &set_reserved(head, namespace, value))
                    .unwrap_err();

                assert!(
                    matches!(
                        &err,
                        ApplyError::InvalidValue { key: k, reason: r }
                            if *k == key(namespace) && *r == reason
                    ),
                    "expected {reason:?}, got {err:?}"
                );
                assert_eq!(ledger.head(), head, "head must not move");
            }
        }
    }

    /// An envelope with less weight than the minimum that applies does not
    /// apply.
    #[test]
    fn apply_refuses_an_envelope_below_the_weight_floor() {
        let alice = signing_key(1);
        let (mut store, mut ledger) = verifying_ledger([Key::new(public_key(&alice), 3)]);
        ledger
            .apply(
                &mut store,
                &set_reserved(ledger.head(), MIN_ENVELOPE_WEIGHT_KEY, Value::Int(3)),
            )
            .unwrap();
        let head = ledger.head();

        // Unsigned: verified, with zero weight.
        let bare = unsigned(head);
        let err = ledger.apply(&mut store, &bare).unwrap_err();
        assert!(matches!(
            err,
            ApplyError::InsufficientWeight {
                required: 3,
                found: 0
            }
        ));
        assert_eq!(ledger.head(), head, "head must not move");

        // Signed by a key with a weight equal to the minimum: it meets the
        // minimum.
        let signed = verified(&store, &ledger, sign(bare, &alice));
        ledger.apply(&mut store, &signed).unwrap();
        assert_ne!(ledger.head(), head);
    }

    /// The count is of distinct keys. Thus one key that signs two times does
    /// not count as two signers, whatever its weight.
    #[test]
    fn apply_refuses_an_envelope_below_the_signature_floor() {
        let alice = signing_key(1);
        let bob = signing_key(2);
        let (mut store, mut ledger) = verifying_ledger([
            Key::new(public_key(&alice), 9),
            Key::new(public_key(&bob), 1),
        ]);
        ledger
            .apply(
                &mut store,
                &set_reserved(ledger.head(), MIN_ENVELOPE_SIGNATURES_KEY, Value::Int(2)),
            )
            .unwrap();
        let head = ledger.head();

        let envelope = unsigned(head);

        // One heavy signer counts one time, however many times it signs.
        // The second signature replaces the first, and does not add one.
        let padded = verified(
            &store,
            &ledger,
            sign(sign(envelope.clone(), &alice), &alice),
        );
        let err = ledger.apply(&mut store, &padded).unwrap_err();
        assert!(matches!(
            err,
            ApplyError::InsufficientSignatures {
                required: 2,
                found: 1
            }
        ));
        assert_eq!(ledger.head(), head, "head must not move");

        // Two distinct signers meet it, whatever the weight of the second.
        let both = verified(&store, &ledger, sign(sign(envelope.clone(), &alice), &bob));
        ledger.apply(&mut store, &both).unwrap();
        assert_ne!(ledger.head(), head);
    }

    /// Attaches the status that `Chain` would attach before it stores the
    /// envelope.
    fn verified(store: &MemStorage, ledger: &Ledger, mut envelope: Envelope) -> Envelope {
        let status = ledger.verify_envelope(store, &envelope).unwrap();
        envelope.set_verification_status(status);
        envelope
    }

    fn set_minutes(prev: EnvelopeDigest, value: Value) -> Envelope {
        Envelope::new(Msg::SetNamespace(SetNamespace {
            prev,
            key: key(MIN_KEEP_MINUTES_KEY),
            namespace: Namespace { value },
        }))
    }

    /// Config is namespace data under a reserved key. A config change is a
    /// usual write, with a version for each position, as all other data.
    #[test]
    fn min_keep_minutes_reads_the_reserved_namespace() {
        let (mut store, mut ledger) = setup(&init());
        let before = ledger.head();
        assert_eq!(
            ledger.min_keep_minutes(&store).unwrap(),
            DEFAULT_MIN_KEEP_MINUTES
        );

        ledger
            .apply(&mut store, &set_minutes(ledger.head(), Value::Int(42)))
            .unwrap();
        assert_eq!(ledger.min_keep_minutes(&store).unwrap(), 42);

        // The old head still has the value that applied at that head.
        let past = Ledger::open(&store, before).unwrap();
        assert_eq!(
            past.min_keep_minutes(&store).unwrap(),
            DEFAULT_MIN_KEEP_MINUTES
        );

        // A delete of the namespace makes the default apply again.
        ledger
            .apply(&mut store, &delete(ledger.head(), MIN_KEEP_MINUTES_KEY))
            .unwrap();
        assert_eq!(
            ledger.min_keep_minutes(&store).unwrap(),
            DEFAULT_MIN_KEEP_MINUTES
        );
    }

    /// Updates to the reserved floor are validated at apply. A value that is
    /// not a positive integer that fits a `u32` is refused before the commit.
    #[test]
    fn apply_rejects_an_invalid_min_keep_value() {
        let invalid = [
            Value::String("soon".into()),
            Value::Int(0),
            Value::Int(-1),
            Value::Int(i64::from(u32::MAX) + 1),
            map([]),
        ];
        for value in invalid {
            let (mut store, mut ledger) = setup(&init());
            let head = ledger.head();

            let err = ledger
                .apply(&mut store, &set_minutes(head, value))
                .unwrap_err();

            assert!(matches!(
                err,
                ApplyError::InvalidValue { key: k, .. } if k == key(MIN_KEEP_MINUTES_KEY)
            ));
            assert_eq!(ledger.head(), head, "head must not move");
            assert_eq!(
                ledger.min_keep_minutes(&store).unwrap(),
                DEFAULT_MIN_KEEP_MINUTES
            );
        }
    }

    /// Validation at the boundary also applies to genesis. An `Init`
    /// checkpoint cannot add a reserved value that an update would be
    /// refused for.
    #[test]
    fn init_rejects_an_invalid_reserved_value() {
        let mut store = MemStorage::default();
        let envelope = Envelope::new(Msg::Init(InitMsg {
            state: FullCheckpoint {
                namespaces: [(key(MIN_KEEP_MINUTES_KEY), ns("garbage"))]
                    .into_iter()
                    .collect(),
            },
        }));

        assert!(matches!(
            Ledger::init(&mut store, &envelope),
            Err(Error::Apply(ApplyError::InvalidValue { .. }))
        ));
    }

    /// A checkpoint built from the state of a ledger opens at exactly that
    /// state. Thus a chain can be compacted or rewritten in the same store,
    /// beside the chain that it came from.
    #[test]
    fn checkpoint_reopens_to_the_same_state() {
        let (mut store, mut ledger) = setup(&init());
        ledger
            .apply(&mut store, &set(ledger.head(), "a", "1"))
            .unwrap();

        let rewritten = Envelope::new(Msg::Init(InitMsg {
            state: ledger.checkpoint(&store).unwrap(),
        }));
        let reopened = Ledger::init(&mut store, &rewritten).unwrap();

        assert_eq!(
            reopened.checkpoint(&store).unwrap(),
            ledger.checkpoint(&store).unwrap()
        );
        assert_ne!(reopened.head(), ledger.head(), "new chain, new head");
    }

    /// The schema that [`nested`] conforms to:
    ///  - `count` is required and is at most 10.
    ///  - `list` has at most three strings.
    ///  - `a` is a map of strings.
    fn nested_schema() -> Value {
        let of = |kind: &str| map([("type", kind.into())]);
        map([
            ("type", "struct".into()),
            ("required", ["count"].into_iter().collect()),
            (
                "fields",
                map([
                    ("a", map([("type", "map".into()), ("values", of("string"))])),
                    ("count", map([("type", "int".into()), ("max", 10.into())])),
                    (
                        "list",
                        map([
                            ("type", "array".into()),
                            ("items", of("string")),
                            ("max_len", 3.into()),
                        ]),
                    ),
                ]),
            ),
        ])
    }

    fn set_value(prev: EnvelopeDigest, k: &str, value: Value) -> Envelope {
        Envelope::new(Msg::SetNamespace(SetNamespace {
            prev,
            key: key(k),
            namespace: Namespace { value },
        }))
    }

    /// [`nested_ledger`], with [`nested_schema`] applied to `n`.
    fn schema_ledger() -> (MemStorage, Ledger) {
        let (mut store, mut ledger) = nested_ledger();
        let schemas = map([("n", nested_schema())]);
        ledger
            .apply(&mut store, &set_value(ledger.head(), SCHEMA_KEY, schemas))
            .unwrap();
        (store, ledger)
    }

    /// Applies `envelope`, and expects a refusal because `n` breaks its
    /// schema. Returns the violation.
    fn violation(store: &mut MemStorage, ledger: &mut Ledger, envelope: &Envelope) -> String {
        let before = ledger.head();
        match ledger.apply(store, envelope) {
            Err(ApplyError::SchemaViolation { key: k, violation }) if k == key("n") => {
                assert_eq!(ledger.head(), before, "a refused envelope moves nothing");
                violation.to_string()
            }
            other => panic!("expected a schema violation, got {other:?}"),
        }
    }

    #[test]
    fn a_schema_refuses_a_whole_value_that_breaks_it() {
        let (mut store, mut ledger) = schema_ledger();
        let envelope = set(ledger.head(), "n", "flat");
        assert_eq!(
            violation(&mut store, &mut ledger, &envelope),
            "expected map, found string"
        );
    }

    #[test]
    fn a_schema_admits_writes_that_keep_to_it() {
        let (mut store, mut ledger) = schema_ledger();
        ledger
            .apply(
                &mut store,
                &set_key(ledger.head(), path([sub("count")]), Some(Value::Int(9))),
            )
            .unwrap();
        ledger
            .apply(
                &mut store,
                &amend(ledger.head(), path([sub("list")]), append("z")),
            )
            .unwrap();
        assert_eq!(at(&store, &ledger, &[sub("count")]), Some(Value::Int(9)));
    }

    #[test]
    fn a_schema_judges_a_nested_set() {
        let (mut store, mut ledger) = schema_ledger();
        let envelope = set_key(
            ledger.head(),
            path([sub("a"), sub("b")]),
            Some(Value::Int(1)),
        );
        assert_eq!(
            violation(&mut store, &mut ledger, &envelope),
            "expected string, found int at a.b"
        );
    }

    #[test]
    fn a_schema_refuses_clearing_a_required_field() {
        let (mut store, mut ledger) = schema_ledger();
        let envelope = set_key(ledger.head(), path([sub("count")]), None);
        assert_eq!(
            violation(&mut store, &mut ledger, &envelope),
            "required field `count` is missing"
        );
    }

    #[test]
    fn a_schema_judges_what_an_amend_leaves() {
        let (mut store, mut ledger) = schema_ledger();

        let envelope = amend(ledger.head(), path([sub("count")]), inc(6));
        assert_eq!(
            violation(&mut store, &mut ledger, &envelope),
            "11 is out of range, must be at most 10 at count"
        );

        ledger
            .apply(
                &mut store,
                &amend(ledger.head(), path([sub("list")]), append("z")),
            )
            .unwrap();
        let envelope = amend(ledger.head(), path([sub("list")]), append("one too many"));
        assert_eq!(
            violation(&mut store, &mut ledger, &envelope),
            "length 4 is out of range, must be at most 3 at list"
        );
    }

    #[test]
    fn a_schema_is_refused_when_its_namespace_already_breaks_it() {
        let (mut store, mut ledger) = nested_ledger();
        let schemas = map([("n", map([("type", "int".into())]))]);
        let envelope = set_value(ledger.head(), SCHEMA_KEY, schemas);
        assert_eq!(
            violation(&mut store, &mut ledger, &envelope),
            "expected int, found map"
        );
    }

    /// A nested write into the schema set makes a schema stricter, as a
    /// whole-schema write does. Thus the same check applies to it.
    #[test]
    fn a_nested_schema_write_is_judged_against_its_namespace() {
        let (mut store, mut ledger) = schema_ledger();
        let max = path([sub("n"), sub("fields"), sub("count"), sub("max")]);
        let tighten = |prev, max: &SubkeyPath, to| {
            Envelope::new(Msg::SetNamespaceKey(SetNamespaceKey {
                prev,
                key: key(SCHEMA_KEY),
                path: max.clone(),
                value: Some(Value::Int(to)),
            }))
        };

        let envelope = tighten(ledger.head(), &max, 4);
        assert_eq!(
            violation(&mut store, &mut ledger, &envelope),
            "5 is out of range, must be at most 4 at count"
        );
        ledger
            .apply(&mut store, &tighten(ledger.head(), &max, 5))
            .unwrap();
    }

    #[test]
    fn a_malformed_schema_is_refused() {
        let (mut store, mut ledger) = nested_ledger();
        let schemas = map([("n", map([("type", "float".into())]))]);
        assert!(matches!(
            ledger.apply(&mut store, &set_value(ledger.head(), SCHEMA_KEY, schemas)),
            Err(ApplyError::InvalidValue {
                key: k,
                reason: ValueError::Schema(SchemaSetError::Invalid { namespace, .. }),
            }) if k == key(SCHEMA_KEY) && namespace == "n"
        ));

        // A nested write also cannot leave a malformed schema.
        let (mut store, mut ledger) = schema_ledger();
        let envelope = Envelope::new(Msg::SetNamespaceKey(SetNamespaceKey {
            prev: ledger.head(),
            key: key(SCHEMA_KEY),
            path: path([sub("n"), sub("pattern")]),
            value: Some(Value::String(".*".into())),
        }));
        assert!(matches!(
            ledger.apply(&mut store, &envelope),
            Err(ApplyError::InvalidValue {
                reason: ValueError::Schema(_),
                ..
            })
        ));
    }

    #[test]
    fn a_reserved_namespace_cannot_be_given_a_schema() {
        let (mut store, mut ledger) = setup(&init());
        let schemas = map([(CLUSTER_NODES_KEY, map([("type", "any".into())]))]);
        assert!(matches!(
            ledger.apply(&mut store, &set_value(ledger.head(), SCHEMA_KEY, schemas)),
            Err(ApplyError::InvalidValue {
                reason: ValueError::Schema(SchemaSetError::Reserved(_)),
                ..
            })
        ));
    }

    /// An absent namespace conforms to all schemas. The namespace can be
    /// deleted. A new namespace under its name must conform to the schema
    /// that stayed in the schema set.
    #[test]
    fn a_schema_outlives_its_namespace() {
        let (mut store, mut ledger) = schema_ledger();
        ledger
            .apply(&mut store, &delete(ledger.head(), "n"))
            .unwrap();

        let envelope = set(ledger.head(), "n", "flat");
        assert_eq!(
            violation(&mut store, &mut ledger, &envelope),
            "expected map, found string"
        );
        ledger
            .apply(&mut store, &set_value(ledger.head(), "n", nested().value))
            .unwrap();
    }

    #[test]
    fn removing_a_schema_lifts_it() {
        let (mut store, mut ledger) = schema_ledger();
        ledger
            .apply(
                &mut store,
                &Envelope::new(Msg::SetNamespaceKey(SetNamespaceKey {
                    prev: ledger.head(),
                    key: key(SCHEMA_KEY),
                    path: path([sub("n")]),
                    value: None,
                })),
            )
            .unwrap();
        assert_eq!(ledger.schema(&store, &key("n")).unwrap(), None);
        ledger
            .apply(&mut store, &set(ledger.head(), "n", "flat"))
            .unwrap();
    }

    #[test]
    fn a_schema_leaves_other_namespaces_alone() {
        let (mut store, mut ledger) = schema_ledger();
        ledger
            .apply(&mut store, &set(ledger.head(), "other", "anything"))
            .unwrap();
    }

    #[test]
    fn init_rejects_a_checkpoint_that_breaks_its_own_schema() {
        let mut store = MemStorage::default();
        let checkpoint = |n: Namespace| {
            Envelope::new(Msg::Init(InitMsg {
                state: FullCheckpoint {
                    namespaces: [
                        (key("n"), n),
                        (
                            key(SCHEMA_KEY),
                            Namespace {
                                value: map([("n", nested_schema())]),
                            },
                        ),
                    ]
                    .into_iter()
                    .collect(),
                },
            }))
        };

        assert!(matches!(
            Ledger::init(&mut store, &checkpoint(ns("flat"))),
            Err(Error::Apply(ApplyError::SchemaViolation { key: k, .. })) if k == key("n")
        ));
        Ledger::init(&mut store, &checkpoint(nested())).unwrap();
    }
}
