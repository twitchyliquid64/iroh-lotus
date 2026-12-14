//! The crate's error types.

use core::fmt;
use std::collections::BTreeSet;

use wire::{EnvelopeDigest, keys::KeyId, msg::NamespaceKey, subkey::SubkeyPath};

use crate::{SchemaSetError, Violation};

/// An error produced while working with a ledger.
///
/// The type is generic over the error `E` of the storage backend. A backend
/// that cannot fail declares `Infallible`, so the type shows that no error
/// can occur.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error<E> {
    /// An envelope's digest could not be computed.
    Wire(wire::Error),
    /// A ledger was opened from an envelope that does not start a chain.
    NotInit,
    /// A chain was replayed from nothing.
    EmptyChain,
    /// A ledger was opened at a head that has no version in the store, or
    /// a chain was opened at a root that has no envelope in the log.
    UnknownHead(EnvelopeDigest),
    /// An envelope chains onto a parent that has no version in the store.
    /// The parent was never seen, or it was pruned. Sync delivers parents
    /// first, so this error is a protocol violation. It is not a gap for
    /// the receiver to buffer until the parent arrives.
    UnknownParent(EnvelopeDigest),
    /// Two heads have no common ancestor in the log, so the envelopes
    /// between them cannot be found. The heads are on different chains, or
    /// compaction pruned the log past their last common ancestor.
    Diverged {
        /// The head the walk started from.
        from: EnvelopeDigest,
        /// The head the walk was trying to reach.
        to: EnvelopeDigest,
    },
    /// An envelope could not be applied.
    Apply(ApplyError<E>),
    /// The storage backend failed.
    Storage(E),
}

/// An error produced while applying an envelope to a ledger.
///
/// This type is separate from [`Error`], so that
/// [`Ledger::apply`](crate::Ledger::apply) returns only the failures that
/// can occur in the middle of a chain. A failure to open a ledger cannot
/// occur there.
#[derive(Debug)]
#[non_exhaustive]
pub enum ApplyError<E> {
    /// The envelope's digest could not be computed.
    Wire(wire::Error),
    /// An `Init` envelope arrived at a ledger that is already open.
    UnexpectedInit,
    /// The envelope chains onto an envelope other than the current head.
    ChainMismatch {
        /// The current head of the ledger.
        expected: EnvelopeDigest,
        /// The parent envelope that the message points to.
        found: EnvelopeDigest,
    },
    /// A message changed a namespace that is not in the ledger.
    UnknownNamespace(NamespaceKey),
    /// A path addressed a value that is not in the namespace.
    UnknownPath {
        /// The namespace the path was walked from.
        key: NamespaceKey,
        /// The path that was walked.
        path: SubkeyPath,
    },
    /// A path addressed a value of the wrong shape: a key into a value
    /// that is not a map, or an index into a value that is not an array.
    PathTypeMismatch {
        /// The namespace the path was walked from.
        key: NamespaceKey,
        /// The path that was walked.
        path: SubkeyPath,
    },
    /// An amend addressed a value that it cannot change: an append to a
    /// value that is not an array, or an increment of a value that is not
    /// an integer.
    AmendTypeMismatch {
        /// The namespace the path was walked from.
        key: NamespaceKey,
        /// The path that was walked, or `None` for the namespace's root.
        path: Option<SubkeyPath>,
    },
    /// An increment would move the integer at the path outside the range
    /// of `i64`, and the increment has no bound on that side to clamp it.
    Overflow {
        /// The namespace the path was walked from.
        key: NamespaceKey,
        /// The path to the integer that would overflow, or `None` for
        /// the namespace's root.
        path: Option<SubkeyPath>,
    },
    /// An increment's bounds are inverted: its min exceeds its max.
    InvalidBounds {
        /// The namespace the path was walked from.
        key: NamespaceKey,
        /// The path the increment addressed, or `None` for the
        /// namespace's root.
        path: Option<SubkeyPath>,
    },
    /// After the write, the value of the namespace would break the
    /// built-in rules for that reserved `_lotus_` namespace.
    InvalidValue {
        /// The namespace that has the rules that refused the value.
        key: NamespaceKey,
        /// The rule that refused the value, and the reason.
        reason: ValueError,
    },
    /// The value of the namespace breaks the schema for the namespace in
    /// the ledger. The value is the value after the write. If the write is
    /// to the schema, the value is the current value.
    SchemaViolation {
        /// The namespace that has the value that breaks its schema.
        key: NamespaceKey,
        /// The location and the type of the violation.
        violation: Violation,
    },
    /// The envelope's verified signature weight is below the minimum the
    /// ledger requires at this position.
    InsufficientWeight {
        /// The minimum in force.
        required: u32,
        /// The verified weight of the signatures on the envelope.
        found: u32,
    },
    /// Fewer distinct keys have verifiably signed the envelope than the
    /// ledger requires at this position.
    InsufficientSignatures {
        /// The minimum in force.
        required: u32,
        /// How many distinct keys verifiably signed.
        found: u32,
    },
    /// The envelope carries a signature that does not verify against the
    /// trusted key set in force at this position.
    InvalidSignatures {
        /// The keys whose signatures did not verify.
        failing_key_ids: BTreeSet<KeyId>,
    },
    /// The storage backend failed.
    Storage(E),
}

/// The reason that a reserved namespace refused the value that a write
/// would give it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValueError {
    /// The compaction floor is not a positive integer that fits a `u32`.
    MinKeepMinutes,
    /// The minimum envelope weight is not a non-negative integer that
    /// fits a `u32`.
    MinEnvelopeWeight,
    /// The minimum envelope signature count is not a non-negative integer
    /// that fits a `u32`.
    MinEnvelopeSignatures,
    /// The trusted key set could not be read.
    TrustedKeys(TrustedKeysError),
    /// The set of nodes in the cluster could not be read.
    ClusterNodes(String),
    /// The schema set could not be read.
    Schema(SchemaSetError),
}

impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValueError::MinKeepMinutes => {
                f.write_str("the compaction floor must be a positive whole number of minutes")
            }
            ValueError::MinEnvelopeWeight => {
                f.write_str("the minimum envelope weight must be a non-negative whole number")
            }
            ValueError::MinEnvelopeSignatures => f.write_str(
                "the minimum envelope signature count must be a non-negative whole number",
            ),
            ValueError::TrustedKeys(err) => write!(f, "{err}"),
            ValueError::ClusterNodes(err) => write!(f, "cluster nodes: {err}"),
            ValueError::Schema(err) => write!(f, "{err}"),
        }
    }
}

impl core::error::Error for ValueError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            ValueError::MinKeepMinutes
            | ValueError::MinEnvelopeWeight
            | ValueError::MinEnvelopeSignatures
            | ValueError::ClusterNodes(_) => None,
            ValueError::TrustedKeys(err) => Some(err),
            ValueError::Schema(err) => Some(err),
        }
    }
}

/// The reason that a trusted key set could not be read.
///
/// Validation refuses every variant. Thus, if a ledger read returns one of
/// these errors, the writer of the set did not enforce these rules. The
/// writer was an older or different implementation, or the store is corrupt.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrustedKeysError {
    /// The namespace holds something other than a map of keys.
    NotAMap,
    /// The entry filed under `id` is not a key.
    NotAKey {
        /// The id the entry is filed under.
        id: String,
    },
    /// The key filed under `id` derives to a different id. Thus the
    /// signatures that name the key can never find it.
    IdMismatch {
        /// The id the key is filed under.
        id: String,
        /// The id the key actually derives to.
        derived: KeyId,
    },
}

impl fmt::Display for TrustedKeysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrustedKeysError::NotAMap => {
                f.write_str("the trusted key set must be a map of hex key id to key")
            }
            TrustedKeysError::NotAKey { id } => {
                write!(f, "the entry under {id} is not a key")
            }
            TrustedKeysError::IdMismatch { id, derived } => {
                write!(f, "the key filed under {id} derives to {derived}")
            }
        }
    }
}

impl core::error::Error for TrustedKeysError {}

impl<E> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Wire(_) => f.write_str("could not compute an envelope digest"),
            Error::NotInit => f.write_str("ledger must be opened from an Init envelope"),
            Error::EmptyChain => f.write_str("cannot replay an empty chain"),
            Error::UnknownHead(head) => {
                write!(f, "store holds nothing at {}", head.to_hex().as_ref())
            }
            Error::UnknownParent(prev) => {
                write!(f, "log holds no parent envelope {}", prev.to_hex().as_ref())
            }
            Error::Diverged { from, to } => write!(
                f,
                "{} and {} share no ancestor in the log",
                from.to_hex().as_ref(),
                to.to_hex().as_ref(),
            ),
            Error::Apply(_) => f.write_str("could not apply an envelope"),
            Error::Storage(_) => f.write_str("storage backend failed"),
        }
    }
}

impl<E> fmt::Display for ApplyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApplyError::Wire(_) => f.write_str("could not compute an envelope digest"),
            ApplyError::UnexpectedInit => f.write_str("ledger is already open"),
            ApplyError::ChainMismatch { expected, found } => write!(
                f,
                "envelope chains onto {}, but the head is {}",
                found.to_hex().as_ref(),
                expected.to_hex().as_ref(),
            ),
            ApplyError::UnknownNamespace(key) => write!(f, "no such namespace: {key}"),
            ApplyError::UnknownPath { key, path } => {
                write!(f, "namespace {key} has nothing at {path}")
            }
            ApplyError::PathTypeMismatch { key, path } => {
                write!(f, "namespace {key} cannot be walked to {path}")
            }
            ApplyError::AmendTypeMismatch { key, path } => {
                write!(f, "namespace {key} cannot be amended at {}", Target(path))
            }
            ApplyError::Overflow { key, path } => {
                write!(
                    f,
                    "namespace {key} overflows an integer at {}",
                    Target(path)
                )
            }
            ApplyError::InvalidBounds { key, path } => {
                write!(
                    f,
                    "namespace {key} clamps {} to an inverted range",
                    Target(path)
                )
            }
            ApplyError::InvalidValue { key, reason } => {
                write!(f, "namespace {key} refused the value: {reason}")
            }
            ApplyError::SchemaViolation { key, violation } => {
                write!(f, "namespace {key} breaks its schema: {violation}")
            }
            ApplyError::InsufficientWeight { required, found } => {
                write!(
                    f,
                    "envelope is worth {found}, below the minimum weight of {required}"
                )
            }
            ApplyError::InsufficientSignatures { required, found } => {
                write!(
                    f,
                    "envelope carries {found} verified signatures, below the minimum of {required}"
                )
            }
            ApplyError::InvalidSignatures { failing_key_ids } => {
                write!(
                    f,
                    "envelope carries signatures that do not verify, from {}",
                    failing_key_ids
                        .iter()
                        .map(KeyId::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
            ApplyError::Storage(_) => f.write_str("storage backend failed"),
        }
    }
}

/// Displays the target of an amend: its path, or the root of the namespace.
struct Target<'a>(&'a Option<SubkeyPath>);

impl fmt::Display for Target<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(path) => write!(f, "{path}"),
            None => f.write_str("its root"),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for Error<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Error::Wire(err) => Some(err),
            Error::Apply(err) => Some(err),
            Error::Storage(err) => Some(err),
            Error::NotInit
            | Error::EmptyChain
            | Error::UnknownHead(_)
            | Error::UnknownParent(_)
            | Error::Diverged { .. } => None,
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for ApplyError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            ApplyError::Wire(err) => Some(err),
            ApplyError::InvalidValue { reason, .. } => Some(reason),
            ApplyError::SchemaViolation { violation, .. } => Some(violation),
            ApplyError::Storage(err) => Some(err),
            _ => None,
        }
    }
}

impl<E> From<wire::Error> for Error<E> {
    fn from(err: wire::Error) -> Self {
        Error::Wire(err)
    }
}

impl<E> From<wire::Error> for ApplyError<E> {
    fn from(err: wire::Error) -> Self {
        ApplyError::Wire(err)
    }
}

impl<E> From<ApplyError<E>> for Error<E> {
    fn from(err: ApplyError<E>) -> Self {
        Error::Apply(err)
    }
}
