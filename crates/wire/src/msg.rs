//! Specific message types.
//!
//! The crate root re-exports [`Msg`]. The payload types in [`Msg`] are only
//! in this module. Thus general names such as [`Value`] and [`Namespace`]
//! are qualified where they are used.

use std::collections::BTreeMap;

use cbor2::Cbor;
use nutype::nutype;

use crate::{
    EnvelopeDigest,
    codec::dual_repr,
    keys::Key,
    subkey::{Subkey, SubkeyPath},
};

/// The name of a namespace in the ledger.
#[nutype(
    validate(not_empty),
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        AsRef,
        Display,
        Borrow,
        Serialize,
        Deserialize
    )
)]
pub struct NamespaceKey(String);

/// A specific message in the ledger.
///
/// `dual_repr!` below defines the serde representations: integer tags on
/// the wire, and adjacently tagged full names in JSON.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub enum Msg {
    /// The first message. It sets the initial data and the shared parameters
    /// of the ledger.
    Init(InitMsg),
    /// Sets the whole value of a namespace.
    SetNamespace(SetNamespace),
    /// Sets or clears a single value nested inside a namespace.
    SetNamespaceKey(SetNamespaceKey),
    /// Changes a single value nested inside a namespace, in place.
    AmendNamespaceKey(AmendNamespaceKey),
    /// Deletes an entire namespace.
    DeleteNamespace(DeleteNamespace),
}

dual_repr! {
    Msg {
        Init(InitMsg) = 1 | "init",
        SetNamespace(SetNamespace) = 2 | "set_namespace",
        SetNamespaceKey(SetNamespaceKey) = 3 | "set_namespace_key",
        AmendNamespaceKey(AmendNamespaceKey) = 4 | "amend_namespace_key",
        DeleteNamespace(DeleteNamespace) = 5 | "delete_namespace",
    }
}

impl Msg {
    /// The digest of the previous envelope in the ledger.
    pub fn prev_digest(&self) -> Option<&EnvelopeDigest> {
        match self {
            Msg::Init(_) => None,
            Msg::SetNamespace(s) => Some(&s.prev),
            Msg::SetNamespaceKey(s) => Some(&s.prev),
            Msg::AmendNamespaceKey(a) => Some(&a.prev),
            Msg::DeleteNamespace(d) => Some(&d.prev),
        }
    }

    /// The digest of the previous envelope in the ledger.
    ///
    /// # Panics
    ///
    /// Panics if the message is of variant `Init`.
    pub fn must_prev_digest(&self) -> &EnvelopeDigest {
        match self {
            Msg::Init(_) => panic!("must_prev_digest called on Msg::Init"),
            Msg::SetNamespace(s) => &s.prev,
            Msg::SetNamespaceKey(s) => &s.prev,
            Msg::AmendNamespaceKey(a) => &a.prev,
            Msg::DeleteNamespace(d) => &d.prev,
        }
    }
}

/// The first message in the ledger.
#[derive(Debug, Clone, Cbor, Hash, PartialEq, Eq)]
pub struct InitMsg {
    #[cbor(key = 1)]
    pub state: FullCheckpoint,
}

/// A complete encoding of the data in the ledger.
#[derive(Debug, Default, Clone, Cbor, Hash, PartialEq, Eq)]
pub struct FullCheckpoint {
    #[cbor(key = 1)]
    pub namespaces: BTreeMap<NamespaceKey, Namespace>,
}

/// Sets / overwrites a namespace.
#[derive(Debug, Clone, Cbor, Hash, PartialEq, Eq)]
pub struct SetNamespace {
    #[cbor(key = 1)]
    pub prev: EnvelopeDigest,
    #[cbor(key = 2)]
    pub key: NamespaceKey,
    #[cbor(key = 3)]
    pub namespace: Namespace,
}

/// Sets or clears a single value nested inside a namespace.
///
/// This lets a writer change a large namespace without a new copy of all of it.
#[derive(Debug, Clone, Cbor, Hash, PartialEq, Eq)]
pub struct SetNamespaceKey {
    #[cbor(key = 1)]
    pub prev: EnvelopeDigest,
    #[cbor(key = 2)]
    pub key: NamespaceKey,
    /// The path from the value of the namespace to the value to set.
    #[cbor(key = 3)]
    pub path: SubkeyPath,
    /// The value to write, or `None` to clear the value at the path.
    #[cbor(key = 4)]
    pub value: Option<Value>,
}

/// Changes a single value nested inside a namespace, in place.
///
/// [`SetNamespaceKey`] replaces the value at a path. This message describes a
/// change to the existing value. When the change is small, this uses less
/// space than a set of a whole large value.
#[derive(Debug, Clone, Cbor, Hash, PartialEq, Eq)]
pub struct AmendNamespaceKey {
    #[cbor(key = 1)]
    pub prev: EnvelopeDigest,
    #[cbor(key = 2)]
    pub key: NamespaceKey,
    /// The path from the value of the namespace to the value to change. It
    /// is `None` to change the whole value of the namespace, for a namespace
    /// that is one array or one integer.
    #[cbor(key = 3)]
    pub path: Option<SubkeyPath>,
    #[cbor(key = 4)]
    pub op: AmendOp,
}

/// How an [`AmendNamespaceKey`] changes the value at its path.
///
/// `dual_repr!` below defines the serde representations: integer tags on
/// the wire, and adjacently tagged full names in JSON.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub enum AmendOp {
    /// Appends the entry to the array at the path. If there is no value at
    /// the path, this creates an array with one entry. It does this only for
    /// a new key in an existing map.
    AppendEntry(Value),
    /// Adds a delta to the integer at the path, and clamps the sum to the
    /// bounds that are set. The integer must exist.
    IncrementDecrement(IncrementDecrement),
    /// Removes each entry that the predicate matches from the map or array
    /// at the path. The map or array must exist. The indices of later array
    /// entries decrease. This is idempotent: if no entry matches, nothing is
    /// removed.
    DeleteMatching(Predicate),
}

dual_repr! {
    AmendOp {
        AppendEntry(Value) = 1 | "append_entry",
        IncrementDecrement(IncrementDecrement) = 2 | "increment_decrement",
        DeleteMatching(Predicate) = 3 | "delete_matching",
    }
}

/// The conditions that an entry must meet, all of them, for
/// [`AmendOp::DeleteMatching`] to remove it.
///
/// Never empty. With no condition, all entries match. To empty a container,
/// use [`SetNamespaceKey`], which states the change explicitly.
#[nutype(
    validate(predicate = |matches| !matches.is_empty()),
    derive(Debug, Clone, PartialEq, Eq, Hash, AsRef, Serialize, Deserialize)
)]
pub struct Predicate(Vec<Match>);

impl Predicate {
    /// Whether `entry` meets all conditions.
    pub fn matches(&self, entry: &Value) -> bool {
        self.as_ref().iter().all(|m| m.matches(entry))
    }
}

/// One condition of a [`Predicate`]: the value at `path` inside an entry
/// equals `value`. If the path does not reach a value in the entry, the
/// entry does not match. For example: a leaf where the path expects a map,
/// a missing key, or an index past the end.
#[derive(Debug, Clone, Cbor, Hash, PartialEq, Eq)]
pub struct Match {
    /// The path inside the entry, or `None` for the entry itself.
    #[cbor(key = 1)]
    pub path: Option<SubkeyPath>,
    #[cbor(key = 2)]
    pub value: Value,
}

impl Match {
    /// Matches the entry itself against `value`.
    pub fn entry(value: Value) -> Self {
        Self { path: None, value }
    }

    /// Matches the value at `path` inside the entry against `value`.
    pub fn at(path: SubkeyPath, value: Value) -> Self {
        Self {
            path: Some(path),
            value,
        }
    }

    /// Whether `entry` meets this condition.
    pub fn matches(&self, entry: &Value) -> bool {
        self.path
            .as_ref()
            .map_or(&[][..], |path| path.as_ref())
            .iter()
            .try_fold(entry, |value, segment| match (value, segment) {
                (Value::Map(map), Subkey::Key(key)) => map.get(key),
                (Value::Array(array), Subkey::Index(index)) => array.get(*index as usize),
                _ => None,
            })
            .is_some_and(|found| found == &self.value)
    }
}

/// Adds a delta to an integer, then clamps the sum to `min` and `max`, if
/// they are set. The delta can be negative.
#[derive(Debug, Clone, Cbor, Hash, PartialEq, Eq)]
pub struct IncrementDecrement {
    #[cbor(key = 1)]
    pub delta: i64,
    /// The lower bound of the sum, if set.
    #[cbor(key = 2)]
    pub min: Option<i64>,
    /// The upper bound of the sum, if set.
    #[cbor(key = 3)]
    pub max: Option<i64>,
}

impl IncrementDecrement {
    /// An increment of `delta` with no bounds.
    pub fn new(delta: i64) -> Self {
        Self {
            delta,
            min: None,
            max: None,
        }
    }

    /// Clamps the sum up to `min`.
    pub fn with_min(mut self, min: i64) -> Self {
        self.min = Some(min);
        self
    }

    /// Clamps the sum down to `max`.
    pub fn with_max(mut self, max: i64) -> Self {
        self.max = Some(max);
        self
    }

    /// Returns the new value of `n`: the sum with the delta, clamped to the
    /// bounds that are set. Returns `None` when the sum is outside `i64` and
    /// there is no bound on that side.
    ///
    /// Callers must refuse a `min` above `max`. With such bounds, `max` wins,
    /// deterministically. The function does not panic.
    pub fn apply(&self, n: i64) -> Option<i64> {
        match n.checked_add(self.delta) {
            Some(sum) => {
                let floored = self.min.map_or(sum, |min| sum.max(min));
                Some(self.max.map_or(floored, |max| floored.min(max)))
            }
            // The true sum is outside i64 on the side of the delta. Only a
            // bound on that side can give the clamped result.
            None if self.delta > 0 => self.max,
            None => self.min,
        }
    }
}

/// Deletes a namespace.
#[derive(Debug, Clone, Cbor, Hash, PartialEq, Eq)]
pub struct DeleteNamespace {
    #[cbor(key = 1)]
    pub prev: EnvelopeDigest,
    #[cbor(key = 2)]
    pub key: NamespaceKey,
}

/// A complete representation of the data and configuration of a namespace.
#[derive(Debug, Clone, Cbor, Hash, PartialEq, Eq)]
pub struct Namespace {
    #[cbor(key = 1)]
    pub value: Value,
}

/// A data value.
///
/// `dual_repr!` below defines the serde representations: integer tags on the
/// wire (`{2: 7}`), and adjacently tagged full names in JSON
/// (`{"type": "int", "value": 7}`). `tests/json.rs` pins the JSON form.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub enum Value {
    String(String),
    Int(i64),
    Bool(bool),
    Array(Vec<Value>),
    Map(BTreeMap<String, Value>),
    /// A key in the trusted key set of the ledger. It is a leaf. Subkey
    /// paths do not go inside a key, so a key is replaced as a whole. Its
    /// fields cannot be changed one at a time.
    Key(Key),
}

dual_repr! {
    Value {
        String(String) = 1 | "string",
        Int(i64) = 2 | "int",
        Bool(bool) = 3 | "bool",
        Array(Vec<Value>) = 4 | "array",
        Map(BTreeMap<String, Value>) = 5 | "map",
        Key(Key) = 6 | "key",
    }
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Value::String(text.to_owned())
    }
}

impl From<String> for Value {
    fn from(text: String) -> Self {
        Value::String(text)
    }
}

impl From<i64> for Value {
    fn from(n: i64) -> Self {
        Value::Int(n)
    }
}

impl From<bool> for Value {
    fn from(flag: bool) -> Self {
        Value::Bool(flag)
    }
}

impl From<Key> for Value {
    fn from(key: Key) -> Self {
        Value::Key(key)
    }
}

impl From<Vec<Value>> for Value {
    fn from(items: Vec<Value>) -> Self {
        Value::Array(items)
    }
}

impl From<BTreeMap<String, Value>> for Value {
    fn from(fields: BTreeMap<String, Value>) -> Self {
        Value::Map(fields)
    }
}

/// Collects into an array.
impl<V: Into<Value>> FromIterator<V> for Value {
    fn from_iter<I: IntoIterator<Item = V>>(items: I) -> Self {
        Value::Array(items.into_iter().map(Into::into).collect())
    }
}

/// Collects into a map. A key given twice keeps its last value.
impl<K: Into<String>, V: Into<Value>> FromIterator<(K, V)> for Value {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(entries: I) -> Self {
        Value::Map(
            entries
                .into_iter()
                .map(|(key, value)| (key.into(), value.into()))
                .collect(),
        )
    }
}

/// The field that contains the transport addresses, as an array. It is
/// public, so a writer can change the array one entry at a time and does not
/// have to write the whole address again.
pub const ADDRS: &str = "addrs";

/// The field of an address that contains the endpoint id.
pub const ENDPOINT_ID: &str = "endpoint_id";

#[cfg(feature = "iroh")]
mod addr;
#[cfg(feature = "iroh")]
pub use addr::AddrError;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        keys::{Ed25519PublicKey, PublicKey},
        subkey::Subkey,
        testutil::{assert_wire, unhex},
    };

    fn val(v: &str) -> Value {
        Value::String(v.to_string())
    }

    fn ns(v: &str) -> Namespace {
        Namespace { value: val(v) }
    }

    fn key(k: &str) -> NamespaceKey {
        NamespaceKey::try_new(k).unwrap()
    }

    /// Each variant is a one-pair map, with the integer tag of the variant
    /// as key. Struct fields with integer keys use the same shape: `a1` (map,
    /// 1 pair), the tag (`01`…), then the payload.
    #[test]
    fn value_variants() {
        assert_wire(&Value::String("hi".into()), "a101626869");
        assert_wire(&Value::String(String::new()), "a10160");
        assert_wire(&Value::Int(7), "a10207");
        assert_wire(&Value::Int(-1), "a10220");
        assert_wire(&Value::Int(i64::MAX), "a1021b7fffffffffffffff");
        assert_wire(&Value::Bool(true), "a103f5");
        assert_wire(&Value::Bool(false), "a103f4");
        assert_wire(&Value::Array(vec![]), "a10480");
    }

    /// `a1 06` wraps the key. The key has its own three-pair map: the public
    /// key at `01`, the weight at `02`, and the metadata at `03`. A key is a
    /// value like all other values, so the trusted key set is ordinary
    /// namespace data.
    #[test]
    fn value_holds_a_key() {
        assert_wire(
            &Value::Key(Key::new(
                PublicKey::Ed25519(Ed25519PublicKey::from_bytes([0xab; 32])),
                7,
            )),
            &format!("a106a301a1015820{}020703a0", "ab".repeat(32)),
        );
    }

    #[test]
    fn value_arrays_nest() {
        assert_wire(
            &Value::Array(vec![Value::Bool(true), Value::Int(1)]),
            "a10482a103f5a10201",
        );
        assert_wire(
            &Value::Array(vec![Value::Array(vec![Value::String("x".into())])]),
            "a10481a10481a1016178",
        );
    }

    /// `#[cbor(key = 1)]` on a struct field emits the integer key `01`,
    /// not the field name.
    #[test]
    fn namespace_uses_integer_field_key() {
        assert_wire(&ns("hi"), "a101a101626869");
    }

    #[test]
    fn checkpoint_roundtrips() {
        // a1          map(1)
        //   01 a0     namespaces = {}
        assert_wire(&FullCheckpoint::default(), "a101a0");
        assert_wire(
            &FullCheckpoint {
                namespaces: BTreeMap::from([(key("a"), ns("1"))]),
            },
            "a101a16161a101a1016131",
        );
    }

    /// Map keys must be sorted as RFC 8949 §4.2.1 requires: bytewise over
    /// the *encoded* key. For text strings, this sorts by length first. This
    /// is different from the plain lexicographic order of `BTreeMap`. The map
    /// gives `"aa"` before `"z"`, but the wire format must put `"z"` first.
    #[test]
    fn checkpoint_sorts_keys_canonically() {
        assert_wire(
            &FullCheckpoint {
                namespaces: BTreeMap::from([(key("z"), ns("1")), (key("aa"), ns("2"))]),
            },
            "a101a2617aa101a1016131626161a101a1016132",
        );
    }

    /// Insertion order must not change the wire bytes.
    #[test]
    fn checkpoint_encoding_depends_only_on_content() {
        let forwards = FullCheckpoint {
            namespaces: BTreeMap::from([(key("z"), ns("1")), (key("aa"), ns("2"))]),
        };
        let backwards = FullCheckpoint {
            namespaces: BTreeMap::from([(key("aa"), ns("2")), (key("z"), ns("1"))]),
        };

        assert_eq!(
            crate::encode(&forwards).unwrap(),
            crate::encode(&backwards).unwrap(),
        );
    }

    #[test]
    fn msg_wraps_checkpoint() {
        let msg = Msg::Init(InitMsg {
            state: FullCheckpoint {
                namespaces: BTreeMap::new(),
            },
        });
        assert_wire(&msg, "a101a101a101a0");
    }

    /// `Value::Map` sorts its keys in the same canonical order as a checkpoint.
    #[test]
    fn value_maps_nest() {
        assert_wire(&Value::Map(BTreeMap::new()), "a105a0");
        assert_wire(
            &Value::Map(BTreeMap::from([("a".to_string(), val("1"))])),
            "a105a16161a1016131",
        );
        assert_wire(
            &Value::Map(BTreeMap::from([
                ("z".to_string(), val("1")),
                ("aa".to_string(), val("2")),
            ])),
            "a105a2617aa1016131626161a1016132",
        );
    }

    /// `a3` (map, 3 pairs): the digest as a byte string at `01`, the
    /// namespace name at `02`, and the namespace at `03`.
    #[test]
    fn set_namespace_carries_prev_digest() {
        let msg = Msg::SetNamespace(SetNamespace {
            prev: EnvelopeDigest::from_bytes([0xab; 32]),
            key: key("a"),
            namespace: ns("1"),
        });
        assert_wire(
            &msg,
            &format!("a102a3015820{}026161{}", "ab".repeat(32), "03a101a1016131"),
        );
    }

    /// Only `SetNamespace` has a previous envelope. `Init` starts the ledger
    /// and has no previous envelope.
    #[test]
    fn prev_digest_is_absent_only_for_init() {
        let init = Msg::Init(InitMsg {
            state: FullCheckpoint::default(),
        });
        assert_eq!(init.prev_digest(), None);

        let digest = EnvelopeDigest::from_bytes([0xab; 32]);
        let set = Msg::SetNamespace(SetNamespace {
            prev: digest,
            key: key("a"),
            namespace: ns("1"),
        });
        assert_eq!(set.prev_digest(), Some(&digest));
        assert_eq!(set.must_prev_digest(), &digest);

        let amend = Msg::AmendNamespaceKey(AmendNamespaceKey {
            prev: digest,
            key: key("a"),
            path: Some(path([Subkey::Key("b".into())])),
            op: AmendOp::IncrementDecrement(IncrementDecrement::new(1)),
        });
        assert_eq!(amend.prev_digest(), Some(&digest));
        assert_eq!(amend.must_prev_digest(), &digest);
    }

    fn path(segments: impl IntoIterator<Item = Subkey>) -> SubkeyPath {
        SubkeyPath::try_new(segments.into_iter().collect()).unwrap()
    }

    /// `a4` (map, 4 pairs): prev, namespace key, path, then the value. The
    /// value is `f6` (null) when the message clears and does not set.
    #[test]
    fn set_namespace_key_carries_a_path_and_optional_value() {
        let set = |value| {
            Msg::SetNamespaceKey(SetNamespaceKey {
                prev: EnvelopeDigest::from_bytes([0xab; 32]),
                key: key("a"),
                path: path([Subkey::Key("b".into())]),
                value,
            })
        };

        assert_wire(
            &set(Some(val("1"))),
            &format!(
                "a103a4015820{}0261610381a101616204a1016131",
                "ab".repeat(32)
            ),
        );
        assert_wire(
            &set(None),
            &format!("a103a4015820{}0261610381a101616204f6", "ab".repeat(32)),
        );
    }

    /// The same one-pair integer-tag shape as `Value`. The payload of an
    /// increment is an `a3` (map, 3 pairs) of delta, min and max. The unset
    /// bounds encode as `f6` (null). They are not omitted.
    #[test]
    fn amend_op_variants() {
        assert_wire(&AmendOp::AppendEntry(Value::Int(7)), "a101a10207");
        assert_wire(&AmendOp::AppendEntry(val("1")), "a101a1016131");
        assert_wire(
            &AmendOp::IncrementDecrement(IncrementDecrement::new(0)),
            "a102a3010002f603f6",
        );
        assert_wire(
            &AmendOp::IncrementDecrement(IncrementDecrement::new(-1)),
            "a102a3012002f603f6",
        );
        assert_wire(
            &AmendOp::IncrementDecrement(IncrementDecrement::new(i64::MAX)),
            "a102a3011b7fffffffffffffff02f603f6",
        );
        assert_wire(
            &AmendOp::IncrementDecrement(IncrementDecrement::new(i64::MIN)),
            "a102a3013b7fffffffffffffff02f603f6",
        );
        assert_wire(
            &AmendOp::IncrementDecrement(IncrementDecrement::new(5).with_min(0).with_max(10)),
            "a102a301050200030a",
        );
        assert_wire(
            &AmendOp::IncrementDecrement(IncrementDecrement::new(-2).with_min(-3)),
            "a102a30121022203f6",
        );
        // A predicate is an array of conditions. Each condition is an `a2`
        // of path (`f6` for the entry itself) and value.
        assert_wire(
            &AmendOp::DeleteMatching(predicate([Match::entry(Value::Int(7))])),
            "a10381a201f602a10207",
        );
        assert_wire(
            &AmendOp::DeleteMatching(predicate([
                Match::at(path([Subkey::Key("id".into())]), val("x")),
                Match::at(path([Subkey::Index(0)]), Value::Bool(true)),
            ])),
            "a10382a20181a10162696402a1016178a20181a1020002a103f5",
        );
    }

    fn predicate(matches: impl IntoIterator<Item = Match>) -> Predicate {
        Predicate::try_new(matches.into_iter().collect()).unwrap()
    }

    #[test]
    fn predicate_rejects_empty() {
        assert!(Predicate::try_new(vec![]).is_err());
    }

    /// A condition checks the entry itself, or a path inside it. If the path
    /// does not reach a value in the entry, the entry never matches, for all
    /// values.
    #[test]
    fn match_compares_what_its_path_reaches() {
        let entry = Value::Map(BTreeMap::from([
            ("id".to_string(), val("x")),
            ("tags".to_string(), Value::Array(vec![Value::Int(1)])),
        ]));

        assert!(Match::entry(entry.clone()).matches(&entry));
        assert!(!Match::entry(val("x")).matches(&entry));

        let id = || path([Subkey::Key("id".into())]);
        assert!(Match::at(id(), val("x")).matches(&entry));
        assert!(!Match::at(id(), val("y")).matches(&entry));
        assert!(
            !Match::at(id(), val("x")).matches(&val("x")),
            "a leaf has no fields"
        );
        assert!(!Match::at(path([Subkey::Key("nope".into())]), val("x")).matches(&entry));

        let first_tag = || path([Subkey::Key("tags".into()), Subkey::Index(0)]);
        assert!(Match::at(first_tag(), Value::Int(1)).matches(&entry));
        assert!(
            !Match::at(
                path([Subkey::Key("tags".into()), Subkey::Index(1)]),
                Value::Int(1)
            )
            .matches(&entry)
        );
        assert!(
            !Match::at(path([Subkey::Key("id".into()), Subkey::Index(0)]), val("x"))
                .matches(&entry)
        );

        // All conditions must be true.
        assert!(
            predicate([
                Match::at(id(), val("x")),
                Match::at(first_tag(), Value::Int(1))
            ])
            .matches(&entry)
        );
        assert!(
            !predicate([
                Match::at(id(), val("x")),
                Match::at(first_tag(), Value::Int(2))
            ])
            .matches(&entry)
        );
    }

    #[test]
    fn increment_decrement_adds_then_clamps() {
        // No bounds: plain addition. Overflow on either side gives None.
        assert_eq!(IncrementDecrement::new(3).apply(5), Some(8));
        assert_eq!(IncrementDecrement::new(-10).apply(5), Some(-5));
        assert_eq!(IncrementDecrement::new(i64::MAX).apply(5), None);
        assert_eq!(IncrementDecrement::new(i64::MIN).apply(-5), None);

        // Bounds have an effect only when the sum is past them.
        let clamped = IncrementDecrement::new(7).with_min(0).with_max(10);
        assert_eq!(clamped.apply(1), Some(8));
        assert_eq!(clamped.apply(9), Some(10));
        assert_eq!(IncrementDecrement::new(-9).with_min(0).apply(5), Some(0));
        assert_eq!(IncrementDecrement::new(-9).with_max(10).apply(5), Some(-4));

        // A bound on the overflow side clamps the sum. A bound on the
        // other side does not.
        assert_eq!(
            IncrementDecrement::new(i64::MAX).with_max(10).apply(5),
            Some(10)
        );
        assert_eq!(
            IncrementDecrement::new(i64::MIN).with_min(0).apply(-5),
            Some(0)
        );
        assert_eq!(IncrementDecrement::new(i64::MAX).with_min(0).apply(5), None);
        assert_eq!(
            IncrementDecrement::new(i64::MIN).with_max(10).apply(-5),
            None
        );
    }

    /// `a4` (map, 4 pairs): prev, namespace key, path, then the amend operation.
    #[test]
    fn amend_namespace_key_carries_a_path_and_op() {
        let amend = |path, op| {
            Msg::AmendNamespaceKey(AmendNamespaceKey {
                prev: EnvelopeDigest::from_bytes([0xab; 32]),
                key: key("a"),
                path,
                op,
            })
        };
        let at_b = || Some(path([Subkey::Key("b".into())]));

        assert_wire(
            &amend(at_b(), AmendOp::AppendEntry(val("1"))),
            &format!(
                "a104a4015820{}0261610381a101616204a101a1016131",
                "ab".repeat(32)
            ),
        );
        assert_wire(
            &amend(
                at_b(),
                AmendOp::IncrementDecrement(IncrementDecrement::new(5)),
            ),
            &format!(
                "a104a4015820{}0261610381a101616204a102a3010502f603f6",
                "ab".repeat(32)
            ),
        );
        // No path (the whole value of the namespace) is `f6` (null).
        assert_wire(
            &amend(None, AmendOp::AppendEntry(val("1"))),
            &format!("a104a4015820{}02616103f604a101a1016131", "ab".repeat(32)),
        );
    }

    /// The newtype validates when it decodes, so an empty key never gets
    /// into the state. A peer cannot insert one with CBOR written by hand.
    #[test]
    fn namespace_key_rejects_empty() {
        assert!(NamespaceKey::try_new("").is_err());
        assert!(NamespaceKey::try_new(" ").is_ok()); // validated, not sanitized

        // a3 01 5820… prev, 02 60 (empty text string) key, 03 … namespace
        let empty_key = format!("a102a3015820{}026003a101a1016131", "ab".repeat(32));
        assert!(crate::decode::<Msg>(&unhex(&empty_key)).is_err());

        // The same message with a one-character key (`02 6161`) decodes.
        let one_char = format!("a102a3015820{}02616103a101a1016131", "ab".repeat(32));
        assert!(crate::decode::<Msg>(&unhex(&one_char)).is_ok());
    }

    #[test]
    #[should_panic(expected = "must_prev_digest called on Msg::Init")]
    fn must_prev_digest_panics_on_init() {
        let init = Msg::Init(InitMsg {
            state: FullCheckpoint::default(),
        });
        init.must_prev_digest();
    }
}
