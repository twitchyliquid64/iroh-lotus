//! Schemas. An operator uses a schema to declare the values that the value
//! of a namespace can contain.
//!
//! A schema is a [`Value`]: a map that contains a `type` and the keywords
//! of that type. Thus users write, read and browse a schema as they do all
//! other state. The language is closed and small on purpose. Every node
//! must always judge a value the same way. A less strict feature (a regex
//! engine, a float comparison) can make two builds disagree.
//!
//! | `type`   | keywords                         |
//! |----------|----------------------------------|
//! | `any`    |                                  |
//! | `bool`   |                                  |
//! | `key`    |                                  |
//! | `string` | `min_len`, `max_len`, `enum`     |
//! | `int`    | `min`, `max`, `enum`             |
//! | `array`  | `items`, `min_len`, `max_len`    |
//! | `map`    | `values`, `min_len`, `max_len`   |
//! | `struct` | `fields` (required), `required`  |
//!
//! The length of a string is the number of Unicode scalar values. The
//! default for `items` and `values` is `any`. A `struct` is closed: the
//! schema refuses a field that `fields` does not name.
//!
//! Every type also accepts `description`, a string that tells the purpose
//! of the value. It is for the person who reads the schema. It judges
//! nothing.
//!
//! This crate contains only the language: parsing, checking, and walking a
//! schema. Thus a client can read a schema without the ledger that enforces
//! it, and without the iroh and storage backends that the ledger needs. The
//! crate uses `storage` with no default features, only for its pure value
//! helpers.
//!
//! [`Schema::check`] judges a whole value. [`Schema::check_set`] and
//! [`Schema::check_amend`] judge a nested write from its path, over a
//! [`Standing`] view of the value before the write. [`Schema::kind`],
//! [`Schema::description`] and [`Schema::at`] walk a parsed schema, for
//! code that shows the schema.
//!
//! This crate is consensus-critical. An extension to the language changes
//! the envelopes that nodes accept. This is also true for a keyword that
//! judges nothing: the parser refuses an unknown keyword, so a node that is
//! older than the keyword refuses a schema that uses it.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use wire::{
    msg::{AmendOp, NamespaceKey, Value},
    subkey::{Subkey, SubkeyPath},
};

/// The prefix of the namespaces that the ledger reserves for itself. Their
/// rules are built in, so a schema must not name one of them.
pub const RESERVED_PREFIX: &str = "_lotus_";

/// The reserved namespace that contains the schemas of other namespaces. It
/// is a [`Value::Map`] from the name of a namespace to its [`Schema`],
/// written as a value.
pub const SCHEMA_KEY: &str = "_lotus_schema";

/// The shape that a value must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schema {
    kind: Kind,
    description: Option<String>,
}

/// The type that a [`Schema`] names, with the keywords of that type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// Any value.
    Any,
    /// A boolean.
    Bool,
    /// A trusted key.
    Key,
    /// A string.
    String {
        /// The permitted number of Unicode scalar values.
        len: Bounds<u64>,
        /// The only permitted strings, if `enum` lists them.
        allowed: Option<BTreeSet<String>>,
    },
    /// An integer.
    Int {
        /// The range that the integer must be in.
        range: Bounds<i64>,
        /// The only permitted integers, if `enum` lists them.
        allowed: Option<BTreeSet<i64>>,
    },
    /// An array.
    Array {
        /// The schema of every entry.
        items: Box<Schema>,
        /// The permitted number of entries.
        len: Bounds<u64>,
    },
    /// A map with any keys.
    Map {
        /// The schema of every entry.
        values: Box<Schema>,
        /// The permitted number of entries.
        len: Bounds<u64>,
    },
    /// A map with only declared keys.
    Struct {
        /// The schema of each field, by name.
        fields: BTreeMap<String, Schema>,
        /// The fields that must be present. Each is one of `fields`.
        required: BTreeSet<String>,
    },
}

/// An inclusive range. A side that is not set is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds<T> {
    min: Option<T>,
    max: Option<T>,
}

impl<T: Copy> Bounds<T> {
    /// The minimum permitted value, if there is one.
    pub fn min(&self) -> Option<T> {
        self.min
    }

    /// The maximum permitted value, if there is one.
    pub fn max(&self) -> Option<T> {
        self.max
    }
}

impl<T: Ord + Copy> Bounds<T> {
    fn contains(&self, n: T) -> bool {
        self.min.is_none_or(|min| n >= min) && self.max.is_none_or(|max| n <= max)
    }
}

impl<T: fmt::Display> fmt::Display for Bounds<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.min, &self.max) {
            (Some(min), Some(max)) => write!(f, "{min} to {max}"),
            (Some(min), None) => write!(f, "at least {min}"),
            (None, Some(max)) => write!(f, "at most {max}"),
            (None, None) => f.write_str("anything"),
        }
    }
}

impl Schema {
    /// The type that the schema names, with its keywords.
    pub fn kind(&self) -> &Kind {
        &self.kind
    }

    /// The purpose of the value, as the author of the schema wrote it.
    /// Never judged.
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// The schema that applies to the value at `path`. Returns `None` if
    /// no conforming value can have a value at the path.
    pub fn at(&self, path: &[Subkey]) -> Option<&Schema> {
        path.iter()
            .try_fold(self, |schema, segment| schema.descend(segment))
    }
}

/// The queries that a path-local check can make about the value that a
/// write changes, as it is before the write. The cost of every query is
/// O(the value that the path addresses), never O(namespace).
pub trait Standing {
    type Error;

    /// The number of entries in the array or map at `path`. Returns `None`
    /// if there is no value there, or if the value is a leaf.
    fn len(&self, path: &[Subkey]) -> Result<Option<u64>, Self::Error>;

    /// Whether `path` addresses a value.
    fn contains(&self, path: &[Subkey]) -> Result<bool, Self::Error>;

    /// The value at `path`, materialized.
    fn value(&self, path: &[Subkey]) -> Result<Option<Value>, Self::Error>;
}

/// The result of a check of a write by its path.
#[derive(Debug, PartialEq, Eq)]
pub enum Local {
    /// The verdict that a check of the whole resulting value would give.
    Judged(Result<(), Violation>),
    /// The path is not sufficient to judge the write. Check the whole
    /// value.
    Whole,
}

/// The reason why a local check stopped before `Ok`.
enum Stop<E> {
    Violation(Violation),
    Whole,
    Standing(E),
}

impl<E> From<Violation> for Stop<E> {
    fn from(violation: Violation) -> Self {
        Stop::Violation(violation)
    }
}

fn local<E>(judged: Result<(), Stop<E>>) -> Result<Local, E> {
    match judged {
        Ok(()) => Ok(Local::Judged(Ok(()))),
        Err(Stop::Violation(violation)) => Ok(Local::Judged(Err(violation))),
        Err(Stop::Whole) => Ok(Local::Whole),
        Err(Stop::Standing(err)) => Err(err),
    }
}

/// Local checks: these judge a nested write from its path.
///
/// Local checks are correct only because a governed namespace conforms at
/// every head. The data that the write does not change already satisfies
/// the schema. Thus a violation can occur only in the data that the write
/// changes:
///  - the value that the write puts at the path,
///  - the container whose entries the write adds or removes.
///
/// Each check reports exactly what [`Schema::check`] would report on the
/// whole result. If the current value does not have the shape that the
/// schema requires, that guarantee is not true, and the check returns
/// [`Local::Whole`].
impl Schema {
    /// Judges a set (`Some`) or a clear (`None`) of the value at `path`.
    /// The write is pre-validated, as a
    /// [`NamespaceOp::SetAt`](storage::NamespaceOp::SetAt) is.
    pub fn check_set<T: Standing>(
        &self,
        path: &SubkeyPath,
        value: Option<&Value>,
        standing: &T,
    ) -> Result<Local, T::Error> {
        local(self.set_at(path.as_ref(), value, standing))
    }

    /// Judges an amend by `op` of the value at `path`, or of the whole
    /// value if `path` is `None`. The write is pre-validated, as a
    /// [`NamespaceOp::AmendAt`](storage::NamespaceOp::AmendAt) is.
    pub fn check_amend<T: Standing>(
        &self,
        path: Option<&SubkeyPath>,
        op: &AmendOp,
        standing: &T,
    ) -> Result<Local, T::Error> {
        let path = path.map_or(&[][..], |path| path.as_ref());
        local(self.amend_at(path, op, standing))
    }
}

/// The schema of every step below an `any`.
static ANY: Schema = Schema {
    kind: Kind::Any,
    description: None,
};

impl Schema {
    /// The schema one step down, if the step fits this schema.
    fn descend(&self, segment: &Subkey) -> Option<&Schema> {
        match (&self.kind, segment) {
            (Kind::Any, _) => Some(&ANY),
            (Kind::Struct { fields, .. }, Subkey::Key(name)) => fields.get(name),
            (Kind::Map { values, .. }, Subkey::Key(_)) => Some(values),
            (Kind::Array { items, .. }, Subkey::Index(_)) => Some(items),
            _ => None,
        }
    }

    /// The schema at `path`.
    fn locate<E>(&self, path: &[Subkey]) -> Result<&Schema, Stop<E>> {
        self.at(path).ok_or(Stop::Whole)
    }

    fn set_at<T: Standing>(
        &self,
        path: &[Subkey],
        value: Option<&Value>,
        standing: &T,
    ) -> Result<(), Stop<T::Error>> {
        let (last, parents) = path.split_last().ok_or(Stop::Whole)?;
        let len = || {
            standing
                .len(parents)
                .map_err(Stop::Standing)?
                .ok_or(Stop::Whole)
        };
        // Report a fault of the container at the container. Report a fault
        // of the value at the path where it is written.
        let at_container = |kind: ViolationKind| Stop::from(Violation::from(kind).within(parents));
        let judge = |node: &Schema, value: &Value| {
            node.check(value)
                .map_err(|violation| Stop::from(violation.within(path)))
        };

        match (&self.locate(parents)?.kind, last, value) {
            (Kind::Any, _, _) => Ok(()),
            (Kind::Struct { fields, .. }, Subkey::Key(name), Some(value)) => {
                let field = fields
                    .get(name)
                    .ok_or_else(|| at_container(ViolationKind::UnknownField(name.clone())))?;
                judge(field, value)
            }
            (Kind::Struct { required, .. }, Subkey::Key(name), None) => {
                if required.contains(name) {
                    return Err(at_container(ViolationKind::MissingField(name.clone())));
                }
                Ok(())
            }
            (
                Kind::Map {
                    values,
                    len: bounds,
                },
                Subkey::Key(_),
                Some(value),
            ) => {
                // Only a new key makes the map larger, and only a maximum
                // can fail. If not both, do not read.
                if bounds.max.is_some() && !standing.contains(path).map_err(Stop::Standing)? {
                    let grown = len()?.checked_add(1).ok_or(Stop::Whole)?;
                    check_len(bounds, grown).map_err(|v| v.within(parents))?;
                }
                judge(values, value)
            }
            (Kind::Array { items, .. }, Subkey::Index(_), Some(value)) => judge(items, value),
            (Kind::Map { len: bounds, .. }, Subkey::Key(_), None)
            | (Kind::Array { len: bounds, .. }, Subkey::Index(_), None) => {
                if bounds.min.is_some_and(|min| min > 0) {
                    let shrunk = len()?.checked_sub(1).ok_or(Stop::Whole)?;
                    check_len(bounds, shrunk).map_err(|v| v.within(parents))?;
                }
                Ok(())
            }
            _ => Err(Stop::Whole),
        }
    }

    fn amend_at<T: Standing>(
        &self,
        path: &[Subkey],
        op: &AmendOp,
        standing: &T,
    ) -> Result<(), Stop<T::Error>> {
        match op {
            AmendOp::AppendEntry(entry) => {
                let Some(len) = standing.len(path).map_err(Stop::Standing)? else {
                    // No value: the append creates a one-entry array at a
                    // new key. This is the same as a set.
                    let created = Value::Array(vec![entry.clone()]);
                    return self.set_at(path, Some(&created), standing);
                };
                match &self.locate(path)?.kind {
                    Kind::Any => Ok(()),
                    Kind::Array { items, len: bounds } => {
                        let grown = len.checked_add(1).ok_or(Stop::Whole)?;
                        check_len(bounds, grown).map_err(|v| v.within(path))?;
                        let index = u32::try_from(len).map_err(|_| Stop::Whole)?;
                        items.check(entry).map_err(|violation| {
                            Stop::from(violation.under(Subkey::Index(index)).within(path))
                        })
                    }
                    _ => Err(Stop::Whole),
                }
            }
            AmendOp::IncrementDecrement(increment) => {
                let node = self.locate(path)?;
                if node.kind == Kind::Any {
                    return Ok(());
                }
                let Some(Value::Int(n)) = standing.value(path).map_err(Stop::Standing)? else {
                    return Err(Stop::Whole);
                };
                let sum = increment.apply(n).ok_or(Stop::Whole)?;
                node.check(&Value::Int(sum))
                    .map_err(|violation| Stop::from(violation.within(path)))
            }
            AmendOp::DeleteMatching(_) => {
                let node = self.locate(path)?;
                // Removal of entries can only break a lower limit: a
                // minimum length, or the required fields of a struct. If
                // there is no lower limit, do not read.
                let has_floor = match &node.kind {
                    Kind::Any => false,
                    Kind::Array { len, .. } | Kind::Map { len, .. } => {
                        len.min.is_some_and(|min| min > 0)
                    }
                    Kind::Struct { required, .. } => !required.is_empty(),
                    _ => return Err(Stop::Whole),
                };
                if !has_floor {
                    return Ok(());
                }
                // Only the entries tell which entries match. Thus read the
                // container, but not the namespace around it.
                let mut container = standing
                    .value(path)
                    .map_err(Stop::Standing)?
                    .ok_or(Stop::Whole)?;
                storage::value::amend_at(&mut container, None, op.clone());
                node.check(&container)
                    .map_err(|violation| Stop::from(violation.within(path)))
            }
        }
    }
}

type Keywords = BTreeMap<String, Value>;

/// The keywords that every type accepts.
const COMMON: [&str; 2] = ["type", "description"];

impl Schema {
    /// Parses a schema from its value.
    ///
    /// The parse is strict: an unknown type or keyword is an error. The
    /// parser never ignores it. If one node enforced a keyword and a
    /// different node ignored it, the two nodes would accept different
    /// envelopes.
    pub fn parse(value: &Value) -> Result<Self, SchemaError> {
        let Value::Map(keywords) = value else {
            return Err(SchemaErrorKind::NotAMap.into());
        };
        let kind = match keywords.get("type") {
            Some(Value::String(kind)) => kind.as_str(),
            Some(_) => return Err(SchemaErrorKind::BadKeyword("type").into()),
            None => return Err(SchemaErrorKind::MissingKeyword("type").into()),
        };
        let description = match keywords.get("description") {
            None => None,
            Some(Value::String(text)) => Some(text.clone()),
            Some(_) => return Err(SchemaErrorKind::BadKeyword("description").into()),
        };
        let only = |allowed: &[&str]| {
            keywords
                .keys()
                .find(|keyword| {
                    !COMMON.contains(&keyword.as_str()) && !allowed.contains(&keyword.as_str())
                })
                .map_or(Ok(()), |keyword| {
                    Err(SchemaError::from(SchemaErrorKind::UnknownKeyword(
                        keyword.clone(),
                    )))
                })
        };

        let kind = match kind {
            "any" => only(&[]).map(|()| Kind::Any),
            "bool" => only(&[]).map(|()| Kind::Bool),
            "key" => only(&[]).map(|()| Kind::Key),
            "string" => {
                only(&["min_len", "max_len", "enum"])?;
                Ok(Kind::String {
                    len: len_bounds(keywords)?,
                    allowed: allowed(keywords, |entry| match entry {
                        Value::String(s) => Some(s.clone()),
                        _ => None,
                    })?,
                })
            }
            "int" => {
                only(&["min", "max", "enum"])?;
                Ok(Kind::Int {
                    range: bounds(int(keywords, "min")?, int(keywords, "max")?)?,
                    allowed: allowed(keywords, |entry| match entry {
                        Value::Int(n) => Some(*n),
                        _ => None,
                    })?,
                })
            }
            "array" => {
                only(&["items", "min_len", "max_len"])?;
                Ok(Kind::Array {
                    items: Box::new(nested(keywords, "items")?),
                    len: len_bounds(keywords)?,
                })
            }
            "map" => {
                only(&["values", "min_len", "max_len"])?;
                Ok(Kind::Map {
                    values: Box::new(nested(keywords, "values")?),
                    len: len_bounds(keywords)?,
                })
            }
            "struct" => {
                only(&["fields", "required"])?;
                let fields = match keywords.get("fields") {
                    Some(Value::Map(fields)) => fields
                        .iter()
                        .map(|(name, schema)| {
                            Schema::parse(schema)
                                .map(|node| (name.clone(), node))
                                .map_err(|err| err.under(name).under("fields"))
                        })
                        .collect::<Result<BTreeMap<_, _>, _>>()?,
                    Some(_) => return Err(SchemaErrorKind::BadKeyword("fields").into()),
                    None => return Err(SchemaErrorKind::MissingKeyword("fields").into()),
                };
                let required = match keywords.get("required") {
                    None => BTreeSet::new(),
                    Some(Value::Array(names)) => names
                        .iter()
                        .map(|name| match name {
                            Value::String(name) if fields.contains_key(name) => Ok(name.clone()),
                            Value::String(name) => {
                                Err(SchemaErrorKind::UnknownRequired(name.clone()).into())
                            }
                            _ => Err(SchemaErrorKind::BadKeyword("required").into()),
                        })
                        .collect::<Result<_, SchemaError>>()?,
                    Some(_) => return Err(SchemaErrorKind::BadKeyword("required").into()),
                };
                Ok(Kind::Struct { fields, required })
            }
            other => Err(SchemaErrorKind::UnknownType(other.to_string()).into()),
        }?;
        Ok(Schema { kind, description })
    }

    /// Checks `value` against the schema and reports the first violation.
    pub fn check(&self, value: &Value) -> Result<(), Violation> {
        let wrong = |expected| {
            Err(Violation::from(ViolationKind::WrongType {
                expected,
                found: type_name(value),
            }))
        };
        match (&self.kind, value) {
            (Kind::Any, _) | (Kind::Bool, Value::Bool(_)) | (Kind::Key, Value::Key(_)) => Ok(()),
            (Kind::String { len, allowed }, Value::String(s)) => {
                // Count scalar values, not bytes or graphemes. Only this
                // count needs no Unicode tables, so a dependency update
                // cannot change it.
                check_len(len, len_of(s.chars().count()))?;
                check_allowed(allowed, s)
            }
            (Kind::Int { range, allowed }, Value::Int(n)) => {
                if !range.contains(*n) {
                    return Err(ViolationKind::OutOfRange {
                        value: *n,
                        range: *range,
                    }
                    .into());
                }
                check_allowed(allowed, n)
            }
            (Kind::Array { items, len }, Value::Array(entries)) => {
                check_len(len, len_of(entries.len()))?;
                entries.iter().zip(0u32..).try_for_each(|(entry, index)| {
                    items
                        .check(entry)
                        .map_err(|violation| violation.under(Subkey::Index(index)))
                })
            }
            (Kind::Map { values, len }, Value::Map(entries)) => {
                check_len(len, len_of(entries.len()))?;
                entries.iter().try_for_each(|(key, entry)| {
                    values
                        .check(entry)
                        .map_err(|violation| violation.under(Subkey::Key(key.clone())))
                })
            }
            (Kind::Struct { fields, required }, Value::Map(entries)) => {
                if let Some(missing) = required.iter().find(|name| !entries.contains_key(*name)) {
                    return Err(ViolationKind::MissingField(missing.clone()).into());
                }
                entries.iter().try_for_each(|(name, entry)| {
                    fields
                        .get(name)
                        .ok_or_else(|| Violation::from(ViolationKind::UnknownField(name.clone())))?
                        .check(entry)
                        .map_err(|violation| violation.under(Subkey::Key(name.clone())))
                })
            }
            (Kind::Bool, _) => wrong("bool"),
            (Kind::Key, _) => wrong("key"),
            (Kind::String { .. }, _) => wrong("string"),
            (Kind::Int { .. }, _) => wrong("int"),
            (Kind::Array { .. }, _) => wrong("array"),
            (Kind::Map { .. } | Kind::Struct { .. }, _) => wrong("map"),
        }
    }
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::String(_) => "string",
        Value::Int(_) => "int",
        Value::Bool(_) => "bool",
        Value::Array(_) => "array",
        Value::Map(_) => "map",
        Value::Key(_) => "key",
    }
}

/// The length of a container, as the schema counts it.
fn len_of(len: usize) -> u64 {
    // A length larger than u64 cannot exist. Saturation makes the cast
    // total.
    u64::try_from(len).unwrap_or(u64::MAX)
}

fn check_len(bounds: &Bounds<u64>, len: u64) -> Result<(), Violation> {
    bounds.contains(len).then_some(()).ok_or_else(|| {
        ViolationKind::BadLength {
            len,
            len_range: *bounds,
        }
        .into()
    })
}

fn check_allowed<T: Ord>(allowed: &Option<BTreeSet<T>>, value: &T) -> Result<(), Violation> {
    allowed
        .as_ref()
        .is_none_or(|allowed| allowed.contains(value))
        .then_some(())
        .ok_or_else(|| ViolationKind::NotAllowed.into())
}

fn int(keywords: &Keywords, name: &'static str) -> Result<Option<i64>, SchemaError> {
    match keywords.get(name) {
        None => Ok(None),
        Some(Value::Int(n)) => Ok(Some(*n)),
        Some(_) => Err(SchemaErrorKind::BadKeyword(name).into()),
    }
}

fn len(keywords: &Keywords, name: &'static str) -> Result<Option<u64>, SchemaError> {
    int(keywords, name)?
        .map(|n| u64::try_from(n).map_err(|_| SchemaErrorKind::BadKeyword(name).into()))
        .transpose()
}

fn bounds<T: Ord>(min: Option<T>, max: Option<T>) -> Result<Bounds<T>, SchemaError> {
    match (&min, &max) {
        (Some(min), Some(max)) if min > max => Err(SchemaErrorKind::InvertedBounds.into()),
        _ => Ok(Bounds { min, max }),
    }
}

fn len_bounds(keywords: &Keywords) -> Result<Bounds<u64>, SchemaError> {
    bounds(len(keywords, "min_len")?, len(keywords, "max_len")?)
}

/// Reads `enum`: a non-empty array of leaves of one kind.
fn allowed<T: Ord>(
    keywords: &Keywords,
    leaf: impl Fn(&Value) -> Option<T>,
) -> Result<Option<BTreeSet<T>>, SchemaError> {
    let bad = || SchemaError::from(SchemaErrorKind::BadKeyword("enum"));
    match keywords.get("enum") {
        None => Ok(None),
        Some(Value::Array(entries)) if !entries.is_empty() => entries
            .iter()
            .map(|entry| leaf(entry).ok_or_else(bad))
            .collect::<Result<_, _>>()
            .map(Some),
        Some(_) => Err(bad()),
    }
}

fn nested(keywords: &Keywords, name: &'static str) -> Result<Schema, SchemaError> {
    keywords.get(name).map_or(Ok(ANY.clone()), |schema| {
        Schema::parse(schema).map_err(|err| err.under(name))
    })
}

/// Parses the value of the schema namespace: a map from the name of a
/// namespace to the schema that its value must satisfy.
pub fn parse_set(value: &Value) -> Result<BTreeMap<NamespaceKey, Schema>, SchemaSetError> {
    let Value::Map(entries) = value else {
        return Err(SchemaSetError::NotAMap);
    };
    entries
        .iter()
        .map(|(namespace, schema)| {
            if namespace.starts_with(RESERVED_PREFIX) {
                return Err(SchemaSetError::Reserved(namespace.clone()));
            }
            let key = NamespaceKey::try_new(namespace.as_str())
                .map_err(|_| SchemaSetError::BadName(namespace.clone()))?;
            Schema::parse(schema)
                .map(|schema| (key, schema))
                .map_err(|error| SchemaSetError::Invalid {
                    namespace: namespace.clone(),
                    error,
                })
        })
        .collect()
}

/// The reason why the schema namespace refused the value that a write
/// would put in it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SchemaSetError {
    /// The namespace contains a value that is not a map of schemas.
    NotAMap,
    /// An entry has a name that is not a valid namespace name.
    BadName(String),
    /// An entry names a namespace that the ledger reserves for itself.
    Reserved(String),
    /// The entry for `namespace` is not a schema.
    Invalid {
        /// The name of the entry.
        namespace: String,
        /// What is wrong with it.
        error: SchemaError,
    },
}

impl fmt::Display for SchemaSetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SchemaSetError::NotAMap => {
                f.write_str("the schema set must be a map of namespace name to schema")
            }
            SchemaSetError::BadName(name) => write!(f, "{name:?} cannot name a namespace"),
            SchemaSetError::Reserved(name) => {
                write!(f, "{name} is reserved and cannot be given a schema")
            }
            SchemaSetError::Invalid { namespace, error } => {
                write!(f, "the schema for {namespace} is invalid: {error}")
            }
        }
    }
}

impl core::error::Error for SchemaSetError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            SchemaSetError::Invalid { error, .. } => Some(error),
            SchemaSetError::NotAMap | SchemaSetError::BadName(_) | SchemaSetError::Reserved(_) => {
                None
            }
        }
    }
}

/// The reason why a value is not a schema, and the location of the fault
/// in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaError {
    path: Vec<Subkey>,
    kind: SchemaErrorKind,
}

impl SchemaError {
    /// The path from the root of the schema to the faulty part. It is
    /// empty if the fault is at the root.
    pub fn path(&self) -> &[Subkey] {
        &self.path
    }

    /// The fault at the path.
    pub fn kind(&self) -> &SchemaErrorKind {
        &self.kind
    }

    fn under(mut self, segment: &str) -> Self {
        self.path.insert(0, Subkey::Key(segment.to_string()));
        self
    }
}

impl From<SchemaErrorKind> for SchemaError {
    fn from(kind: SchemaErrorKind) -> Self {
        Self {
            path: Vec::new(),
            kind,
        }
    }
}

/// The fault in one part of a schema.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SchemaErrorKind {
    /// A schema must be a map.
    NotAMap,
    /// A keyword that the type requires is absent.
    MissingKeyword(&'static str),
    /// A keyword contains a value that is not permitted.
    BadKeyword(&'static str),
    /// The type has no such keyword.
    UnknownKeyword(String),
    /// There is no such type.
    UnknownType(String),
    /// A minimum is larger than its maximum.
    InvertedBounds,
    /// A struct requires a field it does not declare.
    UnknownRequired(String),
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            SchemaErrorKind::NotAMap => f.write_str("a schema must be a map"),
            SchemaErrorKind::MissingKeyword(keyword) => write!(f, "`{keyword}` is missing"),
            SchemaErrorKind::BadKeyword(keyword) => write!(f, "`{keyword}` holds a bad value"),
            SchemaErrorKind::UnknownKeyword(keyword) => write!(f, "unknown keyword `{keyword}`"),
            SchemaErrorKind::UnknownType(kind) => write!(f, "unknown type `{kind}`"),
            SchemaErrorKind::InvertedBounds => f.write_str("the minimum exceeds the maximum"),
            SchemaErrorKind::UnknownRequired(field) => {
                write!(f, "required field `{field}` is not declared in `fields`")
            }
        }?;
        write!(f, "{}", At(&self.path))
    }
}

impl core::error::Error for SchemaError {}

/// The location and type of a schema violation in a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    path: Vec<Subkey>,
    kind: ViolationKind,
}

impl Violation {
    /// The path from the value of the namespace to the part that violates
    /// the schema. It is empty if that part is the value itself.
    pub fn path(&self) -> &[Subkey] {
        &self.path
    }

    /// How the value at the path violates the schema.
    pub fn kind(&self) -> &ViolationKind {
        &self.kind
    }

    fn under(mut self, segment: Subkey) -> Self {
        self.path.insert(0, segment);
        self
    }

    /// Changes the path of a violation found under `prefix` to the path
    /// from the root.
    fn within(mut self, prefix: &[Subkey]) -> Self {
        self.path.splice(0..0, prefix.iter().cloned());
        self
    }
}

impl From<ViolationKind> for Violation {
    fn from(kind: ViolationKind) -> Self {
        Self {
            path: Vec::new(),
            kind,
        }
    }
}

/// How a value violates its schema.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ViolationKind {
    /// The type of the value is not the type that the schema names.
    WrongType {
        /// The type that the schema names.
        expected: &'static str,
        /// The type of the value.
        found: &'static str,
    },
    /// An integer is outside its range.
    OutOfRange {
        /// The integer.
        value: i64,
        /// The range that the integer must be in.
        range: Bounds<i64>,
    },
    /// A string, array or map is too short or too long.
    BadLength {
        /// The actual length.
        len: u64,
        /// The permitted lengths.
        len_range: Bounds<u64>,
    },
    /// `enum` does not list the value.
    NotAllowed,
    /// A required field is missing from a struct.
    MissingField(String),
    /// A struct contains a field that it does not declare.
    UnknownField(String),
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ViolationKind::WrongType { expected, found } => {
                write!(f, "expected {expected}, found {found}")
            }
            ViolationKind::OutOfRange { value, range } => {
                write!(f, "{value} is out of range, must be {range}")
            }
            ViolationKind::BadLength { len, len_range } => {
                write!(f, "length {len} is out of range, must be {len_range}")
            }
            ViolationKind::NotAllowed => f.write_str("not one of the allowed values"),
            ViolationKind::MissingField(field) => write!(f, "required field `{field}` is missing"),
            ViolationKind::UnknownField(field) => write!(f, "unknown field `{field}`"),
        }?;
        write!(f, "{}", At(&self.path))
    }
}

impl core::error::Error for Violation {}

/// Displays the location of a fault: ` at <path>`, or nothing at the root.
struct At<'a>(&'a [Subkey]);

impl fmt::Display for At<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        SubkeyPath::try_new(self.0.to_vec()).map_or(Ok(()), |path| write!(f, " at {path}"))
    }
}

#[cfg(test)]
mod tests {
    use core::{cell::RefCell, convert::Infallible};

    use wire::{
        keys::{Ed25519PublicKey, Key, PublicKey},
        msg::{IncrementDecrement, Match, Predicate},
    };

    use super::*;

    fn map(entries: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
        entries.into_iter().collect()
    }

    fn of(kind: &str) -> Value {
        map([("type", kind.into())])
    }

    fn strings(entries: impl IntoIterator<Item = &'static str>) -> Value {
        entries.into_iter().collect()
    }

    /// `{servers: [{host: string(1..), port?: int(1..=65535)}] (..=2)}`.
    fn servers() -> Schema {
        let server = map([
            ("type", "struct".into()),
            ("required", strings(["host"])),
            (
                "fields",
                map([
                    (
                        "host",
                        map([("type", "string".into()), ("min_len", 1.into())]),
                    ),
                    (
                        "port",
                        map([
                            ("type", "int".into()),
                            ("min", 1.into()),
                            ("max", 65535.into()),
                        ]),
                    ),
                ]),
            ),
        ]);
        Schema::parse(&map([
            ("type", "struct".into()),
            ("required", strings(["servers"])),
            (
                "fields",
                map([(
                    "servers",
                    map([
                        ("type", "array".into()),
                        ("max_len", 2.into()),
                        ("items", server),
                    ]),
                )]),
            ),
        ]))
        .unwrap()
    }

    fn server(host: &str, port: i64) -> Value {
        map([("host", host.into()), ("port", port.into())])
    }

    fn config(servers: impl IntoIterator<Item = Value>) -> Value {
        map([("servers", servers.into_iter().collect())])
    }

    fn violation(schema: &Schema, value: &Value) -> String {
        schema.check(value).unwrap_err().to_string()
    }

    fn parse_error(value: &Value) -> String {
        Schema::parse(value).unwrap_err().to_string()
    }

    #[test]
    fn a_conforming_value_passes() {
        let value = config([server("a", 80), map([("host", "b".into())])]);
        assert_eq!(servers().check(&value), Ok(()));
    }

    #[test]
    fn a_violation_names_where_it_lies() {
        assert_eq!(
            violation(&servers(), &config([server("a", 80), server("b", 70000)])),
            "70000 is out of range, must be 1 to 65535 at servers[1].port"
        );
    }

    #[test]
    fn a_wrong_type_is_refused() {
        assert_eq!(
            violation(&servers(), &map([("servers", "none".into())])),
            "expected array, found string at servers"
        );
    }

    #[test]
    fn a_struct_requires_its_required_fields() {
        assert_eq!(
            violation(&servers(), &config([map([("port", 80.into())])])),
            "required field `host` is missing at servers[0]"
        );
    }

    #[test]
    fn a_struct_refuses_undeclared_fields() {
        assert_eq!(
            violation(
                &servers(),
                &map([("servers", Value::Array(Vec::new())), ("extra", 1.into())])
            ),
            "unknown field `extra`"
        );
    }

    #[test]
    fn lengths_are_bounded() {
        let three = config([server("a", 1), server("b", 2), server("c", 3)]);
        assert_eq!(
            violation(&servers(), &three),
            "length 3 is out of range, must be at most 2 at servers"
        );
        assert_eq!(
            violation(&servers(), &config([server("", 1)])),
            "length 0 is out of range, must be at least 1 at servers[0].host"
        );
    }

    #[test]
    fn a_string_length_counts_scalar_values() {
        let schema =
            Schema::parse(&map([("type", "string".into()), ("max_len", 2.into())])).unwrap();
        assert_eq!(schema.check(&"éé".into()), Ok(()));
        assert!(schema.check(&"ééé".into()).is_err());
    }

    #[test]
    fn an_enum_admits_only_what_it_lists() {
        let schema = Schema::parse(&map([
            ("type", "string".into()),
            ("enum", strings(["blue", "green"])),
        ]))
        .unwrap();
        assert_eq!(schema.check(&"green".into()), Ok(()));
        assert_eq!(
            violation(&schema, &"red".into()),
            "not one of the allowed values"
        );
    }

    #[test]
    fn a_map_judges_every_entry() {
        let schema = Schema::parse(&map([("type", "map".into()), ("values", of("bool"))])).unwrap();
        assert_eq!(schema.check(&map([("a", true.into())])), Ok(()));
        assert_eq!(
            violation(&schema, &map([("a", true.into()), ("b", 1.into())])),
            "expected bool, found int at b"
        );
    }

    #[test]
    fn any_admits_everything() {
        let schema = Schema::parse(&of("any")).unwrap();
        assert_eq!(schema.check(&config([])), Ok(()));
    }

    #[test]
    fn an_unknown_keyword_is_refused() {
        assert_eq!(
            parse_error(&map([("type", "int".into()), ("pattern", "x".into())])),
            "unknown keyword `pattern`"
        );
        // A keyword of a different type is unknown, as a keyword of no type is.
        assert_eq!(
            parse_error(&map([("type", "bool".into()), ("min", 1.into())])),
            "unknown keyword `min`"
        );
    }

    #[test]
    fn an_unknown_type_is_refused() {
        assert_eq!(parse_error(&of("float")), "unknown type `float`");
    }

    #[test]
    fn a_schema_error_names_where_it_lies() {
        let schema = map([
            ("type", "struct".into()),
            (
                "fields",
                map([(
                    "tags",
                    map([("type", "array".into()), ("items", of("uuid"))]),
                )]),
            ),
        ]);
        assert_eq!(
            parse_error(&schema),
            "unknown type `uuid` at fields.tags.items"
        );
    }

    #[test]
    fn malformed_schemas_are_refused() {
        assert_eq!(parse_error(&"int".into()), "a schema must be a map");
        assert_eq!(parse_error(&map([])), "`type` is missing");
        assert_eq!(parse_error(&of("struct")), "`fields` is missing");
        assert_eq!(
            parse_error(&map([
                ("type", "int".into()),
                ("min", 2.into()),
                ("max", 1.into())
            ])),
            "the minimum exceeds the maximum"
        );
        assert_eq!(
            parse_error(&map([("type", "string".into()), ("min_len", (-1).into())])),
            "`min_len` holds a bad value"
        );
        assert_eq!(
            parse_error(&map([("type", "int".into()), ("enum", strings(["a"]))])),
            "`enum` holds a bad value"
        );
        assert_eq!(
            parse_error(&map([("type", "int".into()), ("enum", strings([]))])),
            "`enum` holds a bad value"
        );
        assert_eq!(
            parse_error(&map([
                ("type", "struct".into()),
                ("fields", map([])),
                ("required", strings(["ghost"])),
            ])),
            "required field `ghost` is not declared in `fields`"
        );
    }

    #[test]
    fn a_schema_set_refuses_reserved_and_unnameable_namespaces() {
        assert_eq!(parse_set(&"x".into()), Err(SchemaSetError::NotAMap));
        assert_eq!(
            parse_set(&map([("_lotus_nodes", of("any"))])),
            Err(SchemaSetError::Reserved("_lotus_nodes".to_string()))
        );
        assert_eq!(
            parse_set(&map([("", of("any"))])),
            Err(SchemaSetError::BadName(String::new()))
        );
        assert!(matches!(
            parse_set(&map([("app", of("float"))])),
            Err(SchemaSetError::Invalid { namespace, .. }) if namespace == "app"
        ));
    }

    fn schema(keywords: impl IntoIterator<Item = (&'static str, Value)>) -> Schema {
        Schema::parse(&map(keywords)).unwrap()
    }

    fn kind_of_error(keywords: impl IntoIterator<Item = (&'static str, Value)>) -> SchemaErrorKind {
        Schema::parse(&map(keywords)).unwrap_err().kind
    }

    fn a_key() -> Value {
        Value::Key(Key::new(
            PublicKey::Ed25519(Ed25519PublicKey::from_bytes([7; 32])),
            1,
        ))
    }

    /// One value of every kind that a ledger can contain, by the name of
    /// its type.
    fn one_of_each() -> [(&'static str, Value); 6] {
        [
            ("string", "s".into()),
            ("int", 1.into()),
            ("bool", true.into()),
            ("array", Value::Array(Vec::new())),
            ("map", map([])),
            ("key", a_key()),
        ]
    }

    /// Every type in its minimal form, with the kind of value that it
    /// accepts.
    fn every_type() -> [(Schema, &'static str); 7] {
        [
            (schema([("type", "string".into())]), "string"),
            (schema([("type", "int".into())]), "int"),
            (schema([("type", "bool".into())]), "bool"),
            (schema([("type", "key".into())]), "key"),
            (schema([("type", "array".into())]), "array"),
            (schema([("type", "map".into())]), "map"),
            (
                schema([("type", "struct".into()), ("fields", map([]))]),
                "map",
            ),
        ]
    }

    #[test]
    fn every_type_admits_only_its_own_kind_of_value() {
        for (schema, admits) in every_type() {
            for (kind, value) in one_of_each() {
                let expected = if kind == admits {
                    Ok(())
                } else {
                    Err(Violation::from(ViolationKind::WrongType {
                        expected: admits,
                        found: kind,
                    }))
                };
                assert_eq!(schema.check(&value), expected, "{schema:?} on a {kind}");
            }
        }
    }

    #[test]
    fn any_admits_every_kind_of_value() {
        let any = schema([("type", "any".into())]);
        for (kind, value) in one_of_each() {
            assert_eq!(any.check(&value), Ok(()), "{kind}");
        }
    }

    /// A keyword has a meaning under one type only. Under a different
    /// type, it is unknown, as a misspelled keyword is. Its value is not
    /// important.
    #[test]
    fn every_type_refuses_the_keywords_of_the_others() {
        const KEYWORDS: [&str; 9] = [
            "min", "max", "min_len", "max_len", "enum", "items", "values", "fields", "required",
        ];
        let types: [(&str, &[&str]); 8] = [
            ("any", &[]),
            ("bool", &[]),
            ("key", &[]),
            ("string", &["min_len", "max_len", "enum"]),
            ("int", &["min", "max", "enum"]),
            ("array", &["items", "min_len", "max_len"]),
            ("map", &["values", "min_len", "max_len"]),
            ("struct", &["fields", "required"]),
        ];
        for (kind, allowed) in types {
            for keyword in KEYWORDS.iter().filter(|k| !allowed.contains(k)) {
                assert_eq!(
                    kind_of_error([("type", kind.into()), (keyword, 1.into())]),
                    SchemaErrorKind::UnknownKeyword((*keyword).to_string()),
                    "`{keyword}` under {kind}"
                );
            }
        }
    }

    #[test]
    fn every_type_takes_a_description_that_judges_nothing() {
        for (kind, value) in one_of_each() {
            let plain = schema([("type", kind.into())]);
            let described = schema([("type", kind.into()), ("description", "what for".into())]);
            assert_eq!(plain.description(), None, "{kind}");
            assert_eq!(described.description(), Some("what for"), "{kind}");
            assert_eq!(described.check(&value), plain.check(&value), "{kind}");
        }
        let nested = schema([
            ("type", "struct".into()),
            (
                "fields",
                map([(
                    "port",
                    map([
                        ("type", "int".into()),
                        ("description", "listens here".into()),
                    ]),
                )]),
            ),
        ]);
        let port = nested.at(&[Subkey::Key("port".into())]).unwrap();
        assert_eq!(port.description(), Some("listens here"));
    }

    #[test]
    fn a_description_must_be_a_string() {
        assert_eq!(
            kind_of_error([("type", "int".into()), ("description", 1.into())]),
            SchemaErrorKind::BadKeyword("description")
        );
    }

    #[test]
    fn a_schema_is_walked_by_the_path_of_the_value_it_judges() {
        let schema = servers();
        let at = |path: &str| schema.at(path.parse::<SubkeyPath>().unwrap().as_ref());
        assert!(matches!(
            at("servers").map(Schema::kind),
            Some(Kind::Array { .. })
        ));
        assert!(matches!(
            at("servers[3].port").map(Schema::kind),
            Some(Kind::Int { .. })
        ));
        // A closed struct has no value under a name that it does not
        // declare. A leaf has no value under it.
        assert_eq!(at("servers[0].colour"), None);
        assert_eq!(at("servers.host"), None);
        assert_eq!(at("servers[0].host.deeper"), None);
        assert_eq!(schema.at(&[]), Some(&schema));
    }

    #[test]
    fn a_keyword_holding_the_wrong_kind_of_value_is_refused() {
        let ints = |ns: &[i64]| ns.iter().copied().collect::<Value>();
        let cases: [(&str, &str, Value); 16] = [
            ("int", "min", "1".into()),
            ("int", "max", true.into()),
            ("int", "enum", 1.into()),
            ("int", "enum", strings(["a"])),
            ("int", "enum", Value::Array(vec![1.into(), "a".into()])),
            ("string", "min_len", "1".into()),
            ("string", "max_len", (-1).into()),
            ("string", "enum", "a".into()),
            ("string", "enum", ints(&[1])),
            ("string", "enum", map([])),
            ("array", "min_len", (-1).into()),
            ("array", "max_len", true.into()),
            ("map", "min_len", i64::MIN.into()),
            ("map", "max_len", "x".into()),
            ("struct", "fields", strings(["host"])),
            ("struct", "fields", "host".into()),
        ];
        for (kind, keyword, bad) in cases {
            assert_eq!(
                kind_of_error([("type", kind.into()), (keyword, bad.clone())]),
                SchemaErrorKind::BadKeyword(keyword),
                "{kind}.{keyword} = {bad:?}"
            );
        }

        for bad in ["host".into(), ints(&[1]), map([])] {
            assert_eq!(
                kind_of_error([
                    ("type", "struct".into()),
                    ("fields", map([("host", of("string"))])),
                    ("required", bad),
                ]),
                SchemaErrorKind::BadKeyword("required")
            );
        }
    }

    #[test]
    fn the_type_must_be_a_string() {
        assert_eq!(
            kind_of_error([("type", 1.into())]),
            SchemaErrorKind::BadKeyword("type")
        );
        assert_eq!(
            kind_of_error([("type", strings(["int"]))]),
            SchemaErrorKind::BadKeyword("type")
        );
        // Each type has only one spelling.
        assert_eq!(
            kind_of_error([("type", "Int".into())]),
            SchemaErrorKind::UnknownType("Int".to_string())
        );
        assert_eq!(
            kind_of_error([("type", "".into())]),
            SchemaErrorKind::UnknownType(String::new())
        );
    }

    #[test]
    fn a_nested_schema_must_be_a_schema() {
        for (kind, keyword) in [("array", "items"), ("map", "values")] {
            let err = Schema::parse(&map([("type", kind.into()), (keyword, "string".into())]))
                .unwrap_err();
            assert_eq!(err.kind(), &SchemaErrorKind::NotAMap);
            assert_eq!(err.path(), [Subkey::Key(keyword.to_string())]);
        }
        let err = Schema::parse(&map([
            ("type", "struct".into()),
            ("fields", map([("host", "string".into())])),
        ]))
        .unwrap_err();
        assert_eq!(err.kind(), &SchemaErrorKind::NotAMap);
        assert_eq!(err.to_string(), "a schema must be a map at fields.host");
    }

    #[test]
    fn int_bounds_are_inclusive() {
        let exact = schema([("type", "int".into()), ("min", 3.into()), ("max", 3.into())]);
        assert!(exact.check(&2.into()).is_err());
        assert_eq!(exact.check(&3.into()), Ok(()));
        assert!(exact.check(&4.into()).is_err());

        let floor = schema([("type", "int".into()), ("min", (-2).into())]);
        assert!(floor.check(&(-3).into()).is_err());
        assert_eq!(floor.check(&(-2).into()), Ok(()));
        assert_eq!(floor.check(&i64::MAX.into()), Ok(()));

        let ceiling = schema([("type", "int".into()), ("max", (-2).into())]);
        assert_eq!(ceiling.check(&i64::MIN.into()), Ok(()));
        assert_eq!(ceiling.check(&(-2).into()), Ok(()));
        assert!(ceiling.check(&(-1).into()).is_err());
    }

    #[test]
    fn int_bounds_reach_the_ends_of_i64() {
        let whole = schema([
            ("type", "int".into()),
            ("min", i64::MIN.into()),
            ("max", i64::MAX.into()),
        ]);
        assert_eq!(whole.check(&i64::MIN.into()), Ok(()));
        assert_eq!(whole.check(&i64::MAX.into()), Ok(()));

        let lowest = schema([("type", "int".into()), ("max", i64::MIN.into())]);
        assert_eq!(lowest.check(&i64::MIN.into()), Ok(()));
        assert!(lowest.check(&(i64::MIN + 1).into()).is_err());
    }

    #[test]
    fn length_bounds_are_inclusive_for_every_container() {
        let bounded = |kind: &str| {
            schema([
                ("type", kind.to_string().into()),
                ("min_len", 1.into()),
                ("max_len", 2.into()),
            ])
        };
        let strings = ["", "a", "ab", "abc"].map(Value::from);
        let arrays = [0, 1, 2, 3].map(|n| (0..n).map(Value::Int).collect::<Value>());
        let maps = [0, 1, 2, 3]
            .map(|n| Value::Map((0..n).map(|i| (i.to_string(), Value::Int(i))).collect()));

        for (kind, values) in [("string", strings), ("array", arrays), ("map", maps)] {
            let verdicts = values
                .each_ref()
                .map(|value| bounded(kind).check(value).is_ok());
            assert_eq!(verdicts, [false, true, true, false], "{kind}");
        }
    }

    #[test]
    fn a_maximum_length_of_zero_admits_only_the_empty() {
        let empty = schema([("type", "array".into()), ("max_len", 0.into())]);
        assert_eq!(empty.check(&Value::Array(Vec::new())), Ok(()));
        assert_eq!(
            violation(&empty, &strings(["a"])),
            "length 1 is out of range, must be at most 0"
        );
    }

    #[test]
    fn equal_bounds_are_not_inverted() {
        schema([("type", "int".into()), ("min", 5.into()), ("max", 5.into())]);
        schema([
            ("type", "string".into()),
            ("min_len", 0.into()),
            ("max_len", 0.into()),
        ]);
        for kind in ["string", "array", "map"] {
            assert_eq!(
                kind_of_error([
                    ("type", kind.into()),
                    ("min_len", 2.into()),
                    ("max_len", 1.into()),
                ]),
                SchemaErrorKind::InvertedBounds,
                "{kind}"
            );
        }
    }

    /// The length counts scalar values. It does not count the bytes of the
    /// encoding or the characters that a reader sees.
    #[test]
    fn a_string_length_counts_neither_bytes_nor_graphemes() {
        let two = schema([
            ("type", "string".into()),
            ("min_len", 2.into()),
            ("max_len", 2.into()),
        ]);
        assert_eq!(two.check(&"日本".into()), Ok(()), "six bytes, two scalars");
        assert_eq!(
            two.check(&"e\u{301}".into()),
            Ok(()),
            "one grapheme, two scalars"
        );
        assert!(two.check(&"é".into()).is_err(), "two bytes, one scalar");
    }

    #[test]
    fn an_int_enum_admits_only_what_it_lists() {
        let schema = schema([
            ("type", "int".into()),
            ("enum", [80i64, 443].into_iter().collect()),
        ]);
        assert_eq!(schema.check(&443.into()), Ok(()));
        assert_eq!(
            violation(&schema, &8080.into()),
            "not one of the allowed values"
        );
        assert_eq!(
            violation(&schema, &"443".into()),
            "expected int, found string"
        );
    }

    /// An enum makes the permitted set smaller. It does not make the bounds
    /// with it wider.
    #[test]
    fn an_enum_and_bounds_both_apply() {
        let ints = schema([
            ("type", "int".into()),
            ("min", 1.into()),
            ("max", 5.into()),
            ("enum", [3i64, 9].into_iter().collect()),
        ]);
        assert_eq!(ints.check(&3.into()), Ok(()));
        assert_eq!(
            ints.check(&9.into()).unwrap_err().kind(),
            &ViolationKind::OutOfRange {
                value: 9,
                range: Bounds {
                    min: Some(1),
                    max: Some(5)
                }
            }
        );
        assert_eq!(
            ints.check(&4.into()).unwrap_err().kind(),
            &ViolationKind::NotAllowed
        );

        let text = schema([
            ("type", "string".into()),
            ("max_len", 2.into()),
            ("enum", strings(["ok", "long"])),
        ]);
        assert_eq!(text.check(&"ok".into()), Ok(()));
        assert!(matches!(
            text.check(&"long".into()).unwrap_err().kind(),
            ViolationKind::BadLength { len: 4, .. }
        ));
    }

    #[test]
    fn an_enum_matches_exactly() {
        let schema = schema([("type", "string".into()), ("enum", strings(["blue"]))]);
        for near in ["Blue", "blue ", "", "blu"] {
            assert!(schema.check(&near.into()).is_err(), "{near:?}");
        }
    }

    /// Two spellings of one schema are equal schemas. The ledger compares
    /// schemas to find what a write to the schema set changed.
    #[test]
    fn spelling_does_not_distinguish_equal_schemas() {
        assert_eq!(
            schema([
                ("type", "string".into()),
                ("enum", strings(["a", "b", "a"]))
            ]),
            schema([("type", "string".into()), ("enum", strings(["b", "a"]))]),
        );
        assert_eq!(
            schema([("type", "array".into()), ("items", of("any"))]),
            schema([("type", "array".into())]),
        );
        assert_eq!(
            schema([("type", "map".into()), ("values", of("any"))]),
            schema([("type", "map".into())]),
        );
        let fields = || map([("a", of("int")), ("b", of("int"))]);
        assert_eq!(
            schema([
                ("type", "struct".into()),
                ("fields", fields()),
                ("required", strings(["b", "a", "b"])),
            ]),
            schema([
                ("type", "struct".into()),
                ("fields", fields()),
                ("required", strings(["a", "b"])),
            ]),
        );
        assert_eq!(
            schema([
                ("type", "struct".into()),
                ("fields", fields()),
                ("required", strings([])),
            ]),
            schema([("type", "struct".into()), ("fields", fields())]),
        );
        assert_ne!(
            schema([("type", "int".into()), ("max", 1.into())]),
            schema([("type", "int".into()), ("max", 2.into())]),
        );
    }

    #[test]
    fn items_and_values_default_to_any() {
        let array = schema([("type", "array".into())]);
        let mixed = Value::Array(one_of_each().into_iter().map(|(_, v)| v).collect());
        assert_eq!(array.check(&mixed), Ok(()));

        let entries = Value::Map(
            one_of_each()
                .into_iter()
                .map(|(kind, v)| (kind.to_string(), v))
                .collect(),
        );
        assert_eq!(schema([("type", "map".into())]).check(&entries), Ok(()));
    }

    #[test]
    fn an_optional_field_may_be_absent_but_not_wrong() {
        let schema = schema([
            ("type", "struct".into()),
            ("fields", map([("port", of("int"))])),
        ]);
        assert_eq!(schema.check(&map([])), Ok(()));
        assert_eq!(schema.check(&map([("port", 1.into())])), Ok(()));
        assert_eq!(
            violation(&schema, &map([("port", "1".into())])),
            "expected int, found string at port"
        );
    }

    #[test]
    fn an_empty_struct_admits_only_an_empty_map() {
        let schema = schema([("type", "struct".into()), ("fields", map([]))]);
        assert_eq!(schema.check(&map([])), Ok(()));
        assert_eq!(
            violation(&schema, &map([("a", 1.into())])),
            "unknown field `a`"
        );
    }

    /// Field names are data, not keywords. A struct can have a field with
    /// the name `type`.
    #[test]
    fn a_field_may_be_named_like_a_keyword() {
        let schema = schema([
            ("type", "struct".into()),
            ("required", strings(["type", "required"])),
            (
                "fields",
                map([
                    ("type", of("string")),
                    ("fields", of("int")),
                    ("required", of("bool")),
                ]),
            ),
        ]);
        assert_eq!(
            schema.check(&map([("type", "t".into()), ("required", true.into())])),
            Ok(())
        );
        assert_eq!(
            violation(&schema, &map([("type", "t".into())])),
            "required field `required` is missing"
        );
    }

    #[test]
    fn a_required_field_must_be_declared() {
        assert_eq!(
            kind_of_error([
                ("type", "struct".into()),
                ("fields", map([("host", of("string"))])),
                ("required", strings(["host", "port"])),
            ]),
            SchemaErrorKind::UnknownRequired("port".to_string())
        );
    }

    /// The reported violation depends only on the value. A missing field
    /// comes first, then entries in key or index order.
    #[test]
    fn the_violation_reported_is_the_first_in_order() {
        let ints = schema([("type", "map".into()), ("values", of("int"))]);
        let value = map([("b", "x".into()), ("a", "x".into()), ("c", 1.into())]);
        assert_eq!(
            ints.check(&value).unwrap_err().path(),
            [Subkey::Key("a".into())]
        );

        let array = schema([("type", "array".into()), ("items", of("int"))]);
        let value = Value::Array(vec![1.into(), "x".into(), "y".into()]);
        assert_eq!(array.check(&value).unwrap_err().path(), [Subkey::Index(1)]);

        let record = schema([
            ("type", "struct".into()),
            ("required", strings(["z"])),
            ("fields", map([("a", of("int")), ("z", of("int"))])),
        ]);
        assert_eq!(
            record.check(&map([("a", "x".into())])).unwrap_err().kind(),
            &ViolationKind::MissingField("z".to_string())
        );

        // The check judges the length of a container before its contents.
        let short = schema([
            ("type", "array".into()),
            ("items", of("int")),
            ("max_len", 1.into()),
        ]);
        assert!(matches!(
            short.check(&strings(["x", "y"])).unwrap_err().kind(),
            ViolationKind::BadLength { len: 2, .. }
        ));
    }

    #[test]
    fn a_violation_deep_inside_is_located() {
        let schema = schema([
            ("type", "array".into()),
            (
                "items",
                map([
                    ("type", "map".into()),
                    (
                        "values",
                        map([
                            ("type", "struct".into()),
                            ("fields", map([("on", of("bool"))])),
                        ]),
                    ),
                ]),
            ),
        ]);
        let good = map([("k", map([("on", true.into())]))]);
        let bad = map([
            ("k", map([("on", true.into())])),
            ("m", map([("on", 0.into())])),
        ]);
        let err = schema.check(&Value::Array(vec![good, bad])).unwrap_err();
        assert_eq!(
            err.path(),
            [
                Subkey::Index(1),
                Subkey::Key("m".into()),
                Subkey::Key("on".into())
            ]
        );
        assert_eq!(err.to_string(), "expected bool, found int at [1].m.on");
    }

    #[test]
    fn a_violation_quotes_a_key_that_cannot_be_written_bare() {
        let schema = schema([("type", "map".into()), ("values", of("int"))]);
        assert_eq!(
            violation(&schema, &map([("a.b", "x".into())])),
            "expected int, found string at ['a.b']"
        );
    }

    /// A key is a leaf. Only `key` (and `any`) accepts a key, and no path
    /// goes into it.
    #[test]
    fn a_key_is_admitted_as_a_key_only() {
        let trusted = schema([("type", "map".into()), ("values", of("key"))]);
        assert_eq!(trusted.check(&map([("alice", a_key())])), Ok(()));
        assert_eq!(
            violation(&trusted, &map([("alice", "ed25519:…".into())])),
            "expected key, found string at alice"
        );
        let record = schema([("type", "struct".into()), ("fields", map([]))]);
        assert_eq!(violation(&record, &a_key()), "expected map, found key");
    }

    /// A schema is state, as all other state is. It must have the same
    /// meaning after a round trip through the canonical encoding. Every
    /// node reads the schema from that encoding.
    #[test]
    fn a_schema_means_the_same_after_the_wire() {
        let spelled = map([
            ("type", "struct".into()),
            ("required", strings(["name"])),
            (
                "fields",
                map([
                    (
                        "name",
                        map([
                            ("type", "string".into()),
                            ("min_len", 1.into()),
                            ("enum", strings(["a", "b"])),
                        ]),
                    ),
                    (
                        "n",
                        map([
                            ("type", "int".into()),
                            ("min", i64::MIN.into()),
                            ("max", i64::MAX.into()),
                        ]),
                    ),
                    ("xs", map([("type", "array".into()), ("items", of("key"))])),
                ]),
            ),
        ]);
        let decoded: Value = wire::decode(&wire::encode(&spelled).unwrap()).unwrap();
        assert_eq!(Schema::parse(&decoded), Schema::parse(&spelled));
        assert!(Schema::parse(&decoded).is_ok());
    }

    #[test]
    fn an_empty_schema_set_governs_nothing() {
        assert_eq!(parse_set(&map([])), Ok(BTreeMap::new()));
    }

    #[test]
    fn a_schema_set_is_keyed_by_namespace() {
        let set = parse_set(&map([("b", of("int")), ("a.b", of("bool"))])).unwrap();
        assert_eq!(
            set.keys().map(AsRef::as_ref).collect::<Vec<&str>>(),
            ["a.b", "b"]
        );
        assert_eq!(set["b"], schema([("type", "int".into())]));
    }

    /// Exactly the `_lotus_` prefix is reserved. Every name with this
    /// prefix is reserved, also if this build does not know it. A name
    /// that is only similar is not reserved.
    #[test]
    fn only_the_reserved_prefix_is_reserved() {
        for reserved in [
            "_lotus_",
            "_lotus_schema",
            "_lotus_trusted_keys",
            "_lotus_future",
        ] {
            assert_eq!(
                parse_set(&map([(reserved, of("any"))])),
                Err(SchemaSetError::Reserved(reserved.to_string())),
            );
        }
        for free in ["_lotus", "lotus_x", "x_lotus_", "_Lotus_x", " _lotus_x"] {
            assert!(parse_set(&map([(free, of("any"))])).is_ok(), "{free:?}");
        }
    }

    #[test]
    fn one_bad_entry_fails_the_whole_schema_set() {
        assert_eq!(
            parse_set(&map([("a", of("int")), ("b", "int".into())])),
            Err(SchemaSetError::Invalid {
                namespace: "b".to_string(),
                error: SchemaErrorKind::NotAMap.into(),
            })
        );
        for not_a_map in [Value::Array(Vec::new()), 1.into(), true.into(), a_key()] {
            assert_eq!(parse_set(&not_a_map), Err(SchemaSetError::NotAMap));
        }
    }

    #[test]
    fn errors_read_as_sentences() {
        assert_eq!(
            SchemaSetError::Invalid {
                namespace: "app".to_string(),
                error: SchemaError::from(SchemaErrorKind::InvertedBounds).under("items"),
            }
            .to_string(),
            "the schema for app is invalid: the minimum exceeds the maximum at items"
        );
        assert_eq!(
            SchemaSetError::BadName(String::new()).to_string(),
            "\"\" cannot name a namespace"
        );
        assert_eq!(
            Bounds::<i64> {
                min: None,
                max: None
            }
            .to_string(),
            "anything"
        );
    }

    /// A query that a local check made on the current value: the
    /// [`Standing`] method and the path.
    type Question = (&'static str, Vec<Subkey>);

    /// A value that replaces a namespace in tests. It records every query
    /// that a local check makes on it.
    struct Recorded<'a> {
        value: &'a Value,
        asked: RefCell<Vec<Question>>,
    }

    impl<'a> Recorded<'a> {
        fn new(value: &'a Value) -> Self {
            Self {
                value,
                asked: RefCell::new(Vec::new()),
            }
        }

        fn note(&self, question: &'static str, path: &[Subkey]) -> Option<&'a Value> {
            self.asked.borrow_mut().push((question, path.to_vec()));
            storage::value::walk(self.value, path)
        }

        /// The paths whose values were materialized.
        fn materialized(&self) -> Vec<Vec<Subkey>> {
            self.asked
                .borrow()
                .iter()
                .filter(|(question, _)| *question == "value")
                .map(|(_, path)| path.clone())
                .collect()
        }
    }

    impl Standing for Recorded<'_> {
        type Error = Infallible;

        fn len(&self, path: &[Subkey]) -> Result<Option<u64>, Infallible> {
            Ok(match self.note("len", path) {
                Some(Value::Array(entries)) => Some(len_of(entries.len())),
                Some(Value::Map(entries)) => Some(len_of(entries.len())),
                _ => None,
            })
        }

        fn contains(&self, path: &[Subkey]) -> Result<bool, Infallible> {
            Ok(self.note("contains", path).is_some())
        }

        fn value(&self, path: &[Subkey]) -> Result<Option<Value>, Infallible> {
            Ok(self.note("value", path).cloned())
        }
    }

    /// A nested write, as the ledger gives it to a local check.
    #[derive(Debug, Clone)]
    enum Op {
        Set(SubkeyPath, Option<Value>),
        Amend(Option<SubkeyPath>, AmendOp),
    }

    impl Op {
        fn target(&self) -> &[Subkey] {
            match self {
                Op::Set(path, _) | Op::Amend(Some(path), _) => path.as_ref(),
                Op::Amend(None, _) => &[],
            }
        }

        /// The value after the write, as the stores calculate it.
        fn applied_to(&self, standing: &Value) -> Value {
            let mut result = standing.clone();
            match self {
                Op::Set(path, value) => storage::value::set_at(&mut result, path, value.clone()),
                Op::Amend(path, op) => {
                    storage::value::amend_at(&mut result, path.as_ref(), op.clone());
                }
            }
            result
        }

        fn judged_locally(&self, schema: &Schema, standing: &Recorded<'_>) -> Local {
            let Ok(judged) = match self {
                Op::Set(path, value) => schema.check_set(path, value.as_ref(), standing),
                Op::Amend(path, op) => schema.check_amend(path.as_ref(), op, standing),
            };
            judged
        }
    }

    fn at(text: &str) -> SubkeyPath {
        text.parse().unwrap()
    }

    fn set_op(path: &str, value: impl Into<Value>) -> Op {
        Op::Set(at(path), Some(value.into()))
    }

    fn clear_op(path: &str) -> Op {
        Op::Set(at(path), None)
    }

    fn append_op(path: &str, entry: impl Into<Value>) -> Op {
        Op::Amend(Some(at(path)), AmendOp::AppendEntry(entry.into()))
    }

    fn add_op(path: &str, delta: i64) -> Op {
        Op::Amend(
            Some(at(path)),
            AmendOp::IncrementDecrement(IncrementDecrement::new(delta)),
        )
    }

    fn remove_op(path: Option<&str>, entry: impl Into<Value>) -> Op {
        Op::Amend(
            path.map(at),
            AmendOp::DeleteMatching(Predicate::try_new(vec![Match::entry(entry.into())]).unwrap()),
        )
    }

    /// Judges `op` with a local check and with a whole check, and asserts
    /// that they agree. Returns the verdict and the queries that the local
    /// check made on the current value.
    fn judged(
        schema: &Schema,
        standing: &Value,
        op: &Op,
    ) -> (Result<(), Violation>, Vec<Question>) {
        assert_eq!(
            schema.check(standing),
            Ok(()),
            "the standing value conforms"
        );
        let recorded = Recorded::new(standing);
        let whole = schema.check(&op.applied_to(standing));
        assert_eq!(
            op.judged_locally(schema, &recorded),
            Local::Judged(whole.clone()),
            "{op:?} on {standing:?}"
        );
        (whole, recorded.asked.into_inner())
    }

    fn verdict(schema: &Schema, standing: &Value, op: &Op) -> String {
        judged(schema, standing, op)
            .0
            .map_or_else(|violation| violation.to_string(), |()| "ok".to_string())
    }

    /// `{name, count, tags: [..], limits: {..}, nested: {on}}`, with a
    /// bound on every side that a write can reach.
    fn local_schema() -> Schema {
        schema([
            ("type", "struct".into()),
            ("required", strings(["name", "nested"])),
            (
                "fields",
                map([
                    (
                        "name",
                        map([("type", "string".into()), ("max_len", 3.into())]),
                    ),
                    ("count", map([("type", "int".into()), ("max", 5.into())])),
                    (
                        "tags",
                        map([
                            ("type", "array".into()),
                            ("items", of("string")),
                            ("min_len", 1.into()),
                            ("max_len", 3.into()),
                        ]),
                    ),
                    (
                        "limits",
                        map([
                            ("type", "map".into()),
                            ("values", of("int")),
                            ("min_len", 1.into()),
                            ("max_len", 2.into()),
                        ]),
                    ),
                    (
                        "nested",
                        map([
                            ("type", "struct".into()),
                            ("required", strings(["on"])),
                            ("fields", map([("on", of("bool")), ("why", of("string"))])),
                        ]),
                    ),
                    ("free", of("any")),
                    (
                        "loose",
                        map([("type", "map".into()), ("values", of("int"))]),
                    ),
                ]),
            ),
        ])
    }

    fn local_value() -> Value {
        map([
            ("name", "web".into()),
            ("count", 3.into()),
            ("tags", strings(["a", "b"])),
            ("limits", map([("cpu", 1.into())])),
            ("nested", map([("on", true.into())])),
            ("free", map([("anything", strings(["goes"]))])),
            ("loose", map([("x", 1.into())])),
        ])
    }

    /// For every kind of nested write, a check from its path gives the
    /// same verdict and the same text as a check of the whole result.
    #[test]
    fn a_local_check_agrees_with_the_whole_one() {
        let (schema, value) = (local_schema(), local_value());
        let cases = [
            (set_op("name", "api"), "ok"),
            (
                set_op("name", "toolong"),
                "length 7 is out of range, must be at most 3 at name",
            ),
            (set_op("name", 1), "expected string, found int at name"),
            (set_op("colour", "red"), "unknown field `colour`"),
            (set_op("nested.why", "because"), "ok"),
            (set_op("nested.who", "me"), "unknown field `who` at nested"),
            (
                set_op("nested.on", "yes"),
                "expected bool, found string at nested.on",
            ),
            (
                set_op("nested", map([])),
                "required field `on` is missing at nested",
            ),
            (set_op("tags[1]", "z"), "ok"),
            (
                set_op("tags[1]", 1),
                "expected string, found int at tags[1]",
            ),
            (set_op("limits.cpu", 9), "ok"),
            (set_op("limits.mem", 9), "ok"),
            (
                set_op("limits.mem", "9"),
                "expected int, found string at limits.mem",
            ),
            (set_op("free.anything[0]", 1), "ok"),
            (set_op("free.more", a_key()), "ok"),
            (clear_op("count"), "ok"),
            (clear_op("name"), "required field `name` is missing"),
            (
                clear_op("nested.on"),
                "required field `on` is missing at nested",
            ),
            (clear_op("tags[0]"), "ok"),
            (
                clear_op("limits.cpu"),
                "length 0 is out of range, must be 1 to 2 at limits",
            ),
            (clear_op("free.anything"), "ok"),
            (clear_op("loose.x"), "ok"),
            (append_op("tags", "c"), "ok"),
            (
                append_op("tags", 1),
                "expected string, found int at tags[2]",
            ),
            (append_op("free.anything", 1), "ok"),
            (append_op("free.fresh", 1), "ok"),
            (append_op("fresh", 1), "unknown field `fresh`"),
            (
                append_op("loose.fresh", 1),
                "expected int, found array at loose.fresh",
            ),
            (add_op("count", 2), "ok"),
            (
                add_op("count", 3),
                "6 is out of range, must be at most 5 at count",
            ),
            (add_op("limits.cpu", i64::MAX - 1), "ok"),
            (remove_op(Some("tags"), "a"), "ok"),
            (remove_op(Some("tags"), "nope"), "ok"),
            (
                remove_op(Some("limits"), 1),
                "length 0 is out of range, must be 1 to 2 at limits",
            ),
            (remove_op(Some("loose"), 1), "ok"),
            (remove_op(Some("free"), strings(["goes"])), "ok"),
            (remove_op(None, 3), "ok"),
            (remove_op(None, "web"), "required field `name` is missing"),
            (
                remove_op(Some("nested"), true),
                "required field `on` is missing at nested",
            ),
        ];
        for (op, expected) in cases {
            assert_eq!(verdict(&schema, &value, &op), expected, "{op:?}");
        }
    }

    #[test]
    fn a_local_check_minds_a_container_that_is_already_full() {
        let schema = local_schema();
        let mut value = local_value();
        storage::value::set_at(&mut value, &at("tags"), Some(strings(["a", "b", "c"])));
        storage::value::set_at(&mut value, &at("limits.mem"), Some(2.into()));

        assert_eq!(
            verdict(&schema, &value, &append_op("tags", "d")),
            "length 4 is out of range, must be 1 to 3 at tags"
        );
        // The check judges the length before the entry, as the whole check
        // does.
        assert_eq!(
            verdict(&schema, &value, &append_op("tags", 1)),
            "length 4 is out of range, must be 1 to 3 at tags"
        );
        assert_eq!(
            verdict(&schema, &value, &set_op("limits.disk", "x")),
            "length 3 is out of range, must be 1 to 2 at limits"
        );
        // Replacement of an entry in a full map does not make it larger.
        assert_eq!(verdict(&schema, &value, &set_op("limits.mem", 7)), "ok");
        assert_eq!(verdict(&schema, &value, &clear_op("limits.mem")), "ok");
    }

    /// This is the purpose of a local check: a write under a path queries
    /// only that path, and materializes only what is necessary.
    #[test]
    fn a_local_check_reads_no_more_than_the_write_touches() {
        let (schema, value) = (local_schema(), local_value());
        let asked = |op: &Op| judged(&schema, &value, op).1;
        let paths = |text: &[&str]| -> Vec<Vec<Subkey>> {
            text.iter().map(|path| at(path).as_ref().to_vec()).collect()
        };
        let materialized = |op: &Op| -> Vec<Vec<Subkey>> {
            asked(op)
                .into_iter()
                .filter(|(question, _)| *question == "value")
                .map(|(_, path)| path)
                .collect()
        };

        // A set judges the value that it writes. It reads no current value,
        // unless a length bound makes the size of the container important.
        for op in [
            set_op("name", "api"),
            set_op("nested.why", "x"),
            set_op("tags[0]", "z"),
            set_op("loose.fresh", 1),
            set_op("free.more", 1),
            clear_op("count"),
            clear_op("loose.x"),
            clear_op("free.anything"),
        ] {
            assert_eq!(asked(&op), [], "{op:?}");
        }
        assert_eq!(
            asked(&set_op("limits.mem", 1)),
            [
                ("contains", at("limits.mem").as_ref().to_vec()),
                ("len", at("limits").as_ref().to_vec())
            ]
        );
        assert_eq!(
            asked(&clear_op("tags[0]")),
            [("len", at("tags").as_ref().to_vec())]
        );

        // An amend reads only the value that it amends, and only if the
        // schema can refuse the result.
        assert_eq!(materialized(&add_op("count", 1)), paths(&["count"]));
        assert_eq!(materialized(&append_op("tags", "c")), paths(&[]));
        assert_eq!(
            materialized(&remove_op(Some("tags"), "a")),
            paths(&["tags"])
        );
        assert_eq!(materialized(&remove_op(Some("loose"), 1)), paths(&[]));
        assert_eq!(materialized(&remove_op(Some("free"), 1)), paths(&[]));
        assert_eq!(materialized(&append_op("free.anything", 1)), paths(&[]));
    }

    /// A local check requires that the current value conforms. If the
    /// check sees that it does not, it does not guess. It returns the
    /// write for a whole check.
    #[test]
    fn a_local_check_defers_when_the_standing_value_is_not_what_the_schema_says() {
        let schema = schema([
            ("type", "struct".into()),
            ("fields", map([("n", of("int")), ("xs", of("string"))])),
        ]);
        let standing = map([
            ("n", map([("deep", 1.into())])),
            ("undeclared", map([("deep", 1.into())])),
            ("xs", strings(["a"])),
        ]);
        assert!(schema.check(&standing).is_err());

        for op in [
            set_op("n.deep", 2),
            set_op("undeclared.deep", 2),
            clear_op("undeclared.deep"),
            add_op("undeclared.deep", 1),
            append_op("xs", "b"),
            remove_op(Some("xs"), "a"),
            add_op("xs[0]", 1),
        ] {
            assert_eq!(
                op.judged_locally(&schema, &Recorded::new(&standing)),
                Local::Whole,
                "{op:?}"
            );
        }
    }

    /// splitmix64: sufficient randomness to explore the space of schemas,
    /// values and writes, the same way on every run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
        }

        /// Inclusive on both ends.
        fn between(&mut self, lo: i64, hi: i64) -> i64 {
            lo + i64::try_from(self.next() % u64::try_from(hi - lo + 1).unwrap()).unwrap()
        }

        fn chance(&mut self, percent: u64) -> bool {
            self.next() % 100 < percent
        }

        fn pick<T: Clone>(&mut self, from: &[T]) -> T {
            from[self.below(from.len())].clone()
        }

        fn some_of<T: Clone>(&mut self, from: &[T]) -> Vec<T> {
            from.iter().filter(|_| self.chance(50)).cloned().collect()
        }
    }

    const NAMES: [&str; 4] = ["a", "b", "c", "d"];
    const WORDS: [&str; 5] = ["", "a", "b", "cc", "ddd"];

    /// A random schema, as the value that a write would contain.
    fn random_schema(rng: &mut Rng, depth: u32) -> Value {
        let lengths = |rng: &mut Rng| {
            let min = rng.between(0, 2);
            [
                rng.chance(40).then_some(("min_len", Value::Int(min))),
                rng.chance(40)
                    .then(|| ("max_len", Value::Int(rng.between(min.max(1), 3)))),
            ]
        };
        let kind = rng.below(if depth == 0 { 4 } else { 7 });
        let keywords: Vec<(&'static str, Value)> = match kind {
            0 => vec![("type", "any".into())],
            1 => vec![("type", "bool".into())],
            2 => {
                let allowed = rng.some_of(&WORDS);
                [Some(("type", "string".into()))]
                    .into_iter()
                    .chain(lengths(rng))
                    .chain([(rng.chance(25) && !allowed.is_empty())
                        .then(|| ("enum", allowed.into_iter().collect()))])
                    .flatten()
                    .collect()
            }
            3 => {
                let min = rng.between(-2, 1);
                let allowed = rng.some_of(&[-1i64, 0, 1, 2]);
                [
                    Some(("type", "int".into())),
                    rng.chance(40).then_some(("min", Value::Int(min))),
                    rng.chance(40)
                        .then(|| ("max", Value::Int(rng.between(min, 3)))),
                    (rng.chance(25) && !allowed.is_empty())
                        .then(|| ("enum", allowed.into_iter().collect())),
                ]
                .into_iter()
                .flatten()
                .collect()
            }
            4 | 5 => {
                let (kind, inner) = if kind == 4 {
                    ("array", "items")
                } else {
                    ("map", "values")
                };
                [Some(("type", kind.into()))]
                    .into_iter()
                    .chain(lengths(rng))
                    .chain([rng
                        .chance(80)
                        .then(|| (inner, random_schema(rng, depth - 1)))])
                    .flatten()
                    .collect()
            }
            _ => {
                let fields = rng.some_of(&NAMES);
                let required = rng.some_of(&fields);
                vec![
                    ("type", "struct".into()),
                    ("required", required.into_iter().collect()),
                    (
                        "fields",
                        fields
                            .into_iter()
                            .map(|name| (name, random_schema(rng, depth - 1)))
                            .collect(),
                    ),
                ]
            }
        };
        map(keywords)
    }

    /// A random value that fits no specified schema.
    fn random_value(rng: &mut Rng, depth: u32) -> Value {
        match rng.below(if depth == 0 { 4 } else { 6 }) {
            0 => rng.pick(&WORDS).into(),
            1 => rng.between(-3, 4).into(),
            2 => rng.chance(50).into(),
            3 => a_key(),
            4 => (0..rng.below(4))
                .map(|_| random_value(rng, depth - 1))
                .collect(),
            _ => rng
                .some_of(&NAMES)
                .into_iter()
                .map(|name| (name, random_value(rng, depth - 1)))
                .collect(),
        }
    }

    /// A random value made to fit `node`. If an enum conflicts with its
    /// bounds, the value can still fail to fit. The caller checks this.
    fn random_fit(rng: &mut Rng, node: &Schema) -> Value {
        let count = |rng: &mut Rng, len: &Bounds<u64>| {
            let min = i64::try_from(len.min.unwrap_or(0)).unwrap();
            let max = len.max.map_or(min + 2, |max| i64::try_from(max).unwrap());
            usize::try_from(rng.between(min, max.max(min))).unwrap()
        };
        match &node.kind {
            Kind::Any => random_value(rng, 2),
            Kind::Bool => rng.chance(50).into(),
            Kind::Key => a_key(),
            Kind::String {
                allowed: Some(allowed),
                ..
            } => rng
                .pick(&allowed.iter().cloned().collect::<Vec<_>>())
                .into(),
            Kind::String { len, allowed: None } => "xyz"
                .chars()
                .cycle()
                .skip(rng.below(3))
                .take(count(rng, len))
                .collect::<String>()
                .into(),
            Kind::Int {
                allowed: Some(allowed),
                ..
            } => rng
                .pick(&allowed.iter().copied().collect::<Vec<_>>())
                .into(),
            Kind::Int {
                range,
                allowed: None,
            } => {
                let lo = range.min.unwrap_or_else(|| range.max.unwrap_or(0) - 3);
                rng.between(lo, range.max.unwrap_or(lo + 3)).into()
            }
            Kind::Array { items, len } => (0..count(rng, len))
                .map(|_| random_fit(rng, items))
                .collect(),
            Kind::Map { values, len } => Value::Map(
                (0..count(rng, len))
                    .map(|i| (format!("k{i}"), random_fit(rng, values)))
                    .collect(),
            ),
            Kind::Struct { fields, required } => Value::Map(
                fields
                    .iter()
                    .filter(|(name, _)| required.contains(*name) || rng.chance(60))
                    .collect::<Vec<_>>()
                    .into_iter()
                    .map(|(name, field)| (name.clone(), random_fit(rng, field)))
                    .collect(),
            ),
        }
    }

    /// Every path into `value`. The empty path (the value itself) is first.
    fn paths_into(value: &Value) -> Vec<Vec<Subkey>> {
        let below: Vec<(Subkey, &Value)> = match value {
            Value::Map(entries) => entries
                .iter()
                .map(|(key, entry)| (Subkey::Key(key.clone()), entry))
                .collect(),
            Value::Array(entries) => entries
                .iter()
                .zip(0u32..)
                .map(|(entry, index)| (Subkey::Index(index), entry))
                .collect(),
            _ => Vec::new(),
        };
        core::iter::once(Vec::new())
            .chain(below.into_iter().flat_map(|(segment, entry)| {
                paths_into(entry)
                    .into_iter()
                    .map(move |rest| core::iter::once(segment.clone()).chain(rest).collect())
            }))
            .collect()
    }

    /// A random write that the pre-validation of the ledger would send to
    /// the schema. Its path resolves, and its op fits the current value.
    fn random_op(rng: &mut Rng, schema: &Schema, standing: &Value) -> Option<Op> {
        let target = rng.pick(&paths_into(standing));
        let there = storage::value::walk(standing, &target).expect("the path was just walked");
        let extended =
            |segment: Subkey| -> Vec<Subkey> { target.iter().cloned().chain([segment]).collect() };
        let path = |segments: Vec<Subkey>| SubkeyPath::try_new(segments).ok();
        // The value to write at a path: a value that fits the schema there,
        // or a value that most likely does not fit.
        let candidate = |rng: &mut Rng, at: &[Subkey]| match schema.locate::<Infallible>(at) {
            Ok(node) if rng.chance(60) => random_fit(rng, node),
            _ => random_value(rng, 2),
        };
        let fresh = |rng: &mut Rng, entries: &BTreeMap<String, Value>| {
            let free: Vec<&str> = NAMES
                .into_iter()
                .chain(["k0", "k1", "k2", "k3", "new"])
                .filter(|name| !entries.contains_key(*name))
                .collect();
            Subkey::Key(rng.pick(&free).to_string())
        };

        match (rng.below(7), there) {
            (0, _) => Some(Op::Set(
                path(target.clone())?,
                Some(candidate(rng, &target)),
            )),
            (1, _) => Some(Op::Set(path(target.clone())?, None)),
            (2, Value::Map(entries)) => {
                let at = extended(fresh(rng, entries));
                let value = candidate(rng, &at);
                Some(Op::Set(path(at)?, Some(value)))
            }
            (3, Value::Array(entries)) => {
                let index = u32::try_from(entries.len()).unwrap();
                let entry = candidate(rng, &extended(Subkey::Index(index)));
                Some(Op::Amend(path(target.clone()), AmendOp::AppendEntry(entry)))
            }
            (3, Value::Map(entries)) => {
                let at = extended(fresh(rng, entries));
                let entry = random_value(rng, 1);
                Some(Op::Amend(path(at), AmendOp::AppendEntry(entry)))
            }
            (4, Value::Int(_)) => {
                let op = IncrementDecrement::new(rng.between(-3, 3));
                let min = rng.between(-2, 2);
                let op = if rng.chance(25) { op.with_min(min) } else { op };
                let op = if rng.chance(25) {
                    op.with_max(rng.between(min, 4))
                } else {
                    op
                };
                Some(Op::Amend(
                    path(target.clone()),
                    AmendOp::IncrementDecrement(op),
                ))
            }
            (5 | 6, Value::Map(_) | Value::Array(_)) => {
                let entries: Vec<&Value> = match there {
                    Value::Map(entries) => entries.values().collect(),
                    Value::Array(entries) => entries.iter().collect(),
                    _ => Vec::new(),
                };
                let entry = if entries.is_empty() || rng.chance(20) {
                    random_value(rng, 1)
                } else {
                    rng.pick(&entries).clone()
                };
                let predicate = Predicate::try_new(vec![Match::entry(entry)]).unwrap();
                Some(Op::Amend(
                    path(target.clone()),
                    AmendOp::DeleteMatching(predicate),
                ))
            }
            _ => None,
        }
    }

    /// Compares the local check with its oracle over random schemas,
    /// conforming values and writes. For every write, a check from its
    /// path must give exactly the verdict of a check of the whole result
    /// after the write. The local check must never need the whole value.
    #[test]
    fn a_local_check_agrees_with_the_whole_one_on_random_writes() {
        let mut rng = Rng(0x10705);
        let (mut refused, mut admitted) = (0u32, 0u32);

        for _ in 0..4000 {
            let schema = Schema::parse(&random_schema(&mut rng, 3))
                .expect("the generator spells only valid schemas");
            let standing = random_fit(&mut rng, &schema);
            if schema.check(&standing).is_err() {
                continue;
            }
            for _ in 0..12 {
                let Some(op) = random_op(&mut rng, &schema, &standing) else {
                    continue;
                };
                let recorded = Recorded::new(&standing);
                let whole = schema.check(&op.applied_to(&standing));
                assert_eq!(
                    op.judged_locally(&schema, &recorded),
                    Local::Judged(whole.clone()),
                    "\nschema: {schema:?}\nstanding: {standing:?}\nop: {op:?}"
                );
                // Only the target of the write was materialized, never a
                // value above it.
                for read in recorded.materialized() {
                    assert_eq!(read, op.target(), "\nschema: {schema:?}\nop: {op:?}");
                }
                if matches!(op, Op::Set(..)) {
                    assert_eq!(recorded.materialized(), Vec::<Vec<Subkey>>::new());
                }
                match whole {
                    Ok(()) => admitted += 1,
                    Err(_) => refused += 1,
                }
            }
        }

        // If the generator produced only one verdict, this test would
        // prove nothing.
        assert!(admitted > 2000, "only {admitted} writes were admitted");
        assert!(refused > 2000, "only {refused} writes were refused");
    }
}
