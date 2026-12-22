//! Forms made from a schema. A form has one input per value, with the type
//! that the schema sets. The schema also reads the submission back.
//!
//!  - A string, an integer and a bool each get the applicable input.
//!  - An array of strings or integers gets one line per item.
//!  - A struct gets one input per field. Nested structs are nested.
//!  - Other types (maps, arrays of containers, `any`) are typed as JSON inside
//!    the form, and have no typed form of their own.
//!
//! The inputs of a typed form have the names `f` (the value) and `f.<field>`
//! (a field of a struct). The server reads them back with the schema as it is
//! at submission, not as it was when the form was made.
//!
//! The form controls only the shape of the input. The ledger decides if a
//! value conforms.
//!
//! An optional field that is blank is omitted, so a blank cannot mean the
//! empty string there. A required field that is blank becomes the empty value
//! of its type, if the type has one. The ledger then checks it.

use std::collections::{BTreeMap, BTreeSet};

use lotus_sdk::{
    Schema, Value,
    schema::{Bounds, Kind},
};
use maud::{Markup, html};
use serde::Deserialize;

use crate::{Error, json, known};

/// The field that contains the value of a form as JSON.
pub const JSON: &str = "value";
/// The field that contains the key of a new map entry.
pub const KEY: &str = "key";
/// The field that contains the value of a typed form. The fields of a struct
/// are below it, `f.<field>`.
const ROOT: &str = "f";

/// The largest bound of a number input. Above it, a browser compares doubles
/// that cannot distinguish adjacent integers.
const EXACT: i64 = 1 << 53;

/// The data that a form submitted, by field.
#[derive(Debug, Deserialize)]
#[serde(transparent)]
pub struct Fields(BTreeMap<String, String>);

impl Fields {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    /// The text typed into `name`. `None` if the field is empty.
    fn typed(&self, name: &str) -> Option<&str> {
        self.get(name).filter(|text| !text.is_empty())
    }
}

/// The input for the value of a schema.
enum Widget<'a> {
    Text {
        len: &'a Bounds<u64>,
        allowed: Option<&'a BTreeSet<String>>,
    },
    Number {
        range: &'a Bounds<i64>,
        allowed: Option<&'a BTreeSet<i64>>,
    },
    Flag,
    /// An array, one item per line.
    Lines(Line),
    Group {
        fields: &'a BTreeMap<String, Schema>,
        required: &'a BTreeSet<String>,
    },
    Json,
}

/// The type of one line of a [`Widget::Lines`].
#[derive(Clone, Copy)]
enum Line {
    Text,
    Number,
}

fn widget(schema: &Schema) -> Widget<'_> {
    match schema.kind() {
        Kind::String { len, allowed } => Widget::Text {
            len,
            allowed: allowed.as_ref(),
        },
        Kind::Int { range, allowed } => Widget::Number {
            range,
            allowed: allowed.as_ref(),
        },
        Kind::Bool => Widget::Flag,
        Kind::Struct { fields, required } => Widget::Group { fields, required },
        Kind::Array { items, .. } => match items.kind() {
            Kind::String { .. } => Widget::Lines(Line::Text),
            Kind::Int { .. } => Widget::Lines(Line::Number),
            _ => Widget::Json,
        },
        Kind::Any | Kind::Key | Kind::Map { .. } => Widget::Json,
    }
}

/// Whether a value that must conform to `schema` has a typed form.
pub fn typed(schema: &Schema) -> bool {
    !matches!(widget(schema), Widget::Json)
}

/// Whether the leaf `value` can be edited in the typed form for `schema` and
/// return unchanged.
pub fn edits(schema: &Schema, value: &Value) -> bool {
    match (widget(schema), value) {
        // A form posts each line break as CRLF, and the server reads it back
        // as LF. Thus a string that contains a CR would change.
        (Widget::Text { .. }, Value::String(text)) => !text.contains('\r'),
        (Widget::Number { .. }, Value::Int(_)) | (Widget::Flag, Value::Bool(_)) => true,
        _ => false,
    }
}

/// The name of the input for `field`, below the struct at `parent`.
fn below(parent: &str, field: &str) -> String {
    // A dot inside a field name must not be read as a step down.
    let field = field.replace('%', "%25").replace('.', "%2E");
    format!("{parent}.{field}")
}

/// The name of an input, as a failure message shows it.
fn label(name: &str) -> String {
    match name.strip_prefix(ROOT).and_then(|at| at.strip_prefix('.')) {
        Some(path) => format!("`{}`", path.replace("%2E", ".").replace("%25", "%")),
        None => "the value".to_string(),
    }
}

/// The inputs for a value that must conform to `schema`, with `current` as
/// the initial value.
pub fn inputs(schema: &Schema, current: Option<&Value>) -> Markup {
    match widget(schema) {
        Widget::Group { fields, required } => group(ROOT, fields, required, true),
        // The page shows the schema of the value once, above the form.
        _ => html! {
            label.field {
                span.field-head { span.field-name { "Value" } span.field-type { (hint(schema)) } }
                (control(ROOT, schema, true, current))
            }
        },
    }
}

/// The inputs for the fields of a struct. `firm` means that the struct itself
/// is required. Only then must its required fields be filled. The user omits
/// an optional struct by leaving all of its fields blank.
fn group(
    name: &str,
    fields: &BTreeMap<String, Schema>,
    required: &BTreeSet<String>,
    firm: bool,
) -> Markup {
    html! {
        @for (title, schema) in fields {
            @let required = required.contains(title);
            (field(title, &below(name, title), schema, required, firm && required))
        }
    }
}

/// One labelled input: its name, what the schema declares for it, and the
/// control itself.
fn field(title: &str, name: &str, schema: &Schema, required: bool, firm: bool) -> Markup {
    let head = html! {
        span.field-name { (title) }
        @if required { span.required { "required" } }
        span.field-type { (known::summary(schema)) (hint(schema)) }
    };
    let description = html! {
        @if let Some(description) = schema.description() { span.description { (description) } }
    };
    match widget(schema) {
        Widget::Group { fields, required } => html! {
            fieldset.group {
                legend { (head) }
                (description)
                (group(name, fields, required, firm))
            }
        },
        _ => html! {
            label.field {
                span.field-head { (head) }
                (description)
                (control(name, schema, firm, None))
            }
        },
    }
}

/// A hint for how to type the value, if the type does not make it clear.
fn hint(schema: &Schema) -> &'static str {
    match widget(schema) {
        Widget::Lines(_) => " · one per line",
        Widget::Json => " · as JSON",
        _ => "",
    }
}

/// Only the control. `firm` means that the form must have a value here. The
/// browser then enforces this.
fn control(name: &str, schema: &Schema, firm: bool, current: Option<&Value>) -> Markup {
    match widget(schema) {
        Widget::Text {
            allowed: Some(allowed),
            ..
        } => {
            let current = match current {
                Some(Value::String(text)) => Some(text),
                _ => None,
            };
            choice(
                name,
                firm,
                allowed
                    .iter()
                    .map(|one| (one.as_str(), Some(one) == current)),
            )
        }
        Widget::Text { len, allowed: None } => {
            let text = match current {
                Some(Value::String(text)) => text.as_str(),
                _ => "",
            };
            // Only the minimum. HTML counts UTF-16 units but the schema
            // counts scalar values, so an HTML maximum would refuse some
            // strings that the schema accepts.
            let min = len.min().filter(|min| *min > 0);
            let needed = firm && min.is_some();
            html! {
                @if name == ROOT {
                    // The parser drops the first line break of a textarea. Thus
                    // a line break goes before the text, which can start with
                    // its own line break.
                    textarea name=(name) rows=(text.lines().count().clamp(1, 24))
                        minlength=[min] required[needed] spellcheck="false" { "\n" (text) }
                } @else {
                    input type="text" name=(name) value=(text) minlength=[min] required[needed]
                        spellcheck="false";
                }
            }
        }
        Widget::Number {
            allowed: Some(allowed),
            ..
        } => {
            let current = match current {
                Some(Value::Int(n)) => Some(n),
                _ => None,
            };
            let options: Vec<_> = allowed
                .iter()
                .map(|one| (one.to_string(), Some(one) == current))
                .collect();
            choice(
                name,
                firm,
                options.iter().map(|(one, picked)| (one.as_str(), *picked)),
            )
        }
        Widget::Number {
            range,
            allowed: None,
        } => {
            let value = match current {
                Some(Value::Int(n)) => Some(*n),
                _ => None,
            };
            let exact = |bound: Option<i64>| bound.filter(|n| (-EXACT..=EXACT).contains(n));
            html! {
                input type="number" name=(name) step="1" value=[value] min=[exact(range.min())]
                    max=[exact(range.max())] required[firm];
            }
        }
        Widget::Flag => {
            let current = match current {
                Some(Value::Bool(flag)) => Some(*flag),
                _ => None,
            };
            choice(
                name,
                firm,
                [
                    ("true", current == Some(true)),
                    ("false", current == Some(false)),
                ],
            )
        }
        Widget::Lines(_) => html! {
            textarea name=(name) rows="3" spellcheck="false" {}
        },
        Widget::Group { .. } | Widget::Json => {
            let placeholder = match schema.kind() {
                Kind::Array { .. } => "[ … ]",
                Kind::Any => "\"text\", 7, true, [ … ] or { … }",
                _ => "{ … }",
            };
            html! {
                textarea name=(name) rows="3" placeholder=(placeholder) spellcheck="false" {}
            }
        }
    }
}

/// A selection of one of `options`. Each option has a flag that is true if it
/// is the current one. No option is selected until the person selects one. A
/// firm choice starts on a blank that the browser does not submit, never on
/// the first option.
fn choice<'a>(
    name: &str,
    firm: bool,
    options: impl IntoIterator<Item = (&'a str, bool)>,
) -> Markup {
    let options: Vec<_> = options.into_iter().collect();
    let unpicked = !options.iter().any(|(_, picked)| *picked);
    html! {
        select name=(name) required[firm] {
            @if unpicked || !firm {
                option value="" selected[unpicked] { @if firm { "— choose —" } @else { "— not set —" } }
            }
            @for (option, picked) in options {
                option value=(option) selected[picked] { (option) }
            }
        }
    }
}

/// Reads the value that a typed form submitted, with the types of `schema`.
/// The ledger decides if the value conforms.
pub fn decode(schema: &Schema, fields: &Fields) -> Result<Value, Error> {
    filled(schema, ROOT, fields)
}

/// The value at `name`. A value is required there.
fn filled(schema: &Schema, name: &str, fields: &Fields) -> Result<Value, Error> {
    entered(schema, name, fields)?.map_or_else(|| blank(schema, name), Ok)
}

/// The value typed at `name`. `None` if the field is empty.
fn entered(schema: &Schema, name: &str, fields: &Fields) -> Result<Option<Value>, Error> {
    let text = fields.typed(name);
    match widget(schema) {
        Widget::Text { .. } => Ok(text.map(|text| Value::String(text.replace("\r\n", "\n")))),
        Widget::Number { .. } => text.map(|text| int(text, name)).transpose(),
        Widget::Flag => text
            .map(|text| match text {
                "true" => Ok(Value::Bool(true)),
                "false" => Ok(Value::Bool(false)),
                _ => Err(Error::Invalid(format!(
                    "{} must be true or false",
                    label(name)
                ))),
            })
            .transpose(),
        Widget::Lines(line) => {
            let items = text
                .into_iter()
                .flat_map(str::lines)
                .filter_map(|item| match line {
                    Line::Text => (!item.is_empty()).then(|| Ok(Value::String(item.to_string()))),
                    Line::Number => (!item.trim().is_empty()).then(|| int(item, name)),
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok((!items.is_empty()).then_some(Value::Array(items)))
        }
        Widget::Json => text
            .filter(|text| !text.trim().is_empty())
            .map(|text| {
                json::parse(text).map_err(|e| Error::Invalid(format!("{}: {e}", label(name))))
            })
            .transpose(),
        Widget::Group {
            fields: declared,
            required,
        } => {
            let members = declared
                .iter()
                .map(|(field, schema)| {
                    let at = below(name, field);
                    entered(schema, &at, fields).map(|value| (field, schema, at, value))
                })
                .collect::<Result<Vec<_>, _>>()?;
            if members.iter().all(|(.., value)| value.is_none()) {
                return Ok(None);
            }
            members
                .into_iter()
                .filter_map(|(field, schema, at, value)| match value {
                    Some(value) => Some(Ok((field.clone(), value))),
                    None if required.contains(field) => {
                        Some(blank(schema, &at).map(|value| (field.clone(), value)))
                    }
                    None => None,
                })
                .collect::<Result<_, _>>()
                .map(|members| Some(Value::Map(members)))
        }
    }
}

/// The value for a required field that is blank at `name`: the empty value
/// of its type, if the type has one.
fn blank(schema: &Schema, name: &str) -> Result<Value, Error> {
    let needed = || Error::Invalid(format!("{} needs a value", label(name)));
    match widget(schema) {
        Widget::Text { .. } => Ok(Value::String(String::new())),
        Widget::Lines(_) => Ok(Value::Array(Vec::new())),
        Widget::Number { .. } | Widget::Flag => Err(needed()),
        Widget::Json => match schema.kind() {
            Kind::Map { .. } => Ok(Value::Map(BTreeMap::new())),
            Kind::Array { .. } => Ok(Value::Array(Vec::new())),
            _ => Err(needed()),
        },
        Widget::Group { fields, required } => required
            .iter()
            .filter_map(|field| fields.get_key_value(field))
            .map(|(field, schema)| {
                blank(schema, &below(name, field)).map(|value| (field.clone(), value))
            })
            .collect::<Result<_, _>>()
            .map(Value::Map),
    }
}

fn int(text: &str, name: &str) -> Result<Value, Error> {
    text.trim().parse().map(Value::Int).map_err(|_| {
        Error::Invalid(format!(
            "{}: `{text}` is not a whole number an i64 holds",
            label(name)
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema(text: &str) -> Schema {
        Schema::parse(&json::parse(text).unwrap()).unwrap()
    }

    fn fields(pairs: &[(&str, &str)]) -> Fields {
        Fields(
            pairs
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        )
    }

    fn decoded(schema: &Schema, pairs: &[(&str, &str)]) -> Result<Value, String> {
        decode(schema, &fields(pairs)).map_err(|error| error.describe())
    }

    fn value(text: &str) -> Value {
        json::parse(text).unwrap()
    }

    /// A route, as the schema of a site can contain it.
    fn route() -> Schema {
        schema(
            r#"{"type": "struct", "required": ["kind"], "fields": {
                "kind": {"type": "string", "enum": ["files", "proxy"]},
                "to": {"type": "string"},
                "status": {"type": "int", "min": 0, "max": 65535},
                "strip_prefix": {"type": "bool"},
                "aliases": {"type": "array", "items": {"type": "string"}},
                "headers": {"type": "map", "values": {"type": "string"}},
                "auth": {"type": "struct", "required": ["users"], "fields": {
                    "users": {"type": "array", "items": {"type": "string"}, "min_len": 1},
                    "realm": {"type": "string"}
                }}
            }}"#,
        )
    }

    #[test]
    fn a_leaf_is_read_as_its_type() {
        assert_eq!(
            decoded(&schema(r#"{"type": "string"}"#), &[("f", "7")]),
            Ok(Value::from("7"))
        );
        assert_eq!(
            decoded(&schema(r#"{"type": "int"}"#), &[("f", " 7 ")]),
            Ok(Value::Int(7))
        );
        assert_eq!(
            decoded(&schema(r#"{"type": "bool"}"#), &[("f", "false")]),
            Ok(Value::Bool(false))
        );
    }

    #[test]
    fn a_leaf_that_is_not_its_type_is_refused() {
        assert_eq!(
            decoded(&schema(r#"{"type": "int"}"#), &[("f", "seven")]),
            Err("the value: `seven` is not a whole number an i64 holds".into())
        );
        assert_eq!(
            decoded(&schema(r#"{"type": "bool"}"#), &[("f", "yes")]),
            Err("the value must be true or false".into())
        );
        assert_eq!(
            decoded(&schema(r#"{"type": "int"}"#), &[("f", "")]),
            Err("the value needs a value".into())
        );
    }

    #[test]
    fn a_blank_string_at_the_root_is_the_empty_string() {
        assert_eq!(
            decoded(&schema(r#"{"type": "string"}"#), &[("f", "")]),
            Ok(Value::from(""))
        );
    }

    #[test]
    fn line_breaks_come_back_as_they_were_shown() {
        assert_eq!(
            decoded(&schema(r#"{"type": "string"}"#), &[("f", "a\r\nb")]),
            Ok(Value::from("a\nb"))
        );
    }

    #[test]
    fn a_struct_takes_what_was_typed_and_leaves_out_the_rest() {
        assert_eq!(
            decoded(
                &route(),
                &[
                    ("f.kind", "proxy"),
                    ("f.to", "http://127.0.0.1:8080"),
                    ("f.status", ""),
                    ("f.strip_prefix", "true"),
                    ("f.aliases", "a.example\r\n\r\nb.example\r\n"),
                    ("f.headers", r#"{"x-via": "lotus"}"#),
                    ("f.auth.users", ""),
                    ("f.auth.realm", ""),
                ]
            ),
            Ok(value(
                r#"{"kind": "proxy", "to": "http://127.0.0.1:8080", "strip_prefix": true,
                    "aliases": ["a.example", "b.example"], "headers": {"x-via": "lotus"}}"#
            ))
        );
    }

    #[test]
    fn a_nested_struct_appears_once_any_of_it_is_typed() {
        assert_eq!(
            decoded(&route(), &[("f.kind", "files"), ("f.auth.realm", "staff")]),
            Ok(value(
                r#"{"kind": "files", "auth": {"realm": "staff", "users": []}}"#
            ))
        );
        assert_eq!(
            decoded(
                &route(),
                &[("f.kind", "files"), ("f.auth.users", "alice\nbob")]
            ),
            Ok(value(
                r#"{"kind": "files", "auth": {"users": ["alice", "bob"]}}"#
            ))
        );
    }

    #[test]
    fn a_required_field_left_blank_is_the_empty_value_of_its_type() {
        let zone = schema(
            r#"{"type": "struct", "required": ["name", "records", "soa"], "fields": {
                "name": {"type": "string"},
                "records": {"type": "map"},
                "soa": {"type": "struct", "required": ["primary"], "fields": {
                    "primary": {"type": "string"}, "serial": {"type": "int"}
                }},
                "ttl": {"type": "int"}
            }}"#,
        );
        assert_eq!(
            decoded(&zone, &[]),
            Ok(value(
                r#"{"name": "", "records": {}, "soa": {"primary": ""}}"#
            ))
        );
    }

    #[test]
    fn a_required_number_left_blank_is_refused_by_name() {
        let mx = schema(
            r#"{"type": "struct", "required": ["preference"], "fields": {
                "preference": {"type": "int"}, "exchange": {"type": "string"}
            }}"#,
        );
        assert_eq!(
            decoded(&mx, &[("f.exchange", "mx.example")]),
            Err("`preference` needs a value".into())
        );
    }

    #[test]
    fn json_typed_inside_a_form_must_be_json() {
        let error = decoded(&route(), &[("f.kind", "files"), ("f.headers", "{nope")]).unwrap_err();
        assert!(error.starts_with("`headers`: not JSON"), "{error}");
    }

    #[test]
    fn a_dot_in_a_field_name_is_not_a_step_down() {
        let dotted = schema(
            r#"{"type": "struct", "fields": {
                "a.b": {"type": "string"},
                "a": {"type": "struct", "fields": {"b": {"type": "string"}}}
            }}"#,
        );
        assert_eq!(
            decoded(&dotted, &[("f.a%2Eb", "flat"), ("f.a.b", "nested")]),
            Ok(value(r#"{"a.b": "flat", "a": {"b": "nested"}}"#))
        );
        assert_eq!(label("f.a%2Eb"), "`a.b`");
    }

    #[test]
    fn what_has_no_typed_form_is_told_apart() {
        assert!(typed(&route()));
        assert!(typed(&schema(
            r#"{"type": "array", "items": {"type": "int"}}"#
        )));
        assert!(!typed(&schema(r#"{"type": "any"}"#)));
        assert!(!typed(&schema(r#"{"type": "map"}"#)));
        assert!(!typed(&schema(r#"{"type": "array"}"#)));
    }

    #[test]
    fn a_leaf_is_edited_typed_only_when_it_survives_the_trip() {
        let string = schema(r#"{"type": "string"}"#);
        assert!(edits(&string, &Value::from("a\nb")));
        assert!(!edits(&string, &Value::from("a\r\nb")));
        assert!(!edits(&string, &Value::Int(1)));
        assert!(edits(&schema(r#"{"type": "int"}"#), &Value::Int(1)));
    }

    #[test]
    fn inputs_carry_what_the_schema_restricts() {
        let page = inputs(&route(), None).into_string();
        // A required selection starts with no option selected, and the
        // browser does not submit the form in that state.
        assert!(
            page.contains(
                r#"<select name="f.kind" required><option value="" selected>— choose —</option>"#
            ),
            "{page}"
        );
        assert!(
            page.contains(r#"<select name="f.strip_prefix"><option value="" selected>— not set —"#),
            "{page}"
        );
        assert!(
            page.contains(r#"<input type="number" name="f.status" step="1" min="0" max="65535">"#),
            "{page}"
        );
        assert!(page.contains(r#"<textarea name="f.auth.users""#), "{page}");

        let port = schema(r#"{"type": "int", "min": 1, "description": "Where it listens."}"#);
        let page = inputs(&port, Some(&Value::Int(443))).into_string();
        assert!(page.contains(r#"value="443" min="1" required"#), "{page}");
    }

    #[test]
    fn an_optional_struct_can_be_left_blank_whatever_it_requires() {
        let site = schema(
            r#"{"type": "struct", "required": ["name"], "fields": {
                "name": {"type": "string", "min_len": 1},
                "owner": {"type": "struct", "required": ["id", "role"], "fields": {
                    "id": {"type": "int"},
                    "role": {"type": "string", "enum": ["admin", "guest"]}
                }}
            }}"#,
        );
        let page = inputs(&site, None).into_string();
        assert!(
            page.contains(r#"<input type="text" name="f.name" value="" minlength="1" required"#),
            "{page}"
        );
        assert!(
            page.contains(r#"<input type="number" name="f.owner.id" step="1">"#),
            "{page}"
        );
        assert!(
            page.contains(r#"<select name="f.owner.role"><option value="" selected>— not set —"#),
            "{page}"
        );
        assert_eq!(
            decoded(
                &site,
                &[("f.name", "blog"), ("f.owner.id", ""), ("f.owner.role", "")]
            ),
            Ok(value(r#"{"name": "blog"}"#))
        );
    }
}
