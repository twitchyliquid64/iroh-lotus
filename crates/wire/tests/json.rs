//! The JSON representation of wire types, for sending values over APIs.
//!
//! JSON never goes into the ledger. Digests and signatures are calculated
//! over the canonical CBOR, and the wire tests in the crate pin it. The serde
//! impls select the format with `is_human_readable()`:
//!  - Enums with short tags on the wire become adjacently tagged objects
//!    (`{"type": "int", "value": 7}`).
//!  - `#[cbor(key = ...)]` fields use their Rust names.
//!  - Byte fields (keys, signatures, digests) become lowercase hex strings.
//!    Digests that can be confused with other digests get a type prefix
//!    (`ed:`).

use std::collections::BTreeMap;
use std::fmt::Debug;

use serde::{Serialize, de::DeserializeOwned};
use wire::{
    Envelope, EnvelopeDigest, Msg,
    keys::{Ed25519PublicKey, Ed25519Signature, Key, KeyId, PublicKey, Signature},
    msg::{
        AmendNamespaceKey, AmendOp, FullCheckpoint, IncrementDecrement, InitMsg, Match,
        NamespaceKey, Predicate, Value,
    },
    subkey::{Subkey, SubkeyPath},
};

/// Asserts the exact JSON of a value, in both directions. The expected
/// string is written by hand, not copied from output. Thus an encoding
/// change fails the test, and does not silently change the representation.
#[track_caller]
fn assert_json<T>(value: &T, expected: &str)
where
    T: Serialize + DeserializeOwned + Debug + PartialEq,
{
    assert_eq!(
        serde_json::to_string(value).unwrap(),
        expected,
        "encoding of {value:?}"
    );

    let decoded: T = serde_json::from_str(expected).unwrap();
    assert_eq!(&decoded, value, "decoding of {expected}");
}

fn val(v: &str) -> Value {
    Value::String(v.to_string())
}

fn public_key() -> PublicKey {
    PublicKey::Ed25519(Ed25519PublicKey::from_bytes([0xab; 32]))
}

/// Each variant is an adjacently tagged object with its full name, not the
/// single-letter tags of the wire encoding.
#[test]
fn value_variants() {
    assert_json(&val("hi"), r#"{"type":"string","value":"hi"}"#);
    assert_json(&val(""), r#"{"type":"string","value":""}"#);
    assert_json(&Value::Int(7), r#"{"type":"int","value":7}"#);
    assert_json(&Value::Int(-1), r#"{"type":"int","value":-1}"#);
    assert_json(
        &Value::Int(i64::MAX),
        r#"{"type":"int","value":9223372036854775807}"#,
    );
    assert_json(
        &Value::Int(i64::MIN),
        r#"{"type":"int","value":-9223372036854775808}"#,
    );
    assert_json(&Value::Bool(true), r#"{"type":"bool","value":true}"#);
    assert_json(&Value::Bool(false), r#"{"type":"bool","value":false}"#);
    assert_json(&Value::Array(vec![]), r#"{"type":"array","value":[]}"#);
    assert_json(&Value::Map(BTreeMap::new()), r#"{"type":"map","value":{}}"#);
}

/// The wire tags are not used in JSON. The single-letter externally tagged
/// shape does not decode, and an unknown type name does not decode.
#[test]
fn value_rejects_the_wire_shape_and_unknown_types() {
    for bad in [
        r#"{"s":"hi"}"#,
        r#"{"i":7}"#,
        r#"{"type":"integer","value":7}"#,
    ] {
        assert!(
            serde_json::from_str::<Value>(bad).is_err(),
            "expected {bad} to be rejected",
        );
    }
}

#[test]
fn value_arrays_and_maps_nest() {
    assert_json(
        &Value::Array(vec![Value::Bool(true), Value::Array(vec![val("x")])]),
        r#"{"type":"array","value":[{"type":"bool","value":true},{"type":"array","value":[{"type":"string","value":"x"}]}]}"#,
    );
    assert_json(
        &Value::Map(BTreeMap::from([
            ("z".to_string(), val("1")),
            ("aa".to_string(), val("2")),
        ])),
        r#"{"type":"map","value":{"aa":{"type":"string","value":"2"},"z":{"type":"string","value":"1"}}}"#,
    );
}

/// The `#[cbor(key = ...)]` integer keys are only for CBOR. JSON uses the
/// Rust field names, and shows the public key as hex with its scheme.
#[test]
fn value_holds_a_key() {
    let key = Key::new(public_key(), 7).with_metadata(BTreeMap::from([(
        "operator".to_string(),
        "alice".to_string(),
    )]));

    assert_json(
        &Value::Key(key),
        &format!(
            r#"{{"type":"key","value":{{"public_key":{{"type":"ed25519","value":"{}"}},"weight":7,"metadata":{{"operator":"alice"}}}}}}"#,
            "ab".repeat(32)
        ),
    );
}

/// A whole message. The `Msg` and `AmendOp` tags are the full variant
/// names. Subkey paths are arrays of tagged segments. Unset bounds are null.
#[test]
fn msg_round_trips() {
    let msg = Msg::AmendNamespaceKey(AmendNamespaceKey {
        prev: EnvelopeDigest::from_bytes([0xab; 32]),
        key: NamespaceKey::try_new("a").unwrap(),
        path: Some(
            SubkeyPath::try_new(vec![Subkey::Key("servers".to_string()), Subkey::Index(0)])
                .unwrap(),
        ),
        op: AmendOp::IncrementDecrement(IncrementDecrement::new(5).with_min(0)),
    });

    assert_json(
        &msg,
        &format!(
            r#"{{"type":"amend_namespace_key","value":{{"prev":"ed:{}","key":"a","path":[{{"type":"key","value":"servers"}},{{"type":"index","value":0}}],"op":{{"type":"increment_decrement","value":{{"delta":5,"min":0,"max":null}}}}}}}}"#,
            "ab".repeat(32)
        ),
    );
}

/// A predicate is a list of conditions. The path of a condition is null
/// for the entry itself.
#[test]
fn delete_matching_round_trips() {
    let predicate = Predicate::try_new(vec![
        Match::at(
            SubkeyPath::try_new(vec![Subkey::Key("id".to_string())]).unwrap(),
            Value::String("x".to_string()),
        ),
        Match::entry(Value::Int(3)),
    ])
    .unwrap();
    assert_json(
        &AmendOp::DeleteMatching(predicate),
        r#"{"type":"delete_matching","value":[{"path":[{"type":"key","value":"id"}],"value":{"type":"string","value":"x"}},{"path":null,"value":{"type":"int","value":3}}]}"#,
    );
}

/// Key ids serialize as hex strings. JSON object keys must be strings, so
/// this is necessary to show a signature map with key ids as keys in JSON.
#[test]
fn envelope_round_trips() {
    let envelope = Envelope::new(Msg::Init(InitMsg {
        state: FullCheckpoint::default(),
    }))
    .with_signature(
        KeyId::from_bytes([0xef; 32]),
        Signature::Ed25519(Ed25519Signature::from_bytes([0xcd; 64])),
    );

    assert_json(
        &envelope,
        &format!(
            r#"{{"payload":{{"type":"init","value":{{"state":{{"namespaces":{{}}}}}}}},"signatures":{{"{}":{{"type":"ed25519","value":"{}"}}}},"timestamps":[]}}"#,
            "ef".repeat(32),
            "cd".repeat(64)
        ),
    );
}

/// The digest has an `ed:` type prefix. Thus a digest of one type in the
/// place of a different type fails to parse. It does not resolve to the
/// wrong item.
#[test]
fn digests_encode_as_prefixed_lowercase_hex() {
    assert_json(
        &EnvelopeDigest::from_bytes([0xab; 32]),
        &format!("\"ed:{}\"", "ab".repeat(32)),
    );
}

/// Hex decodes in upper or lower case. Only the encoding is always
/// lowercase. The prefix must be exact.
#[test]
fn json_hex_decodes_either_case() {
    let upper = format!("\"ed:{}\"", "AB".repeat(32));
    let decoded: EnvelopeDigest = serde_json::from_str(&upper).unwrap();
    assert_eq!(decoded, EnvelopeDigest::from_bytes([0xab; 32]));
}

#[test]
fn json_hex_rejects_wrong_shape_length_or_prefix() {
    let bad = [
        format!("\"ed:{}\"", "ab".repeat(31)),         // too short
        format!("\"ed:{}\"", "ab".repeat(33)),         // too long
        format!("\"ed:{}zz\"", "ab".repeat(31)),       // right length, not hex
        format!("\"ed:+{}b\"", "ab".repeat(31)), // right length, but a sign is not a hex digit
        format!("\"{}\"", "ab".repeat(32)),      // bare hex, no prefix
        format!("\"sd:{}\"", "ab".repeat(32)),   // another digest's prefix
        format!("\"ED:{}\"", "ab".repeat(32)),   // the prefix is verbatim, not case-folded
        serde_json::to_string(&[0xabu8; 32]).unwrap(), // array of integers
        "\"\"".to_string(),
    ];
    for bad in bad {
        assert!(
            serde_json::from_str::<EnvelopeDigest>(&bad).is_err(),
            "expected {bad} to be rejected",
        );
    }
}
