//! The signing primitives in an envelope.
//!
//! Verification uses the ZIP 215 rules, through `ed25519-zebra`. The
//! "Signature verification" section of AGENTS.md tells why this crate uses
//! that rule set.

use core::{fmt, str::FromStr};
use std::collections::BTreeMap;

use cbor2::Cbor;
use ed25519_zebra::{Signature as ZebraSignature, VerificationKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{
    codec::{byte_array, decode_hex, dual_repr, serialize_byte_array},
    envelope::EnvelopeSignatureDigest,
};

/// An entry in the trusted key set of the ledger. It contains the key
/// material, the weight of its signatures, and the data that the operator
/// records with it.
#[derive(Debug, Clone, Cbor, Hash, PartialEq, Eq)]
pub struct Key {
    /// The key material that signatures are checked against.
    #[cbor(key = 1)]
    public_key: PublicKey,
    /// The weight that a signature by this key adds to the weight of an envelope.
    #[cbor(key = 2)]
    weight: u32,
    /// Free-form annotations, for example an operator name, a rotation date,
    /// or a hardware token serial. This crate does not interpret them.
    #[cbor(key = 3)]
    metadata: BTreeMap<String, String>,
}

impl Key {
    /// A key with weight `weight` and no metadata.
    pub fn new(public_key: PublicKey, weight: u32) -> Self {
        Self {
            public_key,
            weight,
            metadata: BTreeMap::new(),
        }
    }

    /// Returns this key with `metadata`.
    pub fn with_metadata(mut self, metadata: BTreeMap<String, String>) -> Self {
        self.metadata = metadata;
        self
    }

    /// The key material that signatures are checked against.
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// The weight that a signature by this key adds to the weight of an envelope.
    pub fn weight(&self) -> u32 {
        self.weight
    }

    /// The annotations recorded for this key.
    pub fn metadata(&self) -> &BTreeMap<String, String> {
        &self.metadata
    }

    /// The id that refers to this key. See [`PublicKey::id`].
    pub fn id(&self) -> KeyId {
        self.public_key.id()
    }

    /// Verifies `signature` over `digest` against the material of this key.
    pub fn verify(
        &self,
        signature: &Signature,
        digest: &EnvelopeSignatureDigest,
    ) -> Result<(), SignatureError> {
        self.public_key.verify(signature, digest)
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (weight {})", self.public_key, self.weight)
    }
}

/// The key material, in the scheme that made it.
///
/// `dual_repr!` below defines the serde representations: integer tags on
/// the wire, and adjacently tagged full names in JSON.
#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
pub enum PublicKey {
    Ed25519(Ed25519PublicKey),
}

dual_repr! {
    PublicKey {
        Ed25519(Ed25519PublicKey) = 1 | "ed25519",
    }
}

impl PublicKey {
    /// The id that refers to a key: blake3 over the canonical encoding of
    /// the *public key*. The encoding includes the scheme tag, so two
    /// schemes can never have the same id, also if their bytes are equal.
    ///
    /// The id is not over the whole [`Key`], on purpose. If it were, a new
    /// weight or new metadata would change the id. Then all signatures that
    /// already name the key would refer to no key.
    ///
    /// This is consensus-critical. Nodes that derive different ids resolve
    /// different keys for the same signature.
    pub fn id(&self) -> KeyId {
        let mut hasher = blake3::Hasher::new();
        crate::encode_into(self, &mut hasher).expect(
            "a PublicKey is a fixed-width byte string under a scheme tag; encoding cannot fail",
        );
        KeyId(hasher.finalize())
    }

    /// Verifies `signature` over `digest`.
    ///
    /// Currently each type has one variant, so a key and a signature of
    /// different schemes cannot occur together. A second scheme makes this
    /// match non-exhaustive. The decision for that case belongs here.
    pub fn verify(
        &self,
        signature: &Signature,
        digest: &EnvelopeSignatureDigest,
    ) -> Result<(), SignatureError> {
        self.verify_message(signature, digest.as_bytes())
    }

    /// Verifies `signature` over the bytes `message`, under the same rules
    /// as [`verify`](Self::verify). It is for signed data outside the
    /// ledger, such as a delegation. Such data must start with a context
    /// that no other signed data starts with.
    pub fn verify_message(
        &self,
        signature: &Signature,
        message: &[u8],
    ) -> Result<(), SignatureError> {
        match (self, signature) {
            (Self::Ed25519(key), Signature::Ed25519(signature)) => {
                key.verify_message(signature, message)
            }
        }
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519(key) => write!(f, "ed25519:{key}"),
        }
    }
}

/// Parses the output of `Display`: `ed25519:` then the 64 hex digits of the
/// key, in upper or lower case.
impl FromStr for PublicKey {
    type Err = PublicKeyParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (scheme, key) = text.split_once(':').ok_or(PublicKeyParseError::NoScheme)?;
        match scheme {
            "ed25519" => decode_hex(key)
                .map(|bytes| Self::Ed25519(Ed25519PublicKey::from_bytes(bytes)))
                .ok_or(PublicKeyParseError::BadKey { scheme: "ed25519" }),
            scheme => Err(PublicKeyParseError::UnknownScheme(scheme.to_owned())),
        }
    }
}

/// The reason that text did not parse as a [`PublicKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublicKeyParseError {
    /// There is no `scheme:` before the key material.
    NoScheme,
    /// A scheme that this build does not know.
    UnknownScheme(String),
    /// Key material that is not hex of the width of the scheme.
    BadKey { scheme: &'static str },
}

impl fmt::Display for PublicKeyParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoScheme => f.write_str("no scheme; write a key as ed25519:<64 hex digits>"),
            Self::UnknownScheme(scheme) => {
                write!(
                    f,
                    "`{scheme}` is not a key scheme; the one known is ed25519"
                )
            }
            Self::BadKey { scheme } => match *scheme {
                "ed25519" => f.write_str("an ed25519 key is 64 hex digits"),
                scheme => write!(f, "not a {scheme} key"),
            },
        }
    }
}

impl core::error::Error for PublicKeyParseError {}

/// A short, stable reference to a [`Key`].
///
/// An envelope names the key that signed it by id. It does not contain the
/// key. For Ed25519 this saves nothing, because the key and the id are both
/// 32 bytes. But a post-quantum public key can be kilobytes, and without ids
/// each envelope that it signs contains a copy. The ledger resolves an id
/// to a key. The trusted key set is ordinary ledger state, and a verifier
/// must already read it to get the weight of the key.
///
/// Serialized as a CBOR byte string (major type 2), *not* a sequence of
/// integers.
#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
pub struct KeyId(blake3::Hash);

impl KeyId {
    /// The bytes representation of a key id.
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Encodes a key id as a lowercase-hex string.
    pub fn to_hex(&self) -> impl AsRef<str> {
        self.0.to_hex()
    }

    /// Decodes a key id from a hex representation, in upper or lower case.
    pub fn from_hex(hex: impl AsRef<[u8]>) -> Result<Self, blake3::HexError> {
        Ok(Self(blake3::Hash::from_hex(hex)?))
    }

    /// Decodes a key id from a bytes representation. Real key ids come from
    /// [`Key::id`]. This function is for tooling and decoding.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(blake3::Hash::from_bytes(bytes))
    }
}

/// Ordered bytewise, so a key set can be a `BTreeMap` with the id as key.
impl Ord for KeyId {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl PartialOrd for KeyId {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.to_hex().as_ref())
    }
}

impl Serialize for KeyId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_byte_array(self.as_bytes(), serializer, "")
    }
}

impl<'de> Deserialize<'de> for KeyId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        byte_array(deserializer, "a 32-byte key id", "").map(Self::from_bytes)
    }
}

/// A signature over an [`EnvelopeSignatureDigest`].
///
/// `dual_repr!` below defines the serde representations: integer tags on
/// the wire, and adjacently tagged full names in JSON.
#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
pub enum Signature {
    Ed25519(Ed25519Signature),
}

dual_repr! {
    Signature {
        Ed25519(Ed25519Signature) = 1 | "ed25519",
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519(signature) => write!(f, "ed25519:{signature}"),
        }
    }
}

/// An Ed25519 public key, stored as the 32 bytes that arrived.
///
/// Serialized as a CBOR byte string (major type 2), *not* a sequence of
/// integers.
///
/// Decoding does not check the bytes against the curve. Under ZIP 215, a
/// key that does not decompress makes the *signature* invalid. All nodes
/// give such an envelope a weight of zero. If decoding refused the key, some
/// nodes could not decode the envelope. ZIP 215 exists to prevent this type
/// of disagreement.
#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ed25519PublicKey([u8; 32]);

impl Ed25519PublicKey {
    /// Wraps the 32 bytes of an Ed25519 public key.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The bytes representation of the key.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Verifies `signature` over `digest` under the ZIP 215 rules.
    pub fn verify(
        &self,
        signature: &Ed25519Signature,
        digest: &EnvelopeSignatureDigest,
    ) -> Result<(), SignatureError> {
        self.verify_message(signature, digest.as_bytes())
    }

    /// Verifies `signature` over the bytes `message` under the ZIP 215 rules.
    pub fn verify_message(
        &self,
        signature: &Ed25519Signature,
        message: &[u8],
    ) -> Result<(), SignatureError> {
        VerificationKey::try_from(self.0)
            .map_err(SignatureError::Ed25519)?
            .verify(&ZebraSignature::from_bytes(signature.as_bytes()), message)
            .map_err(SignatureError::Ed25519)
    }
}

impl fmt::Display for Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl Serialize for Ed25519PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_byte_array(&self.0, serializer, "")
    }
}

impl<'de> Deserialize<'de> for Ed25519PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        byte_array(deserializer, "a 32-byte ed25519 public key", "").map(Self)
    }
}

/// An Ed25519 signature, stored as the 64 bytes that arrived.
///
/// Serialized as a CBOR byte string (major type 2), *not* a sequence of
/// integers.
#[derive(Copy, Clone, Hash, PartialEq, Eq)]
pub struct Ed25519Signature([u8; 64]);

impl Ed25519Signature {
    /// Wraps the 64 bytes of an Ed25519 signature.
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// The bytes representation of the signature.
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

/// Written by hand, because `[u8; 64]` prints as 64 separate integers.
impl fmt::Debug for Ed25519Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519Signature({self})")
    }
}

impl fmt::Display for Ed25519Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl Serialize for Ed25519Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_byte_array(&self.0, serializer, "")
    }
}

impl<'de> Deserialize<'de> for Ed25519Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        byte_array(deserializer, "a 64-byte ed25519 signature", "").map(Self)
    }
}

/// The reason that a signature did not verify.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureError {
    /// Ed25519 verification failed under the ZIP 215 rules. This error
    /// covers a malformed key and also a signature that does not match.
    Ed25519(ed25519_zebra::Error),
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureError::Ed25519(_) => f.write_str("ed25519 signature did not verify"),
        }
    }
}

impl core::error::Error for SignatureError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            SignatureError::Ed25519(err) => Some(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use ed25519_zebra::SigningKey;

    use super::*;
    use crate::testutil::assert_wire;

    fn signing_key() -> SigningKey {
        SigningKey::from([7u8; 32])
    }

    fn digest() -> EnvelopeSignatureDigest {
        EnvelopeSignatureDigest::from_bytes([0x5a; 32])
    }

    fn sign(key: &SigningKey, digest: &EnvelopeSignatureDigest) -> Signature {
        Signature::Ed25519(Ed25519Signature::from_bytes(
            key.sign(digest.as_bytes()).to_bytes(),
        ))
    }

    fn public_key(key: &SigningKey) -> PublicKey {
        PublicKey::Ed25519(Ed25519PublicKey::from_bytes(key.verification_key().into()))
    }

    /// `a1 01` is the one-pair map with the tag of the Ed25519 variant.
    /// `5820` and `5840` are the byte strings, not arrays of integers.
    #[test]
    fn keys_and_signatures_encode_as_byte_strings() {
        assert_wire(
            &PublicKey::Ed25519(Ed25519PublicKey::from_bytes([0xab; 32])),
            &format!("a1015820{}", "ab".repeat(32)),
        );
        assert_wire(
            &Signature::Ed25519(Ed25519Signature::from_bytes([0xcd; 64])),
            &format!("a1015840{}", "cd".repeat(64)),
        );
    }

    #[test]
    fn a_public_key_reads_back_what_it_displays() {
        let key = public_key(&signing_key());
        assert_eq!(key.to_string().parse::<PublicKey>(), Ok(key));
        assert_eq!(
            format!("ed25519:{}", "AB".repeat(32)).parse::<PublicKey>(),
            Ok(PublicKey::Ed25519(Ed25519PublicKey::from_bytes([0xab; 32])))
        );
    }

    #[test]
    fn text_that_is_not_a_public_key_is_refused() {
        let bad_key = Err(PublicKeyParseError::BadKey { scheme: "ed25519" });
        assert_eq!(
            "ab".repeat(32).parse::<PublicKey>(),
            Err(PublicKeyParseError::NoScheme)
        );
        assert_eq!(
            format!("rsa:{}", "ab".repeat(32)).parse::<PublicKey>(),
            Err(PublicKeyParseError::UnknownScheme("rsa".to_owned()))
        );
        for key in [
            "ab".repeat(31),
            "ab".repeat(33),
            "a".repeat(63),
            format!("{}zz", "ab".repeat(31)),
            String::new(),
        ] {
            assert_eq!(
                format!("ed25519:{key}").parse::<PublicKey>(),
                bad_key,
                "{key}"
            );
        }
    }

    #[test]
    fn key_ids_encode_as_byte_strings() {
        assert_wire(
            &KeyId::from_bytes([0xef; 32]),
            &format!("5820{}", "ef".repeat(32)),
        );
    }

    #[test]
    fn key_id_hex_roundtrips() {
        let id = KeyId::from_bytes([0xab; 32]);
        let round = KeyId::from_hex(id.to_hex().as_ref()).unwrap();
        assert_eq!(round, id);
        assert_eq!(round.as_bytes(), &[0xab; 32]);
    }

    /// Ids come from text that a person types, for example an argument or a
    /// config file. Thus uppercase decodes, and only a wrong shape is refused.
    #[test]
    fn key_id_hex_takes_either_case_and_refuses_the_rest() {
        assert_eq!(
            KeyId::from_hex("AB".repeat(32)).unwrap(),
            KeyId::from_bytes([0xab; 32]),
        );
        assert!(KeyId::from_hex("ab".repeat(31)).is_err());
        assert!(KeyId::from_hex("ab".repeat(33)).is_err());
        assert!(KeyId::from_hex(format!("{}zz", "ab".repeat(31))).is_err());
        assert!(KeyId::from_hex("").is_err());
    }

    /// Ids are derived, never assigned. The same key always gives the same
    /// id, and different keys never have the same id.
    #[test]
    fn key_ids_are_derived_from_the_public_key() {
        let public_key = PublicKey::Ed25519(Ed25519PublicKey::from_bytes([0xab; 32]));

        assert_eq!(public_key.id(), public_key.id());
        assert_ne!(
            public_key.id(),
            PublicKey::Ed25519(Ed25519PublicKey::from_bytes([0xac; 32])).id()
        );

        // Pinned against the rule (blake3 over the canonical encoding), not
        // against a constant copied from output.
        assert_eq!(
            public_key.id().as_bytes(),
            blake3::hash(&crate::encode(&public_key).unwrap()).as_bytes(),
        );
    }

    /// Weight and metadata are not in the id. Thus a key can get a new
    /// weight or new annotations, and signatures that already name it stay
    /// valid references.
    #[test]
    fn re_weighting_a_key_does_not_change_its_id() {
        let public_key = PublicKey::Ed25519(Ed25519PublicKey::from_bytes([0xab; 32]));
        let key = Key::new(public_key, 1);

        let heavier = Key::new(public_key, 9).with_metadata(BTreeMap::from([(
            "operator".to_string(),
            "alice".to_string(),
        )]));

        assert_ne!(key, heavier);
        assert_eq!(key.id(), heavier.id());
        assert_eq!(key.id(), public_key.id());
    }

    /// The key material is at key `01`, the weight at `02`, and the metadata
    /// map at `03`.
    #[test]
    fn a_key_encodes_its_weight_and_metadata() {
        assert_wire(
            &Key::new(
                PublicKey::Ed25519(Ed25519PublicKey::from_bytes([0xab; 32])),
                7,
            ),
            &format!("a301a1015820{}020703a0", "ab".repeat(32)),
        );
    }

    #[test]
    fn decoding_rejects_the_wrong_length() {
        let short = format!("a101581f{}", "ab".repeat(31));
        assert!(crate::decode::<PublicKey>(&crate::testutil::unhex(&short)).is_err());
    }

    #[test]
    fn a_signature_verifies_under_its_own_key() {
        let key = signing_key();
        assert_eq!(
            public_key(&key).verify(&sign(&key, &digest()), &digest()),
            Ok(())
        );
    }

    #[test]
    fn a_signature_over_another_digest_does_not_verify() {
        let key = signing_key();
        let signature = sign(&key, &EnvelopeSignatureDigest::from_bytes([0x01; 32]));
        assert!(public_key(&key).verify(&signature, &digest()).is_err());
    }

    /// A key that is not a curve point decodes correctly and fails
    /// verification. It must never be a decode error. See
    /// [`Ed25519PublicKey`]. `[0xab; 32]` does not decompress. The wire test
    /// above encodes the same key.
    #[test]
    fn a_malformed_key_decodes_and_fails_verification() {
        let encoded = format!("a1015820{}", "ab".repeat(32));
        let key: PublicKey = crate::decode(&crate::testutil::unhex(&encoded)).unwrap();

        let signature = sign(&signing_key(), &digest());
        assert_eq!(
            key.verify(&signature, &digest()),
            Err(SignatureError::Ed25519(
                ed25519_zebra::Error::MalformedPublicKey
            ))
        );
    }
}
