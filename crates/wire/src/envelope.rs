use std::collections::{BTreeMap, BTreeSet};

use cbor2::Cbor;

use crate::{
    Error,
    codec::{byte_array, serialize_byte_array},
    keys::{KeyId, Signature},
};

/// The cached state of signature verification for an envelope.
#[derive(Debug, Default, Clone, Hash, PartialEq, Eq)]
pub enum VerificationStatus {
    #[default]
    Unchecked,
    Failed {
        /// The keys with signatures that did not verify. A key is here if
        /// the trusted set does not contain it, or if its signature is not
        /// over this envelope. Never empty, because these keys are the only
        /// cause of the `Failed` status.
        failing_key_ids: BTreeSet<KeyId>,
    },
    AllMatched {
        total_weight: u32,
    },
}

impl VerificationStatus {
    /// The verified signature weight of this envelope. It is zero until
    /// verification succeeds.
    pub fn signature_weight(&self) -> u32 {
        match self {
            Self::Unchecked | Self::Failed { .. } => 0,
            Self::AllMatched { total_weight } => *total_weight,
        }
    }
}

/// The container type for a message in the ledger.
#[derive(Debug, Clone, Cbor, Hash, PartialEq, Eq)]
pub struct Envelope {
    /// The message in the envelope.
    #[cbor(key = 1)]
    payload: super::Msg,

    /// Signatures over the [`EnvelopeSignatureDigest`] of this envelope,
    /// keyed by the id of the key that made each signature.
    ///
    /// This is a map, so the set has exactly one canonical encoding, in all
    /// orders of collection. Also, one key cannot sign twice. The signed
    /// digest is calculated with this map empty.
    #[cbor(key = 2)]
    signatures: BTreeMap<KeyId, Signature>,
    /// Assertions of the time this envelope was created, signed by
    /// a TSA.
    #[cbor(key = 3)]
    timestamps: Vec<SignedTimestamp>,

    /// This is never on the wire and is not in the digest. But storage
    /// backends must persist it. See the contract of `Storage::put_envelope`
    /// in the storage crate.
    #[serde(skip)]
    verification_status: VerificationStatus,
}

impl Envelope {
    /// A new envelope that contains `payload`, with no signatures or timestamps yet.
    pub fn new(payload: super::Msg) -> Self {
        Self {
            payload,
            signatures: BTreeMap::new(),
            timestamps: Vec::new(),
            verification_status: VerificationStatus::Unchecked,
        }
    }

    /// The message in this envelope.
    pub fn payload(&self) -> &super::Msg {
        &self.payload
    }

    /// The signatures attached to this envelope, keyed by the id of the key
    /// that made each signature.
    pub fn signatures(&self) -> &BTreeMap<KeyId, Signature> {
        &self.signatures
    }

    /// The attested timestamps of this envelope.
    pub fn timestamps(&self) -> &[SignedTimestamp] {
        &self.timestamps
    }

    /// The verification status of this envelope.
    pub fn verification_status(&self) -> &VerificationStatus {
        &self.verification_status
    }

    /// The number of distinct keys with a verified signature on this envelope.
    ///
    /// It is zero until verification succeeds. Only
    /// [`VerificationStatus::AllMatched`] lets the attached signatures be
    /// counted, because it shows that all of them matched. The count is per
    /// key. Thus a key that signed twice counts once, and a padded list
    /// cannot get past a threshold that the signers do not satisfy.
    pub fn verified_signers(&self) -> u32 {
        match self.verification_status {
            VerificationStatus::AllMatched { .. } => {
                self.signatures.len().try_into().unwrap_or(u32::MAX)
            }
            VerificationStatus::Unchecked | VerificationStatus::Failed { .. } => 0,
        }
    }

    /// Records the outcome of signature verification. The status is not in
    /// the canonical encoding, so this never changes the digest of the
    /// envelope.
    pub fn set_verification_status(&mut self, status: VerificationStatus) {
        self.verification_status = status;
    }

    /// The digest of this envelope, calculated over its canonical CBOR encoding.
    ///
    /// The digest covers the whole envelope, including signatures and
    /// timestamps. Thus it changes when you attach them.
    pub fn digest(&self) -> Result<EnvelopeDigest, Error> {
        let mut hasher = blake3::Hasher::new();
        crate::encode_into(self, &mut hasher)?;
        Ok(EnvelopeDigest(hasher.finalize()))
    }

    /// The digest that the signatures of this envelope are over. It uses
    /// the same encoding as [`digest`](Self::digest), but with empty
    /// signatures. Thus a new signature does not invalidate the next one.
    ///
    /// Timestamps are *not* removed, so you must attach all timestamps
    /// before you sign the envelope.
    pub fn signature_digest(&self) -> Result<EnvelopeSignatureDigest, Error> {
        let mut hasher = blake3::Hasher::new();
        crate::encode_into(
            &SignedPortion {
                payload: &self.payload,
                signatures: BTreeMap::new(),
                timestamps: &self.timestamps,
            },
            &mut hasher,
        )?;
        Ok(EnvelopeSignatureDigest(hasher.finalize()))
    }

    /// Returns this envelope with `signature` attached under `key_id`. It
    /// replaces the previous signature of that key, if there is one.
    pub fn with_signature(mut self, key_id: KeyId, signature: Signature) -> Self {
        self.signatures.insert(key_id, signature);
        self
    }
}

/// The data that [`Envelope::signature_digest`] hashes. It has the same CBOR
/// keys as [`Envelope`], with an empty map at the signatures key. It is
/// generic, so the fields can be borrowed. The derive also emits a
/// `Deserialize`. That impl is not reachable for the reference types used
/// here, and nothing uses it.
#[derive(Cbor)]
struct SignedPortion<P, T> {
    #[cbor(key = 1)]
    payload: P,
    #[cbor(key = 2)]
    signatures: BTreeMap<KeyId, Signature>,
    #[cbor(key = 3)]
    timestamps: T,
}

/// A timestamp over an envelope, attested by a signature.
#[derive(Debug, Clone, Cbor, Hash, PartialEq, Eq)]
pub struct SignedTimestamp {}

/// A digest over the entire envelope, i.e. a message in the ledger.
///
/// Serialized as a CBOR byte string (major type 2), *not* a sequence
/// of integers. In JSON it is `ed:` followed by hex. The prefix prevents
/// confusion with the other 32-byte digests of the ledger.
#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
pub struct EnvelopeDigest(blake3::Hash);

/// Ordered by the numeric value of the digest: bytewise over the 32 bytes,
/// as a big-endian number. Fork resolution uses this as the final tie-breaker.
impl Ord for EnvelopeDigest {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl PartialOrd for EnvelopeDigest {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl serde::Serialize for EnvelopeDigest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_byte_array(self.0.as_bytes(), serializer, "ed:")
    }
}

impl<'de> serde::Deserialize<'de> for EnvelopeDigest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        byte_array(
            deserializer,
            "a 32-byte `ed:`-prefixed envelope digest",
            "ed:",
        )
        .map(Self::from_bytes)
    }
}

/// The digest that the signatures of an envelope are over.
///
/// It is different from [`EnvelopeDigest`] on purpose. The digest of an
/// envelope covers its signatures, so a signature over it is circular. It is
/// never on the wire. The signer and the verifier both derive it from the
/// envelope.
#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
pub struct EnvelopeSignatureDigest(blake3::Hash);

impl EnvelopeSignatureDigest {
    /// Returns the bytes representation of a signature digest.
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Encodes a signature digest as a lowercase-hex string.
    pub fn to_hex(&self) -> impl AsRef<str> {
        self.0.to_hex()
    }

    /// Decodes a signature digest from a bytes representation. This is for
    /// tests and tooling. Real signature digests come from
    /// [`Envelope::signature_digest`].
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(blake3::Hash::from_bytes(bytes))
    }
}

impl EnvelopeDigest {
    /// Returns the bytes representation of an envelope digest.
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Returns a slice representation of an envelope digest.
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Decodes an envelope digest from a lowercase-hex representation.
    pub fn from_hex(hex: impl AsRef<[u8]>) -> Result<Self, blake3::HexError> {
        Ok(EnvelopeDigest(blake3::Hash::from_hex(hex)?))
    }

    /// Encodes an envelope digest as a lowercase-hex string.
    pub fn to_hex(&self) -> impl AsRef<str> {
        self.0.to_hex()
    }

    /// Decodes an envelope digest from a bytes representation.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        EnvelopeDigest(blake3::Hash::from_bytes(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        keys::{Ed25519PublicKey, Ed25519Signature, Key, PublicKey},
        testutil::{assert_wire, hex, unhex},
    };

    /// The canonical encoding of an `Init` envelope with no signatures and
    /// no timestamps.
    //  a3                     map(3)
    //    01                   payload
    //      a1 01              Msg::Init
    //        a1 01            InitMsg.state
    //          a1 01 a0       FullCheckpoint { namespaces: {} }
    //    02 a0                signatures = {}
    //    03 80                timestamps = []
    const INIT_ENVELOPE: &str = "a301a101a101a101a002a00380";

    /// Round-trips the bytes, and does not construct a `Msg`, because the
    /// fields of `Msg` are private to its module.
    fn init_envelope() -> Envelope {
        crate::decode(&unhex(INIT_ENVELOPE)).unwrap()
    }

    #[test]
    fn envelope_wraps_payload_under_integer_key() {
        assert_eq!(
            hex(&crate::encode(&init_envelope()).unwrap()),
            INIT_ENVELOPE
        );
    }

    fn signature(byte: u8) -> (KeyId, Signature) {
        (
            KeyId::from_bytes([byte; 32]),
            Signature::Ed25519(Ed25519Signature::from_bytes([0xcd; 64])),
        )
    }

    /// One entry: the key id as a bare byte string, and the signature as a
    /// one-pair map with the name of its scheme.
    fn entry_hex(byte: u8) -> String {
        format!(
            "5820{}a1015840{}",
            format!("{byte:02x}").repeat(32),
            "cd".repeat(64)
        )
    }

    /// Signatures are a map (`a1` for one pair), and timestamps are an
    /// array. `SignedTimestamp` is an empty map (`a0`), so a list with one
    /// entry is `81 a0`.
    #[test]
    fn signatures_encode_as_a_map_and_timestamps_as_an_array() {
        assert_wire(&SignedTimestamp {}, "a0");

        let (id, sig) = signature(0xef);
        let signed = init_envelope().with_signature(id, sig);
        assert_wire(
            &signed,
            &format!("a301a101a101a101a002a1{}0380", entry_hex(0xef)),
        );

        let stamped = Envelope {
            timestamps: vec![SignedTimestamp {}],
            ..init_envelope()
        };
        assert_wire(&stamped, "a301a101a101a101a002a00381a0");
    }

    /// The map has one canonical encoding. Signatures are always in key-id
    /// order, in all orders of attachment, and one key cannot sign twice.
    #[test]
    fn signatures_encode_in_key_id_order_however_they_are_attached() {
        let (low, low_sig) = signature(0x11);
        let (high, high_sig) = signature(0xee);

        let ascending = init_envelope()
            .with_signature(low, low_sig)
            .with_signature(high, high_sig);
        let descending = init_envelope()
            .with_signature(high, high_sig)
            .with_signature(low, low_sig);

        assert_eq!(ascending, descending);
        assert_eq!(ascending.digest().unwrap(), descending.digest().unwrap());
        assert_wire(
            &ascending,
            &format!(
                "a301a101a101a101a002a2{}{}0380",
                entry_hex(0x11),
                entry_hex(0xee)
            ),
        );

        // A second signature from the same key replaces the first. It does not add one.
        let repeated = init_envelope()
            .with_signature(low, low_sig)
            .with_signature(low, low_sig);
        assert_eq!(repeated.signatures().len(), 1);
    }

    /// This is the purpose of the second digest. Each signer signs the same
    /// digest, for all numbers of attached signatures.
    #[test]
    fn signature_digest_ignores_attached_signatures() {
        let envelope = init_envelope();
        let unsigned = envelope.signature_digest().unwrap();

        let (a, a_sig) = signature(0x11);
        let (b, b_sig) = signature(0xee);
        let signed = envelope.with_signature(a, a_sig).with_signature(b, b_sig);
        assert_eq!(signed.signature_digest().unwrap(), unsigned);
        assert_ne!(signed.digest().unwrap(), init_envelope().digest().unwrap());
    }

    /// With no signatures attached, there is nothing to remove, so the two
    /// digests must be equal. This test makes sure that `SignedPortion` has
    /// the same encoding as `Envelope`.
    #[test]
    fn signature_digest_matches_the_digest_of_an_unsigned_envelope() {
        let envelope = init_envelope();
        assert_eq!(
            envelope.signature_digest().unwrap().as_bytes(),
            envelope.digest().unwrap().as_bytes(),
        );
    }

    /// End to end: sign the signature digest of an envelope, attach the
    /// signature under the key id of the signer, and verify it against the
    /// key with that id.
    #[test]
    fn a_signature_verifies_against_the_key_it_is_filed_under() {
        let signing = ed25519_zebra::SigningKey::from([7u8; 32]);
        let key = Key::new(
            PublicKey::Ed25519(Ed25519PublicKey::from_bytes(
                signing.verification_key().into(),
            )),
            1,
        );

        let envelope = init_envelope();
        let digest = envelope.signature_digest().unwrap();
        let signed = envelope.with_signature(
            key.id(),
            Signature::Ed25519(Ed25519Signature::from_bytes(
                signing.sign(digest.as_bytes()).to_bytes(),
            )),
        );

        let attached = signed.signatures().get(&key.id()).unwrap();
        assert_eq!(key.verify(attached, &digest), Ok(()));

        let other = Key::new(
            PublicKey::Ed25519(Ed25519PublicKey::from_bytes([0x01; 32])),
            1,
        );
        assert!(other.verify(attached, &digest).is_err());
    }

    /// Only signatures are removed. Thus a timestamp attached after signing
    /// invalidates all signatures that are already attached.
    #[test]
    fn signature_digest_covers_timestamps() {
        let stamped = Envelope {
            timestamps: vec![SignedTimestamp {}],
            ..init_envelope()
        };
        assert_ne!(
            stamped.signature_digest().unwrap(),
            init_envelope().signature_digest().unwrap(),
        );
    }

    /// The digest is blake3 over the canonical encoding of the envelope. It
    /// is not over the payload alone, and it does not depend on the order in
    /// which the fields were written.
    #[test]
    fn digest_hashes_the_canonical_encoding() {
        let envelope = init_envelope();

        assert_eq!(
            envelope.digest().unwrap().as_bytes(),
            blake3::hash(&unhex(INIT_ENVELOPE)).as_bytes(),
        );

        // Pinned, so the hashed input cannot change silently. Unlike the
        // CBOR above, this value is copied from output, not derived by hand.
        // You cannot calculate blake3 by inspection.
        assert_eq!(
            envelope.digest().unwrap().to_hex().as_ref(),
            "4f93b708887770867171b2312c947b5d72487c40a8b11d261abd6989fb297cf5",
        );
    }

    /// Streaming into the hasher must give the same bytes as collecting
    /// them. If not, the digest silently depends on the path used.
    #[test]
    fn encode_into_matches_encode() {
        let envelope = init_envelope();

        let mut streamed = Vec::new();
        crate::encode_into(&envelope, &mut streamed).unwrap();

        assert_eq!(streamed, crate::encode(&envelope).unwrap());
        assert_eq!(hex(&streamed), INIT_ENVELOPE);
    }

    /// Signatures are inside the digest, so a new signature changes it.
    #[test]
    fn digest_covers_signatures() {
        let unsigned = init_envelope();
        let (id, sig) = signature(0xef);
        let signed = init_envelope().with_signature(id, sig);

        assert_eq!(unsigned.digest().unwrap(), unsigned.digest().unwrap());
        assert_ne!(unsigned.digest().unwrap(), signed.digest().unwrap());

        // Pinned to the encoding derived by hand, not to a hash copied from output.
        assert_eq!(
            signed.digest().unwrap().as_bytes(),
            blake3::hash(&unhex(&format!(
                "a301a101a101a101a002a1{}0380",
                entry_hex(0xef)
            )))
            .as_bytes(),
        );
    }

    /// A digest is always 34 bytes: `58 20` (byte string, length 32), then
    /// the 32 bytes of the digest.
    #[test]
    fn digest_encodes_as_a_byte_string() {
        assert_wire(
            &EnvelopeDigest::from_bytes([0xab; 32]),
            &format!("5820{}", "ab".repeat(32)),
        );
        assert_wire(
            &EnvelopeDigest::from_bytes([1; 32]),
            &format!("5820{}", "01".repeat(32)),
        );
        assert_wire(
            &EnvelopeDigest::from_bytes([0; 32]),
            &format!("5820{}", "00".repeat(32)),
        );

        // The width is fixed for all content, unlike the array encoding.
        for probe in [[0u8; 32], [0x17; 32], [0x18; 32], [0xff; 32]] {
            let encoded = crate::encode(&EnvelopeDigest::from_bytes(probe)).unwrap();
            assert_eq!(encoded.len(), 34);
        }
    }

    /// The old derived impl produced an array of integers. That shape is no
    /// longer accepted. Only a byte string decodes.
    #[test]
    fn digest_rejects_wrong_shape_or_length() {
        let bad = [
            format!("9820{}", "18ab".repeat(32)), // array of 32 integers
            format!("5821{}", "ab".repeat(33)),   // 33-byte string
            "4100".to_string(),                   // 1-byte string
            "40".to_string(),                     // empty byte string
            "6161".to_string(),                   // text string
        ];
        for bad in bad {
            assert!(
                crate::decode::<EnvelopeDigest>(&unhex(&bad)).is_err(),
                "expected {bad} to be rejected",
            );
        }
    }

    /// Fork choice reads a digest as one big-endian number. Thus in `Ord`,
    /// the first byte must have priority over all bytes after it.
    #[test]
    fn digest_orders_as_a_big_endian_number() {
        let zero = EnvelopeDigest::from_bytes([0x00; 32]);
        let low = EnvelopeDigest::from_bytes({
            let mut bytes = [0xff; 32];
            bytes[0] = 0x00;
            bytes
        });
        let high = EnvelopeDigest::from_bytes({
            let mut bytes = [0x00; 32];
            bytes[0] = 0x01;
            bytes
        });

        assert!(low < high, "0x00ff… must order below 0x0100…");
        assert!(zero < low);

        let mut sorted = vec![high, low, zero];
        sorted.sort();
        assert_eq!(sorted, [zero, low, high]);
    }

    #[test]
    fn digest_hex_roundtrips() {
        let digest = EnvelopeDigest::from_bytes([0xab; 32]);
        let round = EnvelopeDigest::from_hex(digest.to_hex().as_ref()).unwrap();
        assert_eq!(round, digest);
        assert_eq!(round.as_slice(), &[0xab; 32]);
    }
}
