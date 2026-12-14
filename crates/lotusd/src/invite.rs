//! The out-of-band part of joining a cluster: one string that an operator
//! copies from a running node to a blank node.
//!
//! An invite contains:
//!  - The sponsor: its node id and the endpoint to dial.
//!  - The root that the joiner builds on.
//!  - The bearer token that the sponsor uses to admit the joiner.
//!
//! iroh authenticates the connection against the endpoint id. The joiner
//! checks the first envelope against the root digest. With these two
//! checks, the joiner knows that it reached the correct cluster before it
//! trusts a key that the chain installs.
//!
//! The text form is a fixed prefix, followed by the canonical CBOR of the
//! invite in unpadded lower-case base32. The result is one word, which
//! stays intact in a chat message, in a terminal and after a double-click.

use core::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cbor2::Cbor;
use data_encoding::BASE32_NOPAD;
use iroh::EndpointAddr;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use wire::{EnvelopeDigest, KeyId};

/// The prefix of every invite text. The digit is the format version. If this
/// build cannot read a text, decoding fails on the prefix, not on the CBOR.
pub const PREFIX: &str = "lotus1";

/// The invite format that this build supports. An invite must match it exactly.
pub const VERSION: u32 = 1;

/// The bearer token that a sponsor uses to admit a joiner. It is 32 random
/// bytes. The sponsor makes a new token for each invite and deletes it
/// when it is redeemed.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Token([u8; 32]);

impl Token {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Whether `other` is this token. The comparison takes the same time,
    /// whichever byte is different first. A redeem gives an attacker one
    /// chance to compare against a token that it did not see, and the
    /// attacker must learn nothing from it.
    pub fn matches(&self, other: &Token) -> bool {
        self.0
            .iter()
            .zip(other.0.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}

impl fmt::Debug for Token {
    /// Never shows the bytes: a token in a log is a leaked token.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

impl Serialize for Token {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Token {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BytesVisitor;

        impl serde::de::Visitor<'_> for BytesVisitor {
            type Value = Token;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 32-byte token")
            }

            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Token, E> {
                <[u8; 32]>::try_from(bytes)
                    .map(Token)
                    .map_err(|_| E::invalid_length(bytes.len(), &self))
            }
        }

        deserializer.deserialize_bytes(BytesVisitor)
    }
}

/// All the data that a blank node needs to join: the node to dial, the
/// data to expect from that node, and the token that admits the blank node.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Invite {
    /// Must equal [`VERSION`] exactly.
    #[cbor(key = 1)]
    pub version: u32,
    /// The node id of the sponsor. This is the key that signs the admission.
    /// The joiner checks that the pulled chain trusts this key.
    #[cbor(key = 2)]
    pub sponsor: KeyId,
    /// The address of the sponsor. Its endpoint id is the trust anchor:
    /// iroh refuses a connection to a different peer under this address.
    #[cbor(key = 3)]
    pub endpoint: EndpointAddr,
    /// The oldest envelope that the sponsor holds. The joiner uses it as the
    /// root of its chain. The invite pins it, so the sponsor cannot send a
    /// different root from the root that the operator saw in the invite.
    #[cbor(key = 4)]
    pub root: EnvelopeDigest,
    #[cbor(key = 5)]
    pub token: Token,
    /// The time when the sponsor stops accepting the token, in milliseconds
    /// since the unix epoch, by the sponsor clock. For information only: the
    /// sponsor enforces the expiry. This field only lets a joiner report why
    /// it was refused.
    #[cbor(key = 6)]
    pub expires_at_millis: i64,
}

impl Invite {
    /// The invite as one word: [`PREFIX`], followed by the canonical CBOR in
    /// lower-case unpadded base32.
    pub fn encode(&self) -> Result<String, wire::Error> {
        let body = wire::encode(self)?;
        Ok(format!(
            "{PREFIX}{}",
            BASE32_NOPAD.encode(&body).to_ascii_lowercase()
        ))
    }

    /// Decodes the text that [`encode`](Self::encode) wrote. Whitespace
    /// around the word is ignored. Any other change to the word is an error.
    pub fn decode(text: &str) -> Result<Self, DecodeError> {
        let body = text
            .trim()
            .strip_prefix(PREFIX)
            .ok_or(DecodeError::Prefix)?;
        let bytes = BASE32_NOPAD
            .decode(body.to_ascii_uppercase().as_bytes())
            .map_err(|_| DecodeError::Base32)?;
        let invite: Invite = wire::decode(&bytes).map_err(DecodeError::Wire)?;
        if invite.version != VERSION {
            return Err(DecodeError::Version(invite.version));
        }
        Ok(invite)
    }

    /// The time until the invite expires, by this clock. It is zero after
    /// the invite expires.
    pub fn expires_in(&self, now: SystemTime) -> Duration {
        let now = now.duration_since(UNIX_EPOCH).map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        });
        Duration::from_millis(u64::try_from(self.expires_at_millis - now).unwrap_or(0))
    }
}

/// The reason that a text is not an invite.
#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("not an invite: expected it to start with `{PREFIX}`")]
    Prefix,
    #[error("not an invite: the text after `{PREFIX}` is not base32")]
    Base32,
    #[error("not an invite: the encoded invite does not decode")]
    Wire(#[source] wire::Error),
    #[error("the invite is format version {0}; this build speaks version {VERSION}")]
    Version(u32),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invite() -> Invite {
        Invite {
            version: VERSION,
            sponsor: KeyId::from_bytes([7; 32]),
            endpoint: EndpointAddr::new(iroh::SecretKey::from_bytes(&[9; 32]).public()),
            root: EnvelopeDigest::from_bytes([3; 32]),
            token: Token::from_bytes([5; 32]),
            expires_at_millis: 1_700_000_000_000,
        }
    }

    #[test]
    fn an_invite_round_trips_as_one_lower_case_word() {
        let text = invite().encode().unwrap();
        assert!(text.starts_with(PREFIX));
        assert!(
            text.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
            "{text}"
        );
        assert_eq!(Invite::decode(&text).unwrap(), invite());
        assert_eq!(Invite::decode(&format!("  {text}\n")).unwrap(), invite());
    }

    #[test]
    fn a_token_travels_as_a_byte_string() {
        let text = invite().encode().unwrap();
        let bytes = BASE32_NOPAD
            .decode(text[PREFIX.len()..].to_ascii_uppercase().as_bytes())
            .unwrap();
        // `58 20` is a 32-byte string; the token would be 32 ints without
        // the custom impl.
        let needle: Vec<u8> = [0x58, 0x20].into_iter().chain([5u8; 32]).collect();
        assert!(bytes.windows(needle.len()).any(|w| w == needle));
    }

    #[test]
    fn a_wrong_prefix_or_body_is_refused() {
        assert!(matches!(
            Invite::decode("lotus2abc"),
            Err(DecodeError::Prefix)
        ));
        assert!(matches!(Invite::decode("abc"), Err(DecodeError::Prefix)));
        assert!(matches!(
            Invite::decode("lotus1!!!"),
            Err(DecodeError::Base32)
        ));
        assert!(matches!(
            Invite::decode("lotus1aaaa"),
            Err(DecodeError::Wire(_))
        ));
    }

    #[test]
    fn a_future_version_is_refused_by_number() {
        let mut future = invite();
        future.version = VERSION + 1;
        let text = future.encode().unwrap();
        assert!(matches!(
            Invite::decode(&text),
            Err(DecodeError::Version(v)) if v == VERSION + 1
        ));
    }

    #[test]
    fn tokens_compare_whole() {
        let a = Token::from_bytes([1; 32]);
        let mut b = [1; 32];
        b[31] = 2;
        assert!(a.matches(&a));
        assert!(!a.matches(&Token::from_bytes(b)));
        assert_eq!(format!("{a:?}"), "Token(..)");
    }

    #[test]
    fn expiry_counts_down_to_zero() {
        let invite = invite();
        let at = |millis: u64| UNIX_EPOCH + Duration::from_millis(millis);
        assert_eq!(
            invite.expires_in(at(1_700_000_000_000 - 1_500)),
            Duration::from_millis(1_500)
        );
        assert_eq!(invite.expires_in(at(1_700_000_000_000)), Duration::ZERO);
        assert_eq!(invite.expires_in(at(1_800_000_000_000)), Duration::ZERO);
    }
}
