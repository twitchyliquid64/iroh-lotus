//! The messages that peers send, in the order of a pull session.
//!
//! All messages are canonical CBOR with integer keys. They use
//! [`wire::encode`] and [`wire::decode`], as the ledger wire does.
//! Envelopes are sent only as their canonical encoding. A receiver
//! calculates the digests and verifies the signatures again. The
//! verification status (`#[serde(skip)]` in [`wire`]) and the `StoredAt`
//! of a node are never sent.

use core::fmt;

use cbor2::Cbor;
use wire::{Envelope, EnvelopeDigest};

/// The first frame of each side: the protocol version and the current HEAD.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Hello {
    /// Must equal [`PROTOCOL_VERSION`](crate::PROTOCOL_VERSION) exactly.
    #[cbor(key = 1)]
    pub version: u32,
    /// The current canonical head of this node.
    #[cbor(key = 2)]
    pub head: EnvelopeDigest,
    /// The software version of the node, for people. It is shown, but never
    /// compared. It is `None` from a node that is too old to send it. Such a
    /// node also ignores it, so this field did not need a protocol bump.
    #[cbor(key = 3)]
    pub software: Option<String>,
}

/// A sample of the canonical path of the puller, newest first (see
/// [`locator::sample`](crate::locator::sample)). It asks the server where
/// the paths diverge.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct FindSplit {
    #[cbor(key = 1)]
    pub locator: Vec<EnvelopeDigest>,
}

/// The newest locator entry on the canonical path of the server. The
/// stream that follows starts immediately after it.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct Split {
    #[cbor(key = 1)]
    pub at: EnvelopeDigest,
}

/// No locator entry is in the log of the server. The chains have no common
/// entry. Only checkpoint sync could continue, and it is not built yet.
#[derive(Debug, Copy, Clone, Default, Cbor, PartialEq, Eq)]
pub struct NoSplit {}

/// One parent-first run of the canonical path of the server. It is never
/// empty, and never more than [`MAX_BATCH_ENVELOPES`](crate::MAX_BATCH_ENVELOPES).
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Envelopes {
    #[cbor(key = 1)]
    pub batch: Vec<Envelope>,
}

/// Ends the stream cleanly. It contains no data. The puller calculated the
/// digest of each envelope that it ingested, so it already knows its new
/// head. This marker only shows the difference between a finished stream
/// and a connection that failed before the end.
#[derive(Debug, Copy, Clone, Default, Cbor, PartialEq, Eq)]
pub struct CaughtUp {}

/// A node tells a peer that its canonical head moved. This is not part of a
/// pull session. It is sent alone on a separate stream. If the head is
/// different from the head of the peer, the peer opens a session to catch up.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct Announce {
    /// The new canonical head of the announcing node.
    #[cbor(key = 1)]
    pub head: EnvelopeDigest,
}

/// A frame on the peer wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hello(Hello),
    FindSplit(FindSplit),
    Split(Split),
    NoSplit(NoSplit),
    Envelopes(Envelopes),
    CaughtUp(CaughtUp),
    Announce(Announce),
}

/// Implements the wire representation of an enum with only newtype variants.
/// The representation is a one-pair map with an integer tag (`{1: …}`).
/// [`wire`] uses the same shape for its message enums. Unlike `dual_repr!`
/// in `wire`, there is no human-readable form, because these messages occur
/// only on the peer wire.
macro_rules! wire_tags {
    ($name:ident { $($variant:ident($ty:ty) = $tag:literal),+ $(,)? }) => {
        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(
                &self,
                serializer: S,
            ) -> ::core::result::Result<S::Ok, S::Error> {
                use ::serde::ser::SerializeMap as _;
                let mut map = serializer.serialize_map(Some(1))?;
                match self {
                    $($name::$variant(v) => map.serialize_entry::<u64, $ty>(&$tag, v)?,)+
                }
                map.end()
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(
                deserializer: D,
            ) -> ::core::result::Result<Self, D::Error> {
                struct WireVisitor;

                impl<'de> ::serde::de::Visitor<'de> for WireVisitor {
                    type Value = $name;

                    fn expecting(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                        f.write_str(concat!("a one-pair map tagging a ", stringify!($name)))
                    }

                    fn visit_map<A: ::serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> ::core::result::Result<Self::Value, A::Error> {
                        let tag = map
                            .next_key::<u64>()?
                            .ok_or_else(|| ::serde::de::Error::invalid_length(0, &self))?;
                        let value = match tag {
                            $($tag => $name::$variant(map.next_value()?),)+
                            _ => {
                                return Err(::serde::de::Error::invalid_value(
                                    ::serde::de::Unexpected::Unsigned(tag),
                                    &self,
                                ));
                            }
                        };
                        match map.next_key::<::serde::de::IgnoredAny>()? {
                            None => Ok(value),
                            Some(_) => Err(::serde::de::Error::invalid_length(2, &self)),
                        }
                    }
                }

                deserializer.deserialize_map(WireVisitor)
            }
        }
    };
}

wire_tags! {
    Message {
        Hello(Hello) = 1,
        FindSplit(FindSplit) = 2,
        Split(Split) = 3,
        NoSplit(NoSplit) = 4,
        Envelopes(Envelopes) = 5,
        CaughtUp(CaughtUp) = 6,
        Announce(Announce) = 7,
    }
}

impl Message {
    /// The kind of this message, for breach diagnostics.
    pub fn kind(&self) -> MessageKind {
        match self {
            Message::Hello(_) => MessageKind::Hello,
            Message::FindSplit(_) => MessageKind::FindSplit,
            Message::Split(_) => MessageKind::Split,
            Message::NoSplit(_) => MessageKind::NoSplit,
            Message::Envelopes(_) => MessageKind::Envelopes,
            Message::CaughtUp(_) => MessageKind::CaughtUp,
            Message::Announce(_) => MessageKind::Announce,
        }
    }
}

/// The name of a [`Message`], without its payload.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum MessageKind {
    Hello,
    FindSplit,
    Split,
    NoSplit,
    Envelopes,
    CaughtUp,
    Announce,
}

impl fmt::Display for MessageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            MessageKind::Hello => "Hello",
            MessageKind::FindSplit => "FindSplit",
            MessageKind::Split => "Split",
            MessageKind::NoSplit => "NoSplit",
            MessageKind::Envelopes => "Envelopes",
            MessageKind::CaughtUp => "CaughtUp",
            MessageKind::Announce => "Announce",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{assert_wire, digest_of, hex_digest, set, unhex};

    fn d(byte: u8) -> EnvelopeDigest {
        EnvelopeDigest::from_bytes([byte; 32])
    }

    /// `a3` (map, 3 pairs): the version, then the head as a bare byte string
    /// (the same encoding that `wire` uses for digests), then the software version.
    #[test]
    fn hello_pins_its_encoding() {
        let hello = Hello {
            version: 1,
            head: d(0xcd),
            software: Some("1.2.3".into()),
        };
        assert_wire(
            &hello,
            &format!("a30101025820{}0365312e322e33", "cd".repeat(32)),
        );
        assert_wire(
            &Message::Hello(hello),
            &format!("a101a30101025820{}0365312e322e33", "cd".repeat(32)),
        );
        let unsaid = Hello {
            version: 1,
            head: d(0xcd),
            software: None,
        };
        assert_wire(&unsaid, &format!("a30101025820{}03f6", "cd".repeat(32)));
    }

    /// A `Hello` from a node that is too old to send its software version
    /// decodes, with no software version.
    #[test]
    fn a_hello_without_software_decodes() {
        let hello: Hello =
            wire::decode(&unhex(&format!("a20101025820{}", "cd".repeat(32)))).unwrap();
        assert_eq!(
            hello,
            Hello {
                version: 1,
                head: d(0xcd),
                software: None,
            }
        );
    }

    /// A node that is too old to know the software version decodes a `Hello`
    /// that contains it. Thus this field did not need a protocol bump.
    #[test]
    fn a_hello_with_software_decodes_as_one_from_before() {
        #[derive(Debug, Cbor, PartialEq)]
        struct Before {
            #[cbor(key = 1)]
            version: u32,
            #[cbor(key = 2)]
            head: EnvelopeDigest,
        }
        let hello = Hello {
            version: 1,
            head: d(0xcd),
            software: Some("1.2.3".into()),
        };
        let before: Before = wire::decode(&wire::encode(&hello).unwrap()).unwrap();
        assert_eq!(
            before,
            Before {
                version: 1,
                head: d(0xcd)
            }
        );
    }

    /// `a1` (map, 1 pair): the head as a bare byte string. On the wire, the
    /// message has tag 7.
    #[test]
    fn announce_pins_its_encoding() {
        let announce = Announce { head: d(0xab) };
        assert_wire(&announce, &format!("a1015820{}", "ab".repeat(32)));
        assert_wire(
            &Message::Announce(announce),
            &format!("a107a1015820{}", "ab".repeat(32)),
        );
    }

    /// Each variant is encoded as a one-pair map with its integer tag.
    #[test]
    fn message_variants_pin_their_tags() {
        assert_wire(
            &Message::FindSplit(FindSplit {
                locator: vec![d(0x11), d(0x22)],
            }),
            &format!("a102a101825820{}5820{}", "11".repeat(32), "22".repeat(32)),
        );
        assert_wire(
            &Message::Split(Split { at: d(0x33) }),
            &format!("a103a1015820{}", "33".repeat(32)),
        );
        assert_wire(&Message::NoSplit(NoSplit {}), "a104a0");
        assert_wire(&Message::CaughtUp(CaughtUp {}), "a106a0");
    }

    /// An envelope in a batch has exactly the same bytes as the ledger-wire
    /// envelope encoding. Sync adds no wrapper.
    #[test]
    fn envelopes_carry_ledger_wire_encodings() {
        let envelope = set(d(0xab), "a", "1");
        let message = Message::Envelopes(Envelopes {
            batch: vec![envelope.clone()],
        });
        assert_wire(
            &message,
            &format!(
                "a105a10181{}",
                crate::testutil::hex(&wire::encode(&envelope).unwrap())
            ),
        );
    }

    /// The batch round-trip removes local state. A decoded copy is
    /// `Unchecked`, also if its sender verified it.
    #[test]
    fn a_round_tripped_envelope_arrives_unchecked() {
        let mut envelope = set(d(0xab), "a", "1");
        envelope.set_verification_status(wire::VerificationStatus::AllMatched { total_weight: 7 });
        let sent = Message::Envelopes(Envelopes {
            batch: vec![envelope],
        });

        let received: Message = wire::decode(&wire::encode(&sent).unwrap()).unwrap();
        let Message::Envelopes(Envelopes { batch }) = received else {
            panic!("the tag must round-trip");
        };
        assert_eq!(
            batch[0].verification_status(),
            &wire::VerificationStatus::Unchecked
        );
    }

    #[test]
    fn unknown_tags_and_padded_maps_are_rejected() {
        // Tag 99 names no message.
        assert!(wire::decode::<Message>(&unhex("a11863a0")).is_err());
        // A two-pair map is not a tagged message, even with a valid first
        // pair: {4: {}, 4: {}}.
        assert!(wire::decode::<Message>(&unhex("a204a004a0")).is_err());
        // The empty map has no tag.
        assert!(wire::decode::<Message>(&unhex("a0")).is_err());
    }

    /// `MessageKind` has a name for each variant. Breach diagnostics print these names.
    #[test]
    fn message_kinds_name_their_variants() {
        assert_eq!(Message::NoSplit(NoSplit {}).kind(), MessageKind::NoSplit);
        assert_eq!(MessageKind::FindSplit.to_string(), "FindSplit");
        assert_eq!(
            Message::CaughtUp(CaughtUp {}).kind().to_string(),
            "CaughtUp"
        );
    }

    /// Checks a helper that the other tests use: `digest_of` gives the same
    /// result as `Envelope::digest`.
    #[test]
    fn testutil_digest_matches_wire() {
        let envelope = set(d(0xab), "a", "1");
        assert_eq!(digest_of(&envelope), envelope.digest().unwrap());
        assert_eq!(
            hex_digest(&digest_of(&envelope)),
            envelope.digest().unwrap().to_hex().as_ref()
        );
    }
}
