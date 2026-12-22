//! The types for encoding/decoding messages that advance the ledger.
//!
//! The types encode as canonical CBOR, through the `cbor2` crate. One value
//! has one encoding. Thus a message has a stable hash, and a node can sign
//! it.
//!
//! The conversions between a `Value` and an iroh address are behind the
//! `iroh` feature. The feature is on for `state` and `lotusd`, and off for
//! `lotusd-rpc`. Thus a client of the control socket builds without a QUIC
//! stack.

mod codec;
pub use codec::{decode, encode, encode_into};

mod error;
pub use error::Error;

mod envelope;
pub use envelope::{
    Envelope, EnvelopeDigest, EnvelopeSignatureDigest, SignedTimestamp, VerificationStatus,
};

pub mod keys;
pub use keys::{Key, KeyId, PublicKey, Signature};

pub mod msg;
pub use msg::Msg;

pub mod subkey;
pub use subkey::{PathParseError, Subkey, SubkeyPath};

#[cfg(test)]
mod testutil;
