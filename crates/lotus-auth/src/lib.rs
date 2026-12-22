//! Delegated authentication: a long-lived device key vouches for the
//! short-lived endpoint keys of its processes.
//!
//! Two live endpoints with one key take each other's traffic. Thus a
//! machine cannot run two processes under one endpoint key. Here, the key
//! that the ledger lists is a [`DeviceKey`], kept on disk. Each process makes
//! a fresh endpoint key in memory, and the device key signs a [`Delegation`]
//! to it for one ALPN and a few minutes. A service checks the delegation at
//! the handshake ([`verify`]) and from then on judges the connection by the
//! [`DeviceId`].
//!
//! A delegation names the endpoint that may present it. A copy is useless
//! without the secret of that endpoint, which never leaves its process.
//!
//! Verification goes through `wire` (ZIP 215), so lotus has one rule set.

use core::{fmt, str::FromStr, time::Duration};
use std::time::{SystemTime, UNIX_EPOCH};

use cbor2::Cbor;
use data_encoding::BASE64URL_NOPAD;
use iroh_base::{EndpointId, PublicKey as IrohPublicKey, SecretKey};
use serde_bytes::ByteBuf;
use wire::{
    PublicKey, Signature,
    keys::{Ed25519PublicKey, Ed25519Signature},
};

mod device;
pub use device::{DeviceKey, KeyError, load_or_create};

/// The permissions that a service grants a device. The order is from the
/// fewest permissions to the most.
///
/// The type is in this crate so that every service shares it.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    ReadOnly,
    ReadWrite,
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Mode::ReadOnly => "read-only",
            Mode::ReadWrite => "read-write",
        })
    }
}

/// The lifetime of a delegation for a connection.
pub const TTL: Duration = Duration::from_secs(5 * 60);

/// The lifetime of a delegation that an endpoint presents to a relay. A
/// relay judges the token once, when the endpoint connects, and the endpoint
/// keeps it for all reconnects, so it lives longer than [`TTL`]. The client
/// signs a new one before half of it is over.
pub const RELAY_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// The ALPN that a delegation for a relay names. A relay connection has no
/// ALPN of its own; this one keeps a relay token from being a connection
/// token, and the reverse.
pub const RELAY_ALPN: &[u8] = b"lotus-relay/1";

/// The clock difference between two machines that a check accepts.
pub const SKEW: Duration = Duration::from_secs(30);

/// The bytes that every signed delegation starts with: the device signs
/// `CONTEXT` followed by the body. No other data that a lotus key signs
/// starts with them. Thus no other lotus signature is valid as the signature
/// of a delegation.
const CONTEXT: &[u8] = b"lotus-delegation/1\0";

/// The device that a delegation speaks for, by its public key. It has the
/// same text form as an endpoint id, so a ledger lists it the same way.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId(IrohPublicKey);

impl DeviceId {
    /// The id of the device with public key `key`.
    pub fn from_public(key: IrohPublicKey) -> Self {
        Self(key)
    }

    /// The public key of the device.
    pub fn public(&self) -> IrohPublicKey {
        self.0
    }

    /// The id as z-base-32 text, the form that the ledger stores.
    pub fn to_z32(&self) -> String {
        self.0.to_z32()
    }

    /// A short form of the id, for logs.
    pub fn fmt_short(&self) -> impl fmt::Display + Copy + 'static {
        self.0.fmt_short()
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.to_z32())
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({})", self.0.fmt_short())
    }
}

/// Reads the z-base-32 text that [`Display`](fmt::Display) writes.
impl FromStr for DeviceId {
    type Err = iroh_base::KeyParsingError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        IrohPublicKey::from_z32(text).map(Self)
    }
}

/// The statement that a device key signs: the endpoint `endpoint` may speak
/// for `device` on connections with ALPN `alpn` until `not_after`.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Delegation {
    #[cbor(key = 1)]
    pub device: PublicKey,
    #[cbor(key = 2)]
    pub endpoint: Ed25519PublicKey,
    #[cbor(key = 3)]
    pub alpn: ByteBuf,
    /// Unix time in milliseconds.
    #[cbor(key = 4)]
    pub not_after: u64,
}

/// A [`Delegation`] with the signature of its device key.
///
/// The body is the canonical CBOR of the delegation. It is kept as the bytes
/// that arrived, and the signature is checked over them. Thus no decode and
/// re-encode stands between the signer and the verifier.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Signed {
    #[cbor(key = 1)]
    body: ByteBuf,
    #[cbor(key = 2)]
    signature: Signature,
}

/// The limits that [`verify`] holds a delegation to.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Policy {
    /// The longest lifetime, from now, that a delegation may claim.
    pub max_ttl: Duration,
    /// The clock difference to accept.
    pub skew: Duration,
}

impl Policy {
    /// The policy for a delegation on a connection, which the client sends
    /// in its `Hello`: [`TTL`] and [`SKEW`].
    pub const CONNECTION: Policy = Policy {
        max_ttl: TTL,
        skew: SKEW,
    };

    /// The policy for a relay token: [`RELAY_TTL`] and [`SKEW`].
    pub const RELAY: Policy = Policy {
        max_ttl: RELAY_TTL,
        skew: SKEW,
    };
}

/// The reason why a delegation was refused, or could not be made.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("the delegation does not decode")]
    Malformed(#[source] wire::Error),
    #[error("the delegation names endpoint {named}, but {presented} presented it")]
    WrongEndpoint {
        named: String,
        presented: EndpointId,
    },
    #[error("the delegation's signature does not verify")]
    BadSignature,
    #[error("the delegation is for another protocol")]
    WrongAlpn,
    #[error("the delegation expired")]
    Expired,
    #[error("the delegation claims a lifetime longer than {0:?}")]
    TooLong(Duration),
    #[error("encoding the delegation")]
    Encode(#[source] wire::Error),
    #[error("the clock is before 1970")]
    Clock,
}

/// Milliseconds since the Unix epoch at `at`.
fn unix_ms(at: SystemTime) -> Result<u64, AuthError> {
    at.duration_since(UNIX_EPOCH)
        .map(|since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
        .map_err(|_| AuthError::Clock)
}

fn ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Signs a delegation from `device` to the endpoint of `endpoint`, for
/// connections with ALPN `alpn`, valid for `ttl` from `now`.
pub fn delegate(
    device: &DeviceKey,
    endpoint: EndpointId,
    alpn: &[u8],
    ttl: Duration,
    now: SystemTime,
) -> Result<Signed, AuthError> {
    let delegation = Delegation {
        device: PublicKey::Ed25519(Ed25519PublicKey::from_bytes(
            *device.id().public().as_bytes(),
        )),
        endpoint: Ed25519PublicKey::from_bytes(*endpoint.as_bytes()),
        alpn: ByteBuf::from(alpn),
        not_after: unix_ms(now)?.saturating_add(ms(ttl)),
    };
    let body = wire::encode(&delegation).map_err(AuthError::Encode)?;
    let signature = device.secret().sign(&[CONTEXT, &body].concat()).to_bytes();
    Ok(Signed {
        body: ByteBuf::from(body),
        signature: Signature::Ed25519(Ed25519Signature::from_bytes(signature)),
    })
}

/// Checks `signed` for a connection from `remote` with ALPN `alpn` at
/// `now`. Returns the device that the connection speaks for.
///
/// `remote` must be the id that iroh authenticated for the connection. The
/// checks are, in this sequence:
///  - The delegation names `remote` as its endpoint.
///  - The signature of the device is valid, through `wire` (ZIP 215).
///  - The delegation is for `alpn`.
///  - The delegation is not expired, and its lifetime is not longer than
///    `policy` permits.
///
/// A key that is not a valid point, or a signature that is malformed, fails
/// the signature check. It is never a decode error.
pub fn verify(
    signed: &Signed,
    remote: EndpointId,
    alpn: &[u8],
    now: SystemTime,
    policy: Policy,
) -> Result<DeviceId, AuthError> {
    let delegation: Delegation = wire::decode(&signed.body).map_err(AuthError::Malformed)?;
    if delegation.endpoint.as_bytes() != remote.as_bytes() {
        return Err(AuthError::WrongEndpoint {
            named: delegation.endpoint.to_string(),
            presented: remote,
        });
    }
    delegation
        .device
        .verify_message(&signed.signature, &[CONTEXT, &signed.body].concat())
        .map_err(|_| AuthError::BadSignature)?;
    if delegation.alpn.as_slice() != alpn {
        return Err(AuthError::WrongAlpn);
    }
    let now = unix_ms(now)?;
    if delegation.not_after.saturating_add(ms(policy.skew)) < now {
        return Err(AuthError::Expired);
    }
    if delegation.not_after > now.saturating_add(ms(policy.max_ttl) + ms(policy.skew)) {
        return Err(AuthError::TooLong(policy.max_ttl));
    }
    let PublicKey::Ed25519(device) = delegation.device;
    // ZIP 215 accepted the key. A key that iroh does not read is refused too.
    IrohPublicKey::from_bytes(device.as_bytes())
        .map(DeviceId)
        .map_err(|_| AuthError::BadSignature)
}

/// The reason why text is not a delegation token.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("not base64url")]
    Base64,
    #[error("the token does not decode")]
    Decode(#[source] wire::Error),
}

impl Signed {
    /// The delegation as one word of unpadded base64url. A relay takes it as
    /// an HTTP bearer token.
    pub fn to_token(&self) -> Result<String, AuthError> {
        wire::encode(self)
            .map(|bytes| BASE64URL_NOPAD.encode(&bytes))
            .map_err(AuthError::Encode)
    }

    /// Reads a token that [`to_token`](Self::to_token) wrote.
    pub fn from_token(text: &str) -> Result<Self, TokenError> {
        let bytes = BASE64URL_NOPAD
            .decode(text.trim().as_bytes())
            .map_err(|_| TokenError::Base64)?;
        wire::decode(&bytes).map_err(TokenError::Decode)
    }
}

/// A fresh endpoint key for this process, in memory only.
pub fn endpoint_key() -> SecretKey {
    SecretKey::generate()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALPN: &[u8] = b"lotus-test/1";

    fn device(seed: u8) -> DeviceKey {
        DeviceKey::from_secret(SecretKey::from_bytes(&[seed; 32]))
    }

    fn endpoint(seed: u8) -> EndpointId {
        SecretKey::from_bytes(&[seed; 32]).public()
    }

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn signed() -> Signed {
        delegate(&device(1), endpoint(2), ALPN, TTL, now()).unwrap()
    }

    fn check(
        signed: &Signed,
        remote: EndpointId,
        alpn: &[u8],
        at: SystemTime,
    ) -> Result<DeviceId, AuthError> {
        verify(signed, remote, alpn, at, Policy::CONNECTION)
    }

    #[test]
    fn a_delegation_speaks_for_its_device() {
        assert_eq!(
            check(&signed(), endpoint(2), ALPN, now()).unwrap(),
            device(1).id()
        );
    }

    #[test]
    fn a_delegation_presented_by_another_endpoint_is_refused() {
        assert!(matches!(
            check(&signed(), endpoint(3), ALPN, now()),
            Err(AuthError::WrongEndpoint { .. })
        ));
    }

    #[test]
    fn a_delegation_for_another_protocol_is_refused() {
        assert!(matches!(
            check(&signed(), endpoint(2), b"lotus-other/1", now()),
            Err(AuthError::WrongAlpn)
        ));
    }

    #[test]
    fn an_expired_delegation_is_refused_after_the_skew() {
        let late = now() + TTL + SKEW;
        assert!(check(&signed(), endpoint(2), ALPN, late).is_ok());
        assert!(matches!(
            check(
                &signed(),
                endpoint(2),
                ALPN,
                late + Duration::from_millis(1)
            ),
            Err(AuthError::Expired)
        ));
    }

    #[test]
    fn a_delegation_longer_than_the_policy_is_refused() {
        let long = delegate(&device(1), endpoint(2), ALPN, TTL * 2, now()).unwrap();
        assert!(matches!(
            check(&long, endpoint(2), ALPN, now()),
            Err(AuthError::TooLong(_))
        ));
    }

    #[test]
    fn a_tampered_body_does_not_verify() {
        let mut signed = signed();
        let mut delegation: Delegation = wire::decode(&signed.body).unwrap();
        delegation.not_after += 1;
        signed.body = ByteBuf::from(wire::encode(&delegation).unwrap());
        assert!(matches!(
            check(&signed, endpoint(2), ALPN, now()),
            Err(AuthError::BadSignature)
        ));
    }

    #[test]
    fn a_signature_by_another_device_does_not_verify() {
        let mut forged = signed();
        forged.signature = delegate(&device(9), endpoint(2), ALPN, TTL, now())
            .unwrap()
            .signature;
        assert!(matches!(
            check(&forged, endpoint(2), ALPN, now()),
            Err(AuthError::BadSignature)
        ));
    }

    /// A device key that is not a curve point decodes, and fails as a
    /// signature: all verifiers agree on a failure, not on a decode error.
    #[test]
    fn a_malformed_key_fails_verification_not_decoding() {
        let mut signed = signed();
        let mut delegation: Delegation = wire::decode(&signed.body).unwrap();
        // y = 2 is not on the curve.
        let mut bad = [0u8; 32];
        bad[0] = 2;
        delegation.device = PublicKey::Ed25519(Ed25519PublicKey::from_bytes(bad));
        signed.body = ByteBuf::from(wire::encode(&delegation).unwrap());
        assert!(matches!(
            check(&signed, endpoint(2), ALPN, now()),
            Err(AuthError::BadSignature)
        ));
    }

    #[test]
    fn a_body_that_does_not_decode_is_malformed() {
        let mut signed = signed();
        signed.body = ByteBuf::from(vec![0xff]);
        assert!(matches!(
            check(&signed, endpoint(2), ALPN, now()),
            Err(AuthError::Malformed(_))
        ));
    }

    #[test]
    fn a_token_roundtrips() {
        let token = signed().to_token().unwrap();
        assert!(
            token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        let back = Signed::from_token(&token).unwrap();
        assert_eq!(back, signed());
        assert!(check(&back, endpoint(2), ALPN, now()).is_ok());
    }

    #[test]
    fn a_device_id_reads_back_from_its_text() {
        let id = device(1).id();
        assert_eq!(id.to_string().parse::<DeviceId>().unwrap(), id);
        assert_eq!(id.to_string(), endpoint(1).to_z32());
    }
}
