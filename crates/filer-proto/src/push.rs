//! Pushing many files at once, rsync-style: say what each file holds, and
//! send only those the filer does not already hold.
//!
//! Two operations, each on streams of its own like every other:
//!
//!  - [`Offers`] names up to [`MAX_OFFERS`] files by where they go, their
//!    size and the [`Digest`] of their contents, and is answered with an
//!    [`OffersResponse`]: one [`Verdict`] per offer, in the same order.
//!    It changes nothing, so it is safe to send again.
//!  - [`Put`] writes one whole file. Its header frame is followed on the
//!    same stream by exactly [`Put::size`] raw bytes — outside any frame,
//!    so a file is not cut into [`MAX_FRAME_LEN`](crate::MAX_FRAME_LEN)
//!    pieces — then a [`Sealed`] frame with the digest of those bytes. The
//!    filer writes them beside the destination, checks the digest, and
//!    only then renames them over it: a put cut off, or one whose bytes do
//!    not match, leaves what was there. Answered with
//!    [`Reply::Attr`](crate::fs::Reply::Attr), the file as it now stands.
//!
//! A stream carries one offer batch or one file, so its reply needs no id
//! to be told apart: many run at once on one connection, and none waits on
//! another.
//!
//! A filer speaks these from [`REVISION`](crate::REVISION) 1 on, as its
//! [`Welcome`](crate::Welcome) says. One that predates them drops the
//! stream.

use core::fmt;

use cbor2::Cbor;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::fs::{Attr, Errno, Name, NodeId, Time};

/// The most offers one [`Offers`] carries.
pub const MAX_OFFERS: u32 = 1024;

/// The BLAKE3 hash of a file's contents.
#[derive(Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Digest(ByteArray<32>);

impl Digest {
    /// The digest of `contents`, whole.
    pub fn of(contents: &[u8]) -> Self {
        blake3::hash(contents).into()
    }

    /// The digest's bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<blake3::Hash> for Digest {
    fn from(hash: blake3::Hash) -> Self {
        Self(ByteArray::new(*hash.as_bytes()))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({self})")
    }
}

/// One file the client has, and where it would go.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Offer {
    /// The directory it goes in.
    #[cbor(key = 1)]
    pub parent: NodeId,
    #[cbor(key = 2)]
    pub name: Name,
    #[cbor(key = 3)]
    pub size: u64,
    #[cbor(key = 4)]
    pub digest: Digest,
}

/// Asks what the filer holds where each offered file would go. Answered
/// with [`Reply::Offers`](crate::fs::Reply::Offers).
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Offers {
    /// [`MAX_OFFERS`] at most.
    #[cbor(key = 1)]
    pub offers: Vec<Offer>,
}

/// What the filer holds where one offer would go.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// A file with these contents; there is nothing to send. Its
    /// attributes say whether its mode and times are the offer's.
    Same(Attr),
    /// Something else: send the file.
    Differs(Differs),
    /// Nothing: send the file.
    Missing(Missing),
    /// The file cannot go there.
    Refused(Errno),
}

/// What is there in place of an offered file.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct Differs {
    #[cbor(key = 1)]
    pub attr: Attr,
    /// Of a file of the offer's size; a size that differs is not hashed.
    #[cbor(key = 2)]
    pub digest: Option<Digest>,
}

/// Nothing is there.
#[derive(Debug, Copy, Clone, Default, Cbor, PartialEq, Eq)]
pub struct Missing {}

/// The answer to an [`Offers`]: one verdict per offer, in its order.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct OffersResponse {
    #[cbor(key = 1)]
    pub verdicts: Vec<Verdict>,
}

/// Writes the file `name` in `parent` whole, replacing whatever file or
/// symlink is there. The header of a put stream; see the [module](self).
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Put {
    #[cbor(key = 1)]
    pub parent: NodeId,
    #[cbor(key = 2)]
    pub name: Name,
    /// How many bytes follow.
    #[cbor(key = 3)]
    pub size: u64,
    /// The permission bits it is left with.
    #[cbor(key = 4)]
    pub mode: u32,
    /// The modification time it is left with.
    #[cbor(key = 5)]
    pub mtime: Time,
}

/// The frame that ends a put's bytes: their digest, which the filer
/// checks before it puts the file in place.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct Sealed {
    #[cbor(key = 1)]
    pub digest: Digest,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{read_frame, write_frame};

    /// A digest travels as one byte string, not an array of integers.
    #[test]
    fn a_digest_is_a_byte_string() {
        let encoded = wire::encode(&Digest::of(b"x")).unwrap();
        assert_eq!(encoded.len(), 34);
    }

    #[tokio::test]
    async fn offers_and_verdicts_roundtrip() {
        let offers = Offers {
            offers: vec![Offer {
                parent: NodeId::ROOT,
                name: Name::try_new("a").unwrap(),
                size: 3,
                digest: Digest::of(b"abc"),
            }],
        };
        let response = OffersResponse {
            verdicts: vec![
                Verdict::Missing(Missing {}),
                Verdict::Refused(Errno::NotDir),
            ],
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &offers).await.unwrap();
        write_frame(&mut buf, &response).await.unwrap();

        let mut reader = buf.as_slice();
        assert_eq!(read_frame::<Offers, _>(&mut reader).await.unwrap(), offers);
        assert_eq!(
            read_frame::<OffersResponse, _>(&mut reader).await.unwrap(),
            response
        );
    }

    #[test]
    fn a_digest_is_shown_in_hex() {
        assert_eq!(
            Digest::of(b"").to_string(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }
}
