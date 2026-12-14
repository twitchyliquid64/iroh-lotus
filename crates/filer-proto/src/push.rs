//! Pushes many files at once, as rsync does. The client sends the digest of
//! each file, and then sends only the files that the filer does not already
//! have.
//!
//! There are two operations. Each operation uses its own streams, as all
//! other operations do:
//!
//!  - [`Offers`] names a maximum of [`MAX_OFFERS`] files. For each file it
//!    gives the destination, the size and the [`Digest`] of the contents.
//!    The reply is an [`OffersResponse`]: one [`Verdict`] for each offer, in
//!    the same order. This operation changes nothing, so it is safe to send
//!    again.
//!  - [`Put`] writes one complete file. On the same stream, the header frame
//!    is followed by exactly [`Put::size`] raw bytes, then by a [`Sealed`]
//!    frame with the digest of those bytes. The raw bytes are outside all
//!    frames, so the file is not cut into pieces of
//!    [`MAX_FRAME_LEN`](crate::MAX_FRAME_LEN). The filer writes the bytes
//!    next to the destination and checks the digest. Only then does it
//!    rename the new file over the destination. If the put is cut off, or
//!    the bytes do not match the digest, the old file stays. The reply is
//!    [`Reply::Attr`](crate::fs::Reply::Attr), with the file after the put.
//!
//! A stream contains one batch of offers or one file. Thus a reply does not
//! need an id to identify it. Many streams run at the same time on one
//! connection, and no stream waits for another.
//!
//! A filer supports these operations from [`REVISION`](crate::REVISION) 1,
//! as its [`Welcome`](crate::Welcome) shows. An older filer drops the stream.

use core::fmt;

use cbor2::Cbor;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::fs::{Attr, Errno, Name, NodeId, Time};

/// The maximum number of offers in one [`Offers`].
pub const MAX_OFFERS: u32 = 1024;

/// The BLAKE3 hash of the contents of a file.
#[derive(Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Digest(ByteArray<32>);

impl Digest {
    /// The digest of all of `contents`.
    pub fn of(contents: &[u8]) -> Self {
        blake3::hash(contents).into()
    }

    /// The bytes of the digest.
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

/// One file that the client has, and its destination.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Offer {
    /// The destination directory.
    #[cbor(key = 1)]
    pub parent: NodeId,
    #[cbor(key = 2)]
    pub name: Name,
    #[cbor(key = 3)]
    pub size: u64,
    #[cbor(key = 4)]
    pub digest: Digest,
}

/// Asks what the filer has at the destination of each offered file. The
/// reply is [`Reply::Offers`](crate::fs::Reply::Offers).
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Offers {
    /// A maximum of [`MAX_OFFERS`].
    #[cbor(key = 1)]
    pub offers: Vec<Offer>,
}

/// What the filer has at the destination of one offer.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// A file with the same contents. The client does not need to send the
    /// file. The attributes show if the mode and times are the same as in
    /// the offer.
    Same(Attr),
    /// Something different. Send the file.
    Differs(Differs),
    /// Nothing. Send the file.
    Missing(Missing),
    /// The file cannot go to the destination.
    Refused(Errno),
}

/// The node that is at the destination of an offered file.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct Differs {
    #[cbor(key = 1)]
    pub attr: Attr,
    /// The digest, only for a file with the same size as the offer. The filer
    /// does not hash a file with a different size.
    #[cbor(key = 2)]
    pub digest: Option<Digest>,
}

/// There is nothing at the destination.
#[derive(Debug, Copy, Clone, Default, Cbor, PartialEq, Eq)]
pub struct Missing {}

/// The reply to an [`Offers`]: one verdict for each offer, in the same order.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct OffersResponse {
    #[cbor(key = 1)]
    pub verdicts: Vec<Verdict>,
}

/// Writes all of the file `name` in `parent`. It replaces the file or symlink
/// that is there. This is the header of a put stream. See the [module](self).
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Put {
    #[cbor(key = 1)]
    pub parent: NodeId,
    #[cbor(key = 2)]
    pub name: Name,
    /// The number of bytes that follow.
    #[cbor(key = 3)]
    pub size: u64,
    /// The permission bits that the file gets.
    #[cbor(key = 4)]
    pub mode: u32,
    /// The modification time that the file gets.
    #[cbor(key = 5)]
    pub mtime: Time,
}

/// The frame after the bytes of a put. It contains the digest of the bytes.
/// The filer checks the digest before it moves the file into place.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct Sealed {
    #[cbor(key = 1)]
    pub digest: Digest,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{read_frame, write_frame};

    /// A digest is sent as one byte string, not an array of integers.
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
