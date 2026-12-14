//! The protocol that a filer client uses to talk to `filerd` directly over iroh.
//!
//! A connection opens with the ALPN of one of the [`Framing`]s and serves one
//! volume. The framing sets the format of the bytes on every stream of the
//! connection: uncompressed, or compressed with [`lz4`]. All layers above the
//! framing are the same for each framing.
//!
//!  1. The client opens a bidirectional stream and sends a [`Hello`] that
//!     names the volume.
//!  2. The filer replies with a [`Welcome`] that gives the permissions of the
//!     client on the volume, or closes the connection with a [`Close`] code.
//!  3. After that, each stream that the client opens is one filesystem
//!     operation ([`fs`]).
//!
//! No frame contains the identity of the client. The identity is the endpoint
//! id that iroh authenticated at the handshake. The filer finds that id in
//! the ledger.
//!
//! A frame is a four-byte big-endian length, followed by that number of bytes
//! of canonical CBOR. The other protocols of the cluster use the same format.
//!
//! This crate does not depend on iroh or on a running lotus. It uses `wire`
//! only for its codec. Thus a client does not need a ledger or a control
//! socket to use the protocol.

use core::fmt;
use std::io;

use cbor2::Cbor;
use nutype::nutype;
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub mod fs;
#[cfg(feature = "iroh")]
pub mod link;
pub mod lz4;
pub mod push;

/// The ALPN of a filer connection whose streams are not compressed.
pub const ALPN: &[u8] = b"lotus-filer/0";

/// The ALPN of a filer connection whose streams are compressed with [`lz4`].
pub const ALPN_LZ4: &[u8] = b"lotus-filer/0+lz4";

/// The format of the streams of a connection. The ALPN of the connection
/// selects it.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum Framing {
    /// Not compressed.
    Plain,
    /// Compressed with [`lz4`].
    Lz4,
}

impl Framing {
    /// All framings, in order of preference.
    pub const ALL: [Framing; 2] = [Framing::Lz4, Framing::Plain];

    /// The ALPN of a connection that uses this framing.
    pub fn alpn(self) -> &'static [u8] {
        match self {
            Framing::Plain => ALPN,
            Framing::Lz4 => ALPN_LZ4,
        }
    }

    /// The framing of a connection with the ALPN `alpn`. Returns `None` if
    /// `alpn` is not a filer ALPN.
    pub fn of_alpn(alpn: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|framing| framing.alpn() == alpn)
    }

    /// The ALPNs of all framings, in the list format that an endpoint uses
    /// to accept all of them.
    pub fn alpns() -> Vec<Vec<u8>> {
        Self::ALL
            .into_iter()
            .map(|framing| framing.alpn().to_vec())
            .collect()
    }
}

impl fmt::Display for Framing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Framing::Plain => "plain",
            Framing::Lz4 => "lz4",
        })
    }
}

/// The protocol revision of this build, as a [`Welcome`] sends it. Revision
/// 0 supports only the operations of [`fs`]. Revision 1 also supports
/// [`push`].
pub const REVISION: u32 = 1;

/// The largest frame body either side will read or write.
pub const MAX_FRAME_LEN: u32 = 1 << 20;

/// The maximum length of a [`VolumeName`], in bytes.
pub const MAX_VOLUME_NAME_LEN: usize = 64;

/// The name with which the filer serves and lists a volume.
///
/// The name contains only lowercase ASCII letters, digits, `-` and `_`. Thus
/// the name has the same spelling as a ledger key, a path segment and a
/// command-line argument.
#[nutype(
    validate(predicate = |name| {
        !name.is_empty()
            && name.len() <= MAX_VOLUME_NAME_LEN
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    }),
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        AsRef,
        Display,
        FromStr,
        Serialize,
        Deserialize
    )
)]
pub struct VolumeName(String);

impl VolumeName {
    /// The name as text.
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

/// The permissions of a client on a volume. The order is from the fewest
/// permissions to the most.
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

/// The first frame from the client. It names the volume that the client wants.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Hello {
    #[cbor(key = 1)]
    pub volume: VolumeName,
}

/// The reply from the filer to a [`Hello`] that it accepts.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct Welcome {
    /// The permissions of the client for the duration of the connection. If
    /// the grant increases later, the client must reconnect to get it.
    #[cbor(key = 1)]
    pub mode: Mode,
    /// The [`REVISION`] of the filer. A filer that is older than this field
    /// sends `None`, which means revision 0.
    #[cbor(key = 2)]
    pub revision: Option<u32>,
}

impl Welcome {
    /// A welcome at `mode` from a filer of this build.
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            revision: Some(REVISION),
        }
    }

    /// The protocol revision of the filer.
    pub fn revision(&self) -> u32 {
        self.revision.unwrap_or(0)
    }
}

/// The reason why the filer closed a connection. The client receives it as
/// the QUIC application close code.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Close {
    /// The filer is stopping.
    ShuttingDown,
    /// The client broke the protocol.
    Breach,
    /// The filer had an internal error.
    Internal,
    /// The client has no permission on the volume that it named. The filer
    /// also sends this code for an unknown volume, so that the reply does not
    /// show which volumes exist.
    NotPermitted,
    /// The client had permission when it connected. Now it has no
    /// permission, or fewer permissions.
    Revoked,
    /// The filer cannot serve the volume now. The filer cannot read the
    /// ledger, or the ledger assigns the volume to a different filer.
    Unavailable,
}

impl Close {
    const ALL: [Close; 6] = [
        Close::ShuttingDown,
        Close::Breach,
        Close::Internal,
        Close::NotPermitted,
        Close::Revoked,
        Close::Unavailable,
    ];

    /// The application close code.
    pub fn code(self) -> u32 {
        match self {
            Close::ShuttingDown => 1,
            Close::Breach => 2,
            Close::Internal => 3,
            Close::NotPermitted => 4,
            Close::Revoked => 5,
            Close::Unavailable => 6,
        }
    }

    /// The reason for a close code. Returns `None` if the code is not a filer
    /// close code.
    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|close| u64::from(close.code()) == code)
    }

    /// The reason phrase that the filer sends with the code, for logs.
    pub fn reason(self) -> &'static [u8] {
        match self {
            Close::ShuttingDown => b"shutting down",
            Close::Breach => b"protocol breach",
            Close::Internal => b"internal error",
            Close::NotPermitted => b"not permitted",
            Close::Revoked => b"permission revoked",
            Close::Unavailable => b"volume unavailable",
        }
    }
}

/// Why a frame could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("reading or writing the stream")]
    Io(#[source] io::Error),
    /// A frame with this number of bytes, which is more than [`MAX_FRAME_LEN`].
    #[error("a frame of {0} bytes is too large")]
    TooLarge(u64),
    #[error("encoding or decoding a frame")]
    Codec(#[source] wire::Error),
}

/// Reads one frame.
pub async fn read_frame<T, R>(reader: &mut R) -> Result<T, FrameError>
where
    T: DeserializeOwned,
    R: AsyncRead + Unpin + ?Sized,
{
    let len = reader.read_u32().await.map_err(FrameError::Io)?;
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(len.into()));
    }
    let mut body = vec![0; len as usize];
    reader.read_exact(&mut body).await.map_err(FrameError::Io)?;
    wire::decode(&body).map_err(FrameError::Codec)
}

/// Writes one frame and flushes it.
pub async fn write_frame<T, W>(writer: &mut W, value: &T) -> Result<(), FrameError>
where
    T: ?Sized + Serialize,
    W: AsyncWrite + Unpin + ?Sized,
{
    let body = wire::encode(value).map_err(FrameError::Codec)?;
    let len = u32::try_from(body.len())
        .ok()
        .filter(|len| *len <= MAX_FRAME_LEN)
        .ok_or(FrameError::TooLarge(body.len() as u64))?;
    // Use one write, so that a compressing writer packs the length with the body.
    let frame = [&len.to_be_bytes()[..], &body].concat();
    writer.write_all(&frame).await.map_err(FrameError::Io)?;
    writer.flush().await.map_err(FrameError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_names_are_plain() {
        assert!(VolumeName::try_new("scratch-2_b").is_ok());
        assert!(VolumeName::try_new("").is_err());
        assert!(VolumeName::try_new("Scratch").is_err());
        assert!(VolumeName::try_new("a.b").is_err());
        assert!(VolumeName::try_new("a/b").is_err());
        assert!(VolumeName::try_new("a".repeat(MAX_VOLUME_NAME_LEN + 1)).is_err());
    }

    #[test]
    fn read_only_is_the_lesser_mode() {
        assert_eq!(Mode::ReadOnly.min(Mode::ReadWrite), Mode::ReadOnly);
    }

    #[test]
    fn close_codes_roundtrip() {
        for close in Close::ALL {
            assert_eq!(Close::from_code(close.code().into()), Some(close));
        }
        assert_eq!(Close::from_code(0), None);
    }

    #[tokio::test]
    async fn frames_roundtrip() {
        let hello = Hello {
            volume: VolumeName::try_new("scratch").unwrap(),
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &hello).await.unwrap();
        write_frame(&mut buf, &Welcome::new(Mode::ReadOnly))
            .await
            .unwrap();

        let mut reader = buf.as_slice();
        assert_eq!(read_frame::<Hello, _>(&mut reader).await.unwrap(), hello);
        assert_eq!(
            read_frame::<Welcome, _>(&mut reader).await.unwrap(),
            Welcome::new(Mode::ReadOnly)
        );
    }

    /// A filer that is older than revisions sends a welcome without a revision.
    #[tokio::test]
    async fn a_welcome_without_a_revision_is_revision_zero() {
        #[derive(Cbor)]
        struct Old {
            #[cbor(key = 1)]
            mode: Mode,
        }
        let mut buf = Vec::new();
        write_frame(
            &mut buf,
            &Old {
                mode: Mode::ReadWrite,
            },
        )
        .await
        .unwrap();
        let welcome = read_frame::<Welcome, _>(&mut buf.as_slice()).await.unwrap();
        assert_eq!((welcome.mode, welcome.revision()), (Mode::ReadWrite, 0));
    }

    #[tokio::test]
    async fn a_hello_naming_a_bad_volume_does_not_decode() {
        #[derive(Cbor)]
        struct Raw {
            #[cbor(key = 1)]
            volume: String,
        }
        let mut buf = Vec::new();
        write_frame(
            &mut buf,
            &Raw {
                volume: "../etc".to_owned(),
            },
        )
        .await
        .unwrap();

        assert!(matches!(
            read_frame::<Hello, _>(&mut buf.as_slice()).await,
            Err(FrameError::Codec(_))
        ));
    }

    #[tokio::test]
    async fn an_oversized_frame_is_refused_before_it_is_read() {
        let buf = (MAX_FRAME_LEN + 1).to_be_bytes();
        assert!(matches!(
            read_frame::<Hello, _>(&mut buf.as_slice()).await,
            Err(FrameError::TooLarge(_))
        ));
    }
}
