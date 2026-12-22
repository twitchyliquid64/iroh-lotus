//! The protocol that a git client uses to talk to `gitd` directly over iroh,
//! under the ALPN `lotus-git/1` ([`ALPN`]).
//!
//! A connection carries one git service ([`GitService`]) on one repository:
//!
//!  1. The client opens a bidirectional stream and sends a [`Hello`] that
//!     names the repository and the service, and carries the `GIT_PROTOCOL`
//!     value of the client and a delegation from its device key to the
//!     endpoint of the connection.
//!  2. gitd replies with a [`Welcome`] that gives the permissions of the
//!     device on the repository, or closes the connection with a [`Close`]
//!     code.
//!  3. After that, the stream carries the raw bytes of the git service in
//!     both directions, as an ssh channel would. gitd finishes the stream
//!     when git exits 0, and resets it with the exit code otherwise
//!     ([`exit_code`]).
//!
//! A frame is a four-byte big-endian length, followed by that number of
//! bytes of canonical CBOR, as in the other protocols of the cluster.
//!
//! The crate also defines the [`Repos`] service of `service-ledger`: the
//! `repos` namespace and the `lotusgit1…` tickets. [`client`] opens a
//! connection and pipes git through it.

use core::{fmt, str::FromStr};
use std::io;

use cbor2::Cbor;
use nutype::nutype;
use serde::{Serialize, de::DeserializeOwned};
use service_ledger::Service;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub use lotus_auth::Mode;

pub mod client;

/// The ALPN of a gitd connection.
pub const ALPN: &[u8] = b"lotus-git/1";

/// The largest frame body either side will read or write.
pub const MAX_FRAME_LEN: u32 = 64 * 1024;

/// The maximum length of a [`RepoName`], in bytes.
pub const MAX_REPO_NAME_LEN: usize = 128;

/// Returns true if `segment` can be one segment of a [`RepoName`].
fn is_segment(segment: &str) -> bool {
    !segment.is_empty()
        && !segment.starts_with('.')
        && segment
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
}

/// The name of a repository: segments separated by `/`, such as `org/tool`.
///
/// Each segment contains only lowercase ASCII letters, digits, `-`, `_` and
/// `.`, and does not start with `.`. Thus no segment is empty, `.` or `..`,
/// and the name is a path below the root of gitd and a ledger key.
#[nutype(
    validate(predicate = |name| name.len() <= MAX_REPO_NAME_LEN && name.split('/').all(is_segment)),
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
pub struct RepoName(String);

impl RepoName {
    /// The name as text.
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// The segments of the name.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.as_str().split('/')
    }
}

/// The git service: the `repos` namespace lists its repositories, and a
/// ticket for a repository starts with `lotusgit1`.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct Repos;

impl Service for Repos {
    type Name = RepoName;
    const NAMESPACE: &'static str = "repos";
    const TICKET_PREFIX: &'static str = "lotusgit1";
    const SERVER: &'static str = "gitd";
    const ITEM: &'static str = "repo";
}

/// A repository and the address of its gitd.
pub type Ticket = service_ledger::Ticket<Repos>;

/// The git program that serves a connection.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum GitService {
    /// Fetch and clone.
    UploadPack,
    /// Push.
    ReceivePack,
    /// `git archive --remote`.
    UploadArchive,
}

impl GitService {
    /// The name that git gives the service, as a remote helper reads it:
    /// `git-upload-pack`.
    pub fn program(self) -> &'static str {
        match self {
            GitService::UploadPack => "git-upload-pack",
            GitService::ReceivePack => "git-receive-pack",
            GitService::UploadArchive => "git-upload-archive",
        }
    }

    /// The least mode that the service needs.
    pub fn needs(self) -> Mode {
        match self {
            GitService::ReceivePack => Mode::ReadWrite,
            GitService::UploadPack | GitService::UploadArchive => Mode::ReadOnly,
        }
    }
}

impl fmt::Display for GitService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.program())
    }
}

/// The text is not a git service.
#[derive(Debug, thiserror::Error)]
#[error("`{0}` is not a git service")]
pub struct UnknownService(String);

impl FromStr for GitService {
    type Err = UnknownService;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        [
            GitService::UploadPack,
            GitService::ReceivePack,
            GitService::UploadArchive,
        ]
        .into_iter()
        .find(|service| service.program() == text)
        .ok_or_else(|| UnknownService(text.to_owned()))
    }
}

/// Returns true if `text` is a `GIT_PROTOCOL` value that gitd passes on:
/// `version=` and one to three digits.
fn is_protocol(text: &str) -> bool {
    text.strip_prefix("version=")
        .is_some_and(|n| (1..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The `GIT_PROTOCOL` that the client asks for, such as `version=2`.
#[nutype(
    validate(predicate = |text| is_protocol(text)),
    derive(Debug, Clone, PartialEq, Eq, AsRef, Display, Serialize, Deserialize)
)]
pub struct GitProtocol(String);

impl GitProtocol {
    /// Reads the `GIT_PROTOCOL` that git sets, which can list several
    /// values separated by `:`. Keeps the first that gitd passes on.
    pub fn from_env(text: &str) -> Option<Self> {
        text.split(':').find_map(|value| Self::try_new(value).ok())
    }
}

/// The first frame from the client.
#[derive(Debug, Clone, Cbor, PartialEq, Eq)]
pub struct Hello {
    #[cbor(key = 1)]
    pub repo: RepoName,
    #[cbor(key = 2)]
    pub service: GitService,
    #[cbor(key = 3)]
    pub protocol: Option<GitProtocol>,
    #[cbor(key = 4)]
    pub delegation: lotus_auth::Signed,
}

/// The reply from gitd to a [`Hello`] that it accepts.
#[derive(Debug, Copy, Clone, Cbor, PartialEq, Eq)]
pub struct Welcome {
    /// The permissions of the device for the duration of the connection.
    #[cbor(key = 1)]
    pub mode: Mode,
}

/// The reason why gitd closed a connection. The client receives it as the
/// QUIC application close code.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Close {
    /// gitd is stopping.
    ShuttingDown,
    /// The client broke the protocol.
    Breach,
    /// gitd had an internal error.
    Internal,
    /// The device has no permission on the repository that it named. gitd
    /// also sends this code for an unknown repository, so that the reply
    /// does not show which repositories exist.
    NotPermitted,
    /// The device had permission when it connected. Now it has none, or less.
    Revoked,
    /// gitd cannot serve the repository now.
    Unavailable,
    /// The device may only read, and asked to push.
    ReadOnly,
    /// gitd runs as many git processes as it allows.
    Busy,
}

impl Close {
    const ALL: [Close; 8] = [
        Close::ShuttingDown,
        Close::Breach,
        Close::Internal,
        Close::NotPermitted,
        Close::Revoked,
        Close::Unavailable,
        Close::ReadOnly,
        Close::Busy,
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
            Close::ReadOnly => 7,
            Close::Busy => 8,
        }
    }

    /// The reason for a close code. Returns `None` if the code is not a gitd
    /// close code.
    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|close| u64::from(close.code()) == code)
    }

    /// The reason phrase that gitd sends with the code.
    pub fn reason(self) -> &'static [u8] {
        match self {
            Close::ShuttingDown => b"shutting down",
            Close::Breach => b"protocol breach",
            Close::Internal => b"internal error",
            Close::NotPermitted => b"not permitted",
            Close::Revoked => b"permission revoked",
            Close::Unavailable => b"repository unavailable",
            Close::ReadOnly => b"read-only access",
            Close::Busy => b"too many git processes",
        }
    }
}

impl fmt::Display for Close {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(self.reason()))
    }
}

/// The reset code of a stream whose git did not exit normally: it was
/// killed, or did not start.
pub const RESET_ABNORMAL: u32 = 256;

/// The reset code of a stream whose git exited with `status`, which is not
/// 0. A status that is not known is [`RESET_ABNORMAL`].
pub fn exit_code(status: Option<i32>) -> u32 {
    status
        .and_then(|status| u32::try_from(status).ok())
        .filter(|status| (1..=255).contains(status))
        .unwrap_or(RESET_ABNORMAL)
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

/// Reads one frame, and not one byte more.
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
    let frame = [&len.to_be_bytes()[..], &body].concat();
    writer.write_all(&frame).await.map_err(FrameError::Io)?;
    writer.flush().await.map_err(FrameError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_names_are_paths_without_tricks() {
        for good in ["tool", "org/tool", "a/b/c", "my-repo_2.x"] {
            assert!(RepoName::try_new(good).is_ok(), "{good}");
        }
        for bad in [
            "", "/tool", "tool/", "a//b", ".", "..", "a/../b", "a/./b", ".hidden", "Tool", "a b",
            "a\\b",
        ] {
            assert!(RepoName::try_new(bad).is_err(), "{bad}");
        }
        assert!(RepoName::try_new("a".repeat(MAX_REPO_NAME_LEN + 1)).is_err());
    }

    #[test]
    fn a_protocol_is_a_version_alone() {
        assert_eq!(
            GitProtocol::from_env("version=2").unwrap().as_ref(),
            "version=2"
        );
        assert_eq!(
            GitProtocol::from_env("x=y:version=1").unwrap().as_ref(),
            "version=1"
        );
        assert!(GitProtocol::from_env("version=2; rm -rf /").is_none());
        assert!(GitProtocol::try_new("version=").is_err());
    }

    #[test]
    fn services_read_back_from_their_programs() {
        for service in [
            GitService::UploadPack,
            GitService::ReceivePack,
            GitService::UploadArchive,
        ] {
            assert_eq!(service.program().parse::<GitService>().unwrap(), service);
        }
        assert!("git-shell".parse::<GitService>().is_err());
    }

    #[test]
    fn close_codes_roundtrip() {
        for close in Close::ALL {
            assert_eq!(Close::from_code(close.code().into()), Some(close));
        }
        assert_eq!(Close::from_code(0), None);
    }

    #[test]
    fn exit_codes_stay_in_range() {
        assert_eq!(exit_code(Some(1)), 1);
        assert_eq!(exit_code(Some(128)), 128);
        assert_eq!(exit_code(None), RESET_ABNORMAL);
        assert_eq!(exit_code(Some(-1)), RESET_ABNORMAL);
        assert_eq!(exit_code(Some(0)), RESET_ABNORMAL);
    }

    #[tokio::test]
    async fn a_hello_roundtrips_and_leaves_the_raw_bytes() {
        let device = lotus_auth::DeviceKey::from_secret(iroh_base::SecretKey::from_bytes(&[1; 32]));
        let hello = Hello {
            repo: RepoName::try_new("org/tool").unwrap(),
            service: GitService::ReceivePack,
            protocol: GitProtocol::from_env("version=2"),
            delegation: lotus_auth::delegate(
                &device,
                device.id().public(),
                ALPN,
                lotus_auth::TTL,
                std::time::SystemTime::now(),
            )
            .unwrap(),
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &hello).await.unwrap();
        buf.extend_from_slice(b"0000");

        let mut reader = buf.as_slice();
        assert_eq!(read_frame::<Hello, _>(&mut reader).await.unwrap(), hello);
        assert_eq!(reader, b"0000");
    }
}
