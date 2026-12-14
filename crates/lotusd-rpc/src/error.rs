//! The crate's error type.

use crate::{Failure, MAX_FRAME_LEN};

/// An error that occurs in the local control protocol.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The connection failed.
    #[error("local socket I/O failed")]
    IO(#[source] std::io::Error),
    /// The body of a frame was not the CBOR that the protocol expects.
    #[error("frame could not be encoded or decoded")]
    Codec(#[source] wire::Error),
    /// A frame declared or needed a body larger than [`MAX_FRAME_LEN`].
    #[error("frame of {0} bytes exceeds the {MAX_FRAME_LEN} byte limit")]
    FrameTooLarge(u64),
    /// The connection ended in the middle of a frame.
    #[error("connection ended mid-frame")]
    Truncated,
    /// The peer sent a response for a different method than the requested method.
    #[error("{got} is not an answer to a {expected} request")]
    UnexpectedResponse {
        /// The method that was requested.
        expected: &'static str,
        /// The response variant that the peer sent.
        got: &'static str,
    },
    /// The peer reported a failure. A [`Handler`](crate::Handler) also uses this
    /// variant to report a failure: [`serve`](crate::serve) sends it as the last
    /// frame of the stream and does not drop the connection.
    #[error("request could not be served: {0}")]
    Failed(Failure),
    /// The connection closed before a single response arrived.
    #[error("connection closed without an answer")]
    NoResponse,
}

impl From<Failure> for Error {
    fn from(failure: Failure) -> Self {
        Error::Failed(failure)
    }
}
