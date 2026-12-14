use crate::frame::MAX_FRAME_LEN;

/// An error when frames are written to or read from the wire.
///
/// Session machines never return this error. When a peer breaks the
/// protocol, the machine emits an [`Effect::Violation`](crate::Effect).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A message failed to encode or decode.
    #[error("message codec")]
    Wire(#[from] wire::Error),
    /// A frame is longer than [`MAX_FRAME_LEN`]. Contains the length that the frame header gives.
    #[error("a frame of {0} bytes exceeds the {MAX_FRAME_LEN}-byte cap")]
    FrameTooLarge(u64),
    /// The underlying stream failed.
    #[error("stream")]
    Io(#[from] std::io::Error),
}
