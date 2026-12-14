//! Length-prefixed canonical CBOR framing, as a [`tokio_util::codec`]
//! pair.
//!
//! A frame is a four-byte big-endian length, then that number of bytes of
//! canonical CBOR. The prefix limits the memory that a peer can make us
//! allocate. A frame with a length more than [`MAX_FRAME_LEN`] is a protocol
//! error, not a large read. The codec traits only transform `BytesMut`. They
//! use no runtime and no socket, so this layer is sans-io. The driver
//! connects the codec to a stream with `Framed`.

use tokio_util::{
    bytes::{Buf, BufMut, BytesMut},
    codec::{Decoder, Encoder},
};

use crate::{Error, proto::Message};

/// The largest frame body that each side reads or writes.
///
/// This is much larger than a normal envelope. An envelope larger than a
/// frame cannot be synced. The ledger does not limit envelope size, so this
/// value is the limit until it does.
pub const MAX_FRAME_LEN: u32 = 1 << 24;

/// Writes [`Message`]s to a byte stream and reads them from it, as frames.
#[derive(Debug, Default)]
pub struct Codec;

impl Decoder for Codec {
    type Item = Message;
    type Error = Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Message>, Error> {
        let Some(prefix) = src.get(..4) else {
            return Ok(None);
        };
        let len = u32::from_be_bytes(prefix.try_into().expect("the slice is four bytes"));
        if len > MAX_FRAME_LEN {
            return Err(Error::FrameTooLarge(len.into()));
        }

        let frame = 4 + len as usize;
        if src.len() < frame {
            src.reserve(frame - src.len());
            return Ok(None);
        }

        src.advance(4);
        let body = src.split_to(len as usize);
        wire::decode(&body).map(Some).map_err(Error::Wire)
    }
}

impl Encoder<Message> for Codec {
    type Error = Error;

    fn encode(&mut self, message: Message, dst: &mut BytesMut) -> Result<(), Error> {
        let body = wire::encode(&message).map_err(Error::Wire)?;
        let len = u32::try_from(body.len())
            .ok()
            .filter(|&len| len <= MAX_FRAME_LEN)
            .ok_or(Error::FrameTooLarge(body.len() as u64))?;

        dst.reserve(4 + body.len());
        dst.put_u32(len);
        dst.put_slice(&body);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        proto::{CaughtUp, Envelopes, NoSplit, Split},
        testutil::set,
    };
    use wire::EnvelopeDigest;

    fn d(byte: u8) -> EnvelopeDigest {
        EnvelopeDigest::from_bytes([byte; 32])
    }

    fn encode(message: Message) -> BytesMut {
        let mut buffer = BytesMut::new();
        Codec.encode(message, &mut buffer).unwrap();
        buffer
    }

    #[test]
    fn a_frame_round_trips() {
        let sent = Message::Envelopes(Envelopes {
            batch: vec![set(d(0xab), "a", "1"), set(d(0xcd), "b", "2")],
        });

        let mut buffer = encode(sent.clone());
        assert_eq!(Codec.decode(&mut buffer).unwrap(), Some(sent));
        assert!(buffer.is_empty(), "the frame is consumed exactly");
    }

    /// The decoder is incremental. It returns `None` for a partial prefix
    /// and a partial body. It returns the message when the frame is complete.
    #[test]
    fn decoding_waits_for_a_full_frame() {
        let sent = Message::Split(Split { at: d(0x11) });
        let frame = encode(sent.clone());

        let mut buffer = BytesMut::new();
        for &byte in &frame[..frame.len() - 1] {
            buffer.put_u8(byte);
            assert_eq!(Codec.decode(&mut buffer).unwrap(), None);
        }
        buffer.put_u8(frame[frame.len() - 1]);
        assert_eq!(Codec.decode(&mut buffer).unwrap(), Some(sent));
    }

    /// Consecutive frames in one buffer decode one frame per call. The
    /// remainder stays in the buffer for the next call, as `Framed` expects.
    #[test]
    fn frames_decode_back_to_back() {
        let first = Message::NoSplit(NoSplit {});
        let second = Message::CaughtUp(CaughtUp {});

        let mut buffer = encode(first.clone());
        buffer.extend_from_slice(&encode(second.clone()));

        assert_eq!(Codec.decode(&mut buffer).unwrap(), Some(first));
        assert_eq!(Codec.decode(&mut buffer).unwrap(), Some(second));
        assert_eq!(Codec.decode(&mut buffer).unwrap(), None);
    }

    /// The decoder checks the length prefix before it reads the body. Thus
    /// it refuses an oversized length without cost.
    #[test]
    fn an_oversized_length_prefix_is_refused() {
        let mut buffer = BytesMut::new();
        buffer.put_u32(MAX_FRAME_LEN + 1);
        assert!(matches!(
            Codec.decode(&mut buffer),
            Err(Error::FrameTooLarge(len)) if len == u64::from(MAX_FRAME_LEN) + 1
        ));
    }

    #[test]
    fn a_garbage_body_is_a_codec_error() {
        let mut buffer = BytesMut::new();
        buffer.put_u32(1);
        buffer.put_u8(0xff);
        assert!(matches!(Codec.decode(&mut buffer), Err(Error::Wire(_))));
    }

    /// The encoder refuses a message that is too large for a frame. It does
    /// not write it truncated or oversized.
    #[test]
    fn an_oversized_message_is_refused_at_encode() {
        let huge = "x".repeat(MAX_FRAME_LEN as usize + 1);
        let message = Message::Envelopes(Envelopes {
            batch: vec![set(d(0xab), "a", &huge)],
        });

        let mut buffer = BytesMut::new();
        assert!(matches!(
            Codec.encode(message, &mut buffer),
            Err(Error::FrameTooLarge(_))
        ));
        assert!(buffer.is_empty(), "nothing may be written on refusal");
    }
}
