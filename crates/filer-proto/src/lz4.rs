//! A byte stream compressed with LZ4, under [`ALPN_LZ4`](crate::ALPN_LZ4):
//! the framing the whole protocol runs on, below its frames and a put's
//! raw bytes alike.
//!
//! The stream is a run of blocks, each at most [`BLOCK_LEN`] bytes once
//! decompressed and decodable on its own:
//!
//!  - a stored block: a big-endian `u32` length, then that many bytes as
//!    they are;
//!  - a packed block: a big-endian `u32` of its decompressed length with
//!    [`PACKED`] set, another of its compressed length, then an LZ4 block
//!    of that many bytes.
//!
//! A block is packed only where that makes it smaller, so a stream of
//! what does not compress grows by four bytes a block. A block's
//! decompressed length is said before it is decompressed and bounded by
//! [`BLOCK_LEN`], so a reader never holds more than one block's worth of
//! anything, whatever the stream claims.
//!
//! A writer ([`writer`]) cuts a block wherever it is flushed, so a frame
//! written and flushed reaches the other side whole.

use std::io;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::{
    codec::{Decoder, Encoder, FramedRead, FramedWrite},
    io::{CopyToBytes, SinkWriter, StreamReader},
};

/// The most bytes a block holds once decompressed: LZ4's 64 KiB window.
pub const BLOCK_LEN: usize = 64 * 1024;

/// The bit of a block's first word that says it is packed.
pub const PACKED: u32 = 1 << 31;

/// Blocks shorter than this are stored: they would not come out smaller.
const MIN_PACKED: usize = 64;

/// An [`AsyncWrite`] that compresses what is written into `W`.
pub type Writer<W> = SinkWriter<CopyToBytes<FramedWrite<W, Lz4>>>;

/// An [`AsyncRead`] of what was compressed into `R`.
pub type Reader<R> = StreamReader<FramedRead<R, Lz4>, BytesMut>;

/// Compresses what is written to it into `inner`.
pub fn writer<W: AsyncWrite>(inner: W) -> Writer<W> {
    SinkWriter::new(CopyToBytes::new(FramedWrite::new(inner, Lz4)))
}

/// Decompresses what `inner` holds.
pub fn reader<R: AsyncRead>(inner: R) -> Reader<R> {
    StreamReader::new(FramedRead::new(inner, Lz4))
}

/// The block codec, for [`FramedRead`] and [`FramedWrite`].
#[derive(Debug, Default, Copy, Clone)]
pub struct Lz4;

/// How a block begins.
enum Head {
    Stored { len: usize },
    Packed { len: usize, packed: usize },
}

impl Head {
    /// The head at the start of `src`, `None` until all of it is there.
    fn parse(src: &[u8]) -> io::Result<Option<Self>> {
        let word = |at: usize| {
            src.get(at..at + 4)
                .map(|w| u32::from_be_bytes(w.try_into().expect("four bytes")))
        };
        let Some(first) = word(0) else {
            return Ok(None);
        };
        let len = (first & !PACKED) as usize;
        if len == 0 || len > BLOCK_LEN {
            return Err(invalid("a block's length is out of range"));
        }
        if first & PACKED == 0 {
            return Ok(Some(Head::Stored { len }));
        }
        word(4)
            .map(|packed| match packed as usize {
                // A block that did not come out smaller is stored.
                packed if packed == 0 || packed >= len => {
                    Err(invalid("a packed block is no smaller than it unpacks to"))
                }
                packed => Ok(Head::Packed { len, packed }),
            })
            .transpose()
    }

    /// How many bytes the head itself takes.
    fn size(&self) -> usize {
        match self {
            Head::Stored { .. } => 4,
            Head::Packed { .. } => 8,
        }
    }

    /// How many bytes follow it.
    fn body(&self) -> usize {
        match *self {
            Head::Stored { len } => len,
            Head::Packed { packed, .. } => packed,
        }
    }
}

fn invalid(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

impl Encoder<Bytes> for Lz4 {
    type Error = io::Error;

    fn encode(&mut self, plain: Bytes, dst: &mut BytesMut) -> io::Result<()> {
        plain
            .chunks(BLOCK_LEN)
            .for_each(|block| encode_block(block, dst));
        Ok(())
    }
}

/// Appends `block`, at most [`BLOCK_LEN`] bytes, to `dst`: packed where
/// that is smaller, stored otherwise.
fn encode_block(block: &[u8], dst: &mut BytesMut) {
    let len = u32::try_from(block.len()).expect("a block is at most BLOCK_LEN");
    let start = dst.len();
    if block.len() >= MIN_PACKED {
        dst.resize(
            start + 8 + lz4_flex::block::get_maximum_output_size(block.len()),
            0,
        );
        let packed = lz4_flex::block::compress_into(block, &mut dst[start + 8..])
            .expect("the output is sized by get_maximum_output_size");
        if packed < block.len() {
            let packed = u32::try_from(packed).expect("smaller than the block");
            dst[start..start + 4].copy_from_slice(&(len | PACKED).to_be_bytes());
            dst[start + 4..start + 8].copy_from_slice(&packed.to_be_bytes());
            dst.truncate(start + 8 + packed as usize);
            return;
        }
        dst.truncate(start);
    }
    dst.put_u32(len);
    dst.put_slice(block);
}

impl Decoder for Lz4 {
    type Item = BytesMut;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        let Some(head) = Head::parse(src)? else {
            return Ok(None);
        };
        let whole = head.size() + head.body();
        if src.len() < whole {
            src.reserve(whole - src.len());
            return Ok(None);
        }
        src.advance(head.size());
        let body = src.split_to(head.body());
        match head {
            Head::Stored { .. } => Ok(Some(body)),
            Head::Packed { len, .. } => {
                let mut plain = BytesMut::zeroed(len);
                match lz4_flex::block::decompress_into(&body, &mut plain) {
                    Ok(n) if n == len => Ok(Some(plain)),
                    Ok(_) => Err(invalid("a packed block unpacks short of its length")),
                    Err(e) => Err(io::Error::new(io::ErrorKind::InvalidData, e)),
                }
            }
        }
    }

    fn decode_eof(&mut self, src: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        match self.decode(src)? {
            None if !src.is_empty() => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the stream ended part way through a block",
            )),
            decoded => Ok(decoded),
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    /// What `writes` come out as, each written and flushed in turn.
    async fn wire(writes: &[&[u8]]) -> Vec<u8> {
        let mut wire = Vec::new();
        let mut w = writer(&mut wire);
        for write in writes {
            w.write_all(write).await.unwrap();
            w.flush().await.unwrap();
        }
        drop(w);
        wire
    }

    async fn unpack(wire: &[u8]) -> io::Result<Vec<u8>> {
        let mut plain = Vec::new();
        reader(wire).read_to_end(&mut plain).await.map(|_| plain)
    }

    /// Text-like and repetitive: compresses well.
    fn text(len: usize) -> Vec<u8> {
        b"the quick brown fox jumps over the lazy dog\n"
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect()
    }

    /// No two bytes related: compresses not at all.
    fn noise(len: usize) -> Vec<u8> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"noise");
        let mut out = vec![0; len];
        hasher.finalize_xof().fill(&mut out);
        out
    }

    #[tokio::test]
    async fn what_is_written_is_what_is_read() {
        let (a, b, c) = (text(200_000), noise(70_000), b"tiny".to_vec());

        let wire = wire(&[&a, &b, &c, &a[..10]]).await;

        assert_eq!(
            unpack(&wire).await.unwrap(),
            [&a[..], &b, &c, &a[..10]].concat()
        );
    }

    #[tokio::test]
    async fn repetitive_bytes_shrink() {
        let plain = text(512 * 1024);

        let wire = wire(&[&plain]).await;

        assert!(wire.len() < plain.len() / 10, "{} bytes", wire.len());
    }

    #[tokio::test]
    async fn incompressible_bytes_grow_by_a_word_a_block() {
        let plain = noise(512 * 1024);

        let wire = wire(&[&plain]).await;

        assert_eq!(
            wire.len(),
            plain.len() + 4 * plain.len().div_ceil(BLOCK_LEN)
        );
    }

    #[tokio::test]
    async fn a_flush_delivers_what_was_written() {
        let (near, far) = duplex(1024 * 1024);
        let (mut w, mut r) = (writer(near), reader(far));

        w.write_all(b"hello").await.unwrap();
        w.flush().await.unwrap();

        // `w` stays open: the block was cut at the flush, not at the end.
        let mut got = [0; 5];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
    }

    #[tokio::test]
    async fn a_stream_cut_mid_block_is_an_error() {
        let wire = wire(&[&text(10_000)]).await;

        let err = unpack(&wire[..wire.len() - 1]).await.unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn a_block_claiming_more_than_block_len_is_refused() {
        let head = ((BLOCK_LEN as u32 + 1) | PACKED).to_be_bytes();
        let wire = [&head[..], &10u32.to_be_bytes(), &[0; 10]].concat();

        let err = unpack(&wire).await.unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn a_packed_block_that_unpacks_short_is_refused() {
        let packed = lz4_flex::block::compress(&text(1000));
        let head = (2000u32 | PACKED).to_be_bytes();
        let wire = [&head[..], &(packed.len() as u32).to_be_bytes(), &packed].concat();

        let err = unpack(&wire).await.unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
