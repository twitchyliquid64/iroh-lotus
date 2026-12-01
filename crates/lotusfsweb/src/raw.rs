//! A file's contents as an HTTP response: whole or one byte range of it,
//! read from the filer a request at a time as the browser takes them.

use std::ops::Range;

use axum::{
    body::{Body, Bytes},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{
            ACCEPT_RANGES, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE,
            CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, IF_RANGE, RANGE, X_CONTENT_TYPE_OPTIONS,
        },
    },
    response::{IntoResponse, Response},
};
use filer_client::{
    Session,
    proto::fs::{Attr, MAX_IO_LEN, NodeId, Read, Request},
};
use percent_encoding::utf8_percent_encode;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::place::SEGMENT;

/// What a file's contents are sent as when its name says nothing a browser
/// can safely show: downloaded, never rendered.
const OPAQUE: &str = "application/octet-stream";

/// How much of a file a request wants.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Wanted {
    Whole,
    Part(Range<u64>),
    /// A range that begins past the end of the file.
    Unsatisfiable,
}

impl Wanted {
    /// Reads a `Range` header against a file of `size` bytes. One this
    /// does not understand — another unit, several ranges, no range at
    /// all — is ignored, as a server may: the whole file answers it.
    fn parse(header: &str, size: u64) -> Self {
        let Some((first, last)) = header
            .strip_prefix("bytes=")
            .filter(|spec| !spec.contains(','))
            .and_then(|spec| spec.split_once('-'))
        else {
            return Wanted::Whole;
        };
        match (first.trim(), last.trim()) {
            ("", suffix) => match suffix.parse::<u64>() {
                Ok(0) => Wanted::Unsatisfiable,
                Ok(_) if size == 0 => Wanted::Unsatisfiable,
                Ok(len) => Wanted::Part(size.saturating_sub(len)..size),
                Err(_) => Wanted::Whole,
            },
            (first, last) => {
                let last = match last {
                    "" => Ok(u64::MAX),
                    last => last.parse::<u64>(),
                };
                match (first.parse::<u64>(), last) {
                    (Ok(first), Ok(last)) if first > last => Wanted::Whole,
                    (Ok(first), Ok(_)) if first >= size => Wanted::Unsatisfiable,
                    (Ok(first), Ok(last)) => Wanted::Part(first..last.saturating_add(1).min(size)),
                    _ => Wanted::Whole,
                }
            }
        }
    }
}

/// The type a file named `name` is sent as, when it is one a browser shows
/// without running anything from it. Anything else — HTML, SVG, a script —
/// would run with the page's own reach over the volume.
pub fn shown_as(name: &str) -> Option<&'static str> {
    let (_, extension) = name.rsplit_once('.')?;
    match extension.to_ascii_lowercase().as_str() {
        "txt" | "log" | "md" | "csv" | "json" | "toml" | "yaml" | "yml" | "ini" | "conf" => {
            Some("text/plain; charset=utf-8")
        }
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "avif" => Some("image/avif"),
        "mp4" => Some("video/mp4"),
        "webm" => Some("video/webm"),
        "mp3" => Some("audio/mpeg"),
        "ogg" => Some("audio/ogg"),
        "wav" => Some("audio/wav"),
        _ => None,
    }
}

/// Whether a file named `name` is an image a page can show in place.
pub fn is_image(name: &str) -> bool {
    shown_as(name).is_some_and(|kind| kind.starts_with("image/"))
}

/// A validator for the file as `attr` describes it: another file under
/// the name, or the same one since written to, has another.
fn etag(attr: &Attr) -> String {
    format!(
        "\"{:x}-{:x}-{:x}.{:x}-{:x}\"",
        attr.node.ino(),
        attr.node.generation(),
        attr.mtime.secs,
        attr.mtime.nanos,
        attr.size
    )
}

/// The contents of the file `attr` describes, named `name`, as `headers`
/// ask for them.
pub fn respond(session: Arc<Session>, attr: &Attr, name: &str, headers: &HeaderMap) -> Response {
    let size = attr.size;
    let etag = etag(attr);
    let text = |name| headers.get(name).and_then(|value| value.to_str().ok());
    // A range asked of another version of the file is answered whole.
    let current = text(IF_RANGE).is_none_or(|validator| validator == etag);
    let wanted = match text(RANGE) {
        Some(range) if current => Wanted::parse(range, size),
        _ => Wanted::Whole,
    };

    let kind = shown_as(name);
    let disposition = format!(
        "{}; filename*=UTF-8''{}",
        if kind.is_some() {
            "inline"
        } else {
            "attachment"
        },
        utf8_percent_encode(name, SEGMENT)
    );
    let common = [
        (ACCEPT_RANGES, HeaderValue::from_static("bytes")),
        (ETAG, ascii(&etag)),
    ];
    let (status, range) = match wanted {
        Wanted::Whole => (StatusCode::OK, 0..size),
        Wanted::Part(range) => (StatusCode::PARTIAL_CONTENT, range),
        Wanted::Unsatisfiable => {
            return (
                StatusCode::RANGE_NOT_SATISFIABLE,
                common,
                [(CONTENT_RANGE, ascii(&format!("bytes */{size}")))],
            )
                .into_response();
        }
    };
    let part = (status == StatusCode::PARTIAL_CONTENT).then(|| {
        let last = range.end - 1;
        [(
            CONTENT_RANGE,
            ascii(&format!("bytes {}-{last}/{size}", range.start)),
        )]
    });
    (
        status,
        common,
        part,
        [
            (
                CONTENT_TYPE,
                HeaderValue::from_static(kind.unwrap_or(OPAQUE)),
            ),
            (CONTENT_LENGTH, HeaderValue::from(range.end - range.start)),
            (CONTENT_DISPOSITION, ascii(&disposition)),
            (X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
            // Whatever a browser makes of the bytes, it runs none of them.
            (CONTENT_SECURITY_POLICY, HeaderValue::from_static("sandbox")),
        ],
        contents(session, attr.node, range),
    )
        .into_response()
}

fn ascii(text: &str) -> HeaderValue {
    HeaderValue::from_str(text).expect("built from ASCII")
}

/// Why a file's contents stopped short of what the response promised.
#[derive(Debug, thiserror::Error)]
enum Cut {
    #[error(transparent)]
    Filer(#[from] filer_client::Error),
    #[error("the file ended at byte {0}, before the response did")]
    Shrunk(u64),
}

/// The bytes of `node` in `range`, as a body that reads them from the
/// filer no faster than they are taken: one chunk waits to be sent while
/// the next is read. A file that turns out shorter than `range` ends the
/// body in an error, so the response is seen to be cut off, not complete.
fn contents(session: Arc<Session>, node: NodeId, range: Range<u64>) -> Body {
    let (chunks, body) = mpsc::channel::<Result<Bytes, Cut>>(1);
    tokio::spawn(async move {
        let mut offset = range.start;
        while offset < range.end {
            let len =
                u32::try_from(range.end - offset).map_or(MAX_IO_LEN, |left| left.min(MAX_IO_LEN));
            let chunk = session
                .data(Request::Read(Read { node, offset, len }))
                .await
                .map_err(Cut::Filer)
                .and_then(|data| match data.len() {
                    0 => Err(Cut::Shrunk(offset)),
                    _ => Ok(data.into_vec()),
                })
                .map(|mut data| {
                    data.truncate(len as usize);
                    Bytes::from(data)
                })
                .inspect_err(|error| tracing::warn!(%error, offset, "a download was cut off"));
            let read = chunk.as_ref().map_or(0, |chunk| chunk.len() as u64);
            // Nobody is taking the body any more: the browser went away.
            if chunks.send(chunk).await.is_err() || read == 0 {
                return;
            }
            offset += read;
        }
    });
    Body::from_stream(ReceiverStream::new(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_range_is_read_against_the_size_of_the_file() {
        assert_eq!(Wanted::parse("bytes=0-0", 10), Wanted::Part(0..1));
        assert_eq!(Wanted::parse("bytes=2-5", 10), Wanted::Part(2..6));
        assert_eq!(Wanted::parse("bytes=2-", 10), Wanted::Part(2..10));
        assert_eq!(Wanted::parse("bytes=-3", 10), Wanted::Part(7..10));
        // Past the end, a range is cut to what there is.
        assert_eq!(Wanted::parse("bytes=2-99", 10), Wanted::Part(2..10));
        assert_eq!(Wanted::parse("bytes=-99", 10), Wanted::Part(0..10));
        assert_eq!(
            Wanted::parse(&format!("bytes=2-{}", u64::MAX), 10),
            Wanted::Part(2..10)
        );
    }

    #[test]
    fn a_range_that_begins_past_the_end_cannot_be_met() {
        assert_eq!(Wanted::parse("bytes=10-", 10), Wanted::Unsatisfiable);
        assert_eq!(Wanted::parse("bytes=10-12", 10), Wanted::Unsatisfiable);
        assert_eq!(Wanted::parse("bytes=-0", 10), Wanted::Unsatisfiable);
        assert_eq!(Wanted::parse("bytes=0-", 0), Wanted::Unsatisfiable);
        assert_eq!(Wanted::parse("bytes=-5", 0), Wanted::Unsatisfiable);
    }

    #[test]
    fn a_range_this_does_not_read_is_answered_whole() {
        for header in [
            "bytes=0-1,4-5",
            "lines=0-1",
            "bytes=5-2",
            "bytes=a-b",
            "bytes=-",
            "bytes=",
            "bytes=-x",
            "0-1",
        ] {
            assert_eq!(Wanted::parse(header, 10), Wanted::Whole, "{header}");
        }
    }

    #[test]
    fn only_what_runs_nothing_is_shown_in_place() {
        assert_eq!(shown_as("a.PNG"), Some("image/png"));
        assert_eq!(shown_as("notes.txt"), Some("text/plain; charset=utf-8"));
        assert_eq!(shown_as("page.html"), None);
        assert_eq!(shown_as("drawing.svg"), None);
        assert_eq!(shown_as("png"), None);
        assert!(is_image("a.jpeg") && !is_image("a.txt"));
    }
}
