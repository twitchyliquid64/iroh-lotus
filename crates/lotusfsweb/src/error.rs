//! What a request can fail with, and the status each failure answers with.

use std::io;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use filer_client::proto::{Close, VolumeName, fs::Errno};

use crate::view;

/// Why a request could not be served.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The URL names no place on a volume, or the body is no form.
    #[error("{0}")]
    BadRequest(String),
    /// The request was understood and what it asks for refused.
    #[error("{0}")]
    Invalid(String),
    /// A write that another site's page had the browser send.
    #[error("a write from another site's page is refused")]
    CrossSite,
    #[error("no volume named `{0}` is served here")]
    NoSuchVolume(VolumeName),
    /// The filer refused the operation, or could not be reached for it.
    #[error(transparent)]
    Filer(#[from] filer_client::Error),
    /// The browser stopped sending a file part way, or sent no form.
    #[error("reading the upload")]
    Upload(#[source] io::Error),
    /// A request of several writes stopped part way: what `done` says
    /// stands on the volume, and the rest failed as `source` says.
    #[error("{done}, but then")]
    Halfway {
        done: String,
        #[source]
        source: Box<Error>,
    },
}

impl Error {
    /// The status this failure is answered with.
    pub fn status(&self) -> StatusCode {
        match self {
            Error::BadRequest(_) | Error::Upload(_) => StatusCode::BAD_REQUEST,
            Error::Invalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Error::CrossSite => StatusCode::FORBIDDEN,
            Error::NoSuchVolume(_) => StatusCode::NOT_FOUND,
            Error::Filer(filer_client::Error::Op(errno)) => match errno {
                Errno::NotFound | Errno::Stale => StatusCode::NOT_FOUND,
                Errno::ReadOnly | Errno::Access => StatusCode::FORBIDDEN,
                Errno::Exists | Errno::NotEmpty => StatusCode::CONFLICT,
                Errno::NotDir
                | Errno::IsDir
                | Errno::Invalid
                | Errno::CrossDevice
                | Errno::Unsupported => StatusCode::UNPROCESSABLE_ENTITY,
                Errno::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
                Errno::NoSpace => StatusCode::INSUFFICIENT_STORAGE,
                Errno::Io => StatusCode::BAD_GATEWAY,
            },
            Error::Filer(filer_client::Error::Refused(Close::NotPermitted | Close::Revoked)) => {
                StatusCode::FORBIDDEN
            }
            Error::Filer(_) => StatusCode::BAD_GATEWAY,
            Error::Halfway { source, .. } => source.status(),
        }
    }

    /// Whether the filer turned this client away from the volume: what
    /// listing its endpoint id in the ledger fixes.
    pub fn is_not_permitted(&self) -> bool {
        match self {
            Error::Filer(filer_client::Error::Refused(Close::NotPermitted | Close::Revoked)) => {
                true
            }
            Error::Halfway { source, .. } => source.is_not_permitted(),
            _ => false,
        }
    }

    /// The failure as a person reads it: the whole source chain, since the
    /// top of it alone ("connecting to the filer") says nothing actionable.
    pub fn describe(&self) -> String {
        match self {
            Error::Filer(filer_client::Error::Op(errno)) => refusal(*errno).to_owned(),
            Error::Halfway { done, source } => format!("{done}, but then: {}", source.describe()),
            // A wrapper that already quotes its source is not said twice.
            _ => std::iter::successors(Some(self as &dyn std::error::Error), |err| err.source())
                .map(ToString::to_string)
                .fold(Vec::<String>::new(), |mut said, next| {
                    if !said.last().is_some_and(|last| last.ends_with(&next)) {
                        said.push(next);
                    }
                    said
                })
                .join(": "),
        }
    }
}

/// What the filer's refusal of an operation means, for a person.
fn refusal(errno: Errno) -> &'static str {
    match errno {
        Errno::NotFound => "nothing is there under that name",
        Errno::Exists => "the name is taken",
        Errno::NotDir => "that is not a directory",
        Errno::IsDir => "that is a directory",
        Errno::NotEmpty => "the directory still holds entries",
        Errno::Stale => "the file changed under the request; look again",
        Errno::ReadOnly => "this client may only read the volume",
        Errno::Access => "the filer's own user may not do that to the file",
        Errno::Invalid => "that makes no sense for what it names",
        Errno::NoSpace => "the volume is full",
        Errno::TooLarge => "the file would be larger than the volume allows",
        Errno::CrossDevice => "that is on another filesystem, which the filer does not serve",
        Errno::Unsupported => "the filer does not do that to this kind of file",
        Errno::Io => "the filer's storage failed",
    }
}

impl IntoResponse for Error {
    /// The bare failure, for when it happens before a handler runs — an
    /// unreadable URL — and there is no page to draw it in.
    fn into_response(self) -> Response {
        let status = self.status();
        (status, view::bare(status, &self.describe())).into_response()
    }
}
