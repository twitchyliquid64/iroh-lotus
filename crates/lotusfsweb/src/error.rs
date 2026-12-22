//! The failures of a request, and the HTTP status of each failure.

use std::io;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use filer_client::proto::{Close, VolumeName, fs::Errno};

use crate::view;

/// The reason that the server could not serve a request.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The URL does not name a place on a volume, or the body is not a form.
    #[error("{0}")]
    BadRequest(String),
    /// The server understood the request and refused the operation.
    #[error("{0}")]
    Invalid(String),
    /// A write that the browser sent from a page of another site.
    #[error("a write from another site's page is refused")]
    CrossSite,
    /// The file changed after the editor opened it.
    #[error("{0} changed after the editor opened it; save again to replace it with this text")]
    Changed(String),
    #[error("no volume named `{0}` is served here")]
    NoSuchVolume(VolumeName),
    /// The filer refused the operation, or the server could not connect to
    /// the filer.
    #[error(transparent)]
    Filer(#[from] filer_client::Error),
    /// The browser stopped before it sent all of a file, or sent no form.
    #[error("reading the upload")]
    Upload(#[source] io::Error),
    /// A request with several writes stopped before it completed. The
    /// writes in `done` are on the volume. The other writes failed with
    /// `source`.
    #[error("{done}, but then")]
    Halfway {
        done: String,
        #[source]
        source: Box<Error>,
    },
}

impl Error {
    /// The HTTP status for this failure.
    pub fn status(&self) -> StatusCode {
        match self {
            Error::BadRequest(_) | Error::Upload(_) => StatusCode::BAD_REQUEST,
            Error::Invalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Error::CrossSite => StatusCode::FORBIDDEN,
            Error::Changed(_) => StatusCode::CONFLICT,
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

    /// Whether the filer refused this client access to the volume. To fix
    /// this, list the device id of the client in the ledger.
    pub fn is_not_permitted(&self) -> bool {
        match self {
            Error::Filer(filer_client::Error::Refused(Close::NotPermitted | Close::Revoked)) => {
                true
            }
            Error::Halfway { source, .. } => source.is_not_permitted(),
            _ => false,
        }
    }

    /// The failure as text for a person. It contains the full source chain,
    /// because the top error alone ("connecting to the filer") does not tell
    /// the person what to do.
    pub fn describe(&self) -> String {
        match self {
            Error::Filer(filer_client::Error::Op(errno)) => refusal(*errno).to_owned(),
            Error::Halfway { done, source } => format!("{done}, but then: {}", source.describe()),
            // If a wrapper already contains the text of its source, do not
            // write the source two times.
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

/// Explains to a person the refusal of an operation by the filer.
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
    /// The failure without a page. This is for a failure before a handler
    /// runs, for example a URL that cannot be read. Then there is no page
    /// in which to show the failure.
    fn into_response(self) -> Response {
        let status = self.status();
        (status, view::bare(status, &self.describe())).into_response()
    }
}
