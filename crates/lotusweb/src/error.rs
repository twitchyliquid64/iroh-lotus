//! The errors of a request, and the HTTP status of each error.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};

use crate::view;

/// Why a request could not be served.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The URL does not name a ledger location: the namespace or path is malformed.
    #[error("{0}")]
    BadRequest(String),
    /// The request was valid, but its content was refused. The text is not a
    /// value, or the chain rejected the write.
    #[error("{0}")]
    Invalid(String),
    /// The daemon could not be reached, or it failed while it served the request.
    #[error(transparent)]
    Daemon(lotus_sdk::Error),
    /// A password could not be hashed.
    #[error("hashing the password")]
    Hash(#[source] argon2::password_hash::Error),
    /// A request of several writes stopped part way. The writes that `done`
    /// describes are on the chain. The rest failed with `source`.
    #[error("{done}, but then")]
    Halfway {
        done: String,
        #[source]
        source: Box<Error>,
    },
}

impl From<lotus_sdk::Error> for Error {
    /// If the chain refuses a write, the request is at fault, not the daemon.
    fn from(err: lotus_sdk::Error) -> Self {
        if err.is_rejected() {
            Error::Invalid(describe(&err))
        } else {
            Error::Daemon(err)
        }
    }
}

impl Error {
    /// Returns the HTTP status for this failure.
    pub fn status(&self) -> StatusCode {
        match self {
            Error::BadRequest(_) => StatusCode::BAD_REQUEST,
            Error::Invalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Error::Daemon(err) if err.is_daemon_unreachable() => StatusCode::BAD_GATEWAY,
            Error::Daemon(_) | Error::Hash(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Error::Halfway { source, .. } => source.status(),
        }
    }

    /// Returns the failure as text for a person. It contains the whole source
    /// chain, because the top error alone ("could not connect") does not tell
    /// the person what to do.
    pub fn describe(&self) -> String {
        describe(self)
    }
}

/// Joins an error and its sources into one line.
fn describe(err: &dyn std::error::Error) -> String {
    std::iter::successors(Some(err), |err| (*err).source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}

impl IntoResponse for Error {
    /// Returns the failure without a sidebar. It is for a failure before a
    /// handler runs (for example, an unreadable URL), when no daemon is
    /// available to supply the sidebar.
    fn into_response(self) -> Response {
        let status = self.status();
        (status, view::bare(status, &self.describe())).into_response()
    }
}
