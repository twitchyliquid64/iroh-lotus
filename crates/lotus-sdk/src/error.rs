//! The errors that can occur between a program and the daemon.

use std::{io, path::PathBuf};

use lotusd_rpc::{Failure, FailureKind};

/// An error that occurred while connecting to the daemon, or an error that
/// the daemon reported.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The state directory is not known, so there is no socket to look for.
    #[error(
        "no state directory found: set {} or name the socket",
        crate::STATE_DIR_ENV
    )]
    NoStateDir,
    /// The connection to the control socket failed.
    #[error("could not connect to the daemon at {}", path.display())]
    Connect {
        /// The socket of the failed connection.
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// The connection to the daemon succeeded, and then the request failed.
    /// The failure occurred on the wire, or the daemon reported a [`Failure`].
    #[error(transparent)]
    Rpc(#[from] lotusd_rpc::Error),
}

impl Error {
    /// Returns the failure that the daemon reported, if this error is such a
    /// failure. The daemon understood the request and could not, or did not,
    /// serve it.
    pub fn failure(&self) -> Option<&Failure> {
        match self {
            Error::Rpc(lotusd_rpc::Error::Failed(failure)) => Some(failure),
            _ => None,
        }
    }

    /// Tells if the chain refused the request. The same request gets the same
    /// response again. The request must change.
    pub fn is_rejected(&self) -> bool {
        self.failure()
            .is_some_and(|failure| failure.kind == FailureKind::Rejected)
    }

    /// Tells if no daemon listens at the socket. This is true if:
    ///  - there is no socket file (no daemon ran there, or the state directory
    ///    belongs to another user), or
    ///  - nothing accepts connections on the socket file (a daemon left it
    ///    after it stopped).
    pub fn is_daemon_unreachable(&self) -> bool {
        matches!(
            self,
            Error::Connect { source, .. }
                if matches!(
                    source.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                )
        )
    }
}
