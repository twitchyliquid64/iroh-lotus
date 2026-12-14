//! The location of the filer of a volume. A session asks for the location
//! again before each dial. Thus if the filer moves (to a new address, or
//! because a different filer takes over the volume), the session finds the
//! new filer on its next connection.

use core::{fmt, future::Future, pin::Pin};

use filer_proto::VolumeName;
use iroh::EndpointAddr;

/// The reason why the filer was not found.
pub type LocateError = Box<dyn std::error::Error + Send + Sync>;

/// The result of [`Locate::locate`]. It is boxed, so that a session can hold
/// each type of locator as one type.
pub type Located<'a> = Pin<Box<dyn Future<Output = Result<EndpointAddr, LocateError>> + Send + 'a>>;

/// Finds the filer that serves a volume.
pub trait Locate: fmt::Debug + Send + Sync {
    /// The current address of the filer that serves `volume`.
    fn locate<'a>(&'a self, volume: &'a VolumeName) -> Located<'a>;
}

/// A fixed address: the address of the filer at the time it was recorded,
/// as in a ticket.
impl Locate for EndpointAddr {
    fn locate<'a>(&'a self, _: &'a VolumeName) -> Located<'a> {
        Box::pin(core::future::ready(Ok(self.clone())))
    }
}
