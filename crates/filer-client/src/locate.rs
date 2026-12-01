//! Where a volume's filer is: asked afresh before every dial, so a session
//! that outlives a filer's move — a new address, or a takeover by another
//! filer — follows it on its next connection.

use core::{fmt, future::Future, pin::Pin};

use filer_proto::VolumeName;
use iroh::EndpointAddr;

/// Why the filer could not be found.
pub type LocateError = Box<dyn std::error::Error + Send + Sync>;

/// The answer to [`Locate::locate`], boxed so a session can hold any
/// locator behind one type.
pub type Located<'a> = Pin<Box<dyn Future<Output = Result<EndpointAddr, LocateError>> + Send + 'a>>;

/// Says where the filer serving a volume is.
pub trait Locate: fmt::Debug + Send + Sync {
    /// The filer serving `volume`, as it can be dialled now.
    fn locate<'a>(&'a self, volume: &'a VolumeName) -> Located<'a>;
}

/// A fixed address: wherever the filer was when it was written down, as a
/// ticket has it.
impl Locate for EndpointAddr {
    fn locate<'a>(&'a self, _: &'a VolumeName) -> Located<'a> {
        Box::pin(core::future::ready(Ok(self.clone())))
    }
}
