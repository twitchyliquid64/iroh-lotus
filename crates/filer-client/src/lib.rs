//! The client side of a filer: the side that mounts a volume.
//!
//! A client does not need a ledger. It needs these three things:
//!  - A device key ([`DeviceKey`]), which the ledger lists. Each connection
//!    carries a delegation from it to the endpoint of the process, so many
//!    processes of one device connect at once.
//!  - A locator ([`Locate`]) that gives the address of the filer of a volume.
//!    This is the address in a [`Ticket`], or a ledger read by a program that
//!    has a ledger.
//!  - A [`Session`], which keeps a connection to that filer and sends
//!    operations over it.
//!
//! [`push`] copies a set of local files to a volume over a session.

pub use lotus_auth::DeviceKey;

pub mod push;

mod session;
pub use session::{CopyError, Error, Session};

pub use filer_proto as proto;
use filer_proto::VolumeName;
use service_ledger::Service;

/// The filer service: the `filers` namespace lists its volumes.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct Filers;

impl Service for Filers {
    type Name = VolumeName;
    const NAMESPACE: &'static str = "filers";
    const TICKET_PREFIX: &'static str = "lotusfs1";
    const SERVER: &'static str = "filer";
    const ITEM: &'static str = "volume";
}

/// Finds the filer of a volume.
pub trait Locate: service_ledger::Locate<Filers> {}
impl<L: service_ledger::Locate<Filers>> Locate for L {}

pub use service_ledger::{Cached, LocateError, Located};

/// A volume and the address of its filer.
pub type Ticket = service_ledger::Ticket<Filers>;
pub use service_ledger::TicketError;

/// The start of the text of a filer ticket.
pub const TICKET_PREFIX: &str = Filers::TICKET_PREFIX;
