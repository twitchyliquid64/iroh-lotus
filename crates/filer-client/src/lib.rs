//! The client side of a filer: the side that mounts a volume.
//!
//! A client does not need a ledger, and this crate does not use `lotus-sdk`.
//! A client needs these three things:
//!  - A device key ([`DeviceKey`]), which the ledger lists. The key is in a
//!    file (mode 0600, made on first use). Each process binds a fresh
//!    endpoint key, and each connection carries a delegation from the device
//!    to that endpoint. Thus many processes of one device connect at once.
//!  - A locator ([`Locate`]) that gives the address of the filer of a volume.
//!    A fixed `EndpointAddr` (the address in a [`Ticket`]) is one locator.
//!    The `Ledger` of `filer-ledger` is another, for a program that has a
//!    ledger. That program wraps it in a [`Cached`], so that the client
//!    finds the last known address while lotusd is down.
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

/// A volume and the address of its filer, as one word that starts with
/// [`TICKET_PREFIX`]. A ticket contains no secret. The filer admits a client
/// by its device, never because the client has a ticket.
pub type Ticket = service_ledger::Ticket<Filers>;
pub use service_ledger::TicketError;

/// The start of the text of a filer ticket.
pub const TICKET_PREFIX: &str = Filers::TICKET_PREFIX;
