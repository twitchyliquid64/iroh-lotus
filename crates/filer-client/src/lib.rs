//! A filer, from the side that mounts it.
//!
//! A client needs three things and no ledger: a key of its own, which is
//! all a filer knows it by ([`key`]); something to say where a volume's
//! filer is ([`Locate`]) — a [`Ticket`]'s address, or a ledger read by
//! whoever has one; and a [`Session`], which keeps a connection to that
//! filer and carries operations over it.

pub mod key;

mod locate;
pub use locate::{Locate, LocateError, Located};

mod relay;
pub use relay::{Relay, RelayError};

mod session;
pub use session::{CopyError, Error, Session};

mod ticket;
pub use ticket::{PREFIX as TICKET_PREFIX, Ticket, TicketError};

pub use filer_proto as proto;
