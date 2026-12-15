//! The client side of a filer: the side that mounts a volume.
//!
//! A client does not need a ledger. It needs these three things:
//!  - Its own key ([`key`]). The filer identifies the client only by this key.
//!  - A locator ([`Locate`]) that gives the address of the filer of a volume.
//!    This is the address in a [`Ticket`], or a ledger read by a program that
//!    has a ledger.
//!  - A [`Session`], which keeps a connection to that filer and sends
//!    operations over it.
//!
//! [`push`] copies a set of local files to a volume over a session.

pub mod key;

mod locate;
pub use locate::{Locate, LocateError, Located};

pub mod push;

mod relay;
pub use relay::{Relay, RelayError};

mod session;
pub use session::{CopyError, Error, Session};

mod ticket;
pub use ticket::{PREFIX as TICKET_PREFIX, Ticket, TicketError};

pub use filer_proto as proto;
