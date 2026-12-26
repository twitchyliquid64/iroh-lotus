//! The ledger data of a service that serves named items to clients: a filer
//! and its volumes, a gitd and its repositories.
//!
//! Each such service has one namespace that maps the name of an item to its
//! entry:
//!
//! ```text
//! <namespace>.<name>:
//!   endpoint:        { endpoint_id, addrs: [{ type, addr }] }      # the server, which writes it
//!   allowed_clients: { <name>: { device, mode: ro | rw } }         # an operator's, or an enrolled client's
//!   replicas:        { <name>: { endpoint: { endpoint_id, addrs } } } # the servers that hold a copy
//! ```
//!
//! A [`Service`] names the namespace, the type of the names, and the prefix
//! of its tickets. The rest is the same for each service:
//!
//! - A service can add optional fields to its entry schema.
//! - The model ([`Entry`], [`schema`], ...) is pure: it takes values and
//!   returns their meaning.
//! - A [`Ticket`] names an item and the address of its server, for a client
//!   that has no ledger.
//! - [`Locate`] finds the server of an item. A fixed address is one locator,
//!   [`Cached`] is another, and with the `sdk` feature `Ledger` is a third.
//! - With the `sdk` feature, `Ledger` is the namespace through the control
//!   socket of a lotusd: the server of an item, its ticket, the assignment
//!   of a new item to a server, and the enrollment of a client.

use core::{fmt, str::FromStr};

pub use lotus_auth::{DeviceId, Mode};

mod model;
pub use model::{
    ALLOWED_CLIENTS, AllowList, Claim, DEVICE, ENDPOINT, Entry, Grant, MODE, REPLICAS, client,
    devices, endpoints, entry_path, mode_value, namespace, parse_client, parse_mode, schema,
    schema_path,
};

mod name;
pub use name::ClientName;

mod ticket;
pub use ticket::{Ticket, TicketError};

mod locate;
pub use locate::{Cached, Locate, LocateError, Located};

#[cfg(feature = "sdk")]
mod ledger;
#[cfg(feature = "sdk")]
pub use ledger::{Enrolled, Error, Ledger};

/// A service whose items a namespace lists.
pub trait Service:
    fmt::Debug + Copy + Clone + Default + PartialEq + Eq + Send + Sync + 'static
{
    /// The name of an item. Its text is the key of its entry.
    type Name: Clone
        + Ord
        + Eq
        + fmt::Debug
        + fmt::Display
        + FromStr
        + AsRef<str>
        + Send
        + Sync
        + 'static;

    /// The namespace that lists the items.
    const NAMESPACE: &'static str;

    /// The start of the text of a ticket: the service, and the version of
    /// the body.
    const TICKET_PREFIX: &'static str;

    /// Optional fields in the schema of an entry.
    fn extra_fields() -> Vec<(&'static str, wire::msg::Value)> {
        Vec::new()
    }

    /// What serves an item, for messages: `filer`.
    const SERVER: &'static str;

    /// What the namespace lists, for messages: `volume`.
    const ITEM: &'static str;
}
