//! The ledger data about filers and their volumes, for the filer and the client.
//!
//! `filerd` writes its address to the ledger and reads which clients can
//! connect. A client that runs next to a lotusd reads the address of the
//! filer of a volume, and can add itself to the allowed clients. This crate
//! is separate from `filer-client`. Thus a client that is not near a cluster
//! does not need this crate or a lotusd. That client uses a ticket in place
//! of the ledger.
//!
//! - The model ([`Entry`], [`schema`], ...) is pure: it takes values and
//!   returns their meaning.
//! - [`Ledger`] is the `filers` namespace through the control socket of a
//!   lotusd. It gives the address of a filer
//!   ([`Locate`](filer_client::Locate)), its ticket, and the enrollment of
//!   a client.
//! - [`Volume`] is how a command names a volume: by a name, which the
//!   ledger resolves, or by a ticket.

mod model;
pub use model::{
    ALLOWED_CLIENTS, AllowList, Claim, ENDPOINT, ENDPOINT_ID, Entry, Grant, MODE, NAMESPACE,
    REPLICAS, client, entry_path, entry_schema_path, mode_value, namespace, parse_client,
    parse_mode, schema,
};

mod ledger;
pub use ledger::{ClientName, Enrolled, Error, Ledger};

mod volume;
pub use volume::{ParseError as VolumeParseError, Volume};
