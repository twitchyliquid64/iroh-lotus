//! What the ledger says about filers and their volumes, for both sides.
//!
//! `filerd` writes its address here and reads who may connect; a client
//! beside a lotusd reads where a volume's filer is, and may list itself as
//! allowed. Apart from `filer-client` so a client away from any cluster
//! needs neither this nor a lotusd: a ticket stands in for the ledger.
//!
//! - The model ([`Entry`], [`schema`], ...) is pure: values in, what they
//!   mean out.
//! - [`Ledger`] is the `filers` namespace through a lotusd's control
//!   socket: where a filer is ([`Locate`](filer_client::Locate)), its
//!   ticket, and enrolling a client.
//! - [`Volume`] is how a command names a volume: by name, found in the
//!   ledger, or by ticket.

mod model;
pub use model::{
    ALLOWED_CLIENTS, AllowList, Claim, ENDPOINT, ENDPOINT_ID, Entry, Grant, MODE, NAMESPACE,
    client, entry_path, mode_value, namespace, parse_client, parse_mode, schema,
};

mod ledger;
pub use ledger::{ClientName, Enrolled, Error, Ledger};

mod volume;
pub use volume::{ParseError as VolumeParseError, Volume};
