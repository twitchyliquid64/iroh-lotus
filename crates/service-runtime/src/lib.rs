//! The runtime that every lotus service shares: a server that serves named
//! items ([`Service`]) over its own iroh endpoint and reaches the ledger
//! only through the control socket of the local lotusd.
//!
//! - [`view`]: the last known good state of the namespace of the service.
//! - [`publish`]: the claim of the items of the server, and the upkeep of
//!   its listed addresses.
//! - [`gate`]: the check of a delegation at the handshake, the judgment of
//!   a device against the ledger, and the accept loop.
//! - [`Relay`]: the relay setting that every binary takes, and [`relays`]:
//!   the relays of `--relay ledger`.

pub mod gate;
pub use gate::{DEFAULT_CONNECTION_LIMIT, Denial, Peer, authenticate, judge, revoked};

pub mod publish;
pub use publish::{DEFAULT_SETTLE, Publisher, Role, Roles, Standing, Standings};

mod relay;
pub use relay::{Relay, RelayError};

pub mod relays;

pub mod view;
pub use view::{Snapshot, View};

pub use lotus_auth;
pub use service_ledger::{self, Service};
