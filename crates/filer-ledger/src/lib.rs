//! The ledger data about filers and their volumes, for the filer and the client.
//!
//! `filerd` writes its address to the ledger and reads which devices can
//! connect. A client that runs next to a lotusd reads the address of the
//! filer of a volume, and can add its device to the allowed clients. This
//! crate is separate from `filer-client`. Thus a client that is not near a
//! cluster does not need this crate or a lotusd. That client uses a ticket
//! in place of the ledger.
//!
//! The `filers` namespace is the namespace of the [`Filers`] service:
//!
//! ```text
//! filers.<volume>:
//!   endpoint:        { endpoint_id, addrs: [{ type, addr }] }      # the filer serving it
//!   allowed_clients: { <name>: { device, mode: ro | rw } }         # an operator's, or an enrolled client's
//!   replicas:        { <name>: { endpoint: { endpoint_id, addrs } } } # the filers holding a copy
//! ```
//!
//! `filerd` writes `endpoint`, an iroh address in the same format as in
//! `_lotus_nodes`. Each entry of `replicas` is written by the `filerd` that
//! runs as that replica.
//!
//! The model and the access through the control socket are those of
//! `service-ledger`, for [`Filers`]. [`Volume`] is how a command names a
//! volume: by a name, which the ledger resolves, or by a ticket.

pub use filer_client::Filers;
pub use service_ledger::{
    ALLOWED_CLIENTS, AllowList, Claim, ClientName, DEVICE, ENDPOINT, Enrolled, Entry, Error, Grant,
    MODE, REPLICAS, client, mode_value, parse_client, parse_mode,
};

/// The namespace that lists the volumes.
pub const NAMESPACE: &str = <Filers as service_ledger::Service>::NAMESPACE;

/// The `filers` namespace of a lotusd, through its control socket. It gives
/// the current address of the filer of a volume (it is a `Locate`) and a
/// ticket for the volume. With `enroll`, a client lists its own device id in
/// `allowed_clients`. Anyone who can reach the socket can do this.
///
/// `enroll` adds a client that is not listed under a `ClientName`. A command
/// uses the short hostname as the default. A nested write does not create
/// the parents along its path, so `enroll` writes a missing `allowed_clients`
/// as a whole map.
pub type Ledger = service_ledger::Ledger<Filers>;

/// The key of the namespace that lists the volumes.
pub fn namespace() -> lotus_sdk::NamespaceKey {
    service_ledger::namespace::<Filers>()
}

/// The schema of the `filers` namespace, in the format of `_lotus_schema`.
pub fn schema() -> lotus_sdk::Value {
    service_ledger::schema::<Filers>()
}

/// The path to `below` inside the entry of `volume`.
pub fn entry_path<'a>(
    volume: &'a filer_proto::VolumeName,
    below: impl IntoIterator<Item = &'a str>,
) -> lotus_sdk::SubkeyPath {
    service_ledger::entry_path::<Filers>(volume, below)
}

mod volume;
pub use volume::{ParseError as VolumeParseError, Volume};
