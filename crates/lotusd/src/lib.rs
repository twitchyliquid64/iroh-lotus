//! The iroh-lotus daemon.
//!
//! [`Core`] is the on-disk cluster: the store, the chain and the keys of
//! this node. [`Server`] owns the `Core` on one mainloop task. Other code
//! reaches the `Server` only by actor messages through a [`ServerHandle`].
//! The mainloop checks the head and applies a guarded set in one turn.
//!
//! The mainloop has three child actors on the iroh endpoint:
//!  - [`peer_ingress`] accepts the connections of peers.
//!  - [`peer_egress`] keeps a dialled connection to each listed node.
//!  - [`addr_publish`] keeps the `_lotus_nodes` listing of this node
//!    current. It syncs with one peer before each write: see
//!    [`ServerHandle::sync`].
//!
//! The ingress and the egress share the per-connection logic in
//! [`peer_link`]. [`sync_driver`] drives the sans-io machines of the `sync`
//! crate for them. With `--relay ledger`, the `relay_follow` task keeps the
//! relays of the endpoint the same as `relays.servers`.
//!
//! [`invite`] and [`bootstrap`] join a blank node to a cluster.
//! [`ip_family`] binds the endpoint and sets the CA roots that it trusts.
//! Compaction runs on the mainloop: see [`Core::compact`].
//!
//! Note: `core` in this crate is a module of this crate. To use the standard
//! library `core` crate inside this crate, write `::core`.

use tokio::sync::oneshot;

mod core;
pub use crate::core::{
    AdmitError, AdvertiseError, Advertised, CannotSignAlone, ChainError, CompactError, Compacted,
    Core, IROH_SECRET_FILENAME, IfInitialized, InitError, Listing, NodeKeys,
    OLDEST_ENVELOPE_FILENAME, SIGNING_KEY_FILENAME, SQLITE_DB_FILENAME,
};

mod server;
pub use server::{
    DEFAULT_KEEP_ENVELOPES, Identity, Issued, RequestError, Server, ServerHandle, WeakWrite,
};

pub mod addr_publish;

mod subscribe;
pub use subscribe::{
    ChangeFilter, ChangeNotification, ChangeSelector, SubscriptionHandle, Subscriptions,
};

pub mod bootstrap;
pub mod invite;
pub mod ip_family;
pub mod peer_egress;
pub mod peer_ingress;
pub mod peer_link;
pub mod relay;
mod relay_follow;
pub mod sync_driver;

/// The version this daemon reports over the control socket.
pub const VERSION: &str = version::VERSION;

/// Encapsulates the return channel for messages back from an actor.
#[derive(Debug)]
pub(crate) struct Responder<T, E>(oneshot::Sender<Result<T, E>>);

impl<T, E> Responder<T, E> {
    /// Constructs both ends of the return channel.
    pub(crate) fn channel() -> (Self, oneshot::Receiver<Result<T, E>>) {
        let (send, recv) = oneshot::channel();
        (Self(send), recv)
    }

    /// Transmits a result to the caller. If the caller is gone, this is not an
    /// error: the caller dropped the receiver because it no longer needs the answer.
    pub(crate) fn respond(self, res: Result<T, E>) {
        let _ = self.0.send(res);
    }

    /// Whether the caller stopped waiting for the answer.
    pub(crate) fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    /// Awaits the provided future, transmitting its result to the caller.
    pub(crate) async fn handle<F>(self, fut: F)
    where
        F: Future<Output = Result<T, E>>,
    {
        self.respond(fut.await);
    }
}
