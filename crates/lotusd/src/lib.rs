//! The iroh-lotus daemon.
//!
//! Note: `core` in this crate is a module of this crate. To use the standard
//! library `core` crate inside this crate, write `::core`.

use tokio::sync::oneshot;

mod core;
pub use crate::core::{
    AdmitError, AdvertiseError, Advertised, CannotSignAlone, ChainError, CompactError, Compacted,
    Core, IROH_SECRET_FILENAME, IfInitialized, InitError, NodeKeys, OLDEST_ENVELOPE_FILENAME,
    SIGNING_KEY_FILENAME, SQLITE_DB_FILENAME,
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

    /// Awaits the provided future, transmitting its result to the caller.
    pub(crate) async fn handle<F>(self, fut: F)
    where
        F: Future<Output = Result<T, E>>,
    {
        self.respond(fut.await);
    }
}
