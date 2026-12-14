//! Node-to-node sync: the peer wire protocol and the sans-io session state
//! machines that use it.
//!
//! Each node sends a peer only its own canonical path. It streams the path
//! parent-first, from a point that the peer already has. The receiver stores
//! the envelopes that apply. Fork resolution in `state` does all merging.
//! Losing branches are never reconciled. Fork choice is a maximum over the
//! known children of each fork. Thus a branch that lost against the
//! candidate of a peer also loses against the union of both.
//!
//! The crate is sans-io, on the `quinn-proto` model. It has three layers:
//!
//! - **Wire + codec.** [`Message`] and the framing [`Codec`]. These are a
//!   [`tokio_util::codec`] pair, which only transform `BytesMut`. The driver
//!   connects them to a socket.
//! - **Session machines.** [`Puller`] and [`Server`] consume [`Input`]s
//!   and return [`Effect`]s. Storage access is an effect, not a trait
//!   bound. A machine emits [`Effect::Ask`] or [`Effect::Ingest`], and the
//!   driver gives the result back as an input. The machines have no
//!   sockets, no clock, no storage and no futures.
//! - **Drivers** are part of the owner of the store (`lotusd`). A driver
//!   resolves effects in order. It gives the next decoded frame only after
//!   the effect queue is empty. That order is the driver contract. These are
//!   driver bugs, and the machines panic on them:
//!    - an [`Input::Answer`] or [`Input::Ingested`] that no effect asked for,
//!    - a frame given before an effect is resolved,
//!    - any input after the session ended.
//!
//!   The driver also does timeouts, backoff and peer scoring, because time
//!   is I/O.
//!
//! When a peer breaks the protocol, the machine emits [`Effect::Violation`]
//! with the [`Breach`]. The driver closes the stream and scores the peer.
//!
//! Live gossip is one message, [`Announce`]. A node sends it outside all
//! sessions, on a separate stream, when its head moves. A peer with a
//! different head then opens a pull to catch up. If a driver gives an
//! [`Announce`] to a session machine, it is a breach, as for all frames in
//! the wrong place. This crate does not yet do checkpoint sync for peers
//! with no common history. Currently, such a session ends cleanly
//! ([`PullOutcome::NoCommonHistory`]).

mod error;
pub use error::Error;

mod frame;
pub use frame::{Codec, MAX_FRAME_LEN};

pub mod locator;

mod proto;
pub use proto::{
    Announce, CaughtUp, Envelopes, FindSplit, Hello, Message, MessageKind, NoSplit, Split,
};

mod session;
pub use session::{Answer, Breach, Effect, Input, PullOutcome, Query, ServeOutcome};

mod puller;
pub use puller::Puller;

mod server;
pub use server::Server;

mod trace;

#[cfg(test)]
mod testutil;

/// The protocol version of this build. Peers must use the same version.
/// The wire format is not stable, and there is no compatibility guarantee.
pub const PROTOCOL_VERSION: u32 = 1;

/// The ALPN that a peer uses to open a connection to pull from this node.
///
/// Each connection has one protocol. A connection with this ALPN carries only
/// pull sessions, so the listener dispatches once, at accept. The ALPN
/// changes with [`PROTOCOL_VERSION`]. Thus builds with different versions
/// fail at the handshake, not in a session.
pub const ALPN: &[u8] = b"iroh-lotus/sync/1";

/// The maximum number of envelopes in one [`Envelopes`] frame. Each
/// [`Query::Segment`] answer must obey this limit. A puller refuses a larger
/// batch.
pub const MAX_BATCH_ENVELOPES: u32 = 256;

/// The maximum number of encoded bytes in a [`Query::Segment`] answer. A full
/// segment plus the message overhead fits in one frame.
pub const SEGMENT_BYTE_BUDGET: u32 = MAX_FRAME_LEN - 1024;
