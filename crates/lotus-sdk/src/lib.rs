//! A running lotusd, as a Rust API. `lotusctl` uses it, and it is the API
//! for all other programs that use the control socket.
//!
//! A [`Client`] identifies the control socket of the daemon.
//! [`Client::discover`] finds the socket at the default location of `lotusd`.
//! If the state directory of the user does not exist, it uses the directory
//! of the machine, `/var/lib/lotus`. Only clients use this fallback: `lotusd`
//! never does.
//!
//! [`Client::set_at_head`] guards a write with the head from a prior read.
//!
//! The client opens one connection for each request, as the protocol
//! requires. Thus there is no connection to keep open, share, or reconnect.
//! Each method of the protocol has a typed method on the client. For other
//! cases, [`Client::call`] and [`Client::stream`] accept any [`rpc::Method`].
//!
//! ```no_run
//! use lotus_sdk::{Client, NamespaceKey, Value};
//!
//! # async fn example() -> Result<(), lotus_sdk::Error> {
//! let client = Client::discover()?;
//! let key = NamespaceKey::try_new("cfg").expect("not empty");
//!
//! let written = client.set(key.clone(), None, "hello").await?;
//! let at = client.read(key, None).await?;
//! assert_eq!(at.head, written.head);
//! assert_eq!(at.value, Some(Value::from("hello")));
//! # Ok(())
//! # }
//! ```
//!
//! A watch streams each movement of the chain that its selector selects,
//! until the [`Streaming`] is dropped. Open the watch *before* you read the
//! value that it monitors. Then a change between the read and the watch
//! arrives as the first event, and is not lost. An event tells which values
//! changed, not their new values. Thus a watcher reads the value again at
//! the head of the event.
//!
//! ```no_run
//! use lotus_sdk::{Client, NamespaceKey, WatchEvent, WatchSelector};
//!
//! # async fn example() -> Result<(), lotus_sdk::Error> {
//! let client = Client::discover()?;
//! let key = NamespaceKey::try_new("cfg").expect("not empty");
//!
//! let mut watch = client.watch(WatchSelector::Namespace(key.clone())).await?;
//! let mut current = client.read(key.clone(), None).await?;
//! while let Some(WatchEvent::Changed(changed)) = watch.next().await? {
//!     if changed.head != current.head {
//!         current = client.read(key.clone(), None).await?;
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! [`Streaming`] also implements [`tokio_stream::Stream`], for `select!`
//! and the combinators.
//!
//! The request and response types come from [`lotusd-rpc`](lotusd_rpc), which
//! is available here as [`rpc`]. The values that a program builds come from
//! [`wire`]. The crate root re-exports the types that all programs use, so
//! most programs need no other crate. It also re-exports [`schema`], to read
//! the contents of the `_lotus_schema` namespace.

mod discover;
pub use discover::{
    SOCKET_NAME, STATE_DIR_ENV, SYSTEM_STATE_DIR, find_state_dir, socket_in, state_dir,
};

mod error;
pub use error::Error;

mod streaming;
pub use streaming::Streaming;

mod client;
pub use client::Client;

pub use lotusd_rpc as rpc;
pub use lotusd_rpc::{
    ChainRange, ChainWalk, Changed, Compacted, EnvelopeFrame, EnvelopeSelector, Failure,
    FailureKind, GetEnvelopes, InviteCode, IpFamily, NamespaceChange, NamespaceEntry,
    NamespaceList, NodeStatus, Queried, QueryKind, Shape, ValueAt, ValueMeta, WatchEvent,
    WatchSelector, WriteOutcome, Written,
};
pub use schema::{self, Schema};
pub use wire;
pub use wire::{
    Envelope, EnvelopeDigest, KeyId,
    msg::{Match, NamespaceKey, Predicate, Value},
    subkey::{PathParseError, Subkey, SubkeyPath},
};
