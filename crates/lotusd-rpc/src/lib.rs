//! The request/response protocol that lotusd uses on its local control socket.
//!
//! One connection contains one request. The daemon sends a stream of zero or
//! more responses to it, and then closes the connection. Thus a long-poll is
//! an ordinary request whose responses arrive late. There is no multiplexing
//! and no request id.
//!
//! Frames are canonical CBOR, as on the ledger wire. All data goes through
//! [`wire::encode`] and [`wire::decode`].
//!
//! Each method is declared once, as a [`Method`]. A [`Method`] pairs the request
//! type with the response variant that answers it. Clients use [`call`] or
//! [`Call`]. The daemon uses [`serve`] and [`Handler`].

mod error;
pub use error::Error;

mod frame;
pub use frame::MAX_FRAME_LEN;

mod proto;
pub use proto::{
    Attempt, ChainRange, ChainWalk, Changed, Compact, Compacted, Connected, CreateInvite, Custom,
    Direct, EndpointInfo, EnvelopeFrame, EnvelopeSelector, Failure, FailureKind, GetChainRange,
    GetEnvelopes, GetStatus, GetVersion, InviteCode, IpFamily, Len, ListNamespaces, MapMeta,
    NamespaceChange, NamespaceEntry, NamespaceList, NodeStatus, OtherEndpoint, PeerInfo, PeerState,
    Published, Queried, Query, QueryKind, Read, Reason, Relay, Reorged, Request, Response, Route,
    Shape, Unchecked, ValueAt, ValueMeta, Verification, Watch, WatchEvent, WatchPath,
    WatchSelector, WeakDelete, WeakDeleteMatching, WeakIncrement, WeakPush, WeakSet, WriteOutcome,
    Written,
};

mod method;
pub use method::{AnsweredOnce, Method};

mod client;
pub use client::{Call, call};

mod server;
pub use server::{Handler, Responses, serve};
