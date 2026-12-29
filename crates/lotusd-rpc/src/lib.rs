//! The request/response protocol that lotusd uses on its local control socket.
//!
//! One connection contains one request. The daemon sends a stream of zero or
//! more responses to it, and then closes the connection. Thus a long-poll is
//! an ordinary request whose responses arrive late. There is no multiplexing
//! and no request id.
//!
//! Frames are length-prefixed canonical CBOR, as on the ledger wire. All
//! data goes through [`wire::encode`] and [`wire::decode`].
//!
//! The types carry iroh ids and addresses as strings. This crate uses `wire`
//! without its `iroh` feature. Thus a client of the control socket builds
//! without iroh and its QUIC stack.
//!
//! A guarded set checks the expected head on the daemon before the write.
//!
//! Each method is declared once, as a [`Method`]. A [`Method`] pairs the request
//! type with the response variant that answers it, so a caller never names
//! the response. A [`Method`] also tells if the request gets one answer
//! ([`AnsweredOnce`], the only kind that [`call`] accepts) or a stream of
//! answers (read through [`Call`], which is a `Stream`). The daemon uses
//! [`serve`] and [`Handler`].

mod error;
pub use error::Error;

mod frame;
pub use frame::MAX_FRAME_LEN;

mod proto;
pub use proto::{
    Attempt, ChainRange, ChainWalk, Changed, Compact, Compacted, Connected, CreateInvite, Custom,
    Direct, EndpointInfo, EnvelopeFrame, EnvelopeSelector, Failure, FailureKind, GetChainRange,
    GetEnvelopes, GetStatus, GetVersion, InviteCode, IpFamily, Len, ListNamespaces, MapMeta,
    NamespaceChange, NamespaceEntry, NamespaceList, NodeStatus, Orphans, OtherEndpoint, PeerInfo,
    PeerState, Published, Queried, Query, QueryKind, Read, Reason, Relay, Reorged, Request,
    Response, Route, SetAtHead, Shape, Unchecked, ValueAt, ValueMeta, Verification, Watch,
    WatchEvent, WatchPath, WatchSelector, WeakDelete, WeakDeleteMatching, WeakIncrement, WeakPush,
    WeakSet, WriteOutcome, Written,
};

mod method;
pub use method::{AnsweredOnce, Method};

mod client;
pub use client::{Call, call};

mod server;
pub use server::{Handler, Responses, serve};
