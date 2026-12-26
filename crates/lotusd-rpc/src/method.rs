//! The link between a request and its responses.

use crate::{
    ChainRange, Compact, Compacted, CreateInvite, EnvelopeFrame, Error, GetChainRange,
    GetEnvelopes, GetStatus, GetVersion, InviteCode, ListNamespaces, NamespaceList, NodeStatus,
    Queried, Query, Read, Request, Response, SetAtHead, ValueAt, Watch, WatchEvent, WeakDelete,
    WeakDeleteMatching, WeakIncrement, WeakPush, WeakSet, Written,
};

/// One method of the local control protocol.
///
/// The request payload implements this trait. Thus a caller identifies a method
/// by the value that it sends, and does not name the response type. [`call`]
/// and [`Call`] return `Self::Response` already unwrapped.
///
/// [`call`]: crate::call
/// [`Call`]: crate::Call
pub trait Method: Into<Request> {
    /// The name of this method in errors.
    const NAME: &'static str;

    /// The contents of one response frame.
    type Response;

    /// Reads the response for this method from a response frame.
    fn read(response: Response) -> Result<Self::Response, Error>;
}

/// A method that the daemon answers with exactly one response. Thus [`call`]
/// can return the response unwrapped. Other methods (for example, a watch or
/// a walk of the chain) stream their responses. Read them through [`Call`].
///
/// [`call`]: crate::call
/// [`Call`]: crate::Call
pub trait AnsweredOnce: Method {}

/// Declares the methods of the protocol, pairing each request payload with
/// the [`Response`] variant that answers it.
///
/// All methods are declared in one place, so a new method cannot be partly
/// added. A request without a response variant, or the reverse, does not
/// compile. Each method declares that it is answered `once` or `many` times.
/// This lets [`call`](crate::call) refuse a streaming method.
macro_rules! answered {
    (once, $request:ident) => {
        impl AnsweredOnce for $request {}
    };
    (many, $request:ident) => {};
}

macro_rules! methods {
    ($($name:literal: $request:ident => $answers:ident $variant:ident($response:ty)),* $(,)?) => {$(
        answered!($answers, $request);

        impl From<$request> for Request {
            fn from(request: $request) -> Self {
                Request::$request(request)
            }
        }

        impl Method for $request {
            const NAME: &'static str = $name;
            type Response = $response;

            fn read(response: Response) -> Result<Self::Response, Error> {
                match response {
                    Response::$variant(value) => Ok(value),
                    // A failure ends the stream of all methods. Thus it is a
                    // response to this method, not a mismatched response.
                    Response::Failed(failure) => Err(Error::Failed(failure)),
                    other => Err(Error::UnexpectedResponse {
                        expected: $name,
                        got: other.name(),
                    }),
                }
            }
        }
    )*};
}

methods! {
    "version": GetVersion => once Version(String),
    "chain range": GetChainRange => once ChainRange(ChainRange),
    "status": GetStatus => once Status(NodeStatus),
    "envelopes": GetEnvelopes => many Envelope(EnvelopeFrame),
    "watch": Watch => many Watch(WatchEvent),
    "read": Read => once Value(ValueAt),
    "list namespaces": ListNamespaces => once Namespaces(NamespaceList),
    "query": Query => once Queried(Queried),
    "weak set": WeakSet => once Written(Written),
    "set at head": SetAtHead => once Written(Written),
    "weak push": WeakPush => once Written(Written),
    "weak delete": WeakDelete => once Written(Written),
    "weak increment": WeakIncrement => once Written(Written),
    "weak delete matching": WeakDeleteMatching => once Written(Written),
    "create invite": CreateInvite => once Invite(InviteCode),
    "compact": Compact => once Compacted(Compacted),
}
