//! The rules that each method must obey: one request in, a stream of typed
//! responses out, and a failure that the client can distinguish from a
//! closed connection.

use std::collections::BTreeMap;

use lotusd_rpc::{
    Call, ChainRange, ChainWalk, Changed, Compact, Compacted, Connected, EndpointInfo,
    EnvelopeFrame, EnvelopeSelector, Error, Failure, FailureKind, GetChainRange, GetEnvelopes,
    GetVersion, Handler, InviteCode, IpFamily, Len, ListNamespaces, MAX_FRAME_LEN, MapMeta, Method,
    NamespaceChange, NamespaceEntry, NamespaceList, NodeStatus, PeerInfo, PeerState, Published,
    Queried, Query, QueryKind, Read, Reorged, Request, Response, Responses, Shape, Unchecked,
    ValueAt, ValueMeta, Verification, Watch, WatchEvent, WatchPath, WatchSelector, WeakDelete,
    WeakDeleteMatching, WeakIncrement, WeakPush, WeakSet, WriteOutcome, Written, call, serve,
};
use std::time::Duration;

use tokio::io::{AsyncWriteExt, DuplexStream, duplex};
use wire::{
    Envelope, EnvelopeDigest, Msg, VerificationStatus,
    keys::{Ed25519PublicKey, Key, KeyId, PublicKey},
    msg::{FullCheckpoint, InitMsg, Match, NamespaceKey, Predicate, Value},
    subkey::SubkeyPath,
};

/// A range for the response to `GetChainRange`. It is different from the
/// range of any real chain.
fn range() -> ChainRange {
    ChainRange {
        root: EnvelopeDigest::from_bytes([3u8; 32]),
        head: EnvelopeDigest::from_bytes([7u8; 32]),
    }
}

/// A change for the response to a watch. It uses the two shapes of a
/// namespace change.
fn changed() -> Changed {
    Changed {
        from: EnvelopeDigest::from_bytes([3u8; 32]),
        head: EnvelopeDigest::from_bytes([7u8; 32]),
        changes: BTreeMap::from([
            (key("a"), NamespaceChange::Whole),
            (
                key("b"),
                NamespaceChange::Paths([path("servers[0].host"), path("name")].into()),
            ),
        ]),
        orphaned: [EnvelopeDigest::from_bytes([9u8; 32])].into(),
    }
}

/// A list for the response to `ListNamespaces`, with one namespace for each
/// shape.
fn namespace_list() -> NamespaceList {
    NamespaceList {
        head: range().head,
        namespaces: vec![
            NamespaceEntry {
                key: key("a"),
                shape: Shape::Map,
            },
            NamespaceEntry {
                key: key("b"),
                shape: Shape::Array,
            },
            NamespaceEntry {
                key: key("c"),
                shape: Shape::Leaf,
            },
        ],
    }
}

/// The result that the fake reports for each write.
fn written() -> Written {
    Written {
        digest: EnvelopeDigest::from_bytes([8u8; 32]),
        head: EnvelopeDigest::from_bytes([8u8; 32]),
        outcome: WriteOutcome::Reorged(Reorged { from: range().head }),
    }
}

/// A fixed stored-at time for the log of the fake. It is far from now.
const STORED_AT_MILLIS: i64 = 1_787_000_000_000;

/// A genesis envelope. This is the only envelope that a test can build
/// without a parent that must exist.
fn envelope() -> Envelope {
    Envelope::new(Msg::Init(InitMsg {
        state: FullCheckpoint::default(),
    }))
}

fn key(k: &str) -> NamespaceKey {
    NamespaceKey::try_new(k).unwrap()
}

fn path(text: &str) -> SubkeyPath {
    text.parse().unwrap()
}

/// A nested value that contains each shape that the ledger holds. Thus one
/// round trip tests all shapes.
fn every_value() -> Value {
    Value::Map(BTreeMap::from([
        ("s".to_owned(), Value::String("text".to_owned())),
        ("i".to_owned(), Value::Int(-7)),
        ("b".to_owned(), Value::Bool(true)),
        (
            "a".to_owned(),
            Value::Array(vec![Value::Int(1), Value::Map(BTreeMap::new())]),
        ),
        (
            "k".to_owned(),
            Value::Key(Key::new(
                PublicKey::Ed25519(Ed25519PublicKey::from_bytes([0xab; 32])),
                3,
            )),
        ),
    ]))
}

/// A handler that answers each method as the daemon does. Its
/// `GetChainRange` also streams, to test the path with more than one response.
struct Fake {
    /// The number of responses that `GetChainRange` sends before it ends its stream.
    ranges: usize,
    /// The watch selector of the last request, for a test to read.
    watched: Option<WatchSelector>,
    /// The envelope selector of the last request, for a test to read.
    selected: Option<EnvelopeSelector>,
    /// The read of the last request, for a test to read.
    read: Option<Read>,
    /// The query of the last request, for a test to read.
    query: Option<Query>,
    /// The write of the last request, for a test to read.
    set: Option<WeakSet>,
    push: Option<WeakPush>,
    delete: Option<WeakDelete>,
    increment: Option<WeakIncrement>,
    delete_matching: Option<WeakDeleteMatching>,
    /// If set, each request fails with this failure, and gets no other response.
    fail: Option<Failure>,
}

impl Fake {
    fn new() -> Self {
        Self {
            ranges: 1,
            watched: None,
            selected: None,
            read: None,
            query: None,
            set: None,
            push: None,
            delete: None,
            increment: None,
            delete_matching: None,
            fail: None,
        }
    }
}

impl Handler for Fake {
    async fn handle(
        &mut self,
        request: Request,
        responses: &mut Responses<'_>,
    ) -> Result<(), Error> {
        if let Some(failure) = self.fail.clone() {
            return Err(failure.into());
        }

        match request {
            Request::GetVersion(_) => responses.send(Response::Version("1.2.3".to_owned())).await,
            Request::GetChainRange(_) => {
                for _ in 0..self.ranges {
                    responses.send(Response::ChainRange(range())).await?;
                }
                Ok(())
            }
            Request::GetStatus(_) => {
                responses
                    .send(Response::Status(NodeStatus {
                        version: "1.2.3".to_owned(),
                        node: KeyId::from_bytes([7; 32]),
                        endpoint: None,
                        chain: range(),
                        peers: Vec::new(),
                        inbound: 0,
                        published: None,
                        name: None,
                        orphans: None,
                    }))
                    .await
            }
            Request::GetEnvelopes(get) => {
                self.selected = Some(get.select.clone());

                // One frame for each envelope, as the daemon sends them: an
                // envelope for each requested digest, or a chain of two envelopes.
                let digests = match get.select {
                    EnvelopeSelector::Digests(digests) => digests,
                    EnvelopeSelector::Orphans(_) => vec![EnvelopeDigest::from_bytes([9; 32])],
                    EnvelopeSelector::Chain(walk) => (0..walk.limit.unwrap_or(2))
                        .map(|n| EnvelopeDigest::from_bytes([n as u8; 32]))
                        .collect(),
                };

                for digest in digests {
                    let mut envelope = envelope();
                    envelope.set_verification_status(VerificationStatus::AllMatched {
                        total_weight: 3,
                    });
                    responses
                        .send(Response::Envelope(EnvelopeFrame::new(
                            digest,
                            envelope,
                            STORED_AT_MILLIS,
                        )))
                        .await?;
                }
                Ok(())
            }
            Request::Watch(watch) => {
                self.watched = Some(watch.selector.clone());
                match watch.selector {
                    // This is the only selector that can answer immediately.
                    WatchSelector::Orphaned(digest) => {
                        responses
                            .send(Response::Watch(WatchEvent::AlreadyOrphaned(digest)))
                            .await
                    }
                    _ => {
                        responses
                            .send(Response::Watch(WatchEvent::Changed(changed())))
                            .await
                    }
                }
            }
            Request::Read(read) => {
                // A path gets a value with each shape. The whole namespace
                // gets no value.
                let value = read.path.is_some().then(every_value);
                self.read = Some(read);
                responses
                    .send(Response::Value(ValueAt {
                        head: range().head,
                        value,
                    }))
                    .await
            }
            Request::Query(query) => {
                // A path gets a map. The response contains the keys only if
                // the query asked for them. The whole namespace gets no value.
                let meta = query.path.is_some().then(|| {
                    ValueMeta::Map(MapMeta {
                        len: 2,
                        keys: matches!(query.kind, QueryKind::Keys)
                            .then(|| vec!["a".to_owned(), "b".to_owned()]),
                    })
                });
                self.query = Some(query);
                responses
                    .send(Response::Queried(Queried {
                        head: range().head,
                        meta,
                    }))
                    .await
            }
            Request::ListNamespaces(_) => {
                responses.send(Response::Namespaces(namespace_list())).await
            }
            Request::WeakSet(set) | Request::SetAtHead(lotusd_rpc::SetAtHead { set, .. }) => {
                self.set = Some(set);
                responses.send(Response::Written(written())).await
            }
            Request::WeakPush(push) => {
                self.push = Some(push);
                responses.send(Response::Written(written())).await
            }
            Request::WeakDelete(delete) => {
                self.delete = Some(delete);
                responses.send(Response::Written(written())).await
            }
            Request::WeakIncrement(increment) => {
                self.increment = Some(increment);
                responses.send(Response::Written(written())).await
            }
            Request::WeakDeleteMatching(delete) => {
                self.delete_matching = Some(delete);
                responses.send(Response::Written(written())).await
            }
            Request::CreateInvite(create) => {
                responses
                    .send(Response::Invite(InviteCode {
                        text: format!("lotus1weight{}", create.weight),
                        expires_in_millis: create.ttl_millis,
                    }))
                    .await
            }
            Request::Compact(_) => {
                responses
                    .send(Response::Compacted(Compacted {
                        from: range().root,
                        to: range().head,
                        pruned: 5,
                    }))
                    .await
            }
        }
    }
}

/// Returns the first response to a streaming method. For the tests about the
/// contents of one frame, not about the number of frames.
async fn first<M: Method>(stream: DuplexStream, method: M) -> M::Response {
    Call::send(stream, method)
        .await
        .unwrap()
        .next()
        .await
        .unwrap()
        .expect("at least one answer")
}

/// Serves `handler` on one end of an in-memory pipe, and returns the other end.
fn connect(mut handler: Fake) -> DuplexStream {
    let (client, mut server) = duplex(64 * 1024);
    tokio::spawn(async move {
        serve(&mut server, &mut handler).await.unwrap();
    });
    client
}

#[tokio::test]
async fn compact_answers_with_the_move() {
    let compacted = call(connect(Fake::new()), Compact {}).await.unwrap();
    assert_eq!(
        compacted,
        Compacted {
            from: range().root,
            to: range().head,
            pruned: 5,
        }
    );
}

/// A listing crosses whole: the head it was read at, and every namespace
/// with the shape of its value.
#[tokio::test]
async fn list_namespaces_answers_with_the_listing() {
    let list = call(connect(Fake::new()), ListNamespaces {})
        .await
        .expect("the listing");

    assert_eq!(list, namespace_list());
}

#[tokio::test]
async fn get_version_answers_with_the_version() {
    let version = call(connect(Fake::new()), GetVersion {}).await.unwrap();

    assert_eq!(version, "1.2.3");
}

#[tokio::test]
async fn get_chain_range_answers_with_both_ends() {
    let answer = call(connect(Fake::new()), GetChainRange {}).await.unwrap();

    assert_eq!(answer, range());
}

#[tokio::test]
async fn a_method_may_answer_more_than_once() {
    let mut stream = Call::send(
        connect(Fake {
            ranges: 3,
            ..Fake::new()
        }),
        GetChainRange {},
    )
    .await
    .unwrap();

    for _ in 0..3 {
        assert_eq!(stream.next().await.unwrap(), Some(range()));
    }
    // The stream ends when the daemon closes the connection.
    assert_eq!(stream.next().await.unwrap(), None);
}

#[tokio::test]
async fn a_method_that_answers_nothing_closes_the_stream() {
    let mut stream = Call::send(
        connect(Fake {
            ranges: 0,
            ..Fake::new()
        }),
        GetChainRange {},
    )
    .await
    .unwrap();

    assert_eq!(stream.next().await.unwrap(), None);
}

#[tokio::test]
async fn a_stream_that_ends_unanswered_is_not_a_silent_success() {
    assert!(matches!(
        call(
            connect(Fake {
                ranges: 0,
                ..Fake::new()
            }),
            GetChainRange {}
        )
        .await,
        Err(Error::NoResponse)
    ));
}

#[tokio::test]
async fn a_handler_failure_reaches_the_client() {
    let err = call(
        connect(Fake {
            fail: Some(Failure::internal("the disk melted")),
            ..Fake::new()
        }),
        GetChainRange {},
    )
    .await
    .unwrap_err();

    let Error::Failed(failure) = err else {
        panic!("expected a reported failure, got {err:?}");
    };
    assert_eq!(failure.kind, FailureKind::Internal);
    assert_eq!(failure.message, "the disk melted");
}

#[tokio::test]
async fn a_request_the_daemon_cannot_decode_is_unsupported() {
    let mut client = connect(Fake::new());

    // A valid frame that contains a method from a future build.
    let body = wire::encode(&"GetTheFuture").unwrap();
    client
        .write_all(&(body.len() as u32).to_be_bytes())
        .await
        .unwrap();
    client.write_all(&body).await.unwrap();

    let mut stream: Call<_, GetChainRange> = Call::send(client, GetChainRange {}).await.unwrap();
    let Err(Error::Failed(failure)) = stream.next().await else {
        panic!("expected an unsupported failure");
    };
    assert_eq!(failure.kind, FailureKind::Unsupported);
}

#[tokio::test]
async fn a_frame_past_the_limit_is_refused_before_it_is_read() {
    let mut client = connect(Fake::new());

    client
        .write_all(&(MAX_FRAME_LEN + 1).to_be_bytes())
        .await
        .unwrap();

    let mut stream: Call<_, GetChainRange> = Call::send(client, GetChainRange {}).await.unwrap();
    // The server closed the connection and did not allocate the body.
    assert!(stream.next().await.unwrap().is_none());
}

/// Each selector is unchanged after the round trip to the daemon and back.
/// This includes the nested path shape.
#[tokio::test]
async fn a_watch_carries_its_selector_across() {
    for selector in [
        WatchSelector::Head,
        WatchSelector::Namespace(key("a")),
        WatchSelector::Path(WatchPath {
            key: key("a"),
            path: path("servers[0].host"),
        }),
        WatchSelector::Orphaned(EnvelopeDigest::from_bytes([5u8; 32])),
    ] {
        let (client, mut server) = duplex(64 * 1024);
        let served = tokio::spawn(async move {
            let mut handler = Fake::new();
            serve(&mut server, &mut handler).await.unwrap();
            handler.watched
        });

        let mut call = Call::send(
            client,
            Watch {
                selector: selector.clone(),
            },
        )
        .await
        .unwrap();
        call.next().await.unwrap().unwrap();
        drop(call);

        assert_eq!(served.await.unwrap(), Some(selector));
    }
}

/// A change is complete after the round trip: the two namespace shapes and
/// the orphan set.
#[tokio::test]
async fn a_watch_event_carries_the_whole_change_across() {
    let event = first(
        connect(Fake::new()),
        Watch {
            selector: WatchSelector::Head,
        },
    )
    .await;

    assert_eq!(event, WatchEvent::Changed(changed()));
}

/// A watch on an envelope that is already removed from the chain gets a
/// response and is closed. It does not stay open for an event that cannot occur.
#[tokio::test]
async fn an_already_orphaned_watch_is_answered_and_ended() {
    let digest = EnvelopeDigest::from_bytes([5u8; 32]);
    let mut call = Call::send(
        connect(Fake::new()),
        Watch {
            selector: WatchSelector::Orphaned(digest),
        },
    )
    .await
    .unwrap();

    assert_eq!(
        call.next().await.unwrap(),
        Some(WatchEvent::AlreadyOrphaned(digest))
    );
    assert_eq!(call.next().await.unwrap(), None);
}

/// The daemon sends one frame for each envelope, not one frame for all of
/// them. The streaming shape is for a chain that is longer than a frame.
#[tokio::test]
async fn get_envelopes_streams_one_frame_per_envelope() {
    let mut call = Call::send(connect(Fake::new()), GetEnvelopes::newest(3))
        .await
        .unwrap();

    let mut digests = Vec::new();
    while let Some(frame) = call.next().await.unwrap() {
        digests.push(frame.digest);
    }

    assert_eq!(
        digests,
        (0..3)
            .map(|n| EnvelopeDigest::from_bytes([n; 32]))
            .collect::<Vec<_>>()
    );
}

/// A call gives the same responses through the `Stream` trait as through
/// manual reads. It ends when the daemon stops.
#[tokio::test]
async fn a_call_is_a_stream_of_its_answers() {
    let mut by_hand = Call::send(connect(Fake::new()), GetEnvelopes::chain())
        .await
        .unwrap();
    let mut expected = Vec::new();
    while let Some(frame) = by_hand.next().await.unwrap() {
        expected.push(frame);
    }
    assert!(!expected.is_empty());

    let call = Call::send(connect(Fake::new()), GetEnvelopes::chain())
        .await
        .unwrap();
    let frames: Vec<_> = tokio_stream::StreamExt::collect::<Result<_, _>>(call)
        .await
        .unwrap();
    assert_eq!(frames, expected);
}

/// The verification status is not part of the canonical encoding of an
/// envelope, so it must be sent next to the envelope. If not, each fetched
/// envelope is unchecked, whatever the result on the sending node.
#[tokio::test]
async fn an_envelope_frame_carries_the_verification_status_beside_the_envelope() {
    let frame = first(connect(Fake::new()), GetEnvelopes::newest(1)).await;

    assert_eq!(frame.verification, Verification::AllMatched(3));
    // The envelope arrived unchecked, as the encoding requires.
    assert_eq!(
        frame.envelope.verification_status(),
        &VerificationStatus::Unchecked
    );

    let (_digest, envelope) = frame.into_parts();
    assert_eq!(
        envelope.verification_status(),
        &VerificationStatus::AllMatched { total_weight: 3 }
    );
}

/// A failed status also contains the keys that failed. If not, a client knows
/// that an envelope failed, but not which signatures failed.
#[test]
fn a_failed_verification_carries_the_keys_that_failed() {
    let status = VerificationStatus::Failed {
        failing_key_ids: [KeyId::from_bytes([7u8; 32]), KeyId::from_bytes([9u8; 32])].into(),
    };

    let carried = Verification::from(&status);
    assert_eq!(
        carried,
        Verification::Failed([KeyId::from_bytes([7u8; 32]), KeyId::from_bytes([9u8; 32])].into()),
    );
    assert_eq!(VerificationStatus::from(carried), status);
}

/// Each selector is unchanged after the round trip. This includes the limit
/// and the digest list.
#[tokio::test]
async fn a_get_envelopes_carries_its_selector_across() {
    for request in [
        GetEnvelopes::chain(),
        GetEnvelopes::newest(2),
        GetEnvelopes::since(Duration::from_secs(900)),
        GetEnvelopes::walk(ChainWalk::default().with_limit(4).with_since(HALF_A_SECOND)),
        GetEnvelopes::digests([EnvelopeDigest::from_bytes([5u8; 32])]),
        GetEnvelopes::digests([]),
        GetEnvelopes::orphans(),
    ] {
        let (client, mut server) = duplex(64 * 1024);
        let served = tokio::spawn(async move {
            let mut handler = Fake::new();
            serve(&mut server, &mut handler).await.unwrap();
            handler.selected
        });

        let mut call = Call::send(client, request.clone()).await.unwrap();
        while call.next().await.unwrap().is_some() {}

        assert_eq!(served.await.unwrap(), Some(request.select));
    }
}

/// A request for no envelopes gets no envelopes, and the stream ends. A
/// digest that the node does not hold gives the same result.
#[tokio::test]
async fn asking_for_no_envelopes_ends_the_stream_at_once() {
    let mut call = Call::send(connect(Fake::new()), GetEnvelopes::digests([]))
        .await
        .unwrap();

    assert_eq!(call.next().await.unwrap(), None);
}

/// Windows shorter than a second are unchanged after the round trip. The wire
/// contains milliseconds, so such a window must not round down to "everything".
const HALF_A_SECOND: Duration = Duration::from_millis(500);

#[test]
fn a_window_crosses_as_milliseconds() {
    assert_eq!(
        ChainWalk::default().with_since(HALF_A_SECOND).since(),
        Some(HALF_A_SECOND),
    );
    assert_eq!(ChainWalk::default().since(), None);

    // A window larger than the field saturates. It must not wrap to a short
    // window, which would hide most of the chain without an error.
    assert_eq!(
        ChainWalk::default().with_since(Duration::MAX).since_millis,
        Some(u64::MAX),
    );
}

/// The stored-at time comes from the clock of the node. It is sent as a number
/// of milliseconds since the epoch, and it is unchanged after the round trip.
#[tokio::test]
async fn an_envelope_frame_carries_when_the_node_stored_it() {
    let frame = first(connect(Fake::new()), GetEnvelopes::newest(1)).await;

    assert_eq!(frame.stored_at_millis, STORED_AT_MILLIS);
    assert_eq!(
        frame.stored_at(),
        chrono::DateTime::from_timestamp_millis(STORED_AT_MILLIS),
    );

    // If a datetime cannot hold the number, the peer sent an invalid value.
    // The result is no time, not a different time.
    let nonsense = EnvelopeFrame::new(EnvelopeDigest::from_bytes([1u8; 32]), envelope(), i64::MAX);
    assert_eq!(nonsense.stored_at(), None);
}

/// A read contains its namespace and path. The path is optional.
#[tokio::test]
async fn a_read_carries_its_key_and_path_across() {
    for read in [
        Read {
            key: key("a"),
            path: None,
        },
        Read {
            key: key("a"),
            path: Some(path("servers[0].host")),
        },
    ] {
        let (client, mut server) = duplex(64 * 1024);
        let served = tokio::spawn(async move {
            let mut handler = Fake::new();
            serve(&mut server, &mut handler).await.unwrap();
            handler.read
        });

        call(client, read.clone()).await.unwrap();

        assert_eq!(served.await.unwrap(), Some(read));
    }
}

/// The response contains the head at which the daemon read the value, and a
/// value of any shape that the ledger holds. If there is no value, this is
/// a response and not a failure.
#[tokio::test]
async fn a_read_answers_with_the_head_and_whatever_is_there() {
    let at = call(
        connect(Fake::new()),
        Read {
            key: key("a"),
            path: Some(path("x")),
        },
    )
    .await
    .unwrap();
    assert_eq!(at.head, range().head);
    assert_eq!(at.value, Some(every_value()));

    let at = call(
        connect(Fake::new()),
        Read {
            key: key("a"),
            path: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(at.value, None);
}

/// The response to a query contains the size of the value at a path. It
/// contains the keys only for the query kind that asks for them.
#[tokio::test]
async fn a_query_answers_with_what_the_path_holds() {
    let queried = call(
        connect(Fake::new()),
        Query {
            key: key("a"),
            path: Some(path("x")),
            kind: QueryKind::Len,
        },
    )
    .await
    .unwrap();
    assert_eq!(queried.head, range().head);
    assert_eq!(
        queried.meta,
        Some(ValueMeta::Map(MapMeta { len: 2, keys: None }))
    );

    let queried = call(
        connect(Fake::new()),
        Query {
            key: key("a"),
            path: Some(path("x")),
            kind: QueryKind::Keys,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        queried.meta,
        Some(ValueMeta::Map(MapMeta {
            len: 2,
            keys: Some(vec!["a".to_owned(), "b".to_owned()]),
        }))
    );

    let queried = call(
        connect(Fake::new()),
        Query {
            key: key("a"),
            path: None,
            kind: QueryKind::Len,
        },
    )
    .await
    .unwrap();
    assert_eq!(queried.meta, None);
}

/// Each shape of a container response is unchanged after the round trip.
#[tokio::test]
async fn a_query_answer_carries_every_shape() {
    [
        ValueMeta::Leaf,
        ValueMeta::Array(Len { len: 3 }),
        ValueMeta::Map(MapMeta {
            len: 1,
            keys: Some(vec!["a".to_owned()]),
        }),
    ]
    .into_iter()
    .for_each(|meta| {
        let queried = Queried {
            head: range().head,
            meta: Some(meta),
        };
        let bytes = wire::encode(&queried).expect("the answer encodes");
        assert_eq!(
            wire::decode::<Queried>(&bytes).expect("it decodes"),
            queried
        );
    });
}

/// A write is complete after the round trip: namespace, optional path, and a
/// value of each shape.
#[tokio::test]
async fn a_weak_set_carries_its_value_across() {
    for set in [
        WeakSet {
            key: key("a"),
            path: None,
            value: every_value(),
        },
        WeakSet {
            key: key("a"),
            path: Some(path("servers[0].host")),
            value: Value::String("h".to_owned()),
        },
    ] {
        let (client, mut server) = duplex(64 * 1024);
        let served = tokio::spawn(async move {
            let mut handler = Fake::new();
            serve(&mut server, &mut handler).await.unwrap();
            handler.set
        });

        assert_eq!(call(client, set.clone()).await.unwrap(), written());

        assert_eq!(served.await.unwrap(), Some(set));
    }
}

/// The other weak writes are also complete after the round trip, with the
/// optional path and the bounds. They get the same response as a set.
#[tokio::test]
async fn a_push_delete_and_increment_carry_across() {
    let push = WeakPush {
        key: key("a"),
        path: Some(path("tags")),
        value: every_value(),
    };
    let (client, mut server) = duplex(64 * 1024);
    let served = tokio::spawn(async move {
        let mut handler = Fake::new();
        serve(&mut server, &mut handler).await.unwrap();
        handler.push
    });
    assert_eq!(call(client, push.clone()).await.unwrap(), written());
    assert_eq!(served.await.unwrap(), Some(push));

    let delete = WeakDelete {
        key: key("a"),
        path: None,
    };
    let (client, mut server) = duplex(64 * 1024);
    let served = tokio::spawn(async move {
        let mut handler = Fake::new();
        serve(&mut server, &mut handler).await.unwrap();
        handler.delete
    });
    assert_eq!(call(client, delete.clone()).await.unwrap(), written());
    assert_eq!(served.await.unwrap(), Some(delete));

    let increment = WeakIncrement {
        key: key("a"),
        path: Some(path("n")),
        delta: -3,
        min: Some(i64::MIN),
        max: None,
    };
    let (client, mut server) = duplex(64 * 1024);
    let served = tokio::spawn(async move {
        let mut handler = Fake::new();
        serve(&mut server, &mut handler).await.unwrap();
        handler.increment
    });
    assert_eq!(call(client, increment.clone()).await.unwrap(), written());
    assert_eq!(served.await.unwrap(), Some(increment));

    let delete_matching = WeakDeleteMatching {
        key: key("a"),
        path: Some(path("servers")),
        predicate: Predicate::try_new(vec![Match::at(
            path("id"),
            Value::String("web-1".to_string()),
        )])
        .unwrap(),
    };
    let (client, mut server) = duplex(64 * 1024);
    let served = tokio::spawn(async move {
        let mut handler = Fake::new();
        serve(&mut server, &mut handler).await.unwrap();
        handler.delete_matching
    });
    assert_eq!(
        call(client, delete_matching.clone()).await.unwrap(),
        written()
    );
    assert_eq!(served.await.unwrap(), Some(delete_matching));
}

/// A write that the chain refused is an error of the client. The client can
/// distinguish it from a failure of the daemon.
#[tokio::test]
async fn a_rejected_write_is_told_apart_from_a_broken_daemon() {
    let err = call(
        connect(Fake {
            fail: Some(Failure::rejected("no namespace a")),
            ..Fake::new()
        }),
        WeakSet {
            key: key("a"),
            path: Some(path("x")),
            value: Value::Int(1),
        },
    )
    .await
    .unwrap_err();

    let Error::Failed(failure) = err else {
        panic!("expected a reported failure, got {err:?}");
    };
    assert_eq!(failure.kind, FailureKind::Rejected);
    assert_eq!(failure.message, "no namespace a");
}

/// An endpoint from a daemon older than `ip_family` decodes with no family.
/// An endpoint that contains a family keeps it.
#[test]
fn an_endpoint_without_a_family_decodes() {
    #[derive(cbor2::Cbor)]
    struct Before {
        #[cbor(key = 1)]
        id: String,
        #[cbor(key = 2)]
        addrs: Vec<String>,
    }
    let before = Before {
        id: "abc".to_owned(),
        addrs: vec!["ip:[::1]:1".to_owned()],
    };
    let info = wire::decode::<EndpointInfo>(&wire::encode(&before).unwrap()).unwrap();
    assert_eq!(info.id, before.id);
    assert_eq!(info.addrs, before.addrs);
    assert_eq!(info.ip_family, None);

    let info = EndpointInfo {
        ip_family: Some(IpFamily::Ipv6),
        ..info
    };
    assert_eq!(
        wire::decode::<EndpointInfo>(&wire::encode(&info).unwrap()).unwrap(),
        info
    );
}

/// A peer from a daemon older than node names decodes with no name. A peer
/// that contains a name keeps it.
#[test]
fn a_peer_without_a_name_decodes() {
    #[derive(cbor2::Cbor)]
    struct Before {
        #[cbor(key = 1)]
        node: KeyId,
        #[cbor(key = 2)]
        endpoint: String,
        #[cbor(key = 3)]
        state: PeerState,
    }
    let before = Before {
        node: KeyId::from_bytes([7; 32]),
        endpoint: "abc".to_owned(),
        state: PeerState::Connected(Connected::default()),
    };
    let info = wire::decode::<PeerInfo>(&wire::encode(&before).unwrap()).unwrap();
    assert_eq!(info.node, before.node);
    assert_eq!(info.name, None);

    let info = PeerInfo {
        name: Some("bravo".to_owned()),
        ..info
    };
    assert_eq!(
        wire::decode::<PeerInfo>(&wire::encode(&info).unwrap()).unwrap(),
        info
    );
}

/// A status as a daemon sends it, with the fields that this test names.
fn status(published: Option<Published>, orphans: Option<u64>) -> NodeStatus {
    NodeStatus {
        version: "1.2.3".to_owned(),
        node: KeyId::from_bytes([7; 32]),
        endpoint: None,
        chain: range(),
        peers: Vec::new(),
        inbound: 0,
        published,
        name: None,
        orphans,
    }
}

#[test]
fn a_status_carries_the_number_of_orphans() {
    for orphans in [None, Some(0), Some(3), Some(u64::MAX)] {
        let sent = status(None, orphans);

        let received: NodeStatus = wire::decode(&wire::encode(&sent).unwrap()).unwrap();

        assert_eq!(received, sent);
    }
}

#[test]
fn a_status_carries_a_listing_that_waits_for_a_sync() {
    let sent = status(Some(Published::AwaitingSync(Unchecked {})), None);

    let received: NodeStatus = wire::decode(&wire::encode(&sent).unwrap()).unwrap();

    assert_eq!(received, sent);
    assert_eq!(
        received.published.unwrap().to_string(),
        "waiting to sync with a peer"
    );
}

/// A status from a daemon that does not know the orphan count has no such
/// field. A client must read that status, and not refuse it.
#[test]
fn a_status_without_an_orphan_count_is_read_as_unknown() {
    #[derive(cbor2::Cbor)]
    struct OlderStatus {
        #[cbor(key = 1)]
        version: String,
        #[cbor(key = 2)]
        node: KeyId,
        #[cbor(key = 3)]
        endpoint: Option<EndpointInfo>,
        #[cbor(key = 4)]
        chain: ChainRange,
        #[cbor(key = 5)]
        peers: Vec<PeerInfo>,
        #[cbor(key = 6)]
        inbound: u32,
        #[cbor(key = 7)]
        published: Option<Published>,
        #[cbor(key = 8)]
        name: Option<String>,
    }
    let older = OlderStatus {
        version: "1.2.3".to_owned(),
        node: KeyId::from_bytes([7; 32]),
        endpoint: None,
        chain: range(),
        peers: Vec::new(),
        inbound: 0,
        published: None,
        name: None,
    };

    let received: NodeStatus = wire::decode(&wire::encode(&older).unwrap()).unwrap();

    assert_eq!(received, status(None, None));
}
