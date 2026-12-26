//! End-to-end tests of the local control socket. A client connects and sends
//! one request. The running daemon answers it from its core.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use lotusd::{Core, IfInitialized, NodeKeys, Server, ServerHandle, VERSION};
use lotusd_rpc::{
    Call, ChainWalk, EnvelopeFrame, Error, FailureKind, GetChainRange, GetEnvelopes, GetVersion,
    Len, MapMeta, Query, QueryKind, Read, SetAtHead, ValueMeta, Verification, Watch, WatchSelector,
    WeakDelete, WeakDeleteMatching, WeakIncrement, WeakPush, WeakSet, WriteOutcome, Written, call,
};
use std::collections::BTreeMap;
use tempfile::TempDir;
use tokio::{net::UnixStream, task::JoinHandle, time::timeout};

use wire::{
    Envelope, EnvelopeDigest, Msg, VerificationStatus,
    msg::{Match, Namespace, NamespaceKey, Predicate, SetNamespace, Value},
    subkey::SubkeyPath,
};

/// The maximum time for a step before the test fails as hung. The value is
/// large because it only limits a test failure. It does not measure anything.
const GRACE: Duration = Duration::from_secs(5);

/// Waits until the daemon holds exactly `count` subscriptions.
async fn watchers(handle: &ServerHandle, count: usize) {
    timeout(GRACE, async {
        while handle.watchers().await.unwrap() != count {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("expected {count} watchers"));
}

/// Starts a server on a new cluster in `dir`. Returns the server with:
///  - its first head (the genesis, which is also its root),
///  - the keys of the node,
///  - the socket on which clients connect to it.
///
/// The caller must keep the returned handle. The mainloop stops when the last
/// handle is dropped.
async fn serve(
    dir: &TempDir,
) -> (
    EnvelopeDigest,
    NodeKeys,
    PathBuf,
    ServerHandle,
    JoinHandle<()>,
) {
    let core = Core::create_in_state_dir(dir.path().to_path_buf(), IfInitialized::Fail)
        .await
        .unwrap();
    let head = core.head();
    let keys = core.keys().clone();

    // The name is short because a unix socket path must fit in SUN_LEN.
    let path = dir.path().join("s.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let (handle, join) = Server::new(core, listener).unwrap().run().await;

    (head, keys, path, handle, join)
}

/// A write onto `prev`. It is different for each `value`, so two writes make a
/// fork. The node signs it, so the chain accepts it.
fn set_ns(keys: &NodeKeys, prev: EnvelopeDigest, value: &str) -> Envelope {
    keys.sign(Envelope::new(Msg::SetNamespace(SetNamespace {
        prev,
        key: NamespaceKey::try_new("cfg").unwrap(),
        namespace: Namespace {
            value: Value::String(value.to_string()),
        },
    })))
    .unwrap()
}

/// Sorts two siblings into (winner, loser) by the fork rule. The two have the
/// same single signature, so the higher digest wins.
fn ranked(a: Envelope, b: Envelope) -> (Envelope, Envelope) {
    if a.digest().unwrap() > b.digest().unwrap() {
        (a, b)
    } else {
        (b, a)
    }
}

/// Reads a whole `GetEnvelopes` response, which arrives one frame at a time.
async fn envelopes(path: &Path, request: GetEnvelopes) -> Vec<EnvelopeFrame> {
    let stream = UnixStream::connect(path).await.unwrap();
    let mut call = Call::send(stream, request).await.unwrap();

    let mut frames = Vec::new();
    while let Some(frame) = call.next().await.unwrap() {
        frames.push(frame);
    }
    frames
}

#[tokio::test]
async fn get_version_answers_with_the_daemon_version() {
    let dir = TempDir::new().unwrap();
    let (_head, _keys, path, _handle, _join) = serve(&dir).await;

    let stream = UnixStream::connect(&path).await.unwrap();
    assert_eq!(call(stream, GetVersion {}).await.unwrap(), VERSION);
}

#[tokio::test]
async fn get_chain_range_answers_with_the_range_the_core_holds() {
    let dir = TempDir::new().unwrap();
    let (head, _keys, path, _handle, _join) = serve(&dir).await;

    let stream = UnixStream::connect(&path).await.unwrap();
    let range = call(stream, GetChainRange {}).await.unwrap();

    // A cluster with one envelope has its genesis as its head.
    assert_eq!(range.head, head);
    assert_eq!(range.root, head);
}

#[tokio::test]
async fn each_connection_carries_its_own_request() {
    let dir = TempDir::new().unwrap();
    let (head, _keys, path, _handle, _join) = serve(&dir).await;

    for _ in 0..3 {
        let stream = UnixStream::connect(&path).await.unwrap();
        assert_eq!(call(stream, GetChainRange {}).await.unwrap().head, head);
    }
}

#[tokio::test]
async fn connections_are_served_off_the_mainloop() {
    let dir = TempDir::new().unwrap();
    let (head, _keys, path, _handle, _join) = serve(&dir).await;

    // More concurrent calls than the depth of the message channel of the
    // mainloop. Each response comes back through that channel. If the
    // mainloop served these calls, it would wait for its own reply.
    let calls: Vec<_> = (0..16)
        .map(|_| {
            let path = path.clone();
            tokio::spawn(async move {
                let stream = UnixStream::connect(&path).await.unwrap();
                call(stream, GetChainRange {}).await.unwrap().head
            })
        })
        .collect();

    for answer in calls {
        assert_eq!(answer.await.unwrap(), head);
    }
}

/// A watch registers a subscription on the core while its connection is open.
#[tokio::test]
async fn a_watch_registers_a_subscription() {
    let dir = TempDir::new().unwrap();
    let (_head, _keys, path, handle, _join) = serve(&dir).await;
    assert_eq!(handle.watchers().await.unwrap(), 0);

    let stream = UnixStream::connect(&path).await.unwrap();
    let _call = Call::send(
        stream,
        Watch {
            selector: WatchSelector::Head,
        },
    )
    .await
    .unwrap();

    watchers(&handle, 1).await;
}

/// When a client closes its connection, its subscription must also go. The
/// daemon gets no other signal (no shutdown, no further request), so the drop
/// of the connection must be sufficient.
#[tokio::test]
async fn a_dropped_connection_deregisters_its_subscription() {
    let dir = TempDir::new().unwrap();
    let (_head, _keys, path, handle, _join) = serve(&dir).await;

    let stream = UnixStream::connect(&path).await.unwrap();
    let call = Call::send(
        stream,
        Watch {
            selector: WatchSelector::Head,
        },
    )
    .await
    .unwrap();
    watchers(&handle, 1).await;

    drop(call);

    // The chain does not move. If a watcher leaves while nothing occurs, its
    // subscription could stay and nobody would see it.
    watchers(&handle, 0).await;
}

/// Many watchers register and deregister independently.
#[tokio::test]
async fn watchers_are_deregistered_one_at_a_time() {
    let dir = TempDir::new().unwrap();
    let (_head, _keys, path, handle, _join) = serve(&dir).await;

    let mut calls = Vec::new();
    for _ in 0..3 {
        let stream = UnixStream::connect(&path).await.unwrap();
        calls.push(
            Call::send(
                stream,
                Watch {
                    selector: WatchSelector::Head,
                },
            )
            .await
            .unwrap(),
        );
    }
    watchers(&handle, 3).await;

    calls.pop();
    watchers(&handle, 2).await;

    calls.clear();
    watchers(&handle, 0).await;
}

/// The chain comes back oldest first, with the genesis. This is the same order
/// in which the daemon walks it on disk.
#[tokio::test]
async fn get_envelopes_answers_with_the_canonical_chain_oldest_first() {
    let dir = TempDir::new().unwrap();
    let (head, keys, path, handle, _join) = serve(&dir).await;

    let first = set_ns(&keys, head, "one");
    handle.insert([first.clone()]).await.unwrap();
    let second = set_ns(&keys, first.digest().unwrap(), "two");
    handle.insert([second.clone()]).await.unwrap();

    let digests: Vec<_> = envelopes(&path, GetEnvelopes::chain())
        .await
        .into_iter()
        .map(|frame| frame.digest)
        .collect();

    assert_eq!(
        digests,
        [head, first.digest().unwrap(), second.digest().unwrap()],
    );
}

/// A limit counts back from the head, so it keeps the newest end. This is the
/// part that an operator asks about.
#[tokio::test]
async fn get_envelopes_limits_from_the_head_end() {
    let dir = TempDir::new().unwrap();
    let (head, keys, path, handle, _join) = serve(&dir).await;

    let first = set_ns(&keys, head, "one");
    handle.insert([first.clone()]).await.unwrap();
    let second = set_ns(&keys, first.digest().unwrap(), "two");
    handle.insert([second.clone()]).await.unwrap();

    let digests: Vec<_> = envelopes(&path, GetEnvelopes::newest(2))
        .await
        .into_iter()
        .map(|frame| frame.digest)
        .collect();

    assert_eq!(digests, [first.digest().unwrap(), second.digest().unwrap()]);

    // A limit larger than the length of the chain is not an error. The result
    // is the whole chain.
    assert_eq!(envelopes(&path, GetEnvelopes::newest(99)).await.len(), 3);
    assert!(envelopes(&path, GetEnvelopes::newest(0)).await.is_empty());
}

/// A request by digest reads the log, not the canonical chain. An operator
/// must be able to examine an envelope that was removed from history.
#[tokio::test]
async fn get_envelopes_by_digest_reaches_an_orphan() {
    let dir = TempDir::new().unwrap();
    let (head, keys, path, handle, _join) = serve(&dir).await;

    let (winner, loser) = ranked(set_ns(&keys, head, "one"), set_ns(&keys, head, "two"));
    handle.insert([loser.clone()]).await.unwrap();
    handle.insert([winner.clone()]).await.unwrap();
    let orphan = loser.digest().unwrap();

    // Removed from the chain...
    assert!(
        !envelopes(&path, GetEnvelopes::chain())
            .await
            .iter()
            .any(|frame| frame.digest == orphan)
    );
    // ...and still readable by digest.
    let frames = envelopes(&path, GetEnvelopes::digests([orphan])).await;
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].digest, orphan);
    assert_eq!(frames[0].envelope.payload(), loser.payload());
}

/// The response gives the digests in the requested order. The response does
/// not include a digest that the node does not hold, and does not report it.
#[tokio::test]
async fn get_envelopes_answers_in_the_order_asked_and_skips_what_it_lacks() {
    let dir = TempDir::new().unwrap();
    let (head, keys, path, handle, _join) = serve(&dir).await;

    let first = set_ns(&keys, head, "one");
    handle.insert([first.clone()]).await.unwrap();
    let unknown = EnvelopeDigest::from_bytes([0xab; 32]);

    let digests: Vec<_> = envelopes(
        &path,
        GetEnvelopes::digests([first.digest().unwrap(), unknown, head]),
    )
    .await
    .into_iter()
    .map(|frame| frame.digest)
    .collect();

    assert_eq!(digests, [first.digest().unwrap(), head]);
    assert!(
        envelopes(&path, GetEnvelopes::digests([unknown]))
            .await
            .is_empty()
    );
}

/// The ledger wire never contains the verification status. Thus a fetched
/// envelope would be unchecked if the protocol did not send the status. A
/// printout that shows all envelopes as unchecked would be incorrect.
#[tokio::test]
async fn a_fetched_envelope_keeps_the_verification_status_the_node_gave_it() {
    let dir = TempDir::new().unwrap();
    let (head, _keys, path, _handle, _join) = serve(&dir).await;

    let frames = envelopes(&path, GetEnvelopes::digests([head])).await;
    let [frame] = frames.as_slice() else {
        panic!("expected the genesis back, got {frames:?}");
    };

    // The genesis is signed by the founding key of the cluster.
    assert_eq!(frame.verification, Verification::AllMatched(2));

    let (digest, envelope) = frame.clone().into_parts();
    assert_eq!(digest, head);
    assert_eq!(envelope.verification_status().signature_weight(), 2);
}

/// The time that the `since` test waits before it inserts, and the window
/// that it then asks for. Only one in-process round trip over a unix socket
/// must fit inside the window, so the margin on each side is very large.
/// `chain_walk.rs` tests the exact boundary against the stamps of the log,
/// not against a clock.
const OLD: Duration = Duration::from_millis(500);
const WINDOW: Duration = Duration::from_millis(250);

/// The log stamps each envelope that it stores, and the stamp gets to a
/// client. That is the only purpose of the stamp, because no other code may
/// read it.
#[tokio::test]
async fn get_envelopes_reports_when_the_node_stored_each_envelope() {
    let dir = TempDir::new().unwrap();
    let (head, keys, path, handle, _join) = serve(&dir).await;

    // Compare in milliseconds. A time read directly from chrono here has
    // nanoseconds, and a `StoredAt` does not.
    let before = chrono::Utc::now().timestamp_millis();
    let inserted = set_ns(&keys, head, "one");
    handle.insert([inserted.clone()]).await.unwrap();
    let after = chrono::Utc::now().timestamp_millis();

    let frames = envelopes(&path, GetEnvelopes::chain()).await;
    let frame = frames
        .iter()
        .find(|frame| frame.digest == inserted.digest().unwrap())
        .expect("the envelope just inserted");
    let stored = frame.stored_at_millis;

    assert!(
        before <= stored && stored <= after,
        "{stored} is outside {before}..{after}",
    );
    assert!(
        frame.stored_at().is_some(),
        "the number reads back as a time"
    );

    // The genesis was stored before this test read the clock.
    let genesis = frames[0].stored_at_millis;
    assert!(genesis <= stored);
}

/// The window is sent over the wire, and the daemon applies it against its
/// own clock. The stamps were read only from that clock.
#[tokio::test]
async fn get_envelopes_applies_the_window_it_was_sent() {
    let dir = TempDir::new().unwrap();
    let (head, keys, path, handle, _join) = serve(&dir).await;

    // The genesis becomes older than the window. The next envelopes are
    // stored inside it.
    tokio::time::sleep(OLD).await;
    let first = set_ns(&keys, head, "one");
    handle.insert([first.clone()]).await.unwrap();
    let second = set_ns(&keys, first.digest().unwrap(), "two");
    handle.insert([second.clone()]).await.unwrap();

    let recent: Vec<_> = envelopes(&path, GetEnvelopes::since(WINDOW))
        .await
        .into_iter()
        .map(|frame| frame.digest)
        .collect();

    assert_eq!(recent, [first.digest().unwrap(), second.digest().unwrap()]);

    // A sufficiently wide window includes the genesis. Without a window, the
    // result is the whole chain. A bound must give a different result to have
    // an effect.
    assert_eq!(
        envelopes(&path, GetEnvelopes::since(Duration::from_secs(3600)))
            .await
            .len(),
        3,
    );
    assert_eq!(envelopes(&path, GetEnvelopes::chain()).await.len(), 3);

    // The two bounds are sent together, and the stricter bound applies.
    let bounded = envelopes(
        &path,
        GetEnvelopes::walk(ChainWalk::default().with_limit(1).with_since(WINDOW)),
    )
    .await;
    assert_eq!(
        bounded
            .into_iter()
            .map(|frame| frame.digest)
            .collect::<Vec<_>>(),
        [second.digest().unwrap()],
    );
}

fn key(k: &str) -> NamespaceKey {
    NamespaceKey::try_new(k).unwrap()
}

fn path(text: &str) -> SubkeyPath {
    text.parse().unwrap()
}

/// Reads `key` at `path` over the socket.
async fn read(socket: &Path, key: NamespaceKey, path: Option<SubkeyPath>) -> lotusd_rpc::ValueAt {
    let stream = UnixStream::connect(socket).await.unwrap();
    call(stream, Read { key, path }).await.unwrap()
}

/// Writes `value` to `key` at `path` over the socket.
async fn weak_set(
    socket: &Path,
    key: NamespaceKey,
    path: Option<SubkeyPath>,
    value: Value,
) -> Result<Written, Error> {
    let stream = UnixStream::connect(socket).await.unwrap();
    call(stream, WeakSet { key, path, value }).await
}

/// Sends any weak write over the socket.
async fn write<M>(socket: &Path, request: M) -> Result<Written, Error>
where
    M: lotusd_rpc::AnsweredOnce + lotusd_rpc::Method<Response = Written>,
{
    let stream = UnixStream::connect(socket).await.unwrap();
    call(stream, request).await
}

#[tokio::test]
async fn a_guarded_write_requires_the_head_it_read() {
    let dir = tempfile::tempdir().unwrap();
    let (genesis, _, socket, handle, task) = serve(&dir).await;
    let key = NamespaceKey::try_new("catalog").unwrap();
    let moved = weak_set(&socket, key.clone(), None, Value::from("owner"))
        .await
        .unwrap();
    let set = WeakSet {
        key: key.clone(),
        path: None,
        value: Value::from("update"),
    };

    let rejected = write(
        &socket,
        SetAtHead {
            head: genesis,
            set: set.clone(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(rejected, Error::Failed(failure) if failure.kind == FailureKind::Rejected));
    assert_eq!(
        read(&socket, key.clone(), None).await.value,
        Some(Value::from("owner"))
    );

    write(
        &socket,
        SetAtHead {
            head: moved.head,
            set,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        read(&socket, key, None).await.value,
        Some(Value::from("update"))
    );
    drop(handle);
    task.await.unwrap();
}

/// Returns the value of `key` at `path`.
async fn value_at(socket: &Path, key: NamespaceKey, path: Option<SubkeyPath>) -> Option<Value> {
    read(socket, key, path).await.value
}

/// Tells if the daemon rejected a write. A write that was done, or that
/// failed for a different reason, is not a rejection.
fn rejected(result: Result<Written, Error>) -> bool {
    matches!(result, Err(Error::Failed(failure)) if failure.kind == FailureKind::Rejected)
}

/// Queries the structure of `key` at `path`, with the detail that `kind`
/// specifies.
async fn query(
    socket: &Path,
    key: NamespaceKey,
    path: Option<SubkeyPath>,
    kind: QueryKind,
) -> lotusd_rpc::Queried {
    let stream = UnixStream::connect(socket).await.unwrap();
    call(stream, Query { key, path, kind }).await.unwrap()
}

/// A query reports the size and the keys of the value at a path. It does not
/// report the values inside it.
#[tokio::test]
async fn a_query_answers_with_the_size_and_keys_of_a_container() {
    let dir = TempDir::new().unwrap();
    let (_genesis, _keys, socket, _handle, _join) = serve(&dir).await;

    let value = Value::Map(BTreeMap::from([
        (
            "servers".to_owned(),
            Value::Array(vec![Value::Int(1), Value::Int(2), Value::Int(3)]),
        ),
        ("name".to_owned(), Value::String("edge".to_owned())),
    ]));
    let written = weak_set(&socket, key("cfg"), None, value).await.unwrap();

    let queried = query(&socket, key("cfg"), None, QueryKind::Keys).await;
    assert_eq!(queried.head, written.head);
    assert_eq!(
        queried.meta,
        Some(ValueMeta::Map(MapMeta {
            len: 2,
            keys: Some(vec!["name".to_owned(), "servers".to_owned()]),
        }))
    );

    // The same map, with a count and no keys. The response does not contain
    // the keys.
    assert_eq!(
        query(&socket, key("cfg"), None, QueryKind::Len).await.meta,
        Some(ValueMeta::Map(MapMeta { len: 2, keys: None })),
    );

    assert_eq!(
        query(&socket, key("cfg"), Some(path("servers")), QueryKind::Keys)
            .await
            .meta,
        Some(ValueMeta::Array(Len { len: 3 })),
    );

    // A leaf has no entry count. This is different from a container with zero
    // entries.
    assert_eq!(
        query(&socket, key("cfg"), Some(path("name")), QueryKind::Len)
            .await
            .meta,
        Some(ValueMeta::Leaf),
    );
}

/// A query about a value that the ledger does not hold returns no value, at
/// the current head of the node.
#[tokio::test]
async fn querying_what_is_not_there_answers_nothing() {
    let dir = TempDir::new().unwrap();
    let (head, _keys, socket, _handle, _join) = serve(&dir).await;

    let queried = query(&socket, key("cfg"), None, QueryKind::Keys).await;
    assert_eq!(queried.head, head);
    assert_eq!(queried.meta, None);

    weak_set(&socket, key("cfg"), None, Value::Int(7))
        .await
        .unwrap();
    assert_eq!(
        query(&socket, key("cfg"), Some(path("nope")), QueryKind::Len)
            .await
            .meta,
        None,
    );
}

/// A read of a namespace that the ledger does not hold returns no value, at
/// the current head of the node.
#[tokio::test]
async fn reading_what_is_not_there_answers_nothing() {
    let dir = TempDir::new().unwrap();
    let (head, _keys, path, _handle, _join) = serve(&dir).await;

    let at = read(&path, key("cfg"), None).await;
    assert_eq!(at.head, head);
    assert_eq!(at.value, None);
}

/// A weak set of a whole namespace creates the namespace. A read returns it at
/// the head to which the write moved the chain.
#[tokio::test]
async fn a_weak_set_of_a_namespace_is_read_back() {
    let dir = TempDir::new().unwrap();
    let (genesis, _keys, socket, handle, _join) = serve(&dir).await;

    let value = Value::Map(BTreeMap::from([(
        "servers".to_owned(),
        Value::Array(vec![Value::Map(BTreeMap::from([(
            "host".to_owned(),
            Value::String("a.example".to_owned()),
        )]))]),
    )]));
    let written = weak_set(&socket, key("cfg"), None, value.clone())
        .await
        .unwrap();
    assert_eq!(written.outcome, WriteOutcome::Extended);
    assert_eq!(written.head, written.digest);
    assert_ne!(written.head, genesis);
    assert_eq!(handle.head().await.unwrap(), written.head);

    let at = read(&socket, key("cfg"), None).await;
    assert_eq!(at.head, written.head);
    assert_eq!(at.value, Some(value));

    let at = read(&socket, key("cfg"), Some(path("servers[0].host"))).await;
    assert_eq!(at.value, Some(Value::String("a.example".to_owned())));

    let at = read(&socket, key("cfg"), Some(path("servers[1]"))).await;
    assert_eq!(at.value, None);
}

/// A weak set at a path replaces only the value at the path.
#[tokio::test]
async fn a_weak_set_at_a_path_replaces_only_that_value() {
    let dir = TempDir::new().unwrap();
    let (_genesis, _keys, socket, _handle, _join) = serve(&dir).await;

    let map = |host: &str, port: i64| {
        Value::Map(BTreeMap::from([
            ("host".to_owned(), Value::String(host.to_owned())),
            ("port".to_owned(), Value::Int(port)),
        ]))
    };
    weak_set(&socket, key("cfg"), None, map("a.example", 80))
        .await
        .unwrap();

    let written = weak_set(&socket, key("cfg"), Some(path("port")), Value::Int(443))
        .await
        .unwrap();
    assert_eq!(written.outcome, WriteOutcome::Extended);

    let at = read(&socket, key("cfg"), None).await;
    assert_eq!(at.head, written.head);
    assert_eq!(at.value, Some(map("a.example", 443)));
}

/// The envelope that a weak set writes contains the signature of the node.
/// The chain verified the signature against the trusted key set.
#[tokio::test]
async fn a_weak_set_is_signed_by_the_node() {
    let dir = TempDir::new().unwrap();
    let (_genesis, _keys, socket, handle, _join) = serve(&dir).await;
    let node = handle.identity().await.unwrap().node;

    let written = weak_set(&socket, key("cfg"), None, Value::Bool(true))
        .await
        .unwrap();

    let frames = envelopes(&socket, GetEnvelopes::digests([written.digest])).await;
    let (_digest, envelope) = frames.into_iter().next().unwrap().into_parts();
    assert!(envelope.signatures().contains_key(&node));
    assert!(matches!(
        envelope.verification_status(),
        VerificationStatus::AllMatched { total_weight } if *total_weight > 0
    ));
}

/// A write that the chain refuses (a path into a namespace that does not
/// exist) is reported as rejected. The head does not move.
#[tokio::test]
async fn a_weak_set_the_chain_refuses_is_rejected() {
    let dir = TempDir::new().unwrap();
    let (genesis, _keys, socket, handle, _join) = serve(&dir).await;

    let err = weak_set(&socket, key("cfg"), Some(path("port")), Value::Int(443))
        .await
        .unwrap_err();

    let Error::Failed(failure) = err else {
        panic!("expected a reported failure, got {err:?}");
    };
    assert_eq!(failure.kind, FailureKind::Rejected);
    assert_eq!(handle.head().await.unwrap(), genesis);
}

/// A weak set moves the head as any insert does, so a watcher gets a
/// notification.
#[tokio::test]
async fn a_weak_set_wakes_a_watcher() {
    let dir = TempDir::new().unwrap();
    let (genesis, _keys, socket, _handle, _join) = serve(&dir).await;

    let stream = UnixStream::connect(&socket).await.unwrap();
    let mut watch = Call::send(
        stream,
        Watch {
            selector: WatchSelector::Namespace(key("cfg")),
        },
    )
    .await
    .unwrap();

    let written = weak_set(&socket, key("cfg"), None, Value::Int(1))
        .await
        .unwrap();

    let event = timeout(GRACE, watch.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let lotusd_rpc::WatchEvent::Changed(changed) = event else {
        panic!("expected a change, got {event:?}");
    };
    assert_eq!(changed.from, genesis);
    assert_eq!(changed.head, written.head);
}

/// A push appends to an array at a path. If a path in a map has no value, a
/// push creates an array there. A push also extends a namespace that is one
/// array.
#[tokio::test]
async fn a_weak_push_appends_to_an_array() {
    let dir = TempDir::new().unwrap();
    let (_genesis, _keys, socket, _handle, _join) = serve(&dir).await;
    let push = |path: Option<SubkeyPath>, n: i64| WeakPush {
        key: key("cfg"),
        path,
        value: Value::Int(n),
    };

    weak_set(&socket, key("cfg"), None, Value::Map(BTreeMap::new()))
        .await
        .unwrap();
    write(&socket, push(Some(path("xs")), 1)).await.unwrap();
    let written = write(&socket, push(Some(path("xs")), 2)).await.unwrap();
    assert_eq!(written.outcome, WriteOutcome::Extended);
    assert_eq!(
        value_at(&socket, key("cfg"), Some(path("xs"))).await,
        Some(Value::Array(vec![Value::Int(1), Value::Int(2)]))
    );

    weak_set(&socket, key("list"), None, Value::Array(vec![]))
        .await
        .unwrap();
    write(&socket, push(None, 7).with_key("list"))
        .await
        .unwrap();
    assert_eq!(
        value_at(&socket, key("list"), None).await,
        Some(Value::Array(vec![Value::Int(7)]))
    );
}

/// A push onto a value that is not an array is rejected.
#[tokio::test]
async fn a_weak_push_onto_a_non_array_is_rejected() {
    let dir = TempDir::new().unwrap();
    let (_genesis, _keys, socket, _handle, _join) = serve(&dir).await;

    weak_set(&socket, key("cfg"), None, Value::Int(1))
        .await
        .unwrap();
    assert!(rejected(
        write(
            &socket,
            WeakPush {
                key: key("cfg"),
                path: None,
                value: Value::Int(2),
            },
        )
        .await
    ));
    assert_eq!(
        value_at(&socket, key("cfg"), None).await,
        Some(Value::Int(1))
    );
}

/// A delete at a path removes that value. A delete without a path removes the
/// namespace. A delete of a value that does not exist is rejected.
#[tokio::test]
async fn a_weak_delete_clears_a_value_or_a_namespace() {
    let dir = TempDir::new().unwrap();
    let (_genesis, _keys, socket, _handle, _join) = serve(&dir).await;
    let delete = |path: Option<SubkeyPath>| WeakDelete {
        key: key("cfg"),
        path,
    };

    weak_set(
        &socket,
        key("cfg"),
        None,
        Value::Map(BTreeMap::from([
            ("a".to_owned(), Value::Int(1)),
            ("b".to_owned(), Value::Int(2)),
        ])),
    )
    .await
    .unwrap();

    let written = write(&socket, delete(Some(path("a")))).await.unwrap();
    assert_eq!(written.outcome, WriteOutcome::Extended);
    assert_eq!(
        value_at(&socket, key("cfg"), None).await,
        Some(Value::Map(BTreeMap::from([(
            "b".to_owned(),
            Value::Int(2)
        )])))
    );
    assert!(rejected(write(&socket, delete(Some(path("a")))).await));

    write(&socket, delete(None)).await.unwrap();
    assert_eq!(value_at(&socket, key("cfg"), None).await, None);
    assert!(rejected(write(&socket, delete(None)).await));
}

/// A delete-matching removes the entries of an array that a predicate selects
/// by their content. It is applied when no entry matches. It is rejected if
/// there is no container to search.
#[tokio::test]
async fn a_weak_delete_matching_removes_entries_by_content() {
    let dir = TempDir::new().unwrap();
    let (_genesis, _keys, socket, _handle, _join) = serve(&dir).await;
    let server = |id: &str| {
        Value::Map(BTreeMap::from([(
            "id".to_owned(),
            Value::String(id.to_owned()),
        )]))
    };
    let delete = |path: Option<SubkeyPath>, id: &str| WeakDeleteMatching {
        key: key("cfg"),
        path,
        predicate: Predicate::try_new(vec![Match::at(
            "id".parse().unwrap(),
            Value::String(id.to_owned()),
        )])
        .unwrap(),
    };

    weak_set(
        &socket,
        key("cfg"),
        None,
        Value::Map(BTreeMap::from([(
            "servers".to_owned(),
            Value::Array(vec![server("a"), server("b"), server("c")]),
        )])),
    )
    .await
    .unwrap();

    let written = write(&socket, delete(Some(path("servers")), "b"))
        .await
        .unwrap();
    assert_eq!(written.outcome, WriteOutcome::Extended);
    assert_eq!(
        value_at(&socket, key("cfg"), Some(path("servers"))).await,
        Some(Value::Array(vec![server("a"), server("c")]))
    );

    let written = write(&socket, delete(Some(path("servers")), "b"))
        .await
        .unwrap();
    assert_eq!(written.outcome, WriteOutcome::Extended, "idempotent");
    assert_eq!(
        value_at(&socket, key("cfg"), Some(path("servers"))).await,
        Some(Value::Array(vec![server("a"), server("c")]))
    );

    assert!(rejected(
        write(&socket, delete(Some(path("servers[0].id")), "a")).await
    ));
    assert!(rejected(
        write(&socket, delete(Some(path("nope")), "a")).await
    ));
}

/// An increment adds to the integer at a path and clamps to the given bounds.
/// It is rejected if there is no integer.
#[tokio::test]
async fn a_weak_increment_adds_and_clamps() {
    let dir = TempDir::new().unwrap();
    let (_genesis, _keys, socket, _handle, _join) = serve(&dir).await;
    let increment = |path: Option<SubkeyPath>, delta: i64, max: Option<i64>| WeakIncrement {
        key: key("cfg"),
        path,
        delta,
        min: None,
        max,
    };

    weak_set(
        &socket,
        key("cfg"),
        None,
        Value::Map(BTreeMap::from([("n".to_owned(), Value::Int(5))])),
    )
    .await
    .unwrap();

    let written = write(&socket, increment(Some(path("n")), -2, None))
        .await
        .unwrap();
    assert_eq!(written.outcome, WriteOutcome::Extended);
    assert_eq!(
        value_at(&socket, key("cfg"), Some(path("n"))).await,
        Some(Value::Int(3))
    );

    write(&socket, increment(Some(path("n")), 100, Some(10)))
        .await
        .unwrap();
    assert_eq!(
        value_at(&socket, key("cfg"), Some(path("n"))).await,
        Some(Value::Int(10))
    );

    assert!(rejected(
        write(&socket, increment(Some(path("m")), 1, None)).await
    ));
    assert!(rejected(write(&socket, increment(None, 1, None)).await));

    weak_set(&socket, key("count"), None, Value::Int(0))
        .await
        .unwrap();
    write(&socket, increment(None, 1, None).with_key("count"))
        .await
        .unwrap();
    assert_eq!(
        value_at(&socket, key("count"), None).await,
        Some(Value::Int(1))
    );
}

/// Changes the namespace of a request that was built for a different
/// namespace.
trait WithKey {
    fn with_key(self, key: &str) -> Self;
}

impl WithKey for WeakPush {
    fn with_key(mut self, k: &str) -> Self {
        self.key = key(k);
        self
    }
}

impl WithKey for WeakIncrement {
    fn with_key(mut self, k: &str) -> Self {
        self.key = key(k);
        self
    }
}
