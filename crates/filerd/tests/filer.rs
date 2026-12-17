//! End-to-end tests of a filer. The tests use a real daemon over its control
//! socket, and real iroh endpoints on an in-memory network.

use std::time::Duration;

use filer_client::{DeviceKey, Session};
use filer_proto::{
    Close, Framing, Hello, Mode, REVISION, VolumeName, Welcome,
    fs::{Create, Errno, Lookup, MAX_IO_LEN, Name, NodeId, Read, Reply, Request, Time, Write},
    push::{Digest, Offer, Put, Sealed, Verdict},
    read_frame, write_frame,
};
use filerd::{
    Backing, Filer, FilerHandle, Standing,
    ledger::{self, ALLOWED_CLIENTS, ENDPOINT},
};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey,
    endpoint::{Connection, ConnectionError, presets},
    test_utils::test_transport::TestNetwork,
};
use lotus_auth::DeviceId;
use lotus_sdk::{Client, NamespaceKey, SubkeyPath, Value, schema::SCHEMA_KEY};
use lotusd::{Core, IfInitialized, Server, ServerHandle};
use tempfile::TempDir;
use tokio::{net::UnixListener, task::JoinHandle, time::timeout};

/// The maximum time for a step before the test fails as hung. The value is
/// large, because it only limits a test failure. It does not measure anything.
const GRACE: Duration = Duration::from_secs(20);

/// A daemon on a new state dir, and a client on its socket.
struct Daemon {
    client: Client,
    /// The directory that a filer started by [`filer`] serves as `scratch`.
    volume: TempDir,
    // Keep this, so that the socket and the mainloop stay alive until the test ends.
    _dir: TempDir,
    handle: ServerHandle,
    join: JoinHandle<()>,
}

impl Daemon {
    /// Stops the daemon, and waits until its socket no longer answers.
    async fn stop(self) -> (Client, TempDir) {
        self.handle.shutdown().await.unwrap();
        timeout(GRACE, self.join).await.unwrap().unwrap();
        (self.client, self.volume)
    }
}

async fn daemon() -> Daemon {
    let dir = TempDir::new().unwrap();
    let core = Core::create_in_state_dir(dir.path().to_path_buf(), IfInitialized::Fail)
        .await
        .unwrap();
    let listener = UnixListener::bind(lotus_sdk::socket_in(dir.path())).unwrap();
    let (handle, join) = Server::new(core, listener).unwrap().run().await;
    Daemon {
        client: Client::in_state_dir(dir.path()),
        volume: TempDir::new().unwrap(),
        _dir: dir,
        handle,
        join,
    }
}

fn secret(seed: u8) -> SecretKey {
    SecretKey::from_bytes(&[seed; 32])
}

/// An endpoint only on `network`, dialled only by id, that accepts all
/// framings.
async fn endpoint(network: &TestNetwork, secret: SecretKey) -> Endpoint {
    endpoint_accepting(network, secret, Framing::alpns()).await
}

/// An endpoint only on `network`, dialled only by id, that accepts `alpns`.
async fn endpoint_accepting(
    network: &TestNetwork,
    secret: SecretKey,
    alpns: Vec<Vec<u8>>,
) -> Endpoint {
    let transport = network.create_transport(secret.public()).unwrap();
    Endpoint::builder(presets::Minimal)
        .preset(transport)
        .secret_key(secret)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .alpns(alpns)
        .bind()
        .await
        .unwrap()
}

fn scratch() -> VolumeName {
    VolumeName::try_new("scratch").unwrap()
}

fn path(text: &str) -> SubkeyPath {
    text.parse().unwrap()
}

/// A filer that serves `scratch` on `endpoint`.
fn filer(daemon: &Daemon, endpoint: &Endpoint) -> Filer {
    Filer::new(daemon.client.clone(), endpoint.clone())
        .with_volume(scratch(), Backing::open(daemon.volume.path()).unwrap())
}

/// Waits until the listing of `scratch` has a status that `wanted` accepts.
async fn standing(handle: &FilerHandle, wanted: impl Fn(&Standing) -> bool) -> Standing {
    let mut standings = handle.standings();
    let reached = timeout(
        GRACE,
        standings.wait_for(|standings| standings.get(&scratch()).is_some_and(&wanted)),
    )
    .await
    .expect("the volume reaches the standing")
    .unwrap();
    reached[&scratch()].clone()
}

/// The device of a test client: its own endpoint key, unless a test
/// delegates on purpose.
fn device_of(endpoint: &Endpoint) -> DeviceKey {
    DeviceKey::from_secret(endpoint.secret_key().clone())
}

/// Waits until the filer has read the permission of the device `client` on
/// `scratch`.
async fn sees(handle: &FilerHandle, client: EndpointId, wanted: Option<Mode>) {
    let mut view = handle.view();
    timeout(
        GRACE,
        view.wait_for(|view| {
            view.get().is_some_and(|volumes| {
                volumes
                    .get(&scratch())
                    .and_then(|entry| entry.allowed.grant(DeviceId::from_public(client)))
                    .map(|grant| grant.mode)
                    == wanted
            })
        }),
    )
    .await
    .expect("the filer reads the change")
    .unwrap();
}

/// The endpoint id that the ledger names for `scratch`.
async fn listed(daemon: &Daemon) -> Option<EndpointId> {
    daemon
        .client
        .read(ledger::namespace(), path("scratch.endpoint"))
        .await
        .unwrap()
        .value
        .map(|endpoint| EndpointAddr::try_from(&endpoint).unwrap().id)
}

/// Permits the device `client` on `scratch` under `name`, with `mode` in
/// the ledger format.
async fn permit(daemon: &Daemon, name: &str, client: EndpointId, mode: &str) {
    daemon
        .client
        .set(
            ledger::namespace(),
            path(&format!("scratch.{ALLOWED_CLIENTS}.{name}")),
            Value::from_iter([("device", client.to_z32()), ("mode", mode.to_owned())]),
        )
        .await
        .unwrap();
}

/// Lists `scratch` with no clients, under `endpoint` if it is given.
async fn list(daemon: &Daemon, endpoint: Option<EndpointId>) {
    let entry = Value::Map(
        [(ALLOWED_CLIENTS.to_owned(), Value::Map(Default::default()))]
            .into_iter()
            .chain(endpoint.map(|id| {
                (
                    ENDPOINT.to_owned(),
                    Value::try_from(&EndpointAddr::new(id)).unwrap(),
                )
            }))
            .collect(),
    );
    daemon
        .client
        .set(
            ledger::namespace(),
            None,
            Value::from_iter([("scratch", entry)]),
        )
        .await
        .unwrap();
}

/// The protocol reason why the other side closed `conn`.
async fn closed(conn: &Connection) -> Close {
    match timeout(GRACE, conn.closed())
        .await
        .expect("the filer hangs up")
    {
        ConnectionError::ApplicationClosed(close) => {
            Close::from_code(close.error_code.into_inner()).expect("a code of the protocol's")
        }
        other => panic!("expected an application close, got {other:?}"),
    }
}

/// Connects `from` to the filer at `to` and requests `scratch`, as the
/// device of `from`.
async fn connect(from: &Endpoint, to: EndpointId) -> Result<(Connection, Welcome), Close> {
    connect_as(from, &device_of(from), from.id(), to).await
}

/// Connects `from` to the filer at `to` and requests `scratch`, with a
/// delegation from `device` to the endpoint `named`.
async fn connect_as(
    from: &Endpoint,
    device: &DeviceKey,
    named: EndpointId,
    to: EndpointId,
) -> Result<(Connection, Welcome), Close> {
    let conn = timeout(
        GRACE,
        from.connect(EndpointAddr::new(to), filer_proto::ALPN),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let delegation = lotus_auth::delegate(
        device,
        named,
        filer_proto::ALPN,
        lotus_auth::TTL,
        std::time::SystemTime::now(),
    )
    .unwrap();
    write_frame(
        &mut send,
        &Hello {
            volume: scratch(),
            delegation,
        },
    )
    .await
    .unwrap();
    match timeout(GRACE, read_frame::<Welcome, _>(&mut recv))
        .await
        .unwrap()
    {
        Ok(welcome) => Ok((conn, welcome)),
        Err(_) => Err(closed(&conn).await),
    }
}

#[tokio::test]
async fn an_unlisted_volume_is_claimed_and_its_schema_installed() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;

    let handle = filer(&daemon, &endpoint).spawn();
    standing(&handle, |s| *s == Standing::Published).await;

    assert_eq!(listed(&daemon).await, Some(endpoint.id()));
    let schema = daemon
        .client
        .read(
            NamespaceKey::try_new(SCHEMA_KEY).unwrap(),
            path(ledger::NAMESPACE),
        )
        .await
        .unwrap();
    assert_eq!(schema.value, Some(ledger::schema()));

    handle.shutdown().await;
}

#[tokio::test]
async fn a_volume_an_operator_listed_is_claimed_without_losing_its_clients() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    list(&daemon, None).await;
    permit(&daemon, "laptop", secret(2).public(), "rw").await;

    let handle = filer(&daemon, &endpoint).spawn();
    standing(&handle, |s| *s == Standing::Published).await;

    assert_eq!(listed(&daemon).await, Some(endpoint.id()));
    sees(&handle, secret(2).public(), Some(Mode::ReadWrite)).await;

    handle.shutdown().await;
}

#[tokio::test]
async fn another_filers_volume_is_left_alone_and_not_served() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let client = client_endpoint(&network, 2).await;
    let other = secret(9).public();
    list(&daemon, Some(other)).await;
    permit(&daemon, "laptop", client.id(), "rw").await;

    let handle = filer(&daemon, &endpoint).spawn();
    assert_eq!(standing(&handle, |_| true).await, Standing::Other(other));
    assert_eq!(listed(&daemon).await, Some(other));
    assert_eq!(
        connect(&client, endpoint.id()).await.unwrap_err(),
        Close::Unavailable
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn a_takeover_claims_another_filers_volume() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    list(&daemon, Some(secret(9).public())).await;

    let handle = filer(&daemon, &endpoint).with_takeover(true).spawn();
    standing(&handle, |s| *s == Standing::Published).await;

    assert_eq!(listed(&daemon).await, Some(endpoint.id()));

    handle.shutdown().await;
}

async fn client_endpoint(network: &TestNetwork, seed: u8) -> Endpoint {
    endpoint(network, secret(seed)).await
}

#[tokio::test]
async fn a_permitted_client_is_welcomed_at_its_mode_and_others_refused() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let writer = client_endpoint(&network, 2).await;
    let reader = client_endpoint(&network, 3).await;
    let stranger = client_endpoint(&network, 4).await;

    let handle = filer(&daemon, &endpoint).spawn();
    standing(&handle, |s| *s == Standing::Published).await;
    daemon
        .client
        .set(
            ledger::namespace(),
            path(&format!("scratch.{ALLOWED_CLIENTS}")),
            Value::Map(Default::default()),
        )
        .await
        .unwrap();
    permit(&daemon, "writer", writer.id(), "rw").await;
    permit(&daemon, "reader", reader.id(), "ro").await;
    sees(&handle, reader.id(), Some(Mode::ReadOnly)).await;

    let (_conn, welcome) = connect(&writer, endpoint.id()).await.unwrap();
    assert_eq!(welcome.mode, Mode::ReadWrite);
    let (_conn, welcome) = connect(&reader, endpoint.id()).await.unwrap();
    assert_eq!(welcome.mode, Mode::ReadOnly);
    assert_eq!(
        connect(&stranger, endpoint.id()).await.unwrap_err(),
        Close::NotPermitted
    );

    handle.shutdown().await;
}

/// Each process of a device has its own endpoint key and a delegation from
/// the one device key. The processes connect at the same time, and do not
/// take each other's traffic.
#[tokio::test]
async fn two_processes_of_one_device_connect_at_once() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let device = DeviceKey::from_secret(secret(2));
    let first = client_endpoint(&network, 20).await;
    let second = client_endpoint(&network, 21).await;

    list(&daemon, None).await;
    let handle = filer(&daemon, &endpoint).spawn();
    standing(&handle, |s| *s == Standing::Published).await;
    permit(&daemon, "laptop", device.id().public(), "rw").await;
    sees(&handle, device.id().public(), Some(Mode::ReadWrite)).await;

    let one = Session::new(
        first.clone(),
        device.clone(),
        scratch(),
        EndpointAddr::new(endpoint.id()),
    );
    let two = Session::new(
        second.clone(),
        device,
        scratch(),
        EndpointAddr::new(endpoint.id()),
    );
    let (a, b) = tokio::join!(one.connect(), two.connect());
    assert_eq!((a.unwrap(), b.unwrap()), (Mode::ReadWrite, Mode::ReadWrite));

    std::fs::write(daemon.volume.path().join("shared"), b"both see this").unwrap();
    let (a, b) = tokio::join!(one.walk("shared"), two.walk("shared"));
    assert_eq!(a.unwrap().node, b.unwrap().node);

    handle.shutdown().await;
}

/// A delegation names the endpoint that may present it. Another endpoint
/// that presents a copy is refused.
#[tokio::test]
async fn a_delegation_presented_by_another_endpoint_is_refused() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let device = DeviceKey::from_secret(secret(2));
    let owner = client_endpoint(&network, 20).await;
    let thief = client_endpoint(&network, 21).await;

    list(&daemon, None).await;
    let handle = filer(&daemon, &endpoint).spawn();
    standing(&handle, |s| *s == Standing::Published).await;
    permit(&daemon, "laptop", device.id().public(), "rw").await;
    sees(&handle, device.id().public(), Some(Mode::ReadWrite)).await;

    assert_eq!(
        connect_as(&thief, &device, owner.id(), endpoint.id())
            .await
            .unwrap_err(),
        Close::NotPermitted
    );
    let (_conn, welcome) = connect_as(&owner, &device, owner.id(), endpoint.id())
        .await
        .unwrap();
    assert_eq!(welcome.mode, Mode::ReadWrite);

    handle.shutdown().await;
}

/// While lotusd is down, the filer judges by the last state it read: it
/// keeps its clients and admits new ones that the ledger permitted.
#[tokio::test]
async fn a_filer_admits_by_the_last_known_ledger_while_lotusd_is_down() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let client = client_endpoint(&network, 2).await;
    let stranger = client_endpoint(&network, 3).await;

    list(&daemon, None).await;
    let handle = filer(&daemon, &endpoint).spawn();
    standing(&handle, |s| *s == Standing::Published).await;
    permit(&daemon, "laptop", client.id(), "rw").await;
    sees(&handle, client.id(), Some(Mode::ReadWrite)).await;
    let (kept, _) = connect(&client, endpoint.id()).await.unwrap();

    let _stopped = daemon.stop().await;
    let mut view = handle.view();
    timeout(
        GRACE,
        view.wait_for(|view| !view.is_fresh() && view.get().is_some()),
    )
    .await
    .expect("the filer notices the daemon is gone")
    .unwrap();

    let (_conn, welcome) = connect(&client, endpoint.id()).await.unwrap();
    assert_eq!(welcome.mode, Mode::ReadWrite);
    assert_eq!(
        connect(&stranger, endpoint.id()).await.unwrap_err(),
        Close::NotPermitted
    );
    assert!(kept.close_reason().is_none());

    handle.shutdown().await;
}

#[tokio::test]
async fn revoking_one_client_hangs_up_on_it_alone() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let kept = client_endpoint(&network, 2).await;
    let dropped = client_endpoint(&network, 3).await;
    list(&daemon, None).await;
    permit(&daemon, "kept", kept.id(), "rw").await;
    permit(&daemon, "dropped", dropped.id(), "rw").await;

    let handle = filer(&daemon, &endpoint).spawn();
    standing(&handle, |s| *s == Standing::Published).await;
    sees(&handle, dropped.id(), Some(Mode::ReadWrite)).await;
    let (kept_conn, _) = connect(&kept, endpoint.id()).await.unwrap();
    let (dropped_conn, _) = connect(&dropped, endpoint.id()).await.unwrap();

    daemon
        .client
        .delete(
            ledger::namespace(),
            path(&format!("scratch.{ALLOWED_CLIENTS}.dropped")),
        )
        .await
        .unwrap();

    assert_eq!(closed(&dropped_conn).await, Close::Revoked);
    assert_eq!(kept_conn.close_reason(), None);
    assert_eq!(
        connect(&dropped, endpoint.id()).await.unwrap_err(),
        Close::NotPermitted
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn narrowing_a_grant_hangs_up_and_the_client_returns_read_only() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let client = client_endpoint(&network, 2).await;
    list(&daemon, None).await;
    permit(&daemon, "laptop", client.id(), "rw").await;

    let handle = filer(&daemon, &endpoint).spawn();
    standing(&handle, |s| *s == Standing::Published).await;
    sees(&handle, client.id(), Some(Mode::ReadWrite)).await;
    let (conn, _) = connect(&client, endpoint.id()).await.unwrap();

    permit(&daemon, "laptop", client.id(), "ro").await;

    assert_eq!(closed(&conn).await, Close::Revoked);
    let (_conn, welcome) = connect(&client, endpoint.id()).await.unwrap();
    assert_eq!(welcome.mode, Mode::ReadOnly);

    handle.shutdown().await;
}

#[tokio::test]
async fn shutting_down_hangs_up_on_clients() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let client = client_endpoint(&network, 2).await;
    list(&daemon, None).await;
    permit(&daemon, "laptop", client.id(), "rw").await;

    let handle = filer(&daemon, &endpoint).spawn();
    standing(&handle, |s| *s == Standing::Published).await;
    sees(&handle, client.id(), Some(Mode::ReadWrite)).await;
    let (conn, _) = connect(&client, endpoint.id()).await.unwrap();

    timeout(GRACE, handle.shutdown()).await.unwrap();

    assert_eq!(closed(&conn).await, Close::ShuttingDown);
}

/// Sends one operation on its own stream and reads the reply.
async fn op(conn: &Connection, request: Request) -> Reply {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, &request).await.unwrap();
    timeout(GRACE, read_frame(&mut recv))
        .await
        .unwrap()
        .unwrap()
}

fn name(text: &str) -> Name {
    Name::try_new(text).unwrap()
}

/// A filer that serves `scratch` to `writer` read-write and to `reader` read-only.
async fn shared(
    daemon: &Daemon,
    endpoint: &Endpoint,
    writer: EndpointId,
    reader: EndpointId,
) -> FilerHandle {
    list(daemon, None).await;
    permit(daemon, "writer", writer, "rw").await;
    permit(daemon, "reader", reader, "ro").await;
    let handle = filer(daemon, endpoint).spawn();
    standing(&handle, |s| *s == Standing::Published).await;
    sees(&handle, reader, Some(Mode::ReadOnly)).await;
    handle
}

#[tokio::test]
async fn what_one_client_writes_another_reads() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let writer = client_endpoint(&network, 2).await;
    let reader = client_endpoint(&network, 3).await;
    let handle = shared(&daemon, &endpoint, writer.id(), reader.id()).await;
    let (writing, _) = connect(&writer, endpoint.id()).await.unwrap();
    let (reading, _) = connect(&reader, endpoint.id()).await.unwrap();

    let Reply::Attr(created) = op(
        &writing,
        Request::Create(Create {
            parent: NodeId::ROOT,
            name: name("notes"),
            mode: 0o644,
            exclusive: true,
        }),
    )
    .await
    else {
        panic!("expected the created file");
    };
    let written = op(
        &writing,
        Request::Write(Write {
            node: created.node,
            offset: 0,
            data: b"over iroh".to_vec().into(),
        }),
    )
    .await;
    assert!(matches!(written, Reply::Done(_)), "{written:?}");

    let Reply::Attr(found) = op(
        &reading,
        Request::Lookup(Lookup {
            parent: NodeId::ROOT,
            name: name("notes"),
        }),
    )
    .await
    else {
        panic!("expected the file to be found");
    };
    assert_eq!((found.node, found.size), (created.node, 9));
    assert_eq!(
        op(
            &reading,
            Request::Read(Read {
                node: found.node,
                offset: 5,
                len: 100,
            }),
        )
        .await,
        Reply::Data(b"iroh".to_vec().into())
    );
    assert_eq!(
        std::fs::read(daemon.volume.path().join("notes")).unwrap(),
        b"over iroh"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn a_read_only_client_changes_nothing() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let writer = client_endpoint(&network, 2).await;
    let reader = client_endpoint(&network, 3).await;
    let handle = shared(&daemon, &endpoint, writer.id(), reader.id()).await;
    std::fs::write(daemon.volume.path().join("notes"), b"as it was").unwrap();
    let (reading, _) = connect(&reader, endpoint.id()).await.unwrap();

    let Reply::Attr(found) = op(
        &reading,
        Request::Lookup(Lookup {
            parent: NodeId::ROOT,
            name: name("notes"),
        }),
    )
    .await
    else {
        panic!("expected the file to be found");
    };
    assert_eq!(
        op(
            &reading,
            Request::Write(Write {
                node: found.node,
                offset: 0,
                data: b"scribble".to_vec().into(),
            }),
        )
        .await,
        Reply::Error(Errno::ReadOnly)
    );
    assert_eq!(
        op(
            &reading,
            Request::Create(Create {
                parent: NodeId::ROOT,
                name: name("planted"),
                mode: 0o644,
                exclusive: false,
            }),
        )
        .await,
        Reply::Error(Errno::ReadOnly)
    );

    assert_eq!(
        std::fs::read(daemon.volume.path().join("notes")).unwrap(),
        b"as it was"
    );
    assert!(!daemon.volume.path().join("planted").exists());

    handle.shutdown().await;
}

#[tokio::test]
async fn operations_run_side_by_side_on_one_connection() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let writer = client_endpoint(&network, 2).await;
    let reader = client_endpoint(&network, 3).await;
    let handle = shared(&daemon, &endpoint, writer.id(), reader.id()).await;
    let (conn, _) = connect(&writer, endpoint.id()).await.unwrap();

    let created = (0..32).map(|i| {
        let conn = conn.clone();
        tokio::spawn(async move {
            op(
                &conn,
                Request::Create(Create {
                    parent: NodeId::ROOT,
                    name: name(&format!("file-{i}")),
                    mode: 0o644,
                    exclusive: true,
                }),
            )
            .await
        })
    });
    for reply in created.collect::<Vec<_>>() {
        assert!(matches!(reply.await.unwrap(), Reply::Attr(_)));
    }
    assert_eq!(std::fs::read_dir(daemon.volume.path()).unwrap().count(), 32);

    handle.shutdown().await;
}

/// A session from `from` for `scratch` on the filer at `to`, as the device
/// of `from`.
fn session(from: &Endpoint, to: EndpointId) -> Session {
    Session::new(
        from.clone(),
        device_of(from),
        scratch(),
        EndpointAddr::new(to),
    )
}

#[tokio::test]
async fn a_session_walks_lists_and_reads() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let writer = client_endpoint(&network, 2).await;
    let reader = client_endpoint(&network, 3).await;
    let handle = shared(&daemon, &endpoint, writer.id(), reader.id()).await;
    std::fs::create_dir(daemon.volume.path().join("docs")).unwrap();
    std::fs::write(daemon.volume.path().join("docs/b"), b"second").unwrap();
    std::fs::write(daemon.volume.path().join("docs/a"), b"first").unwrap();
    let session = session(&reader, endpoint.id());

    assert_eq!(session.connect().await.unwrap(), Mode::ReadOnly);
    let docs = session.walk("/docs/").await.unwrap();
    let listed = session.list(docs.node).await.unwrap();
    assert_eq!(
        listed.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        ["a", "b"]
    );
    let file = session.walk("docs/b").await.unwrap();
    let data = session
        .data(Request::Read(Read {
            node: file.node,
            offset: 0,
            len: 100,
        }))
        .await
        .unwrap();
    assert_eq!(data.as_slice(), b"second");
    assert_eq!(
        session.walk("docs/missing").await.unwrap_err().errno(),
        Some(Errno::NotFound)
    );
    assert_eq!(
        session.walk("docs/../..").await.unwrap_err().errno(),
        Some(Errno::Invalid)
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn a_session_refused_says_why() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let writer = client_endpoint(&network, 2).await;
    let reader = client_endpoint(&network, 3).await;
    let stranger = client_endpoint(&network, 4).await;
    let handle = shared(&daemon, &endpoint, writer.id(), reader.id()).await;

    let refused = session(&stranger, endpoint.id()).connect().await;
    assert!(
        matches!(
            refused,
            Err(filer_client::Error::Refused(Close::NotPermitted))
        ),
        "{refused:?}"
    );

    handle.shutdown().await;
}

fn offer(name_: &str, contents: &[u8]) -> Offer {
    Offer {
        parent: NodeId::ROOT,
        name: name(name_),
        size: contents.len() as u64,
        digest: Digest::of(contents),
    }
}

fn put_of(name_: &str, contents: &[u8]) -> Put {
    Put {
        parent: NodeId::ROOT,
        name: name(name_),
        size: contents.len() as u64,
        mode: 0o640,
        mtime: Time {
            secs: 1_000_000,
            nanos: 7,
        },
    }
}

/// The partial files that remain in the root of the volume.
fn partials(daemon: &Daemon) -> Vec<String> {
    std::fs::read_dir(daemon.volume.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(filerd::PARTIAL_SUFFIX))
        .collect()
}

#[tokio::test]
async fn a_session_puts_only_what_the_filer_lacks() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let writer = client_endpoint(&network, 2).await;
    let reader = client_endpoint(&network, 3).await;
    let handle = shared(&daemon, &endpoint, writer.id(), reader.id()).await;
    let at = |name: &str| daemon.volume.path().join(name);
    std::fs::write(at("same"), b"unchanged").unwrap();
    std::fs::write(at("longer"), b"was longer than now").unwrap();
    std::fs::write(at("edited"), b"old text").unwrap();
    std::fs::create_dir(at("dir")).unwrap();
    let session = session(&writer, endpoint.id());
    assert_eq!(session.welcome().await.unwrap().revision(), REVISION);

    let verdicts = session
        .offers(vec![
            offer("same", b"unchanged"),
            offer("longer", b"short"),
            offer("edited", b"new text"),
            offer("missing", b"fresh"),
            offer("dir", b"x"),
        ])
        .await
        .unwrap();
    assert!(
        matches!(&verdicts[0], Verdict::Same(attr) if attr.size == 9),
        "{verdicts:?}"
    );
    assert!(
        matches!(&verdicts[1], Verdict::Differs(d) if d.digest.is_none()),
        "a size that differs is not hashed: {verdicts:?}"
    );
    assert!(
        matches!(&verdicts[2], Verdict::Differs(d) if d.digest == Some(Digest::of(b"old text"))),
        "{verdicts:?}"
    );
    assert!(matches!(verdicts[3], Verdict::Missing(_)), "{verdicts:?}");
    assert_eq!(verdicts[4], Verdict::Refused(Errno::IsDir));

    for (name, contents) in [("edited", &b"new text"[..]), ("missing", b"fresh")] {
        let put = put_of(name, contents);
        let attr = session
            .put(put.clone(), async || Ok(contents))
            .await
            .unwrap();
        assert_eq!(
            (attr.size, attr.mode, attr.mtime),
            (contents.len() as u64, 0o640, put.mtime)
        );
        assert_eq!(std::fs::read(at(name)).unwrap(), contents);
    }
    let verdicts = session
        .offers(vec![
            offer("edited", b"new text"),
            offer("missing", b"fresh"),
        ])
        .await
        .unwrap();
    assert!(
        verdicts.iter().all(|v| matches!(v, Verdict::Same(_))),
        "{verdicts:?}"
    );
    assert_eq!(partials(&daemon), Vec::<String>::new());

    handle.shutdown().await;
}

/// `len` bytes, larger than a request or a block: text that compresses, then
/// random bytes that do not compress.
fn mixed(len: usize) -> Vec<u8> {
    let text = b"the quick brown fox jumps over the lazy dog\n"
        .iter()
        .copied()
        .cycle()
        .take(len / 2);
    let mut noise = vec![0; len - len / 2];
    blake3::Hasher::new().finalize_xof().fill(&mut noise);
    text.chain(noise).collect()
}

/// All of the file `node`, read one request at a time.
async fn read_whole(session: &Session, node: NodeId) -> Vec<u8> {
    let mut contents = Vec::new();
    loop {
        let data = session
            .data(Request::Read(Read {
                node,
                offset: contents.len() as u64,
                len: MAX_IO_LEN,
            }))
            .await
            .unwrap();
        if data.is_empty() {
            return contents;
        }
        contents.extend_from_slice(&data);
    }
}

#[tokio::test]
async fn a_session_speaks_lz4_to_a_filer_that_does() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let writer = client_endpoint(&network, 2).await;
    let reader = client_endpoint(&network, 3).await;
    let handle = shared(&daemon, &endpoint, writer.id(), reader.id()).await;
    let at = daemon.volume.path().join("big");
    let session = session(&writer, endpoint.id());
    let contents = mixed(3 * MAX_IO_LEN as usize);

    assert_eq!(session.framing().await.unwrap(), Framing::Lz4);
    let put = put_of("big", &contents);
    let attr = session.put(put, async || Ok(&contents[..])).await.unwrap();
    assert_eq!(std::fs::read(&at).unwrap(), contents);
    assert_eq!(read_whole(&session, attr.node).await, contents);

    let reversed: Vec<u8> = contents.iter().rev().copied().collect();
    session.write_all(attr.node, &reversed[..]).await.unwrap();
    assert_eq!(std::fs::read(&at).unwrap(), reversed);

    handle.shutdown().await;
}

#[tokio::test]
async fn a_session_speaks_plain_to_a_filer_that_predates_lz4() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint_accepting(&network, secret(1), vec![filer_proto::ALPN.to_vec()]).await;
    let writer = client_endpoint(&network, 2).await;
    let reader = client_endpoint(&network, 3).await;
    let handle = shared(&daemon, &endpoint, writer.id(), reader.id()).await;
    let session = session(&writer, endpoint.id());
    let contents = mixed(3 * MAX_IO_LEN as usize);

    assert_eq!(session.framing().await.unwrap(), Framing::Plain);
    let attr = session
        .put(put_of("big", &contents), async || Ok(&contents[..]))
        .await
        .unwrap();
    assert_eq!(read_whole(&session, attr.node).await, contents);

    handle.shutdown().await;
}

/// The bytes that a put sends, then `sealed` as their digest.
async fn raw_put(conn: &Connection, put: &Put, contents: &[u8], sealed: Digest) -> Reply {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, &Request::Put(put.clone()))
        .await
        .unwrap();
    send.write_all(contents).await.unwrap();
    write_frame(&mut send, &Sealed { digest: sealed })
        .await
        .unwrap();
    send.finish().unwrap();
    timeout(GRACE, read_frame(&mut recv))
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn a_put_whose_bytes_do_not_match_its_digest_leaves_what_was_there() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let writer = client_endpoint(&network, 2).await;
    let reader = client_endpoint(&network, 3).await;
    let handle = shared(&daemon, &endpoint, writer.id(), reader.id()).await;
    std::fs::write(daemon.volume.path().join("notes"), b"as it was").unwrap();
    let (conn, _) = connect(&writer, endpoint.id()).await.unwrap();

    let put = put_of("notes", b"tampered");
    let reply = raw_put(&conn, &put, b"tampered", Digest::of(b"something else")).await;

    assert_eq!(reply, Reply::Error(Errno::Invalid));
    assert_eq!(
        std::fs::read(daemon.volume.path().join("notes")).unwrap(),
        b"as it was"
    );
    assert_eq!(partials(&daemon), Vec::<String>::new());

    handle.shutdown().await;
}

#[tokio::test]
async fn a_put_cut_off_leaves_what_was_there() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let writer = client_endpoint(&network, 2).await;
    let reader = client_endpoint(&network, 3).await;
    let handle = shared(&daemon, &endpoint, writer.id(), reader.id()).await;
    std::fs::write(daemon.volume.path().join("notes"), b"as it was").unwrap();
    let (conn, _) = connect(&writer, endpoint.id()).await.unwrap();

    let (mut send, _recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, &Request::Put(put_of("notes", &[0; 1000])))
        .await
        .unwrap();
    send.write_all(&[0; 10]).await.unwrap();
    // The filer makes the partial file before the bytes arrive. Wait for it.
    timeout(GRACE, async {
        while partials(&daemon).is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    send.reset(0u32.into()).unwrap();

    timeout(GRACE, async {
        while !partials(&daemon).is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        std::fs::read(daemon.volume.path().join("notes")).unwrap(),
        b"as it was"
    );

    handle.shutdown().await;
}

/// The filer refuses the put immediately, and does not read the bytes. The
/// bytes are more than the window of a stream. Thus if the filer did not
/// tell the client, the client would stop.
#[tokio::test]
async fn a_read_only_client_cannot_put() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let writer = client_endpoint(&network, 2).await;
    let reader = client_endpoint(&network, 3).await;
    let handle = shared(&daemon, &endpoint, writer.id(), reader.id()).await;
    let session = session(&reader, endpoint.id());
    let big = vec![7u8; 8 << 20];

    let refused = timeout(
        GRACE,
        session.put(put_of("planted", &big), async || Ok(big.as_slice())),
    )
    .await
    .unwrap();

    assert!(
        matches!(
            refused,
            Err(filer_client::CopyError::Filer(ref e)) if e.errno() == Some(Errno::ReadOnly)
        ),
        "{refused:?}"
    );
    assert!(!daemon.volume.path().join("planted").exists());
    let verdicts = session.offers(vec![offer("planted", b"x")]).await.unwrap();
    assert!(
        matches!(verdicts[0], Verdict::Missing(_)),
        "offers change nothing, so a reader may make them"
    );

    handle.shutdown().await;
}

/// The filer keeps no state per connection. Thus when the filer restarts, the
/// session only has to dial again.
#[tokio::test]
async fn a_session_carries_on_across_a_filer_restart() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let endpoint = endpoint(&network, secret(1)).await;
    let writer = client_endpoint(&network, 2).await;
    let reader = client_endpoint(&network, 3).await;
    let handle = shared(&daemon, &endpoint, writer.id(), reader.id()).await;
    std::fs::write(daemon.volume.path().join("notes"), b"still here").unwrap();
    let session = session(&reader, endpoint.id());
    let before = session.walk("notes").await.unwrap();

    handle.shutdown().await;
    let handle = filer(&daemon, &endpoint).spawn();
    standing(&handle, |s| *s == Standing::Published).await;
    sees(&handle, reader.id(), Some(Mode::ReadOnly)).await;

    let after = timeout(GRACE, session.walk("notes"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.node, before.node);

    handle.shutdown().await;
}

/// Waits until `reached` is true, for a maximum of [`GRACE`].
async fn eventually(what: &str, reached: impl Fn() -> bool) {
    timeout(GRACE, async {
        while !reached() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

/// A filer that holds a copy of `scratch` in `dir`, as the replica `attic`.
fn replica(daemon: &Daemon, endpoint: &Endpoint, dir: &TempDir) -> Filer {
    Filer::new(daemon.client.clone(), endpoint.clone()).with_replica(
        scratch(),
        Backing::open(dir.path()).unwrap(),
        "attic".parse().unwrap(),
    )
}

#[tokio::test]
async fn a_filer_copies_its_volume_to_a_replica() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let primary = endpoint(&network, secret(1)).await;
    let serving = filer(&daemon, &primary)
        .with_mirror_interval(Duration::from_millis(100))
        .spawn();
    standing(&serving, |s| *s == Standing::Published).await;

    // What the replica holds before the first copy is not in the volume.
    let copy = TempDir::new().unwrap();
    std::fs::write(copy.path().join("stray"), b"stray").unwrap();
    let attic = endpoint(&network, secret(5)).await;
    let copying = replica(&daemon, &attic, &copy).spawn();
    standing(&copying, |s| *s == Standing::Replica).await;

    let volume = daemon.volume.path();
    std::fs::create_dir(volume.join("docs")).unwrap();
    std::fs::write(volume.join("docs/a"), b"first").unwrap();
    std::fs::write(volume.join("b"), b"second").unwrap();
    std::os::unix::fs::symlink("docs/a", volume.join("link")).unwrap();
    // A put that is not complete is not part of the volume.
    std::fs::write(volume.join(".x.lotusfs-part"), b"half").unwrap();

    let held = |path: &str| std::fs::read(copy.path().join(path)).ok();
    eventually("the replica gets the files", || {
        held("docs/a").as_deref() == Some(b"first") && held("b").as_deref() == Some(b"second")
    })
    .await;
    eventually("the replica gets the symlink", || {
        std::fs::read_link(copy.path().join("link")).is_ok_and(|to| to.as_os_str() == "docs/a")
    })
    .await;
    assert_eq!(held("stray"), None);
    assert_eq!(held(".x.lotusfs-part"), None);

    // A change and a removal in the volume reach the replica.
    std::fs::write(volume.join("b"), b"second, changed").unwrap();
    std::fs::remove_dir_all(volume.join("docs")).unwrap();
    eventually("the replica follows the volume", || {
        held("b").as_deref() == Some(b"second, changed") && !copy.path().join("docs").exists()
    })
    .await;

    copying.shutdown().await;
    serving.shutdown().await;
}

#[tokio::test]
async fn a_replica_serves_the_clients_of_the_volume_read_only() {
    let daemon = daemon().await;
    let network = TestNetwork::new();
    let primary = endpoint(&network, secret(1)).await;
    let serving = filer(&daemon, &primary).spawn();
    standing(&serving, |s| *s == Standing::Published).await;

    let copy = TempDir::new().unwrap();
    let attic = endpoint(&network, secret(5)).await;
    let copying = replica(&daemon, &attic, &copy).spawn();
    standing(&copying, |s| *s == Standing::Replica).await;

    let writer = client_endpoint(&network, 2).await;
    let stranger = client_endpoint(&network, 3).await;
    daemon
        .client
        .set(
            ledger::namespace(),
            path(&format!("scratch.{ALLOWED_CLIENTS}")),
            Value::Map(Default::default()),
        )
        .await
        .unwrap();
    permit(&daemon, "laptop", writer.id(), "rw").await;
    sees(&copying, writer.id(), Some(Mode::ReadWrite)).await;
    sees(&serving, writer.id(), Some(Mode::ReadWrite)).await;

    let (_on_primary, welcome) = connect(&writer, primary.id()).await.unwrap();
    assert_eq!(welcome.mode, Mode::ReadWrite);
    let (on_replica, welcome) = connect(&writer, attic.id()).await.unwrap();
    assert_eq!(welcome.mode, Mode::ReadOnly);
    let refused = op(
        &on_replica,
        Request::Create(Create {
            parent: NodeId::ROOT,
            name: Name::try_new("mine").unwrap(),
            mode: 0o644,
            exclusive: false,
        }),
    )
    .await;
    assert_eq!(refused, Reply::Error(Errno::ReadOnly));
    assert_eq!(
        connect(&stranger, attic.id()).await.unwrap_err(),
        Close::NotPermitted
    );

    copying.shutdown().await;
    serving.shutdown().await;
}
