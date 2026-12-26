//! Runs relayd against a real lotusd, on loopback over plain HTTP, with
//! iroh endpoints as its clients.

use std::{net::SocketAddr, time::Duration};

use iroh::{Endpoint, EndpointAddr, RelayMode, RelayUrl, SecretKey, Watcher, endpoint::presets};
use lotus_auth::DeviceKey;
use lotus_sdk::{Client, Value};
use lotusd::{Core, IfInitialized, Server, ServerHandle};
use relay_ledger::{ALLOWED_CLIENTS, DEVICE, ENDPOINT};
use relayd::{Relayd, RelaydHandle};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixListener},
    task::JoinHandle,
    time::timeout,
};
use wire::{Subkey, SubkeyPath, msg::NamespaceKey};

const GRACE: Duration = Duration::from_secs(20);

const ALPN: &[u8] = b"relayd-test/1";

struct Daemon {
    client: Client,
    _dir: TempDir,
    handle: ServerHandle,
    join: JoinHandle<()>,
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
        _dir: dir,
        handle,
        join,
    }
}

impl Daemon {
    async fn stop(self) {
        self.handle.shutdown().await.unwrap();
        timeout(GRACE, self.join).await.unwrap().unwrap();
    }

    async fn set(&self, namespace: &str, path: &[&str], value: Value) {
        let path = SubkeyPath::try_new(
            path.iter()
                .map(|key| Subkey::Key((*key).to_owned()))
                .collect(),
        )
        .ok();
        self.client
            .set(NamespaceKey::try_new(namespace).unwrap(), path, value)
            .await
            .unwrap();
    }

    async fn delete(&self, namespace: &str, path: &[&str]) {
        let path = SubkeyPath::try_new(
            path.iter()
                .map(|key| Subkey::Key((*key).to_owned()))
                .collect(),
        )
        .unwrap();
        self.client
            .delete(NamespaceKey::try_new(namespace).unwrap(), path)
            .await
            .unwrap();
    }
}

struct Relay {
    handle: RelaydHandle,
    url: RelayUrl,
}

async fn relay(daemon: &Daemon) -> Relay {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url: RelayUrl = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let handle = Relayd::new(
        daemon.client.clone(),
        "r1".parse().unwrap(),
        url.clone(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .with_http_listener(listener)
    .with_status("127.0.0.1:0".parse().unwrap())
    .spawn()
    .await
    .unwrap();
    let mut view = handle.view();
    timeout(GRACE, view.wait_for(|view| view.is_fresh()))
        .await
        .expect("relayd reads the ledger")
        .unwrap();
    // relayd writes the whole namespace while it is missing: a test that
    // writes beside it waits for that write.
    timeout(GRACE, async {
        while relay_ledger::servers(
            daemon
                .client
                .read(relay_ledger::namespace(), None)
                .await
                .unwrap()
                .value
                .as_ref(),
        )
        .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("relayd lists itself");
    Relay { handle, url }
}

impl Relay {
    /// Waits until relayd's view satisfies `admits`.
    async fn sees(&self, admits: impl Fn(&relay_ledger::Admitted) -> bool) {
        let mut view = self.handle.view();
        timeout(GRACE, view.wait_for(|view| view.get().is_some_and(&admits)))
            .await
            .expect("relayd sees the change")
            .unwrap();
    }

    /// The JSON of `/status`.
    async fn status(&self) -> serde_json::Value {
        let addr: SocketAddr = self.handle.status_addr().unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /status HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        serde_json::from_str(body).unwrap()
    }
}

/// An endpoint on loopback whose only relay is `url`, with `token` if given.
async fn endpoint(secret: SecretKey, url: &RelayUrl, token: Option<String>) -> Endpoint {
    let config = iroh::RelayConfig::new(url.clone(), None);
    let config = match token {
        Some(token) => config.with_auth_token(token),
        None => config,
    };
    Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .relay_mode(RelayMode::Custom(std::iter::once(config).collect()))
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .unwrap()
}

/// Waits until `endpoint` is connected to its relay.
async fn online(endpoint: &Endpoint) {
    timeout(GRACE, endpoint.online())
        .await
        .expect("the relay admits the endpoint");
}

/// Waits until the relay denies `endpoint`, and returns its reason.
async fn denied(endpoint: &Endpoint) -> String {
    let mut status = endpoint.home_relay_status();
    timeout(GRACE, async {
        loop {
            if let Some(reason) = status
                .get()
                .iter()
                .find_map(|status| status.auth_denied_reason().map(str::to_owned))
            {
                return reason;
            }
            status.updated().await.unwrap();
        }
    })
    .await
    .expect("the relay denies the endpoint")
}

fn addr_value(id: iroh::EndpointId) -> Value {
    Value::try_from(&EndpointAddr::new(id)).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn relayd_lists_itself_in_the_ledger() {
    let daemon = daemon().await;
    let relay = relay(&daemon).await;

    let listed = timeout(GRACE, async {
        loop {
            let relays = daemon
                .client
                .read(relay_ledger::namespace(), None)
                .await
                .unwrap()
                .value;
            let servers = relay_ledger::servers(relays.as_ref());
            if let Some(server) = servers.get("r1") {
                return server.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("relayd lists itself");
    assert_eq!(listed.url, relay.url);

    relay.handle.shutdown().await;
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listed_server_is_admitted_and_a_stranger_is_not() {
    let daemon = daemon().await;
    let relay = relay(&daemon).await;
    let server_key = SecretKey::generate();
    let server_id = server_key.public();
    daemon
        .set(
            "repos",
            &[],
            Value::from_iter([(
                "tool",
                Value::from_iter([(ENDPOINT, addr_value(server_id))]),
            )]),
        )
        .await;
    relay
        .sees(|admitted| {
            admitted
                .label(server_id, relay_ledger::Admission::Server)
                .is_some()
        })
        .await;

    let server = endpoint(server_key, &relay.url, None).await;
    online(&server).await;

    let stranger = endpoint(SecretKey::generate(), &relay.url, None).await;
    let reason = denied(&stranger).await;
    assert!(reason.contains("no token"), "{reason}");

    let status = relay.status().await;
    let clients = status["clients"].as_array().unwrap();
    assert!(
        clients
            .iter()
            .any(|client| client["admitted_by"] == "repos.tool"),
        "{status}"
    );

    server.close().await;
    stranger.close().await;
    relay.handle.shutdown().await;
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_reaches_a_server_through_the_relay_with_a_token() {
    let daemon = daemon().await;
    let relay = relay(&daemon).await;
    let server_key = SecretKey::generate();
    let server_id = server_key.public();
    let laptop = DeviceKey::from_secret(SecretKey::generate());
    daemon
        .set(
            "repos",
            &[],
            Value::from_iter([(
                "tool",
                Value::from_iter([(ENDPOINT, addr_value(server_id))]),
            )]),
        )
        .await;
    daemon
        .set(
            relay_ledger::NAMESPACE,
            &[ALLOWED_CLIENTS],
            Value::from_iter([(
                "laptop",
                Value::from_iter([(DEVICE, Value::from(laptop.id().to_string()))]),
            )]),
        )
        .await;
    relay
        .sees(|admitted| {
            admitted
                .label(server_id, relay_ledger::Admission::Server)
                .is_some()
                && admitted
                    .label(server_id, relay_ledger::Admission::Device(laptop.id()))
                    .is_some()
        })
        .await;

    let server = endpoint(server_key, &relay.url, None).await;
    online(&server).await;
    let accepting = {
        let server = server.clone();
        tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let got = recv.read_to_end(64).await.unwrap();
            send.write_all(&got).await.unwrap();
            send.finish().unwrap();
            conn.closed().await;
        })
    };

    let client_key = SecretKey::generate();
    let token =
        relay_ledger::token(&laptop, client_key.public(), std::time::SystemTime::now()).unwrap();
    let client = endpoint(client_key, &relay.url, Some(token)).await;
    online(&client).await;
    // Only the relay knows where the server is.
    let conn = timeout(
        GRACE,
        client.connect(
            EndpointAddr::new(server_id).with_relay_url(relay.url.clone()),
            ALPN,
        ),
    )
    .await
    .expect("the connection goes through")
    .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"ping").await.unwrap();
    send.finish().unwrap();
    assert_eq!(recv.read_to_end(64).await.unwrap(), b"ping");
    conn.close(0u32.into(), b"done");
    accepting.await.unwrap();

    client.close().await;
    server.close().await;
    relay.handle.shutdown().await;
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_removed_from_the_ledger_is_disconnected() {
    let daemon = daemon().await;
    let relay = relay(&daemon).await;
    let laptop = DeviceKey::from_secret(SecretKey::generate());
    daemon
        .set(
            relay_ledger::NAMESPACE,
            &[ALLOWED_CLIENTS],
            Value::from_iter([(
                "laptop",
                Value::from_iter([(DEVICE, Value::from(laptop.id().to_string()))]),
            )]),
        )
        .await;
    let key = SecretKey::generate();
    let id = key.public();
    relay
        .sees(|admitted| {
            admitted
                .label(id, relay_ledger::Admission::Device(laptop.id()))
                .is_some()
        })
        .await;
    let token = relay_ledger::token(&laptop, id, std::time::SystemTime::now()).unwrap();
    let client = endpoint(key, &relay.url, Some(token)).await;
    online(&client).await;

    daemon
        .delete(relay_ledger::NAMESPACE, &[ALLOWED_CLIENTS, "laptop"])
        .await;
    // Once disconnected, the client dials again and is refused.
    let reason = denied(&client).await;
    assert!(reason.contains("not allowed"), "{reason}");

    client.close().await;
    relay.handle.shutdown().await;
    daemon.stop().await;
}

#[test]
fn the_admitted_namespaces_are_those_of_the_services() {
    use service_ledger::Service;
    assert_eq!(
        relay_ledger::SERVICES,
        [
            filer_ledger::Filers::NAMESPACE,
            git_proto::Repos::NAMESPACE,
            "libraries"
        ]
    );
}

/// An endpoint on loopback that starts with no relays, as `--relay ledger`
/// binds it.
async fn ledger_endpoint(secret: SecretKey) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .relay_mode(service_runtime::Relay::Ledger.mode())
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_with_relay_ledger_finds_the_relay_and_presents_a_token() {
    let daemon = daemon().await;
    let relay = relay(&daemon).await;
    let laptop = DeviceKey::from_secret(SecretKey::generate());
    daemon
        .set(
            "filers",
            &[],
            Value::from_iter([(
                "scratch",
                Value::from_iter([(
                    ALLOWED_CLIENTS,
                    Value::from_iter([(
                        "laptop",
                        service_ledger::client(laptop.id(), lotus_auth::Mode::ReadOnly),
                    )]),
                )]),
            )]),
        )
        .await;
    let key = SecretKey::generate();
    let id = key.public();
    relay
        .sees(|admitted| {
            admitted
                .label(id, relay_ledger::Admission::Device(laptop.id()))
                .is_some()
        })
        .await;
    // relayd lists itself; the client reads that listing.
    timeout(GRACE, async {
        while relay_ledger::servers(
            daemon
                .client
                .read(relay_ledger::namespace(), None)
                .await
                .unwrap()
                .value
                .as_ref(),
        )
        .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();

    let client = ledger_endpoint(key).await;
    let cancel = tokio_util::sync::CancellationToken::new();
    let following = service_runtime::relays::start(
        &service_runtime::Relay::Ledger,
        &daemon.client,
        &client,
        Some(laptop),
        &cancel,
    )
    .await
    .unwrap();
    online(&client).await;

    cancel.cancel();
    following.await.unwrap();
    client.close().await;
    relay.handle.shutdown().await;
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_relay_ledger_uses_the_relay_by_its_listing() {
    let dir = TempDir::new().unwrap();
    let core = Core::create_in_state_dir(dir.path().to_path_buf(), IfInitialized::Fail)
        .await
        .unwrap();
    let secret = core.iroh_secret().clone();
    let listener = UnixListener::bind(lotus_sdk::socket_in(dir.path())).unwrap();
    let node = ledger_endpoint(secret).await;
    let (handle, join) = Server::new(core, listener)
        .unwrap()
        .with_endpoint(node.clone())
        .with_ledger_relays()
        .run()
        .await;
    let daemon = Daemon {
        client: Client::in_state_dir(dir.path()),
        _dir: dir,
        handle,
        join,
    };
    let relay = relay(&daemon).await;

    // The node is in `_lotus_nodes`; relayd lists itself in `relays`, and
    // the node follows that listing.
    online(&node).await;

    relay.handle.shutdown().await;
    daemon.stop().await;
    node.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_vouches_at_the_relay_of_the_server_it_dials() {
    let daemon = daemon().await;
    let relay = relay(&daemon).await;
    let server_key = SecretKey::generate();
    let server_id = server_key.public();
    let laptop = DeviceKey::from_secret(SecretKey::generate());
    daemon
        .set(
            "filers",
            &[],
            Value::from_iter([(
                "scratch",
                Value::from_iter([
                    (ENDPOINT, addr_value(server_id)),
                    (
                        ALLOWED_CLIENTS,
                        Value::from_iter([(
                            "laptop",
                            service_ledger::client(laptop.id(), lotus_auth::Mode::ReadOnly),
                        )]),
                    ),
                ]),
            )]),
        )
        .await;
    relay
        .sees(|admitted| {
            admitted
                .label(server_id, relay_ledger::Admission::Server)
                .is_some()
                && admitted
                    .label(server_id, relay_ledger::Admission::Device(laptop.id()))
                    .is_some()
        })
        .await;

    let server = endpoint(server_key, &relay.url, None).await;
    online(&server).await;
    let accepting = {
        let server = server.clone();
        tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let got = recv.read_to_end(64).await.unwrap();
            send.write_all(&got).await.unwrap();
            send.finish().unwrap();
            conn.closed().await;
        })
    };

    // The client has no relays of its own and does not read the ledger:
    // only the address of the server names the relay.
    let client = ledger_endpoint(SecretKey::generate()).await;
    let addr = EndpointAddr::new(server_id).with_relay_url(relay.url.clone());
    relay_ledger::vouch(&client, &laptop, &addr).await;
    let conn = timeout(GRACE, client.connect(addr, ALPN))
        .await
        .expect("the connection goes through")
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"ping").await.unwrap();
    send.finish().unwrap();
    assert_eq!(recv.read_to_end(64).await.unwrap(), b"ping");
    conn.close(0u32.into(), b"done");
    accepting.await.unwrap();

    client.close().await;
    server.close().await;
    relay.handle.shutdown().await;
    daemon.stop().await;
}
