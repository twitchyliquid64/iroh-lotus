//! Tests of the pages against a real daemon over a real control socket. They
//! cover navigation down a namespace, and every write that the forms make.

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
};
use lotus_sdk::{Client, NamespaceKey, SubkeyPath, Value};
use lotusd::{Core, IfInitialized, Server, ServerHandle};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use tempfile::TempDir;
use tokio::{net::UnixListener, task::JoinHandle};
use tower::ServiceExt;

/// A daemon on a fresh state dir, the router over it, and a separate client
/// to check the changes that the pages made.
struct Node {
    // Kept so that the socket exists until the test ends.
    _dir: TempDir,
    client: Client,
    router: Router,
    // Both kept so that the mainloop runs until the test ends. The server
    // stops when its last handle is dropped.
    _handle: ServerHandle,
    _join: JoinHandle<()>,
}

async fn node() -> Node {
    let dir = TempDir::new().unwrap();
    let core = Core::create_in_state_dir(dir.path().to_path_buf(), IfInitialized::Fail)
        .await
        .unwrap();
    let listener = UnixListener::bind(lotus_sdk::socket_in(dir.path())).unwrap();
    let (handle, join) = Server::new(core, listener).unwrap().run().await;
    let client = Client::in_state_dir(dir.path());

    Node {
        router: lotusweb::router(client.clone()),
        client,
        _dir: dir,
        _handle: handle,
        _join: join,
    }
}

/// A node with one namespace, `cfg`, that contains a map and an array.
async fn seeded() -> Node {
    let node = node().await;
    node.client
        .set(
            key("cfg"),
            None,
            Value::from_iter([
                ("host", Value::from("a.example")),
                ("port", Value::Int(443)),
                (
                    "servers",
                    Value::from_iter([Value::from("s1"), Value::from("s2")]),
                ),
            ]),
        )
        .await
        .unwrap();
    node
}

fn key(text: &str) -> NamespaceKey {
    NamespaceKey::try_new(text).unwrap()
}

fn path(text: &str) -> SubkeyPath {
    text.parse().unwrap()
}

/// A request from inside the page, as an htmx link or form sends it.
fn htmx(request: Request<Body>) -> Request<Body> {
    let (mut parts, body) = request.into_parts();
    parts.headers.insert("hx-request", "true".parse().unwrap());
    Request::from_parts(parts, body)
}

/// A plain navigation to `uri`.
fn get(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

/// A form submission by `method` to `uri`.
fn form(method: &str, uri: &str, fields: &[(&str, &str)]) -> Request<Body> {
    let body = fields
        .iter()
        .map(|(name, value)| {
            format!(
                "{}={}",
                utf8_percent_encode(name, NON_ALPHANUMERIC),
                utf8_percent_encode(value, NON_ALPHANUMERIC)
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap()
}

/// The response of the router to `request`.
async fn send(node: &Node, request: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let response = node.router.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let body = to_bytes(body, usize::MAX).await.unwrap();
    (
        parts.status,
        parts.headers,
        String::from_utf8(body.to_vec()).expect("the pages are text"),
    )
}

fn pushed_to(headers: &HeaderMap) -> Option<&str> {
    headers.get("hx-push-url").map(|url| url.to_str().unwrap())
}

#[tokio::test]
async fn the_home_page_lists_the_namespaces_in_the_sidebar() {
    let node = seeded().await;

    let (status, _, body) = send(&node, get("/")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with("<!DOCTYPE html>"), "{body}");
    assert!(body.contains(r#"href="/ns/cfg""#), "{body}");
    assert!(body.contains("Pick a namespace"), "{body}");
    // The internal namespaces of the ledger are marked internal. A toggle
    // shows them. The toggle is off at the start and is outside the swapped
    // sidebar.
    assert!(
        body.contains(r#"internal"><a href="/ns/_lotus_nodes""#),
        "{body}"
    );
    assert!(body.contains(r#"class=""><a href="/ns/cfg""#), "{body}");
    assert!(
        body.contains(r#"<input id="show-internal" type="checkbox">"#),
        "{body}"
    );
    let nav = body.find(r#"<nav id="sidebar""#).expect("a sidebar");
    assert!(body[..nav].contains("show-internal"), "{body}");
    // htmx 4 inherits nothing implicitly, so the target is marked inherited.
    assert!(
        body.contains(r##"<body hx-target:inherited="#main">"##),
        "{body}"
    );
}

#[tokio::test]
async fn a_namespace_opens_on_its_entries_with_a_link_each() {
    let node = seeded().await;

    let (status, _, body) = send(&node, get("/ns/cfg")).await;
    assert_eq!(status, StatusCode::OK);
    for link in ["/ns/cfg/host", "/ns/cfg/port", "/ns/cfg/servers"] {
        assert!(
            body.contains(&format!(r#"hx-get="{link}""#)),
            "{link} in {body}"
        );
    }
    assert!(body.contains("a.example"), "{body}");
    assert!(body.contains("array · 2"), "{body}");
    assert!(body.contains("Delete namespace"), "{body}");
    // Each row has a delete button in the listing.
    assert!(
        body.contains(r#"hx-delete="/ns/cfg/host" hx-confirm="Delete cfg › host?""#),
        "{body}"
    );
}

#[tokio::test]
async fn a_path_is_walked_a_level_at_a_time_with_breadcrumbs_back() {
    let node = seeded().await;

    let (status, _, body) = send(&node, get("/ns/cfg/servers")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains(r#"hx-get="/ns/cfg/servers%5B0%5D""#),
        "{body}"
    );
    assert!(
        body.contains(r#"hx-get="/ns/cfg/servers%5B1%5D""#),
        "{body}"
    );

    let (status, _, body) = send(&node, get("/ns/cfg/servers%5B1%5D")).await;
    assert_eq!(status, StatusCode::OK);
    // The breadcrumbs: the namespace and the array are links, the index is text.
    assert!(
        body.contains(r#"<a href="/ns/cfg" hx-get="/ns/cfg""#),
        "{body}"
    );
    assert!(
        body.contains(r#"<a href="/ns/cfg/servers" hx-get="/ns/cfg/servers""#),
        "{body}"
    );
    assert!(
        body.contains(r#"<span class="current">[1]</span>"#),
        "{body}"
    );
    // The page shows a leaf in its editor.
    assert!(body.contains(r#"<textarea name="value""#), "{body}");
    assert!(body.contains("&quot;s2&quot;"), "{body}");
}

#[tokio::test]
async fn an_htmx_request_gets_the_pane_with_the_sidebar_out_of_band() {
    let node = seeded().await;

    let (status, _, body) = send(&node, htmx(get("/ns/cfg"))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains("<html"), "{body}");
    assert!(body.contains("<title>cfg · lotusweb</title>"), "{body}");
    assert!(
        body.contains(r#"<nav id="sidebar" hx-swap-oob="outerHTML""#),
        "{body}"
    );
    assert!(body.contains(r#"<li class="active">"#), "{body}");
    assert!(!body.contains("show-internal"), "{body}");
}

/// htmx restores history: it fetches the whole page and swaps its body.
#[tokio::test]
async fn a_history_restore_gets_the_whole_document() {
    let node = seeded().await;

    let mut request = htmx(get("/ns/cfg"));
    request
        .headers_mut()
        .insert("hx-history-restore-request", "true".parse().unwrap());
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with("<!DOCTYPE html>"), "{body}");
}

#[tokio::test]
async fn a_leaf_is_replaced_from_its_editor() {
    let node = seeded().await;

    let request = htmx(form("PUT", "/ns/cfg/host", &[("value", "\"b.example\"")]));
    let (status, headers, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Wrote cfg › host"), "{body}");
    assert!(body.contains("&quot;b.example&quot;"), "{body}");
    // The URL did not change, so there is no URL to push.
    assert_eq!(pushed_to(&headers), None);

    let at = node.client.read(key("cfg"), path("host")).await.unwrap();
    assert_eq!(at.value, Some(Value::from("b.example")));
}

#[tokio::test]
async fn an_entry_is_added_to_a_map_and_appended_to_an_array() {
    let node = seeded().await;

    let request = htmx(form(
        "POST",
        "/ns/cfg",
        &[("key", "tls"), ("value", "true")],
    ));
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains(r#"hx-get="/ns/cfg/tls""#), "{body}");

    let request = htmx(form("POST", "/ns/cfg/servers", &[("value", "\"s3\"")]));
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("array · 3"), "{body}");

    let at = node.client.read(key("cfg"), None).await.unwrap();
    assert_eq!(
        at.value,
        Some(Value::from_iter([
            ("host", Value::from("a.example")),
            ("port", Value::Int(443)),
            (
                "servers",
                Value::from_iter([Value::from("s1"), Value::from("s2"), Value::from("s3")])
            ),
            ("tls", Value::Bool(true)),
        ]))
    );
}

#[tokio::test]
async fn an_integer_is_incremented_by_a_delta() {
    let node = seeded().await;

    let (_, _, body) = send(&node, get("/ns/cfg/port")).await;
    assert!(body.contains("Increment"), "{body}");
    assert!(body.contains(r#"hx-patch="/ns/cfg/port""#), "{body}");
    // Only an integer has the increment form.
    let (_, _, body) = send(&node, get("/ns/cfg/host")).await;
    assert!(!body.contains("Increment"), "{body}");

    let request = htmx(form("PATCH", "/ns/cfg/port", &[("delta", "7")]));
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Added 7 to cfg › port"), "{body}");
    assert!(body.contains(">450</textarea>"), "{body}");

    let request = htmx(form("PATCH", "/ns/cfg/port", &[("delta", "-50")]));
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let at = node.client.read(key("cfg"), path("port")).await.unwrap();
    assert_eq!(at.value, Some(Value::Int(400)));

    let request = htmx(form("PATCH", "/ns/cfg/port", &[("delta", "1.5")]));
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("not a whole number to add"), "{body}");

    // The chain refuses the delta for a value that is not an integer.
    let request = htmx(form("PATCH", "/ns/cfg/host", &[("delta", "1")]));
    let (status, _, _) = send(&node, request).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_map_entry_is_renamed_and_the_page_moves_with_it() {
    let node = seeded().await;

    // Each map entry has the rename form, with its key as the initial value.
    // An array item does not have it.
    let (_, _, body) = send(&node, get("/ns/cfg/servers")).await;
    assert!(body.contains("Rename key"), "{body}");
    assert!(
        body.contains(r#"<input name="key" value="servers" required>"#),
        "{body}"
    );
    let (_, _, body) = send(&node, get("/ns/cfg/servers%5B0%5D")).await;
    assert!(!body.contains("Rename key"), "{body}");
    let (_, _, body) = send(&node, get("/ns/cfg")).await;
    assert!(!body.contains("Rename key"), "{body}");

    let request = htmx(form("PATCH", "/ns/cfg/servers", &[("key", "hosts")]));
    let (status, headers, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(pushed_to(&headers), Some("/ns/cfg/hosts"));
    assert!(
        body.contains("Renamed cfg › servers to cfg › hosts"),
        "{body}"
    );
    assert!(body.contains(r#"hx-get="/ns/cfg/hosts%5B1%5D""#), "{body}");

    let at = node.client.read(key("cfg"), None).await.unwrap();
    assert_eq!(
        at.value,
        Some(Value::from_iter([
            ("host", Value::from("a.example")),
            (
                "hosts",
                Value::from_iter([Value::from("s1"), Value::from("s2")])
            ),
            ("port", Value::Int(443)),
        ]))
    );
}

#[tokio::test]
async fn a_rename_that_would_lose_or_clobber_something_is_refused() {
    let node = seeded().await;
    let before = node.client.chain_range().await.unwrap().head;

    for (uri, to, why) in [
        ("/ns/cfg/host", "port", "cfg › port already exists"),
        ("/ns/cfg/host", "host", "already named `host`"),
        ("/ns/cfg/host", "", "cannot be empty"),
        ("/ns/cfg/servers%5B0%5D", "s", "is not a map entry"),
        (
            "/ns/cfg/missing",
            "present",
            "nothing is held at cfg › missing",
        ),
    ] {
        let request = htmx(form("PATCH", uri, &[("key", to)]));
        let (status, _, body) = send(&node, request).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{uri}: {body}");
        assert!(body.contains(why), "{uri}: {body}");
    }

    assert_eq!(node.client.chain_range().await.unwrap().head, before);
}

#[tokio::test]
async fn a_user_in_an_auth_map_gets_a_password_set_as_its_hash() {
    let node = node().await;
    node.client
        .set(
            key("blue"),
            None,
            Value::from_iter([(
                "auth",
                Value::from_iter([(
                    "users",
                    Value::from_iter([(
                        "alice",
                        Value::from_iter([("role", Value::from("admin"))]),
                    )]),
                )]),
            )]),
        )
        .await
        .unwrap();

    // Only the entry of a user has the password form.
    let (_, _, body) = send(&node, get("/ns/blue/auth.users.alice")).await;
    assert!(body.contains("Set password"), "{body}");
    for uri in [
        "/ns/blue",
        "/ns/blue/auth",
        "/ns/blue/auth.users",
        "/ns/blue/auth.users.alice.role",
    ] {
        let (_, _, body) = send(&node, get(uri)).await;
        assert!(!body.contains("Set password"), "{uri}: {body}");
    }

    let request = htmx(form(
        "PATCH",
        "/ns/blue/auth.users.alice",
        &[("username", "alice"), ("password", "hunter2")],
    ));
    let (status, headers, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(pushed_to(&headers), None);
    assert!(body.contains("Set the password of alice"), "{body}");
    assert!(!body.contains("hunter2"), "{body}");

    let at = node
        .client
        .read(key("blue"), Some(path("auth.users.alice.password")))
        .await
        .unwrap();
    let Some(Value::String(hashed)) = at.value else {
        panic!("no hash written: {:?}", at.value);
    };
    assert!(hashed.starts_with("$argon2id$"), "{hashed}");
    let role = node
        .client
        .read(key("blue"), Some(path("auth.users.alice.role")))
        .await
        .unwrap();
    assert_eq!(role.value, Some(Value::from("admin")));
}

#[tokio::test]
async fn a_password_is_refused_outside_a_user_entry_and_when_empty() {
    let node = seeded().await;
    let before = node.client.chain_range().await.unwrap().head;

    for (uri, password, why) in [
        ("/ns/cfg/servers", "pw", "no user's entry"),
        ("/ns/cfg", "pw", "no user's entry"),
    ] {
        let request = htmx(form("PATCH", uri, &[("password", password)]));
        let (status, _, body) = send(&node, request).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{uri}: {body}");
        assert!(body.contains(why), "{uri}: {body}");
    }

    node.client
        .set(
            key("blue"),
            None,
            Value::from_iter([(
                "auth",
                Value::from_iter([(
                    "users",
                    Value::from_iter([("bob", Value::from_iter([("x", Value::Int(1))]))]),
                )]),
            )]),
        )
        .await
        .unwrap();
    let before_empty = node.client.chain_range().await.unwrap().head;
    let request = htmx(form(
        "PATCH",
        "/ns/blue/auth.users.bob",
        &[("password", "")],
    ));
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("cannot be empty"), "{body}");
    assert_eq!(node.client.chain_range().await.unwrap().head, before_empty);
    assert_ne!(before, before_empty);
}

#[tokio::test]
async fn a_namespace_is_created_from_the_home_page() {
    let node = node().await;

    let request = htmx(form(
        "POST",
        "/ns",
        &[("key", "new"), ("value", "{\"a\": 1}")],
    ));
    let (status, headers, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(pushed_to(&headers), Some("/ns/new"));
    assert!(body.contains(r#"hx-get="/ns/new/a""#), "{body}");

    // The new namespace is listed with the namespaces of a blank ledger.
    let list = node.client.list_namespaces().await.unwrap();
    assert!(list.namespaces.iter().any(|entry| entry.key == key("new")));
}

#[tokio::test]
async fn what_is_not_held_can_be_created_in_place() {
    let node = seeded().await;

    let (status, _, body) = send(&node, get("/ns/cfg/missing")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Nothing is held here."), "{body}");
    assert!(body.contains(r#"hx-put="/ns/cfg/missing""#), "{body}");

    let (status, _, body) = send(&node, get("/ns/absent")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("This namespace does not exist yet."),
        "{body}"
    );
}

#[tokio::test]
async fn deleting_lands_on_the_parent() {
    let node = seeded().await;

    let request = htmx(
        Request::delete("/ns/cfg/servers%5B0%5D")
            .body(Body::empty())
            .unwrap(),
    );
    let (status, headers, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(pushed_to(&headers), Some("/ns/cfg/servers"));
    assert!(body.contains("Deleted cfg › servers[0]"), "{body}");
    let at = node.client.read(key("cfg"), path("servers")).await.unwrap();
    assert_eq!(at.value, Some(Value::from_iter([Value::from("s2")])));

    // After a delete from a row in the table of the parent, the browser
    // already shows the parent. There is no URL to push.
    let mut request = htmx(
        Request::delete("/ns/cfg/servers%5B0%5D")
            .body(Body::empty())
            .unwrap(),
    );
    request.headers_mut().insert(
        "hx-current-url",
        "http://localhost:8080/ns/cfg/servers".parse().unwrap(),
    );
    let (status, headers, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(pushed_to(&headers), None);
    assert!(body.contains("Empty."), "{body}");

    let request = htmx(Request::delete("/ns/cfg").body(Body::empty()).unwrap());
    let (status, headers, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(pushed_to(&headers), Some("/"));
    assert!(body.contains("Pick a namespace"), "{body}");
    assert!(!body.contains(r#"href="/ns/cfg""#), "{body}");
    let at = node.client.read(key("cfg"), None).await.unwrap();
    assert_eq!(at.value, None);
}

/// Without htmx, the response to a write is a redirect to the changed
/// location. Thus a reload of the page never repeats the write.
#[tokio::test]
async fn a_plain_form_submission_is_redirected() {
    let node = seeded().await;

    let request = form("PUT", "/ns/cfg/host", &[("value", "\"b.example\"")]);
    let (status, headers, _) = send(&node, request).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers[header::LOCATION], "/ns/cfg/host");

    let request = Request::delete("/ns/cfg/host").body(Body::empty()).unwrap();
    let (status, headers, _) = send(&node, request).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers[header::LOCATION], "/ns/cfg");
}

#[tokio::test]
async fn text_that_is_not_a_value_is_refused_and_nothing_is_written() {
    let node = seeded().await;
    let before = node.client.chain_range().await.unwrap().head;

    for (text, why) in [
        ("hello", "not JSON"),
        ("null", "null is not a value"),
        ("1.5", "not a whole number"),
    ] {
        let request = htmx(form("PUT", "/ns/cfg/host", &[("value", text)]));
        let (status, _, body) = send(&node, request).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}: {body}");
        assert!(body.contains(why), "{text}: {body}");
        // The error is shown inside the page, with breadcrumbs back.
        assert!(body.contains(r#"hx-get="/ns/cfg""#), "{body}");
    }

    assert_eq!(node.client.chain_range().await.unwrap().head, before);
}

#[tokio::test]
async fn what_the_chain_refuses_is_reported() {
    let node = seeded().await;

    // An append to a string.
    let request = htmx(form("POST", "/ns/cfg/host", &[("value", "\"x\"")]));
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("422"), "{body}");
}

#[tokio::test]
async fn a_url_that_names_no_location_is_a_bad_request() {
    let node = seeded().await;

    let (status, _, body) = send(&node, get("/ns/cfg/a..b")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("is not a path"), "{body}");
}

#[tokio::test]
async fn a_daemon_that_is_not_there_is_a_bad_gateway() {
    let dir = TempDir::new().unwrap();
    let node = Node {
        client: Client::in_state_dir(dir.path()),
        router: lotusweb::router(Client::in_state_dir(dir.path())),
        _dir: dir,
        _handle: {
            // No daemon runs on the socket. This temporary server exists only
            // so that the struct can be built.
            let throwaway = TempDir::new().unwrap();
            let core =
                Core::create_in_state_dir(throwaway.path().to_path_buf(), IfInitialized::Fail)
                    .await
                    .unwrap();
            let listener = UnixListener::bind(lotus_sdk::socket_in(throwaway.path())).unwrap();
            Server::new(core, listener).unwrap().run().await.0
        },
        _join: tokio::spawn(async {}),
    };
    assert!(
        node.client
            .status()
            .await
            .unwrap_err()
            .is_daemon_unreachable()
    );

    let (status, _, body) = send(&node, get("/ns/cfg")).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("could not connect to the daemon"), "{body}");

    // The home page is still drawn, and it shows why the sidebar is empty.
    let (status, _, body) = send(&node, get("/")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("could not connect to the daemon"), "{body}");

    // The peers page continues to poll after the failure, so that it
    // recovers when the daemon recovers.
    let (status, _, body) = send(&node, get("/peers")).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(
        body.contains(r#"<section class="peers" hx-get="/peers" hx-trigger="every 5s">"#),
        "{body}"
    );
    assert!(body.contains("could not connect to the daemon"), "{body}");
}

#[tokio::test]
async fn the_assets_are_served() {
    let node = node().await;

    let (status, headers, body) = send(&node, get("/static/htmx.min.js")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "text/javascript");
    assert!(body.starts_with("var htmx="), "{}", &body[..40]);

    let (status, headers, _) = send(&node, get("/static/style.css")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "text/css");
}

#[tokio::test]
async fn the_chain_page_lists_the_envelopes_newest_first_with_the_ends_marked() {
    let node = seeded().await;
    node.client
        .set(key("cfg"), path("host"), Value::from("b.example"))
        .await
        .unwrap();
    let range = node.client.chain_range().await.unwrap();

    let (status, _, body) = send(&node, get("/chain")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with("<!DOCTYPE html>"), "{body}");
    assert!(body.contains("<title>chain · lotusweb</title>"), "{body}");
    // The head is at the top and the genesis is at the bottom. Each has a mark.
    let head = body.find(range.head.to_hex().as_ref()).expect("the head");
    let root = body.find(range.root.to_hex().as_ref()).expect("the root");
    assert!(head < root, "{body}");
    assert!(body.contains(r#"<span class="mark">head</span>"#), "{body}");
    assert!(body.contains(r#"<span class="mark">root</span>"#), "{body}");
    assert!(body.contains("— (genesis)"), "{body}");
    // A summary of each message. Its target links into the browser.
    assert!(
        body.contains(r#"set <a href="/ns/cfg/host" hx-get="/ns/cfg/host" hx-push-url="true">host</a> in namespace <a href="/ns/cfg""#),
        "{body}"
    );
    assert!(body.contains("&quot;b.example&quot;"), "{body}");
    assert!(body.contains("all matched, weight"), "{body}");
    // The page shows the whole chain, so a prev links to its stanza.
    assert!(
        body.contains(&format!(r##"<a href="#e-{}""##, short(&range.root))),
        "{body}"
    );
    // The sidebar marks the chain, at the bottom and apart from the
    // namespaces.
    assert!(
        body.contains(r#"<ul class="tools"><li class="active"><a href="/chain""#),
        "{body}"
    );
    assert!(
        !body.contains(r#"<li class="active"><a href="/ns/"#),
        "{body}"
    );
}

#[tokio::test]
async fn the_chain_page_is_bounded_by_its_query_string() {
    let node = seeded().await;

    let (status, _, body) = send(&node, get("/chain?limit=1&since=2h")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.matches(r#"<article class="envelope""#).count(), 1);
    assert!(body.contains(r#"<span class="mark">head</span>"#), "{body}");
    assert!(
        !body.contains(r#"<span class="mark">root</span>"#),
        "{body}"
    );
    assert!(
        body.contains("Older envelopes are held but not shown"),
        "{body}"
    );
    // The form shows the current bounds.
    assert!(
        body.contains(r#"name="limit" min="1" step="1" placeholder="all" value="1""#),
        "{body}"
    );
    assert!(
        body.contains(r#"name="since" placeholder="e.g. 15m, 2h, 7d" value="2h""#),
        "{body}"
    );

    // A window with no stored envelopes shows no envelopes, not a failure.
    let (status, _, body) = send(&node, get("/chain?since=0s")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Nothing in this window."), "{body}");

    // The page reports a bound that is not valid.
    let (status, _, body) = send(&node, get("/chain?since=soon")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("`soon` is not a window"), "{body}");
    let (status, _, body) = send(&node, get("/chain?limit=many")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body.contains("`many` is not a number of envelopes"),
        "{body}"
    );
}

#[tokio::test]
async fn the_chain_pane_is_swapped_in_like_any_other() {
    let node = seeded().await;

    let (status, _, body) = send(&node, htmx(get("/chain"))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains("<html"), "{body}");
    assert!(body.contains("<title>chain · lotusweb</title>"), "{body}");
    assert!(
        body.contains(r#"<nav id="sidebar" hx-swap-oob="outerHTML""#),
        "{body}"
    );
    // The head in the sidebar also links to the chain.
    assert!(body.contains(r#"head <a href="/chain""#), "{body}");
}

#[tokio::test]
async fn the_peers_page_shows_the_node_and_polls_for_itself() {
    let node = seeded().await;
    let status = node.client.status().await.unwrap();

    let (code, _, body) = send(&node, get("/peers")).await;
    assert_eq!(code, StatusCode::OK);
    assert!(body.contains("<title>peers · lotusweb</title>"), "{body}");
    assert!(
        body.contains(r#"<section class="peers" hx-get="/peers" hx-trigger="every 5s">"#),
        "{body}"
    );
    assert!(body.contains(status.node.to_hex().as_ref()), "{body}");
    assert!(body.contains("0 of 0 connected"), "{body}");
    // The test daemon runs without an endpoint, and the page shows this.
    assert!(body.contains("keeps no peers"), "{body}");
    // The sidebar marks the peers page, beside the chain.
    assert!(
        body.contains(r#"<li class="active"><a href="/peers""#),
        "{body}"
    );

    // A poll gets the pane, not the document.
    let (code, _, body) = send(&node, htmx(get("/peers"))).await;
    assert_eq!(code, StatusCode::OK);
    assert!(!body.contains("<html"), "{body}");
    assert!(body.contains("0 of 0 connected"), "{body}");
}

fn short(digest: &lotus_sdk::EnvelopeDigest) -> String {
    digest.to_hex().as_ref().chars().take(12).collect()
}

/// Reads plain JSON as a ledger value.
fn value(text: &str) -> Value {
    fn from(json: serde_json::Value) -> Value {
        match json {
            serde_json::Value::String(text) => Value::String(text),
            serde_json::Value::Bool(flag) => Value::Bool(flag),
            serde_json::Value::Number(n) => Value::Int(n.as_i64().unwrap()),
            serde_json::Value::Array(items) => items.into_iter().map(from).collect(),
            serde_json::Value::Object(fields) => {
                Value::Map(fields.into_iter().map(|(k, v)| (k, from(v))).collect())
            }
            serde_json::Value::Null => panic!("the ledger holds no null"),
        }
    }
    from(serde_json::from_str(text).unwrap())
}

/// A node whose `site` namespace must conform to a schema. The schema is a
/// struct of a required map of routes, and an optional array, bool and int.
async fn governed() -> Node {
    let node = node().await;
    let schema = value(
        r#"{"site": {
            "type": "struct",
            "description": "One web site.",
            "required": ["routes"],
            "fields": {
                "routes": {
                    "type": "map",
                    "description": "What serves each path prefix.",
                    "values": {
                        "type": "struct",
                        "description": "One route.",
                        "required": ["kind"],
                        "fields": {
                            "kind": {"type": "string", "enum": ["files", "proxy"]},
                            "to": {"type": "string", "min_len": 1},
                            "status": {"type": "int", "min": 0, "max": 65535}
                        }
                    }
                },
                "aliases": {"type": "array", "items": {"type": "string", "min_len": 1}},
                "tls": {"type": "bool", "description": "Whether to serve HTTPS."},
                "port": {"type": "int", "min": 1, "max": 65535}
            }
        }}"#,
    );
    node.client
        .set(key("_lotus_schema"), None, schema)
        .await
        .unwrap();
    node.client
        .set(
            key("site"),
            None,
            value(r#"{"routes": {"/": {"kind": "files"}}, "port": 443}"#),
        )
        .await
        .unwrap();
    node
}

#[tokio::test]
async fn a_struct_lists_the_fields_its_schema_declares() {
    let node = governed().await;

    let (status, _, body) = send(&node, get("/ns/site")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("One web site."), "{body}");
    // Each field has a row, set or not, that shows its schema.
    assert!(body.contains("int · 1 to 65535"), "{body}");
    assert!(body.contains(r#"href="/ns/site/tls""#), "{body}");
    assert!(body.contains("Whether to serve HTTPS."), "{body}");
    assert!(body.contains("not set"), "{body}");
    // The schema sets the keys of a struct. The user cannot add a key or
    // delete a required key.
    assert!(!body.contains("Add entry"), "{body}");
    assert!(body.contains(r#"hx-delete="/ns/site/port""#), "{body}");
    assert!(!body.contains(r#"hx-delete="/ns/site/routes""#), "{body}");
}

#[tokio::test]
async fn a_leaf_is_shown_and_edited_as_its_schema_types_it() {
    let node = governed().await;

    let (_, _, body) = send(&node, get("/ns/site/port")).await;
    assert!(body.contains("int · 1 to 65535"), "{body}");
    assert!(body.contains("optional"), "{body}");
    assert!(
        body.contains(
            r#"<input type="number" name="f" step="1" value="443" min="1" max="65535" required>"#
        ),
        "{body}"
    );
    assert!(!body.contains(r#"name="value""#), "{body}");
    // A field of a struct cannot be renamed.
    assert!(!body.contains("Rename key"), "{body}");

    let request = htmx(form("PUT", "/ns/site/port", &[("f", "8443")]));
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let at = node.client.read(key("site"), path("port")).await.unwrap();
    assert_eq!(at.value, Some(Value::Int(8443)));

    // The ledger reports a value that the schema refuses.
    let request = htmx(form("PUT", "/ns/site/port", &[("f", "70000")]));
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("out of range"), "{body}");
}

#[tokio::test]
async fn a_map_entry_is_added_from_a_form_typed_by_the_schema() {
    let node = governed().await;

    let (_, _, body) = send(&node, get("/ns/site/routes")).await;
    assert!(body.contains("What serves each path prefix."), "{body}");
    assert!(body.contains("One route."), "{body}");
    // The form is open in the page, not in a closed section, with one input
    // per field.
    assert!(body.contains(r#"<section class="add">"#), "{body}");
    assert!(!body.contains(r#"<details class="add">"#), "{body}");
    assert!(
        body.contains(r#"<select name="f.kind" required>"#),
        "{body}"
    );
    assert!(body.contains(r#"name="f.status""#), "{body}");
    // The required map itself cannot be deleted.
    assert!(body.contains("cannot be deleted"), "{body}");

    let request = htmx(form(
        "POST",
        "/ns/site/routes",
        &[
            ("key", "/api"),
            ("f.kind", "proxy"),
            ("f.to", "http://127.0.0.1:8080"),
            ("f.status", ""),
        ],
    ));
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let at = node
        .client
        .read(key("site"), path("routes['/api']"))
        .await
        .unwrap();
    assert_eq!(
        at.value,
        Some(value(r#"{"kind": "proxy", "to": "http://127.0.0.1:8080"}"#))
    );
}

#[tokio::test]
async fn an_unset_field_is_created_and_appended_to_as_its_schema_types_it() {
    let node = governed().await;

    let (_, _, body) = send(&node, get("/ns/site/tls")).await;
    assert!(body.contains("Nothing is held here."), "{body}");
    assert!(body.contains(r#"<select name="f" required>"#), "{body}");

    let request = htmx(form("PUT", "/ns/site/tls", &[("f", "true")]));
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // An array of strings is typed one item per line.
    let request = htmx(form(
        "PUT",
        "/ns/site/aliases",
        &[("f", "a.example\r\nb.example\r\n")],
    ));
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Append item"), "{body}");
    assert!(body.contains(r#"<section class="add">"#), "{body}");

    let request = htmx(form("POST", "/ns/site/aliases", &[("f", "c.example")]));
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let at = node.client.read(key("site"), None).await.unwrap();
    assert_eq!(
        at.value,
        Some(value(
            r#"{"routes": {"/": {"kind": "files"}}, "port": 443, "tls": true,
                "aliases": ["a.example", "b.example", "c.example"]}"#
        ))
    );
}

#[tokio::test]
async fn a_typed_form_with_no_schema_to_read_it_by_is_refused() {
    let node = seeded().await;
    let before = node.client.chain_range().await.unwrap().head;

    let request = htmx(form("PUT", "/ns/cfg/host", &[("f", "b.example")]));
    let (status, _, body) = send(&node, request).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("reload the page"), "{body}");
    assert_eq!(node.client.chain_range().await.unwrap().head, before);
}
