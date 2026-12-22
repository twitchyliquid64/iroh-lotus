//! Tests the pages against a real filer that serves a real directory. The
//! tests use real iroh endpoints on loopback, and a real lotus daemon from
//! which the filer reads its grants. The tests cover:
//!  - Browsing down a volume.
//!  - Getting a file, as a full file and in ranges.
//!  - Each write that the forms make.
//!
//! The tests drive the router directly, with no listener. A test that cuts
//! an upload off sends the body through a channel, piece by piece. A body
//! that is a stream that is always ready does not work for this: multer
//! reads such a stream to its error before it parses the data that arrived.

use std::{
    io,
    net::UdpSocket,
    os::unix::fs::PermissionsExt,
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
};
use clap::Parser;
use filer_client::{DeviceKey, Session, Ticket, proto::fs::MAX_IO_LEN};
use iroh::Endpoint;
use lotus_sdk::{Client, NamespaceKey, Value};
use lotusd::{Core, IfInitialized, Server, ServerHandle};
use lotusfsweb::PARTIAL_SUFFIX;
use tempfile::TempDir;
use tokio::{
    net::UnixListener,
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};
use tokio_stream::wrappers::ReceiverStream;
use tower::ServiceExt;

/// The maximum time for a step before the test treats it as hung. The value
/// is large because it limits the time of a test failure. It does not
/// measure anything.
const GRACE: Duration = Duration::from_secs(30);

/// The separator between the parts of the forms that the tests submit.
const BOUNDARY: &str = "----lotusfsweb-test-boundary";

/// A lotus daemon, a filer that serves a directory as `scratch`, and the
/// pages for that volume.
struct World {
    ledger: Client,
    volume: TempDir,
    router: Router,
    endpoint: Endpoint,
    device: DeviceKey,
    filer: Filer,
    // Held so the keys and the control socket exist until the test ends.
    _dirs: [TempDir; 3],
    // Held so the mainloop of the daemon continues to run until the test ends.
    _handle: ServerHandle,
    _join: JoinHandle<()>,
}

/// A `filerd run` in progress.
struct Filer {
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<(), filerd::cli::Error>>,
}

impl World {
    /// A world with a volume that `seed` filled. The endpoint of the pages
    /// does not yet have access to the volume.
    async fn new(seed: impl FnOnce(&std::path::Path)) -> Self {
        let lotus_state = TempDir::new().unwrap();
        let core = Core::create_in_state_dir(lotus_state.path().to_path_buf(), IfInitialized::Fail)
            .await
            .unwrap();
        let listener = UnixListener::bind(lotus_sdk::socket_in(lotus_state.path())).unwrap();
        let (handle, join) = Server::new(core, listener).unwrap().run().await;
        let ledger = Client::in_state_dir(lotus_state.path());

        let volume = TempDir::new().unwrap();
        seed(volume.path());
        let filer_state = TempDir::new().unwrap();
        // The test assumes that a port that the OS gives now is also free a
        // short time later.
        let port = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let filerd = |args: &[&str]| {
            filerd::cli::Cli::try_parse_from(
                [
                    "filerd",
                    "--lotus-state-dir",
                    lotus_state.path().to_str().unwrap(),
                ]
                .into_iter()
                .chain(args.iter().copied()),
            )
            .unwrap()
        };
        let run = filerd(&[
            "run",
            "--volume",
            &format!("scratch={}", volume.path().display()),
            "--state-dir",
            filer_state.path().to_str().unwrap(),
            "--relay",
            "none",
            "--bind",
            &format!("127.0.0.1:{port}"),
            "--settle",
            "0.1",
        ]);
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            filerd::cli::execute(run, &mut std::io::sink(), async {
                // A send or a drop of the sender stops the filer.
                let _ = stopped.await;
            })
            .await
        });

        // The ticket, when it contains an address at which the filer can be
        // dialled.
        let ticket = eventually(async || {
            let mut out = Vec::new();
            filerd::cli::execute(
                filerd(&["ticket", "scratch"]),
                &mut out,
                std::future::pending(),
            )
            .await
            .ok()?;
            String::from_utf8(out)
                .unwrap()
                .trim()
                .parse::<Ticket>()
                .ok()
                .filter(|ticket| !ticket.server.is_empty())
        })
        .await;

        let web_state = TempDir::new().unwrap();
        let cli = lotusfsweb::cli::Cli::try_parse_from([
            "lotusfsweb",
            "--state-dir",
            web_state.path().to_str().unwrap(),
            "--relay",
            "none",
            "id",
        ])
        .unwrap();
        let endpoint = lotusfsweb::cli::endpoint(&cli).await.unwrap();
        let device = lotusfsweb::cli::device(&cli).unwrap();

        Self {
            router: lotusfsweb::router(
                device.id(),
                [Session::new(
                    endpoint.clone(),
                    device.clone(),
                    ticket.name,
                    ticket.server,
                )],
            )
            .unwrap(),
            device,
            ledger,
            volume,
            endpoint,
            filer: Filer { stop, task },
            _dirs: [lotus_state, filer_state, web_state],
            _handle: handle,
            _join: join,
        }
    }

    /// A world with a volume that `seed` filled. The pages can use the
    /// volume at `mode`. Returns when the filer has received the grant.
    async fn permitted(mode: &str, seed: impl FnOnce(&std::path::Path)) -> Self {
        let world = Self::new(seed).await;
        world.permit(mode).await;
        let marker = match mode {
            "rw" => "read-write",
            _ => "read-only",
        };
        eventually(async || {
            let (status, _, body) = world.page(get("/v/scratch")).await;
            (status == StatusCode::OK && body.contains(marker)).then_some(())
        })
        .await;
        world
    }

    /// The device id of the pages, in the format that an operator lists.
    fn id(&self) -> String {
        self.device.id().to_z32()
    }

    /// Gives the device of the pages access to `scratch` at `mode` in the
    /// ledger, as an operator does.
    async fn permit(&self, mode: &str) {
        let client = Value::from_iter([("device", self.id()), ("mode", mode.to_owned())]);
        let written = self
            .ledger
            .set(
                NamespaceKey::try_new("filers").unwrap(),
                "scratch.allowed_clients"
                    .parse::<lotus_sdk::SubkeyPath>()
                    .unwrap(),
                Value::from_iter([("web", client)]),
            )
            .await;
        written.expect("the ledger takes the client");
    }

    fn at(&self, path: &str) -> std::path::PathBuf {
        self.volume.path().join(path)
    }

    fn on_volume(&self, path: &str) -> Vec<u8> {
        std::fs::read(self.at(path)).unwrap()
    }

    /// The names that an incomplete upload left in the directory at `path`.
    fn partials(&self, path: &str) -> Vec<String> {
        std::fs::read_dir(self.at(path))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(PARTIAL_SUFFIX))
            .collect()
    }

    /// The response of the router to `request`.
    async fn send(&self, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let answered = async {
            let response = self.router.clone().oneshot(request).await.unwrap();
            let (parts, body) = response.into_parts();
            let body = to_bytes(body, usize::MAX).await.unwrap();
            (parts.status, parts.headers, body.to_vec())
        };
        timeout(GRACE, answered).await.expect("the request returns")
    }

    /// The response of the router to `request`, as a page.
    async fn page(&self, request: Request<Body>) -> (StatusCode, HeaderMap, String) {
        let (status, headers, body) = self.send(request).await;
        (
            status,
            headers,
            String::from_utf8(body).expect("the pages are text"),
        )
    }

    /// Stops the filer as a signal does, and closes the endpoint of the pages.
    async fn stop(self) {
        self.filer.stop.send(()).unwrap();
        timeout(GRACE, self.filer.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        self.endpoint.close().await;
    }
}

/// Tries `step` until it returns a value, for a maximum of [`GRACE`].
async fn eventually<T>(mut step: impl AsyncFnMut() -> Option<T>) -> T {
    let started = Instant::now();
    loop {
        if let Some(done) = step().await {
            return done;
        }
        assert!(started.elapsed() < GRACE, "gave up waiting");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `len` bytes in which no two sections are the same.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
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

/// A request for `uri` with the request header `name` set to `value`.
fn get_with(uri: &str, headers: &[(header::HeaderName, &str)]) -> Request<Body> {
    headers
        .iter()
        .fold(Request::get(uri), |request, (name, value)| {
            request.header(name, *value)
        })
        .body(Body::empty())
        .unwrap()
}

/// `value` percent-encoded for a form.
fn encoded(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b if b.is_ascii_alphanumeric() => (b as char).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

/// A form submission with `method` to `uri`, with `fields`.
fn form(method: &str, uri: &str, fields: &[(&str, &str)]) -> Request<Body> {
    let body = fields
        .iter()
        .map(|(key, value)| format!("{key}={}", encoded(value)))
        .collect::<Vec<_>>()
        .join("&");
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap()
}

/// A form submission with `method` to `uri`, with one field, `name`.
fn name_form(method: &str, uri: &str, name: &str) -> Request<Body> {
    form(method, uri, &[("name", name)])
}

/// The form that makes a new entry of `kind` (`dir` or `file`) in the
/// directory at `uri`.
fn new_form(uri: &str, kind: &str, name: &str) -> Request<Body> {
    form("POST", uri, &[("kind", kind), ("name", name)])
}

/// The value of the hidden field `name` in `page`, as a browser sends it.
fn hidden(page: &str, name: &str) -> String {
    let field = format!(r#"name="{name}" value=""#);
    let start = page
        .find(&field)
        .unwrap_or_else(|| panic!("no {name} in {page}"))
        + field.len();
    // A browser decodes the attribute. The ETag contains quotes.
    page[start..]
        .split('"')
        .next()
        .unwrap()
        .replace("&quot;", "\"")
}

/// The body of an upload form that contains `files`. Each file is a name
/// and contents.
fn form_body(files: &[(&str, &[u8])]) -> Vec<u8> {
    let parts = files.iter().flat_map(|(name, contents)| {
        [
            format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; \
                 filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .into_bytes(),
            contents.to_vec(),
            b"\r\n".to_vec(),
        ]
    });
    parts
        .chain([format!("--{BOUNDARY}--\r\n").into_bytes()])
        .flatten()
        .collect()
}

/// An upload to the directory at `uri` whose body is `body`.
fn upload_of(uri: &str, body: Body) -> Request<Body> {
    Request::post(uri)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .body(body)
        .unwrap()
}

/// The upload form at `uri`, submitted with `files` selected.
fn upload(uri: &str, files: &[(&str, &[u8])]) -> Request<Body> {
    upload_of(uri, Body::from(form_body(files)))
}

fn header_of(headers: &HeaderMap, name: header::HeaderName) -> &str {
    headers
        .get(&name)
        .unwrap_or_else(|| panic!("no {name} header"))
        .to_str()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_the_ledger_does_not_list_is_told_its_id() {
    let world = World::new(|_| {}).await;

    // The home page needs no filer. It lists the volumes and shows the
    // endpoint id of this client.
    let (status, _, body) = world.page(get("/")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with("<!DOCTYPE html>"), "{body}");
    assert!(body.contains(r#"href="/v/scratch""#), "{body}");
    assert!(body.contains(&world.id()), "{body}");

    // The filer refuses the pages of the volume. The page tells what an
    // operator must list to change that.
    let (status, _, body) = world.page(get("/v/scratch")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("allowed_clients"), "{body}");
    assert!(body.contains(&world.id()), "{body}");

    // A volume without a ticket does not exist for the server.
    let (status, _, body) = world.page(get("/v/other")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_volume_is_browsed_down_like_a_directory_tree() {
    let world = World::permitted("ro", |root| {
        std::fs::create_dir_all(root.join("docs/deep")).unwrap();
        std::fs::write(root.join("docs/notes.txt"), b"line one\n<b>two</b>\n").unwrap();
        std::fs::write(root.join("docs/50% off? #1.bin"), [0u8, 159, 146, 150]).unwrap();
        std::os::unix::fs::symlink("notes.txt", root.join("docs/latest")).unwrap();
    })
    .await;

    // The root lists its contents, and marks a directory as a directory.
    let (status, _, body) = world.page(get("/v/scratch")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(r#"<a href="/v/scratch/docs""#), "{body}");
    assert!(body.contains(">docs/</a>"), "{body}");
    assert!(body.contains("directory · 1"), "{body}");

    // A directory lists its entries in name order. Each entry has a link
    // with a URL that is correct for all characters that a name can contain.
    let (status, _, body) = world.page(get("/v/scratch/docs")).await;
    assert_eq!(status, StatusCode::OK);
    let odd = "/v/scratch/docs/50%25%20off%3F%20%231.bin";
    let order: Vec<_> = [odd, "/docs/deep\"", "/docs/latest\"", "/docs/notes.txt\""]
        .iter()
        .map(|link| body.find(link).unwrap_or_else(|| panic!("{link}: {body}")))
        .collect();
    assert!(order.is_sorted(), "{order:?}");
    assert!(body.contains(">latest@</a>"), "{body}");
    // The path back has one link for each step.
    assert!(
        body.contains(r#"<a href="/v/scratch" hx-get="/v/scratch" hx-push-url="true">scratch</a>"#),
        "{body}"
    );
    // A client with read-only access gets no forms that write.
    assert!(body.contains("may only read"), "{body}");
    assert!(!body.contains("<form"), "{body}");
    assert!(!body.contains("hx-delete"), "{body}");

    // A short text file is shown inline, as text.
    let (status, _, body) = world.page(get("/v/scratch/docs/notes.txt")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("line one\n&lt;b&gt;two&lt;/b&gt;"), "{body}");
    assert!(
        body.contains(r#"<a href="/raw/scratch/docs/notes.txt" download="notes.txt">"#),
        "{body}"
    );

    // A file that is not text gets a description and a download link. Its
    // contents are not shown.
    let (status, _, body) = world.page(get(odd)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("4 bytes"), "{body}");
    assert!(!body.contains("<pre"), "{body}");

    // A symlink is shown as a symlink.
    let (status, _, body) = world.page(get("/v/scratch/docs/latest")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<code>notes.txt</code>"), "{body}");

    // A request from inside the page gets only the pane, with the sidebar.
    let (status, _, body) = world.page(htmx(get("/v/scratch/docs"))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains("<!DOCTYPE"), "{body}");
    assert!(body.contains(r#"hx-swap-oob="outerHTML""#), "{body}");

    // A path that does not exist, and a URL that is not a valid path, return
    // errors.
    let (status, _, _) = world.page(get("/v/scratch/docs/missing")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = world.page(get("/v/scratch/docs/../docs")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_is_fetched_whole_or_a_range_at_a_time() {
    // More than two reads of the filer, and not an integer number of reads.
    let contents = pattern(MAX_IO_LEN as usize * 2 + 17);
    let size = contents.len();
    let world = World::permitted("ro", |root| {
        std::fs::write(root.join("big.bin"), &contents).unwrap();
        std::fs::write(root.join("empty.bin"), b"").unwrap();
        std::fs::write(root.join("page.html"), b"<script>alert(1)</script>").unwrap();
        std::fs::write(root.join("notes.txt"), b"plain").unwrap();
        std::fs::create_dir(root.join("docs")).unwrap();
    })
    .await;
    let uri = "/raw/scratch/big.bin";

    // The full file: all bytes, across the reads of the filer, with the
    // length in the headers.
    let (status, headers, body) = world.send(get(uri)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body == contents, "got {} bytes", body.len());
    assert_eq!(
        header_of(&headers, header::CONTENT_LENGTH),
        size.to_string()
    );
    assert_eq!(header_of(&headers, header::ACCEPT_RANGES), "bytes");
    let etag = header_of(&headers, header::ETAG).to_owned();

    // A range contains exactly the bytes that it names, at all positions
    // relative to the reads of the filer.
    let edge = MAX_IO_LEN as usize;
    let ranges = [
        ("bytes=0-0", 0..1),
        (
            &*format!("bytes={}-{}", edge - 5, edge + 4),
            edge - 5..edge + 5,
        ),
        (&*format!("bytes={}-", edge * 2 - 1), edge * 2 - 1..size),
        ("bytes=-10", size - 10..size),
        (&*format!("bytes=7-{}", size * 2), 7..size),
    ];
    for (range, bytes) in ranges {
        let (status, headers, body) = world.send(get_with(uri, &[(header::RANGE, range)])).await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT, "{range}");
        assert!(
            body == contents[bytes.clone()],
            "{range}: {} bytes",
            body.len()
        );
        assert_eq!(
            header_of(&headers, header::CONTENT_RANGE),
            format!("bytes {}-{}/{size}", bytes.start, bytes.end - 1),
            "{range}"
        );
        assert_eq!(
            header_of(&headers, header::CONTENT_LENGTH),
            bytes.len().to_string(),
            "{range}"
        );
    }

    // A range that starts after the end cannot be satisfied. The response
    // gives the length of the file.
    let past = format!("bytes={size}-");
    let (status, headers, body) = world.send(get_with(uri, &[(header::RANGE, &past)])).await;
    assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        header_of(&headers, header::CONTENT_RANGE),
        format!("bytes */{size}")
    );
    assert!(body.is_empty());

    // A range for the current version of the file is honoured. For a
    // different version, the response is the full file.
    let resumed = [(header::RANGE, "bytes=5-9"), (header::IF_RANGE, &*etag)];
    let (status, _, body) = world.send(get_with(uri, &resumed)).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(body, contents[5..10]);
    let stale = [(header::RANGE, "bytes=5-9"), (header::IF_RANGE, "\"old\"")];
    let (status, _, body) = world.send(get_with(uri, &stale)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.len(), size);

    // An empty file gives an empty response, not a hung response.
    let (status, headers, body) = world.send(get("/raw/scratch/empty.bin")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header_of(&headers, header::CONTENT_LENGTH), "0");
    assert!(body.is_empty());

    // A type that a browser runs is sent as a download. A type that a
    // browser only shows can be shown inline. The browser does not sniff or
    // run script from either.
    let (_, headers, body) = world.send(get("/raw/scratch/page.html")).await;
    assert_eq!(body, b"<script>alert(1)</script>");
    assert_eq!(
        header_of(&headers, header::CONTENT_TYPE),
        "application/octet-stream"
    );
    assert!(header_of(&headers, header::CONTENT_DISPOSITION).starts_with("attachment;"));
    assert_eq!(
        header_of(&headers, header::X_CONTENT_TYPE_OPTIONS),
        "nosniff"
    );
    assert_eq!(
        header_of(&headers, header::CONTENT_SECURITY_POLICY),
        "sandbox"
    );
    let (_, headers, _) = world.send(get("/raw/scratch/notes.txt")).await;
    assert_eq!(
        header_of(&headers, header::CONTENT_TYPE),
        "text/plain; charset=utf-8"
    );
    assert!(header_of(&headers, header::CONTENT_DISPOSITION).starts_with("inline;"));

    // A directory has no contents, and a missing file also has none.
    let (status, _, _) = world.send(get("/raw/scratch/docs")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _, _) = world.send(get("/raw/scratch/missing")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    world.stop().await;
}

/// The response gives the length of the file before the body is read. Thus,
/// if the file becomes shorter during a download, the download must not
/// look like a short success.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_shrinks_under_a_download_cuts_it_off() {
    let contents = pattern(MAX_IO_LEN as usize * 5);
    let world = World::permitted("ro", |root| {
        std::fs::write(root.join("big.bin"), &contents).unwrap();
    })
    .await;

    let response = world
        .router
        .clone()
        .oneshot(get("/raw/scratch/big.bin"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // A maximum of two reads are done before the body is received, so the
    // third read is not done yet.
    std::fs::File::options()
        .write(true)
        .open(world.at("big.bin"))
        .unwrap()
        .set_len(0)
        .unwrap();

    let body = timeout(GRACE, to_bytes(response.into_body(), usize::MAX))
        .await
        .expect("the body ends");
    assert!(body.is_err(), "the body read as complete");

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_lands_whole_under_the_name_it_was_sent_with() {
    let world = World::permitted("rw", |root| {
        std::fs::create_dir(root.join("docs")).unwrap();
        std::fs::write(
            root.join("docs/run.sh"),
            b"#!/bin/sh\necho a long old script\n",
        )
        .unwrap();
        std::fs::set_permissions(root.join("docs/run.sh"), PermissionsExt::from_mode(0o750))
            .unwrap();
        std::fs::create_dir(root.join("docs/taken")).unwrap();
    })
    .await;

    // The page of the directory shows the form. It is a plain form that
    // posts to the same URL.
    let (_, _, body) = world.page(get("/v/scratch/docs")).await;
    assert!(
        body.contains(
            r#"<form action="/v/scratch/docs" method="post" enctype="multipart/form-data">"#
        ),
        "{body}"
    );

    // The file is larger than the default body limit of axum, and larger
    // than many writes of the filer. It arrives in pieces that align with
    // neither. All of the file is written, and the browser goes back to the
    // directory.
    let big = pattern(MAX_IO_LEN as usize * 5 + 4321);
    let pieces: Vec<io::Result<Bytes>> = form_body(&[("big.bin", &big)])
        .chunks(100_003)
        .map(|piece| Ok(Bytes::copy_from_slice(piece)))
        .collect();
    let streamed = Body::from_stream(tokio_stream::iter(pieces));
    let (status, headers, _) = world.send(upload_of("/v/scratch/docs", streamed)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(header_of(&headers, header::LOCATION), "/v/scratch/docs");
    assert!(world.on_volume("docs/big.bin") == big);

    // Each file of a form with several files is written, also an empty file.
    // An empty file input in the same form is ignored.
    let (status, _, _) = world
        .send(upload(
            "/v/scratch/docs",
            &[
                ("a.txt", b"a"),
                ("", b""),
                ("empty", b""),
                ("b c.txt", b"bc"),
            ],
        ))
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(world.on_volume("docs/a.txt"), b"a");
    assert_eq!(world.on_volume("docs/empty"), b"");
    assert_eq!(world.on_volume("docs/b c.txt"), b"bc");

    // A write over a longer file leaves none of the old contents. The new
    // file gets the permissions of the old file.
    let (status, _, _) = world
        .send(upload("/v/scratch/docs", &[("run.sh", b"#!/bin/sh\n")]))
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(world.on_volume("docs/run.sh"), b"#!/bin/sh\n");
    let mode = std::fs::metadata(world.at("docs/run.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o750);

    // An upload into the root, from inside the page. The response is the
    // listing, which contains the file.
    let (status, _, body) = world
        .page(htmx(upload("/v/scratch", &[("top.txt", b"top")])))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Uploaded top.txt to scratch:/"), "{body}");
    assert!(body.contains(r#"href="/v/scratch/top.txt""#), "{body}");

    // These incorrect requests return an error and write nothing:
    //  - No file is selected.
    //  - The name is a path.
    //  - The name is the name of a directory.
    //  - The destination directory is a file.
    //  - The destination directory does not exist.
    let refusals = [
        ("/v/scratch/docs", "", StatusCode::UNPROCESSABLE_ENTITY),
        (
            "/v/scratch/docs",
            "../escaped",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        ("/v/scratch/docs", "taken", StatusCode::UNPROCESSABLE_ENTITY),
        (
            "/v/scratch/docs/a.txt",
            "x",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        ("/v/scratch/nowhere", "x", StatusCode::NOT_FOUND),
    ];
    for (uri, name, expected) in refusals {
        let (status, _, body) = world.page(upload(uri, &[(name, b"never")])).await;
        assert_eq!(status, expected, "{uri} {name}: {body}");
    }
    assert!(!world.at("escaped").exists());
    assert!(world.at("docs/taken").is_dir());
    assert_eq!(world.on_volume("docs/a.txt"), b"a");

    // No temporary names of the uploaded files remain.
    assert_eq!(world.partials("docs"), [""; 0]);
    assert_eq!(world.partials(""), [""; 0]);

    world.stop().await;
}

/// If a browser disconnects during an upload (for example, a closed tab or
/// a lost connection), it must not replace a full file with a part of a
/// file.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_cut_off_part_way_leaves_what_was_there() {
    let world = World::permitted("rw", |root| {
        std::fs::write(root.join("report.bin"), b"the old report").unwrap();
    })
    .await;

    // Enough data arrives for a write to the filer. Then the body breaks
    // before the end of the form.
    let whole = form_body(&[("report.bin", &pattern(MAX_IO_LEN as usize * 3))]);
    let (pieces, body) = mpsc::channel::<io::Result<Bytes>>(1);
    let arriving = async {
        for piece in whole[..MAX_IO_LEN as usize * 2].chunks(100_003) {
            pieces
                .send(Ok(Bytes::copy_from_slice(piece)))
                .await
                .unwrap();
        }
        eventually(async || {
            let [partial] = world.partials("").try_into().ok()?;
            (!world.on_volume(&partial).is_empty()).then_some(())
        })
        .await;
        pieces
            .send(Err(io::ErrorKind::ConnectionReset.into()))
            .await
            .unwrap();
    };
    let request = upload_of("/v/scratch", Body::from_stream(ReceiverStream::new(body)));
    let ((status, _, body), ()) = tokio::join!(world.page(request), arriving);
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    assert_eq!(world.on_volume("report.bin"), b"the old report");
    // The server removes the data that arrived, after a short time.
    eventually(async || world.partials("").is_empty().then_some(())).await;
    assert_eq!(world.on_volume("report.bin"), b"the old report");

    // The server also removes the data of an abandoned request, which has
    // no response.
    let (pieces, body) = mpsc::channel::<io::Result<Bytes>>(1);
    let request = upload_of("/v/scratch", Body::from_stream(ReceiverStream::new(body)));
    let abandoned = tokio::spawn(world.router.clone().oneshot(request));
    for piece in whole[..MAX_IO_LEN as usize * 2].chunks(100_003) {
        pieces
            .send(Ok(Bytes::copy_from_slice(piece)))
            .await
            .unwrap();
    }
    eventually(async || (!world.partials("").is_empty()).then_some(())).await;
    abandoned.abort();
    eventually(async || world.partials("").is_empty().then_some(())).await;
    assert_eq!(world.on_volume("report.bin"), b"the old report");

    // Of two files, the file that arrived completely stays, and the page
    // names that file.
    let whole = form_body(&[("first.txt", b"first"), ("second.bin", &pattern(4096))]);
    let (pieces, body) = mpsc::channel::<io::Result<Bytes>>(1);
    let arriving = async {
        let arrived = Bytes::copy_from_slice(&whole[..whole.len() - 2048]);
        pieces.send(Ok(arrived)).await.unwrap();
        eventually(async || world.at("first.txt").exists().then_some(())).await;
        pieces
            .send(Err(io::ErrorKind::ConnectionReset.into()))
            .await
            .unwrap();
    };
    let request = upload_of("/v/scratch", Body::from_stream(ReceiverStream::new(body)));
    let ((status, _, body), ()) = tokio::join!(world.page(request), arriving);
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("uploaded first.txt, but then"), "{body}");
    assert_eq!(world.on_volume("first.txt"), b"first");
    eventually(async || world.partials("").is_empty().then_some(())).await;
    assert!(!world.at("second.bin").exists());

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_forms_make_rename_and_delete_what_a_volume_holds() {
    let world = World::permitted("rw", |root| {
        std::fs::create_dir(root.join("docs")).unwrap();
        std::fs::write(root.join("docs/a.txt"), b"a").unwrap();
        std::fs::write(root.join("docs/b.txt"), b"b").unwrap();
    })
    .await;
    let pushed = |headers: &HeaderMap| {
        headers
            .get("hx-push-url")
            .map(|url| url.to_str().unwrap().to_owned())
    };

    // A new directory shows in the listing from which it was made. The
    // browser stays at the same URL.
    let (status, headers, body) = world
        .page(htmx(new_form("/v/scratch/docs", "dir", "new dir")))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(world.at("docs/new dir").is_dir());
    assert!(body.contains("Made scratch:/docs/new dir"), "{body}");
    assert!(
        body.contains(r#"href="/v/scratch/docs/new%20dir""#),
        "{body}"
    );
    assert_eq!(pushed(&headers), None);
    // A second request for the same name fails because the name exists. A
    // path is not a valid name.
    let (status, _, _) = world
        .page(htmx(new_form("/v/scratch/docs", "dir", "new dir")))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _, _) = world
        .page(htmx(new_form("/v/scratch/docs", "dir", "a/b")))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // A rename moves the browser to the new name of the file.
    let (status, headers, body) = world
        .page(htmx(name_form("PATCH", "/v/scratch/docs/a.txt", "c.txt")))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(pushed(&headers).as_deref(), Some("/v/scratch/docs/c.txt"));
    assert!(!world.at("docs/a.txt").exists());
    assert_eq!(world.on_volume("docs/c.txt"), b"a");
    // A rename to a name that exists is refused, and both files stay.
    let (status, _, body) = world
        .page(htmx(name_form("PATCH", "/v/scratch/docs/c.txt", "b.txt")))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(world.on_volume("docs/b.txt"), b"b");
    assert_eq!(world.on_volume("docs/c.txt"), b"a");
    let (status, _, _) = world
        .page(htmx(name_form("PATCH", "/v/scratch", "elsewhere")))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // A directory that is not empty stays.
    let delete = |uri: &str| htmx(Request::delete(uri).body(Body::empty()).unwrap());
    let (status, _, body) = world.page(delete("/v/scratch/docs")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(world.at("docs").is_dir());

    // The file is deleted, and the browser goes to the directory of the
    // file. If the delete comes from the listing of that directory, the
    // browser URL does not change.
    let (status, headers, body) = world.page(delete("/v/scratch/docs/c.txt")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(pushed(&headers).as_deref(), Some("/v/scratch/docs"));
    assert!(!world.at("docs/c.txt").exists());
    let from_listing = Request::delete("/v/scratch/docs/b.txt")
        .header("hx-request", "true")
        .header("hx-current-url", "http://localhost/v/scratch/docs")
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = world.page(from_listing).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pushed(&headers), None);
    assert!(!world.at("docs/b.txt").exists());

    // An empty directory is also deleted. The root is never deleted.
    let (status, _, _) = world.page(delete("/v/scratch/docs/new%20dir")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = world.page(delete("/v/scratch/docs")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!world.at("docs").exists());
    let (status, _, _) = world.page(delete("/v/scratch")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_text_file_opens_in_the_editor_and_saves() {
    let world = World::permitted("rw", |root| {
        std::fs::write(root.join("dos.txt"), b"one\r\ntwo\r\n").unwrap();
        std::fs::write(root.join("blob.bin"), b"\0\x01").unwrap();
    })
    .await;
    let pushed = |headers: &HeaderMap| {
        headers
            .get("hx-push-url")
            .map(|url| url.to_str().unwrap().to_owned())
    };
    let save = |uri: &str, was: &str, endings: &str, contents: &str| {
        htmx(form(
            "PUT",
            uri,
            &[("was", was), ("endings", endings), ("contents", contents)],
        ))
    };

    // A new file is empty, and the browser goes to its editor.
    let (status, headers, body) = world
        .page(htmx(new_form("/v/scratch", "file", "notes.txt")))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(world.on_volume("notes.txt"), b"");
    assert_eq!(
        pushed(&headers).as_deref(),
        Some("/v/scratch/notes.txt?edit")
    );
    assert!(body.contains("Made scratch:/notes.txt"), "{body}");
    assert!(body.contains(r#"hx-put="/v/scratch/notes.txt""#), "{body}");
    // A second file under the same name is refused, and the file stays.
    let (status, _, _) = world
        .page(htmx(new_form("/v/scratch", "file", "notes.txt")))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A save writes the text, and the editor stays open with the new version.
    let was = hidden(&body, "was");
    let (status, headers, body) = world
        .page(save(
            "/v/scratch/notes.txt",
            &was,
            "lf",
            "hello\r\n<b>world</b>\r\n",
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(world.on_volume("notes.txt"), b"hello\n<b>world</b>\n");
    assert_eq!(pushed(&headers), None);
    assert!(body.contains("Saved scratch:/notes.txt"), "{body}");
    assert!(body.contains("&lt;b&gt;world&lt;/b&gt;"), "{body}");
    let now = hidden(&body, "was");
    assert_ne!(now, was);

    // A save over a version that is not current is refused, and the editor
    // shows the text again. A second save replaces the file.
    std::fs::write(world.at("notes.txt"), b"changed elsewhere").unwrap();
    let (status, _, body) = world
        .page(save("/v/scratch/notes.txt", &now, "lf", "mine"))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(
        body.contains("changed after the editor opened it"),
        "{body}"
    );
    assert!(body.contains("mine"), "{body}");
    assert_eq!(world.on_volume("notes.txt"), b"changed elsewhere");
    let (status, _, _) = world
        .page(save(
            "/v/scratch/notes.txt",
            &hidden(&body, "was"),
            "lf",
            "mine",
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(world.on_volume("notes.txt"), b"mine");

    // The editor keeps the CRLF line ends of a file.
    let (status, _, body) = world.page(get("/v/scratch/dos.txt?edit")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(hidden(&body, "endings"), "crlf");
    let (status, _, _) = world
        .page(save(
            "/v/scratch/dos.txt",
            &hidden(&body, "was"),
            "crlf",
            "one\ntwo\nthree\n",
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(world.on_volume("dos.txt"), b"one\r\ntwo\r\nthree\r\n");

    // The page of a text file links to its editor. A file that is not text
    // has no link, and the editor refuses it.
    let (_, _, body) = world.page(get("/v/scratch/dos.txt")).await;
    assert!(body.contains(r#"href="/v/scratch/dos.txt?edit""#), "{body}");
    let (_, _, body) = world.page(get("/v/scratch/blob.bin")).await;
    assert!(!body.contains("?edit"), "{body}");
    let (status, _, _) = world.page(get("/v/scratch/blob.bin?edit")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_permitted_to_read_only_writes_nothing() {
    let world = World::permitted("ro", |root| {
        std::fs::write(root.join("kept.txt"), b"kept").unwrap();
    })
    .await;

    let (status, _, body) = world
        .page(upload("/v/scratch", &[("kept.txt", b"overwritten")]))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("may only read"), "{body}");
    let (status, _, _) = world.page(new_form("/v/scratch", "dir", "never")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = world
        .page(name_form("PATCH", "/v/scratch/kept.txt", "moved.txt"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let delete = Request::delete("/v/scratch/kept.txt")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = world.page(delete).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, body) = world.page(get("/v/scratch/kept.txt?edit")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains("Save"), "{body}");
    let was = hidden(&body, "was");
    let save = form(
        "PUT",
        "/v/scratch/kept.txt",
        &[
            ("was", &was),
            ("endings", "lf"),
            ("contents", "overwritten"),
        ],
    );
    let (status, _, _) = world.page(save).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    assert_eq!(world.on_volume("kept.txt"), b"kept");
    assert!(!world.at("never").exists());
    assert_eq!(world.partials(""), [""; 0]);

    world.stop().await;
}

/// Each page that a browser has open can post a form here without
/// permission. The filer accepts the contents as writes from this server.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_sent_from_another_sites_page_is_refused() {
    let world = World::permitted("rw", |_| {}).await;
    let from = |site: &str, request: Request<Body>| {
        let (mut parts, body) = request.into_parts();
        parts
            .headers
            .insert("sec-fetch-site", site.parse().unwrap());
        Request::from_parts(parts, body)
    };

    for site in ["cross-site", "same-site"] {
        let forged = from(site, upload("/v/scratch", &[("planted.txt", b"planted")]));
        let (status, _, body) = world.page(forged).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{site}: {body}");
        let forged = from(site, new_form("/v/scratch", "dir", "planted"));
        let (status, _, _) = world.page(forged).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{site}");
    }
    assert!(!world.at("planted.txt").exists());
    assert!(!world.at("planted").exists());

    // The forms of the page itself, and reads from all origins, are accepted.
    let own = from("same-origin", upload("/v/scratch", &[("own.txt", b"own")]));
    let (status, _, _) = world.page(own).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(world.on_volume("own.txt"), b"own");
    let (status, _, _) = world.page(from("cross-site", get("/v/scratch"))).await;
    assert_eq!(status, StatusCode::OK);

    world.stop().await;
}
