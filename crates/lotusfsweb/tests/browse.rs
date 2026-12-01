//! The pages, driven against a real filer serving a real directory, over
//! real iroh endpoints on loopback and a real lotus daemon for the filer
//! to read its grants from: browsing down a volume, fetching a file whole
//! and in ranges, and every write the forms make.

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
use filer_client::{Session, Ticket, proto::fs::MAX_IO_LEN};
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

/// How long a step gets before we call it hung. Generous: this bounds a
/// test failure, it does not measure anything.
const GRACE: Duration = Duration::from_secs(30);

/// What separates the parts of the forms the tests submit.
const BOUNDARY: &str = "----lotusfsweb-test-boundary";

/// A lotus daemon, a filer serving a directory as `scratch`, and the
/// pages over it.
struct World {
    ledger: Client,
    volume: TempDir,
    router: Router,
    endpoint: Endpoint,
    filer: Filer,
    // Held so the keys and the control socket outlive the test.
    _dirs: [TempDir; 3],
    // Held so the daemon's mainloop outlives the test.
    _handle: ServerHandle,
    _join: JoinHandle<()>,
}

/// A `filerd run` in progress.
struct Filer {
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<(), filerd::cli::Error>>,
}

impl World {
    /// A world whose volume `seed` has filled, with the pages' endpoint
    /// not yet permitted on it.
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
        // Whatever port the OS hands out now is free in a moment too.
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
                // Dropped or sent, either stops it.
                let _ = stopped.await;
            })
            .await
        });

        // The ticket, once it names somewhere the filer can be dialled.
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
                .filter(|ticket| !ticket.filer.is_empty())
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

        Self {
            router: lotusfsweb::router(
                &endpoint,
                [Session::new(endpoint.clone(), ticket.volume, ticket.filer)],
            )
            .unwrap(),
            ledger,
            volume,
            endpoint,
            filer: Filer { stop, task },
            _dirs: [lotus_state, filer_state, web_state],
            _handle: handle,
            _join: join,
        }
    }

    /// A world whose volume `seed` has filled and the pages may use at
    /// `mode`, once the filer has heard so.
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

    /// The pages' endpoint id, as an operator lists it.
    fn id(&self) -> String {
        self.endpoint.id().to_z32()
    }

    /// Permits the pages' endpoint on `scratch` at `mode`, as an operator
    /// would in the ledger.
    async fn permit(&self, mode: &str) {
        let client = Value::from_iter([("endpoint_id", self.id()), ("mode", mode.to_owned())]);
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

    /// The names an unfinished upload left in the directory at `path`.
    fn partials(&self, path: &str) -> Vec<String> {
        std::fs::read_dir(self.at(path))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(PARTIAL_SUFFIX))
            .collect()
    }

    /// What the router answered `request` with.
    async fn send(&self, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let answered = async {
            let response = self.router.clone().oneshot(request).await.unwrap();
            let (parts, body) = response.into_parts();
            let body = to_bytes(body, usize::MAX).await.unwrap();
            (parts.status, parts.headers, body.to_vec())
        };
        timeout(GRACE, answered).await.expect("the request returns")
    }

    /// What the router answered `request` with, as the page it is.
    async fn page(&self, request: Request<Body>) -> (StatusCode, HeaderMap, String) {
        let (status, headers, body) = self.send(request).await;
        (
            status,
            headers,
            String::from_utf8(body).expect("the pages are text"),
        )
    }

    /// Stops the filer as a signal would, and closes the pages' endpoint.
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

/// Tries `step` until it yields something, for as long as [`GRACE`].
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

/// `len` bytes no two stretches of which look alike.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// A request from inside the page: what an htmx link or form sends.
fn htmx(request: Request<Body>) -> Request<Body> {
    let (mut parts, body) = request.into_parts();
    parts.headers.insert("hx-request", "true".parse().unwrap());
    Request::from_parts(parts, body)
}

/// A plain navigation to `uri`.
fn get(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

/// A fetch of `uri` with the request header `name` set to `value`.
fn get_with(uri: &str, headers: &[(header::HeaderName, &str)]) -> Request<Body> {
    headers
        .iter()
        .fold(Request::get(uri), |request, (name, value)| {
            request.header(name, *value)
        })
        .body(Body::empty())
        .unwrap()
}

/// A form submission by `method` to `uri` of one field, `name`.
fn name_form(method: &str, uri: &str, name: &str) -> Request<Body> {
    let name: String = name
        .bytes()
        .map(|b| match b {
            b if b.is_ascii_alphanumeric() => (b as char).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect();
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!("name={name}")))
        .unwrap()
}

/// The body of an upload form carrying `files`, each a name and contents.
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

/// The upload form at `uri` submitted with `files` chosen.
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

    // Home needs no filer: it lists the volumes and says who is asking.
    let (status, _, body) = world.page(get("/")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with("<!DOCTYPE html>"), "{body}");
    assert!(body.contains(r#"href="/v/scratch""#), "{body}");
    assert!(body.contains(&world.id()), "{body}");

    // The filer turns the volume's pages away, and the page says what an
    // operator has to list to change that.
    let (status, _, body) = world.page(get("/v/scratch")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("allowed_clients"), "{body}");
    assert!(body.contains(&world.id()), "{body}");

    // A volume no ticket was given for is not there at all.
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

    // The root lists what it holds, a directory marked as one.
    let (status, _, body) = world.page(get("/v/scratch")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(r#"<a href="/v/scratch/docs""#), "{body}");
    assert!(body.contains(">docs/</a>"), "{body}");
    assert!(body.contains("directory · 1"), "{body}");

    // A directory lists its entries in name order, each linked by a URL
    // that survives the characters a name may hold.
    let (status, _, body) = world.page(get("/v/scratch/docs")).await;
    assert_eq!(status, StatusCode::OK);
    let odd = "/v/scratch/docs/50%25%20off%3F%20%231.bin";
    let order: Vec<_> = [odd, "/docs/deep\"", "/docs/latest\"", "/docs/notes.txt\""]
        .iter()
        .map(|link| body.find(link).unwrap_or_else(|| panic!("{link}: {body}")))
        .collect();
    assert!(order.is_sorted(), "{order:?}");
    assert!(body.contains(">latest@</a>"), "{body}");
    // The way back is a link per step.
    assert!(
        body.contains(r#"<a href="/v/scratch" hx-get="/v/scratch" hx-push-url="true">scratch</a>"#),
        "{body}"
    );
    // A client that may only read is offered nothing that writes.
    assert!(body.contains("may only read"), "{body}");
    assert!(!body.contains("<form"), "{body}");
    assert!(!body.contains("hx-delete"), "{body}");

    // A short text file is shown where it stands, as text.
    let (status, _, body) = world.page(get("/v/scratch/docs/notes.txt")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("line one\n&lt;b&gt;two&lt;/b&gt;"), "{body}");
    assert!(
        body.contains(r#"<a href="/raw/scratch/docs/notes.txt" download="notes.txt">"#),
        "{body}"
    );

    // One that is not text is described and offered, not shown.
    let (status, _, body) = world.page(get(odd)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("4 bytes"), "{body}");
    assert!(!body.contains("<pre"), "{body}");

    // A symlink is shown as the link it is.
    let (status, _, body) = world.page(get("/v/scratch/docs/latest")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<code>notes.txt</code>"), "{body}");

    // From inside the page, the pane comes alone with the sidebar beside it.
    let (status, _, body) = world.page(htmx(get("/v/scratch/docs"))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains("<!DOCTYPE"), "{body}");
    assert!(body.contains(r#"hx-swap-oob="outerHTML""#), "{body}");

    // What is not there, and what is no path, say so.
    let (status, _, _) = world.page(get("/v/scratch/docs/missing")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = world.page(get("/v/scratch/docs/../docs")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_is_fetched_whole_or_a_range_at_a_time() {
    // More than two of the filer's reads, and not a whole number of them.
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

    // Whole: every byte, across the filer's reads, and its length said
    // up front.
    let (status, headers, body) = world.send(get(uri)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body == contents, "got {} bytes", body.len());
    assert_eq!(
        header_of(&headers, header::CONTENT_LENGTH),
        size.to_string()
    );
    assert_eq!(header_of(&headers, header::ACCEPT_RANGES), "bytes");
    let etag = header_of(&headers, header::ETAG).to_owned();

    // A range is exactly the bytes it names, wherever the filer's reads
    // happen to fall.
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

    // One that begins past the end cannot be met, and says how long the
    // file is.
    let past = format!("bytes={size}-");
    let (status, headers, body) = world.send(get_with(uri, &[(header::RANGE, &past)])).await;
    assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        header_of(&headers, header::CONTENT_RANGE),
        format!("bytes */{size}")
    );
    assert!(body.is_empty());

    // A range held against the file as it is now is honoured; against
    // another version of it, the whole file answers.
    let resumed = [(header::RANGE, "bytes=5-9"), (header::IF_RANGE, &*etag)];
    let (status, _, body) = world.send(get_with(uri, &resumed)).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(body, contents[5..10]);
    let stale = [(header::RANGE, "bytes=5-9"), (header::IF_RANGE, "\"old\"")];
    let (status, _, body) = world.send(get_with(uri, &stale)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.len(), size);

    // An empty file is an empty answer, not a hung one.
    let (status, headers, body) = world.send(get("/raw/scratch/empty.bin")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header_of(&headers, header::CONTENT_LENGTH), "0");
    assert!(body.is_empty());

    // What a browser would run is handed over as a download; what it
    // only shows may be shown — and neither is ever sniffed or scripted.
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

    // A directory has no contents, and a missing file none either.
    let (status, _, _) = world.send(get("/raw/scratch/docs")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _, _) = world.send(get("/raw/scratch/missing")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    world.stop().await;
}

/// The response says how long the file is before its body is read, so a
/// file that shrinks under a download must not look like a short success.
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
    // At most two reads are ahead of the body being taken: three are not
    // made yet.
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

    // The directory's page offers the form, posted plainly to itself.
    let (_, _, body) = world.page(get("/v/scratch/docs")).await;
    assert!(
        body.contains(
            r#"<form action="/v/scratch/docs" method="post" enctype="multipart/form-data">"#
        ),
        "{body}"
    );

    // A file larger than axum lets a body be by default, and than many of
    // the filer's writes, arriving in pieces that fit neither: all of it
    // lands, and the browser is sent back to the directory.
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

    // Several files in one form each land, an empty one included; a file
    // input left empty beside them is passed over.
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

    // Over a longer file, nothing of the old one is left, and the new
    // one keeps the permissions the old one had.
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

    // Into the root, from inside the page: the listing comes back with
    // the file in it.
    let (status, _, body) = world
        .page(htmx(upload("/v/scratch", &[("top.txt", b"top")])))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Uploaded top.txt to scratch:/"), "{body}");
    assert!(body.contains(r#"href="/v/scratch/top.txt""#), "{body}");

    // What makes no sense says so, and writes nothing: no file chosen, a
    // name that is a path, a name a directory has, a file as the
    // directory, a directory that is not there.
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

    // Nothing is left of the names the files arrived under.
    assert_eq!(world.partials("docs"), [""; 0]);
    assert_eq!(world.partials(""), [""; 0]);

    world.stop().await;
}

/// A browser that goes away part way through — a closed tab, a dropped
/// connection — must not leave half a file where a whole one was.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_cut_off_part_way_leaves_what_was_there() {
    let world = World::permitted("rw", |root| {
        std::fs::write(root.join("report.bin"), b"the old report").unwrap();
    })
    .await;

    // Enough arrives that the filer has been written to, then the body
    // breaks before the form ends.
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
    // What had arrived is cleared away, once the server gets to it.
    eventually(async || world.partials("").is_empty().then_some(())).await;
    assert_eq!(world.on_volume("report.bin"), b"the old report");

    // A request abandoned outright — nothing left to answer — is cleared
    // away the same.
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

    // Of two files, the one that arrived whole stays, and the page says
    // which that was.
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

    // A new directory appears in the listing it was made from, the
    // browser staying where it is.
    let (status, headers, body) = world
        .page(htmx(name_form("POST", "/v/scratch/docs", "new dir")))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(world.at("docs/new dir").is_dir());
    assert!(body.contains("Made scratch:/docs/new dir"), "{body}");
    assert!(
        body.contains(r#"href="/v/scratch/docs/new%20dir""#),
        "{body}"
    );
    assert_eq!(pushed(&headers), None);
    // Twice is a name taken; a path is no name.
    let (status, _, _) = world
        .page(htmx(name_form("POST", "/v/scratch/docs", "new dir")))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _, _) = world
        .page(htmx(name_form("POST", "/v/scratch/docs", "a/b")))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // A rename moves the browser to the new name with the file.
    let (status, headers, body) = world
        .page(htmx(name_form("PATCH", "/v/scratch/docs/a.txt", "c.txt")))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(pushed(&headers).as_deref(), Some("/v/scratch/docs/c.txt"));
    assert!(!world.at("docs/a.txt").exists());
    assert_eq!(world.on_volume("docs/c.txt"), b"a");
    // Onto a name already taken, it is refused and both files stay.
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

    // A directory that still holds something stays.
    let delete = |uri: &str| htmx(Request::delete(uri).body(Body::empty()).unwrap());
    let (status, _, body) = world.page(delete("/v/scratch/docs")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(world.at("docs").is_dir());

    // A file goes, and the browser is left at the directory it was in;
    // deleted from that directory's own listing, it stays there.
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

    // Emptied, a directory goes too; the root never does.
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
    let (status, _, _) = world.page(name_form("POST", "/v/scratch", "never")).await;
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

    assert_eq!(world.on_volume("kept.txt"), b"kept");
    assert!(!world.at("never").exists());
    assert_eq!(world.partials(""), [""; 0]);

    world.stop().await;
}

/// Any page a browser has open can post a form here without asking; the
/// filer would take what it carried as this server's own.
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
        let forged = from(site, name_form("POST", "/v/scratch", "planted"));
        let (status, _, _) = world.page(forged).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{site}");
    }
    assert!(!world.at("planted.txt").exists());
    assert!(!world.at("planted").exists());

    // The page's own forms, and reads from anywhere, go through.
    let own = from("same-origin", upload("/v/scratch", &[("own.txt", b"own")]));
    let (status, _, _) = world.page(own).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(world.on_volume("own.txt"), b"own");
    let (status, _, _) = world.page(from("cross-site", get("/v/scratch"))).await;
    assert_eq!(status, StatusCode::OK);

    world.stop().await;
}
