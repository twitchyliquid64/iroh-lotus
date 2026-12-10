//! `filerd` and `lotusfs` as an operator and a user run them, in one
//! process: each command is parsed from its arguments and run through the
//! same code its binary runs, against a real lotus daemon over its control
//! socket and real iroh endpoints on loopback.
//!
//! Nothing is mounted, so nothing is needed of the host. What a mount
//! would do is covered a layer down: the FUSE layer is driven directly,
//! as the kernel would drive it.

use std::{
    net::UdpSocket,
    sync::Arc,
    time::{Duration, Instant},
};

use clap::Parser;
use filer_client::{
    Session, Ticket,
    proto::{
        Close, VolumeName,
        fs::{Create, Errno, Kind, Lookup, MAX_IO_LEN, Mkdir, Request, Unlink},
    },
};
use filer_ledger::Ledger;
use lotus_sdk::{Client, NamespaceKey, Value};
use lotusd::{Core, IfInitialized, Server, ServerHandle};
use lotusfs::fuse::Volume;
use tempfile::TempDir;
use tokio::{net::UnixListener, sync::oneshot, task::JoinHandle, time::timeout};

/// How long a step gets before we call it hung. Generous: this bounds a
/// test failure, it does not measure anything.
const GRACE: Duration = Duration::from_secs(30);

/// The inode number of a volume's root.
const ROOT: u64 = 1;

/// A lotus daemon, a directory to serve, and somewhere for a filer and a
/// client to keep their keys.
struct World {
    ledger: Client,
    lotus_state: TempDir,
    volume: TempDir,
    filer_state: TempDir,
    client_state: TempDir,
    /// The loopback port the filer binds, the same across restarts so a
    /// ticket made before one is good after it.
    port: u16,
    // Held so the daemon's mainloop outlives the test.
    _handle: ServerHandle,
    _join: JoinHandle<()>,
}

/// A `filerd run` in progress.
struct Filer {
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<(), filerd::cli::Error>>,
}

impl Filer {
    /// Stops the filer as a signal would, and waits for the command to
    /// return.
    async fn stop(self) {
        self.stop.send(()).unwrap();
        timeout(GRACE, self.task).await.unwrap().unwrap().unwrap();
    }
}

impl World {
    async fn new() -> Self {
        let lotus_state = TempDir::new().unwrap();
        let core = Core::create_in_state_dir(lotus_state.path().to_path_buf(), IfInitialized::Fail)
            .await
            .unwrap();
        let listener = UnixListener::bind(lotus_sdk::socket_in(lotus_state.path())).unwrap();
        let (handle, join) = Server::new(core, listener).unwrap().run().await;
        let port = free_port();
        Self {
            ledger: Client::in_state_dir(lotus_state.path()),
            lotus_state,
            volume: TempDir::new().unwrap(),
            filer_state: TempDir::new().unwrap(),
            client_state: TempDir::new().unwrap(),
            port,
            _handle: handle,
            _join: join,
        }
    }

    fn filerd_cli(&self, args: &[&str]) -> filerd::cli::Cli {
        filerd::cli::Cli::try_parse_from(
            [
                "filerd",
                "--lotus-state-dir",
                self.lotus_state.path().to_str().unwrap(),
            ]
            .into_iter()
            .chain(args.iter().copied()),
        )
        .unwrap()
    }

    fn lotusfs_cli(&self, args: &[&str]) -> lotusfs::cli::Cli {
        lotusfs::cli::Cli::try_parse_from(
            [
                "lotusfs",
                "--state-dir",
                self.client_state.path().to_str().unwrap(),
                "--lotus-state-dir",
                self.lotus_state.path().to_str().unwrap(),
                "--relay",
                "none",
            ]
            .into_iter()
            .chain(args.iter().copied()),
        )
        .unwrap()
    }

    /// Runs a `filerd` command that returns, and gives what it printed.
    async fn filerd(&self, args: &[&str]) -> Result<String, filerd::cli::Error> {
        let mut out = Vec::new();
        filerd::cli::execute(self.filerd_cli(args), &mut out, std::future::pending()).await?;
        Ok(String::from_utf8(out).unwrap())
    }

    /// Runs a `lotusfs` command that returns, and gives what it printed.
    async fn lotusfs(&self, args: &[&str]) -> Result<String, lotusfs::cli::Error> {
        self.lotusfs_fed(args, b"").await
    }

    /// Runs a `lotusfs` command that returns with `stdin` as its standard
    /// input, and gives what it printed.
    async fn lotusfs_fed(
        &self,
        args: &[&str],
        stdin: &[u8],
    ) -> Result<String, lotusfs::cli::Error> {
        let mut out = Vec::new();
        let run = lotusfs::cli::execute(
            self.lotusfs_cli(args),
            stdin,
            &mut out,
            std::future::pending(),
        );
        timeout(GRACE, run).await.expect("the command returns")?;
        Ok(String::from_utf8(out).unwrap())
    }

    /// Starts `filerd run` serving the volume as `scratch`.
    fn start_filer(&self) -> Filer {
        self.start_filer_on(self.port)
    }

    /// Starts `filerd run` serving the volume as `scratch`, bound to
    /// `port` on loopback.
    fn start_filer_on(&self, port: u16) -> Filer {
        let bind = format!("127.0.0.1:{port}");
        let cli = self.filerd_cli(&[
            "run",
            "--volume",
            &format!("scratch={}", self.volume.path().display()),
            "--state-dir",
            self.filer_state.path().to_str().unwrap(),
            "--relay",
            "none",
            "--bind",
            &bind,
            "--settle",
            "0.1",
        ]);
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            filerd::cli::execute(cli, &mut std::io::sink(), async {
                // Dropped or sent, either stops it.
                let _ = stopped.await;
            })
            .await
        });
        Filer { stop, task }
    }

    /// This client's endpoint id, as `lotusfs id` prints it.
    async fn client_id(&self) -> String {
        self.lotusfs(&["id"]).await.unwrap().trim().to_owned()
    }

    /// Permits this client on `scratch` at `mode`, as an operator would
    /// in the ledger.
    async fn permit(&self, mode: &str) {
        let client = Value::from_iter([
            ("endpoint_id", self.client_id().await),
            ("mode", mode.to_owned()),
        ]);
        let written = self
            .ledger
            .set(
                NamespaceKey::try_new("filers").unwrap(),
                "scratch.allowed_clients"
                    .parse::<lotus_sdk::SubkeyPath>()
                    .unwrap(),
                Value::from_iter([("laptop", client)]),
            )
            .await;
        written.expect("the ledger takes the client");
    }

    /// The ticket `filerd ticket scratch` prints, once it names somewhere
    /// the filer can be dialled.
    async fn ticket(&self) -> String {
        let listed = |ticket: &str| {
            ticket
                .parse::<Ticket>()
                .is_ok_and(|ticket| !ticket.filer.is_empty())
        };
        eventually(async || {
            self.filerd(&["ticket", "scratch"])
                .await
                .ok()
                .map(|ticket| ticket.trim().to_owned())
                .filter(|ticket| listed(ticket))
        })
        .await
    }

    /// The line `lotusfs ls` prints for the file at `path` in the volume,
    /// listed as `name`: its permissions and size are the backing
    /// filesystem's, which the test does not decide.
    fn line(&self, kind: char, path: &str, name: &str) -> String {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(self.volume.path().join(path)).unwrap();
        format!(
            "{kind}{:04o} {:>12} {name}",
            meta.mode() & 0o7777,
            meta.len()
        )
    }

    /// Runs a `lotusfs` command until the filer admits it: what an
    /// operator writes to the ledger takes a moment to reach the filer.
    async fn admitted(&self, args: &[&str]) -> String {
        eventually(async || self.lotusfs(args).await.ok()).await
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

/// A free loopback UDP port: whatever the OS hands out now is free in a
/// moment too.
fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn scratch() -> VolumeName {
    VolumeName::try_new("scratch").unwrap()
}

/// A session for the volume `ticket` names, at the address it names.
fn ticket_session(endpoint: &iroh::Endpoint, ticket: &str) -> Session {
    let ticket: Ticket = ticket.parse().unwrap();
    Session::new(endpoint.clone(), ticket.volume, ticket.filer)
}

fn name(text: &str) -> filer_client::proto::fs::Name {
    filer_client::proto::fs::Name::try_new(text).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_volume_goes_from_served_to_read_through_the_commands() {
    let world = World::new().await;
    std::fs::write(world.volume.path().join("seed.txt"), b"from the filer\n").unwrap();
    std::fs::create_dir(world.volume.path().join("docs")).unwrap();
    std::fs::write(world.volume.path().join("docs/a"), b"a").unwrap();
    let filer = world.start_filer();

    // The filer claims the volume, and any node can print its ticket.
    let ticket = world.ticket().await;
    assert!(ticket.starts_with("lotusfs1"), "{ticket}");

    // A client the ledger does not list is refused, ticket or no.
    let refused = world.lotusfs(&["ls", &ticket]).await.unwrap_err();
    assert!(
        matches!(
            refused,
            lotusfs::cli::Error::Filer(filer_client::Error::Refused(Close::NotPermitted))
        ),
        "{refused:?}"
    );

    // Listed, it reads.
    world.permit("ro").await;
    let listing = world.admitted(&["ls", &ticket]).await;
    assert_eq!(
        listing.lines().collect::<Vec<_>>(),
        [
            world.line('d', "docs", "docs"),
            world.line('-', "seed.txt", "seed.txt")
        ]
    );
    assert_eq!(
        world.lotusfs(&["ls", &ticket, "docs"]).await.unwrap(),
        format!("{}\n", world.line('-', "docs/a", "a"))
    );
    assert_eq!(
        world.lotusfs(&["cat", &ticket, "/seed.txt"]).await.unwrap(),
        "from the filer\n"
    );

    // And what makes no sense says so.
    assert!(matches!(
        world.lotusfs(&["cat", &ticket, "docs"]).await,
        Err(lotusfs::cli::Error::IsDir { .. })
    ));
    assert!(matches!(
        world.lotusfs(&["cat", &ticket, "missing"]).await,
        Err(lotusfs::cli::Error::Filer(_))
    ));

    filer.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn put_writes_stdin_or_a_local_file_into_a_volume() {
    use std::os::unix::fs::PermissionsExt;

    let world = World::new().await;
    std::fs::create_dir(world.volume.path().join("docs")).unwrap();
    let filer = world.start_filer();
    let ticket = world.ticket().await;
    world.permit("rw").await;
    world.admitted(&["ls", &ticket]).await;
    let on_volume = |path: &str| std::fs::read(world.volume.path().join(path)).unwrap();

    // From standard input, more than one request carries.
    let big: Vec<u8> = (0..MAX_IO_LEN as usize * 2 + 17)
        .map(|i| (i % 251) as u8)
        .collect();
    world
        .lotusfs_fed(&["put", &ticket, "docs/big"], &big)
        .await
        .unwrap();
    assert!(on_volume("docs/big") == big);

    // Over a longer file, nothing of it is left.
    world
        .lotusfs_fed(&["put", &ticket, "/docs/big"], b"short")
        .await
        .unwrap();
    assert_eq!(on_volume("docs/big"), b"short");

    // `-` is standard input too, and an empty one makes an empty file.
    world
        .lotusfs_fed(&["put", &ticket, "empty", "-"], b"")
        .await
        .unwrap();
    assert_eq!(on_volume("empty"), b"");

    // A local file keeps its permissions, and goes into a directory
    // under its own name.
    let local = TempDir::new().unwrap();
    let script = local.path().join("run.sh");
    std::fs::write(&script, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o750)).unwrap();
    world
        .lotusfs(&["put", &ticket, "docs/", script.to_str().unwrap()])
        .await
        .unwrap();
    assert_eq!(on_volume("docs/run.sh"), b"#!/bin/sh\n");
    let mode = std::fs::metadata(world.volume.path().join("docs/run.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o750);
    world
        .lotusfs(&["put", &ticket, "copy", script.to_str().unwrap()])
        .await
        .unwrap();
    assert_eq!(on_volume("copy"), b"#!/bin/sh\n");

    // What makes no sense says so, and writes nothing.
    assert!(matches!(
        world.lotusfs_fed(&["put", &ticket, "docs"], b"x").await,
        Err(lotusfs::cli::Error::IsDir { .. })
    ));
    let missing = local.path().join("missing");
    assert!(matches!(
        world
            .lotusfs(&["put", &ticket, "never", missing.to_str().unwrap()])
            .await,
        Err(lotusfs::cli::Error::Input { .. })
    ));
    assert!(!world.volume.path().join("never").exists());
    assert!(matches!(
        world
            .lotusfs_fed(&["put", &ticket, "nowhere/x"], b"x")
            .await,
        Err(lotusfs::cli::Error::Filer(_))
    ));

    // A client permitted to read only is refused.
    world.permit("ro").await;
    let refused = eventually(async || {
        world
            .lotusfs_fed(&["put", &ticket, "empty"], b"x")
            .await
            .err()
    })
    .await;
    assert!(
        matches!(
            refused,
            lotusfs::cli::Error::Filer(ref e) if e.errno() == Some(Errno::ReadOnly)
        ),
        "{refused:?}"
    );
    assert_eq!(on_volume("empty"), b"");

    filer.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn put_from_a_list_writes_each_file_under_the_directory() {
    use std::os::unix::fs::PermissionsExt;

    let world = World::new().await;
    let filer = world.start_filer();
    let ticket = world.ticket().await;
    world.permit("rw").await;
    world.admitted(&["ls", &ticket]).await;
    let on_volume = |path: &str| std::fs::read(world.volume.path().join(path)).unwrap();

    let local = TempDir::new().unwrap();
    let base = local.path().to_str().unwrap();
    std::fs::create_dir_all(local.path().join("crate/src")).unwrap();
    std::fs::create_dir(local.path().join("empty")).unwrap();
    std::fs::write(local.path().join("index.html"), b"<html>").unwrap();
    std::fs::write(local.path().join("crate/src/lib.rs.html"), b"lib").unwrap();
    let script = local.path().join("crate/run.sh");
    std::fs::write(&script, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o750)).unwrap();

    // As `find .` lists them: `./`-led, a directory among them, the
    // destination missing, and more files than run at once.
    let list = b"./index.html\n./crate/src/lib.rs.html\n./crate/run.sh\n./empty\n";
    let printed = world
        .lotusfs_fed(
            &["put", "--from", "-", "-j", "2", &ticket, "docs/v1", base],
            list,
        )
        .await
        .unwrap();
    assert_eq!(on_volume("docs/v1/index.html"), b"<html>");
    assert_eq!(on_volume("docs/v1/crate/src/lib.rs.html"), b"lib");
    assert_eq!(on_volume("docs/v1/crate/run.sh"), b"#!/bin/sh\n");
    let mode = std::fs::metadata(world.volume.path().join("docs/v1/crate/run.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o750);
    assert!(world.volume.path().join("docs/v1/empty").is_dir());

    // Each step is printed once; the files in the order they finished.
    let mut lines: Vec<&str> = printed.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "/docs/",
            "/docs/v1/",
            "/docs/v1/crate/",
            "/docs/v1/crate/run.sh",
            "/docs/v1/crate/src/",
            "/docs/v1/crate/src/lib.rs.html",
            "/docs/v1/empty/",
            "/docs/v1/index.html",
        ]
    );

    // Again, from a NUL-separated list file: only what changed is sent,
    // and no directory is reported made.
    std::fs::write(local.path().join("index.html"), b"<html>2").unwrap();
    let list_file = TempDir::new().unwrap();
    let list = list_file.path().join("list");
    std::fs::write(&list, b"index.html\0crate/src/lib.rs.html\0").unwrap();
    let printed = world
        .lotusfs(&[
            "put",
            "--from",
            list.to_str().unwrap(),
            "-0",
            &ticket,
            "/docs/v1/",
            base,
        ])
        .await
        .unwrap();
    assert_eq!(on_volume("docs/v1/index.html"), b"<html>2");
    assert_eq!(printed, "/docs/v1/index.html\n");

    // Under --json every file is reported, with what was done to it: a
    // file whose contents the filer holds is not sent again, only given
    // its mode.
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(local.path().join("crate/src/lib.rs.html"), b"lib2").unwrap();
    let printed = world
        .lotusfs_fed(
            &["put", "--json", "--from", "-", &ticket, "docs/v1", base],
            b"index.html\ncrate/run.sh\ncrate/src/lib.rs.html\n",
        )
        .await
        .unwrap();
    let mut actions: Vec<(String, String)> = printed
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .map(|step| {
            (
                step["path"].as_str().unwrap().to_owned(),
                step["action"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    actions.sort_unstable();
    assert_eq!(
        actions,
        [
            ("/docs/v1/crate/run.sh".to_owned(), "touched".to_owned()),
            (
                "/docs/v1/crate/src/lib.rs.html".to_owned(),
                "wrote".to_owned()
            ),
            ("/docs/v1/index.html".to_owned(), "kept".to_owned()),
        ]
    );
    let mode = std::fs::metadata(world.volume.path().join("docs/v1/crate/run.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    assert_eq!(on_volume("docs/v1/crate/src/lib.rs.html"), b"lib2");

    // A path that climbs out, or a file that is not there, is refused
    // before anything is written.
    for (list, refused) in [
        (&b"index.html\n../escape\n"[..], "climbs"),
        (b"index.html\n/etc/passwd\n", "absolute"),
        (b"index.html\nmissing\n", "missing"),
    ] {
        let failed = world
            .lotusfs_fed(&["put", "--from", "-", &ticket, "never", base], list)
            .await;
        assert!(
            matches!(
                failed,
                Err(lotusfs::cli::Error::Unlistable(_) | lotusfs::cli::Error::Input { .. })
            ),
            "{refused}: {failed:?}"
        );
    }
    assert!(!world.volume.path().join("never").exists());

    // A failed write names the file it was putting.
    std::fs::write(local.path().join("index.html"), b"<html>3").unwrap();
    world.permit("ro").await;
    let refused = eventually(async || {
        world
            .lotusfs_fed(
                &["put", "--from", "-", &ticket, "docs/v1", base],
                b"index.html\n",
            )
            .await
            .err()
    })
    .await;
    assert!(
        matches!(
            refused,
            lotusfs::cli::Error::Listed { ref path, .. } if path == "/docs/v1/index.html"
        ),
        "{refused:?}"
    );
    assert_eq!(refused.errno(), Some(Errno::ReadOnly));

    filer.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn put_of_several_local_files_sends_only_what_changed() {
    let world = World::new().await;
    let filer = world.start_filer();
    let ticket = world.ticket().await;
    world.permit("rw").await;
    world.admitted(&["ls", &ticket]).await;
    let on_volume = |path: &str| std::fs::read(world.volume.path().join(path)).unwrap();

    let local = TempDir::new().unwrap();
    let at = |name: &str| local.path().join(name);
    std::fs::create_dir(at("sub")).unwrap();
    std::fs::write(at("a.txt"), b"alpha").unwrap();
    std::fs::write(at("sub/b.txt"), b"beta").unwrap();
    let (a, b) = (
        at("a.txt").to_str().unwrap().to_owned(),
        at("sub/b.txt").to_str().unwrap().to_owned(),
    );

    // Into a directory made for them, each under its own name.
    let printed = world
        .lotusfs(&["put", &ticket, "out/new", &a, &b])
        .await
        .unwrap();
    assert_eq!(on_volume("out/new/a.txt"), b"alpha");
    assert_eq!(on_volume("out/new/b.txt"), b"beta");
    let mut lines: Vec<&str> = printed.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        ["/out/", "/out/new/", "/out/new/a.txt", "/out/new/b.txt"]
    );

    // Again, with one changed: only that one is sent.
    std::fs::write(at("a.txt"), b"alpha2").unwrap();
    let printed = world
        .lotusfs(&["put", &ticket, "out/new", &a, &b])
        .await
        .unwrap();
    assert_eq!(printed, "/out/new/a.txt\n");
    assert_eq!(on_volume("out/new/a.txt"), b"alpha2");

    // One alone, unchanged, under another name: sent, then kept.
    for action in ["wrote", "kept"] {
        let printed = world
            .lotusfs(&["put", "--json", &ticket, "out/renamed", &b])
            .await
            .unwrap();
        let step: serde_json::Value = serde_json::from_str(&printed).unwrap();
        assert_eq!(
            (step["path"].as_str(), step["action"].as_str()),
            (Some("/out/renamed"), Some(action))
        );
    }
    assert_eq!(on_volume("out/renamed"), b"beta");

    // What makes no sense says so before the volume is touched.
    std::fs::write(at("b.txt"), b"another beta").unwrap();
    let other_b = at("b.txt").to_str().unwrap().to_owned();
    let sub = at("sub").to_str().unwrap().to_owned();
    for (args, what) in [
        (vec![a.as_str(), "-"], "standard input among files"),
        (vec![b.as_str(), other_b.as_str()], "two files of one name"),
        (vec![a.as_str(), sub.as_str()], "a directory"),
    ] {
        let failed = world
            .lotusfs(&[&["put", &ticket, "never"][..], &args].concat())
            .await;
        assert!(
            matches!(
                failed,
                Err(lotusfs::cli::Error::StdinAmongFiles
                    | lotusfs::cli::Error::Collides { .. }
                    | lotusfs::cli::Error::Input { .. })
            ),
            "{what}: {failed:?}"
        );
    }
    assert!(!world.volume.path().join("never").exists());
    assert!(matches!(
        world
            .lotusfs(&["put", "--from", "-", &ticket, "never", &a, &b])
            .await,
        Err(lotusfs::cli::Error::ManyBases)
    ));

    filer.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mkdir_makes_a_directory_and_with_parents_the_way_to_it() {
    let world = World::new().await;
    std::fs::write(world.volume.path().join("file"), b"").unwrap();
    let filer = world.start_filer();
    let ticket = world.ticket().await;
    world.permit("rw").await;
    world.admitted(&["ls", &ticket]).await;
    let is_dir = |path: &str| world.volume.path().join(path).is_dir();
    let errno = |result: Result<String, lotusfs::cli::Error>| match result {
        Err(lotusfs::cli::Error::Filer(e)) => e.errno(),
        other => panic!("{other:?}"),
    };

    world.lotusfs(&["mkdir", &ticket, "/docs"]).await.unwrap();
    assert!(is_dir("docs"));
    world.lotusfs(&["mkdir", &ticket, "docs/a/"]).await.unwrap();
    assert!(is_dir("docs/a"));

    // Without --parents, a missing parent or a name taken is a failure.
    assert_eq!(
        errno(world.lotusfs(&["mkdir", &ticket, "x/y"]).await),
        Some(Errno::NotFound)
    );
    assert!(!world.volume.path().join("x").exists());
    assert_eq!(
        errno(world.lotusfs(&["mkdir", &ticket, "docs"]).await),
        Some(Errno::Exists)
    );
    assert_eq!(
        errno(world.lotusfs(&["mkdir", &ticket, "/"]).await),
        Some(Errno::Exists)
    );

    // With it, the way is made and what is there already is fine.
    world
        .lotusfs(&["mkdir", &ticket, "-p", "docs/a/b/c"])
        .await
        .unwrap();
    assert!(is_dir("docs/a/b/c"));
    world
        .lotusfs(&["mkdir", &ticket, "--parents", "docs/a"])
        .await
        .unwrap();
    world.lotusfs(&["mkdir", &ticket, "-p", "/"]).await.unwrap();

    // But a file in the way is not a directory.
    assert_eq!(
        errno(world.lotusfs(&["mkdir", &ticket, "-p", "file/sub"]).await),
        Some(Errno::NotDir)
    );
    assert_eq!(
        errno(world.lotusfs(&["mkdir", &ticket, "-p", "file"]).await),
        Some(Errno::NotDir)
    );

    // A client permitted to read only is refused.
    world.permit("ro").await;
    let refused =
        eventually(async || world.lotusfs(&["mkdir", &ticket, "never"]).await.err()).await;
    assert!(
        matches!(
            refused,
            lotusfs::cli::Error::Filer(ref e) if e.errno() == Some(Errno::ReadOnly)
        ),
        "{refused:?}"
    );
    assert!(!world.volume.path().join("never").exists());

    filer.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rm_removes_a_file_but_not_a_directory() {
    let world = World::new().await;
    let at = |path: &str| world.volume.path().join(path);
    std::fs::create_dir(at("docs")).unwrap();
    std::fs::write(at("docs/a"), b"a").unwrap();
    std::fs::write(at("kept"), b"kept").unwrap();
    std::os::unix::fs::symlink("kept", at("link")).unwrap();
    let filer = world.start_filer();
    let ticket = world.ticket().await;
    world.permit("rw").await;
    world.admitted(&["ls", &ticket]).await;

    world.lotusfs(&["rm", &ticket, "/docs/a"]).await.unwrap();
    assert!(!at("docs/a").exists());

    // A symlink goes, and what it named stays.
    world.lotusfs(&["rm", &ticket, "link"]).await.unwrap();
    assert!(at("link").symlink_metadata().is_err());
    assert_eq!(std::fs::read(at("kept")).unwrap(), b"kept");

    // A directory, the root among them, is refused and stays.
    for dir in ["docs", "/"] {
        assert!(matches!(
            world.lotusfs(&["rm", &ticket, dir]).await,
            Err(lotusfs::cli::Error::IsDir { .. })
        ));
    }
    assert!(at("docs").is_dir());

    let missing = world.lotusfs(&["rm", &ticket, "docs/a"]).await.unwrap_err();
    assert!(
        matches!(
            missing,
            lotusfs::cli::Error::Filer(ref e) if e.errno() == Some(Errno::NotFound)
        ),
        "{missing:?}"
    );

    // A client permitted to read only is refused.
    world.permit("ro").await;
    let refused = eventually(async || world.lotusfs(&["rm", &ticket, "kept"]).await.err()).await;
    assert!(
        matches!(
            refused,
            lotusfs::cli::Error::Filer(ref e) if e.errno() == Some(Errno::ReadOnly)
        ),
        "{refused:?}"
    );
    assert!(at("kept").exists());

    filer.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rmdir_removes_an_empty_directory_and_nothing_else() {
    let world = World::new().await;
    let at = |path: &str| world.volume.path().join(path);
    std::fs::create_dir_all(at("full/empty")).unwrap();
    std::fs::write(at("file"), b"").unwrap();
    let filer = world.start_filer();
    let ticket = world.ticket().await;
    world.permit("rw").await;
    world.admitted(&["ls", &ticket]).await;
    let errno = |result: Result<String, lotusfs::cli::Error>| result.unwrap_err().errno();

    world
        .lotusfs(&["rmdir", &ticket, "full/empty/"])
        .await
        .unwrap();
    assert!(!at("full/empty").exists());

    assert_eq!(
        errno(world.lotusfs(&["rmdir", &ticket, "missing"]).await),
        Some(Errno::NotFound)
    );
    assert_eq!(
        errno(world.lotusfs(&["rmdir", &ticket, "file"]).await),
        Some(Errno::NotDir)
    );
    assert!(at("file").exists());
    std::fs::write(at("full/kept"), b"").unwrap();
    assert_eq!(
        errno(world.lotusfs(&["rmdir", &ticket, "full"]).await),
        Some(Errno::NotEmpty)
    );
    assert!(at("full/kept").exists());
    assert!(matches!(
        world.lotusfs(&["rmdir", &ticket, "/"]).await,
        Err(lotusfs::cli::Error::RemoveRoot)
    ));

    filer.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn chmod_sets_the_permissions_it_is_given() {
    use std::os::unix::fs::PermissionsExt;

    let world = World::new().await;
    let at = |path: &str| world.volume.path().join(path);
    std::fs::create_dir(at("docs")).unwrap();
    std::fs::write(at("docs/run.sh"), b"").unwrap();
    let filer = world.start_filer();
    let ticket = world.ticket().await;
    world.permit("rw").await;
    world.admitted(&["ls", &ticket]).await;
    let mode = |path: &str| std::fs::metadata(at(path)).unwrap().permissions().mode() & 0o7777;

    world
        .lotusfs(&["chmod", &ticket, "750", "docs/run.sh"])
        .await
        .unwrap();
    assert_eq!(mode("docs/run.sh"), 0o750);
    world
        .lotusfs(&["chmod", &ticket, "0700", "docs"])
        .await
        .unwrap();
    assert_eq!(mode("docs"), 0o700);

    // A mode that is not octal is refused before anything is asked.
    assert!(
        lotusfs::cli::Cli::try_parse_from(["lotusfs", "chmod", "scratch", "u+x", "docs"]).is_err()
    );

    filer.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn every_command_reports_in_json_when_asked() {
    use serde_json::{Value as Json, json};

    let world = World::new().await;
    let at = |path: &str| world.volume.path().join(path);
    std::fs::write(at("bin"), [0xff, 0x00]).unwrap();
    let filer = world.start_filer();
    let ticket = world.ticket().await;
    world.permit("rw").await;
    world.admitted(&["ls", &ticket]).await;
    let parse = |out: String| -> Json {
        assert_eq!(out.lines().count(), 1, "{out}");
        serde_json::from_str(&out).unwrap()
    };
    let run = async |args: &[&str]| parse(world.lotusfs(args).await.unwrap());

    let id = run(&["id", "--json"]).await;
    assert_eq!(id, json!({"endpoint_id": world.client_id().await}));

    let made = run(&["mkdir", "--json", &ticket, "-p", "docs/a"]).await;
    assert_eq!(
        (&made["path"], &made["created"], &made["kind"]),
        (&json!("/docs/a"), &json!(true), &json!("dir"))
    );
    let again = run(&["mkdir", "--json", &ticket, "-p", "docs/a"]).await;
    assert_eq!(again["created"], json!(false));

    // A failure, too, reported as `lotusfs` reports it on standard error.
    let refused = world
        .lotusfs_fed(&["put", "--json", &ticket, "docs/a/"], b"")
        .await
        .unwrap_err();
    let mut out = Vec::new();
    refused.report(lotusfs::Format::Json, &mut out).unwrap();
    let put = parse(String::from_utf8(out).unwrap());
    assert_eq!(put["errno"], json!("is_dir"));
    assert_eq!(put["error"], json!("docs/a/ is a directory"));

    let put = parse(
        world
            .lotusfs_fed(&["put", "--json", &ticket, "docs/a/note"], b"hello\n")
            .await
            .unwrap(),
    );
    assert_eq!(
        (&put["path"], &put["kind"], &put["size"]),
        (&json!("/docs/a/note"), &json!("file"), &json!(6))
    );
    assert!(put["mtime"].as_str().unwrap().ends_with('Z'), "{put}");

    let changed = run(&["chmod", "--json", &ticket, "600", "docs/a/note"]).await;
    assert_eq!(changed["mode"], json!("0600"));

    let listing = run(&["ls", "--json", &ticket, "docs/a"]).await;
    assert_eq!(listing[0]["name"], json!("note"));
    assert_eq!(listing[0]["mode"], json!("0600"));
    assert_eq!(listing.as_array().unwrap().len(), 1);

    let text = run(&["cat", "--json", &ticket, "docs/a/note"]).await;
    assert_eq!(
        (&text["path"], &text["encoding"], &text["content"]),
        (&json!("/docs/a/note"), &json!("utf8"), &json!("hello\n"))
    );
    let binary = run(&["cat", "--json", &ticket, "bin"]).await;
    assert_eq!(
        (&binary["encoding"], &binary["content"]),
        (&json!("base64"), &json!("/wA="))
    );

    let removed = run(&["rm", "--json", &ticket, "docs/a/note"]).await;
    assert_eq!(removed, json!({"removed": "/docs/a/note"}));
    let removed = run(&["rmdir", "--json", &ticket, "/docs/a"]).await;
    assert_eq!(removed, json!({"removed": "/docs/a"}));

    filer.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ls_json_lists_a_directory_or_describes_a_file() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use serde_json::{Value as Json, json};

    let world = World::new().await;
    let at = |path: &str| world.volume.path().join(path);
    std::fs::create_dir_all(at("docs/empty")).unwrap();
    std::fs::write(at("docs/notes.txt"), b"twelve bytes").unwrap();
    std::fs::set_permissions(at("docs/notes.txt"), std::fs::Permissions::from_mode(0o640)).unwrap();
    std::os::unix::fs::symlink("notes.txt", at("docs/link")).unwrap();
    let filer = world.start_filer();
    let ticket = world.ticket().await;
    world.permit("ro").await;
    world.admitted(&["ls", &ticket]).await;
    let ls = async |path: &str| -> Json {
        serde_json::from_str(
            &world
                .lotusfs(&["ls", "--json", &ticket, path])
                .await
                .unwrap(),
        )
        .unwrap()
    };
    // What the backing filesystem says of `path`, as an entry shows it.
    let backing = |path: &str| {
        let meta = std::fs::symlink_metadata(at(path)).unwrap();
        (
            json!(format!("{:04o}", meta.mode() & 0o7777)),
            json!(meta.len()),
        )
    };

    // A directory: every entry, in name order, each with its kind and
    // what the backing filesystem holds.
    let listing = ls("docs").await;
    let entries = listing.as_array().unwrap();
    let shown: Vec<_> = entries
        .iter()
        .map(|entry| {
            (
                entry["name"].as_str().unwrap(),
                entry["kind"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        shown,
        [("empty", "dir"), ("link", "symlink"), ("notes.txt", "file")]
    );
    entries.iter().for_each(|entry| {
        let path = format!("docs/{}", entry["name"].as_str().unwrap());
        assert_eq!(
            (entry["mode"].clone(), entry["size"].clone()),
            backing(&path),
            "{entry}"
        );
        assert!(entry["mtime"].as_str().unwrap().ends_with('Z'), "{entry}");
    });
    assert_eq!(entries[2]["mode"], json!("0640"));
    assert_eq!(entries[2]["size"], json!(12));

    // A file: one entry, named as it was asked for.
    let file = ls("/docs/notes.txt").await;
    assert_eq!(file.as_array().unwrap().len(), 1);
    assert_eq!(file[0]["name"], json!("/docs/notes.txt"));
    assert_eq!(file[0]["kind"], json!("file"));

    // An empty directory is an empty array, not nothing.
    assert_eq!(ls("docs/empty").await, json!([]));

    // A path that leads nowhere fails, and says why.
    let missing = world
        .lotusfs(&["ls", "--json", &ticket, "docs/missing"])
        .await
        .unwrap_err();
    let mut out = Vec::new();
    missing.report(lotusfs::Format::Json, &mut out).unwrap();
    let failure: Json = serde_json::from_slice(&out).unwrap();
    assert_eq!(failure["errno"], json!("not_found"));

    filer.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_for_a_volume_nobody_serves_is_refused() {
    let world = World::new().await;

    assert!(matches!(
        world.filerd(&["ticket", "scratch"]).await,
        Err(filerd::cli::Error::Ledger(
            filer_ledger::Error::NotListed { .. }
        ))
    ));
}

/// What a mount does, without the mount: the FUSE layer driven as the
/// kernel drives it, by inode number, over the endpoint and ticket the
/// commands produce — through a restart of the filer, which forgets where
/// every file is.
#[tokio::test(flavor = "multi_thread")]
async fn the_fuse_layer_works_a_volume_through_a_filer_restart() {
    let world = World::new().await;
    let filer = world.start_filer();
    let ticket = world.ticket().await;
    world.permit("rw").await;
    world.admitted(&["ls", &ticket]).await;

    let endpoint = lotusfs::cli::endpoint(&world.lotusfs_cli(&["id"]))
        .await
        .unwrap();
    let session = Arc::new(ticket_session(&endpoint, &ticket));
    let volume = Volume::new(session, (1000, 1000));
    let mkdir = |parent, name| {
        Request::Mkdir(Mkdir {
            parent,
            name,
            mode: 0o755,
        })
    };
    let create = |parent, name| {
        Request::Create(Create {
            parent,
            name,
            mode: 0o644,
            exclusive: true,
        })
    };

    // A file two directories down, larger than one request carries.
    let docs = volume.entry(ROOT, name("docs"), mkdir).await.unwrap();
    let deep = volume
        .entry(docs.node.ino(), name("deep"), mkdir)
        .await
        .unwrap();
    let file = volume
        .entry(deep.node.ino(), name("big"), create)
        .await
        .unwrap();
    let contents: Vec<u8> = (0..MAX_IO_LEN as usize * 2 + 4321)
        .map(|i| (i % 251) as u8)
        .collect();
    let written = volume
        .write(file.node.ino(), 0, contents.clone())
        .await
        .unwrap();
    assert_eq!(written as usize, contents.len());
    assert_eq!(
        std::fs::read(world.volume.path().join("docs/deep/big")).unwrap(),
        contents
    );
    let read = volume
        .read(file.node.ino(), 0, contents.len() as u32 + 100)
        .await
        .unwrap();
    assert!(read == contents, "read back {} bytes", read.len());

    // Listed, moved, and found where it went.
    let listed = volume.list(deep.node.ino()).await.unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|entry| (entry.name.as_str(), entry.attr.kind))
            .collect::<Vec<_>>(),
        [("big", Kind::File)]
    );
    volume
        .rename(deep.node.ino(), name("big"), docs.node.ino(), name("moved"))
        .await
        .unwrap();
    assert!(world.volume.path().join("docs/moved").exists());

    // The filer restarts and knows no node. The kernel still holds its
    // inode numbers, and they still work: the file where it moved to,
    // and a directory two levels down.
    filer.stop().await;
    let filer = world.start_filer();
    let after = timeout(GRACE, volume.read(file.node.ino(), 4321, 10))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after, contents[4321..4331]);
    let made = volume
        .entry(deep.node.ino(), name("after"), create)
        .await
        .unwrap();
    assert!(world.volume.path().join("docs/deep/after").exists());

    // A file removed behind the kernel's back is stale, not someone else's.
    std::fs::remove_file(world.volume.path().join("docs/deep/after")).unwrap();
    let stale = volume.read(made.node.ino(), 0, 1).await.unwrap_err();
    assert_eq!(stale.code(), fuser::Errno::ESTALE.code());

    // The filer's refusals reach the kernel as the errno they mean.
    let missing = volume
        .done(ROOT, |parent| {
            Request::Unlink(Unlink {
                parent,
                name: name("missing"),
            })
        })
        .await
        .unwrap_err();
    assert_eq!(missing.code(), fuser::Errno::ENOENT.code());

    // Once the kernel forgets a node, its number means nothing.
    volume.forget(file.node.ino(), 1);
    let forgotten = volume.read(file.node.ino(), 0, 1).await.unwrap_err();
    assert_eq!(forgotten.code(), fuser::Errno::ESTALE.code());
    // And looking it up again makes it known again.
    let found = volume
        .entry(docs.node.ino(), name("moved"), |parent, name| {
            Request::Lookup(Lookup { parent, name })
        })
        .await
        .unwrap();
    assert_eq!(found.node, file.node);

    filer.stop().await;
    endpoint.close().await;
}

/// Narrowed to read-only in the ledger, a client that was writing is
/// hung up on and comes back able only to read.
#[tokio::test(flavor = "multi_thread")]
async fn narrowing_a_client_in_the_ledger_stops_its_writes() {
    let world = World::new().await;
    std::fs::write(world.volume.path().join("seed.txt"), b"as it was").unwrap();
    let filer = world.start_filer();
    let ticket = world.ticket().await;
    world.permit("rw").await;
    world.admitted(&["ls", &ticket]).await;

    let endpoint = lotusfs::cli::endpoint(&world.lotusfs_cli(&["id"]))
        .await
        .unwrap();
    let volume = Volume::new(Arc::new(ticket_session(&endpoint, &ticket)), (1000, 1000));
    let lookup = |parent, name| Request::Lookup(Lookup { parent, name });
    let seed = volume.entry(ROOT, name("seed.txt"), lookup).await.unwrap();
    volume
        .write(seed.node.ino(), 0, b"AS".to_vec())
        .await
        .unwrap();

    world.permit("ro").await;

    // The change takes a moment to reach the filer, and until it does
    // writes still land — so these write what is already there.
    let refused =
        eventually(async || volume.write(seed.node.ino(), 0, b"AS".to_vec()).await.err()).await;
    // Hung up on mid-write, or refused outright once reconnected.
    assert!(
        [fuser::Errno::EROFS.code(), fuser::Errno::EACCES.code()].contains(&refused.code()),
        "{refused:?}"
    );
    let read = eventually(async || volume.read(seed.node.ino(), 0, 100).await.ok()).await;
    assert_eq!(read, b"AS it was");
    let refused = volume
        .write(seed.node.ino(), 0, b"no".to_vec())
        .await
        .unwrap_err();
    assert_eq!(refused.code(), fuser::Errno::EROFS.code());

    filer.stop().await;
    endpoint.close().await;
}

/// Beside a lotusd, a client lists itself as allowed and names the volume
/// with no ticket.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_beside_lotusd_enrolls_itself_and_names_the_volume() {
    let world = World::new().await;
    std::fs::write(world.volume.path().join("seed.txt"), b"from the filer\n").unwrap();

    // No filer has listed the volume yet.
    assert!(matches!(
        world.lotusfs(&["enroll", "scratch"]).await,
        Err(lotusfs::cli::Error::Ledger(
            filer_ledger::Error::NotListed { .. }
        ))
    ));
    assert!(matches!(
        world.lotusfs(&["ls", "scratch"]).await,
        Err(lotusfs::cli::Error::Filer(filer_client::Error::Locate(_)))
    ));

    let filer = world.start_filer();
    let ticket = world.ticket().await;
    assert_eq!(
        world.lotusfs(&["ticket", "scratch"]).await.unwrap().trim(),
        ticket
    );

    assert_eq!(
        world
            .lotusfs(&["enroll", "scratch", "--name", "laptop"])
            .await
            .unwrap(),
        "scratch: allowed as laptop (read-only)\n"
    );
    assert_eq!(
        world.admitted(&["cat", "scratch", "seed.txt"]).await,
        "from the filer\n"
    );

    // Enrolled again, it keeps its name; at another mode, it has it there.
    assert_eq!(
        world.lotusfs(&["enroll", "scratch"]).await.unwrap(),
        "scratch: already allowed as laptop (read-only)\n"
    );
    assert_eq!(
        world
            .lotusfs(&["enroll", "scratch", "--mode", "rw"])
            .await
            .unwrap(),
        "scratch: now read-write as laptop\n"
    );
    eventually(async || {
        world
            .lotusfs_fed(&["put", "scratch", "new.txt"], b"written")
            .await
            .ok()
    })
    .await;
    assert_eq!(
        std::fs::read(world.volume.path().join("new.txt")).unwrap(),
        b"written"
    );

    // A name another client is listed under is not taken over.
    let other = iroh::SecretKey::from_bytes(&[9; 32]).public();
    world
        .ledger
        .set(
            filer_ledger::namespace(),
            filer_ledger::entry_path(&scratch(), [filer_ledger::ALLOWED_CLIENTS, "laptop"]),
            filer_ledger::client(other, filer_client::proto::Mode::ReadOnly),
        )
        .await
        .unwrap();
    assert!(matches!(
        world
            .lotusfs(&["enroll", "scratch", "--name", "laptop"])
            .await,
        Err(lotusfs::cli::Error::Ledger(
            filer_ledger::Error::NameTaken { .. }
        ))
    ));

    filer.stop().await;
}

/// Named, a volume is looked up in the ledger on every dial, so a session
/// follows its filer to a new address without being made again.
#[tokio::test(flavor = "multi_thread")]
async fn a_named_volume_follows_its_filer_to_a_new_address() {
    let world = World::new().await;
    std::fs::write(world.volume.path().join("seed.txt"), b"seed").unwrap();
    let filer = world.start_filer();
    world.ticket().await;
    world.lotusfs(&["enroll", "scratch"]).await.unwrap();
    world.admitted(&["ls", "scratch"]).await;

    let endpoint = lotusfs::cli::endpoint(&world.lotusfs_cli(&["id"]))
        .await
        .unwrap();
    let ledger = Ledger::new(world.ledger.clone());
    let session = Session::new(endpoint.clone(), scratch(), ledger.clone());
    session.walk("seed.txt").await.unwrap();

    // The filer comes back elsewhere, and says so in the ledger.
    filer.stop().await;
    let moved = free_port();
    let filer = world.start_filer_on(moved);
    eventually(async || {
        ledger
            .filer(&scratch())
            .await
            .ok()
            .filter(|addr| addr.ip_addrs().any(|ip| ip.port() == moved))
    })
    .await;

    let found = timeout(GRACE, session.walk("seed.txt"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.size, 4);

    filer.stop().await;
    endpoint.close().await;
}
