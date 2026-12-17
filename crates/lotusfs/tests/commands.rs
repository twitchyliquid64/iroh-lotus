//! Runs `filerd` and `lotusfs` as an operator and a user run them, in one
//! process. Each command is parsed from its arguments and runs through the
//! same code as its binary. The commands use a real lotus daemon over its
//! control socket and real iroh endpoints on loopback.
//!
//! The tests mount nothing, so they need nothing from the host. The tests
//! for a mount use the layer below: they call the FUSE layer directly, as
//! the kernel does.

use std::{
    net::UdpSocket,
    sync::Arc,
    time::{Duration, Instant},
};

use clap::Parser;
use filer_client::{
    DeviceKey, Session, Ticket,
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

/// The maximum time for a step before the test treats it as hung. The value
/// is large because it limits the time of a test failure. It does not
/// measure anything.
const GRACE: Duration = Duration::from_secs(30);

/// The inode number of the root of a volume.
const ROOT: u64 = 1;

/// A lotus daemon, a directory to serve, and a location for the keys of a
/// filer and a client.
struct World {
    ledger: Client,
    lotus_state: TempDir,
    volume: TempDir,
    filer_state: TempDir,
    client_state: TempDir,
    /// The loopback port that the filer binds. It does not change when the
    /// filer restarts, so a ticket made before a restart is valid after it.
    port: u16,
    // Held so the mainloop of the daemon continues to run until the test ends.
    _handle: ServerHandle,
    _join: JoinHandle<()>,
}

/// A `filerd run` in progress.
struct Filer {
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<(), filerd::cli::Error>>,
}

impl Filer {
    /// Stops the filer as a signal does, and waits for the command to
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

    /// Runs a `filerd` command that returns, and returns its printed output.
    async fn filerd(&self, args: &[&str]) -> Result<String, filerd::cli::Error> {
        let mut out = Vec::new();
        filerd::cli::execute(self.filerd_cli(args), &mut out, std::future::pending()).await?;
        Ok(String::from_utf8(out).unwrap())
    }

    /// Runs a `lotusfs` command that returns, and returns its printed output.
    async fn lotusfs(&self, args: &[&str]) -> Result<String, lotusfs::cli::Error> {
        self.lotusfs_fed(args, b"").await
    }

    /// Runs a `lotusfs` command that returns, with `stdin` as its standard
    /// input. Returns its printed output.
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

    /// Starts `filerd run`, which serves the volume as `scratch`.
    fn start_filer(&self) -> Filer {
        self.start_filer_on(self.port)
    }

    /// Starts `filerd run`, which serves the volume as `scratch` and binds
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
                // A send or a drop of the sender stops the filer.
                let _ = stopped.await;
            })
            .await
        });
        Filer { stop, task }
    }

    /// The device key of this client, as `lotusfs` keeps it.
    fn device(&self) -> DeviceKey {
        lotusfs::cli::device(&self.lotusfs_cli(&["id"])).unwrap()
    }

    /// The device id of this client, as `lotusfs id` prints it.
    async fn client_id(&self) -> String {
        self.lotusfs(&["id"]).await.unwrap().trim().to_owned()
    }

    /// Gives this client access to `scratch` at `mode` in the ledger, as an
    /// operator does.
    async fn permit(&self, mode: &str) {
        let client = Value::from_iter([
            ("device", self.client_id().await),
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

    /// The ticket that `filerd ticket scratch` prints, when the ticket
    /// contains an address at which the filer can be dialled.
    async fn ticket(&self) -> String {
        let listed = |ticket: &str| {
            ticket
                .parse::<Ticket>()
                .is_ok_and(|ticket| !ticket.server.is_empty())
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

    /// The line that `lotusfs ls` prints for the file at `path` in the volume,
    /// listed as `name`. The permissions and size come from the backing
    /// filesystem, so the test does not set them.
    fn line(&self, kind: char, path: &str, name: &str) -> String {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(self.volume.path().join(path)).unwrap();
        format!(
            "{kind}{:04o} {:>12} {name}",
            meta.mode() & 0o7777,
            meta.len()
        )
    }

    /// Runs a `lotusfs` command until the filer admits it. A change that an
    /// operator writes to the ledger gets to the filer after a short time.
    async fn admitted(&self, args: &[&str]) -> String {
        eventually(async || self.lotusfs(args).await.ok()).await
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

/// A free loopback UDP port. The test assumes that a port that the OS gives
/// now is also free a short time later.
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

/// A session for the volume that `ticket` names, at the address in the
/// ticket, as `device`.
fn ticket_session(endpoint: &iroh::Endpoint, device: DeviceKey, ticket: &str) -> Session {
    let ticket: Ticket = ticket.parse().unwrap();
    Session::new(endpoint.clone(), device, ticket.name, ticket.server)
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

    // The filer claims the volume, and all nodes can print its ticket.
    let ticket = world.ticket().await;
    assert!(ticket.starts_with("lotusfs1"), "{ticket}");

    // The filer refuses a client that is not in the ledger, also if the
    // client has a ticket.
    let refused = world.lotusfs(&["ls", &ticket]).await.unwrap_err();
    assert!(
        matches!(
            refused,
            lotusfs::cli::Error::Filer(filer_client::Error::Refused(Close::NotPermitted))
        ),
        "{refused:?}"
    );

    // When the client is in the ledger, it can read.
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

    // An incorrect command returns an error.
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

    // Standard input with more data than one request can contain.
    let big: Vec<u8> = (0..MAX_IO_LEN as usize * 2 + 17)
        .map(|i| (i % 251) as u8)
        .collect();
    world
        .lotusfs_fed(&["put", &ticket, "docs/big"], &big)
        .await
        .unwrap();
    assert!(on_volume("docs/big") == big);

    // A write over a longer file leaves none of the old contents.
    world
        .lotusfs_fed(&["put", &ticket, "/docs/big"], b"short")
        .await
        .unwrap();
    assert_eq!(on_volume("docs/big"), b"short");

    // `-` is also standard input. An empty standard input makes an empty file.
    world
        .lotusfs_fed(&["put", &ticket, "empty", "-"], b"")
        .await
        .unwrap();
    assert_eq!(on_volume("empty"), b"");

    // A local file keeps its permissions, and goes into a directory under
    // its own name.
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

    // An incorrect command returns an error and writes nothing.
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

    // The filer refuses a client that has read-only access.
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

    // The list has the format of `find .`: each path starts with `./`, and
    // one entry is a directory. The destination does not exist, and there
    // are more files than run at the same time.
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

    // Each step is printed once. The files are printed in the order in which
    // they finished.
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

    // Again, from a list file with NUL separators. Only the changed files are
    // sent, and no directory is reported as made.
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

    // With --json, each file is reported with the action done on it. A file
    // whose contents the filer has is not sent again. Only its mode is set.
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

    // A path that goes outside the directory, or a file that does not exist,
    // is refused before the command writes anything.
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

    // The error of a failed write names the file that it was writing.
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
async fn put_from_a_list_with_delete_leaves_only_the_list() {
    let world = World::new().await;
    let filer = world.start_filer();
    let ticket = world.ticket().await;
    world.permit("rw").await;
    world.admitted(&["ls", &ticket]).await;
    let volume = world.volume.path();

    // What the volume holds: a file to keep, nodes that the list does not
    // name, a file where the list has a directory, and a directory where
    // the list has a file. `beside` is outside the destination.
    std::fs::create_dir_all(volume.join("docs/v1/gone/deep")).unwrap();
    std::fs::create_dir_all(volume.join("docs/v1/index.html")).unwrap();
    std::fs::write(volume.join("docs/v1/kept.txt"), b"kept").unwrap();
    std::fs::write(volume.join("docs/v1/old.txt"), b"old").unwrap();
    std::fs::write(volume.join("docs/v1/gone/deep/x"), b"x").unwrap();
    std::fs::write(volume.join("docs/v1/index.html/inner"), b"inner").unwrap();
    std::fs::write(volume.join("docs/v1/crate"), b"a file").unwrap();
    std::fs::write(volume.join("docs/beside"), b"beside").unwrap();

    let local = TempDir::new().unwrap();
    let base = local.path().to_str().unwrap();
    std::fs::create_dir(local.path().join("crate")).unwrap();
    std::fs::write(local.path().join("kept.txt"), b"kept").unwrap();
    std::fs::write(local.path().join("index.html"), b"<html>").unwrap();
    std::fs::write(local.path().join("crate/lib.rs"), b"lib").unwrap();

    let list = b"kept.txt\nindex.html\ncrate/lib.rs\n";
    let printed = world
        .lotusfs_fed(
            &["put", "--from", "-", "--delete", &ticket, "docs/v1", base],
            list,
        )
        .await
        .unwrap();

    let read = |path: &str| std::fs::read(volume.join(path)).unwrap();
    assert_eq!(read("docs/v1/kept.txt"), b"kept");
    assert_eq!(read("docs/v1/index.html"), b"<html>");
    assert_eq!(read("docs/v1/crate/lib.rs"), b"lib");
    assert_eq!(read("docs/beside"), b"beside");
    let mut left: Vec<_> = std::fs::read_dir(volume.join("docs/v1"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort_unstable();
    assert_eq!(left, ["crate", "index.html", "kept.txt"]);

    let mut lines: Vec<&str> = printed.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "/docs/v1/crate/",
            "/docs/v1/crate/lib.rs",
            "/docs/v1/index.html",
            "removed /docs/v1/crate",
            "removed /docs/v1/gone",
            "removed /docs/v1/gone/deep",
            "removed /docs/v1/gone/deep/x",
            "removed /docs/v1/index.html",
            "removed /docs/v1/index.html/inner",
            "removed /docs/v1/old.txt",
        ]
    );

    // Under --json, a removal is a line of its own. A destination that does
    // not exist has nothing to remove.
    std::fs::write(volume.join("docs/v1/stray"), b"stray").unwrap();
    let printed = world
        .lotusfs_fed(
            &[
                "put", "--json", "--from", "-", "--delete", &ticket, "docs/v1", base,
            ],
            list,
        )
        .await
        .unwrap();
    assert!(
        printed
            .lines()
            .any(|line| line == r#"{"removed":"/docs/v1/stray"}"#),
        "{printed}"
    );
    world
        .lotusfs_fed(
            &["put", "--from", "-", "--delete", &ticket, "docs/v2", base],
            list,
        )
        .await
        .unwrap();
    assert_eq!(read("docs/v2/kept.txt"), b"kept");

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

    // The files go into a new directory, each under its own name.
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

    // Again, with one changed file. Only that file is sent.
    std::fs::write(at("a.txt"), b"alpha2").unwrap();
    let printed = world
        .lotusfs(&["put", &ticket, "out/new", &a, &b])
        .await
        .unwrap();
    assert_eq!(printed, "/out/new/a.txt\n");
    assert_eq!(on_volume("out/new/a.txt"), b"alpha2");

    // One unchanged file under a different name. The first put sends it, and
    // the second put keeps it.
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

    // An incorrect command returns an error before it touches the volume.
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

    // Without --parents, a missing parent or a name that exists is a failure.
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

    // With --parents, the missing parents are made, and a directory that
    // exists is not an error.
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

    // But a file on the path is not a directory.
    assert_eq!(
        errno(world.lotusfs(&["mkdir", &ticket, "-p", "file/sub"]).await),
        Some(Errno::NotDir)
    );
    assert_eq!(
        errno(world.lotusfs(&["mkdir", &ticket, "-p", "file"]).await),
        Some(Errno::NotDir)
    );

    // The filer refuses a client that has read-only access.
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

    // The symlink is removed, and its target stays.
    world.lotusfs(&["rm", &ticket, "link"]).await.unwrap();
    assert!(at("link").symlink_metadata().is_err());
    assert_eq!(std::fs::read(at("kept")).unwrap(), b"kept");

    // A directory, also the root, is refused and stays.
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

    // The filer refuses a client that has read-only access.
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

    // A mode that is not octal is refused before the command sends a request.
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
    assert_eq!(id, json!({"device": world.client_id().await}));

    let made = run(&["mkdir", "--json", &ticket, "-p", "docs/a"]).await;
    assert_eq!(
        (&made["path"], &made["created"], &made["kind"]),
        (&json!("/docs/a"), &json!(true), &json!("dir"))
    );
    let again = run(&["mkdir", "--json", &ticket, "-p", "docs/a"]).await;
    assert_eq!(again["created"], json!(false));

    // A failure is also reported, in the format that `lotusfs` uses on
    // standard error.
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
    // The attributes of `path` in the backing filesystem, in the form of an
    // entry.
    let backing = |path: &str| {
        let meta = std::fs::symlink_metadata(at(path)).unwrap();
        (
            json!(format!("{:04o}", meta.mode() & 0o7777)),
            json!(meta.len()),
        )
    };

    // A directory: all entries, in name order, each with its kind and its
    // attributes from the backing filesystem.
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

    // A file: one entry, with the name that the request used.
    let file = ls("/docs/notes.txt").await;
    assert_eq!(file.as_array().unwrap().len(), 1);
    assert_eq!(file[0]["name"], json!("/docs/notes.txt"));
    assert_eq!(file[0]["kind"], json!("file"));

    // An empty directory is an empty array, not no output.
    assert_eq!(ls("docs/empty").await, json!([]));

    // A path that does not exist fails, and the error gives the reason.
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

/// Tests the work of a mount without a mount. The test calls the FUSE layer
/// as the kernel does, by inode number, over the endpoint and ticket that the
/// commands make. The filer restarts during the test and forgets the
/// location of each file.
/// The push of `filer-client`, with the parts of a plan that no command
/// makes: symlinks, and directories with a mode.
#[tokio::test(flavor = "multi_thread")]
async fn a_push_makes_the_symlinks_and_directory_modes_of_its_plan() {
    use std::os::unix::fs::PermissionsExt;

    use filer_client::{
        proto::fs::Name,
        push::{self, Action, Options, Plan, Step},
    };
    use futures::TryStreamExt;

    let world = World::new().await;
    let filer = world.start_filer();
    let ticket = world.ticket().await;
    world.permit("rw").await;
    world.admitted(&["ls", &ticket]).await;
    let volume = world.volume.path();

    let endpoint = lotusfs::cli::endpoint(&world.lotusfs_cli(&["id"]))
        .await
        .unwrap();
    let session = ticket_session(&endpoint, world.device(), &ticket);
    let at = |path: &str| -> Vec<Name> {
        path.split('/')
            .map(|name| Name::try_new(name).unwrap())
            .collect()
    };

    // What the volume holds: a directory with other permissions, a symlink
    // to keep, a symlink with another target, a file where the plan has a
    // symlink, and a symlink that the plan does not name.
    std::fs::create_dir_all(volume.join("site/private")).unwrap();
    std::fs::set_permissions(
        volume.join("site/private"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::os::unix::fs::symlink("v1", volume.join("site/kept")).unwrap();
    std::os::unix::fs::symlink("v0", volume.join("site/moved")).unwrap();
    std::os::unix::fs::symlink("v0", volume.join("site/stray")).unwrap();
    std::fs::write(volume.join("site/was-a-file"), b"file").unwrap();

    let plan = || {
        let mut plan = Plan::new(&at("site"));
        plan.add_dir_with_mode(at("site/private"), 0o700);
        plan.add_dir_with_mode(at("site/new"), 0o750);
        plan.add_symlink(at("site/kept"), "v1".to_owned());
        plan.add_symlink(at("site/moved"), "v1".to_owned());
        plan.add_symlink(at("site/was-a-file"), "v1".to_owned());
        plan.add_symlink(at("site/new/up"), "..".to_owned());
        plan
    };
    let options = || Options::new(4.try_into().unwrap()).with_sweep(at("site"));
    let steps: Vec<Step> = push::push(&session, plan(), options())
        .try_collect()
        .await
        .unwrap();

    let target = |path: &str| std::fs::read_link(volume.join(path)).unwrap();
    let mode = |path: &str| {
        std::fs::metadata(volume.join(path))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(target("site/kept").to_str(), Some("v1"));
    assert_eq!(target("site/moved").to_str(), Some("v1"));
    assert_eq!(target("site/was-a-file").to_str(), Some("v1"));
    assert_eq!(target("site/new/up").to_str(), Some(".."));
    assert!(!volume.join("site/stray").exists());
    assert_eq!(mode("site/private"), 0o700);
    assert_eq!(mode("site/new"), 0o750);

    let linked = |path: &str| {
        steps.iter().find_map(|step| match step {
            Step::Link {
                path: to, action, ..
            } if *to == at(path) => Some(*action),
            _ => None,
        })
    };
    assert_eq!(linked("site/kept"), Some(Action::Kept));
    assert_eq!(linked("site/moved"), Some(Action::Wrote));
    assert_eq!(linked("site/was-a-file"), Some(Action::Wrote));
    assert!(steps.contains(&Step::Removed {
        path: at("site/stray")
    }));

    // A second push finds everything as the plan wants it.
    let again: Vec<Step> = push::push(&session, plan(), options())
        .try_collect()
        .await
        .unwrap();
    assert!(
        again.iter().all(|step| matches!(
            step,
            Step::Link {
                action: Action::Kept,
                ..
            }
        )),
        "{again:?}"
    );

    drop(session);
    endpoint.close().await;
    filer.stop().await;
}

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
    let session = Arc::new(ticket_session(&endpoint, world.device(), &ticket));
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

    // A file two directories down, larger than one request can contain.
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

    // The file is listed, moved, and found at its new location.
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

    // The filer restarts and knows no node. The kernel still has its inode
    // numbers, and they still work: the file at its new location, and a
    // directory two levels down.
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

    // A file that is removed without the kernel knowing is stale. Its inode
    // number does not reach a different file.
    std::fs::remove_file(world.volume.path().join("docs/deep/after")).unwrap();
    let stale = volume.read(made.node.ino(), 0, 1).await.unwrap_err();
    assert_eq!(stale.code(), fuser::Errno::ESTALE.code());

    // The kernel gets each refusal from the filer as the matching errno.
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

    // After the kernel forgets a node, its number is not valid.
    volume.forget(file.node.ino(), 1);
    let forgotten = volume.read(file.node.ino(), 0, 1).await.unwrap_err();
    assert_eq!(forgotten.code(), fuser::Errno::ESTALE.code());
    // A new lookup makes the node known again.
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

/// When the ledger changes a writing client to read-only, the filer closes
/// the connection. The client reconnects and can only read.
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
    let volume = Volume::new(
        Arc::new(ticket_session(&endpoint, world.device(), &ticket)),
        (1000, 1000),
    );
    let lookup = |parent, name| Request::Lookup(Lookup { parent, name });
    let seed = volume.entry(ROOT, name("seed.txt"), lookup).await.unwrap();
    volume
        .write(seed.node.ino(), 0, b"AS".to_vec())
        .await
        .unwrap();

    world.permit("ro").await;

    // The change gets to the filer after a short time. Until then, writes
    // still succeed, so these writes write the data that is already there.
    let refused =
        eventually(async || volume.write(seed.node.ino(), 0, b"AS".to_vec()).await.err()).await;
    // The filer closes the connection during the write, or refuses the write
    // after the client reconnects.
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

/// A client with a local lotusd adds itself to the allowed clients and
/// names the volume without a ticket.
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

    // A second enroll keeps the name of the client. An enroll with a
    // different mode sets that mode under the same name.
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

    // An enroll does not take a name that is listed for another client.
    let other = DeviceKey::from_secret(iroh::SecretKey::from_bytes(&[9; 32])).id();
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

/// A volume given by name is looked up in the ledger on each dial. Thus a
/// session finds its filer at a new address without a new session.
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
    let session = Session::new(endpoint.clone(), world.device(), scratch(), ledger.clone());
    session.walk("seed.txt").await.unwrap();

    // The filer starts again at a different address, and writes the address
    // to the ledger.
    filer.stop().await;
    let moved = free_port();
    let filer = world.start_filer_on(moved);
    eventually(async || {
        ledger
            .server(&scratch())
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

/// Each command connects from its own fresh endpoint with a delegation from
/// the one device key. Thus a mount and a put run at once, and neither takes
/// the traffic of the other.
#[tokio::test(flavor = "multi_thread")]
async fn a_mount_and_a_put_of_one_device_run_at_once() {
    let world = World::new().await;
    std::fs::write(world.volume.path().join("seed.txt"), b"seed").unwrap();
    let filer = world.start_filer();
    let ticket = world.ticket().await;
    world.permit("rw").await;
    world.admitted(&["ls", &ticket]).await;

    let endpoint = lotusfs::cli::endpoint(&world.lotusfs_cli(&["id"]))
        .await
        .unwrap();
    let mounted = ticket_session(&endpoint, world.device(), &ticket);
    mounted.walk("seed.txt").await.unwrap();

    let args = ["put", ticket.as_str(), "both.txt"];
    let (put, walked) = tokio::join!(
        world.lotusfs_fed(&args, b"at once"),
        mounted.walk("seed.txt"),
    );
    put.unwrap();
    walked.unwrap();

    let found = timeout(GRACE, mounted.walk("both.txt"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.size, 7);

    filer.stop().await;
    endpoint.close().await;
}
