//! Runs git against gitd, as a user does: `git clone lotus://…` and `git
//! push`, through the real `git-remote-lotus` binary. gitd and lotusd run
//! in the test process, on loopback.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    time::Duration,
};

use git_proto::{RepoName, Repos};
use gitd::{Gitd, GitdHandle, Helper, Standing};
use iroh::{Endpoint, RelayMode, endpoint::presets};
use lotus_auth::DeviceKey;
use lotus_sdk::{Client, Value};
use lotusd::{Core, IfInitialized, Server, ServerHandle};
use service_ledger::{ALLOWED_CLIENTS, entry_path, namespace};
use tempfile::TempDir;
use tokio::{net::UnixListener, process::Command, task::JoinHandle, time::timeout};

/// The maximum time for a step before the test fails as hung.
const GRACE: Duration = Duration::from_secs(30);

struct Daemon {
    client: Client,
    dir: TempDir,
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
        dir,
        handle,
        join,
    }
}

impl Daemon {
    /// Stops the daemon. Its socket no longer answers after this.
    async fn stop(self) -> TempDir {
        self.handle.shutdown().await.unwrap();
        timeout(GRACE, self.join).await.unwrap().unwrap();
        self.dir
    }
}

/// A gitd in the test process, with its root, home and key on disk.
struct Server_ {
    handle: GitdHandle,
    endpoint: Endpoint,
    root: TempDir,
    _state: TempDir,
}

/// The directory of the `git-remote-lotus` binary that cargo built.
fn helper_dir() -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_git-remote-lotus"))
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Starts a gitd on loopback. `setup` adds options before it starts.
async fn gitd(daemon: &Daemon, setup: impl FnOnce(Gitd) -> Gitd) -> Server_ {
    let root = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let key = state.path().join("key");
    let secret = lotus_auth::load_or_create(&key).unwrap();
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .alpns(vec![git_proto::ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let home = state.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let helper = Helper {
        dir: Some(helper_dir()),
        key,
        relay: "none".to_owned(),
        home: state.path().join("helper"),
    };
    let gitd = Gitd::new(
        daemon.client.clone(),
        endpoint.clone(),
        root.path().to_path_buf(),
        home,
    )
    .with_settle(Duration::from_millis(100))
    .with_helper(helper)
    .with_mirror_interval(Duration::from_secs(3600));
    Server_ {
        handle: setup(gitd).spawn().await,
        endpoint,
        root,
        _state: state,
    }
}

impl Server_ {
    /// Waits until the listing of `repo` is `wanted`.
    async fn stands(&self, repo: &str, wanted: Standing) {
        let mut standings = self.handle.standings();
        let repo = name(repo);
        timeout(
            GRACE,
            standings.wait_for(|standings| standings.get(&repo) == Some(&wanted)),
        )
        .await
        .unwrap_or_else(|_| panic!("{repo} reaches {wanted}"))
        .unwrap();
    }

    /// Waits until gitd has read the grant of `device` on `repo`.
    async fn sees(&self, repo: &str, device: &DeviceKey) {
        let mut view = self.handle.view();
        let repo = name(repo);
        timeout(
            GRACE,
            view.wait_for(|view| {
                view.get()
                    .and_then(|entries| entries.get(&repo))
                    .is_some_and(|entry| entry.allowed.grant(device.id()).is_some())
            }),
        )
        .await
        .expect("gitd reads the grant")
        .unwrap();
    }

    async fn stop(self) {
        self.handle.shutdown().await;
        self.endpoint.close().await;
    }
}

fn name(text: &str) -> RepoName {
    RepoName::try_new(text).unwrap()
}

/// A git user: a home for lotus-git and for git, and a work directory.
struct User {
    home: TempDir,
    lotus_state: PathBuf,
}

impl User {
    fn new(daemon: &Daemon) -> Self {
        Self {
            home: TempDir::new().unwrap(),
            lotus_state: daemon.dir.path().to_path_buf(),
        }
    }

    fn device(&self) -> DeviceKey {
        DeviceKey::load_or_create(&self.home.path().join("lotus_git/key")).unwrap()
    }

    fn path(&self, below: &str) -> PathBuf {
        self.home.path().join(below)
    }

    /// `program`, run in `dir` with the environment of this user alone: the
    /// helper on the `PATH`, and the homes of git and lotus-git.
    fn command(&self, program: impl AsRef<std::ffi::OsStr>, dir: &Path) -> Command {
        let path: OsString = std::env::join_paths(
            std::iter::once(helper_dir())
                .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
        )
        .unwrap();
        let mut command = Command::new(program);
        command
            .current_dir(dir)
            .env_clear()
            .env("PATH", path)
            .env("HOME", self.home.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .env("LOTUS_GIT_HOME", self.home.path().join("lotus_git"))
            .env("LOTUS_GIT_RELAY", "none")
            .env("LOTUS_STATE_DIR", &self.lotus_state)
            .kill_on_drop(true);
        command
    }

    /// Runs git in `dir` with `args`. Returns its success and its stderr.
    async fn git(&self, dir: &Path, args: &[&str]) -> (bool, String) {
        let output = timeout(GRACE, self.command("git", dir).args(args).output())
            .await
            .expect("git finishes")
            .unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    /// Starts the remote helper on `url` and asks it for `service`. The
    /// helper holds the connection open until its standard input closes.
    fn connect(&self, url: &str, service: &str) -> Connected {
        self.connect_with(url, service, &[])
    }

    /// [`User::connect`], with `env` added to the environment of the helper.
    fn connect_with(&self, url: &str, service: &str, env: &[(&str, &str)]) -> Connected {
        let mut child = self
            .command(helper_dir().join("git-remote-lotus"), self.home.path())
            .envs(env.iter().copied())
            .args(["origin", url])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let request = format!("connect {service}\n");
        let written = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            stdin.write_all(request.as_bytes()).await.unwrap();
            stdin
        });
        Connected { child, written }
    }

    /// A home for the `lotus-git` command of this user, beside `daemon`.
    fn lotus_git(&self, daemon: &Daemon) -> lotus_git::home::Home {
        std::fs::create_dir_all(self.path("lotus_git")).unwrap();
        std::fs::write(
            self.path("lotus_git/config.toml"),
            format!("lotus_state_dir = {:?}\n", daemon.dir.path()),
        )
        .unwrap();
        lotus_git::home::Home::at(self.path("lotus_git"), self.path("lotus_git/key")).unwrap()
    }

    /// Runs git and fails the test if git fails.
    async fn ok(&self, dir: &Path, args: &[&str]) {
        let (ok, stderr) = self.git(dir, args).await;
        assert!(ok, "git {args:?} failed: {stderr}");
    }

    /// Makes a commit in the work tree `work` that writes `contents` to `file`.
    async fn commit(&self, work: &Path, file: &str, contents: &str) {
        std::fs::write(work.join(file), contents).unwrap();
        self.ok(work, &["add", file]).await;
        self.ok(work, &["commit", "-q", "-m", file]).await;
    }
}

/// A remote helper that holds one connection to gitd.
struct Connected {
    child: tokio::process::Child,
    /// Gives back standard input once the request is written. Dropping it
    /// ends the connection.
    written: JoinHandle<tokio::process::ChildStdin>,
}

impl Connected {
    /// Closes standard input and waits for the helper. Returns its exit
    /// code and its stderr.
    async fn finish(self) -> (Option<i32>, String) {
        drop(self.written.await.unwrap());
        let output = timeout(GRACE, self.child.wait_with_output())
            .await
            .expect("the helper finishes")
            .unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }
}

/// A git program for gitd that runs the real git, and records the process
/// id and environment of each `upload-pack` before it starts it.
struct Spy {
    dir: TempDir,
}

impl Spy {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let at = dir.path().display();
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = upload-pack ]; then\n\
             \x20 echo $$ > {at}/pid.part && mv {at}/pid.part {at}/pid\n\
             \x20 env > {at}/env.part && mv {at}/env.part {at}/env\n\
             \x20 if [ -e {at}/fail ]; then echo failing >&2; exit 3; fi\n\
             \x20 if [ -e {at}/flood ]; then exec yes; fi\n\
             fi\n\
             exec git \"$@\"\n"
        );
        let program = dir.path().join("git");
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self { dir }
    }

    fn program(&self) -> PathBuf {
        self.dir.path().join("git")
    }

    /// Makes each `upload-pack` from now on exit 3 before it starts.
    fn fail(&self) {
        std::fs::write(self.dir.path().join("fail"), "").unwrap();
    }

    /// Makes each `upload-pack` from now on write without end, and read
    /// nothing.
    fn flood(&self) {
        std::fs::write(self.dir.path().join("flood"), "").unwrap();
    }

    /// Waits for an `upload-pack` to start. Returns its process id.
    async fn started(&self) -> u32 {
        let pid = self.dir.path().join("pid");
        let started = std::time::Instant::now();
        loop {
            if let Ok(text) = std::fs::read_to_string(&pid) {
                return text.trim().parse().unwrap();
            }
            assert!(started.elapsed() < GRACE, "upload-pack never started");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// The environment of the last `upload-pack`.
    fn env(&self) -> std::collections::BTreeMap<String, String> {
        environment(&std::fs::read_to_string(self.dir.path().join("env")).unwrap())
    }
}

/// The variables in the output of `env`. A line that is not `NAME=value`
/// continues the value before it, and is dropped.
fn environment(text: &str) -> std::collections::BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(name, _)| {
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

/// Whether the process `pid` still runs. A zombie runs no more.
async fn alive(pid: u32) -> bool {
    let output = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .await
        .unwrap();
    let stat = String::from_utf8_lossy(&output.stdout);
    let stat = stat.trim();
    !stat.is_empty() && !stat.starts_with('Z')
}

/// Waits until `check` holds, or fails the test with `what`.
async fn eventually<F: std::future::Future<Output = bool>>(
    what: &str,
    mut check: impl FnMut() -> F,
) {
    let started = std::time::Instant::now();
    while !check().await {
        assert!(started.elapsed() < GRACE, "{what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Lists `repo` with `device` allowed at `mode`.
async fn permit(daemon: &Daemon, repo: &str, device: &DeviceKey, mode: &str) {
    daemon
        .client
        .set(
            namespace::<Repos>(),
            entry_path::<Repos>(&name(repo), [ALLOWED_CLIENTS]),
            Value::from_iter([(
                "laptop",
                service_ledger::client(device.id(), service_ledger::parse_mode(mode).unwrap()),
            )]),
        )
        .await
        .unwrap();
}

/// The commit that `branch` points to in the bare repository `repo` below
/// `root`, if any.
async fn head(root: &Path, repo: &str, branch: &str) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(gitd::repos::path(root, &name(repo)))
        .args(["rev-parse", "--verify", "--quiet", branch])
        .output()
        .await
        .unwrap();
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Makes the bare repository `repo` below the root of `server`.
async fn make(server: &Server_, repo: &str) {
    let home = TempDir::new().unwrap();
    gitd::repos::init(
        Path::new("git"),
        server.root.path(),
        &name(repo),
        home.path(),
    )
    .await
    .unwrap();
}

/// A world with one gitd that serves `tool`, which `user` may use at `mode`.
async fn served(mode: &str) -> (Daemon, Server_, User) {
    served_by(mode, |gitd| gitd).await
}

/// [`served`], by a gitd that `setup` adds options to.
async fn served_by(mode: &str, setup: impl FnOnce(Gitd) -> Gitd) -> (Daemon, Server_, User) {
    let daemon = daemon().await;
    let server = gitd(&daemon, setup).await;
    make(&server, "org/tool").await;
    // Wake the scanner, which finds the repository.
    server
        .handle
        .roles()
        .wait_for(|roles| roles.contains_key(&name("org/tool")))
        .await
        .ok();
    server.stands("org/tool", Standing::Published).await;
    let user = User::new(&daemon);
    permit(&daemon, "org/tool", &user.device(), mode).await;
    server.sees("org/tool", &user.device()).await;
    (daemon, server, user)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_clone_and_a_push_go_through_gitd() {
    let (_daemon, server, user) = served("rw").await;
    let home = user.home.path().to_path_buf();

    user.ok(&home, &["clone", "-q", "lotus://org/tool", "work"])
        .await;
    let work = user.path("work");
    user.commit(&work, "README", "hello\n").await;
    user.ok(&work, &["push", "-q", "origin", "HEAD:refs/heads/main"])
        .await;
    let pushed = head(server.root.path(), "org/tool", "main").await;
    assert!(pushed.is_some());

    user.ok(
        &home,
        &["clone", "-q", "-b", "main", "lotus://org/tool", "again"],
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(user.path("again/README")).unwrap(),
        "hello\n"
    );

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_client_clones_but_cannot_push() {
    let (_daemon, server, user) = served("ro").await;
    let home = user.home.path().to_path_buf();

    user.ok(&home, &["clone", "-q", "lotus://org/tool", "work"])
        .await;
    let work = user.path("work");
    user.commit(&work, "README", "hello\n").await;
    let (pushed, stderr) = user
        .git(&work, &["push", "-q", "origin", "HEAD:refs/heads/main"])
        .await;
    assert!(!pushed, "a read-only push went through");
    assert!(stderr.contains("read-only"), "{stderr}");
    assert_eq!(head(server.root.path(), "org/tool", "main").await, None);

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_is_refused() {
    let (_daemon, server, _user) = served("rw").await;
    let stranger = User::new(&_daemon);
    let home = stranger.home.path().to_path_buf();
    let (cloned, stderr) = stranger
        .git(&home, &["clone", "-q", "lotus://org/tool", "work"])
        .await;
    assert!(!cloned);
    assert!(stderr.contains("not permitted"), "{stderr}");
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_pushes_from_one_device_run_at_once() {
    let (_daemon, server, user) = served("rw").await;
    let home = user.home.path().to_path_buf();
    user.ok(&home, &["clone", "-q", "lotus://org/tool", "a"])
        .await;
    user.ok(&home, &["clone", "-q", "lotus://org/tool", "b"])
        .await;
    let (a, b) = (user.path("a"), user.path("b"));
    user.commit(&a, "one", "1\n").await;
    user.commit(&b, "two", "2\n").await;

    let (one, two) = tokio::join!(
        user.git(&a, &["push", "-q", "origin", "HEAD:refs/heads/one"]),
        user.git(&b, &["push", "-q", "origin", "HEAD:refs/heads/two"]),
    );
    assert!(one.0, "{}", one.1);
    assert!(two.0, "{}", two.1);
    assert!(head(server.root.path(), "org/tool", "one").await.is_some());
    assert!(head(server.root.path(), "org/tool", "two").await.is_some());

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_clone_finds_gitd_in_the_cache_while_lotusd_is_down() {
    let (daemon, server, user) = served("rw").await;
    let home = user.home.path().to_path_buf();
    user.ok(&home, &["clone", "-q", "lotus://org/tool", "first"])
        .await;

    let mut view = server.handle.view();
    let _dir = daemon.stop().await;
    timeout(GRACE, view.wait_for(|view| !view.is_fresh()))
        .await
        .expect("gitd notices the daemon is gone")
        .unwrap();

    user.ok(&home, &["clone", "-q", "lotus://org/tool", "second"])
        .await;

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_reaches_the_replica() {
    let daemon = daemon().await;
    let (primary, replica) = primary_and_replica(&daemon, |gitd| gitd).await;

    let user = User::new(&daemon);
    permit(&daemon, "tool", &user.device(), "rw").await;
    primary.sees("tool", &user.device()).await;
    let home = user.home.path().to_path_buf();
    user.ok(&home, &["clone", "-q", "lotus://tool", "work"])
        .await;
    let work = user.path("work");
    user.commit(&work, "README", "copied\n").await;
    user.ok(&work, &["push", "-q", "origin", "HEAD:refs/heads/main"])
        .await;
    let pushed = head(primary.root.path(), "tool", "main").await.unwrap();

    replicated(&replica, &pushed).await;

    primary.stop().await;
    replica.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_repository_listed_by_lotus_git_create_is_made_by_its_gitd() {
    use clap::Parser;
    use lotus_git::cli;

    let daemon = daemon().await;
    let server = gitd(&daemon, |gitd| gitd).await;
    let user = User::new(&daemon);
    // The ledger comes from the configuration file.
    let home = user.lotus_git(&daemon);
    let id = server.endpoint.id().to_z32();
    let mut out = Vec::new();
    cli::execute(
        cli::Cli::parse_from(["lotus-git", "create", "org/new", "--on", &id]),
        &home,
        &mut out,
    )
    .await
    .unwrap();

    server.stands("org/new", Standing::Published).await;
    assert!(gitd::repos::path(server.root.path(), &name("org/new")).is_dir());

    permit(&daemon, "org/new", &user.device(), "rw").await;
    server.sees("org/new", &user.device()).await;
    let work = user.home.path().to_path_buf();
    user.ok(&work, &["clone", "-q", "lotus://org/new", "work"])
        .await;

    server.stop().await;
}

/// Clones `org/tool` into `work` below the home of `user`, and pushes a
/// commit that writes `README` to `main`. Returns the commit.
async fn push_readme(user: &User, server: &Server_) -> String {
    let home = user.home.path().to_path_buf();
    user.ok(&home, &["clone", "-q", "lotus://org/tool", "work"])
        .await;
    let work = user.path("work");
    user.commit(&work, "README", "hello\n").await;
    user.ok(&work, &["push", "-q", "origin", "HEAD:refs/heads/main"])
        .await;
    head(server.root.path(), "org/tool", "main").await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hook_knows_the_client_and_nothing_of_gitds_environment() {
    use std::os::unix::fs::PermissionsExt;

    let (_daemon, server, user) = served("rw").await;
    let seen = TempDir::new().unwrap();
    let record = seen.path().join("env");
    let hook = gitd::repos::path(server.root.path(), &name("org/tool")).join("hooks/pre-receive");
    std::fs::write(&hook, format!("#!/bin/sh\nenv > {}\n", record.display())).unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();

    push_readme(&user, &server).await;

    let env = environment(&std::fs::read_to_string(&record).unwrap());
    assert_eq!(
        env.get("LOTUS_CLIENT_DEVICE"),
        Some(&user.device().id().to_z32())
    );
    assert_eq!(
        env.get("LOTUS_CLIENT_NAME").map(String::as_str),
        Some("laptop")
    );
    assert_eq!(
        env.get("GIT_CONFIG_NOSYSTEM").map(String::as_str),
        Some("1")
    );
    // The shell and git add their own; nothing else of the test process
    // that runs gitd reaches the hook.
    let leaked: Vec<String> = std::env::vars()
        .map(|(name, _)| name)
        .filter(|name| {
            !matches!(
                name.as_str(),
                "HOME" | "PATH" | "PWD" | "OLDPWD" | "SHLVL" | "_"
            ) && !name.starts_with("GIT_")
                && !name.starts_with("__CF")
        })
        .filter(|name| env.contains_key(name))
        .collect();
    assert!(leaked.is_empty(), "the hook got {leaked:?}");

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_protocol_the_helper_is_given_reaches_git_on_gitd() {
    // git gives no `GIT_PROTOCOL` to a `connect` helper: it asks for v2
    // only through `stateless-connect`. This holds the helper to what it
    // forwards when it does get one.
    let spy = Spy::new();
    let program = spy.program();
    let (_daemon, server, user) = served_by("rw", |gitd| gitd.with_git(program)).await;

    let (code, stderr) = user
        .connect_with(
            "lotus://org/tool",
            "git-upload-pack",
            &[("GIT_PROTOCOL", "version=2")],
        )
        .finish()
        .await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        spy.env().get("GIT_PROTOCOL").map(String::as_str),
        Some("version=2")
    );

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_helper_exits_with_the_code_of_git_on_gitd() {
    let spy = Spy::new();
    let program = spy.program();
    let (_daemon, server, user) = served_by("rw", |gitd| gitd.with_git(program)).await;
    spy.fail();

    let (code, stderr) = user
        .connect("lotus://org/tool", "git-upload-pack")
        .finish()
        .await;
    assert_eq!(code, Some(3), "{stderr}");
    assert!(stderr.contains("exited with 3"), "{stderr}");

    let home = user.home.path().to_path_buf();
    let (cloned, _) = user
        .git(&home, &["clone", "-q", "lotus://org/tool", "work"])
        .await;
    assert!(!cloned, "a clone went through a failing upload-pack");

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_over_the_git_limit_is_told_gitd_is_busy() {
    let spy = Spy::new();
    let program = spy.program();
    let (_daemon, server, user) =
        served_by("rw", |gitd| gitd.with_git(program).with_git_limit(1)).await;
    let home = user.home.path().to_path_buf();

    let holder = user.connect("lotus://org/tool", "git-upload-pack");
    spy.started().await;
    let (listed, stderr) = user.git(&home, &["ls-remote", "lotus://org/tool"]).await;
    assert!(!listed, "a second git ran over the limit");
    assert!(stderr.contains("too many git processes"), "{stderr}");

    holder.finish().await;
    eventually("the slot frees when the first client goes", || async {
        user.git(&home, &["ls-remote", "lotus://org/tool"]).await.0
    })
    .await;

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoking_a_client_kills_its_git() {
    let spy = Spy::new();
    let program = spy.program();
    let (daemon, server, user) = served_by("rw", |gitd| gitd.with_git(program)).await;

    let holder = user.connect("lotus://org/tool", "git-upload-pack");
    let pid = spy.started().await;
    assert!(alive(pid).await);
    daemon
        .client
        .delete(
            namespace::<Repos>(),
            entry_path::<Repos>(&name("org/tool"), [ALLOWED_CLIENTS, "laptop"]),
        )
        .await
        .unwrap();

    eventually("gitd kills the git of a revoked client", || async {
        !alive(pid).await
    })
    .await;
    let (code, stderr) = holder.finish().await;
    assert_ne!(code, Some(0));
    assert!(stderr.contains("permission revoked"), "{stderr}");

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_goes_while_git_writes_does_not_keep_its_git() {
    let spy = Spy::new();
    spy.flood();
    let program = spy.program();
    let (_daemon, server, user) = served_by("ro", |gitd| gitd.with_git(program)).await;

    // The client reads nothing, so git blocks on its output. Then the
    // client closes the connection.
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(lotus_auth::endpoint_key())
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .unwrap();
    let opened = git_proto::client::open(
        &endpoint,
        &user.device(),
        server.endpoint.addr(),
        name("org/tool"),
        git_proto::GitService::UploadPack,
        None,
    )
    .await
    .unwrap();
    let pid = spy.started().await;
    assert!(alive(pid).await);
    opened.conn.close(0u32.into(), b"gone");
    endpoint.close().await;

    eventually("gitd kills a git whose client went", || async {
        !alive(pid).await
    })
    .await;

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_clone_by_ticket_needs_no_lotusd() {
    use clap::Parser;
    use lotus_git::cli;

    let (daemon, server, mut user) = served("rw").await;
    push_readme(&user, &server).await;
    let mut out = Vec::new();
    cli::execute(
        cli::Cli::parse_from(["lotus-git", "ticket", "org/tool"]),
        &user.lotus_git(&daemon),
        &mut out,
    )
    .await
    .unwrap();
    let ticket = String::from_utf8(out).unwrap().trim().to_owned();
    assert!(ticket.starts_with("lotusgit1"), "{ticket}");

    let _dir = daemon.stop().await;
    let nowhere = TempDir::new().unwrap();
    user.lotus_state = nowhere.path().to_path_buf();
    let home = user.home.path().to_path_buf();
    user.ok(
        &home,
        &[
            "clone",
            "-q",
            "-b",
            "main",
            &format!("lotus::{ticket}"),
            "again",
        ],
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(user.path("again/README")).unwrap(),
        "hello\n"
    );

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ls_lists_each_repository_with_the_mode_of_this_device() {
    use clap::Parser;
    use lotus_git::cli;

    let (daemon, server, user) = served("ro").await;
    service_ledger::Ledger::<Repos>::new(daemon.client.clone())
        .assign(&name("org/other"), server.endpoint.id())
        .await
        .unwrap();
    let mut out = Vec::new();
    cli::execute(
        cli::Cli::parse_from(["lotus-git", "ls"]),
        &user.lotus_git(&daemon),
        &mut out,
    )
    .await
    .unwrap();

    let gitd = server.endpoint.id().fmt_short().to_string();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        format!("org/other\t{gitd}\t-\norg/tool\t{gitd}\tro\n")
    );

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn git_archive_reaches_gitd() {
    let (_daemon, server, user) = served("ro").await;
    // A read-only client archives: a push needs rw, an archive does not.
    let writer = server.root.path().join("writer");
    let make = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .current_dir(&writer)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .unwrap()
            .success()
    };
    std::fs::create_dir(&writer).unwrap();
    assert!(make(&["init", "-q"]));
    std::fs::write(writer.join("README"), "archived\n").unwrap();
    assert!(make(&["add", "README"]));
    assert!(make(&["commit", "-q", "-m", "README"]));
    let bare = gitd::repos::path(server.root.path(), &name("org/tool"));
    assert!(make(&[
        "push",
        "-q",
        bare.to_str().unwrap(),
        "HEAD:refs/heads/main"
    ]));

    let home = user.home.path().to_path_buf();
    user.ok(
        &home,
        &[
            "archive",
            "--remote=lotus://org/tool",
            "-o",
            "out.tar",
            "main",
            "README",
        ],
    )
    .await;
    let tar = std::fs::read(user.path("out.tar")).unwrap();
    assert!(
        tar.windows(b"archived\n".len()).any(|w| w == b"archived\n"),
        "the archive holds the file"
    );

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_repository_another_gitd_takes_is_no_longer_served_and_stays_on_disk() {
    let (daemon, server, user) = served("rw").await;
    push_readme(&user, &server).await;

    let other = lotus_auth::endpoint_key().public();
    daemon
        .client
        .set(
            namespace::<Repos>(),
            entry_path::<Repos>(&name("org/tool"), [service_ledger::ENDPOINT]),
            Value::try_from(&iroh::EndpointAddr::new(other)).unwrap(),
        )
        .await
        .unwrap();
    let mut view = server.handle.view();
    timeout(
        GRACE,
        view.wait_for(|view| {
            view.get()
                .and_then(|entries| entries.get(&name("org/tool")))
                .is_some_and(|entry| entry.claim.is(other))
        }),
    )
    .await
    .expect("gitd reads the new claim")
    .unwrap();

    // The ledger now sends clients elsewhere: dial this gitd past it.
    let ticket = git_proto::Ticket::new(name("org/tool"), server.endpoint.addr())
        .encode()
        .unwrap();
    let home = user.home.path().to_path_buf();
    let (cloned, stderr) = user
        .git(
            &home,
            &["clone", "-q", &format!("lotus::{ticket}"), "again"],
        )
        .await;
    assert!(!cloned, "gitd served a repository it lost");
    assert!(stderr.contains("unavailable"), "{stderr}");
    assert!(head(server.root.path(), "org/tool", "main").await.is_some());

    server.stop().await;
}

/// A gitd that serves `tool` with a replica gitd beside it, both started.
async fn primary_and_replica(
    daemon: &Daemon,
    setup: impl FnOnce(Gitd) -> Gitd,
) -> (Server_, Server_) {
    let primary = gitd(daemon, setup).await;
    make(&primary, "tool").await;
    primary
        .handle
        .roles()
        .wait_for(|roles| roles.contains_key(&name("tool")))
        .await
        .ok();
    primary.stands("tool", Standing::Published).await;
    let replica = gitd(daemon, |gitd| {
        gitd.with_replica(name("tool"), "attic".parse().unwrap())
    })
    .await;
    replica.stands("tool", Standing::Replica).await;
    (primary, replica)
}

/// Commits `README` with `contents` straight into the bare `tool` of
/// `server`, past gitd. Returns the commit.
async fn commit_past_gitd(user: &User, server: &Server_, contents: &str) -> String {
    let work = user.path(contents);
    std::fs::create_dir_all(&work).unwrap();
    user.ok(&work, &["init", "-q"]).await;
    user.commit(&work, "README", contents).await;
    let bare = gitd::repos::path(server.root.path(), &name("tool"));
    user.ok(
        &work,
        &[
            "push",
            "-q",
            "--force",
            bare.to_str().unwrap(),
            "HEAD:refs/heads/main",
        ],
    )
    .await;
    head(server.root.path(), "tool", "main").await.unwrap()
}

/// Waits until `main` of `tool` on `replica` is `commit`.
async fn replicated(replica: &Server_, commit: &str) {
    eventually("the replica gets the commit", || async {
        head(replica.root.path(), "tool", "main").await.as_deref() == Some(commit)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replica_listed_later_gets_what_is_already_there() {
    let daemon = daemon().await;
    let primary = gitd(&daemon, |gitd| gitd).await;
    make(&primary, "tool").await;
    primary
        .handle
        .roles()
        .wait_for(|roles| roles.contains_key(&name("tool")))
        .await
        .ok();
    primary.stands("tool", Standing::Published).await;
    let user = User::new(&daemon);
    let commit = commit_past_gitd(&user, &primary, "before\n").await;

    // The mirror interval is an hour: only the listing of the replica
    // wakes the mirror.
    let replica = gitd(&daemon, |gitd| {
        gitd.with_replica(name("tool"), "attic".parse().unwrap())
    })
    .await;
    replicated(&replica, &commit).await;

    primary.stop().await;
    replica.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_mirror_sweeps_on_its_interval() {
    let daemon = daemon().await;
    let (primary, replica) = primary_and_replica(&daemon, |gitd| {
        gitd.with_mirror_interval(Duration::from_millis(300))
    })
    .await;
    let user = User::new(&daemon);

    // A commit that reaches the repository past gitd wakes nothing but the
    // interval.
    let commit = commit_past_gitd(&user, &primary, "swept\n").await;
    replicated(&replica, &commit).await;

    primary.stop().await;
    replica.stop().await;
}
