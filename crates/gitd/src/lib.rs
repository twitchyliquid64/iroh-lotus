//! The git daemon. It serves the bare repositories below a root directory
//! (`--root`) to git clients directly over iroh, and lists them in the
//! `repos` namespace of the ledger of the local lotusd. It serves on its
//! own iroh endpoint, with its own key in its own state directory.
//!
//! The repository `a/b` is the directory `ROOT/a/b.git`. There are five
//! tasks. They share one copy of the ledger data, the last known good state
//! of the namespace. The view, the publisher and the checks of the gate are
//! those of `service-runtime`, which every service server shares:
//!
//!  - The view follows the `repos` namespace ([`View`]).
//!  - The scanner finds the repositories below the root. It makes, with
//!    `git init --bare`, each repository that does not exist yet and that
//!    the ledger assigns to this gitd (`lotus-git create`) or that this
//!    gitd holds a copy of (`--replica`). It never deletes a repository: an
//!    entry that goes only stops the serving.
//!  - The publisher claims the repositories that nobody claimed and keeps
//!    their listed addresses current.
//!  - The gate accepts clients, judges each by its device, and runs one git
//!    service for each connection.
//!  - The mirror copies each repository that this gitd serves to the
//!    replicas that the ledger lists for it.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use git_proto::{RepoName, Repos};
use iroh::Endpoint;
use lotus_sdk::Client;
use service_ledger::ClientName;
pub use service_runtime::{
    DEFAULT_CONNECTION_LIMIT, DEFAULT_SETTLE, Role, Roles, Snapshot, Standing, Standings,
};
use service_runtime::{Publisher, view::follow_entries};
use tokio::{
    sync::{Semaphore, mpsc, watch},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

pub mod cli;

mod mirror;
pub use mirror::{DEFAULT_MIRROR_INTERVAL, Helper};

pub mod repos;

mod serve;

/// The ledger data about the repositories: the entries of the `repos`
/// namespace.
pub type View = service_runtime::View<Repos>;

/// The default number of git processes that run at the same time.
pub const DEFAULT_GIT_LIMIT: usize = 32;

/// The default seconds of inactivity after which `upload-pack` gives up.
pub const DEFAULT_GIT_TIMEOUT: u32 = 600;

/// The time from one scan of the root to the next, when nothing wakes the
/// scanner before.
const RESCAN: Duration = Duration::from_secs(30);

/// A gitd that is not started yet.
#[derive(Debug)]
pub struct Gitd {
    client: Client,
    endpoint: Endpoint,
    root: PathBuf,
    home: PathBuf,
    git: PathBuf,
    git_timeout: u32,
    git_limit: usize,
    replicas: BTreeSet<RepoName>,
    replica_name: Option<ClientName>,
    helper: Option<Helper>,
    mirror_interval: Duration,
    settle: Duration,
    takeover: bool,
    connection_limit: usize,
}

impl Gitd {
    /// A gitd that announces itself through the daemon at `client`, serves
    /// on `endpoint` and keeps its repositories below `root`. git runs with
    /// `home` as its `HOME`. `endpoint` must accept [`git_proto::ALPN`]. Its
    /// key is long-lived: the ledger names gitd by its endpoint id.
    pub fn new(client: Client, endpoint: Endpoint, root: PathBuf, home: PathBuf) -> Self {
        Self {
            client,
            endpoint,
            root,
            home,
            git: PathBuf::from("git"),
            git_timeout: DEFAULT_GIT_TIMEOUT,
            git_limit: DEFAULT_GIT_LIMIT,
            replicas: BTreeSet::new(),
            replica_name: None,
            helper: None,
            mirror_interval: DEFAULT_MIRROR_INTERVAL,
            settle: DEFAULT_SETTLE,
            takeover: false,
            connection_limit: DEFAULT_CONNECTION_LIMIT,
        }
    }

    /// The git program to run.
    pub fn with_git(mut self, git: PathBuf) -> Self {
        self.git = git;
        self
    }

    /// The maximum number of git processes at the same time. A client over
    /// the limit is refused.
    pub fn with_git_limit(mut self, limit: usize) -> Self {
        self.git_limit = limit;
        self
    }

    /// Holds a copy of `repo`, which the gitd that serves it pushes to, and
    /// lists this gitd as the replica `name` of it. Makes the repository if
    /// it does not exist.
    pub fn with_replica(mut self, repo: RepoName, name: ClientName) -> Self {
        self.replicas.insert(repo);
        self.replica_name = Some(name);
        self
    }

    /// Copies the repositories that this gitd serves to their replicas,
    /// through `helper`. Without a helper, gitd copies nothing.
    pub fn with_helper(mut self, helper: Helper) -> Self {
        self.helper = Some(helper);
        self
    }

    /// The time from one sweep of the replicas to the next.
    pub fn with_mirror_interval(mut self, interval: Duration) -> Self {
        self.mirror_interval = interval;
        self
    }

    /// The time that the address of the endpoint must stay the same before
    /// gitd publishes it.
    pub fn with_settle(mut self, settle: Duration) -> Self {
        self.settle = settle;
        self
    }

    /// Claims the repositories that the ledger assigns to another gitd, one
    /// time, at start.
    pub fn with_takeover(mut self, takeover: bool) -> Self {
        self.takeover = takeover;
        self
    }

    /// The maximum number of client connections at the same time.
    pub fn with_connection_limit(mut self, limit: usize) -> Self {
        self.connection_limit = limit;
        self
    }

    /// Starts the tasks of gitd. Returns the handle that stops it.
    pub async fn spawn(self) -> GitdHandle {
        let cancel = CancellationToken::new();
        let (view_tx, view) = watch::channel(Snapshot::Unread);
        let (standings_tx, standings) = watch::channel(BTreeMap::new());
        let git = serve::Git {
            program: self.git.clone(),
            home: self.home.clone(),
            timeout: self.git_timeout,
            path: std::env::var_os("PATH"),
        };
        let scanner = Scanner {
            me: self.endpoint.id(),
            root: self.root.clone(),
            git: git.clone(),
            replicas: self.replicas,
            replica_name: self.replica_name,
            view: view.clone(),
        };
        // Scan once before the publisher starts, so a takeover covers what
        // is on disk at start.
        let (roles_tx, roles) = watch::channel(scanner.roles().await);
        let (pushed_tx, pushed) = mpsc::unbounded_channel();

        let mut tasks = JoinSet::new();
        tasks.spawn(follow_entries::<Repos>(
            self.client.clone(),
            view_tx,
            cancel.clone(),
        ));
        tasks.spawn(scanner.run(roles_tx, cancel.clone()));
        tasks.spawn(
            Publisher::<Repos, _> {
                client: self.client,
                roles: roles.clone(),
                addr: self.endpoint.watch_addr(),
                view: view.clone(),
                settle: self.settle,
                takeover: self.takeover,
                standings: standings_tx,
            }
            .run(cancel.clone()),
        );
        match self.helper {
            Some(helper) => {
                tasks.spawn(
                    mirror::Mirror {
                        me: self.endpoint.id(),
                        root: self.root.clone(),
                        roles: roles.clone(),
                        view: view.clone(),
                        git: git.clone(),
                        helper,
                        interval: self.mirror_interval,
                        pushed,
                    }
                    .run(cancel.clone()),
                );
            }
            None => drop(pushed),
        }
        tasks.spawn(
            serve::Gate {
                endpoint: self.endpoint,
                root: self.root,
                roles: roles.clone(),
                view: view.clone(),
                git,
                limit: self.connection_limit,
                processes: Arc::new(Semaphore::new(self.git_limit)),
                pushed: pushed_tx,
            }
            .run(cancel.clone()),
        );

        GitdHandle {
            cancel,
            tasks,
            view,
            roles,
            standings,
        }
    }
}

/// The scanner, before it runs.
struct Scanner {
    me: iroh::EndpointId,
    root: PathBuf,
    git: serve::Git,
    replicas: BTreeSet<RepoName>,
    replica_name: Option<ClientName>,
    view: watch::Receiver<View>,
}

impl Scanner {
    async fn run(mut self, roles: watch::Sender<Roles<Repos>>, cancel: CancellationToken) {
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(RESCAN) => {}
                changed = self.view.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    self.view.borrow_and_update();
                }
            }
            let found = tokio::select! {
                () = cancel.cancelled() => return,
                found = self.roles() => found,
            };
            roles.send_if_modified(|held| {
                let changed = *held != found;
                *held = found;
                changed
            });
        }
    }

    /// Makes the repositories that should exist, then finds those that do.
    async fn roles(&self) -> Roles<Repos> {
        let assigned: Vec<RepoName> = self
            .view
            .borrow()
            .get()
            .into_iter()
            .flatten()
            .filter(|(_, entry)| entry.claim.is(self.me))
            .map(|(repo, _)| repo.clone())
            .collect();
        for repo in assigned.iter().chain(&self.replicas) {
            if repos::path(&self.root, repo).exists() {
                continue;
            }
            match repos::init(&self.git.program, &self.root, repo, &self.git.home).await {
                Ok(()) => tracing::info!(%repo, "made the repository"),
                Err(error) => {
                    let error: &dyn std::error::Error = &error;
                    tracing::warn!(%repo, error, "making the repository");
                }
            }
        }
        let root = self.root.clone();
        let found = match tokio::task::spawn_blocking(move || repos::scan(&root)).await {
            Ok(Ok(found)) => found,
            Ok(Err(error)) => {
                tracing::warn!(%error, root = %self.root.display(), "scanning the root");
                BTreeSet::new()
            }
            Err(e) => std::panic::resume_unwind(e.into_panic()),
        };
        found
            .into_iter()
            .map(|repo| {
                let role = match (&self.replica_name, self.replicas.contains(&repo)) {
                    (Some(name), true) => Role::Replica(name.clone()),
                    _ => Role::Primary,
                };
                (repo, role)
            })
            .collect()
    }
}

/// A running gitd.
#[derive(Debug)]
pub struct GitdHandle {
    cancel: CancellationToken,
    tasks: JoinSet<()>,
    view: watch::Receiver<View>,
    roles: watch::Receiver<Roles<Repos>>,
    standings: watch::Receiver<Standings<Repos>>,
}

impl GitdHandle {
    /// The status of the listing of each repository at the last reconcile.
    pub fn standings(&self) -> watch::Receiver<Standings<Repos>> {
        self.standings.clone()
    }

    /// The repositories below the root, and the role of gitd on each.
    pub fn roles(&self) -> watch::Receiver<Roles<Repos>> {
        self.roles.clone()
    }

    /// The ledger data from the last read, kept while the ledger cannot be
    /// read.
    pub fn view(&self) -> watch::Receiver<View> {
        self.view.clone()
    }

    /// Stops gitd, closes the client connections, and waits for the tasks to
    /// end. The caller must close the endpoint.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        while let Some(res) = self.tasks.join_next().await {
            if let Err(e) = res
                && e.is_panic()
            {
                tracing::error!(error = %e, "gitd task panicked");
            }
        }
    }
}
