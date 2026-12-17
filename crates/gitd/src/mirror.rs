//! The mirror. It copies each repository that this gitd serves to the
//! replicas that the ledger lists for it, with `git push --mirror`.
//!
//! The push runs through the remote helper `git-remote-lotus`, as a client
//! of the replica, with the key of this gitd as its device. The replica
//! lets only the gitd that the ledger names for the repository push.
//!
//! The mirror pushes a repository right after a push to it succeeds, when
//! its replicas in the ledger change, and to all replicas one time in each
//! interval. It keeps no log: a push that fails is corrected by the next.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    process::Stdio,
    time::Duration,
};

use git_proto::{RepoName, Repos, Ticket};
use iroh::{EndpointAddr, EndpointId};
use service_runtime::{Role, Roles};
use tokio::{
    process::Command,
    sync::{mpsc, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use crate::{View, repos, serve::Git};

/// The time from the end of one sweep of the replicas to the start of the next.
pub const DEFAULT_MIRROR_INTERVAL: Duration = Duration::from_secs(300);

/// How the mirror reaches a replica: the remote helper, and the device and
/// relay setting it runs with.
#[derive(Debug, Clone)]
pub struct Helper {
    /// The directory that contains `git-remote-lotus`. `None` finds it on
    /// the `PATH` of gitd.
    pub dir: Option<PathBuf>,
    /// The key file of this gitd, which the helper speaks for.
    pub key: PathBuf,
    /// The relay setting of the helper.
    pub relay: String,
    /// The state directory of the helper: its cache and configuration.
    pub home: PathBuf,
}

/// The mirror, before it runs.
pub(crate) struct Mirror {
    pub(crate) me: EndpointId,
    pub(crate) root: PathBuf,
    pub(crate) roles: watch::Receiver<Roles<Repos>>,
    pub(crate) view: watch::Receiver<View>,
    pub(crate) git: Git,
    pub(crate) helper: Helper,
    pub(crate) interval: Duration,
    pub(crate) pushed: mpsc::UnboundedReceiver<RepoName>,
}

type Targets = BTreeMap<RepoName, BTreeMap<String, EndpointAddr>>;

impl Mirror {
    pub(crate) async fn run(mut self, cancel: CancellationToken) {
        let mut next = Instant::now();
        let mut targets = Targets::new();
        loop {
            let due: BTreeSet<RepoName> = tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep_until(next) => {
                    next = Instant::now() + self.interval;
                    self.targets().into_keys().collect()
                }
                pushed = self.pushed.recv() => match pushed {
                    Some(repo) => BTreeSet::from([repo]),
                    None => return,
                },
                changed = self.view.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    self.view.borrow_and_update();
                    let now = self.targets();
                    let moved = now
                        .iter()
                        .filter(|(repo, replicas)| targets.get(*repo) != Some(replicas))
                        .map(|(repo, _)| repo.clone())
                        .collect();
                    targets = now;
                    moved
                }
            };
            let current = self.targets();
            for repo in due {
                let Some(replicas) = current.get(&repo) else {
                    continue;
                };
                for (name, addr) in replicas {
                    tokio::select! {
                        () = cancel.cancelled() => return,
                        () = self.push(&repo, name, addr) => {}
                    }
                }
            }
        }
    }

    /// The replicas of each repository that this gitd serves, from the last
    /// read of the ledger.
    fn targets(&self) -> Targets {
        let view = self.view.borrow();
        let Some(entries) = view.get() else {
            return Targets::new();
        };
        let roles = self.roles.borrow();
        roles
            .iter()
            .filter(|(_, role)| **role == Role::Primary)
            .filter_map(|(repo, _)| entries.get(repo).map(|entry| (repo, entry)))
            .filter(|(_, entry)| entry.claim.is(self.me))
            .map(|(repo, entry)| {
                let replicas = entry
                    .replicas()
                    .filter(|(_, addr)| addr.id != self.me)
                    .map(|(name, addr)| (name.to_owned(), addr.clone()))
                    .collect::<BTreeMap<_, _>>();
                (repo.clone(), replicas)
            })
            .filter(|(_, replicas)| !replicas.is_empty())
            .collect()
    }

    /// Pushes `repo` to the replica `name` at `addr`. A failure is logged.
    async fn push(&self, repo: &RepoName, name: &str, addr: &EndpointAddr) {
        let ticket = match Ticket::new(repo.clone(), addr.clone()).encode() {
            Ok(ticket) => ticket,
            Err(error) => {
                tracing::warn!(%repo, replica = name, %error, "the replica's address has no ticket");
                return;
            }
        };
        let path = match (&self.helper.dir, &self.git.path) {
            (Some(dir), Some(path)) => Some(
                std::env::join_paths(
                    std::iter::once(dir.clone()).chain(std::env::split_paths(path)),
                )
                .unwrap_or_else(|_| path.clone()),
            ),
            (Some(dir), None) => Some(dir.clone().into_os_string()),
            (None, path) => path.clone(),
        };
        let mut command = Command::new(&self.git.program);
        command
            .arg("-C")
            .arg(repos::path(&self.root, repo))
            .args(["push", "--mirror", "--quiet"])
            .arg(format!("lotus::{ticket}"))
            .env_clear()
            .env("HOME", &self.git.home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("LOTUS_GIT_HOME", &self.helper.home)
            .env("LOTUS_GIT_KEY", &self.helper.key)
            .env("LOTUS_GIT_RELAY", &self.helper.relay)
            .stdin(Stdio::null())
            .kill_on_drop(true);
        if let Some(path) = path {
            command.env("PATH", path);
        }
        match command.output().await {
            Ok(output) if output.status.success() => {
                tracing::info!(%repo, replica = name, "pushed to replica");
            }
            Ok(output) => tracing::warn!(
                %repo,
                replica = name,
                stderr = %String::from_utf8_lossy(&output.stderr).trim(),
                "pushing to replica"
            ),
            Err(error) => tracing::warn!(%repo, replica = name, %error, "running git push"),
        }
    }
}
