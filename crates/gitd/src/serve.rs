//! The gate. It accepts connections, checks the delegation of each, judges
//! its device against the grants in the ledger, and runs one git service per
//! connection.
//!
//! The service is `git upload-pack --strict --timeout`, `git receive-pack`
//! or `git upload-archive`. git runs with a fixed argv and a cleared
//! environment, which holds only `GIT_PROTOCOL` (validated), `HOME`, `PATH`,
//! `GIT_CONFIG_NOSYSTEM=1`, and the device and ledger name of the client
//! for hooks (`LOTUS_CLIENT_DEVICE`, `LOTUS_CLIENT_NAME`). The gate kills
//! git when the connection goes, or when the client stops reading. A device
//! with a read-only grant is refused a push before git starts
//! (`Close::ReadOnly`).
//!
//! A semaphore limits the git processes that run at the same time. The gate
//! refuses a client over the limit (`Close::Busy`).

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use git_proto::{
    Close, GitService, Hello, Mode, RepoName, Repos, Welcome, exit_code, read_frame, write_frame,
};
use iroh::{
    Endpoint, EndpointId,
    endpoint::{Connection, RecvStream, SendStream, VarInt},
};
use service_runtime::{Denial, Peer, Role, Roles, authenticate, judge, revoked};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::{View, repos};

/// The time that a client has to send its hello.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// The time that a connection stays open after git ends, so that the client
/// reads all that git wrote before the connection closes.
const LINGER: Duration = Duration::from_secs(30);

/// How git is run.
#[derive(Debug, Clone)]
pub(crate) struct Git {
    pub(crate) program: PathBuf,
    pub(crate) home: PathBuf,
    /// The seconds of inactivity after which `upload-pack` gives up.
    pub(crate) timeout: u32,
    /// The `PATH` that git and its hooks get.
    pub(crate) path: Option<std::ffi::OsString>,
}

fn close(conn: &Connection, reason: Close) {
    conn.close(VarInt::from_u32(reason.code()), reason.reason());
}

fn closing(denial: Denial) -> Close {
    match denial {
        Denial::NotPermitted => Close::NotPermitted,
        Denial::Unavailable => Close::Unavailable,
        Denial::Revoked => Close::Revoked,
    }
}

/// The gate, before it runs.
pub(crate) struct Gate {
    pub(crate) endpoint: Endpoint,
    pub(crate) root: PathBuf,
    pub(crate) roles: watch::Receiver<Roles<Repos>>,
    pub(crate) view: watch::Receiver<View>,
    pub(crate) git: Git,
    pub(crate) limit: usize,
    pub(crate) processes: Arc<Semaphore>,
    /// Gets the name of each repository that a push changed.
    pub(crate) pushed: mpsc::UnboundedSender<RepoName>,
}

/// What one connection needs from the gate.
#[derive(Clone)]
struct Shared {
    me: EndpointId,
    root: Arc<Path>,
    roles: watch::Receiver<Roles<Repos>>,
    view: watch::Receiver<View>,
    git: Arc<Git>,
    processes: Arc<Semaphore>,
    pushed: mpsc::UnboundedSender<RepoName>,
    cancel: CancellationToken,
}

impl Gate {
    pub(crate) async fn run(self, cancel: CancellationToken) {
        let shared = Shared {
            me: self.endpoint.id(),
            root: self.root.into(),
            roles: self.roles,
            view: self.view,
            git: Arc::new(self.git),
            processes: self.processes,
            pushed: self.pushed,
            cancel: cancel.clone(),
        };
        service_runtime::gate::accept(self.endpoint, self.limit, cancel, move |conn| {
            connection(conn, shared.clone())
        })
        .await
    }
}

async fn connection(conn: Connection, shared: Shared) {
    let span = tracing::info_span!("client", remote = %conn.remote_id().fmt_short());
    async {
        let cancel = shared.cancel.clone();
        // Dropping an unfinished `SendStream` finishes it, so a client
        // could see a clean end before the close. Close first, then drop.
        let serving = serve(&conn, shared);
        tokio::pin!(serving);
        let reason = tokio::select! {
            reason = &mut serving => reason,
            () = cancel.cancelled() => {
                close(&conn, Close::ShuttingDown);
                Some(Close::ShuttingDown)
            }
        };
        match reason {
            Some(reason) => {
                tracing::debug!(reason = ?reason, "closing client connection");
                close(&conn, reason);
            }
            None => {
                // git ended. The client closes when it has read all.
                if timeout(LINGER, conn.closed()).await.is_err() {
                    conn.close(VarInt::from_u32(0), b"done");
                }
            }
        }
    }
    .instrument(span)
    .await
}

/// A client that gitd admitted.
struct Admitted {
    hello: Hello,
    role: Role,
    /// The slot of the git process.
    permit: OwnedSemaphorePermit,
    peer: Peer,
    mode: Mode,
    name: Option<String>,
    send: SendStream,
    recv: RecvStream,
}

/// Serves one connection. Returns the reason to close it, or `None` if git
/// ran to its end.
async fn serve(conn: &Connection, shared: Shared) -> Option<Close> {
    let admitted = match timeout(HELLO_TIMEOUT, admit(conn, &shared)).await {
        Ok(Ok(admitted)) => admitted,
        Ok(Err(reason)) => return reason,
        Err(_) => return Some(Close::Breach),
    };
    let repo = admitted.hello.repo.clone();
    let service = admitted.hello.service;
    tracing::info!(%repo, %service, device = %admitted.peer.device.fmt_short(), mode = %admitted.mode, "client admitted");
    let (peer, held) = (admitted.peer, admitted.mode);
    let role = admitted.role.clone();
    let mut view = shared.view.clone();

    let ran = run(conn, admitted, &shared);
    tokio::pin!(ran);
    let exited = loop {
        tokio::select! {
            exited = &mut ran => break exited,
            changed = view.changed() => {
                // Close before `ran` drops: see `connection`.
                if changed.is_err() {
                    close(conn, Close::ShuttingDown);
                    return Some(Close::ShuttingDown);
                }
                let reason = revoked::<Repos>(&role, &view.borrow_and_update(), shared.me, &repo, peer, held);
                if let Some(reason) = reason.map(closing) {
                    tracing::info!(%repo, reason = ?reason, "client no longer permitted");
                    close(conn, reason);
                    return Some(reason);
                }
            }
        }
    };
    match exited {
        Ok(true) if service == GitService::ReceivePack => {
            // The mirror task ended only if gitd is stopping.
            let _ = shared.pushed.send(repo);
            None
        }
        Ok(_) => None,
        Err(reason) => Some(reason),
    }
}

/// Reads the [`Hello`] of the client, checks its delegation and grant, takes
/// a slot for git, and replies. The reason is `None` if the connection is
/// already closed.
///
/// Every refusal comes before the [`Welcome`]: a client that has its welcome
/// reads a clean end of the stream as success, and the close can come late.
async fn admit(conn: &Connection, shared: &Shared) -> Result<Admitted, Option<Close>> {
    let (mut send, mut recv) = conn.accept_bi().await.map_err(|_| None)?;
    let hello: Hello = read_frame(&mut recv).await.map_err(|error| {
        tracing::debug!(%error, "reading the client's hello");
        Some(Close::Breach)
    })?;
    let peer = authenticate(conn, &hello.delegation).map_err(|error| {
        tracing::debug!(%error, "refusing client: its delegation does not hold");
        Some(Close::NotPermitted)
    })?;
    let role = shared.roles.borrow().get(&hello.repo).cloned();
    let view = shared.view.borrow().clone();
    let Some(role) = role else {
        tracing::debug!(repo = %hello.repo, "refusing client: no role for the repository");
        return Err(Some(Close::NotPermitted));
    };
    let judged = judge::<Repos>(&role, &view, shared.me, &hello.repo, peer);
    let mode = judged.map_err(|reason| {
        tracing::debug!(repo = %hello.repo, device = %peer.device.fmt_short(), reason = ?reason, "refusing client");
        Some(closing(reason))
    })?;
    if mode < hello.service.needs() {
        tracing::debug!(repo = %hello.repo, "refusing a push from a read-only client");
        return Err(Some(Close::ReadOnly));
    }
    if !repos::contained(&shared.root, &hello.repo) {
        tracing::warn!(repo = %hello.repo, "the repository does not resolve below the root");
        return Err(Some(Close::Unavailable));
    }
    let name = view
        .get()
        .and_then(|entries| entries.get(&hello.repo))
        .and_then(|entry| entry.allowed.grant(peer.device))
        .map(|grant| grant.name.clone());
    let Ok(permit) = Arc::clone(&shared.processes).try_acquire_owned() else {
        return Err(Some(Close::Busy));
    };
    write_frame(&mut send, &Welcome { mode })
        .await
        .map_err(|_| None)?;
    Ok(Admitted {
        hello,
        role,
        permit,
        peer,
        mode,
        name,
        send,
        recv,
    })
}

/// Runs git for `admitted` and pipes it through the stream. Returns true if
/// git exited 0.
///
/// If `conn` closes, or the client refuses the output of git, it kills git.
/// A git that writes to a pipe that nobody reads does not exit by itself.
async fn run(conn: &Connection, admitted: Admitted, shared: &Shared) -> Result<bool, Close> {
    let Admitted {
        hello,
        peer,
        name,
        mut send,
        mut recv,
        // Held until git ends.
        permit: _permit,
        ..
    } = admitted;
    let git = &shared.git;
    let path = repos::path(&shared.root, &hello.repo);
    let mut command = Command::new(&git.program);
    match hello.service {
        GitService::UploadPack => command
            .args(["upload-pack", "--strict"])
            .arg(format!("--timeout={}", git.timeout))
            .arg("--")
            .arg(&path),
        GitService::ReceivePack => command.args(["receive-pack", "--"]).arg(&path),
        // `upload-archive` takes exactly one argument.
        GitService::UploadArchive => command.arg("upload-archive").arg(&path),
    };
    command
        .env_clear()
        .env("HOME", &git.home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("LOTUS_CLIENT_DEVICE", peer.device.to_z32())
        .env("LOTUS_CLIENT_NAME", name.unwrap_or_default())
        .current_dir(&git.home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(protocol) = &hello.protocol {
        command.env("GIT_PROTOCOL", protocol.as_ref());
    }
    if let Some(path) = &git.path {
        command.env("PATH", path);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            tracing::error!(%error, program = %git.program.display(), "starting git");
            // The reset reached the client unless the connection is gone.
            let _ = send.reset(VarInt::from_u32(git_proto::RESET_ABNORMAL));
            return Ok(false);
        }
    };
    let mut stdin = child.stdin.take().expect("stdin is piped");
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let stderr = child.stderr.take().expect("stderr is piped");

    // The copies borrow the streams; they end with this block. `None` if
    // the connection closed first.
    let piped = {
        let feeding = async {
            let fed = tokio::io::copy(&mut recv, &mut stdin).await;
            drop(stdin);
            fed
        };
        let draining = async {
            let logging = async {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    tracing::debug!(%line, "git");
                }
                Ok(())
            };
            // Ends at the first failed write to the client, although git
            // still holds its stderr open.
            tokio::try_join!(tokio::io::copy(&mut stdout, &mut send), logging)
                .map(|(drained, ())| drained)
        };
        tokio::pin!(feeding, draining);
        let mut fed = false;
        loop {
            tokio::select! {
                done = &mut feeding, if !fed => {
                    fed = true;
                    if let Err(error) = done {
                        tracing::debug!(%error, "feeding git");
                    }
                }
                drained = &mut draining => break Some(drained),
                _ = conn.closed() => break None,
            }
        }
    };
    let Some(drained) = piped else {
        tracing::debug!(repo = %hello.repo, "the client went; killing git");
        if let Err(error) = child.kill().await {
            tracing::warn!(%error, "killing git");
        }
        return Ok(false);
    };
    if let Err(error) = &drained {
        tracing::debug!(repo = %hello.repo, %error, "the client refused the output of git; killing git");
        if let Err(error) = child.start_kill() {
            tracing::warn!(%error, "killing git");
        }
    }
    let status = child.wait().await;
    let success = matches!(&status, Ok(status) if status.success()) && drained.is_ok();
    let ended = match success {
        true => send.finish(),
        false => {
            let code = status.ok().and_then(|status| status.code());
            tracing::debug!(repo = %hello.repo, code = ?code, "git failed");
            send.reset(VarInt::from_u32(exit_code(code)))
        }
    };
    if ended.is_err() {
        return Err(Close::Breach);
    }
    // Wait for the client to read to the end, or to stop reading.
    if timeout(LINGER, send.stopped()).await.is_err() {
        tracing::debug!(repo = %hello.repo, "the client did not read to the end");
    }
    Ok(success)
}
