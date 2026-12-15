//! The gate. It accepts client connections on the endpoint of the filer,
//! and limits each client to the permission that the ledger gives its
//! endpoint id.
//!
//! The identity of a client is only its endpoint id, which iroh
//! authenticated at the handshake. The ledger state controls if that id can
//! use a volume. The gate judges the client when the client names the
//! volume. While the connection is open, the gate judges the client again
//! on each change to the ledger:
//!  - If the client is removed, or its mode decreases from read-write, the
//!    gate closes the connection.
//!  - If a change does not alter the grant of the client, the connection
//!    stays open.
//!
//! After the gate accepts a client, each stream that the client opens is one
//! operation on the volume ([`filer_proto::fs`]). Each operation runs on its
//! own task. The mode of a connection is fixed when the gate accepts it. A
//! grant that decreases closes the connection, and does not change it. Thus
//! each operation is limited to the mode in the welcome.
//!
//! For a volume that this filer holds a copy of ([`Role::Replica`]), the
//! permissions are different. The filer that the ledger names for the
//! volume writes the copy, so it gets read-write. The clients that the
//! ledger permits on the volume get read-only, also those with a read-write
//! grant.
//!
//! If the ledger cannot be read, the gate accepts no new clients. It keeps
//! the connections that it already judged, so that a restart of the local
//! daemon does not unmount all clients. When the ledger can be read again,
//! the gate judges these connections again.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use filer_proto::{
    Close, Hello, Mode, VolumeName, Welcome,
    fs::{Attr, Errno, Reply, Request},
    link::{Inbound, Link, Outbound},
    push::{Digest, Put, Sealed},
    read_frame, write_frame,
};
use iroh::{
    Endpoint, EndpointId,
    endpoint::{Connection, Incoming, VarInt},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::{
    Role, Served,
    backing::{Backing, errno as backing_errno},
    view::View,
};

/// The volumes of a filer.
pub(crate) type Volumes = Arc<BTreeMap<VolumeName, Served>>;

/// The maximum number of client connections that are served at the same
/// time. The gate refuses more connections at the handshake.
pub const DEFAULT_CONNECTION_LIMIT: usize = 256;

/// The time that a client has to name the volume that it wants.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// The time that open connections have to close on shutdown. After this
/// time, their tasks are aborted.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

fn close(conn: &Connection, reason: Close) {
    conn.close(VarInt::from_u32(reason.code()), reason.reason());
}

/// The mode of `client` on `volume`, from the ledger in `view`, for the filer
/// with endpoint id `filer`, which has `role` on the volume. Otherwise, the
/// reason to refuse the client.
///
/// A volume that the ledger does not list and a client that the ledger does
/// not permit get the same refusal. This check comes before the check that
/// the ledger gives this filer its role. Thus only a permitted client learns
/// if this filer serves the volume.
fn judge(
    role: &Role,
    view: &View,
    filer: EndpointId,
    volume: &VolumeName,
    client: EndpointId,
) -> Result<Mode, Close> {
    let View::Read(volumes) = view else {
        return Err(Close::Unavailable);
    };
    let entry = volumes.get(volume).ok_or(Close::NotPermitted)?;
    let granted = || entry.allowed.grant(client).ok_or(Close::NotPermitted);
    let (mode, holds_role) = match role {
        Role::Primary => (granted()?.mode, entry.claim.is(filer)),
        // The filer that serves the volume writes the copy.
        Role::Replica(_) if entry.claim.is(client) => (Mode::ReadWrite, entry.is_replica(filer)),
        Role::Replica(_) => (granted()?.mode.min(Mode::ReadOnly), entry.is_replica(filer)),
    };
    if holds_role {
        Ok(mode)
    } else {
        Err(Close::Unavailable)
    }
}

/// The reason to close a connection that was accepted with mode `held`, from
/// the ledger in `view`. Returns `None` if the connection can stay open.
fn revoked(
    role: &Role,
    view: &View,
    filer: EndpointId,
    volume: &VolumeName,
    client: EndpointId,
    held: Mode,
) -> Option<Close> {
    if *view == View::Unreadable {
        return None;
    }
    match judge(role, view, filer, volume, client) {
        Ok(mode) if mode >= held => None,
        Ok(_) | Err(Close::NotPermitted) => Some(Close::Revoked),
        Err(reason) => Some(reason),
    }
}

/// The gate, before it runs.
pub(crate) struct Gate {
    pub(crate) endpoint: Endpoint,
    pub(crate) volumes: Volumes,
    pub(crate) view: watch::Receiver<View>,
    pub(crate) limit: usize,
}

impl Gate {
    pub(crate) async fn run(self, cancel: CancellationToken) {
        let mut conns: JoinSet<()> = JoinSet::new();
        loop {
            tokio::select! {
                biased;

                () = cancel.cancelled() => return Self::stop(conns).await,
                // Remove finished connections, so that `conns.len()` is the live count.
                Some(res) = conns.join_next() => {
                    if let Err(e) = res && e.is_panic() {
                        tracing::error!(error = %e, "client connection task panicked");
                    }
                }
                incoming = self.endpoint.accept() => {
                    // A different task closed the endpoint.
                    let Some(incoming) = incoming else {
                        return Self::stop(conns).await;
                    };
                    if conns.len() >= self.limit {
                        tracing::debug!(remote = ?incoming.remote_addr(), "refusing client: at connection limit");
                        incoming.refuse();
                        continue;
                    }
                    conns.spawn(connection(
                        incoming,
                        self.endpoint.id(),
                        Arc::clone(&self.volumes),
                        self.view.clone(),
                        cancel.clone(),
                    ));
                }
            }
        }
    }

    /// Waits for the task of each connection, and aborts the tasks that do
    /// not end in time. The tasks hold the cancelled token, and close when
    /// it is cancelled.
    async fn stop(mut conns: JoinSet<()>) {
        let drained = timeout(SHUTDOWN_GRACE, async {
            while conns.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tracing::warn!(
                lingering = conns.len(),
                "aborting client connections that did not close in time"
            );
            conns.shutdown().await;
        }
    }
}

/// Completes the handshake with one client and serves it until one side
/// closes the connection.
///
/// Handshake failures are logged and dropped. The UDP socket of the endpoint
/// receives all data that the network sends to it, requested or not.
async fn connection(
    incoming: Incoming,
    filer: EndpointId,
    volumes: Volumes,
    view: watch::Receiver<View>,
    cancel: CancellationToken,
) {
    let accepting = match incoming.accept() {
        Ok(accepting) => accepting,
        Err(e) => {
            tracing::debug!(error = %e, "accepting client connection");
            return;
        }
    };
    let conn = match accepting.await {
        Ok(conn) => conn,
        Err(e) => {
            tracing::debug!(error = %e, "client handshake failed");
            return;
        }
    };
    // The endpoint accepts only the ALPNs of the framings.
    let link = match Link::new(conn.clone()) {
        Ok(link) => link,
        Err(e) => {
            tracing::error!(error = %e, "accepted a connection under a foreign ALPN");
            return close(&conn, Close::Internal);
        }
    };

    let span = tracing::info_span!("client", remote = %conn.remote_id().fmt_short());
    async {
        let reason = tokio::select! {
            reason = serve(&link, filer, &volumes, view) => reason,
            () = cancel.cancelled() => Some(Close::ShuttingDown),
        };
        match reason {
            Some(reason) => {
                tracing::debug!(reason = ?reason, "closing client connection");
                close(&conn, reason);
            }
            None => tracing::debug!("client hung up"),
        }
    }
    .instrument(span)
    .await
}

/// Serves one connection. Returns the reason to close it, or `None` if the
/// client already closed it.
async fn serve(
    link: &Link,
    filer: EndpointId,
    volumes: &Volumes,
    mut view: watch::Receiver<View>,
) -> Option<Close> {
    let client = link.connection().remote_id();
    let (volume, held) = match timeout(HELLO_TIMEOUT, admit(link, filer, volumes, &view)).await {
        Ok(Ok(admitted)) => admitted,
        Ok(Err(reason)) => return reason,
        Err(_) => return Some(Close::Breach),
    };
    let Some(Served { backing, role }) = volumes.get(&volume) else {
        tracing::error!(%volume, "admitted a client to a volume this filer has no directory for");
        return Some(Close::Internal);
    };
    tracing::info!(%volume, mode = %held, framing = %link.framing(), "client admitted");

    // This is dropped with the connection, which ends all operations that still run.
    let mut operations: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            Some(res) = operations.join_next() => {
                if let Err(e) = res && e.is_panic() {
                    tracing::error!(error = %e, "operation task panicked");
                }
            }
            // The stream limit of the connection sets how many operations
            // run at the same time. A stream counts until its reply is read.
            stream = link.accept() => match stream {
                Ok((send, recv)) => {
                    operations.spawn(operation(Arc::clone(backing), held, send, recv));
                }
                Err(_) => return None,
            },
            changed = view.changed() => {
                // The task of the view ended, so the filer is stopping.
                if changed.is_err() {
                    return Some(Close::ShuttingDown);
                }
                let reason = revoked(role, &view.borrow_and_update(), filer, &volume, client, held);
                if let Some(reason) = reason {
                    tracing::info!(%volume, reason = ?reason, "client no longer permitted");
                    return Some(reason);
                }
            }
        }
    }
}

/// Reads the [`Hello`] of the client and replies to it. Returns the volume
/// and the mode of the client, or the reason to close. The reason is `None`
/// if the connection is already closed.
async fn admit(
    link: &Link,
    filer: EndpointId,
    volumes: &Volumes,
    view: &watch::Receiver<View>,
) -> Result<(VolumeName, Mode), Option<Close>> {
    let (mut send, mut recv) = link.accept().await.map_err(|_| None)?;
    let hello: Hello = read_frame(&mut recv).await.map_err(|error| {
        tracing::debug!(%error, "reading the client's hello");
        Some(Close::Breach)
    })?;
    let client = link.connection().remote_id();
    let judged = match volumes.get(&hello.volume) {
        Some(served) => judge(&served.role, &view.borrow(), filer, &hello.volume, client),
        None => Err(Close::NotPermitted),
    };
    let mode = judged.map_err(|reason| {
        tracing::debug!(volume = %hello.volume, reason = ?reason, "refusing client");
        Some(reason)
    })?;
    write_frame(&mut send, &Welcome::new(mode))
        .await
        .map_err(|_| None)?;
    send.finish().await.map_err(|_| None)?;
    Ok((hello.volume, mode))
}

/// Serves one operation: reads the request, does it, and sends the reply.
async fn operation(backing: Arc<Backing>, held: Mode, mut send: Outbound, mut recv: Inbound) {
    let request: Request = match read_frame(&mut recv).await {
        Ok(request) => request,
        Err(error) => {
            tracing::debug!(%error, "reading a request");
            return;
        }
    };
    let reply = match request {
        request if held < Mode::ReadWrite && request.mutates() => Reply::Error(Errno::ReadOnly),
        Request::Put(put) => put_file(backing, put, &mut recv)
            .await
            .map_or_else(Reply::Error, Reply::Attr),
        request => blocking(move || Ok(backing.handle(request)))
            .await
            .unwrap_or_else(Reply::Error),
    };
    // The unread bytes of a put are not necessary. This fails only if the
    // stream already ended.
    let _ = recv.stop(VarInt::from_u32(0));
    if let Err(error) = write_frame(&mut send, &reply).await {
        tracing::debug!(%error, "writing a reply");
        return;
    }
    if let Err(error) = send.finish().await {
        tracing::debug!(%error, "finishing a reply");
    }
}

/// Runs `work` on the backing filesystem. The work blocks.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Errno> + Send + 'static,
) -> Result<T, Errno> {
    tokio::task::spawn_blocking(work).await.unwrap_or_else(|e| {
        tracing::error!(error = %e, "operation panicked");
        Err(Errno::Io)
    })
}

/// Serves a put. It reads the bytes, then the digest that the bytes must
/// hash to. It writes the bytes to a partial file, and moves that file into
/// place only after it has both.
async fn put_file(backing: Arc<Backing>, put: Put, recv: &mut Inbound) -> Result<Attr, Errno> {
    let (partial, file) = {
        let (backing, put) = (Arc::clone(&backing), put.clone());
        blocking(move || backing.begin_put(&put)).await?
    };
    let mut file = tokio::fs::File::from_std(file);
    let digest = receive(recv, put.size, &mut file).await?;
    file.flush().await.map_err(|_| Errno::Io)?;
    let file = file.into_std().await;

    let sealed: Sealed = read_frame(recv).await.map_err(|error| {
        tracing::debug!(%error, "reading a put's digest");
        Errno::Invalid
    })?;
    if sealed.digest != digest {
        tracing::debug!(name = %put.name, "a put's bytes do not match its digest");
        return Err(Errno::Invalid);
    }
    blocking(move || backing.finish_put(partial, file, &put, digest)).await
}

/// Copies exactly `size` bytes from `recv` into `file`, and returns their
/// digest.
async fn receive(
    recv: &mut Inbound,
    size: u64,
    file: &mut tokio::fs::File,
) -> Result<Digest, Errno> {
    let mut hasher = blake3::Hasher::new();
    let mut body = recv.take(size);
    let mut buf = vec![0; 256 * 1024];
    loop {
        let n = body.read(&mut buf).await.map_err(|error| {
            tracing::debug!(%error, "reading a put's bytes");
            Errno::Io
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n]).await.map_err(|error| {
            tracing::debug!(%error, "writing a put's bytes");
            backing_errno(error)
        })?;
    }
    // The stream ended before the size in the header.
    if body.limit() > 0 {
        return Err(Errno::Invalid);
    }
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, sync::Arc};

    use iroh::EndpointAddr;
    use lotus_sdk::Value;

    use super::*;
    use crate::ledger::{ALLOWED_CLIENTS, ENDPOINT, Entry};

    fn id(seed: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[seed; 32]).public()
    }

    fn volume() -> VolumeName {
        VolumeName::try_new("scratch").unwrap()
    }

    /// A view of one volume, `scratch`, that `filer` claims and that
    /// permits `clients`.
    fn view(filer: EndpointId, clients: &[(EndpointId, &str)]) -> View {
        let allowed: Value = clients
            .iter()
            .map(|(id, mode)| {
                (
                    id.to_z32(),
                    Value::from_iter([("endpoint_id", id.to_z32()), ("mode", (*mode).to_owned())]),
                )
            })
            .collect();
        let namespace = Value::from_iter([(
            "scratch",
            Value::Map(BTreeMap::from([
                (
                    ENDPOINT.to_owned(),
                    Value::try_from(&EndpointAddr::new(filer)).unwrap(),
                ),
                (ALLOWED_CLIENTS.to_owned(), allowed),
            ])),
        )]);
        View::Read(Arc::new(BTreeMap::from([(
            volume(),
            Entry::find(Some(&namespace), &volume()).unwrap(),
        )])))
    }

    #[test]
    fn a_listed_client_is_admitted_at_its_mode() {
        let view = view(id(1), &[(id(2), "rw"), (id(3), "ro")]);
        assert_eq!(
            judge(&Role::Primary, &view, id(1), &volume(), id(2)),
            Ok(Mode::ReadWrite)
        );
        assert_eq!(
            judge(&Role::Primary, &view, id(1), &volume(), id(3)),
            Ok(Mode::ReadOnly)
        );
    }

    #[test]
    fn an_unlisted_client_and_an_unknown_volume_are_refused_alike() {
        let view = view(id(1), &[(id(2), "rw")]);
        let other = VolumeName::try_new("other").unwrap();
        assert_eq!(
            judge(&Role::Primary, &view, id(1), &volume(), id(9)),
            Err(Close::NotPermitted)
        );
        assert_eq!(
            judge(&Role::Primary, &view, id(1), &other, id(2)),
            Err(Close::NotPermitted)
        );
    }

    #[test]
    fn another_filers_volume_is_unavailable_to_its_clients_only() {
        let view = view(id(7), &[(id(2), "rw")]);
        assert_eq!(
            judge(&Role::Primary, &view, id(1), &volume(), id(2)),
            Err(Close::Unavailable)
        );
        assert_eq!(
            judge(&Role::Primary, &view, id(1), &volume(), id(9)),
            Err(Close::NotPermitted)
        );
    }

    /// A view of `scratch` that `filer` claims, with `replica` listed as a
    /// replica, and that permits `clients`.
    fn replicated(filer: EndpointId, replica: EndpointId, clients: &[(EndpointId, &str)]) -> View {
        let View::Read(volumes) = view(filer, clients) else {
            unreachable!("the view is read")
        };
        let mut entry = volumes[&volume()].clone();
        entry.replicas = Some(BTreeMap::from([(
            "attic".to_owned(),
            crate::ledger::Claim::Endpoint(EndpointAddr::new(replica)),
        )]));
        View::Read(Arc::new(BTreeMap::from([(volume(), entry)])))
    }

    fn attic() -> Role {
        Role::Replica("attic".parse().unwrap())
    }

    #[test]
    fn a_replica_lets_only_the_volumes_filer_write() {
        let view = replicated(id(1), id(5), &[(id(2), "rw"), (id(3), "ro")]);
        let judged = |client| judge(&attic(), &view, id(5), &volume(), client);
        assert_eq!(judged(id(1)), Ok(Mode::ReadWrite));
        assert_eq!(judged(id(2)), Ok(Mode::ReadOnly));
        assert_eq!(judged(id(3)), Ok(Mode::ReadOnly));
        assert_eq!(judged(id(9)), Err(Close::NotPermitted));
    }

    #[test]
    fn a_replica_the_ledger_does_not_list_is_unavailable() {
        let view = replicated(id(1), id(6), &[(id(2), "rw")]);
        let judged = |client| judge(&attic(), &view, id(5), &volume(), client);
        assert_eq!(judged(id(1)), Err(Close::Unavailable));
        assert_eq!(judged(id(2)), Err(Close::Unavailable));
        assert_eq!(judged(id(9)), Err(Close::NotPermitted));
    }

    /// After a takeover, the old filer of the volume cannot write the copy.
    #[test]
    fn a_replica_hangs_up_on_a_filer_that_lost_the_volume() {
        let moved = replicated(id(7), id(5), &[(id(2), "rw")]);
        assert_eq!(
            revoked(&attic(), &moved, id(5), &volume(), id(1), Mode::ReadWrite),
            Some(Close::Revoked)
        );
    }

    #[test]
    fn an_unreadable_ledger_admits_nobody() {
        assert_eq!(
            judge(&Role::Primary, &View::Unreadable, id(1), &volume(), id(2)),
            Err(Close::Unavailable)
        );
    }

    #[test]
    fn a_connection_stays_while_its_grant_does() {
        let held = Mode::ReadOnly;
        let stays = |view: &View| revoked(&Role::Primary, view, id(1), &volume(), id(2), held);
        assert_eq!(stays(&view(id(1), &[(id(2), "ro")])), None);
        assert_eq!(stays(&view(id(1), &[(id(2), "ro"), (id(3), "rw")])), None);
        assert_eq!(stays(&view(id(1), &[(id(2), "rw")])), None);
        assert_eq!(stays(&View::Unreadable), None);
    }

    #[test]
    fn a_connection_is_hung_up_on_when_its_grant_goes_or_narrows() {
        let gone = view(id(1), &[(id(3), "rw")]);
        let narrowed = view(id(1), &[(id(2), "ro")]);
        let moved = view(id(7), &[(id(2), "rw")]);
        let held = Mode::ReadWrite;
        assert_eq!(
            revoked(&Role::Primary, &gone, id(1), &volume(), id(2), held),
            Some(Close::Revoked)
        );
        assert_eq!(
            revoked(&Role::Primary, &narrowed, id(1), &volume(), id(2), held),
            Some(Close::Revoked)
        );
        assert_eq!(
            revoked(&Role::Primary, &moved, id(1), &volume(), id(2), held),
            Some(Close::Unavailable)
        );
    }
}
