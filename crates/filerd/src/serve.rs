//! The gate. It accepts client connections on the endpoint of the filer,
//! and limits each client to the permission that the ledger gives its
//! device.
//!
//! The client presents a delegation from its device key in its [`Hello`].
//! The gate checks it against the endpoint id that iroh authenticated and
//! the ALPN of the connection, and from then on judges the device
//! ([`service_runtime::gate`]): when the client names the volume, and again
//! on each change to the ledger. It closes the connection only when the
//! grant of the device goes or narrows.
//!
//! After the gate accepts a client, each stream that the client opens is one
//! operation on the volume ([`filer_proto::fs`]). Each operation runs on its
//! own task. The mode of a connection is fixed when the gate accepts it. A
//! grant that decreases closes the connection, and does not change it. Thus
//! each operation is limited to the mode in the welcome. The gate refuses
//! an operation that changes the volume from a read-only client
//! ([`Errno::ReadOnly`]) before the operation gets to the directory.
//!
//! The operations on the directory block, so the gate runs each of them
//! with `spawn_blocking`. The gate itself serves a put: it reads the bytes
//! from the stream into the partial file. After each operation, the gate
//! stops the bytes of the stream that it did not read. Thus a client whose
//! put is refused does not continue to write into a full window.
//!
//! The gate judges with the last known good state of the ledger. If the
//! ledger cannot be read, it keeps admitting and closing by that state, so
//! that a restart of the local daemon does not unmount all clients. A gate
//! that has never read the ledger admits nobody.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use filer_client::Filers;
use filer_proto::{
    Close, Hello, Mode, VolumeName, Welcome,
    fs::{Attr, Errno, Reply, Request},
    link::{Inbound, Link, Outbound},
    push::{Digest, Put, Sealed},
    read_frame, write_frame,
};
use iroh::{
    Endpoint, EndpointId,
    endpoint::{Connection, VarInt},
};
use service_runtime::{Denial, Peer, authenticate, judge, revoked};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::{
    Served, View,
    backing::{Backing, errno as backing_errno},
};

/// The volumes of a filer.
pub(crate) type Volumes = Arc<BTreeMap<VolumeName, Served>>;

/// The time that a client has to name the volume that it wants.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

fn close(conn: &Connection, reason: Close) {
    conn.close(VarInt::from_u32(reason.code()), reason.reason());
}

/// The close code for a denial of the gate.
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
    pub(crate) volumes: Volumes,
    pub(crate) view: watch::Receiver<View>,
    pub(crate) limit: usize,
}

impl Gate {
    pub(crate) async fn run(self, cancel: CancellationToken) {
        let filer = self.endpoint.id();
        let (volumes, view, stop) = (self.volumes, self.view, cancel.clone());
        service_runtime::gate::accept(self.endpoint, self.limit, cancel, move |conn| {
            connection(
                conn,
                filer,
                Arc::clone(&volumes),
                view.clone(),
                stop.clone(),
            )
        })
        .await
    }
}

/// Serves one client until one side closes the connection.
async fn connection(
    conn: Connection,
    filer: EndpointId,
    volumes: Volumes,
    view: watch::Receiver<View>,
    cancel: CancellationToken,
) {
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
        // A dropped operation finishes its unfinished `SendStream`, so a
        // client could see a clean end before the close. Close first, then
        // drop.
        let serving = serve(&link, filer, &volumes, view);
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
    let (volume, peer, held) =
        match timeout(HELLO_TIMEOUT, admit(link, filer, volumes, &view)).await {
            Ok(Ok(admitted)) => admitted,
            Ok(Err(reason)) => return reason,
            Err(_) => return Some(Close::Breach),
        };
    let Some(Served { backing, role }) = volumes.get(&volume) else {
        tracing::error!(%volume, "admitted a client to a volume this filer has no directory for");
        return Some(Close::Internal);
    };
    tracing::info!(%volume, device = %peer.device.fmt_short(), mode = %held, framing = %link.framing(), "client admitted");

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
                // Close before `operations` drops: see `connection`.
                if changed.is_err() {
                    close(link.connection(), Close::ShuttingDown);
                    return Some(Close::ShuttingDown);
                }
                let reason = revoked::<Filers>(role, &view.borrow_and_update(), filer, &volume, peer, held);
                if let Some(reason) = reason.map(closing) {
                    tracing::info!(%volume, reason = ?reason, "client no longer permitted");
                    close(link.connection(), reason);
                    return Some(reason);
                }
            }
        }
    }
}

/// Reads the [`Hello`] of the client, checks its delegation, and replies.
/// Returns the volume, the peer and its mode, or the reason to close. The
/// reason is `None` if the connection is already closed.
async fn admit(
    link: &Link,
    filer: EndpointId,
    volumes: &Volumes,
    view: &watch::Receiver<View>,
) -> Result<(VolumeName, Peer, Mode), Option<Close>> {
    let (mut send, mut recv) = link.accept().await.map_err(|_| None)?;
    let hello: Hello = read_frame(&mut recv).await.map_err(|error| {
        tracing::debug!(%error, "reading the client's hello");
        Some(Close::Breach)
    })?;
    let peer = authenticate(link.connection(), &hello.delegation).map_err(|error| {
        tracing::debug!(%error, "refusing client: its delegation does not hold");
        Some(Close::NotPermitted)
    })?;
    let judged = match volumes.get(&hello.volume) {
        Some(served) => judge::<Filers>(&served.role, &view.borrow(), filer, &hello.volume, peer),
        None => Err(Denial::NotPermitted),
    };
    let mode = judged.map_err(|reason| {
        tracing::debug!(volume = %hello.volume, device = %peer.device.fmt_short(), reason = ?reason, "refusing client");
        Some(closing(reason))
    })?;
    write_frame(&mut send, &Welcome::new(mode))
        .await
        .map_err(|_| None)?;
    send.finish().await.map_err(|_| None)?;
    Ok((hello.volume, peer, mode))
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
