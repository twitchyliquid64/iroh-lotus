//! The peer-ingress actor. It accepts connections from peers on the iroh
//! endpoint of this node, and serves the protocol that each connection opened.
//!
//! This actor handles inbound connections only. Other components dial
//! peers and schedule pulls. Each protocol that a peer can use has its own
//! ALPN ([`Protocol`]), so a connection has exactly one protocol. The actor
//! dispatches the connection once, at accept. Each session on a connection
//! runs on its own task, outside the mainloop, through the same actor
//! messages that all other callers use.
//!
//! The actor serves a sync connection only if `_lotus_nodes` lists an
//! endpoint with the id of the peer. It reads `_lotus_nodes` one time, at
//! accept: a node that is delisted during a connection keeps that
//! connection until the connection drops. If the actor cannot read the
//! ledger, it refuses the connection. A bootstrap connection is exempt,
//! because a node joins in order to be listed.
//!
//! The server actor spawns and owns this actor. This actor reaches the
//! server through a `WeakServerHandle`, which it upgrades for each
//! connection. If this actor held a strong handle, the mainloop and this
//! actor would keep each other alive, and neither would shut down.

use std::{ops::ControlFlow, time::Duration};

use iroh::{
    Endpoint,
    endpoint::{Connection, Incoming, VarInt},
};
use tokio::{
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::{
    Responder, ServerHandle, bootstrap,
    peer_link::{Link, SyncedLinks},
    server::WeakServerHandle,
};

/// The maximum number of peer connections that are served at the same
/// time. The handshake refuses more connections.
pub const DEFAULT_CONNECTION_LIMIT: usize = 64;

/// The time that open connections have to close cleanly on shutdown. After
/// this time, their tasks are aborted.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// The protocols that a peer can open a connection for. Each protocol has
/// one ALPN.
///
/// This is the only place where the ALPN set of the daemon is written. The
/// endpoint is bound with [`Protocol::alpns`], and an accepted connection
/// is routed by [`Protocol::from_alpn`]. To add a peer RPC, add a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// A peer pulls the canonical path of this node: the protocol of the
    /// [`sync`] crate.
    Sync,
    /// A blank node joins by invite: [`bootstrap`].
    Bootstrap,
}

impl Protocol {
    /// All protocols that this daemon accepts.
    pub const ALL: [Protocol; 2] = [Protocol::Sync, Protocol::Bootstrap];

    /// The ALPN that identifies this protocol at the handshake.
    pub fn alpn(self) -> &'static [u8] {
        match self {
            Protocol::Sync => sync::ALPN,
            Protocol::Bootstrap => bootstrap::ALPN,
        }
    }

    /// The ALPN list to bind the endpoint with, in the form that
    /// [`iroh::endpoint::Builder::alpns`] accepts.
    pub fn alpns() -> Vec<Vec<u8>> {
        Self::ALL.iter().map(|p| p.alpn().to_vec()).collect()
    }

    /// The protocol that an accepted connection negotiated, if this daemon
    /// supports it.
    pub fn from_alpn(alpn: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.alpn() == alpn)
    }
}

/// The reason that this side closed a connection, as the QUIC application
/// close code that the peer receives. The egress uses the same codes, so a
/// code has the same meaning from each side.
#[derive(Debug, Clone, Copy)]
pub(crate) enum CloseReason {
    ShuttingDown,
    Breach,
    Local,
    UnknownProtocol,
    /// The ledger no longer lists the node that this connection was kept for.
    Removed,
    /// The ledger does not list the peer that opened the connection.
    Unlisted,
}

impl CloseReason {
    fn code(self) -> VarInt {
        VarInt::from_u32(match self {
            CloseReason::ShuttingDown => 1,
            CloseReason::Breach => 2,
            CloseReason::Local => 3,
            CloseReason::UnknownProtocol => 4,
            CloseReason::Removed => 5,
            CloseReason::Unlisted => 6,
        })
    }

    fn message(self) -> &'static [u8] {
        match self {
            CloseReason::ShuttingDown => b"shutting down",
            CloseReason::Breach => b"protocol breach",
            CloseReason::Local => b"internal error",
            CloseReason::UnknownProtocol => b"unknown protocol",
            CloseReason::Removed => b"removed from cluster",
            CloseReason::Unlisted => b"not a listed node",
        }
    }

    pub(crate) fn close(self, conn: &Connection) {
        conn.close(self.code(), self.message());
    }
}

#[derive(Debug)]
enum IngressMsg {
    Shutdown(Responder<(), ()>),
    Connections(Responder<usize, ()>),
}

/// The peer-ingress actor, before it is spawned.
#[derive(Debug)]
pub(crate) struct PeerIngress {
    endpoint: Endpoint,
    server: WeakServerHandle,
    limit: usize,
    links: SyncedLinks,
}

impl PeerIngress {
    pub(crate) fn new(endpoint: Endpoint, server: WeakServerHandle, links: SyncedLinks) -> Self {
        Self {
            endpoint,
            server,
            links,
            limit: DEFAULT_CONNECTION_LIMIT,
        }
    }

    /// Sets the maximum number of peer connections that are served at the
    /// same time.
    pub(crate) fn with_connection_limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }

    /// Starts the accept loop on its own task. Returns the handle that the
    /// server uses to control it.
    pub(crate) fn spawn(self) -> PeerIngressHandle {
        let (tx, rx) = mpsc::channel(8);
        let join = tokio::spawn(self.run(rx));
        PeerIngressHandle { tx, join }
    }

    async fn run(self, mut cmd: mpsc::Receiver<IngressMsg>) {
        let mut conns: JoinSet<()> = JoinSet::new();
        let cancel = CancellationToken::new();

        loop {
            tokio::select! {
                // Commands have priority over new peers, so a busy endpoint
                // does not delay a shutdown.
                biased;

                msg = cmd.recv() => match msg {
                    Some(IngressMsg::Shutdown(r)) => {
                        Self::stop(conns, cancel).await;
                        r.respond(Ok(()));
                        return;
                    }
                    Some(IngressMsg::Connections(r)) => r.respond(Ok(conns.len())),
                    // The server dropped this actor: the server is stopping.
                    None => return Self::stop(conns, cancel).await,
                },
                // Remove finished connections, so `conns.len()` is the count
                // of live connections.
                Some(res) = conns.join_next() => {
                    if let Err(e) = res && e.is_panic() {
                        tracing::error!(error = %e, "peer connection task panicked");
                    }
                }
                incoming = self.endpoint.accept() => {
                    // Another component closed the endpoint.
                    let Some(incoming) = incoming else {
                        return Self::stop(conns, cancel).await;
                    };
                    if conns.len() >= self.limit {
                        tracing::debug!(remote = ?incoming.remote_addr(), "refusing peer: at connection limit");
                        incoming.refuse();
                        continue;
                    }
                    let Some(server) = self.server.upgrade() else {
                        // The server is about to be dropped.
                        incoming.refuse();
                        return Self::stop(conns, cancel).await;
                    };
                    conns.spawn(Self::handle_incoming(
                        server,
                        incoming,
                        cancel.child_token(),
                        self.links.clone(),
                    ));
                }
            }
        }
    }

    /// Ends all connections and waits for their tasks. Aborts the tasks
    /// that do not stop in time.
    ///
    /// Tells the tasks to stop, and does not wait for them to finish
    /// independently: a session in a request waits for the mainloop, and
    /// on shutdown the mainloop waits for this actor.
    async fn stop(mut conns: JoinSet<()>, cancel: CancellationToken) {
        cancel.cancel();
        let drained = timeout(SHUTDOWN_GRACE, async {
            while conns.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tracing::warn!(
                lingering = conns.len(),
                "aborting peer connections that did not close in time"
            );
            conns.shutdown().await;
        }
    }

    /// Completes the handshake with one peer and serves the protocol that
    /// the peer opened.
    ///
    /// Handshake failures are logged and dropped: the UDP socket of the
    /// endpoint receives all data that the network sends to it, requested
    /// or not.
    async fn handle_incoming(
        server: ServerHandle,
        incoming: Incoming,
        cancel: CancellationToken,
        links: SyncedLinks,
    ) {
        let accepting = match incoming.accept() {
            Ok(accepting) => accepting,
            Err(e) => {
                tracing::debug!(error = %e, "accepting peer connection");
                return;
            }
        };
        let conn = match accepting.await {
            Ok(conn) => conn,
            Err(e) => {
                tracing::debug!(error = %e, "peer handshake failed");
                return;
            }
        };

        let span = tracing::info_span!(
            "peer",
            remote = %conn.remote_id().fmt_short(),
            alpn = %String::from_utf8_lossy(conn.alpn()),
        );
        async {
            tracing::debug!("peer connected");
            tokio::select! {
                () = Self::serve_connection(&server, &conn, links) => {}
                () = cancel.cancelled() => CloseReason::ShuttingDown.close(&conn),
            }
        }
        .instrument(span)
        .await
    }

    /// Serves one connection until the peer closes it or this side closes it.
    async fn serve_connection(server: &ServerHandle, conn: &Connection, links: SyncedLinks) {
        // The endpoint completes handshakes only for the ALPNs that it was
        // bound with. Thus an unknown ALPN here means that the bind does
        // not agree with `ALL`.
        let Some(protocol) = Protocol::from_alpn(conn.alpn()) else {
            tracing::error!(
                "connection accepted under an ALPN the endpoint should not have offered"
            );
            return CloseReason::UnknownProtocol.close(conn);
        };
        match protocol {
            Protocol::Sync => match Self::member(server, conn).await {
                Ok(()) => Self::serve_sync(server, conn, links).await,
                Err(reason) => reason.close(conn),
            },
            // A joining node is not listed yet: the join adds the listing.
            // Thus bootstrap serves all peers that have a token.
            Protocol::Bootstrap => bootstrap::serve(server, conn).await,
        }
    }

    /// Checks that the ledger lists an endpoint with the id of the peer on
    /// this connection. If not, returns the reason to close the connection.
    ///
    /// The identity of the peer is its endpoint id only: iroh authenticated
    /// it at the handshake. Whether that endpoint is a node of this cluster
    /// is ordinary ledger state. Thus the result is only as current as the
    /// head of this node. The check reads the ledger once: if a node is
    /// delisted during a connection, it keeps that connection until the
    /// connection drops. This is the same as on the other side, where the
    /// listing of that side controls what it dials.
    ///
    /// If the ledger cannot be read, the check refuses the peer: a
    /// membership check that passes when it cannot decide is not a
    /// membership check.
    async fn member(server: &ServerHandle, conn: &Connection) -> Result<(), CloseReason> {
        let remote = conn.remote_id();
        let listed = server.peer_addresses().await.map_err(|e| {
            tracing::error!(error = %e, "reading the cluster's node list");
            CloseReason::Local
        })?;
        listed
            .values()
            .any(|addr| addr.id == remote)
            .then_some(())
            .ok_or_else(|| {
                tracing::warn!("refusing a peer the ledger does not list");
                CloseReason::Unlisted
            })
    }

    /// Serves the pulls of the peer and receives its announces, until the
    /// connection ends or a session gives a reason to close it.
    ///
    /// The peer dialled this node, so the peer sends the announces. If the
    /// announced head is not the head of this node, this node pulls it over
    /// the same connection.
    async fn serve_sync(server: &ServerHandle, conn: &Connection, links: SyncedLinks) {
        let mut link = Link::new(conn.clone(), server.clone(), links);
        loop {
            let flow = tokio::select! {
                bi = conn.accept_bi() => match bi {
                    Ok((send, recv)) => {
                        link.serve(send, recv);
                        ControlFlow::Continue(())
                    }
                    Err(e) => return tracing::debug!(reason = %e, "peer connection ended"),
                },
                uni = conn.accept_uni() => match uni {
                    Ok(recv) => link.on_announce(recv).await,
                    Err(e) => return tracing::debug!(reason = %e, "peer connection ended"),
                },
                Some(session) = link.next_session() => link.settle(session),
            };
            if let ControlFlow::Break(reason) = flow {
                return reason.close(conn);
            }
        }
    }
}

/// The handle that the server uses for its ingress actor.
#[derive(Debug)]
pub(crate) struct PeerIngressHandle {
    tx: mpsc::Sender<IngressMsg>,
    join: JoinHandle<()>,
}

impl PeerIngressHandle {
    /// Stops accepting, closes every connection, and waits for the actor to
    /// exit. If the actor is already gone, this is not an error: the actor
    /// stopped for its own reason, and the outcome is the same.
    pub(crate) async fn shutdown(self) {
        let (send, recv) = Responder::channel();
        let _ = self.tx.send(IngressMsg::Shutdown(send)).await;
        let _ = recv.await;
        if let Err(e) = self.join.await
            && e.is_panic()
        {
            tracing::error!(error = %e, "peer ingress panicked");
        }
    }

    /// The number of peer connections that are served now.
    pub(crate) async fn connections(&self) -> Result<usize, ()> {
        let (send, recv) = Responder::channel();
        let _ = self.tx.send(IngressMsg::Connections(send)).await;
        recv.await.map_err(|_| ())?
    }
}
