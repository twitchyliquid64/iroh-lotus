//! The client: a socket path. Each request uses a new connection.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use lotusd_rpc::{
    AnsweredOnce, Call, ChainRange, Compact, Compacted, CreateInvite, GetChainRange, GetEnvelopes,
    GetStatus, GetVersion, InviteCode, ListNamespaces, Method, NamespaceList, NodeStatus, Queried,
    Query, QueryKind, Read, SetAtHead, ValueAt, Watch, WatchSelector, WeakDelete,
    WeakDeleteMatching, WeakIncrement, WeakPush, WeakSet, Written,
};
use tokio::net::UnixStream;
use wire::{
    msg::{NamespaceKey, Predicate, Value},
    subkey::SubkeyPath,
};

use crate::{Error, Streaming, find_state_dir, socket_in};

/// A lotusd daemon, identified by its control socket.
///
/// The client holds only the path. Each request opens its own connection, as
/// the protocol requires. Thus a client is cheap to make, clone and keep, and
/// it is never stale. The client checks nothing until it sends a request. See
/// [`Error::is_daemon_unreachable`] for the error when no daemon is there.
#[derive(Debug, Clone)]
pub struct Client {
    socket: PathBuf,
}

impl Client {
    /// Returns a client for the daemon at the control socket `socket`.
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    /// Returns a client for the daemon that runs with `--state-dir dir`.
    pub fn in_state_dir(dir: impl AsRef<Path>) -> Self {
        Self::new(socket_in(dir.as_ref()))
    }

    /// Returns a client for the default daemon of this machine. The state
    /// directory is `$LOTUS_STATE_DIR`. If it is not set, the state directory
    /// is the first that exists of the state directory of the user and the
    /// state directory of the machine ([`SYSTEM_STATE_DIR`](crate::SYSTEM_STATE_DIR)).
    /// See [`find_state_dir`].
    pub fn discover() -> Result<Self, Error> {
        find_state_dir()
            .map(Self::in_state_dir)
            .ok_or(Error::NoStateDir)
    }

    /// Returns the control socket to which this client connects.
    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    async fn connect(&self) -> Result<UnixStream, Error> {
        UnixStream::connect(&self.socket)
            .await
            .map_err(|source| Error::Connect {
                path: self.socket.clone(),
                source,
            })
    }

    /// Sends `method` and reads its one response.
    ///
    /// Use this for the methods that the daemon answers exactly once. A method
    /// that streams its responses (for example, [`Watch`] or [`GetEnvelopes`])
    /// is not [`AnsweredOnce`]. Use [`stream`](Self::stream) for it.
    pub async fn call<M: AnsweredOnce>(&self, method: M) -> Result<M::Response, Error> {
        lotusd_rpc::call(self.connect().await?, method)
            .await
            .map_err(Error::Rpc)
    }

    /// Sends `method` and returns its responses as they arrive.
    pub async fn stream<M: Method>(&self, method: M) -> Result<Streaming<M>, Error> {
        Call::send(self.connect().await?, method)
            .await
            .map(Streaming::new)
            .map_err(Error::Rpc)
    }

    /// Returns the version of the daemon.
    pub async fn version(&self) -> Result<String, Error> {
        self.call(GetVersion {}).await
    }

    /// Returns the identity of the daemon, the part of the chain that it
    /// holds, and the state of its peers.
    pub async fn status(&self) -> Result<NodeStatus, Error> {
        self.call(GetStatus {}).await
    }

    /// Returns the part of the chain that the daemon holds.
    pub async fn chain_range(&self) -> Result<ChainRange, Error> {
        self.call(GetChainRange {}).await
    }

    /// Returns all namespaces in the ledger and the shape of each namespace.
    pub async fn list_namespaces(&self) -> Result<NamespaceList, Error> {
        self.call(ListNamespaces {}).await
    }

    /// Returns the value at `path` in `key`, and the head at which the daemon
    /// read it. If `path` is `None`, the value is the whole namespace.
    pub async fn read(
        &self,
        key: NamespaceKey,
        path: impl Into<Option<SubkeyPath>>,
    ) -> Result<ValueAt, Error> {
        self.call(Read {
            key,
            path: path.into(),
        })
        .await
    }

    /// Returns the structure at `path` in `key`: its shape, the number of
    /// entries, and the keys of a map. It does not return the values.
    pub async fn query(
        &self,
        key: NamespaceKey,
        path: impl Into<Option<SubkeyPath>>,
        kind: QueryKind,
    ) -> Result<Queried, Error> {
        self.call(Query {
            key,
            path: path.into(),
            kind,
        })
        .await
    }

    /// Writes `value` at `path` in `key`. If `path` is `None`, `value` is the
    /// whole namespace. If the ledger does not hold the namespace, this
    /// creates it.
    ///
    /// This is a weak write, as are the other writes here. Only the daemon
    /// signs it, and the daemon chains it onto its current head, with no
    /// precondition. If the rules of the ledger refuse the write, the error is
    /// [rejected](Error::is_rejected).
    pub async fn set(
        &self,
        key: NamespaceKey,
        path: impl Into<Option<SubkeyPath>>,
        value: impl Into<Value>,
    ) -> Result<Written, Error> {
        self.call(WeakSet {
            key,
            path: path.into(),
            value: value.into(),
        })
        .await
    }

    /// Sets the value if the canonical head still equals `head`.
    pub async fn set_at_head(
        &self,
        head: wire::EnvelopeDigest,
        key: NamespaceKey,
        path: impl Into<Option<SubkeyPath>>,
        value: impl Into<Value>,
    ) -> Result<Written, Error> {
        self.call(SetAtHead {
            head,
            set: WeakSet {
                key,
                path: path.into(),
                value: value.into(),
            },
        })
        .await
    }

    /// Appends `value` to the array at `path` in `key`.
    pub async fn push(
        &self,
        key: NamespaceKey,
        path: impl Into<Option<SubkeyPath>>,
        value: impl Into<Value>,
    ) -> Result<Written, Error> {
        self.call(WeakPush {
            key,
            path: path.into(),
            value: value.into(),
        })
        .await
    }

    /// Clears the value at `path` in `key`. If `path` is `None`, deletes the
    /// whole namespace. A clear of a value that does not exist is rejected.
    pub async fn delete(
        &self,
        key: NamespaceKey,
        path: impl Into<Option<SubkeyPath>>,
    ) -> Result<Written, Error> {
        self.call(WeakDelete {
            key,
            path: path.into(),
        })
        .await
    }

    /// Adds `delta` to the integer at `path` in `key`. A negative `delta`
    /// decrements. To clamp the sum, [`call`](Self::call) a [`WeakIncrement`]
    /// with its bounds set.
    pub async fn increment(
        &self,
        key: NamespaceKey,
        path: impl Into<Option<SubkeyPath>>,
        delta: i64,
    ) -> Result<Written, Error> {
        self.call(WeakIncrement {
            key,
            path: path.into(),
            delta,
            min: None,
            max: None,
        })
        .await
    }

    /// Removes each entry that `predicate` matches from the container at
    /// `path` in `key`. It is not an error if no entry matches.
    pub async fn delete_matching(
        &self,
        key: NamespaceKey,
        path: impl Into<Option<SubkeyPath>>,
        predicate: Predicate,
    ) -> Result<Written, Error> {
        self.call(WeakDeleteMatching {
            key,
            path: path.into(),
            predicate,
        })
        .await
    }

    /// Returns an invite that a blank node uses to join the cluster. The
    /// cluster trusts the key of the node at `weight`. The invite is valid
    /// for `ttl` on the clock of the daemon. The daemon sets a maximum on `ttl`.
    pub async fn invite(&self, weight: u32, ttl: Duration) -> Result<InviteCode, Error> {
        self.call(CreateInvite {
            weight,
            ttl_millis: u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX),
        })
        .await
    }

    /// Prunes, now, the envelopes that the retention policy of the daemon
    /// no longer keeps.
    pub async fn compact(&self) -> Result<Compacted, Error> {
        self.call(Compact {}).await
    }

    /// Returns the envelopes that `select` selects, one frame for each. For a
    /// chain walk, the oldest envelope is first. If the request asks for
    /// envelopes that the daemon does not hold, the stream ends early and
    /// does not fail.
    pub async fn envelopes(&self, select: GetEnvelopes) -> Result<Streaming<GetEnvelopes>, Error> {
        self.stream(select).await
    }

    /// Returns each movement of the chain that `selector` selects, until the
    /// stream is dropped. See the crate docs for how to read values with a
    /// watch.
    pub async fn watch(&self, selector: WatchSelector) -> Result<Streaming<Watch>, Error> {
        self.stream(Watch { selector }).await
    }
}
