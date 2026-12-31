//! Lotus selects the current snapshots and the primary library endpoints.
//! The native blob protocol serves only hashes authorized by the catalog
//! or by a current snapshot pointer.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::{Read, Write},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use futures::{Stream, StreamExt, stream};
use iroh::{
    EndpointAddr, EndpointId, Watcher,
    endpoint::Connection,
    protocol::{AcceptError, ProtocolHandler},
};
use iroh_blobs::{
    BlobsProtocol,
    get::request::{GetBlobItem, get_blob},
    provider::events::{
        AbortReason, ConnectMode, EventMask, EventSender, ProviderMessage, RequestMode,
        RequestUpdate,
    },
};
use library_client::{DOCUMENT_LIMIT, Digest, Document};
use lotus_sdk::{Client, Value};
use serde::{Deserialize, Serialize};
use service_ledger::{Claim, ENDPOINT, Entry, Service, entry_path, namespace, schema, schema_path};
use service_runtime::Snapshot;
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::watch,
    time::{Instant, interval, timeout},
};
use tokio_util::sync::CancellationToken;

use crate::{
    State,
    catalog::{Dataset, Reader, valid_record_id, validate_metadata},
};

const SNAPSHOT_LIMIT: u64 = 32 * 1024 * 1024;
const DECODE_LIMIT: u64 = 128 * 1024 * 1024;
const DIAL_TIMEOUT: Duration = Duration::from_secs(4);
/// The longest wait for the next item of a blob transfer. A transfer that
/// keeps moving has no limit, because a throttled relay can be very slow.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const CATALOG: &str = "catalog";
const INVENTORY: &str = "inventory";

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Libraries;

impl Service for Libraries {
    type Name = service_ledger::ClientName;

    const NAMESPACE: &'static str = "libraries";
    const TICKET_PREFIX: &'static str = "library1";
    const SERVER: &'static str = "library";
    const ITEM: &'static str = "library";

    fn extra_fields() -> Vec<(&'static str, Value)> {
        let typed = |kind: &str| Value::from_iter([("type", Value::from(kind))]);
        let pointer = Value::from_iter([
            ("type", "struct".into()),
            (
                "fields",
                Value::from_iter([
                    ("hash", typed("string")),
                    ("size", typed("int")),
                    ("generation", typed("int")),
                ]),
            ),
            (
                "required",
                ["hash", "size", "generation"].into_iter().collect(),
            ),
        ]);
        vec![(CATALOG, pointer.clone()), (INVENTORY, pointer)]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pointer {
    hash: Digest,
    generation: u64,
    size: u64,
}

impl Pointer {
    fn from_value(value: &Value) -> Option<Self> {
        let Value::Map(fields) = value else {
            return None;
        };
        let (Value::String(hash), Value::Int(generation), Value::Int(size)) = (
            fields.get("hash")?,
            fields.get("generation")?,
            fields.get("size")?,
        ) else {
            return None;
        };
        Some(Self {
            hash: hash.parse().ok()?,
            generation: (*generation).try_into().ok()?,
            size: (*size).try_into().ok()?,
        })
    }

    fn value(self) -> Result<Value> {
        Ok(Value::from_iter([
            ("hash", Value::from(self.hash.to_string())),
            ("generation", Value::Int(self.generation.try_into()?)),
            ("size", Value::Int(self.size.try_into()?)),
        ]))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub label: String,
    addr: EndpointAddr,
    pointers: BTreeMap<&'static str, Pointer>,
}

pub type Peers = BTreeMap<EndpointId, Peer>;

fn parse(value: Option<&Value>) -> Peers {
    let Some(Value::Map(fields)) = value else {
        return Peers::new();
    };
    Entry::all::<Libraries>(value)
        .into_iter()
        .filter_map(|(name, entry)| {
            let Claim::Endpoint(addr) = entry.claim else {
                return None;
            };
            let Value::Map(entry) = fields.get(name.as_ref())? else {
                return None;
            };
            let pointers = [CATALOG, INVENTORY]
                .into_iter()
                .filter_map(|kind| Some((kind, Pointer::from_value(entry.get(kind)?)?)))
                .collect();
            Some((
                addr.id,
                Peer {
                    label: name.to_string(),
                    addr,
                    pointers,
                },
            ))
        })
        .collect()
}

pub async fn follow(
    client: Client,
    view: watch::Sender<Snapshot<Peers>>,
    cancel: CancellationToken,
) {
    service_runtime::view::follow(client, namespace::<Libraries>(), parse, view, cancel).await;
}

impl State {
    pub fn peers(&self) -> Peers {
        self.peers.borrow().get().cloned().unwrap_or_default()
    }

    pub fn active(&self) -> BTreeSet<String> {
        self.peers().keys().map(EndpointId::to_z32).collect()
    }

    fn log_peer_fetch(&self, peer: Option<&EndpointId>, hash: Digest) -> Option<i64> {
        let reader = Reader::Library {
            id: peer.map_or_else(|| "unknown".to_owned(), EndpointId::to_z32),
            name: peer
                .and_then(|id| self.peers().remove(id))
                .map_or_else(|| "unknown".to_owned(), |peer| peer.label),
        };
        self.log_fetch(&reader, hash, 0)
    }

    /// Log fetch starts a row of the fetch log. A failure does not stop the fetch.
    pub fn log_fetch(&self, reader: &Reader, hash: Digest, start: u64) -> Option<i64> {
        self.catalog
            .log_fetch(reader, hash, start)
            .inspect_err(|error| tracing::warn!(%error, %hash, "logging a fetch"))
            .ok()
    }

    pub fn log_sent(&self, fetch: i64, bytes: u64) {
        if let Err(error) = self.catalog.log_sent(fetch, bytes) {
            tracing::warn!(%error, fetch, "logging the size of a fetch");
        }
    }

    pub fn stale(&self, origin: &str, kind: &str) -> bool {
        let view = self.peers.borrow();
        if !view.is_fresh() {
            return true;
        }
        let pointer = EndpointId::from_z32(origin)
            .ok()
            .and_then(|id| view.get()?.get(&id)?.pointers.get(kind));
        match self.catalog.installed(origin, kind) {
            Ok(installed) => pointer.map(|ptr| ptr.hash) != installed,
            Err(error) => {
                tracing::warn!(%error, %origin, "reading installed snapshot");
                true
            }
        }
    }

    fn admits(&self, id: EndpointId) -> bool {
        self.peers.borrow().get().is_some_and(|peers| {
            peers.contains_key(&self.endpoint.id())
                && id != self.endpoint.id()
                && peers.contains_key(&id)
        })
    }

    fn serves_snapshot(&self, hash: Digest) -> bool {
        self.peers.borrow().get().is_some_and(|peers| {
            peers
                .values()
                .any(|peer| peer.pointers.values().any(|pointer| pointer.hash == hash))
        }) && self
            .verified_snapshots
            .lock()
            .expect("snapshot lock must not poison")
            .contains(&hash)
    }

    async fn connect(&self, peer: &Peer) -> Result<Connection> {
        ensure!(self.admits(peer.addr.id), "peer is no longer registered");
        if let Some(conn) = self.sessions.outbound(peer.addr.id) {
            return Ok(conn);
        }
        let conn = timeout(DIAL_TIMEOUT, async {
            relay_ledger::vouch(&self.endpoint, &self.device, &peer.addr).await;
            self.endpoint
                .connect(peer.addr.clone(), iroh_blobs::ALPN)
                .await
        })
        .await??;
        if !self.admits(peer.addr.id) {
            conn.close(0u32.into(), b"registration changed");
            bail!("peer is no longer registered");
        }
        self.sessions.add_outbound(conn.clone());
        Ok(conn)
    }

    pub async fn pull_document(self: &Arc<Self>, doc: Document) -> Result<()> {
        let peers = self.peers();
        let mut sources: Vec<_> = self
            .catalog
            .sources(doc.hash)?
            .iter()
            .filter_map(|id| peers.get(&EndpointId::from_z32(id).ok()?))
            .filter(|peer| peer.addr.id != self.endpoint.id())
            .collect();
        sources.sort_by_key(|peer| !self.sessions.online(peer.addr.id));
        let _reservation = self.reserve(doc.size.saturating_mul(3))?;
        for peer in sources {
            let attempt = async {
                let file = self.fetch(peer, doc.hash, doc.size).await?;
                let _retention = self.retention.read().await;
                let _tag = self.pin_file(file.path(), doc.hash, "document").await?;
                self.catalog.retain(doc.hash)?;
                Ok::<_, anyhow::Error>(())
            }
            .await;
            match attempt {
                Ok(()) => return Ok(()),
                Err(error) => {
                    if crate::is_disk_full(&error) {
                        return Err(error);
                    }
                    tracing::warn!(%error, source = %peer.label, digest = %doc.hash, "fetching document");
                }
            }
        }
        bail!("no source could supply the document");
    }

    async fn fetch(&self, peer: &Peer, hash: Digest, size: u64) -> Result<tempfile::NamedTempFile> {
        let connection = self.connect(peer).await?;
        let staging = tempfile::NamedTempFile::new_in(&self.staging)?;
        let mut output = tokio::fs::File::from_std(staging.reopen()?);
        receive(
            get_blob(connection, blob_hash(hash)),
            hash,
            size,
            &mut output,
            IDLE_TIMEOUT,
        )
        .await?;
        ensure!(self.admits(peer.addr.id), "peer registration changed");
        output.sync_all().await?;
        Ok(staging)
    }

    pub async fn pin_file(
        &self,
        path: &std::path::Path,
        hash: Digest,
        class: &str,
    ) -> Result<iroh_blobs::api::TempTag> {
        let tag = self.blobs.blobs().add_path(path).temp_tag().await?;
        ensure!(tag.hash() == blob_hash(hash), "blob digest mismatch");
        self.pin(hash, class).await?;
        Ok(tag)
    }

    async fn pin(&self, hash: Digest, class: &str) -> Result<()> {
        self.blobs
            .tags()
            .set(format!("{class}/{hash}"), blob_hash(hash))
            .await?;
        self.blobs.sync_db().await?;
        Ok(())
    }
}

pub fn blob_hash(digest: Digest) -> iroh_blobs::Hash {
    iroh_blobs::Hash::from_bytes(*digest.as_bytes())
}

#[derive(Default)]
pub struct Sessions {
    // Multiple callers may dial at once. Keep all live connections so a
    // registration change can close every one of them.
    connections: Mutex<HashMap<usize, (Connection, bool)>>,
}

impl Sessions {
    fn add(&self, conn: Connection, outbound: bool) {
        self.connections
            .lock()
            .expect("session lock must not poison")
            .insert(conn.stable_id(), (conn, outbound));
    }

    fn add_outbound(&self, conn: Connection) {
        self.add(conn, true);
    }

    fn outbound(&self, id: EndpointId) -> Option<Connection> {
        self.connections
            .lock()
            .expect("session lock must not poison")
            .values()
            .find_map(|(conn, outbound)| {
                (*outbound && conn.remote_id() == id && conn.close_reason().is_none())
                    .then(|| conn.clone())
            })
    }

    pub fn online(&self, id: EndpointId) -> bool {
        self.connections
            .lock()
            .expect("session lock must not poison")
            .values()
            .any(|(conn, _)| conn.remote_id() == id && conn.close_reason().is_none())
    }

    fn reconcile(&self, state: &State) {
        self.connections
            .lock()
            .expect("session lock must not poison")
            .retain(|_, (conn, _)| {
                if !state.admits(conn.remote_id()) {
                    conn.close(0u32.into(), b"registration changed");
                    return false;
                }
                conn.close_reason().is_none()
            });
    }
}

pub struct Gate {
    state: Arc<State>,
    protocol: BlobsProtocol,
    slots: tokio::sync::Semaphore,
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LibraryBlobGate")
    }
}

impl Gate {
    pub fn new(state: Arc<State>, cancel: CancellationToken) -> Self {
        let (events, mut requests) = EventSender::channel(
            32,
            EventMask {
                connected: ConnectMode::Notify,
                get: RequestMode::InterceptLog,
                get_many: RequestMode::Disabled,
                ..EventMask::DEFAULT
            },
        );
        let protocol = BlobsProtocol::new(&state.blobs, Some(events));
        let access = Arc::clone(&state);
        tokio::spawn(async move {
            let mut readers = HashMap::new();
            loop {
                let request = tokio::select! {
                    () = cancel.cancelled() => break,
                    request = requests.recv() => request,
                };
                let Some(request) = request else { break };
                if let ProviderMessage::ClientConnectedNotify(client) = &request {
                    readers.extend(client.endpoint_id.map(|id| (client.connection_id, id)));
                } else if let ProviderMessage::ConnectionClosed(client) = &request {
                    readers.remove(&client.connection_id);
                } else if let ProviderMessage::GetRequestReceived(get) = request {
                    let hash = Digest::from_bytes(*get.request.hash.as_bytes());
                    let local = match access.catalog.has(hash) {
                        Ok(local) => local,
                        Err(error) => {
                            tracing::warn!(%error, %hash, "checking local inventory");
                            false
                        }
                    };
                    let allowed =
                        get.request.ranges.is_blob() && (local || access.serves_snapshot(hash));
                    let fetch = (allowed && local)
                        .then(|| access.log_peer_fetch(readers.get(&get.connection_id), hash))
                        .flatten();
                    let log = Arc::clone(&access);
                    let mut updates = get.rx;
                    // The provider aborts a transfer when nothing receives its updates.
                    tokio::spawn(async move {
                        let mut sent = 0;
                        while let Ok(Some(update)) = updates.recv().await {
                            sent = match update {
                                RequestUpdate::Started(_) => 0,
                                RequestUpdate::Progress(progress) => progress.end_offset,
                                RequestUpdate::Completed(done) => done.stats.payload_bytes_sent,
                                RequestUpdate::Aborted(done) => done.stats.payload_bytes_sent,
                            };
                        }
                        if let Some(fetch) = fetch {
                            log.log_sent(fetch, sent);
                        }
                    });
                    if let Err(error) = get
                        .tx
                        .send(if allowed {
                            Ok(())
                        } else {
                            Err(AbortReason::Permission)
                        })
                        .await
                    {
                        tracing::debug!(%error, "blob requester closed");
                    }
                }
            }
        });
        Self {
            state,
            protocol,
            slots: tokio::sync::Semaphore::new(64),
        }
    }
}

impl ProtocolHandler for Gate {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let Ok(_slot) = self.slots.try_acquire() else {
            conn.close(0u32.into(), b"connection limit");
            return Ok(());
        };
        if !self.state.admits(conn.remote_id()) {
            conn.close(0u32.into(), b"not a registered library");
            return Ok(());
        }
        self.state.sessions.add(conn.clone(), false);
        if !self.state.admits(conn.remote_id()) {
            conn.close(0u32.into(), b"registration changed");
            return Ok(());
        }
        self.protocol.accept(conn).await
    }
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    version: u16,
    origin: String,
    dataset: Dataset,
}

fn encode(origin: String, dataset: Dataset) -> Result<Vec<u8>> {
    let mut compressed = zstd::stream::write::Encoder::new(Vec::new(), 3)?;
    wire::encode_into(
        &Envelope {
            version: 1,
            origin,
            dataset,
        },
        &mut compressed,
    )?;
    compressed.flush()?;
    let bytes = compressed.finish()?;
    ensure!(
        bytes.len() as u64 <= SNAPSHOT_LIMIT,
        "compressed snapshot is too large"
    );
    Ok(bytes)
}

fn decode(bytes: &[u8], origin: &str, kind: &str) -> Result<Dataset> {
    let mut input = zstd::stream::read::Decoder::new(bytes)?;
    input.window_log_max(27)?;
    let mut decoded = Vec::new();
    input.take(DECODE_LIMIT + 1).read_to_end(&mut decoded)?;
    ensure!(
        decoded.len() as u64 <= DECODE_LIMIT,
        "snapshot is too large"
    );
    let Envelope {
        version,
        origin: actual,
        dataset,
    } = wire::decode(&decoded)?;
    ensure!(
        version == 1 && origin == actual && kind == dataset.kind(),
        "snapshot header does not match its pointer"
    );
    if let Dataset::Inventory(digests) = &dataset {
        ensure!(
            digests.windows(2).all(|pair| pair[0] < pair[1]),
            "inventory digests must be sorted and unique"
        );
    }
    if let Dataset::Catalog(records) = &dataset {
        ensure!(
            records.windows(2).all(|pair| pair[0].id < pair[1].id),
            "catalog IDs must be sorted and unique"
        );
        for record in records {
            ensure!(
                valid_record_id(&record.id) && record.version > 0,
                "invalid catalog record ID or version"
            );
            validate_metadata(&record.metadata)?;
            let mut seen = BTreeSet::new();
            ensure!(
                record
                    .documents
                    .iter()
                    .all(|doc| valid_filename(&doc.filename)
                        && (1..=DOCUMENT_LIMIT).contains(&doc.size)
                        && seen.insert(doc.hash)),
                "invalid catalog document"
            );
        }
    }
    Ok(dataset)
}

pub fn valid_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}

async fn install_schema(client: &Client) -> Result<()> {
    let key = lotus_sdk::NamespaceKey::try_new(lotus_sdk::schema::SCHEMA_KEY)?;
    let want = schema::<Libraries>();
    let current = client.read(key.clone(), None).await?;
    match current.value {
        None => {
            client
                .set_at_head(
                    current.head,
                    key,
                    None,
                    Value::from_iter([(Libraries::NAMESPACE, want)]),
                )
                .await?;
        }
        Some(Value::Map(entries)) if entries.get(Libraries::NAMESPACE) == Some(&want) => {}
        Some(Value::Map(_)) => {
            client
                .set_at_head(current.head, key, schema_path::<Libraries>(), want)
                .await?;
        }
        Some(_) => bail!("ledger schema namespace must be a map"),
    }
    Ok(())
}

async fn claim(
    state: &State,
    client: &Client,
    name: &<Libraries as Service>::Name,
    may_claim: bool,
    takeover: bool,
) -> Result<bool> {
    let key = namespace::<Libraries>();
    let current = client.read(key.clone(), None).await?;
    let addr = state.endpoint.addr();
    let held = Entry::find::<Libraries>(current.value.as_ref(), name);
    let listed = Value::try_from(&addr)?;
    match held.map(|entry| entry.claim) {
        Some(Claim::Endpoint(existing)) if existing == addr => {}
        Some(Claim::Endpoint(existing)) if existing.id == addr.id => {
            let Value::Map(mut fields) = listed else {
                unreachable!("an endpoint is a map")
            };
            let addresses = fields
                .remove(wire::msg::ADDRS)
                .expect("endpoint map includes addresses");
            client
                .set_at_head(
                    current.head,
                    key,
                    entry_path::<Libraries>(name, [ENDPOINT, wire::msg::ADDRS]),
                    addresses,
                )
                .await?;
        }
        _ if !may_claim => return Ok(false),
        None if current.value.is_none() => {
            client
                .set_at_head(
                    current.head,
                    key,
                    None,
                    Value::from_iter([(name.as_ref(), Value::from_iter([(ENDPOINT, listed)]))]),
                )
                .await?;
        }
        None => {
            client
                .set_at_head(
                    current.head,
                    key,
                    entry_path::<Libraries>(name, []),
                    Value::from_iter([(ENDPOINT, listed)]),
                )
                .await?;
        }
        Some(Claim::Unclaimed) => {
            client
                .set_at_head(
                    current.head,
                    key,
                    entry_path::<Libraries>(name, [ENDPOINT]),
                    listed,
                )
                .await?;
        }
        Some(_) if takeover => {
            client
                .set_at_head(
                    current.head,
                    key,
                    entry_path::<Libraries>(name, [ENDPOINT]),
                    listed,
                )
                .await?;
        }
        Some(_) => return Ok(false),
    }
    Ok(true)
}

async fn publish(
    state: &Arc<State>,
    client: &Client,
    name: &<Libraries as Service>::Name,
    kind: &'static str,
) -> Result<()> {
    let catalog = Arc::clone(state);
    let (bytes, hash) = tokio::task::spawn_blocking(move || {
        let origin = catalog.catalog.origin();
        let dataset = if kind == CATALOG {
            Dataset::Catalog(catalog.catalog.records(origin)?)
        } else {
            Dataset::Inventory(catalog.catalog.inventory(origin)?.into_iter().collect())
        };
        let bytes = encode(origin.to_owned(), dataset)?;
        let hash = Digest::of(&bytes);
        Ok::<_, anyhow::Error>((bytes, hash))
    })
    .await??;
    let key = namespace::<Libraries>();
    let current = client.read(key.clone(), None).await?.value;
    let Some(Entry {
        claim: Claim::Endpoint(address),
        ..
    }) = Entry::find::<Libraries>(current.as_ref(), name)
    else {
        return Ok(());
    };
    if address.id != state.endpoint.id() {
        return Ok(());
    }
    let existing = parse(current.as_ref())
        .get(&address.id)
        .and_then(|peer| peer.pointers.get(kind))
        .copied();
    if existing.is_some_and(|pointer| pointer.hash == hash) && state.serves_snapshot(hash) {
        return Ok(());
    }
    let size = bytes.len() as u64;
    let _reservation = state.reserve(size.saturating_mul(2))?;
    let _retention = state.retention.read().await;
    let _tag = state.blobs.blobs().add_bytes(bytes).temp_tag().await?;
    state.pin(hash, "snapshot").await?;
    state
        .verified_snapshots
        .lock()
        .expect("snapshot lock must not poison")
        .insert(hash);
    if existing.is_some_and(|pointer| pointer.hash == hash) {
        return Ok(());
    }
    let fresh = client.read(key.clone(), None).await?;
    let owner = Entry::find::<Libraries>(fresh.value.as_ref(), name).map(|entry| entry.claim);
    if !matches!(owner, Some(Claim::Endpoint(addr)) if addr.id == address.id) {
        return Ok(());
    }
    let generation = parse(fresh.value.as_ref())
        .get(&address.id)
        .and_then(|peer| peer.pointers.get(kind))
        .map_or(1, |ptr| ptr.generation.saturating_add(1));
    let pointer = Pointer {
        hash,
        size,
        generation,
    };
    client
        .set_at_head(
            fresh.head,
            key.clone(),
            entry_path::<Libraries>(name, [kind]),
            pointer.value()?,
        )
        .await?;
    let canonical = client.read(key, None).await?.value;
    ensure!(
        parse(canonical.as_ref())
            .get(&address.id)
            .and_then(|peer| peer.pointers.get(kind))
            == Some(&pointer),
        "snapshot pointer did not land on the canonical chain"
    );
    Ok(())
}

async fn sync_snapshot(
    state: &Arc<State>,
    origin: &Peer,
    kind: &'static str,
    pointer: Pointer,
) -> Result<()> {
    let id = origin.addr.id;
    let origin_id = id.to_z32();
    ensure!(
        (1..=SNAPSHOT_LIMIT).contains(&pointer.size),
        "invalid snapshot size"
    );
    if state.catalog.installed(&origin_id, kind)? == Some(pointer.hash)
        && state.serves_snapshot(pointer.hash)
    {
        return Ok(());
    }

    let _reservation = state.reserve(pointer.size.saturating_mul(3))?;
    let mut sources: Vec<_> = state
        .peers()
        .into_values()
        .filter(|peer| peer.addr.id != state.endpoint.id())
        .collect();
    sources.sort_by_key(|peer| (peer.addr.id != id, !state.sessions.online(peer.addr.id)));
    let mut stage = None;
    let _temp = state.blobs.tags().temp_tag(blob_hash(pointer.hash)).await?;
    let bytes = if state.blobs.blobs().has(blob_hash(pointer.hash)).await? {
        state
            .blobs
            .blobs()
            .get_bytes(blob_hash(pointer.hash))
            .await?
            .to_vec()
    } else {
        for peer in sources {
            match state.fetch(&peer, pointer.hash, pointer.size).await {
                Ok(file) => {
                    stage = Some(file);
                    break;
                }
                Err(error) => tracing::debug!(%error, source = %peer.label, "fetching snapshot"),
            }
        }
        let file = stage.as_ref().context("snapshot has no reachable source")?;
        tokio::fs::read(file.path()).await?
    };
    ensure!(
        bytes.len() as u64 == pointer.size && Digest::of(&bytes) == pointer.hash,
        "snapshot failed verification"
    );
    let decoded = origin_id.clone();
    let dataset = tokio::task::spawn_blocking(move || decode(&bytes, &decoded, kind)).await??;
    let _retention = state.retention.read().await;
    let _tag = if let Some(file) = stage {
        Some(
            state
                .pin_file(file.path(), pointer.hash, "snapshot")
                .await?,
        )
    } else {
        state.pin(pointer.hash, "snapshot").await?;
        None
    };
    let view = state.peers.borrow();
    if view
        .get()
        .and_then(|peers| peers.get(&id))
        .and_then(|peer| peer.pointers.get(kind))
        == Some(&pointer)
    {
        state.catalog.import(&origin_id, pointer.hash, dataset)?;
        state
            .verified_snapshots
            .lock()
            .expect("snapshot lock must not poison")
            .insert(pointer.hash);
    }
    Ok(())
}

pub async fn maintain_sessions(state: Arc<State>, cancel: CancellationToken) {
    let mut timer = interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            _ = timer.tick() => {}
        }
        let peers = state.peers();
        tokio::select! {
            () = cancel.cancelled() => return,
            () = stream::iter(peers.values().filter(|peer| state.admits(peer.addr.id)))
                .for_each_concurrent(8, |peer| async {
                    if let Err(error) = state.connect(peer).await {
                        tracing::debug!(%error, peer = %peer.label, "opening library session");
                    }
                }) => {}
        }
    }
}

pub async fn revoke_sessions(state: Arc<State>, cancel: CancellationToken) {
    let mut view = state.peers.clone();
    let mut timer = interval(Duration::from_secs(10));
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            _ = timer.tick() => {}
            result = view.changed() => if result.is_err() { return },
        }
        state.sessions.reconcile(&state);
    }
}

pub async fn maintenance(state: Arc<State>, cancel: CancellationToken) {
    let mut timer = interval(Duration::from_secs(60));
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            _ = timer.tick() => {}
        }
        let result = tokio::select! {
            () = cancel.cancelled() => return,
            result = prune_tags(&state) => result,
        };
        if let Err(error) = result {
            tracing::warn!(%error, "pruning unreferenced library blobs");
        }
    }
}

async fn prune_tags(state: &State) -> Result<()> {
    let _retention = state.retention.write().await;
    let expired = state.catalog.expire()?;
    if expired != 0 {
        tracing::info!(expired, "erasing soft-deleted records");
    }
    let documents = state.catalog.kept()?;
    let mut tags = state.blobs.tags().list_prefix("document/").await?;
    while let Some(tag) = tags.next().await {
        let tag = tag?;
        if !documents.contains(&Digest::from_bytes(*tag.hash.as_bytes())) {
            state.blobs.tags().delete(&tag.name).await?;
        }
    }
    if !state.peers.borrow().is_fresh() {
        return Ok(());
    }
    let mut snapshots = state.catalog.installed_hashes()?;
    snapshots.extend(
        state
            .peers()
            .values()
            .flat_map(|peer| peer.pointers.values().map(|pointer| pointer.hash)),
    );
    // A new pointer can land before the watcher reports it. Give snapshots
    // made in this process a full prune interval before dropping their tags.
    let mut tags = state.blobs.tags().list_prefix("snapshot/").await?;
    while let Some(tag) = tags.next().await {
        let tag = tag?;
        let digest = Digest::from_bytes(*tag.hash.as_bytes());
        if snapshots.contains(&digest) {
            continue;
        }
        let keep = state
            .verified_snapshots
            .lock()
            .expect("snapshot lock must not poison")
            .remove(&digest);
        if !keep {
            state.blobs.tags().delete(&tag.name).await?;
        }
    }
    Ok(())
}

pub async fn sync(state: Arc<State>, cancel: CancellationToken) {
    let mut view = state.peers.clone();
    let mut timer = interval(Duration::from_secs(10));
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            _ = timer.tick() => {}
            result = view.changed() => if result.is_err() { return },
        }
        let peers = state.peers();
        let jobs: Vec<_> = peers
            .values()
            .filter(|peer| state.admits(peer.addr.id))
            .flat_map(|peer| {
                [CATALOG, INVENTORY].map(|kind| (peer, kind, peer.pointers.get(kind).copied()))
            })
            .collect();
        let state = &state;
        tokio::select! {
            () = cancel.cancelled() => return,
            () = stream::iter(jobs).for_each_concurrent(4, |(peer, kind, pointer)| async move {
                let result = match pointer {
                    Some(pointer) => sync_snapshot(state, peer, kind, pointer).await,
                    None => clear_snapshot(state, peer.addr.id, kind),
                };
                if let Err(error) = result {
                    tracing::debug!(%error, origin = %peer.label, kind, "syncing library snapshot");
                }
            }) => {}
        }
    }
}

fn clear_snapshot(state: &State, origin: EndpointId, kind: &str) -> Result<()> {
    let view = state.peers.borrow();
    if view.is_fresh()
        && view
            .get()
            .and_then(|peers| peers.get(&origin))
            .is_some_and(|peer| !peer.pointers.contains_key(kind))
    {
        state.catalog.clear_snapshot(&origin.to_z32(), kind)?;
    }
    Ok(())
}

pub async fn publishing(
    state: Arc<State>,
    client: Client,
    name: <Libraries as Service>::Name,
    takeover: bool,
    cancel: CancellationToken,
) {
    let mut timer = interval(Duration::from_secs(2));
    let mut catalog_due = Instant::now();
    let mut inventory_due = catalog_due;
    let mut addr_due = catalog_due;
    let mut addr = state.endpoint.watch_addr();
    let mut ready = false;
    let registration = state.root.join(format!("claim-{name}"));
    let mut claim_due = true;
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            changed = addr.updated() => {
                if changed.is_err() { return }
                addr_due = Instant::now() + service_runtime::DEFAULT_SETTLE;
                continue;
            }
            _ = timer.tick() => {}
        }
        let result = async {
            if !ready {
                install_schema(&client).await?;
                ready = true;
            }
            let now = Instant::now();
            if claim_due || now >= addr_due {
                let may_claim = claim_due && (takeover || !registration.try_exists()?);
                let claimed = claim(&state, &client, &name, may_claim, takeover && claim_due).await?;
                if claimed && claim_due {
                    let current = client.read(namespace::<Libraries>(), None).await?.value;
                    ensure!(matches!(Entry::find::<Libraries>(current.as_ref(), &name).map(|entry| entry.claim),
                        Some(Claim::Endpoint(addr)) if addr.id == state.endpoint.id()),
                        "library claim did not land on the canonical chain");
                    std::fs::write(&registration, b"registered\n")?;
                }
                claim_due = false;
                addr_due = now + service_runtime::DEFAULT_SETTLE;
                if !claimed {
                    return Ok(());
                }
            }
            if now >= catalog_due {
                catalog_due = now + Duration::from_secs(3);
                if let Err(error) = publish(&state, &client, &name, CATALOG).await {
                    tracing::warn!(%error, "publishing the catalog snapshot");
                }
            }
            if now >= inventory_due {
                inventory_due = now + Duration::from_secs(15);
                if let Err(error) = publish(&state, &client, &name, INVENTORY).await {
                    tracing::warn!(%error, "publishing the inventory snapshot");
                    inventory_due = now + Duration::from_secs(2);
                }
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(%error, "publishing library state");
        }
    }
}

/// Receive writes the blob that `progress` yields to `output` and verifies its
/// length and digest. It fails when no item arrives within `idle`.
async fn receive(
    progress: impl Stream<Item = GetBlobItem>,
    hash: Digest,
    size: u64,
    output: &mut (impl AsyncWrite + Unpin),
    idle: Duration,
) -> Result<()> {
    let mut progress = std::pin::pin!(progress);
    let mut hasher = blake3::Hasher::new();
    let mut written = 0u64;
    while let Some(item) = timeout(idle, progress.next())
        .await
        .with_context(|| format!("peer sent nothing for {idle:?}"))?
    {
        match item {
            GetBlobItem::Item(bao_tree::io::BaoContentItem::Leaf(leaf)) => {
                ensure!(leaf.offset == written, "unexpected blob offset");
                written += leaf.data.len() as u64;
                ensure!(written <= size, "peer sent too many bytes");
                hasher.update(&leaf.data);
                output.write_all(&leaf.data).await?;
            }
            GetBlobItem::Item(_) => {}
            GetBlobItem::Done(_) => {
                ensure!(
                    written == size && hasher.finalize().as_bytes() == hash.as_bytes(),
                    "blob failed verification"
                );
                return Ok(());
            }
            GetBlobItem::Error(error) => return Err(error.into()),
        }
    }
    bail!("peer closed before completing the blob")
}

#[cfg(test)]
mod tests {
    use bao_tree::io::{BaoContentItem, Leaf};
    use iroh_blobs::get::Stats;

    use super::*;

    const CHUNK: usize = 1024;

    /// Transfer yields `data` in chunks, each after `gap`, then completes.
    fn transfer(data: &[u8], gap: Duration) -> impl Stream<Item = GetBlobItem> {
        let leaves: Vec<_> = data
            .chunks(CHUNK)
            .zip((0u64..).step_by(CHUNK))
            .map(|(chunk, offset)| {
                GetBlobItem::Item(BaoContentItem::Leaf(Leaf {
                    offset,
                    data: chunk.to_vec().into(),
                }))
            })
            .chain([GetBlobItem::Done(Stats::default())])
            .collect();
        stream::iter(leaves).then(move |item| async move {
            tokio::time::sleep(gap).await;
            item
        })
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_transfer_that_progresses_completes() {
        let data = vec![7u8; 20 * CHUNK];
        let mut output = Vec::new();
        let started = Instant::now();
        receive(
            transfer(&data, Duration::from_secs(10)),
            Digest::of(&data),
            data.len() as u64,
            &mut output,
            Duration::from_secs(30),
        )
        .await
        .unwrap();
        assert!(started.elapsed() > Duration::from_secs(120));
        assert_eq!(output, data);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_transfer_fails() {
        let data = vec![7u8; 4 * CHUNK];
        let error = receive(
            transfer(&data, Duration::from_secs(31)),
            Digest::of(&data),
            data.len() as u64,
            &mut Vec::new(),
            Duration::from_secs(30),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("sent nothing"), "{error:#}");
    }
}
