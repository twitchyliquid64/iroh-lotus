//! The browser and versioned API share one origin. Peer admission and
//! writer authentication have separate credentials.

use std::{
    future::Future,
    io::SeekFrom,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use anyhow::ensure;
use axum::{
    Json, Router,
    body::Body,
    extract::{
        ConnectInfo, DefaultBodyLimit, Multipart, Path as RoutePath, Query, Request,
        State as Extract,
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header, uri::Authority},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    serve::Listener,
};
use futures::{StreamExt, TryStreamExt, stream::FuturesUnordered};
use library_client::{
    DOCUMENT_LIMIT, Deleted, Deposit, Digest, Document, Edit, Format, METADATA_LIMIT, Merge, Page,
    Problem, Publication, Receipt, Record, Search, Sources, Upload,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::Deserialize;
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_util::{io::ReaderStream, sync::CancellationToken};

use crate::{
    FetchResult, Serve, State,
    catalog::{self, Reader, Sort, validate_metadata},
    federation::{blob_hash, valid_filename},
    mcp, web,
};

#[derive(Clone)]
pub struct Config {
    allow: Vec<ipnet::IpNet>,
    hosts: Vec<Authority>,
    tls: Option<TlsAcceptor>,
}

impl Config {
    pub fn new(config: &Serve) -> anyhow::Result<Self> {
        let tls = match (&config.tls_cert, &config.tls_key) {
            (Some(cert), Some(key)) => {
                let certs = CertificateDer::pem_file_iter(cert)?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                let key = PrivateKeyDer::from_pem_file(key)?;
                let server = rustls::ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(certs, key)?;
                Some(TlsAcceptor::from(Arc::new(server)))
            }
            (None, None) => None,
            _ => anyhow::bail!("TLS requires a certificate and key"),
        };
        if config
            .listen
            .iter()
            .any(|address| !address.ip().is_loopback())
        {
            ensure!(
                tls.is_some() && !config.allow.is_empty() && !config.host.is_empty(),
                "LAN listeners require TLS, --allow and --host"
            );
        }
        let hosts = if config.host.is_empty() {
            ["localhost", "127.0.0.1", "[::1]"]
                .into_iter()
                .map(Authority::from_static)
                .collect()
        } else {
            config
                .host
                .iter()
                .map(|host| host.parse::<Authority>())
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        ensure!(
            hosts.iter().all(|host| !host.as_str().contains('@')),
            "invalid host authority"
        );
        Ok(Self {
            allow: config.allow.clone(),
            hosts,
            tls,
        })
    }

    fn allows(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_loopback() || self.allow.iter().any(|network| network.contains(&ip))
    }
}

type Handshake = Pin<Box<dyn Future<Output = Option<(TlsStream<TcpStream>, SocketAddr)>> + Send>>;

struct TlsListener {
    tcp: TcpListener,
    config: Config,
    tls: TlsAcceptor,
    pending: FuturesUnordered<Handshake>,
}

#[derive(Clone, Copy)]
struct Remote(SocketAddr);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, TlsListener>>
    for Remote
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, TlsListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, TcpListener>>
    for Remote
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, TcpListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                ready = self.pending.next(), if !self.pending.is_empty() => {
                    if let Some(Some(ready)) = ready {
                        return ready;
                    }
                }
                (socket, addr) = Listener::accept(&mut self.tcp), if self.pending.len() < 64 => {
                    if self.config.allows(addr.ip()) {
                        let tls = self.tls.clone();
                        self.pending.push(Box::pin(async move {
                            match tokio::time::timeout(Duration::from_secs(5), tls.accept(socket)).await {
                                Ok(Ok(socket)) => Some((socket, addr)),
                                result => {
                                    tracing::debug!(%addr, error = ?result.err(), "TLS handshake failed");
                                    None
                                }
                            }
                        }));
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

pub async fn serve(
    listener: TcpListener,
    config: Config,
    state: &Arc<State>,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let app = Router::new()
        .merge(web::routes())
        .route_service("/mcp", mcp::service(Arc::clone(state), cancel.clone()))
        .route("/v1/publications", get(search))
        .route(
            "/v1/publications/{id}",
            get(show).patch(edit).delete(delete),
        )
        .route("/v1/publications/{id}/merge", post(merge))
        .route("/v1/deleted", get(deleted))
        .route("/v1/deleted/{deletion}/restore", post(restore))
        .route("/v1/publications/{id}/documents", post(attach))
        .route(
            "/v1/publications/{id}/documents/{digest}",
            axum::routing::delete(detach),
        )
        .route("/v1/deposits", post(deposit))
        .route("/v1/documents/{digest}/sources", get(sources))
        .route("/v1/documents/{digest}", get(document).head(document))
        .layer(DefaultBodyLimit::max(
            DOCUMENT_LIMIT as usize + 2 * METADATA_LIMIT,
        ))
        .layer(middleware::from_fn_with_state(config.clone(), policy))
        .with_state(Arc::clone(state));
    if let Some(tls) = config.tls.clone() {
        axum::serve(
            TlsListener {
                tcp: listener,
                config,
                tls,
                pending: FuturesUnordered::new(),
            },
            app.into_make_service_with_connect_info::<Remote>(),
        )
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await?;
    } else {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<Remote>(),
        )
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await?;
    }
    Ok(())
}

async fn policy(
    Extract(config): Extract<Config>,
    ConnectInfo(Remote(addr)): ConnectInfo<Remote>,
    request: Request,
    next: Next,
) -> Response {
    if !config.allows(addr.ip()) {
        return failure(
            StatusCode::FORBIDDEN,
            "client address is outside the permitted networks",
        )
        .into_response();
    }
    let Some(host) = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<Authority>().ok())
        .filter(|host| !host.as_str().contains('@'))
    else {
        return failure(StatusCode::BAD_REQUEST, "missing or invalid Host").into_response();
    };
    let scheme = if config.tls.is_some() {
        "https"
    } else {
        "http"
    };
    if !config.hosts.iter().any(|allowed| {
        host.host().eq_ignore_ascii_case(allowed.host())
            && allowed
                .port_u16()
                .is_none_or(|port| port == origin_port(&host, scheme))
    }) {
        return failure(
            StatusCode::MISDIRECTED_REQUEST,
            "Host is outside the permitted names",
        )
        .into_response();
    }
    if !request.method().is_safe() {
        let same_origin = |origin: &HeaderValue| {
            let Some(origin) = origin
                .to_str()
                .ok()
                .and_then(|value| value.parse::<Uri>().ok())
            else {
                return false;
            };
            origin.scheme_str() == Some(scheme)
                && origin.authority().is_some_and(|authority| {
                    !authority.as_str().contains('@')
                        && host.host().eq_ignore_ascii_case(authority.host())
                        && origin_port(&host, scheme) == origin_port(authority, scheme)
                })
                && origin.path() == "/"
                && origin.query().is_none()
        };
        if request
            .headers()
            .get("sec-fetch-site")
            .is_some_and(|site| site != "same-origin" && site != "none")
            || request
                .headers()
                .get_all(header::ORIGIN)
                .iter()
                .any(|origin| !same_origin(origin))
        {
            return failure(StatusCode::FORBIDDEN, "cross-origin writes are refused")
                .into_response();
        }
    }
    let api = request.uri().path().starts_with("/v1/");
    let mut response = next.run(request).await;
    if api
        && (response.status().is_client_error() || response.status().is_server_error())
        && response
            .headers()
            .get(header::CONTENT_TYPE)
            .is_none_or(|kind| kind != "application/json")
    {
        let (mut parts, body) = response.into_parts();
        let reason = parts.status.canonical_reason().unwrap_or("request failed");
        let error = axum::body::to_bytes(body, 4096)
            .await
            .ok()
            .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok())
            .filter(|message| !message.is_empty())
            .unwrap_or_else(|| reason.to_owned());
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let (_, body) = Json(Problem { error }).into_response().into_parts();
        response = Response::from_parts(parts, body);
    }
    response.headers_mut().entry(header::CONTENT_SECURITY_POLICY).or_insert(HeaderValue::from_static(
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'",
    ));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn origin_port(host: &Authority, scheme: &str) -> u16 {
    host.port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 })
}

pub struct Failure {
    pub status: StatusCode,
    pub message: String,
}

pub type Result<T> = std::result::Result<T, Failure>;

pub fn failure(status: StatusCode, message: impl Into<String>) -> Failure {
    Failure {
        status,
        message: message.into(),
    }
}

pub fn invalid(message: impl Into<String>) -> Failure {
    failure(StatusCode::BAD_REQUEST, message)
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(Problem {
                error: self.message,
            }),
        )
            .into_response()
    }
}

impl From<catalog::Error> for Failure {
    fn from(error: catalog::Error) -> Self {
        let status = match error {
            catalog::Error::Foreign => StatusCode::FORBIDDEN,
            catalog::Error::NotFound => StatusCode::NOT_FOUND,
            catalog::Error::Conflict | catalog::Error::Duplicate(_) => StatusCode::CONFLICT,
            catalog::Error::Invalid(_) => StatusCode::BAD_REQUEST,
            // `other.into()` would select this same conversion and never return.
            other => return anyhow::Error::from(other).into(),
        };
        failure(status, error.to_string())
    }
}

impl From<anyhow::Error> for Failure {
    fn from(error: anyhow::Error) -> Self {
        if crate::is_disk_full(&error) {
            return failure(
                StatusCode::INSUFFICIENT_STORAGE,
                "the library has insufficient storage",
            );
        }
        tracing::error!(%error, "serving library request");
        failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the library could not complete the request",
        )
    }
}

impl From<std::io::Error> for Failure {
    fn from(error: std::io::Error) -> Self {
        anyhow::Error::from(error).into()
    }
}

pub fn record(state: &State, origin: &str, publication: Publication) -> Record {
    let local = origin == state.catalog.origin();
    let parsed = iroh::EndpointId::from_z32(origin).ok();
    let library = parsed
        .and_then(|id| state.peers().remove(&id))
        .map_or_else(|| origin.to_owned(), |peer| peer.label);
    Record {
        qualified_id: format!("{origin}/{}", publication.id),
        library,
        local,
        stale: !local && state.stale(origin, "catalog"),
        publication,
    }
}

/// Resolve library replaces a library name in the query with its endpoint ID.
pub fn resolve_library(state: &State, mut query: Search) -> Search {
    let peers = state.peers();
    if let Some(label) = query.library.as_mut()
        && let Some((id, _)) = peers.iter().find(|(_, peer)| peer.label == *label)
    {
        *label = id.to_z32();
    }
    query
}

pub fn find(state: &State, query: Search) -> Result<Page> {
    let query = resolve_library(state, query);
    let records = state
        .catalog
        .search(&query, &state.active(), Sort::default())?;
    let limit = catalog::page_limit(&query);
    let next_offset = (records.len() > limit as usize).then(|| query.offset.saturating_add(limit));
    let records = records
        .into_iter()
        .take(limit as usize)
        .map(|(origin, publication)| record(state, &origin, publication))
        .collect();
    Ok(Page {
        records,
        next_offset,
    })
}

async fn search(
    Extract(state): Extract<Arc<State>>,
    Query(query): Query<Search>,
) -> Result<Json<Page>> {
    Ok(Json(find(&state, query)?))
}

pub fn show_record(state: &State, id: &str) -> Result<Record> {
    let (origin, publication) = state.catalog.show(id)?;
    if origin != state.catalog.origin() && !state.active().contains(&origin) {
        return Err(catalog::Error::NotFound.into());
    }
    Ok(record(state, &origin, publication))
}

async fn show(
    Extract(state): Extract<Arc<State>>,
    RoutePath(id): RoutePath<String>,
) -> Result<Json<Record>> {
    Ok(Json(show_record(&state, &id)?))
}

pub async fn writer(state: &State, headers: &HeaderMap) -> Result<String> {
    let unauthorized = || failure(StatusCode::UNAUTHORIZED, "a valid writer token is required");
    let (writer, token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.strip_prefix("Bearer "))
        .and_then(|text| text.split_once('.'))
        .ok_or_else(unauthorized)?;
    let writer: service_ledger::ClientName = writer.parse().map_err(|_| unauthorized())?;
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(unauthorized());
    }
    let verifier = match tokio::fs::read_to_string(state.root.join("writers").join(writer.as_ref()))
        .await
    {
        Ok(verifier) => verifier,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(unauthorized()),
        Err(error) => return Err(error.into()),
    };
    if blake3::Hash::from_hex(verifier).is_ok_and(|hash| hash == blake3::hash(token.as_bytes())) {
        Ok(writer.to_string())
    } else {
        Err(unauthorized())
    }
}

async fn deposit(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
    form: Multipart,
) -> Result<Json<Receipt>> {
    upload(state, None, headers, form).await
}

async fn attach(
    Extract(state): Extract<Arc<State>>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    form: Multipart,
) -> Result<Json<Receipt>> {
    upload(state, Some(id), headers, form).await
}

async fn upload(
    state: Arc<State>,
    target: Option<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Result<Json<Receipt>> {
    let user = writer(&state, &headers).await?;
    if let Some(id) = &target {
        state.catalog.owned_id(id)?;
    }
    let _slot = state
        .upload_slots
        .try_acquire()
        .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE, "too many uploads"))?;
    let reserve = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(DOCUMENT_LIMIT)
        .min(DOCUMENT_LIMIT);
    let _reservation = state.reserve(reserve.saturating_mul(3))?;
    let input = tokio::time::timeout(Duration::from_secs(120), async {
        let mut metadata = form
            .next_field()
            .await
            .map_err(multipart_error)?
            .filter(|field| field.name() == Some("metadata"))
            .ok_or_else(|| invalid("the first multipart field must be metadata"))?;
        let mut json = Vec::new();
        while let Some(chunk) = metadata.chunk().await.map_err(multipart_error)? {
            if json.len() + chunk.len() > METADATA_LIMIT {
                return Err(failure(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "metadata is too large",
                ));
            }
            json.extend_from_slice(&chunk);
        }
        drop(metadata);
        let upload: Upload =
            serde_json::from_slice(&json).map_err(|error| invalid(error.to_string()))?;
        if !catalog::valid_record_id(&upload.request_id) {
            return Err(invalid(
                "request_id must contain 1 to 128 letters, digits, hyphens or underscores",
            ));
        }
        match (&target, &upload.action) {
            (None, Deposit::Create { metadata }) => validate_metadata(metadata)?,
            (None, Deposit::Copy { .. }) => {}
            (Some(target), Deposit::Attach { id, .. }) if target == id => {}
            _ => return Err(invalid("upload action does not match this route")),
        }

        let mut field = form
            .next_field()
            .await
            .map_err(multipart_error)?
            .filter(|field| field.name() == Some("file"))
            .ok_or_else(|| invalid("the second multipart field must be file"))?;
        let filename = field
            .file_name()
            .filter(|filename| valid_filename(filename))
            .ok_or_else(|| invalid("invalid document filename"))?
            .to_owned();
        let stage = tempfile::NamedTempFile::new_in(&state.staging)?;
        let mut file = tokio::fs::File::from_std(stage.reopen()?);
        let mut hasher = blake3::Hasher::new();
        let mut size = 0u64;
        let mut prefix = Vec::new();
        while let Some(chunk) = field.chunk().await.map_err(multipart_error)? {
            size += chunk.len() as u64;
            if size > reserve {
                return Err(failure(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "upload exceeds the permitted size",
                ));
            }
            prefix
                .extend_from_slice(&chunk[..chunk.len().min(64usize.saturating_sub(prefix.len()))]);
            hasher.update(&chunk);
            file.write_all(&chunk).await?;
        }
        drop(field);
        if form.next_field().await.map_err(multipart_error)?.is_some() {
            return Err(invalid("unexpected multipart field"));
        }
        let media_type = detect(&prefix).ok_or_else(|| {
            failure(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "expected a PDF or EPUB file",
            )
        })?;
        let hash = Digest::from_bytes(*hasher.finalize().as_bytes());
        if upload
            .expected_digest
            .is_some_and(|expected| expected != hash)
        {
            return Err(invalid("file digest differs from expected_digest"));
        }
        file.sync_all().await?;
        Ok((
            upload,
            stage,
            Document {
                hash,
                filename,
                size,
                media_type,
            },
        ))
    })
    .await
    .map_err(|_| failure(StatusCode::REQUEST_TIMEOUT, "upload timed out"))??;
    let (upload, stage, doc) = input;
    if let Some(receipt) = state.catalog.receipt(&user, &upload, &doc)? {
        return Ok(Json(receipt));
    }
    let copy = if let Deposit::Copy { digest } = &upload.action {
        if *digest != doc.hash {
            return Err(invalid("file digest differs from requested copy"));
        }
        let (id, known) = state
            .catalog
            .document(*digest, &state.active())?
            .ok_or(catalog::Error::NotFound)?;
        if known.size != doc.size || known.media_type != doc.media_type {
            return Err(invalid("file differs from the catalog description"));
        }
        Some(id)
    } else {
        None
    };
    let _retention = state.retention.read().await;
    let _tag = state.pin_file(stage.path(), doc.hash, "document").await?;
    Ok(Json(state.catalog.deposit(&user, upload, doc, copy)?))
}

fn multipart_error(error: axum::extract::multipart::MultipartError) -> Failure {
    failure(error.status(), error.body_text())
}

fn detect(prefix: &[u8]) -> Option<Format> {
    if let Some([b'%', b'P', b'D', b'F', b'-', major, b'.', minor]) = prefix.get(..8)
        && major.is_ascii_digit()
        && minor.is_ascii_digit()
    {
        return Some(Format::Pdf);
    }
    // EPUB requires a first entry named mimetype with no extra field.
    if prefix.starts_with(b"PK\x03\x04")
        && prefix.get(6).is_some_and(|flags| flags & 1 == 0)
        && prefix.get(8..10) == Some(&[0; 2])
        && prefix.get(26..30) == Some(&[8, 0, 0, 0])
        && prefix.get(30..58) == Some(b"mimetypeapplication/epub+zip")
    {
        return Some(Format::Epub);
    }
    None
}

async fn edit(
    Extract(state): Extract<Arc<State>>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<Record>> {
    writer(&state, &headers).await?;
    state.catalog.owned_id(&id)?;
    let bytes = tokio::time::timeout(
        Duration::from_secs(15),
        axum::body::to_bytes(body, METADATA_LIMIT),
    )
    .await
    .map_err(|_| failure(StatusCode::REQUEST_TIMEOUT, "edit timed out"))?
    .map_err(|_| invalid("invalid or oversized edit body"))?;
    let Edit { version, metadata } =
        serde_json::from_slice(&bytes).map_err(|error| invalid(error.to_string()))?;
    validate_metadata(&metadata)?;
    let updated = state.catalog.edit(&id, version, |record| {
        record.metadata = metadata;
        Ok(())
    })?;
    Ok(Json(record(&state, state.catalog.origin(), updated)))
}

#[derive(Deserialize)]
struct Version {
    version: u64,
}

async fn detach(
    Extract(state): Extract<Arc<State>>,
    RoutePath((id, digest)): RoutePath<(String, Digest)>,
    Query(version): Query<Version>,
    headers: HeaderMap,
) -> Result<Json<Record>> {
    writer(&state, &headers).await?;
    Ok(Json(detach_document(&state, &id, digest, version.version)?))
}

pub fn detach_document(state: &State, id: &str, digest: Digest, version: u64) -> Result<Record> {
    let updated = state.catalog.detach(id, digest, version)?;
    Ok(record(state, state.catalog.origin(), updated))
}

async fn delete(
    Extract(state): Extract<Arc<State>>,
    RoutePath(id): RoutePath<String>,
    Query(Version { version }): Query<Version>,
    headers: HeaderMap,
) -> Result<Json<Deleted>> {
    writer(&state, &headers).await?;
    Ok(Json(state.catalog.delete(&id, version)?))
}

async fn merge(
    Extract(state): Extract<Arc<State>>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    Json(request): Json<Merge>,
) -> Result<Json<Record>> {
    writer(&state, &headers).await?;
    Ok(Json(merge_records(&state, &id, &request)?))
}

pub fn merge_records(state: &State, id: &str, request: &Merge) -> Result<Record> {
    let merged = state
        .catalog
        .merge(id, request.version, &request.into, request.into_version)?;
    Ok(record(state, state.catalog.origin(), merged))
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Offset {
    offset: u32,
}

async fn deleted(
    Extract(state): Extract<Arc<State>>,
    Query(Offset { offset }): Query<Offset>,
    headers: HeaderMap,
) -> Result<Json<Vec<Deleted>>> {
    writer(&state, &headers).await?;
    Ok(Json(state.catalog.deleted(offset)?))
}

async fn restore(
    Extract(state): Extract<Arc<State>>,
    RoutePath(deletion): RoutePath<u32>,
    headers: HeaderMap,
) -> Result<Json<Record>> {
    writer(&state, &headers).await?;
    Ok(Json(restore_deleted(&state, deletion)?))
}

pub fn restore_deleted(state: &State, deletion: u32) -> Result<Record> {
    let restored = state.catalog.restore(deletion)?;
    Ok(record(state, state.catalog.origin(), restored))
}

pub fn list_sources(state: &State, digest: Digest) -> Result<Sources> {
    let active = state.active();
    let origin = state.catalog.origin();
    let known: Vec<_> = state
        .catalog
        .sources(digest)?
        .into_iter()
        .filter(|id| id == origin || active.contains(id))
        .collect();
    let online = known
        .iter()
        .filter(|id| {
            *id == origin
                || iroh::EndpointId::from_z32(id).is_ok_and(|peer| state.sessions.online(peer))
        })
        .cloned()
        .collect();
    let available_locally = known.iter().any(|id| id == origin);
    let stale = active
        .iter()
        .any(|id| id != origin && state.stale(id, "inventory"));
    Ok(Sources {
        known,
        online,
        available_locally,
        stale,
    })
}

async fn sources(
    Extract(state): Extract<Arc<State>>,
    RoutePath(digest): RoutePath<Digest>,
) -> Result<Json<Sources>> {
    if state.catalog.document(digest, &state.active())?.is_none() {
        return Err(catalog::Error::NotFound.into());
    }
    Ok(Json(list_sources(&state, digest)?))
}

async fn fetch(state: &Arc<State>, doc: Document) -> Result<()> {
    let digest = doc.hash;
    let mut outcome = {
        let mut running = state.fetches.lock().expect("fetch lock must not poison");
        if let Some(existing) = running.get(&digest) {
            existing.clone()
        } else {
            let (finished, outcome) = watch::channel(None);
            running.insert(digest, outcome.clone());
            let state = Arc::clone(state);
            tokio::spawn(async move {
                let result = match state.fetch_slots.try_acquire() {
                    Ok(_permit) => match state.catalog.has(digest) {
                        Ok(true) => FetchResult::Ready,
                        Ok(false) => match state.pull_document(doc).await {
                            Ok(()) => FetchResult::Ready,
                            Err(error) if crate::is_disk_full(&error) => FetchResult::Full,
                            Err(error) => {
                                tracing::warn!(%error, %digest, "retrieving document");
                                FetchResult::Unavailable
                            }
                        },
                        Err(error) => {
                            tracing::warn!(%error, %digest, "checking document inventory");
                            FetchResult::Unavailable
                        }
                    },
                    Err(_) => FetchResult::Unavailable,
                };
                finished.send_replace(Some(result));
                state
                    .fetches
                    .lock()
                    .expect("fetch lock must not poison")
                    .remove(&digest);
            });
            outcome
        }
    };
    let result = *outcome
        .wait_for(Option::is_some)
        .await
        .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE, "document fetch ended"))?;
    match result {
        Some(FetchResult::Ready) => Ok(()),
        Some(FetchResult::Full) => Err(failure(
            StatusCode::INSUFFICIENT_STORAGE,
            "the library has insufficient storage",
        )),
        _ => Err(failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "document is unavailable",
        )),
    }
}

/// Tally counts the bytes of one response, and logs them when the response ends.
struct Tally {
    state: Arc<State>,
    fetch: i64,
    sent: u64,
}

impl Drop for Tally {
    fn drop(&mut self) {
        self.state.log_sent(self.fetch, self.sent);
    }
}

async fn document(
    Extract(state): Extract<Arc<State>>,
    RoutePath(digest): RoutePath<Digest>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    let (_, doc) = state
        .catalog
        .document(digest, &state.active())?
        .ok_or(catalog::Error::NotFound)?;
    let etag = format!("\"{digest}\"");
    let local = state.catalog.has(digest)?;
    let not_modified = local
        && headers
            .get(header::IF_NONE_MATCH)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .any(|part| part == "*" || part.trim_start_matches("W/") == etag)
            });
    let is_head = method == Method::HEAD;
    let range = if !is_head
        && !not_modified
        && headers
            .get(header::IF_RANGE)
            .is_none_or(|value| value == etag.as_str())
    {
        headers
            .get(header::RANGE)
            .map(|value| range(value, doc.size))
            .transpose()
    } else {
        Ok(None)
    };
    let range = match range {
        Ok(range) => range,
        Err(()) => {
            let mut response = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            response.headers_mut().insert(
                header::CONTENT_RANGE,
                header_value(format!("bytes */{}", doc.size)),
            );
            return Ok(response);
        }
    };
    if !local && !is_head {
        fetch(&state, doc.clone()).await?;
    }
    let (start, end) = range.unwrap_or((0, doc.size - 1));
    let length = end - start + 1;
    let body = if is_head || not_modified {
        Body::empty()
    } else {
        let mut reader = state.blobs.blobs().reader(blob_hash(digest));
        if start != 0 {
            reader.seek(SeekFrom::Start(start)).await?;
        }
        // `library.js` reads the first byte to wait for a remote file.
        let mut tally = ((start, end) != (0, 0))
            .then(|| state.log_fetch(&Reader::Http, digest, start))
            .flatten()
            .map(|fetch| Tally {
                state: Arc::clone(&state),
                fetch,
                sent: 0,
            });
        Body::from_stream(
            ReaderStream::new(reader.take(length)).inspect_ok(move |chunk| {
                if let Some(tally) = &mut tally {
                    tally.sent += chunk.len() as u64;
                }
            }),
        )
    };
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(doc.media_type.media_type()),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    let disposition = match doc.media_type {
        Format::Pdf => "inline",
        Format::Epub => "attachment",
    };
    let filename =
        percent_encoding::utf8_percent_encode(&doc.filename, percent_encoding::NON_ALPHANUMERIC);
    headers.insert(
        header::CONTENT_DISPOSITION,
        header_value(format!("{disposition}; filename*=UTF-8''{filename}")),
    );
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(header::ETAG, header_value(etag));
    if !not_modified {
        headers.insert(header::CONTENT_LENGTH, header_value(length.to_string()));
    }
    if range.is_some() {
        headers.insert(
            header::CONTENT_RANGE,
            header_value(format!("bytes {start}-{end}/{}", doc.size)),
        );
    }
    *response.status_mut() = if not_modified {
        StatusCode::NOT_MODIFIED
    } else if range.is_some() {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    Ok(response)
}

fn header_value(text: String) -> HeaderValue {
    HeaderValue::from_str(&text).expect("numeric metadata makes a valid header")
}

fn range(value: &HeaderValue, size: u64) -> std::result::Result<(u64, u64), ()> {
    let (start, end) = value
        .to_str()
        .map_err(|_| ())?
        .strip_prefix("bytes=")
        .and_then(|range| range.split_once('-'))
        .ok_or(())?;
    let last = size.checked_sub(1).ok_or(())?;
    if start.is_empty() {
        let suffix = end
            .parse::<u64>()
            .ok()
            .filter(|suffix| *suffix > 0)
            .ok_or(())?;
        return Ok((size.saturating_sub(suffix), last));
    }
    let start = start.parse::<u64>().map_err(|_| ())?;
    let end = if end.is_empty() {
        last
    } else {
        end.parse::<u64>().map_err(|_| ())?.min(last)
    };
    if start > end {
        return Err(());
    }
    Ok((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_database_error_is_an_internal_error() {
        let error = catalog::Error::Sql(rusqlite::Error::InvalidQuery);
        assert_eq!(
            Failure::from(error).status,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
