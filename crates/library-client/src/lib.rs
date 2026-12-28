//! The LAN API of libraryd, and its streaming HTTP client.
//!
//! The client uses the host's TLS roots. Only loopback URLs may use HTTP.

use std::{fmt, path::Path, str::FromStr, time::Duration};

use reqwest::{Response, Url, multipart};
use schemars::{JsonSchema, Schema};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::AsyncWrite;
use tokio_util::io::ReaderStream;

pub const METADATA_LIMIT: usize = 64 * 1024;
pub const DOCUMENT_LIMIT: u64 = 512 * 1024 * 1024;

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(try_from = "String", into = "String")]
#[schemars(with = "String")]
pub struct Digest([u8; 32]);

impl Digest {
    pub fn of(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "b3:{}", blake3::Hash::from_bytes(self.0).to_hex())
    }
}

impl FromStr for Digest {
    type Err = BadDigest;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let hex = text.strip_prefix("b3:").ok_or(BadDigest)?;
        blake3::Hash::from_hex(hex)
            .map(|hash| Self(*hash.as_bytes()))
            .map_err(|_| BadDigest)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("expected b3: followed by 64 hexadecimal digits")]
pub struct BadDigest;

impl TryFrom<String> for Digest {
    type Error = BadDigest;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<Digest> for String {
    fn from(value: Digest) -> Self {
        value.to_string()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum Format {
    #[serde(rename = "application/pdf")]
    Pdf,
    #[serde(rename = "application/epub+zip")]
    Epub,
}

impl Format {
    pub fn media_type(self) -> &'static str {
        match self {
            Self::Pdf => "application/pdf",
            Self::Epub => "application/epub+zip",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Document {
    pub hash: Digest,
    pub filename: String,
    pub size: u64,
    pub media_type: Format,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Identifier {
    pub scheme: String,
    pub value: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[schemars(transform = without_defaults)]
pub struct Metadata {
    pub kind: String,
    pub title: String,
    pub authors: Vec<String>,
    pub identifiers: Vec<Identifier>,
    /// A year or an ISO 8601 date.
    pub published: String,
    pub language: String,
    pub tags: Vec<String>,
    pub edition: String,
    pub publisher: String,
    pub description: String,
    pub notes: String,
    pub edition_of: Vec<String>,
    pub supersedes: Vec<String>,
    pub amends: Vec<String>,
    pub corrects: Vec<String>,
    pub same_edition_as: Vec<String>,
}

/// Without defaults removes the empty default of each field. In an update, an
/// absent field keeps its value, so a default would mislead an agent.
fn without_defaults(schema: &mut Schema) {
    schema
        .get_mut("properties")
        .and_then(|fields| fields.as_object_mut())
        .into_iter()
        .flat_map(|fields| fields.values_mut())
        .filter_map(|field| field.as_object_mut())
        .for_each(|field| {
            field.remove("default");
        });
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Publication {
    pub id: String,
    pub version: u64,
    pub metadata: Metadata,
    pub documents: Vec<Document>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Search {
    pub q: Option<String>,
    pub identifier: Option<String>,
    pub digest: Option<Digest>,
    pub kind: Option<String>,
    pub format: Option<Format>,
    pub library: Option<String>,
    /// Whether this library holds the file.
    pub local: Option<bool>,
    pub offset: u32,
    pub limit: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Record {
    pub qualified_id: String,
    pub library: String,
    pub local: bool,
    pub stale: bool,
    pub publication: Publication,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Page {
    pub records: Vec<Record>,
    pub next_offset: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Sources {
    pub known: Vec<String>,
    pub online: Vec<String>,
    pub available_locally: bool,
    pub stale: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Deposit {
    Create { metadata: Box<Metadata> },
    Copy { digest: Digest },
    Attach { id: String, version: u64 },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Upload {
    pub request_id: String,
    pub expected_digest: Option<Digest>,
    #[serde(flatten)]
    pub action: Deposit,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Edit {
    pub version: u64,
    pub metadata: Metadata,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Merge {
    pub version: u64,
    pub into: String,
    pub into_version: u64,
}

/// A soft-deleted record. After a detach, it has only the detached file.
#[derive(Debug, Serialize, Deserialize)]
pub struct Deleted {
    pub deletion: u32,
    pub qualified_id: String,
    pub deleted_at: String,
    pub erased_after: String,
    pub publication: Publication,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub id: String,
    pub digest: Digest,
    pub version: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Problem {
    pub error: String,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("use an HTTPS library URL, or HTTP on loopback")]
    Url,
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("HTTP {status}: {message}")]
    Server { status: u16, message: String },
    #[error("no writer token is configured")]
    NoToken,
    #[error("upload path has no filename")]
    Filename,
}

/// The MCP endpoint of a library, with the HTTP client and token to use there.
pub struct McpEndpoint {
    pub http: reqwest::Client,
    pub url: Url,
    pub token: Option<String>,
}

#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base: Url,
    token: Option<String>,
}

impl Client {
    pub fn new(base: &str) -> Result<Self, Error> {
        let base = Url::parse(base).map_err(|_| Error::Url)?;
        let loopback = base.host_str().is_some_and(|host| {
            host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
        if !(base.scheme() == "https" || base.scheme() == "http" && loopback)
            || base.host().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || base.path() != "/"
        {
            return Err(Error::Url);
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(150))
            .build()?;
        Ok(Self {
            http,
            base,
            token: None,
        })
    }

    pub fn with_token(mut self, token: String) -> Self {
        self.token = Some(token);
        self
    }

    fn url(&self, segments: &[&str]) -> Url {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .expect("an HTTP URL has path segments")
            .clear()
            .push("v1")
            .extend(segments.iter().copied());
        url
    }

    async fn checked(response: Response) -> Result<Response, Error> {
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let message = response
            .json::<Problem>()
            .await
            .map_or_else(|_| status.to_string(), |problem| problem.error);
        Err(Error::Server {
            status: status.as_u16(),
            message,
        })
    }

    async fn json<T: DeserializeOwned>(request: reqwest::RequestBuilder) -> Result<T, Error> {
        Ok(Self::checked(request.send().await?).await?.json().await?)
    }

    fn writer(&self, request: reqwest::RequestBuilder) -> Result<reqwest::RequestBuilder, Error> {
        Ok(request.bearer_auth(self.token.as_ref().ok_or(Error::NoToken)?))
    }

    pub async fn search(&self, query: &Search) -> Result<Page, Error> {
        Self::json(self.http.get(self.url(&["publications"])).query(query)).await
    }

    /// Mcp returns what an MCP client needs to reach the library.
    pub fn mcp(&self) -> McpEndpoint {
        McpEndpoint {
            http: self.http.clone(),
            url: self
                .base
                .join("mcp")
                .expect("a relative path joins an HTTP URL"),
            token: self.token.clone(),
        }
    }

    pub async fn show(&self, id: &str) -> Result<Record, Error> {
        Self::json(self.http.get(self.url(&["publications", id]))).await
    }

    pub async fn sources(&self, digest: Digest) -> Result<Sources, Error> {
        Self::json(
            self.http
                .get(self.url(&["documents", &digest.to_string(), "sources"])),
        )
        .await
    }

    pub async fn get(
        &self,
        digest: Digest,
        output: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(), Error> {
        use tokio::io::AsyncWriteExt;
        let mut response = Self::checked(
            self.http
                .get(self.url(&["documents", &digest.to_string()]))
                .send()
                .await?,
        )
        .await?;
        while let Some(chunk) = response.chunk().await? {
            output.write_all(&chunk).await?;
        }
        output.flush().await?;
        Ok(())
    }

    pub async fn upload(
        &self,
        upload: &Upload,
        path: &Path,
        file: tokio::fs::File,
    ) -> Result<Receipt, Error> {
        let filename = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(Error::Filename)?;
        let length = file.metadata().await?.len();
        let part = multipart::Part::stream_with_length(
            reqwest::Body::wrap_stream(ReaderStream::new(file)),
            length,
        )
        .file_name(filename.to_owned());
        let form = multipart::Form::new()
            .text("metadata", serde_json::to_string(upload)?)
            .part("file", part);
        let url = match &upload.action {
            Deposit::Attach { id, .. } => self.url(&["publications", id, "documents"]),
            _ => self.url(&["deposits"]),
        };
        Self::json(self.writer(self.http.post(url))?.multipart(form)).await
    }

    pub async fn edit(&self, id: &str, edit: &Edit) -> Result<Record, Error> {
        Self::json(
            self.writer(self.http.patch(self.url(&["publications", id])))?
                .json(edit),
        )
        .await
    }

    pub async fn delete(&self, id: &str, version: u64) -> Result<Deleted, Error> {
        let url = self.url(&["publications", id]);
        Self::json(
            self.writer(self.http.delete(url))?
                .query(&[("version", version)]),
        )
        .await
    }

    pub async fn merge(&self, id: &str, merge: &Merge) -> Result<Record, Error> {
        let url = self.url(&["publications", id, "merge"]);
        Self::json(self.writer(self.http.post(url))?.json(merge)).await
    }

    pub async fn deleted(&self, offset: u32) -> Result<Vec<Deleted>, Error> {
        let url = self.url(&["deleted"]);
        Self::json(
            self.writer(self.http.get(url))?
                .query(&[("offset", offset)]),
        )
        .await
    }

    pub async fn restore(&self, deletion: u32) -> Result<Record, Error> {
        let url = self.url(&["deleted", &deletion.to_string(), "restore"]);
        Self::json(self.writer(self.http.post(url))?).await
    }

    pub async fn detach(&self, id: &str, digest: Digest, version: u64) -> Result<Record, Error> {
        Self::json(
            self.writer(self.http.delete(self.url(&[
                "publications",
                id,
                "documents",
                &digest.to_string(),
            ])))?
            .query(&[("version", version)]),
        )
        .await
    }
}
