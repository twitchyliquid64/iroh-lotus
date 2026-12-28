//! An MCP server over stdio, with the `rmcp` SDK. The adapter is a client of
//! the MCP endpoint of libraryd. It forwards the tools of the library, and adds
//! the tools that use files on this machine.
//! The library URL and token come from process configuration. Tool arguments
//! cannot change the server. The adapter opens any path that its user can read;
//! the MCP host decides which tool calls to permit.

use std::path::{Path, PathBuf};

use color_eyre::eyre::{Report, Result, WrapErr, bail, ensure};
use library_client::{Client, Deposit, Digest, McpEndpoint, Metadata, Upload};
use rmcp::{
    ErrorData, RoleClient, RoleServer, ServerHandler, ServiceError, ServiceExt,
    handler::server::{tool::ToolCallContext, wrapper::Parameters},
    model::{
        CallToolRequestParams, CallToolResponse, ClientCapabilities, ClientConfig, Implementation,
        ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
    },
    service::{RequestContext, RunningService},
    tool, tool_router,
    transport::{
        StreamableHttpClientTransport, stdio,
        streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

pub async fn run(client: Client) -> Result<()> {
    let McpEndpoint { http, url, token } = client.mcp();
    let config = StreamableHttpClientTransportConfig::with_uri(url.as_str());
    let config = match token {
        Some(token) => config.auth_header(token),
        None => config,
    };
    let library = ClientConfig::new(ClientCapabilities::default(), implementation())
        .serve(StreamableHttpClientTransport::with_client(http, config))
        .await
        .wrap_err_with(|| format!("connecting to {url}"))?;
    Adapter { client, library }
        .serve(stdio())
        .await?
        .waiting()
        .await?;
    Ok(())
}

fn implementation() -> Implementation {
    Implementation::new("lotuslib", version::VERSION)
}

struct Adapter {
    client: Client,
    library: RunningService<RoleClient, ClientConfig>,
}

impl ServerHandler for Adapter {
    fn get_info(&self) -> ServerConfig {
        let info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(implementation());
        match self
            .library
            .peer_info()
            .and_then(|peer| peer.instructions.clone())
        {
            Some(instructions) => info.with_instructions(instructions),
            None => info,
        }
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let mut tools = self.library.list_all_tools().await.map_err(relay)?;
        tools.extend(Self::tool_router().list_all());
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        mut request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let files = Self::tool_router();
        if files.has_route(&request.name) {
            return files
                .call(ToolCallContext::new(self, request, context))
                .await;
        }
        // The metadata describes the connection of the agent, not this one.
        request.meta = None;
        self.library
            .call_tool(request)
            .await
            .map(Into::into)
            .map_err(relay)
    }
}

/// Relay passes an error of the library to the agent.
fn relay(error: ServiceError) -> ErrorData {
    match error {
        ServiceError::McpError(error) => error,
        other => ErrorData::internal_error(format!("asking the library: {other}"), None),
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Download {
    digest: Digest,
    /// Absolute path of the new file.
    path: PathBuf,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct NewFile {
    /// Absolute path.
    path: PathBuf,
    /// Reuse it after a lost response.
    request_id: String,
    /// For a new record. Title and kind are necessary.
    metadata: Option<Box<Metadata>>,
    /// For a file whose digest the catalog already has.
    copy: Option<Digest>,
    expected_digest: Option<Digest>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Attachment {
    /// Absolute path.
    path: PathBuf,
    id: String,
    version: u64,
    /// Reuse it after a lost response.
    request_id: String,
    expected_digest: Option<Digest>,
}

#[tool_router]
impl Adapter {
    /// Download a document to a new file at an absolute path. Never replaces a file.
    #[tool]
    async fn get_document(
        &self,
        Parameters(Download { digest, path }): Parameters<Download>,
    ) -> Result<String, String> {
        self.download(digest, &path).await.map_err(chain)
    }

    /// Upload a PDF or EPUB by absolute path. Everyone who can reach the library can read it, so never upload private papers such as statements, contracts or medical records. Supply metadata for a new edition or copy for a known digest.
    #[tool]
    async fn deposit(&self, Parameters(input): Parameters<NewFile>) -> Result<String, String> {
        self.create(input).await.map_err(chain)
    }

    /// Attach a PDF or EPUB by absolute path to a local edition.
    #[tool]
    async fn attach_document(
        &self,
        Parameters(Attachment {
            path,
            id,
            version,
            request_id,
            expected_digest,
        }): Parameters<Attachment>,
    ) -> Result<String, String> {
        let upload = Upload {
            request_id,
            expected_digest,
            action: Deposit::Attach { id, version },
        };
        self.upload(&path, upload).await.map_err(chain)
    }
}

fn chain(error: Report) -> String {
    format!("{error:#}")
}

impl Adapter {
    async fn create(&self, input: NewFile) -> Result<String> {
        let action = match (input.metadata, input.copy) {
            (Some(metadata), None) => Deposit::Create { metadata },
            (None, Some(digest)) => Deposit::Copy { digest },
            _ => bail!("supply metadata for a new record or copy for a known digest"),
        };
        let upload = Upload {
            request_id: input.request_id,
            expected_digest: input.expected_digest,
            action,
        };
        self.upload(&input.path, upload).await
    }

    async fn upload(&self, path: &Path, upload: Upload) -> Result<String> {
        absolute(path)?;
        // A FIFO must not block the open.
        let file = tokio::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .await
            .wrap_err_with(|| format!("opening {}", path.display()))?;
        ensure!(
            file.metadata().await?.is_file(),
            "the upload must be a regular file"
        );
        Ok(serde_json::to_string(
            &self.client.upload(&upload, path, file).await?,
        )?)
    }

    async fn download(&self, digest: Digest, path: &Path) -> Result<String> {
        absolute(path)?;
        crate::save(&self.client, digest, path).await?;
        Ok(json!({ "path": path, "digest": digest }).to_string())
    }
}

/// Absolute refuses a relative path, because the agent does not know the
/// working directory of the adapter.
fn absolute(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "expected an absolute path");
    Ok(())
}
