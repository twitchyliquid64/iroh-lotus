//! MCP JSON-RPC over stdio. The adapter forwards each request to the MCP
//! endpoint of libraryd, and adds the tools that use files on this machine.
//! The library URL and token come from process configuration. Tool arguments
//! cannot change the server. The adapter opens any path that its user can read;
//! the MCP host decides which tool calls to permit.

use std::path::{Path, PathBuf};

use color_eyre::eyre::{Result, WrapErr, bail, ensure};
use library_client::{Client, Deposit, Digest, Metadata, Upload};
use serde::Deserialize;
use serde_json::{Value, from_value, json, to_value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const LINE_LIMIT: u64 = 1024 * 1024;

pub async fn run(client: Client) -> Result<()> {
    let adapter = Adapter { client };
    let mut input = BufReader::new(tokio::io::stdin());
    let mut output = tokio::io::stdout();
    let mut line = Vec::new();
    loop {
        line.clear();
        let size = (&mut input)
            .take(LINE_LIMIT + 1)
            .read_until(b'\n', &mut line)
            .await?;
        if size == 0 {
            return Ok(());
        }
        let response = if size as u64 > LINE_LIMIT {
            Some(rpc_error(
                Value::Null,
                -32700,
                "request exceeds the line limit",
            ))
        } else {
            match serde_json::from_slice::<Value>(&line) {
                Ok(request) => adapter.handle(request).await,
                Err(_) => Some(rpc_error(Value::Null, -32700, "invalid JSON")),
            }
        };
        if let Some(response) = response {
            let mut bytes = serde_json::to_vec(&response)?;
            bytes.push(b'\n');
            output.write_all(&bytes).await?;
            output.flush().await?;
        }
        if size as u64 > LINE_LIMIT {
            return Ok(());
        }
    }
}

struct Adapter {
    client: Client,
}

impl Adapter {
    async fn handle(&self, request: Value) -> Option<Value> {
        let id = request.get("id").cloned();
        let valid_id = id
            .as_ref()
            .is_none_or(|id| id.is_string() || id.is_number());
        let method = request["method"].as_str();
        if !valid_id || request["jsonrpc"] != "2.0" || method.is_none() {
            return Some(rpc_error(id.unwrap_or_default(), -32600, "invalid request"));
        }
        let id = id?;
        let name = request["params"]["name"].as_str().unwrap_or_default();
        if method == Some("tools/call") && files().iter().any(|tool| tool["name"] == name) {
            let input = request["params"]
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let result = match self.dispatch(name, input).await {
                Ok(value) => {
                    json!({ "content": [{ "type": "text", "text": value.to_string() }] })
                }
                Err(error) => json!({
                    "isError": true,
                    "content": [{ "type": "text", "text": format!("{error:#}") }]
                }),
            };
            return Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }));
        }
        let mut response = match self.client.mcp(&request).await {
            Ok(response) => response,
            Err(error) => {
                return Some(rpc_error(
                    id,
                    -32603,
                    &format!("asking the library: {error}"),
                ));
            }
        };
        if method == Some("tools/list")
            && let Some(tools) = response["result"]["tools"].as_array_mut()
        {
            tools.extend(files());
        }
        Some(response)
    }

    async fn dispatch(&self, name: &str, inputs: Value) -> Result<Value> {
        let result = match name {
            "get_document" => {
                #[derive(Deserialize)]
                struct Input {
                    digest: Digest,
                    path: PathBuf,
                }
                let Input { digest, path } = from_value(inputs)?;
                self.download(digest, &path).await?
            }
            "deposit" => {
                #[derive(Deserialize)]
                struct Input {
                    path: PathBuf,
                    request_id: String,
                    metadata: Option<Box<Metadata>>,
                    copy: Option<Digest>,
                    expected_digest: Option<Digest>,
                }
                let Input {
                    path,
                    request_id,
                    metadata,
                    copy,
                    expected_digest,
                } = from_value(inputs)?;
                let action = match (metadata, copy) {
                    (Some(metadata), None) => Deposit::Create { metadata },
                    (None, Some(digest)) => Deposit::Copy { digest },
                    _ => bail!("supply metadata for a new record or copy for a known digest"),
                };
                self.upload(
                    &path,
                    Upload {
                        request_id,
                        expected_digest,
                        action,
                    },
                )
                .await?
            }
            "attach_document" => {
                #[derive(Deserialize)]
                struct Input {
                    path: PathBuf,
                    id: String,
                    version: u64,
                    request_id: String,
                    expected_digest: Option<Digest>,
                }
                let Input {
                    path,
                    id,
                    version,
                    request_id,
                    expected_digest,
                } = from_value(inputs)?;
                let action = Deposit::Attach { id, version };
                self.upload(
                    &path,
                    Upload {
                        request_id,
                        expected_digest,
                        action,
                    },
                )
                .await?
            }
            _ => bail!("unknown tool"),
        };
        Ok(result)
    }

    async fn upload(&self, path: &Path, upload: Upload) -> Result<Value> {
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
        Ok(to_value(self.client.upload(&upload, path, file).await?)?)
    }

    async fn download(&self, digest: Digest, path: &Path) -> Result<Value> {
        absolute(path)?;
        crate::save(&self.client, digest, path).await?;
        Ok(json!({ "path": path, "digest": digest }))
    }
}

/// Absolute refuses a relative path, because the agent does not know the
/// working directory of the adapter.
fn absolute(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "expected an absolute path");
    Ok(())
}

fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Files lists the tools that need the files of this machine.
fn files() -> Vec<Value> {
    let text = json!({ "type": "string" });
    let number = json!({ "type": "integer", "minimum": 0 });
    let metadata = json!({
        "type": "object",
        "properties": {
            "title": text, "kind": text, "published": text, "language": text, "edition": text,
            "publisher": text, "description": text, "notes": text,
            "authors": { "type": "array", "items": text },
            "tags": { "type": "array", "items": text },
            "identifiers": { "type": "array", "items": {
                "type": "object", "properties": { "scheme": text, "value": text },
                "required": ["scheme", "value"]
            }},
            "edition_of": { "type": "array", "items": text },
            "supersedes": { "type": "array", "items": text },
            "amends": { "type": "array", "items": text },
            "corrects": { "type": "array", "items": text },
            "same_edition_as": { "type": "array", "items": text }
        },
        "required": ["title", "kind"],
        "additionalProperties": false
    });
    let tool = |name: &str, description: &str, properties: Value, required: &[&str]| {
        json!({
            "name": name, "description": description,
            "inputSchema": { "type": "object", "properties": properties, "required": required, "additionalProperties": false }
        })
    };
    vec![
        tool(
            "get_document",
            "Download a document to a new file at an absolute path. Never replaces a file.",
            json!({"digest": text, "path": text}),
            &["digest", "path"],
        ),
        tool(
            "deposit",
            "Upload a PDF or EPUB by absolute path. Everyone who can reach the library can read it, so never upload private papers such as statements, contracts or medical records. Supply metadata for a new edition or copy for a known digest. Reuse request_id after a lost response.",
            json!({"path": text, "request_id": text, "metadata": metadata, "copy": text, "expected_digest": text}),
            &["path", "request_id"],
        ),
        tool(
            "attach_document",
            "Attach a PDF or EPUB by absolute path to a local edition.",
            json!({"id": text, "path": text, "version": number, "request_id": text, "expected_digest": text}),
            &["id", "path", "version", "request_id"],
        ),
    ]
}
