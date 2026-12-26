//! MCP JSON-RPC over stdio. The library URL and token come from process
//! configuration. Tool arguments cannot change the server or file roots.

use std::path::{Component, Path, PathBuf};

use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions, OpenOptionsExt},
};
use color_eyre::eyre::{ContextCompat, Result, WrapErr, bail, ensure};
use library_client::{Client, Deposit, Digest, Edit, Metadata, Search, Upload};
use serde::Deserialize;
use serde_json::{Value, from_value, json, to_value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const LINE_LIMIT: u64 = 1024 * 1024;

pub async fn run(client: Client, import: &Path, export: &Path) -> Result<()> {
    let adapter = Adapter {
        client,
        import: Dir::open_ambient_dir(import, ambient_authority())
            .wrap_err("opening the import directory")?,
        export: Dir::open_ambient_dir(export, ambient_authority())
            .wrap_err("opening the export directory")?,
        export_path: export.canonicalize()?,
    };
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
    import: Dir,
    export: Dir,
    export_path: PathBuf,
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
        let result = match method {
            Some("initialize") => {
                let requested = request["params"]["protocolVersion"].as_str();
                let version = requested
                    .filter(|version| {
                        matches!(
                            *version,
                            "2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25"
                        )
                    })
                    .unwrap_or("2025-11-25");
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "lotuslib", "version": version::VERSION }
                })
            }
            Some("ping") => json!({}),
            Some("tools/list") => json!({ "tools": tools() }),
            Some("tools/call") => {
                let params = &request["params"];
                let Some(name) = params["name"].as_str() else {
                    return Some(rpc_error(id, -32602, "tool name is required"));
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.dispatch(name, args).await {
                    Ok(value) => {
                        json!({ "content": [{ "type": "text", "text": value.to_string() }] })
                    }
                    Err(error) => json!({
                        "isError": true,
                        "content": [{ "type": "text", "text": format!("{error:#}") }]
                    }),
                }
            }
            _ => return Some(rpc_error(id, -32601, "method not found")),
        };
        Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
    }

    async fn dispatch(&self, name: &str, inputs: Value) -> Result<Value> {
        let result = match name {
            "search" => to_value(self.client.search(&from_value(inputs)?).await?)?,
            "find_by_identifier" => {
                #[derive(Deserialize)]
                struct Input {
                    identifier: String,
                    #[serde(default)]
                    offset: u32,
                }
                let Input { identifier, offset } = from_value(inputs)?;
                to_value(
                    self.client
                        .search(&Search {
                            identifier: Some(identifier),
                            offset,
                            ..Search::default()
                        })
                        .await?,
                )?
            }
            "check_document" => {
                #[derive(Deserialize)]
                struct Input {
                    digest: Digest,
                    #[serde(default)]
                    offset: u32,
                }
                let Input { digest, offset } = from_value(inputs)?;
                to_value(
                    self.client
                        .search(&Search {
                            digest: Some(digest),
                            offset,
                            ..Search::default()
                        })
                        .await?,
                )?
            }
            "get_publication" => {
                let input: RecordId = from_value(inputs)?;
                to_value(self.client.show(&input.id).await?)?
            }
            "list_sources" => {
                let input: WithDigest = from_value(inputs)?;
                to_value(self.client.sources(input.digest).await?)?
            }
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
            "detach_document" => {
                #[derive(Deserialize)]
                struct Input {
                    id: String,
                    digest: Digest,
                    version: u64,
                }
                let Input {
                    id,
                    digest,
                    version,
                } = from_value(inputs)?;
                to_value(self.client.detach(&id, digest, version).await?)?
            }
            "update_metadata" => {
                #[derive(Deserialize)]
                struct Input {
                    id: String,
                    #[serde(flatten)]
                    edit: Edit,
                }
                let Input { id, edit } = from_value(inputs)?;
                to_value(self.client.edit(&id, &edit).await?)?
            }
            _ => bail!("unknown tool"),
        };
        Ok(result)
    }

    async fn upload(&self, path: &Path, upload: Upload) -> Result<Value> {
        relative(path)?;
        let file = self
            .import
            .open_with(
                path,
                OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK),
            )
            .wrap_err_with(|| format!("opening {}", path.display()))?;
        ensure!(
            file.metadata()?.is_file(),
            "the upload must be a regular file"
        );
        Ok(to_value(
            self.client
                .upload(&upload, path, tokio::fs::File::from_std(file.into_std()))
                .await?,
        )?)
    }

    async fn download(&self, digest: Digest, path: &Path) -> Result<Value> {
        relative(path)?;
        let base = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = self.export.open_dir(base)?;
        let filename = path.file_name().wrap_err("missing export filename")?;
        // Stage in the destination directory, then link without replacing an existing file.
        let temporary = format!(".lotuslib-{}", rand::random::<u128>());
        let stage =
            parent.open_with(&temporary, OpenOptions::new().write(true).create_new(true))?;
        let mut file = tokio::fs::File::from_std(stage.into_std());
        let result = async {
            self.client.get(digest, &mut file).await?;
            file.sync_all().await?;
            parent.hard_link(&temporary, &parent, filename)?;
            Ok(json!({ "path": self.export_path.join(path), "digest": digest }))
        }
        .await;
        if let Err(error) = parent.remove_file(&temporary) {
            eprintln!("Could not remove staged download {temporary}: {error}");
        }
        result
    }
}

fn relative(path: &Path) -> Result<()> {
    ensure!(
        !path.as_os_str().is_empty()
            && path
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
        "expected a relative path inside the configured directory"
    );
    Ok(())
}

#[derive(Deserialize)]
struct WithDigest {
    digest: Digest,
}

#[derive(Deserialize)]
struct RecordId {
    id: String,
}

fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn tools() -> Vec<Value> {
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
            "search",
            "Search publication metadata. Quote a phrase for an exact phrase match.",
            json!({"q": text, "kind": text, "format": {"enum": ["application/pdf", "application/epub+zip"]},
                "library": text, "local": {"type": "boolean"}, "offset": number, "limit": number}),
            &[],
        ),
        tool(
            "find_by_identifier",
            "Find records by a publication identifier.",
            json!({"identifier": text, "offset": number}),
            &["identifier"],
        ),
        tool(
            "get_publication",
            "Read a record by its qualified ID.",
            json!({"id": text}),
            &["id"],
        ),
        tool(
            "check_document",
            "Find records that describe this exact digest.",
            json!({"digest": text, "offset": number}),
            &["digest"],
        ),
        tool(
            "list_sources",
            "List known and online sources for a document.",
            json!({"digest": text}),
            &["digest"],
        ),
        tool(
            "get_document",
            "Download a document to a new file. Path is relative to the export directory.",
            json!({"digest": text, "path": text}),
            &["digest", "path"],
        ),
        tool(
            "deposit",
            "Upload a PDF or EPUB by path relative to the import directory. Supply metadata for a new edition or copy for a known digest. Reuse request_id after a lost response.",
            json!({"path": text, "request_id": text, "metadata": metadata, "copy": text, "expected_digest": text}),
            &["path", "request_id"],
        ),
        tool(
            "attach_document",
            "Attach a file from the import directory to a local edition.",
            json!({"id": text, "path": text, "version": number, "request_id": text, "expected_digest": text}),
            &["id", "path", "version", "request_id"],
        ),
        tool(
            "detach_document",
            "Detach a file from a local edition.",
            json!({"id": text, "digest": text, "version": number}),
            &["id", "digest", "version"],
        ),
        tool(
            "update_metadata",
            "Replace the metadata of a local edition.",
            json!({"id": text, "version": number, "metadata": metadata}),
            &["id", "version", "metadata"],
        ),
    ]
}
