//! The catalog tools for agents: MCP over HTTP at `/mcp`.
//!
//! The server keeps no session. Each POST is one JSON-RPC message and gets one
//! JSON response. A tool that writes needs a writer token, as the API does.
//! `lotuslib mcp` forwards to this endpoint and adds the tools that need the
//! files of the agent's machine, so each tool has one definition.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State as Extract},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use library_client::{Digest, METADATA_LIMIT, Merge, Metadata, Search};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, from_value, json};

use crate::{
    State,
    catalog::{self, Term, validate_metadata},
    http::{
        Result, detach_document, find, invalid, list_sources, merge_records, record,
        restore_deleted, show_record, writer,
    },
};

/// Versions of the protocol that start with `initialize`, latest first. A
/// client of a later version falls back to them.
const VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];

const INSTRUCTIONS: &str = "\
A personal library of books, papers and standards, as PDF and EPUB files.

To organize it, call list_terms first and reuse the kinds, tags, author names and \
publishers that it returns. Page through search without a query to see every record. \
update_metadata changes only the fields that you send, but a list that you send replaces \
the whole list. Only a record with local=true can change. If a write reports a conflict, \
read the record again.

A record has one or more files, for example the PDF and the EPUB of one edition. If two \
records describe the same edition, use merge_publications. The library refuses a file that \
already belongs to a record. Each removal is a soft delete: list_deleted shows it and \
restore_deleted reverses it, until the library erases it after 30 days.

To read a file, GET /v1/documents/{digest} from the origin of this server. To add a file, \
search for it first. Then use the deposit tool if you have it, or send multipart form data to \
POST /v1/deposits with the writer token as a bearer token: first a field `metadata` with \
{\"action\":\"create\",\"request_id\":\"<unique>\",\"metadata\":{\"kind\":…,\"title\":…}}, then \
the field `file`.";

pub fn routes() -> Router<Arc<State>> {
    Router::new().route(
        "/mcp",
        post(receive).layer(DefaultBodyLimit::max(2 * METADATA_LIMIT)),
    )
}

async fn receive(
    Extract(state): Extract<Arc<State>>,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Response {
    let id = request.get("id").cloned();
    let method = request["method"].as_str();
    let valid_id = id
        .as_ref()
        .is_none_or(|id| id.is_string() || id.is_number());
    let (Some(method), true, true) = (method, valid_id, request["jsonrpc"] == "2.0") else {
        return refuse(Value::Null, -32600, "invalid request");
    };
    let supported = headers
        .get("mcp-protocol-version")
        .is_none_or(|version| VERSIONS.iter().any(|known| version == known));
    if !supported {
        return refuse(
            id.unwrap_or_default(),
            -32600,
            "unsupported protocol version",
        );
    }
    let Some(id) = id else {
        return StatusCode::ACCEPTED.into_response();
    };
    let params = &request["params"];
    let result = match method {
        "initialize" => json!({
            "protocolVersion": VERSIONS
                .into_iter()
                .find(|version| params["protocolVersion"] == *version)
                .unwrap_or(VERSIONS[0]),
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "lotus-library", "version": version::VERSION },
            "instructions": INSTRUCTIONS,
        }),
        "ping" => json!({}),
        "tools/list" => json!({ "tools": tools() }),
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or_default();
            let input = params.get("arguments").cloned().unwrap_or(json!({}));
            match call(&state, &headers, name, input).await {
                Ok(value) => json!({
                    "content": [{ "type": "text", "text": value.to_string() }]
                }),
                Err(error) => json!({
                    "isError": true,
                    "content": [{ "type": "text", "text": error.message }]
                }),
            }
        }
        _ => return Json(failed(id, -32601, "method not found")).into_response(),
    };
    Json(json!({ "jsonrpc": "2.0", "id": id, "result": result })).into_response()
}

fn failed(id: Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn refuse(id: Value, code: i32, message: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(failed(id, code, message))).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ById {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ByIdentifier {
    identifier: String,
    #[serde(default)]
    offset: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ByDigest {
    digest: Digest,
    #[serde(default)]
    offset: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Detach {
    id: String,
    digest: Digest,
    version: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ByVersion {
    id: String,
    version: u64,
}

#[derive(Deserialize)]
struct MergeFrom {
    id: String,
    #[serde(flatten)]
    merge: Merge,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Page {
    offset: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ByDeletion {
    deletion: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    id: String,
    version: u64,
    metadata: Map<String, Value>,
}

async fn call(state: &State, headers: &HeaderMap, name: &str, input: Value) -> Result<Value> {
    match name {
        "search" => output(find(state, arguments(input)?)?),
        "find_by_identifier" => {
            let ByIdentifier { identifier, offset } = arguments(input)?;
            output(find(
                state,
                Search {
                    identifier: Some(identifier),
                    offset,
                    ..Search::default()
                },
            )?)
        }
        "check_document" => {
            let ByDigest { digest, offset } = arguments(input)?;
            output(find(
                state,
                Search {
                    digest: Some(digest),
                    offset,
                    ..Search::default()
                },
            )?)
        }
        "get_publication" => {
            let ById { id } = arguments(input)?;
            output(show_record(state, &id)?)
        }
        "list_sources" => {
            let ByDigest { digest, .. } = arguments(input)?;
            output(list_sources(state, digest)?)
        }
        "list_terms" => {
            let active = state.active();
            let terms = |term| {
                state.catalog.terms(term, &active).map(|terms| {
                    terms
                        .into_iter()
                        .map(|(name, count)| json!({ "name": name, "records": count }))
                        .collect::<Value>()
                })
            };
            Ok(json!({
                "kinds": terms(Term::Kind)?,
                "tags": terms(Term::Tag)?,
                "authors": terms(Term::Author)?,
                "publishers": terms(Term::Publisher)?,
            }))
        }
        "update_metadata" => {
            writer(state, headers).await?;
            let Update {
                id,
                version,
                metadata,
            } = arguments(input)?;
            state.catalog.owned_id(&id)?;
            // The version guards the write against a change after this read.
            let current = show_record(state, &id)?.publication.metadata;
            let metadata = merge(&current, metadata)?;
            validate_metadata(&metadata)?;
            let updated = state.catalog.edit(&id, version, |record| {
                record.metadata = metadata;
                Ok(())
            })?;
            output(record(state, state.catalog.origin(), updated))
        }
        "detach_document" => {
            writer(state, headers).await?;
            let Detach {
                id,
                digest,
                version,
            } = arguments(input)?;
            output(detach_document(state, &id, digest, version)?)
        }
        "delete_publication" => {
            writer(state, headers).await?;
            let ByVersion { id, version } = arguments(input)?;
            output(state.catalog.delete(&id, version)?)
        }
        "merge_publications" => {
            writer(state, headers).await?;
            let MergeFrom { id, merge } = arguments(input)?;
            output(merge_records(state, &id, &merge)?)
        }
        "list_deleted" => {
            writer(state, headers).await?;
            let Page { offset } = arguments(input)?;
            output(state.catalog.deleted(offset)?)
        }
        "restore_deleted" => {
            writer(state, headers).await?;
            let ByDeletion { deletion } = arguments(input)?;
            output(restore_deleted(state, deletion)?)
        }
        _ => Err(invalid(format!("unknown tool: {name}"))),
    }
}

fn arguments<T: DeserializeOwned>(input: Value) -> Result<T> {
    from_value(input).map_err(|error| invalid(error.to_string()))
}

fn output(value: impl Serialize) -> Result<Value> {
    Ok(serde_json::to_value(value).map_err(catalog::Error::from)?)
}

/// Merge replaces the given fields and keeps the others.
fn merge(current: &Metadata, changes: Map<String, Value>) -> Result<Metadata> {
    let Value::Object(mut fields) = output(current)? else {
        unreachable!("metadata is a JSON object")
    };
    fields.extend(changes);
    arguments(Value::Object(fields))
}

fn tools() -> Vec<Value> {
    let text = json!({ "type": "string" });
    let number = json!({ "type": "integer", "minimum": 0 });
    let list = json!({ "type": "array", "items": text });
    let tool =
        |name: &str, writes: bool, description: &str, properties: Value, required: &[&str]| {
            json!({
                "name": name,
                "description": description,
                "inputSchema": {
                    "type": "object", "properties": properties,
                    "required": required, "additionalProperties": false
                },
                "annotations": { "readOnlyHint": !writes, "openWorldHint": false }
            })
        };
    vec![
        tool(
            "search",
            false,
            "Search publication metadata, best match first. A word matches as a prefix. Quote a phrase for an exact match. Without q, list every record by title. Use next_offset as offset for the next page.",
            json!({
                "q": text, "kind": text, "library": text, "offset": number, "limit": number,
                "format": { "enum": ["application/pdf", "application/epub+zip"] },
                "local": { "type": "boolean", "description": "Whether this library holds the file" }
            }),
            &[],
        ),
        tool(
            "find_by_identifier",
            false,
            "Find records by a publication identifier, such as an ISBN or a DOI.",
            json!({ "identifier": text, "offset": number }),
            &["identifier"],
        ),
        tool(
            "get_publication",
            false,
            "Read a record by its qualified ID.",
            json!({ "id": text }),
            &["id"],
        ),
        tool(
            "check_document",
            false,
            "Find records that describe this exact file digest.",
            json!({ "digest": text, "offset": number }),
            &["digest"],
        ),
        tool(
            "list_sources",
            false,
            "List the libraries that hold a file.",
            json!({ "digest": text }),
            &["digest"],
        ),
        tool(
            "list_terms",
            false,
            "List the kinds, tags, authors and publishers in use, with the number of records of each. Use it to find variants of one name and to reuse the terms that exist.",
            json!({}),
            &[],
        ),
        tool(
            "update_metadata",
            true,
            "Change fields of a local record. Fields that you omit keep their values. A list replaces the whole list. Supply the version that you read.",
            json!({
                "id": text,
                "version": number,
                "metadata": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "title": text, "kind": text, "authors": list, "tags": list,
                        "published": { "type": "string", "description": "A year or an ISO 8601 date" },
                        "language": text, "edition": text, "publisher": text,
                        "description": text, "notes": text,
                        "identifiers": { "type": "array", "items": {
                            "type": "object",
                            "properties": { "scheme": text, "value": text },
                            "required": ["scheme", "value"]
                        }},
                        "edition_of": list, "supersedes": list, "amends": list,
                        "corrects": list, "same_edition_as": list
                    }
                }
            }),
            &["id", "version", "metadata"],
        ),
        tool(
            "detach_document",
            true,
            "Soft-delete one file of a local record that has more than one file.",
            json!({ "id": text, "digest": text, "version": number }),
            &["id", "digest", "version"],
        ),
        tool(
            "delete_publication",
            true,
            "Soft-delete a local record and its files.",
            json!({ "id": text, "version": number }),
            &["id", "version"],
        ),
        tool(
            "merge_publications",
            true,
            "Move the files of one local record (id) to another (into), and soft-delete the first record. The metadata of `into` stays, so copy anything of value with update_metadata.",
            json!({ "id": text, "version": number, "into": text, "into_version": number }),
            &["id", "version", "into", "into_version"],
        ),
        tool(
            "list_deleted",
            false,
            "List soft-deleted records and files, latest first, at most 100. Needs a writer token.",
            json!({ "offset": number }),
            &[],
        ),
        tool(
            "restore_deleted",
            true,
            "Restore a soft-deleted record or file by the `deletion` number from list_deleted.",
            json!({ "deletion": number }),
            &["deletion"],
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_update_keeps_the_fields_that_it_omits() {
        let current = Metadata {
            title: "Paxos".to_owned(),
            kind: "paper".to_owned(),
            tags: vec!["old".to_owned()],
            ..Metadata::default()
        };
        let changes = Map::from_iter([("tags".to_owned(), json!(["consensus"]))]);
        let merged = merge(&current, changes).ok().unwrap();
        assert_eq!(
            merged,
            Metadata {
                tags: vec!["consensus".to_owned()],
                ..current
            }
        );
    }

    #[test]
    fn an_update_refuses_an_unknown_field() {
        let changes = Map::from_iter([("rating".to_owned(), json!(5))]);
        assert!(merge(&Metadata::default(), changes).is_err());
    }
}
