//! The catalog tools for agents: MCP over HTTP at `/mcp`, with the `rmcp` SDK.
//!
//! The server keeps no session, and answers each request with one JSON
//! response. A tool that writes needs a writer token, as the API does.
//! `lotuslib mcp` forwards to this endpoint and adds the tools that need the
//! files of the agent's machine, so each tool has one definition.

use std::sync::Arc;

use axum::http::request::Parts;
use library_client::{Digest, METADATA_LIMIT, Merge, Metadata, Search};
use rmcp::{
    ServerHandler,
    handler::server::{tool::Extension, wrapper::Parameters},
    model::{ContentBlock, Implementation, IntoContents, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
    },
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, from_value, json, to_value};
use tokio_util::sync::CancellationToken;

use crate::{
    State,
    catalog::{self, Term, validate_metadata},
    http::{
        Failure, detach_document, find, invalid, list_sources, merge_records, record,
        restore_deleted, show_record, writer,
    },
};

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

pub fn service(
    state: Arc<State>,
    cancel: CancellationToken,
) -> StreamableHttpService<Tools, NeverSessionManager> {
    StreamableHttpService::new(
        move || Ok(Tools(Arc::clone(&state))),
        Arc::default(),
        // The `policy` middleware of the HTTP server checks Host and Origin.
        StreamableHttpServerConfig::default()
            .disable_allowed_hosts()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_max_request_body_bytes(2 * METADATA_LIMIT)
            .with_cancellation_token(cancel),
    )
}

pub struct Tools(Arc<State>);

/// The text of a tool result, or a failure that the agent can read.
type Reply = Result<String, Failure>;

impl IntoContents for Failure {
    fn into_contents(self) -> Vec<ContentBlock> {
        vec![ContentBlock::text(self.message)]
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ById {
    id: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ByIdentifier {
    identifier: String,
    #[serde(default)]
    offset: u32,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ByDigest {
    digest: Digest,
    #[serde(default)]
    offset: u32,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Sources {
    digest: Digest,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Detach {
    id: String,
    digest: Digest,
    version: u64,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ByVersion {
    id: String,
    version: u64,
}

#[derive(Deserialize, JsonSchema)]
struct MergeFrom {
    id: String,
    #[serde(flatten)]
    merge: Merge,
}

#[derive(Default, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Page {
    offset: u32,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ByDeletion {
    deletion: u32,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Update {
    id: String,
    version: u64,
    #[schemars(with = "Metadata")]
    metadata: Map<String, Value>,
}

#[tool_handler]
impl ServerHandler for Tools {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("lotus-library", version::VERSION))
            .with_instructions(INSTRUCTIONS)
    }
}

#[tool_router]
impl Tools {
    /// Search publication metadata, best match first. A word matches as a prefix. Quote a phrase for an exact match. Without q, list every record by title. Use next_offset as offset for the next page.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn search(&self, Parameters(query): Parameters<Search>) -> Reply {
        output(find(&self.0, query)?)
    }

    /// Find records by a publication identifier, such as an ISBN or a DOI.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn find_by_identifier(
        &self,
        Parameters(ByIdentifier { identifier, offset }): Parameters<ByIdentifier>,
    ) -> Reply {
        output(find(
            &self.0,
            Search {
                identifier: Some(identifier),
                offset,
                ..Search::default()
            },
        )?)
    }

    /// Find records that describe this exact file digest.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn check_document(
        &self,
        Parameters(ByDigest { digest, offset }): Parameters<ByDigest>,
    ) -> Reply {
        output(find(
            &self.0,
            Search {
                digest: Some(digest),
                offset,
                ..Search::default()
            },
        )?)
    }

    /// Read a record by its qualified ID.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn get_publication(&self, Parameters(ById { id }): Parameters<ById>) -> Reply {
        output(show_record(&self.0, &id)?)
    }

    /// List the libraries that hold a file.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn list_sources(&self, Parameters(Sources { digest }): Parameters<Sources>) -> Reply {
        output(list_sources(&self.0, digest)?)
    }

    /// List the kinds, tags, authors and publishers in use, with the number of records of each. Use it to find variants of one name and to reuse the terms that exist.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn list_terms(&self) -> Reply {
        let active = self.0.active();
        let terms = |term| {
            self.0.catalog.terms(term, &active).map(|terms| {
                terms
                    .into_iter()
                    .map(|(name, count)| json!({ "name": name, "records": count }))
                    .collect::<Value>()
            })
        };
        output(json!({
            "kinds": terms(Term::Kind)?,
            "tags": terms(Term::Tag)?,
            "authors": terms(Term::Author)?,
            "publishers": terms(Term::Publisher)?,
        }))
    }

    /// Change fields of a local record. Fields that you omit keep their values. A list replaces the whole list. Supply the version that you read.
    #[tool(annotations(read_only_hint = false, open_world_hint = false))]
    async fn update_metadata(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(Update {
            id,
            version,
            metadata,
        }): Parameters<Update>,
    ) -> Reply {
        let state = &self.0;
        writer(state, &parts.headers).await?;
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

    /// Soft-delete one file of a local record that has more than one file.
    #[tool(annotations(read_only_hint = false, open_world_hint = false))]
    async fn detach_document(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(Detach {
            id,
            digest,
            version,
        }): Parameters<Detach>,
    ) -> Reply {
        writer(&self.0, &parts.headers).await?;
        output(detach_document(&self.0, &id, digest, version)?)
    }

    /// Soft-delete a local record and its files.
    #[tool(annotations(read_only_hint = false, open_world_hint = false))]
    async fn delete_publication(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(ByVersion { id, version }): Parameters<ByVersion>,
    ) -> Reply {
        writer(&self.0, &parts.headers).await?;
        output(self.0.catalog.delete(&id, version)?)
    }

    /// Move the files of one local record (id) to another (into), and soft-delete the first record. The metadata of `into` stays, so copy anything of value with update_metadata.
    #[tool(annotations(read_only_hint = false, open_world_hint = false))]
    async fn merge_publications(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(MergeFrom { id, merge }): Parameters<MergeFrom>,
    ) -> Reply {
        writer(&self.0, &parts.headers).await?;
        output(merge_records(&self.0, &id, &merge)?)
    }

    /// List soft-deleted records and files, latest first, at most 100. Needs a writer token.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn list_deleted(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(Page { offset }): Parameters<Page>,
    ) -> Reply {
        writer(&self.0, &parts.headers).await?;
        output(self.0.catalog.deleted(offset)?)
    }

    /// Restore a soft-deleted record or file by the `deletion` number from list_deleted.
    #[tool(annotations(read_only_hint = false, open_world_hint = false))]
    async fn restore_deleted(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(ByDeletion { deletion }): Parameters<ByDeletion>,
    ) -> Reply {
        writer(&self.0, &parts.headers).await?;
        output(restore_deleted(&self.0, deletion)?)
    }
}

fn output(value: impl Serialize) -> Reply {
    Ok(serde_json::to_string(&value).map_err(catalog::Error::from)?)
}

/// Merge replaces the given fields and keeps the others.
fn merge(current: &Metadata, changes: Map<String, Value>) -> Result<Metadata, Failure> {
    let Value::Object(mut fields) = to_value(current).map_err(catalog::Error::from)? else {
        unreachable!("metadata is a JSON object")
    };
    fields.extend(changes);
    from_value(Value::Object(fields)).map_err(|error| invalid(error.to_string()))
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

    #[test]
    fn the_update_schema_promises_no_default_values() {
        let schema = schemars::schema_for!(Update).to_value().to_string();
        assert!(schema.contains("same_edition_as"));
        assert!(!schema.contains("\"default\""), "{schema}");
    }
}
