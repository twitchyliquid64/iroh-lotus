//! An agent organizes a library through the MCP endpoint.

mod common;

use common::{Library, PDF};
use library_client::{Client, Deposit, Error, McpEndpoint, Metadata, Upload};
use rmcp::{
    ServiceExt,
    model::CallToolRequestParams,
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use serde_json::{Value, json};

/// Call uses the MCP client of the SDK, as an agent does.
async fn call(client: &Client, name: &'static str, arguments: Value) -> Result<Value, String> {
    let McpEndpoint { http, url, token } = client.mcp();
    let config = StreamableHttpClientTransportConfig::with_uri(url.as_str());
    let config = match token {
        Some(token) => config.auth_header(token),
        None => config,
    };
    let agent = ().serve(StreamableHttpClientTransport::with_client(http, config)).await.unwrap();
    let request =
        CallToolRequestParams::new(name).with_arguments(arguments.as_object().unwrap().clone());
    let result = agent.call_tool(request).await.unwrap();
    let text = result.content[0].as_text().unwrap().text.clone();
    if result.is_error == Some(true) {
        Err(text)
    } else {
        Ok(serde_json::from_str(&text).unwrap())
    }
}

async fn deposit(client: &Client, request_id: &str, metadata: Metadata) -> Result<String, Error> {
    deposit_file(client, request_id, metadata, PDF).await
}

async fn deposit_file(
    client: &Client,
    request_id: &str,
    metadata: Metadata,
    bytes: &[u8],
) -> Result<String, Error> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("file.pdf");
    tokio::fs::write(&path, bytes).await.unwrap();
    let upload = Upload {
        request_id: request_id.to_owned(),
        expected_digest: None,
        action: Deposit::Create {
            metadata: Box::new(metadata),
        },
    };
    let file = tokio::fs::File::open(&path).await.unwrap();
    Ok(client.upload(&upload, &path, file).await?.id)
}

fn paper(title: &str) -> Metadata {
    Metadata {
        title: title.to_owned(),
        kind: "paper".to_owned(),
        authors: vec!["Leslie Lamport".to_owned()],
        ..Metadata::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_updates_one_field_with_a_writer_token() {
    let dir = tempfile::tempdir().unwrap();
    let library = Library::start(dir.path(), &dir.path().join("none.sock"), "alice").await;
    let (writer, _) = library.writer().await;
    let id = deposit(&writer, "one", paper("Paxos Made Simple"))
        .await
        .unwrap();

    let change = json!({ "id": id, "version": 1, "metadata": { "tags": ["consensus"] } });
    let refused = call(&library.http, "update_metadata", change.clone()).await;
    assert!(refused.unwrap_err().contains("token"));

    let updated = call(&writer, "update_metadata", change).await.unwrap();
    let metadata = &updated["publication"]["metadata"];
    assert_eq!(metadata["title"], "Paxos Made Simple");
    assert_eq!(metadata["tags"], json!(["consensus"]));

    let terms = call(&library.http, "list_terms", json!({})).await.unwrap();
    assert_eq!(
        terms["tags"],
        json!([{ "name": "consensus", "records": 1 }])
    );
    assert_eq!(terms["authors"][0]["name"], "Leslie Lamport");
    assert_eq!(terms["publishers"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_deletes_and_restores_a_record_with_its_file() {
    let dir = tempfile::tempdir().unwrap();
    let library = Library::start(dir.path(), &dir.path().join("none.sock"), "alice").await;
    let (writer, _) = library.writer().await;
    let id = deposit(&writer, "one", paper("Paxos")).await.unwrap();
    let duplicate = deposit(&writer, "two", paper("Paxos again")).await;
    let duplicate = duplicate.unwrap_err();
    assert!(matches!(duplicate, Error::Server { status: 409, .. }));
    assert!(duplicate.to_string().contains(&id));

    let removal = json!({ "id": id, "version": 1 });
    let refused = call(&library.http, "delete_publication", removal.clone()).await;
    assert!(refused.unwrap_err().contains("token"));
    let deleted = call(&writer, "delete_publication", removal).await.unwrap();
    let digest = library_client::Digest::of(PDF);
    let mut copy = Vec::new();
    assert!(library.http.show(&id).await.is_err());
    assert!(library.http.get(digest, &mut copy).await.is_err());

    let listed = call(&writer, "list_deleted", json!({})).await.unwrap();
    assert_eq!(listed[0]["qualified_id"], id);
    let restore = json!({ "deletion": deleted["deletion"] });
    call(&writer, "restore_deleted", restore).await.unwrap();
    library.http.get(digest, &mut copy).await.unwrap();
    assert_eq!(copy, PDF);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_merges_two_records_of_one_edition() {
    let dir = tempfile::tempdir().unwrap();
    let library = Library::start(dir.path(), &dir.path().join("none.sock"), "alice").await;
    let (writer, _) = library.writer().await;
    let into = deposit(&writer, "one", paper("Paxos")).await.unwrap();
    let other = b"%PDF-1.7\nA different scan.\n%%EOF\n";
    let from = deposit_file(&writer, "two", paper("paxos (scan)"), other)
        .await
        .unwrap();
    let merge = json!({ "id": from, "version": 1, "into": into, "into_version": 1 });
    let merged = call(&writer, "merge_publications", merge).await.unwrap();
    assert_eq!(
        merged["publication"]["documents"].as_array().unwrap().len(),
        2
    );
    let records = library
        .http
        .search(&Default::default())
        .await
        .unwrap()
        .records;
    assert_eq!(records.len(), 1);
}
