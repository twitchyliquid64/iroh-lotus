//! An agent organizes a library through the MCP endpoint.

mod common;

use common::{Library, PDF};
use library_client::{Client, Deposit, Error, Metadata, Upload};
use serde_json::{Value, json};

async fn call(client: &Client, name: &str, arguments: Value) -> Result<Value, String> {
    let response = client
        .mcp(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }))
        .await
        .unwrap();
    let text = response["result"]["content"][0]["text"].as_str().unwrap();
    if response["result"]["isError"] == true {
        Err(text.to_owned())
    } else {
        Ok(serde_json::from_str(text).unwrap())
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
