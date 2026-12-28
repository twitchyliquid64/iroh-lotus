//! A reader can start from a cached catalog while its origin is offline.

mod common;

use std::{path::PathBuf, time::Duration};

use common::{Library, PDF, wait_for};
use iroh::{Endpoint, EndpointAddr, RelayMode, endpoint::presets};
use library_client::{Deposit, Digest, Edit, Identifier, Metadata, Search, Upload};
use lotus_sdk::{NamespaceKey, Value};
use lotusd::{Core, IfInitialized, Server};
use tempfile::TempDir;
use tokio::time::timeout;

async fn ledger(dir: &TempDir) -> (PathBuf, lotusd::ServerHandle, tokio::task::JoinHandle<()>) {
    let core = Core::create_in_state_dir(dir.path().join("ledger"), IfInitialized::Fail)
        .await
        .unwrap();
    let socket = dir.path().join("s.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (handle, task) = Server::new(core, listener).unwrap().run().await;
    (socket, handle, task)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_library_uses_an_offline_origins_snapshot_and_document_from_a_replica() {
    let dir = tempfile::tempdir().unwrap();
    let (socket, handle, task) = ledger(&dir).await;
    let mut alice = Library::start(dir.path(), &socket, "alice").await;
    let bob = Library::start(dir.path(), &socket, "bob").await;
    let (writer, token) = alice.writer().await;
    let path = dir.path().join("standard.pdf");
    tokio::fs::write(&path, PDF).await.unwrap();
    let digest = Digest::of(PDF);
    let upload = Upload {
        request_id: "sample-standard".to_owned(),
        expected_digest: Some(digest),
        action: Deposit::Create {
            metadata: Box::new(Metadata {
                title: "Paper handling".to_owned(),
                kind: "standard".to_owned(),
                identifiers: vec![Identifier {
                    scheme: "ISO".to_owned(),
                    value: "9001:2015".to_owned(),
                }],
                description: "Defines a reference transport protocol.".to_owned(),
                ..Metadata::default()
            }),
        },
    };
    let send = || async {
        writer
            .upload(&upload, &path, tokio::fs::File::open(&path).await.unwrap())
            .await
            .unwrap()
    };
    let receipt = send().await;
    let retry = send().await;
    assert_eq!(receipt.id, retry.id);
    assert_eq!(receipt.digest, digest);
    assert_eq!(
        alice
            .http
            .search(&Search::default())
            .await
            .unwrap()
            .records
            .len(),
        1
    );

    let http = reqwest::Client::new();
    let rejected = http
        .patch(format!(
            "{}/v1/publications/{}",
            alice.url,
            receipt.id.replace('/', "%2F")
        ))
        .header("Origin", "https://a-different-origin.example")
        .bearer_auth(token)
        .json(&Edit {
            version: 1,
            metadata: Metadata::default(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 403);

    wait_for("Bob's catalog and inventory", || async {
        let records = bob
            .http
            .search(&Search {
                q: Some("ISO 9001 \"reference transport\"".to_owned()),
                ..Search::default()
            })
            .await
            .ok()?;
        let sources = bob.http.sources(digest).await.ok()?;
        (records.records.len() == 1 && sources.known.len() == 1 && !sources.available_locally)
            .then_some(())
    })
    .await;
    let document = format!("{}/v1/documents/{digest}", bob.url);
    assert!(
        http.head(&document)
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    assert!(!bob.http.sources(digest).await.unwrap().available_locally);
    let imported = bob.http.show(&receipt.id).await.unwrap();
    assert!(!imported.local);
    let (bob_writer, _) = bob.writer().await;
    let rejected = bob_writer
        .edit(
            &receipt.id,
            &Edit {
                version: 1,
                metadata: imported.publication.metadata,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        rejected,
        library_client::Error::Server { status: 403, .. }
    ));

    let first = http.get(&document).header("Range", "bytes=0-7").send();
    let second = http.get(&document).header("Range", "bytes=9-16").send();
    let (first, second) = tokio::try_join!(first, second).unwrap();
    assert_eq!(first.status(), 206);
    assert_eq!(second.status(), 206);
    assert_eq!(first.bytes().await.unwrap().as_ref(), &PDF[..8]);
    assert_eq!(second.bytes().await.unwrap().as_ref(), &PDF[9..17]);
    assert!(bob.http.sources(digest).await.unwrap().available_locally);
    let fetches = async |library: &Library| {
        let page = http.get(format!("{}/fetches", library.url)).send().await;
        page.unwrap().text().await.unwrap()
    };
    // The two parts are one row, or two when the later part arrives first.
    wait_for("Bob's fetch log", || async {
        let page = fetches(&bob).await;
        ["16 B of 60 B", "8 B of 60 B"]
            .iter()
            .any(|sent| page.contains(sent))
            .then_some(())
    })
    .await;
    wait_for("Alice's fetch log", || async {
        let page = fetches(&alice).await;
        (page.contains(">bob</td>") && page.contains(">60 B</td>") && page.contains("1 in total"))
            .then_some(())
    })
    .await;
    wait_for("Bob's published inventory", || async {
        (alice.http.sources(digest).await.ok()?.known.len() == 2).then_some(())
    })
    .await;

    let client = lotus_sdk::Client::new(&socket);
    let namespace = NamespaceKey::try_new("libraries").unwrap();
    let read = client.read(namespace.clone(), None).await.unwrap();
    let Value::Map(libraries) = read.value.unwrap() else {
        panic!("missing libraries")
    };
    let Value::Map(fields) = &libraries["bob"] else {
        panic!("missing Bob")
    };
    let bob_addr = EndpointAddr::try_from(&fields["endpoint"]).unwrap();
    let stranger = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .unwrap();
    let attempt = timeout(Duration::from_secs(5), async {
        if let Ok(conn) = stranger.connect(bob_addr, iroh_blobs::ALPN).await {
            assert!(
                iroh_blobs::get::request::get_blob(
                    conn,
                    iroh_blobs::Hash::from_bytes(*digest.as_bytes())
                )
                .await
                .is_err()
            );
        }
    })
    .await;
    assert!(attempt.is_ok());
    stranger.close().await;

    alice.child.kill().await.unwrap();
    let carol = Library::start(dir.path(), &socket, "carol").await;
    wait_for("Carol's offline-origin catalog and inventory", || async {
        let sources = carol.http.sources(digest).await.ok()?;
        (sources.known.len() == 2 && sources.online.len() == 1).then_some(())
    })
    .await;
    let empty = carol
        .http
        .search(&Search {
            q: Some("zebrafish-only".to_owned()),
            ..Search::default()
        })
        .await
        .unwrap();
    assert!(empty.records.is_empty());
    let mut copy = Vec::new();
    carol.http.get(digest, &mut copy).await.unwrap();
    assert_eq!(copy, PDF);
    wait_for("the third known source", || async {
        let sources = bob.http.sources(digest).await.ok()?;
        (sources.known.len() == 3 && sources.online.len() == 2).then_some(())
    })
    .await;

    let path = "bob".parse::<wire::SubkeyPath>().unwrap();
    client.delete(namespace, path).await.unwrap();
    wait_for("Bob's removal to exclude his source", || async {
        let sources = carol.http.sources(digest).await.ok()?;
        (sources.known.len() == 2 && sources.online.len() == 1).then_some(())
    })
    .await;
    drop((bob, carol, handle));
    task.await.unwrap();
}
