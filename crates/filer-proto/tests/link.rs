//! Tests the streams of a link over real endpoints, in each framing.

use std::time::Duration;

use filer_proto::{
    Framing,
    link::{Inbound, Link, Outbound},
};
use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey, endpoint::presets,
    test_utils::test_transport::TestNetwork,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

const GRACE: Duration = Duration::from_secs(20);

async fn endpoint(network: &TestNetwork, seed: u8) -> Endpoint {
    let secret = SecretKey::from_bytes(&[seed; 32]);
    Endpoint::builder(presets::Minimal)
        .preset(network.create_transport(secret.public()).unwrap())
        .secret_key(secret)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .alpns(Framing::alpns())
        .bind()
        .await
        .unwrap()
}

/// The objects that keep a connection open: both endpoints and the links at both ends.
type Held = ([Endpoint; 2], [Link; 2]);

/// A stream opened in `framing`, as each end holds it.
async fn stream(framing: Framing) -> (Outbound, Inbound, Held) {
    let network = TestNetwork::new();
    let (near, far) = (endpoint(&network, 1).await, endpoint(&network, 2).await);
    let accepting = {
        let far = far.clone();
        tokio::spawn(async move {
            let conn = far.accept().await.unwrap().await.unwrap();
            let link = Link::new(conn).unwrap();
            let (_, inbound) = link.accept().await.unwrap();
            (link, inbound)
        })
    };
    let conn = near
        .connect(EndpointAddr::new(far.id()), framing.alpn())
        .await
        .unwrap();
    let link = Link::new(conn).unwrap();
    assert_eq!(link.framing(), framing);
    let (mut outbound, _) = link.open().await.unwrap();
    // The other side gets a stream only after data is sent on it.
    outbound.write_all(b"opened ").await.unwrap();
    outbound.flush().await.unwrap();
    let (accepted, inbound) = timeout(GRACE, accepting).await.unwrap().unwrap();
    (outbound, inbound, ([near, far], [link, accepted]))
}

#[tokio::test]
async fn a_finished_stream_delivers_what_was_written_unflushed() {
    for framing in Framing::ALL {
        let (mut outbound, mut inbound, _held) = stream(framing).await;

        outbound.write_all(b"and closed").await.unwrap();
        outbound.finish().await.unwrap();

        let mut got = Vec::new();
        timeout(GRACE, inbound.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"opened and closed", "{framing}");
    }
}

#[tokio::test]
async fn a_stream_dropped_unfinished_reads_as_broken_not_ended() {
    for framing in Framing::ALL {
        let (mut outbound, mut inbound, _held) = stream(framing).await;

        outbound.write_all(b"and dropped").await.unwrap();
        drop(outbound);

        let mut got = Vec::new();
        let read = timeout(GRACE, inbound.read_to_end(&mut got)).await.unwrap();
        assert!(read.is_err(), "{framing}: read {got:?} as a whole stream");
    }
}
