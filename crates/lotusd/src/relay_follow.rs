//! The relays of `--relay ledger`: keeps the relay map of the endpoint the
//! same as `relays.servers` in the ledger.
//!
//! The relays admit this node by its endpoint id, which `cluster-nodes`
//! lists, so it presents no token. The mainloop never awaits this task: it
//! aborts it on shutdown. Thus the task may await the mainloop.

use std::{collections::BTreeMap, sync::Arc};

use iroh::{Endpoint, RelayUrl};
use lotusd_rpc as rpc;
use relay_ledger::{Server, servers};
use tokio::task::JoinHandle;

use crate::{ChangeFilter, Core, SubscriptionHandle, server::WeakServerHandle};

/// Starts the task. The subscription is registered on `core` here, so no
/// change is missed between the start and the first read.
pub(crate) fn spawn(endpoint: Endpoint, server: WeakServerHandle, core: &Core) -> JoinHandle<()> {
    let changes = core.subscribe(ChangeFilter::namespace(relay_ledger::namespace()));
    tokio::spawn(run(endpoint, server, changes))
}

async fn run(endpoint: Endpoint, server: WeakServerHandle, mut changes: SubscriptionHandle) {
    let mut held: BTreeMap<RelayUrl, Server> = BTreeMap::new();
    loop {
        let Some(handle) = server.upgrade() else {
            return;
        };
        let read = handle
            .read(rpc::Read {
                key: relay_ledger::namespace(),
                path: None,
            })
            .await;
        drop(handle);
        match read {
            Ok(at) => apply(&endpoint, &mut held, servers(at.value.as_ref())).await,
            // Keep the relays the endpoint has until the ledger reads.
            Err(error) => tracing::warn!(?error, "reading the relays from the ledger"),
        }
        if changes.next().await.is_none() {
            return;
        }
    }
}

/// Makes the relays of `endpoint` those of `wanted`.
async fn apply(
    endpoint: &Endpoint,
    held: &mut BTreeMap<RelayUrl, Server>,
    wanted: BTreeMap<String, Server>,
) {
    let wanted: BTreeMap<RelayUrl, Server> = wanted
        .into_values()
        .map(|server| (server.url.clone(), server))
        .collect();
    let gone: Vec<RelayUrl> = held
        .keys()
        .filter(|url| !wanted.contains_key(*url))
        .cloned()
        .collect();
    for url in gone {
        tracing::info!(relay = %url, "dropping a relay the ledger no longer lists");
        endpoint.remove_relay(&url).await;
        held.remove(&url);
    }
    for (url, server) in wanted {
        if held.get(&url) == Some(&server) {
            continue;
        }
        tracing::info!(relay = %url, "using a relay the ledger lists");
        endpoint
            .insert_relay(url.clone(), Arc::new(server.config()))
            .await;
        held.insert(url, server);
    }
}
