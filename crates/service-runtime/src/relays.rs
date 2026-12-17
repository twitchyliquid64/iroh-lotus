//! The relays of an endpoint bound with [`Relay::Ledger`](crate::Relay):
//! those that `relays.servers` lists in the ledger of the local lotusd.
//!
//! A client endpoint presents a relay token: a delegation from its device,
//! which the relay checks against the allowed clients in the ledger. A
//! server endpoint needs none, because the relay admits it by its id.

use std::{collections::BTreeMap, sync::Arc, time::SystemTime};

use iroh::{Endpoint, RelayConfig, RelayUrl};
use lotus_auth::DeviceKey;
use lotus_sdk::{Client, Value};
use relay_ledger::{Server, TOKEN_REFRESH, servers};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::{Snapshot, view::follow};

/// The relays that this module put on an endpoint, by URL.
#[derive(Debug, Default)]
struct Held(BTreeMap<RelayUrl, Arc<RelayConfig>>);

impl Held {
    /// Makes the relays of `endpoint` those of `servers`, with a fresh token
    /// from `device` if `refresh` or if a relay is new or changed.
    async fn apply<'a>(
        &mut self,
        endpoint: &Endpoint,
        servers: impl IntoIterator<Item = &'a Server>,
        device: Option<&DeviceKey>,
        refresh: bool,
    ) {
        let token = device.and_then(|device| {
            relay_ledger::token(device, endpoint.id(), SystemTime::now())
                .inspect_err(|error| tracing::warn!(%error, "signing a relay token"))
                .ok()
        });
        let wanted: BTreeMap<RelayUrl, RelayConfig> = servers
            .into_iter()
            .map(|server| (server.url.clone(), server.config()))
            .collect();
        let gone: Vec<RelayUrl> = self
            .0
            .keys()
            .filter(|url| !wanted.contains_key(*url))
            .cloned()
            .collect();
        for url in gone {
            tracing::info!(relay = %url, "dropping a relay the ledger no longer lists");
            endpoint.remove_relay(&url).await;
            self.0.remove(&url);
        }
        for (url, config) in wanted {
            let unchanged = self
                .0
                .get(&url)
                .is_some_and(|held| held.url == config.url && held.quic == config.quic);
            if unchanged && !refresh {
                continue;
            }
            let config = Arc::new(match &token {
                Some(token) => config.with_auth_token(token.clone()),
                None => config,
            });
            if !unchanged {
                tracing::info!(relay = %url, "using a relay the ledger lists");
            }
            endpoint
                .insert_relay(url.clone(), Arc::clone(&config))
                .await;
            self.0.insert(url, config);
        }
    }
}

/// Reads `relays.servers` once and puts those relays on `endpoint`, for a
/// process that runs too briefly to follow the ledger. A client passes its
/// `device`; a server passes `None`.
pub async fn load(
    client: &Client,
    endpoint: &Endpoint,
    device: Option<&DeviceKey>,
) -> Result<(), lotus_sdk::Error> {
    let relays = client.read(relay_ledger::namespace(), None).await?.value;
    Held::default()
        .apply(endpoint, servers(relays.as_ref()).values(), device, true)
        .await;
    Ok(())
}

/// Keeps the relays of `endpoint` the same as `relays.servers`, until it is
/// cancelled, and signs a new token before the last one runs out. While the
/// ledger cannot be read, the endpoint keeps the relays it has.
pub async fn follow_relays(
    client: Client,
    endpoint: Endpoint,
    device: Option<DeviceKey>,
    cancel: CancellationToken,
) {
    let (tx, mut view) = watch::channel(Snapshot::Unread);
    let following = tokio::spawn(follow(
        client,
        relay_ledger::namespace(),
        |relays: Option<&Value>| servers(relays),
        tx,
        cancel.clone(),
    ));
    let mut held = Held::default();
    let mut refresh = tokio::time::interval(TOKEN_REFRESH);
    refresh.reset();
    loop {
        let refreshing = tokio::select! {
            () = cancel.cancelled() => break,
            changed = view.changed() => match changed {
                Ok(()) => false,
                Err(_) => break,
            },
            _ = refresh.tick() => true,
        };
        let snapshot = view.borrow_and_update().clone();
        if let Some(servers) = snapshot.get() {
            held.apply(&endpoint, servers.values(), device.as_ref(), refreshing)
                .await;
        }
    }
    if let Err(e) = following.await
        && e.is_panic()
    {
        std::panic::resume_unwind(e.into_panic());
    }
}

/// With [`Relay::Ledger`](crate::Relay::Ledger), puts the relays of the
/// ledger on `endpoint` and keeps them current on a task until `cancel`.
/// The relays are on the endpoint when this returns, unless the ledger
/// could not be read; then the task adds them once it can. With any other
/// setting, it does nothing.
pub async fn start(
    relay: &crate::Relay,
    client: &Client,
    endpoint: &Endpoint,
    device: Option<DeviceKey>,
    cancel: &CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    if !matches!(relay, crate::Relay::Ledger) {
        return None;
    }
    if let Err(error) = load(client, endpoint, device.as_ref()).await {
        tracing::warn!(%error, "reading the relays from the ledger");
    }
    Some(tokio::spawn(follow_relays(
        client.clone(),
        endpoint.clone(),
        device,
        cancel.clone(),
    )))
}
