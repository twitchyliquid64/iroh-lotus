//! A client's relay tokens for the relays of the server it dials.
//!
//! iroh reaches a relay that only the address of a remote names, but it
//! presents a token only from its own relay map, and only when it opens the
//! connection to that relay. Thus a client puts each relay of the server in
//! its map, with a token, before it dials.
//!
//! The `Session` of `filer-client` and the client of `git-proto` do this
//! before each dial. Thus a client reaches a server behind a relayd with
//! any `--relay` setting.

use std::{sync::Arc, time::SystemTime};

use iroh::{Endpoint, EndpointAddr, RelayConfig};
use lotus_auth::DeviceKey;

use crate::token;

/// Makes `endpoint` present a fresh relay token from `device` at each relay
/// that `addr` names. A relay that admits by the ledger then lets the
/// endpoint reach the server there, whatever relays the endpoint was bound
/// with. Call it before each dial.
///
/// A relay that the endpoint already has keeps its QUIC configuration.
pub async fn vouch(endpoint: &Endpoint, device: &DeviceKey, addr: &EndpointAddr) {
    let now = SystemTime::now();
    for url in addr.relay_urls() {
        let token = match token(device, endpoint.id(), now) {
            Ok(token) => token,
            Err(error) => {
                tracing::warn!(%error, relay = %url, "signing a relay token");
                continue;
            }
        };
        let config = |quic| RelayConfig::new(url.clone(), quic).with_auth_token(token.clone());
        tracing::debug!(relay = %url, "presenting a relay token");
        // iroh offers no read of the map, only the config that an insert replaces.
        let replaced = endpoint
            .insert_relay(url.clone(), Arc::new(config(None)))
            .await;
        if let Some(quic) = replaced.and_then(|held| held.quic.clone()) {
            endpoint
                .insert_relay(url.clone(), Arc::new(config(Some(quic))))
                .await;
        }
    }
}
