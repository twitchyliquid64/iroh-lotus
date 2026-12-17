//! `/status`: the relay, the state of its view of the ledger, and each
//! connected endpoint with the place in the ledger that admits it.

use axum::{Json, Router, extract::State as Extract, routing::get};
use iroh::RelayUrl;
use relay_ledger::Admission;
use serde::Serialize;
use service_ledger::ClientName;
use tokio::{net::TcpListener, sync::watch};
use tokio_util::sync::CancellationToken;

use crate::{
    View,
    access::{Connections, listing},
};

#[derive(Debug, Clone)]
pub(crate) struct State {
    pub(crate) name: ClientName,
    pub(crate) url: RelayUrl,
    pub(crate) view: watch::Receiver<View>,
    pub(crate) connections: Connections,
}

/// The status of the relay, as `/status` gives it.
#[derive(Debug, Serialize)]
pub struct Status {
    pub name: String,
    pub url: String,
    /// `fresh`, `stale` or `unread`.
    pub ledger: &'static str,
    pub admitted_servers: usize,
    pub admitted_devices: usize,
    pub clients: Vec<Client>,
}

/// A connected endpoint.
#[derive(Debug, Serialize)]
pub struct Client {
    pub endpoint: String,
    /// The device that the endpoint speaks for, if it is not a server.
    pub device: Option<String>,
    /// The place in the ledger that admits it.
    pub admitted_by: Option<String>,
}

async fn status(Extract(state): Extract<State>) -> Json<Status> {
    let view = state.view.borrow().clone();
    let (admitted_servers, admitted_devices) =
        view.get().map_or((0, 0), |admitted| admitted.counts());
    let clients = listing(&view, &state.connections)
        .into_iter()
        .map(|(connected, admitted_by)| Client {
            endpoint: connected.endpoint.to_z32(),
            device: match connected.admission {
                Admission::Server => None,
                Admission::Device(device) => Some(device.to_string()),
            },
            admitted_by,
        })
        .collect();
    Json(Status {
        name: state.name.to_string(),
        url: state.url.to_string(),
        ledger: match &view {
            View::Unread => "unread",
            View::Fresh(_) => "fresh",
            View::Stale(_) => "stale",
        },
        admitted_servers,
        admitted_devices,
        clients,
    })
}

pub(crate) async fn serve(listener: TcpListener, state: State, cancel: CancellationToken) {
    let app = Router::new()
        .route("/status", get(status))
        .with_state(state);
    if let Err(error) = axum::serve(listener, app)
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await
    {
        tracing::warn!(%error, "serving the status page");
    }
}
