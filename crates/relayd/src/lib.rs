//! The relay daemon. It runs an iroh relay server that admits only the
//! endpoints that the ledger of the local lotusd names, and lists itself in
//! `relays.servers` at start.
//!
//! The relay is an `iroh-relay` server in the relayd process. Its TLS
//! certificate comes from ACME or from PEM files ([`Certificate`]), or the
//! relay serves plain HTTP with no TLS.
//!
//! The access rules are in [`relay_ledger::Admitted`]. relayd keeps the last
//! known good set in memory and judges with it while the ledger cannot be
//! read; before the first read it admits nobody. When the set changes, it
//! disconnects the connections that the new set no longer admits.
//!
//! Next to the relay, on a loopback address by default, relayd serves
//! Prometheus metrics (from the relay server) and `/status`: the connected
//! endpoints, each with the place in the ledger that admits it. Nothing about
//! who is connected goes into the ledger.

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use iroh::RelayUrl;
use iroh_relay::server::{
    self as relay, AcmeConfig, CertConfig, QuicConfig, RelayConfig, ServerConfig, TlsConfig,
};
use lotus_sdk::Client;
use relay_ledger::{Ledger, Server};
use service_ledger::ClientName;
use tokio::{sync::watch, task::JoinSet};
use tokio_util::sync::CancellationToken;

mod access;
pub use access::{Connected, View};
use access::{Connections, Gate};

pub mod cli;
mod status;

/// The time between two attempts to list the relay in the ledger.
const REGISTER_RETRY: Duration = Duration::from_secs(5);

/// Where the certificate of the relay comes from.
#[derive(Debug)]
pub enum Certificate {
    /// From an ACME CA (Let's Encrypt), for `domains`, cached in `cache`.
    Acme {
        domains: Vec<String>,
        contact: String,
        cache: PathBuf,
        production: bool,
    },
    /// From PEM files, which relayd reads again when they change.
    Files { cert: PathBuf, key: PathBuf },
    /// A rustls configuration made by the caller.
    Config(rustls::ServerConfig),
}

/// The reason why relayd did not start.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("loading the certificate")]
    Certificate(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("starting the relay server")]
    Spawn(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("binding a listener")]
    Listen(#[source] std::io::Error),
}

/// A relayd that is not started yet.
#[derive(Debug)]
pub struct Relayd {
    client: Client,
    name: ClientName,
    url: RelayUrl,
    http_bind: SocketAddr,
    http_listener: Option<std::net::TcpListener>,
    tls: Option<(SocketAddr, Certificate)>,
    quic_bind: Option<SocketAddr>,
    metrics_addr: Option<SocketAddr>,
    status_addr: Option<SocketAddr>,
}

impl Relayd {
    /// A relayd that lists itself as `name` at `url` through the daemon at
    /// `client`, and serves plain HTTP on `http_bind`.
    pub fn new(client: Client, name: ClientName, url: RelayUrl, http_bind: SocketAddr) -> Self {
        Self {
            client,
            name,
            url,
            http_bind,
            http_listener: None,
            tls: None,
            quic_bind: None,
            metrics_addr: None,
            status_addr: None,
        }
    }

    /// Serves plain HTTP on `listener`, which is already bound, in place of
    /// the address given to [`Relayd::new`]. Thus the caller knows the port
    /// for the URL before the relay starts.
    pub fn with_http_listener(mut self, listener: std::net::TcpListener) -> Self {
        self.http_listener = Some(listener);
        self
    }

    /// Serves HTTPS on `bind` with `certificate`. The relay then serves
    /// only the captive portal probe on plain HTTP.
    pub fn with_tls(mut self, bind: SocketAddr, certificate: Certificate) -> Self {
        self.tls = Some((bind, certificate));
        self
    }

    /// Runs QUIC address discovery on `bind`. It needs TLS.
    pub fn with_quic(mut self, bind: SocketAddr) -> Self {
        self.quic_bind = Some(bind);
        self
    }

    /// Serves Prometheus metrics on `addr`.
    pub fn with_metrics(mut self, addr: SocketAddr) -> Self {
        self.metrics_addr = Some(addr);
        self
    }

    /// Serves `/status` on `addr`.
    pub fn with_status(mut self, addr: SocketAddr) -> Self {
        self.status_addr = Some(addr);
        self
    }

    /// Starts relayd. Returns the handle that stops it.
    pub async fn spawn(self) -> Result<RelaydHandle, Error> {
        let cancel = CancellationToken::new();
        let (view_tx, view) = watch::channel(View::Unread);
        let connections = Connections::default();
        let gate: Arc<dyn relay::DynAccessControl> = Arc::new(Gate {
            view: view.clone(),
            connections: Arc::clone(&connections),
        });

        let tls = match self.tls {
            None => None,
            Some((bind, certificate)) => {
                Some(TlsConfig::new(bind, certificate_config(certificate).await?))
            }
        };
        let quic = self.quic_bind.map(QuicConfig::new);
        let quic_port = quic.as_ref().map(|quic| quic.bind_addr.port());
        let mut relay_config = match self.http_listener {
            Some(listener) => RelayConfig::from_http_listener(listener).map_err(Error::Listen)?,
            None => RelayConfig::new(self.http_bind),
        };
        relay_config.tls = tls;
        relay_config.access = gate;
        let mut config = ServerConfig::default();
        config.relay = Some(relay_config);
        config.quic = quic;
        config.metrics_addr = self.metrics_addr;
        let server = relay::Server::spawn(config)
            .await
            .map_err(|e| Error::Spawn(Box::new(e)))?;
        let clients = server
            .relay_service()
            .expect("the relay is configured")
            .clients()
            .clone();

        let mut tasks = JoinSet::new();
        tasks.spawn(access::follow_admitted(
            self.client.clone(),
            view_tx,
            cancel.clone(),
        ));
        tasks.spawn(access::revoke(
            view.clone(),
            Arc::clone(&connections),
            clients,
            cancel.clone(),
        ));
        let listed = Server {
            url: self.url.clone(),
            quic_port,
        };
        tasks.spawn(register(
            Ledger::new(self.client),
            self.name.clone(),
            listed,
            cancel.clone(),
        ));
        let status_addr = match self.status_addr {
            None => None,
            Some(addr) => {
                let listener = tokio::net::TcpListener::bind(addr)
                    .await
                    .map_err(Error::Listen)?;
                let bound = listener.local_addr().map_err(Error::Listen)?;
                tasks.spawn(status::serve(
                    listener,
                    status::State {
                        name: self.name,
                        url: self.url,
                        view: view.clone(),
                        connections,
                    },
                    cancel.clone(),
                ));
                Some(bound)
            }
        };

        Ok(RelaydHandle {
            cancel,
            tasks,
            server,
            view,
            status_addr,
        })
    }
}

/// The rustls configuration of `certificate`.
async fn certificate_config(certificate: Certificate) -> Result<CertConfig, Error> {
    let builder = rustls::ServerConfig::builder_with_provider(iroh_relay::tls::default_provider())
        .with_safe_default_protocol_versions()
        .expect("the default provider supports the default protocol versions")
        .with_no_client_auth();
    Ok(match certificate {
        Certificate::Config(server_config) => CertConfig::Manual { server_config },
        Certificate::Files { cert, key } => {
            let resolver = relay::reloading_resolver(
                builder.crypto_provider(),
                cert,
                key,
                relay::DEFAULT_CERT_RELOAD_INTERVAL,
            )
            .await
            .map_err(|e| Error::Certificate(Box::new(e)))?;
            CertConfig::Manual {
                server_config: builder.with_cert_resolver(resolver),
            }
        }
        Certificate::Acme {
            domains,
            contact,
            cache,
            production,
        } => CertConfig::LetsEncrypt {
            acme_config: AcmeConfig::letsencrypt(production)
                .domains(domains)
                .contact(vec![format!("mailto:{contact}")])
                .cache_path(cache),
            server_config_builder: rustls::ServerConfig::builder_with_provider(
                iroh_relay::tls::default_provider(),
            )
            .with_safe_default_protocol_versions()
            .expect("the default provider supports the default protocol versions")
            .with_no_client_auth(),
        },
    })
}

/// Installs the schema of `relays` and lists this relay, then does it again
/// each time it fails, until it is cancelled. It never removes a listing.
async fn register(ledger: Ledger, name: ClientName, server: Server, cancel: CancellationToken) {
    loop {
        let done = async {
            ledger.install_schema().await?;
            ledger.register(&name, &server).await
        };
        match done.await {
            Ok(written) => {
                tracing::info!(relay = %name, url = %server.url, written, "listed in the ledger");
                return;
            }
            Err(error) => {
                let error: &dyn std::error::Error = &error;
                tracing::warn!(error, "listing the relay in the ledger");
            }
        }
        tokio::select! {
            () = cancel.cancelled() => return,
            () = tokio::time::sleep(REGISTER_RETRY) => {}
        }
    }
}

/// A running relayd.
#[derive(Debug)]
pub struct RelaydHandle {
    cancel: CancellationToken,
    tasks: JoinSet<()>,
    server: relay::Server,
    view: watch::Receiver<View>,
    status_addr: Option<SocketAddr>,
}

impl RelaydHandle {
    /// The address of the plain HTTP server.
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.server.http_addr()
    }

    /// The address of the HTTPS server.
    pub fn https_addr(&self) -> Option<SocketAddr> {
        self.server.https_addr()
    }

    /// The address of the status page.
    pub fn status_addr(&self) -> Option<SocketAddr> {
        self.status_addr
    }

    /// Who the relay admits, from the last read of the ledger.
    pub fn view(&self) -> watch::Receiver<View> {
        self.view.clone()
    }

    /// Stops relayd and waits for its tasks.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        while let Some(res) = self.tasks.join_next().await {
            if let Err(e) = res
                && e.is_panic()
            {
                tracing::error!(error = %e, "relayd task panicked");
            }
        }
        if let Err(error) = self.server.shutdown().await {
            tracing::warn!(%error, "stopping the relay server");
        }
    }
}
