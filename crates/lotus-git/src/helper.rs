//! `git-remote-lotus`: the remote helper that git runs for a `lotus://` or
//! `lotus::` remote.
//!
//! The helper offers only `connect`. On `connect git-upload-pack` (or any
//! other service), it opens one stream to gitd and pipes standard input and
//! output through it, as an ssh channel would. It forwards `GIT_PROTOCOL`,
//! but git sets none for a `connect` helper (v2 needs `stateless-connect`),
//! so git speaks protocol v0 through it. The exit code of the helper is
//! that of git on the server ([`HelperError::exit_code`]).
//!
//! A remote names its repository in one of two ways:
//!  - `lotus://org/tool` or `lotus::org/tool`: by name. The helper finds
//!    gitd in the ledger of the local lotusd. While lotusd is down, it
//!    uses the last address it found there, which it keeps in a cache.
//!  - `lotus::lotusgit1…`: by ticket. No lotusd is needed.

use core::{fmt, str::FromStr};

use git_proto::{
    GitProtocol, GitService, RepoName, Repos, Ticket,
    client::{self, Opened},
};
use iroh::{Endpoint, EndpointAddr, endpoint::presets, tls::CaTlsConfig};
use service_ledger::{Cached, Ledger, Locate, LocateError, Located, TicketError};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::home::{Home, HomeError};

/// A repository, as a remote URL names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// By name: gitd is found in the ledger of the local lotusd.
    Named(RepoName),
    /// By ticket: gitd is at the address in the ticket.
    Ticket(Ticket),
}

impl Target {
    /// The name of the repository.
    pub fn name(&self) -> &RepoName {
        match self {
            Target::Named(name) => name,
            Target::Ticket(ticket) => &ticket.name,
        }
    }
}

/// The reason why a URL names no repository.
#[derive(Debug, thiserror::Error)]
pub enum TargetError {
    #[error(transparent)]
    Ticket(#[from] TicketError),
    #[error("`{0}` names no repository: segments of lowercase letters, digits, `-`, `_` and `.`")]
    Name(String),
}

/// Reads the URL that git gives the helper: `lotus://NAME`, or what follows
/// `lotus::`, which is a ticket or a name.
impl FromStr for Target {
    type Err = TargetError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        let text = text.strip_prefix("lotus://").unwrap_or(text);
        let text = text.trim_end_matches('/');
        match text.starts_with(<Repos as service_ledger::Service>::TICKET_PREFIX) {
            true => Ok(Target::Ticket(text.parse()?)),
            false => RepoName::try_new(text)
                .map(Target::Named)
                .map_err(|_| TargetError::Name(text.to_owned())),
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Named(name) => write!(f, "lotus://{name}"),
            Target::Ticket(ticket) => write!(f, "{ticket}"),
        }
    }
}

/// The ledger of the local lotusd, if there is one.
#[derive(Debug)]
enum Source {
    Ledger(Ledger<Repos>),
    Missing(String),
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct NoLedger(String);

impl Locate<Repos> for Source {
    fn locate<'a>(&'a self, name: &'a RepoName) -> Located<'a> {
        match self {
            Source::Ledger(ledger) => ledger.locate(name),
            Source::Missing(why) => Box::pin(core::future::ready(Err(LocateError::Unreachable(
                Box::new(NoLedger(why.clone())),
            )))),
        }
    }
}

/// The reason why the helper failed.
#[derive(Debug, thiserror::Error)]
pub enum HelperError {
    #[error("usage: git-remote-lotus REMOTE URL")]
    Usage,
    #[error(transparent)]
    Target(#[from] TargetError),
    #[error(transparent)]
    Home(#[from] HomeError),
    #[error("finding gitd for {0}")]
    Locate(RepoName, #[source] LocateError),
    #[error("binding the endpoint")]
    Bind(#[source] iroh::endpoint::BindError),
    #[error("talking to git")]
    Io(#[source] std::io::Error),
    #[error("git asked for `{0}`, which this helper does not do")]
    Command(String),
    #[error(transparent)]
    Service(#[from] git_proto::UnknownService),
    #[error(transparent)]
    Client(#[from] client::Error),
}

impl HelperError {
    /// The exit code of the helper: the code of git on the server, or 128 as
    /// git exits on a fatal error.
    pub fn exit_code(&self) -> u8 {
        match self {
            HelperError::Client(client::Error::Exit(code)) => u8::try_from(*code).unwrap_or(128),
            _ => 128,
        }
    }
}

/// The address of gitd for `target`.
pub async fn locate(home: &Home, target: &Target) -> Result<EndpointAddr, HelperError> {
    match target {
        Target::Ticket(ticket) => Ok(ticket.server.clone()),
        Target::Named(name) => {
            let source = match home.ledger() {
                Ok(ledger) => Source::Ledger(ledger),
                Err(error) => Source::Missing(error.to_string()),
            };
            Cached::<Repos, _>::new(source)
                .with_dir(home.cache())
                .locate(name)
                .await
                .map_err(|error| HelperError::Locate(name.clone(), error))
        }
    }
}

/// An endpoint with a fresh key, for one process.
pub async fn bind(home: &Home) -> Result<Endpoint, HelperError> {
    Endpoint::builder(presets::Minimal)
        .ca_tls_config(CaTlsConfig::system())
        .relay_mode(home.relay()?.mode())
        .secret_key(lotus_auth::endpoint_key())
        .bind()
        .await
        .map_err(HelperError::Bind)
}

/// Puts the relays of the ledger of the local lotusd on `endpoint`, with a
/// token from the device. Without a lotusd, the endpoint has no relays.
async fn relays(home: &Home, endpoint: &Endpoint) {
    let loaded = match (home.ledger(), home.device()) {
        (Ok(ledger), Ok(device)) => {
            service_runtime::relays::load(ledger.client(), endpoint, Some(&device))
                .await
                .map_err(|error| error.to_string())
        }
        (Err(error), _) => Err(error.to_string()),
        (_, Err(error)) => Err(error.to_string()),
    };
    if let Err(error) = loaded {
        tracing::warn!(%error, "reading the relays from the ledger");
    }
}

/// Runs the helper for `url`: reads git's commands from `input` and answers
/// on `output`, then pipes the connection.
pub async fn run(
    home: &Home,
    url: &str,
    input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
) -> Result<(), HelperError> {
    let target: Target = url.parse()?;
    let mut input = BufReader::new(input);
    let mut line = String::new();
    loop {
        line.clear();
        let read = input.read_line(&mut line).await.map_err(HelperError::Io)?;
        let command = line.trim_end_matches(['\n', '\r']);
        match command.split_once(' ') {
            _ if read == 0 || command.is_empty() => return Ok(()),
            None if command == "capabilities" => {
                output
                    .write_all(b"connect\n\n")
                    .await
                    .map_err(HelperError::Io)?;
                output.flush().await.map_err(HelperError::Io)?;
            }
            Some(("connect", service)) => {
                let service: GitService = service.parse()?;
                let endpoint = bind(home).await?;
                if home.relay()? == service_runtime::Relay::Ledger {
                    relays(home, &endpoint).await;
                }
                let piped = async {
                    let opened = open(home, &endpoint, &target, service).await?;
                    // An empty line tells git that the connection is up.
                    output.write_all(b"\n").await.map_err(HelperError::Io)?;
                    output.flush().await.map_err(HelperError::Io)?;
                    // `input` keeps what it read ahead, so no byte is lost.
                    Ok(client::pipe(opened, input, output).await?)
                }
                .await;
                endpoint.close().await;
                return piped;
            }
            _ => return Err(HelperError::Command(command.to_owned())),
        }
    }
}

/// Opens a connection for `service` on `target`.
async fn open(
    home: &Home,
    endpoint: &Endpoint,
    target: &Target,
    service: GitService,
) -> Result<Opened, HelperError> {
    let addr = locate(home, target).await?;
    let device = home.device()?;
    let protocol = std::env::var("GIT_PROTOCOL")
        .ok()
        .and_then(|text| GitProtocol::from_env(&text));
    Ok(client::open(
        endpoint,
        &device,
        addr,
        target.name().clone(),
        service,
        protocol,
    )
    .await?)
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;

    #[test]
    fn urls_name_a_repository_or_carry_a_ticket() {
        let named = Target::Named(RepoName::try_new("org/tool").unwrap());
        assert_eq!("lotus://org/tool".parse::<Target>().unwrap(), named);
        assert_eq!("org/tool".parse::<Target>().unwrap(), named);
        assert_eq!("lotus://org/tool/".parse::<Target>().unwrap(), named);

        let ticket = Ticket::new(
            RepoName::try_new("tool").unwrap(),
            EndpointAddr::new(SecretKey::from_bytes(&[1; 32]).public()),
        );
        assert_eq!(
            ticket.encode().unwrap().parse::<Target>().unwrap(),
            Target::Ticket(ticket)
        );
        assert!("lotus://../etc".parse::<Target>().is_err());
    }

    #[tokio::test]
    async fn the_helper_offers_connect_alone() {
        let dir = tempfile::TempDir::new().unwrap();
        let home = Home::at(dir.path().to_path_buf(), dir.path().join("key")).unwrap();
        let mut out = Vec::new();
        run(&home, "lotus://tool", &b"capabilities\n\n"[..], &mut out)
            .await
            .unwrap();
        assert_eq!(out, b"connect\n\n");
    }
}
