//! The `filers` namespace through a lotusd's control socket.

use std::{fmt, path::PathBuf};

use filer_client::{Locate, Located, Ticket, TicketError};
use filer_proto::{Mode, VolumeName};
use iroh::{EndpointAddr, EndpointId};
use lotus_sdk::{Client, Value};
use nutype::nutype;

use crate::model::{
    self, ALLOWED_CLIENTS, Claim, Entry, MODE, entry_path, mode_value, namespace, parse_client,
};

/// The longest a [`ClientName`] may be, in bytes.
const MAX_CLIENT_NAME_LEN: usize = 64;

/// The name a client enrolls itself under in a volume's `allowed_clients`.
///
/// Spelled as a [`VolumeName`] is, so it reads the same as a ledger key
/// and a command-line argument.
#[nutype(
    validate(predicate = |name| {
        !name.is_empty()
            && name.len() <= MAX_CLIENT_NAME_LEN
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    }),
    derive(Debug, Clone, PartialEq, Eq, AsRef, Display, FromStr)
)]
pub struct ClientName(String);

impl ClientName {
    /// The name as text.
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// This machine's short hostname followed by `suffix`, lowercased and
    /// with what a name cannot hold spelled `-`; `None` when nothing
    /// usable is left.
    pub fn of_host(suffix: &str) -> Option<Self> {
        let uname = rustix::system::uname();
        let host = uname.nodename().to_string_lossy();
        let short = host.split('.').next().unwrap_or_default();
        let name: String = short
            .chars()
            .chain(suffix.chars())
            .map(|c| c.to_ascii_lowercase())
            .map(|c| match c {
                'a'..='z' | '0'..='9' | '_' => c,
                _ => '-',
            })
            .collect();
        Self::try_new(name.trim_matches('-')).ok()
    }
}

/// Why the ledger did not give what was asked of it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no lotus state directory found; pass --lotus-state-dir to set one")]
    NoStateDir,
    #[error("reading the ledger")]
    Read(#[source] lotus_sdk::Error),
    #[error("writing the ledger")]
    Write(#[source] lotus_sdk::Error),
    #[error("the ledger does not list a volume called {volume}")]
    NotListed { volume: VolumeName },
    #[error("no filer has claimed {volume} yet")]
    Unclaimed { volume: VolumeName },
    #[error("the endpoint the ledger names for {volume} does not read: {why}")]
    UnreadableClaim { volume: VolumeName, why: String },
    #[error("the allowed clients of {volume} are not a map; an operator has to fix them first")]
    UnreadableClients { volume: VolumeName },
    #[error("{volume} already allows another client as {name}; pick another name")]
    NameTaken {
        volume: VolumeName,
        name: ClientName,
    },
    #[error(transparent)]
    Ticket(#[from] TicketError),
}

/// What enrolling did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Enrolled {
    /// The client is newly allowed, under this name.
    Added { name: ClientName, mode: Mode },
    /// The client was allowed already, under these names, and now has the
    /// mode asked for under each.
    Changed { names: Vec<String>, mode: Mode },
    /// The client was allowed already, under these names, at the mode
    /// asked for: nothing was written.
    Unchanged { names: Vec<String>, mode: Mode },
}

impl fmt::Display for Enrolled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Enrolled::Added { name, mode } => write!(f, "allowed as {name} ({mode})"),
            Enrolled::Changed { names, mode } => {
                write!(f, "now {mode} as {}", names.join(", "))
            }
            Enrolled::Unchanged { names, mode } => {
                write!(f, "already allowed as {} ({mode})", names.join(", "))
            }
        }
    }
}

/// The `filers` namespace of the lotusd at a control socket.
#[derive(Debug, Clone)]
pub struct Ledger(Client);

impl Ledger {
    /// The ledger the lotusd at `client` holds.
    pub fn new(client: Client) -> Self {
        Self(client)
    }

    /// The ledger of the lotusd kept in `state_dir`, or where lotusd keeps
    /// its state by default when that is `None`.
    pub fn in_state_dir(state_dir: Option<PathBuf>) -> Result<Self, Error> {
        state_dir
            .or_else(lotus_sdk::find_state_dir)
            .map(|dir| Self(Client::in_state_dir(dir)))
            .ok_or(Error::NoStateDir)
    }

    /// The control socket's client.
    pub fn client(&self) -> &Client {
        &self.0
    }

    /// The whole `filers` namespace, as it stands.
    async fn namespace(&self) -> Result<Option<Value>, Error> {
        self.0
            .read(namespace(), None)
            .await
            .map(|at| at.value)
            .map_err(Error::Read)
    }

    /// Where the filer serving `volume` is, as the ledger lists it now.
    pub async fn filer(&self, volume: &VolumeName) -> Result<EndpointAddr, Error> {
        let namespace = self.namespace().await?;
        match Entry::find(namespace.as_ref(), volume).map(|entry| entry.claim) {
            None => Err(Error::NotListed {
                volume: volume.clone(),
            }),
            Some(Claim::Unclaimed) => Err(Error::Unclaimed {
                volume: volume.clone(),
            }),
            Some(Claim::Unreadable(why)) => Err(Error::UnreadableClaim {
                volume: volume.clone(),
                why,
            }),
            Some(Claim::Endpoint(filer)) => Ok(filer),
        }
    }

    /// A ticket for `volume`, naming its filer where the ledger lists it
    /// now: for a client that has no lotusd beside it.
    pub async fn ticket(&self, volume: &VolumeName) -> Result<Ticket, Error> {
        Ok(Ticket {
            volume: volume.clone(),
            filer: self.filer(volume).await?,
        })
    }

    /// Allows the client `id` on `volume` at `mode`.
    ///
    /// A client already allowed, under whatever names, keeps them and has
    /// its mode set under each — the filer grants the least of them, so
    /// adding another name could not widen it. One that is not is added
    /// under `name`, which must not name another client already.
    pub async fn enroll(
        &self,
        volume: &VolumeName,
        id: EndpointId,
        name: &ClientName,
        mode: Mode,
    ) -> Result<Enrolled, Error> {
        let volumes = self.namespace().await?;
        let entry = match &volumes {
            Some(Value::Map(volumes)) => volumes.get(volume.as_str()),
            _ => None,
        }
        .ok_or_else(|| Error::NotListed {
            volume: volume.clone(),
        })?;
        let clients = match entry {
            Value::Map(fields) => fields.get(ALLOWED_CLIENTS),
            _ => None,
        };
        let listed = match clients {
            None => None,
            Some(Value::Map(clients)) => Some(clients),
            Some(_) => {
                return Err(Error::UnreadableClients {
                    volume: volume.clone(),
                });
            }
        };

        let ours: Vec<(&String, Mode)> = listed
            .into_iter()
            .flatten()
            .filter_map(|(listed_as, client)| {
                parse_client(client)
                    .filter(|(listed_id, _)| *listed_id == id)
                    .map(|(_, listed_mode)| (listed_as, listed_mode))
            })
            .collect();
        if !ours.is_empty() {
            return self.set_mode(volume, &ours, mode).await;
        }

        if listed.is_some_and(|clients| clients.contains_key(name.as_str())) {
            return Err(Error::NameTaken {
                volume: volume.clone(),
                name: name.clone(),
            });
        }
        let client = model::client(id, mode);
        // A nested write creates nothing along its path.
        let written = match listed {
            Some(_) => {
                self.0
                    .set(
                        namespace(),
                        entry_path(volume, [ALLOWED_CLIENTS, name.as_str()]),
                        client,
                    )
                    .await
            }
            None => {
                self.0
                    .set(
                        namespace(),
                        entry_path(volume, [ALLOWED_CLIENTS]),
                        Value::from_iter([(name.as_str(), client)]),
                    )
                    .await
            }
        };
        written.map_err(Error::Write)?;
        Ok(Enrolled::Added {
            name: name.clone(),
            mode,
        })
    }

    /// Sets `mode` under each of the names `ours` lists the client as.
    async fn set_mode(
        &self,
        volume: &VolumeName,
        ours: &[(&String, Mode)],
        mode: Mode,
    ) -> Result<Enrolled, Error> {
        let names = ours.iter().map(|(name, _)| (*name).clone()).collect();
        let stale: Vec<&String> = ours
            .iter()
            .filter(|(_, listed)| *listed != mode)
            .map(|(name, _)| *name)
            .collect();
        for name in &stale {
            self.0
                .set(
                    namespace(),
                    entry_path(volume, [ALLOWED_CLIENTS, name.as_str(), MODE]),
                    mode_value(mode),
                )
                .await
                .map_err(Error::Write)?;
        }
        Ok(match stale.is_empty() {
            true => Enrolled::Unchanged { names, mode },
            false => Enrolled::Changed { names, mode },
        })
    }
}

/// The filer as the ledger lists it at each dial, so a session follows a
/// filer that moves or a volume another filer takes over.
impl Locate for Ledger {
    fn locate<'a>(&'a self, volume: &'a VolumeName) -> Located<'a> {
        Box::pin(async move { self.filer(volume).await.map_err(Into::into) })
    }
}
