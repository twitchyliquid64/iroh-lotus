//! The `filers` namespace, through the control socket of a lotusd.

use std::{fmt, path::PathBuf};

use filer_client::{Locate, Located, Ticket, TicketError};
use filer_proto::{Mode, VolumeName};
use iroh::{EndpointAddr, EndpointId};
use lotus_sdk::{Client, Value};
use nutype::nutype;

use crate::model::{
    self, ALLOWED_CLIENTS, Claim, Entry, MODE, entry_path, mode_value, namespace, parse_client,
};

/// The maximum length of a [`ClientName`], in bytes.
const MAX_CLIENT_NAME_LEN: usize = 64;

/// The name with which a client enrolls itself in the `allowed_clients` of a
/// volume.
///
/// It has the same format as a [`VolumeName`]. Thus it has the same spelling
/// as a ledger key and a command-line argument.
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

    /// The short hostname of this machine followed by `suffix`, in lowercase.
    /// Each character that a name cannot contain becomes `-`. Returns `None`
    /// if no usable name is left.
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

/// The reason why the ledger did not return the requested data.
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

/// The result of an enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Enrolled {
    /// The client is now allowed, under this name. It was not allowed before.
    Added { name: ClientName, mode: Mode },
    /// The client was already allowed under these names. Each name now has
    /// the requested mode.
    Changed { names: Vec<String>, mode: Mode },
    /// The client was already allowed under these names, with the requested
    /// mode. Nothing was written.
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
    /// The ledger of the lotusd at `client`.
    pub fn new(client: Client) -> Self {
        Self(client)
    }

    /// The ledger of the lotusd whose state is in `state_dir`. If `state_dir`
    /// is `None`, it uses the default state directory of lotusd.
    pub fn in_state_dir(state_dir: Option<PathBuf>) -> Result<Self, Error> {
        state_dir
            .or_else(lotus_sdk::find_state_dir)
            .map(|dir| Self(Client::in_state_dir(dir)))
            .ok_or(Error::NoStateDir)
    }

    /// The client of the control socket.
    pub fn client(&self) -> &Client {
        &self.0
    }

    /// All of the `filers` namespace, as it is now.
    async fn namespace(&self) -> Result<Option<Value>, Error> {
        self.0
            .read(namespace(), None)
            .await
            .map(|at| at.value)
            .map_err(Error::Read)
    }

    /// The address of the filer that serves `volume`, as the ledger lists it now.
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

    /// A ticket for `volume`, with the filer address that the ledger lists
    /// now. It is for a client that does not run next to a lotusd.
    pub async fn ticket(&self, volume: &VolumeName) -> Result<Ticket, Error> {
        Ok(Ticket {
            volume: volume.clone(),
            filer: self.filer(volume).await?,
        })
    }

    /// Allows the client `id` on `volume` at `mode`.
    ///
    /// If the client is already allowed, it keeps all of its names, and each
    /// name gets the mode. The filer grants the lowest mode of the names, so
    /// a new name cannot increase the mode. If the client is not allowed, it
    /// is added under `name`. `name` must not already name a different
    /// client.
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
        // A nested write does not create missing parents on its path.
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

    /// Sets `mode` under each name of the client in `ours`.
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

/// Gives the filer that the ledger lists at each dial. Thus a session finds a
/// filer that moves, and a volume that a different filer takes over.
impl Locate for Ledger {
    fn locate<'a>(&'a self, volume: &'a VolumeName) -> Located<'a> {
        Box::pin(async move { self.filer(volume).await.map_err(Into::into) })
    }
}
