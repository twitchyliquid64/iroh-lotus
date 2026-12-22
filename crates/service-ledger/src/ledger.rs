//! The namespace of a service, through the control socket of a lotusd.
//!
//! Each write sets one key, and never a whole map from an earlier read,
//! because other writers change the namespace at the same time. A nested
//! write does not create the parents on its path. Thus if the parent of the
//! key is missing, the write sets the parent whole, with the key in it.

use core::{fmt, marker::PhantomData};
use std::path::PathBuf;

use iroh::{EndpointAddr, EndpointId};
use lotus_auth::{DeviceId, Mode};
use lotus_sdk::{Client, Value};

use crate::{
    Locate, LocateError, Located, Service, Ticket, TicketError,
    model::{
        ALLOWED_CLIENTS, Claim, ENDPOINT, Entry, MODE, entry_path, mode_value, namespace,
        parse_client,
    },
    name::ClientName,
};

/// The reason why the ledger did not return the requested data.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no lotus state directory found; pass --lotus-state-dir to set one")]
    NoStateDir,
    #[error("reading the ledger")]
    Read(#[source] lotus_sdk::Error),
    #[error("writing the ledger")]
    Write(#[source] lotus_sdk::Error),
    #[error("the ledger does not list a {item} called {name}")]
    NotListed { item: &'static str, name: String },
    #[error("the ledger already lists a {item} called {name}")]
    Listed { item: &'static str, name: String },
    #[error("no {server} has claimed {name} yet")]
    Unclaimed { server: &'static str, name: String },
    #[error("the endpoint the ledger names for {name} does not read: {why}")]
    UnreadableClaim { name: String, why: String },
    #[error("the allowed clients of {name} are not a map; an operator has to fix them first")]
    UnreadableClients { name: String },
    #[error("{name} already allows another client as {client}; pick another name")]
    NameTaken { name: String, client: ClientName },
    #[error(transparent)]
    Ticket(#[from] TicketError),
}

/// The result of an enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Enrolled {
    /// The device is now allowed, under this name. It was not allowed before.
    Added { name: ClientName, mode: Mode },
    /// The device was already allowed under these names. Each name now has
    /// the requested mode.
    Changed { names: Vec<String>, mode: Mode },
    /// The device was already allowed under these names, with the requested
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

/// The namespace of `S` in the lotusd at a control socket.
#[derive(Debug, Clone)]
pub struct Ledger<S: Service> {
    client: Client,
    service: PhantomData<S>,
}

impl<S: Service> Ledger<S> {
    /// The ledger of the lotusd at `client`.
    pub fn new(client: Client) -> Self {
        Self {
            client,
            service: PhantomData,
        }
    }

    /// The ledger of the lotusd whose state is in `state_dir`. If `state_dir`
    /// is `None`, it uses the default state directory of lotusd.
    pub fn in_state_dir(state_dir: Option<PathBuf>) -> Result<Self, Error> {
        state_dir
            .or_else(lotus_sdk::find_state_dir)
            .map(|dir| Self::new(Client::in_state_dir(dir)))
            .ok_or(Error::NoStateDir)
    }

    /// The client of the control socket.
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// All of the namespace, as it is now.
    pub async fn read(&self) -> Result<Option<Value>, Error> {
        self.client
            .read(namespace::<S>(), None)
            .await
            .map(|at| at.value)
            .map_err(Error::Read)
    }

    /// The address of the server of `name`, as the ledger lists it now.
    pub async fn server(&self, name: &S::Name) -> Result<EndpointAddr, Error> {
        let items = self.read().await?;
        match Entry::find::<S>(items.as_ref(), name).map(|entry| entry.claim) {
            None => Err(Error::NotListed {
                item: S::ITEM,
                name: name.to_string(),
            }),
            Some(Claim::Unclaimed) => Err(Error::Unclaimed {
                server: S::SERVER,
                name: name.to_string(),
            }),
            Some(Claim::Unreadable(why)) => Err(Error::UnreadableClaim {
                name: name.to_string(),
                why,
            }),
            Some(Claim::Endpoint(server)) => Ok(server),
        }
    }

    /// A ticket for `name`, with the server address that the ledger lists
    /// now. It is for a client that does not run next to a lotusd.
    pub async fn ticket(&self, name: &S::Name) -> Result<Ticket<S>, Error> {
        Ok(Ticket::new(name.clone(), self.server(name).await?))
    }

    /// Lists a new item `name` and assigns it to the server with endpoint id
    /// `server`, at no address yet. The server fills in its addresses when it
    /// sees the entry. Fails if the ledger already lists `name`.
    pub async fn assign(&self, name: &S::Name, server: EndpointId) -> Result<(), Error> {
        let items = self.read().await?;
        if Entry::find::<S>(items.as_ref(), name).is_some() {
            return Err(Error::Listed {
                item: S::ITEM,
                name: name.to_string(),
            });
        }
        let endpoint = Value::try_from(&EndpointAddr::new(server))
            .expect("an address without transports has a ledger encoding");
        let entry = Value::from_iter([(ENDPOINT, endpoint)]);
        // A nested write does not create missing parents on its path.
        let written = match items {
            Some(_) => {
                self.client
                    .set(namespace::<S>(), entry_path::<S>(name, []), entry)
                    .await
            }
            None => {
                self.client
                    .set(
                        namespace::<S>(),
                        None,
                        Value::from_iter([(name.as_ref(), entry)]),
                    )
                    .await
            }
        };
        written.map(|_| ()).map_err(Error::Write)
    }

    /// Allows the device `device` on `name` at `mode`.
    ///
    /// If the device is already allowed, it keeps all of its names, and
    /// each name gets the mode. The server grants the lowest mode of the
    /// names, so a new name cannot increase the mode. If the device is not
    /// allowed, it is added under `client`. `client` must not already name a
    /// different device.
    pub async fn enroll(
        &self,
        name: &S::Name,
        device: DeviceId,
        client: &ClientName,
        mode: Mode,
    ) -> Result<Enrolled, Error> {
        let items = self.read().await?;
        let entry = match &items {
            Some(Value::Map(items)) => items.get(name.as_ref()),
            _ => None,
        }
        .ok_or_else(|| Error::NotListed {
            item: S::ITEM,
            name: name.to_string(),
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
                    name: name.to_string(),
                });
            }
        };

        let ours: Vec<(&String, Mode)> = listed
            .into_iter()
            .flatten()
            .filter_map(|(listed_as, listed)| {
                parse_client(listed)
                    .filter(|(listed_device, _)| *listed_device == device)
                    .map(|(_, listed_mode)| (listed_as, listed_mode))
            })
            .collect();
        if !ours.is_empty() {
            return self.set_mode(name, &ours, mode).await;
        }

        if listed.is_some_and(|clients| clients.contains_key(client.as_str())) {
            return Err(Error::NameTaken {
                name: name.to_string(),
                client: client.clone(),
            });
        }
        let value = crate::model::client(device, mode);
        // A nested write does not create missing parents on its path.
        let written = match listed {
            Some(_) => {
                self.client
                    .set(
                        namespace::<S>(),
                        entry_path::<S>(name, [ALLOWED_CLIENTS, client.as_str()]),
                        value,
                    )
                    .await
            }
            None => {
                self.client
                    .set(
                        namespace::<S>(),
                        entry_path::<S>(name, [ALLOWED_CLIENTS]),
                        Value::from_iter([(client.as_str(), value)]),
                    )
                    .await
            }
        };
        written.map_err(Error::Write)?;
        Ok(Enrolled::Added {
            name: client.clone(),
            mode,
        })
    }

    /// Sets `mode` under each name of the device in `ours`.
    async fn set_mode(
        &self,
        name: &S::Name,
        ours: &[(&String, Mode)],
        mode: Mode,
    ) -> Result<Enrolled, Error> {
        let names = ours.iter().map(|(listed, _)| (*listed).clone()).collect();
        let stale: Vec<&String> = ours
            .iter()
            .filter(|(_, listed)| *listed != mode)
            .map(|(listed, _)| *listed)
            .collect();
        for listed in &stale {
            self.client
                .set(
                    namespace::<S>(),
                    entry_path::<S>(name, [ALLOWED_CLIENTS, listed.as_str(), MODE]),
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

/// Gives the server that the ledger lists at each dial. Thus a client finds
/// a server that moves, and an item that another server takes over.
impl<S: Service> Locate<S> for Ledger<S> {
    fn locate<'a>(&'a self, name: &'a S::Name) -> Located<'a> {
        Box::pin(async move {
            self.server(name).await.map_err(|error| match error {
                Error::NoStateDir | Error::Read(_) => LocateError::Unreachable(Box::new(error)),
                error => LocateError::Refused(Box::new(error)),
            })
        })
    }
}
