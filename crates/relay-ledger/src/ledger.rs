//! The `relays` namespace through the control socket of a lotusd.

use lotus_auth::DeviceId;
use lotus_sdk::{Client, Value, schema::SCHEMA_KEY};
use service_ledger::ClientName;
use wire::{Subkey, SubkeyPath, msg::NamespaceKey};

use crate::{ALLOWED_CLIENTS, DEVICE, NAMESPACE, SERVERS, Server, namespace, schema};

/// The reason why the ledger did not do what was asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("reading the ledger")]
    Read(#[source] lotus_sdk::Error),
    #[error("writing the ledger")]
    Write(#[source] lotus_sdk::Error),
    #[error("relays.{0} is not a map; an operator has to fix it first")]
    NotAMap(&'static str),
}

/// The `relays` namespace of one lotusd.
#[derive(Debug, Clone)]
pub struct Ledger {
    client: Client,
}

fn path<'a>(keys: impl IntoIterator<Item = &'a str>) -> SubkeyPath {
    SubkeyPath::try_new(
        keys.into_iter()
            .map(|key| Subkey::Key(key.to_owned()))
            .collect(),
    )
    .expect("the paths here are not empty")
}

impl Ledger {
    /// The namespace through the daemon at `client`.
    pub fn new(client: Client) -> Self {
        Self { client }
    }

    /// The value of the namespace, if it exists.
    pub async fn read(&self) -> Result<Option<Value>, Error> {
        self.client
            .read(namespace(), None)
            .await
            .map(|at| at.value)
            .map_err(Error::Read)
    }

    /// Sets `relays.<field>.<name>` to `value`. A nested write does not make
    /// the parents on its path, so it writes the missing parent whole.
    /// Returns false if the value was already there.
    async fn put(&self, field: &'static str, name: &str, value: Value) -> Result<bool, Error> {
        let relays = self.read().await?;
        let written = match &relays {
            None => {
                self.client
                    .set(
                        namespace(),
                        None,
                        Value::from_iter([(field, Value::from_iter([(name, value)]))]),
                    )
                    .await
            }
            Some(Value::Map(fields)) => match fields.get(field) {
                None => {
                    self.client
                        .set(
                            namespace(),
                            path([field]),
                            Value::from_iter([(name, value)]),
                        )
                        .await
                }
                Some(Value::Map(entries)) if entries.get(name) == Some(&value) => {
                    return Ok(false);
                }
                Some(Value::Map(_)) => {
                    self.client
                        .set(namespace(), path([field, name]), value)
                        .await
                }
                Some(_) => return Err(Error::NotAMap(field)),
            },
            Some(_) => return Err(Error::NotAMap("")),
        };
        written.map(|_| true).map_err(Error::Write)
    }

    /// Lists the relay `name` at `server`. Returns false if the ledger
    /// already listed it so.
    pub async fn register(&self, name: &ClientName, server: &Server) -> Result<bool, Error> {
        self.put(SERVERS, name.as_str(), server.to_value()).await
    }

    /// Lets `device` use the relays, under `name`. Returns false if the
    /// ledger already let it, under that name.
    pub async fn enroll(&self, name: &ClientName, device: DeviceId) -> Result<bool, Error> {
        self.put(
            ALLOWED_CLIENTS,
            name.as_str(),
            Value::from_iter([(DEVICE, Value::from(device.to_string()))]),
        )
        .await
    }

    /// Makes [`schema`] the schema of the namespace. Returns false if it
    /// already was.
    pub async fn install_schema(&self) -> Result<bool, Error> {
        let key = NamespaceKey::try_new(SCHEMA_KEY).expect("the reserved key is static");
        let wanted = schema();
        let held = self
            .client
            .read(key.clone(), None)
            .await
            .map_err(Error::Read)?
            .value;
        let written = match held {
            None => {
                self.client
                    .set(key, None, Value::from_iter([(NAMESPACE, wanted)]))
                    .await
            }
            Some(Value::Map(schemas)) if schemas.get(NAMESPACE) == Some(&wanted) => {
                return Ok(false);
            }
            Some(Value::Map(_)) => self.client.set(key, path([NAMESPACE]), wanted).await,
            Some(_) => return Err(Error::NotAMap("_lotus_schema")),
        };
        written.map(|_| true).map_err(Error::Write)
    }
}
