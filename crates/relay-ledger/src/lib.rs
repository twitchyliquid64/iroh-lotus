//! The relays of a cluster in the ledger: the `relays` namespace, and who
//! a relay admits.
//!
//! ```text
//! relays:
//!   servers:          { <name>: { url, quic_port? } }   each relayd writes its own
//!   allowed_clients:  { <name>: { device } }            the operator writes
//! ```
//!
//! A relay admits two kinds of endpoint ([`Admitted`]):
//!  - a server, by endpoint id: a node in `_lotus_nodes`, and each server
//!    and replica of the namespaces in [`SERVICES`]. Their keys are long-lived.
//!  - a client, by a delegation that it presents as the relay token
//!    ([`token`]). The delegation must be for the endpoint that connects,
//!    and its device must be in `relays.allowed_clients` or in the
//!    `allowed_clients` of an item of `filers` or `repos`, or be the key of
//!    a server above.
//!
//! A client presents its token at the relays of a server before it dials
//! the server ([`vouch()`]). Apart from that, and from `Ledger`, this crate is
//! pure: it takes values and returns their meaning.
//!
//! With the `sdk` feature, `Ledger` is the namespace through the control
//! socket of a lotusd: it lists a relay, enrolls a device and installs the
//! schema.

use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

use iroh::{EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayUrl};
use iroh_relay::RelayQuicConfig;
use lotus_auth::{AuthError, DeviceId, DeviceKey, Policy, RELAY_ALPN, RELAY_TTL, Signed};
pub use service_ledger::{ALLOWED_CLIENTS, ClientName, DEVICE, ENDPOINT, REPLICAS};
use wire::msg::{NamespaceKey, Value};

mod vouch;
pub use vouch::vouch;

#[cfg(feature = "sdk")]
mod ledger;
#[cfg(feature = "sdk")]
pub use ledger::{Error, Ledger};

/// The namespace of the relays.
pub const NAMESPACE: &str = "relays";

/// The field of the namespace that lists the relay servers.
pub const SERVERS: &str = "servers";

/// The field of a server that gives its URL.
pub const URL: &str = "url";

/// The field of a server that gives the port of its QUIC address discovery.
pub const QUIC_PORT: &str = "quic_port";

/// The namespace that lists the nodes of the cluster.
pub const NODES: &str = "_lotus_nodes";

/// The field of a node that holds its iroh address.
const NODE_ADDR: &str = "iroh";

/// The service namespaces whose servers and clients a relay admits.
pub const SERVICES: [&str; 3] = ["filers", "repos", "libraries"];

/// The key of the namespace of the relays.
pub fn namespace() -> NamespaceKey {
    NamespaceKey::try_new(NAMESPACE).expect("the namespace's name is static")
}

/// The keys of every namespace that decides who a relay admits.
pub fn watched() -> impl Iterator<Item = NamespaceKey> {
    [NODES, NAMESPACE]
        .into_iter()
        .chain(SERVICES)
        .map(|name| NamespaceKey::try_new(name).expect("the namespace names are static"))
}

/// A relay server, as `relays.servers` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// Where the relay is dialled.
    pub url: RelayUrl,
    /// The UDP port of its QUIC address discovery, if it runs one.
    pub quic_port: Option<u16>,
}

impl Server {
    /// Reads a server. `None` if the value is not one.
    pub fn of(value: &Value) -> Option<Self> {
        let Value::Map(fields) = value else {
            return None;
        };
        let url = match fields.get(URL) {
            Some(Value::String(url)) => url.parse().ok()?,
            _ => return None,
        };
        let quic_port = match fields.get(QUIC_PORT) {
            None => None,
            Some(Value::Int(port)) => Some(u16::try_from(*port).ok()?),
            Some(_) => return None,
        };
        Some(Self { url, quic_port })
    }

    /// The server as a value of `relays.servers`.
    pub fn to_value(&self) -> Value {
        std::iter::once((URL, Value::from(self.url.to_string())))
            .chain(
                self.quic_port
                    .map(|port| (QUIC_PORT, Value::Int(i64::from(port)))),
            )
            .collect()
    }

    /// The configuration through which an endpoint uses the server.
    pub fn config(&self) -> RelayConfig {
        RelayConfig::new(self.url.clone(), self.quic_port.map(RelayQuicConfig::new))
    }
}

/// The servers that a value of the `relays` namespace lists, by name. A
/// server that does not read is skipped, with a warning.
pub fn servers(relays: Option<&Value>) -> BTreeMap<String, Server> {
    let Some(Value::Map(servers)) = field(relays, SERVERS) else {
        return BTreeMap::new();
    };
    servers
        .iter()
        .filter_map(|(name, value)| match Server::of(value) {
            Some(server) => Some((name.clone(), server)),
            None => {
                tracing::warn!(server = %name, "skipping a relay server that does not read");
                None
            }
        })
        .collect()
}

/// The relay map of `servers`, with `token` for each if given.
pub fn relay_map<'a>(
    servers: impl IntoIterator<Item = &'a Server>,
    token: Option<&str>,
) -> RelayMap {
    servers
        .into_iter()
        .map(|server| match token {
            Some(token) => server.config().with_auth_token(token),
            None => server.config(),
        })
        .collect()
}

/// The relay token of `device` for `endpoint`: a delegation for relays,
/// valid for [`RELAY_TTL`] from `now`.
pub fn token(
    device: &DeviceKey,
    endpoint: EndpointId,
    now: SystemTime,
) -> Result<String, AuthError> {
    lotus_auth::delegate(device, endpoint, RELAY_ALPN, RELAY_TTL, now)?.to_token()
}

/// The time after which an endpoint signs a new token: half the lifetime.
pub const TOKEN_REFRESH: Duration = Duration::from_secs(RELAY_TTL.as_secs() / 2);

/// Why a relay admits an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// The endpoint is a server that the ledger names.
    Server,
    /// The endpoint speaks for an allowed device.
    Device(DeviceId),
}

/// Why a relay refuses an endpoint.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    #[error("the endpoint is no server and presented no token")]
    NoToken,
    #[error("the token does not read")]
    Token(#[from] lotus_auth::TokenError),
    #[error("the token does not hold")]
    Delegation(#[from] AuthError),
    #[error("device {0} is not allowed")]
    NotAllowed(DeviceId),
}

/// Who a relay admits: the servers and the devices that the ledger names,
/// each with the place in the ledger that names it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Admitted {
    servers: BTreeMap<EndpointId, String>,
    devices: BTreeMap<DeviceId, String>,
}

impl Admitted {
    /// Who the namespaces admit, by namespace name. A namespace that is not
    /// one of [`watched`] admits nobody. Entries that do not read are skipped.
    pub fn of<'a>(namespaces: impl IntoIterator<Item = (&'a str, &'a Value)>) -> Self {
        let mut admitted = Self::default();
        for (name, value) in namespaces {
            match name {
                NODES => admitted.add_nodes(value),
                NAMESPACE => admitted.add_clients(name, field(Some(value), ALLOWED_CLIENTS)),
                _ if SERVICES.contains(&name) => admitted.add_service(name, value),
                _ => {}
            }
        }
        admitted
    }

    fn add_server(&mut self, addr: Option<&Value>, label: impl FnOnce() -> String) {
        if let Some(addr) = addr.and_then(|addr| EndpointAddr::try_from(addr).ok()) {
            self.servers.entry(addr.id).or_insert_with(label);
        }
    }

    fn add_nodes(&mut self, nodes: &Value) {
        entries(Some(nodes)).for_each(|(node, fields)| {
            self.add_server(fields.get(NODE_ADDR), || format!("{NODES}.{node}"))
        });
    }

    fn add_clients(&mut self, at: &str, clients: Option<&Value>) {
        entries(clients).for_each(|(name, fields)| {
            let device = match fields.get(DEVICE) {
                Some(Value::String(device)) => device.parse::<DeviceId>().ok(),
                _ => None,
            };
            if let Some(device) = device {
                self.devices
                    .entry(device)
                    .or_insert_with(|| format!("{at}.{ALLOWED_CLIENTS}.{name}"));
            }
        });
    }

    fn add_service(&mut self, namespace: &str, value: &Value) {
        entries(Some(value)).for_each(|(item, fields)| {
            let at = format!("{namespace}.{item}");
            self.add_server(fields.get(ENDPOINT), || at.clone());
            entries(fields.get(REPLICAS)).for_each(|(replica, fields)| {
                self.add_server(fields.get(ENDPOINT), || {
                    format!("{at}.{REPLICAS}.{replica}")
                })
            });
            self.add_clients(&at, fields.get(ALLOWED_CLIENTS));
        });
    }

    /// Judges the endpoint `endpoint` that presented `token`, at `now`.
    pub fn judge(
        &self,
        endpoint: EndpointId,
        token: Option<&str>,
        now: SystemTime,
    ) -> Result<Admission, Refusal> {
        if self.servers.contains_key(&endpoint) {
            return Ok(Admission::Server);
        }
        let signed = Signed::from_token(token.ok_or(Refusal::NoToken)?)?;
        let device = lotus_auth::verify(&signed, endpoint, RELAY_ALPN, now, Policy::RELAY)?;
        match self.allows(device) {
            true => Ok(Admission::Device(device)),
            false => Err(Refusal::NotAllowed(device)),
        }
    }

    /// Returns true if `device` is an allowed client, or a server that
    /// speaks through another endpoint (as gitd does when it mirrors).
    fn allows(&self, device: DeviceId) -> bool {
        self.devices.contains_key(&device) || self.servers.contains_key(&device.public())
    }

    /// Returns true if the ledger still admits `endpoint` for `admission`.
    /// A relay asks this for each open connection after the ledger changes.
    pub fn holds(&self, endpoint: EndpointId, admission: Admission) -> bool {
        match admission {
            Admission::Server => self.servers.contains_key(&endpoint),
            Admission::Device(device) => self.allows(device),
        }
    }

    /// The place in the ledger that admits `endpoint` for `admission`.
    pub fn label(&self, endpoint: EndpointId, admission: Admission) -> Option<&str> {
        match admission {
            Admission::Server => self.servers.get(&endpoint),
            Admission::Device(device) => self
                .devices
                .get(&device)
                .or_else(|| self.servers.get(&device.public())),
        }
        .map(String::as_str)
    }

    /// The number of servers and of devices admitted.
    pub fn counts(&self) -> (usize, usize) {
        (self.servers.len(), self.devices.len())
    }
}

/// The field `name` of a map value.
fn field<'a>(value: Option<&'a Value>, name: &str) -> Option<&'a Value> {
    match value {
        Some(Value::Map(fields)) => fields.get(name),
        _ => None,
    }
}

/// The entries of a map of maps. Entries that are not maps are skipped.
fn entries(value: Option<&Value>) -> impl Iterator<Item = (&String, &BTreeMap<String, Value>)> {
    let map = match value {
        Some(Value::Map(map)) => Some(map),
        _ => None,
    };
    map.into_iter()
        .flatten()
        .filter_map(|(name, value)| match value {
            Value::Map(fields) => Some((name, fields)),
            _ => None,
        })
}

/// The schema of the `relays` namespace, in the format of `_lotus_schema`.
pub fn schema() -> Value {
    let typed = |kind: &str, description: &str| -> Value {
        [
            ("type", Value::from(kind)),
            ("description", description.into()),
        ]
        .into_iter()
        .collect()
    };
    let map_of = |description: &str, values: Value| -> Value {
        [
            ("type", Value::from("map")),
            ("description", description.into()),
            ("values", values),
        ]
        .into_iter()
        .collect()
    };
    let strukt = |description: &str, fields: Vec<(&str, Value)>, required: &[&str]| -> Value {
        [
            ("type", Value::from("struct")),
            ("description", description.into()),
            ("fields", fields.into_iter().collect()),
            ("required", required.iter().copied().collect()),
        ]
        .into_iter()
        .collect()
    };
    let server = strukt(
        "A relay server. Written by the relayd that runs it.",
        vec![
            (
                URL,
                typed("string", "The URL where clients dial the relay."),
            ),
            (
                QUIC_PORT,
                [
                    ("type", Value::from("int")),
                    (
                        "description",
                        "The UDP port of its QUIC address discovery.".into(),
                    ),
                    ("min", Value::Int(1)),
                    ("max", Value::Int(i64::from(u16::MAX))),
                ]
                .into_iter()
                .collect(),
            ),
        ],
        &[URL],
    );
    let client = strukt(
        "A client that may use the relays of the cluster.",
        vec![(
            DEVICE,
            typed(
                "string",
                "The client's device id, which signs the relay tokens of its endpoints.",
            ),
        )],
        &[DEVICE],
    );
    strukt(
        "The relays of the cluster, and who may use them.",
        vec![
            (SERVERS, map_of("The relay servers, by name.", server)),
            (
                ALLOWED_CLIENTS,
                map_of(
                    "Clients that may use the relays, besides those of filers and repos, under \
                     a name of the operator's choosing.",
                    client,
                ),
            ),
        ],
        &[],
    )
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;
    use schema::Schema;

    use super::*;

    fn map(entries: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
        entries.into_iter().collect()
    }

    fn addr(seed: u8) -> (EndpointId, Value) {
        let id = SecretKey::from_bytes(&[seed; 32]).public();
        (id, Value::try_from(&EndpointAddr::new(id)).unwrap())
    }

    fn device(seed: u8) -> DeviceKey {
        DeviceKey::from_secret(SecretKey::from_bytes(&[seed; 32]))
    }

    #[test]
    fn servers_read_back_and_bad_ones_are_skipped() {
        let server = Server {
            url: "https://relay.example.com".parse().unwrap(),
            quic_port: Some(7842),
        };
        let relays = map([(
            SERVERS,
            map([
                ("a", server.to_value()),
                ("b", map([(URL, "not a url".into())])),
                (
                    "c",
                    map([
                        (URL, "https://c.example.com".into()),
                        (QUIC_PORT, Value::Int(70000)),
                    ]),
                ),
            ]),
        )]);
        assert_eq!(
            servers(Some(&relays)),
            BTreeMap::from([("a".to_owned(), server.clone())])
        );
        let map = relay_map([&server], Some("t"));
        assert_eq!(
            map.get(&server.url).unwrap().auth_token.as_deref(),
            Some("t")
        );
    }

    #[test]
    fn servers_are_admitted_by_id_and_strangers_refused() {
        let (node, node_addr) = addr(1);
        let (filer, filer_addr) = addr(2);
        let (replica, replica_addr) = addr(3);
        let (stranger, _) = addr(4);
        let nodes = map([("k1", map([(NODE_ADDR, node_addr)]))]);
        let filers = map([(
            "vol",
            map([
                (ENDPOINT, filer_addr),
                (REPLICAS, map([("attic", map([(ENDPOINT, replica_addr)]))])),
            ]),
        )]);
        let admitted = Admitted::of([(NODES, &nodes), ("filers", &filers)]);
        let now = SystemTime::now();
        [node, filer, replica]
            .into_iter()
            .for_each(|id| assert_eq!(admitted.judge(id, None, now).unwrap(), Admission::Server));
        assert_eq!(
            admitted.label(replica, Admission::Server),
            Some("filers.vol.replicas.attic")
        );
        assert!(matches!(
            admitted.judge(stranger, None, now),
            Err(Refusal::NoToken)
        ));
    }

    #[test]
    fn a_client_is_admitted_by_a_token_of_an_allowed_device() {
        let (endpoint, _) = addr(9);
        let (laptop, phone) = (device(5), device(6));
        let relays = map([(
            ALLOWED_CLIENTS,
            map([("laptop", map([(DEVICE, laptop.id().to_string().into())]))]),
        )]);
        let repos = map([(
            "tool",
            map([(
                ALLOWED_CLIENTS,
                map([(
                    "phone",
                    service_ledger::client(phone.id(), lotus_auth::Mode::ReadOnly),
                )]),
            )]),
        )]);
        let admitted = Admitted::of([(NAMESPACE, &relays), ("repos", &repos)]);
        let now = SystemTime::now();
        for key in [&laptop, &phone] {
            let token = token(key, endpoint, now).unwrap();
            assert_eq!(
                admitted.judge(endpoint, Some(&token), now).unwrap(),
                Admission::Device(key.id())
            );
        }

        let outsider = device(7);
        let token = token(&outsider, endpoint, now).unwrap();
        assert!(matches!(
            admitted.judge(endpoint, Some(&token), now),
            Err(Refusal::NotAllowed(_))
        ));
    }

    #[test]
    fn a_token_is_bound_to_its_endpoint_and_to_relays() {
        let (endpoint, _) = addr(9);
        let (other, _) = addr(10);
        let laptop = device(5);
        let relays = map([(
            ALLOWED_CLIENTS,
            map([("laptop", map([(DEVICE, laptop.id().to_string().into())]))]),
        )]);
        let admitted = Admitted::of([(NAMESPACE, &relays)]);
        let now = SystemTime::now();

        let stolen = token(&laptop, endpoint, now).unwrap();
        assert!(matches!(
            admitted.judge(other, Some(&stolen), now),
            Err(Refusal::Delegation(AuthError::WrongEndpoint { .. }))
        ));
        let connection =
            lotus_auth::delegate(&laptop, endpoint, b"lotus-git/1", lotus_auth::TTL, now)
                .unwrap()
                .to_token()
                .unwrap();
        assert!(matches!(
            admitted.judge(endpoint, Some(&connection), now),
            Err(Refusal::Delegation(AuthError::WrongAlpn))
        ));
        let later = now + RELAY_TTL + Duration::from_secs(3600);
        let token = token(&laptop, endpoint, now).unwrap();
        assert!(matches!(
            admitted.judge(endpoint, Some(&token), later),
            Err(Refusal::Delegation(AuthError::Expired))
        ));
    }

    #[test]
    fn a_server_speaks_through_another_endpoint_with_a_token() {
        let gitd = device(2);
        let gitd_addr = Value::try_from(&EndpointAddr::new(gitd.id().public())).unwrap();
        let (helper, _) = addr(11);
        let repos = map([("tool", map([(ENDPOINT, gitd_addr)]))]);
        let admitted = Admitted::of([("repos", &repos)]);
        let now = SystemTime::now();
        let token = token(&gitd, helper, now).unwrap();
        assert_eq!(
            admitted.judge(helper, Some(&token), now).unwrap(),
            Admission::Device(gitd.id())
        );
    }

    #[test]
    fn a_removed_device_no_longer_holds() {
        let laptop = device(5);
        let (endpoint, _) = addr(9);
        let relays = map([(
            ALLOWED_CLIENTS,
            map([("laptop", map([(DEVICE, laptop.id().to_string().into())]))]),
        )]);
        let before = Admitted::of([(NAMESPACE, &relays)]);
        let after = Admitted::default();
        let admission = Admission::Device(laptop.id());
        assert!(before.holds(endpoint, admission));
        assert!(!after.holds(endpoint, admission));
    }

    #[test]
    fn the_schema_parses_and_accepts_what_the_model_writes() {
        let schema = Schema::parse(&schema()).unwrap();
        let server = Server {
            url: "https://relay.example.com".parse().unwrap(),
            quic_port: Some(7842),
        };
        let value = map([
            (SERVERS, map([("r1", server.to_value())])),
            (
                ALLOWED_CLIENTS,
                map([("laptop", map([(DEVICE, device(5).id().to_string().into())]))]),
            ),
        ]);
        schema.check(&value).unwrap();
    }
}
