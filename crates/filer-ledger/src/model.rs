//! The ledger data about volumes, and its format in the ledger.
//!
//! The `filers` namespace maps the name of a volume to its entry:
//!
//! ```text
//! filers.<volume>:
//!   endpoint:        { endpoint_id, addrs: [{ type, addr }] }   # the filer serving it
//!   allowed_clients: { <name>: { endpoint_id, mode: ro | rw } } # an operator's, or an enrolled client's
//!   replicas:        { <name>: { endpoint: { endpoint_id, addrs } } } # the filers holding a copy
//! ```
//!
//! `endpoint` is an iroh address, in the same format as in `_lotus_nodes`.
//! The filer that serves the volume copies it to each replica. A replica
//! serves its copy read-only, and writes its own entry under `replicas`.
//! All of this module is pure: it takes values and returns their meaning.

use std::collections::BTreeMap;

use filer_proto::{Mode, VolumeName};
use iroh::{EndpointAddr, EndpointId};
use lotus_sdk::{NamespaceKey, Subkey, SubkeyPath, Value, wire::msg::ADDRS};

/// The namespace that lists the volumes.
pub const NAMESPACE: &str = "filers";

/// The field of an entry that names the filer that serves the volume.
pub const ENDPOINT: &str = "endpoint";

/// The field of an entry that names the clients that can connect.
pub const ALLOWED_CLIENTS: &str = "allowed_clients";

/// The field of an entry that names the filers that hold a copy.
pub const REPLICAS: &str = "replicas";

/// The field of an allowed client that names its endpoint.
pub const ENDPOINT_ID: &str = "endpoint_id";

/// The field of an allowed client that gives its mode.
pub const MODE: &str = "mode";

const READ_ONLY: &str = "ro";
const READ_WRITE: &str = "rw";

/// The key of the namespace that lists the volumes.
pub fn namespace() -> NamespaceKey {
    NamespaceKey::try_new(NAMESPACE).expect("the namespace's name is static")
}

/// The path to `below` inside the entry of `volume`. If `below` is empty, it
/// is the path of the entry.
pub fn entry_path<'a>(
    volume: &'a VolumeName,
    below: impl IntoIterator<Item = &'a str>,
) -> SubkeyPath {
    SubkeyPath::try_new(
        std::iter::once(volume.as_str())
            .chain(below)
            .map(|key| Subkey::Key(key.to_owned()))
            .collect(),
    )
    .expect("the volume's name is a segment")
}

/// The path of the schema of the `filers` namespace inside `_lotus_schema`.
pub fn entry_schema_path() -> SubkeyPath {
    SubkeyPath::try_new(vec![Subkey::Key(NAMESPACE.to_owned())]).expect("one segment is not empty")
}

/// The filer to which the ledger assigns a volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// The ledger names no filer.
    Unclaimed,
    /// The filer at this address.
    Endpoint(EndpointAddr),
    /// The field for the filer contains a value that is not a valid address.
    /// Contains the reason, for an operator.
    Unreadable(String),
}

impl Claim {
    /// Returns true if the volume is assigned to the filer with endpoint id `id`.
    pub fn is(&self, id: EndpointId) -> bool {
        matches!(self, Claim::Endpoint(addr) if addr.id == id)
    }
}

/// The permission of one client on a volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub mode: Mode,
    /// The name of the client in the ledger, for logs. If the ledger lists
    /// the client under more than one name, this is the first name.
    pub name: String,
}

/// The clients that can connect to a volume, by the endpoint id that iroh
/// authenticates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowList(BTreeMap<EndpointId, Grant>);

impl AllowList {
    /// The permission of `client`. Returns `None` if `client` is not listed.
    pub fn grant(&self, client: EndpointId) -> Option<&Grant> {
        self.0.get(&client)
    }

    /// Reads the `allowed_clients` map.
    ///
    /// An entry that is not valid grants nothing. A client that is listed
    /// under more than one name gets the lowest mode of those names. Both
    /// rules prefer to refuse.
    fn parse(volume: &str, value: Option<&Value>) -> Self {
        let Some(Value::Map(clients)) = value else {
            return Self::default();
        };
        Self(clients.iter().fold(
            BTreeMap::new(),
            |mut allowed: BTreeMap<EndpointId, Grant>, (name, client)| {
                match parse_client(client) {
                    Some((id, mode)) => {
                        allowed
                            .entry(id)
                            .and_modify(|grant| grant.mode = grant.mode.min(mode))
                            .or_insert_with(|| Grant {
                                mode,
                                name: name.clone(),
                            });
                    }
                    None => {
                        tracing::warn!(volume, client = %name, "ignoring an allowed client that does not read");
                    }
                }
                allowed
            },
        ))
    }
}

/// The entry of an allowed client, in the ledger format.
pub fn client(id: EndpointId, mode: Mode) -> Value {
    Value::from_iter([(ENDPOINT_ID, id.to_z32()), (MODE, mode_value(mode))])
}

/// A mode, in the format of the entry of an allowed client.
pub fn mode_value(mode: Mode) -> String {
    match mode {
        Mode::ReadOnly => READ_ONLY,
        Mode::ReadWrite => READ_WRITE,
    }
    .to_owned()
}

/// Reads a mode in the format of the entry of an allowed client: `ro` or `rw`.
pub fn parse_mode(text: &str) -> Result<Mode, String> {
    match text {
        READ_ONLY => Ok(Mode::ReadOnly),
        READ_WRITE => Ok(Mode::ReadWrite),
        _ => Err(format!(
            "`{text}` is not a mode: {READ_ONLY} or {READ_WRITE}"
        )),
    }
}

/// Reads the entry of one allowed client. Returns `None` if the entry is not valid.
pub fn parse_client(client: &Value) -> Option<(EndpointId, Mode)> {
    let Value::Map(fields) = client else {
        return None;
    };
    let id = match fields.get(ENDPOINT_ID) {
        Some(Value::String(id)) => EndpointId::from_z32(id).ok()?,
        _ => return None,
    };
    let mode = match fields.get(MODE) {
        Some(Value::String(mode)) => parse_mode(mode).ok()?,
        _ => return None,
    };
    Some((id, mode))
}

/// The ledger data about one volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub claim: Claim,
    pub allowed: AllowList,
    /// The filer that each replica name is assigned to. `None` if the entry
    /// has no `replicas` map, which a nested write cannot add to.
    pub replicas: Option<BTreeMap<String, Claim>>,
}

impl Entry {
    /// Reads the entry of `volume` from the value of the `filers` namespace.
    /// Returns `None` if the namespace does not list the volume.
    pub fn find(namespace: Option<&Value>, volume: &VolumeName) -> Option<Self> {
        match namespace {
            Some(Value::Map(volumes)) => volumes
                .get(volume.as_str())
                .map(|entry| Self::parse(volume.as_str(), entry)),
            _ => None,
        }
    }

    /// The replicas that the ledger lists with an address, by name.
    pub fn replicas(&self) -> impl Iterator<Item = (&str, &EndpointAddr)> {
        self.replicas
            .iter()
            .flatten()
            .filter_map(|(name, claim)| match claim {
                Claim::Endpoint(addr) => Some((name.as_str(), addr)),
                Claim::Unclaimed | Claim::Unreadable(_) => None,
            })
    }

    /// Returns true if the ledger lists the filer with endpoint id `id` as
    /// a replica of the volume.
    pub fn is_replica(&self, id: EndpointId) -> bool {
        self.replicas().any(|(_, addr)| addr.id == id)
    }

    fn parse(volume: &str, entry: &Value) -> Self {
        let Value::Map(fields) = entry else {
            return Self {
                claim: Claim::Unreadable("the entry is not a map".to_owned()),
                allowed: AllowList::default(),
                replicas: None,
            };
        };
        let claim = |holder: &BTreeMap<String, Value>| match holder.get(ENDPOINT) {
            None => Claim::Unclaimed,
            Some(endpoint) => EndpointAddr::try_from(endpoint)
                .map_or_else(|err| Claim::Unreadable(err.to_string()), Claim::Endpoint),
        };
        Self {
            claim: claim(fields),
            allowed: AllowList::parse(volume, fields.get(ALLOWED_CLIENTS)),
            replicas: match fields.get(REPLICAS) {
                Some(Value::Map(replicas)) => Some(
                    replicas
                        .iter()
                        .map(|(name, replica)| {
                            let held = match replica {
                                Value::Map(replica) => claim(replica),
                                _ => Claim::Unreadable("the replica is not a map".to_owned()),
                            };
                            (name.clone(), held)
                        })
                        .collect(),
                ),
                _ => None,
            },
        }
    }
}

/// The schema of the `filers` namespace, in the format of `_lotus_schema`.
pub fn schema() -> Value {
    fn described(kind: &str, description: &str) -> BTreeMap<String, Value> {
        BTreeMap::from([
            ("type".to_owned(), Value::from(kind)),
            ("description".to_owned(), Value::from(description)),
        ])
    }
    fn with(
        mut schema: BTreeMap<String, Value>,
        keywords: impl IntoIterator<Item = (&'static str, Value)>,
    ) -> Value {
        schema.extend(
            keywords
                .into_iter()
                .map(|(keyword, value)| (keyword.to_owned(), value)),
        );
        Value::Map(schema)
    }
    fn strukt(
        description: &str,
        fields: impl IntoIterator<Item = (&'static str, Value)>,
        required: &[&str],
    ) -> Value {
        with(
            described("struct", description),
            [
                ("fields", fields.into_iter().collect()),
                ("required", required.iter().copied().collect()),
            ],
        )
    }
    let string = |description| Value::Map(described("string", description));

    let transport = strukt(
        "One way to reach the endpoint.",
        [
            ("type", string("The transport: relay, ip or custom.")),
            ("addr", string("The address on that transport.")),
        ],
        &["type", "addr"],
    );
    let endpoint = |description| {
        strukt(
            description,
            [
                (ENDPOINT_ID, string("The filer's iroh endpoint id.")),
                (
                    ADDRS,
                    with(
                        described("array", "Where the filer is reachable, kept by filerd."),
                        [("items", transport.clone())],
                    ),
                ),
            ],
            &[ENDPOINT_ID, ADDRS],
        )
    };
    let replica = strukt(
        "A filer that holds a copy of the volume and serves it read-only.",
        [(
            ENDPOINT,
            endpoint("The replica. Written by filerd when it runs as this replica."),
        )],
        &[ENDPOINT],
    );
    let client = strukt(
        "A client permitted to connect.",
        [
            (ENDPOINT_ID, string("The client's iroh endpoint id.")),
            (
                MODE,
                with(
                    described("string", "ro to read, rw to read and write."),
                    [("enum", [READ_ONLY, READ_WRITE].into_iter().collect())],
                ),
            ),
        ],
        &[ENDPOINT_ID, MODE],
    );
    let volume = strukt(
        "A volume a filer serves.",
        [
            (
                ENDPOINT,
                endpoint(
                    "The filer serving the volume. Written by filerd when it claims the volume; \
                     clear it to let another filer claim.",
                ),
            ),
            (
                REPLICAS,
                with(
                    described(
                        "map",
                        "The filers the volume is copied to, by the name each runs under.",
                    ),
                    [("values", replica)],
                ),
            ),
            (
                ALLOWED_CLIENTS,
                with(
                    described(
                        "map",
                        "Who may connect, under a name of the operator's choosing.",
                    ),
                    [("values", client)],
                ),
            ),
        ],
        &[],
    );
    with(
        described("map", "Volumes served by filerd, by name."),
        [("values", volume)],
    )
}

#[cfg(test)]
mod tests {
    use lotus_sdk::Schema;

    use super::*;

    fn id(seed: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[seed; 32]).public()
    }

    fn volume(name: &str) -> VolumeName {
        VolumeName::try_new(name).unwrap()
    }

    fn client(id: EndpointId, mode: &str) -> Value {
        Value::from_iter([(ENDPOINT_ID, id.to_z32()), (MODE, mode.to_owned())])
    }

    fn clients(entries: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
        entries.into_iter().collect()
    }

    fn namespace_of(entry: Value) -> Value {
        Value::from_iter([("scratch", entry)])
    }

    #[test]
    fn the_schema_parses() {
        Schema::parse(&schema()).unwrap();
    }

    #[test]
    fn the_schema_admits_what_filerd_and_an_operator_write() {
        let addr = EndpointAddr::from_parts(
            id(1),
            [iroh::TransportAddr::Ip("192.0.2.1:4433".parse().unwrap())],
        );
        let entry = Value::Map(BTreeMap::from([
            (ENDPOINT.to_owned(), Value::try_from(&addr).unwrap()),
            (
                ALLOWED_CLIENTS.to_owned(),
                clients([("laptop", client(id(2), "rw"))]),
            ),
        ]));

        Schema::parse(&schema())
            .unwrap()
            .check(&namespace_of(entry))
            .unwrap();
    }

    #[test]
    fn an_entry_reads_its_replicas() {
        let replica = |seed| {
            Value::from_iter([(
                ENDPOINT,
                Value::try_from(&EndpointAddr::new(id(seed))).unwrap(),
            )])
        };
        let entry = Value::from_iter([(
            REPLICAS,
            Value::from_iter([("attic", replica(5)), ("broken", Value::from("over there"))]),
        )]);
        Schema::parse(&schema())
            .unwrap()
            .check(&namespace_of(Value::from_iter([(
                REPLICAS,
                Value::from_iter([("attic", replica(5))]),
            )])))
            .unwrap();

        let entry = Entry::find(Some(&namespace_of(entry)), &volume("scratch")).unwrap();
        assert!(entry.is_replica(id(5)));
        assert!(!entry.is_replica(id(6)));
        let listed: Vec<&str> = entry.replicas().map(|(name, _)| name).collect();
        assert_eq!(listed, ["attic"]);
        assert!(matches!(
            entry.replicas.unwrap()["broken"],
            Claim::Unreadable(_)
        ));
    }

    #[test]
    fn the_schema_refuses_an_unknown_mode() {
        let entry = Value::from_iter([(
            ALLOWED_CLIENTS,
            clients([("laptop", client(id(2), "admin"))]),
        )]);

        assert!(
            Schema::parse(&schema())
                .unwrap()
                .check(&namespace_of(entry))
                .is_err()
        );
    }

    #[test]
    fn an_unlisted_volume_has_no_entry() {
        assert_eq!(Entry::find(None, &volume("scratch")), None);
        assert_eq!(
            Entry::find(
                Some(&namespace_of(Value::Map(BTreeMap::new()))),
                &volume("other")
            ),
            None
        );
    }

    #[test]
    fn an_entry_reads_its_claim_and_clients() {
        let addr = EndpointAddr::new(id(1));
        let entry = Value::Map(BTreeMap::from([
            (ENDPOINT.to_owned(), Value::try_from(&addr).unwrap()),
            (
                ALLOWED_CLIENTS.to_owned(),
                clients([("laptop", client(id(2), "rw")), ("ci", client(id(3), "ro"))]),
            ),
        ]));

        let entry = Entry::find(Some(&namespace_of(entry)), &volume("scratch")).unwrap();
        assert!(entry.claim.is(id(1)));
        assert!(!entry.claim.is(id(2)));
        assert_eq!(entry.allowed.grant(id(2)).unwrap().mode, Mode::ReadWrite);
        assert_eq!(entry.allowed.grant(id(3)).unwrap().mode, Mode::ReadOnly);
        assert_eq!(entry.allowed.grant(id(4)), None);
    }

    #[test]
    fn an_entry_without_an_endpoint_is_unclaimed() {
        let entry = Value::from_iter([(ALLOWED_CLIENTS, clients([]))]);
        let entry = Entry::find(Some(&namespace_of(entry)), &volume("scratch")).unwrap();
        assert_eq!(entry.claim, Claim::Unclaimed);
    }

    #[test]
    fn an_endpoint_that_does_not_read_is_nobodys() {
        let entry = Value::from_iter([(ENDPOINT, "over there")]);
        let entry = Entry::find(Some(&namespace_of(entry)), &volume("scratch")).unwrap();
        assert!(matches!(entry.claim, Claim::Unreadable(_)));
        assert!(!entry.claim.is(id(1)));
    }

    #[test]
    fn a_client_listed_twice_gets_the_lesser_grant() {
        let entry = Value::from_iter([(
            ALLOWED_CLIENTS,
            clients([("a", client(id(2), "rw")), ("b", client(id(2), "ro"))]),
        )]);
        let entry = Entry::find(Some(&namespace_of(entry)), &volume("scratch")).unwrap();
        assert_eq!(entry.allowed.grant(id(2)).unwrap().mode, Mode::ReadOnly);
    }

    #[test]
    fn a_client_that_does_not_read_is_not_allowed() {
        let entry = Value::from_iter([(
            ALLOWED_CLIENTS,
            clients([
                (
                    "bad-id",
                    Value::from_iter([(ENDPOINT_ID, "nope"), (MODE, "rw")]),
                ),
                ("bad-mode", client(id(3), "admin")),
                ("good", client(id(4), "ro")),
            ]),
        )]);
        let entry = Entry::find(Some(&namespace_of(entry)), &volume("scratch")).unwrap();
        assert_eq!(entry.allowed.grant(id(3)), None);
        assert_eq!(entry.allowed.grant(id(4)).unwrap().mode, Mode::ReadOnly);
    }
}
