//! The entries of a service namespace, and their format in the ledger. All
//! of this module is pure: it takes values and returns their meaning.

use std::collections::BTreeMap;

use iroh::{EndpointAddr, EndpointId};
use lotus_auth::{DeviceId, Mode};
use wire::{
    Subkey, SubkeyPath,
    msg::{ADDRS, NamespaceKey, Value},
};

use crate::Service;

/// The field of an entry that names the server of the item.
pub const ENDPOINT: &str = "endpoint";

/// The field of an entry that names the clients that can connect.
pub const ALLOWED_CLIENTS: &str = "allowed_clients";

/// The field of an entry that names the servers that hold a copy.
pub const REPLICAS: &str = "replicas";

/// The field of an allowed client that names its device.
pub const DEVICE: &str = "device";

/// The field of an allowed client that gives its mode.
pub const MODE: &str = "mode";

const READ_ONLY: &str = "ro";
const READ_WRITE: &str = "rw";

/// The key of the namespace of `S`.
pub fn namespace<S: Service>() -> NamespaceKey {
    NamespaceKey::try_new(S::NAMESPACE).expect("the namespace's name is static")
}

/// The path to `below` inside the entry of `name`. If `below` is empty, it
/// is the path of the entry.
pub fn entry_path<'a, S: Service>(
    name: &'a S::Name,
    below: impl IntoIterator<Item = &'a str>,
) -> SubkeyPath {
    SubkeyPath::try_new(
        std::iter::once(name.as_ref())
            .chain(below)
            .map(|key| Subkey::Key(key.to_owned()))
            .collect(),
    )
    .expect("the name is a segment")
}

/// The path of the schema of the namespace of `S` inside `_lotus_schema`.
pub fn schema_path<S: Service>() -> SubkeyPath {
    SubkeyPath::try_new(vec![Subkey::Key(S::NAMESPACE.to_owned())])
        .expect("one segment is not empty")
}

/// The server to which the ledger assigns an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// The ledger names no server.
    Unclaimed,
    /// The server at this address.
    Endpoint(EndpointAddr),
    /// The field contains a value that is not a valid address. Contains the
    /// reason, for an operator.
    Unreadable(String),
}

impl Claim {
    /// Returns true if the item is assigned to the server with endpoint id `id`.
    pub fn is(&self, id: EndpointId) -> bool {
        matches!(self, Claim::Endpoint(addr) if addr.id == id)
    }

    fn of(holder: &BTreeMap<String, Value>) -> Self {
        match holder.get(ENDPOINT) {
            None => Claim::Unclaimed,
            Some(endpoint) => EndpointAddr::try_from(endpoint)
                .map_or_else(|err| Claim::Unreadable(err.to_string()), Claim::Endpoint),
        }
    }
}

/// The permission of one device on an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub mode: Mode,
    /// The name of the client in the ledger, for logs. If the ledger lists
    /// the device under more than one name, this is the first name.
    pub name: String,
}

/// The devices that can connect to an item, from its `allowed_clients`.
///
/// An entry that is not valid grants nothing. A device that is listed under
/// more than one name gets the lowest mode of those names. Both rules prefer
/// to refuse.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowList(BTreeMap<DeviceId, Grant>);

impl AllowList {
    /// The permission of `device`. Returns `None` if `device` is not listed.
    pub fn grant(&self, device: DeviceId) -> Option<&Grant> {
        self.0.get(&device)
    }

    /// The listed devices and their grants.
    pub fn iter(&self) -> impl Iterator<Item = (&DeviceId, &Grant)> {
        self.0.iter()
    }

    /// Reads the `allowed_clients` map.
    ///
    /// An entry that is not valid grants nothing. A device that is listed
    /// under more than one name gets the lowest mode of those names. Both
    /// rules prefer to refuse.
    fn parse(item: &str, value: Option<&Value>) -> Self {
        let Some(Value::Map(clients)) = value else {
            return Self::default();
        };
        Self(clients.iter().fold(
            BTreeMap::new(),
            |mut allowed: BTreeMap<DeviceId, Grant>, (name, client)| {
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
                        tracing::warn!(item, client = %name, "ignoring an allowed client that does not read");
                    }
                }
                allowed
            },
        ))
    }
}

/// The entry of an allowed client, in the ledger format.
pub fn client(device: DeviceId, mode: Mode) -> Value {
    Value::from_iter([(DEVICE, device.to_z32()), (MODE, mode_value(mode))])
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
pub fn parse_client(client: &Value) -> Option<(DeviceId, Mode)> {
    let Value::Map(fields) = client else {
        return None;
    };
    let device = match fields.get(DEVICE) {
        Some(Value::String(id)) => id.parse().ok()?,
        _ => return None,
    };
    let mode = match fields.get(MODE) {
        Some(Value::String(mode)) => parse_mode(mode).ok()?,
        _ => return None,
    };
    Some((device, mode))
}

/// The ledger data about one item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub claim: Claim,
    pub allowed: AllowList,
    /// The server that each replica name is assigned to. `None` if the entry
    /// has no `replicas` map, which a nested write cannot add to.
    pub replicas: Option<BTreeMap<String, Claim>>,
}

impl Entry {
    /// Reads the entry of `name` from the value of the namespace of `S`.
    /// Returns `None` if the namespace does not list the item.
    pub fn find<S: Service>(namespace: Option<&Value>, name: &S::Name) -> Option<Self> {
        match namespace {
            Some(Value::Map(items)) => items
                .get(name.as_ref())
                .map(|entry| Self::parse(name.as_ref(), entry)),
            _ => None,
        }
    }

    /// Reads every entry of the namespace of `S` whose key is a valid name.
    pub fn all<S: Service>(namespace: Option<&Value>) -> BTreeMap<S::Name, Self> {
        let Some(Value::Map(items)) = namespace else {
            return BTreeMap::new();
        };
        items
            .iter()
            .filter_map(|(key, entry)| {
                key.parse::<S::Name>()
                    .ok()
                    .map(|name| (name, Self::parse(key, entry)))
            })
            .collect()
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

    /// Returns true if the ledger lists the server with endpoint id `id` as
    /// a replica of the item.
    pub fn is_replica(&self, id: EndpointId) -> bool {
        self.replicas().any(|(_, addr)| addr.id == id)
    }

    fn parse(item: &str, entry: &Value) -> Self {
        let Value::Map(fields) = entry else {
            return Self {
                claim: Claim::Unreadable("the entry is not a map".to_owned()),
                allowed: AllowList::default(),
                replicas: None,
            };
        };
        Self {
            claim: Claim::of(fields),
            allowed: AllowList::parse(item, fields.get(ALLOWED_CLIENTS)),
            replicas: match fields.get(REPLICAS) {
                Some(Value::Map(replicas)) => Some(
                    replicas
                        .iter()
                        .map(|(name, replica)| {
                            let held = match replica {
                                Value::Map(replica) => Claim::of(replica),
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

/// The entries of a namespace value, whatever their keys.
fn entries(namespace: &Value) -> impl Iterator<Item = &BTreeMap<String, Value>> {
    let items = match namespace {
        Value::Map(items) => Some(items),
        _ => None,
    };
    items
        .into_iter()
        .flat_map(|items| items.values())
        .filter_map(|entry| match entry {
            Value::Map(fields) => Some(fields),
            _ => None,
        })
}

/// The endpoint ids of every server that a namespace value names: those of
/// the items and those of their replicas. Values that do not read are
/// skipped.
pub fn endpoints(namespace: &Value) -> impl Iterator<Item = EndpointId> {
    entries(namespace).flat_map(|fields| {
        let replicas = match fields.get(REPLICAS) {
            Some(Value::Map(replicas)) => Some(replicas),
            _ => None,
        };
        std::iter::once(Claim::of(fields))
            .chain(
                replicas
                    .into_iter()
                    .flat_map(|replicas| replicas.values())
                    .filter_map(|replica| match replica {
                        Value::Map(replica) => Some(Claim::of(replica)),
                        _ => None,
                    }),
            )
            .filter_map(|claim| match claim {
                Claim::Endpoint(addr) => Some(addr.id),
                Claim::Unclaimed | Claim::Unreadable(_) => None,
            })
    })
}

/// The device ids of every allowed client that a namespace value lists, of
/// any item and at any mode. Values that do not read are skipped.
pub fn devices(namespace: &Value) -> impl Iterator<Item = DeviceId> {
    entries(namespace)
        .filter_map(|fields| match fields.get(ALLOWED_CLIENTS) {
            Some(Value::Map(clients)) => Some(clients),
            _ => None,
        })
        .flat_map(|clients| clients.values())
        .filter_map(|client| parse_client(client).map(|(device, _)| device))
}

/// The schema of the namespace of `S`, in the format of `_lotus_schema`.
pub fn schema<S: Service>() -> Value {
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
    let string = |description: &str| Value::Map(described("string", description));
    let (server, item) = (S::SERVER, S::ITEM);

    let transport = strukt(
        "One way to reach the endpoint.",
        [
            ("type", string("The transport: relay, ip or custom.")),
            ("addr", string("The address on that transport.")),
        ],
        &["type", "addr"],
    );
    let endpoint = |description: &str| {
        strukt(
            description,
            [
                (
                    wire::msg::ENDPOINT_ID,
                    string(&format!("The {server}'s iroh endpoint id.")),
                ),
                (
                    ADDRS,
                    with(
                        described(
                            "array",
                            &format!("Where the {server} is reachable, kept by the {server}."),
                        ),
                        [("items", transport.clone())],
                    ),
                ),
            ],
            &[wire::msg::ENDPOINT_ID, ADDRS],
        )
    };
    let replica = strukt(
        &format!("A {server} that holds a copy of the {item} and serves it read-only."),
        [(
            ENDPOINT,
            endpoint(&format!(
                "The replica. Written by the {server} that runs as this replica."
            )),
        )],
        &[ENDPOINT],
    );
    let client = strukt(
        "A client permitted to connect.",
        [
            (
                DEVICE,
                string("The client's device id, which signs for its endpoints."),
            ),
            (
                MODE,
                with(
                    described("string", "ro to read, rw to read and write."),
                    [("enum", [READ_ONLY, READ_WRITE].into_iter().collect())],
                ),
            ),
        ],
        &[DEVICE, MODE],
    );
    let entry = strukt(
        &format!("A {item} that a {server} serves."),
        [
            (
                ENDPOINT,
                endpoint(&format!(
                    "The {server} serving the {item}. Written by the {server} when it claims \
                     the {item}; clear it to let another {server} claim."
                )),
            ),
            (
                REPLICAS,
                with(
                    described(
                        "map",
                        &format!(
                            "The {server}s the {item} is copied to, by the name each runs under."
                        ),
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
        ]
        .into_iter()
        .chain(S::extra_fields()),
        &[],
    );
    with(
        described(
            "map",
            &format!("The {item}s that {server}s serve, by name."),
        ),
        [("values", entry)],
    )
}

#[cfg(test)]
mod tests {
    use schema::Schema;

    use super::*;

    #[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
    struct Things;

    impl Service for Things {
        type Name = String;
        const NAMESPACE: &'static str = "things";
        const TICKET_PREFIX: &'static str = "thing1";
        const SERVER: &'static str = "thinger";
        const ITEM: &'static str = "thing";
    }

    fn id(seed: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[seed; 32]).public()
    }

    fn device(seed: u8) -> DeviceId {
        DeviceId::from_public(id(seed))
    }

    fn client(seed: u8, mode: &str) -> Value {
        Value::from_iter([(DEVICE, device(seed).to_z32()), (MODE, mode.to_owned())])
    }

    fn clients(entries: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
        entries.into_iter().collect()
    }

    fn namespace_of(entry: Value) -> Value {
        Value::from_iter([("scratch", entry)])
    }

    fn find(entry: Value) -> Entry {
        Entry::find::<Things>(Some(&namespace_of(entry)), &"scratch".to_owned()).unwrap()
    }

    #[test]
    fn the_schema_parses() {
        Schema::parse(&schema::<Things>()).unwrap();
    }

    #[test]
    fn the_schema_admits_what_a_server_and_an_operator_write() {
        let addr = EndpointAddr::from_parts(
            id(1),
            [iroh::TransportAddr::Ip("192.0.2.1:4433".parse().unwrap())],
        );
        let entry = Value::Map(BTreeMap::from([
            (ENDPOINT.to_owned(), Value::try_from(&addr).unwrap()),
            (
                ALLOWED_CLIENTS.to_owned(),
                clients([("laptop", client(2, "rw"))]),
            ),
        ]));

        Schema::parse(&schema::<Things>())
            .unwrap()
            .check(&namespace_of(entry))
            .unwrap();
    }

    #[test]
    fn the_schema_refuses_an_unknown_mode() {
        let entry =
            Value::from_iter([(ALLOWED_CLIENTS, clients([("laptop", client(2, "admin"))]))]);
        assert!(
            Schema::parse(&schema::<Things>())
                .unwrap()
                .check(&namespace_of(entry))
                .is_err()
        );
    }

    #[test]
    fn an_entry_reads_its_replicas() {
        let replica = |seed| {
            Value::from_iter([(
                ENDPOINT,
                Value::try_from(&EndpointAddr::new(id(seed))).unwrap(),
            )])
        };
        let entry = find(Value::from_iter([(
            REPLICAS,
            Value::from_iter([("attic", replica(5)), ("broken", Value::from("over there"))]),
        )]));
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
    fn an_unlisted_item_has_no_entry() {
        assert_eq!(Entry::find::<Things>(None, &"scratch".to_owned()), None);
        assert_eq!(
            Entry::find::<Things>(
                Some(&namespace_of(Value::Map(BTreeMap::new()))),
                &"other".to_owned()
            ),
            None
        );
    }

    #[test]
    fn an_entry_reads_its_claim_and_clients() {
        let entry = find(Value::Map(BTreeMap::from([
            (
                ENDPOINT.to_owned(),
                Value::try_from(&EndpointAddr::new(id(1))).unwrap(),
            ),
            (
                ALLOWED_CLIENTS.to_owned(),
                clients([("laptop", client(2, "rw")), ("ci", client(3, "ro"))]),
            ),
        ])));
        assert!(entry.claim.is(id(1)));
        assert!(!entry.claim.is(id(2)));
        assert_eq!(
            entry.allowed.grant(device(2)).unwrap().mode,
            Mode::ReadWrite
        );
        assert_eq!(entry.allowed.grant(device(3)).unwrap().mode, Mode::ReadOnly);
        assert_eq!(entry.allowed.grant(device(4)), None);
    }

    #[test]
    fn an_entry_without_an_endpoint_is_unclaimed() {
        let entry = find(Value::from_iter([(ALLOWED_CLIENTS, clients([]))]));
        assert_eq!(entry.claim, Claim::Unclaimed);
    }

    #[test]
    fn an_endpoint_that_does_not_read_is_nobodys() {
        let entry = find(Value::from_iter([(ENDPOINT, "over there")]));
        assert!(matches!(entry.claim, Claim::Unreadable(_)));
        assert!(!entry.claim.is(id(1)));
    }

    #[test]
    fn a_client_listed_twice_gets_the_lesser_grant() {
        let entry = find(Value::from_iter([(
            ALLOWED_CLIENTS,
            clients([("a", client(2, "rw")), ("b", client(2, "ro"))]),
        )]));
        assert_eq!(entry.allowed.grant(device(2)).unwrap().mode, Mode::ReadOnly);
    }

    #[test]
    fn a_client_that_does_not_read_is_not_allowed() {
        let entry = find(Value::from_iter([(
            ALLOWED_CLIENTS,
            clients([
                ("bad-id", Value::from_iter([(DEVICE, "nope"), (MODE, "rw")])),
                ("bad-mode", client(3, "admin")),
                ("good", client(4, "ro")),
            ]),
        )]));
        assert_eq!(entry.allowed.grant(device(3)), None);
        assert_eq!(entry.allowed.grant(device(4)).unwrap().mode, Mode::ReadOnly);
    }

    #[test]
    fn the_servers_and_devices_of_a_namespace_are_listed() {
        let namespace = Value::from_iter([
            (
                "a",
                Value::Map(BTreeMap::from([
                    (
                        ENDPOINT.to_owned(),
                        Value::try_from(&EndpointAddr::new(id(1))).unwrap(),
                    ),
                    (
                        REPLICAS.to_owned(),
                        Value::from_iter([(
                            "attic",
                            Value::from_iter([(
                                ENDPOINT,
                                Value::try_from(&EndpointAddr::new(id(2))).unwrap(),
                            )]),
                        )]),
                    ),
                    (
                        ALLOWED_CLIENTS.to_owned(),
                        clients([("laptop", client(3, "ro"))]),
                    ),
                ])),
            ),
            ("b", Value::from("junk")),
        ]);
        let servers: Vec<_> = endpoints(&namespace).collect();
        assert_eq!(servers, [id(1), id(2)]);
        let listed: Vec<_> = devices(&namespace).collect();
        assert_eq!(listed, [device(3)]);
    }

    #[test]
    fn all_entries_with_valid_names_are_read() {
        let namespace =
            Value::from_iter([("a", Value::from_iter([(ALLOWED_CLIENTS, clients([]))]))]);
        let all = Entry::all::<Things>(Some(&namespace));
        assert_eq!(all.keys().collect::<Vec<_>>(), ["a"]);
    }
}
