# Lotus, the ledger

Lotus is a distributed ledger for configuration and control data that changes slowly. The
ledger is a chain of signed messages. Each node sends new messages to all online nodes over
iroh.

Lotus is similar to etcd, but slower and with higher integrity:

- Each change is a signed message. Each node verifies the signatures.
- If two nodes write at the same time, the chain forks. Each node selects the same path: the
  path with the most signature weight.
- If a node is compromised, you can rewrite the history from the last message that you trust.
  This is possible only if compaction has not removed that message.

The services of iroh-lotus keep their configuration in the ledger. See
[services.md](services.md).

## The binaries

| Binary | What it does |
|--------|--------------|
| `lotusd` | The daemon. It holds the chain, syncs with the other nodes and serves the control socket. |
| `lotusctl` | The command line client. It reads and writes values through the control socket. |
| `lotusweb` | A web page to browse and edit values. It uses the control socket. |

`lotusctl` and `lotusweb` find the socket in the state directory of the user. If that
directory does not exist, they use `/var/lib/lotus`. Use `--state-dir` or `LOTUS_STATE_DIR` to
give a different directory.

## Make a cluster

On the first node:

```sh
lotusd init
lotusd run
```

On a node of the cluster, make an invite for each new node:

```sh
lotusctl invite
```

On the new node:

```sh
lotusd bootstrap lotus1...
lotusd run
```

An invite is valid for one node and for a short time. It is a credential, so keep it secret.

`lotusctl status` shows this node, its address, and the connection state of each peer.

## Read and write values

The data is JSON documents in _namespaces_.

```sh
# Set the `web` namespace to an object
lotusctl set web '{"port": 443, "hosts": ["a.example"], "replicas": 3}'

lotusctl get web         # Read the whole `web` namespace
lotusctl len web hosts   # Count the entries at the path `hosts`
lotusctl keys web        # List the keys of the namespace

lotusctl get web port    # Read the value at the path `port`
```

```
head   dea1db8d…
value  443
```

Make each write as narrow as possible. Other nodes and services write at the same time. If you
write a whole namespace from an old read, you remove their changes. Write one field, or use
`append` and `increment`:

```sh
lotusctl set web port 8443               # replace one key
lotusctl append web hosts '"b.example"'  # append to an array
lotusctl increment web replicas 2        # add to an integer; a negative value subtracts
```

A nested write does not make the missing parents of its path. If the parent does not exist,
write the parent as a map that contains the value.

There are two ways to remove data:

```sh
lotusctl unset web port                           # remove the key `port` and its value
lotusctl unset web                                # remove the whole `web` namespace
lotusctl delete web hosts --where '="b.example"'  # remove each entry that matches
```

A public key is a different type of value. Write it as `ed25519:` and 64 hex digits. Also
give the weight of its signatures:

```sh
lotusctl set-key web signer ed25519:3b6a27bc… --weight 1 --meta operator=alice
```

To show changes until you stop the command:

```sh
lotusctl watch web
```

```
changed  e3e6d2c3… -> 5e0475c7…
  web  port
```

To show the chain of messages:

```sh
lotusctl chain --limit 10
```

Each command accepts `--format json`, for scripts.

## Forks and lost writes

If two nodes write onto the same message, the chain forks. Each node keeps one branch, and
the writes on the other branch are lost: no node applies them again. A message that is in
the log of a node but not on its chain is an *orphan*.

A node reports each lost write:

- `lotusd` logs the warning `a write is lost` for each orphan, with the message, its signers
  and the namespace that it wrote. `own=true` means that this node signed it.
- `lotusctl status` and the peers page of `lotusweb` show the number of orphans.
- `lotusctl chain --orphans` prints the orphans.

To recover a lost write, read what the orphan wrote and write it again. A node keeps an
orphan until compaction removes the messages around it.

```sh
lotusctl chain --orphans
```

```
1 orphan on /var/lib/lotus/local.sock

5e0475c7…
   prev           e3e6d2c3…
   message        set namespace web
   value          {"port": 8080}
   verification   all matched, weight 2
   signed by      cffddc5c…
```

A node writes its own address to the ledger when the address changes. It writes only while
it has a connection on which it synced with another node. Thus a node that was offline (for
example, a laptop that was asleep) gets the messages of one node before it writes, and does
not fork the chain below the messages that it missed. While no other node
is reachable, `lotusctl status` shows `listing    waiting to sync with a peer`, and the
ledger keeps the old address. The other nodes still find the node through its endpoint id.

If the other nodes are gone permanently, remove their entries from `_lotus_nodes`. A node
that lists no other node writes its address immediately.

## Schemas

The `_lotus_schema` namespace maps a namespace name to a schema. The ledger refuses each write
that does not agree with the schema of its namespace. The services install the schemas of
their namespaces when they start.

## The web view

`lotusweb` shows the namespaces in a sidebar. You move through a namespace as in a file
browser. If a namespace has a schema, the page shows the type and the description of each
field, and gives a form for each value. The sidebar also links to two pages: the chain of
messages (as `lotusctl chain`) and the peers of this node (as `lotusctl status`).

```sh
lotusweb                          # http://127.0.0.1:8080
lotusweb --listen 0.0.0.0:8080    # only behind a proxy that authenticates
```

Each page can write to the ledger with the key of this node. Keep it on loopback, or put it
behind a proxy that authenticates.

## Compaction

Each node removes old messages every hour. It always keeps:

- the newest `--keep-envelopes` messages (default 32).
- each message that is younger than `_lotus_min_keep_minutes` on this node.
- the roots of invites that are not used yet.

`lotusctl compact` does the same immediately.

A node that is offline for longer than the cluster keeps history cannot sync again. It must
join again with a new invite.

## Use lotus from a program

`lotus-sdk` is a Rust API to read, write and watch values through the control socket.

```rust
use lotus_sdk::{Client, NamespaceKey, Value, WatchEvent, WatchSelector};

let client = Client::discover()?;
let web = NamespaceKey::try_new("web")?;

client.set(web.clone(), "port".parse()?, 8080).await?;
let at = client.read(web.clone(), None).await?;
println!("{:?} at {}", at.value, at.head.to_hex().as_ref());

let mut watch = client.watch(WatchSelector::Namespace(web)).await?;
while let Some(WatchEvent::Changed(changed)) = watch.next().await? {
    println!("moved to {}", changed.head.to_hex().as_ref());
}
```

## Network settings

`lotusd run` has these network options:

- `--relay`: the relays that the node uses. `n0` is the public n0 relays. `none` is direct
  connections only. `ledger` is the relays that `relayd` lists in the ledger
  (see [relay.md](relay.md)). A URL is one relay that you run.
- `--bind`: the address of the UDP socket. Give one IP family to use only that family.
- `--advertise IP:PORT`: an address that the node cannot find itself, such as a forwarded
  port. The node puts it in its ledger listing and in its invites.
