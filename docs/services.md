# How the services work

The file server (`filerd`), the git server (`gitd`) and the relay (`relayd`) use one model.
This page describes that model. Each service page gives the commands:
[files.md](files.md), [git.md](git.md) and [relay.md](relay.md).

## Servers, items and namespaces

A service serves _items_. Each item has an entry in a namespace of the ledger:

| Service | Item | Entry |
|---------|------|-------|
| `filerd` | volume | `filers.<volume>` |
| `gitd` | repository | `repos.<repository>` |

Each entry has three fields:

```json
{
  "endpoint": {
    "endpoint_id": "<z-base-32 id>",
    "addrs": [
      { "type": "relay", "addr": "https://relay.example/" },
      { "type": "ip", "addr": "192.0.2.1:4433" }
    ]
  },
  "allowed_clients": {
    "laptop": { "device": "<device id>", "mode": "rw" },
    "phone":  { "device": "<device id>", "mode": "ro" }
  },
  "replicas": {
    "attic": { "endpoint": { "endpoint_id": "…", "addrs": [] } }
  }
}
```

- `endpoint` is the server of the item. The server writes it.
- `allowed_clients` is the devices that can use the item, each under a name. An operator
  writes it, or a client writes its own entry with `enroll`.
- `replicas` is the servers that hold a copy of the item. Each replica writes its own entry.

A server reaches the ledger only through the `lotusd` on the same machine. Thus every server
machine is also a node of the cluster.

## Claims

When a server starts, it claims each of its items that no server has claimed. It writes its
address into `endpoint`. When its address changes and stays the same for the settle time
(`--settle`), it writes the new address.

A server never changes the claim of a different server. To move an item to a new server, start
the new server one time with `--takeover`. The server identity is its endpoint key, in its
state directory. If you lose the key, the server starts as a new server, and needs
`--takeover`.

## Devices

A client has a long-lived **device key**. It makes the key on first use and keeps it in a file
with mode `0600`. Each command prints the id of its key:

```sh
lotusfs id
lotus-git id
lotusfsweb id
```

Each client process uses a new endpoint key. The device key signs a short-lived
_delegation_ to that endpoint. The server checks the delegation, then judges the device. Thus:

- One device can run many processes at the same time.
- A stolen delegation is not usable. It is bound to an endpoint key that does not leave the
  process.

To give a device access, list its id under `allowed_clients` with a mode:

- `ro`: read only.
- `rw`: read and write.

If one device is listed under two names, it gets the lower mode.

### Enroll

A client on a machine of the cluster can list itself:

```sh
lotusfs enroll default --mode rw
lotus-git enroll org/tool --mode rw
```

`enroll` uses the hostname as the name. Use `--name` to give a different name. If the device
is already listed, `enroll` keeps its names and sets the mode. `enroll` does not take a name
that another device uses.

Anyone who can open the control socket can enroll. Control who can open the socket.

### List a device by hand

On a node, write one entry. Do not write the whole map, because other writers change it too:

```sh
lotusctl set filers default.allowed_clients.toms-laptop \
  '{"device": "<the id that the client printed>", "mode": "rw"}'
```

A nested write does not make missing parents. If the item has no `allowed_clients` yet, write
`default.allowed_clients` as a map that contains the entry.

## Changes apply immediately

Each server follows its namespace. When you remove a device, or change it from `rw` to `ro`,
the server disconnects that device. A device that keeps its access, or gets more access, stays
connected.

## When lotusd stops

- A server keeps the last ledger data that it read. It continues to admit clients with that
  data, and logs a warning. A server that has never read the ledger admits nobody.
- A client that names an item finds the server in the ledger. If `lotusd` does not answer,
  the client uses the last address that it found. If the ledger refuses the client, the client
  does not use the old address.

## Tickets

A client that is not on a cluster machine cannot read the ledger. It uses a ticket instead of
a name. A ticket is one word that contains the item name and the server address:

```sh
lotusfs ticket default        # lotusfs1…
lotus-git ticket org/tool     # lotusgit1…
```

A ticket is not a secret. The server admits a client by its device id, not by its ticket. A
ticket contains the address at the time that you made it. If the server moves, make a new
ticket.

## Replicas

A replica is a second server that holds a copy of an item. Start it with `--replica`. It lists
itself under `replicas.<name>` of the item. The name is the hostname, or `--replica-name`.

The server of the item copies the item to each listed replica:

- when it starts,
- when the list of replicas changes,
- at each `--mirror-interval` (default 300 seconds),
- for git, also after each push.

A replica gives read-write access only to the server of the item. It gives the allowed clients
read-only access. A replica is a copy, not a backup: when a file is deleted on the server, the
next copy deletes it on the replica.

## Relays

Each service binary has a `--relay` option:

| Value | Meaning |
|-------|---------|
| `n0` | The public n0 relays. This is the default. |
| `none` | Direct connections only. |
| `ledger` | The relays that `relays.servers` lists. See [relay.md](relay.md). |
| a URL | One relay that you run. |

With `ledger`, the endpoint follows the list in the ledger. A client also sends a relay token
from its device, so that `relayd` admits it.

With every value, a client sends a relay token to the relays that the address of a server names,
before it dials the server. Thus a client always reaches a server that uses a `relayd`.
