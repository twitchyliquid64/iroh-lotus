# Relay: relayd

An iroh relay forwards traffic between two endpoints when they cannot connect directly. By
default, all binaries use the public n0 relays. `relayd` runs your own relay. It admits only
the endpoints that your ledger knows.

Read [services.md](services.md) first. It tells how devices and the `--relay` setting work.

## What relayd admits

`relayd` admits two types of endpoint:

- **Servers, by endpoint id.** These are the nodes in `_lotus_nodes`, and the servers and
  replicas in `filers` and `repos`.
- **Clients, by relay token.** A token is a delegation from a device to the endpoint that
  connects. relayd admits the token if `relays.allowed_clients`, a volume or a repository lists
  the device.

When the ledger changes, `relayd` disconnects each endpoint that it no longer admits. If
`relayd` has never read the ledger, it admits nobody.

## Run relayd

`relayd` runs on a node of the cluster, because it reads the ledger through the local `lotusd`.
It needs a public DNS name and ports 80 and 443.

```sh
relayd run --url https://relay.example.com --acme-contact admin@example.com
```

This gets a certificate from Let's Encrypt for the host of `--url`. Other certificate options:

- `--tls files --cert cert.pem --key key.pem`: certificate files. relayd reads them again when
  they change.
- `--tls none`: plain HTTP. Use it only behind a TLS proxy, or for tests.

`relayd` lists itself in `relays.servers.<name>`. The name is the hostname, or `--name`. To see
the list:

```sh
lotusctl get relays servers
```

To make QUIC address discovery available, add `--quic-bind [::]:7842`. It needs TLS.

To run `relayd` as a system service, see [systemd.md](systemd.md#9-run-a-relay-with-relayd).

## Use the relays

A client needs no setting to reach a server through your relays. Before it dials a server, the
client sends a relay token to each relay that the address of the server names. Thus a client
reaches a filer or gitd that uses your relays, whatever its own `--relay` setting is, and also
when it has only a ticket.

Give `--relay ledger` to each binary that must also use your relays for its own traffic:

```sh
lotusd run --relay ledger
filerd run --relay ledger --volume default=/srv/files
gitd run --relay ledger --root /srv/git
lotusfs --relay ledger ls default /
```

For `lotus-git`, set `relay = "ledger"` in `~/.lotus_git/config.toml`.

With `ledger`, the endpoint follows `relays.servers`. When you add or remove a relay, the
endpoint changes its relays.

`ledger` reads the list through the local `lotusd`. Thus only a client on a node of the cluster
can use it. A client that gives the URL of your relay sends no token there, so it cannot use that
relay for its own traffic. It still reaches the servers on that relay.

## Allow a client

A device that a volume or a repository lists can already use the relays. To allow a different
device:

```sh
relayd allow toms-phone <device id>
```

This writes `relays.allowed_clients.toms-phone`.

## Observe

`relayd` serves two pages on loopback:

| Address | Contents |
|---------|----------|
| `127.0.0.1:9090` (`--metrics-addr`) | Prometheus metrics. |
| `127.0.0.1:3341/status` (`--status-addr`) | JSON: each connected endpoint, and the place in the ledger that admits it. |

`relayd` writes nothing about connections into the ledger.
