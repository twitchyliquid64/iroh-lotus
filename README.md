# iroh-lotus

A distributed ledger for slow-moving configuration and control data. The ledger is a chain of
signed messages. The nodes gossip the messages to all online nodes via [iroh](https://iroh.computer).

It is similar to etcd, but slow and with high integrity.

> [!WARNING]
> This project is in early development. The wire format is not stable. Compatibility between
> versions is not guaranteed.

## Getting started

**1. Install the binaries.** Get `lotusd`, `lotusctl` and `lotusweb` from the
[latest release](https://github.com/twitchyliquid64/iroh-lotus/releases/latest) and put them on your
`PATH`:

```sh
tar -xzf iroh-lotus-v*-linux-amd64.tar.gz
sudo install iroh-lotus-v*-linux-amd64/lotus{d,ctl,web} /usr/local/bin
```

**2. Start the first node.** `init` creates a fresh cluster on the current machine, and
`run` serves it in the foreground:

```sh
lotusd init
lotusd run
```

When the daemon runs, `lotusctl` communicates with it over the control socket (see the docs for
`--state-dir`):

```sh
lotusctl status
lotusctl set cfg '{"port": 443}'
lotusctl get cfg port
```

You can also browse and edit the same data in a browser. `lotusweb` serves a page over the
control socket, on `127.0.0.1:8080` unless `--listen` gives a different address.

```sh
lotusweb
```

**3. Add more nodes.** On a node that is already in the cluster, make a one-time invite:

```sh
lotusctl invite
```

Copy that command to the new machine and run it. The invite is a credential, so keep it secret.
The command initializes the new node from the existing node. Then start the daemon as usual:

```sh
lotusd bootstrap lotus1...
lotusd run
```

Repeat for each additional node.

## Systemd service

[docs/systemd.md](docs/systemd.md) tells how to run lotusd as a system service on Debian. It
covers:

 * the `lotus` user.
 * the one-shot join that must occur before the daemon can start.
 * the accounts that can reach the control socket.
 * an optional unit that serves `lotusweb` on loopback, next to the daemon.
 * a unit for `filerd`, which serves directories on the host to `lotusfs` clients over iroh.
   `lotusfsweb` is the same client as a page in a browser, and it has its own unit.

When an account runs no daemon of its own, `lotusctl` and `lotusweb` automatically find a
daemon in `/var/lib/lotus`.

## Containers

Multi-arch images (`linux/amd64`, `linux/arm64`) are published to
`ghcr.io/twitchyliquid64/iroh-lotus`. Each release is tagged with its version and `latest`.
Every push to `main` is also published, as `main` and as an immutable `sha-<commit>`. Thus you
can run the code on main without waiting for a tag. `latest` moves only to a release. The
binaries are static, so the image is `distroless/static`: it has no shell and no package
manager.
All three binaries are on `PATH`, and `LOTUS_STATE_DIR` is set to `/var/lib/lotus`. Thus
`lotusctl` finds the control socket of the daemon without a setting for its location.

```sh
docker run --rm -v lotus:/var/lib/lotus ghcr.io/twitchyliquid64/iroh-lotus:latest
docker run --rm -v lotus:/var/lib/lotus ghcr.io/twitchyliquid64/iroh-lotus:latest lotusctl status
```

[docs/kubernetes.md](docs/kubernetes.md) tells how to run lotusd on a cluster: how to join one
time from an invite, what the node identity means for volumes and replicas, and how to serve
`lotusweb` next to the daemon.

## Reading and writing values

You can think of data in lotus as JSON documents, stored in _namespaces_.

```sh
# Sets the `web` namespace to the provided object
lotusctl set web '{"port": 443, "hosts": ["a.example"], "replicas": 3}'

lotusctl get web         # Reads whole `web` namespace
lotusctl len web hosts   # Counts the entries in the container at the `hosts` JSONPath in the `web` namespace
lotusctl keys web        # Lists the keys in the `web` namespace

lotusctl get web port    # Reads the value in the `web` namespace at the `port` JSONPath
```

```
head   dea1db8d…
value  443
```

When you write data, make the scope of the write as narrow as possible. Update fields instead of whole
namespaces, and use `append` or `increment` as much as possible.

```sh
lotusctl set web port 8443               # replace one key
lotusctl append web hosts '"b.example"'  # append to an array
lotusctl increment web replicas 2        # add to an integer; a negative delta subtracts
```

There are two ways to remove data: remove one named value, or remove all entries that match a condition.

```sh
lotusctl unset web port                           # remove the key `port` and its value
lotusctl unset web                                # delete the whole `web` namespace
lotusctl delete web hosts --where '="b.example"'  # delete every entry that matches
```

A public key is a separate type of value. Write it in the format that is printed: `ed25519:` and 64 hex digits.
Also give the weight of its signatures:

```sh
lotusctl set-key web signer ed25519:3b6a27bc… --weight 1 --meta operator=alice
```

To show changes as they occur, until you interrupt the command:

```sh
lotusctl watch web
```

```
changed  e3e6d2c3… -> 5e0475c7…
  web  port
```

Every command accepts `--format json`, for use in scripts.

## Programming against lotusd

`lotus-sdk` is an API to read, write and watch values in lotusd.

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

## Lotus filers

`lotusfs` is a demonstration of an application that uses lotus. It is a file server and
network client, and lotus contains its configuration. See:

 * The server: `filerd`
 * The client: `lotusfs`
 * A webserver client: `lotusfsweb`


## Development

Requires Rust 1.95 or newer.

```sh
cargo fmt && cargo clippy --all-targets -- -D warnings
cargo test
```

Contributors, including agents, should read [AGENTS.md](AGENTS.md) for conventions and coding
standards.

## License

Apache-2.0
