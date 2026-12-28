# iroh-lotus

iroh-lotus is a set of self-hosted services for personal and small-group use: a file server, a
git server, a distributed library and a relay. They connect over [iroh](https://iroh.computer),
so they work across NAT and between networks without port forwarding or a VPN.

All the services share one configuration store: **lotus**, a small distributed ledger. Lotus
holds where each service is and the access rules that it shares with the cluster.

> [!WARNING]
> This project is in early development. The wire format is not stable. Versions are not
> guaranteed to be compatible.

## The parts

| Part | Binaries | What it does |
|------|----------|--------------|
| [Lotus, the ledger](docs/lotus.md) | `lotusd`, `lotusctl`, `lotusweb` | Stores configuration as signed, replicated JSON. Every machine in your cluster runs `lotusd`. |
| [Files](docs/files.md) | `filerd`, `lotusfs`, `lotusfsweb` | Serves directories as volumes. Clients mount a volume, copy files with `lotusfs`, or use a web page. |
| [Git](docs/git.md) | `gitd`, `lotus-git`, `git-remote-lotus` | Serves bare git repositories. You clone `lotus://org/tool` with normal git. |
| [Library](docs/library.md) | `libraryd`, `lotuslib` | Shares a searchable catalog of PDF and EPUB documents. Libraries copy files on first read. |
| [Relay](docs/relay.md) | `relayd` | Runs your own iroh relay. It admits only the servers and devices that the ledger lists. |

Each service is optional. Run only the services that you need, on the machines that you
choose.

## How the parts work together

- **The ledger is the control plane.** A server writes its address into the ledger.
  Its peers read the address and follow changes.
- **Each service reaches the ledger through the local `lotusd`.** It uses the control socket
  on the same machine. A service does not need its own ledger credentials.
- **File and Git clients are devices.** Each client has a long-lived device key. An operator lists the
  device id under the item (a volume or a repository) with a mode: `ro` or `rw`. A client on
  a cluster machine can list itself with `enroll`.
- **Access changes apply immediately.** When you remove a device or change it to `ro`, the
  server disconnects that device.
- **Services continue when `lotusd` stops.** A server uses the last ledger data that it read.
  A client uses the last address that it found.
- **A file or Git client outside the cluster uses a ticket.** A ticket contains the server
  address. The server admits a client by its device ID.

[docs/services.md](docs/services.md) gives the full model: devices, tickets, claims,
replicas and relays.

## Getting started

**1. Install the binaries.** Download the archive for your platform from the
[latest release](https://github.com/twitchyliquid64/iroh-lotus/releases/latest). Install the
binaries that you need:

```sh
tar -xzf iroh-lotus-v*-linux-amd64.tar.gz
cd iroh-lotus-v*-linux-amd64
sudo install lotusd lotusctl lotusweb /usr/local/bin
```

To install only the clients (`lotusfs`, `lotus-git` and `git-remote-lotus`) on Linux or on a
Mac with Apple Silicon, run the install script of the release:

```sh
curl -fsSL https://github.com/twitchyliquid64/iroh-lotus/releases/latest/download/install.sh | sh
```

**2. Start the first node.** `init` makes a new cluster on this machine. `run` serves it in
the foreground:

```sh
lotusd init
lotusd run
```

**3. Examine the cluster.** In a different terminal:

```sh
lotusctl status
lotusctl set cfg '{"port": 443}'
lotusctl get cfg port
```

To see the same data in a browser, run `lotusweb`. It listens on `127.0.0.1:8080`.

**4. Add more nodes.** On a node of the cluster, make a one-time invite:

```sh
lotusctl invite
```

The invite is a credential. Keep it secret. On the new machine, join with the invite and
start the daemon:

```sh
lotusd bootstrap lotus1...
lotusd run
```

**5. Add services.** Go to [Files](docs/files.md), [Git](docs/git.md),
[Library](docs/library.md) or [Relay](docs/relay.md).

## Deployment

- [docs/systemd.md](docs/systemd.md): system units for `lotusd`, `lotusweb`, `filerd`,
  `lotusfsweb`, `gitd` and `relayd` on Debian.
- [docs/kubernetes.md](docs/kubernetes.md): `lotusd` on Kubernetes.

### Containers

Multi-arch images (`linux/amd64`, `linux/arm64`) are at
`ghcr.io/twitchyliquid64/iroh-lotus`:

- Each release has its version tag and `latest`.
- Each push to `main` has the tags `main` and `sha-<commit>`.

The image is `distroless/static`. It has no shell and no package manager. It contains
`lotusd`, `lotusctl`, `lotusweb`, `filerd`, `lotusfs`, `lotusfsweb`, `relayd`, `libraryd` and
`lotuslib`. It does not contain `gitd`, because `gitd` runs git. `LOTUS_STATE_DIR` is
`/var/lib/lotus`, so the clients find the control socket of the daemon.

```sh
docker run --rm -v lotus:/var/lib/lotus ghcr.io/twitchyliquid64/iroh-lotus:latest
docker run --rm -v lotus:/var/lib/lotus ghcr.io/twitchyliquid64/iroh-lotus:latest lotusctl status
```

## Development

Rust 1.95 or newer is necessary.

```sh
cargo fmt && cargo clippy --all-targets -- -D warnings
cargo test
```

The git tests run `git`, so `git` must be on `PATH`.

Contributors, including agents, must read [AGENTS.md](AGENTS.md). It has the conventions,
the coding standards and a map of the crates.

## License

Apache-2.0
