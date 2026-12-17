# Running iroh-lotus under systemd

The unit files for a Debian host (or any systemd host) are in [`systemd/`](systemd/). Each
release archive also contains them, under `docs/systemd/`.

| File | Installs to | Role |
|------|-------------|------|
| `lotusd.service` | `/etc/systemd/system/` | The daemon, `lotusd run`, as the `lotus` user over `/var/lib/lotus`. |
| `lotusd-bootstrap.service` | `/etc/systemd/system/` | One-shot join from an invite, for every node except the first. |
| `lotusd.sysusers.conf` | `/usr/lib/sysusers.d/lotusd.conf` | The `lotus` system user and group. |
| `lotusd.default` | `/etc/default/lotusd` | Optional environment: relay, discovery, bind addresses, compaction, log level. |
| `lotusweb.service` | `/etc/systemd/system/` | The web view, `lotusweb`, on loopback, as a temporary user in the `lotus` group. Optional. |
| `lotusweb.default` | `/etc/default/lotusweb` | Optional environment for it: listen address, log level. |
| `filerd.service` | `/etc/systemd/system/` | The filer, `filerd run`, as the `lotus-filer` user. Optional. |
| `filerd.sysusers.conf` | `/usr/lib/sysusers.d/filerd.conf` | The `lotus-filer` system user, and its membership of the `lotus` group. |
| `filerd.default` | `/etc/default/filerd` | Its environment: the volumes to serve (required), relay, bind addresses, log level. |
| `lotusfsweb.service` | `/etc/systemd/system/` | The file browser, `lotusfsweb serve`, on loopback, as a temporary user. Optional, and does not need `lotusd` on the host. |
| `lotusfsweb.default` | `/etc/default/lotusfsweb` | Its environment: the volumes to show, by name or ticket (required), listen address, relay, log level. |
| `gitd.service` | `/etc/systemd/system/` | The git server, `gitd run`, as the `lotus-git` user. Optional. |
| `gitd.sysusers.conf` | `/usr/lib/sysusers.d/gitd.conf` | The `lotus-git` system user, and its membership of the `lotus` group. |
| `gitd.default` | `/etc/default/gitd` | Its environment: root, replicas, git limit, relay, bind addresses, log level. |
| `relayd.service` | `/etc/systemd/system/` | The relay, `relayd run`, as the `lotus-relay` user. Optional. |
| `relayd.sysusers.conf` | `/usr/lib/sysusers.d/relayd.conf` | The `lotus-relay` system user, and its membership of the `lotus` group. |
| `relayd.default` | `/etc/default/relayd` | Its environment: URL (required), certificate, bind addresses, status and metrics addresses, log level. |

The daemon runs as the `lotus` user. The state directory `/var/lib/lotus` is
`lotus:lotus` `0750`, so no operator account can write to it directly. This is
intentional. Before `lotusd run` can stay up, you must make a new cluster or join an
existing cluster in that directory. You do these *through* systemd, which has the access.

## 1. Install

```sh
tar -xzf iroh-lotus-v*-linux-amd64.tar.gz
cd iroh-lotus-v*-linux-amd64
sudo install lotus{d,ctl,web,fs,fsweb} filerd /usr/local/bin
sudo install -m 0644 docs/systemd/lotusd.service docs/systemd/lotusd-bootstrap.service /etc/systemd/system/
sudo install -m 0644 docs/systemd/lotusd.sysusers.conf /usr/lib/sysusers.d/lotusd.conf
sudo install -m 0644 docs/systemd/lotusd.default /etc/default/lotusd
sudo systemd-sysusers
sudo systemctl daemon-reload
```

To serve the web view as well:

```sh
sudo install -m 0644 docs/systemd/lotusweb.service /etc/systemd/system/
sudo install -m 0644 docs/systemd/lotusweb.default /etc/default/lotusweb
sudo systemctl daemon-reload
```

The default relay is the public network of n0, which lotusd reaches over HTTPS.
`LOTUS_RELAY` sets the URL of your own relay server instead, or `none` for no relay. Thus
the host needs the `ca-certificates` package (it is on all normal Debian installs). lotusd
trusts the CA store of the host, not a compiled-in copy. Thus when the distribution
distrusts a root, lotusd distrusts it immediately. To use a different bundle, set
`SSL_CERT_FILE`/`SSL_CERT_DIR` in `/etc/default/lotusd`.

## 2. Initialize the state directory

`lotusd run` opens the chain that is already on disk. If there is no chain, it exits
immediately. Thus `lotusd.service` has `ConditionPathExists=/var/lib/lotus/oldest_envelope`.
If you start the service on a blank host, it does nothing, and it does not crash-loop.
First give it a cluster, in one of two ways.

### The first node: `lotusd init`

`init` needs no secret, so a transient unit is sufficient. It runs as `lotus` with the
same `StateDirectory=` as the service. This creates `/var/lib/lotus` with the correct owner
and mode. `--pipe` sends the `Initialized cluster …` line back to your terminal.

```sh
sudo systemd-run --wait --pipe --collect --unit=lotusd-init \
  -p User=lotus -p Group=lotus -p StateDirectory=lotus -p StateDirectoryMode=0750 \
  -E LOTUS_STATE_DIR=/var/lib/lotus \
  /usr/local/bin/lotusd init
```

### Every other node: `lotusd bootstrap` from an invite

On a node that is already in the cluster:

```sh
lotusctl invite
```

The invite is a credential that can be redeemed one time. On the new host, put it in a
file that only root can read, start the one-shot unit, and remove the file:

```sh
sudo install -d -m 0700 /etc/lotus
sudo sh -c 'umask 077; cat > /etc/lotus/invite'   # paste the lotus1… word, then ctrl-d
sudo systemctl start lotusd-bootstrap
sudo rm /etc/lotus/invite
```

The unit gives the file to `lotusd` as a systemd credential, so the invite never shows on
a command line, in `ps`, or in `systemctl show`. The unit has
`ConditionPathExists=!/var/lib/lotus/oldest_envelope`. Thus on a host that already contains
a cluster, systemd skips the unit, and the identity of the node is not destroyed.
`journalctl -u lotusd-bootstrap` shows what the join did.

## 3. Run

```sh
sudo systemctl enable --now lotusd
systemctl status lotusd
```

Two settings in the unit are important:

- **It stops with SIGINT.** `lotusd run` shuts down cleanly on SIGINT and does not handle
  other signals, so the unit sets `KillSignal=SIGINT`. Keep this setting when you adapt the
  unit.
- **`Restart=on-failure`** covers crashes and lost network. It does not cover a missing
  cluster, because the condition check changes the start into a quiet skip. If
  `systemctl start lotusd` seems to do nothing, `systemctl status lotusd` shows that the
  condition failed. This means that step 2 was not done.

## 4. Talk to it with `lotusctl`

The control socket is `/var/lib/lotus/local.sock`, with mode `0660` and owner `lotus:lotus`.
An operator account gets access to it when it joins the group:

```sh
sudo usermod -aG lotus "$USER"        # takes effect on next login
lotusctl status
```

No other step is necessary. When an account runs no daemon of its own, `lotusctl` and
`lotusweb` look in `/var/lib/lotus` after the state directory of the account. An account
that also runs a personal `lotusd` continues to connect to that daemon. It connects to the
system daemon with `lotusctl --sd /var/lib/lotus …` or `LOTUS_STATE_DIR=/var/lib/lotus`.
Root can always connect. The socket refuses all users outside the group with a permission
error.

Note that all members of `lotus` can write to the ledger with the key of this node. Keep
only operators in the group.

## 5. Serve the web view with `lotusweb`

```sh
sudo systemctl enable --now lotusweb
systemctl status lotusweb
```

It serves `http://127.0.0.1:8080` and connects to the daemon through the same socket as
`lotusctl`. The unit runs it as a temporary user (`DynamicUser=`) that is a member of the
`lotus` group and of no other group. This gives enough access to open the socket, but not
enough to read the key files. `lotusd` does not have to run for `lotusweb` to start,
because `lotusweb` connects for each request. A page that loads while the daemon is down
is an error page. A page that loads after the daemon starts again works.

Every page can write to the ledger with the key of this node. Thus the default listen
address is loopback. To widen it, edit `/etc/default/lotusweb`. Do this only behind a proxy
that authenticates (nginx with `auth_basic`, or the proxy for the rest of the host),
pointed at `127.0.0.1:8080`. The unit removes the capability to bind a port below 1024, so
the proxy must own port 80 or 443. `lotusweb` stops on SIGINT, as the daemon does, and
`Restart=on-failure` covers crashes.

## 6. Serve files with `filerd`

A filer serves directories on this host to clients over iroh. It announces them in the
ledger through the daemon on the same host. It is optional, and it runs on the nodes that
have files to serve.

```sh
sudo install -m 0644 docs/systemd/filerd.service /etc/systemd/system/
sudo install -m 0644 docs/systemd/filerd.sysusers.conf /usr/lib/sysusers.d/filerd.conf
sudo install -m 0644 docs/systemd/filerd.default /etc/default/filerd
sudo systemd-sysusers
sudo systemctl daemon-reload
```

The unit keeps all its data under `/var/lib/lotus-filer`. systemd creates this directory
for the `lotus-filer` user on the first start. It contains the key of the filer, and
`volumes/default`, an empty directory that is ready to be a volume. The filer does not
serve anything yet. You must set which directories are volumes.

### Set the volumes to serve

A volume is a name and a directory. They are part of the configuration of the filer, not
of the ledger, because a directory is a fact about this host. Put them in
`/etc/default/filerd`, separated by commas:

```sh
echo 'LOTUS_FILER_VOLUMES=default=/var/lib/lotus-filer/volumes/default' | sudo tee -a /etc/default/filerd
sudo systemctl enable --now filerd
```

This serves the directory that the unit makes, as the volume `default`. For more volumes,
add more directories next to it. The state directory exists after the unit starts one
time. Alternatively, `install -d` makes the whole path:

```sh
sudo install -d -o lotus-filer -g lotus-filer -m 0700 /var/lib/lotus-filer /var/lib/lotus-filer/volumes
sudo install -d -o lotus-filer -g lotus-filer /var/lib/lotus-filer/volumes/media
# LOTUS_FILER_VOLUMES=default=/var/lib/lotus-filer/volumes/default,media=/var/lib/lotus-filer/volumes/media
```

Two conditions decide if the filer can serve a directory:

- **`lotus-filer` must be able to write to it.** The filer serves every client as that one
  user, and that user owns the files that clients create.
- **The unit must be able to see it.** The unit runs with `ProtectSystem=strict`, which
  makes the whole filesystem read-only except for its state directory,
  `/var/lib/lotus-filer`. A volume in a different location, for example on another disk,
  needs a drop-in:

  ```sh
  sudo systemctl edit filerd
  ```
  ```ini
  [Service]
  ReadWritePaths=/mnt/media
  ```

  The filer cannot serve anything under `/home` unless you also relax `ProtectHome=`.

If no volumes are set, `filerd run` exits with a usage error, and the unit stays down and
does not restart. `systemctl status filerd` shows this. If a directory does not exist, the
filer tries again every few seconds, because the directory can be a mount that is not
available yet.

### Admit a client

The filer claims each volume in the ledger when it starts. After that, on any node:

```sh
lotusctl get filers                 # the volume, and the filer's endpoint under it
```

The filer admits a client by its device id. The id is listed under the volume, with the
operations that the client can do. Each command of a client connects from a fresh endpoint
that its device key vouches for, so a mount and a `put` of one client run at the same time. On a node of the cluster, a client lists itself through
the local lotusd, and then names the volume. The client finds the filer in the ledger on
every connection, so it follows a filer that moves:

```sh
lotusfs enroll default --mode rw          # under this host's name; --name to choose one
lotusfs mount default /mnt/default        # Linux; needs fusermount3 (the fuse3 package)
lotusfs ls default /                      # anywhere
lotusfs put default /notes.txt < notes.txt
lotusfs put default /docs/ report.pdf     # into docs/, as report.pdf
lotusfs mkdir -p default /docs/2026/q4
lotusfs rm default /notes.txt
```

`lotusfs` reads the ledger as the user that runs it, so that user must be able to reach
the control socket (through the `lotus` group, for the system daemon). `mode` is `ro` (the
default) or `rw`. The change takes effect immediately. If a client is removed, or reduced
to `ro`, the filer disconnects it, also during a connection.

A client with no local lotusd gets a ticket instead of the name, and an operator lists its
id. On a node:

```sh
lotusfs ticket default                    # the lotusfs1… word; `filerd ticket` prints it too
lotusctl set filers default.allowed_clients.toms-laptop \
  '{"device": "<what lotusfs id printed on the client>", "mode": "rw"}'
```

That command writes one entry, so it does not touch the clients that are already listed. A
nested write does not make missing parents: if the volume has no `allowed_clients` yet,
set `default.allowed_clients` to a map that holds the entry.

Then, on the client, use `lotusfs ls lotusfs1… /` and the other commands. A ticket contains
the address of the filer at the time when the ticket was printed. If the filer moves to
another address, or another filer takes over the volume, print a new ticket.

You can also browse the same volume from a web page. See
[Browse files with `lotusfsweb`](#7-browse-files-with-lotusfsweb).

Important facts about the unit:

- **Its key is its identity.** `/var/lib/lotus-filer/filer-secret` is the endpoint under
  which the ledger lists each volume. If you lose the key, the filer starts again as an
  unknown endpoint. The ledger still names the old endpoint. The new endpoint does not take
  over the volume unless you start it one time with `filerd run --takeover`.
- **It runs without the daemon.** When `lotusd` is down, the filer judges clients with
  the last state of the ledger that it read, and logs a warning. A filer that has never
  read the ledger admits nobody. A client that names a volume finds the filer at the last
  address that it found in the ledger.
- **Clients connect directly when possible.** By default, the endpoint binds an ephemeral
  UDP port and falls back to the n0 relays. For direct connections, set `LOTUS_FILER_BIND`
  to a fixed port and open that port.

## 7. Browse files with `lotusfsweb`

`lotusfsweb` is `lotusfs` as a web page. It is a filer client with its own device key, and it
shows every volume that you give it, by name or by ticket. If you give it tickets, it
connects only to filers over iroh, and to nothing else. Thus it also runs on a host that
is not a node of the cluster. Install the binary, the unit and its environment file, and
nothing from the steps above:

```sh
sudo install lotusfsweb /usr/local/bin
sudo install -m 0644 docs/systemd/lotusfsweb.service /etc/systemd/system/
sudo install -m 0644 docs/systemd/lotusfsweb.default /etc/default/lotusfsweb
sudo systemctl daemon-reload
```

Set the volumes to show in `/etc/default/lotusfsweb`. On a node of the cluster, give their
names, and give the unit access to the control socket with a drop-in
(`sudo systemctl edit lotusfsweb`). The drop-in is not in the unit itself, because the
`lotus` group exists only where lotusd is installed:

```ini
[Service]
SupplementaryGroups=lotus
Environment=LOTUS_STATE_DIR=/var/lib/lotus
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
```

```sh
LOTUS_FSWEB_VOLUMES=default,media
```

On other hosts, give the tickets that `lotusfs ticket NAME` prints on a node
(`LOTUS_FSWEB_VOLUMES=lotusfs1…,lotusfs1…`). The old name of the variable was
`LOTUS_FSWEB_TICKETS`. lotusfsweb still reads it when `LOTUS_FSWEB_VOLUMES` is not set.
Then start it:

```sh
sudo systemctl enable --now lotusfsweb
journalctl -u lotusfsweb -n 5       # "serving http://127.0.0.1:8081 … id=<device id>"
```

A filer admits it by that device id. The journal line and the home page both show the
id. Until the id is listed, the page of the volume is a 403 that tells you this. On a node,
with the drop-in above, lotusfsweb lists itself under the name of this host followed by
`-web`:

```sh
sudo env LOTUS_FSWEB_STATE_DIR=/var/lib/lotusfsweb LOTUS_STATE_DIR=/var/lib/lotus \
  lotusfsweb enroll default --mode rw
```

On other hosts, an operator lists it on a node, as above:

```sh
lotusctl set filers default.allowed_clients.web \
  '{"device": "<the id it logged>", "mode": "rw"}'
```

`mode: ro` makes the page read-only. Everyone who reaches the page reads and writes the
volumes as this one client. Thus the default listen address is loopback. To widen it, edit
`/etc/default/lotusfsweb`. Do this only behind a proxy that authenticates, pointed at
`127.0.0.1:8081`. If large files must stream through, remove the upload size limit of the
proxy (`client_max_body_size 0` in nginx) and turn off request buffering.

The key in `/var/lib/lotusfsweb` is its identity. If you lose the key, the server starts
again with a different id, and an operator must list it again. If no volume is set, the
unit exits with a usage error and stays down. It does not restart.

## 8. Serve git repositories with `gitd`

`gitd` serves bare git repositories to clients over iroh. It lists them in the ledger through
the daemon on the same host. It is optional. See [git.md](git.md) for the clients.

`gitd` runs `git`, so install the `git` package. Then install the binaries and the unit:

```sh
sudo apt install git
sudo install gitd git-remote-lotus lotus-git /usr/local/bin
sudo install -m 0644 docs/systemd/gitd.service /etc/systemd/system/
sudo install -m 0644 docs/systemd/gitd.sysusers.conf /usr/lib/sysusers.d/gitd.conf
sudo install -m 0644 docs/systemd/gitd.default /etc/default/gitd
sudo systemd-sysusers
sudo systemctl daemon-reload
sudo systemctl enable --now gitd
```

`git-remote-lotus` is necessary on the server only for replicas. `gitd` uses it to push to a
replica.

The unit keeps all its data under `/var/lib/lotus-git`:

| Path | Contents |
|------|----------|
| `gitd-secret` | The endpoint key. It is the identity of this gitd in the ledger. |
| `repos/` | The root. The repository `org/tool` is `repos/org/tool.git`. |
| `home/` | The `HOME` of git. Put a `.gitconfig` here for settings of all repositories. |
| `helper/` | The state of `git-remote-lotus` for the pushes to replicas. |

To make a repository, put a bare repository below the root, or list one from a client
(`lotus-git create`). For `lotus-git create`, you need the id of this gitd:

```sh
sudo -u lotus-git env LOTUS_GITD_STATE_DIR=/var/lib/lotus-git gitd id
```

To use a root in a different location, set `LOTUS_GITD_ROOT` in `/etc/default/gitd`. Give it
to the `lotus-git` user, and add it to the unit with a drop-in:

```sh
sudo install -d -o lotus-git -g lotus-git /srv/git
sudo systemctl edit gitd
```
```ini
[Service]
ReadWritePaths=/srv/git
```

Important facts about the unit:

- **Hooks run with the hardening of the unit.** `MemoryDenyWriteExecute=yes` stops a hook that
  uses a JIT, for example node. If you need such a hook, set `MemoryDenyWriteExecute=no` in a
  drop-in.
- **Clients connect directly when possible.** For direct connections, set `LOTUS_GITD_BIND` to
  a fixed port and open that port.
- **It runs without the daemon.** When `lotusd` stops, gitd uses the last ledger data that it
  read.

## 9. Run a relay with `relayd`

`relayd` runs an iroh relay that admits only the servers and devices that the ledger lists.
It is optional. See [relay.md](relay.md) for what it admits and how to use it.

The host needs a public DNS name, and ports 80 and 443 open. Install the binary and the unit:

```sh
sudo install relayd /usr/local/bin
sudo install -m 0644 docs/systemd/relayd.service /etc/systemd/system/
sudo install -m 0644 docs/systemd/relayd.sysusers.conf /usr/lib/sysusers.d/relayd.conf
sudo install -m 0644 docs/systemd/relayd.default /etc/default/relayd
sudo systemd-sysusers
sudo systemctl daemon-reload
```

Set the URL and the ACME contact in `/etc/default/relayd`, then start the unit:

```sh
echo 'LOTUS_RELAYD_URL=https://relay.example.com' | sudo tee -a /etc/default/relayd
echo 'LOTUS_RELAYD_ACME_CONTACT=admin@example.com' | sudo tee -a /etc/default/relayd
sudo systemctl enable --now relayd
lotusctl get relays servers          # relayd lists itself here
```

If `LOTUS_RELAYD_URL` is not set, `relayd run` exits with a usage error. The unit stays down
and does not restart.

Important facts about the unit:

- **It binds ports below 1024.** The unit gives it `CAP_NET_BIND_SERVICE` and no other
  capability.
- **The ACME cache is in `/var/lib/lotus-relay`.** Keep this directory. If you remove it,
  relayd requests new certificates, and Let's Encrypt limits how often you can do that.
- **Certificate files must be readable.** With `LOTUS_RELAYD_TLS=files`, the `lotus-relay`
  user must be able to read the certificate and the key.
- **The status page and the metrics are on loopback.** `curl 127.0.0.1:3341/status` shows
  each connected endpoint.

To make the nodes and services use the relay, set the relay to `ledger`: `LOTUS_RELAY=ledger`
in `/etc/default/lotusd`, `LOTUS_FILER_RELAY=ledger` in `/etc/default/filerd`, and
`LOTUS_GITD_RELAY=ledger` in `/etc/default/gitd`.

## Recovery

If a node is offline for longer than the cluster keeps history, the cluster refuses it
with `NoCommonHistory`, and the node must join again. Its identity is in the state
directory, so for the cluster it is a new node. Stop the service, clear the directory, and
go back to step 2 with a new invite.

```sh
sudo systemctl stop lotusd
sudo rm -rf /var/lib/lotus
```

Then `systemctl start lotusd-bootstrap` makes the directory again when the node joins.
