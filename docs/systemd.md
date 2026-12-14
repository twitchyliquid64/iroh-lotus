# Running lotusd under systemd

Unit files for a Debian (or any systemd) host live in [`systemd/`](systemd/), and ship in
each release tarball under `docs/systemd/`:

| File | Installs to | Role |
|------|-------------|------|
| `lotusd.service` | `/etc/systemd/system/` | The daemon, `lotusd run`, as the `lotus` user over `/var/lib/lotus`. |
| `lotusd-bootstrap.service` | `/etc/systemd/system/` | One-shot join from an invite, for every node but the first. |
| `lotusd.sysusers.conf` | `/usr/lib/sysusers.d/lotusd.conf` | The `lotus` system user and group. |
| `lotusd.default` | `/etc/default/lotusd` | Optional environment: relay, discovery, bind addresses, compaction, log level. |
| `lotusweb.service` | `/etc/systemd/system/` | The web view, `lotusweb`, on loopback, as a throwaway user in the `lotus` group. Optional. |
| `lotusweb.default` | `/etc/default/lotusweb` | Optional environment for it: listen address, log level. |
| `filerd.service` | `/etc/systemd/system/` | The filer, `filerd run`, as the `lotus-filer` user. Optional. |
| `filerd.sysusers.conf` | `/usr/lib/sysusers.d/filerd.conf` | The `lotus-filer` system user, and its membership of the `lotus` group. |
| `filerd.default` | `/etc/default/filerd` | Its environment: the volumes to serve (required), relay, bind addresses, log level. |
| `lotusfsweb.service` | `/etc/systemd/system/` | The file browser, `lotusfsweb serve`, on loopback, as a throwaway user. Optional, and needs no `lotusd` on the host. |
| `lotusfsweb.default` | `/etc/default/lotusfsweb` | Its environment: the volumes to show, by name or ticket (required), listen address, relay, log level. |

The daemon runs as the `lotus` user, and the state directory `/var/lib/lotus` is
`lotus:lotus` `0750`, so no operator account can write it directly. That is deliberate:
the two things that must happen there before `lotusd run` will stay up, minting a cluster
or joining one, are done *through* systemd, which has the access.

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

The default relay is n0's public network, reached over HTTPS (`LOTUS_RELAY` names a relay
server of your own by URL instead, or `none` for none), so the host needs the
`ca-certificates` package (present on any normal Debian install). lotusd trusts the host's
CA store, not a compiled-in copy: a root the distribution distrusts is distrusted at once,
and `SSL_CERT_FILE`/`SSL_CERT_DIR` in `/etc/default/lotusd` point it at another bundle.

## 2. Bring the state directory to life

`lotusd run` opens the chain that is already on disk and exits immediately when there is
none, so `lotusd.service` carries `ConditionPathExists=/var/lib/lotus/oldest_envelope`:
starting it on a blank host does nothing rather than crash-looping. First give it a
cluster, one of two ways.

### The first node: `lotusd init`

`init` needs no secret, so a transient unit is all it takes. It runs as `lotus` with the
same `StateDirectory=` the service uses, which creates `/var/lib/lotus` with the right
owner and mode, and `--pipe` brings the `Initialized cluster …` line back to your terminal.

```sh
sudo systemd-run --wait --pipe --collect --unit=lotusd-init \
  -p User=lotus -p Group=lotus -p StateDirectory=lotus -p StateDirectoryMode=0750 \
  -E LOTUS_STATE_DIR=/var/lib/lotus \
  /usr/local/bin/lotusd init
```

### Every other node: `lotusd bootstrap` from an invite

On a node already in the cluster:

```sh
lotusctl invite
```

The invite is a credential that redeems once. On the new host, put it in a root-only file,
start the one-shot unit, and remove the file:

```sh
sudo install -d -m 0700 /etc/lotus
sudo sh -c 'umask 077; cat > /etc/lotus/invite'   # paste the lotus1… word, then ctrl-d
sudo systemctl start lotusd-bootstrap
sudo rm /etc/lotus/invite
```

The unit hands the file to `lotusd` as a systemd credential, so the invite never appears
on a command line, in `ps`, or in `systemctl show`. It joins with
`ConditionPathExists=!/var/lib/lotus/oldest_envelope`, so on a host that already holds a
cluster it is skipped instead of destroying the node's identity, and
`journalctl -u lotusd-bootstrap` shows what the join did.

## 3. Run

```sh
sudo systemctl enable --now lotusd
systemctl status lotusd
```

Two things in the unit are worth knowing about:

- **It stops with SIGINT.** `lotusd run` shuts down cleanly on SIGINT and treats nothing
  else, so the unit sets `KillSignal=SIGINT`. Leave that in place when adapting the unit.
- **`Restart=on-failure`** covers crashes and lost network, not a missing cluster, which
  the condition check turns into a quiet skip. If `systemctl start lotusd` seems to do
  nothing, `systemctl status lotusd` says the condition failed and step 2 was missed.

## 4. Talk to it with `lotusctl`

The control socket is `/var/lib/lotus/local.sock`, mode `0660` and owned by `lotus:lotus`.
An operator account reaches it by joining the group:

```sh
sudo usermod -aG lotus "$USER"        # takes effect on next login
lotusctl status
```

Nothing else is needed: when an account runs no daemon of its own, `lotusctl` and
`lotusweb` look in `/var/lib/lotus` after the account's own state directory. An account
that also runs a personal `lotusd` keeps talking to that one, and reaches the system
daemon with `lotusctl --sd /var/lib/lotus …` or `LOTUS_STATE_DIR=/var/lib/lotus`. Root
can always connect; anyone outside the group is refused with a permission error on the
socket.

Note that anyone in `lotus` can write to the ledger with this node's key. Keep the group
to operators.

## 5. Serve the web view with `lotusweb`

```sh
sudo systemctl enable --now lotusweb
systemctl status lotusweb
```

It serves `http://127.0.0.1:8080` and reaches the daemon through the same socket
`lotusctl` uses. The unit runs it as a throwaway user (`DynamicUser=`) that is in the
`lotus` group and nothing more: enough to open the socket, not enough to read the key
files. `lotusd` need not be up for it to start, since it connects per request; a page
loaded while the daemon is down is an error page, and one loaded after it returns works.

Every page can write to the ledger with this node's key, so the default listen address is
loopback and `/etc/default/lotusweb` is where to widen it. Do that only behind a proxy
that authenticates (nginx with `auth_basic`, or whatever fronts the rest of the host),
pointed at `127.0.0.1:8080`; the unit drops the capability to bind a port below 1024, so
the proxy is what should own port 80 or 443. It stops on SIGINT like the daemon, and
`Restart=on-failure` covers crashes.

## 6. Serve files with `filerd`

A filer serves directories on this host to clients over iroh, and announces them in the
ledger through the daemon beside it. It is optional, and runs on whichever nodes have
files to serve.

```sh
sudo install -m 0644 docs/systemd/filerd.service /etc/systemd/system/
sudo install -m 0644 docs/systemd/filerd.sysusers.conf /usr/lib/sysusers.d/filerd.conf
sudo install -m 0644 docs/systemd/filerd.default /etc/default/filerd
sudo systemd-sysusers
sudo systemctl daemon-reload
```

The unit keeps everything under `/var/lib/lotus-filer`, which systemd creates for the
`lotus-filer` user the first time it starts: the filer's key, and `volumes/default`, an
empty directory ready to be a volume. Nothing is served yet: which directories are volumes
is yours to say.

### Say which volumes to serve

A volume is a name and a directory. They are the filer's own configuration, not the
ledger's — a directory is a fact about this host — and they go in `/etc/default/filerd`,
comma-separated:

```sh
echo 'LOTUS_FILER_VOLUMES=default=/var/lib/lotus-filer/volumes/default' | sudo tee -a /etc/default/filerd
sudo systemctl enable --now filerd
```

That serves the directory the unit makes, as the volume `default`. More volumes are more
directories beside it. The state directory exists once the unit has started once, or
`install -d` makes the whole path:

```sh
sudo install -d -o lotus-filer -g lotus-filer -m 0700 /var/lib/lotus-filer /var/lib/lotus-filer/volumes
sudo install -d -o lotus-filer -g lotus-filer /var/lib/lotus-filer/volumes/media
# LOTUS_FILER_VOLUMES=default=/var/lib/lotus-filer/volumes/default,media=/var/lib/lotus-filer/volumes/media
```

Two things decide whether the filer can serve a directory:

- **It must be writable by `lotus-filer`.** Every client is served as that one user, and
  the files clients create are owned by it.
- **The unit must be able to see it.** The unit runs with `ProtectSystem=strict`, which
  makes the whole filesystem read-only apart from its state directory,
  `/var/lib/lotus-filer`. A volume anywhere else — another disk, say — needs a drop-in:

  ```sh
  sudo systemctl edit filerd
  ```
  ```ini
  [Service]
  ReadWritePaths=/mnt/media
  ```

  Nothing under `/home` can be served without also relaxing `ProtectHome=`.

With no volumes set, `filerd run` exits with a usage error and the unit stays down rather
than restarting; `systemctl status filerd` shows it. A directory that does not exist is
retried every few seconds, since it may be a mount that has not arrived yet.

### Admit a client

The filer claims each volume in the ledger as it starts. From then on, on any node:

```sh
lotusctl get filers                 # the volume, and the filer's endpoint under it
```

A client is admitted by its endpoint id, listed under the volume with what it may do.
On a node of the cluster, a client lists itself, through the lotusd beside it, and then
names the volume; it finds the filer in the ledger on every connection, so it follows one
that moves:

```sh
lotusfs enroll default --mode rw          # under this host's name; --name to choose one
lotusfs mount default /mnt/default        # Linux; needs fusermount3 (the fuse3 package)
lotusfs ls default /                      # anywhere
lotusfs put default /notes.txt < notes.txt
lotusfs put default /docs/ report.pdf     # into docs/, as report.pdf
lotusfs mkdir -p default /docs/2026/q4
lotusfs rm default /notes.txt
```

`lotusfs` reads the ledger as the user running it, so that user must reach the control
socket (the `lotus` group, for the system's daemon). `mode` is `ro` (the default) or
`rw`. The change takes effect at once: a client removed, or cut back to `ro`, is hung up
on mid-connection.

A client with no lotusd beside it is given a ticket in place of the name, and its id is
listed by an operator. On a node:

```sh
lotusfs ticket default                    # the lotusfs1… word; `filerd ticket` prints it too
lotusctl set filers default.allowed_clients \
  '{"toms-laptop": {"endpoint_id": "<what lotusfs id printed on the client>", "mode": "rw"}}'
```

That writes the whole map, so name the clients already in it too (`lotusctl get filers`
shows them).

and on the client, `lotusfs ls lotusfs1… /` and so on. A ticket names the filer where it
was when the ticket was printed: if the filer moves to another address, or another filer
takes the volume over, print a new one.

The same volume can be browsed from a web page: see
[Browse files with `lotusfsweb`](#7-browse-files-with-lotusfsweb).

Worth knowing about the unit:

- **Its key is its identity.** `/var/lib/lotus-filer/filer-secret` is the endpoint the
  ledger lists each volume under. Lose it and the filer comes back as a stranger: the
  ledger still names the old endpoint, and the new one will not take the volume over
  unless started once with `filerd run --takeover`.
- **It runs without the daemon, up to a point.** With `lotusd` down it keeps serving the
  clients it has and admits no new ones, since it cannot read who is permitted.
- **Clients connect directly where they can.** The endpoint binds an ephemeral UDP port
  by default and falls back to n0's relays; set `LOTUS_FILER_BIND` to a fixed port and
  open it for direct connections.

## 7. Browse files with `lotusfsweb`

`lotusfsweb` is `lotusfs` as a web page: a filer client with a key of its own, showing
every volume it is given, by name or by ticket. Given tickets it talks to filers over iroh
and to nothing else, so it runs as well on a host that is no node of the cluster —
install the binary, the unit and its environment file, and nothing from the steps above:

```sh
sudo install lotusfsweb /usr/local/bin
sudo install -m 0644 docs/systemd/lotusfsweb.service /etc/systemd/system/
sudo install -m 0644 docs/systemd/lotusfsweb.default /etc/default/lotusfsweb
sudo systemctl daemon-reload
```

Say which volumes to show in `/etc/default/lotusfsweb`. On a node of the cluster, name
them, and let the unit reach the control socket with a drop-in
(`sudo systemctl edit lotusfsweb`); it is not in the unit itself because the `lotus`
group exists only where lotusd is installed:

```ini
[Service]
SupplementaryGroups=lotus
Environment=LOTUS_STATE_DIR=/var/lib/lotus
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
```

```sh
LOTUS_FSWEB_VOLUMES=default,media
```

Anywhere else, give the tickets `lotusfs ticket NAME` prints on a node instead
(`LOTUS_FSWEB_VOLUMES=lotusfs1…,lotusfs1…`). The variable was once `LOTUS_FSWEB_TICKETS`,
which is still read when `LOTUS_FSWEB_VOLUMES` is unset. Then start it:

```sh
sudo systemctl enable --now lotusfsweb
journalctl -u lotusfsweb -n 5       # "serving http://127.0.0.1:8081 … id=<endpoint id>"
```

A filer admits it by that endpoint id, which the journal line and the page's home both
show. Until it is listed, the volume's page is a 403 that says so. On a node, with the
drop-in above, it lists itself under this host's name followed by `-web`:

```sh
sudo env LOTUS_FSWEB_STATE_DIR=/var/lib/lotusfsweb LOTUS_STATE_DIR=/var/lib/lotus \
  lotusfsweb enroll default --mode rw
```

Elsewhere, an operator lists it on a node, writing the whole map as above:

```sh
lotusctl set filers default.allowed_clients \
  '{"web": {"endpoint_id": "<the id it logged>", "mode": "rw"}, …}'
```

`mode: ro` makes the page read-only. Everyone who reaches the page reads and writes the
volumes as this one client, so the default listen address is loopback and
`/etc/default/lotusfsweb` is where to widen it. Do that only behind a proxy that
authenticates, pointed at `127.0.0.1:8081`, with its upload size limit lifted
(`client_max_body_size 0` in nginx) and request buffering off if large files are to
stream through.

The key in `/var/lib/lotusfsweb` is its identity: lose it and the server comes back
under another id, to be listed again. With no volume set the unit exits with a usage
error and stays down rather than restarting.

## Recovery

A node that has been offline longer than the cluster keeps history for is refused with
`NoCommonHistory` and must join again. Its identity is in the state directory, so this is
a new node as far as the cluster is concerned: stop the service, clear the directory, and
go back to step 2 with a fresh invite.

```sh
sudo systemctl stop lotusd
sudo rm -rf /var/lib/lotus
```

`systemctl start lotusd-bootstrap` then recreates the directory as it joins.
