# Files: filerd, lotusfs and lotusfsweb

The file service serves directories as _volumes_. A client can mount a volume, copy files to
it, or use it in a browser.

| Binary | Runs on | What it does |
|--------|---------|--------------|
| `filerd` | a node of the cluster | Serves volumes. It lists them in the `filers` namespace. |
| `lotusfs` | each client | Mounts, reads and writes volumes. |
| `lotusfsweb` | any machine | Shows volumes as a web page. It is a client with its own device key. |

Read [services.md](services.md) first. It tells how devices, tickets, claims and replicas work.

## Serve a volume

A volume is a name and a directory. The volumes are configuration of `filerd`, not of the
ledger, because a directory is a fact about one machine.

```sh
filerd run --volume default=/srv/files --volume media=/mnt/media
```

`filerd` claims each volume in the ledger and writes its address. To see the result, on any
node:

```sh
lotusctl get filers
```

Important facts:

- `filerd` serves each client as the user that runs `filerd`. That user must be able to write
  to the directories. That user owns the files that clients make.
- `filerd` keeps its endpoint key in its state directory (`--state-dir`). The key is the
  identity of the filer in the ledger.
- If a directory does not exist, `filerd` tries again every few seconds. The directory can be
  a mount that is not ready yet.
- `filerd` does not serve files from a different filesystem that is mounted inside a volume.
- For direct connections, give `--bind` a fixed port and open that port in the firewall.

To run `filerd` as a system service, see [systemd.md](systemd.md#6-serve-files-with-filerd).

## Give a client access

On a client that is a node of the cluster, enroll the device:

```sh
lotusfs enroll default --mode rw
```

On a client that is not a node:

1. On the client, print the device id: `lotusfs id`.
2. On a node, list the id (see [services.md](services.md#list-a-device-by-hand)):

   ```sh
   lotusctl set filers default.allowed_clients.toms-laptop \
     '{"device": "<the id>", "mode": "rw"}'
   ```

3. On a node, print a ticket: `lotusfs ticket default`.
4. On the client, use the ticket in place of the volume name.

## Use a volume

Give the volume as a name (on a node) or as a ticket (anywhere):

```sh
lotusfs ls default /
lotusfs cat default /notes.txt
lotusfs put default /notes.txt < notes.txt   # write standard input to a file
lotusfs put default /docs/ report.pdf        # copy into docs/, as report.pdf
lotusfs mkdir -p default /docs/2026/q4
lotusfs rm default /notes.txt
lotusfs rmdir default /docs/2026/q4
lotusfs chmod default 0640 /docs/report.pdf
```

When `put` copies local files, it sends only the files that are different on the volume. To
copy a list of files, give the list with `--from` (`-` is standard input). The paths in the list
are relative to the local directory that you give:

```sh
find . -type f | lotusfs put default /backup . --from -
find . -type f | lotusfs put default /backup . --from - --delete   # also remove what the list does not name
```

Each command accepts `--json`, for scripts.

### Mount a volume

```sh
lotusfs mount default /mnt/default
```

Mount works on Linux only. It needs `fusermount3` (the `fuse3` package on Debian). The mount
continues when the filer restarts or moves.

## Browse a volume in a web page

`lotusfsweb` is a filer client with its own device key. Give it the volumes by name (on a node)
or by ticket:

```sh
lotusfsweb id                        # the device id to list
lotusfsweb enroll default --mode rw  # on a node: list itself as <hostname>-web
lotusfsweb serve default media       # http://127.0.0.1:8081
```

Each person who can open the page uses the volumes as this one client. Keep the page on
loopback, or put it behind a proxy that authenticates. If the grant is `ro`, the page shows no
forms.

With `rw`, the page can upload files, make directories and empty text files, rename and delete.
It can also edit a text file of at most 512 KiB in the browser. If the file changed after the
editor opened it, the page refuses the save and keeps the text; a second save replaces the
file.

To run `lotusfsweb` as a system service, see
[systemd.md](systemd.md#7-browse-files-with-lotusfsweb).

## Replicas

A second filer can hold a copy of a volume:

```sh
filerd run --replica default=/srv/copy --replica-name attic
```

The filer of the volume copies the directory to the replica. Clients that are allowed on the
volume can read the replica. See [services.md](services.md#replicas).

## Move a volume to a new filer

Start the new filer one time with `--takeover`:

```sh
filerd run --volume default=/srv/files --takeover
```

Clients that use the volume name find the new filer. Clients that use a ticket need a new
ticket.
