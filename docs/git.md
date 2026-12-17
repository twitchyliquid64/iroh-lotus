# Git: gitd and lotus-git

The git service serves bare git repositories over iroh. You use normal git commands with a
`lotus://` remote.

| Binary | Runs on | What it does |
|--------|---------|--------------|
| `gitd` | a node of the cluster | Serves the repositories below a root directory. It lists them in the `repos` namespace. |
| `git-remote-lotus` | each client | The git remote helper for `lotus://` and `lotus::` remotes. git runs it. |
| `lotus-git` | each client | Prints the device id, enrolls it, makes repositories, prints tickets and lists repositories. |

Read [services.md](services.md) first. It tells how devices, tickets, claims and replicas work.

## Serve repositories

`gitd` needs `git` on its `PATH`.

```sh
gitd run --root /srv/git
```

The repository `org/tool` is the bare repository `/srv/git/org/tool.git`. `gitd` finds each
bare repository below the root, and claims each one that no server has claimed.

A repository name is one or more segments separated by `/`. A segment contains only `a-z`,
`0-9`, `-`, `_` and `.`, and does not start with `.`.

Print the id of this gitd. You need it to make repositories from a client:

```sh
gitd id
```

Important facts:

- `gitd` keeps its endpoint key in its state directory (`--state-dir`). The key is the identity
  of this gitd in the ledger.
- `gitd` never deletes a repository. If the ledger gives a repository to a different gitd,
  this gitd stops serving it and keeps the directory.
- `gitd` runs git with a fixed command and an empty environment. It adds only `HOME`, `PATH`,
  `GIT_CONFIG_NOSYSTEM=1`, `GIT_PROTOCOL`, and the identity of the client.
- `--git-limit` sets the maximum number of git processes (default 32). `gitd` refuses a client
  over the limit.

To run `gitd` as a system service, see [systemd.md](systemd.md#8-serve-git-repositories-with-gitd).

## Set up a client

Install `git-remote-lotus` and `lotus-git` on the `PATH` of the client. git finds the helper by
its name.

The client keeps its state in `~/.lotus_git/`:

| File | Contents |
|------|----------|
| `key` | The device key. `lotus-git` makes it on first use. |
| `config.toml` | Optional settings: `name`, `lotus_state_dir`, `relay`. |
| `cache/` | The last address of each repository. The helper uses it when `lotusd` does not answer. |

The environment overrides the files: `LOTUS_GIT_HOME` (the directory), `LOTUS_GIT_KEY` (the key
file), `LOTUS_GIT_RELAY` (the relay setting) and `LOTUS_STATE_DIR` (the state directory of the
local lotusd).

## Give a client access

On a client that is a node of the cluster:

```sh
lotus-git enroll org/tool --mode rw
```

On a client that is not a node:

1. On the client, print the device id: `lotus-git id`.
2. On a node, list the id:

   ```sh
   lotusctl set repos org/tool.allowed_clients.toms-laptop \
     '{"device": "<the id>", "mode": "rw"}'
   ```

3. On a node, print a ticket: `lotus-git ticket org/tool`.

A device with `ro` access can clone and fetch. gitd refuses its push before git starts.

## Clone and push

On a node, use the repository name. The helper finds gitd in the ledger:

```sh
git clone lotus://org/tool
cd tool
git push origin main
```

On a client that is not a node, use the ticket:

```sh
git clone lotus::lotusgit1…
```

`git archive --remote=lotus://org/tool` also works.

The helper offers only the git `connect` capability. With `connect`, git uses protocol v0. git
uses protocol v2 only with `stateless-connect`.

## Make a new repository

From a node, list the repository for a gitd:

```sh
lotus-git create org/new --on <the id that gitd id printed>
```

That gitd sees the entry, makes the bare repository and writes its address. Then enroll and
clone as usual.

## List repositories

```sh
lotus-git ls
```

```
org/new    3b6a27bc1f    rw
org/tool   3b6a27bc1f    ro
```

The columns are the repository, the gitd that serves it, and the mode of this device (`-` for
no access).

## Hooks

Hooks in a repository run as usual. gitd gives each git process two variables:

- `LOTUS_CLIENT_DEVICE`: the device id of the client.
- `LOTUS_CLIENT_NAME`: the name of the client in `allowed_clients`.

A `pre-receive` hook can use them to control which client can push to which branch.

## Replicas

A second gitd can hold a copy of a repository:

```sh
gitd run --root /srv/git-copy --replica org/tool --replica-name attic
```

The gitd of the repository pushes to the replica with `git push --mirror` after each push, when
the replicas change, and at each `--mirror-interval`. This push runs `git-remote-lotus`. Give
its directory with `--helper-dir` if it is not on the `PATH` of gitd.

Clients that are allowed on the repository can clone from the replica.

## Move a repository to a new gitd

Copy the bare repository to the new root. Then start the new gitd one time with `--takeover`.
Clients that use `lotus://` find the new gitd. Clients that use a ticket need a new ticket.
