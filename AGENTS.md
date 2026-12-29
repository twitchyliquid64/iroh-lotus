# iroh-lotus

iroh-lotus is a set of self-hosted services (files, git, a relay) that connect over iroh, and the ledger that they
share: **lotus**.

Lotus is a distributed ledger for slow-moving configuration and control data. It is a chain of signed messages. The
nodes gossip the messages to all online nodes via iroh. It is similar to etcd, but slow and with high integrity.

Unlike etcd, you can rewrite the chain of history to recover from a compromised node that pushes malicious entries.
This is possible only if compaction has not run on the oldest trustworthy message.

## Where the documentation is

| Subject | Location |
|---------|----------|
| What the project is, how to install and operate it | `README.md` and `docs/` (one page per service, plus `systemd.md` and `kubernetes.md`) |
| The design of a crate or a module, and the reasons for it | The `//!` docs of that crate or module |
| The crates, the rules that cross crates, the conventions | This file |

Rules:

 - Each fact has one location. Link to it from the other locations; do not copy it.
 - This file does not describe modules. Before you change a crate, read its `//!` docs. When you change what a crate
   does, change its `//!` docs in the same commit. If the change is visible to an operator or a user, change `docs/`
   too.
 - Write all documentation and comments in Simplified Technical English: short sentences, active voice, one word for
   one thing.

## Crate map

### The ledger

| Crate | Role |
|-------|------|
| `wire` | The types that serialize messages, in canonical CBOR, so messages have stable hashes and can be signed. Also the only signature verification (see [Signature verification](#signature-verification)). The conversions to iroh addresses are behind the `iroh` feature, so a control-socket client builds without a QUIC stack. |
| `schema` | The schema language of `_lotus_schema`, separate from the ledger that enforces it. Consensus-critical: an extension changes what nodes accept, also a keyword that judges nothing. |
| `storage` | The location of ledger state: the content-addressed version store, the envelope log (with `StoredAt`, the clock of this node), the in-memory and SQLite backends, and the conformance suite that every backend must pass. |
| `state` | The state that a chain produces. `Ledger::apply` advances the state by one envelope and enforces the schemas. `Chain` resolves forks, compacts, and adopts a checkpoint. |
| `render` | How an envelope is shown to a person: one stanza format, for `lotusctl chain` and `/chain` of `lotusweb`. |
| `sync` | Node-to-node sync: the peer wire protocol and the sans-io `Puller` and `Server` machines. |

### The daemon and its clients

| Crate | Role |
|-------|------|
| `lotusd` | The daemon. `Core` is the on-disk cluster (store, chain, signing keys). `Server` owns `Core` on one mainloop task, and other code reaches it only by actor messages through a `ServerHandle`. The module docs describe the actors on the iroh endpoint, invites, the join protocol and compaction. |
| `lotusd-rpc` | The protocol of the local control socket: length-prefixed canonical CBOR frames, one request per connection. It carries iroh ids as strings, so clients do not depend on iroh. |
| `lotus-sdk` | The Rust API for a running lotusd. It re-exports the request, response, `wire` and `schema` types, so a program depends only on this crate. |
| `lotusctl` | The command line client of a running lotusd. It talks to the daemon only through the control socket, with `lotus-sdk`, and holds no key. |
| `lotusweb` | The web view of a running lotusd, built on `lotus-sdk`, axum and htmx 4 (vendored in `static/`). |
| `version` | The version that every binary reports, from `git describe` against the `v*` tags at build time, not from the Cargo version. |

### The service layer

| Crate | Role |
|-------|------|
| `lotus-auth` | Delegated auth: a long-lived device key signs a short-lived `Delegation` to the endpoint key of one process. Also `Mode` (read-only or read-write), which every service shares. |
| `service-ledger` | The ledger data of a service, generic over a `Service`: the entry of an item (`endpoint`, `replicas`, `allowed_clients`), tickets, `Locate`, and (feature `sdk`) access through a control socket. |
| `service-runtime` | The runtime that every service server shares: the `view` of a namespace (last known good), the `Publisher` (claims), the `gate` (authenticate, judge, accept), and the `--relay` setting. |

### Files

| Crate | Role |
|-------|------|
| `filer-proto` | The protocol between a filer client and `filerd`, under its own ALPNs (plain and lz4). No handles: every operation names its file by `NodeId`. It uses `wire` only for its codec. |
| `filer-ledger` | `service-ledger` for the `filers` namespace. It is separate from `filer-client`, so a client far from a cluster does not need `lotus-sdk`. |
| `filer-client` | The client side of a filer: `Session` (one volume, over a connection that it makes again as necessary) and `push` (the bulk copy). It uses no ledger and no `lotus-sdk`. |
| `filerd` | The filer daemon. It serves directories as volumes over its own iroh endpoint, and mirrors them to replicas. |
| `lotusfs` | The client binary: commands on a volume, and the FUSE mount (Linux only). |
| `lotusfsweb` | `lotusfs` as a web page, with its own device key. It has the same layout as `lotusweb` but shares no code with it: the `Frame` extractor and the vendored htmx are copies, so change both together. |

### Git

| Crate | Role |
|-------|------|
| `git-proto` | The protocol between a git client and `gitd`, under the ALPN `lotus-git/1`: a handshake, then the raw stdin and stdout of the git process. |
| `gitd` | The git daemon. It serves the bare repositories below a root over its own iroh endpoint, and pushes them to replicas. |
| `lotus-git` | The git client: the `lotus-git` command and the remote helper `git-remote-lotus`. |

### Library

| Crate | Role |
|-------|------|
| `libraryd` | The library daemon. It serves the LAN catalog, the API and the MCP endpoint, shares snapshots through Lotus, and transfers immutable blobs over iroh. |
| `library-client` | The library API types and standalone HTTP client. |
| `lotuslib` | The library CLI, and the stdio MCP adapter that adds local files to the MCP endpoint of `libraryd`. |

### Relay

| Crate | Role |
|-------|------|
| `relay-ledger` | The relays in the ledger (`relays`), and `Admitted`: who a relay admits, from `_lotus_nodes`, `relays` and the namespaces in `relay-ledger::SERVICES`. |
| `relayd` | The relay daemon: an `iroh-relay` server that admits only what the ledger lists. |

## Rules that cross crates

 - **A service reaches the ledger only through the control socket of the local lotusd**, with `lotus-sdk`. Each
   service has its *own* iroh endpoint and key, in its own state directory.
 - **A nested write does not create the parents along its path.** Code that writes a field must write the whole
   parent when the parent is missing.
 - **Write per key.** Set one map entry, never a whole map from an old read, because other writers change the map at
   the same time.
 - **Nothing about connections goes into the ledger.** The ledger holds slow data: addresses, claims and grants.
 - **Last known good.** A server judges with the last ledger data that it read while lotusd is down, with a warning.
   Before the first read, it admits nobody. A client uses a cached address only when the source is unreachable, never
   when the ledger refuses.
 - **A server never overwrites the claim of another server**, and `lotusd` never changes a `_lotus_nodes` entry that
   is listed under another endpoint id. The operator decides which endpoint an item or a node *is*.
 - **A client is admitted by its device, never by its ticket.** A ticket contains no secret. A device listed under
   several names gets the lowest of their modes.
 - **Consensus-critical code**: `wire` (encoding, verification, `KeyId`), `schema` (the language) and `state` (apply
   and fork resolution). A change there can split the chain between nodes of different versions.
 - **Content that a client uploaded must never run with the access of a web page** (`lotusfsweb` serves it with
   `nosniff` and a `sandbox` CSP), and a web page refuses a write from another origin.

 - **All bytes that go on the wire or into the ledger go through the `wire` codec**, because digests and signatures
   depend on the canonical bytes. The `iroh` feature of `wire` stays off for `lotusd-rpc` and for everything that a
   control-socket client depends on.
 - **No write path goes around `Ledger::apply`.** State that has a schema conforms at every head, and the path-local
   schema checks are correct only because of this.
 - **`StoredAt` is the clock of this node only.** It is for inspection and for the retention floor of compaction,
   never for a consensus decision.
 - **In `lotusd`, the mainloop owns everything.** `Core::insert` is the only path that advances the chain. An object
   that the mainloop owns holds a `WeakServerHandle`, and a child actor that the mainloop awaits never awaits the
   mainloop, or shutdown deadlocks.
 - **In `lotusd`, an automatic write syncs first.** A write that no operator asked for (the address listing) calls
   `ServerHandle::sync` before it signs. A write onto a stale head makes a fork, and the fork can remove the writes of
   other nodes.
 - **A lost write is never silent.** `Core::insert` logs each envelope that loses a fork, and `Core::orphans` lists
   them. Keep both when you change fork handling.
 - **`peer_ingress` fails closed.** It serves sync only to an endpoint that `_lotus_nodes` lists. `bootstrap` is the
   only exemption, because a node joins in order to be listed.
 - **A new service namespace must be added to `SERVICES` of `relay-ledger`**, or relayd does not admit its servers and
   clients. A client calls `vouch` before each dial.
 - **TLS roots come from the store of the host**, never a compiled-in snapshot. A custom DNS resolver must get the
   same TLS config, or its DNS-over-HTTPS falls back to webpki-roots with no error.

## Signature verification

If different nodes disagree about which signatures are valid, the chain splits permanently. Fork resolution selects the
path with the highest *verified* signature weight. Thus nodes that disagree about one signature select different
canonical chains, and they never converge.

For this reason, `wire` verifies with `ed25519-zebra`, which implements [ZIP 215](https://zips.z.cash/zip-0215). ZIP 215
is a precisely specified rule set in which individual verification agrees with batch verification.

Rules:

 - Verify only through `wire`: `Key::verify` for an envelope, `PublicKey::verify_message` for other signed bytes (a
   delegation of `lotus-auth`). Never use the `verify` or `verify_strict` of `ed25519-dalek` on ledger signatures.
   Those are different rule sets, and `verify_strict` disagrees with the batch verifier of dalek itself.
 - Store keys and signatures as the bytes that arrived. Parse them only at verification time. A malformed key is a
   *failed verification*, never a decode error. If one node cannot decode an envelope and another node can, the result
   is the same chain split.
 - Signatures cover `Envelope::signature_digest`, not `Envelope::digest`. `Envelope::digest` also covers the
   signatures. Timestamps are in the signed part, so attach them before signing.
 - An envelope names its signing key by `KeyId`. `KeyId` is blake3 over the canonical encoding of the *public key*,
   never over the whole `Key`. The trusted key set, which resolves ids to keys, is ordinary ledger state. Weight and
   metadata are outside the id. Thus you can change the weight of a key, and the signatures that name the key still
   resolve to it. The derivation is consensus-critical: nodes that derive different ids resolve different keys for the
   same signature.

## Development conventions and hard rules

 - Use **Conventional Commits** for the commit message. Don't commit unless asked.
 - Every change: run `cargo clippy --all-targets -- -D warnings`, `cargo test`. Justify any #[allow(...)] with a comment.

### Rust coding standards

#### Functional over Imperative

 - Iterator chains over manual loops. map, filter, collect, try_fold, flat_map instead of for with mutable accumulators. Use for only when side effects dominate or control flow makes a chain awkward.
 - Combinators on Option/Result. map, and_then, ok_or, unwrap_or_else, map_err, not match that reconstructs the same enum.
 - Immutable by default. Only mut when required. Building a Vec by push? Try .collect().
 - No index-based iteration. .iter(), .enumerate(), .zip(), .windows(), .chunks() over for i in 0..xs.len().

#### Idiomaticity

 - Cheapest reference that works. `&str` over `&String`, `&[T]` over `&Vec<T>`, `&Path` over `&PathBuf`, `impl AsRef<Path>` at boundaries.
 - `impl IntoIterator<Item = T>` for consuming a sequence; `impl Iterator<Item = T>` for returning one (avoid allocating).
 - Make illegal states unrepresentable. Encode invariants in the type system: enums for mutually exclusive states (not bool flags + Options), non-empty collections via Vec1 or `(T, Vec<T>)`, parsed types instead of
   validated-then-passed-as-string. If a function can't be called in some state, that state shouldn't typecheck.
 - **Never `usize`/`isize` in wire types.** Their width follows the host, so the same value encodes differently on a
   32- vs 64-bit node and an over-range value silently truncates. Pick an explicit width (`u32`, `u64`) and let decoding
   reject what doesn't fit. Newtypes on wire fields validate, never sanitize — rewriting a decoded value makes it
   re-encode to different bytes than it arrived as, and the digests depend on those bytes.
 - Newtypes for domain values (struct UserId(u64)) over bare primitives. Use the https://crates.io/crates/nutype crate when the type needs trivial invariants enforced (non-empty, range bounds, regex, trimmed, etc.), it generates the
   validating constructor and keeps the inner value unconstructable elsewhere.
 - Default only when the default is meaningful.
 - Builder pattern for types with more than a couple of fields or any optional config. Owned style: pub fn with_x(mut self, x: T) -> Self, never &mut self -> &mut Self.
 - Cloning discipline. .clone() is fine for Arc/Rc and small Copy-ish types; cloning a String/Vec/HashMap to dodge the borrow checker means restructure or borrow instead.
 - Captured-identifier formatting. format!("{path}") over format!("{}", path).
 - Display for users, Debug for developers. Don't reuse one for the other.

#### Error Handling

- Library/internal crates: Create an enum type for errors, either crate-wide or for specific operations where it makes sense to have a distinct error.
- Use `Option` for trivial cases such as getter methods where the return value is not applicable in a valid case/variant.
- Application crates: anyhow::Result for opaque propagation. Attach .context(...) / .with_context(|| ...) at layer boundaries. User-facing CLIs use color_eyre instead of anyhow for better-formatted reports.
- unwrap()/panic! only for broken invariants. unwrap() in tests only; in production use expect("why the invariant holds"). Never for recoverable conditions.
- Never swallow errors. No let _ = result; or .ok() discards without a comment justifying it.
- Preserve the source chain. Wrap, don't replace; errors trace back via source().
- Validate at the boundary, trust within.

#### Comments

 - Docstring should describe the method in idiomatic Go style. Otherwise, comments should be extremely terse, avoid talking about the problem at hand and only document
   footguns or really unintuitive invariants a developer is likely to stumble upon when working in that code.

#### Other

 - Logging: Use tracing. Structured fields and spans, not interpolated strings: tracing::info!(pkg = %name, "building"), not info!("building {name}").
 - unsafe requires a // SAFETY: comment covering every caller invariant.
 - Testing: behavior, not implementation; one concept per test; insta for snapshot-shaped output; integration tests under tests/ for cross-crate flows.
 - Dependencies: prefer std, then crates already in the workspace, then crates listed on https://blessed.rs before reaching elsewhere. Versions are pinned in the workspace Cargo.toml; crate-level Cargo.tomls inherit via workspace = true,
   never specifying their own version.
