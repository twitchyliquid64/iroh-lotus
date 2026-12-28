# Distributed library

Each operator runs a library. All libraries in one trusted Lotus cluster automatically
share a catalog. A reader can search the whole catalog from a browser on the local network.
The first time a reader opens a remote document, the local library fetches it, keeps it and
becomes another source.

## Run a library

Build and install the daemon on a host with a running `lotusd`. Install `lotuslib`
on each machine that needs the CLI or the MCP adapter. An agent that only organizes the
catalog needs no installation.

```sh
cargo install --path crates/libraryd --locked
cargo install --path crates/lotuslib --locked
```

Use `libraryd` and the local `lotusd` from the same release. The control socket
supports guarded writes so a change of canonical head cannot race a claim or
snapshot update.

Start with a loopback listener.

```sh
libraryd --state-dir "$HOME/.local/state/libraryd" serve --name alice
```

Open `http://127.0.0.1:8090/`. Specify `--socket /path/to/control.sock` to select a
particular Lotus control socket. Use `--relay ledger` to use the cluster's relays.
Start a second library with a different state directory and name. The servers find
each other when the registration reaches their local Lotus daemons.

On a LAN, give the library a DNS name and a certificate trusted by readers and
writers. Supply one `--allow` per client subnet and one `--host` per accepted name
or address. Repeat `--listen` to bind more than one address. The listener
checks the client's socket address.

```sh
libraryd --state-dir /var/lib/libraryd serve --name alice \
  --listen 192.168.1.10:8443 --allow 192.168.1.0/24 --host library.home.arpa \
  --tls-cert /etc/libraryd/fullchain.pem --tls-key /etc/libraryd/key.pem \
  --relay ledger
```

Issue a token on the server and save it in a file readable only by the writer.
Share the token with that writer through a secure channel.

```sh
umask 077
libraryd --state-dir /var/lib/libraryd issue agent > writer.token
```

Configure the CLI with `LOTUSLIB_URL=https://library.home.arpa:8443` and
`LOTUSLIB_TOKEN_FILE=/path/to/writer.token`. A deposit needs a metadata JSON file
with at least `kind` and `title`.

```sh
lotuslib search '"reference transport"'
lotuslib deposit standard.pdf --metadata standard.json --request-id standard-42
lotuslib find 'ISO 9001:2015'
```

The library serves MCP over HTTP at `/mcp`. An agent needs only the URL, and a writer token
to make changes. For example, with Claude Code:

```sh
claude mcp add --transport http library https://library.home.arpa:8443/mcp \
  --header "Authorization: Bearer $(cat writer.token)"
```

To let an agent deposit and download files by path, run `lotuslib mcp`
as a stdio MCP server instead. It has all the tools of `/mcp` and adds the tools for files.
The MCP host can supply the same environment settings. Its tools take absolute paths.

Use `libraryd --state-dir /var/lib/libraryd revoke agent` to revoke a writer.
Use `lotusctl unset libraries alice` to remove Alice's registration. A new
daemon can claim a name on its first start. To restore a removed registration or
take over a name explicitly, start it with `serve --takeover`.

## Scope

- Accept PDF and EPUB deposits from any machine on the operator's LAN. The library manages
  the files. It does not watch directories or depend on the machine that supplied a file.
- Let people and agents supply and correct metadata. An agent can use the Model Context
  Protocol (MCP) without access to the server's filesystem or the Lotus control socket.
- Keep the complete catalog at every library. Search metadata locally, even when peers are
  offline. Do not index document contents.
- Allow anonymous reading on loopback and the configured LAN. Use iroh for all communication
  between libraries. Only libraries in the cluster can participate in federation.
- Leave physical lending, OCR, external metadata services, OPDS and filesystem mounts for
  later. The first release needs no model provider or external catalog.

**Cross-library editing is an explicit non-goal.** Only the library that publishes a
record can change it. Imported records are read-only. A writer must connect directly to
the publishing library on its LAN and authenticate there. Libraries never forward or
queue edits for one another.

## Deployment

The usual installation has one library server on an operator's internal network and
many client machines. Only the server runs `libraryd` and `lotusd`. A laptop needs no
Lotus membership, control socket, iroh endpoint, device enrollment or catalog replica.

| Machine | What to install | What to configure |
|---|---|---|
| Internal server | `lotusd` and `libraryd` | Cluster membership, storage, library name and LAN listener |
| Reader's computer or phone | A browser | The library URL |
| Agent's laptop | Nothing, or standalone `lotuslib` for deposits by path | The library URL and a writer credential |
| Other API client | Any HTTPS client | The library URL and a credential for writes |

```text
 Laptop or other LAN client              Internal server
 ┌────────────────────┐                 ┌──────────────────────────────┐
 │ Browser            │                 │ libraryd                     │
 │ lotuslib CLI       ├── LAN HTTPS ───►│   reader and deposit API     │
 │ Agent → MCP adapter│                 │   catalog and search index   │
 │ API clients        │                 │   managed document store     │
 └────────────────────┘                 │   peer sync and transfer     ├── iroh ──► peers
                                        └──────────────┬───────────────┘
                                                       │ local control socket
                                                 ┌─────▼─────┐
                                                 │  lotusd   │
                                                 └───────────┘
```

### A deposit from a laptop

1. The operator gives the user an internal URL such as `https://library.home.arpa`.
   The laptop resolves it through LAN DNS. It never queries Lotus to find the server.
2. The user configures the agent to launch `lotuslib mcp` on the laptop. The adapter
   reads the server URL and writer token from local configuration. The agent does not
   need the token in its prompt or tool arguments.
3. The agent inspects a local PDF and searches the catalog. It passes metadata and a
   absolute path to the adapter. The adapter uploads the file over HTTPS.
4. The server returns a deposit receipt. The laptop can now disconnect. The server
   holds the file, shares the record and serves other libraries over iroh. Only the
   server counts as a source.

If the laptop cannot reach the server, the adapter reports the failure. It never
joins the cluster or dials a remote peer. After a lost response, retry with the same
request ID as described in [Deposits and edits](#deposits-and-edits).

## Components

| Crate | Responsibility |
|---|---|
| `libraryd` | Serve the browser and API from one origin. Own local records, snapshots, the search index, blob storage and federation. |
| `library-client` | Define shared API types and the HTTPS client. Keep iroh and the Lotus SDK out of its dependencies. |
| `lotuslib` | Adapt CLI commands to the client methods. Forward MCP requests to the daemon and add the tools that use local files. Keep catalog rules in the daemon. |

Run the HTTP and blob servers alongside a Lotus watcher and periodic reconciliation.
Accept deposits synchronously, with a 512 MiB limit per document. Reconcile local changes and missing snapshots on startup,
on notifications and on a timer. Retry failures on the next pass. There is no job queue.

### One blob store

Use [iroh-blobs](https://docs.rs/crate/iroh-blobs/0.105.0) for immutable PDF and EPUB
files and both snapshot types. Use its native transfer protocol for all three. A peer
can request a blob by digest. There is no library-specific peer API for record changes.

The daemon checks the remote endpoint at connection setup. It checks each
blob request against its committed inventory and current verified snapshots.
Persistent tags retain committed files through restart and garbage collection.

## Server membership and discovery

Each library has one name in `libraries` and a persistent endpoint key in its own state
directory. Use the [service entry and claim rules](services.md#claims) from
`service-ledger` and `service-runtime`. Reach the local `lotusd` through `lotus-sdk`.
Write only the library's own claim and snapshot pointers. Never replace another
endpoint's claim automatically.

The ledger holds registrations and [snapshot pointers](#snapshot-pointers).
Keep publications, document bytes, inventory contents, connection status and local API
credentials out of it. A library that holds a document is a source for that digest.
Leave the service `replicas` field empty.

1. Read the namespace and subscribe to changes. Read it again after a notification or
   reconnect. Check the local claim after a change of canonical chain.
2. For each other registered library, schedule catalog sync and inventory sync. No operator
   has to subscribe to individual libraries or grant each pair access.
3. Admit a peer only when its authenticated iroh endpoint is a current primary library
   endpoint. This requires a library peer check in place of the usual enrolled client
   check. A LAN token grants no peer access.
4. Follow the [last known good rules](services.md#when-lotusd-stops). Before the first
   successful read, admit no peers. On removal, close the peer connection, stop dialing
   that endpoint and exclude its sources. Keep verified local files.
5. Add `libraries` to `relay-ledger::SERVICES`. Follow the [relay rules](services.md#relays)
   and call `vouch` before each dial.

A library name is a display label. Use the endpoint ID to identify a source. After an
explicit takeover, the new endpoint must report its own inventory before it counts as a
source.

## Catalog model

Use one record per published edition. Each record has a stable ID. Qualify it with
the publishing library's endpoint ID when combining catalogs. Each document in the record
describes one exact file. Separate its digest from the list of libraries that hold it.

```json
{
  "id": "ed-42",
  "version": 1,
  "metadata": {
    "kind": "standard",
    "title": "Example Transport Specification",
    "authors": ["Example Standards Group"],
    "identifiers": [{ "scheme": "EXAMPLE", "value": "42:2026" }],
    "published": "2026",
    "language": "en",
    "tags": ["networking", "transport"],
    "supersedes": ["alice/ed-41"]
  },
  "documents": [
    {
      "hash": "b3:abc123…",
      "filename": "example-42.pdf",
      "size": 15518924,
      "media_type": "application/pdf"
    }
  ]
}
```

The example uses `alice` for an endpoint ID and abbreviates the digest. Preserve identifier spelling. Support ISBN, DOI
and identifiers from standards bodies. Allow multiple identifiers or none. Include
edition labels, publisher, descriptions and notes when available. Use explicit links
such as `edition_of`, `supersedes`, `amends` and `corrects` to group related records for
browsing. A link refers to another record without changing it.

Show the formats of an edition together. Display a separate source count for each
digest. Never substitute a different PDF for the requested digest.

## Deposits and edits

A person or agent searches the catalog before depositing a PDF or EPUB. The server
recognizes identical bytes by their BLAKE3 digest. A title or identifier match is only
a suggestion. The agent can inspect candidate files, compare editions and document
the difference in local metadata. There is no review queue or confirmation workflow.

| What the writer finds | Action at the receiving library |
|---|---|
| New edition | Create a local record with a title, kind, file and any known metadata. |
| Identical bytes in a local record | Refuse the deposit and name that record. Never make a second record for one file. |
| Identical bytes listed only at a peer | Store the verified bytes and publish the inventory change. Reuse the imported description. |
| Another format or variant of a local edition | Attach the file to that record. Preserve both digests. |
| Different file for an edition published by a peer | Create a local record with an explicit link to the related edition. Leave the peer's record intact. |

For example, Bob can deposit Alice's exact PDF without creating a second record.
If Bob has an EPUB of the same edition, he can publish his own record with a
`same_edition_as` link to Alice's record. The browser can group these two records.
Alice retains control of her description even when her server is offline.

1. The writer supplies a request ID and selects an action. The client streams the file
   and metadata over HTTPS. For a local attach or edit, check the record version and
   reject stale updates. Reject writes to imported records.
2. Enforce the upload limit and check the file format. Import the bytes into the blob
   store. Reject a mismatch with a supplied digest. A client-supplied digest alone
   cannot establish possession.
3. Retain the verified blob. In one SQLite transaction, save the receipt, apply local
   record changes and update the local inventory. Return the record ID and digest.
   The client can disconnect before snapshot publication.
4. On a retry with the same writer and request ID, return the original receipt. Reject
   reuse with different input. On restart, reconcile committed references with the
   store. Never publish missing or uncommitted files.

Editing metadata changes only the local catalog. For a removal, see
[Removal and withdrawal](#removal-and-withdrawal). It never changes another library's inventory.

## Catalog synchronization

Each library publishes two immutable blobs. Every server keeps the latest verified files
from all libraries and builds a combined SQLite index. A new server and a server returning
after a long outage follow the same procedure. Both fetch only the current snapshots.

| Snapshot | Complete contents for one library | Publish when |
|---|---|---|
| `catalog.cbor.zst` | All local edition records with their document descriptions and links | The library adds or changes metadata or document links |
| `inventory.cbor.zst` | Sorted, unique digests of all complete documents the library can serve | The library gains or loses a verified file |

A catalog excludes records imported from other libraries. An inventory includes files
retrieved from peers. Neither snapshot contains publication bytes. For example, Alice
deposits a new book and publishes both snapshots. Bob reads it and publishes only his
inventory. Alice corrects the title and publishes only her catalog.

### Snapshot pointers

Extend the library service entry with two optional fields, `catalog` and `inventory`.
Each points to one complete compressed file. For example, the new fields under
`libraries.alice` could look like this. The example abbreviates the digests.

```json
{
  "catalog":   { "hash": "b3:abc123…", "generation": 42, "size": 1827391 },
  "inventory": { "hash": "b3:def456…", "generation": 17, "size": 32768 }
}
```

Use the BLAKE3 digest of the compressed bytes and their length in bytes. Use independent
`u64` generations for diagnostics. The digest in the current canonical Lotus entry selects
the file, even if fork resolution moves a generation backwards. A missing pointer means
the dataset has not been published. Publish an explicit empty snapshot to clear a dataset.

### Publishing

1. Batch catalog changes over a short interval. Batch inventory changes over a longer
   interval so a burst of reads produces one Lotus write. Bound both delays. On restart
   or recovery of `lotusd`, compare the local datasets with the published snapshots.
2. Read a consistent view of the changed dataset. Sort records by stable ID. Include a
   format version, dataset kind and originating endpoint ID. Encode with the
   [wire codec](../crates/wire/src/lib.rs) and compress deterministically with Zstandard.
3. Store the immutable file locally before publishing its pointer. Skip a write if the
   digest is unchanged. Update only the affected field under the library's own claim.
4. Check that the canonical entry still lists the local endpoint and intended digest.
   Retry a lost pointer update while the local endpoint still holds the claim. If data
   changed during publication, schedule another batch.

### Fetching and importing

1. Compare the pointers in Lotus with locally installed digests on startup, after a
   notification and on reconnect. Fetch only changed files. The two pointers can arrive
   in either order. Match sources to documents by digest whenever either dataset changes.
2. Fetch by digest over iroh from the origin or any admitted library with a verified
   copy. Retain current compressed snapshots so a peer can start while the origin is
   offline. Bound transfer and decompression sizes.
3. Verify the length and hash before decoding. Check the format, kind, originating
   endpoint and record structure. Reject files from a previous endpoint after takeover.
   If the pointer changed during transfer, fetch the current target instead.
4. In one transaction, replace only that origin's rows for the dataset and update the
   index and installed digest. Rows absent from the new snapshot disappear from that
   dataset. Never delete local document bytes as a side effect of import.
5. If a transfer or validation fails, keep the previous verified data, mark it stale
   and retry. A failed first import leaves that dataset unavailable. Other libraries
   remain searchable.

### Search and browsing

Use SQLite FTS5 to index public metadata, including identifiers, contributor
names, filenames, descriptions, tags and notes. Index identifier variants so that a
query such as `ISO 9001` finds `ISO 9001:2015`. Support free text, phrases and filters for
kind, format, contributing library and local availability. Exclude document body text,
credentials and deposit receipts.

A word matches as a prefix, so `consen` finds `consensus`. A phrase in quotation marks
matches whole words. Rank a match in the title above a match in the other metadata. Without
search text, order the results by title.

The browser opens on shelves: the titles that arrived most recently at this library, then
one shelf for each kind. The results page can also sort by publication date or by arrival.
Each library records arrival times by its own clock and does not share them. The covers are
drawn from the metadata. They are not images from the documents.

Update the index with the catalog transaction. Rebuild the index from local records and
verified catalog snapshots without losing unpublished changes or fetching documents.
A search never waits for a peer. Keep unavailable titles visible with their
last known sources and an indication when availability is stale.

## Retrieval and source counts

Use the local store for this library and the latest verified inventory for each peer.
A catalog entry alone never counts as a source.

For each digest, count distinct registered endpoints with a positive inventory entry.
Include the local library once if it holds the file. Show three facts separately.

- **Known sources** includes offline libraries that last reported a copy.
- **Online sources** includes the local copy and known sources with a live peer session
  and a matching inventory entry. A disconnected peer immediately leaves this count.
- **Available locally** means the node holds a complete verified file.

For example, after Bob opens Alice's PDF, both libraries show two sources once they sync.
If Alice goes offline, Bob sees two known sources, one online and a local copy.

### First read

1. A document GET checks the local store. A catalog lookup or HTTP HEAD never starts
   replication. Combine simultaneous reads of the same digest into one transfer.
2. If the document is absent, reserve space and try an online source. If necessary, dial
   other known sources. Ask for the exact digest. A source serves only its own local
   bytes, so a miss cannot cause a loop of requests between libraries.
3. Fetch the complete file even for a range request. Continue if the reader disconnects.
   For the first release, verify the byte length and digest before returning any bytes.
   This makes the first read slower for large files. Later versions can stream ranges
   early if the transfer protocol verifies each range independently.
4. Install the file and update the inventory as for a deposit. Schedule an inventory snapshot.
   Serve the requested range or the whole document. Use the digest as the HTTP ETag.
5. Discard a corrupt transfer and try another source. If no source succeeds, return
   `503` and retain the catalog record. If local storage is full, return `507`. Never
   announce a partial file or silently evict another document.

Retain every verified file until an operator explicitly removes it. Bound concurrent
fetches and reserve free disk space so anonymous reads cannot fill the host filesystem.

## Local interfaces

Bind to loopback by default. An operator can enable specific LAN addresses and client
subnets. Check both IPv4 and IPv6. Restrict accepted Host values to configured names
and addresses. Require TLS on LAN listeners. Keep the Lotus socket, token management
and peer protocol off the reader interface.

Anyone who can reach the permitted listener can browse and download every published file.
Other libraries retain and serve copies of a deposited file. Deposit only material intended for this distribution. There is no private collection in this design.

The library logs each PDF or EPUB that it sends. The `/fetches` page shows the time, the title,
the bytes sent and who received the file. Another library has its name from the ledger. A
client of the listener has no identity, so the page shows it as `Web or CLI`. Anyone who can
reach the listener can read this page. The log does not show later copies that another library
gives out, and it does not include catalog and inventory snapshots. Rows do not expire.

Issue a separate revocable API token to each writer or agent. Manage tokens on the host.
Store token verifiers locally. Never put tokens in URLs, peer messages, catalog records
or logs. Reject cross-origin browser writes. Serve uploaded files with `nosniff` and a
sandbox CSP, as in [lotusfsweb](../crates/lotusfsweb/src/raw.rs). Escape all metadata
when rendering pages.

### API, CLI and MCP

The table shows operations under `/v1`. The CLI uses this API. `/mcp` serves the MCP tools,
except `get_document`, `deposit` and `attach_document`. Those three use files on the agent's
machine, so only `lotuslib mcp` has them.
Return stable IDs, paginated lists, structured errors and record versions. The browser
pages are read-only. A writer uses the CLI, the MCP adapter or the API. Use the z-base-32 endpoint ID in a qualified record ID. Encode the ID as one URL path segment in place of `{id}`.

| HTTP operation | CLI | MCP tool | Access |
|---|---|---|---|
| `GET /publications?q=…` | `search` | `search` | Reader |
| `GET /publications?identifier=…` | `find` | `find_by_identifier` | Reader |
| `GET /publications/{id}` | `show` | `get_publication` | Reader |
| `GET /publications?digest=…` | `check` | `check_document` | Reader |
| `GET /documents/{digest}/sources` | `sources` | `list_sources` | Reader |
| `GET /documents/{digest}` | `get` | `get_document` | Reader |
| `POST /deposits` | `deposit` | `deposit` | Local writer |
| `POST /publications/{id}/documents` | `attach` | `attach_document` | Local writer |
| `DELETE /publications/{id}/documents/{digest}` | `detach` | `detach_document` | Local writer |
| `DELETE /publications/{id}` | `delete` | `delete_publication` | Local writer |
| `POST /publications/{id}/merge` | `merge` | `merge_publications` | Local writer |
| `GET /deleted` | `deleted` | `list_deleted` | Local writer |
| `POST /deleted/{deletion}/restore` | `restore` | `restore_deleted` | Local writer |
| `PATCH /publications/{id}` | `edit` | `update_metadata` | Local writer |
| None | None | `list_terms` | Reader |

Use `Authorization: Bearer <token>` for writes. Uploads use multipart form data
with a JSON `metadata` field followed by a `file` field. Use an `action` of
`create`, `copy` or `attach`. Supply a `request_id` for every upload and an
`expected_digest` when available. Include `metadata` for a create, `digest`
for a copy and the qualified `id` and `version` for an attach. On an edit
send a JSON object with `version` and the complete updated `metadata`. On a
detach or a delete send the record version in the `version` query parameter. On a merge
send a JSON object with `version`, `into` and `into_version`.

Reader responses page with `offset` and `limit`. Use `next_offset` to request
the next page. Search parameters include `kind`, `library`, `format` and `local`.
Set `format` to `application/pdf` or `application/epub+zip`. Set `local=true`
to find records with a local copy. Document requests support a single HTTP
byte range. API error responses contain an `error` message.

A deposit creates a local edition record or adds a verified copy of a known digest.
An edit can change metadata and relationships. Return the publishing library and
whether the record is local in search results. A digest lookup returns matching records
even when the local store lacks the bytes.

`list_terms` counts the kinds, tags, authors and publishers in use, so an agent can reuse
them and find variants. `update_metadata` changes only the fields that it receives, but the
HTTP `PATCH` and the CLI replace all the metadata. `/mcp` is stateless and uses the same
writer tokens as the API.

Run `lotuslib mcp` over standard input and output on the agent's machine. Configure the
library URL and credential there. The adapter opens any file that its user can read, and
streams its bytes to the library. It does not limit the agent to a directory: the MCP host
controls which tool calls run. A download never replaces a file, and returns a local file
reference. Keep large binary data out of model prompts. The daemon
never opens a server path or fetches an arbitrary URL supplied by an agent.

## Removal and withdrawal

A local record has at least one file, and each file belongs to a record. Thus a record and
its files go together. To remove a wrong record, delete it. To remove one of several files,
detach it. The last file of a record cannot be detached. To join two records of one edition,
merge them: the files and the local links move, and the first record is deleted.

Each removal is a soft delete. The record and its files leave the catalog, the search and
the inventory immediately, but the library keeps them for 30 days. A writer can list and
restore them in that time. Then the library erases each file that no record uses. A record
of another library also counts as a use. No API operation erases a file earlier.

Stop the daemon and run `libraryd --state-dir /var/lib/libraryd remove <digest>` to
withdraw a local copy of a file from another library. Start the daemon again to publish the new inventory. Use
`libraryd --state-dir /var/lib/libraryd rebuild-index` while the daemon is stopped
to rebuild the metadata index.

- Removing such a copy withdraws that source. Warn if it is the last known source.
  Keep the catalog record. A later read can fetch the file again.
- Correcting a mistaken edition link changes the catalog. It does not delete any bytes.
- Removing a library from Lotus ends federation with that endpoint. It cannot recall
  files already copied elsewhere.

Remote catalog withdrawal is outside the scope of this release.

## Acceptance scenarios

Use three libraries in one test cluster and an unregistered fourth endpoint.

1. **Join.** Start Alice and Bob. Deposit a PDF at Alice. Start Carol. Carol finds the
   title without configuration and has no document bytes. The fourth endpoint cannot
   sync or fetch the file.
2. **Agent deposit.** Give a laptop only `lotuslib` and HTTPS access to Alice's server.
   Deposit an EPUB through MCP. Retry after a lost response. Check that there is one
   record and Alice is the only source. Shut down the laptop. Find the EPUB through
   Bob's browser and CLI, then download it from Alice through Bob's server.
3. **Replication.** Two readers at Bob request different ranges of Alice's PDF at once.
   Bob fetches one complete copy. Disconnect Alice. Carol can now retrieve it from Bob.
   After synchronization, Carol sees three known sources and two online.
4. **Failure.** Interrupt a transfer, supply corrupt bytes and exhaust available storage
   in separate runs. No partial copy appears in the inventory. A later retry can succeed.
5. **Search.** Find a standard by designation and a phrase in its description. A unique
   phrase present only in the PDF yields no match. Repeat while all peers are offline.
6. **Variants.** An agent compares two PDFs with the same identifier and different
   digests. Attach both to one local record. Detach one, then restore it, and verify that both files open.
7. **Ownership.** Bob tries to change Alice's title and attach a document through his
   server. Both requests fail immediately, even when Alice is offline. Bob can publish
   a linked local record. Reconnecting never changes Alice's record.
8. **Access.** Anonymous reads succeed. Anonymous writes, revoked tokens, cross-origin
   writes and requests from outside the configured networks fail. Removing a registered
   peer closes its session and removes it from source counts.
9. **Recovery.** Restart after a file install but before the database commit. No phantom
   source appears. Retry an interrupted snapshot import and rebuild the search index
   without fetching documents.
10. **Offline origin.** Bob imports Alice's catalog. Disconnect Alice and start Carol.
    Carol retrieves Alice's snapshot from Bob and verifies it against Lotus. A corrupt
    replacement leaves Carol's previous catalog searchable.
11. **Batch import.** Deposit multiple files within one publication interval. Verify one
    update per changed pointer. A peer that missed several batches fetches only the
    latest catalog and inventory. A burst of reads changes only the inventory.
