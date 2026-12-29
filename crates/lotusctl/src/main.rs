//! `lotusctl`, the command-line client of a running `lotusd`.
//!
//! The binary talks to the daemon only through its control socket, with
//! `lotus-sdk`. It reads no ledger data from disk, binds no iroh endpoint,
//! and holds no key: the daemon signs each write. A request uses one
//! connection, and `watch` reads the stream of answers until it is
//! interrupted.
//!
//! The socket is `local.sock` in the state directory of the daemon. The
//! directory is `--state-dir` (or `LOTUS_STATE_DIR`). If neither is set, it
//! is the first that exists of the directory of the user and
//! `/var/lib/lotus`, the directory of a machine-wide daemon
//! (`lotus_sdk::find_state_dir`).
//!
//! `--format` sets the output:
//!  - `text` (the default) prints labelled lines for a person. `chain` and
//!    `show` print one stanza for each envelope, from the `render` crate.
//!    `--color` controls the colour.
//!  - `json` prints one pretty-printed JSON document, never coloured.
//!    `watch` prints one JSON object on each line, because its output is a
//!    stream.
//!
//! Values are plain JSON literals, for input and for output. Plain JSON has
//! no form for a trusted key. `--tagged` selects the tagged JSON form of the
//! ledger, which has a form for each value type, and `set-key` writes a key
//! directly.
//!
//! A failure prints the error on standard error, and the exit code is 1.

use std::{collections::BTreeMap, fmt, path::PathBuf, process::ExitCode, time::Duration};

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use lotus_sdk::{
    Client,
    rpc::{
        AnsweredOnce, Attempt, ChainWalk, Compacted, Connected, EnvelopeFrame, GetEnvelopes,
        InviteCode, Len, MapMeta, Method, NamespaceChange, NamespaceList, NodeStatus, PeerInfo,
        PeerState, Queried, QueryKind, Shape, ValueAt, ValueMeta, WatchEvent, WatchSelector,
        WeakDelete, WeakDeleteMatching, WeakIncrement, WeakPush, WeakSet, WriteOutcome, Written,
    },
    wire::{
        EnvelopeDigest,
        keys::{Key, PublicKey},
        msg::{Match, NamespaceKey, Predicate, Value},
        subkey::SubkeyPath,
    },
};
use render::{ColorChoice, Entry, Render};
use tokio::runtime::Builder;

#[derive(Parser)]
#[command(name = "lotusctl", version = version::VERSION, long_version = version::LONG_VERSION)]
#[command(about = "Controls a running iroh-lotus daemon")]
struct Cli {
    #[command(subcommand)]
    command: Command,

    #[command(flatten)]
    global_args: GlobalArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Generate shell completion script
    #[command(long_about = "Generates a shell completion script for lotusctl.\n\
        The shells are bash, zsh, elvish and fish.\n\n   \
           source <(lotusctl completions bash)")]
    Completions(CompletionsArgs),
    /// Prints the canonical chain that the daemon holds, oldest envelope first
    #[command(
        long_about = "Prints the canonical chain that the daemon holds, oldest envelope first.\n\n\
        With --orphans, prints the orphans instead: the envelopes in the daemon's \
        log that are not on the canonical chain. A fork has one winner, so each \
        orphan is a write that is lost. Read what it wrote, and write it again if \
        it is still wanted. The daemon holds an orphan until compaction prunes it."
    )]
    Chain(ChainCommand),
    /// Prints the named envelopes, from any position in the daemon's log
    Show(ShowCommand),
    /// Prints a value from a namespace, and the head at which it was read
    #[command(alias = "read")]
    Get(GetCommand),
    /// Lists each namespace in the ledger and the shape of its value
    #[command(
        alias = "ls",
        long_about = "Lists each namespace in the ledger and the shape of its value.\n\n\
        The command reads at the current head of the daemon, and prints that \
        head. For each namespace, it prints the shape of the root value: \
        `map`, `array` or `leaf`. A path can go into a map or an array. A leaf \
        is a string, an integer, a boolean or a trusted key, and a path cannot \
        go into it. Use `get` to see the value of a namespace."
    )]
    List,
    /// Reports the number of entries in a map or array, without fetching it
    #[command(
        alias = "count",
        long_about = "Reports the number of entries in a map or array, without fetching it.\n\n\
        The command reads at the current head of the daemon, and prints that \
        head. Only the count goes over the socket. Thus the cost does not \
        depend on the size of the value, and `get` is not necessary.\n\n\
        A leaf (a string, an integer, a boolean or a trusted key) has no \
        entries. The command reports it as a leaf, not as zero. It reports a \
        path that addresses nothing as not set."
    )]
    Len(LenCommand),
    /// Lists the keys of a map, without fetching their values
    #[command(
        long_about = "Lists the keys of a map, without fetching their values.\n\n\
        The command reads at the current head of the daemon, and prints that \
        head. Only the keys go over the socket, never the values. For an \
        array, the command lists the indices, from 0. A leaf has no keys, and \
        a path that addresses nothing has no keys."
    )]
    Keys(KeysCommand),
    /// Writes a value into a namespace
    #[command(
        alias = "weak-set",
        override_usage = "lotusctl set <NAMESPACE> [PATH] <VALUE>",
        long_about = "Writes a value into a namespace.\n\n\
        The daemon chains the write onto its current head, with no condition \
        on the old value, and signs it with the key of this node only. With a \
        PATH, the value replaces the value at the path, and every parent of \
        the path must exist. Without a PATH, the value replaces the whole \
        namespace, and the command makes the namespace if it does not exist.\n\n\
        The value is always the last argument. Thus `set cfg 7` writes the \
        whole namespace, and `set cfg port 443` writes one key in it.\n\n\
        The value is always a JSON literal: a string, an integer, true or \
        false, an array or an object. A string needs quotes, also when it is \
        one word. Thus `set cfg '\"hello\"'` writes the string hello, and `set \
        cfg 7` writes the number 7. JSON has no form for a public key. Use \
        `set-key` to write one."
    )]
    Set(SetCommand),
    /// Writes a public key into a namespace
    #[command(
        override_usage = "lotusctl set-key <NAMESPACE> [PATH] <PUBLIC_KEY> --weight <WEIGHT> \
        [--meta <KEY=VALUE>]...",
        long_about = "Writes a public key into a namespace.\n\n\
        The command works as `set` does, but the value is a key. Write the key \
        as the commands print it: `ed25519:` and 64 hex digits. The ledger \
        stores it as a key. `set` can write a key only in the --tagged form."
    )]
    SetKey(SetKeyCommand),
    /// Appends a value to an array in a namespace
    #[command(
        alias = "weak-push",
        override_usage = "lotusctl append <NAMESPACE> [PATH] <VALUE>",
        long_about = "Appends a value to an array in a namespace.\n\n\
        The daemon chains the write onto its current head, as for `set`. With \
        a PATH, the command appends the value to the array at the path. If the \
        path addresses nothing and its parent map exists, the command makes an \
        array with one entry. Without a PATH, the whole value of the namespace \
        must be one array.\n\n\
        The value is always the last argument, and always a JSON literal. A \
        string needs quotes."
    )]
    Append(AppendCommand),
    /// Adds to an integer in a namespace
    #[command(
        aliases = ["weak-increment", "incr"],
        override_usage = "lotusctl increment <NAMESPACE> [PATH] <DELTA>",
        long_about = "Adds to an integer in a namespace.\n\n\
        The daemon chains the write onto its current head, as for `set`. With \
        a PATH, the command adds the delta to the integer at the path. Without \
        a PATH, the whole value of the namespace must be one integer. In both \
        cases, the integer must exist. A negative delta subtracts. If --min or \
        --max is given, the result is not less than --min and not more than \
        --max.\n\n\
        The delta is always the last argument. Thus `increment cfg 5` adds to \
        the whole namespace, and `increment cfg n 5` adds to one key in it."
    )]
    Increment(IncrementCommand),
    /// Removes one value from a namespace, or deletes the namespace
    #[command(
        alias = "weak-delete",
        long_about = "Removes one value from a namespace, or deletes the namespace.\n\n\
        The daemon chains the write onto its current head, as for `set`. With \
        a PATH, the command removes the value at the path: a key from its map, \
        or an element from its array. The value must exist. Without a PATH, \
        the command deletes the whole namespace.\n\n\
        To remove each entry that meets a condition, use `delete`."
    )]
    Unset(UnsetCommand),
    /// Removes the entries of a map or array that meet every condition
    #[command(
        long_about = "Removes the entries of a map or array that meet every condition.\n\n\
        The daemon chains the write onto its current head, as for `set`. The \
        value at the PATH (or the whole value of the namespace, without a \
        PATH) must be a map or an array. The command removes each entry that \
        meets all the --where conditions. `--where id=\"web-1\"` matches an \
        entry whose `id` field is the string web-1. `--where =7` matches an \
        entry that is the number 7. If no entry matches, the write is still \
        made.\n\n\
        To remove one value by its path, use `unset`."
    )]
    Delete(DeleteCommand),
    /// Invites a new node into the cluster and prints its join word
    #[command(
        long_about = "Invites a new node into the cluster and prints its join word.\n\n\
        Run `lotusd bootstrap <word>` on a blank node. The node dials this \
        daemon and pulls the chain. Then this daemon admits the node with its \
        signature only: it trusts the key of the node at --weight, and lists \
        the endpoint of the node. The word contains a one-time secret. The \
        daemon keeps the secret in memory until a node uses it or --ttl \
        passes. The word is a credential: keep it secret."
    )]
    Invite(InviteCommand),
    /// Prunes envelopes outside the daemon's retention policy and reports
    /// the change of the oldest envelope
    #[command(
        long_about = "Prunes envelopes outside the retention policy of the daemon, and \
        reports the change of the oldest envelope.\n\n\
        The periodic pass of the daemon waits until there are enough envelopes \
        to prune. This command prunes immediately, also if only a few \
        envelopes can go. In both cases, the policy keeps the newest envelopes \
        (--keep-envelopes of the daemon), all envelopes held for less than the \
        `_lotus_min_keep_minutes` floor of the ledger, and the roots that \
        pending invites pinned."
    )]
    Compact,
    /// Reports the daemon's identity, the part of the chain it holds, and
    /// the state of its peers
    Status,
    /// Reports the version of this CLI and of the daemon
    Version,
    /// Reports changes to the chain when they occur, until interrupted
    #[command(
        override_usage = "lotusctl watch <NAMESPACE> [PATH] | --head | --envelope <DIGEST>",
        long_about = "Reports changes to the chain when they occur, until interrupted.\n\n\
        Each invocation watches one thing, because a connection carries one \
        request. Give a namespace, with an optional path in it. Or give \
        --head, to report every move of the canonical head. Or give \
        --envelope, to report when a reorg removes one envelope from the \
        canonical chain."
    )]
    Watch(WatchCommand),
}

/// The arguments for the chain subcommand.
#[derive(Debug, Args)]
struct ChainCommand {
    /// Print at most this many envelopes, counted back from the head
    #[arg(long, short = 'n')]
    limit: Option<u32>,

    /// Print only the envelopes that the daemon stored within this window,
    /// written like `90s`, `15m`, `2h` or `7d`
    ///
    /// The daemon's clock measures the window, against the time when its log
    /// first saw each envelope. Use it to see recent arrivals. It does not
    /// tell when an envelope was signed.
    #[arg(long, value_parser = parse_window)]
    since: Option<Duration>,

    /// Print the orphans, not the chain: the envelopes that lost a fork
    #[arg(long, conflicts_with_all = ["limit", "since"])]
    orphans: bool,
}

impl ChainCommand {
    /// The walk that these arguments request from the daemon.
    fn walk(&self) -> ChainWalk {
        let walk = self.limit.map_or_else(ChainWalk::default, |limit| {
            ChainWalk::default().with_limit(limit)
        });
        self.since.map_or(walk, |since| walk.with_since(since))
    }
}

/// Reads a window like `90s`, `15m`, `2h` or `7d`, for clap. A bare number
/// is seconds. The `ms` unit exists because the protocol uses milliseconds.
fn parse_window(text: &str) -> Result<Duration, String> {
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (count, unit) = text.split_at(split);

    let count: u64 = count
        .parse()
        .map_err(|_| format!("`{text}` is not a window; write one like 90s, 15m, 2h or 7d"))?;
    let millis = match unit {
        "ms" => 1,
        "" | "s" => 1_000,
        "m" => 60 * 1_000,
        "h" => 60 * 60 * 1_000,
        "d" => 24 * 60 * 60 * 1_000,
        unit => return Err(format!("`{unit}` is not a unit; use ms, s, m, h or d")),
    };

    count
        .checked_mul(millis)
        .map(Duration::from_millis)
        .ok_or_else(|| format!("`{text}` is a longer window than any log covers"))
}

/// The arguments for the show subcommand.
#[derive(Debug, Args)]
struct ShowCommand {
    /// The envelope digests to print, in hex
    #[arg(value_parser = parse_digest, required = true)]
    digests: Vec<EnvelopeDigest>,
}

/// A namespace and an optional path inside it. Each command that addresses
/// ledger data uses this to name its target.
#[derive(Debug, Args)]
struct Target {
    /// The namespace
    #[arg(value_parser = parse_namespace_key, value_name = "NAMESPACE")]
    key: NamespaceKey,

    /// A path in the namespace, written as `servers[0].host`. Put a key
    /// that contains `.` or `[` in brackets and quotes: `['my.key']`.
    /// Without a path, the whole namespace
    path: Option<SubkeyPath>,
}

/// A [`Target`] and the value to write there.
///
/// The value is always last. Thus one argument after the namespace is a
/// value, and two arguments are a path and a value. Clap does not support an
/// optional positional before a required one. Thus both arrive as one list,
/// and the number of items tells which form it is.
#[derive(Debug, Args)]
struct TargetValue {
    /// The namespace to write to
    #[arg(value_parser = parse_namespace_key, value_name = "NAMESPACE")]
    key: NamespaceKey,

    /// The path to write at, then the value to write there. One argument
    /// alone writes the whole namespace
    #[arg(
        num_args = 1..=2,
        required = true,
        allow_negative_numbers = true,
        value_name = "[PATH] VALUE"
    )]
    rest: Vec<String>,
}

impl TargetValue {
    /// The path to write at, and the value as the user typed it.
    fn split(&self) -> Result<(Option<SubkeyPath>, &str), MainError> {
        split_path_value(&self.rest)
    }
}

/// A [`TargetValue`] whose value is a public key.
#[derive(Debug, Args)]
struct TargetKey {
    /// The namespace to write to
    #[arg(value_parser = parse_namespace_key, value_name = "NAMESPACE")]
    key: NamespaceKey,

    /// The path to write at, then the key to write there, as `ed25519:` and
    /// 64 hex digits. The key alone writes the whole namespace
    #[arg(num_args = 1..=2, required = true, value_name = "[PATH] PUBLIC_KEY")]
    rest: Vec<String>,
}

impl TargetKey {
    /// The path to write at, and the key to write there.
    fn split(&self) -> Result<(Option<SubkeyPath>, PublicKey), MainError> {
        let (path, public_key) = split_path_value(&self.rest)?;
        parse_public_key(public_key)
            .map(|public_key| (path, public_key))
            .map_err(MainError::Other)
    }
}

/// Splits the one or two arguments after a namespace into the path, if there
/// is one, and the value. The value is always last.
fn split_path_value(rest: &[String]) -> Result<(Option<SubkeyPath>, &str), MainError> {
    match rest {
        [value] => Ok((None, value.as_str())),
        [path, value] => path
            .parse()
            .map(|path| (Some(path), value.as_str()))
            .map_err(|e| MainError::Other(format!("`{path}` is not a path: {e}"))),
        _ => unreachable!("clap holds the list to one or two"),
    }
}

/// The format of values, for input and for output.
#[derive(Debug, Args)]
struct ValueArgs {
    /// Read and write values in the tagged JSON form of the ledger,
    /// `{"type": "int", "value": 7}`, which supports every value type and
    /// trusted keys. Without this flag, values are plain JSON
    #[arg(long)]
    tagged: bool,
}

/// The arguments for the get subcommand.
#[derive(Debug, Args)]
struct GetCommand {
    #[command(flatten)]
    target: Target,

    #[command(flatten)]
    values: ValueArgs,
}

/// The arguments for the len subcommand.
#[derive(Debug, Args)]
struct LenCommand {
    #[command(flatten)]
    target: Target,
}

/// The arguments for the keys subcommand.
#[derive(Debug, Args)]
struct KeysCommand {
    #[command(flatten)]
    target: Target,
}

/// The arguments for the set subcommand.
#[derive(Debug, Args)]
struct SetCommand {
    #[command(flatten)]
    target: TargetValue,

    #[command(flatten)]
    values: ValueArgs,
}

/// The arguments for the set-key subcommand.
#[derive(Debug, Args)]
struct SetKeyCommand {
    #[command(flatten)]
    target: TargetKey,

    /// The weight that a signature by the key adds to an envelope's weight
    #[arg(long)]
    weight: u32,

    /// Record KEY=VALUE with the key, for example an operator's name or a
    /// rotation date (repeatable)
    #[arg(long = "meta", value_name = "KEY=VALUE", value_parser = parse_meta)]
    metadata: Vec<(String, String)>,
}

impl SetKeyCommand {
    /// Returns `public_key` with this weight and this metadata.
    fn key(&self, public_key: PublicKey) -> Key {
        Key::new(public_key, self.weight).with_metadata(self.metadata.iter().cloned().collect())
    }
}

/// Reads a public key, for clap.
fn parse_public_key(text: &str) -> Result<PublicKey, String> {
    text.parse()
        .map_err(|e| format!("`{text}` is not a public key: {e}"))
}

/// Reads a `--meta` entry, split at its first `=`, for clap.
fn parse_meta(text: &str) -> Result<(String, String), String> {
    text.split_once('=')
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .ok_or_else(|| format!("`{text}` is not KEY=VALUE"))
}

/// The arguments for the append subcommand.
#[derive(Debug, Args)]
struct AppendCommand {
    #[command(flatten)]
    target: TargetValue,

    #[command(flatten)]
    values: ValueArgs,
}

/// The arguments for the unset subcommand.
#[derive(Debug, Args)]
struct UnsetCommand {
    #[command(flatten)]
    target: Target,
}

/// The arguments for the delete subcommand.
#[derive(Debug, Args)]
struct DeleteCommand {
    #[command(flatten)]
    target: Target,

    /// Remove the entries whose value at PATH is VALUE, written
    /// `id="web-1"`. An empty PATH matches the entry itself: `=7`.
    /// Repeat for more conditions. An entry must meet every condition
    #[arg(long, value_name = "[PATH]=VALUE", required = true)]
    r#where: Vec<String>,

    #[command(flatten)]
    values: ValueArgs,
}

impl DeleteCommand {
    /// The conditions that an entry must all meet for removal.
    fn predicate(&self) -> Result<Predicate, MainError> {
        let matches = self
            .r#where
            .iter()
            .map(|text| {
                let (path, value) = split_where(text).ok_or_else(|| {
                    MainError::Other(format!(
                        "`{text}` is not [PATH]=VALUE, as in id=\"web-1\" or =7"
                    ))
                })?;
                let value = parse_value(value, self.values.tagged)?;
                if path.is_empty() {
                    return Ok(Match::entry(value));
                }
                path.parse()
                    .map(|path| Match::at(path, value))
                    .map_err(|e| MainError::Other(format!("`{path}` is not a path: {e}")))
            })
            .collect::<Result<Vec<_>, MainError>>()?;

        // A predicate fails to build only if it has no conditions. Clap
        // already refuses that.
        Predicate::try_new(matches)
            .map_err(|e| MainError::Other(format!("`--where` builds no condition: {e}")))
    }
}

/// The arguments for the increment subcommand.
#[derive(Debug, Args)]
struct IncrementCommand {
    #[command(flatten)]
    target: TargetValue,

    /// Clamp the sum to this minimum
    #[arg(long, allow_negative_numbers = true)]
    min: Option<i64>,

    /// Clamp the sum to this maximum
    #[arg(long, allow_negative_numbers = true)]
    max: Option<i64>,
}

impl IncrementCommand {
    /// The path to add at, and the value to add.
    fn split(&self) -> Result<(Option<SubkeyPath>, i64), MainError> {
        let (path, delta) = self.target.split()?;
        delta
            .parse()
            .map(|delta| (path, delta))
            .map_err(|_| MainError::Other(format!("`{delta}` is not a whole number to add")))
    }
}

/// Splits a `--where` argument at the `=` between its path and value. This is
/// the first `=` outside the brackets of the path, so a bracket-quoted key
/// can contain one: `['a=b']="x"`. An empty path is the entry itself, `=7`.
fn split_where(text: &str) -> Option<(&str, &str)> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    text.char_indices()
        .find(|&(_, c)| {
            let inside = quote.is_some();
            match (quote, c) {
                (_, _) if escaped => escaped = false,
                (Some(_), '\\') => escaped = true,
                (Some(open), c) if c == open => quote = None,
                (None, '\'' | '"') => quote = Some(c),
                _ => {}
            }
            !inside && c == '='
        })
        .map(|(at, _)| (&text[..at], &text[at + 1..]))
}

/// Reads a value from the command line: a JSON literal, or the ledger's
/// tagged form when `tagged`.
fn parse_value(text: &str, tagged: bool) -> Result<Value, MainError> {
    if tagged {
        return serde_json::from_str(text)
            .map_err(|e| MainError::Other(format!("`{text}` is not a tagged value: {e}")));
    }
    serde_json::from_str(text)
        .map_err(|e| {
            MainError::Other(format!(
                "`{text}` is not JSON: {e}; a string is written quoted, as '\"text\"'"
            ))
        })
        .and_then(value_from_json)
}

/// Reads a plain JSON value as a ledger value. Objects are maps. Numbers must
/// be integers that fit an `i64`. The ledger has no value for `null`.
fn value_from_json(json: serde_json::Value) -> Result<Value, MainError> {
    match json {
        serde_json::Value::String(text) => Ok(Value::String(text)),
        serde_json::Value::Bool(flag) => Ok(Value::Bool(flag)),
        serde_json::Value::Number(number) => number.as_i64().map(Value::Int).ok_or_else(|| {
            MainError::Other(format!("{number} is not a whole number an i64 holds"))
        }),
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(value_from_json)
            .collect::<Result<_, _>>()
            .map(Value::Array),
        serde_json::Value::Object(fields) => fields
            .into_iter()
            .map(|(key, value)| value_from_json(value).map(|value| (key, value)))
            .collect::<Result<_, _>>()
            .map(Value::Map),
        serde_json::Value::Null => Err(MainError::Other(
            "null is not a value the ledger holds".to_string(),
        )),
    }
}

/// Writes a ledger value as plain JSON. Maps are objects. Plain JSON has no
/// form for a trusted key, so a trusted key is written in the ledger's tagged
/// form, `{"type": "key", "value": …}`.
fn value_to_json(value: &Value) -> Result<serde_json::Value, MainError> {
    Ok(match value {
        Value::String(text) => serde_json::Value::String(text.clone()),
        Value::Int(n) => serde_json::Value::from(*n),
        Value::Bool(flag) => serde_json::Value::Bool(*flag),
        Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(value_to_json).collect::<Result<_, _>>()?)
        }
        Value::Map(fields) => serde_json::Value::Object(
            fields
                .iter()
                .map(|(key, value)| value_to_json(value).map(|value| (key.clone(), value)))
                .collect::<Result<_, _>>()?,
        ),
        Value::Key(_) => serde_json::to_value(value).map_err(MainError::Json)?,
    })
}

/// The output of `get`.
#[derive(Debug, serde::Serialize)]
struct ValueLine {
    head: EnvelopeDigest,
    /// The value as JSON, plain or tagged as requested. `null` if the daemon
    /// has no value at the path.
    value: serde_json::Value,
}

impl ValueLine {
    fn new(at: ValueAt, tagged: bool) -> Result<Self, MainError> {
        let value = match at.value {
            None => serde_json::Value::Null,
            Some(value) if tagged => serde_json::to_value(&value).map_err(MainError::Json)?,
            Some(value) => value_to_json(&value)?,
        };
        Ok(Self {
            head: at.head,
            value,
        })
    }
}

impl fmt::Display for ValueLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "head   {}", self.head.to_hex().as_ref())?;
        match &self.value {
            serde_json::Value::Null => writeln!(f, "value  — (not set)"),
            value => writeln!(f, "value  {value}"),
        }
    }
}

/// The output of `len`.
#[derive(Debug, serde::Serialize)]
struct LenLine {
    head: EnvelopeDigest,
    /// The shape of the value at the path, or `null` if there is no value.
    shape: Option<Shape>,
    /// The number of entries. `null` for a leaf (which has no entries, not
    /// zero entries) and for a path with no value.
    len: Option<u64>,
}

impl From<Queried> for LenLine {
    fn from(queried: Queried) -> Self {
        Self {
            head: queried.head,
            shape: queried.meta.as_ref().map(ValueMeta::shape),
            len: queried.meta.as_ref().and_then(ValueMeta::entries),
        }
    }
}

impl fmt::Display for LenLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "head   {}", self.head.to_hex().as_ref())?;
        match (self.shape, self.len) {
            (None, _) => writeln!(f, "shape  — (not set)"),
            (Some(shape), None) => {
                writeln!(f, "shape  {shape}")?;
                writeln!(f, "len    — (a leaf holds no entries)")
            }
            (Some(shape), Some(len)) => {
                writeln!(f, "shape  {shape}")?;
                writeln!(f, "len    {len}")
            }
        }
    }
}

/// The output of `keys`.
#[derive(Debug, serde::Serialize)]
struct KeysLine {
    head: EnvelopeDigest,
    /// The shape of the value at the path, or `null` if there is no value.
    shape: Option<Shape>,
    /// The keys, in order. For an array, the keys are its indices. `null` if
    /// there are no keys to list. An empty map is not such a case.
    keys: Option<Vec<String>>,
}

impl From<Queried> for KeysLine {
    fn from(queried: Queried) -> Self {
        Self {
            head: queried.head,
            shape: queried.meta.as_ref().map(ValueMeta::shape),
            keys: match queried.meta {
                None | Some(ValueMeta::Leaf) => None,
                // For an array, the daemon returns its length. The keys are
                // the indices from 0 to the length minus one.
                Some(ValueMeta::Array(Len { len })) => {
                    Some((0..len).map(|i| i.to_string()).collect())
                }
                Some(ValueMeta::Map(MapMeta { keys, .. })) => Some(keys.unwrap_or_default()),
            },
        }
    }
}

impl fmt::Display for KeysLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "head  {}", self.head.to_hex().as_ref())?;
        match (self.shape, &self.keys) {
            (None, _) => writeln!(f, "— (not set)"),
            (Some(_), None) => writeln!(f, "— (a leaf has no keys)"),
            (Some(_), Some(keys)) => keys.iter().try_for_each(|key| writeln!(f, "{key}")),
        }
    }
}

/// The output of each write.
#[derive(Debug, serde::Serialize)]
struct WrittenLine {
    envelope: EnvelopeDigest,
    head: EnvelopeDigest,
    outcome: WriteOutcome,
}

impl From<Written> for WrittenLine {
    fn from(written: Written) -> Self {
        Self {
            envelope: written.digest,
            head: written.head,
            outcome: written.outcome,
        }
    }
}

impl fmt::Display for WrittenLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "envelope  {}", self.envelope.to_hex().as_ref())?;
        writeln!(f, "head      {}", self.head.to_hex().as_ref())?;
        writeln!(f, "outcome   {}", self.outcome)
    }
}

/// The arguments for the watch subcommand.
///
/// Each invocation watches one item, because a connection carries one
/// request. To watch two items, use two invocations.
#[derive(Debug, Args)]
#[command(group = clap::ArgGroup::new("watched").required(true).args(["key", "head", "envelope"]))]
struct WatchCommand {
    /// The namespace to watch: any change in it, or only changes to the
    /// value at PATH
    #[arg(value_parser = parse_namespace_key, value_name = "NAMESPACE")]
    key: Option<NamespaceKey>,

    /// A path within it, written as `servers[0].host` (put a key that
    /// contains `.` or `[` in brackets and quotes, `['my.key']`)
    #[arg(requires = "key")]
    path: Option<SubkeyPath>,

    /// Watch every change of the canonical head, for any change of value
    #[arg(long, conflicts_with_all = ["key", "path", "envelope"])]
    head: bool,

    /// Watch for one envelope to leave the canonical chain, when a reorg
    /// rewrites the chain before it
    #[arg(
        long,
        value_name = "DIGEST",
        value_parser = parse_digest,
        conflicts_with_all = ["key", "path", "head"],
    )]
    envelope: Option<EnvelopeDigest>,

    /// Stop after this many events, not when interrupted
    #[arg(long, short = 'n')]
    count: Option<u32>,
}

impl WatchCommand {
    /// The selector to send to the daemon.
    fn selector(&self) -> WatchSelector {
        match (&self.key, &self.path, self.envelope) {
            (Some(key), None, _) => WatchSelector::Namespace(key.clone()),
            (Some(key), Some(path), _) => WatchSelector::Path(lotus_sdk::rpc::WatchPath {
                key: key.clone(),
                path: path.clone(),
            }),
            (None, _, Some(digest)) => WatchSelector::Orphaned(digest),
            // The clap group makes sure that --head is the only remaining option.
            (None, _, None) => WatchSelector::Head,
        }
    }
}

/// Reads a namespace key, for clap.
fn parse_namespace_key(text: &str) -> Result<NamespaceKey, String> {
    NamespaceKey::try_new(text).map_err(|e| e.to_string())
}

/// Reads an envelope digest from hex, for clap.
fn parse_digest(text: &str) -> Result<EnvelopeDigest, String> {
    EnvelopeDigest::from_hex(text).map_err(|e| e.to_string())
}

/// The arguments for the invite subcommand.
#[derive(Debug, Args)]
struct InviteCommand {
    /// The trust weight for the key of the new node
    #[arg(long, default_value_t = 1)]
    weight: u32,

    /// How long the invite stays valid, written like `90s`, `15m` or `2h`.
    /// The daemon sets a maximum
    #[arg(long, value_parser = parse_window, default_value = "10m")]
    ttl: Duration,
}

/// What `invite` reports.
#[derive(Debug, serde::Serialize)]
struct InviteLine {
    invite: String,
    expires_in_millis: u64,
}

impl From<InviteCode> for InviteLine {
    fn from(code: InviteCode) -> Self {
        Self {
            invite: code.text,
            expires_in_millis: code.expires_in_millis,
        }
    }
}

impl fmt::Display for InviteLine {
    /// The word on a line by itself, so that a double-click selects only the word.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "On the new node, run:")?;
        writeln!(f)?;
        writeln!(f, "    lotusd bootstrap {}", self.invite)?;
        writeln!(f)?;
        writeln!(
            f,
            "The invite admits one node and expires in {}.",
            window(Duration::from_millis(self.expires_in_millis))
        )
    }
}

/// A duration as a person writes it: `10m`, `90s`, `2h`.
fn window(duration: Duration) -> String {
    let secs = duration.as_secs();
    match secs {
        s if s % 3600 == 0 && s > 0 => format!("{}h", s / 3600),
        s if s % 60 == 0 && s > 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

/// The arguments for the completions subcommand.
#[derive(Debug, clap::Args)]
struct CompletionsArgs {
    /// The shell for which to print a completion script
    #[arg(value_parser)]
    shell: Shell,
}

/// Shared arguments for all subcommands.
#[derive(Debug, Args)]
struct GlobalArgs {
    /// The daemon's state directory, which contains its control socket (default:
    /// $XDG_STATE_DIR/iroh-lotus, or /var/lib/lotus when only that exists)
    #[arg(long, alias = "sd", env = "LOTUS_STATE_DIR", global = true)]
    state_dir: Option<PathBuf>,

    /// How to render output
    #[arg(long, short, value_enum, default_value_t = Format::Text, global = true)]
    format: Format,

    /// When to colour the output. JSON is never coloured
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto, global = true)]
    color: ColorChoice,
}

/// The output format of a command.
#[derive(Debug, Copy, Clone, PartialEq, Eq, ValueEnum)]
enum Format {
    /// Labelled lines, for a human
    Text,
    /// One JSON object
    Json,
}

impl GlobalArgs {
    /// StateDir returns the state directory of the daemon to connect to. This is
    /// the `--state-dir` override (or `LOTUS_STATE_DIR`) if given. Otherwise it is
    /// the directory of the user or of the machine. See [`lotus_sdk::find_state_dir`].
    ///
    /// Fails only if no home directory can be found and no daemon runs on the
    /// machine.
    fn state_dir(&self) -> Result<PathBuf, MainError> {
        self.state_dir
            .clone()
            .or_else(lotus_sdk::find_state_dir)
            .ok_or_else(|| {
                MainError::Other(
                    "no state directory found; pass --state-dir to set one".to_string(),
                )
            })
    }

    /// A client for the daemon in the state directory.
    fn client(&self) -> Result<Client, MainError> {
        self.state_dir().map(Client::in_state_dir)
    }
}

/// The output of `version`.
#[derive(Debug, serde::Serialize)]
struct Versions {
    client: String,
    daemon: String,
}

/// One line of the output of `watch`.
#[derive(Debug, serde::Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum WatchLine {
    /// The chain changed.
    Changed {
        from: EnvelopeDigest,
        head: EnvelopeDigest,
        /// Each changed namespace, mapped to the changed paths inside it. The
        /// list is empty if the whole namespace changed.
        changes: BTreeMap<String, Vec<String>>,
        orphaned: Vec<String>,
    },
    /// The requested envelope had already left the chain.
    AlreadyOrphaned { digest: String },
}

impl From<WatchEvent> for WatchLine {
    fn from(event: WatchEvent) -> Self {
        match event {
            WatchEvent::Changed(changed) => WatchLine::Changed {
                from: changed.from,
                head: changed.head,
                changes: changed
                    .changes
                    .into_iter()
                    .map(|(key, change)| {
                        let paths = match change {
                            NamespaceChange::Whole => Vec::new(),
                            NamespaceChange::Paths(paths) => {
                                paths.iter().map(SubkeyPath::to_string).collect()
                            }
                        };
                        (key.into_inner(), paths)
                    })
                    .collect(),
                orphaned: changed
                    .orphaned
                    .iter()
                    .map(|digest| digest.to_hex().as_ref().to_owned())
                    .collect(),
            },
            WatchEvent::AlreadyOrphaned(digest) => WatchLine::AlreadyOrphaned {
                digest: digest.to_hex().as_ref().to_owned(),
            },
        }
    }
}

impl fmt::Display for WatchLine {
    /// One block per event: a header line, then one indented line per change.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WatchLine::Changed {
                from,
                head,
                changes,
                orphaned,
            } => {
                writeln!(
                    f,
                    "changed  {} -> {}",
                    from.to_hex().as_ref(),
                    head.to_hex().as_ref(),
                )?;
                changes.iter().try_for_each(|(key, paths)| {
                    if paths.is_empty() {
                        writeln!(f, "  {key}  (whole namespace)")
                    } else {
                        paths
                            .iter()
                            .try_for_each(|path| writeln!(f, "  {key}  {path}"))
                    }
                })?;
                orphaned
                    .iter()
                    .try_for_each(|digest| writeln!(f, "  orphaned  {digest}"))
            }
            WatchLine::AlreadyOrphaned { digest } => {
                writeln!(f, "already orphaned  {digest}")
            }
        }
    }
}

fn main() -> ExitCode {
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime needs no resources to start");

    let res = runtime.block_on(async_main());
    drop(runtime);

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e:?}");
            ExitCode::FAILURE
        }
    }
}

async fn async_main() -> Result<(), MainError> {
    let cli = Cli::parse();

    match &cli.command {
        Command::Completions(args) => {
            let mut cmd = Cli::command();
            let name = cmd.get_name().to_string();
            clap_complete::generate(args.shell, &mut cmd, name, &mut std::io::stdout());
        }
        Command::Chain(args) if args.orphans => {
            let client = cli.global_args.client()?;
            let frames = envelopes(&client, GetEnvelopes::orphans()).await?;

            match cli.global_args.format {
                Format::Json => print_json(&frames)?,
                Format::Text => {
                    let render = renderer(&cli.global_args, &client).await?;
                    println!(
                        "{} {} on {}",
                        frames.len(),
                        plural(frames.len(), "orphan", "orphans"),
                        client.socket_path().display(),
                    );
                    entries(frames)
                        .iter()
                        .for_each(|entry| print!("\n{}", render.envelope(entry)));
                }
            }
        }
        Command::Chain(args) => {
            let client = cli.global_args.client()?;
            let frames = envelopes(&client, GetEnvelopes::walk(args.walk())).await?;

            match cli.global_args.format {
                Format::Json => print_json(&frames)?,
                Format::Text => print!(
                    "{}",
                    renderer(&cli.global_args, &client)
                        .await?
                        .with_header(client.socket_path().display().to_string())
                        .chain(&entries(frames))
                ),
            }
        }
        Command::Show(args) => {
            let client = cli.global_args.client()?;
            let frames = envelopes(&client, GetEnvelopes::digests(args.digests.clone())).await?;
            let missing = missing(&args.digests, &frames);

            match cli.global_args.format {
                Format::Json => print_json(&frames)?,
                Format::Text => {
                    let render = renderer(&cli.global_args, &client).await?;
                    entries(frames)
                        .iter()
                        .for_each(|entry| print!("{}", render.envelope(entry)));
                }
            }

            // Report missing digests after the found envelopes, so that a typo
            // in one digest does not prevent output for the others.
            if !missing.is_empty() {
                return Err(MainError::Other(format!(
                    "the daemon holds no envelope {}",
                    missing
                        .iter()
                        .map(|digest| digest.to_hex().as_ref().to_string())
                        .collect::<Vec<_>>()
                        .join(", "),
                )));
            }
        }
        Command::Get(args) => {
            let at = cli
                .global_args
                .client()?
                .read(args.target.key.clone(), args.target.path.clone())
                .await?;
            let line = ValueLine::new(at, args.values.tagged)?;

            match cli.global_args.format {
                Format::Text => print!("{line}"),
                Format::Json => print_json(&line)?,
            }
        }
        Command::List => {
            let list = cli.global_args.client()?.list_namespaces().await?;

            match cli.global_args.format {
                Format::Text => print!("{}", ListText(&list)),
                Format::Json => print_json(&list)?,
            }
        }
        Command::Len(args) => {
            let queried = query(&cli.global_args, &args.target, QueryKind::Len).await?;
            let line = LenLine::from(queried);

            match cli.global_args.format {
                Format::Text => print!("{line}"),
                Format::Json => print_json(&line)?,
            }
        }
        Command::Keys(args) => {
            let queried = query(&cli.global_args, &args.target, QueryKind::Keys).await?;
            let line = KeysLine::from(queried);

            match cli.global_args.format {
                Format::Text => print!("{line}"),
                Format::Json => print_json(&line)?,
            }
        }
        Command::Set(args) => {
            let (path, value) = args.target.split()?;
            let value = parse_value(value, args.values.tagged)?;
            write(
                &cli.global_args,
                WeakSet {
                    key: args.target.key.clone(),
                    path,
                    value,
                },
            )
            .await?
        }
        Command::SetKey(args) => {
            let (path, public_key) = args.target.split()?;
            write(
                &cli.global_args,
                WeakSet {
                    key: args.target.key.clone(),
                    path,
                    value: Value::Key(args.key(public_key)),
                },
            )
            .await?
        }
        Command::Append(args) => {
            let (path, value) = args.target.split()?;
            let value = parse_value(value, args.values.tagged)?;
            write(
                &cli.global_args,
                WeakPush {
                    key: args.target.key.clone(),
                    path,
                    value,
                },
            )
            .await?
        }
        Command::Unset(args) => {
            write(
                &cli.global_args,
                WeakDelete {
                    key: args.target.key.clone(),
                    path: args.target.path.clone(),
                },
            )
            .await?
        }
        Command::Delete(args) => {
            let predicate = args.predicate()?;
            write(
                &cli.global_args,
                WeakDeleteMatching {
                    key: args.target.key.clone(),
                    path: args.target.path.clone(),
                    predicate,
                },
            )
            .await?
        }
        Command::Increment(args) => {
            let (path, delta) = args.split()?;
            write(
                &cli.global_args,
                WeakIncrement {
                    key: args.target.key.clone(),
                    path,
                    delta,
                    min: args.min,
                    max: args.max,
                },
            )
            .await?
        }
        Command::Invite(args) => {
            let code = cli
                .global_args
                .client()?
                .invite(args.weight, args.ttl)
                .await?;
            let line = InviteLine::from(code);

            match cli.global_args.format {
                Format::Text => print!("{line}"),
                Format::Json => print_json(&line)?,
            }
        }
        Command::Compact => {
            let compacted = cli.global_args.client()?.compact().await?;

            match cli.global_args.format {
                Format::Text => print!("{}", CompactedLine(&compacted)),
                Format::Json => print_json(&compacted)?,
            }
        }
        Command::Status => {
            let status = cli.global_args.client()?.status().await?;

            match cli.global_args.format {
                Format::Text => print!("{}", StatusText(&status)),
                Format::Json => print_json(&status)?,
            }
        }
        Command::Watch(args) => {
            let mut watch = cli.global_args.client()?.watch(args.selector()).await?;

            let mut seen = 0;
            // The loop ends when the daemon stops sending, or after `count`
            // events. Dropping the call unsubscribes.
            while let Some(event) = watch.next().await? {
                let line = WatchLine::from(event);
                match cli.global_args.format {
                    Format::Text => print!("{line}"),
                    // One object per line. The reader reads a stream as it
                    // arrives, so the output cannot be one pretty-printed document.
                    Format::Json => {
                        println!("{}", serde_json::to_string(&line).map_err(MainError::Json)?)
                    }
                }
                // Flush each event, because the reader waits for it.
                std::io::Write::flush(&mut std::io::stdout())
                    .map_err(|e| MainError::IO(e, "writing an event"))?;

                seen += 1;
                if args.count.is_some_and(|count| seen >= count) {
                    break;
                }
            }
        }
        Command::Version => {
            let daemon = cli.global_args.client()?.version().await?;

            let versions = Versions {
                client: version::VERSION.to_string(),
                daemon,
            };

            match cli.global_args.format {
                Format::Text => {
                    println!("lotusctl  {}", versions.client);
                    println!("lotusd    {}", versions.daemon);
                }
                Format::Json => print_json(&versions)?,
            }
        }
    }

    Ok(())
}

/// The line that `compact` prints.
struct CompactedLine<'a>(&'a Compacted);

impl fmt::Display for CompactedLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let compacted = self.0;
        if compacted.pruned == 0 {
            writeln!(
                f,
                "nothing to prune; oldest {}",
                compacted.to.to_hex().as_ref()
            )
        } else {
            writeln!(
                f,
                "pruned {} envelope{}; oldest now {}",
                compacted.pruned,
                if compacted.pruned == 1 { "" } else { "s" },
                compacted.to.to_hex().as_ref(),
            )
        }
    }
}

/// The lines that `list` prints: the head, then one namespace per line with
/// the shape of its value. The names are padded so that the shapes align.
struct ListText<'a>(&'a NamespaceList);

impl fmt::Display for ListText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "head  {}", self.0.head.to_hex().as_ref())?;
        let width = self
            .0
            .namespaces
            .iter()
            .map(|entry| entry.key.as_ref().len())
            .max()
            .unwrap_or(0);
        self.0
            .namespaces
            .iter()
            .try_for_each(|entry| writeln!(f, "{:width$}  {}", entry.key.as_ref(), entry.shape))
    }
}

/// `status` as labelled lines.
///
/// Ids are printed in full, because an operator copies them into a ledger
/// entry or into the arguments of another node. A shortened id cannot be
/// used there.
struct StatusText<'a>(&'a NodeStatus);

impl fmt::Display for StatusText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = self.0;
        writeln!(f, "version    {}", status.version)?;
        writeln!(f, "node id    {}", status.node.to_hex().as_ref())?;
        if let Some(name) = &status.name {
            writeln!(f, "name       {name}")?;
        }
        match &status.endpoint {
            Some(endpoint) => {
                writeln!(f, "endpoint   {}", endpoint.id)?;
                match endpoint.addrs.as_slice() {
                    [] => writeln!(f, "addresses  none known yet")?,
                    [first, rest @ ..] => {
                        writeln!(f, "addresses  {first}")?;
                        for addr in rest {
                            writeln!(f, "           {addr}")?;
                        }
                    }
                }
                if let Some(family) = endpoint.ip_family {
                    writeln!(f, "ip-family  {family}")?;
                }
                if let Some(published) = &status.published {
                    writeln!(f, "listing    {published}")?;
                }
            }
            None => writeln!(f, "endpoint   none (not serving peers)")?,
        }
        writeln!(f, "root       {}", status.chain.root.to_hex().as_ref())?;
        writeln!(f, "head       {}", status.chain.head.to_hex().as_ref())?;
        // Shown only when there is a loss to act on.
        if let Some(orphans) = status.orphans.filter(|orphans| *orphans > 0) {
            writeln!(
                f,
                "orphans    {orphans} lost {} (see `lotusctl chain --orphans`)",
                if orphans == 1 { "write" } else { "writes" },
            )?;
        }
        writeln!(
            f,
            "inbound    {} {}",
            status.inbound,
            plural(status.inbound as usize, "connection", "connections")
        )?;
        writeln!(f, "peers      {} kept", status.peers.len())?;
        status
            .peers
            .iter()
            .try_for_each(|peer| write!(f, "\n{}", PeerText(peer)))
    }
}

/// One kept peer as a stanza. The stanza is indented under `peers`, but its
/// values are in the same column as the values of this node. Thus full ids
/// still fit in a terminal.
struct PeerText<'a>(&'a PeerInfo);

impl fmt::Display for PeerText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let line = |f: &mut fmt::Formatter<'_>, label: &str, value: fmt::Arguments<'_>| {
            writeln!(f, "  {label:<8} {value}")
        };
        let peer = self.0;
        line(
            f,
            "node id",
            format_args!("{}", peer.node.to_hex().as_ref()),
        )?;
        if let Some(name) = &peer.name {
            line(f, "name", format_args!("{name}"))?;
        }
        line(f, "endpoint", format_args!("{}", peer.endpoint))?;
        match &peer.state {
            PeerState::Connected(Connected { version, route }) => {
                line(f, "state", format_args!("connected"))?;
                if let Some(route) = route {
                    line(f, "route", format_args!("{route}"))?;
                }
                if let Some(version) = version {
                    line(f, "version", format_args!("{version}"))?;
                }
                Ok(())
            }
            PeerState::Dialing(Attempt { attempt: 0 }) => line(f, "state", format_args!("dialing")),
            PeerState::Dialing(Attempt { attempt }) => {
                line(f, "state", format_args!("dialing, retry {attempt}"))
            }
            PeerState::Backoff(Attempt { attempt }) => line(
                f,
                "state",
                format_args!(
                    "backing off after {attempt} failed {}",
                    plural(*attempt as usize, "dial", "dials")
                ),
            ),
        }
    }
}

fn plural(n: usize, one: &'static str, many: &'static str) -> &'static str {
    if n == 1 { one } else { many }
}

/// Asks the daemon for the value at `target`, with the detail that `kind`
/// selects.
async fn query(args: &GlobalArgs, target: &Target, kind: QueryKind) -> Result<Queried, MainError> {
    Ok(args
        .client()?
        .query(target.key.clone(), target.path.clone(), kind)
        .await?)
}

/// Sends one weak write to the daemon and prints the result.
async fn write<M>(args: &GlobalArgs, request: M) -> Result<(), MainError>
where
    M: AnsweredOnce + Method<Response = Written>,
{
    let written = args.client()?.call(request).await?;
    let line = WrittenLine::from(written);

    match args.format {
        Format::Text => print!("{line}"),
        Format::Json => print_json(&line)?,
    }
    Ok(())
}

/// Fetches all envelopes that `request` selects, and reads the stream to its end.
async fn envelopes(
    client: &Client,
    request: GetEnvelopes,
) -> Result<Vec<EnvelopeFrame>, MainError> {
    Ok(client.envelopes(request).await?.collect().await?)
}

/// The envelopes in the frames, ready to render. Each envelope gets back the
/// verification status that the daemon holds for it, and the time when the
/// daemon's log first saw it.
fn entries(frames: Vec<EnvelopeFrame>) -> Vec<Entry> {
    frames
        .into_iter()
        .map(|frame| {
            let stored_at = frame.stored_at();
            let (digest, envelope) = frame.into_parts();
            Entry::new(digest, envelope).with_stored_at(stored_at)
        })
        .collect()
}

/// The requested digests that are not in any frame.
fn missing(asked: &[EnvelopeDigest], frames: &[EnvelopeFrame]) -> Vec<EnvelopeDigest> {
    asked
        .iter()
        .filter(|digest| !frames.iter().any(|frame| frame.digest == **digest))
        .copied()
        .collect()
}

/// A renderer that marks the ends of the chain that the daemon of `client` holds.
///
/// This uses a second connection, because one connection carries one
/// request. Thus the chain can change between the read of the range and the
/// read of the envelopes. The result can be a stale mark on a printout, but
/// never a wrong envelope.
async fn renderer(args: &GlobalArgs, client: &Client) -> Result<Render, MainError> {
    let range = client.chain_range().await?;

    Ok(Render::new()
        .with_palette(args.color.palette(&std::io::stdout()))
        .with_root(range.root)
        .with_head(range.head))
}

/// Renders one JSON object.
fn print_json<T: serde::Serialize>(value: &T) -> Result<(), MainError> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(MainError::Json)?
    );

    Ok(())
}

/// An error at the top level of the CLI.
#[derive(Debug)]
pub enum MainError {
    IO(std::io::Error, &'static str),
    /// The daemon could not be reached, or did not answer.
    Daemon(lotus_sdk::Error),
    Json(serde_json::Error),
    Other(String),
}

impl From<lotus_sdk::Error> for MainError {
    fn from(err: lotus_sdk::Error) -> Self {
        MainError::Daemon(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `=` that splits a `--where` is the first one outside a quoted key.
    /// Thus both the key and the value can contain one.
    #[test]
    fn a_where_splits_at_the_first_equals_outside_quotes() {
        assert_eq!(split_where("id=\"x\""), Some(("id", "\"x\"")));
        assert_eq!(split_where("id=\"a=b\""), Some(("id", "\"a=b\"")));
        assert_eq!(split_where("['a=b']=1"), Some(("['a=b']", "1")));
        assert_eq!(split_where("[\"a=b\"]=1"), Some(("[\"a=b\"]", "1")));
        assert_eq!(split_where("['it\\'s=']=1"), Some(("['it\\'s=']", "1")));
        assert_eq!(split_where("id"), None);
        assert_eq!(split_where("['a=b']"), None);
    }

    #[test]
    fn a_window_prints_in_its_largest_whole_unit() {
        assert_eq!(window(Duration::from_secs(600)), "10m");
        assert_eq!(window(Duration::from_secs(7200)), "2h");
        assert_eq!(window(Duration::from_secs(90)), "90s");
        assert_eq!(window(Duration::ZERO), "0s");
    }

    #[test]
    fn a_window_reads_in_whichever_unit_it_was_written() {
        let cases = [
            ("30", 30_000),
            ("30s", 30_000),
            ("250ms", 250),
            ("15m", 15 * 60_000),
            ("2h", 2 * 60 * 60_000),
            ("7d", 7 * 24 * 60 * 60_000),
            ("0s", 0),
        ];

        for (text, millis) in cases {
            assert_eq!(
                parse_window(text),
                Ok(Duration::from_millis(millis)),
                "{text}",
            );
        }
    }

    /// The parser does not guess. It refuses a window that is not valid. It
    /// does not read it as a different window.
    #[test]
    fn a_window_that_is_not_one_is_refused() {
        for bad in [
            "", "s", "m5", "5 m", "-5m", "5x", "5us", "5w", "abc", "1.5h",
        ] {
            assert!(parse_window(bad).is_err(), "`{bad}` should not parse");
        }

        // An overflow in the multiplication is refused. It does not wrap to a
        // short window that would silently hide most of the chain.
        assert!(parse_window(&format!("{}d", u64::MAX)).is_err());
    }
}
