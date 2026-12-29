//! End-to-end tests of `lotusctl chain` and `lotusctl show`. They run the real
//! CLI binary over a real control socket, against a real daemon that holds a
//! real chain.

use std::{process::Stdio, time::Duration};

use lotusd::{Core, IfInitialized, NodeKeys, Server, ServerHandle};
use tempfile::TempDir;
use tokio::{net::UnixListener, process::Command, task::JoinHandle, time::timeout};
use wire::{
    Envelope, EnvelopeDigest, Msg,
    msg::{Namespace, NamespaceKey, SetNamespace, Value},
};

/// The time limit for a step, after which the step is hung. The limit is
/// large because it only bounds a test failure. It does not measure anything.
const GRACE: Duration = Duration::from_secs(20);

/// Starts a daemon in `dir`, on the socket that `lotusctl --state-dir dir`
/// uses. It also returns the keys, because the cluster accepts only envelopes
/// that this node signed. It returns the join handle so that the mainloop runs
/// until the test ends.
async fn serve(dir: &TempDir) -> (EnvelopeDigest, NodeKeys, ServerHandle, JoinHandle<()>) {
    let core = Core::create_in_state_dir(dir.path().to_path_buf(), IfInitialized::Fail)
        .await
        .unwrap();
    let head = core.head();
    let keys = core.keys().clone();

    let listener = UnixListener::bind(dir.path().join("local.sock")).unwrap();
    let (handle, join) = Server::new(core, listener).unwrap().run().await;

    (head, keys, handle, join)
}

/// A write onto `prev`, signed by the node so that the chain accepts it.
fn set_ns(keys: &NodeKeys, prev: EnvelopeDigest, value: &str) -> Envelope {
    keys.sign(Envelope::new(Msg::SetNamespace(SetNamespace {
        prev,
        key: NamespaceKey::try_new("cfg").unwrap(),
        namespace: Namespace {
            value: Value::String(value.to_string()),
        },
    })))
    .unwrap()
}

/// Splits two siblings into (winner, loser) by the fork rule. Both have the
/// same single signature, so the higher digest wins.
fn ranked(a: Envelope, b: Envelope) -> (Envelope, Envelope) {
    if a.digest().unwrap() > b.digest().unwrap() {
        (a, b)
    } else {
        (b, a)
    }
}

/// The output of `lotusctl --state-dir dir <args>`, and whether it succeeded.
async fn run(dir: &TempDir, args: &[&str]) -> (bool, String) {
    let out = timeout(
        GRACE,
        Command::new(env!("CARGO_BIN_EXE_lotusctl"))
            .arg("--state-dir")
            .arg(dir.path())
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the CLI binary is built alongside this test")
            .wait_with_output(),
    )
    .await
    .expect("the CLI did not exit")
    .expect("waiting on the CLI");

    (
        out.status.success(),
        String::from_utf8(out.stdout).expect("the CLI writes text"),
    )
}

/// The same, but the test fails on a non-zero exit.
async fn output(dir: &TempDir, args: &[&str]) -> String {
    let (ok, text) = run(dir, args).await;
    assert!(ok, "lotusctl {args:?} failed, printing {text}");
    text
}

fn hex(digest: EnvelopeDigest) -> String {
    digest.to_hex().as_ref().to_string()
}

/// A cluster three envelopes deep, with the daemon serving it.
async fn chain_of_three(dir: &TempDir) -> ([EnvelopeDigest; 3], ServerHandle, JoinHandle<()>) {
    let (head, keys, handle, join) = serve(dir).await;

    let first = set_ns(&keys, head, "one");
    handle.insert([first.clone()]).await.unwrap();
    let second = set_ns(&keys, first.digest().unwrap(), "two");
    handle.insert([second.clone()]).await.unwrap();

    (
        [head, first.digest().unwrap(), second.digest().unwrap()],
        handle,
        join,
    )
}

/// The whole chain, oldest first, with both ends marked. An operator usually
/// uses this printout first.
#[tokio::test]
async fn chain_prints_every_envelope_the_daemon_holds() {
    let dir = TempDir::new().unwrap();
    let ([root, middle, head], _handle, _join) = chain_of_three(&dir).await;

    let text = output(&dir, &["chain"]).await;

    assert!(
        text.starts_with(&format!(
            "3 envelopes on {}\n\n#0 {}  [root]\n",
            dir.path().join("local.sock").display(),
            hex(root),
        )),
        "got {text}",
    );
    assert!(
        text.contains(&format!("#1 {}\n", hex(middle))),
        "got {text}"
    );
    assert!(
        text.contains(&format!("#2 {}  [head]\n", hex(head))),
        "got {text}",
    );
    // The genesis is signed at init, so its weight must arrive unchanged over
    // the socket.
    assert!(
        text.contains("verification   all matched, weight 2"),
        "got {text}",
    );
}

/// The output shows the time when the daemon's log stored each envelope. This
/// is the reason to record the time, because nothing else is permitted to
/// read it.
#[tokio::test]
async fn chain_shows_when_the_daemon_stored_each_envelope() {
    let dir = TempDir::new().unwrap();
    let (_digests, _handle, _join) = chain_of_three(&dir).await;
    // Local time, as the renderer prints it. West of Greenwich, the UTC date
    // is the next day for part of each evening.
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();

    let text = output(&dir, &["chain"]).await;

    assert_eq!(
        text.matches("   stored         ").count(),
        3,
        "every envelope carries the time it was stored: {text}",
    );
    assert_eq!(
        text.matches(&format!("   stored         {today} ")).count(),
        3,
        "got {text}",
    );
}

/// The CLI parses the window and the daemon applies it:
///  - A wide window includes the whole chain.
///  - A zero window includes no envelopes.
///  - A limit still bounds the envelopes that the window includes.
///
/// The daemon's own tests examine the exact boundary between these cases.
/// This test cannot: the window starts when the daemon serves the request.
/// The time between the insert and that point (process start, linking,
/// connection) is unknown, so no window size can match it.
#[tokio::test]
async fn chain_since_bounds_what_is_printed() {
    let dir = TempDir::new().unwrap();
    let ([root, _middle, head], _handle, _join) = chain_of_three(&dir).await;

    let text = output(&dir, &["chain", "--since", "1h"]).await;
    assert!(text.starts_with("3 envelopes on "), "got {text}");
    assert!(
        text.contains(&hex(root)) && text.contains(&hex(head)),
        "got {text}"
    );

    // Nothing was stored after the request was sent. A process start takes
    // much longer than one millisecond, which is the precision of the stamps.
    // Thus no envelope is in a window that ends on arrival.
    let text = output(&dir, &["chain", "--since", "0s"]).await;
    assert!(text.starts_with("0 envelopes on "), "got {text}");

    // The two bounds combine, and the tighter bound applies.
    let text = output(&dir, &["chain", "--since", "1h", "-n", "1"]).await;
    assert!(text.starts_with("1 envelope on "), "got {text}");
    assert!(
        text.contains(&format!("#0 {}  [head]\n", hex(head))),
        "got {text}"
    );
}

/// The CLI refuses a window that is not valid before it sends a request to the
/// daemon. It does not read it as a different window.
#[tokio::test]
async fn chain_refuses_a_window_it_cannot_read() {
    let dir = TempDir::new().unwrap();
    let (_digests, _handle, _join) = chain_of_three(&dir).await;

    let (ok, _text) = run(&dir, &["chain", "--since", "yesterday"]).await;
    assert!(!ok, "an unreadable window must not exit zero");

    let (ok, _text) = run(&dir, &["chain", "--since", "5w"]).await;
    assert!(!ok, "an unsupported unit must not exit zero");
}

/// The limit keeps the newest envelopes, so the output always contains the head.
#[tokio::test]
async fn chain_takes_a_limit_from_the_head_end() {
    let dir = TempDir::new().unwrap();
    let ([root, middle, head], _handle, _join) = chain_of_three(&dir).await;

    let text = output(&dir, &["chain", "-n", "2"]).await;

    assert!(text.starts_with("2 envelopes on "), "got {text}");
    assert!(
        text.contains(&format!("#0 {}\n", hex(middle))),
        "got {text}"
    );
    assert!(
        text.contains(&format!("#1 {}  [head]\n", hex(head))),
        "got {text}"
    );
    // The middle envelope still names it as its parent, but it is not shown.
    assert!(!text.contains(&format!("#0 {}", hex(root))), "got {text}");
}

/// JSON contains the envelope itself, not a summary of it. The verification
/// status is next to the envelope, because the ledger encoding has no field
/// for it.
#[tokio::test]
async fn chain_renders_json_when_asked() {
    let dir = TempDir::new().unwrap();
    let ([root, _middle, _head], _handle, _join) = chain_of_three(&dir).await;

    let text = output(&dir, &["--format", "json", "chain"]).await;
    let parsed: serde_json::Value = serde_json::from_str(&text).expect("one JSON document");

    let entries = parsed.as_array().expect("an array of envelopes");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["digest"], format!("ed:{}", hex(root)));
    assert_eq!(entries[0]["verification"]["all_matched"], 2);
    // The JSON representation of the wire crate, not a new format.
    assert_eq!(entries[0]["envelope"]["payload"]["type"], "init");
    assert!(entries[0]["envelope"]["signatures"].is_object());
}

/// The output has no colour unless requested. The tests, and every pipe, read
/// the plain rendering.
#[tokio::test]
async fn colour_is_off_when_the_output_is_not_a_terminal() {
    let dir = TempDir::new().unwrap();
    let (_digests, _handle, _join) = chain_of_three(&dir).await;

    assert!(!output(&dir, &["chain"]).await.contains('\x1b'));

    let forced = output(&dir, &["--color", "always", "chain"]).await;
    assert!(forced.contains("\x1b["), "nothing was coloured");
    assert!(forced.contains("\x1b[0m"), "nothing was reset");
}

/// `show` reads the log, not the chain. This is the only way to see an
/// envelope that a reorg removed from history.
#[tokio::test]
async fn show_prints_an_envelope_that_has_left_the_chain() {
    let dir = TempDir::new().unwrap();
    let (head, keys, handle, _join) = serve(&dir).await;

    let (winner, loser) = ranked(set_ns(&keys, head, "one"), set_ns(&keys, head, "two"));
    handle.insert([loser.clone()]).await.unwrap();
    handle.insert([winner]).await.unwrap();
    let orphan = loser.digest().unwrap();

    assert!(!output(&dir, &["chain"]).await.contains(&hex(orphan)));

    let text = output(&dir, &["show", &hex(orphan)]).await;
    // No number: an envelope that is not on the chain has no position.
    assert!(
        text.starts_with(&format!("{}\n", hex(orphan))),
        "got {text}"
    );
    assert!(
        text.contains("message        set namespace cfg"),
        "got {text}"
    );
}

/// Several digests print in the requested order.
#[tokio::test]
async fn show_prints_what_it_was_asked_for_in_order() {
    let dir = TempDir::new().unwrap();
    let ([root, _middle, head], _handle, _join) = chain_of_three(&dir).await;

    let text = output(&dir, &["show", &hex(head), &hex(root)]).await;

    assert!(text.find(&hex(head)) < text.find(&hex(root)), "got {text}",);
    assert!(text.contains("[head]"), "got {text}");
    assert!(text.contains("[root]"), "got {text}");
}

/// A digest that the daemon does not hold is an error, not a silent success.
/// But the output still contains the envelopes for the other digests.
#[tokio::test]
async fn show_reports_a_digest_the_daemon_does_not_hold() {
    let dir = TempDir::new().unwrap();
    let ([root, _middle, _head], _handle, _join) = chain_of_three(&dir).await;
    let unknown = hex(EnvelopeDigest::from_bytes([0xab; 32]));

    let (ok, text) = run(&dir, &["show", &hex(root), &unknown]).await;

    assert!(!ok, "a missing envelope must not exit zero");
    assert!(text.contains(&hex(root)), "got {text}");
}

/// A cluster with one fork at the genesis, served by the daemon. Returns
/// the digests of the winner and of the orphan.
async fn forked(dir: &TempDir) -> ([EnvelopeDigest; 2], ServerHandle, JoinHandle<()>) {
    let (head, keys, handle, join) = serve(dir).await;
    let (winner, loser) = ranked(set_ns(&keys, head, "one"), set_ns(&keys, head, "two"));
    handle.insert([loser.clone()]).await.unwrap();
    handle.insert([winner.clone()]).await.unwrap();

    (
        [winner.digest().unwrap(), loser.digest().unwrap()],
        handle,
        join,
    )
}

/// `chain --orphans` is how an operator finds the writes that a fork lost.
#[tokio::test]
async fn chain_orphans_prints_the_envelopes_that_lost_a_fork() {
    let dir = TempDir::new().unwrap();
    let ([winner, orphan], _handle, _join) = forked(&dir).await;

    let text = output(&dir, &["chain", "--orphans"]).await;

    assert!(text.starts_with("1 orphan on "), "got {text}");
    assert!(text.contains(&hex(orphan)), "got {text}");
    assert!(
        text.contains("message        set namespace cfg"),
        "got {text}"
    );
    assert!(
        !text.contains(&hex(winner)),
        "the winner is on the chain: {text}"
    );
}

#[tokio::test]
async fn chain_orphans_prints_a_losing_branch_parents_first() {
    let dir = TempDir::new().unwrap();
    let (head, keys, handle, _join) = serve(&dir).await;
    let (winner, loser) = ranked(set_ns(&keys, head, "one"), set_ns(&keys, head, "two"));
    let child = set_ns(&keys, loser.digest().unwrap(), "three");
    handle.insert([winner]).await.unwrap();
    handle.insert([loser.clone(), child.clone()]).await.unwrap();

    let text = output(&dir, &["chain", "--orphans"]).await;

    assert!(text.starts_with("2 orphans on "), "got {text}");
    assert!(
        text.find(&format!("{}\n", hex(loser.digest().unwrap())))
            < text.find(&format!("{}\n", hex(child.digest().unwrap()))),
        "got {text}"
    );
}

#[tokio::test]
async fn chain_orphans_says_when_there_are_none() {
    let dir = TempDir::new().unwrap();
    let (_digests, _handle, _join) = chain_of_three(&dir).await;

    let text = output(&dir, &["chain", "--orphans"]).await;

    assert!(text.starts_with("0 orphans on "), "got {text}");
    assert_eq!(text.lines().count(), 1, "got {text}");
}

#[tokio::test]
async fn chain_orphans_renders_json_when_asked() {
    let dir = TempDir::new().unwrap();
    let ([_winner, orphan], _handle, _join) = forked(&dir).await;

    let text = output(&dir, &["--format", "json", "chain", "--orphans"]).await;
    let parsed: serde_json::Value = serde_json::from_str(&text).expect("one JSON document");

    let entries = parsed.as_array().expect("an array of envelopes");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["digest"], format!("ed:{}", hex(orphan)));
    assert_eq!(entries[0]["envelope"]["payload"]["type"], "set_namespace");
}

/// The bounds of a walk count back from the head. The orphans are not on
/// that walk, so a bound on them has no meaning.
#[tokio::test]
async fn chain_orphans_refuses_the_bounds_of_a_walk() {
    let dir = TempDir::new().unwrap();
    let (_digests, _handle, _join) = forked(&dir).await;

    for bound in [["-n", "1"], ["--since", "1h"]] {
        let (ok, _) = run(&dir, &["chain", "--orphans", bound[0], bound[1]]).await;
        assert!(!ok, "`chain --orphans {}` must be refused", bound.join(" "));
    }
}

/// The chain itself does not show an orphan, so `status` must say that
/// there is one.
#[tokio::test]
async fn status_counts_the_lost_writes() {
    let dir = TempDir::new().unwrap();
    let (_digests, _handle, _join) = forked(&dir).await;

    let text = output(&dir, &["status"]).await;

    assert!(
        text.contains("orphans    1 lost write (see `lotusctl chain --orphans`)\n"),
        "got {text}"
    );
}

#[tokio::test]
async fn status_has_no_orphans_line_when_no_write_is_lost() {
    let dir = TempDir::new().unwrap();
    let (_digests, _handle, _join) = chain_of_three(&dir).await;

    let text = output(&dir, &["status"]).await;

    assert!(!text.contains("orphans"), "got {text}");
}

#[tokio::test]
async fn status_reports_the_number_of_orphans_in_json() {
    let dir = TempDir::new().unwrap();
    let (_digests, _handle, _join) = forked(&dir).await;

    let text = output(&dir, &["--format", "json", "status"]).await;
    let parsed: serde_json::Value = serde_json::from_str(&text).expect("one JSON document");

    assert_eq!(parsed["orphans"], 1, "got {text}");
}
