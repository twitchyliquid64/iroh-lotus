//! Tests of the report of lost writes. A fork has one winner, and the
//! envelopes on the other branch are orphans. The tests cover:
//!  - the list and the count of the orphans in the log,
//!  - the warning that an insert logs for each write that it loses,
//!  - the same data through the server and the control socket.

use std::{
    collections::BTreeSet,
    fmt::{self, Write as _},
    num::NonZeroU32,
    sync::{Arc, Mutex},
};

use iroh::{EndpointAddr, SecretKey};
use lotusd::{Core, IfInitialized, NodeKeys, Server};
use lotusd_rpc::{self as rpc, Call};
use state::Insert;
use storage::StoredAt;
use tempfile::TempDir;
use tokio::net::{UnixListener, UnixStream};
use tracing::{
    Event, Level, Subscriber,
    field::{Field, Visit},
    subscriber::DefaultGuard,
};
use tracing_subscriber::{Layer, layer::Context, layer::SubscriberExt};
use wire::{
    Envelope, EnvelopeDigest, Key, Msg,
    msg::{Namespace, NamespaceKey, SetNamespace, SetNamespaceKey, Value},
    subkey::{Subkey, SubkeyPath},
};

async fn core() -> (TempDir, Core) {
    let dir = TempDir::new().unwrap();
    let core = Core::create_in_state_dir(dir.path().to_path_buf(), IfInitialized::Fail)
        .await
        .unwrap();
    (dir, core)
}

/// A write of the namespace `label` onto `prev`, signed by `keys`.
fn write(keys: &NodeKeys, prev: EnvelopeDigest, label: &str) -> Envelope {
    keys.sign(Envelope::new(Msg::SetNamespace(SetNamespace {
        prev,
        key: NamespaceKey::try_new(label).unwrap(),
        namespace: Namespace {
            value: Value::String("v".to_owned()),
        },
    })))
    .unwrap()
}

fn digest(envelope: &Envelope) -> EnvelopeDigest {
    envelope.digest().unwrap()
}

fn hex(digest: EnvelopeDigest) -> String {
    digest.to_hex().as_ref().to_owned()
}

/// Sorts two sibling envelopes into (winner, loser) by the fork rule. The two
/// have the same single signature, so the higher digest wins.
fn ranked(a: Envelope, b: Envelope) -> (Envelope, Envelope) {
    if digest(&a) > digest(&b) {
        (a, b)
    } else {
        (b, a)
    }
}

/// Two writes onto `prev` by the node of `core`, as (winner, loser).
fn fork(core: &Core, prev: EnvelopeDigest, labels: [&str; 2]) -> (Envelope, Envelope) {
    ranked(
        write(core.keys(), prev, labels[0]),
        write(core.keys(), prev, labels[1]),
    )
}

/// The digests of the orphans of `core`, in the order that it lists them.
fn orphans(core: &Core) -> Vec<EnvelopeDigest> {
    core.orphans()
        .unwrap()
        .into_iter()
        .map(|(digest, _)| digest)
        .collect()
}

/// The warnings that the code under test logged, one string of
/// `field=value` pairs for each.
#[derive(Debug, Clone, Default)]
struct Warnings(Arc<Mutex<Vec<String>>>);

impl Warnings {
    /// Collects the warnings of this thread until the guard drops. A
    /// `#[tokio::test]` runs the test on one thread, and the core does not
    /// spawn, so the guard sees all warnings of the test.
    fn collect() -> (Self, DefaultGuard) {
        let warnings = Self::default();
        let guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(warnings.clone()));
        (warnings, guard)
    }

    /// The warnings that say a write is lost.
    fn lost(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.contains("a write is lost"))
            .cloned()
            .collect()
    }

    fn all(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl<S: Subscriber> Layer<S> for Warnings {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        if *event.metadata().level() != Level::WARN {
            return;
        }
        let mut line = String::new();
        event.record(&mut Fields(&mut line));
        self.0.lock().unwrap().push(line);
    }
}

struct Fields<'a>(&'a mut String);

impl Visit for Fields<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        write!(self.0, "{}={value:?} ", field.name()).unwrap();
    }
}

/// A second node in the cluster of `core`, with a key of weight 1. The key
/// of `core` has weight 2. Thus at a fork between the two nodes, the
/// envelope of `core` always wins.
async fn lighter_node(core: &mut Core) -> (TempDir, NodeKeys) {
    let dir = TempDir::new().unwrap();
    let keys = Core::prepare_join(dir.path().to_path_buf(), IfInitialized::Fail)
        .await
        .unwrap();
    core.admit(
        Key::new(keys.public_key(), 1),
        &EndpointAddr::new(SecretKey::generate().public()),
    )
    .unwrap();
    (dir, keys)
}

#[tokio::test]
async fn a_chain_without_a_fork_has_no_orphans() {
    let (_dir, mut core) = core().await;
    let next = write(core.keys(), core.head(), "a");
    core.insert([next]).unwrap();

    assert_eq!(orphans(&core), []);
    assert_eq!(core.orphan_count().unwrap(), 0);
}

#[tokio::test]
async fn an_envelope_that_arrives_on_a_losing_fork_is_an_orphan() {
    let (_dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    core.insert([winner.clone()]).unwrap();

    assert_eq!(core.insert([loser.clone()]).unwrap(), Insert::Unchanged);

    assert_eq!(orphans(&core), [digest(&loser)]);
    assert_eq!(core.orphan_count().unwrap(), 1);
    assert_eq!(core.head(), digest(&winner));
}

#[tokio::test]
async fn an_envelope_that_a_reorg_removes_is_an_orphan() {
    let (_dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    core.insert([loser.clone()]).unwrap();
    assert_eq!(orphans(&core), [], "the only child is canonical");

    assert!(matches!(
        core.insert([winner]).unwrap(),
        Insert::Reorged { .. }
    ));

    assert_eq!(orphans(&core), [digest(&loser)]);
}

#[tokio::test]
async fn an_orphan_is_listed_with_its_envelope_and_arrival_time() {
    let (_dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    core.insert([winner]).unwrap();
    core.insert([loser.clone()]).unwrap();

    let listed = core.orphans().unwrap();

    assert_eq!(listed.len(), 1);
    let (listed_digest, entry) = &listed[0];
    assert_eq!(*listed_digest, digest(&loser));
    assert_eq!(entry.envelope.payload(), loser.payload());
    assert!(
        entry.stored_at.timestamp_millis() > 0,
        "the entry has the time that the log stored it"
    );
}

#[tokio::test]
async fn a_losing_branch_is_listed_parents_first() {
    let (_dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    let child = write(core.keys(), digest(&loser), "c");
    let grandchild = write(core.keys(), digest(&child), "d");
    core.insert([winner.clone()]).unwrap();

    core.insert([loser.clone(), child.clone(), grandchild.clone()])
        .unwrap();

    assert_eq!(
        orphans(&core),
        [digest(&loser), digest(&child), digest(&grandchild)]
    );
    assert_eq!(core.head(), digest(&winner), "a longer branch does not win");
}

#[tokio::test]
async fn the_branches_below_one_orphan_are_each_listed_parents_first() {
    let (_dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    let (high, low) = fork(&core, digest(&loser), ["c", "d"]);
    let below_low = write(core.keys(), digest(&low), "e");
    core.insert([winner]).unwrap();
    core.insert([loser.clone(), high.clone()]).unwrap();
    core.insert([low.clone(), below_low.clone()]).unwrap();

    // The lowest digest is first, and its branch is complete before the
    // next sibling.
    assert_eq!(
        orphans(&core),
        [
            digest(&loser),
            digest(&low),
            digest(&below_low),
            digest(&high)
        ]
    );
}

#[tokio::test]
async fn forks_are_listed_oldest_fork_point_first() {
    let (_dir, mut core) = core().await;
    let (first, lost_first) = fork(&core, core.head(), ["a", "b"]);
    let (second, lost_second) = fork(&core, digest(&first), ["c", "d"]);
    core.insert([first, second]).unwrap();

    // The newer loser arrives first. The order is not the arrival order.
    core.insert([lost_second.clone()]).unwrap();
    core.insert([lost_first.clone()]).unwrap();

    assert_eq!(orphans(&core), [digest(&lost_first), digest(&lost_second)]);
}

#[tokio::test]
async fn the_winner_of_a_fork_and_its_children_are_not_orphans() {
    let (_dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    let child = write(core.keys(), digest(&winner), "c");
    core.insert([loser.clone()]).unwrap();

    core.insert([winner, child]).unwrap();

    assert_eq!(orphans(&core), [digest(&loser)]);
}

#[tokio::test]
async fn an_orphan_that_arrives_again_is_listed_one_time() {
    let (_dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    core.insert([winner]).unwrap();
    core.insert([loser.clone()]).unwrap();

    assert_eq!(core.insert([loser.clone()]).unwrap(), Insert::Duplicate);

    assert_eq!(orphans(&core), [digest(&loser)]);
    assert_eq!(core.orphan_count().unwrap(), 1);
}

#[tokio::test]
async fn the_orphan_count_follows_each_insert() {
    let (_dir, mut core) = core().await;
    let (first, lost_first) = fork(&core, core.head(), ["a", "b"]);
    let (second, lost_second) = fork(&core, digest(&first), ["c", "d"]);
    core.insert([first, second]).unwrap();
    assert_eq!(core.orphan_count().unwrap(), 0);

    core.insert([lost_first]).unwrap();
    assert_eq!(core.orphan_count().unwrap(), 1);

    core.insert([lost_second]).unwrap();
    assert_eq!(core.orphan_count().unwrap(), 2);
}

#[tokio::test]
async fn the_orphans_are_the_same_after_a_restart() {
    let (dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    core.insert([winner]).unwrap();
    core.insert([loser.clone()]).unwrap();
    drop(core);

    let mut reopened = Core::init_with_state_dir(dir.path().to_path_buf())
        .await
        .unwrap();

    assert_eq!(orphans(&reopened), [digest(&loser)]);
    assert_eq!(reopened.orphan_count().unwrap(), 1);
}

#[tokio::test]
async fn compaction_prunes_the_orphans_below_the_cut() {
    let (_dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    core.insert([winner]).unwrap();
    core.insert([loser]).unwrap();
    for label in ["c", "d", "e"] {
        let next = write(core.keys(), core.head(), label);
        core.insert([next]).unwrap();
    }
    assert_eq!(core.orphan_count().unwrap(), 1);

    // A cutoff far after all data that the test stores, so only the count
    // keeps envelopes.
    let far_future = StoredAt::from_timestamp_millis(4_102_444_800_000);
    let compacted = core
        .compact_before(far_future, NonZeroU32::new(2).unwrap(), 1, &BTreeSet::new())
        .await
        .unwrap();

    assert!(compacted.pruned > 0);
    assert_eq!(orphans(&core), []);
    assert_eq!(
        core.orphan_count().unwrap(),
        0,
        "the count must not stay at its value from before the prune"
    );
}

#[tokio::test]
async fn an_orphan_above_the_cut_survives_compaction() {
    let (_dir, mut core) = core().await;
    for label in ["a", "b", "c"] {
        let next = write(core.keys(), core.head(), label);
        core.insert([next]).unwrap();
    }
    let (winner, loser) = fork(&core, core.head(), ["d", "e"]);
    core.insert([winner]).unwrap();
    core.insert([loser.clone()]).unwrap();

    let far_future = StoredAt::from_timestamp_millis(4_102_444_800_000);
    core.compact_before(far_future, NonZeroU32::new(2).unwrap(), 1, &BTreeSet::new())
        .await
        .unwrap();

    assert_eq!(orphans(&core), [digest(&loser)]);
}

#[tokio::test]
async fn an_extension_of_the_chain_logs_no_lost_write() {
    let (_dir, mut core) = core().await;
    let (warnings, _guard) = Warnings::collect();

    let next = write(core.keys(), core.head(), "a");
    core.insert([next]).unwrap();
    core.sign_write(|prev| {
        Msg::SetNamespace(SetNamespace {
            prev,
            key: NamespaceKey::try_new("b").unwrap(),
            namespace: Namespace {
                value: Value::Int(1),
            },
        })
    })
    .unwrap();

    assert_eq!(warnings.all(), Vec::<String>::new());
}

#[tokio::test]
async fn a_reorg_logs_the_envelope_that_it_removes() {
    let (_dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    core.insert([loser.clone()]).unwrap();
    let (warnings, _guard) = Warnings::collect();

    core.insert([winner]).unwrap();

    let lost = warnings.lost();
    assert_eq!(lost.len(), 1, "{lost:?}");
    assert!(
        lost[0].contains(&format!("envelope={}", hex(digest(&loser)))),
        "{lost:?}"
    );
    assert!(
        lost[0].contains(r#"cause="a reorg removed the envelope from the chain""#),
        "{lost:?}"
    );
}

#[tokio::test]
async fn a_new_envelope_on_a_losing_fork_is_logged() {
    let (_dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    core.insert([winner]).unwrap();
    let (warnings, _guard) = Warnings::collect();

    core.insert([loser.clone()]).unwrap();

    let lost = warnings.lost();
    assert_eq!(lost.len(), 1, "{lost:?}");
    assert!(
        lost[0].contains(&format!("envelope={}", hex(digest(&loser)))),
        "{lost:?}"
    );
    assert!(
        lost[0].contains(r#"cause="the envelope arrived on a losing fork""#),
        "{lost:?}"
    );
}

#[tokio::test]
async fn a_lost_write_is_logged_with_what_it_wrote() {
    let (_dir, mut core) = core().await;
    let path = SubkeyPath::try_new(vec![
        Subkey::Key("servers".to_owned()),
        Subkey::Key("host".to_owned()),
    ])
    .unwrap();
    // A nested write does not create its parents.
    let parents = core
        .keys()
        .sign(Envelope::new(Msg::SetNamespace(SetNamespace {
            prev: core.head(),
            key: NamespaceKey::try_new("cfg").unwrap(),
            namespace: Namespace {
                value: Value::Map([("servers".to_owned(), Value::Map([].into()))].into()),
            },
        })))
        .unwrap();
    core.insert([parents]).unwrap();
    let set = |label: &str| {
        core.keys()
            .sign(Envelope::new(Msg::SetNamespaceKey(SetNamespaceKey {
                prev: core.head(),
                key: NamespaceKey::try_new("cfg").unwrap(),
                path: path.clone(),
                value: Some(Value::String(label.to_owned())),
            })))
            .unwrap()
    };
    let (winner, loser) = ranked(set("one"), set("two"));
    core.insert([winner]).unwrap();
    let (warnings, _guard) = Warnings::collect();

    core.insert([loser]).unwrap();

    let lost = warnings.lost();
    assert_eq!(lost.len(), 1, "{lost:?}");
    assert!(lost[0].contains("namespace=cfg"), "{lost:?}");
    assert!(lost[0].contains(&format!("path={path}")), "{lost:?}");
}

#[tokio::test]
async fn a_lost_write_names_its_signer_and_whether_it_is_this_node() {
    let (_dir, mut core) = core().await;
    let (_other_dir, other) = lighter_node(&mut core).await;
    let head = core.head();
    let ours = write(core.keys(), head, "ours");
    let theirs = write(&other, head, "theirs");
    core.insert([theirs.clone()]).unwrap();
    let (warnings, _guard) = Warnings::collect();

    // The key of this node weighs more, so its envelope wins the fork.
    core.insert([ours.clone()]).unwrap();
    assert_eq!(core.head(), digest(&ours));

    let lost = warnings.lost();
    assert_eq!(lost.len(), 1, "{lost:?}");
    assert!(
        lost[0].contains(&format!("signers={}", other.key_id().to_hex().as_ref())),
        "{lost:?}"
    );
    assert!(lost[0].contains("own=false"), "{lost:?}");
}

#[tokio::test]
async fn a_lost_write_of_this_node_is_marked_as_its_own() {
    let (_dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    core.insert([loser]).unwrap();
    let (warnings, _guard) = Warnings::collect();

    core.insert([winner]).unwrap();

    let lost = warnings.lost();
    assert_eq!(lost.len(), 1, "{lost:?}");
    assert!(lost[0].contains("own=true"), "{lost:?}");
    assert!(
        lost[0].contains(&format!("signers={}", core.key_id().to_hex().as_ref())),
        "{lost:?}"
    );
}

#[tokio::test]
async fn a_reorg_logs_every_envelope_of_the_branch_that_it_removes() {
    let (_dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    let child = write(core.keys(), digest(&loser), "c");
    core.insert([loser.clone(), child.clone()]).unwrap();
    let (warnings, _guard) = Warnings::collect();

    // One envelope removes the two: only the children of the fork point
    // compete.
    core.insert([winner]).unwrap();

    let lost = warnings.lost();
    assert_eq!(lost.len(), 2, "{lost:?}");
    for removed in [&loser, &child] {
        let field = format!("envelope={}", hex(digest(removed)));
        assert!(lost.iter().any(|line| line.contains(&field)), "{lost:?}");
    }
}

#[tokio::test]
async fn an_orphan_that_arrives_again_is_not_logged_again() {
    let (_dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    core.insert([winner]).unwrap();
    core.insert([loser.clone()]).unwrap();
    let (warnings, _guard) = Warnings::collect();

    core.insert([loser]).unwrap();

    assert_eq!(warnings.lost(), Vec::<String>::new());
}

#[tokio::test]
async fn a_branch_that_grows_on_a_losing_fork_logs_only_the_new_envelope() {
    let (_dir, mut core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    let child = write(core.keys(), digest(&loser), "c");
    core.insert([winner]).unwrap();
    core.insert([loser.clone()]).unwrap();
    let (warnings, _guard) = Warnings::collect();

    // The run repeats the stored parent, as a sync does.
    core.insert([loser, child.clone()]).unwrap();

    let lost = warnings.lost();
    assert_eq!(lost.len(), 1, "{lost:?}");
    assert!(
        lost[0].contains(&format!("envelope={}", hex(digest(&child)))),
        "{lost:?}"
    );
}

#[tokio::test]
async fn an_envelope_that_the_chain_refuses_is_not_logged_as_lost() {
    let (_dir, mut core) = core().await;
    let (_other_dir, stranger) = {
        let dir = TempDir::new().unwrap();
        let keys = Core::prepare_join(dir.path().to_path_buf(), IfInitialized::Fail)
            .await
            .unwrap();
        (dir, keys)
    };
    let next = write(core.keys(), core.head(), "a");
    // No trusted key signed this sibling, so the chain does not store it.
    let refused = write(&stranger, core.head(), "b");
    core.insert([next]).unwrap();
    let (warnings, _guard) = Warnings::collect();

    assert!(core.insert([refused]).is_err());

    assert_eq!(warnings.lost(), Vec::<String>::new());
    assert_eq!(orphans(&core), []);
}

#[tokio::test]
async fn a_deep_reorg_logs_a_bounded_number_of_lines() {
    let (_dir, mut core) = core().await;
    let genesis = core.head();
    let base = write(core.keys(), genesis, "base");
    // A sibling of `base` that wins the fork, found by trial: the higher
    // digest wins.
    let winner = (0..)
        .map(|n| write(core.keys(), genesis, &format!("winner-{n}")))
        .find(|candidate| digest(candidate) > digest(&base))
        .unwrap();
    core.insert([base]).unwrap();
    for n in 0..39 {
        let next = write(core.keys(), core.head(), &format!("n{n}"));
        core.insert([next]).unwrap();
    }
    let (warnings, _guard) = Warnings::collect();

    core.insert([winner]).unwrap();

    assert_eq!(core.orphan_count().unwrap(), 40);
    assert_eq!(warnings.lost().len(), 32, "one line for each, to the cap");
    let all = warnings.all();
    let summary = all.last().unwrap();
    assert!(summary.contains("more=8"), "{summary}");
    assert!(summary.contains("lotusctl chain --orphans"), "{summary}");
}

/// Starts a server over `core`, and returns the path of its control socket.
async fn serve(
    dir: &TempDir,
    core: Core,
) -> (
    std::path::PathBuf,
    lotusd::ServerHandle,
    tokio::task::JoinHandle<()>,
) {
    // The name is short because a unix socket path must fit in SUN_LEN.
    let socket = dir.path().join("s.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let (handle, join) = Server::new(core, listener).unwrap().run().await;
    (socket, handle, join)
}

#[tokio::test]
async fn the_server_counts_the_orphans() {
    let (dir, core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    let (_socket, handle, join) = serve(&dir, core).await;
    assert_eq!(handle.orphan_count().await.unwrap(), 0);

    handle.insert([winner]).await.unwrap();
    handle.insert([loser]).await.unwrap();

    assert_eq!(handle.orphan_count().await.unwrap(), 1);
    handle.shutdown().await.unwrap();
    join.await.unwrap();
}

#[tokio::test]
async fn the_control_socket_streams_the_orphans() {
    let (dir, core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    let child = write(core.keys(), digest(&loser), "c");
    let (socket, handle, join) = serve(&dir, core).await;
    handle.insert([winner.clone()]).await.unwrap();
    handle.insert([loser.clone(), child.clone()]).await.unwrap();

    let mut stream = UnixStream::connect(&socket).await.unwrap();
    let mut call = Call::send(&mut stream, rpc::GetEnvelopes::orphans())
        .await
        .unwrap();
    let mut frames = Vec::new();
    while let Some(frame) = call.next().await.unwrap() {
        frames.push(frame);
    }

    assert_eq!(
        frames.iter().map(|frame| frame.digest).collect::<Vec<_>>(),
        [digest(&loser), digest(&child)]
    );
    assert_eq!(frames[0].envelope.payload(), loser.payload());
    assert!(
        frames.iter().all(|frame| frame.stored_at().is_some()),
        "each orphan has the time that the log stored it"
    );
    handle.shutdown().await.unwrap();
    join.await.unwrap();
}

#[tokio::test]
async fn the_control_socket_streams_nothing_when_there_are_no_orphans() {
    let (dir, core) = core().await;
    let (socket, handle, join) = serve(&dir, core).await;

    let mut stream = UnixStream::connect(&socket).await.unwrap();
    let mut call = Call::send(&mut stream, rpc::GetEnvelopes::orphans())
        .await
        .unwrap();

    assert!(call.next().await.unwrap().is_none());
    handle.shutdown().await.unwrap();
    join.await.unwrap();
}

#[tokio::test]
async fn status_reports_the_number_of_orphans() {
    let (dir, core) = core().await;
    let (winner, loser) = fork(&core, core.head(), ["a", "b"]);
    let (socket, handle, join) = serve(&dir, core).await;
    let status = || async {
        let mut stream = UnixStream::connect(&socket).await.unwrap();
        rpc::call(&mut stream, rpc::GetStatus {}).await.unwrap()
    };
    assert_eq!(status().await.orphans, Some(0));

    handle.insert([winner]).await.unwrap();
    handle.insert([loser]).await.unwrap();

    assert_eq!(status().await.orphans, Some(1));
    handle.shutdown().await.unwrap();
    join.await.unwrap();
}
