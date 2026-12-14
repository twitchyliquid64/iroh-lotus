//! Tests of compaction through the core and the server: pruning, the
//! retention floor, restarts, and a joining node that adopts a compacted root.

use std::{collections::BTreeSet, num::NonZeroU32, path::Path};

use lotusd::{Core, IfInitialized, Server};
use storage::StoredAt;
use tempfile::TempDir;
use tokio::net::UnixListener;
use wire::{
    EnvelopeDigest, Msg,
    msg::{Namespace, NamespaceKey, SetNamespace, Value},
};

const KEEP_TWO: NonZeroU32 = NonZeroU32::new(2).unwrap();

/// A cutoff far after all data that a test stores. Thus only the count
/// clause keeps envelopes. This lets a test compact without a wait for the
/// five-day floor of the ledger.
fn far_future() -> Option<StoredAt> {
    // 2100-01-01, well inside the range of a datetime.
    StoredAt::from_timestamp_millis(4_102_444_800_000)
}

/// A new single-node cluster in `dir`. Its chain is extended by `labels`.
async fn cluster(dir: &Path, labels: &[&str]) -> Core {
    let mut core = Core::create_in_state_dir(dir.to_path_buf(), IfInitialized::Fail)
        .await
        .unwrap();
    for label in labels {
        write(&mut core, label);
    }
    core
}

/// Makes one signed write of a whole namespace, and returns its digest.
fn write(core: &mut Core, label: &str) -> EnvelopeDigest {
    let (digest, _) = core
        .sign_write(|prev| {
            Msg::SetNamespace(SetNamespace {
                prev,
                key: NamespaceKey::try_new(label).unwrap(),
                namespace: Namespace {
                    value: Value::String("v".to_owned()),
                },
            })
        })
        .unwrap();
    digest
}

/// Returns the canonical digests that this core still holds, oldest first.
fn held(core: &Core) -> Vec<EnvelopeDigest> {
    core.canonical_chain(None, None)
        .unwrap()
        .into_iter()
        .map(|(digest, _)| digest)
        .collect()
}

#[tokio::test]
async fn compaction_prunes_and_survives_a_restart() {
    let dir = TempDir::new().unwrap();
    let mut core = cluster(dir.path(), &["a", "b", "c", "d"]).await;
    let before = held(&core);
    assert_eq!(before.len(), 5, "the genesis and four writes");

    let compacted = core
        .compact_before(far_future(), KEEP_TWO, 1, &BTreeSet::new())
        .await
        .unwrap();

    assert_eq!(compacted.pruned, 3);
    assert_eq!(compacted.to, before[3], "the cut is the second-newest");
    assert_eq!(core.root(), before[3]);
    assert_eq!(held(&core), &before[3..]);
    // The pruned envelopes are removed from the log, not only from the walk.
    assert!(core.envelopes(before[..3].to_vec()).unwrap().is_empty());

    // A restart opens the chain at the cut, and the chain continues to advance.
    let head = core.head();
    drop(core);
    let mut reopened = Core::init_with_state_dir(dir.path().to_path_buf())
        .await
        .unwrap();
    assert_eq!(reopened.head(), head);
    assert_eq!(reopened.root(), before[3]);
    let next = write(&mut reopened, "e");
    assert_eq!(reopened.head(), next);
}

#[tokio::test]
async fn compaction_defers_below_the_min_prune_threshold() {
    let dir = TempDir::new().unwrap();
    let mut core = cluster(dir.path(), &["a", "b", "c", "d"]).await;
    let root = core.root();

    let compacted = core
        .compact_before(far_future(), KEEP_TWO, 100, &BTreeSet::new())
        .await
        .unwrap();

    assert_eq!(compacted.pruned, 0);
    assert_eq!((compacted.from, compacted.to), (root, root));
    assert_eq!(core.root(), root);
}

/// The real policy: all envelopes here were stored a short time ago. Thus the
/// five-day floor of the ledger keeps all envelopes, however small the count
/// setting is.
#[tokio::test]
async fn the_ledger_floor_holds_fresh_envelopes() {
    let dir = TempDir::new().unwrap();
    let mut core = cluster(dir.path(), &["a", "b", "c", "d"]).await;
    let root = core.root();

    let compacted = core
        .compact(NonZeroU32::MIN, 1, &BTreeSet::new())
        .await
        .unwrap();

    assert_eq!(compacted.pruned, 0);
    assert_eq!(core.root(), root);
}

#[tokio::test]
async fn a_pinned_root_is_not_pruned_past() {
    let dir = TempDir::new().unwrap();
    let mut core = cluster(dir.path(), &["a", "b", "c", "d"]).await;
    let pinned = core.root();

    let compacted = core
        .compact_before(far_future(), KEEP_TWO, 1, &BTreeSet::from([pinned]))
        .await
        .unwrap();

    assert_eq!(compacted.pruned, 0);
    assert_eq!(core.root(), pinned);
}

/// A full daemon starts over compacted on-disk state. The server starts from
/// the reopened core, reports the moved root, and still accepts writes.
#[tokio::test]
async fn a_server_starts_from_compacted_state_on_disk() {
    let dir = TempDir::new().unwrap();
    let mut core = cluster(dir.path(), &["a", "b", "c", "d"]).await;
    let compacted = core
        .compact_before(far_future(), KEEP_TWO, 1, &BTreeSet::new())
        .await
        .unwrap();
    assert!(compacted.pruned > 0, "the fixture must actually compact");
    let head = core.head();
    drop(core); // closes the store; the server below starts from disk

    let reopened = Core::init_with_state_dir(dir.path().to_path_buf())
        .await
        .unwrap();
    let listener = UnixListener::bind(dir.path().join("s.sock")).unwrap();
    let (handle, _join) = Server::new(reopened, listener).unwrap().run().await;

    let range = handle.chain_range().await.unwrap();
    assert_eq!(range.root, compacted.to);
    assert_eq!(range.head, head);

    // The node still works: a write is applied and moves the head.
    let written = handle
        .weak_write(lotusd::WeakWrite::Set(lotusd_rpc::WeakSet {
            key: NamespaceKey::try_new("e").unwrap(),
            path: None,
            value: Value::String("v".to_owned()),
        }))
        .await
        .unwrap();
    assert_eq!(handle.head().await.unwrap(), written.digest);
    handle.shutdown().await.unwrap();
}

/// The full path: `lotusctl compact` gets to the core through the server
/// actor, and reports the move. Here nothing moves, because all envelopes
/// are inside the floor of the ledger.
#[tokio::test]
async fn compact_over_the_server_handle() {
    let dir = TempDir::new().unwrap();
    let core = cluster(dir.path(), &["a", "b"]).await;
    let root = core.root();

    let listener = UnixListener::bind(dir.path().join("s.sock")).unwrap();
    let (handle, _join) = Server::new(core, listener).unwrap().run().await;

    let compacted = handle.compact().await.unwrap();
    assert_eq!(compacted.pruned, 0);
    assert_eq!((compacted.from, compacted.to), (root, root));

    let range = handle.chain_range().await.unwrap();
    assert_eq!(range.root, root);
    handle.shutdown().await.unwrap();
}

/// The steps of bootstrap after the sponsor compacted, without the network.
/// The cut envelope and the checkpoint open the chain on a blank node. Then
/// the tail syncs as in a usual pull.
#[tokio::test]
async fn a_joiner_adopts_a_compacted_root() {
    let sponsor_dir = TempDir::new().unwrap();
    let mut sponsor = cluster(sponsor_dir.path(), &["a", "b", "c", "d"]).await;
    sponsor
        .compact_before(far_future(), KEEP_TWO, 1, &BTreeSet::new())
        .await
        .unwrap();

    let (root, state) = sponsor.welcome_root().unwrap();
    assert!(state.is_some(), "a compacted root travels with its state");

    let joiner_dir = TempDir::new().unwrap();
    Core::prepare_join(joiner_dir.path().to_path_buf(), IfInitialized::Fail)
        .await
        .unwrap();
    let mut joiner = Core::join_in_state_dir(joiner_dir.path().to_path_buf(), root, state)
        .await
        .unwrap();
    assert_eq!(joiner.root(), sponsor.root());

    // The pull, without the wire: the envelopes after the head of the joiner.
    let tail: Vec<_> = held(&sponsor)
        .into_iter()
        .skip(1)
        .map(|digest| sponsor.envelopes([digest]).unwrap().remove(0).1.envelope)
        .collect();
    joiner.insert(tail).unwrap();
    assert_eq!(joiner.head(), sponsor.head());
}
