//! Tests of the bounds that `Core::canonical_chain` applies to the walk that
//! it returns.
//!
//! The tests take the window cutoffs from the stamps of the log, not from the
//! clock. The behavior of the walk at a boundary depends on order. A cutoff
//! from `now()` would make the result depend on the duration of the test.

use std::time::Duration;

use lotusd::{Core, IfInitialized};
use storage::StoredAt;
use tempfile::TempDir;
use wire::{
    Envelope, EnvelopeDigest, Msg,
    msg::{Namespace, NamespaceKey, SetNamespace, Value},
};

/// A time long enough for the clock to change between two inserts. A cutoff
/// can only be between two different stamps, so the envelopes must be stored
/// in different milliseconds. No test here depends on the real duration.
const GAP: Duration = Duration::from_millis(20);

fn set_ns(prev: EnvelopeDigest, value: &str) -> Envelope {
    Envelope::new(Msg::SetNamespace(SetNamespace {
        prev,
        key: NamespaceKey::try_new("cfg").unwrap(),
        namespace: Namespace {
            value: Value::String(value.to_string()),
        },
    }))
}

/// A cluster of three envelopes. Each envelope is stored a short time after
/// the previous envelope.
async fn stamped_chain(dir: &TempDir) -> Core {
    let mut core = Core::create_in_state_dir(dir.path().to_path_buf(), IfInitialized::Fail)
        .await
        .unwrap();

    for value in ["one", "two"] {
        tokio::time::sleep(GAP).await;
        // Signed, because the chain accepts no envelope without a signature.
        let envelope = core.keys().sign(set_ns(core.head(), value)).unwrap();
        core.insert([envelope]).unwrap();
    }

    core
}

/// Returns the time one millisecond after `at`. This is a cutoff immediately
/// after an envelope, where the walk must stop.
fn just_after(at: StoredAt) -> StoredAt {
    StoredAt::from_timestamp_millis(at.timestamp_millis() + 1).expect("a millisecond later")
}

/// Returns the digests that stay in the walk with `since`.
fn walk(core: &Core, since: Option<StoredAt>) -> Vec<EnvelopeDigest> {
    core.canonical_chain(None, since)
        .unwrap()
        .into_iter()
        .map(|(digest, _)| digest)
        .collect()
}

/// A cutoff keeps all envelopes stored at or after it. The result is always
/// the newest end of the chain.
#[tokio::test]
async fn a_window_keeps_the_envelopes_stored_at_or_after_its_cutoff() {
    let dir = TempDir::new().unwrap();
    let core = stamped_chain(&dir).await;

    let chain = core.canonical_chain(None, None).unwrap();
    let stamps: Vec<StoredAt> = chain.iter().map(|(_, entry)| entry.stored_at).collect();
    let all: Vec<EnvelopeDigest> = chain.iter().map(|(digest, _)| *digest).collect();
    assert!(
        stamps[0] < stamps[1] && stamps[1] < stamps[2],
        "the envelopes have to be distinguishable in time: {stamps:?}",
    );

    // A cutoff at the stamp of an envelope keeps that envelope. The walk stops
    // at envelopes older than the cutoff, not at envelopes that are not newer
    // than the cutoff.
    assert_eq!(walk(&core, Some(stamps[0])), all);
    assert_eq!(walk(&core, Some(stamps[1])), all[1..]);
    assert_eq!(walk(&core, Some(stamps[2])), all[2..]);

    // A cutoff immediately after each stamp also removes that envelope.
    assert_eq!(walk(&core, Some(just_after(stamps[0]))), all[1..]);
    assert_eq!(walk(&core, Some(just_after(stamps[2]))), Vec::new());

    // Without a cutoff, the result is the whole chain. A bound must give a
    // different result to have an effect.
    assert_eq!(walk(&core, None), all);
}

/// The result is a sequence that ends at the head, never a chain with gaps.
/// If an envelope is inside the window and its parent is outside it, the walk
/// cannot return the envelope alone.
#[tokio::test]
async fn a_window_answers_with_a_contiguous_run_ending_at_the_head() {
    let dir = TempDir::new().unwrap();
    let core = stamped_chain(&dir).await;

    let chain = core.canonical_chain(None, None).unwrap();
    let stamps: Vec<StoredAt> = chain.iter().map(|(_, entry)| entry.stored_at).collect();

    for since in stamps.iter().copied().map(Some).chain([None]) {
        let walked = core.canonical_chain(None, since).unwrap();

        assert_eq!(
            walked.last().map(|(digest, _)| *digest),
            Some(core.head()),
            "a bounded walk still ends at the head",
        );
        walked.windows(2).for_each(|pair| {
            assert_eq!(
                pair[1].1.envelope.payload().prev_digest(),
                Some(&pair[0].0),
                "each envelope chains onto the one before it",
            );
        });
    }
}

/// The two bounds can be set together. The stricter bound applies, whichever
/// bound it is.
#[tokio::test]
async fn a_window_and_a_limit_bound_the_same_walk() {
    let dir = TempDir::new().unwrap();
    let core = stamped_chain(&dir).await;

    let chain = core.canonical_chain(None, None).unwrap();
    let stamps: Vec<StoredAt> = chain.iter().map(|(_, entry)| entry.stored_at).collect();
    let all: Vec<EnvelopeDigest> = chain.iter().map(|(digest, _)| *digest).collect();

    let bounded = |limit, since| {
        core.canonical_chain(limit, since)
            .unwrap()
            .into_iter()
            .map(|(digest, _)| digest)
            .collect::<Vec<_>>()
    };

    // The window alone keeps two. The limit keeps one.
    assert_eq!(bounded(Some(1), Some(stamps[1])), all[2..]);
    // The limit alone keeps three. The window keeps two.
    assert_eq!(bounded(Some(3), Some(stamps[1])), all[1..]);
    // Neither bound has an effect.
    assert_eq!(bounded(Some(3), Some(stamps[0])), all);
}
