//! Samples and matches canonical paths.
//!
//! A locator is a sample of the canonical path of the puller, newest first.
//! The offsets increase exponentially. Thus the samples are dense near the
//! head, where the split is probable, and sparse near the root. The server
//! replies with the newest entry that is on its own canonical path. Because
//! of the spacing, this entry can be before the true divergence point. The
//! only cost is duplicates that the server streams again, and
//! `Chain::insert_batch` skips them. Thus one round of negotiation is
//! always sufficient.
//!
//! Both helpers stream. They consume a walk of the canonical path in one
//! pass and keep only O([`MAX_LOCATOR_LEN`]) entries. Thus a caller never
//! has to load the whole path. The walk still does one parent lookup for
//! each envelope. A storage index must limit that cost, not this module.

use std::collections::HashSet;

use wire::EnvelopeDigest;

/// The maximum number of entries in a locator. With this limit, offsets
/// 0, 1, 2, 4, … plus the root cover a path of 2^62 envelopes.
pub const MAX_LOCATOR_LEN: usize = 64;

/// Whether a locator samples the entry at this number of envelopes behind
/// the head.
fn sampled(offset: usize) -> bool {
    offset == 0 || offset.is_power_of_two()
}

/// Samples `path`, a walk of the canonical chain with the newest first. It
/// samples at offsets 0, 1, 2, 4, 8, …. The sample always ends with the last
/// entry of the walk, which is the oldest entry that this node has. It uses
/// one pass. An empty walk gives an empty sample.
pub fn sample(path: impl IntoIterator<Item = EnvelopeDigest>) -> Vec<EnvelopeDigest> {
    let mut samples = Vec::new();
    let mut last = None;
    for (offset, digest) in path.into_iter().enumerate() {
        if sampled(offset) {
            samples.push(digest);
        }
        last = Some((offset, digest));
    }
    if let Some((offset, root)) = last
        && !sampled(offset)
    {
        samples.push(root);
    }
    samples
}

/// Returns the newest locator entry on `path`, the canonical walk of this
/// node with the newest first. This is the split point that a server streams
/// from. Returns `None` when the chains have no common entry. It uses one
/// pass, and stops at the first match.
///
/// The first match *is* the newest. Entries that are on both chains are in
/// their shared history. There, the paths toward the root of a tree are the
/// same, so both sides put the entries in the same order. The order of the
/// locator from the puller has no effect.
pub fn split(
    locator: &[EnvelopeDigest],
    path: impl IntoIterator<Item = EnvelopeDigest>,
) -> Option<EnvelopeDigest> {
    let offered: HashSet<EnvelopeDigest> = locator.iter().copied().collect();
    path.into_iter().find(|digest| offered.contains(digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Distinct digests that the tests use as a canonical path.
    fn path(len: usize) -> Vec<EnvelopeDigest> {
        (0..len)
            .map(|n| {
                let mut bytes = [0u8; 32];
                bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
                EnvelopeDigest::from_bytes(bytes)
            })
            .collect()
    }

    #[test]
    fn an_empty_path_samples_empty() {
        assert_eq!(sample([]), Vec::new());
    }

    /// A path with one entry (a node at its root) gives a locator with that entry only.
    #[test]
    fn a_root_only_path_samples_itself() {
        let path = path(1);
        assert_eq!(sample(path.clone()), path);
    }

    #[test]
    fn short_paths_sample_densely() {
        let path = path(4);
        // Offsets 0, 1, 2, then the last entry 3.
        assert_eq!(sample(path.clone()), path);
    }

    #[test]
    fn offsets_widen_exponentially_and_end_on_the_root() {
        let path = path(100);
        let sampled = sample(path.clone());
        let want: Vec<_> = [0usize, 1, 2, 4, 8, 16, 32, 64, 99]
            .into_iter()
            .map(|offset| path[offset])
            .collect();
        assert_eq!(sampled, want);
    }

    /// When the root is at a power-of-two offset, it occurs once, not twice.
    #[test]
    fn the_root_is_never_duplicated() {
        let path = path(5); // offsets 0, 1, 2 then last = 4, itself a power of two
        let sampled = sample(path.clone());
        assert_eq!(sampled, [path[0], path[1], path[2], path[4]]);
    }

    #[test]
    fn long_paths_stay_within_the_locator_cap() {
        let path = path(1_000_000);
        let sampled = sample(path.clone());
        assert!(sampled.len() <= MAX_LOCATOR_LEN);
        assert_eq!(sampled.first(), path.first(), "the head is always sampled");
        assert_eq!(sampled.last(), path.last(), "the root is always sampled");
    }

    /// The walk stops at the first match. Because of the shared history,
    /// this is the newest common sample.
    #[test]
    fn split_takes_the_newest_hit() {
        let path = path(10);
        let locator = sample(path.clone()); // [0, 1, 2, 4, 8, 9]
        let known = path[3..].to_vec(); // this side forked 3 back

        let at = split(&locator, known);
        assert_eq!(at, Some(path[4]), "offset 4 is the newest common sample");
    }

    /// A shuffled locator gives the same result. The order of the path sets
    /// the split, so a puller cannot change it.
    #[test]
    fn split_ignores_locator_order() {
        let path = path(10);
        let mut locator = sample(path.clone());
        locator.reverse();
        let known = path[3..].to_vec();

        assert_eq!(split(&locator, known), Some(path[4]));
    }

    #[test]
    fn split_finds_nothing_in_disjoint_histories() {
        let locator = sample(path(10));
        let foreign = path(20)[10..].to_vec();
        assert_eq!(split(&locator, foreign), None);
        assert_eq!(split(&locator, []), None, "an empty walk shares nothing");
    }
}
