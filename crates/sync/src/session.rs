//! The data that a session machine and its driver send to each other.

use wire::{Envelope, EnvelopeDigest};

use crate::proto::MessageKind;

/// An input that a driver gives to a session machine.
#[derive(Debug)]
pub enum Input {
    /// A frame decoded from the stream of the peer.
    Message(crate::Message),
    /// The answer to the [`Query`] of an earlier [`Effect::Ask`].
    Answer(Answer),
    /// The run of an earlier [`Effect::Ingest`] is inserted. The machine
    /// never gets an insert *error*. The driver decides the cause: a storage
    /// fault is local, and all other errors are the fault of the peer. Then
    /// the driver ends the session.
    Ingested,
}

/// An instruction from a machine to its driver. The driver must resolve
/// `Ask` and `Ingest`, and give the result back as an [`Input`], before it
/// gives the next frame. `Done` and `Violation` end the session.
#[derive(Debug)]
pub enum Effect<O> {
    /// Write this frame to the peer.
    Send(crate::Message),
    /// Ask the core. Give the result back as [`Input::Answer`].
    Ask(Query),
    /// Insert this parent-first run through the chain. Give the outcome
    /// back as [`Input::Ingested`]. Only pullers emit it.
    Ingest(Vec<Envelope>),
    /// The session completed.
    Done(O),
    /// The peer broke the protocol: close the stream and score the peer.
    Violation(Breach),
}

/// A question that a machine asks its core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    /// Whether the envelope log contains this digest, on any branch.
    ContainsEnvelope(EnvelopeDigest),
    /// A sample of the canonical path of this node, newest first, as
    /// [`locator::sample`](crate::locator::sample) makes it.
    Locator,
    /// The newest locator entry on the canonical path of this node, as
    /// [`locator::split`](crate::locator::split) finds it.
    SplitPoint(Vec<EnvelopeDigest>),
    /// The canonical path immediately after `after`, parent-first. All
    /// segment answers must obey these limits:
    ///  - at most [`MAX_BATCH_ENVELOPES`](crate::MAX_BATCH_ENVELOPES) envelopes,
    ///  - stop before the answer is more than
    ///    [`SEGMENT_BYTE_BUDGET`](crate::SEGMENT_BYTE_BUDGET) encoded bytes.
    ///
    /// The segment is empty when `after` is the head. It is also empty when
    /// `after` is no longer on the canonical path. Then the stream ends early,
    /// and this causes no damage.
    Segment { after: EnvelopeDigest },
}

/// The answer to a [`Query`], in the same shape.
#[derive(Debug, Clone)]
pub enum Answer {
    Contains(bool),
    Locator(Vec<EnvelopeDigest>),
    SplitPoint(Option<EnvelopeDigest>),
    Segment(Vec<Envelope>),
}

/// How a pull session ended for the puller.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PullOutcome {
    /// The head of the peer is already in our log, so there is nothing to
    /// fetch. The pull of the peer does the reverse direction.
    AlreadyCurrent,
    /// The puller caught up to `head`, the canonical tip of the peer at the
    /// end of the stream. `ingested` is the number of envelopes given to the
    /// chain. This includes duplicates from overshoot.
    Synced { head: EnvelopeDigest, ingested: u64 },
    /// The chains have no common envelope. The peer is in a different
    /// cluster, or it is in our cluster but past the compaction horizon. It is
    /// not possible to reconcile the chains.
    NoCommonHistory,
}

/// How a pull session ended for the server.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ServeOutcome {
    /// No entry in the locator of the puller is in our log.
    NoCommonHistory,
    /// The server streamed `sent` envelopes up to `head` and told the puller.
    Served { head: EnvelopeDigest, sent: u64 },
}

/// How the peer broke the protocol. The driver must close the stream and
/// lower the score of the peer. It must never continue the session.
#[derive(Debug, thiserror::Error)]
pub enum Breach {
    #[error("peer speaks protocol version {theirs}, this node speaks {ours}")]
    Version { ours: u32, theirs: u32 },
    #[error("unexpected {got} while awaiting {expected}")]
    Unexpected {
        got: MessageKind,
        expected: &'static str,
    },
    #[error("split point is not an entry of the locator we sent")]
    SplitNotInLocator { at: EnvelopeDigest },
    #[error("an empty envelope batch")]
    EmptyBatch,
    #[error("a batch of {got} envelopes exceeds the cap")]
    OversizedBatch { got: usize },
    #[error("an empty locator")]
    EmptyLocator,
    #[error("a locator of {got} entries exceeds the cap")]
    OversizedLocator { got: usize },
    #[error("an envelope does not chain onto the one before it")]
    BrokenRun { expected: EnvelopeDigest },
    #[error("an envelope that cannot be digested")]
    Undigestable(#[source] wire::Error),
}
