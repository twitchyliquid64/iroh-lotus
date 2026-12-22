//! The data that the envelope log records with an envelope.

use core::fmt;
use std::time::Duration;

use chrono::{DateTime, NaiveDateTime, TimeDelta, Utc};
use wire::Envelope;

/// The time when the log of a node first stored an envelope. The node reads
/// this time from its own clock.
///
/// This value is local bookkeeping. It has two uses:
///  - A person who inspects a log reads it.
///  - It is the clock for the retention floor of compaction: how long
///    *this* node has kept the envelope.
///
/// It is not in the envelope or in a digest, and nodes do not gossip it.
/// Nothing that is relevant to consensus may use this value.
///
/// The value is naive UTC to the millisecond. It has no time zone. Code
/// compares it only with another reading of the clock of the same node. The
/// resolution is part of the type, so every backend stores a reading
/// exactly. If a backend kept nanoseconds in memory and milliseconds on
/// disk, it would return a different reading for each location.
///
/// [`SignedTimestamp`]: wire::SignedTimestamp
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct StoredAt(NaiveDateTime);

impl StoredAt {
    /// The current reading of the clock. A backend stamps a new envelope
    /// with this value.
    pub fn now() -> Self {
        Self::truncated(Utc::now().naive_utc())
            .expect("a reading of the system clock is a time a datetime holds")
    }

    /// The reading `ago` before now. Returns `None` if that time is outside
    /// the range of a datetime. A window that wide means "everything".
    pub fn ago(ago: Duration) -> Option<Self> {
        TimeDelta::from_std(ago)
            .ok()
            .and_then(|delta| Utc::now().naive_utc().checked_sub_signed(delta))
            .and_then(Self::truncated)
    }

    /// The reading itself.
    pub fn naive_utc(self) -> NaiveDateTime {
        self.0
    }

    /// The reading as milliseconds since the unix epoch, for a backend or
    /// a protocol that stores it as a number. The conversion loses no
    /// data. The resolution of the type makes sure of this.
    pub fn timestamp_millis(self) -> i64 {
        self.0.and_utc().timestamp_millis()
    }

    /// Converts the output of [`timestamp_millis`](Self::timestamp_millis)
    /// back to a reading. Returns `None` for a number that is outside the
    /// range of a datetime.
    pub fn from_timestamp_millis(millis: i64) -> Option<Self> {
        DateTime::from_timestamp_millis(millis).map(|at| Self(at.naive_utc()))
    }

    /// Returns `at` at the resolution of this type. Returns `None` for a
    /// datetime outside the range of milliseconds. This is the only place
    /// that truncates a reading to milliseconds, so no constructor can
    /// forget to do it.
    fn truncated(at: NaiveDateTime) -> Option<Self> {
        Self::from_timestamp_millis(at.and_utc().timestamp_millis())
    }
}

impl fmt::Display for StoredAt {
    /// Seconds and milliseconds, with no time zone. The reading has no
    /// zone. If the output showed a zone, a reader could compare it with
    /// the clock of a different node.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.format("%Y-%m-%d %H:%M:%S%.3f"))
    }
}

/// An envelope as the log stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// The envelope exactly as stored, with its verification status.
    pub envelope: Envelope,
    /// When this node first stored it.
    pub stored_at: StoredAt,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A backend writes the number and reads it back. Thus the number must
    /// contain the whole reading. If the round trip loses data, storage
    /// changes the reading.
    #[test]
    fn a_reading_survives_the_number_it_is_stored_as() {
        for at in [
            StoredAt::now(),
            StoredAt::ago(Duration::from_secs(1)).unwrap(),
        ] {
            assert_eq!(
                StoredAt::from_timestamp_millis(at.timestamp_millis()),
                Some(at)
            );
            assert_eq!(
                at.naive_utc().and_utc().timestamp_subsec_nanos() % 1_000_000,
                0
            );
        }
    }

    /// No sensible window is a hundred thousand years wide. A window that
    /// wide means "everything".
    #[test]
    fn an_absurd_window_has_no_cutoff() {
        assert!(StoredAt::ago(Duration::from_secs(60)).is_some());
        assert_eq!(StoredAt::ago(Duration::from_secs(u64::MAX)), None);
    }

    /// A `since` walk stops on the ordering. Thus the ordering must follow
    /// the clock, not the encoding.
    #[test]
    fn readings_order_by_the_clock() {
        let early = StoredAt::from_timestamp_millis(1_000).unwrap();
        let late = StoredAt::from_timestamp_millis(2_000).unwrap();

        assert!(early < late);
        assert!(StoredAt::from_timestamp_millis(-1_000).unwrap() < early);
    }
}
