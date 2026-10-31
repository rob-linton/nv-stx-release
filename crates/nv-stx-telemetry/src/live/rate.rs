//! Sample classification and rate rules shared by the baseline service, `nv-stxctl` and test oracles
//! (SEAM-18 §3.23). Pure and integer-only: the same inputs give the same verdict on every platform.

use std::collections::{BTreeMap, BTreeSet};

use super::frames::{
    Entry, EntryKind, NvtbFrame, NvtfFrame, ProducerBlock, nvtb_flags, nvtf_flags,
};

/// A producer's epoch: its persisted start counter and the random nonce of this start (SEAM-18 §3.18).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProducerEpoch {
    /// Persisted start counter.
    pub boot_seq: u32,
    /// Random nonce of this start.
    pub boot_nonce: u32,
}

impl ProducerEpoch {
    /// The epoch carried by a producer block.
    #[must_use]
    pub fn of(block: &ProducerBlock) -> Self {
        Self {
            boot_seq: block.boot_seq,
            boot_nonce: block.boot_nonce,
        }
    }
}

/// What a consumer does with one producer block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SampleVerdict {
    /// Apply it.
    Accept,
    /// Already applied, or older than what was applied: discard.
    DuplicateOrOld,
    /// The shard or generation is not the installed one, or the producer is not in the shard: discard and count.
    StaleAssignment,
    /// Topology or dictionary revision unknown: queue bounded, then expire (R8).
    UnknownRevision,
    /// Warm-mirror data: never contributes to totals.
    Mirror,
}

/// The installed view of one shard.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShardView {
    /// Generation at which the shard's current owner was installed.
    pub installed_generation: u64,
    /// `ProducerId` bytes expected in this shard.
    pub producers: BTreeSet<[u8; 16]>,
}

/// The installed assignment and dictionary revisions a consumer currently holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AssignmentView {
    /// Installed shards by `ShardId` bytes.
    pub shards: BTreeMap<[u8; 16], ShardView>,
    /// Topology revision of the consumer's view.
    pub topology_revision: u64,
    /// Measure dictionary revision of the consumer's view.
    pub dictionary_revision: u64,
}

/// Frame-level context a block is classified under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameContext {
    /// `ShardId` bytes of the frame.
    pub shard_id: [u8; 16],
    /// Assignment generation the frame claims.
    pub assignment_generation: u64,
    /// Topology revision of the frame.
    pub topology_revision: u64,
    /// Dictionary revision of the frame.
    pub dictionary_revision: u64,
    /// The whole frame is a warm-mirror copy (NVTB flag bit 0). An NVTF's "contains warm-mirror data" flag does
    /// not set this: in an NVTF each block's own mirror flag decides, so primary blocks in the same datagram still
    /// count.
    pub mirror: bool,
}

impl From<&NvtfFrame> for FrameContext {
    fn from(f: &NvtfFrame) -> Self {
        Self {
            shard_id: f.shard_id,
            assignment_generation: f.assignment_generation,
            topology_revision: f.topology_revision,
            dictionary_revision: f.dictionary_revision,
            mirror: false,
        }
    }
}

impl FrameContext {
    /// Context of a publisher-side NVTB batch, given the publisher's current measure dictionary revision (NVTB
    /// carries no dictionary revision of its own).
    #[must_use]
    pub fn of_nvtb(f: &NvtbFrame, dictionary_revision: u64) -> Self {
        Self {
            shard_id: f.shard_id,
            assignment_generation: f.assignment_generation,
            topology_revision: f.topology_revision,
            dictionary_revision,
            mirror: f.flags & nvtb_flags::MIRROR_COPY != 0,
        }
    }
}

/// Whether an NVTF datagram says it carries some warm-mirror blocks (informational; blocks decide).
#[must_use]
pub fn nvtf_contains_mirror(f: &NvtfFrame) -> bool {
    f.flags & nvtf_flags::CONTAINS_MIRROR != 0
}

/// Last applied `(epoch, sample_seq)` per producer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeenTable {
    last: BTreeMap<[u8; 16], (ProducerEpoch, u64)>,
}

impl SeenTable {
    /// Records an accepted block.
    pub fn record(&mut self, block: &ProducerBlock) {
        self.last.insert(
            block.producer_id,
            (ProducerEpoch::of(block), block.sample_seq),
        );
    }

    /// The last applied `(epoch, sample_seq)` of a producer.
    #[must_use]
    pub fn last(&self, producer_id: &[u8; 16]) -> Option<(ProducerEpoch, u64)> {
        self.last.get(producer_id).copied()
    }
}

/// Classifies one producer block (rules R1, R8; SEAM-18 §3.23).
#[must_use]
pub fn classify(
    installed: &AssignmentView,
    seen: &SeenTable,
    frame: &FrameContext,
    block: &ProducerBlock,
) -> SampleVerdict {
    // SEAM-18 INV-TEL-20: warm mirrors never add to totals.
    if frame.mirror || block.is_mirror() {
        return SampleVerdict::Mirror;
    }
    // SEAM-18 INV-TEL-20: only payloads under the installed assignment contribute.
    let Some(shard) = installed.shards.get(&frame.shard_id) else {
        return SampleVerdict::StaleAssignment;
    };
    if shard.installed_generation != frame.assignment_generation
        || !shard.producers.contains(&block.producer_id)
    {
        return SampleVerdict::StaleAssignment;
    }
    if frame.topology_revision != installed.topology_revision
        || frame.dictionary_revision != installed.dictionary_revision
    {
        return SampleVerdict::UnknownRevision;
    }
    // SEAM-18 INV-TEL-16: a duplicate, an older sample or a late packet of an older series never applies twice.
    if let Some((epoch, seq)) = seen.last(&block.producer_id) {
        let cur = ProducerEpoch::of(block);
        if cur == epoch && block.sample_seq <= seq {
            return SampleVerdict::DuplicateOrOld;
        }
        if cur.boot_seq < epoch.boot_seq {
            return SampleVerdict::DuplicateOrOld;
        }
    }
    SampleVerdict::Accept
}

/// One cumulative counter observation taken from a producer block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CounterPoint {
    /// Producer epoch of the block.
    pub epoch: ProducerEpoch,
    /// Block `sample_seq`.
    pub sample_seq: u64,
    /// Cumulative value at the start of the block's interval.
    pub start: u64,
    /// Cumulative value at the end of the block's interval.
    pub end: u64,
    /// Interval length on the producer's monotonic clock, in nanoseconds.
    pub interval_ns: u64,
    /// Ticks the producer missed before this block (its interval covers them).
    pub missed_ticks: u8,
    /// The producer flagged a reset.
    pub reset_seen: bool,
}

impl CounterPoint {
    /// Builds a point from a counter entry; `None` for an entry that is not a cumulative counter, or a delta larger
    /// than its end value (an invalid pair).
    #[must_use]
    pub fn from_entry(block: &ProducerBlock, entry: &Entry) -> Option<Self> {
        let (start, end) = match entry.kind {
            EntryKind::CounterPair => (entry.v2, entry.v1),
            EntryKind::CounterDelta => (entry.v1.checked_sub(entry.v2)?, entry.v1),
            _ => return None,
        };
        Some(Self {
            epoch: ProducerEpoch::of(block),
            sample_seq: block.sample_seq,
            start,
            end,
            interval_ns: u64::from(block.interval_len_us).saturating_mul(1_000),
            missed_ticks: block.missed_ticks,
            reset_seen: block.reset_seen(),
        })
    }
}

/// Result of [`rate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RateOutcome {
    /// Rate over the block's own interval.
    Rate {
        /// Bytes (or units) per second.
        bytes_per_s: u64,
        /// Interval the rate covers.
        interval_ns: u64,
    },
    /// Average over a longer interval that spans missed ticks; it cannot reconstruct the missed peaks (R3).
    GapAverage {
        /// Average bytes (or units) per second.
        bytes_per_s: u64,
        /// Interval the average covers.
        interval_ns: u64,
        /// Ticks the interval spans beyond one.
        missed: u32,
    },
    /// A new series starts: no rate is derived across the boundary (R2).
    Reset,
    /// No measurable basis. Never shown as zero.
    Unavailable,
}

/// Rate for `cur`, given the previous accepted point of the same producer and counter (rules R2, R3).
///
/// Only the block's own start/end pair is differenced, so a short-window rate never depends on an earlier packet,
/// and nothing is ever differenced across epochs.
#[must_use]
pub fn rate(prev: Option<&CounterPoint>, cur: &CounterPoint) -> RateOutcome {
    // SEAM-18 INV-TEL-16: a new epoch, a flagged reset or a lower cumulative value starts a new series instead of
    // producing a negative rate or a false spike.
    if cur.reset_seen {
        return RateOutcome::Reset;
    }
    if let Some(p) = prev
        && (p.epoch != cur.epoch || cur.end < p.end)
    {
        return RateOutcome::Reset;
    }
    let Some(delta) = cur.end.checked_sub(cur.start) else {
        return RateOutcome::Reset;
    };
    // SEAM-18 INV-TEL-15: no interval means no measurement, never a zero rate.
    if cur.interval_ns == 0 {
        return RateOutcome::Unavailable;
    }
    let per_s = u128::from(delta)
        .saturating_mul(1_000_000_000)
        .checked_div(u128::from(cur.interval_ns))
        .unwrap_or(0);
    let bytes_per_s = u64::try_from(per_s).unwrap_or(u64::MAX);
    if cur.missed_ticks > 0 {
        RateOutcome::GapAverage {
            bytes_per_s,
            interval_ns: cur.interval_ns,
            missed: u32::from(cur.missed_ticks),
        }
    } else {
        RateOutcome::Rate {
            bytes_per_s,
            interval_ns: cur.interval_ns,
        }
    }
}
