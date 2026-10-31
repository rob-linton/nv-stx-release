//! NVTB fast batches, NVTC reliable checkpoints, NVTA acknowledgements and NVTF datagrams (SEAM-18 §3.20,
//! §3.22). The byte tables are `schemas/telemetry/telemetry-frames.v1.layout.md`; the independent reference is
//! `tools/fixture-ref/telemetry/nvt_ref.py`.
//!
//! Decoding is strict: magic, version, `header_len`, reserved fields and every enumerated code are checked, counts
//! are checked against the remaining input before anything is allocated, and trailing bytes reject the frame.
//! 16-byte identifiers stay raw wire bytes: they are SEAM-02 `TypedId` bytes, and this crate declares no identity
//! type of its own.

use super::traffic::CounterKey;
use super::wire::{FrameError, Reader, Writer, count_u16};

/// The only frame version this module implements.
pub const FRAME_VERSION: u8 = 1;
/// Wall-clock value meaning "unknown".
pub const WALL_UNKNOWN: i64 = i64::MIN;
/// `clock_uncert_us` value meaning "unqualified clock".
pub const UNCERT_UNQUALIFIED: u32 = u32::MAX;
/// Default maximum NVTF datagram payload: fits the QUIC minimum 1,200-byte UDP payload after QUIC, HTTP/3 and
/// WebTransport framing (SEAM-18 §3.22).
pub const DEFAULT_MAX_DATAGRAM_PAYLOAD: usize = 1_100;

const NVTB_MAGIC: [u8; 4] = *b"NVTB";
const NVTC_MAGIC: [u8; 4] = *b"NVTC";
const NVTA_MAGIC: [u8; 4] = *b"NVTA";
const NVTF_MAGIC: [u8; 4] = *b"NVTF";
const NVTB_HEADER_LEN: u16 = 88;
const NVTC_HEADER_LEN: u16 = 88;
const NVTA_HEADER_LEN: u16 = 40;
const NVTF_HEADER_LEN: u16 = 120;
const SECTION_HEADER_LEN: usize = 40;
const BLOCK_HEADER_LEN: usize = 64;
const ENTRY_LEN: usize = 32;

/// SEAM-06 §3.15.3 clock state copied into frames (SEAM-18 §3.18); 0 is invalid on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ClockState {
    /// No admitted time source (the fsp01 default).
    Unqualified = 1,
    /// Qualification in progress.
    Qualifying = 2,
    /// Qualified.
    Qualified = 3,
    /// Degraded.
    Degraded = 4,
    /// Blocked.
    Blocked = 5,
}

impl TryFrom<u8> for ClockState {
    type Error = FrameError;
    fn try_from(v: u8) -> Result<Self, FrameError> {
        Ok(match v {
            1 => Self::Unqualified,
            2 => Self::Qualifying,
            3 => Self::Qualified,
            4 => Self::Degraded,
            5 => Self::Blocked,
            _ => return Err(unknown("clock_state", v)),
        })
    }
}

/// Coverage of one producer block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum Coverage {
    /// Every key the producer owns is listed.
    Complete = 0,
    /// Some keys are missing.
    Partial = 1,
    /// The producer had nothing to report (explicit empty coverage, MVP §16 L1143).
    Empty = 2,
    /// Unlisted keys were sampled and unchanged (fast channel only; never in a checkpoint).
    SparseComplete = 3,
}

impl TryFrom<u8> for Coverage {
    type Error = FrameError;
    fn try_from(v: u8) -> Result<Self, FrameError> {
        Ok(match v {
            0 => Self::Complete,
            1 => Self::Partial,
            2 => Self::Empty,
            3 => Self::SparseComplete,
            _ => return Err(unknown("coverage", v)),
        })
    }
}

/// What an entry's `v1`/`v2` pair means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum EntryKind {
    /// Cumulative counter: `v1` end value, `v2` start value of this block's interval.
    CounterPair = 0,
    /// Cumulative counter: `v1` end value, `v2` delta over this block's interval.
    CounterDelta = 1,
    /// Gauge: `v1` value, `aux` scale.
    Gauge = 2,
    /// Sub-transfer progress measure (only from bounded partial progress or a qualified hardware counter).
    Progress = 3,
    /// Histogram bucket: `aux` bucket index, `v1` cumulative count.
    HistogramBucket = 4,
}

impl TryFrom<u8> for EntryKind {
    type Error = FrameError;
    fn try_from(v: u8) -> Result<Self, FrameError> {
        Ok(match v {
            0 => Self::CounterPair,
            1 => Self::CounterDelta,
            2 => Self::Gauge,
            3 => Self::Progress,
            4 => Self::HistogramBucket,
            _ => return Err(unknown("kind", v)),
        })
    }
}

/// Unit of an entry's values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum Unit {
    /// Bytes.
    Bytes = 0,
    /// Count.
    Count = 1,
    /// Nanoseconds.
    Nanoseconds = 2,
    /// Parts per million.
    Ppm = 3,
}

impl TryFrom<u8> for Unit {
    type Error = FrameError;
    fn try_from(v: u8) -> Result<Self, FrameError> {
        Ok(match v {
            0 => Self::Bytes,
            1 => Self::Count,
            2 => Self::Nanoseconds,
            3 => Self::Ppm,
            _ => return Err(unknown("unit", v)),
        })
    }
}

/// Producer-block flag bits (byte 60).
pub mod block_flags {
    /// Topology moved within the interval: attribution is ambiguous (MVP §16 L1147).
    pub const AMBIGUOUS_ATTRIBUTION: u8 = 1 << 0;
    /// Warm-mirror duplicate: never added to totals (MVP §16 L1143).
    pub const MIRROR_DUPLICATE: u8 = 1 << 1;
    /// The producer saw a reset: start a new series.
    pub const RESET_SEEN: u8 = 1 << 2;
    /// Some fields come from a source slower than 30 Hz (`hardware_fields_slower`).
    pub const SLOWER_THAN_30HZ: u8 = 1 << 3;
    /// Ticks were missed before this sample; its interval covers them.
    pub const MISSED_TICKS: u8 = 1 << 4;
    /// Every defined bit.
    pub const DEFINED: u8 = 0b0001_1111;
}

/// One 32-byte entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Counter key.
    pub key: CounterKey,
    /// Meaning of `v1`/`v2`.
    pub kind: EntryKind,
    /// Unit.
    pub unit: Unit,
    /// Histogram bucket index or gauge scale.
    pub aux: u16,
    /// End value, gauge value or cumulative bucket count.
    pub v1: u64,
    /// Start value, delta or 0.
    pub v2: u64,
}

impl Entry {
    fn read(r: &mut Reader<'_>) -> Result<Self, FrameError> {
        let key = CounterKey::read(r)?;
        let kind = EntryKind::try_from(r.u8()?)?;
        let unit = Unit::try_from(r.u8()?)?;
        let aux = r.u16()?;
        r.reserved(4)?;
        Ok(Self {
            key,
            kind,
            unit,
            aux,
            v1: r.u64()?,
            v2: r.u64()?,
        })
    }

    fn write(&self, w: &mut Writer) {
        self.key.write(w);
        w.u8(self.kind as u8);
        w.u8(self.unit as u8);
        w.u16(self.aux);
        w.zeros(4);
        w.u64(self.v1);
        w.u64(self.v2);
    }
}

/// One producer's contribution: a 64-byte header and its entries.
///
/// SEAM-18 INV-TEL-48: every block carries its producer, epoch, sequence, interval bounds, coverage and clock
/// quality, so a consumer never depends on another packet to interpret it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProducerBlock {
    /// SEAM-02 `ProducerId` bytes.
    pub producer_id: [u8; 16],
    /// Persisted per-producer-process start counter (SEAM-18 §3.18, OD-TEL-11).
    pub boot_seq: u32,
    /// Random nonce of this process start.
    pub boot_nonce: u32,
    /// Per-tick sequence (fast) or `checkpoint_seq` (checkpoint).
    pub sample_seq: u64,
    /// Interval start, wall clock (`WALL_UNKNOWN` if unknown).
    pub interval_start_wall_ns: i64,
    /// Interval end, wall clock (`WALL_UNKNOWN` if unknown).
    pub interval_end_wall_ns: i64,
    /// Interval length on the producer's monotonic clock.
    pub interval_len_us: u32,
    /// Wall-clock uncertainty (`UNCERT_UNQUALIFIED` if unqualified).
    pub clock_uncert_us: u32,
    /// Coverage.
    pub coverage: Coverage,
    /// Clock state copied from the node's SEAM-06 evaluator.
    pub clock_state: ClockState,
    /// [`block_flags`] bits.
    pub flags: u8,
    /// Saturating count of ticks missed since the previous sample.
    pub missed_ticks: u8,
    /// Entries.
    pub entries: Vec<Entry>,
}

impl ProducerBlock {
    fn read(r: &mut Reader<'_>, checkpoint: bool) -> Result<Self, FrameError> {
        let producer_id = r.id16()?;
        let boot_seq = r.u32()?;
        let boot_nonce = r.u32()?;
        let sample_seq = r.u64()?;
        let interval_start_wall_ns = r.i64()?;
        let interval_end_wall_ns = r.i64()?;
        let interval_len_us = r.u32()?;
        let clock_uncert_us = r.u32()?;
        let coverage = Coverage::try_from(r.u8()?)?;
        // A checkpoint carries complete cumulative counters; sparse coverage is fast-only (SEAM-18 §3.20).
        if checkpoint && coverage == Coverage::SparseComplete {
            return Err(unknown("coverage", Coverage::SparseComplete as u8));
        }
        let clock_state = ClockState::try_from(r.u8()?)?;
        let n = usize::from(r.u16()?);
        let flags = r.u8()?;
        if flags & !block_flags::DEFINED != 0 {
            return Err(FrameError::ReservedNonZero);
        }
        let missed_ticks = r.u8()?;
        r.reserved(2)?;
        r.ensure_room(n, ENTRY_LEN)?;
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            entries.push(Entry::read(r)?);
        }
        Ok(Self {
            producer_id,
            boot_seq,
            boot_nonce,
            sample_seq,
            interval_start_wall_ns,
            interval_end_wall_ns,
            interval_len_us,
            clock_uncert_us,
            coverage,
            clock_state,
            flags,
            missed_ticks,
            entries,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), FrameError> {
        if self.flags & !block_flags::DEFINED != 0 {
            return Err(FrameError::ReservedNonZero);
        }
        w.bytes(&self.producer_id);
        w.u32(self.boot_seq);
        w.u32(self.boot_nonce);
        w.u64(self.sample_seq);
        w.i64(self.interval_start_wall_ns);
        w.i64(self.interval_end_wall_ns);
        w.u32(self.interval_len_us);
        w.u32(self.clock_uncert_us);
        w.u8(self.coverage as u8);
        w.u8(self.clock_state as u8);
        w.u16(count_u16(self.entries.len(), "entry_count")?);
        w.u8(self.flags);
        w.u8(self.missed_ticks);
        w.zeros(2);
        for e in &self.entries {
            e.write(w);
        }
        Ok(())
    }

    /// Whether the producer flagged a reset.
    #[must_use]
    pub fn reset_seen(&self) -> bool {
        self.flags & block_flags::RESET_SEEN != 0
    }

    /// Whether this block is warm-mirror data that must never contribute to totals.
    #[must_use]
    pub fn is_mirror(&self) -> bool {
        self.flags & block_flags::MIRROR_DUPLICATE != 0
    }
}

/// A namespace-scoped section of an NVTB or NVTC frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    /// Tenant ID bytes (all zero with an all-zero namespace means system scope).
    pub tenant_id: [u8; 16],
    /// Namespace ID bytes.
    pub namespace_id: [u8; 16],
    /// Producer blocks.
    pub blocks: Vec<ProducerBlock>,
}

impl Section {
    fn read(r: &mut Reader<'_>, checkpoint: bool) -> Result<Self, FrameError> {
        let tenant_id = r.id16()?;
        let namespace_id = r.id16()?;
        let n = usize::from(r.u16()?);
        r.reserved(6)?;
        r.ensure_room(n, BLOCK_HEADER_LEN)?;
        let mut blocks = Vec::with_capacity(n);
        for _ in 0..n {
            blocks.push(ProducerBlock::read(r, checkpoint)?);
        }
        Ok(Self {
            tenant_id,
            namespace_id,
            blocks,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), FrameError> {
        w.bytes(&self.tenant_id);
        w.bytes(&self.namespace_id);
        w.u16(count_u16(self.blocks.len(), "block_count")?);
        w.zeros(6);
        for b in &self.blocks {
            b.write(w)?;
        }
        Ok(())
    }

    /// Whether this section is system scope.
    #[must_use]
    pub fn is_system_scope(&self) -> bool {
        self.tenant_id == [0; 16] && self.namespace_id == [0; 16]
    }
}

/// NVTB frame flag bits.
pub mod nvtb_flags {
    /// Warm-mirror copy.
    pub const MIRROR_COPY: u8 = 1 << 0;
    /// Last subset of the tick.
    pub const LAST_SUBSET: u8 = 1 << 1;
    /// Every defined bit.
    pub const DEFINED: u8 = 0b11;
}

/// NVTB fast batch, collector → publisher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvtbFrame {
    /// [`nvtb_flags`] bits.
    pub flags: u8,
    /// Collector `ProducerId` bytes.
    pub collector_id: [u8; 16],
    /// Collector start counter.
    pub boot_seq: u32,
    /// Collector start nonce.
    pub boot_nonce: u32,
    /// Batch sequence.
    pub batch_seq: u64,
    /// SEAM-02 `ShardId` bytes.
    pub shard_id: [u8; 16],
    /// Installed assignment generation the batch was built under.
    pub assignment_generation: u64,
    /// Infrastructure topology revision.
    pub topology_revision: u64,
    /// Tick time, wall clock.
    pub tick_wall_ns: i64,
    /// Subset index within the tick.
    pub subset_index: u16,
    /// Subset count of the tick.
    pub subset_count: u16,
    /// Namespace sections.
    pub sections: Vec<Section>,
}

impl NvtbFrame {
    /// Decodes one NVTB frame.
    ///
    /// # Errors
    /// Any [`FrameError`] the layout defines.
    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        let mut r = Reader::new(bytes);
        let flags = header(&mut r, NVTB_MAGIC, NVTB_HEADER_LEN)?;
        if flags & !nvtb_flags::DEFINED != 0 {
            return Err(FrameError::ReservedNonZero);
        }
        let collector_id = r.id16()?;
        let boot_seq = r.u32()?;
        let boot_nonce = r.u32()?;
        let batch_seq = r.u64()?;
        let shard_id = r.id16()?;
        let assignment_generation = r.u64()?;
        let topology_revision = r.u64()?;
        let tick_wall_ns = r.i64()?;
        let subset_index = r.u16()?;
        let subset_count = r.u16()?;
        let n = usize::from(r.u16()?);
        r.reserved(2)?;
        let sections = read_sections(&mut r, n, false)?;
        r.finish()?;
        Ok(Self {
            flags,
            collector_id,
            boot_seq,
            boot_nonce,
            batch_seq,
            shard_id,
            assignment_generation,
            topology_revision,
            tick_wall_ns,
            subset_index,
            subset_count,
            sections,
        })
    }

    /// Encodes the frame.
    ///
    /// # Errors
    /// [`FrameError::TooLarge`] when a count does not fit its field, [`FrameError::ReservedNonZero`] for undefined
    /// flag bits.
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        if self.flags & !nvtb_flags::DEFINED != 0 {
            return Err(FrameError::ReservedNonZero);
        }
        let mut w = Writer::with_capacity(usize::from(NVTB_HEADER_LEN));
        put_header(&mut w, NVTB_MAGIC, self.flags, NVTB_HEADER_LEN);
        w.bytes(&self.collector_id);
        w.u32(self.boot_seq);
        w.u32(self.boot_nonce);
        w.u64(self.batch_seq);
        w.bytes(&self.shard_id);
        w.u64(self.assignment_generation);
        w.u64(self.topology_revision);
        w.i64(self.tick_wall_ns);
        w.u16(self.subset_index);
        w.u16(self.subset_count);
        w.u16(count_u16(self.sections.len(), "section_count")?);
        w.zeros(2);
        for s in &self.sections {
            s.write(&mut w)?;
        }
        Ok(w.into_vec())
    }
}

/// NVTC reliable checkpoint, collector → baseline service. Offsets fixed in the layout file (SEAM-18 §3.20 lists
/// the fields; the layout file is their single definition).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvtcFrame {
    /// Flag bits: only bit 1 (last subset) is defined; checkpoints are never mirrors.
    pub flags: u8,
    /// Collector `ProducerId` bytes.
    pub collector_id: [u8; 16],
    /// Collector start counter.
    pub boot_seq: u32,
    /// Collector start nonce.
    pub boot_nonce: u32,
    /// Checkpoint sequence.
    pub checkpoint_seq: u64,
    /// Infrastructure topology revision.
    pub topology_revision: u64,
    /// Interval start, wall clock.
    pub interval_start_wall_ns: i64,
    /// Interval end, wall clock.
    pub interval_end_wall_ns: i64,
    /// Interval length on the collector's monotonic clock.
    pub interval_len_us: u32,
    /// Wall-clock uncertainty.
    pub clock_uncert_us: u32,
    /// Tick time, wall clock.
    pub tick_wall_ns: i64,
    /// Subset index.
    pub subset_index: u16,
    /// Subset count.
    pub subset_count: u16,
    /// Namespace sections (complete cumulative counters).
    pub sections: Vec<Section>,
}

/// The only defined NVTC flag: last subset.
pub const NVTC_FLAG_LAST_SUBSET: u8 = 1 << 1;

impl NvtcFrame {
    /// Decodes one NVTC frame.
    ///
    /// # Errors
    /// Any [`FrameError`] the layout defines; a sparse-complete block is `UnknownCode` here.
    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        let mut r = Reader::new(bytes);
        let flags = header(&mut r, NVTC_MAGIC, NVTC_HEADER_LEN)?;
        if flags & !NVTC_FLAG_LAST_SUBSET != 0 {
            return Err(FrameError::ReservedNonZero);
        }
        let collector_id = r.id16()?;
        let boot_seq = r.u32()?;
        let boot_nonce = r.u32()?;
        let checkpoint_seq = r.u64()?;
        let topology_revision = r.u64()?;
        let interval_start_wall_ns = r.i64()?;
        let interval_end_wall_ns = r.i64()?;
        let interval_len_us = r.u32()?;
        let clock_uncert_us = r.u32()?;
        let tick_wall_ns = r.i64()?;
        let subset_index = r.u16()?;
        let subset_count = r.u16()?;
        let n = usize::from(r.u16()?);
        r.reserved(2)?;
        let sections = read_sections(&mut r, n, true)?;
        r.finish()?;
        Ok(Self {
            flags,
            collector_id,
            boot_seq,
            boot_nonce,
            checkpoint_seq,
            topology_revision,
            interval_start_wall_ns,
            interval_end_wall_ns,
            interval_len_us,
            clock_uncert_us,
            tick_wall_ns,
            subset_index,
            subset_count,
            sections,
        })
    }

    /// Encodes the frame.
    ///
    /// # Errors
    /// [`FrameError::TooLarge`], [`FrameError::ReservedNonZero`], or `UnknownCode` for a sparse-complete block.
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        if self.flags & !NVTC_FLAG_LAST_SUBSET != 0 {
            return Err(FrameError::ReservedNonZero);
        }
        let sparse = self
            .sections
            .iter()
            .flat_map(|s| &s.blocks)
            .any(|b| b.coverage == Coverage::SparseComplete);
        if sparse {
            return Err(unknown("coverage", Coverage::SparseComplete as u8));
        }
        let mut w = Writer::with_capacity(usize::from(NVTC_HEADER_LEN));
        put_header(&mut w, NVTC_MAGIC, self.flags, NVTC_HEADER_LEN);
        w.bytes(&self.collector_id);
        w.u32(self.boot_seq);
        w.u32(self.boot_nonce);
        w.u64(self.checkpoint_seq);
        w.u64(self.topology_revision);
        w.i64(self.interval_start_wall_ns);
        w.i64(self.interval_end_wall_ns);
        w.u32(self.interval_len_us);
        w.u32(self.clock_uncert_us);
        w.i64(self.tick_wall_ns);
        w.u16(self.subset_index);
        w.u16(self.subset_count);
        w.u16(count_u16(self.sections.len(), "section_count")?);
        w.zeros(2);
        for s in &self.sections {
            s.write(&mut w)?;
        }
        Ok(w.into_vec())
    }
}

/// NVTA checkpoint acknowledgement, baseline → collector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvtaFrame {
    /// Collector `ProducerId` bytes.
    pub collector_id: [u8; 16],
    /// Collector start counter.
    pub boot_seq: u32,
    /// Collector start nonce.
    pub boot_nonce: u32,
    /// Highest checkpoint sequence acknowledged.
    pub acked_checkpoint_seq: u64,
}

impl NvtaFrame {
    /// Decodes one NVTA frame.
    ///
    /// # Errors
    /// Any [`FrameError`] the layout defines.
    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        let mut r = Reader::new(bytes);
        if header(&mut r, NVTA_MAGIC, NVTA_HEADER_LEN)? != 0 {
            return Err(FrameError::ReservedNonZero);
        }
        let f = Self {
            collector_id: r.id16()?,
            boot_seq: r.u32()?,
            boot_nonce: r.u32()?,
            acked_checkpoint_seq: r.u64()?,
        };
        r.finish()?;
        Ok(f)
    }

    /// Encodes the frame.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(usize::from(NVTA_HEADER_LEN));
        put_header(&mut w, NVTA_MAGIC, 0, NVTA_HEADER_LEN);
        w.bytes(&self.collector_id);
        w.u32(self.boot_seq);
        w.u32(self.boot_nonce);
        w.u64(self.acked_checkpoint_seq);
        w.into_vec()
    }
}

/// NVTF frame flag bits.
pub mod nvtf_flags {
    /// Last subset of the frame.
    pub const LAST_SUBSET: u8 = 1 << 0;
    /// Node drill-down view.
    pub const NODE_DRILLDOWN: u8 = 1 << 1;
    /// Publisher degraded.
    pub const PUBLISHER_DEGRADED: u8 = 1 << 2;
    /// Contains warm-mirror data, which must be ignored for totals.
    pub const CONTAINS_MIRROR: u8 = 1 << 3;
    /// Every defined bit.
    pub const DEFINED: u8 = 0b1111;
}

/// NVTF datagram, publisher → console.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvtfFrame {
    /// [`nvtf_flags`] bits.
    pub flags: u8,
    /// Scope binding from `hello-ack`.
    pub view_id: u64,
    /// SEAM-02 `PublisherId` bytes.
    pub publisher_id: [u8; 16],
    /// Publisher start counter.
    pub publisher_boot_seq: u32,
    /// Publisher start nonce.
    pub publisher_boot_nonce: u32,
    /// Frame sequence per publisher and view.
    pub frame_seq: u64,
    /// SEAM-02 `ShardId` bytes.
    pub shard_id: [u8; 16],
    /// Must equal the shard's installed generation.
    pub assignment_generation: u64,
    /// Namespace view dictionary revision.
    pub topology_revision: u64,
    /// Measure dictionary revision.
    pub dictionary_revision: u64,
    /// Reporting rack, distinct from source and destination racks (MVP §16 L1149).
    pub reporting_rack_ix: u32,
    /// Subset index.
    pub subset_index: u16,
    /// Subset count (0 unknown).
    pub subset_count: u16,
    /// Publication time, wall clock.
    pub publish_wall_ns: i64,
    /// Publication clock uncertainty.
    pub publish_clock_uncert_us: u32,
    /// Measured publication rate over the last second, centi-hertz.
    pub pub_rate_chz: u16,
    /// Producer blocks.
    pub blocks: Vec<ProducerBlock>,
}

impl NvtfFrame {
    /// Decodes one NVTF datagram.
    ///
    /// # Errors
    /// Any [`FrameError`] the layout defines.
    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        let mut r = Reader::new(bytes);
        let flags = header(&mut r, NVTF_MAGIC, NVTF_HEADER_LEN)?;
        if flags & !nvtf_flags::DEFINED != 0 {
            return Err(FrameError::ReservedNonZero);
        }
        let view_id = r.u64()?;
        let publisher_id = r.id16()?;
        let publisher_boot_seq = r.u32()?;
        let publisher_boot_nonce = r.u32()?;
        let frame_seq = r.u64()?;
        let shard_id = r.id16()?;
        let assignment_generation = r.u64()?;
        let topology_revision = r.u64()?;
        let dictionary_revision = r.u64()?;
        let reporting_rack_ix = r.u32()?;
        let subset_index = r.u16()?;
        let subset_count = r.u16()?;
        let publish_wall_ns = r.i64()?;
        let publish_clock_uncert_us = r.u32()?;
        let n = usize::from(r.u16()?);
        let pub_rate_chz = r.u16()?;
        r.reserved(8)?;
        r.ensure_room(n, BLOCK_HEADER_LEN)?;
        let mut blocks = Vec::with_capacity(n);
        for _ in 0..n {
            blocks.push(ProducerBlock::read(&mut r, false)?);
        }
        r.finish()?;
        Ok(Self {
            flags,
            view_id,
            publisher_id,
            publisher_boot_seq,
            publisher_boot_nonce,
            frame_seq,
            shard_id,
            assignment_generation,
            topology_revision,
            dictionary_revision,
            reporting_rack_ix,
            subset_index,
            subset_count,
            publish_wall_ns,
            publish_clock_uncert_us,
            pub_rate_chz,
            blocks,
        })
    }

    /// Encodes the datagram, refusing one larger than [`DEFAULT_MAX_DATAGRAM_PAYLOAD`].
    ///
    /// # Errors
    /// As [`NvtfFrame::encode_with_limit`].
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        self.encode_with_limit(DEFAULT_MAX_DATAGRAM_PAYLOAD)
    }

    /// Encodes the datagram, refusing one larger than `max_payload` (the negotiated datagram limit). A frame is
    /// never split across datagrams and never relies on IP fragmentation (MVP §16 L1191).
    ///
    /// # Errors
    /// [`FrameError::TooLarge`] above `max_payload` or when a count does not fit; [`FrameError::ReservedNonZero`]
    /// for undefined flag bits.
    pub fn encode_with_limit(&self, max_payload: usize) -> Result<Vec<u8>, FrameError> {
        if self.flags & !nvtf_flags::DEFINED != 0 {
            return Err(FrameError::ReservedNonZero);
        }
        let mut w = Writer::with_capacity(usize::from(NVTF_HEADER_LEN));
        put_header(&mut w, NVTF_MAGIC, self.flags, NVTF_HEADER_LEN);
        w.u64(self.view_id);
        w.bytes(&self.publisher_id);
        w.u32(self.publisher_boot_seq);
        w.u32(self.publisher_boot_nonce);
        w.u64(self.frame_seq);
        w.bytes(&self.shard_id);
        w.u64(self.assignment_generation);
        w.u64(self.topology_revision);
        w.u64(self.dictionary_revision);
        w.u32(self.reporting_rack_ix);
        w.u16(self.subset_index);
        w.u16(self.subset_count);
        w.i64(self.publish_wall_ns);
        w.u32(self.publish_clock_uncert_us);
        w.u16(count_u16(self.blocks.len(), "producer_block_count")?);
        w.u16(self.pub_rate_chz);
        w.zeros(8);
        for b in &self.blocks {
            b.write(&mut w)?;
        }
        if w.len() > max_payload {
            return Err(FrameError::TooLarge {
                what: "NVTF datagram payload",
            });
        }
        Ok(w.into_vec())
    }
}

/// Any live-telemetry frame, selected by its magic.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Frame {
    /// NVTB fast batch.
    Nvtb(NvtbFrame),
    /// NVTC reliable checkpoint.
    Nvtc(NvtcFrame),
    /// NVTA acknowledgement.
    Nvta(NvtaFrame),
    /// NVTF datagram.
    Nvtf(NvtfFrame),
}

impl Frame {
    /// Decodes a frame of any of the four kinds.
    ///
    /// # Errors
    /// [`FrameError::BadMagic`] for an unknown magic, otherwise the kind's own errors.
    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        match bytes.get(..4) {
            Some(m) if m == NVTB_MAGIC => NvtbFrame::decode(bytes).map(Self::Nvtb),
            Some(m) if m == NVTC_MAGIC => NvtcFrame::decode(bytes).map(Self::Nvtc),
            Some(m) if m == NVTA_MAGIC => NvtaFrame::decode(bytes).map(Self::Nvta),
            Some(m) if m == NVTF_MAGIC => NvtfFrame::decode(bytes).map(Self::Nvtf),
            Some(_) => Err(FrameError::BadMagic),
            None => Err(FrameError::Truncated),
        }
    }
}

fn header(r: &mut Reader<'_>, magic: [u8; 4], header_len: u16) -> Result<u8, FrameError> {
    if r.take(4)? != magic {
        return Err(FrameError::BadMagic);
    }
    let version = r.u8()?;
    // SEAM-18 INV-TEL-48: an unknown version is discarded and counted, never decoded with a guessed layout.
    if version != FRAME_VERSION {
        return Err(FrameError::UnknownVersion { found: version });
    }
    let flags = r.u8()?;
    let found = r.u16()?;
    if found != header_len {
        return Err(FrameError::BadHeaderLen { found });
    }
    Ok(flags)
}

fn put_header(w: &mut Writer, magic: [u8; 4], flags: u8, header_len: u16) {
    w.bytes(&magic);
    w.u8(FRAME_VERSION);
    w.u8(flags);
    w.u16(header_len);
}

fn read_sections(
    r: &mut Reader<'_>,
    n: usize,
    checkpoint: bool,
) -> Result<Vec<Section>, FrameError> {
    r.ensure_room(n, SECTION_HEADER_LEN)?;
    let mut sections = Vec::with_capacity(n);
    for _ in 0..n {
        sections.push(Section::read(r, checkpoint)?);
    }
    Ok(sections)
}

fn unknown(field: &'static str, v: u8) -> FrameError {
    FrameError::UnknownCode {
        field,
        value: u64::from(v),
    }
}
