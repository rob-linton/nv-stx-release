//! Intake ledger record bodies v1 (SEAM-25 §3.11, §3.12, §3.24): the value bodies of the administrative families
//! `0x14` IntakeCursor, `0x15` UsageBatch, `0x16` IntervalUsage, `0x17` IntervalStatus, `0x18` LevelCarry, `0x1A`
//! GapRecord and `0x1B` UsageCorrection, and (S4.20 P3 prerequisite) the minimal `0x1C` Invoice and `0x1F`
//! BillingSystem bodies, hand-written with prost from `schemas/records/bil/{intake-cursor,usage-batch,interval-usage,
//! interval-status,level-carry,gap-record,usage-correction,invoice,billing-system}.v1.proto` (field numbers and types
//! are those files'), with an `encode_*` and a `decode_*` per body that apply the files' rules.
//!
//! - `schema_id`s are this seam's `0x19xx` range (SEAM-25 OD-BIL-12: `0x1900`-`0x19FF`, seam number as high byte), from
//!   `0x1901` up (the first allocation of a range is `xx01`, as SEAM-03's `0x0301` and SEAM-21's `0x1501`).
//! - Every refusal is [`RecordError`] (`MD_VALUE_MALFORMED`, the code every SEAM-03 record body uses for a value that
//!   does not decode). Unknown fields are ignored (additive within v1), as protobuf ignores them.
//! - Quantities are i128 and travel as canonical exact integer strings ([`Quantity::canonical`]), never as floats
//!   (SEAM-25 INV-BIL-06, INV-BIL-36).
//! - The key tuples are [`crate::family`]'s; the bodies do not repeat the namespace or the `gap_id`. [`CursorKey`] is the
//!   `cursor_kind` and `cursor_key` bytes of an `IntakeCursor` or `UsageBatch` key.

use prost::Message;

use nv_stx_types::id::{
    BucketId, InvoiceId, NamespaceId, PrincipalId, ProducerId, UsageCorrectionId,
};

use crate::ledger::{PRINCIPAL_KIND_ANONYMOUS, PRINCIPAL_KIND_PRINCIPAL, PrincipalRef};
use crate::meter::{Aggregation, MeterOrdinal, by_ordinal};
use crate::quantity::Quantity;

// (S4.20 P4a) the 0x1E BillingDocument body: credit notes and payment records
mod billing_document;
pub use billing_document::*;
// (S4.20 P4b1) the 0x1D InvoiceInputPage body: a finalized invoice's paged calculation inputs
mod invoice_input_page;
pub use invoice_input_page::*;

// SEAM-25 OD-BIL-12: BIL record bodies take schema_id 0x1900-0x19FF (seam number as high byte), from 0x1901
/// `schema_id` of the `IntakeCursor` body (SEAM-25 OD-BIL-12: `0x19xx`).
pub const INTAKE_CURSOR_SCHEMA_ID: u16 = 0x1901;
/// `schema_id` of the `UsageBatch` body (SEAM-25 OD-BIL-12).
pub const USAGE_BATCH_SCHEMA_ID: u16 = 0x1902;
/// `schema_id` of the `IntervalUsage` body (SEAM-25 OD-BIL-12).
pub const INTERVAL_USAGE_SCHEMA_ID: u16 = 0x1903;
/// `schema_id` of the `GapRecord` body (SEAM-25 OD-BIL-12).
pub const GAP_RECORD_SCHEMA_ID: u16 = 0x1904;
/// `schema_id` of the `IntervalStatus` body (SEAM-25 OD-BIL-12).
pub const INTERVAL_STATUS_SCHEMA_ID: u16 = 0x1905;
/// `schema_id` of the `LevelCarry` body (SEAM-25 OD-BIL-12).
pub const LEVEL_CARRY_SCHEMA_ID: u16 = 0x1906;
/// `schema_id` of the `UsageCorrection` body (SEAM-25 OD-BIL-12; S4.20 P2-5).
pub const USAGE_CORRECTION_SCHEMA_ID: u16 = 0x1907;
/// `schema_id` of the `Invoice` body (SEAM-25 OD-BIL-12; S4.20 P3 prerequisite).
pub const INVOICE_SCHEMA_ID: u16 = 0x1908;
/// `schema_id` of the `BillingSystem` body (SEAM-25 OD-BIL-12; S4.20 P3 prerequisite).
pub const BILLING_SYSTEM_SCHEMA_ID: u16 = 0x1909;
/// `schema_version` of every body in this module.
pub const SCHEMA_VERSION: u16 = 1;
/// The SEAM-03 value bound every body stays under.
pub const MAX_VALUE_BYTES: usize = 64 * 1024;
/// Length of `UsageBatch.rows_digest` (SHA-256, §3.27).
pub const ROWS_DIGEST_LEN: usize = 32;

/// `cursor_kind` of a partition cursor (§3.11).
pub const CURSOR_KIND_PARTITION: u32 = 1;
/// `cursor_kind` of a producer-epoch cursor (§3.11).
pub const CURSOR_KIND_PRODUCER: u32 = 2;
/// `cursor_kind` of the namespace's closer cursor (§3.12.2): empty `cursor_key`, `last_interval_end_ms` = closed-through.
pub const CURSOR_KIND_CLOSER: u32 = 3;
/// (S4.20 P4b2) `UsageCorrection.source_cursor_kind` of a correction an accepted reconciliation appended (§3.13
/// "Resolution"): no cursor, no producer; `reconciliation_id` names the source document and `seq` its proposal (1-based).
/// Never an `IntakeCursor` kind.
pub const CORRECTION_SOURCE_RECONCILIATION: u32 = 4;

/// `IntervalStatus.state` codes (§3.12.2).
pub mod interval_state {
    pub const OPEN: u32 = 1;
    pub const CLOSING: u32 = 2;
    pub const CLOSED: u32 = 3;
    pub const CLOSED_WITH_GAPS: u32 = 4;
}

/// `IntervalStatus.reasons` codes (§3.12.2); append-only, never 0, listed in ascending order.
pub mod close_reason {
    pub const GAP: u32 = 1;
    pub const PRODUCER_SILENT: u32 = 2;
    pub const RECONCILIATION_NOT_RUN: u32 = 3;
    pub const TIME_UNQUALIFIED: u32 = 4;
}

/// `GapRecord.reason` codes (§3.11 table order, then §3.24's overflow); append-only, never 0.
pub mod gap_reason {
    pub const PRODUCER_RESTART: u32 = 1;
    pub const PRODUCER_SILENT: u32 = 2;
    pub const CUMULATIVE_MISMATCH: u32 = 3;
    pub const FEED_RESET: u32 = 4;
    pub const METERING_DISABLED: u32 = 5;
    pub const RESTORE_REBASELINE: u32 = 6;
    pub const ATTRIBUTION_OVERFLOW: u32 = 7;
}

/// A record body that does not decode or breaks its file's rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordError(pub &'static str);

impl RecordError {
    /// The error code: `MD_VALUE_MALFORMED`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        "MD_VALUE_MALFORMED"
    }
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.0)
    }
}

/// `0x14` IntakeCursor.
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct IntakeCursor {
    #[prost(uint32, tag = "1")]
    pub cursor_kind: u32,
    #[prost(uint64, tag = "2")]
    pub last_applied_order: u64,
    #[prost(uint64, tag = "3")]
    pub last_applied_seq: u64,
    #[prost(int64, tag = "4")]
    pub last_interval_end_ms: i64,
    #[prost(bool, tag = "5")]
    pub r#final: bool,
}

/// `0x15` UsageBatch.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct UsageBatch {
    #[prost(uint32, tag = "1")]
    pub cursor_kind: u32,
    #[prost(uint64, tag = "2")]
    pub from_position: u64,
    #[prost(uint64, tag = "3")]
    pub to_position: u64,
    #[prost(message, repeated, tag = "4")]
    pub rows: Vec<UsageRow>,
    #[prost(bytes = "vec", tag = "5")]
    pub rows_digest: Vec<u8>,
}

/// One delta of a [`UsageBatch`].
#[derive(Clone, PartialEq, Eq, Message)]
pub struct UsageRow {
    #[prost(uint64, tag = "1")]
    pub interval_start_ms: u64,
    #[prost(uint32, tag = "2")]
    pub meter_ordinal: u32,
    /// Empty = none.
    #[prost(bytes = "vec", tag = "3")]
    pub bucket_id: Vec<u8>,
    #[prost(uint32, tag = "4")]
    pub principal_kind: u32,
    /// Empty when anonymous.
    #[prost(bytes = "vec", tag = "5")]
    pub principal_id: Vec<u8>,
    /// Canonical exact i128.
    #[prost(string, tag = "6")]
    pub quantity: String,
    #[prost(sint64, tag = "7")]
    pub level_delta: i64,
}

/// `0x16` IntervalUsage.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct IntervalUsage {
    /// Canonical exact i128.
    #[prost(string, tag = "1")]
    pub quantity: String,
    #[prost(sint64, tag = "2")]
    pub level_delta: i64,
}

/// `0x1A` GapRecord.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct GapRecord {
    #[prost(uint32, tag = "1")]
    pub reason: u32,
    #[prost(int64, tag = "2")]
    pub from_ms: i64,
    /// 0 = open-ended.
    #[prost(int64, tag = "3")]
    pub to_ms: i64,
    #[prost(bool, tag = "4")]
    pub reset_seen: bool,
    #[prost(bytes = "vec", tag = "5")]
    pub producer_id: Vec<u8>,
    #[prost(fixed64, tag = "6")]
    pub boot_epoch: u64,
}

/// `0x17` IntervalStatus.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct IntervalStatus {
    /// [`interval_state`].
    #[prost(uint32, tag = "1")]
    pub state: u32,
    /// [`close_reason`] codes, strictly ascending.
    #[prost(uint32, repeated, tag = "2")]
    pub reasons: Vec<u32>,
    /// `read_time.lower_ms` the decision used; 0 = none.
    #[prost(int64, tag = "3")]
    pub barrier_time_ms: i64,
    /// SEAM-06 `TimeQuality` of that read time (1 Qualified, 3 test clock); 0 = none.
    #[prost(uint32, tag = "4")]
    pub time_quality: u32,
    /// Some applied evidence of the interval was not `Qualified`.
    #[prost(bool, tag = "5")]
    pub evidence_unqualified: bool,
    /// Closed on the development test clock.
    #[prost(bool, tag = "6")]
    pub development_clock: bool,
    /// The interval is a development-run interval.
    #[prost(bool, tag = "7")]
    pub development_interval: bool,
    /// Set iff the state is Closed or ClosedWithGaps.
    #[prost(int64, tag = "8")]
    pub closed_at_ms: i64,
    /// (S4.20 P2-2; SEAM-03 owner nv-stx5's Q2: ownership in key and value) The key's `namespace_id`, 16 bytes,
    /// never zero.
    #[prost(bytes = "vec", tag = "9")]
    pub namespace_id: Vec<u8>,
}

/// `0x18` LevelCarry.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct LevelCarry {
    /// The level at the start of the next interval to close (the `IntervalUsage.level_delta` type).
    #[prost(sint64, tag = "1")]
    pub level: i64,
    /// `PRINCIPAL_KIND_PRINCIPAL` or `PRINCIPAL_KIND_ANONYMOUS` (the key's anonymous principal is the zero ID).
    #[prost(uint32, tag = "2")]
    pub principal_kind: u32,
    /// The last interval whose integral this level was carried through.
    #[prost(uint64, tag = "3")]
    pub through_interval_start_ms: u64,
    /// (S4.20 P2-2; SEAM-03 owner nv-stx5's Q2: ownership in key and value) The key's `namespace_id`, 16 bytes,
    /// never zero.
    #[prost(bytes = "vec", tag = "4")]
    pub namespace_id: Vec<u8>,
    /// (S4.20 P5a, XO G2 of 24 November 2026) The namespace's correction sequence (the `INV-UC` counter,
    /// [`CORRECTION_SEQUENCE_PREFIX`]) this carry has folded through: every UsageCorrection of this series' bucket and
    /// meter with `seq` at or below it that moves a level is in `level` (SEAM-25 §3.12.3: δ enters the opening level).
    /// 0 before any fold. Never moves backwards (the storage host refuses a carry write that would).
    #[prost(uint64, tag = "5")]
    pub corrections_seq: u64,
}

/// `0x1B` UsageCorrection (S4.20 P2-5, SEAM-25 §3.12.3): late evidence for a CLOSED interval, as one insert-only row per
/// affected `IntervalUsage` series, linked to the closed interval it corrects ([ARCH]: the closed row itself is never
/// edited, INV-BIL-32). A row of the ADMINISTRATIVE domain (tag `0x1B` of SEAM-25's reserved range); the
/// namespace-domain `0x1B` (SEAM-03 NodeWindow) is a different family.
///
/// The body repeats its whole key (`namespace_id`, `interval_start_ms`, `correction_id`: ownership and the link in key
/// and value, SEAM-03 owner nv-stx5's Q4), names the series (`meter_ordinal`, `bucket_id`, `principal_kind`,
/// `principal_id`, as a [`UsageRow`]), carries the delta in the `IntervalUsage` delta type (`quantity`, `level_delta`)
/// and the evidence position it came from: the `UsageBatch` (`0x15`) that applied it, by its cursor
/// (`source_cursor_kind`, and `producer_id` + `boot_epoch` for a producer epoch) and its `to_position` (`seq`: the last
/// applied checkpoint seq of a producer batch, the last commit order of a partition batch), and the outbox
/// `partition` the evidence was read from.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct UsageCorrection {
    /// The key's `namespace_id`, 16 bytes, never zero.
    #[prost(bytes = "vec", tag = "1")]
    pub namespace_id: Vec<u8>,
    /// The key's `interval_start_ms`: the CLOSED interval this row corrects (the link).
    #[prost(uint64, tag = "2")]
    pub interval_start_ms: u64,
    /// The key's `correction_id`: a SEAM-02 `UsageCorrectionId` (0x009C) the host's kernel lent to the tick, 16 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub correction_id: Vec<u8>,
    /// The series' meter.
    #[prost(uint32, tag = "4")]
    pub meter_ordinal: u32,
    /// The series' bucket; empty = none.
    #[prost(bytes = "vec", tag = "5")]
    pub bucket_id: Vec<u8>,
    /// `PRINCIPAL_KIND_PRINCIPAL` or `PRINCIPAL_KIND_ANONYMOUS`.
    #[prost(uint32, tag = "6")]
    pub principal_kind: u32,
    /// Empty when anonymous.
    #[prost(bytes = "vec", tag = "7")]
    pub principal_id: Vec<u8>,
    /// Canonical exact i128 (the `IntervalUsage.quantity` type).
    #[prost(string, tag = "8")]
    pub quantity: String,
    /// The `IntervalUsage.level_delta` type; 0 on a counter meter.
    #[prost(sint64, tag = "9")]
    pub level_delta: i64,
    /// The source `UsageBatch`'s `cursor_kind`: [`CURSOR_KIND_PARTITION`] or [`CURSOR_KIND_PRODUCER`].
    #[prost(uint32, tag = "10")]
    pub source_cursor_kind: u32,
    /// The producer of a producer-epoch batch, 16 bytes; empty for a partition batch.
    #[prost(bytes = "vec", tag = "11")]
    pub producer_id: Vec<u8>,
    /// The packed SEAM-18 `ProducerEpoch` of a producer-epoch batch; 0 for a partition batch.
    #[prost(fixed64, tag = "12")]
    pub boot_epoch: u64,
    /// The source batch's `to_position`, never 0.
    #[prost(uint64, tag = "13")]
    pub seq: u64,
    /// The outbox partition the evidence was read from.
    #[prost(uint32, tag = "14")]
    pub partition: u32,
    /// The corrected interval is a development-run interval (SEAM-25 §9 label).
    #[prost(bool, tag = "15")]
    pub development_interval: bool,
    /// (S4.20 P4b2) [`CORRECTION_SOURCE_RECONCILIATION`] only (and then required): the accepted `ReconciliationId`, 16
    /// bytes; empty for an intake correction.
    #[prost(bytes = "vec", tag = "16")]
    pub reconciliation_id: Vec<u8>,
}

/// The key of a `0x1B` UsageCorrection after the family byte (SEAM-25 §3.24, owner ruling of 19 November 2026, nv-stx5's
/// Q4): `namespace_id:id128 ‖ interval_start_ms:u64 ‖ correction_id:id128`, ADMINISTRATIVE domain, tenant scope. Its
/// `namespace ‖ interval` prefix is the only shape a reader may scan (one interval's corrections).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct UsageCorrectionKey {
    /// The namespace (in key and value).
    pub namespace: NamespaceId,
    /// The closed interval corrected.
    pub interval_start_ms: u64,
    /// The lent correction ID.
    pub correction_id: UsageCorrectionId,
}

impl UsageCorrectionKey {
    /// Bytes of the tuple: 16 + 8 + 16.
    pub const TUPLE_LEN: usize = 40;
    /// Bytes of the `namespace_id ‖ interval_start_ms` prefix.
    pub const PREFIX_LEN: usize = 24;

    /// The tuple's bytes (SEAM-03 §3.4 component encodings: an `id128` is its 16 bytes, a `u64` big-endian).
    #[must_use]
    pub fn to_tuple(&self) -> [u8; Self::TUPLE_LEN] {
        let mut out = [0u8; Self::TUPLE_LEN];
        let (ns, rest) = out.split_at_mut(16);
        let (iv, id) = rest.split_at_mut(8);
        ns.copy_from_slice(self.namespace.as_bytes());
        iv.copy_from_slice(&self.interval_start_ms.to_be_bytes());
        id.copy_from_slice(self.correction_id.as_bytes());
        out
    }

    /// The `namespace_id ‖ interval_start_ms` prefix of `namespace`'s corrections of interval `interval_start_ms`.
    #[must_use]
    pub fn prefix(namespace: &NamespaceId, interval_start_ms: u64) -> [u8; Self::PREFIX_LEN] {
        let mut out = [0u8; Self::PREFIX_LEN];
        let (ns, iv) = out.split_at_mut(16);
        ns.copy_from_slice(namespace.as_bytes());
        iv.copy_from_slice(&interval_start_ms.to_be_bytes());
        out
    }

    /// Parses [`Self::to_tuple`].
    ///
    /// # Errors
    /// A wrong length, a zero namespace or correction ID, or an interval above `i64::MAX`.
    pub fn from_tuple(b: &[u8]) -> Result<UsageCorrectionKey, RecordError> {
        let b: &[u8; Self::TUPLE_LEN] = b
            .try_into()
            .map_err(|_| RecordError("a UsageCorrection key tuple is not 40 bytes"))?;
        let (ns, rest) = b.split_at(16);
        let (iv, id) = rest.split_at(8);
        let ns: [u8; 16] = ns.try_into().map_err(|_| RecordError("namespace_id"))?;
        let iv: [u8; 8] = iv
            .try_into()
            .map_err(|_| RecordError("interval_start_ms"))?;
        let id: [u8; 16] = id.try_into().map_err(|_| RecordError("correction_id"))?;
        let interval_start_ms = u64::from_be_bytes(iv);
        if i64::try_from(interval_start_ms).is_err() {
            return Err(RecordError("interval_start_ms above i64::MAX"));
        }
        Ok(UsageCorrectionKey {
            namespace: NamespaceId::from_bytes(ns)
                .map_err(|_| RecordError("namespace_id is not a namespace ID"))?,
            interval_start_ms,
            correction_id: UsageCorrectionId::from_bytes(id)
                .map_err(|_| RecordError("correction_id is not a correction ID"))?,
        })
    }
}

/// `Invoice.state` codes (§3.17 `InvoiceState`).
pub mod invoice_state {
    pub const DRAFT: u32 = 1;
    pub const FINALIZING: u32 = 2;
    pub const FINALIZED: u32 = 3;
    pub const DISCARDED: u32 = 4;
}

/// `BillingSystem.kind` 1: the invoice number counter of one number prefix (§3.17, OD-BIL-10 gap-free).
pub const BILLING_SYSTEM_KIND_INVOICE_NUMBER: u32 = 1;
/// (S4.20 P5a, XO G2 of 24 November 2026) `BillingSystem.kind` 2: one UsageCorrection's index row, keyed
/// `tenant_id ‖ namespace_id ‖ seq:u64be` ([`correction_index_key`]), naming the correction's key and the fields a level
/// fold reads ([`CorrectionIndexEntry`]). Inserted once, in the commit that inserts its correction and moves the
/// namespace's [`CORRECTION_SEQUENCE_PREFIX`] counter to `seq` or past it; never replaced.
pub const BILLING_SYSTEM_KIND_CORRECTION_INDEX: u32 = 2;
/// (S4.20 P5a, XO G1 of 24 November 2026) The correction sequence counter's prefix: the BillingSystem kind 1 row keyed
/// `tenant_id ‖ "INV-UC" ‖ namespace_id` ([`correction_sequence_key`]) holds how many UsageCorrection `0x1B` rows were
/// ever inserted in the namespace. Every commit that inserts n of them moves it by exactly n (insert at n, or
/// compare-and-set from the value read), so two writers racing on the namespace's corrections serialize on it. Never an
/// invoice number counter (an invoice prefix is `A-Z0-9` only).
pub const CORRECTION_SEQUENCE_PREFIX: &str = "INV-UC";
/// (S4.20 P5a) The length of a kind-1 [`CORRECTION_SEQUENCE_PREFIX`] counter key (`tenant ‖ "INV-UC" ‖ namespace`).
pub const CORRECTION_SEQUENCE_KEY_LEN: usize = 38;
/// (S4.20 P5a) The length of a kind-2 index key (`tenant ‖ namespace ‖ seq`).
pub const CORRECTION_INDEX_KEY_LEN: usize = 40;

/// (S4.20 P5a) The namespace's correction sequence counter key (kind 1): `tenant ‖ "INV-UC" ‖ namespace`.
#[must_use]
pub fn correction_sequence_key(tenant: &[u8; 16], namespace: &[u8; 16]) -> Vec<u8> {
    [
        &tenant[..],
        CORRECTION_SEQUENCE_PREFIX.as_bytes(),
        &namespace[..],
    ]
    .concat()
}

/// (S4.20 P5a) The correction index key (kind 2) of the namespace's `seq`-th correction: `tenant ‖ namespace ‖ seq`.
#[must_use]
pub fn correction_index_key(tenant: &[u8; 16], namespace: &[u8; 16], seq: u64) -> Vec<u8> {
    [&tenant[..], &namespace[..], &seq.to_be_bytes()[..]].concat()
}

/// (S4.20 P5a) The namespace a BillingSystem `kind ‖ key` names, for the two namespaced shapes: a kind-1
/// [`CORRECTION_SEQUENCE_PREFIX`] counter and a kind-2 correction index row; `None` for every other row (a number
/// counter, a marker). The storage host holds a named namespace to the dispatch chain's on write and on read.
#[must_use]
pub fn billing_system_key_namespace(kind: u32, key: &[u8]) -> Option<[u8; 16]> {
    let rest = key.get(BILLING_SYSTEM_TENANT_LEN..)?;
    let ns = match kind {
        BILLING_SYSTEM_KIND_INVOICE_NUMBER if key.len() == CORRECTION_SEQUENCE_KEY_LEN => {
            rest.strip_prefix(CORRECTION_SEQUENCE_PREFIX.as_bytes())?
        }
        BILLING_SYSTEM_KIND_CORRECTION_INDEX => rest.get(..16)?,
        _ => return None,
    };
    <[u8; 16]>::try_from(ns).ok()
}

/// (S4.20 P5a) The `seq` a kind-2 index key names (its last 8 bytes); `None` for a key of another length.
#[must_use]
pub fn correction_index_seq(key: &[u8]) -> Option<u64> {
    if key.len() != CORRECTION_INDEX_KEY_LEN {
        return None;
    }
    let tail = key.get(CORRECTION_INDEX_KEY_LEN - 8..)?;
    Some(u64::from_be_bytes(<[u8; 8]>::try_from(tail).ok()?))
}
/// The longest `BillingSystem.key` (a number prefix) v1 admits.
pub const MAX_BILLING_SYSTEM_KEY: usize = 64;
/// (S4.20 P3; XO tenancy ruling of 23 November 2026) The bytes a kind-1 `BillingSystem.key` begins with: its tenant's
/// 16-byte `tenant_id`, the same raw bytes an Invoice key's `01 20 01 ‖ tenant_id` header carries.
pub const BILLING_SYSTEM_TENANT_LEN: usize = 16;

/// (S4.20 P3; XO tenancy ruling of 23 November 2026) The tenant a kind-1 `BillingSystem.key` (a number prefix, its
/// unescaped bytes) is bound to: its first [`BILLING_SYSTEM_TENANT_LEN`] bytes, a non-zero `tenant_id`.
///
/// # Errors
/// A prefix shorter than a tenant ID, or one whose first 16 bytes are zero.
pub fn billing_system_key_tenant(key: &[u8]) -> Result<[u8; 16], RecordError> {
    let why = "BillingSystem key does not begin with a tenant_id";
    let lead = key
        .get(..BILLING_SYSTEM_TENANT_LEN)
        .ok_or(RecordError(why))?;
    nonzero_id(lead, why)?;
    <[u8; 16]>::try_from(lead).map_err(|_| RecordError(why))
}

/// The most lines an Invoice body holds inline (S4.20 P3; §3.17 `LinesRef`: (S4.20 P4b1) the rest sit in its
/// `InvoiceInputPage` pages once finalized).
pub const MAX_INVOICE_LINES: usize = 256;
/// (S4.20 P4b1) The most lines one invoice has, inline and paged.
pub const MAX_TOTAL_INVOICE_LINES: u32 = 4096;
/// The most rate versions an Invoice body pins (S4.20 P3).
pub const MAX_INVOICE_RATE_VERSIONS: usize = 16;
/// The most watermark namespaces an Invoice body carries (S4.20 P3: one, the route's; the bound leaves room).
pub const MAX_INVOICE_WATERMARK_NAMESPACES: usize = 16;

/// `InvoiceSourceRef.kind` codes (S4.20 P3).
pub mod invoice_source {
    /// A rate version (`id` its `RatePlanVersionId`).
    pub const RATE_VERSION: u32 = 1;
    /// A usage correction (`id` its `UsageCorrectionId`).
    pub const CORRECTION: u32 = 2;
    /// An adjustment (`id` its `AdjustmentId`).
    pub const ADJUSTMENT: u32 = 3;
    /// A recurring fee of the rate version (`fee` its name; no `id`).
    pub const FEE: u32 = 4;
}

/// `0x1C` Invoice (S4.20 P3 prerequisite; SEAM-25 §3.17, §3.24): ADMINISTRATIVE domain, TENANT scope (the key's header
/// `01 20 01 ‖ tenant_id`), key tuple `invoice_id:id128`. Fields 1-3 are what the storage host checks (the tenant and
/// the ID, in key and value, and the state); (S4.20 P3) fields 4-21 carry the rest of CP-023's invoice model, so a
/// stored invoice decodes to the model and re-encodes to the same bytes (CP-023's `billing::invoice_record`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Invoice {
    /// The key's tenant, 16 bytes, never zero.
    #[prost(bytes = "vec", tag = "1")]
    pub tenant_id: Vec<u8>,
    /// The key's `invoice_id`: a SEAM-02 `InvoiceId` (0x0095), 16 bytes, never zero.
    #[prost(bytes = "vec", tag = "2")]
    pub invoice_id: Vec<u8>,
    /// An [`invoice_state`] code.
    #[prost(uint32, tag = "3")]
    pub state: u32,
    /// (S4.20 P3) The invoice revision (the `If-Match` value): 1 at draft, +1 per change.
    #[prost(uint64, tag = "4")]
    pub revision: u64,
    /// (S4.20 P3) The billing account charged, 16 bytes (`BillingAccountId`).
    #[prost(bytes = "vec", tag = "5")]
    pub account_id: Vec<u8>,
    /// (S4.20 P3) The billing period's start, Unix ms.
    #[prost(int64, tag = "6")]
    pub period_start_ms: i64,
    /// (S4.20 P3) The billing period's end (exclusive), Unix ms.
    #[prost(int64, tag = "7")]
    pub period_end_ms: i64,
    /// (S4.20 P3) The ISO 4217 currency code of every amount.
    #[prost(string, tag = "8")]
    pub currency: String,
    /// (S4.20 P3) The rating engine version (`rating-v1`).
    #[prost(string, tag = "9")]
    pub engine: String,
    /// (S4.20 P3) The rate versions rated with, sorted by ID, at most [`MAX_INVOICE_RATE_VERSIONS`].
    #[prost(message, repeated, tag = "10")]
    pub rate_versions: Vec<InvoiceRateVersion>,
    /// (S4.20 P3) The lines in §3.16.3 order, at most [`MAX_INVOICE_LINES`].
    #[prost(message, repeated, tag = "11")]
    pub lines: Vec<InvoiceLineRecord>,
    /// (S4.20 P3) Usage and recurring lines' exact sum, minor units, canonical i128 decimal.
    #[prost(string, tag = "12")]
    pub subtotal_minor: String,
    /// (S4.20 P3) The adjustments' exact sum, minor units.
    #[prost(string, tag = "13")]
    pub adjustments_total_minor: String,
    /// (S4.20 P3) The total, minor units.
    #[prost(string, tag = "14")]
    pub total_minor: String,
    /// (S4.20 P3) SHA-256 of the draft inputs' canonical bytes (precondition 7), 32 bytes.
    #[prost(bytes = "vec", tag = "15")]
    pub draft_inputs_digest: Vec<u8>,
    /// (S4.20 P3) The watermark's period end, Unix ms.
    #[prost(int64, tag = "16")]
    pub watermark_period_end_ms: i64,
    /// (S4.20 P3) The watermark, per namespace, sorted by namespace ID.
    #[prost(message, repeated, tag = "17")]
    pub watermark: Vec<InvoiceNamespaceWatermark>,
    /// (S4.20 P3) An interval rated closed on the development test clock.
    #[prost(bool, tag = "18")]
    pub development_clock: bool,
    /// (S4.20 P3) A development-run interval was rated.
    #[prost(bool, tag = "19")]
    pub development_interval: bool,
    /// (S4.20 P3) The `FinalizationRecord`, written once by the finalization transaction (state Finalized only).
    #[prost(message, optional, tag = "20")]
    pub finalization: Option<InvoiceFinalization>,
    /// (S4.20 P3) The namespace the invoice rates (the route's chain namespace), 16 bytes; empty only in a v1 body from
    /// before the field.
    #[prost(bytes = "vec", tag = "21")]
    pub namespace_id: Vec<u8>,
    /// (S4.20 P4b1) Every line of the invoice, inline and paged: 0 when `lines` holds them all (a v1 body from before
    /// the field), else at least `lines.len()`. Lines past the inline [`MAX_INVOICE_LINES`] are not held by a draft
    /// (finalization rates them again from the same inputs) and sit in a finalized invoice's `0x1D` pages.
    #[prost(uint32, tag = "22")]
    pub line_count: u32,
}

/// (S4.20 P3) One pinned rate version of an [`Invoice`].
#[derive(Clone, PartialEq, Eq, Message)]
pub struct InvoiceRateVersion {
    /// `RatePlanVersionId`, 16 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
    /// `RateVersionState` code at draft: 1 Draft, 2 Active, 3 Retired.
    #[prost(uint32, tag = "2")]
    pub state: u32,
    /// The version's recorded digest, 32 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub digest: Vec<u8>,
}

/// (S4.20 P3) One line of an [`Invoice`] (§3.17 `InvoiceLine`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct InvoiceLineRecord {
    /// `LineKind` code: 1 usage, 2 recurring, 3 correction, 4 adjustment, 5 estimate, 6 true-up.
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    /// The meter's ID; empty when the line names no meter.
    #[prost(string, tag = "2")]
    pub meter_id: String,
    /// The meter's version (with `meter_id`).
    #[prost(uint32, tag = "3")]
    pub meter_version: u32,
    /// The plan segment's start, Unix ms.
    #[prost(int64, optional, tag = "4")]
    pub segment_start_ms: Option<i64>,
    /// The plan segment's end, Unix ms.
    #[prost(int64, optional, tag = "5")]
    pub segment_end_ms: Option<i64>,
    /// The tier index.
    #[prost(uint32, optional, tag = "6")]
    pub tier_index: Option<u32>,
    /// The quantity in base units, canonical i128 decimal.
    #[prost(string, optional, tag = "7")]
    pub quantity_base_units: Option<String>,
    /// The unit price's value (`value × 10^-scale`), canonical i128 decimal.
    #[prost(string, optional, tag = "8")]
    pub unit_price_value: Option<String>,
    /// The unit price's scale, 0..=12.
    #[prost(uint32, optional, tag = "9")]
    pub unit_price_scale: Option<u32>,
    /// The amount, minor units, canonical i128 decimal.
    #[prost(string, tag = "10")]
    pub amount_minor: String,
    /// Where the amount comes from.
    #[prost(message, repeated, tag = "11")]
    pub refs: Vec<InvoiceSourceRef>,
}

/// (S4.20 P3) A line's source ([`invoice_source`]).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct InvoiceSourceRef {
    /// An [`invoice_source`] code.
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    /// The source's 16-byte ID; empty for a fee.
    #[prost(bytes = "vec", tag = "2")]
    pub id: Vec<u8>,
    /// A fee's name; empty otherwise.
    #[prost(string, tag = "3")]
    pub fee: String,
}

/// (S4.20 P3) One namespace's part of an [`Invoice`] watermark.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct InvoiceNamespaceWatermark {
    /// The namespace, 16 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub namespace_id: Vec<u8>,
    /// Its period intervals, ascending and contiguous.
    #[prost(message, repeated, tag = "2")]
    pub intervals: Vec<InvoiceIntervalRef>,
    /// SHA-256 over the intervals' canonical bytes, 32 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub intervals_digest: Vec<u8>,
    /// The covered gaps, sorted by gap ID.
    #[prost(message, repeated, tag = "4")]
    pub gaps: Vec<InvoiceGapRef>,
}

/// (S4.20 P3) One interval's `IntervalStatus` as rated.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct InvoiceIntervalRef {
    /// The namespace, 16 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub namespace_id: Vec<u8>,
    /// The interval's start, Unix ms.
    #[prost(int64, tag = "2")]
    pub start_ms: i64,
    /// The interval's end, Unix ms.
    #[prost(int64, tag = "3")]
    pub end_ms: i64,
    /// An [`interval_state`] code.
    #[prost(uint32, tag = "4")]
    pub state: u32,
    /// The SEAM-06 `TimeQuality` code of the closure's read time; 0 = none.
    #[prost(uint32, tag = "5")]
    pub time_quality: u32,
    /// Closed on the development test clock.
    #[prost(bool, tag = "6")]
    pub development_clock: bool,
    /// A development-run interval.
    #[prost(bool, tag = "7")]
    pub development_interval: bool,
    /// SHA-256 of the stored status row's bytes, 32 bytes.
    #[prost(bytes = "vec", tag = "8")]
    pub status_digest: Vec<u8>,
}

/// (S4.20 P3) A gap of the watermark and the adjustment covering it.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct InvoiceGapRef {
    /// The `GapRecordId`, 16 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub gap_id: Vec<u8>,
    /// The namespace, 16 bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub namespace_id: Vec<u8>,
    /// The covering `AdjustmentId`, 16 bytes; empty when uncovered.
    #[prost(bytes = "vec", tag = "3")]
    pub covered_by: Vec<u8>,
}

/// (S4.20 P3) The invoice's one `FinalizationRecord` (§3.17; INV-BIL-08).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct InvoiceFinalization {
    /// The number prefix (1 to 16 of `A-Z0-9`).
    #[prost(string, tag = "1")]
    pub prefix: String,
    /// The gap-free sequence number, >= 1.
    #[prost(uint64, tag = "2")]
    pub seq: u64,
    /// `<prefix>-<yyyy>-<seq:06>`.
    #[prost(string, tag = "3")]
    pub number: String,
    /// When it was finalized, Unix ms (storage's trusted time).
    #[prost(int64, tag = "4")]
    pub finalized_at_ms: i64,
    /// The SEAM-06 `TimeQuality` code of that time.
    #[prost(uint32, tag = "5")]
    pub time_quality: u32,
    /// The inputs digest finalized, 32 bytes.
    #[prost(bytes = "vec", tag = "6")]
    pub inputs_digest: Vec<u8>,
    /// The finalizing request's idempotency token: the SEAM-20 key fingerprint's lowercase hex (never the key).
    #[prost(string, tag = "7")]
    pub idempotency_key: String,
    /// The finalizing actor's `PrincipalId`, 16 bytes.
    #[prost(bytes = "vec", tag = "8")]
    pub actor: Vec<u8>,
    /// The finalizing request's `OperationId`, 16 bytes.
    #[prost(bytes = "vec", tag = "9")]
    pub operation: Vec<u8>,
    /// (S4.20 P4b1, §3.17 `FinalizationRecord.input_pages`) The `0x1D` InvoiceInputPage count the finalization wrote
    /// (pages `0..input_pages`), at most [`MAX_INPUT_PAGES`]; 0 only in a v1 body from before the field.
    #[prost(uint32, tag = "10")]
    pub input_pages: u32,
}

/// The key tuple of a `0x1C` Invoice after the family byte: `invoice_id:id128` (its 16 bytes).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct InvoiceKey {
    /// The invoice.
    pub invoice_id: InvoiceId,
}

impl InvoiceKey {
    /// Bytes of the tuple.
    pub const TUPLE_LEN: usize = 16;

    /// The tuple's bytes.
    #[must_use]
    pub fn to_tuple(&self) -> [u8; Self::TUPLE_LEN] {
        *self.invoice_id.as_bytes()
    }

    /// Parses [`Self::to_tuple`].
    ///
    /// # Errors
    /// A wrong length or a zero ID.
    pub fn from_tuple(b: &[u8]) -> Result<InvoiceKey, RecordError> {
        let id: [u8; 16] = b
            .try_into()
            .map_err(|_| RecordError("an Invoice key tuple is not 16 bytes"))?;
        Ok(InvoiceKey {
            invoice_id: InvoiceId::from_bytes(id)
                .map_err(|_| RecordError("invoice_id is not an invoice ID"))?,
        })
    }
}

impl Invoice {
    /// The row's key tuple, from its body.
    ///
    /// # Errors
    /// An `invoice_id` that is not 16 non-zero bytes.
    pub fn key(&self) -> Result<InvoiceKey, RecordError> {
        InvoiceKey::from_tuple(&self.invoice_id)
    }

    /// The body's tenant.
    ///
    /// # Errors
    /// A `tenant_id` that is not 16 non-zero bytes.
    pub fn tenant(&self) -> Result<[u8; 16], RecordError> {
        nonzero_id(&self.tenant_id, "tenant_id is not 16 non-zero bytes")?;
        <[u8; 16]>::try_from(self.tenant_id.as_slice()).map_err(|_| RecordError("tenant_id"))
    }
}

/// `0x1F` BillingSystem (S4.20 P3 prerequisite; SEAM-25 §3.17, §3.24): ADMINISTRATIVE domain, SYSTEM scope (header
/// `01 20 00`), key tuple `kind:u8 ‖ key:esc`. Kind 1 is a number counter of one prefix (an invoice prefix, the
/// credit notes', a marker, (S4.20 P5a) a namespace's [`CORRECTION_SEQUENCE_PREFIX`] counter); (S4.20 P5a) kind 2 a
/// correction index row ([`BILLING_SYSTEM_KIND_CORRECTION_INDEX`]).
/// (XO tenancy ruling of 23 November 2026) A kind-1 prefix begins with its tenant's 16-byte `tenant_id`, which the
/// value names too, so one tenant's counter is never another's.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BillingSystem {
    /// The key's kind: [`BILLING_SYSTEM_KIND_INVOICE_NUMBER`].
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    /// The key's `key` component (its unescaped bytes): the number prefix, [`BILLING_SYSTEM_TENANT_LEN`]..=
    /// [`MAX_BILLING_SYSTEM_KEY`] bytes, beginning with `tenant_id`.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// The last number assigned under the prefix, never 0.
    #[prost(uint64, tag = "3")]
    pub last_number: u64,
    /// The counter's tenant, 16 bytes, never zero: the first 16 bytes of `key`.
    #[prost(bytes = "vec", tag = "4")]
    pub tenant_id: Vec<u8>,
    /// (S4.20 P5a) Kind 2 only: the indexed correction ([`BILLING_SYSTEM_KIND_CORRECTION_INDEX`]); absent in kind 1.
    #[prost(message, optional, tag = "5")]
    pub correction: Option<CorrectionIndexEntry>,
}

/// (S4.20 P5a, XO G2 of 24 November 2026) A kind-2 BillingSystem row's entry: the UsageCorrection `0x1B` it indexes
/// (its key: the index key's namespace, `interval_start_ms` and `correction_id`) and the fields a level fold sums. The
/// storage host admits the row only in the commit that inserts that correction, with every field equal to it.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CorrectionIndexEntry {
    /// The correction's closed interval (its key's `interval_start_ms`), at most `i64::MAX`.
    #[prost(uint64, tag = "1")]
    pub interval_start_ms: u64,
    /// The correction's ID (its key's `correction_id`), 16 non-zero bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub correction_id: Vec<u8>,
    /// The correction's `meter_ordinal`.
    #[prost(uint32, tag = "3")]
    pub meter_ordinal: u32,
    /// The correction's `bucket_id`: empty or 16 bytes.
    #[prost(bytes = "vec", tag = "4")]
    pub bucket_id: Vec<u8>,
    /// The correction's `level_delta`.
    #[prost(sint64, tag = "5")]
    pub level_delta: i64,
}

impl CorrectionIndexEntry {
    /// (S4.20 P5a) The entry of correction `c`.
    #[must_use]
    pub fn of(c: &UsageCorrection) -> Self {
        Self {
            interval_start_ms: c.interval_start_ms,
            correction_id: c.correction_id.clone(),
            meter_ordinal: c.meter_ordinal,
            bucket_id: c.bucket_id.clone(),
            level_delta: c.level_delta,
        }
    }
}

impl BillingSystem {
    /// The body's tenant.
    ///
    /// # Errors
    /// A `tenant_id` that is not 16 non-zero bytes.
    pub fn tenant(&self) -> Result<[u8; 16], RecordError> {
        nonzero_id(&self.tenant_id, "tenant_id is not 16 non-zero bytes")?;
        <[u8; 16]>::try_from(self.tenant_id.as_slice()).map_err(|_| RecordError("tenant_id"))
    }
}

/// The file's rules on an `Invoice` (S4.20 P3 prerequisite).
///
/// # Errors
/// [`RecordError`].
pub fn check_invoice(v: &Invoice) -> Result<(), RecordError> {
    // SEAM-25 INV-BIL-17: the tenant and the invoice ID are in the value, so ownership is checked against the key on
    // write and read
    v.tenant()?;
    v.key()?;
    if !(invoice_state::DRAFT..=invoice_state::DISCARDED).contains(&v.state) {
        return Err(RecordError("unknown invoice state"));
    }
    // (S4.20 P3) the model's bounds: at most 256 lines inline, a bounded watermark, a 16-byte namespace when named
    if v.lines.len() > MAX_INVOICE_LINES
        || v.rate_versions.len() > MAX_INVOICE_RATE_VERSIONS
        || v.watermark.len() > MAX_INVOICE_WATERMARK_NAMESPACES
    {
        return Err(RecordError("an Invoice body over its bounds"));
    }
    if !v.namespace_id.is_empty() {
        nonzero_id(&v.namespace_id, "namespace_id is not 16 non-zero bytes")?;
    }
    // (S4.20 P4b1) the line count covers the inline lines; more than the inline bound needs it
    let inline = u32::try_from(v.lines.len()).unwrap_or(u32::MAX);
    if (v.line_count != 0 && v.line_count < inline) || v.line_count > MAX_TOTAL_INVOICE_LINES {
        return Err(RecordError("an Invoice line_count below its inline lines"));
    }
    if v.finalization
        .as_ref()
        .is_some_and(|f| f.input_pages > MAX_INPUT_PAGES)
    {
        return Err(RecordError("an Invoice over its input pages bound"));
    }
    // SEAM-25 INV-BIL-08: a FinalizationRecord exists only on a finalized invoice
    if v.finalization.is_some() && v.state != invoice_state::FINALIZED {
        return Err(RecordError(
            "a FinalizationRecord on an invoice not finalized",
        ));
    }
    Ok(())
}

impl Invoice {
    /// (S4.20 P3) The namespace the invoice rates, when the body names one.
    ///
    /// # Errors
    /// A `namespace_id` that is not 16 non-zero bytes; `Ok(None)` when it is empty.
    pub fn namespace(&self) -> Result<Option<[u8; 16]>, RecordError> {
        if self.namespace_id.is_empty() {
            return Ok(None);
        }
        nonzero_id(&self.namespace_id, "namespace_id is not 16 non-zero bytes")?;
        <[u8; 16]>::try_from(self.namespace_id.as_slice())
            .map(Some)
            .map_err(|_| RecordError("namespace_id"))
    }
}

/// The file's rules on a `BillingSystem` (S4.20 P3 prerequisite).
///
/// # Errors
/// [`RecordError`].
pub fn check_billing_system(v: &BillingSystem) -> Result<(), RecordError> {
    match (v.kind, &v.correction) {
        (BILLING_SYSTEM_KIND_INVOICE_NUMBER, None) => {}
        // (S4.20 P5a) a correction index row: `tenant ‖ namespace ‖ seq`, `last_number` its seq, naming its correction
        (BILLING_SYSTEM_KIND_CORRECTION_INDEX, Some(e)) => {
            if v.key.len() != CORRECTION_INDEX_KEY_LEN
                || correction_index_seq(&v.key) != Some(v.last_number)
            {
                return Err(RecordError(
                    "a correction index key is not tenant, namespace and its seq",
                ));
            }
            let ns = v
                .key
                .get(BILLING_SYSTEM_TENANT_LEN..BILLING_SYSTEM_TENANT_LEN + 16)
                .ok_or(RecordError("a correction index key"))?;
            nonzero_id(ns, "a correction index key's namespace_id is zero")?;
            nonzero_id(&e.correction_id, "correction_id is not 16 non-zero bytes")?;
            if i64::try_from(e.interval_start_ms).is_err()
                || !(e.bucket_id.is_empty() || e.bucket_id.len() == 16)
            {
                return Err(RecordError("a correction index entry out of range"));
            }
        }
        (BILLING_SYSTEM_KIND_INVOICE_NUMBER | BILLING_SYSTEM_KIND_CORRECTION_INDEX, _) => {
            return Err(RecordError(
                "a correction index entry on a counter, or none on an index row",
            ));
        }
        _ => return Err(RecordError("unknown BillingSystem kind")),
    }
    if v.key.is_empty() || v.key.len() > MAX_BILLING_SYSTEM_KEY {
        return Err(RecordError("BillingSystem key is not 1..=64 bytes"));
    }
    // SEAM-25 INV-BIL-17: (XO tenancy ruling of 23 November 2026) the counter is its tenant's: the prefix begins with
    // the value's tenant_id, so the storage host's key and value tenant checks bind one to the other
    if billing_system_key_tenant(&v.key)? != v.tenant()? {
        return Err(RecordError("BillingSystem key names another tenant"));
    }
    // SEAM-25 INV-BIL-09: (OD-BIL-10) a counter row exists only once a number was assigned
    if v.last_number == 0 {
        return Err(RecordError("BillingSystem last_number is 0"));
    }
    Ok(())
}

/// The namespace's closer cursor (`IntakeCursor` kind 3, empty `cursor_key`, §3.12.2): every interval ending at or
/// before `closed_through_ms` is closed.
///
/// Its key is [`CursorKey::Closer`] (S4.20 P2-3); the intake's cursor scan checks a closer row and skips it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CloserCursor {
    /// End of the last closed interval (UTC epoch ms).
    pub closed_through_ms: i64,
}

impl CloserCursor {
    /// The key's `cursor_kind:u8`.
    pub const KIND: u8 = 3;
    /// The key's `cursor_key:esc` raw bytes: empty.
    pub const KEY: [u8; 0] = [];

    /// The stored body.
    #[must_use]
    pub const fn to_record(&self) -> IntakeCursor {
        IntakeCursor {
            cursor_kind: CURSOR_KIND_CLOSER,
            last_applied_order: 0,
            last_applied_seq: 0,
            last_interval_end_ms: self.closed_through_ms,
            r#final: false,
        }
    }

    /// From a stored body.
    ///
    /// # Errors
    /// A body of another kind or one that breaks [`check_intake_cursor`].
    pub fn from_record(c: &IntakeCursor) -> Result<CloserCursor, RecordError> {
        check_intake_cursor(c)?;
        if c.cursor_kind != CURSOR_KIND_CLOSER {
            return Err(RecordError("not a closer cursor"));
        }
        Ok(CloserCursor {
            closed_through_ms: c.last_interval_end_ms,
        })
    }
}

/// The key of an `IntervalUsage` row after the namespace (§3.24 `0x16`, minus `namespace_id`, which the caller adds),
/// in an order that groups a period's rows.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct UsageKey {
    /// Ledger interval start (UTC epoch ms).
    pub interval_start_ms: u64,
    /// The meter.
    pub meter: MeterOrdinal,
    /// The bucket; `None` for meters without one (zero in the key).
    pub bucket: Option<BucketId>,
    /// Who is charged: `Principal` or `Anonymous` (zero principal in the key).
    pub principal: PrincipalRef,
}

impl UsageKey {
    /// The key's `principal_kind:u8` and `principal_id` (`None` = zero).
    ///
    /// # Errors
    /// A [`PrincipalRef::Deleted`] key, which intake never writes.
    pub fn principal_fields(&self) -> Result<(u32, Option<PrincipalId>), RecordError> {
        match self.principal {
            PrincipalRef::Principal(p) => Ok((PRINCIPAL_KIND_PRINCIPAL, Some(p))),
            PrincipalRef::Anonymous => Ok((PRINCIPAL_KIND_ANONYMOUS, None)),
            PrincipalRef::Deleted(_) => Err(RecordError("a Deleted principal in an intake row")),
        }
    }
}

/// The `cursor_kind` and `cursor_key` of an `IntakeCursor` or `UsageBatch` key (§3.11).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum CursorKey {
    /// `cursor_kind = 1`: one outbox partition.
    Partition(u16),
    /// `cursor_kind = 2`: one producer epoch.
    Producer {
        /// The producer.
        producer: ProducerId,
        /// Its packed SEAM-18 `ProducerEpoch`.
        boot_epoch: u64,
    },
    /// `cursor_kind = 3`: the namespace's closer cursor ([`CloserCursor`]), empty `cursor_key` (S4.20 P2-3). No
    /// `UsageBatch` is ever keyed by it.
    Closer,
}

impl CursorKey {
    /// The `cursor_kind:u8` component.
    #[must_use]
    pub const fn kind(&self) -> u8 {
        match self {
            Self::Partition(_) => 1,
            Self::Producer { .. } => 2,
            Self::Closer => CloserCursor::KIND,
        }
    }

    /// The `cursor_key:esc` component's raw bytes (before SEAM-03 escaping): the partition big-endian, or the producer
    /// ID then the packed epoch big-endian, so a producer's epochs sort by `boot_seq` (§3.11).
    #[must_use]
    pub fn key_bytes(&self) -> Vec<u8> {
        match self {
            Self::Partition(p) => p.to_be_bytes().to_vec(),
            Self::Producer {
                producer,
                boot_epoch,
            } => {
                let mut v = producer.as_bytes().to_vec();
                v.extend_from_slice(&boot_epoch.to_be_bytes());
                v
            }
            Self::Closer => CloserCursor::KEY.to_vec(),
        }
    }

    /// Parses [`Self::kind`] and [`Self::key_bytes`].
    ///
    /// # Errors
    /// An unknown kind, a wrong length (a closer key is empty), or a zero producer ID or epoch.
    pub fn from_parts(kind: u8, key: &[u8]) -> Result<CursorKey, RecordError> {
        match kind {
            1 => {
                let b: [u8; 2] = key
                    .try_into()
                    .map_err(|_| RecordError("partition cursor_key is not 2 bytes"))?;
                Ok(Self::Partition(u16::from_be_bytes(b)))
            }
            2 => {
                let (id, epoch) = key
                    .split_first_chunk::<16>()
                    .ok_or(RecordError("producer cursor_key is not 24 bytes"))?;
                let epoch: [u8; 8] = epoch
                    .try_into()
                    .map_err(|_| RecordError("producer cursor_key is not 24 bytes"))?;
                let producer = ProducerId::from_bytes(*id)
                    .map_err(|_| RecordError("zero producer_id in cursor_key"))?;
                let boot_epoch = u64::from_be_bytes(epoch);
                if boot_epoch == 0 {
                    return Err(RecordError("zero boot_epoch in cursor_key"));
                }
                Ok(Self::Producer {
                    producer,
                    boot_epoch,
                })
            }
            CloserCursor::KIND => {
                if !key.is_empty() {
                    return Err(RecordError("closer cursor_key is not empty"));
                }
                Ok(Self::Closer)
            }
            _ => Err(RecordError("unknown cursor_kind")),
        }
    }
}

fn bound(len: usize) -> Result<(), RecordError> {
    if len > MAX_VALUE_BYTES {
        Err(RecordError("over the 64 KiB value bound"))
    } else {
        Ok(())
    }
}

fn nonzero_id(v: &[u8], why: &'static str) -> Result<(), RecordError> {
    let b: [u8; 16] = v.try_into().map_err(|_| RecordError(why))?;
    if u128::from_be_bytes(b) == 0 {
        return Err(RecordError(why));
    }
    Ok(())
}

fn quantity(s: &str) -> Result<Quantity, RecordError> {
    Quantity::parse_canonical(s)
        .map_err(|_| RecordError("quantity is not a canonical exact integer"))
}

/// The file's rules on an `IntakeCursor`.
///
/// # Errors
/// [`RecordError`].
pub fn check_intake_cursor(c: &IntakeCursor) -> Result<(), RecordError> {
    match c.cursor_kind {
        CURSOR_KIND_PARTITION => {
            if c.last_applied_seq != 0 || c.last_interval_end_ms != 0 || c.r#final {
                return Err(RecordError("producer fields on a partition cursor"));
            }
            Ok(())
        }
        CURSOR_KIND_PRODUCER => {
            if c.last_applied_order != 0 {
                return Err(RecordError("last_applied_order on a producer cursor"));
            }
            if c.last_applied_seq == 0 {
                return Err(RecordError("a producer cursor with no applied seq"));
            }
            Ok(())
        }
        CURSOR_KIND_CLOSER => {
            if c.last_applied_order != 0 || c.last_applied_seq != 0 || c.r#final {
                return Err(RecordError("intake fields on the closer cursor"));
            }
            if c.last_interval_end_ms < 0 {
                return Err(RecordError("a closer cursor before the epoch"));
            }
            Ok(())
        }
        _ => Err(RecordError("unknown cursor_kind")),
    }
}

/// The file's rules on an `IntervalStatus`.
///
/// # Errors
/// [`RecordError`].
pub fn check_interval_status(s: &IntervalStatus) -> Result<(), RecordError> {
    use interval_state::{CLOSED, CLOSED_WITH_GAPS, OPEN};
    if !(OPEN..=CLOSED_WITH_GAPS).contains(&s.state) {
        return Err(RecordError("unknown interval state"));
    }
    if s.reasons
        .iter()
        .any(|r| !(close_reason::GAP..=close_reason::TIME_UNQUALIFIED).contains(r))
    {
        return Err(RecordError("unknown close reason"));
    }
    if s.reasons.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
        return Err(RecordError("reasons are not strictly ascending"));
    }
    if s.state == CLOSED && !s.reasons.is_empty() {
        return Err(RecordError("a Closed interval with reasons"));
    }
    if s.state == CLOSED_WITH_GAPS && s.reasons.is_empty() {
        return Err(RecordError("ClosedWithGaps without a reason"));
    }
    let closed = matches!(s.state, CLOSED | CLOSED_WITH_GAPS);
    if closed != (s.closed_at_ms != 0) {
        return Err(RecordError(
            "closed_at_ms is set iff the interval is closed",
        ));
    }
    if s.closed_at_ms < 0 || s.barrier_time_ms < 0 {
        return Err(RecordError("a time before the epoch"));
    }
    if s.time_quality > 3 {
        return Err(RecordError("time_quality outside 0..=3"));
    }
    // SEAM-25 INV-BIL-33: a development-clock label only on test-clock time (owner ruling R3 revised)
    if s.development_clock && s.time_quality != 3 {
        return Err(RecordError("development_clock without the test clock"));
    }
    check_body_namespace(&s.namespace_id)
}

/// (S4.20 P2-2) A body's `namespace_id`: one valid 16-byte `NamespaceId` (never zero), which the store checks equals its
/// key's (SEAM-03 owner nv-stx5's Q2).
fn check_body_namespace(b: &[u8]) -> Result<(), RecordError> {
    let id = <[u8; 16]>::try_from(b).map_err(|_| RecordError("namespace_id is not 16 bytes"))?;
    NamespaceId::from_bytes(id)
        .map(|_| ())
        .map_err(|_| RecordError("namespace_id is not a namespace ID"))
}

/// The file's rules on a `LevelCarry`.
///
/// # Errors
/// [`RecordError`].
pub fn check_level_carry(c: &LevelCarry) -> Result<(), RecordError> {
    if !matches!(
        c.principal_kind,
        PRINCIPAL_KIND_PRINCIPAL | PRINCIPAL_KIND_ANONYMOUS
    ) {
        return Err(RecordError("unknown principal_kind"));
    }
    if i64::try_from(c.through_interval_start_ms).is_err() {
        return Err(RecordError("through_interval_start_ms above i64::MAX"));
    }
    check_body_namespace(&c.namespace_id)
}

/// The file's rules on a `UsageBatch` (and each row).
///
/// # Errors
/// [`RecordError`].
pub fn check_usage_batch(b: &UsageBatch) -> Result<(), RecordError> {
    if !matches!(b.cursor_kind, CURSOR_KIND_PARTITION | CURSOR_KIND_PRODUCER) {
        return Err(RecordError("unknown cursor_kind"));
    }
    if b.from_position >= b.to_position {
        return Err(RecordError("from_position is not below to_position"));
    }
    if b.rows_digest.len() != ROWS_DIGEST_LEN {
        return Err(RecordError("rows_digest is not 32 bytes"));
    }
    let mut prev: Option<UsageKey> = None;
    for r in &b.rows {
        let key = row_key(r)?;
        if prev.is_some_and(|p| p >= key) {
            return Err(RecordError("rows are not in strictly ascending key order"));
        }
        prev = Some(key);
    }
    Ok(())
}

/// A row's [`UsageKey`], after the row's own rules.
///
/// # Errors
/// [`RecordError`].
pub fn row_key(r: &UsageRow) -> Result<UsageKey, RecordError> {
    if i64::try_from(r.interval_start_ms).is_err() {
        return Err(RecordError("interval_start_ms above i64::MAX"));
    }
    let ordinal = u16::try_from(r.meter_ordinal)
        .map_err(|_| RecordError("meter_ordinal not in the catalogue"))?;
    let meter = by_ordinal(MeterOrdinal(ordinal))
        .ok_or(RecordError("meter_ordinal not in the catalogue"))?;
    if meter.aggregation == Aggregation::SumOfDeltas && r.level_delta != 0 {
        return Err(RecordError("level_delta on a counter meter"));
    }
    let bucket = if r.bucket_id.is_empty() {
        None
    } else {
        let b: [u8; 16] = r
            .bucket_id
            .as_slice()
            .try_into()
            .map_err(|_| RecordError("bucket_id"))?;
        Some(BucketId::from_bytes(b).map_err(|_| RecordError("bucket_id"))?)
    };
    let principal = match r.principal_kind {
        PRINCIPAL_KIND_PRINCIPAL => {
            let b: [u8; 16] = r
                .principal_id
                .as_slice()
                .try_into()
                .map_err(|_| RecordError("principal_id"))?;
            PrincipalRef::Principal(
                PrincipalId::from_bytes(b).map_err(|_| RecordError("principal_id"))?,
            )
        }
        PRINCIPAL_KIND_ANONYMOUS if r.principal_id.is_empty() => PrincipalRef::Anonymous,
        _ => return Err(RecordError("principal_kind/principal_id")),
    };
    quantity(&r.quantity)?;
    Ok(UsageKey {
        interval_start_ms: r.interval_start_ms,
        meter: MeterOrdinal(ordinal),
        bucket,
        principal,
    })
}

/// The file's rules on an `IntervalUsage`.
///
/// # Errors
/// [`RecordError`].
pub fn check_interval_usage(u: &IntervalUsage) -> Result<(), RecordError> {
    quantity(&u.quantity).map(|_| ())
}

/// The file's rules on a `GapRecord`.
///
/// # Errors
/// [`RecordError`].
pub fn check_gap_record(g: &GapRecord) -> Result<(), RecordError> {
    use gap_reason::{
        ATTRIBUTION_OVERFLOW, CUMULATIVE_MISMATCH, PRODUCER_RESTART, PRODUCER_SILENT,
    };
    if !(PRODUCER_RESTART..=ATTRIBUTION_OVERFLOW).contains(&g.reason) {
        return Err(RecordError("unknown gap reason"));
    }
    let producer_reason = matches!(
        g.reason,
        PRODUCER_RESTART | PRODUCER_SILENT | CUMULATIVE_MISMATCH
    );
    if producer_reason {
        nonzero_id(&g.producer_id, "producer_id")?;
        if g.boot_epoch == 0 {
            return Err(RecordError("a producer gap without boot_epoch"));
        }
    } else if !g.producer_id.is_empty() || g.boot_epoch != 0 {
        return Err(RecordError("producer fields on a non-producer gap"));
    }
    if g.reset_seen && g.reason != PRODUCER_RESTART {
        return Err(RecordError("reset_seen outside producer-restart"));
    }
    if g.to_ms != 0 && g.to_ms < g.from_ms {
        return Err(RecordError("to_ms before from_ms"));
    }
    Ok(())
}

/// The file's rules on a `UsageCorrection` (S4.20 P2-5).
///
/// # Errors
/// [`RecordError`].
pub fn check_usage_correction(c: &UsageCorrection) -> Result<(), RecordError> {
    // SEAM-25 INV-BIL-32: (§3.12.3, [ARCH]) a correction names the closed interval it corrects and its own lent ID: the
    // whole key is in the value, so the link and the ownership can be checked against the key on write and read
    c.key()?;
    // the series and the delta obey an IntervalUsage row's rules (meter in the catalogue, no level on a counter, ...)
    row_key(&c.usage_row())?;
    if quantity(&c.quantity)?.0 == 0 && c.level_delta == 0 {
        return Err(RecordError("a correction that changes nothing"));
    }
    // (S4.20 P4b2) only a reconciliation's correction names a reconciliation
    if (c.source_cursor_kind == CORRECTION_SOURCE_RECONCILIATION) == c.reconciliation_id.is_empty()
    {
        return Err(RecordError(
            "reconciliation_id is set exactly for a reconciliation's correction",
        ));
    }
    match c.source_cursor_kind {
        // SEAM-25 INV-BIL-12: (S4.20 P4b2) an accepted reconciliation's proposal: no cursor or producer, its document
        CORRECTION_SOURCE_RECONCILIATION => {
            nonzero_id(&c.reconciliation_id, "reconciliation_id")?;
            if !c.producer_id.is_empty() || c.boot_epoch != 0 || c.partition != 0 {
                return Err(RecordError(
                    "evidence position fields on a reconciliation's correction",
                ));
            }
        }
        CURSOR_KIND_PARTITION => {
            if !c.producer_id.is_empty() || c.boot_epoch != 0 {
                return Err(RecordError(
                    "producer fields on a partition-batch correction",
                ));
            }
        }
        CURSOR_KIND_PRODUCER => {
            nonzero_id(&c.producer_id, "producer_id")?;
            if c.boot_epoch == 0 {
                return Err(RecordError(
                    "a producer-batch correction without boot_epoch",
                ));
            }
        }
        _ => return Err(RecordError("unknown source_cursor_kind")),
    }
    if c.seq == 0 {
        return Err(RecordError("a correction without its source position"));
    }
    if u16::try_from(c.partition).is_err() {
        return Err(RecordError("partition above u16::MAX"));
    }
    Ok(())
}

impl UsageCorrection {
    /// The row's key, from its body.
    ///
    /// # Errors
    /// A namespace or correction ID that is not 16 non-zero bytes, or an interval above `i64::MAX`.
    pub fn key(&self) -> Result<UsageCorrectionKey, RecordError> {
        let ns = <[u8; 16]>::try_from(self.namespace_id.as_slice())
            .map_err(|_| RecordError("namespace_id is not 16 bytes"))?;
        let id = <[u8; 16]>::try_from(self.correction_id.as_slice())
            .map_err(|_| RecordError("correction_id is not 16 bytes"))?;
        let mut t = [0u8; UsageCorrectionKey::TUPLE_LEN];
        let (a, rest) = t.split_at_mut(16);
        let (b, c) = rest.split_at_mut(8);
        a.copy_from_slice(&ns);
        b.copy_from_slice(&self.interval_start_ms.to_be_bytes());
        c.copy_from_slice(&id);
        UsageCorrectionKey::from_tuple(&t)
    }

    /// The series and delta as a [`UsageRow`] (for its rules and its [`row_key`]).
    #[must_use]
    pub fn usage_row(&self) -> UsageRow {
        UsageRow {
            interval_start_ms: self.interval_start_ms,
            meter_ordinal: self.meter_ordinal,
            bucket_id: self.bucket_id.clone(),
            principal_kind: self.principal_kind,
            principal_id: self.principal_id.clone(),
            quantity: self.quantity.clone(),
            level_delta: self.level_delta,
        }
    }
}

macro_rules! codec {
    ($ty:ty, $check:ident, $enc:ident, $dec:ident, $name:literal) => {
        #[doc = concat!("Checks and encodes a `", $name, "` body.")]
        ///
        /// # Errors
        /// The check's [`RecordError`], or an encoding over [`MAX_VALUE_BYTES`].
        pub fn $enc(v: &$ty) -> Result<Vec<u8>, RecordError> {
            $check(v)?;
            bound(v.encoded_len())?;
            Ok(v.encode_to_vec())
        }

        #[doc = concat!("Decodes and checks a `", $name, "` body.")]
        ///
        /// # Errors
        /// [`RecordError`] for bytes over [`MAX_VALUE_BYTES`], bytes that do not decode, or the check's.
        pub fn $dec(bytes: &[u8]) -> Result<$ty, RecordError> {
            bound(bytes.len())?;
            let v = <$ty>::decode(bytes).map_err(|_| RecordError(concat!("not a ", $name)))?;
            $check(&v)?;
            Ok(v)
        }
    };
}

codec!(
    IntakeCursor,
    check_intake_cursor,
    encode_intake_cursor,
    decode_intake_cursor,
    "IntakeCursor"
);
codec!(
    UsageBatch,
    check_usage_batch,
    encode_usage_batch,
    decode_usage_batch,
    "UsageBatch"
);
codec!(
    IntervalUsage,
    check_interval_usage,
    encode_interval_usage,
    decode_interval_usage,
    "IntervalUsage"
);
codec!(
    GapRecord,
    check_gap_record,
    encode_gap_record,
    decode_gap_record,
    "GapRecord"
);
codec!(
    IntervalStatus,
    check_interval_status,
    encode_interval_status,
    decode_interval_status,
    "IntervalStatus"
);
codec!(
    LevelCarry,
    check_level_carry,
    encode_level_carry,
    decode_level_carry,
    "LevelCarry"
);
codec!(
    UsageCorrection,
    check_usage_correction,
    encode_usage_correction,
    decode_usage_correction,
    "UsageCorrection"
);
codec!(
    Invoice,
    check_invoice,
    encode_invoice,
    decode_invoice,
    "Invoice"
);
codec!(
    BillingSystem,
    check_billing_system,
    encode_billing_system,
    decode_billing_system,
    "BillingSystem"
);

impl UsageBatch {
    /// The bytes `rows_digest` is the SHA-256 of: the protobuf encoding of the `rows` field alone (its field-4 entries
    /// in order). CP-023 hashes them through the identity facade and sets `rows_digest` before [`encode_usage_batch`].
    #[must_use]
    pub fn digest_input(&self) -> Vec<u8> {
        UsageBatch {
            rows: self.rows.clone(),
            ..UsageBatch::default()
        }
        .encode_to_vec()
    }
}

impl IntervalUsage {
    /// The body's quantity.
    ///
    /// # Errors
    /// [`RecordError`] for a non-canonical quantity.
    pub fn quantity(&self) -> Result<Quantity, RecordError> {
        quantity(&self.quantity)
    }

    /// Adds an intake delta to an open interval's row (§3.12.1; a closed row never changes, INV-BIL-32: the caller
    /// checks the interval's state).
    ///
    /// # Errors
    /// The code string: `MD_VALUE_MALFORMED` for a non-canonical stored quantity, `BIL_ARITHMETIC_OVERFLOW` when a sum
    /// leaves i128 or i64.
    pub fn add(&mut self, quantity: Quantity, level_delta: i64) -> Result<(), &'static str> {
        let q = self
            .quantity()
            .map_err(RecordError::code)?
            .checked_add(quantity)
            .map_err(crate::money::BilError::code)?;
        let l = self
            .level_delta
            .checked_add(level_delta)
            .ok_or("BIL_ARITHMETIC_OVERFLOW")?;
        self.quantity = q.canonical();
        self.level_delta = l;
        Ok(())
    }

    /// A new row: quantity `0`, no level change (prost's `Default` has an empty, non-canonical quantity).
    #[must_use]
    pub fn zero() -> IntervalUsage {
        IntervalUsage {
            quantity: Quantity(0).canonical(),
            level_delta: 0,
        }
    }
}
