//! S4.20 P1b-1: the request and answer bodies of three generic provider operations that a provider forwards to
//! storage over host method `0x0101` `metadata.dispatch` (SEAM-17 §3.2.1; SEAM-16 owner nv-stx6's conditions (2) and
//! (3), SEAM-03 owner nv-stx5's A1-A3 and B1-B6 of 18 November 2026). Each body is JSON, as every other
//! `metadata.dispatch` body; byte strings travel as lowercase hex. The `target_chain` of all three is exactly
//! `[Tenant, Namespace]`: the one namespace the call reads or writes.
//!
//! - [`OPERATION_CONSUMER_READ`] `outbox.consumer_read` [`ConsumerRead`] -> [`ConsumerReadAnswer`]: the events of a
//!   registered consumer after its cursor, partition by partition, read only.
//! - [`OPERATION_CONSUMER_ACK`] `outbox.consumer_ack` [`ConsumerAck`] -> [`AckAnswer`]: moves the consumer's cursor of
//!   one partition forward.
//! - [`OPERATION_RECORDS_COMMIT`] `records.commit` [`RecordsCommit`] -> [`CommitAnswer`]: one transaction of
//!   insert-if-absent and compare-and-set writes of the provider's own administrative rows, with an optional ack of its
//!   own consumer in the same transaction.
//!
//! - (S4.20 P1b-2a; SEAM-03 owner nv-stx5's and SEAM-16 owner nv-stx6's conditions of 19 November 2026)
//!   [`OPERATION_CONSUMER_NAMESPACES`] `outbox.consumer_namespaces` [`ConsumerNamespaces`] -> [`NamespacesAnswer`]: the
//!   namespaces this storage node serves now with the consumer registered, in the byte order of
//!   `(tenant_id, namespace_id)`, paged. Its `target_chain` is empty: it names no namespace and reads no store.
//!
//! - (S4.20 P1b-3a; SEAM-03 owner nv-stx5's C1-C6 of 19 November 2026) [`OPERATION_RECORDS_READ`] `records.read`
//!   [`RecordsRead`] -> [`RecordsReadAnswer`]: point or range reads of the provider's own administrative rows of one
//!   family in one namespace (`target_chain` `[Tenant, Namespace]`), at one read timestamp, each row with its revision.
//!
//! Which consumer and which families belong to which provider is storage's static table, never this body's.

use serde::{Deserialize, Serialize};

/// The read of a registered consumer's events (`outbox.consumer_read`).
pub const OPERATION_CONSUMER_READ: &str = "outbox.consumer_read";
/// The ack of a registered consumer's cursor (`outbox.consumer_ack`).
pub const OPERATION_CONSUMER_ACK: &str = "outbox.consumer_ack";
/// The commit of a provider's own rows (`records.commit`).
pub const OPERATION_RECORDS_COMMIT: &str = "records.commit";
/// The list of the namespaces a consumer is served in on this node (`outbox.consumer_namespaces`).
pub const OPERATION_CONSUMER_NAMESPACES: &str = "outbox.consumer_namespaces";

/// Most events one read answers (nv-stx5's A1).
pub const MAX_READ_EVENTS: u32 = 1000;
/// Most answer bytes one read's events take, hex included (nv-stx5's A1: 4 MiB).
pub const MAX_READ_BYTES: u64 = 4 << 20;
/// Fewest answer bytes a read may ask for: one event of the largest value always fits (64 KiB, hex-encoded).
pub const MIN_READ_BYTES: u64 = 128 << 10;
/// Most writes one commit carries (nv-stx6's (3)b).
pub const MAX_COMMIT_WRITES: usize = 256;
/// Most namespaces one `outbox.consumer_namespaces` page answers (nv-stx5's C2, nv-stx6's (A)3); a larger `limit` is
/// refused, never clamped.
pub const MAX_NAMESPACES_PAGE: u32 = 256;
/// Most key and value bytes one commit carries (nv-stx6's (3)b: 4 MiB; the dispatch request bound is lower).
pub const MAX_COMMIT_BYTES: usize = 4 << 20;

/// `outbox.consumer_read`'s body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerRead {
    /// The registered consumer ID.
    pub consumer: String,
    /// The SEAM-03 §3.6.6 class names to serve, a subset of the consumer's registered classes; empty = all of them.
    #[serde(default)]
    pub classes: Vec<String>,
    /// Most events to answer, `1..=`[`MAX_READ_EVENTS`].
    pub limit: u32,
    /// Most answer bytes for the events, [`MIN_READ_BYTES`]`..=`[`MAX_READ_BYTES`].
    pub max_bytes: u64,
    /// The first outbox partition to read (a previous answer's `next_partition`); 0 when absent.
    #[serde(default)]
    pub start_partition: u16,
}

/// One event of a [`PartitionPage`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadEvent {
    /// Its `commit_order` in the partition.
    pub commit_order: u64,
    /// Its event ID, hex.
    pub event_id: String,
    /// Its class name.
    pub class: String,
    /// Its advisory time.
    pub time_ns: i64,
    /// Its payload, hex.
    pub data: String,
}

/// One partition's read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionPage {
    /// The outbox partition.
    pub partition: u16,
    /// The consumer's `acked_order` the read began after.
    pub acked_order: u64,
    /// The last commit order the read covered: every event up to it that is not in `events` is of another class.
    pub through: u64,
    /// More events may follow `through`.
    pub more: bool,
    /// The partition's retention trim removed events the consumer had not acknowledged (SEAM-03 `MD_FEED_GAP`); no
    /// events are answered for it.
    #[serde(default)]
    pub feed_gap: bool,
    /// The served events, in commit order.
    pub events: Vec<ReadEvent>,
}

/// `outbox.consumer_read`'s 200 answer: the partitions with a registration, in order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerReadAnswer {
    /// One page per registered partition read, empty pages included.
    pub partitions: Vec<PartitionPage>,
    /// The partition to start the next read at, when a bound stopped this one early; absent when every partition from
    /// `start_partition` on was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_partition: Option<u16>,
    /// (S4.20 P2-2; SEAM-03 owner nv-stx5's Q1, SEAM-06 owner nv-stx8's Q5, SEAM-16 owner nv-stx6's Q7) Storage's own
    /// trusted time, sampled before it opened this read's snapshot: present only for `Qualified` time, or for the
    /// development test clock on a node in development mode; absent (never the wall clock) otherwise. Absent in an
    /// answer from before the field, which still decodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_time: Option<ConsumerReadTime>,
}

/// (S4.20 P2-2) [`ConsumerReadAnswer::read_time`]'s wire form (SEAM-06 owner nv-stx8's Q5 (a)): the SEAM-06 §3.15.4
/// DM-CBE `QualifiedNow` (48 bytes: `lower`, `upper`, `policy_generation`, `evidence`, `node`), the `TimeQuality` code
/// and the development flag. No raw `(lower_ms, upper_ms)` pair, snapshot handle, MD revision or lease. A consumer
/// decodes it only through `nv_stx_locks::time::ReadTime::from_wire`, which refuses an unknown quality code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerReadTime {
    /// The DM-CBE `QualifiedNow`, lowercase hex (96 characters).
    pub qualified_now: String,
    /// The SEAM-06 `TimeQuality` code: 1 `Qualified` or 3 `TestClock`.
    pub quality: u8,
    /// The node's development epoch was active when storage sampled the time.
    pub development: bool,
}

/// `outbox.consumer_ack`'s body, and a commit's optional ack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerAck {
    /// The registered consumer ID.
    pub consumer: String,
    /// The outbox partition.
    pub partition: u16,
    /// The commit order acknowledged through.
    pub order: u64,
    /// The partition's namespace, hex, when the caller names it: it must be the dispatch's own (the namespace always
    /// comes from the dispatch and the consumer row, never from this field alone).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_id: Option<String>,
}

/// `outbox.consumer_ack`'s 200 answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AckAnswer {
    /// The partition's `acked_order` after the call.
    pub acked_order: u64,
    /// Whether the call moved it (an equal order is a no-op).
    pub moved: bool,
}

/// One `(tenant_id, namespace_id)` pair of [`NamespacesAnswer`], and the exclusive cursor [`ConsumerNamespaces::after`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespacePair {
    /// The tenant ID, 16 bytes as hex.
    pub tenant_id: String,
    /// The namespace ID, 16 bytes as hex.
    pub namespace_id: String,
}

/// `outbox.consumer_namespaces`'s body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerNamespaces {
    /// The registered consumer ID.
    pub consumer: String,
    /// The exclusive cursor: a previous answer's `next`; absent for the first page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<NamespacePair>,
    /// Most pairs to answer, `1..=`[`MAX_NAMESPACES_PAGE`].
    pub limit: u32,
}

/// `outbox.consumer_namespaces`'s 200 answer: the two IDs of each pair only (nv-stx5's C3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespacesAnswer {
    /// The pairs after `after`, in the byte order of `(tenant_id, namespace_id)`.
    pub namespaces: Vec<NamespacePair>,
    /// The cursor of the next page, when `limit` cut this one; absent at the end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<NamespacePair>,
}

/// How one write of a commit treats the stored row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteKind {
    /// Insert if absent; `expected_revision` must be absent.
    Insert,
    /// Compare-and-set at `expected_revision`, which is required.
    Replace,
    /// An unconditional put: always refused (nv-stx5's B2); named so the refusal is explicit.
    Put,
}

/// One write of a [`RecordsCommit`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordWrite {
    /// The administrative family tag.
    pub family: u8,
    /// The whole SEAM-03 key, hex.
    pub key: String,
    /// The whole SEAM-03 value (header, body, CRC), hex; the store writes its own header from it.
    pub value: String,
    /// The write kind.
    pub kind: WriteKind,
    /// The stored row's revision, for [`WriteKind::Replace`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
}

/// `records.commit`'s body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordsCommit {
    /// At most [`MAX_COMMIT_WRITES`] writes, at most [`MAX_COMMIT_BYTES`] of keys and values.
    #[serde(default)]
    pub writes: Vec<RecordWrite>,
    /// The provider's own consumer's ack, in the same transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack: Option<ConsumerAck>,
}

/// `records.commit`'s 200 answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitAnswer {
    /// How many rows the transaction wrote.
    pub written: u32,
    /// The ack's partition `acked_order` after the commit, when the commit carried one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acked_order: Option<u64>,
    /// (S4.20 P3) A ROUTE commit of an Invoice `0x1C` row: the SEAM-18 `AuditRef` (its canonical protobuf bytes, hex) of
    /// the T1 `audit.required` row storage wrote in the same transaction (`bil.invoice.drafted` or
    /// `bil.invoice.finalized`), or, on a replay, of the one the first commit under the key wrote. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_ref: Option<String>,
    /// (S4.20 P3) Present only when this ROUTE commit replayed an earlier one under the same `Idempotency-Key` and
    /// binding (SEAM-20 §3.16; storage's namespace `0x0B` record): the 16-byte ID (hex) of the Invoice that commit
    /// wrote. Nothing of this commit was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replayed_resource: Option<String>,
}

/// (S4.20 P1b-3a) The read of a provider's own administrative rows (`records.read`).
pub const OPERATION_RECORDS_READ: &str = "records.read";
/// (S4.20 P4b2; SEAM-25 §3.13, SEAM-03 §3.3 `MeteringReconcile`) CP-023's read of its namespace's mapped ADM committed
/// levels per bucket, storage's to sum (CP-023 never reads a UsageCounterShard row): admitted only inside the
/// [`OPERATION_METERING_LEVELS_ROUTE`] dispatch.
pub const OPERATION_METERING_LEVELS: &str = "records.metering_levels";
/// (S4.20 P4b2) The one route operation whose dispatch [`OPERATION_METERING_LEVELS`] is relayed inside.
pub const OPERATION_METERING_LEVELS_ROUTE: &str = "tenants.billing.reconciliations.create";
/// (S4.20 P4b2) Most buckets one [`MeteringLevelsAnswer`] holds: more is `ERR_LIMIT_EXCEEDED`, never a partial answer.
pub const MAX_METERING_LEVEL_BUCKETS: usize = 1024;

/// (S4.20 P4b2) [`OPERATION_METERING_LEVELS`]'s body: exactly `{}` (the namespace is the dispatch chain's).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeteringLevelsRead {}

/// (S4.20 P4b2) One bucket's mapped ADM committed levels (SEAM-25 §3.13): `logical_retained` the sum over every escrow
/// shard of dimensions `0x0001` + `0x0002`, `staged` of dimension `0x0003`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketLevelsRow {
    /// The BucketId, hex.
    pub bucket_id: String,
    pub logical_retained: i64,
    pub staged: i64,
}

/// (S4.20 P4b2) [`OPERATION_METERING_LEVELS`]'s answer: every bucket of the namespace holding a shard, ascending by
/// bucket ID.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeteringLevelsAnswer {
    pub buckets: Vec<BucketLevelsRow>,
}
/// Most keys, and most rows, one `records.read` names or answers (SEAM-03 owner nv-stx5's C3).
pub const MAX_RECORDS_READ: u32 = 256;
/// Most answer bytes one `records.read` takes, hex included (nv-stx5's C3: 1 MiB): the bound reached first yields
/// [`RecordsReadAnswer::next`].
pub const MAX_RECORDS_READ_BYTES: usize = 1 << 20;

/// (S4.20 P1b-3a; SEAM-03 owner nv-stx5's C1-C5 of 19 November 2026) `records.read`'s body: point reads of `keys`, or
/// one range read under `prefix` resumed after `after`. Every key, prefix and cursor is a FAMILY-RELATIVE suffix, hex:
/// the key bytes after `header ‖ family`, which storage builds from the verified scope (C2); full key bytes are never
/// accepted. Exactly one of `keys` and `prefix` is present; `after` goes with `prefix` only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordsRead {
    /// The administrative family tag.
    pub family: u8,
    /// The namespace read, hex: it must be the dispatch's own.
    pub namespace_id: String,
    /// At most [`MAX_RECORDS_READ`] key suffixes, hex, answered in this order. An absent row is skipped, except under
    /// the tick (S4.20 P1b-3b2, nv-stx5's C1 amendment), where it is answered as an explicit [`RecordRow::absent`] row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<Vec<String>>,
    /// The range's suffix prefix, hex: it runs at least through the family's `namespace_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// The exclusive cursor, a previous answer's `next`: a key suffix under `prefix`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Most rows to answer, `1..=`[`MAX_RECORDS_READ`].
    pub limit: u32,
}

/// One row of a [`RecordsReadAnswer`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRow {
    /// The key suffix after `header ‖ family`, hex.
    pub key: String,
    /// The record body, hex, which the family's typed codec decoded (the store's value header, its owner checked
    /// against the key, is not answered).
    pub value: String,
    /// The row's revision: a later `records.commit` replace's `expected_revision`; 0 for an [`Self::absent`] row.
    pub revision: u64,
    /// (S4.20 P1b-3b2, nv-stx5's C1 amendment) The named key holds no row: `value` is empty and `revision` 0, so the
    /// caller inserts it if absent. Only a tick's point read answers one; a present row omits the member.
    #[serde(default, skip_serializing_if = "is_false")]
    pub absent: bool,
}

/// serde's `skip_serializing_if` for [`RecordRow::absent`] (it passes a reference).
const fn is_false(b: &bool) -> bool {
    !*b
}

/// (S4.20 P1b-3b2; SEAM-02 owner nv-stx's and SEAM-16 owner nv-stx6's YES of 19 November 2026) The body of a host-driven
/// tick's `DispatchRequest` (`provider.tick`): the IDs the host's kernel drew for this tick alone and lends to it, per
/// the host's static tick ceiling. Fresh every tick; an ID the tick does not use is dropped, never lent again.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TickBody {
    /// One entry per lent ID kind.
    #[serde(default)]
    pub lent_ids: Vec<LentIds>,
}

/// One kind's lent IDs of a [`TickBody`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LentIds {
    /// The SEAM-02 ID kind code.
    pub kind: u16,
    /// The IDs, 16 bytes each as hex.
    pub ids: Vec<String>,
}

/// `records.read`'s 200 answer: every row read at ONE read timestamp.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordsReadAnswer {
    /// The rows, in key order for a range read and in `keys` order for point reads.
    pub rows: Vec<RecordRow>,
    /// The last key suffix answered, when a bound cut the read: a range read resumes `after` it; a point read resumes
    /// with the keys that follow it. Absent when the read is complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// (S4.20 P3) A ROUTE read's storage trusted time, sampled before the read's snapshot opened, exactly as
    /// [`ConsumerReadAnswer::read_time`] (present only for `Qualified` time, or the development test clock on a node in
    /// development mode; never the wall clock). The invoice finalization's `finalized_at` comes from it. Absent on a
    /// tick read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_time: Option<ConsumerReadTime>,
}

/// `bytes` as lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        for n in [b >> 4, b & 0x0f] {
            s.push(char::from_digit(u32::from(n), 16).unwrap_or('0'));
        }
    }
    s
}

/// The bytes of lowercase or uppercase hex `s`; `None` for an odd length or a non-hex character.
#[must_use]
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let nibble = |c: u8| {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    pairs
        .iter()
        .map(|[h, l]| Some((nibble(*h)? << 4) | nibble(*l)?))
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn p1b1_hex_round_trips_and_refuses_odd_or_foreign_text() {
        let b = [0x00, 0x7f, 0xa5, 0xff];
        assert_eq!(hex(&b), "007fa5ff");
        assert_eq!(unhex("007fa5ff").unwrap(), b);
        assert_eq!(unhex("007FA5FF").unwrap(), b);
        assert!(unhex("abc").is_none());
        assert!(unhex("zz").is_none());
        assert_eq!(unhex("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn p1b1_bodies_refuse_unknown_members_and_name_the_put_kind() {
        let w: RecordWrite =
            serde_json::from_str(r#"{"family":20,"key":"00","value":"00","kind":"put"}"#).unwrap();
        assert_eq!(w.kind, WriteKind::Put);
        assert!(
            serde_json::from_str::<ConsumerAck>(
                r#"{"consumer":"c","partition":0,"order":1,"extra":1}"#
            )
            .is_err()
        );
        let r: ConsumerRead =
            serde_json::from_str(r#"{"consumer":"c","limit":1,"max_bytes":131072}"#).unwrap();
        assert_eq!((r.classes.len(), r.start_partition), (0, 0));
    }

    #[test]
    fn p1b2a_the_namespaces_bodies_refuse_unknown_members() {
        let b: ConsumerNamespaces = serde_json::from_str(r#"{"consumer":"c","limit":2}"#).unwrap();
        assert_eq!((b.after, b.limit), (None, 2));
        assert!(
            serde_json::from_str::<ConsumerNamespaces>(r#"{"consumer":"c","limit":2,"x":1}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<NamespacePair>(
                r#"{"tenant_id":"00","namespace_id":"00","name":"n"}"#
            )
            .is_err()
        );
        let a = NamespacesAnswer {
            namespaces: Vec::new(),
            next: None,
        };
        assert_eq!(serde_json::to_string(&a).unwrap(), r#"{"namespaces":[]}"#);
    }

    #[test]
    fn p1b3a_the_records_read_bodies_refuse_unknown_members() {
        let r: RecordsRead =
            serde_json::from_str(r#"{"family":20,"namespace_id":"00","prefix":"00","limit":1}"#)
                .unwrap();
        assert_eq!((r.keys, r.after, r.limit), (None, None, 1));
        assert!(
            serde_json::from_str::<RecordsRead>(
                r#"{"family":20,"namespace_id":"00","limit":1,"key":"00"}"#
            )
            .is_err()
        );
        let a = RecordsReadAnswer {
            rows: vec![RecordRow {
                key: "01".into(),
                value: "02".into(),
                revision: 3,
                absent: false,
            }],
            next: None,
            read_time: None,
        };
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            r#"{"rows":[{"key":"01","value":"02","revision":3}]}"#
        );
    }

    #[test]
    fn p1b3b2_an_absent_row_and_the_tick_body_round_trip() {
        let r: RecordRow =
            serde_json::from_str(r#"{"key":"01","value":"","revision":0,"absent":true}"#).unwrap();
        assert!(r.absent && r.revision == 0 && r.value.is_empty());
        let b = TickBody {
            lent_ids: vec![LentIds {
                kind: 0x009B,
                ids: vec!["00".repeat(15) + "01"],
            }],
        };
        let s = serde_json::to_string(&b).unwrap();
        assert_eq!(serde_json::from_str::<TickBody>(&s).unwrap(), b);
        assert!(serde_json::from_str::<TickBody>(r#"{"lent_ids":[],"x":1}"#).is_err());
        assert_eq!(
            serde_json::from_str::<TickBody>("{}").unwrap(),
            TickBody::default()
        );
    }

    /// (S4.20 P2-2) An answer from before `read_time` (no member) still decodes, as absent; an absent one is not
    /// written; a present one round-trips; an unknown member of it is refused.
    #[test]
    fn s420_p2_2_read_time_is_optional_and_closed() {
        let old: ConsumerReadAnswer =
            serde_json::from_str(r#"{"partitions":[],"next_partition":4}"#).unwrap();
        assert_eq!((old.read_time, old.next_partition), (None, Some(4)));
        assert_eq!(
            serde_json::to_string(&ConsumerReadAnswer {
                partitions: Vec::new(),
                next_partition: None,
                read_time: None,
            })
            .unwrap(),
            r#"{"partitions":[]}"#
        );
        let a = ConsumerReadAnswer {
            partitions: Vec::new(),
            next_partition: None,
            read_time: Some(ConsumerReadTime {
                qualified_now: "00".repeat(48),
                quality: 1,
                development: false,
            }),
        };
        let s = serde_json::to_string(&a).unwrap();
        assert_eq!(serde_json::from_str::<ConsumerReadAnswer>(&s).unwrap(), a);
        assert!(
            serde_json::from_str::<ConsumerReadTime>(
                r#"{"qualified_now":"00","quality":1,"development":false,"lower_ms":1}"#
            )
            .is_err()
        );
    }
}
