//! SEAM-03 §3.6 / SEAM-21 §3.7.2-§3.7.4 (SEAM-21 slice 2, `logical_total_bytes` per bucket): the QuotaReservation
//! `0x60` and UsageCounterShard `0x61` bodies, `schema_id` 0x1502 and 0x1503 (pilot allocations in SEAM-21's `0x15xx`
//! range; the SEAM-03 §3.6.11 rows are owed), the hand-written prost mirrors of
//! `schemas/records/adm/quota-reservation.v1.proto` and `schemas/records/adm/usage-counter-shard.v1.proto`.
//!
//! Slice 2 writes the bucket scope only (`scope_kind` `0x04`, SEAM-21 §3.3), one shard per limited bucket (`S = 1`,
//! owner ruling R2) of dimension `logical_total_bytes` (`0x0004`). The bodies are plain integers and bytes:
//! nv-stx-metadata does not depend on nv-stx-admission (SEAM-03 OD-MD-25), whose `escrow` module does the arithmetic.
//! Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`]; every refusal
//! is `MD_VALUE_MALFORMED`. The tenant and namespace are the value header's (INV-MD-05).
//!
//! (S4.19 PR-A, XO rulings of 18 November 2026) While storage's metering switch is on, an unlimited bucket is counted
//! too, on [`METERED_SHARDS`] shards, so the UsageCounterShard body is v2: a signed `committed` per shard with a
//! non-negative sum ([`sum_shards`]), shard 0's `coverage` and a shard's `sealed` flag (the fold that makes a bucket
//! limited). v1 bodies are still read ([`decode_usage_counter_shard`]).

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the QuotaReservation body (pilot allocation in SEAM-21's `0x15xx` range).
pub const QUOTA_RESERVATION_SCHEMA_ID: u16 = 0x1502;
/// `schema_version` of the QuotaReservation body.
pub const QUOTA_RESERVATION_SCHEMA_VERSION: u16 = 1;
/// `schema_id` of the UsageCounterShard body (pilot allocation in SEAM-21's `0x15xx` range).
pub const USAGE_COUNTER_SHARD_SCHEMA_ID: u16 = 0x1503;
/// `schema_version` of the UsageCounterShard body. (S4.19 PR-A) v2: `committed` is signed per shard (only a scope's
/// sum must be at or above zero, [`sum_shards`]) and shard 0 carries `coverage` (field 11); a shard may be `sealed`
/// (field 12). The decoder still reads v1 ([`USAGE_COUNTER_SHARD_SCHEMA_V1`]): its rules (no negative `committed`, no
/// field 11 or 12) and `coverage` 0. A v1 binary refuses a v2 value, so a node is never rolled back past its first v2
/// write; a body that needs no v2 field is still written as v1 ([`UsageCounterShard::write_schema_version`]).
pub const USAGE_COUNTER_SHARD_SCHEMA_VERSION: u16 = 2;
/// The first `schema_version` of the UsageCounterShard body, still read (S4.19 PR-A).
pub const USAGE_COUNTER_SHARD_SCHEMA_V1: u16 = 1;
/// (S4.19 PR-A) `coverage` 0: nothing proves the scope's counters covered every byte (a bucket created while metering
/// was off, or a record written before v2).
pub const COVERAGE_UNKNOWN: u32 = 0;
/// (S4.19 PR-A) `coverage` 1: the bucket's counters have counted every byte since it was created (written on shard 0
/// by the creating transaction while metering is on).
pub const COVERAGE_SINCE_CREATE: u32 = 1;
/// (S4.19 PR-A; SEAM-21 OD-ADM-07) the shard count of a metered unlimited bucket's counter: a metered commit counts on
/// shard `u16::from_be_bytes(commit_id[0..2]) % 8` (SEAM-21 §3.7.2's shard choice), so concurrent PUTs of one bucket
/// do not meet on one key. A limited bucket keeps `S = 1` (shard 0).
pub const METERED_SHARDS: u16 = 8;
/// SEAM-21 §3.3 `scope_kind` Bucket: `scope_id` is the bucket ID (the one code table, [`super::scope_kind`]).
pub const SCOPE_KIND_BUCKET: u32 = super::scope_kind::SCOPE_KIND_BUCKET as u32;
/// SEAM-21 §3.7.3 `ReservationKind::PutObject`.
pub const RESERVATION_KIND_PUT_OBJECT: u32 = 1;
/// SEAM-21 §3.7.3 `ReservationKind::Restore` (S4.18 T4-3e, V7): a restore's staging reservation, namespace scope
/// (`0x03`), dimension `logical_total_bytes` (`0x0004`), shard 0, anchored on its `RestoreId`. It carries no expiry
/// (`expires_tso_ms` 0): storage's expiry sweep reads bucket-scope keys only, and a restore's reservation is released by
/// the restore's own terminal transaction (or its resume backstop).
pub const RESERVATION_KIND_RESTORE: u32 = 12;
/// SEAM-21 §3.3 `scope_kind` Namespace: `scope_id` is the namespace ID (the one code table, [`super::scope_kind`]).
pub const SCOPE_KIND_NAMESPACE: u32 = super::scope_kind::SCOPE_KIND_NAMESPACE as u32;
/// SEAM-21 §3.7.3 `state` `Reserved`: committed and released reservations are deleted, so it is the only state.
pub const RESERVATION_STATE_RESERVED: u32 = 1;
/// SEAM-21 §3.7.3: at most 16 entries.
pub const MAX_RESERVATION_ENTRIES: usize = 16;
/// SEAM-21 OD-ADM-07: at most 64 shards per `(scope, dimension)`, so shard indices are 0..64.
pub const MAX_SHARDS: u32 = 64;

/// One debited shard (SEAM-21 §3.7.3 `entries[]`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ReservationEntry {
    /// SEAM-21 §3.3 `scope_kind`, 0x02..=0x06 (slice 2 writes 0x04 Bucket).
    #[prost(uint32, tag = "1")]
    pub scope_kind: u32,
    /// The scope's ID, 16 B non-zero.
    #[prost(bytes = "vec", tag = "2")]
    pub scope_id: Vec<u8>,
    /// SEAM-21 §3.4 `DimensionCode`, 1..=0xFFFF.
    #[prost(uint32, tag = "3")]
    pub dimension: u32,
    /// The shard index, below [`MAX_SHARDS`].
    #[prost(uint32, tag = "4")]
    pub shard: u32,
    /// The amount reserved on that shard, > 0 (a net change at or below zero writes no reservation, OD-ADM-06).
    #[prost(uint64, tag = "5")]
    pub amount: u64,
}

/// QuotaReservation body, family `0x60`, keyed `(scope_kind, scope_id, reservation_id)` under its first entry's
/// scope (the narrowest: the bucket for an object operation).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct QuotaReservation {
    /// SEAM-02 `ReservationId` (0x00B0), 16 B; equal to the key's.
    #[prost(bytes = "vec", tag = "1")]
    pub reservation_id: Vec<u8>,
    /// SEAM-21 `ReservationKind`, 1..=14 (slice 2 writes 1 PutObject).
    #[prost(uint32, tag = "2")]
    pub kind: u32,
    /// The typed anchor: the PUT's `CommitId`, 16 B (idempotency and the release's fence evidence, SEAM-05 G13).
    #[prost(bytes = "vec", tag = "3")]
    pub anchor: Vec<u8>,
    /// 1..=16 entries; the first names the key's scope.
    #[prost(message, repeated, tag = "4")]
    pub entries: Vec<ReservationEntry>,
    /// [`RESERVATION_STATE_RESERVED`].
    #[prost(uint32, tag = "5")]
    pub state: u32,
    /// TSO milliseconds of the reserving transaction (S3.4, F7); 0 in a record written before reservations expired.
    #[prost(uint64, tag = "6")]
    pub created_tso_ms: u64,
    /// TSO milliseconds after which storage's sweep releases the reservation (S3.4, F7): no earlier than the PUT's
    /// deadline, past which its publication cannot begin. 0 (a record written before expiries) is swept as expired.
    #[prost(uint64, tag = "7")]
    pub expires_tso_ms: u64,
}

/// UsageCounterShard body, family `0x61`, keyed `(scope_kind, scope_id, dimension, shard)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct UsageCounterShard {
    /// As the key's.
    #[prost(uint32, tag = "1")]
    pub scope_kind: u32,
    /// As the key's, 16 B non-zero.
    #[prost(bytes = "vec", tag = "2")]
    pub scope_id: Vec<u8>,
    /// As the key's.
    #[prost(uint32, tag = "3")]
    pub dimension: u32,
    /// As the key's.
    #[prost(uint32, tag = "4")]
    pub shard: u32,
    /// The escrow slice; unused with `S = 1` (owner ruling R2: the ceiling is read from the limits document), 0.
    #[prost(uint64, tag = "5")]
    pub allowance: u64,
    /// Committed usage; SEAM-21 §3.7.2 types it `i64`: (v2) a free may land on another shard than the bytes it frees,
    /// so one shard may hold a negative value, while the sum over every shard of the scope never may ([`sum_shards`]).
    /// A v1 body is never negative.
    #[prost(int64, tag = "6")]
    pub committed: i64,
    /// Open reservations.
    #[prost(uint64, tag = "7")]
    pub reserved: u64,
    /// SEAM-21 §3.7.2 `fence`; 0 (no lease, reclaim or rebalance in slice 2).
    #[prost(uint64, tag = "8")]
    pub fence: u64,
    /// SEAM-21 §3.7.2 `constraint_generation`; 0 (no allowance sized from a generation in slice 2).
    #[prost(uint64, tag = "9")]
    pub constraint_generation: u64,
    /// SEAM-21 §3.7.2 `updated_tso_ms`; 0 until trusted time reaches this path.
    #[prost(uint64, tag = "10")]
    pub updated_tso_ms: u64,
    /// (v2, S4.19 PR-A) [`COVERAGE_UNKNOWN`] or [`COVERAGE_SINCE_CREATE`]; set on shard 0 only (0 on every other).
    #[prost(uint32, tag = "11")]
    pub coverage: u32,
    /// (v2, S4.19 PR-A) The bucket is limited and this shard (never shard 0) was folded into shard 0: it holds nothing
    /// (`committed` and `reserved` 0) and no writer counts on it while it is sealed.
    #[prost(bool, tag = "12")]
    pub sealed: bool,
}

/// (S4.19 PR-A) The sum of one scope's shards: `committed` (never below zero) and `reserved`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShardSum {
    /// Σ `committed`.
    pub committed: u64,
    /// Σ `reserved`.
    pub reserved: u64,
}

/// (S4.19 PR-A) Sums the shards of one `(scope, dimension)`.
///
/// # Errors
/// `MD_VALUE_MALFORMED` when Σ `committed` is below zero (corruption: refused, never clamped) or a sum overflows.
pub fn sum_shards<'a>(
    shards: impl IntoIterator<Item = &'a UsageCounterShard>,
) -> Result<ShardSum, MdCodecError> {
    sum_usage(shards, 0)
}

/// (S4.19 metering-on follow-up) Sums the shards of one `(scope, dimension)` and `deltas`, the scope's unfolded
/// UsageDelta `0x64` total read in the same transaction: the scope's usage. One shard, or the shards alone, may be
/// below zero (a decrement lands on a shard, growth on a delta); the total may not. (M32, SEAM-21 owner ruling,
/// nv-stx8, 21 Nov 2026 (M32, signed UsageDelta)) `deltas` is signed: a metered decrement may be a negative row. A
/// caller that must report a complete total below zero as uncounted (`/usage`) checks the sign before calling.
///
/// # Errors
/// As [`sum_shards`], for the total.
pub fn sum_usage<'a>(
    shards: impl IntoIterator<Item = &'a UsageCounterShard>,
    deltas: i128,
) -> Result<ShardSum, MdCodecError> {
    let mut committed: i128 = deltas;
    let mut reserved: u64 = 0;
    for s in shards {
        committed = committed
            .checked_add(i128::from(s.committed))
            .ok_or_else(|| bad("shard committed sum overflows"))?;
        reserved = reserved
            .checked_add(s.reserved)
            .ok_or_else(|| bad("shard reserved sum overflows"))?;
    }
    // SEAM-21 INV-ADM-03: a scope's committed usage is never below zero; a negative sum is corruption
    if committed < 0 {
        return Err(bad("shard committed sum is negative"));
    }
    Ok(ShardSum {
        committed: u64::try_from(committed).map_err(|_| bad("shard committed sum overflows"))?,
        reserved,
    })
}

impl UsageCounterShard {
    /// (S4.19 PR-A, MED-3) The `schema_version` this body is written at: v1 ([`USAGE_COUNTER_SHARD_SCHEMA_V1`]) when it
    /// needs no v2 field (`coverage` 0, not `sealed`, `committed` at or above zero), so its body bytes (fields 11 and 12
    /// at their defaults are not encoded) and header are exactly what a v1 writer stores and a v1 reader still reads
    /// during a rolling upgrade, e.g. every limited bucket's shard with metering off; v2 otherwise.
    #[must_use]
    pub fn write_schema_version(&self) -> u16 {
        if self.coverage == COVERAGE_UNKNOWN && !self.sealed && self.committed >= 0 {
            USAGE_COUNTER_SHARD_SCHEMA_V1
        } else {
            USAGE_COUNTER_SHARD_SCHEMA_VERSION
        }
    }
}

/// (S4.19 PR-A) Decodes a UsageCounterShard body stored at `schema_version` 1 or 2 (any other is the caller's
/// refusal). v1 keeps its own rules: no negative `committed`, and no field 11 or 12 (its `coverage` reads 0).
///
/// # Errors
/// `MD_VALUE_MALFORMED` as [`super::publication::decode_body`], or a v1 body that breaks a v1 rule.
pub fn decode_usage_counter_shard(
    body: &[u8],
    schema_version: u16,
) -> Result<UsageCounterShard, MdCodecError> {
    let s: UsageCounterShard = super::publication::decode_body(body)?;
    if schema_version == USAGE_COUNTER_SHARD_SCHEMA_V1
        && (s.committed < 0 || s.coverage != COVERAGE_UNKNOWN || s.sealed)
    {
        return Err(bad("v1 shard carries a negative committed or a v2 field"));
    }
    Ok(s)
}

/// A scope kind other than System (0x01) and the invalid 0x00, each with a non-zero 16-byte ID (also the UsageDelta
/// `0x64` body's rule).
pub(super) fn check_scope(kind: u32, scope_id: &[u8]) -> Result<(), MdCodecError> {
    if !(0x02..=0x06).contains(&kind) {
        return Err(bad("quota scope_kind is not 0x02..=0x06"));
    }
    id(scope_id, "quota scope_id is not a 16-byte non-zero id")
}

fn dimension_and_shard(dimension: u32, shard: u32) -> Result<(), MdCodecError> {
    if dimension == 0 || dimension > u32::from(u16::MAX) {
        return Err(bad("quota dimension is not in 1..=0xFFFF"));
    }
    if shard >= MAX_SHARDS {
        return Err(bad("quota shard is not below 64"));
    }
    Ok(())
}

impl Body for QuotaReservation {
    const SCHEMA_ID: u16 = QUOTA_RESERVATION_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.reservation_id,
            "reservation_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.anchor,
            "reservation anchor is not a 16-byte non-zero id",
        )?;
        if !(1..=14).contains(&self.kind) {
            return Err(bad("reservation kind is not 1..=14"));
        }
        if self.state != RESERVATION_STATE_RESERVED {
            return Err(bad("reservation state is not Reserved"));
        }
        if self.entries.is_empty() || self.entries.len() > MAX_RESERVATION_ENTRIES {
            return Err(bad("reservation has not 1..=16 entries"));
        }
        for e in &self.entries {
            check_scope(e.scope_kind, &e.scope_id)?;
            dimension_and_shard(e.dimension, e.shard)?;
            if e.amount == 0 {
                return Err(bad("reservation entry amount is 0"));
            }
        }
        Ok(())
    }
}

impl Body for UsageCounterShard {
    const SCHEMA_ID: u16 = USAGE_COUNTER_SHARD_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        check_scope(self.scope_kind, &self.scope_id)?;
        dimension_and_shard(self.dimension, self.shard)?;
        // (S4.19 PR-A) a single shard may be negative; the scope's sum may not ([`sum_shards`])
        if self.coverage > COVERAGE_SINCE_CREATE {
            return Err(bad("shard coverage is not 0 or 1"));
        }
        if self.shard != 0 && self.coverage != COVERAGE_UNKNOWN {
            return Err(bad("coverage set on a shard other than 0"));
        }
        if self.sealed && (self.shard == 0 || self.committed != 0 || self.reserved != 0) {
            return Err(bad("a sealed shard is shard 0 or holds usage"));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    fn reservation() -> QuotaReservation {
        QuotaReservation {
            reservation_id: vec![0x51; 16],
            kind: RESERVATION_KIND_PUT_OBJECT,
            anchor: vec![0x52; 16],
            entries: vec![ReservationEntry {
                scope_kind: SCOPE_KIND_BUCKET,
                scope_id: vec![0x53; 16],
                dimension: 0x0004,
                shard: 0,
                amount: 1024,
            }],
            state: RESERVATION_STATE_RESERVED,
            created_tso_ms: 0,
            expires_tso_ms: 0,
        }
    }

    fn shard() -> UsageCounterShard {
        UsageCounterShard {
            scope_kind: SCOPE_KIND_BUCKET,
            scope_id: vec![0x53; 16],
            dimension: 0x0004,
            shard: 0,
            allowance: 0,
            committed: 4096,
            reserved: 1024,
            fence: 0,
            constraint_generation: 0,
            updated_tso_ms: 0,
            coverage: COVERAGE_SINCE_CREATE,
            sealed: false,
        }
    }

    /// (S4.19 PR-A) A v1 body (no field 11 or 12) decodes as coverage unknown; a v1 body carrying a negative committed
    /// or a v2 field is refused, and v2 takes both.
    #[test]
    fn a_v1_body_decodes_as_coverage_unknown() {
        let mut v1 = shard();
        v1.coverage = COVERAGE_UNKNOWN;
        let bytes = encode_body(&v1).unwrap();
        let got = decode_usage_counter_shard(&bytes, USAGE_COUNTER_SHARD_SCHEMA_V1).unwrap();
        assert_eq!(got.coverage, COVERAGE_UNKNOWN);
        assert_eq!(got, v1);
        let v2 = encode_body(&shard()).unwrap();
        assert!(decode_usage_counter_shard(&v2, USAGE_COUNTER_SHARD_SCHEMA_V1).is_err());
        assert_eq!(
            decode_usage_counter_shard(&v2, USAGE_COUNTER_SHARD_SCHEMA_VERSION).unwrap(),
            shard()
        );
        let mut neg = shard();
        neg.coverage = COVERAGE_UNKNOWN;
        neg.committed = -5;
        let bytes = encode_body(&neg).unwrap();
        assert!(decode_usage_counter_shard(&bytes, USAGE_COUNTER_SHARD_SCHEMA_V1).is_err());
        assert_eq!(
            decode_usage_counter_shard(&bytes, USAGE_COUNTER_SHARD_SCHEMA_VERSION)
                .unwrap()
                .committed,
            -5
        );
    }

    /// (S4.19 PR-A) DENY + ALLOW: one shard may be negative, the scope's sum may not (refused, never clamped).
    #[test]
    fn a_negative_sum_is_refused_and_a_negative_shard_is_not() {
        let mut a = shard();
        a.committed = 100;
        a.reserved = 7;
        let mut b = shard();
        b.shard = 3;
        b.coverage = COVERAGE_UNKNOWN;
        b.committed = -40;
        b.reserved = 0;
        assert!(b.check().is_ok());
        assert_eq!(
            sum_shards([&a, &b]).unwrap(),
            ShardSum {
                committed: 60,
                reserved: 7
            }
        );
        b.committed = -101;
        assert!(sum_shards([&a, &b]).is_err());
        assert_eq!(sum_shards([]).unwrap(), ShardSum::default());
    }

    /// (S4.19 metering-on follow-up) ALLOW: shards below zero beside deltas that cover them sum to the usage; DENY: a
    /// total below zero is refused, never clamped.
    #[test]
    fn the_usage_is_the_shards_and_the_deltas_and_never_below_zero() {
        let mut s = shard();
        s.committed = -40;
        s.reserved = 3;
        assert_eq!(
            sum_usage([&s], 60).unwrap(),
            ShardSum {
                committed: 20,
                reserved: 3
            }
        );
        assert!(sum_usage([&s], 39).is_err());
        assert_eq!(sum_usage([&s], 40).unwrap().committed, 0);
        assert_eq!(sum_usage([], 7).unwrap().committed, 7);
    }

    /// (M32, SEAM-21 owner ruling, nv-stx8, 21 Nov 2026) The deltas sum signed: a negative delta total (metered
    /// decrements) beside shards that cover it is the usage (ALLOW); a total below zero is still refused here (DENY).
    #[test]
    fn negative_deltas_sum_signed_against_the_shards() {
        let mut s = shard();
        s.committed = 100;
        assert_eq!(sum_usage([&s], -60).unwrap().committed, 40);
        assert_eq!(sum_usage([&s], -100).unwrap().committed, 0);
        assert!(sum_usage([&s], -101).is_err());
        assert!(sum_usage([], -1).is_err());
    }

    /// (S4.19 PR-A, MED-3) PRESERVE: a body that needs no v2 field is written as v1, and its body bytes are the v1
    /// writer's (the oracle is the proto3 wire hand-encoded from `usage-counter-shard.v1.proto` fields 1..10, not this
    /// struct), so a not-yet-upgraded node still reads it. v2 only for coverage, a seal or a negative shard.
    #[test]
    fn a_shard_with_no_v2_field_is_written_as_v1_with_v1_bytes() {
        let mut s = shard();
        s.coverage = COVERAGE_UNKNOWN;
        assert_eq!(s.write_schema_version(), USAGE_COUNTER_SHARD_SCHEMA_V1);
        let mut v1 = vec![0x08, 0x04, 0x12, 0x10];
        v1.extend_from_slice(&[0x53; 16]);
        // dimension 4; committed 4096 (varint 80 20); reserved 1024 (varint 80 08); zero fields are not encoded
        v1.extend_from_slice(&[0x18, 0x04, 0x30, 0x80, 0x20, 0x38, 0x80, 0x08]);
        assert_eq!(encode_body(&s).unwrap(), v1);
        assert_eq!(
            decode_usage_counter_shard(&v1, USAGE_COUNTER_SHARD_SCHEMA_V1).unwrap(),
            s
        );
        // zero committed and reserved (a limited bucket after its last DELETE): still v1
        s.committed = 0;
        s.reserved = 0;
        assert_eq!(s.write_schema_version(), USAGE_COUNTER_SHARD_SCHEMA_V1);
        // each v2 field alone makes it v2
        assert_eq!(
            shard().write_schema_version(),
            USAGE_COUNTER_SHARD_SCHEMA_VERSION
        );
        let mut neg = s.clone();
        neg.committed = -1;
        assert_eq!(
            neg.write_schema_version(),
            USAGE_COUNTER_SHARD_SCHEMA_VERSION
        );
        let mut sealed = s;
        sealed.shard = 1;
        sealed.sealed = true;
        assert_eq!(
            sealed.write_schema_version(),
            USAGE_COUNTER_SHARD_SCHEMA_VERSION
        );
    }

    /// PRESERVE: both bodies round trip.
    #[test]
    fn the_bodies_round_trip() {
        let r = reservation();
        assert_eq!(
            decode_body::<QuotaReservation>(&encode_body(&r).unwrap()).unwrap(),
            r
        );
        let s = shard();
        assert_eq!(
            decode_body::<UsageCounterShard>(&encode_body(&s).unwrap()).unwrap(),
            s
        );
    }

    /// DENY: every broken rule is refused by the writer and the reader alike.
    #[test]
    fn every_broken_rule_is_refused() {
        type R = fn(&mut QuotaReservation);
        let rs: [(&str, R); 9] = [
            ("zero id", |r| r.reservation_id = vec![0; 16]),
            ("short anchor", |r| r.anchor = vec![1; 15]),
            ("kind 0", |r| r.kind = 0),
            ("state 2", |r| r.state = 2),
            ("no entry", |r| r.entries.clear()),
            ("System scope", |r| r.entries[0].scope_kind = 0x01),
            ("dimension 0", |r| r.entries[0].dimension = 0),
            ("shard 64", |r| r.entries[0].shard = 64),
            ("amount 0", |r| r.entries[0].amount = 0),
        ];
        for (what, f) in rs {
            let mut r = reservation();
            f(&mut r);
            assert!(r.check().is_err(), "{what}");
            assert!(encode_body(&r).is_err(), "{what}");
        }
        type S = fn(&mut UsageCounterShard);
        let ss: [(&str, S); 6] = [
            ("coverage 2", |s| s.coverage = 2),
            ("coverage off shard 0", |s| s.shard = 1),
            ("sealed shard 0", |s| s.sealed = true),
            ("zero scope", |s| s.scope_id = vec![0; 16]),
            ("kind 7", |s| s.scope_kind = 7),
            ("dimension above u16", |s| s.dimension = 0x1_0000),
        ];
        for (what, f) in ss {
            let mut s = shard();
            f(&mut s);
            assert!(s.check().is_err(), "{what}");
        }
    }
}
