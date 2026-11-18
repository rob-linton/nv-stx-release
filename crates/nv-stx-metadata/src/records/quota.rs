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

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the QuotaReservation body (pilot allocation in SEAM-21's `0x15xx` range).
pub const QUOTA_RESERVATION_SCHEMA_ID: u16 = 0x1502;
/// `schema_version` of the QuotaReservation body.
pub const QUOTA_RESERVATION_SCHEMA_VERSION: u16 = 1;
/// `schema_id` of the UsageCounterShard body (pilot allocation in SEAM-21's `0x15xx` range).
pub const USAGE_COUNTER_SHARD_SCHEMA_ID: u16 = 0x1503;
/// `schema_version` of the UsageCounterShard body.
pub const USAGE_COUNTER_SHARD_SCHEMA_VERSION: u16 = 1;
/// SEAM-21 §3.3 `scope_kind` Bucket: `scope_id` is the bucket ID (the one code table, [`super::scope_kind`]).
pub const SCOPE_KIND_BUCKET: u32 = super::scope_kind::SCOPE_KIND_BUCKET as u32;
/// SEAM-21 §3.7.3 `ReservationKind::PutObject`.
pub const RESERVATION_KIND_PUT_OBJECT: u32 = 1;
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
    /// Committed usage; SEAM-21 §3.7.2 types it `i64` (a free may land on another shard when `S > 1`); with `S = 1`
    /// it is the bucket's total and slice 2 never writes it below zero, so a negative one is refused.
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
}

/// A scope kind other than System (0x01) and the invalid 0x00, each with a non-zero 16-byte ID.
fn scope(kind: u32, scope_id: &[u8]) -> Result<(), MdCodecError> {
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
            scope(e.scope_kind, &e.scope_id)?;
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
        scope(self.scope_kind, &self.scope_id)?;
        dimension_and_shard(self.dimension, self.shard)?;
        if self.committed < 0 {
            return Err(bad("shard committed is negative"));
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
        }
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
        let ss: [(&str, S); 4] = [
            ("negative committed", |s| s.committed = -1),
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
