//! SEAM-03 §3.6 / SEAM-21 §3.7.2 (S4.19 metering-on follow-up, XO GO and SEAM-21 owner nv-stx8's conditions C1-C5 of
//! 19 November 2026): the UsageDelta `0x64` body, `schema_id` 0x1507 v1 (a pilot allocation in SEAM-21's `0x15xx`
//! range; the SEAM-03 §3.6.11 row is owed in the daily docs PR), the hand-written prost mirror of
//! `schemas/records/adm/usage-delta.v1.proto`.
//!
//! While storage's metering switch is on, the growth of an UNLIMITED bucket (a PUT publication or a multipart Complete
//! with a positive net change) is one insert-if-absent UsageDelta row keyed `(scope_kind, scope_id, dimension,
//! commit_id)` by the commit's own `CommitId`, instead of a read-modify-write of one of the bucket's UsageCounterShard
//! `0x61` keys: two commits never write one key, so metered PUTs of one bucket never meet on a lock. A bucket's usage
//! is the sum of its shards and its deltas, read in one transaction; storage's reclaimer folds the deltas into shard 0
//! (one transaction per bucket: shard 0 += Σ, every folded row deleted), so a reader sees either the rows or the folded
//! shard, never both.
//!
//! (M32, SEAM-21 owner ruling, nv-stx8, 21 Nov 2026 (M32, signed UsageDelta)) A metered DECREMENT of an exactly counted
//! unlimited bucket (a DELETE, an unversioned overwrite by a smaller object) whose snapshot sum covers it is a row too,
//! keyed by its own commit, with a negative `delta`: so `delta != 0`, of either sign. Negative rows go through the same
//! reads, seal and fold as positive ones; a sum of them is signed.
//!
//! The body is plain integers and bytes: nv-stx-metadata does not depend on nv-stx-admission (SEAM-03 OD-MD-25).
//! Every refusal is `MD_VALUE_MALFORMED`. The tenant and namespace are the value header's (INV-MD-05).

use super::publication::{Body, bad, id};
use super::quota::check_scope;
use crate::error::MdCodecError;

/// `schema_id` of the UsageDelta body (pilot allocation in SEAM-21's `0x15xx` range).
pub const USAGE_DELTA_SCHEMA_ID: u16 = 0x1507;
/// `schema_version` of the UsageDelta body.
pub const USAGE_DELTA_SCHEMA_VERSION: u16 = 1;

/// UsageDelta body, family `0x64`, keyed `(scope_kind, scope_id, dimension, commit_id)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct UsageDelta {
    /// As the key's: SEAM-21 §3.3 `scope_kind`, 0x02..=0x06 (this release writes 0x04 Bucket).
    #[prost(uint32, tag = "1")]
    pub scope_kind: u32,
    /// As the key's, 16 B non-zero.
    #[prost(bytes = "vec", tag = "2")]
    pub scope_id: Vec<u8>,
    /// As the key's: SEAM-21 §3.4 `DimensionCode`, 1..=0xFFFF.
    #[prost(uint32, tag = "3")]
    pub dimension: u32,
    /// As the key's: the `CommitId` of the commit that changed the scope, 16 B non-zero.
    #[prost(bytes = "vec", tag = "4")]
    pub commit_id: Vec<u8>,
    /// The change that commit made, != 0: a growth (> 0) or (M32) a metered decrement (< 0). A writer never stores
    /// `i64::MIN` (a decrement above `i64::MAX` takes the shard path).
    #[prost(int64, tag = "5")]
    pub delta: i64,
}

impl Body for UsageDelta {
    const SCHEMA_ID: u16 = USAGE_DELTA_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        check_scope(self.scope_kind, &self.scope_id)?;
        if self.dimension == 0 || self.dimension > u32::from(u16::MAX) {
            return Err(bad("delta dimension is not in 1..=0xFFFF"));
        }
        id(
            &self.commit_id,
            "delta commit_id is not a 16-byte non-zero id",
        )?;
        // SEAM-21 INV-ADM-03: SEAM-21 owner ruling, nv-stx8, 21 Nov 2026 (M32, signed UsageDelta): a row is a growth
        // or a metered decrement; only a zero change is malformed (it would be a row that counts nothing)
        if self.delta == 0 {
            return Err(bad("usage delta is zero"));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    fn delta() -> UsageDelta {
        UsageDelta {
            scope_kind: 0x04,
            scope_id: vec![0x53; 16],
            dimension: 0x0004,
            commit_id: vec![0x61; 16],
            delta: 4096,
        }
    }

    /// PRESERVE: the body round trips, and its bytes are the proto3 wire of `usage-delta.v1.proto` hand-encoded
    /// (the oracle is the field list, not this struct).
    #[test]
    fn the_body_round_trips_with_the_protos_bytes() {
        let d = delta();
        let mut want = vec![0x08, 0x04, 0x12, 0x10];
        want.extend_from_slice(&[0x53; 16]);
        want.extend_from_slice(&[0x18, 0x04, 0x22, 0x10]);
        want.extend_from_slice(&[0x61; 16]);
        // delta 4096: varint 80 20
        want.extend_from_slice(&[0x28, 0x80, 0x20]);
        assert_eq!(encode_body(&d).unwrap(), want);
        assert_eq!(decode_body::<UsageDelta>(&want).unwrap(), d);
    }

    /// DENY: every broken rule is refused by the writer and the reader alike; a zero delta above all.
    #[test]
    fn every_broken_rule_is_refused() {
        type D = fn(&mut UsageDelta);
        let ds: [(&str, D); 6] = [
            ("delta 0", |d| d.delta = 0),
            ("System scope", |d| d.scope_kind = 0x01),
            ("zero scope id", |d| d.scope_id = vec![0; 16]),
            ("dimension 0", |d| d.dimension = 0),
            ("dimension above u16", |d| d.dimension = 0x1_0000),
            ("short commit id", |d| d.commit_id = vec![1; 15]),
        ];
        for (what, f) in ds {
            let mut d = delta();
            f(&mut d);
            assert!(d.check().is_err(), "{what}");
            assert!(encode_body(&d).is_err(), "{what}");
        }
        assert!(delta().check().is_ok());
    }

    /// (M32, SEAM-21 owner ruling, nv-stx8, 21 Nov 2026) DENY: delta 0 is `MD_VALUE_MALFORMED` on decode as on encode.
    /// ALLOW: a negative delta (a metered decrement) round trips, its bytes the proto3 wire of `int64 delta = 5` for
    /// -4096 hand-encoded (two's complement, a ten-byte varint: the oracle is the wire rule, not this struct).
    #[test]
    fn delta_zero_is_malformed_and_a_negative_delta_decodes() {
        let mut zero = delta();
        zero.delta = 0;
        let mut wire = vec![0x08, 0x04, 0x12, 0x10];
        wire.extend_from_slice(&[0x53; 16]);
        wire.extend_from_slice(&[0x18, 0x04, 0x22, 0x10]);
        wire.extend_from_slice(&[0x61; 16]);
        // proto3 omits a zero int64: the body with no field 5 decodes to delta 0, which is refused
        let e = decode_body::<UsageDelta>(&wire).unwrap_err();
        assert_eq!(
            nv_stx_errors::NvStxError::from(e).code(),
            nv_stx_errors::md::MD_VALUE_MALFORMED
        );
        assert!(encode_body(&zero).is_err());
        let mut neg = delta();
        neg.delta = -4096;
        // -4096 as int64: 0xFFFF_FFFF_FFFF_F000, varint 80 E0 FF FF FF FF FF FF FF 01
        wire.extend_from_slice(&[
            0x28, 0x80, 0xE0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01,
        ]);
        assert_eq!(encode_body(&neg).unwrap(), wire);
        assert_eq!(decode_body::<UsageDelta>(&wire).unwrap(), neg);
        let mut min_plus = delta();
        min_plus.delta = -i64::MAX;
        assert!(
            min_plus.check().is_ok(),
            "the most negative row a writer stores"
        );
    }
}
