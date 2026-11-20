//! S3.4 (SEAM-21 F7) the reclaimer's quota sweep over the audit sealer's in-memory metadata double (test-only, never
//! integration evidence): a noted namespace's expired reservation is released and a live one is kept, under the
//! maintenance scope the pass builds. The double's TSO reads 0 ms (`start_ts` 1), so an expiry of 0 (a reservation
//! written before expiries) has passed and any later one has not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_metadata::authority::{QuotaReservationKey, Record, RecordKey, UsageCounterShardKey};
use nv_stx_metadata::records::quota::{
    QuotaReservation, RESERVATION_KIND_PUT_OBJECT, RESERVATION_STATE_RESERVED, ReservationEntry,
    SCOPE_KIND_BUCKET, UsageCounterShard,
};
use nv_stx_types::id::{BucketId, ReservationId};

use super::*;
use crate::exec::audit_sealer::run_tests::{Mem, block_on, ctx, scope};

fn put_row<R: Record>(mem: &Mem, c: &RequestContext, k: &R::Key, v: &R) {
    let mut body = Vec::new();
    v.encode_body(&mut body).unwrap();
    mem.rows
        .lock()
        .unwrap()
        .insert(k.encode(&scope(c)).unwrap(), (1, body));
}

fn reservation(mem: &Mem, c: &RequestContext, bucket: BucketId, id: u8, amount: u64, expires: u64) {
    let reservation = ReservationId::from_bytes([id; 16]).unwrap();
    put_row(
        mem,
        c,
        &QuotaReservationKey {
            bucket,
            reservation,
        },
        &QuotaReservation {
            reservation_id: reservation.as_bytes().to_vec(),
            kind: RESERVATION_KIND_PUT_OBJECT,
            anchor: vec![id ^ 0x80; 16],
            entries: vec![ReservationEntry {
                scope_kind: SCOPE_KIND_BUCKET,
                scope_id: bucket.as_bytes().to_vec(),
                dimension: 4,
                shard: 0,
                amount,
            }],
            state: RESERVATION_STATE_RESERVED,
            created_tso_ms: 0,
            expires_tso_ms: expires,
        },
    );
}

fn shard_key(bucket: BucketId) -> UsageCounterShardKey {
    UsageCounterShardKey {
        bucket,
        dimension: 4,
        shard: 0,
    }
}

fn shard(mem: &Mem, c: &RequestContext, bucket: BucketId) -> (i64, u64) {
    let rows = mem.rows.lock().unwrap();
    let (_, body) = rows
        .get(&shard_key(bucket).encode(&scope(c)).unwrap())
        .unwrap();
    let s = UsageCounterShard::decode_body(body, UsageCounterShard::SCHEMA_VERSION).unwrap();
    (s.committed, s.reserved)
}

fn present(mem: &Mem, c: &RequestContext, bucket: BucketId, id: u8) -> bool {
    let k = QuotaReservationKey {
        bucket,
        reservation: ReservationId::from_bytes([id; 16]).unwrap(),
    };
    mem.rows
        .lock()
        .unwrap()
        .contains_key(&k.encode(&scope(c)).unwrap())
}

/// ALLOW: the abandoned reservation (expiry passed) is released: its 60 bytes leave `reserved`, its record is deleted,
/// under one standalone marker. PRESERVE: the live one (expiry ahead) and its 100 bytes stay; a second pass releases
/// nothing.
#[test]
fn the_pass_releases_an_expired_reservation_and_keeps_a_live_one() {
    let c = ctx();
    let bucket = c.bucket().unwrap().bucket;
    let mem = Mem::default();
    put_row(
        &mem,
        &c,
        &shard_key(bucket),
        &UsageCounterShard {
            scope_kind: SCOPE_KIND_BUCKET,
            scope_id: bucket.as_bytes().to_vec(),
            dimension: 4,
            shard: 0,
            allowance: 0,
            committed: 0,
            reserved: 160,
            fence: 0,
            constraint_generation: 0,
            updated_tso_ms: 0,
            coverage: 0,
            sealed: false,
        },
    );
    reservation(&mem, &c, bucket, 0x31, 60, 0);
    reservation(&mem, &c, bucket, 0x32, 100, u64::MAX);
    let r = Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY);
    assert_eq!(block_on(r.sweep_quota(&mem, &c)), 1);
    assert_eq!(shard(&mem, &c, bucket), (0, 100));
    assert!(!present(&mem, &c, bucket, 0x31));
    assert!(
        present(&mem, &c, bucket, 0x32),
        "a live reservation is kept"
    );
    assert_eq!(mem.markers.lock().unwrap().len(), 1);
    assert_eq!(block_on(r.sweep_quota(&mem, &c)), 0);
    assert_eq!(shard(&mem, &c, bucket), (0, 100));
}

/// S4.19 metering-on follow-up (C3), the pass's wiring: a noted namespace's two unfolded usage deltas (60 and 40 bytes,
/// a metered unlimited bucket's growth) fold into its shard 0 under the maintenance scope (5 + 100 = 105 committed),
/// both rows deleted, under one standalone marker (one bucket: one fold transaction). PRESERVE: a second pass folds
/// nothing and changes nothing.
#[test]
fn the_pass_folds_a_namespaces_usage_deltas_into_shard_zero_once() {
    use nv_stx_metadata::authority::UsageDeltaKey;
    use nv_stx_metadata::records::usage_delta::UsageDelta;
    use nv_stx_types::id::CommitId;
    let c = ctx();
    let bucket = c.bucket().unwrap().bucket;
    let mem = Mem::default();
    put_row(
        &mem,
        &c,
        &shard_key(bucket),
        &UsageCounterShard {
            scope_kind: SCOPE_KIND_BUCKET,
            scope_id: bucket.as_bytes().to_vec(),
            dimension: 4,
            shard: 0,
            committed: 5,
            ..UsageCounterShard::default()
        },
    );
    let delta_key = |id: u8| UsageDeltaKey {
        bucket,
        dimension: 4,
        commit: CommitId::from_bytes([id; 16]).unwrap(),
    };
    for (id, delta) in [(0x61u8, 60i64), (0x62, 40)] {
        put_row(
            &mem,
            &c,
            &delta_key(id),
            &UsageDelta {
                scope_kind: SCOPE_KIND_BUCKET,
                scope_id: bucket.as_bytes().to_vec(),
                dimension: 4,
                commit_id: vec![id; 16],
                delta,
            },
        );
    }
    let r = Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY);
    assert_eq!(block_on(r.fold_usage(&mem, &c)), 2);
    assert_eq!(shard(&mem, &c, bucket), (105, 0));
    let gone = |id: u8| {
        !mem.rows
            .lock()
            .unwrap()
            .contains_key(&delta_key(id).encode(&scope(&c)).unwrap())
    };
    assert!(gone(0x61) && gone(0x62), "every folded row deleted");
    assert_eq!(mem.markers.lock().unwrap().len(), 1);
    assert_eq!(block_on(r.fold_usage(&mem, &c)), 0);
    assert_eq!(shard(&mem, &c, bucket), (105, 0));
    assert_eq!(mem.markers.lock().unwrap().len(), 1);
}
