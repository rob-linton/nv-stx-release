//! SEAM-21 slice 2, the object-io half end to end over the TEST-ONLY in-memory `MetadataAuthority` of
//! `publication::tests` (CP-019's commit rules and its G10 guard restated; never integration evidence, INV-MD-46):
//! a `logical_total_bytes` ceiling set in the bucket's limits document bites at W1 and at E8.
//!
//! - over/under (DENY + ALLOW): a PUT under the ceiling reserves, publishes and is committed; one taking usage over it
//!   is `ADM_QUOTA_EXCEEDED` (403 QuotaExceeded) at W1 with nothing written;
//! - pending (R6): in-process bytes count against the ceiling; a one-sync candidate that fits is admitted locally;
//! - release (R5): a refused (G3 412) PUT releases (shard back, marker Abandoned); a second release is a no-op; a
//!   committed PUT's release changes nothing; a released reservation fences its publication (G10);
//! - replay counts once; Σ committed = Σ lengths for local and durable admissions;
//! - isolation (tenancy): one bucket at its limit never refuses another; an unlimited bucket writes no shard or
//!   reservation; a context of another bucket reserves nothing;
//! - DELETE frees; a smaller overwrite is admitted; an overwrite that turns into growth at commit is refused;
//!   a multipart Complete is charged in its one transaction (`multipart_tests`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::pipeline::engine::PutCondition;
use crate::pipeline::multipart::tests::seed_bucket_in;
use crate::pipeline::publication::tests::{
    Case, Mem, TestPacer, block_on, bucket_ctx, context, context_with, head_key, read,
};
use crate::pipeline::publication::{PublishOutcome, publish_paced};
use nv_stx_admission::LimitValue;
use nv_stx_metadata::authority::{Record, RecordKey};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::bucket_limits::{BucketLimitEntry, BucketLimitsDocument};
use nv_stx_metadata::records::policy_state::BucketState;
use nv_stx_types::context::BucketContext;
use nv_stx_types::name::ObjectKey;
use nv_stx_types::profile::TrustClass;

const RES: [u8; 16] = [0x51; 16];
/// The fresh CommitId of a W1 (or release) transaction: storage mints one per transaction; here it is derived from
/// the reservation id and a per-step tag, so two steps never share a standalone marker.
fn txn_commit(id: [u8; 16], tag: u8) -> CommitId {
    let mut b = id;
    b[0] = tag;
    CommitId::from_bytes(b).unwrap()
}

fn scope(ctx: &RequestContext) -> MetadataScope {
    MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap()
}

/// Stores `bucket`'s limits document with `logical_total_bytes` at `ceiling` (as PutBucketLimits writes it).
pub(crate) fn seed_limit(md: &Mem, ctx: &RequestContext, bucket: BucketId, ceiling: LimitValue) {
    let (k, body) = limit_row(ctx, bucket, ceiling);
    md.0.lock().unwrap().rows.insert(k, (body, 1));
}

/// `bucket`'s limits document row (key, body) with `logical_total_bytes` at `ceiling`.
fn limit_row(ctx: &RequestContext, bucket: BucketId, ceiling: LimitValue) -> (Vec<u8>, Vec<u8>) {
    let doc = BucketLimitsDocument {
        bucket: bucket.as_bytes().to_vec(),
        limits_generation: 1,
        entries: vec![BucketLimitEntry {
            dimension: 0x0004,
            ceiling: ceiling.to_bytes(),
            guaranteed: 0,
            burst: vec![1],
        }],
    };
    let mut body = Vec::new();
    doc.encode_body(&mut body).unwrap();
    let k = BucketLimitsKey { bucket }.encode(&scope(ctx)).unwrap();
    (k, body)
}

/// The bucket's shard (committed, reserved), if any.
pub(crate) fn shard(md: &Mem, ctx: &RequestContext, bucket: BucketId) -> Option<(i64, u64)> {
    read::<UsageCounterShard>(md, ctx, &shard_key(bucket))
        .map(|s| (s.record.committed, s.record.reserved))
}

fn reservation(md: &Mem, ctx: &RequestContext, bucket: BucketId, id: [u8; 16]) -> bool {
    read::<QuotaReservation>(
        md,
        ctx,
        &QuotaReservationKey::bucket(bucket, ReservationId::from_bytes(id).unwrap()),
    )
    .is_some()
}

/// The registry name of a stored key's family.
fn family(k: &[u8]) -> &'static str {
    validate_key(k).unwrap().1.name
}

/// Rows of the quota families (QuotaReservation 0x60, UsageCounterShard 0x61 and (S4.19 metering-on follow-up)
/// UsageDelta 0x64).
fn quota_rows(md: &Mem) -> usize {
    md.0.lock()
        .unwrap()
        .rows
        .keys()
        .filter(|k| {
            matches!(
                family(k),
                "QuotaReservation" | "UsageCounterShard" | "UsageDelta"
            )
        })
        .count()
}

fn key(name: &[u8]) -> ObjectKey {
    ObjectKey::from_wire_bytes(name).unwrap()
}

/// A case of `len` bytes at key `name`.
fn case_at(generation: u8, name: &[u8], len: u64) -> Case {
    let mut c = Case::new(generation, generation.wrapping_add(0x50), &[len]);
    c.put.key = key(name);
    c
}

fn w1(
    md: &Mem,
    ctx: &RequestContext,
    c: &Case,
    id: [u8; 16],
    pending: u64,
    local: bool,
) -> Result<Option<QuotaCommit>, NvStxError> {
    block_on(reserve(
        md,
        &ReserveRequest {
            ctx,
            put: &c.put,
            anchor: c.commit,
            reservation: ReservationId::from_bytes(id).unwrap(),
            commit_id: txn_commit(id, 0xC1),
            pending,
            local,
        },
    ))
}

fn publish(
    md: &Mem,
    ctx: &RequestContext,
    c: &Case,
    q: Option<QuotaCommit>,
) -> Result<PublishOutcome, NvStxError> {
    let mut r = c.req(ctx);
    r.quota = q;
    block_on(publish_paced(md, &r, &TestPacer::new()))
}

/// W1 then publish, as storage's PUT arm runs them.
fn put(md: &Mem, ctx: &RequestContext, c: &Case, id: [u8; 16]) {
    let q = w1(md, ctx, c, id, 0, false).unwrap();
    publish(md, ctx, c, q).unwrap();
}

fn release_of(
    md: &Mem,
    ctx: &RequestContext,
    c: &Case,
    id: [u8; 16],
) -> Result<Released, NvStxError> {
    block_on(release(
        md,
        &ReleaseRequest {
            ctx,
            put: &c.put,
            anchor: c.commit,
            reservation: ReservationId::from_bytes(id).unwrap(),
            commit_id: txn_commit(id, 0xC2),
        },
    ))
}

fn reserved(id: [u8; 16], amount: u64, ceiling: u64) -> QuotaCommit {
    QuotaCommit {
        ceiling,
        mode: QuotaMode::Reserved {
            reservation: Some(ReservationId::from_bytes(id).unwrap()),
            amount,
        },
    }
}

/// A limited bucket (the shared fixture's bucket, unversioned, Active) with `Max(ceiling)`.
fn limited(ceiling: u64) -> (Mem, std::sync::Arc<RequestContext>, BucketId) {
    let ctx = context();
    let md = Mem::default();
    let b = bucket_ctx().bucket;
    seed_bucket_in(&md, &ctx, Versioning::Unversioned, BucketState::Active);
    seed_limit(&md, &ctx, b, LimitValue::Max(ceiling));
    (md, ctx, b)
}

/// The XO's goal, DENY + ALLOW: with `Max(100)`, a 60-byte PUT is reserved at W1 and committed at E8 (shard 60/0, the
/// reservation deleted); a second 60-byte PUT of another key would take usage to 120 and is `ADM_QUOTA_EXCEEDED`
/// (kind quota_exceeded: 403 QuotaExceeded) at W1, nothing written; a 40-byte one fits exactly.
#[test]
fn a_put_over_the_limit_is_refused_and_one_under_it_goes_through() {
    let (md, ctx, b) = limited(100);
    let c = Case::new(0x11, 0x61, &[60]);
    let q = w1(&md, &ctx, &c, RES, 0, false).unwrap().unwrap();
    assert_eq!(q, reserved(RES, 60, 100));
    assert_eq!(shard(&md, &ctx, b), Some((0, 60)));
    assert!(reservation(&md, &ctx, b, RES));
    publish(&md, &ctx, &c, Some(q)).unwrap();
    assert_eq!(shard(&md, &ctx, b), Some((60, 0)));
    assert!(
        !reservation(&md, &ctx, b, RES),
        "E8 deletes the reservation"
    );

    let over = case_at(0x12, b"photos/b.jpg", 60);
    let rows = md.0.lock().unwrap().rows.clone();
    let e = w1(&md, &ctx, &over, [0x52; 16], 0, false).unwrap_err();
    assert_eq!(e.code(), adm::ADM_QUOTA_EXCEEDED);
    assert_eq!(e.kind(), nv_stx_errors::ErrorKind::QuotaExceeded);
    assert_eq!(
        md.0.lock().unwrap().rows,
        rows,
        "a refused W1 writes nothing"
    );

    let fits = case_at(0x13, b"photos/c.jpg", 40);
    put(&md, &ctx, &fits, [0x53; 16]);
    assert_eq!(shard(&md, &ctx, b), Some((100, 0)));
}

/// S4.19 T3 PRESERVE: the namespace grant's shards carry an allowance, a fence and a constraint generation, but a
/// BUCKET shard written by W1 and by E8 still carries all three as 0 (R2: one shard, no allowance), whatever a
/// namespace grant holds.
#[test]
fn s419_t3_a_bucket_shard_still_carries_no_allowance_fence_or_generation() {
    let (md, ctx, b) = limited(100);
    let c = Case::new(0x11, 0x61, &[60]);
    let zeros = |md: &Mem| {
        let s = read::<UsageCounterShard>(md, &ctx, &shard_key(b))
            .unwrap()
            .record;
        (s.allowance, s.fence, s.constraint_generation)
    };
    let q = w1(&md, &ctx, &c, RES, 0, false).unwrap().unwrap();
    assert_eq!(zeros(&md), (0, 0, 0), "after W1");
    publish(&md, &ctx, &c, Some(q)).unwrap();
    assert_eq!(zeros(&md), (0, 0, 0), "after E8");
    assert_eq!(shard(&md, &ctx, b), Some((60, 0)));
}

/// XO ruling (11 November 2026), DENY + ALLOW: a derived output takes a PUT's bucket-limits decision ([`derived`]).
/// With `Max(100)` and 60 committed, a 50-byte output is refused at E8 (`ADM_QUOTA_EXCEEDED`, nothing written), never
/// published uncounted; a 40-byte one publishes and is counted (100). An unlimited bucket's decision is `None`, and its
/// output publishes with no shard written.
#[test]
fn a_derived_output_is_counted_and_refused_over_the_limit() {
    let (md, ctx, b) = limited(100);
    put(&md, &ctx, &Case::new(0x11, 0x61, &[60]), RES);
    assert_eq!(shard(&md, &ctx, b), Some((60, 0)));
    let q = block_on(derived(&md, &ctx, b)).unwrap();
    assert_eq!(
        q,
        Some(QuotaCommit {
            ceiling: 100,
            mode: QuotaMode::Reserved {
                reservation: None,
                amount: 0,
            },
        })
    );
    let over = case_at(0x12, b"photos/b.jpg", 50);
    let rows = md.0.lock().unwrap().rows.clone();
    let e = publish(&md, &ctx, &over, q).unwrap_err();
    assert_eq!(e.code(), adm::ADM_QUOTA_EXCEEDED);
    assert_eq!(
        md.0.lock().unwrap().rows,
        rows,
        "a refused output writes nothing"
    );

    let fits = case_at(0x13, b"photos/c.jpg", 40);
    publish(&md, &ctx, &fits, block_on(derived(&md, &ctx, b)).unwrap()).unwrap();
    assert_eq!(shard(&md, &ctx, b), Some((100, 0)));

    let ctx = context();
    let md = Mem::default();
    seed_bucket_in(&md, &ctx, Versioning::Unversioned, BucketState::Active);
    let q = block_on(derived(&md, &ctx, b)).unwrap();
    assert_eq!(q, None, "an unlimited bucket");
    publish(&md, &ctx, &case_at(0x14, b"photos/d.jpg", 500), q).unwrap();
    assert_eq!(shard(&md, &ctx, b), None);
}

/// R6 DENY: with 60 committed and 30 bytes pending in process, a 20-byte PUT is refused (60 + 30 + 20 > 100), local or
/// not. ALLOW: a 10-byte one-sync candidate fits n - C - P and is admitted in process with nothing written; its
/// publication commits it (AdmittedLocal never refuses).
#[test]
fn pending_one_sync_bytes_count_against_the_ceiling() {
    let (md, ctx, b) = limited(100);
    put(&md, &ctx, &Case::new(0x11, 0x61, &[60]), RES);
    let next = case_at(0x12, b"photos/b.jpg", 20);
    for local in [false, true] {
        let e = w1(&md, &ctx, &next, [0x52; 16], 30, local).unwrap_err();
        assert_eq!(e.code(), adm::ADM_QUOTA_EXCEEDED, "local {local}");
    }
    let small = case_at(0x13, b"photos/c.jpg", 10);
    let before = md.0.lock().unwrap().rows.clone();
    let q = w1(&md, &ctx, &small, [0x53; 16], 30, true)
        .unwrap()
        .unwrap();
    assert_eq!(q.mode, QuotaMode::AdmittedLocal);
    assert_eq!(
        md.0.lock().unwrap().rows,
        before,
        "an in-process admission writes nothing"
    );
    publish(&md, &ctx, &small, Some(q)).unwrap();
    assert_eq!(shard(&md, &ctx, b), Some((70, 0)));
}

/// R5: a PUT refused at G3 (412) releases: the shard's reserved returns, the reservation goes and the PUT's marker is
/// Abandoned (its fence). A second release is `Gone`; a committed PUT's release is `Committed` and changes nothing.
/// G10 DENY: a publication whose reservation was released is `ADM_RESERVATION_FENCED`, nothing published.
#[test]
fn refused_puts_release_once_and_a_released_reservation_fences() {
    let (md, ctx, b) = limited(100);
    let c = Case::new(0x11, 0x61, &[60]).with(PutCondition::IfMatch(b"\"nope\"".to_vec()));
    let q = w1(&md, &ctx, &c, RES, 0, false).unwrap();
    assert_eq!(
        publish(&md, &ctx, &c, q).unwrap_err().code(),
        nv_stx_errors::io::IO_PRECONDITION_FAILED
    );
    assert_eq!(
        shard(&md, &ctx, b),
        Some((0, 60)),
        "a refused PUT still holds its reservation"
    );
    assert_eq!(release_of(&md, &ctx, &c, RES).unwrap(), Released::Released);
    assert_eq!(shard(&md, &ctx, b), Some((0, 0)));
    assert!(!reservation(&md, &ctx, b, RES));
    let marker = read::<PublicationMarker>(
        &md,
        &ctx,
        &PublicationMarkerKey::Object {
            bucket: b,
            key: c.put.key.clone(),
            commit: c.commit,
        },
    )
    .unwrap();
    assert_eq!(marker.record.outcome, MarkerOutcome::Abandoned as i32);
    assert_eq!(
        release_of(&md, &ctx, &c, RES).unwrap(),
        Released::Gone,
        "idempotent"
    );
    assert_eq!(shard(&md, &ctx, b), Some((0, 0)));

    // a reservation gone while its holder still publishes: G10 fences the publication
    let d = Case::new(0x12, 0x62, &[30]);
    let q = w1(&md, &ctx, &d, [0x52; 16], 0, false).unwrap();
    md.0.lock()
        .unwrap()
        .rows
        .retain(|k, _| family(k) != "QuotaReservation");
    let e = publish(&md, &ctx, &d, q).unwrap_err();
    assert_eq!(e.code(), adm::ADM_RESERVATION_FENCED);
    assert!(read::<ObjectHead>(&md, &ctx, &head_key()).is_none());

    // a committed PUT: its release finds the Committed marker and changes nothing
    let e2 = Case::new(0x13, 0x63, &[10]);
    put(&md, &ctx, &e2, [0x53; 16]);
    let after = shard(&md, &ctx, b);
    assert_eq!(
        release_of(&md, &ctx, &e2, [0x53; 16]).unwrap(),
        Released::Committed
    );
    assert_eq!(shard(&md, &ctx, b), after);
}

/// S3.4 / SEAM-21 F7 (red on main 69e449945): a PUT killed after its W1 (SIGKILL, crash, client gone: no release, no
/// publish) and a restart (nothing in memory, only the store) leave its 60 bytes in the shard's `reserved`, so a later
/// 60-byte PUT is refused `ADM_QUOTA_EXCEEDED` though nothing is stored. The record must carry an expiry past the PUT's
/// deadline, or nothing can ever tell it from a live one and only an operator could clear it.
#[test]
fn f7_an_abandoned_reservation_carries_an_expiry_past_its_puts_deadline() {
    let (md, ctx, b) = limited(100);
    let c = Case::new(0x11, 0x61, &[60]);
    w1(&md, &ctx, &c, RES, 0, false).unwrap();
    // the PUT dies here, unreleased; a restart keeps only the store
    assert_eq!(shard(&md, &ctx, b), Some((0, 60)));
    let other = case_at(0x12, b"other", 60);
    assert_eq!(
        w1(&md, &ctx, &other, [0x52; 16], 0, false)
            .unwrap_err()
            .code(),
        adm::ADM_QUOTA_EXCEEDED,
        "the abandoned bytes still count"
    );
    let r = read::<QuotaReservation>(
        &md,
        &ctx,
        &QuotaReservationKey::bucket(b, ReservationId::from_bytes(RES).unwrap()),
    )
    .unwrap()
    .record;
    let remaining = ctx
        .deadline()
        .remaining(std::time::Instant::now())
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap());
    assert!(
        r.expires_tso_ms >= r.created_tso_ms + remaining,
        "an expiry no earlier than the PUT's deadline: created {} expires {}",
        r.created_tso_ms,
        r.expires_tso_ms
    );
}

/// The stored reservation `id` of `bucket`.
fn reservation_record(
    md: &Mem,
    ctx: &RequestContext,
    bucket: BucketId,
    id: [u8; 16],
) -> QuotaReservation {
    read::<QuotaReservation>(
        md,
        ctx,
        &QuotaReservationKey::bucket(bucket, ReservationId::from_bytes(id).unwrap()),
    )
    .unwrap()
    .record
}

/// Sets the double's TSO to `ms` physical milliseconds.
fn at_tso(md: &Mem, ms: u64) {
    md.0.lock().unwrap().tso_ms = ms;
}

/// One storage sweep pass over `ctx`'s namespace, under the reclaimer's maintenance scope, each release's marker a
/// fresh CommitId.
fn sweep(md: &Mem, ctx: &RequestContext) -> Swept {
    let mut n = 0u8;
    block_on(sweep_expired(
        md,
        &MetadataScope::for_maintenance(ctx, ctx.deadline()),
        move || {
            n += 1;
            Ok(txn_commit([0x5A; 16], n))
        },
    ))
    .unwrap()
}

/// S3.4 / SEAM-21 F7, the fix of the red test above: the abandoned reservation (its PUT killed after W1, the process
/// restarted: only the store remains) is kept while it could still be live, and the first sweep at or past its expiry
/// releases it: the shard's `reserved` back to 0, the record deleted. Were its PUT somehow still publishing, G10 refuses
/// it `ADM_RESERVATION_FENCED` with nothing published, so its bytes are never counted twice; and the freed room is
/// usable: a 100-byte PUT now fits the `Max(100)` bucket.
#[test]
fn f7_an_abandoned_reservation_is_released_once_expired_and_its_put_is_fenced() {
    let (md, ctx, b) = limited(100);
    at_tso(&md, 1_000_000);
    let c = Case::new(0x11, 0x61, &[60]);
    let q = w1(&md, &ctx, &c, RES, 0, false).unwrap();
    let r = reservation_record(&md, &ctx, b, RES);
    assert_eq!(
        r.created_tso_ms, 1_000_000,
        "the reserving transaction's TSO"
    );
    assert!(r.expires_tso_ms >= r.created_tso_ms + RESERVATION_GRACE_MS);
    // the PUT dies; a restart keeps only the store. Before the expiry nothing is released
    at_tso(&md, r.expires_tso_ms - 1);
    assert_eq!(sweep(&md, &ctx).released, 0);
    assert_eq!(shard(&md, &ctx, b), Some((0, 60)));
    at_tso(&md, r.expires_tso_ms);
    let s = sweep(&md, &ctx);
    assert_eq!((s.scanned, s.released, s.bytes), (1, 1, 60));
    assert_eq!(
        shard(&md, &ctx, b),
        Some((0, 0)),
        "the abandoned bytes no longer count"
    );
    assert!(!reservation(&md, &ctx, b, RES));
    assert_eq!(
        sweep(&md, &ctx),
        Swept::default(),
        "nothing left to release"
    );
    // never counted twice: the swept PUT cannot publish on the released reservation
    assert_eq!(
        publish(&md, &ctx, &c, q).unwrap_err().code(),
        adm::ADM_RESERVATION_FENCED
    );
    assert!(read::<ObjectHead>(&md, &ctx, &head_key()).is_none());
    assert_eq!(shard(&md, &ctx, b), Some((0, 0)));
    // the room is usable again, with no operator
    put(&md, &ctx, &case_at(0x12, b"other", 100), [0x52; 16]);
    assert_eq!(shard(&md, &ctx, b), Some((100, 0)));
}

/// F7: a live long PUT keeps its reservation. While it streams (its expiry is past its deadline by the grace), every
/// sweep leaves it; it publishes on it (committed 60, reserved 0, the record deleted by E8), and a sweep after the expiry
/// finds nothing to release, so the committed bytes are never freed.
#[test]
fn f7_a_live_long_put_keeps_its_reservation_until_it_publishes() {
    let (md, ctx, b) = limited(100);
    at_tso(&md, 5_000_000);
    let c = Case::new(0x11, 0x61, &[60]);
    let q = w1(&md, &ctx, &c, RES, 0, false).unwrap();
    let r = reservation_record(&md, &ctx, b, RES);
    for t in [
        r.created_tso_ms,
        r.created_tso_ms + RESERVATION_GRACE_MS / 2,
        r.expires_tso_ms - 1,
    ] {
        at_tso(&md, t);
        assert_eq!(sweep(&md, &ctx).released, 0, "kept at TSO {t}");
        assert!(reservation(&md, &ctx, b, RES));
        assert_eq!(shard(&md, &ctx, b), Some((0, 60)));
    }
    publish(&md, &ctx, &c, q).unwrap();
    assert_eq!(shard(&md, &ctx, b), Some((60, 0)));
    assert!(!reservation(&md, &ctx, b, RES));
    at_tso(&md, r.expires_tso_ms + 1);
    assert_eq!(sweep(&md, &ctx), Swept::default());
    assert_eq!(
        shard(&md, &ctx, b),
        Some((60, 0)),
        "committed bytes are never freed"
    );
}

/// F7: a reservation written before expiries (`created_tso_ms` and `expires_tso_ms` 0, as main wrote every one) is
/// released by the first sweep, so the stale reservations already stored clear with no operator.
#[test]
fn f7_a_reservation_written_before_expiries_is_released() {
    let (md, ctx, b) = limited(100);
    at_tso(&md, 7_000_000);
    let c = Case::new(0x11, 0x61, &[60]);
    w1(&md, &ctx, &c, RES, 0, false).unwrap();
    let mut r = reservation_record(&md, &ctx, b, RES);
    r.created_tso_ms = 0;
    r.expires_tso_ms = 0;
    let mut body = Vec::new();
    r.encode_body(&mut body).unwrap();
    let k = QuotaReservationKey::bucket(b, ReservationId::from_bytes(RES).unwrap())
        .encode(&scope(&ctx))
        .unwrap();
    md.0.lock().unwrap().rows.insert(k, (body, 9));
    assert_eq!(sweep(&md, &ctx).released, 1);
    assert_eq!(shard(&md, &ctx, b), Some((0, 0)));
    assert!(!reservation(&md, &ctx, b, RES));
}

/// Crash + replay counts once: an in-process admission published (committed = L); the replay of the same commit is
/// refused before E8 (its version exists) and the shard stays at L. Under the limit, local and durable admissions both
/// commit and Σ committed = Σ lengths.
#[test]
fn replay_counts_once_and_committed_is_the_sum_of_lengths() {
    let (md, ctx, b) = limited(1000);
    let local = QuotaCommit {
        ceiling: 1000,
        mode: QuotaMode::AdmittedLocal,
    };
    let c = Case::new(0x11, 0x61, &[70]);
    publish(&md, &ctx, &c, Some(local)).unwrap();
    assert_eq!(shard(&md, &ctx, b), Some((70, 0)));
    assert!(publish(&md, &ctx, &c, Some(local)).is_err());
    assert_eq!(
        shard(&md, &ctx, b),
        Some((70, 0)),
        "the replay of a committed PUT never counts twice"
    );
    let mut sum = 70;
    for (g, len, one_sync) in [(0x12u8, 30u64, true), (0x13, 200, false)] {
        let d = case_at(g, &[b'k', g], len);
        let q = w1(&md, &ctx, &d, [g; 16], 0, one_sync).unwrap();
        assert_eq!(
            q.map(|q| q.mode == QuotaMode::AdmittedLocal),
            Some(one_sync)
        );
        publish(&md, &ctx, &d, q).unwrap();
        sum += len;
    }
    assert_eq!(shard(&md, &ctx, b), Some((i64::try_from(sum).unwrap(), 0)));
}

/// Isolation (tenancy) DENY + ALLOW: bucket X at its limit refuses X's growth and never Y's; unlimited (no document,
/// an `UnlimitedWithinParent` or `Disabled` ceiling) buckets write no shard and no reservation, at W1 or at commit; a
/// context naming another bucket than the PUT reserves nothing (`ERR_CONCEALED_NOT_FOUND`).
#[test]
fn one_bucket_at_its_limit_never_affects_another_and_unlimited_buckets_write_nothing() {
    let (md, ctx, x) = limited(0);
    let cx = Case::new(0x11, 0x61, &[1]);
    assert_eq!(
        w1(&md, &ctx, &cx, RES, 0, false).unwrap_err().code(),
        adm::ADM_QUOTA_EXCEEDED
    );
    let y = BucketId::from_bytes([4; 16]).unwrap();
    let ctx_y = context_with(
        BucketContext {
            bucket: y,
            ..bucket_ctx()
        },
        TrustClass::TrustedInfrastructure,
    );
    for ceiling in [
        None,
        Some(LimitValue::UnlimitedWithinParent),
        Some(LimitValue::Disabled),
    ] {
        let md = Mem::default();
        seed_limit(&md, &ctx, x, LimitValue::Max(0));
        if let Some(v) = ceiling {
            seed_limit(&md, &ctx_y, y, v);
        }
        let mut cy = Case::new(0x12, 0x62, &[50]);
        cy.put.bucket = y;
        assert_eq!(
            w1(&md, &ctx_y, &cy, RES, 0, false).unwrap(),
            None,
            "{ceiling:?}"
        );
        publish(&md, &ctx_y, &cy, None).unwrap();
        assert_eq!(quota_rows(&md), 0, "{ceiling:?}: no shard, no reservation");
    }
    // tenancy DENY: the PUT's bucket is not the context's
    let mut foreign = Case::new(0x13, 0x63, &[1]);
    foreign.put.bucket = BucketId::from_bytes([4; 16]).unwrap();
    assert_eq!(
        w1(&md, &ctx, &foreign, RES, 0, false).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
}

/// R7 and INV-ADM-11, with `Max(100)`: keys a (60 bytes) and b (40) fill it. A 50-byte overwrite of a is a net
/// shrink, admitted at W1 with no reservation (OD-ADM-06), even at the limit. A 0-byte overwrite of a commits first
/// (ALLOW: a shrink commits, 40 counted), then key c takes the room (100 again). The 50-byte overwrite now grows by 50
/// at its commit: DENY `ADM_QUOTA_EXCEEDED` at E8 (SEAM-05's held IO_QUOTA), nothing committed. A DELETE of c frees
/// its 60 bytes.
#[test]
fn deletes_free_and_growth_found_at_commit_is_refused() {
    use crate::pipeline::delete::{DeleteRequest, delete_current};
    let (md, ctx, b) = limited(100);
    put(&md, &ctx, &Case::new(0x11, 0x61, &[60]), RES);
    put(&md, &ctx, &case_at(0x12, b"b", 40), [0x52; 16]);
    assert_eq!(shard(&md, &ctx, b), Some((100, 0)));
    let a50 = Case::new(0x13, 0x63, &[50]);
    let q50 = w1(&md, &ctx, &a50, [0x53; 16], 0, false).unwrap().unwrap();
    assert_eq!(
        q50.mode,
        QuotaMode::Reserved {
            reservation: None,
            amount: 0
        }
    );
    put(&md, &ctx, &Case::new(0x14, 0x64, &[]), [0x54; 16]);
    assert_eq!(shard(&md, &ctx, b), Some((40, 0)));
    let c = case_at(0x15, b"c", 60);
    put(&md, &ctx, &c, [0x55; 16]);
    assert_eq!(shard(&md, &ctx, b), Some((100, 0)));
    let e = publish(&md, &ctx, &a50, Some(q50)).unwrap_err();
    assert_eq!(e.code(), adm::ADM_QUOTA_EXCEEDED);
    assert_eq!(shard(&md, &ctx, b), Some((100, 0)), "nothing committed");
    let out = block_on(delete_current(
        &md,
        &DeleteRequest {
            ctx: &ctx,
            bucket: b,
            key: &c.put.key,
            generation: c.put.generation,
            commit_id: CommitId::from_bytes([0xD0; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x26; 16]).unwrap(),
            now_ns: 1_762_000_000_000_000_000,
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            removed_event_id: None,
            metered: false,
            metering_event_id: None,
        },
    ));
    assert!(out.is_ok(), "{out:?}");
    assert_eq!(shard(&md, &ctx, b), Some((40, 0)));
}

/// Stores the context's tenant's and namespace's configured LimitsConfig `0x09` documents, each with
/// `logical_total_bytes` at `Max(0)` (the tightest ceiling there is), under the tenant's administrative header, as
/// CP-019's `scope_limits` writes them (WP-D3-19 task 2, S4.19 slice (b)).
fn seed_scope_limits(md: &Mem, ctx: &RequestContext) {
    use nv_stx_metadata::key::{AdminScope, KeyBuf};
    use nv_stx_metadata::records::limits_config::{
        LIMITS_SCOPE_NAMESPACE, LIMITS_SCOPE_TENANT, LimitsConfigDocument,
    };
    let s = ctx.scope();
    let (t, n) = (*s.tenant.as_bytes(), *s.namespace.as_bytes());
    for (kind, id) in [(LIMITS_SCOPE_TENANT, t), (LIMITS_SCOPE_NAMESPACE, n)] {
        let doc = LimitsConfigDocument {
            scope_kind: u32::from(kind),
            scope_id: id.to_vec(),
            configured_generation: 1,
            entries: vec![BucketLimitEntry {
                dimension: 0x0004,
                ceiling: LimitValue::Max(0).to_bytes(),
                guaranteed: 0,
                burst: vec![1],
            }],
            commit_id: vec![0xC9; 16],
        };
        let mut body = Vec::new();
        doc.encode_body(&mut body).unwrap();
        let mut k = KeyBuf::administrative(AdminScope::Tenant(t), 0x09).unwrap();
        k.u8(kind).id(&id).unwrap();
        md.0.lock()
            .unwrap()
            .rows
            .insert(k.finish().unwrap(), (body, 1));
    }
}

/// SEAM-21 INV-ADM-17 OD-ADM-10 (the SEAM-21 owner's condition 2 for S4.19 slice (b), 13 November 2026): nothing admits
/// against a configured tenant or namespace limit until task 3 enforces it. With the tenant's and the namespace's
/// documents both at `Max(0)`, every W1 decision is the one taken without them: a limited bucket (`Max(100)`) admits a
/// 60-byte PUT, refuses a second one `ADM_QUOTA_EXCEEDED` and admits a 40-byte one, with the same shard; an unlimited
/// bucket reserves nothing and is never refused.
#[test]
fn s419b_a_configured_tenant_or_namespace_limit_changes_no_w1_decision() {
    let limited_run = |configured: bool| {
        let (md, ctx, b) = limited(100);
        if configured {
            seed_scope_limits(&md, &ctx);
        }
        let first = w1(&md, &ctx, &Case::new(0x11, 0x61, &[60]), RES, 0, false).unwrap();
        publish(&md, &ctx, &Case::new(0x11, 0x61, &[60]), first).unwrap();
        let over = w1(
            &md,
            &ctx,
            &case_at(0x12, b"photos/b.jpg", 60),
            [0x52; 16],
            0,
            false,
        )
        .map_err(|e| e.code());
        put(&md, &ctx, &case_at(0x13, b"photos/c.jpg", 40), [0x53; 16]);
        (first, over.err(), shard(&md, &ctx, b))
    };
    let without = limited_run(false);
    assert_eq!(
        without,
        (
            Some(reserved(RES, 60, 100)),
            Some(adm::ADM_QUOTA_EXCEEDED),
            Some((100, 0))
        )
    );
    assert_eq!(
        limited_run(true),
        without,
        "a configured scope limit bit at W1"
    );
    // an unlimited bucket under Max(0) scope documents: nothing reserved, nothing refused, no quota row written
    let ctx = context();
    let md = Mem::default();
    seed_bucket_in(&md, &ctx, Versioning::Unversioned, BucketState::Active);
    seed_scope_limits(&md, &ctx);
    let c = Case::new(0x11, 0x61, &[60]);
    assert_eq!(w1(&md, &ctx, &c, RES, 0, false).unwrap(), None);
    publish(&md, &ctx, &c, None).unwrap();
    assert_eq!(quota_rows(&md), 0);
}

/// S4.18 T2-1c-1 (SEAM-05 ruling, condition 7), DENY + ALLOW: a backup writer's repository object takes a PUT's
/// bucket-limits decision ([`derived`]) and is counted at E8 like any output: with `Max(100)` and 60 committed, a 50-byte
/// object is refused `ADM_QUOTA_EXCEEDED` with nothing written; a 40-byte one publishes and is counted.
#[test]
fn a_repository_object_is_counted_and_refused_over_the_limit() {
    use crate::pipeline::publication::tests::publication_backup_tests::{
        ScriptBackup, backup_case, seed_backup_rows,
    };
    let (md, ctx, b) = limited(100);
    put(&md, &ctx, &Case::new(0x11, 0x61, &[60]), RES);
    seed_backup_rows(&md, &ctx);
    let script = ScriptBackup::default();
    let mut over = Case::new(0x12, 0x62, &[50]);
    over.verdict = crate::pipeline::put::PermitVerdict::for_test_kernel(over.commit, 50);
    over.put.conditional = PutCondition::IfNoneMatchAny;
    over.put.key = key(b"snap/0000000000000002/p0000.sp");
    let rows = md.0.lock().unwrap().rows.clone();
    let mut r = over.req(&ctx);
    r.quota = block_on(derived(&md, &ctx, b)).unwrap();
    r.backup = Some(&script);
    let e = block_on(publish_paced(&md, &r, &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), adm::ADM_QUOTA_EXCEEDED);
    assert_eq!(md.0.lock().unwrap().rows, rows, "nothing written");

    let mut fits = backup_case(0x13, 0x63);
    fits.put.key = key(b"snap/0000000000000002/p0001.sp");
    let mut r = fits.req(&ctx);
    r.quota = block_on(derived(&md, &ctx, b)).unwrap();
    r.backup = Some(&script);
    block_on(publish_paced(&md, &r, &TestPacer::new())).unwrap();
    assert_eq!(shard(&md, &ctx, b), Some((70, 0)));
}

// ---- S4.19 PR-A: metered unlimited counting (XO rulings of 18 November 2026; SEAM-21 owner nv-stx8's conditions) ----

// the node's metering switch, as storage passes it
use nv_stx_kernel::resources::metering::Metering;
use nv_stx_metadata::records::quota::{COVERAGE_SINCE_CREATE, COVERAGE_UNKNOWN};

/// A metered publication of `c` (metering on, its own `metering.evidence` event ID), carrying W1's decision `q`.
fn publish_on(
    md: &Mem,
    ctx: &RequestContext,
    c: &Case,
    q: Option<QuotaCommit>,
) -> Result<PublishOutcome, NvStxError> {
    let mut r = c.req(ctx);
    r.quota = q;
    r.metering_event_id =
        Some(nv_stx_types::id::OutboxEventId::from_bytes(*c.commit.as_bytes()).unwrap());
    block_on(crate::pipeline::publication::publish_metered(
        md,
        &r,
        Metering::Enabled,
    ))
    .map(|(o, _)| o)
}

/// W1 then a metered publication, as storage's PUT arm runs them with metering on.
fn put_on(md: &Mem, ctx: &RequestContext, c: &Case, id: [u8; 16]) -> Option<QuotaCommit> {
    let q = w1(md, ctx, c, id, 0, false).unwrap();
    publish_on(md, ctx, c, q).unwrap();
    q
}

/// A DELETE of `c`'s key with commit `[commit; 16]` and the metering switch `metered`.
fn delete_of(
    md: &Mem,
    ctx: &RequestContext,
    c: &Case,
    commit: u8,
    metered: bool,
) -> Result<(), NvStxError> {
    use crate::pipeline::delete::{DeleteRequest, delete_current};
    block_on(delete_current(
        md,
        &DeleteRequest {
            ctx,
            bucket: c.put.bucket,
            key: &c.put.key,
            generation: c.put.generation,
            commit_id: CommitId::from_bytes([commit; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([commit ^ 0x01; 16])
                .unwrap(),
            now_ns: 1_762_000_000_000_000_000,
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            removed_event_id: None,
            metered,
            // S4.20: a metered DELETE commits its evidence event, under an ID of its own
            metering_event_id: metered
                .then(|| nv_stx_types::id::OutboxEventId::from_bytes([commit ^ 0x04; 16]).unwrap()),
        },
    ))
    .map(drop)
}

/// Every `logical_total_bytes` shard of `bucket` present, as (shard, committed, coverage, sealed).
fn shards_of(md: &Mem, ctx: &RequestContext, bucket: BucketId) -> Vec<(u16, i64, u32, bool)> {
    (0..64u16)
        .filter_map(|s| {
            read::<UsageCounterShard>(md, ctx, &UsageCounterShardKey::bucket(bucket, DIMENSION, s))
                .map(|v| (s, v.record.committed, v.record.coverage, v.record.sealed))
        })
        .collect()
}

/// (S4.19 metering-on follow-up) Every UsageDelta `0x64` row of `bucket`, as (commit, delta), in key order.
pub(crate) fn deltas_of(md: &Mem, ctx: &RequestContext, bucket: BucketId) -> Vec<(CommitId, i64)> {
    let r = ScopedRange::<UsageDelta>::bucket_deltas(&bucket)
        .bounds(&scope(ctx))
        .unwrap();
    md.0.lock()
        .unwrap()
        .rows
        .range(r.start..r.end)
        .map(|(_, (body, _))| {
            let d =
                <UsageDelta as Record>::decode_body(body, <UsageDelta as Record>::SCHEMA_VERSION)
                    .unwrap();
            (
                CommitId::from_bytes(d.commit_id.as_slice().try_into().unwrap()).unwrap(),
                d.delta,
            )
        })
        .collect()
}

/// `bucket`'s usage: Σ committed over every shard plus (S4.19 metering-on follow-up) Σ of its unfolded deltas.
fn sum_of(md: &Mem, ctx: &RequestContext, bucket: BucketId) -> i64 {
    shards_of(md, ctx, bucket).iter().map(|s| s.1).sum::<i64>()
        + deltas_of(md, ctx, bucket).iter().map(|d| d.1).sum::<i64>()
}

/// Stores shard `shard` of `bucket` as given (a bucket created with metering on has shard 0 with coverage 1).
fn plant_shard(
    md: &Mem,
    ctx: &RequestContext,
    bucket: BucketId,
    shard: u16,
    committed: i64,
    coverage: u32,
) {
    let body = UsageCounterShard {
        scope_kind: SCOPE_KIND_BUCKET,
        scope_id: bucket.as_bytes().to_vec(),
        dimension: u32::from(DIMENSION),
        shard: u32::from(shard),
        committed,
        coverage,
        ..UsageCounterShard::default()
    };
    let mut b = Vec::new();
    body.encode_body(&mut b).unwrap();
    let k = UsageCounterShardKey::bucket(bucket, DIMENSION, shard)
        .encode(&scope(ctx))
        .unwrap();
    md.0.lock().unwrap().rows.insert(k, (b, 1));
}

/// An unlimited bucket (the shared fixture's, unversioned, Active), no limits document.
fn unlimited() -> (Mem, std::sync::Arc<RequestContext>, BucketId) {
    let ctx = context();
    let md = Mem::default();
    seed_bucket_in(&md, &ctx, Versioning::Unversioned, BucketState::Active);
    (md, ctx, bucket_ctx().bucket)
}

/// S4.19 PR-A ALLOW: with metering on, an unlimited bucket's PUT reserves nothing at W1 and is counted once at W6
/// ((metering-on follow-up) as its commit's own UsageDelta row, no shard written); the replay of the committed PUT is
/// refused before E8 and counts nothing twice; a DELETE (commit 0xD0.., shard 0) frees the bytes once: its own shard
/// goes negative against the deltas, the bucket's sum is exactly 0.
#[test]
fn s419a_metered_unlimited_put_counts_once_and_delete_frees_once() {
    let (md, ctx, b) = unlimited();
    let c = Case::new(0x11, 0x61, &[60]);
    assert_eq!(put_on(&md, &ctx, &c, RES), None, "W1 reserves nothing");
    assert_eq!(shards_of(&md, &ctx, b), vec![], "growth writes no shard");
    assert_eq!(deltas_of(&md, &ctx, b), vec![(c.commit, 60)]);
    assert!(publish_on(&md, &ctx, &c, None).is_err());
    assert_eq!(sum_of(&md, &ctx, b), 60, "a replay never counts twice");
    // an overwrite counts its net change only
    let c2 = Case::new(0x12, 0x62, &[100]);
    put_on(&md, &ctx, &c2, [0x52; 16]);
    assert_eq!(sum_of(&md, &ctx, b), 100);
    assert_eq!(
        deltas_of(&md, &ctx, b),
        vec![(c.commit, 60), (c2.commit, 40)]
    );
    delete_of(&md, &ctx, &c2, 0xD0, true).unwrap();
    assert_eq!(metered_shard(CommitId::from_bytes([0xD0; 16]).unwrap()), 0);
    assert_eq!(sum_of(&md, &ctx, b), 0, "the DELETE freed the bytes once");
    assert!(shards_of(&md, &ctx, b).iter().any(|s| s.1 < 0));
    assert_eq!(
        quota_rows(&md),
        shards_of(&md, &ctx, b).len() + deltas_of(&md, &ctx, b).len(),
        "no reservation"
    );
}

/// S4.19 PR-A DENY (the D36 perf directive, XO ruling Q1): with metering off, an unlimited bucket's PUT and DELETE
/// write no UsageCounterShard `0x61` row and read none but the one today's DELETE already reads (shard 0, the limited
/// path's `free_in`), and read the limits document only at W1, as before.
#[test]
fn s419a_metering_off_writes_no_usage_row_for_an_unlimited_bucket() {
    let (md, ctx, b) = unlimited();
    let c = Case::new(0x11, 0x61, &[60]);
    let q = w1(&md, &ctx, &c, RES, 0, false).unwrap();
    assert_eq!(q, None);
    publish(&md, &ctx, &c, q).unwrap();
    delete_of(&md, &ctx, &c, 0xD3, false).unwrap();
    assert_eq!(quota_rows(&md), 0, "no 0x61 or 0x60 row");
    let s = md.0.lock().unwrap();
    let written: usize = s
        .applied
        .iter()
        .flatten()
        .filter(|(k, _)| family(k) == "UsageCounterShard")
        .count();
    assert_eq!(written, 0, "no 0x61 write in any commit");
    let shard0 = shard_key(b).encode(&scope(&ctx)).unwrap();
    for (k, n) in &s.reads_of {
        match family(k) {
            "UsageCounterShard" => {
                assert_eq!(k, &shard0, "only the DELETE's existing shard-0 read");
                assert_eq!(*n, 1);
            }
            "BucketConfigDocument" => assert_eq!(*n, 1, "W1's one limits read"),
            _ => {}
        }
    }
}

/// S4.19 PR-A DENY (SEAM-21 owner nv-stx8's condition (a)): a bucket whose `logical_total_bytes` is explicitly
/// `Disabled` stays uncounted with metering on: no row at W6 or at DELETE. ALLOW pair: `UnlimitedWithinParent` is
/// counted.
#[test]
fn s419a_a_disabled_bucket_stays_uncounted_and_uwp_is_counted() {
    let (md, ctx, b) = unlimited();
    seed_limit(&md, &ctx, b, LimitValue::Disabled);
    let c = Case::new(0x11, 0x61, &[60]);
    put_on(&md, &ctx, &c, RES);
    delete_of(&md, &ctx, &c, 0xD0, true).unwrap();
    assert_eq!(quota_rows(&md), 0);
    let (md, ctx, b) = unlimited();
    seed_limit(&md, &ctx, b, LimitValue::UnlimitedWithinParent);
    put_on(&md, &ctx, &c, RES);
    assert_eq!(sum_of(&md, &ctx, b), 60);
}

/// S4.19 PR-A PRESERVE (limited path unchanged): with `Max(100)` a metered PUT, overwrite and DELETE move shard 0
/// exactly as with metering off, and no other shard is ever written.
#[test]
fn s419a_a_limited_bucket_counts_the_same_with_metering_on() {
    let run = |on: bool| {
        let (md, ctx, b) = limited(100);
        let c = Case::new(0x11, 0x61, &[60]);
        let c2 = Case::new(0x12, 0x62, &[30]);
        if on {
            put_on(&md, &ctx, &c, RES);
            put_on(&md, &ctx, &c2, [0x52; 16]);
            delete_of(&md, &ctx, &c2, 0xD5, true).unwrap();
        } else {
            put(&md, &ctx, &c, RES);
            put(&md, &ctx, &c2, [0x52; 16]);
            delete_of(&md, &ctx, &c2, 0xD5, false).unwrap();
        }
        shards_of(&md, &ctx, b)
    };
    assert_eq!(run(true), run(false));
    assert_eq!(run(true), vec![(0, 0, COVERAGE_UNKNOWN, false)]);
}

/// S4.19 PR-A (the fold's other half): a metered PUT whose W1 saw an unlimited bucket, published after a limit was set
/// (the limits document seen by its publication) counts on shard 0, never on a shard the limited path does not read.
/// (Metering-on follow-up, C2) one that meets a sealed shard (the fold landed after its snapshot) writes its own
/// UsageDelta row and no shard: every reader, the limited path included, counts it; the bucket's total stays whole.
#[test]
fn s419a_a_metered_write_after_a_limit_counts_on_shard_zero() {
    let (md, ctx, b) = unlimited();
    let c = Case::new(0x11, 0x61, &[60]);
    let q = w1(&md, &ctx, &c, RES, 0, false).unwrap();
    seed_limit(&md, &ctx, b, LimitValue::Max(1000));
    publish_on(&md, &ctx, &c, q).unwrap();
    assert_eq!(
        shards_of(&md, &ctx, b),
        vec![(0, 60, COVERAGE_UNKNOWN, false)]
    );
    // a sealed shard (the fold landed after this transaction's snapshot; no limits document seen)
    let (md, ctx, b) = unlimited();
    let sealed = UsageCounterShard {
        scope_kind: SCOPE_KIND_BUCKET,
        scope_id: b.as_bytes().to_vec(),
        dimension: u32::from(DIMENSION),
        shard: 1,
        sealed: true,
        ..UsageCounterShard::default()
    };
    let mut body = Vec::new();
    sealed.encode_body(&mut body).unwrap();
    let k = metered_key(b, c.commit).encode(&scope(&ctx)).unwrap();
    md.0.lock().unwrap().rows.insert(k, (body, 1));
    put_on(&md, &ctx, &c, RES);
    let got = shards_of(&md, &ctx, b);
    assert_eq!(
        got,
        vec![(1, 0, COVERAGE_UNKNOWN, true)],
        "no shard written"
    );
    assert_eq!(deltas_of(&md, &ctx, b), vec![(c.commit, 60)]);
    assert_eq!(sum_of(&md, &ctx, b), 60);
}

/// S4.19 PR-A (nv-stx8 condition (d)): a DELETE freeing more than an unlimited bucket's counters hold (bytes stored
/// while metering was off) never takes the sum below zero: it frees only what was counted, the sum lands on 0, and
/// shard 0's coverage SINCE_CREATE is dropped (the bucket now reads uncounted, never silently exact). ALLOW pair: a
/// free within the sum on another shard leaves coverage as it was.
#[test]
fn s419a_a_free_past_the_sum_stops_at_zero_and_drops_coverage() {
    let (md, ctx, b) = unlimited();
    plant_shard(&md, &ctx, b, 0, 0, COVERAGE_SINCE_CREATE);
    // counted: 10 bytes (shard 1); uncounted: 60 bytes published with metering off
    put_on(&md, &ctx, &case_at(0x12, b"k", 10), [0x52; 16]);
    let c = Case::new(0x11, 0x61, &[60]);
    put(&md, &ctx, &c, RES);
    assert_eq!(sum_of(&md, &ctx, b), 10);
    // the counted key freed within the sum on another shard: coverage kept
    let k = case_at(0x12, b"k", 10);
    delete_of(&md, &ctx, &k, 0xD3, true).unwrap();
    assert_eq!(sum_of(&md, &ctx, b), 0);
    assert_eq!(
        shards_of(&md, &ctx, b)[0],
        (0, 0, COVERAGE_SINCE_CREATE, false)
    );
    // the uncounted 60 bytes: freed past the sum
    delete_of(&md, &ctx, &c, 0xD4, true).unwrap();
    assert_eq!(sum_of(&md, &ctx, b), 0, "never below zero");
    assert_eq!(
        shards_of(&md, &ctx, b)[0].2,
        COVERAGE_UNKNOWN,
        "coverage dropped"
    );
}

/// S4.19 PR-A, H1 scenario (A): the fixture of [`s419a_a_free_past_the_sum_stops_at_zero_and_drops_coverage`] with
/// the two DELETEs in the other order. The uncounted 60 bytes go first (commit 0xD4, shard 4: only the 10 counted bytes
/// are freed, coverage dropped); then the counted 10 bytes on shard 2 ((metering-on follow-up) their growth is a
/// UsageDelta row the first free already offset). Before H1 that second free saw only its own shard and took the sum to -10. Now both DELETEs succeed and the sum
/// never goes below zero.
#[test]
fn s419a_h1_a_an_uncounted_delete_first_never_takes_the_sum_below_zero() {
    let (md, ctx, b) = unlimited();
    plant_shard(&md, &ctx, b, 0, 0, COVERAGE_SINCE_CREATE);
    let k = case_at(0x12, b"k", 10);
    assert_eq!(metered_shard(k.commit), 2);
    put_on(&md, &ctx, &k, [0x52; 16]);
    let c = Case::new(0x11, 0x61, &[60]);
    put(&md, &ctx, &c, RES);
    assert_eq!(sum_of(&md, &ctx, b), 10);
    delete_of(&md, &ctx, &c, 0xD4, true).unwrap();
    assert_eq!(sum_of(&md, &ctx, b), 0);
    assert_eq!(
        shards_of(&md, &ctx, b)[0].2,
        COVERAGE_UNKNOWN,
        "coverage dropped"
    );
    assert_eq!(metered_shard(CommitId::from_bytes([0xD2; 16]).unwrap()), 2);
    delete_of(&md, &ctx, &k, 0xD2, true).unwrap();
    assert_eq!(sum_of(&md, &ctx, b), 0, "never below zero");
    assert_eq!(shards_of(&md, &ctx, b)[0].2, COVERAGE_UNKNOWN);
}

/// S4.19 PR-A, H1 scenario (B): an unlimited bucket holding uncounted bytes (60 published with metering off) and 10
/// counted ones is overwritten by a smaller object with metering on (d = 20 - 60 = -40): the overwrite is a decrement,
/// so it frees only the 10 counted bytes and drops coverage; the sum stays at zero and nothing is refused. Before H1
/// the overwrite wrote -40 on its own shard. The bucket keeps working: its DELETE succeeds at zero and growth counts.
#[test]
fn s419a_h1_b_a_smaller_overwrite_of_uncounted_bytes_never_takes_the_sum_below_zero() {
    let (md, ctx, b) = unlimited();
    plant_shard(&md, &ctx, b, 0, 0, COVERAGE_SINCE_CREATE);
    put_on(&md, &ctx, &case_at(0x14, b"k", 10), [0x54; 16]);
    let c = Case::new(0x11, 0x61, &[60]);
    put(&md, &ctx, &c, RES);
    assert_eq!(sum_of(&md, &ctx, b), 10);
    let c2 = Case::new(0x12, 0x63, &[20]);
    put_on(&md, &ctx, &c2, [0x55; 16]);
    assert_eq!(sum_of(&md, &ctx, b), 0, "never below zero");
    assert_eq!(
        shards_of(&md, &ctx, b)[0].2,
        COVERAGE_UNKNOWN,
        "coverage dropped"
    );
    delete_of(&md, &ctx, &c2, 0xD5, true).unwrap();
    assert_eq!(sum_of(&md, &ctx, b), 0);
    put_on(&md, &ctx, &case_at(0x15, b"j", 7), [0x56; 16]);
    assert_eq!(sum_of(&md, &ctx, b), 7, "growth still counts");
}

/// The H1 (C) store: an unlimited bucket with no coverage row, 10 counted bytes at "k" (a UsageDelta row) and 60 uncounted
/// bytes at the shared key (published with metering off), as (store, context, bucket, counted case, uncounted case).
fn race_fixture() -> (Mem, std::sync::Arc<RequestContext>, BucketId, Case, Case) {
    let (md, ctx, b) = unlimited();
    let k = case_at(0x12, b"k", 10);
    put_on(&md, &ctx, &k, [0x52; 16]);
    let c = Case::new(0x11, 0x61, &[60]);
    put(&md, &ctx, &c, RES);
    (md, ctx, b, k, c)
}

/// S4.19 PR-A, H1 scenario (C): two concurrent DELETEs on two shards that do not exist yet. Y (the uncounted 60 bytes,
/// commit 0xD5, shard 5) and X (the counted 10 bytes, commit 0xD3, shard 3) both start from the sum 10. Y runs on a twin
/// of the store; its counter write (shard 5 = -10) lands on the real store between X's reads and X's commit (the
/// double's `before_commit`, with locked reads checked at commit as CP-019's pessimistic locks behave). X read shard 5
/// locked while absent, so its commit conflicts and the retry sees Y's write: X frees nothing more and the sum stays at
/// 0. Before H1, X locked only the shards present, committed shard 3 = -10 beside Y's -10, and the sum went to -10.
#[test]
fn s419a_h1_c_two_concurrent_deletes_on_absent_shards_never_take_the_sum_below_zero() {
    use crate::pipeline::publication::tests::Rows;
    let (twin, tctx, tb, _, y) = race_fixture();
    delete_of(&twin, &tctx, &y, 0xD5, true).unwrap();
    assert_eq!(sum_of(&twin, &tctx, tb), 0);
    let y_rows: Vec<(Vec<u8>, Vec<u8>)> = twin
        .0
        .lock()
        .unwrap()
        .applied
        .last()
        .unwrap()
        .iter()
        .filter(|(k, _)| family(k) == "UsageCounterShard")
        .cloned()
        .collect();
    assert_eq!(y_rows.len(), 1, "Y writes its own shard 5 only");
    let (md, ctx, b, x, _) = race_fixture();
    assert!(shards_of(&md, &ctx, b).iter().all(|s| s.0 != 3 && s.0 != 5));
    let first = {
        let mut s = md.0.lock().unwrap();
        s.locked_reads_conflict = true;
        let first = s.commits + 1;
        let mut pending = Some(y_rows);
        s.before_commit = Some(Box::new(move |n: usize, rows: &mut Rows| {
            if n == first
                && let Some(ys) = pending.take()
            {
                for (key, body) in ys {
                    let rev = rows.get(&key).map_or(1, |(_, r)| r + 1);
                    rows.insert(key, (body, rev));
                }
            }
        }));
        first
    };
    delete_of(&md, &ctx, &x, 0xD3, true).unwrap();
    assert!(
        md.0.lock().unwrap().commits > first,
        "X's first commit conflicted on the shard Y wrote and was retried"
    );
    assert_eq!(sum_of(&md, &ctx, b), 0, "never below zero");
}

/// S4.19 PR-A, SEAM-21 owner nv-stx8's amended (3) (e) ALLOW, with (a): a metered bucket (shard 0 coverage
/// SINCE_CREATE) holding 60 bytes published while metering was off. Their metered DELETE succeeds, the sum stays at 0
/// and coverage drops to partial. Counted writes and frees after that never bring SINCE_CREATE back (coverage drops one
/// way). The bucket still takes a limit: with `Max(100)` set, a 30-byte PUT is reserved, published and counted on shard
/// 0, and an 80-byte one is refused `ADM_QUOTA_EXCEEDED` at W1.
#[test]
fn s419a_e_an_uncounted_delete_succeeds_at_zero_partial_and_the_bucket_still_takes_a_limit() {
    let (md, ctx, b) = unlimited();
    plant_shard(&md, &ctx, b, 0, 0, COVERAGE_SINCE_CREATE);
    let c = Case::new(0x11, 0x61, &[60]);
    put(&md, &ctx, &c, RES);
    assert_eq!(sum_of(&md, &ctx, b), 0, "published with metering off");
    delete_of(&md, &ctx, &c, 0xD4, true).unwrap();
    assert_eq!(sum_of(&md, &ctx, b), 0, "never below zero");
    assert_eq!(
        shards_of(&md, &ctx, b)[0].2,
        COVERAGE_UNKNOWN,
        "coverage partial"
    );
    // (a) one way: a counted PUT and its DELETE (both within the sum) leave coverage partial
    let k = case_at(0x12, b"k", 10);
    put_on(&md, &ctx, &k, [0x52; 16]);
    assert_eq!(sum_of(&md, &ctx, b), 10);
    delete_of(&md, &ctx, &k, 0xD2, true).unwrap();
    assert_eq!(sum_of(&md, &ctx, b), 0);
    assert!(
        shards_of(&md, &ctx, b)
            .iter()
            .all(|s| s.2 != COVERAGE_SINCE_CREATE),
        "{:?}",
        shards_of(&md, &ctx, b)
    );
    // the bucket still takes a limit, and the limited path counts and refuses as before
    seed_limit(&md, &ctx, b, LimitValue::Max(100));
    let fits = case_at(0x13, b"fits", 30);
    assert_eq!(
        put_on(&md, &ctx, &fits, [0x53; 16]),
        Some(reserved([0x53; 16], 30, 100))
    );
    assert_eq!(shard(&md, &ctx, b), Some((30, 0)));
    let over = case_at(0x14, b"over", 80);
    let e = w1(&md, &ctx, &over, [0x54; 16], 0, false).unwrap_err();
    assert_eq!(e.code(), adm::ADM_QUOTA_EXCEEDED);
}

/// S4.19 PR-A, SEAM-21 owner nv-stx8's amended (3): a negative sum found by a metered DELETE (a legacy or corrupt
/// counter) is repaired to 0 in the DELETE's own transaction and the bucket marked uncounted, never refused and never
/// left below zero. DENY half: a counted bucket (coverage SINCE_CREATE) loses its exact count. PRESERVE half: an already
/// uncounted bucket is repaired the same way and stays uncounted.
#[test]
fn s419a_e_a_negative_sum_found_by_a_delete_is_repaired_to_zero_and_uncounted() {
    for coverage in [COVERAGE_SINCE_CREATE, COVERAGE_UNKNOWN] {
        let (md, ctx, b) = unlimited();
        plant_shard(&md, &ctx, b, 0, 0, coverage);
        plant_shard(&md, &ctx, b, 6, -9, COVERAGE_UNKNOWN);
        let c = Case::new(0x11, 0x61, &[60]);
        put(&md, &ctx, &c, RES);
        assert_eq!(sum_of(&md, &ctx, b), -9);
        delete_of(&md, &ctx, &c, 0xD4, true).unwrap();
        assert_eq!(sum_of(&md, &ctx, b), 0, "repaired to zero ({coverage})");
        assert_eq!(
            shards_of(&md, &ctx, b)[0].2,
            COVERAGE_UNKNOWN,
            "uncounted ({coverage})"
        );
    }
}

/// S4.19 PR-A, SEAM-21 owner nv-stx8's amended (3) (c). DENY: a DELETE whose locked counter-shard read conflicts on
/// every attempt (another transaction holds an absent shard's lock) is retried within the bounded budget
/// ([`PUBLISH_CONFLICT_RETRIES`]) and ends `IO_PUBLISH_CONFLICT` (kind overloaded, retry backoff, effect none: S3 503
/// SlowDown) with no commit and nothing written: the object is never removed without its decrement. ALLOW: a counter
/// write landing between the DELETE's locked reads and its commit (a concurrent counted write on that absent shard)
/// conflicts the commit; the retry re-reads the sum and commits the emptied head and the decrement in ONE
/// transaction. (M32) The bucket is uncounted (shard 0 coverage UNKNOWN), so the DELETE takes the slow path whose
/// locked reads this test exercises; before M32 it was SINCE_CREATE, where the DELETE now takes the fast path and locks
/// no shard at all (`m32_a_*`).
#[test]
fn s419a_c_a_counter_conflict_on_delete_retries_then_slows_down_never_deleting_without_the_decrement()
 {
    use crate::pipeline::publication::tests::Rows;
    let (md, ctx, b) = unlimited();
    plant_shard(&md, &ctx, b, 0, 0, COVERAGE_UNKNOWN);
    let k = case_at(0x12, b"k", 10);
    put_on(&md, &ctx, &k, [0x52; 16]);
    assert_eq!(sum_of(&md, &ctx, b), 10);
    let shard5 = UsageCounterShardKey::bucket(b, DIMENSION, 5)
        .encode(&scope(&ctx))
        .unwrap();
    let (rows, begins, commits) = {
        let mut s = md.0.lock().unwrap();
        s.held.insert(shard5.clone());
        (s.rows.clone(), s.begins, s.commits)
    };
    let e = delete_of(&md, &ctx, &k, 0xD3, true).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::io::IO_PUBLISH_CONFLICT);
    assert_eq!(e.kind(), nv_stx_errors::ErrorKind::Overloaded);
    assert_eq!(e.retry(), nv_stx_errors::RetryClass::Backoff);
    assert_eq!(e.effect(), nv_stx_errors::Effect::None);
    {
        let mut s = md.0.lock().unwrap();
        assert_eq!(
            s.begins - begins,
            usize::try_from(PUBLISH_CONFLICT_RETRIES).unwrap() + 1,
            "bounded retries"
        );
        assert_eq!(s.commits, commits, "no attempt reached its commit");
        assert_eq!(s.rows, rows, "nothing removed, nothing freed");
        s.held.remove(&shard5);
    }
    // ALLOW: the holder lets go; a counted write of 4 bytes on shard 5 lands between the reads and the first commit
    let mut body = Vec::new();
    UsageCounterShard {
        scope_kind: SCOPE_KIND_BUCKET,
        scope_id: b.as_bytes().to_vec(),
        dimension: u32::from(DIMENSION),
        shard: 5,
        committed: 4,
        ..UsageCounterShard::default()
    }
    .encode_body(&mut body)
    .unwrap();
    let first = {
        let mut s = md.0.lock().unwrap();
        s.locked_reads_conflict = true;
        let first = s.commits + 1;
        let mut pending = Some((shard5, body));
        s.before_commit = Some(Box::new(move |n: usize, rows: &mut Rows| {
            if n == first
                && let Some((key, body)) = pending.take()
            {
                rows.insert(key, (body, 1));
            }
        }));
        first
    };
    delete_of(&md, &ctx, &k, 0xD3, true).unwrap();
    let s = md.0.lock().unwrap();
    assert_eq!(s.commits, first + 1, "one conflicted commit, one retry");
    let families: Vec<&str> = s
        .applied
        .last()
        .unwrap()
        .iter()
        .map(|(k, _)| family(k))
        .collect();
    assert!(
        families.contains(&"ObjectHead") && families.contains(&"UsageCounterShard"),
        "the emptied head and the decrement commit together: {families:?}"
    );
    drop(s);
    assert!(
        read::<ObjectHead>(
            &md,
            &ctx,
            &ObjectHeadKey {
                bucket: b,
                key: k.put.key.clone()
            }
        )
        .is_some_and(|h| h.record.current.is_empty())
    );
    assert_eq!(
        sum_of(&md, &ctx, b),
        4,
        "10 + 4 - 10: the retry re-read the sum"
    );
    assert_eq!(
        shards_of(&md, &ctx, b)[0],
        (0, 0, COVERAGE_UNKNOWN, false),
        "no clamp wrote shard 0"
    );
}

/// S4.19 PR-A, MED-3 (rolling upgrade): a limited bucket's PUT and DELETE with metering off write every shard as v1,
/// body bytes equal to the v1 writer's (the oracle: the proto3 wire hand-encoded from `usage-counter-shard.v1.proto`
/// for the emptied shard 0, and the v1 reader's rules for every write). v2 appears only with a v2 field: a metered
/// unlimited bucket's positive shard is still v1, its negative one (a DELETE on another shard) is v2.
#[test]
fn s419a_med3_shards_are_written_as_v1_unless_a_v2_field_is_set() {
    use nv_stx_metadata::records::quota::{
        USAGE_COUNTER_SHARD_SCHEMA_V1, USAGE_COUNTER_SHARD_SCHEMA_VERSION,
    };
    let (md, ctx, b) = limited(100);
    let c = Case::new(0x11, 0x61, &[60]);
    put(&md, &ctx, &c, RES);
    delete_of(&md, &ctx, &c, 0xD5, false).unwrap();
    let written: Vec<Vec<u8>> =
        md.0.lock()
            .unwrap()
            .applied
            .iter()
            .flatten()
            .filter(|(k, _)| family(k) == "UsageCounterShard")
            .map(|(_, body)| body.clone())
            .collect();
    assert_eq!(written.len(), 3, "W1, E8 and the DELETE each write shard 0");
    for body in &written {
        let s = <UsageCounterShard as Record>::decode_body(body, USAGE_COUNTER_SHARD_SCHEMA_V1)
            .unwrap();
        assert_eq!(
            <UsageCounterShard as Record>::schema_version(&s),
            USAGE_COUNTER_SHARD_SCHEMA_V1
        );
    }
    let mut v1 = vec![0x08, 0x04, 0x12, 0x10];
    v1.extend_from_slice(b.as_bytes());
    v1.extend_from_slice(&[0x18, 0x04]);
    assert_eq!(written.last().unwrap(), &v1, "the emptied shard 0, as v1");
    // metering on, unlimited: the PUT's +60 is its UsageDelta row; the fold moves it to shard 0 (+60, v1); the DELETE
    // (commit 0xD1.., shard 1) holds -60 (v2)
    let (md, ctx, b) = unlimited();
    let c = Case::new(0x11, 0x61, &[60]);
    put_on(&md, &ctx, &c, RES);
    assert_eq!(deltas_of(&md, &ctx, b), vec![(c.commit, 60)]);
    assert_eq!(fold(&md, &ctx, 0xF1).folded, 1);
    assert_eq!(metered_shard(CommitId::from_bytes([0xD1; 16]).unwrap()), 1);
    delete_of(&md, &ctx, &c, 0xD1, true).unwrap();
    let version = |shard: u16| {
        let s = read::<UsageCounterShard>(
            &md,
            &ctx,
            &UsageCounterShardKey::bucket(b, DIMENSION, shard),
        )
        .unwrap();
        <UsageCounterShard as Record>::schema_version(&s.record)
    };
    assert_eq!(version(0), USAGE_COUNTER_SHARD_SCHEMA_V1, "the fold's +60");
    assert_eq!(
        version(1),
        USAGE_COUNTER_SHARD_SCHEMA_VERSION,
        "the DELETE's -60"
    );
    assert_eq!(sum_of(&md, &ctx, b), 0);
}

/// S4.19 PR-A ALLOW: with metering on, an unlimited bucket's multipart Complete counts the assembled length once
/// ((metering-on follow-up) as its commit's own UsageDelta row, no shard written); DENY pair: with metering off it
/// writes no usage row.
#[test]
fn s419a_a_metered_complete_counts_the_assembly() {
    use crate::pipeline::multipart::MIN_PART_SIZE;
    use crate::pipeline::multipart::tests::{E1, E2, complete, complete_metered, two_parts};
    use crate::pipeline::publication::tests::KEY;
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let b = bucket_ctx().bucket;
    complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5).unwrap();
    assert_eq!(quota_rows(&md), 0, "metering off: no usage row");
    let md = Mem::default();
    two_parts(&md, &ctx);
    complete_metered(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5).unwrap();
    let len = i64::try_from(MIN_PART_SIZE + 7).unwrap();
    assert_eq!(shards_of(&md, &ctx, b), vec![]);
    assert_eq!(
        deltas_of(&md, &ctx, b),
        vec![(CommitId::from_bytes([0xC5; 16]).unwrap(), len)]
    );
}

// S4.19 metering-on follow-up (XO GO, SEAM-21 owner nv-stx8's C1-C5 of 19 November 2026): insert-only usage deltas.

/// One storage fold pass over `ctx`'s namespace under the reclaimer's maintenance scope; each fold's marker a fresh
/// CommitId tagged `tag` (one tag per call, so two passes never share a marker).
fn fold(md: &Mem, ctx: &RequestContext, tag: u8) -> FoldPass {
    let mut n = 0u8;
    block_on(fold_deltas(
        md,
        &MetadataScope::for_maintenance(ctx, ctx.deadline()),
        move || {
            n += 1;
            Ok(txn_commit([tag; 16], n))
        },
    ))
    .unwrap()
}

/// Case `n` (< 32) of `len` bytes at key `name`: generation `0x20 + n`, its one record `[0x77; 15] ‖ n` (the shared
/// record numbering repeats every 16 generations; these tests publish up to 32 cases, each its own record).
fn case_n(n: u8, name: &[u8], len: u64) -> Case {
    let mut c = case_at(0x20 + n, name, len);
    let mut id = [0x77; 16];
    id[15] = n;
    c.receipts[0].record_id = nv_stx_types::id::RecordId::from_bytes(id).unwrap();
    c
}

/// Stores a UsageDelta `0x64` row of `bucket` for commit `[commit; 16]` holding `delta` (a late delta, C2).
fn plant_delta(md: &Mem, ctx: &RequestContext, bucket: BucketId, commit: u8, delta: i64) {
    let (k, body) = delta_row(
        ctx,
        bucket,
        CommitId::from_bytes([commit; 16]).unwrap(),
        delta,
    );
    md.0.lock().unwrap().rows.insert(k, (body, 1));
}

/// A UsageDelta row (key, body) as a metered growth of `commit` writes it.
fn delta_row(
    ctx: &RequestContext,
    bucket: BucketId,
    commit: CommitId,
    delta: i64,
) -> (Vec<u8>, Vec<u8>) {
    let body = UsageDelta {
        scope_kind: SCOPE_KIND_BUCKET,
        scope_id: bucket.as_bytes().to_vec(),
        dimension: u32::from(DIMENSION),
        commit_id: commit.as_bytes().to_vec(),
        delta,
    };
    let mut b = Vec::new();
    body.encode_body(&mut b).unwrap();
    (delta_key(bucket, commit).encode(&scope(ctx)).unwrap(), b)
}

/// T1 ALLOW (the measured fix): with metering on, each of 32 publications of one unlimited bucket writes exactly ONE
/// UsageDelta row, keyed by its own commit, and reads or writes no UsageCounterShard `0x61` row, so none locks a
/// counter. Every commit runs with another publication's delta landing between its reads and its commit (the double's
/// `before_commit`, locked reads checked at commit as CP-019's pessimistic locks behave): all 32 commit on their first
/// attempt, zero conflicts, and Σ(shards + deltas) is exactly the bytes published.
#[test]
fn s419_t1_growth_writes_one_delta_and_32_publications_of_one_bucket_never_conflict() {
    use crate::pipeline::publication::tests::Rows;
    let (md, ctx, b) = unlimited();
    // the concurrent publications' rows, one per commit of this test (commit numbers are 1-based)
    let foreign: Vec<(Vec<u8>, Vec<u8>)> = (0..64u8)
        .map(|i| {
            let mut c = [0xEE; 16];
            c[15] = i;
            delta_row(&ctx, b, CommitId::from_bytes(c).unwrap(), 7)
        })
        .collect();
    let commits_before = {
        let mut s = md.0.lock().unwrap();
        s.locked_reads_conflict = true;
        let mut rows = foreign.clone().into_iter();
        s.before_commit = Some(Box::new(move |_: usize, r: &mut Rows| {
            if let Some((k, body)) = rows.next() {
                r.insert(k, (body, 1));
            }
        }));
        s.commits
    };
    let mut want = 0i64;
    for i in 0..32u8 {
        let c = case_n(i, format!("k{i}").as_bytes(), 100 + u64::from(i));
        put_on(&md, &ctx, &c, [0x30 + i; 16]);
        want += 100 + i64::from(i);
        let s = md.0.lock().unwrap();
        let last = s.applied.last().unwrap();
        let delta_keys: Vec<&Vec<u8>> = last
            .iter()
            .filter(|(k, _)| family(k) == "UsageDelta")
            .map(|(k, _)| k)
            .collect();
        assert_eq!(
            delta_keys,
            vec![&delta_key(b, c.commit).encode(&scope(&ctx)).unwrap()],
            "one delta, its own commit's"
        );
        assert!(
            last.iter().all(|(k, _)| family(k) != "UsageCounterShard"),
            "no 0x61 write"
        );
    }
    let s = md.0.lock().unwrap();
    assert_eq!(
        s.commits - commits_before,
        32,
        "zero conflicts: one commit each"
    );
    assert!(
        s.reads_of.keys().all(|k| family(k) != "UsageCounterShard"),
        "no 0x61 read"
    );
    let landed = s.commits - commits_before;
    drop(s);
    assert_eq!(
        sum_of(&md, &ctx, b),
        want + 7 * i64::try_from(landed).unwrap(),
        "Σ(shards + deltas) exact: the 32 PUTs and every concurrent delta"
    );
    assert_eq!(shards_of(&md, &ctx, b), vec![]);
}

/// T2 (C3, crash safety): a fold that dies before its commit (the double loses the commit's marker write: nothing is
/// applied) changes nothing: the deltas are all there and the sum is exact. A full fold then moves every delta into
/// shard 0 once: the rows are gone, shard 0 carries their sum (coverage kept), the sum is unchanged, and a second pass
/// folds nothing. A reader during a fold never double counts: a DELETE whose reads ran before a fold that lands
/// before its commit conflicts on the rows and shard it read locked, and its retry frees against the folded shard.
#[test]
fn s419_t2_a_dead_fold_changes_nothing_and_a_full_fold_moves_every_delta_once() {
    use crate::pipeline::publication::tests::Rows;
    let (md, ctx, b) = unlimited();
    plant_shard(&md, &ctx, b, 0, 0, COVERAGE_SINCE_CREATE);
    for (i, len) in [10u64, 20, 30].into_iter().enumerate() {
        let i = u8::try_from(i).unwrap();
        put_on(
            &md,
            &ctx,
            &case_at(0x20 + i, &[b'a' + i], len),
            [0x30 + i; 16],
        );
    }
    assert_eq!(deltas_of(&md, &ctx, b).len(), 3);
    assert_eq!(sum_of(&md, &ctx, b), 60);
    // the fold dies at its commit: nothing applied
    let rows = {
        let mut s = md.0.lock().unwrap();
        let next = s.commits + 1;
        s.fail_marker_on.insert(next);
        s.rows.clone()
    };
    let dead = fold(&md, &ctx, 0xF1);
    assert_eq!((dead.folded, dead.failed, dead.scanned), (0, 1, 3));
    assert_eq!(
        md.0.lock().unwrap().rows,
        rows,
        "a dead fold changes nothing"
    );
    assert_eq!(sum_of(&md, &ctx, b), 60);
    // a full fold
    let full = fold(&md, &ctx, 0xF2);
    assert_eq!((full.folded, full.bytes, full.failed), (3, 60, 0));
    assert_eq!(deltas_of(&md, &ctx, b), vec![]);
    assert_eq!(
        shards_of(&md, &ctx, b),
        vec![(0, 60, COVERAGE_SINCE_CREATE, false)]
    );
    assert_eq!(sum_of(&md, &ctx, b), 60, "the fold never changes the sum");
    assert_eq!(fold(&md, &ctx, 0xF3).folded, 0, "nothing folded twice");
    // a reader during the fold: on a fresh bucket, a 10-byte DELETE (commit 0xD3.., shard 3) whose reads run before a
    // twin's fold of the one delta lands, and whose commit after it. (M32) Uncounted bucket (coverage UNKNOWN): the slow
    // path, its shards and the delta read locked, so its first commit conflicts and the retry frees against the folded
    // shard. Counted bucket (SINCE_CREATE, the M32 condition (3) DENY): the fast path reads nothing locked, so it commits
    // at once its own -10 row beside the folded shard: never lost, never counted twice, exact after the next fold.
    for coverage in [COVERAGE_UNKNOWN, COVERAGE_SINCE_CREATE] {
        let fast = coverage == COVERAGE_SINCE_CREATE;
        let (md, ctx, b) = unlimited();
        plant_shard(&md, &ctx, b, 0, 0, coverage);
        let k = case_at(0x30, b"k", 10);
        put_on(&md, &ctx, &k, [0x40; 16]);
        assert_eq!(sum_of(&md, &ctx, b), 10);
        let twin = Mem::default();
        twin.0.lock().unwrap().rows = md.0.lock().unwrap().rows.clone();
        assert_eq!(fold(&twin, &ctx, 0xF4).folded, 1);
        let folded: Rows = twin.0.lock().unwrap().rows.clone();
        let first = {
            let mut s = md.0.lock().unwrap();
            s.locked_reads_conflict = true;
            let first = s.commits + 1;
            let mut pending = Some(folded);
            s.before_commit = Some(Box::new(move |n: usize, r: &mut Rows| {
                if n == first
                    && let Some(f) = pending.take()
                {
                    *r = f;
                }
            }));
            first
        };
        delete_of(&md, &ctx, &k, 0xD3, true).unwrap();
        let commits = md.0.lock().unwrap().commits;
        let d3 = CommitId::from_bytes([0xD3; 16]).unwrap();
        if fast {
            assert_eq!(
                commits, first,
                "the fast path committed on its first attempt"
            );
            assert_eq!(deltas_of(&md, &ctx, b), vec![(d3, -10)]);
        } else {
            assert!(
                commits > first,
                "the DELETE's first commit conflicted on the folded rows and was retried"
            );
            assert_eq!(deltas_of(&md, &ctx, b), vec![]);
        }
        assert_eq!(sum_of(&md, &ctx, b), 0, "freed once, never counted twice");
        assert_eq!(
            shards_of(&md, &ctx, b)[0],
            (0, 10, coverage, false),
            "the fold's shard 0; no clamp"
        );
        // the next fold moves the -10 row (fast) or nothing (slow); the sum stays exact
        assert_eq!(fold(&md, &ctx, 0xF5).folded, usize::from(fast));
        assert_eq!(deltas_of(&md, &ctx, b), vec![]);
        assert_eq!(sum_of(&md, &ctx, b), 0);
    }
}

/// f7 hot row (nv-stx8 delgrp x86 run #346, bed Adn, cell O32: 9910 `MD_CONFLICT` on UsageCounterShard `0x61`, 997
/// DELETEs "still conflicting" at stage `quota_free`). The O32 bucket there was bed-seeded, and `bed_source::bucket_rows`
/// wrote no shard 0, so the fold created it with coverage unknown: `decrement_fast` stops at its M32 coverage gate and
/// every metered DELETE takes `decrement_unlimited`, all 8 metered shards read LOCKED, one hot row set. The fix is the
/// bed seed (cp-019 `bed_source::bucket_rows` now writes shard 0 with coverage SINCE_CREATE through CreateBucket's
/// `coverage_row`; asserted there, `bed_source_tests`), never a reorder of `decrement_fast` (rule (iii) before the gate
/// can free a bucket below zero: [`f7_an_uncounted_bucket_never_nets_a_free_below_zero_through_rule_iii`]).
///
/// object-io cannot link cp-019, so this test starts from the shard 0 the seed now writes (SINCE_CREATE; here holding
/// earlier objects' folded bytes, as Adn's OP0 rows were folded before O32). Another DELETE of the bucket in flight
/// holds the 8 shard rows locked (the double's `held`: a locked read is `MD_CONFLICT`, as CP-019 maps TiKV's
/// pessimistic-lock conflict). ALLOW: the seeded (SINCE_CREATE) bucket's DELETE commits through the fast path, locking
/// no `0x61` row. Intended contrast (the coverage gate kept): a genuinely uncounted bucket (coverage unknown) still
/// takes the locked slow path and, under that contention, is refused `IO_PUBLISH_CONFLICT`, nothing committed.
#[test]
fn f7_metered_delete_of_a_seeded_unlimited_bucket_locks_no_usage_shard() {
    for coverage in [COVERAGE_SINCE_CREATE, COVERAGE_UNKNOWN] {
        let (md, ctx, b) = unlimited();
        plant_shard(&md, &ctx, b, 0, 4_096, coverage);
        let k = case_at(0x30, b"k", 10);
        put_on(&md, &ctx, &k, [0x40; 16]);
        assert_eq!(
            deltas_of(&md, &ctx, b),
            vec![(k.commit, 10)],
            "the PUT's own unfolded row"
        );
        {
            let sc = scope(&ctx);
            let mut s = md.0.lock().unwrap();
            for shard in 0..METERED_SHARDS {
                s.held.insert(
                    UsageCounterShardKey::bucket(b, DIMENSION, shard)
                        .encode(&sc)
                        .unwrap(),
                );
            }
        }
        let out = delete_of(&md, &ctx, &k, 0xD3, true);
        if coverage == COVERAGE_SINCE_CREATE {
            out.expect("f7: the seeded bucket's metered DELETE locks no 0x61 shard");
            assert_eq!(sum_of(&md, &ctx, b), 4_096, "exactly its 10 bytes freed");
        } else {
            assert_eq!(
                out.unwrap_err().code(),
                nv_stx_errors::io::IO_PUBLISH_CONFLICT,
                "an uncounted bucket keeps the locked slow path (the M32 coverage gate)"
            );
            assert_eq!(sum_of(&md, &ctx, b), 4_096 + 10, "nothing committed");
        }
    }
}

/// Why rule (iii) must stay behind `decrement_fast`'s M32 coverage gate (SEAM-21 owner, 24 November 2026; pins the
/// order so a future reorder fails red). On an UNCOUNTED unlimited bucket (shard 0 never written: coverage unknown) the
/// bucket's Σ need not cover its objects: (1) X was written while metering was off (never counted), then a metered PUT
/// of V (L bytes) leaves Σ = its own unfolded row, `+L`; (2) a metered DELETE of X (L_x ≤ L) takes the slow path, sees
/// Σ = L ≥ L_x, does not clamp, and leaves Σ = L − L_x; (3) a metered DELETE of V. Rule (iii) alone would accept it (V's
/// own row `+L` covers L) and write `−L`, leaving Σ = −L_x. Behind the gate it takes the slow path's clamp, which frees
/// at most Σ: the bucket's sum never goes below 0 (here exactly 0).
#[test]
fn f7_an_uncounted_bucket_never_nets_a_free_below_zero_through_rule_iii() {
    let (md, ctx, b) = unlimited();
    let (l, l_x) = (100_i64, 40_i64);
    let x = case_at(0x31, b"x", l_x.unsigned_abs());
    // X published with metering off: no usage row at all
    publish(&md, &ctx, &x, None).unwrap();
    assert_eq!(sum_of(&md, &ctx, b), 0, "X was never counted");
    let v = case_at(0x32, b"v", l.unsigned_abs());
    put_on(&md, &ctx, &v, [0x42; 16]);
    assert_eq!(deltas_of(&md, &ctx, b), vec![(v.commit, l)], "(1) Σ = +L");
    assert!(
        shards_of(&md, &ctx, b).is_empty(),
        "uncounted: no shard 0, coverage unknown"
    );
    delete_of(&md, &ctx, &x, 0xD4, true).unwrap();
    assert_eq!(sum_of(&md, &ctx, b), l - l_x, "(2) Σ = L − L_x, no clamp");
    delete_of(&md, &ctx, &v, 0xD5, true).unwrap();
    let sum = sum_of(&md, &ctx, b);
    assert!(
        sum >= 0,
        "(3) a metered DELETE of V took Σ to {sum}: rule (iii) ran before the M32 coverage gate"
    );
    assert_eq!(sum, 0, "the slow path's clamp frees at most Σ");
}

/// T3 (C2): a PUT whose W1 and publication snapshot saw the bucket unlimited, still in flight when the bucket's limit
/// commits (the double's `before_commit` writes the limits document between its reads and its commit), lands its delta
/// after the limit: it is counted, nothing is lost, and the sum is exact. The limited bucket then exceeds its ceiling by
/// at most that in-flight PUT's size (the stated bound): the limited path counts the late delta, so the next growth is
/// refused (DENY); the fold moves the late delta into shard 0 (a limited bucket's too); a DELETE brings it back under,
/// and growth that fits is admitted again (ALLOW).
#[test]
fn s419_t3_c2_a_late_delta_after_a_limit_is_counted_and_overshoots_by_at_most_its_size() {
    use crate::pipeline::publication::tests::Rows;
    let (md, ctx, b) = unlimited();
    put_on(&md, &ctx, &case_at(0x20, b"a", 90), [0x30; 16]);
    assert_eq!(fold(&md, &ctx, 0xF1).folded, 1);
    // the in-flight PUT: W1 saw an unlimited bucket; the limit Max(100) commits before its publication does
    let p = case_at(0x21, b"p", 60);
    assert_eq!(w1(&md, &ctx, &p, [0x31; 16], 0, false).unwrap(), None);
    let (lk, lbody) = limit_row(&ctx, b, LimitValue::Max(100));
    {
        let mut s = md.0.lock().unwrap();
        let first = s.commits + 1;
        let mut pending = Some((lk, lbody));
        s.before_commit = Some(Box::new(move |n: usize, r: &mut Rows| {
            if n == first
                && let Some((k, body)) = pending.take()
            {
                r.insert(k, (body, 1));
            }
        }));
    }
    publish_on(&md, &ctx, &p, None).unwrap();
    assert_eq!(
        deltas_of(&md, &ctx, b),
        vec![(p.commit, 60)],
        "the late delta"
    );
    assert_eq!(sum_of(&md, &ctx, b), 150, "counted, nothing lost");
    let overshoot = sum_of(&md, &ctx, b) - 100;
    assert!(
        overshoot > 0 && overshoot <= 60,
        "within the in-flight PUT's size"
    );
    // DENY: the limited path counts the late delta
    let e = w1(&md, &ctx, &case_at(0x22, b"q", 1), [0x32; 16], 0, false).unwrap_err();
    assert_eq!(e.code(), adm::ADM_QUOTA_EXCEEDED);
    // the fold moves the late delta into shard 0
    assert_eq!(fold(&md, &ctx, 0xF2).folded, 1);
    assert_eq!(
        shards_of(&md, &ctx, b),
        vec![(0, 150, COVERAGE_UNKNOWN, false)]
    );
    assert_eq!(deltas_of(&md, &ctx, b), vec![]);
    // a DELETE of the late PUT frees on shard 0; a 10-byte PUT fits again (ALLOW)
    delete_of(&md, &ctx, &p, 0xD5, true).unwrap();
    assert_eq!(sum_of(&md, &ctx, b), 90);
    let fits = case_at(0x23, b"r", 10);
    assert_eq!(
        put_on(&md, &ctx, &fits, [0x33; 16]),
        Some(reserved([0x33; 16], 10, 100))
    );
    assert_eq!(sum_of(&md, &ctx, b), 100);
}

/// T4 (C1 constraint (1)): a limited bucket `Max(410)` holding 100 bytes of unfolded late deltas. 32 PUTs of 10 bytes
/// (c32: their W1s serialize on shard 0's lock, then on the deltas read locked behind it) are admitted up to the cap
/// and no further: the 31st lands exactly at 410 (ALLOW, just under the cap before it), the 32nd is refused
/// `ADM_QUOTA_EXCEEDED` with nothing written (DENY). Shard 0 alone (310 reserved) would have admitted it: the deltas
/// are what the ceiling check counts.
#[test]
fn s419_t4_c1_the_limited_path_counts_unfolded_deltas_at_the_cap() {
    let (md, ctx, b) = limited(410);
    plant_delta(&md, &ctx, b, 0xA1, 60);
    plant_delta(&md, &ctx, b, 0xA2, 40);
    let mut admitted = Vec::new();
    for i in 0..31u8 {
        let c = case_n(i, format!("k{i}").as_bytes(), 10);
        let q = w1(&md, &ctx, &c, [0x30 + i; 16], 0, false).unwrap();
        assert_eq!(q, Some(reserved([0x30 + i; 16], 10, 410)), "PUT {i} fits");
        admitted.push((c, q));
    }
    assert_eq!(
        shard(&md, &ctx, b),
        Some((0, 310)),
        "reserved 310, beside 100 in deltas"
    );
    let rows = md.0.lock().unwrap().rows.clone();
    let last = case_n(31, b"last", 10);
    let e = w1(&md, &ctx, &last, [0x4F; 16], 0, false).unwrap_err();
    assert_eq!(e.code(), adm::ADM_QUOTA_EXCEEDED, "at the cap");
    assert_eq!(md.0.lock().unwrap().rows, rows, "nothing written");
    // the admitted 31 publish (E8 converts on shard 0 beside the deltas), and the sum is exact at the cap
    for (c, q) in &admitted {
        publish_on(&md, &ctx, c, *q).unwrap();
    }
    assert_eq!(shard(&md, &ctx, b), Some((310, 0)));
    assert_eq!(sum_of(&md, &ctx, b), 410);
    let e = w1(&md, &ctx, &last, [0x4F; 16], 0, false).unwrap_err();
    assert_eq!(
        e.code(),
        adm::ADM_QUOTA_EXCEEDED,
        "still at the cap after E8"
    );
}

/// Pilot review HIGH (C1, constraint (1)): a limited bucket whose unfolded deltas are longer than one locked read
/// (`DELTA_READ_PAGES` x `DELTA_PAGE` rows) is never checked against its ceiling on a partial sum. DENY: its W1 is
/// refused `ADM_RATE_LIMITED` (retryable) with nothing written, although the rows read alone are far under the cap.
/// ALLOW: after one fold pass drained them into shard 0, the same PUT is admitted and the sum is exact.
#[test]
fn s419_a_limited_bucket_with_a_backlog_past_one_read_refuses_until_the_fold_drains_it() {
    let rows_over =
        usage_deltas::DELTA_READ_PAGES * usize::try_from(usage_deltas::DELTA_PAGE).unwrap() + 1;
    let (md, ctx, b) = limited(1_000_000);
    for i in 0..rows_over {
        let mut id = [0xD0; 16];
        id[14..].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
        let (k, body) = delta_row(&ctx, b, CommitId::from_bytes(id).unwrap(), 1);
        md.0.lock().unwrap().rows.insert(k, (body, 1));
    }
    let before = md.0.lock().unwrap().rows.clone();
    let c = case_n(0, b"after-backlog", 10);
    let e = w1(&md, &ctx, &c, [0x30; 16], 0, false).unwrap_err();
    assert_eq!(
        e.code(),
        adm::ADM_RATE_LIMITED,
        "a partial sum is never checked"
    );
    assert_eq!(md.0.lock().unwrap().rows, before, "nothing written");
    fold(&md, &ctx, 0xE1);
    assert!(
        deltas_of(&md, &ctx, b).is_empty(),
        "one pass drains the backlog"
    );
    assert_eq!(sum_of(&md, &ctx, b), i64::try_from(rows_over).unwrap());
    let q = w1(&md, &ctx, &c, [0x30; 16], 0, false).unwrap();
    assert!(q.is_some(), "admitted once the deltas are folded");
}

/// T5 (C1, the decrement clamp): an unlimited, counted bucket (shard 0 coverage SINCE_CREATE) whose counted bytes are
/// all unfolded deltas. ALLOW: a DELETE of a counted object frees it exactly against the deltas (no clamp, coverage
/// kept); (M32) the shards plus a complete delta read cover it, so it is the fast path's one -60 row (before M32 it
/// wrote no delta and freed on shard 3). DENY pair: a DELETE of bytes stored while metering was off is not covered, so
/// the slow path's clamp, whose sum counts the deltas (the -60 row included), frees only what the shards and deltas
/// hold, the sum stops at zero and coverage drops (uncounted, never silently exact).
#[test]
fn s419_t5_the_decrement_clamp_counts_the_deltas() {
    let (md, ctx, b) = unlimited();
    plant_shard(&md, &ctx, b, 0, 0, COVERAGE_SINCE_CREATE);
    let a = case_at(0x20, b"a", 60);
    put_on(&md, &ctx, &a, [0x30; 16]);
    put_on(&md, &ctx, &case_at(0x21, b"b", 15), [0x31; 16]);
    assert_eq!(sum_of(&md, &ctx, b), 75);
    delete_of(&md, &ctx, &a, 0xD3, true).unwrap();
    assert_eq!(sum_of(&md, &ctx, b), 15, "freed exactly");
    assert_eq!(
        shards_of(&md, &ctx, b)[0].2,
        COVERAGE_SINCE_CREATE,
        "no clamp"
    );
    assert_eq!(
        deltas_of(&md, &ctx, b).len(),
        3,
        "(M32) the decrement is its own negative row"
    );
    assert!(deltas_of(&md, &ctx, b).contains(&(CommitId::from_bytes([0xD3; 16]).unwrap(), -60)));
    // DENY pair: 40 uncounted bytes (metering off) freed past the sum
    let u = case_at(0x22, b"u", 40);
    put(&md, &ctx, &u, [0x32; 16]);
    delete_of(&md, &ctx, &u, 0xD4, true).unwrap();
    assert_eq!(sum_of(&md, &ctx, b), 0, "never below zero");
    assert_eq!(
        shards_of(&md, &ctx, b)[0].2,
        COVERAGE_UNKNOWN,
        "coverage dropped"
    );
    // the fold leaves the sum where it is (the -60 row folded with the growth rows)
    assert_eq!(fold(&md, &ctx, 0xF1).folded, 3);
    assert_eq!(sum_of(&md, &ctx, b), 0);
}

// M32 (SEAM-21 owner ruling, nv-stx8, 21 Nov 2026 (M32, signed UsageDelta)): a metered decrement of an exactly counted
// unlimited bucket is its own negative UsageDelta row, behind an unlocked pre-check.

/// The rows of family `fam` the last applied commit wrote, as (key, body).
fn last_wrote(md: &Mem, fam: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    md.0.lock()
        .unwrap()
        .applied
        .last()
        .unwrap()
        .iter()
        .filter(|(k, _)| family(k) == fam)
        .cloned()
        .collect()
}

/// The `delta` of a UsageDelta body.
fn delta_in(body: &[u8]) -> i64 {
    <UsageDelta as Record>::decode_body(body, <UsageDelta as Record>::SCHEMA_VERSION)
        .unwrap()
        .delta
}

/// Asserts the last applied commit wrote exactly ONE UsageDelta row, `bucket`'s of `commit` holding `delta`, and no
/// UsageCounterShard row: the fast path.
fn assert_fast(md: &Mem, ctx: &RequestContext, bucket: BucketId, commit: CommitId, delta: i64) {
    let rows = last_wrote(md, "UsageDelta");
    assert_eq!(rows.len(), 1, "exactly one 0x64 row");
    assert_eq!(
        rows[0].0,
        delta_key(bucket, commit).encode(&scope(ctx)).unwrap()
    );
    assert_eq!(delta_in(&rows[0].1), delta);
    assert!(
        last_wrote(md, "UsageCounterShard").is_empty(),
        "no 0x61 write"
    );
}

/// Asserts the last applied commit wrote no UsageDelta row and at least one UsageCounterShard row: the slow path.
fn assert_slow(md: &Mem) {
    assert!(last_wrote(md, "UsageDelta").is_empty(), "no 0x64 row");
    assert!(
        !last_wrote(md, "UsageCounterShard").is_empty(),
        "the shard clamp"
    );
}

/// Every metered shard key of `bucket` (0..8, present or not) held locked by other transactions (as c32 DELETEs of the
/// bucket held them on main): a LOCKED read of any of them is `MD_CONFLICT` in the double, as in CP-019.
fn hold_shards(md: &Mem, ctx: &RequestContext, bucket: BucketId) {
    let mut s = md.0.lock().unwrap();
    for shard in 0..METERED_SHARDS {
        let k = UsageCounterShardKey::bucket(bucket, DIMENSION, shard);
        s.held.insert(k.encode(&scope(ctx)).unwrap());
    }
}

/// One partial fold: the first `n` of `bucket`'s delta rows (key order) folded in ONE transaction, as the reclaimer's
/// per-bucket group is (`fold_group`).
fn fold_some(md: &Mem, ctx: &RequestContext, bucket: BucketId, n: usize, tag: u8) -> usize {
    let keys: Vec<UsageDeltaKey> = deltas_of(md, ctx, bucket)
        .iter()
        .take(n)
        .map(|(c, _)| delta_key(bucket, *c))
        .collect();
    block_on(fold_group(
        md,
        &MetadataScope::for_maintenance(ctx, ctx.deadline()),
        bucket,
        DIMENSION,
        &keys,
        txn_commit([tag; 16], 1),
    ))
    .unwrap()
    .rows
}

/// An exactly counted unlimited bucket: shard 0 present with coverage SINCE_CREATE (a bucket created with metering on).
fn counted() -> (Mem, std::sync::Arc<RequestContext>, BucketId) {
    let (md, ctx, b) = unlimited();
    plant_shard(&md, &ctx, b, 0, 0, COVERAGE_SINCE_CREATE);
    (md, ctx, b)
}

/// M32 test 1 (red on main, green on the fix). ALLOW: a metered DELETE of a counted 60-byte object in a counted
/// unlimited bucket, while other transactions hold ALL 8 shard keys locked (the c32 contention), commits on its first
/// attempt and writes exactly ONE UsageDelta row of -60 keyed by its own CommitId and no UsageCounterShard row. Two
/// pre-check passes: (i) the shards alone cover it (after a fold); (iii) its version's own +60 row covers it (unfolded;
/// rule (ii), a complete read, is exercised by the overwrite test below, which has no rule (iii)). On main the DELETE
/// read the 8 shards locked, met the held locks and ended `IO_PUBLISH_CONFLICT`.
#[test]
fn m32_a_a_covered_metered_delete_locks_no_shard_and_writes_one_negative_row() {
    for folded in [true, false] {
        let (md, ctx, b) = counted();
        let a = case_at(0x20, b"a", 60);
        put_on(&md, &ctx, &a, [0x30; 16]);
        put_on(&md, &ctx, &case_at(0x21, b"b", 5), [0x31; 16]);
        if folded {
            assert_eq!(fold(&md, &ctx, 0xF1).folded, 2);
            assert_eq!(
                shards_of(&md, &ctx, b)[0].1,
                65,
                "the shards alone cover it"
            );
        }
        hold_shards(&md, &ctx, b);
        let before = md.0.lock().unwrap().commits;
        delete_of(&md, &ctx, &a, 0xD3, true).unwrap();
        assert_eq!(
            md.0.lock().unwrap().commits,
            before + 1,
            "first attempt ({folded})"
        );
        let d3 = CommitId::from_bytes([0xD3; 16]).unwrap();
        assert_fast(&md, &ctx, b, d3, -60);
        assert_eq!(sum_of(&md, &ctx, b), 5, "freed exactly ({folded})");
        assert_eq!(shards_of(&md, &ctx, b)[0].2, COVERAGE_SINCE_CREATE);
    }
}

/// M32 test 1, the overwrite-smaller path (red on main, green on the fix): an unversioned overwrite of a counted
/// 100-byte object by a 40-byte one (`count_in`, d = -60) with all 8 shard keys held by other transactions commits and
/// writes exactly ONE UsageDelta row of -60 keyed by the overwrite's own CommitId, and no UsageCounterShard row. On main
/// it went through the 8-shard locked decrement and its publication ran out of conflict retries.
#[test]
fn m32_a_a_covered_overwrite_by_a_smaller_object_locks_no_shard_and_writes_one_negative_row() {
    let (md, ctx, b) = counted();
    put_on(&md, &ctx, &case_at(0x20, b"k", 100), [0x30; 16]);
    hold_shards(&md, &ctx, b);
    let c2 = case_at(0x21, b"k", 40);
    put_on(&md, &ctx, &c2, [0x31; 16]);
    assert_fast(&md, &ctx, b, c2.commit, -60);
    assert_eq!(sum_of(&md, &ctx, b), 40);
}

/// M32 owner condition (2) DENY: a DELETE that STARTS on a limited bucket never writes a UsageDelta row, with metering
/// on, and frees shard 0 exactly as with metering off (R1-R7, S = 1 untouched). The same for an explicitly `Disabled`
/// bucket (no usage row at all).
#[test]
fn m32_c2_a_delete_that_starts_on_a_limited_bucket_never_writes_a_delta_row() {
    let run = |on: bool| {
        let (md, ctx, b) = limited(100);
        let c = case_at(0x20, b"a", 60);
        let c2 = case_at(0x21, b"b", 30);
        if on {
            put_on(&md, &ctx, &c, RES);
            put_on(&md, &ctx, &c2, [0x52; 16]);
        } else {
            put(&md, &ctx, &c, RES);
            put(&md, &ctx, &c2, [0x52; 16]);
        }
        delete_of(&md, &ctx, &c2, 0xD5, on).unwrap();
        let wrote_delta =
            md.0.lock()
                .unwrap()
                .applied
                .iter()
                .flatten()
                .any(|(k, _)| family(k) == "UsageDelta");
        assert!(!wrote_delta, "no 0x64 row in any commit (metering {on})");
        assert_eq!(deltas_of(&md, &ctx, b), vec![]);
        shards_of(&md, &ctx, b)
    };
    assert_eq!(run(true), run(false));
    assert_eq!(run(true), vec![(0, 60, COVERAGE_UNKNOWN, false)]);
    let (md, ctx, b) = counted();
    seed_limit(&md, &ctx, b, LimitValue::Disabled);
    let c = case_at(0x20, b"a", 60);
    put_on(&md, &ctx, &c, RES);
    delete_of(&md, &ctx, &c, 0xD5, true).unwrap();
    assert_eq!(deltas_of(&md, &ctx, b), vec![]);
}

/// M32 test 3 (accounting exact): a deterministic interleave of metered PUT growth, metered DELETEs, unversioned
/// overwrites by smaller objects and partial fold passes on a counted unlimited bucket. Every decrement takes the fast
/// path (one negative row, no shard write), and after EVERY step Σ(shards) + Σ(deltas) equals the bytes of the live
/// objects (the oracle: a map of live lengths kept beside the store); a full fold leaves no row and the same sum.
#[test]
fn m32_b_the_sum_is_exact_after_every_step_of_an_interleave() {
    use std::collections::BTreeMap;
    let (md, ctx, b) = counted();
    let mut live: BTreeMap<&[u8], (Case, i64)> = BTreeMap::new();
    let check = |live: &BTreeMap<&[u8], (Case, i64)>, step: &str| {
        let want: i64 = live.values().map(|(_, l)| *l).sum();
        assert_eq!(sum_of(&md, &ctx, b), want, "after {step}");
    };
    let mut res = 0x30u8;
    let mut write =
        |live: &mut BTreeMap<&[u8], (Case, i64)>, generation: u8, name: &'static [u8], len: u64| {
            let c = case_at(generation, name, len);
            res += 1;
            put_on(&md, &ctx, &c, [res; 16]);
            let commit = c.commit;
            let len = i64::try_from(len).unwrap();
            let old = live.insert(name, (c, len));
            if let Some((_, old)) = old.filter(|(_, o)| *o > len) {
                assert_fast(&md, &ctx, b, commit, len - old);
            }
        };
    let delete = |live: &mut BTreeMap<&[u8], (Case, i64)>, name: &[u8], tag: u8| {
        let (c, len) = live.remove(name).unwrap();
        delete_of(&md, &ctx, &c, tag, true).unwrap();
        assert_fast(&md, &ctx, b, CommitId::from_bytes([tag; 16]).unwrap(), -len);
    };
    write(&mut live, 0x20, b"a", 100);
    check(&live, "PUT a");
    write(&mut live, 0x21, b"b", 50);
    write(&mut live, 0x22, b"c", 30);
    check(&live, "PUT b, c");
    delete(&mut live, b"a", 0xD1);
    check(&live, "DELETE a");
    assert_eq!(fold_some(&md, &ctx, b, 2, 0xE1), 2);
    check(&live, "partial fold of 2 rows");
    write(&mut live, 0x23, b"b", 20);
    check(&live, "overwrite b 50 -> 20");
    write(&mut live, 0x24, b"d", 70);
    assert_eq!(fold_some(&md, &ctx, b, 1, 0xE2), 1);
    check(&live, "PUT d, partial fold of 1 row");
    delete(&mut live, b"c", 0xD2);
    check(&live, "DELETE c");
    write(&mut live, 0x25, b"d", 10);
    check(&live, "overwrite d 70 -> 10");
    assert_eq!(fold_some(&md, &ctx, b, 3, 0xE3), 3);
    check(&live, "partial fold of 3 rows");
    delete(&mut live, b"b", 0xD3);
    check(&live, "DELETE b");
    assert!(
        deltas_of(&md, &ctx, b).iter().any(|(_, d)| *d < 0),
        "negative rows still unfolded before the full fold"
    );
    fold(&md, &ctx, 0xF1);
    assert_eq!(deltas_of(&md, &ctx, b), vec![]);
    check(&live, "full fold");
    assert_eq!(
        shards_of(&md, &ctx, b),
        vec![(0, 10, COVERAGE_SINCE_CREATE, false)],
        "the whole usage on shard 0, never clamped"
    );
}

/// M32 test 4 (crash): a metered DELETE whose transaction dies at its commit on every attempt (the double loses the
/// marker write: nothing applied) is refused and changes nothing: Σ is unchanged and no row is left. Once the store
/// recovers it commits its one -60 row. A fold that then dies at its commit changes nothing either; the next fold
/// folds each row (growth and the negative one) exactly once, and a further pass folds nothing.
#[test]
fn m32_c_a_dead_delete_or_fold_changes_nothing_and_the_next_fold_folds_each_row_once() {
    let (md, ctx, b) = counted();
    let a = case_at(0x20, b"a", 60);
    put_on(&md, &ctx, &a, [0x30; 16]);
    put_on(&md, &ctx, &case_at(0x21, b"b", 25), [0x31; 16]);
    let rows = {
        let mut s = md.0.lock().unwrap();
        let next = s.commits + 1;
        s.fail_marker_on.extend(next..next + 64);
        s.rows.clone()
    };
    assert!(delete_of(&md, &ctx, &a, 0xD3, true).is_err());
    assert_eq!(
        md.0.lock().unwrap().rows,
        rows,
        "a dead DELETE changes nothing"
    );
    assert_eq!(sum_of(&md, &ctx, b), 85);
    md.0.lock().unwrap().fail_marker_on.clear();
    delete_of(&md, &ctx, &a, 0xD3, true).unwrap();
    assert_fast(&md, &ctx, b, CommitId::from_bytes([0xD3; 16]).unwrap(), -60);
    assert_eq!(sum_of(&md, &ctx, b), 25);
    let rows = {
        let mut s = md.0.lock().unwrap();
        let next = s.commits + 1;
        s.fail_marker_on.insert(next);
        s.rows.clone()
    };
    let dead = fold(&md, &ctx, 0xF1);
    assert_eq!((dead.folded, dead.failed), (0, 1));
    assert_eq!(
        md.0.lock().unwrap().rows,
        rows,
        "a dead fold changes nothing"
    );
    let full = fold(&md, &ctx, 0xF2);
    assert_eq!((full.folded, full.bytes, full.failed), (3, 25, 0));
    assert_eq!(fold(&md, &ctx, 0xF3).folded, 0, "nothing folded twice");
    assert_eq!(
        shards_of(&md, &ctx, b),
        vec![(0, 25, COVERAGE_SINCE_CREATE, false)]
    );
    assert_eq!(sum_of(&md, &ctx, b), 25);
}

/// M32 test 5 (not exact): a metered DELETE of 40 bytes published while metering was off, in a counted bucket whose
/// shards and complete deltas hold only 10, fails the pre-check: the slow path runs as today (no 0x64 row, the shard
/// clamp), frees only what was counted, the sum stops at 0 and coverage drops (uncounted, never silently exact).
#[test]
fn m32_d_a_delete_of_bytes_never_counted_takes_the_slow_path_and_drops_coverage() {
    let (md, ctx, b) = counted();
    put_on(&md, &ctx, &case_at(0x20, b"k", 10), [0x30; 16]);
    let u = case_at(0x21, b"u", 40);
    put(&md, &ctx, &u, [0x31; 16]);
    assert_eq!(sum_of(&md, &ctx, b), 10);
    delete_of(&md, &ctx, &u, 0xD4, true).unwrap();
    assert_slow(&md);
    assert_eq!(sum_of(&md, &ctx, b), 0, "never below zero");
    assert_eq!(
        shards_of(&md, &ctx, b)[0].2,
        COVERAGE_UNKNOWN,
        "coverage dropped"
    );
}

/// Plants `rows` UsageDelta rows of +1 in `bucket`, their commits `[0x01; 14] ‖ i` (sorting before every case's own).
fn plant_backlog(md: &Mem, ctx: &RequestContext, bucket: BucketId, rows: usize) {
    for i in 0..rows {
        let mut id = [0x01; 16];
        id[14..].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
        let (k, body) = delta_row(ctx, bucket, CommitId::from_bytes(id).unwrap(), 1);
        md.0.lock().unwrap().rows.insert(k, (body, 1));
    }
}

/// Rows past one read's bound: `DELTA_READ_PAGES` × `DELTA_PAGE` + 1 (4,097).
fn rows_over() -> usize {
    usage_deltas::DELTA_READ_PAGES * usize::try_from(usage_deltas::DELTA_PAGE).unwrap() + 1
}

/// M32 point (i) (XO and the SEAM-21 owner) and the slow-path fix (B): an INCOMPLETE delta read never takes the fast
/// path and frees nothing. A counted bucket with more unfolded rows than one read takes (4,097 rows of +1) and a
/// 10,000-byte object published while metering was off (no PUT row, so rule (iii) cannot pass): its metered DELETE,
/// which the shards (0) alone do not cover, reads 4,096 rows (incomplete) and takes the slow path, whose locked read is
/// incomplete too: no 0x64 row written, NOTHING freed (Σ unchanged: an over-count, never an under-count) and coverage
/// dropped.
#[test]
fn m32_i_an_incomplete_delta_read_never_takes_the_fast_path_and_frees_nothing() {
    let (md, ctx, b) = counted();
    plant_backlog(&md, &ctx, b, rows_over());
    let c = case_at(0x20, b"big", 10_000);
    put(&md, &ctx, &c, [0x30; 16]);
    let before = sum_of(&md, &ctx, b);
    assert_eq!(before, i64::try_from(rows_over()).unwrap());
    delete_of(&md, &ctx, &c, 0xD3, true).unwrap();
    assert_slow(&md);
    assert!(
        deltas_of(&md, &ctx, b).iter().all(|(_, d)| *d > 0),
        "no negative row"
    );
    assert_eq!(sum_of(&md, &ctx, b), before, "an incomplete read frees 0");
    assert_eq!(
        shards_of(&md, &ctx, b)[0].2,
        COVERAGE_UNKNOWN,
        "coverage dropped"
    );
}

/// M32 rule (iii) (a), warp's prepare before the first fold: a counted bucket with shards at 0 and more than 4,096
/// unfolded positive rows (so a complete read (ii) is impossible). The metered DELETE of a 500-byte version whose own
/// PUT row (+500) is present passes rule (iii) by one point read: it takes the fast path with ALL 8 shard keys held by
/// other transactions (no 0x61 lock), on its first attempt, writes exactly one -500 row of its own commit, and Σ stays
/// exact.
#[test]
fn m32_iii_a_a_delete_whose_version_row_covers_it_passes_past_a_backlog() {
    let (md, ctx, b) = counted();
    plant_backlog(&md, &ctx, b, rows_over());
    let c = case_at(0x20, b"obj", 500);
    put_on(&md, &ctx, &c, [0x30; 16]);
    assert_eq!(deltas_of(&md, &ctx, b).last(), Some(&(c.commit, 500)));
    hold_shards(&md, &ctx, b);
    let before = md.0.lock().unwrap().commits;
    delete_of(&md, &ctx, &c, 0xD3, true).unwrap();
    assert_eq!(md.0.lock().unwrap().commits, before + 1, "first attempt");
    assert_fast(
        &md,
        &ctx,
        b,
        CommitId::from_bytes([0xD3; 16]).unwrap(),
        -500,
    );
    assert_eq!(sum_of(&md, &ctx, b), i64::try_from(rows_over()).unwrap());
}

/// M32 rule (iii) (b) DENY (contrived): the version's PUT row is already folded and the shards hold 0 (shard 0 forced
/// back to 0 after the fold), so neither (i), (iii) (no row) nor (ii) (Σ = 0) covers the 60-byte DELETE: the slow path
/// runs, frees only Σ (0) and drops coverage. No 0x64 row is written.
#[test]
fn m32_iii_b_a_folded_version_row_never_passes_rule_iii() {
    let (md, ctx, b) = counted();
    let c = case_at(0x20, b"a", 60);
    put_on(&md, &ctx, &c, [0x30; 16]);
    assert_eq!(fold(&md, &ctx, 0xF1).folded, 1);
    plant_shard(&md, &ctx, b, 0, 0, COVERAGE_SINCE_CREATE);
    assert_eq!(sum_of(&md, &ctx, b), 0);
    delete_of(&md, &ctx, &c, 0xD4, true).unwrap();
    assert_slow(&md);
    assert_eq!(deltas_of(&md, &ctx, b), vec![]);
    assert_eq!(sum_of(&md, &ctx, b), 0, "never below zero");
    assert_eq!(shards_of(&md, &ctx, b)[0].2, COVERAGE_UNKNOWN);
}

/// M32 rule (iii) (c) DENY: a version whose own PUT row holds a net change below its length (an unversioned overwrite
/// of 30 bytes by 100 writes +70) never passes rule (iii) for the 100-byte DELETE, although the row is present. With
/// Σ held below 100 by another row (-1, so (ii) fails too) the DELETE takes the slow path: no 0x64 row written by it,
/// and Σ never below zero.
#[test]
fn m32_iii_c_a_version_row_smaller_than_its_length_never_passes_rule_iii() {
    let (md, ctx, b) = counted();
    put_on(&md, &ctx, &case_at(0x20, b"k", 30), [0x30; 16]);
    let c2 = case_at(0x21, b"k", 100);
    put_on(&md, &ctx, &c2, [0x31; 16]);
    assert!(
        deltas_of(&md, &ctx, b).contains(&(c2.commit, 70)),
        "the net change"
    );
    plant_delta(&md, &ctx, b, 0xF0, -1);
    assert_eq!(sum_of(&md, &ctx, b), 99);
    delete_of(&md, &ctx, &c2, 0xD4, true).unwrap();
    assert_slow(&md);
    assert_eq!(
        deltas_of(&md, &ctx, b)
            .iter()
            .filter(|(_, d)| *d < 0)
            .count(),
        1,
        "only the planted -1 row; the DELETE wrote none"
    );
    assert_eq!(
        sum_of(&md, &ctx, b),
        0,
        "frees the 99 counted, never below zero"
    );
}

/// M32 slow-path fix (B): the condition (8) fixture (a first delta page of 256 rows of +1 that alone covers a 50-byte
/// DELETE, a later -250 row, Σ = 6) driven into the slow path, in an uncounted bucket (coverage UNKNOWN: no fast path at
/// all) and a counted one (the pre-check fails). The slow path's locked read is no longer stopped early on the covering
/// prefix: it reads every row, frees only Σ (6), never 50, so Σ lands on 0, never below (before the fix: -44), and
/// coverage drops.
#[test]
fn m32_b_the_slow_path_never_over_frees_on_a_covering_prefix() {
    for coverage in [COVERAGE_UNKNOWN, COVERAGE_SINCE_CREATE] {
        let (md, ctx, b) = unlimited();
        plant_shard(&md, &ctx, b, 0, 0, coverage);
        for i in 0..usage_deltas::DELTA_PAGE {
            let mut id = [0x01; 16];
            id[12..].copy_from_slice(&i.to_be_bytes());
            let (k, body) = delta_row(&ctx, b, CommitId::from_bytes(id).unwrap(), 1);
            md.0.lock().unwrap().rows.insert(k, (body, 1));
        }
        plant_delta(&md, &ctx, b, 0xF0, -250);
        let u = case_at(0x21, b"u", 50);
        put(&md, &ctx, &u, [0x31; 16]);
        assert_eq!(sum_of(&md, &ctx, b), 6);
        delete_of(&md, &ctx, &u, 0xD4, true).unwrap();
        assert_slow(&md);
        assert_eq!(sum_of(&md, &ctx, b), 0, "never below zero ({coverage})");
        assert_eq!(shards_of(&md, &ctx, b)[0].2, COVERAGE_UNKNOWN);
    }
}

/// M32 owner condition (8): only a COMPLETE signed delta read may pass the pre-check, never an early-stopped one. A
/// counted bucket whose first delta page (256 rows of +1, sorting first) alone would cover a 50-byte DELETE, but whose
/// later row (-250, sorting last) brings Σ to 6: the DELETE of 50 bytes published while metering was off fails the
/// pre-check and takes the slow path, with no negative row written.
#[test]
fn m32_8_a_covering_prefix_with_later_negative_rows_never_passes_the_pre_check() {
    let (md, ctx, b) = counted();
    for i in 0..usage_deltas::DELTA_PAGE {
        let mut id = [0x01; 16];
        id[12..].copy_from_slice(&i.to_be_bytes());
        let (k, body) = delta_row(&ctx, b, CommitId::from_bytes(id).unwrap(), 1);
        md.0.lock().unwrap().rows.insert(k, (body, 1));
    }
    plant_delta(&md, &ctx, b, 0xF0, -250);
    let u = case_at(0x21, b"u", 50);
    put(&md, &ctx, &u, [0x31; 16]);
    assert_eq!(sum_of(&md, &ctx, b), 6);
    delete_of(&md, &ctx, &u, 0xD4, true).unwrap();
    assert_slow(&md);
    assert_eq!(
        deltas_of(&md, &ctx, b)
            .iter()
            .filter(|(_, d)| *d < 0)
            .count(),
        1,
        "only the planted negative row; the DELETE wrote none"
    );
    // (B) the slow path read every row: it freed Σ (6), never the 50 the prefix alone would have allowed
    assert_eq!(sum_of(&md, &ctx, b), 0, "never below zero");
}

/// M32 owner condition (3) and the XO's seal test: the limits write that makes the bucket limited (`Max(100)`: its
/// limits document, its deltas folded into shard 0, shards 1..7 sealed; restated here from CP-019's `bucket_limits`
/// on a twin store) commits between a metered DELETE's snapshot and its commit. The DELETE, whose snapshot saw an
/// unlimited bucket, still commits its -10 row on its first attempt (it locked nothing). The limited path counts the
/// row: shard 0 holds 100, yet a 10-byte PUT fits under the ceiling only because the -10 row is counted (ALLOW), and one
/// more byte is refused (DENY). The next fold folds the row once and Σ(shards) + Σ(deltas) is exact.
#[test]
fn m32_3_a_limit_set_between_a_deletes_snapshot_and_its_commit_counts_its_negative_row() {
    use crate::pipeline::publication::tests::Rows;
    let (md, ctx, b) = counted();
    put_on(&md, &ctx, &case_at(0x20, b"a", 90), [0x30; 16]);
    let k = case_at(0x21, b"k", 10);
    put_on(&md, &ctx, &k, [0x31; 16]);
    assert_eq!(sum_of(&md, &ctx, b), 100);
    // the limits write, on a twin: the document, the fold into shard 0, shards 1..7 sealed
    let twin = Mem::default();
    twin.0.lock().unwrap().rows = md.0.lock().unwrap().rows.clone();
    seed_limit(&twin, &ctx, b, LimitValue::Max(100));
    assert_eq!(fold(&twin, &ctx, 0xF1).folded, 2);
    for shard in 1..METERED_SHARDS {
        let body = UsageCounterShard {
            scope_kind: SCOPE_KIND_BUCKET,
            scope_id: b.as_bytes().to_vec(),
            dimension: u32::from(DIMENSION),
            shard: u32::from(shard),
            sealed: true,
            ..UsageCounterShard::default()
        };
        let mut bytes = Vec::new();
        body.encode_body(&mut bytes).unwrap();
        let key = UsageCounterShardKey::bucket(b, DIMENSION, shard)
            .encode(&scope(&ctx))
            .unwrap();
        twin.0.lock().unwrap().rows.insert(key, (bytes, 1));
    }
    let sealed: Rows = twin.0.lock().unwrap().rows.clone();
    let first = {
        let mut s = md.0.lock().unwrap();
        s.locked_reads_conflict = true;
        let first = s.commits + 1;
        let mut pending = Some(sealed);
        s.before_commit = Some(Box::new(move |n: usize, r: &mut Rows| {
            if n == first
                && let Some(f) = pending.take()
            {
                *r = f;
            }
        }));
        first
    };
    delete_of(&md, &ctx, &k, 0xD3, true).unwrap();
    assert_eq!(
        md.0.lock().unwrap().commits,
        first,
        "committed on its first attempt"
    );
    let d3 = CommitId::from_bytes([0xD3; 16]).unwrap();
    assert_eq!(
        deltas_of(&md, &ctx, b),
        vec![(d3, -10)],
        "the negative row still commits"
    );
    assert_eq!(
        shards_of(&md, &ctx, b)[0],
        (0, 100, COVERAGE_SINCE_CREATE, false)
    );
    assert!(
        shards_of(&md, &ctx, b)[1..].iter().all(|s| s.3),
        "shards 1..7 sealed"
    );
    assert_eq!(sum_of(&md, &ctx, b), 90, "neither lost nor counted twice");
    // the limited path (ShardZero::with_deltas / counts) counts the -10 row: 100 - 10 + 10 fits Max(100)
    let fits = case_at(0x22, b"r", 10);
    assert_eq!(
        put_on(&md, &ctx, &fits, [0x32; 16]),
        Some(reserved([0x32; 16], 10, 100))
    );
    assert_eq!(sum_of(&md, &ctx, b), 100);
    let over = case_at(0x23, b"s", 1);
    let e = w1(&md, &ctx, &over, [0x33; 16], 0, false).unwrap_err();
    assert_eq!(e.code(), adm::ADM_QUOTA_EXCEEDED);
    // the next fold moves the -10 row into shard 0 once; exact
    assert_eq!(fold(&md, &ctx, 0xF2).folded, 1);
    assert_eq!(deltas_of(&md, &ctx, b), vec![]);
    assert_eq!(shards_of(&md, &ctx, b)[0].1, 100);
    assert_eq!(sum_of(&md, &ctx, b), 100);
}

/// M32 rule (iii) DENY pair: a version's row folded before the snapshot falls through to (ii). Its 60 bytes moved to
/// shard 0 by a fold, shard 0 then forced to 0 (contrived) and another unfolded +60 row present: (i) fails, (iii) finds
/// no row, and (ii), a complete read of 60, covers the DELETE: the fast path's one -60 row, Σ exact at 0.
#[test]
fn m32_iii_b2_a_folded_version_row_falls_through_to_a_complete_read() {
    let (md, ctx, b) = counted();
    let c = case_at(0x20, b"a", 60);
    put_on(&md, &ctx, &c, [0x30; 16]);
    assert_eq!(fold(&md, &ctx, 0xF1).folded, 1);
    plant_shard(&md, &ctx, b, 0, 0, COVERAGE_SINCE_CREATE);
    plant_delta(&md, &ctx, b, 0xA1, 60);
    delete_of(&md, &ctx, &c, 0xD4, true).unwrap();
    assert_fast(&md, &ctx, b, CommitId::from_bytes([0xD4; 16]).unwrap(), -60);
    assert_eq!(sum_of(&md, &ctx, b), 0);
}

/// M32 rule (iii) race: a DELETE whose (iii) read found its version's +40 row, and a fold that moves that row (and the
/// other one) into shard 0 landing between the DELETE's reads and its commit. The DELETE locked nothing, so it commits
/// its -40 row on its first attempt beside the folded shard: Σ = 25 (never below 0, the bytes neither lost nor freed
/// twice), and after the next fold Σ is still exactly 25, all on shard 0.
#[test]
fn m32_iii_race_a_fold_between_the_rule_iii_read_and_the_commit() {
    use crate::pipeline::publication::tests::Rows;
    let (md, ctx, b) = counted();
    let a = case_at(0x20, b"a", 40);
    put_on(&md, &ctx, &a, [0x30; 16]);
    put_on(&md, &ctx, &case_at(0x21, b"b", 25), [0x31; 16]);
    let twin = Mem::default();
    twin.0.lock().unwrap().rows = md.0.lock().unwrap().rows.clone();
    assert_eq!(fold(&twin, &ctx, 0xF1).folded, 2);
    let folded: Rows = twin.0.lock().unwrap().rows.clone();
    let first = {
        let mut s = md.0.lock().unwrap();
        s.locked_reads_conflict = true;
        let first = s.commits + 1;
        let mut pending = Some(folded);
        s.before_commit = Some(Box::new(move |n: usize, r: &mut Rows| {
            if n == first
                && let Some(f) = pending.take()
            {
                *r = f;
            }
        }));
        first
    };
    delete_of(&md, &ctx, &a, 0xD3, true).unwrap();
    assert_eq!(md.0.lock().unwrap().commits, first, "first attempt");
    let d3 = CommitId::from_bytes([0xD3; 16]).unwrap();
    assert_eq!(deltas_of(&md, &ctx, b), vec![(d3, -40)]);
    assert_eq!(shards_of(&md, &ctx, b)[0].1, 65, "the fold's shard 0");
    assert_eq!(sum_of(&md, &ctx, b), 25);
    assert_eq!(fold(&md, &ctx, 0xF2).folded, 1);
    assert_eq!(
        shards_of(&md, &ctx, b),
        vec![(0, 25, COVERAGE_SINCE_CREATE, false)]
    );
    assert_eq!(sum_of(&md, &ctx, b), 25);
}

/// M32 rule (iii): two DELETEs of the same version (X on a twin, Y here, both reading the version's +60 row) never free
/// it twice. X commits first (its rows land between Y's reads and Y's commit); Y read the head locked, so its commit
/// conflicts and its retry finds no current version: `IO_NOT_FOUND`, nothing written. One -60 row (X's), Σ = 5.
#[test]
fn m32_iii_two_deletes_of_one_version_free_it_once() {
    use crate::pipeline::publication::tests::Rows;
    let (md, ctx, b) = counted();
    let a = case_at(0x20, b"a", 60);
    put_on(&md, &ctx, &a, [0x30; 16]);
    put_on(&md, &ctx, &case_at(0x21, b"b", 5), [0x31; 16]);
    let twin = Mem::default();
    twin.0.lock().unwrap().rows = md.0.lock().unwrap().rows.clone();
    delete_of(&twin, &ctx, &a, 0xD1, true).unwrap();
    let x: Rows = twin.0.lock().unwrap().rows.clone();
    let first = {
        let mut s = md.0.lock().unwrap();
        s.locked_reads_conflict = true;
        let first = s.commits + 1;
        let mut pending = Some(x);
        s.before_commit = Some(Box::new(move |n: usize, r: &mut Rows| {
            if n == first
                && let Some(f) = pending.take()
            {
                *r = f;
            }
        }));
        first
    };
    let e = delete_of(&md, &ctx, &a, 0xD2, true).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::io::IO_NOT_FOUND);
    assert_eq!(
        md.0.lock().unwrap().commits,
        first,
        "Y reached its commit once, which conflicted; its retry found no version and committed nothing"
    );
    let d2 = CommitId::from_bytes([0xD2; 16]).unwrap();
    assert!(
        deltas_of(&md, &ctx, b).iter().all(|(c, _)| *c != d2),
        "Y wrote no row"
    );
    let d1 = CommitId::from_bytes([0xD1; 16]).unwrap();
    assert!(deltas_of(&md, &ctx, b).contains(&(d1, -60)));
    assert_eq!(
        deltas_of(&md, &ctx, b)
            .iter()
            .filter(|(_, d)| *d < 0)
            .count(),
        1,
        "freed once"
    );
    assert_eq!(sum_of(&md, &ctx, b), 5);
}

/// The current version of `KEY` in `md` as a [`Case`] a DELETE can name (its generation as the head holds it).
fn current_of(md: &Mem, ctx: &RequestContext, len: u64) -> Case {
    use crate::pipeline::publication::tests::KEY;
    let mut c = Case::new(0x7E, 0x7E, &[len]);
    let head = read::<ObjectHead>(
        md,
        ctx,
        &ObjectHeadKey {
            bucket: c.put.bucket,
            key: key(KEY),
        },
    )
    .unwrap();
    c.put.generation = nv_stx_types::id::InternalGenerationId::from_bytes(
        head.record.current.as_slice().try_into().unwrap(),
    )
    .unwrap();
    c
}

/// M32 rule (iii) and multipart: a metered Complete writes ONE row keyed by the Complete's own CommitId holding its NET
/// change, and the completed version's `commit_id` is that same CommitId. ALLOW: a Complete of a fresh key (net change
/// = its whole length) is then DELETEd behind a backlog past one read (so (ii) cannot pass) with all 8 shard keys held:
/// rule (iii) passes, one -len row, Σ exact. DENY: a Complete over an existing 30-byte object holds len - 30, so (iii)
/// falls through, (ii) is incomplete, and the slow path frees nothing (no 0x64 row written by the DELETE).
#[test]
fn m32_iii_a_completed_multipart_object_passes_rule_iii_only_for_its_whole_length() {
    use crate::pipeline::multipart::MIN_PART_SIZE;
    use crate::pipeline::multipart::tests::{E1, E2, complete_metered, two_parts};
    use crate::pipeline::publication::tests::KEY;
    let len = MIN_PART_SIZE + 7;
    let lens = i64::try_from(len).unwrap();
    let ctx = context();
    let b = bucket_ctx().bucket;
    let complete_commit = CommitId::from_bytes([0xC5; 16]).unwrap();
    for overwrite in [false, true] {
        let md = Mem::default();
        if overwrite {
            // the existing object is published before the upload is created (a Complete never replaces a later head)
            seed_bucket_in(&md, &ctx, Versioning::Unversioned, BucketState::Active);
            put_on(&md, &ctx, &Case::new(0x13, 0x63, &[30]), [0x52; 16]);
        }
        two_parts(&md, &ctx);
        plant_shard(&md, &ctx, b, 0, 0, COVERAGE_SINCE_CREATE);
        plant_backlog(&md, &ctx, b, rows_over());
        complete_metered(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5).unwrap();
        let net = if overwrite { lens - 30 } else { lens };
        assert!(
            deltas_of(&md, &ctx, b).contains(&(complete_commit, net)),
            "the Complete's row holds its net change ({overwrite})"
        );
        let c = current_of(&md, &ctx, len);
        let v = read::<nv_stx_metadata::records::publication::ObjectVersion>(
            &md,
            &ctx,
            &nv_stx_metadata::authority::ObjectVersionKey {
                bucket: b,
                key: key(KEY),
                generation: c.put.generation,
            },
        )
        .unwrap();
        assert_eq!(
            v.record.commit_id,
            complete_commit.as_bytes().to_vec(),
            "the version's commit_id is the Complete's"
        );
        assert_eq!(v.record.logical_length, len);
        let before = sum_of(&md, &ctx, b);
        if !overwrite {
            hold_shards(&md, &ctx, b);
        }
        delete_of(&md, &ctx, &c, 0xD7, true).unwrap();
        let d7 = CommitId::from_bytes([0xD7; 16]).unwrap();
        if overwrite {
            assert_slow(&md);
            assert_eq!(
                sum_of(&md, &ctx, b),
                before,
                "an incomplete slow read frees 0"
            );
        } else {
            assert_fast(&md, &ctx, b, d7, -lens);
            assert_eq!(sum_of(&md, &ctx, b), before - lens);
        }
    }
}

// ---- S4.20 MAJOR finding 5: a Suspended bucket's null delete marker frees the null version it displaces ----

/// A limited (`Max(ceiling)`) bucket of the shared fixture with versioning `v`.
fn limited_versioning(
    ceiling: u64,
    v: Versioning,
) -> (Mem, std::sync::Arc<RequestContext>, BucketId) {
    let ctx = context();
    let md = Mem::default();
    let b = bucket_ctx().bucket;
    seed_bucket_in(&md, &ctx, v, BucketState::Active);
    seed_limit(&md, &ctx, b, LimitValue::Max(ceiling));
    (md, ctx, b)
}

/// W1 then a publication of `c` under the AWS-table provider double (a versioned or Suspended bucket publishes only
/// with a bound provider).
fn put_versioned(md: &Mem, ctx: &RequestContext, c: &Case, id: [u8; 16]) {
    let aws = crate::pipeline::versioning::tests::Aws { attachment: false };
    let q = w1(md, ctx, c, id, 0, false).unwrap();
    let mut r = c.req(ctx);
    r.quota = q;
    r.versioning = Some(&aws);
    block_on(publish_paced(md, &r, &TestPacer::new())).unwrap();
}

/// A key DELETE of `c`'s key under the AWS-table provider double, commit `[commit; 16]` (metering off): a Suspended
/// bucket writes a null delete marker, an Enabled one a versioned marker.
fn marker_delete_of(
    md: &Mem,
    ctx: &RequestContext,
    c: &Case,
    commit: u8,
) -> Result<(), NvStxError> {
    use crate::pipeline::delete::{DeleteRequest, delete_current};
    let aws = crate::pipeline::versioning::tests::Aws { attachment: false };
    block_on(delete_current(
        md,
        &DeleteRequest {
            ctx,
            bucket: c.put.bucket,
            key: &c.put.key,
            generation: c.put.generation,
            commit_id: CommitId::from_bytes([commit; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([commit ^ 0x01; 16])
                .unwrap(),
            now_ns: 1_762_000_000_000_000_000,
            versioning: Some(&aws),
            marker_generation: Some(
                nv_stx_types::id::InternalGenerationId::from_bytes([commit ^ 0x02; 16]).unwrap(),
            ),
            bypass_governance: false,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            removed_event_id: None,
            metered: false,
            metering_event_id: None,
        },
    ))
    .map(drop)
}

/// S4.20 MAJOR finding 5 (SEAM-21 INV-ADM-03; SEAM-05 §3.19): in a Suspended bucket a key DELETE writes a null delete
/// marker that displaces the key's null version out of the head (handed to reclamation, which never moves `0x0004`), so
/// the DELETE must free that version's bytes in its own transaction. With `Max(1000)`, a 60-byte null version counts
/// 60; the null marker brings the shard back to 0 (before the fix it stayed at 60: an over-count for good). PRESERVE:
/// in an Enabled bucket a versioned marker displaces nothing, so the 60 bytes stay counted.
#[test]
fn s420_f5_a_suspended_null_marker_frees_the_null_version_it_displaces() {
    let (md, ctx, b) = limited_versioning(1000, Versioning::Suspended);
    let c = Case::new(0x11, 0x61, &[60]);
    put_versioned(&md, &ctx, &c, RES);
    assert_eq!(
        shard(&md, &ctx, b),
        Some((60, 0)),
        "the null version counts"
    );
    marker_delete_of(&md, &ctx, &c, 0xD1).unwrap();
    assert_eq!(
        shard(&md, &ctx, b),
        Some((0, 0)),
        "the displaced null version's bytes leave the counter with the marker"
    );

    let (md, ctx, b) = limited_versioning(1000, Versioning::Enabled);
    put_versioned(&md, &ctx, &c, RES);
    assert_eq!(shard(&md, &ctx, b), Some((60, 0)));
    marker_delete_of(&md, &ctx, &c, 0xD1).unwrap();
    assert_eq!(
        shard(&md, &ctx, b),
        Some((60, 0)),
        "a versioned marker displaces nothing"
    );
}

#[path = "delete_metering_tests.rs"]
mod delete_metering;
