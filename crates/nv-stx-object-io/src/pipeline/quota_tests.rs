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
    md.0.lock().unwrap().rows.insert(k, (body, 1));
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
        &QuotaReservationKey {
            bucket,
            reservation: ReservationId::from_bytes(id).unwrap(),
        },
    )
    .is_some()
}

/// The registry name of a stored key's family.
fn family(k: &[u8]) -> &'static str {
    validate_key(k).unwrap().1.name
}

/// Rows of the two quota families (QuotaReservation 0x60, UsageCounterShard 0x61).
fn quota_rows(md: &Mem) -> usize {
    md.0.lock()
        .unwrap()
        .rows
        .keys()
        .filter(|k| matches!(family(k), "QuotaReservation" | "UsageCounterShard"))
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
        &QuotaReservationKey {
            bucket: b,
            reservation: ReservationId::from_bytes(RES).unwrap(),
        },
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
        &QuotaReservationKey {
            bucket,
            reservation: ReservationId::from_bytes(id).unwrap(),
        },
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
    let k = QuotaReservationKey {
        bucket: b,
        reservation: ReservationId::from_bytes(RES).unwrap(),
    }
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
