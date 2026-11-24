//! S4.20 (XO MAJOR, billing correctness; SEAM-25 §3.8, INV-BIL-02/-05/-23/-29; SEAM-21 `0x0004`): a DELETE's
//! `metering.evidence` event, in the same transaction as its usage-counter move.
//!
//! Two independent oracles, never the engine's return value: the committed `metering.evidence` rows (scanned from the
//! in-memory double's outbox range and decoded with SEAM-25's own decoder, `metering_tests::evidence_rows`) and the
//! committed SEAM-21 `logical_total_bytes` counter rows (every shard plus every unfolded UsageDelta row, `sum_of`, or
//! the limited bucket's shard 0). Each test asserts the billed level change (Σ of the evidence's
//! `storage.logical_retained` deltas) equals the counter's change. Every fail-closed rule has its DENY and its ALLOW or
//! PRESERVE pair. Never integration evidence: real TiKV is the bed's.

use super::*;
use crate::pipeline::delete::{DeleteRequest, GroupDeleted, OrderStamp, delete_group_ordered};
use crate::pipeline::publication::tests::metering_tests::{evidence_rows, lifecycle};
use crate::pipeline::publication::tests::{context_as, context_naming};
use crate::pipeline::versioning::VersionPolicy;
use crate::pipeline::versioning::tests::Aws;
use nv_stx_billing::evidence as bil;
use nv_stx_errors::io;
use nv_stx_types::PublicVersionSelector;
use nv_stx_types::id::{InternalGenerationId, OutboxEventId};
use nv_stx_types::version::VersionToken;

/// SEAM-25 §3.4 ordinals.
const LOGICAL: u32 = 1;
const VERSIONS: u32 = 3;
const NOW: i64 = 1_762_000_000_000_000_000;
const AWS: Aws = Aws { attachment: false };

fn ld(meter_ordinal: u32, delta: i64) -> bil::LevelDelta {
    bil::LevelDelta {
        meter_ordinal,
        delta,
    }
}

fn commit(c: u8) -> CommitId {
    CommitId::from_bytes([c; 16]).unwrap()
}

/// Σ of `meter`'s deltas over every committed evidence row of `ctx`'s namespace: the billed level.
fn billed(md: &Mem, ctx: &RequestContext, meter: u32) -> i64 {
    evidence_rows(md, ctx)
        .iter()
        .flat_map(|(_, _, e)| lifecycle(e).deltas)
        .filter(|d| d.meter_ordinal == meter)
        .map(|d| d.delta)
        .sum()
}

/// The committed evidence bodies whose `commit_ref` is `c`.
fn evidence_of(md: &Mem, ctx: &RequestContext, c: CommitId) -> Vec<bil::LifecycleDelta> {
    evidence_rows(md, ctx)
        .iter()
        .map(|(_, _, e)| lifecycle(e))
        .filter(|l| l.commit_ref == c.as_bytes().to_vec())
        .collect()
}

/// A key DELETE of generation `generation` at `key` under commit `[c; 16]`, metered (with an evidence ID of its own)
/// or not, under `versioning`.
fn req<'a>(
    ctx: &'a RequestContext,
    key: &'a ObjectKey,
    generation: InternalGenerationId,
    c: u8,
    versioning: Option<&'a dyn VersionPolicy>,
    metered: bool,
) -> DeleteRequest<'a> {
    DeleteRequest {
        ctx,
        bucket: bucket_ctx().bucket,
        key,
        generation,
        commit_id: commit(c),
        handoff_event_id: OutboxEventId::from_bytes([c ^ 0x01; 16]).unwrap(),
        removed_event_id: None,
        now_ns: NOW,
        withdraw: &[],
        withdraw_ids: &[],
        withdraw_chunks: &[],
        versioning,
        marker_generation: versioning
            .map(|_| InternalGenerationId::from_bytes([c ^ 0x02; 16]).unwrap()),
        bypass_governance: false,
        metered,
        metering_event_id: metered.then(|| OutboxEventId::from_bytes([c ^ 0x04; 16]).unwrap()),
    }
}

fn run(md: &Mem, r: &DeleteRequest<'_>) -> Result<(), NvStxError> {
    block_on(crate::pipeline::delete::delete_current(md, r)).map(drop)
}

/// A metered publication of `c` under `versioning` (W1 first; its evidence ID is its commit's bytes).
fn put_metered(md: &Mem, ctx: &RequestContext, c: &Case, versioning: Option<&dyn VersionPolicy>) {
    let q = w1(md, ctx, c, *c.commit.as_bytes(), 0, false).unwrap();
    let mut r = c.req(ctx);
    r.quota = q;
    r.versioning = versioning;
    r.metering_event_id = Some(OutboxEventId::from_bytes(*c.commit.as_bytes()).unwrap());
    block_on(crate::pipeline::publication::publish_metered(
        md,
        &r,
        Metering::Enabled,
    ))
    .unwrap();
}

/// The bucket's counted usage, limited (shard 0's committed) or unlimited (every shard and unfolded delta).
fn counted(md: &Mem, ctx: &RequestContext, b: BucketId) -> i64 {
    sum_of(md, ctx, b)
}

/// CT-BIL-06 / CT-BIL-23 ALLOW: a metered DELETE lowers the billed level by exactly the bytes it frees from the
/// `0x0004` counter, in the same transaction: one evidence row (transition 4, `−L`, versions `−1`) under the DELETE's
/// own commit, in the object's partition. Both an unlimited bucket (the metered UsageDelta path) and a limited one
/// (shard 0). After the DELETE the billed level equals the counter's level, so a delete makes billing fall.
#[test]
fn s420_a_metered_delete_lowers_the_billed_level_by_exactly_the_freed_bytes() {
    for limit in [None, Some(1000)] {
        let (md, ctx, b) = match limit {
            None => unlimited(),
            Some(n) => limited(n),
        };
        let a = case_at(0x11, b"a", 60);
        let other = case_at(0x12, b"b", 40);
        put_metered(&md, &ctx, &a, None);
        put_metered(&md, &ctx, &other, None);
        assert_eq!(billed(&md, &ctx, LOGICAL), 100, "{limit:?}");
        assert_eq!(counted(&md, &ctx, b), 100, "{limit:?}");
        let (billed0, counted0) = (billed(&md, &ctx, LOGICAL), counted(&md, &ctx, b));
        run(
            &md,
            &req(&ctx, &a.put.key, a.put.generation, 0xD0, None, true),
        )
        .unwrap();
        let ev = evidence_of(&md, &ctx, commit(0xD0));
        assert_eq!(ev.len(), 1, "exactly one evidence row for the DELETE");
        assert_eq!(
            ev[0].transition, 4,
            "SEAM-25 §3.8 version permanently deleted"
        );
        assert_eq!(ev[0].deltas, vec![ld(LOGICAL, -60), ld(VERSIONS, -1)]);
        assert_eq!(ev[0].effective_ms, NOW / 1_000_000);
        let counter_change = counted(&md, &ctx, b) - counted0;
        assert_eq!(counter_change, -60, "{limit:?}");
        assert_eq!(
            billed(&md, &ctx, LOGICAL) - billed0,
            counter_change,
            "the billed level moves by the counter's change, byte for byte"
        );
        assert_eq!(billed(&md, &ctx, LOGICAL), counted(&md, &ctx, b));
        assert_eq!(billed(&md, &ctx, VERSIONS), 1);
        // the row sits in the object's partition, beside the DELETE's gc.handoff
        let p = crate::pipeline::gc_handoff::partition(b, &a.put.key);
        assert!(
            evidence_rows(&md, &ctx).iter().any(
                |(part, _, e)| *part == p && lifecycle(e).commit_ref == commit(0xD0).as_bytes()
            )
        );
    }
}

/// CT-BIL-06 ALLOW, grouped (#4070's group DELETE, `quota::free_group_in`): three metered key DELETEs committed in ONE
/// group transaction write three evidence rows, one per member under its own commit, and the billed level falls by
/// exactly what the group freed from the counter (10 + 20 + 30).
#[test]
fn s420_a_grouped_free_lowers_the_billed_level_by_exactly_the_freed_bytes() {
    for limit in [None, Some(1000)] {
        let (md, ctx, b) = match limit {
            None => unlimited(),
            Some(n) => limited(n),
        };
        let cases: Vec<Case> = (0..3u8)
            .map(|i| {
                case_at(
                    0x21 + i,
                    format!("g/{i}").as_bytes(),
                    10 * (u64::from(i) + 1),
                )
            })
            .collect();
        for c in &cases {
            put_metered(&md, &ctx, c, None);
        }
        let (billed0, counted0) = (billed(&md, &ctx, LOGICAL), counted(&md, &ctx, b));
        assert_eq!((billed0, counted0), (60, 60), "{limit:?}");
        let reqs: Vec<DeleteRequest<'_>> = cases
            .iter()
            .enumerate()
            .map(|(i, c)| {
                req(
                    &ctx,
                    &c.put.key,
                    c.put.generation,
                    0xE0 + u8::try_from(i).unwrap(),
                    None,
                    true,
                )
            })
            .collect();
        md.0.lock().unwrap().group_commits.clear();
        for g in block_on(delete_group_ordered(&md, &reqs, OrderStamp::None)) {
            match g {
                GroupDeleted::Decided(r) => {
                    r.unwrap();
                }
                GroupDeleted::PerKey => panic!("the group decided every member"),
            }
        }
        assert_eq!(
            md.0.lock().unwrap().group_commits.len(),
            1,
            "one group commit"
        );
        for (i, c) in cases.iter().enumerate() {
            let ev = evidence_of(&md, &ctx, commit(0xE0 + u8::try_from(i).unwrap()));
            assert_eq!(ev.len(), 1, "member {i}");
            assert_eq!(
                ev[0].deltas,
                vec![
                    ld(LOGICAL, -i64::try_from(c.put.len).unwrap()),
                    ld(VERSIONS, -1)
                ]
            );
        }
        let counter_change = counted(&md, &ctx, b) - counted0;
        assert_eq!(counter_change, -60, "{limit:?}");
        assert_eq!(billed(&md, &ctx, LOGICAL) - billed0, counter_change);
    }
}

/// SEAM-25 §3.8 rows "Delete marker committed" and "Version permanently deleted" in an Enabled bucket (AWS-table
/// provider double), each against the counter: the key DELETE's versioned marker (transition 3, versions `+1`, no
/// bytes) moves no counter; a DELETE naming the version (transition 4, `−60`, versions `−1`) frees exactly 60; a DELETE
/// naming the marker (transition 4, versions `−1` only) frees nothing.
#[test]
fn s420_versioned_marker_and_named_deletes_meter_what_the_counter_moves() {
    let ctx = context();
    let md = Mem::default();
    let b = bucket_ctx().bucket;
    seed_bucket_in(&md, &ctx, Versioning::Enabled, BucketState::Active);
    let mut c = Case::new(0x31, 0x71, &[60]);
    c.put.key = key(crate::pipeline::publication::tests::KEY);
    put_metered(&md, &ctx, &c, Some(&AWS));
    assert_eq!(
        (billed(&md, &ctx, LOGICAL), counted(&md, &ctx, b)),
        (60, 60)
    );

    run(
        &md,
        &req(&ctx, &c.put.key, c.put.generation, 0xD1, Some(&AWS), true),
    )
    .unwrap();
    let ev = evidence_of(&md, &ctx, commit(0xD1));
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].transition, 3, "SEAM-25 §3.8 delete marker committed");
    assert_eq!(ev[0].deltas, vec![ld(VERSIONS, 1)]);
    assert_eq!(
        (billed(&md, &ctx, LOGICAL), counted(&md, &ctx, b)),
        (60, 60)
    );
    assert_eq!(billed(&md, &ctx, VERSIONS), 2);

    let named = |g: InternalGenerationId, cm: u8| {
        let nctx = context_naming(PublicVersionSelector::Id(VersionToken::of(g)));
        run(&md, &req(&nctx, &c.put.key, g, cm, Some(&AWS), true))
    };
    named(c.put.generation, 0xD2).unwrap();
    let ev = evidence_of(&md, &ctx, commit(0xD2));
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].transition, 4);
    assert_eq!(ev[0].deltas, vec![ld(LOGICAL, -60), ld(VERSIONS, -1)]);
    assert_eq!((billed(&md, &ctx, LOGICAL), counted(&md, &ctx, b)), (0, 0));

    let marker = InternalGenerationId::from_bytes([0xD1 ^ 0x02; 16]).unwrap();
    named(marker, 0xD3).unwrap();
    let ev = evidence_of(&md, &ctx, commit(0xD3));
    assert_eq!(ev[0].transition, 4);
    assert_eq!(
        ev[0].deltas,
        vec![ld(VERSIONS, -1)],
        "a marker has no bytes"
    );
    assert_eq!((billed(&md, &ctx, LOGICAL), counted(&md, &ctx, b)), (0, 0));
    assert_eq!(billed(&md, &ctx, VERSIONS), 0);
}

/// S4.20 finding 5 with metering on: a Suspended bucket's null marker displacing a 60-byte null version (published with
/// metering off: a metered Suspended PUT is refused, owner ruling STOP-5) frees 60 from the counter and its evidence is
/// SEAM-25 §3.8 "null-version overwrite" with `L_new = 0` (transition 2, `−60`, versions `0`): the same 60.
#[test]
fn s420_a_suspended_null_marker_meters_the_bytes_it_frees() {
    let (md, ctx, b) = limited_versioning(1000, Versioning::Suspended);
    let c = Case::new(0x11, 0x61, &[60]);
    put_versioned(&md, &ctx, &c, RES);
    let counted0 = counted(&md, &ctx, b);
    run(
        &md,
        &req(&ctx, &c.put.key, c.put.generation, 0xD4, Some(&AWS), true),
    )
    .unwrap();
    let ev = evidence_of(&md, &ctx, commit(0xD4));
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].transition, 2);
    assert_eq!(ev[0].deltas, vec![ld(LOGICAL, -60)]);
    assert_eq!(counted(&md, &ctx, b) - counted0, -60);
}

/// DENY (SEAM-25 §6, INV-BIL-05: an aborted transaction emits nothing): a DELETE that does not commit writes no
/// evidence and moves no counter: a guard refusal (the head names another generation: `IO_PUBLISH_CONFLICT`; no
/// current version: `IO_NOT_FOUND`), every attempt conflicting (CAS), an injected commit failure, and a metered DELETE
/// with no evidence ID (`ERR_INTERNAL` before any transaction). PRESERVE: one conflicted attempt then a commit writes
/// exactly one row (the retry rebuilds it, the conflicted attempt's is gone).
#[test]
fn s420_deny_a_delete_that_does_not_commit_writes_no_delta() {
    let (md, ctx, b) = unlimited();
    let c = case_at(0x11, b"a", 60);
    put_metered(&md, &ctx, &c, None);
    let rows0 = evidence_rows(&md, &ctx).len();
    let counted0 = counted(&md, &ctx, b);
    let unchanged = |why: &str| {
        assert_eq!(evidence_rows(&md, &ctx).len(), rows0, "{why}");
        assert_eq!(counted(&md, &ctx, b), counted0, "{why}");
    };

    let wrong = InternalGenerationId::from_bytes([0x7E; 16]).unwrap();
    let e = run(&md, &req(&ctx, &c.put.key, wrong, 0xD5, None, true)).unwrap_err();
    assert_eq!(e.code(), io::IO_PUBLISH_CONFLICT);
    unchanged("a guard refusal");

    let absent = key(b"absent");
    let e = run(&md, &req(&ctx, &absent, c.put.generation, 0xD6, None, true)).unwrap_err();
    assert_eq!(e.code(), io::IO_NOT_FOUND);
    unchanged("not found");

    let next = md.0.lock().unwrap().commits + 1;
    md.0.lock().unwrap().conflict_on =
        (next..next + 1 + usize::try_from(PUBLISH_CONFLICT_RETRIES).unwrap()).collect();
    let e = run(
        &md,
        &req(&ctx, &c.put.key, c.put.generation, 0xD7, None, true),
    )
    .unwrap_err();
    assert_eq!(e.code(), io::IO_PUBLISH_CONFLICT);
    md.0.lock().unwrap().conflict_on.clear();
    unchanged("every attempt conflicted");

    let next = md.0.lock().unwrap().commits + 1;
    md.0.lock().unwrap().fail_marker_on.insert(next);
    assert!(
        run(
            &md,
            &req(&ctx, &c.put.key, c.put.generation, 0xD8, None, true)
        )
        .is_err()
    );
    md.0.lock().unwrap().fail_marker_on.clear();
    unchanged("an injected commit failure");

    let begins = md.0.lock().unwrap().begins;
    let mut no_id = req(&ctx, &c.put.key, c.put.generation, 0xD9, None, true);
    no_id.metering_event_id = None;
    assert_eq!(run(&md, &no_id).unwrap_err().code(), err::ERR_INTERNAL);
    assert_eq!(
        md.0.lock().unwrap().begins,
        begins,
        "refused before any transaction"
    );
    unchanged("no evidence ID");

    // PRESERVE: one conflicted attempt, then the retry commits: one row, one free
    let next = md.0.lock().unwrap().commits + 1;
    md.0.lock().unwrap().conflict_on.insert(next);
    run(
        &md,
        &req(&ctx, &c.put.key, c.put.generation, 0xDA, None, true),
    )
    .unwrap();
    assert_eq!(evidence_of(&md, &ctx, commit(0xDA)).len(), 1);
    assert_eq!(evidence_rows(&md, &ctx).len(), rows0 + 1);
    assert_eq!(counted(&md, &ctx, b), counted0 - 60);
}

/// SEAM-25 §3.22.4 DENY: with metering off, a DELETE (per key and grouped) captures and writes nothing: no evidence row
/// at all. PRESERVE: the same DELETEs metered write one row each.
#[test]
fn s420_metering_off_writes_no_evidence() {
    for metered in [false, true] {
        let (md, ctx, _) = unlimited();
        let cases: Vec<Case> = (0..3u8)
            .map(|i| case_at(0x41 + i, format!("off/{i}").as_bytes(), 5))
            .collect();
        for c in &cases {
            let mut r = c.req(&ctx);
            r.quota = w1(&md, &ctx, c, *c.commit.as_bytes(), 0, false).unwrap();
            block_on(publish_paced(&md, &r, &TestPacer::new())).unwrap();
        }
        assert!(evidence_rows(&md, &ctx).is_empty(), "unmetered PUTs");
        run(
            &md,
            &req(
                &ctx,
                &cases[0].put.key,
                cases[0].put.generation,
                0xC0,
                None,
                metered,
            ),
        )
        .unwrap();
        let reqs: Vec<DeleteRequest<'_>> = cases[1..]
            .iter()
            .enumerate()
            .map(|(i, c)| {
                req(
                    &ctx,
                    &c.put.key,
                    c.put.generation,
                    0xC1 + u8::try_from(i).unwrap(),
                    None,
                    metered,
                )
            })
            .collect();
        for g in block_on(delete_group_ordered(&md, &reqs, OrderStamp::None)) {
            assert!(matches!(g, GroupDeleted::Decided(Ok(_))));
        }
        assert_eq!(
            evidence_rows(&md, &ctx).len(),
            if metered { 3 } else { 0 },
            "metered {metered}"
        );
    }
}

/// Tenancy (SEAM-25 INV-BIL-23, INV-BIL-29; SEAM-05 INV-IO-14). ALLOW: a DELETE by another principal of the namespace
/// (actor `[0x77; 16]`) is charged to the bucket's owner (`[6; 16]`, the BucketRecord's), names its actor and its own
/// bucket, carries no key bytes, and lands in the namespace's own outbox. DENY: a DELETE naming another tenant's bucket
/// is concealed before any transaction (nothing written, no evidence). PRESERVE: the owner's own DELETE is charged to
/// the owner too.
#[test]
fn s420_tenancy_the_evidence_names_the_buckets_owner_and_scope_only() {
    let (md, _, b) = unlimited();
    let owner_ctx = context();
    let c = case_at(0x11, b"tenant/secret-name", 60);
    put_metered(&md, &owner_ctx, &c, None);
    let actor = context_as(0x77);
    run(
        &md,
        &req(&actor, &c.put.key, c.put.generation, 0xB0, None, true),
    )
    .unwrap();
    let rows = evidence_rows(&md, &actor);
    let (_, _, ev) = rows
        .iter()
        .find(|(_, _, e)| lifecycle(e).commit_ref == commit(0xB0).as_bytes())
        .unwrap();
    let l = lifecycle(ev);
    assert_eq!(l.owner_principal, vec![6; 16], "the bucket owner pays");
    assert_eq!(l.actor_principal, vec![0x77; 16]);
    assert_eq!(l.bucket_id, b.as_bytes().to_vec());
    assert!(
        !ev.data
            .windows(c.put.key.as_bytes().len())
            .any(|w| w == c.put.key.as_bytes()),
        "no key bytes in the payload"
    );

    // DENY: another tenant's bucket ID
    let rows0 = md.0.lock().unwrap().rows.clone();
    let begins = md.0.lock().unwrap().begins;
    let c2 = case_at(0x12, b"b", 10);
    let mut foreign = req(&actor, &c2.put.key, c2.put.generation, 0xB1, None, true);
    foreign.bucket = BucketId::from_bytes([0x5E; 16]).unwrap();
    assert_eq!(
        run(&md, &foreign).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(md.0.lock().unwrap().begins, begins);
    assert_eq!(md.0.lock().unwrap().rows, rows0, "nothing written");

    // PRESERVE: the owner's own metered DELETE of another key still commits its evidence, charged to the owner
    put_metered(&md, &owner_ctx, &c2, None);
    run(
        &md,
        &req(&owner_ctx, &c2.put.key, c2.put.generation, 0xB2, None, true),
    )
    .unwrap();
    let l = &evidence_of(&md, &owner_ctx, commit(0xB2))[0];
    assert_eq!(
        (l.owner_principal.clone(), l.actor_principal.clone()),
        (vec![6; 16], vec![6; 16])
    );
    // an owner that is not a principal cannot be stored at all (SEAM-03 refuses a BucketRecord whose owner is not a
    // 16-byte non-zero ID), so `delete::meter`'s own refusal of one is defence in depth, unreachable through the store
}

// ---- S4.20 multipart Complete: its LifecycleDelta in the transaction that moves 0x0004 (XO GO, commit 3) ----

use crate::pipeline::multipart::tests::{E1, E2, two_parts};
use crate::pipeline::multipart::{CompleteOutcome, CompleteRequest, ListedPart, complete_upload};
use crate::pipeline::publication::tests::KEY;

/// The Complete's token-bound generation (the multipart fixtures' `COMPLETE_GEN`).
const COMPLETE_GEN: [u8; 16] = [0xA7; 16];

/// A two-sync Complete of KEY's upload (the multipart fixtures' parts `parts`) under commit `[c; 16]`, metered (with
/// an evidence ID of its own) or not, under `versioning`.
fn complete_m(
    md: &Mem,
    ctx: &RequestContext,
    parts: &[(u32, &[u8])],
    c: u8,
    versioning: Option<&dyn VersionPolicy>,
    metered: bool,
) -> Result<CompleteOutcome, NvStxError> {
    let k = key(KEY);
    let listed: Vec<ListedPart<'_>> = parts
        .iter()
        .map(|(n, e)| ListedPart {
            part_number: *n,
            etag: e,
            checksum_alg: 0,
            checksum: &[],
        })
        .collect();
    block_on(complete_upload(
        md,
        &CompleteRequest {
            expected_head: None,
            if_none_match_any: false,
            ctx,
            bucket: bucket_ctx().bucket,
            key: &k,
            upload_id: crate::pipeline::multipart::tests::upload_id(),
            generation: InternalGenerationId::from_bytes(COMPLETE_GEN).unwrap(),
            commit_id: commit(c),
            manifest_id: nv_stx_types::id::ManifestId::from_bytes([0xA8; 16]).unwrap(),
            parts: &listed,
            committed_at_ns: NOW,
            placement_generation: 7,
            handoff_event_id: OutboxEventId::from_bytes([0x27; 16]).unwrap(),
            committed_event_id: None,
            audit: crate::pipeline::multipart::tests::complete_audit(),
            metadata: None,
            gated: None,
            gate: None,
            release: None,
            versioning,
            retention_time: None,
            metered,
            metering_event_id: metered.then(|| OutboxEventId::from_bytes([c ^ 0x04; 16]).unwrap()),
        },
    ))
}

const BOTH: &[(u32, &[u8])] = &[(1, E1), (2, E2)];

/// A store holding KEY's `Initiated` upload of two parts in a bucket of `versioning`, with, when `prior` is set, a
/// metered `prior`-byte version of KEY published first (unversioned, so it is the null version and current).
fn upload_over(
    versioning: Versioning,
    prior: Option<u64>,
) -> (Mem, std::sync::Arc<RequestContext>, BucketId) {
    let (md, ctx, b) = unlimited();
    if let Some(len) = prior {
        // generation 0x53, as the multipart fixtures' prior null version: its records never meet the parts'
        put_metered(&md, &ctx, &Case::new(0x53, 0x61, &[len]), None);
    }
    two_parts(&md, &ctx);
    if versioning != Versioning::Unversioned {
        seed_bucket_in(&md, &ctx, versioning, BucketState::Active);
    }
    (md, ctx, b)
}

/// CT-BIL-06 ALLOW (unversioned and versioned buckets): a metered Complete bills `+L` and one version (SEAM-25 §3.8
/// transition 1, as a PUT of a new current version), in the transaction that moves `0x0004` by the same `+L`; a
/// DELETE of that object then brings the billed level back to exactly 0, never below, bytes and versions alike.
#[test]
fn s420_a_complete_then_a_delete_of_it_nets_the_billed_level_to_zero() {
    for versioning in [Versioning::Unversioned, Versioning::Enabled] {
        let (md, ctx, b) = upload_over(versioning, None);
        let bound: Option<&dyn VersionPolicy> =
            (versioning != Versioning::Unversioned).then_some(&AWS);
        let out = complete_m(&md, &ctx, BOTH, 0xC5, bound, true).unwrap();
        let len = i64::try_from(out.logical_length).unwrap();
        let ev = evidence_of(&md, &ctx, commit(0xC5));
        assert_eq!(ev.len(), 1, "{versioning:?}");
        assert_eq!(ev[0].transition, 1, "a new current version");
        assert_eq!(ev[0].deltas, vec![ld(LOGICAL, len), ld(VERSIONS, 1)]);
        assert_eq!(billed(&md, &ctx, LOGICAL), len);
        assert_eq!(
            counted(&md, &ctx, b),
            len,
            "the counter moved by the same +L"
        );
        // the DELETE of the assembled object: a key DELETE (unversioned) or a DELETE naming the version (Enabled)
        let generation = InternalGenerationId::from_bytes(COMPLETE_GEN).unwrap();
        let k = key(KEY);
        let nctx = context_naming(PublicVersionSelector::Id(VersionToken::of(generation)));
        let dctx: &RequestContext = if bound.is_some() { &nctx } else { &ctx };
        run(&md, &req(dctx, &k, generation, 0xD0, bound, true)).unwrap();
        assert_eq!(
            (billed(&md, &ctx, LOGICAL), billed(&md, &ctx, VERSIONS)),
            (0, 0),
            "{versioning:?}: the billed level nets to exactly 0"
        );
        assert_eq!(counted(&md, &ctx, b), 0, "{versioning:?}");
    }
}

/// nv-stx8's finding 4 (SEAM-25 §3.8, INV-BIL-23; SEAM-21 INV-ADM-12): a versioned (Enabled) two-sync Complete over an
/// existing 60-byte current version keeps that version as noncurrent, so it stays retained: the evidence bills `+L_new`
/// and one version only, with NO `−60` (transition 1), the billed level is 60 + L_new, and the `0x0004` counter moves by
/// the same `+L_new` (RED before the fix: it moved `+L_new − 60`, `net_delta(.., true, ..)` whatever the versioning), so
/// evidence == counter. PRESERVE (unversioned): the same Complete replaces the null version and frees it, billed as a
/// PUT's overwrite (transition 2, `+L_new − 60`, versions 0), which equals the counter's move.
#[test]
fn s420_a_versioned_complete_over_a_current_version_bills_the_new_bytes_only() {
    let (md, ctx, b) = upload_over(Versioning::Enabled, Some(60));
    let counted0 = counted(&md, &ctx, b);
    let out = complete_m(&md, &ctx, BOTH, 0xC5, Some(&AWS), true).unwrap();
    let len = i64::try_from(out.logical_length).unwrap();
    let ev = evidence_of(&md, &ctx, commit(0xC5));
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].transition, 1);
    assert_eq!(ev[0].deltas, vec![ld(LOGICAL, len), ld(VERSIONS, 1)]);
    assert_eq!(
        billed(&md, &ctx, LOGICAL),
        60 + len,
        "the old version is still retained"
    );
    assert_eq!(billed(&md, &ctx, VERSIONS), 2);
    assert_eq!(
        counted(&md, &ctx, b) - counted0,
        len,
        "finding 4: the counter moves +L_new, the replaced version staying counted"
    );
    assert_eq!(
        counted(&md, &ctx, b),
        billed(&md, &ctx, LOGICAL),
        "evidence == counter"
    );

    let (md, ctx, b) = upload_over(Versioning::Unversioned, Some(60));
    let counted0 = counted(&md, &ctx, b);
    complete_m(&md, &ctx, BOTH, 0xC5, None, true).unwrap();
    let ev = evidence_of(&md, &ctx, commit(0xC5));
    assert_eq!(ev[0].transition, 2, "a null-version overwrite");
    assert_eq!(ev[0].deltas, vec![ld(LOGICAL, len - 60)]);
    assert_eq!(billed(&md, &ctx, LOGICAL), len);
    assert_eq!(billed(&md, &ctx, VERSIONS), 1);
    assert_eq!(
        counted(&md, &ctx, b) - counted0,
        len - 60,
        "the counter's move, the same"
    );
}

/// DENY (SEAM-25 §6): a Complete that does not commit writes no delta and moves no counter: a listed part that is not
/// stored (`S3_PART_INVALID`), an injected commit failure (the upload stays `Initiated`), an aborted upload (concealed),
/// a metered Complete without its evidence ID (`ERR_INTERNAL` before any transaction) and, as a metered PUT is (owner
/// ruling STOP-5), a Suspended bucket's metered Complete (`ERR_FEATURE_DISABLED`, nothing written). PRESERVE: the same
/// upload then completes with exactly one row.
#[test]
fn s420_deny_a_complete_that_does_not_commit_writes_no_delta() {
    let (md, ctx, b) = upload_over(Versioning::Unversioned, None);
    let none = |md: &Mem, why: &str| {
        assert!(evidence_rows(md, &ctx).is_empty(), "{why}");
        assert_eq!(counted(md, &ctx, b), 0, "{why}");
    };
    let e = complete_m(&md, &ctx, &[(1, E1), (3, E2)], 0xC1, None, true).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::s3::S3_PART_INVALID);
    none(&md, "a part not stored");

    let next = md.0.lock().unwrap().commits + 1;
    md.0.lock().unwrap().fail_marker_on.insert(next);
    assert!(complete_m(&md, &ctx, BOTH, 0xC2, None, true).is_err());
    md.0.lock().unwrap().fail_marker_on.clear();
    none(&md, "an injected commit failure");

    let begins = md.0.lock().unwrap().begins;
    let r = {
        let k = key(KEY);
        let listed = [ListedPart {
            part_number: 1,
            etag: E1,
            checksum_alg: 0,
            checksum: &[],
        }];
        let q = CompleteRequest {
            expected_head: None,
            if_none_match_any: false,
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &k,
            upload_id: crate::pipeline::multipart::tests::upload_id(),
            generation: InternalGenerationId::from_bytes(COMPLETE_GEN).unwrap(),
            commit_id: commit(0xC3),
            manifest_id: nv_stx_types::id::ManifestId::from_bytes([0xA8; 16]).unwrap(),
            parts: &listed,
            committed_at_ns: NOW,
            placement_generation: 7,
            handoff_event_id: OutboxEventId::from_bytes([0x27; 16]).unwrap(),
            committed_event_id: None,
            audit: crate::pipeline::multipart::tests::complete_audit(),
            metadata: None,
            gated: None,
            gate: None,
            release: None,
            versioning: None,
            retention_time: None,
            metered: true,
            metering_event_id: None,
        };
        block_on(complete_upload(&md, &q))
    };
    assert_eq!(r.unwrap_err().code(), err::ERR_INTERNAL);
    assert_eq!(
        md.0.lock().unwrap().begins,
        begins,
        "refused before any transaction"
    );
    none(&md, "no evidence ID");

    // a Suspended bucket's metered Complete is refused before any write, as a metered PUT is (owner ruling STOP-5,
    // `publication::metered_bucket`), so it never reaches the evidence capture. Were it admitted, its truthful evidence
    // (the displaced null version's `−L_old`) would differ from the counter, which counts a Suspended publication as
    // versioned and deliberately over-counts (quota.rs:792-796, `net_delta`), as a Suspended PUT's already does
    let (smd, sctx, sb) = upload_over(Versioning::Suspended, None);
    let rows = smd.0.lock().unwrap().rows.clone();
    let e = complete_m(&smd, &sctx, BOTH, 0xC4, Some(&AWS), true).unwrap_err();
    assert_eq!(e.code(), err::ERR_FEATURE_DISABLED);
    assert_eq!(smd.0.lock().unwrap().rows, rows, "nothing written");
    assert_eq!(counted(&smd, &sctx, sb), 0);

    // PRESERVE: the upload still completes, once
    complete_m(&md, &ctx, BOTH, 0xC5, None, true).unwrap();
    assert_eq!(evidence_rows(&md, &ctx).len(), 1);
    assert_eq!(evidence_of(&md, &ctx, commit(0xC5)).len(), 1);

    // an aborted upload: concealed, and nothing billed
    let (amd, actx, ab) = upload_over(Versioning::Unversioned, None);
    crate::pipeline::multipart::tests::abort(&amd, &actx, KEY, 0xC6).unwrap();
    assert!(complete_m(&amd, &actx, BOTH, 0xC7, None, true).is_err());
    assert!(evidence_rows(&amd, &actx).is_empty(), "an aborted upload");
    assert_eq!(counted(&amd, &actx, ab), 0);
}

/// SEAM-25 §3.22.4 DENY: with metering off a Complete captures and writes nothing (no evidence row), unversioned and
/// versioned. PRESERVE: the same Complete metered writes one.
#[test]
fn s420_metering_off_a_complete_writes_no_evidence() {
    for versioning in [Versioning::Unversioned, Versioning::Enabled] {
        for metered in [false, true] {
            let (md, ctx, _) = upload_over(versioning, None);
            let bound: Option<&dyn VersionPolicy> =
                (versioning != Versioning::Unversioned).then_some(&AWS);
            complete_m(&md, &ctx, BOTH, 0xC5, bound, metered).unwrap();
            assert_eq!(
                evidence_rows(&md, &ctx).len(),
                usize::from(metered),
                "{versioning:?} metered {metered}"
            );
        }
    }
}

/// S4.20 finding 6 (SEAM-25 §3.8 INV-BIL-02/-05; SEAM-21 INV-ADM-02): a metered ONE-SYNC Complete (its ordered
/// background publication, `complete_upload_ordered`) over a metered 60-byte null version writes the same evidence a
/// two-sync Complete does, in the transaction that moves `0x0004`: transition 2, `+L_new − 60`, no version delta; the
/// counter moves by the same amount and the billed level equals the counter (both `L_new`). A Superseded ordered
/// Complete (a later write is current) retains no version: no evidence and no counter move. Then a DELETE of the
/// assembled object nets both to exactly 0.
#[test]
fn s420_a_metered_one_sync_complete_over_a_null_version_bills_what_the_counter_moves() {
    use crate::pipeline::multipart::CompleteFate;
    use crate::pipeline::multipart::plan_complete;
    use crate::pipeline::multipart::tests::{complete_req, listed_of, ordered_metered};
    let (md, ctx, b) = upload_over(Versioning::Unversioned, Some(60));
    let counted0 = counted(&md, &ctx, b);
    assert_eq!((counted0, billed(&md, &ctx, LOGICAL)), (60, 60));
    let k = key(KEY);
    let listed = listed_of(BOTH);
    let mut r = complete_req(&ctx, &k, &listed, 0xC5);
    r.metered = true;
    let plan = block_on(plan_complete(&md, &r)).unwrap();
    let id = OutboxEventId::from_bytes([0xC1; 16]).unwrap();
    // ordered before the 60-byte version (its order stamp older than the head's): Superseded, nothing billed or counted
    let (fate, _) = ordered_metered(&md, &ctx, &plan, 0xC5, -1, true, Some(id)).unwrap();
    assert_eq!(fate, CompleteFate::Superseded);
    assert!(evidence_of(&md, &ctx, commit(0xC5)).is_empty());
    assert_eq!(
        counted(&md, &ctx, b),
        counted0,
        "a Superseded Complete counts nothing"
    );

    let (md, ctx, b) = upload_over(Versioning::Unversioned, Some(60));
    let mut r = complete_req(&ctx, &k, &listed, 0xC5);
    r.metered = true;
    let plan = block_on(plan_complete(&md, &r)).unwrap();
    let (fate, _) = ordered_metered(&md, &ctx, &plan, 0xC5, 1, true, Some(id)).unwrap();
    assert_eq!(fate, CompleteFate::Published);
    let len = i64::try_from(crate::pipeline::multipart::MIN_PART_SIZE + 7).unwrap();
    let ev = evidence_of(&md, &ctx, commit(0xC5));
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].transition, 2, "a null-version overwrite");
    assert_eq!(ev[0].deltas, vec![ld(LOGICAL, len - 60)]);
    assert_eq!(
        counted(&md, &ctx, b) - counted0,
        len - 60,
        "the counter's move, the same"
    );
    assert_eq!(billed(&md, &ctx, LOGICAL), counted(&md, &ctx, b));
    assert_eq!(billed(&md, &ctx, VERSIONS), 1);
    // the generation the ordered helper publishes (`commit ^ 0x0F`)
    let generation = InternalGenerationId::from_bytes([0xC5 ^ 0x0F; 16]).unwrap();
    run(&md, &req(&ctx, &k, generation, 0xD0, None, true)).unwrap();
    assert_eq!(
        (billed(&md, &ctx, LOGICAL), billed(&md, &ctx, VERSIONS)),
        (0, 0)
    );
    assert_eq!(counted(&md, &ctx, b), 0);
}
