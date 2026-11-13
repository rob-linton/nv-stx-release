//! q87 MP2c (lane nv-stx8): CP-017's upload-level reclaim gate, `reclaim::reclaim_upload` (design v2 §3.5, the XO's
//! brief of 10 Nov 2026), over MP2a's ordered Completes. A child of the multipart tests, for their part and Complete
//! helpers. The double's `start_ts` is its begin count, so a stamp is later than every transaction begun before it.
use super::*;
use crate::pipeline::reclaim::{AbortedUpload, reclaim_upload};
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::RecordDirectoryKey;
use nv_stx_metadata::records::record_directory::{ProtectionState, RecordDirectoryEntry};
use nv_stx_types::id::RecordId;
use std::time::{Duration, Instant};

const E3: &[u8] = b"\"00112233445566778899aabbccddeeff\"";
const E4: &[u8] = b"\"ffeeddccbbaa99887766554433221100\"";
const NOW_MS: u64 = 1_000;

fn maintenance(ctx: &RequestContext) -> MetadataScope {
    MetadataScope::for_maintenance(
        ctx,
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    )
}

fn gate_mint() -> impl FnMut() -> Result<CommitId, NvStxError> {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
    || {
        let [a, b] = NEXT
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .to_be_bytes();
        Ok(CommitId::from_bytes([0xE9, a, b, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]).unwrap())
    }
}

/// One run of the gate for KEY's upload at low-water mark `lwm`.
fn gate(md: &Mem, ctx: &RequestContext, lwm: u64) -> Option<usize> {
    let u = AbortedUpload {
        bucket: bucket_ctx().bucket,
        key: key(KEY),
        upload: upload_id(),
        generation: InternalGenerationId::from_bytes([0x5A; 16]).unwrap(),
    };
    block_on(reclaim_upload(
        md,
        &maintenance(ctx),
        &u,
        &crate::pipeline::reclaim::LiveLeases::default(),
        lwm,
        NOW_MS,
        gate_mint(),
    ))
    .unwrap()
}

/// The protection state of the one record of the part committed with generation `g` (the publication tests number a
/// case's records from `0x80 + 8 × (g mod 16)`).
fn part_state(md: &Mem, ctx: &RequestContext, g: u8) -> ProtectionState {
    let record = RecordId::from_bytes([0x80 + ((g & 0x0F) << 3); 16]).unwrap();
    let row = read::<RecordDirectoryEntry>(
        md,
        ctx,
        &RecordDirectoryKey {
            bucket: bucket_ctx().bucket,
            key: key(KEY),
            record,
        },
    )
    .unwrap()
    .record;
    ProtectionState::try_from(row.protection_state).unwrap()
}

fn assert_parts(md: &Mem, ctx: &RequestContext, want: &[(u8, ProtectionState)], why: &str) {
    for (g, s) in want {
        assert_eq!(
            part_state(md, ctx, *g),
            *s,
            "part of generation {g:#x}: {why}"
        );
    }
}

/// KEY's upload in a bucket of `versioning` with parts 1 (E1, 5 MiB), 2 (E2), 3 (E3) and 4 (E4), of generations
/// 0x21..=0x24.
fn four_parts(md: &Mem, ctx: &RequestContext, versioning: Versioning) {
    seed_bucket(md, ctx, versioning);
    create(md, ctx, KEY).unwrap();
    part_with(md, ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1).unwrap();
    part_with(md, ctx, 2, (0x22, 0x32), 7, E2).unwrap();
    part_with(md, ctx, 3, (0x23, 0x33), 7, E3).unwrap();
    part_with(md, ctx, 4, (0x24, 0x34), 7, E4).unwrap();
}

use ProtectionState::{Protected, Retiring};

/// MP2c ALLOW: an aborted upload past the low-water mark ends `Reclaimed` with every part retiring. Before that: a live
/// upload is untouched; the first pass only stamps `abort_ts`; a mark at the stamp is not past it (deny).
#[test]
fn mp2c_an_aborted_upload_past_the_lwm_ends_reclaimed_with_its_parts_retiring() {
    let ctx = context();
    let md = Mem::default();
    four_parts(&md, &ctx, Versioning::Unversioned);
    assert_eq!(gate(&md, &ctx, u64::MAX), Some(0), "a live upload");
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    assert_eq!(gate(&md, &ctx, 0), None, "the first pass stamps, not due");
    let ts = upload_row(&md, &ctx).abort_ts;
    assert!(ts > 0, "abort_ts stamped");
    assert_eq!(
        gate(&md, &ctx, ts),
        None,
        "deny: the mark at the stamp is not past it"
    );
    assert_eq!(state(&md, &ctx), UploadState::Aborted);
    let all_protected = [
        (0x21, Protected),
        (0x22, Protected),
        (0x23, Protected),
        (0x24, Protected),
    ];
    assert_parts(&md, &ctx, &all_protected, "not due");
    assert_eq!(gate(&md, &ctx, ts + 1), Some(4));
    assert_eq!(state(&md, &ctx), UploadState::Reclaimed);
    assert_eq!(upload_row(&md, &ctx).abort_ts, ts, "the stamp stays");
    let all_retiring = [
        (0x21, Retiring),
        (0x22, Retiring),
        (0x23, Retiring),
        (0x24, Retiring),
    ];
    assert_parts(&md, &ctx, &all_retiring, "reclaimed");
    assert_eq!(gate(&md, &ctx, ts + 1), Some(0), "idempotent");
}

/// MP2c DENY (design v2 H3): a hold blocks the gate, on an `Aborted` and on a `Completed` upload, whatever the mark.
#[test]
fn mp2c_a_hold_blocks_reclaim() {
    let ctx = context();
    let held = |md: &Mem| {
        block_on(hold_upload(
            md,
            &ctx,
            bucket_ctx().bucket,
            &key(KEY),
            upload_id(),
            CommitId::from_bytes([0xC7; 16]).unwrap(),
            T0 + 5,
            (
                CommitId::from_bytes([0xE7; 16]).unwrap(),
                InternalGenerationId::from_bytes([0xE8; 16]).unwrap(),
            ),
        ))
        .unwrap();
    };
    // Aborted, then held (a Complete acked within the Abort's lag and given up by the replay)
    let md = Mem::default();
    four_parts(&md, &ctx, Versioning::Unversioned);
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    held(&md);
    assert_eq!(gate(&md, &ctx, u64::MAX), Some(0));
    assert_eq!(gate(&md, &ctx, u64::MAX), Some(0));
    assert_eq!(
        state(&md, &ctx),
        UploadState::Aborted,
        "never Reclaimed while held"
    );
    assert_parts(&md, &ctx, &[(0x21, Protected), (0x24, Protected)], "held");
    // Completed by [1, 2], then held: part 3, listed by nothing published, stays too
    let md = Mem::default();
    four_parts(&md, &ctx, Versioning::Unversioned);
    let p = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    ordered(&md, &ctx, &p, 0xD1, 10).unwrap();
    held(&md);
    assert_eq!(gate(&md, &ctx, u64::MAX), Some(0));
    assert_eq!(gate(&md, &ctx, u64::MAX), Some(0));
    assert_eq!(
        upload_row(&md, &ctx).completed_ts,
        0,
        "a held upload is not even stamped"
    );
    assert_parts(&md, &ctx, &[(0x23, Protected), (0x24, Protected)], "held");
}

/// MP2c DENY (design v2 H2): C1 [1, 2] and C2 [1, 3] are both acked before the transition (each read the upload
/// `Initiated`); C1's publication is the transition. The gate stamps `completed_ts` after it, and while the mark is not
/// past the stamp nothing retires, though C2 is not published yet. Once C2 publishes and the mark passes, part 3 (C2's
/// own) and part 1 stay; part 2 (only the superseded C1's, in an unversioned bucket) and part 4 (unlisted) retire.
#[test]
fn mp2c_a_complete_acked_after_the_transition_but_before_the_stamp_keeps_its_parts() {
    let ctx = context();
    let md = Mem::default();
    four_parts(&md, &ctx, Versioning::Unversioned);
    let p1 = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    let p2 = plan_as(&md, &ctx, &[(1, E1), (3, E3)], 0x6C).unwrap();
    assert_eq!(
        ordered(&md, &ctx, &p1, 0xD1, 10).unwrap().0,
        CompleteFate::Published
    );
    assert_eq!(gate(&md, &ctx, 0), None, "the first pass stamps, not due");
    let ts = upload_row(&md, &ctx).completed_ts;
    assert!(ts > 0, "completed_ts stamped");
    assert_eq!(
        gate(&md, &ctx, ts),
        None,
        "deny: C2 (ordered before the stamp) may still be pending"
    );
    let all_protected = [
        (0x21, Protected),
        (0x22, Protected),
        (0x23, Protected),
        (0x24, Protected),
    ];
    assert_parts(&md, &ctx, &all_protected, "not due");
    assert_eq!(
        ordered(&md, &ctx, &p2, 0xD2, 20).unwrap().0,
        CompleteFate::Published
    );
    assert_eq!(upload_row(&md, &ctx).completions.len(), 2);
    assert_eq!(
        upload_row(&md, &ctx).completed_ts,
        ts,
        "a later completion keeps the stamp"
    );
    assert_eq!(gate(&md, &ctx, ts + 1), Some(2));
    assert_parts(
        &md,
        &ctx,
        &[
            (0x21, Protected),
            (0x23, Protected),
            (0x22, Retiring),
            (0x24, Retiring),
        ],
        "C2 is the head",
    );
    assert_eq!(gate(&md, &ctx, ts + 1), Some(0), "idempotent");
}

/// MP2c DENY (the XO's brief; design v2 H2's union): in a versioning-enabled bucket C1 [1, 2] is noncurrent under
/// C2 [1, 3] and still reads its parts, so parts 1, 2 and 3 (part 3 listed only by the second Complete) all stay; only
/// part 4, listed by no Complete, retires.
#[test]
fn mp2c_a_noncurrent_completed_version_keeps_its_parts_and_so_does_the_second_completes_own_part() {
    let ctx = context();
    let md = Mem::default();
    // multipart is refused in a versioned or suspended bucket (multipart.rs, ERR_UNSUPPORTED): the upload completes
    // unversioned and versioning is then enabled, which is how a completion becomes a noncurrent version today
    four_parts(&md, &ctx, Versioning::Unversioned);
    let p1 = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    let p2 = plan_as(&md, &ctx, &[(1, E1), (3, E3)], 0x6C).unwrap();
    ordered(&md, &ctx, &p1, 0xD1, 10).unwrap();
    ordered(&md, &ctx, &p2, 0xD2, 20).unwrap();
    seed_bucket(&md, &ctx, Versioning::Enabled);
    assert_eq!(gate(&md, &ctx, 0), None);
    let ts = upload_row(&md, &ctx).completed_ts;
    assert_eq!(gate(&md, &ctx, ts + 1), Some(1));
    assert_parts(
        &md,
        &ctx,
        &[
            (0x21, Protected),
            (0x22, Protected),
            (0x23, Protected),
            (0x24, Retiring),
        ],
        "both completions are versions",
    );
}

/// MP2c: an Abort overridden by an acked Complete (`Aborted → Completed`) after the gate stamped `abort_ts` is never
/// reclaimed as aborted: the gate meets `Completed`, stamps `completed_ts`, waits for it, and then keeps the
/// Complete's parts.
#[test]
fn mp2c_an_overridden_abort_keeps_the_completes_parts() {
    let ctx = context();
    let md = Mem::default();
    four_parts(&md, &ctx, Versioning::Unversioned);
    let p = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    assert_eq!(gate(&md, &ctx, 0), None);
    let ats = upload_row(&md, &ctx).abort_ts;
    assert!(ats > 0);
    assert_eq!(
        ordered(&md, &ctx, &p, 0xD1, 10).unwrap(),
        (CompleteFate::Published, true)
    );
    assert_eq!(
        gate(&md, &ctx, ats + 1),
        None,
        "Completed now: stamped afresh, not due"
    );
    assert_eq!(state(&md, &ctx), UploadState::Completed);
    let cts = upload_row(&md, &ctx).completed_ts;
    assert!(cts > ats);
    assert_parts(
        &md,
        &ctx,
        &[(0x21, Protected), (0x23, Protected)],
        "not due",
    );
    assert_eq!(gate(&md, &ctx, cts + 1), Some(2));
    assert_parts(
        &md,
        &ctx,
        &[
            (0x21, Protected),
            (0x22, Protected),
            (0x23, Retiring),
            (0x24, Retiring),
        ],
        "the Complete's parts stay",
    );
}
