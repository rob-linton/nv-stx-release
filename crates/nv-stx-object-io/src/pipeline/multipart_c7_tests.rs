//! q79 C7 (design note 2 P0; nv-stx's SEAM-05 ruling of 13 November 2026): a multipart part of more than 16 records is
//! one manifest, leaf pages 1..=n of at most 16 records each staged in its own transaction, and an Interior root
//! (page 0) the part commit writes with the part row.

use super::*;

use crate::pipeline::publication::{MAX_PART_LEAVES, chunk_count, part_leaves_fit};
use nv_stx_format::manifest::InteriorEntry;

/// 5 MiB in 40 records of 128 KiB: the smallest non-final part, three leaf pages (16, 16, 8 records).
pub(crate) const REC: u64 = 131_072;
pub(crate) const RECORDS: usize = 40;
/// Part 1's generation and commit (records numbered from its generation, as every case's).
const G: u8 = 0x21;
const C: u8 = 0x31;

pub(crate) fn leaf_commits(n: usize, from: u8) -> Vec<CommitId> {
    (0..n)
        .map(|i| CommitId::from_bytes([from + u8::try_from(i).unwrap(); 16]).unwrap())
        .collect()
}

pub(crate) fn big_case() -> Case {
    Case::new(G, C, &[REC; RECORDS])
}

/// Commits part `n` of `case` with `leaves`.
pub(crate) fn commit_big(
    md: &Mem,
    ctx: &RequestContext,
    case: &Case,
    n: u16,
    leaves: &[CommitId],
) -> Result<PartOutcome, NvStxError> {
    let mut staged = case.req(ctx);
    staged.etag = E1.to_vec();
    // the kind-7 handoff its first leaf transaction commits
    staged.staged_event_id = Some(nv_stx_types::id::OutboxEventId::from_bytes([0x7E; 16]).unwrap());
    block_on(commit_part(
        md,
        &PartCommitRequest {
            staged: &staged,
            upload_id: upload_id(),
            part_number: n,
            checksum_alg: 0,
            checksum: None,
            leaves,
        },
    ))
}

fn page_bytes(md: &Mem, ctx: &RequestContext, case: &Case, page: u32) -> Option<Vec<u8>> {
    read::<ManifestPageBody>(md, ctx, &page_key_in(KEY, case.manifest, page))
        .map(|p| p.record.as_bytes().to_vec())
}

/// q79 C7 ALLOW: a 40-record part commits as three leaf pages (16, 16 and 8 records, each in its own transaction, at
/// part offsets) under an Interior root (page 0, level 1) whose entries name pages 1..=3 with their ranges and SHA-256s,
/// written with the part row in a fourth transaction; every record has its directory entry, and there is no page 4.
#[test]
fn c7_a_part_over_16_records_commits_its_leaf_pages_under_an_interior_root() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let case = big_case();
    assert_eq!(chunk_count(case.receipts.len()), 3);
    let commits = md.0.lock().unwrap().commits;
    let o = commit_big(&md, &ctx, &case, 1, &leaf_commits(3, 0xD0)).unwrap();
    assert_eq!(o.part_generation, 1);
    assert_eq!(
        md.0.lock().unwrap().commits,
        commits + 4,
        "three leaf transactions and the part's"
    );
    let p = read::<MultipartPart>(&md, &ctx, &part_key(1))
        .unwrap()
        .record;
    assert_eq!(p.size, REC * RECORDS as u64);
    assert_eq!(p.staged_manifest_id, case.manifest.as_bytes().to_vec());
    let root = decode_manifest_page(
        &page_bytes(&md, &ctx, &case, 0).unwrap(),
        AuthTagPolicy::Absent,
    )
    .unwrap();
    assert!(root.root && !root.assembly);
    assert_eq!(root.page_level, 1);
    let Entries::Interior(es) = &root.entries else {
        panic!("the part root is an Interior page")
    };
    let want = [(1u32, 0u64, 16u64), (2, 16, 32), (3, 32, 40)];
    assert_eq!(es.len(), 3);
    for (e, (n, a, b)) in es.iter().zip(want) {
        let bytes = page_bytes(&md, &ctx, &case, n).unwrap();
        assert_eq!(
            *e,
            InteriorEntry {
                child_page_number: n,
                logical_start: a * REC,
                logical_end: b * REC,
                child_sha256: sha256(&bytes).try_into().unwrap(),
            }
        );
        let leaf = decode_manifest_page(&bytes, AuthTagPolicy::Absent).unwrap();
        assert!(!leaf.root && leaf.page_level == 0 && leaf.page_number == n);
        assert_eq!(
            (
                leaf.logical_start,
                leaf.logical_end,
                leaf.object_logical_length
            ),
            (a * REC, b * REC, REC * RECORDS as u64)
        );
        let Entries::Leaf(ls) = &leaf.entries else {
            panic!("a leaf page")
        };
        assert_eq!(ls.len() as u64, b - a);
        assert_eq!(ls[0].logical_offset, a * REC, "part offsets");
    }
    assert!(page_bytes(&md, &ctx, &case, 4).is_none(), "no page 4");
    for r in &case.receipts {
        let k = RecordDirectoryKey {
            bucket: bucket_ctx().bucket,
            key: key(KEY),
            record: r.record_id,
        };
        assert!(read::<RecordDirectoryEntry>(&md, &ctx, &k).is_some());
    }
}

/// q79 C7 DENY (wiring): leaf identities that are not one fresh commit per leaf (too few, too many, the part's own
/// commit, a repeat) refuse the part `ERR_INTERNAL` before any transaction; no leaves at all keeps today's
/// `ERR_UNSUPPORTED` (a caller that minted none). Nothing is written.
#[test]
fn c7_a_part_whose_leaf_identities_do_not_fit_is_refused_before_any_write() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let case = big_case();
    let before = rows(&md);
    let own = CommitId::from_bytes([C; 16]).unwrap();
    let mut repeat = leaf_commits(3, 0xD0);
    repeat[2] = repeat[0];
    for (what, leaves, code) in [
        ("two", leaf_commits(2, 0xD0), err::ERR_INTERNAL),
        ("four", leaf_commits(4, 0xD0), err::ERR_INTERNAL),
        (
            "own commit",
            vec![own, repeat[1], repeat[2]],
            err::ERR_INTERNAL,
        ),
        ("repeat", repeat.clone(), err::ERR_INTERNAL),
        ("none", Vec::new(), err::ERR_UNSUPPORTED),
    ] {
        let e = commit_big(&md, &ctx, &case, 1, &leaves).unwrap_err();
        assert_eq!(e.code(), code, "{what}");
        assert_eq!(rows(&md), before, "{what}: nothing written");
    }
}

/// q79 C7 DENY (nv-stx's conditions (i) and (ii)): leaf page keys are create-only, and the part commits only over
/// exactly pages 1..=n. A page 2 already present (other bytes) abandons the part at its leaf
/// (`IO_CANDIDATE_ABANDONED`); a stray page 4 refuses the part commit (`IO_INTEGRITY_FAILURE`). Neither writes the part
/// row or the root.
#[test]
fn c7_a_part_never_commits_over_pages_it_did_not_stage() {
    let ctx = context();
    for (what, page, code) in [
        ("page 2 present", 2u32, io::IO_CANDIDATE_ABANDONED),
        ("stray page 4", 4, io::IO_INTEGRITY_FAILURE),
    ] {
        let md = Mem::default();
        seed_bucket(&md, &ctx, Versioning::Unversioned);
        create(&md, &ctx, KEY).unwrap();
        let case = big_case();
        let other = page_of_case(&ctx, &Case::new(0x2A, 0x3A, &[5]));
        put_row(&md, &ctx, &page_key_in(KEY, case.manifest, page), &other);
        let e = commit_big(&md, &ctx, &case, 1, &leaf_commits(3, 0xD0)).unwrap_err();
        assert_eq!(e.code(), code, "{what}");
        assert!(
            read::<MultipartPart>(&md, &ctx, &part_key(1)).is_none(),
            "{what}: no part row"
        );
        assert!(page_bytes(&md, &ctx, &case, 0).is_none(), "{what}: no root");
    }
}

/// Some valid manifest page's body (another case's leaf root), as a forged or stray row would hold.
fn page_of_case(ctx: &RequestContext, c: &Case) -> ManifestPageBody {
    crate::pipeline::publication::staged_manifest(&c.req(ctx))
        .unwrap()
        .page
}

/// q79 C7 (nv-stx's amended ruling Q1(b)): the leaf bound is one Interior page's 509 entries; a 5 GiB part (S3's
/// largest) is 1,280 records at the product's 4 MiB records, 80 leaves, so the guard is an invariant, never a client's
/// refusal: 509 fits, 510 does not.
#[test]
fn c7_the_part_leaf_guard_admits_509_leaves_and_refuses_510() {
    assert_eq!(MAX_PART_LEAVES, 509);
    assert!(part_leaves_fit(509));
    assert!(!part_leaves_fit(510));
    let records = usize::try_from(
        crate::pipeline::engine::MAX_PUT_SIZE
            .div_ceil(crate::pipeline::engine::EngineLimits::DEFAULT.record_size),
    )
    .unwrap();
    assert_eq!(records, 1_280);
    assert_eq!(chunk_count(records), 80);
    assert!(part_leaves_fit(chunk_count(records)));
}

/// q79 C7 ALLOW (Q4: Complete stays one transaction): Complete over a 40-record part (Interior root) and a small part
/// publishes one ASSEMBLY whose first entry names the part's Interior root by its digest and range.
#[test]
fn c7_complete_over_a_part_with_an_interior_root_publishes_its_assembly() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let case = big_case();
    commit_big(&md, &ctx, &case, 1, &leaf_commits(3, 0xD0)).unwrap();
    // generation 0x26: its record numbers start past part 1's 40 (0x88..=0xAF)
    part_with(&md, &ctx, 2, (0x26, 0x36), 7, E2).unwrap();
    let commits = md.0.lock().unwrap().commits;
    let out = complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5).unwrap();
    assert_eq!(out.logical_length, REC * RECORDS as u64 + 7);
    assert_eq!(md.0.lock().unwrap().commits, commits + 1, "one transaction");
    let page = page_of(&md, &ctx, COMPLETE_MANIFEST);
    let p = decode_manifest_page(page.as_bytes(), AuthTagPolicy::Absent).unwrap();
    let Entries::Part(entries) = p.entries else {
        panic!("an assembly root")
    };
    assert_eq!(entries[0].part_manifest_id, *case.manifest.as_bytes());
    assert_eq!(
        (entries[0].logical_start, entries[0].logical_end),
        (0, REC * RECORDS as u64)
    );
    assert_eq!(
        entries[0].part_root_sha256.to_vec(),
        sha256(&page_bytes(&md, &ctx, &case, 0).unwrap())
    );
}

/// q79 C7 (nv-stx's ruling 1 on 2b44cd238: pin the premise kind 7 rests on): once the upload is Completed, an UploadPart
/// of an existing part number (a paged one or a small one) is refused and the part row is byte-for-byte unchanged. Kind
/// 7 reads the part row instead of the ASSEMBLY entry; the two agree only while this holds.
#[test]
fn c7_a_completed_uploads_part_rows_never_change() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let big = big_case();
    commit_big(&md, &ctx, &big, 1, &leaf_commits(3, 0xD0)).unwrap();
    // generation 0x26: its record numbers start past part 1's 40
    part_with(&md, &ctx, 2, (0x26, 0x36), 7, E2).unwrap();
    complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5).unwrap();
    let row = |n| {
        let mut b = Vec::new();
        read::<MultipartPart>(&md, &ctx, &part_key(n))
            .unwrap()
            .record
            .encode_body(&mut b)
            .unwrap();
        b
    };
    let before = (row(1), row(2));
    // a small re-upload of either part (generation 0x27: fresh record numbers), and a paged re-upload of part 1
    assert!(part_with(&md, &ctx, 1, (0x27, 0x37), 7, E2).is_err());
    assert!(part_with(&md, &ctx, 2, (0x27, 0x37), 7, E2).is_err());
    let again = Case::new(0x20, 0x3B, &[REC; RECORDS]);
    assert!(commit_big(&md, &ctx, &again, 1, &leaf_commits(3, 0xE0)).is_err());
    assert_eq!(
        (row(1), row(2)),
        before,
        "a Completed upload's part rows are frozen"
    );
}

/// q79 C7 (nv-stx's ruling 1: confirm the Complete-drop path): a paged part a Complete does not list keeps its part row
/// (so kind 7 leaves it alone), and the upload gate (Q3, walking the part's root) retires all 40 of its leaf records
/// once the low-water mark passes `completed_ts`, while the listed part stays.
#[test]
fn c7_a_paged_part_a_complete_drops_retires_through_the_upload_gate() {
    use crate::pipeline::reclaim::{AbortedUpload, reclaim_upload};
    use nv_stx_errors::Deadline;
    use nv_stx_metadata::records::record_directory::ProtectionState;
    use std::time::{Duration, Instant};
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let big = big_case();
    commit_big(&md, &ctx, &big, 1, &leaf_commits(3, 0xD0)).unwrap();
    part_with(&md, &ctx, 2, (0x26, 0x36), 7, E2).unwrap();
    complete(&md, &ctx, KEY, &[(2, E2)], 0xC5).unwrap();
    let scope = MetadataScope::for_maintenance(
        &ctx,
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    );
    let u = AbortedUpload {
        bucket: bucket_ctx().bucket,
        key: key(KEY),
        upload: upload_id(),
        generation: InternalGenerationId::from_bytes([0x5A; 16]).unwrap(),
    };
    let mut n = 0u16;
    let mut gate = |lwm| {
        block_on(reclaim_upload(
            &md,
            &scope,
            &u,
            &crate::pipeline::reclaim::LiveLeases::default(),
            lwm,
            1_000,
            || {
                n += 1;
                let [a, b] = n.to_be_bytes();
                Ok(
                    CommitId::from_bytes([0xE7, a, b, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3])
                        .unwrap(),
                )
            },
        ))
        .unwrap()
    };
    let state = |record| {
        let row = read::<RecordDirectoryEntry>(
            &md,
            &ctx,
            &RecordDirectoryKey {
                bucket: bucket_ctx().bucket,
                key: key(KEY),
                record,
            },
        )
        .unwrap()
        .record;
        ProtectionState::try_from(row.protection_state).unwrap()
    };
    assert_eq!(gate(0), None, "the first pass stamps completed_ts");
    let mut u_row = Vec::new();
    let ts = read::<MultipartUpload>(
        &md,
        &ctx,
        &MultipartUploadKey {
            bucket: bucket_ctx().bucket,
            upload: upload_id(),
        },
    )
    .unwrap()
    .record;
    u_row.push(ts.completed_ts);
    assert_eq!(gate(u_row[0] + 1), Some(RECORDS));
    assert!(
        big.receipts
            .iter()
            .all(|r| state(r.record_id) == ProtectionState::Retiring),
        "the dropped paged part's leaves retire"
    );
    let listed = nv_stx_types::id::RecordId::from_bytes([0x80 + (6 << 3); 16]).unwrap();
    assert_eq!(
        state(listed),
        ProtectionState::Protected,
        "the listed part stays"
    );
}

/// q79 C8b: commits part `n` of `case` by order (an answered, one-sync part) with `leaves`.
pub(crate) fn commit_big_ordered(
    md: &Mem,
    ctx: &RequestContext,
    case: &Case,
    n: u16,
    leaves: &[CommitId],
) -> Result<(PartOutcome, PartFate), NvStxError> {
    let mut staged = case.req(ctx);
    staged.etag = E1.to_vec();
    staged.staged_event_id = Some(nv_stx_types::id::OutboxEventId::from_bytes([0x7E; 16]).unwrap());
    block_on(commit_part_ordered(
        md,
        &PartCommitRequest {
            staged: &staged,
            upload_id: upload_id(),
            part_number: n,
            checksum_alg: 0,
            checksum: None,
            leaves,
        },
    ))
}

/// q79 C8b (resumable staging; nv-stx's ruling, Gap 2): an answered part whose staging stopped after its first two
/// leaves (a stray page 3: the leaf conflicts, the part is abandoned with nothing committed) commits whole on a later
/// attempt under the same identities: leaves 1 and 2 are not staged again (their markers read Committed), leaf 3 is,
/// and the part row and root land in the part's own transaction (Stored: row and marker in ONE transaction, the
/// premise of the kind 9 Committed rule). The root names every leaf with its stored page's digest.
#[test]
fn c8b_an_answered_parts_staging_resumes_under_its_identities_and_commits_whole() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let case = big_case();
    let leaves = leaf_commits(3, 0xD0);
    let stray = page_key_in(KEY, case.manifest, 3);
    put_row(
        &md,
        &ctx,
        &stray,
        &page_of_case(&ctx, &Case::new(0x2A, 0x3A, &[5])),
    );
    let e = commit_big_ordered(&md, &ctx, &case, 1, &leaves).unwrap_err();
    assert_eq!(
        e.code(),
        io::IO_CANDIDATE_ABANDONED,
        "harness: stopped at leaf 3"
    );
    assert!(page_bytes(&md, &ctx, &case, 1).is_some() && page_bytes(&md, &ctx, &case, 2).is_some());
    assert!(read::<MultipartPart>(&md, &ctx, &part_key(1)).is_none());
    {
        let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
        md.0.lock()
            .unwrap()
            .rows
            .remove(&stray.encode(&scope).unwrap());
    }
    let commits = md.0.lock().unwrap().commits;
    let (o, fate) = commit_big_ordered(&md, &ctx, &case, 1, &leaves).unwrap();
    assert_eq!(fate, PartFate::Stored);
    assert_eq!(
        md.0.lock().unwrap().commits,
        commits + 2,
        "leaf 3's transaction and the part's: leaves 1 and 2 are not staged again"
    );
    let p = read::<MultipartPart>(&md, &ctx, &part_key(1))
        .unwrap()
        .record;
    assert_eq!(p.staged_manifest_id, case.manifest.as_bytes().to_vec());
    assert_eq!(p.part_generation, o.part_generation);
    let root = decode_manifest_page(
        &page_bytes(&md, &ctx, &case, 0).unwrap(),
        AuthTagPolicy::Absent,
    )
    .unwrap();
    let Entries::Interior(es) = &root.entries else {
        panic!("an Interior root")
    };
    assert_eq!(es.len(), 3);
    for e in es {
        let bytes = page_bytes(&md, &ctx, &case, e.child_page_number).unwrap();
        assert_eq!(e.child_sha256.to_vec(), sha256(&bytes));
    }
}

/// q79 C8b backstop (as C3's): a resumed part whose skipped leaf's records are no longer Protected (CP-017 retired
/// them meanwhile) is refused `IO_INTEGRITY_FAILURE` inside the part commit: no part row, no root, never a part over
/// retired rows.
#[test]
fn c8b_a_resumed_part_over_a_retired_leaf_is_refused() {
    use nv_stx_metadata::records::record_directory::ProtectionState;
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let case = big_case();
    let leaves = leaf_commits(3, 0xD0);
    let stray = page_key_in(KEY, case.manifest, 3);
    put_row(
        &md,
        &ctx,
        &stray,
        &page_of_case(&ctx, &Case::new(0x2A, 0x3A, &[5])),
    );
    let _ = commit_big_ordered(&md, &ctx, &case, 1, &leaves).unwrap_err();
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    md.0.lock()
        .unwrap()
        .rows
        .remove(&stray.encode(&scope).unwrap());
    // leaf 1's first record retired meanwhile
    let k = RecordDirectoryKey {
        bucket: bucket_ctx().bucket,
        key: key(KEY),
        record: case.receipts[0].record_id,
    };
    let mut row = read::<RecordDirectoryEntry>(&md, &ctx, &k).unwrap().record;
    row.protection_state = ProtectionState::Retiring as i32;
    row.retiring_since_ts = Some(1);
    put_row(&md, &ctx, &k, &row);
    let e = commit_big_ordered(&md, &ctx, &case, 1, &leaves).unwrap_err();
    assert_eq!(e.code(), io::IO_INTEGRITY_FAILURE);
    assert!(
        read::<MultipartPart>(&md, &ctx, &part_key(1)).is_none(),
        "no part row"
    );
    assert!(page_bytes(&md, &ctx, &case, 0).is_none(), "no root");
}
