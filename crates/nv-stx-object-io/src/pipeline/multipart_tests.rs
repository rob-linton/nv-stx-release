//! PILOT multipart S1 over the publication tests' in-memory `MetadataAuthority` double (`Mem`): every body passes the
//! metadata crate's own `encode_body`/`decode_body`, and every write commit needs its marker. Every DENY also checks
//! that nothing was written. Never integration evidence (real TiKV is the bed's run).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

use nv_stx_metadata::authority::{Record, RecordDirectoryKey, RecordKey};
use nv_stx_metadata::records::policy_state::BucketState;
use nv_stx_metadata::records::record_directory::{ManifestPageBody, RecordDirectoryEntry};
use nv_stx_types::Cbe;

use crate::pipeline::publication::tests::{Case, KEY, Mem, block_on, bucket_ctx, context, read};

const UPLOAD: u8 = 0x55;
const OTHER_KEY: &[u8] = b"photos/b.jpg";

fn upload_id() -> UploadId {
    UploadId::from_bytes([UPLOAD; 16]).unwrap()
}

fn key(k: &[u8]) -> ObjectKey {
    ObjectKey::from_wire_bytes(k).unwrap()
}

fn scope(ctx: &RequestContext) -> MetadataScope {
    MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap()
}

/// The bucket's record, with `versioning`, as the bed seeds it.
fn seed_bucket(md: &Mem, ctx: &RequestContext, versioning: Versioning) {
    let b = bucket_ctx();
    let rec = BucketRecord {
        bucket_id: b.bucket.as_bytes().to_vec(),
        name: b"photos".to_vec(),
        owner_principal: vec![6; 16],
        created_at_ns: 1,
        versioning: versioning as i32,
        encryption_profile: b.encryption.id.as_bytes().to_vec(),
        pipeline_generation: b.pipeline_generation.get(),
        bucket_policy_generation: 1,
        state: BucketState::Active as i32,
        context: b.to_cbe_vec(),
    };
    let k = BucketRecordKey { bucket: b.bucket }
        .encode(&scope(ctx))
        .unwrap();
    let mut body = Vec::new();
    rec.encode_body(&mut body).unwrap();
    md.0.lock().unwrap().rows.insert(k, (body, 1));
}

fn upload_req<'a>(ctx: &'a RequestContext, k: &'a ObjectKey, commit: u8) -> UploadRequest<'a> {
    UploadRequest {
        ctx,
        bucket: bucket_ctx().bucket,
        key: k,
        upload_id: upload_id(),
        generation: InternalGenerationId::from_bytes([commit ^ 0x0F; 16]).unwrap(),
        commit_id: CommitId::from_bytes([commit; 16]).unwrap(),
        now_ns: 1_762_000_000_000_000_000,
        placement_generation: 7,
    }
}

fn create(md: &Mem, ctx: &RequestContext, k: &[u8]) -> Result<(), NvStxError> {
    let k = key(k);
    block_on(create_upload(md, &upload_req(ctx, &k, 0xC1)))
}

fn abort(md: &Mem, ctx: &RequestContext, k: &[u8], commit: u8) -> Result<(), NvStxError> {
    let k = key(k);
    block_on(abort_upload(md, &upload_req(ctx, &k, commit)))
}

/// Commits part `part` from a 5-byte candidate of generation `g`, commit `c` (manifest `g + 0x60`).
fn part(
    md: &Mem,
    ctx: &RequestContext,
    part: u16,
    g: u8,
    c: u8,
) -> Result<PartOutcome, NvStxError> {
    let case = Case::new(g, c, &[5]);
    let staged = case.req(ctx);
    block_on(commit_part(
        md,
        &PartCommitRequest {
            staged: &staged,
            upload_id: upload_id(),
            part_number: part,
        },
    ))
}

fn upload_key() -> MultipartUploadKey {
    MultipartUploadKey {
        bucket: bucket_ctx().bucket,
        upload: upload_id(),
    }
}

fn part_key(n: u16) -> MultipartPartKey {
    MultipartPartKey {
        bucket: bucket_ctx().bucket,
        upload: upload_id(),
        part: n,
    }
}

fn rows(md: &Mem) -> usize {
    md.0.lock().unwrap().rows.len()
}

fn state(md: &Mem, ctx: &RequestContext) -> UploadState {
    read::<MultipartUpload>(md, ctx, &upload_key())
        .unwrap()
        .record
        .upload_state()
        .unwrap()
}

/// ALLOW: Create writes the upload `Initiated`, pinning the context's owner, policy, pipeline and encryption profile
/// and the Dispatch's placement generation, in one commit with its own marker.
#[test]
fn create_allow_writes_the_upload_initiated_with_its_pins() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let u = read::<MultipartUpload>(&md, &ctx, &upload_key())
        .unwrap()
        .record;
    assert_eq!(u.upload_state().unwrap(), UploadState::Initiated);
    assert_eq!(u.key, KEY);
    assert_eq!(u.upload_id, vec![UPLOAD; 16]);
    assert_eq!(u.owner_principal, vec![6; 16]);
    assert!(u.initiator.is_empty() && u.writer_fence.is_empty());
    assert_eq!(u.policy_generation, 4);
    assert_eq!(u.pipeline_generation, 1);
    assert_eq!(u.placement_generation, 7);
    assert_eq!(u.encryption_profile, vec![14; 16]);
    let s = md.0.lock().unwrap();
    assert_eq!(s.markers.len(), 1);
    assert_eq!(s.markers[0].commit_id, vec![0xC1; 16]);
}

/// DENY: a versioned or suspended bucket is `ERR_UNSUPPORTED` (versioned multipart is out of the pilot), and nothing
/// is written.
#[test]
fn create_deny_versioned_bucket_is_unsupported_and_writes_nothing() {
    for v in [Versioning::Enabled, Versioning::Suspended] {
        let ctx = context();
        let md = Mem::default();
        seed_bucket(&md, &ctx, v);
        let before = rows(&md);
        assert_eq!(
            create(&md, &ctx, KEY).unwrap_err().code(),
            err::ERR_UNSUPPORTED,
            "{v:?}"
        );
        assert_eq!(rows(&md), before);
        assert!(md.0.lock().unwrap().markers.is_empty());
    }
}

/// DENY: an existing upload ID is never overwritten, and a bucket without a record is concealed.
#[test]
fn create_deny_existing_upload_id_and_absent_bucket() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    let before = rows(&md);
    // even an aborted upload's ID is never re-created
    assert_eq!(
        create(&md, &ctx, OTHER_KEY).unwrap_err().code(),
        err::ERR_INTERNAL
    );
    assert_eq!(rows(&md), before);
    assert_eq!(state(&md, &ctx), UploadState::Aborted);

    let empty = Mem::default();
    assert_eq!(
        create(&empty, &ctx, KEY).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(rows(&empty), 0);
}

/// ALLOW: Abort marks the upload `Aborted`; a second Abort finds no `Initiated` upload (the concealed miss).
#[test]
fn abort_allow_marks_the_upload_aborted() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    assert_eq!(state(&md, &ctx), UploadState::Aborted);
    assert_eq!(
        abort(&md, &ctx, KEY, 0xA2).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
}

/// DENY (security, tenancy; review MED-2 of PR M): an Abort naming the upload under another object key is the same
/// concealed miss as an absent upload, and the upload stays `Initiated`. The control: the right key aborts it.
#[test]
fn abort_deny_wrong_object_key_is_concealed_and_changes_nothing() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let before = rows(&md);
    let wrong = abort(&md, &ctx, OTHER_KEY, 0xA1).unwrap_err();
    let absent = abort(&Mem::default(), &ctx, KEY, 0xA1).unwrap_err();
    assert_eq!(wrong.code(), err::ERR_CONCEALED_NOT_FOUND);
    // indistinguishable from an absent upload
    assert_eq!(wrong.code(), absent.code());
    assert_eq!(wrong.kind(), absent.kind());
    assert_eq!(rows(&md), before);
    assert_eq!(state(&md, &ctx), UploadState::Initiated);
    assert_eq!(md.0.lock().unwrap().markers.len(), 1);
    // PRESERVE: the upload's own key still aborts it
    abort(&md, &ctx, KEY, 0xA3).unwrap();
    assert_eq!(state(&md, &ctx), UploadState::Aborted);
}

/// ALLOW: a part commits generation 1 with its staged manifest: the MultipartPart names the page's manifest, and the
/// page and the RecordDirectory entry are written with it.
#[test]
fn part_allow_commits_generation_one_with_its_staged_manifest() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let before = rows(&md);
    let o = part(&md, &ctx, 1, 0x21, 0x31).unwrap();
    assert_eq!(o.part_generation, 1);
    let p = read::<MultipartPart>(&md, &ctx, &part_key(1))
        .unwrap()
        .record;
    let case = Case::new(0x21, 0x31, &[5]);
    assert_eq!(p.part_number, 1);
    assert_eq!(p.part_generation, 1);
    assert_eq!(p.size, 5);
    assert_eq!(p.staged_manifest_id, case.manifest.as_bytes().to_vec());
    assert_eq!(p.etag, b"\"0123456789abcdef0123456789abcdef\"".to_vec());
    assert!(p.checksum.is_none());
    let page = ManifestPageKey {
        manifest: case.manifest,
        page: 0,
    };
    assert!(read::<ManifestPageBody>(&md, &ctx, &page).is_some());
    let rec = RecordDirectoryKey {
        record: case.receipts[0].record_id,
    };
    assert!(read::<RecordDirectoryEntry>(&md, &ctx, &rec).is_some());
    // the part, its page, one directory entry and the marker under the stream's commit; no head or version
    assert_eq!(rows(&md), before + 4);
    let s = md.0.lock().unwrap();
    let m = s.markers.last().unwrap();
    assert_eq!(m.commit_id, vec![0x31; 16]);
    assert_eq!(m.generation, vec![0x21; 16]);
}

/// SEAM-05 §3.17 Part replacement: a retried part number commits g+1 under its new manifest; another number is g1.
#[test]
fn part_retry_commits_the_next_generation() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    assert_eq!(part(&md, &ctx, 1, 0x21, 0x31).unwrap().part_generation, 1);
    assert_eq!(part(&md, &ctx, 1, 0x22, 0x32).unwrap().part_generation, 2);
    assert_eq!(part(&md, &ctx, 2, 0x23, 0x33).unwrap().part_generation, 1);
    let p = read::<MultipartPart>(&md, &ctx, &part_key(1))
        .unwrap()
        .record;
    assert_eq!(p.part_generation, 2);
    assert_eq!(
        p.staged_manifest_id,
        Case::new(0x22, 0x32, &[5]).manifest.as_bytes().to_vec()
    );
}

/// DENY: no `Initiated` upload of this key, so no part commits: absent, aborted, and (security, tenancy) another
/// object key's upload are the one concealed miss, and nothing is written.
#[test]
fn part_deny_absent_aborted_or_other_keys_upload() {
    let ctx = context();

    let absent = Mem::default();
    seed_bucket(&absent, &ctx, Versioning::Unversioned);
    let before = rows(&absent);
    assert_eq!(
        part(&absent, &ctx, 1, 0x21, 0x31).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(rows(&absent), before);

    let aborted = Mem::default();
    seed_bucket(&aborted, &ctx, Versioning::Unversioned);
    create(&aborted, &ctx, KEY).unwrap();
    abort(&aborted, &ctx, KEY, 0xA1).unwrap();
    let before = rows(&aborted);
    assert_eq!(
        part(&aborted, &ctx, 1, 0x21, 0x31).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(rows(&aborted), before);

    // the upload is OTHER_KEY's; the part names KEY
    let other = Mem::default();
    seed_bucket(&other, &ctx, Versioning::Unversioned);
    create(&other, &ctx, OTHER_KEY).unwrap();
    let before = rows(&other);
    assert_eq!(
        part(&other, &ctx, 1, 0x21, 0x31).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(rows(&other), before);
    assert!(read::<MultipartPart>(&other, &ctx, &part_key(1)).is_none());
}

/// DENY (review MED-1 of PR M): a stored part body whose part number is not its key's is refused
/// `IO_INTEGRITY_FAILURE`, never replaced as if it were this part.
#[test]
fn part_deny_stored_part_number_differs_from_its_key() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let forged = MultipartPart {
        part_number: 2,
        part_generation: 1,
        attempt: 1,
        size: 5,
        etag: b"\"e\"".to_vec(),
        checksum: None,
        staged_manifest_id: vec![0x99; 16],
        receipt_set_ref: Vec::new(),
        uploaded_ns: 1,
    };
    let k = part_key(1).encode(&scope(&ctx)).unwrap();
    let mut body = Vec::new();
    forged.encode_body(&mut body).unwrap();
    md.0.lock().unwrap().rows.insert(k, (body, 1));
    let before = rows(&md);
    assert_eq!(
        part(&md, &ctx, 1, 0x21, 0x31).unwrap_err().code(),
        io::IO_INTEGRITY_FAILURE
    );
    assert_eq!(rows(&md), before);
    // PRESERVE: another part number of the same upload still commits
    assert_eq!(part(&md, &ctx, 3, 0x22, 0x32).unwrap().part_generation, 1);
}

/// DENY: a part number outside 1..=10,000 never reaches a transaction.
#[test]
fn part_deny_number_out_of_range() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let begins = md.0.lock().unwrap().begins;
    for n in [0, 10_001] {
        assert_eq!(
            part(&md, &ctx, n, 0x21, 0x31).unwrap_err().code(),
            err::ERR_INTERNAL
        );
    }
    assert_eq!(md.0.lock().unwrap().begins, begins);
}
