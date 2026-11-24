//! PILOT multipart S1 over the publication tests' in-memory `MetadataAuthority` double (`Mem`): every body passes the
//! metadata crate's own `encode_body`/`decode_body`, and every write commit needs its marker. Every DENY also checks
//! that nothing was written. Never integration evidence (real TiKV is the bed's run).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

use nv_stx_metadata::authority::{Record, RecordDirectoryKey, RecordKey};
use nv_stx_metadata::records::policy_state::{BucketState, Versioning};
use nv_stx_metadata::records::publication::PublicVersionKind;

use crate::pipeline::versioning::{PublicVersion, VersionPolicy};
use nv_stx_metadata::records::record_directory::{ManifestPageBody, RecordDirectoryEntry};
use nv_stx_types::Cbe;

use crate::pipeline::manifest_walk::{Descent, Next, WalkError};
use crate::pipeline::publication::tests::{Case, KEY, Mem, block_on, bucket_ctx, context, read};
use nv_stx_format::manifest::{LEAF_RECORD_KIND_DATA, LeafEntry};

const UPLOAD: u8 = 0x55;
const OTHER_KEY: &[u8] = b"photos/b.jpg";

/// (S6.25) The IDs of a test Complete's T1 `io.object.published` record.
pub(crate) fn complete_audit() -> CompleteAudit {
    CompleteAudit {
        audit_event_id: nv_stx_types::id::AuditEventId::from_bytes([0xE7; 16]).unwrap(),
        outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0xE8; 16]).unwrap(),
    }
}

pub(crate) fn upload_id() -> UploadId {
    UploadId::from_bytes([UPLOAD; 16]).unwrap()
}

fn key(k: &[u8]) -> ObjectKey {
    ObjectKey::from_wire_bytes(k).unwrap()
}

/// D37 K2: page `page` of `manifest` in object `k`'s group of the test bucket: a part's pages sit in its upload's
/// object, as Complete's assembly pages do.
pub(crate) fn page_key_in(k: &[u8], manifest: ManifestId, page: u32) -> ManifestPageKey {
    ManifestPageKey {
        bucket: bucket_ctx().bucket,
        key: key(k),
        manifest,
        page,
    }
}

fn scope(ctx: &RequestContext) -> MetadataScope {
    MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap()
}

/// The bucket's record, with `versioning`, as the bed seeds it.
pub(crate) fn seed_bucket(md: &Mem, ctx: &RequestContext, versioning: Versioning) {
    seed_bucket_in(md, ctx, versioning, BucketState::Active);
}

/// The bucket's record, with `versioning`, in lifecycle `state` (DeleteBucket rewrites it `Deleting`).
pub(crate) fn seed_bucket_in(
    md: &Mem,
    ctx: &RequestContext,
    versioning: Versioning,
    state: BucketState,
) {
    seed_bucket_lock(md, ctx, versioning, state, Vec::new());
}

/// [`seed_bucket_in`] with field 64 `field64` (S4.6 Object Lock slice 2: present = lock-enabled).
fn seed_bucket_lock(
    md: &Mem,
    ctx: &RequestContext,
    versioning: Versioning,
    state: BucketState,
    field64: Vec<u8>,
) {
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
        state: state as i32,
        context: b.to_cbe_vec(),
        provider_attachment: field64,
        folders_ever: false,
        require_whole_sha256: false,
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
        checksum_alg: 0,
        handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x25; 16]).unwrap(),
        versioning: None,
        retention_time: None,
    }
}

pub(crate) fn create(md: &Mem, ctx: &RequestContext, k: &[u8]) -> Result<(), NvStxError> {
    let k = key(k);
    block_on(create_upload(md, &upload_req(ctx, &k, 0xC1)))
}

/// S5.12 step 2b: [`create`] by the lock holder `writer` (its opened token's holding).
pub(crate) fn create_held(
    md: &Mem,
    ctx: &RequestContext,
    k: &[u8],
    writer: &crate::pipeline::publication::HeldWriter,
) -> Result<(), NvStxError> {
    let k = key(k);
    block_on(create_upload_held(
        md,
        &upload_req(ctx, &k, 0xC1),
        Some(writer),
    ))
}

/// [`create`] requesting checksum algorithm `alg` (SEAM-08 code).
fn create_alg(md: &Mem, ctx: &RequestContext, alg: u32) -> Result<(), NvStxError> {
    let k = key(KEY);
    let req = UploadRequest {
        checksum_alg: alg,
        ..upload_req(ctx, &k, 0xC1)
    };
    block_on(create_upload(md, &req))
}

pub(crate) fn abort(
    md: &Mem,
    ctx: &RequestContext,
    k: &[u8],
    commit: u8,
) -> Result<(), NvStxError> {
    let k = key(k);
    block_on(abort_upload(md, &upload_req(ctx, &k, commit)))
}

/// Commits part `part` from a 5-byte candidate of generation `g`, commit `c` (manifest `g + 0x60`).
pub(crate) fn part(
    md: &Mem,
    ctx: &RequestContext,
    part: u16,
    g: u8,
    c: u8,
) -> Result<PartOutcome, NvStxError> {
    part_alg(md, ctx, part, g, c, 0)
}

/// [`part`] whose checksum names algorithm `alg` (SEAM-08 code; 0 = none).
fn part_alg(
    md: &Mem,
    ctx: &RequestContext,
    part: u16,
    g: u8,
    c: u8,
    alg: u32,
) -> Result<PartOutcome, NvStxError> {
    let case = Case::new(g, c, &[5]);
    let staged = case.req(ctx);
    block_on(commit_part(
        md,
        &PartCommitRequest {
            leaves: &[],
            staged: &staged,
            upload_id: upload_id(),
            part_number: part,
            checksum_alg: alg,
            checksum: None,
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
    assert!(u.initiator.is_empty());
    // S5.12 step 2a: the key has no writer-lock record, so the upload pins the absent form
    assert_eq!(
        u.writer_fence,
        nv_stx_metadata::records::writer_lock::WriterFencePin::Absent.to_bytes()
    );
    assert_eq!(u.policy_generation, 4);
    assert_eq!(u.pipeline_generation, 1);
    assert_eq!(u.placement_generation, 7);
    assert_eq!(u.encryption_profile, vec![14; 16]);
    let s = md.0.lock().unwrap();
    assert_eq!(s.markers.len(), 1);
    assert_eq!(s.markers[0].commit_id, vec![0xC1; 16]);
}

/// The checksum algorithm requested at Create (a stock aws-cli 2.31.35 `aws s3 cp` sends `x-amz-checksum-algorithm:
/// CRC64NVME`, SEAM-08 code 4) is recorded on the upload. PRESERVE: parts naming that algorithm, or none, commit.
/// DENY: a part naming another algorithm (CRC32, 1) is `S3_CHECKSUM_MISMATCH` (400 BadDigest) and writes no part.
/// PRESERVE: an upload that requested none takes a part of any algorithm.
#[test]
fn the_requested_checksum_algorithm_is_recorded_and_a_part_of_another_is_refused() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create_alg(&md, &ctx, 4).unwrap();
    let u = read::<MultipartUpload>(&md, &ctx, &upload_key())
        .unwrap()
        .record;
    assert_eq!(u.checksum_alg, 4);
    part_alg(&md, &ctx, 1, 0x31, 0xD1, 4).expect("a part naming the upload's algorithm");
    part_alg(&md, &ctx, 2, 0x32, 0xD2, 0).expect("a part naming none");
    let before = rows(&md);
    assert_eq!(
        part_alg(&md, &ctx, 3, 0x33, 0xD3, 1).unwrap_err().code(),
        s3::S3_CHECKSUM_MISMATCH
    );
    assert_eq!(rows(&md), before, "the refused part wrote nothing");
    assert!(read::<MultipartPart>(&md, &ctx, &part_key(3)).is_none());
    // an upload that requested none: no algorithm is fixed, so a part of any commits
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    part_alg(&md, &ctx, 1, 0x31, 0xD1, 1).expect("no algorithm requested");
}

/// [`create`] with `p` bound as the version-lifecycle provider (S4.6 slice 2b).
fn create_bound(
    md: &Mem,
    ctx: &RequestContext,
    p: Option<&dyn VersionPolicy>,
) -> Result<(), NvStxError> {
    let k = key(KEY);
    let req = UploadRequest {
        versioning: p,
        ..upload_req(ctx, &k, 0xC1)
    };
    block_on(create_upload(md, &req))
}

/// DENY (S4.6 slice 2b, fail closed as the PUT): a versioned or suspended bucket with no provider bound is 501
/// `ERR_FEATURE_NOT_INSTALLED`; a bound provider that cannot decide is 503; a provider declaring an attachment is
/// refused by core. Nothing is written. ALLOW: the same bucket with a bound, answering provider creates the upload.
#[test]
fn create_on_a_versioned_bucket_needs_a_bound_answering_provider() {
    use crate::pipeline::versioning::tests::{Aws, Down};
    let declaring = Aws { attachment: true };
    let answering = Aws { attachment: false };
    for v in [Versioning::Enabled, Versioning::Suspended] {
        let ctx = context();
        let md = Mem::default();
        seed_bucket(&md, &ctx, v);
        let before = rows(&md);
        for (p, code) in [
            (None, err::ERR_FEATURE_NOT_INSTALLED),
            (
                Some(&Down as &dyn VersionPolicy),
                err::ERR_PROVIDER_UNAVAILABLE,
            ),
            (Some(&declaring as &dyn VersionPolicy), err::ERR_INTERNAL),
        ] {
            assert_eq!(
                create_bound(&md, &ctx, p).unwrap_err().code(),
                code,
                "{v:?}"
            );
            assert_eq!(rows(&md), before);
            assert!(md.0.lock().unwrap().markers.is_empty());
        }
        create_bound(&md, &ctx, Some(&answering)).expect("a bound provider decides");
        assert_eq!(state(&md, &ctx), UploadState::Initiated);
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
    let page = page_key_in(KEY, case.manifest, 0);
    assert!(read::<ManifestPageBody>(&md, &ctx, &page).is_some());
    let rec = RecordDirectoryKey {
        bucket: bucket_ctx().bucket,
        key: key(KEY),
        record: case.receipts[0].record_id,
    };
    assert!(read::<RecordDirectoryEntry>(&md, &ctx, &rec).is_some());
    // the part, its page, one directory entry, its RecordOwner (D37 K2) and the marker under the stream's commit; no
    // head or version
    assert_eq!(rows(&md), before + 5);
    let s = md.0.lock().unwrap();
    let m = s.markers.last().unwrap();
    assert_eq!(m.commit_id, vec![0x31; 16]);
    assert_eq!(m.generation, vec![0x21; 16]);
}

/// D37 K2 ALLOW: a part of [`MAX_INLINE_RECORDS`] records commits every RecordDirectory entry with exactly one
/// RecordOwner naming its record, the upload's object, the part's generation and the receipt's staging lease, all in
/// the part's one transaction.
#[test]
fn every_part_directory_entry_commits_with_its_owner() {
    use crate::pipeline::engine::MAX_INLINE_RECORDS;
    use crate::pipeline::publication::tests::{
        assert_every_entry_has_its_owner, owners_per_commit,
    };
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let mut case = Case::new(0x21, 0x31, &[5; MAX_INLINE_RECORDS as usize]);
    for r in &mut case.receipts {
        r.staging_lease_id = nv_stx_types::id::StagingLeaseId::from_bytes([0x4E; 16]).unwrap();
    }
    let commits = md.0.lock().unwrap().applied.len();
    let staged = case.req(&ctx);
    let o = block_on(commit_part(
        &md,
        &PartCommitRequest {
            leaves: &[],
            staged: &staged,
            upload_id: upload_id(),
            part_number: 1,
            checksum_alg: 0,
            checksum: None,
        },
    ))
    .unwrap();
    assert_eq!(o.part_generation, 1);
    assert_every_entry_has_its_owner(&md, &ctx, &case.put, &case.receipts);
    // the part's own commit wrote all 16 owners with their entries (SEAM-05 INV-IO-04: at most 16)
    assert_eq!(owners_per_commit(&md, &ctx)[commits..], [(16, 16)]);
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

// ---------------------------------------------------------------- CompleteMultipartUpload (S2)

pub(crate) const E1: &[u8] = b"\"0123456789abcdef0123456789abcdef\"";
pub(crate) const E2: &[u8] = b"\"fedcba9876543210fedcba9876543210\"";
const COMPLETE_GEN: u8 = 0xA7;
const COMPLETE_MANIFEST: u8 = 0xA8;
/// The multipart ETag of [E1, E2]. Oracle (Python hashlib, independent of the md-5 crate):
/// `python3 -I -c "import hashlib; p=['0123456789abcdef0123456789abcdef','fedcba9876543210fedcba9876543210']; print(hashlib.md5(b''.join(bytes.fromhex(x) for x in p)).hexdigest())"`
/// prints b871e39d1a3258ca21654616395f5079.
const ETAG_E1_E2: &[u8] = b"\"b871e39d1a3258ca21654616395f5079-2\"";
/// The multipart ETag of [E1] alone: the same one-liner with `p=['0123456789abcdef0123456789abcdef']` prints
/// 4662bdea8654776d486072ff7074945e.
const ETAG_E1: &[u8] = b"\"4662bdea8654776d486072ff7074945e-1\"";

/// Commits part `n` from a one-record candidate of `len` bytes, generation `g` (manifest `g + 0x60`), commit `c`,
/// whose stored ETag is `etag`.
pub(crate) fn part_with(
    md: &Mem,
    ctx: &RequestContext,
    n: u16,
    (g, c): (u8, u8),
    len: u64,
    etag: &[u8],
) -> Result<PartOutcome, NvStxError> {
    part_with_sum(md, ctx, n, (g, c), len, etag, (0, None))
}

/// [`part_with`] whose verified checksum is `(alg, value)` (the permit's, as storage passes it).
fn part_with_sum(
    md: &Mem,
    ctx: &RequestContext,
    n: u16,
    (g, c): (u8, u8),
    len: u64,
    etag: &[u8],
    (alg, value): (u32, Option<&[u8]>),
) -> Result<PartOutcome, NvStxError> {
    part_as(md, ctx, n, (g, c), len, etag, (alg, value), None)
}

/// S5.12 step 2b: [`part_with`] by the lock holder `writer` (`staged.writer`, its opened token's holding).
pub(crate) fn part_held(
    md: &Mem,
    ctx: &RequestContext,
    n: u16,
    (g, c): (u8, u8),
    len: u64,
    etag: &[u8],
    writer: &crate::pipeline::publication::HeldWriter,
) -> Result<PartOutcome, NvStxError> {
    part_as(md, ctx, n, (g, c), len, etag, (0, None), Some(*writer))
}

/// [`part_with_sum`] with the part's `staged.writer` as given.
#[allow(clippy::too_many_arguments)]
fn part_as(
    md: &Mem,
    ctx: &RequestContext,
    n: u16,
    (g, c): (u8, u8),
    len: u64,
    etag: &[u8],
    (alg, value): (u32, Option<&[u8]>),
    writer: Option<crate::pipeline::publication::HeldWriter>,
) -> Result<PartOutcome, NvStxError> {
    let case = Case::new(g, c, &[len]);
    let mut staged = case.req(ctx);
    staged.etag = etag.to_vec();
    staged.writer = writer;
    block_on(commit_part(
        md,
        &PartCommitRequest {
            leaves: &[],
            staged: &staged,
            upload_id: upload_id(),
            part_number: n,
            checksum_alg: alg,
            checksum: value,
        },
    ))
}

fn complete_gen() -> InternalGenerationId {
    InternalGenerationId::from_bytes([COMPLETE_GEN; 16]).unwrap()
}

pub(crate) fn complete(
    md: &Mem,
    ctx: &RequestContext,
    k: &[u8],
    parts: &[(u32, &[u8])],
    commit: u8,
) -> Result<CompleteOutcome, NvStxError> {
    let listed: Vec<ListedPart<'_>> = parts
        .iter()
        .map(|(n, e)| ListedPart {
            part_number: *n,
            etag: e,
            checksum_alg: 0,
            checksum: &[],
        })
        .collect();
    complete_with(md, ctx, k, &listed, commit)
}

/// [`complete`] of a listed part list, part checksums included.
fn complete_with(
    md: &Mem,
    ctx: &RequestContext,
    k: &[u8],
    listed: &[ListedPart<'_>],
    commit: u8,
) -> Result<CompleteOutcome, NvStxError> {
    complete_event(md, ctx, k, listed, commit, None)
}

/// [`complete_with`] naming `committed_event_id` (WP-D1-07 task 5).
fn complete_event(
    md: &Mem,
    ctx: &RequestContext,
    k: &[u8],
    listed: &[ListedPart<'_>],
    commit: u8,
    committed_event_id: Option<nv_stx_types::id::OutboxEventId>,
) -> Result<CompleteOutcome, NvStxError> {
    complete_full(md, ctx, k, listed, commit, committed_event_id, false)
}

/// [`complete`] with the node's metering switch on (S4.19 PR-A): an unlimited bucket's Complete is counted.
pub(crate) fn complete_metered(
    md: &Mem,
    ctx: &RequestContext,
    k: &[u8],
    parts: &[(u32, &[u8])],
    commit: u8,
) -> Result<CompleteOutcome, NvStxError> {
    let listed: Vec<ListedPart<'_>> = parts
        .iter()
        .map(|(n, e)| ListedPart {
            part_number: *n,
            etag: e,
            checksum_alg: 0,
            checksum: &[],
        })
        .collect();
    complete_full(md, ctx, k, &listed, commit, None, true)
}

/// [`complete_event`] with the metering switch as given.
fn complete_full(
    md: &Mem,
    ctx: &RequestContext,
    k: &[u8],
    listed: &[ListedPart<'_>],
    commit: u8,
    committed_event_id: Option<nv_stx_types::id::OutboxEventId>,
    metered: bool,
) -> Result<CompleteOutcome, NvStxError> {
    complete_full_as(
        md,
        ctx,
        k,
        listed,
        (commit, committed_event_id, metered),
        None,
    )
}

/// S5.12 step 2b: [`complete`] by the lock holder `writer` (its opened token's holding).
pub(crate) fn complete_held(
    md: &Mem,
    ctx: &RequestContext,
    k: &[u8],
    parts: &[(u32, &[u8])],
    commit: u8,
    writer: &crate::pipeline::publication::HeldWriter,
) -> Result<CompleteOutcome, NvStxError> {
    let listed: Vec<ListedPart<'_>> = parts
        .iter()
        .map(|(n, e)| ListedPart {
            part_number: *n,
            etag: e,
            checksum_alg: 0,
            checksum: &[],
        })
        .collect();
    complete_full_as(md, ctx, k, &listed, (commit, None, false), Some(writer))
}

/// [`complete_full`] by `writer` (`None`: token-less).
fn complete_full_as(
    md: &Mem,
    ctx: &RequestContext,
    k: &[u8],
    listed: &[ListedPart<'_>],
    (commit, committed_event_id, metered): (u8, Option<nv_stx_types::id::OutboxEventId>, bool),
    writer: Option<&crate::pipeline::publication::HeldWriter>,
) -> Result<CompleteOutcome, NvStxError> {
    let k = key(k);
    block_on(complete_upload_held(
        md,
        &CompleteRequest {
            expected_head: None,
            if_none_match_any: false,
            ctx,
            bucket: bucket_ctx().bucket,
            key: &k,
            upload_id: upload_id(),
            generation: complete_gen(),
            commit_id: CommitId::from_bytes([commit; 16]).unwrap(),
            manifest_id: ManifestId::from_bytes([COMPLETE_MANIFEST; 16]).unwrap(),
            parts: listed,
            committed_at_ns: 1_762_000_000_000_000_001,
            placement_generation: 7,
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x27; 16]).unwrap(),
            committed_event_id,
            audit: crate::pipeline::multipart::tests::complete_audit(),
            metadata: None,
            gated: None,
            gate: None,
            release: None,
            versioning: None,
            retention_time: None,
            metered,
            // S4.20: a metered Complete commits its evidence event, under an ID of its own
            metering_event_id: metered
                .then(|| nv_stx_types::id::OutboxEventId::from_bytes([commit ^ 0x04; 16]).unwrap()),
        },
        writer,
    ))
}

/// An `Initiated` upload of KEY with part 1 (5 MiB, E1, manifest 0x81) and part 2 (7 bytes, E2, manifest 0x82).
pub(crate) fn two_parts(md: &Mem, ctx: &RequestContext) {
    seed_bucket(md, ctx, Versioning::Unversioned);
    create(md, ctx, KEY).unwrap();
    part_with(md, ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1).unwrap();
    part_with(md, ctx, 2, (0x22, 0x32), 7, E2).unwrap();
}

/// Overwrites one row with `rec`, as a forged or drifted store would hold it.
fn put_row<R: Record>(md: &Mem, ctx: &RequestContext, k: &R::Key, rec: &R) {
    let k = k.encode(&scope(ctx)).unwrap();
    let mut body = Vec::new();
    rec.encode_body(&mut body).unwrap();
    let mut s = md.0.lock().unwrap();
    let rev = s.rows.get(&k).map_or(1, |(_, r)| r + 1);
    s.rows.insert(k, (body, rev));
}

fn page_of(md: &Mem, ctx: &RequestContext, m: u8) -> ManifestPageBody {
    let manifest = ManifestId::from_bytes([m; 16]).unwrap();
    read::<ManifestPageBody>(md, ctx, &page_key_in(KEY, manifest, 0))
        .unwrap()
        .record
}

/// The SEAM-07 §3.11 multipart ETag against the Python hashlib oracle (consts above); a stored ETag that is not an
/// MD5 (a multipart ETag, a short one) yields none.
#[test]
fn multipart_etag_matches_the_hashlib_oracle() {
    assert_eq!(multipart_etag(&[E1, E2]).unwrap(), ETAG_E1_E2.to_vec());
    assert_eq!(multipart_etag(&[E1]).unwrap(), ETAG_E1.to_vec());
    // unquoted and upper-case hex name the same MD5
    assert_eq!(
        multipart_etag(&[&E1[1..33], b"FEDCBA9876543210FEDCBA9876543210"]).unwrap(),
        ETAG_E1_E2.to_vec()
    );
    assert!(multipart_etag(&[ETAG_E1]).is_none());
    assert!(multipart_etag(&[b"\"0123\""]).is_none());
}

/// ALLOW: Complete publishes the assembly exactly as a PUT publication publishes (head, version, order, release, root
/// page, one marker under its CommitId) and marks the upload `Completed`, in one commit. The root page is an
/// ASSEMBLY page whose entries name each part's manifest and the SHA-256 of its page 0; no record is copied or
/// re-referenced (no RecordDirectory row is written).
#[test]
fn complete_allow_publishes_the_assembly_and_completes_the_upload() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let before = rows(&md);
    let commits = md.0.lock().unwrap().commits;
    // the client sends part 1's ETag quoted and part 2's unquoted; both match (compared unquoted)
    let out = complete(&md, &ctx, KEY, &[(1, E1), (2, &E2[1..33])], 0xC5).unwrap();
    assert_eq!(out.etag, ETAG_E1_E2.to_vec());
    assert_eq!(out.logical_length, MIN_PART_SIZE + 7);
    assert_eq!(out.generation, complete_gen());
    assert_eq!(
        out.public_version, None,
        "an unversioned bucket names no version"
    );
    assert_eq!(out.version_seq, 1);
    assert_eq!(out.commit_id, CommitId::from_bytes([0xC5; 16]).unwrap());
    assert_eq!(md.0.lock().unwrap().commits, commits + 1);
    assert_eq!(state(&md, &ctx), UploadState::Completed);

    let b = bucket_ctx().bucket;
    let head = read::<ObjectHead>(
        &md,
        &ctx,
        &ObjectHeadKey {
            bucket: b,
            key: key(KEY),
        },
    )
    .unwrap()
    .record;
    assert_eq!(head.current, vec![COMPLETE_GEN; 16]);
    assert_eq!(head.last_version_seq, 1);
    assert_eq!(head.last_commit_id, vec![0xC5; 16]);
    let v = read::<ObjectVersion>(
        &md,
        &ctx,
        &ObjectVersionKey {
            bucket: b,
            key: key(KEY),
            generation: complete_gen(),
        },
    )
    .unwrap()
    .record;
    assert_eq!(v.etag, ETAG_E1_E2.to_vec());
    assert_eq!(v.logical_length, MIN_PART_SIZE + 7);
    assert_eq!(v.commit_id, vec![0xC5; 16]);
    assert_eq!(v.version_seq, 1);
    assert_eq!(v.placement_generation, 7);
    let root = v.manifest_root.unwrap();
    assert_eq!(root.manifest_id, vec![COMPLETE_MANIFEST; 16]);
    assert_eq!(root.page_count, 1);
    let page = page_of(&md, &ctx, COMPLETE_MANIFEST);
    assert_eq!(root.root_digest, sha256(page.as_bytes()));

    let p = decode_manifest_page(page.as_bytes(), AuthTagPolicy::Absent).unwrap();
    assert!(p.root && p.assembly);
    assert_eq!(p.manifest_id, [COMPLETE_MANIFEST; 16]);
    assert_eq!((p.logical_start, p.logical_end), (0, MIN_PART_SIZE + 7));
    assert_eq!(p.object_logical_length, MIN_PART_SIZE + 7);
    let Entries::Part(entries) = p.entries else {
        panic!("an assembly root holds part entries")
    };
    let expected = [
        (0x81u8, 0, MIN_PART_SIZE),
        (0x82, MIN_PART_SIZE, MIN_PART_SIZE + 7),
    ];
    assert_eq!(entries.len(), expected.len());
    for (e, (m, start, end)) in entries.iter().zip(expected) {
        assert_eq!(e.part_manifest_id, [m; 16]);
        assert_eq!((e.logical_start, e.logical_end), (start, end));
        assert_eq!(
            e.part_root_sha256.to_vec(),
            sha256(page_of(&md, &ctx, m).as_bytes())
        );
    }
    // head, version, order, release, root page and the marker, and (S6.25, SEAM-05 E11) the T1 io.object.published
    // outbox event with its partition head; the upload row is rewritten, no RecordDirectory row
    assert_eq!(rows(&md), before + 8);
    let s = md.0.lock().unwrap();
    let m = s.markers.last().unwrap();
    assert_eq!(m.commit_id, vec![0xC5; 16]);
    assert_eq!(m.generation, vec![COMPLETE_GEN; 16]);
    assert_eq!(m.key, KEY.to_vec());
}

/// SEAM-21 R7 (F8: UploadPart reserves nothing): a Complete is charged in its own transaction against the bucket's
/// `logical_total_bytes` ceiling. DENY one byte short: `ADM_QUOTA_EXCEEDED`, nothing written, the upload still
/// `Initiated`. ALLOW at the ceiling: completed, and the shard counts the assembly's length.
#[test]
fn complete_is_charged_against_the_bucket_quota() {
    use crate::pipeline::quota::tests::{seed_limit, shard};
    use nv_stx_admission::LimitValue;
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let b = bucket_ctx().bucket;
    seed_limit(&md, &ctx, b, LimitValue::Max(MIN_PART_SIZE + 6));
    let before = md.0.lock().unwrap().rows.clone();
    let e = complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::adm::ADM_QUOTA_EXCEEDED);
    assert_eq!(
        md.0.lock().unwrap().rows,
        before,
        "a refused Complete writes nothing"
    );
    assert_eq!(state(&md, &ctx), UploadState::Initiated);

    seed_limit(&md, &ctx, b, LimitValue::Max(MIN_PART_SIZE + 7));
    complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC6).unwrap();
    assert_eq!(state(&md, &ctx), UploadState::Completed);
    let len = i64::try_from(MIN_PART_SIZE + 7).unwrap();
    assert_eq!(shard(&md, &ctx, b), Some((len, 0)));
}

/// DENY (C1, tenancy): Complete of another key's upload, an aborted upload, an absent one, or an already completed one
/// is the one concealed miss; nothing is written and the upload keeps its state.
#[test]
fn complete_deny_other_key_aborted_absent_or_completed_upload_is_concealed() {
    let ctx = context();
    let both: &[(u32, &[u8])] = &[(1, E1), (2, E2)];

    let md = Mem::default();
    two_parts(&md, &ctx);
    let before = rows(&md);
    assert_eq!(
        complete(&md, &ctx, OTHER_KEY, both, 0xC5)
            .unwrap_err()
            .code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(rows(&md), before);
    assert_eq!(state(&md, &ctx), UploadState::Initiated);

    let aborted = Mem::default();
    two_parts(&aborted, &ctx);
    abort(&aborted, &ctx, KEY, 0xA1).unwrap();
    let before = rows(&aborted);
    assert_eq!(
        complete(&aborted, &ctx, KEY, both, 0xC5)
            .unwrap_err()
            .code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(rows(&aborted), before);
    assert_eq!(state(&aborted, &ctx), UploadState::Aborted);

    let absent = Mem::default();
    seed_bucket(&absent, &ctx, Versioning::Unversioned);
    let before = rows(&absent);
    assert_eq!(
        complete(&absent, &ctx, KEY, both, 0xC5).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(rows(&absent), before);

    let done = Mem::default();
    two_parts(&done, &ctx);
    complete(&done, &ctx, KEY, both, 0xC5).unwrap();
    let before = rows(&done);
    assert_eq!(
        complete(&done, &ctx, KEY, both, 0xC6).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(rows(&done), before);
}

/// DENY (C3): a listed part that was never uploaded, or whose ETag is not the stored one, is `S3_PART_INVALID`;
/// nothing is written. PRESERVE: the correct list then completes.
#[test]
fn complete_deny_missing_part_or_etag_mismatch_is_invalid_part() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let before = rows(&md);
    for list in [&[(1, E1), (3, E2)][..], &[(1, E1), (2, E1)][..]] {
        assert_eq!(
            complete(&md, &ctx, KEY, list, 0xC5).unwrap_err().code(),
            s3::S3_PART_INVALID
        );
    }
    assert_eq!(rows(&md), before);
    assert_eq!(state(&md, &ctx), UploadState::Initiated);
    complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5).unwrap();
}

/// SEAM-07 INV-S3-22 (the aws-cli CRT client lists a `Checksum<ALG>` per part): a part keeps its verified checksum,
/// and Complete compares a listed one with it. PRESERVE: the stored value (one part listed with it, one without)
/// completes. DENY, nothing written: another value or a part stored without one is `S3_PART_INVALID`; another
/// algorithm is `S3_CHECKSUM_MISMATCH`.
#[test]
fn complete_verifies_a_listed_part_checksum_against_the_stored_one() {
    // part 1's value: the CRC64NVME a real 5 MiB part had on the bed ("adN4Cmm6LcM=")
    let v1: &[u8] = &[0x69, 0xd3, 0x78, 0x0a, 0x69, 0xba, 0x2d, 0xc3];
    let v2: &[u8] = &[0x11; 8];
    let lp = |part_number, etag, checksum_alg, checksum| ListedPart {
        part_number,
        etag,
        checksum_alg,
        checksum,
    };
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create_alg(&md, &ctx, 4).unwrap();
    part_with_sum(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1, (4, Some(v1))).unwrap();
    part_with_sum(&md, &ctx, 2, (0x22, 0x32), 7, E2, (4, Some(v2))).unwrap();
    let stored = read::<MultipartPart>(&md, &ctx, &part_key(1))
        .unwrap()
        .record
        .checksum
        .expect("the part keeps its verified checksum");
    assert_eq!((stored.alg, stored.value.as_slice()), (4, v1));
    let before = rows(&md);
    for (list, want) in [
        (
            vec![lp(1, E1, 4, v2), lp(2, E2, 4, v2)],
            s3::S3_PART_INVALID,
        ),
        (
            vec![lp(1, E1, 1, &[0; 4][..]), lp(2, E2, 0, &[][..])],
            s3::S3_CHECKSUM_MISMATCH,
        ),
    ] {
        assert_eq!(
            complete_with(&md, &ctx, KEY, &list, 0xC5)
                .unwrap_err()
                .code(),
            want
        );
    }
    assert_eq!(rows(&md), before);
    assert_eq!(state(&md, &ctx), UploadState::Initiated);
    complete_with(
        &md,
        &ctx,
        KEY,
        &[lp(1, E1, 4, v1), lp(2, E2, 0, &[][..])],
        0xC5,
    )
    .expect("the stored value completes");
    // a part stored without a checksum: a listed one cannot be verified, so it is InvalidPart
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    assert_eq!(
        complete_with(
            &md,
            &ctx,
            KEY,
            &[lp(1, E1, 4, v1), lp(2, E2, 0, &[][..])],
            0xC5
        )
        .unwrap_err()
        .code(),
        s3::S3_PART_INVALID
    );
}

/// DENY (C4): a non-final part under 5 MiB is `S3_PART_TOO_SMALL`; nothing is written. PRESERVE: the same small part
/// as the final (here only) part completes, with the one-part ETag.
#[test]
fn complete_deny_small_non_final_part_is_too_small() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    part_with(&md, &ctx, 1, (0x21, 0x31), 5, E1).unwrap();
    part_with(&md, &ctx, 2, (0x22, 0x32), 7, E2).unwrap();
    let before = rows(&md);
    assert_eq!(
        complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5)
            .unwrap_err()
            .code(),
        s3::S3_PART_TOO_SMALL
    );
    assert_eq!(rows(&md), before);
    let out = complete(&md, &ctx, KEY, &[(1, E1)], 0xC5).unwrap();
    assert_eq!(out.etag, ETAG_E1.to_vec());
    assert_eq!(out.logical_length, 5);
}

/// DeleteBucket committed after the lb's decision (cp-019 `bucket_admin.rs`'s recorded race): the bucket's record is
/// `Deleting`. DENY: a Create is the concealed not-found (as an absent bucket) and writes no upload; a Complete of an
/// upload begun before the delete is refused the same way, publishing nothing and leaving the upload `Initiated`.
/// PRESERVE: the same Create and Complete on an `Active` bucket commit (`create_allow_…`, `complete_allow_…`).
#[test]
fn deleting_bucket_refuses_create_and_complete_as_not_found() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket_in(&md, &ctx, Versioning::Unversioned, BucketState::Deleting);
    let before = rows(&md);
    assert_eq!(
        create(&md, &ctx, KEY).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(rows(&md), before, "Create wrote nothing");

    let md = Mem::default();
    two_parts(&md, &ctx);
    seed_bucket_in(&md, &ctx, Versioning::Unversioned, BucketState::Deleting);
    let before = rows(&md);
    assert_eq!(
        complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5)
            .unwrap_err()
            .code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(rows(&md), before, "Complete published nothing");
    assert_eq!(state(&md, &ctx), UploadState::Initiated);

    // PRESERVE, side by side: the same upload on the Active bucket completes
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5).unwrap();
    assert_eq!(state(&md, &ctx), UploadState::Completed);
}

/// [`complete`] of parts 1 and 2 with `p` bound as the version-lifecycle provider (S4.6 slice 2b).
fn complete_bound(
    md: &Mem,
    ctx: &RequestContext,
    p: Option<&dyn VersionPolicy>,
) -> Result<CompleteOutcome, NvStxError> {
    complete_bound_with(md, ctx, p, false)
}

/// [`complete_bound`] carrying S3 `If-None-Match: *` as `if_none_match_any`.
fn complete_bound_with(
    md: &Mem,
    ctx: &RequestContext,
    p: Option<&dyn VersionPolicy>,
    if_none_match_any: bool,
) -> Result<CompleteOutcome, NvStxError> {
    let k = key(KEY);
    let listed: Vec<ListedPart<'_>> = [(1, E1), (2, E2)]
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
            if_none_match_any,
            ctx,
            bucket: bucket_ctx().bucket,
            key: &k,
            upload_id: upload_id(),
            generation: complete_gen(),
            commit_id: CommitId::from_bytes([0xC5; 16]).unwrap(),
            audit: crate::pipeline::multipart::tests::complete_audit(),
            manifest_id: ManifestId::from_bytes([COMPLETE_MANIFEST; 16]).unwrap(),
            parts: &listed,
            committed_at_ns: 1_762_000_000_000_000_001,
            placement_generation: 7,
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x27; 16]).unwrap(),
            committed_event_id: None,
            metadata: None,
            gated: None,
            gate: None,
            release: None,
            versioning: p,
            retention_time: None,
            metered: false,
            metering_event_id: None,
        },
    ))
}

/// S4.6 Object Lock slice 2 step 2d (owner ruling nv-stx-8c 7(ii)): CompleteMultipartUpload publishes through its own
/// transaction, so G11 runs there too. RACE/DENY: an upload begun in a lock-enabled bucket with no rule, whose bucket
/// then gets a default rule, is refused `LK_TIME_UNQUALIFIED` at Complete: nothing is written and the upload stays
/// `Initiated` (never published unprotected). Create judges the rule too (advisory): with the rule present a Create is
/// refused the same way and writes nothing. ALLOW: with no rule the same upload completes as an Enabled bucket's
/// version.
#[test]
fn complete_and_create_refuse_a_default_rule_without_qualified_time() {
    use crate::pipeline::versioning::tests::{Locking, lock_enabled_field64, rule_field64};
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    seed_bucket_lock(
        &md,
        &ctx,
        Versioning::Enabled,
        BucketState::Active,
        rule_field64(),
    );
    let before = rows(&md);
    assert_eq!(
        complete_bound(&md, &ctx, Some(&Locking))
            .unwrap_err()
            .code(),
        nv_stx_errors::lk::LK_TIME_UNQUALIFIED
    );
    assert_eq!(rows(&md), before, "Complete published nothing");
    assert_eq!(state(&md, &ctx), UploadState::Initiated);
    // Create, advisory: refused before it writes an upload
    let md2 = Mem::default();
    seed_bucket_lock(
        &md2,
        &ctx,
        Versioning::Enabled,
        BucketState::Active,
        rule_field64(),
    );
    let k = key(KEY);
    let req = UploadRequest {
        versioning: Some(&Locking),
        ..upload_req(&ctx, &k, 0xC1)
    };
    let before = rows(&md2);
    assert_eq!(
        block_on(create_upload(&md2, &req)).unwrap_err().code(),
        nv_stx_errors::lk::LK_TIME_UNQUALIFIED
    );
    assert_eq!(rows(&md2), before, "Create wrote nothing");
    // ALLOW: the rule gone (a lock-enabled bucket with none), the same upload completes
    seed_bucket_lock(
        &md,
        &ctx,
        Versioning::Enabled,
        BucketState::Active,
        lock_enabled_field64(),
    );
    complete_bound(&md, &ctx, Some(&Locking)).unwrap();
    assert_eq!(state(&md, &ctx), UploadState::Completed);
}

/// The generations of the PUTs the versioned Complete tests publish before it. `Case` numbers its records from the
/// generation's low nibble, so these avoid the nibbles of [`two_parts`]' parts (0x21, 0x22): a shared record ID would
/// conflict on its RecordOwner row.
const NULL_PUT: u8 = 0x53;
const VERSIONED_PUT: u8 = 0x54;

/// Publishes a 5-byte PUT of KEY at generation `g` (commit `c`), with `p` bound.
fn put_bound(md: &Mem, ctx: &RequestContext, g: u8, c: u8, p: Option<&dyn VersionPolicy>) {
    let case = Case::new(g, c, &[5]);
    let req = PublishRequest {
        versioning: p,
        ..case.req(ctx)
    };
    block_on(crate::pipeline::publication::publish(md, &req)).unwrap();
}

/// The object's head and the assembled version.
fn head_and_assembly(md: &Mem, ctx: &RequestContext) -> (ObjectHead, ObjectVersion) {
    let b = bucket_ctx().bucket;
    let head = read::<ObjectHead>(
        md,
        ctx,
        &ObjectHeadKey {
            bucket: b,
            key: key(KEY),
        },
    )
    .unwrap()
    .record;
    let v = read::<ObjectVersion>(
        md,
        ctx,
        &ObjectVersionKey {
            bucket: b,
            key: key(KEY),
            generation: complete_gen(),
        },
    )
    .unwrap()
    .record;
    (head, v)
}

/// Whether KEY's version at generation byte `g` exists.
fn version_exists(md: &Mem, ctx: &RequestContext, g: u8) -> bool {
    read::<ObjectVersion>(
        md,
        ctx,
        &ObjectVersionKey {
            bucket: bucket_ctx().bucket,
            key: key(KEY),
            generation: InternalGenerationId::from_bytes([g; 16]).unwrap(),
        },
    )
    .is_some()
}

/// DENY (S4.6 slice 2b, fail closed as the PUT): a bucket that became versioned after Create, with no provider bound, is
/// 501 `ERR_FEATURE_NOT_INSTALLED`; a bound provider that cannot decide is 503; a declaring provider is refused by core.
/// Nothing is written and the upload stays `Initiated`.
#[test]
fn complete_on_a_versioned_bucket_without_an_answering_provider_writes_nothing() {
    use crate::pipeline::versioning::tests::{Aws, Down};
    let declaring = Aws { attachment: true };
    for v in [Versioning::Enabled, Versioning::Suspended] {
        let ctx = context();
        let md = Mem::default();
        two_parts(&md, &ctx);
        seed_bucket(&md, &ctx, v);
        let before = rows(&md);
        for (p, code) in [
            (None, err::ERR_FEATURE_NOT_INSTALLED),
            (
                Some(&Down as &dyn VersionPolicy),
                err::ERR_PROVIDER_UNAVAILABLE,
            ),
            (Some(&declaring as &dyn VersionPolicy), err::ERR_INTERNAL),
        ] {
            assert_eq!(
                complete_bound(&md, &ctx, p).unwrap_err().code(),
                code,
                "{v:?}"
            );
            assert_eq!(rows(&md), before);
            assert_eq!(state(&md, &ctx), UploadState::Initiated);
        }
    }
}

/// ALLOW (S4.6 slice 2b): on an Enabled bucket with a bound provider, Complete publishes a `Versioned` version as a PUT
/// would: it becomes current, the key's null version stays readable and stays the head's null version, nothing is
/// handed to CP-017, and the version carries no provider state (SEAM-03 R5 field 64: the provider declares none).
#[test]
fn an_enabled_complete_publishes_a_versioned_version_and_keeps_the_null_one() {
    use crate::pipeline::publication::tests::handoffs;
    use crate::pipeline::versioning::tests::Aws;
    let p = Aws { attachment: false };
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put_bound(&md, &ctx, NULL_PUT, 0x61, None);
    two_parts(&md, &ctx);
    seed_bucket(&md, &ctx, Versioning::Enabled);
    let before = handoffs(&md, &ctx).len();
    let out = complete_bound(&md, &ctx, Some(&p)).unwrap();
    assert_eq!(out.generation, complete_gen());
    assert_eq!(out.public_version, Some(PublicVersion::Versioned));
    assert_eq!(state(&md, &ctx), UploadState::Completed);
    let (head, v) = head_and_assembly(&md, &ctx);
    assert_eq!(head.current, vec![COMPLETE_GEN; 16]);
    assert_eq!(head.null_version, vec![NULL_PUT; 16]);
    assert_eq!(v.public_version, PublicVersionKind::Versioned as i32);
    assert!(v.provider_attachment.is_empty());
    assert!(version_exists(&md, &ctx, NULL_PUT));
    assert_eq!(handoffs(&md, &ctx).len(), before);
}

/// The logical length of the PUT [`complete_over_a_counted_put`] publishes before the Complete.
const PUT_LEN: u64 = 5;

/// Finding 4 harness: in a bucket limited to `ceiling` (`logical_total_bytes`), a `PUT_LEN`-byte PUT of KEY reserved at
/// W1 and converted at E8 (as storage's PUT arm runs them), then parts 1 and 2 of an upload of KEY; the bucket then
/// takes versioning `v` (an answering provider bound when not Unversioned, as in the Enabled test above) and the upload
/// is completed over the PUT's version. Answers the Complete's result and the shard's (committed, reserved) after it; a
/// refused Complete is checked to have written nothing.
fn complete_over_a_counted_put(
    v: Versioning,
    ceiling: u64,
) -> (Result<CompleteOutcome, NvStxError>, Option<(i64, u64)>) {
    use crate::pipeline::quota::tests::{seed_limit, shard};
    use crate::pipeline::quota::{ReserveRequest, reserve};
    use crate::pipeline::versioning::tests::Aws;
    use nv_stx_admission::LimitValue;
    let answering = Aws { attachment: false };
    let p = (v != Versioning::Unversioned).then_some(&answering as &dyn VersionPolicy);
    let ctx = context();
    let md = Mem::default();
    let b = bucket_ctx().bucket;
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    seed_limit(&md, &ctx, b, LimitValue::Max(ceiling));
    let case = Case::new(NULL_PUT, 0x61, &[PUT_LEN]);
    let q = block_on(reserve(
        &md,
        &ReserveRequest {
            ctx: &ctx,
            put: &case.put,
            anchor: case.commit,
            reservation: nv_stx_types::id::ReservationId::from_bytes([0x63; 16]).unwrap(),
            commit_id: CommitId::from_bytes([0x64; 16]).unwrap(),
            pending: 0,
            local: false,
        },
    ))
    .unwrap();
    assert!(
        q.is_some(),
        "harness: a limited bucket's PUT takes a W1 decision"
    );
    let req = PublishRequest {
        quota: q,
        ..case.req(&ctx)
    };
    block_on(crate::pipeline::publication::publish(&md, &req)).unwrap();
    let put_len = i64::try_from(PUT_LEN).unwrap();
    assert_eq!(
        shard(&md, &ctx, b),
        Some((put_len, 0)),
        "harness: the PUT is counted"
    );
    two_parts(&md, &ctx);
    seed_bucket(&md, &ctx, v);
    let before = md.0.lock().unwrap().rows.clone();
    let out = complete_bound(&md, &ctx, p);
    if out.is_err() {
        assert_eq!(
            md.0.lock().unwrap().rows,
            before,
            "{v:?}: a refused Complete writes nothing"
        );
        assert_eq!(state(&md, &ctx), UploadState::Initiated);
    }
    (out, shard(&md, &ctx, b))
}

/// Finding 4 (SEAM-21 INV-ADM-12, INV-ADM-02; SEAM-21 owner ruling of 24 November 2026): a Complete over a key's
/// current version charges as a PUT does (`quota::net_delta`). Enabled and Suspended: the full assembled length, the
/// replaced version staying counted (retained as noncurrent; Suspended over-counts, never under). DENY: with the
/// ceiling one byte below PUT + Complete the Complete is `ADM_QUOTA_EXCEEDED` and writes nothing (RED before the fix:
/// it was admitted, net of the retained version, and the bucket held more than its ceiling). ALLOW at the ceiling: the
/// shard counts both versions. ALLOW / PRESERVE, Unversioned: the replaced version is gone, so the shard ends at the
/// Complete's length, and a ceiling of exactly that admits it.
#[test]
fn finding4_a_versioned_complete_keeps_the_replaced_version_counted() {
    let l2 = MIN_PART_SIZE + 7;
    let both = PUT_LEN + l2;
    for v in [Versioning::Enabled, Versioning::Suspended] {
        let (out, after) = complete_over_a_counted_put(v, both - 1);
        assert_eq!(
            out.map(|o| o.generation).unwrap_err().code(),
            nv_stx_errors::adm::ADM_QUOTA_EXCEEDED,
            "{v:?}: a Complete past the ceiling is refused"
        );
        assert_eq!(
            after,
            Some((i64::try_from(PUT_LEN).unwrap(), 0)),
            "{v:?}: the refused Complete charged nothing"
        );
        let (out, after) = complete_over_a_counted_put(v, both);
        out.unwrap();
        assert_eq!(
            after,
            Some((i64::try_from(both).unwrap(), 0)),
            "{v:?}: both versions are retained and counted"
        );
    }
    let (out, after) = complete_over_a_counted_put(Versioning::Unversioned, l2);
    out.unwrap();
    assert_eq!(
        after,
        Some((i64::try_from(l2).unwrap(), 0)),
        "Unversioned: the replaced version's length is released"
    );
}

/// Finding 6 (SEAM-21 INV-ADM-02; S4.19 PR-A, XO ruling Q1: with metering on, an unlimited bucket's net change is
/// counted). A Complete storage answers one-sync (q87 MP2b) is planned from the request the storage arm builds, which
/// carries the node's metering switch (`metered`, services/nv-stx-storage/src/exec/serve.rs:8670), and is then
/// published in the background by `complete_upload_ordered`, whose `OrderedComplete` carried no switch and wrote no
/// usage row (before the S4.20 fix below). The arm's gate (serve.rs:9135-9155) admits one-sync on an unlimited bucket whatever the switch, so a
/// metered node reaches this path (bed builds: `bed-config-source`; `plan_complete` refuses a versioned bucket). The
/// test asserts the CORRECT count, as the two-sync metered Complete writes it
/// (`quota::tests::s419a_a_metered_complete_counts_the_assembly`): the Complete's own UsageDelta row of its length.
///
/// S4.20 fix: the publisher (storage's `route_put::MdPublisher`) hands the ordered publication the node's switch and
/// the `metering.evidence` ID it draws, as for a one-sync PUT; the harness does the same (`ordered_metered`). Second
/// oracle (SEAM-25 §3.8, INV-BIL-02/-05): the committed evidence row, decoded with SEAM-25's decoder, bills `+L` and one
/// version (transition 1) under the Complete's commit, equal to the counter's move. DENY (INV-BIL-02): a metered
/// ordered Complete without its evidence ID is `ERR_INTERNAL` before any transaction, nothing written. PRESERVE
/// (SEAM-21 INV-ADM-03): metering off, the same Complete writes no usage row and no evidence.
#[test]
fn finding6_a_metered_one_sync_complete_counts_the_assembly() {
    use crate::pipeline::publication::tests::metering_tests::{evidence_rows, lifecycle};
    use crate::pipeline::quota::tests::deltas_of;
    let c5 = CommitId::from_bytes([0xC5; 16]).unwrap();
    let id = nv_stx_types::id::OutboxEventId::from_bytes([0xC1; 16]).unwrap();
    let len = i64::try_from(MIN_PART_SIZE + 7).unwrap();
    for metered in [true, false] {
        let ctx = context();
        let md = Mem::default();
        two_parts(&md, &ctx);
        let k = key(KEY);
        let listed = listed_of(&[(1, E1), (2, E2)]);
        let mut req = complete_req(&ctx, &k, &listed, 0xC5);
        req.metered = metered;
        let plan = block_on(plan_complete(&md, &req)).unwrap();
        if metered {
            // DENY: the switch on with no evidence ID is refused before any transaction
            let (rows, begins) = {
                let m = md.0.lock().unwrap();
                (m.rows.clone(), m.begins)
            };
            let e = ordered_metered(&md, &ctx, &plan, 0xC5, 1, true, None).unwrap_err();
            assert_eq!(e.code(), err::ERR_INTERNAL);
            assert_eq!(md.0.lock().unwrap().begins, begins, "no transaction");
            assert_eq!(md.0.lock().unwrap().rows, rows, "nothing written");
            assert_eq!(state(&md, &ctx), UploadState::Initiated);
        }
        let (fate, _) =
            ordered_metered(&md, &ctx, &plan, 0xC5, 1, metered, metered.then_some(id)).unwrap();
        assert_eq!(fate, CompleteFate::Published);
        assert_eq!(state(&md, &ctx), UploadState::Completed);
        let deltas = deltas_of(&md, &ctx, bucket_ctx().bucket);
        let evidence: Vec<_> = evidence_rows(&md, &ctx)
            .iter()
            .map(|(_, _, e)| lifecycle(e))
            .collect();
        if !metered {
            assert_eq!(deltas, vec![], "metering off: no usage row");
            assert!(evidence.is_empty(), "metering off: no evidence");
            continue;
        }
        assert_eq!(
            deltas,
            vec![(c5, len)],
            "a metered node's one-sync Complete is counted as its two-sync Complete is"
        );
        assert_eq!(evidence.len(), 1, "one evidence row");
        assert_eq!(evidence[0].commit_ref, c5.as_bytes().to_vec());
        assert_eq!(evidence[0].transition, 1, "a new current version");
        let billed: Vec<(u32, i64)> = evidence[0]
            .deltas
            .iter()
            .map(|d| (d.meter_ordinal, d.delta))
            .collect();
        assert_eq!(billed, vec![(1, len), (3, 1)], "+L and one version");
        assert_eq!(
            billed[0].1,
            deltas.iter().map(|d| d.1).sum::<i64>(),
            "the billed bytes equal the counter's move"
        );
    }
}

/// S3 `If-None-Match: *` on CompleteMultipartUpload (`CompleteRequest.if_none_match_any`, SEAM-05 G3 after R3).
/// ALLOW: a key with no head completes. DENY: over a current object version it is `IO_PRECONDITION_FAILED`: nothing is
/// written and the upload stays `Initiated`. ALLOW: once a DELETE made a marker current, the same conditional Complete
/// publishes over it (a current delete marker counts as absent, as on a PUT).
#[test]
fn if_none_match_any_complete_writes_only_over_an_absent_key_or_a_current_delete_marker() {
    use crate::pipeline::delete::tests::delete_with;
    use crate::pipeline::versioning::tests::Aws;
    const MARKER: u8 = 0x5E;
    let p = Aws { attachment: false };
    let ctx = context();
    // ALLOW: no head
    let md = Mem::default();
    two_parts(&md, &ctx);
    complete_bound_with(&md, &ctx, None, true).unwrap();
    assert_eq!(state(&md, &ctx), UploadState::Completed);
    assert_eq!(
        head_and_assembly(&md, &ctx).0.current,
        vec![COMPLETE_GEN; 16]
    );
    // DENY: a current version
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put_bound(&md, &ctx, NULL_PUT, 0x61, None);
    two_parts(&md, &ctx);
    seed_bucket(&md, &ctx, Versioning::Enabled);
    let before = rows(&md);
    let e = complete_bound_with(&md, &ctx, Some(&p), true).unwrap_err();
    assert_eq!(e.code(), io::IO_PRECONDITION_FAILED);
    assert_eq!(rows(&md), before, "nothing written");
    assert_eq!(state(&md, &ctx), UploadState::Initiated);
    assert!(!version_exists(&md, &ctx, COMPLETE_GEN));
    // ALLOW: a current delete marker is absent
    delete_with(&md, &ctx, NULL_PUT, Some(&p), Some(MARKER)).unwrap();
    complete_bound_with(&md, &ctx, Some(&p), true).unwrap();
    assert_eq!(state(&md, &ctx), UploadState::Completed);
    let (head, _) = head_and_assembly(&md, &ctx);
    assert_eq!(head.current, vec![COMPLETE_GEN; 16]);
    assert!(
        version_exists(&md, &ctx, NULL_PUT),
        "the old version stays noncurrent"
    );
}

/// ALLOW (S4.6 slice 2b): on a Suspended bucket, Complete publishes the `null` version: it replaces the key's old null
/// version, which alone is handed to CP-017, while a `Versioned` noncurrent version stays.
#[test]
fn a_suspended_complete_replaces_only_the_null_version() {
    use crate::pipeline::gc_handoff::Handoff;
    use crate::pipeline::publication::tests::handoffs;
    use crate::pipeline::versioning::tests::Aws;
    let p = Aws { attachment: false };
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put_bound(&md, &ctx, NULL_PUT, 0x61, None);
    seed_bucket(&md, &ctx, Versioning::Enabled);
    put_bound(&md, &ctx, VERSIONED_PUT, 0x62, Some(&p));
    two_parts(&md, &ctx);
    seed_bucket(&md, &ctx, Versioning::Suspended);
    let before = handoffs(&md, &ctx).len();
    let out = complete_bound(&md, &ctx, Some(&p)).unwrap();
    assert_eq!(out.public_version, Some(PublicVersion::Null));
    let (head, v) = head_and_assembly(&md, &ctx);
    assert_eq!(head.current, vec![COMPLETE_GEN; 16]);
    assert_eq!(head.null_version, vec![COMPLETE_GEN; 16]);
    assert_eq!(v.public_version, PublicVersionKind::Null as i32);
    assert!(v.provider_attachment.is_empty());
    let after = handoffs(&md, &ctx);
    assert_eq!(after.len(), before + 1);
    assert!(matches!(
        &after.last().unwrap().2,
        Handoff::Superseded { generation: g, .. }
            if *g == InternalGenerationId::from_bytes([NULL_PUT; 16]).unwrap()
    ));
    assert!(version_exists(&md, &ctx, VERSIONED_PUT));
}

/// DENY (C2): the upload pinned another pipeline generation (`ERR_UNSUPPORTED`: the pilot cannot re-encode) or
/// another encryption profile (`IO_INTEGRITY_FAILURE`: a pinned profile never changes); nothing is written.
#[test]
fn complete_deny_pinned_pipeline_or_profile_drift() {
    let ctx = context();
    for (drift, code) in [(0u8, err::ERR_UNSUPPORTED), (1, io::IO_INTEGRITY_FAILURE)] {
        let md = Mem::default();
        two_parts(&md, &ctx);
        let mut u = read::<MultipartUpload>(&md, &ctx, &upload_key())
            .unwrap()
            .record;
        if drift == 0 {
            u.pipeline_generation += 1;
        } else {
            u.encryption_profile = vec![0x77; 16];
        }
        put_row(&md, &ctx, &upload_key(), &u);
        let before = rows(&md);
        assert_eq!(
            complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5)
                .unwrap_err()
                .code(),
            code
        );
        assert_eq!(rows(&md), before);
        assert_eq!(state(&md, &ctx), UploadState::Initiated);
    }
}

/// DENY (C5, integrity): a part whose manifest page is missing is refused `IO_INTEGRITY_FAILURE`, never assembled
/// with a dangling reference.
#[test]
fn complete_deny_missing_part_manifest_page() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let mut p = read::<MultipartPart>(&md, &ctx, &part_key(2))
        .unwrap()
        .record;
    p.staged_manifest_id = vec![0x99; 16];
    put_row(&md, &ctx, &part_key(2), &p);
    let before = rows(&md);
    assert_eq!(
        complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5)
            .unwrap_err()
            .code(),
        io::IO_INTEGRITY_FAILURE
    );
    assert_eq!(rows(&md), before);
}

/// DENY before any transaction: a disordered list is `S3_PART_ORDER_INVALID` and an empty list is `ERR_INTERNAL`. More
/// than 509 parts is no longer refused here: it assembles into a multi-page manifest (the paged-assembly tests below).
#[test]
fn complete_deny_list_shape_before_any_transaction() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let begins = md.0.lock().unwrap().begins;
    let code = |list: &[(u32, &[u8])]| complete(&md, &ctx, KEY, list, 0xC5).unwrap_err().code();
    assert_eq!(code(&[(2, E2), (1, E1)]), s3::S3_PART_ORDER_INVALID);
    assert_eq!(code(&[(1, E1), (1, E1)]), s3::S3_PART_ORDER_INVALID);
    assert_eq!(code(&[(0, E1)]), s3::S3_PART_ORDER_INVALID);
    assert_eq!(code(&[(10_001, E1)]), s3::S3_PART_ORDER_INVALID);
    assert_eq!(code(&[]), err::ERR_INTERNAL);
    assert_eq!(md.0.lock().unwrap().begins, begins);
}

/// Locks another key's multipart in flight holds: the bucket's one record (as Create and Complete took it before this
/// change), that key's head and its own upload.
fn hold_another_keys_multipart(md: &Mem, ctx: &RequestContext) {
    let s = scope(ctx);
    let bucket = bucket_ctx().bucket;
    let mut st = md.0.lock().unwrap();
    st.held
        .insert(BucketRecordKey { bucket }.encode(&s).unwrap());
    st.held.insert(
        ObjectHeadKey {
            bucket,
            key: key(OTHER_KEY),
        }
        .encode(&s)
        .unwrap(),
    );
    st.held.insert(
        MultipartUploadKey {
            bucket,
            upload: UploadId::from_bytes([0x66; 16]).unwrap(),
        }
        .encode(&s)
        .unwrap(),
    );
}

/// Two keys' multipart uploads at once (#836's DELETE finding, for multipart): while another key's Create or Complete
/// is in flight and holds its locks, this key's Create and Complete each commit in one attempt, never queued on the
/// bucket's one record nor refused `IO_PUBLISH_CONFLICT` for a key nobody else touched. The record is still read on
/// every attempt, so a versioned bucket stays refused while those locks are held, writing nothing.
#[test]
fn concurrent_multiparts_of_two_keys_create_and_complete_in_one_attempt() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    hold_another_keys_multipart(&md, &ctx);
    let commits = md.0.lock().unwrap().commits;
    create(&md, &ctx, KEY).unwrap();
    assert_eq!(
        md.0.lock().unwrap().commits,
        commits + 1,
        "Create: one attempt"
    );
    part_with(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1).unwrap();
    part_with(&md, &ctx, 2, (0x22, 0x32), 7, E2).unwrap();
    let commits = md.0.lock().unwrap().commits;
    let out = complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5).unwrap();
    assert_eq!(out.etag, ETAG_E1_E2.to_vec());
    assert_eq!(
        md.0.lock().unwrap().commits,
        commits + 1,
        "Complete: one attempt"
    );
    assert_eq!(state(&md, &ctx), UploadState::Completed);

    // the same held locks on a versioned bucket with no provider bound (S4.6 slice 2b): Create and Complete are still
    // refused (501), writing nothing
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Enabled);
    hold_another_keys_multipart(&md, &ctx);
    assert_eq!(
        create(&md, &ctx, KEY).unwrap_err().code(),
        err::ERR_FEATURE_NOT_INSTALLED
    );
    let md = Mem::default();
    two_parts(&md, &ctx);
    seed_bucket(&md, &ctx, Versioning::Enabled);
    hold_another_keys_multipart(&md, &ctx);
    let before = rows(&md);
    assert_eq!(
        complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5)
            .unwrap_err()
            .code(),
        err::ERR_FEATURE_NOT_INSTALLED
    );
    assert_eq!(rows(&md), before);
    assert_eq!(state(&md, &ctx), UploadState::Initiated);
}

/// The bed finding of 7 November 2026: the stock aws-cli keeps ten parts of one upload in flight, every part commit read
/// the upload for update, and so they queued on its one record and failed `IO_PUBLISH_CONFLICT` (503 SlowDown). While the
/// upload's record is held locked (as an in-flight part held it before this change, or as an Abort or Complete holds it),
/// 32 part commits of that upload each commit in one attempt, and Complete then publishes all 32.
#[test]
fn thirty_two_concurrent_parts_of_one_upload_each_commit_in_one_attempt() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let held = upload_key().encode(&scope(&ctx)).unwrap();
    md.0.lock().unwrap().held.insert(held.clone());
    let (begins, commits) = {
        let s = md.0.lock().unwrap();
        (s.begins, s.commits)
    };
    for n in 1..=32u8 {
        // the fixture numbers a case's records by generation mod 16, so each part gets its own record here
        let mut case = Case::new(0x20 + n, 0x40 + n, &[MIN_PART_SIZE]);
        case.receipts[0].record_id =
            nv_stx_types::id::RecordId::from_bytes([0x40 + n; 16]).unwrap();
        let mut staged = case.req(&ctx);
        staged.etag = E1.to_vec();
        let out = block_on(commit_part(
            &md,
            &PartCommitRequest {
                leaves: &[],
                staged: &staged,
                upload_id: upload_id(),
                part_number: u16::from(n),
                checksum_alg: 0,
                checksum: None,
            },
        ))
        .unwrap();
        assert_eq!(out.part_generation, 1);
    }
    {
        let s = md.0.lock().unwrap();
        assert_eq!(
            (s.begins - begins, s.commits - commits),
            (32, 32),
            "one attempt per part"
        );
    }
    md.0.lock().unwrap().held.remove(&held);
    let listed: Vec<(u32, &[u8])> = (1..=32).map(|n| (n, E1)).collect();
    let out = complete(&md, &ctx, KEY, &listed, 0xC5).unwrap();
    assert_eq!(out.logical_length, 32 * MIN_PART_SIZE);
    assert_eq!(state(&md, &ctx), UploadState::Completed);
}

/// A part racing an Abort (SEAM-05 INV-IO-23). An Abort that commits between the part's reads and its commit serializes
/// after the part, because neither reads what the other writes. The part is then unreferenced staging under the aborted
/// upload and never visible: Complete is refused and publishes nothing. A part that begins after the Abort is refused
/// and writes nothing.
#[test]
fn a_part_racing_abort_commits_before_it_or_is_refused_after_it_and_is_never_visible() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let k = upload_key().encode(&scope(&ctx)).unwrap();
    let mut aborted = read::<MultipartUpload>(&md, &ctx, &upload_key())
        .unwrap()
        .record;
    aborted.state = UploadState::Aborted as i32;
    let mut body = Vec::new();
    aborted.encode_body(&mut body).unwrap();
    // the Abort commits at the start of the part's commit, after the part read the upload Initiated
    let at = md.0.lock().unwrap().commits + 1;
    md.0.lock().unwrap().before_commit = Some(Box::new(move |n, rows| {
        if n == at {
            let rev = rows.get(&k).map_or(1, |(_, r)| r + 1);
            rows.insert(k.clone(), (body.clone(), rev));
        }
    }));
    part_with(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1).unwrap();
    md.0.lock().unwrap().before_commit = None;
    assert_eq!(state(&md, &ctx), UploadState::Aborted);
    // never visible: the aborted upload completes nothing
    let before = rows(&md);
    assert_eq!(
        complete(&md, &ctx, KEY, &[(1, E1)], 0xC5)
            .unwrap_err()
            .code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    // a part that begins after the Abort is refused
    assert_eq!(
        part_with(&md, &ctx, 2, (0x22, 0x32), 7, E2)
            .unwrap_err()
            .code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(rows(&md), before, "nothing written after the Abort");
}

/// A part racing Complete. Complete holds each listed part locked (C3), so a re-upload of a listed part conflicts and,
/// after its bounded and backed-off retries, is refused `IO_PUBLISH_CONFLICT`, writing nothing. A part number Complete
/// does not list commits beside it. Complete then publishes exactly the listed parts with the ETags it verified: never
/// a missing or an extra part.
#[test]
fn a_part_racing_complete_never_adds_or_drops_a_listed_part() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let s = scope(&ctx);
    // an in-flight Complete of [1, 2] holds both listed parts
    for n in [1u16, 2] {
        md.0.lock()
            .unwrap()
            .held
            .insert(part_key(n).encode(&s).unwrap());
    }
    let before = rows(&md);
    assert_eq!(
        part_with(&md, &ctx, 2, (0x23, 0x33), 9, E1)
            .unwrap_err()
            .code(),
        io::IO_PUBLISH_CONFLICT
    );
    assert_eq!(rows(&md), before, "the conflicted re-upload wrote nothing");
    // part 3 is not listed: it commits beside the Complete
    part_with(&md, &ctx, 3, (0x24, 0x34), 9, E1).unwrap();
    // the Complete also holds the upload. A re-upload reads it locked (its unlocked read may predate the Complete),
    // so it is refused and writes nothing, while a new part number still commits without that lock
    md.0.lock()
        .unwrap()
        .held
        .insert(upload_key().encode(&s).unwrap());
    let before = rows(&md);
    assert_eq!(
        part_with(&md, &ctx, 3, (0x25, 0x35), 9, E1)
            .unwrap_err()
            .code(),
        io::IO_PUBLISH_CONFLICT
    );
    assert_eq!(rows(&md), before, "the re-upload wrote nothing");
    part_with(&md, &ctx, 4, (0x26, 0x36), 9, E1).unwrap();
    md.0.lock().unwrap().held.clear();
    let out = complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5).unwrap();
    assert_eq!(out.etag, ETAG_E1_E2.to_vec());
    assert_eq!(out.logical_length, MIN_PART_SIZE + 7);
    let p = decode_manifest_page(
        page_of(&md, &ctx, COMPLETE_MANIFEST).as_bytes(),
        AuthTagPolicy::Absent,
    )
    .unwrap();
    let Entries::Part(entries) = p.entries else {
        panic!("an assembly root holds part entries")
    };
    assert_eq!(entries.len(), 2, "exactly the listed parts");
}

// ---------------------------------------------------------------- Complete above 509 parts (multi-page assembly)

/// Part `p`'s staged manifest id: unique and non-zero, never [`COMPLETE_MANIFEST`]'s.
fn part_manifest(p: u16) -> [u8; 16] {
    let [hi, lo] = p.to_be_bytes();
    let mut id = [0xB0; 16];
    id[1] = hi;
    id[2] = lo;
    id
}

/// An `Initiated` upload of KEY with parts 1..=`n`, each [`MIN_PART_SIZE`] bytes with ETag E1 and its own one-leaf
/// root page (manifest [`part_manifest`]). The parts are seeded as rows: a `part_with` candidate per part number
/// cannot give thousands of parts distinct generations.
fn many_parts(md: &Mem, ctx: &RequestContext, n: u16) {
    seed_bucket(md, ctx, Versioning::Unversioned);
    create(md, ctx, KEY).unwrap();
    let s = ctx.scope();
    for p in 1..=n {
        let id = part_manifest(p);
        let page = encode_manifest_page(
            &ManifestPageV1 {
                page_level: 0,
                root: true,
                assembly: false,
                manifest_id: id,
                page_number: 0,
                logical_start: 0,
                logical_end: MIN_PART_SIZE,
                object_logical_length: MIN_PART_SIZE,
                tenant_id: *s.tenant.as_bytes(),
                namespace_id: *s.namespace.as_bytes(),
                entries: Entries::Leaf(vec![LeafEntry {
                    logical_offset: 0,
                    logical_length: MIN_PART_SIZE,
                    record_id: id,
                    record_logical_offset: 0,
                    record_logical_length: MIN_PART_SIZE,
                    record_kind: LEAF_RECORD_KIND_DATA,
                }]),
                auth_tag: None,
            },
            AuthTagPolicy::Absent,
        )
        .unwrap();
        let manifest = ManifestId::from_bytes(id).unwrap();
        put_row(
            md,
            ctx,
            &page_key_in(KEY, manifest, 0),
            &ManifestPageBody::new(page).unwrap(),
        );
        put_row(
            md,
            ctx,
            &part_key(p),
            &MultipartPart {
                part_number: u32::from(p),
                part_generation: 1,
                attempt: 1,
                size: MIN_PART_SIZE,
                etag: E1.to_vec(),
                checksum: None,
                staged_manifest_id: id.to_vec(),
                receipt_set_ref: Vec::new(),
                uploaded_ns: 1,
            },
        );
    }
}

/// The assembly's page `page`, as stored.
fn assembly_page(md: &Mem, ctx: &RequestContext, page: u32) -> ManifestPageBody {
    let manifest = ManifestId::from_bytes([COMPLETE_MANIFEST; 16]).unwrap();
    read::<ManifestPageBody>(md, ctx, &page_key_in(KEY, manifest, page))
        .unwrap()
        .record
}

/// The part entries a GET's descent hands out for the whole assembly (`range` None), with the child pages it read.
fn walk_assembly(
    md: &Mem,
    ctx: &RequestContext,
    page_count: u32,
) -> Result<(Vec<PartEntry>, Vec<u32>), WalkError> {
    let digest = |b: &[u8]| -> [u8; 32] { sha256(b).try_into().unwrap() };
    let root =
        decode_manifest_page(assembly_page(md, ctx, 0).as_bytes(), AuthTagPolicy::Absent).unwrap();
    let mut walk = Descent::new(root, page_count, None)?;
    let (mut parts, mut fetched) = (Vec::new(), Vec::new());
    loop {
        if let Some(p) = walk.take_level0() {
            assert!(p.assembly && p.page_level == 0);
            let Entries::Part(entries) = p.entries else {
                panic!("a level-0 assembly page holds part entries")
            };
            assert!(entries.len() <= MAX_PAGE_ENTRIES);
            parts.extend(entries);
        }
        match walk.next()? {
            Next::Done => return Ok((parts, fetched)),
            Next::Fetch(child) => {
                fetched.push(child);
                let body = assembly_page(md, ctx, child);
                walk.child(body.as_bytes(), AuthTagPolicy::Absent, &digest)?;
            }
        }
    }
}

/// ALLOW (SEAM-04 INV-PF-33, SEAM-05 INV-IO-04): Complete of 509 parts writes one level-0 ASSEMBLY root; above 509
/// the parts fill level-0 ASSEMBLY pages of at most 509 entries under a level-1 root, all in the one commit, and the
/// GET descent (the oracle: `Descent` through `verify_child`, independent of how Complete built the pages) finds
/// every part in order, with contiguous ranges, its own manifest and the digest of its own root page. 10,000 parts
/// (SEAM-02's bound) take 20 pages.
#[test]
fn complete_allow_pages_an_assembly_above_509_parts() {
    let ctx = context();
    let digest = |b: &[u8]| -> [u8; 32] { sha256(b).try_into().unwrap() };
    for (n, page_count) in [(509u16, 1u32), (510, 3), (600, 3), (10_000, 21)] {
        let md = Mem::default();
        many_parts(&md, &ctx, n);
        let listed: Vec<(u32, &[u8])> = (1..=u32::from(n)).map(|p| (p, E1)).collect();
        let commits = md.0.lock().unwrap().commits;
        let total = u64::from(n) * MIN_PART_SIZE;
        let out = complete(&md, &ctx, KEY, &listed, 0xC5).unwrap();
        assert_eq!(out.logical_length, total, "{n} parts");
        assert_eq!(md.0.lock().unwrap().commits, commits + 1, "{n} parts");
        assert_eq!(state(&md, &ctx), UploadState::Completed);

        let v = read::<ObjectVersion>(
            &md,
            &ctx,
            &ObjectVersionKey {
                bucket: bucket_ctx().bucket,
                key: key(KEY),
                generation: complete_gen(),
            },
        )
        .unwrap()
        .record;
        let root_ref = v.manifest_root.unwrap();
        assert_eq!(root_ref.page_count, page_count, "{n} parts");
        let root_bytes = assembly_page(&md, &ctx, 0);
        assert_eq!(root_ref.root_digest, sha256(root_bytes.as_bytes()));
        let root = decode_manifest_page(root_bytes.as_bytes(), AuthTagPolicy::Absent).unwrap();
        assert!(root.root && root.assembly);
        assert_eq!(root.page_level, u8::from(page_count > 1), "{n} parts");
        assert_eq!(
            (
                root.logical_start,
                root.logical_end,
                root.object_logical_length
            ),
            (0, total, total)
        );

        let (parts, fetched) = walk_assembly(&md, &ctx, page_count).unwrap();
        assert_eq!(fetched, (1..page_count).collect::<Vec<_>>(), "{n} parts");
        assert_eq!(parts.len(), usize::from(n));
        for (e, p) in parts.iter().zip(1..=n) {
            let start = u64::from(p - 1) * MIN_PART_SIZE;
            assert_eq!(e.part_manifest_id, part_manifest(p));
            assert_eq!(
                (e.logical_start, e.logical_end),
                (start, start + MIN_PART_SIZE)
            );
            let manifest = ManifestId::from_bytes(part_manifest(p)).unwrap();
            let leaf = read::<ManifestPageBody>(&md, &ctx, &page_key_in(KEY, manifest, 0))
                .unwrap()
                .record;
            assert_eq!(e.part_root_sha256, digest(leaf.as_bytes()));
        }
    }
}

/// DENY (SEAM-04 INV-PF-33): a child page of a completed 600-part assembly swapped for its sibling is refused on its
/// parent's `child_sha256` before any entry of it is read; the untouched assembly walks (ALLOW above).
#[test]
fn complete_deny_a_swapped_child_page_of_a_paged_assembly() {
    let ctx = context();
    let md = Mem::default();
    many_parts(&md, &ctx, 600);
    let listed: Vec<(u32, &[u8])> = (1..=600).map(|p| (p, E1)).collect();
    complete(&md, &ctx, KEY, &listed, 0xC5).unwrap();
    assert!(walk_assembly(&md, &ctx, 3).is_ok());
    let manifest = ManifestId::from_bytes([COMPLETE_MANIFEST; 16]).unwrap();
    put_row(
        &md,
        &ctx,
        &page_key_in(KEY, manifest, 2),
        &assembly_page(&md, &ctx, 1),
    );
    assert!(matches!(
        walk_assembly(&md, &ctx, 3),
        Err(WalkError::Format(_))
    ));
}

/// Complete's store round trips do not grow with the part count: the listed parts (C3, locked) and their page 0s
/// (C5) are each one batched read, so a 600-part Complete makes the same per-key reads as a 2-part one and exactly 2
/// batched reads (CP-019 answers each in a few TiKV batches, sized by `batch_lens`). On b1 the per-key form cost about 2.6 ms per part
/// (1,200 parts: C3 1.92 s, C5 1.15 s). A part another transaction holds still conflicts the batched lock as it
/// conflicted the per-key one: refused `IO_PUBLISH_CONFLICT` after the bounded retries, writing nothing.
#[test]
fn complete_reads_its_parts_in_batches_not_once_per_part() {
    let ctx = context();
    let reads = |n: u16| {
        let md = Mem::default();
        many_parts(&md, &ctx, n);
        let listed: Vec<(u32, &[u8])> = (1..=u32::from(n)).map(|p| (p, E1)).collect();
        {
            let mut st = md.0.lock().unwrap();
            (st.single_reads, st.batch_reads) = (0, 0);
        }
        complete(&md, &ctx, KEY, &listed, 0xC5).unwrap();
        let st = md.0.lock().unwrap();
        (st.single_reads, st.batch_reads)
    };
    let (small, large) = (reads(2), reads(600));
    assert_eq!(small.1, 2, "C3 and C5 are one batched read each");
    assert_eq!(large, small, "600 parts cost the round trips of 2");

    // a listed part held by another transaction conflicts the batched locking read, as it did the per-key one
    let md = Mem::default();
    many_parts(&md, &ctx, 3);
    md.0.lock()
        .unwrap()
        .held
        .insert(part_key(2).encode(&scope(&ctx)).unwrap());
    let before = rows(&md);
    let listed: Vec<(u32, &[u8])> = (1..=3).map(|p| (p, E1)).collect();
    assert_eq!(
        complete(&md, &ctx, KEY, &listed, 0xC6).unwrap_err().code(),
        io::IO_PUBLISH_CONFLICT
    );
    assert_eq!(rows(&md), before, "the conflicted Complete wrote nothing");
}

/// WP-D1-07 task 5 (XO, 8 November 2026): a CompleteMultipartUpload that names an `object.committed` ID commits exactly
/// one event, in its own transaction, with the assembled object's final size; its parts write none, a Complete that
/// names none writes none, and a refused second Complete writes none.
#[test]
fn complete_commits_exactly_one_object_committed_with_the_final_size() {
    use crate::pipeline::committed_event::{Committed, partition_of};
    use crate::pipeline::publication::tests::{committed_events, index_entry_keys};
    let listed = |e2: &'static [u8]| {
        vec![
            ListedPart {
                part_number: 1,
                etag: E1,
                checksum_alg: 0,
                checksum: &[],
            },
            ListedPart {
                part_number: 2,
                etag: e2,
                checksum_alg: 0,
                checksum: &[],
            },
        ]
    };
    let id = nv_stx_types::id::OutboxEventId::from_bytes([0x28; 16]).unwrap();
    // DENY: no ID named (every node without a consumer), no event
    let ctx = context();
    let none = Mem::default();
    two_parts(&none, &ctx);
    complete_event(&none, &ctx, KEY, &listed(E2), 0xC5, None).unwrap();
    assert!(committed_events(&none, &ctx).is_empty());
    // ALLOW: named, exactly one event, the assembled version's
    let md = Mem::default();
    two_parts(&md, &ctx);
    assert!(
        committed_events(&md, &ctx).is_empty(),
        "a part is not a version"
    );
    let out = complete_event(&md, &ctx, KEY, &listed(E2), 0xC5, Some(id)).unwrap();
    assert_eq!(out.logical_length, MIN_PART_SIZE + 7);
    let got = committed_events(&md, &ctx);
    assert_eq!(got.len(), 1, "exactly one event: {got:?}");
    let (p, _, c) = &got[0];
    assert_eq!(*p, partition_of(bucket_ctx().bucket, &key(KEY)));
    assert_eq!(
        *c,
        Committed {
            bucket: bucket_ctx().bucket,
            key: key(KEY),
            generation: complete_gen(),
            commit_id: CommitId::from_bytes([0xC5; 16]).unwrap(),
            version_seq: out.version_seq,
            length: MIN_PART_SIZE + 7,
        }
    );
    // a second Complete of the same upload is refused and commits nothing
    assert!(complete_event(&md, &ctx, KEY, &listed(E2), 0xC6, Some(id)).is_err());
    assert_eq!(committed_events(&md, &ctx).len(), 1);
    // S4.2 (d) T-a (the XO's async ruling): neither the parts nor the Complete write an IndexEntry 0x50
    assert!(index_entry_keys(&none).is_empty());
    assert!(index_entry_keys(&md).is_empty());
}

/// WP-D0-13 task 6 (XO ruling, 7 November 2026): an Abort commits its `gc.handoff` (the upload, for CP-017 to find
/// its parts) in its own transaction, in the object's partition; Create writes none, and an Abort refused as the
/// concealed miss writes none.
#[test]
fn abort_commits_its_gc_handoff_and_a_refused_abort_writes_none() {
    use crate::pipeline::gc_handoff::{Handoff, partition};
    use crate::pipeline::publication::tests::handoffs;
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    assert!(
        handoffs(&md, &ctx).is_empty(),
        "Create hands nothing to CP-017"
    );
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    let h = handoffs(&md, &ctx);
    assert_eq!(
        h,
        vec![(
            partition(bucket_ctx().bucket, &key(KEY)),
            1,
            Handoff::Aborted {
                bucket: bucket_ctx().bucket,
                key: key(KEY),
                upload: upload_id(),
                generation: InternalGenerationId::from_bytes([0xA1 ^ 0x0F; 16]).unwrap(),
            }
        )]
    );
    assert!(abort(&md, &ctx, KEY, 0xA2).is_err());
    assert_eq!(
        handoffs(&md, &ctx).len(),
        1,
        "the refused Abort committed nothing"
    );
}

/// WP-D2-03 task 4 (SEAM-05 INV-IO-05): a Complete's [`PublishGate`] runs inside the Complete's transaction, once per
/// attempt, on that attempt's own BucketRecord and NsPolicy stripe 0. DENY: a refusal ends the Complete with its code,
/// nothing committed and the upload still `Initiated`. ALLOW: an admitting gate lets the Complete publish.
#[test]
fn a_complete_s_gate_runs_in_its_transaction_on_its_own_reads() {
    #[derive(Debug)]
    struct Seen(bool, std::sync::Mutex<Vec<(bool, Option<u64>)>>);
    impl PublishGate for Seen {
        fn admit(&self, f: &GateFacts<'_>) -> Result<(), NvStxError> {
            self.1.lock().unwrap().push((
                f.bucket.is_some(),
                f.policy_stripe0.map(|s| s.policy_generation),
            ));
            if self.0 {
                Err(NvStxError::builder(io::IO_PUBLISH_CONFLICT).build())
            } else {
                Ok(())
            }
        }
    }
    for refuse in [true, false] {
        let ctx = context();
        let md = Mem::default();
        two_parts(&md, &ctx);
        let mut body = Vec::new();
        PolicyStripe {
            policy_generation: 4,
        }
        .encode_body(&mut body)
        .unwrap();
        let stripe = PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        }
        .encode(&MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap())
        .unwrap();
        md.0.lock().unwrap().rows.insert(stripe, (body, 1));
        let k = key(KEY);
        let listed = [
            ListedPart {
                part_number: 1,
                etag: E1,
                checksum_alg: 0,
                checksum: &[],
            },
            ListedPart {
                part_number: 2,
                etag: E2,
                checksum_alg: 0,
                checksum: &[],
            },
        ];
        let before = rows(&md);
        let gate = Seen(refuse, std::sync::Mutex::new(Vec::new()));
        let mut req = gated_req(&ctx, &k, &listed, 0xC5, None, None);
        req.gate = Some(&gate);
        let out = block_on(complete_upload(&md, &req));
        assert_eq!(gate.1.lock().unwrap().as_slice(), [(true, Some(4))]);
        if refuse {
            assert_eq!(out.unwrap_err().code(), io::IO_PUBLISH_CONFLICT);
            assert_eq!(rows(&md), before, "nothing committed");
            assert_eq!(state(&md, &ctx), UploadState::Initiated);
        } else {
            out.unwrap();
            assert_eq!(state(&md, &ctx), UploadState::Completed);
        }
    }
}

/// A Complete of KEY's two parts naming `metadata` and the gated candidate `gated` (WP-D2-02).
fn gated_req<'a>(
    ctx: &'a RequestContext,
    k: &'a ObjectKey,
    listed: &'a [ListedPart<'a>],
    commit: u8,
    metadata: Option<&'a PutMetadata>,
    gated: Option<&'a CompleteCandidate>,
) -> CompleteRequest<'a> {
    CompleteRequest {
        expected_head: None,
        if_none_match_any: false,
        versioning: None,
        retention_time: None,
        ctx,
        bucket: bucket_ctx().bucket,
        key: k,
        upload_id: upload_id(),
        generation: complete_gen(),
        commit_id: CommitId::from_bytes([commit; 16]).unwrap(),
        manifest_id: ManifestId::from_bytes([COMPLETE_MANIFEST; 16]).unwrap(),
        parts: listed,
        committed_at_ns: 1_762_000_000_000_000_001,
        placement_generation: 7,
        handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x27; 16]).unwrap(),
        committed_event_id: None,
        audit: crate::pipeline::multipart::tests::complete_audit(),
        metadata,
        gated,
        gate: None,
        release: None,
        metered: false,
        metering_event_id: None,
    }
}

/// WP-D2-02 (SEAM-05 INV-IO-26, SEAM-16 INV-EXT-17): the candidate a pre-publish gate is shown is read without locks
/// and writes nothing; a Complete gated on another candidate (length or ETag) is refused as a publish conflict with
/// nothing committed (DENY); a Complete gated on its own candidate publishes it with the gate's metadata (ALLOW).
#[test]
fn a_gated_complete_publishes_only_its_candidate_with_the_gates_metadata() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let k = key(KEY);
    let listed = [
        ListedPart {
            part_number: 1,
            etag: E1,
            checksum_alg: 0,
            checksum: &[],
        },
        ListedPart {
            part_number: 2,
            etag: E2,
            checksum_alg: 0,
            checksum: &[],
        },
    ];
    let before = rows(&md);
    let commits = md.0.lock().unwrap().commits;
    let cand = block_on(complete_candidate(
        &md,
        &gated_req(&ctx, &k, &listed, 0xC5, None, None),
    ))
    .unwrap();
    assert_eq!(
        (cand.len, cand.etag.as_slice()),
        (MIN_PART_SIZE + 7, ETAG_E1_E2)
    );
    // WP-D2-03 task 3 (b): the parts digest is set, and a second read of the same assembly gives the same one
    assert_ne!(cand.parts_digest, [0u8; 32]);
    let again = block_on(complete_candidate(
        &md,
        &gated_req(&ctx, &k, &listed, 0xC5, None, None),
    ))
    .unwrap();
    assert_eq!(again, cand);
    assert_eq!(rows(&md), before, "the candidate pass writes nothing");
    assert_eq!(md.0.lock().unwrap().commits, commits);
    assert_eq!(state(&md, &ctx), UploadState::Initiated);

    let mut other_parts = cand.parts_digest;
    other_parts[0] ^= 0xFF;
    for other in [
        CompleteCandidate {
            len: cand.len + 1,
            ..cand.clone()
        },
        CompleteCandidate {
            etag: b"0123456789abcdef0123456789abcdef-2".to_vec(),
            ..cand.clone()
        },
        // DENY (task 3 (b)): the same length and ETag over other parts is another candidate
        CompleteCandidate {
            parts_digest: other_parts,
            ..cand.clone()
        },
    ] {
        let e = block_on(complete_upload(
            &md,
            &gated_req(&ctx, &k, &listed, 0xC6, None, Some(&other)),
        ))
        .unwrap_err();
        assert_eq!(e.code(), io::IO_PUBLISH_CONFLICT, "{other:?}");
        assert_eq!(rows(&md), before, "nothing committed");
        assert_eq!(state(&md, &ctx), UploadState::Initiated);
    }

    let meta = PutMetadata {
        content_type: b"text/csv".to_vec(),
        user_metadata: vec![(b"x-nvstx-plugin-dev-checked".to_vec(), b"yes".to_vec())],
        tags: Vec::new(),
    };
    let out = block_on(complete_upload(
        &md,
        &gated_req(&ctx, &k, &listed, 0xC5, Some(&meta), Some(&cand)),
    ))
    .unwrap();
    assert_eq!(
        (out.logical_length, out.etag.clone()),
        (cand.len, cand.etag)
    );
    let v = read::<ObjectVersion>(
        &md,
        &ctx,
        &ObjectVersionKey {
            bucket: bucket_ctx().bucket,
            key: key(KEY),
            generation: complete_gen(),
        },
    )
    .unwrap()
    .record;
    assert_eq!(v.content_type, b"text/csv");
    let stored: Vec<(Vec<u8>, Vec<u8>)> = v
        .user_metadata
        .iter()
        .map(|e| (e.name.clone(), e.value.clone()))
        .collect();
    assert_eq!(stored, meta.user_metadata);
    assert_eq!(state(&md, &ctx), UploadState::Completed);
}

/// WP-D2-02: `complete_upload_gated`, the orchestration storage runs with a bound pre-publish gate. The gate is shown
/// the assembled candidate once. DENY: its refusal comes back with its code, nothing committed and the upload still
/// `Initiated`. ALLOW: the published version carries exactly the gate's metadata.
#[test]
fn a_gate_denies_or_annotates_a_complete_with_nothing_published_on_a_deny() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let k = key(KEY);
    let listed = [
        ListedPart {
            part_number: 1,
            etag: E1,
            checksum_alg: 0,
            checksum: &[],
        },
        ListedPart {
            part_number: 2,
            etag: E2,
            checksum_alg: 0,
            checksum: &[],
        },
    ];
    let req = gated_req(&ctx, &k, &listed, 0xC5, None, None);
    let before = rows(&md);
    let commits = md.0.lock().unwrap().commits;
    let mut shown = Vec::new();
    let e = block_on(complete_upload_gated(&md, &req, |c| {
        shown.push(c.clone());
        Err(NvStxError::builder(nv_stx_errors::ext::EXT_HOOK_DENIED).build())
    }))
    .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::ext::EXT_HOOK_DENIED);
    assert_eq!(shown.len(), 1);
    assert_eq!(
        (shown[0].len, shown[0].etag.as_slice()),
        (MIN_PART_SIZE + 7, ETAG_E1_E2)
    );
    assert_eq!(rows(&md), before, "a denied Complete publishes nothing");
    assert_eq!(md.0.lock().unwrap().commits, commits);
    assert_eq!(state(&md, &ctx), UploadState::Initiated);

    let meta = PutMetadata {
        content_type: Vec::new(),
        user_metadata: vec![(b"x-nvstx-plugin-dev-schema-version".to_vec(), b"3".to_vec())],
        tags: Vec::new(),
    };
    let out = block_on(complete_upload_gated(&md, &req, |_| {
        Ok((meta.clone(), None))
    }))
    .unwrap();
    assert_eq!(out.logical_length, MIN_PART_SIZE + 7);
    let v = read::<ObjectVersion>(
        &md,
        &ctx,
        &ObjectVersionKey {
            bucket: bucket_ctx().bucket,
            key: key(KEY),
            generation: complete_gen(),
        },
    )
    .unwrap()
    .record;
    let stored: Vec<(Vec<u8>, Vec<u8>)> = v
        .user_metadata
        .iter()
        .map(|e| (e.name.clone(), e.value.clone()))
        .collect();
    assert_eq!(stored, meta.user_metadata);
    assert_eq!(state(&md, &ctx), UploadState::Completed);
}

// ---------------------------------------------------------- S3.5 (WP-D2-05 slice 1): a Complete's version release row

/// The release row key of the Complete's assembled version.
fn complete_release_key() -> nv_stx_metadata::authority::VersionReleaseRowKey {
    nv_stx_metadata::authority::VersionReleaseRowKey {
        bucket: bucket_ctx().bucket,
        key: key(KEY),
        generation: complete_gen(),
    }
}

/// The stored body bytes of the Complete's release row, exactly as the double holds them.
fn complete_release_bytes(md: &Mem, ctx: &RequestContext) -> Option<Vec<u8>> {
    let kb = complete_release_key().encode(&scope(ctx)).unwrap();
    md.0.lock().unwrap().rows.get(&kb).map(|(b, _)| b.clone())
}

fn clean_ref(receipt: u8) -> nv_stx_types::processing::ReceiptRef {
    nv_stx_types::processing::ReceiptRef {
        receipt: nv_stx_types::id::ReceiptId::from_bytes([receipt; 16]).unwrap(),
        binding: nv_stx_types::id::BindingId::from_bytes([0xB1; 16]).unwrap(),
        hook: 0x0006,
        evidence: nv_stx_types::processing::EvidenceState::Clean,
        expires_at_ms: Some(1_762_000_100_000),
    }
}

fn two_listed() -> [ListedPart<'static>; 2] {
    [
        ListedPart {
            part_number: 1,
            etag: E1,
            checksum_alg: 0,
            checksum: &[],
        },
        ListedPart {
            part_number: 2,
            etag: E2,
            checksum_alg: 0,
            checksum: &[],
        },
    ]
}

/// PRESERVE: an ungated Complete's release row is byte for byte the one main wrote before S3.5: `Released` (field
/// 1 = 1), no `required_receipts`, `binding_set_generation` 0 (both omitted), and `changed_at_ns` the Complete's
/// 1_762_000_000_000_000_001. The golden is laid by the independent reference `tools/fixture-ref/md_bodies.py`
/// (`release({"state": 1, "at": 1_762_000_000_000_000_001})`), not by this crate's writer.
#[test]
fn an_ungated_complete_s_release_row_s_bytes_are_unchanged() {
    const GOLDEN: &str = "0801208180f4f1a1b5f8b918";
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5).unwrap();
    let got: String = complete_release_bytes(&md, &ctx)
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(got, GOLDEN);
}

/// ALLOW: a dev-gated Complete (`complete_upload_gated`, the orchestration storage runs) writes the release decision
/// its gate returned: the state, the refs as v1 `ReceiptRef` bytes sorted ascending by receipt ID whatever order the
/// decision gave, and the binding-set generation; `receipt_refs()` reads them back.
#[test]
fn a_gated_complete_writes_its_refs_sorted_and_its_generation() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let k = key(KEY);
    let listed = two_listed();
    let req = gated_req(&ctx, &k, &listed, 0xC5, None, None);
    let decision = ReleaseRecord {
        state: nv_stx_types::processing::ReleaseState::Released,
        receipts: vec![clean_ref(0x02), clean_ref(0x01)],
        binding_set_generation: nv_stx_types::generation::BindingSetGeneration::new(7).unwrap(),
    };
    block_on(complete_upload_gated(&md, &req, |_| {
        Ok((PutMetadata::default(), Some(decision.clone())))
    }))
    .unwrap();
    assert_eq!(state(&md, &ctx), UploadState::Completed);
    let rel = read::<nv_stx_metadata::records::publication::VersionReleaseRow>(
        &md,
        &ctx,
        &complete_release_key(),
    )
    .unwrap()
    .record;
    assert_eq!(
        rel.release_state,
        nv_stx_metadata::records::publication::ReleaseStateCode::Released as i32
    );
    assert_eq!(rel.binding_set_generation, 7);
    assert_eq!(rel.changed_at_ns, 1_762_000_000_000_000_001);
    // the writer emits sorted bytes
    assert_eq!(
        rel.required_receipts,
        vec![clean_ref(0x01).to_bytes(), clean_ref(0x02).to_bytes()]
    );
    assert_eq!(
        rel.receipt_refs().unwrap(),
        vec![clean_ref(0x01), clean_ref(0x02)]
    );
}

/// DENY: a gated Complete whose decision the release row cannot hold (`Released` over a ref that is not `Clean`) is
/// refused by SEAM-03 R6 in the writer: nothing commits, no release row exists and the upload stays `Initiated`.
#[test]
fn deny_a_gated_complete_s_released_decision_over_a_non_clean_ref_publishes_nothing() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let k = key(KEY);
    let listed = two_listed();
    let req = gated_req(&ctx, &k, &listed, 0xC5, None, None);
    let decision = ReleaseRecord {
        state: nv_stx_types::processing::ReleaseState::Released,
        receipts: vec![nv_stx_types::processing::ReceiptRef {
            evidence: nv_stx_types::processing::EvidenceState::Malicious,
            ..clean_ref(0x01)
        }],
        binding_set_generation: nv_stx_types::generation::BindingSetGeneration::new(7).unwrap(),
    };
    let before = rows(&md);
    let commits = md.0.lock().unwrap().commits;
    assert!(
        block_on(complete_upload_gated(&md, &req, |_| {
            Ok((PutMetadata::default(), Some(decision.clone())))
        }))
        .is_err()
    );
    assert_eq!(rows(&md), before, "nothing committed");
    assert_eq!(md.0.lock().unwrap().commits, commits);
    assert!(complete_release_bytes(&md, &ctx).is_none());
    assert_eq!(state(&md, &ctx), UploadState::Initiated);
}

// =====================================================================================================================
// q87 MP2a: the one-sync Complete's read-only plan, its ordered publication, holds (design v2 H1-H3)
// =====================================================================================================================

pub(crate) const T0: i64 = 1_762_000_000_000_000_000;

pub(crate) fn complete_req<'a>(
    ctx: &'a RequestContext,
    k: &'a ObjectKey,
    listed: &'a [ListedPart<'a>],
    commit: u8,
) -> CompleteRequest<'a> {
    CompleteRequest {
        expected_head: None,
        if_none_match_any: false,
        versioning: None,
        ctx,
        bucket: bucket_ctx().bucket,
        key: k,
        upload_id: upload_id(),
        generation: complete_gen(),
        commit_id: CommitId::from_bytes([commit; 16]).unwrap(),
        manifest_id: ManifestId::from_bytes([COMPLETE_MANIFEST; 16]).unwrap(),
        parts: listed,
        committed_at_ns: T0,
        placement_generation: 7,
        handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x27; 16]).unwrap(),
        committed_event_id: None,
        audit: crate::pipeline::multipart::tests::complete_audit(),
        metadata: None,
        gated: None,
        gate: None,
        release: None,
        retention_time: None,
        metered: false,
        metering_event_id: None,
    }
}

pub(crate) fn listed_of<'a>(parts: &[(u32, &'a [u8])]) -> Vec<ListedPart<'a>> {
    parts
        .iter()
        .map(|(n, e)| ListedPart {
            part_number: *n,
            etag: e,
            checksum_alg: 0,
            checksum: &[],
        })
        .collect()
}

/// The plan of KEY's upload for `parts`.
pub(crate) fn plan(
    md: &Mem,
    ctx: &RequestContext,
    parts: &[(u32, &[u8])],
) -> Result<CompletePlan, NvStxError> {
    plan_as(md, ctx, parts, COMPLETE_MANIFEST)
}

/// [`plan`] under the assembly manifest `[manifest; 16]` (storage mints a fresh one for every Complete).
pub(crate) fn plan_as(
    md: &Mem,
    ctx: &RequestContext,
    parts: &[(u32, &[u8])],
    manifest: u8,
) -> Result<CompletePlan, NvStxError> {
    let k = key(KEY);
    let listed = listed_of(parts);
    let mut req = complete_req(ctx, &k, &listed, 0xC5);
    req.manifest_id = ManifestId::from_bytes([manifest; 16]).unwrap();
    block_on(plan_complete(md, &req))
}

/// The ordered publication of `plan` as commit `commit` (generation `commit ^ 0x0F`, under the manifest its pinned root
/// names) at order `T0 + at`.
pub(crate) fn ordered(
    md: &Mem,
    ctx: &RequestContext,
    plan: &CompletePlan,
    commit: u8,
    at: i64,
) -> Result<(CompleteFate, bool), NvStxError> {
    ordered_metered(md, ctx, plan, commit, at, false, None)
}

/// [`ordered`] with the node's metering switch `metered` and the `metering.evidence` event ID `metering_event_id` the
/// publisher hands it (S4.20 finding 6: `route_put::MdPublisher` sets the switch and draws the ID).
pub(crate) fn ordered_metered(
    md: &Mem,
    ctx: &RequestContext,
    plan: &CompletePlan,
    commit: u8,
    at: i64,
    metered: bool,
    metering_event_id: Option<nv_stx_types::id::OutboxEventId>,
) -> Result<(CompleteFate, bool), NvStxError> {
    let CompletePlan::Assembled {
        root_page,
        logical_length,
        etag,
    } = plan
    else {
        panic!("not assembled: {plan:?}");
    };
    let k = key(KEY);
    block_on(complete_upload_ordered(
        md,
        &OrderedComplete {
            ctx,
            bucket: bucket_ctx().bucket,
            key: &k,
            upload_id: upload_id(),
            generation: InternalGenerationId::from_bytes([commit ^ 0x0F; 16]).unwrap(),
            commit_id: CommitId::from_bytes([commit; 16]).unwrap(),
            manifest_id: ManifestId::from_bytes(
                nv_stx_format::manifest::decode_manifest_page(
                    root_page,
                    nv_stx_format::manifest::AuthTagPolicy::Absent,
                )
                .unwrap()
                .manifest_id,
            )
            .unwrap(),
            order_ns: T0 + at,
            placement_generation: 7,
            root_page,
            logical_length: *logical_length,
            etag,
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([commit ^ 0x30; 16])
                .unwrap(),
            committed_event_id: None,
            audit: crate::pipeline::multipart::tests::complete_audit(),
            metered,
            metering_event_id,
        },
    ))
}

fn upload_row(md: &Mem, ctx: &RequestContext) -> MultipartUpload {
    read::<MultipartUpload>(md, ctx, &upload_key())
        .unwrap()
        .record
}

pub(crate) fn head_current(md: &Mem, ctx: &RequestContext) -> Vec<u8> {
    read::<ObjectHead>(
        md,
        ctx,
        &ObjectHeadKey {
            bucket: bucket_ctx().bucket,
            key: key(KEY),
        },
    )
    .unwrap()
    .record
    .current
}

/// q87 MP2a ALLOW: the plan pins the root page of the listed parts read-only (nothing written, the upload stays
/// `Initiated`); its ordered publication publishes the version by order, marks the upload `Completed` and records the
/// completion; the plan is then S3's repeated Complete for the same list, NoSuchUpload for another.
#[test]
fn mp2a_a_planned_complete_publishes_by_order_and_records_its_completion() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let before = rows(&md);
    let p = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    assert_eq!(rows(&md), before, "the plan writes nothing");
    assert_eq!(state(&md, &ctx), UploadState::Initiated);
    let CompletePlan::Assembled {
        etag,
        logical_length,
        ..
    } = &p
    else {
        panic!("{p:?}")
    };
    assert_eq!(
        (etag.as_slice(), *logical_length),
        (ETAG_E1_E2, MIN_PART_SIZE + 7)
    );
    assert_eq!(
        ordered(&md, &ctx, &p, 0xD1, 100).unwrap(),
        (CompleteFate::Published, false)
    );
    assert_eq!(state(&md, &ctx), UploadState::Completed);
    assert_eq!(head_current(&md, &ctx), vec![0xD1 ^ 0x0F; 16]);
    let u = upload_row(&md, &ctx);
    assert_eq!(u.completions.len(), 1);
    assert_eq!(u.completions[0].commit_id, vec![0xD1; 16]);
    assert_eq!(u.completions[0].order_ts, (T0 + 100) as u64);
    // review M1: a retried Complete mints its own manifest, so its root bytes differ; the same parts make it a repeat,
    // answered with the generation the first published
    assert_eq!(
        plan_as(&md, &ctx, &[(1, E1), (2, E2)], 0x6B).unwrap(),
        CompletePlan::Repeated {
            etag: ETAG_E1_E2.to_vec(),
            generation: InternalGenerationId::from_bytes([0xD1 ^ 0x0F; 16]).unwrap(),
        }
    );
    assert_eq!(
        plan(&md, &ctx, &[(1, E1)]).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
}

/// q87 MP2a DENY (design v2 H1, same list): two acked Completes of one list publish one version: the second commits
/// its marker only (`Repeated`), writes no version and leaves the head and the completion set as the first left them.
/// Review M1: the two were planned while the upload was `Initiated`, each under its own fresh manifest (as storage
/// mints one per Complete), so their root bytes differ; the same parts make the second a repeat.
#[test]
fn mp2a_h1_a_second_complete_of_the_same_list_commits_its_marker_only() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let p = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    let again = plan_as(&md, &ctx, &[(1, E1), (2, E2)], 0x6A).unwrap();
    assert_ne!(p, again, "another manifest pins other root bytes");
    ordered(&md, &ctx, &p, 0xD1, 100).unwrap();
    let before = rows(&md);
    assert_eq!(
        ordered(&md, &ctx, &again, 0xD2, 200).unwrap(),
        (CompleteFate::Repeated, false)
    );
    assert_eq!(rows(&md), before + 1, "its marker row only");
    assert_eq!(head_current(&md, &ctx), vec![0xD1 ^ 0x0F; 16]);
    assert_eq!(upload_row(&md, &ctx).completions.len(), 1);
    assert!(
        md.0.lock()
            .unwrap()
            .markers
            .iter()
            .any(|m| m.commit_id == vec![0xD2; 16])
    );
}

/// q87 MP2a DENY (design v2 H1, another list): a later-ordered Complete of another list of the same upload publishes
/// over the first and records its completion. The superseded completion is handed off as any overwrite's, but its
/// version carries its upload (ObjectVersion field 23), so retire walks none of the parts the two share (the
/// upload-level gate reclaims them; `reclaim_tests::mp2a_h1_a_put_between_two_completes_never_retires_their_shared_parts`
/// runs the retire). PRESERVE: superseding another write of the key (not a completion) hands it off too, unlinked.
#[test]
fn mp2a_h1_a_later_complete_of_another_list_supersedes_a_linked_sibling() {
    use nv_stx_metadata::records::publication::ObjectVersion;
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let both = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    // the second list (part 2 alone) was planned while the upload was Initiated, as two acked Completes are
    let one = plan_as(&md, &ctx, &[(2, E2)], 0x6C).unwrap();
    ordered(&md, &ctx, &both, 0xD1, 100).unwrap();
    assert_eq!(
        ordered(&md, &ctx, &one, 0xD2, 200).unwrap(),
        (CompleteFate::Published, false)
    );
    assert_eq!(head_current(&md, &ctx), vec![0xD2 ^ 0x0F; 16]);
    assert_eq!(upload_row(&md, &ctx).completions.len(), 2);
    let handed = crate::pipeline::publication::tests::handoffs(&md, &ctx);
    assert_eq!(handed.len(), 1, "the sibling is handed off");
    for g in [0xD1 ^ 0x0F, 0xD2 ^ 0x0F] {
        let v = read::<ObjectVersion>(
            &md,
            &ctx,
            &ObjectVersionKey {
                bucket: bucket_ctx().bucket,
                key: key(KEY),
                generation: InternalGenerationId::from_bytes([g; 16]).unwrap(),
            },
        )
        .unwrap()
        .record;
        assert_eq!(v.upload_link(), Some(*upload_id().as_bytes()), "{g:#x}");
    }
    // PRESERVE: a Complete over the key's current version written by a PUT (not a completion of this upload) still
    // hands that version off
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    // generation 0x43: its records (low nibble 3) are fresh beside the parts' (1 and 2)
    let case = Case::new(0x43, 0x53, &[5]);
    block_on(crate::pipeline::publication::publish(&md, &case.req(&ctx))).unwrap();
    create(&md, &ctx, KEY).unwrap();
    part_with(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1).unwrap();
    part_with(&md, &ctx, 2, (0x22, 0x32), 7, E2).unwrap();
    let p = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    ordered(&md, &ctx, &p, 0xD1, 100).unwrap();
    assert_eq!(
        crate::pipeline::publication::tests::handoffs(&md, &ctx).len(),
        1,
        "the PUT's version is handed off"
    );
}

/// q87 MP2b DENY (review M2): an ordered Complete whose pinned page is not its own root (another manifest's page, or the
/// right page with another assembled length) is an integrity failure that writes nothing. ALLOW: its own page publishes.
#[test]
fn mp2b_an_ordered_complete_refuses_a_pinned_page_that_is_not_its_own_root() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let p = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    let CompletePlan::Assembled {
        root_page,
        logical_length,
        etag,
    } = &p
    else {
        panic!("{p:?}")
    };
    let k = key(KEY);
    let run = |manifest: u8, len: u64| {
        block_on(complete_upload_ordered(
            &md,
            &OrderedComplete {
                ctx: &ctx,
                bucket: bucket_ctx().bucket,
                key: &k,
                upload_id: upload_id(),
                generation: InternalGenerationId::from_bytes([0xDE; 16]).unwrap(),
                commit_id: CommitId::from_bytes([0xD1; 16]).unwrap(),
                manifest_id: ManifestId::from_bytes([manifest; 16]).unwrap(),
                order_ns: T0 + 100,
                placement_generation: 7,
                root_page,
                logical_length: len,
                etag,
                handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
                committed_event_id: None,
                audit: crate::pipeline::multipart::tests::complete_audit(),
                metered: false,
                metering_event_id: None,
            },
        ))
    };
    let before = rows(&md);
    for (manifest, len) in [
        (0x6E, *logical_length),
        (COMPLETE_MANIFEST, logical_length + 1),
    ] {
        assert_eq!(
            run(manifest, len).unwrap_err().code(),
            io::IO_INTEGRITY_FAILURE
        );
        assert_eq!(rows(&md), before, "nothing written");
    }
    assert_eq!(state(&md, &ctx), UploadState::Initiated);
    assert_eq!(
        run(COMPLETE_MANIFEST, *logical_length).unwrap(),
        (CompleteFate::Published, false)
    );
}

/// q87 MP2a DENY: an acked Complete whose order is older than the key's current head never replaces it
/// (`Superseded`, no version); its upload still completes. ALLOW: the later one stays current.
#[test]
fn mp2a_an_older_ordered_complete_never_replaces_a_later_head() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let both = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    let one = plan_as(&md, &ctx, &[(2, E2)], 0x6C).unwrap();
    ordered(&md, &ctx, &both, 0xD1, 200).unwrap();
    assert_eq!(
        ordered(&md, &ctx, &one, 0xD2, 100).unwrap(),
        (CompleteFate::Superseded, false)
    );
    assert_eq!(head_current(&md, &ctx), vec![0xD1 ^ 0x0F; 16]);
    // nv-stx8's MP2c MED: the superseded Complete is recorded too (its version never written, so the gate finds it dead)
    let u = upload_row(&md, &ctx);
    assert_eq!(u.completions.len(), 2);
    assert_eq!(u.completions[1].commit_id, vec![0xD2; 16]);
}

/// q87 MP2b DENY (nv-stx8's MP2c review MED): an acked Complete superseded by a later PUT of its key (the upload's only
/// Complete) never leaves the upload `Completed` with an empty completion set, which the upload-level gate would keep
/// whole as a pre-MP2 upload (its parts leaked for good): the completion is recorded, and its version is never written.
#[test]
fn mp2b_a_complete_superseded_by_a_later_put_still_records_its_completion() {
    use nv_stx_metadata::records::publication::ObjectVersion;
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let p = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    // the PUT, ordered after the Complete's T_c (T0 + 100), published first
    let case = Case::new(0x43, 0x83, &[5]);
    let mut put = case.req(&ctx);
    put.committed_at_ns = T0 + 150;
    put.tso_ordered = true;
    block_on(crate::pipeline::publication::publish(&md, &put)).unwrap();
    assert_eq!(
        ordered(&md, &ctx, &p, 0xD1, 100).unwrap(),
        (CompleteFate::Superseded, false)
    );
    let u = upload_row(&md, &ctx);
    assert_eq!(state(&md, &ctx), UploadState::Completed);
    assert_eq!(u.completions.len(), 1, "never Completed with an empty set");
    assert_eq!(u.completions[0].generation, vec![0xD1 ^ 0x0F; 16]);
    assert!(
        read::<ObjectVersion>(
            &md,
            &ctx,
            &ObjectVersionKey {
                bucket: bucket_ctx().bucket,
                key: key(KEY),
                generation: InternalGenerationId::from_bytes([0xD1 ^ 0x0F; 16]).unwrap(),
            },
        )
        .is_none(),
        "the superseded Complete's version is never written"
    );
}

/// q87 MP2a ALLOW (the override, design v2 §3.4 step 2): an Abort answered within an acked Complete's lag is
/// overridden: the Complete publishes, the upload ends `Completed`, and the override is reported and counted.
#[test]
fn mp2a_an_acked_complete_overrides_an_abort_in_its_lag() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let p = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    assert_eq!(state(&md, &ctx), UploadState::Aborted);
    let before = ORDERED_COMPLETE_OVERRIDES.load(core::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        ordered(&md, &ctx, &p, 0xD1, 100).unwrap(),
        (CompleteFate::Published, true)
    );
    assert_eq!(state(&md, &ctx), UploadState::Completed);
    assert_eq!(head_current(&md, &ctx), vec![0xD1 ^ 0x0F; 16]);
    assert!(ORDERED_COMPLETE_OVERRIDES.load(core::sync::atomic::Ordering::Relaxed) > before);
}

/// q87 MP2a DENY (design v2 H3): an upload held for a given-up acked Complete is never aborted: the Abort answers the
/// concealed NoSuchUpload and the upload stays `Initiated`, so CP-017 reclaims none of its parts. Holding is
/// idempotent. ALLOW: an unheld upload aborts as before.
#[test]
fn mp2a_h3_an_abort_of_a_held_upload_is_no_such_upload() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let k = key(KEY);
    let hold = |m: u8| {
        block_on(hold_upload(
            &md,
            &ctx,
            bucket_ctx().bucket,
            &k,
            upload_id(),
            CommitId::from_bytes([0xD7; 16]).unwrap(),
            T0 + 100,
            (
                CommitId::from_bytes([m; 16]).unwrap(),
                InternalGenerationId::from_bytes([0xE8; 16]).unwrap(),
            ),
        ))
    };
    hold(0xE7).unwrap();
    // each hold commits its own marker; the second finds the commit held and adds nothing
    hold(0xE9).unwrap();
    assert_eq!(upload_row(&md, &ctx).holds.len(), 1, "held once");
    assert_eq!(
        abort(&md, &ctx, KEY, 0xA1).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(state(&md, &ctx), UploadState::Initiated);
    // ALLOW: an unheld upload
    let md = Mem::default();
    two_parts(&md, &ctx);
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    assert_eq!(state(&md, &ctx), UploadState::Aborted);
}

/// q87 MP2a (design v2 H2, the data half): the two-sync Complete records its completion too, so the upload-level gate
/// knows every Complete of an upload whichever path published it.
#[test]
fn mp2a_h2_the_two_sync_complete_records_its_completion() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5).unwrap();
    let u = upload_row(&md, &ctx);
    assert_eq!(u.completions.len(), 1);
    assert_eq!(u.completions[0].commit_id, vec![0xC5; 16]);
    assert_eq!(u.completions[0].generation, vec![COMPLETE_GEN; 16]);
}

/// q87 MP1: an order-ruled ([`commit_part_ordered`]) part of number `n` from candidate `(g, c)` stamped `t`.
pub(crate) fn part_at(
    md: &Mem,
    ctx: &RequestContext,
    n: u16,
    g: u8,
    c: u8,
    t: i64,
) -> (PartOutcome, PartFate) {
    part_at_as(md, ctx, n, (g, c), t, None)
}

/// [`part_at`] with the part's `staged.writer` as given (S5.12 step 2b: the lock holder's answered part).
pub(crate) fn part_at_as(
    md: &Mem,
    ctx: &RequestContext,
    n: u16,
    (g, c): (u8, u8),
    t: i64,
    writer: Option<crate::pipeline::publication::HeldWriter>,
) -> (PartOutcome, PartFate) {
    let case = Case::new(g, c, &[5]);
    let mut staged = case.req(ctx);
    staged.committed_at_ns = t;
    staged.writer = writer;
    block_on(commit_part_ordered(
        md,
        &PartCommitRequest {
            leaves: &[],
            staged: &staged,
            upload_id: upload_id(),
            part_number: n,
            checksum_alg: 0,
            checksum: None,
        },
    ))
    .unwrap()
}

/// q87 MP1 ALLOW + DENY: a re-uploaded part wins by its order stamp, not by which publication lands first. The later
/// stamp published first stays; the earlier one landing after it commits its marker only (`Superseded`, the row
/// unchanged); a still later one replaces it. The part generation is the stamp.
#[test]
fn mp1_a_reuploaded_part_wins_by_its_order_stamp_whichever_lands_first() {
    const T: i64 = 1_762_000_000_000_000_000;
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let (o, f) = part_at(&md, &ctx, 1, 0x21, 0x31, T + 200);
    assert_eq!((o.part_generation, f), (T as u64 + 200, PartFate::Stored));
    // DENY: the earlier answer lands later; it never replaces the later part
    let rows_before = rows(&md);
    let (_, f) = part_at(&md, &ctx, 1, 0x22, 0x32, T + 100);
    assert_eq!(f, PartFate::Superseded);
    let p = read::<MultipartPart>(&md, &ctx, &part_key(1))
        .unwrap()
        .record;
    assert_eq!(p.part_generation, T as u64 + 200);
    assert_eq!(
        p.staged_manifest_id,
        Case::new(0x21, 0x31, &[5]).manifest.as_bytes().to_vec()
    );
    assert_eq!(
        rows(&md),
        rows_before + 1,
        "a superseded part writes its marker row only"
    );
    assert!(
        md.0.lock()
            .unwrap()
            .markers
            .iter()
            .any(|m| m.commit_id == vec![0x32; 16]),
        "its marker committed: the publication settles"
    );
    // ALLOW: a later stamp replaces it
    let (_, f) = part_at(&md, &ctx, 1, 0x23, 0x33, T + 300);
    assert_eq!(f, PartFate::Stored);
    let p = read::<MultipartPart>(&md, &ctx, &part_key(1))
        .unwrap()
        .record;
    assert_eq!(p.part_generation, T as u64 + 300);
    assert_eq!(
        p.staged_manifest_id,
        Case::new(0x23, 0x33, &[5]).manifest.as_bytes().to_vec()
    );
}

/// S6.21 gap 3d' DENY (SEAM-05 owner ruling (b)): an ordered part is compared with a part stored two-sync by that
/// row's commit time (`uploaded_ns`), never by its arrival generation (1 here). An answered part stamped before the
/// two-sync commit (a given-up copy replayed at a later start) lands `Superseded`, the row unchanged. ALLOW: one stamped
/// after it replaces it.
#[test]
fn s621_3d_an_ordered_part_is_ruled_by_a_two_sync_rows_commit_time_not_its_generation() {
    const T: i64 = 1_762_000_000_000_000_000;
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let o = part(&md, &ctx, 1, 0x21, 0x31).unwrap();
    let stored = read::<MultipartPart>(&md, &ctx, &part_key(1))
        .unwrap()
        .record;
    assert_eq!(
        (o.part_generation, stored.uploaded_ns),
        (1, T as u64),
        "harness: a two-sync part, its arrival generation and its commit time"
    );
    let (_, f) = part_at(&md, &ctx, 1, 0x22, 0x32, T - 100);
    assert_eq!(f, PartFate::Superseded);
    let p = read::<MultipartPart>(&md, &ctx, &part_key(1))
        .unwrap()
        .record;
    assert_eq!(
        p.staged_manifest_id,
        Case::new(0x21, 0x31, &[5]).manifest.as_bytes().to_vec(),
        "the two-sync part stays"
    );
    let (o, f) = part_at(&md, &ctx, 1, 0x23, 0x33, T + 100);
    assert_eq!((o.part_generation, f), (T as u64 + 100, PartFate::Stored));
}

/// q87 MP1 DENY: a part answered before an Abort and published after it is an orphan: only its marker commits, no
/// part row, page or directory entry is written, so no reader ever sees it. PRESERVE: the two-sync commit still
/// refuses it with the concealed miss.
#[test]
fn mp1_a_part_published_after_abort_is_an_orphan_never_visible() {
    const T: i64 = 1_762_000_000_000_000_000;
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    let rows_before = rows(&md);
    let (_, f) = part_at(&md, &ctx, 1, 0x21, 0x31, T + 100);
    assert_eq!(f, PartFate::Orphaned);
    assert!(read::<MultipartPart>(&md, &ctx, &part_key(1)).is_none());
    assert_eq!(
        rows(&md),
        rows_before + 1,
        "an orphan writes its marker row only"
    );
    assert!(
        md.0.lock()
            .unwrap()
            .markers
            .iter()
            .any(|m| m.commit_id == vec![0x31; 16]),
        "its marker committed: the publication settles"
    );
    assert_eq!(
        part(&md, &ctx, 1, 0x22, 0x32).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
}

/// q87 MP1 PRESERVE: the two-sync commit is unchanged: a re-upload replaces by arrival (g+1), whatever its stamp.
#[test]
fn mp1_the_two_sync_part_commit_still_replaces_by_arrival() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let case = Case::new(0x21, 0x31, &[5]);
    let mut late = case.req(&ctx);
    late.committed_at_ns = 1_762_000_000_000_000_900;
    let req = |staged| PartCommitRequest {
        leaves: &[],
        staged,
        upload_id: upload_id(),
        part_number: 1,
        checksum_alg: 0,
        checksum: None,
    };
    assert_eq!(
        block_on(commit_part(&md, &req(&late)))
            .unwrap()
            .part_generation,
        1
    );
    let case2 = Case::new(0x22, 0x32, &[5]);
    let mut early = case2.req(&ctx);
    early.committed_at_ns = 1_762_000_000_000_000_100;
    assert_eq!(
        block_on(commit_part(&md, &req(&early)))
            .unwrap()
            .part_generation,
        2
    );
    let p = read::<MultipartPart>(&md, &ctx, &part_key(1))
        .unwrap()
        .record;
    assert_eq!(
        p.staged_manifest_id,
        Case::new(0x22, 0x32, &[5]).manifest.as_bytes().to_vec()
    );
}
/// S6.21 gap 3d': the records of a multi-record UploadPart (three records, 13 bytes), as storage's one-sync part of
/// 2..=16 records stages them.
const S621_LENS: &[u64] = &[5, 5, 3];

/// S6.21 gap 3d': commits part `n` of the [`S621_LENS`] candidate of generation `g`, commit `c`, by order at stamp
/// `t` (the one-sync, answered part's background or replayed commit) or by arrival (`t` = `None`: two-sync).
fn s621_part(
    md: &Mem,
    ctx: &RequestContext,
    n: u16,
    (g, c): (u8, u8),
    t: Option<i64>,
) -> Result<(PartOutcome, Option<PartFate>), NvStxError> {
    let case = Case::new(g, c, S621_LENS);
    let mut staged = case.req(ctx);
    if let Some(t) = t {
        staged.committed_at_ns = t;
    }
    let req = PartCommitRequest {
        leaves: &[],
        staged: &staged,
        upload_id: upload_id(),
        part_number: n,
        checksum_alg: 0,
        checksum: None,
    };
    match t {
        Some(_) => block_on(commit_part_ordered(md, &req)).map(|(o, f)| (o, Some(f))),
        None => block_on(commit_part(md, &req)).map(|o| (o, None)),
    }
}

/// S6.21 gap 3d' ALLOW (SEAM-05 owner condition 6, and 4's metadata half): a one-sync multi-record part committed by
/// order (its background or replayed commit) stages exactly what the two-sync commit of the same candidate stages:
/// the same row count, the same part row but its generation (the order stamp, not 1), the same leaf page (three
/// records, 13 bytes, one page and no leaves, as a two-sync part of 2..=16 records) and a directory entry per record.
/// Condition 4: a Complete before that commit is `S3_PART_INVALID` with nothing written (never completed without the
/// part); after it, the Complete publishes once, with the part's ETag in the multipart ETag (`ETAG_E1`, the Python
/// hashlib oracle) and the part's length, and a second Complete is refused.
#[test]
fn s621_3d_an_ordered_multi_record_part_stages_as_the_two_sync_part_and_completes_once() {
    const T: i64 = 1_762_000_000_000_000_000;
    let ctx = context();
    let two = Mem::default();
    seed_bucket(&two, &ctx, Versioning::Unversioned);
    create(&two, &ctx, KEY).unwrap();
    s621_part(&two, &ctx, 1, (0x21, 0x31), None).unwrap();
    let one = Mem::default();
    seed_bucket(&one, &ctx, Versioning::Unversioned);
    create(&one, &ctx, KEY).unwrap();
    // condition 4: the part is acked but not yet committed; the Complete never completes without it
    let before = rows(&one);
    assert_eq!(
        complete(&one, &ctx, KEY, &[(1, E1)], 0xC5)
            .unwrap_err()
            .code(),
        s3::S3_PART_INVALID
    );
    assert_eq!(rows(&one), before, "the refused Complete wrote nothing");
    assert_eq!(state(&one, &ctx), UploadState::Initiated);
    let (o, fate) = s621_part(&one, &ctx, 1, (0x21, 0x31), Some(T)).unwrap();
    assert_eq!(fate, Some(PartFate::Stored));
    assert_eq!(o.part_generation, T as u64);
    assert_eq!(rows(&one), rows(&two), "the same rows as the two-sync part");
    let mut p1 = read::<MultipartPart>(&one, &ctx, &part_key(1))
        .unwrap()
        .record;
    let p2 = read::<MultipartPart>(&two, &ctx, &part_key(1))
        .unwrap()
        .record;
    assert_eq!(p1.part_generation, T as u64, "the order stamp");
    assert_eq!(p2.part_generation, 1, "by arrival");
    assert_eq!(p1.size, 13);
    p1.part_generation = p2.part_generation;
    assert_eq!(p1, p2, "the same part row but its generation");
    let case = Case::new(0x21, 0x31, S621_LENS);
    let page = page_key_in(KEY, case.manifest, 0);
    let leaf = read::<ManifestPageBody>(&one, &ctx, &page).unwrap().record;
    assert_eq!(
        leaf,
        read::<ManifestPageBody>(&two, &ctx, &page).unwrap().record,
        "the same leaf page"
    );
    let p = decode_manifest_page(leaf.as_bytes(), AuthTagPolicy::Absent).unwrap();
    assert_eq!((p.logical_start, p.logical_end), (0, 13));
    for r in &case.receipts {
        let rec = RecordDirectoryKey {
            bucket: bucket_ctx().bucket,
            key: key(KEY),
            record: r.record_id,
        };
        assert!(read::<RecordDirectoryEntry>(&one, &ctx, &rec).is_some());
    }
    // the Complete over it: published once, the part's ETag and length
    let out = complete(&one, &ctx, KEY, &[(1, E1)], 0xC5).unwrap();
    assert_eq!(out.etag, ETAG_E1.to_vec());
    assert_eq!(out.logical_length, 13);
    let (_, v) = head_and_assembly(&one, &ctx);
    assert_eq!((v.logical_length, v.etag.as_slice()), (13, ETAG_E1));
    let root = page_of(&one, &ctx, COMPLETE_MANIFEST);
    let a = decode_manifest_page(root.as_bytes(), AuthTagPolicy::Absent).unwrap();
    let Entries::Part(entries) = a.entries else {
        panic!("an assembly root holds part entries")
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].part_manifest_id, *case.manifest.as_bytes());
    assert_eq!((entries[0].logical_start, entries[0].logical_end), (0, 13));
    assert!(complete(&one, &ctx, KEY, &[(1, E1)], 0xC6).is_err());
    assert_eq!(state(&one, &ctx), UploadState::Completed);
}

/// S6.21 gap 3d' DENY (SEAM-05 owner condition 3, the upload check): a multi-record part answered one-sync and
/// committed by order (live or by the start's replay) after its upload was aborted, or completed without it, is an
/// orphan: its marker row alone commits; no part row, page or directory entry is staged, and nothing is published.
#[test]
fn s621_3d_a_multi_record_part_over_an_aborted_or_completed_upload_is_never_staged() {
    const T: i64 = 1_762_000_000_000_000_000;
    let ctx = context();
    for closed in ["aborted", "completed"] {
        let md = Mem::default();
        seed_bucket(&md, &ctx, Versioning::Unversioned);
        create(&md, &ctx, KEY).unwrap();
        let n = if closed == "aborted" {
            abort(&md, &ctx, KEY, 0xA1).unwrap();
            1
        } else {
            part_with(&md, &ctx, 1, (0x22, 0x32), 7, E1).unwrap();
            complete(&md, &ctx, KEY, &[(1, E1)], 0xC5).unwrap();
            2
        };
        let before = rows(&md);
        let (_, fate) = s621_part(&md, &ctx, n, (0x21, 0x31), Some(T)).unwrap();
        assert_eq!(fate, Some(PartFate::Orphaned), "{closed}");
        assert!(
            read::<MultipartPart>(&md, &ctx, &part_key(n)).is_none(),
            "{closed}"
        );
        assert_eq!(rows(&md), before + 1, "{closed}: its marker row only");
        let case = Case::new(0x21, 0x31, S621_LENS);
        assert!(read::<ManifestPageBody>(&md, &ctx, &page_key_in(KEY, case.manifest, 0)).is_none());
        for r in &case.receipts {
            let rec = RecordDirectoryKey {
                bucket: bucket_ctx().bucket,
                key: key(KEY),
                record: r.record_id,
            };
            assert!(
                read::<RecordDirectoryEntry>(&md, &ctx, &rec).is_none(),
                "{closed}"
            );
        }
    }
}

/// S6.21 gap 3d' DENY (SEAM-05 owner condition 3, a newer upload of the number): part 1 is uploaded twice, both
/// one-sync multi-record parts; the second (the later order stamp) publishes first, then the first, given up at a
/// crash, is replayed. The replay commits its marker alone (`Superseded`): the second stays, its row unchanged.
/// PRESERVE: a still later copy replaces it.
#[test]
fn s621_3d_a_replayed_multi_record_part_never_overwrites_a_newer_copy_of_its_number() {
    const T: i64 = 1_762_000_000_000_000_000;
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let (_, f) = s621_part(&md, &ctx, 1, (0x22, 0x32), Some(T + 200)).unwrap();
    assert_eq!(f, Some(PartFate::Stored));
    let second = read::<MultipartPart>(&md, &ctx, &part_key(1))
        .unwrap()
        .record;
    let before = rows(&md);
    let (_, f) = s621_part(&md, &ctx, 1, (0x21, 0x31), Some(T + 100)).unwrap();
    assert_eq!(f, Some(PartFate::Superseded), "the replayed first copy");
    assert_eq!(
        read::<MultipartPart>(&md, &ctx, &part_key(1))
            .unwrap()
            .record,
        second,
        "the second copy stays"
    );
    assert_eq!(
        second.staged_manifest_id,
        Case::new(0x22, 0x32, S621_LENS)
            .manifest
            .as_bytes()
            .to_vec()
    );
    assert_eq!(rows(&md), before + 1, "the replayed copy's marker row only");
    let (_, f) = s621_part(&md, &ctx, 1, (0x23, 0x33), Some(T + 300)).unwrap();
    assert_eq!(f, Some(PartFate::Stored));
    assert_eq!(
        read::<MultipartPart>(&md, &ctx, &part_key(1))
            .unwrap()
            .record
            .part_generation,
        T as u64 + 300
    );
}

// q87 MP2c (lane nv-stx8): CP-017's upload-level reclaim gate over these helpers
#[path = "multipart_mp2c_tests.rs"]
mod mp2c;

/// S6.25: a stored outbox event as (partition, commit order, type, outbox event ID, payload).
type StoredEvent = (u16, u64, String, Vec<u8>, Vec<u8>);

/// S6.25: every outbox event in the store as (partition, commit order, type, outbox event ID, payload), in key order,
/// read back through SEAM-03's outbox codec.
fn outbox_events(md: &Mem, ctx: &RequestContext) -> Vec<StoredEvent> {
    use nv_stx_metadata::records::outbox::OutboxEvent;
    let s = md.0.lock().unwrap();
    let mut out = Vec::new();
    for p in 0..nv_stx_metadata::authority::OUTBOX_PARTITIONS {
        let r = nv_stx_metadata::authority::outbox_after_range(&scope(ctx), p, 0).unwrap();
        for (k, (b, _)) in s.rows.range(r.start..r.end) {
            let ev = OutboxEvent::decode_body(b, OutboxEvent::SCHEMA_VERSION).unwrap();
            let order = u64::from_be_bytes(k[k.len() - 24..k.len() - 16].try_into().unwrap());
            out.push((p, order, ev.r#type, ev.id, ev.data));
        }
    }
    out
}

/// S6.25: the T1 records the test Complete's IDs name (`complete_audit`), each decoded through SEAM-18's audit codec
/// (independent of the producer's builder): (partition, order, the decoded event).
fn complete_records(
    md: &Mem,
    ctx: &RequestContext,
) -> Vec<(u16, u64, nv_stx_telemetry::audit::proto::AuditEvent)> {
    outbox_events(md, ctx)
        .into_iter()
        .filter(|(_, _, t, id, _)| t == "nvstx.audit.required.v1" && id == &vec![0xE8; 16])
        .map(|(p, o, _, _, data)| {
            (
                p,
                o,
                nv_stx_telemetry::audit::decode(&data)
                    .unwrap()
                    .event()
                    .clone(),
            )
        })
        .collect()
}

/// S6.25: `e` is the T1 `io.object.published` record of commit `commit`, generation `generation`, at `version_seq`,
/// in stream partition `p`, and is the last event its Complete committed in `p` (the builder's order).
fn assert_complete_record(
    md: &Mem,
    ctx: &RequestContext,
    rec: &(u16, u64, nv_stx_telemetry::audit::proto::AuditEvent),
    commit: [u8; 16],
    generation: [u8; 16],
    version_seq: u64,
) {
    let (p, order, e) = rec;
    assert_eq!(
        *p,
        crate::pipeline::committed_event::partition_of(bucket_ctx().bucket, &key(KEY)),
        "the object's partition"
    );
    assert_eq!(
        e.kind_code,
        nv_stx_telemetry::audit::kinds::IO_OBJECT_PUBLISHED
    );
    assert_eq!(e.event_id, vec![0xE7; 16]);
    let stream = e.stream.as_ref().unwrap();
    assert_eq!(
        stream.stream_kind,
        nv_stx_telemetry::audit::proto::StreamKind::T1 as i32
    );
    assert_eq!(stream.partition, p.to_be_bytes().to_vec());
    match e.details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(nv_stx_telemetry::audit::proto::audit_details::Details::IoObjectPublished(d)) => {
            assert_eq!(d.commit_id, commit.to_vec());
            assert_eq!(d.internal_generation, generation.to_vec());
            assert_eq!(
                (d.public_version_id.as_str(), d.version_seq),
                ("null", version_seq)
            );
        }
        other => panic!("not io.object.published details: {other:?}"),
    }
    let last = outbox_events(md, ctx)
        .into_iter()
        .filter(|(q, ..)| q == p)
        .map(|(_, o, ..)| o)
        .max();
    assert_eq!(
        last,
        Some(*order),
        "the record is the partition's last event"
    );
}

/// S6.25 (SEAM-05 E11; SEAM-18 owner's ruling of 11 November 2026) ALLOW, two-sync: a published Complete commits
/// exactly one T1 `io.object.published` record of its version, with its `object.committed` and in the same
/// transaction (one commit), LAST in the object's partition. Before S6.25 it committed none (nv-stx2's finding (1) on
/// #1946).
#[test]
fn s625_a_two_sync_complete_commits_one_io_object_published_record_last() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let commits = md.0.lock().unwrap().commits;
    let listed = listed_of(&[(1, E1), (2, E2)]);
    let feed = nv_stx_types::id::OutboxEventId::from_bytes([0x26; 16]).unwrap();
    let out = complete_event(&md, &ctx, KEY, &listed, 0xC5, Some(feed)).unwrap();
    assert_eq!(md.0.lock().unwrap().commits, commits + 1, "one transaction");
    let recs = complete_records(&md, &ctx);
    assert_eq!(recs.len(), 1, "one record per committed version");
    assert_complete_record(
        &md,
        &ctx,
        &recs[0],
        [0xC5; 16],
        *complete_gen().as_bytes(),
        out.version_seq,
    );
    // its object.committed is in the same partition, before the record
    let committed = outbox_events(&md, &ctx)
        .into_iter()
        .find(|(.., t, id, _)| t == "nvstx.object.committed.v1" && id == &vec![0x26; 16])
        .expect("the object.committed event");
    assert_eq!(committed.0, recs[0].0);
    assert!(committed.1 < recs[0].1);
}

/// S6.25 ALLOW and the SEAM-18 owner's conditions 2 and 3, one-sync: the ordered publication of an acked Complete
/// commits exactly one T1 record (last in its partition), under the IDs its carrier named; a re-run of the same
/// Complete (a replay or settle) writes no second record, and nothing refused or aborted is audited.
#[test]
fn s625_an_ordered_complete_commits_one_record_and_a_rerun_writes_no_second() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let p = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    assert_eq!(
        ordered(&md, &ctx, &p, 0xD1, 100).unwrap(),
        (CompleteFate::Published, false)
    );
    let recs = complete_records(&md, &ctx);
    assert_eq!(recs.len(), 1);
    assert_complete_record(&md, &ctx, &recs[0], [0xD1; 16], [0xD1 ^ 0x0F; 16], 1);
    // condition 2: the same Complete again (its marker settles it) writes no second record
    let _ = ordered(&md, &ctx, &p, 0xD1, 100);
    assert_eq!(
        complete_records(&md, &ctx).len(),
        1,
        "a re-run wrote a second record"
    );
    // condition 3: a refused Complete (its upload is now Completed by another list) audits nothing
    assert!(complete(&md, &ctx, KEY, &[(1, E1)], 0xC9).is_err());
    assert_eq!(complete_records(&md, &ctx).len(), 1);
}

/// S6.25 PRESERVE: an acked Complete superseded by a later PUT of its key publishes no version, so it writes no record
/// (the PUT has its own).
#[test]
fn s625_a_superseded_ordered_complete_writes_no_record() {
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let p = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    let case = Case::new(0x43, 0x83, &[5]);
    let mut put = case.req(&ctx);
    put.committed_at_ns = T0 + 150;
    put.tso_ordered = true;
    block_on(crate::pipeline::publication::publish(&md, &put)).unwrap();
    assert_eq!(
        ordered(&md, &ctx, &p, 0xD1, 100).unwrap(),
        (CompleteFate::Superseded, false)
    );
    assert!(complete_records(&md, &ctx).is_empty());
}

// q79 C7: parts over 16 records (leaf pages under an Interior root)
#[path = "multipart_c7_tests.rs"]
pub(crate) mod c7;

/// q79 C8c (review MED: a restart's replay re-quarantines a given-up Complete and holds its upload again): a commit
/// whose marker is already `Abandoned` (the S6.23 DELETE withdrew it, and the gate dropped its hold) is never held
/// again, so the dropped hold stays dropped across restarts. ALLOW: a commit with no marker is held as before.
#[test]
fn c8c_a_withdrawn_given_up_complete_is_never_held_again() {
    use nv_stx_metadata::authority::{PublicationMarkerKey, Record, ScopePurpose};
    use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let k = key(KEY);
    let given_up = CommitId::from_bytes([0xD7; 16]).unwrap();
    let hold = |m: u8| {
        block_on(hold_upload(
            &md,
            &ctx,
            bucket_ctx().bucket,
            &k,
            upload_id(),
            given_up,
            T0 + 100,
            (
                CommitId::from_bytes([m; 16]).unwrap(),
                InternalGenerationId::from_bytes([0xE8; 16]).unwrap(),
            ),
        ))
    };
    // the DELETE's withdrawal: the given-up Complete's marker reads Abandoned
    let marker = PublicationMarker {
        commit_id: given_up.as_bytes().to_vec(),
        outcome: MarkerOutcome::Abandoned as i32,
        bucket_id: bucket_ctx().bucket.as_bytes().to_vec(),
        key: KEY.to_vec(),
        generation: vec![0x6A; 16],
        expires_after_ns: 0,
    };
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    let mk = PublicationMarkerKey::Object {
        bucket: bucket_ctx().bucket,
        key: k.clone(),
        commit: given_up,
    }
    .encode(&scope)
    .unwrap();
    let mut body = Vec::new();
    marker.encode_body(&mut body).unwrap();
    md.0.lock().unwrap().rows.insert(mk, (body, 1));
    hold(0xE7).unwrap();
    assert!(
        upload_row(&md, &ctx).holds.is_empty(),
        "a withdrawn commit is not held again"
    );
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    assert_eq!(state(&md, &ctx), UploadState::Aborted);
    // ALLOW: no marker, held
    let md2 = Mem::default();
    two_parts(&md2, &ctx);
    block_on(hold_upload(
        &md2,
        &ctx,
        bucket_ctx().bucket,
        &k,
        upload_id(),
        given_up,
        T0 + 100,
        (
            CommitId::from_bytes([0xE7; 16]).unwrap(),
            InternalGenerationId::from_bytes([0xE8; 16]).unwrap(),
        ),
    ))
    .unwrap();
    assert_eq!(upload_row(&md2, &ctx).holds.len(), 1);
}

// ---------------------------------------------------------------- S4.3 C2: the publication guard (R-S43C1-c)

/// [`part_with`] under a lease guard on `clock` (oldest deadline `DEADLINE`), answered or not.
fn part_guarded(
    md: &Mem,
    ctx: &RequestContext,
    n: u16,
    (g, c): (u8, u8),
    len: u64,
    etag: &[u8],
    clock: &crate::pipeline::publication::tests::lease_guard_tests::StepClock,
) -> Result<PartOutcome, NvStxError> {
    use crate::pipeline::lease_guard::LeaseGuard;
    use crate::pipeline::publication::tests::lease_guard_tests::{DEADLINE, TIMING};
    let case = Case::new(g, c, &[len]);
    let mut staged = case.req(ctx);
    staged.etag = etag.to_vec();
    staged.lease_guard = Some(LeaseGuard::new(DEADLINE, TIMING, clock));
    block_on(commit_part(
        md,
        &PartCommitRequest {
            leaves: &[],
            staged: &staged,
            upload_id: upload_id(),
            part_number: n,
            checksum_alg: 0,
            checksum: None,
        },
    ))
}

/// DENY (R-S43C1-c): an UploadPart's staging commit (UploadPartCopy commits through it) whose record's lease deadline
/// + G has passed is refused `IO_ADMISSION_REJECTED` with no part row and no commit; ALLOW: inside G it commits.
#[test]
fn s43c2_deny_a_guarded_part_past_its_lease_deadline_plus_g_commits_nothing() {
    use crate::pipeline::publication::tests::lease_guard_tests::{DEADLINE, G_NS, StepClock};
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let before = (rows(&md), md.0.lock().unwrap().commits);
    let late = StepClock::at(DEADLINE + G_NS + 1);
    let e = part_guarded(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1, &late).unwrap_err();
    assert_eq!(e.code(), io::IO_ADMISSION_REJECTED);
    assert_eq!((rows(&md), md.0.lock().unwrap().commits), before);
    assert!(read::<MultipartPart>(&md, &ctx, &part_key(1)).is_none());
    let inside = StepClock::at(DEADLINE + G_NS);
    part_guarded(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1, &inside).unwrap();
    assert!(read::<MultipartPart>(&md, &ctx, &part_key(1)).is_some());
}

/// CompleteMultipartUpload is not guarded (R-S43C1-c): a part committed inside G whose lease deadline + G has since
/// passed (a part under the same guard would now be refused) still completes.
#[test]
fn s43c2_complete_is_not_guarded_an_old_lease_part_completes() {
    use crate::pipeline::publication::tests::lease_guard_tests::{DEADLINE, G_NS, StepClock};
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let clock = StepClock::at(DEADLINE);
    part_guarded(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1, &clock).unwrap();
    part_with(&md, &ctx, 2, (0x22, 0x32), 7, E2).unwrap();
    clock.set(DEADLINE + 2 * G_NS);
    let e = part_guarded(&md, &ctx, 3, (0x23, 0x33), 7, E2, &clock).unwrap_err();
    assert_eq!(
        e.code(),
        io::IO_ADMISSION_REJECTED,
        "the clock is past the part's deadline + G"
    );
    let out = complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5).unwrap();
    assert_eq!(out.logical_length, MIN_PART_SIZE + 7);
    assert_eq!(state(&md, &ctx), UploadState::Completed);
}

/// S4.7 folder ACL slice B (pilot review H1): `complete_upload_gated`, the orchestration storage runs with a bound
/// object.pre-publish gate, keeps the request's pin. DENY: a gated Complete pinned to a version the head does not select
/// is `IO_SELECTION_MOVED`, nothing committed, the upload still `Initiated`. ALLOW: a gated Complete pinned to "no
/// version" with still no head publishes in one commit.
#[test]
fn s47_folder_put_a_gated_complete_keeps_its_pin() {
    use crate::pipeline::engine::ExpectedHead;
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let k = key(KEY);
    let listed = [
        ListedPart {
            part_number: 1,
            etag: E1,
            checksum_alg: 0,
            checksum: &[],
        },
        ListedPart {
            part_number: 2,
            etag: E2,
            checksum_alg: 0,
            checksum: &[],
        },
    ];
    let before = rows(&md);
    let commits = md.0.lock().unwrap().commits;
    let mut req = gated_req(&ctx, &k, &listed, 0xC5, None, None);
    req.expected_head = Some(ExpectedHead::Version(
        InternalGenerationId::from_bytes([0x77; 16]).unwrap(),
    ));
    let e = block_on(complete_upload_gated(&md, &req, |_| {
        Ok((PutMetadata::default(), None))
    }))
    .unwrap_err();
    assert_eq!(e.code(), io::IO_SELECTION_MOVED);
    assert_eq!(rows(&md), before, "nothing committed");
    assert_eq!(md.0.lock().unwrap().commits, commits, "no commit tried");
    assert_eq!(state(&md, &ctx), UploadState::Initiated);
    // ALLOW
    req.expected_head = Some(ExpectedHead::NoVersion);
    let out = block_on(complete_upload_gated(&md, &req, |_| {
        Ok((PutMetadata::default(), None))
    }))
    .unwrap();
    assert_eq!(out.generation, complete_gen());
    assert_eq!(md.0.lock().unwrap().commits, commits + 1, "one commit");
    assert_eq!(state(&md, &ctx), UploadState::Completed);
}

/// S4.7 folder ACL slice B (SEAM-08 `CompleteTarget.expected_head`; SEAM-05 G3 `HeadIs` in Complete's C7, on the head
/// read for update):
/// - DENY: a Complete pinned to a version the head does not select (there is no head) is `IO_SELECTION_MOVED` in the
///   transaction: nothing is committed and the upload stays `Initiated` (open for the client's retried Complete);
/// - DENY: a Complete pinned to "no version" while a head now exists (another writer created the key) is refused the
///   same way;
/// - ALLOW: a Complete pinned to "no version" with still no head publishes in one commit and completes the upload;
/// - never 412, and not a conflict retried by the loop (one attempt: no commit was tried).
#[test]
fn s47_folder_put_complete_is_held_to_its_pin() {
    use crate::pipeline::engine::ExpectedHead;
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let k = key(KEY);
    let listed = [
        ListedPart {
            part_number: 1,
            etag: E1,
            checksum_alg: 0,
            checksum: &[],
        },
        ListedPart {
            part_number: 2,
            etag: E2,
            checksum_alg: 0,
            checksum: &[],
        },
    ];
    let before = rows(&md);
    let commits = md.0.lock().unwrap().commits;
    let mut req = gated_req(&ctx, &k, &listed, 0xC5, None, None);
    req.expected_head = Some(ExpectedHead::Version(
        InternalGenerationId::from_bytes([0x77; 16]).unwrap(),
    ));
    let e = block_on(complete_upload(&md, &req)).unwrap_err();
    assert_eq!(e.code(), io::IO_SELECTION_MOVED);
    assert_ne!(e.code(), io::IO_PRECONDITION_FAILED, "never 412");
    assert_eq!(rows(&md), before, "nothing committed");
    assert_eq!(md.0.lock().unwrap().commits, commits, "no commit tried");
    assert_eq!(
        state(&md, &ctx),
        UploadState::Initiated,
        "the upload stays open"
    );
    // another writer's PUT created the key: a "no version" pin no longer holds
    block_on(crate::pipeline::publication::publish(
        &md,
        // records of its own (0x4F mod 16), apart from the staged parts' (1 and 2)
        &Case::new(0x4F, 0x5F, &[5]).req(&ctx),
    ))
    .unwrap();
    let before = rows(&md);
    req.expected_head = Some(ExpectedHead::NoVersion);
    let e = block_on(complete_upload(&md, &req)).unwrap_err();
    assert_eq!(e.code(), io::IO_SELECTION_MOVED);
    assert_eq!(rows(&md), before, "nothing committed");
    assert_eq!(state(&md, &ctx), UploadState::Initiated);
    // ALLOW on a store where the key still has no head
    let md = Mem::default();
    two_parts(&md, &ctx);
    let commits = md.0.lock().unwrap().commits;
    let mut req = gated_req(&ctx, &k, &listed, 0xC6, None, None);
    req.expected_head = Some(ExpectedHead::NoVersion);
    let out = block_on(complete_upload(&md, &req)).unwrap();
    assert_eq!(out.generation, complete_gen());
    assert_eq!(md.0.lock().unwrap().commits, commits + 1, "one commit");
    assert_eq!(state(&md, &ctx), UploadState::Completed);
}

/// S1.16 (G4 PR-1): the reconcile of a Complete's `CommitId` with `CommitTarget{bucket, key, generation}`.
fn reconcile_complete(
    md: &Mem,
    ctx: &RequestContext,
    commit: u8,
    generation: InternalGenerationId,
) -> Result<crate::pipeline::reconcile::Resolution, NvStxError> {
    let k = key(KEY);
    block_on(crate::pipeline::reconcile::reconcile_paced(
        md,
        ctx,
        CommitId::from_bytes([commit; 16]).unwrap(),
        &crate::pipeline::reconcile::CommitTarget {
            bucket: bucket_ctx().bucket,
            key: &k,
            generation,
            chunks: None,
        },
        &crate::pipeline::publication::tests::TestPacer::new(),
    ))
}

/// CT-RPC-14 (unit part), S1.16 G4 PR-1, Complete marker site 1 (`complete_upload`): a published Complete reconciles
/// `Committed` with its multipart ETag and version; an unpublished one is fenced (`Abandoned` written) and its later
/// publication of that CommitId fails, publishing nothing.
#[test]
fn ct_rpc_14_complete_upload_reconciles_committed_or_is_fenced() {
    use crate::pipeline::reconcile::Resolution;
    let ctx = context();
    // ALLOW: published, then reconciled
    let md = Mem::default();
    two_parts(&md, &ctx);
    complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC5).unwrap();
    let commits = md.0.lock().unwrap().commits;
    assert_eq!(
        reconcile_complete(&md, &ctx, 0xC5, complete_gen()).unwrap(),
        Resolution::Committed {
            version: Some((CommitId::from_bytes([0xC5; 16]).unwrap(), 1)),
            versioned: false,
            etag: ETAG_E1_E2.to_vec(),
        }
    );
    assert_eq!(
        md.0.lock().unwrap().commits,
        commits,
        "the reconcile wrote nothing"
    );
    // fenced first: the Complete under that CommitId can never publish
    let md = Mem::default();
    two_parts(&md, &ctx);
    assert_eq!(
        reconcile_complete(&md, &ctx, 0xC6, complete_gen()).unwrap(),
        Resolution::Withdrawn
    );
    assert!(complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC6).is_err());
    assert_eq!(
        state(&md, &ctx),
        UploadState::Initiated,
        "nothing published"
    );
    assert_eq!(
        reconcile_complete(&md, &ctx, 0xC6, complete_gen()).unwrap(),
        Resolution::Abandoned,
        "a repeat answers fenced again"
    );
}

/// CT-RPC-14 (unit part), S1.16 G4 PR-1, Complete marker site 2 (`complete_upload_ordered`): as site 1.
#[test]
fn ct_rpc_14_ordered_complete_reconciles_committed_or_is_fenced() {
    use crate::pipeline::reconcile::Resolution;
    let ctx = context();
    let generation = |c: u8| InternalGenerationId::from_bytes([c ^ 0x0F; 16]).unwrap();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let p = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    ordered(&md, &ctx, &p, 0xD1, 100).unwrap();
    assert_eq!(
        reconcile_complete(&md, &ctx, 0xD1, generation(0xD1)).unwrap(),
        Resolution::Committed {
            version: Some((CommitId::from_bytes([0xD1; 16]).unwrap(), 1)),
            versioned: false,
            etag: ETAG_E1_E2.to_vec(),
        }
    );
    let md = Mem::default();
    two_parts(&md, &ctx);
    let p = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    assert_eq!(
        reconcile_complete(&md, &ctx, 0xD2, generation(0xD2)).unwrap(),
        Resolution::Withdrawn
    );
    assert!(ordered(&md, &ctx, &p, 0xD2, 100).is_err());
    assert_eq!(
        state(&md, &ctx),
        UploadState::Initiated,
        "nothing published"
    );
}
