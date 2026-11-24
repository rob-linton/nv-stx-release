//! D9 S1.13: the reconcile of an undetermined commit, over the publication tests' in-memory `MetadataAuthority` double.
//! The store "times out" in two ways: after applying the commit and before the ack (`applied_ambiguous_on`), and
//! before applying anything (`ambiguous_on`). A PUT through the real `publish` and a DELETE through the real
//! `delete_current` are each reconciled, and the stored state must equal the answer.

use super::*;

use nv_stx_errors::{Effect, ReconcileRef};
use nv_stx_metadata::authority::{BucketRecordKey, Record, RecordKey};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};
use nv_stx_metadata::records::publication::ObjectHead;
use nv_stx_types::Cbe;

use crate::pipeline::delete::{DeleteRequest, delete_current};
use crate::pipeline::publication::tests::{
    Case, KEY, Mem, TestPacer, block_on, bucket_ctx, context, head_key, read,
};
use crate::pipeline::publication::{publish, publish_paced};

const GEN: u8 = 0x21;
/// The ETag the publication tests' `Case` publishes.
const ETAG: &[u8] = b"\"0123456789abcdef0123456789abcdef\"";
const PUT_COMMIT: u8 = 0x51;
const DELETE_COMMIT: u8 = 0xD1;

fn generation(g: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([g; 16]).unwrap()
}

fn commit(c: u8) -> CommitId {
    CommitId::from_bytes([c; 16]).unwrap()
}

fn key() -> ObjectKey {
    ObjectKey::from_wire_bytes(KEY).unwrap()
}

fn reconcile(md: &Mem, ctx: &RequestContext, c: u8, g: u8) -> Result<Resolution, NvStxError> {
    let k = key();
    let target = CommitTarget {
        bucket: bucket_ctx().bucket,
        key: &k,
        generation: generation(g),
        chunks: None,
    };
    block_on(reconcile_paced(
        md,
        ctx,
        commit(c),
        &target,
        &TestPacer::new(),
    ))
}

fn marker(md: &Mem, ctx: &RequestContext, c: u8) -> Option<MarkerOutcome> {
    let marker_key = PublicationMarkerKey::Object {
        bucket: bucket_ctx().bucket,
        key: key(),
        commit: commit(c),
    };
    read::<PublicationMarker>(md, ctx, &marker_key)
        .map(|m| MarkerOutcome::try_from(m.record.outcome).unwrap())
}

fn current(md: &Mem, ctx: &RequestContext) -> Vec<u8> {
    read::<ObjectHead>(md, ctx, &head_key()).map_or_else(Vec::new, |h| h.record.current)
}

/// The bucket's record, unversioned, as the bed seeds it (the DELETE refuses any other).
fn seed_bucket(md: &Mem, ctx: &RequestContext) {
    let b = bucket_ctx();
    let rec = BucketRecord {
        bucket_id: b.bucket.as_bytes().to_vec(),
        name: b"photos".to_vec(),
        owner_principal: vec![6; 16],
        created_at_ns: 1,
        versioning: Versioning::Unversioned as i32,
        encryption_profile: b.encryption.id.as_bytes().to_vec(),
        pipeline_generation: b.pipeline_generation.get(),
        bucket_policy_generation: 1,
        state: BucketState::Active as i32,
        context: b.to_cbe_vec(),
        provider_attachment: Vec::new(),
        folders_ever: false,
        require_whole_sha256: false,
    };
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let k = BucketRecordKey { bucket: b.bucket }.encode(&scope).unwrap();
    let mut body = Vec::new();
    rec.encode_body(&mut body).unwrap();
    md.0.lock().unwrap().rows.insert(k, (body, 1));
}

fn delete(md: &Mem, ctx: &RequestContext) -> Result<(), NvStxError> {
    let k = key();
    block_on(delete_current(
        md,
        &DeleteRequest {
            ctx,
            bucket: bucket_ctx().bucket,
            key: &k,
            generation: generation(GEN),
            commit_id: commit(DELETE_COMMIT),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x26; 16]).unwrap(),
            removed_event_id: None,
            now_ns: 1_762_000_000_000_000_000,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            metered: false,
            metering_event_id: None,
        },
    ))
    .map(|_| ())
}

/// PRESERVE (PUT): the store applies the publication and loses the ack. `publish` answers `IO_COMMIT_AMBIGUOUS`;
/// the reconcile finds the `Committed` marker and the version carrying this commit, so the answer is success, and the
/// object is current. Nothing was replayed: one publication commit, and no abandonment written.
#[test]
fn put_applied_then_ack_lost_reconciles_committed() {
    let ctx = context();
    let md = Mem::default();
    md.0.lock().unwrap().applied_ambiguous_on.insert(1);
    let case = Case::new(GEN, PUT_COMMIT, &[10]);
    let e = block_on(publish_paced(&md, &case.req(&ctx), &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
    let r = reconcile(&md, &ctx, PUT_COMMIT, GEN).unwrap();
    assert_eq!(
        r,
        Resolution::Committed {
            version: Some((commit(PUT_COMMIT), 1)),
            versioned: false,
            // S1.16: the version's own ETag, read in the marker's snapshot
            etag: ETAG.to_vec(),
        }
    );
    assert_eq!(
        marker(&md, &ctx, PUT_COMMIT),
        Some(MarkerOutcome::Committed)
    );
    assert_eq!(current(&md, &ctx), generation(GEN).as_bytes().to_vec());
    assert_eq!(
        md.0.lock().unwrap().commits,
        1,
        "the reconcile wrote nothing"
    );
}

/// #826 review M1: the reconcile's own Abandoned CAS lands but loses its ack too. The next attempt reads that
/// Abandoned marker; it is this reconcile's own write, so the answer is `Withdrawn` (the retryable 503), never the
/// `Abandoned` of another party (a 500).
#[test]
fn an_own_abandon_whose_ack_is_lost_is_still_withdrawn() {
    let ctx = context();
    let md = Mem::default();
    {
        let mut s = md.0.lock().unwrap();
        s.ambiguous_on.insert(1); // the publication: not applied, outcome unknown
        s.applied_ambiguous_on.insert(2); // the reconcile's CAS: applied, outcome unknown
    }
    let case = Case::new(GEN, PUT_COMMIT, &[10]);
    let _ = block_on(publish_paced(&md, &case.req(&ctx), &TestPacer::new())).unwrap_err();
    assert_eq!(
        reconcile(&md, &ctx, PUT_COMMIT, GEN).unwrap(),
        Resolution::Withdrawn
    );
    assert_eq!(
        marker(&md, &ctx, PUT_COMMIT),
        Some(MarkerOutcome::Abandoned)
    );
    assert!(current(&md, &ctx).is_empty());
}

/// DENY (PUT): the store fails the publication before applying it and reports it undetermined. The reconcile writes
/// `Abandoned` by CAS (`Withdrawn`), and the key has no current version: the answer and the state agree. The
/// abandoned commit can never land afterwards: its marker key is taken (INV-IO-44).
#[test]
fn put_not_applied_is_withdrawn_and_can_never_commit() {
    let ctx = context();
    let md = Mem::default();
    md.0.lock().unwrap().ambiguous_on.insert(1);
    let case = Case::new(GEN, PUT_COMMIT, &[10]);
    let e = block_on(publish_paced(&md, &case.req(&ctx), &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
    assert_eq!(
        reconcile(&md, &ctx, PUT_COMMIT, GEN).unwrap(),
        Resolution::Withdrawn
    );
    assert_eq!(
        marker(&md, &ctx, PUT_COMMIT),
        Some(MarkerOutcome::Abandoned)
    );
    assert!(current(&md, &ctx).is_empty());
    // the late commit of the same candidate conflicts on its exclusion key and publishes nothing
    let late = block_on(publish_paced(&md, &case.req(&ctx), &TestPacer::new()));
    assert!(late.is_err());
    assert!(current(&md, &ctx).is_empty());
    // a second reconcile reads the same outcome
    assert_eq!(
        reconcile(&md, &ctx, PUT_COMMIT, GEN).unwrap(),
        Resolution::Abandoned
    );
}

/// PRESERVE (DELETE): the store applies the DELETE and loses the ack. The reconcile finds its `Committed` marker:
/// success, and the version is gone (the DELETE's target version no longer exists, by design).
#[test]
fn delete_applied_then_ack_lost_reconciles_committed() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx);
    block_on(publish(&md, &Case::new(GEN, PUT_COMMIT, &[5]).req(&ctx))).unwrap();
    // commit 1 was the PUT; the DELETE is commit 2
    md.0.lock().unwrap().applied_ambiguous_on.insert(2);
    let e = delete(&md, &ctx).unwrap_err();
    assert_eq!(e.code(), md::MD_AMBIGUOUS_COMMIT);
    assert_eq!(e.effect(), Effect::Unknown);
    assert_eq!(
        reconcile(&md, &ctx, DELETE_COMMIT, GEN).unwrap(),
        Resolution::Committed {
            version: None,
            versioned: false,
            etag: Vec::new(),
        }
    );
    assert!(current(&md, &ctx).is_empty(), "the object is deleted");
}

/// DENY (DELETE): the store fails the DELETE before applying it. The reconcile withdraws it, and the object is still
/// there: the answer (not deleted) and the state agree.
#[test]
fn delete_not_applied_is_withdrawn_and_the_object_stays() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx);
    block_on(publish(&md, &Case::new(GEN, PUT_COMMIT, &[5]).req(&ctx))).unwrap();
    md.0.lock().unwrap().ambiguous_on.insert(2);
    assert_eq!(
        delete(&md, &ctx).unwrap_err().code(),
        md::MD_AMBIGUOUS_COMMIT
    );
    assert_eq!(
        reconcile(&md, &ctx, DELETE_COMMIT, GEN).unwrap(),
        Resolution::Withdrawn
    );
    assert_eq!(current(&md, &ctx), generation(GEN).as_bytes().to_vec());
}

/// PRESERVE: a store still restarting when the reconcile starts is waited out (bounded pauses), then settled.
#[test]
fn an_unavailable_store_is_retried_until_it_answers() {
    let ctx = context();
    let md = Mem::default();
    md.0.lock().unwrap().applied_ambiguous_on.insert(1);
    let case = Case::new(GEN, PUT_COMMIT, &[10]);
    let _ = block_on(publish_paced(&md, &case.req(&ctx), &TestPacer::new()));
    md.0.lock().unwrap().unavailable_begins = 3;
    let p = TestPacer::new();
    let k = key();
    let target = CommitTarget {
        bucket: bucket_ctx().bucket,
        key: &k,
        generation: generation(GEN),
        chunks: None,
    };
    let r = block_on(reconcile_paced(&md, &ctx, commit(PUT_COMMIT), &target, &p)).unwrap();
    assert!(matches!(r, Resolution::Committed { .. }));
    assert_eq!(p.pauses.lock().unwrap().len(), 3);
}

/// DENY: a store that never answers leaves the outcome open: `IO_COMMIT_AMBIGUOUS` with effect `unknown` and the
/// `ReconcileRef` of this commit, never a definite failure, and nothing written.
#[test]
fn a_store_that_never_answers_stays_unknown() {
    let ctx = context();
    let md = Mem::default();
    md.0.lock().unwrap().unavailable_begins = usize::MAX;
    let e = reconcile(&md, &ctx, PUT_COMMIT, GEN).unwrap_err();
    assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
    assert_eq!(e.effect(), Effect::Unknown);
    assert_eq!(
        e.reconcile(),
        Some(&ReconcileRef::Commit {
            commit_id: u128::from_be_bytes([PUT_COMMIT; 16])
        })
    );
    assert_eq!(marker(&md, &ctx, PUT_COMMIT), None);
}

/// DENY: a marker under this commit that names another generation is corruption, never this commit's outcome.
#[test]
fn a_marker_naming_another_candidate_is_an_integrity_failure() {
    let ctx = context();
    let md = Mem::default();
    block_on(publish(&md, &Case::new(GEN, PUT_COMMIT, &[5]).req(&ctx))).unwrap();
    let e = reconcile(&md, &ctx, PUT_COMMIT, GEN + 1).unwrap_err();
    assert_eq!(e.code(), io::IO_INTEGRITY_FAILURE);
}

/// The read-only `marker_resolution` of commit `c` at generation `g`.
fn peek(md: &Mem, ctx: &RequestContext, c: u8, g: u8) -> Result<Option<Resolution>, NvStxError> {
    let k = key();
    let target = CommitTarget {
        bucket: bucket_ctx().bucket,
        key: &k,
        generation: generation(g),
        chunks: None,
    };
    block_on(marker_resolution(md, ctx, commit(c), &target))
}

/// CT-RPC-14 (unit part), S1.16 G4 PR-1: the read-only reconcile (`fence_if_unpublished = false`). No marker is
/// `None` (SEAM-08 `Pending`) and writes nothing; a published commit is `Committed` with its version and ETag; a fenced
/// one is `Abandoned`; a wrong generation under the right CommitId is the INV-IO-44 integrity failure, with no write.
#[test]
fn ct_rpc_14_marker_resolution_reads_and_never_writes() {
    let ctx = context();
    let md = Mem::default();
    let commits = md.0.lock().unwrap().commits;
    assert_eq!(peek(&md, &ctx, PUT_COMMIT, GEN).unwrap(), None);
    assert_eq!(
        md.0.lock().unwrap().commits,
        commits,
        "pending writes nothing"
    );
    assert_eq!(marker(&md, &ctx, PUT_COMMIT), None);
    block_on(publish(&md, &Case::new(GEN, PUT_COMMIT, &[5]).req(&ctx))).unwrap();
    let commits = md.0.lock().unwrap().commits;
    assert_eq!(
        peek(&md, &ctx, PUT_COMMIT, GEN).unwrap(),
        Some(Resolution::Committed {
            version: Some((commit(PUT_COMMIT), 1)),
            versioned: false,
            etag: ETAG.to_vec(),
        })
    );
    let e = peek(&md, &ctx, PUT_COMMIT, GEN + 1).unwrap_err();
    assert_eq!(e.code(), io::IO_INTEGRITY_FAILURE);
    assert_eq!(md.0.lock().unwrap().commits, commits, "nothing written");
    // fenced by a reconcile: read back as Abandoned
    assert_eq!(
        reconcile(&md, &ctx, 0x52, GEN + 2).unwrap(),
        Resolution::Withdrawn
    );
    assert_eq!(
        peek(&md, &ctx, 0x52, GEN + 2).unwrap(),
        Some(Resolution::Abandoned)
    );
}
