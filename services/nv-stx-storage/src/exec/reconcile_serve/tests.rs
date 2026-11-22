//! CT-RPC-14 (unit part), S1.16 G4 PR-1: EXEC method 4 `Reconcile` over the storage metadata double ([`Mem`]) and the
//! real object-io publication and reconcile. Each DENY also shows that no marker was written.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_errors::NvStxError;
use nv_stx_metadata::authority::{
    MetadataScope, ObjectVersionKey, PublicationMarkerKey, RecordKey as _, ScopePurpose,
};
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_rpc::proto::{self, exec as px};
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::id::{BucketId, ClusterId};

use super::{Asked, asked, context, settle};
use crate::exec::audit_sealer::run_tests::{Mem, block_on};
use crate::exec::bench_ack::{Job, publish_request};
use crate::exec::bench_replay_tests::{BUCKET, job_of, live, local, meta, tid};

const OTHER_BUCKET: u8 = 0x15;

/// The double with markers as rows (read back and written expected absent, as CP-019 does).
fn mem() -> Mem {
    let m = Mem::default();
    m.markers_as_rows
        .store(true, std::sync::atomic::Ordering::SeqCst);
    m
}

fn cluster() -> ClusterId {
    tid(0x12)
}

/// The EXEC 4 envelope of `r` under the job's scope, `ids.commit_id` = `ids_commit`.
fn envelope(job: &Job, ids_commit: &[u8], r: px::Reconcile) -> proto::Envelope {
    let s = job.ctx.scope();
    proto::Envelope {
        service: 1,
        method: nv_stx_rpc::exec::method::RECONCILE,
        required: None,
        ids: Some(proto::RequestIds {
            request_id: vec![0x3A; 16],
            route_attempt: 1,
            delegation_depth: 1,
            commit_id: ids_commit.to_vec(),
        }),
        scope: Some(proto::EnvelopeScope {
            tenant: s.tenant.as_bytes().to_vec(),
            namespace: s.namespace.as_bytes().to_vec(),
            profile_id: vec![0x09; 16],
            profile_version: 3,
            policy_generation: 4,
            namespace_epoch: 1,
            storage_format_version: 1,
        }),
        budget_ms: 5_000,
        trace: vec![0; 32],
        config_generation: 1,
        ext: Vec::new(),
        body: Some(proto::envelope::Body::Reconcile(r.clone())),
    }
}

/// The `Reconcile` of `job`'s commit and target, fenced or not.
fn ask(job: &Job, fence: bool) -> px::Reconcile {
    px::Reconcile {
        commit_id: job.commit_id.as_bytes().to_vec(),
        fence_if_unpublished: fence,
        bucket: job.put.bucket.as_bytes().to_vec(),
        key: job.put.key.as_bytes().to_vec(),
        generation: job.put.generation.as_bytes().to_vec(),
    }
}

fn asked_of(job: &Job, r: px::Reconcile) -> Result<Asked, Box<proto::ResponseEnvelope>> {
    let e = envelope(job, &r.commit_id, r.clone());
    asked(&e, &r)
}

/// Steps 2 and 3 as `SessionExec::reconcile` runs them, over [`live`] (namespace NS owning BUCKET only).
fn serve(mem: &Mem, a: &Asked) -> proto::ResponseEnvelope {
    let live = live();
    let ctx = match context(&live, &local(), cluster(), a) {
        Ok(c) => c,
        Err(refused) => return *refused,
    };
    let unversioned = !live.versioned.contains(&a.bucket);
    block_on(settle(mem, &ctx, a, unversioned))
}

fn outcome(r: &proto::ResponseEnvelope) -> px::reconcile_result::Outcome {
    assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{r:?}");
    match &r.body {
        Some(proto::response_envelope::Body::ReconcileResult(rr)) => rr.outcome.clone().unwrap(),
        other => panic!("not a ReconcileResult: {other:?}"),
    }
}

fn status(r: &proto::ResponseEnvelope) -> RpcStatus {
    RpcStatus::from_wire(r.status).unwrap()
}

/// The marker under `job`'s commit, read as the product reads it.
fn marker(mem: &Mem, job: &Job) -> Option<MarkerOutcome> {
    let scope = MetadataScope::from_verified(&job.ctx, ScopePurpose::ObjectIo).unwrap();
    mem.get::<PublicationMarker>(
        &scope,
        &PublicationMarkerKey::Object {
            bucket: job.put.bucket,
            key: job.put.key.clone(),
            commit: job.commit_id,
        },
    )
    .map(|m| MarkerOutcome::try_from(m.outcome).unwrap())
}

/// The real publication of `job` (MdPublisher, as the product PUT's).
fn publish(mem: &Mem, job: &Job) -> Result<(), NvStxError> {
    use crate::exec::put::Publish as _;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(
        crate::exec::route_put::MdPublisher(
            mem,
            None,
            None,
            None,
            None,
            None,
            nv_stx_kernel::resources::metering::Metering::Disabled,
        )
        .publish(&publish_request(job, &job.put)),
    )
    .map(|_| ())
}

fn job(g: u8) -> Job {
    job_of(meta(BUCKET, b"k", g, 100))
}

/// DENY: a missing or malformed bucket, key or generation, and a CommitId other than the envelope's, are each refused
/// `PROTOCOL_VIOLATION` before any read; nothing is derived and no marker is written.
#[test]
fn ct_rpc_14_reconcile_deny_a_malformed_or_partial_request_writes_nothing() {
    let mem = mem();
    let j = job(0x31);
    let cases: Vec<(&str, px::Reconcile)> = vec![
        (
            "no bucket",
            px::Reconcile {
                bucket: Vec::new(),
                ..ask(&j, true)
            },
        ),
        (
            "short bucket",
            px::Reconcile {
                bucket: vec![1; 15],
                ..ask(&j, true)
            },
        ),
        (
            "zero bucket",
            px::Reconcile {
                bucket: vec![0; 16],
                ..ask(&j, true)
            },
        ),
        (
            "no key",
            px::Reconcile {
                key: Vec::new(),
                ..ask(&j, true)
            },
        ),
        (
            "no generation",
            px::Reconcile {
                generation: Vec::new(),
                ..ask(&j, true)
            },
        ),
        (
            "long generation",
            px::Reconcile {
                generation: vec![1; 17],
                ..ask(&j, true)
            },
        ),
        (
            "zero generation",
            px::Reconcile {
                generation: vec![0; 16],
                ..ask(&j, true)
            },
        ),
    ];
    for (what, r) in cases {
        let refused = asked_of(&j, r).expect_err(what);
        assert_eq!(status(&refused), RpcStatus::ProtocolViolation, "{what}");
    }
    // a CommitId other than the envelope's
    let r = ask(&j, true);
    let refused = asked(&envelope(&j, &[0x77; 16], r.clone()), &r).unwrap_err();
    assert_eq!(status(&refused), RpcStatus::ProtocolViolation);
    assert_eq!(marker(&mem, &j), None, "nothing written");
    // ALLOW: the complete request is well-formed
    assert!(asked_of(&j, ask(&j, true)).is_ok());
}

/// DENY (tenancy, nv-stx5's review point 2): a fence for a bucket the scope's namespace does not own is refused
/// `NAMESPACE_MISMATCH` before any marker read, and writes no `Abandoned` marker; ALLOW: the same request for the
/// namespace's own bucket fences it.
#[test]
fn ct_rpc_14_reconcile_deny_a_foreign_bucket_and_allow_the_owning_scope() {
    let mem = mem();
    let own = job(0x32);
    // the same CommitId and key, in a bucket namespace NS does not own
    let other: BucketId = tid(OTHER_BUCKET);
    let r = px::Reconcile {
        bucket: other.as_bytes().to_vec(),
        ..ask(&own, true)
    };
    let a = asked_of(&own, r).unwrap();
    assert_eq!(a.bucket, other);
    let refused = serve(&mem, &a);
    assert_eq!(status(&refused), RpcStatus::NamespaceMismatch);
    assert_eq!(
        mem.markers.lock().unwrap().len(),
        0,
        "no Abandoned written into another's group"
    );
    let a = asked_of(&own, ask(&own, true)).unwrap();
    assert!(matches!(
        outcome(&serve(&mem, &a)),
        px::reconcile_result::Outcome::Fenced(_)
    ));
    assert_eq!(marker(&mem, &own), Some(MarkerOutcome::Abandoned));
}

/// ALLOW fence=true: a published PUT answers `committed` with its generation, CommitId and ETag (a never-versioned
/// bucket names no version); a repeat answers the same and writes nothing.
#[test]
fn ct_rpc_14_reconcile_a_published_put_is_committed_with_its_etag() {
    let mem = mem();
    let j = job(0x33);
    publish(&mem, &j).unwrap();
    let a = asked_of(&j, ask(&j, true)).unwrap();
    let first = outcome(&serve(&mem, &a));
    let px::reconcile_result::Outcome::Committed(o) = &first else {
        panic!("{first:?}")
    };
    assert_eq!(o.etag, j.etag);
    assert_eq!(o.internal_generation, j.put.generation.as_bytes().to_vec());
    assert_eq!(o.commit_id, j.commit_id.as_bytes().to_vec());
    assert!(o.public_version_id.is_empty(), "a never-versioned bucket");
    assert_eq!(outcome(&serve(&mem, &a)), first, "idempotent");
    assert_eq!(marker(&mem, &j), Some(MarkerOutcome::Committed));
}

/// ALLOW fence=true: an unpublished PUT is fenced (`Abandoned` written); its later publication under that CommitId
/// fails and publishes nothing; a repeat answers `fenced` again.
#[test]
fn ct_rpc_14_reconcile_an_unpublished_put_is_fenced_and_never_publishes() {
    let mem = mem();
    let j = job(0x34);
    let a = asked_of(&j, ask(&j, true)).unwrap();
    assert!(matches!(
        outcome(&serve(&mem, &a)),
        px::reconcile_result::Outcome::Fenced(_)
    ));
    assert_eq!(marker(&mem, &j), Some(MarkerOutcome::Abandoned));
    assert!(
        publish(&mem, &j).is_err(),
        "a fenced CommitId never publishes"
    );
    assert_eq!(marker(&mem, &j), Some(MarkerOutcome::Abandoned));
    assert!(matches!(
        outcome(&serve(&mem, &a)),
        px::reconcile_result::Outcome::Fenced(_)
    ));
}

/// fence=false: no marker answers `pending` and writes nothing; a published one answers `committed`.
#[test]
fn ct_rpc_14_reconcile_without_fence_is_pending_and_writes_nothing() {
    let mem = mem();
    let j = job(0x35);
    let a = asked_of(&j, ask(&j, false)).unwrap();
    assert!(matches!(
        outcome(&serve(&mem, &a)),
        px::reconcile_result::Outcome::Pending(_)
    ));
    assert_eq!(marker(&mem, &j), None, "pending writes nothing");
    publish(&mem, &j).unwrap();
    assert!(matches!(
        outcome(&serve(&mem, &a)),
        px::reconcile_result::Outcome::Committed(_)
    ));
}

/// DENY (nv-stx5's review point 3): the right CommitId with another generation trips INV-IO-44; it is the caller's
/// invalid argument (`PROTOCOL_VIOLATION`), never a 500, for both fence values, and writes nothing.
#[test]
fn ct_rpc_14_reconcile_deny_the_right_commit_with_a_wrong_generation() {
    let mem = mem();
    let j = job(0x36);
    publish(&mem, &j).unwrap();
    for fence in [true, false] {
        let r = px::Reconcile {
            generation: vec![0x5E; 16],
            ..ask(&j, fence)
        };
        let a = asked_of(&j, r).unwrap();
        let refused = serve(&mem, &a);
        assert_eq!(
            status(&refused),
            RpcStatus::ProtocolViolation,
            "fence {fence}"
        );
    }
    // the unfenced attempt under the wrong generation wrote no Abandoned marker of its own
    assert_eq!(marker(&mem, &j), Some(MarkerOutcome::Committed));
}

/// Version gone (nv-stx5's review point 1): an unversioned overwrite removes the committed version; the reconcile still
/// answers `committed`, with the dispatched generation and CommitId, an empty version ID and an EMPTY etag (never one
/// invented).
#[test]
fn ct_rpc_14_reconcile_a_superseded_version_is_committed_with_an_empty_etag() {
    let mem = mem();
    let first = job_of(meta(BUCKET, b"k", 0x37, 100));
    publish(&mem, &first).unwrap();
    // harness: the version row goes, as an unversioned overwrite or a DELETE removes it (object-io's own reconcile test
    // runs the real DELETE); the commit's marker stays
    let scope = MetadataScope::from_verified(&first.ctx, ScopePurpose::ObjectIo).unwrap();
    let version = ObjectVersionKey {
        bucket: first.put.bucket,
        key: first.put.key.clone(),
        generation: first.put.generation,
    }
    .encode(&scope)
    .unwrap();
    assert!(
        mem.rows.lock().unwrap().remove(&version).is_some(),
        "the version was published"
    );
    let a = asked_of(&first, ask(&first, true)).unwrap();
    let px::reconcile_result::Outcome::Committed(o) = outcome(&serve(&mem, &a)) else {
        panic!("not committed")
    };
    assert!(o.etag.is_empty(), "no etag survives: {:?}", o.etag);
    assert!(o.public_version_id.is_empty());
    assert_eq!(
        o.internal_generation,
        first.put.generation.as_bytes().to_vec()
    );
    assert_eq!(o.commit_id, first.commit_id.as_bytes().to_vec());
    assert!(
        nv_stx_rpc::exec::validate_reconcile_result(
            &px::ReconcileResult {
                outcome: Some(px::reconcile_result::Outcome::Committed(o))
            },
            true
        )
        .is_ok()
    );
}
