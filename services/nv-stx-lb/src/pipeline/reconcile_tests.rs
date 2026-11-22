//! CT-RPC-14 and CT-S3-33 (unit part), S1.16 G4 PR-1: the lb's reconcile of a PutObject whose outcome became uncertain
//! after its permit. The driver [`reconcile_put`] over scripted peers, the client's rendering of each answer, and one
//! `Reconcile` on a real lb session to a scripted storage (its envelope as storage receives it).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Mutex;
use std::time::{Duration, Instant};

use nv_stx_errors::map::s3::{S3Resource, to_s3};
use nv_stx_errors::{Deadline, NvStxError, err, io};
use nv_stx_rpc::proto::{self, exec as px};

use super::{
    Committed, ExecFail, RECONCILE_ATTEMPTS, RECONCILE_FENCED, ReconcilePeers, fail, reconcile_put,
    uncertain_after_permit,
};
use crate::meta::MetaHeader;

const COMMIT: [u8; 16] = [0xC7; 16];
const GENERATION: [u8; 16] = [0x47; 16];

fn header() -> MetaHeader {
    MetaHeader {
        request_id: nv_stx_types::id::RequestId::from_bytes([0x3A; 16]).unwrap(),
        scope: proto::EnvelopeScope {
            tenant: vec![0x11; 16],
            namespace: vec![0x22; 16],
            profile_id: vec![0x33; 16],
            profile_version: 1,
            policy_generation: 1,
            namespace_epoch: 1,
            storage_format_version: 1,
        },
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
        trace: [0xAA; 32],
        config_generation: std::num::NonZeroU64::new(7).unwrap(),
    }
}

fn ask() -> px::Reconcile {
    px::Reconcile {
        commit_id: COMMIT.to_vec(),
        fence_if_unpublished: true,
        bucket: vec![0x14; 16],
        key: b"k".to_vec(),
        generation: GENERATION.to_vec(),
    }
}

fn committed(etag: &[u8], version: &[u8]) -> px::ReconcileResult {
    px::ReconcileResult {
        outcome: Some(px::reconcile_result::Outcome::Committed(
            px::CommittedOutcome {
                internal_generation: GENERATION.to_vec(),
                public_version_id: version.to_vec(),
                etag: etag.to_vec(),
                commit_id: COMMIT.to_vec(),
                delete_marker: false,
            },
        )),
    }
}

fn fenced() -> px::ReconcileResult {
    px::ReconcileResult {
        outcome: Some(px::reconcile_result::Outcome::Fenced(px::Fenced {})),
    }
}

fn pending() -> px::ReconcileResult {
    px::ReconcileResult {
        outcome: Some(px::reconcile_result::Outcome::Pending(px::Pending {})),
    }
}

/// Scripted peers: each attempt takes the next answer; `None` is "no live bit-11 session".
struct Peers {
    answers: Mutex<Vec<Option<Result<px::ReconcileResult, ExecFail>>>>,
    asked: Mutex<Vec<px::Reconcile>>,
}

impl Peers {
    fn new(answers: Vec<Option<Result<px::ReconcileResult, ExecFail>>>) -> Peers {
        Peers {
            answers: Mutex::new(answers.into_iter().rev().collect()),
            asked: Mutex::default(),
        }
    }

    fn attempts(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

impl ReconcilePeers for Peers {
    fn attempt<'a>(
        &'a self,
        _: &'a MetaHeader,
        r: &'a px::Reconcile,
    ) -> Option<super::ReconcileCall<'a>> {
        let next = self.answers.lock().unwrap().pop().flatten()?;
        self.asked.lock().unwrap().push(r.clone());
        Some(Box::pin(async move { next }))
    }
}

fn run(peers: &Peers, after: ExecFail) -> Result<Committed, ExecFail> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(reconcile_put(peers, &header(), &ask(), after))
}

/// The three cuts after the permit the lb sees (storage's `Cancel`, a lost session, the answer deadline) and storage's
/// own ambiguous commit.
fn cuts() -> [ExecFail; 4] {
    [
        fail(
            err::ERR_OUTCOME_UNKNOWN,
            "storage cancelled the PUT after its permit",
        ),
        fail(
            err::ERR_TRANSPORT_LOST,
            "the storage session ended mid-operation",
        ),
        fail(
            err::ERR_DEADLINE_EXCEEDED,
            "storage did not answer within the request's deadline",
        ),
        fail(io::IO_COMMIT_AMBIGUOUS, "storage refused the operation"),
    ]
}

fn adapter() -> nv_stx_cp_021_s3::adapter::Cp021Adapter {
    nv_stx_cp_021_s3::adapter::Cp021Adapter::new(
        nv_stx_types::ArtifactDigest([7; 32]),
        std::num::NonZeroU64::MIN,
    )
}

fn has(r: &nv_stx_s3::adapter::S3Response, name: &str) -> bool {
    r.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name))
}

/// Which failures after the permit are uncertain (reconciled) and which are definite (answered as they are).
#[test]
fn ct_rpc_14_only_an_uncertain_ending_after_the_permit_is_reconciled() {
    for f in cuts() {
        assert!(uncertain_after_permit(&f), "{f:?}");
    }
    for c in [
        io::IO_PUBLISH_CONFLICT,
        err::ERR_RESERVE_EXHAUSTED,
        io::IO_PRECONDITION_FAILED,
        err::ERR_INTERNAL,
    ] {
        assert!(!uncertain_after_permit(&fail(c, "definite")), "{c:?}");
    }
}

/// CT-RPC-14 / CT-S3-33: a cut after the permit (Cancel, lost session, timeout, IO_COMMIT_AMBIGUOUS) reconciles to
/// `committed`: the client gets the normal 200 with the stored ETag and version, from one attempt, never a replay.
#[test]
fn ct_s3_33_a_cut_after_the_permit_reconciles_committed_to_200() {
    for cut in cuts() {
        let peers = Peers::new(vec![Some(Ok(committed(b"\"e\"", b"null")))]);
        let c = run(&peers, cut).expect("committed");
        assert_eq!(
            c,
            Committed {
                etag: b"\"e\"".to_vec(),
                public_version_id: b"null".to_vec(),
            }
        );
        assert_eq!(peers.attempts(), 1, "{cut:?}");
        assert_eq!(
            peers.asked.lock().unwrap()[0],
            ask(),
            "the target and a fence, never a body"
        );
        let r = super::super::relay::render_put_with(&adapter(), &c, &header().request_id);
        assert_eq!(r.status, 200);
        assert!(has(&r, "ETag"));
    }
}

/// CT-S3-33: `fenced` is the retryable 503 ServiceUnavailable with Retry-After (never SlowDown): nothing published.
#[test]
fn ct_s3_33_a_fenced_put_is_a_retryable_503_with_retry_after() {
    let peers = Peers::new(vec![Some(Ok(fenced()))]);
    let f = run(&peers, cuts()[1]).unwrap_err();
    assert_eq!(f.rule, RECONCILE_FENCED);
    let e = super::super::relay::exec_err(f);
    let m = to_s3(e.error(), S3Resource::Object);
    assert_eq!((m.http, m.code), (503, "ServiceUnavailable"));
    assert!(e.error().retry_after().is_some(), "Retry-After is rendered");
}

/// No live session advertises bit 11: `ERR_OUTCOME_UNKNOWN`, as before the reconcile, with no attempt.
#[test]
fn ct_rpc_14_no_bit_11_peer_stays_outcome_unknown() {
    let peers = Peers::new(vec![None]);
    let f = run(&peers, cuts()[0]).unwrap_err();
    assert_eq!(f.code, err::ERR_OUTCOME_UNKNOWN);
    assert_eq!(peers.attempts(), 0);
}

/// `Pending` after a fence is a protocol violation: refused (`ERR_OUTCOME_UNKNOWN`), never success, never retried.
#[test]
fn ct_rpc_14_pending_after_a_fence_is_refused() {
    let peers = Peers::new(vec![
        Some(Ok(pending())),
        Some(Ok(committed(b"\"e\"", b""))),
    ]);
    let f = run(&peers, cuts()[2]).unwrap_err();
    assert_eq!(f.code, err::ERR_OUTCOME_UNKNOWN);
    assert_eq!(peers.attempts(), 1);
}

/// At most three attempts: failed attempts move to the next live session; every one failing stays unknown. A
/// `committed` naming another commit is never taken as this PUT's success.
#[test]
fn ct_rpc_14_attempts_are_bounded_and_a_foreign_answer_is_refused() {
    let lost = || Some(Err(fail(err::ERR_TRANSPORT_LOST, "lost")));
    let peers = Peers::new(vec![
        lost(),
        lost(),
        lost(),
        Some(Ok(committed(b"\"e\"", b""))),
    ]);
    let f = run(&peers, cuts()[1]).unwrap_err();
    assert_eq!(f.code, err::ERR_OUTCOME_UNKNOWN);
    assert_eq!(peers.attempts(), RECONCILE_ATTEMPTS as usize);
    // ALLOW: a failed attempt then a committed one
    let peers = Peers::new(vec![lost(), Some(Ok(committed(b"\"e\"", b"")))]);
    assert!(run(&peers, cuts()[1]).is_ok());
    // DENY: another commit's outcome
    let mut other = committed(b"\"e\"", b"");
    if let Some(px::reconcile_result::Outcome::Committed(o)) = other.outcome.as_mut() {
        o.commit_id = vec![0x99; 16];
    }
    let peers = Peers::new(vec![Some(Ok(other))]);
    assert_eq!(
        run(&peers, cuts()[1]).unwrap_err().code,
        err::ERR_OUTCOME_UNKNOWN
    );
}

/// The empty-ETag 200 (a reconciled commit whose version is gone), pinned exactly: status 200, no body, and the headers
/// are `x-amz-request-id` alone: no `ETag` (never `ETag: ""`) and no `x-amz-version-id`.
#[test]
fn ct_s3_33_a_reconciled_commit_with_no_etag_renders_200_without_an_etag_header() {
    let peers = Peers::new(vec![Some(Ok(committed(b"", b"")))]);
    let c = run(&peers, cuts()[0]).expect("committed with an empty etag");
    let h = header();
    let r = super::super::relay::render_put_with(&adapter(), &c, &h.request_id);
    assert_eq!(r.status, 200);
    assert!(r.body.is_empty());
    assert_eq!(
        r.headers,
        vec![("x-amz-request-id", h.request_id.to_text())],
        "no ETag, no x-amz-version-id"
    );
}

/// One `Reconcile` on a real lb session to a scripted storage offering bit 11: storage receives EXEC 4 with
/// `ids.commit_id` equal to the body's, bit 11 required and the target fields, and its `ReconcileResult` is returned.
/// DENY: a storage without bit 11 is never picked (the pool's filter), shown on the negotiated set.
#[cfg(feature = "bed-file-identity")]
#[test]
fn ct_rpc_14_a_reconcile_on_the_wire_names_its_commit_and_target() {
    use crate::session::tests::acceptor::Script;
    use nv_stx_rpc::features::Feature;
    use prost::Message as _;
    use std::sync::Arc;
    let seen: Arc<Mutex<Vec<proto::Envelope>>> = Arc::default();
    for offered in [true, false] {
        let (c, storage) = crate::session::tests::case(if offered {
            "s116-rec-on"
        } else {
            "s116-rec-off"
        });
        let mut sc = Script::meta(&storage, Vec::new());
        sc.reconcile_fence = offered;
        let log = Arc::clone(&seen);
        sc.responder = Some(Arc::new(
            move |m: &crate::session::tests::acceptor::MetaSeen, _| {
                log.lock()
                    .unwrap()
                    .push(proto::Envelope::decode(m.envelope.as_slice()).unwrap());
                proto::ResponseEnvelope {
                    status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
                    error: None,
                    required: None,
                    body: Some(proto::response_envelope::Body::ReconcileResult(committed(
                        b"\"e\"", b"",
                    ))),
                }
                .encode_to_vec()
            },
        ));
        let ((negotiated, got), _, _) =
            crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
                let exec = super::ExecClient::new(client, peer);
                let negotiated = exec.negotiated(Feature::RECONCILE_FENCE);
                let got = if negotiated {
                    Some(exec.reconcile(&header(), &ask()).await)
                } else {
                    None
                };
                (negotiated, got)
            });
        assert_eq!(negotiated, offered);
        if offered {
            assert_eq!(got.unwrap().unwrap(), committed(b"\"e\"", b""));
        }
    }
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "only the bit-11 storage was asked");
    let e = &seen[0];
    assert_eq!(e.method, nv_stx_rpc::exec::method::RECONCILE);
    assert_eq!(e.ids.as_ref().unwrap().commit_id, COMMIT.to_vec());
    assert!(
        nv_stx_rpc::features::FeatureSet::from(e.required.unwrap())
            .contains(Feature::RECONCILE_FENCE)
    );
    assert_eq!(e.body, Some(proto::envelope::Body::Reconcile(ask())));
}

/// Never a guess: an `NvStxError` of the fenced answer carries no effect or reconcile reference of its own.
#[test]
fn a_fenced_answer_claims_no_commit() {
    let s3 = super::super::relay::exec_err(fail(err::ERR_DEPENDENCY_UNAVAILABLE, RECONCILE_FENCED));
    let e: &NvStxError = s3.error();
    assert_eq!(e.effect(), nv_stx_errors::Effect::None);
    assert!(e.reconcile().is_none());
}
