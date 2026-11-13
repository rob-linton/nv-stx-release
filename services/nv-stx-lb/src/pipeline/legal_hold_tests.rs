//! S4.6 Object Lock slice 1: PutObjectLegalHold and GetObjectLegalHold through the pipeline, over a real session with
//! an EXEC pool whose storage answers a `Metadata` dispatch as `nv-stx-storage` does (`exec/serve.rs` `legal_hold`):
//! a PUT is `Committed` for its generation, a GET is `LegalHoldDone` with the hold storage holds.

use std::sync::Mutex;

use nv_stx_rpc::proto::{self, exec as px};
use prost::Message as _;

use super::*;

/// Every `Metadata` target storage received, in order.
type Seen = Arc<Mutex<Vec<px::MetadataTarget>>>;

fn ok(kind: px::outcome::Kind) -> Vec<u8> {
    proto::ResponseEnvelope {
        status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
        error: None,
        required: None,
        body: Some(proto::response_envelope::Body::Completed(px::Completed {
            outcome: Some(px::Outcome { kind: Some(kind) }),
            audit: Some(px::AuditEvidence {
                required: false,
                persisted: Vec::new(),
            }),
        })),
    }
    .encode_to_vec()
}

/// [`Script::meta`] answering the EXEC service: `ReserveCredits` gets SEAM-08's golden grant; a `PUT_LEGAL_HOLD` is
/// recorded, remembered and answered `Committed`; a `GET_LEGAL_HOLD` is recorded and answered with the last hold put
/// (`OFF` before any); any other EXEC request is refused `ERR_UNSUPPORTED`. META requests go to the double.
fn hold_script(s: &StorageId, d: &Arc<Double>, seen: Seen) -> Script {
    let d = Arc::clone(d);
    let held = Arc::new(Mutex::new(px::LEGAL_HOLD_OFF));
    let mut sc = Script::meta(s, Vec::new());
    sc.policy_state = true;
    sc.responder = Some(Arc::new(
        move |m: &crate::session::tests::acceptor::MetaSeen, _| {
            let e = proto::Envelope::decode(m.envelope.as_slice()).expect("harness: an Envelope");
            if e.service != nv_stx_rpc::exec::service::EXEC {
                d.record_envelope(&m.request_id, &m.trace);
                return d.respond(m.method, &m.namespace, &m.body);
            }
            let target = match &e.body {
                Some(proto::envelope::Body::Dispatch(x)) => {
                    x.target.as_ref().and_then(|t| t.kind.clone())
                }
                _ => None,
            };
            match (&e.body, target) {
                (Some(proto::envelope::Body::ReserveCredits(_)), _) => {
                    crate::session::tests::acceptor::golden_exec("response-credit-grant")
                }
                (_, Some(px::target_identity::Kind::Metadata(t)))
                    if t.op == px::METADATA_OP_PUT_LEGAL_HOLD =>
                {
                    let generation = t.generation.clone();
                    *held.lock().unwrap() = t.legal_hold;
                    seen.lock().unwrap().push(t);
                    ok(px::outcome::Kind::Committed(px::CommittedOutcome {
                        internal_generation: generation,
                        public_version_id: Vec::new(),
                        etag: Vec::new(),
                        commit_id: vec![0x7E; 16],
                        delete_marker: false,
                    }))
                }
                (_, Some(px::target_identity::Kind::Metadata(t)))
                    if t.op == px::METADATA_OP_GET_LEGAL_HOLD =>
                {
                    let generation = t.generation.clone();
                    seen.lock().unwrap().push(t);
                    ok(px::outcome::Kind::LegalHold(px::LegalHoldDone {
                        internal_generation: generation,
                        status: *held.lock().unwrap(),
                    }))
                }
                _ => proto::ResponseEnvelope {
                    status: nv_stx_rpc::status::RpcStatus::Failed.to_wire(),
                    error: Some(
                        NvStxError::builder(err::ERR_UNSUPPORTED)
                            .build()
                            .to_status()
                            .into(),
                    ),
                    required: None,
                    body: None,
                }
                .encode_to_vec(),
            }
        },
    ));
    sc
}

const ON: &[u8] =
    b"<LegalHold xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>ON</Status></LegalHold>";
const OFF: &[u8] = b"<LegalHold><Status>OFF</Status></LegalHold>";

/// A signed legal-hold request for `/own/k`: a PUT with `body` when `body` is `Some`, else a GET.
fn hold_head(akid: &str, secret: &str, body: Option<&[u8]>) -> Vec<u8> {
    match body {
        Some(b) => {
            let len = b.len().to_string();
            signed_query_at(
                "PUT",
                NAME,
                "/own/k",
                "legal-hold",
                &[("content-length", len.as_str())],
                akid,
                secret,
                0,
            )
        }
        None => signed_query_at("GET", NAME, "/own/k", "legal-hold", &[], akid, secret, 0),
    }
}

/// Runs each `(head, body)` through one pipeline with an EXEC pool over one real session, in order.
fn run(
    tag: &str,
    reqs: Vec<(Vec<u8>, Vec<u8>)>,
) -> (Vec<Answer>, Vec<px::MetadataTarget>, Arc<Double>) {
    run_on(tag, world().serving_plan(), reqs)
}

/// [`run`] over the double `d` (S3.5 slice 3b-i: a derived version).
fn run_on(
    tag: &str,
    d: Double,
    reqs: Vec<(Vec<u8>, Vec<u8>)>,
) -> (Vec<Answer>, Vec<px::MetadataTarget>, Arc<Double>) {
    let d = Arc::new(d);
    let seen: Seen = Arc::default();
    let (c, storage) = case(tag);
    let sc = hold_script(&storage, &d, Arc::clone(&seen));
    let (answers, held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            assert!(p.exec.is_some(), "harness: an EXEC pool");
            let mut out = Vec::new();
            for (head, body) in &reqs {
                let mut conn = tokio::io::join(&body[..], Vec::new());
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                out.push(
                    Box::pin(p.answer(
                        &facts(NAME),
                        head,
                        Root::unsampled(mint()),
                        deadline,
                        false,
                        &mut conn,
                    ))
                    .await,
                );
            }
            out
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    let seen = seen.lock().unwrap().clone();
    (answers, seen, d)
}

/// ALLOW (the owner): PutObjectLegalHold `ON` is `200` with no body, GetObjectLegalHold then answers the `LegalHold`
/// document with `ON`, and `OFF` clears it; each one `Metadata` dispatch of the resolved version under its own
/// operation, the PUT carrying the parsed hold, the GET none. Neither is decided from the policy cache.
#[test]
fn ct_s3_50_the_owner_puts_and_reads_a_legal_hold() {
    let (a, seen, d) = run(
        "p-hold-owner",
        vec![
            (hold_head(OWNER_KEY, SECRET, Some(ON)), ON.to_vec()),
            (hold_head(OWNER_KEY, SECRET, None), Vec::new()),
            (hold_head(OWNER_KEY, SECRET, Some(OFF)), OFF.to_vec()),
            (hold_head(OWNER_KEY, SECRET, None), Vec::new()),
        ],
    );
    for (x, op) in a.iter().zip([
        S3OperationId::PutObjectLegalHold,
        S3OperationId::GetObjectLegalHold,
        S3OperationId::PutObjectLegalHold,
        S3OperationId::GetObjectLegalHold,
    ]) {
        assert_eq!(
            (x.response.status, x.stage, x.op),
            (200, Stage::Served, Some(op)),
            "PRESERVE the owner's {op:?}: got {:?} {}",
            x.code.name(),
            s3_code(x)
        );
    }
    assert!(a[0].response.body.is_empty() && a[2].response.body.is_empty());
    let body = |x: &Answer| String::from_utf8(x.response.body.clone()).unwrap();
    assert!(
        body(&a[1]).contains("<Status>ON</Status>"),
        "{}",
        body(&a[1])
    );
    assert!(
        body(&a[3]).contains("<Status>OFF</Status>"),
        "{}",
        body(&a[3])
    );
    assert_eq!(
        seen.iter()
            .map(|t| (t.op, t.legal_hold))
            .collect::<Vec<_>>(),
        vec![
            (px::METADATA_OP_PUT_LEGAL_HOLD, px::LEGAL_HOLD_ON),
            (px::METADATA_OP_GET_LEGAL_HOLD, 0),
            (px::METADATA_OP_PUT_LEGAL_HOLD, px::LEGAL_HOLD_OFF),
            (px::METADATA_OP_GET_LEGAL_HOLD, 0),
        ]
    );
    for t in &seen {
        assert_eq!(t.key, b"k");
        assert!(t.tags.is_empty());
        assert_eq!(t.generation, seen[0].generation, "the resolved generation");
    }
    assert_eq!(resolve_calls(&d), 4, "one ResolveRead each");
    for op in [
        S3OperationId::PutObjectLegalHold,
        S3OperationId::GetObjectLegalHold,
    ] {
        assert!(!crate::pipeline::authz::policy_cacheable(op), "{op:?}");
    }
}

/// DENY, none of them dispatched: a principal that does not own the bucket (`403`, PUT and GET), the owner's key
/// restricted to `s3:GetObject` (`403`: the hold is its own action) and a document that is not `ON`/`OFF` (`400
/// MalformedXML`, before the version is resolved). PRESERVE on the same session: the owner's hold still dispatches.
#[test]
fn ct_s3_50_a_legal_hold_is_refused_for_another_principal_a_restricted_key_or_a_bad_document() {
    let bad: &[u8] = b"<LegalHold><Status>on</Status></LegalHold>";
    let (a, seen, d) = run(
        "p-hold-deny",
        vec![
            (hold_head(OTHER_KEY, OTHER_SECRET, Some(ON)), ON.to_vec()),
            (hold_head(OTHER_KEY, OTHER_SECRET, None), Vec::new()),
            (hold_head(GET_ONLY_KEY, SECRET, Some(ON)), ON.to_vec()),
            (hold_head(OWNER_KEY, SECRET, Some(bad)), bad.to_vec()),
            (hold_head(OWNER_KEY, SECRET, Some(ON)), ON.to_vec()),
        ],
    );
    assert_refused(
        &a[0],
        403,
        "AccessDenied",
        "a non-owner's PutObjectLegalHold",
    );
    assert_refused(
        &a[1],
        403,
        "AccessDenied",
        "a non-owner's GetObjectLegalHold",
    );
    assert_refused(
        &a[2],
        403,
        "AccessDenied",
        "a GetObject-only key's PutObjectLegalHold",
    );
    assert_refused(&a[3], 400, "MalformedXML", "a lower-case status");
    assert_eq!(
        resolve_calls(&d),
        1,
        "only the PRESERVE request resolved: every refusal came before ResolveRead"
    );
    assert_eq!(
        (a[4].response.status, a[4].op),
        (200, Some(S3OperationId::PutObjectLegalHold)),
        "PRESERVE the owner, got {:?}",
        a[4].code.name()
    );
    assert_eq!(seen.len(), 1, "only the owner's hold was dispatched");
}

/// S3.5 slice 3b-i (SEAM-16 INV-EXT-27; the 3a review MED): GetObjectLegalHold reads a derived version, so its sources
/// are decided first. ALLOW: with sources the owner may read, the PUT and the GET are served, both dispatched. DENY:
/// with one source the owner may not read, the GET is 403 naming no source and never dispatched; the PUT, which reads
/// nothing of the version, is still served.
#[test]
fn s35_a_derived_versions_legal_hold_read_is_guarded() {
    let reqs = || {
        vec![
            (hold_head(OWNER_KEY, SECRET, Some(ON)), ON.to_vec()),
            (hold_head(OWNER_KEY, SECRET, None), Vec::new()),
        ]
    };
    let (a, seen, _) = run_on("lin3-hold", lineage_world(readable_sources()), reqs());
    for x in &a {
        assert_eq!(
            (x.response.status, x.stage),
            (200, Stage::Served),
            "ALLOW {:?}: got {:?}",
            x.op,
            x.code.name()
        );
    }
    assert_eq!(seen.len(), 2, "both dispatched");
    let (a, seen, _) = run_on("lin3-hold-deny", lineage_world(revoked_sources()), reqs());
    assert_eq!(
        (a[0].response.status, a[0].op),
        (200, Some(S3OperationId::PutObjectLegalHold)),
        "PRESERVE the PUT: got {:?}",
        a[0].code.name()
    );
    assert_lineage_denied_quietly(&a[1], "a derived version's GetObjectLegalHold");
    assert_eq!(seen.len(), 1, "only the PUT was dispatched");
}
