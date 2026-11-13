//! S4.6 Object Lock slice 2 (route A): PutObjectRetention and GetObjectRetention end to end through the S3 front, over
//! a real session with an EXEC pool. The storage double decides each write with SEAM-06 §3.14.2's own
//! `evaluate_retention_change`, from the target it received (the bypass only as storage takes it, from
//! `bypass_governance`, which the lb sets only beside a `RETENTION_BYPASS` token), at a qualified time this test injects
//! (a test-build double, never product configuration), and answers its refusals with the codes object-io's
//! `refusal_code` uses.

use std::sync::Mutex;

use nv_stx_locks::retention::{
    Mode, Retention, RetentionAuthz, RetentionRefusal, evaluate_retention_change,
};
use nv_stx_locks::time::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_rpc::proto::{self, exec as px};
use prost::Message as _;

use super::*;

/// Every `Metadata` target storage received, in order.
type Seen = Arc<Mutex<Vec<px::MetadataTarget>>>;

/// The injected qualified "now": 10 November 2026, a 40 ms interval.
const NOW_MS: i64 = 1_794_268_800_000;
/// A date after it, and a later one, and one before it.
const FUTURE: &str = "2030-01-02T03:04:05Z";
const LATER: &str = "2031-01-02T03:04:05Z";
const PAST: &str = "2020-01-02T03:04:05Z";

fn now() -> QualifiedNow {
    QualifiedNow::new(
        UnixMillis::from_millis(NOW_MS),
        UnixMillis::from_millis(NOW_MS + 40),
        nv_stx_types::generation::TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(1).unwrap(),
        nv_stx_types::id::NodeId::from_bytes([7; 16]).unwrap(),
    )
    .unwrap()
}

/// object-io's `refusal_code` (`pipeline::retention`), which the lb does not link.
fn refusal_code(r: RetentionRefusal) -> nv_stx_errors::ErrorCode {
    use nv_stx_errors::lk;
    match r {
        RetentionRefusal::NotAuthorized => auz::AUZ_DENIED,
        RetentionRefusal::TimeUnqualified => lk::LK_TIME_UNQUALIFIED,
        RetentionRefusal::DateNotInFuture => lk::LK_RETAIN_UNTIL_NOT_FUTURE,
        RetentionRefusal::ComplianceImmutable => lk::LK_COMPLIANCE_IMMUTABLE,
        RetentionRefusal::BypassNotPermitted => lk::LK_BYPASS_NOT_PERMITTED,
        RetentionRefusal::RetentionActive => lk::LK_RETENTION_ACTIVE,
    }
}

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

fn failed(code: nv_stx_errors::ErrorCode) -> Vec<u8> {
    proto::ResponseEnvelope {
        status: nv_stx_rpc::status::RpcStatus::Failed.to_wire(),
        error: Some(NvStxError::builder(code).build().to_status().into()),
        required: None,
        body: None,
    }
    .encode_to_vec()
}

/// [`Script::meta`] answering the EXEC service: `ReserveCredits` gets SEAM-08's golden grant; a `PUT_RETENTION` is
/// recorded and decided by `evaluate_retention_change` against the retention held (none at first); a `GET_RETENTION`
/// answers it; any other EXEC request is refused `ERR_UNSUPPORTED`. META requests go to the double.
fn retention_script(s: &StorageId, d: &Arc<Double>, seen: Seen) -> Script {
    let d = Arc::clone(d);
    let held: Arc<Mutex<Option<Retention>>> = Arc::default();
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
                    if t.op == px::METADATA_OP_PUT_RETENTION =>
                {
                    let generation = t.generation.clone();
                    let new = match t.retention_mode {
                        px::RETENTION_MODE_GOVERNANCE => Some(Mode::Governance),
                        px::RETENTION_MODE_COMPLIANCE => Some(Mode::Compliance),
                        _ => None,
                    }
                    .map(|mode| Retention {
                        mode,
                        retain_until: UnixMillis::from_millis(t.retain_until_ms),
                    });
                    // storage's admission: the bypass only beside RETENTION_BYPASS (lb sets the flag only then)
                    let authz = RetentionAuthz {
                        may_put_retention: true,
                        may_bypass_governance: t.bypass_governance,
                        bypass_header: t.bypass_governance,
                    };
                    seen.lock().unwrap().push(t);
                    let mut cur = held.lock().unwrap();
                    match evaluate_retention_change(cur.as_ref(), new.as_ref(), &authz, Ok(&now()))
                    {
                        Ok(r) => {
                            *cur = r;
                            ok(px::outcome::Kind::Committed(px::CommittedOutcome {
                                internal_generation: generation,
                                public_version_id: Vec::new(),
                                etag: Vec::new(),
                                commit_id: vec![0x7E; 16],
                                delete_marker: false,
                            }))
                        }
                        Err(r) => failed(refusal_code(r)),
                    }
                }
                (_, Some(px::target_identity::Kind::Metadata(t)))
                    if t.op == px::METADATA_OP_GET_RETENTION =>
                {
                    let generation = t.generation.clone();
                    seen.lock().unwrap().push(t);
                    let (mode, retain_until_ms) = match *held.lock().unwrap() {
                        None => (px::RETENTION_MODE_NONE, 0),
                        Some(r) => (
                            match r.mode {
                                Mode::Governance => px::RETENTION_MODE_GOVERNANCE,
                                Mode::Compliance => px::RETENTION_MODE_COMPLIANCE,
                            },
                            r.retain_until.as_millis(),
                        ),
                    };
                    ok(px::outcome::Kind::Retention(px::RetentionDone {
                        internal_generation: generation,
                        mode,
                        retain_until_ms,
                    }))
                }
                _ => failed(err::ERR_UNSUPPORTED),
            }
        },
    ));
    sc
}

/// A `Retention` document.
fn doc(mode: &str, until: &str) -> Vec<u8> {
    format!(
        "<Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Mode>{mode}</Mode>\
         <RetainUntilDate>{until}</RetainUntilDate></Retention>"
    )
    .into_bytes()
}

/// A signed PutObjectRetention of `body` for `/own/k` (with the bypass header when `bypass`), or with `None` a
/// GetObjectRetention.
fn ret_head(body: Option<&[u8]>, bypass: bool) -> Vec<u8> {
    match body {
        Some(b) => {
            let len = b.len().to_string();
            let mut headers = vec![("content-length", len.as_str())];
            if bypass {
                headers.push(("x-amz-bypass-governance-retention", "true"));
            }
            signed_query_at(
                "PUT",
                NAME,
                "/own/k",
                "retention",
                &headers,
                OWNER_KEY,
                SECRET,
                0,
            )
        }
        None => signed_query_at(
            "GET",
            NAME,
            "/own/k",
            "retention",
            &[],
            OWNER_KEY,
            SECRET,
            0,
        ),
    }
}

/// Runs each `(head, body)` through one pipeline over `d` with an EXEC pool over one real session, in order.
fn run(
    tag: &str,
    d: Double,
    reqs: Vec<(Vec<u8>, Vec<u8>)>,
) -> (Vec<Answer>, Vec<px::MetadataTarget>) {
    let d = Arc::new(d);
    let seen: Seen = Arc::default();
    let (c, storage) = case(tag);
    let sc = retention_script(&storage, &d, Arc::clone(&seen));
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
    (answers, seen)
}

fn put(body: &[u8], bypass: bool) -> (Vec<u8>, Vec<u8>) {
    (ret_head(Some(body), bypass), body.to_vec())
}

fn get() -> (Vec<u8>, Vec<u8>) {
    (ret_head(None, false), Vec::new())
}

fn served(a: &Answer, what: &str) {
    assert_eq!(
        (a.response.status, a.stage),
        (200, Stage::Served),
        "{what}: got {:?} {}",
        a.code.name(),
        s3_code(a)
    );
}

fn refused(a: &Answer, status: u16, code: nv_stx_errors::ErrorCode, what: &str) {
    assert_eq!(
        (a.response.status, a.code.error()),
        (status, Some(code)),
        "{what}: got {:?} {}",
        a.code.name(),
        s3_code(a)
    );
}

/// The owner, owner-only authorization (no provider can grant the bypass). ALLOW: GetObjectRetention of a version
/// with none is `404 NoSuchObjectLockConfiguration`; GOVERNANCE until 2030 is set (200), read back (the document), and
/// extended to 2031; COMPLIANCE until 2031 is set. DENY: a past date is refused (`LK_RETAIN_UNTIL_NOT_FUTURE`);
/// COMPLIANCE cannot be shortened nor removed (`LK_COMPLIANCE_IMMUTABLE`); and a GOVERNANCE weakening with the bypass
/// header is `403`, because owner-only never allows `s3:BypassGovernanceRetention`, so the lb never sets
/// `bypass_governance` and storage sees neither permission nor header (`LK_RETENTION_ACTIVE`: the header is read once
/// in CP-021 and never reaches storage on its own, the SEAM-14 owner's condition 1).
#[test]
fn ct_s3_51_retention_through_the_s3_front_with_owner_only_authorization() {
    let (a, seen) = run(
        "p-ret-owner",
        world().serving_plan(),
        vec![
            get(),
            put(&doc("GOVERNANCE", PAST), false),
            put(&doc("GOVERNANCE", FUTURE), false),
            get(),
            put(&doc("GOVERNANCE", LATER), false),
            put(&doc("GOVERNANCE", FUTURE), true),
            put(&doc("COMPLIANCE", LATER), false),
            put(&doc("COMPLIANCE", FUTURE), false),
            put(b"<Retention></Retention>", true),
            get(),
        ],
    );
    use nv_stx_errors::lk;
    assert_eq!(
        (a[0].response.status, s3_code(&a[0]).as_str()),
        (404, "NoSuchObjectLockConfiguration"),
        "no retention yet"
    );
    refused(
        &a[1],
        400,
        lk::LK_RETAIN_UNTIL_NOT_FUTURE,
        "DENY a past date",
    );
    served(&a[2], "ALLOW set GOVERNANCE");
    served(&a[3], "ALLOW read it back");
    let body = String::from_utf8(a[3].response.body.clone()).unwrap();
    assert!(
        body.contains(
            "<Mode>GOVERNANCE</Mode><RetainUntilDate>2030-01-02T03:04:05.000Z</RetainUntilDate>"
        ),
        "{body}"
    );
    served(&a[4], "ALLOW extend GOVERNANCE");
    refused(
        &a[5],
        403,
        lk::LK_RETENTION_ACTIVE,
        "DENY a GOVERNANCE weakening with the header but no permission",
    );
    served(&a[6], "ALLOW raise to COMPLIANCE");
    refused(
        &a[7],
        403,
        lk::LK_COMPLIANCE_IMMUTABLE,
        "DENY shortening COMPLIANCE",
    );
    refused(
        &a[8],
        403,
        lk::LK_COMPLIANCE_IMMUTABLE,
        "DENY removing COMPLIANCE, header or not",
    );
    served(&a[9], "the COMPLIANCE retention stands");
    assert!(
        String::from_utf8(a[9].response.body.clone())
            .unwrap()
            .contains("<Mode>COMPLIANCE</Mode>")
    );
    // the header alone never reached storage as a bypass: owner-only denied the second decision
    assert!(seen.iter().all(|t| !t.bypass_governance), "{seen:?}");
}

/// CP-018 with a bucket policy granting the owner `s3:BypassGovernanceRetention`. ALLOW: with the header, the second
/// decision allows the bypass, the token carries `RETENTION_BYPASS` (storage's double admits `bypass_governance` only so),
/// and a GOVERNANCE retention is shortened and then removed. DENY on the same fixture: the same weakening without the
/// header is refused `LK_RETENTION_ACTIVE` and storage never sees a bypass.
#[test]
fn ct_s3_51_a_governance_weakening_needs_the_permission_and_the_header() {
    assert!(authz::admit_cp018(double::cp018_release()));
    let owner = nv_stx_types::id::PrincipalId::from_bytes(OWNER)
        .unwrap()
        .to_text();
    let policy = format!(
        r#"{{"version":"nv-stx-bucket-policy/1","statements":[{{"effect":"allow","principals":[{{"principal":"{owner}"}}],"actions":["s3:BypassGovernanceRetention"],"resources":[{{"prefix":""}}]}}]}}"#
    )
    .into_bytes();
    let mut w = world();
    w.selection = Sel::Cp018;
    w.policy_document = Some(policy);
    let (a, seen) = run(
        "p-ret-bypass",
        w.serving_plan(),
        vec![
            put(&doc("GOVERNANCE", LATER), false),
            put(&doc("GOVERNANCE", FUTURE), false),
            put(&doc("GOVERNANCE", FUTURE), true),
            put(b"<Retention></Retention>", true),
            get(),
        ],
    );
    use nv_stx_errors::lk;
    served(&a[0], "ALLOW set GOVERNANCE");
    refused(
        &a[1],
        403,
        lk::LK_RETENTION_ACTIVE,
        "DENY a weakening without the header",
    );
    served(&a[2], "ALLOW shorten with permission and header");
    served(&a[3], "ALLOW remove with permission and header");
    assert_eq!(a[4].response.status, 404, "removed");
    assert_eq!(
        seen.iter()
            .map(|t| (t.op, t.bypass_governance))
            .collect::<Vec<_>>(),
        vec![
            (px::METADATA_OP_PUT_RETENTION, false),
            (px::METADATA_OP_PUT_RETENTION, false),
            (px::METADATA_OP_PUT_RETENTION, true),
            (px::METADATA_OP_PUT_RETENTION, true),
            (px::METADATA_OP_GET_RETENTION, false),
        ]
    );
}

/// The token ops a PutObjectRetention asks K2 for: `RETENTION`, plus `RETENTION_BYPASS` only for an allowed bypass.
#[test]
fn the_bypass_bit_is_asked_only_for_an_allowed_bypass() {
    use nv_stx_auth::capability::CapOps;
    assert_eq!(super::retention::put_ops(false), CapOps::RETENTION);
    assert_eq!(
        super::retention::put_ops(true),
        CapOps::RETENTION.with(CapOps::RETENTION_BYPASS)
    );
}

/// S3.5 slice 3b-i (SEAM-16 INV-EXT-27; the 3a review MED): GetObjectRetention reads a derived version, so its sources
/// are decided first. ALLOW: with sources the owner may read, GOVERNANCE is set and read back, both dispatched. DENY:
/// with one source the owner may not read, the read is 403 `EXT_LINEAGE_DENIED` naming no source and never dispatched;
/// the PUT, which reads nothing of the version, is still served.
#[test]
fn s35_a_derived_versions_retention_read_is_guarded() {
    let reqs = || vec![put(&doc("GOVERNANCE", FUTURE), false), get()];
    let (a, seen) = run("lin3-ret", lineage_world(readable_sources()), reqs());
    served(&a[0], "ALLOW the PUT");
    served(&a[1], "ALLOW the read");
    assert_eq!(seen.len(), 2, "both dispatched");
    let (a, seen) = run("lin3-ret-deny", lineage_world(revoked_sources()), reqs());
    served(&a[0], "PRESERVE the PUT");
    refused(
        &a[1],
        403,
        nv_stx_errors::ext::EXT_LINEAGE_DENIED,
        "a derived version's GetObjectRetention",
    );
    assert_lineage_denied_quietly(&a[1], "a derived version's GetObjectRetention");
    assert_eq!(seen.len(), 1, "only the PUT was dispatched");
}
