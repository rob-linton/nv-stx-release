//! S4.18 T4-1c: CP-005's `namespaces.restores.create`, `.get` and `.abort` over a stand-in agent forward.
//! - ALLOW: the owner's create forwards one `metadata.restore.create` naming the policy, the selector, the mode and the
//!   anchor as hex DER, with the open dispatch's caller fields, and passes storage's 202 through with its audit
//!   reference; the get and abort forward one inner request naming the restore.
//! - DENY: a caller of another tenant gets the concealed 404 and nothing is forwarded (all three routes); a body over
//!   1024 bytes (before it is parsed), an unknown member, a malformed anchor, an unserved selector or flag: refused,
//!   nothing forwarded. A replay of the key with another body is storage's 409, passed through. A 2xx without this
//!   namespace's T1 audit reference, or a 202 naming no restore, is outcome unknown, never a success.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_backup::verify::P256_SPKI_PREFIX;
use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};

use super::*;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x81; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const PRINCIPAL: [u8; 16] = [0x5a; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x05];
const POLICY: [u8; 16] = [0xb1; 16];
const RD: [u8; 16] = [0xd1; 16];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

fn principal(home: [u8; 16]) -> dispatch::PrincipalContext {
    dispatch::PrincipalContext {
        principal_id: PRINCIPAL.to_vec(),
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: home.to_vec(),
        credential_id: vec![0x6c; 16],
        credential_generation: 1,
        authority: Some(cluster()),
    }
}

fn chain() -> Vec<ScopeRef> {
    vec![
        ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: TENANT.to_vec(),
        },
        ScopeRef {
            kind: ScopeKind::Namespace as i32,
            id: NS.to_vec(),
        },
    ]
}

fn policy_text() -> String {
    BackupPolicyId::from_bytes(POLICY).unwrap().to_text()
}

fn rd_text() -> String {
    RestoreId::from_bytes(RD).unwrap().to_text()
}

/// A generated P-256 SPKI DER (no key text is committed).
fn spki() -> Vec<u8> {
    let kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let mut der = P256_SPKI_PREFIX.to_vec();
    der.extend_from_slice(kp.public_key().as_ref());
    der
}

fn body_with(der: &[u8], selector: &str, extra: &str) -> String {
    format!(
        r#"{{"policy_id":"{}","selector":{selector},"target_mode":"replace","scope":"namespace","trust_anchor":"{}"{extra}}}"#,
        policy_text(),
        crate::trust_anchor::encode(der)
    )
}

/// The create's dispatch as the agent sends it.
fn create_request(body: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OPERATION_CREATE.into(),
        target_chain: chain(),
        body: body.as_bytes().to_vec(),
        deadline_unix_ms: dispatch::DEADLINE_NO_WALL_CLOCK,
        authority: Some(cluster()),
        principal: Some(principal(TENANT)),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: FP.to_vec(),
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: 7,
        ..DispatchRequest::default()
    }
}

/// The get's or abort's dispatch: field 6 names the restore; the get has no field 9.
fn restore_request(operation: &str, restore: &str) -> DispatchRequest {
    let mut r = DispatchRequest {
        operation: operation.into(),
        body: Vec::new(),
        path_params: vec![dispatch::PathParam {
            name: "restore_id".into(),
            value: restore.into(),
        }],
        ..create_request("")
    };
    if operation == OPERATION_GET {
        r.idempotency = None;
    }
    r
}

/// An encoded T1 `AuditRef` in namespace `(tenant, ns)`.
fn t1(tenant: [u8; 16], ns: [u8; 16]) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, AuditStreamRef, OutboxPosition, ScopeKind as Tel, StreamKind, TelemetryScope,
        audit_ref::Position,
    };
    prost::Message::encode_to_vec(&AuditRef {
        stream: Some(AuditStreamRef {
            scope: Some(TelemetryScope {
                kind: Tel::Namespace as i32,
                node_id: Vec::new(),
                tenant_id: tenant.to_vec(),
                namespace_id: ns.to_vec(),
            }),
            stream_kind: StreamKind::T1 as i32,
            partition: vec![0, 0],
        }),
        event_id: vec![0xae; 16],
        position: Some(Position::Outbox(OutboxPosition {
            partition: 0,
            commit_order: 9,
        })),
    })
}

fn planned_body() -> Vec<u8> {
    format!(r#"{{"restore_id":"{}","state":"planned"}}"#, rd_text()).into_bytes()
}

type Answer = Box<dyn Fn() -> Forwarded>;

/// A stand-in storage behind the agent: the inner requests it saw and its one answer.
struct Fwd {
    seen: RefCell<Vec<DispatchRequest>>,
    answer: Answer,
}

impl Fwd {
    fn new(answer: impl Fn() -> Forwarded + 'static) -> Self {
        Self {
            seen: RefCell::new(Vec::new()),
            answer: Box::new(answer),
        }
    }
}

impl MetadataForward for Fwd {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        self.seen.borrow_mut().push(inner.clone());
        (self.answer)()
    }
}

fn answered(status: u32, body: Vec<u8>, audit_ref: Vec<u8>) -> Forwarded {
    Forwarded::Answered(DispatchResponse {
        status,
        body,
        etag_revision: None,
        audit_ref,
    })
}

fn code_of(r: &DispatchResponse) -> String {
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    p["detail_code"]
        .as_str()
        .or_else(|| p["code"].as_str())
        .unwrap()
        .to_owned()
}

/// ALLOW (owner): one `metadata.restore.create` with the open dispatch's request ID, chain and fields 4, 9 and 14, no
/// field 3; the anchor travels as hex DER and its base64 text never; storage's 202 passes through with its audit
/// reference. Both selector forms are forwarded in their canonical form.
#[test]
fn allow_the_create_forwards_the_plan_request_and_passes_the_202_through() {
    let der = spki();
    for (selector, want) in [
        (r#"{"latest":{}}"#, serde_json::json!({ "latest": {} })),
        (r#"{"seq":"12"}"#, serde_json::json!({ "seq": "12" })),
    ] {
        let f = Fwd::new(|| answered(202, planned_body(), t1(TENANT, NS)));
        let body = body_with(&der, selector, r#","allow_unsealed":false"#);
        let req = create_request(&body);
        let r = create(&req, &f);
        assert_eq!(r.status, 202, "{selector}");
        assert_eq!(r.body, planned_body());
        assert_eq!(r.audit_ref, t1(TENANT, NS));
        let seen = f.seen.borrow();
        let [inner] = seen.as_slice() else {
            panic!("{}", seen.len())
        };
        assert_eq!(inner.operation, dispatch::OPERATION_RESTORE_CREATE);
        assert_eq!(
            (&inner.request_id, &inner.target_chain, &inner.principal),
            (&req.request_id, &req.target_chain, &req.principal)
        );
        assert_eq!(inner.idempotency, req.idempotency);
        assert_eq!(inner.principal_state_generation, 7);
        assert!(inner.authority.is_none());
        let b: serde_json::Value = serde_json::from_slice(&inner.body).unwrap();
        let der_hex: String = der.iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(
            b,
            serde_json::json!({
                "policy_id": policy_text(),
                "selector": want,
                "target_mode": "replace",
                "trust_anchor_der": der_hex,
            })
        );
        let text = crate::trust_anchor::encode(&der);
        assert!(!String::from_utf8_lossy(&inner.body).contains(&text));
    }
}

/// DENY (tenancy): a principal of another tenant gets the concealed 404 on all three routes, and nothing is forwarded.
#[test]
fn deny_a_foreign_tenant_is_concealed_and_nothing_is_forwarded() {
    let f = Fwd::new(|| answered(202, planned_body(), t1(TENANT, NS)));
    let mut c = create_request(&body_with(&spki(), r#"{"latest":{}}"#, ""));
    c.principal = Some(principal([0x62; 16]));
    assert_eq!(create(&c, &f).status, 404);
    for op in [OPERATION_GET, OPERATION_ABORT] {
        let mut g = restore_request(op, &rd_text());
        g.principal = Some(principal([0x62; 16]));
        let r = if op == OPERATION_GET {
            get(&g, &f)
        } else {
            abort(&g, &f)
        };
        assert_eq!(r.status, 404, "{op}");
    }
    assert!(f.seen.borrow().is_empty());
}

/// DENY (nv-stx3's condition (a)): a body over 1024 bytes is refused before it is parsed, even when it is valid JSON
/// with an unknown member that would otherwise be `MGT_FIELD_INVALID`; nothing is forwarded. ALLOW: exactly 1024 bytes
/// is parsed.
#[test]
fn deny_a_body_over_1024_bytes_is_refused_before_parse() {
    let f = Fwd::new(|| answered(202, planned_body(), t1(TENANT, NS)));
    // the body is `{...,"pad":"xxx"}`: grow the pad to the length wanted
    let base = body_with(&spki(), r#"{"latest":{}}"#, r#","pad":"PAD""#);
    let make = |len: usize| base.replace("PAD", &"x".repeat(len + 3 - base.len()));
    let over = make(dispatch::RESTORE_CREATE_MAX_BODY_BYTES + 1);
    assert_eq!(over.len(), 1025);
    let r = create(&create_request(&over), &f);
    assert_eq!(code_of(&r), "ERR_LIMIT_EXCEEDED");
    let at = make(dispatch::RESTORE_CREATE_MAX_BODY_BYTES);
    assert_eq!(at.len(), 1024);
    // at the bound the body is parsed: the unknown member is the refusal now
    assert_eq!(
        code_of(&create(&create_request(&at), &f)),
        "MGT_FIELD_INVALID"
    );
    assert!(f.seen.borrow().is_empty());
}

/// DENY: an unknown member, a missing member, a bad mode or seq, an unserved selector, scope or flag, a policy text of
/// another kind, a malformed anchor, a missing key or a malformed chain; nothing forwarded.
#[test]
fn deny_a_malformed_create_forwards_nothing() {
    let f = Fwd::new(|| answered(202, planned_body(), t1(TENANT, NS)));
    let der = spki();
    let latest = r#"{"latest":{}}"#;
    let cases: Vec<(String, &str)> = vec![
        (
            body_with(&der, latest, r#","force":true"#),
            "MGT_FIELD_INVALID",
        ),
        (body_with(&der, r#"{"seq":"0"}"#, ""), "MGT_FIELD_INVALID"),
        (body_with(&der, r#"{"seq":"01"}"#, ""), "MGT_FIELD_INVALID"),
        (body_with(&der, r#"{"seq":7}"#, ""), "MGT_FIELD_INVALID"),
        (
            body_with(&der, r#"{"latest":{"x":1}}"#, ""),
            "MGT_FIELD_INVALID",
        ),
        (
            body_with(&der, r#"{"at_or_before":"2026-01-01T00:00:00Z"}"#, ""),
            "ERR_FEATURE_PLANNED",
        ),
        (
            body_with(&der, latest, r#","allow_unsealed":true"#),
            "ERR_FEATURE_PLANNED",
        ),
        (
            body_with(&der, latest, "").replace("\"replace\"", "\"merge\""),
            "MGT_FIELD_INVALID",
        ),
        (
            body_with(&der, latest, "").replace("\"namespace\"", "\"bucket\""),
            "ERR_FEATURE_PLANNED",
        ),
        (
            body_with(&der, latest, "").replace(&policy_text(), &rd_text()),
            "not_found",
        ),
        (
            body_with(&der[..der.len() - 1], latest, ""),
            "DM_MALFORMED_ENCODING",
        ),
        (
            format!(r#"{{"policy_id":"{}"}}"#, policy_text()),
            "MGT_FIELD_INVALID",
        ),
    ];
    for (body, want) in cases {
        assert_eq!(code_of(&create(&create_request(&body), &f)), want, "{body}");
    }
    let mut keyless = create_request(&body_with(&der, latest, ""));
    keyless.idempotency = None;
    assert_eq!(code_of(&create(&keyless, &f)), "ERR_MALFORMED_MESSAGE");
    let mut short = create_request(&body_with(&der, latest, ""));
    short.target_chain.pop();
    assert_eq!(code_of(&create(&short, &f)), "ERR_MALFORMED_MESSAGE");
    assert!(f.seen.borrow().is_empty());
}

/// DENY (nv-stx3's condition (b)): a replay of the Idempotency-Key with another body is storage's 409
/// (`ERR_IDEMPOTENCY_KEY_REUSED`, CP-019 compares the binding digest the agent derived from the body), passed through
/// unchanged; so are the open-restore conflict and the concealed 404.
#[test]
fn deny_storages_refusals_pass_through_the_key_reuse_409_included() {
    for code in [
        err::ERR_IDEMPOTENCY_KEY_REUSED,
        nv_stx_errors::bak::BAK_RESTORE_STATE_CONFLICT,
        err::ERR_CONCEALED_NOT_FOUND,
        err::ERR_DEPENDENCY_UNAVAILABLE,
    ] {
        let f =
            Fwd::new(move || Forwarded::Answered(dispatch::problem_response(code, &RID).unwrap()));
        let r = create(
            &create_request(&body_with(&spki(), r#"{"latest":{}}"#, "")),
            &f,
        );
        let want = dispatch::problem_response(code, &RID).unwrap();
        assert_eq!((r.status, r.body), (want.status, want.body), "{code}");
        if code == err::ERR_IDEMPOTENCY_KEY_REUSED {
            assert_eq!(r.status, 409);
        }
    }
}

/// DENY (INV-MGT-12): a create 202 or an abort 200 without this namespace's T1 audit reference, or a 202 naming no
/// restore, is outcome unknown; a forward with no answer is outcome unknown; one never sent is dependency unavailable.
#[test]
fn deny_a_mutation_2xx_without_its_audit_or_restore_is_outcome_unknown() {
    let cases: [(Answer, &str); 4] = [
        (
            Box::new(|| answered(202, planned_body(), t1(TENANT, [0x82; 16]))),
            "ERR_OUTCOME_UNKNOWN",
        ),
        (
            Box::new(|| answered(202, br#"{"state":"planned"}"#.to_vec(), t1(TENANT, NS))),
            "ERR_OUTCOME_UNKNOWN",
        ),
        (Box::new(|| Forwarded::Unknown), "ERR_OUTCOME_UNKNOWN"),
        (
            Box::new(|| Forwarded::NotSent),
            "ERR_DEPENDENCY_UNAVAILABLE",
        ),
    ];
    for (answer, want) in cases {
        let f = Fwd {
            seen: RefCell::new(Vec::new()),
            answer,
        };
        let r = create(
            &create_request(&body_with(&spki(), r#"{"latest":{}}"#, "")),
            &f,
        );
        assert_ne!(r.status, 202);
        assert_eq!(code_of(&r), want);
    }
    let f = Fwd::new(|| answered(200, br#"{"state":"aborted"}"#.to_vec(), Vec::new()));
    let r = abort(&restore_request(OPERATION_ABORT, &rd_text()), &f);
    assert_eq!(code_of(&r), "ERR_OUTCOME_UNKNOWN");
}

/// ALLOW: the get forwards one `metadata.restore.get` naming the restore, no field 9, and passes the 200 through; the
/// abort forwards one `metadata.restore.abort` with field 9 and passes its audited 200 through. DENY: a restore text of
/// another kind is the concealed 404 with nothing forwarded; a lost get answer is a retryable dependency failure.
#[test]
fn the_get_and_abort_forward_the_restore() {
    let body = br#"{"state":"planned"}"#.to_vec();
    let b2 = body.clone();
    let f = Fwd::new(move || answered(200, b2.clone(), Vec::new()));
    let r = get(&restore_request(OPERATION_GET, &rd_text()), &f);
    assert_eq!((r.status, &r.body), (200, &body));
    let a = Fwd::new(|| answered(200, br#"{"state":"aborted"}"#.to_vec(), t1(TENANT, NS)));
    let req = restore_request(OPERATION_ABORT, &rd_text());
    let r = abort(&req, &a);
    assert_eq!(r.status, 200);
    assert_eq!(r.audit_ref, t1(TENANT, NS));
    for (fwd, op, idem) in [
        (&f, dispatch::OPERATION_RESTORE_GET, None),
        (
            &a,
            dispatch::OPERATION_RESTORE_ABORT,
            req.idempotency.clone(),
        ),
    ] {
        let seen = fwd.seen.borrow();
        let [inner] = seen.as_slice() else {
            panic!("{op}: {}", seen.len())
        };
        assert_eq!(inner.operation, op);
        assert_eq!(inner.idempotency, idem);
        let b: serde_json::Value = serde_json::from_slice(&inner.body).unwrap();
        assert_eq!(b, serde_json::json!({ "restore_id": rd_text() }));
    }
    let none = Fwd::new(|| Forwarded::Unknown);
    assert_eq!(
        get(&restore_request(OPERATION_GET, &policy_text()), &none).status,
        404
    );
    assert_eq!(
        abort(&restore_request(OPERATION_ABORT, &policy_text()), &none).status,
        404
    );
    assert!(none.seen.borrow().is_empty());
    assert_eq!(
        code_of(&get(&restore_request(OPERATION_GET, &rd_text()), &none)),
        "ERR_DEPENDENCY_UNAVAILABLE"
    );
}

/// S4.18 T4-2 ALLOW: the validate forwards one `metadata.restore.validate` and the start one `metadata.restore.start`,
/// each with field 9 and `{restore_id}`, and passes its audited 200 or 202 through.
#[test]
fn s418_t42_the_validate_and_start_forward_the_restore() {
    for (op, inner_op, status) in [
        (
            OPERATION_VALIDATE,
            dispatch::OPERATION_RESTORE_VALIDATE,
            200,
        ),
        (OPERATION_START, dispatch::OPERATION_RESTORE_START, 202),
    ] {
        let f =
            Fwd::new(move || answered(status, br#"{"state":"staging"}"#.to_vec(), t1(TENANT, NS)));
        let req = restore_request(op, &rd_text());
        let r = if op == OPERATION_VALIDATE {
            validate(&req, &f)
        } else {
            start(&req, &f)
        };
        assert_eq!(r.status, status, "{op}");
        assert_eq!(r.audit_ref, t1(TENANT, NS));
        let seen = f.seen.borrow();
        let [inner] = seen.as_slice() else {
            panic!("{op}: {}", seen.len())
        };
        assert_eq!(inner.operation, inner_op);
        assert_eq!(inner.idempotency, req.idempotency);
        let b: serde_json::Value = serde_json::from_slice(&inner.body).unwrap();
        assert_eq!(b, serde_json::json!({ "restore_id": rd_text() }));
    }
}

/// S4.18 T4-2 DENY: a caller of another tenant and a restore text of another kind are the concealed 404, a missing key
/// is `ERR_MALFORMED_MESSAGE`, each with nothing forwarded; storage's 409 passes through; a 2xx without this
/// namespace's T1 audit reference, or no answer, is `ERR_OUTCOME_UNKNOWN`.
#[test]
fn s418_t42_validate_and_start_refusals() {
    let run = |op: &str, req: &DispatchRequest, f: &Fwd| {
        if op == OPERATION_VALIDATE {
            validate(req, f)
        } else {
            start(req, f)
        }
    };
    for (op, status) in [(OPERATION_VALIDATE, 200), (OPERATION_START, 202)] {
        let f = Fwd::new(move || answered(status, Vec::new(), t1(TENANT, NS)));
        let mut foreign = restore_request(op, &rd_text());
        foreign.principal = Some(principal([0x62; 16]));
        assert_eq!(run(op, &foreign, &f).status, 404, "{op}");
        assert_eq!(
            run(op, &restore_request(op, &policy_text()), &f).status,
            404,
            "{op}"
        );
        let mut keyless = restore_request(op, &rd_text());
        keyless.idempotency = None;
        assert_eq!(
            code_of(&run(op, &keyless, &f)),
            "ERR_MALFORMED_MESSAGE",
            "{op}"
        );
        assert!(f.seen.borrow().is_empty(), "{op}");
        // storage's refusal passes through unchanged
        let conflict = DispatchResponse {
            status: 409,
            body: br#"{"code":"state_conflict","detail_code":"BAK_RESTORE_STATE_CONFLICT"}"#
                .to_vec(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
        let c2 = conflict.clone();
        let f = Fwd::new(move || Forwarded::Answered(c2.clone()));
        let r = run(op, &restore_request(op, &rd_text()), &f);
        assert_eq!((r.status, &r.body), (409, &conflict.body), "{op}");
        // a 2xx of another namespace's audit, none, or no answer is never a success
        let cases: [(Answer, &str); 3] = [
            (
                Box::new(move || answered(status, Vec::new(), t1(TENANT, [0x82; 16]))),
                "ERR_OUTCOME_UNKNOWN",
            ),
            (
                Box::new(move || answered(status, Vec::new(), Vec::new())),
                "ERR_OUTCOME_UNKNOWN",
            ),
            (Box::new(|| Forwarded::Unknown), "ERR_OUTCOME_UNKNOWN"),
        ];
        for (answer, want) in cases {
            let f = Fwd {
                seen: RefCell::new(Vec::new()),
                answer,
            };
            let r = run(op, &restore_request(op, &rd_text()), &f);
            assert_ne!(r.status, status, "{op}");
            assert_eq!(code_of(&r), want, "{op}");
        }
    }
}
