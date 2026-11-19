//! S5.8 slice 2 part E: CP-023's `PUT S/ingress-groups/{ingress_group_id}` route (`system.ingress_groups.update`),
//! over a stand-in CP-019. Security-relevant (who may change the cluster's ingress desired state, and that nothing is
//! acknowledged without its audit event): each refusal sits beside its allowed case.
//!
//! - ALLOW: a system principal's well-formed PUT forwards `metadata.ingress_group.put` with the group as its 0x0340
//!   body (IngressRevision placeholder 1, server-owned), field 5 as sent (`0` create-only or the record revision), the
//!   dispatch's chain, parameter and fields 4, 9 and 14, and no field 3; CP-019's 200 with the system stream's T2
//!   reference answers the stored group's JSON with its new IngressRevision and ETag, the reference passed through.
//! - DENY before anything is sent: a tenant principal (`AUZ_DENIED`), no field 9 or 14 (`ERR_MALFORMED_MESSAGE`), no
//!   If-Match (`ERR_PRECONDITION_REQUIRED`), a query, a body field refused by path (never its value), an unrenderable
//!   group (`NET_FRONTEND_RENDER_INVALID`).
//! - Never a 2xx without its audit event: a 200 with no reference, or another stream's, a forward with no answer and a
//!   problem whose effect is unknown are `ERR_OUTCOME_UNKNOWN` naming the caller's idempotency record; a conflict passes
//!   through; nothing sent is `ERR_DEPENDENCY_UNAVAILABLE`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::super::{net_json, to_net, to_stored};
use super::*;

/// The SEAM-20 fingerprint of the request's key, as the agent binds it (field 9.1).
const FP: [u8; 8] = [0xf1; 8];

/// The PUT as the agent sends it: [`request`]'s system principal, chain and parameter, If-Match `expected`, field 9, and
/// slice 1's group as the JSON `get` emits (no `revision`, no `etag`).
fn put(expected: Option<u64>) -> DispatchRequest {
    let mut r = request(OP_UPDATE);
    r.if_match = expected;
    r.idempotency = Some(dispatch::IdempotencyBinding {
        key_fingerprint: FP.to_vec(),
        binding_digest: vec![0xd1; 32],
        actor_key_digest: vec![0xa7; 32],
    });
    r.body = net_json(&to_net(&stored(GROUP)).unwrap())
        .to_string()
        .into_bytes();
    r
}

/// An encoded SEAM-18 T2 `AuditRef` at head seq 3 in `scope`.
fn t2(scope: nv_stx_telemetry::audit::proto::TelemetryScope) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, AuditStreamRef, HeadPosition, StreamKind, audit_ref::Position,
    };
    prost::Message::encode_to_vec(&AuditRef {
        stream: Some(AuditStreamRef {
            scope: Some(scope),
            stream_kind: StreamKind::T2 as i32,
            partition: vec![0, 0],
        }),
        event_id: vec![0xae; 16],
        position: Some(Position::Head(HeadPosition { seq: 3 })),
    })
}

fn system_t2() -> Vec<u8> {
    t2(nv_stx_telemetry::audit::proto::TelemetryScope {
        kind: nv_stx_telemetry::audit::proto::ScopeKind::System as i32,
        ..Default::default()
    })
}

/// CP-019's 200 for the stored group at IngressRevision 10, record revision 5, with `audit_ref`.
fn written(audit_ref: Vec<u8>) -> Forwarded {
    let mut g = stored(GROUP);
    g.revision = 10;
    Forwarded::Answered(DispatchResponse {
        status: 200,
        body: nv_stx_metadata::records::publication::encode_body(&g).unwrap(),
        etag_revision: Some(5),
        audit_ref,
    })
}

/// ALLOW (module docs): a replace at record revision 4 and a create-only `0`.
#[test]
fn s58w_f_allow_a_put_forwards_the_group_and_answers_it_as_stored() {
    for expected in [4, 0] {
        let fwd = Fwd::answering(written(system_t2()));
        let r = route(&put(Some(expected)), &fwd);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        assert_eq!(r.etag_revision, Some(5));
        assert_eq!(r.audit_ref, system_t2(), "the T2 reference passes through");
        let j = json(&r);
        assert_eq!(
            j["revision"], "10",
            "the stored IngressRevision, the server's"
        );
        assert_eq!(j["etag"], "\"r5\"");
        assert_eq!(j["group_id"], ig_text(GROUP).as_str());
        let seen = fwd.seen.borrow();
        let [inner] = seen.as_slice() else {
            panic!("{}", seen.len())
        };
        assert_eq!(inner.operation, "metadata.ingress_group.put");
        assert_eq!(inner.if_match, Some(expected));
        assert_eq!(inner.request_id, RID.to_vec());
        assert_eq!(inner.target_chain, request(OP_UPDATE).target_chain);
        assert_eq!(
            inner.path_params,
            vec![param(PARAM_INGRESS_GROUP_ID, &ig_text(GROUP))]
        );
        assert_eq!(inner.principal, Some(principal(&[])));
        assert_eq!(inner.idempotency, put(None).idempotency);
        assert_eq!(inner.principal_state_generation, PSG);
        assert!(inner.authority.is_none() && inner.query.is_empty());
        let body: IngressGroup =
            nv_stx_metadata::records::publication::decode_body(&inner.body).unwrap();
        let mut want = stored(GROUP);
        want.revision = 1;
        assert_eq!(
            body, want,
            "the group as stored, its IngressRevision a placeholder"
        );
        assert_eq!(
            body,
            to_stored(&to_net(&stored(GROUP)).unwrap()),
            "to_stored inverts to_net"
        );
    }
}

/// DENY before anything is sent (module docs), each beside the same request with the field in place.
#[test]
fn s58w_f_deny_a_bad_put_before_any_forward() {
    type Edit = fn(&mut DispatchRequest);
    let cases: [(&str, Edit, &str); 7] = [
        (
            "tenant principal",
            |r| r.principal = Some(principal(&TENANT)),
            "AUZ_DENIED",
        ),
        (
            "no field 9",
            |r| r.idempotency = None,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "no field 14",
            |r| r.principal_state_generation = 0,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "no If-Match",
            |r| r.if_match = None,
            "ERR_PRECONDITION_REQUIRED",
        ),
        (
            "a query",
            |r| r.query = vec![param("x", "y")],
            "MGT_FIELD_INVALID",
        ),
        (
            "the server-owned revision",
            |r| r.body = br#"{"schema_version":1,"revision":"7"}"#.to_vec(),
            "MGT_FIELD_INVALID",
        ),
        (
            "no frontend",
            |r| {
                let mut g = to_net(&stored(GROUP)).unwrap();
                g.frontends.clear();
                r.body = net_json(&g).to_string().into_bytes();
            },
            "NET_FRONTEND_RENDER_INVALID",
        ),
    ];
    for (why, edit, code) in cases {
        let mut req = put(Some(4));
        edit(&mut req);
        let fwd = Fwd::answering(written(system_t2()));
        let r = route(&req, &fwd);
        assert_eq!(detail_code(&r), code, "{why}");
        assert_eq!(fwd.sent(), 0, "{why}: nothing sent");
    }
    // a field refusal names the path, never the value
    let mut req = put(Some(4));
    req.body = br#"{"schema_version":1,"secret_looking_field":"s3cr3t-value"}"#.to_vec();
    let r = route(&req, &Fwd::answering(written(system_t2())));
    let detail = json(&r)["detail"].as_str().unwrap_or_default().to_owned();
    assert!(detail.contains("secret_looking_field"), "{detail}");
    assert!(!detail.contains("s3cr3t-value"), "{detail}");
    // PRESERVE: the same request, every field in place, is sent once
    let fwd = Fwd::answering(written(system_t2()));
    assert_eq!(route(&put(Some(4)), &fwd).status, 200);
    assert_eq!(fwd.sent(), 1);
}

/// Never a 2xx without its audit event, and never a guess at an unknown effect (module docs).
#[test]
fn s58w_f_an_unproven_write_is_outcome_unknown_and_a_conflict_passes_through() {
    let tenant_t2 = t2(nv_stx_telemetry::audit::proto::TelemetryScope {
        kind: nv_stx_telemetry::audit::proto::ScopeKind::Tenant as i32,
        tenant_id: TENANT.to_vec(),
        ..Default::default()
    });
    // CP-019's ambiguous commit, as storage answers it (its CommitId to reconcile by)
    let unknown_effect = dispatch::problem_response_reconciled(
        md::MD_AMBIGUOUS_COMMIT,
        &RID,
        Some(nv_stx_errors::map::problem::ProblemReconcile {
            kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
            id: nv_stx_types::id::CommitId::from_bytes([0xc0; 16])
                .unwrap()
                .to_text(),
        }),
    )
    .unwrap();
    for (why, answer) in [
        ("no audit reference", written(Vec::new())),
        ("another stream's reference", written(tenant_t2)),
        ("no answer", Forwarded::Unknown),
        ("an unknown effect", Forwarded::Answered(unknown_effect)),
    ] {
        let r = route(&put(Some(4)), &Fwd::answering(answer));
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN", "{why}");
        let rec = &json(&r)["reconcile"];
        assert!(
            rec.is_object(),
            "{why}: the caller's idempotency record is named"
        );
    }
    let conflict = dispatch::problem_response(err::ERR_REVISION_CONFLICT, &RID).unwrap();
    let r = route(
        &put(Some(4)),
        &Fwd::answering(Forwarded::Answered(conflict.clone())),
    );
    assert_eq!(r, conflict);
    let r = route(&put(Some(4)), &Fwd::answering(Forwarded::NotSent));
    assert_eq!(detail_code(&r), "ERR_DEPENDENCY_UNAVAILABLE");
    // PRESERVE
    let r = route(&put(Some(4)), &Fwd::answering(written(system_t2())));
    assert_eq!(r.status, 200);
}
