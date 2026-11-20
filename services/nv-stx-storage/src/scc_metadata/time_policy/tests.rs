//! SEAM-06 §3.15.5: the change's input checks and answers, before any grant (the evaluate, the kernel mints and the
//! recording CP-019 are driven end to end in `scc_session`'s `evaluate_system_tests::ttp`). Each refusal beside its
//! allowed case.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use nv_stx_metadata::records::time_state::TimePolicySource;
use nv_stx_mgmt_api::dispatch::{PathParam, PrincipalContext, ScopeRef};

use super::*;

const CLUSTER: [u8; 16] = [0x09; 16];

fn good() -> TimePolicy {
    TimePolicy::with_defaults(
        ["time.cloudflare.com", "nts.netnod.se"]
            .iter()
            .enumerate()
            .map(|(i, h)| TimePolicySource {
                id: format!("s{i}"),
                kind: TimeSourceKind::Nts as i32,
                endpoint_ref: format!("{h}:4460"),
                trust_anchor_ref: "file:/etc/ssl/certs/ca-certificates.crt".to_owned(),
            })
            .collect(),
    )
}

fn cluster() -> Option<nv_stx_types::id::ClusterId> {
    Some(nv_stx_types::id::ClusterId::from_bytes(CLUSTER).unwrap())
}

fn put(if_match: Option<u64>) -> DispatchRequest {
    DispatchRequest {
        request_id: vec![0x11; 16],
        operation: OP_TIME_POLICY_PUT.into(),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::System as i32,
            id: CLUSTER.to_vec(),
        }],
        if_match,
        body: nv_stx_metadata::records::publication::encode_body(&good()).unwrap(),
        principal: Some(PrincipalContext {
            principal_id: vec![0xA1; 16],
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: Vec::new(),
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: CLUSTER.to_vec(),
            }),
        }),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: vec![0xf1; 8],
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: 4,
        ..Default::default()
    }
}

/// ALLOW: a well-formed change is admitted with its cluster, caller, If-Match (0: no policy yet), policy and the bar's
/// counts. DENY before any grant: another cluster's system scope (concealed); a path parameter, a query, no field 4,
/// 9 or 14 or an undecodable body (`ERR_MALFORMED_MESSAGE`); no If-Match (`ERR_PRECONDITION_REQUIRED`).
#[test]
fn ttp_a_change_is_checked_before_any_grant() {
    let i = put_input(&put(Some(0)), cluster()).unwrap();
    assert_eq!(i.cluster.as_bytes(), &CLUSTER);
    assert_eq!(i.caller.principal.as_bytes(), &[0xA1; 16]);
    assert_eq!((i.expected_generation, i.policy.sources.len()), (0, 2));
    assert_eq!((i.bar.source_count, i.bar.operator_count), (2, 2));
    let mut r = put(Some(0));
    r.target_chain[0].id = vec![0x0a; 16];
    assert_eq!(
        put_input(&r, cluster()).unwrap_err(),
        (err::ERR_CONCEALED_NOT_FOUND, None)
    );
    type Mutation = fn(&mut DispatchRequest);
    let malformed: [(&str, Mutation); 6] = [
        ("a path parameter", |r| {
            r.path_params = vec![PathParam {
                name: "x".into(),
                value: "y".into(),
            }];
        }),
        ("a query", |r| {
            r.query = vec![PathParam {
                name: "x".into(),
                value: "y".into(),
            }];
        }),
        ("no principal", |r| r.principal = None),
        ("no idempotency", |r| r.idempotency = None),
        ("no generation", |r| r.principal_state_generation = 0),
        ("undecodable body", |r| r.body = vec![0xff; 3]),
    ];
    for (why, f) in malformed {
        let mut r = put(Some(0));
        f(&mut r);
        assert_eq!(
            put_input(&r, cluster()).unwrap_err(),
            (err::ERR_MALFORMED_MESSAGE, None),
            "{why}"
        );
    }
    assert_eq!(
        put_input(&put(None), cluster()).unwrap_err(),
        (err::ERR_PRECONDITION_REQUIRED, None)
    );
}

/// The answers: `Updated` is 200 at the new generation with an `AuditRef` CP-023's check accepts (the system stream,
/// head seq); `Unchanged` 200 with none; `Precondition` 412 naming the current generation; CP-019's own refusal passes
/// through. The record names the counts and generations only.
#[test]
fn ttp_the_answers_follow_cp019s_outcome() {
    let ev = PolicyEvent {
        event_id: [0xE7; 16],
        node: [0x1E; 16],
        boot_epoch: 2,
        actor: [0xA1; 16],
        request_id: [0x11; 16],
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xa7; 32]),
        bar: PolicyBar {
            source_count: 2,
            operator_count: 2,
        },
    };
    let id = [0x11; 16];
    let ok = updated_answer(
        Ok(PolicyUpdate::Updated {
            old_generation: 4,
            new_generation: 5,
            audit_seq: 9,
        }),
        good(),
        &ev,
        &id,
    );
    assert_eq!((ok.status, ok.etag_revision), (200, Some(5)));
    assert!(dispatch::check_system_audit(&ok).is_ok());
    let same = updated_answer(
        Ok(PolicyUpdate::Unchanged { generation: 4 }),
        good(),
        &ev,
        &id,
    );
    assert_eq!((same.status, same.etag_revision), (200, Some(4)));
    assert!(same.audit_ref.is_empty());
    let stale = updated_answer(
        Ok(PolicyUpdate::Precondition { current: 4 }),
        good(),
        &ev,
        &id,
    );
    assert_eq!(stale.status, 412);
    assert!(String::from_utf8_lossy(&stale.body).contains("current generation 4"));
    let full = updated_answer(
        Err(nv_stx_errors::tel::TEL_AUDIT_RESERVE_FULL),
        good(),
        &ev,
        &id,
    );
    assert_eq!(
        full,
        problem(nv_stx_errors::tel::TEL_AUDIT_RESERVE_FULL, &id)
    );
    assert!(nv_stx_telemetry::audit::encode(&ev.event(4, 5)).is_ok());
}

/// DENY by default: CP-023 under 0x0101 names both operations; the host, another provider and another host method
/// name neither.
#[test]
fn ttp_the_allowlist_names_the_time_policy_operations_for_cp023_only() {
    use crate::scc_metadata::allowed;
    let origin = |code: u32, provider: &str| Origin::Provider {
        code,
        provider: provider.into(),
        release_digest: [0xc2; 32],
    };
    let m = nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH;
    for op in [OP_TIME_POLICY_GET, OP_TIME_POLICY_PUT] {
        assert!(allowed(&origin(m, "cp-023"), op), "{op}");
        assert!(!allowed(&Origin::Host, op), "{op}");
        for (code, provider) in [
            (m, "cp-018"),
            (m, "cp-019"),
            (m, "cp-0230"),
            (m + 1, "cp-023"),
        ] {
            assert!(!allowed(&origin(code, provider), op), "{op} {provider}");
        }
    }
}
