//! S4.19 T3 user grant: the user limits operations' checks ahead of any grant, read or write, the T2 event the change
//! commits and its 2xx. Security-relevant (who may change a user's grant, tenancy): each refusal is paired with its
//! allowed case.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_mgmt_api::dispatch::{PathParam, ScopeKind, ScopeRef};
use nv_stx_mgmt_api::scc::Origin;

use super::*;
use crate::scc_metadata::allowed;

const RID: [u8; 16] = [0x41; 16];
const PRINCIPAL: [u8; 16] = [0x5a; 16];
const TENANT: [u8; 16] = [0x61; 16];
const USER: [u8; 16] = [0x77; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
const PATCH: &str = r#"{"set":[{"dimension":"logical_total_bytes","ceiling":{"mode":"max","value":"1024"},"guaranteed":"0","burst":{"mode":"none"}}]}"#;

fn ns_text(b: u8) -> String {
    NamespaceId::from_bytes([b; 16]).unwrap().to_text()
}
fn user_text() -> String {
    PrincipalId::from_bytes(USER).unwrap().to_text()
}
fn body(entries: &[String]) -> Vec<u8> {
    let e: Vec<String> = entries
        .iter()
        .map(|n| format!(r#"{{"namespace_id":"{n}","limits":{PATCH}}}"#))
        .collect();
    format!(r#"{{"namespaces":[{}]}}"#, e.join(",")).into_bytes()
}
/// A user limits change as CP-023 sends it: `[tenant]`, the two path parameters, If-Match 0, one entry, fields 4, 9 and
/// 14 filled.
fn update_request() -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OP_USER_LIMITS_UPDATE.into(),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: TENANT.to_vec(),
        }],
        path_params: vec![
            PathParam {
                name: "tenant_id".into(),
                value: TenantId::from_bytes(TENANT).unwrap().to_text(),
            },
            PathParam {
                name: "user_id".into(),
                value: user_text(),
            },
        ],
        if_match: Some(0),
        body: body(&[ns_text(0x81)]),
        deadline_unix_ms: 1,
        principal: Some(dispatch::PrincipalContext {
            principal_id: PRINCIPAL.to_vec(),
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: TENANT.to_vec(),
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: vec![0x0c; 16],
            }),
        }),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: FP.to_vec(),
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: 3,
        ..Default::default()
    }
}

/// ALLOW: CP-023 under host method 0x0101 reaches both user limits operations. DENY: the agent's own dispatch and
/// another provider reach neither.
#[test]
fn s419_t3_the_allowlist_names_the_user_limits_operations_for_cp023_only() {
    let cp023 = Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    };
    let other = Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-005".into(),
        release_digest: [0xc2; 32],
    };
    for op in [OP_USER_LIMITS_GET, OP_USER_LIMITS_UPDATE] {
        assert!(allowed(&cp023, op), "{op}");
        assert!(!allowed(&other, op), "{op}");
        assert!(!allowed(&Origin::Host, op), "{op}");
    }
    assert!(!allowed(&cp023, "metadata.user_limits.update.x"));
}

/// ALLOW: one, two and exactly 64 (`MAX_USER_LIMITS_ENTRIES`) entries with canonical namespaces and well-formed
/// patches, in body order. DENY before anything is read: 65 entries, a duplicate namespace (adjacent or first and last),
/// zero entries and no `namespaces` are ONE `MGT_FIELD_INVALID` (whatever the namespaces are); a user-level `limits` is
/// `ERR_FEATURE_PLANNED`; an unknown key, a non-object body or a malformed patch `ADM_LIMIT_ENCODING_INVALID`. A
/// malformed `namespace_id` is held (`None`) and reported only after the caller's decision.
#[test]
fn s419_t3_the_body_is_checked_before_anything_is_read() {
    let one = parse_body(&body(&[ns_text(0x81)])).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(
        one[0].namespace,
        Some(NamespaceId::from_bytes([0x81; 16]).unwrap())
    );
    let two = parse_body(&body(&[ns_text(0x81), ns_text(0x82)])).unwrap();
    assert_eq!(
        two.iter().map(|e| e.namespace).collect::<Vec<_>>(),
        vec![
            Some(NamespaceId::from_bytes([0x81; 16]).unwrap()),
            Some(NamespaceId::from_bytes([0x82; 16]).unwrap())
        ]
    );
    let sixty_four: Vec<String> = (0x10..0x50u8).map(ns_text).collect();
    assert_eq!(sixty_four.len(), MAX_USER_LIMITS_ENTRIES);
    assert_eq!(parse_body(&body(&sixty_four)).unwrap().len(), 64);
    let sixty_five: Vec<String> = (0x10..=0x50u8).map(ns_text).collect();
    let sixty_five_unknown: Vec<String> = (0x90..=0xD0u8).map(ns_text).collect();
    assert_eq!(MAX_USER_LIMITS_ENTRIES, 64);
    for (why, b) in [
        ("65", body(&sixty_five)),
        ("65 unknown", body(&sixty_five_unknown)),
        ("duplicate", body(&[ns_text(0x81), ns_text(0x81)])),
        (
            "duplicate first and last",
            body(&[ns_text(0x81), ns_text(0x82), ns_text(0x83), ns_text(0x81)]),
        ),
        ("zero", br#"{"namespaces":[]}"#.to_vec()),
        ("no namespaces", br#"{}"#.to_vec()),
    ] {
        assert_eq!(parse_body(&b).err(), Some(mgt::MGT_FIELD_INVALID), "{why}");
    }
    let user_level = format!(r#"{{"limits":{PATCH},"namespaces":[]}}"#);
    assert_eq!(
        parse_body(user_level.as_bytes()).err(),
        Some(err::ERR_FEATURE_PLANNED)
    );
    for (why, b) in [
        ("unknown key", br#"{"namespaces":[],"x":1}"#.to_vec()),
        ("array body", b"[]".to_vec()),
        ("not json", b"{".to_vec()),
        (
            "bad patch",
            format!(
                r#"{{"namespaces":[{{"namespace_id":"{}","limits":{{}}}}]}}"#,
                ns_text(0x81)
            )
            .into_bytes(),
        ),
        (
            "extra entry key",
            format!(
                r#"{{"namespaces":[{{"namespace_id":"{}","limits":{PATCH},"x":1}}]}}"#,
                ns_text(0x81)
            )
            .into_bytes(),
        ),
    ] {
        assert_eq!(
            parse_body(&b).err(),
            Some(nv_stx_errors::adm::ADM_LIMIT_ENCODING_INVALID),
            "{why}"
        );
    }
    let held = parse_body(br#"{"namespaces":[{"namespace_id":"not-a-namespace","limits":{"set":[],"unset":["logical_total_bytes"]}}]}"#)
        .unwrap();
    assert_eq!(held[0].namespace, None);
}

/// ALLOW: CP-023's change with its tenant, user, If-Match and caller. DENY: a namespace chain, an extra or missing path
/// parameter or a query (malformed, a host defect); no field 4, 9 or 14; no If-Match; and an unparseable or
/// non-canonical `user_id`, which answers EXACTLY as an unknown user does (`ERR_CONCEALED_NOT_FOUND`).
#[test]
fn s419_t3_a_user_change_is_checked_before_any_grant() {
    let i = user_update_input(&update_request()).unwrap();
    assert_eq!((i.tenant.as_bytes(), i.user.as_bytes()), (&TENANT, &USER));
    assert_eq!((i.if_match, i.caller.principal_state_generation), (0, 3));
    type Mutation = fn(&mut DispatchRequest);
    let malformed: [(&str, Mutation); 6] = [
        ("namespace chain", |r| {
            r.target_chain.push(ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: vec![0x81; 16],
            });
        }),
        ("extra param", |r| {
            r.path_params.push(PathParam {
                name: "namespace_id".into(),
                value: "x".into(),
            });
        }),
        ("no user param", |r| r.path_params.truncate(1)),
        ("no principal", |r| r.principal = None),
        ("no idempotency", |r| r.idempotency = None),
        ("no principal state generation", |r| {
            r.principal_state_generation = 0;
        }),
    ];
    for (why, f) in malformed {
        let mut r = update_request();
        f(&mut r);
        assert_eq!(
            user_update_input(&r).err(),
            Some(err::ERR_MALFORMED_MESSAGE),
            "{why}"
        );
    }
    let mut r = update_request();
    r.if_match = None;
    assert_eq!(
        user_update_input(&r).err(),
        Some(err::ERR_PRECONDITION_REQUIRED)
    );
    for bad in ["not-a-user", "", "7777"] {
        let mut r = update_request();
        r.path_params[1].value = bad.into();
        assert_eq!(
            user_update_input(&r).err(),
            Some(err::ERR_CONCEALED_NOT_FOUND),
            "{bad:?}"
        );
    }
    let mut r = update_request();
    r.path_params[1].value = user_text().to_uppercase();
    if r.path_params[1].value != user_text() {
        assert_eq!(
            user_update_input(&r).err(),
            Some(err::ERR_CONCEALED_NOT_FOUND)
        );
    }
}

/// Unknown, malformed and another tenant's namespace (the kernel's concealed refusal) are ONE field error; a dependency
/// failure stays itself.
#[test]
fn s419_t3_a_namespace_refusal_is_one_field_error() {
    assert_eq!(
        field_error(err::ERR_CONCEALED_NOT_FOUND),
        mgt::MGT_FIELD_INVALID
    );
    assert_eq!(
        field_error(err::ERR_DEPENDENCY_UNAVAILABLE),
        err::ERR_DEPENDENCY_UNAVAILABLE
    );
    // the two field errors are byte-identical problem documents
    let a = problem(field_error(err::ERR_CONCEALED_NOT_FOUND), &RID);
    let b = problem(mgt::MGT_FIELD_INVALID, &RID);
    assert_eq!((a.status, a.body), (b.status, b.body));
}

fn change() -> UserGrantChange {
    UserGrantChange {
        namespace: NamespaceId::from_bytes([0x81; 16]).unwrap(),
        user: PrincipalId::from_bytes(USER).unwrap(),
        old_generation: 0,
        new_generation: 1,
        old: Vec::new(),
        new: vec![GrantAmount {
            dimension: 4,
            amount: LimitValue::Max(1024).to_bytes(),
        }],
    }
}
fn user_event() -> UserLimitsEvent {
    UserLimitsEvent {
        event_id: [0xae; 16],
        node: [0x1e; 16],
        boot_epoch: 2,
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        actor: PRINCIPAL,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xa7; 32]),
    }
}

/// The T2 event CP-019 appends: `mgt.tenant.limits_updated`, accepted by the SEAM-18 codec, action 126, in this
/// tenant's T2 stream, the target the user in the grant's namespace, the grant generations in field 16, the old and new
/// amounts in the diff, the root's grounds in field 18.
#[test]
fn s419_t3_the_t2_event_is_this_users_grant_event() {
    let ev = user_event().event(&change());
    let bytes = nv_stx_telemetry::audit::encode(&ev).unwrap();
    let d = nv_stx_telemetry::audit::decode(&bytes).unwrap();
    assert_eq!(d.kind().to_string(), "mgt.tenant.limits_updated");
    let e = d.event();
    assert_eq!(e.action, 126);
    let stream = e.stream.as_ref().unwrap();
    assert_eq!(stream.scope.as_ref().unwrap().tenant_id, TENANT);
    assert!(stream.scope.as_ref().unwrap().namespace_id.is_empty());
    let t = e.target.as_ref().unwrap();
    assert_eq!(
        (t.resource_kind.as_str(), t.resource_id.as_slice()),
        ("user", USER.as_slice())
    );
    assert_eq!(t.scope.as_ref().unwrap().namespace_id, vec![0x81; 16]);
    let r = e.revisions.as_ref().unwrap();
    assert_eq!((r.old_revision, r.new_revision), (0, 1));
    let diff: serde_json::Value =
        serde_json::from_str(&e.diff.as_ref().unwrap().redacted_json).unwrap();
    assert_eq!(diff["old"], serde_json::json!([]));
    assert_eq!(diff["new"][0]["dimension"], "logical_total_bytes");
    assert_eq!(diff["new"][0]["ceiling"]["value"], "1024");
    let p = e.effective_permissions.as_ref().unwrap();
    assert_eq!(
        (p.action.as_str(), p.decision.as_str()),
        ("mgmt:tenants.users.limits.update", "root")
    );
    let (draft, id) = user_event().draft(&change()).unwrap();
    assert_eq!((draft.len(), id), (bytes.len(), [0xae; 16]));
}

/// The 2xx of a committed change: the generation and a T2 AuditRef CP-023's `check_tenant_route_audit` accepts for this
/// tenant only (DENY: another tenant); a no-op carries no AuditRef; a refusal is its problem document.
#[test]
fn s419_t3_the_2xx_carries_this_tenants_t2_audit_ref() {
    let commit = nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap();
    let t = TenantId::from_bytes(TENANT).unwrap();
    let w = UserLimitsWritten {
        generation: 1,
        audit: Some((5, [0xae; 16])),
        replayed: false,
        entries: Vec::new(),
    };
    let r = user_limits_answer(Ok(w.clone()), t, &RID, commit);
    assert_eq!((r.status, r.etag_revision), (200, Some(1)));
    assert_eq!(dispatch::check_tenant_route_audit(&r, &TENANT), Ok(()));
    assert_eq!(
        dispatch::check_tenant_route_audit(&r, &[0x62; 16]),
        Err(dispatch::AuditRefusal::Scope)
    );
    let noop = user_limits_answer(Ok(UserLimitsWritten { audit: None, ..w }), t, &RID, commit);
    assert!(noop.audit_ref.is_empty());
    let refused = user_limits_answer(
        Err(nv_stx_errors::NvStxError::builder(nv_stx_errors::auz::AUZ_DENIED).build()),
        t,
        &RID,
        commit,
    );
    assert_eq!(refused.status, 403);
    assert!(refused.audit_ref.is_empty());
}

/// The GET view: per namespace, the grant generation, the enforced generation once Accepted, `pending`, the ceilings.
#[test]
fn s419_t3_the_view_lists_the_users_grants() {
    let g = UserGrantView {
        namespace: NamespaceId::from_bytes([0x81; 16]).unwrap(),
        generation: 2,
        state: GRANT_STATE_ACCEPTED,
        amounts: change().new,
    };
    let v: serde_json::Value = serde_json::from_slice(&user_view(
        TenantId::from_bytes(TENANT).unwrap(),
        PrincipalId::from_bytes(USER).unwrap(),
        &[g],
    ))
    .unwrap();
    assert_eq!(v["user_id"], user_text());
    let n = &v["namespaces"][0];
    assert_eq!(n["namespace_id"], ns_text(0x81));
    assert_eq!(
        (
            &n["grant_generation"],
            &n["enforced_generation"],
            &n["apply_state"]
        ),
        (
            &serde_json::json!("2"),
            &serde_json::json!("2"),
            &serde_json::json!("pending")
        )
    );
    assert_eq!(n["limits"][0]["ceiling"]["mode"], "max");
}

/// The route's constants are the registry's.
#[test]
fn s419_t3_user_limits_operation_and_action_are_the_registrys() {
    let row = nv_stx_mgmt_api::generated::routes::ROUTES
        .iter()
        .find(|r| r.operation.0 == USER_LIMITS_OPERATION)
        .unwrap();
    assert_eq!(row.audit_code.map(u32::from), Some(USER_LIMITS_ACTION));
    assert!(
        nv_stx_mgmt_api::generated::routes::ROUTES
            .iter()
            .any(|r| r.operation.0 == "tenants.users.limits.get")
    );
}

/// (nv-stx7's ruling 2, multi-namespace body) No namespace oracle: a body whose ONE bad entry is unknown, another
/// tenant's (both the kernel's concealed refusal) or malformed answers the SAME problem document (status, body, code)
/// whether that entry is first or last among valid ones; EVERY entry is checked in both orders (the same calls, no
/// short cut after the bad one), and the answer names no entry index. A field error wins over a dependency failure in
/// another entry in either order. ALLOW: all valid entries give each one's value, in order.
#[test]
fn s419_t3_one_bad_namespace_anywhere_is_one_identical_field_error() {
    const UNKNOWN: u8 = 0x91;
    const FOREIGN: u8 = 0x92;
    const DOWN: u8 = 0x93;
    // the kernel's live check as the dispatch sees it: this tenant's namespaces are 0x81..=0x84; an unknown and another
    // tenant's namespace are both not live under this tenant (concealed); DOWN's read fails
    let kernel = |calls: &mut Vec<u8>, n: NamespaceId| {
        let b = n.as_bytes()[0];
        calls.push(b);
        match b {
            0x81..=0x84 => Ok(b),
            UNKNOWN | FOREIGN => Err(err::ERR_CONCEALED_NOT_FOUND),
            DOWN => Err(err::ERR_DEPENDENCY_UNAVAILABLE),
            _ => Err(err::ERR_INTERNAL),
        }
    };
    let run = |texts: &[String]| {
        let entries = parse_body(&body(texts)).unwrap();
        let mut calls = Vec::new();
        let r = check_namespaces(&entries, |n| kernel(&mut calls, n));
        calls.sort_unstable();
        (r, calls)
    };
    let valid: Vec<String> = (0x81..=0x83u8).map(ns_text).collect();
    let with = |bad: &str, first: bool| {
        let mut v = valid.clone();
        if first {
            v.insert(0, bad.to_owned());
        } else {
            v.push(bad.to_owned());
        }
        v
    };
    let mut answers = Vec::new();
    for bad in [
        ns_text(UNKNOWN),
        ns_text(FOREIGN),
        "ns_not-a-namespace".to_owned(),
    ] {
        let (first, first_calls) = run(&with(&bad, true));
        let (last, last_calls) = run(&with(&bad, false));
        assert_eq!(first, Err(mgt::MGT_FIELD_INVALID), "{bad} first");
        assert_eq!(last, Err(mgt::MGT_FIELD_INVALID), "{bad} last");
        // every entry reached the kernel in both orders (a malformed one never does)
        assert_eq!(first_calls, last_calls, "{bad}");
        assert!(first_calls.starts_with(&[0x81, 0x82, 0x83]), "{bad}");
        for code in [first, last] {
            let p = problem(code.unwrap_err(), &RID);
            answers.push((p.status, p.body));
        }
    }
    assert!(
        answers.iter().all(|a| *a == answers[0]),
        "one identical answer"
    );
    // the body names no entry and no namespace
    let text = String::from_utf8(answers[0].1.clone()).unwrap();
    for needle in [
        ns_text(UNKNOWN),
        ns_text(FOREIGN),
        "index".to_owned(),
        "[3]".to_owned(),
    ] {
        assert!(!text.contains(&needle), "{needle} in {text}");
    }
    // a field error in any entry wins over another entry's dependency failure, in either order
    for texts in [
        vec![ns_text(DOWN), ns_text(FOREIGN)],
        vec![ns_text(FOREIGN), ns_text(DOWN)],
    ] {
        assert_eq!(run(&texts).0, Err(mgt::MGT_FIELD_INVALID));
    }
    // a dependency failure alone stays itself
    assert_eq!(
        run(&[ns_text(0x81), ns_text(DOWN)]).0,
        Err(err::ERR_DEPENDENCY_UNAVAILABLE)
    );
    // ALLOW: all valid, each entry's value in body order
    assert_eq!(
        run(&[ns_text(0x83), ns_text(0x81), ns_text(0x84)]).0,
        Ok(vec![0x83, 0x81, 0x84])
    );
}

/// The PATCH 2xx reports apply_state per namespace entry: each entry's grant generation, its enforced generation (the
/// grant's when installed, "0" while its install is pending) and `apply_state` `pending`, in body order, beside the
/// `LimitsWritten` fields of the changed grants' generation; the GET's per-namespace fields are computed the same way.
#[test]
fn s419_t3_the_2xx_reports_each_namespace_entry() {
    use nv_stx_cp_019_tikv_metadata::user_limits::UserEntryOutcome;
    let ns = |b| NamespaceId::from_bytes([b; 16]).unwrap();
    let w = UserLimitsWritten {
        generation: 3,
        audit: Some((9, [0xae; 16])),
        replayed: false,
        entries: vec![
            UserEntryOutcome {
                namespace: ns(0x81),
                generation: 3,
                installed: true,
            },
            UserEntryOutcome {
                namespace: ns(0x82),
                generation: 3,
                installed: false,
            },
        ],
    };
    let v: serde_json::Value = serde_json::from_slice(&user_written_body(&w)).unwrap();
    assert_eq!(v["configured_generation"], "3");
    let n = v["namespaces"].as_array().unwrap();
    assert_eq!(n.len(), 2);
    assert_eq!(
        (
            &n[0]["namespace_id"],
            &n[0]["grant_generation"],
            &n[0]["enforced_generation"],
            &n[0]["apply_state"]
        ),
        (
            &serde_json::json!(ns_text(0x81)),
            &serde_json::json!("3"),
            &serde_json::json!("3"),
            &serde_json::json!("pending")
        )
    );
    assert_eq!(
        (
            &n[1]["namespace_id"],
            &n[1]["enforced_generation"],
            &n[1]["apply_state"]
        ),
        (
            &serde_json::json!(ns_text(0x82)),
            &serde_json::json!("0"),
            &serde_json::json!("pending")
        )
    );
    // each entry says plainly whether its install happened (apply_state alone does not tell them apart)
    assert_eq!(
        (&n[0]["installed"], &n[1]["installed"]),
        (&serde_json::json!(true), &serde_json::json!(false))
    );
    assert_eq!(n[0].as_object().unwrap().len(), 5);
    let r = user_limits_answer(
        Ok(w),
        TenantId::from_bytes(TENANT).unwrap(),
        &RID,
        nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap(),
    );
    assert_eq!((r.status, r.etag_revision), (200, Some(3)));
}
