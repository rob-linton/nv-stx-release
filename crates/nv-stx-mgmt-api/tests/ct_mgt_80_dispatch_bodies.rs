//! CT-MGT-80 (SEAM-17 §3.2.1, KMS 2e (ii-a1); the seam row is owed to the daily docs PR): the dispatch bodies
//! `DispatchRequest` / `DispatchResponse` against the golden fixtures laid by `tools/fixture-ref/mgmt_dispatch.py`
//! without a protobuf library, plus the size bounds the fixtures leave out.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use nv_stx_errors::err;
use nv_stx_mgmt_api::dispatch::{
    AuthorityKind, AuthorityScope, DispatchRefusal, DispatchRequest, DispatchResponse,
    IdempotencyBinding, MAX_PARAM_NAME_BYTES, MAX_PARAM_VALUE_BYTES, MAX_PARAMS,
    MAX_PATH_PARAM_VALUE_BYTES, MAX_PATH_PARAMS, MAX_REQUEST_BODY_BYTES, MAX_REQUEST_ENCODED_BYTES,
    MAX_RESPONSE_ENCODED_BYTES, ParamsBreach, ParamsField, PathParam, PrincipalContext,
    PrincipalKind, ScopeKind, ScopeRef, check_params, check_request, decode_request,
    decode_response, is_operation_name, params_breach, problem_response,
};
use prost::Message as _;

struct Case {
    name: String,
    op: String,
    ok: bool,
    bytes: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/rpc/fixtures/mgmt-dispatch/v1/cases.hex");
    let text = std::fs::read_to_string(path).unwrap();
    let mut out = Vec::new();
    for block in text.split("\n\n").filter(|b| b.contains("# name: ")) {
        let mut f: BTreeMap<&str, String> = BTreeMap::new();
        let mut hex = String::new();
        for line in block.lines() {
            if let Some(rest) = line.strip_prefix("# ") {
                if let Some((k, v)) = rest.split_once(": ") {
                    f.insert(k, v.to_string());
                }
            } else if line != "-" {
                hex.push_str(line.trim());
            }
        }
        let expect = f["expect"].clone();
        assert!(expect == "ok" || expect == "reject", "{expect}");
        out.push(Case {
            name: f["name"].clone(),
            op: f["op"].clone(),
            ok: expect == "ok",
            bytes: (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect(),
        });
    }
    out
}

fn rid() -> Vec<u8> {
    (0x41u8..=0x50).collect()
}

fn tenant() -> ScopeRef {
    ScopeRef {
        kind: ScopeKind::Tenant as i32,
        id: (0x61u8..=0x70).collect(),
    }
}

fn namespace() -> ScopeRef {
    ScopeRef {
        kind: ScopeKind::Namespace as i32,
        id: (0x81u8..=0x90).collect(),
    }
}

/// The reference's `request()` default, built here independently.
fn update() -> DispatchRequest {
    DispatchRequest {
        request_id: rid(),
        operation: "metadata.namespace_security_profile.update".into(),
        target_chain: vec![tenant(), namespace()],
        if_match: Some(7),
        body: br#"{"x":1}"#.to_vec(),
        deadline_unix_ms: 1_800_000_000_000,
        ..DispatchRequest::default()
    }
}

fn minimal() -> DispatchRequest {
    DispatchRequest {
        request_id: rid(),
        operation: "a.b".into(),
        target_chain: vec![],
        if_match: None,
        body: vec![],
        deadline_unix_ms: 1,
        ..DispatchRequest::default()
    }
}

/// The reference's cluster authority, `authority_body()`.
fn cluster() -> AuthorityScope {
    AuthorityScope {
        kind: AuthorityKind::Cluster as i32,
        id: (0x21u8..=0x30).collect(),
    }
}

/// The reference's `principal_body()` with `kind` and `home`.
fn principal(kind: PrincipalKind, home: Vec<u8>) -> PrincipalContext {
    PrincipalContext {
        principal_id: (0xA1u8..=0xB0).collect(),
        kind: kind as i32,
        home_tenant_id: home,
        credential_id: (0xC1u8..=0xD0).collect(),
        credential_generation: 3,
        authority: Some(cluster()),
    }
}

/// The reference's `BD_TEXT`: a plugin binding ID's text form, fake.
const BD_TEXT: &str = "bd_0123456789abcdefghjkmnpqrs";

fn param(name: &str, value: &str) -> PathParam {
    PathParam {
        name: name.into(),
        value: value.into(),
    }
}

fn binding() -> IdempotencyBinding {
    IdempotencyBinding {
        key_fingerprint: (0xE1u8..=0xE8).collect(),
        binding_digest: (0x01u8..=0x20).collect(),
        actor_key_digest: vec![],
    }
}

/// (S5.8 slice 1) The reference's `SYSTEM` case: `minimal()` with a `[System(cluster)]` chain, `ingress_group_id` and
/// `frontend=fe1`.
fn system() -> DispatchRequest {
    use nv_stx_mgmt_api::dispatch::PathParam;
    DispatchRequest {
        target_chain: vec![ScopeRef {
            kind: ScopeKind::System as i32,
            id: (0x21u8..=0x30).collect(),
        }],
        path_params: vec![PathParam {
            name: "ingress_group_id".into(),
            value: "ig_0123456789abcdefghjkmnpqrs".into(),
        }],
        query: vec![PathParam {
            name: "frontend".into(),
            value: "fe1".into(),
        }],
        ..minimal()
    }
}

fn expected_request(name: &str) -> DispatchRequest {
    use nv_stx_mgmt_api::dispatch::PathParam;
    let p = |n: &str, v: &str| PathParam {
        name: n.into(),
        value: v.into(),
    };
    match name {
        "req-system-params" => system(),
        "req-path-params-8" => DispatchRequest {
            path_params: (0..7)
                .map(|i| p(&format!("p{i}"), &"!~".repeat(64)))
                .chain([p(&format!("a{}", "_".repeat(63)), "x")])
                .collect(),
            ..system()
        },
        "req-query-16" => DispatchRequest {
            query: std::iter::repeat_n(p("q", ""), 15)
                .chain([p(&"n".repeat(64), &"v".repeat(1024))])
                .collect(),
            ..system()
        },
        "req-update" => update(),
        "req-minimal" | "req-unknown-fields" => minimal(),
        "req-if-match-zero" => DispatchRequest {
            if_match: Some(0),
            ..update()
        },
        "req-op-128" => DispatchRequest {
            operation: format!("a.{}", "b".repeat(126)),
            ..update()
        },
        "req-chain-8" => DispatchRequest {
            target_chain: vec![tenant(); 8],
            ..update()
        },
        // S4.18 B3a: field 6, one path parameter outside the chain
        "req-path-params" => DispatchRequest {
            path_params: vec![nv_stx_mgmt_api::dispatch::PathParam {
                name: "policy_id".into(),
                value: "bp_01h00000000000000000000000".into(),
            }],
            ..update()
        },
        "req-caller" => DispatchRequest {
            authority: Some(cluster()),
            principal: Some(principal(PrincipalKind::LocalUser, tenant().id)),
            idempotency: Some(binding()),
            ..update()
        },
        "req-idem-actor-key-digest" => DispatchRequest {
            authority: Some(cluster()),
            principal: Some(principal(PrincipalKind::LocalUser, tenant().id)),
            idempotency: Some(IdempotencyBinding {
                actor_key_digest: (0x31u8..=0x50).collect(),
                ..binding()
            }),
            ..update()
        },
        "req-principal-state-generation" => DispatchRequest {
            authority: Some(cluster()),
            principal: Some(principal(PrincipalKind::LocalUser, tenant().id)),
            idempotency: Some(binding()),
            principal_state_generation: 5,
            ..update()
        },
        "req-caller-inner-hop" => DispatchRequest {
            principal: Some(principal(PrincipalKind::ServiceAccount, vec![])),
            idempotency: Some(binding()),
            ..update()
        },
        "req-path-param" => DispatchRequest {
            path_params: vec![param("plugin_binding_id", BD_TEXT)],
            ..update()
        },
        "req-query-free-form" => DispatchRequest {
            query: vec![param("Q-1", ""), param("Q-1", "a b/c")],
            ..update()
        },
        other => panic!("no expected request for {other}"),
    }
}

fn expected_request_refusal(name: &str) -> DispatchRefusal {
    match name {
        "req-no-request-id" | "req-request-id-15" | "req-request-id-zero" => {
            DispatchRefusal::RequestId
        }
        "req-op-empty"
        | "req-op-one-segment"
        | "req-op-upper"
        | "req-op-empty-segment"
        | "req-op-dash"
        | "req-op-129" => DispatchRefusal::Operation,
        "req-chain-kind-0" | "req-chain-kind-9" | "req-chain-id-15" | "req-chain-id-zero"
        | "req-chain-9" | "req-chain-kind-3" => DispatchRefusal::TargetChain,
        "req-path-params-9"
        | "req-path-param-name-digit"
        | "req-path-param-name-65"
        | "req-path-param-control"
        | "req-path-param-129"
        | "req-query-17"
        | "req-query-name-empty"
        | "req-query-name-65"
        | "req-query-value-1025" => DispatchRefusal::PathParams,
        "req-deadline-zero" => DispatchRefusal::Deadline,
        "req-path-param-repeated"
        | "req-path-param-name-upper"
        | "req-path-param-value-slash"
        | "req-path-param-empty-value" => DispatchRefusal::PathParams,
        // S2.7 task 3 (nv-stx3's SEAM-17 rulings, 16 November 2026): an empty name and the R1 range (no space, no 0x7F)
        "req-path-param-name-empty" | "req-path-param-value-space" | "req-path-param-value-del" => {
            DispatchRefusal::PathParams
        }
        "req-authority-kind-0" | "req-authority-kind-4" | "req-authority-id-zero" => {
            DispatchRefusal::Authority
        }
        "req-principal-kind-0"
        | "req-principal-kind-7"
        | "req-principal-no-authority"
        | "req-principal-other-cluster"
        | "req-principal-node"
        | "req-principal-generation-0"
        | "req-principal-home-15"
        | "req-principal-id-zero" => DispatchRefusal::Principal,
        "req-idem-fingerprint-7"
        | "req-idem-digest-31"
        | "req-idem-digest-zero"
        | "req-idem-actor-key-digest-31"
        | "req-idem-actor-key-digest-33" => DispatchRefusal::Idempotency,
        "req-op-not-utf8" | "req-truncated" => DispatchRefusal::Malformed,
        other => panic!("no expected refusal for {other}"),
    }
}

fn expected_response(name: &str) -> DispatchResponse {
    let base = DispatchResponse {
        status: 200,
        body: br#"{"a":1}"#.to_vec(),
        etag_revision: Some(3),
        audit_ref: vec![],
    };
    match name {
        "resp-200" => base,
        "resp-204" => DispatchResponse {
            status: 204,
            body: vec![],
            etag_revision: None,
            audit_ref: vec![],
        },
        "resp-audit-ref" => DispatchResponse {
            audit_ref: (0x30u8..=0x43).collect(),
            ..base
        },
        "resp-audit-ref-128" => DispatchResponse {
            audit_ref: vec![0x5a; 128],
            ..base
        },
        "resp-100" => DispatchResponse {
            status: 100,
            etag_revision: None,
            ..base
        },
        "resp-599" => DispatchResponse {
            status: 599,
            etag_revision: None,
            ..base
        },
        "resp-etag-zero" => DispatchResponse {
            etag_revision: Some(0),
            ..base
        },
        other => panic!("no expected response for {other}"),
    }
}

fn expected_response_refusal(name: &str) -> DispatchRefusal {
    match name {
        "resp-no-status" | "resp-99" | "resp-600" => DispatchRefusal::Status,
        "resp-truncated" => DispatchRefusal::Malformed,
        "resp-audit-ref-129" => DispatchRefusal::AuditRef,
        other => panic!("no expected refusal for {other}"),
    }
}

#[test]
fn ct_mgt_80_golden_fixtures() {
    let all = cases();
    let count = |op: &str, ok: bool| all.iter().filter(|c| c.op == op && c.ok == ok).count();
    // Non-vacuity: each decoder sees accepted and refused inputs.
    // (S2.7 task 3: + 2 accepted and 3 refused cases of fields 6 and 7; S5.8 slice 1: + 3 accepted and 10 refused cases
    // of fields 5-7, the System chain at kind 4; S4.18 B3a: + 1 accepted and 4 refused cases of field 6)
    assert_eq!(count("request", true), 16);
    assert_eq!(count("request", false), 50);
    assert_eq!(count("response", true), 7);
    assert_eq!(count("response", false), 5);
    for c in &all {
        match (c.op.as_str(), c.ok) {
            ("request", true) => {
                let got = decode_request(&c.bytes).unwrap_or_else(|e| panic!("{}: {e}", c.name));
                let want = expected_request(&c.name);
                assert_eq!(got, want, "{}", c.name);
                if c.name != "req-unknown-fields" {
                    assert_eq!(want.encode_to_vec(), c.bytes, "{}", c.name);
                }
            }
            ("request", false) => assert_eq!(
                decode_request(&c.bytes),
                Err(expected_request_refusal(&c.name)),
                "{}",
                c.name
            ),
            ("response", true) => {
                let got = decode_response(&c.bytes).unwrap_or_else(|e| panic!("{}: {e}", c.name));
                let want = expected_response(&c.name);
                assert_eq!(got, want, "{}", c.name);
                assert_eq!(want.encode_to_vec(), c.bytes, "{}", c.name);
            }
            ("response", false) => assert_eq!(
                decode_response(&c.bytes),
                Err(expected_response_refusal(&c.name)),
                "{}",
                c.name
            ),
            (op, _) => panic!("{}: unknown op {op}", c.name),
        }
    }
}

fn bucket() -> ScopeRef {
    ScopeRef {
        kind: ScopeKind::Bucket as i32,
        id: (0xa1u8..=0xb0).collect(),
    }
}

/// S2.7 task 3 (SEAM-17 owners nv-stx3 and nv-stx, 14 November 2026): `ScopeKind` 3 is a bucket, wire value spelled
/// here, and a chain naming one is exactly `[tenant, namespace, bucket]`, once each.
#[test]
fn ct_mgt_80_bucket_chain() {
    assert_eq!(ScopeKind::Bucket as i32, 3);
    // Allow: the one bucket shape decodes
    let ok = DispatchRequest {
        target_chain: vec![tenant(), namespace(), bucket()],
        ..update()
    };
    assert_eq!(decode_request(&ok.encode_to_vec()), Ok(ok.clone()));
    // Deny: a bucket without its namespace right before it, out of order, twice, or with a zero id; an unknown kind
    let zero = ScopeRef {
        id: vec![0; 16],
        ..bucket()
    };
    // 4 is System since S5.8 slice 1 and 5 is Cluster since S6.23 M9-2, so the unknown kind is the next undeclared one
    let unknown = ScopeRef {
        kind: 6,
        ..bucket()
    };
    for chain in [
        vec![bucket()],
        vec![tenant(), bucket()],
        vec![namespace(), bucket()],
        vec![tenant(), bucket(), namespace()],
        vec![tenant(), namespace(), bucket(), bucket()],
        vec![tenant(), namespace(), namespace(), bucket()],
        vec![tenant(), tenant(), namespace(), bucket()],
        vec![tenant(), namespace(), zero],
        vec![tenant(), namespace(), unknown],
    ] {
        let r = DispatchRequest {
            target_chain: chain,
            ..update()
        };
        assert_eq!(
            check_request(&r),
            Err(DispatchRefusal::TargetChain),
            "{:?}",
            r.target_chain
        );
    }
    // a chain with no bucket keeps its earlier rules
    assert_eq!(check_request(&update()), Ok(()));
}

/// S2.7 task 3 slice 3 (nv-stx3's SEAM-17 ruling of 16 November 2026): the target chain is the authorization resource
/// chain and ends at the bucket; a plugin binding is a sub-resource of it, not a scope. DENY: no scope kind follows the
/// bucket (the first undeclared wire value, 6 since S5.8 declared System = 4 and S6.23 M9-2 Cluster = 5, is unknown
/// anywhere in a chain). ALLOW: the binding's ID travels as field 6 beside the `[tenant, namespace, bucket]` chain, and
/// reads back by its name.
#[test]
fn ct_mgt_80_a_binding_is_a_path_param_never_a_scope() {
    let four = |id: Vec<u8>| ScopeRef { kind: 6, id };
    assert!(ScopeKind::try_from(6).is_err());
    for chain in [
        vec![
            tenant(),
            namespace(),
            bucket(),
            four((0xc1u8..=0xd0).collect()),
        ],
        vec![four((0xc1u8..=0xd0).collect())],
        vec![tenant(), four((0xc1u8..=0xd0).collect())],
    ] {
        let r = DispatchRequest {
            target_chain: chain,
            ..update()
        };
        assert_eq!(
            decode_request(&r.encode_to_vec()),
            Err(DispatchRefusal::TargetChain),
            "{:?}",
            r.target_chain
        );
    }
    let ok = DispatchRequest {
        target_chain: vec![tenant(), namespace(), bucket()],
        path_params: vec![param("plugin_binding_id", BD_TEXT)],
        ..update()
    };
    let back = decode_request(&ok.encode_to_vec()).unwrap();
    assert_eq!(back, ok);
    assert_eq!(back.path_param("plugin_binding_id"), Some(BD_TEXT));
    assert_eq!(back.path_param("binding_id"), None);
}

/// nv-stx3's SEAM-17 rulings of 16 November 2026: fields 6 `path_params` and 7 `query` share main's `PathParam` message
/// (S4.18 B3a) and one refusal, `DispatchRefusal::PathParams`. Field 6 keeps its own bounds (8 entries, unique
/// `[a-z][a-z0-9_]{0,63}` names, 1-128 bytes in 0x21..=0x7E without `/`); field 7 takes S5.8's (16 entries, 1-64-byte
/// names, values of at most 1024 bytes, no charset, repeats allowed). DENY: each bound broken, in either field, is
/// `PathParams`, from the check
/// and from the decoder; `params_breach` names the field and the bound (never the value), and `check_params` the field.
/// The tighter field-6 rules do not leak into field 7, nor field 7's looser ones into field 6. ALLOW: each field at its
/// limits passes all three checks.
#[test]
fn ct_mgt_80_params_one_refusal_for_both_fields() {
    assert_eq!(
        (
            MAX_PATH_PARAMS,
            MAX_PATH_PARAM_VALUE_BYTES,
            MAX_PARAMS,
            MAX_PARAM_NAME_BYTES,
            MAX_PARAM_VALUE_BYTES
        ),
        (8, 128, 16, 64, 1024)
    );
    let secret = "SECRETVALUE";
    let with_path = |p: Vec<PathParam>| DispatchRequest {
        path_params: p,
        ..update()
    };
    let with_query = |q: Vec<PathParam>| DispatchRequest {
        query: q,
        ..update()
    };
    let (path, query) = (ParamsField::PathParams, ParamsField::Query);
    let deny: Vec<(ParamsField, &str, DispatchRequest)> = vec![
        (
            path,
            "count",
            with_path((0..9).map(|i| param(&format!("p{i}"), secret)).collect()),
        ),
        (path, "name", with_path(vec![param("", secret)])),
        (path, "name", with_path(vec![param("1a", secret)])),
        (path, "name", with_path(vec![param("Binding_id", secret)])),
        (path, "name", with_path(vec![param("a-b", secret)])),
        (
            path,
            "name",
            with_path(vec![param(&"a".repeat(65), secret)]),
        ),
        (path, "value_length", with_path(vec![param("a", "")])),
        (
            path,
            "value_charset",
            with_path(vec![param("a", &format!("{secret}/x"))]),
        ),
        (
            path,
            "value_charset",
            with_path(vec![param("a", &format!("{secret} x"))]),
        ),
        (
            path,
            "value_length",
            with_path(vec![param("a", &format!("{secret}{}", "~".repeat(118)))]),
        ),
        (
            path,
            "duplicate_name",
            with_path(vec![param("a", secret), param("a", secret)]),
        ),
        // field 7's looser bounds never reach field 6
        (
            path,
            "count",
            with_path((0..16).map(|i| param(&format!("p{i}"), "v")).collect()),
        ),
        (
            path,
            "value_length",
            with_path(vec![param("a", &"~".repeat(1024))]),
        ),
        (
            query,
            "count",
            with_query((0..17).map(|i| param(&format!("q{i}"), secret)).collect()),
        ),
        (query, "name", with_query(vec![param("", secret)])),
        (
            query,
            "name",
            with_query(vec![param(&"a".repeat(65), secret)]),
        ),
        (
            query,
            "value_length",
            with_query(vec![param("q", &format!("{secret}{}", "x".repeat(1014)))]),
        ),
        // both broken: the field named is field 6, checked first
        (
            path,
            "value_length",
            DispatchRequest {
                path_params: vec![param("a", "")],
                query: vec![param("", secret)],
                ..update()
            },
        ),
    ];
    for (field, bound, r) in &deny {
        assert_eq!(check_request(r), Err(DispatchRefusal::PathParams), "{r:?}");
        let raw = r.encode_to_vec();
        assert_eq!(
            decode_request(&raw),
            Err(DispatchRefusal::PathParams),
            "{r:?}"
        );
        let b = params_breach(&r.path_params, &r.query).unwrap_err();
        assert_eq!(
            b,
            ParamsBreach {
                field: *field,
                bound
            },
            "{r:?}"
        );
        assert_eq!(check_params(&r.path_params, &r.query), Err(*field));
        // the breach holds only the field and a fixed bound name, never the value
        assert!(!format!("{b:?}").contains(secret));
    }
    assert_eq!(path.path(), "path_params");
    assert_eq!(query.path(), "query");
    let allow = [
        with_path((0..8).map(|i| param(&format!("p{i}"), "v")).collect()),
        with_path(vec![param(&"a".repeat(64), &"~".repeat(128))]),
        with_query((0..16).map(|i| param(&format!("q{i}"), "v")).collect()),
        with_query(vec![param(&"a".repeat(64), &"~".repeat(1024))]),
        // field 6's charset, non-empty value and uniqueness rules never reach field 7
        with_query(vec![param("Q-1", ""), param("Q-1", "a b/c")]),
        DispatchRequest {
            path_params: (0..8).map(|i| param(&format!("p{i}"), "~")).collect(),
            query: (0..16).map(|i| param(&format!("q{i}"), "v")).collect(),
            ..update()
        },
    ];
    for r in &allow {
        assert_eq!(check_request(r), Ok(()), "{r:?}");
        assert_eq!(params_breach(&r.path_params, &r.query), Ok(()), "{r:?}");
        assert_eq!(check_params(&r.path_params, &r.query), Ok(()), "{r:?}");
        assert_eq!(decode_request(&r.encode_to_vec()).as_ref(), Ok(r));
    }
    // a request broken by an earlier rule (here request_id) is refused for that rule, bad parameters or not
    let other = DispatchRequest {
        request_id: vec![0; 16],
        ..with_query(vec![param("", secret)])
    };
    assert_eq!(check_request(&other), Err(DispatchRefusal::RequestId));
    // Debug never prints a query value
    let d = format!("{:?}", with_query(vec![param("q", secret)]));
    assert!(!d.contains(secret) && d.contains("<1 parameters>"), "{d}");
}

/// nv-stx3's R1 (SEAM-17, 16 November 2026; XO "main wins on names"): a `path_params` value is 1-128 bytes in
/// 0x21..=0x7E. DENY: a value holding a space (0x20), a value of one space, and one holding 0x7F are each refused,
/// from the check and the decoder, as `DispatchRefusal::PathParams` (bound `value_charset`, field `path_params`).
/// ALLOW: a value made of the range's two ends, 0x21 and 0x7E, and a 128-byte value of 0x7E pass.
#[test]
fn ct_mgt_80_path_param_value_refuses_space_r1() {
    let req = |v: &str| DispatchRequest {
        path_params: vec![param("plugin_binding_id", v)],
        ..update()
    };
    for v in ["bd_0123 abc", " ", "bd\u{7f}"] {
        let r = req(v);
        assert_eq!(check_request(&r), Err(DispatchRefusal::PathParams), "{v:?}");
        assert_eq!(
            decode_request(&r.encode_to_vec()),
            Err(DispatchRefusal::PathParams),
            "{v:?}"
        );
        assert_eq!(
            params_breach(&r.path_params, &r.query),
            Err(ParamsBreach {
                field: ParamsField::PathParams,
                bound: "value_charset"
            }),
            "{v:?}"
        );
    }
    for v in [
        "!~".to_owned(),
        "~".repeat(MAX_PATH_PARAM_VALUE_BYTES),
        BD_TEXT.to_owned(),
    ] {
        let r = req(&v);
        assert_eq!(check_request(&r), Ok(()), "{v:?}");
        assert_eq!(decode_request(&r.encode_to_vec()).as_ref(), Ok(&r));
    }
}

#[test]
fn ct_mgt_80_request_body_bound() {
    // Allow: a body of exactly 1 MiB, with the other fields, fits the encoded bound and decodes.
    let at = DispatchRequest {
        body: vec![b'x'; MAX_REQUEST_BODY_BYTES],
        ..update()
    };
    let raw = at.encode_to_vec();
    assert!(raw.len() <= MAX_REQUEST_ENCODED_BYTES);
    assert_eq!(decode_request(&raw), Ok(at));
    // Deny: one byte more is refused by the field rule.
    let over = DispatchRequest {
        body: vec![b'x'; MAX_REQUEST_BODY_BYTES + 1],
        ..update()
    };
    assert_eq!(check_request(&over), Err(DispatchRefusal::BodyTooLarge));
    assert_eq!(
        decode_request(&over.encode_to_vec()),
        Err(DispatchRefusal::BodyTooLarge)
    );
}

#[test]
fn ct_mgt_80_oversize_refused_before_decoding() {
    // Bytes that are not an encoding at all: the bound answers first, so the refusal is Oversize, not Malformed.
    let junk = vec![0xff; MAX_REQUEST_ENCODED_BYTES + 1];
    assert_eq!(
        decode_request(&junk),
        Err(DispatchRefusal::Oversize {
            len: MAX_REQUEST_ENCODED_BYTES + 1,
            max: MAX_REQUEST_ENCODED_BYTES
        })
    );
    assert_eq!(
        decode_request(&junk[..MAX_REQUEST_ENCODED_BYTES]),
        Err(DispatchRefusal::Malformed)
    );
    let junk = vec![0xff; MAX_RESPONSE_ENCODED_BYTES + 1];
    assert_eq!(
        decode_response(&junk),
        Err(DispatchRefusal::Oversize {
            len: MAX_RESPONSE_ENCODED_BYTES + 1,
            max: MAX_RESPONSE_ENCODED_BYTES
        })
    );
    assert_eq!(
        decode_response(&junk[..MAX_RESPONSE_ENCODED_BYTES]),
        Err(DispatchRefusal::Malformed)
    );
    // Allow: a 4 MiB response body decodes.
    let big = DispatchResponse {
        status: 200,
        body: vec![b'y'; 4 << 20],
        etag_revision: None,
        audit_ref: vec![],
    };
    assert_eq!(decode_response(&big.encode_to_vec()), Ok(big));
}

#[test]
fn ct_mgt_80_operation_names() {
    for ok in [
        "a.b",
        "metadata.namespace_security_profile.update",
        "x9.y_z.0",
    ] {
        assert!(is_operation_name(ok), "{ok}");
    }
    for bad in ["", "a", ".a", "a.", "a..b", "A.b", "a.b-c", "a.b c", "a.é"] {
        assert!(!is_operation_name(bad), "{bad}");
    }
}

#[test]
fn ct_mgt_80_debug_prints_no_body() {
    let r = DispatchRequest {
        body: b"SECRET-LOOKING".to_vec(),
        ..update()
    };
    let d = format!("{r:?}");
    assert!(!d.contains("SECRET"), "{d}");
    assert!(d.contains("<14 bytes>"), "{d}");
    let s = DispatchResponse {
        status: 200,
        body: b"SECRET-LOOKING".to_vec(),
        etag_revision: None,
        audit_ref: vec![],
    };
    assert!(!format!("{s:?}").contains("SECRET"));
}

#[test]
fn ct_mgt_80_problem_response() {
    let id: [u8; 16] = rid().try_into().unwrap();
    // Allow: a refusal renders the registered problem document, its status from the registry, for this request.
    let r = problem_response(err::ERR_MALFORMED_MESSAGE, &id).expect("rendered");
    assert_eq!(decode_response(&r.encode_to_vec()), Ok(r.clone()));
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(p["status"].as_u64(), Some(u64::from(r.status)));
    assert!((400..=599).contains(&r.status));
    assert_eq!(p["detail_code"], "ERR_MALFORMED_MESSAGE");
    assert!(p["request_id"].as_str().unwrap().starts_with("rq_"));
    assert_eq!(p["effect"], "none");
    assert_eq!(r.etag_revision, None);
    // A concealed code never names itself.
    let c = problem_response(err::ERR_CONCEALED_DENIED, &id).expect("rendered");
    let p: serde_json::Value = serde_json::from_slice(&c.body).unwrap();
    assert!(
        p.get("detail_code").is_none_or(serde_json::Value::is_null),
        "{p}"
    );
    // Deny: a code whose effect needs a reconcile reference, and an all-zero request ID, render nothing.
    assert_eq!(problem_response(err::ERR_OUTCOME_UNKNOWN, &id), None);
    assert_eq!(problem_response(err::ERR_MALFORMED_MESSAGE, &[0; 16]), None);
}

/// An encoded SEAM-18 `AuditRef`: stream `kind` of namespace `(tenant, ns)`, at `position`.
fn audit_ref(
    kind: nv_stx_telemetry::audit::proto::StreamKind,
    tenant: [u8; 16],
    ns: [u8; 16],
    position: Option<nv_stx_telemetry::audit::proto::audit_ref::Position>,
) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, AuditStreamRef, ScopeKind as Tel, TelemetryScope,
    };
    AuditRef {
        stream: Some(AuditStreamRef {
            scope: Some(TelemetryScope {
                kind: Tel::Namespace as i32,
                node_id: vec![],
                tenant_id: tenant.to_vec(),
                namespace_id: ns.to_vec(),
            }),
            stream_kind: kind as i32,
            partition: vec![0, 5],
        }),
        event_id: vec![0xae; 16],
        position,
    }
    .encode_to_vec()
}

/// INV-MGT-12 (nv-stx's and nv-stx3's rulings of 13 November 2026): a namespace route's committed 2xx carries the T1
/// `AuditRef` of that namespace at an outbox position. DENY: none, another tier, a spool position, another namespace or
/// tenant, bytes that are no `AuditRef`, or one without its event ID. ALLOW: the namespace's T1 reference; and a non-2xx
/// answer is not checked.
#[test]
fn ct_mgt_80_route_audit_check() {
    use nv_stx_mgmt_api::dispatch::{AuditRefusal, check_route_audit};
    use nv_stx_telemetry::audit::proto::{
        OutboxPosition, SpoolPosition, StreamKind, audit_ref::Position,
    };
    let (t, n) = ([0x61; 16], [0x81; 16]);
    let outbox = || {
        Some(Position::Outbox(OutboxPosition {
            partition: 5,
            commit_order: 9,
        }))
    };
    let answer = |status: u32, a: Vec<u8>| DispatchResponse {
        status,
        body: vec![],
        etag_revision: Some(2),
        audit_ref: a,
    };
    let check = |a: Vec<u8>| check_route_audit(&answer(200, a), &t, &n);
    assert_eq!(check(audit_ref(StreamKind::T1, t, n, outbox())), Ok(()));
    assert_eq!(check(vec![]), Err(AuditRefusal::Missing));
    assert_eq!(
        check(audit_ref(StreamKind::T2, t, n, outbox())),
        Err(AuditRefusal::Tier)
    );
    let spool = Some(Position::Spool(SpoolPosition {
        node_id: vec![0x11; 16],
        boot: 1,
        seq: 1,
    }));
    assert_eq!(
        check(audit_ref(StreamKind::T1, t, n, spool)),
        Err(AuditRefusal::Tier)
    );
    assert_eq!(
        check(audit_ref(StreamKind::T1, t, [0x82; 16], outbox())),
        Err(AuditRefusal::Scope)
    );
    assert_eq!(
        check(audit_ref(StreamKind::T1, [0x62; 16], n, outbox())),
        Err(AuditRefusal::Scope)
    );
    assert_eq!(check(vec![0xff; 12]), Err(AuditRefusal::Malformed));
    assert_eq!(
        check(audit_ref(StreamKind::T1, t, n, None)),
        Err(AuditRefusal::Malformed)
    );
    assert_eq!(check(vec![0x5a; 129]), Err(AuditRefusal::Malformed));
    // a refusal (409) or a 5xx is not a committed success: not checked
    assert_eq!(check_route_audit(&answer(409, vec![]), &t, &n), Ok(()));
}

/// The caller fields mirror SEAM-02 both ways: a domain `PrincipalContext` (tenant and system homes, every authority
/// kind) survives `from_domain` then `to_domain`; a wire value with any field out of rule has no domain value.
#[test]
fn ct_mgt_80_caller_fields_mirror_seam02() {
    use nv_stx_types::generation::CredentialGeneration;
    use nv_stx_types::id::{ClusterId, ConsoleId, CredentialId, NodeId, PrincipalId, TenantId};
    use nv_stx_types::principal::{
        AuthorityScope as A, CredentialRef, PrincipalContext as P, PrincipalHome,
        PrincipalKind as K,
    };
    let id = |b: u8| [b; 16];
    for (kind, home, authority) in [
        (
            K::LocalUser,
            PrincipalHome::Tenant(TenantId::from_bytes(id(0x61)).unwrap()),
            A::Cluster(ClusterId::from_bytes(id(0x21)).unwrap()),
        ),
        (
            K::ServiceAccount,
            PrincipalHome::System,
            A::Node(NodeId::from_bytes(id(0x31)).unwrap()),
        ),
        (
            K::ExtensionJob,
            PrincipalHome::System,
            A::Console(ConsoleId::from_bytes(id(0x41)).unwrap()),
        ),
    ] {
        let p = P {
            principal: PrincipalId::from_bytes(id(0xa1)).unwrap(),
            kind,
            home,
            credential: CredentialRef {
                id: CredentialId::from_bytes(id(0xc1)).unwrap(),
                generation: CredentialGeneration::new(3).unwrap(),
            },
            authority,
        };
        let w = PrincipalContext::from_domain(&p);
        assert_eq!(w.to_domain(), Some(p), "{w:?}");
        assert_eq!(
            AuthorityScope::from_domain(&authority).to_domain(),
            Some(authority)
        );
    }
    let mut w = principal(PrincipalKind::LocalUser, tenant().id);
    w.credential_generation = 0;
    assert_eq!(w.to_domain(), None);
    let w = AuthorityScope {
        kind: AuthorityKind::Unspecified as i32,
        id: vec![1; 16],
    };
    assert_eq!(w.to_domain(), None);
}

/// KMS 2e (ii-a2) inner hop (SEAM-16 §3.19.5 "Host method `metadata.dispatch`" rule 5, as ruled): `inner_hop_fields`
/// reads fields 1, 3, 4, 9 and 14 of an encoded request without decoding the rest. PRESERVE: each read field is the
/// exact encoding of its message (so the agent's byte comparison sees what the handler wrote), absent ones are empty
/// or 0, unknown fields of every wire type are skipped. DENY (malformed): a read field repeated (protobuf's "last one
/// wins" would let the compared bytes differ from the decoded ones), a read field of the wrong wire type, a group, and
/// truncation anywhere.
#[test]
fn kms2e_ii_a2_inner_hop_fields_reads_exactly_the_compared_fields() {
    use nv_stx_mgmt_api::dispatch::inner_hop_fields;
    let r = DispatchRequest {
        principal: Some(principal(PrincipalKind::LocalUser, tenant().id)),
        idempotency: Some(binding()),
        principal_state_generation: 9,
        ..update()
    };
    let enc = r.encode_to_vec();
    let f = inner_hop_fields(&enc).unwrap();
    assert_eq!(f.request_id, rid().as_slice());
    assert!(f.authority.is_empty());
    assert_eq!(f.principal, r.principal.as_ref().unwrap().encode_to_vec());
    assert_eq!(f.idempotency, binding().encode_to_vec());
    assert_eq!(f.principal_state_generation, 9);
    // the outer dispatch's authority (field 3) is read too
    let with_authority = DispatchRequest {
        authority: Some(cluster()),
        ..r.clone()
    }
    .encode_to_vec();
    assert_eq!(
        inner_hop_fields(&with_authority).unwrap().authority,
        cluster().encode_to_vec()
    );
    // absent fields
    let bare_enc = minimal().encode_to_vec();
    let bare = inner_hop_fields(&bare_enc).unwrap();
    assert!(bare.principal.is_empty() && bare.idempotency.is_empty());
    assert_eq!(bare.principal_state_generation, 0);
    // unknown fields of each wire type are skipped: varint 12, bytes 6, fixed64 20, fixed32 21
    let mut extra = enc.clone();
    extra.extend([0x60, 0x05, 0x32, 0x01, 0xAA]);
    extra.extend([0xA1, 0x01]);
    extra.extend([0u8; 8]);
    extra.extend([0xAD, 0x01]);
    extra.extend([0u8; 4]);
    assert_eq!(inner_hop_fields(&extra).unwrap(), f);
    // DENY: a second field 4 (another principal appended)
    let mut twice = enc.clone();
    let other = PrincipalContext {
        principal_id: vec![0xEE; 16],
        ..r.principal.clone().unwrap()
    }
    .encode_to_vec();
    twice.push(0x22);
    twice.push(u8::try_from(other.len()).unwrap());
    twice.extend(&other);
    assert_eq!(inner_hop_fields(&twice), Err(DispatchRefusal::Malformed));
    // DENY: a second field 14, field 14 length-delimited, field 9 as a varint
    let mut psg_twice = enc.clone();
    psg_twice.extend([0x70, 0x01]);
    assert_eq!(
        inner_hop_fields(&psg_twice),
        Err(DispatchRefusal::Malformed)
    );
    let mut psg_bytes = minimal().encode_to_vec();
    psg_bytes.extend([0x72, 0x01, 0x05]);
    assert_eq!(
        inner_hop_fields(&psg_bytes),
        Err(DispatchRefusal::Malformed)
    );
    let mut idem_varint = minimal().encode_to_vec();
    idem_varint.extend([0x48, 0x01]);
    assert_eq!(
        inner_hop_fields(&idem_varint),
        Err(DispatchRefusal::Malformed)
    );
    // DENY: a group (wire type 3) and every truncation of a valid encoding that cuts a field
    let mut group = minimal().encode_to_vec();
    group.extend([0x63]);
    assert_eq!(inner_hop_fields(&group), Err(DispatchRefusal::Malformed));
    for cut in 1..enc.len() {
        if let Ok(g) = inner_hop_fields(&enc[..cut]) {
            // a cut exactly between fields decodes: it must then miss a later field, never invent one
            assert!(g.principal_state_generation == 0 || cut == enc.len());
        }
    }
    assert_eq!(
        inner_hop_fields(&enc[..enc.len() - 1]),
        Err(DispatchRefusal::Malformed)
    );
}

/// S5.8 slice 1 (nv-stx3's SEAM-17 rulings of 15 and 16 November 2026): request fields 6 `path_params` and 7 `query`,
/// and the `[System]` chain (System = 4). ALLOW: a `[System(cluster)]` chain with one path parameter and one query
/// parameter round-trips at their wire numbers (6 and 7, length-delimited), and each field's bounds are met exactly.
/// DENY, each one `DispatchRefusal::PathParams` or `DispatchRefusal::PathParams` by its field: 9 path parameters, a bad or repeated name, a `/`, a
/// non-printable byte, an empty or 129-byte value; 17 query entries, an empty or 65-byte query name, a 1025-byte query
/// value.
#[test]
fn s58_path_params_query_and_the_system_chain() {
    use nv_stx_mgmt_api::dispatch::{
        MAX_PARAM_NAME_BYTES, MAX_PARAM_VALUE_BYTES, MAX_PARAMS, MAX_PATH_PARAM_VALUE_BYTES,
        MAX_PATH_PARAMS, ParamsField, PathParam, check_params,
    };
    let p = |n: &str, v: &str| PathParam {
        name: n.into(),
        value: v.into(),
    };
    let ok = DispatchRequest {
        target_chain: vec![ScopeRef {
            kind: ScopeKind::System as i32,
            id: vec![0x21; 16],
        }],
        path_params: vec![p("ingress_group_id", "ig_x")],
        query: vec![p("frontend", "fe1")],
        ..minimal()
    };
    let raw = ok.encode_to_vec();
    // field 6 (tag 0x32) and field 7 (tag 0x3a), each length-delimited
    assert!(raw.windows(2).any(|w| w == [0x32, 24]));
    assert!(raw.windows(2).any(|w| w == [0x3a, 15]));
    assert_eq!(decode_request(&raw), Ok(ok.clone()));
    // nv-stx3's ruling change (16 November 2026): System = 4; 3 is Bucket's (#2394), never System's
    assert_eq!(ScopeKind::System as i32, 4);
    assert_eq!(ScopeKind::try_from(3), Ok(ScopeKind::Bucket));
    // at every bound: 8 path parameters with unique names (one of 64 bytes) and 128-byte visible values (`!` and
    // `~`, the range's ends); 16 query entries with a 64-byte name, a 1024-byte value and an empty one
    let long_name = format!("a{}", "_".repeat(MAX_PARAM_NAME_BYTES - 1));
    let mut path_at: Vec<PathParam> = (0..MAX_PATH_PARAMS - 1)
        .map(|i| {
            p(
                &format!("p{i}"),
                &"!~".repeat(MAX_PATH_PARAM_VALUE_BYTES / 2),
            )
        })
        .collect();
    path_at.push(p(&long_name, "x"));
    let mut query_at = vec![p("q", ""); MAX_PARAMS - 2];
    query_at.push(p(&"N".repeat(MAX_PARAM_NAME_BYTES), "v"));
    query_at.push(p("q", &"/".repeat(MAX_PARAM_VALUE_BYTES)));
    let at = DispatchRequest {
        path_params: path_at,
        query: query_at,
        ..ok.clone()
    };
    assert_eq!(check_request(&at), Ok(()));
    assert_eq!(decode_request(&at.encode_to_vec()), Ok(at.clone()));
    let nine: Vec<PathParam> = (0..=MAX_PATH_PARAMS)
        .map(|i| p(&format!("p{i}"), "v"))
        .collect();
    let bad_path: [(&str, Vec<PathParam>); 13] = [
        ("9 entries", nine),
        ("uppercase name", vec![p("Ingress", "v")]),
        ("leading digit", vec![p("1a", "v")]),
        ("hyphen", vec![p("ingress-group", "v")]),
        ("empty name", vec![p("", "v")]),
        ("65-byte name", vec![p(&format!("{long_name}x"), "v")]),
        ("repeated name", vec![p("a", "v"), p("a", "w")]),
        ("slash", vec![p("a", "ig_x/y")]),
        ("space", vec![p("a", "ig x")]),
        ("tab", vec![p("a", "ig\tx")]),
        ("DEL", vec![p("a", "ig\u{7f}")]),
        ("empty value", vec![p("a", "")]),
        (
            "129-byte value",
            vec![p("a", &"v".repeat(MAX_PATH_PARAM_VALUE_BYTES + 1))],
        ),
    ];
    let bad_query: [(&str, Vec<PathParam>); 4] = [
        ("17 entries", vec![p("q", "v"); MAX_PARAMS + 1]),
        ("empty name", vec![p("", "v")]),
        (
            "65-byte name",
            vec![p(&"n".repeat(MAX_PARAM_NAME_BYTES + 1), "v")],
        ),
        (
            "1025-byte value",
            vec![p("q", &"v".repeat(MAX_PARAM_VALUE_BYTES + 1))],
        ),
    ];
    let cases = bad_path
        .into_iter()
        .map(|(why, b)| {
            let r = DispatchRequest {
                path_params: b,
                ..ok.clone()
            };
            (why, r, ParamsField::PathParams)
        })
        .chain(bad_query.into_iter().map(|(why, b)| {
            let r = DispatchRequest {
                query: b,
                ..ok.clone()
            };
            (why, r, ParamsField::Query)
        }));
    for (why, r, field) in cases {
        assert_eq!(check_request(&r), Err(DispatchRefusal::PathParams), "{why}");
        assert_eq!(
            decode_request(&r.encode_to_vec()),
            Err(DispatchRefusal::PathParams),
            "{why}"
        );
        assert_eq!(check_params(&r.path_params, &r.query), Err(field), "{why}");
    }
    assert_eq!(ParamsField::PathParams.path(), "path_params");
    assert_eq!(ParamsField::Query.path(), "query");
}

/// S5.8 slice 1 (nv-stx3's SEAM-17 ruling, the inner hops' warn): `params_breach` names the field and the bound each
/// case breaks, one of exactly `count`, `name`, `duplicate_name`, `value_length` and `value_charset`, and agrees with
/// `check_params` on the field. PRESERVE: a request at every bound breaches nothing; `path_params` is judged before
/// `query`.
#[test]
fn s58_params_breach_names_the_bound() {
    use nv_stx_mgmt_api::dispatch::{
        MAX_PARAM_NAME_BYTES, MAX_PARAM_VALUE_BYTES, MAX_PARAMS, MAX_PATH_PARAM_VALUE_BYTES,
        MAX_PATH_PARAMS, ParamsBreach, ParamsField, PathParam, check_params, params_breach,
    };
    let p = |n: &str, v: &str| PathParam {
        name: n.into(),
        value: v.into(),
    };
    let nine: Vec<PathParam> = (0..=MAX_PATH_PARAMS)
        .map(|i| p(&format!("p{i}"), "v"))
        .collect();
    let path_cases: Vec<(Vec<PathParam>, &str)> = vec![
        (nine, "count"),
        (vec![p("Ingress", "v")], "name"),
        (vec![p("1a", "v")], "name"),
        (vec![p("", "v")], "name"),
        (vec![p(&"a".repeat(MAX_PARAM_NAME_BYTES + 1), "v")], "name"),
        (vec![p("a", "v"), p("a", "w")], "duplicate_name"),
        (vec![p("a", "")], "value_length"),
        (
            vec![p("a", &"v".repeat(MAX_PATH_PARAM_VALUE_BYTES + 1))],
            "value_length",
        ),
        (vec![p("a", "ig_x/y")], "value_charset"),
        (vec![p("a", "ig x")], "value_charset"),
        (vec![p("a", "ig\tx")], "value_charset"),
        (vec![p("a", "ig\u{7f}")], "value_charset"),
    ];
    for (path_params, bound) in path_cases {
        let want = ParamsBreach {
            field: ParamsField::PathParams,
            bound,
        };
        assert_eq!(params_breach(&path_params, &[]), Err(want), "{bound}");
        assert_eq!(
            check_params(&path_params, &[]),
            Err(ParamsField::PathParams)
        );
        // path_params is judged first, whatever query holds
        assert_eq!(
            params_breach(&path_params, &[p("", "")]),
            Err(want),
            "{bound}"
        );
    }
    let query_cases: Vec<(Vec<PathParam>, &str)> = vec![
        (vec![p("q", "v"); MAX_PARAMS + 1], "count"),
        (vec![p("", "v")], "name"),
        (vec![p(&"n".repeat(MAX_PARAM_NAME_BYTES + 1), "v")], "name"),
        (
            vec![p("q", &"v".repeat(MAX_PARAM_VALUE_BYTES + 1))],
            "value_length",
        ),
    ];
    for (query, bound) in query_cases {
        assert_eq!(
            params_breach(&[], &query),
            Err(ParamsBreach {
                field: ParamsField::Query,
                bound
            }),
            "{bound}"
        );
        assert_eq!(check_params(&[], &query), Err(ParamsField::Query));
    }
    // PRESERVE: at every bound, nothing is breached
    let path_at: Vec<PathParam> = (0..MAX_PATH_PARAMS)
        .map(|i| p(&format!("p{i}"), &"~".repeat(MAX_PATH_PARAM_VALUE_BYTES)))
        .collect();
    let query_at = vec![p("q", &"/".repeat(MAX_PARAM_VALUE_BYTES)); MAX_PARAMS];
    assert_eq!(params_breach(&path_at, &query_at), Ok(()));
}

/// S4.18 B3a (the inner-hop ruling for `repository.get`): `target_chain_fields` returns every field 5 entry's raw
/// bytes in wire order, so the agent can compare a nested request's chain with the open dispatch's byte for byte.
/// PRESERVE: the update's `[tenant, namespace]` chain, each entry the exact encoding of its `ScopeRef`; an empty chain;
/// other fields of every wire type skipped. DENY (a different chain is visible): another namespace, the entries
/// swapped, an entry dropped or added. DENY (malformed): field 5 as a varint, more than `MAX_TARGET_CHAIN` entries,
/// truncation.
#[test]
fn s418_b3a_target_chain_fields_reads_the_raw_chain() {
    use nv_stx_mgmt_api::dispatch::{MAX_TARGET_CHAIN, target_chain_fields};
    let r = update();
    let enc = r.encode_to_vec();
    let chain = target_chain_fields(&enc).unwrap();
    assert_eq!(
        chain,
        vec![
            tenant().encode_to_vec().as_slice(),
            namespace().encode_to_vec().as_slice()
        ]
    );
    assert!(
        target_chain_fields(&minimal().encode_to_vec())
            .unwrap()
            .is_empty()
    );
    let mut other_ns = namespace();
    other_ns.id = vec![0x99; 16];
    let variants = [
        vec![tenant(), other_ns],
        vec![namespace(), tenant()],
        vec![tenant()],
        vec![tenant(), namespace(), namespace()],
    ];
    for v in variants {
        let e = DispatchRequest {
            target_chain: v,
            ..update()
        }
        .encode_to_vec();
        assert_ne!(target_chain_fields(&e).unwrap(), chain);
    }
    // unknown fields of each wire type are skipped: varint 12, bytes 6, fixed64 20, fixed32 21
    let mut extra = enc.clone();
    extra.extend_from_slice(&[12 << 3, 1, (6 << 3) | 2, 1, 0xAA, (20 << 3) | 1]);
    extra.extend_from_slice(&[0; 8]);
    extra.extend_from_slice(&[(21 << 3) | 5, 0, 0, 0, 0]);
    assert_eq!(target_chain_fields(&extra).unwrap(), chain);
    // malformed: field 5 as a varint; too many entries; truncation
    let mut varint5 = enc.clone();
    varint5.extend_from_slice(&[5 << 3, 1]);
    assert_eq!(
        target_chain_fields(&varint5),
        Err(DispatchRefusal::Malformed)
    );
    let long = DispatchRequest {
        target_chain: vec![tenant(); MAX_TARGET_CHAIN + 1],
        ..update()
    }
    .encode_to_vec();
    assert_eq!(target_chain_fields(&long), Err(DispatchRefusal::Malformed));
    assert_eq!(
        target_chain_fields(&enc[..enc.len() - 1]),
        Err(DispatchRefusal::Malformed)
    );
}

/// (S4.20 P3) Field 16 `lent_ids`: ALLOW one kind with one ID (round-trips, `lent_one` names it) and the bounds
/// exactly; DENY a zero or non-u16 kind, a kind twice, no ID, too many IDs or kinds, an ID of 15 or zero bytes.
#[test]
fn s420p3_lent_ids_are_bounded_and_named_by_kind() {
    use nv_stx_mgmt_api::dispatch::{LentIds, MAX_LENT_IDS, MAX_LENT_KINDS};
    let lent = |kind: u32, ids: Vec<Vec<u8>>| LentIds { kind, ids };
    let with = |l: Vec<LentIds>| DispatchRequest {
        lent_ids: l,
        ..update()
    };
    let one = with(vec![lent(0x0095, vec![vec![0x95; 16]])]);
    assert_eq!(check_request(&one), Ok(()));
    assert_eq!(decode_request(&one.encode_to_vec()).unwrap(), one);
    assert_eq!(one.lent_one(0x0095), Some([0x95; 16]));
    assert_eq!(one.lent_one(0x009B), None);
    assert_eq!(update().lent_one(0x0095), None);
    // two IDs of the kind are not "the one"
    let two = with(vec![lent(0x0095, vec![vec![1; 16], vec![2; 16]])]);
    assert_eq!(check_request(&two), Ok(()));
    assert_eq!(two.lent_one(0x0095), None);
    let full = with(
        (1..=u32::try_from(MAX_LENT_KINDS).unwrap())
            .map(|k| lent(k, vec![vec![3; 16]; MAX_LENT_IDS]))
            .collect(),
    );
    assert_eq!(check_request(&full), Ok(()));
    let bad = [
        vec![lent(0, vec![vec![1; 16]])],
        vec![lent(0x1_0000, vec![vec![1; 16]])],
        vec![lent(0x95, vec![vec![1; 16]]), lent(0x95, vec![vec![2; 16]])],
        vec![lent(0x95, vec![])],
        vec![lent(0x95, vec![vec![1; 16]; MAX_LENT_IDS + 1])],
        vec![lent(0x95, vec![vec![1; 15]])],
        vec![lent(0x95, vec![vec![0; 16]])],
        (1..=u32::try_from(MAX_LENT_KINDS + 1).unwrap())
            .map(|k| lent(k, vec![vec![3; 16]]))
            .collect(),
    ];
    for l in bad {
        let r = with(l);
        assert_eq!(check_request(&r), Err(DispatchRefusal::Malformed), "{r:?}");
    }
}
