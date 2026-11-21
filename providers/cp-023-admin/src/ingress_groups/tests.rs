//! S5.8 slice 1 part F: CP-023's ingress-group reads over a stand-in CP-019 behind the agent (the inner requests it saw
//! and how CP-023 answers). Security-relevant (who reads the cluster's infrastructure): each refusal is paired with its
//! allowed case.
//!
//! - ALLOW: a system principal at the cluster's authority reads the group's JSON with the record revision as ETag and
//!   the body's `IngressRevision` as `revision` (a decimal string; the seeded group has the two differ), and its
//!   frontend's configuration: lint-clean text, `digest` = SHA-256(text), `revision` and the text's header = the body's
//!   `IngressRevision`, never the record revision, backend names from an independently computed HMAC vector. The inner request carries fields 4, 9 and 14 as sent, the chain,
//!   the group's canonical `ig_` text and nothing else.
//! - DENY, each with nothing forwarded: a tenant or namespace chain, another cluster's system scope, a tenant principal,
//!   disagreeing fields 3 and 4, another parameter set; an unparseable group (the concealed bytes of an unknown one); a
//!   missing or invalid `frontend`, and any query on `get`.
//! - DENY (render): an unknown frontend, a group with no serving member or no endpoint: `NET_FRONTEND_RENDER_INVALID`
//!   with no text. (S5.8 slice 9) A `Managed` frontend renders like a `CustomerManaged` one. An inconvertible stored answer is
//!   `ERR_INTERNAL`, never a partial one.
//! - S5.8 slice 9, the closed internal op (SEAM-14 owner ruling, nv-stx7, 20 Nov 2026 (S5.8 slice 9, option b)), at the
//!   end of this file.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use nv_stx_errors::md;
use nv_stx_metadata::records::ingress_group::{
    EndpointRoutes as StoredEndpoint, FrontendSpec as StoredFrontend, MemberNet as StoredMember,
    RouteAlias as StoredAlias,
};
use nv_stx_mgmt_api::dispatch::ScopeRef;

use super::*;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const GROUP: [u8; 16] = [0x16; 16];
const ENDPOINT: [u8; 16] = [0x3e; 16];
const PSG: u64 = 7;
/// The stored row's `record_revision` (the ETag only).
const REVISION: u64 = 4;
/// The body's own SEAM-11 `IngressRevision`, deliberately not [`REVISION`]: the render and every JSON `revision` carry
/// this one.
const INGRESS_REVISION: u64 = 9;
/// `be_` + the first 8 bytes of HMAC-SHA256(key = 16 x 0x16, msg = 16 x 0x3e), computed outside this crate (Python
/// `hmac`), the independent oracle for the backend name.
const BACKEND: &str = "be_66fa6575aa1c618f";

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

/// Field 4 as the agent fills it: a user homed in `home` (empty: the system home).
fn principal(home: &[u8]) -> dispatch::PrincipalContext {
    dispatch::PrincipalContext {
        principal_id: vec![0x5a; 16],
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: home.to_vec(),
        credential_id: vec![0x6c; 16],
        credential_generation: 1,
        authority: Some(cluster()),
    }
}

fn ig_text(id: [u8; 16]) -> String {
    IngressGroupId::from_bytes(id).unwrap().to_text()
}

fn param(name: &str, value: &str) -> PathParam {
    PathParam {
        name: name.into(),
        value: value.into(),
    }
}

/// The route's dispatch as the agent sends it: a system principal, `[System(cluster)]`, the group parameter, and for
/// `frontend_config` the query `frontend=fe1`.
fn request(operation: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: operation.into(),
        authority: Some(cluster()),
        principal: Some(principal(&[])),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::System as i32,
            id: CLUSTER.to_vec(),
        }],
        path_params: vec![param(PARAM_INGRESS_GROUP_ID, &ig_text(GROUP))],
        query: if operation == OP_FRONTEND_CONFIG {
            vec![param(QUERY_FRONTEND, "fe1")]
        } else {
            Vec::new()
        },
        deadline_unix_ms: 1_800_000_002_000,
        principal_state_generation: PSG,
        ..DispatchRequest::default()
    }
}

/// A stored group that passes every §3.5 body rule.
fn stored(id: [u8; 16]) -> IngressGroup {
    IngressGroup {
        schema_version: 1,
        group_id: id.to_vec(),
        revision: INGRESS_REVISION,
        endpoints: vec![StoredEndpoint {
            endpoint_id: ENDPOINT.to_vec(),
            aliases: vec![StoredAlias {
                name: "s3.example.com".into(),
                virtual_hosted: true,
            }],
        }],
        members: vec![
            StoredMember {
                name: "m1".into(),
                node_id: vec![0x1e; 16],
                s3: "192.0.2.10:443".into(),
                s3_proxied: String::new(),
                readiness_port: 7444,
                weight: 100,
                desired: 1,
            },
            StoredMember {
                name: "m2".into(),
                node_id: vec![0x1f; 16],
                s3: "192.0.2.11:443".into(),
                s3_proxied: String::new(),
                readiness_port: 7444,
                weight: 100,
                desired: 2,
            },
        ],
        weights: 1,
        slow_start_s: 60,
        proxy_protocol: 1,
        frontends: vec![StoredFrontend {
            frontend_id: "fe1".into(),
            mode: 2,
            vips: vec!["203.0.113.10:443".into()],
        }],
        drain_bound_s: 120,
    }
}

/// CP-019's 200 for `g`, as storage renders it.
fn ok(g: &IngressGroup) -> Forwarded {
    Forwarded::Answered(DispatchResponse {
        status: 200,
        body: nv_stx_metadata::records::publication::encode_body(g).unwrap(),
        etag_revision: Some(REVISION),
        audit_ref: Vec::new(),
    })
}

/// A stand-in CP-019 behind the agent: the inner requests it saw, and one answer.
struct Fwd {
    answer: RefCell<Option<Forwarded>>,
    seen: RefCell<Vec<DispatchRequest>>,
}

impl Fwd {
    fn answering(f: Forwarded) -> Self {
        Self {
            answer: RefCell::new(Some(f)),
            seen: RefCell::new(Vec::new()),
        }
    }
    fn sent(&self) -> usize {
        self.seen.borrow().len()
    }
}

impl MetadataForward for Fwd {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        self.seen.borrow_mut().push(inner.clone());
        self.answer
            .borrow_mut()
            .take()
            .expect("one forward per test")
    }
}

fn json(r: &DispatchResponse) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}
fn detail_code(r: &DispatchResponse) -> String {
    json(r)["detail_code"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// ALLOW: `get` answers the group's JSON (IDs and addresses as text, codes as names, a draining member listed with
/// its state), the record revision as its ETag revision and `etag`; the inner request carries exactly the dispatch's
/// request ID, chain, fields 4 and 14 (no 9 on a read), the canonical group parameter, no field 3, query or body.
#[test]
fn s58_f_allow_get_answers_the_groups_json_and_etag() {
    let fwd = Fwd::answering(ok(&stored(GROUP)));
    let req = request(OP_GET);
    let r = route(&req, &fwd);
    assert_eq!((r.status, r.etag_revision), (200, Some(REVISION)));
    assert!(r.audit_ref.is_empty());
    let b = json(&r);
    assert_eq!(b["group_id"], ig_text(GROUP));
    assert_eq!(b["schema_version"], 1);
    // the ETag is the record's revision; `revision` is the body's, a decimal string (SEAM-02)
    assert_eq!(b["etag"], "\"r4\"");
    assert_eq!(b["revision"], "9");
    assert_eq!(
        b["endpoints"][0]["endpoint_id"],
        EndpointId::from_bytes(ENDPOINT).unwrap().to_text()
    );
    assert_eq!(b["endpoints"][0]["aliases"][0]["name"], "s3.example.com");
    assert_eq!(b["endpoints"][0]["aliases"][0]["virtual_hosted"], true);
    assert_eq!(b["members"][0]["name"], "m1");
    assert_eq!(b["members"][0]["s3"], "192.0.2.10:443");
    assert!(b["members"][0]["s3_proxied"].is_null());
    assert_eq!(b["members"][0]["readiness_port"], 7444);
    assert_eq!(b["members"][0]["desired"], "serve");
    assert_eq!(b["members"][1]["desired"], "drain");
    assert_eq!(b["weights"], "equal");
    assert_eq!(b["slow_start_s"], 60);
    assert_eq!(b["proxy_protocol"], "off");
    assert_eq!(b["frontends"][0]["frontend_id"], "fe1");
    assert_eq!(b["frontends"][0]["mode"], "customer_managed");
    assert_eq!(b["frontends"][0]["vips"][0], "203.0.113.10:443");
    assert_eq!(b["drain_bound_s"], 120);
    let seen = fwd.seen.borrow();
    let inner = &seen[0];
    assert_eq!(inner.operation, INNER_GET);
    assert_eq!(inner.request_id, RID.to_vec());
    assert_eq!(inner.target_chain, req.target_chain);
    assert_eq!(
        inner.path_params,
        vec![param(PARAM_INGRESS_GROUP_ID, &ig_text(GROUP))]
    );
    assert_eq!(inner.principal, req.principal);
    assert_eq!(inner.principal_state_generation, PSG);
    assert_eq!(inner.deadline_unix_ms, req.deadline_unix_ms);
    assert!(inner.authority.is_none() && inner.idempotency.is_none());
    assert!(inner.query.is_empty() && inner.body.is_empty() && inner.if_match.is_none());
    assert_eq!(dispatch::check_request(inner), Ok(()));
}

/// ALLOW: `frontend_config` answers `{frontend, revision, digest, text}`: the text passes SEAM-12's lint, `digest` is
/// the SHA-256 of the text, `revision` and the text's header are the record revision, the backend is the independently
/// computed opaque name and no endpoint ID reaches the text; both members are listed (a draining one included).
#[test]
fn s58_f_allow_frontend_config_answers_lint_clean_text_and_its_digest() {
    let fwd = Fwd::answering(ok(&stored(GROUP)));
    let r = route(&request(OP_FRONTEND_CONFIG), &fwd);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.etag_revision.is_none() && r.audit_ref.is_empty());
    let b = json(&r);
    let text = b["text"].as_str().unwrap();
    assert_eq!(nv_stx_net::haproxy::lint(text), Ok(()));
    assert_eq!(b["frontend"], "fe1");
    // the body's IngressRevision as a decimal string, never the record revision (4)
    assert_eq!(b["revision"], "9");
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes());
    assert_eq!(b["digest"], hex(digest.as_ref()));
    assert_eq!(b["digest"].as_str().unwrap().len(), 64);
    assert!(text.contains("ingress revision 9"), "{text}");
    assert!(!text.contains("ingress revision 4"), "{text}");
    assert!(text.contains(BACKEND), "{text}");
    assert_eq!(
        backend_name(
            &IngressGroupId::from_bytes(GROUP).unwrap(),
            &EndpointId::from_bytes(ENDPOINT).unwrap()
        )
        .unwrap()
        .as_str(),
        BACKEND
    );
    assert!(!text.contains(&EndpointId::from_bytes(ENDPOINT).unwrap().to_text()));
    for needle in [
        "192.0.2.10:443",
        "192.0.2.11:443",
        "203.0.113.10:443",
        "s3.example.com",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    // S5.8 slice 5: the readiness check completes against lb.readiness: ALPN, the group's client certificate and
    // verification against the service-plane CA
    let pem =
        nv_stx_net::haproxy::readiness_client_pem(&IngressGroupId::from_bytes(GROUP).unwrap());
    for needle in [
        "check-ssl check-alpn http/1.1 ".to_owned(),
        format!("crt {pem} "),
        "ca-file /var/lib/nv-stx/keys/frontend/trust/service-ca.pem verify required ".to_owned(),
    ] {
        assert!(text.contains(&needle), "{needle}: {text}");
    }
    assert!(!text.contains("verify none"), "{text}");
    assert_eq!(fwd.sent(), 1);
}

/// DENY (each before anything is sent): a tenant or namespace chain, two scopes, a system scope of another cluster
/// (field 3's), fields 3 and 4 disagreeing or absent, a node authority (`ERR_MALFORMED_MESSAGE`); a tenant principal
/// (`AUZ_DENIED`); no, two or another-named path parameter (`ERR_MALFORMED_MESSAGE`).
#[test]
fn s58_f_deny_another_target_or_caller_before_any_forward() {
    type Mutation = fn(&mut DispatchRequest);
    let cases: [(&str, Mutation, &str); 11] = [
        (
            "tenant chain",
            |r| {
                r.target_chain = vec![ScopeRef {
                    kind: ScopeKind::Tenant as i32,
                    id: TENANT.to_vec(),
                }];
            },
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "namespace chain",
            |r| {
                r.target_chain.push(ScopeRef {
                    kind: ScopeKind::Namespace as i32,
                    id: vec![0x81; 16],
                });
            },
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "system and tenant",
            |r| {
                r.target_chain.insert(
                    0,
                    ScopeRef {
                        kind: ScopeKind::Tenant as i32,
                        id: TENANT.to_vec(),
                    },
                );
            },
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "another cluster",
            |r| r.target_chain[0].id = vec![0x0d; 16],
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "no field 3",
            |r| r.authority = None,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "no field 4",
            |r| r.principal = None,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "node authority",
            |r| {
                let node = dispatch::AuthorityScope {
                    kind: dispatch::AuthorityKind::Node as i32,
                    id: CLUSTER.to_vec(),
                };
                r.authority = Some(node.clone());
                r.principal.as_mut().unwrap().authority = Some(node);
            },
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "tenant principal",
            |r| r.principal = Some(principal(&TENANT)),
            "AUZ_DENIED",
        ),
        (
            "no parameter",
            |r| r.path_params.clear(),
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "two parameters",
            |r| {
                let p = r.path_params[0].clone();
                r.path_params.push(p);
            },
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "another parameter",
            |r| r.path_params[0].name = "group_id".into(),
            "ERR_MALFORMED_MESSAGE",
        ),
    ];
    for op in [OP_GET, OP_FRONTEND_CONFIG] {
        for (why, f, code) in &cases {
            let fwd = Fwd::answering(ok(&stored(GROUP)));
            let mut req = request(op);
            f(&mut req);
            let r = route(&req, &fwd);
            assert_eq!(detail_code(&r), *code, "{op} {why}");
            assert_eq!(fwd.sent(), 0, "{op} {why}");
        }
    }
}

/// DENY: an unparseable or non-canonical group ID is `ERR_CONCEALED_NOT_FOUND` with nothing sent, byte-identical to the answer for an
/// unknown group (CP-019's concealed not-found, passed through).
#[test]
fn s58_f_deny_an_unparseable_group_is_the_concealed_unknown() {
    let concealed = dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &RID).unwrap();
    for op in [OP_GET, OP_FRONTEND_CONFIG] {
        let fwd = Fwd::answering(Forwarded::Answered(concealed.clone()));
        let unknown = route(&request(op), &fwd);
        assert_eq!(fwd.sent(), 1);
        assert_eq!(unknown.status, 404);
        // SEAM-20 INV-ERR-06: the concealed problem never names itself (no detail_code)
        assert_eq!(unknown, concealed);
        assert!(json(&unknown).get("detail_code").is_none());
        for bad in [
            "ig_zz",
            "",
            "tn_00000000000000000000000000",
            &ig_text(GROUP).to_uppercase(),
            // non-canonical: the first base32 digit carries the two bits above 128 (`z` = 31), and a trailing space
            &format!("ig_z{}", &ig_text(GROUP)[4..]),
            &format!("{} ", ig_text(GROUP)),
        ] {
            let fwd = Fwd::answering(ok(&stored(GROUP)));
            let mut req = request(op);
            req.path_params[0].value = bad.into();
            assert_eq!(route(&req, &fwd), unknown, "{op} {bad}");
            assert_eq!(fwd.sent(), 0, "{op} {bad}");
        }
    }
}

/// DENY (render): an unknown frontend, a group whose members are all being removed, and a group with no endpoint are
/// `NET_FRONTEND_RENDER_INVALID`, and the answer carries no text. ALLOW beside it: the same group renders for `fe1`.
#[test]
fn s58_f_deny_an_unknown_frontend_or_unrenderable_group_answers_no_text() {
    let mut unknown_fe = request(OP_FRONTEND_CONFIG);
    unknown_fe.query = vec![param(QUERY_FRONTEND, "fe2")];
    let mut removed = stored(GROUP);
    for m in &mut removed.members {
        m.desired = 3;
    }
    let mut no_endpoint = stored(GROUP);
    no_endpoint.endpoints.clear();
    let cases = [
        ("unknown frontend", unknown_fe, stored(GROUP)),
        ("no serving member", request(OP_FRONTEND_CONFIG), removed),
        ("no endpoint", request(OP_FRONTEND_CONFIG), no_endpoint),
    ];
    for (why, req, g) in cases {
        let fwd = Fwd::answering(ok(&g));
        let r = route(&req, &fwd);
        assert_eq!(detail_code(&r), "NET_FRONTEND_RENDER_INVALID", "{why}");
        assert!(json(&r).get("text").is_none(), "{why}");
        assert!(
            !String::from_utf8_lossy(&r.body).contains("frontend fe"),
            "{why}"
        );
    }
    let fwd = Fwd::answering(ok(&stored(GROUP)));
    assert_eq!(route(&request(OP_FRONTEND_CONFIG), &fwd).status, 200);
}

/// (S5.8 slice 9, the plan's "Managed renders") ALLOW: a `Managed` frontend now renders exactly as a `CustomerManaged`
/// one does (it was `ERR_FEATURE_PLANNED` before this slice): the render model is mode-independent. Each frontend gets
/// its own text from the same stored answer.
#[test]
fn s58r_allow_a_managed_frontend_renders() {
    let mut g = stored(GROUP);
    g.frontends.push(StoredFrontend {
        frontend_id: "fe2".into(),
        mode: 1,
        vips: vec!["203.0.113.11:443".into()],
    });
    let mut managed = request(OP_FRONTEND_CONFIG);
    managed.query = vec![param(QUERY_FRONTEND, "fe2")];
    let fwd = Fwd::answering(ok(&g));
    let r = route(&managed, &fwd);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let text = json(&r)["text"].as_str().unwrap().to_owned();
    assert_eq!(nv_stx_net::haproxy::lint(&text), Ok(()));
    assert!(text.contains("# frontend fe2,"), "{text}");
    assert!(text.contains("203.0.113.11:443"), "{text}");
    let fwd = Fwd::answering(ok(&g));
    let r = route(&request(OP_FRONTEND_CONFIG), &fwd);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(
        json(&r)["text"]
            .as_str()
            .unwrap()
            .contains("# frontend fe1,")
    );
}

/// DENY (nothing sent): a missing `frontend`, an invalid one (uppercase, empty, over 32 bytes), another query name, two
/// entries, and any query on `get`: `MGT_FIELD_INVALID`.
#[test]
fn s58_f_deny_a_missing_or_invalid_frontend_query() {
    let bad: [Vec<PathParam>; 6] = [
        Vec::new(),
        vec![param(QUERY_FRONTEND, "FE1")],
        vec![param(QUERY_FRONTEND, "")],
        vec![param(QUERY_FRONTEND, &"f".repeat(33))],
        vec![param("fe", "fe1")],
        vec![param(QUERY_FRONTEND, "fe1"), param(QUERY_FRONTEND, "fe1")],
    ];
    for q in bad {
        let fwd = Fwd::answering(ok(&stored(GROUP)));
        let mut req = request(OP_FRONTEND_CONFIG);
        req.query = q.clone();
        let r = route(&req, &fwd);
        assert_eq!(detail_code(&r), "MGT_FIELD_INVALID", "{q:?}");
        assert_eq!(fwd.sent(), 0, "{q:?}");
    }
    let fwd = Fwd::answering(ok(&stored(GROUP)));
    let mut req = request(OP_GET);
    req.query = vec![param(QUERY_FRONTEND, "fe1")];
    assert_eq!(detail_code(&route(&req, &fwd)), "MGT_FIELD_INVALID");
    assert_eq!(fwd.sent(), 0);
}

/// An inconvertible or inconsistent stored answer is `ERR_INTERNAL` with no partial body: bytes that do not decode,
/// another group's body, a 200 without a record revision or at revision 0. CP-019's refusals pass through unchanged; a
/// forward that was never sent or has no answer is `ERR_DEPENDENCY_UNAVAILABLE`.
#[test]
fn s58_f_a_bad_stored_answer_is_internal_and_store_refusals_pass_through() {
    let good = nv_stx_metadata::records::publication::encode_body(&stored(GROUP)).unwrap();
    let answer = |body: &[u8], etag: Option<u64>| {
        Forwarded::Answered(DispatchResponse {
            status: 200,
            body: body.to_vec(),
            etag_revision: etag,
            audit_ref: Vec::new(),
        })
    };
    let other = nv_stx_metadata::records::publication::encode_body(&stored([0x17; 16])).unwrap();
    let internal: [(&str, &[u8], Option<u64>); 4] = [
        ("garbage", &[0xff, 0x01, 0x02], Some(REVISION)),
        ("another group", &other, Some(REVISION)),
        ("no revision", &good, None),
        ("revision 0", &good, Some(0)),
    ];
    for (why, body, etag) in internal {
        for op in [OP_GET, OP_FRONTEND_CONFIG] {
            let r = route(&request(op), &Fwd::answering(answer(body, etag)));
            assert_eq!(detail_code(&r), "ERR_INTERNAL", "{op} {why}");
            assert!(json(&r).get("text").is_none() && json(&r).get("group_id").is_none());
        }
    }
    let quorum = dispatch::problem_response(md::MD_QUORUM_UNAVAILABLE, &RID).unwrap();
    let r = route(
        &request(OP_GET),
        &Fwd::answering(Forwarded::Answered(quorum.clone())),
    );
    assert_eq!(r, quorum);
    for f in [Forwarded::NotSent, Forwarded::Unknown] {
        let r = route(&request(OP_FRONTEND_CONFIG), &Fwd::answering(f));
        assert_eq!(detail_code(&r), "ERR_DEPENDENCY_UNAVAILABLE");
    }
}

/// The dispatcher routes both operations here and nothing else; the provider's `route` reaches this module for both.
/// (S5.8 slice 2) The PUT's operation is served too; nothing else is.
#[test]
fn s58_f_both_operations_are_served() {
    assert!(serves(OP_GET) && serves(OP_FRONTEND_CONFIG));
    assert!(serves(OP_UPDATE) && OP_UPDATE == "system.ingress_groups.update");
    assert!(!serves("system.ingress_groups.delete") && !serves("system.ingress_groups"));
    let fwd = Fwd::answering(ok(&stored(GROUP)));
    let body = prost::Message::encode_to_vec(&request(OP_GET));
    let out = crate::provider::route(1, dispatch::METHOD_ROUTE, &body, &fwd).unwrap();
    assert_eq!(dispatch::decode_response(&out).unwrap().status, 200);
}

/// S5.8 slice 2 part E: the PUT body parser, over this module's slice-1 groups.
mod put_tests;

/// S5.8 slice 2 part E: the PUT route, over the parser and a stand-in CP-019.
mod put_route_tests;

// ---------------------------------------------------------------------------------------------------------------------
// S5.8 slice 9: the closed internal op `ingress_group.frontend_config.internal` (SEAM-14 owner ruling, nv-stx7, 20 Nov
// 2026 (S5.8 slice 9, option b); the XO's conditions 1-4). Security-relevant: each DENY is paired with the ALLOW.
// ---------------------------------------------------------------------------------------------------------------------

use nv_stx_mgmt_api::dispatch::{
    METHOD_FRONTEND_CONFIG_INTERNAL, METHOD_ROUTE, OPERATION_FRONTEND_CONFIG_INTERNAL,
};

/// The node's binding: group [`GROUP`], frontend `fe1` (node.toml `[frontend]`, through the helper's drop-in).
fn binding() -> FrontendBinding {
    FrontendBinding {
        group: IngressGroupId::from_bytes(GROUP).unwrap(),
        frontend: Token::new("fe1").unwrap(),
    }
}

/// The internal request as the agent's reconciler sends it: its request ID, its own cluster (field 3), a deadline, and
/// nothing else.
fn internal_request() -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OPERATION_FRONTEND_CONFIG_INTERNAL.into(),
        authority: Some(cluster()),
        deadline_unix_ms: 1_800_000_002_000,
        ..DispatchRequest::default()
    }
}

/// The concealed not-found, byte for byte as an unknown group answers it.
fn concealed() -> DispatchResponse {
    dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &RID).unwrap()
}

/// The stored group with `fe1` agent-managed (the reconciler's case).
fn managed_group() -> IngressGroup {
    let mut g = stored(GROUP);
    g.frontends[0].mode = 1;
    g
}

/// ALLOW: the bound group's rendering, exactly `{text, digest, revision}`; the digest is SHA-256(text) and the text is
/// the very rendering the routed `frontend_config` gives for the same group and frontend (an independent path through
/// the same renderer). The inner read is `metadata.ingress_group.get` of the bound group under `[System(cluster)]`, with
/// no principal, key or field 14.
#[test]
fn s58r_allow_internal_renders_the_bound_frontend_only() {
    let fwd = Fwd::answering(ok(&managed_group()));
    let r = frontend_config_internal(&internal_request(), Some(&binding()), &fwd);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.etag_revision.is_none() && r.audit_ref.is_empty());
    let b = json(&r);
    let keys: Vec<&str> = b.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys, ["digest", "revision", "text"]);
    let text = b["text"].as_str().unwrap();
    assert_eq!(nv_stx_net::haproxy::lint(text), Ok(()));
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes());
    assert_eq!(b["digest"], hex(digest.as_ref()));
    assert_eq!(b["revision"], "9");
    assert!(text.contains("# frontend fe1,"), "{text}");
    assert!(!text.contains("-----BEGIN"), "{text}");
    let seen = fwd.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("one read")
    };
    assert_eq!(inner.operation, INNER_GET);
    assert_eq!(inner.request_id, RID.to_vec());
    assert_eq!(
        inner.target_chain,
        [ScopeRef {
            kind: ScopeKind::System as i32,
            id: CLUSTER.to_vec()
        }]
    );
    assert_eq!(
        inner.path_params,
        [param(PARAM_INGRESS_GROUP_ID, &ig_text(GROUP))]
    );
    assert!(inner.principal.is_none() && inner.idempotency.is_none() && inner.authority.is_none());
    assert_eq!(inner.principal_state_generation, 0);
    assert!(inner.query.is_empty() && inner.body.is_empty() && inner.if_match.is_none());
    // the routed read of the same group and frontend renders the same bytes
    let fwd = Fwd::answering(ok(&managed_group()));
    let routed = route(&request(OP_FRONTEND_CONFIG), &fwd);
    assert_eq!(json(&routed)["text"], b["text"]);
    assert_eq!(json(&routed)["digest"], b["digest"]);
}

/// DENY: the op with a principal (the routed path's shape) is `AUZ_DENIED`, nothing read; ALLOW paired above.
#[test]
fn s58r_deny_internal_with_a_principal() {
    for req in [
        DispatchRequest {
            principal: Some(principal(&[])),
            ..internal_request()
        },
        DispatchRequest {
            principal_state_generation: PSG,
            ..internal_request()
        },
    ] {
        let fwd = Fwd {
            answer: RefCell::new(None),
            seen: RefCell::new(Vec::new()),
        };
        let r = frontend_config_internal(&req, Some(&binding()), &fwd);
        assert_eq!(detail_code(&r), "AUZ_DENIED");
        assert_eq!(fwd.sent(), 0);
    }
}

/// DENY: a request naming any scope (another group as chain or parameter, another frontend as query, a body) gets the
/// concealed not-found, with nothing read: the op takes no group or frontend, so another binding is never reachable.
#[test]
fn s58r_deny_internal_naming_another_group_or_frontend() {
    let other = ig_text([0x17; 16]);
    let cases = [
        DispatchRequest {
            target_chain: vec![ScopeRef {
                kind: ScopeKind::System as i32,
                id: CLUSTER.to_vec(),
            }],
            ..internal_request()
        },
        DispatchRequest {
            path_params: vec![param(PARAM_INGRESS_GROUP_ID, &other)],
            ..internal_request()
        },
        DispatchRequest {
            path_params: vec![param(PARAM_INGRESS_GROUP_ID, &ig_text(GROUP))],
            ..internal_request()
        },
        DispatchRequest {
            query: vec![param(QUERY_FRONTEND, "fe2")],
            ..internal_request()
        },
        DispatchRequest {
            body: format!("{{\"ingress_group\":\"{other}\",\"frontend\":\"fe2\"}}").into_bytes(),
            ..internal_request()
        },
    ];
    for req in cases {
        let fwd = Fwd {
            answer: RefCell::new(None),
            seen: RefCell::new(Vec::new()),
        };
        let r = frontend_config_internal(&req, Some(&binding()), &fwd);
        assert_eq!(r.status, 404, "{req:?}");
        // SEAM-20 INV-ERR-06: the concealed problem, byte for byte (it never names itself)
        assert_eq!(r, concealed(), "{req:?}");
        assert!(json(&r).get("text").is_none());
        assert_eq!(fwd.sent(), 0, "{req:?}");
    }
}

/// DENY: no `[frontend]` binding refuses (fail closed, no default, no first-frontend fallback): the concealed answer,
/// nothing read.
#[test]
fn s58r_deny_internal_without_a_binding() {
    let fwd = Fwd {
        answer: RefCell::new(None),
        seen: RefCell::new(Vec::new()),
    };
    let r = frontend_config_internal(&internal_request(), None, &fwd);
    assert_eq!(r, concealed());
    assert_eq!(fwd.sent(), 0);
}

/// DENY (nv-stx7's D3 terms): node.toml names frontend `fe9`; the live record no longer has it: the concealed answer,
/// no text (a stale node.toml never renders a removed frontend). ALLOW paired: `fe1`, which the record has.
#[test]
fn s58r_deny_internal_a_frontend_the_record_no_longer_has() {
    let stale = FrontendBinding {
        frontend: Token::new("fe9").unwrap(),
        ..binding()
    };
    let fwd = Fwd::answering(ok(&managed_group()));
    let r = frontend_config_internal(&internal_request(), Some(&stale), &fwd);
    assert_eq!(r.status, 404);
    assert_eq!(r, concealed());
    assert!(json(&r).get("text").is_none());
    let fwd = Fwd::answering(ok(&managed_group()));
    let r = frontend_config_internal(&internal_request(), Some(&binding()), &fwd);
    assert_eq!(r.status, 200);
}

/// DENY: no cluster (field 3), a node authority, an idempotency key or an If-Match is malformed, nothing read.
#[test]
fn s58r_deny_internal_malformed_shapes() {
    let cases = [
        DispatchRequest {
            authority: None,
            ..internal_request()
        },
        DispatchRequest {
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Node as i32,
                id: vec![0x1e; 16],
            }),
            ..internal_request()
        },
        DispatchRequest {
            if_match: Some(1),
            ..internal_request()
        },
    ];
    for req in cases {
        let fwd = Fwd {
            answer: RefCell::new(None),
            seen: RefCell::new(Vec::new()),
        };
        let r = frontend_config_internal(&req, Some(&binding()), &fwd);
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE", "{req:?}");
        assert_eq!(fwd.sent(), 0);
    }
}

/// The answer names certificate paths only: PEM material in a rendering is refused, never stripped. The renderer's
/// typed inputs cannot carry it; the guard is checked on its own (DENY: a key or certificate block; ALLOW: the paths).
#[test]
fn s58r_deny_pem_material_in_a_rendering() {
    // The key block is assembled at run time so the source holds no PEM key header (check-secrets
    // `pem-private-key`); the string the guard sees is the same.
    let key_block = format!(
        "crt x\n-----BEGIN {k}-----\nAAAA\n-----END {k}-----\n",
        k = ["PRIVATE", "KEY"].join(" ")
    );
    assert!(holds_pem(&key_block));
    assert!(holds_pem("-----BEGIN CERTIFICATE-----"));
    assert!(holds_pem("RSA PRIVATE KEY"));
    let fwd = Fwd::answering(ok(&managed_group()));
    let r = frontend_config_internal(&internal_request(), Some(&binding()), &fwd);
    assert!(!holds_pem(json(&r)["text"].as_str().unwrap()));
}

/// A forward that must never be reached.
struct NoForward;

impl MetadataForward for NoForward {
    fn forward(&self, _inner: &DispatchRequest) -> Forwarded {
        panic!("nothing is forwarded for a refused dispatch")
    }
}

/// DENY: on the internal path every other operation (served or not) is `ERR_UNSUPPORTED`, nothing read; the internal op
/// on the routed path (`METHOD_ROUTE`, with or without a principal) is the planned answer of any unserved operation,
/// nothing read. ALLOW paired: the internal op on the internal path.
#[test]
fn s58r_deny_other_ops_on_the_internal_path_and_the_op_on_the_routed_path() {
    use crate::provider::route_bound;
    for op in [OP_FRONTEND_CONFIG, OP_GET, "system.ingress_groups.internal"] {
        let body = prost::Message::encode_to_vec(&DispatchRequest {
            operation: op.into(),
            ..internal_request()
        });
        assert_eq!(
            route_bound(
                0,
                METHOD_FRONTEND_CONFIG_INTERNAL,
                &body,
                &NoForward,
                Some(&binding())
            ),
            Err("ERR_UNSUPPORTED"),
            "{op}"
        );
    }
    for req in [
        internal_request(),
        DispatchRequest {
            principal: Some(principal(&[])),
            ..internal_request()
        },
    ] {
        let body = prost::Message::encode_to_vec(&req);
        assert_eq!(
            route_bound(0, METHOD_ROUTE, &body, &NoForward, Some(&binding())),
            Err("ERR_FEATURE_PLANNED")
        );
    }
    let fwd = Fwd::answering(ok(&managed_group()));
    let body = prost::Message::encode_to_vec(&internal_request());
    let answer = route_bound(
        0,
        METHOD_FRONTEND_CONFIG_INTERNAL,
        &body,
        &fwd,
        Some(&binding()),
    )
    .unwrap();
    assert_eq!(dispatch::decode_response(&answer).unwrap().status, 200);
}

/// XO condition 1 over a real `nvpv/1` session: the channel authenticates the caller before anything is read.
/// ALLOW: a host running as the configured account (`SO_PEERCRED` uid = `NVSTX_PROVIDER_HOST_UID`) completes `HELLO`
/// and the internal op answers the bound rendering, its nested read served by the host. DENY: a peer of another account
/// gets end of file before `HELLO`, so it can send no op at all.
#[test]
fn s58r_internal_op_only_over_the_authenticated_agent_session() {
    use nv_stx_extension_api::provider_channel::host::{
        DispatchIds, FamilyRef, HostMethods, HostSession, NestedAnswer, ProviderExpectation,
        Timeouts,
    };
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    let dir = std::env::temp_dir().join(format!("cp023-s58r-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let own = std::fs::metadata(&dir).unwrap().uid();
    let path = dir.join("nvpv.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let digest = [0x5e; 32];
    let cfg = |host_uid| crate::provider::ProviderConfig {
        release_digest: digest,
        host_uid,
        frontend: Some(binding()),
    };
    // DENY: the provider expects another account than this test's
    let wrong = cfg(own.wrapping_add(1));
    let l = listener.try_clone().unwrap();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        crate::provider::serve_one(&mut s, &wrong);
    });
    let mut peer = UnixStream::connect(&path).unwrap();
    peer.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut b = [0u8; 1];
    assert_eq!(
        std::io::Read::read(&mut peer, &mut b).unwrap(),
        0,
        "a refused account gets no HELLO"
    );
    t.join().unwrap();
    // ALLOW: this test's own account
    let right = cfg(own);
    let t = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        crate::provider::serve_one(&mut s, &right);
    });
    let expect = ProviderExpectation {
        admitted_digest: digest,
        families: vec![FamilyRef {
            id: dispatch::FAMILY_ID.into(),
            major: dispatch::FAMILY_MAJOR,
        }],
        peer_uid: None,
    };
    let mut session = HostSession::connect(&path, &expect, Timeouts::default()).unwrap();
    let family = session
        .family_index(dispatch::FAMILY_ID, dispatch::FAMILY_MAJOR)
        .unwrap();
    let ids = DispatchIds::new(
        nv_stx_errors::ReconcileRef::Operation {
            operation_id: u128::from_be_bytes(RID),
        },
        [0; 32],
    )
    .unwrap();
    let stored_answer = DispatchResponse {
        status: 200,
        body: nv_stx_metadata::records::publication::encode_body(&managed_group()).unwrap(),
        etag_revision: Some(REVISION),
        audit_ref: Vec::new(),
    };
    let mut nested = 0;
    let mut serve = |n: nv_stx_extension_api::provider_channel::host::NestedRequest<'_>| {
        nested += 1;
        assert_eq!(n.method, dispatch::METHOD_METADATA_DISPATCH);
        let inner = dispatch::decode_request(n.body).unwrap();
        assert_eq!(inner.operation, INNER_GET);
        assert!(inner.principal.is_none());
        NestedAnswer::Respond(Ok(prost::Message::encode_to_vec(&stored_answer)))
    };
    let methods = [(family, dispatch::METHOD_METADATA_DISPATCH)];
    let reply = session
        .dispatch_serving(
            family,
            METHOD_FRONTEND_CONFIG_INTERNAL,
            &prost::Message::encode_to_vec(&internal_request()),
            std::time::Duration::from_secs(10),
            &ids,
            HostMethods {
                methods: &methods,
                serve: &mut serve,
            },
        )
        .unwrap();
    let r = dispatch::decode_response(&reply.body).unwrap();
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(
        json(&r)["text"]
            .as_str()
            .unwrap()
            .contains("# frontend fe1,")
    );
    assert_eq!(nested, 1);
    drop(session);
    t.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
