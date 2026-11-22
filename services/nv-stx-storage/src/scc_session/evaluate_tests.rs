//! S4.21 `internal.auz.evaluate` through the SCC session (`scc_metadata::Session::on_packet`), over the same in-memory
//! store (the real `ScopeGate` before every read) and a real kernel-minted `NamespaceAuthzReadGrant`. Tenancy and
//! authz, so deny and allow both (the rulings of nv-stx7 (SEAM-14), nv-stx5 (SEAM-03) and nv-stx (SEAM-17)):
//!
//! - ALLOW: a `namespace.admin` binding on the namespace; a time-limited one on qualified time.
//! - CONCEALED: no binding; another tenant's namespace; a binding on another namespace of the same tenant;
//!   `namespace.key-admin`; a system-home principal with no namespace binding; a principal outside the namespace's
//!   tenant; an unknown namespace, byte for byte the no-binding answer.
//! - STALE: a moved principal generation; a principal no longer Active.
//! - UNAVAILABLE: quorum loss (`MD_QUORUM_UNAVAILABLE`); a time-limited binding with no qualified time.
//! - Refused: a provider origin (the pinned test above), a body over 4 KiB or naming another request ID.

use super::*;
use nv_stx_auth::authz_evaluate::{
    Answer, EvaluateRequest, MAX_BODY, Unavailable, decode_request, decode_result, encode_request,
    encode_result,
};
use nv_stx_auth::catalogue::{ROLE_NAMESPACE_ADMIN, ROLE_NAMESPACE_KEY_ADMIN};
use nv_stx_metadata::authority::{NamespaceRoleBindingKey, PolicyStripeKey, StripeScope};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_metadata::records::role_binding::{
    BindingCondition, BindingScope, BindingScopeKind, NamespaceRoleBinding, RoleBindingState,
    binding_condition, binding_subject::Subject,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::{NamespaceId, RoleBindingId};

const RACKS: &str = "mgmt:namespaces.observability.racks.read";
const NS_A: [u8; 16] = [0x2A; 16];
const NS_B: [u8; 16] = [0x2B; 16];
const TENANT_2: [u8; 16] = [0x0F; 16];
const GEN: u64 = 3;
const POLICY: u64 = 9;

fn scope_of(tenant: [u8; 16], ns: [u8; 16]) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(tenant).unwrap(),
        namespace: NamespaceId::from_bytes(ns).unwrap(),
    }
}

/// A body any refusal test may send (its request ID is not the dispatch's: it is refused before it matters).
pub(super) fn any_body() -> Vec<u8> {
    encode_request(&rq([0x55; 16], TENANT, NS_A, GEN))
}

fn rq(rid: [u8; 16], tenant: [u8; 16], ns: [u8; 16], generation: u64) -> EvaluateRequest {
    EvaluateRequest {
        request_id: rid,
        principal: PrincipalId::from_bytes(PID).unwrap(),
        principal_state_generation: PrincipalStateGeneration::new(generation).unwrap(),
        action: RACKS.parse().unwrap(),
        tenant: TenantId::from_bytes(tenant).unwrap(),
        namespace: NamespaceId::from_bytes(ns).unwrap(),
        kms_op: None,
    }
}

impl Deps {
    /// The evaluate grant's own scope for `ns` of `tenant`, to encode the seed keys exactly as the read will.
    fn authz_scope(&self, tenant: [u8; 16], ns: [u8; 16]) -> MetadataScope {
        let live = AdmissionLive {
            local: self.local,
            admission: Some(self.local.admission),
        };
        let g = nv_stx_kernel::authority::mint_namespace_authz_read_grant(
            &live,
            &self.local,
            scope_of(tenant, ns),
            PrincipalId::from_bytes(PID).unwrap(),
            nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(5)),
        )
        .unwrap();
        MetadataScope::for_namespace_authz_read(g)
    }
    fn put_in<R: Record>(&self, s: &MetadataScope, k: &R::Key, r: &R) {
        let key = k.encode(s).unwrap();
        let mut body = Vec::new();
        r.encode_body(&mut body).unwrap();
        self.store.rows.lock().unwrap().insert(key, body);
    }
    /// A namespace the catalog knows under `tenant`, with its stripe 0 at [`POLICY`].
    fn namespace(&self, tenant: [u8; 16], ns: [u8; 16]) {
        self.known.lock().unwrap().push(scope_of(tenant, ns));
        self.put_in(
            &self.authz_scope(tenant, ns),
            &PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe: 0,
            },
            &PolicyStripe {
                policy_generation: POLICY,
            },
        );
    }
    /// The subject's `0x04`, homed in `home` (`None`: the system), in `state` at `generation`.
    fn subject(&self, home: Option<[u8; 16]>, state: u32, generation: u64) {
        let p = PrincipalRecord {
            principal_id: PID.to_vec(),
            kind: 1,
            home_tenant_id: home.map(|h| h.to_vec()).unwrap_or_default(),
            state,
            state_generation: generation,
        };
        self.put(
            &PrincipalKey {
                home: home.map(|h| TenantId::from_bytes(h).unwrap()),
                principal: PrincipalId::from_bytes(PID).unwrap(),
            },
            &p,
        );
    }
    /// A binding of the subject to `role` stored in `ns` of `tenant` (its scope names the same pair).
    fn bind(
        &self,
        tenant: [u8; 16],
        ns: [u8; 16],
        id: u8,
        role: [u8; 16],
        conditions: Vec<BindingCondition>,
    ) {
        let b = NamespaceRoleBinding {
            binding_id: vec![id; 16],
            subject: Some(Subject::PrincipalId(PID.to_vec())),
            role_id: role.to_vec(),
            scope: Some(BindingScope {
                kind: BindingScopeKind::Namespace as i32,
                tenant_id: tenant.to_vec(),
                namespace_id: ns.to_vec(),
                bucket_id: Vec::new(),
                prefix: Vec::new(),
            }),
            conditions,
            delegable: false,
            granted_by: vec![0x5A; 16],
            generation: 1,
            state: RoleBindingState::Active as i32,
            not_after_ns: None,
        };
        self.put_in(
            &self.authz_scope(tenant, ns),
            &NamespaceRoleBindingKey {
                binding: RoleBindingId::from_bytes([id; 16]).unwrap(),
            },
            &b,
        );
    }
}

/// One evaluate dispatch of `r` from the host, its body naming the dispatch's own request ID.
fn evaluate_as(
    s: &mut Session<'_, Deps>,
    origin: &DispatchOrigin,
    r: &EvaluateRequest,
) -> DispatchResponse {
    send_rid(s, origin, r.request_id, encode_request(r))
}

fn send_rid(
    s: &mut Session<'_, Deps>,
    origin: &DispatchOrigin,
    rid: [u8; 16],
    body: Vec<u8>,
) -> DispatchResponse {
    send_req(s, origin, rid, &request(OP_EVALUATE, rid, body))
}

fn send_req(
    s: &mut Session<'_, Deps>,
    origin: &DispatchOrigin,
    rid: [u8; 16],
    req: &DispatchRequest,
) -> DispatchResponse {
    let mut out = Vec::new();
    for p in split_dispatch(
        &rid,
        HandlerRole::Authorization,
        origin,
        &req.encode_to_vec(),
    ) {
        match s.on_packet(&encode_packet(p).unwrap()) {
            Next::Answer(a) => out.extend(a),
            Next::Close(why) => panic!("closed: {why}"),
        }
    }
    let mut enc = Vec::new();
    for b in &out {
        let ScBody::ProductDispatchResult(r) = b else {
            panic!("not a result: {b:?}")
        };
        enc.extend_from_slice(&r.fragment);
    }
    decode_response(&enc).unwrap()
}

/// The agent's reading of a 200 answer to `r`, echo checked.
fn answered(resp: &DispatchResponse, r: &EvaluateRequest) -> Answer {
    assert_eq!(resp.status, 200, "{:?}", detail_code(resp));
    decode_result(&resp.body).unwrap().checked(r).unwrap()
}

/// A store with namespaces A and B of [`TENANT`] and A' (the same namespace ID) of [`TENANT_2`] known, and the subject
/// Active at [`GEN`] in [`TENANT`].
fn deps() -> Deps {
    let d = Deps::new();
    d.namespace(TENANT, NS_A);
    d.namespace(TENANT, NS_B);
    d.namespace(TENANT_2, NS_A);
    d.subject(Some(TENANT), PRINCIPAL_ACTIVE, GEN);
    d
}

#[test]
fn s421_allow_namespace_admin_on_the_namespace() {
    let (l, d) = (launch(), deps());
    d.bind(TENANT, NS_A, 0x11, ROLE_NAMESPACE_ADMIN, Vec::new());
    let mut s = opened(&l, &d);
    let r = rq(fresh(), TENANT, NS_A, GEN);
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Allow {
            policy_generation: POLICY
        }
    );
    // one admission view, one transaction, the stripe and the subject's 0x04 (found under the tenant) read by key
    assert_eq!(d.counts(), (1, 1, 2));
}

#[test]
fn s421_concealed_for_every_no_and_byte_identical_to_an_unknown_namespace() {
    let rid = [0x77; 16];
    let concealed_bytes = |d: &Deps, tenant: [u8; 16], ns: [u8; 16]| {
        let l = launch();
        let mut s = opened(&l, d);
        let r = rq(rid, tenant, ns, GEN);
        let resp = evaluate_as(&mut s, &host(), &r);
        assert_eq!(answered(&resp, &r), Answer::Concealed);
        resp.body
    };
    // no binding at all
    let none = concealed_bytes(&deps(), TENANT, NS_A);
    // the same request where the namespace is unknown (this storage knows only TENANT's B and TENANT_2's A): nothing
    // read at all. The echo repeats the request, so only the same request can give the same bytes
    let d = Deps::new();
    d.namespace(TENANT, NS_B);
    d.namespace(TENANT_2, NS_A);
    d.subject(Some(TENANT), PRINCIPAL_ACTIVE, GEN);
    let unknown = concealed_bytes(&d, TENANT, NS_A);
    assert_eq!(d.counts(), (0, 0, 0));
    // SEAM-14 INV-AUZ-41: the agent sees the same bytes for a namespace that exists and one that does not
    assert_eq!(none, unknown);
    // another tenant's namespace: the binding is TENANT_2's namespace A; the subject asks TENANT's A, where it holds
    // nothing (and asking TENANT_2's A, the subject is outside that tenant)
    let d = deps();
    d.bind(TENANT_2, NS_A, 0x12, ROLE_NAMESPACE_ADMIN, Vec::new());
    assert_eq!(concealed_bytes(&d, TENANT, NS_A), none);
    let other_tenant = concealed_bytes(&d, TENANT_2, NS_A);
    // the same answer shape; only the echoed tenant differs
    assert_eq!(
        decode_result(&other_tenant)
            .unwrap()
            .checked(&rq(rid, TENANT_2, NS_A, GEN)),
        Ok(Answer::Concealed)
    );
    // cross-namespace: a binding on B, asking A of the same tenant
    let d = deps();
    d.bind(TENANT, NS_B, 0x13, ROLE_NAMESPACE_ADMIN, Vec::new());
    assert_eq!(concealed_bytes(&d, TENANT, NS_A), none);
    // namespace.key-admin on A: its role lacks the action
    let d = deps();
    d.bind(TENANT, NS_A, 0x14, ROLE_NAMESPACE_KEY_ADMIN, Vec::new());
    assert_eq!(concealed_bytes(&d, TENANT, NS_A), none);
    // a system-home principal (a super-admin) with no namespace binding
    let d = Deps::new();
    d.namespace(TENANT, NS_A);
    d.subject(None, PRINCIPAL_ACTIVE, GEN);
    assert_eq!(concealed_bytes(&d, TENANT, NS_A), none);
    // a role id the registered table does not hold grants nothing (custom roles are not readable yet)
    let d = deps();
    d.bind(TENANT, NS_A, 0x15, [0xC5; 16], Vec::new());
    assert_eq!(concealed_bytes(&d, TENANT, NS_A), none);
}

/// S4.22 task 2 slices 2-3: the namespace metrics read, `mgmt:namespaces.observability.metrics.get`, decided exactly as
/// the racks read on the same store (the agent's route asks this evaluate, as the racks route does).
/// - ALLOW: a `namespace.admin` binding on the namespace.
/// - CONCEALED, byte for byte the racks read's concealed answer but for the echoed action: no binding; a binding on
///   another namespace of the same tenant; `namespace.key-admin` on the namespace; a principal of another tenant
///   holding `namespace.admin` in its own tenant's namespace of the same ID.
#[test]
fn s422_the_namespace_metrics_read_is_decided_as_the_racks_read() {
    const METRICS: &str = "mgmt:namespaces.observability.metrics.get";
    let metrics = |rid: [u8; 16], tenant: [u8; 16]| EvaluateRequest {
        action: METRICS.parse().unwrap(),
        ..rq(rid, tenant, NS_A, GEN)
    };
    let decide = |d: &Deps, r: &EvaluateRequest| {
        let l = launch();
        let mut s = opened(&l, d);
        answered(&evaluate_as(&mut s, &host(), r), r)
    };
    // ALLOW
    let d = deps();
    d.bind(TENANT, NS_A, 0x21, ROLE_NAMESPACE_ADMIN, Vec::new());
    assert_eq!(
        decide(&d, &metrics(fresh(), TENANT)),
        Answer::Allow {
            policy_generation: POLICY
        }
    );
    // CONCEALED: no binding, a binding on B, key-admin on A, and the racks read concealed alike on each
    let on_b = deps();
    on_b.bind(TENANT, NS_B, 0x22, ROLE_NAMESPACE_ADMIN, Vec::new());
    let key_admin = deps();
    key_admin.bind(TENANT, NS_A, 0x23, ROLE_NAMESPACE_KEY_ADMIN, Vec::new());
    for d in [deps(), on_b, key_admin] {
        assert_eq!(decide(&d, &metrics(fresh(), TENANT)), Answer::Concealed);
        assert_eq!(
            decide(&d, &rq(fresh(), TENANT, NS_A, GEN)),
            Answer::Concealed
        );
    }
    // CONCEALED: a principal of TENANT_2 with namespace.admin on TENANT_2's A asks TENANT's A; PRESERVE in its own
    let d = Deps::new();
    d.namespace(TENANT, NS_A);
    d.namespace(TENANT_2, NS_A);
    d.subject(Some(TENANT_2), PRINCIPAL_ACTIVE, GEN);
    d.bind(TENANT_2, NS_A, 0x24, ROLE_NAMESPACE_ADMIN, Vec::new());
    assert_eq!(decide(&d, &metrics(fresh(), TENANT)), Answer::Concealed);
    assert_eq!(
        decide(&d, &metrics(fresh(), TENANT_2)),
        Answer::Allow {
            policy_generation: POLICY
        }
    );
}

/// The agent's pinned `internal.auz.evaluate` bodies (nv-stx-agent `mgmt/session/tests/ns_metrics.rs`,
/// `s422_ns_metrics_the_evaluate_the_agent_sends_is_the_pinned_wire_request`): its member asking A's and B's
/// namespace metrics route, hex.
const AGENT_GOLDEN_A: &str = include_str!(
    "../../../nv-stx-agent/src/mgmt/session/tests/fixtures/s422-ns-metrics-evaluate-a.hex"
);
const AGENT_GOLDEN_B: &str = include_str!(
    "../../../nv-stx-agent/src/mgmt/session/tests/fixtures/s422-ns-metrics-evaluate-b.hex"
);
/// The agent tests' identities, written out from its `cluster.rs` (`HOME_TENANT`), `racks.rs` (`NS_A`, `NS_B`) and
/// `ns_metrics.rs` (`MEMBER`); its session record stands at generation 3 ([`GEN`]).
const AGENT_HOME_TENANT: [u8; 16] = [0x61; 16];
const AGENT_NS_A: &str = "ns_01h00000000000000000000035";
const AGENT_NS_B: &str = "ns_01h00000000000000000000036";
const AGENT_MEMBER: [u8; 16] = [0xa1; 16];

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// S4.22 (XO tenancy MAJOR on #2921 M1): the bytes the agent's namespace metrics route actually sends (pinned on the
/// agent side through its real cluster listener) decided by this storage's real evaluator over the real catalogue, so
/// a miswire between the two (a wrong action, the namespace taken from anywhere but the path) fails one side or the
/// other. Each body is decoded as received; only its request ID is replaced by a fresh one (the dispatch's own).
/// - ALLOW: `namespace.admin` on A, the member asking A.
/// - CONCEALED: the member asking B with `namespace.admin` on A only; the member asking A with it on B only (and
///   PRESERVE: the same member asking B is then allowed).
// SEAM-14 INV-AUZ-15: the decided target is the namespace the agent's request names
#[test]
fn s422_the_agents_pinned_evaluate_request_is_decided_by_the_real_evaluator() {
    let home = AGENT_HOME_TENANT;
    let ns_a = *NamespaceId::parse_text(AGENT_NS_A).unwrap().as_bytes();
    let ns_b = *NamespaceId::parse_text(AGENT_NS_B).unwrap().as_bytes();
    // the agent's member is the principal this file's seeding helpers bind
    assert_eq!(PID, AGENT_MEMBER);
    let pinned = |golden: &str, ns: [u8; 16]| {
        let mut r = decode_request(&unhex(golden)).unwrap();
        // the pinned contract, read from the agent's bytes
        assert_eq!(
            r.action.as_str(),
            "mgmt:namespaces.observability.metrics.get"
        );
        assert_eq!(r.principal, PrincipalId::from_bytes(AGENT_MEMBER).unwrap());
        assert_eq!(r.principal_state_generation.get(), GEN);
        assert_eq!(r.tenant, TenantId::from_bytes(home).unwrap());
        assert_eq!(r.namespace, NamespaceId::from_bytes(ns).unwrap());
        r.request_id = fresh();
        r
    };
    let store = || {
        let d = Deps::new();
        d.namespace(home, ns_a);
        d.namespace(home, ns_b);
        d.subject(Some(home), PRINCIPAL_ACTIVE, GEN);
        d
    };
    let decide = |d: &Deps, r: &EvaluateRequest| {
        let l = launch();
        let mut s = opened(&l, d);
        answered(&evaluate_as(&mut s, &host(), r), r)
    };
    // ALLOW: namespace.admin on A, the member asking A
    let admin_a = store();
    admin_a.bind(home, ns_a, 0x31, ROLE_NAMESPACE_ADMIN, Vec::new());
    assert_eq!(
        decide(&admin_a, &pinned(AGENT_GOLDEN_A, ns_a)),
        Answer::Allow {
            policy_generation: POLICY
        }
    );
    // CONCEALED: the member asking B, holding namespace.admin on A only
    assert_eq!(
        decide(&admin_a, &pinned(AGENT_GOLDEN_B, ns_b)),
        Answer::Concealed
    );
    // CONCEALED: namespace.admin on B only, asking A; PRESERVE: the same store allows B
    let admin_b = store();
    admin_b.bind(home, ns_b, 0x32, ROLE_NAMESPACE_ADMIN, Vec::new());
    assert_eq!(
        decide(&admin_b, &pinned(AGENT_GOLDEN_A, ns_a)),
        Answer::Concealed
    );
    assert_eq!(
        decide(&admin_b, &pinned(AGENT_GOLDEN_B, ns_b)),
        Answer::Allow {
            policy_generation: POLICY
        }
    );
}

/// The SEAM-17 co-owner's item 2: the decision itself refuses a principal outside the namespace's tenant asking for
/// racks.read, though it holds namespace.admin in its own tenant's namespace of the same ID.
#[test]
fn s421_a_principal_outside_the_namespace_is_concealed() {
    let (l, d) = (launch(), Deps::new());
    d.namespace(TENANT, NS_A);
    d.namespace(TENANT_2, NS_A);
    d.subject(Some(TENANT_2), PRINCIPAL_ACTIVE, GEN);
    d.bind(TENANT_2, NS_A, 0x16, ROLE_NAMESPACE_ADMIN, Vec::new());
    let mut s = opened(&l, &d);
    let r = rq(fresh(), TENANT, NS_A, GEN);
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Concealed
    );
    // PRESERVE: in its own tenant it is allowed
    let r = rq(fresh(), TENANT_2, NS_A, GEN);
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Allow {
            policy_generation: POLICY
        }
    );
}

#[test]
fn s421_stale_on_a_moved_generation_or_a_principal_no_longer_active() {
    let (l, d) = (launch(), deps());
    d.bind(TENANT, NS_A, 0x11, ROLE_NAMESPACE_ADMIN, Vec::new());
    let mut s = opened(&l, &d);
    // the session was verified at 2; the row is at 3
    let r = rq(fresh(), TENANT, NS_A, 2);
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Stale
    );
    d.subject(Some(TENANT), PRINCIPAL_SUSPENDED, GEN);
    let r = rq(fresh(), TENANT, NS_A, GEN);
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Stale
    );
}

#[test]
fn s421_quorum_loss_is_unavailable_with_its_own_code() {
    let (l, d) = (launch(), deps());
    d.bind(TENANT, NS_A, 0x11, ROLE_NAMESPACE_ADMIN, Vec::new());
    d.store.unreachable.store(true, Ordering::SeqCst);
    let mut s = opened(&l, &d);
    let r = rq(fresh(), TENANT, NS_A, GEN);
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Unavailable(Unavailable::Quorum)
    );
}

/// nv-stx5's condition 4 (owner conditions on PR/auz-evaluate): a namespace the catalog knows whose NsPolicy stripe 0
/// row is absent is CONCEALED, byte for byte an unknown namespace, though the subject holds `namespace.admin` on it;
/// never an allow at generation 0 and never "exists".
#[test]
fn s421_c4_an_absent_stripe_row_is_concealed_like_an_unknown_namespace() {
    let rid = [0x78; 16];
    let r = rq(rid, TENANT, NS_A, GEN);
    // the catalog knows [TENANT, A] and the subject is bound on it, but no stripe row is stored
    let (l, d) = (launch(), Deps::new());
    d.known.lock().unwrap().push(scope_of(TENANT, NS_A));
    d.subject(Some(TENANT), PRINCIPAL_ACTIVE, GEN);
    d.bind(TENANT, NS_A, 0x11, ROLE_NAMESPACE_ADMIN, Vec::new());
    let mut s = opened(&l, &d);
    let absent = evaluate_as(&mut s, &host(), &r);
    assert_eq!(answered(&absent, &r), Answer::Concealed);
    // the same request where the catalog does not know the namespace at all
    let (l2, d2) = (launch(), Deps::new());
    d2.subject(Some(TENANT), PRINCIPAL_ACTIVE, GEN);
    let mut s2 = opened(&l2, &d2);
    let unknown = evaluate_as(&mut s2, &host(), &r);
    assert_eq!(absent.body, unknown.body);
    // PRESERVE: with the stripe row stored, the same binding allows
    d.namespace(TENANT, NS_A);
    let r = rq(fresh(), TENANT, NS_A, GEN);
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Allow {
            policy_generation: POLICY
        }
    );
}

/// nv-stx5's OD-MD-36 condition (b), 15 Nov 2026: with no stand-in loaded (the catalog knows no namespace), a namespace
/// whose stripe row and the subject's namespace.admin binding are both stored is still concealed, before anything is
/// read: rows in the store never stand in for the catalog's namespace-to-tenant fact.
#[test]
fn s421_od_md_36_no_stand_in_loaded_is_concealed_even_with_rows_stored() {
    let (l, d) = (launch(), Deps::new());
    d.subject(Some(TENANT), PRINCIPAL_ACTIVE, GEN);
    d.put_in(
        &d.authz_scope(TENANT, NS_A),
        &PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        },
        &PolicyStripe {
            policy_generation: POLICY,
        },
    );
    d.bind(TENANT, NS_A, 0x11, ROLE_NAMESPACE_ADMIN, Vec::new());
    let mut s = opened(&l, &d);
    let r = rq(fresh(), TENANT, NS_A, GEN);
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Concealed
    );
    assert_eq!(d.counts(), (0, 0, 0), "nothing read without the catalog");
}

/// The NamespaceOwnership row S3.6 slice 1b's create writes: namespace `ns` owned by `owner`, stored at `(tenant, ns)`'s
/// key (a row naming another tenant than its key's is a forged fixture no writer stores).
fn owned(d: &Deps, tenant: [u8; 16], ns: [u8; 16], owner: [u8; 16]) {
    use nv_stx_metadata::authority::NamespaceOwnershipKey;
    use nv_stx_metadata::records::namespace_create::{
        NAMESPACE_OWNERSHIP_ACTIVE, NamespaceOwnership,
    };
    d.put_in(
        &d.authz_scope(tenant, ns),
        &NamespaceOwnershipKey {
            scope: scope_of(tenant, ns),
        },
        &NamespaceOwnership {
            namespace_id: ns.to_vec(),
            tenant_id: owner.to_vec(),
            created_unix_ms: 1_800_000_000_000,
            state: NAMESPACE_OWNERSHIP_ACTIVE,
        },
    );
}

/// S3.6 slice 1b (nv-stx5's read-side condition; tenancy, so DENY and ALLOW): a namespace the catalog's stand-in does
/// not know is decided once its NamespaceOwnership row names the asked tenant. ALLOW: with the row, the subject's
/// `namespace.admin` binding allows. DENY (concealed, byte for byte an unknown namespace): no row; another tenant's
/// scope on the same namespace ID; a row at the asked pair whose value names another tenant.
#[test]
fn s36b_a_namespace_known_by_its_ownership_row_is_decided_and_never_for_another_tenant() {
    let (l, d) = (launch(), Deps::new());
    d.owner_rows.store(true, Ordering::SeqCst);
    d.subject(Some(TENANT), PRINCIPAL_ACTIVE, GEN);
    d.put_in(
        &d.authz_scope(TENANT, NS_A),
        &PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        },
        &PolicyStripe {
            policy_generation: POLICY,
        },
    );
    d.bind(TENANT, NS_A, 0x11, ROLE_NAMESPACE_ADMIN, Vec::new());
    let mut s = opened(&l, &d);
    let rid = [0x7A; 16];
    let r = rq(rid, TENANT, NS_A, GEN);
    // DENY: no ownership row (nor stand-in): concealed
    let none = evaluate_as(&mut s, &host(), &r);
    assert_eq!(answered(&none, &r), Answer::Concealed);
    // ALLOW: the row names TENANT
    owned(&d, TENANT, NS_A, TENANT);
    let r2 = rq(fresh(), TENANT, NS_A, GEN);
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r2), &r2),
        Answer::Allow {
            policy_generation: POLICY
        }
    );
    let pid = PrincipalId::from_bytes(PID).unwrap();
    assert!(evaluate::namespace_owned_by_row(
        &d,
        &scope_of(TENANT, NS_A),
        pid
    ));
    // DENY: TENANT_2's scope on the same namespace ID reads its own pair's key, which holds nothing
    assert!(!evaluate::namespace_owned_by_row(
        &d,
        &scope_of(TENANT_2, NS_A),
        pid
    ));
    let r3 = rq(rid, TENANT_2, NS_A, GEN);
    let other = evaluate_as(&mut opened(&launch(), &d), &host(), &r3);
    assert_eq!(answered(&other, &r3), Answer::Concealed);
    // DENY: a row at TENANT_2's pair whose value names TENANT is never TENANT_2's (the stored tenant decides)
    owned(&d, TENANT_2, NS_B, TENANT);
    assert!(!evaluate::namespace_owned_by_row(
        &d,
        &scope_of(TENANT_2, NS_B),
        pid
    ));
    // the no-row answer is byte for byte the unknown-namespace answer of a store without the switch
    let (l2, d2) = (launch(), Deps::new());
    d2.subject(Some(TENANT), PRINCIPAL_ACTIVE, GEN);
    let unknown = evaluate_as(&mut opened(&l2, &d2), &host(), &r);
    assert_eq!(none.body, unknown.body);
}

/// S3.6 slice 1b, nv-stx5's M1 (the SEAM-03 owner's review condition on #3279; SEAM-14 INV-AUZ-15/16): no existence
/// oracle across tenants. A principal of [`TENANT`] asks about [`TENANT_2`]'s EXISTING namespace B, created as the
/// slice 1b create leaves it (its NamespaceOwnership `0x02` row naming [`TENANT_2`] and its stripe 0, no catalog
/// stand-in). For the same request it receives the byte-identical dispatch response (status, body, ETag revision and
/// audit ref, and their wire encoding) it receives where B was never created. A never-created namespace ID asked of
/// the same store is the same concealed answer: each body is storage's canonical concealed encoding of its own
/// request, so the two differ only in the echoed namespace ID (the echo repeats the request field for field).
/// PRESERVE: B exists, so [`TENANT_2`]'s own `namespace.admin` principal is allowed on it.
#[test]
fn s36b_m1_another_tenants_existing_namespace_is_byte_identical_to_an_absent_one() {
    const NS_NEVER: [u8; 16] = [0x3C; 16];
    let rid = [0x7B; 16];
    let pid = PrincipalId::from_bytes(PID).unwrap();
    // TENANT_2's namespace B as the create leaves it: its ownership row and stripe 0, read only through the row switch
    let created = |d: &Deps| {
        d.put_in(
            &d.authz_scope(TENANT_2, NS_B),
            &PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe: 0,
            },
            &PolicyStripe {
                policy_generation: POLICY,
            },
        );
        owned(d, TENANT_2, NS_B, TENANT_2);
    };
    let store = |home: [u8; 16], with_b: bool| {
        let d = Deps::new();
        d.owner_rows.store(true, Ordering::SeqCst);
        d.subject(Some(home), PRINCIPAL_ACTIVE, GEN);
        if with_b {
            created(&d);
        }
        d
    };
    let ask = |d: &Deps, ns: [u8; 16]| {
        let r = rq(rid, TENANT_2, ns, GEN);
        let resp = evaluate_as(&mut opened(&launch(), d), &host(), &r);
        assert_eq!(answered(&resp, &r), Answer::Concealed);
        resp
    };
    // TENANT's principal; B exists (its row names TENANT_2: past the namespace gate), NS_NEVER was never created
    let exists = store(TENANT, true);
    assert!(evaluate::namespace_owned_by_row(
        &exists,
        &scope_of(TENANT_2, NS_B),
        pid
    ));
    assert!(!evaluate::namespace_owned_by_row(
        &exists,
        &scope_of(TENANT_2, NS_NEVER),
        pid
    ));
    let existing = ask(&exists, NS_B);
    // DENY (no oracle): the same request where B was never created at all
    let absent = ask(&store(TENANT, false), NS_B);
    assert_eq!(existing, absent);
    assert_eq!(existing.encode_to_vec(), absent.encode_to_vec());
    // DENY (no oracle): a never-created namespace ID in the same store is the same concealed answer, field for field
    let never = ask(&exists, NS_NEVER);
    assert_eq!(
        (never.status, never.etag_revision, &never.audit_ref),
        (existing.status, existing.etag_revision, &existing.audit_ref)
    );
    assert_eq!(
        existing.body,
        encode_result(&rq(rid, TENANT_2, NS_B, GEN), Answer::Concealed)
    );
    assert_eq!(
        never.body,
        encode_result(&rq(rid, TENANT_2, NS_NEVER, GEN), Answer::Concealed)
    );
    // PRESERVE: B exists for its own tenant: TENANT_2's principal holding namespace.admin on it is allowed
    let own = store(TENANT_2, true);
    own.bind(TENANT_2, NS_B, 0x31, ROLE_NAMESPACE_ADMIN, Vec::new());
    let r = rq(fresh(), TENANT_2, NS_B, GEN);
    assert_eq!(
        answered(&evaluate_as(&mut opened(&launch(), &own), &host(), &r), &r),
        Answer::Allow {
            policy_generation: POLICY
        }
    );
}

/// nv-stx5's condition 3: the echoed generation is NsPolicy stripe 0's value at each evaluate's own read, never kept
/// from an earlier dispatch on the same session: a bump between two evaluates is answered at once.
#[test]
fn s421_c3_the_echoed_generation_is_the_stripes_value_at_each_read() {
    let (l, d) = (launch(), deps());
    d.bind(TENANT, NS_A, 0x11, ROLE_NAMESPACE_ADMIN, Vec::new());
    let mut s = opened(&l, &d);
    let r = rq(fresh(), TENANT, NS_A, GEN);
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Allow {
            policy_generation: POLICY
        }
    );
    // a writer bumps the namespace's stripes (every one, as role_binding_admin's bump_ns_policy does): stripe 0 moves
    d.put_in(
        &d.authz_scope(TENANT, NS_A),
        &PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        },
        &PolicyStripe {
            policy_generation: POLICY + 1,
        },
    );
    let r = rq(fresh(), TENANT, NS_A, GEN);
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Allow {
            policy_generation: POLICY + 1
        }
    );
}

#[test]
fn s421_a_time_limited_binding_counts_only_on_qualified_time() {
    let not_after = |ms: u64| {
        vec![BindingCondition {
            condition: Some(binding_condition::Condition::NotAfterMs(ms)),
        }]
    };
    // no qualified time: UNAVAILABLE, never an allow and never a concealed "no"
    let l = launch();
    let mut d = deps();
    d.time = None;
    d.bind(
        TENANT,
        NS_A,
        0x11,
        ROLE_NAMESPACE_ADMIN,
        not_after(T0 + 60_000),
    );
    let mut s = opened(&l, &d);
    let r = rq(fresh(), TENANT, NS_A, GEN);
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Unavailable(Unavailable::Dependency)
    );
    // qualified time inside the bound: ALLOW
    let d = deps();
    d.bind(
        TENANT,
        NS_A,
        0x11,
        ROLE_NAMESPACE_ADMIN,
        not_after(T0 + 60_000),
    );
    let mut s = opened(&l, &d);
    let r = rq(fresh(), TENANT, NS_A, GEN);
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Allow {
            policy_generation: POLICY
        }
    );
    // the bound falls inside the reading's interval: not granted at its upper end, so CONCEALED
    let d = deps();
    d.bind(TENANT, NS_A, 0x11, ROLE_NAMESPACE_ADMIN, not_after(T0));
    let mut s = opened(&l, &d);
    let r = rq(fresh(), TENANT, NS_A, GEN);
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Concealed
    );
}

#[test]
fn s421_a_body_over_the_cap_or_naming_another_request_is_refused_before_any_read() {
    let (l, d) = (launch(), deps());
    d.bind(TENANT, NS_A, 0x11, ROLE_NAMESPACE_ADMIN, Vec::new());
    let mut s = opened(&l, &d);
    let rid = fresh();
    let mut big = encode_request(&rq(rid, TENANT, NS_A, GEN));
    big.resize(MAX_BODY + 1, 0);
    let resp = send_rid(&mut s, &host(), rid, big);
    assert_eq!(detail_code(&resp), "ERR_MALFORMED_MESSAGE");
    // the body names another request than the dispatch. `fresh()` is a process-wide counter whose IDs repeat one byte
    // in 1..=250, so the body's ID uses 0xFF, which it never yields: with 0x66 the two collided whenever the shared
    // counter reached 102 under threaded libtest, and the dispatch was answered (nv-stx5 and nv-stx8, 20 Nov 2026)
    let other = [0xFF; 16];
    let rid = fresh();
    assert_ne!(rid, other);
    let resp = send_rid(
        &mut s,
        &host(),
        rid,
        encode_request(&rq(other, TENANT, NS_A, GEN)),
    );
    assert_eq!(detail_code(&resp), "ERR_MALFORMED_MESSAGE");
    assert_eq!(d.counts(), (0, 0, 0));
    // PRESERVE: the same body under its own request ID is answered
    let r = rq(fresh(), TENANT, NS_A, GEN);
    assert!(matches!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Allow { .. }
    ));
}

// ---- S4.14: the KMS admin assertion -------------------------------------------------------------------------------

mod s414 {
    use super::*;
    use crate::scc_session::kms_assertion::tests::{TestMinter, kms_verifies, scope};
    use nv_stx_auth::authz_evaluate::{KmsOp, Minted, encode_request};
    use nv_stx_types::id::CredentialId;

    const KEYS: &str = "mgmt:namespaces.keys.list";
    const OP_BODY: &[u8] = b"\x18\x01";

    fn keys_rq(rid: [u8; 16]) -> EvaluateRequest {
        EvaluateRequest {
            action: KEYS.parse().unwrap(),
            kms_op: Some(KmsOp {
                op: 0x0228,
                op_digest: nv_stx_auth::assertion::op_digest(OP_BODY),
                session_id: CredentialId::from_bytes(SID).unwrap(),
            }),
            ..rq(rid, TENANT, NS_A, GEN)
        }
    }

    fn minted(resp: &DispatchResponse, r: &EvaluateRequest) -> Minted {
        assert_eq!(resp.status, 200, "{:?}", detail_code(resp));
        decode_result(&resp.body)
            .unwrap()
            .checked_minted(r)
            .unwrap()
    }

    fn with_minter(d: Deps, m: TestMinter) -> (Deps, std::sync::Arc<TestMinter>) {
        let m = std::sync::Arc::new(m);
        let mut d = d;
        d.minter = Some(m.clone());
        (d, m)
    }

    /// ALLOW: `namespace.key-admin` on the namespace, a qualified reading and a KMS authority: the evaluate answers
    /// ALLOW with an assertion the KMS's checks pass for exactly this op, body and namespace, naming the granting role.
    #[test]
    fn s414_allow_mints_the_assertion_the_kms_verifies() {
        let (d, m) = with_minter(deps(), TestMinter::valid());
        d.bind(TENANT, NS_A, 0x21, ROLE_NAMESPACE_KEY_ADMIN, Vec::new());
        let l = launch();
        let mut s = opened(&l, &d);
        let r = keys_rq(fresh());
        let Minted::Allow {
            policy_generation,
            assertion,
        } = minted(&evaluate_as(&mut s, &host(), &r), &r)
        else {
            panic!("not an allow")
        };
        assert_eq!(policy_generation, POLICY);
        let a = kms_verifies(&m.ca, &assertion, 0x0228, OP_BODY, scope()).unwrap();
        assert_eq!(
            a.roles,
            ["namespace.key-admin".to_owned()].into_iter().collect()
        );
        assert_eq!(a.principal_id, r.principal);
        // the racks request (no kms_op) under the same deps carries no assertion
        let racks = rq(fresh(), TENANT, NS_A, GEN);
        let resp = evaluate_as(&mut s, &host(), &racks);
        assert_eq!(
            decode_result(&resp.body).unwrap().checked(&racks).unwrap(),
            Answer::Concealed
        );
    }

    /// DENY: a principal holding only `namespace.admin` (an operator) is concealed for the key list, nothing minted.
    #[test]
    fn s414_namespace_admin_is_refused_the_key_list() {
        let (d, _m) = with_minter(deps(), TestMinter::valid());
        d.bind(TENANT, NS_A, 0x22, ROLE_NAMESPACE_ADMIN, Vec::new());
        let l = launch();
        let mut s = opened(&l, &d);
        let r = keys_rq(fresh());
        assert_eq!(
            minted(&evaluate_as(&mut s, &host(), &r), &r),
            Minted::Other(Answer::Concealed)
        );
    }

    /// DENY (R3): an ALLOW that cannot be minted is UNAVAILABLE, never an ALLOW without the assertion: no minter (no
    /// KMS client), and no qualified time on a production node.
    #[test]
    fn s414_an_allow_without_a_mint_is_unavailable() {
        let d = deps();
        d.bind(TENANT, NS_A, 0x23, ROLE_NAMESPACE_KEY_ADMIN, Vec::new());
        let l = launch();
        let mut s = opened(&l, &d);
        let r = keys_rq(fresh());
        assert_eq!(
            minted(&evaluate_as(&mut s, &host(), &r), &r),
            Minted::Other(Answer::Unavailable(Unavailable::Dependency))
        );
        let (mut d, _m) = with_minter(deps(), TestMinter::valid());
        d.time = Some(wire::ServedTime {
            quality: wire::QUALITY_TEST_CLOCK,
            ..AT
        });
        d.bind(TENANT, NS_A, 0x24, ROLE_NAMESPACE_KEY_ADMIN, Vec::new());
        let l = launch();
        let mut s = opened(&l, &d);
        let r = keys_rq(fresh());
        assert_eq!(
            minted(&evaluate_as(&mut s, &host(), &r), &r),
            Minted::Other(Answer::Unavailable(Unavailable::Dependency))
        );
        // a malformed kms_op is refused whole
        let mut w = nv_stx_auth::authz_evaluate::AuthzEvaluateRequest::decode(
            encode_request(&r).as_slice(),
        )
        .unwrap();
        w.kms_op.as_mut().unwrap().op = 0;
        let rid = fresh();
        w.request_id = rid.to_vec();
        let resp = send_rid(&mut s, &host(), rid, w.encode_to_vec());
        assert_ne!(resp.status, 200);
    }
}

// ---- S4.10b2-1b: the key-domain registration's storage halves through the real evaluate ---------------------------

mod s410b2_1b {
    use super::*;
    use crate::scc_metadata::security_domain_registration::tests::source;
    use crate::scc_metadata::security_domain_registration::{Mode, Sources, prepare, store};
    use crate::scc_session::kms_assertion::tests::{TestMinter, kms_verifies};
    use nv_stx_auth::authz_evaluate::{KmsOp, Minted};
    use nv_stx_types::id::{AuditEventId, BucketId, CommitId, CredentialId, OutboxEventId};

    const REGISTER: &str = "mgmt:namespaces.keys.security_domains.register";
    const RID: [u8; 16] = [0x41; 16];

    /// The route's op body as the agent builds it: security domain 0x0C.., no BEP, AES-256-GCM version 1.
    fn op_body() -> Vec<u8> {
        nv_stx_kms_proto::admin::RegisterSecurityDomainBody {
            security_domain_id: vec![0x0C; 16],
            bep_id: Vec::new(),
            suite_code: u32::from(nv_stx_types::repr::ENCRYPTION_AES_256_GCM),
            suite_version: 1,
        }
        .encode_to_vec()
    }

    /// The agent's evaluate for the registration of `ns`: field 5 names op 0x0201 over [`op_body`].
    fn register_rq(rid: [u8; 16], ns: [u8; 16]) -> EvaluateRequest {
        EvaluateRequest {
            action: REGISTER.parse().unwrap(),
            kms_op: Some(KmsOp {
                op: 0x0201,
                op_digest: nv_stx_auth::assertion::op_digest(&op_body()),
                session_id: CredentialId::from_bytes(SID).unwrap(),
            }),
            ..rq(rid, TENANT, ns, GEN)
        }
    }

    fn minted(resp: &DispatchResponse, r: &EvaluateRequest) -> Minted {
        assert_eq!(resp.status, 200, "{:?}", detail_code(resp));
        decode_result(&resp.body)
            .unwrap()
            .checked_minted(r)
            .unwrap()
    }

    fn with_minter(d: Deps) -> (Deps, std::sync::Arc<TestMinter>) {
        let m = std::sync::Arc::new(TestMinter::valid());
        let mut d = d;
        d.minter = Some(m.clone());
        (d, m)
    }

    /// One evaluate of the registration of `ns` by a fresh session over `d`.
    fn decide(d: &Deps, ns: [u8; 16]) -> (EvaluateRequest, Minted) {
        let l = launch();
        let mut s = opened(&l, d);
        let r = register_rq(fresh(), ns);
        let m = minted(&evaluate_as(&mut s, &host(), &r), &r);
        (r, m)
    }

    /// A binding of the subject to `namespace.key-admin` scoped to one BUCKET of `NS_A`.
    fn bind_bucket_key_admin(d: &Deps) {
        let b = NamespaceRoleBinding {
            binding_id: vec![0x39; 16],
            subject: Some(Subject::PrincipalId(PID.to_vec())),
            role_id: ROLE_NAMESPACE_KEY_ADMIN.to_vec(),
            scope: Some(BindingScope {
                kind: BindingScopeKind::Bucket as i32,
                tenant_id: TENANT.to_vec(),
                namespace_id: NS_A.to_vec(),
                bucket_id: BucketId::from_bytes([0xB1; 16])
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
                prefix: Vec::new(),
            }),
            conditions: Vec::new(),
            delegable: false,
            granted_by: vec![0x5A; 16],
            generation: 1,
            state: RoleBindingState::Active as i32,
            not_after_ns: None,
        };
        d.put_in(
            &d.authz_scope(TENANT, NS_A),
            &NamespaceRoleBindingKey {
                binding: RoleBindingId::from_bytes([0x39; 16]).unwrap(),
            },
            &b,
        );
    }

    /// (nv-stx7's SEAM-14 ruling Q3 (a), (d)) ALLOW: `namespace.key-admin` of the namespace mints for op 0x0201 an
    /// assertion the KMS verifies, with roles exactly {"namespace.key-admin"}. DENY (concealed, nothing minted): a
    /// namespace admin without key-admin, another namespace's key-admin, and a key-admin binding scoped to a bucket.
    #[test]
    fn s410b2_1b_only_the_namespaces_key_admin_mints_the_registration() {
        let (d, m) = with_minter(deps());
        d.bind(TENANT, NS_A, 0x31, ROLE_NAMESPACE_KEY_ADMIN, Vec::new());
        let (r, got) = decide(&d, NS_A);
        let Minted::Allow { assertion, .. } = got else {
            panic!("not an allow: {got:?}")
        };
        let a = kms_verifies(
            &m.ca,
            &assertion,
            0x0201,
            &op_body(),
            scope_of(TENANT, NS_A),
        )
        .unwrap();
        assert_eq!(
            a.roles,
            ["namespace.key-admin".to_owned()].into_iter().collect()
        );
        assert_eq!(a.principal_id, r.principal);
        let concealed = Minted::Other(Answer::Concealed);
        // DENY: a namespace admin without key-admin
        let (d, _m) = with_minter(deps());
        d.bind(TENANT, NS_A, 0x32, ROLE_NAMESPACE_ADMIN, Vec::new());
        assert_eq!(decide(&d, NS_A).1, concealed, "namespace admin");
        // DENY: another namespace's key-admin
        let (d, _m) = with_minter(deps());
        d.bind(TENANT, NS_B, 0x33, ROLE_NAMESPACE_KEY_ADMIN, Vec::new());
        assert_eq!(
            decide(&d, NS_A).1,
            concealed,
            "another namespace's key-admin"
        );
        // DENY: a bucket-scoped key-admin
        let (d, _m) = with_minter(deps());
        bind_bucket_key_admin(&d);
        assert_eq!(decide(&d, NS_A).1, concealed, "a bucket-scoped key-admin");
    }

    /// The forwarded inner request CP-023 sends for `mode` (fields 4, 9 and 14 of the open dispatch), carrying
    /// `assertion` over [`op_body`] and the KMS audit index.
    fn forward(mode: Mode, assertion: &[u8], kms_audit_index: u64) -> DispatchRequest {
        use nv_stx_mgmt_api::dispatch::{self as d, ScopeKind, ScopeRef};
        DispatchRequest {
            request_id: RID.to_vec(),
            operation: match mode {
                Mode::Check => "metadata.security_domain_registration.check",
                Mode::Record => "metadata.security_domain_registration.record",
            }
            .into(),
            target_chain: vec![
                ScopeRef {
                    kind: ScopeKind::Tenant as i32,
                    id: TENANT.to_vec(),
                },
                ScopeRef {
                    kind: ScopeKind::Namespace as i32,
                    id: NS_A.to_vec(),
                },
            ],
            principal: Some(d::PrincipalContext {
                principal_id: PID.to_vec(),
                kind: d::PrincipalKind::LocalUser as i32,
                home_tenant_id: TENANT.to_vec(),
                credential_id: SID.to_vec(),
                credential_generation: 3,
                authority: Some(d::AuthorityScope {
                    kind: d::AuthorityKind::Cluster as i32,
                    id: CLUSTER.to_vec(),
                }),
            }),
            idempotency: Some(d::IdempotencyBinding {
                key_fingerprint: vec![0xA1; 8],
                binding_digest: vec![0xD1; 32],
                actor_key_digest: vec![0xA7; 32],
            }),
            body: nv_stx_metadata::records::security_domain_registration::RegistrationForward {
                op_body: op_body(),
                assertion: assertion.to_vec(),
                kms_audit_index,
            }
            .encode_to_vec(),
            deadline_unix_ms: T0 + 5_000,
            principal_state_generation: GEN,
            ..DispatchRequest::default()
        }
    }

    /// Storage's REAL check or record (`security_domain_registration::{prepare, store}`) of `forward` over the deps'
    /// gated store, under the purpose-59 scope the kernel's grant would build for `mode`.
    fn serve(d: &Deps, m: &TestMinter, mode: Mode, req: &DispatchRequest) -> DispatchResponse {
        let own = source(m);
        let (p, src) = match prepare(&RID, req, mode, || {
            Ok(Sources {
                source: &own,
                boot_epoch: 1,
                now: AT,
                node: [0x4E; 16],
            })
        }) {
            Ok(x) => x,
            Err(r) => return r,
        };
        let commit = CommitId::from_bytes([0x77; 16]).unwrap();
        let deadline = nv_stx_errors::Deadline::after(
            std::time::Instant::now(),
            std::time::Duration::from_secs(5),
        );
        let ns = (
            TenantId::from_bytes(TENANT).unwrap(),
            NamespaceId::from_bytes(NS_A).unwrap(),
        );
        let principal = PrincipalId::from_bytes(PID).unwrap();
        let scope = match mode {
            Mode::Check => MetadataScope::for_test_security_domain_registration_check(
                ns.0, ns.1, commit, deadline, principal,
            ),
            Mode::Record => MetadataScope::for_test_security_domain_registration(
                ns.0, ns.1, commit, deadline, principal,
            ),
        };
        let ids = (
            commit,
            AuditEventId::from_bytes([0xAE; 16]).unwrap(),
            OutboxEventId::from_bytes([0xE3; 16]).unwrap(),
        );
        d.rt.block_on(store(&d.store, &RID, &p, &src, &scope, POLICY, ids))
    }

    fn rows(d: &Deps) -> usize {
        d.store.rows.lock().unwrap().len()
    }

    /// (XO Q7, nv-stx3's conditions 2-4; nv-stx's SEAM-03 ruling (a) 4-5) The route's storage halves for real: storage's
    /// evaluate mints the key-admin's 0x0201 assertion, then CP-023's check (204: absent, nothing written) and, after
    /// the KMS's STATUS_OK, its record: 200 `changed: true` with the T1 AuditRef and the KMS K1 index, the 0xC3 row,
    /// its idempotency row and ONE audit row (event and head) in one commit. The same key replays the first answer
    /// with nothing written, at the check and at the record. DENY twin: a namespace admin without key-admin gets no
    /// assertion (the route's concealed answer), so nothing is relayed and nothing is written.
    #[test]
    fn s410b2_1b_the_real_storage_halves_record_for_a_key_admin_and_nothing_for_another() {
        let (d, m) = with_minter(deps());
        d.bind(TENANT, NS_A, 0x31, ROLE_NAMESPACE_KEY_ADMIN, Vec::new());
        d.store.writable.store(true, Ordering::SeqCst);
        let Minted::Allow { assertion, .. } = decide(&d, NS_A).1 else {
            panic!("not an allow")
        };
        let seeded = rows(&d);
        let check = serve(&d, &m, Mode::Check, &forward(Mode::Check, &assertion, 0));
        assert_eq!(check.status, 204, "absent: CP-023 may ask the KMS");
        assert_eq!(rows(&d), seeded, "the check writes nothing");
        let rec = serve(&d, &m, Mode::Record, &forward(Mode::Record, &assertion, 41));
        assert_eq!(rec.status, 200, "{:?}", String::from_utf8_lossy(&rec.body));
        assert!(
            !rec.audit_ref.is_empty(),
            "this key's registration carries its AuditRef"
        );
        let v: serde_json::Value = serde_json::from_slice(&rec.body).unwrap();
        assert_eq!(v["changed"], true);
        assert_eq!(v["kms_audit_index"], "41");
        assert_eq!(v["suite"], "aes-256-gcm");
        assert_eq!(
            v["security_domain_id"],
            nv_stx_types::id::SecurityDomainId::from_bytes([0x0C; 16])
                .unwrap()
                .to_text()
        );
        assert!(v["audit_ref"].is_object());
        assert_eq!(
            rows(&d),
            seeded + 4,
            "the 0xC3 row, its 0x0B row, one audit event and its partition head"
        );
        // the same key: the first answer and its AuditRef, nothing written (the check answers it before the KMS)
        let again = serve(&d, &m, Mode::Check, &forward(Mode::Check, &assertion, 0));
        assert_eq!(
            (again.status, &again.body, &again.audit_ref),
            (200, &rec.body, &rec.audit_ref)
        );
        let again = serve(&d, &m, Mode::Record, &forward(Mode::Record, &assertion, 41));
        assert_eq!(
            (again.status, &again.body, &again.audit_ref),
            (200, &rec.body, &rec.audit_ref)
        );
        assert_eq!(rows(&d), seeded + 4);

        // DENY twin: a namespace admin without key-admin
        let (d, _m) = with_minter(deps());
        d.bind(TENANT, NS_A, 0x32, ROLE_NAMESPACE_ADMIN, Vec::new());
        d.store.writable.store(true, Ordering::SeqCst);
        let seeded = rows(&d);
        assert_eq!(decide(&d, NS_A).1, Minted::Other(Answer::Concealed));
        assert_eq!(rows(&d), seeded, "nothing written");
    }
}

/// S2.7 task 3 slice 3 (nv-stx3's SEAM-17 ruling of 16 November 2026): fields 6 and 7 are never evaluate inputs.
/// DENY: an evaluate dispatch carrying a path parameter, a query parameter or both is `ERR_MALFORMED_MESSAGE` before
/// any read, even with a body that would be allowed. PRESERVE: the same body with neither field is the ALLOW, at the
/// body's `[tenant, namespace]`.
#[test]
fn s27c_path_params_never_reach_the_evaluate() {
    use nv_stx_mgmt_api::dispatch::PathParam;
    let (l, d) = (launch(), deps());
    d.bind(TENANT, NS_A, 0x11, ROLE_NAMESPACE_ADMIN, Vec::new());
    let mut s = opened(&l, &d);
    let path = || {
        vec![PathParam {
            name: "plugin_binding_id".into(),
            value: "bd_0123456789abcdefghjkmnpqrs".into(),
        }]
    };
    let query = || {
        vec![PathParam {
            name: "frontend".into(),
            value: "fe1".into(),
        }]
    };
    for (path_params, query) in [
        (path(), Vec::new()),
        (Vec::new(), query()),
        (path(), query()),
    ] {
        let rid = fresh();
        let mut req = request(
            OP_EVALUATE,
            rid,
            encode_request(&rq(rid, TENANT, NS_A, GEN)),
        );
        req.path_params = path_params;
        req.query = query;
        let resp = send_req(&mut s, &host(), rid, &req);
        assert_eq!(detail_code(&resp), "ERR_MALFORMED_MESSAGE", "{req:?}");
        assert_eq!(d.counts(), (0, 0, 0));
    }
    let r = rq(fresh(), TENANT, NS_A, GEN);
    assert!(matches!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Allow { .. }
    ));
}

// S5.8 slice 1 part J: a bed-seeded system principal logs in and is decided here (the seed is bed-only)
#[cfg(feature = "bed-config-source")]
#[path = "bed_login_tests.rs"]
mod bed_login_tests;
