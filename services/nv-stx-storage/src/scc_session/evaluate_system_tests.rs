//! S5.8 slice 1, SEAM-14 part I: `internal.auz.evaluate` over the `[System]` target through the SCC session
//! (`scc_metadata::Session::on_packet`), over the same in-memory store (the real `ScopeGate` before every read) and a
//! real kernel-minted `RoleBindingReadGrant`. Security-relevant (who reads the cluster's infrastructure), so every
//! deny has its allow (nv-stx7's ruling, assurance 1):
//!
//! - ALLOW: the system-home root, implicitly (no binding); a planted Active System `0x06` binding of
//!   `system.infrastructure-admin`. Each ALLOW carries the snapshot TSO and CP-019's facts digest of the rows read.
//! - DENY (`CONCEALED`): a tenant-home principal, the tenant root included (named as the root, and holding an Active
//!   System binding); a system principal that is neither root nor bound; a Revoked binding; another principal's
//!   binding; another action; another cluster's System target (nothing read).
//! - Refused (`ERR_MALFORMED_MESSAGE`, nothing read): a target naming both kinds, or neither; a dispatch carrying
//!   `path_params` or `query` (System and namespace alike).
//! - STALE: a moved principal generation. UNAVAILABLE: quorum loss.

use super::*;
use nv_stx_auth::authz_evaluate::{
    AuthzEvaluateRequest, AuthzTargetWire, SystemAnswer, SystemEvaluateRequest, Unavailable,
    decode_system_result, encode_request, encode_system_request,
};
use nv_stx_auth::catalogue::{ROLE_NAMESPACE_ADMIN, ROLE_SYSTEM_INFRASTRUCTURE_ADMIN};
use nv_stx_cp_019_tikv_metadata::system_authz::facts_digest;
use nv_stx_kernel::authority::DispatchOriginRef;
use nv_stx_metadata::authority::RoleBindingKey;
use nv_stx_metadata::records::role_binding::{
    BindingCondition, BindingScope, BindingScopeKind, RoleBinding, RoleBindingState,
    binding_condition, binding_subject::Subject,
};
use nv_stx_mgmt_api::dispatch::PathParam;
use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::RoleBindingId;

const READ: &str = "mgmt:system.ingress_groups.read";
const RACKS: &str = "mgmt:namespaces.observability.racks.read";
const GEN: u64 = 4;
const OTHER_PID: [u8; 16] = [0xB2; 16];

fn pid() -> PrincipalId {
    PrincipalId::from_bytes(PID).unwrap()
}

fn srq(rid: [u8; 16], action: &str, generation: u64) -> SystemEvaluateRequest {
    SystemEvaluateRequest {
        request_id: rid,
        principal: pid(),
        principal_state_generation: PrincipalStateGeneration::new(generation).unwrap(),
        action: action.parse().unwrap(),
        cluster: ClusterId::from_bytes(CLUSTER).unwrap(),
    }
}

impl Deps {
    /// The System evaluate grant's own scope for the subject, to encode the seed keys exactly as the read will.
    fn system_scope(&self) -> MetadataScope {
        let live = AdmissionLive {
            local: self.local,
            admission: Some(self.local.admission),
        };
        let g = nv_stx_kernel::authority::mint_system_authz_read_grant(
            &live,
            &self.local,
            DispatchOriginRef::Host,
            pid(),
            nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(5)),
        )
        .unwrap();
        MetadataScope::for_role_binding_read(g)
    }
    fn put_system<R: Record>(&self, k: &R::Key, r: &R) {
        let key = k.encode(&self.system_scope()).unwrap();
        let mut body = Vec::new();
        r.encode_body(&mut body).unwrap();
        self.store.rows.lock().unwrap().insert(key, body);
    }
    /// The subject's `0x04`, homed in `home` (`None`: the system), Active at `generation`.
    fn system_subject(&self, home: Option<[u8; 16]>, generation: u64) {
        let p = PrincipalRecord {
            principal_id: PID.to_vec(),
            kind: 1,
            home_tenant_id: home.map(|h| h.to_vec()).unwrap_or_default(),
            state: PRINCIPAL_ACTIVE,
            state_generation: generation,
        };
        let key = PrincipalKey {
            home: home.map(|h| TenantId::from_bytes(h).unwrap()),
            principal: pid(),
        };
        match home {
            None => self.put_system(&key, &p),
            // harness: the System grant's scope reaches no tenant-home key, so a tenant-home row is laid under the
            // cluster-session scope (the store's key bytes are the same family and home either way)
            Some(_) => self.put(&key, &p),
        }
    }
    /// A System-scope `0x06` binding `id` of `who` to `role` in `state`.
    fn system_bind(&self, id: u8, who: [u8; 16], role: [u8; 16], state: RoleBindingState) {
        self.system_bind_timed(id, who, role, state, Vec::new(), None);
    }
    /// (S4.19 T1 slice 5) [`Self::system_bind`] with its conditions and expiry.
    fn system_bind_timed(
        &self,
        id: u8,
        who: [u8; 16],
        role: [u8; 16],
        state: RoleBindingState,
        conditions: Vec<BindingCondition>,
        not_after_ns: Option<u64>,
    ) {
        let b = RoleBinding {
            binding_id: vec![id; 16],
            subject: Some(Subject::PrincipalId(who.to_vec())),
            role_id: role.to_vec(),
            scope: Some(BindingScope {
                kind: BindingScopeKind::System as i32,
                tenant_id: Vec::new(),
                namespace_id: Vec::new(),
                bucket_id: Vec::new(),
                prefix: Vec::new(),
            }),
            conditions,
            delegable: false,
            granted_by: vec![0x5A; 16],
            generation: 1,
            state: state as i32,
            not_after_ns,
        };
        self.put_system(
            &RoleBindingKey {
                binding: RoleBindingId::from_bytes([id; 16]).unwrap(),
            },
            &b,
        );
    }
    fn make_root(&self) {
        *self.system_root.lock().unwrap() = Some(pid());
    }
    /// (S4.2-D) The subject's explicit Active System `system.infrastructure-admin` binding `0x3E`: what grants the read
    /// now that the root's implicit set is the first grant only.
    fn make_reader(&self) {
        self.system_bind(
            0x3E,
            PID,
            ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
            RoleBindingState::Active,
        );
    }
}

/// One evaluate dispatch of `body` under `rid` from `origin`, with `edit` applied to the dispatch.
fn dispatch(
    s: &mut Session<'_, Deps>,
    origin: &DispatchOrigin,
    rid: [u8; 16],
    body: Vec<u8>,
    edit: impl FnOnce(&mut DispatchRequest),
) -> DispatchResponse {
    let mut req = request(OP_EVALUATE, rid, body);
    edit(&mut req);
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

/// The System answer to `r` from a fresh session over `d`, echo checked.
fn ask(d: &Deps, r: &SystemEvaluateRequest) -> SystemAnswer {
    let l = launch();
    let mut s = opened(&l, d);
    let resp = dispatch(
        &mut s,
        &host(),
        r.request_id,
        encode_system_request(r),
        |_| {},
    );
    assert_eq!(resp.status, 200, "{:?}", detail_code(&resp));
    decode_system_result(&resp.body)
        .unwrap()
        .checked(r)
        .unwrap()
}

/// A store with the subject Active at [`GEN`] at the system home.
fn system_deps() -> Deps {
    let d = Deps::new();
    d.system_subject(None, GEN);
    d
}

/// (S4.2-D; nv-stx7's SEAM-14 ruling of 18 November 2026, superseding OD-AUZ-30 part I) DENY: the system-home root
/// with no binding is CONCEALED for the read, named the root or not, and for the first-grant action too (the evaluate
/// never applies the root's implicit set: only the grant's write, which reads the marker, does). ALLOW on the same
/// store: the root's explicit `system.infrastructure-admin` binding; the answer carries the store's snapshot TSO and the
/// digest of what was read (the binding at revision 1, the subject at revision 1).
#[test]
fn s42d_the_system_root_reads_only_through_an_explicit_binding() {
    let d = system_deps();
    let r = srq(fresh(), READ, GEN);
    assert_eq!(ask(&d, &r), SystemAnswer::Concealed);
    d.make_root();
    assert_eq!(ask(&d, &r), SystemAnswer::Concealed);
    let grant = srq(
        fresh(),
        nv_stx_auth::catalogue::ACTION_SYSTEM_ROLE_BINDINGS_CREATE,
        GEN,
    );
    assert_eq!(ask(&d, &grant), SystemAnswer::Concealed);
    d.make_reader();
    let id = [0x3Eu8; 16];
    assert_eq!(
        ask(&d, &r),
        SystemAnswer::Allow {
            snapshot_ts: 1,
            facts_digest: facts_digest(&[(&id[..], 1)], Some(1)),
            binding: Some(id),
        }
    );
}

/// ALLOW: a planted Active System `0x06` binding of `system.infrastructure-admin`; its digest names the binding. DENY:
/// the same binding Revoked; another principal's Active binding; a namespace role bound at System.
#[test]
fn s58_i_allow_an_active_system_binding_and_deny_a_revoked_or_foreign_one() {
    let d = system_deps();
    d.system_bind(
        0x31,
        PID,
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        RoleBindingState::Active,
    );
    let r = srq(fresh(), READ, GEN);
    let id = [0x31u8; 16];
    assert_eq!(
        ask(&d, &r),
        SystemAnswer::Allow {
            snapshot_ts: 1,
            facts_digest: facts_digest(&[(&id[..], 1)], Some(1)),
            binding: Some(id),
        }
    );
    let d = system_deps();
    d.system_bind(
        0x31,
        PID,
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        RoleBindingState::Revoked,
    );
    assert_eq!(ask(&d, &r), SystemAnswer::Concealed);
    let d = system_deps();
    d.system_bind(
        0x32,
        OTHER_PID,
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        RoleBindingState::Active,
    );
    assert_eq!(ask(&d, &r), SystemAnswer::Concealed);
    let d = system_deps();
    d.system_bind(0x33, PID, ROLE_NAMESPACE_ADMIN, RoleBindingState::Active);
    assert_eq!(ask(&d, &r), SystemAnswer::Concealed);
}

/// DENY (INV-AUZ-17): a tenant-home principal (its 0x04 under its tenant, none at the system home) is CONCEALED even
/// named as the root (the tenant root is its tenant's, never the system's) and holding an Active System binding of
/// `system.infrastructure-admin`. ALLOW beside it: the same binding for the system-home subject.
#[test]
fn s58_i_deny_a_tenant_home_principal_the_tenant_root_included() {
    let d = Deps::new();
    d.system_subject(Some(TENANT), GEN);
    d.system_bind(
        0x34,
        PID,
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        RoleBindingState::Active,
    );
    d.make_root();
    let r = srq(fresh(), READ, GEN);
    assert_eq!(ask(&d, &r), SystemAnswer::Concealed);
    d.system_subject(None, GEN);
    assert!(matches!(ask(&d, &r), SystemAnswer::Allow { .. }));
}

/// DENY: another action on the System target (a namespace action, an unknown System one) is CONCEALED for the root
/// with an Active binding; ALLOW: the ruled action on the same store.
#[test]
fn s58_i_deny_another_action() {
    let d = system_deps();
    d.system_bind(
        0x35,
        PID,
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        RoleBindingState::Active,
    );
    d.make_root();
    for a in [RACKS, "mgmt:system.ingress_groups.update"] {
        assert_eq!(
            ask(&d, &srq(fresh(), a, GEN)),
            SystemAnswer::Concealed,
            "{a}"
        );
    }
    assert!(matches!(
        ask(&d, &srq(fresh(), READ, GEN)),
        SystemAnswer::Allow { .. }
    ));
}

/// STALE: the subject's generation moved (the request names an older one). UNAVAILABLE: quorum loss keeps
/// `MD_QUORUM_UNAVAILABLE`. CONCEALED with nothing read: another cluster's System target. UNAVAILABLE with nothing
/// read: no verified cluster.
#[test]
fn s58_i_stale_unavailable_and_another_cluster() {
    let d = system_deps();
    d.make_reader();
    assert_eq!(ask(&d, &srq(fresh(), READ, GEN - 1)), SystemAnswer::Stale);
    let d = system_deps();
    d.make_reader();
    d.store.unreachable.store(true, Ordering::SeqCst);
    assert_eq!(
        ask(&d, &srq(fresh(), READ, GEN)),
        SystemAnswer::Unavailable(Unavailable::Quorum)
    );
    let d = system_deps();
    d.make_reader();
    let other = SystemEvaluateRequest {
        cluster: ClusterId::from_bytes([0x0A; 16]).unwrap(),
        ..srq(fresh(), READ, GEN)
    };
    assert_eq!(ask(&d, &other), SystemAnswer::Concealed);
    assert_eq!(d.counts(), (0, 0, 0));
    let mut d = system_deps();
    d.make_reader();
    d.cluster = None;
    assert_eq!(
        ask(&d, &srq(fresh(), READ, GEN)),
        SystemAnswer::Unavailable(Unavailable::Dependency)
    );
    assert_eq!(d.counts(), (0, 0, 0));
}

/// Refused (`ERR_MALFORMED_MESSAGE`, nothing read): a target naming the namespace pair and the system scope, the
/// tenant alone with the system scope, neither kind. ALLOW beside them: the System body alone.
#[test]
fn s58_i_a_target_naming_both_kinds_or_neither_is_malformed() {
    let d = system_deps();
    d.make_reader();
    let rid = fresh();
    let base = || {
        AuthzEvaluateRequest::decode(encode_system_request(&srq(rid, READ, GEN)).as_slice())
            .unwrap()
    };
    let with = |t: AuthzTargetWire| {
        AuthzEvaluateRequest {
            target: Some(t),
            ..base()
        }
        .encode_to_vec()
    };
    for (why, body) in [
        (
            "both",
            with(AuthzTargetWire {
                tenant_id: TENANT.to_vec(),
                namespace_id: vec![0x2A; 16],
                system_cluster_id: CLUSTER.to_vec(),
            }),
        ),
        (
            "tenant and system",
            with(AuthzTargetWire {
                tenant_id: TENANT.to_vec(),
                namespace_id: Vec::new(),
                system_cluster_id: CLUSTER.to_vec(),
            }),
        ),
        ("neither", with(AuthzTargetWire::default())),
    ] {
        let l = launch();
        let mut s = opened(&l, &d);
        let resp = dispatch(&mut s, &host(), rid, body, |_| {});
        assert_eq!(detail_code(&resp), "ERR_MALFORMED_MESSAGE", "{why}");
    }
    assert_eq!(d.counts(), (0, 0, 0));
    assert!(matches!(
        ask(&d, &srq(rid, READ, GEN)),
        SystemAnswer::Allow { .. }
    ));
}

/// Refused (`ERR_MALFORMED_MESSAGE`, nothing read; nv-stx3's SEAM-17 ruling of 16 November 2026): an evaluate dispatch
/// carrying `path_params` or `query`, on the System and the namespace target alike.
#[test]
fn s58_i_an_evaluate_carrying_path_params_or_query_is_refused() {
    let d = system_deps();
    d.make_reader();
    let p = PathParam {
        name: "ingress_group_id".into(),
        value: "x".into(),
    };
    let ns_body = |rid| {
        encode_request(&nv_stx_auth::authz_evaluate::EvaluateRequest {
            request_id: rid,
            principal: pid(),
            principal_state_generation: PrincipalStateGeneration::new(GEN).unwrap(),
            action: RACKS.parse().unwrap(),
            tenant: TenantId::from_bytes(TENANT).unwrap(),
            namespace: nv_stx_types::id::NamespaceId::from_bytes([0x2A; 16]).unwrap(),
        })
    };
    for path in [true, false] {
        for system in [true, false] {
            let rid = fresh();
            let body = if system {
                encode_system_request(&srq(rid, READ, GEN))
            } else {
                ns_body(rid)
            };
            let l = launch();
            let mut s = opened(&l, &d);
            let resp = dispatch(&mut s, &host(), rid, body, |r| {
                if path {
                    r.path_params = vec![p.clone()];
                } else {
                    r.query = vec![p.clone()];
                }
            });
            assert_eq!(
                detail_code(&resp),
                "ERR_MALFORMED_MESSAGE",
                "path {path} system {system}"
            );
        }
    }
    assert_eq!(d.counts(), (0, 0, 0));
}

/// Refused: a provider origin (CP-023 included) never reaches the System decision: the allowlist answers `AUZ_DENIED`
/// before any grant or read. ALLOW: the host origin on the same store.
#[test]
fn s58_i_a_provider_origin_is_refused_before_anything_is_read() {
    let d = system_deps();
    d.make_reader();
    let r = srq(fresh(), READ, GEN);
    let l = launch();
    let mut s = opened(&l, &d);
    let resp = dispatch(
        &mut s,
        &provider(
            nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            "cp-023",
        ),
        r.request_id,
        encode_system_request(&r),
        |_| {},
    );
    assert_ne!(resp.status, 200);
    assert_eq!(detail_code(&resp), "AUZ_DENIED");
    assert_eq!(d.counts(), (0, 0, 0));
    assert!(matches!(ask(&d, &r), SystemAnswer::Allow { .. }));
}

/// (S4.19 T1 slice 5; SEAM-14 §3.22, nv-stx7's yes of 18 November 2026) `mgmt:tenants.get` and `mgmt:tenants.list` on
/// the System target, decided by storage before any tenant row is read. ALLOW: an Active System `system.super-admin`
/// binding and an Active System `system.read-only` binding, timeless and inside a time window on the qualified reading,
/// each answer naming its granting binding (echo field 10). DENY (`CONCEALED`, the system deny): no binding (the system
/// root included: its implicit role holds no tenant read), a Revoked binding, an expired one (its `not_after_ns` and a
/// `NotAfterMs` condition), a not-yet-active one (`NotBeforeMs`), another principal's, and the other System role
/// (`system.infrastructure-admin`). STALE: a moved session generation. (S4.19 T1 slice 6) The same, case for case, for
/// `mgmt:tenants.namespaces.list` and `mgmt:namespaces.get`.
#[test]
fn s419_t1e_the_tenant_reads_are_decided_by_a_super_admin_or_read_only_binding_alone() {
    use nv_stx_auth::catalogue::{ROLE_SYSTEM_READ_ONLY, ROLE_SYSTEM_SUPER_ADMIN};
    let cond = |c| BindingCondition { condition: Some(c) };
    let ns = |ms: u64| ms * 1_000_000;
    // (S4.19 T1 slice 6, conditions 5 and 8) and the namespace reads, case for case
    for action in [
        "mgmt:tenants.get",
        "mgmt:tenants.list",
        "mgmt:tenants.namespaces.list",
        "mgmt:namespaces.get",
    ] {
        let r = srq(fresh(), action, GEN);
        for role in [ROLE_SYSTEM_SUPER_ADMIN, ROLE_SYSTEM_READ_ONLY] {
            let d = system_deps();
            d.system_bind(0x41, PID, role, RoleBindingState::Active);
            let SystemAnswer::Allow { binding, .. } = ask(&d, &r) else {
                panic!("{action}")
            };
            assert_eq!(binding, Some([0x41; 16]), "{action}");
            let d = system_deps();
            d.system_bind_timed(
                0x42,
                PID,
                role,
                RoleBindingState::Active,
                vec![
                    cond(binding_condition::Condition::NotBeforeMs(T0 - 60_000)),
                    cond(binding_condition::Condition::NotAfterMs(T0 + 60_000)),
                ],
                Some(ns(T0 + 60_000)),
            );
            let SystemAnswer::Allow { binding, .. } = ask(&d, &r) else {
                panic!("{action}: inside its window")
            };
            assert_eq!(binding, Some([0x42; 16]), "{action}: inside its window");
            for (conditions, not_after_ns, state, who, what) in [
                (vec![], None, RoleBindingState::Revoked, PID, "revoked"),
                (
                    vec![],
                    Some(ns(T0 - 60_000)),
                    RoleBindingState::Active,
                    PID,
                    "expired",
                ),
                (
                    vec![cond(binding_condition::Condition::NotAfterMs(T0 - 60_000))],
                    None,
                    RoleBindingState::Active,
                    PID,
                    "past its NotAfter",
                ),
                (
                    vec![cond(binding_condition::Condition::NotBeforeMs(T0 + 60_000))],
                    None,
                    RoleBindingState::Active,
                    PID,
                    "not yet active",
                ),
                (
                    vec![],
                    None,
                    RoleBindingState::Active,
                    OTHER_PID,
                    "another principal's",
                ),
            ] {
                let d = system_deps();
                d.system_bind_timed(0x43, who, role, state, conditions, not_after_ns);
                assert_eq!(ask(&d, &r), SystemAnswer::Concealed, "{action}: {what}");
            }
            let d = system_deps();
            d.system_bind(0x44, PID, role, RoleBindingState::Active);
            assert_eq!(
                ask(&d, &srq(fresh(), action, GEN + 1)),
                SystemAnswer::Stale,
                "{action}: a moved generation"
            );
        }
        let d = system_deps();
        d.make_root();
        assert_eq!(
            ask(&d, &r),
            SystemAnswer::Concealed,
            "{action}: the root, unbound"
        );
        d.system_bind(
            0x45,
            PID,
            ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
            RoleBindingState::Active,
        );
        assert_eq!(
            ask(&d, &r),
            SystemAnswer::Concealed,
            "{action}: system.infrastructure-admin"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// S5.8 slice 2 (nv-stx7's write-mint conditions 1 and 3, ruling (a)): the write's System decision, sealed. Storage reads
// the subject's rows under the write's own evaluate read grant (CP-023's origin), and `decide_write` seals an ALLOW on
// one binding as the typed allow the kernel's write mint consumes. Security-relevant: each refusal beside its allow.

const WRITE: &str = "mgmt:system.ingress_groups.write";

/// The write's evaluate over `d` at `now`: CP-019's read under `mint_ingress_write_authz_read_grant` (CP-023's
/// forwarded dispatch), then [`evaluate_system::decide_write`].
fn ask_write(
    d: &Deps,
    r: &SystemEvaluateRequest,
    now: Option<&wire::ServedTime>,
) -> Result<
    nv_stx_types::context::SystemWriteAllow,
    Result<SystemAnswer, evaluate_system::TimeUntrusted>,
> {
    let live = AdmissionLive {
        local: d.local,
        admission: Some(d.local.admission),
    };
    let g = nv_stx_kernel::authority::mint_ingress_write_authz_read_grant(
        &live,
        &d.local,
        DispatchOriginRef::Provider {
            code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            provider: "cp-023",
        },
        r.principal,
        nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(5)),
    )
    .unwrap();
    let scope = MetadataScope::for_role_binding_read(g);
    let facts = d
        .block_on(
            nv_stx_cp_019_tikv_metadata::system_authz::read_system_authz(
                &d.store,
                &scope,
                r.principal,
            ),
        )
        .unwrap();
    evaluate_system::decide_write(r, &facts, now)
}

/// ALLOW: an Active System `system.infrastructure-admin` binding seals an allow naming the write action, this cluster,
/// the principal at the request's generation, and that binding at the record revision read. DENY on the same subject
/// (`CONCEALED`): no binding; the system-home root with no binding of its own (S4.2-D: its closed implicit set holds
/// neither the read nor the write; the same root through an Active binding writes); a namespace-admin and an unknown
/// (`system.read-only`'s, not built in) role bound at System; the infra-admin binding Revoked; another principal's.
/// (S5.8 slice 3; SEAM-14 standing rule (a), super-admin ⊇ infra-admin, XO ruling 19 Nov) ALLOW: an Active System
/// `system.super-admin` binding seals an allow naming that binding.
#[test]
fn s58w_an_infrastructure_or_super_admin_binding_seals_a_write_allow() {
    use nv_stx_auth::catalogue::ROLE_SYSTEM_SUPER_ADMIN;
    let d = system_deps();
    d.system_bind(
        0x41,
        PID,
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        RoleBindingState::Active,
    );
    let r = srq(fresh(), WRITE, GEN);
    let a = ask_write(&d, &r, None).unwrap();
    assert_eq!(a.action().as_str(), WRITE);
    assert_eq!(a.cluster(), ClusterId::from_bytes(CLUSTER).unwrap());
    assert_eq!(
        (a.principal(), a.principal_state_generation()),
        (pid(), GEN)
    );
    assert_eq!(
        (a.binding(), a.binding_revision()),
        (RoleBindingId::from_bytes([0x41; 16]).unwrap(), 1)
    );

    let d = system_deps();
    assert_eq!(
        ask_write(&d, &r, None).unwrap_err(),
        Ok(SystemAnswer::Concealed)
    );
    d.make_root();
    // S4.2-D (nv-stx7's SEAM-14 ruling of 18 November 2026): the root's implicit set is the first grant only, so a
    // root with no binding of its own reads nothing here either
    assert_eq!(
        ask(&d, &srq(fresh(), READ, GEN)),
        SystemAnswer::Concealed,
        "the root's closed implicit set holds no ingress-group read"
    );
    assert_eq!(
        ask_write(&d, &r, None).unwrap_err(),
        Ok(SystemAnswer::Concealed),
        "the root with no binding of its own never writes"
    );
    // ALLOW beside it: the same root through an Active infra-admin binding writes
    d.system_bind(
        0x47,
        PID,
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        RoleBindingState::Active,
    );
    assert_eq!(
        ask_write(&d, &r, None).unwrap().binding(),
        RoleBindingId::from_bytes([0x47; 16]).unwrap()
    );
    let d = system_deps();
    d.system_bind(0x42, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    let a = ask_write(&d, &r, None).unwrap();
    assert_eq!(a.action().as_str(), WRITE);
    assert_eq!(
        (a.binding(), a.binding_revision()),
        (RoleBindingId::from_bytes([0x42; 16]).unwrap(), 1)
    );
    let read_only = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x04];
    for role in [ROLE_NAMESPACE_ADMIN, read_only] {
        let d = system_deps();
        d.system_bind(0x42, PID, role, RoleBindingState::Active);
        assert_eq!(
            ask_write(&d, &r, None).unwrap_err(),
            Ok(SystemAnswer::Concealed),
            "{role:02x?}"
        );
    }
    let d = system_deps();
    d.system_bind(
        0x43,
        PID,
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        RoleBindingState::Revoked,
    );
    assert_eq!(
        ask_write(&d, &r, None).unwrap_err(),
        Ok(SystemAnswer::Concealed)
    );
    let d = system_deps();
    d.system_bind(
        0x44,
        OTHER_PID,
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        RoleBindingState::Active,
    );
    assert_eq!(
        ask_write(&d, &r, None).unwrap_err(),
        Ok(SystemAnswer::Concealed)
    );
}

/// DENY: a principal moved since its session (`STALE`), and a tenant-home principal holding an Active infra-admin
/// System binding (`CONCEALED`); ALLOW beside each: the same binding for the system-home subject at its generation.
#[test]
fn s58w_a_stale_or_tenant_home_principal_seals_nothing() {
    let d = system_deps();
    d.system_bind(
        0x45,
        PID,
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        RoleBindingState::Active,
    );
    assert!(ask_write(&d, &srq(fresh(), WRITE, GEN), None).is_ok());
    assert_eq!(
        ask_write(&d, &srq(fresh(), WRITE, GEN + 1), None).unwrap_err(),
        Ok(SystemAnswer::Stale)
    );
    let d = Deps::new();
    d.system_subject(Some([0x61; 16]), GEN);
    d.system_bind(
        0x45,
        PID,
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        RoleBindingState::Active,
    );
    assert_eq!(
        ask_write(&d, &srq(fresh(), WRITE, GEN), None).unwrap_err(),
        Ok(SystemAnswer::Concealed)
    );
}

/// A time-limited infra-admin binding: with no qualified time the write is `TimeUntrusted` (never a deny, never the
/// local clock); with a qualified reading inside its window both ends grant and the allow names it; a reading whose
/// upper end is past `not_after` seals nothing.
#[test]
fn s58w_a_time_limited_binding_seals_only_on_qualified_time_inside_its_window() {
    let d = system_deps();
    let not_after_ms: u64 = 1_900_000_000_000;
    let b = RoleBinding {
        binding_id: vec![0x46; 16],
        subject: Some(Subject::PrincipalId(PID.to_vec())),
        role_id: ROLE_SYSTEM_INFRASTRUCTURE_ADMIN.to_vec(),
        scope: Some(BindingScope {
            kind: BindingScopeKind::System as i32,
            tenant_id: Vec::new(),
            namespace_id: Vec::new(),
            bucket_id: Vec::new(),
            prefix: Vec::new(),
        }),
        conditions: Vec::new(),
        delegable: false,
        granted_by: vec![0x5A; 16],
        generation: 1,
        state: RoleBindingState::Active as i32,
        not_after_ns: Some(not_after_ms * 1_000_000),
    };
    d.put_system(
        &RoleBindingKey {
            binding: RoleBindingId::from_bytes([0x46; 16]).unwrap(),
        },
        &b,
    );
    let r = srq(fresh(), WRITE, GEN);
    assert_eq!(
        ask_write(&d, &r, None).unwrap_err(),
        Err(evaluate_system::TimeUntrusted)
    );
    let inside = wire::ServedTime {
        lower_ms: not_after_ms - 10_000,
        upper_ms: not_after_ms - 5_000,
        quality: wire::QUALITY_QUALIFIED,
    };
    let a = ask_write(&d, &r, Some(&inside)).unwrap();
    assert_eq!(a.binding(), RoleBindingId::from_bytes([0x46; 16]).unwrap());
    let straddling = wire::ServedTime {
        lower_ms: not_after_ms - 1_000,
        upper_ms: not_after_ms + 1_000,
        quality: wire::QUALITY_QUALIFIED,
    };
    assert_eq!(
        ask_write(&d, &r, Some(&straddling)).unwrap_err(),
        Ok(SystemAnswer::Concealed)
    );
}

// (S3.6 slice 2) The tenant user create end to end, over this store and these System bindings
#[path = "tenant_user_tests.rs"]
mod tenant_user;
