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
            kms_op: None,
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

// ---------------------------------------------------------------------------------------------------------------------
// (SEAM-06 §3.15.5) `PATCH S/time-policy`: storage's `metadata.time_policy.put` end to end before CP-019, over this
// in-memory store (the real evaluate, the real kernel mints) and a recording CP-019. Security-relevant (who moves the
// trusted-time policy): nv-stx7's ruling (super-admin only; time policy is trust) and nv-stx3's DENY list, each refusal
// beside the allow on the same fixture, each writing nothing and recording nothing.

mod ttp {
    use super::*;
    use crate::scc_metadata::time_policy::{
        OP_TIME_POLICY_PUT, PolicyEvent, TimePolicyStore, answer_put,
    };
    use nv_stx_auth::catalogue::ROLE_SYSTEM_SUPER_ADMIN;
    use nv_stx_cp_019_tikv_metadata::time_state::PolicyUpdate;
    use nv_stx_metadata::records::time_state::{TimePolicy, TimePolicySource, TimeSourceKind};
    use nv_stx_mgmt_api::dispatch::{PrincipalContext, ScopeKind, ScopeRef};

    /// `system.read-only`'s §3.9 ID: not a built-in role on main, so a binding to it grants nothing.
    const READ_ONLY: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x04];

    /// CP-019 as a recorder: every call's expectation, the scope's writer and the policy, and the scope's time-policy
    /// facts (the rows its transaction locks, XO ruling M1); on `Updated`, the record the transaction would append
    /// (encoded by the handler's own `PolicyEvent`). With `refuse`, it answers that refusal (its transaction's), recording
    /// nothing.
    struct Cp019 {
        answer: PolicyUpdate,
        refuse: Option<ErrorCode>,
        calls: Mutex<Vec<(u64, Option<PrincipalId>, TimePolicy)>>,
        facts: Mutex<Vec<Option<nv_stx_metadata::authority::TimePolicyWriteFacts>>>,
        records: Mutex<Vec<Vec<u8>>>,
    }
    impl Cp019 {
        fn new(answer: PolicyUpdate) -> Self {
            Self {
                answer,
                refuse: None,
                calls: Mutex::new(Vec::new()),
                facts: Mutex::new(Vec::new()),
                records: Mutex::new(Vec::new()),
            }
        }
        fn refusing(code: ErrorCode) -> Self {
            Self {
                refuse: Some(code),
                ..Self::new(updated())
            }
        }
        /// (calls, records): both 0 means the store was never asked and nothing was recorded.
        fn counts(&self) -> (usize, usize) {
            (
                self.calls.lock().unwrap().len(),
                self.records.lock().unwrap().len(),
            )
        }
    }
    impl TimePolicyStore for Cp019 {
        fn read_policy(&self) -> Result<Option<TimePolicy>, ErrorCode> {
            Ok(None)
        }
        fn update_policy(
            &self,
            scope: MetadataScope,
            expected_generation: u64,
            policy: TimePolicy,
            event: PolicyEvent,
        ) -> Result<PolicyUpdate, ErrorCode> {
            self.calls.lock().unwrap().push((
                expected_generation,
                scope.time_policy_writer(),
                policy,
            ));
            self.facts
                .lock()
                .unwrap()
                .push(scope.time_policy_write().copied());
            if let Some(code) = self.refuse {
                return Err(code);
            }
            if let PolicyUpdate::Updated {
                old_generation,
                new_generation,
                ..
            } = self.answer
            {
                let bytes = event
                    .encode(old_generation, new_generation)
                    .map_err(|e| e.code())?;
                self.records.lock().unwrap().push(bytes);
            }
            Ok(self.answer)
        }
    }

    fn policy(hosts: &[&str]) -> TimePolicy {
        TimePolicy::with_defaults(
            hosts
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
    fn good() -> TimePolicy {
        policy(&["time.cloudflare.com", "nts.netnod.se"])
    }

    /// The change as CP-023 sends it: `[System(cluster)]`, the canonical body, If-Match, fields 4, 9 and 14 (the
    /// subject at [`GEN`]), the deadline 2 s after the clock.
    fn put(rid: [u8; 16], body: &TimePolicy, if_match: Option<u64>) -> DispatchRequest {
        DispatchRequest {
            request_id: rid.to_vec(),
            operation: OP_TIME_POLICY_PUT.into(),
            target_chain: vec![ScopeRef {
                kind: ScopeKind::System as i32,
                id: CLUSTER.to_vec(),
            }],
            if_match,
            body: nv_stx_metadata::records::publication::encode_body(body).unwrap(),
            deadline_unix_ms: T0 + 2_000,
            principal: Some(PrincipalContext {
                principal_id: PID.to_vec(),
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
            principal_state_generation: GEN,
            ..Default::default()
        }
    }
    fn cp023() -> Origin {
        Origin::Provider {
            code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            provider: "cp-023".into(),
            release_digest: [0xc2; 32],
        }
    }
    fn clock() -> std::io::Result<nv_stx_kernel_clock::KernelClockReading> {
        Ok(nv_stx_kernel_clock::KernelClockReading {
            realtime_ns: i128::from(T0) * 1_000_000,
            state: 0,
            status: 0,
            max_error_us: 0,
            est_error_us: 0,
        })
    }
    fn send(d: &Deps, cp: &Cp019, r: &DispatchRequest) -> DispatchResponse {
        let rid = <[u8; 16]>::try_from(r.request_id.as_slice()).unwrap();
        answer_put(d, cp, &cp023(), &rid, r, clock(), Some(2))
    }
    fn refused(code: ErrorCode, rid: [u8; 16]) -> DispatchResponse {
        dispatch::problem_response(code, &rid).unwrap()
    }
    fn updated() -> PolicyUpdate {
        PolicyUpdate::Updated {
            old_generation: 0,
            new_generation: 1,
            audit_seq: 7,
        }
    }

    /// ALLOW: a `system.super-admin` binding's change reaches CP-019 once, at the If-Match generation, under a
    /// `TimePolicyWrite` scope naming the caller; the 200 carries the new generation as its ETag and the record's
    /// `AuditRef` on the system stream (the check CP-023 runs), and exactly one `lk.time_policy.updated` record is
    /// encoded: action 144, the generations and the counts, no source hostname or trust anchor in its bytes.
    #[test]
    fn ttp_allow_a_super_admin_change_with_exactly_one_audit_record() {
        let d = system_deps();
        d.system_bind(0x51, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
        let cp = Cp019::new(updated());
        let rid = fresh();
        let r = send(&d, &cp, &put(rid, &good(), Some(0)));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        assert_eq!(r.etag_revision, Some(1));
        assert!(dispatch::check_system_audit(&r).is_ok());
        let stored: TimePolicy =
            nv_stx_metadata::records::publication::decode_body(&r.body).unwrap();
        assert_eq!(stored.generation, 1);
        assert_eq!(cp.counts(), (1, 1), "one change, exactly one record");
        let (expected, writer, sent) = cp.calls.lock().unwrap()[0].clone();
        assert_eq!((expected, writer), (0, Some(pid())));
        assert_eq!(sent.sources, good().sources);
        let bytes = cp.records.lock().unwrap()[0].clone();
        let ev = nv_stx_telemetry::audit::decode(&bytes).unwrap();
        let e = ev.event();
        assert_eq!(
            e.kind_code,
            nv_stx_telemetry::audit::kinds::LK_TIME_POLICY_UPDATED
        );
        assert_eq!(e.action, 144);
        assert_eq!(
            e.details.as_ref().and_then(|x| x.details.clone()),
            Some(
                nv_stx_telemetry::audit::proto::audit_details::Details::LkTimePolicyUpdated(
                    nv_stx_telemetry::audit::proto::LkTimePolicyUpdated {
                        old_generation: 0,
                        new_generation: 1,
                        source_count: 2,
                        operator_count: 2,
                    }
                )
            )
        );
        for leak in ["cloudflare", "netnod", "ca-certificates"] {
            assert!(
                !bytes.windows(leak.len()).any(|w| w == leak.as_bytes()),
                "{leak}"
            );
        }
        // an unchanged body: 200 at the stored generation, no AuditRef, no record
        let cp = Cp019::new(PolicyUpdate::Unchanged { generation: 4 });
        let r = send(&d, &cp, &put(fresh(), &good(), Some(4)));
        assert_eq!((r.status, r.etag_revision), (200, Some(4)));
        assert!(r.audit_ref.is_empty());
        assert_eq!(cp.counts(), (1, 0));
    }

    /// DENY (nv-stx7's ruling: time policy is trust, not infrastructure): an infrastructure administrator, a principal
    /// bound to the read-only role, a namespace role at System, a Revoked super-admin binding and no binding at all are
    /// `AUZ_DENIED` (403); CP-019 is never asked and nothing is recorded. ALLOW beside them: the super-admin binding.
    #[test]
    fn ttp_deny_every_principal_but_a_super_admin_and_write_nothing() {
        let deny = |bind: Option<([u8; 16], RoleBindingState)>| {
            let d = system_deps();
            if let Some((role, state)) = bind {
                d.system_bind(0x52, PID, role, state);
            }
            let cp = Cp019::new(updated());
            let rid = fresh();
            let r = send(&d, &cp, &put(rid, &good(), Some(0)));
            (r == refused(auz::AUZ_DENIED, rid), cp.counts())
        };
        for (why, bind) in [
            (
                "infra-admin",
                Some((ROLE_SYSTEM_INFRASTRUCTURE_ADMIN, RoleBindingState::Active)),
            ),
            ("read-only", Some((READ_ONLY, RoleBindingState::Active))),
            (
                "namespace-admin",
                Some((ROLE_NAMESPACE_ADMIN, RoleBindingState::Active)),
            ),
            (
                "revoked super-admin",
                Some((ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Revoked)),
            ),
            ("unbound", None),
        ] {
            assert_eq!(deny(bind), (true, (0, 0)), "{why}");
        }
        // the system-home root's implicit grant names no binding: it reads, never changes the policy
        let d = system_deps();
        d.make_root();
        let cp = Cp019::new(updated());
        let rid = fresh();
        assert_eq!(
            send(&d, &cp, &put(rid, &good(), Some(0))),
            refused(auz::AUZ_DENIED, rid)
        );
        assert_eq!(cp.counts(), (0, 0));
        // PRESERVE
        let d = system_deps();
        d.system_bind(0x52, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
        let cp = Cp019::new(updated());
        assert_eq!(send(&d, &cp, &put(fresh(), &good(), Some(0))).status, 200);
        assert_eq!(cp.counts(), (1, 1));
    }

    /// DENY: a tenant principal (tenant-home, holding an Active super-admin System binding) is `AUZ_DENIED`, CP-019
    /// never asked.
    #[test]
    fn ttp_deny_a_tenant_principal() {
        let d = Deps::new();
        d.system_subject(Some([0x61; 16]), GEN);
        d.system_bind(0x53, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
        let cp = Cp019::new(updated());
        let rid = fresh();
        assert_eq!(
            send(&d, &cp, &put(rid, &good(), Some(0))),
            refused(auz::AUZ_DENIED, rid)
        );
        assert_eq!(cp.counts(), (0, 0));
    }

    /// XO ruling M1 (TimePolicy is the trust root for qualified time). ALLOW: the scope storage hands CP-019 carries
    /// exactly the facts the evaluation decided on, the principal at the request's generation and the granting
    /// super-admin binding at the record revision read (1 in this store), so CP-019's transaction locks and re-checks
    /// those two rows. DENY: when that transaction finds the binding revoked or the principal disabled since (its
    /// `AUZ_POLICY_CHANGED`), the answer is that problem, 409, with no `AuditRef` and no record.
    #[test]
    fn ttp_m1_the_grant_carries_the_binding_and_a_moved_authority_is_409_with_no_record() {
        use nv_stx_types::id::RoleBindingId;
        let d = system_deps();
        d.system_bind(0x55, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
        // ALLOW
        let cp = Cp019::new(updated());
        assert_eq!(send(&d, &cp, &put(fresh(), &good(), Some(0))).status, 200);
        let f = cp.facts.lock().unwrap()[0].unwrap();
        assert_eq!(
            (
                f.principal,
                f.principal_state_generation,
                f.binding,
                f.binding_revision
            ),
            (
                pid(),
                GEN,
                RoleBindingId::from_bytes([0x55; 16]).unwrap(),
                1
            )
        );
        // DENY: CP-019's in-transaction re-check refused
        let moved = Cp019::refusing(auz::AUZ_POLICY_CHANGED);
        let rid = fresh();
        let r = send(&d, &moved, &put(rid, &good(), Some(0)));
        assert_eq!(r, refused(auz::AUZ_POLICY_CHANGED, rid));
        assert_eq!(r.status, 409);
        assert!(r.audit_ref.is_empty());
        assert_eq!(moved.counts(), (1, 0), "asked once, nothing recorded");
    }

    /// DENY before any grant, read or write (no admission view, no transaction, CP-019 never asked): no If-Match
    /// (`ERR_PRECONDITION_REQUIRED`, the 428); a body below the XO's bar, one operator (two hosts of one domain), a
    /// development test-clock source, `min_agreeing_sources` 1 or an IP literal (422 `MGT_FIELD_INVALID` naming the
    /// rule). A stale If-Match reaches CP-019's compare-and-swap and its `Precondition` is 412 naming the current
    /// generation, with no record. ALLOW beside them: the same super-admin with a good body.
    #[test]
    fn ttp_deny_no_if_match_a_stale_one_and_a_body_below_the_bar() {
        let d = system_deps();
        d.system_bind(0x54, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
        let cp = Cp019::new(updated());
        let rid = fresh();
        assert_eq!(
            send(&d, &cp, &put(rid, &good(), None)),
            refused(err::ERR_PRECONDITION_REQUIRED, rid)
        );
        let mut tc = good();
        tc.sources.push(TimePolicySource {
            id: "tc".into(),
            kind: TimeSourceKind::DevelopmentTestClock as i32,
            endpoint_ref: String::new(),
            trust_anchor_ref: String::new(),
        });
        let below = [
            (
                "one operator",
                policy(&["ptbtime1.ptb.de", "ptbtime2.ptb.de"]),
            ),
            ("test clock", tc),
            (
                "min 1",
                TimePolicy {
                    min_agreeing_sources: 1,
                    ..good()
                },
            ),
            ("ip literal", policy(&["192.0.2.1", "nts.netnod.se"])),
        ];
        for (why, body) in below {
            let r = send(&d, &cp, &put(fresh(), &body, Some(0)));
            assert_eq!(r.status, 422, "{why}");
            let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(p["detail_code"], "MGT_FIELD_INVALID", "{why}");
        }
        assert_eq!(cp.counts(), (0, 0), "nothing asked of CP-019");
        assert_eq!(
            d.counts(),
            (0, 0, 0),
            "no admission view, no transaction, no read"
        );
        // a stale If-Match: CP-019's CAS answers the precondition with the current generation
        let stale = Cp019::new(PolicyUpdate::Precondition { current: 3 });
        let r = send(&d, &stale, &put(fresh(), &good(), Some(2)));
        assert_eq!(r.status, 412);
        assert!(String::from_utf8_lossy(&r.body).contains("current generation 3"));
        assert!(r.audit_ref.is_empty());
        assert_eq!(stale.counts(), (1, 0), "asked once, nothing recorded");
        // PRESERVE
        assert_eq!(send(&d, &cp, &put(fresh(), &good(), Some(0))).status, 200);
        assert_eq!(cp.counts(), (1, 1));
    }

    /// CP-019's read as a fixed answer.
    struct Stored(Option<TimePolicy>);
    impl TimePolicyStore for Stored {
        fn read_policy(&self) -> Result<Option<TimePolicy>, ErrorCode> {
            Ok(self.0.clone())
        }
        fn update_policy(
            &self,
            _: MetadataScope,
            _: u64,
            _: TimePolicy,
            _: PolicyEvent,
        ) -> Result<PolicyUpdate, ErrorCode> {
            Err(err::ERR_INTERNAL)
        }
    }

    /// The read (`GET S/time-policy`, its decision the agent's): ALLOW CP-023's dispatch, 200 with the stored body and
    /// its generation as the ETag revision. DENY: no policy stored is the concealed not-found; the host's or another
    /// provider's dispatch, and another cluster's system scope, are concealed before any read.
    #[test]
    fn ttp_the_read_answers_the_stored_policy_and_its_generation() {
        let d = Deps::new();
        let at3 = TimePolicy {
            generation: 3,
            ..good()
        };
        let get = |rid: [u8; 16]| DispatchRequest {
            operation: crate::scc_metadata::time_policy::OP_TIME_POLICY_GET.into(),
            body: Vec::new(),
            if_match: None,
            principal: None,
            idempotency: None,
            principal_state_generation: 0,
            ..put(rid, &good(), None)
        };
        let rid = fresh();
        let r = crate::scc_metadata::time_policy::answer_get(
            &d,
            &Stored(Some(at3.clone())),
            &cp023(),
            &rid,
            &get(rid),
        );
        assert_eq!((r.status, r.etag_revision), (200, Some(3)));
        let body: TimePolicy = nv_stx_metadata::records::publication::decode_body(&r.body).unwrap();
        assert_eq!(body, at3);
        let r = crate::scc_metadata::time_policy::answer_get(
            &d,
            &Stored(None),
            &cp023(),
            &rid,
            &get(rid),
        );
        assert_eq!(r, refused(err::ERR_CONCEALED_NOT_FOUND, rid));
        let cp018 = Origin::Provider {
            code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            provider: "cp-018".into(),
            release_digest: [0xc2; 32],
        };
        for origin in [Origin::Host, cp018] {
            let r = crate::scc_metadata::time_policy::answer_get(
                &d,
                &Stored(Some(at3.clone())),
                &origin,
                &rid,
                &get(rid),
            );
            assert_eq!(r, refused(err::ERR_CONCEALED_NOT_FOUND, rid));
        }
        let mut other = get(rid);
        other.target_chain[0].id = vec![0x0a; 16];
        let r = crate::scc_metadata::time_policy::answer_get(
            &d,
            &Stored(Some(at3)),
            &cp023(),
            &rid,
            &other,
        );
        assert_eq!(r, refused(err::ERR_CONCEALED_NOT_FOUND, rid));
    }

    /// DENY: the host's dispatch reaching the handler anyway is refused by the kernel's evaluate read grant (concealed),
    /// before any read; CP-019 is never asked.
    #[test]
    fn ttp_deny_a_dispatch_that_is_not_cp023s() {
        let d = system_deps();
        d.system_bind(0x55, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
        let cp = Cp019::new(updated());
        let rid = fresh();
        let r = answer_put(
            &d,
            &cp,
            &Origin::Host,
            &rid,
            &put(rid, &good(), Some(0)),
            clock(),
            Some(2),
        );
        assert_eq!(r, refused(err::ERR_CONCEALED_NOT_FOUND, rid));
        assert_eq!(cp.counts(), (0, 0));
    }
}

// (S3.6 slice 2) The tenant user create end to end, over this store and these System bindings
#[path = "tenant_user_tests.rs"]
mod tenant_user;

// (S3.6 slice 3) One more S3 key of a user the create made, over the same store and the create's fixtures
#[path = "tenant_user_credential_tests.rs"]
mod tenant_user_credential;

// (S3.6 slice 4) The revoke of a key of a user the create made, over the same store and the create's fixtures
#[path = "tenant_user_credential_revoke_tests.rs"]
mod tenant_user_credential_revoke;
