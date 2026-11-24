//! S3.6 slice 2 (EN-D2-07; nv-stx7's SEAM-14 rulings and nv-stx's SEAM-03 rulings Q1 (b) and Q3, 20 November 2026):
//! storage's `metadata.tenant_user.create` end to end, over the System evaluate's in-memory store (the real `ScopeGate`
//! before every read and write) with real kernel-minted grants: the evaluate read grant, the System decision on the
//! planted bindings, the one-use create grant and CP-019's `create_tenant_user`. Security-relevant (who creates S3
//! keys), so every deny has its allow on the same fixture:
//!
//! - ALLOW: a system-home `system.super-admin` (Active System binding) creates a user and its first key in a namespace
//!   of tenant A: 201 with the secret's text, the IDs, and the T1 `AuditRef`. A replay under the same key and digest
//!   answers the same IDs with `secret: null` and `secret_status: "already_delivered"`, writing nothing.
//! - DENY (`AUZ_DENIED` 403, nothing written): `system.infrastructure-admin`; a tenant-home principal (named the system
//!   root, too) holding a super-admin System binding; `namespace.admin` bound at System; the system-home root with no
//!   binding (its closed implicit set, S4.2-D); a principal with no binding at all.
//! - DENY (`ERR_CONCEALED_NOT_FOUND` 404, no `0x08`/`0x45` row): the namespace exists under tenant B only; tenant A's
//!   namespace is Suspended.
//! - DENY (`AUZ_DEPENDENCY_UNAVAILABLE` 503): no sealer, before any admission view, grant or transaction.
//! - DENY (`ERR_IDEMPOTENCY_KEY_REUSED` 409, nothing written): the same key naming another namespace of the tenant.

use super::*;
use crate::scc_metadata::tenant_user::{OP_TENANT_USER_CREATE, answer};
use nv_stx_auth::catalogue::ROLE_SYSTEM_SUPER_ADMIN;
use nv_stx_auth::s3cred::seal::RingSecretSealer;
use nv_stx_metadata::records::namespace_fence::{FenceState, NamespaceFence};
use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};

pub(super) const TENANT_A: [u8; 16] = [0x7A; 16];
const TENANT_B: [u8; 16] = [0x7B; 16];
pub(super) const NS: [u8; 16] = [0x3C; 16];

pub(super) fn cp023() -> Origin {
    Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    }
}

/// The kernel clock at [`T0`], synchronised.
pub(super) fn clock_at_t0() -> std::io::Result<nv_stx_kernel_clock::KernelClockReading> {
    Ok(nv_stx_kernel_clock::KernelClockReading {
        realtime_ns: i128::from(T0) * 1_000_000,
        state: 0,
        status: 0,
        max_error_us: 0,
        est_error_us: 0,
    })
}

pub(super) fn sealer() -> RingSecretSealer {
    RingSecretSealer::new(Some((1, zeroize::Zeroizing::new([0x6d; 32])))).unwrap()
}

/// The create as CP-023 sends it for [`PID`] (homed in `home`; `None`: the system), into namespace [`NS`] of
/// [`TENANT_A`], under the key fingerprint `fp`.
pub(super) fn create(rid: [u8; 16], home: Option<[u8; 16]>, fp: u8) -> DispatchRequest {
    DispatchRequest {
        request_id: rid.to_vec(),
        operation: OP_TENANT_USER_CREATE.into(),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: TENANT_A.to_vec(),
        }],
        body: NS.to_vec(),
        deadline_unix_ms: T0 + 2_000,
        principal: Some(dispatch::PrincipalContext {
            principal_id: PID.to_vec(),
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: home.map(|h| h.to_vec()).unwrap_or_default(),
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: CLUSTER.to_vec(),
            }),
        }),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: vec![fp; 8],
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: GEN,
        ..Default::default()
    }
}

/// The NamespaceFence `0x0F` of namespace [`NS`] under `tenant`, written out from its layout (the namespace header,
/// then the family byte), in `state`.
fn plant_fence(d: &Deps, tenant: [u8; 16], state: FenceState) {
    plant_fence_of(d, tenant, NS, state);
}

/// [`plant_fence`] for namespace `ns`.
pub(super) fn plant_fence_of(d: &Deps, tenant: [u8; 16], ns: [u8; 16], state: FenceState) {
    let mut key = nv_stx_metadata::key::ScopeHeader::namespace(&tenant, &ns)
        .unwrap()
        .as_bytes()
        .to_vec();
    key.push(nv_stx_metadata::authority::FAMILY_NAMESPACE_FENCE);
    let mut f = NamespaceFence::active(1);
    f.fence_state = state as i32;
    let mut body = Vec::new();
    f.encode_body(&mut body).unwrap();
    d.store.rows.lock().unwrap().insert(key, body);
}

/// A writable store: the subject Active at [`GEN`] at the system home, tenant A's namespace Active.
pub(super) fn writable() -> Deps {
    let d = system_deps();
    d.store.writable.store(true, Ordering::SeqCst);
    plant_fence(&d, TENANT_A, FenceState::Active);
    d
}

pub(super) fn run(d: &Deps, req: &DispatchRequest) -> DispatchResponse {
    let id = <[u8; 16]>::try_from(req.request_id.as_slice()).unwrap();
    answer(
        d,
        &cp023(),
        &id,
        req,
        clock_at_t0(),
        Some(2),
        Some(&sealer()),
    )
}

pub(super) fn rows(d: &Deps) -> BTreeMap<Vec<u8>, Vec<u8>> {
    d.store.rows.lock().unwrap().clone()
}

/// ALLOW: the super administrator's create answers 201 with the IDs, the access key ID and the secret's 40-character
/// text once, and its T1 `AuditRef`; the store gained the mirror, `0x08`, `0x45`, the outbox row and head, and the
/// `0x0B` record. ALLOW (replay): the same key and digest answers the same IDs with `secret: null` and
/// `secret_status: "already_delivered"`, and writes nothing.
#[test]
fn s36u_a_super_admin_creates_a_user_and_its_first_key_once() {
    let d = writable();
    d.system_bind(0x51, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    let before = rows(&d).len();
    let r = run(&d, &create(fresh(), None, 0xf1));
    assert_eq!(r.status, 201, "{}", detail_code(&r));
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let user = body["user_id"].as_str().unwrap();
    let credential = body["credential_id"].as_str().unwrap();
    let akid = body["access_key_id"].as_str().unwrap();
    let secret = body["secret"].as_str().unwrap();
    assert!(user.starts_with("pr_") && credential.starts_with("cr_"));
    assert!(nv_stx_auth::s3cred::is_record_access_key_id(akid));
    assert_eq!(secret.len(), 40);
    assert!(body.get("secret_status").is_none());
    let audit = nv_stx_telemetry::audit::decode_audit_ref(&r.audit_ref).unwrap();
    assert_eq!(
        audit.stream.unwrap().stream_kind,
        nv_stx_telemetry::audit::proto::StreamKind::T1 as i32
    );
    // the mirror, (S3.6 MAJOR) the user's Principal 0x04, the coupled credential rows, the outbox event and its head,
    // the idempotency record
    let after = rows(&d);
    assert_eq!(after.len(), before + 7);
    // (S3.6 MAJOR) the user's 0x04, homed in tenant A: the row a namespace role binding reads (written out from its
    // layout: `01 20 01 ‖ tenant ‖ 04 ‖ principal`)
    let user_id = nv_stx_types::id::PrincipalId::parse_text(user).unwrap();
    let mut principal_key = vec![0x01, 0x20, 0x01];
    principal_key.extend_from_slice(&TENANT_A);
    principal_key.push(0x04);
    principal_key.extend_from_slice(user_id.as_bytes());
    type P = nv_stx_metadata::records::cluster_session::PrincipalRecord;
    let p = <P as nv_stx_metadata::authority::Record>::decode_body(
        after.get(&principal_key).expect("the user's 0x04"),
        <P as nv_stx_metadata::authority::Record>::SCHEMA_VERSION,
    )
    .unwrap();
    assert_eq!(
        (p.home_tenant_id.as_slice(), p.state, p.state_generation),
        (TENANT_A.as_slice(), 1, 1)
    );
    // SEAM-14 INV-AUZ-42: the clear secret is stored nowhere (only its sealed form)
    let clear = secret.as_bytes();
    assert!(
        after
            .values()
            .all(|v| !v.windows(clear.len()).any(|w| w == clear))
    );
    // the replay
    let again = run(&d, &create(fresh(), None, 0xf1));
    assert_eq!(again.status, 201, "{}", detail_code(&again));
    let replay: serde_json::Value = serde_json::from_slice(&again.body).unwrap();
    assert_eq!(
        (
            replay["user_id"].as_str(),
            replay["credential_id"].as_str(),
            replay["access_key_id"].as_str()
        ),
        (Some(user), Some(credential), Some(akid))
    );
    assert!(replay["secret"].is_null());
    assert_eq!(replay["secret_status"], "already_delivered");
    assert_eq!(again.audit_ref, r.audit_ref, "the first commit's audit row");
    assert_eq!(rows(&d), after, "a replay wrote nothing");
}

/// DENY (pilot review M1 of #3342; SEAM-03 owner nv-stx's M1 ruling; SEAM-20 INV-ERR-24): after a create in namespace
/// [`NS`], the same Idempotency-Key naming another namespace of tenant A is 409 `ERR_IDEMPOTENCY_KEY_REUSED` with
/// nothing written (no second principal, secret, `0x08` or `0x45`), though CP-023 forwards the same binding digest (the
/// fixture's constant: CP-019's fold of the namespace alone tells them apart). ALLOW beside it: the same request
/// replays with `secret: null`; a fresh key creates in the other namespace.
#[test]
fn s36u_same_key_other_namespace_is_key_reused() {
    const NS2: [u8; 16] = [0x3D; 16];
    let d = writable();
    plant_fence_of(&d, TENANT_A, NS2, FenceState::Active);
    d.system_bind(0x58, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    let first = run(&d, &create(fresh(), None, 0xf5));
    assert_eq!(first.status, 201, "{}", detail_code(&first));
    let created: serde_json::Value = serde_json::from_slice(&first.body).unwrap();
    let before = rows(&d);
    let mut other = create(fresh(), None, 0xf5);
    other.body = NS2.to_vec();
    let r = run(&d, &other);
    assert_eq!(
        (r.status, detail_code(&r).as_str()),
        (409, "ERR_IDEMPOTENCY_KEY_REUSED")
    );
    assert_eq!(rows(&d), before, "no second principal, 0x08 or 0x45");
    // ALLOW: the same request replays, with no secret
    let again = run(&d, &create(fresh(), None, 0xf5));
    assert_eq!(again.status, 201, "{}", detail_code(&again));
    let replay: serde_json::Value = serde_json::from_slice(&again.body).unwrap();
    assert_eq!(replay["user_id"], created["user_id"]);
    assert!(replay["secret"].is_null());
    assert_eq!(rows(&d), before);
    // PRESERVE: a fresh key creates in the other namespace
    let mut fresh_key = create(fresh(), None, 0xf6);
    fresh_key.body = NS2.to_vec();
    assert_eq!(run(&d, &fresh_key).status, 201);
}

/// DENY (403 `AUZ_DENIED`, nothing written) beside the ALLOW above: an infrastructure administrator, a tenant-home
/// principal holding a super-admin binding (and named the system root), `namespace.admin` bound at System, the
/// system-home root with no binding, and a principal with no binding at all.
#[test]
fn s36u_only_a_system_home_super_admin_creates() {
    use nv_stx_auth::catalogue::{ROLE_NAMESPACE_ADMIN, ROLE_SYSTEM_INFRASTRUCTURE_ADMIN};
    let denied = |d: &Deps, home: Option<[u8; 16]>, why: &str| {
        let before = rows(d);
        let r = run(d, &create(fresh(), home, 0xf2));
        assert_eq!(
            (r.status, detail_code(&r).as_str()),
            (403, "AUZ_DENIED"),
            "{why}"
        );
        assert_eq!(rows(d), before, "{why}: nothing written");
    };
    let d = writable();
    d.system_bind(
        0x52,
        PID,
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        RoleBindingState::Active,
    );
    denied(&d, None, "system.infrastructure-admin");
    // a tenant-home principal: SEAM-14 INV-AUZ-17, never a System role's holder, its tenant's root included
    let d = Deps::new();
    d.store.writable.store(true, Ordering::SeqCst);
    plant_fence(&d, TENANT_A, FenceState::Active);
    d.system_subject(Some(TENANT_A), GEN);
    d.system_bind(0x53, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    d.make_root();
    denied(&d, Some(TENANT_A), "a tenant-home principal");
    let d = writable();
    d.system_bind(0x54, PID, ROLE_NAMESPACE_ADMIN, RoleBindingState::Active);
    denied(&d, None, "namespace.admin");
    // S4.2-D: the system-home root's closed implicit set holds only the first grant
    let d = writable();
    d.make_root();
    denied(&d, None, "the system root with no binding");
    let d = writable();
    denied(&d, None, "no binding at all");
    // ALLOW on the last fixture once the right exists
    d.system_bind(0x55, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    assert_eq!(run(&d, &create(fresh(), None, 0xf2)).status, 201);
}

/// DENY (404 `ERR_CONCEALED_NOT_FOUND`, no credential row anywhere): the namespace is tenant B's, not the path's
/// tenant A's; tenant A's namespace is Suspended. Both answer byte for byte alike. ALLOW beside them: the same
/// request once tenant A's namespace is Active.
#[test]
fn s36u_another_tenants_or_an_inactive_namespace_is_concealed() {
    let concealed = |d: &Deps| {
        let before = rows(d);
        let r = run(d, &create([0x99; 16], None, 0xf3));
        // SEAM-20 INV-ERR-06: the concealed refusal never names itself (no detail_code); it is that code's problem
        assert_eq!((r.status, detail_code(&r).as_str()), (404, ""));
        assert_eq!(
            r.body,
            nv_stx_mgmt_api::dispatch::problem_response(
                nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND,
                &[0x99; 16]
            )
            .expect("renders")
            .body
        );
        assert_eq!(rows(d), before, "no 0x08/0x45 row, nothing written");
        r
    };
    let d = system_deps();
    d.store.writable.store(true, Ordering::SeqCst);
    d.system_bind(0x56, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    plant_fence(&d, TENANT_B, FenceState::Active);
    let foreign = concealed(&d);
    let d2 = system_deps();
    d2.store.writable.store(true, Ordering::SeqCst);
    d2.system_bind(0x56, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    plant_fence(&d2, TENANT_A, FenceState::Suspended);
    let suspended = concealed(&d2);
    assert_eq!(foreign.body, suspended.body, "alike, byte for byte");
    plant_fence(&d2, TENANT_A, FenceState::Active);
    assert_eq!(run(&d2, &create(fresh(), None, 0xf3)).status, 201);
}

/// DENY (503 `AUZ_DEPENDENCY_UNAVAILABLE`, retryable): no sealer refuses before any admission view, grant or
/// transaction. ALLOW: the same store with the sealer.
#[test]
fn s36u_no_sealer_is_a_retryable_dependency_error_and_mints_nothing() {
    let d = writable();
    d.system_bind(0x57, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    let before = rows(&d);
    let req = create(fresh(), None, 0xf4);
    let id = <[u8; 16]>::try_from(req.request_id.as_slice()).unwrap();
    let r = answer(&d, &cp023(), &id, &req, clock_at_t0(), Some(2), None);
    assert_eq!(
        (r.status, detail_code(&r).as_str()),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE")
    );
    assert_eq!(
        d.counts(),
        (0, 0, 0),
        "no admission view, transaction or read"
    );
    assert_eq!(rows(&d), before);
    assert_eq!(run(&d, &req).status, 201);
}
