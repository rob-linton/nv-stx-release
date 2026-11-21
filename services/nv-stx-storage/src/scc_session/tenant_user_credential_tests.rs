//! S3.6 slice 3 (nv-stx's SEAM-03 rulings Q1 and Q2', nv-stx7's SEAM-14 rulings Q1-Q5, 20 November 2026): storage's
//! `metadata.tenant_user.s3_credential.create` end to end, over the same in-memory store and fixtures as the create's
//! tests (the real `ScopeGate` before every read and write), with real kernel-minted grants: the evaluate read grant, the
//! System decision, the one-use add grant naming the user and CP-019's `add_tenant_user_credential`. Each user is first
//! created through `metadata.tenant_user.create`. Security-relevant (who adds S3 keys), so every deny has its allow on
//! the same fixture:
//!
//! - ALLOW: a system-home `system.super-admin` adds a second key to a user of tenant A's namespace: 201 with a new
//!   credential, its access key ID and the secret's text once, and the T1 `AuditRef`. A replay under the same key and
//!   digest answers the same credential with `secret: null` and `secret_status: "already_delivered"`, writing nothing.
//! - DENY (`AUZ_DENIED` 403, nothing written): a caller without the action, whether or not the user exists (byte for
//!   byte alike: authorization first, nv-stx7's Q4).
//! - DENY (`ERR_CONCEALED_NOT_FOUND` 404, nothing written): a user that does not exist; an existing user in a
//!   namespace of the tenant it is not a member of. Both alike.
//! - DENY (`AUZ_DEPENDENCY_UNAVAILABLE` 503): no sealer, before any admission view, grant or transaction.
//! - DENY (`ERR_IDEMPOTENCY_KEY_REUSED` 409, nothing written): the same key used on `users.create` then on
//!   `users.s3_credentials.create`, and the other way round.

use super::tenant_user::{
    NS, TENANT_A, clock_at_t0, cp023, create, plant_fence_of, rows, run, sealer, writable,
};
use super::*;
use crate::scc_metadata::tenant_user_credential::{
    OP_TENANT_USER_CREDENTIAL_CREATE, answer as add_answer,
};
use nv_stx_auth::catalogue::ROLE_SYSTEM_SUPER_ADMIN;
use nv_stx_metadata::records::namespace_fence::FenceState;

/// The add as CP-023 sends it for [`PID`] (system-home), naming `user` in namespace [`NS`] of [`TENANT_A`], under
/// the key fingerprint `fp`.
fn add(rid: [u8; 16], fp: u8, user: [u8; 16]) -> DispatchRequest {
    let mut r = create(rid, None, fp);
    r.operation = OP_TENANT_USER_CREDENTIAL_CREATE.into();
    r.body = [NS, user].concat();
    r
}

fn run_add(d: &Deps, req: &DispatchRequest) -> DispatchResponse {
    let id = <[u8; 16]>::try_from(req.request_id.as_slice()).unwrap();
    add_answer(
        d,
        &cp023(),
        &id,
        req,
        clock_at_t0(),
        Some(2),
        Some(&sealer()),
    )
}

/// A user of namespace [`NS`] created through the create route under `fp`, and its create's 201 body.
fn user_of(d: &Deps, fp: u8) -> ([u8; 16], serde_json::Value) {
    let r = run(d, &create(fresh(), None, fp));
    assert_eq!(r.status, 201, "{}", detail_code(&r));
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let user =
        nv_stx_types::id::PrincipalId::parse_text(body["user_id"].as_str().unwrap()).unwrap();
    (*user.as_bytes(), body)
}

/// ALLOW: the super administrator adds a key to an existing user: 201 with a credential other than the first, its
/// access key ID and the secret's 40-character text once, and its T1 `AuditRef` (not the create's); the store gained
/// the `0x08`, the `0x45`, the outbox row and the `0x0B` record, and the clear secret nowhere. ALLOW (replay): the same
/// key and digest answers the same credential with `secret: null` and `already_delivered`, and writes nothing.
#[test]
fn s36c_a_super_admin_adds_a_key_to_an_existing_user_once() {
    let d = writable();
    d.system_bind(0x61, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    let (user, first) = user_of(&d, 0xe0);
    let before = rows(&d);
    let r = run_add(&d, &add(fresh(), 0xe1, user));
    assert_eq!(r.status, 201, "{}", detail_code(&r));
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let credential = body["credential_id"].as_str().unwrap();
    let akid = body["access_key_id"].as_str().unwrap();
    let secret = body["secret"].as_str().unwrap();
    assert!(credential.starts_with("cr_"));
    assert_ne!(Some(credential), first["credential_id"].as_str());
    assert_ne!(Some(akid), first["access_key_id"].as_str());
    assert!(nv_stx_auth::s3cred::is_record_access_key_id(akid));
    assert_eq!(secret.len(), 40);
    assert!(body.get("secret_status").is_none());
    assert!(body.get("user_id").is_none(), "the route's shape");
    let audit = nv_stx_telemetry::audit::decode_audit_ref(&r.audit_ref).unwrap();
    assert_eq!(
        audit.stream.unwrap().stream_kind,
        nv_stx_telemetry::audit::proto::StreamKind::T1 as i32
    );
    // the coupled credential rows, the outbox event and the idempotency record; the mirror and the head are rewritten
    // in place at most
    let after = rows(&d);
    assert_eq!(after.len(), before.len() + 4);
    assert!(
        before.keys().all(|k| after.contains_key(k)),
        "nothing removed"
    );
    // SEAM-14 INV-AUZ-42: the clear secret is stored nowhere (only its sealed form)
    let clear = secret.as_bytes();
    assert!(
        after
            .values()
            .all(|v| !v.windows(clear.len()).any(|w| w == clear))
    );
    // the replay
    let again = run_add(&d, &add(fresh(), 0xe1, user));
    assert_eq!(again.status, 201, "{}", detail_code(&again));
    let replay: serde_json::Value = serde_json::from_slice(&again.body).unwrap();
    assert_eq!(
        (
            replay["credential_id"].as_str(),
            replay["access_key_id"].as_str()
        ),
        (Some(credential), Some(akid))
    );
    assert!(replay["secret"].is_null());
    assert_eq!(replay["secret_status"], "already_delivered");
    assert_eq!(again.audit_ref, r.audit_ref, "the first commit's audit row");
    assert_eq!(rows(&d), after, "a replay wrote nothing");
}

/// DENY (403 `AUZ_DENIED`, nothing written): a caller without the action (an infrastructure administrator) asking for
/// an existing user and for one that does not exist gets the same answer, byte for byte: the decision comes before the
/// user is looked up. ALLOW beside it: the same requests once the right exists add the key, or are concealed.
#[test]
fn s36c_an_unauthorized_caller_is_403_whether_or_not_the_user_exists() {
    let d = writable();
    d.system_bind(0x62, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    let (user, _) = user_of(&d, 0xe2);
    // the same binding, now of a role without the action
    d.system_bind(
        0x62,
        PID,
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        RoleBindingState::Active,
    );
    let before = rows(&d);
    let existing = run_add(&d, &add([0x98; 16], 0xe3, user));
    let absent = run_add(&d, &add([0x98; 16], 0xe3, [0x9e; 16]));
    for r in [&existing, &absent] {
        assert_eq!((r.status, detail_code(r).as_str()), (403, "AUZ_DENIED"));
    }
    assert_eq!(existing.body, absent.body, "alike, byte for byte");
    assert_eq!(rows(&d), before, "nothing written");
    // ALLOW once the right exists
    d.system_bind(0x62, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    assert_eq!(run_add(&d, &add(fresh(), 0xe3, user)).status, 201);
    assert_eq!(
        run_add(&d, &add(fresh(), 0xe4, [0x9e; 16])).status,
        404,
        "authorized, the absent user is concealed"
    );
}

/// DENY (404 `ERR_CONCEALED_NOT_FOUND`, nothing written): a user that does not exist, and an existing user of tenant
/// A asked for in another namespace of tenant A it is not a member of; both alike, byte for byte. ALLOW beside them:
/// the same user in its own namespace.
#[test]
fn s36c_a_user_not_an_active_member_of_the_namespace_is_concealed() {
    const NS2: [u8; 16] = [0x3D; 16];
    let d = writable();
    plant_fence_of(&d, TENANT_A, NS2, FenceState::Active);
    d.system_bind(0x63, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    let (user, _) = user_of(&d, 0xe5);
    let before = rows(&d);
    let absent = run_add(&d, &add([0x97; 16], 0xe6, [0x9f; 16]));
    let mut elsewhere = add([0x97; 16], 0xe7, user);
    elsewhere.body = [NS2, user].concat();
    let elsewhere = run_add(&d, &elsewhere);
    let concealed = nv_stx_mgmt_api::dispatch::problem_response(
        nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND,
        &[0x97; 16],
    )
    .expect("renders");
    for r in [&absent, &elsewhere] {
        // SEAM-20 INV-ERR-06: the concealed refusal never names itself
        assert_eq!((r.status, detail_code(r).as_str()), (404, ""));
        assert_eq!(r.body, concealed.body);
    }
    assert_eq!(rows(&d), before, "no 0x08/0x45 row, nothing written");
    assert_eq!(run_add(&d, &add(fresh(), 0xe8, user)).status, 201);
}

/// DENY (503 `AUZ_DEPENDENCY_UNAVAILABLE`, retryable): no sealer refuses before any admission view, grant or
/// transaction. ALLOW: the same request with the sealer.
#[test]
fn s36c_no_sealer_is_a_retryable_dependency_error_and_mints_nothing() {
    let d = writable();
    d.system_bind(0x64, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    let (user, _) = user_of(&d, 0xe9);
    let before = rows(&d);
    let counts = d.counts();
    let req = add(fresh(), 0xea, user);
    let id = <[u8; 16]>::try_from(req.request_id.as_slice()).unwrap();
    let r = add_answer(&d, &cp023(), &id, &req, clock_at_t0(), Some(2), None);
    assert_eq!(
        (r.status, detail_code(&r).as_str()),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE")
    );
    assert_eq!(d.counts(), counts, "no admission view, transaction or read");
    assert_eq!(rows(&d), before);
    assert_eq!(run_add(&d, &req).status, 201);
}

/// DENY (409 `ERR_IDEMPOTENCY_KEY_REUSED`, nothing written): a key used on `users.create` is refused on
/// `users.s3_credentials.create`, and a key used on the add is refused on the create. ALLOW beside them: each request
/// replays on its own route.
#[test]
fn s36c_the_same_key_on_the_create_and_the_add_is_key_reused() {
    let d = writable();
    d.system_bind(0x65, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    let (user, _) = user_of(&d, 0xeb);
    let reused = |r: &DispatchResponse| {
        assert_eq!(
            (r.status, detail_code(r).as_str()),
            (409, "ERR_IDEMPOTENCY_KEY_REUSED")
        );
    };
    // the create's key on the add
    let before = rows(&d);
    reused(&run_add(&d, &add(fresh(), 0xeb, user)));
    assert_eq!(rows(&d), before, "nothing written");
    // the add's key on the create
    let added = run_add(&d, &add(fresh(), 0xec, user));
    assert_eq!(added.status, 201, "{}", detail_code(&added));
    let before = rows(&d);
    reused(&run(&d, &create(fresh(), None, 0xec)));
    assert_eq!(rows(&d), before, "no second user, 0x08 or 0x45");
    // ALLOW: each replays on its own route
    let create_again = run(&d, &create(fresh(), None, 0xeb));
    assert_eq!(create_again.status, 201, "{}", detail_code(&create_again));
    let add_again = run_add(&d, &add(fresh(), 0xec, user));
    assert_eq!(add_again.status, 201, "{}", detail_code(&add_again));
    let v: serde_json::Value = serde_json::from_slice(&add_again.body).unwrap();
    assert!(v["secret"].is_null());
    assert_eq!(rows(&d), before);
}
