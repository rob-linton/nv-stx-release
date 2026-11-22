//! S3.6 slice 4 (nv-stx's SEAM-03 rulings 14a and 14d, nv-stx7's SEAM-14 rulings 14b with Q1 as amended, 20 November
//! 2026): storage's `metadata.tenant_user.s3_credential.revoke` end to end, over the same in-memory store and fixtures as
//! the create's tests (the real `ScopeGate` before every read and write, the real commit-time R18 check), with real
//! kernel-minted grants: the evaluate read grant, the System decision, the one-use revoke grant naming the user and the
//! credential, and CP-019's `revoke_tenant_user_credential`. Each user is first created through
//! `metadata.tenant_user.create`. Security-relevant (who revokes S3 keys), so every deny has its allow on the same
//! fixture:
//!
//! - ALLOW: a system-home `system.super-admin` revokes a user's key: 200 `{credential_id, access_key_id, state:
//!   "revoked"}` and the T1 `AuditRef`. A replay under the same key answers the same body and reference, writing
//!   nothing. A re-revoke under a NEW key answers the same body with a new reference (its `already_revoked` event) and
//!   writes no credential row.
//! - DENY (`AUZ_DENIED` 403, nothing written): a caller without the action, whether or not the credential exists (byte
//!   for byte alike: authorization first).
//! - DENY (`ERR_IDEMPOTENCY_KEY_REUSED` 409, nothing written): the revoke's key reused on the add and on the create.

use super::tenant_user::{NS, clock_at_t0, cp023, create, rows, run, sealer, writable};
use super::*;
use crate::scc_metadata::tenant_user_credential::{
    OP_TENANT_USER_CREDENTIAL_CREATE, answer as add_answer,
};
use crate::scc_metadata::tenant_user_credential_revoke::{
    OP_TENANT_USER_CREDENTIAL_REVOKE, answer as revoke_answer,
};
use nv_stx_auth::catalogue::ROLE_SYSTEM_SUPER_ADMIN;
use std::collections::BTreeMap;

/// The revoke as CP-023 sends it for [`PID`] (system-home), naming `user`'s `credential` in namespace [`NS`] of
/// tenant A, under the key fingerprint `fp`.
fn revoke(rid: [u8; 16], fp: u8, user: [u8; 16], credential: [u8; 16]) -> DispatchRequest {
    let mut r = create(rid, None, fp);
    r.operation = OP_TENANT_USER_CREDENTIAL_REVOKE.into();
    r.body = [NS, user, credential].concat();
    r
}

fn run_revoke(d: &Deps, req: &DispatchRequest) -> DispatchResponse {
    let id = <[u8; 16]>::try_from(req.request_id.as_slice()).unwrap();
    revoke_answer(d, &cp023(), &id, req, clock_at_t0(), Some(2))
}

/// The add of a key to `user` as CP-023 sends it, under `fp`.
fn run_add(d: &Deps, fp: u8, user: [u8; 16]) -> DispatchResponse {
    let mut req = create(fresh(), None, fp);
    req.operation = OP_TENANT_USER_CREDENTIAL_CREATE.into();
    req.body = [NS, user].concat();
    let id = <[u8; 16]>::try_from(req.request_id.as_slice()).unwrap();
    add_answer(
        d,
        &cp023(),
        &id,
        &req,
        clock_at_t0(),
        Some(2),
        Some(&sealer()),
    )
}

/// A user of namespace [`NS`] created through the create route under `fp`: its ID, its first credential's ID and that
/// credential's access key ID.
fn user_of(d: &Deps, fp: u8) -> ([u8; 16], [u8; 16], String) {
    let r = run(d, &create(fresh(), None, fp));
    assert_eq!(r.status, 201, "{}", detail_code(&r));
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let user =
        nv_stx_types::id::PrincipalId::parse_text(body["user_id"].as_str().unwrap()).unwrap();
    let credential =
        nv_stx_types::id::CredentialId::parse_text(body["credential_id"].as_str().unwrap())
            .unwrap();
    (
        *user.as_bytes(),
        *credential.as_bytes(),
        body["access_key_id"].as_str().unwrap().to_owned(),
    )
}

/// The stored values that changed or appeared between `before` and `after`.
fn changed(
    before: &BTreeMap<Vec<u8>, Vec<u8>>,
    after: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Vec<Vec<u8>> {
    after
        .iter()
        .filter(|(k, v)| before.get(*k) != Some(*v))
        .map(|(k, _)| k.clone())
        .collect()
}

/// ALLOW: the super administrator revokes a user's key: 200 with the route's shape and its T1 `AuditRef`; the store's
/// credential rows moved (the `0x08`, the `0x45` re-put) and the outbox and `0x0B` record were written. ALLOW (replay):
/// the same key answers the same body and reference and writes nothing. ALLOW (re-revoke, a new key): the same body, a
/// new reference, and no credential row changed (only the outbox and the new key's record).
#[test]
fn s36r_a_super_admin_revokes_a_key_and_a_rerevoke_is_audited_without_a_credential_write() {
    let d = writable();
    d.system_bind(0x71, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    let (user, credential, akid) = user_of(&d, 0xf0);
    let r = run_revoke(&d, &revoke(fresh(), 0xf1, user, credential));
    assert_eq!(r.status, 200, "{}", detail_code(&r));
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "credential_id": nv_stx_types::id::CredentialId::from_bytes(credential).unwrap().to_text(),
            "access_key_id": akid,
            "state": "revoked",
        })
    );
    let audit = nv_stx_telemetry::audit::decode_audit_ref(&r.audit_ref).unwrap();
    assert_eq!(
        audit.stream.unwrap().stream_kind,
        nv_stx_telemetry::audit::proto::StreamKind::T1 as i32
    );
    // the replay: the same answer, nothing written
    let after = rows(&d);
    let again = run_revoke(&d, &revoke(fresh(), 0xf1, user, credential));
    assert_eq!((again.status, &again.body), (200, &r.body));
    assert_eq!(again.audit_ref, r.audit_ref, "the first commit's audit row");
    assert_eq!(rows(&d), after, "a replay wrote nothing");
    // a re-revoke under a new key: the same body, its own audit row, no credential row changed
    let rerevoke = run_revoke(&d, &revoke(fresh(), 0xf2, user, credential));
    assert_eq!((rerevoke.status, &rerevoke.body), (200, &r.body));
    assert_ne!(rerevoke.audit_ref, r.audit_ref, "its already_revoked event");
    let moved = changed(&after, &rows(&d));
    let credential_rows = |keys: &[Vec<u8>]| {
        keys.iter()
            .filter(|k| {
                nv_stx_metadata::families::validate_key(k).is_ok_and(|(h, _)| {
                    h.family == nv_stx_metadata::authority::FAMILY_S3_CREDENTIAL
                        || h.family == nv_stx_metadata::authority::FAMILY_S3_CREDENTIAL_BY_ID
                })
            })
            .count()
    };
    assert_eq!(credential_rows(&moved), 0, "no credential write");
    assert!(!moved.is_empty(), "the outbox row and the record");
}

/// DENY (403 `AUZ_DENIED`, nothing written): a caller without the action (an infrastructure administrator) asking to
/// revoke an existing credential and one that does not exist gets the same answer, byte for byte: the decision comes
/// before the credential is looked up. ALLOW beside it: once the right exists, the existing credential is revoked and
/// the absent one is concealed.
#[test]
fn s36r_an_unauthorized_caller_is_403_whether_or_not_the_credential_exists() {
    let d = writable();
    d.system_bind(0x72, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    let (user, credential, _) = user_of(&d, 0xf3);
    d.system_bind(
        0x72,
        PID,
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        RoleBindingState::Active,
    );
    let before = rows(&d);
    let existing = run_revoke(&d, &revoke([0x96; 16], 0xf4, user, credential));
    let absent = run_revoke(&d, &revoke([0x96; 16], 0xf4, user, [0x9d; 16]));
    for r in [&existing, &absent] {
        assert_eq!((r.status, detail_code(r).as_str()), (403, "AUZ_DENIED"));
    }
    assert_eq!(existing.body, absent.body, "alike, byte for byte");
    assert_eq!(rows(&d), before, "nothing written");
    // ALLOW once the right exists
    d.system_bind(0x72, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    assert_eq!(
        run_revoke(&d, &revoke(fresh(), 0xf4, user, credential)).status,
        200
    );
    assert_eq!(
        run_revoke(&d, &revoke(fresh(), 0xf5, user, [0x9d; 16])).status,
        404,
        "authorized, the absent credential is concealed"
    );
}

/// DENY (409 `ERR_IDEMPOTENCY_KEY_REUSED`, nothing written): the revoke's key reused on the add and on the create.
/// ALLOW beside them: the revoke replays on its own route.
#[test]
fn s36r_the_revoke_key_reused_on_the_add_or_the_create_is_key_reused() {
    let d = writable();
    d.system_bind(0x73, PID, ROLE_SYSTEM_SUPER_ADMIN, RoleBindingState::Active);
    let (user, credential, _) = user_of(&d, 0xf6);
    let first = run_revoke(&d, &revoke(fresh(), 0xf7, user, credential));
    assert_eq!(first.status, 200, "{}", detail_code(&first));
    let before = rows(&d);
    for r in [
        run_add(&d, 0xf7, user),
        run(&d, &create(fresh(), None, 0xf7)),
    ] {
        assert_eq!(
            (r.status, detail_code(&r).as_str()),
            (409, "ERR_IDEMPOTENCY_KEY_REUSED")
        );
    }
    assert_eq!(rows(&d), before, "nothing written");
    // and the create's key on the revoke
    let reused = run_revoke(&d, &revoke(fresh(), 0xf6, user, credential));
    assert_eq!(
        (reused.status, detail_code(&reused).as_str()),
        (409, "ERR_IDEMPOTENCY_KEY_REUSED")
    );
    assert_eq!(rows(&d), before, "nothing written");
    // ALLOW: the revoke replays on its own route
    let again = run_revoke(&d, &revoke(fresh(), 0xf7, user, credential));
    assert_eq!((again.status, &again.audit_ref), (200, &first.audit_ref));
}
