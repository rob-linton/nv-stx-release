//! S3.6 slice 3 (`POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials`): `add_tenant_user_credential` over the
//! slice-2 tests' TEST-ONLY in-memory `MetadataAuthority` (never integration evidence, INV-MD-46), through the real
//! `ScopeGate`, under the grant-built add-credential `PrincipalAdmin` scope (SEAM-03 owner nv-stx's rulings Q1 and Q2',
//! SEAM-14 owner nv-stx7's rulings Q1-Q5, 20 November 2026). A child of the slice-2 tests, so it shares their fixture
//! (the actor standing as decided, the fences, the sealer).
//!
//! - ALLOW: an Active member of the namespace homed in the tenant gains one credential: `0x08` + `0x45`, the T1 audit row
//!   and the `0x0B` record, with the mirror unchanged; the mirror was read exactly once, locked, and no other `0x05`.
//! - ALLOW: a replay answers the same credential, nothing written.
//! - DENY (concealed `ERR_CONCEALED_NOT_FOUND`, nothing written): a user of another tenant (its mirror under tenant B's
//!   namespace only, or under this namespace homed in tenant B); an Inactive membership; a user absent from the
//!   namespace (a member of another one); a namespace not in the tenant; a home other than `Tenant(t)` (the system home).
//! - DENY (`AUZ_POLICY_CHANGED`): the deciding binding's revision moved (M2).
//! - DENY (`MD_CONFLICT`, nothing written, never an overwrite; nv-stx's Q2'): an access key ID already in the namespace;
//!   a credential ID already in it.
//! - DENY (`ERR_IDEMPOTENCY_KEY_REUSED`): the same key used by the user create, either way.
//! - DENY (`MD_SCOPE_VIOLATION`, nothing begun): the user create's scope, a scope naming another user, the S3 context.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::principal_admin::add_tenant_user_credential;

/// The existing user the credential is added to.
const USER: [u8; 16] = [0x64; 16];
/// The added credential's access key ID (not the slice-2 [`AKID`]).
const AKID2: &str = "NXVVVVVVVVVVVVVVVVVV";
/// The route's operation, as storage records it.
const OPERATION: &str = "tenants.users.s3_credentials.create";

fn user() -> PrincipalId {
    PrincipalId::from_bytes(USER).unwrap()
}

fn added() -> CredentialId {
    CredentialId::from_bytes([0x74; 16]).unwrap()
}

/// The grant-built add-credential scope of tenant `t`'s namespace `n` for `who`, self-marked with `commit(c)`.
fn cred_scope(t: u8, n: u8, c: u8, who: PrincipalId) -> MetadataScope {
    MetadataScope::for_test_tenant_user_s3_credential_create(
        ns_of(t, n),
        allow(),
        who,
        commit(c),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
}

fn add_req<'a>(
    s: &'a MetadataScope,
    c: u8,
    credential: CredentialId,
    akid: &'a str,
) -> CreatePrincipalRequest<'a> {
    CreatePrincipalRequest {
        scope: s,
        principal: user(),
        credential,
        access_key_id: akid,
        secret: &SECRET,
        created_at_ms: 1_800_000_000_000,
        commit_id: commit(c),
    }
}

fn cred_idem(fp: u64, d: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        operation: OPERATION.into(),
        ..idem(fp, d)
    }
}

fn add(
    mem: &Mem,
    s: &MetadataScope,
    c: u8,
    credential: CredentialId,
    akid: &str,
    id: &ProfileIdempotency,
) -> Result<TenantUserCreated, MdError> {
    block_on(add_tenant_user_credential(
        mem,
        &sealer(),
        &add_req(s, c, credential, akid),
        id,
        audit,
    ))
}

/// The user's mirror in tenant `t`'s namespace `n`, homed at `home`, `active` or not, as CP-019 stores it.
fn plant_mirror(mem: &Mem, t: u8, n: u8, home: PrincipalHome, active: bool) {
    let s = user_scope(t, n, 1);
    let key = PrincipalMirrorKey { principal: user() }.encode(&s).unwrap();
    let m = PrincipalMirror::new(&user(), 4, PrincipalKind::LocalUser, home, active);
    let bytes = crate::record_value::encode_owned(&ns_of(t, n), &key, &m).unwrap();
    mem.insert_value(key, bytes);
}

/// The user an Active member of tenant A's namespace NS, homed in tenant A; the namespace Active; the actor standing.
fn member() -> Mem {
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    plant_mirror(
        &mem,
        T_A,
        NS,
        PrincipalHome::Tenant(ns_of(T_A, NS).tenant),
        true,
    );
    mem
}

/// The mirror key of the user under tenant A's namespace NS.
fn mirror_key() -> Vec<u8> {
    PrincipalMirrorKey { principal: user() }
        .encode(&user_scope(T_A, NS, 1))
        .unwrap()
}

/// Nothing of the add exists (no `0x08` of [`AKID2`], no `0x45` of [`added`]) and the store is byte-identical to
/// `before`.
fn added_nothing(mem: &Mem, s: &MetadataScope, before: &BTreeMap<Vec<u8>, Vec<u8>>) {
    assert_eq!(&mem.snapshot(), before, "nothing written");
    assert!(
        mem.get::<S3CredentialBody>(
            s,
            &S3CredentialKey {
                access_key_id: AKID2.as_bytes().to_vec()
            }
        )
        .is_none()
    );
    assert!(
        mem.get::<S3CredentialById>(
            s,
            &S3CredentialByIdKey {
                credential: added()
            }
        )
        .is_none()
    );
}

#[test]
fn s36c_allow_an_active_member_gains_one_credential_and_its_audit_row() {
    let mem = member();
    let s = cred_scope(T_A, NS, 0xA1, user());
    let mirror_before = mem.snapshot().get(&mirror_key()).cloned().unwrap();
    let out = add(&mem, &s, 0xA1, added(), AKID2, &cred_idem(31, 0xE1)).unwrap();
    assert_eq!(
        (out.principal, out.credential, out.access_key_id.as_str()),
        (user(), added(), AKID2)
    );
    assert!(!out.replayed);
    // the coupled credential rows: the user's, Active, sealed (never the clear secret)
    let body = mem
        .get::<S3CredentialBody>(
            &s,
            &S3CredentialKey {
                access_key_id: AKID2.as_bytes().to_vec(),
            },
        )
        .unwrap()
        .record;
    assert_eq!(
        (body.credential_id.clone(), body.principal_id.clone()),
        (added().as_bytes().to_vec(), USER.to_vec())
    );
    assert_ne!(
        body.sealed_secret.as_ref().unwrap().ciphertext.as_slice(),
        SECRET.as_slice()
    );
    let index = mem
        .get::<S3CredentialById>(
            &s,
            &S3CredentialByIdKey {
                credential: added(),
            },
        )
        .unwrap()
        .record;
    assert_eq!(index.access_key_id, AKID2.as_bytes().to_vec());
    // the mirror is unchanged, byte for byte
    assert_eq!(
        mem.snapshot().get(&mirror_key()),
        Some(&mirror_before),
        "the mirror is never written"
    );
    // the T1 audit row names the user and the new credential, never the secret
    let ev = mem
        .get::<OutboxEvent>(
            &s,
            &OutboxEventKey {
                partition: out.audit.partition,
                commit_order: out.audit.commit_order,
                event: OutboxEventId::from_bytes([0xE7; 16]).unwrap(),
            },
        )
        .unwrap()
        .record;
    assert_eq!(ev.data, [USER.as_slice(), added().as_bytes()].concat());
    assert!(!ev.data.windows(SECRET_LEN).any(|w| w == SECRET));
    // the outcome's record names the credential under the tenant's administrative header
    let rec = mem
        .get::<AdminIdempotencyRecord>(&s, &admin_idem_key(31))
        .unwrap()
        .record
        .0;
    assert_eq!(
        (rec.status, rec.resource_id.clone(), rec.operation.clone()),
        (201, added().as_bytes().to_vec(), OPERATION.to_owned())
    );
    // the M2 re-check first, then exactly ONE 0x05 read, the user's mirror, locked
    let log = mem.read_log();
    assert_eq!(
        log.get(..2),
        Some([(actor_key(), true), (binding_key(), true)].as_slice())
    );
    // the namespace header is `01 30 ‖ tenant ‖ namespace` (34 bytes), then the family byte
    let mk = mirror_key();
    let header = &mk[..34];
    let stripe_reads: Vec<_> = log
        .iter()
        .filter(|(k, _)| {
            k.starts_with(header)
                && k.get(34) == Some(&nv_stx_metadata::authority::FAMILY_POLICY_STRIPE)
        })
        .cloned()
        .collect();
    assert_eq!(stripe_reads, vec![(mirror_key(), true)]);
}

/// DENY (concealed, nothing written): a user of another tenant, by both forms (its mirror only under tenant B's
/// namespace; its mirror under this namespace homed in tenant B); the system home (`home != Tenant(t)`); an Inactive
/// membership; a member of another namespace only; and a namespace that is tenant B's. All answer alike. PRESERVE: the
/// Active member on the same request.
#[test]
fn s36c_deny_not_an_active_member_of_this_tenants_namespace_is_concealed() {
    type Fixture = fn() -> Mem;
    let cases: [(&str, Fixture); 6] = [
        (
            "a user of another tenant, mirrored under its namespace only",
            || {
                let mem = standing();
                plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
                plant_fence(&mem, T_B, NS, &NamespaceFence::active(3));
                plant_mirror(
                    &mem,
                    T_B,
                    NS,
                    PrincipalHome::Tenant(ns_of(T_B, NS).tenant),
                    true,
                );
                mem
            },
        ),
        ("a user of another tenant, mirrored here", || {
            let mem = standing();
            plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
            plant_mirror(
                &mem,
                T_A,
                NS,
                PrincipalHome::Tenant(ns_of(T_B, NS).tenant),
                true,
            );
            mem
        }),
        ("a system-home principal (home != Tenant(t))", || {
            let mem = standing();
            plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
            plant_mirror(&mem, T_A, NS, PrincipalHome::System, true);
            mem
        }),
        ("an Inactive membership", || {
            let mem = standing();
            plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
            plant_mirror(
                &mem,
                T_A,
                NS,
                PrincipalHome::Tenant(ns_of(T_A, NS).tenant),
                false,
            );
            mem
        }),
        (
            "a user absent from the namespace (a member of another)",
            || {
                let mem = standing();
                plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
                plant_fence(&mem, T_A, NS2, &NamespaceFence::active(3));
                plant_mirror(
                    &mem,
                    T_A,
                    NS2,
                    PrincipalHome::Tenant(ns_of(T_A, NS).tenant),
                    true,
                );
                mem
            },
        ),
        ("a namespace not in the tenant", || {
            let mem = standing();
            plant_fence(&mem, T_B, NS, &NamespaceFence::active(3));
            plant_mirror(
                &mem,
                T_A,
                NS,
                PrincipalHome::Tenant(ns_of(T_A, NS).tenant),
                true,
            );
            mem
        }),
    ];
    let s = cred_scope(T_A, NS, 0xA2, user());
    for (why, fixture) in cases {
        let mem = fixture();
        let before = mem.snapshot();
        let e = add(&mem, &s, 0xA2, added(), AKID2, &cred_idem(32, 0xE2)).unwrap_err();
        assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND, "{why}");
        added_nothing(&mem, &s, &before);
    }
    // PRESERVE: the Active member
    add(&member(), &s, 0xA2, added(), AKID2, &cred_idem(32, 0xE2)).unwrap();
}

/// DENY (the M2 re-check): the deciding binding's record revision moved, or it was revoked, between the decision and
/// the write: `AUZ_POLICY_CHANGED`, nothing written. PRESERVE: the binding as decided.
#[test]
fn s36c_deny_a_binding_revision_moved_writes_nothing() {
    let s = cred_scope(T_A, NS, 0xA3, user());
    for (state, rev) in [
        (RoleBindingState::Active, BREV + 1),
        (RoleBindingState::Revoked, BREV + 1),
    ] {
        let mem = member();
        plant_binding(&mem, ACTOR, state, rev);
        let before = mem.snapshot();
        let e = add(&mem, &s, 0xA3, added(), AKID2, &cred_idem(33, 0xE3)).unwrap_err();
        assert_eq!(e.code(), auz::AUZ_POLICY_CHANGED, "{state:?} at {rev}");
        added_nothing(&mem, &s, &before);
    }
    add(&member(), &s, 0xA3, added(), AKID2, &cred_idem(33, 0xE3)).unwrap();
}

/// DENY (nv-stx's Q2'): an access key ID or a credential ID already in the namespace refuses the add, `MD_CONFLICT`,
/// with nothing written and the existing rows untouched (never an overwrite). PRESERVE: fresh IDs commit.
#[test]
fn s36c_deny_an_access_key_or_credential_id_collision_writes_nothing() {
    let mem = member();
    let s = cred_scope(T_A, NS, 0xA4, user());
    add(&mem, &s, 0xA4, added(), AKID2, &cred_idem(34, 0xE4)).unwrap();
    let before = mem.snapshot();
    // the same access key ID under a new credential ID
    let s2 = cred_scope(T_A, NS, 0xA5, user());
    let other = CredentialId::from_bytes([0x75; 16]).unwrap();
    assert_eq!(
        code(add(&mem, &s2, 0xA5, other, AKID2, &cred_idem(35, 0xE5))),
        md::MD_CONFLICT
    );
    assert_eq!(mem.snapshot(), before, "the AKID collision wrote nothing");
    // the same credential ID under a new access key ID
    let s3 = cred_scope(T_A, NS, 0xA6, user());
    assert_eq!(
        code(add(
            &mem,
            &s3,
            0xA6,
            added(),
            "NXWWWWWWWWWWWWWWWWWW",
            &cred_idem(36, 0xE6)
        )),
        md::MD_CONFLICT
    );
    assert_eq!(
        mem.snapshot(),
        before,
        "the credential ID collision wrote nothing"
    );
    // PRESERVE: fresh IDs
    let s4 = cred_scope(T_A, NS, 0xA7, user());
    add(
        &mem,
        &s4,
        0xA7,
        other,
        "NXWWWWWWWWWWWWWWWWWW",
        &cred_idem(37, 0xE7),
    )
    .unwrap();
}

/// ALLOW: a replay under the same key and digest answers the first credential, `replayed`, nothing written. DENY: the
/// same key under another user's path, and the same key on the user create (either order), are
/// `ERR_IDEMPOTENCY_KEY_REUSED`, nothing written.
#[test]
fn s36c_a_replay_answers_the_first_credential_and_the_other_route_is_key_reused() {
    let mem = member();
    let first = add(
        &mem,
        &cred_scope(T_A, NS, 0xA8, user()),
        0xA8,
        added(),
        AKID2,
        &cred_idem(38, 0xE8),
    )
    .unwrap();
    let before = mem.snapshot();
    // ALLOW: the replay, under a fresh commit and fresh would-be IDs
    let again = add(
        &mem,
        &cred_scope(T_A, NS, 0xA9, user()),
        0xA9,
        CredentialId::from_bytes([0x76; 16]).unwrap(),
        "NXYYYYYYYYYYYYYYYYYY",
        &cred_idem(38, 0xE8),
    )
    .unwrap();
    assert!(again.replayed);
    assert_eq!(
        (
            again.principal,
            again.credential,
            again.access_key_id.as_str(),
            again.audit_event_id
        ),
        (
            first.principal,
            first.credential,
            first.access_key_id.as_str(),
            first.audit_event_id
        )
    );
    assert_eq!(mem.snapshot(), before, "a replay wrote nothing");
    // DENY: the same key on the user create
    let us = user_scope(T_A, NS, 0xAA);
    assert_eq!(
        code(create(&mem, &us, 0xAA, &idem(38, 0xE8))),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), before);
    // DENY: the reverse: a key the user create used, presented on the add
    let mem = member();
    create(&mem, &user_scope(T_A, NS, 0xAB), 0xAB, &idem(39, 0xE9)).unwrap();
    let before = mem.snapshot();
    let s = cred_scope(T_A, NS, 0xAC, user());
    assert_eq!(
        code(add(&mem, &s, 0xAC, added(), AKID2, &cred_idem(39, 0xE9))),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    added_nothing(&mem, &s, &before);
}

/// DENY (`MD_SCOPE_VIOLATION`, no transaction begun): the user create's scope (no credential principal), a scope naming
/// another user than the request's, the S3 context's scope; and the add-credential scope on the user create. PRESERVE:
/// the add's own scope.
#[test]
fn s36c_deny_a_scope_that_is_not_the_add_credential_grants() {
    let mem = member();
    let before = mem.snapshot();
    let us = user_scope(T_A, NS, 0xB1);
    assert_eq!(
        code(add(&mem, &us, 0xB1, added(), AKID2, &cred_idem(40, 0xEA))),
        md::MD_SCOPE_VIOLATION
    );
    let other = cred_scope(T_A, NS, 0xB1, PrincipalId::from_bytes([0x65; 16]).unwrap());
    assert_eq!(
        code(add(
            &mem,
            &other,
            0xB1,
            added(),
            AKID2,
            &cred_idem(40, 0xEA)
        )),
        md::MD_SCOPE_VIOLATION
    );
    let op55 = op55_scope();
    assert_eq!(
        code(add(&mem, &op55, 0xB1, added(), AKID2, &cred_idem(40, 0xEA))),
        md::MD_SCOPE_VIOLATION
    );
    let cs = cred_scope(T_A, NS, 0xB1, user());
    assert_eq!(
        code(create(&mem, &cs, 0xB1, &idem(40, 0xEA))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.begins(), 0);
    assert_eq!(mem.snapshot(), before);
    add(&mem, &cs, 0xB1, added(), AKID2, &cred_idem(40, 0xEA)).unwrap();
}
