//! S3.6 slice 2 (`POST /v1/tenants/{tenant_id}/users`, EN-D2-07): `create_tenant_user` over the bucket-admin tests'
//! TEST-ONLY in-memory `MetadataAuthority` (never integration evidence, INV-MD-46), run through the real `ScopeGate`
//! ([`Mem::gated`]), under the grant-built `PrincipalAdmin` scope (SEAM-03 owner nv-stx's rulings Q1 (b) and Q3).
//!
//! - ALLOW: the mirror, the coupled `0x08` + `0x45`, one T1 `audit.required` row and the `0x0B` record of the outcome,
//!   in one commit; the transaction read exactly one `0x0F` row, its own namespace's;
//! - ALLOW: a replay under the same key and digest answers the first IDs with nothing written;
//! - DENY: another digest under the same key (`ERR_IDEMPOTENCY_KEY_REUSED`); a namespace of another tenant, an absent
//!   one and one whose fence is not `Active` (`ERR_CONCEALED_NOT_FOUND`, alike, no `0x08`/`0x45` row); no `Active`
//!   ring member (`AUZ_DEPENDENCY_UNAVAILABLE`, nothing begun); a scope that is not the grant's (`MD_SCOPE_VIOLATION`,
//!   nothing begun); a refused audit event (nothing written);
//! - PRESERVE: the S3 CreatePrincipal path (op 55) still creates under the same gate.
//! - (Pilot review M1, nv-stx's M1 ruling) The `0x0B` record sits under the tenant's administrative header, owned
//!   `(tenant, 0)`: DENY the same key naming another namespace of the tenant, or another operation
//!   (`ERR_IDEMPOTENCY_KEY_REUSED`, nothing written); ALLOW the same request's replay.
//! - (The M2 re-check, the ingress-group write's own, shared) Every create first re-reads, locked, the actor's
//!   system-home `0x04` and the deciding System `0x06` its grant's allow names; the fixture plants both standing as
//!   decided ([`standing`]). DENY (`AUZ_POLICY_CHANGED`, exactly what the ingress-group write answers on the same race;
//!   nothing written, no mirror, `0x08` or `0x45`): the binding revoked after the decision (its revision bumped, or not)
//!   or gone; the binding's revision moved while it stayed Active; another subject's binding under that ID; the actor's
//!   state generation moved, the actor disabled or gone. ALLOW: nothing changed (the commit test reads both rows locked).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::namespace_profile::ProfileIdempotency;
use crate::principal_admin::{
    CreatePrincipalRequest, CreatedIds, TenantUserCreated, create_principal, create_tenant_user,
};
use nv_stx_auth::s3cred::SECRET_LEN;
use nv_stx_auth::s3cred::seal::RingSecretSealer;
use nv_stx_errors::auz;
use nv_stx_metadata::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, IngressWriteFacts, NamespaceFenceKey,
    OP_CREATE_PRINCIPAL, OutboxEventDraft, OutboxEventKey, PrincipalKey, PrincipalMirrorKey,
    RoleBindingKey, S3CredentialByIdKey, S3CredentialKey,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::cluster_session::{
    PRINCIPAL_ACTIVE, PRINCIPAL_SUSPENDED, PrincipalRecord,
};
use nv_stx_metadata::records::credential::S3CredentialBody;
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::namespace_fence::{FenceState, NamespaceFence};
use nv_stx_metadata::records::outbox::OutboxEvent;
use nv_stx_metadata::records::policy_state::S3CredentialById;
use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
use nv_stx_metadata::records::role_binding::{
    BindingScope, BindingScopeKind, RoleBinding, RoleBindingState, binding_subject::Subject,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::OutboxEventId;
use nv_stx_types::id::RoleBindingId;
use zeroize::Zeroizing;

const AKID: &str = "NXUUUUUUUUUUUUUUUUUU";
const RING_KEY: [u8; 32] = [0x6c; 32];
const SECRET: [u8; SECRET_LEN] = [0x5d; SECRET_LEN];
const T_A: u8 = 0x1A;
const T_B: u8 = 0x1B;
const NS: u8 = 0x3C;
const ACTOR: [u8; 16] = [0xA7; 16];
/// The System binding the allow was decided on.
const BINDING: [u8; 16] = [0xB9; 16];
/// The actor's state generation at the decision.
const GEN: u64 = 3;
/// The binding row's record revision the decision read.
const BREV: u64 = 2;
/// The built-in `system.super-admin` RoleId (SEAM-14 §3.9, 0x0101).
const SUPER_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01];

fn ns_of(t: u8, n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([t; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn actor() -> PrincipalId {
    PrincipalId::from_bytes(ACTOR).unwrap()
}

/// The System allow the grant was minted from, as the kernel copies it out of the decision.
fn allow() -> IngressWriteFacts {
    IngressWriteFacts {
        principal: actor(),
        principal_state_generation: GEN,
        binding: RoleBindingId::from_bytes(BINDING).unwrap(),
        binding_revision: BREV,
    }
}

/// The grant-built scope of tenant `t`'s namespace `n`, self-marked with `commit(c)`, creating [`principal`].
fn user_scope(t: u8, n: u8, c: u8) -> MetadataScope {
    user_scope_for(t, n, c, principal())
}

/// (S3.6 MAJOR) [`user_scope`] whose grant names `created` as the principal it creates.
fn user_scope_for(t: u8, n: u8, c: u8, created: PrincipalId) -> MetadataScope {
    MetadataScope::for_test_tenant_user_create(
        ns_of(t, n),
        allow(),
        created,
        commit(c),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
}

/// Stores `record` at the administrative `key` system-owned (all-zero owner) at record revision `rev`, read back
/// through CP-019's own decoder (as the ingress-group write's tests plant them).
fn plant_admin<R: Record>(mem: &Mem, key: Vec<u8>, record: &R, rev: u64) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: rev,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<R>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}

/// The actor's system-home Principal `0x04` key (the codec's, under the grant-built scope).
fn actor_key() -> Vec<u8> {
    PrincipalKey {
        home: None,
        principal: actor(),
    }
    .encode(&user_scope(T_A, NS, 1))
    .unwrap()
}

/// The deciding System RoleBinding `0x06` key (the codec's, under the grant-built scope).
fn binding_key() -> Vec<u8> {
    RoleBindingKey {
        binding: allow().binding,
    }
    .encode(&user_scope(T_A, NS, 1))
    .unwrap()
}

/// The actor's system-home `0x04` in `state` at `generation`.
fn plant_actor(mem: &Mem, state: u32, generation: u64) {
    let record = PrincipalRecord {
        principal_id: ACTOR.to_vec(),
        kind: 1,
        home_tenant_id: Vec::new(),
        state,
        state_generation: generation,
    };
    plant_admin(mem, actor_key(), &record, 1);
}

/// The System `system.super-admin` binding [`BINDING`] of `subject` in `state`, stored at record revision `rev`.
fn plant_binding(mem: &Mem, subject: [u8; 16], state: RoleBindingState, rev: u64) {
    let b = RoleBinding {
        binding_id: BINDING.to_vec(),
        subject: Some(Subject::PrincipalId(subject.to_vec())),
        role_id: SUPER_ADMIN.to_vec(),
        scope: Some(BindingScope {
            kind: BindingScopeKind::System as i32,
            tenant_id: Vec::new(),
            namespace_id: Vec::new(),
            bucket_id: Vec::new(),
            prefix: Vec::new(),
        }),
        conditions: Vec::new(),
        delegable: false,
        granted_by: [0x6B; 16].to_vec(),
        generation: rev,
        state: state as i32,
        not_after_ns: None,
    };
    plant_admin(mem, binding_key(), &b, rev);
}

/// A gated store where the actor stands as decided: Active at [`GEN`], its super-admin binding Active at [`BREV`].
fn standing() -> Mem {
    let mem = Mem::gated();
    plant_actor(&mem, PRINCIPAL_ACTIVE, GEN);
    plant_binding(&mem, ACTOR, RoleBindingState::Active, BREV);
    mem
}

/// The S3 CreatePrincipal context's scope (op 55) in tenant A's namespace, as the S3 path's tests build it: a
/// `PrincipalAdmin` scope of a tenant-home principal, not self-marked.
fn op55_scope() -> MetadataScope {
    let NamespaceScope { tenant, namespace } = ns_of(T_A, NS);
    MetadataScope::for_test(TestScopeParts {
        tenant,
        namespace,
        principal: PrincipalContext {
            principal: PrincipalId::from_bytes([OWNER; 16]).unwrap(),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(tenant),
            credential: CredentialRef {
                id: CredentialId::from_bytes([7; 16]).unwrap(),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
        },
        policy_generation: PolicyGeneration::new(4).unwrap(),
        namespace_epoch: NamespaceEpoch::new(2).unwrap(),
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
        bucket_admin: Some(OP_CREATE_PRINCIPAL),
    })
}

/// Namespace `n`'s NamespaceFence `0x0F`, stored under tenant `t` as CP-019 stores it (owned by `t`'s namespace).
fn plant_fence(mem: &Mem, t: u8, n: u8, fence: &NamespaceFence) {
    let s = user_scope(t, n, 1);
    let key = NamespaceFenceKey.encode(&s).unwrap();
    let bytes = crate::record_value::encode_owned(&ns_of(t, n), &key, fence).unwrap();
    mem.insert_value(key, bytes);
}

fn principal() -> PrincipalId {
    PrincipalId::from_bytes([0x62; 16]).unwrap()
}

fn credential() -> CredentialId {
    CredentialId::from_bytes([0x72; 16]).unwrap()
}

fn req<'a>(s: &'a MetadataScope, c: u8) -> CreatePrincipalRequest<'a> {
    CreatePrincipalRequest {
        scope: s,
        principal: principal(),
        credential: credential(),
        access_key_id: AKID,
        secret: &SECRET,
        created_at_ms: 1_800_000_000_000,
        commit_id: commit(c),
    }
}

fn idem(fp: u64, d: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        actor: actor(),
        key_fingerprint: fp.to_be_bytes(),
        binding_digest: [d; 32],
        operation: "tenants.users.create".into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: 1,
    }
}

fn sealer() -> RingSecretSealer {
    RingSecretSealer::new(Some((1, Zeroizing::new(RING_KEY)))).unwrap()
}

/// The caller's `auz.principal.created` stand-in: an `audit.required` draft naming the IDs it was told.
fn audit(ids: &CreatedIds<'_>) -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
    Ok((
        OutboxEventDraft {
            event_id: OutboxEventId::from_bytes([0xE7; 16]).unwrap(),
            class: EventClass::AuditRequired,
            partition: 0,
            time_ns: 1,
            commit_id: Some(commit(0x91)),
            policy_generation: 1,
            trace_id: None,
            data: [
                ids.principal.as_bytes().as_slice(),
                ids.credential.as_bytes(),
            ]
            .concat(),
        },
        [0xAF; 16],
    ))
}

fn create(
    mem: &Mem,
    s: &MetadataScope,
    c: u8,
    id: &ProfileIdempotency,
) -> Result<TenantUserCreated, MdError> {
    block_on(create_tenant_user(mem, &sealer(), &req(s, c), id, audit))
}

/// No credential row of either family exists anywhere in the store.
fn no_credential_rows(mem: &Mem, s: &MetadataScope) {
    assert!(
        mem.get::<S3CredentialBody>(
            s,
            &S3CredentialKey {
                access_key_id: AKID.as_bytes().to_vec()
            }
        )
        .is_none()
    );
    assert!(
        mem.get::<S3CredentialById>(
            s,
            &S3CredentialByIdKey {
                credential: credential()
            }
        )
        .is_none()
    );
}

#[test]
fn s36u_create_tenant_user_commits_the_rows_the_audit_row_and_the_record_together() {
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    let s = user_scope(T_A, NS, 0x91);
    let out = create(&mem, &s, 0x91, &idem(1, 0xD1)).unwrap();
    assert_eq!(
        (out.principal, out.credential, out.access_key_id.as_str()),
        (principal(), credential(), AKID)
    );
    assert!(!out.replayed);
    // the mirror: a local user homed in the grant's tenant
    let m = mem
        .get::<PrincipalMirror>(
            &s,
            &PrincipalMirrorKey {
                principal: principal(),
            },
        )
        .unwrap()
        .record;
    assert_eq!(
        (m.principal_home().unwrap(), m.membership_active().unwrap()),
        (PrincipalHome::Tenant(ns_of(T_A, NS).tenant), true)
    );
    // the coupled credential rows
    let body = mem
        .get::<S3CredentialBody>(
            &s,
            &S3CredentialKey {
                access_key_id: AKID.as_bytes().to_vec(),
            },
        )
        .unwrap()
        .record;
    assert_eq!(body.credential_id, credential().as_bytes().to_vec());
    assert_ne!(
        body.sealed_secret.as_ref().unwrap().ciphertext.as_slice(),
        SECRET.as_slice()
    );
    let index = mem
        .get::<S3CredentialById>(
            &s,
            &S3CredentialByIdKey {
                credential: credential(),
            },
        )
        .unwrap()
        .record;
    assert_eq!(index.access_key_id, AKID.as_bytes().to_vec());
    // the T1 audit row at the answered position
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
    assert!(!ev.data.windows(SECRET_LEN).any(|w| w == SECRET));
    assert_eq!(out.audit_event_id, [0xAF; 16]);
    // the outcome's record: 201, naming the credential and the commit, under the tenant's administrative header
    let rec = mem
        .get::<AdminIdempotencyRecord>(&s, &admin_idem_key(1))
        .unwrap()
        .record
        .0;
    assert_eq!(
        (rec.status, rec.resource_id.clone(), rec.commit_id.clone()),
        (
            201,
            credential().as_bytes().to_vec(),
            commit(0x91).as_bytes().to_vec()
        )
    );
    // the marker
    assert!(
        mem.get::<PublicationMarker>(
            &s,
            &PublicationMarkerKey::Standalone {
                commit: commit(0x91)
            }
        )
        .is_some()
    );
    // exactly one 0x0F read, of the grant's own namespace's row
    let fence_key = NamespaceFenceKey.encode(&s).unwrap();
    let fence_reads: Vec<_> = mem
        .read_log()
        .into_iter()
        .filter(|(k, _)| k.len() == fence_key.len() && k.last() == fence_key.last())
        .collect();
    assert_eq!(fence_reads, vec![(fence_key, false)]);
    // (the M2 re-check) the allow's two rows, each read once and locked, before anything else
    let log = mem.read_log();
    assert_eq!(
        log.get(..2),
        Some([(actor_key(), true), (binding_key(), true)].as_slice())
    );
    let admin_reads = log
        .iter()
        .filter(|(k, _)| *k == actor_key() || *k == binding_key())
        .count();
    assert_eq!(admin_reads, 2);
}

/// Nothing of the create exists: no mirror, no `0x08`, no `0x45`, and the store is byte-identical to `before`.
fn minted_nothing(mem: &Mem, s: &MetadataScope, before: &BTreeMap<Vec<u8>, Vec<u8>>) {
    assert_eq!(&mem.snapshot(), before, "nothing written");
    no_credential_rows(mem, s);
    assert!(
        mem.get::<PrincipalMirror>(
            s,
            &PrincipalMirrorKey {
                principal: principal(),
            },
        )
        .is_none()
    );
}

/// DENY (the M2 re-check; SEAM-14 INV-AUZ-30): the super administrator was allowed, then its binding was revoked before
/// CP-019's transaction ran. A revoke bumps the row's revision (nv-stx7's binding lock); a revoked row at the decided
/// revision and a binding gone altogether answer alike. Each is `AUZ_POLICY_CHANGED`, the ingress-group write's answer
/// to the same race, with no mirror, `0x08` or `0x45` written. PRESERVE: on the same fixture with the binding back as
/// decided, the create commits.
#[test]
fn s36u_a_super_admin_revoked_between_check_and_commit_mints_nothing() {
    let s = user_scope(T_A, NS, 0x91);
    for (state, rev) in [
        (Some(RoleBindingState::Revoked), BREV + 1),
        (Some(RoleBindingState::Revoked), BREV),
        (None, 0),
    ] {
        let mem = standing();
        plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
        match state {
            Some(st) => plant_binding(&mem, ACTOR, st, rev),
            None => mem.remove_value(&binding_key()),
        }
        let before = mem.snapshot();
        let e = create(&mem, &s, 0x91, &idem(6, 0xD7)).unwrap_err();
        assert_eq!(e.code(), auz::AUZ_POLICY_CHANGED, "{state:?} at {rev}");
        minted_nothing(&mem, &s, &before);
    }
    // PRESERVE: the binding as decided
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    create(&mem, &s, 0x91, &idem(6, 0xD7)).unwrap();
}

/// DENY: the binding's record revision moved between the decision and the write while it stayed Active (any edit of the
/// row), in either direction, and a binding under the decided ID that names another subject. `AUZ_POLICY_CHANGED`,
/// nothing written.
#[test]
fn s36u_the_binding_revision_moved_between_decision_and_write_mints_nothing() {
    let s = user_scope(T_A, NS, 0x91);
    for (subject, rev) in [(ACTOR, BREV + 1), (ACTOR, BREV - 1), ([0xA8; 16], BREV)] {
        let mem = standing();
        plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
        plant_binding(&mem, subject, RoleBindingState::Active, rev);
        let before = mem.snapshot();
        let e = create(&mem, &s, 0x91, &idem(7, 0xD8)).unwrap_err();
        assert_eq!(e.code(), auz::AUZ_POLICY_CHANGED, "revision {rev}");
        minted_nothing(&mem, &s, &before);
    }
}

/// DENY: the actor's state generation moved between the decision and the write (a disable and re-enable, any state
/// change), the actor disabled at the decided generation, and the actor gone. `AUZ_POLICY_CHANGED`, nothing written.
#[test]
fn s36u_the_actors_state_generation_moved_mints_nothing() {
    let s = user_scope(T_A, NS, 0x91);
    for (state, generation) in [
        (Some(PRINCIPAL_ACTIVE), GEN + 1),
        (Some(PRINCIPAL_SUSPENDED), GEN),
        (None, 0),
    ] {
        let mem = standing();
        plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
        match state {
            Some(st) => plant_actor(&mem, st, generation),
            None => mem.remove_value(&actor_key()),
        }
        let before = mem.snapshot();
        let e = create(&mem, &s, 0x91, &idem(8, 0xD9)).unwrap_err();
        assert_eq!(
            e.code(),
            auz::AUZ_POLICY_CHANGED,
            "{state:?} at {generation}"
        );
        minted_nothing(&mem, &s, &before);
    }
}

/// DENY: a replay under the same key and digest after the actor's binding was revoked is refused like a new request
/// (the re-check runs first; no IDs are answered to a revoked actor), and writes nothing.
#[test]
fn s36u_a_replay_after_the_revoke_is_refused() {
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    create(&mem, &user_scope(T_A, NS, 0x91), 0x91, &idem(9, 0xDA)).unwrap();
    plant_binding(&mem, ACTOR, RoleBindingState::Revoked, BREV + 1);
    let before = mem.snapshot();
    let s = user_scope(T_A, NS, 0x92);
    assert_eq!(
        code(create(&mem, &s, 0x92, &idem(9, 0xDA))),
        auz::AUZ_POLICY_CHANGED
    );
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn s36u_a_replay_answers_the_first_ids_and_another_digest_is_refused() {
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    let s = user_scope(T_A, NS, 0x91);
    let first = create(&mem, &s, 0x91, &idem(2, 0xD2)).unwrap();
    let before = mem.snapshot();
    // ALLOW: the same key and digest, a fresh commit: the first outcome, nothing written
    let s2 = user_scope(T_A, NS, 0x92);
    let again = create(&mem, &s2, 0x92, &idem(2, 0xD2)).unwrap();
    assert!(again.replayed);
    assert_eq!(
        (
            again.principal,
            again.credential,
            again.access_key_id.as_str(),
            again.audit,
            again.audit_event_id
        ),
        (
            first.principal,
            first.credential,
            first.access_key_id.as_str(),
            first.audit,
            first.audit_event_id
        )
    );
    assert_eq!(mem.snapshot(), before, "a replay wrote nothing");
    // DENY: the same key with another digest
    let s3 = user_scope(T_A, NS, 0x93);
    assert_eq!(
        code(create(&mem, &s3, 0x93, &idem(2, 0xD3))),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), before);
}

/// A second namespace of tenant A.
const NS2: u8 = 0x3D;

/// The actor's AdminIdempotency `0x0B` key for fingerprint `fp`.
fn admin_idem_key(fp: u64) -> AdminIdempotencyKey {
    AdminIdempotencyKey {
        actor_id: ACTOR,
        idem_key: idem_key_of(&fp.to_be_bytes()),
    }
}

/// DENY (pilot review M1 of #3342; SEAM-03 owner nv-stx's M1 ruling; SEAM-20 INV-ERR-24, SEAM-14 INV-AUZ-42): after a
/// create in namespace NS, the same Idempotency-Key naming NS2 of the same tenant is `ERR_IDEMPOTENCY_KEY_REUSED` with
/// nothing written (no second principal, `0x08` or `0x45`), even under the same caller binding digest (CP-019's own
/// fold of the namespace tells them apart) and under another one; so is the same key under another operation sharing
/// the tenant's `0x0B` space. ALLOW beside them: the same request replays the first IDs, writing nothing; a fresh key
/// creates in NS2.
#[test]
fn s36u_same_key_other_namespace_is_key_reused() {
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    plant_fence(&mem, T_A, NS2, &NamespaceFence::active(3));
    let first = create(&mem, &user_scope(T_A, NS, 0x91), 0x91, &idem(10, 0xDB)).unwrap();
    assert!(!first.replayed);
    // one key space per (tenant, actor): the record's key is the same whichever namespace the grant names
    assert_eq!(
        admin_idem_key(10).encode(&user_scope(T_A, NS, 1)).unwrap(),
        admin_idem_key(10).encode(&user_scope(T_A, NS2, 1)).unwrap()
    );
    let before = mem.snapshot();
    let s2 = user_scope(T_A, NS2, 0x92);
    for d in [0xDB, 0xDC] {
        assert_eq!(
            code(create(&mem, &s2, 0x92, &idem(10, d))),
            err::ERR_IDEMPOTENCY_KEY_REUSED,
            "caller digest {d:#x}"
        );
        minted_nothing(&mem, &s2, &before);
    }
    // DENY: another operation under the same key, namespace and caller digest
    let mut other_op = idem(10, 0xDB);
    other_op.operation = "tenants.limits.update".into();
    let s = user_scope(T_A, NS, 0x93);
    assert_eq!(
        code(create(&mem, &s, 0x93, &other_op)),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), before);
    // ALLOW: the same request replays the first answer, nothing written
    let again = create(&mem, &s, 0x93, &idem(10, 0xDB)).unwrap();
    assert!(again.replayed);
    assert_eq!(
        (
            again.principal,
            again.credential,
            again.access_key_id.as_str()
        ),
        (
            first.principal,
            first.credential,
            first.access_key_id.as_str()
        )
    );
    assert_eq!(mem.snapshot(), before);
    // PRESERVE: a fresh key creates in NS2, for a fresh principal as storage draws one per create (S3.6 MAJOR: the
    // first create's principal now holds the tenant's 0x04, so its ID is never created twice in the tenant)
    let fresh = PrincipalId::from_bytes([0x69; 16]).unwrap();
    let s2 = user_scope_for(T_A, NS2, 0x92, fresh);
    let fresh_req = CreatePrincipalRequest {
        principal: fresh,
        ..req(&s2, 0x92)
    };
    assert!(
        !block_on(create_tenant_user(
            &mem,
            &sealer(),
            &fresh_req,
            &idem(11, 0xDB),
            audit
        ))
        .unwrap()
        .replayed
    );
}

/// (nv-stx's M1 ruling (ii)) CP-019's `header_of` stamps the tenant user create's AdminIdempotency `0x0B` `(tenant, 0)`,
/// which CP-019's reader accepts under the tenant's administrative header, while the scope's `(tenant, namespace)` the
/// record would otherwise carry is refused there. Every other record the scope writes keeps `(tenant, namespace)`: the
/// mirror, and the namespace Idempotency `0x0B` that shares the family tag (the arm matches the record, not the tag).
#[test]
fn s36u_the_admin_idempotency_record_is_owned_by_the_tenant_alone() {
    use crate::authority::{decode_record, header_of};
    let s = user_scope(T_A, NS, 0x91);
    let h = header_of::<AdminIdempotencyRecord>(&s).unwrap();
    assert_eq!((h.owner_tenant, h.owner_namespace), ([T_A; 16], [0; 16]));
    for h in [
        header_of::<PrincipalMirror>(&s).unwrap(),
        header_of::<IdempotencyRecord>(&s).unwrap(),
        header_of::<S3CredentialBody>(&s).unwrap(),
    ] {
        assert_eq!((h.owner_tenant, h.owner_namespace), ([T_A; 16], [NS; 16]));
    }
    // the stored record, re-encoded with each stamp under its key
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    create(&mem, &s, 0x91, &idem(12, 0xDD)).unwrap();
    let rec = mem
        .get::<AdminIdempotencyRecord>(&s, &admin_idem_key(12))
        .unwrap()
        .record;
    let key = admin_idem_key(12).encode(&s).unwrap();
    let mut body = Vec::new();
    rec.encode_body(&mut body).unwrap();
    let (kh, _) = validate_key(&key).unwrap();
    let stored = |owner_namespace: [u8; 16]| {
        let mut h = header_of::<AdminIdempotencyRecord>(&s).unwrap();
        h.record_revision = 1;
        h.owner_namespace = owner_namespace;
        encode_value(&kh, &h, &body)
            .ok()
            .and_then(|b| decode_record::<AdminIdempotencyRecord>(&key, &b).ok())
    };
    assert_eq!(stored([0; 16]).unwrap().record, rec);
    // the codec refuses the namespace stamp under an administrative key, on write or on read
    assert!(stored([NS; 16]).is_none());
}

#[test]
fn s36u_another_tenants_namespace_an_absent_one_and_an_inactive_one_answer_concealed_alike() {
    // DENY: the namespace exists, but under tenant B; the grant names tenant A
    let mem = standing();
    plant_fence(&mem, T_B, NS, &NamespaceFence::active(3));
    let s = user_scope(T_A, NS, 0x91);
    let before = mem.snapshot();
    let foreign = create(&mem, &s, 0x91, &idem(3, 0xD4)).unwrap_err();
    assert_eq!(foreign.code(), err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(mem.snapshot(), before, "nothing written");
    no_credential_rows(&mem, &s);
    no_credential_rows(&mem, &user_scope(T_B, NS, 0x91));
    // DENY: no namespace at all answers exactly alike
    let empty = standing();
    let absent = create(&empty, &s, 0x91, &idem(3, 0xD4)).unwrap_err();
    assert_eq!(format!("{absent:?}"), format!("{foreign:?}"));
    // nothing beyond the actor's two planted rows
    assert_eq!(empty.snapshot(), standing().snapshot());
    // DENY: the tenant's own namespace, not Active
    for state in [FenceState::Suspended, FenceState::Fenced] {
        let mem = standing();
        let mut f = NamespaceFence::active(3);
        f.fence_state = state as i32;
        if state == FenceState::Fenced {
            f.successor_ref = b"successor".to_vec();
        }
        plant_fence(&mem, T_A, NS, &f);
        let before = mem.snapshot();
        let e = create(&mem, &s, 0x91, &idem(3, 0xD4)).unwrap_err();
        assert_eq!(format!("{e:?}"), format!("{foreign:?}"), "{state:?}");
        assert_eq!(mem.snapshot(), before);
    }
    // PRESERVE: the same request against tenant A's own Active namespace commits
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    create(&mem, &s, 0x91, &idem(3, 0xD4)).unwrap();
}

#[test]
fn s36u_no_active_ring_member_and_a_foreign_scope_refuse_before_any_transaction() {
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    let before = mem.snapshot();
    let s = user_scope(T_A, NS, 0x91);
    let none = RingSecretSealer::new(None).unwrap();
    assert_eq!(
        code(block_on(create_tenant_user(
            &mem,
            &none,
            &req(&s, 0x91),
            &idem(4, 0xD5),
            audit
        ))),
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    );
    // DENY: the S3 context's scope (not self-marked), a commit other than the scope's, another actor
    let op55 = op55_scope();
    assert_eq!(
        code(create(&mem, &op55, 0x91, &idem(4, 0xD5))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        code(create(&mem, &s, 0x99, &idem(4, 0xD5))),
        md::MD_SCOPE_VIOLATION
    );
    let mut other = idem(4, 0xD5);
    other.actor = PrincipalId::from_bytes([0xA8; 16]).unwrap();
    assert_eq!(code(create(&mem, &s, 0x91, &other)), md::MD_SCOPE_VIOLATION);
    assert_eq!(mem.begins(), 0);
    assert_eq!(mem.snapshot(), before);
    // PRESERVE: the grant's own scope, commit and actor
    create(&mem, &s, 0x91, &idem(4, 0xD5)).unwrap();
}

#[test]
fn s36u_a_refused_audit_event_writes_nothing() {
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    let before = mem.snapshot();
    let s = user_scope(T_A, NS, 0x91);
    let refused = block_on(create_tenant_user(
        &mem,
        &sealer(),
        &req(&s, 0x91),
        &idem(5, 0xD6),
        |_: &CreatedIds<'_>| -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
            Err(NvStxError::builder(err::ERR_INTERNAL).build())
        },
    ));
    assert_eq!(code(refused), err::ERR_INTERNAL);
    assert_eq!(mem.snapshot(), before);
}

/// PRESERVE (nv-stx's Q3: the op-55 context must still pass): the S3 CreatePrincipal path under the same real gate.
#[test]
fn s36u_the_s3_create_principal_path_still_passes_the_gate() {
    let mem = Mem::gated();
    let s = op55_scope();
    assert_eq!(s.purpose(), ScopePurpose::PrincipalAdmin);
    let out = block_on(create_principal(&mem, &sealer(), &req(&s, 0x95))).unwrap();
    assert_eq!(out.credential, credential());
}

/// ALLOW (the brief's "the credential resolves"): CP-019's own `LookupCredential` over the rows the tenant user create
/// wrote derives the new key through its namespace's endpoint, with the mirror's facts (a local user homed in the
/// path's tenant, active) and the secret it sealed. DENY: through another tenant's endpoint the same key is unknown,
/// exactly as an invented key there.
#[test]
fn s36u_the_created_credential_resolves_through_its_namespaces_endpoint_only() {
    use crate::lb_adapter::{AdapterPorts, LbAdapter};
    use crate::test_doubles::{FixtureParts, LbAdapterFixture, MemPolicyStore};
    use nv_stx_auth::s3cred::date_start_ms;
    use nv_stx_metadata::lb_adapter::{LookupCredential, MembershipFact, wire};
    use nv_stx_types::generation::EndpointGeneration;
    use nv_stx_types::id::{EndpointId, NodeId};
    use nv_stx_types::{ServiceInstanceRef, ServiceRole};

    const DATE: [u8; 8] = *b"20261103";
    let mem = standing();
    plant_fence(&mem, T_A, NS, &NamespaceFence::active(3));
    let s = user_scope(T_A, NS, 0x91);
    create(&mem, &s, 0x91, &idem(1, 0xD1)).unwrap();
    let (a, b) = (ns_of(T_A, NS), ns_of(T_B, NS));
    let lb_node = NodeId::from_bytes([0x4C; 16]).unwrap();
    let fx = LbAdapterFixture::for_test(FixtureParts {
        endpoints: vec![
            (
                EndpointId::from_bytes([0x45; 16]).unwrap(),
                EndpointGeneration::new(1).unwrap(),
                a,
            ),
            (
                EndpointId::from_bytes([0x46; 16]).unwrap(),
                EndpointGeneration::new(1).unwrap(),
                b,
            ),
        ],
        assignments: vec![(lb_node, a), (lb_node, b)],
        credentials: vec![],
        now_ms: date_start_ms(DATE).unwrap() + 3_600_000,
        ring_key: Zeroizing::new(RING_KEY),
        principal_mirrors: vec![],
        principal_facts: vec![],
        tenant_mirrors: vec![],
        namespace_owners: vec![],
        namespace_authorities: vec![],
        token_root: vec![],
        token_root_active: None,
        cluster: ClusterId::from_bytes([0xC1; 16]).unwrap(),
        holders: vec![],
    })
    .unwrap();
    let mut store = MemPolicyStore::default();
    for (k, v) in mem.snapshot() {
        store.insert(k, v);
    }
    let adapter = LbAdapter::new(AdapterPorts {
        endpoints: &fx,
        assignments: &fx,
        store,
        guards: &fx,
        opener: &fx,
        clock: &fx,
        ring: &fx,
        holders: &fx,
        cluster: fx.cluster(),
    });
    let peer = ServiceInstanceRef {
        node: lb_node,
        role: ServiceRole::Lb,
    };
    let request = |e: u8, akid: &str| {
        wire::encode_lookup_credential(&LookupCredential {
            endpoint: EndpointId::from_bytes([e; 16]).unwrap(),
            endpoint_generation: EndpointGeneration::new(1).unwrap(),
            access_key_id: akid.as_bytes().to_vec(),
            date: DATE,
            region: "us-east-1".to_string(),
        })
        .unwrap()
    };
    let bytes = block_on(adapter.lookup_credential(&peer, &request(0x45, AKID))).unwrap();
    let ans = wire::decode_credential_answer(&bytes, &a.namespace).unwrap();
    assert_eq!(
        (
            ans.principal,
            ans.principal_kind,
            ans.principal_home,
            ans.membership
        ),
        (
            principal(),
            PrincipalKind::LocalUser,
            PrincipalHome::Tenant(a.tenant),
            MembershipFact::Active
        )
    );
    assert_eq!(
        ans.k_signing.expose(),
        &*nv_stx_auth::s3cred::sigv4_signing_key(&SECRET, DATE, "us-east-1")
    );
    let foreign = block_on(adapter.lookup_credential(&peer, &request(0x46, AKID))).unwrap_err();
    let invented =
        block_on(adapter.lookup_credential(&peer, &request(0x46, "NXZZZZZZZZZZZZZZZZZZ")))
            .unwrap_err();
    assert_eq!(foreign.code(), auz::AUZ_CREDENTIAL_UNKNOWN);
    assert_eq!(format!("{foreign:?}"), format!("{invented:?}"));
}

// (S3.6 slice 3) The add-credential route's unit half, a child of this one so it shares the fixture. `#[cfg(test)]` on
// the declaration itself, so SEAM-01's check-layers (INV-WS-40) sees the file as dev-only code
#[cfg(test)]
#[path = "principal_admin_tenant_user_credential_tests.rs"]
mod credential;

// (S3.6 slice 4) The revoke route's unit half, a child of this one so it shares the fixture. `#[cfg(test)]` on the
// declaration itself, so SEAM-01's check-layers (INV-WS-40) sees the file as dev-only code
#[cfg(test)]
#[path = "principal_admin_tenant_user_credential_revoke_tests.rs"]
mod credential_revoke;

// (S3.6 MAJOR, tenancy) The user's Principal 0x04 and the role binding it enables, a child of this one so it shares the
// fixture. `#[cfg(test)]` on the declaration itself, so SEAM-01's check-layers (INV-WS-40) sees the file as dev-only code
#[cfg(test)]
#[path = "principal_admin_tenant_user_principal_tests.rs"]
mod principal_row;
