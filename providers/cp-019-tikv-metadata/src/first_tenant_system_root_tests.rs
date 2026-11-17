//! S4.2-D closing test, the CP-019 half: the system-root step T1s, then the root's single-use first grant and the
//! first super administrator's tenant limits change, over the TEST-ONLY in-memory `MetadataAuthority` of
//! `bucket_admin::tests` built [`Mem::gated`], so EVERY transaction (latch, realm, T1s, account lookup, System read,
//! grant, limits) asks the real `ScopeGate` before each read and write (never integration evidence, INV-MD-46).
//!
//! The decision is SEAM-14's own [`nv_stx_auth::rbac::system_permission`] over the facts CP-019 reads and locks (storage's
//! `decide_timed` is the same call; its own tests hold the STALE, time and `may_grant` halves), with the root taken from
//! [`read_system_root`], never a constant. Security-relevant (the XO's and nv-stx7's rulings of 18 November 2026):
//! every DENY writes nothing (the store byte-identical) and is paired with an ALLOW on the same fixture.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::time::{Duration, Instant};

use super::*;
use crate::audit_t2::AdminAuditDraft;
use crate::bucket_admin::tests::{Mem, block_on, code, commit};
use crate::cluster_issue::account_lookup;
use crate::first_tenant::{BootstrapLatch, LatchOutcome, claim_latch};
use crate::namespace_profile::ProfileIdempotency;
use crate::scope_limits::tests::owner_rows;
use crate::scope_limits::{PutScopeLimitsRequest, put_tenant_limits};
use crate::system_authz::{SystemAuthzFacts, read_system_authz};
use crate::system_role_binding::{SystemGrantGrounds, SystemGrantSpec, create_system_role_binding};
use nv_stx_admission::{BurstPolicy, DimensionCode, DimensionRegistry, LimitTerms, LimitValue};
use nv_stx_auth::catalogue::{
    ACTION_SYSTEM_INGRESS_GROUPS_READ, ACTION_SYSTEM_ROLE_BINDINGS_CREATE,
    ACTION_TENANT_LIMITS_UPDATE, ROLE_SYSTEM_SUPER_ADMIN,
};
use nv_stx_auth::local::canonical_login;
use nv_stx_auth::rbac::{Grounds, HeldBinding, Permission, ResourceScope, system_permission};
use nv_stx_errors::{Deadline, ErrorCode, auz};
use nv_stx_metadata::authority::{RecordKey as _, SystemFirstGrantKey};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::role_binding::{
    BindingBody as _, BindingScope, BindingScopeKind, RoleBindingState, binding_subject::Subject,
};
use nv_stx_metadata::records::system_first_grant::SystemFirstGrant;
use nv_stx_metadata::records::tenant_record::TENANT_ACTIVE;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ClusterId, NamespaceId, RoleBindingId, RoleId, TenantId};
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};

const DIGEST: [u8; 32] = [0xD5; 32];
const OTHER_DIGEST: [u8; 32] = [0xD6; 32];
const TENANT: [u8; 16] = [1; 16];
const NAMESPACE: [u8; 16] = [2; 16];
const REALM: [u8; 16] = [0xB4; 16];
/// The storage kernel's draws for the root and its own credential.
const ROOT_DRAW: [u8; 16] = [0x52; 16];
const CRED_DRAW: [u8; 16] = [0x53; 16];
/// Two other system-home principals and a third.
const P: [u8; 16] = [0x5C; 16];
const Q: [u8; 16] = [0x5D; 16];
const R: [u8; 16] = [0x5E; 16];
/// The tenant's own root (tenant-home), for the limits fixture.
const TP: [u8; 16] = [0x7E; 16];
/// The system root's derived login (S4.2-D: the statement's root login with `.system` appended).
const LOGIN: &str = "acme-admin.system";
const PHC: &str = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA";
/// Every system principal here is at state generation 1, the generation T1s writes the root at.
const GEN: u64 = 1;

fn pid(b: [u8; 16]) -> PrincipalId {
    PrincipalId::from_bytes(b).unwrap()
}
fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}
fn ctx() -> PrincipalContext {
    PrincipalContext {
        principal: pid([0x61; 16]),
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(TenantId::from_bytes(TENANT).unwrap()),
        credential: CredentialRef {
            id: CredentialId::from_bytes([7; 16]).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
    }
}
/// The latch scope, no tenant: the latch's and the system-root step's (`c` its CommitId).
fn root_step(c: u8) -> MetadataScope {
    MetadataScope::for_test_cluster_bootstrap(ctx(), deadline(), commit(c))
}
fn tenant_rows(c: u8) -> MetadataScope {
    MetadataScope::for_test_cluster_bootstrap_tenant(
        ctx(),
        deadline(),
        commit(c),
        TenantId::from_bytes(TENANT).unwrap(),
    )
}
fn login() -> LoginName {
    canonical_login(LOGIN).unwrap()
}
fn verifier() -> PhcString {
    PhcString::from_stored(PHC.to_owned())
}
fn rows<'a>(
    digest: [u8; 32],
    principal: [u8; 16],
    l: &'a LoginName,
    v: &'a PhcString,
) -> SystemRootRows<'a> {
    SystemRootRows {
        statement_digest: digest,
        realm: RealmId::from_bytes(REALM).unwrap(),
        principal: pid(principal),
        credential: CredentialId::from_bytes(CRED_DRAW).unwrap(),
        login: l,
        verifier: v,
    }
}

/// Stores `record` at `key` system-owned (all-zero owner), read back through CP-019's own decoder.
fn plant_system<Rec: Record>(mem: &Mem, key: Vec<u8>, record: &Rec) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: Rec::DOMAIN,
        family: Rec::FAMILY,
        protection: ValueProtection::None,
        schema_id: Rec::SCHEMA_ID,
        schema_version: Rec::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<Rec>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}
/// `who`'s system-home Principal `0x04`, Active at [`GEN`].
fn plant_system_principal(mem: &Mem, who: [u8; 16]) {
    let key = PrincipalKey {
        home: None,
        principal: pid(who),
    }
    .encode(&root_step(0x01))
    .unwrap();
    plant_system(
        mem,
        key,
        &PrincipalRecord {
            principal_id: who.to_vec(),
            kind: 1,
            home_tenant_id: Vec::new(),
            state: PRINCIPAL_ACTIVE,
            state_generation: GEN,
        },
    );
}

/// T1's start: the latch for [`DIGEST`] claimed, the realm `0x03` written Active by the tenant-rows scope, the other
/// system principals and the tenant (with its own tenant-home root) present.
fn bootstrapped() -> Mem {
    let mem = Mem::gated();
    let latch = BootstrapLatch {
        statement_digest: DIGEST,
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        namespace: NamespaceId::from_bytes(NAMESPACE).unwrap(),
    };
    assert_eq!(
        block_on(claim_latch(&mem, &root_step(0xB1), &latch)).unwrap(),
        LatchOutcome::Claimed
    );
    let s = tenant_rows(0xB2);
    let mut txn = block_on(mem.begin(&s, TxnOptions::publication(s.deadline()))).unwrap();
    txn.put_if_revision(
        &ProductRealmKey { realm_id: REALM },
        &ProductRealmBody {
            realm_id: REALM.to_vec(),
            state: REALM_ACTIVE,
        },
        None,
    )
    .unwrap();
    block_on(txn.commit(None)).unwrap();
    for who in [P, Q, R] {
        plant_system_principal(&mem, who);
    }
    owner_rows(&mem, pid(TP), TENANT_ACTIVE, pid(TP), PRINCIPAL_ACTIVE, 4);
    mem
}

/// T1s with the root draws; its record.
fn write_root(mem: &Mem) -> SystemRootRecord {
    let (l, v) = (login(), verifier());
    let w = block_on(write_system_root(
        mem,
        &root_step(0xB3),
        &rows(DIGEST, ROOT_DRAW, &l, &v),
    ))
    .unwrap();
    assert!(matches!(w, SystemRootWrite::Written(_)), "{w:?}");
    w.record()
}

/// The root as storage would name it: the SystemRoot record's principal, read through the system-root step's scope.
fn named_root(mem: &Mem) -> Option<PrincipalId> {
    block_on(read_system_root(mem, &root_step(0x01)))
        .unwrap()
        .map(|r| r.principal)
}

/// SEAM-14's System decision over `f` for `action`, `root` the principal the record names: the actor's own Active
/// System bindings, then the root's closed implicit set (`system_permission`). `Ok(true)`: on the implicit ground.
fn decision(
    f: &SystemAuthzFacts,
    action: &str,
    root: Option<PrincipalId>,
) -> Result<bool, ErrorCode> {
    let p = f.principal.as_ref().ok_or(auz::AUZ_DENIED)?;
    if p.record.state != PRINCIPAL_ACTIVE || p.record.state_generation != GEN {
        return Err(auz::AUZ_POLICY_CHANGED);
    }
    let me = id_of(&p.record.principal_id, |a| PrincipalId::from_bytes(a).ok())
        .ok_or(auz::AUZ_DENIED)?;
    let held: Vec<HeldBinding> = f
        .bindings
        .iter()
        .filter_map(|v| {
            let b = &v.record;
            let own = matches!(b.subject(), Some(Subject::PrincipalId(s)) if s.as_slice() == me.as_bytes().as_slice());
            (own && b.binding_state() == Some(RoleBindingState::Active)
                && b.scope().and_then(BindingScope::scope_kind) == Some(BindingScopeKind::System))
            .then(|| HeldBinding {
                binding: RoleBindingId::from_bytes(<[u8; 16]>::try_from(b.binding_id.as_slice()).unwrap())
                    .unwrap(),
                principal: me,
                role: RoleId::from_bytes(<[u8; 16]>::try_from(b.role_id.as_slice()).unwrap()).unwrap(),
                scope: ResourceScope::System,
                conditions: Vec::new(),
                active: true,
                not_after_ns: b.not_after_ns,
            })
        })
        .collect();
    match system_permission(
        me,
        PrincipalHome::System,
        root == Some(me),
        &action.parse().unwrap(),
        &held,
        0,
    ) {
        Permission::Allow(Grounds::ImplicitSystemRoot) => Ok(true),
        Permission::Allow(Grounds::Binding(_)) => Ok(false),
        _ => Err(auz::AUZ_DENIED),
    }
}

fn system_scope_body() -> BindingScope {
    BindingScope {
        kind: BindingScopeKind::System as i32,
        tenant_id: Vec::new(),
        namespace_id: Vec::new(),
        bucket_id: Vec::new(),
        prefix: Vec::new(),
    }
}
fn idem(who: PrincipalId, fp: u64, operation: &str) -> ProfileIdempotency {
    ProfileIdempotency {
        actor: who,
        key_fingerprint: fp.to_be_bytes(),
        binding_digest: [0xD0 + fp as u8; 32],
        operation: operation.into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: GEN,
    }
}

/// `actor` grants `subject` the System super-admin role under commit `c`, decided by [`decision`] with the root the
/// record names.
fn grant(
    mem: &Mem,
    actor: PrincipalId,
    subject: PrincipalId,
    c: u8,
    fp: u64,
) -> Result<crate::system_role_binding::SystemBindingWritten, MdError> {
    let root = named_root(mem);
    block_on(create_system_role_binding(
        mem,
        &MetadataScope::for_test_system_role_binding_admin(subject, actor, commit(c), deadline()),
        &SystemGrantSpec {
            role: RoleId::from_bytes(ROLE_SYSTEM_SUPER_ADMIN).unwrap(),
            scope: Some(system_scope_body()),
            conditions: Vec::new(),
            not_after_ns: None,
        },
        &idem(actor, fp, "system.role_bindings.create"),
        move |f: &SystemAuthzFacts| {
            decision(f, ACTION_SYSTEM_ROLE_BINDINGS_CREATE, root).map(|implicit| {
                if implicit {
                    SystemGrantGrounds::FirstGrant
                } else {
                    SystemGrantGrounds::SuperAdmin
                }
            })
        },
        |_| Ok((AdminAuditDraft::new(b"grant".to_vec()), [0xAE; 16])),
    ))
}

/// `actor` sets the tenant's logical-bytes ceiling (the `PATCH /v1/tenants/{id}/limits` write) under commit `c`.
fn patch_limits(
    mem: &Mem,
    actor: PrincipalId,
    c: u8,
    fp: u64,
) -> Result<crate::scope_limits::TenantLimitsWritten, MdError> {
    let root = named_root(mem);
    let s = MetadataScope::for_test_limits_admin(
        TenantId::from_bytes(TENANT).unwrap(),
        None,
        commit(c),
        deadline(),
        Some(actor),
    );
    let patch = nv_stx_admission::bucket::LimitsPatch {
        set: vec![(
            DimensionCode::LOGICAL_TOTAL_BYTES,
            LimitTerms {
                ceiling: LimitValue::Max(1 << 40),
                guaranteed: 0,
                burst: BurstPolicy::None,
            },
        )],
        unset: vec![],
    };
    let registry = DimensionRegistry::production();
    block_on(put_tenant_limits(
        mem,
        &PutScopeLimitsRequest {
            scope: &s,
            expected_generation: 0,
            patch: &patch,
            registry: &registry,
            idem: &idem(actor, fp, "tenants.limits.update"),
        },
        move |f: &SystemAuthzFacts| decision(f, ACTION_TENANT_LIMITS_UPDATE, root).map(|_| ()),
        |_, _| Ok((AdminAuditDraft::new(b"limits".to_vec()), [0xAF; 16])),
    ))
}

/// The System evaluate's answer for `who` and `action` (the ingress-group GET's decision), over CP-019's System read.
fn system_read(mem: &Mem, who: PrincipalId, action: &str) -> Result<bool, ErrorCode> {
    let s = MetadataScope::for_test_role_binding_read(who, deadline());
    let facts = block_on(read_system_authz(mem, &s, who)).unwrap();
    decision(&facts, action, named_root(mem))
}

fn marker(mem: &Mem) -> Option<SystemFirstGrant> {
    let s = MetadataScope::for_test_system_role_binding_admin(
        pid(P),
        pid(ROOT_DRAW),
        commit(0x01),
        deadline(),
    );
    mem.get::<SystemFirstGrant>(&s, &SystemFirstGrantKey)
        .map(|v| v.record)
}

/// ALLOW, end to end: T1s writes the system root's four rows; `read_system_root` names it; the cluster login's lookup
/// of the derived login resolves to the system home, with the root's OWN credential (its own ID, generation 1, the
/// copied verifier); the root (taken from the record) makes its first grant to `P`; `P` then sets the tenant's limits.
#[test]
fn s42d_bootstrap_to_first_grant_to_tenant_limits() {
    let mem = bootstrapped();
    let root = write_root(&mem);
    assert_eq!(
        root,
        SystemRootRecord {
            principal: pid(ROOT_DRAW),
            credential: CredentialId::from_bytes(CRED_DRAW).unwrap(),
            statement_digest: DIGEST,
        }
    );
    assert_eq!(
        block_on(read_system_root(&mem, &root_step(0x01))).unwrap(),
        Some(root)
    );
    let found = block_on(account_lookup(
        &mem,
        &MetadataScope::for_test_cluster_account_lookup(deadline()),
        REALM,
        LOGIN.as_bytes(),
    ))
    .unwrap()
    .expect("the derived login resolves");
    assert_eq!(found.home, None, "the system home");
    assert_eq!(found.principal.principal_id, ROOT_DRAW.to_vec());
    assert!(found.principal.home_tenant_id.is_empty());
    assert_eq!(
        (found.principal.state, found.principal.state_generation),
        (PRINCIPAL_ACTIVE, 1)
    );
    assert_eq!(found.credential.credential_id, CRED_DRAW.to_vec());
    assert_eq!(
        (found.credential.generation, found.credential.state),
        (1, CREDENTIAL_ACTIVE)
    );
    assert_eq!(found.credential.verifier, PHC);
    // the root, as the record names it, makes its one first grant
    let w = grant(&mem, root.principal, pid(P), 0xC1, 1).unwrap();
    assert!(w.first_grant && !w.replayed);
    let m = marker(&mem).expect("the first-grant marker");
    assert_eq!(
        (m.principal_id, m.granted_by),
        (P.to_vec(), ROOT_DRAW.to_vec())
    );
    // P, the first super administrator, sets the tenant's limits
    assert_eq!(patch_limits(&mem, pid(P), 0x71, 2).unwrap().generation, 1);
}

/// DENY (XO, 18 November 2026): once the root's first grant has committed (marker present), its closed implicit set is
/// empty, so the system root is `AUZ_DENIED` on everything: a System read (the ingress-group GET's decision), the
/// tenant limits PATCH, the limits update's System decision, another first grant to a third principal `R`; and its
/// self-grant is refused (`AUZ_ESCALATION_REJECTED`, before anything is read). Nothing written by any of them. ALLOW
/// on the same store: `P`, granted by the root, makes the same read decision's limits update and grants `R`.
#[test]
fn s42d_after_the_first_grant_the_system_root_can_do_nothing() {
    let mem = bootstrapped();
    let root = write_root(&mem).principal;
    // before the first grant, too, the root holds no System read and no limits update
    assert_eq!(
        system_read(&mem, root, ACTION_SYSTEM_INGRESS_GROUPS_READ),
        Err(auz::AUZ_DENIED)
    );
    grant(&mem, root, pid(P), 0xC1, 1).unwrap();
    assert!(marker(&mem).is_some());
    let before = mem.snapshot();
    assert_eq!(
        system_read(&mem, root, ACTION_SYSTEM_INGRESS_GROUPS_READ),
        Err(auz::AUZ_DENIED)
    );
    assert_eq!(
        code(patch_limits(&mem, root, 0x72, 3)),
        auz::AUZ_DENIED,
        "the tenant PATCH"
    );
    assert_eq!(
        system_read(&mem, root, ACTION_TENANT_LIMITS_UPDATE),
        Err(auz::AUZ_DENIED),
        "the limits update's System decision"
    );
    assert_eq!(
        code(grant(&mem, root, pid(R), 0xC2, 4)),
        auz::AUZ_DENIED,
        "a second first grant"
    );
    assert_eq!(
        code(grant(&mem, root, root, 0xC3, 5)),
        auz::AUZ_ESCALATION_REJECTED,
        "a self-grant"
    );
    assert_eq!(mem.snapshot(), before, "nothing written");
    // PRESERVE: the super administrator the root made
    assert_eq!(
        system_read(&mem, pid(P), ACTION_TENANT_LIMITS_UPDATE),
        Ok(false)
    );
    let w = grant(&mem, pid(P), pid(R), 0xC4, 6).unwrap();
    assert!(!w.first_grant);
}

/// DENY before the first grant, nothing written: the root's self-grant (`AUZ_ESCALATION_REJECTED`), its tenant limits
/// PATCH (`AUZ_DENIED`) and a non-super-admin `Q`'s PATCH (`AUZ_DENIED`). ALLOW on the same store: the root's first
/// grant to `P`, after which `Q` is still refused.
#[test]
fn s42d_before_the_first_grant_only_the_grant_is_open_to_the_root() {
    let mem = bootstrapped();
    let root = write_root(&mem).principal;
    let before = mem.snapshot();
    assert_eq!(
        code(grant(&mem, root, root, 0xC1, 1)),
        auz::AUZ_ESCALATION_REJECTED
    );
    assert_eq!(code(patch_limits(&mem, root, 0x71, 2)), auz::AUZ_DENIED);
    assert_eq!(code(patch_limits(&mem, pid(Q), 0x72, 3)), auz::AUZ_DENIED);
    assert_eq!(mem.snapshot(), before);
    assert!(marker(&mem).is_none());
    grant(&mem, root, pid(P), 0xC2, 4).unwrap();
    let before = mem.snapshot();
    assert_eq!(code(patch_limits(&mem, pid(Q), 0x73, 5)), auz::AUZ_DENIED);
    assert_eq!(mem.snapshot(), before);
}

/// DENY (an existing cluster, bootstrapped before S4.2-D): with no SystemRoot `0x2D`, no record names a root, so the
/// principal that would be it has no first-grant ground: `AUZ_DENIED`, nothing written, no marker. ALLOW on the same
/// store once T1s has written the record: the same principal's first grant.
#[test]
fn s42d_no_system_root_record_means_no_first_grant() {
    let mem = bootstrapped();
    plant_system_principal(&mem, ROOT_DRAW);
    assert_eq!(named_root(&mem), None);
    let before = mem.snapshot();
    assert_eq!(
        code(grant(&mem, pid(ROOT_DRAW), pid(P), 0xC1, 1)),
        auz::AUZ_DENIED
    );
    assert_eq!(mem.snapshot(), before);
    assert!(marker(&mem).is_none());
    // the record over the existing 0x04 (equal: Active, generation 1, system home) is written; the grant then opens
    let root = write_root(&mem);
    assert_eq!(root.principal, pid(ROOT_DRAW));
    grant(&mem, root.principal, pid(P), 0xC2, 2).unwrap();
}

/// T1s twice writes nothing: a re-run (the same statement, other fresh draws) is `Present` with the recorded IDs and
/// the store byte-identical; a third run under another commit too. DENY: another scope (the tenant-rows scope, a scope
/// without a CommitId) reaches neither function (`MD_SCOPE_VIOLATION`), nothing read.
#[test]
fn s42d_the_root_step_twice_writes_nothing() {
    let mem = bootstrapped();
    let root = write_root(&mem);
    let before = mem.snapshot();
    let (l, v) = (login(), verifier());
    for c in [0xB3, 0xB4] {
        let again = block_on(write_system_root(
            &mem,
            &root_step(c),
            &rows(DIGEST, [0x99; 16], &l, &v),
        ))
        .unwrap();
        assert_eq!(again, SystemRootWrite::Present(root));
        assert_eq!(mem.snapshot(), before);
    }
    let begins = mem.begins();
    assert_eq!(
        code(block_on(write_system_root(
            &mem,
            &tenant_rows(0xB5),
            &rows(DIGEST, ROOT_DRAW, &l, &v)
        ))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        code(block_on(read_system_root(&mem, &tenant_rows(0xB5)))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.begins(), begins, "refused before any transaction");
    assert_eq!(mem.snapshot(), before);
}

/// DENY, nothing written: a `0x05` already holding the derived login for another principal (a bed seed, say), a
/// `0x2D` recorded for another statement, a latch for another statement, and no realm. Each is `MD_CONFLICT`, the
/// store byte-identical, no record readable where none was. ALLOW on a clean store: the plain write.
#[test]
fn s42d_a_conflicting_row_refuses_the_root_step_and_writes_nothing() {
    let (l, v) = (login(), verifier());
    // a 0x05 for the derived login naming another principal
    let mem = bootstrapped();
    plant_system(
        &mem,
        LoginNameKey {
            realm_id: REALM,
            login: LOGIN.as_bytes().to_vec(),
        }
        .key_bytes()
        .unwrap(),
        &LoginNameEntry {
            principal_id: Q.to_vec(),
            credential_id: [0x44; 16].to_vec(),
            home_tenant_id: Vec::new(),
        },
    );
    let before = mem.snapshot();
    assert_eq!(
        code(block_on(write_system_root(
            &mem,
            &root_step(0xB3),
            &rows(DIGEST, ROOT_DRAW, &l, &v)
        ))),
        md::MD_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(named_root(&mem), None);

    // a 0x2D for another statement
    let mem = bootstrapped();
    plant_system(
        &mem,
        SystemRootKey.encode(&root_step(0x01)).unwrap(),
        &SystemRoot {
            principal_id: Q.to_vec(),
            credential_id: [0x44; 16].to_vec(),
            statement_digest: OTHER_DIGEST.to_vec(),
            commit_id: vec![0xC9; 16],
        },
    );
    let before = mem.snapshot();
    assert_eq!(
        code(block_on(write_system_root(
            &mem,
            &root_step(0xB3),
            &rows(DIGEST, ROOT_DRAW, &l, &v)
        ))),
        md::MD_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);

    // a statement the latch does not record
    let mem = bootstrapped();
    let before = mem.snapshot();
    assert_eq!(
        code(block_on(write_system_root(
            &mem,
            &root_step(0xB3),
            &rows(OTHER_DIGEST, ROOT_DRAW, &l, &v)
        ))),
        md::MD_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);

    // no realm: the latch alone
    let mem = Mem::gated();
    let latch = BootstrapLatch {
        statement_digest: DIGEST,
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        namespace: NamespaceId::from_bytes(NAMESPACE).unwrap(),
    };
    block_on(claim_latch(&mem, &root_step(0xB1), &latch)).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        code(block_on(write_system_root(
            &mem,
            &root_step(0xB3),
            &rows(DIGEST, ROOT_DRAW, &l, &v)
        ))),
        md::MD_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);

    // PRESERVE
    let mem = bootstrapped();
    write_root(&mem);
}

/// DENY, nothing written: a system-home `0x04` already at the drawn principal with other content (Suspended), and a
/// system-home `0x25` at the drawn credential with another verifier. ALLOW: the tenant root's own rows (tenant-home)
/// are never read or written by the step, so the store keeps them byte for byte.
#[test]
fn s42d_a_differing_principal_or_credential_refuses_and_the_tenant_root_is_untouched() {
    let (l, v) = (login(), verifier());
    let mem = bootstrapped();
    let key = PrincipalKey {
        home: None,
        principal: pid(ROOT_DRAW),
    }
    .encode(&root_step(0x01))
    .unwrap();
    plant_system(
        &mem,
        key,
        &PrincipalRecord {
            principal_id: ROOT_DRAW.to_vec(),
            kind: 1,
            home_tenant_id: Vec::new(),
            state: nv_stx_metadata::records::cluster_session::PRINCIPAL_SUSPENDED,
            state_generation: 1,
        },
    );
    let before = mem.snapshot();
    assert_eq!(
        code(block_on(write_system_root(
            &mem,
            &root_step(0xB3),
            &rows(DIGEST, ROOT_DRAW, &l, &v)
        ))),
        md::MD_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);

    let mem = bootstrapped();
    let key = LocalCredentialKey {
        home: None,
        principal: pid(ROOT_DRAW),
        credential: CredentialId::from_bytes(CRED_DRAW).unwrap(),
    }
    .key_bytes()
    .unwrap();
    let mut other = LocalCredentialBody {
        credential_id: CRED_DRAW.to_vec(),
        principal_id: ROOT_DRAW.to_vec(),
        realm_id: REALM.to_vec(),
        verifier: PHC.to_owned(),
        generation: 1,
        must_change: false,
        state: CREDENTIAL_ACTIVE,
    };
    other.generation = 2;
    plant_system(&mem, key, &other);
    let before = mem.snapshot();
    assert_eq!(
        code(block_on(write_system_root(
            &mem,
            &root_step(0xB3),
            &rows(DIGEST, ROOT_DRAW, &l, &v)
        ))),
        md::MD_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);

    // the tenant's rows (its own tenant-home root included) are byte-identical across a successful step
    let mem = bootstrapped();
    let tenant_rows_before: Vec<_> = mem
        .snapshot()
        .into_iter()
        .filter(|(k, _)| k.starts_with(&[0x01, 0x20, 0x01]))
        .collect();
    write_root(&mem);
    let tenant_rows_after: Vec<_> = mem
        .snapshot()
        .into_iter()
        .filter(|(k, _)| k.starts_with(&[0x01, 0x20, 0x01]))
        .collect();
    assert_eq!(tenant_rows_before, tenant_rows_after);
}
