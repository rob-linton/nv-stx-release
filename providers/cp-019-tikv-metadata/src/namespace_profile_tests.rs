//! KMS slice 2e (ii-a1, ii-a2): the forwarded NamespaceSecurityProfile update, `update_namespace_profile`, over the
//! in-memory double (nv-stx5's SEAM-03 ruling, condition 6). ALLOW: the `If-Match + 1` append, read back. DENY, each
//! with nothing written: a stale `If-Match`, a second append against the same version, a scope that is not the grant's
//! (or not self-marked), a body the record refuses, and another namespace's rows.
//!
//! (ii-a2; XO ruling of 13 November 2026, SEAM-17 §3.6 "Storage", nv-stx3's T1 ruling) ALLOW: one update commits
//! exactly one `0xC0` version, one T1 `audit.required` outbox row and one Idempotency `0x0B` record, in one
//! transaction; a replay under the same key and digest answers the stored outcome and writes nothing. DENY, nothing
//! written: the same key with another digest (`ERR_IDEMPOTENCY_KEY_REUSED`), a stale `If-Match` (no audit row, no
//! record), a refused audit event, and a scope whose actor is not the request's.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::sync::atomic::AtomicU64;

use super::*;
use crate::namespace_profile::{
    ProfileIdempotency, ProfileUpdated, ProtectionRequest, update_namespace_profile,
};
use nv_stx_metadata::authority::{
    IdempotencyRecordKey, NamespaceSecurityProfileKey, OutboxEventDraft, OutboxEventKey,
    PrincipalKey, TenantRecordKey,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::cluster_session::{
    PRINCIPAL_ACTIVE, PRINCIPAL_SUSPENDED, PrincipalRecord,
};
use nv_stx_metadata::records::idempotency::IdempotencyRecord;
use nv_stx_metadata::records::namespace_security_profile::{
    ENCRYPTION_KIND_SELECTED, EncryptionDefaultBody, KeyAuthorityRefBody, NamespaceSecurityProfile,
    ProfileRefBody, ProviderRefBody,
};
use nv_stx_metadata::records::outbox::OutboxEvent;
use nv_stx_metadata::records::tenant_record::{
    TENANT_ACTIVE, TENANT_DELETED, TENANT_SUSPENDED, TenantRecord,
};
use nv_stx_types::id::{OutboxEventId, PrincipalId};
use nv_stx_types::profile::{MetadataValueProtection, TrustClass};

/// A selected encryption default the writer admits (S4.10b): the built-in CP-011 release, AES-256-GCM v1, no settings.
pub(super) fn selected() -> EncryptionDefaultBody {
    let pr = |id: &str| {
        Some(ProfileRefBody {
            id: id.to_string(),
            version: 1,
        })
    };
    EncryptionDefaultBody {
        kind: ENCRYPTION_KIND_SELECTED,
        provider: Some(ProviderRefBody::of(
            &nv_stx_types::profile::BUILTIN_CP011_PROVIDER,
        )),
        suite_code: 0x0202,
        suite_version: 1,
        settings: Vec::new(),
        settings_digest: nv_stx_types::profile::BUILTIN_CP011_SETTINGS_DIGEST.to_vec(),
        key_authority: Some(KeyAuthorityRefBody {
            authority: vec![0x62; 16],
            custody: pr("kms-custody-dedicated-dpu"),
            transport: pr("hybrid-kms-tls"),
        }),
        security_domain_id: vec![0x0C; 16],
    }
}

/// The dispatch's principal (field 4).
pub(super) fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}

/// The grant scope of namespace `ns`, as `MetadataScope::for_namespace_profile` builds it for [`actor`].
fn grant_scope(ns: u8) -> MetadataScope {
    MetadataScope::for_test_namespace_profile_as(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(),
    )
}

/// The binding of key fingerprint `fp` with digest byte `d`, for a session verified at [`GEN`].
pub(super) fn idem(fp: u64, d: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        actor: actor(),
        key_fingerprint: fp.to_be_bytes(),
        binding_digest: [d; 32],
        operation: "metadata.namespace_security_profile.update".into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: GEN,
    }
}

/// The actor's Principal `0x04` state generation its session was verified at.
pub(super) const GEN: u64 = 3;
/// The scopes' tenant.
pub(super) const TENANT: [u8; 16] = [1; 16];

/// Stores `record` at `key` as CP-019 stores an administrative row: the value header owned by `owner` (the tenant, or
/// zero for a system row; no namespace), read back through CP-019's own decoder.
fn plant_admin<R: Record>(mem: &Mem, key: Vec<u8>, record: &R, owner: [u8; 16]) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: owner,
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<R>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}

/// The profile grant scope of `tenant`'s namespace [`A`] acting as `actor`: the one scope that may name that tenant's
/// `0x01` and that actor's `0x04` key.
fn profile_scope(tenant: [u8; 16], actor: PrincipalId) -> MetadataScope {
    MetadataScope::for_test_namespace_profile_as(
        TenantId::from_bytes(tenant).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor,
    )
}

/// The key of `tenant`'s TenantRecord `0x01`.
fn tenant_key(tenant: [u8; 16]) -> Vec<u8> {
    TenantRecordKey {
        tenant: TenantId::from_bytes(tenant).unwrap(),
    }
    .encode(&profile_scope(tenant, actor()))
    .unwrap()
}

/// `tenant`'s TenantRecord `0x01`: root `root`, in `state`.
pub(super) fn tenant_row(mem: &Mem, tenant: [u8; 16], root: [u8; 16], state: u32) {
    let record = TenantRecord {
        tenant_id: tenant.to_vec(),
        root_principal: root.to_vec(),
        state,
        state_generation: 4,
        name: "acme".into(),
    };
    plant_admin(mem, tenant_key(tenant), &record, tenant);
}

/// Principal `0x04` of `principal`, homed in `home` (`None`: the system home), in `state` at `generation`.
fn principal_row(
    mem: &Mem,
    home: Option<[u8; 16]>,
    principal: [u8; 16],
    state: u32,
    generation: u64,
) {
    let id = PrincipalId::from_bytes(principal).unwrap();
    let key = PrincipalKey {
        home: home.map(|t| TenantId::from_bytes(t).unwrap()),
        principal: id,
    };
    let key = match home {
        Some(t) => key.encode(&profile_scope(t, id)),
        None => key.encode(&MetadataScope::for_test_cluster_session_read(
            Deadline::after(Instant::now(), Duration::from_secs(5)),
        )),
    }
    .unwrap();
    let record = PrincipalRecord {
        principal_id: principal.to_vec(),
        kind: 1,
        home_tenant_id: home.map(|t| t.to_vec()).unwrap_or_default(),
        state,
        state_generation: generation,
    };
    plant_admin(mem, key, &record, home.unwrap_or([0; 16]));
}

/// [`actor`]'s Principal `0x04` ([`principal_row`]).
pub(super) fn actor_row(mem: &Mem, home: Option<[u8; 16]>, state: u32, generation: u64) {
    principal_row(mem, home, *actor().as_bytes(), state, generation);
}

/// A store whose tenant root is the actor, Active at [`GEN`]: every update below passes the owner check.
pub(super) fn owned() -> Mem {
    let mem = Mem::default();
    tenant_row(&mem, TENANT, *actor().as_bytes(), TENANT_ACTIVE);
    actor_row(&mem, Some(TENANT), PRINCIPAL_ACTIVE, GEN);
    mem
}

/// (S4.10b2-2) [`owned`] with namespace [`A`]'s registration of [`selected`]'s security domain (its `0xC3` row, audit
/// row and idempotency record, through the real b2-1 writer), so a selected default binds to it.
fn owned_registered() -> Mem {
    let mem = owned();
    registered(&mem, A);
    mem
}

/// The caller's audit event: an `audit.required` draft in partition 0 whose data names the version change.
pub(crate) fn audit_of(from: u64, to: u64) -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
    Ok((
        OutboxEventDraft {
            event_id: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
            class: EventClass::AuditRequired,
            partition: 0,
            time_ns: 1,
            commit_id: Some(commit(0x77)),
            policy_generation: 1,
            trace_id: None,
            data: format!("audit {from}->{to}").into_bytes(),
        },
        [0xAE; 16],
    ))
}

/// A fresh key fingerprint per call, so the (ii-a1) tests below never replay one another.
static NEXT_FP: AtomicU64 = AtomicU64::new(1);

/// One update under a fresh key: the version written.
fn upd(
    mem: &Mem,
    s: &MetadataScope,
    if_match: u64,
    body: EncryptionDefaultBody,
) -> Result<u64, MdError> {
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    block_on(update_namespace_profile(
        mem,
        s,
        if_match,
        body,
        ProtectionRequest::Keep,
        &idem(fp, 0xD1),
        audit_of,
    ))
    .map(|u| u.version)
}

/// (S4.10b2-2) The key authority [`selected`] names (`0x62..`).
pub(super) fn selected_authority() -> nv_stx_types::profile::KeyAuthorityRef {
    selected()
        .key_authority
        .unwrap()
        .key_authority_ref()
        .unwrap()
}

/// (S4.10b2-2) Records namespace `ns`'s registration of security domain `sd` with `suite` and `authority` through the
/// real b2-1 writer (`record_registration` under the purpose-59 scope, with its audit row and idempotency record), as
/// the key-domain route records it after the KMS's `STATUS_OK`; never a hand-built row.
pub(super) fn register(
    mem: &Mem,
    ns: u8,
    sd: [u8; 16],
    suite: nv_stx_types::ReprTag,
    authority: &nv_stx_types::profile::KeyAuthorityRef,
) {
    use crate::security_domain_registration::{RegistrationOutcome, record_registration};
    use nv_stx_metadata::records::security_domain_registration::{
        RegistrationParts, SecurityDomainRegistration,
    };
    let s = MetadataScope::for_test_security_domain_registration(
        TenantId::from_bytes(TENANT).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        commit(0x78),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(),
    );
    let r = SecurityDomainRegistration::new(&RegistrationParts {
        security_domain: nv_stx_types::id::SecurityDomainId::from_bytes(sd).unwrap(),
        suite,
        key_authority: authority.clone(),
        kms_member: nv_stx_types::id::KmsMemberId::from_bytes([0x6D; 16]).unwrap(),
        registered_by: actor(),
        registered_at_ms: 1_800_000_000_000,
    });
    // a key of its own (top byte 0xC3), never one a profile update of these tests uses
    let fp = 0xC300_0000_0000_0000 | NEXT_FP.fetch_add(1, Ordering::SeqCst);
    let i = ProfileIdempotency {
        operation: "namespaces.keys.security_domains.register".into(),
        ..idem(fp, 0xC3)
    };
    let draft = || {
        Ok((
            OutboxEventDraft {
                event_id: OutboxEventId::from_bytes([0xE3; 16]).unwrap(),
                class: EventClass::AuditRequired,
                partition: 0,
                time_ns: 1,
                commit_id: Some(commit(0x78)),
                policy_generation: 1,
                trace_id: None,
                data: b"security domain registered".to_vec(),
            },
            [0xAF; 16],
        ))
    };
    let out = block_on(record_registration(mem, &s, &r, &i, b"{}", draft)).unwrap();
    assert!(matches!(out, RegistrationOutcome::Inserted(_)), "{out:?}");
}

/// (S4.10b2-2) Namespace `ns`'s registration of [`selected`]'s security domain, suite and key authority.
pub(super) fn registered(mem: &Mem, ns: u8) {
    register(
        mem,
        ns,
        [0x0C; 16],
        nv_stx_types::ReprTag {
            code: 0x0202,
            version: 1,
        },
        &selected_authority(),
    );
}

/// The namespace's first version, a selected default (its registration recorded first, S4.10b2-2).
fn seed_v1(mem: &Mem, ns: u8) {
    registered(mem, ns);
    let s = grant_scope(ns);
    assert_eq!(upd(mem, &s, 0, selected()).unwrap(), 1);
}

fn stored(mem: &Mem, ns: u8, v: u64) -> Option<NamespaceSecurityProfile> {
    mem.get::<NamespaceSecurityProfile>(
        &grant_scope(ns),
        &NamespaceSecurityProfileKey { profile_version: v },
    )
    .map(|r| r.record)
}

/// The stored rows of `family` (by the key's own family byte).
pub(super) fn rows_of(mem: &Mem, family: u8) -> usize {
    mem.snapshot()
        .keys()
        .filter(|k| nv_stx_metadata::key::read_header(k).is_ok_and(|(h, _)| h.family == family))
        .count()
}

#[test]
fn allow_the_next_version_is_appended_and_reads_back() {
    let mem = owned();
    // a namespace with no profile row (created before slice 2e) reads as version 0
    seed_v1(&mem, A);
    let s = grant_scope(A);
    assert_eq!(upd(&mem, &s, 1, selected()).unwrap(), 2);
    let v2 = stored(&mem, A, 2).expect("version 2 stored");
    assert_eq!(v2.profile_version, 2);
    let (_, sd) = v2.encryption_default().unwrap();
    assert_eq!(sd.map(|d| *d.as_bytes()), Some([0x0C; 16]));
    // version 1 is kept as it was (every version is retained)
    assert_eq!(stored(&mem, A, 1).unwrap().profile_version, 1);
}

#[test]
fn deny_a_stale_if_match_writes_nothing() {
    let mem = owned();
    seed_v1(&mem, A);
    let before = mem.snapshot();
    let s = grant_scope(A);
    for stale in [0, 2, 9] {
        assert_eq!(
            code(upd(&mem, &s, stale, selected())),
            err::ERR_REVISION_CONFLICT,
            "If-Match {stale}"
        );
    }
    assert_eq!(mem.snapshot(), before);
    // a second append against the version the first one already moved past is stale too: never an overwrite of v2
    assert_eq!(upd(&mem, &s, 1, selected()).unwrap(), 2);
    let after = mem.snapshot();
    assert_eq!(
        code(upd(&mem, &s, 1, selected())),
        err::ERR_REVISION_CONFLICT
    );
    assert_eq!(mem.snapshot(), after);
}

/// One update under a fresh key with an explicit protection request: the version written.
fn upd_with(
    mem: &Mem,
    s: &MetadataScope,
    if_match: u64,
    protection: ProtectionRequest,
) -> Result<u64, MdError> {
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    block_on(update_namespace_profile(
        mem,
        s,
        if_match,
        selected(),
        protection,
        &idem(fp, 0xD1),
        audit_of,
    ))
    .map(|u| u.version)
}

fn select(p: MetadataValueProtection, t: TrustClass) -> ProtectionRequest {
    ProtectionRequest::Select {
        protection: p,
        trust_class: t,
    }
}

const TRUSTED: TrustClass = TrustClass::TrustedInfrastructure;
const SEALED: MetadataValueProtection = MetadataValueProtection::Sealed;

/// S4.15 MV-b, explicit none: every version the writer appends carries the protection explicitly, the stored one for
/// the forwarded update (`Keep`); a namespace with no profile row gets explicit none (0x01), never an absent field.
#[test]
fn mvb_every_written_version_carries_the_protection_explicitly() {
    let mem = owned();
    seed_v1(&mem, A);
    let v1 = stored(&mem, A, 1).unwrap();
    assert_eq!(v1.metadata_value_protection, Some(0x01));
    assert_eq!(upd(&mem, &grant_scope(A), 1, selected()).unwrap(), 2);
    assert_eq!(
        stored(&mem, A, 2).unwrap().metadata_value_protection,
        Some(0x01)
    );
    // a sealed namespace keeps 0x02 through a forwarded update
    let mem = owned_registered();
    let s = grant_scope(A);
    assert_eq!(upd_with(&mem, &s, 0, select(SEALED, TRUSTED)).unwrap(), 1);
    assert_eq!(upd(&mem, &s, 1, selected()).unwrap(), 2);
    for v in [1, 2] {
        let p = stored(&mem, A, v).unwrap();
        assert_eq!(p.metadata_value_protection, Some(0x02), "v{v}");
        assert_eq!(p.value_protection_selection().unwrap(), SEALED, "v{v}");
    }
}

/// S4.15 MV-b, immutability. DENY: a write that changes a stored profile's protection, either way, is `DM_IMMUTABLE`
/// and writes nothing. ALLOW: a write that selects the same protection again appends the next version.
#[test]
fn mvb_deny_a_protection_change_allow_the_same_value_again() {
    let none = MetadataValueProtection::None;
    for (first, other) in [(none, SEALED), (SEALED, none)] {
        let mem = owned_registered();
        let s = grant_scope(A);
        assert_eq!(upd_with(&mem, &s, 0, select(first, TRUSTED)).unwrap(), 1);
        let before = mem.snapshot();
        assert_eq!(
            code(upd_with(&mem, &s, 1, select(other, TRUSTED))),
            nv_stx_errors::dm::DM_IMMUTABLE,
            "{first:?} -> {other:?}"
        );
        assert_eq!(mem.snapshot(), before, "a refused change wrote rows");
        assert_eq!(upd_with(&mem, &s, 1, select(first, TRUSTED)).unwrap(), 2);
        let v2 = stored(&mem, A, 2).unwrap();
        assert_eq!(v2.value_protection_selection().unwrap(), first);
    }
    // a profile written before the field (absent: none) refuses sealing too
    let mem = owned_registered();
    let s = grant_scope(A);
    let mut pre = NamespaceSecurityProfile::initial_none();
    pre.metadata_value_protection = None;
    block_on(async {
        let mut txn = mem.begin(&s, TxnOptions::publication(s.deadline())).await?;
        txn.put_if_revision(
            &NamespaceSecurityProfileKey { profile_version: 1 },
            &pre,
            None,
        )?;
        txn.commit(None).await
    })
    .unwrap();
    assert_eq!(stored(&mem, A, 1).unwrap().metadata_value_protection, None);
    let before = mem.snapshot();
    assert_eq!(
        code(upd_with(&mem, &s, 1, select(SEALED, TRUSTED))),
        nv_stx_errors::dm::DM_IMMUTABLE
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(upd_with(&mem, &s, 1, select(none, TRUSTED)).unwrap(), 2);
    assert_eq!(
        stored(&mem, A, 2).unwrap().metadata_value_protection,
        Some(0x01)
    );
}

/// S4.15 MV-b, SEAM-03 §3.22 row 6. DENY: sealing selected for a confidential-namespace class is
/// `DM_PROFILE_UNSUPPORTED` and writes nothing. ALLOW: sealing for trusted-infrastructure is written as 0x02.
#[test]
fn mvb_deny_confidential_with_sealed_allow_trusted_with_sealed() {
    let mem = owned_registered();
    let s = grant_scope(A);
    let before = mem.snapshot();
    assert_eq!(
        code(upd_with(
            &mem,
            &s,
            0,
            select(SEALED, TrustClass::ConfidentialNamespace)
        )),
        nv_stx_errors::dm::DM_PROFILE_UNSUPPORTED
    );
    assert_eq!(mem.snapshot(), before, "a refused selection wrote rows");
    assert_eq!(upd_with(&mem, &s, 0, select(SEALED, TRUSTED)).unwrap(), 1);
    assert_eq!(
        stored(&mem, A, 1).unwrap().metadata_value_protection,
        Some(0x02)
    );
}

/// S4.15 MV-b: the pure rule and the one-read accessor MV-c uses. A stored 0 or unknown code is `MD_VALUE_MALFORMED`
/// (never none); no profile row reads as none.
#[test]
fn mvb_next_protection_and_the_namespace_accessor() {
    use crate::namespace_profile::{namespace_value_protection, next_protection};
    let keep = ProtectionRequest::Keep;
    assert_eq!(
        next_protection(None, keep).unwrap(),
        MetadataValueProtection::None
    );
    for bad in [0u32, 3] {
        let mut p = NamespaceSecurityProfile::initial_none();
        p.metadata_value_protection = Some(bad);
        assert_eq!(
            code(next_protection(Some(&p), keep)),
            nv_stx_errors::md::MD_VALUE_MALFORMED,
            "{bad}"
        );
    }
    let mem = owned_registered();
    let s = grant_scope(A);
    let read = |mem: &Mem| {
        block_on(async {
            let mut txn = mem.begin(&s, TxnOptions::publication(s.deadline())).await?;
            let p = namespace_value_protection(&mut txn).await;
            let _ = txn.rollback().await;
            p
        })
    };
    assert_eq!(read(&mem).unwrap(), MetadataValueProtection::None);
    assert_eq!(upd_with(&mem, &s, 0, select(SEALED, TRUSTED)).unwrap(), 1);
    assert_eq!(read(&mem).unwrap(), SEALED);
}

#[test]
fn deny_any_scope_but_the_self_marked_grant_scope() {
    let mem = owned();
    seed_v1(&mem, A);
    let before = mem.snapshot();
    let begins = mem.begins();
    let reads = mem.reads();
    // a principal's bucket-admin scope of the same namespace
    let admin = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    assert_eq!(
        code(upd(&mem, &admin, 1, selected())),
        md::MD_SCOPE_VIOLATION
    );
    // the right purpose without the grant's reconcile identity
    let unmarked = MetadataScope::for_grant_test(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        ScopePurpose::NamespaceProfileAdmin,
        None,
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    );
    assert_eq!(
        code(upd(&mem, &unmarked, 1, selected())),
        md::MD_SCOPE_VIOLATION
    );
    // (ii-a2) the grant scope of another actor, and one that names no actor
    let other = MetadataScope::for_test_namespace_profile_as(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        PrincipalId::from_bytes([0x5B; 16]).unwrap(),
    );
    let no_actor = MetadataScope::for_test_namespace_profile(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    );
    for s in [&other, &no_actor] {
        assert_eq!(code(upd(&mem, s, 1, selected())), md::MD_SCOPE_VIOLATION);
    }
    // refused before any transaction began and before any read (the 0x0B record's above all: nv-stx5's rider (f)),
    // and nothing written
    assert_eq!(mem.begins(), begins);
    assert_eq!(mem.reads(), reads);
    assert_eq!(mem.snapshot(), before);
    // non-vacuity: the allowed scope's update does read (its 0x0B record, then the profile versions)
    upd(&mem, &grant_scope(A), 1, selected()).unwrap();
    assert!(mem.reads() >= reads + 2);
}

#[test]
fn deny_a_body_the_record_refuses() {
    let mem = owned();
    seed_v1(&mem, A);
    let before = mem.snapshot();
    let s = grant_scope(A);
    let mut bad_suite = selected();
    bad_suite.suite_version = 2;
    let mut no_domain = selected();
    no_domain.security_domain_id = vec![];
    let mut bad_kind = selected();
    bad_kind.kind = 9;
    for (why, body) in [
        ("suite version 2", bad_suite),
        ("no security domain", no_domain),
        ("kind 9", bad_kind),
    ] {
        assert_eq!(
            code(upd(&mem, &s, 1, body)),
            md::MD_VALUE_MALFORMED,
            "{why}"
        );
    }
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn another_namespace_is_neither_read_nor_written() {
    let mem = owned();
    seed_v1(&mem, A);
    // B has no profile: A's version 1 is not B's, so If-Match 1 is stale for B
    let b = grant_scope(B);
    assert_eq!(
        code(upd(&mem, &b, 1, selected())),
        err::ERR_REVISION_CONFLICT
    );
    // B's own first version is written under B's keys only (S4.10b2-2: after B's own registration); A's rows are
    // unchanged
    let a_rows = stored(&mem, A, 1);
    registered(&mem, B);
    assert_eq!(upd(&mem, &b, 0, selected()).unwrap(), 1);
    assert_eq!(stored(&mem, A, 1), a_rows);
    assert!(stored(&mem, A, 2).is_none());
    assert!(stored(&mem, B, 1).is_some());
}

/// The XO's required test (ii-a2): one update commits exactly one 0xC0 version, one T1 `audit.required` outbox row
/// (partition 0, order 1, the caller's event bytes, the scope's CommitId) and one Idempotency 0x0B record naming that
/// row's position, the outcome and the binding; the answer names the same position. A replay under the same key and
/// digest answers the stored outcome and writes nothing, so there is still exactly one of each. (S4.10b2-2) The
/// namespace's registration is recorded first (its own 0xC3 row, audit row at order 1 and idempotency record), so the
/// update's rows are counted on top of it and its audit row is order 2.
#[test]
fn kms2e_ii_a2_one_update_commits_one_version_one_audit_row_and_one_record() {
    let mem = owned_registered();
    // the registration's rows: its 0xC3, one audit event and the partition head, one idempotency record
    assert_eq!(
        (
            rows_of(&mem, 0xC3),
            rows_of(&mem, 0x70),
            rows_of(&mem, 0x71),
            rows_of(&mem, 0x0B)
        ),
        (1, 1, 1, 1)
    );
    let s = grant_scope(A);
    let id = idem(0xA1B2_C3D4_0102_0304, 0xD1);
    let u = block_on(update_namespace_profile(
        &mem,
        &s,
        0,
        selected(),
        ProtectionRequest::Keep,
        &id,
        audit_of,
    ))
    .unwrap();
    assert_eq!(
        u,
        ProfileUpdated {
            version: 1,
            audit: nv_stx_metadata::authority::OutboxPosition {
                partition: 0,
                commit_order: 2
            },
            audit_event_id: [0xAE; 16],
            replayed: false,
        }
    );
    // exactly one of each: the version, the audit event (and its partition head, the one the registration moved), the
    // idempotency record; the registration's 0xC3 is read, never written
    assert_eq!(rows_of(&mem, 0xC0), 1);
    assert_eq!(rows_of(&mem, 0x70), 1 + 1);
    assert_eq!(rows_of(&mem, 0x71), 1);
    assert_eq!(rows_of(&mem, 0x0B), 1 + 1);
    assert_eq!(rows_of(&mem, 0xC3), 1);
    // ...and the two owner rows `owned()` seeded (0x01, 0x04), read but never written, and the registration's four
    assert_eq!(mem.snapshot().len(), 6 + 3);
    let ev = mem
        .get::<OutboxEvent>(
            &s,
            &OutboxEventKey {
                partition: 0,
                commit_order: 2,
                event: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
            },
        )
        .unwrap()
        .record;
    assert_eq!(
        ev.r#type,
        nv_stx_metadata::records::outbox::event_type(EventClass::AuditRequired)
    );
    assert_eq!(ev.r#type, "nvstx.audit.required.v1");
    assert_eq!(ev.data, b"audit 0->1".to_vec());
    assert_eq!(ev.commit_id, vec![0x77; 16]);
    let rec = mem
        .get::<IdempotencyRecord>(
            &s,
            &IdempotencyRecordKey {
                actor_id: [0x5A; 16],
                idem_key: "a1b2c3d401020304".into(),
            },
        )
        .unwrap()
        .record;
    assert_eq!(rec.binding_digest, vec![0xD1; 32]);
    assert_eq!(rec.status, 200);
    assert_eq!(rec.etag_revision, Some(1));
    assert_eq!(rec.commit_id, vec![0x77; 16]);
    assert_eq!(rec.audit_event_id, vec![0xAE; 16]);
    assert_eq!((rec.audit_partition, rec.audit_commit_order), (0, 2));

    // REPLAY: the same key and digest (even with a now-stale If-Match) answers the stored outcome, writes nothing
    let before = mem.snapshot();
    let r = block_on(update_namespace_profile(
        &mem,
        &s,
        0,
        selected(),
        ProtectionRequest::Keep,
        &id,
        |_, _| -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
            panic!("a replay builds no audit event")
        },
    ))
    .unwrap();
    assert_eq!(
        r,
        ProfileUpdated {
            replayed: true,
            ..u
        }
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(rows_of(&mem, 0x70), 1 + 1);
}

/// DENY (SEAM-20 INV-ERR-24): the same key with another binding digest is ERR_IDEMPOTENCY_KEY_REUSED and nothing is
/// executed; a stale If-Match commits no audit row and no record; a refused audit event commits nothing at all.
#[test]
fn kms2e_ii_a2_a_reused_key_a_stale_if_match_or_a_refused_audit_commits_nothing() {
    // (S4.10b2-2) the registration's own audit row (order 1) and idempotency record come first
    let mem = owned_registered();
    let s = grant_scope(A);
    let first = block_on(update_namespace_profile(
        &mem,
        &s,
        0,
        selected(),
        ProtectionRequest::Keep,
        &idem(7, 0xD1),
        audit_of,
    ))
    .unwrap();
    let before = mem.snapshot();
    // the same key, a changed request
    assert_eq!(
        code(block_on(update_namespace_profile(
            &mem,
            &s,
            1,
            selected(),
            ProtectionRequest::Keep,
            &idem(7, 0xD2),
            audit_of
        ))),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), before);
    // a fresh key at a stale If-Match: no version, no audit row, no record
    assert_eq!(
        code(block_on(update_namespace_profile(
            &mem,
            &s,
            0,
            selected(),
            ProtectionRequest::Keep,
            &idem(8, 0xD1),
            audit_of
        ))),
        err::ERR_REVISION_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);
    // the audit event refused: the version is not committed either
    assert_eq!(
        code(block_on(update_namespace_profile(
            &mem,
            &s,
            1,
            selected(),
            ProtectionRequest::Keep,
            &idem(9, 0xD1),
            |_, _| Err(NvStxError::builder(err::ERR_INTERNAL).build())
        ))),
        err::ERR_INTERNAL
    );
    assert_eq!(mem.snapshot(), before);
    // the first update's one record and audit row, on top of the registration's
    assert_eq!(rows_of(&mem, 0x0B), 1 + 1);
    assert_eq!(rows_of(&mem, 0x70), 1 + 1);
    // PRESERVE: the next request under its own key still commits v2 with the next audit order
    let u = block_on(update_namespace_profile(
        &mem,
        &s,
        1,
        selected(),
        ProtectionRequest::Keep,
        &idem(10, 0xD1),
        audit_of,
    ))
    .unwrap();
    assert_eq!(first.audit.commit_order, 2, "after the registration's");
    assert_eq!((u.version, u.audit.commit_order), (2, 3));
}

/// nv-stx5's rider (e): the record's key is SEAM-20's fingerprint of the Idempotency-Key
/// (`nv_stx_errors::idempotency::key_fingerprint` over the SHA-256 of `key_fingerprint_input`), as lowercase hex, and
/// the stored binding digest alone decides: the same fingerprint with another digest is ERR_IDEMPOTENCY_KEY_REUSED
/// (409) and never a replay; the same fingerprint and digest replays.
#[test]
fn kms2e_ii_a2_the_record_key_is_seam20s_fingerprint_and_the_digest_decides_reuse() {
    use nv_stx_errors::idempotency::{key_fingerprint, key_fingerprint_input};
    let input = key_fingerprint_input(b"ik-test-key-0001-abcdef").unwrap();
    let sha: [u8; 32] = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &input)
        .as_ref()
        .try_into()
        .unwrap();
    let fp = key_fingerprint(&sha);
    let mem = owned_registered();
    let s = grant_scope(A);
    let first = ProfileIdempotency {
        key_fingerprint: fp,
        ..idem(0, 0xD1)
    };
    let u = block_on(update_namespace_profile(
        &mem,
        &s,
        0,
        selected(),
        ProtectionRequest::Keep,
        &first,
        audit_of,
    ))
    .unwrap();
    let hex: String = fp.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(nv_stx_metadata::records::idempotency::idem_key_of(&fp), hex);
    let rec = mem
        .get::<IdempotencyRecord>(
            &s,
            &IdempotencyRecordKey {
                actor_id: [0x5A; 16],
                idem_key: hex,
            },
        )
        .unwrap()
        .record;
    assert_eq!(rec.key_fingerprint, fp.to_vec());
    let before = mem.snapshot();
    // DENY: the same fingerprint, another digest, even at the If-Match the first answer would replay
    let changed = ProfileIdempotency {
        binding_digest: [0xD2; 32],
        ..first.clone()
    };
    for if_match in [0, 1] {
        let r = block_on(update_namespace_profile(
            &mem,
            &s,
            if_match,
            selected(),
            ProtectionRequest::Keep,
            &changed,
            audit_of,
        ));
        assert_eq!(
            code(r),
            err::ERR_IDEMPOTENCY_KEY_REUSED,
            "If-Match {if_match}"
        );
        assert_eq!(mem.snapshot(), before);
    }
    // PRESERVE: the same fingerprint and digest replays the stored outcome
    let r = block_on(update_namespace_profile(
        &mem,
        &s,
        0,
        selected(),
        ProtectionRequest::Keep,
        &first,
        audit_of,
    ))
    .unwrap();
    assert_eq!(
        r,
        ProfileUpdated {
            replayed: true,
            ..u
        }
    );
    assert_eq!(mem.snapshot(), before);
}

/// Another principal of the tenant, and another tenant's root.
const OTHER: [u8; 16] = [0x6B; 16];
const TENANT_2: [u8; 16] = [2; 16];

/// One update of namespace [`A`] by [`actor`], verified at `generation`.
fn upd_at(mem: &Mem, generation: u64) -> Result<ProfileUpdated, MdError> {
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    let id = ProfileIdempotency {
        principal_state_generation: generation,
        ..idem(fp, 0xD1)
    };
    block_on(update_namespace_profile(
        mem,
        &grant_scope(A),
        0,
        selected(),
        ProtectionRequest::Keep,
        &id,
        audit_of,
    ))
}

/// DENY: the store is refused with `AUZ_DENIED` (no MD code, no 5xx) and nothing is written.
fn assert_denied(mem: &Mem, generation: u64, case: &str) {
    let before = mem.snapshot();
    assert_eq!(
        code(upd_at(mem, generation)),
        nv_stx_errors::auz::AUZ_DENIED,
        "{case}"
    );
    assert_eq!(mem.snapshot(), before, "{case}: nothing written");
}

/// KMS 2e (ii-a2) nv-stx5's ruling C (SEAM-14 INV-AUZ-62, OD-AUZ-30): the profile update is the tenant root's alone, read
/// locked in the update's own transaction. Each way it fails is the one concealed `AUZ_DENIED`, with nothing written.
#[test]
fn kms2e_ii_a2_deny_every_caller_but_the_active_tenant_root_at_its_generation() {
    // another principal of the same tenant, Active at the session's generation
    let mem = Mem::default();
    tenant_row(&mem, TENANT, OTHER, TENANT_ACTIVE);
    actor_row(&mem, Some(TENANT), PRINCIPAL_ACTIVE, GEN);
    assert_denied(&mem, GEN, "another principal of the tenant");

    // a system-home principal named as the root: its 0x04 is not under the tenant, so it is never read
    let mem = Mem::default();
    tenant_row(&mem, TENANT, *actor().as_bytes(), TENANT_ACTIVE);
    actor_row(&mem, None, PRINCIPAL_ACTIVE, GEN);
    assert_denied(&mem, GEN, "a system-home principal");

    // another tenant's root, Active in its own tenant
    let mem = Mem::default();
    tenant_row(&mem, TENANT, OTHER, TENANT_ACTIVE);
    principal_row(&mem, Some(TENANT), OTHER, PRINCIPAL_ACTIVE, GEN);
    tenant_row(&mem, TENANT_2, *actor().as_bytes(), TENANT_ACTIVE);
    actor_row(&mem, Some(TENANT_2), PRINCIPAL_ACTIVE, GEN);
    assert_denied(&mem, GEN, "another tenant's root");

    // the root, Suspended
    let mem = Mem::default();
    tenant_row(&mem, TENANT, *actor().as_bytes(), TENANT_ACTIVE);
    actor_row(&mem, Some(TENANT), PRINCIPAL_SUSPENDED, GEN);
    assert_denied(&mem, GEN, "a Suspended root");

    // the root of a tenant that is not Active
    for state in [TENANT_SUSPENDED, TENANT_DELETED] {
        let mem = Mem::default();
        tenant_row(&mem, TENANT, *actor().as_bytes(), state);
        actor_row(&mem, Some(TENANT), PRINCIPAL_ACTIVE, GEN);
        assert_denied(&mem, GEN, &format!("tenant state {state}"));
    }

    // (nv-stx5) the root's 0x04 absent; the tenant's 0x01 absent; a 0x01 that does not decode
    let mem = Mem::default();
    tenant_row(&mem, TENANT, *actor().as_bytes(), TENANT_ACTIVE);
    assert_denied(&mem, GEN, "no 0x04");
    let mem = Mem::default();
    actor_row(&mem, Some(TENANT), PRINCIPAL_ACTIVE, GEN);
    assert_denied(&mem, GEN, "no 0x01");
    let mem = owned();
    mem.insert_value(tenant_key(TENANT), vec![0xFF; 8]);
    assert_denied(&mem, GEN, "an undecodable 0x01");
}

/// The session's generation must be the root's current one: a suspend then reactivate moves it, and the session
/// verified before the move is refused; a session at the new generation is allowed.
#[test]
fn kms2e_ii_a2_deny_a_moved_generation_allow_the_root_at_an_equal_one() {
    let mem = owned_registered();
    // non-vacuity: the session verified at GEN updates before the move
    let before = mem.snapshot();
    assert_eq!(upd_at(&mem, GEN).unwrap().version, 1);
    assert_ne!(mem.snapshot(), before);
    // suspend (GEN + 1), then reactivate (GEN + 2)
    actor_row(&mem, Some(TENANT), PRINCIPAL_SUSPENDED, GEN + 1);
    assert_denied(&mem, GEN, "suspended");
    actor_row(&mem, Some(TENANT), PRINCIPAL_ACTIVE, GEN + 2);
    assert_denied(&mem, GEN, "the generation before the suspension");
    assert_denied(&mem, GEN + 1, "the suspension's generation");
    // ALLOW: the tenant root, Active, at an equal generation
    let r = block_on(update_namespace_profile(
        &mem,
        &grant_scope(A),
        1,
        selected(),
        ProtectionRequest::Keep,
        &ProfileIdempotency {
            principal_state_generation: GEN + 2,
            ..idem(NEXT_FP.fetch_add(1, Ordering::SeqCst), 0xD1)
        },
        audit_of,
    ))
    .unwrap();
    assert_eq!(r.version, 2);
    assert!(stored(&mem, A, 2).is_some());
}

/// nv-stx7's SEAM-14 condition (KMS 2e (ii-a2)): a cluster session's dispatch carries its session ID as the field-4
/// credential at the constant generation 1, so nothing may bind `Credential(c)` (the §3.12 `0x08` re-read) for it. The
/// update binds `Principal(p)` instead: the actor's `0x04` read locked and compared at the field-14 generation (with
/// the tenant's `0x01`, locked), and no `0x08` key is read and no guard is bound. A session at another generation is
/// refused by that same binding.
#[test]
fn kms2e_ii_a2_a_cluster_dispatch_binds_principal_at_field_14_and_no_credential() {
    let mem = owned_registered();
    upd_at(&mem, GEN).unwrap();
    let principal_key = PrincipalKey {
        home: Some(TenantId::from_bytes(TENANT).unwrap()),
        principal: actor(),
    }
    .encode(&grant_scope(A))
    .unwrap();
    let log = mem.read_log();
    assert!(log.contains(&(principal_key, true)), "0x04 read locked");
    assert!(
        log.contains(&(tenant_key(TENANT), true)),
        "0x01 read locked"
    );
    let family = |k: &[u8]| {
        nv_stx_metadata::key::read_header(k)
            .map(|(h, _)| h.family)
            .ok()
    };
    assert!(
        log.iter().all(|(k, _)| family(k) != Some(0x08)),
        "no 0x08 credential read: {log:?}"
    );
    assert_eq!(mem.guards(), 0, "no guard bound (no Credential(c))");
    // the binding is field 14's generation: one generation off is refused
    assert_denied(&mem, GEN + 1, "another generation than the 0x04 row's");
}

/// A generation of 0 is "absent" (SEAM-17 dispatch field 14): refused as malformed before any transaction or read.
#[test]
fn kms2e_ii_a2_deny_generation_zero_before_anything_is_read() {
    let mem = owned();
    let (before, begins, reads) = (mem.snapshot(), mem.begins(), mem.reads());
    assert_eq!(code(upd_at(&mem, 0)), err::ERR_MALFORMED_MESSAGE);
    assert_eq!(mem.begins(), begins);
    assert_eq!(mem.reads(), reads);
    assert_eq!(mem.snapshot(), before);
}

/// A namespace-scope binding of `subject` to `role` on `TENANT`/namespace `on`, `Active`, with no bound.
fn binding(
    id: u8,
    subject: nv_stx_metadata::records::role_binding::binding_subject::Subject,
    role: [u8; 16],
    on: u8,
) -> nv_stx_metadata::records::role_binding::NamespaceRoleBinding {
    use nv_stx_metadata::records::role_binding::{
        BindingScope, BindingScopeKind, NamespaceRoleBinding, RoleBindingState,
    };
    NamespaceRoleBinding {
        binding_id: vec![id; 16],
        subject: Some(subject),
        role_id: role.to_vec(),
        scope: Some(BindingScope {
            kind: BindingScopeKind::Namespace as i32,
            tenant_id: TENANT.to_vec(),
            namespace_id: vec![on; 16],
            bucket_id: Vec::new(),
            prefix: Vec::new(),
        }),
        conditions: Vec::new(),
        delegable: false,
        granted_by: OTHER.to_vec(),
        generation: 1,
        state: RoleBindingState::Active as i32,
        not_after_ns: None,
    }
}

/// The key of binding `b` stored in namespace `ns`.
fn binding_key(
    ns: u8,
    b: &nv_stx_metadata::records::role_binding::NamespaceRoleBinding,
) -> Vec<u8> {
    use nv_stx_metadata::authority::NamespaceRoleBindingKey;
    NamespaceRoleBindingKey {
        binding: nv_stx_types::id::RoleBindingId::from_bytes(
            b.binding_id.clone().try_into().unwrap(),
        )
        .unwrap(),
    }
    .encode(&grant_scope(ns))
    .unwrap()
}

/// Stores binding `b` in namespace `ns` as CP-019 stores a namespace row, read back through CP-019's own decoder.
fn plant_binding(
    mem: &Mem,
    ns: u8,
    b: &nv_stx_metadata::records::role_binding::NamespaceRoleBinding,
) {
    use nv_stx_metadata::records::role_binding::NamespaceRoleBinding;
    type R = NamespaceRoleBinding;
    let key = binding_key(ns, b);
    let mut body = Vec::new();
    Record::encode_body(b, &mut body).unwrap();
    let header = ValueHeader {
        domain: <R as Record>::DOMAIN,
        family: <R as Record>::FAMILY,
        protection: ValueProtection::None,
        schema_id: <R as Record>::SCHEMA_ID,
        schema_version: <R as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: TENANT,
        owner_namespace: [ns; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<NamespaceRoleBinding>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}

/// A tenant whose root is [`OTHER`], with [`actor`] an Active member at [`GEN`]: not the owner.
fn member() -> Mem {
    let mem = Mem::default();
    tenant_row(&mem, TENANT, OTHER, TENANT_ACTIVE);
    actor_row(&mem, Some(TENANT), PRINCIPAL_ACTIVE, GEN);
    mem
}

/// S4.7 (SEAM-14 §3.9 row 13, §3.11.1): `namespace.key-admin` reaches the live security-profile update. A member who is
/// not the tenant root, holding it on this namespace through a stored `0x43` binding, updates the profile; the update
/// reads the binding locked in its own transaction (`effective_permission`, no new scope).
/// ALLOW: that member; the root still, its read set unchanged (an undecodable `0x43` row does not touch it).
/// DENY (`AUZ_DENIED`, nothing written): no binding; `namespace.admin`; another principal's key-admin; a group's; a
/// revoked one; one with a `not_after_ns` or a time condition (no trusted time here); one on another namespace, by its
/// scope or by where it is stored; the holder Suspended, at a moved generation, or in a Suspended tenant; a namespace
/// whose bindings reach the scan bound.
#[test]
fn s47_namespace_key_admin_updates_the_profile_and_nothing_else_does() {
    use nv_stx_auth::catalogue::{ROLE_NAMESPACE_ADMIN, ROLE_NAMESPACE_KEY_ADMIN};
    use nv_stx_metadata::records::role_binding::{
        BindingCondition, RoleBindingState, binding_condition::Condition, binding_subject::Subject,
    };
    let me = || Subject::PrincipalId(actor().as_bytes().to_vec());
    let key_admin = || binding(0xB1, me(), ROLE_NAMESPACE_KEY_ADMIN, A);

    // ALLOW: the member holding namespace.key-admin on this namespace (S4.10b2-2: the selected default's security domain
    // registered, so the update binds to it)
    let mem = member();
    registered(&mem, A);
    assert_denied(&mem, GEN, "non-vacuity: the member with no binding");
    plant_binding(&mem, A, &key_admin());
    assert_eq!(upd_at(&mem, GEN).unwrap().version, 1);
    assert!(stored(&mem, A, 1).is_some());

    // ALLOW (PRESERVE): the root, with an undecodable 0x43 row present: the owner path never reads 0x43
    let mem = owned_registered();
    mem.insert_value(binding_key(A, &key_admin()), vec![0xFF; 8]);
    assert_eq!(upd_at(&mem, GEN).unwrap().version, 1);

    let deny = |b: nv_stx_metadata::records::role_binding::NamespaceRoleBinding,
                stored_in: u8,
                case: &str| {
        let mem = member();
        plant_binding(&mem, stored_in, &b);
        assert_denied(&mem, GEN, case);
    };
    deny(
        binding(0xB1, me(), ROLE_NAMESPACE_ADMIN, A),
        A,
        "namespace.admin",
    );
    deny(
        binding(
            0xB1,
            Subject::PrincipalId(OTHER.to_vec()),
            ROLE_NAMESPACE_KEY_ADMIN,
            A,
        ),
        A,
        "another principal's key-admin",
    );
    deny(
        binding(
            0xB1,
            Subject::GroupId(vec![0x6C; 16]),
            ROLE_NAMESPACE_KEY_ADMIN,
            A,
        ),
        A,
        "a group's key-admin",
    );
    let mut b = key_admin();
    b.state = RoleBindingState::Revoked as i32;
    deny(b, A, "a revoked key-admin");
    let mut b = key_admin();
    b.not_after_ns = Some(u64::MAX);
    deny(b, A, "a key-admin with not_after_ns");
    let mut b = key_admin();
    b.conditions = vec![BindingCondition {
        condition: Some(Condition::NotAfterMs(u64::MAX)),
    }];
    deny(b, A, "a key-admin with a NotAfter condition");
    deny(
        binding(0xB1, me(), ROLE_NAMESPACE_KEY_ADMIN, B),
        A,
        "scoped to another namespace",
    );
    deny(key_admin(), B, "stored in another namespace");

    // the holder itself: Suspended, at a moved generation, in a Suspended tenant
    let mem = member();
    plant_binding(&mem, A, &key_admin());
    actor_row(&mem, Some(TENANT), PRINCIPAL_SUSPENDED, GEN);
    assert_denied(&mem, GEN, "a Suspended holder");
    let mem = member();
    plant_binding(&mem, A, &key_admin());
    actor_row(&mem, Some(TENANT), PRINCIPAL_ACTIVE, GEN + 1);
    assert_denied(&mem, GEN, "a holder at a moved generation");
    let mem = member();
    plant_binding(&mem, A, &key_admin());
    tenant_row(&mem, TENANT, OTHER, TENANT_SUSPENDED);
    assert_denied(&mem, GEN, "a holder in a Suspended tenant");

    // the scan bound: 255 other rows plus the holder's grant nothing (refused, never truncated)
    let mem = member();
    plant_binding(&mem, A, &key_admin());
    for i in 0..255u8 {
        let mut b = binding(
            0,
            Subject::PrincipalId(OTHER.to_vec()),
            ROLE_NAMESPACE_ADMIN,
            A,
        );
        b.binding_id = [[0xC0; 15].as_slice(), &[i]].concat();
        plant_binding(&mem, A, &b);
    }
    assert_denied(&mem, GEN, "256 rows reach the scan bound");
}

// S4.7 slice 5: the root's role-binding create and revoke (purpose 26), on these fixtures
#[path = "role_binding_admin_tests.rs"]
mod role_binding_admin;

// S3.9 slice 5: the job request's one transaction (purpose 43), on these fixtures
#[path = "jobs_admin_tests.rs"]
mod jobs_admin;

// S3.9 slice 5b B2: the requested job's mint transaction (purpose 45), on these fixtures (`cfg(test)` spelled out, so
// check-layers reads the file as test-only, not as a caller of the purpose-45 constructor)
#[cfg(test)]
#[path = "job_mint_tests.rs"]
mod job_mint;

// S4.19 T3: the bucket ownership transfer (purpose 40), on these fixtures
#[path = "bucket_ownership_tests.rs"]
mod bucket_ownership;

// S4.21: the evaluate's namespace authorization read (purpose 28), on these fixtures
#[path = "namespace_authz_tests.rs"]
mod namespace_authz;

// S4.3 slices (a)+(b): the key-rewrap step's decision, admit and finish (purpose 48), on these fixtures
#[path = "key_rewrap_tests.rs"]
mod key_rewrap;
// S4.10b2-1: the key-domain registration record write (purpose 59), on these fixtures
#[path = "security_domain_registration_tests.rs"]
mod security_domain_registration;
// q143 PR 3: the root's bucket-integrity read and write (purpose 36), on these fixtures
#[path = "bucket_integrity_tests.rs"]
mod bucket_integrity;
// S4.8 task 3 slice B: the compression default, from the forwarded update to the new bucket's context
#[path = "namespace_profile_compression_tests.rs"]
mod compression;

// S4.9 slice 1: the dedup default, from the forwarded update to the new bucket's context
#[path = "namespace_profile_dedup_tests.rs"]
mod dedup;

// S4.10b: a selected encryption default, from the forwarded update to the new bucket's 0xC1 row
#[path = "namespace_profile_encryption_tests.rs"]
mod encryption;
