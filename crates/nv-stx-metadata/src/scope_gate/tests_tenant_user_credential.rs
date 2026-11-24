//! (S3.6 slice 3; SEAM-03 owner nv-stx's rulings Q1, Q2 and Q2' of 20 November 2026) The add-credential `PrincipalAdmin`
//! arm: the grant-built scope of `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials` point-reads exactly ONE
//! mirror, its own principal's at stripe 0, inserts the new `0x08` + `0x45`, writes its audit row, and nothing else of the
//! namespace: no `0x08` scan, no other principal's mirror or stripe, no mirror write. The user create's scope and the S3
//! CreatePrincipal context (the same purpose) are unchanged. Keys are written out from their layout where a forgery is the
//! point (never derived from the gate).
//!
//! (S2.x-M2) The root backfill's two exceptions: its own tenant's TenantRecord point get, and ONE insert-if-absent of
//! the grant principal's exact root mirror, only after the mirror read absent and the record named it the Active
//! tenant's root.

use super::*;
use crate::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, BucketRecordKey, IngressWriteFacts,
    NamespaceFenceKey, OP_CREATE_PRINCIPAL, ObjectHeadKey, OutboxEventKey, OutboxPartitionHeadKey,
    PrincipalMirrorKey, RoleBindingKey, S3CredentialByIdKey, S3CredentialKey,
};
use crate::key::ScopeHeader;
use crate::records::cluster_session::PrincipalRecord;
use crate::records::credential::S3CredentialBody;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::namespace_fence::NamespaceFence;
use crate::records::outbox::{OutboxEvent, OutboxPartitionHead};
use crate::records::policy_state::{BucketRecord, S3CredentialById};
use crate::records::principal_mirror::PrincipalMirror;
use crate::records::publication::{ObjectHead, PolicyStripe};
use crate::records::role_binding::RoleBinding;
use crate::records::tenant_record::TenantRecord;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{
    BucketId, CommitId, CredentialId, OutboxEventId, PrincipalId, RoleBindingId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};

const ACTOR: [u8; 16] = [0xA1; 16];
/// The existing principal the credential is added to.
const USER: [u8; 16] = [0x62; 16];
/// Not the slice-2 tests' 0xB9.
const BINDING: [u8; 16] = [0xBA; 16];

fn allow() -> IngressWriteFacts {
    IngressWriteFacts {
        principal: PrincipalId::from_bytes(ACTOR).unwrap(),
        principal_state_generation: 3,
        binding: RoleBindingId::from_bytes(BINDING).unwrap(),
        binding_revision: 2,
    }
}

fn cred_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_tenant_user_s3_credential_create(
        NamespaceScope {
            tenant: tenant(),
            namespace: ns(n),
        },
        allow(),
        PrincipalId::from_bytes(USER).unwrap(),
        CommitId::from_bytes([0xC4; 16]).unwrap(),
        deadline(),
    )
}

fn user_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_tenant_user_create(
        NamespaceScope {
            tenant: tenant(),
            namespace: ns(n),
        },
        allow(),
        PrincipalId::from_bytes(USER).unwrap(),
        CommitId::from_bytes([0xC4; 16]).unwrap(),
        deadline(),
    )
}

fn op55_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_operation(
        ScopePurpose::PrincipalAdmin,
        Some(OP_CREATE_PRINCIPAL),
        tenant(),
        ns(n),
        deadline(),
    )
}

/// The mirror key of `principal` at `stripe` in namespace `n` of [`tenant`], written out: the namespace header, the
/// PolicyStripe family byte, `scope_kind` 0x03, the principal's 16 bytes, the stripe (u16, big endian).
fn mirror_at(n: u8, principal: [u8; 16], stripe: u16) -> Vec<u8> {
    let mut k = ScopeHeader::namespace(tenant().as_bytes(), ns(n).as_bytes())
        .unwrap()
        .as_bytes()
        .to_vec();
    k.push(FAMILY_POLICY_STRIPE);
    k.push(0x03);
    k.extend_from_slice(&principal);
    k.extend_from_slice(&stripe.to_be_bytes());
    k
}

fn akid_key(s: &MetadataScope) -> Vec<u8> {
    S3CredentialKey {
        access_key_id: b"NXQQQQQQQQQQQQQQQQQQ".to_vec(),
    }
    .encode(s)
    .unwrap()
}

fn by_id_key(s: &MetadataScope) -> Vec<u8> {
    S3CredentialByIdKey {
        credential: CredentialId::from_bytes([0x73; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}

/// The scope carries the grant's principal; the user create's and the S3 context's carry none.
#[test]
fn s36c_the_credential_scope_carries_its_one_principal() {
    let s = cred_scope(2);
    assert_eq!(s.purpose(), ScopePurpose::PrincipalAdmin);
    assert_eq!(s.operation(), Some(OP_CREATE_PRINCIPAL));
    assert_eq!(
        s.tenant_user_credential_principal(),
        Some(PrincipalId::from_bytes(USER).unwrap())
    );
    assert_eq!(s.tenant_user_allow(), Some(&allow()));
    assert_eq!(s.profile_actor(), Some(&allow().principal));
    assert!(user_scope(2).tenant_user_credential_principal().is_none());
    assert!(op55_scope(2).tenant_user_credential_principal().is_none());
}

/// ALLOW: the grant's own mirror get (the codec builds exactly the written-out key). DENY under this scope: a foreign
/// principal's mirror (by gate, and by the codec-built key), another stripe of the same principal, the namespace's
/// NsPolicy stripe, the mirror under another namespace's header, any mirror write (insert, put, compare-and-set) or
/// delete, and any PolicyStripe range read. PRESERVE: the own mirror get again on the same gate.
#[test]
fn s36c_the_arm_reads_only_the_grants_own_mirror_at_stripe_0() {
    let s = cred_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let own = PrincipalMirrorKey {
        principal: PrincipalId::from_bytes(USER).unwrap(),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(own, mirror_at(2, USER, 0));
    // ALLOW
    g.get::<PrincipalMirror>(&own).unwrap();
    // DENY: a foreign principal's mirror, written out and codec-built
    scope_violation(
        g.get::<PrincipalMirror>(&mirror_at(2, [0x63; 16], 0)),
        "a foreign principal's mirror",
    );
    let foreign = PrincipalMirrorKey {
        principal: PrincipalId::from_bytes(ACTOR).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<PrincipalMirror>(&foreign), "the actor's mirror");
    // DENY: another stripe of the same principal
    for stripe in [1u16, 0x00FF, 0xFFFF] {
        scope_violation(
            g.get::<PrincipalMirror>(&mirror_at(2, USER, stripe)),
            "another stripe of the same principal",
        );
    }
    // DENY: the namespace's NsPolicy stripe, the own key with a tail
    let nspolicy = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<PolicyStripe>(&nspolicy), "the NsPolicy stripe");
    let mut longer = own.clone();
    longer.push(0);
    scope_violation(g.get::<PrincipalMirror>(&longer), "the mirror with a tail");
    // DENY: the same principal's mirror under another namespace's header
    scope_violation(
        g.get::<PrincipalMirror>(&mirror_at(3, USER, 0)),
        "another namespace's mirror",
    );
    // DENY: a mirror Put in any form, a delete, a range read
    for expected in [Some(None), None, Some(Some(1))] {
        scope_violation(
            g.put(&own, &PrincipalMirror::default(), expected),
            "a mirror write",
        );
    }
    scope_violation(g.delete::<PrincipalMirror>(&own), "a mirror delete");
    scope_violation(g.scan_of::<PrincipalMirror>(), "a 0x05 range read");
    scope_violation(g.scan(FAMILY_POLICY_STRIPE), "a named 0x05 range read");
    scope_violation(
        g.scan_range::<PrincipalMirror>(&crate::key::KeyRange {
            start: own.clone(),
            end: crate::key::strinc(&own).unwrap(),
        }),
        "a 0x05 range",
    );
    // PRESERVE on the same gate after every refusal
    g.get::<PrincipalMirror>(&own).unwrap();
}

/// ALLOW: insert-if-absent of the new `0x08` and `0x45` and their point gets (the replay reads them back), the T1 audit
/// row's outbox head and event, the fence's point get. DENY: a `0x08` (and `0x45`) range read, by type, by name and by
/// range; an overwrite or compare-and-set of either; a delete of either; any other namespace family (ObjectHead,
/// BucketRecord); an untyped operation.
#[test]
fn s36c_the_arm_inserts_only_the_credential_rows_and_never_scans_0x08() {
    let s = cred_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let akid = akid_key(&s);
    let by_id = by_id_key(&s);
    // ALLOW
    g.put(&akid, &S3CredentialBody::default(), Some(None))
        .unwrap();
    g.put(&by_id, &S3CredentialById::default(), Some(None))
        .unwrap();
    g.get::<S3CredentialBody>(&akid).unwrap();
    g.get::<S3CredentialById>(&by_id).unwrap();
    let head = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    g.get::<OutboxPartitionHead>(&head).unwrap();
    g.put(&head, &OutboxPartitionHead::default(), Some(None))
        .unwrap();
    let ev = OutboxEventKey {
        partition: 0,
        commit_order: 1,
        event: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.put(&ev, &OutboxEvent::default(), Some(None)).unwrap();
    g.get::<NamespaceFence>(&NamespaceFenceKey.encode(&s).unwrap())
        .unwrap();
    // the commit's standalone marker (`commit_placed`), inserted once; never overwritten
    let marker = crate::authority::PublicationMarkerKey::Standalone {
        commit: CommitId::from_bytes([0xC7; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    let m = crate::records::publication::PublicationMarker::default();
    g.put(&marker, &m, Some(None)).unwrap();
    for expected in [None, Some(Some(1))] {
        scope_violation(g.put(&marker, &m, expected), "a marker overwrite");
    }
    // DENY: the 0x08 scan (and the 0x45's), every form
    scope_violation(g.scan_of::<S3CredentialBody>(), "a 0x08 range read");
    scope_violation(g.scan(FAMILY_S3_CREDENTIAL), "a named 0x08 range read");
    let family = {
        let mut p = ScopeHeader::namespace(tenant().as_bytes(), ns(2).as_bytes())
            .unwrap()
            .as_bytes()
            .to_vec();
        p.push(FAMILY_S3_CREDENTIAL);
        p
    };
    scope_violation(
        g.scan_range::<S3CredentialBody>(&crate::key::KeyRange {
            start: family.clone(),
            end: crate::key::strinc(&family).unwrap(),
        }),
        "a 0x08 range",
    );
    scope_violation(g.scan_of::<S3CredentialById>(), "a 0x45 range read");
    scope_violation(
        g.scan(FAMILY_S3_CREDENTIAL_BY_ID),
        "a named 0x45 range read",
    );
    scope_violation(g.scan_of::<OutboxEvent>(), "an outbox range read");
    // DENY: an overwrite, a compare-and-set, a delete of either credential row
    for expected in [None, Some(Some(1))] {
        scope_violation(
            g.put(&akid, &S3CredentialBody::default(), expected),
            "a 0x08 overwrite",
        );
        scope_violation(
            g.put(&by_id, &S3CredentialById::default(), expected),
            "a 0x45 overwrite",
        );
    }
    scope_violation(g.delete::<S3CredentialBody>(&akid), "a 0x08 delete");
    scope_violation(g.delete::<S3CredentialById>(&by_id), "a 0x45 delete");
    // DENY: any other namespace family, and an untyped operation
    let object = ObjectHeadKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<ObjectHead>(&object), "an ObjectHead read");
    let bucket = BucketRecordKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<BucketRecord>(&bucket), "a BucketRecord read");
    scope_violation(g.unchecked(), "an untyped operation");
    // PRESERVE on the same gate
    g.put(&akid, &S3CredentialBody::default(), Some(None))
        .unwrap();
}

/// The administrative arms are reused unchanged: ALLOW the M2 re-read of the actor's system-home `0x04` and the deciding
/// System `0x06`, and the actor's own `0x0B` under the tenant header (get and insert). DENY a range read of `0x0B`, and
/// another actor's `0x04`.
#[test]
fn s36c_the_relock_and_idempotency_arms_are_reused() {
    let s = cred_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let actor = PrincipalKey {
        home: None,
        principal: allow().principal,
    }
    .encode(&s)
    .unwrap();
    let bind = RoleBindingKey {
        binding: allow().binding,
    }
    .encode(&s)
    .unwrap();
    g.get::<PrincipalRecord>(&actor).unwrap();
    g.get::<RoleBinding>(&bind).unwrap();
    let idem = AdminIdempotencyKey {
        actor_id: ACTOR,
        idem_key: "k".repeat(16),
    }
    .encode(&s)
    .unwrap();
    let rec = AdminIdempotencyRecord(IdempotencyRecord::default());
    g.get::<AdminIdempotencyRecord>(&idem).unwrap();
    g.put(&idem, &rec, Some(None)).unwrap();
    scope_violation(g.scan_of::<AdminIdempotencyRecord>(), "a 0x0B range read");
    let other = PrincipalKey {
        home: None,
        principal: PrincipalId::from_bytes(USER).unwrap(),
    };
    scope_violation(other.encode(&s).map(|_| ()), "another principal's 0x04 key");
}

/// PRESERVE: the user create's scope and the S3 CreatePrincipal context are untouched by the arm: each still inserts a
/// mirror and the credential rows, and the S3 context still range-reads the namespace's families as before.
#[test]
fn s36c_the_user_create_and_op55_scopes_are_unchanged() {
    for s in [user_scope(2), op55_scope(2)] {
        let mut g = ScopeGate::new(&s).unwrap();
        let mirror = mirror_at(2, [0x61; 16], 0);
        g.put(&mirror, &PrincipalMirror::default(), Some(None))
            .unwrap();
        g.get::<PrincipalMirror>(&mirror_at(2, [0x64; 16], 0))
            .unwrap();
        g.put(&akid_key(&s), &S3CredentialBody::default(), Some(None))
            .unwrap();
        g.put(&by_id_key(&s), &S3CredentialById::default(), Some(None))
            .unwrap();
        g.scan_of::<S3CredentialBody>().unwrap();
        g.unchecked().unwrap();
    }
}

/// (S2.x-M2) The TenantRecord of [`tenant`] (or `tenant_id`) naming `root`, in `state`.
fn tenant_rec(tenant_id: [u8; 16], root: [u8; 16], state: u32) -> TenantRecord {
    TenantRecord {
        tenant_id: tenant_id.to_vec(),
        root_principal: root.to_vec(),
        state,
        state_generation: 2,
        name: "acme".into(),
    }
}

/// (S2.x-M2) The exact row the backfill (and a namespace create) writes for `who` homed in `home`.
fn root_mirror(
    who: [u8; 16],
    generation: u64,
    home: PrincipalHome,
    active: bool,
) -> PrincipalMirror {
    PrincipalMirror::new(
        &PrincipalId::from_bytes(who).unwrap(),
        generation,
        PrincipalKind::LocalUser,
        home,
        active,
    )
}

/// (S2.x-M2) A fresh add-credential gate of namespace 2 that read its mirror as `mirror` and its tenant's record as
/// `record` (each read skipped when `None` is given for the outer option).
fn backfill_gate(
    mirror: Option<Option<PrincipalMirror>>,
    record: Option<Option<TenantRecord>>,
) -> (ScopeGate, Vec<u8>) {
    let s = cred_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let own = mirror_at(2, USER, 0);
    let trk = TenantRecordKey { tenant: tenant() }.encode(&s).unwrap();
    if let Some(m) = mirror {
        g.get::<PrincipalMirror>(&own).unwrap();
        let v = m.map(|record| Versioned {
            record,
            revision: 4,
        });
        g.read::<PrincipalMirror>(&own, v.as_ref());
    }
    if let Some(t) = record {
        g.get::<TenantRecord>(&trk).unwrap();
        let v = t.map(|record| Versioned {
            record,
            revision: 1,
        });
        g.read::<TenantRecord>(&trk, v.as_ref());
    }
    (g, own)
}

/// (S2.x-M2) ALLOW: once the mirror read answered absent and the tenant's own record named the grant principal as the
/// Active tenant's root, ONE insert-if-absent of exactly the root's mirror (generation 1, `LocalUser`, home the tenant,
/// `Active`). DENY on the same gate, before and after: any other value (another generation, state, home, kind,
/// principal, an NsPolicy stripe body), an overwrite, a compare-and-set, a plain put, a second insert, a delete.
/// PRESERVE: the own mirror get after every refusal.
#[test]
fn s2xm2_the_backfill_inserts_only_the_roots_exact_mirror_once() {
    let home = PrincipalHome::Tenant(tenant());
    let want = root_mirror(USER, 1, home, true);
    // DENY: no reads, no write (the S3.6 slice-3 gate as it was)
    let s = cred_scope(2);
    let mut cold = ScopeGate::new(&s).unwrap();
    scope_violation(
        cold.put(&mirror_at(2, USER, 0), &want, Some(None)),
        "a backfill before either read",
    );
    let (mut g, own) = backfill_gate(
        Some(None),
        Some(Some(tenant_rec(*tenant().as_bytes(), USER, 1))),
    );
    // DENY: any other value, every write form but insert-if-absent
    let mut wrong_kind = want.clone();
    wrong_kind.kind = root_mirror(USER, 1, home, true).kind + 1;
    for (v, what) in [
        (root_mirror(USER, 2, home, true), "another generation"),
        (root_mirror(USER, 1, home, false), "an Inactive membership"),
        (
            root_mirror(USER, 1, PrincipalHome::System, true),
            "the system home",
        ),
        (
            root_mirror(
                USER,
                1,
                PrincipalHome::Tenant(TenantId::from_bytes([2; 16]).unwrap()),
                true,
            ),
            "another tenant's home",
        ),
        (
            root_mirror(ACTOR, 1, home, true),
            "another principal's body",
        ),
        (wrong_kind, "another kind"),
    ] {
        scope_violation(g.put(&own, &v, Some(None)), what);
    }
    scope_violation(
        g.put(&own, &PolicyStripe::default(), Some(None)),
        "an NsPolicy stripe body",
    );
    for expected in [None, Some(Some(4))] {
        scope_violation(g.put(&own, &want, expected), "an overwrite of the mirror");
    }
    scope_violation(
        g.put(
            &mirror_at(2, ACTOR, 0),
            &root_mirror(ACTOR, 1, home, true),
            Some(None),
        ),
        "another principal's mirror",
    );
    // ALLOW, once
    g.put(&own, &want, Some(None)).unwrap();
    scope_violation(g.put(&own, &want, Some(None)), "a second insert");
    scope_violation(g.delete::<PrincipalMirror>(&own), "a mirror delete");
    // PRESERVE
    g.get::<PrincipalMirror>(&own).unwrap();
}

/// (S2.x-M2) DENY the backfill insert unless BOTH preconditions hold, each on its own fresh gate: a mirror read that
/// answered present (an Inactive one: never resurrected), no mirror read, no record read, an absent record, a record
/// naming another root, a Suspended or Deleted tenant, a record of another tenant ID. ALLOW on the same fixture: both
/// reads as required.
#[test]
fn s2xm2_the_backfill_needs_an_absent_mirror_and_the_active_tenants_own_root() {
    let home = PrincipalHome::Tenant(tenant());
    let want = root_mirror(USER, 1, home, true);
    let t = *tenant().as_bytes();
    let good = Some(Some(tenant_rec(t, USER, 1)));
    for (mirror, record, what) in [
        (
            Some(Some(root_mirror(USER, 4, home, false))),
            good.clone(),
            "a present Inactive mirror",
        ),
        (
            Some(Some(want.clone())),
            good.clone(),
            "a present Active mirror",
        ),
        (None, good.clone(), "no mirror read"),
        (Some(None), None, "no record read"),
        (Some(None), Some(None), "an absent tenant record"),
        (
            Some(None),
            Some(Some(tenant_rec(t, ACTOR, 1))),
            "a record naming another root",
        ),
        (
            Some(None),
            Some(Some(tenant_rec(t, USER, 2))),
            "a Suspended tenant",
        ),
        (
            Some(None),
            Some(Some(tenant_rec(t, USER, 3))),
            "a Deleted tenant",
        ),
        (
            Some(None),
            Some(Some(tenant_rec([2; 16], USER, 1))),
            "a record of another tenant ID",
        ),
    ] {
        let (mut g, own) = backfill_gate(mirror, record);
        scope_violation(g.put(&own, &want, Some(None)), what);
    }
    // ALLOW: the same fixture with both reads as required
    let (mut g, own) = backfill_gate(Some(None), good);
    g.put(&own, &want, Some(None)).unwrap();
}

/// (S2.x-M2) ALLOW the add-credential scope's point get of its own tenant's TenantRecord. DENY: another tenant's record
/// (written out, and by the codec), a TenantRecord range read, write or delete; and the record get under the user
/// create's and the S3 CreatePrincipal's scopes (no credential arm). PRESERVE: the own get after every refusal.
#[test]
fn s2xm2_only_the_scopes_own_tenant_record_is_read() {
    let s = cred_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let own = TenantRecordKey { tenant: tenant() }.encode(&s).unwrap();
    let other_tenant = TenantId::from_bytes([2; 16]).unwrap();
    let other = TenantRecordKey {
        tenant: other_tenant,
    }
    .key_bytes()
    .unwrap();
    g.get::<TenantRecord>(&own).unwrap();
    scope_violation(g.get::<TenantRecord>(&other), "another tenant's record");
    scope_violation(
        TenantRecordKey {
            tenant: other_tenant,
        }
        .encode(&s)
        .map(|_| ()),
        "another tenant's record key",
    );
    let mut longer = own.clone();
    longer.push(0);
    scope_violation(g.get::<TenantRecord>(&longer), "the record with a tail");
    scope_violation(g.scan_of::<TenantRecord>(), "a 0x01 range read");
    for expected in [Some(None), None, Some(Some(1))] {
        scope_violation(
            g.put(&own, &tenant_rec(*tenant().as_bytes(), USER, 1), expected),
            "a TenantRecord write",
        );
    }
    scope_violation(g.delete::<TenantRecord>(&own), "a TenantRecord delete");
    for other_scope in [user_scope(2), op55_scope(2)] {
        let g = ScopeGate::new(&other_scope).unwrap();
        scope_violation(
            g.get::<TenantRecord>(&own),
            "a TenantRecord get without the credential arm",
        );
    }
    // PRESERVE
    g.get::<TenantRecord>(&own).unwrap();
}
