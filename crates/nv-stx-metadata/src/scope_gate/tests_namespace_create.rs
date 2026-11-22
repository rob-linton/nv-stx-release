//! (S3.6 slice 1b, EN-D2-07) The `NamespaceCreate` scope (purpose 52): its actor's system-home `0x04` and the System
//! `0x06` rows for the decision, the tenant's `0x01` (read) and NamespaceNameIndex `0x2E`, the NamespaceOwnership `0x02`
//! of its exact pair, the new namespace's fence `0x0F`, profile `0xC0` version 1 and namespace stripes `0x05`, its actor's
//! System AdminIdempotency `0x0B` and the System T2 append. Every ALLOW is paired with the DENY a forged or widened key,
//! another tenant, namespace or principal, an overwrite or another purpose gets. Keys are written out from their layout
//! where a forgery is the point (never derived from the gate).

use super::*;
use crate::admin_audit::{
    AdminAuditEventKey, AdminAuditHeadKey, admin_audit_batch_range, created_namespace,
};
use crate::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, FAMILY_NAMESPACE_NAME_INDEX,
    FAMILY_NAMESPACE_OWNERSHIP, FAMILY_TENANT_RECORD, NamespaceFenceKey, NamespaceNameIndexKey,
    NamespaceOwnershipKey, NamespaceSecurityProfileKey, PrincipalKey, PrincipalMirrorKey,
    RoleBindingKey, ScopedRange, TenantRecordKey,
};
use crate::key::{AdminScope, KeyBuf};
use crate::records::admin_audit::{AdminAuditBatch, AdminAuditEvent, AdminAuditHead};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::namespace_create::{NamespaceNameIndex, NamespaceOwnership};
use crate::records::namespace_fence::NamespaceFence;
use crate::records::namespace_security_profile::NamespaceSecurityProfile;
use crate::records::principal_mirror::PrincipalMirror;
use crate::records::publication::PolicyStripe;
use crate::records::role_binding::RoleBinding;
use crate::records::tenant_record::TenantRecord;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{CommitId, PrincipalId, RoleBindingId};
use nv_stx_types::name::NamespaceName;
use nv_stx_types::profile::MetadataValueProtection;

const ACTOR: [u8; 16] = [0x5A; 16];
const OTHER: [u8; 16] = [0x5B; 16];
const FP: &str = "a1b2c3d401020304";

fn pid(b: [u8; 16]) -> PrincipalId {
    PrincipalId::from_bytes(b).unwrap()
}
fn own(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: tenant(),
        namespace: ns(n),
    }
}
/// The scope storage's kernel grant yields: the path's tenant `tenant()`, the new namespace `ns(n)`, the actor `ACTOR`.
pub(super) fn create_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_namespace_create(
        own(n),
        pid(ACTOR),
        CommitId::from_bytes([0xC4; 16]).unwrap(),
        deadline(),
    )
}
fn admin_key(admin: AdminScope, family: u8, tail: impl FnOnce(&mut KeyBuf)) -> Vec<u8> {
    let mut k = KeyBuf::administrative(admin, family).unwrap();
    tail(&mut k);
    k.finish().unwrap()
}
fn name_key(tenant: [u8; 16], name: &str) -> Vec<u8> {
    admin_key(
        AdminScope::Tenant(tenant),
        FAMILY_NAMESPACE_NAME_INDEX,
        |k| {
            k.esc(name.as_bytes());
        },
    )
}
fn ownership_key(t: [u8; 16], n: [u8; 16]) -> Vec<u8> {
    let mut k = KeyBuf::infrastructure(FAMILY_NAMESPACE_OWNERSHIP);
    k.id(&t).unwrap().id(&n).unwrap();
    k.finish().unwrap()
}
/// A principal mirror key written out from the layout: `<namespace header (t, n)> 05 03 ‖ who ‖ stripe`.
fn mirror_key(t: [u8; 16], n: [u8; 16], who: [u8; 16], stripe: u16) -> Vec<u8> {
    let mut k = KeyBuf::namespace(&t, &n, crate::authority::FAMILY_POLICY_STRIPE).unwrap();
    k.u8(crate::authority::STRIPE_SCOPE_PRINCIPAL)
        .id(&who)
        .unwrap()
        .u16(stripe);
    k.finish().unwrap()
}
fn profile() -> NamespaceSecurityProfile {
    NamespaceSecurityProfile::initial(MetadataValueProtection::None)
}

/// ALLOW: the actor's system-home `0x04`; a System `0x06` row and range; the tenant's `0x01` (get); the tenant's name row
/// (get, insert); the exact ownership row (get, insert); the new namespace's fence, profile version 1, every
/// namespace stripe and (S2.x-M) a principal mirror at stripe 0 (get, insert); the actor's System `0x0B` (get, insert); the system's T2 head (get, compare-and-set),
/// an event insert and the newest-batch range; each key built byte for byte as the layout says.
#[test]
fn s36b_the_namespace_create_reaches_its_rows() {
    let s = create_scope(2);
    assert_eq!(created_namespace(&s), Some(own(2)));
    let mut g = ScopeGate::new(&s).unwrap();
    let actor = PrincipalKey {
        home: None,
        principal: pid(ACTOR),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(
        actor,
        admin_key(AdminScope::System, FAMILY_PRINCIPAL, |b| {
            b.id(&ACTOR).unwrap();
        })
    );
    g.get::<PrincipalRecord>(&actor).unwrap();
    let rb = RoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.get::<RoleBinding>(&rb).unwrap();
    g.scan_of::<RoleBinding>().unwrap();
    ScopedRange::<RoleBinding>::family().bounds(&s).unwrap();

    let t = TenantRecordKey { tenant: tenant() }.encode(&s).unwrap();
    assert_eq!(
        t,
        admin_key(AdminScope::Tenant([1; 16]), FAMILY_TENANT_RECORD, |_| {})
    );
    g.get::<TenantRecord>(&t).unwrap();

    let n = NamespaceNameIndexKey {
        name: NamespaceName::parse("prod").unwrap(),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(n, name_key([1; 16], "prod"));
    g.get::<NamespaceNameIndex>(&n).unwrap();
    g.put(&n, &NamespaceNameIndex::default(), Some(None))
        .unwrap();

    let o = NamespaceOwnershipKey { scope: own(2) }.encode(&s).unwrap();
    assert_eq!(o, ownership_key([1; 16], [2; 16]));
    g.get::<NamespaceOwnership>(&o).unwrap();
    g.put(&o, &NamespaceOwnership::default(), Some(None))
        .unwrap();

    let f = NamespaceFenceKey.encode(&s).unwrap();
    g.get::<NamespaceFence>(&f).unwrap();
    g.put(&f, &NamespaceFence::active(1), Some(None)).unwrap();
    let p = NamespaceSecurityProfileKey { profile_version: 1 }
        .encode(&s)
        .unwrap();
    g.get::<NamespaceSecurityProfile>(&p).unwrap();
    g.put(&p, &profile(), Some(None)).unwrap();
    for stripe in 0..crate::authority::STRIPES {
        let k = PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe,
        }
        .encode(&s)
        .unwrap();
        g.get::<PolicyStripe>(&k).unwrap();
        g.put(
            &k,
            &PolicyStripe {
                policy_generation: 1,
            },
            Some(None),
        )
        .unwrap();
    }
    // (S2.x-M) a principal mirror of the new namespace at stripe 0 (the tenant root's; CP-019 names which), get and
    // insert, its key built byte for byte as the layout says
    let m = PrincipalMirrorKey {
        principal: pid(OTHER),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(m, mirror_key([1; 16], [2; 16], OTHER, 0));
    g.get::<PrincipalMirror>(&m).unwrap();
    g.put(&m, &PrincipalMirror::default(), Some(None)).unwrap();

    let idem = AdminIdempotencyKey {
        actor_id: ACTOR,
        idem_key: FP.into(),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(
        idem,
        admin_key(AdminScope::System, 0x0B, |k| {
            k.id(&ACTOR).unwrap().esc(FP.as_bytes());
        })
    );
    g.get::<AdminIdempotencyRecord>(&idem).unwrap();
    g.put(
        &idem,
        &AdminIdempotencyRecord(IdempotencyRecord::default()),
        Some(None),
    )
    .unwrap();

    let head = AdminAuditHeadKey { partition: 0 }.encode(&s).unwrap();
    assert_eq!(
        head,
        admin_key(AdminScope::System, 0x21, |k| {
            k.u16(0);
        })
    );
    g.get::<AdminAuditHead>(&head).unwrap();
    g.put(&head, &AdminAuditHead { next_seq: 3 }, Some(Some(1)))
        .unwrap();
    let ev = AdminAuditEventKey {
        partition: 0,
        seq: 1,
    }
    .encode(&s)
    .unwrap();
    g.put(&ev, &AdminAuditEvent::new(vec![1]).unwrap(), Some(None))
        .unwrap();
    let r = admin_audit_batch_range(&s, 0).unwrap();
    g.scan_range::<AdminAuditBatch>(&r).unwrap();
}

/// DENY on the same scope: another tenant's `0x01`, name row or ownership row (codec and forged), another namespace's
/// ownership row and fence, a bucket stripe, profile version 2, (S2.x-M) a principal mirror of another namespace or
/// tenant, at stripe 1 or with a trailing byte, and an overwrite, plain put or delete of its own, another principal's `0x04`, a tenant `0x01` write,
/// another actor's or the tenant's `0x0B`, the tenant's own T2 head, a System `0x06` insert, an overwrite, plain put or
/// delete of each inserted row, a range read of its own rows, other families and the unchecked operations and marker.
#[test]
fn s36b_the_namespace_create_refuses_every_other_key_and_write() {
    let s = create_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let other_tenant = TenantId::from_bytes([0x71; 16]).unwrap();
    scope_violation(
        TenantRecordKey {
            tenant: other_tenant,
        }
        .encode(&s)
        .map(|_| ()),
        "another tenant's 0x01 (codec)",
    );
    let forged = admin_key(AdminScope::Tenant([0x71; 16]), FAMILY_TENANT_RECORD, |_| {});
    scope_violation(g.get::<TenantRecord>(&forged), "another tenant's 0x01");
    // the tenant's 0x01 is read only
    let t = TenantRecordKey { tenant: tenant() }.encode(&s).unwrap();
    scope_violation(
        g.put(&t, &TenantRecord::default(), Some(None)),
        "a tenant 0x01 insert",
    );
    // another tenant's name row (forged), and the system name header
    for (k, what) in [
        (name_key([0x71; 16], "prod"), "another tenant's name row"),
        (
            admin_key(AdminScope::System, FAMILY_NAMESPACE_NAME_INDEX, |k| {
                k.esc(b"prod");
            }),
            "a system-header name row",
        ),
    ] {
        scope_violation(g.get::<NamespaceNameIndex>(&k), what);
        scope_violation(g.put(&k, &NamespaceNameIndex::default(), Some(None)), what);
    }
    // another pair's ownership row: the codec refuses it, the gate refuses a forged key
    for pair in [
        NamespaceScope {
            tenant: other_tenant,
            namespace: ns(2),
        },
        own(3),
    ] {
        scope_violation(
            NamespaceOwnershipKey { scope: pair }.encode(&s).map(|_| ()),
            "another pair's ownership (codec)",
        );
        let k = ownership_key(*pair.tenant.as_bytes(), *pair.namespace.as_bytes());
        scope_violation(g.get::<NamespaceOwnership>(&k), "another pair's ownership");
        scope_violation(
            g.put(&k, &NamespaceOwnership::default(), Some(None)),
            "another pair's ownership insert",
        );
    }
    // another namespace's fence (the same tenant), a bucket stripe and a second profile version
    let other_ns = create_scope(3);
    let other_fence = NamespaceFenceKey.encode(&other_ns).unwrap();
    scope_violation(
        g.put(&other_fence, &NamespaceFence::active(1), Some(None)),
        "another namespace's fence",
    );
    let bucket_stripe = PolicyStripeKey {
        scope: StripeScope::Bucket(nv_stx_types::id::BucketId::from_bytes([0xB2; 16]).unwrap()),
        stripe: 0,
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(
            &bucket_stripe,
            &PolicyStripe {
                policy_generation: 1,
            },
            Some(None),
        ),
        "a bucket stripe",
    );
    let v2 = NamespaceSecurityProfileKey { profile_version: 2 }
        .encode(&s)
        .unwrap();
    scope_violation(g.put(&v2, &profile(), Some(None)), "profile version 2");
    // (S2.x-M) a principal mirror of another namespace or tenant, at another stripe, or with trailing bytes; and an
    // overwrite, plain put or delete of the new namespace's own
    let mut trailing = mirror_key([1; 16], [2; 16], OTHER, 0);
    trailing.push(0);
    for (k, what) in [
        (
            mirror_key([1; 16], [3; 16], OTHER, 0),
            "another namespace's mirror",
        ),
        (
            mirror_key([0x71; 16], [2; 16], OTHER, 0),
            "another tenant's mirror",
        ),
        (
            mirror_key([1; 16], [2; 16], OTHER, 1),
            "a mirror at stripe 1",
        ),
        (trailing, "a mirror key with a trailing byte"),
    ] {
        scope_violation(g.get::<PrincipalMirror>(&k), what);
        scope_violation(g.put(&k, &PrincipalMirror::default(), Some(None)), what);
    }
    let own_mirror = mirror_key([1; 16], [2; 16], OTHER, 0);
    scope_violation(
        g.put(&own_mirror, &PrincipalMirror::default(), Some(Some(1))),
        "a mirror overwrite",
    );
    scope_violation(
        g.put(&own_mirror, &PrincipalMirror::default(), None),
        "a mirror plain put",
    );
    scope_violation(g.delete::<PrincipalMirror>(&own_mirror), "a mirror delete");
    // principals other than the actor at the system home
    for (admin, who, what) in [
        (AdminScope::System, OTHER, "another system principal"),
        (
            AdminScope::Tenant([1; 16]),
            ACTOR,
            "the actor under the tenant",
        ),
    ] {
        let k = admin_key(admin, FAMILY_PRINCIPAL, |b| {
            b.id(&who).unwrap();
        });
        scope_violation(g.get::<PrincipalRecord>(&k), what);
    }
    let actor = PrincipalKey {
        home: None,
        principal: pid(ACTOR),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&actor, &PrincipalRecord::default(), Some(None)),
        "a principal insert",
    );
    for (k, what) in [
        (
            admin_key(AdminScope::System, 0x0B, |k| {
                k.id(&OTHER).unwrap().esc(FP.as_bytes());
            }),
            "another actor's 0x0B",
        ),
        (
            admin_key(AdminScope::Tenant([1; 16]), 0x0B, |k| {
                k.id(&ACTOR).unwrap().esc(FP.as_bytes());
            }),
            "the actor's 0x0B under the tenant",
        ),
    ] {
        scope_violation(g.get::<AdminIdempotencyRecord>(&k), what);
    }
    let tenant_head = admin_key(AdminScope::Tenant([1; 16]), 0x21, |k| {
        k.u16(0);
    });
    scope_violation(
        g.get::<AdminAuditHead>(&tenant_head),
        "the tenant's T2 head",
    );
    let rb = RoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&rb, &RoleBinding::default(), Some(None)),
        "a System 0x06 insert",
    );
    // overwrites, plain puts and deletes of every inserted row
    let o = NamespaceOwnershipKey { scope: own(2) }.encode(&s).unwrap();
    scope_violation(
        g.put(&o, &NamespaceOwnership::default(), Some(Some(1))),
        "an ownership overwrite",
    );
    scope_violation(
        g.put(&o, &NamespaceOwnership::default(), None),
        "an ownership put",
    );
    scope_violation(g.delete::<NamespaceOwnership>(&o), "an ownership delete");
    let n = name_key([1; 16], "prod");
    scope_violation(
        g.put(&n, &NamespaceNameIndex::default(), Some(Some(1))),
        "a name overwrite",
    );
    scope_violation(g.delete::<NamespaceNameIndex>(&n), "a name delete");
    let f = NamespaceFenceKey.encode(&s).unwrap();
    scope_violation(
        g.put(&f, &NamespaceFence::active(2), Some(Some(1))),
        "a fence overwrite",
    );
    scope_violation(g.delete::<NamespaceFence>(&f), "a fence delete");
    let head = AdminAuditHeadKey { partition: 0 }.encode(&s).unwrap();
    scope_violation(
        g.put(&head, &AdminAuditHead { next_seq: 2 }, None),
        "a plain head put",
    );
    scope_violation(
        g.scan(crate::authority::FAMILY_POLICY_STRIPE),
        "a stripe range read",
    );
    scope_violation(g.unchecked(), "unchecked operations");
    scope_violation(g.marker(&standalone()), "commit marker");
    // other families and domains
    for family in [FAMILY_LIMITS_CONFIG, FAMILY_SESSION, 0x02, 0x2C] {
        for op in OPS {
            assert!(!family_admitted(
                ScopePurpose::NamespaceCreate,
                DomainClass::Administrative,
                family,
                op
            ));
        }
    }
    for family in [0x01, 0x02, 0x03, 0x10, 0x43] {
        for op in OPS {
            assert!(!family_admitted(
                ScopePurpose::NamespaceCreate,
                DomainClass::Namespace,
                family,
                op
            ));
        }
    }
    for family in [0x01, 0x03, 0x0B] {
        for op in OPS {
            assert!(!family_admitted(
                ScopePurpose::NamespaceCreate,
                DomainClass::Infrastructure,
                family,
                op
            ));
        }
    }
}

/// DENY: a NamespaceCreate purpose without its exact shape (a namespace grant scope of the purpose: no actor, no commit)
/// creates nothing: `created_namespace` is `None`, the new keys do not encode, and its gate reaches nothing. No other
/// restricting purpose's gate reaches the ownership or name row, and only the NamespaceAuthzRead scope of the same pair
/// reads the ownership row (read only). PRESERVE: the exact scope does.
#[test]
fn s36b_only_the_exact_namespace_create_scope_reaches_a_new_namespace() {
    let own_scope = create_scope(2);
    let o = ownership_key([1; 16], [2; 16]);
    let n = name_key([1; 16], "prod");
    let shapeless = MetadataScope::for_grant_test(
        tenant(),
        ns(2),
        ScopePurpose::NamespaceCreate,
        None,
        deadline(),
    );
    assert_eq!(created_namespace(&shapeless), None);
    scope_violation(
        NamespaceNameIndexKey {
            name: NamespaceName::parse("prod").unwrap(),
        }
        .encode(&shapeless)
        .map(|_| ()),
        "a shapeless scope's name key",
    );
    scope_violation(
        NamespaceOwnershipKey { scope: own(2) }
            .encode(&shapeless)
            .map(|_| ()),
        "a shapeless scope's ownership key",
    );
    let g = ScopeGate::new(&shapeless).unwrap();
    scope_violation(
        g.get::<NamespaceOwnership>(&o),
        "a shapeless scope's ownership row",
    );
    scope_violation(
        g.get::<NamespaceNameIndex>(&n),
        "a shapeless scope's name row",
    );
    for p in EVERY_PURPOSE {
        if p == ScopePurpose::NamespaceCreate || !restricts(p) {
            continue;
        }
        let s = scope(p, 2);
        let what = format!("{p:?}");
        let mut g = ScopeGate::new(&s).unwrap();
        scope_violation(g.get::<NamespaceNameIndex>(&n), &what);
        scope_violation(g.put(&o, &NamespaceOwnership::default(), Some(None)), &what);
        if p == ScopePurpose::NamespaceAuthzRead {
            // SEAM-03 INV-MD-61: the namespace-authority lookup reads its own pair's row, and no other pair's
            g.get::<NamespaceOwnership>(&o).unwrap();
            let other = ownership_key([0x71; 16], [2; 16]);
            scope_violation(g.get::<NamespaceOwnership>(&other), "another tenant's pair");
        } else {
            scope_violation(g.get::<NamespaceOwnership>(&o), &what);
        }
    }
    let g = ScopeGate::new(&own_scope).unwrap();
    g.get::<NamespaceOwnership>(&o).unwrap();
    g.get::<NamespaceNameIndex>(&n).unwrap();
}
