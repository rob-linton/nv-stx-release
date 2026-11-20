//! (S3.6 slice 2; SEAM-03 owner nv-stx's ruling Q3 of 20 November 2026) The one `PrincipalAdmin` arm: the grant-built
//! scope of `POST /v1/tenants/{tenant_id}/users` reaches its own namespace's NamespaceFence `0x0F` by one exact point
//! get and nothing else of the family, and the S3 CreatePrincipal context (the same purpose) still passes every row it
//! writes. Keys are written out from their layout where a forgery is the point (never derived from the gate).

use super::*;
use crate::authority::{
    NamespaceFenceKey, OP_CREATE_PRINCIPAL, PrincipalMirrorKey, S3CredentialByIdKey,
    S3CredentialKey,
};
use crate::key::ScopeHeader;
use crate::records::credential::S3CredentialBody;
use crate::records::namespace_fence::NamespaceFence;
use crate::records::policy_state::S3CredentialById;
use crate::records::principal_mirror::PrincipalMirror;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{CommitId, PrincipalId};

fn user_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_tenant_user_create(
        NamespaceScope {
            tenant: tenant(),
            namespace: ns(n),
        },
        PrincipalId::from_bytes([0xA1; 16]).unwrap(),
        CommitId::from_bytes([0xC3; 16]).unwrap(),
        deadline(),
    )
}

/// The S3 CreatePrincipal scope's shape (a `PrincipalAdmin` scope carrying `OP_CREATE_PRINCIPAL`), as CP-019's tests
/// forge it.
fn op55_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_operation(
        ScopePurpose::PrincipalAdmin,
        Some(OP_CREATE_PRINCIPAL),
        tenant(),
        ns(n),
        deadline(),
    )
}

/// The `0x0F` key of namespace `n` of [`tenant`], written out: the namespace header and the family byte.
fn fence_key(n: u8) -> Vec<u8> {
    let mut k = ScopeHeader::namespace(tenant().as_bytes(), ns(n).as_bytes())
        .unwrap()
        .as_bytes()
        .to_vec();
    k.push(FAMILY_NAMESPACE_FENCE);
    k
}

/// ALLOW: the grant-built scope's point get of its own namespace's `0x0F` (built by the codec and written out, the same
/// bytes), and its CreatePrincipal rows (mirror, `0x08`, `0x45`, each insert-if-absent). DENY: the `0x0F` key with a
/// trailing byte, another namespace's `0x0F`, a `0x0F` range read, insert, overwrite and delete. PRESERVE: the S3
/// CreatePrincipal context passes the same arm and every row it writes, and reaches no other `0x0F` operation either.
#[test]
fn s36u_the_principal_admin_arm_reads_only_the_grants_own_namespace_record() {
    let s = user_scope(2);
    assert_eq!(s.purpose(), ScopePurpose::PrincipalAdmin);
    assert_eq!(s.operation(), Some(OP_CREATE_PRINCIPAL));
    let own = NamespaceFenceKey.encode(&s).unwrap();
    assert_eq!(own, fence_key(2));
    for scope in [user_scope(2), op55_scope(2)] {
        let mut g = ScopeGate::new(&scope).unwrap();
        g.get::<NamespaceFence>(&own).unwrap();
        // DENY: a forged key with a trailing byte, another namespace's record
        let mut longer = own.clone();
        longer.push(0);
        scope_violation(g.get::<NamespaceFence>(&longer), "0x0F with a tail");
        scope_violation(
            g.get::<NamespaceFence>(&fence_key(3)),
            "another namespace's 0x0F",
        );
        // DENY: no range read, write or delete of the family
        scope_violation(g.scan_of::<NamespaceFence>(), "0x0F scan");
        scope_violation(
            g.scan_range::<NamespaceFence>(&crate::key::KeyRange {
                start: own.clone(),
                end: crate::key::strinc(&own).unwrap(),
            }),
            "0x0F range",
        );
        let f = NamespaceFence::active(1);
        scope_violation(g.put(&own, &f, Some(None)), "0x0F insert");
        scope_violation(g.put(&own, &f, None), "0x0F put");
        scope_violation(g.delete::<NamespaceFence>(&own), "0x0F delete");
        // PRESERVE: the CreatePrincipal rows stay admitted, insert-if-absent
        let p = PrincipalId::from_bytes([0x61; 16]).unwrap();
        let mirror = PrincipalMirrorKey { principal: p }.encode(&scope).unwrap();
        g.put(&mirror, &PrincipalMirror::default(), Some(None))
            .unwrap();
        let akid = S3CredentialKey {
            access_key_id: b"NXPPPPPPPPPPPPPPPPPP".to_vec(),
        }
        .encode(&scope)
        .unwrap();
        g.put(&akid, &S3CredentialBody::default(), Some(None))
            .unwrap();
        let by_id = S3CredentialByIdKey {
            credential: nv_stx_types::id::CredentialId::from_bytes([0x71; 16]).unwrap(),
        }
        .encode(&scope)
        .unwrap();
        g.put(&by_id, &S3CredentialById::default(), Some(None))
            .unwrap();
    }
    // PRESERVE: another purpose's 0x0F reach is unchanged (an ObjectIo scope still reads and writes it)
    let o = scope(ScopePurpose::ObjectIo, 2);
    let mut g = ScopeGate::new(&o).unwrap();
    g.get::<NamespaceFence>(&own).unwrap();
    g.scan_of::<NamespaceFence>().unwrap();
    g.put(&own, &NamespaceFence::active(1), None).unwrap();
}

/// The grant-built scope's other fields: self-marked with the grant's CommitId, the grant's actor its one `0x0B`
/// actor, no principal context, the tenant and namespace of the grant.
#[test]
fn s36u_the_grant_built_scope_carries_the_grants_tenant_namespace_actor_and_commit() {
    let s = user_scope(4);
    assert_eq!(s.tenant_id(), Some(tenant()));
    assert_eq!(s.namespace_id(), Some(ns(4)));
    assert_eq!(
        s.profile_actor(),
        Some(&PrincipalId::from_bytes([0xA1; 16]).unwrap())
    );
    assert_eq!(
        s.self_marked_commit(),
        Some(&CommitId::from_bytes([0xC3; 16]).unwrap())
    );
    assert!(s.principal().is_none());
    // the S3 context's scope names no actor and no commit of its own
    let o = op55_scope(4);
    assert!(o.profile_actor().is_none() && o.self_marked_commit().is_none());
}
