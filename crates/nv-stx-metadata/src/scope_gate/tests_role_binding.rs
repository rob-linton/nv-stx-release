//! S4.7 slice 5 (nv-stx5's SEAM-03 ruling of 14 November 2026): the `RoleBindingAdmin` scope (purpose 26). One deny
//! and one allow per rule: its own namespace's 0x43 only; insert-if-absent and a compare-and-set of exactly Active ->
//! Revoked at generation + 1 from the row it read; no delete, overwrite or Revoked -> Active; its namespace NsPolicy
//! stripes, never a bucket's; its tenant's 0x01, its actor's and its subject's 0x04, no other principal; no 0xC0.

use super::*;
use crate::authority::{NamespaceRoleBindingKey, PolicyStripeKey, StripeScope};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::namespace_security_profile::NamespaceSecurityProfile;
use crate::records::publication::PolicyStripe;
use crate::records::role_binding::{BindingScope, BindingScopeKind, binding_subject::Subject};
use nv_stx_types::id::{BucketId, CommitId, PrincipalId, RoleBindingId};

fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}
fn subject() -> PrincipalId {
    PrincipalId::from_bytes([0x5B; 16]).unwrap()
}
fn rb_scope(n: u8, subject: Option<PrincipalId>) -> MetadataScope {
    MetadataScope::for_test_role_binding_admin(
        tenant(),
        ns(n),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        deadline(),
        actor(),
        subject,
    )
}
fn key(s: &MetadataScope) -> Vec<u8> {
    NamespaceRoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn row(state: RoleBindingState, generation: u64) -> NamespaceRoleBinding {
    NamespaceRoleBinding {
        binding_id: vec![0xB1; 16],
        subject: Some(Subject::PrincipalId(vec![0x5B; 16])),
        role_id: [[0; 14].as_slice(), &[0x01, 0x0D]].concat(),
        scope: Some(BindingScope {
            kind: BindingScopeKind::Namespace as i32,
            tenant_id: vec![1; 16],
            namespace_id: vec![2; 16],
            bucket_id: Vec::new(),
            prefix: Vec::new(),
        }),
        conditions: Vec::new(),
        delegable: false,
        granted_by: vec![0x5A; 16],
        generation,
        state: state as i32,
        not_after_ns: None,
    }
}
fn seen(r: NamespaceRoleBinding, revision: u64) -> Versioned<NamespaceRoleBinding> {
    Versioned {
        record: r,
        revision,
    }
}

#[test]
fn s47_5_role_binding_admin_reaches_only_its_own_namespaces_0x43() {
    let s = rb_scope(2, Some(subject()));
    let mut g = ScopeGate::new(&s).unwrap();
    let own = key(&s);
    // ALLOW: its own namespace's 0x43 by key and range, and an insert-if-absent
    g.get::<NamespaceRoleBinding>(&own).unwrap();
    g.scan_of::<NamespaceRoleBinding>().unwrap();
    g.put(&own, &row(RoleBindingState::Active, 1), Some(None))
        .unwrap();
    // DENY: another namespace's 0x43, read or written
    let foreign = key(&rb_scope(3, Some(subject())));
    scope_violation(
        g.get::<NamespaceRoleBinding>(&foreign),
        "another namespace's 0x43 get",
    );
    scope_violation(
        g.put(&foreign, &row(RoleBindingState::Active, 1), Some(None)),
        "another namespace's 0x43 insert",
    );
}

#[test]
fn s47_5_role_binding_admin_revokes_only_active_to_revoked_at_generation_plus_one() {
    let s = rb_scope(2, None);
    let own = key(&s);
    // ALLOW: the row read Active at revision 5, written Revoked at generation + 1 by compare-and-set at 5
    let mut g = ScopeGate::new(&s).unwrap();
    g.read(&own, Some(&seen(row(RoleBindingState::Active, 3), 5)));
    g.put(&own, &row(RoleBindingState::Revoked, 4), Some(Some(5)))
        .unwrap();
    // DENY: a stale revision, a plain put, another generation, another field changed, and no read first
    let mut g = ScopeGate::new(&s).unwrap();
    g.read(&own, Some(&seen(row(RoleBindingState::Active, 3), 5)));
    let mut other_role = row(RoleBindingState::Revoked, 4);
    other_role.role_id = [[0; 14].as_slice(), &[0x01, 0x0B]].concat();
    for (v, expected, what) in [
        (
            row(RoleBindingState::Revoked, 4),
            Some(Some(6)),
            "stale revision",
        ),
        (row(RoleBindingState::Revoked, 4), None, "plain put"),
        (
            row(RoleBindingState::Revoked, 5),
            Some(Some(5)),
            "generation + 2",
        ),
        (
            row(RoleBindingState::Active, 4),
            Some(Some(5)),
            "overwrite Active",
        ),
        (other_role, Some(Some(5)), "role changed"),
    ] {
        scope_violation(g.put(&own, &v, expected), what);
    }
    let mut unread = ScopeGate::new(&s).unwrap();
    scope_violation(
        unread.put(&own, &row(RoleBindingState::Revoked, 4), Some(Some(5))),
        "a revoke without the row read",
    );
    // DENY: Revoked -> Active, and a delete
    let mut g = ScopeGate::new(&s).unwrap();
    g.read(&own, Some(&seen(row(RoleBindingState::Revoked, 4), 6)));
    scope_violation(
        g.put(&own, &row(RoleBindingState::Active, 5), Some(Some(6))),
        "Revoked -> Active",
    );
    scope_violation(g.delete::<NamespaceRoleBinding>(&own), "0x43 delete");
}

#[test]
fn s47_5_role_binding_admin_bumps_its_namespace_stripes_and_reads_only_its_principals() {
    let s = rb_scope(2, Some(subject()));
    let mut g = ScopeGate::new(&s).unwrap();
    // ALLOW: every namespace NsPolicy stripe, read and put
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
                policy_generation: 9,
            },
            None,
        )
        .unwrap();
    }
    // DENY: a bucket's stripe
    let bucket = PolicyStripeKey {
        scope: StripeScope::Bucket(BucketId::from_bytes([9; 16]).unwrap()),
        stripe: 0,
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(
            &bucket,
            &PolicyStripe {
                policy_generation: 9,
            },
            None,
        ),
        "a bucket's stripe",
    );
    // ALLOW: the actor's and the subject's 0x04 under the scope's tenant
    for p in [actor(), subject()] {
        let k = PrincipalKey {
            home: Some(tenant()),
            principal: p,
        }
        .encode(&s)
        .unwrap();
        g.get::<PrincipalRecord>(&k).unwrap();
    }
    // DENY: any other principal (not buildable under the scope), the subject under a revoke scope, and the 0xC0 rows
    let stranger = PrincipalKey {
        home: Some(tenant()),
        principal: PrincipalId::from_bytes([0x5C; 16]).unwrap(),
    };
    scope_violation(stranger.encode(&s).map(|_| ()), "another principal's 0x04");
    let revoke = rb_scope(2, None);
    scope_violation(
        PrincipalKey {
            home: Some(tenant()),
            principal: subject(),
        }
        .encode(&revoke)
        .map(|_| ()),
        "the subject's 0x04 under a revoke scope",
    );
    let c0 = crate::authority::NamespaceSecurityProfileKey { profile_version: 1 }
        .encode(&s)
        .unwrap();
    scope_violation(g.get::<NamespaceSecurityProfile>(&c0), "a 0xC0 get");
}

// (S4.18 B4 x S4.7 merge, XO check of 15 Nov) BackupPolicyAdmin (23) and RoleBindingAdmin (26) never reach each
// other's rows: 23 gets no 0x43 binding and no NsPolicy 0x05 stripe; 26 gets no 0xB0 policy and no 0x0E destination.
#[test]
fn s418_backup_policy_and_role_binding_scopes_never_cross() {
    use crate::authority::{BackupPolicyKey, DestinationKey};
    use crate::records::backup_policy::BackupPolicy;
    use crate::records::destination::Destination;
    use nv_stx_types::id::BackupPolicyId;
    let bp = MetadataScope::for_test_backup_policy_as(
        tenant(),
        ns(2),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        deadline(),
        actor(),
    );
    assert_eq!(bp.purpose(), ScopePurpose::BackupPolicyAdmin);
    let mut g = ScopeGate::new(&bp).unwrap();
    // ALLOW (the legitimate case still works): its own policy row
    let pol = |s: &MetadataScope| {
        BackupPolicyKey {
            policy: BackupPolicyId::from_bytes([0xB1; 16]).unwrap(),
        }
        .encode(s)
        .unwrap()
    };
    g.get::<BackupPolicy>(&pol(&bp)).unwrap();
    // DENY: 23 → 0x43 role bindings and the NsPolicy stripes
    let rb = key(&bp);
    scope_violation(g.get::<NamespaceRoleBinding>(&rb), "23: a 0x43 get");
    scope_violation(
        g.put::<NamespaceRoleBinding>(&rb, &row(RoleBindingState::Active, 1), Some(None)),
        "23: a 0x43 insert",
    );
    scope_violation(g.scan_of::<NamespaceRoleBinding>(), "23: a 0x43 range read");
    let stripe = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode(&bp)
    .unwrap();
    scope_violation(g.get::<PolicyStripe>(&stripe), "23: an NsPolicy stripe get");
    scope_violation(
        g.put(
            &stripe,
            &PolicyStripe {
                policy_generation: 9,
            },
            None,
        ),
        "23: an NsPolicy stripe put",
    );
    // DENY: 26 → 0xB0 policy and 0x0E destination
    let s = rb_scope(2, None);
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<NamespaceRoleBinding>(&key(&s)).unwrap();
    scope_violation(g.get::<BackupPolicy>(&pol(&s)), "26: a 0xB0 get");
    scope_violation(
        g.put::<BackupPolicy>(&pol(&s), &BackupPolicy::default(), Some(None)),
        "26: a 0xB0 insert",
    );
    let dst = DestinationKey {
        dest_id: [0xD5; 16],
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<Destination>(&dst), "26: a 0x0E get");
    scope_violation(
        g.put::<Destination>(&dst, &Destination::default(), Some(None)),
        "26: a 0x0E insert",
    );
}
