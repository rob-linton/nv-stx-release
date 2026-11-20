//! q143 PR 3 (SEAM-03 owners nv-stx and nv-stx5): the `BucketIntegrityAdmin` scope (purpose 36). One deny and one
//! allow per rule: its own namespace's BucketRecord `0x03` by point get and a compare-and-set rewrite only (no insert,
//! plain overwrite, range read or delete, no other namespace's); its namespace's bucket PolicyStripes by put, never the
//! namespace's; its actor's `0x0B` rows inserted only; its tenant's `0x01` and its actor's `0x04`, no other principal;
//! no `0xC0` or `0x43` row; and a grant of another operation builds no such scope.

use super::*;
use crate::authority::{BucketRecordKey, IdempotencyRecordKey, PolicyStripeKey, StripeScope};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::namespace_security_profile::NamespaceSecurityProfile;
use crate::records::policy_state::BucketRecord;
use crate::records::publication::PolicyStripe;
use crate::records::role_binding::NamespaceRoleBinding;
use nv_stx_types::id::{BucketId, CommitId, PrincipalId};

fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}
fn bi_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_bucket_integrity(
        tenant(),
        ns(n),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        deadline(),
        actor(),
    )
}
fn bucket() -> BucketId {
    BucketId::from_bytes([9; 16]).unwrap()
}
fn record_key(s: &MetadataScope) -> Vec<u8> {
    BucketRecordKey { bucket: bucket() }.encode(s).unwrap()
}
fn stripe() -> PolicyStripe {
    PolicyStripe {
        policy_generation: 9,
    }
}

#[test]
fn q143_bucket_integrity_admin_rewrites_its_own_bucket_record_only_by_compare_and_set() {
    let s = bi_scope(2);
    assert_eq!(s.purpose(), ScopePurpose::BucketIntegrityAdmin);
    let mut g = ScopeGate::new(&s).unwrap();
    let own = record_key(&s);
    // ALLOW: a point get and a compare-and-set at the revision read
    g.get::<BucketRecord>(&own).unwrap();
    g.put(&own, &BucketRecord::default(), Some(Some(4)))
        .unwrap();
    // DENY: an insert, a plain overwrite, a range read, a delete
    scope_violation(
        g.put(&own, &BucketRecord::default(), Some(None)),
        "a 0x03 insert",
    );
    scope_violation(
        g.put(&own, &BucketRecord::default(), None),
        "a 0x03 plain put",
    );
    scope_violation(g.scan_of::<BucketRecord>(), "a 0x03 range read");
    scope_violation(g.delete::<BucketRecord>(&own), "a 0x03 delete");
    // DENY: another namespace's record, read or written
    let foreign = record_key(&bi_scope(3));
    scope_violation(
        g.get::<BucketRecord>(&foreign),
        "another namespace's 0x03 get",
    );
    scope_violation(
        g.put(&foreign, &BucketRecord::default(), Some(Some(4))),
        "another namespace's 0x03 write",
    );
}

#[test]
fn q143_bucket_integrity_admin_puts_bucket_stripes_never_the_namespaces() {
    let s = bi_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    // ALLOW: a bucket's stripe
    let bucket_stripe = PolicyStripeKey {
        scope: StripeScope::Bucket(bucket()),
        stripe: 3,
    }
    .encode(&s)
    .unwrap();
    g.put(&bucket_stripe, &stripe(), None).unwrap();
    // DENY: the namespace's stripe, written or read; another namespace's bucket stripe
    let ns_stripe = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.put(&ns_stripe, &stripe(), None), "an NsPolicy stripe put");
    scope_violation(g.get::<PolicyStripe>(&bucket_stripe), "a stripe get");
    let foreign = PolicyStripeKey {
        scope: StripeScope::Bucket(bucket()),
        stripe: 3,
    }
    .encode(&bi_scope(3))
    .unwrap();
    scope_violation(
        g.put(&foreign, &stripe(), None),
        "another namespace's bucket stripe",
    );
}

#[test]
fn q143_bucket_integrity_admin_reaches_its_owner_rows_and_own_idempotency_only() {
    let s = bi_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    // ALLOW: the owner check's two rows, and the actor's own 0x0B record inserted
    let t = TenantRecordKey { tenant: tenant() }.encode(&s).unwrap();
    g.get::<crate::records::tenant_record::TenantRecord>(&t)
        .unwrap();
    let p = PrincipalKey {
        home: Some(tenant()),
        principal: actor(),
    }
    .encode(&s)
    .unwrap();
    g.get::<PrincipalRecord>(&p).unwrap();
    let idem = IdempotencyRecordKey {
        actor_id: *actor().as_bytes(),
        idem_key: "0123456789abcdef".into(),
    }
    .encode(&s)
    .unwrap();
    g.get::<IdempotencyRecord>(&idem).unwrap();
    g.put(&idem, &IdempotencyRecord::default(), Some(None))
        .unwrap();
    // DENY: an idempotency overwrite, another principal, the 0xC0 and 0x43 rows
    scope_violation(
        g.put(&idem, &IdempotencyRecord::default(), None),
        "a 0x0B overwrite",
    );
    let stranger = PrincipalKey {
        home: Some(tenant()),
        principal: PrincipalId::from_bytes([0x5C; 16]).unwrap(),
    };
    scope_violation(stranger.encode(&s).map(|_| ()), "another principal's 0x04");
    let c0 = crate::authority::NamespaceSecurityProfileKey { profile_version: 1 }
        .encode(&s)
        .unwrap();
    scope_violation(g.get::<NamespaceSecurityProfile>(&c0), "a 0xC0 get");
    scope_violation(g.scan_of::<NamespaceRoleBinding>(), "a 0x43 range read");
}
