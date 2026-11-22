//! (S4.10a) BucketEncryptionProfile `0xC1` (SEAM-02 INV-DM-13): a bucket's encryption profile is written once, by its
//! CreateBucket, and never updated. ALLOW: a `BucketAdmin` scope of CreateBucket inserts it (expected absent). DENY:
//! that scope's plain put and compare-and-set; every other `BucketAdmin` operation, `ObjectIo` and `Management` scope.

use super::*;
use crate::authority::{BucketEncryptionProfileKey, OP_DELETE_BUCKET, OP_PUT_BUCKET_VERSIONING};
use nv_stx_types::context::OperationCode;
use nv_stx_types::generation::{PolicyGeneration, ProfileVersion};
use nv_stx_types::id::{BucketEncryptionProfileId, BucketId, CommitId, SecurityDomainId};
use nv_stx_types::profile::{BucketEncryptionProfile, EncryptionMode};
use nv_stx_types::scope::NamespaceScope;

fn paired(op: OperationCode) -> MetadataScope {
    MetadataScope::for_test_paired(
        ScopePurpose::BucketAdmin,
        Some(op),
        tenant(),
        ns(2),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        deadline(),
    )
}

fn bucket() -> BucketId {
    BucketId::from_bytes([9; 16]).unwrap()
}

fn profile() -> BucketEncryptionProfile {
    BucketEncryptionProfile::create(
        BucketEncryptionProfileId::from_bytes([0x40; 16]).unwrap(),
        NamespaceScope {
            tenant: tenant(),
            namespace: ns(2),
        },
        bucket(),
        EncryptionMode::None,
        SecurityDomainId::from_bytes([0x41; 16]).unwrap(),
        (
            ProfileVersion::new(1).unwrap(),
            PolicyGeneration::new(1).unwrap(),
        ),
    )
}

#[test]
fn s410a_only_a_create_bucket_scope_inserts_a_bucket_encryption_profile() {
    let create = paired(OP_CREATE_BUCKET);
    let key = BucketEncryptionProfileKey { bucket: bucket() }
        .encode(&create)
        .unwrap();
    let mut g = ScopeGate::new(&create).unwrap();
    // ALLOW: the create's insert-if-absent
    g.put(&key, &profile(), Some(None)).unwrap();
    // DENY: an overwrite, plain or by compare-and-set, is an update
    scope_violation(g.put(&key, &profile(), None), "a 0xC1 plain put");
    scope_violation(
        g.put(&key, &profile(), Some(Some(1))),
        "a 0xC1 compare-and-set",
    );
    // DENY: no other scope writes it, not even insert-if-absent
    for s in [
        paired(OP_PUT_BUCKET_VERSIONING),
        paired(OP_DELETE_BUCKET),
        scope(ScopePurpose::ObjectIo, 2),
        scope(ScopePurpose::Management, 2),
    ] {
        let key = BucketEncryptionProfileKey { bucket: bucket() }
            .encode(&s)
            .unwrap();
        let mut g = ScopeGate::new(&s).unwrap();
        scope_violation(
            g.put(&key, &profile(), Some(None)),
            &format!("a 0xC1 insert under {:?} {:?}", s.purpose(), s.operation()),
        );
    }
}
