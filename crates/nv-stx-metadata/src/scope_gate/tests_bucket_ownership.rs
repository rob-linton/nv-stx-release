//! S4.19 T3 (the XO's ruling (b) and nv-stx5's SEAM-03 conditions C1-C6 of 18 November 2026): the
//! `BucketOwnershipAdmin` scope (purpose 40). One deny and one allow per rule: its one bucket's 0x03 and 0x02 rows, moved
//! only by a compare-and-set from the row it read that changes the owner to its target (and the record's policy
//! generation by one); its bucket's policy stripes, never the namespace's or another bucket's; its target's principal
//! mirror read only; the namespace's 0x43 read only; its tenant's 0x01, its actor's and its target's 0x04, no other
//! principal; no delete, no insert, no marker.

use super::*;
use crate::authority::{
    BucketNameKey, NamespaceRoleBindingKey, PolicyStripeKey, PrincipalMirrorKey, STRIPES,
    StripeScope,
};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::policy_state::{BucketNameEntry, BucketState, Versioning};
use crate::records::principal_mirror::PrincipalMirror;
use crate::records::publication::PolicyStripe;
use crate::records::role_binding::NamespaceRoleBinding;
use nv_stx_types::canon::Cbe as _;
use nv_stx_types::generation::{BucketGeneration, PipelineGeneration};
use nv_stx_types::id::{
    BucketEncryptionProfileId, BucketId, CommitId, PrincipalId, RoleBindingId, SecurityDomainId,
};
use nv_stx_types::profile::Selection;
use nv_stx_types::{BucketContext, BucketEncryptionSummary, EncryptionSummary};

const BUCKET: [u8; 16] = [0x3B; 16];
const OWNER: [u8; 16] = [0x5A; 16];
const TARGET: [u8; 16] = [0x5B; 16];
const PROFILE: [u8; 16] = [0x0E; 16];

fn bo_scope(n: u8, bucket: [u8; 16]) -> MetadataScope {
    MetadataScope::for_test_bucket_ownership_admin(
        tenant(),
        ns(n),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        deadline(),
        PrincipalId::from_bytes(OWNER).unwrap(),
        PrincipalId::from_bytes(TARGET).unwrap(),
        BucketId::from_bytes(bucket).unwrap(),
    )
}

fn record_key(s: &MetadataScope, bucket: [u8; 16]) -> Vec<u8> {
    BucketRecordKey {
        bucket: BucketId::from_bytes(bucket).unwrap(),
    }
    .encode(s)
    .unwrap()
}

fn name_key(s: &MetadataScope) -> Vec<u8> {
    BucketNameKey {
        name: b"photos".to_vec(),
    }
    .encode(s)
    .unwrap()
}

fn record(owner: [u8; 16], policy_generation: u64) -> BucketRecord {
    BucketRecord {
        bucket_id: BUCKET.to_vec(),
        name: b"photos".to_vec(),
        owner_principal: owner.to_vec(),
        created_at_ns: 1_793_000_000_000_000_000,
        versioning: Versioning::Unversioned as i32,
        encryption_profile: PROFILE.to_vec(),
        pipeline_generation: 1,
        bucket_policy_generation: policy_generation,
        state: BucketState::Active as i32,
        // q143 PR 3's BucketRecord field 12; a transfer never touches it
        require_whole_sha256: false,
        context: BucketContext {
            bucket: BucketId::from_bytes(BUCKET).unwrap(),
            bucket_generation: BucketGeneration::new(1).unwrap(),
            pipeline_generation: PipelineGeneration::new(1).unwrap(),
            deduplication: Selection::None,
            compression: Selection::None,
            encryption: BucketEncryptionSummary {
                id: BucketEncryptionProfileId::from_bytes(PROFILE).unwrap(),
                mode: EncryptionSummary::None,
                security_domain: SecurityDomainId::from_bytes([0x0C; 16]).unwrap(),
            },
        }
        .to_cbe_vec(),
        folders_ever: false,
        provider_attachment: Vec::new(),
    }
}

fn entry(owner: [u8; 16]) -> BucketNameEntry {
    BucketNameEntry {
        bucket_id: BUCKET.to_vec(),
        owner_principal: owner.to_vec(),
        generation: 1,
        encryption_profile: PROFILE.to_vec(),
    }
}

fn seen<R>(record: R, revision: u64) -> Versioned<R> {
    Versioned { record, revision }
}

fn stripe_key(s: &MetadataScope, scope: StripeScope, stripe: u16) -> Vec<u8> {
    PolicyStripeKey { scope, stripe }.encode(s).unwrap()
}

/// ALLOW: its bucket's 0x03 by key, its bucket's S stripes, its target's mirror (get). DENY: another bucket's 0x03 or
/// stripes, another namespace's 0x03, the namespace stripes, another principal's mirror, a write of its target's mirror.
#[test]
fn s419_t3_bucket_ownership_admin_reaches_only_its_buckets_rows_and_its_targets_mirror() {
    let s = bo_scope(2, BUCKET);
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<BucketRecord>(&record_key(&s, BUCKET)).unwrap();
    g.get::<BucketNameEntry>(&name_key(&s)).unwrap();
    let own = BucketId::from_bytes(BUCKET).unwrap();
    for stripe in 0..STRIPES {
        let k = stripe_key(&s, StripeScope::Bucket(own), stripe);
        g.get::<PolicyStripe>(&k).unwrap();
        g.put(
            &k,
            &PolicyStripe {
                policy_generation: 2,
            },
            None,
        )
        .unwrap();
    }
    let mirror = PrincipalMirrorKey {
        principal: PrincipalId::from_bytes(TARGET).unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.get::<PrincipalMirror>(&mirror).unwrap();
    scope_violation(
        g.put(
            &mirror,
            &PolicyStripe {
                policy_generation: 9,
            },
            None,
        ),
        "a write of the target's mirror",
    );
    let other = PrincipalMirrorKey {
        principal: PrincipalId::from_bytes([0x5C; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.get::<PrincipalMirror>(&other),
        "another principal's mirror",
    );
    scope_violation(
        g.get::<BucketRecord>(&record_key(&s, [0x3C; 16])),
        "another bucket's 0x03",
    );
    let other_bucket = BucketId::from_bytes([0x3C; 16]).unwrap();
    scope_violation(
        g.get::<PolicyStripe>(&stripe_key(&s, StripeScope::Bucket(other_bucket), 0)),
        "another bucket's stripe",
    );
    scope_violation(
        g.put(
            &stripe_key(&s, StripeScope::Namespace, 0),
            &PolicyStripe {
                policy_generation: 2,
            },
            None,
        ),
        "a namespace stripe",
    );
    let foreign = record_key(&bo_scope(3, BUCKET), BUCKET);
    scope_violation(g.get::<BucketRecord>(&foreign), "another namespace's 0x03");
}

/// ALLOW: the 0x03 and 0x02 rows it read, moved by compare-and-set at their revisions to the target owner (the record at
/// policy generation + 1). DENY: an insert, a plain put, another revision, an owner other than the target, the policy
/// generation not advanced by exactly one, any other field changed, a row it did not read, a delete.
#[test]
fn s419_t3_bucket_ownership_admin_moves_only_the_owner_by_compare_and_set() {
    let s = bo_scope(2, BUCKET);
    let mut g = ScopeGate::new(&s).unwrap();
    let rk = record_key(&s, BUCKET);
    let nk = name_key(&s);
    // DENY: a row this transaction never read
    scope_violation(
        g.put(&rk, &record(TARGET, 8), Some(Some(4))),
        "an unread 0x03",
    );
    g.read(&rk, Some(&seen(record(OWNER, 7), 4)));
    g.read(&nk, Some(&seen(entry(OWNER), 9)));
    for (bad, what) in [
        (g.put(&rk, &record(TARGET, 8), Some(None)), "an insert"),
        (g.put(&rk, &record(TARGET, 8), None), "a plain put"),
        (
            g.put(&rk, &record(TARGET, 8), Some(Some(5))),
            "another revision",
        ),
        (
            g.put(&rk, &record([0x5C; 16], 8), Some(Some(4))),
            "another owner",
        ),
        (
            g.put(&rk, &record(TARGET, 7), Some(Some(4))),
            "generation unchanged",
        ),
        (
            g.put(&rk, &record(TARGET, 9), Some(Some(4))),
            "generation + 2",
        ),
    ] {
        scope_violation(bad, what);
    }
    let mut renamed = record(TARGET, 8);
    renamed.versioning = Versioning::Enabled as i32;
    scope_violation(g.put(&rk, &renamed, Some(Some(4))), "another field");
    let mut bumped = entry(TARGET);
    bumped.generation = 2;
    scope_violation(g.put(&nk, &bumped, Some(Some(9))), "the bucket generation");
    scope_violation(g.put(&nk, &entry(TARGET), Some(None)), "a 0x02 insert");
    scope_violation(g.delete::<BucketRecord>(&rk), "a 0x03 delete");
    scope_violation(g.delete::<BucketNameEntry>(&nk), "a 0x02 delete");
    // ALLOW: exactly the owner move of each
    g.put(&rk, &record(TARGET, 8), Some(Some(4))).unwrap();
    g.put(&nk, &entry(TARGET), Some(Some(9))).unwrap();
}

/// ALLOW: the namespace's 0x43 by key and range, its tenant's 0x01, its actor's and its target's 0x04. DENY: a 0x43
/// write, another principal's 0x04, any marker, the unchecked operations, a scope of another purpose's grant shape
/// (no bucket).
#[test]
fn s419_t3_bucket_ownership_admin_reads_role_bindings_and_its_principals_only() {
    let s = bo_scope(2, BUCKET);
    let mut g = ScopeGate::new(&s).unwrap();
    let rb = NamespaceRoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.get::<NamespaceRoleBinding>(&rb).unwrap();
    g.scan_of::<NamespaceRoleBinding>().unwrap();
    scope_violation(
        g.put(&rb, &NamespaceRoleBinding::default(), Some(None)),
        "a 0x43 write",
    );
    let tk = crate::authority::TenantRecordKey { tenant: tenant() }
        .encode(&s)
        .unwrap();
    g.get::<crate::records::tenant_record::TenantRecord>(&tk)
        .unwrap();
    for p in [OWNER, TARGET] {
        let k = PrincipalKey {
            home: Some(tenant()),
            principal: PrincipalId::from_bytes(p).unwrap(),
        }
        .encode(&s)
        .unwrap();
        g.get::<PrincipalRecord>(&k).unwrap();
    }
    let stranger = PrincipalKey {
        home: Some(tenant()),
        principal: PrincipalId::from_bytes([0x5C; 16]).unwrap(),
    }
    .encode(&s);
    assert!(
        stranger.is_err(),
        "another principal's 0x04 key never forms"
    );
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
    let grant_shaped = MetadataScope::for_grant_test(
        tenant(),
        ns(2),
        ScopePurpose::BucketOwnershipAdmin,
        None,
        deadline(),
    );
    scope_violation(
        ScopeGate::new(&grant_shaped).map(|_| ()),
        "a transfer scope with no bucket or target",
    );
}

/// (S4.19 PR-B) ALLOW: a point get of any of its own bucket's counter shards (any dimension, any shard number), and the
/// 0x03 / 0x61 range reads of its namespace. DENY: a point get of another bucket's shard, and any 0x61 write (no fence,
/// no level is written by a transfer).
#[test]
fn s419_prb_bucket_ownership_admin_reads_its_buckets_counter_shards_and_writes_none() {
    use crate::authority::UsageCounterShardKey;
    use crate::records::quota::UsageCounterShard;
    let s = bo_scope(2, BUCKET);
    let mut g = ScopeGate::new(&s).unwrap();
    let shard = |b: [u8; 16], dimension: u16, shard: u16| {
        UsageCounterShardKey::bucket(BucketId::from_bytes(b).unwrap(), dimension, shard)
            .encode(&s)
            .unwrap()
    };
    for (d, n) in [(4, 0), (4, 7), (4, 63), (1, 0)] {
        g.get::<UsageCounterShard>(&shard(BUCKET, d, n)).unwrap();
    }
    g.scan_of::<UsageCounterShard>().unwrap();
    g.scan_of::<BucketRecord>().unwrap();
    scope_violation(
        g.get::<UsageCounterShard>(&shard([0x3C; 16], 4, 0)),
        "another bucket's shard",
    );
    scope_violation(
        g.put(&shard(BUCKET, 4, 0), &UsageCounterShard::default(), None),
        "a shard write",
    );
}
