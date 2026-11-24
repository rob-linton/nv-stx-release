//! (S2.7 task 3; nv-stx5's SEAM-03 ruling of 14 November 2026, conditions 1-5) The `BindingAdmin` gate: one deny test
//! per condition, one other-family deny, and the allow path a binding create walks (head row, binding row, bucket
//! record, own idempotency record, partition-0 outbox). The table half is `BINDING_ADMIN_ALLOWS` in the parent module.

use super::*;
use crate::authority::{
    IdempotencyRecordKey, OutboxEventKey, OutboxPartitionHeadKey, PluginBindingKey, ScopedRange,
};
use crate::records::idempotency::IdempotencyRecord;
use crate::records::outbox::{OutboxEvent, OutboxPartitionHead};
use crate::records::plugin_binding::{BindingSetHead, PluginBinding};
use crate::records::policy_state::BucketRecord;
use nv_stx_types::id::{BindingId, BucketId, CommitId, OutboxEventId, PrincipalId};

const ACTOR: [u8; 16] = [0xA1; 16];

fn bucket(n: u8) -> BucketId {
    BucketId::from_bytes([n; 16]).unwrap()
}
fn binding_scope_at(d: Deadline) -> MetadataScope {
    MetadataScope::for_test_binding_admin(
        tenant(),
        ns(2),
        bucket(3),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        d,
        PrincipalId::from_bytes(ACTOR).unwrap(),
    )
}
fn binding_scope() -> MetadataScope {
    binding_scope_at(deadline())
}
fn row(s: &MetadataScope, b: u8, generation: u64) -> Vec<u8> {
    PluginBindingKey::binding(
        bucket(b),
        BindingId::from_bytes([7; 16]).unwrap(),
        generation,
    )
    .unwrap()
    .encode(s)
    .unwrap()
}
fn head(s: &MetadataScope, b: u8) -> Vec<u8> {
    PluginBindingKey::head(bucket(b)).encode(s).unwrap()
}
fn idem(s: &MetadataScope, actor: [u8; 16]) -> Vec<u8> {
    IdempotencyRecordKey {
        actor_id: actor,
        idem_key: "create-key-00001".into(),
    }
    .encode(s)
    .unwrap()
}
fn event(s: &MetadataScope, partition: u16) -> Vec<u8> {
    OutboxEventKey {
        partition,
        commit_order: 1,
        event: OutboxEventId::from_bytes([9; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}

/// ALLOW: the reads and writes one binding create makes, under its own bucket, actor and partition 0. The head row
/// is read, put and (for an enable or disable) the binding row deleted; the binding rows are range-read inside the
/// bucket's prefix.
#[test]
fn s27_a_binding_admin_scope_reaches_its_own_bucket_actor_and_partition() {
    let s = binding_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<BucketRecord>(&BucketRecordKey { bucket: bucket(3) }.encode(&s).unwrap())
        .unwrap();
    g.get::<BindingSetHead>(&head(&s, 3)).unwrap();
    g.put(&head(&s, 3), &BindingSetHead::default(), None)
        .unwrap();
    g.get::<PluginBinding>(&row(&s, 3, 1)).unwrap();
    g.put(&row(&s, 3, 2), &PluginBinding::default(), Some(None))
        .unwrap();
    g.delete::<PluginBinding>(&row(&s, 3, 1)).unwrap();
    let in_bucket = ScopedRange::<PluginBinding>::lead(&bucket(3))
        .bounds(&s)
        .unwrap();
    g.scan_range::<PluginBinding>(&in_bucket).unwrap();
    let after_head = ScopedRange::<PluginBinding>::lead(&bucket(3))
        .after(PluginBindingKey::head(bucket(3)))
        .bounds(&s)
        .unwrap();
    g.scan_range::<PluginBinding>(&after_head).unwrap();
    g.get::<IdempotencyRecord>(&idem(&s, ACTOR)).unwrap();
    g.put(&idem(&s, ACTOR), &IdempotencyRecord::default(), Some(None))
        .unwrap();
    g.put(&event(&s, 0), &OutboxEvent::default(), Some(None))
        .unwrap();
    let ph = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    g.get::<OutboxPartitionHead>(&ph).unwrap();
    g.put(&ph, &OutboxPartitionHead::default(), Some(Some(4)))
        .unwrap();
}

/// DENY condition 1: another bucket's binding rows and head row (get, put, delete), a range over the whole family or
/// another bucket, and a range read with no bounds.
#[test]
fn s27_binding_admin_refuses_another_buckets_binding_rows() {
    let s = binding_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(g.get::<PluginBinding>(&row(&s, 4, 1)), "other bucket get");
    scope_violation(g.get::<BindingSetHead>(&head(&s, 4)), "other head get");
    scope_violation(
        g.put(&head(&s, 4), &BindingSetHead::default(), None),
        "other head put",
    );
    scope_violation(
        g.put(&row(&s, 4, 1), &PluginBinding::default(), Some(None)),
        "other bucket put",
    );
    scope_violation(
        g.delete::<PluginBinding>(&row(&s, 4, 1)),
        "other bucket delete",
    );
    let family = ScopedRange::<PluginBinding>::family().bounds(&s).unwrap();
    scope_violation(g.scan_range::<PluginBinding>(&family), "whole-family range");
    let other = ScopedRange::<PluginBinding>::lead(&bucket(4))
        .bounds(&s)
        .unwrap();
    scope_violation(g.scan_range::<PluginBinding>(&other), "other bucket range");
    scope_violation(g.scan_of::<PluginBinding>(), "a range read without bounds");
    scope_violation(g.scan(0x80), "a named range read");
}

/// DENY condition 2: another actor's idempotency record, and an insert-if-absent that is not (a plain put, a
/// compare-and-set on a revision: onto an existing row).
#[test]
fn s27_binding_admin_refuses_another_actors_idempotency_and_overwrites() {
    let s = binding_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(
        g.get::<IdempotencyRecord>(&idem(&s, [0xB2; 16])),
        "other actor get",
    );
    scope_violation(
        g.put(
            &idem(&s, [0xB2; 16]),
            &IdempotencyRecord::default(),
            Some(None),
        ),
        "other actor put",
    );
    scope_violation(
        g.put(&idem(&s, ACTOR), &IdempotencyRecord::default(), None),
        "plain put (overwrite)",
    );
    scope_violation(
        g.put(
            &idem(&s, ACTOR),
            &IdempotencyRecord::default(),
            Some(Some(3)),
        ),
        "insert onto an existing row",
    );
}

/// DENY condition 3: another bucket's record, and any write of the grant bucket's record.
#[test]
fn s27_binding_admin_reads_only_its_own_bucket_record() {
    let s = binding_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    let other = BucketRecordKey { bucket: bucket(4) }.encode(&s).unwrap();
    scope_violation(g.get::<BucketRecord>(&other), "other bucket record");
    let own = BucketRecordKey { bucket: bucket(3) }.encode(&s).unwrap();
    scope_violation(
        g.put(&own, &BucketRecord::default(), None),
        "bucket record write",
    );
    scope_violation(g.delete::<BucketRecord>(&own), "bucket record delete");
}

/// DENY condition 4: another outbox partition, an event overwrite, a head put that is not a compare-and-set, and no
/// marker (the commit is self-marked).
#[test]
fn s27_binding_admin_appends_only_to_partition_zero() {
    let s = binding_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(
        g.put(&event(&s, 5), &OutboxEvent::default(), Some(None)),
        "partition 5 event",
    );
    scope_violation(
        g.put(&event(&s, 0), &OutboxEvent::default(), None),
        "event overwrite",
    );
    let ph = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    scope_violation(
        g.put(&ph, &OutboxPartitionHead::default(), None),
        "head plain put",
    );
    let ph5 = OutboxPartitionHeadKey { partition: 5 }.encode(&s).unwrap();
    scope_violation(g.get::<OutboxPartitionHead>(&ph5), "partition 5 head");
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
}

/// DENY condition 5: a scope whose deadline has passed reaches nothing, not even its own rows.
#[test]
fn s27_binding_admin_refuses_every_call_past_its_deadline() {
    let spent = Deadline::after(Instant::now(), Duration::ZERO);
    std::thread::sleep(Duration::from_millis(2));
    let s = binding_scope_at(spent);
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(g.get::<BindingSetHead>(&head(&s, 3)), "own head get");
    scope_violation(
        g.put(&head(&s, 3), &BindingSetHead::default(), None),
        "own head put",
    );
    scope_violation(g.delete::<PluginBinding>(&row(&s, 3, 1)), "own row delete");
    let in_bucket = ScopedRange::<PluginBinding>::lead(&bucket(3))
        .bounds(&s)
        .unwrap();
    scope_violation(g.scan_range::<PluginBinding>(&in_bucket), "own range");
    // PRESERVE: the same calls with a live deadline pass
    let live = binding_scope();
    ScopeGate::new(&live)
        .unwrap()
        .get::<BindingSetHead>(&head(&live, 3))
        .unwrap();
}

/// nv-stx5's item 3. ALLOW: a point get of an installation of the scope's own tenant, its key built by the codec from
/// the scope. DENY: another tenant's installation key (written out by hand: `01 20 01 ‖ tenant ‖ 07 ‖ id`), a key with
/// a trailing byte, a write and a range read of `0x07`, and the key codec under any other purpose.
#[test]
fn s27_binding_admin_reads_one_installation_of_its_own_tenant() {
    use crate::authority::TenantInstallationKey;
    use crate::records::tenant_installation::TenantInstallation;
    let s = binding_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    let install = nv_stx_types::id::InstallationId::from_bytes([0x42; 16]).unwrap();
    let own = TenantInstallationKey { install }.encode(&s).unwrap();
    g.get::<TenantInstallation>(&own).unwrap();
    let hand = |tenant: [u8; 16]| {
        let mut k = vec![0x01, 0x20, 0x01];
        k.extend_from_slice(&tenant);
        k.push(0x07);
        k.extend_from_slice(&[0x42; 16]);
        k
    };
    // harness: the hand-written form of the own key is the codec's
    assert_eq!(hand(*tenant().as_bytes()), own);
    scope_violation(
        g.get::<TenantInstallation>(&hand([9; 16])),
        "another tenant's installation",
    );
    let mut longer = own.clone();
    longer.push(0);
    scope_violation(g.get::<TenantInstallation>(&longer), "a trailing byte");
    scope_violation(
        g.put(&own, &TenantInstallation::default(), Some(None)),
        "an installation write",
    );
    scope_violation(g.scan_of::<TenantInstallation>(), "an installation range");
    let other = scope(ScopePurpose::BucketAdmin, 2);
    assert_eq!(
        TenantInstallationKey { install }
            .encode(&other)
            .unwrap_err()
            .code(),
        md::MD_SCOPE_VIOLATION
    );
}

/// S3.5 (b). ALLOW: a point get of one DestinationGrant 0x44 row of the scope's own namespace, its key built by the
/// codec from the scope. DENY: the same grant ID under another namespace's header (the codec's key under a scope of
/// namespace 9), a key with a trailing byte, a grant write, a grant delete and a grant range read.
#[test]
fn s35b_binding_admin_reads_one_destination_grant_of_its_own_namespace() {
    use crate::authority::DestinationGrantKey;
    use crate::records::destination_grant::DestinationGrant;
    let s = binding_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    let grant = nv_stx_types::id::DestinationGrantId::from_bytes([0x6D; 16]).unwrap();
    let own = DestinationGrantKey { grant }.encode(&s).unwrap();
    g.get::<DestinationGrant>(&own).unwrap();
    // another namespace's key of the same grant
    let foreign = DestinationGrantKey { grant }
        .encode(&scope(ScopePurpose::ObjectIo, 9))
        .unwrap();
    assert_ne!(foreign, own, "harness: the two namespaces' keys differ");
    scope_violation(
        g.get::<DestinationGrant>(&foreign),
        "another namespace's grant",
    );
    let mut longer = own.clone();
    longer.push(0);
    scope_violation(g.get::<DestinationGrant>(&longer), "a trailing byte");
    scope_violation(
        g.put(&own, &DestinationGrant::default(), Some(None)),
        "a grant write",
    );
    scope_violation(g.delete::<DestinationGrant>(&own), "a grant delete");
    scope_violation(g.scan_of::<DestinationGrant>(), "a grant range");
}

/// CT-AUZ-34 (the SEAM-16 owner's claim-at-bind ruling). ALLOW: the one 0x44 write a BindingAdmin gate admits is the
/// claim of the unclaimed, Active row this transaction read: the same row naming one binding at binding generation 1,
/// generation + 1, by compare-and-set at the revision read. DENY: a write with no read first; a stale or absent
/// revision; a claim of a row already naming a binding (first claim wins, never re-claimed); a revoked row; a claim
/// that changes anything else (the bucket, the state, the generation step); an all-zero binding.
#[test]
fn ct_auz_34_binding_admin_writes_a_grant_only_as_its_first_claim() {
    use crate::authority::DestinationGrantKey;
    use crate::records::destination_grant::{ACTION_DERIVED_CREATE, DestinationGrant, GrantState};
    let s = binding_scope();
    let grant = nv_stx_types::id::DestinationGrantId::from_bytes([0x6D; 16]).unwrap();
    let own = DestinationGrantKey { grant }.encode(&s).unwrap();
    let unclaimed = DestinationGrant {
        grant_id: vec![0x6D; 16],
        bucket: vec![0x31; 16],
        release_digest: vec![0xD1; 32],
        binding_id: Vec::new(),
        binding_generation: 0,
        actions: vec![ACTION_DERIVED_CREATE.into()],
        granted_by: vec![0x08; 16],
        created_ms: 1_000,
        expires_at_ms: 0,
        generation: 1,
        state: u32::from(GrantState::Active.code()),
        revoked_ms: 0,
        // (S3.9 1b) issued for the scope's bucket as its source, to the scope's actor
        source_bucket: vec![3; 16],
        grantee: ACTOR.to_vec(),
    };
    let claim = |g: &DestinationGrant, binding: [u8; 16]| DestinationGrant {
        binding_id: binding.to_vec(),
        binding_generation: 1,
        generation: g.generation + 1,
        ..g.clone()
    };
    let read = |row: &DestinationGrant| {
        let mut g = ScopeGate::new(&s).unwrap();
        g.get::<DestinationGrant>(&own).unwrap();
        g.read::<DestinationGrant>(
            &own,
            Some(&Versioned {
                record: row.clone(),
                revision: 4,
            }),
        );
        g
    };
    // ALLOW
    let mut g = read(&unclaimed);
    g.put(&own, &claim(&unclaimed, [0xB1; 16]), Some(Some(4)))
        .unwrap();
    // DENY: no read first
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(
        g.put(&own, &claim(&unclaimed, [0xB1; 16]), Some(Some(4))),
        "a claim with no read",
    );
    // DENY: a stale revision, an insert, a plain put
    for expected in [Some(Some(3)), Some(None), None] {
        let mut g = read(&unclaimed);
        scope_violation(
            g.put(&own, &claim(&unclaimed, [0xB1; 16]), expected),
            "another revision",
        );
    }
    // DENY: already claimed (by another binding, or the same one again)
    let taken = claim(&unclaimed, [0xB1; 16]);
    for binding in [[0xB2; 16], [0xB1; 16]] {
        let mut g = read(&taken);
        scope_violation(
            g.put(&own, &claim(&taken, binding), Some(Some(4))),
            "a second claim",
        );
    }
    // DENY: a revoked row
    let revoked = DestinationGrant {
        state: u32::from(GrantState::Revoked.code()),
        revoked_ms: 2_000,
        generation: 2,
        ..unclaimed.clone()
    };
    let mut g = read(&revoked);
    scope_violation(
        g.put(&own, &claim(&revoked, [0xB1; 16]), Some(Some(4))),
        "a revoked grant",
    );
    // DENY: anything else changed, or an all-zero binding
    let moved = DestinationGrant {
        bucket: vec![0x32; 16],
        ..claim(&unclaimed, [0xB1; 16])
    };
    let skipped = DestinationGrant {
        generation: 3,
        ..claim(&unclaimed, [0xB1; 16])
    };
    for (bad, why) in [
        (moved, "another bucket"),
        (skipped, "a generation jump"),
        (claim(&unclaimed, [0; 16]), "an all-zero binding"),
    ] {
        let mut g = read(&unclaimed);
        scope_violation(g.put(&own, &bad, Some(Some(4))), why);
    }
}

/// CT-AUZ-34 1a (nv-stx7's live-grantee rule): a BindingAdmin scope point-reads exactly its own actor's principal
/// mirror (the claim's liveness read). DENY: another principal's mirror, another stripe of the namespace, and a range
/// read of the stripes.
#[test]
fn ct_auz_34_binding_admin_reads_only_its_own_actors_principal_mirror() {
    use crate::authority::{PolicyStripeKey, PrincipalMirrorKey, StripeScope};
    use crate::records::principal_mirror::PrincipalMirror;
    let s = binding_scope();
    let g = ScopeGate::new(&s).unwrap();
    let own = PrincipalMirrorKey {
        principal: PrincipalId::from_bytes(ACTOR).unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.get::<PrincipalMirror>(&own).unwrap();
    let other = PrincipalMirrorKey {
        principal: PrincipalId::from_bytes([0xA2; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.get::<PrincipalMirror>(&other),
        "another principal's mirror",
    );
    let stripe = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.get::<crate::records::publication::PolicyStripe>(&stripe),
        "the namespace policy stripe",
    );
    scope_violation(g.scan(FAMILY_POLICY_STRIPE), "a stripe range read");
}

/// DENY other families: an object version, a job, a namespace profile, and a BindingAdmin scope with no bucket (the
/// table's grant-test form) names no binding row at all.
#[test]
fn s27_binding_admin_refuses_other_families_and_a_bucketless_scope() {
    let s = binding_scope();
    let g = ScopeGate::new(&s).unwrap();
    let job = JobKey { job: job_id() }.encode(&s).unwrap();
    scope_violation(g.get::<Job>(&job), "Job");
    scope_violation(g.scan_of::<ObjectVersion>(), "0x11 range");
    let bucketless = scope(ScopePurpose::BindingAdmin, 2);
    let g = ScopeGate::new(&bucketless).unwrap();
    scope_violation(
        g.get::<BindingSetHead>(&head(&bucketless, 3)),
        "a bucketless scope's head get",
    );
    let r = ScopedRange::<PluginBinding>::lead(&bucket(3))
        .bounds(&bucketless)
        .unwrap();
    scope_violation(
        g.scan_range::<PluginBinding>(&r),
        "a bucketless scope's range",
    );
}
