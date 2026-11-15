//! S3.6 R1/R2 (nv-stx5's SEAM-03 ruling of 15 November 2026, purpose 31): the `BindingReconcile` scope. Its table is
//! written out by hand (family codes as literals), then one deny and one allow per rule: the two edges only
//! (`Pending -> Active`, `Draining -> Disabled`), never a desired, settings or subscription change; the next generation
//! inserted from the row this transaction read; the head by compare-and-set one above; the scope tenant's own 0x07 row
//! only; outbox partition 0 only; no other family, delete, marker or unchecked operation.

use super::*;
use crate::authority::{OutboxEventKey, OutboxPartitionHeadKey, PluginBindingKey, TenantRecordKey};
use crate::records::outbox::{OutboxEvent, OutboxPartitionHead};
use crate::records::plugin_binding::{
    BindingSetHead, DesiredState, DisableMode, EffectiveState, HookMode, PluginBinding,
    Subscription,
};
use crate::records::tenant_record::TenantRecord;
use nv_stx_types::id::{BindingId, BucketId, OutboxEventId};

/// The purpose's whole table: 0x80 get, range read and put, 0x03 range read, 0x70 put, 0x71 get and put (namespace
/// domain), and TenantInstallation 0x07 get (administrative domain). Nothing else in any domain.
const ALLOWS: &[(DomainClass, u8, FamilyOp)] = &[
    (DomainClass::Namespace, 0x03, Scan),
    (DomainClass::Namespace, 0x70, Put),
    (DomainClass::Namespace, 0x71, Get),
    (DomainClass::Namespace, 0x71, Put),
    (DomainClass::Namespace, 0x80, Get),
    (DomainClass::Namespace, 0x80, Scan),
    (DomainClass::Namespace, 0x80, Put),
    (DomainClass::Administrative, 0x07, Get),
];

/// A stand-in record of the administrative TenantInstallation family (no `0x07` body is on main yet): the gate reads
/// only a record's domain and family (its schema fields borrow TenantRecord's: no schema ID is allocated here).
#[derive(Debug)]
struct Installation07;

impl Record for Installation07 {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = 0x07;
    const SCHEMA_ID: u16 = <TenantRecord as Record>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = <TenantRecord as Record>::SCHEMA_VERSION;
    type Key = TenantRecordKey;
    fn encode_body(&self, _: &mut Vec<u8>) -> Result<(), MdError> {
        Ok(())
    }
    fn decode_body(_: &[u8], _: u16) -> Result<Self, MdError> {
        Ok(Self)
    }
}

fn reconcile(n: u8) -> MetadataScope {
    MetadataScope::for_test_binding_reconcile(
        tenant(),
        ns(n),
        nv_stx_types::id::CommitId::from_bytes([0xC1; 16]).unwrap(),
        deadline(),
    )
}
fn bucket() -> BucketId {
    BucketId::from_bytes([3; 16]).unwrap()
}
fn binding() -> BindingId {
    BindingId::from_bytes([7; 16]).unwrap()
}
fn row_key(s: &MetadataScope, generation: u64) -> Vec<u8> {
    PluginBindingKey::binding(bucket(), binding(), generation)
        .unwrap()
        .encode(s)
        .unwrap()
}
fn head_key(s: &MetadataScope) -> Vec<u8> {
    PluginBindingKey::head(bucket()).encode(s).unwrap()
}
/// A binding of `bucket()` at `generation` in `desired`/`mode`/`effective`, carrying settings.
fn row(
    generation: u64,
    desired: DesiredState,
    mode: i32,
    effective: EffectiveState,
) -> PluginBinding {
    PluginBinding {
        binding_id: binding().as_bytes().to_vec(),
        generation,
        bucket_id: bucket().as_bytes().to_vec(),
        installation_id: vec![0x55; 16],
        installation_generation: 1,
        release_digest: vec![0xAB; 32],
        schema_digest: vec![0xCD; 32],
        desired_state: desired as i32,
        disable_mode: mode,
        effective_state: effective as i32,
        reason: 0,
        subscriptions: vec![Subscription {
            hook: 1,
            mode: HookMode::Sync as i32,
            required: true,
            deadline_ms: 2_000,
        }],
        order: 1,
        settings: Some(br#"{"threshold":5}"#.to_vec()),
    }
}
fn pending(generation: u64) -> PluginBinding {
    row(
        generation,
        DesiredState::Enabled,
        0,
        EffectiveState::Pending,
    )
}
fn draining(generation: u64) -> PluginBinding {
    row(
        generation,
        DesiredState::Disabled,
        DisableMode::Drain as i32,
        EffectiveState::Draining,
    )
}
/// `b` one generation on, effective `e`: the write the sweep makes.
fn moved(b: &PluginBinding, e: EffectiveState) -> PluginBinding {
    PluginBinding {
        generation: b.generation + 1,
        effective_state: e as i32,
        ..b.clone()
    }
}
fn seen<R: Record>(revision: u64, r: R) -> Versioned<R> {
    Versioned {
        record: r,
        revision,
    }
}
/// A gate under `s` that point-read the head at generation 4 (revision 9) and `old` at its generation (revision 3).
fn read_gate(s: &MetadataScope, old: &PluginBinding) -> ScopeGate {
    let mut g = ScopeGate::new(s).unwrap();
    let (hk, rk) = (head_key(s), row_key(s, old.generation));
    g.get::<BindingSetHead>(&hk).unwrap();
    g.read::<BindingSetHead>(
        &hk,
        Some(&seen(
            9,
            BindingSetHead {
                binding_set_generation: 4,
            },
        )),
    );
    g.get::<PluginBinding>(&rk).unwrap();
    g.read::<PluginBinding>(&rk, Some(&seen(3, old.clone())));
    g
}
fn head(generation: u64) -> BindingSetHead {
    BindingSetHead {
        binding_set_generation: generation,
    }
}

#[test]
fn s36_the_binding_reconcile_table_is_exactly_the_ruled_set() {
    assert!(restricts(ScopePurpose::BindingReconcile));
    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = ALLOWS.contains(&(domain, family, op));
                assert_eq!(
                    family_admitted(ScopePurpose::BindingReconcile, domain, family, op),
                    want,
                    "{domain:?} {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, ALLOWS.len());
}

/// ALLOW (nv-stx5's item 6): Pending -> Active at generation + 1, inserted after the row read, with the head's
/// compare-and-set one above at the revision read; and Draining -> Disabled the same way.
#[test]
fn s36_allow_pending_to_active_and_draining_to_disabled_with_the_head_cas() {
    let s = reconcile(2);
    for (old, to) in [
        (pending(2), EffectiveState::Active),
        (draining(2), EffectiveState::Disabled),
    ] {
        let mut g = read_gate(&s, &old);
        g.put(&row_key(&s, 3), &moved(&old, to), Some(None))
            .unwrap();
        g.put(&head_key(&s), &head(5), Some(Some(9))).unwrap();
    }
}

/// DENY (nv-stx5's item 6 and condition 3): a desired-state change, a settings change, a subscription change, a
/// disable-mode change, an activation of a disabled binding, every edge but the two (Cancelling -> Disabled included:
/// nv-stx5's ruling drops it), a reason on the new row, a generation other than stored + 1, a blind put or an overwrite,
/// and a write of a row this transaction did not read. PRESERVE: the ruled edge on the same fixtures.
#[test]
fn s36_deny_any_change_but_the_two_effective_edges() {
    let s = reconcile(2);
    let old = pending(2);
    let refused =
        |old: &PluginBinding, new: PluginBinding, expected: Option<Option<u64>>, what: &str| {
            let mut g = read_gate(&s, old);
            scope_violation(g.put(&row_key(&s, new.generation), &new, expected), what);
        };
    let active = moved(&old, EffectiveState::Active);
    refused(
        &old,
        PluginBinding {
            desired_state: DesiredState::Disabled as i32,
            disable_mode: DisableMode::Drain as i32,
            effective_state: EffectiveState::Draining as i32,
            ..moved(&old, EffectiveState::Draining)
        },
        Some(None),
        "a desired_state change",
    );
    refused(
        &old,
        PluginBinding {
            settings: Some(br#"{"threshold":6}"#.to_vec()),
            ..active.clone()
        },
        Some(None),
        "a settings change",
    );
    refused(
        &old,
        PluginBinding {
            subscriptions: vec![Subscription {
                required: false,
                ..active.subscriptions[0]
            }],
            ..active.clone()
        },
        Some(None),
        "a subscription change",
    );
    refused(
        &old,
        PluginBinding {
            order: 2,
            ..active.clone()
        },
        Some(None),
        "an order change",
    );
    let disabled = row(
        2,
        DesiredState::Disabled,
        DisableMode::Drain as i32,
        EffectiveState::Disabled,
    );
    refused(
        &disabled,
        moved(&disabled, EffectiveState::Draining),
        Some(None),
        "Disabled -> Draining",
    );
    let cancelling = row(
        2,
        DesiredState::Disabled,
        DisableMode::Cancel as i32,
        EffectiveState::Cancelling,
    );
    refused(
        &cancelling,
        moved(&cancelling, EffectiveState::Disabled),
        Some(None),
        "Cancelling -> Disabled (dropped by nv-stx5's ruling)",
    );
    let active_old = row(2, DesiredState::Enabled, 0, EffectiveState::Active);
    refused(
        &active_old,
        PluginBinding {
            effective_state: EffectiveState::Suspended as i32,
            reason: 3,
            ..moved(&active_old, EffectiveState::Suspended)
        },
        Some(None),
        "Active -> Suspended",
    );
    refused(
        &old,
        PluginBinding {
            generation: 4,
            ..active.clone()
        },
        Some(None),
        "a generation other than stored + 1",
    );
    refused(&old, active.clone(), None, "a blind put");
    refused(&old, active.clone(), Some(Some(3)), "an overwrite");
    // a row this transaction never point-read
    let mut fresh = ScopeGate::new(&s).unwrap();
    scope_violation(
        fresh.put(&row_key(&s, 3), &active, Some(None)),
        "a row this transaction did not read",
    );
    scope_violation(
        fresh.delete::<PluginBinding>(&row_key(&s, 2)),
        "a binding delete",
    );
    // PRESERVE
    let mut g = read_gate(&s, &old);
    g.put(&row_key(&s, 3), &active, Some(None)).unwrap();
}

/// DENY: the head written blind, at another revision, other than one above, or with no head read. PRESERVE: one above
/// at the revision read.
#[test]
fn s36_the_head_moves_only_by_cas_one_above_what_was_read() {
    let s = reconcile(2);
    let mut g = read_gate(&s, &pending(2));
    scope_violation(g.put(&head_key(&s), &head(5), None), "a blind head put");
    scope_violation(
        g.put(&head_key(&s), &head(5), Some(Some(8))),
        "another revision",
    );
    scope_violation(g.put(&head_key(&s), &head(6), Some(Some(9))), "two above");
    scope_violation(
        g.put(&head_key(&s), &head(5), Some(None)),
        "an insert over a read head",
    );
    let mut unread = ScopeGate::new(&s).unwrap();
    scope_violation(
        unread.put(&head_key(&s), &head(5), Some(Some(9))),
        "no head read",
    );
    scope_violation(g.delete::<BindingSetHead>(&head_key(&s)), "a head delete");
    g.put(&head_key(&s), &head(5), Some(Some(9))).unwrap();
}

/// DENY (nv-stx5's item 6): a foreign tenant's installation, the system scope's, another administrative family, a
/// non-0x80 namespace write (0x03, 0x05), another namespace's binding, and outbox partition 1. ALLOW: the scope tenant's
/// own 0x07 row, the namespace's own 0x80 rows, outbox partition 0's event insert and head compare-and-set.
#[test]
fn s36_reads_and_writes_stay_in_the_scope_tenant_namespace_and_partition_0() {
    let s = reconcile(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let install_key = |scope: crate::key::AdminScope| {
        let mut k = crate::key::KeyBuf::administrative(scope, 0x07).unwrap();
        k.id(&[0x55; 16]).unwrap();
        k.finish().unwrap()
    };
    let own = install_key(crate::key::AdminScope::Tenant(*tenant().as_bytes()));
    let foreign = install_key(crate::key::AdminScope::Tenant([9; 16]));
    let system = install_key(crate::key::AdminScope::System);
    scope_violation(g.get::<Installation07>(&foreign), "a foreign tenant's 0x07");
    scope_violation(g.get::<Installation07>(&system), "the system scope's 0x07");
    let mut longer = own.clone();
    longer.push(0);
    scope_violation(g.get::<Installation07>(&longer), "a widened 0x07 key");
    scope_violation(
        g.get::<TenantRecord>(
            &TenantRecordKey { tenant: tenant() }
                .encode(&s)
                .unwrap_or_default(),
        ),
        "another administrative family (0x01)",
    );
    scope_violation(g.put(&own, &Installation07, Some(Some(1))), "a 0x07 write");
    let other = reconcile(3);
    scope_violation(
        g.get::<PluginBinding>(&row_key(&other, 2)),
        "another namespace's 0x80 row",
    );
    let bk = crate::authority::BucketRecordKey { bucket: bucket() }
        .encode(&s)
        .unwrap();
    scope_violation(
        g.get::<crate::records::policy_state::BucketRecord>(&bk),
        "a 0x03 point get",
    );
    scope_violation(
        g.put(
            &bk,
            &crate::records::policy_state::BucketRecord::default(),
            Some(Some(1)),
        ),
        "a non-0x80 write (0x03)",
    );
    scope_violation(g.scan(0x05), "a 0x05 range read");
    let event = |partition: u16| {
        OutboxEventKey {
            partition,
            commit_order: 1,
            event: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
        }
        .encode(&s)
        .unwrap()
    };
    let phead = |partition: u16| OutboxPartitionHeadKey { partition }.encode(&s).unwrap();
    scope_violation(
        g.put(&event(1), &OutboxEvent::default(), Some(None)),
        "an event in partition 1",
    );
    scope_violation(
        g.get::<OutboxPartitionHead>(&phead(1)),
        "partition 1's head",
    );
    scope_violation(
        g.put(&event(0), &OutboxEvent::default(), None),
        "a blind event put",
    );
    scope_violation(
        g.put(&phead(0), &OutboxPartitionHead::default(), None),
        "a blind partition head put",
    );
    scope_violation(g.scan(0x70), "an outbox range read");
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(g.marker(&standalone()), "a marker row");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
    // ALLOW
    g.get::<Installation07>(&own).unwrap();
    g.get::<PluginBinding>(&row_key(&s, 2)).unwrap();
    g.get::<BindingSetHead>(&head_key(&s)).unwrap();
    g.scan(0x80).unwrap();
    g.scan(0x03).unwrap();
    g.put(&event(0), &OutboxEvent::default(), Some(None))
        .unwrap();
    g.get::<OutboxPartitionHead>(&phead(0)).unwrap();
    g.put(&phead(0), &OutboxPartitionHead::default(), Some(Some(2)))
        .unwrap();
}

/// DENY: no other purpose's scope reaches the reconcile's writes: under FeedDelivery, OutboxScan and NamespaceAuthzRead
/// the same next-generation insert and head CAS are refused. PRESERVE: under BindingReconcile they pass.
#[test]
fn s36_no_other_restricted_purpose_writes_the_reconcile_edge() {
    let old = pending(2);
    for p in [
        ScopePurpose::FeedDelivery,
        ScopePurpose::OutboxScan,
        ScopePurpose::NamespaceAuthzRead,
        ScopePurpose::RoleBindingAdmin,
    ] {
        let s = scope(p, 2);
        let mut g = ScopeGate::new(&s).unwrap();
        let rk = row_key(&s, 2);
        let _ = g.get::<PluginBinding>(&rk);
        g.read::<PluginBinding>(&rk, Some(&seen(3, old.clone())));
        scope_violation(
            g.put(
                &row_key(&s, 3),
                &moved(&old, EffectiveState::Active),
                Some(None),
            ),
            &format!("{p:?} next generation"),
        );
        scope_violation(
            g.put(&head_key(&s), &head(5), Some(Some(9))),
            &format!("{p:?} head CAS"),
        );
    }
    let s = reconcile(2);
    let mut g = read_gate(&s, &old);
    g.put(
        &row_key(&s, 3),
        &moved(&old, EffectiveState::Active),
        Some(None),
    )
    .unwrap();
}

/// nv-stx5's addition (a), 15 November 2026: the BucketRecord 0x03 range read stays inside the scope's own namespace.
/// The gate admits the family only; the bounds come from the codec under the transaction's scope (INV-MD-07), so a
/// caller cannot name another namespace's range. DENY: the same bucket's 0x03 key under another namespace (a lower and
/// a higher namespace id) falls outside the range built for this scope. ALLOW: this namespace's key is inside.
#[test]
fn s36_the_0x03_range_read_never_leaves_the_scope_namespace() {
    use crate::authority::{BucketRecordKey, ScopedRange};
    use crate::records::policy_state::BucketRecord;
    let s = reconcile(2);
    let r = ScopedRange::<BucketRecord>::family().bounds(&s).unwrap();
    let inside = |k: &[u8]| r.start.as_slice() <= k && k < r.end.as_slice();
    let key = |n: u8| {
        BucketRecordKey { bucket: bucket() }
            .encode(&reconcile(n))
            .unwrap()
    };
    assert!(
        inside(&key(2)),
        "this namespace's bucket row is in its range"
    );
    for other in [1u8, 3, 0xFE] {
        assert!(
            !inside(&key(other)),
            "namespace {other}'s bucket row is outside namespace 2's 0x03 range"
        );
    }
    // the gate admits the 0x03 range read (family only; never a point read or a write, see the test above)
    let g = ScopeGate::new(&s).unwrap();
    g.scan(0x03).unwrap();
    g.scan_of::<BucketRecord>().unwrap();
}
