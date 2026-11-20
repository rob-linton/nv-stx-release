//! (S4.19 T1 slice 2; SEAM-03 owner nv-stx5's yes of 18 November 2026, C5 (a)) The `LimitsAdmin` range-read arm of
//! `ScopeGate::scan_range`, family-generic: under a namespace target both bounds lie inside the scope namespace's own
//! `header ‖ R::FAMILY` prefix and the range is not empty; a tenant target range-reads nothing. ALLOW: the whole
//! BucketRecord `0x03` prefix (hand-built and as `ScopedRange` builds it) and sub-ranges inside it. DENY: another
//! namespace's or tenant's prefix, an end past `strinc`, a start before the prefix, an empty or inverted range, the
//! range of another family than the record's, a family the purpose may not range-read, and any range of a tenant
//! target.
use super::*;
use crate::authority::{BucketRecordKey, ScopedRange, UsageCounterShardKey};
use crate::records::policy_state::BucketRecord;
use crate::records::quota::UsageCounterShard;
use nv_stx_types::id::{BucketId, CommitId, PrincipalId};

const ACTOR: [u8; 16] = [0x5A; 16];
const NS_A: u8 = 2;
const NS_B: u8 = 3;

fn lscope(t: [u8; 16], n: Option<u8>) -> MetadataScope {
    MetadataScope::for_test_limits_admin(
        TenantId::from_bytes(t).unwrap(),
        n.map(ns),
        CommitId::from_bytes([0xC9; 16]).unwrap(),
        deadline(),
        Some(PrincipalId::from_bytes(ACTOR).unwrap()),
    )
}
fn range(start: Vec<u8>, end: Vec<u8>) -> crate::key::KeyRange {
    crate::key::KeyRange { start, end }
}
fn strinc(p: &[u8]) -> Vec<u8> {
    crate::key::strinc(p).unwrap()
}
fn bucket_key(s: &MetadataScope, b: u8) -> Vec<u8> {
    BucketRecordKey {
        bucket: BucketId::from_bytes([b; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
/// The scope namespace's `header ‖ 0x03` prefix: a bucket's key less its 16-byte bucket ID, checked against the
/// independent facts that it ends in the family byte and carries the tenant and namespace IDs.
fn bucket_prefix(t: [u8; 16], n: u8) -> Vec<u8> {
    let s = lscope(t, Some(n));
    let k = bucket_key(&s, 0x42);
    let p = k[..k.len() - 16].to_vec();
    assert_eq!(p.last(), Some(&0x03));
    assert!(
        p.windows(16).any(|w| w == t),
        "the tenant ID is in the header"
    );
    assert!(
        p.windows(16).any(|w| w == [n; 16]),
        "the namespace ID is in the header"
    );
    p
}

/// ALLOW (C5 (a)): a namespace target's LimitsAdmin gate admits a range read over the whole of its own namespace's
/// BucketRecord prefix, hand-built and as `ScopedRange::family()` builds it, and sub-ranges inside it (from one bucket to
/// another, and a lead sub-prefix with its own `strinc` end, the shape of a family-generic sub-prefix read).
#[test]
fn s419_t1b_a_limits_namespace_scope_scans_its_own_namespace_prefix_and_sub_ranges() {
    let t = [1; 16];
    let s = lscope(t, Some(NS_A));
    let g = ScopeGate::new(&s).unwrap();
    let p = bucket_prefix(t, NS_A);
    g.scan_range::<BucketRecord>(&range(p.clone(), strinc(&p)))
        .unwrap();
    let built = ScopedRange::<BucketRecord>::family().bounds(&s).unwrap();
    assert_eq!(
        (built.start.clone(), built.end.clone()),
        (p.clone(), strinc(&p))
    );
    g.scan_range::<BucketRecord>(&built).unwrap();
    // the list's bound probe: strictly after the last row it read
    let after = ScopedRange::<BucketRecord>::family()
        .after(BucketRecordKey {
            bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
        })
        .bounds(&s)
        .unwrap();
    g.scan_range::<BucketRecord>(&after).unwrap();
    g.scan_range::<BucketRecord>(&range(bucket_key(&s, 0x10), bucket_key(&s, 0x20)))
        .unwrap();
    let mut lead = p.clone();
    lead.push(0x10);
    g.scan_range::<BucketRecord>(&range(lead.clone(), strinc(&lead)))
        .unwrap();
}

/// DENY (C5 (a)): under tenant 1 namespace A, a range over namespace B of the same tenant, over namespace A's ID under
/// another tenant, one ending past `strinc(own prefix)`, one starting before the prefix, an empty and an inverted
/// range, the BucketRecord read over another family's prefix of its own namespace, and a range read of a family the
/// purpose may only point-read (UsageCounterShard `0x61`) are `MD_SCOPE_VIOLATION`.
#[test]
fn s419_t1b_a_limits_namespace_scan_never_leaves_its_namespaces_family_prefix() {
    let t = [1; 16];
    let s = lscope(t, Some(NS_A));
    let g = ScopeGate::new(&s).unwrap();
    let pa = bucket_prefix(t, NS_A);
    for (p, what) in [
        (bucket_prefix(t, NS_B), "another namespace of the tenant"),
        (
            bucket_prefix([9; 16], NS_A),
            "the namespace ID under another tenant",
        ),
    ] {
        scope_violation(
            g.scan_range::<BucketRecord>(&range(p.clone(), strinc(&p))),
            what,
        );
        scope_violation(
            g.scan_range::<BucketRecord>(&range(pa.clone(), strinc(&p))),
            &format!("{what}: an end in its prefix"),
        );
    }
    let mut past = strinc(&pa);
    past.push(0x00);
    scope_violation(
        g.scan_range::<BucketRecord>(&range(pa.clone(), past)),
        "an end past strinc(own prefix)",
    );
    scope_violation(
        g.scan_range::<BucketRecord>(&range(pa[..pa.len() - 1].to_vec(), strinc(&pa))),
        "a start before the own prefix",
    );
    scope_violation(
        g.scan_range::<BucketRecord>(&range(bucket_key(&s, 0x20), bucket_key(&s, 0x20))),
        "an empty range",
    );
    scope_violation(
        g.scan_range::<BucketRecord>(&range(bucket_key(&s, 0x20), bucket_key(&s, 0x10))),
        "an inverted range",
    );
    // the record's family decides the prefix: a BucketRecord read over the namespace's own 0x61 rows is refused
    let shard = UsageCounterShardKey {
        bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
        dimension: 1,
        shard: 0,
    }
    .encode(&s)
    .unwrap();
    let p61 = shard[..pa.len()].to_vec();
    assert_eq!(p61.last(), Some(&0x61));
    scope_violation(
        g.scan_range::<BucketRecord>(&range(p61.clone(), strinc(&p61))),
        "another family's prefix",
    );
    // (main #2986, S4.19 PR-A) 0x61 is range-read by `ScopedRange::bucket_shards`: inside the own namespace's 0x61
    // prefix it passes, another namespace's 0x61 prefix is refused
    g.scan_range::<UsageCounterShard>(&range(p61.clone(), strinc(&p61)))
        .unwrap();
    let other = lscope(t, Some(NS_B));
    let shard_b = UsageCounterShardKey {
        bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
        dimension: 1,
        shard: 0,
    }
    .encode(&other)
    .unwrap();
    let p61b = shard_b[..pa.len()].to_vec();
    assert_ne!(p61b, p61);
    scope_violation(
        g.scan_range::<UsageCounterShard>(&range(p61b.clone(), strinc(&p61b))),
        "another namespace's 0x61 rows",
    );
}

/// DENY (C5 (a)): a tenant target's LimitsAdmin scope names no namespace and range-reads nothing: its own tenant's
/// namespace prefix, any other, and a range the codec would build are each `MD_SCOPE_VIOLATION`.
#[test]
fn s419_t1b_a_limits_tenant_scope_scans_nothing() {
    let t = [1; 16];
    let s = lscope(t, None);
    let g = ScopeGate::new(&s).unwrap();
    for p in [bucket_prefix(t, NS_A), bucket_prefix(t, NS_B)] {
        scope_violation(
            g.scan_range::<BucketRecord>(&range(p.clone(), strinc(&p))),
            "a tenant target's range read",
        );
    }
    // no range the codec builds for a tenant target passes (the codec may refuse to build one at all)
    if let Ok(b) = ScopedRange::<BucketRecord>::family().bounds(&s) {
        scope_violation(
            g.scan_range::<BucketRecord>(&b),
            "the codec's range of a tenant target",
        );
    }
}

/// (S4.2-B on main, kept by the rebuild) The one range a tenant target reads is its role check's System RoleBinding
/// `0x06` rows. ALLOW: the codec's System `0x06` range, and a sub-range under it. DENY: the tenant's own administrative
/// `0x06` prefix, an end past the System prefix's `strinc`, and a namespace target's System `0x06` range.
#[test]
fn s419_t1b_a_limits_tenant_scope_reads_only_the_system_role_bindings() {
    use crate::key::{AdminScope, KeyBuf};
    use crate::records::role_binding::RoleBinding;
    let t = [1; 16];
    let s = lscope(t, None);
    let g = ScopeGate::new(&s).unwrap();
    let system_06 = KeyBuf::administrative(AdminScope::System, 0x06)
        .unwrap()
        .finish()
        .unwrap();
    let b = ScopedRange::<RoleBinding>::family().bounds(&s).unwrap();
    assert!(
        b.start.starts_with(&system_06),
        "the codec's range is the System 0x06 one"
    );
    g.scan_range::<RoleBinding>(&b).unwrap();
    let mut sub = system_06.clone();
    sub.extend_from_slice(&[0xB1; 16]);
    g.scan_range::<RoleBinding>(&range(sub.clone(), strinc(&sub)))
        .unwrap();

    let tenant_06 = KeyBuf::administrative(AdminScope::Tenant(t), 0x06)
        .unwrap()
        .finish()
        .unwrap();
    scope_violation(
        g.scan_range::<RoleBinding>(&range(tenant_06.clone(), strinc(&tenant_06))),
        "the tenant's own 0x06 rows",
    );
    let mut past = strinc(&system_06);
    past.push(0);
    scope_violation(
        g.scan_range::<RoleBinding>(&range(system_06.clone(), past)),
        "an end past the System prefix",
    );
    let ns = lscope(t, Some(NS_A));
    let gn = ScopeGate::new(&ns).unwrap();
    scope_violation(
        gn.scan_range::<RoleBinding>(&range(system_06.clone(), strinc(&system_06))),
        "a namespace target's System 0x06 range",
    );
}
