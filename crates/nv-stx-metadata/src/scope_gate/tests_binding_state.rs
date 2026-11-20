//! (S85; nv-stx5's SEAM-03 owner ruling of 19 November 2026) The `BindingState` gate (purpose 53): ALLOW the reads and
//! writes one state call makes (its binding's 0x85 row by point get, insert-if-absent and compare-and-set; its binding's
//! 0x80 rows for the Active check); DENY another binding's, bucket's or namespace's key, a plain put, a delete, any 0x85
//! range read, a marker, the unchecked operations and a spent deadline; PRESERVE: no other restricted purpose reaches
//! 0x85. The table half is `BINDING_STATE_ALLOWS` in the parent module. Key bytes are checked against a hand-built
//! oracle, never against the codec that built them.

use super::*;
use crate::authority::{BindingStateKey, PluginBindingKey, ScopedRange};
use crate::records::binding_state::BindingStateValue;
use crate::records::plugin_binding::PluginBinding;
use nv_stx_types::id::{BindingId, BucketId, CommitId};

const BINDING: [u8; 16] = [0xB1; 16];
const OTHER_BINDING: [u8; 16] = [0xB2; 16];

fn bucket(n: u8) -> BucketId {
    BucketId::from_bytes([n; 16]).unwrap()
}
fn binding(b: [u8; 16]) -> BindingId {
    BindingId::from_bytes(b).unwrap()
}
fn state_scope_at(n: u8, d: Deadline) -> MetadataScope {
    MetadataScope::for_binding_state(
        tenant(),
        ns(n),
        bucket(3),
        binding(BINDING),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        d,
    )
}
fn state_scope() -> MetadataScope {
    state_scope_at(2, deadline())
}
fn state_key(s: &MetadataScope, b: [u8; 16], key: &[u8]) -> Vec<u8> {
    BindingStateKey {
        binding: binding(b),
        binding_key: key.to_vec(),
    }
    .encode(s)
    .unwrap()
}
fn row(s: &MetadataScope, bk: u8, b: [u8; 16], generation: u64) -> Vec<u8> {
    PluginBindingKey::binding(bucket(bk), binding(b), generation)
        .unwrap()
        .encode(s)
        .unwrap()
}
fn value() -> BindingStateValue {
    BindingStateValue {
        binding_id: BINDING.to_vec(),
        value: b"v".to_vec(),
        commit_id: vec![0x77; 16],
    }
}

/// The number, the restriction and the key bytes: `01 30 tenant ns 85 binding_id esc(key)` (an independent oracle,
/// spelled out by hand); a key of 0 or 257 bytes forms no key.
#[test]
fn s85_the_binding_state_purpose_and_key_bytes() {
    assert_eq!(ScopePurpose::BindingState as u8, 53);
    assert!(restricts(ScopePurpose::BindingState));
    let s = state_scope();
    // `esc`: 0x00 becomes 0x00 0xFF; the terminator is 0x00 0x01
    let want = [
        [0x01, 0x30].as_slice(),
        &[1; 16],
        &[2; 16],
        &[0x85],
        &BINDING,
        &[b'k', 0x00, 0xFF, b'x', 0x00, 0x01],
    ]
    .concat();
    assert_eq!(state_key(&s, BINDING, b"k\x00x"), want);
    for bad in [Vec::new(), vec![b'k'; 257]] {
        let k = BindingStateKey {
            binding: binding(BINDING),
            binding_key: bad,
        };
        assert_eq!(
            k.encode(&s).unwrap_err().code(),
            md::MD_KEY_MALFORMED,
            "a binding key outside 1..=256 bytes"
        );
    }
    let longest = state_key(&s, BINDING, &[b'k'; 256]);
    assert!(longest.ends_with(&[0x00, 0x01]));
}

/// ALLOW: one state call's reads and writes: the binding's own 0x85 row (point get, insert-if-absent, compare-and-set
/// at a read revision) and its own 0x80 rows in its bucket (point get, and the Active check's range from its newest
/// possible generation to the end of the bucket's prefix).
#[test]
fn s85_a_binding_state_scope_reaches_its_own_rows() {
    let s = state_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    let k = state_key(&s, BINDING, b"counter");
    g.get::<BindingStateValue>(&k).unwrap();
    g.put(&k, &value(), Some(None)).unwrap();
    g.put(&k, &value(), Some(Some(3))).unwrap();
    g.get::<PluginBinding>(&row(&s, 3, BINDING, 2)).unwrap();
    let newest = PluginBindingKey::binding(bucket(3), binding(BINDING), u64::MAX).unwrap();
    let live = ScopedRange::<PluginBinding>::lead(&bucket(3))
        .after(newest)
        .bounds(&s)
        .unwrap();
    g.scan_range::<PluginBinding>(&live).unwrap();
}

/// DENY: another binding's 0x85 key and another namespace's 0x85 key (get and both writes); another binding's or
/// bucket's 0x80 rows; the head row; a 0x80 range that starts at another binding, covers the bucket or the family, or
/// runs past the bucket; a range read with no bounds.
#[test]
fn s85_binding_state_refuses_another_bindings_or_namespaces_keys() {
    let s = state_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    let foreign = state_key(&s, OTHER_BINDING, b"counter");
    let other_ns = state_key(&state_scope_at(3, deadline()), BINDING, b"counter");
    for (k, what) in [
        (&foreign, "another binding"),
        (&other_ns, "another namespace"),
    ] {
        scope_violation(g.get::<BindingStateValue>(k), what);
        scope_violation(g.put(k, &value(), Some(None)), what);
        scope_violation(g.put(k, &value(), Some(Some(1))), what);
    }
    // the prefix alone (no binding key) is not a row
    let bare = [
        [0x01, 0x30].as_slice(),
        &[1; 16],
        &[2; 16],
        &[0x85],
        &BINDING,
    ]
    .concat();
    scope_violation(
        g.get::<BindingStateValue>(&bare),
        "the binding's bare prefix",
    );
    scope_violation(
        g.get::<PluginBinding>(&row(&s, 3, OTHER_BINDING, 1)),
        "another binding's 0x80 row",
    );
    scope_violation(
        g.get::<PluginBinding>(&row(&s, 4, BINDING, 1)),
        "the binding id under another bucket",
    );
    let head = PluginBindingKey::head(bucket(3)).encode(&s).unwrap();
    scope_violation(
        g.get::<crate::records::plugin_binding::BindingSetHead>(&head),
        "the head row",
    );
    let other_start = ScopedRange::<PluginBinding>::lead(&bucket(3))
        .after(PluginBindingKey::binding(bucket(3), binding(OTHER_BINDING), u64::MAX).unwrap())
        .bounds(&s)
        .unwrap();
    scope_violation(
        g.scan_range::<PluginBinding>(&other_start),
        "a range from another binding",
    );
    let whole_bucket = ScopedRange::<PluginBinding>::lead(&bucket(3))
        .bounds(&s)
        .unwrap();
    scope_violation(
        g.scan_range::<PluginBinding>(&whole_bucket),
        "the whole bucket",
    );
    let family = ScopedRange::<PluginBinding>::family().bounds(&s).unwrap();
    scope_violation(g.scan_range::<PluginBinding>(&family), "the whole family");
    let mut past = ScopedRange::<PluginBinding>::lead(&bucket(3))
        .after(PluginBindingKey::binding(bucket(3), binding(BINDING), u64::MAX).unwrap())
        .bounds(&s)
        .unwrap();
    past.end = ScopedRange::<PluginBinding>::lead(&bucket(4))
        .bounds(&s)
        .unwrap()
        .end;
    scope_violation(
        g.scan_range::<PluginBinding>(&past),
        "a range past the bucket",
    );
    scope_violation(g.scan_of::<PluginBinding>(), "a range read without bounds");
    scope_violation(g.scan(0x80), "a named range read");
}

/// DENY: a plain put (no revision), a delete and every range read of the binding's own 0x85 rows, any 0x80 write or
/// delete, another family, a marker (the commit is self-marked), the unchecked operations and a scope-level read; and
/// once the deadline has passed, the call's own key.
#[test]
fn s85_binding_state_writes_only_by_compare_and_set_and_never_deletes() {
    let s = state_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    let k = state_key(&s, BINDING, b"counter");
    scope_violation(g.put(&k, &value(), None), "a plain put");
    scope_violation(g.delete::<BindingStateValue>(&k), "a state delete");
    scope_violation(g.scan(0x85), "a 0x85 range read");
    scope_violation(g.scan_of::<BindingStateValue>(), "a typed 0x85 range read");
    let own = row(&s, 3, BINDING, 1);
    scope_violation(
        g.put(&own, &PluginBinding::default(), Some(None)),
        "a 0x80 write",
    );
    scope_violation(g.delete::<PluginBinding>(&own), "a 0x80 delete");
    scope_violation(
        g.get::<crate::records::policy_state::BucketRecord>(&bucket_key().encode(&s).unwrap()),
        "the bucket record",
    );
    scope_violation(g.marker(&standalone()), "a marker");
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
    let spent = state_scope_at(2, Deadline::after(Instant::now(), Duration::ZERO));
    std::thread::sleep(Duration::from_millis(2));
    let g = ScopeGate::new(&spent).unwrap();
    scope_violation(
        g.get::<BindingStateValue>(&state_key(&spent, BINDING, b"counter")),
        "past the deadline",
    );
}

/// PRESERVE (the purpose table): every other restricted purpose keeps its 0x85 answer (none admits it), and an
/// unrestricted purpose still admits it as before S85.
#[test]
fn s85_no_other_restricted_purpose_reaches_binding_state() {
    for purpose in [
        ScopePurpose::BindingAdmin,
        ScopePurpose::FeedDelivery,
        ScopePurpose::OutboxScan,
        ScopePurpose::LbAdapter,
        ScopePurpose::NamespaceProfileAdmin,
        ScopePurpose::RoleBindingAdmin,
        ScopePurpose::MeteringReconcile,
        ScopePurpose::ParityScrub,
    ] {
        for op in [Get, Scan, Put, Delete] {
            let want = purpose == ScopePurpose::ParityScrub && matches!(op, Get | Scan);
            assert_eq!(
                family_admitted(purpose, DomainClass::Namespace, 0x85, op),
                want,
                "{purpose:?} {op:?}"
            );
        }
    }
    assert!(family_admitted(
        ScopePurpose::ObjectIo,
        DomainClass::Namespace,
        0x85,
        Put
    ));
}
