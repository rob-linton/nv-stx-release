//! S4.20 P5a c6 (nv-stx5's M1 and M2 on #4138; SEAM-03 INV-MD-02, INV-MD-07): a TICK scope (purpose 47, no actor)
//! writes only the BillingSystem `0x1F` rows its commit moves, its own namespace's correction sequence counter and that
//! namespace's correction index rows, as its point read was already narrowed; a ROUTE scope keeps its rules. And the
//! one system-scope range, the own namespace's correction index rows, is held at both of its checks: the gate's
//! `owned_range` and the typed range's `owned_bounds`. One deny and one allow per rule.

use super::*;
use crate::authority::{ScopedRange, correction_index_prefix};
use crate::key::{KeyBuf, KeyRange, strinc};
use crate::records::provider_owned::{ProviderOwnedBody, ProviderOwnedKey};

type Counter = ProviderOwnedBody<0x1F, 0x1909>;

/// Storage's `families_of(cp-023, Tick)`: the intake and closer families, UsageCorrection 0x1B and BillingSystem 0x1F.
const TICK: &[u8] = &[0x14, 0x15, 0x16, 0x17, 0x18, 0x1A, 0x1B, 0x1F];
/// The ROUTE table's written families (storage's `families_of(cp-023, Route)`).
const ROUTE: &[u8] = &[0x1C, 0x1E, 0x1F];
const FOREIGN_TENANT: [u8; 16] = [0x99; 16];

fn own_tenant() -> [u8; 16] {
    *tenant().as_bytes()
}

fn own_scope() -> nv_stx_types::NamespaceScope {
    nv_stx_types::NamespaceScope {
        tenant: tenant(),
        namespace: ns(2),
    }
}

fn tick() -> MetadataScope {
    MetadataScope::for_test_provider_owned_records(
        own_scope(),
        CommitId::from_bytes([0x47; 16]).unwrap(),
        OWN,
        TICK,
        deadline(),
    )
    .unwrap()
}

fn route() -> MetadataScope {
    MetadataScope::for_test_provider_owned_route_records(
        own_scope(),
        CommitId::from_bytes([0x47; 16]).unwrap(),
        OWN,
        ROUTE,
        deadline(),
        nv_stx_types::id::PrincipalId::from_bytes([0xA1; 16]).unwrap(),
    )
    .unwrap()
}

fn read() -> MetadataScope {
    MetadataScope::for_test_provider_owned_read(own_scope(), &[0x1F], deadline()).unwrap()
}

/// A BillingSystem `0x1F` row under the system header: `kind ‖ esc(tuple)`.
fn system_row(kind: u8, tuple: &[u8]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::System, 0x1F).unwrap();
    k.u8(kind).esc(tuple);
    k.finish().unwrap()
}

/// The correction sequence counter of namespace `n` in tenant `t`: kind 1 `t ‖ "INV-UC" ‖ n`.
fn sequence_row(t: [u8; 16], n: u8) -> Vec<u8> {
    system_row(1, &[&t[..], b"INV-UC", ns(n).as_bytes()].concat())
}

/// A correction index row of namespace `n` in tenant `t`: kind 2 `t ‖ n ‖ seq:u64be`.
fn index_row(t: [u8; 16], n: u8, seq: u64) -> Vec<u8> {
    system_row(2, &[&t[..], ns(n).as_bytes(), &seq.to_be_bytes()].concat())
}

/// `system header ‖ 0x1F ‖ correction_index_prefix(t, n)`: the key prefix of namespace `n`'s index rows, built here from
/// the system header and the family tag rather than from the gate's own state.
fn index_prefix(t: [u8; 16], n: u8) -> Vec<u8> {
    let mut p = KeyBuf::administrative(AdminScope::System, 0x1F)
        .unwrap()
        .as_bytes()
        .to_vec();
    p.extend_from_slice(&correction_index_prefix(&t, ns(n).as_bytes()));
    p
}

fn whole(prefix: &[u8]) -> KeyRange {
    KeyRange {
        start: prefix.to_vec(),
        end: strinc(prefix).unwrap(),
    }
}

/// The prefix helper is an independent oracle for the index rows: an index row of the namespace extends it, and the
/// rows of another tenant or namespace, and the sequence counter, do not.
#[test]
fn s420p5a_c6_the_index_prefix_covers_exactly_the_namespaces_index_rows() {
    let p = index_prefix(own_tenant(), 2);
    assert!(index_row(own_tenant(), 2, 0).starts_with(&p));
    assert!(index_row(own_tenant(), 2, u64::MAX).starts_with(&p));
    for k in [
        index_row(FOREIGN_TENANT, 2, 0),
        index_row(own_tenant(), 3, 0),
        sequence_row(own_tenant(), 2),
    ] {
        assert!(!k.starts_with(&p));
    }
}

/// (nv-stx5's M1 + M2 on #4138) ALLOW: a tick's compare-and-set and insert of its own namespace's sequence counter, and
/// its insert of its own namespace's index rows. DENY, each as an insert and as a compare-and-set: another tenant's
/// sequence counter, another namespace's sequence counter, another namespace's (and another tenant's) index row, an
/// invoice counter and the credit-note counter; and a plain put of its own counter (unchanged).
#[test]
fn s420p5a_c6_a_tick_writes_only_its_namespaces_sequence_and_index_rows() {
    let s = tick();
    let mut g = ScopeGate::new(&s).unwrap();
    let own_seq = sequence_row(own_tenant(), 2);
    g.put(&own_seq, &Counter::new(vec![]), Some(Some(7)))
        .unwrap();
    g.put(&own_seq, &Counter::new(vec![]), Some(None)).unwrap();
    g.put(
        &index_row(own_tenant(), 2, 1),
        &Counter::new(vec![]),
        Some(None),
    )
    .unwrap();
    g.put(
        &index_row(own_tenant(), 2, 0x0102_0304_0506_0708),
        &Counter::new(vec![]),
        Some(None),
    )
    .unwrap();
    for (key, what) in [
        (
            sequence_row(FOREIGN_TENANT, 2),
            "another tenant's sequence counter",
        ),
        (
            sequence_row(own_tenant(), 3),
            "another namespace's sequence counter",
        ),
        (
            index_row(own_tenant(), 3, 1),
            "another namespace's index row",
        ),
        (
            index_row(FOREIGN_TENANT, 2, 1),
            "another tenant's index row",
        ),
        (system_row(1, b"INV"), "an invoice counter"),
        (
            system_row(1, &[&own_tenant()[..], b"INV-CN"].concat()),
            "the credit-note counter",
        ),
    ] {
        scope_violation(
            g.put(&key, &Counter::new(vec![]), Some(None)),
            &format!("a tick's insert of {what}"),
        );
        scope_violation(
            g.put(&key, &Counter::new(vec![]), Some(Some(3))),
            &format!("a tick's compare-and-set of {what}"),
        );
    }
    scope_violation(
        g.put(&own_seq, &Counter::new(vec![]), None),
        "a tick's plain put of its own counter",
    );
}

/// The route scopes keep their rules: ALLOW a ROUTE commit's insert and compare-and-set of an invoice counter and the
/// credit-note counter. DENY: a plain put (unchanged).
#[test]
fn s420p5a_c6_a_route_still_moves_its_invoice_counters() {
    let s = route();
    let mut g = ScopeGate::new(&s).unwrap();
    for key in [
        system_row(1, b"INV"),
        system_row(1, &[&own_tenant()[..], b"INV-CN"].concat()),
    ] {
        g.put(&key, &Counter::new(vec![]), Some(None)).unwrap();
        g.put(&key, &Counter::new(vec![]), Some(Some(3))).unwrap();
        scope_violation(
            g.put(&key, &Counter::new(vec![]), None),
            "a route's plain put",
        );
    }
}

/// (nv-stx5's M2 on #4138) The gate's `owned_range` System arm. ALLOW: the own namespace's whole index range, and a
/// narrower range inside it (a resume start past a seq). DENY: another tenant's and another namespace's index range, an
/// end past strinc of the own prefix, a start outside the prefix (the kind-1 counters ahead of it, and the prefix short
/// of its last byte), an empty range, and any range of the family's whole system header.
#[test]
fn s420p5a_c6_the_gate_holds_the_index_range_to_its_own_namespace() {
    let s = read();
    let g = ScopeGate::new(&s).unwrap();
    let p = index_prefix(own_tenant(), 2);
    let limit = strinc(&p).unwrap();
    g.scan_range::<Counter>(&whole(&p)).unwrap();
    let mut resume = index_row(own_tenant(), 2, 5);
    resume.push(0x00);
    g.scan_range::<Counter>(&KeyRange {
        start: resume,
        end: limit.clone(),
    })
    .unwrap();
    let mut past = limit.clone();
    past.push(0x00);
    let family = KeyBuf::administrative(AdminScope::System, 0x1F)
        .unwrap()
        .as_bytes()
        .to_vec();
    let mut short = p.clone();
    short.pop();
    for (range, what) in [
        (
            whole(&index_prefix(FOREIGN_TENANT, 2)),
            "another tenant's index range",
        ),
        (
            whole(&index_prefix(own_tenant(), 3)),
            "another namespace's index range",
        ),
        (
            KeyRange {
                start: p.clone(),
                end: past,
            },
            "an end past strinc",
        ),
        (
            KeyRange {
                start: p.clone(),
                end: strinc(&family).unwrap(),
            },
            "an end at the family's strinc",
        ),
        (
            KeyRange {
                start: sequence_row(own_tenant(), 2),
                end: limit.clone(),
            },
            "a start at the kind-1 counters",
        ),
        (
            KeyRange {
                start: short,
                end: limit.clone(),
            },
            "a start short of the prefix",
        ),
        (
            KeyRange {
                start: p.clone(),
                end: p.clone(),
            },
            "an empty range",
        ),
        (whole(&family), "the family's whole system range"),
    ] {
        scope_violation(g.scan_range::<Counter>(&range), what);
    }
}

/// (nv-stx5's M2 and L4 on #4138) The typed range's `owned_bounds` System arm. ALLOW: the own namespace's prefix gives
/// exactly `[P, strinc(P))`, and a resume key of its own namespace starts past it inside the same end. DENY: another
/// tenant's and another namespace's prefix, a longer prefix (the own prefix plus a partial seq), the kind-1 counter
/// tuple, an empty suffix, a resume key of another namespace (a start outside the prefix), and another purpose's scope.
/// (Its end is computed from the prefix, never passed, so "an end past strinc" is the gate's case above.)
#[test]
fn s420p5a_c6_the_typed_range_builds_only_its_own_index_bounds() {
    let s = read();
    let own = correction_index_prefix(&own_tenant(), ns(2).as_bytes());
    let b = ScopedRange::<Counter>::provider_owned(own.clone())
        .bounds(&s)
        .unwrap();
    assert_eq!(b, whole(&index_prefix(own_tenant(), 2)));
    let after = ScopedRange::<Counter>::provider_owned(own.clone())
        .after(ProviderOwnedKey::new(index_row(own_tenant(), 2, 5)))
        .bounds(&s)
        .unwrap();
    assert!(after.start > b.start && after.end == b.end);
    let mut longer = own.clone();
    longer.extend_from_slice(&[0x00, 0xFF, 0x01]);
    for (suffix, what) in [
        (
            correction_index_prefix(&FOREIGN_TENANT, ns(2).as_bytes()),
            "another tenant's prefix",
        ),
        (
            correction_index_prefix(&own_tenant(), ns(3).as_bytes()),
            "another namespace's prefix",
        ),
        (longer, "a longer prefix (own prefix plus a partial seq)"),
        (vec![1], "the kind-1 counters"),
        (Vec::new(), "an empty suffix"),
    ] {
        scope_violation(
            ScopedRange::<Counter>::provider_owned(suffix)
                .bounds(&s)
                .map(|_| ()),
            what,
        );
    }
    for k in [
        index_row(own_tenant(), 3, 5),
        index_row(FOREIGN_TENANT, 2, 5),
    ] {
        assert!(
            ScopedRange::<Counter>::provider_owned(own.clone())
                .after(ProviderOwnedKey::new(k))
                .bounds(&s)
                .is_err(),
            "a resume key outside the own prefix"
        );
    }
    scope_violation(
        ScopedRange::<Counter>::provider_owned(own)
            .bounds(&tick())
            .map(|_| ()),
        "another purpose (a tick's scope)",
    );
}
