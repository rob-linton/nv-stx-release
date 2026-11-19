//! S4.20 P1b-3a (SEAM-03 owner nv-stx5's YES of 19 November 2026, C1-C6): the `ProviderOwnedRead` scope (purpose 50).
//! Its table written out by hand, then one deny and one allow per rule: its row's administrative families read only, by
//! point get of exactly one row naming its own namespace, or by a range read inside its own namespace's
//! `header ‖ family ‖ lead` (C2); every write refused (C6).

use super::*;
use crate::authority::ScopedRange;
use crate::key::{KeyBuf, KeyRange, strinc};
use crate::records::provider_owned::{ProviderOwnedBody, ProviderOwnedKey};

type Cursor = ProviderOwnedBody<0x14, 0x1901>;
type Usage = ProviderOwnedBody<0x16, 0x1903>;
/// A provider-owned family the test scope's row does not list.
type Gap = ProviderOwnedBody<0x1A, 0x1904>;

fn read_scope(n: u8) -> MetadataScope {
    scope(ScopePurpose::ProviderOwnedRead, n)
}

fn own_tenant() -> [u8; 16] {
    *tenant().as_bytes()
}

fn header(tenant: [u8; 16], family: u8) -> Vec<u8> {
    KeyBuf::administrative(AdminScope::Tenant(tenant), family)
        .unwrap()
        .as_bytes()
        .to_vec()
}

/// An IntakeCursor `0x14` key under `tenant`'s header naming namespace `n`.
fn cursor_row(tenant: [u8; 16], n: u8, name: &[u8]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(tenant), 0x14).unwrap();
    k.id(ns(n).as_bytes()).unwrap().u8(1).esc(name);
    k.finish().unwrap()
}

/// An IntervalUsage `0x16` key of namespace `n` (interval 7, meter 1, no bucket, the anonymous principal).
fn usage_row(n: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(own_tenant()), 0x16).unwrap();
    k.u64(7).u16(1);
    k.id(ns(n).as_bytes())
        .unwrap()
        .id_or_zero(None)
        .unwrap()
        .u8(0)
        .id_or_zero(None)
        .unwrap();
    k.finish().unwrap()
}

/// `[header ‖ family ‖ suffix, strinc(..))` under the own tenant.
fn range_of(family: u8, suffix: &[u8]) -> KeyRange {
    let mut start = header(own_tenant(), family);
    start.extend_from_slice(suffix);
    let end = strinc(&start).unwrap();
    KeyRange { start, end }
}

/// The purpose's whole table: any administrative family by point get and range read (narrowed by the gate), nothing
/// written and nothing in any other domain (C6).
#[test]
fn p1b3a_the_table_is_written_out() {
    let domains = [
        DomainClass::Namespace,
        DomainClass::NamespaceStaging,
        DomainClass::Infrastructure,
        DomainClass::Administrative,
        DomainClass::Deployment,
    ];
    let mut allowed = 0usize;
    for d in domains {
        for f in 0..=255u8 {
            for op in [Get, Scan, Put, Delete] {
                let want = d == DomainClass::Administrative && matches!(op, Get | Scan);
                let got = family_admitted(ScopePurpose::ProviderOwnedRead, d, f, op);
                assert_eq!(got, want, "{d:?} 0x{f:02X} {op:?}");
                allowed += usize::from(got);
            }
        }
    }
    assert_eq!(allowed, 256 * 2);
    assert!(restricts(ScopePurpose::ProviderOwnedRead));
}

/// C1, C2: ALLOW a point get of its own row of a listed family. DENY a family outside its row, another tenant's header,
/// another namespace's row, a key of another family than the record's.
#[test]
fn p1b3a_a_point_get_reads_one_own_row_of_a_listed_family() {
    let s = read_scope(2);
    let g = ScopeGate::new(&s).unwrap();
    g.get::<Cursor>(&cursor_row(own_tenant(), 2, b"p")).unwrap();
    g.get::<Usage>(&usage_row(2)).unwrap();
    let mut gap = KeyBuf::administrative(AdminScope::Tenant(own_tenant()), 0x1A).unwrap();
    gap.id(ns(2).as_bytes()).unwrap().id(&[0x5A; 16]).unwrap();
    scope_violation(
        g.get::<Gap>(&gap.finish().unwrap()),
        "a family outside its row",
    );
    scope_violation(
        g.get::<Cursor>(&cursor_row([0x99; 16], 2, b"p")),
        "another tenant's header",
    );
    scope_violation(
        g.get::<Cursor>(&cursor_row(own_tenant(), 3, b"p")),
        "another namespace's row",
    );
    scope_violation(g.get::<Usage>(&usage_row(3)), "another namespace's usage");
    scope_violation(
        g.get::<Usage>(&cursor_row(own_tenant(), 2, b"p")),
        "a 0x14 key under a 0x16 record",
    );
}

/// C2: ALLOW a range read under its own `header ‖ family ‖ lead` (0x14: the namespace leads; 0x16: interval and meter
/// ahead of it), and a resumed one inside it. DENY a range that stops short of the lead, one that steps into the next
/// namespace, another namespace's lead, an empty range, another family, the unbounded named reads.
#[test]
fn p1b3a_a_range_read_stays_under_its_own_namespace_lead() {
    let s = read_scope(2);
    let g = ScopeGate::new(&s).unwrap();
    let own = *ns(2).as_bytes();
    g.scan_range::<Cursor>(&range_of(0x14, &own)).unwrap();
    let mut lead16 = 7u64.to_be_bytes().to_vec();
    lead16.extend_from_slice(&1u16.to_be_bytes());
    lead16.extend_from_slice(&own);
    g.scan_range::<Usage>(&range_of(0x16, &lead16)).unwrap();
    let mut resumed = range_of(0x14, &own);
    resumed.start = cursor_row(own_tenant(), 2, b"p");
    resumed.start.push(0);
    g.scan_range::<Cursor>(&resumed).unwrap();

    scope_violation(
        g.scan_range::<Cursor>(&range_of(0x14, &[])),
        "a range of the whole family",
    );
    scope_violation(
        g.scan_range::<Cursor>(&range_of(0x14, &own[..8])),
        "a range short of the lead",
    );
    let mut into_next = range_of(0x14, &own);
    into_next.end = header(own_tenant(), 0x15);
    scope_violation(
        g.scan_range::<Cursor>(&into_next),
        "an end past its namespace",
    );
    scope_violation(
        g.scan_range::<Cursor>(&range_of(0x14, ns(3).as_bytes())),
        "another namespace's lead",
    );
    let mut lead_other = 7u64.to_be_bytes().to_vec();
    lead_other.extend_from_slice(&1u16.to_be_bytes());
    lead_other.extend_from_slice(ns(3).as_bytes());
    scope_violation(
        g.scan_range::<Usage>(&range_of(0x16, &lead_other)),
        "another namespace's usage",
    );
    let mut empty = range_of(0x14, &own);
    empty.end = empty.start.clone();
    scope_violation(g.scan_range::<Cursor>(&empty), "an empty range");
    let mut gap = range_of(0x1A, &own);
    gap.end = strinc(&gap.start).unwrap();
    scope_violation(g.scan_range::<Gap>(&gap), "a family outside its row");
    scope_violation(g.scan_of::<Cursor>(), "an unbounded typed range read");
    scope_violation(g.scan(0x14), "a named range read");
}

/// C6: every write builder is refused: insert, compare-and-set, plain put, delete, marker, unchecked, resolve.
#[test]
fn p1b3a_every_write_is_refused() {
    let s = read_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let k = cursor_row(own_tenant(), 2, b"p");
    let v = Cursor::new(vec![0x08, 0x01]);
    scope_violation(g.put(&k, &v, Some(None)), "an insert");
    scope_violation(g.put(&k, &v, Some(Some(1))), "a compare-and-set");
    scope_violation(g.put(&k, &v, None), "a plain put");
    scope_violation(g.delete::<Cursor>(&k), "a delete");
    scope_violation(g.marker(&standalone()), "a marker");
    scope_violation(g.unchecked(), "unchecked");
    scope_violation(refuse_grant_scope(&s), "resolve");
}

/// C2: the typed range builds its bounds from a family-relative suffix under the scope. ALLOW its own namespace's
/// lead. DENY a suffix short of the lead, another namespace's, a resume key outside it, another purpose's scope, a
/// family outside its row; the key type refuses another tenant or namespace when a row is read back.
#[test]
fn p1b3a_the_typed_range_builds_only_its_own_bounds() {
    let s = read_scope(2);
    let own = ns(2).as_bytes().to_vec();
    let b = ScopedRange::<Cursor>::provider_owned(own.clone())
        .bounds(&s)
        .unwrap();
    assert_eq!(b, range_of(0x14, &own));
    let after = ScopedRange::<Cursor>::provider_owned(own.clone())
        .after(ProviderOwnedKey::new(cursor_row(own_tenant(), 2, b"p")))
        .bounds(&s)
        .unwrap();
    assert!(after.start > b.start && after.end == b.end);
    for suffix in [Vec::new(), own[..15].to_vec(), ns(3).as_bytes().to_vec()] {
        scope_violation(
            ScopedRange::<Cursor>::provider_owned(suffix)
                .bounds(&s)
                .map(|_| ()),
            "a suffix off its lead",
        );
    }
    assert!(
        ScopedRange::<Cursor>::provider_owned(own.clone())
            .after(ProviderOwnedKey::new(cursor_row(own_tenant(), 3, b"p")))
            .bounds(&s)
            .is_err(),
        "a resume key of another namespace"
    );
    scope_violation(
        ScopedRange::<Cursor>::provider_owned(own.clone())
            .bounds(&scope(ScopePurpose::ProviderOwnedRecords, 2))
            .map(|_| ()),
        "another purpose",
    );
    scope_violation(
        ScopedRange::<Gap>::provider_owned(own.clone())
            .bounds(&s)
            .map(|_| ()),
        "a family outside its row",
    );
    use crate::authority::ScanKey;
    ProviderOwnedKey::<0x14>::decode_under(&s, &cursor_row(own_tenant(), 2, b"p")).unwrap();
    for k in [
        cursor_row([0x99; 16], 2, b"p"),
        cursor_row(own_tenant(), 3, b"p"),
    ] {
        assert!(ProviderOwnedKey::<0x14>::decode_under(&s, &k).is_err());
    }
    scope_violation(
        MetadataScope::for_test_provider_owned_read(
            nv_stx_types::NamespaceScope {
                tenant: tenant(),
                namespace: ns(2),
            },
            &[],
            deadline(),
        )
        .map(|_| ()),
        "an empty row",
    );
}
