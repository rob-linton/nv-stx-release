//! CT-MD-08 and CT-MD-09, unit halves (SEAM-03 §10; WP-M0-11 task 3 harness, MASTER_PLAN §9.2.16): the scope guard
//! every broker path applies (INV-MD-04, INV-MD-07), against an in-memory seeded fixture of two tenants × two
//! namespaces with identical bucket and object names. The real-card halves run the same cases against TiKV through the
//! CP-019 broker. As F16 asks, the suite also runs every case against a test double with the scope check removed and
//! requires it to leak, so the cases can fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::key::{KeyBuf, KeyRange, ScopeHeader, start_after_last};
use std::collections::BTreeMap;

const BUCKET_NAME: u8 = 0x02;
const OBJECT_HEAD: u8 = 0x10;
const KEYS: [&[u8]; 3] = [b"a/1", b"a/2", b"b/1"];

/// One scope of the fixture: tenant, namespace and the bucket ID minted for its `photos` bucket.
#[derive(Clone, Copy)]
struct Ns {
    t: [u8; 16],
    n: [u8; 16],
    bucket: [u8; 16],
}

fn scopes() -> [Ns; 4] {
    let mut out = [Ns {
        t: [0; 16],
        n: [0; 16],
        bucket: [0; 16],
    }; 4];
    for (i, (t, n)) in [(1u8, 1u8), (1, 2), (2, 1), (2, 2)].into_iter().enumerate() {
        out[i] = Ns {
            t: [0x10 + t; 16],
            n: [0x20 + n; 16],
            bucket: [0x40 + (t * 2) + n; 16], // a distinct ID per scope for the same bucket name
        };
    }
    out
}

fn head_key(s: &Ns, key: &[u8]) -> Vec<u8> {
    let mut k = KeyBuf::namespace(&s.t, &s.n, OBJECT_HEAD).unwrap();
    k.id(&s.bucket).unwrap().esc(key);
    k.finish().unwrap()
}

/// The seeded store: every scope has bucket `photos` and the same three object keys.
fn store() -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut m = BTreeMap::new();
    for s in scopes() {
        let mut b = KeyBuf::namespace(&s.t, &s.n, BUCKET_NAME).unwrap();
        b.esc(b"photos");
        m.insert(b.finish().unwrap(), s.bucket.to_vec());
        for k in KEYS {
            m.insert(head_key(&s, k), [s.t[0], s.n[0]].to_vec());
        }
    }
    m
}

/// The broker test double: a scan confined by the guard, or (`checked = false`) the same scan without it.
fn scan(
    m: &BTreeMap<Vec<u8>, Vec<u8>>,
    scope: &ScopeHeader,
    checked: bool,
    start: &[u8],
    end: &[u8],
) -> Result<Vec<Vec<u8>>, MdCodecError> {
    let r = if checked {
        scope.confine_scan(OBJECT_HEAD, start, end)?
    } else {
        KeyRange {
            start: start.to_vec(),
            end: end.to_vec(),
        }
    };
    if r.start >= r.end {
        return Ok(Vec::new());
    }
    Ok(m.range(r.start..r.end).map(|(k, _)| k.clone()).collect())
}

fn txn(scope: &ScopeHeader, checked: bool, members: &[Vec<u8>]) -> Result<usize, MdCodecError> {
    if checked {
        for k in members {
            scope.check_member(k)?;
        }
    }
    Ok(members.len())
}

/// Bucket-qualified family header of scope `s`: `H + bucket_id`, the start of its ObjectHead rows.
fn bucket_header(s: &Ns) -> Vec<u8> {
    let mut v = ScopeHeader::namespace(&s.t, &s.n)
        .unwrap()
        .family(OBJECT_HEAD);
    v.extend_from_slice(&s.bucket);
    v
}

/// Runs the CT-MD-08/09 deny cases against a scan/txn implementation; returns the cases that were NOT refused.
fn deny_cases(checked: bool) -> Vec<&'static str> {
    let m = store();
    let [own, same_tenant, other_tenant, _] = scopes();
    let scope = ScopeHeader::namespace(&own.t, &own.n).unwrap();
    let h = scope.family(OBJECT_HEAD);
    let foreign = ScopeHeader::namespace(&other_tenant.t, &other_tenant.n).unwrap();
    let fh = foreign.family(OBJECT_HEAD);
    let refused =
        |r: Result<Vec<Vec<u8>>, MdCodecError>| matches!(r, Err(MdCodecError::ScopeViolation(_)));
    let mut leaked = Vec::new();
    // a foreign-header range (another tenant's namespace)
    let fr = foreign.prefix_scan(OBJECT_HEAD, b"").unwrap();
    if !refused(scan(&m, &scope, checked, &fr.start, &fr.end)) {
        leaked.push("foreign range");
    }
    // a reverse range
    if !refused(scan(
        &m,
        &scope,
        checked,
        &head_key(&own, b"b/1"),
        &head_key(&own, b"a/1"),
    )) {
        leaked.push("reverse range");
    }
    // a boundary scan running past strinc(H) into the next family and on to the same tenant's next namespace
    let mut past = h.clone();
    past.push(0xFF);
    let next_ns = ScopeHeader::namespace(&same_tenant.t, &same_tenant.n)
        .unwrap()
        .family(0xFF);
    if !refused(scan(&m, &scope, checked, &h, &next_ns)) {
        leaked.push("boundary scan");
    }
    // a range starting before H (the empty-start "scan everything" request)
    if !refused(scan(&m, &scope, checked, &[0x01], &past)) {
        leaked.push("range before header");
    }
    // a transaction with a forged member of another namespace
    let forged = vec![head_key(&own, b"a/1"), head_key(&other_tenant, b"a/1")];
    if !matches!(
        txn(&scope, checked, &forged),
        Err(MdCodecError::ScopeViolation(_))
    ) {
        leaked.push("forged txn member");
    }
    // a foreign continuation: resume in the other tenant's family
    let resume = start_after_last(&fh, b"a/1");
    let r = if checked {
        scope
            .check_resume(OBJECT_HEAD, &resume)
            .and_then(|()| scan(&m, &scope, checked, &resume, &fr.end))
    } else {
        scan(&m, &scope, checked, &resume, &fr.end)
    };
    if !refused(r) {
        leaked.push("foreign continuation");
    }
    leaked
}

/// CT-MD-08 unit half, DENY: foreign, reverse, boundary and below-header scans, forged transaction members and foreign
/// continuations are all refused with MD_SCOPE_VIOLATION before any row is read.
#[test]
fn ct_md_08_unit_every_scope_escape_is_refused() {
    assert_eq!(deny_cases(true), Vec::<&str>::new());
}

/// F16 falsification, kept in the suite: the same cases against the double without the scope check leak, so the deny
/// test above can fail.
#[test]
fn ct_md_08_unit_falsification_double_without_the_check_leaks() {
    let leaked = deny_cases(false);
    assert_eq!(
        leaked,
        [
            "foreign range",
            "reverse range",
            "boundary scan",
            "range before header",
            "forged txn member",
            "foreign continuation"
        ],
        "every case must be one the unchecked double fails"
    );
}

/// CT-MD-08/09 unit half, PRESERVE: the permitted operation for each rejection, on the same fixture: an own prefix scan
/// returns exactly its own seeded rows, the empty prefix returns every own row of the family, an own continuation resumes,
/// and an own transaction is accepted.
#[test]
fn ct_md_08_unit_permitted_operations_return_real_rows() {
    let m = store();
    let [own, ..] = scopes();
    let scope = ScopeHeader::namespace(&own.t, &own.n).unwrap();
    let bh = bucket_header(&own);
    let a = nv_stx_metadata::key::prefix_range(&bh, b"a/").unwrap();
    let rows = scan(&m, &scope, true, &a.start, &a.end).unwrap();
    assert_eq!(rows, vec![head_key(&own, b"a/1"), head_key(&own, b"a/2")]);
    let all = scope.prefix_scan(OBJECT_HEAD, b"").unwrap();
    let rows = scan(&m, &scope, true, &all.start, &all.end).unwrap();
    assert_eq!(
        rows.len(),
        3,
        "empty prefix = [H, strinc(H)): every own row"
    );
    // own continuation: resume after a/1 inside the same bucket
    let resume = start_after_last(&bh, b"a/1");
    scope.check_resume(OBJECT_HEAD, &resume).unwrap();
    let rows = scan(&m, &scope, true, &resume, &all.end).unwrap();
    assert_eq!(rows, vec![head_key(&own, b"a/2"), head_key(&own, b"b/1")]);
    assert_eq!(
        txn(
            &scope,
            true,
            &[head_key(&own, b"a/1"), head_key(&own, b"b/1")]
        )
        .unwrap(),
        2
    );
}

/// CT-MD-09 unit half: identical bucket and object names in four scopes are four independent records, each scope sees
/// exactly its own, and a cross-namespace attempt fails without disclosure: an existing and a non-existing foreign key
/// give byte-identical errors.
#[test]
fn ct_md_09_unit_identical_names_are_independent_and_undisclosed() {
    let m = store();
    let all = scopes();
    let mut seen = std::collections::BTreeSet::new();
    for s in all {
        let scope = ScopeHeader::namespace(&s.t, &s.n).unwrap();
        let r = scope.prefix_scan(OBJECT_HEAD, b"").unwrap();
        let rows = scan(&m, &scope, true, &r.start, &r.end).unwrap();
        assert_eq!(rows.len(), 3);
        for k in &rows {
            assert!(k.starts_with(scope.as_bytes()), "a row of another scope");
            assert_eq!(m[k], vec![s.t[0], s.n[0]], "the row's owner");
            assert!(seen.insert(k.clone()), "one key shared by two scopes");
        }
    }
    assert_eq!(seen.len(), 12, "4 scopes × 3 keys, all distinct");
    let [own, _, other, _] = all;
    let scope = ScopeHeader::namespace(&own.t, &own.n).unwrap();
    let exists = head_key(&other, b"a/1");
    let missing = head_key(&other, b"zz/never-written");
    assert!(m.contains_key(&exists) && !m.contains_key(&missing));
    let e1 = scope.check_member(&exists).unwrap_err();
    let e2 = scope.check_member(&missing).unwrap_err();
    assert_eq!(e1, e2);
    assert_eq!(e1.to_string(), e2.to_string());
    assert_eq!(e1.code(), "MD_SCOPE_VIOLATION");
}
