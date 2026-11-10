//! BackupCoverage (XO ruling (ii), 9 November 2026): the read's four cases, and the commit check's three conditions,
//! each with its DENY and its ALLOW.

use super::*;
use crate::lb_adapter::PolicyStateStore as _;
use crate::test_doubles::MemPolicyStore;
use nv_stx_metadata::records::backup::{RepositoryDependency, RepositoryState};
use nv_stx_metadata::records::publication::PolicyStripe;
use std::task::{Context, Poll, Waker};

/// The futures here never wait (the store is in memory), so one poll completes them.
fn run<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read waited"),
    }
}

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

const KEY: BackupKeyDependencyKey = BackupKeyDependencyKey {
    key_id: [0x4B; 16],
    key_version: 3,
};

fn coverage_key(s: &NamespaceScope) -> Vec<u8> {
    BackupCoverageKey {
        namespace: s.namespace,
    }
    .encode_in(s)
    .unwrap()
}

fn coverage(seq: Option<u64>) -> BackupCoverage {
    BackupCoverage {
        first_accepted_seq: seq,
    }
}

fn dependency() -> BackupKeyDependency {
    BackupKeyDependency {
        security_domain: vec![0x0F; 16],
        purpose: 1,
        provider: b"kms-1".to_vec(),
        repositories: vec![RepositoryDependency {
            repository_id: vec![0x22; 16],
            first_seq: 1,
            last_seq: 1,
            state: RepositoryState::Live as i32,
        }],
    }
}

fn body<R: nv_stx_metadata::authority::Record>(r: &R) -> Vec<u8> {
    let mut b = Vec::new();
    r.encode_body(&mut b).unwrap();
    b
}

fn owned<R: nv_stx_metadata::authority::Record>(s: &NamespaceScope, k: &[u8], r: &R) -> Vec<u8> {
    crate::record_value::encode_owned(s, k, r).unwrap()
}

fn read(m: &MemPolicyStore, s: &NamespaceScope, key: BackupKeyDependencyKey) -> Dependency {
    let mut snap = run(m.snapshot()).unwrap();
    run(backup_dependency_in(&mut snap, s, key))
}

/// The XO's four cases. DENY: no coverage row is `Unknown` (the clearance refuses, retryable); an accepted namespace
/// with a matching `0x0B` row is `Found`. ALLOW: a never-accepted namespace and an accepted one with no matching row
/// are `None` (a clearance is possible). Fail-closed: an undecodable or foreign-owned coverage row is `Unknown`.
#[test]
fn a_dependency_is_none_only_on_positive_coverage() {
    let a = ns(0xA1);
    let mut m = MemPolicyStore::default();
    assert_eq!(read(&m, &a, KEY), Dependency::Unknown, "absent coverage");
    m.insert(
        coverage_key(&a),
        owned(&a, &coverage_key(&a), &coverage(None)),
    );
    assert_eq!(read(&m, &a, KEY), Dependency::None, "never accepted");
    m.insert(
        coverage_key(&a),
        owned(&a, &coverage_key(&a), &coverage(Some(1))),
    );
    assert_eq!(read(&m, &a, KEY), Dependency::None, "accepted, no match");
    let dk = KEY.encode_in(&a).unwrap();
    m.insert(dk.clone(), owned(&a, &dk, &dependency()));
    assert_eq!(read(&m, &a, KEY), Dependency::Found, "accepted, a match");
    let other = BackupKeyDependencyKey {
        key_version: 4,
        ..KEY
    };
    assert_eq!(read(&m, &a, other), Dependency::None, "another version");
    // fail-closed: B's own correctly stamped row planted at A's key, and bytes that do not decode
    let b = ns(0xB2);
    let b_value = owned(&b, &coverage_key(&b), &coverage(None));
    m.insert(coverage_key(&a), b_value);
    assert_eq!(
        read(&m, &a, KEY),
        Dependency::Unknown,
        "a foreign-owned row"
    );
    m.insert(coverage_key(&a), vec![0xFF; 9]);
    assert_eq!(read(&m, &a, KEY), Dependency::Unknown, "an undecodable row");
}

fn put<'a>(key: &'a [u8], body: &'a [u8]) -> CoupledWrite<'a> {
    CoupledWrite {
        key,
        put: Some((1, body)),
    }
}

fn delete(key: &[u8]) -> CoupledWrite<'_> {
    CoupledWrite { key, put: None }
}

/// XO condition 1. DENY: accepted → never accepted, a lowered seq, and a delete are each refused; a row under another
/// namespace's id is refused. ALLOW: absent → never accepted, never → accepted, accepted at n → n and → n + 1.
#[test]
fn coverage_never_moves_backwards_and_is_never_deleted() {
    let a = ns(0xA1);
    let ck = coverage_key(&a);
    let stored = |seq: Option<Option<u64>>| match seq {
        None => vec![],
        Some(s) => vec![(ck.clone(), Some(owned(&a, &ck, &coverage(s))))],
    };
    let check = |from: Option<Option<u64>>, to: Option<u64>| {
        let b = body(&coverage(to));
        check_backup_coverage(&[put(&ck, &b)], &stored(from))
    };
    assert!(check(None, None).is_ok(), "absent → never");
    assert!(check(None, Some(2)).is_ok(), "absent → accepted");
    assert!(check(Some(None), Some(2)).is_ok(), "never → accepted");
    assert!(check(Some(Some(2)), Some(2)).is_ok(), "unchanged");
    assert!(check(Some(Some(2)), Some(3)).is_ok(), "raised");
    assert!(check(Some(Some(2)), None).is_err(), "accepted → never");
    assert!(check(Some(Some(3)), Some(2)).is_err(), "lowered");
    assert!(
        check_backup_coverage(&[delete(&ck)], &stored(Some(None))).is_err(),
        "a delete"
    );
    // a row of A's family stored under B's id (key built for B, header A): refused
    let mut misplaced = ck.clone();
    let len = misplaced.len();
    misplaced[len - 16..].copy_from_slice(&[0xB2; 16]);
    let b = body(&coverage(None));
    assert!(check_backup_coverage(&[put(&misplaced, &b)], &[]).is_err());
}

/// XO condition 2. DENY: a `0x0B` put with no coverage put, or with one saying never accepted, is refused. ALLOW:
/// with an accepted coverage put in the same write set it passes, and `upsert_key_dependency`'s shape is exactly that.
#[test]
fn a_dependency_put_needs_accepted_coverage_in_the_same_write_set() {
    let a = ns(0xA1);
    let ck = coverage_key(&a);
    let dk = KEY.encode_in(&a).unwrap();
    let d = body(&dependency());
    let never = body(&coverage(None));
    let accepted = body(&coverage(Some(1)));
    assert!(
        check_backup_coverage(&[put(&dk, &d)], &[]).is_err(),
        "alone"
    );
    assert!(
        check_backup_coverage(&[put(&ck, &never), put(&dk, &d)], &[]).is_err(),
        "with never accepted"
    );
    assert!(check_backup_coverage(&[put(&ck, &accepted), put(&dk, &d)], &[]).is_ok());
    // another namespace's coverage does not count
    let b = ns(0xB2);
    let bk = coverage_key(&b);
    assert!(check_backup_coverage(&[put(&bk, &accepted), put(&dk, &d)], &[]).is_err());
}

/// XO condition 3 and its amendment. DENY: creating a namespace's NsPolicy stripe 0 (absent before the transaction)
/// without its coverage row is refused. ALLOW: with the coverage row it passes; and a re-put of an EXISTING stripe 0
/// with no coverage row is never refused (a namespace created before the rule stays absent, so `Unknown`).
#[test]
fn a_namespace_is_created_with_its_coverage_and_an_existing_one_is_never_refused() {
    let a = ns(0xA1);
    let s0 = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode_in(&a)
    .unwrap();
    let stripe = body(&PolicyStripe {
        policy_generation: 1,
    });
    let ck = coverage_key(&a);
    let never = body(&coverage(None));
    assert_eq!(
        coverage_reads(&[put(&s0, &stripe)]).unwrap(),
        vec![s0.clone()],
        "the creation test reads the stored stripe 0"
    );
    assert!(check_backup_coverage(&[put(&s0, &stripe)], &[(s0.clone(), None)]).is_err());
    assert!(
        check_backup_coverage(
            &[put(&s0, &stripe), put(&ck, &never)],
            &[(s0.clone(), None)]
        )
        .is_ok()
    );
    let existing = owned(
        &a,
        &s0,
        &PolicyStripe {
            policy_generation: 1,
        },
    );
    assert!(
        check_backup_coverage(&[put(&s0, &stripe)], &[(s0.clone(), Some(existing))]).is_ok(),
        "a re-put of an existing namespace's stripe 0"
    );
    // other stripes never trigger the rule
    let s1 = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 1,
    }
    .encode_in(&a)
    .unwrap();
    assert!(coverage_reads(&[put(&s1, &stripe)]).unwrap().is_empty());
    assert!(check_backup_coverage(&[put(&s1, &stripe)], &[]).is_ok());
}

/// The rows a namespace is created with pass the check (the seed's write set); without the coverage row they do not.
#[test]
fn the_creation_rows_pass_and_stripes_alone_do_not() {
    let a = ns(0xA1);
    let mut rows: Vec<(Vec<u8>, Vec<u8>)> = (0..16u16)
        .map(|stripe| {
            let k = PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe,
            }
            .encode_in(&a)
            .unwrap();
            let v = owned(
                &a,
                &k,
                &PolicyStripe {
                    policy_generation: 1,
                },
            );
            (k, v)
        })
        .collect();
    let reads = row_reads(&rows).unwrap();
    let stored: Vec<_> = reads.into_iter().map(|k| (k, None)).collect();
    assert!(check_rows(&rows, &stored).is_err(), "stripes alone");
    rows.push(creation_row(&a).unwrap());
    assert!(check_rows(&rows, &stored).is_ok());
}
