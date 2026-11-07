//! S6 B1 (q40 B) read-lease tests. Deny: a write that revokes another process's lease never returns before that
//! lease could have run out, whatever any clock says; an entry is never served after a foreign PUT, DELETE or guard
//! bump returned; a GET that asks an entry for a key it lacks fails closed. Allow: a write with no listed holder and a
//! single-node write never wait; a live entry answers with no store read.

use super::*;
use crate::authority::TikvPolicySnapshot;
use crate::lb_adapter::{PolicySnapshot, Prefetch};

const A: [u8; 16] = [0xA1; 16];
const B: [u8; 16] = [0xB2; 16];
/// Scaled-down lease and wait with the product's ratio (2 s → 2.3 s).
const TTL: Duration = Duration::from_millis(200);
const WAIT: Duration = Duration::from_millis(230);

fn key(family: u8, rest: &[u8]) -> Vec<u8> {
    let mut k = vec![KEY_FORMAT_V1, DomainClass::Namespace.byte()];
    k.extend_from_slice(&[0x11; 16]);
    k.extend_from_slice(&[0x22; 16]);
    k.push(family);
    k.extend_from_slice(rest);
    k
}

fn head() -> Vec<u8> {
    key(0x10, b"bucket/object")
}

fn stripe0() -> Vec<u8> {
    key(0x05, &[0x00, 0x00])
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_time()
        .build()
        .expect("runtime")
}

/// An entry of `l` holding the head and NsPolicy stripe 0, as a populate at `t0` would insert it.
fn cached(l: &ReadLeases, token: u64, t0: Instant) -> Vec<u8> {
    let e = entry_key(&head(), b"shape");
    let map = [
        (head(), Some(b"head-v1".to_vec())),
        (stripe0(), Some(b"gen-7".to_vec())),
    ]
    .into_iter()
    .collect();
    let epoch = l.cache.lock().expect("lock").epoch;
    assert!(l.insert(e.clone(), LeasedValues { ts: 42, map }, token, t0, epoch));
    e
}

#[test]
fn b1_lease_keys_cover_only_leased_namespace_families() {
    let k = lease_key(&head()).expect("a head is leased");
    assert_eq!(k[NS_HEADER], FAMILY_READ_LEASE);
    assert_eq!(&k[NS_HEADER + 1..], &head()[NS_HEADER..]);
    // a publication marker (0x16) and an outbox event (0x70) are not read by a GET: no lease
    assert!(lease_key(&key(0x16, b"c")).is_none());
    assert!(lease_key(&key(0x70, b"e")).is_none());
    // another domain is never leased
    let mut admin = head();
    admin[1] = DomainClass::Administrative.byte();
    assert!(lease_key(&admin).is_none());
}

/// The head's lease row key.
fn lrow() -> Vec<u8> {
    lease_key(&head()).expect("leased")
}

/// The head's lease row value listing `holders`.
fn row(holders: &[Holder]) -> Vec<u8> {
    encode_row(&lrow(), holders).expect("encodes")
}

/// Whether a writer that read the head's row as `value` waits.
fn waits(value: Option<&[u8]>, me: Option<[u8; 16]>) -> bool {
    let k = lrow();
    must_wait([(k.as_slice(), value)], me)
}

#[test]
fn b1_lease_rows_carry_the_md_value_header() {
    // nv-stx5 (SEAM-03 §3.5, INV-MD-38): the standard header, so a family walk never meets headerless bytes
    let v = row(&[Holder { node: A, token: 7 }]);
    let (kh, _) = read_header(&lrow()).expect("key");
    let d = decode_value(&kh, &v, &[]).expect("a valid §3.5 value");
    assert_eq!(d.header.family, FAMILY_READ_LEASE);
    assert_eq!(d.header.schema_id, READ_LEASE_SCHEMA_ID);
    assert_eq!(d.header.owner_namespace, [0x22; 16]);
    assert_eq!(
        decode_row(&lrow(), &v),
        Some(vec![Holder { node: A, token: 7 }])
    );
    // the value is bound to its key: under another namespace's row key it does not decode
    let mut other = lrow();
    other[18] ^= 0xFF;
    assert!(decode_row(&other, &v).is_none());
}

#[test]
fn b1_deny_a_write_waits_out_a_foreign_holder() {
    // DENY: B writes a key whose row lists A, so B's commit returns no sooner than WAIT after the commit
    let row = row(&[Holder { node: A, token: 7 }]);
    assert!(waits(Some(&row), Some(B)));
    let r = Revoke {
        written: vec![head()],
        foreign: true,
    };
    let t = Instant::now();
    rt().block_on(settle(r, None, WAIT));
    assert!(t.elapsed() >= WAIT, "returned after {:?}", t.elapsed());
}

#[test]
fn b1_deny_a_forward_pd_clock_jump_cannot_shorten_the_wait() {
    // DENY: a row holds holders only, never a time; the same holders encode the same bytes whatever PD's clock reads
    // (the API takes no timestamp), so the decision and the wait cannot move with a TSO jump. The wait runs on the
    // monotonic clock from after the commit returned
    let before = row(&[Holder { node: A, token: 7 }]);
    let _pd_jumped_an_hour = 3_600_000u64 << 18;
    let after = row(&[Holder { node: A, token: 7 }]);
    assert_eq!(before, after);
    assert!(waits(Some(&after), Some(B)));
    let t = Instant::now();
    rt().block_on(settle(
        Revoke {
            written: vec![head()],
            foreign: true,
        },
        None,
        WAIT,
    ));
    assert!(t.elapsed() >= WAIT);
}

#[test]
fn b1_deny_a_malformed_row_waits() {
    // fail closed: a row this writer cannot read may list anyone
    assert!(waits(Some(&b"\x09garbage"[..]), Some(A)));
    // a header-less body (B1 before nv-stx5's header ask) is malformed too
    assert!(waits(
        Some(&encode_body(&[Holder { node: A, token: 1 }])),
        Some(A)
    ));
    assert!(decode_body(&[ROW_VERSION, 1, 0]).is_none());
    // a zero token is malformed
    let mut zero = encode_body(&[Holder { node: A, token: 1 }]);
    let n = zero.len();
    zero[n - 8..].copy_from_slice(&0u64.to_be_bytes());
    assert!(decode_body(&zero).is_none());
}

#[test]
fn b1_allow_a_write_with_no_listed_holder_does_not_wait() {
    // ALLOW: no row (never read, or released) means no wait
    assert!(!waits(None, Some(A)));
    assert!(!waits(None, None));
    let t = Instant::now();
    rt().block_on(settle(
        Revoke {
            written: vec![head()],
            foreign: false,
        },
        None,
        WAIT,
    ));
    assert!(t.elapsed() < WAIT / 2, "waited {:?}", t.elapsed());
}

#[test]
fn b1_allow_a_single_node_write_never_waits_and_evicts_its_own_entry() {
    // ALLOW: the only holder is this process, so no wait; its own entry goes before commit returns
    let a = ReadLeases::with_node(A, TTL);
    let e = cached(&a, 9, Instant::now());
    let row = row(&[Holder { node: A, token: 9 }]);
    assert!(!waits(Some(&row), Some(A)));
    let t = Instant::now();
    rt().block_on(settle(
        Revoke {
            written: vec![head()],
            foreign: false,
        },
        Some(&a),
        WAIT,
    ));
    assert!(t.elapsed() < WAIT / 2);
    assert!(a.lookup(&e).is_none(), "a written entry is never served");
    // and its rows are released (taken out of the lease rows by the keeper)
    let dead = a.take_dead();
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].0, 9);
    assert_eq!(dead[0].1.len(), 2);
}

/// DENY for a cross-node write: B commits a write of `written` while A holds an entry over it. Once B's commit
/// returned (after its wait), A never serves the entry: a renewal finds the row gone, and without one the entry's lease
/// ran out before B's wait did.
fn cross_node_write_is_never_served_stale(written: Vec<u8>) {
    let a = ReadLeases::with_node(A, TTL);
    let t0 = Instant::now();
    let e = cached(&a, 5, t0);
    assert!(a.lookup(&e).is_some(), "served while held");
    let row = row(&[Holder { node: A, token: 5 }]);
    // B's apply read the row under its lock: A is foreign, so B waits
    assert!(waits(Some(&row), Some(B)));
    assert!(holds(&lrow(), Some(&row), Holder { node: A, token: 5 }));
    // B's commit deleted the row: A's renewal check fails and the entry goes
    assert!(!holds(&lrow(), None, Holder { node: A, token: 5 }));
    // without a renewal, B's wait outlasts A's lease (both from before B's commit returned)
    rt().block_on(settle(
        Revoke {
            written: vec![written],
            foreign: true,
        },
        None,
        WAIT,
    ));
    assert!(
        a.lookup(&e).is_none(),
        "a foreign write returned; the entry must not be served"
    );
    // and a renewal that found the row gone evicts it outright
    let a2 = ReadLeases::with_node(A, TTL);
    let e2 = cached(&a2, 6, Instant::now());
    a2.renewed(
        &e2,
        6,
        holds(&lrow(), None, Holder { node: A, token: 6 }),
        Instant::now(),
    );
    assert!(a2.lookup(&e2).is_none());
}

#[test]
fn b1_deny_stale_entry_after_a_cross_node_put() {
    cross_node_write_is_never_served_stale(head());
}

#[test]
fn b1_deny_stale_entry_after_a_cross_node_delete() {
    // a DELETE writes the head too (a delete marker or a removed current version)
    cross_node_write_is_never_served_stale(head());
    // an empty row (every holder released) needs no wait
    assert!(!waits(Some(&row(&[])), Some(B)));
}

#[test]
fn b1_deny_a_revoked_capability_is_not_served_from_the_cache() {
    // a guard bump (NsPolicy stripe 0: the policy generation every capability binds) by this process evicts at once;
    // by another process it waits out the lease, after which the entry is gone (the next GET re-reads the guard and
    // step 6 refuses the stale capability)
    let a = ReadLeases::with_node(A, TTL);
    let e = cached(&a, 3, Instant::now());
    a.evict_written(&[stripe0()]);
    assert!(
        a.lookup(&e).is_none(),
        "a revoked guard decision is never served"
    );
    cross_node_write_is_never_served_stale(stripe0());
}

#[test]
fn b1_a_populate_that_began_before_a_local_write_caches_nothing() {
    let a = ReadLeases::with_node(A, TTL);
    let epoch = a.cache.lock().expect("lock").epoch;
    a.evict_written(&[head()]);
    let map = [(head(), Some(b"old".to_vec()))].into_iter().collect();
    assert!(!a.insert(
        entry_key(&head(), b"s"),
        LeasedValues { ts: 1, map },
        4,
        Instant::now(),
        epoch
    ));
    assert_eq!(a.len(), 0);
    assert_eq!(a.take_dead().len(), 1, "its rows are released");
}

#[test]
fn b1_allow_a_cache_hit_reads_no_store_and_a_gap_fails_closed() {
    // ALLOW: a live entry answers every key it holds (the leased snapshot has no store at all)
    let a = Arc::new(ReadLeases::with_node(A, TTL));
    let e = cached(&a, 8, Instant::now());
    let values = a.lookup(&e).expect("live");
    let mut snap = Prefetch::new(TikvPolicySnapshot::leased(
        values,
        Arc::clone(&a),
        e.clone(),
    ));
    rt().block_on(async {
        assert_eq!(
            snap.get(head()).await.expect("held"),
            Some(b"head-v1".to_vec())
        );
        assert_eq!(
            snap.get_many(vec![stripe0(), head()], 64)
                .await
                .expect("held"),
            vec![Some(b"gen-7".to_vec()), Some(b"head-v1".to_vec())]
        );
        // DENY: a key outside the entry is never answered (nor read elsewhere): the GET fails closed
        let gap = snap.get(key(0x11, b"other")).await;
        assert_eq!(
            gap.expect_err("a gap fails closed").code(),
            err::ERR_NOT_AVAILABLE
        );
    });
    assert!(a.lookup(&e).is_none(), "the entry is evicted on a gap");
}

#[test]
fn b1_entries_expire_and_only_used_entries_are_renewed() {
    let a = ReadLeases::with_node(A, TTL);
    let e = cached(&a, 2, Instant::now() - TTL);
    assert!(a.lookup(&e).is_none(), "an expired entry is never served");
    a.expire(Instant::now());
    assert_eq!(a.len(), 0);
    let e = cached(&a, 3, Instant::now() - TTL / 2 - Duration::from_millis(1));
    assert!(a.due(Instant::now()).is_empty(), "unused: not renewed");
    assert!(a.lookup(&e).is_some());
    let due = a.due(Instant::now());
    assert_eq!(due.len(), 1);
    a.renewed(&e, 3, true, Instant::now());
    assert!(a.lookup(&e).is_some());
}
