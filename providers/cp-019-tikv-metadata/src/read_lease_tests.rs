//! S6 B1 (q40 B) read-lease tests. Deny: a write that revokes another process's lease never returns before that
//! lease could have run out, whatever any clock says, and neither does a second writer during the first one's wait;
//! an entry is never served after a foreign PUT, DELETE or guard bump returned; a revoked holder is never renewed; a
//! GET that asks an entry for a key it lacks fails closed. Allow: a write with no listed holder and a single-node write
//! never wait; a live entry answers with no store read.

use std::sync::atomic::Ordering;

use super::*;
use crate::authority::TikvPolicySnapshot;
use crate::lb_adapter::{PolicySnapshot, Prefetch};

const A: [u8; 16] = [0xA1; 16];
const B: [u8; 16] = [0xB2; 16];
const C: [u8; 16] = [0xC3; 16];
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

/// A GET that has already been served.
fn served() -> Served {
    Arc::new(std::sync::atomic::AtomicBool::new(true))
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

/// The head's lease row key.
fn lrow() -> Vec<u8> {
    lease_key(&head()).expect("leased")
}

fn live(node: [u8; 16], token: u64) -> Holder {
    Holder {
        node,
        token,
        revoked: false,
    }
}

/// The head's lease row value listing `holders`.
fn row_of(holders: &[Holder]) -> Vec<u8> {
    encode_row(&lrow(), holders).expect("encodes")
}

/// An entry of `l` over the head and NsPolicy stripe 0, held under this node's tokens `tok` on both rows, as a
/// populate at `t0` that wrote them would insert it.
fn cached(l: &ReadLeases, shape: &[u8], tok: u64, t0: Instant) -> Vec<u8> {
    let e = entry_key(&head(), shape);
    let map = [
        (head(), Some(b"head-v1".to_vec())),
        (stripe0(), Some(b"gen-7".to_vec())),
    ]
    .into_iter()
    .collect();
    let rows = vec![(lrow(), tok), (lease_key(&stripe0()).expect("leased"), tok)];
    let current = l.tokens(&[rows[0].0.clone(), rows[1].0.clone()]);
    let fresh: Vec<(Vec<u8>, u64)> = rows
        .iter()
        .filter(|(r, t)| current.get(r) != Some(t))
        .cloned()
        .collect();
    let epoch = l.cache.lock().expect("lock").epoch;
    assert!(l.insert(
        e.clone(),
        LeasedValues::new(42, map),
        rows,
        &fresh,
        t0,
        epoch
    ));
    e
}

#[test]
fn b1c_a_cold_batch_splits_under_the_transaction_mutation_bound() {
    // SEAM-03 INV-MD-08: a cold 64-entry batch whose GETs each read five records of their own (five lease rows with no
    // token of this node, five puts each) plus one shared stripe is split so no transaction writes more than
    // MAX_MUTATIONS rows; every entry is still taken, in order
    let a = ReadLeases::with_node(A, TTL);
    let mut ready: Vec<Pending> = (0..64u8)
        .map(|i| {
            let mut reads: Vec<LoggedRead> = [0x10, 0x11, 0x20, 0x22, 0x81]
                .into_iter()
                .map(|f| (key(f, &[b'o', i]), Some(vec![i])))
                .collect();
            reads.push((stripe0(), Some(b"gen-7".to_vec())));
            Pending {
                entry: vec![i],
                reads,
                served: served(),
                at: Instant::now(),
            }
        })
        .collect();
    let mut taken = Vec::new();
    while !ready.is_empty() {
        let batch = a.next_batch(&mut ready);
        assert!(!batch.is_empty());
        let rows: HashSet<Vec<u8>> = batch
            .iter()
            .flat_map(|p| p.reads.iter().filter_map(|(k, _)| lease_key(k)))
            .collect();
        assert!(
            rows.len() <= usize::from(MAX_MUTATIONS),
            "{} rows",
            rows.len()
        );
        taken.extend(batch.into_iter().map(|p| p.entry));
    }
    assert_eq!(taken, (0..64u8).map(|i| vec![i]).collect::<Vec<_>>());
    // allow: a warm batch (every row already holds this node's token) is not split below POPULATE_BATCH
    let e = cached(&a, b"w", 9, Instant::now());
    let warm = |i: u8| Pending {
        entry: vec![b'w', i],
        reads: vec![
            (head(), Some(b"head-v1".to_vec())),
            (stripe0(), Some(b"gen-7".to_vec())),
        ],
        served: served(),
        at: Instant::now(),
    };
    let mut ready: Vec<Pending> = (0..64u8).map(warm).collect();
    assert_eq!(a.next_batch(&mut ready).len(), POPULATE_BATCH);
    assert!(a.lookup(&e).is_some());
}

#[test]
fn b1_deny_an_entry_is_never_held_under_a_token_its_own_insert_released() {
    // pilot review of B1c, MED 1: re-caching an entry under its own key, as the only holder of its rows, used to drop
    // the old entry's last references first, releasing the rows (dead queue, deleted from TiKV) while the new entry
    // was served under those tokens, so a writer on another node found no holder and did not wait
    let a = ReadLeases::with_node(A, TTL);
    let e = cached(&a, b"s", 4, Instant::now());
    assert_eq!(a.take_dead(), Vec::new());
    assert_eq!(cached(&a, b"s", 4, Instant::now()), e);
    assert_eq!(
        a.take_dead(),
        Vec::new(),
        "no row the live entry holds is released"
    );
    assert!(a.lookup(&e).is_some());
    let rows = [lrow(), lease_key(&stripe0()).expect("leased")];
    assert_eq!(
        a.tokens(&rows).len(),
        2,
        "both rows still list this node's token"
    );
    // allow: the entry's own eviction still releases them, once
    a.evict(&e);
    assert_eq!(a.take_dead().len(), 2);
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

/// The lease rows CP-019 writes are keys SEAM-03's registry accepts: every family it leases is one the ReadLease
/// `0x1A` shape takes (`families::READ_LEASED`, the registry's independent copy), and the lease row of a real
/// ObjectTags `0x15` key (leased since #1662) passes `validate_key` as a ReadLease row. DENY: an unleased family's key
/// has no lease row.
#[test]
fn b1_every_leased_family_is_a_registry_read_leased_family() {
    use nv_stx_metadata::families::{READ_LEASED, validate_key};
    for f in LEASED {
        assert!(
            READ_LEASED.contains(&f),
            "CP-019 leases {f:#04x}, which the registry refuses"
        );
    }
    let mut tags = nv_stx_metadata::key::KeyBuf::namespace(&[0x11; 16], &[0x22; 16], 0x15).unwrap();
    tags.id(&[0x5A; 16])
        .unwrap()
        .esc(b"a\x00/b")
        .id(&[0x6B; 16])
        .unwrap();
    let row = lease_key(&tags.finish().unwrap()).expect("ObjectTags is leased");
    assert_eq!(validate_key(&row).unwrap().1.name, "ReadLease");
    let mut order =
        nv_stx_metadata::key::KeyBuf::namespace(&[0x11; 16], &[0x22; 16], 0x19).unwrap();
    order.id(&[0x5A; 16]).unwrap().esc(b"k").inv_u64(5);
    assert!(lease_key(&order.finish().unwrap()).is_none());
}

/// A grouped key (D37 K1, ObjectGroup `0xE7`) of `family` for object `b"a\x00/b"` (an escaped byte inside), with
/// `rest` after the logical family byte.
fn grouped(family: u8, rest: &[u8]) -> Vec<u8> {
    let mut k = nv_stx_metadata::key::KeyBuf::object_group(
        &[0x11; 16],
        &[0x22; 16],
        &[0x5A; 16],
        b"a\x00/b",
        family,
    )
    .expect("grouped key")
    .finish()
    .expect("bounded");
    k.extend_from_slice(rest);
    k
}

#[test]
fn k1_grouped_lease_rows_stay_in_the_group_and_decode_as_rows() {
    // ALLOW: a grouped version is leased, its row is G ‖ 0x1A ‖ 0x11 ‖ generation, inside the object's group
    let v = grouped(0x11, &[0x5B; 16]);
    let g = v.len() - 17; // the prefix G: header, 0xE7, bucket_id, esc(key)
    let row = lease_key(&v).expect("a grouped version is leased");
    assert_eq!(&row[..g], &v[..g]);
    assert_eq!(row[g], FAMILY_READ_LEASE);
    assert_eq!(&row[g + 1..], &v[g..]);
    // the other grouped families a GET reads are leased too: page, directory, release row
    for f in [0x20, 0x22, 0x81] {
        assert!(lease_key(&grouped(f, &[0x5C; 16])).is_some(), "0x{f:02X}");
    }
    // DENY: grouped families no GET reads take no lease (writer lock, publication marker, version order), a grouped
    // lease row never takes a lease of its own, and a malformed group (an unterminated esc) takes none
    for f in [0x12, 0x16, 0x19] {
        assert!(lease_key(&grouped(f, &[0x5C; 8])).is_none(), "0x{f:02X}");
    }
    assert!(lease_key(&row).is_none());
    assert!(lease_key(&v[..NS_HEADER + 18]).is_none());
    // the bed dump tool reads grouped rows as lease rows, and nothing else in the group
    #[cfg(feature = "bed-config-source")]
    {
        assert!(bed_is_lease_row(&row) && bed_is_lease_row(&lrow()));
        assert!(!bed_is_lease_row(&v));
    }
    // the row's value carries the §3.5 header with the logical family 0x1A and decodes as a row; bound to its key
    let value = encode_row(&row, &[live(A, 3)]).expect("encodes");
    let (kh, _) = read_header(&row).expect("key");
    assert_eq!((kh.family, kh.record_family), (0xE7, FAMILY_READ_LEASE));
    assert_eq!(
        decode_value(&kh, &value, &[]).expect("§3.5").header.family,
        FAMILY_READ_LEASE
    );
    assert_eq!(decode_row(&row, &value), Some(vec![live(A, 3)]));
    // the value is bound to its namespace (as an ungrouped row's is): under another namespace's row it does not decode
    let mut other = row.clone();
    other[18] ^= 0xFF;
    assert!(decode_row(&other, &value).is_none());
    // DENY (paired with b1_deny_a_malformed_row_waits): a malformed grouped row makes its writer wait
    let rr = revoke_row(&row, Some(&b"\x09garbage"[..]), Some(A));
    assert!(rr.wait && rr.value.is_none());
    // a revoke rewrites the grouped row, still decodable, with the foreign holder kept and revoked
    let rr = revoke_row(&row, Some(&value), Some(B));
    assert!(rr.wait);
    assert!(!holds(&row, rr.value.as_deref(), A, 3));
}

#[test]
fn b1_lease_rows_carry_the_md_value_header() {
    // nv-stx5 (SEAM-03 §3.5, INV-MD-38): the standard header, so a family walk never meets headerless bytes
    let v = row_of(&[live(A, 7)]);
    let (kh, _) = read_header(&lrow()).expect("key");
    let d = decode_value(&kh, &v, &[]).expect("a valid §3.5 value");
    assert_eq!(d.header.family, FAMILY_READ_LEASE);
    assert_eq!(d.header.schema_id, READ_LEASE_SCHEMA_ID);
    assert_eq!(d.header.owner_namespace, [0x22; 16]);
    assert_eq!(decode_row(&lrow(), &v), Some(vec![live(A, 7)]));
    assert!(v.len() <= ROW_VALUE_MAX);
    // a full row still fits the write-set allowance
    let full: Vec<Holder> = (1..=16).map(|t| live(A, t)).collect();
    assert!(row_of(&full).len() <= ROW_VALUE_MAX);
    // the value is bound to its key: under another namespace's row key it does not decode
    let mut other = lrow();
    other[18] ^= 0xFF;
    assert!(decode_row(&other, &v).is_none());
}

#[test]
fn b1_deny_a_write_waits_out_a_foreign_holder() {
    // DENY: B writes a key whose row lists A, so B's commit returns no sooner than WAIT after the commit
    let v = row_of(&[live(A, 7)]);
    let rr = revoke_row(&lrow(), Some(&v), Some(B));
    assert!(rr.wait);
    assert_eq!(rr.waited, vec![live(A, 7)]);
    // the row is rewritten with A kept and revoked, so a renewal of A's token fails
    let new = rr.value.expect("A stays listed");
    assert!(!holds(&lrow(), Some(&new), A, 7));
    let t = Instant::now();
    rt().block_on(settle(
        Revoke {
            written: vec![head()],
            wait: true,
            waited: Vec::new(),
            unknown: false,
        },
        None,
        WAIT,
    ));
    assert!(t.elapsed() >= WAIT, "returned after {:?}", t.elapsed());
}

#[test]
fn b1_deny_a_second_writer_during_the_first_ones_wait_waits_too() {
    // pilot review H1: W1 (B) revoked A and waits; W2 (C) writes the same object meanwhile. W2 reads W1's row, which
    // still lists A (revoked), so W2 waits too and never returns while A may still serve
    let v = row_of(&[live(A, 7)]);
    let w1 = revoke_row(&lrow(), Some(&v), Some(B));
    let after_w1 = w1.value.expect("A stays listed");
    let w2 = revoke_row(&lrow(), Some(&after_w1), Some(C));
    assert!(w2.wait, "a second writer must wait out A too");
    assert_eq!(
        w2.waited,
        vec![Holder {
            revoked: true,
            ..live(A, 7)
        }]
    );
    // only after W1's wait are the waited-out holders removed (remove_waited's edit): then a writer needs no wait
    let mut hs = decode_row(&lrow(), &after_w1).expect("row");
    hs.retain(|h| !(h.revoked && w1.waited.iter().any(|x| h.is(x.node, x.token))));
    assert!(hs.is_empty());
    assert!(!revoke_row(&lrow(), None, Some(C)).wait);
}

#[test]
fn b1_deny_a_forward_pd_clock_jump_cannot_shorten_the_wait() {
    // DENY: a row holds holders only, never a time, and `revoke_row`/`settle` take no timestamp: the same holders give
    // the same bytes and the same decision whatever PD's clock reads. The wait runs on the monotonic clock from after
    // the commit returned
    let before = row_of(&[live(A, 7)]);
    let after = row_of(&[live(A, 7)]);
    assert_eq!(before, after);
    assert_eq!(
        revoke_row(&lrow(), Some(&before), Some(B)),
        revoke_row(&lrow(), Some(&after), Some(B))
    );
    assert!(revoke_row(&lrow(), Some(&after), Some(B)).wait);
    let t = Instant::now();
    rt().block_on(settle(
        Revoke {
            written: vec![head()],
            wait: true,
            waited: Vec::new(),
            unknown: false,
        },
        None,
        WAIT,
    ));
    assert!(t.elapsed() >= WAIT);
}

#[test]
fn b1_deny_a_malformed_row_waits() {
    // fail closed: a row this writer cannot read may list anyone; it is rewritten as no row
    let rr = revoke_row(&lrow(), Some(&b"\x09garbage"[..]), Some(A));
    assert!(rr.wait);
    assert!(rr.value.is_none());
    // a header-less body is malformed too
    assert!(revoke_row(&lrow(), Some(&encode_body(&[live(A, 1)])), Some(A)).wait);
    assert!(decode_body(&[ROW_VERSION, 1, 0]).is_none());
    // a zero token and an unknown flag byte are malformed
    let mut zero = encode_body(&[live(A, 1)]);
    let n = zero.len();
    zero[n - 9..n - 1].copy_from_slice(&0u64.to_be_bytes());
    assert!(decode_body(&zero).is_none());
    let mut flag = encode_body(&[live(A, 1)]);
    flag[n - 1] = 2;
    assert!(decode_body(&flag).is_none());
}

#[test]
fn b1_allow_a_write_with_no_listed_holder_does_not_wait() {
    // ALLOW: no row (never read, or released) means no wait
    assert!(!revoke_row(&lrow(), None, Some(A)).wait);
    assert!(!revoke_row(&lrow(), None, None).wait);
    assert!(!revoke_row(&lrow(), Some(&row_of(&[])), Some(B)).wait);
    let t = Instant::now();
    rt().block_on(settle(Revoke::default(), None, WAIT));
    assert!(t.elapsed() < WAIT / 2, "waited {:?}", t.elapsed());
}

#[test]
fn b1_allow_a_single_node_write_never_waits_and_evicts_its_own_entry() {
    // ALLOW: the only holder is this process, so no wait; its own entry goes before commit returns
    let a = ReadLeases::with_node(A, TTL);
    let e = cached(&a, b"s", 9, Instant::now());
    let rr = revoke_row(&lrow(), Some(&row_of(&[live(A, 9)])), Some(A));
    assert!(!rr.wait);
    assert!(rr.waited.is_empty());
    let t = Instant::now();
    a.evict_written(&[head()]);
    rt().block_on(settle(Revoke::default(), None, WAIT));
    assert!(t.elapsed() < WAIT / 2);
    assert!(a.lookup(&e).is_none(), "a written entry is never served");
    // both of its holders are released (taken out of the lease rows by the keeper)
    assert_eq!(a.take_dead().len(), 2);
}

/// DENY for a cross-node write: B commits a write of `written` while A holds an entry over it. Once B's commit
/// returned (after its wait), A never serves the entry: a renewal finds A's token revoked, and without one the entry's
/// lease ran out before B's wait did.
fn cross_node_write_is_never_served_stale(written: Vec<u8>) {
    let a = ReadLeases::with_node(A, TTL);
    let e = cached(&a, b"s", 5, Instant::now());
    assert!(a.lookup(&e).is_some(), "served while held");
    let rr = revoke_row(&lrow(), Some(&row_of(&[live(A, 5)])), Some(B));
    assert!(rr.wait, "B's apply read A under its lock: B waits");
    let after = rr.value.expect("A kept, revoked");
    assert!(!holds(&lrow(), Some(&after), A, 5), "no renewal accepts it");
    // without a renewal, B's wait outlasts A's lease (both measured from before B's commit returned)
    rt().block_on(settle(
        Revoke {
            written: vec![written],
            wait: true,
            waited: Vec::new(),
            unknown: false,
        },
        None,
        WAIT,
    ));
    assert!(
        a.lookup(&e).is_none(),
        "a foreign write returned; the entry must not be served"
    );
    // and a renewal that found the token revoked evicts the entry (and every entry held under it) outright
    let a2 = ReadLeases::with_node(A, TTL);
    let e2 = cached(&a2, b"s", 6, Instant::now());
    let e3 = cached(&a2, b"t", 6, Instant::now());
    a2.renewed(std::slice::from_ref(&e2), &[(lrow(), 6)], Instant::now());
    assert!(a2.lookup(&e2).is_none());
    assert!(a2.lookup(&e3).is_none());
}

#[test]
fn b1_deny_stale_entry_after_a_cross_node_put() {
    cross_node_write_is_never_served_stale(head());
}

#[test]
fn b1_deny_stale_entry_after_a_cross_node_delete() {
    // a DELETE writes the head too (a delete marker or a removed current version)
    cross_node_write_is_never_served_stale(head());
}

#[test]
fn b1_deny_a_revoked_capability_is_not_served_from_the_cache() {
    // a guard bump (NsPolicy stripe 0: the policy generation every capability binds) by this process evicts at once;
    // by another process it waits out the lease, after which the entry is gone (the next GET re-reads the guard and
    // step 6 refuses the stale capability)
    let a = ReadLeases::with_node(A, TTL);
    let e = cached(&a, b"s", 3, Instant::now());
    a.evict_written(&[stripe0()]);
    assert!(
        a.lookup(&e).is_none(),
        "a revoked guard decision is never served"
    );
    cross_node_write_is_never_served_stale(stripe0());
}

#[test]
fn b1_entries_share_one_token_per_row_and_release_it_last() {
    // pilot review M3: every entry of a namespace reads NsPolicy stripe 0; they share this node's one token on it, so
    // the row lists one holder per node, not one per object
    let a = ReadLeases::with_node(A, TTL);
    let e1 = cached(&a, b"one", 4, Instant::now());
    let e2 = cached(&a, b"two", 4, Instant::now());
    assert_eq!(a.len(), 2);
    a.evict(&e1);
    assert!(a.take_dead().is_empty(), "still held by the other entry");
    assert!(a.lookup(&e2).is_some());
    a.evict(&e2);
    assert_eq!(a.take_dead().len(), 2, "released with the last entry");
}

#[test]
fn b1_only_a_served_get_is_populated() {
    // pilot review M2: a GET that was refused or failed (never served) never leaves an entry, whether its flag is set
    // before or after its read log arrives
    let a = ReadLeases::with_node(A, TTL);
    let reads = vec![(head(), Some(b"v".to_vec()))];
    a.want(b"refused".to_vec(), reads.clone(), Served::default());
    assert!(a.take_pending().is_empty(), "not served");
    let later = Served::default();
    a.want(b"served".to_vec(), reads.clone(), Arc::clone(&later));
    later.store(true, Ordering::Release);
    a.want(b"early".to_vec(), reads, served());
    let ready: Vec<Vec<u8>> = a.take_pending().into_iter().map(|p| p.entry).collect();
    assert_eq!(ready, vec![b"served".to_vec(), b"early".to_vec()]);
    // a GET that read an unleasable key is never queued
    a.want(b"x".to_vec(), vec![(key(0x16, b"m"), None)], served());
    assert!(a.take_pending().is_empty());
}

#[test]
fn b1_deny_another_gets_success_never_confirms_a_refused_gets_reads() {
    // a GET refused part-way queues its partial reads; a later served GET of the same entry key replaces them with its
    // own, and its success never marks the refused GET's reads served
    let a = ReadLeases::with_node(A, TTL);
    let partial = vec![(head(), Some(b"v".to_vec()))];
    let full = vec![
        (head(), Some(b"v".to_vec())),
        (key(0x11, b"ver"), Some(b"w".to_vec())),
    ];
    let refused = Served::default();
    a.want(b"e".to_vec(), partial.clone(), Arc::clone(&refused));
    a.want(b"e".to_vec(), full.clone(), served());
    let ready = a.take_pending();
    assert_eq!(ready.len(), 1);
    assert_eq!(
        ready[0].reads, full,
        "the served GET's own reads, never the refused one's"
    );
    // allow: a served queued populate is never displaced by a later, not yet served GET of the same entry
    a.want(b"f".to_vec(), full.clone(), served());
    a.want(b"f".to_vec(), partial, Arc::clone(&refused));
    let ready = a.take_pending();
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].reads, full);
    assert!(
        a.take_pending().is_empty(),
        "the refused GET's log is never ready"
    );
}

#[test]
fn b1_populates_past_the_tick_budget_wait_confirmed_at_the_front() {
    // a tick out of time defers its confirmed populates; they run first next tick and replace a queued duplicate
    let a = ReadLeases::with_node(A, TTL);
    let reads = vec![(head(), Some(b"v".to_vec()))];
    for k in [b"one", b"two"] {
        a.want(k.to_vec(), reads.clone(), served());
    }
    let ready = a.take_pending();
    a.want(b"two".to_vec(), reads.clone(), Served::default());
    a.want(b"new".to_vec(), reads, Served::default());
    a.defer(ready);
    let q: Vec<(Vec<u8>, bool)> = a
        .queue
        .lock()
        .map(|q| {
            q.pending
                .iter()
                .map(|p| (p.entry.clone(), p.is_served()))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(
        q,
        vec![
            (b"one".to_vec(), true),
            (b"two".to_vec(), true),
            (b"new".to_vec(), false)
        ]
    );
    let ready: Vec<Vec<u8>> = a.take_pending().into_iter().map(|p| p.entry).collect();
    assert_eq!(ready, vec![b"one".to_vec(), b"two".to_vec()]);
}

#[test]
fn b1_a_populate_that_began_before_a_local_write_caches_nothing() {
    let a = ReadLeases::with_node(A, TTL);
    let started = a.populate_start();
    a.evict_written(&[head()]);
    let map = [(head(), Some(b"old".to_vec()))].into_iter().collect();
    let fresh = vec![(lrow(), 4)];
    assert!(!a.insert(
        entry_key(&head(), b"s"),
        LeasedValues::new(1, map),
        fresh.clone(),
        &fresh,
        Instant::now(),
        started.start
    ));
    assert_eq!(a.len(), 0);
    assert_eq!(a.take_dead().len(), 1, "its fresh holder is released");
}

/// A populate of an entry over the head, NsPolicy stripe 0 and the bucket record, begun at `started`, inserted with
/// one fresh token per row: whether `insert` cached it.
fn insert_over_head_stripe_bucket(
    a: &ReadLeases,
    started: &PopulateStart<'_>,
    shape: &[u8],
) -> bool {
    let map = [
        (head(), Some(b"head-v1".to_vec())),
        (stripe0(), Some(b"gen-7".to_vec())),
        (bucket_record(), Some(b"bucket-v1".to_vec())),
    ]
    .into_iter()
    .collect();
    let rows: Vec<(Vec<u8>, u64)> = [head(), stripe0(), bucket_record()]
        .iter()
        .map(|k| (lease_key(k).expect("leased"), 11))
        .collect();
    a.insert(
        entry_key(&head(), shape),
        LeasedValues::new(1, map),
        rows.clone(),
        &rows,
        Instant::now(),
        started.start,
    )
}

fn bucket_record() -> Vec<u8> {
    key(0x03, b"bucket")
}

#[test]
fn pg_deny_a_local_write_to_any_key_of_the_entry_after_its_start_refuses_it() {
    // DENY (D36 pg, nv-stx5's review): a write of this process between a populate's start and its insert, to the object
    // head, a policy stripe or the bucket record the entry depends on, refuses the entry
    for written in [head(), stripe0(), bucket_record()] {
        let a = ReadLeases::with_node(A, TTL);
        let started = a.populate_start();
        a.evict_written(std::slice::from_ref(&written));
        assert!(!insert_over_head_stripe_bucket(&a, &started, b"s"));
        assert_eq!(a.len(), 0);
        let n = a.stats.n[Stat::RefusedWritten as usize].load(Ordering::Relaxed);
        assert_eq!(n, 1, "refused for the write, never for another reason");
    }
}

#[test]
fn pg_allow_a_local_write_to_another_key_leaves_the_populate_cached() {
    // PRESERVE (the pg fix): a write of this process to another object's keys while a populate is in flight no longer
    // refuses it (it did under the process-wide epoch: no GET entry was cached under PUT load, pp45)
    let a = ReadLeases::with_node(A, TTL);
    let started = a.populate_start();
    a.evict_written(&[
        key(0x10, b"bucket/other-object"),
        key(0x11, b"other-version"),
    ]);
    assert!(insert_over_head_stripe_bucket(&a, &started, b"s"));
    assert_eq!(a.len(), 1);
    // a write before the populate began needs no mark: the populate's own read sees it (RefusedValues)
    drop(started);
    a.evict_written(&[head()]);
    let later = a.populate_start();
    assert!(insert_over_head_stripe_bucket(&a, &later, b"t"));
}

#[test]
fn pg_deny_marks_past_the_bound_raise_a_floor_that_refuses_every_earlier_populate() {
    // DENY (XO condition 1): past MARKS_MAX the marks are never dropped silently; a floor refuses every populate begun
    // before it, the entry whose key was marked and an entry over untouched keys alike
    let a = ReadLeases::with_node(A, TTL);
    let started = a.populate_start();
    a.evict_written(&[head()]);
    let filler: Vec<Vec<u8>> = (0..=u32::try_from(MARKS_MAX).expect("fits"))
        .map(|i| key(0x10, &i.to_be_bytes()))
        .collect();
    a.evict_written(&filler);
    assert!(a.cache.lock().expect("lock").marks.len() <= MARKS_MAX);
    assert!(!insert_over_head_stripe_bucket(&a, &started, b"s"));
    let other = entry_key(&key(0x10, b"untouched"), b"s");
    let map = [(key(0x10, b"untouched"), Some(b"v".to_vec()))]
        .into_iter()
        .collect();
    let rows = vec![(lease_key(&key(0x10, b"untouched")).expect("leased"), 12)];
    assert!(!a.insert(
        other,
        LeasedValues::new(1, map),
        rows.clone(),
        &rows,
        Instant::now(),
        started.start
    ));
    assert_eq!(
        a.stats.n[Stat::RefusedFloor as usize].load(Ordering::Relaxed),
        2
    );
    // ALLOW: a populate begun after the floor caches
    drop(started);
    let later = a.populate_start();
    assert!(insert_over_head_stripe_bucket(&a, &later, b"t"));
}

#[test]
fn pg_deny_a_commit_dropped_before_it_settled_still_marks_its_keys() {
    // DENY (XO condition 3): a commit whose outcome this process never learns (its future dropped mid-commit, TiKV may
    // still commit it) marks and evicts every key it attempted, so a populate in flight over one is refused and an entry
    // over one is gone
    let a = ReadLeases::with_node(A, TTL);
    let e = cached(&a, b"held", 9, Instant::now());
    let started = a.populate_start();
    let pending = PendingRevoke::new(
        Some(&a),
        Some(Revoke {
            written: vec![bucket_record(), head()],
            wait: false,
            waited: Vec::new(),
            unknown: false,
        }),
    );
    drop(pending);
    assert!(
        a.lookup(&e).is_none(),
        "the held entry over the head is evicted"
    );
    assert!(!insert_over_head_stripe_bucket(&a, &started, b"s"));
    // and a settled revoke owes nothing more on drop
    let mut settled = PendingRevoke::new(Some(&a), Some(Revoke::default()));
    assert!(settled.take().is_some());
    drop(settled);
}

#[test]
fn pg_allow_marks_are_kept_only_while_a_populate_is_in_flight() {
    // PRESERVE (bounded memory): with no populate in flight a write leaves no mark, and the last populate to finish
    // drops every mark
    let a = ReadLeases::with_node(A, TTL);
    a.evict_written(&[head()]);
    assert!(a.cache.lock().expect("lock").marks.is_empty());
    let one = a.populate_start();
    let two = a.populate_start();
    a.evict_written(&[head()]);
    drop(one);
    assert_eq!(
        a.cache.lock().expect("lock").marks.len(),
        1,
        "still needed by the other populate"
    );
    drop(two);
    assert!(a.cache.lock().expect("lock").marks.is_empty());
}

/// The two ways a local write's outcome becomes unknown, through the commit path's own calls: its commit future dropped
/// before it settled (`PendingRevoke`'s drop), and a commit that returned TiKV's `UndeterminedError`, settled by
/// `PendingRevoke::settle_after` with that result (which classifies it, as `TikvTxn::commit` hands it over).
fn unknown_outcome_write(a: &ReadLeases, dropped: bool, written: Vec<Vec<u8>>) {
    let pending = PendingRevoke::new(
        Some(a),
        Some(Revoke {
            written,
            ..Revoke::default()
        }),
    );
    if dropped {
        drop(pending);
    } else {
        settled_with(pending, &Err(undetermined()));
    }
}

/// The error of a commit TiKV left undetermined (the client's commit point classification).
fn undetermined() -> tikv_client::Error {
    tikv_client::Error::UndeterminedError(Box::new(tikv_client::Error::ColumnFamilyError(
        "prewrite outcome unknown".into(),
    )))
}

/// `pending` settled after its commit returned `outcome`, as `TikvTxn::commit` settles it.
fn settled_with(pending: PendingRevoke<'_>, outcome: &Result<(), tikv_client::Error>) {
    rt().block_on(pending.settle_after(outcome, None, WAIT));
}

#[test]
fn mlu_deny_a_populate_begun_after_an_unknown_outcome_write_in_the_old_window_caches_nothing() {
    // DENY (MED-1 of #1716): the write may still land after this process gave it up, so a populate that BEGINS after
    // the give-up, inside what was the LEASE_TTL window, and reads the old value, never serves it: its entry over the
    // written key is refused, for the head, a policy stripe and the bucket record alike
    for dropped in [true, false] {
        for written in [head(), stripe0(), bucket_record()] {
            let a = ReadLeases::with_node(A, TTL);
            unknown_outcome_write(&a, dropped, vec![written]);
            let later = a.populate_start();
            assert!(!insert_over_head_stripe_bucket(&a, &later, b"s"));
            assert_eq!(a.len(), 0);
            assert_eq!(
                stat(&a, Stat::RefusedUnknown),
                1,
                "refused for the unknown outcome"
            );
        }
    }
    // the contrast: a commit whose outcome is known (committed, or a definite failure) settled the same way leaves a
    // later populate cacheable (its own read sees the write, or there is none)
    for known in [
        Ok(()),
        Err(tikv_client::Error::ColumnFamilyError("definite".into())),
    ] {
        let a = ReadLeases::with_node(A, TTL);
        let pending = PendingRevoke::new(
            Some(&a),
            Some(Revoke {
                written: vec![head()],
                ..Revoke::default()
            }),
        );
        settled_with(pending, &known);
        let later = a.populate_start();
        assert!(insert_over_head_stripe_bucket(&a, &later, b"s"));
        assert_eq!(stat(&a, Stat::RefusedUnknown), 0);
    }
}

#[test]
fn mlu_allow_an_unknown_outcome_write_holds_only_its_own_keys_and_only_for_the_hold() {
    // PRESERVE: an unknown-outcome write to another object's keys leaves the populate cached; once the hold has
    // passed, a populate over the written key caches again, and the sticky marks are gone
    let hold = Duration::from_millis(40);
    let a = ReadLeases::with_node(A, TTL).with_unknown_hold(hold);
    unknown_outcome_write(&a, true, vec![key(0x10, b"bucket/other-object")]);
    let later = a.populate_start();
    assert!(insert_over_head_stripe_bucket(&a, &later, b"s"));
    drop(later);
    unknown_outcome_write(&a, false, vec![head()]);
    std::thread::sleep(hold + Duration::from_millis(10));
    let after = a.populate_start();
    assert!(insert_over_head_stripe_bucket(&a, &after, b"t"));
    drop(after);
    assert!(a.cache.lock().expect("lock").sticky.is_empty());
    assert_eq!(stat(&a, Stat::RefusedUnknown), 0);
}

#[test]
fn mlu_deny_sticky_marks_past_the_bound_refuse_every_populate_within_the_hold() {
    // DENY (never dropped silently): past MARKS_MAX sticky marks, every populate that begins within the hold is
    // refused, over the written keys and untouched keys alike
    let a = ReadLeases::with_node(A, TTL);
    let filler: Vec<Vec<u8>> = (0..=u32::try_from(MARKS_MAX).expect("fits"))
        .map(|i| key(0x10, &i.to_be_bytes()))
        .collect();
    a.evict_attempted(&filler, true);
    {
        let c = a.cache.lock().expect("lock");
        assert!(c.sticky.len() <= MARKS_MAX);
        assert!(c.sticky_all.is_some());
    }
    let later = a.populate_start();
    assert!(!insert_over_head_stripe_bucket(&a, &later, b"s"));
    assert_eq!(stat(&a, Stat::RefusedUnknown), 1);
}

#[test]
fn b1_allow_a_cache_hit_reads_no_store_and_a_gap_fails_closed() {
    // ALLOW: a live entry answers every key it holds (the leased snapshot has no store at all)
    let a = Arc::new(ReadLeases::with_node(A, TTL));
    let e = cached(&a, b"s", 8, Instant::now());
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

/// The idle window of these tests: shorter than half the TTL, so an entry populated half a TTL ago is already idle.
const IDLE: Duration = Duration::from_millis(50);

#[test]
fn b1_entries_expire_and_only_entries_used_within_the_idle_window_are_renewed() {
    let a = ReadLeases::with_windows(A, TTL, IDLE);
    let e = cached(&a, b"s", 2, Instant::now() - TTL);
    assert!(a.lookup(&e).is_none(), "an expired entry is never served");
    a.expire(Instant::now());
    assert_eq!(a.len(), 0);
    let e = cached(
        &a,
        b"s",
        3,
        Instant::now() - TTL / 2 - Duration::from_millis(1),
    );
    assert!(
        a.due(Instant::now()).0.is_empty(),
        "populated longer than the idle window ago and not used since: not renewed"
    );
    assert!(a.lookup(&e).is_some());
    let (due, pairs) = a.due(Instant::now());
    assert_eq!(due.len(), 1);
    assert_eq!(pairs.len(), 2);
    a.renewed(&due, &[], Instant::now());
    assert!(a.lookup(&e).is_some());
}

#[test]
fn b1_allow_an_entry_used_within_the_idle_window_is_renewed_without_a_hit_since_its_last_check() {
    // S6.18 (booking #32): an entry revisited less often than the TTL. The populate counts as its use, so with the
    // default window it is renewed without any lookup since; repeated renewals keep it while it stays inside the window
    let a = ReadLeases::with_node(A, TTL);
    let e = cached(
        &a,
        b"s",
        4,
        Instant::now() - TTL / 2 - Duration::from_millis(1),
    );
    for _ in 0..3 {
        let (due, pairs) = a.due(Instant::now());
        assert_eq!(due, vec![e.clone()], "used within the window: renewed");
        assert_eq!(pairs.len(), 2);
        a.renewed(
            &due,
            &[],
            Instant::now() - TTL / 2 - Duration::from_millis(1),
        );
    }
    assert!(
        a.lookup(&e).is_some(),
        "still served after renewals with no hit"
    );
}

#[test]
fn b1_deny_an_entry_idle_past_the_window_lapses_at_its_ttl() {
    // the window bounds what idle entries cost: past it the keeper stops renewing, and the entry lapses and is removed
    let a = ReadLeases::with_windows(A, TTL, IDLE);
    let e = cached(
        &a,
        b"s",
        5,
        Instant::now() - TTL / 2 - Duration::from_millis(1),
    );
    assert!(a.due(Instant::now()).0.is_empty(), "idle past the window");
    a.expire(Instant::now() + TTL);
    assert_eq!(a.len(), 0, "lapsed and removed");
    assert!(a.lookup(&e).is_none());
}

#[test]
fn b1_deny_an_invalidation_wins_over_a_renewal_of_a_recently_used_entry() {
    // a writer's revocation: the renew check finds this node's token gone from a row, and the entry goes although it
    // was used a moment ago and is due
    let a = ReadLeases::with_node(A, TTL);
    let e = cached(
        &a,
        b"s",
        6,
        Instant::now() - TTL / 2 - Duration::from_millis(1),
    );
    assert!(a.lookup(&e).is_some());
    let (due, pairs) = a.due(Instant::now());
    assert_eq!(due, vec![e.clone()]);
    a.renewed(&due, &pairs[..1], Instant::now());
    assert!(a.lookup(&e).is_none(), "revoked: never served again");
    assert!(a.due(Instant::now()).0.is_empty(), "and never renewed");
    // a local write: every entry holding a written key goes, used or not
    let e = cached(
        &a,
        b"t",
        7,
        Instant::now() - TTL / 2 - Duration::from_millis(1),
    );
    assert!(a.lookup(&e).is_some());
    a.evict_written(&[head()]);
    assert!(a.lookup(&e).is_none(), "written: evicted");
    assert!(a.due(Instant::now()).0.is_empty());
}

/// ALLOW (nv-stx7, booking #28): a row every GET reads and no writer touches (NsPolicy stripe 0) listed one holder per
/// exited storage process; at [`MAX_HOLDERS`] no populate could use it again, so nothing over it was ever cached. One
/// compaction (revoke, wait, remove) clears them and the row caches again.
#[test]
fn b1_allow_a_row_full_of_exited_holders_caches_again_after_one_compaction() {
    let c = ReadLeases::with_node(C, TTL);
    let row = lease_key(&stripe0()).expect("leased");
    let mut hs: Vec<Holder> = (1..=16u64)
        .map(|t| live(if t % 2 == 0 { A } else { B }, t))
        .collect();
    assert!(row_full(&hs, C, None), "full: a populate refuses the row");
    c.note_full(&row);
    assert_eq!(c.take_full(COMPACT_PER_TICK), vec![row.clone()]);
    let w = compact_holders(&mut hs, C, None);
    assert_eq!(w.len(), 16, "every exited holder is waited out");
    let stored = encode_row(&row, &hs).expect("encodes");
    let back = decode_row(&row, &stored).expect("decodes");
    assert!(
        back.iter().all(|h| h.revoked),
        "the stored row lists them revoked"
    );
    assert!(
        row_full(&back, C, None),
        "still listed through the wait, so a writer meanwhile still waits for them"
    );
    let t0 = Instant::now();
    c.waiting_out(t0 + WAIT, vec![(row.clone(), w)]);
    c.note_full(&row);
    assert!(
        c.take_full(COMPACT_PER_TICK).is_empty(),
        "a row waiting out its compaction is not compacted again"
    );
    assert!(
        c.take_due(t0, COMPACT_PER_TICK).is_empty(),
        "nothing is removed before the wait"
    );
    let due = c.take_due(t0 + WAIT, COMPACT_PER_TICK);
    assert_eq!(due.len(), 1);
    let mut after = back;
    drop_waited(&mut after, &due[0].1);
    assert!(
        after.is_empty(),
        "exactly the waited-out holders are removed"
    );
    assert!(
        !row_full(&after, C, None),
        "a populate can use the row again"
    );
    let e = cached(&c, b"s", 9, Instant::now());
    assert!(c.lookup(&e).is_some(), "and an entry over it is served");
}

/// DENY: A holds an entry over a row another process compacts. Once the compaction committed, A never serves the entry
/// again: its renewal finds its token revoked (the entry goes at once), and without a renewal its lease runs out
/// before the compaction's wait does. PRESERVE: a compaction never revokes the compacting process's own live token.
#[test]
fn b1_deny_a_peers_entry_over_a_compacted_row_is_never_served_after_the_revoke() {
    let row = lease_key(&stripe0()).expect("leased");
    let a = ReadLeases::with_node(A, TTL);
    let e = cached(&a, b"s", 5, Instant::now());
    assert!(a.lookup(&e).is_some(), "served while held");
    let mut hs = vec![live(A, 5)];
    hs.extend((1..=15u64).map(|t| live(B, t)));
    assert!(row_full(&hs, C, None));
    let w = compact_holders(&mut hs, C, None);
    assert!(
        w.iter().any(|h| h.is(A, 5)),
        "A's live token is revoked too"
    );
    let after = encode_row(&row, &hs).expect("encodes");
    assert!(
        !holds(&row, Some(&after), A, 5),
        "no renewal accepts A's revoked token"
    );
    a.renewed(
        std::slice::from_ref(&e),
        &[(row.clone(), 5)],
        Instant::now(),
    );
    assert!(
        a.lookup(&e).is_none(),
        "a renewal that found the token revoked drops the entry"
    );
    let a2 = ReadLeases::with_node(A, TTL);
    let e2 = cached(&a2, b"t", 6, Instant::now());
    std::thread::sleep(WAIT);
    assert!(
        a2.lookup(&e2).is_none(),
        "without a renewal the lease ran out before the compaction's wait did"
    );
    // PRESERVE: the compacting process's own listed token is kept, and a row listing it is not full to it
    let mut mine = vec![live(C, 3)];
    mine.extend((1..=15u64).map(|t| live(B, t)));
    assert!(
        !row_full(&mine, C, Some(3)),
        "a row listing this process's token is never compacted by it"
    );
    let w = compact_holders(&mut mine, C, Some(3));
    assert_eq!(w.len(), 15);
    assert!(
        mine.iter().any(|h| h.is(C, 3) && !h.revoked),
        "its own token stays live"
    );
}

/// R2b: the NsPolicy stripe 0 record of the tests' namespace at `generation`, as its key and stored value.
fn stripe_at(generation: u64) -> (Vec<u8>, Vec<u8>) {
    use nv_stx_metadata::authority::{NamespaceKey, PolicyStripeKey, StripeScope};
    use nv_stx_metadata::records::publication::PolicyStripe;
    let s = nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x11; 16]).expect("tenant"),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x22; 16]).expect("namespace"),
    };
    let k = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode_in(&s)
    .expect("key");
    let v = crate::record_value::encode_owned(
        &s,
        &k,
        &PolicyStripe {
            policy_generation: generation,
        },
    )
    .expect("value");
    (k, v)
}

/// R2b: an entry of `l` over the head (raw bytes) and the stripe at `generation` (a real record), held under this
/// node's token `tok` on both rows, as a populate would insert it.
fn cached_stripe(l: &ReadLeases, generation: u64, tok: u64) -> (Vec<u8>, Vec<u8>) {
    let (k, v) = stripe_at(generation);
    let e = entry_key(&head(), b"r2b");
    let map = [(head(), Some(b"head-v1".to_vec())), (k.clone(), Some(v))]
        .into_iter()
        .collect();
    let rows = vec![(lrow(), tok), (lease_key(&k).expect("leased"), tok)];
    let current = l.tokens(&[rows[0].0.clone(), rows[1].0.clone()]);
    let fresh: Vec<(Vec<u8>, u64)> = rows
        .iter()
        .filter(|(r, t)| current.get(r) != Some(t))
        .cloned()
        .collect();
    let epoch = l.cache.lock().expect("lock").epoch;
    assert!(l.insert(
        e.clone(),
        LeasedValues::new(42, map),
        rows,
        &fresh,
        Instant::now(),
        epoch
    ));
    (e, k)
}

/// R2b: what the next GET's typed read of `k` answers from `l`'s entry `e`: `None` when the entry is gone (that GET
/// reads TiKV), else the stripe's generation and how many records the entry has decoded after it.
fn next_get(l: &Arc<ReadLeases>, e: &[u8], k: &[u8]) -> Option<(u64, usize)> {
    use nv_stx_metadata::records::publication::PolicyStripe;
    let values = l.lookup(e)?;
    let mut snap = Prefetch::new(TikvPolicySnapshot::leased(
        Arc::clone(&values),
        Arc::clone(l),
        e.to_vec(),
    ));
    let got = rt()
        .block_on(snap.get_decoded::<PolicyStripe>(k.to_vec()))
        .expect("held")
        .expect("present");
    Some((got.record.policy_generation, values.decoded_count()))
}

#[test]
fn r2b_allow_an_unchanged_entry_decodes_each_record_once() {
    // ALLOW: the first GET decodes the stripe (every §3.5 check), and the next GETs of the unchanged entry are answered
    // from that decode, with no store read and no second decode
    let a = Arc::new(ReadLeases::with_node(A, TTL));
    let (e, k) = cached_stripe(&a, 7, 3);
    assert_eq!(next_get(&a, &e, &k), Some((7, 1)));
    assert_eq!(next_get(&a, &e, &k), Some((7, 1)), "the memo answers");
    assert_eq!(next_get(&a, &e, &k), Some((7, 1)));
    // the raw read of the same key still answers the stored bytes
    let values = a.lookup(&e).expect("live");
    let mut snap = Prefetch::new(TikvPolicySnapshot::leased(values, Arc::clone(&a), e));
    assert_eq!(
        rt().block_on(snap.get(k)).expect("held"),
        Some(stripe_at(7).1)
    );
}

#[test]
fn r2b_deny_a_policy_change_overwrite_or_delete_is_seen_on_the_very_next_get() {
    // DENY: after a cached GET whose decode is memoized, a write of any key the entry read (the stripe: a policy
    // change; the head: an overwrite or a delete) leaves the next GET nothing from that entry, decode included
    for written in [stripe_at(7).0, head()] {
        // by this process: evicted before its commit returns
        let a = Arc::new(ReadLeases::with_node(A, TTL));
        let (e, k) = cached_stripe(&a, 7, 3);
        assert_eq!(next_get(&a, &e, &k), Some((7, 1)));
        a.evict_written(std::slice::from_ref(&written));
        assert_eq!(next_get(&a, &e, &k), None, "the next GET reads TiKV");
        // a repopulate after the write holds the new record, decoded afresh, never the old decode
        let (e, k) = cached_stripe(&a, 8, 4);
        assert_eq!(next_get(&a, &e, &k), Some((8, 1)));
        // by another process: once its commit returned (after its wait), the entry and its decodes are gone
        let a = Arc::new(ReadLeases::with_node(A, TTL));
        let (e, k) = cached_stripe(&a, 7, 5);
        assert_eq!(next_get(&a, &e, &k), Some((7, 1)));
        let row = lease_key(&written).expect("leased");
        let rr = revoke_row(
            &row,
            Some(&encode_row(&row, &[live(A, 5)]).expect("row")),
            Some(B),
        );
        assert!(rr.wait, "the writer saw A's token and waits out its lease");
        rt().block_on(settle(
            Revoke {
                written: vec![written.clone()],
                wait: true,
                waited: Vec::new(),
                unknown: false,
            },
            None,
            WAIT,
        ));
        assert_eq!(next_get(&a, &e, &k), None, "never served past the write");
    }
}

#[test]
fn r2b_deny_a_refused_decode_is_never_memoized_and_a_decode_is_per_type() {
    use nv_stx_metadata::records::policy_state::BucketRecord;
    use nv_stx_metadata::records::publication::PolicyStripe;
    // DENY: bytes that fail §3.5 are refused on every GET (never cached as a success), and a record decoded as one type
    // is never answered for another
    let a = Arc::new(ReadLeases::with_node(A, TTL));
    let (k, mut v) = stripe_at(7);
    let last = v.len() - 1;
    v[last] ^= 0x01;
    let e = entry_key(&head(), b"bad");
    let map = [(k.clone(), Some(v))].into_iter().collect();
    let rows = vec![(lease_key(&k).expect("leased"), 2)];
    let epoch = a.cache.lock().expect("lock").epoch;
    assert!(a.insert(
        e.clone(),
        LeasedValues::new(1, map),
        rows.clone(),
        &rows,
        Instant::now(),
        epoch
    ));
    let values = a.lookup(&e).expect("live");
    for _ in 0..2 {
        let mut snap = Prefetch::new(TikvPolicySnapshot::leased(
            Arc::clone(&values),
            Arc::clone(&a),
            e.clone(),
        ));
        let got = rt().block_on(snap.get_decoded::<PolicyStripe>(k.clone()));
        assert_eq!(
            got.expect_err("CRC").code(),
            nv_stx_errors::md::MD_VALUE_MALFORMED
        );
    }
    assert_eq!(values.decoded_count(), 0);
    // per type: the stripe decoded as a stripe is never served as a bucket record
    let b = Arc::new(ReadLeases::with_node(A, TTL));
    let (e, k) = cached_stripe(&b, 7, 3);
    assert_eq!(next_get(&b, &e, &k), Some((7, 1)));
    let values = b.lookup(&e).expect("live");
    let mut snap = Prefetch::new(TikvPolicySnapshot::leased(
        Arc::clone(&values),
        Arc::clone(&b),
        e,
    ));
    assert!(
        rt().block_on(snap.get_decoded::<BucketRecord>(k)).is_err(),
        "the family check runs for the asked type"
    );
    assert_eq!(values.decoded_count(), 1);
}

/// S4.6: the ObjectTags `0x15` row of generation `[g; 16]` of the object `bucket/object`, built by the product's typed
/// builder under the namespace of [`key`] (so the bytes are exactly those a GET reads and a tag write writes).
fn tags_key(g: u8) -> Vec<u8> {
    use nv_stx_metadata::authority::{NamespaceKey, ObjectTagsKey};
    use nv_stx_types::NamespaceScope;
    use nv_stx_types::id::{BucketId, InternalGenerationId, NamespaceId, TenantId};
    use nv_stx_types::name::ObjectKey;
    let scope = NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).expect("id"),
        namespace: NamespaceId::from_bytes([0x22; 16]).expect("id"),
    };
    let k = ObjectTagsKey {
        bucket: BucketId::from_bytes([0x42; 16]).expect("id"),
        key: ObjectKey::from_wire_bytes(b"bucket/object").expect("key"),
        generation: InternalGenerationId::from_bytes([g; 16]).expect("id"),
    }
    .encode_in(&scope)
    .expect("encodes");
    assert_eq!(
        &k[..NS_HEADER],
        &head()[..NS_HEADER],
        "same namespace header"
    );
    k
}

/// An entry of `l` over `reads` (each key's lease row held under this node's token `tok`), as a populate that wrote
/// them would insert it.
fn cached_over(
    l: &ReadLeases,
    shape: &[u8],
    tok: u64,
    reads: &[(Vec<u8>, Option<Vec<u8>>)],
) -> Vec<u8> {
    let e = entry_key(&head(), shape);
    let mut rows: Vec<(Vec<u8>, u64)> = Vec::new();
    for (k, _) in reads {
        let r = lease_key(k).expect("every read is leasable");
        if !rows.iter().any(|(x, _)| *x == r) {
            rows.push((r, tok));
        }
    }
    let keys: Vec<Vec<u8>> = rows.iter().map(|(r, _)| r.clone()).collect();
    let current = l.tokens(&keys);
    let fresh: Vec<(Vec<u8>, u64)> = rows
        .iter()
        .filter(|(r, t)| current.get(r) != Some(t))
        .cloned()
        .collect();
    let epoch = l.cache.lock().expect("lock").epoch;
    let map = reads.iter().cloned().collect();
    assert!(l.insert(
        e.clone(),
        LeasedValues::new(42, map),
        rows,
        &fresh,
        Instant::now(),
        epoch
    ));
    e
}

fn stat(l: &ReadLeases, s: Stat) -> u64 {
    l.stats.n[s as usize].load(Ordering::Relaxed)
}

/// S4.6 (the 9 Nov 2026 64 KiB GET regression): every held GET reads its version's tag row, present or absent. Before
/// `0x15` was leased, `want` refused every GET's read log as unleasable, so no GET was ever answered from a lease.
/// ALLOW: a tagged and an untagged GET are both queued for a populate, and a live entry answers the tag row (a set, or
/// the held absence) with no store read, counted as a hit.
#[test]
fn s46_allow_a_get_that_reads_the_tag_row_is_leasable_and_hits() {
    let a = Arc::new(ReadLeases::with_node(A, TTL));
    let tagged = tags_key(7);
    let untagged = tags_key(8);
    let base = |t: &Vec<u8>, v: Option<&[u8]>| {
        vec![
            (head(), Some(b"head-v1".to_vec())),
            (stripe0(), Some(b"gen-7".to_vec())),
            (t.clone(), v.map(<[u8]>::to_vec)),
        ]
    };
    let set: Option<&[u8]> = Some(b"tags-v1");
    a.want(b"tagged".to_vec(), base(&tagged, set), served());
    a.want(b"untagged".to_vec(), base(&untagged, None), served());
    let queued: Vec<Vec<u8>> = a.take_pending().into_iter().map(|p| p.entry).collect();
    assert_eq!(queued, vec![b"tagged".to_vec(), b"untagged".to_vec()]);
    assert_eq!(stat(&a, Stat::Want), 2);
    assert_eq!(stat(&a, Stat::WantUnleasable), 0, "a tag row is leasable");

    let e = cached_over(&a, b"t", 8, &base(&tagged, set));
    let u = cached_over(&a, b"u", 8, &base(&untagged, None));
    for (entry, key, want) in [(e, tagged, Some(b"tags-v1".to_vec())), (u, untagged, None)] {
        let values = a.lookup(&entry).expect("a live entry");
        let mut snap = Prefetch::new(TikvPolicySnapshot::leased(
            values,
            Arc::clone(&a),
            entry.clone(),
        ));
        let got = rt().block_on(snap.get(key)).expect("held, never a gap");
        assert_eq!(got, want);
        assert!(a.lookup(&entry).is_some(), "no gap evicted it");
    }
    assert_eq!(stat(&a, Stat::Hit), 4);
}

/// S4.6: tags can feed authorization, so a lease must never answer a tag set a tag write has replaced (fail closed).
/// A tag write's key is leased, so the commit gives it a lease row to revoke (`lease_rows`) and lists it in
/// `revoke.written`. DENY: after PutObjectTagging or DeleteObjectTagging by this process, the entries that read the
/// row are gone at once, whether they held a set or the absence; after one by another process, the entry is not served
/// once the writer's wait returns, and a renewal that finds its token revoked evicts it.
#[test]
fn s46_deny_a_tag_write_is_never_answered_from_a_lease() {
    let t = tags_key(7);
    let row = lease_key(&t).expect("a tag write revokes the row's lease");
    let reads = |v: Option<&[u8]>| {
        vec![
            (head(), Some(b"head-v1".to_vec())),
            (stripe0(), Some(b"gen-7".to_vec())),
            (t.clone(), v.map(<[u8]>::to_vec)),
        ]
    };
    // this process: PutObjectTagging over a set, PutObjectTagging over no set, DeleteObjectTagging
    for (held, what) in [
        (Some(&b"tags-v1"[..]), "a replaced set"),
        (None, "a set put where none was"),
        (Some(&b"tags-v1"[..]), "a deleted set"),
    ] {
        let a = ReadLeases::with_node(A, TTL);
        let e = cached_over(&a, b"s", 5, &reads(held));
        assert!(a.lookup(&e).is_some(), "served while held");
        a.evict_written(std::slice::from_ref(&t));
        assert!(
            a.lookup(&e).is_none(),
            "{what} is never served from the lease"
        );
    }
    // another process: the writer revokes this node's holder and waits it out
    let a = ReadLeases::with_node(A, TTL);
    let e = cached_over(&a, b"s", 6, &reads(Some(&b"tags-v1"[..])));
    let rr = revoke_row(
        &row,
        Some(&encode_row(&row, &[live(A, 6)]).expect("encodes")),
        Some(B),
    );
    assert!(rr.wait, "B's tag write read A under its lock: B waits");
    let after = rr.value.expect("A kept, revoked");
    assert!(!holds(&row, Some(&after), A, 6), "no renewal accepts it");
    rt().block_on(settle(
        Revoke {
            written: vec![t.clone()],
            wait: true,
            waited: Vec::new(),
            unknown: false,
        },
        None,
        WAIT,
    ));
    assert!(a.lookup(&e).is_none(), "a foreign tag write returned");
    let a2 = ReadLeases::with_node(A, TTL);
    let e2 = cached_over(&a2, b"s", 9, &reads(None));
    a2.renewed(std::slice::from_ref(&e2), &[(row, 9)], Instant::now());
    assert!(a2.lookup(&e2).is_none(), "a revoked tag-row token evicts");
}

/// S4.12 (the held GET with EC on): a GET of an erasure-coded object reads its stripe's StripeDescriptor `0x25` beside
/// the version's rows. Before `0x25` was leased, `want` refused every such GET's read log as unleasable, so no EC GET was
/// ever answered from a lease. ALLOW: the descriptor's lease row is a ReadLease row SEAM-03's registry accepts; a GET
/// that read it is queued for a populate, and a live entry answers the descriptor with no store read. DENY: a write of
/// the descriptor (its publication, or its deletion when the object goes) by this process evicts the entry at once; by
/// another process, the writer revokes this node's holder and waits it out, and the entry is not served after.
#[test]
fn s412_a_get_that_reads_a_stripe_descriptor_is_leasable_and_a_write_revokes_it() {
    use nv_stx_metadata::families::validate_key;
    let mut sd = nv_stx_metadata::key::KeyBuf::namespace(&[0x11; 16], &[0x22; 16], 0x25).unwrap();
    sd.id(&[0xEC; 16]).unwrap();
    let sd = sd.finish().unwrap();
    let row = lease_key(&sd).expect("a StripeDescriptor is leased");
    assert_eq!(validate_key(&row).unwrap().1.name, "ReadLease");
    let reads = vec![
        (head(), Some(b"head-v1".to_vec())),
        (stripe0(), Some(b"gen-7".to_vec())),
        (sd.clone(), Some(b"NVSTXSTR-descriptor".to_vec())),
    ];
    // ALLOW: queued, never refused as unleasable; a live entry answers the descriptor from the lease
    let a = Arc::new(ReadLeases::with_node(A, TTL));
    a.want(b"ec".to_vec(), reads.clone(), served());
    assert_eq!(stat(&a, Stat::Want), 1);
    assert_eq!(
        stat(&a, Stat::WantUnleasable),
        0,
        "a stripe descriptor is leasable"
    );
    let e = cached_over(&a, b"d", 8, &reads);
    let values = a.lookup(&e).expect("a live entry");
    let mut snap = Prefetch::new(TikvPolicySnapshot::leased(
        values,
        Arc::clone(&a),
        e.clone(),
    ));
    let got = rt()
        .block_on(snap.get(sd.clone()))
        .expect("held, never a gap");
    assert_eq!(got, Some(b"NVSTXSTR-descriptor".to_vec()));
    // DENY: this process writes the descriptor
    let a = ReadLeases::with_node(A, TTL);
    let e = cached_over(&a, b"d", 5, &reads);
    assert!(a.lookup(&e).is_some(), "served while held");
    a.evict_written(std::slice::from_ref(&sd));
    assert!(
        a.lookup(&e).is_none(),
        "a written descriptor is never served from the lease"
    );
    // DENY: another process writes it
    let a = ReadLeases::with_node(A, TTL);
    let e = cached_over(&a, b"d", 6, &reads);
    let rr = revoke_row(
        &row,
        Some(&encode_row(&row, &[live(A, 6)]).expect("encodes")),
        Some(B),
    );
    assert!(rr.wait, "B's write read A under its lock: B waits");
    rt().block_on(settle(
        Revoke {
            written: vec![sd.clone()],
            wait: true,
            waited: Vec::new(),
            unknown: false,
        },
        None,
        WAIT,
    ));
    assert!(
        a.lookup(&e).is_none(),
        "a foreign descriptor write returned"
    );
}

/// (b) the PUT's Dispatch view from a read lease (x86 profile, 10 Nov 2026); its exec reads are bed-only (§3.16 (g)).
#[cfg(feature = "bed-config-source")]
mod put_view {
    use super::*;
    use crate::lb_adapter::exec_reads;

    /// A credential record key (family `0x08`) and its by-ID index row (`0x45`): the records a carried Credential guard
    /// reads, in the PUT view's own rounds.
    fn credential() -> Vec<u8> {
        key(0x08, b"AKID")
    }

    fn credential_by_id() -> Vec<u8> {
        key(0x45, &[0x5C; 16])
    }

    /// A carried guard set (stripe 0 at `stripe0_gen` and one bucket's policy), as the lb's decision binds it.
    fn carried(stripe0_gen: u64) -> nv_stx_types::PolicyGuardSet {
        nv_stx_types::PolicyGuardSet::new(vec![
            (
                nv_stx_types::PolicyGuardKey::NsPolicy { stripe: 0 },
                core::num::NonZeroU64::new(stripe0_gen).expect("non-zero"),
            ),
            (
                nv_stx_types::PolicyGuardKey::BucketPolicy {
                    bucket: nv_stx_types::id::BucketId::from_bytes([0x3B; 16]).expect("bucket"),
                },
                core::num::NonZeroU64::new(3).expect("non-zero"),
            ),
        ])
        .expect("a guard set")
    }

    /// The PUT view's reads: the BucketRecord, NsPolicy stripe 0 and the credential pair.
    fn view_reads() -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        vec![
            (bucket_record(), Some(b"bucket-v1".to_vec())),
            (stripe0(), Some(b"gen-7".to_vec())),
            (credential_by_id(), Some(b"cred-index".to_vec())),
            (credential(), Some(b"cred-v1".to_vec())),
        ]
    }

    /// The PUT-view entry key of the test bucket under `guards`.
    fn view_entry(guards: &nv_stx_types::PolicyGuardSet) -> Vec<u8> {
        entry_key(&bucket_record(), &exec_reads::put_view_shape(guards))
    }

    /// A live PUT-view entry of `l` for `guards`, as the keeper's populate would insert it under this node's token `tok`.
    fn cached_view(l: &ReadLeases, guards: &nv_stx_types::PolicyGuardSet, tok: u64) -> Vec<u8> {
        let e = view_entry(guards);
        let reads = view_reads();
        let rows: Vec<(Vec<u8>, u64)> = reads
            .iter()
            .map(|(k, _)| (lease_key(k).expect("every PUT-view read is leasable"), tok))
            .collect();
        let keys: Vec<Vec<u8>> = rows.iter().map(|(r, _)| r.clone()).collect();
        let current = l.tokens(&keys);
        let fresh: Vec<(Vec<u8>, u64)> = rows
            .iter()
            .filter(|(r, t)| current.get(r) != Some(t))
            .cloned()
            .collect();
        let epoch = l.cache.lock().expect("lock").epoch;
        assert!(l.insert(
            e.clone(),
            LeasedValues::new(42, reads.into_iter().collect()),
            rows,
            &fresh,
            Instant::now(),
            epoch
        ));
        e
    }

    /// ALLOW: a second PUT's Dispatch view of the same bucket under the same carried set is answered from the entry with no
    /// store at all (every view key, the guard records included), counted as a hit; the first PUT's read log is leasable
    /// and queued once its view was read. Another carried set, or a GET of the bucket's object, never takes the entry.
    #[test]
    fn pvl_allow_a_put_view_is_answered_from_its_entry_with_no_store_read() {
        let a = Arc::new(ReadLeases::with_node(A, TTL));
        a.want(view_entry(&carried(7)), view_reads(), served());
        assert_eq!(
            a.take_pending().len(),
            1,
            "the first view's reads are leasable and queued for a populate"
        );
        let e = cached_view(&a, &carried(7), 4);
        let hits = stat(&a, Stat::Hit);
        let values = a.lookup(&e).expect("a live entry");
        assert_eq!(stat(&a, Stat::Hit), hits + 1);
        let mut snap = Prefetch::new(TikvPolicySnapshot::leased(
            values,
            Arc::clone(&a),
            e.clone(),
        ));
        rt().block_on(async {
            let keys: Vec<Vec<u8>> = view_reads().into_iter().map(|(k, _)| k).collect();
            let got = snap
                .get_many(keys, 64)
                .await
                .expect("every view key is held");
            assert_eq!(
                got,
                view_reads().into_iter().map(|(_, v)| v).collect::<Vec<_>>()
            );
        });
        // DENY: the entry answers only its own bucket and carried set
        assert!(
            a.lookup(&view_entry(&carried(8))).is_none(),
            "another guard set never takes it"
        );
        assert_eq!(
            exec_reads::put_view_shape(&carried(7)).first(),
            Some(&0xFF),
            "a PUT-view shape never begins like a GET's (a u32 length)"
        );
        assert!(a.lookup(&entry_key(&head(), b"s")).is_none());
    }

    /// DENY: a write to any record of the entry (a credential revoke or disable, a bucket or policy change) is never
    /// answered from it once the write returned. By this process: evicted at once. By another node: the writer revokes
    /// this node's token in its commit and waits it out, so the next PUT's view re-reads TiKV and step 6 refuses the moved
    /// guard.
    #[test]
    fn pvl_deny_a_guard_record_write_is_never_answered_from_the_put_view_entry() {
        for written in [credential(), credential_by_id(), bucket_record(), stripe0()] {
            let a = ReadLeases::with_node(A, TTL);
            let e = cached_view(&a, &carried(7), 5);
            a.evict_written(std::slice::from_ref(&written));
            assert!(
                a.lookup(&e).is_none(),
                "a local write of a view record evicts the entry at once"
            );
        }
        let row = lease_key(&credential()).expect("leased");
        let rr = revoke_row(
            &row,
            Some(&encode_row(&row, &[live(A, 5)]).expect("row")),
            Some(B),
        );
        assert!(rr.wait, "the writer saw this node's holder: it waits");
        assert!(
            !holds(&row, rr.value.as_deref(), A, 5),
            "no renewal accepts the revoked token"
        );
    }

    /// The race (XO condition): a guard-record write commits while a PUT holds the entry. A view taken while the writer is
    /// still in its wait may answer the pre-revocation decision (the write has not returned, so no client has seen it
    /// made); once the writer's wait returned, no view is ever answered from the entry, so a PUT whose view comes after
    /// the revoking write returned is decided on a fresh read and refused on the moved guard. The writer's wait outlasts
    /// the lease of any entry populated before its commit, and a renewal after the commit finds the token revoked.
    #[test]
    fn pvl_race_a_guard_write_during_a_held_view_never_serves_it_after_the_writer_returns() {
        let a = ReadLeases::with_node(A, TTL);
        let e = cached_view(&a, &carried(7), 7);
        let row = lease_key(&credential()).expect("leased");
        let rr = revoke_row(
            &row,
            Some(&encode_row(&row, &[live(A, 7)]).expect("row")),
            Some(B),
        );
        assert!(rr.wait, "the revoke is in the writer's commit; it waits");
        assert!(
            a.lookup(&e).is_some(),
            "during the wait, before the write returned"
        );
        let b = ReadLeases::with_node(A, TTL);
        let e2 = cached_view(&b, &carried(7), 8);
        b.renewed(std::slice::from_ref(&e2), &[(row, 8)], Instant::now());
        assert!(
            b.lookup(&e2).is_none(),
            "a renewal after the revoke never extends the entry"
        );
        rt().block_on(settle(
            Revoke {
                written: vec![credential()],
                wait: true,
                waited: Vec::new(),
                unknown: false,
            },
            None,
            WAIT,
        ));
        assert!(
            a.lookup(&e).is_none(),
            "after the revoking write returned, the PUT view is never answered from the entry"
        );
    }
}
