#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::ops::Range;

use nv_stx_metadata::key::{self, KeyBuf};
use tikv_client::KvPair;

use super::{Placement, RawScan, scan_placed};
use crate::bucket_admin::tests::block_on;

const T: [u8; 16] = [0x11; 16];
const N: [u8; 16] = [0x22; 16];
const B: [u8; 16] = [0x33; 16];
/// The next bucket: its rows must never come back from a read of `B`.
const B2: [u8; 16] = [0x34; 16];

/// A stand-in for TiKV's ordered key space.
#[derive(Default)]
struct Store(BTreeMap<Vec<u8>, Vec<u8>>);

impl RawScan for Store {
    async fn raw_scan(
        &mut self,
        range: Range<Vec<u8>>,
        limit: u32,
    ) -> tikv_client::Result<Vec<KvPair>> {
        Ok(self
            .0
            .range(range)
            .take(limit as usize)
            .map(|(k, v)| KvPair(k.clone().into(), v.clone()))
            .collect())
    }
}

/// `H`: the bucket's ObjectHead header (`ns ‖ 0x10 ‖ bucket`).
fn h(bucket: &[u8; 16]) -> Vec<u8> {
    let mut k = KeyBuf::namespace(&T, &N, 0x10).unwrap();
    k.id(bucket).unwrap();
    k.as_bytes().to_vec()
}

fn head(bucket: &[u8; 16], k: &[u8]) -> Vec<u8> {
    let mut b = KeyBuf::namespace(&T, &N, 0x10).unwrap();
    b.id(bucket).unwrap().esc(k);
    b.finish().unwrap()
}

/// The codec's own group key for `(bucket, k)` and logical `family`, with `tail` appended: the independent oracle of
/// where a grouped head must land.
fn grouped(bucket: &[u8; 16], k: &[u8], family: u8, tail: &[u8]) -> Vec<u8> {
    let mut v = KeyBuf::object_group(&T, &N, bucket, k, family)
        .unwrap()
        .as_bytes()
        .to_vec();
    v.extend_from_slice(tail);
    v
}

const KEYS: [&[u8]; 9] = [
    b"",
    b"\x00",
    b"a",
    b"a\x00",
    b"a\x00b",
    b"a\x01",
    b"ab",
    b"b",
    b"\xff\xff",
];

/// The same objects stored in both layouts: each object's head, and (grouped layout) its other grouped rows around it.
fn stores(rows_per_object: usize) -> (Store, Store) {
    let (mut plain, mut placed) = (Store::default(), Store::default());
    let g = Placement::HEADS_GROUPED;
    for bucket in [&B, &B2] {
        for (i, k) in KEYS.iter().enumerate() {
            let v = vec![bucket[0], u8::try_from(i).unwrap()];
            plain.0.insert(head(bucket, k), v.clone());
            placed.0.insert(g.store_key(head(bucket, k)), v);
            for r in 0..rows_per_object {
                let gen_ = [u8::try_from(r % 251).unwrap() + 1; 16];
                for family in [0x11, 0x12, 0x22] {
                    let row = grouped(bucket, k, family, &gen_);
                    plain.0.insert(row.clone(), vec![0xEE]);
                    placed.0.insert(row, vec![0xEE]);
                }
            }
        }
    }
    (plain, placed)
}

#[test]
fn a_grouped_head_is_stored_at_its_object_groups_head_key_and_read_back_as_itself() {
    let g = Placement::HEADS_GROUPED;
    for k in KEYS {
        let logical = head(&B, k);
        let stored = g.store_key(logical.clone());
        assert_eq!(stored, grouped(&B, k, 0x10, &[]), "{k:?}");
        // the head sorts before every other row of its group
        assert!(stored < grouped(&B, k, 0x11, &[0x01; 16]));
        assert_eq!(g.logical_key(stored), logical);
        assert_eq!(Placement::PLAIN.store_key(logical.clone()), logical);
    }
    // anything that is not a complete head key is stored as it is
    let version = grouped(&B, b"a", 0x11, &[0x01; 16]);
    assert_eq!(g.store_key(version.clone()), version);
    assert_eq!(g.logical_key(version.clone()), version);
    assert_eq!(g.store_key(h(&B)), h(&B));
    let other = KeyBuf::namespace(&T, &N, 0x03).unwrap().finish().unwrap();
    assert_eq!(g.store_key(other.clone()), other);
}

#[test]
fn every_head_range_reads_the_same_rows_in_both_layouts() {
    let (mut plain, mut placed) = stores(3);
    let g = Placement::HEADS_GROUPED;
    let h = h(&B);
    let end = key::strinc(&h).unwrap();
    let mut ranges = vec![h.clone()..end.clone()];
    for k in KEYS {
        // start after `k` (heads_after, a continuation token)
        ranges.push(key::start_after_last(&h, k)..end.clone());
        // from `k` itself
        ranges.push(head(&B, k)..end.clone());
        // up to and including `k`
        let mut incl = head(&B, k);
        incl.push(0x00);
        ranges.push(h.clone()..incl);
        // a prefix range `[H ‖ body(p), strinc(H ‖ body(p)))`
        let mut p = h.clone();
        for b in k.iter() {
            if *b == 0 {
                p.extend_from_slice(&[0x00, 0xFF]);
            } else {
                p.push(*b);
            }
        }
        if let Ok(e) = key::strinc(&p) {
            ranges.push(p..e);
        }
    }
    // the whole family of the namespace
    let fam = KeyBuf::namespace(&T, &N, 0x10).unwrap().finish().unwrap();
    ranges.push(fam.clone()..key::strinc(&fam).unwrap());
    for r in ranges {
        for limit in [1, 2, 3, 5, 100] {
            let want =
                block_on(scan_placed(&mut plain, Placement::PLAIN, r.clone(), limit)).unwrap();
            let want: Vec<_> = want
                .into_iter()
                .map(|KvPair(k, v)| (Vec::<u8>::from(k), v))
                .filter(|(k, _)| k[34] == 0x10)
                .collect();
            let got = block_on(scan_placed(&mut placed, g, r.clone(), limit)).unwrap();
            let got: Vec<_> = got
                .into_iter()
                .map(|KvPair(k, v)| (Vec::<u8>::from(k), v))
                .collect();
            assert_eq!(got, want, "{r:?} limit {limit}");
        }
    }
}

#[test]
fn a_head_range_walks_past_more_group_rows_than_one_request_reads() {
    // 300 objects' worth of other rows per object: more than SCAN_BATCH between two heads
    let (mut plain, mut placed) = stores(100);
    let h = h(&B);
    let r = h.clone()..key::strinc(&h).unwrap();
    let want = block_on(scan_placed(&mut plain, Placement::PLAIN, r.clone(), 100)).unwrap();
    let want: Vec<Vec<u8>> = want
        .into_iter()
        .map(|KvPair(k, _)| Vec::<u8>::from(k))
        .filter(|k| k[34] == 0x10)
        .collect();
    assert_eq!(want.len(), KEYS.len());
    let got = block_on(scan_placed(&mut placed, Placement::HEADS_GROUPED, r, 100)).unwrap();
    let got: Vec<Vec<u8>> = got
        .into_iter()
        .map(|KvPair(k, _)| Vec::<u8>::from(k))
        .collect();
    assert_eq!(got, want);
}

/// The SEAM-03 co-owner's condition 1 (INV-MD-08), on a bucket with 300 other rows per object: a LIST read walks at most
/// [`LIST_WALK_BUDGET`] stored rows per call and names the object to resume after; reading on from each resume returns
/// every head exactly once, in order (none skipped, none twice), and the walked rows are reported for the page's budget.
#[test]
fn a_list_read_walks_a_bounded_number_of_rows_and_resumes_without_skipping_a_head() {
    use super::{LIST_WALK_BUDGET, walk_placed};
    let (mut plain, mut placed) = stores(100);
    let g = Placement::HEADS_GROUPED;
    let h = h(&B);
    let end = key::strinc(&h).unwrap();
    let all = block_on(scan_placed(
        &mut plain,
        Placement::PLAIN,
        h.clone()..end.clone(),
        256,
    ))
    .unwrap();
    let all: Vec<Vec<u8>> = all
        .into_iter()
        .map(|KvPair(k, _)| Vec::<u8>::from(k))
        .filter(|k| k[34] == 0x10)
        .collect();
    let mut got = Vec::new();
    let mut start = h.clone();
    let mut resumed = 0;
    loop {
        let w = block_on(walk_placed(
            &mut placed,
            g,
            start.clone()..end.clone(),
            256,
            LIST_WALK_BUDGET,
        ))
        .unwrap();
        assert!(w.walked <= LIST_WALK_BUDGET, "walked {}", w.walked);
        assert!(w.walked as usize >= w.rows.len());
        got.extend(w.rows.into_iter().map(|KvPair(k, _)| Vec::<u8>::from(k)));
        match w.resume {
            Some(r) => {
                resumed += 1;
                assert_eq!(r[34], 0x10, "a resume position is a logical head key");
                start = r;
                start.push(0x00);
            }
            None => break,
        }
        assert!(resumed < 100, "no progress");
    }
    assert!(
        resumed > 0,
        "harness: the budget must run out on this bucket"
    );
    assert_eq!(got, all);
}

/// Condition 1 for every other head-range read: past [`HEAD_WALK_CAP`] stored rows it fails closed, never an unbounded
/// scan; the same read under the cap answers.
#[test]
fn a_head_range_read_past_its_row_cap_fails_closed() {
    use super::HEAD_WALK_CAP;
    let g = Placement::HEADS_GROUPED;
    let mut s = Store::default();
    // one object's head, then more than the cap of its group's other rows, then a second object
    s.0.insert(g.store_key(head(&B, b"a")), vec![1]);
    for i in 0..=HEAD_WALK_CAP {
        s.0.insert(grouped(&B, b"a", 0x11, &i.to_be_bytes()), vec![2]);
    }
    s.0.insert(g.store_key(head(&B, b"b")), vec![3]);
    let h = h(&B);
    let r = h.clone()..key::strinc(&h).unwrap();
    assert!(block_on(scan_placed(&mut s, g, r.clone(), 256)).is_err());
    // ALLOW: a limit met before the cap answers (the first head is the first row walked)
    let one = block_on(scan_placed(&mut s, g, r, 1)).unwrap();
    assert_eq!(Vec::<u8>::from(one[0].0.clone()), head(&B, b"a"));
}

#[test]
fn the_placement_follows_the_recorded_layout() {
    assert_eq!(Placement::of_layout(3), Some(Placement::PLAIN));
    assert_eq!(Placement::of_layout(4), Some(Placement::HEADS_GROUPED));
    assert_eq!(Placement::of_layout(2), None);
    assert_eq!(Placement::HEADS_GROUPED.layout(), 4);
    assert_eq!(Placement::PLAIN.layout(), 3);
}
