//! SEAM-03 §3.10 ListObjectsV2 pure half: the head range, paging, delimiter roll-up, budgets and resume positions.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use super::*;
use crate::authority::{NamespaceKey, ObjectHeadKey};
use crate::records::publication::HeadSummary;
use nv_stx_types::id::{NamespaceId, TenantId};
use nv_stx_types::name::ObjectKey;

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn bucket(b: u8) -> BucketId {
    BucketId::from_bytes([b; 16]).unwrap()
}

fn raw(ns: &NamespaceScope, b: &BucketId, k: &str) -> Vec<u8> {
    ObjectHeadKey {
        bucket: *b,
        key: ObjectKey::from_wire_bytes(k.as_bytes()).unwrap(),
    }
    .encode_in(ns)
    .unwrap()
}

fn obj(etag: &str) -> Option<(u64, Vec<u8>, u64)> {
    Some((5, etag.as_bytes().to_vec(), 1_700_000_000_000))
}

/// The scan the CP-019 loop runs, over a sorted in-memory key set: the items it emits and the step it stopped on.
fn run(scan: &HeadScan, keys: &[Vec<u8>], start: Vec<u8>, b: &mut PageBuilder<'_>) -> Option<Step> {
    let end = scan.range(b.prefix).unwrap().end;
    let mut sorted: Vec<&Vec<u8>> = keys.iter().collect();
    sorted.sort();
    let mut from = start;
    'outer: loop {
        for k in sorted.iter().filter(|k| ***k >= from && ***k < end) {
            match b.offer(k, obj("e")).unwrap() {
                Step::Next => {}
                Step::Seek(p) => {
                    from = p;
                    continue 'outer;
                }
                s => return Some(s),
            }
        }
        return None;
    }
}

#[test]
fn the_range_holds_exactly_the_buckets_prefixed_heads_and_keys_round_trip() {
    let (n, b) = (ns(2), bucket(3));
    let scan = HeadScan::new(&n, &b).unwrap();
    let r = scan.range(b"photos/").unwrap();
    let inside = raw(&n, &b, "photos/a.jpg");
    assert!(inside >= r.start && inside < r.end);
    // DENY: another bucket, another namespace and another prefix fall outside
    for out in [
        raw(&n, &bucket(4), "photos/a.jpg"),
        raw(&ns(9), &b, "photos/a.jpg"),
        raw(&n, &b, "photo"),
        raw(&n, &b, "photos0"),
    ] {
        assert!(!(out >= r.start && out < r.end));
    }
    assert_eq!(scan.key_of(&inside).unwrap(), b"photos/a.jpg");
    assert_eq!(
        scan.key_of(&raw(&n, &bucket(4), "x")).unwrap_err().code(),
        md::MD_VALUE_MALFORMED
    );
    // a key with a 0x00 byte keeps exact byte order and round-trips
    let z = raw(&n, &b, "a\0b");
    assert_eq!(scan.key_of(&z).unwrap(), b"a\0b");
}

#[test]
fn a_full_page_stops_on_the_next_item_and_resumes_right_after_the_last_one() {
    let (n, b) = (ns(2), bucket(3));
    let scan = HeadScan::new(&n, &b).unwrap();
    let keys: Vec<_> = ["a", "b", "c"].iter().map(|k| raw(&n, &b, k)).collect();
    let mut pb = PageBuilder::new(&scan, b"", b"", 2);
    let stop = run(&scan, &keys, scan.range(b"").unwrap().start, &mut pb);
    assert_eq!(stop, Some(Step::Full));
    let page = pb.finish(stop.as_ref()).unwrap();
    let got: Vec<_> = page.entries.iter().map(|e| e.key.clone()).collect();
    assert_eq!(got, vec![b"a".to_vec(), b"b".to_vec()]);
    let (resume, flags) = page.resume.unwrap();
    let next = scan.resume_start(&resume, flags).unwrap();
    assert!(next > keys[1] && next <= keys[2]);
    // the second page has the rest and is not truncated
    let mut pb2 = PageBuilder::new(&scan, b"", b"", 2);
    let stop2 = run(&scan, &keys, next, &mut pb2);
    let page2 = pb2.finish(stop2.as_ref()).unwrap();
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.entries[0].key, b"c");
    assert!(page2.resume.is_none());
    // exactly max-keys items and nothing after: not truncated
    let mut pb3 = PageBuilder::new(&scan, b"", b"", 3);
    let stop3 = run(&scan, &keys, scan.range(b"").unwrap().start, &mut pb3);
    assert!(pb3.finish(stop3.as_ref()).unwrap().resume.is_none());
}

#[test]
fn a_delimiter_rolls_descendants_into_one_common_prefix_and_seeks_past_them() {
    let (n, b) = (ns(2), bucket(3));
    let scan = HeadScan::new(&n, &b).unwrap();
    let keys: Vec<_> = ["a/1", "a/2", "a/deep/3", "b", "c/x", "d"]
        .iter()
        .map(|k| raw(&n, &b, k))
        .collect();
    let mut pb = PageBuilder::new(&scan, b"", b"/", 1_000);
    let stop = run(&scan, &keys, scan.range(b"").unwrap().start, &mut pb);
    let page = pb.finish(stop.as_ref()).unwrap();
    assert_eq!(page.common_prefixes, vec![b"a/".to_vec(), b"c/".to_vec()]);
    let got: Vec<_> = page.entries.iter().map(|e| e.key.clone()).collect();
    assert_eq!(got, vec![b"b".to_vec(), b"d".to_vec()]);
    // under a prefix, the roll-up starts after the prefix
    let mut pb = PageBuilder::new(&scan, b"a/", b"/", 1_000);
    let stop = run(&scan, &keys, scan.range(b"a/").unwrap().start, &mut pb);
    let page = pb.finish(stop.as_ref()).unwrap();
    assert_eq!(page.common_prefixes, vec![b"a/deep/".to_vec()]);
    assert_eq!(page.entries.len(), 2);
    // a common prefix counts toward max-keys, and a page cut after one resumes past every key it covers
    let mut pb = PageBuilder::new(&scan, b"", b"/", 1);
    let stop = run(&scan, &keys, scan.range(b"").unwrap().start, &mut pb);
    assert_eq!(stop, Some(Step::Full));
    let page = pb.finish(stop.as_ref()).unwrap();
    assert_eq!(page.common_prefixes, vec![b"a/".to_vec()]);
    let (resume, flags) = page.resume.unwrap();
    assert!(flags.after_common_prefix && !flags.exclusive);
    let next = scan.resume_start(&resume, flags).unwrap();
    assert!(next > keys[2] && next <= keys[3]);
}

#[test]
fn hidden_heads_are_not_counted_and_the_scan_budget_resumes_after_the_last_examined_head() {
    let (n, b) = (ns(2), bucket(3));
    let scan = HeadScan::new(&n, &b).unwrap();
    let mut pb = PageBuilder::new(&scan, b"", b"", 1_000);
    let mut last = Vec::new();
    let mut stop = None;
    for i in 0..SCAN_BUDGET {
        last = raw(&n, &b, &format!("k{i:06}"));
        let s = pb.offer(&last, None).unwrap();
        if s != Step::Next {
            stop = Some(s);
            break;
        }
    }
    assert_eq!(stop, Some(Step::Budget));
    let page = pb.finish(stop.as_ref()).unwrap();
    assert!(page.entries.is_empty() && page.common_prefixes.is_empty());
    let (resume, flags) = page.resume.unwrap();
    assert!(flags.exclusive);
    assert!(scan.resume_start(&resume, flags).unwrap() > last);
}

#[test]
fn a_resume_position_outside_the_bucket_or_with_bad_flags_is_token_invalid() {
    let (n, b) = (ns(2), bucket(3));
    let scan = HeadScan::new(&n, &b).unwrap();
    let other = HeadScan::new(&n, &bucket(4)).unwrap();
    let k = raw(&n, &bucket(4), "x");
    let foreign = other.resume_of(&k).unwrap();
    // DENY: another bucket's position, an empty position and both or neither flag
    for (r, f) in [
        (foreign.clone(), EXCLUSIVE),
        (Vec::new(), EXCLUSIVE),
        (
            scan.resume_of(&raw(&n, &b, "x")).unwrap(),
            ResumeFlags::default(),
        ),
        (
            scan.resume_of(&raw(&n, &b, "x")).unwrap(),
            ResumeFlags {
                exclusive: true,
                after_common_prefix: true,
            },
        ),
    ] {
        assert_eq!(
            scan.resume_start(&r, f).unwrap_err().code(),
            md::MD_TOKEN_INVALID
        );
    }
    // PRESERVE: the bucket's own position resumes
    assert!(other.resume_start(&foreign, EXCLUSIVE).unwrap() > k);
}

#[test]
fn only_object_heads_are_listed() {
    let summary = Some(HeadSummary {
        logical_length: 7,
        etag: b"\"abc\"".to_vec(),
        last_modified_ns: 1_700_000_000_123_456_789,
        storage_class: 0,
    });
    let head = |current: Vec<u8>, kind: EntryKind, summary: Option<HeadSummary>| ObjectHead {
        current,
        current_kind: kind as i32,
        summary,
        ..ObjectHead::default()
    };
    assert_eq!(
        visible(&head(vec![1; 16], EntryKind::Object, summary.clone())).unwrap(),
        Some((7, b"\"abc\"".to_vec(), 1_700_000_000_123))
    );
    assert_eq!(
        visible(&head(vec![1; 16], EntryKind::DeleteMarker, None)).unwrap(),
        None
    );
    assert_eq!(
        visible(&head(Vec::new(), EntryKind::Object, summary)).unwrap(),
        None
    );
    assert_eq!(
        visible(&head(vec![1; 16], EntryKind::Object, None))
            .unwrap_err()
            .code(),
        md::MD_VALUE_MALFORMED
    );
}

#[test]
fn the_query_fingerprint_input_separates_prefix_from_delimiter() {
    assert_ne!(
        query_fingerprint_input(b"ab", b"", false),
        query_fingerprint_input(b"a", b"b", false)
    );
    // Per SEAM-07 §3.13, encoding-type is a fingerprint input
    assert_ne!(
        query_fingerprint_input(b"p/", b"/", false),
        query_fingerprint_input(b"p/", b"/", true)
    );
    assert_eq!(
        query_fingerprint_input(b"p/", b"/", true),
        [&[1u8, 1, 0, 2][..], b"p/", &[0, 1], b"/"].concat()
    );
}
