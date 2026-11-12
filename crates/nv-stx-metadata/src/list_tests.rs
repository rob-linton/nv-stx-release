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

/// S6.28 step 2 (the SEAM-03 co-owner's condition 1): stored rows a read walked past without offering them count toward
/// the scan budget. One head offered, then a charge of the rest of the budget: spent, and the page's continuation
/// resumes strictly after the charged position. A charge below the budget is not spent.
#[test]
fn walked_rows_charged_to_the_page_spend_its_scan_budget_and_resume_after_them() {
    let (n, b) = (ns(2), bucket(3));
    let scan = HeadScan::new(&n, &b).unwrap();
    let mut pb = PageBuilder::new(&scan, b"", b"", 1_000);
    assert_eq!(pb.offer(&raw(&n, &b, "a"), obj("e")).unwrap(), Step::Next);
    let walked = raw(&n, &b, "m");
    assert!(!pb.charge(SCAN_BUDGET - 2, &walked).unwrap());
    assert!(pb.charge(1, &walked).unwrap());
    let page = pb.finish(Some(&Step::Budget)).unwrap();
    assert_eq!(page.entries.len(), 1);
    let (resume, flags) = page.resume.unwrap();
    let start = scan.resume_start(&resume, flags).unwrap();
    assert!(start > walked && start < raw(&n, &b, "m0"));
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
        tso_ordered: false,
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

// --- pilot multipart listing (C2 methods 12, 13) ------------------------------------------------------------------

fn upload(n: u8) -> UploadId {
    UploadId::from_bytes([n; 16]).unwrap()
}

fn entry(key: &str, up: u8, ms: u64) -> UploadEntry {
    UploadEntry {
        key: key.as_bytes().to_vec(),
        upload: upload(up),
        initiated_ms: ms,
    }
}

fn part(n: u16) -> PartEntry {
    PartEntry {
        part_number: n,
        size: 5 << 20,
        etag: format!("\"{n:032x}\"").into_bytes(),
        last_modified_ms: 1_700_000_000_000,
    }
}

fn inside(r: &KeyRange, k: &[u8]) -> bool {
    r.start.as_slice() <= k && k < r.end.as_slice()
}

#[test]
fn an_upload_or_part_key_falls_inside_its_range_and_no_other() {
    use crate::authority::{MultipartPartKey, MultipartUploadKey};
    let (s, b) = (ns(1), bucket(2));
    let u = MultipartUploadKey {
        bucket: b,
        upload: upload(3),
    }
    .encode_in(&s)
    .unwrap();
    let r = upload_range(&s, &b).unwrap();
    assert!(inside(&r, &u), "the bucket's upload is in range");
    let other = MultipartUploadKey {
        bucket: bucket(4),
        upload: upload(3),
    }
    .encode_in(&s)
    .unwrap();
    assert!(!inside(&r, &other), "another bucket's upload is not");
    assert!(
        !inside(&upload_range(&ns(5), &b).unwrap(), &u),
        "another namespace's range excludes it"
    );
    let p = MultipartPartKey {
        bucket: b,
        upload: upload(3),
        part: 7,
    }
    .encode_in(&s)
    .unwrap();
    let pr = part_range(&s, &b, &upload(3)).unwrap();
    assert!(inside(&pr, &p), "the upload's part is in range");
    let q = MultipartPartKey {
        bucket: b,
        upload: upload(9),
        part: 7,
    }
    .encode_in(&s)
    .unwrap();
    assert!(!inside(&pr, &q), "another upload's part is not");
}

fn pager_page(
    found: &[UploadEntry],
    prefix: &[u8],
    key_marker: &[u8],
    upload_id_marker: Option<&UploadId>,
    max: u16,
) -> ListUploadsAnswer {
    let mut p = UploadsPager::window(prefix, key_marker, upload_id_marker, max);
    for u in found {
        p.offer(u.clone());
    }
    p.page()
}

fn listed(a: &ListUploadsAnswer) -> Vec<(&[u8], u8)> {
    a.uploads
        .iter()
        .map(|u| (u.key.as_slice(), u.upload.as_bytes()[0]))
        .collect()
}

#[test]
fn uploads_are_listed_by_key_then_upload_id_filtered_and_cut() {
    // offered in scan (upload ID) order, not key order
    let found = vec![
        entry("b", 3, 10),
        entry("a", 2, 20),
        entry("b", 1, 30),
        entry("c/x", 4, 5),
    ];
    let a = pager_page(&found, b"", b"", None, 1_000);
    assert_eq!(
        listed(&a),
        vec![
            (&b"a"[..], 2),
            (&b"b"[..], 1),
            (&b"b"[..], 3),
            (&b"c/x"[..], 4)
        ]
    );
    assert!(!a.is_truncated);
    assert!(a.check_shape().is_ok());
    assert_eq!(
        pager_page(&found, b"b", b"", None, 1_000).uploads.len(),
        2,
        "the prefix filters"
    );
    let cut = pager_page(&found, b"", b"", None, 2);
    assert_eq!(listed(&cut), vec![(&b"a"[..], 2), (&b"b"[..], 1)]);
    assert!(cut.is_truncated, "more uploads than max-uploads");
    assert!(cut.check_shape().is_ok());
    let none = pager_page(&found, b"", b"", None, 0);
    assert!(
        none.uploads.is_empty() && !none.is_truncated,
        "max-uploads 0 is an empty, whole page"
    );
}

#[test]
fn uploads_after_the_markers_start_the_next_page() {
    let found = vec![
        entry("b", 3, 10),
        entry("a", 2, 20),
        entry("b", 1, 30),
        entry("c/x", 4, 5),
    ];
    // key-marker alone: keys above it only, every upload of the marker key excluded
    assert_eq!(
        listed(&pager_page(&found, b"", b"b", None, 1_000)),
        vec![(&b"c/x"[..], 4)]
    );
    // with upload-id-marker: the marker key's uploads above that ID, then the keys above
    assert_eq!(
        listed(&pager_page(&found, b"", b"b", Some(&upload(1)), 1_000)),
        vec![(&b"b"[..], 3), (&b"c/x"[..], 4)]
    );
    // a key-marker below every key lists everything
    assert_eq!(pager_page(&found, b"", b"0", None, 1_000).uploads.len(), 4);
}

#[test]
fn walking_the_pages_by_next_markers_lists_every_upload_once() {
    // 2,500 uploads over 50 keys, offered in a scrambled (scan) order
    let mut found: Vec<UploadEntry> = (0u32..2_500)
        .map(|i| UploadEntry {
            key: format!("k{:02}", (i * 7) % 50).into_bytes(),
            upload: UploadId::from_bytes({
                let mut b = [0u8; 16];
                b[..4].copy_from_slice(&(i.wrapping_mul(2_654_435_761) | 1).to_be_bytes());
                b[15] = 1;
                b
            })
            .unwrap(),
            initiated_ms: u64::from(i),
        })
        .collect();
    found.reverse();
    let mut seen = Vec::new();
    let (mut km, mut um): (Vec<u8>, Option<UploadId>) = (Vec::new(), None);
    for _ in 0..10 {
        let a = pager_page(&found, b"", &km, um.as_ref(), 1_000);
        assert!(a.check_shape().is_ok());
        seen.extend(
            a.uploads
                .iter()
                .map(|u| (u.key.clone(), *u.upload.as_bytes())),
        );
        if !a.is_truncated {
            break;
        }
        let last = a.uploads.last().unwrap();
        km = last.key.clone();
        um = Some(last.upload);
    }
    let mut want: Vec<(Vec<u8>, [u8; 16])> = found
        .iter()
        .map(|u| (u.key.clone(), *u.upload.as_bytes()))
        .collect();
    want.sort();
    assert_eq!(
        seen, want,
        "three pages list all 2,500 uploads once, in order"
    );
}

#[test]
fn parts_after_the_marker_are_paged_with_the_last_number_as_next_marker() {
    let parts: Vec<PartEntry> = (1..=5).map(part).collect();
    let numbers = |a: &ListPartsAnswer| a.parts.iter().map(|p| p.part_number).collect::<Vec<_>>();
    let who = nv_stx_types::id::PrincipalId::from_bytes([0x51; 16]).expect("principal");
    let all = parts_page(who, parts.clone(), 0, 1_000);
    assert_eq!(numbers(&all), vec![1, 2, 3, 4, 5]);
    assert!(!all.is_truncated);
    assert_eq!(all.next_part_number_marker, 0);
    assert_eq!(
        all.initiator, who,
        "every page names the upload's initiator"
    );
    let first = parts_page(who, parts.clone(), 0, 2);
    assert_eq!(numbers(&first), vec![1, 2]);
    assert!(first.is_truncated);
    assert_eq!(first.next_part_number_marker, 2);
    let next = parts_page(who, parts.clone(), first.next_part_number_marker, 2);
    assert_eq!(numbers(&next), vec![3, 4]);
    let last = parts_page(who, parts.clone(), 4, 2);
    assert_eq!(numbers(&last), vec![5]);
    assert!(!last.is_truncated);
    let none = parts_page(who, parts, 0, 0);
    assert_eq!(none.initiator, who);
    assert!(
        none.parts.is_empty() && !none.is_truncated,
        "max-parts 0 is an empty page"
    );
    for a in [&all, &first, &next, &last, &none] {
        assert!(a.check_shape().is_ok());
    }
}

/// S4.2 (h): the size-range scan covers exactly the entries of sizes `min..=max` (both ends inclusive), in (size, key)
/// order; `entry_of` returns the key and generation and refuses an entry outside the range; a resume moves only
/// inside the field.
#[test]
fn a_size_range_scan_is_inclusive_and_ordered_by_size_then_key() {
    use crate::authority::IndexEntryKey;
    use crate::key::IndexValue;
    let (s, b) = (ns(2), bucket(7));
    let g = nv_stx_types::id::InternalGenerationId::from_bytes([0x47; 16]).unwrap();
    let entry = |size: u64, k: &str| {
        IndexEntryKey {
            bucket: b,
            field_id: crate::records::index::FIELD_SIZE,
            value: IndexValue::U64(size),
            key: ObjectKey::from_wire_bytes(k.as_bytes()).unwrap(),
            generation: g,
        }
        .encode_in(&s)
        .unwrap()
    };
    let scan = IndexScan::size_range(&s, &b, 10, 20).unwrap();
    let r = scan.range(b"ignored/").unwrap();
    let inside = [
        entry(10, "a"),
        entry(10, "b"),
        entry(15, "a"),
        entry(20, "z"),
    ];
    let outside = [entry(9, "z"), entry(21, "a"), entry(u64::MAX, "a")];
    for k in &inside {
        assert!(r.start <= *k && *k < r.end);
        let (key, gen_) = scan.entry_of(k).unwrap();
        assert_eq!(gen_, g);
        assert!(!key.is_empty());
    }
    for k in &outside {
        assert!(*k < r.start || *k >= r.end);
        assert!(scan.entry_of(k).is_err(), "outside the range is a fault");
    }
    assert!(inside.windows(2).all(|w| w[0] < w[1]));
    // u64::MAX as the upper bound still has a finite end above every entry
    let top = IndexScan::size_range(&s, &b, 0, u64::MAX).unwrap();
    let tr = top.range(b"").unwrap();
    assert!(entry(u64::MAX, "zzz") < tr.end && entry(0, "a") >= tr.start);
    // min > max is never built
    assert!(IndexScan::size_range(&s, &b, 2, 1).is_err());
    // a content-type entry of the same bucket is outside the size field
    let ct = IndexScan::content_type(&s, &b, "text/plain").unwrap();
    assert!(scan.entry_of(&ct.range(b"").unwrap().start).is_err());
    // a resume after an entry stays in the field; one from the content-type field does not open it
    let at = scan.resume_of(&inside[1]).unwrap();
    assert!(scan.resume_start(&at, EXCLUSIVE).unwrap() > inside[1]);
    let foreign = ct.resume_of(&ct.range(b"").unwrap().start).unwrap();
    assert!(scan.resume_start(&foreign, EXCLUSIVE).is_err());
    // the size fingerprint differs from the prefix and content-type ones, and binds both bounds
    let f = size_search_fingerprint_input(b"p/", 10, 20);
    assert_ne!(f, size_search_fingerprint_input(b"p/", 10, 21));
    assert_ne!(f, size_search_fingerprint_input(b"p/", 11, 20));
    assert_ne!(f, search_fingerprint_input(b"p/"));
    assert_ne!(f, index_search_fingerprint_input(b"p/", "x"));
}
