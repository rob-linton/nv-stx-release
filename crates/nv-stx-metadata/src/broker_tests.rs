//! The broker codec's own checks; the byte form is held by the golden fixtures in `tests/ct_md_broker_wire.rs`.
#![allow(clippy::indexing_slicing)]

use super::*;
use nv_stx_errors::err;

fn principal() -> PrincipalId {
    PrincipalId::from_bytes([0x41; 16]).unwrap()
}

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}

fn search(prefix: &[u8], page: u16, cursor: Option<Vec<u8>>) -> BrokerRequest {
    BrokerRequest {
        principal: principal(),
        scope: scope(),
        trace: None,
        op: BrokerOp::Search(SearchKeyPrefix {
            bucket: BucketName::new("photos").unwrap(),
            key_prefix: prefix.to_vec(),
            page_size: NonZeroU16::new(page).unwrap(),
            cursor,
            content_type: None,
            want_count: false,
            facets: vec![],
            size_range: None,
        }),
    }
}

fn with_facets(mut r: BrokerRequest, want_count: bool, facets: &[&str]) -> BrokerRequest {
    let BrokerOp::Search(s) = &mut r.op else {
        panic!("not a search")
    };
    s.want_count = want_count;
    s.facets = facets.iter().map(|f| (*f).to_owned()).collect();
    r
}

fn counted_page(count: Option<CountResult>, facets: &[&str]) -> BrokerAnswer {
    BrokerAnswer::Page(SearchPage {
        count,
        facets: facets
            .iter()
            .map(|f| FacetResult {
                field: (*f).to_owned(),
                values: vec![FacetValue {
                    value: b"image/jpeg".to_vec(),
                    count: 2,
                }],
                exact: true,
            })
            .collect(),
        ..SearchPage::default()
    })
}

#[test]
fn want_count_and_facets_round_trip_and_their_bounds_hold() {
    let r = with_facets(search(b"", 10, None), true, &["content_type"]);
    assert_eq!(decode_request(&encode_request(&r).unwrap()).unwrap(), r);
    let four = with_facets(search(b"", 10, None), false, &["a", "b", "c", "d"]);
    assert_eq!(
        decode_request(&encode_request(&four).unwrap()).unwrap(),
        four
    );
    // DENY: five names, a 65-byte name, an empty name, a name twice; refused on encode as on decode
    let long = "n".repeat(FACET_NAME_MAX + 1);
    for bad in [
        vec!["a", "b", "c", "d", "e"],
        vec![long.as_str()],
        vec![""],
        vec!["content_type", "content_type"],
    ] {
        let r = with_facets(search(b"", 10, None), false, &bad);
        assert!(encode_request(&r).is_err(), "{bad:?}");
        let mut w =
            pb::BrokerRequest::decode(encode_request(&search(b"", 10, None)).unwrap().as_slice())
                .unwrap();
        w.search.as_mut().unwrap().facets = bad.iter().map(|s| (*s).to_owned()).collect();
        assert!(decode_request(&w.encode_to_vec()).is_err(), "{bad:?}");
    }
}

/// S4.2 (h): a size range round-trips with either bound or both (min == max included, 0 and u64::MAX explicit);
/// neither bound and min > max are refused on encode as on decode; a page answering it must carry a watermark.
#[test]
fn a_size_range_round_trips_and_its_bounds_hold() {
    let sized = |min, max| {
        let mut r = search(b"", 10, None);
        let BrokerOp::Search(s) = &mut r.op else {
            panic!("not a search")
        };
        s.size_range = Some(SizeRange { min, max });
        r
    };
    for (min, max) in [
        (Some(0), None),
        (None, Some(u64::MAX)),
        (Some(5), Some(5)),
        (Some(1), Some(64 << 20)),
    ] {
        let r = sized(min, max);
        assert_eq!(
            decode_request(&encode_request(&r).unwrap()).unwrap(),
            r,
            "{min:?}..={max:?}"
        );
    }
    assert_eq!(
        SizeRange {
            min: None,
            max: Some(9)
        }
        .bounds(),
        (0, 9)
    );
    assert_eq!(
        SizeRange {
            min: Some(3),
            max: None
        }
        .bounds(),
        (3, u64::MAX)
    );
    // DENY: no bound, min above max
    for (min, max) in [(None, None), (Some(8), Some(7))] {
        let r = sized(min, max);
        assert!(encode_request(&r).is_err(), "{min:?}..={max:?}");
        let mut w =
            pb::BrokerRequest::decode(encode_request(&search(b"", 10, None)).unwrap().as_slice())
                .unwrap();
        w.search.as_mut().unwrap().size_range = Some(pb::SizeRange { min, max });
        assert!(
            decode_request(&w.encode_to_vec()).is_err(),
            "{min:?}..={max:?}"
        );
    }
    // a page answering a size search carries a watermark; a plain page does not fit it
    let r = sized(Some(1), None);
    let BrokerOp::Search(s) = &r.op else {
        panic!("not a search")
    };
    let plain = encode_answer(&BrokerAnswer::Page(SearchPage::default())).unwrap();
    assert!(decode_answer_for(&plain, s).is_err());
    let indexed = BrokerAnswer::Page(SearchPage {
        watermark: Some(Watermark {
            snapshot_ts: 1,
            frontier: vec![0],
        }),
        ..SearchPage::default()
    });
    assert_eq!(
        decode_answer_for(&encode_answer(&indexed).unwrap(), s).unwrap(),
        indexed
    );
}

#[test]
fn a_page_carries_a_count_and_facets_only_when_asked() {
    let asked = with_facets(search(b"", 10, None), true, &["content_type"]);
    let BrokerOp::Search(asked) = &asked.op else {
        panic!("not a search")
    };
    let plain = search(b"", 10, None);
    let BrokerOp::Search(plain) = &plain.op else {
        panic!("not a search")
    };
    let page = counted_page(
        Some(CountResult {
            value: 3,
            exact: true,
        }),
        &["content_type"],
    );
    let bytes = encode_answer(&page).unwrap();
    assert_eq!(decode_answer_for(&bytes, asked).unwrap(), page);
    // DENY: the same page answering a request that asked for neither; a count missing; another field
    assert!(decode_answer_for(&bytes, plain).is_err());
    let no_count = encode_answer(&counted_page(None, &["content_type"])).unwrap();
    assert!(decode_answer_for(&no_count, asked).is_err());
    let other = encode_answer(&counted_page(
        Some(CountResult {
            value: 0,
            exact: false,
        }),
        &["size"],
    ))
    .unwrap();
    assert!(decode_answer_for(&other, asked).is_err());
    // a refusal fits any request
    let refused = encode_answer(&BrokerAnswer::Refused(err::ERR_FEATURE_DISABLED)).unwrap();
    assert!(decode_answer_for(&refused, asked).is_ok());
    // DENY: 101 values, a 1,025-byte value, five facets
    let mut w = pb::BrokerAnswer::decode(bytes.as_slice()).unwrap();
    w.page.as_mut().unwrap().facets[0].values = vec![
        pb::FacetValue {
            value: b"v".to_vec(),
            count: 1
        };
        FACET_VALUES_MAX + 1
    ];
    assert!(decode_answer(&w.encode_to_vec()).is_err());
    w.page.as_mut().unwrap().facets[0].values = vec![pb::FacetValue {
        value: vec![b'v'; FACET_VALUE_MAX + 1],
        count: 1,
    }];
    assert!(decode_answer(&w.encode_to_vec()).is_err());
    let five = counted_page(None, &["a", "b", "c", "d", "e"]);
    assert!(encode_answer(&five).is_err());
}

#[test]
fn a_request_round_trips_and_its_bounds_hold() {
    let r = search(b"a/", 1000, Some(vec![7; 40]));
    assert_eq!(decode_request(&encode_request(&r).unwrap()).unwrap(), r);
    let mut t = r.clone();
    t.trace = Some([9; 32]);
    assert_eq!(decode_request(&encode_request(&t).unwrap()).unwrap(), t);
    // the empty prefix is every key
    let all = search(b"", 1, None);
    assert_eq!(decode_request(&encode_request(&all).unwrap()).unwrap(), all);
    // refused on encode as on decode: 1,001 hits, a 1,025-byte prefix
    assert!(encode_request(&search(b"", 1001, None)).is_err());
    assert!(encode_request(&search(&[b'k'; 1025], 1, None)).is_err());
}

#[test]
fn a_malformed_request_is_refused_before_any_read() {
    let good =
        pb::BrokerRequest::decode(encode_request(&search(b"a", 5, None)).unwrap().as_slice())
            .unwrap();
    let bad = |f: &dyn Fn(&mut pb::BrokerRequest)| {
        let mut w = good.clone();
        f(&mut w);
        decode_request(&w.encode_to_vec()).unwrap_err()
    };
    bad(&|w| w.principal = vec![0; 16]);
    bad(&|w| w.principal = vec![1; 15]);
    bad(&|w| w.tenant = vec![]);
    bad(&|w| w.namespace = vec![0; 16]);
    bad(&|w| w.trace = vec![1; 31]);
    bad(&|w| w.search = None);
    bad(&|w| w.search.as_mut().unwrap().page_size = 0);
    bad(&|w| w.search.as_mut().unwrap().page_size = 65_537);
    bad(&|w| w.search.as_mut().unwrap().bucket_name = b"Not_A_Bucket".to_vec());
    bad(&|w| w.search.as_mut().unwrap().bucket_name = vec![0xFF, 0xFE, 0x61]);
    bad(&|w| w.search.as_mut().unwrap().cursor = vec![0; CURSOR_MAX + 1]);
    assert!(decode_request(&[0xFF; 8]).is_err());
    assert!(decode_request(&vec![0u8; REQUEST_MAX as usize + 1]).is_err());
}

#[test]
fn an_answer_is_exactly_one_of_a_page_and_a_registered_refusal() {
    let page = BrokerAnswer::Page(SearchPage {
        hits: vec![SearchHit {
            key: b"a/1".to_vec(),
            logical_length: 7,
            etag: b"\"abc\"".to_vec(),
            last_modified_ms: 1_700_000_000_000,
        }],
        next: Some(vec![3; 20]),
        ..SearchPage::default()
    });
    assert_eq!(decode_answer(&encode_answer(&page).unwrap()).unwrap(), page);
    let empty = BrokerAnswer::Page(SearchPage::default());
    assert_eq!(
        decode_answer(&encode_answer(&empty).unwrap()).unwrap(),
        empty
    );
    let refused = BrokerAnswer::Refused(err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(
        decode_answer(&encode_answer(&refused).unwrap()).unwrap(),
        refused
    );
    // neither, both, an unregistrable code
    assert!(decode_answer(&pb::BrokerAnswer::default().encode_to_vec()).is_err());
    let both = pb::BrokerAnswer {
        page: Some(pb::SearchPage::default()),
        refused: err::ERR_INTERNAL.get(),
        indexes: None,
        counts: None,
        health: None,
        roll: None,
    };
    assert!(decode_answer(&both.encode_to_vec()).is_err());
    // a page and an index list together, and an index list beside a refusal
    let page_and_list = pb::BrokerAnswer {
        page: Some(pb::SearchPage::default()),
        refused: 0,
        indexes: Some(pb::IndexList::default()),
        counts: None,
        health: None,
        roll: None,
    };
    assert!(decode_answer(&page_and_list.encode_to_vec()).is_err());
    let list_and_refusal = pb::BrokerAnswer {
        page: None,
        refused: err::ERR_INTERNAL.get(),
        indexes: Some(pb::IndexList::default()),
        counts: None,
        health: None,
        roll: None,
    };
    assert!(decode_answer(&list_and_refusal.encode_to_vec()).is_err());
    let odd = pb::BrokerAnswer {
        page: None,
        refused: 0x8000_0001,
        indexes: None,
        counts: None,
        health: None,
        roll: None,
    };
    assert!(decode_answer(&odd.encode_to_vec()).is_err());
    // S4.2 C1: counts beside a page or a refusal, and counts read at timestamp 0
    let counts = || pb::VersionCounts {
        bucket_id: vec![7; 16],
        snapshot_ts: 9,
        versions: 3,
        delete_markers: 1,
    };
    let page_and_counts = pb::BrokerAnswer {
        page: Some(pb::SearchPage::default()),
        refused: 0,
        indexes: None,
        counts: Some(counts()),
        health: None,
        roll: None,
    };
    assert!(decode_answer(&page_and_counts.encode_to_vec()).is_err());
    let counts_and_refusal = pb::BrokerAnswer {
        page: None,
        refused: err::ERR_INTERNAL.get(),
        indexes: None,
        counts: Some(counts()),
        health: None,
        roll: None,
    };
    assert!(decode_answer(&counts_and_refusal.encode_to_vec()).is_err());
    let at_zero = pb::BrokerAnswer {
        page: None,
        refused: 0,
        indexes: None,
        counts: Some(pb::VersionCounts {
            snapshot_ts: 0,
            ..counts()
        }),
        health: None,
        roll: None,
    };
    assert!(decode_answer(&at_zero.encode_to_vec()).is_err());
    let zero_bucket = pb::BrokerAnswer {
        page: None,
        refused: 0,
        indexes: None,
        counts: Some(pb::VersionCounts {
            bucket_id: vec![0; 16],
            ..counts()
        }),
        health: None,
        roll: None,
    };
    assert!(decode_answer(&zero_bucket.encode_to_vec()).is_err());
    let good = pb::BrokerAnswer {
        page: None,
        refused: 0,
        indexes: None,
        counts: Some(counts()),
        health: None,
        roll: None,
    };
    match decode_answer(&good.encode_to_vec()).unwrap() {
        BrokerAnswer::Counts(c) => {
            assert_eq!((c.snapshot_ts, c.versions, c.delete_markers), (9, 3, 1));
        }
        _ => panic!("counts decoded as another answer"),
    }
    // a hit with an empty key or an over-long ETag
    let mut w = pb::BrokerAnswer::decode(encode_answer(&page).unwrap().as_slice()).unwrap();
    w.page.as_mut().unwrap().hits[0].etag = vec![b'e'; ETAG_MAX + 1];
    assert!(decode_answer(&w.encode_to_vec()).is_err());
    w.page.as_mut().unwrap().hits[0] = pb::SearchHit::default();
    assert!(decode_answer(&w.encode_to_vec()).is_err());
}

#[test]
fn the_frame_header_is_bounded_before_the_body() {
    let h = frame_header(10, REQUEST_MAX).unwrap();
    assert_eq!(&h[..4], b"NVMB");
    assert_eq!(read_frame_header(&h, REQUEST_MAX).unwrap(), 10);
    // DENY: a length over the direction's bound, another magic
    let big = frame_header(ANSWER_MAX as usize, ANSWER_MAX).unwrap();
    assert!(read_frame_header(&big, REQUEST_MAX).is_err());
    assert!(frame_header(REQUEST_MAX as usize + 1, REQUEST_MAX).is_err());
    let mut other = h;
    other[0] = b'X';
    assert!(read_frame_header(&other, REQUEST_MAX).is_err());
}

fn list_request() -> BrokerRequest {
    BrokerRequest {
        op: BrokerOp::ListIndexes(ListIndexes {
            bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
        }),
        ..search(b"", 1, None)
    }
}

fn ready(field: &str) -> IndexStatus {
    IndexStatus {
        field: field.to_owned(),
        state: crate::records::index::IndexState::Ready,
        definition_generation: core::num::NonZeroU64::new(2).unwrap(),
        required: false,
        watermark: Some(Watermark {
            snapshot_ts: 9,
            frontier: vec![3; WATERMARK_PARTITIONS_MAX],
        }),
    }
}

#[test]
fn a_list_of_indexes_round_trips_and_carries_exactly_one_operation() {
    let r = list_request();
    assert_eq!(decode_request(&encode_request(&r).unwrap()).unwrap(), r);
    // DENY: both operations, a bucket ID that is all zero or not 16 bytes
    let mut w = pb::BrokerRequest::decode(encode_request(&r).unwrap().as_slice()).unwrap();
    let mut both = w.clone();
    both.search =
        pb::BrokerRequest::decode(encode_request(&search(b"a", 5, None)).unwrap().as_slice())
            .unwrap()
            .search;
    assert_eq!(
        decode_request(&both.encode_to_vec()).unwrap_err().why,
        "more than one operation"
    );
    w.list_indexes.as_mut().unwrap().bucket_id = vec![0; 16];
    assert!(decode_request(&w.encode_to_vec()).is_err());
    w.list_indexes.as_mut().unwrap().bucket_id = vec![0x42; 17];
    assert!(decode_request(&w.encode_to_vec()).is_err());
}

#[test]
fn an_index_list_is_bounded_and_a_ready_index_names_its_watermark() {
    let list = BrokerAnswer::Indexes(IndexList {
        indexes: vec![ready(INDEX_FIELD_CONTENT_TYPE)],
    });
    assert_eq!(decode_answer(&encode_answer(&list).unwrap()).unwrap(), list);
    // the most it holds: 64 indexes of 64-byte fields, each with a 256-partition watermark
    let most = BrokerAnswer::Indexes(IndexList {
        indexes: (0..INDEXES_MAX)
            .map(|i| ready(&format!("{i:064}")))
            .collect(),
    });
    let bytes = encode_answer(&most).unwrap();
    assert!(bytes.len() < ANSWER_MAX as usize);
    assert_eq!(decode_answer(&bytes).unwrap(), most);
    // DENY on encode as on decode: 65 indexes, a field twice, a Ready index without a watermark, a 257-entry frontier
    let refused = |l: IndexList| encode_answer(&BrokerAnswer::Indexes(l)).unwrap_err();
    let mut over = IndexList {
        indexes: (0..INDEXES_MAX).map(|i| ready(&format!("{i}"))).collect(),
    };
    over.indexes.push(ready("one-more"));
    assert_eq!(refused(over).why, "more than 64 indexes");
    assert_eq!(
        refused(IndexList {
            indexes: vec![ready("a"), ready("a")]
        })
        .why,
        "index field named twice"
    );
    let mut bare = ready("a");
    bare.watermark = None;
    assert_eq!(
        refused(IndexList {
            indexes: vec![bare.clone()]
        })
        .why,
        "a ready index without a watermark"
    );
    // ALLOW: the same index while it is still Building needs no watermark
    bare.state = crate::records::index::IndexState::Building;
    assert!(
        encode_answer(&BrokerAnswer::Indexes(IndexList {
            indexes: vec![bare]
        }))
        .is_ok()
    );
    let mut wide = ready("a");
    wide.watermark.as_mut().unwrap().frontier = vec![1; WATERMARK_PARTITIONS_MAX + 1];
    assert!(
        encode_answer(&BrokerAnswer::Indexes(IndexList {
            indexes: vec![wide]
        }))
        .is_err()
    );
    // the pairing refuses an index list for a search and a page for a list of indexes
    let search_op = search(b"", 1, None).op;
    assert!(check_answer_op(&search_op, &list).is_err());
    assert!(
        check_answer_op(
            &list_request().op,
            &BrokerAnswer::Page(SearchPage::default())
        )
        .is_err()
    );
    assert!(check_answer_op(&list_request().op, &list).is_ok());
}

fn health() -> MetaHealth {
    MetaHealth {
        members: vec![PdMember {
            name: "pd-1".into(),
            client_urls: vec!["https://127.0.0.1:2379".into()],
            healthy: true,
        }],
        stores: vec![TikvStore {
            id: 1,
            address: "127.0.0.1:20160".into(),
            up: true,
        }],
        max_replicas: 1,
        down_peer_regions: 0,
        miss_peer_regions: 0,
    }
}

/// OQ-D0-17 (B) slice 1. ALLOW: the meta-health read round-trips with and without a trace, and its view round-trips.
/// DENY: the read carries no principal or scope (one set is refused), never beside another operation, and the scoped
/// decoder refuses it.
#[test]
fn the_meta_health_read_carries_no_scope() {
    for trace in [None, Some([7u8; 32])] {
        let r = MetaHealthRequest { trace };
        assert_eq!(
            decode_call(&encode_meta_health_request(&r)).unwrap(),
            BrokerCall::MetaHealth(r)
        );
        assert!(decode_request(&encode_meta_health_request(&r)).is_err());
    }
    let with = |f: &dyn Fn(&mut pb::BrokerRequest)| {
        let mut w = pb::BrokerRequest::decode(
            encode_meta_health_request(&MetaHealthRequest::default()).as_slice(),
        )
        .unwrap();
        f(&mut w);
        decode_call(&w.encode_to_vec())
    };
    for (why, f) in [
        (
            "principal",
            &(|w: &mut pb::BrokerRequest| w.principal = vec![0x41; 16])
                as &dyn Fn(&mut pb::BrokerRequest),
        ),
        ("tenant", &|w: &mut pb::BrokerRequest| {
            w.tenant = vec![0x11; 16]
        }),
        ("namespace", &|w: &mut pb::BrokerRequest| {
            w.namespace = vec![0x22; 16]
        }),
        ("a search too", &|w: &mut pb::BrokerRequest| {
            w.search = Some(pb::SearchKeyPrefix {
                bucket_name: b"photos".to_vec(),
                page_size: 1,
                ..pb::SearchKeyPrefix::default()
            })
        }),
        ("counts too", &|w: &mut pb::BrokerRequest| {
            w.count_versions = Some(pb::CountVersions {
                bucket_id: vec![0x42; 16],
            })
        }),
        ("a short trace", &|w: &mut pb::BrokerRequest| {
            w.trace = vec![1; 31]
        }),
    ] {
        assert!(with(f).is_err(), "{why}");
    }
    // a scoped request still decodes as one
    assert!(matches!(
        decode_call(&encode_request(&search(b"a", 5, None)).unwrap()).unwrap(),
        BrokerCall::Scoped(_)
    ));
}

/// OQ-D0-17 (B) slice 1: the meta-health view's bounds and pairing. ALLOW: the view round-trips. DENY: no member, a
/// member or store twice, a member with no URL, a store ID 0, `max_replicas` 0, empty or over-long text, and the
/// view beside another answer; the scoped operations refuse a view, and the meta-health decoder refuses a page.
#[test]
fn the_meta_health_view_is_bounded_and_paired() {
    let a = BrokerAnswer::Health(health());
    let bytes = encode_answer(&a).unwrap();
    assert_eq!(decode_answer(&bytes).unwrap(), a);
    assert_eq!(decode_health_answer(&bytes).unwrap(), a);
    let refused = BrokerAnswer::Refused(err::ERR_DEADLINE_EXCEEDED);
    assert_eq!(
        decode_health_answer(&encode_answer(&refused).unwrap()).unwrap(),
        refused
    );
    let page = encode_answer(&BrokerAnswer::Page(SearchPage::default())).unwrap();
    assert!(decode_health_answer(&page).is_err());
    for op in [search(b"", 1, None).op, list_request().op] {
        assert!(check_answer_op(&op, &a).is_err());
    }
    type Break = Box<dyn Fn(&mut MetaHealth)>;
    let bad: Vec<(&str, Break)> = vec![
        ("no member", Box::new(|h| h.members.clear())),
        (
            "member twice",
            Box::new(|h| {
                let m = h.members[0].clone();
                h.members.push(m);
            }),
        ),
        ("no url", Box::new(|h| h.members[0].client_urls.clear())),
        ("empty name", Box::new(|h| h.members[0].name.clear())),
        (
            "long url",
            Box::new(|h| h.members[0].client_urls[0] = "u".repeat(HEALTH_TEXT_MAX + 1)),
        ),
        ("store id 0", Box::new(|h| h.stores[0].id = 0)),
        (
            "store twice",
            Box::new(|h| {
                let s = h.stores[0].clone();
                h.stores.push(s);
            }),
        ),
        ("empty address", Box::new(|h| h.stores[0].address.clear())),
        ("max_replicas 0", Box::new(|h| h.max_replicas = 0)),
    ];
    for (why, f) in &bad {
        let mut h = health();
        f(&mut h);
        assert!(
            encode_answer(&BrokerAnswer::Health(h.clone())).is_err(),
            "{why}"
        );
        // the reader refuses what the writer would not send
        let w = pb::BrokerAnswer {
            health: Some(pb::MetaHealthAnswer {
                members: h
                    .members
                    .iter()
                    .map(|m| pb::PdMember {
                        name: m.name.clone(),
                        client_urls: m.client_urls.clone(),
                        healthy: m.healthy,
                    })
                    .collect(),
                stores: h
                    .stores
                    .iter()
                    .map(|s| pb::TikvStore {
                        id: s.id,
                        address: s.address.clone(),
                        up: s.up,
                    })
                    .collect(),
                max_replicas: h.max_replicas,
                down_peer_regions: 0,
                miss_peer_regions: 0,
            }),
            ..pb::BrokerAnswer::default()
        };
        assert!(decode_answer(&w.encode_to_vec()).is_err(), "{why}");
    }
    // the view beside a refusal or a page
    let mut w = pb::BrokerAnswer::decode(bytes.as_slice()).unwrap();
    w.refused = err::ERR_INTERNAL.get();
    assert!(decode_answer(&w.encode_to_vec()).is_err());
    let mut w = pb::BrokerAnswer::decode(bytes.as_slice()).unwrap();
    w.page = Some(pb::SearchPage::default());
    assert!(decode_answer(&w.encode_to_vec()).is_err());
}

/// OQ-D0-17 (B) slice 3: the member-roll call. The bytes are written by hand from md-broker.v1.proto (field 14,
/// length-delimited; inside it 1 varint, 2 varint, 3 string, 4 bytes), an oracle independent of prost.
#[test]
fn the_meta_roll_call_carries_no_scope_and_one_member() {
    // the holder: 0x22 0x10 = field 4 wire type 2, 16 bytes
    let holder = [&[0x22u8, 0x10][..], &[0x5A; 16]].concat();
    let roll = |inner: &[u8]| {
        let inner = [inner, &holder].concat();
        [vec![0x72, u8::try_from(inner.len()).unwrap()], inner].concat()
    };
    // drain store 7: 0x72 = field 14 wire type 2; 0x08 0x02 action 2; 0x10 0x07 store_id 7
    let drain = roll(&[0x08, 0x02, 0x10, 0x07]);
    assert_eq!(drain[1], 0x16);
    let want = MetaRollRequest {
        trace: None,
        action: RollAction::Drain,
        member: RollMember::Store(7),
        holder: [0x5A; 16],
    };
    assert_eq!(
        decode_call(&drain).unwrap(),
        BrokerCall::MetaRoll(want.clone())
    );
    assert_eq!(encode_meta_roll_request(&want).unwrap(), drain);
    // read PD member "pd-2": 0x08 0x01 action 1; 0x1a 0x04 "pd-2"
    let read = roll(&[0x08, 0x01, 0x1a, 0x04, b'p', b'd', b'-', b'2']);
    let want = MetaRollRequest {
        trace: None,
        action: RollAction::Read,
        member: RollMember::Pd("pd-2".into()),
        holder: [0x5A; 16],
    };
    assert_eq!(
        decode_call(&read).unwrap(),
        BrokerCall::MetaRoll(want.clone())
    );
    assert_eq!(encode_meta_roll_request(&want).unwrap(), read);
    // hold (action 4) of store 7 for the holder
    let hold = roll(&[0x08, 0x04, 0x10, 0x07]);
    assert_eq!(
        decode_call(&hold).unwrap(),
        BrokerCall::MetaRoll(MetaRollRequest {
            trace: None,
            action: RollAction::Hold,
            member: RollMember::Store(7),
            holder: [0x5A; 16],
        })
    );
    // never a scoped request
    assert!(decode_request(&drain).is_err());
    // refused: an unknown action, both members, neither, no holder, a short or all-zero holder, a scope, a second
    // operation
    for (why, bad) in [
        ("action 5", roll(&[0x08, 0x05, 0x10, 0x07])),
        ("action 0", roll(&[0x10, 0x07])),
        (
            "both members",
            roll(&[0x08, 0x02, 0x10, 0x07, 0x1a, 0x01, b'p']),
        ),
        ("neither member", roll(&[0x08, 0x02])),
        ("no holder", vec![0x72, 0x04, 0x08, 0x02, 0x10, 0x07]),
        (
            "a 15-byte holder",
            [
                vec![0x72, 0x15, 0x08, 0x02, 0x10, 0x07, 0x22, 0x0f],
                vec![0x5A; 15],
            ]
            .concat(),
        ),
        (
            "an all-zero holder",
            [
                vec![0x72, 0x16, 0x08, 0x02, 0x10, 0x07, 0x22, 0x10],
                vec![0; 16],
            ]
            .concat(),
        ),
        (
            "a principal",
            [vec![0x0a, 0x10], vec![1u8; 16], drain.clone()].concat(),
        ),
        (
            "and meta_health",
            [drain.clone(), vec![0x6a, 0x00]].concat(),
        ),
    ] {
        assert!(decode_call(&bad).is_err(), "{why}");
    }
    // the writer refuses what the reader would
    let bad = |member, holder| MetaRollRequest {
        trace: None,
        action: RollAction::Resume,
        member,
        holder,
    };
    assert!(encode_meta_roll_request(&bad(RollMember::Store(0), [1; 16])).is_err());
    assert!(encode_meta_roll_request(&bad(RollMember::Pd(String::new()), [1; 16])).is_err());
    assert!(encode_meta_roll_request(&bad(RollMember::Pd("x".repeat(257)), [1; 16])).is_err());
    assert!(encode_meta_roll_request(&bad(RollMember::Store(7), [0; 16])).is_err());
}

#[test]
fn the_roll_state_is_bounded_and_paired() {
    // 0x32 = answer field 6 wire type 2; 0x08 0x01 evicting; 0x10 0x03 leader_count 3; 0x1a 0x04 "pd-1";
    // 0x22 0x02 store_started "t1"
    let bytes = [
        0x32, 0x0e, 0x08, 0x01, 0x10, 0x03, 0x1a, 0x04, b'p', b'd', b'-', b'1', 0x22, 0x02, b't',
        b'1',
    ];
    let want = RollState {
        evicting: true,
        leader_count: 3,
        pd_leader: "pd-1".into(),
        store_started: "t1".into(),
        lease_held: false,
        other_rolls: 0,
    };
    assert_eq!(
        decode_answer(&bytes).unwrap(),
        BrokerAnswer::Roll(want.clone())
    );
    // a hold's answer: 0x28 0x01 lease_held; 0x30 0x02 other_rolls 2
    let held = [
        &[0x32, 0x12][..],
        &bytes[2..],
        &[0x28, 0x01, 0x30, 0x02][..],
    ]
    .concat();
    let want_held = RollState {
        lease_held: true,
        other_rolls: 2,
        ..want.clone()
    };
    assert_eq!(
        decode_answer(&held).unwrap(),
        BrokerAnswer::Roll(want_held.clone())
    );
    assert_eq!(
        encode_answer(&BrokerAnswer::Roll(want_held.clone())).unwrap(),
        held
    );
    // other_rolls past every store plus a lease is refused both ways
    let over = RollState {
        other_rolls: OTHER_ROLLS_MAX + 1,
        ..want_held
    };
    assert!(encode_answer(&BrokerAnswer::Roll(over)).is_err());
    let mut w = pb::BrokerAnswer::decode(held.as_slice()).unwrap();
    w.roll.as_mut().unwrap().other_rolls = OTHER_ROLLS_MAX + 1;
    assert!(decode_answer(&w.encode_to_vec()).is_err());
    assert_eq!(
        encode_answer(&BrokerAnswer::Roll(want.clone())).unwrap(),
        bytes
    );
    assert_eq!(
        decode_roll_answer(&bytes).unwrap(),
        BrokerAnswer::Roll(want.clone())
    );
    // only a roll or a refusal answers the roll call, and a roll answers no other call
    let refused = encode_answer(&BrokerAnswer::Refused(err::ERR_INTERNAL)).unwrap();
    assert!(decode_roll_answer(&refused).is_ok());
    let health = encode_answer(&BrokerAnswer::Health(health())).unwrap();
    assert!(decode_roll_answer(&health).is_err());
    assert!(decode_health_answer(&bytes).is_err());
    assert!(
        check_answer_op(
            &BrokerOp::ListIndexes(ListIndexes {
                bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
            }),
            &BrokerAnswer::Roll(want.clone())
        )
        .is_err()
    );
    // no PD leader, or a roll beside another answer, is refused both ways
    let long = RollState {
        store_started: "s".repeat(257),
        ..want.clone()
    };
    assert!(encode_answer(&BrokerAnswer::Roll(long)).is_err());
    let empty = RollState {
        pd_leader: String::new(),
        ..want
    };
    assert!(encode_answer(&BrokerAnswer::Roll(empty)).is_err());
    assert!(decode_answer(&[0x32, 0x02, 0x08, 0x01]).is_err());
    let beside = [bytes.to_vec(), vec![0x10, 0x01]].concat();
    assert!(decode_answer(&beside).is_err());
}
