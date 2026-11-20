//! SEAM-03 OD-MD-09 broker protocol v1, `schemas/rpc/md-broker.v1.proto` (S4.2 slice c).
//!
//! - **Golden.** `schemas/rpc/fixtures/md-broker/v1/cases.hex` is laid by `tools/fixture-ref/md_broker.py`, which
//!   writes the protobuf wire format itself.
//!   - Every `ok` case decodes to the value built here (independently of the reference) and re-encodes byte for byte.
//!   - Every `reject` case is refused by its decoder.
//! - **Non-vacuity:** the case counts are asserted, and each decoder sees both an accepted and a refused input.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::num::NonZeroU16;
use std::collections::BTreeMap;
use std::path::PathBuf;

use core::num::NonZeroU64;
use nv_stx_errors::{err, md};

use nv_stx_metadata::broker::{
    BrokerAnswer, BrokerCall, BrokerOp, BrokerRequest, CountResult, CountVersions, FacetResult,
    FacetValue, INDEX_FIELD_CONTENT_TYPE, IndexList, IndexStatus, ListIndexes, MetaHealth,
    MetaHealthRequest, PdMember, SearchHit, SearchKeyPrefix, SearchPage, SizeRange, TikvStore,
    VersionCounts, Watermark, decode_answer, decode_answer_for, decode_answer_for_op, decode_call,
    decode_health_answer, decode_request, encode_answer, encode_meta_health_request,
    encode_request,
};
use nv_stx_metadata::records::index::IndexState;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, NamespaceId, PrincipalId, TenantId};
use nv_stx_types::name::BucketName;

struct Case {
    name: String,
    op: String,
    ok: bool,
    bytes: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/rpc/fixtures/md-broker/v1/cases.hex");
    let text = std::fs::read_to_string(path).unwrap();
    let mut out = Vec::new();
    for block in text.split("\n\n").filter(|b| b.contains("# name: ")) {
        let mut f: BTreeMap<&str, String> = BTreeMap::new();
        let mut hex = String::new();
        for line in block.lines() {
            if let Some(rest) = line.strip_prefix("# ") {
                if let Some((k, v)) = rest.split_once(": ") {
                    f.insert(k, v.to_string());
                }
            } else if line != "-" {
                hex.push_str(line.trim());
            }
        }
        let expect = f["expect"].clone();
        assert!(expect == "ok" || expect == "reject", "{expect}");
        out.push(Case {
            name: f["name"].clone(),
            op: f["op"].clone(),
            ok: expect == "ok",
            bytes: (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect(),
        });
    }
    out
}

fn request(
    trace: Option<[u8; 32]>,
    prefix: &[u8],
    page: u16,
    cursor: Option<Vec<u8>>,
) -> BrokerRequest {
    BrokerRequest {
        principal: PrincipalId::from_bytes([0x41; 16]).unwrap(),
        scope: NamespaceScope {
            tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
        },
        trace,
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

fn sized(min: Option<u64>, max: Option<u64>) -> SizeRange {
    SizeRange { min, max }
}

/// The first-page request (prefix a/, page 1000) with `size`.
fn with_size(size: SizeRange) -> BrokerRequest {
    let mut r = request(None, b"a/", 1000, None);
    let BrokerOp::Search(s) = &mut r.op else {
        panic!("request() builds a search")
    };
    s.size_range = Some(size);
    r
}

fn expected_request(name: &str) -> BrokerRequest {
    match name {
        "request-first-page" => request(None, b"a/", 1000, None),
        "request-traced-cursor" => request(Some([9; 32]), b"a/", 5, Some(vec![7; 40])),
        "request-empty-prefix" => request(None, b"", 1, None),
        "request-content-type" => {
            let mut r = request(None, b"a/", 10, None);
            let BrokerOp::Search(s) = &mut r.op else {
                panic!("request() builds a search")
            };
            s.content_type = Some("text/plain".into());
            r
        }
        "request-list-indexes" => BrokerRequest {
            op: list_op(),
            ..request(None, b"", 1, None)
        },
        "request-count-versions" => BrokerRequest {
            op: count_op(),
            ..request(None, b"", 1, None)
        },
        "request-count-facets" => {
            let mut r = request(None, b"a/", 1000, None);
            let BrokerOp::Search(s) = &mut r.op else {
                panic!("request() builds a search")
            };
            s.want_count = true;
            s.facets = vec!["content_type".to_owned()];
            r
        }
        "request-content-type-count-facets" => {
            let mut r = request(None, b"a/", 10, None);
            let BrokerOp::Search(s) = &mut r.op else {
                panic!("request() builds a search")
            };
            s.content_type = Some("text/plain".into());
            s.want_count = true;
            s.facets = vec!["content_type".to_owned()];
            r
        }
        "request-size-range" => {
            let mut r = request(None, b"a/", 10, None);
            let BrokerOp::Search(s) = &mut r.op else {
                panic!("request() builds a search")
            };
            s.want_count = true;
            s.facets = vec!["content_type".to_owned()];
            s.size_range = Some(sized(Some(1 << 20), Some(64 << 20)));
            r
        }
        "request-size-min-zero" => with_size(sized(Some(0), None)),
        "request-size-max-only" => with_size(sized(None, Some(u64::MAX))),
        "request-size-one-value" => with_size(sized(Some(7), Some(7))),
        "request-size-with-content-type" => {
            let mut r = with_size(sized(Some(1), Some(2)));
            let BrokerOp::Search(s) = &mut r.op else {
                panic!("request() builds a search")
            };
            s.content_type = Some("text/plain".into());
            r
        }
        other => panic!("no expected value for {other}"),
    }
}

fn list_op() -> BrokerOp {
    BrokerOp::ListIndexes(ListIndexes {
        bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
    })
}

fn count_op() -> BrokerOp {
    BrokerOp::CountVersions(CountVersions {
        bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
    })
}

fn counts(versions: u64, delete_markers: u64) -> BrokerAnswer {
    BrokerAnswer::Counts(VersionCounts {
        bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
        snapshot_ts: 9,
        versions,
        delete_markers,
    })
}

fn content_type(state: IndexState, generation: u64, watermark: Option<Watermark>) -> IndexStatus {
    IndexStatus {
        field: INDEX_FIELD_CONTENT_TYPE.to_owned(),
        state,
        definition_generation: NonZeroU64::new(generation).unwrap(),
        required: false,
        watermark,
    }
}

fn hit() -> SearchHit {
    SearchHit {
        key: b"a/1".to_vec(),
        logical_length: 7,
        etag: b"\"abc\"".to_vec(),
        last_modified_ms: 1_700_000_000_000,
    }
}

fn watermark() -> Watermark {
    Watermark {
        snapshot_ts: 7,
        frontier: vec![3, 0, 9],
    }
}

fn content_type_facet() -> FacetResult {
    FacetResult {
        field: "content_type".to_owned(),
        values: vec![
            FacetValue {
                value: b"image/jpeg".to_vec(),
                count: 2,
            },
            FacetValue {
                value: b"text/plain".to_vec(),
                count: 1,
            },
        ],
        exact: true,
    }
}

fn expected_answer(name: &str) -> BrokerAnswer {
    match name {
        "answer-page" => BrokerAnswer::Page(SearchPage {
            hits: vec![hit()],
            next: Some(vec![3; 20]),
            ..SearchPage::default()
        }),
        "answer-indexed-page" => BrokerAnswer::Page(SearchPage {
            hits: vec![hit()],
            next: None,
            watermark: Some(watermark()),
            ..SearchPage::default()
        }),
        "answer-count-facets" | "answer-fits-count-facets" => BrokerAnswer::Page(SearchPage {
            hits: vec![hit()],
            next: None,
            count: Some(CountResult {
                value: 3,
                exact: true,
            }),
            facets: vec![content_type_facet()],
            ..SearchPage::default()
        }),
        "answer-indexed-count-facets"
        | "answer-fits-content-type-count-facets"
        | "answer-fits-size-range" => BrokerAnswer::Page(SearchPage {
            hits: vec![hit()],
            next: None,
            watermark: Some(watermark()),
            count: Some(CountResult {
                value: 3,
                exact: true,
            }),
            facets: vec![content_type_facet()],
        }),
        "answer-count-inexact" => BrokerAnswer::Page(SearchPage {
            count: Some(CountResult {
                value: 0,
                exact: false,
            }),
            ..SearchPage::default()
        }),
        "answer-empty-page" => BrokerAnswer::Page(SearchPage::default()),
        "answer-refused" => BrokerAnswer::Refused(err::ERR_CONCEALED_NOT_FOUND),
        "answer-refused-token" => BrokerAnswer::Refused(md::MD_TOKEN_INVALID),
        "answer-indexes-building" => BrokerAnswer::Indexes(IndexList {
            indexes: vec![content_type(IndexState::Building, 1, None)],
        }),
        "answer-indexes-ready" => BrokerAnswer::Indexes(IndexList {
            indexes: vec![content_type(
                IndexState::Ready,
                2,
                Some(Watermark {
                    snapshot_ts: 9,
                    frontier: vec![3, 0],
                }),
            )],
        }),
        "answer-indexes-empty" => BrokerAnswer::Indexes(IndexList::default()),
        "answer-counts" => counts(3, 1),
        "answer-counts-empty-bucket" => counts(0, 0),
        "answer-health" => BrokerAnswer::Health(MetaHealth {
            members: vec![member("pd-1", &["https://127.0.0.1:2379"], true)],
            stores: vec![store(1, "127.0.0.1:20160", true)],
            max_replicas: 1,
            down_peer_regions: 0,
            miss_peer_regions: 0,
        }),
        "answer-health-three" => BrokerAnswer::Health(MetaHealth {
            members: vec![
                member("pd-1", &["https://10.0.0.1:2379"], true),
                member(
                    "pd-2",
                    &["https://10.0.0.2:2379", "https://pd-2.meta:2379"],
                    true,
                ),
                member("pd-3", &["https://10.0.0.3:2379"], false),
            ],
            stores: vec![
                store(1, "10.0.0.1:20160", true),
                store(2, "10.0.0.2:20160", true),
                store(3, "10.0.0.3:20160", false),
            ],
            max_replicas: 3,
            down_peer_regions: 2,
            miss_peer_regions: 1,
        }),
        other => panic!("no expected value for {other}"),
    }
}

fn bytes_of_case<'a>(all: &'a [Case], name: &str) -> &'a [u8] {
    &all.iter().find(|c| c.name == name).unwrap().bytes
}

fn member(name: &str, urls: &[&str], healthy: bool) -> PdMember {
    PdMember {
        name: name.to_owned(),
        client_urls: urls.iter().map(|u| (*u).to_owned()).collect(),
        healthy,
    }
}

fn store(id: u64, address: &str, up: bool) -> TikvStore {
    TikvStore {
        id,
        address: address.to_owned(),
        up,
    }
}

#[test]
fn md_broker_wire_golden() {
    let all = cases();
    let count = |op: &str, ok: bool| {
        all.iter()
            .filter(|c| c.op.starts_with(op) && c.ok == ok)
            .count()
    };
    assert_eq!(
        (
            count("request", true),
            count("request", false),
            count("answer", true),
            count("answer", false),
            count("answer-to:", true),
            count("answer-to:", false),
            count("call", true),
            count("call", false),
        ),
        (13, 23, 18, 41, 3, 6, 2, 3),
        "the fixture's case counts"
    );
    // OQ-D0-17 (B) slice 1: a meta-health view answers only the meta-health read; a scoped operation refuses it
    let health = bytes_of_case(&all, "answer-health");
    assert!(decode_health_answer(health).is_ok());
    assert!(decode_health_answer(bytes_of_case(&all, "answer-page")).is_err());
    assert!(decode_health_answer(bytes_of_case(&all, "answer-refused")).is_ok());
    for op in [request(None, b"a/", 1000, None).op, list_op(), count_op()] {
        assert!(decode_answer_for_op(health, &op).is_err());
    }
    // the pairing: a page answers only a search, an index list only a list of indexes; a refusal either
    let bytes_of = |name: &str| &all.iter().find(|c| c.name == name).unwrap().bytes;
    let search_op = request(None, b"a/", 1000, None).op;
    assert!(decode_answer_for_op(bytes_of("answer-page"), &search_op).is_ok());
    assert!(decode_answer_for_op(bytes_of("answer-page"), &list_op()).is_err());
    assert!(decode_answer_for_op(bytes_of("answer-indexes-ready"), &list_op()).is_ok());
    assert!(decode_answer_for_op(bytes_of("answer-indexes-ready"), &search_op).is_err());
    // S4.2 C1: counts answer only a count of the same bucket
    assert!(decode_answer_for_op(bytes_of("answer-counts"), &count_op()).is_ok());
    assert!(decode_answer_for_op(bytes_of("answer-counts"), &search_op).is_err());
    assert!(decode_answer_for_op(bytes_of("answer-counts"), &list_op()).is_err());
    assert!(decode_answer_for_op(bytes_of("answer-page"), &count_op()).is_err());
    assert!(decode_answer_for_op(bytes_of("answer-indexes-ready"), &count_op()).is_err());
    let other_bucket = BrokerOp::CountVersions(CountVersions {
        bucket: BucketId::from_bytes([0x43; 16]).unwrap(),
    });
    assert!(decode_answer_for_op(bytes_of("answer-counts"), &other_bucket).is_err());
    for op in [&search_op, &list_op(), &count_op()] {
        assert!(decode_answer_for_op(bytes_of("answer-refused"), op).is_ok());
    }
    // the search-only form refuses an index list too
    let BrokerOp::Search(s) = &search_op else {
        panic!("request() builds a search")
    };
    assert!(decode_answer_for(bytes_of("answer-indexes-ready"), s).is_err());
    for c in &all {
        if let Some(to) = c.op.strip_prefix("answer-to:") {
            let r = expected_request(to);
            let BrokerOp::Search(s) = &r.op else {
                panic!("an answer-to case answers a search")
            };
            // the bytes alone decode; only the request they answer refuses a reject case
            let alone = decode_answer(&c.bytes).unwrap_or_else(|e| panic!("{}: {e}", c.name));
            match decode_answer_for(&c.bytes, s) {
                Ok(got) => {
                    assert!(c.ok, "{} decoded for {to}", c.name);
                    assert_eq!(got, alone, "{}", c.name);
                    assert_eq!(got, expected_answer(&c.name), "{}", c.name);
                }
                Err(e) => assert!(!c.ok, "{}: {e}", c.name),
            }
            continue;
        }
        match (c.op.as_str(), c.ok) {
            ("request", true) => {
                let got = decode_request(&c.bytes).unwrap_or_else(|e| panic!("{}: {e}", c.name));
                assert_eq!(got, expected_request(&c.name), "{}", c.name);
                assert_eq!(
                    encode_request(&got).unwrap(),
                    c.bytes,
                    "{} re-encodes",
                    c.name
                );
            }
            ("request", false) => assert!(decode_request(&c.bytes).is_err(), "{} decoded", c.name),
            ("answer", true) => {
                let got = decode_answer(&c.bytes).unwrap_or_else(|e| panic!("{}: {e}", c.name));
                assert_eq!(got, expected_answer(&c.name), "{}", c.name);
                assert_eq!(
                    encode_answer(&got).unwrap(),
                    c.bytes,
                    "{} re-encodes",
                    c.name
                );
            }
            ("answer", false) => assert!(decode_answer(&c.bytes).is_err(), "{} decoded", c.name),
            // OQ-D0-17 (B) slice 1: the scope-free meta-health read decodes only as a call, never as a scoped request
            ("call", true) => {
                let got = decode_call(&c.bytes).unwrap_or_else(|e| panic!("{}: {e}", c.name));
                let want = MetaHealthRequest {
                    trace: (c.name == "call-meta-health-traced").then_some([9; 32]),
                };
                assert_eq!(got, BrokerCall::MetaHealth(want), "{}", c.name);
                assert_eq!(
                    encode_meta_health_request(&want),
                    c.bytes,
                    "{} re-encodes",
                    c.name
                );
                assert!(decode_request(&c.bytes).is_err(), "{} as scoped", c.name);
            }
            ("call", false) => assert!(decode_call(&c.bytes).is_err(), "{} decoded", c.name),
            (op, _) => panic!("{}: unknown op {op}", c.name),
        }
    }
}
