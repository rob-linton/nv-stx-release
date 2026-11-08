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
    BrokerAnswer, BrokerOp, BrokerRequest, INDEX_FIELD_CONTENT_TYPE, IndexList, IndexStatus,
    ListIndexes, SearchHit, SearchKeyPrefix, SearchPage, Watermark, decode_answer,
    decode_answer_for, decode_request, encode_answer, encode_request,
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
        }),
    }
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
        other => panic!("no expected value for {other}"),
    }
}

fn list_op() -> BrokerOp {
    BrokerOp::ListIndexes(ListIndexes {
        bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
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

fn expected_answer(name: &str) -> BrokerAnswer {
    match name {
        "answer-page" => BrokerAnswer::Page(SearchPage {
            hits: vec![SearchHit {
                key: b"a/1".to_vec(),
                logical_length: 7,
                etag: b"\"abc\"".to_vec(),
                last_modified_ms: 1_700_000_000_000,
            }],
            next: Some(vec![3; 20]),
            watermark: None,
        }),
        "answer-indexed-page" => BrokerAnswer::Page(SearchPage {
            hits: vec![SearchHit {
                key: b"a/1".to_vec(),
                logical_length: 7,
                etag: b"\"abc\"".to_vec(),
                last_modified_ms: 1_700_000_000_000,
            }],
            next: None,
            watermark: Some(Watermark {
                snapshot_ts: 7,
                frontier: vec![3, 0, 9],
            }),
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
        other => panic!("no expected value for {other}"),
    }
}

#[test]
fn md_broker_wire_golden() {
    let all = cases();
    let count = |op: &str, ok: bool| all.iter().filter(|c| c.op == op && c.ok == ok).count();
    assert_eq!(
        (
            count("request", true),
            count("request", false),
            count("answer", true),
            count("answer", false)
        ),
        (5, 15, 8, 22),
        "the fixture's case counts"
    );
    // the pairing: a page answers only a search, an index list only a list of indexes; a refusal either
    let bytes_of = |name: &str| &all.iter().find(|c| c.name == name).unwrap().bytes;
    let search_op = request(None, b"a/", 1000, None).op;
    assert!(decode_answer_for(bytes_of("answer-page"), &search_op).is_ok());
    assert!(decode_answer_for(bytes_of("answer-page"), &list_op()).is_err());
    assert!(decode_answer_for(bytes_of("answer-indexes-ready"), &list_op()).is_ok());
    assert!(decode_answer_for(bytes_of("answer-indexes-ready"), &search_op).is_err());
    for op in [&search_op, &list_op()] {
        assert!(decode_answer_for(bytes_of("answer-refused"), op).is_ok());
    }
    for c in &all {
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
            (op, _) => panic!("{}: unknown op {op}", c.name),
        }
    }
}
