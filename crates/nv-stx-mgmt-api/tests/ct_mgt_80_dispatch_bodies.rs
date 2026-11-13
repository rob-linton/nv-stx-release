//! CT-MGT-80 (SEAM-17 §3.2.1, KMS 2e (ii-a1); the seam row is owed to the daily docs PR): the dispatch bodies
//! `DispatchRequest` / `DispatchResponse` against the golden fixtures laid by `tools/fixture-ref/mgmt_dispatch.py`
//! without a protobuf library, plus the size bounds the fixtures leave out.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use nv_stx_errors::err;
use nv_stx_mgmt_api::dispatch::{
    DispatchRefusal, DispatchRequest, DispatchResponse, MAX_REQUEST_BODY_BYTES,
    MAX_REQUEST_ENCODED_BYTES, MAX_RESPONSE_ENCODED_BYTES, ScopeKind, ScopeRef, check_request,
    decode_request, decode_response, is_operation_name, problem_response,
};
use prost::Message as _;

struct Case {
    name: String,
    op: String,
    ok: bool,
    bytes: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/rpc/fixtures/mgmt-dispatch/v1/cases.hex");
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

fn rid() -> Vec<u8> {
    (0x41u8..=0x50).collect()
}

fn tenant() -> ScopeRef {
    ScopeRef {
        kind: ScopeKind::Tenant as i32,
        id: (0x61u8..=0x70).collect(),
    }
}

fn namespace() -> ScopeRef {
    ScopeRef {
        kind: ScopeKind::Namespace as i32,
        id: (0x81u8..=0x90).collect(),
    }
}

/// The reference's `request()` default, built here independently.
fn update() -> DispatchRequest {
    DispatchRequest {
        request_id: rid(),
        operation: "metadata.namespace_security_profile.update".into(),
        target_chain: vec![tenant(), namespace()],
        if_match: Some(7),
        body: br#"{"x":1}"#.to_vec(),
        deadline_unix_ms: 1_800_000_000_000,
    }
}

fn minimal() -> DispatchRequest {
    DispatchRequest {
        request_id: rid(),
        operation: "a.b".into(),
        target_chain: vec![],
        if_match: None,
        body: vec![],
        deadline_unix_ms: 1,
    }
}

fn expected_request(name: &str) -> DispatchRequest {
    match name {
        "req-update" => update(),
        "req-minimal" | "req-unknown-fields" => minimal(),
        "req-if-match-zero" => DispatchRequest {
            if_match: Some(0),
            ..update()
        },
        "req-op-128" => DispatchRequest {
            operation: format!("a.{}", "b".repeat(126)),
            ..update()
        },
        "req-chain-8" => DispatchRequest {
            target_chain: vec![tenant(); 8],
            ..update()
        },
        other => panic!("no expected request for {other}"),
    }
}

fn expected_request_refusal(name: &str) -> DispatchRefusal {
    match name {
        "req-no-request-id" | "req-request-id-15" | "req-request-id-zero" => {
            DispatchRefusal::RequestId
        }
        "req-op-empty"
        | "req-op-one-segment"
        | "req-op-upper"
        | "req-op-empty-segment"
        | "req-op-dash"
        | "req-op-129" => DispatchRefusal::Operation,
        "req-chain-kind-0" | "req-chain-kind-9" | "req-chain-id-15" | "req-chain-id-zero"
        | "req-chain-9" => DispatchRefusal::TargetChain,
        "req-deadline-zero" => DispatchRefusal::Deadline,
        "req-op-not-utf8" | "req-truncated" => DispatchRefusal::Malformed,
        other => panic!("no expected refusal for {other}"),
    }
}

fn expected_response(name: &str) -> DispatchResponse {
    let base = DispatchResponse {
        status: 200,
        body: br#"{"a":1}"#.to_vec(),
        etag_revision: Some(3),
    };
    match name {
        "resp-200" => base,
        "resp-204" => DispatchResponse {
            status: 204,
            body: vec![],
            etag_revision: None,
        },
        "resp-100" => DispatchResponse {
            status: 100,
            etag_revision: None,
            ..base
        },
        "resp-599" => DispatchResponse {
            status: 599,
            etag_revision: None,
            ..base
        },
        "resp-etag-zero" => DispatchResponse {
            etag_revision: Some(0),
            ..base
        },
        other => panic!("no expected response for {other}"),
    }
}

fn expected_response_refusal(name: &str) -> DispatchRefusal {
    match name {
        "resp-no-status" | "resp-99" | "resp-600" => DispatchRefusal::Status,
        "resp-truncated" => DispatchRefusal::Malformed,
        other => panic!("no expected refusal for {other}"),
    }
}

#[test]
fn ct_mgt_80_golden_fixtures() {
    let all = cases();
    let count = |op: &str, ok: bool| all.iter().filter(|c| c.op == op && c.ok == ok).count();
    // Non-vacuity: each decoder sees accepted and refused inputs.
    assert_eq!(count("request", true), 6);
    assert_eq!(count("request", false), 17);
    assert_eq!(count("response", true), 5);
    assert_eq!(count("response", false), 4);
    for c in &all {
        match (c.op.as_str(), c.ok) {
            ("request", true) => {
                let got = decode_request(&c.bytes).unwrap_or_else(|e| panic!("{}: {e}", c.name));
                let want = expected_request(&c.name);
                assert_eq!(got, want, "{}", c.name);
                if c.name != "req-unknown-fields" {
                    assert_eq!(want.encode_to_vec(), c.bytes, "{}", c.name);
                }
            }
            ("request", false) => assert_eq!(
                decode_request(&c.bytes),
                Err(expected_request_refusal(&c.name)),
                "{}",
                c.name
            ),
            ("response", true) => {
                let got = decode_response(&c.bytes).unwrap_or_else(|e| panic!("{}: {e}", c.name));
                let want = expected_response(&c.name);
                assert_eq!(got, want, "{}", c.name);
                assert_eq!(want.encode_to_vec(), c.bytes, "{}", c.name);
            }
            ("response", false) => assert_eq!(
                decode_response(&c.bytes),
                Err(expected_response_refusal(&c.name)),
                "{}",
                c.name
            ),
            (op, _) => panic!("{}: unknown op {op}", c.name),
        }
    }
}

#[test]
fn ct_mgt_80_request_body_bound() {
    // Allow: a body of exactly 1 MiB, with the other fields, fits the encoded bound and decodes.
    let at = DispatchRequest {
        body: vec![b'x'; MAX_REQUEST_BODY_BYTES],
        ..update()
    };
    let raw = at.encode_to_vec();
    assert!(raw.len() <= MAX_REQUEST_ENCODED_BYTES);
    assert_eq!(decode_request(&raw), Ok(at));
    // Deny: one byte more is refused by the field rule.
    let over = DispatchRequest {
        body: vec![b'x'; MAX_REQUEST_BODY_BYTES + 1],
        ..update()
    };
    assert_eq!(check_request(&over), Err(DispatchRefusal::BodyTooLarge));
    assert_eq!(
        decode_request(&over.encode_to_vec()),
        Err(DispatchRefusal::BodyTooLarge)
    );
}

#[test]
fn ct_mgt_80_oversize_refused_before_decoding() {
    // Bytes that are not an encoding at all: the bound answers first, so the refusal is Oversize, not Malformed.
    let junk = vec![0xff; MAX_REQUEST_ENCODED_BYTES + 1];
    assert_eq!(
        decode_request(&junk),
        Err(DispatchRefusal::Oversize {
            len: MAX_REQUEST_ENCODED_BYTES + 1,
            max: MAX_REQUEST_ENCODED_BYTES
        })
    );
    assert_eq!(
        decode_request(&junk[..MAX_REQUEST_ENCODED_BYTES]),
        Err(DispatchRefusal::Malformed)
    );
    let junk = vec![0xff; MAX_RESPONSE_ENCODED_BYTES + 1];
    assert_eq!(
        decode_response(&junk),
        Err(DispatchRefusal::Oversize {
            len: MAX_RESPONSE_ENCODED_BYTES + 1,
            max: MAX_RESPONSE_ENCODED_BYTES
        })
    );
    assert_eq!(
        decode_response(&junk[..MAX_RESPONSE_ENCODED_BYTES]),
        Err(DispatchRefusal::Malformed)
    );
    // Allow: a 4 MiB response body decodes.
    let big = DispatchResponse {
        status: 200,
        body: vec![b'y'; 4 << 20],
        etag_revision: None,
    };
    assert_eq!(decode_response(&big.encode_to_vec()), Ok(big));
}

#[test]
fn ct_mgt_80_operation_names() {
    for ok in [
        "a.b",
        "metadata.namespace_security_profile.update",
        "x9.y_z.0",
    ] {
        assert!(is_operation_name(ok), "{ok}");
    }
    for bad in ["", "a", ".a", "a.", "a..b", "A.b", "a.b-c", "a.b c", "a.é"] {
        assert!(!is_operation_name(bad), "{bad}");
    }
}

#[test]
fn ct_mgt_80_debug_prints_no_body() {
    let r = DispatchRequest {
        body: b"SECRET-LOOKING".to_vec(),
        ..update()
    };
    let d = format!("{r:?}");
    assert!(!d.contains("SECRET"), "{d}");
    assert!(d.contains("<14 bytes>"), "{d}");
    let s = DispatchResponse {
        status: 200,
        body: b"SECRET-LOOKING".to_vec(),
        etag_revision: None,
    };
    assert!(!format!("{s:?}").contains("SECRET"));
}

#[test]
fn ct_mgt_80_problem_response() {
    let id: [u8; 16] = rid().try_into().unwrap();
    // Allow: a refusal renders the registered problem document, its status from the registry, for this request.
    let r = problem_response(err::ERR_MALFORMED_MESSAGE, &id).expect("rendered");
    assert_eq!(decode_response(&r.encode_to_vec()), Ok(r.clone()));
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(p["status"].as_u64(), Some(u64::from(r.status)));
    assert!((400..=599).contains(&r.status));
    assert_eq!(p["detail_code"], "ERR_MALFORMED_MESSAGE");
    assert!(p["request_id"].as_str().unwrap().starts_with("rq_"));
    assert_eq!(p["effect"], "none");
    assert_eq!(r.etag_revision, None);
    // A concealed code never names itself.
    let c = problem_response(err::ERR_CONCEALED_DENIED, &id).expect("rendered");
    let p: serde_json::Value = serde_json::from_slice(&c.body).unwrap();
    assert!(
        p.get("detail_code").is_none_or(serde_json::Value::is_null),
        "{p}"
    );
    // Deny: a code whose effect needs a reconcile reference, and an all-zero request ID, render nothing.
    assert_eq!(problem_response(err::ERR_OUTCOME_UNKNOWN, &id), None);
    assert_eq!(problem_response(err::ERR_MALFORMED_MESSAGE, &[0; 16]), None);
}
