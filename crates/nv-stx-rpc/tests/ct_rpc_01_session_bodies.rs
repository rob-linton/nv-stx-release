//! CT-RPC-01 (SEAM-08 §10, golden-fixture), session-body half: the GOAWAY, PING/PONG and STREAM_CREDIT bodies
//! (`schemas/rpc/v1/envelope.proto`, SEAM-08 0.3) and the SESSION_ERROR body with SEAM-20's `ErrorStatus` (0.4)
//! against `schemas/rpc/v1/fixtures/session.v1/cases.tsv`, written by
//! the independent encoder `tools/fixture-ref/nvrpc_session.py` (M0 rule F24). Every case decodes to the reference's
//! field values and re-encodes byte for byte.
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_rpc::proto::{Credit, GoAway, Ping, SessionError};
use prost::Message;

const CASES: &str = include_str!("../../../schemas/rpc/v1/fixtures/session.v1/cases.tsv");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2).expect("even hex"), 16).expect("fixture hex"))
        .collect()
}

#[test]
fn ct_rpc_01_session_bodies_golden_fixtures() {
    let mut seen = std::collections::BTreeMap::<&str, usize>::new();
    for line in CASES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cols: Vec<&str> = line.split('\t').collect();
        let [name, message, body, fields] = cols[..] else {
            panic!("bad fixture line {line:?}");
        };
        let bytes = hex(body);
        let want: Vec<u64> = fields
            .split(',')
            .map(|v| v.parse().expect("field"))
            .collect();
        let (got, re) = match message {
            "goaway" => {
                let g = GoAway::decode(bytes.as_slice()).unwrap_or_else(|e| panic!("{name}: {e}"));
                (
                    vec![
                        g.last_accepted_stream,
                        u64::from(g.reason),
                        u64::from(g.drain_budget_ms),
                    ],
                    g.encode_to_vec(),
                )
            }
            "ping" => {
                let p = Ping::decode(bytes.as_slice()).unwrap_or_else(|e| panic!("{name}: {e}"));
                (vec![p.nonce], p.encode_to_vec())
            }
            "credit" => {
                let c = Credit::decode(bytes.as_slice()).unwrap_or_else(|e| panic!("{name}: {e}"));
                (vec![u64::from(c.events)], c.encode_to_vec())
            }
            "session_error" => {
                let s = SessionError::decode(bytes.as_slice())
                    .unwrap_or_else(|e| panic!("{name}: {e}"));
                let e = s.error.clone().unwrap_or_default();
                (
                    vec![
                        u64::from(s.status),
                        u64::from(e.code),
                        u64::from(e.kind),
                        u64::from(e.retry),
                        u64::from(e.effect),
                        u64::from(s.error.is_some()),
                    ],
                    s.encode_to_vec(),
                )
            }
            other => panic!("{name}: message {other}"),
        };
        assert_eq!(got, want, "{name}");
        assert_eq!(re, bytes, "{name} re-encodes byte-exact");
        *seen.entry(message).or_default() += 1;
    }
    assert_eq!(seen.len(), 4, "{seen:?}");
}
