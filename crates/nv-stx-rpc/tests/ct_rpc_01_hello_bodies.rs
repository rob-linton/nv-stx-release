//! CT-RPC-01 (SEAM-08 §10, golden-fixture), HELLO-body half: the `HELLO`, `HELLO_ACK` and (0.9) `HELLO_FINISH` bodies
//! (`schemas/rpc/v1/envelope.proto`, SEAM-08 0.2) against `schemas/rpc/v1/fixtures/hello.v1/cases.tsv`. The fixture
//! is written by the independent encoder `tools/fixture-ref/nvrpc_hello.py` (protobuf wire rules, not prost; M0 rule
//! F24). Every case decodes with prost, validates to the reference's outcome, and every `ok` case re-encodes byte for
//! byte.
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_rpc::hello::{
    Transport, decode_hello_ack, validate_hello, validate_hello_ack, validate_hello_finish,
};
use nv_stx_rpc::proto::{Hello, HelloFinish};
use nv_stx_rpc::session::Side;
use nv_stx_types::topology::ServiceRole;
use prost::Message;

const CASES: &str = include_str!("../../../schemas/rpc/v1/fixtures/hello.v1/cases.tsv");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2).expect("even hex"), 16).expect("fixture hex"))
        .collect()
}

#[test]
fn ct_rpc_01_hello_bodies_golden_fixtures() {
    let (mut ok, mut refused) = (0usize, std::collections::BTreeSet::new());
    for line in CASES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cols: Vec<&str> = line.split('\t').collect();
        let [name, message, transport, body, expect] = cols[..] else {
            panic!("bad fixture line {line:?}");
        };
        let t = match transport {
            "uds" => Transport::Uds,
            "mtls" => Transport::Mtls,
            other => panic!("{name}: transport {other}"),
        };
        let bytes = hex(body);
        let (outcome, reencoded) = match message {
            "hello" => {
                let h = Hello::decode(bytes.as_slice()).unwrap_or_else(|e| panic!("{name}: {e}"));
                let re = h.encode_to_vec();
                // a `hello` case is an initiator's HELLO (0.9: no proof in it)
                (validate_hello(h, t, Side::Initiator).map(|_| ()), re)
            }
            // SEAM-08 INV-RPC-18: the initiator's proof, in HELLO_FINISH (0.9, §3.6 rule 15)
            "hello_finish" => {
                let re = HelloFinish::decode(bytes.as_slice())
                    .map(|f| f.encode_to_vec())
                    .unwrap_or_default();
                (validate_hello_finish(bytes.as_slice()).map(|_| ()), re)
            }
            // SEAM-08 OD-RPC-08: the receiver of `hello_ack` is an Lb initiator, of `hello_ack_peer` a Storage
            // initiator (the permit-key pairing rule)
            "hello_ack" | "hello_ack_peer" => {
                let initiator = if message == "hello_ack" {
                    ServiceRole::Lb
                } else {
                    ServiceRole::Storage
                };
                // The decode entry point refuses a repeated permit-key field before prost sees it.
                match decode_hello_ack(bytes.as_slice()) {
                    Ok(a) => {
                        let re = a.encode_to_vec();
                        (validate_hello_ack(a, t, initiator).map(|_| ()), re)
                    }
                    Err(e) => (Err(e), Vec::new()),
                }
            }
            other => panic!("{name}: message {other}"),
        };
        match (outcome, expect.strip_prefix("err ")) {
            (Ok(()), None) => {
                assert_eq!(expect, "ok", "{name}");
                if name.ends_with("-unknown-field") {
                    // a decoder skips a field it does not know, so the re-encoding is strictly shorter
                    assert!(
                        reencoded.len() < bytes.len(),
                        "{name} drops the unknown field"
                    );
                } else {
                    assert_eq!(reencoded, bytes, "{name} re-encodes byte-exact");
                }
                ok += 1;
            }
            (Err(e), Some(want)) => {
                assert_eq!(e.name(), want, "{name}");
                refused.insert(want);
            }
            (got, _) => panic!("{name}: got {got:?}, expected {expect}"),
        }
    }
    assert!(ok >= 7, "{ok} accepted cases");
    assert!(refused.len() >= 10, "{refused:?}");
}
