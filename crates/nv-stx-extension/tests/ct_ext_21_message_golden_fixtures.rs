//! CT-EXT-21 (golden-fixture half, body layer): the `nvwk/1` protobuf bodies against hand-assembled fixtures in
//! `schemas/rpc/fixtures/ext-worker/messages.v1/` (SEAM-16 0.3 §3.12.2, §3.12.5; F24: fixtures independent of the
//! codec). The worker's copy of the bodies (`nv-stx-plugin-sdk-rt::proto`) is held to the same bytes by
//! `proto_mirrors_are_identical`.
#![allow(clippy::unwrap_used)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::fs;
use std::path::PathBuf;

use nv_stx_extension::rpc::proto::{self, has_unknown_critical};
use prost::Message;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/rpc/fixtures/ext-worker/messages.v1")
}

struct Fixture {
    name: String,
    message: String,
    expect: String,
    critical: bool,
    bytes: Vec<u8>,
}

fn parse(name: &str, text: &str) -> Fixture {
    let mut f = Fixture {
        name: name.to_owned(),
        message: String::new(),
        expect: String::new(),
        critical: false,
        bytes: Vec::new(),
    };
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("# message:") {
            f.message = v.trim().to_owned();
        } else if let Some(v) = line.strip_prefix("# expect:") {
            f.expect = v.trim().to_owned();
        } else if let Some(v) = line.strip_prefix("# critical:") {
            f.critical = v.trim() == "true";
        } else {
            let data = line.split('#').next().unwrap_or("");
            for tok in data.split_whitespace() {
                f.bytes.push(u8::from_str_radix(tok, 16).unwrap());
            }
        }
    }
    assert!(
        !f.message.is_empty() && !f.expect.is_empty(),
        "{name}: header lines missing"
    );
    f
}

fn load() -> Vec<Fixture> {
    let mut out: Vec<Fixture> = fs::read_dir(fixture_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "hex"))
        .map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            parse(&name, &fs::read_to_string(&p).unwrap())
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Decodes as `M`, re-encodes, and reports (round trip equal, critical extension present).
fn round_trip<M: Message + Default>(
    bytes: &[u8],
    critical: impl Fn(&M) -> bool,
) -> (M, bool, bool) {
    let m = M::decode(bytes).unwrap();
    let same = m.encode_to_vec() == bytes;
    let c = critical(&m);
    (m, same, c)
}

#[test]
fn ct_ext_21_message_golden_fixtures() {
    let fixtures = load();
    assert!(fixtures.len() >= 8, "only {} fixtures", fixtures.len());
    assert!(
        fixtures.iter().any(|f| f.expect == "mismatch"),
        "no negative fixture"
    );
    for f in &fixtures {
        let (same, crit) = match f.message.as_str() {
            "Launch" => {
                let (m, s, c) =
                    round_trip::<proto::Launch>(&f.bytes, |m| has_unknown_critical(&m.extensions));
                assert_eq!(m.spawn_nonce, vec![0x11; 32], "{}", f.name);
                assert_eq!(m.release_digest, vec![0x22; 32], "{}", f.name);
                (s, c)
            }
            "Hello" => {
                let (m, s, c) =
                    round_trip::<proto::Hello>(&f.bytes, |m| has_unknown_critical(&m.extensions));
                assert_eq!(
                    (
                        m.sdk_version.as_str(),
                        m.rpc_min,
                        m.rpc_max,
                        m.entry.as_str()
                    ),
                    ("0.1.0", 1, 1, "dataset")
                );
                assert_eq!((m.features, m.features_required), (1, 1));
                assert_eq!(
                    (m.spawn_nonce, m.release_digest),
                    (vec![0x11; 32], vec![0x22; 32])
                );
                (s, c)
            }
            "HelloAck" => {
                let (m, s, c) = round_trip::<proto::HelloAck>(&f.bytes, |m| {
                    has_unknown_critical(&m.extensions)
                });
                let l = m.limits.unwrap();
                assert_eq!((m.rpc_version, m.features), (1, 1));
                assert_eq!(
                    (
                        l.max_control_body,
                        l.max_data_frame,
                        l.max_inflight_invocations,
                        l.max_inflight_host_calls
                    ),
                    (65_536, 1_048_576, 1, 16)
                );
                (s, c)
            }
            "Invoke" => {
                let (m, s, c) =
                    round_trip::<proto::Invoke>(&f.bytes, |m| has_unknown_critical(&m.extensions));
                let ctx = m.context.unwrap();
                assert_eq!(
                    (
                        ctx.invocation_id,
                        ctx.hook,
                        ctx.binding_set_generation,
                        ctx.deadline_ms
                    ),
                    (vec![0xDE, 0xAD, 0xBE, 0xEF], 1, 7, 50)
                );
                let Some(proto::hook_input::Input::Metadata(md)) = m.input.unwrap().input else {
                    panic!("{}: no metadata input", f.name)
                };
                assert_eq!(
                    md.user_metadata.get("dataset-id").map(String::as_str),
                    Some("ds-42")
                );
                assert_eq!(md.content_type, "text/csv");
                (s, c)
            }
            "InvokeResult" => {
                let (m, s, c) = round_trip::<proto::InvokeResult>(&f.bytes, |m| {
                    has_unknown_critical(&m.extensions)
                });
                use proto::hook_result::Result as R;
                match (f.name.as_str(), m.outcome.and_then(|o| o.result)) {
                    ("invoke-result-deny.hex", Some(R::Decision(d))) => {
                        assert_eq!(d.kind, proto::decision::Kind::Deny as i32);
                        assert_eq!(d.reason, "dataset-id metadata is required");
                    }
                    ("invoke-result-error.hex", Some(R::Error(e))) => assert_eq!(e.detail, "boom"),
                    // the undefined field is skipped: no result at all, which the broker reads as Indeterminate
                    ("invoke-result-wrong-field.hex", None) => {}
                    (n, other) => panic!("{n}: unexpected result {other:?}"),
                }
                (s, c)
            }
            other => panic!("{}: unknown message {other}", f.name),
        };
        assert_eq!(same, f.expect == "ok", "{}: round trip", f.name);
        assert_eq!(crit, f.critical, "{}: critical extension", f.name);
    }
}

#[test]
fn proto_mirrors_are_identical() {
    // The SDK may depend on no internal crate (layers.toml L5p), so the worker keeps its own copy of the bodies.
    // It must stay byte-identical to this one below the module header, so the fixtures above hold both.
    let broker = include_str!("../src/rpc/proto.rs");
    let worker = include_str!("../../nv-stx-plugin-sdk-rt/src/proto.rs");
    let body = |s: &'static str| s.lines().skip(7).collect::<Vec<_>>().join("\n");
    assert!(body(broker).len() > 1000);
    assert_eq!(body(broker), body(worker));
}
