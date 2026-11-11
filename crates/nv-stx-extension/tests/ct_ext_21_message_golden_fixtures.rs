//! CT-EXT-21 (golden-fixture half, body layer): the `nvwk/1` protobuf bodies against hand-assembled fixtures in
//! `schemas/rpc/fixtures/ext-worker/messages.v1/` (SEAM-16 0.3 §3.12.2, §3.12.5; F24: fixtures independent of the
//! codec). The worker's copy of the bodies (`nv-stx-plugin-sdk-rt::proto`) is held to the same bytes by
//! `proto_mirrors_are_identical`.
#![allow(clippy::unwrap_used)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::fs;
use std::path::PathBuf;

use nv_stx_extension::rpc::proto::{self, has_unknown_critical};
use nv_stx_extension::rpc::recv::{self, ReadError};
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
    /// `# cap: over`: more `extensions` entries than a worker message may carry (SEAM-16 0.13 §3.12.2).
    over_cap: bool,
    bytes: Vec<u8>,
}

fn parse(name: &str, text: &str) -> Fixture {
    let mut f = Fixture {
        name: name.to_owned(),
        message: String::new(),
        expect: String::new(),
        critical: false,
        over_cap: false,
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
        } else if let Some(v) = line.strip_prefix("# cap:") {
            f.over_cap = v.trim() == "over";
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
                    (vec![0xDE, 0xAD, 0xBE, 0xEF], ctx.hook, 7, 50)
                );
                match (f.name.as_str(), m.input.unwrap().input) {
                    ("invoke-put-admit.hex", Some(proto::hook_input::Input::Metadata(md))) => {
                        assert_eq!(ctx.hook, 0x0001);
                        assert_eq!(
                            md.user_metadata.get("dataset-id").map(String::as_str),
                            Some("ds-42")
                        );
                        assert_eq!(md.content_type, "text/csv");
                    }
                    (
                        "invoke-object-committed.hex",
                        Some(proto::hook_input::Input::Committed(ev)),
                    ) => {
                        assert_eq!(ctx.hook, 0x0008);
                        assert_eq!(
                            (ev.bucket.as_str(), ev.key.as_str(), ev.size),
                            ("b1", "k/1", 65_536)
                        );
                        assert_eq!(
                            ev.user_metadata.get("dataset-id").map(String::as_str),
                            Some("ds-42")
                        );
                        assert_eq!(ev.content_type, "text/csv");
                    }
                    (
                        "invoke-object-pre-publish.hex",
                        Some(proto::hook_input::Input::Candidate(c)),
                    ) => {
                        assert_eq!(ctx.hook, 0x0006);
                        assert_eq!(
                            (c.bucket.as_str(), c.key.as_str(), c.size),
                            ("b1", "k/1", 65_536)
                        );
                        assert_eq!(
                            c.user_metadata.get("dataset-id").map(String::as_str),
                            Some("ds-42")
                        );
                        assert_eq!(c.content_type, "text/csv");
                    }
                    // WP-D2-02 task 3: a config.options query (SEAM-17 §3.16.7) under callback code 0x0101
                    (
                        "invoke-config-options.hex",
                        Some(proto::hook_input::Input::ConfigCallback(q)),
                    ) => {
                        assert_eq!(ctx.hook, 0x0101);
                        assert_eq!(q.kind, proto::CallbackKind::Options as i32);
                        assert_eq!(q.release_digest, vec![0x22; 32]);
                        assert_eq!(
                            (q.field_id.as_str(), q.search.as_str(), q.page_size),
                            ("compression", "z", 50)
                        );
                        let deps: Vec<_> = q
                            .dependencies
                            .iter()
                            .map(|d| (d.field_id.as_str(), d.value_json.as_str()))
                            .collect();
                        assert_eq!(deps, [("family", "\"lossless\"")]);
                        assert_eq!(
                            (q.scope, q.schema_digest.len(), q.cursor.as_str()),
                            (None, 0, "")
                        );
                        assert!(q.candidate_values.is_empty());
                    }
                    // WP-D2-02 task 3: a config.validate query under callback code 0x0100, with the candidate's
                    // values in field 13 and a dependency
                    (
                        "invoke-config-validate.hex",
                        Some(proto::hook_input::Input::ConfigCallback(q)),
                    ) => {
                        assert_eq!(ctx.hook, 0x0100);
                        assert_eq!(q.kind, proto::CallbackKind::Validate as i32);
                        assert_eq!(q.release_digest, vec![0x22; 32]);
                        let pairs = |v: &[proto::Dependency]| -> Vec<(String, String)> {
                            v.iter()
                                .map(|d| (d.field_id.clone(), d.value_json.clone()))
                                .collect()
                        };
                        assert_eq!(
                            pairs(&q.candidate_values),
                            [
                                ("level".to_owned(), "12".to_owned()),
                                ("mode".to_owned(), "\"fast\"".to_owned())
                            ]
                        );
                        assert_eq!(
                            pairs(&q.dependencies),
                            [("family".to_owned(), "\"lossless\"".to_owned())]
                        );
                        assert_eq!(
                            (q.field_id.as_str(), q.page_size, q.candidate_json.as_str()),
                            ("", 0, "")
                        );
                    }
                    (n, other) => panic!("{n}: unexpected input {other:?}"),
                }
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
                    ("invoke-result-ack.hex", Some(R::Ack(_))) => {}
                    ("invoke-result-prepublish.hex", Some(R::Prepublish(p))) => {
                        let got: Vec<_> = p
                            .metadata
                            .iter()
                            .map(|m| (m.name.as_str(), m.value.as_str()))
                            .collect();
                        assert_eq!(got, [("schema-version", "3"), ("dataset", "ds-42")]);
                    }
                    ("invoke-result-config-options.hex", Some(R::ConfigCallback(p))) => {
                        let got: Vec<_> = p
                            .options
                            .iter()
                            .map(|o| {
                                (
                                    o.value.as_str(),
                                    o.label.as_str(),
                                    o.available,
                                    o.reason.as_str(),
                                )
                            })
                            .collect();
                        assert_eq!(
                            got,
                            [
                                ("zstd", "Zstandard", true, ""),
                                ("lz4", "LZ4", false, "not qualified")
                            ]
                        );
                        assert_eq!((p.next_cursor.as_str(), p.options_revision), ("p2", 3));
                        assert_eq!((p.verdict, p.field_errors.len()), (0, 0));
                    }
                    ("invoke-result-config-validate.hex", Some(R::ConfigCallback(v))) => {
                        assert_eq!(v.verdict, proto::Verdict::Invalid as i32);
                        let got: Vec<_> = v
                            .field_errors
                            .iter()
                            .map(|e| (e.field_id.as_str(), e.code.as_str(), e.message.as_str()))
                            .collect();
                        assert_eq!(
                            got,
                            [
                                ("level", "OUT_OF_RANGE", "level is 1-9"),
                                ("mode", "UNKNOWN_MODE", "mode is fast or small")
                            ]
                        );
                        assert!(v.options.is_empty() && v.next_cursor.is_empty());
                    }
                    ("invoke-result-config-validate-valid.hex", Some(R::ConfigCallback(v))) => {
                        assert_eq!(v.verdict, proto::Verdict::Valid as i32);
                        assert!(v.field_errors.is_empty() && v.options.is_empty());
                    }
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

/// CT-EXT-84 (§3.12.1 of SEAM-16 0.13): the broker's allocation-free reader of worker bodies is held to the same golden
/// bytes as prost. For every worker-sent fixture it reads the fields prost reads and the same critical flag, and it
/// refuses exactly the `cap: over` fixtures (which prost, having no cap, decodes).
#[test]
fn ct_ext_84_the_broker_reader_agrees_with_the_fixtures() {
    let fixtures = load();
    let mut read = 0;
    let mut refused = 0;
    for f in &fixtures {
        match f.message.as_str() {
            "Hello" => {
                let m = proto::Hello::decode(f.bytes.as_slice()).unwrap();
                match recv::read_hello(&f.bytes) {
                    Err(ReadError::TooManyExtensions) => {
                        assert!(f.over_cap, "{}: refused under the cap", f.name);
                        assert!(
                            m.extensions.len() > recv::MAX_WORKER_EXTENSIONS,
                            "{}",
                            f.name
                        );
                        refused += 1;
                    }
                    Ok(v) => {
                        assert!(!f.over_cap, "{}: read over the cap", f.name);
                        assert_eq!(
                            (v.sdk_version, v.rpc_min, v.rpc_max, v.entry),
                            (
                                m.sdk_version.as_str(),
                                m.rpc_min,
                                m.rpc_max,
                                m.entry.as_str()
                            ),
                            "{}",
                            f.name
                        );
                        assert_eq!(
                            (v.features, v.features_required),
                            (m.features, m.features_required)
                        );
                        assert_eq!(
                            (v.release_digest, v.spawn_nonce),
                            (&m.release_digest[..], &m.spawn_nonce[..])
                        );
                        assert_eq!(
                            v.unknown_critical,
                            has_unknown_critical(&m.extensions),
                            "{}",
                            f.name
                        );
                        read += 1;
                    }
                    Err(e) => panic!("{}: {e:?}", f.name),
                }
            }
            "InvokeResult" => {
                let m = proto::InvokeResult::decode(f.bytes.as_slice()).unwrap();
                let v = recv::read_invoke_result(&f.bytes).unwrap();
                assert_eq!(
                    v.unknown_critical,
                    has_unknown_critical(&m.extensions),
                    "{}",
                    f.name
                );
                use proto::hook_result::Result as R;
                let got = v.outcome.and_then(|o| o.result);
                match (m.outcome.and_then(|o| o.result), got) {
                    (Some(R::Decision(d)), Some(recv::ResultView::Decision(r))) => {
                        assert_eq!(
                            (d.kind, d.reason.as_str()),
                            (r.kind, r.reason),
                            "{}",
                            f.name
                        );
                    }
                    (Some(R::Error(e)), Some(recv::ResultView::Error(r))) => {
                        assert_eq!(
                            (e.code.as_str(), e.detail.as_str()),
                            (r.code, r.detail),
                            "{}",
                            f.name
                        );
                    }
                    (Some(R::Prepublish(p)), Some(recv::ResultView::PrePublish(r))) => {
                        assert_eq!(p.metadata.len(), r.entries, "{}", f.name);
                        let want: Vec<_> = p
                            .metadata
                            .iter()
                            .map(|m| (m.name.as_str(), m.value.as_str()))
                            .collect();
                        assert_eq!(r.kept(), want.as_slice(), "{}", f.name);
                    }
                    (Some(R::ConfigCallback(p)), Some(recv::ResultView::ConfigCallback(r))) => {
                        assert_eq!(p.options.len(), r.options, "{}", f.name);
                        assert_eq!(
                            (p.field_errors.len(), p.verdict),
                            (r.field_errors, r.verdict),
                            "{}",
                            f.name
                        );
                        // the in-place walk of the findings agrees with prost's, in order
                        let mut findings = Vec::new();
                        recv::read_config_field_errors(&f.bytes, |e| {
                            findings.push((e.field_id, e.code, e.message))
                        })
                        .unwrap();
                        let want: Vec<_> = p
                            .field_errors
                            .iter()
                            .map(|e| (e.field_id.as_str(), e.code.as_str(), e.message.as_str()))
                            .collect();
                        assert_eq!(findings, want, "{}", f.name);
                        assert_eq!(
                            (p.next_cursor.as_str(), p.options_revision),
                            (r.next_cursor, r.options_revision),
                            "{}",
                            f.name
                        );
                        // the in-place walk of the entries agrees with prost's, in order
                        let mut walked = Vec::new();
                        recv::read_config_options(&f.bytes, |o| {
                            walked.push((o.value, o.label, o.available, o.reason))
                        })
                        .unwrap();
                        let want: Vec<_> = p
                            .options
                            .iter()
                            .map(|o| {
                                (
                                    o.value.as_str(),
                                    o.label.as_str(),
                                    o.available,
                                    o.reason.as_str(),
                                )
                            })
                            .collect();
                        assert_eq!(walked, want, "{}", f.name);
                    }
                    (Some(R::Ack(_)), Some(recv::ResultView::Ack)) | (None, None) => {}
                    (p, r) => panic!("{}: prost {p:?}, reader {r:?}", f.name),
                }
                read += 1;
            }
            _ => {}
        }
    }
    // non-vacuous: the at-cap and over-cap fixtures exist, and every worker-sent fixture was compared
    assert!(read >= 5, "only {read} worker fixtures read");
    assert_eq!(refused, 1, "the over-cap fixture");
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
