//! The declarative `system observability apply` and `get` (S2.19 slice 3; plan §2 rule 9).
//!
//! - **Through `main`.** Every run test calls [`crate::run_cli`] (the default `--output agent`) against a rustls server
//!   thread holding SEAM-13's real chain (`remote::tests::card`, `serve_trust`), which records every request in full.
//! - **Independent oracles.** What was sent is read from the server's side (method, `If-Match`, `Idempotency-Key`,
//!   body bytes), never from the client's own report; a patch is checked by applying it with this file's own RFC 6902
//!   applier ([`apply_patch`]) and comparing the result with the target.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::Receiver;
use std::time::Duration;

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind};
use serde_json::{Value, json};

use super::{comparable, diff, escape};
use crate::remote::tests::{card, serve_trust};

static N: AtomicU32 = AtomicU32::new(0);

const PROVIDER: &str = r#""provider":{"instance":"cp-006","state":"running"}"#;
/// A stored sink as the read shows it: no endpoint.
const OTEL_VIEW: &str =
    r#"{"name":"otel","kind":"otlp","planes":["metrics"],"audit_ack":"none","audit_copy":null}"#;
/// The empty document, members reordered and spaced (canonical comparison ignores both).
const EMPTY_DOC: &str = "{ \"sinks\" : [ ],\n  \"schema\": \"nv-stx.telemetry-sinks.v1\" }";
/// The endpoint the file holds: class S3, never printed.
const SECRET_ENDPOINT: &str = "https://otel.secret.example/v1";

fn sink_doc() -> String {
    format!(
        r#"{{"schema":"nv-stx.telemetry-sinks.v1","sinks":[{{"name":"otel","kind":"otlp","endpoint":"{SECRET_ENDPOINT}","planes":["metrics"],"audit_ack":"none"}}]}}"#
    )
}

fn view(generation: u64, sinks: &[&str]) -> String {
    format!(
        r#"{{"generation":"{generation}","sinks":[{}],{PROVIDER}}}"#,
        sinks.join(",")
    )
}

fn no_env(_: &str) -> Option<OsString> {
    None
}

/// A card, its CA file, a 0600 token file and the sinks file holding `doc`.
struct Bed {
    dir: PathBuf,
    ca: String,
    token: String,
    file: String,
    cfg: std::sync::Arc<rustls::ServerConfig>,
}

impl Bed {
    fn new(tag: &str, doc: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "nvstxctl-decl-{}-{tag}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (cfg, ca) = card(&dir);
        let token = dir.join("tok");
        std::fs::write(&token, "nvx1a_declarativefake\n").unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        let file = dir.join("sinks.json");
        std::fs::write(&file, doc).unwrap();
        Self {
            ca: ca.to_str().unwrap().to_owned(),
            token: token.to_str().unwrap().to_owned(),
            file: file.to_str().unwrap().to_owned(),
            dir,
            cfg,
        }
    }

    /// `main` on the global flags for a server answering `answers`, then `words`: (exit, stdout, stderr, requests).
    fn run(
        &self,
        answers: Vec<Option<(u16, String)>>,
        words: &[&str],
    ) -> (u8, String, String, Vec<Vec<u8>>) {
        let n = answers.len();
        let (port, rx) = serve_trust(std::sync::Arc::clone(&self.cfg), answers);
        let ep = format!("https://127.0.0.1:{port}");
        let mut argv = vec![
            "--endpoint",
            ep.as_str(),
            "--ca-file",
            self.ca.as_str(),
            "--token-file",
            self.token.as_str(),
        ];
        argv.extend_from_slice(words);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = crate::run_cli(Some(argv.as_slice()), &no_env, &mut out, &mut err);
        let requests = drain(&rx, n);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
            requests,
        )
    }

    fn apply(&self, more: &[&str]) -> Vec<String> {
        let mut w: Vec<String> = [
            "system",
            "observability",
            "apply",
            "--file",
            self.file.as_str(),
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        w.extend(more.iter().map(|s| (*s).to_owned()));
        w
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Every request the server read (at most `n`, the answers it had), waiting briefly for each.
fn drain(rx: &Receiver<Vec<u8>>, n: usize) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    while v.len() < n {
        match rx.recv_timeout(Duration::from_millis(300)) {
            Ok(r) => v.push(r),
            Err(_) => break,
        }
    }
    v
}

/// A request's head (lowercase header names kept as sent) and body.
fn split(req: &[u8]) -> (String, Vec<u8>) {
    let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    (
        String::from_utf8(req[..at + 4].to_vec()).unwrap(),
        req[at + 4..].to_vec(),
    )
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.eq_ignore_ascii_case(name).then_some(v.trim())
    })
}

fn envelope(stdout: &str) -> Value {
    assert!(stdout.ends_with('\n'), "{stdout}");
    serde_json::from_str(stdout).unwrap()
}

fn words(w: &[String]) -> Vec<&str> {
    w.iter().map(String::as_str).collect()
}

// ---------------------------------------------------------------------------------------------------------------
// runs
// ---------------------------------------------------------------------------------------------------------------

/// ALLOW, nothing to do: the stored document equals the file's (members reordered, spaced), so the run reads once,
/// sends no write, and the result is `changed:false` with the generation read; no key is sent or echoed.
#[test]
fn apply_equal_sends_no_write_and_reports_unchanged() {
    let bed = Bed::new("equal", EMPTY_DOC);
    let (code, out, err, reqs) = bed.run(
        vec![Some((200, view(3, &[]))), Some((200, view(4, &[])))],
        &words(&bed.apply(&[])),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 1, "only the read was sent");
    assert!(reqs[0].starts_with(b"GET /v1/system/observability/config HTTP/1.1\r\n"));
    let v = envelope(&out);
    assert_eq!(v["schema"], "nv-stxctl.v1/system.observability.apply");
    assert_eq!(v["result"], json!({"changed": false, "generation": "3"}));
    assert!(v["idempotency_key"].is_null(), "{out}");
    assert!(v["error"].is_null());
}

/// ALLOW, a change: the file drops the stored sink, so the run writes the file's exact bytes with `If-Match` = the
/// generation it read and a generated key that the envelope echoes; the node's answer is in `result.response` byte for
/// byte. An explicit `--if-match` and `--idempotency-key` win over the read and the generated key.
#[test]
fn apply_different_writes_under_the_generation_read_and_echoes_the_key() {
    let bed = Bed::new("diff", EMPTY_DOC);
    let answer = view(4, &[]);
    let (code, out, err, reqs) = bed.run(
        vec![
            Some((200, view(3, &[OTEL_VIEW]))),
            Some((200, answer.clone())),
        ],
        &words(&bed.apply(&[])),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 2);
    let (head, body) = split(&reqs[1]);
    assert!(
        head.starts_with("PUT /v1/system/observability/config HTTP/1.1\r\n"),
        "{head}"
    );
    assert_eq!(header(&head, "if-match"), Some("\"3\""), "{head}");
    assert_eq!(body, EMPTY_DOC.as_bytes(), "the file's exact bytes");
    let sent_key = header(&head, "idempotency-key").unwrap().to_owned();
    assert!(sent_key.starts_with("ik_"), "{sent_key}");
    let v = envelope(&out);
    assert_eq!(v["idempotency_key"], sent_key.as_str(), "echoed");
    assert_eq!(v["result"]["changed"], true);
    assert_eq!(v["result"]["if_match"], "3");
    assert!(
        out.contains(&format!("\"response\":{answer}")),
        "spliced byte for byte: {out}"
    );

    let key = "caller-key-000000000001";
    let (code, out, err, reqs) = bed.run(
        vec![
            Some((200, view(3, &[OTEL_VIEW]))),
            Some((200, view(10, &[]))),
        ],
        &words(&bed.apply(&["--if-match", "9", "--idempotency-key", key])),
    );
    assert_eq!(code, 0, "{err}");
    let (head, _) = split(&reqs[1]);
    assert_eq!(
        header(&head, "if-match"),
        Some("\"9\""),
        "the explicit one wins"
    );
    assert_eq!(header(&head, "idempotency-key"), Some(key));
    assert_eq!(envelope(&out)["idempotency_key"], key);
}

/// Nothing stored yet (generation 0): the read is not equal to anything, so the first apply writes, under
/// `If-Match: "0"` (the node takes it while nothing is stored, and refuses it once a first write won).
#[test]
fn apply_over_nothing_stored_writes_under_generation_0() {
    let bed = Bed::new("first", EMPTY_DOC);
    let (code, out, err, reqs) = bed.run(
        vec![Some((200, view(0, &[]))), Some((200, view(1, &[])))],
        &words(&bed.apply(&[])),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 2);
    assert_eq!(header(&split(&reqs[1]).0, "if-match"), Some("\"0\""));
    assert_eq!(envelope(&out)["result"]["changed"], true);
}

/// A sink's endpoint is never served (class S3), so a document with one cannot be proven equal and is written even
/// when everything the read shows matches; its path is listed, its value never printed.
#[test]
fn apply_with_an_endpoint_always_writes_and_never_prints_it() {
    let doc = sink_doc();
    let bed = Bed::new("endpoint", &doc);
    let (code, out, err, reqs) = bed.run(
        vec![
            Some((200, view(3, &[OTEL_VIEW]))),
            Some((200, view(4, &[OTEL_VIEW]))),
        ],
        &words(&bed.apply(&[])),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 2, "written");
    assert_eq!(split(&reqs[1]).1, doc.as_bytes());
    let v = envelope(&out);
    assert_eq!(v["result"]["unverifiable"], json!(["/sinks/0/endpoint"]));
    assert!(!out.contains("secret.example") && !err.contains("secret.example"));
}

/// DENY, stale: the node refuses the generation read (another writer won) with its 412 problem; the run exits 6 by
/// the problem (SEAM-20 §3.26 conflict row), with the problem and a replay argv under the same key in `error`.
#[test]
fn apply_stale_generation_exits_6() {
    let stale = "{\"type\":\"urn:nv-stx:problem:revision_conflict\",\"title\":\"Revision conflict\",\"status\":412,\
\"code\":\"revision_conflict\",\"detail_code\":\"ERR_REVISION_CONFLICT\",\"detail\":\"Stale.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"refresh\"},\"effect\":\"none\"}";
    assert_eq!(
        exit_code(ErrorKind::RevisionConflict, Effect::None),
        Some(6)
    );
    let bed = Bed::new("stale", EMPTY_DOC);
    let (code, out, err, reqs) = bed.run(
        vec![
            Some((200, view(3, &[OTEL_VIEW]))),
            Some((412, stale.to_owned())),
        ],
        &words(&bed.apply(&[])),
    );
    assert_eq!(code, 6, "{err}");
    assert_eq!(reqs.len(), 2);
    let key = header(&split(&reqs[1]).0, "idempotency-key")
        .unwrap()
        .to_owned();
    let v = envelope(&out);
    let e = &v["error"];
    assert_eq!(e["kind"], "revision_conflict");
    assert_eq!(e["http_status"], 412);
    assert_eq!(e["idempotency_key"], key.as_str());
    let replay: Vec<&str> = e["replay"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    assert_eq!(
        replay[replay.len() - 2..],
        ["--idempotency-key", key.as_str()]
    );
    assert!(out.contains(stale), "the problem verbatim: {out}");
}

/// `--dry-run`: the read and the validate route only, never a write. The result is the RFC 6902 diff from the stored
/// document to the file's (no endpoint value in it; its path in `unverifiable`), `validated_by` `server` and the node's
/// validation answer byte for byte. Applying the diff to the stored document gives the file's comparable document.
#[test]
fn dry_run_sends_no_write_and_returns_the_diff_and_the_servers_validation() {
    let doc = sink_doc();
    let bed = Bed::new("dry", &doc);
    let validation = r#"{"schema":"nv-stx.telemetry-sinks.v1","sinks":[{"name":"otel","kind":"otlp","planes":["metrics"],"audit_copy":null}]}"#;
    let (code, out, err, reqs) = bed.run(
        vec![
            Some((200, view(3, &[]))),
            Some((200, validation.to_owned())),
            Some((200, view(4, &[]))),
        ],
        &words(&bed.apply(&["--dry-run"])),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 2, "the read and the validate, no write");
    assert!(reqs[0].starts_with(b"GET /v1/system/observability/config HTTP/1.1\r\n"));
    let (head, body) = split(&reqs[1]);
    assert!(
        head.starts_with("POST /v1/system/observability/config/validate HTTP/1.1\r\n"),
        "{head}"
    );
    assert_eq!(body, doc.as_bytes());
    let v = envelope(&out);
    assert!(v["idempotency_key"].is_null(), "no write, no key: {out}");
    let r = &v["result"];
    assert_eq!(r["dry_run"], true);
    assert_eq!(r["changed"], true);
    assert_eq!(r["generation"], "3");
    assert_eq!(r["if_match"], "3");
    assert_eq!(r["validated_by"], "server");
    assert!(
        out.contains(&format!("\"validation\":{validation}")),
        "{out}"
    );
    assert_eq!(
        r["diff"],
        json!([{"op": "add", "path": "/sinks/0", "value":
            {"name": "otel", "kind": "otlp", "planes": ["metrics"], "audit_ack": "none"}}])
    );
    assert_eq!(r["unverifiable"], json!(["/sinks/0/endpoint"]));
    assert!(!out.contains("secret.example"));
    let stored = json!({"schema": "nv-stx.telemetry-sinks.v1", "sinks": []});
    let wanted = comparable(&serde_json::from_str(&doc).unwrap()).0;
    assert_eq!(
        apply_patch(&stored, r["diff"].as_array().unwrap()),
        Some(wanted)
    );
}

/// `--dry-run` when the validate route gives no answer: still no write, exit 0, and the result says
/// `validated_by: none` and why; never `server`.
#[test]
fn dry_run_without_a_validation_answer_is_validated_by_none() {
    let bed = Bed::new("dry-none", EMPTY_DOC);
    let (code, out, err, reqs) = bed.run(
        vec![Some((200, view(3, &[OTEL_VIEW]))), None],
        &words(&bed.apply(&["--dry-run"])),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 2);
    let r = &envelope(&out)["result"];
    assert_eq!(r["validated_by"], "none");
    assert!(
        r["validation"]
            .as_str()
            .unwrap()
            .starts_with("the validate route gave no answer"),
        "{out}"
    );
    assert_eq!(r["diff"], json!([{"op": "remove", "path": "/sinks/0"}]));
}

/// `--dry-run` of a document the node refuses: the run exits by the problem (validation_failed, 2) and sends no write.
#[test]
fn dry_run_of_a_refused_document_exits_by_its_problem() {
    let refused = "{\"type\":\"urn:nv-stx:problem:validation_failed\",\"title\":\"Validation failed\",\"status\":422,\
\"code\":\"validation_failed\",\"detail_code\":\"ERR_FIELD_INVALID\",\"detail\":\"sinks[0].kind\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"after_change\"},\"effect\":\"none\"}";
    let bed = Bed::new("dry-refused", EMPTY_DOC);
    let (code, out, err, reqs) = bed.run(
        vec![
            Some((200, view(3, &[]))),
            Some((422, refused.to_owned())),
            Some((200, view(4, &[]))),
        ],
        &words(&bed.apply(&["--dry-run"])),
    );
    assert_eq!(code, 2, "{err}");
    assert_eq!(reqs.len(), 2, "no write");
    assert_eq!(envelope(&out)["error"]["kind"], "validation_failed");
}

/// `--output json` without `--dry-run` keeps the one PUT it always sent (no read first), and prints the body exactly.
#[test]
fn output_json_keeps_the_single_put() {
    let bed = Bed::new("json", EMPTY_DOC);
    let answer = view(1, &[]);
    let (code, out, err, reqs) = bed.run(
        vec![Some((200, answer.clone())), Some((200, answer.clone()))],
        &words(&bed.apply(&["--output", "json"])),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 1);
    let (head, _) = split(&reqs[0]);
    assert!(head.starts_with("PUT /v1/system/observability/config HTTP/1.1\r\n"));
    assert_eq!(header(&head, "if-match"), None);
    assert_eq!(out, answer);
}

/// `system observability get`: the read, its body (generation included) spliced byte for byte as `result`.
#[test]
fn get_is_the_read_with_its_generation() {
    let bed = Bed::new("get", EMPTY_DOC);
    let answer = view(7, &[OTEL_VIEW]);
    let (code, out, err, reqs) = bed.run(
        vec![Some((200, answer.clone()))],
        &["system", "observability", "get"],
    );
    assert_eq!(code, 0, "{err}");
    assert!(reqs[0].starts_with(b"GET /v1/system/observability/config HTTP/1.1\r\n"));
    let v = envelope(&out);
    assert_eq!(v["schema"], "nv-stxctl.v1/system.observability.get");
    assert_eq!(v["operation"], "system.observability.config.get");
    assert_eq!(v["result"]["generation"], "7");
    assert!(out.contains(&format!("\"result\":{answer}")), "{out}");
}

// ---------------------------------------------------------------------------------------------------------------
// the diff
// ---------------------------------------------------------------------------------------------------------------

/// This file's own RFC 6902 applier (add, remove, replace; RFC 6901 pointers with `~1` then `~0` unescaped), the
/// oracle the diff tests compare against.
fn apply_patch(doc: &Value, ops: &[Value]) -> Option<Value> {
    let mut doc = doc.clone();
    for op in ops {
        let path = op["path"].as_str()?;
        let kind = op["op"].as_str()?;
        if path.is_empty() {
            match kind {
                "add" | "replace" => doc = op["value"].clone(),
                _ => return None,
            }
            continue;
        }
        let tokens: Vec<String> = path
            .strip_prefix('/')?
            .split('/')
            .map(|t| t.replace("~1", "/").replace("~0", "~"))
            .collect();
        let (last, parents) = tokens.split_last()?;
        let mut at = &mut doc;
        for t in parents {
            at = match at {
                Value::Object(o) => o.get_mut(t)?,
                Value::Array(a) => a.get_mut(t.parse::<usize>().ok()?)?,
                _ => return None,
            };
        }
        match (at, kind) {
            (Value::Object(o), "add") => {
                o.insert(last.clone(), op["value"].clone());
            }
            (Value::Object(o), "replace") => {
                *o.get_mut(last)? = op["value"].clone();
            }
            (Value::Object(o), "remove") => {
                o.remove(last)?;
            }
            (Value::Array(a), "add") => {
                let i = if last == "-" {
                    a.len()
                } else {
                    last.parse().ok()?
                };
                if i > a.len() {
                    return None;
                }
                a.insert(i, op["value"].clone());
            }
            (Value::Array(a), "replace") => {
                *a.get_mut(last.parse::<usize>().ok()?)? = op["value"].clone();
            }
            (Value::Array(a), "remove") => {
                let i: usize = last.parse().ok()?;
                if i >= a.len() {
                    return None;
                }
                a.remove(i);
            }
            _ => return None,
        }
    }
    Some(doc)
}

/// Equal values give no operation; a nested change is one replace at its path, a new member an add, a gone one a
/// remove (objects in key order).
#[test]
fn diff_of_nested_objects() {
    let a = json!({"a": {"b": 1, "c": 2}, "d": 1});
    assert_eq!(diff(&a, &a), Vec::<Value>::new());
    let b = json!({"a": {"b": 1, "c": 3, "e": [1]}});
    assert_eq!(
        diff(&a, &b),
        vec![
            json!({"op": "replace", "path": "/a/c", "value": 3}),
            json!({"op": "add", "path": "/a/e", "value": [1]}),
            json!({"op": "remove", "path": "/d"}),
        ]
    );
    assert_eq!(apply_patch(&a, &diff(&a, &b)), Some(b));
}

/// Arrays index by index: a longer target adds in order, a shorter one removes from the end first, so each index is
/// valid when its operation applies.
#[test]
fn diff_of_arrays() {
    let (a, b) = (json!([1, 2]), json!([1, 3, 4, 5]));
    assert_eq!(
        diff(&a, &b),
        vec![
            json!({"op": "replace", "path": "/1", "value": 3}),
            json!({"op": "add", "path": "/2", "value": 4}),
            json!({"op": "add", "path": "/3", "value": 5}),
        ]
    );
    let (c, d) = (json!([1, 2, 3, 4]), json!([9]));
    assert_eq!(
        diff(&c, &d),
        vec![
            json!({"op": "replace", "path": "/0", "value": 9}),
            json!({"op": "remove", "path": "/3"}),
            json!({"op": "remove", "path": "/2"}),
            json!({"op": "remove", "path": "/1"}),
        ]
    );
    for (x, y) in [(&a, &b), (&b, &a), (&c, &d), (&d, &c)] {
        assert_eq!(apply_patch(x, &diff(x, y)).as_ref(), Some(y), "{x} -> {y}");
    }
}

/// Member names are RFC 6901 escaped: `~` as `~0` first, then `/` as `~1` (so `~1` in a name is `~01`).
#[test]
fn diff_escapes_pointer_tokens() {
    assert_eq!(escape("a/b"), "a~1b");
    assert_eq!(escape("m~n"), "m~0n");
    assert_eq!(escape("~1"), "~01");
    assert_eq!(escape("~/"), "~0~1");
    let a = json!({"a/b": 1, "m~n": {"x/~y": 1}});
    let b = json!({"a/b": 2, "m~n": {"x/~y": 2}});
    assert_eq!(
        diff(&a, &b),
        vec![
            json!({"op": "replace", "path": "/a~1b", "value": 2}),
            json!({"op": "replace", "path": "/m~0n/x~1~0y", "value": 2}),
        ]
    );
    assert_eq!(apply_patch(&a, &diff(&a, &b)), Some(b));
}

/// A change of type, and nothing stored (`null`), replace the whole value at its path, the root included.
#[test]
fn diff_replaces_across_types_and_from_null() {
    let doc = json!({"schema": "nv-stx.telemetry-sinks.v1", "sinks": []});
    assert_eq!(
        diff(&Value::Null, &doc),
        vec![json!({"op": "replace", "path": "", "value": doc})]
    );
    let (a, b) = (json!({"k": [1]}), json!({"k": {"0": 1}}));
    assert_eq!(
        diff(&a, &b),
        vec![json!({"op": "replace", "path": "/k", "value": {"0": 1}})]
    );
    for (x, y) in [
        (Value::Null, doc.clone()),
        (a.clone(), b.clone()),
        (
            json!({"s": [{"p": [1, 2]}, 3]}),
            json!({"s": [{"p": [2]}, 3, {"q": null}], "t": "x"}),
        ),
    ] {
        assert_eq!(apply_patch(&x, &diff(&x, &y)), Some(y));
    }
}

// ---------------------------------------------------------------------------------------------------------------
// `trust get` and `trust apply` (S2.19 slice 13)
// ---------------------------------------------------------------------------------------------------------------

/// The stored policy's generation in these tests.
const TRUST_GEN: u64 = 5;
/// The freshness block's times, whole seconds (the node's view shows them as RFC 3339 milliseconds).
const ISSUED_S: u64 = 1_793_000_000;
const EXPIRES_S: u64 = ISSUED_S + 86_400;
/// The node's 412 for a stale `If-Match` (SEAM-20 §3.26 conflict row: exit 6).
const TRUST_STALE: &str = "{\"type\":\"urn:nv-stx:problem:revision_conflict\",\"title\":\"Revision conflict\",\
\"status\":412,\"code\":\"revision_conflict\",\"detail_code\":\"ERR_REVISION_CONFLICT\",\"detail\":\"Stale.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"refresh\"},\"effect\":\"none\"}";
/// The node's 403 for a session without node.admin (exit 4).
const TRUST_DENIED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"Not permitted.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// An Ed25519 public key of 32 bytes `b`.
fn pk(b: u8) -> [u8; 32] {
    [b; 32]
}

/// The lowercase hex SHA-256 of `pk(b)`, the fingerprint the node shows.
fn fp(b: u8) -> String {
    nv_stx_package::digest::hex(&nv_stx_package::sha256(&pk(b)))
}

/// A trust-policy.v1 document with one root `root-<b>` (key bytes `pk(b)`) and one publisher, pretty-printed (spacing
/// and member order differ from the read; canonical comparison ignores both).
fn policy(generation: u64, b: u8) -> Value {
    let key = |id: &str, b: u8| {
        json!({
            "key_id": id,
            "alg": "ed25519",
            "public_key": nv_stx_package::dsse::b64_encode(&pk(b)),
            "fingerprint": format!("sha256:{}", fp(b)),
        })
    };
    json!({
        "schema": "nv-stx.trust-policy.v1",
        "policy_class": "pre-release",
        "generation": generation,
        "roots": [key(&format!("root-{b}"), b)],
        "publishers": [{
            "publisher_id": "nvidia",
            "keys": [key("pub-1", 0x21)],
            "allowed_kinds": ["core"],
            "allowed_classes": ["core"],
        }],
        "builders": [],
        "freshness": {
            "sequence": 3,
            "issued_at_s": ISSUED_S,
            "expires_at_s": EXPIRES_S,
            "revoked_digests": [],
            "revoked_keys": [],
            "min_security_version": {},
        },
        "freshness_max_age_s": 86_400,
        "anti_rollback": {"nv-stx-core": 2},
    })
}

fn policy_text(generation: u64, b: u8) -> String {
    serde_json::to_string_pretty(&policy(generation, b)).unwrap()
}

/// The node's `GET /v1/system/trust` view of `policy(generation, b)`, built from the mgmt-api type the node serialises.
fn trust_view(generation: u64, b: u8) -> String {
    use nv_stx_mgmt_api::meta::{AuthorityScopeWire, Rfc3339Millis};
    use nv_stx_mgmt_api::trust::{
        FreshnessView, KeyView, PublisherView, TrustSourceWire, TrustView,
    };
    let key = |id: &str, b: u8| KeyView {
        key_id: id.to_owned(),
        alg: "ed25519".to_owned(),
        fingerprint: fp(b),
    };
    let v = TrustView {
        authority_scope: AuthorityScopeWire::Node,
        source: TrustSourceWire::Journal,
        revision: Some(generation.to_string()),
        policy_class: Some("pre-release".to_owned()),
        generation: Some(generation.to_string()),
        roots: vec![key(&format!("root-{b}"), b)],
        publishers: vec![PublisherView {
            publisher_id: "nvidia".to_owned(),
            keys: vec![key("pub-1", 0x21)],
            allowed_kinds: vec!["core".to_owned()],
            allowed_classes: vec!["core".to_owned()],
        }],
        builders: Vec::new(),
        freshness: Some(FreshnessView {
            sequence: 3,
            issued_at: Rfc3339Millis::from_unix_millis(ISSUED_S * 1000).unwrap(),
            expires_at: Rfc3339Millis::from_unix_millis(EXPIRES_S * 1000).unwrap(),
            revoked_digests: Vec::new(),
            revoked_keys: Vec::new(),
            min_security_version: std::collections::BTreeMap::new(),
        }),
        freshness_max_age_s: Some(86_400),
        anti_rollback: std::collections::BTreeMap::from([("nv-stx-core".to_owned(), 2)]),
        unavailable_reason: None,
        latest_record_seq: None,
    };
    serde_json::to_string(&v).unwrap()
}

fn trust_apply(bed: &Bed, more: &[&str]) -> Vec<String> {
    let mut w: Vec<String> = ["trust", "apply", "--file", bed.file.as_str()]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    w.extend(more.iter().map(|s| (*s).to_owned()));
    w
}

/// A generated key: `ik_` and 26 lowercase Crockford base32 digits, the first `0`-`7`: 128 bits from the OS CSPRNG
/// (`remote::idem`, SEAM-20 §3.16).
fn assert_generated_key(k: &str) {
    let digits = k.strip_prefix("ik_").unwrap_or_else(|| panic!("{k}"));
    assert_eq!(digits.len(), 26, "{k}");
    assert!(
        digits
            .bytes()
            .all(|b| b"0123456789abcdefghjkmnpqrstvwxyz".contains(&b)),
        "{k}"
    );
    assert!((b'0'..=b'7').contains(&digits.as_bytes()[0]), "{k}");
}

/// `trust get`: the read `trust show` sends, its body (the policy view with its generation) spliced as `result`.
#[test]
fn s219_plan13_trust_get_prints_the_policy_and_its_generation() {
    let bed = Bed::new("trust-get", "{}");
    let answer = trust_view(TRUST_GEN, 7);
    let (code, out, err, reqs) = bed.run(vec![Some((200, answer.clone()))], &["trust", "get"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].starts_with(b"GET /v1/system/trust HTTP/1.1\r\n"));
    let v = envelope(&out);
    assert_eq!(v["schema"], "nv-stxctl.v1/trust.get");
    assert_eq!(v["operation"], "system.trust.get");
    assert_eq!(v["result"]["generation"], "5");
    assert!(out.contains(&format!("\"result\":{answer}")), "{out}");
}

/// ALLOW, nothing to do: the file is the stored policy (pretty-printed, members reordered, with the public keys the
/// view never shows). The run reads once and sends no write (the server had a second answer ready and saw no second
/// request); `changed:false` with the generation read, and no key sent or echoed.
#[test]
fn s219_plan13_trust_apply_equal_sends_no_write() {
    let bed = Bed::new("trust-equal", &policy_text(TRUST_GEN, 7));
    let (code, out, err, reqs) = bed.run(
        vec![
            Some((200, trust_view(TRUST_GEN, 7))),
            Some((200, trust_view(TRUST_GEN + 1, 7))),
        ],
        &words(&trust_apply(&bed, &[])),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 1, "only the read was sent");
    assert!(reqs[0].starts_with(b"GET /v1/system/trust HTTP/1.1\r\n"));
    let v = envelope(&out);
    assert_eq!(v["schema"], "nv-stxctl.v1/trust.apply");
    assert_eq!(v["result"], json!({"changed": false, "generation": "5"}));
    assert!(v["idempotency_key"].is_null(), "{out}");
    assert!(v["error"].is_null());
}

/// ALLOW, a change (a new root and the next generation): exactly one write, `PUT /v1/system/trust` of the file's exact
/// bytes with `If-Match` = the generation read and a key from the OS CSPRNG that the envelope echoes; two runs make two
/// different keys. A caller's `--idempotency-key` is sent instead and echoed.
#[test]
fn s219_plan13_trust_apply_change_writes_once_under_the_generation_read() {
    let doc = policy_text(TRUST_GEN + 1, 8);
    let bed = Bed::new("trust-change", &doc);
    let mut keys = Vec::new();
    for _ in 0..2 {
        let answer = trust_view(TRUST_GEN + 1, 8);
        let (code, out, err, reqs) = bed.run(
            vec![
                Some((200, trust_view(TRUST_GEN, 7))),
                Some((200, answer.clone())),
                Some((200, answer.clone())),
            ],
            &words(&trust_apply(&bed, &[])),
        );
        assert_eq!(code, 0, "{err}");
        assert_eq!(reqs.len(), 2, "the read and one write");
        let (head, body) = split(&reqs[1]);
        assert!(
            head.starts_with("PUT /v1/system/trust HTTP/1.1\r\n"),
            "{head}"
        );
        assert_eq!(header(&head, "if-match"), Some("\"5\""), "{head}");
        assert_eq!(body, doc.as_bytes(), "the file's exact bytes");
        let key = header(&head, "idempotency-key").unwrap().to_owned();
        assert_generated_key(&key);
        let v = envelope(&out);
        assert_eq!(v["idempotency_key"], key.as_str(), "echoed");
        assert_eq!(v["result"]["changed"], true);
        assert_eq!(v["result"]["if_match"], "5");
        assert!(out.contains(&format!("\"response\":{answer}")), "{out}");
        keys.push(key);
    }
    assert_ne!(keys[0], keys[1], "a fresh key per run");

    let caller = "caller-trust-key-0000001";
    let (code, out, err, reqs) = bed.run(
        vec![
            Some((200, trust_view(TRUST_GEN, 7))),
            Some((200, trust_view(TRUST_GEN + 1, 8))),
        ],
        &words(&trust_apply(&bed, &["--idempotency-key", caller])),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(header(&split(&reqs[1]).0, "idempotency-key"), Some(caller));
    assert_eq!(envelope(&out)["idempotency_key"], caller);
}

/// DENY, stale: another writer moved the policy after the read; the node's 412 exits 6 after the one write, and the
/// error carries the problem and a replay under the same key.
#[test]
fn s219_plan13_trust_apply_stale_generation_exits_6() {
    let bed = Bed::new("trust-stale", &policy_text(TRUST_GEN + 1, 8));
    let (code, out, err, reqs) = bed.run(
        vec![
            Some((200, trust_view(TRUST_GEN, 7))),
            Some((412, TRUST_STALE.to_owned())),
            Some((200, trust_view(TRUST_GEN + 1, 8))),
        ],
        &words(&trust_apply(&bed, &[])),
    );
    assert_eq!(code, 6, "{err}");
    assert_eq!(reqs.len(), 2, "never retried");
    let key = header(&split(&reqs[1]).0, "idempotency-key")
        .unwrap()
        .to_owned();
    let e = &envelope(&out)["error"];
    assert_eq!(e["kind"], "revision_conflict");
    assert_eq!(e["http_status"], 412);
    assert_eq!(e["idempotency_key"], key.as_str());
}

/// `--dry-run`: the read only, never a write (the node has no trust validate route, so nothing else is sent). The
/// result is the RFC 6902 diff with `validated_by` `none`; applied to the stored policy as this test writes it (the
/// document without its public keys) it gives the file's.
#[test]
fn s219_plan13_trust_apply_dry_run_sends_no_write_and_is_validated_by_none() {
    let bed = Bed::new("trust-dry", &policy_text(TRUST_GEN + 1, 8));
    let (code, out, err, reqs) = bed.run(
        vec![
            Some((200, trust_view(TRUST_GEN, 7))),
            Some((200, trust_view(TRUST_GEN + 1, 8))),
        ],
        &words(&trust_apply(&bed, &["--dry-run"])),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 1, "the read only");
    let v = envelope(&out);
    assert!(v["idempotency_key"].is_null(), "no write, no key: {out}");
    let r = &v["result"];
    assert_eq!(r["dry_run"], true);
    assert_eq!(r["changed"], true);
    assert_eq!(r["generation"], "5");
    assert_eq!(r["if_match"], "5");
    assert_eq!(r["validated_by"], "none");
    assert_eq!(r["validation"], super::VALIDATED_BY_NONE);
    let ops = r["diff"].as_array().unwrap();
    assert!(
        ops.contains(&json!({"op": "replace", "path": "/generation", "value": 6})),
        "{out}"
    );
    // the oracle: this test's own documents, public keys removed by hand
    let strip = |mut d: Value| {
        d["roots"][0].as_object_mut().unwrap().remove("public_key");
        d["publishers"][0]["keys"][0]
            .as_object_mut()
            .unwrap()
            .remove("public_key");
        d
    };
    assert_eq!(
        apply_patch(&strip(policy(TRUST_GEN, 7)), ops),
        Some(strip(policy(TRUST_GEN + 1, 8)))
    );
    assert!(
        !out.contains(&nv_stx_package::dsse::b64_encode(&pk(8))),
        "no key bytes"
    );
}

/// A key whose `public_key` is not the one its fingerprint names is never called equal: the node's own parser refuses
/// the file, so it is written and the node judges it, even when everything the read shows matches.
#[test]
fn s219_plan13_trust_apply_never_calls_an_unproven_key_equal() {
    let mut doc = policy(TRUST_GEN, 7);
    doc["roots"][0]["public_key"] = Value::from(nv_stx_package::dsse::b64_encode(&pk(9)));
    let bed = Bed::new("trust-unproven", &doc.to_string());
    let (code, _, err, reqs) = bed.run(
        vec![
            Some((200, trust_view(TRUST_GEN, 7))),
            Some((200, trust_view(TRUST_GEN, 7))),
        ],
        &words(&trust_apply(&bed, &[])),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 2, "written, not skipped");
}

/// DENY, a 403: a read refused to a session without node.admin exits 4 with nothing written, and so does a write the
/// node refuses after the read.
#[test]
fn s219_plan13_trust_apply_refused_exits_4() {
    let bed = Bed::new("trust-403", &policy_text(TRUST_GEN + 1, 8));
    let (code, _, err, reqs) = bed.run(
        vec![
            Some((403, TRUST_DENIED.to_owned())),
            Some((200, trust_view(TRUST_GEN, 7))),
        ],
        &words(&trust_apply(&bed, &[])),
    );
    assert_eq!(code, 4, "{err}");
    assert_eq!(reqs.len(), 1, "no write after a refused read");
    let (code, out, err, reqs) = bed.run(
        vec![
            Some((200, trust_view(TRUST_GEN, 7))),
            Some((403, TRUST_DENIED.to_owned())),
        ],
        &words(&trust_apply(&bed, &[])),
    );
    assert_eq!(code, 4, "{err}");
    assert_eq!(reqs.len(), 2);
    assert_eq!(envelope(&out)["error"]["kind"], "permission_denied");
}

/// No admissible policy (no generation): every `If-Match` would be stale and the first policy comes only from
/// provisioning, so the run writes nothing and exits 6.
#[test]
fn s219_plan13_trust_apply_without_a_stored_policy_writes_nothing() {
    let bed = Bed::new("trust-none", &policy_text(TRUST_GEN, 7));
    let none = serde_json::to_string(&nv_stx_mgmt_api::trust::TrustView::unavailable()).unwrap();
    let (code, _, err, reqs) = bed.run(
        vec![Some((200, none)), Some((200, trust_view(TRUST_GEN, 7)))],
        &words(&trust_apply(&bed, &[])),
    );
    assert_eq!(code, 6, "{err}");
    assert_eq!(reqs.len(), 1, "nothing written");
    assert!(err.contains("trust reprovision"), "{err}");
}

/// DENY, usage: `trust apply` takes no `--if-match` (it sends the generation it reads) and no `--retry`, needs
/// `--file`, and checks the key; `--dry-run` belongs to the apply verbs only. Each is exit 2 before any connection.
#[test]
fn s219_plan13_trust_apply_arguments_are_checked_before_any_connection() {
    let bed = Bed::new("trust-args", &policy_text(TRUST_GEN, 7));
    let f = bed.file.as_str();
    for bad in [
        vec!["trust", "apply", "--file", f, "--if-match", "5"],
        vec!["trust", "apply", "--file", f, "--retry"],
        vec!["trust", "apply"],
        vec!["trust", "apply", "--file", f, "--idempotency-key", "short"],
        vec!["trust", "get", "--dry-run"],
        vec![
            "trust",
            "update",
            "--file",
            f,
            "--if-match",
            "5",
            "--dry-run",
        ],
    ] {
        let (code, _, err, reqs) = bed.run(Vec::new(), &bad);
        assert_eq!(code, 2, "{bad:?}: {err}");
        assert!(reqs.is_empty(), "{bad:?}");
    }
}

/// DENY: `config apply` has no dry run, so `--dry-run` on it is a usage error (2) before any connection: the server,
/// ready to answer, sees no request (before this fix the flag was accepted and dropped, and the apply wrote).
/// PRESERVE: `config apply` without it still sends its one write.
#[test]
fn s219_plan13_config_apply_dry_run_is_refused_before_any_connection() {
    let bed = Bed::new("config-dry", "{}");
    let f = bed.file.as_str();
    let (code, out, err, reqs) = bed.run(
        vec![Some((200, "{}".to_owned()))],
        &[
            "config",
            "apply",
            "--file",
            f,
            "--if-match",
            "0",
            "--dry-run",
        ],
    );
    assert_eq!(code, 2, "{err}");
    assert!(reqs.is_empty(), "a request was sent");
    assert!(
        out.contains("has no dry run") || err.contains("has no dry run"),
        "{out} {err}"
    );
    let (code, _, err, reqs) = bed.run(
        vec![Some((200, "{\"generation\":\"1\"}".to_owned()))],
        &["config", "apply", "--file", f, "--if-match", "0"],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].starts_with(b"POST /v1/system/config/apply HTTP/1.1\r\n"));
}

// ---------------------------------------------------------------------------------------------------------------
// config apply --merge (CP-001 / S4.23 T2 (b) P1)
// ---------------------------------------------------------------------------------------------------------------

/// The `[webhook_egress]` table a merge file carries.
fn webhook_egress() -> Value {
    json!({
        "webhook_trust_anchors": "/var/lib/nv-stx/services/storage/webhook/hooks-ca.pem",
        "webhook_destination": [{
            "name": "hooks",
            "url": "https://hooks.example.com/in",
            "key_file": "/var/lib/nv-stx/services/storage/webhook/hooks.key",
            "namespace": "ns_00000000000000000000000001",
        }],
    })
}

/// A `GET /v1/system/config` answer at `generation` with `desired` (the members the merge reads, plus one it ignores).
fn config_view(generation: u64, desired: &Value) -> String {
    json!({"node_id": "nd_x", "generation": generation.to_string(), "desired": desired}).to_string()
}

/// `config apply --merge <file>` words, plus `more`.
fn merge_words<'a>(bed: &'a Bed, more: &[&'a str]) -> Vec<&'a str> {
    let mut w = vec!["config", "apply", "--merge", bed.file.as_str()];
    w.extend_from_slice(more);
    w
}

/// The apply request's `If-Match` and its body as JSON.
fn merged_write(req: &[u8]) -> (String, Value) {
    let (head, body) = split(req);
    assert!(
        head.starts_with("POST /v1/system/config/apply HTTP/1.1\r\n"),
        "{head}"
    );
    (
        header(&head, "if-match").unwrap().to_owned(),
        serde_json::from_slice(&body).unwrap(),
    )
}

/// ALLOW, survival (the operator's ruling: the install flow reads, merges and applies): the node's document holds
/// storage values unrelated to the webhook (`listener`, `plugins`) and a kms entry; the merge file holds only storage's
/// `[webhook_egress]`. The one write is under the generation read and holds every unrelated value and the kms entry
/// unchanged, in their order, plus the webhook table; the read is a GET of /v1/system/config.
#[test]
fn p1_config_apply_merge_keeps_unrelated_values_and_roles() {
    let file = json!({"services": [{"service": "storage", "values": {"webhook_egress": webhook_egress()}}]});
    let bed = Bed::new("merge-survive", &file.to_string());
    let current = json!({"services": [
        {"service": "storage", "values": {"listener": {"port": 9000, "tls": true}, "plugins": {"dir": "/p"}}},
        {"service": "kms", "values": {"state_dir": "/s"}},
    ]});
    let (code, out, err, reqs) = bed.run(
        vec![
            Some((200, config_view(3, &current))),
            Some((
                200,
                "{\"generation\":\"4\",\"services\":[\"storage\",\"kms\"]}".to_owned(),
            )),
            Some((200, "{}".to_owned())),
        ],
        &merge_words(&bed, &[]),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 2, "the read and one write");
    assert!(
        reqs[0].starts_with(b"GET /v1/system/config HTTP/1.1\r\n"),
        "{}",
        String::from_utf8_lossy(&reqs[0])
    );
    let (tag, doc) = merged_write(&reqs[1]);
    assert_eq!(tag, "\"3\"");
    let want = json!({"services": [
        {"service": "storage", "values": {
            "listener": {"port": 9000, "tls": true},
            "plugins": {"dir": "/p"},
            "webhook_egress": webhook_egress(),
        }},
        {"service": "kms", "values": {"state_dir": "/s"}},
    ]});
    assert_eq!(doc, want);
    let v = envelope(&out);
    assert_eq!(v["result"]["changed"], true, "{out}");
    assert_eq!(v["result"]["if_match"], "3");
}

/// ALLOW, append: onto the card's T00 document `{"services":[]}` (and onto nothing applied, `desired` null, under
/// `If-Match: "0"`) the merge appends a storage entry carrying the file's values, so the result always has one.
#[test]
fn p1_config_apply_merge_appends_a_missing_storage_entry() {
    let file = json!({"services": [{"service": "storage", "values": {"webhook_egress": webhook_egress()}}]});
    let bed = Bed::new("merge-append", &file.to_string());
    for (generation, desired) in [(2, json!({"services": []})), (0, Value::Null)] {
        let (code, _, err, reqs) = bed.run(
            vec![
                Some((200, config_view(generation, &desired))),
                Some((
                    200,
                    "{\"generation\":\"3\",\"services\":[\"storage\"]}".to_owned(),
                )),
            ],
            &merge_words(&bed, &[]),
        );
        assert_eq!(code, 0, "{err}");
        assert_eq!(reqs.len(), 2);
        let (tag, doc) = merged_write(&reqs[1]);
        assert_eq!(tag, format!("\"{generation}\""));
        assert_eq!(doc, file, "from {desired}");
    }
}

/// Within one entry's values objects recurse and scalars and arrays replace: a file changing `listener.tls` and the
/// destination list keeps `listener.port` and replaces the list whole; a role other than the file's is untouched.
#[test]
fn p1_config_apply_merge_deep_merges_inside_an_entry() {
    let file = json!({"services": [{"service": "storage", "values": {
        "listener": {"tls": false},
        "webhook_egress": {"webhook_destination": []},
    }}]});
    let bed = Bed::new("merge-deep", &file.to_string());
    let current = json!({"services": [
        {"service": "lb", "values": {"x": 1}},
        {"service": "storage", "values": {"listener": {"port": 9000, "tls": true}, "webhook_egress": webhook_egress()}},
    ]});
    let (code, _, err, reqs) = bed.run(
        vec![
            Some((200, config_view(7, &current))),
            Some((200, "{\"generation\":\"8\",\"services\":[]}".to_owned())),
        ],
        &merge_words(&bed, &[]),
    );
    assert_eq!(code, 0, "{err}");
    let (_, doc) = merged_write(&reqs[1]);
    let mut egress = webhook_egress();
    egress["webhook_destination"] = json!([]);
    assert_eq!(
        doc,
        json!({"services": [
            {"service": "lb", "values": {"x": 1}},
            {"service": "storage", "values": {"listener": {"port": 9000, "tls": false}, "webhook_egress": egress}},
        ]})
    );
}

/// Nothing to do: the file's values are already applied, so the run reads once, sends no write and reports
/// `changed:false` with the generation read.
#[test]
fn p1_config_apply_merge_unchanged_sends_no_write() {
    let file = json!({"services": [{"service": "storage", "values": {"webhook_egress": webhook_egress()}}]});
    let bed = Bed::new("merge-same", &file.to_string());
    let current = json!({"services": [
        {"service": "storage", "values": {"listener": {"port": 9000}, "webhook_egress": webhook_egress()}},
    ]});
    let (code, out, err, reqs) = bed.run(
        vec![
            Some((200, config_view(5, &current))),
            Some((200, "{}".to_owned())),
        ],
        &merge_words(&bed, &[]),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 1, "the read only");
    assert_eq!(
        envelope(&out)["result"],
        json!({"changed": false, "generation": "5"})
    );
}

/// DENY, another writer between the read and the apply: the node's 412 exits 6 (SEAM-20 §3.26) after exactly one
/// write; the CLI never retries it blindly, and the error names the key the replay uses.
#[test]
fn p1_config_apply_merge_stale_generation_exits_6_without_a_retry() {
    let file = json!({"services": [{"service": "storage", "values": {"webhook_egress": webhook_egress()}}]});
    let bed = Bed::new("merge-stale", &file.to_string());
    let caller = "caller-merge-key-00000001";
    let (code, out, err, reqs) = bed.run(
        vec![
            Some((200, config_view(3, &json!({"services": []})))),
            Some((412, TRUST_STALE.to_owned())),
            Some((200, "{}".to_owned())),
            Some((200, "{}".to_owned())),
        ],
        &merge_words(&bed, &["--idempotency-key", caller]),
    );
    assert_eq!(code, 6, "{err}");
    assert_eq!(reqs.len(), 2, "never retried");
    assert_eq!(header(&split(&reqs[1]).0, "idempotency-key"), Some(caller));
    let e = &envelope(&out)["error"];
    assert_eq!(e["kind"], "revision_conflict");
    assert_eq!(e["http_status"], 412);
}

/// DENY, usage: `--merge` with `--file` or `--if-match`, a merge file that is not a desired document, and `--merge`
/// on another verb are refused (exit 2) before any connection.
#[test]
fn p1_config_apply_merge_usage_is_checked_before_any_connection() {
    let bed = Bed::new("merge-usage", "{\"services\":[{\"values\":{}}]}");
    let f = bed.file.as_str();
    for bad in [
        vec!["config", "apply", "--merge", f, "--if-match", "3"],
        vec!["config", "apply", "--merge", f, "--file", f],
        vec!["config", "apply", "--merge", f],
        vec!["config", "validate", "--merge", f],
    ] {
        let (code, _, err, reqs) = bed.run(vec![Some((200, "{}".to_owned()))], &bad);
        assert_eq!(code, 2, "{bad:?}: {err}");
        assert!(reqs.is_empty(), "{bad:?}");
    }
}

// CP-001 / S4.23 T2 (b) P1: `config webhook-file put <name> --kind key|trust-anchor --file <path>`

/// A key file of `content` in the bed, mode `mode`.
fn webhook_file(bed: &Bed, name: &str, content: &[u8], mode: u32) -> String {
    let p = bed.dir.join(name);
    std::fs::write(&p, content).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p.to_str().unwrap().to_owned()
}

const WEBHOOK_KEY: &[u8] = b"webhook-cli-key-canary-0123456789abcdef";

/// ALLOW: a key put is one `PUT /v1/system/config/webhook-files/hooks` with an Idempotency-Key and the body
/// `{"kind":"key","content_b64":<the file's bytes, padded standard base64>}`; the answer prints (its SHA-256), and
/// neither stdout nor stderr holds the key or its base64. A trust-anchor put sends the wire word `trust_anchor`.
#[test]
fn p1_webhook_file_put_sends_the_content_once_and_never_prints_it() {
    let bed = Bed::new("webhook-put", "{}");
    let key = webhook_file(&bed, "hooks.key", WEBHOOK_KEY, 0o600);
    let b64 = nv_stx_mgmt_api::webhook_files::b64_std_encode(WEBHOOK_KEY);
    let answer = json!({"name": "hooks", "kind": "key",
        "path": "/var/lib/nv-stx/services/storage/webhook/hooks.key",
        "sha256": "ab".repeat(32), "bytes": WEBHOOK_KEY.len()});
    let (code, out, err, reqs) = bed.run(
        vec![Some((200, answer.to_string()))],
        &[
            "config",
            "webhook-file",
            "put",
            "hooks",
            "--kind",
            "key",
            "--file",
            &key,
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 1);
    let (head, body) = split(&reqs[0]);
    assert!(
        head.starts_with("PUT /v1/system/config/webhook-files/hooks HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        header(&head, "idempotency-key").is_some_and(|k| k.len() >= 16),
        "{head}"
    );
    assert_eq!(header(&head, "content-type"), Some("application/json"));
    let sent: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(sent, json!({"kind": "key", "content_b64": b64}));
    assert!(out.contains(&"ab".repeat(32)), "the answer prints: {out}");
    let leaked = |s: &str| s.contains(&b64) || s.contains("webhook-cli-key-canary");
    assert!(!leaked(&out) && !leaked(&err), "{out}\n{err}");

    // the anchors' kind word on the wire, under the caller's key
    let pem = webhook_file(
        &bed,
        "hooks-ca.pem",
        b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        0o644,
    );
    let (code, _, err, reqs) = bed.run(
        vec![Some((200, "{}".to_owned()))],
        &[
            "config",
            "webhook-file",
            "put",
            "hooks",
            "--kind",
            "trust-anchor",
            "--file",
            &pem,
            "--idempotency-key",
            "ik-webhook-cli-0001",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let (head, body) = split(&reqs[0]);
    assert_eq!(
        header(&head, "idempotency-key"),
        Some("ik-webhook-cli-0001")
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["kind"],
        "trust_anchor"
    );
}

/// DENY, before any connection (exit 2, no request): a name outside the grammar, a kind outside {key, trust-anchor},
/// no --kind or no --file, --if-match, a key file others can read or that is a link, a key outside 24-64 bytes, and an
/// anchor file over 65 536 bytes. No refusal echoes the key.
#[test]
fn p1_webhook_file_put_refuses_before_any_connection() {
    let bed = Bed::new("webhook-deny", "{}");
    let key = webhook_file(&bed, "ok.key", WEBHOOK_KEY, 0o600);
    let open = webhook_file(&bed, "open.key", WEBHOOK_KEY, 0o644);
    let short = webhook_file(&bed, "short.key", &WEBHOOK_KEY[..23], 0o600);
    let long = webhook_file(&bed, "long.key", &[b'k'; 65], 0o600);
    let big = webhook_file(&bed, "big.pem", &vec![b'a'; 65_537], 0o644);
    let link = bed.dir.join("link.key");
    std::os::unix::fs::symlink(&key, &link).unwrap();
    let link = link.to_str().unwrap().to_owned();
    let put = |name: &'static str, kind: &'static str, file: &str| -> Vec<String> {
        [
            "config",
            "webhook-file",
            "put",
            name,
            "--kind",
            kind,
            "--file",
            file,
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
    };
    let mut cases: Vec<Vec<String>> = vec![
        put("../x", "key", &key),
        put("a/b", "key", &key),
        put("Hooks", "key", &key),
        put(".hooks", "key", &key),
        put("hooks", "ca", &key),
        put("hooks", "trust_anchor", &key),
        put("hooks", "key", &open),
        put("hooks", "key", &link),
        put("hooks", "key", &short),
        put("hooks", "key", &long),
        put("hooks", "trust-anchor", &big),
    ];
    let mut no_kind = put("hooks", "key", &key);
    no_kind.drain(4..6);
    cases.push(no_kind);
    let mut no_file = put("hooks", "key", &key);
    no_file.truncate(6);
    cases.push(no_file);
    let mut if_match = put("hooks", "key", &key);
    if_match.extend(["--if-match".to_owned(), "1".to_owned()]);
    cases.push(if_match);
    for bad in &cases {
        let (code, out, err, reqs) = bed.run(vec![Some((200, "{}".to_owned()))], &words(bad));
        assert_eq!(code, 2, "{bad:?}: {err}");
        assert!(reqs.is_empty(), "{bad:?}");
        assert!(!err.contains("webhook-cli-key-canary") && !out.contains("webhook-cli-key-canary"));
    }
    // ALLOW: the same key file through the same parser
    let (code, _, err, reqs) = bed.run(
        vec![Some((200, "{}".to_owned()))],
        &words(&put("hooks", "key", &key)),
    );
    assert_eq!((code, reqs.len()), (0, 1), "{err}");
}
