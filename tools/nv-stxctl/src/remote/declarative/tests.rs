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
