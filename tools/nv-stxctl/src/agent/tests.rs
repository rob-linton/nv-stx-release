//! The agent contract's tests (S2.19 slice 2; plan §2 rules 1, 2, 5-8, §3 "Exit codes and error object", "No-TTY").
//!
//! - **Through `main`.** Every envelope test runs [`crate::run_cli`], the function `main` calls, against a real server:
//!   the node's `agent.mgmt` is a rustls server thread with SEAM-13's real chain (`remote::tests::card`), a local
//!   socket is a Unix listener thread, and a console or S3 endpoint is a closed port (the transport error).
//! - **Independent oracles.** A JSON answer must come back in `result` byte for byte (the bytes the server wrote, not
//!   a re-serialisation); a problem must come back in `error.problem` byte for byte; the exit table is read from
//!   `cli-exit-codes.v1.toml` here with this file's own reader and compared with `exit_code` (SEAM-20's function) and
//!   with what `schema` prints; every envelope a test captures is checked against the JSON Schemas `schema` prints by a
//!   small validator written here.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::Receiver;
use std::time::Duration;

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind};
use serde_json::Value;

use super::*;
use crate::remote::tests::{card, serve_trust};

static N: AtomicU32 = AtomicU32::new(0);

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nvstxctl-agent-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn no_env(_: &str) -> Option<OsString> {
    None
}

/// `main` on `argv` with `env`: (exit, stdout, stderr).
fn main_with(argv: &[&str], env: &dyn Fn(&str) -> Option<OsString>) -> (u8, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run_cli(Some(argv), env, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// The one envelope `stdout` must be: one JSON document and a newline (a spliced result keeps its own whitespace, so
/// a pretty-printed body spans lines), checked against the printed schemas.
fn envelope_of(stdout: &str) -> Value {
    assert!(stdout.ends_with('\n'), "{stdout}");
    assert!(
        stdout.starts_with("{\"schema\":\"nv-stxctl.v1/"),
        "{stdout}"
    );
    let v: Value = serde_json::from_str(stdout).unwrap();
    let errors = validate(&v, &envelope_schema());
    assert!(errors.is_empty(), "{errors:?}\n{stdout}");
    if !v["error"].is_null() {
        let errors = validate(&v["error"], &error_schema());
        assert!(errors.is_empty(), "{errors:?}\n{stdout}");
    }
    v
}

/// A small JSON Schema checker for the keywords the two printed schemas use: `type` (a name or a list), `required`,
/// `additionalProperties: false`, `properties`, `items`, `enum`, `minimum`, `maximum` and `pattern` (only the
/// envelope's own `^nv-stxctl\.v1/` prefix). `$ref` and `oneOf` are resolved by the caller (`error`).
fn validate(v: &Value, schema: &Value) -> Vec<String> {
    let mut bad = Vec::new();
    let type_ok = |t: &str, v: &Value| match t {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "integer" => v.is_i64() || v.is_u64(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        _ => false,
    };
    match &schema["type"] {
        Value::String(t) if !type_ok(t, v) => bad.push(format!("{v} is not {t}")),
        Value::Array(ts) if !ts.iter().any(|t| type_ok(t.as_str().unwrap(), v)) => {
            bad.push(format!("{v} is none of {ts:?}"));
        }
        _ => {}
    }
    if let Some(e) = schema["enum"].as_array()
        && !e.contains(v)
    {
        bad.push(format!("{v} is not in {e:?}"));
    }
    if let (Some(n), Some(min)) = (v.as_i64(), schema["minimum"].as_i64())
        && n < min
    {
        bad.push(format!("{n} < {min}"));
    }
    if let (Some(n), Some(max)) = (v.as_i64(), schema["maximum"].as_i64())
        && n > max
    {
        bad.push(format!("{n} > {max}"));
    }
    if let (Some(s), Some(p)) = (v.as_str(), schema["pattern"].as_str()) {
        assert_eq!(p, "^nv-stxctl\\.v1/[a-z0-9.-]+$");
        let rest = s.strip_prefix("nv-stxctl.v1/").unwrap_or("");
        if rest.is_empty()
            || !rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        {
            bad.push(format!("{s} does not match {p}"));
        }
    }
    if let Some(obj) = v.as_object() {
        for r in schema["required"].as_array().into_iter().flatten() {
            if !obj.contains_key(r.as_str().unwrap()) {
                bad.push(format!("missing {r}"));
            }
        }
        let props = schema["properties"].as_object();
        if schema["additionalProperties"] == Value::Bool(false) {
            for k in obj.keys() {
                if !props.is_some_and(|p| p.contains_key(k)) {
                    bad.push(format!("extra member {k}"));
                }
            }
        }
        for (k, sub) in props.into_iter().flatten() {
            if let Some(x) = obj.get(k) {
                bad.extend(validate(x, sub).into_iter().map(|e| format!("{k}: {e}")));
            }
        }
    }
    if let (Some(a), Some(items)) = (v.as_array(), schema.get("items")) {
        for x in a {
            bad.extend(validate(x, items));
        }
    }
    bad
}

/// The bytes of `v`'s member `k` as they stand in `text` (the envelope's own line): for the splice checks, the
/// member's value text is found by its key and must be exactly `expected`.
fn spliced(text: &str, k: &str, expected: &str) -> bool {
    text.contains(&format!("\"{k}\":{expected}"))
}

/// A Unix socket that answers each connection with one canned response; the requests come back on the receiver.
fn serve_unix(path: &Path, answers: Vec<String>) -> Receiver<Vec<u8>> {
    let l = UnixListener::bind(path).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for answer in answers {
            let Ok((mut s, _)) = l.accept() else { return };
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            loop {
                if s.read(&mut b).unwrap_or(0) == 0 {
                    break;
                }
                req.push(b[0]);
                if let Some(at) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&req[..at]).to_ascii_lowercase();
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    if req.len() >= at + 4 + len {
                        break;
                    }
                }
            }
            let _ = tx.send(req);
            let _ = s.write_all(answer.as_bytes());
        }
    });
    rx
}

fn http(status: u16, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// A port nothing listens on.
fn closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// A body a re-encoding would change: member order, spacing, an exact number token and an escaped slash.
const EXACT: &str = r#"{ "z":1, "status" :"pass","n":12345678901234567890.000,"p":"\/v1"}"#;

const PROBLEM_401: &str = "{\"type\":\"urn:nv-stx:problem:unauthenticated\",\"title\":\"Unauthenticated\",\
\"status\":401,\"code\":\"unauthenticated\",\"detail_code\":\"AUZ_TOKEN_INVALID\",\"detail\":\"The token is not valid.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

// ---------------------------------------------------------------------------------------------------------------
// envelopes, one per command family
// ---------------------------------------------------------------------------------------------------------------

/// ALLOW, node family (`agent.mgmt`): with no `--output`, `health show` prints one envelope whose `result` is the
/// server's body byte for byte (exact number token kept), with the verified node, the endpoint, the status and the
/// registry operation; stderr is empty on success.
#[test]
fn node_family_envelope_splices_the_body_byte_for_byte() {
    let d = tmp("node");
    let (cfg, ca) = card(&d);
    let (port, rx) = serve_trust(cfg, vec![Some((200, EXACT.to_owned()))]);
    let ep = format!("https://127.0.0.1:{port}");
    let ca = ca.to_str().unwrap();
    let (code, out, err) = main_with(
        &["--endpoint", &ep, "--ca-file", ca, "health", "show"],
        &no_env,
    );
    assert_eq!(code, 0, "{err}");
    assert!(err.is_empty(), "stderr is empty on success: {err}");
    let v = envelope_of(&out);
    assert!(spliced(&out, "result", EXACT), "{out}");
    assert_eq!(v["schema"], "nv-stxctl.v1/health.show");
    assert_eq!(
        (v["ok"].clone(), v["exit"].clone()),
        (Value::Bool(true), Value::from(0))
    );
    assert_eq!(v["command"], serde_json::json!(["health", "show"]));
    assert_eq!(v["authority"], "node");
    assert_eq!(v["operation"], "discovery.health.get");
    assert_eq!(v["endpoint"], ep.as_str());
    assert_eq!(v["http_status"], 200);
    assert!(v["node_id"].as_str().unwrap().starts_with("nd_"), "{out}");
    assert!(v["error"].is_null());
    assert!(
        rx.recv()
            .unwrap()
            .starts_with(b"GET /v1/health HTTP/1.1\r\n")
    );
    let _ = std::fs::remove_dir_all(d);
}

/// ALLOW, local family: `development status` (no `--output` of its own) prints one envelope with the socket's body
/// spliced in, the endpoint `unix:<socket>` and the local path; `--output table` keeps today's bytes.
#[test]
fn local_family_envelope_and_table_keeps_todays_bytes() {
    let d = tmp("local");
    let sock = d.join("mgmt.sock");
    let rx = serve_unix(&sock, vec![http(200, EXACT), http(200, EXACT)]);
    let s = sock.to_str().unwrap();
    let (code, out, err) = main_with(&["development", "status", "--socket", s], &no_env);
    assert_eq!(code, 0, "{err}");
    let v = envelope_of(&out);
    assert!(spliced(&out, "result", EXACT), "{out}");
    assert_eq!(v["schema"], "nv-stxctl.v1/development.status");
    assert_eq!(v["authority"], "node");
    assert_eq!(v["endpoint"], format!("unix:{s}"));
    assert_eq!(v["http_status"], 200);
    assert!(
        rx.recv()
            .unwrap()
            .starts_with(b"GET /local/v1/development HTTP/1.1")
    );
    // the ruled human mode: the body and a newline, as before slice 2
    let (code, out, err) = main_with(
        &["development", "status", "--socket", s, "--output", "table"],
        &no_env,
    );
    assert_eq!(
        (code, out.as_str()),
        (0, format!("{EXACT}\n").as_str()),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(d);
}

/// DENY, console family (transport error): a console verb to a closed port prints one envelope at authority
/// `console`, exit 13, `error.kind` `transport_failure`, effect `none`, retryable, and one human line on stderr.
#[test]
fn console_family_transport_error_is_retryable_with_nothing_done() {
    let port = closed_port();
    let ep = format!("https://127.0.0.1:{port}");
    let pin = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let (code, out, err) = main_with(
        &[
            "--authority",
            "console",
            "--endpoint",
            &ep,
            "--pin",
            pin,
            "console",
            "devices",
            "list",
        ],
        &no_env,
    );
    assert_eq!(code, 13, "{err}");
    let v = envelope_of(&out);
    assert_eq!(v["schema"], "nv-stxctl.v1/console.devices.list");
    assert_eq!(v["authority"], "console");
    assert_eq!(v["endpoint"], ep.as_str());
    let e = &v["error"];
    assert_eq!(e["kind"], "transport_failure");
    assert_eq!(e["exit"], 13);
    assert_eq!(e["effect"], "none");
    assert_eq!(e["retry"]["class"], "backoff");
    assert_eq!(e["retryable"], true);
    assert_eq!(e["hint"], hint(13));
    assert!(e["problem"].is_null() && v["result"].is_null());
    assert_eq!(err.lines().count(), 1, "one human line: {err}");
    assert!(
        err.starts_with("nv-stxctl: ") && err.contains("(exit 13)"),
        "{err}"
    );
}

/// DENY, S3 family (transport error): `grant revoke` to a closed port prints one envelope at authority `s3`, exit 13.
#[test]
fn s3_family_transport_error_envelope() {
    let d = tmp("s3");
    let (_cfg, ca) = card(&d);
    let creds = d.join("creds");
    std::fs::write(
        &creds,
        "access_key_id=AKIDEXAMPLE\nsecret_access_key=s3secretfake\n",
    )
    .unwrap();
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
    let ep = format!("127.0.0.1:{}", closed_port());
    let (code, out, err) = main_with(
        &[
            "grant",
            "revoke",
            "--endpoint",
            &ep,
            "--sni",
            "s3.example",
            "--ca",
            ca.to_str().unwrap(),
            "--credentials",
            creds.to_str().unwrap(),
            "--bucket",
            "bucket-a",
            "--grant",
            "gt_00000000000000000000000001",
        ],
        &no_env,
    );
    assert_eq!(code, 13, "{err}");
    let v = envelope_of(&out);
    assert_eq!(v["schema"], "nv-stxctl.v1/grant.revoke");
    assert_eq!(v["authority"], "s3");
    assert_eq!(v["error"]["kind"], "transport_failure");
    assert!(!out.contains("s3secretfake") && !err.contains("s3secretfake"));
    let _ = std::fs::remove_dir_all(d);
}

/// ALLOW, offline family: `schema` and `profile list` print one envelope each; `schema`'s result is the schema
/// document (with the agent members), and `--output json` keeps today's document bytes.
#[test]
fn offline_family_envelopes() {
    let (code, out, _) = main_with(&["schema"], &no_env);
    assert_eq!(code, 0);
    let v = envelope_of(&out);
    assert_eq!(v["schema"], "nv-stxctl.v1/schema");
    assert_eq!(v["authority"], "none");
    assert_eq!(v["result"]["schema"], "nv-stxctl.schema.v1");
    assert!(spliced(&out, "result", &crate::commands::schema_json()));
    let (code, raw, _) = main_with(&["schema", "--output", "json"], &no_env);
    assert_eq!(
        (code, raw),
        (0, format!("{}\n", crate::commands::schema_json()))
    );
    let (code, out, _) = main_with(&["profile", "list"], &no_env);
    assert_eq!(code, 0);
    let v = envelope_of(&out);
    assert_eq!(v["schema"], "nv-stxctl.v1/profile.list");
    assert_eq!(v["result"], serde_json::json!({"profiles": []}));
}

// ---------------------------------------------------------------------------------------------------------------
// the error object
// ---------------------------------------------------------------------------------------------------------------

/// DENY, a problem+json server error: a 401 problem is `error.problem` byte for byte, never the result; `kind` is its
/// code, `detail_code`, `request_id`, `http_status`, `effect` and `retry` are its members, and exit 3 is SEAM-20's.
#[test]
fn a_problem_answer_is_the_error_object() {
    let d = tmp("problem");
    let (cfg, ca) = card(&d);
    let (port, _rx) = serve_trust(cfg, vec![Some((401, PROBLEM_401.to_owned()))]);
    let ep = format!("https://127.0.0.1:{port}");
    let (code, out, err) = main_with(
        &[
            "--endpoint",
            &ep,
            "--ca-file",
            ca.to_str().unwrap(),
            "me",
            "show",
        ],
        &no_env,
    );
    assert_eq!(code, 3, "{err}");
    let v = envelope_of(&out);
    assert!(v["result"].is_null(), "{out}");
    assert!(spliced(&out, "problem", PROBLEM_401), "{out}");
    let e = &v["error"];
    assert_eq!(e["kind"], "unauthenticated");
    assert_eq!(e["detail_code"], "AUZ_TOKEN_INVALID");
    assert_eq!(e["message"], "The token is not valid.");
    assert_eq!(e["request_id"], "rq_00000000000000000000000000");
    assert_eq!(e["http_status"], 401);
    assert_eq!(e["effect"], "none");
    assert_eq!(e["retry"], serde_json::json!({"class": "no"}));
    assert_eq!(e["retryable"], false);
    assert_eq!(e["hint"], hint(3));
    assert_eq!(v["http_status"], 401);
    assert_eq!(err.lines().count(), 1, "{err}");
    let _ = std::fs::remove_dir_all(d);
}

/// DENY, a usage error: nothing sent, exit 2, `invalid_argument`, the parser's message, and the argv never echoes a
/// secret given on it (a `--password` value is refused and not shown).
#[test]
fn a_usage_error_is_invalid_argument_and_never_echoes_a_secret() {
    for argv in [
        &["health", "show"][..],
        &[
            "--endpoint",
            "https://h:1",
            "--ca-file",
            "/c",
            "health",
            "show",
            "--bogus",
            "x",
        ],
        &[
            "--endpoint",
            "https://h:1",
            "--ca-file",
            "/c",
            "login",
            "--username",
            "a",
            "--password",
            "hunter2fake",
        ],
        &["health", "show", "--output", "yaml"],
        &[
            "development",
            "status",
            "--output",
            "json",
            "--output",
            "table",
        ],
    ] {
        let (code, out, err) = main_with(argv, &no_env);
        assert_eq!(code, 2, "{argv:?}: {err}");
        let v = envelope_of(&out);
        let e = &v["error"];
        assert_eq!(e["kind"], "invalid_argument", "{argv:?}");
        assert_eq!(
            (e["effect"].clone(), e["retryable"].clone()),
            ("none".into(), false.into())
        );
        assert!(!e["message"].as_str().unwrap().is_empty());
        assert!(e["replay"].is_null());
        assert!(
            !out.contains("hunter2fake") && !err.contains("hunter2fake"),
            "{argv:?}"
        );
        assert_eq!(err.lines().count(), 1, "{argv:?}: {err}");
    }
}

/// `retryable` follows SEAM-20's classes (plan §2 rule 8 as reviewed): only `backoff`, `reselect` and
/// `client_restart` with effect `none` repeat the same request; `refresh` must re-derive it first, `reconcile` must
/// resolve the outcome first, and any effect but `none` is never retryable.
#[test]
fn retryable_is_false_for_refresh_and_reconcile() {
    for (effect, class, want) in [
        ("none", "backoff", true),
        ("none", "reselect", true),
        ("none", "client_restart", true),
        ("none", "refresh", false),
        ("none", "reconcile", false),
        ("none", "after_change", false),
        ("none", "no", false),
        ("unknown", "backoff", false),
        ("partial", "backoff", false),
    ] {
        assert_eq!(
            retryable(Some(effect), Some(class)),
            want,
            "{effect} {class}"
        );
        let p = PROBLEM_401
            .replace("\"class\":\"no\"", &format!("\"class\":\"{class}\""))
            .replace("\"effect\":\"none\"", &format!("\"effect\":\"{effect}\""));
        let p = if effect == "unknown" {
            p.replace(
                "\"effect\":\"unknown\"",
                "\"effect\":\"unknown\",\"reconcile\":{\"kind\":\"operation\",\"id\":\"op_00000000000000000000000001\"}",
            )
        } else {
            p
        };
        let e: Value = serde_json::from_str(&error_object(
            3,
            p.as_bytes(),
            None,
            &Seen::default(),
            &[],
            None,
        ))
        .unwrap();
        assert_eq!(e["retryable"], want, "{effect} {class}: {e}");
        assert_eq!(e["retry"]["class"], class);
    }
}

/// A lost answer to a keyed mutation: exit 12, `outcome_unknown`, effect `unknown`, not retryable, the key sent and a
/// replay argv with the SAME key (never a new one, SEAM-20 INV-ERR-14).
#[test]
fn a_lost_mutation_answer_replays_with_the_same_key() {
    let d = tmp("lost");
    let (cfg, ca) = card(&d);
    let (port, rx) = serve_trust(cfg, vec![None]);
    let ep = format!("https://127.0.0.1:{port}");
    let tok = d.join("tok");
    std::fs::write(&tok, "nvx1a_agentfake\n").unwrap();
    std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600)).unwrap();
    let argv = [
        "--endpoint",
        &ep,
        "--ca-file",
        ca.to_str().unwrap(),
        "--token-file",
        tok.to_str().unwrap(),
        "accounts",
        "disable",
        "pr_0000000000000000000000000z",
    ];
    let (code, out, err) = main_with(&argv, &no_env);
    assert_eq!(code, 12, "{err}");
    let v = envelope_of(&out);
    let key = v["idempotency_key"].as_str().unwrap().to_owned();
    assert!(key.starts_with("ik_"), "{out}");
    let sent = String::from_utf8(rx.recv().unwrap())
        .unwrap()
        .to_ascii_lowercase();
    assert!(sent.contains(&format!("idempotency-key: {key}")), "{sent}");
    let e = &v["error"];
    assert_eq!(e["kind"], "outcome_unknown");
    assert_eq!(e["effect"], "unknown");
    assert_eq!(e["retryable"], false);
    assert_eq!(e["idempotency_key"], key.as_str());
    let replay: Vec<&str> = e["replay"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    let mut want = vec!["nv-stxctl"];
    want.extend(argv);
    want.extend(["--idempotency-key", key.as_str()]);
    assert_eq!(replay, want);
    assert!(!out.contains("nvx1a_agentfake"));
    let _ = std::fs::remove_dir_all(d);
}

/// D5: an operation still running when `--wait` ends exits 17 with its state in the error object and the last view
/// as the result.
#[test]
fn the_wait_cap_is_17_with_the_state_in_the_error() {
    let body = r#"{"id":"op_00000000000000000000000001","state":"awaiting_reconciliation"}"#;
    let e: Value = serde_json::from_str(&error_object(
        17,
        body.as_bytes(),
        None,
        &Seen::default(),
        &[],
        None,
    ))
    .unwrap();
    assert_eq!(e["kind"], "accepted");
    assert_eq!(e["exit"], 17);
    assert_eq!(e["state"], "awaiting_reconciliation");
    assert_eq!(e["operation_id"], "op_00000000000000000000000001");
    assert_eq!(e["hint"], hint(17));
    let errors = validate(&e, &error_schema());
    assert!(errors.is_empty(), "{errors:?}");
}

/// S2.19 slice 3 (plan §2 rule 10, D5): `operations show <id> --wait` on the envelope, against a real server and paced
/// by the injectable `Pace` (milliseconds; a zero limit for the cap, so no test waits on the clock). Succeeded exits 0
/// with the last view as `result`; cancelled exits 13 with kind `cancelled` (not a transport failure) and the state;
/// still `awaiting_reconciliation` (or `running`) at the limit exits 17, the state in `error.state` and the last view
/// in `result`. `--wait=3601` is a usage error (2) before anything is sent.
#[test]
fn operations_show_wait_on_the_envelope() {
    use std::sync::Arc;
    const OP: &str = "op_00000000000000000000000001";
    let body = |state: &str| {
        format!(
            r#"{{"id":"{OP}","kind":"upload_complete","state":"{state}","origin":"http_node","cancellable":false,"development_epoch":"1","accepted_at":"2026-11-08T00:00:00.000Z","result_links":[]}}"#
        )
    };
    let fast = crate::remote::Pace {
        first: Duration::from_millis(1),
        cap: Duration::from_millis(4),
    };
    let d = tmp("wait");
    let (cfg, ca) = card(&d);
    let tok = d.join("tok");
    std::fs::write(&tok, "nvx1a_agentfake\n").unwrap();
    std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (ca, tok) = (ca.to_str().unwrap(), tok.to_str().unwrap());
    let wait_run = |states: &[&str], limit: Duration| -> (u8, String, usize) {
        let answers = states.iter().map(|s| Some((200, body(s)))).collect();
        let (port, rx) = serve_trust(Arc::clone(&cfg), answers);
        let ep = format!("https://127.0.0.1:{port}");
        let argv = [
            "--endpoint",
            &ep,
            "--ca-file",
            ca,
            "--token-file",
            tok,
            "operations",
            "show",
            OP,
            "--wait=1",
        ];
        let mut r = crate::remote::parse_argv(&argv).unwrap();
        // the limit is set below the CLI's 1 s floor, so the cap is reached without a real wait
        r.wait = Some(limit);
        // main runs a remote verb as json under agent
        r.output = crate::remote::Output::Json;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(
            crate::remote::Output::Agent,
            &argv,
            identify(&argv, false),
            |mut o, mut e| {
                crate::remote::run_paced(&r, &crate::remote::process_owns, fast, &mut o, &mut e)
            },
            &mut out,
            &mut err,
        );
        let mut sent = 0;
        while rx.recv_timeout(Duration::from_millis(200)).is_ok() {
            sent += 1;
        }
        (code, String::from_utf8(out).unwrap(), sent)
    };

    let (code, out, sent) = wait_run(&["running", "succeeded"], Duration::from_secs(10));
    assert_eq!((code, sent), (0, 2), "{out}");
    let v = envelope_of(&out);
    assert_eq!(v["schema"], "nv-stxctl.v1/operations.show");
    assert_eq!(v["result"]["state"], "succeeded");
    assert!(v["error"].is_null());

    let (code, out, sent) = wait_run(&["cancelling", "cancelled"], Duration::from_secs(10));
    assert_eq!((code, sent), (13, 2), "{out}");
    let e = &envelope_of(&out)["error"];
    assert_eq!(e["kind"], "cancelled");
    assert_eq!(e["state"], "cancelled");
    assert_eq!(e["retryable"], false);

    for state in ["awaiting_reconciliation", "running"] {
        let (code, out, sent) = wait_run(&[state, "succeeded"], Duration::ZERO);
        assert_eq!((code, sent), (17, 1), "{state}: {out}");
        let v = envelope_of(&out);
        assert_eq!(v["result"]["state"], state);
        let e = &v["error"];
        assert_eq!(e["kind"], "accepted");
        assert_eq!(e["state"], state, "D5: the state is in the error object");
        assert_eq!(e["operation_id"], OP);
        assert_eq!(e["hint"], hint(17));
    }

    // the cap: above 3600 s is a usage error, nothing sent (a closed port: a connection would fail with 13)
    let ep = format!("https://127.0.0.1:{}", closed_port());
    let (code, out, _) = main_with(
        &[
            "--endpoint",
            &ep,
            "--ca-file",
            ca,
            "operations",
            "show",
            OP,
            "--wait=3601",
        ],
        &no_env,
    );
    assert_eq!(code, 2, "{out}");
    let v = envelope_of(&out);
    assert_eq!(v["error"]["kind"], "invalid_argument");
    assert_eq!(v["schema"], "nv-stxctl.v1/operations.show");
    let _ = std::fs::remove_dir_all(d);
}

// ---------------------------------------------------------------------------------------------------------------
// exit codes
// ---------------------------------------------------------------------------------------------------------------

/// This test's own reader of `cli-exit-codes.v1.toml`: (code, kinds, effect_kinds).
fn toml_rows() -> Vec<(u8, Vec<String>, Vec<String>)> {
    let t: toml::Table = toml::from_str(EXIT_TOML).unwrap();
    let list = |v: &toml::Value, k: &str| -> Vec<String> {
        v.get(k)
            .and_then(|a| a.as_array())
            .map(|a| a.iter().map(|s| s.as_str().unwrap().to_owned()).collect())
            .unwrap_or_default()
    };
    t["exit"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                u8::try_from(r["code"].as_integer().unwrap()).unwrap(),
                list(r, "kinds"),
                list(r, "effect_kinds"),
            )
        })
        .collect()
}

/// The exit table is SEAM-20's, unchanged (D4): every TOML row has the CLI's action and no other code does; every
/// kind a row names exits with that row's code by `exit_code` (the independent function); `schema` prints exactly
/// the TOML's rows.
#[test]
fn the_exit_table_is_seam_20s() {
    let rows = toml_rows();
    let codes: BTreeSet<u8> = rows.iter().map(|r| r.0).collect();
    let hinted: BTreeSet<u8> = HINTS.iter().map(|h| h.0).collect();
    assert_eq!(codes, hinted);
    assert_eq!(
        codes,
        BTreeSet::from([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17])
    );
    let kind = |name: &str| {
        (0u16..=255)
            .filter_map(ErrorKind::from_wire)
            .find(|k| k.public_code() == name)
            .unwrap()
    };
    for (code, kinds, effect_kinds) in &rows {
        for k in kinds {
            let effect = if *code == 12 {
                Effect::Unknown
            } else {
                Effect::None
            };
            assert_eq!(exit_code(kind(k), effect), Some(*code), "{k}");
        }
        for k in effect_kinds {
            assert_eq!(exit_code(kind(k), Effect::None), Some(*code), "{k}");
        }
    }
    let printed: Vec<(u8, Vec<String>)> =
        exit_rows().into_iter().map(|r| (r.code, r.kinds)).collect();
    let expected: Vec<(u8, Vec<String>)> = rows
        .into_iter()
        .map(|(c, mut k, e)| {
            k.extend(e);
            (c, k)
        })
        .collect();
    assert_eq!(printed, expected);
    let doc: Value = serde_json::from_str(&crate::commands::schema_json()).unwrap();
    assert_eq!(doc["exit_codes"].as_array().unwrap().len(), codes.len());
    for r in doc["exit_codes"].as_array().unwrap() {
        assert!(!r["action"].as_str().unwrap().is_empty());
    }
}

/// Each exit code renders an error object whose `exit` is that code and whose `kind` is one the row names (or the
/// CLI's own kind for 2, 12, 13, 15 and 17), each valid against the printed error schema.
#[test]
fn every_exit_renders_a_valid_error_object() {
    for (code, kinds, effect_kinds) in toml_rows().into_iter().filter(|r| r.0 != 0) {
        let e: Value =
            serde_json::from_str(&error_object(code, b"", None, &Seen::default(), &[], None))
                .unwrap();
        assert_eq!(e["exit"], code);
        let k = e["kind"].as_str().unwrap();
        let own = [
            "invalid_argument",
            "outcome_unknown",
            "transport_failure",
            "partially_succeeded",
            "accepted",
        ];
        assert!(
            kinds.iter().chain(&effect_kinds).any(|x| x == k) || own.contains(&k),
            "{code}: {k}"
        );
        let errors = validate(&e, &error_schema());
        assert!(errors.is_empty(), "{code}: {errors:?}");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// no prompts, secret output, json byte stability
// ---------------------------------------------------------------------------------------------------------------

/// D2 (no-TTY): with no password source, `login` and `node claim` exit 2 naming the flags, before anything is read
/// or sent (the listener accepts nothing), and never prompt.
#[test]
fn a_missing_secret_is_exit_2_and_never_a_prompt() {
    let d = tmp("nosecret");
    let (_cfg, ca) = card(&d);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    for argv in [
        vec![
            "--endpoint",
            &ep,
            "--ca-file",
            ca.to_str().unwrap(),
            "--token-file",
            "/var/tmp/nv-stxctl-none.token",
            "login",
            "--username",
            "admin",
        ],
        vec![
            "node",
            "claim",
            "--admin",
            "admin",
            "--socket",
            "/var/tmp/nv-stxctl-none.sock",
        ],
    ] {
        let (code, out, err) = main_with(&argv, &no_env);
        assert_eq!(code, 2, "{argv:?}: {err}");
        let v = envelope_of(&out);
        let m = v["error"]["message"].as_str().unwrap();
        assert!(
            m.contains("--password-prompt") && m.contains("nothing is prompted"),
            "{m}"
        );
        assert!(
            !err.contains("Password:") && !err.contains("password:"),
            "{err}"
        );
    }
    assert!(l.accept().is_err(), "nothing connected");
    let _ = std::fs::remove_dir_all(d);
}

/// The claim secret's own channel (plan §2 rule 6). DENY: in the default `agent` output, `claim-info` without
/// `--secret-out` is exit 2 with nothing sent (the secret would land in the envelope), and an existing `--secret-out`
/// path (a file or a symlink) is exit 2 with nothing sent. ALLOW: a new path gets the secret alone in a 0600 file,
/// and neither stdout nor stderr carries it.
#[test]
fn claim_info_secret_goes_only_to_a_new_0600_file() {
    let d = tmp("claiminfo");
    let sock = d.join("mgmt.sock");
    let secret = "nvx1c_claimsecretfake";
    let body = format!(
        r#"{{"claim_id":"ec_00000000000000000000000001","secret":"{secret}","secret_generation":"2","spki_sha256":"{}"}}"#,
        "ab".repeat(32)
    );
    let rx = serve_unix(&sock, vec![http(200, &body)]);
    let s = sock.to_str().unwrap();
    // DENY: no file in the agent output
    let (code, out, err) = main_with(&["node", "claim-info", "--socket", s], &no_env);
    assert_eq!(code, 2, "{err}");
    assert!(
        envelope_of(&out)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--secret-out")
    );
    // DENY: an existing path, and a symlink to a missing one
    let taken = d.join("taken");
    std::fs::write(&taken, "x").unwrap();
    let link = d.join("link");
    std::os::unix::fs::symlink(d.join("nowhere"), &link).unwrap();
    for p in [&taken, &link] {
        let (code, out, err) = main_with(
            &[
                "node",
                "claim-info",
                "--socket",
                s,
                "--secret-out",
                p.to_str().unwrap(),
            ],
            &no_env,
        );
        assert_eq!(code, 2, "{p:?}: {err}");
        envelope_of(&out);
    }
    assert_eq!(std::fs::read(&taken).unwrap(), b"x");
    assert!(!d.join("nowhere").exists());
    assert!(
        rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "nothing was sent"
    );
    // ALLOW: a new file, 0600, the secret alone
    let out_file = d.join("claim.secret");
    let (code, out, err) = main_with(
        &[
            "node",
            "claim-info",
            "--socket",
            s,
            "--secret-out",
            out_file.to_str().unwrap(),
        ],
        &no_env,
    );
    assert_eq!(code, 0, "{err}");
    let v = envelope_of(&out);
    assert_eq!(v["result"]["secret_file"], out_file.to_str().unwrap());
    assert_eq!(v["result"]["claim_id"], "ec_00000000000000000000000001");
    assert!(!out.contains(secret) && !err.contains(secret), "{out}{err}");
    assert_eq!(
        std::fs::read_to_string(&out_file).unwrap(),
        format!("{secret}\n")
    );
    let mode = std::fs::metadata(&out_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(
        rx.recv()
            .unwrap()
            .starts_with(b"POST /local/v1/node/claim-info HTTP/1.1")
    );
    let _ = std::fs::remove_dir_all(d);
}

/// `--output json` stays byte-stable through `main` for the verbs `tools/pdk-mcp` runs (`capabilities show`,
/// `operations show`): stdout is the body exactly as received, no envelope and no added newline.
#[test]
fn output_json_is_the_body_byte_for_byte_for_pdk_mcp() {
    let d = tmp("pdkjson");
    let (cfg, ca) = card(&d);
    let caps = r#"{"authority_scope":"node", "features":[],"n":1.50}"#;
    let op =
        r#"{"id":"op_00000000000000000000000001","state":"succeeded","x":10000000000000000000001}"#;
    let (port, _rx) = serve_trust(
        cfg,
        vec![Some((200, caps.to_owned())), Some((200, op.to_owned()))],
    );
    let ep = format!("https://127.0.0.1:{port}");
    let ca = ca.to_str().unwrap();
    for (words, body) in [
        (&["capabilities", "show"][..], caps),
        (&["operations", "show", "op_00000000000000000000000001"], op),
    ] {
        let mut argv = vec!["--endpoint", ep.as_str(), "--ca-file", ca];
        argv.extend(words);
        argv.extend(["--output", "json"]);
        let (code, out, err) = main_with(&argv, &no_env);
        assert_eq!((code, out.as_str()), (0, body), "{words:?}: {err}");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// The result forms: JSON spliced, JSON Lines as an array, text as a string, non-UTF-8 as base64url, nothing as null.
#[test]
fn result_forms() {
    assert_eq!(result_json(b""), "null");
    assert_eq!(result_json(b" {\"a\":1.0} \n"), "{\"a\":1.0}");
    assert_eq!(
        result_json(b"{\"a\":1}\n{\"b\":2}\n"),
        "[{\"a\":1},{\"b\":2}]"
    );
    assert_eq!(result_json(b"claim_id x\n"), "\"claim_id x\\n\"");
    assert_eq!(
        result_json(&[0xff, 0x00]),
        "{\"encoding\":\"base64url\",\"data\":\"_wA\"}"
    );
}

/// The printed schemas carry the envelope and error schemas `envelope_of` checks against, and every member the
/// envelope prints is in the envelope schema.
#[test]
fn schema_prints_the_envelope_and_error_schemas() {
    let doc: Value = serde_json::from_str(&crate::commands::schema_json()).unwrap();
    assert_eq!(doc["envelope_schema"], envelope_schema());
    assert_eq!(doc["error_schema"], error_schema());
    assert_eq!(doc["output_modes"]["default"], "agent");
    let r = Ran {
        argv: &["schema"],
        command: identify(&["schema"], false),
        exit: 0,
        stdout: b"{}",
        stderr: b"",
        seen: &Seen::default(),
    };
    let text = envelope(&r);
    let v: Value = serde_json::from_str(&text).unwrap();
    let required: Vec<&str> = doc["envelope_schema"]["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(v.as_object().unwrap().len(), required.len());
    // printed in the plan's order (read from the text: the parsed map sorts its keys)
    let at: Vec<usize> = required
        .iter()
        .map(|k| text.find(&format!("\"{k}\":")).unwrap())
        .collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "{text}");
}

/// `identify` names the command an argv runs: the words after the options, the longest match, the authority's own
/// table entry, and the login form whose options are used.
#[test]
fn identify_names_the_command() {
    let id = |argv: &[&str], console: bool| identify(argv, console).map(|c| c.id);
    assert_eq!(
        id(&["--endpoint", "https://h:1", "health", "show"], false),
        Some("health.show")
    );
    assert_eq!(
        id(&["operations", "show", "op_x", "--wait=5"], false),
        Some("operations.show")
    );
    assert_eq!(
        id(&["login", "--subject", "s", "--key-file", "/k"], false),
        Some("login.keypair")
    );
    assert_eq!(
        id(&["login", "--username", "a", "--password-prompt"], false),
        Some("login")
    );
    assert_eq!(
        id(&["login", "--username", "a"], true),
        Some("login.console")
    );
    assert_eq!(
        id(
            &[
                "login",
                "--authority",
                "cluster",
                "--username",
                "a",
                "--password-prompt"
            ],
            false
        ),
        Some("login.cluster")
    );
    assert_eq!(id(&["node", "claim-info"], false), Some("node.claim-info"));
    assert_eq!(id(&["no", "such"], false), None);
}
