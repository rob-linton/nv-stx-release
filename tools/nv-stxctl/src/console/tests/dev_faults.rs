//! `console dev faults …` (WP-D1-04) through the console harness of [`super`] (the in-process `console-tls-v1` server
//! that records every byte it is sent and answers what the test scripts, with the problem documents the real
//! `nv-stx-console` renders for the same refusals).
//!
//! - ALLOW: create sends `POST /dev/v1/sessions/{ds}/faults` with exactly the grammar's body, byte for byte: every
//!   ACTION and TRIGGER word at both ends of its bounds, `instance` and `cleanup` only when given (both cleanup words),
//!   the lifetime's bound ends and the options in any order; a 201 exits 0 with the view printed. list and show send
//!   `GET …/faults` and `GET …/faults/{seq}` with the bearer and no body; remove sends `DELETE …/faults/{seq}` with no
//!   body and no body headers, and a repeat remove answering the same removed record exits 0 both times with the same
//!   output.
//! - DENY: a session without the `faults` operation is `CON_ACTION_NOT_DELEGATED` (4); a card the session did not pin
//!   is `CON_TARGET_MISMATCH` (4); the session's 256-fault cap is `ERR_LIMIT_EXCEEDED` (2); a missing or foreign
//!   session, a console that is not `pdk` and a seq naming no fault are the concealed 404 (5), and so is an expired or
//!   stopped session on create and remove; a lost answer to create or remove is 12 (a lost list or show 13); every
//!   value outside the grammar (each bad form of each option, `p` "0", "1.0000001" and "0.5e0", a value starting with
//!   `-`), every repeated option and every missing required option is 2 with no connection; every other verb's option
//!   on create is too, and this verb's options on the other verbs.

use std::io::Read as _;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::{Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const DS: &str = "ds_00000000000000000000000001";
const ND1: &str = "nd_00000000000000000000000001";
const ND2: &str = "nd_00000000000000000000000002";
const NS: &str = "ns_00000000000000000000000001";
const BK: &str = "bk_00000000000000000000000001";
const DIGEST: &str = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const PATH: &str = "/dev/v1/sessions/ds_00000000000000000000000001/faults";
/// The console's `FaultView` (`api/dev.rs`) of a create the card armed (its 201).
const VIEW: &str = r#"{"session_id":"ds_00000000000000000000000001","seq":1,"failpoint":"io.put.before_publish","target":{"node_id":"nd_00000000000000000000000001","service":"nv-stx-storage","instance":null},"action":"crash","trigger":"always","lifetime":{"max_hits":1,"expires_ms":60000},"cleanup":"auto","state":"armed","armed_id":1,"expires_at":"2026-11-09T00:01:00.000Z","detail_code":null,"hits":null,"card_disarm":null,"created_at":"2026-11-09T00:00:00.000Z","removed_at":null}"#;
const ITEMS: &str = r#"{"items":[{"session_id":"ds_00000000000000000000000001","seq":1,"failpoint":"io.put.before_publish","target":{"node_id":"nd_00000000000000000000000001","service":"nv-stx-storage","instance":null},"action":"crash","trigger":"always","lifetime":{"max_hits":1,"expires_ms":60000},"cleanup":"auto","state":"armed","armed_id":1,"expires_at":"2026-11-09T00:01:00.000Z","detail_code":null,"hits":null,"card_disarm":null,"created_at":"2026-11-09T00:00:00.000Z","removed_at":null}]}"#;
/// The same fault once the card disarmed it (`remove`'s 200).
const REMOVED: &str = r#"{"session_id":"ds_00000000000000000000000001","seq":1,"failpoint":"io.put.before_publish","target":{"node_id":"nd_00000000000000000000000001","service":"nv-stx-storage","instance":null},"action":"crash","trigger":"always","lifetime":{"max_hits":1,"expires_ms":60000},"cleanup":"auto","state":"removed","armed_id":1,"expires_at":"2026-11-09T00:01:00.000Z","detail_code":null,"hits":0,"card_disarm":"disarmed","created_at":"2026-11-09T00:00:00.000Z","removed_at":"2026-11-09T00:00:30.000Z"}"#;
/// `ERR_CONCEALED_NOT_FOUND` as the console renders it: no `detail_code` (per SEAM-20 INV-ERR-06).
const CONCEALED: &str = "{\"type\":\"urn:nv-stx:problem:not_found\",\"title\":\"Not found\",\"status\":404,\
\"code\":\"not_found\",\"detail\":\"The resource does not exist.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `CON_ACTION_NOT_DELEGATED`: the session's `permitted_operations` lacks `faults`.
const NOT_DELEGATED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"CON_ACTION_NOT_DELEGATED\",\
\"detail\":\"The route is not delegable over the console channel or its action group is not in effect.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `CON_TARGET_MISMATCH`: a `--fault-card` the session did not pin.
const TARGET_MISMATCH: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"CON_TARGET_MISMATCH\",\
\"detail\":\"The request targets another node.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `ERR_LIMIT_EXCEEDED`: the session already holds its 256 faults.
const LIMIT: &str = "{\"type\":\"urn:nv-stx:problem:limit_exceeded\",\"title\":\"Limit exceeded\",\
\"status\":400,\"code\":\"limit_exceeded\",\"detail_code\":\"ERR_LIMIT_EXCEEDED\",\
\"detail\":\"A documented limit was exceeded.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// The smallest create: every required option once, in the grammar's order. Word indexes: ds 4, failpoint 6, card
/// 8, service 10, action 12, trigger 14, max hits 16, expires 18. The service is not `nv-stx-storage`, which takes a
/// selector (the selector tests below).
const CREATE: [&str; 19] = [
    "console",
    "dev",
    "faults",
    "create",
    DS,
    "--failpoint",
    "io.put.before_publish",
    "--fault-card",
    ND1,
    "--fault-service",
    "nv-stx-agent",
    "--fault-action",
    "crash",
    "--fault-trigger",
    "always",
    "--fault-max-hits",
    "1",
    "--fault-expires",
    "60000",
];
const LIST: [&str; 5] = ["console", "dev", "faults", "list", DS];
const SHOW: [&str; 6] = ["console", "dev", "faults", "show", DS, "1"];
const REMOVE: [&str; 6] = ["console", "dev", "faults", "remove", DS, "1"];

/// `CREATE`'s body.
fn body(
    failpoint: &str,
    target: &str,
    action: &str,
    trigger: &str,
    lifetime: &str,
    cleanup: &str,
) -> String {
    format!(
        r#"{{"failpoint":"{failpoint}","target":{target},"action":{action},"trigger":{trigger},"lifetime":{lifetime}{cleanup}}}"#
    )
}

/// The body of `CREATE` with only the action and the trigger changed.
fn with_at(action: &str, trigger: &str) -> String {
    body(
        "io.put.before_publish",
        &format!(r#"{{"node_id":"{ND1}","service":"nv-stx-agent"}}"#),
        action,
        trigger,
        r#"{"max_hits":1,"expires_ms":60000}"#,
        "",
    )
}

/// The head and the body a request sent.
fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

/// `CREATE` with `extra` appended.
fn with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    CREATE
        .iter()
        .copied()
        .chain(extra.iter().copied())
        .collect()
}

/// `CREATE` with word `i` replaced by `s`.
fn replace(i: usize, s: &str) -> Vec<&str> {
    let mut v: Vec<&str> = CREATE.to_vec();
    v[i] = s;
    v
}

/// `CREATE` without the option at word `i` and its value.
fn without(i: usize) -> Vec<&'static str> {
    CREATE
        .iter()
        .enumerate()
        .filter(|(j, _)| *j != i && *j != i + 1)
        .map(|(_, w)| *w)
        .collect()
}

/// Serves one connection that reads the whole request (head and `Content-Length` body), then closes without an
/// answer: the request reached the console and its answer was lost.
fn serve_and_drop(l: &TcpListener, cfg: &Arc<ServerConfig>) -> Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let l = l.try_clone().unwrap();
    let cfg = Arc::clone(cfg);
    std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut got = Vec::new();
        let mut b = [0u8; 1];
        while !got.ends_with(b"\r\n\r\n") {
            match tls.read(&mut b) {
                Ok(1) => got.push(b[0]),
                _ => break,
            }
        }
        let len = String::from_utf8_lossy(&got)
            .to_ascii_lowercase()
            .split("\r\n")
            .find_map(|h| h.strip_prefix("content-length: ").map(str::to_owned))
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap_or(0);
        let mut rest = vec![0u8; len];
        if len > 0 && tls.read_exact(&mut rest).is_ok() {
            got.extend_from_slice(&rest);
        }
        tls.conn.send_close_notify();
        let _ = std::io::Write::flush(&mut tls);
        let _ = tx.send(got);
    });
    rx
}

/// Checks a `POST` to `path`: the bearer, a JSON body of its `Content-Length`. Returns the body.
fn posted(got: &[u8], path: &str) -> String {
    let (head, body) = sent(got);
    assert!(
        head.starts_with(&format!("POST {path} HTTP/1.1\r\n")),
        "{head}"
    );
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
        "{head}"
    );
    assert!(
        head.contains("\r\nContent-Type: application/json\r\n"),
        "{head}"
    );
    assert!(
        head.contains(&format!("\r\nContent-Length: {}\r\n", body.len())),
        "{head}"
    );
    body
}

/// Checks a bodiless request: `method` on `path` with the bearer, no body headers and no body.
fn bodiless(got: &[u8], method: &str, path: &str) {
    let (head, body) = sent(got);
    assert!(
        head.starts_with(&format!("{method} {path} HTTP/1.1\r\n")),
        "{head}"
    );
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
        "{head}"
    );
    assert!(!head.contains("Content-Length"), "{head}");
    assert!(!head.contains("Content-Type"), "{head}");
    assert_eq!(body, "", "{method} {path} sends no body");
}

/// ALLOW: create sends `POST /dev/v1/sessions/{ds}/faults` with the bearer and exactly the grammar's body, compared
/// byte for byte: the required options alone (no `instance`, no `cleanup`); each ACTION word, the four with a value at
/// both ends of their bounds (delay 1 and 60000, a 1- and a 64-byte code, a 1- and a 64-byte resource, reorder 1 and
/// 1024) and the four bare ones as bare strings; each TRIGGER word (nth 1 and 1000000, `p` at its smallest, `1`,
/// `1.000000` and a six-digit fraction kept as the string given, seed 0 and `u64::MAX`, after 1 and 3600000);
/// `--fault-instance` at 1 and 64 bytes; both `--fault-cleanup` words; the lifetime's bound ends; a failpoint of 128
/// bytes and a 64-byte service with `@`; and the options before the session ID and in another order. The 201's view is
/// printed and the exit is 0.
#[test]
fn dev_faults_create_sends_exactly_the_grammar_body() {
    let f = Fixture::new("faults-create");
    let code64 = format!("E{}", "RR_9".repeat(15) + "ABC");
    assert_eq!(code64.len(), 64);
    let res64 = "a.b_c-9".repeat(9) + "z";
    assert_eq!(res64.len(), 64);
    let fp128 = format!("{}.{}.p", "a".repeat(64), "b_9".repeat(20) + "x");
    assert_eq!(fp128.len(), 128);
    let svc64 = format!("n{}", "v-stx@1.".repeat(7) + "storage");
    assert_eq!(svc64.len(), 64);
    let max = u64::MAX.to_string();
    let mut cases: Vec<(Vec<String>, String)> = Vec::new();
    let owned = |v: Vec<&str>| v.into_iter().map(str::to_owned).collect::<Vec<_>>();
    cases.push((owned(CREATE.to_vec()), with_at(r#""crash""#, r#""always""#)));
    // every ACTION word
    for (word, json) in [
        ("delay:1".to_owned(), r#"{"delay":{"ms":1}}"#.to_owned()),
        (
            "delay:60000".to_owned(),
            r#"{"delay":{"ms":60000}}"#.to_owned(),
        ),
        ("error:E".to_owned(), r#"{"error":{"code":"E"}}"#.to_owned()),
        (
            "error:ERR_INJECTED".to_owned(),
            r#"{"error":{"code":"ERR_INJECTED"}}"#.to_owned(),
        ),
        (
            format!("error:{code64}"),
            format!(r#"{{"error":{{"code":"{code64}"}}}}"#),
        ),
        (
            "exhaust_budget:x".to_owned(),
            r#"{"exhaust_budget":{"resource":"x"}}"#.to_owned(),
        ),
        (
            "exhaust_budget:-x".to_owned(),
            r#"{"exhaust_budget":{"resource":"-x"}}"#.to_owned(),
        ),
        (
            format!("exhaust_budget:{res64}"),
            format!(r#"{{"exhaust_budget":{{"resource":"{res64}"}}}}"#),
        ),
        (
            "reorder:1".to_owned(),
            r#"{"reorder":{"window":1}}"#.to_owned(),
        ),
        (
            "reorder:1024".to_owned(),
            r#"{"reorder":{"window":1024}}"#.to_owned(),
        ),
        ("kill_process".to_owned(), r#""kill_process""#.to_owned()),
        (
            "drop_connection".to_owned(),
            r#""drop_connection""#.to_owned(),
        ),
        (
            "withhold_destination".to_owned(),
            r#""withhold_destination""#.to_owned(),
        ),
        ("crash".to_owned(), r#""crash""#.to_owned()),
    ] {
        let mut v = owned(CREATE.to_vec());
        v[12] = word;
        cases.push((v, with_at(&json, r#""always""#)));
    }
    // every TRIGGER word
    for (word, json) in [
        ("always".to_owned(), r#""always""#.to_owned()),
        ("nth:1".to_owned(), r#"{"nth":{"n":1}}"#.to_owned()),
        (
            "nth:1000000".to_owned(),
            r#"{"nth":{"n":1000000}}"#.to_owned(),
        ),
        (
            "probability:0.000001:0".to_owned(),
            r#"{"probability":{"p":"0.000001","seed":"0"}}"#.to_owned(),
        ),
        (
            "probability:0.5:7".to_owned(),
            r#"{"probability":{"p":"0.5","seed":"7"}}"#.to_owned(),
        ),
        (
            "probability:0.250000:7".to_owned(),
            r#"{"probability":{"p":"0.250000","seed":"7"}}"#.to_owned(),
        ),
        (
            format!("probability:1:{max}"),
            format!(r#"{{"probability":{{"p":"1","seed":"{max}"}}}}"#),
        ),
        (
            "probability:1.000000:1".to_owned(),
            r#"{"probability":{"p":"1.000000","seed":"1"}}"#.to_owned(),
        ),
        ("after:1".to_owned(), r#"{"after":{"ms":1}}"#.to_owned()),
        (
            "after:3600000".to_owned(),
            r#"{"after":{"ms":3600000}}"#.to_owned(),
        ),
    ] {
        let mut v = owned(CREATE.to_vec());
        v[14] = word;
        cases.push((v, with_at(r#""crash""#, &json)));
    }
    let target = |extra: &str| format!(r#"{{"node_id":"{ND1}","service":"nv-stx-agent"{extra}}}"#);
    let i64s = "z".repeat(64);
    for (extra, want) in [
        (
            vec!["--fault-instance", "0"],
            body(
                "io.put.before_publish",
                &target(r#","instance":"0""#),
                r#""crash""#,
                r#""always""#,
                r#"{"max_hits":1,"expires_ms":60000}"#,
                "",
            ),
        ),
        (
            vec!["--fault-instance", i64s.as_str()],
            body(
                "io.put.before_publish",
                &target(&format!(r#","instance":"{i64s}""#)),
                r#""crash""#,
                r#""always""#,
                r#"{"max_hits":1,"expires_ms":60000}"#,
                "",
            ),
        ),
        (
            vec!["--fault-cleanup", "auto"],
            body(
                "io.put.before_publish",
                &target(""),
                r#""crash""#,
                r#""always""#,
                r#"{"max_hits":1,"expires_ms":60000}"#,
                r#","cleanup":"auto""#,
            ),
        ),
        (
            vec!["--fault-cleanup", "on_session_stop"],
            body(
                "io.put.before_publish",
                &target(""),
                r#""crash""#,
                r#""always""#,
                r#"{"max_hits":1,"expires_ms":60000}"#,
                r#","cleanup":"on_session_stop""#,
            ),
        ),
        (
            vec![
                "--fault-instance",
                "worker-1.a_b",
                "--fault-cleanup",
                "auto",
            ],
            body(
                "io.put.before_publish",
                &target(r#","instance":"worker-1.a_b""#),
                r#""crash""#,
                r#""always""#,
                r#"{"max_hits":1,"expires_ms":60000}"#,
                r#","cleanup":"auto""#,
            ),
        ),
    ] {
        cases.push((owned(with(&extra)), want));
    }
    // the lifetime's bound ends, the longest failpoint and service
    let mut ends = owned(CREATE.to_vec());
    ends[6] = fp128.clone();
    ends[10] = svc64.clone();
    ends[16] = "1000000".to_owned();
    ends[18] = "1".to_owned();
    cases.push((
        ends,
        body(
            &fp128,
            &format!(r#"{{"node_id":"{ND1}","service":"{svc64}"}}"#),
            r#""crash""#,
            r#""always""#,
            r#"{"max_hits":1000000,"expires_ms":1}"#,
            "",
        ),
    ));
    let mut ends = owned(CREATE.to_vec());
    ends[6] = "a.b.c".to_owned();
    ends[10] = "s".to_owned();
    ends[16] = "1".to_owned();
    ends[18] = "3600000".to_owned();
    cases.push((
        ends,
        body(
            "a.b.c",
            &format!(r#"{{"node_id":"{ND1}","service":"s"}}"#),
            r#""crash""#,
            r#""always""#,
            r#"{"max_hits":1,"expires_ms":3600000}"#,
            "",
        ),
    ));
    // the options before the session ID and in another order: the body keeps the grammar's member order
    cases.push((
        owned(vec![
            "console",
            "dev",
            "faults",
            "create",
            "--fault-cleanup",
            "on_session_stop",
            "--fault-expires",
            "1",
            "--fault-trigger",
            "nth:3",
            "--fault-instance",
            "i",
            "--fault-max-hits",
            "5",
            "--fault-action",
            "delay:1",
            "--fault-service",
            "nv-stx-lb",
            "--fault-card",
            ND2,
            "--failpoint",
            "lb.route.pick",
            DS,
        ]),
        body(
            "lb.route.pick",
            &format!(r#"{{"node_id":"{ND2}","service":"nv-stx-lb","instance":"i"}}"#),
            r#"{"delay":{"ms":1}}"#,
            r#"{"nth":{"n":3}}"#,
            r#"{"max_hits":5,"expires_ms":1}"#,
            r#","cleanup":"on_session_stop""#,
        ),
    ));
    for (verb, want) in cases {
        let verb: Vec<&str> = verb.iter().map(String::as_str).collect();
        let got = serve_script(&f.l, &f.cfg, vec![(201, VIEW)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{VIEW}\n"), "{verb:?}");
        let sent = posted(&got.recv().unwrap(), PATH);
        assert_eq!(sent, want, "{verb:?}");
        // p and seed travel as JSON strings, never numbers (the console's `FaultProbability`)
        let v: serde_json::Value = serde_json::from_str(&sent).unwrap();
        if let Some(p) = v["trigger"].get("probability") {
            assert!(p["p"].is_string(), "{sent}");
            assert!(p["seed"].is_string(), "{sent}");
        }
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: list sends `GET /dev/v1/sessions/{ds}/faults` and show `GET …/faults/{seq}` (seq 1 and `u32::MAX`), each
/// with the bearer and no body; the 200 is printed, exit 0.
#[test]
fn dev_faults_list_and_show_get_the_faults() {
    let f = Fixture::new("faults-read");
    let max = u32::MAX.to_string();
    let show_max = ["console", "dev", "faults", "show", DS, &max];
    for (verb, path, answer) in [
        (&LIST[..], PATH.to_owned(), ITEMS),
        (&SHOW[..], format!("{PATH}/1"), VIEW),
        (&show_max[..], format!("{PATH}/{max}"), VIEW),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, answer)]);
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{answer}\n"), "{verb:?}");
        bodiless(&got.recv().unwrap(), "GET", &path);
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: remove sends `DELETE /dev/v1/sessions/{ds}/faults/{seq}` with the bearer, no body and no body headers (seq 1
/// and `u32::MAX`); the console's removed record is printed, exit 0. A repeat remove, which the console answers with
/// the same record, sends the same request and exits 0 with the same output.
#[test]
fn dev_faults_remove_deletes_with_no_body_and_a_repeat_answers_the_same_record() {
    let f = Fixture::new("faults-remove");
    let max = u32::MAX.to_string();
    let remove_max = ["console", "dev", "faults", "remove", DS, &max];
    let got = serve_script(&f.l, &f.cfg, vec![(200, REMOVED), (200, REMOVED)]);
    let first = f.call(&f.pin, &REMOVE);
    let again = f.call(&f.pin, &REMOVE);
    for (code, out, err) in [&first, &again] {
        assert_eq!(*code, 0, "{err}");
        assert_eq!(*out, format!("{REMOVED}\n"));
        assert!(!err.contains("may have removed"), "{err}");
        bodiless(&got.recv().unwrap(), "DELETE", &format!("{PATH}/1"));
    }
    assert_eq!(first, again, "a repeat remove answers the same record");
    let got = serve_script(&f.l, &f.cfg, vec![(200, REMOVED)]);
    let (code, _, err) = f.call(&f.pin, &remove_max);
    assert_eq!(code, 0, "{err}");
    bodiless(&got.recv().unwrap(), "DELETE", &format!("{PATH}/{max}"));
    let _ = std::fs::remove_dir_all(&f.d);
}

/// One scripted refusal: why, the verb, the status and problem the console answers, the exit and a needle on stdout.
type Refusal<'a> = (&'a str, Vec<&'a str>, u16, &'static str, u8, &'a str);

/// DENY: what the console refuses never exits 0. A session without the `faults` operation is
/// `CON_ACTION_NOT_DELEGATED` (403, 4); a card the session did not pin is `CON_TARGET_MISMATCH` (403, 4); the 256-fault
/// cap is `ERR_LIMIT_EXCEEDED` (2); a missing session, another administrator's session and a console that is not `pdk`
/// answer the same concealed 404 (5) on all four verbs, an expired or stopped session on create and remove, and a seq
/// naming no fault on show and remove.
#[test]
fn dev_fault_refusals_exit_by_their_problem() {
    let f = Fixture::new("faults-deny");
    let mut cases: Vec<Refusal<'_>> = vec![
        (
            "no faults operation",
            CREATE.to_vec(),
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (
            "a card the session did not pin",
            replace(8, ND2),
            403,
            TARGET_MISMATCH,
            4,
            "CON_TARGET_MISMATCH",
        ),
        (
            "the session's 256 faults",
            CREATE.to_vec(),
            400,
            LIMIT,
            2,
            "ERR_LIMIT_EXCEEDED",
        ),
    ];
    for why in [
        "no such session",
        "another administrator's session",
        "a console that is not pdk",
    ] {
        for verb in [&CREATE[..], &LIST[..], &SHOW[..], &REMOVE[..]] {
            cases.push((why, verb.to_vec(), 404, CONCEALED, 5, "not_found"));
        }
    }
    for why in ["an expired session", "a stopped session"] {
        for verb in [&CREATE[..], &REMOVE[..]] {
            cases.push((why, verb.to_vec(), 404, CONCEALED, 5, "not_found"));
        }
    }
    for verb in [&SHOW[..], &REMOVE[..]] {
        cases.push((
            "a seq naming no fault",
            verb.to_vec(),
            404,
            CONCEALED,
            5,
            "not_found",
        ));
    }
    for (why, verb, status, problem, exit, needle) in cases {
        let got = serve_script(&f.l, &f.cfg, vec![(status, problem)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, exit, "{why}: {verb:?}: {err}");
        assert!(err.contains(&format!("HTTP {status}")), "{why}: {err}");
        assert!(out.contains(needle), "{why}: {out}");
        assert!(!err.contains("may have"), "{why}: {err}");
        assert!(
            !got.recv().unwrap().is_empty(),
            "{why}: the request went out"
        );
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a create or a remove whose answer was lost after it went out is `outcome_unknown` (12), never 0 and never
/// "nothing done", and stderr says the fault may have been recorded or removed and how to check; a lost list or show
/// is a read (13).
#[test]
fn a_lost_answer_to_a_fault_create_or_remove_is_outcome_unknown() {
    let f = Fixture::new("faults-lost");
    let list_hint = format!("console dev faults list {DS}");
    let show_hint = format!("console dev faults show {DS} 1");
    for (verb, exit, may) in [
        (
            &CREATE[..],
            12,
            Some(("may have recorded and armed the fault", &list_hint)),
        ),
        (
            &REMOVE[..],
            12,
            Some(("may have removed the fault", &show_hint)),
        ),
        (&LIST[..], 13, None),
        (&SHOW[..], 13, None),
    ] {
        let got = serve_and_drop(&f.l, &f.cfg);
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, exit, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(err.contains("no response"), "{err}");
        match may {
            Some((what, hint)) => {
                assert!(err.contains(what), "{err}");
                assert!(err.contains(hint.as_str()), "{err}");
            }
            None => assert!(!err.contains("may have"), "{err}"),
        }
        assert!(!got.recv().unwrap().is_empty(), "the request went out");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: every value outside the grammar is a usage error (2) before any connection: each bad form of the failpoint,
/// card, service, instance, every ACTION and TRIGGER word (one past each bound, a sign, a leading zero, a float, an
/// unknown word, a missing or extra part; `p` "0", "0.000000", "1.0000001", "0.5e0", "1.5", ".5" and a float-looking
/// form; seed over `u64::MAX`), max hits and expires at 0 and one past their bound and in other forms, a cleanup that
/// is neither word; a value starting with `-` on every option; a session ID or seq outside its form.
#[test]
fn dev_fault_values_are_checked_before_any_connection() {
    let f = Fixture::new("faults-values");
    let fp129 = format!("{}.{}.pq", "a".repeat(64), "b".repeat(61));
    assert_eq!(fp129.len(), 129);
    let part65 = format!("{}.b.c", "a".repeat(65));
    let s65 = format!("s{}", "a".repeat(64));
    let i65 = "a".repeat(65);
    let code65 = format!("error:E{}", "A".repeat(64));
    let res65 = format!("exhaust_budget:{}", "a".repeat(65));
    let over_u64 = "probability:0.5:18446744073709551616";
    let over_u32 = (u64::from(u32::MAX) + 1).to_string();
    let mut bad: Vec<Vec<&str>> = vec![
        // failpoints
        replace(6, "io.put"),
        replace(6, "io.put.a.b"),
        replace(6, "io..put"),
        replace(6, ".io.put"),
        replace(6, "io.put."),
        replace(6, "Io.put.x"),
        replace(6, "io.put.X"),
        replace(6, "1o.put.x"),
        replace(6, "io._put.x"),
        replace(6, "io.put.9"),
        replace(6, "io.put-x.y"),
        replace(6, "io.put.a b"),
        replace(6, "io.put.caf\u{e9}"),
        replace(6, "io/put/x"),
        replace(6, &part65),
        replace(6, &fp129),
        // cards
        replace(8, "nd_x"),
        replace(8, DS),
        replace(8, "nd_00000000000000000000000000"),
        replace(8, "ND_00000000000000000000000001"),
        replace(8, "nd_0000000000000000000000001"),
        // services
        replace(10, "1svc"),
        replace(10, "@svc"),
        replace(10, ".svc"),
        replace(10, "Svc"),
        replace(10, "svc/x"),
        replace(10, "svc x"),
        replace(10, "svc:1"),
        replace(10, &s65),
        // instances
        with(&["--fault-instance", "A"]),
        with(&["--fault-instance", "a@b"]),
        with(&["--fault-instance", "a/b"]),
        with(&["--fault-instance", &i65]),
        // actions
        replace(12, "delay:0"),
        replace(12, "delay:60001"),
        replace(12, "delay:01"),
        replace(12, "delay:+1"),
        replace(12, "delay:1.0"),
        replace(12, "delay:"),
        replace(12, "delay"),
        replace(12, "delay:1:2"),
        replace(12, "error:"),
        replace(12, "error"),
        replace(12, "error:err_x"),
        replace(12, "error:9ERR"),
        replace(12, "error:_ERR"),
        replace(12, "error:ERR-X"),
        replace(12, &code65),
        replace(12, "exhaust_budget:"),
        replace(12, "exhaust_budget"),
        replace(12, "exhaust_budget:Mem"),
        replace(12, "exhaust_budget:a:b"),
        replace(12, &res65),
        replace(12, "reorder:0"),
        replace(12, "reorder:1025"),
        replace(12, "reorder:"),
        replace(12, "crash:1"),
        replace(12, "kill_process:"),
        replace(12, "Crash"),
        replace(12, "kill-process"),
        replace(12, "drop"),
        replace(12, "withhold"),
        replace(12, "panic"),
        replace(12, "{\"delay\":{\"ms\":5}}"),
        // triggers
        replace(14, "always:1"),
        replace(14, "Always"),
        replace(14, "nth:0"),
        replace(14, "nth:1000001"),
        replace(14, "nth:01"),
        replace(14, "nth:"),
        replace(14, "nth"),
        replace(14, "after:0"),
        replace(14, "after:3600001"),
        replace(14, "after:1e3"),
        replace(14, "after"),
        replace(14, "once"),
        replace(14, "probability:0:1"),
        replace(14, "probability:0.0:1"),
        replace(14, "probability:0.000000:1"),
        replace(14, "probability:1.0000001:1"),
        replace(14, "probability:0.5e0:1"),
        replace(14, "probability:0.0000001:1"),
        replace(14, "probability:1.5:1"),
        replace(14, "probability:1.1:1"),
        replace(14, "probability:2:1"),
        replace(14, "probability:.5:1"),
        replace(14, "probability:0.:1"),
        replace(14, "probability:00.5:1"),
        replace(14, "probability:+0.5:1"),
        replace(14, "probability:5e-1:1"),
        replace(14, "probability:0,5:1"),
        replace(14, "probability:0.5"),
        replace(14, "probability:0.5:"),
        replace(14, "probability::1"),
        replace(14, "probability:0.5:01"),
        replace(14, "probability:0.5:+1"),
        replace(14, "probability:0.5:1:2"),
        replace(14, over_u64),
        // lifetime
        replace(16, "0"),
        replace(16, "1000001"),
        replace(16, "01"),
        replace(16, "1.0"),
        replace(16, "+1"),
        replace(16, "ten"),
        replace(18, "0"),
        replace(18, "3600001"),
        replace(18, "060000"),
        replace(18, "1e3"),
        replace(18, "60s"),
        replace(18, &over_u32),
        // cleanup
        with(&["--fault-cleanup", "Auto"]),
        with(&["--fault-cleanup", "on-session-stop"]),
        with(&["--fault-cleanup", "never"]),
        // a value starting with `-`, on every option
        replace(6, "-io.put.x"),
        replace(8, "-nd_00000000000000000000000001"),
        replace(10, "-svc"),
        with(&["--fault-instance", "-x"]),
        replace(12, "-crash"),
        replace(14, "-always"),
        replace(16, "-1"),
        replace(18, "-1"),
        with(&["--fault-cleanup", "-auto"]),
        replace(6, "--fault-card"),
        // session IDs
        replace(4, "ds_x"),
        replace(4, ND1),
        replace(4, "ds_00000000000000000000000001/runs"),
        replace(4, "../../v1/system/registered-devices"),
        vec!["console", "dev", "faults", "list", "ds_x"],
        vec!["console", "dev", "faults", "list", ND1],
        vec!["console", "dev", "faults", "list"],
        vec!["console", "dev", "faults", "show", DS],
        vec!["console", "dev", "faults", "remove", ND1, "1"],
        vec!["console", "dev", "faults", "remove"],
    ];
    for verb in ["show", "remove"] {
        for n in [
            "0",
            "01",
            "-1",
            "+1",
            "1.0",
            "0x1",
            "one",
            "",
            "10000000000",
            over_u32.as_str(),
            "1/remove",
            "1/",
            "1?x=1",
            "../1",
        ] {
            bad.push(vec!["console", "dev", "faults", verb, DS, n]);
        }
    }
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: each option given twice (with the same or another value) is a usage error (2) before any connection, each
/// required option missing is too, and so is each option without its value or with an empty one.
#[test]
fn each_fault_option_is_given_once_and_the_required_ones_are_given() {
    let f = Fixture::new("faults-twice");
    let mut bad: Vec<Vec<&str>> = vec![
        with(&["--failpoint", "io.put.before_publish"]),
        with(&["--failpoint", "io.put.other"]),
        with(&["--fault-card", ND1]),
        with(&["--fault-card", ND2]),
        with(&["--fault-service", "nv-stx-storage"]),
        with(&["--fault-service", "nv-stx-lb"]),
        with(&["--fault-instance", "a", "--fault-instance", "a"]),
        with(&["--fault-instance", "a", "--fault-instance", "b"]),
        with(&["--fault-action", "crash"]),
        with(&["--fault-action", "delay:5"]),
        with(&["--fault-trigger", "always"]),
        with(&["--fault-trigger", "nth:2"]),
        with(&["--fault-max-hits", "1"]),
        with(&["--fault-max-hits", "2"]),
        with(&["--fault-expires", "60000"]),
        with(&["--fault-expires", "1"]),
        with(&["--fault-cleanup", "auto", "--fault-cleanup", "auto"]),
        with(&[
            "--fault-cleanup",
            "auto",
            "--fault-cleanup",
            "on_session_stop",
        ]),
        // an option without its value, or with an empty one
        with(&["--failpoint"]),
        with(&["--fault-instance"]),
        with(&["--fault-cleanup"]),
        replace(6, ""),
        replace(8, ""),
        replace(12, ""),
        replace(14, ""),
        with(&["--fault-instance", ""]),
        vec!["console", "dev", "faults", "create", DS],
    ];
    // each required option missing
    let missing: Vec<Vec<&str>> = [5, 7, 9, 11, 13, 15, 17].into_iter().map(without).collect();
    for m in &missing {
        assert_eq!(m.len(), CREATE.len() - 2);
    }
    bad.extend(missing);
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: the nine fault options belong to `create` only: on this command's other verbs, on every other `console dev`
/// verb and on the console verbs they are a usage error (2) naming the option, before any connection; and `create`
/// refuses every other verb's option the same way.
#[test]
fn fault_options_and_other_verbs_options_are_refused_both_ways() {
    let f = Fixture::new("faults-cross");
    let hex64 = "0".repeat(64);
    let mut bad: Vec<Vec<&str>> = Vec::new();
    let others: Vec<Vec<&str>> = vec![
        LIST.to_vec(),
        SHOW.to_vec(),
        REMOVE.to_vec(),
        vec![
            "console",
            "dev",
            "sessions",
            "create",
            "--card",
            ND1,
            "--workspace",
            "ws1",
            "--operations",
            "faults",
        ],
        vec!["console", "dev", "sessions", "list"],
        vec!["console", "dev", "sessions", "show", DS],
        vec!["console", "dev", "sessions", "stop", DS],
        vec![
            "console",
            "dev",
            "os-actions",
            "report",
            DS,
            "--card",
            ND1,
            "--action",
            "restart",
            "--unit",
            "x.service",
        ],
        vec!["console", "dev", "os-actions", "list", DS],
        vec![
            "console",
            "dev",
            "artifacts",
            "record",
            DS,
            "--artifact-digest",
            DIGEST,
            "--package",
            "hello-plugin",
            "--artifact-target",
            "aarch64-unknown-linux-gnu",
            "--abi",
            "nvx-abi-1",
        ],
        vec!["console", "dev", "artifacts", "list", DS],
        vec![
            "console",
            "dev",
            "bundles",
            "create",
            DS,
            "--bundle-label",
            "repro-1",
        ],
        vec![
            "console",
            "dev",
            "core-bootstraps",
            "record",
            DS,
            "--host-key",
            "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJ+/01234",
            "--bootstrap-account",
            "ubuntu",
            "--bootstrap-artifact",
            DIGEST,
            "--verification",
            "not_required_development",
        ],
        vec![
            "console",
            "dev",
            "builds",
            "request",
            DS,
            "--build-package",
            "hello-plugin",
            "--build-profile",
            "dev",
        ],
        vec!["console", "dev", "builds", "list", DS],
        vec![
            "console",
            "dev",
            "runs",
            "submit",
            DS,
            "--scenario",
            "mgt/login",
            "--seed",
            "7",
        ],
        vec!["console", "dev", "runs", "list", DS],
        vec!["console", "dev", "runs", "cancel", DS, "1"],
        vec!["console", "devices", "list"],
        vec!["console", "groups", "list"],
        vec!["console", "authorizations", "list"],
    ];
    let fault_opts: [(&str, &str); 12] = [
        ("--failpoint", "io.put.before_publish"),
        ("--fault-card", ND1),
        ("--fault-service", "nv-stx-storage"),
        ("--fault-instance", "i"),
        ("--fault-action", "crash"),
        ("--fault-trigger", "always"),
        ("--fault-max-hits", "1"),
        ("--fault-expires", "60000"),
        ("--fault-cleanup", "auto"),
        ("--fault-selector-namespace", NS),
        ("--fault-selector-bucket", BK),
        ("--fault-selector-key-prefix", "fp-"),
    ];
    // each refusal names the fault option, so it is that option, not the rest of the verb, that is refused
    for o in &others {
        for (opt, v) in fault_opts {
            let mut verb = o.clone();
            verb.extend([opt, v]);
            let (code, out, err) = f.call(&f.pin, &verb);
            assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
            assert!(err.contains(opt), "{verb:?}: {err}");
            assert!(out.is_empty(), "{verb:?}");
            assert!(no_connection(&f.l), "{verb:?} connected");
        }
    }
    // every other verb's option on create
    for extra in [
        ["--card", ND1],
        ["--workspace", "ws1"],
        ["--operations", "faults"],
        ["--endpoint-allow", "e"],
        ["--ttl", "60"],
        ["--action", "restart"],
        ["--unit", "x.service"],
        ["--artifact-digest", DIGEST],
        ["--package", "p"],
        ["--artifact-target", "x"],
        ["--abi", "x"],
        ["--source-digest", &hex64],
        ["--symbol-digest", &hex64],
        ["--build-seq", "1"],
        ["--bundle-label", "x"],
        ["--bundle-card", ND1],
        ["--bundle-artifact", DIGEST],
        ["--host-key", "SHA256:x"],
        ["--bootstrap-account", "ubuntu"],
        ["--bootstrap-artifact", DIGEST],
        ["--verification", "verified"],
        ["--trust-anchor", "a"],
        ["--build-package", "p"],
        ["--build-profile", "dev"],
        ["--scenario", "mgt/login"],
        ["--seed", "7"],
        ["--run-card", ND1],
        ["--heartbeat", "driver"],
        ["--heartbeat-timeout", "15"],
        ["--run-cap", "600"],
        ["--label", "x"],
        ["--if-match", "1"],
        ["--reason", "x"],
        ["--user-code", "ABCD"],
        ["--fingerprint", "nvfp1:x"],
        ["--actions", "dev"],
        ["--target", "x"],
        ["--card-id", ND1],
    ] {
        bad.push(with(&extra));
    }
    // no, an unknown or a misspelt verb, or an extra word
    bad.extend([
        vec!["console", "dev", "faults"],
        vec!["console", "dev", "faults", "delete", DS, "1"],
        vec!["console", "dev", "faults", "cancel", DS, "1"],
        vec!["console", "dev", "faults", "submit", DS],
        vec!["console", "dev", "faults", "list", DS, "extra"],
        vec!["console", "dev", "faults", "show", DS, "1", "extra"],
        vec!["console", "dev", "faults", "remove", DS, "1", "extra"],
        vec!["console", "dev", "fault", "list", DS],
        with(&["extra"]),
    ]);
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// A storage create: `CREATE` on `nv-stx-storage` (word 10) with `extra` appended.
fn storage_with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut v: Vec<&str> = CREATE.to_vec();
    v[10] = "nv-stx-storage";
    v.extend(extra.iter().copied());
    v
}

/// ALLOW (selector): a `nv-stx-storage` fault with all three selector options sends the console's `selector` member, after
/// the rest of the body, with the namespace and bucket IDs canonical and the key prefix as given; exit 0.
#[test]
fn dev_faults_create_sends_the_storage_selector() {
    let f = Fixture::new("faults-selector");
    let prefix1024 = "p/".repeat(512);
    for (prefix, extra) in [
        ("fp-", vec![]),
        // after the cleanup, and in another order
        (prefix1024.as_str(), vec!["--fault-cleanup", "auto"]),
    ] {
        let mut opts = extra.clone();
        opts.extend([
            "--fault-selector-key-prefix",
            prefix,
            "--fault-selector-bucket",
            BK,
            "--fault-selector-namespace",
            NS,
        ]);
        let verb = storage_with(&opts);
        let cleanup = if extra.is_empty() {
            ""
        } else {
            r#","cleanup":"auto""#
        };
        let want = format!(
            r#"{{"failpoint":"io.put.before_publish","target":{{"node_id":"{ND1}","service":"nv-stx-storage"}},"action":"crash","trigger":"always","lifetime":{{"max_hits":1,"expires_ms":60000}}{cleanup},"selector":{{"namespace_id":"{NS}","bucket_id":"{BK}","key_prefix":"{prefix}"}}}}"#
        );
        let got = serve_script(&f.l, &f.cfg, vec![(201, VIEW)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{VIEW}\n"));
        assert_eq!(posted(&got.recv().unwrap(), PATH), want);
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY (selector): before any connection (exit 2, nothing sent), to the console's rule (a selector exactly with
/// `nv-stx-storage`): a storage fault without a selector or with only one or two of its options; a selector, whole or
/// partial, on any other service; a namespace or bucket that is not its ID kind, or malformed; an empty or 1025-byte
/// prefix; and a selector option given twice.
#[test]
fn dev_faults_selector_is_checked_to_the_console_rule_before_any_connection() {
    let f = Fixture::new("faults-selector-deny");
    let p1025 = "p".repeat(1025);
    let ns = ["--fault-selector-namespace", NS];
    let bk = ["--fault-selector-bucket", BK];
    let kp = ["--fault-selector-key-prefix", "fp-"];
    let all: Vec<&str> = [ns, bk, kp].concat();
    let bad: Vec<Vec<&str>> = vec![
        // storage without a selector, or a partial one
        storage_with(&[]),
        storage_with(&ns),
        storage_with(&[ns, bk].concat()),
        storage_with(&[bk, kp].concat()),
        storage_with(&kp),
        // a selector on another service (the agent's, the lb's), whole or partial
        with(&all),
        with(&ns),
        with(&kp),
        {
            let mut v = with(&all);
            v[10] = "nv-stx-lb";
            v
        },
        // the wrong ID kinds, a malformed ID, a bad prefix, a repeat
        storage_with(&[ns[0], BK, bk[0], bk[1], kp[0], kp[1]]),
        storage_with(&[ns[0], ns[1], bk[0], NS, kp[0], kp[1]]),
        storage_with(&[ns[0], "ns_x", bk[0], bk[1], kp[0], kp[1]]),
        storage_with(&[ns[0], ns[1], bk[0], bk[1], kp[0], ""]),
        storage_with(&[ns[0], ns[1], bk[0], bk[1], kp[0], p1025.as_str()]),
        storage_with(&[all.as_slice(), ns.as_slice()].concat()),
    ];
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
