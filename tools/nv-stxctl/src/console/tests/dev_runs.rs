//! `console dev runs …` (WP-D1-04) through the console harness of [`super`] (the in-process `console-tls-v1` server
//! that records every byte it is sent and answers what the test scripts, with the problem documents the real
//! `nv-stx-console` renders for the same refusals).
//!
//! - ALLOW: submit sends `POST /dev/v1/sessions/{ds}/runs` with exactly the grammar's body, byte for byte: `heartbeat`
//!   always (source `driver` by default), `cards`, `timeout_s` and `run_cap_s` only when given, every bound's two ends,
//!   16 cards, options in any order; a 201 exits 0 with the view printed. list and show send `GET …/runs` and
//!   `GET …/runs/{seq}` with the bearer and no body; cancel sends `POST …/runs/{seq}/cancel` `{}`, and a repeat cancel
//!   answering the same cancelled record exits 0 both times with the same output.
//! - DENY: a session without the `runs` operation is `CON_ACTION_NOT_DELEGATED` (4); a card the session did not pin is
//!   `CON_TARGET_MISMATCH` (4); the session's 256-run cap is `ERR_LIMIT_EXCEEDED` (2); cancelling a finished run is
//!   `ERR_OPERATION_NOT_CANCELLABLE` (6); a missing or foreign session, a console that is not `pdk` and a seq naming
//!   no run are the concealed 404 (5), and so is an expired or stopped session on submit and cancel; a lost answer to
//!   submit or cancel is 12 (a lost list or show 13); every value outside the grammar, every repeated option but
//!   `--run-card`, and every other verb's option is 2 with no connection, and this verb's options on the other verbs
//!   are too.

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
const DIGEST: &str = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const PATH: &str = "/dev/v1/sessions/ds_00000000000000000000000001/runs";
/// The console's `RunView` of a fresh submit with the defaults.
const VIEW: &str = r#"{"session_id":"ds_00000000000000000000000001","seq":1,"scenario":"mgt/login","seed":"7","cards":["nd_00000000000000000000000001"],"heartbeat":{"source":"driver","timeout_s":15},"run_cap_s":600,"state":"requested","submitted_at":"2026-11-09T00:00:00.000Z","finished_at":null}"#;
const ITEMS: &str = r#"{"items":[{"session_id":"ds_00000000000000000000000001","seq":1,"scenario":"mgt/login","seed":"7","cards":["nd_00000000000000000000000001"],"heartbeat":{"source":"driver","timeout_s":15},"run_cap_s":600,"state":"requested","submitted_at":"2026-11-09T00:00:00.000Z","finished_at":null}]}"#;
/// The same run once cancelled.
const CANCELLED: &str = r#"{"session_id":"ds_00000000000000000000000001","seq":1,"scenario":"mgt/login","seed":"7","cards":["nd_00000000000000000000000001"],"heartbeat":{"source":"driver","timeout_s":15},"run_cap_s":600,"state":"cancelled","submitted_at":"2026-11-09T00:00:00.000Z","finished_at":"2026-11-09T00:01:00.000Z"}"#;
/// `ERR_CONCEALED_NOT_FOUND` as the console renders it: no `detail_code` (per SEAM-20 INV-ERR-06).
const CONCEALED: &str = "{\"type\":\"urn:nv-stx:problem:not_found\",\"title\":\"Not found\",\"status\":404,\
\"code\":\"not_found\",\"detail\":\"The resource does not exist.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `CON_ACTION_NOT_DELEGATED`: the session's `permitted_operations` lacks `runs`.
const NOT_DELEGATED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"CON_ACTION_NOT_DELEGATED\",\
\"detail\":\"The route is not delegable over the console channel or its action group is not in effect.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `CON_TARGET_MISMATCH`: a `--run-card` the session did not pin.
const TARGET_MISMATCH: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"CON_TARGET_MISMATCH\",\
\"detail\":\"The request targets another node.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `ERR_LIMIT_EXCEEDED`: the session already holds its 256 runs.
const LIMIT: &str = "{\"type\":\"urn:nv-stx:problem:limit_exceeded\",\"title\":\"Limit exceeded\",\
\"status\":400,\"code\":\"limit_exceeded\",\"detail_code\":\"ERR_LIMIT_EXCEEDED\",\
\"detail\":\"A documented limit was exceeded.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `ERR_OPERATION_NOT_CANCELLABLE` (`state_conflict`, 409): the run already finished.
const NOT_CANCELLABLE: &str = "{\"type\":\"urn:nv-stx:problem:state_conflict\",\"title\":\"State conflict\",\
\"status\":409,\"code\":\"state_conflict\",\"detail_code\":\"ERR_OPERATION_NOT_CANCELLABLE\",\
\"detail\":\"The operation cannot be cancelled.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// The smallest submit: a scenario and a seed.
const SUBMIT: [&str; 9] = [
    "console",
    "dev",
    "runs",
    "submit",
    DS,
    "--scenario",
    "mgt/login",
    "--seed",
    "7",
];
const LIST: [&str; 5] = ["console", "dev", "runs", "list", DS];
const SHOW: [&str; 6] = ["console", "dev", "runs", "show", DS, "1"];
const CANCEL: [&str; 6] = ["console", "dev", "runs", "cancel", DS, "1"];

/// The `i`-th card ID (1-based), all distinct and valid.
fn nd(i: u32) -> String {
    format!("nd_{i:026}")
}

/// The head and the body a request sent.
fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

/// `SUBMIT` with `extra` appended.
fn with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    SUBMIT
        .iter()
        .copied()
        .chain(extra.iter().copied())
        .collect()
}

/// `SUBMIT` with word `i` replaced by `s`.
fn replace(i: usize, s: &str) -> Vec<&str> {
    let mut v: Vec<&str> = SUBMIT.to_vec();
    v[i] = s;
    v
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

/// ALLOW: submit sends `POST /dev/v1/sessions/{ds}/runs` with the bearer and exactly the grammar's body, compared byte
/// for byte: the defaults (`heartbeat` `{"source":"driver"}` and nothing else optional), `--heartbeat session`, each
/// optional member alone, everything at once, every bound's two ends (seed 0 and `u64::MAX`, a 3- and a 128-byte
/// scenario, both timeouts at 1 and 1800, one and 16 cards), and the options before the session ID and in another
/// order; the 201's view is printed and the exit is 0.
#[test]
fn dev_runs_submit_sends_exactly_the_grammar_body() {
    let f = Fixture::new("runs-submit");
    let s128 = format!("{}/{}", "a".repeat(63), "z9._-".repeat(12) + "abcd");
    assert_eq!(s128.len(), 128);
    let max = u64::MAX.to_string();
    let cards16: Vec<String> = (1..=16).map(nd).collect();
    let mut sixteen: Vec<&str> = SUBMIT.to_vec();
    for c in &cards16 {
        sixteen.extend(["--run-card", c.as_str()]);
    }
    let cards16_json = cards16
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(",");
    let cases: Vec<(Vec<&str>, String)> = vec![
        (
            SUBMIT.to_vec(),
            r#"{"scenario":"mgt/login","seed":"7","heartbeat":{"source":"driver"}}"#.to_owned(),
        ),
        (
            with(&["--heartbeat", "session"]),
            r#"{"scenario":"mgt/login","seed":"7","heartbeat":{"source":"session"}}"#.to_owned(),
        ),
        (
            with(&["--heartbeat", "driver"]),
            r#"{"scenario":"mgt/login","seed":"7","heartbeat":{"source":"driver"}}"#.to_owned(),
        ),
        (
            with(&["--run-card", ND1]),
            format!(
                r#"{{"scenario":"mgt/login","seed":"7","cards":["{ND1}"],"heartbeat":{{"source":"driver"}}}}"#
            ),
        ),
        (
            with(&["--heartbeat-timeout", "1"]),
            r#"{"scenario":"mgt/login","seed":"7","heartbeat":{"source":"driver","timeout_s":1}}"#
                .to_owned(),
        ),
        (
            with(&["--run-cap", "1800"]),
            r#"{"scenario":"mgt/login","seed":"7","heartbeat":{"source":"driver"},"run_cap_s":1800}"#
                .to_owned(),
        ),
        (
            with(&[
                "--run-card",
                ND1,
                "--run-card",
                ND2,
                "--heartbeat",
                "session",
                "--heartbeat-timeout",
                "1800",
                "--run-cap",
                "1",
            ]),
            format!(
                r#"{{"scenario":"mgt/login","seed":"7","cards":["{ND1}","{ND2}"],"heartbeat":{{"source":"session","timeout_s":1800}},"run_cap_s":1}}"#
            ),
        ),
        (
            replace(8, "0"),
            r#"{"scenario":"mgt/login","seed":"0","heartbeat":{"source":"driver"}}"#.to_owned(),
        ),
        (
            replace(8, &max),
            format!(r#"{{"scenario":"mgt/login","seed":"{max}","heartbeat":{{"source":"driver"}}}}"#),
        ),
        (
            replace(6, "a/b"),
            r#"{"scenario":"a/b","seed":"7","heartbeat":{"source":"driver"}}"#.to_owned(),
        ),
        (
            replace(6, &s128),
            format!(r#"{{"scenario":"{s128}","seed":"7","heartbeat":{{"source":"driver"}}}}"#),
        ),
        (
            sixteen,
            format!(
                r#"{{"scenario":"mgt/login","seed":"7","cards":[{cards16_json}],"heartbeat":{{"source":"driver"}}}}"#
            ),
        ),
        (
            vec![
                "console",
                "dev",
                "runs",
                "submit",
                "--run-cap",
                "600",
                "--seed",
                "42",
                "--run-card",
                ND2,
                "--heartbeat-timeout",
                "15",
                "--scenario",
                "s3.put/big-object_1",
                "--run-card",
                ND1,
                DS,
            ],
            format!(
                r#"{{"scenario":"s3.put/big-object_1","seed":"42","cards":["{ND2}","{ND1}"],"heartbeat":{{"source":"driver","timeout_s":15}},"run_cap_s":600}}"#
            ),
        ),
    ];
    for (verb, want) in cases {
        let got = serve_script(&f.l, &f.cfg, vec![(201, VIEW)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{VIEW}\n"), "{verb:?}");
        assert_eq!(posted(&got.recv().unwrap(), PATH), want, "{verb:?}");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: list sends `GET /dev/v1/sessions/{ds}/runs` and show `GET …/runs/{seq}` (seq 1 and `u32::MAX`), each with
/// the bearer and no body; the 200 is printed, exit 0.
#[test]
fn dev_runs_list_and_show_get_the_runs() {
    let f = Fixture::new("runs-read");
    let max = u32::MAX.to_string();
    let show_max = ["console", "dev", "runs", "show", DS, &max];
    for (verb, path, answer) in [
        (&LIST[..], PATH.to_owned(), ITEMS),
        (&SHOW[..], format!("{PATH}/1"), VIEW),
        (&show_max[..], format!("{PATH}/{max}"), VIEW),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, answer)]);
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{answer}\n"), "{verb:?}");
        let (head, body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
            "{head}"
        );
        assert!(
            head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
            "{head}"
        );
        assert!(!head.contains("Content-Length"), "{head}");
        assert_eq!(body, "");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: cancel sends `POST /dev/v1/sessions/{ds}/runs/{seq}/cancel` with the bearer and the body `{}` (seq 1 and
/// `u32::MAX`); the console's cancelled record is printed, exit 0. A repeat cancel, which the console answers with the
/// same record, sends the same request and exits 0 with the same output.
#[test]
fn dev_runs_cancel_posts_and_a_repeat_answers_the_same_record() {
    let f = Fixture::new("runs-cancel");
    let max = u32::MAX.to_string();
    let cancel_max = ["console", "dev", "runs", "cancel", DS, &max];
    let got = serve_script(&f.l, &f.cfg, vec![(200, CANCELLED), (200, CANCELLED)]);
    let first = f.call(&f.pin, &CANCEL);
    let again = f.call(&f.pin, &CANCEL);
    for (code, out, err) in [&first, &again] {
        assert_eq!(*code, 0, "{err}");
        assert_eq!(*out, format!("{CANCELLED}\n"));
        assert!(!err.contains("may have cancelled"), "{err}");
        assert_eq!(
            posted(&got.recv().unwrap(), &format!("{PATH}/1/cancel")),
            "{}"
        );
    }
    assert_eq!(first, again, "a repeat cancel answers the same record");
    let got = serve_script(&f.l, &f.cfg, vec![(200, CANCELLED)]);
    let (code, _, err) = f.call(&f.pin, &cancel_max);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        posted(&got.recv().unwrap(), &format!("{PATH}/{max}/cancel")),
        "{}"
    );
    let _ = std::fs::remove_dir_all(&f.d);
}

/// One scripted refusal: why, the verb, the status and problem the console answers, the exit and a needle on stdout.
type Refusal<'a> = (&'a str, Vec<&'a str>, u16, &'static str, u8, &'a str);

/// DENY: what the console refuses never exits 0. A session without the `runs` operation is `CON_ACTION_NOT_DELEGATED`
/// (403, 4); a card the session did not pin is `CON_TARGET_MISMATCH` (403, 4); the 256-run cap is `ERR_LIMIT_EXCEEDED`
/// (2); cancelling a finished run is `ERR_OPERATION_NOT_CANCELLABLE` (409, 6); a missing session, another
/// administrator's session and a console that is not `pdk` answer the same concealed 404 (5) on all four verbs, an
/// expired or stopped session on submit and cancel, and a seq naming no run on show and cancel.
#[test]
fn dev_run_refusals_exit_by_their_problem() {
    let f = Fixture::new("runs-deny");
    let mut cases: Vec<Refusal<'_>> = vec![
        (
            "no runs operation",
            SUBMIT.to_vec(),
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (
            "a card the session did not pin",
            with(&["--run-card", ND2]),
            403,
            TARGET_MISMATCH,
            4,
            "CON_TARGET_MISMATCH",
        ),
        (
            "the session's 256 runs",
            SUBMIT.to_vec(),
            400,
            LIMIT,
            2,
            "ERR_LIMIT_EXCEEDED",
        ),
        (
            "a finished run",
            CANCEL.to_vec(),
            409,
            NOT_CANCELLABLE,
            6,
            "ERR_OPERATION_NOT_CANCELLABLE",
        ),
    ];
    for why in [
        "no such session",
        "another administrator's session",
        "a console that is not pdk",
    ] {
        for verb in [&SUBMIT[..], &LIST[..], &SHOW[..], &CANCEL[..]] {
            cases.push((why, verb.to_vec(), 404, CONCEALED, 5, "not_found"));
        }
    }
    for why in ["an expired session", "a stopped session"] {
        for verb in [&SUBMIT[..], &CANCEL[..]] {
            cases.push((why, verb.to_vec(), 404, CONCEALED, 5, "not_found"));
        }
    }
    for verb in [&SHOW[..], &CANCEL[..]] {
        cases.push((
            "a seq naming no run",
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

/// DENY: a submit or a cancel whose answer was lost after it went out is `outcome_unknown` (12), never 0 and never
/// "nothing done", and stderr says the run may have been submitted or cancelled and how to check; a lost list or show
/// is a read (13).
#[test]
fn a_lost_answer_to_a_run_submit_or_cancel_is_outcome_unknown() {
    let f = Fixture::new("runs-lost");
    let list_hint = format!("console dev runs list {DS}");
    let show_hint = format!("console dev runs show {DS} 1");
    for (verb, exit, may) in [
        (
            &SUBMIT[..],
            12,
            Some(("may have submitted the run", &list_hint)),
        ),
        (
            &CANCEL[..],
            12,
            Some(("may have cancelled the run", &show_hint)),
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

/// DENY: every value outside the grammar is a usage error (2) before any connection: the scenario forms (`s3/..`,
/// `s3/`, `/x`, `-a/b`, two slashes, 129 bytes, and the other refused bytes and parts), the seed forms (`-1`, `01`,
/// `1.5`, `18446744073709551616`, a sign, hex), both timeouts at 0 and 1801 and in other forms, 17 cards, a repeated
/// card, a card that is not an `nd_…` ID, a heartbeat that is neither `driver` nor `session`, and a value starting
/// with `-`; a session ID or seq outside its form; a missing scenario or seed.
#[test]
fn dev_run_values_are_checked_before_any_connection() {
    let f = Fixture::new("runs-values");
    let s129 = format!("{}/{}", "a".repeat(64), "b".repeat(64));
    assert_eq!(s129.len(), 129);
    let over_u64 = "18446744073709551616";
    assert!(over_u64.parse::<u64>().is_err());
    let cards17: Vec<String> = (1..=17).map(nd).collect();
    let mut seventeen: Vec<&str> = SUBMIT.to_vec();
    for c in &cards17 {
        seventeen.extend(["--run-card", c.as_str()]);
    }
    let over_u32 = (u64::from(u32::MAX) + 1).to_string();
    let mut bad: Vec<Vec<&str>> = vec![
        // scenarios: the brief's forms, then the other refused bytes and parts
        replace(6, "s3/.."),
        replace(6, "s3/"),
        replace(6, "/x"),
        replace(6, "-a/b"),
        replace(6, "a/b/c"),
        replace(6, "a//b"),
        replace(6, &s129),
        replace(6, "s3"),
        replace(6, "s3/.x"),
        replace(6, "s3/-x"),
        replace(6, ".s3/x"),
        replace(6, "S3/x"),
        replace(6, "s3/X"),
        replace(6, "s3/a b"),
        replace(6, "s3/a:b"),
        replace(6, "s3/a\\b"),
        replace(6, "s3/caf\u{e9}"),
        replace(6, "s3/x?y=1"),
        // seeds
        replace(8, "-1"),
        replace(8, "01"),
        replace(8, "00"),
        replace(8, "1.5"),
        replace(8, over_u64),
        replace(8, "+1"),
        replace(8, "0x1"),
        replace(8, "1e3"),
        replace(8, "seven"),
        replace(8, " 7"),
        // timeouts
        with(&["--heartbeat-timeout", "0"]),
        with(&["--heartbeat-timeout", "1801"]),
        with(&["--run-cap", "0"]),
        with(&["--run-cap", "1801"]),
        with(&["--heartbeat-timeout", "015"]),
        with(&["--run-cap", "-1"]),
        with(&["--run-cap", "1.5"]),
        with(&["--heartbeat-timeout", "4294967311"]),
        with(&["--run-cap", "10m"]),
        // cards: 17, repeated, not a node ID, another kind's ID
        seventeen,
        with(&["--run-card", ND1, "--run-card", ND1]),
        with(&["--run-card", ND1, "--run-card", ND2, "--run-card", ND1]),
        with(&["--run-card", "nd_x"]),
        with(&["--run-card", DS]),
        with(&["--run-card", "nd_00000000000000000000000000"]),
        // heartbeat sources
        with(&["--heartbeat", "Driver"]),
        with(&["--heartbeat", "card"]),
        with(&["--heartbeat", "driver,session"]),
        // a value starting with `-`, on every option
        replace(6, "--seed"),
        replace(8, "-7"),
        with(&["--run-card", "-nd_00000000000000000000000001"]),
        with(&["--heartbeat", "-driver"]),
        with(&["--heartbeat-timeout", "-15"]),
        with(&["--run-cap", "--heartbeat"]),
        // session IDs and missing parts
        replace(4, "ds_x"),
        replace(4, ND1),
        replace(4, "ds_00000000000000000000000001/builds"),
        replace(4, "../../v1/system/registered-devices"),
        SUBMIT[..4]
            .iter()
            .chain(SUBMIT[5..].iter())
            .copied()
            .collect(),
        vec!["console", "dev", "runs", "submit", DS, "--seed", "7"],
        vec![
            "console",
            "dev",
            "runs",
            "submit",
            DS,
            "--scenario",
            "mgt/login",
        ],
        vec!["console", "dev", "runs", "submit", DS],
        vec!["console", "dev", "runs", "list", "ds_x"],
        vec!["console", "dev", "runs", "list", ND1],
        vec!["console", "dev", "runs", "list"],
        vec!["console", "dev", "runs", "show", DS],
        vec!["console", "dev", "runs", "cancel", ND1, "1"],
        vec!["console", "dev", "runs", "cancel"],
    ];
    for verb in ["show", "cancel"] {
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
            "1/cancel",
            "1/",
            "1?x=1",
            "../1",
        ] {
            bad.push(vec!["console", "dev", "runs", verb, DS, n]);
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

/// DENY: each option given twice is a usage error (2) before any connection, except `--run-card` (whose repeats the
/// submit test sends); each option without its value is too.
#[test]
fn each_run_option_but_run_card_is_given_once() {
    let f = Fixture::new("runs-twice");
    let bad: Vec<Vec<&str>> = vec![
        with(&["--scenario", "mgt/login"]),
        with(&["--scenario", "mgt/other"]),
        with(&["--seed", "7"]),
        with(&["--seed", "8"]),
        with(&["--heartbeat", "driver", "--heartbeat", "driver"]),
        with(&["--heartbeat", "driver", "--heartbeat", "session"]),
        with(&["--heartbeat-timeout", "15", "--heartbeat-timeout", "15"]),
        with(&["--heartbeat-timeout", "15", "--heartbeat-timeout", "16"]),
        with(&["--run-cap", "600", "--run-cap", "600"]),
        with(&["--run-cap", "600", "--run-cap", "601"]),
        with(&["--scenario"]),
        with(&["--seed"]),
        with(&["--run-card"]),
        with(&["--heartbeat"]),
        with(&["--heartbeat-timeout"]),
        with(&["--run-cap"]),
        replace(6, ""),
        replace(8, ""),
        with(&["--run-card", ""]),
    ];
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: the six run options belong to `submit` only: on this command's other verbs, on every earlier `console dev`
/// verb and on the console verbs they are a usage error (2) before any connection; and `submit` refuses every other
/// verb's option the same way.
#[test]
fn run_options_and_other_verbs_options_are_refused_both_ways() {
    let f = Fixture::new("runs-cross");
    let hex64 = "0".repeat(64);
    let mut bad: Vec<Vec<&str>> = Vec::new();
    // the run options on the other verbs of this command and of the other commands
    let others: Vec<Vec<&str>> = vec![
        LIST.to_vec(),
        SHOW.to_vec(),
        CANCEL.to_vec(),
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
            "runs",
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
        vec!["console", "devices", "list"],
        vec!["console", "groups", "list"],
        vec!["console", "authorizations", "list"],
    ];
    let run_opts: [(&str, &str); 6] = [
        ("--scenario", "mgt/login"),
        ("--seed", "7"),
        ("--run-card", ND1),
        ("--heartbeat", "driver"),
        ("--heartbeat-timeout", "15"),
        ("--run-cap", "600"),
    ];
    // each refusal names the run option, so it is that option, not the rest of the verb, that is refused
    for o in &others {
        for (opt, v) in run_opts {
            let mut verb = o.clone();
            verb.extend([opt, v]);
            let (code, out, err) = f.call(&f.pin, &verb);
            assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
            assert!(err.contains(opt), "{verb:?}: {err}");
            assert!(out.is_empty(), "{verb:?}");
            assert!(no_connection(&f.l), "{verb:?} connected");
        }
    }
    // every other verb's option on submit
    for extra in [
        ["--card", ND1],
        ["--workspace", "ws1"],
        ["--operations", "runs"],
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
        vec!["console", "dev", "runs"],
        vec!["console", "dev", "runs", "delete", DS, "1"],
        vec!["console", "dev", "runs", "create", DS],
        vec!["console", "dev", "runs", "list", DS, "extra"],
        vec!["console", "dev", "runs", "show", DS, "1", "extra"],
        vec!["console", "dev", "runs", "cancel", DS, "1", "extra"],
        vec!["console", "dev", "run", "list", DS],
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
