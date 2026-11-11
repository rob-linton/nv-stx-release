//! `console dev os-actions …` (WP-D1-04) through the console harness of [`super`] (the in-process `console-tls-v1`
//! server that records every byte it is sent and answers what the test scripts, with the problem documents the real
//! `nv-stx-console` renders for the same refusals).
//!
//! - ALLOW: report sends exactly `{card, action, unit}` to `POST /dev/v1/sessions/{ds}/os-actions` and a 201 exits 0
//!   with the view printed; list sends `GET …/os-actions` with the bearer and no body.
//! - DENY: a card the session did not pin is `CON_TARGET_MISMATCH`, exit 4; a missing, expired or stopped session,
//!   another administrator's session (the router's owner rule) and a console that is not `pdk` are the concealed 404,
//!   exit 5; a lost answer to report is 12; every malformed argument is 2 with no connection.

use std::io::Read as _;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::{Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const ND1: &str = "nd_00000000000000000000000001";
const ND2: &str = "nd_00000000000000000000000002";
const DS: &str = "ds_00000000000000000000000001";
const PATH: &str = "/dev/v1/sessions/ds_00000000000000000000000001/os-actions";
const VIEW: &str = r#"{"session_id":"ds_00000000000000000000000001","seq":1,"card":"nd_00000000000000000000000001","action":"restart","unit":"nv-stx-agent.service","at":"2026-11-09T00:00:00.000Z","reconciled":false}"#;
const ITEMS: &str = r#"{"items":[{"session_id":"ds_00000000000000000000000001","seq":1,"card":"nd_00000000000000000000000001","action":"restart","unit":"nv-stx-agent.service","at":"2026-11-09T00:00:00.000Z","reconciled":false}]}"#;
/// `ERR_CONCEALED_NOT_FOUND` as the console renders it: no `detail_code` (per SEAM-20 INV-ERR-06).
const CONCEALED: &str = "{\"type\":\"urn:nv-stx:problem:not_found\",\"title\":\"Not found\",\"status\":404,\
\"code\":\"not_found\",\"detail\":\"The resource does not exist.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `CON_TARGET_MISMATCH`: the card is not one the session pinned (target confinement).
const TARGET_MISMATCH: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"CON_TARGET_MISMATCH\",\
\"detail\":\"The request targets another node.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

const REPORT: [&str; 11] = [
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
    "nv-stx-agent.service",
];
const LIST: [&str; 5] = ["console", "dev", "os-actions", "list", DS];

/// The head and the body a request sent.
fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap()
}

/// `REPORT` with word `i` replaced by `s`.
fn replace(i: usize, s: &str) -> Vec<&str> {
    let mut v: Vec<&str> = REPORT.to_vec();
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

/// ALLOW: report sends `POST /dev/v1/sessions/{ds}/os-actions` with the bearer and exactly the console's
/// `OsActionRequest` `{card, action, unit}`, for both actions and for units at the edges of `valid_unit` (every
/// allowed punctuation byte, 1 and 256 bytes); the 201's view is printed and the exit is 0.
#[test]
fn dev_os_actions_report_sends_the_exact_body_and_prints_the_view() {
    let f = Fixture::new("osa-report");
    let punct = "a:b_c.d@e\\x2df-g.service";
    let one = "x";
    let max = "u".repeat(256);
    let cases: Vec<(Vec<&str>, serde_json::Value)> = vec![
        (
            REPORT.to_vec(),
            serde_json::json!({"card": ND1, "action": "restart", "unit": "nv-stx-agent.service"}),
        ),
        (
            {
                let mut v = replace(8, "inspect");
                v[6] = ND2;
                v
            },
            serde_json::json!({"card": ND2, "action": "inspect", "unit": "nv-stx-agent.service"}),
        ),
        (
            replace(10, punct),
            serde_json::json!({"card": ND1, "action": "restart", "unit": punct}),
        ),
        (
            replace(10, one),
            serde_json::json!({"card": ND1, "action": "restart", "unit": one}),
        ),
        (
            replace(10, &max),
            serde_json::json!({"card": ND1, "action": "restart", "unit": max}),
        ),
        // the options in another order, before the session ID
        (
            vec![
                "console",
                "dev",
                "os-actions",
                "report",
                "--unit",
                "nv-stx-agent.service",
                "--action",
                "restart",
                "--card",
                ND1,
                DS,
            ],
            serde_json::json!({"card": ND1, "action": "restart", "unit": "nv-stx-agent.service"}),
        ),
    ];
    for (verb, want) in cases {
        let got = serve_script(&f.l, &f.cfg, vec![(201, VIEW)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{VIEW}\n"), "{verb:?}");
        let (head, body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with(&format!("POST {PATH} HTTP/1.1\r\n")),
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
        assert_eq!(json(&body), want, "{verb:?}");
        assert_eq!(
            json(&body).as_object().unwrap().len(),
            3,
            "exactly card, action and unit: {body}"
        );
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: list sends `GET /dev/v1/sessions/{ds}/os-actions` with the bearer and no body; the 200 is printed, exit 0.
#[test]
fn dev_os_actions_list_gets_the_sessions_records() {
    let f = Fixture::new("osa-list");
    assert_eq!(json(ITEMS)["items"][0], json(VIEW));
    let got = serve_script(&f.l, &f.cfg, vec![(200, ITEMS)]);
    let (code, out, err) = f.call(&f.pin, &LIST);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{ITEMS}\n"));
    let (head, body) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with(&format!("GET {PATH} HTTP/1.1\r\n")),
        "{head}"
    );
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
        "{head}"
    );
    assert!(!head.contains("Content-Length"), "{head}");
    assert_eq!(body, "");
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: what the console refuses never exits 0. A card the session did not pin is `CON_TARGET_MISMATCH` (4); a
/// missing, expired or stopped session, another administrator's session and a console that is not `pdk` all answer
/// the same concealed 404 (5) on report, and a missing or foreign session and a non-`pdk` console on list.
#[test]
fn dev_os_action_refusals_exit_by_their_problem() {
    let f = Fixture::new("osa-deny");
    for (verb, status, problem, exit, needle) in [
        // target confinement: ND2 is not one of the session's cards
        (
            replace(6, ND2),
            403,
            TARGET_MISMATCH,
            4,
            "CON_TARGET_MISMATCH",
        ),
        // no such session, an expired or stopped one, or another administrator's
        (REPORT.to_vec(), 404, CONCEALED, 5, "not_found"),
        // no such session or another administrator's
        (LIST.to_vec(), 404, CONCEALED, 5, "not_found"),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(status, problem)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, exit, "{verb:?}: {err}");
        assert!(err.contains(&format!("HTTP {status}")), "{err}");
        assert!(out.contains(needle), "{out}");
        assert!(!got.recv().unwrap().is_empty(), "the request went out");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a report whose answer was lost after the request went out is `outcome_unknown` (12), never 0 and never
/// "nothing done", and stderr says the action may have been recorded; a lost list is a read (13).
#[test]
fn a_lost_answer_to_report_is_outcome_unknown() {
    let f = Fixture::new("osa-lost");
    for (verb, exit, may) in [(&REPORT[..], 12, true), (&LIST[..], 13, false)] {
        let got = serve_and_drop(&f.l, &f.cfg);
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, exit, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(err.contains("no response"), "{err}");
        assert_eq!(
            err.contains("may have recorded the OS action"),
            may,
            "{err}"
        );
        assert!(!got.recv().unwrap().is_empty(), "the request went out");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a session ID or card that is not an ID (or could reshape the path or the body), an unknown action, a unit
/// outside `valid_unit`, a missing or repeated option, the report options on any other verb, and other verbs' options
/// on these are usage errors (2) before any connection.
#[test]
fn dev_os_action_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("osa-opts");
    let unit257 = "u".repeat(257);
    /// `REPORT` without the option at word `i` and its value.
    fn without(i: usize) -> Vec<&'static str> {
        REPORT
            .iter()
            .enumerate()
            .filter(|(n, _)| *n != i && *n != i + 1)
            .map(|(_, w)| *w)
            .collect()
    }
    /// `REPORT` with `extra` appended.
    fn with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
        REPORT
            .iter()
            .copied()
            .chain(extra.iter().copied())
            .collect()
    }
    let bad: Vec<Vec<&str>> = vec![
        // session IDs: not an ID, a path, a reshaped path or query, another kind's ID, missing
        replace(4, "ds_x"),
        replace(4, "../../v1/system/registered-devices"),
        replace(4, "ds_00000000000000000000000001/builds"),
        replace(4, "ds_00000000000000000000000001?x=1"),
        replace(4, ND1),
        vec!["console", "dev", "os-actions", "list", "ds_x"],
        vec![
            "console",
            "dev",
            "os-actions",
            "list",
            "ds_00000000000000000000000001/../builds",
        ],
        vec!["console", "dev", "os-actions", "list", ND1],
        vec!["console", "dev", "os-actions", "list"],
        REPORT[..4]
            .iter()
            .copied()
            .chain(REPORT[5..].iter().copied())
            .collect(),
        // cards: not an ID, a path, a query, a session ID
        replace(6, "nd_x"),
        replace(6, "../registered-devices"),
        replace(6, "nd_00000000000000000000000001?x=1"),
        replace(6, DS),
        // actions: unknown, case, empty
        replace(8, "stop"),
        replace(8, "Restart"),
        replace(8, "inspect,restart"),
        replace(8, ""),
        // units: empty, 257 bytes, a slash, a space, a semicolon, a quote, a control byte, non-ASCII
        replace(10, ""),
        replace(10, &unit257),
        replace(10, "a/b.service"),
        replace(10, "a b.service"),
        replace(10, "a;b.service"),
        replace(10, "a\"b"),
        replace(10, "a\tb"),
        replace(10, "a\u{e9}.service"),
        // missing options, an option given twice, an option without its value
        without(5),
        without(7),
        without(9),
        with(&["--card", ND1]),
        with(&["--action", "inspect"]),
        with(&["--unit", "x.service"]),
        REPORT[..10].to_vec(),
        // the report options on another verb
        vec!["console", "dev", "os-actions", "list", DS, "--card", ND1],
        vec![
            "console",
            "dev",
            "os-actions",
            "list",
            DS,
            "--unit",
            "x.service",
        ],
        vec!["console", "devices", "list", "--action", "inspect"],
        vec!["console", "groups", "list", "--card", ND1],
        vec!["console", "authorizations", "list", "--unit", "x.service"],
        // other verbs' options on these, and no or an unknown verb or an extra word
        with(&["--if-match", "1"]),
        with(&["--reason", "x"]),
        with(&["--user-code", "ABCD"]),
        with(&["--fingerprint", "nvfp1:x"]),
        // the `console dev` verbs share one option list: `dev sessions create`'s own options are refused on report,
        // and report's on `dev sessions create` (whose `--card` is shared and stays its own)
        with(&["--workspace", "ws1"]),
        with(&["--operations", "builds"]),
        with(&["--ttl", "600"]),
        with(&["--endpoint-allow", "e"]),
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
            "builds",
            "--action",
            "inspect",
        ],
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
            "builds",
            "--unit",
            "x.service",
        ],
        vec!["console", "dev", "sessions", "list", "--card", ND1],
        vec!["console", "dev", "os-actions"],
        vec!["console", "dev", "os-actions", "reconcile", DS],
        vec!["console", "dev", "os-actions", "list", DS, "extra"],
        with(&["extra"]),
    ];
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
