//! `console dev sessions …` (WP-D1-04) through the console harness of [`super`] (the in-process `console-tls-v1`
//! server that records every byte it is sent and answers what the test scripts, with the problem documents the real
//! `nv-stx-console` renders for the same refusals).
//!
//! - ALLOW: create sends exactly `{cards, workspace, permitted_operations, external_test_endpoints, ttl_s}` and a 201
//!   exits 0 with the view printed; list, show and stop send their routes and the bearer.
//! - DENY: stop by another administrator is the concealed 404 (the router's owner rule), exit 5; a card without `dev`
//!   is `CON_ACTION_NOT_DELEGATED`, exit 4; an unknown card or session, and a console that is not `pdk`, are the
//!   concealed 404, exit 5; a lost answer to create or stop is 12; every malformed argument is 2 with no connection.
//! - SEAM-06 test-clock slice (c): `test-clock get` reads the card's script; `test-clock set --file` sends the file's
//!   checked script by `PUT`; a file out of its bound or form is 2 with no connection, a lost set 12.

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
const VIEW: &str = r#"{"session_id":"ds_00000000000000000000000001","cards":["nd_00000000000000000000000001"],"development_epochs":[],"workspace":"ws-lab-1","permitted_operations":["builds"],"external_test_endpoints":[],"state":"created","created_at":"2026-11-09T00:00:00.000Z","expires_at":"2026-11-09T08:00:00.000Z"}"#;
const ITEMS: &str = r#"{"items":[{"session_id":"ds_00000000000000000000000001","cards":["nd_00000000000000000000000001"],"development_epochs":[],"workspace":"ws-lab-1","permitted_operations":["builds"],"external_test_endpoints":[],"state":"created","created_at":"2026-11-09T00:00:00.000Z","expires_at":"2026-11-09T08:00:00.000Z"}]}"#;
const STOPPED: &str = r#"{"session_id":"ds_00000000000000000000000001","cards":["nd_00000000000000000000000001"],"development_epochs":[],"workspace":"ws-lab-1","permitted_operations":["builds"],"external_test_endpoints":[],"state":"stopped","created_at":"2026-11-09T00:00:00.000Z","expires_at":"2026-11-09T08:00:00.000Z"}"#;
/// A `D/readiness` answer: one card with a live development channel.
const READINESS: &str = r#"{"session_id":"ds_00000000000000000000000001","cards":[{"node_id":"nd_00000000000000000000000001","core_installed":"ready","card_registered":"ready","development_enabled":"ready","development_channel_authenticated":"ready","data_stack_ready":"not_ready","loaded_core":null}]}"#;
/// A `D/cards/{nd}/capabilities` answer (the console's `CapabilitiesView`).
const CAPABILITIES: &str =
    r#"{"ops":["dev.capabilities.get","dev.state.snapshot"],"debug":[1,2],"faults":["io.write"]}"#;
/// A `D/cards/{nd}/state` answer (the console's `StateView`).
const CARD_STATE: &str = r#"{"binding_generation":"3","credential_generation":"1","delegation_revision":"2","key_epoch":"1","mode":"development","development_epoch":"7","journal_high_seq":"41","loaded_core":null}"#;
/// A `D/cards/{nd}/processes` answer (the console's `ProcessesView`): one running provider, one not installed.
const CARD_PROCESSES: &str = r#"{"processes":[{"instance":"cp-005","state":"not_installed","running_release":null,"up_for_s":null},{"instance":"cp-023","state":"running","running_release":"sha256:abababababababababababababababababababababababababababababababab","up_for_s":"90"}]}"#;
/// A `GET D/cards/{nd}/dumps` answer (the console's `DumpsView`): one capture.
const CARD_DUMPS: &str = r#"{"dumps":[{"capture_id":"cp_00000000000000000000000001","installation_id":"in_00000000000000000000000001","instance":"cp-023","size":"4096","truncated_bytes":"0","unreadable_segments":"2","development_epoch":"7"}],"omitted":"0"}"#;
/// A `POST D/cards/{nd}/dumps` answer (the console's `DumpCapturedView`).
const DUMP_CAPTURED: &str = r#"{"capture_id":"cp_00000000000000000000000001","size":"4096","sha256":"e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3","truncated_bytes":"0"}"#;
/// An installation ID for `dumps capture`.
const IN1: &str = "in_00000000000000000000000001";
/// A `D/reset` answer: the next workspace generation, the card side pending.
const RESET: &str = r#"{"session_id":"ds_00000000000000000000000001","cards":["nd_00000000000000000000000001"],"development_epochs":[],"workspace":"ws-lab-1","workspace_generation":"2","workspace_reset":{"kind":"reset","requested_at":"2026-11-09T01:00:00.000Z","card_state":"pending"},"permitted_operations":["builds"],"external_test_endpoints":[],"state":"active","created_at":"2026-11-09T00:00:00.000Z","expires_at":"2026-11-09T08:00:00.000Z"}"#;
/// `ERR_CONCEALED_NOT_FOUND` as the console renders it: no `detail_code` (SEAM-20 INV-ERR-06).
const CONCEALED: &str = "{\"type\":\"urn:nv-stx:problem:not_found\",\"title\":\"Not found\",\"status\":404,\
\"code\":\"not_found\",\"detail\":\"The resource does not exist.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `CON_ACTION_NOT_DELEGATED`: the card's binding does not delegate `dev`.
const NOT_DELEGATED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"CON_ACTION_NOT_DELEGATED\",\
\"detail\":\"The action group is not delegated.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// The head and the body a request sent.
fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap()
}

const CREATE: [&str; 10] = [
    "console",
    "dev",
    "sessions",
    "create",
    "--card",
    ND1,
    "--workspace",
    "ws-lab-1",
    "--operations",
    "builds",
];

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

/// ALLOW: create sends `POST /dev/v1/sessions` with the bearer and exactly the console's `CreateRequest` (`ttl_s` only
/// when `--ttl` is given, the cards in canonical form and in order); the 201's view is printed and the exit is 0.
#[test]
fn dev_sessions_create_sends_the_exact_body_and_prints_the_view() {
    let f = Fixture::new("ds-create");
    let mut full: Vec<&str> = CREATE.to_vec();
    full.extend([
        "--card",
        ND2,
        "--endpoint-allow",
        "https://test.example:9000/x",
        "--endpoint-allow",
        "10.0.0.1:443",
        "--ttl",
        "3600",
    ]);
    let cases = [
        (
            full,
            serde_json::json!({
                "cards": [ND1, ND2],
                "workspace": "ws-lab-1",
                "permitted_operations": ["builds"],
                "external_test_endpoints": ["https://test.example:9000/x", "10.0.0.1:443"],
                "ttl_s": 3600,
            }),
        ),
        (
            {
                let mut v = CREATE.to_vec();
                v[9] = "builds,artifacts,dev.capabilities.get";
                v
            },
            serde_json::json!({
                "cards": [ND1],
                "workspace": "ws-lab-1",
                "permitted_operations": ["builds", "artifacts", "dev.capabilities.get"],
                "external_test_endpoints": [],
            }),
        ),
    ];
    let hk = format!("SHA256:{}", "Ab1+/".repeat(8) + "xyz");
    // S2.12: a one-card session's scope leaves the card to the console; a two-card one names it
    let mut one_card = CREATE.to_vec();
    one_card.extend([
        "--ssh-recovery-host-key",
        hk.as_str(),
        "--ssh-recovery-account",
        "ubuntu",
        "--ssh-recovery-actions",
        "inspect",
    ]);
    let mut two_cards = CREATE.to_vec();
    two_cards.extend([
        "--card",
        ND2,
        "--ssh-recovery-card",
        ND2,
        "--ssh-recovery-actions",
        "restart,inspect",
        "--ssh-recovery-account",
        "_nvstx-ops",
        "--ssh-recovery-host-key",
        hk.as_str(),
    ]);
    let cases = cases.into_iter().chain([
        (
            one_card,
            serde_json::json!({
                "cards": [ND1],
                "workspace": "ws-lab-1",
                "permitted_operations": ["builds"],
                "external_test_endpoints": [],
                "ssh_recovery": {"host_key_sha256": hk, "account": "ubuntu", "actions": ["inspect"]},
            }),
        ),
        (
            two_cards,
            serde_json::json!({
                "cards": [ND1, ND2],
                "workspace": "ws-lab-1",
                "permitted_operations": ["builds"],
                "external_test_endpoints": [],
                "ssh_recovery": {"card": ND2, "host_key_sha256": hk, "account": "_nvstx-ops",
                    "actions": ["restart", "inspect"]},
            }),
        ),
    ]);
    for (verb, want) in cases {
        let got = serve_script(&f.l, &f.cfg, vec![(201, VIEW)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{VIEW}\n"), "{verb:?}");
        let (head, body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with("POST /dev/v1/sessions HTTP/1.1\r\n"),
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
        assert_eq!(json(&body), want, "{verb:?}");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: list, show and stop (by the session's creator) send their routes with the bearer; stop's body is the `{}`
/// the console takes; each 200 is printed and exits 0.
#[test]
fn dev_sessions_list_show_and_stop_send_their_routes() {
    let f = Fixture::new("ds-verbs");
    assert_eq!(json(ITEMS)["items"][0], json(VIEW));
    for (verb, line, body, answer) in [
        (
            vec!["console", "dev", "sessions", "list"],
            "GET /dev/v1/sessions HTTP/1.1".to_owned(),
            "",
            ITEMS,
        ),
        (
            vec!["console", "dev", "sessions", "show", DS],
            format!("GET /dev/v1/sessions/{DS} HTTP/1.1"),
            "",
            VIEW,
        ),
        (
            vec!["console", "dev", "sessions", "start", DS],
            format!("POST /dev/v1/sessions/{DS}/start HTTP/1.1"),
            "{}",
            VIEW,
        ),
        (
            vec!["console", "dev", "sessions", "stop", DS],
            format!("POST /dev/v1/sessions/{DS}/stop HTTP/1.1"),
            "{}",
            STOPPED,
        ),
        (
            vec!["console", "dev", "sessions", "readiness", DS],
            format!("GET /dev/v1/sessions/{DS}/readiness HTTP/1.1"),
            "",
            READINESS,
        ),
        (
            vec!["console", "dev", "sessions", "capabilities", DS, ND1],
            format!("GET /dev/v1/sessions/{DS}/cards/{ND1}/capabilities HTTP/1.1"),
            "",
            CAPABILITIES,
        ),
        (
            vec!["console", "dev", "sessions", "state", DS, ND2],
            format!("GET /dev/v1/sessions/{DS}/cards/{ND2}/state HTTP/1.1"),
            "",
            CARD_STATE,
        ),
        (
            vec!["console", "dev", "sessions", "processes", DS, ND2],
            format!("GET /dev/v1/sessions/{DS}/cards/{ND2}/processes HTTP/1.1"),
            "",
            CARD_PROCESSES,
        ),
        (
            vec!["console", "dev", "sessions", "dumps", "list", DS, ND2],
            format!("GET /dev/v1/sessions/{DS}/cards/{ND2}/dumps HTTP/1.1"),
            "",
            CARD_DUMPS,
        ),
        (
            vec!["console", "dev", "sessions", "reset", DS],
            format!("POST /dev/v1/sessions/{DS}/reset HTTP/1.1"),
            "{}",
            RESET,
        ),
        (
            vec!["console", "dev", "sessions", "reseed", DS],
            format!("POST /dev/v1/sessions/{DS}/reseed HTTP/1.1"),
            "{}",
            RESET,
        ),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, answer)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{answer}\n"), "{verb:?}");
        let (head, sent_body) = sent(&got.recv().unwrap());
        assert!(head.starts_with(&line), "{head}");
        assert!(
            head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
            "{head}"
        );
        assert_eq!(sent_body, body, "{verb:?}");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// S2.11 slice 2, ALLOW: `dumps capture <ds> <nd> --installation <in_…>` sends
/// `POST /dev/v1/sessions/{ds}/cards/{nd}/dumps` with the bearer, a JSON content type and exactly
/// `{"installation_id": "<in_…>"}`, whether the option comes before or after the IDs; the 200's view is printed and the
/// exit is 0.
#[test]
fn dev_sessions_dumps_capture_sends_the_exact_body_and_prints_the_capture() {
    let f = Fixture::new("ds-dump-capture");
    for verb in [
        vec![
            "console",
            "dev",
            "sessions",
            "dumps",
            "capture",
            DS,
            ND1,
            "--installation",
            IN1,
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "dumps",
            "capture",
            "--installation",
            IN1,
            DS,
            ND1,
        ],
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, DUMP_CAPTURED)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{DUMP_CAPTURED}\n"), "{verb:?}");
        let (head, body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with(&format!(
                "POST /dev/v1/sessions/{DS}/cards/{ND1}/dumps HTTP/1.1\r\n"
            )),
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
        assert_eq!(
            json(&body),
            serde_json::json!({"installation_id": IN1}),
            "{verb:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// S2.11 slice 3, ALLOW: `profiles start <ds> <nd> --installation <in_…> --seconds <s> [--hz <hz>]` sends
/// `POST /dev/v1/sessions/{ds}/cards/{nd}/profiles` with exactly `{installation_id, seconds, hz}` (hz 99 when absent),
/// the options in any order; the 200's view is printed and the exit is 0.
#[test]
fn dev_sessions_profiles_start_sends_the_exact_body_and_prints_the_profile() {
    const STARTED: &str = r#"{"capture_id":"cp_00000000000000000000000001","size":"4096","sha256":"e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3","seconds":"2","hz":"99"}"#;
    let f = Fixture::new("ds-profile-start");
    for (verb, hz) in [
        (
            vec![
                "console",
                "dev",
                "sessions",
                "profiles",
                "start",
                DS,
                ND1,
                "--installation",
                IN1,
                "--seconds",
                "2",
            ],
            99,
        ),
        (
            vec![
                "console",
                "dev",
                "sessions",
                "profiles",
                "start",
                "--hz",
                "999",
                "--seconds",
                "5",
                DS,
                ND1,
                "--installation",
                IN1,
            ],
            999,
        ),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, STARTED)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{STARTED}\n"), "{verb:?}");
        let (head, body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with(&format!(
                "POST /dev/v1/sessions/{DS}/cards/{ND1}/profiles HTTP/1.1\r\n"
            )),
            "{head}"
        );
        let seconds = if hz == 99 { 2 } else { 5 };
        assert_eq!(
            json(&body),
            serde_json::json!({"installation_id": IN1, "seconds": seconds, "hz": hz}),
            "{verb:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: what the console refuses never exits 0. Stop by another administrator is the router's owner rule, the
/// concealed 404 (exit 5), the same answer as an unknown session; a card whose binding lacks `dev` is
/// `CON_ACTION_NOT_DELEGATED` (4); a card the console has not registered is the concealed 404 (5); a console that is
/// not `pdk` answers every `/dev/v1` route with the concealed 404 (5).
#[test]
fn dev_session_refusals_exit_by_their_problem() {
    let f = Fixture::new("ds-deny");
    let stop = ["console", "dev", "sessions", "stop", DS];
    let show = ["console", "dev", "sessions", "show", DS];
    let list = ["console", "dev", "sessions", "list"];
    let start = ["console", "dev", "sessions", "start", DS];
    let caps = ["console", "dev", "sessions", "capabilities", DS, ND1];
    let state = ["console", "dev", "sessions", "state", DS, ND1];
    let processes = ["console", "dev", "sessions", "processes", DS, ND1];
    let dumps = ["console", "dev", "sessions", "dumps", "list", DS, ND1];
    let capture = [
        "console",
        "dev",
        "sessions",
        "dumps",
        "capture",
        DS,
        ND1,
        "--installation",
        IN1,
    ];
    for (verb, status, problem, exit, needle) in [
        // a card read of another administrator's session, or one not active or not pinning the card
        (&caps[..], 404, CONCEALED, 5, "not_found"),
        (&state[..], 404, CONCEALED, 5, "not_found"),
        (&processes[..], 404, CONCEALED, 5, "not_found"),
        (&dumps[..], 404, CONCEALED, 5, "not_found"),
        (&capture[..], 404, CONCEALED, 5, "not_found"),
        // the card's own refusal passes through
        (
            &state[..],
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (
            &processes[..],
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (
            &dumps[..],
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (
            &capture[..],
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (&stop[..], 404, CONCEALED, 5, "not_found"),
        // a start whose card no longer delegates `dev` refuses the whole start
        (
            &start[..],
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (&start[..], 404, CONCEALED, 5, "not_found"),
        (&show[..], 404, CONCEALED, 5, "not_found"),
        (
            &CREATE[..],
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (&CREATE[..], 404, CONCEALED, 5, "not_found"),
        (&list[..], 404, CONCEALED, 5, "not_found"),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(status, problem)]);
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, exit, "{verb:?}: {err}");
        assert!(err.contains(&format!("HTTP {status}")), "{err}");
        assert!(out.contains(needle), "{out}");
        let _ = got.recv().unwrap();
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a create or a stop whose answer was lost after the request went out is `outcome_unknown` (12), never 0 and
/// never "nothing done", and stderr says the session may have been created or stopped; a lost list is a read (13).
#[test]
fn a_lost_answer_to_create_or_stop_is_outcome_unknown() {
    let f = Fixture::new("ds-lost");
    for (verb, exit, what) in [
        (&CREATE[..], 12, Some("may have created the session")),
        (
            &["console", "dev", "sessions", "start", DS][..],
            12,
            Some("may have started the session"),
        ),
        (
            &["console", "dev", "sessions", "stop", DS][..],
            12,
            Some("may have stopped the session"),
        ),
        (
            &["console", "dev", "sessions", "reset", DS][..],
            12,
            Some("may have recorded a workspace reset"),
        ),
        (
            &["console", "dev", "sessions", "reseed", DS][..],
            12,
            Some("may have recorded a workspace reseed"),
        ),
        (&["console", "dev", "sessions", "list"][..], 13, None),
        (
            &["console", "dev", "sessions", "capabilities", DS, ND1][..],
            13,
            None,
        ),
        (
            &["console", "dev", "sessions", "state", DS, ND1][..],
            13,
            None,
        ),
        (
            &["console", "dev", "sessions", "processes", DS, ND1][..],
            13,
            None,
        ),
        (
            &["console", "dev", "sessions", "dumps", "list", DS, ND1][..],
            13,
            None,
        ),
        // a capture is a write: the card may have written the dump
        (
            &[
                "console",
                "dev",
                "sessions",
                "dumps",
                "capture",
                DS,
                ND1,
                "--installation",
                IN1,
            ][..],
            12,
            Some("may have written the dump"),
        ),
    ] {
        let got = serve_and_drop(&f.l, &f.cfg);
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, exit, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(err.contains("no response"), "{err}");
        match what {
            Some(w) => assert!(err.contains(w), "{err}"),
            None => assert!(!err.contains("may have"), "{err}"),
        }
        assert!(!got.recv().unwrap().is_empty(), "the request went out");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: every argument outside the console's bounds and forms, an ID that could reshape the path, and the create
/// options on any other verb are usage errors (2) before any connection.
#[test]
fn dev_session_arguments_are_checked_before_any_connection() {
    /// `CREATE` with `extra` appended.
    fn with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
        CREATE
            .iter()
            .copied()
            .chain(extra.iter().copied())
            .collect()
    }
    fn prof<'a>(extra: &[&'a str]) -> Vec<&'a str> {
        ["console", "dev", "sessions", "profiles", "start", DS, ND1]
            .into_iter()
            .chain(extra.iter().copied())
            .collect()
    }
    /// `CREATE` with word `i` replaced by `s`.
    fn replace(i: usize, s: &str) -> Vec<&str> {
        let mut v: Vec<&str> = CREATE.to_vec();
        v[i] = s;
        v
    }
    let f = Fixture::new("ds-opts");
    let hk = format!("SHA256:{}", "Ab1+/".repeat(8) + "xyz");
    let hk_padded = format!("{hk}=");
    let acct33 = "a".repeat(33);
    /// `CREATE` with a valid one-card ssh recovery scope (host key `hk`), its option `k` given the value `v`
    /// instead, or `k v` appended when `k` is not one of the scope's three.
    fn rc<'a>(hk: &'a str, k: &'a str, v: &'a str) -> Vec<&'a str> {
        let mut out = CREATE.to_vec();
        let mut hit = false;
        for (f, d) in [
            ("--ssh-recovery-host-key", hk),
            ("--ssh-recovery-account", "ubuntu"),
            ("--ssh-recovery-actions", "inspect"),
        ] {
            hit |= f == k;
            out.extend([f, if f == k { v } else { d }]);
        }
        if !hit {
            out.extend([k, v]);
        }
        out
    }
    // the valid scope itself is accepted by the parser (it is the ALLOW case of the create test)
    assert!(
        super::super::dev_sessions::parse(&["create"], &{
            let v = rc(&hk, "--ssh-recovery-actions", "inspect");
            v[4..].chunks(2).map(|p| (p[0], p[1])).collect::<Vec<_>>()
        })
        .is_ok()
    );
    let seventeen: Vec<String> = (1..=17).map(|n| format!("nd_{n:026}")).collect();
    let mut too_many_cards: Vec<&str> = CREATE[..4].to_vec();
    for c in &seventeen {
        too_many_cards.extend(["--card", c.as_str()]);
    }
    too_many_cards.extend(["--workspace", "ws", "--operations", "builds"]);
    let ops65 = vec!["op"; 65].join(",");
    let ws65 = "w".repeat(65);
    let ep257 = "e".repeat(257);
    let mut too_many_endpoints = CREATE.to_vec();
    for _ in 0..17 {
        too_many_endpoints.extend(["--endpoint-allow", "h:1"]);
    }
    let bad: Vec<Vec<&str>> = vec![
        // cards: none, not an ID, a path, a duplicate, 17
        vec![
            "console",
            "dev",
            "sessions",
            "create",
            "--workspace",
            "ws",
            "--operations",
            "builds",
        ],
        replace(5, "nd_x"),
        replace(5, "../registered-devices"),
        replace(5, "nd_00000000000000000000000001?x=1"),
        with(&["--card", ND1]),
        too_many_cards,
        // workspace: missing, capitals, a space, 65 bytes, twice
        CREATE
            .iter()
            .take(6)
            .copied()
            .chain(["--operations", "builds"])
            .collect(),
        replace(7, "WS"),
        replace(7, "ws lab"),
        replace(7, &ws65),
        with(&["--workspace", "ws-2"]),
        // operations: missing, a capital, an empty name, 65 of them
        CREATE.iter().take(8).copied().collect(),
        replace(9, "Builds"),
        replace(9, "builds,,artifacts"),
        replace(9, &ops65),
        // endpoints: too long, a space, a control byte, empty, 17
        with(&["--endpoint-allow", &ep257]),
        with(&["--endpoint-allow", "a b"]),
        with(&["--endpoint-allow", "a\tb"]),
        with(&["--endpoint-allow", ""]),
        too_many_endpoints,
        // ttl: below and above the range, a sign, not a number, twice
        with(&["--ttl", "59"]),
        with(&["--ttl", "86401"]),
        with(&["--ttl", "+60"]),
        with(&["--ttl", "1h"]),
        with(&["--ttl", "60", "--ttl", "60"]),
        // ssh recovery (S2.12): a scope missing its host key, account or actions; a host key not in OpenSSH's
        // SHA-256 form; an account that is not a login name; an unknown, repeated or empty action; a card outside the
        // session or not an ID; no card in a two-card session; an option twice
        with(&[
            "--ssh-recovery-account",
            "ubuntu",
            "--ssh-recovery-actions",
            "inspect",
        ]),
        with(&[
            "--ssh-recovery-host-key",
            &hk,
            "--ssh-recovery-actions",
            "inspect",
        ]),
        with(&[
            "--ssh-recovery-host-key",
            &hk,
            "--ssh-recovery-account",
            "ubuntu",
        ]),
        with(&["--ssh-recovery-card", ND1]),
        rc(&hk, "--ssh-recovery-host-key", "MD5:aa:bb:cc"),
        rc(&hk, "--ssh-recovery-host-key", "SHA256:abc"),
        rc(&hk, "--ssh-recovery-host-key", &hk_padded),
        rc(&hk, "--ssh-recovery-account", "ubuntu;id"),
        rc(&hk, "--ssh-recovery-account", "Ubuntu"),
        rc(&hk, "--ssh-recovery-account", &acct33),
        rc(&hk, "--ssh-recovery-actions", "shell"),
        rc(&hk, "--ssh-recovery-actions", "inspect,inspect"),
        rc(&hk, "--ssh-recovery-actions", "inspect,"),
        rc(&hk, "--ssh-recovery-card", ND2),
        rc(&hk, "--ssh-recovery-card", "bf3"),
        rc(&hk, "--card", ND2),
        rc(&hk, "--ssh-recovery-host-key", &hk)
            .into_iter()
            .chain(["--ssh-recovery-host-key", hk.as_str()])
            .collect(),
        vec![
            "console",
            "dev",
            "sessions",
            "show",
            DS,
            "--ssh-recovery-account",
            "ubuntu",
        ],
        // session IDs: not an ID, a path, a reshaped path or query
        vec!["console", "dev", "sessions", "show", "ds_x"],
        vec![
            "console",
            "dev",
            "sessions",
            "show",
            "../../v1/system/registered-devices",
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "stop",
            "ds_00000000000000000000000001/builds",
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "stop",
            "ds_00000000000000000000000001?x=1",
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "reset",
            "ds_00000000000000000000000001/stop",
        ],
        vec!["console", "dev", "sessions", "reseed", ND1],
        vec![
            "console",
            "dev",
            "sessions",
            "readiness",
            "ds_00000000000000000000000001/stop",
        ],
        vec!["console", "dev", "sessions", "reset"],
        vec!["console", "dev", "sessions", "show", ND1],
        // card reads: no card, the IDs swapped, a card that is not an ID or reshapes the path, an extra word
        vec!["console", "dev", "sessions", "capabilities", DS],
        vec!["console", "dev", "sessions", "state", ND1, DS],
        vec!["console", "dev", "sessions", "state", DS, "nd_x"],
        vec![
            "console",
            "dev",
            "sessions",
            "capabilities",
            DS,
            "nd_00000000000000000000000001/state",
        ],
        vec!["console", "dev", "sessions", "state", DS, "../cards"],
        vec!["console", "dev", "sessions", "state", DS, ND1, "x"],
        vec!["console", "dev", "sessions", "processes", DS],
        vec!["console", "dev", "sessions", "processes", ND1, DS],
        vec!["console", "dev", "sessions", "processes", DS, "../cards"],
        vec!["console", "dev", "sessions", "processes", DS, ND1, "x"],
        vec![
            "console",
            "dev",
            "sessions",
            "capabilities",
            "ds_00000000000000000000000001/cards",
            ND1,
        ],
        vec![
            "console", "dev", "sessions", "state", DS, ND1, "--card", ND2,
        ],
        // dumps (S2.11 slice 2): a list without its card or with an extra word, IDs swapped or reshaping the path; a
        // capture without --installation, with it twice, with an ID that is not an installation ID (another kind, not
        // an ID, empty), with another verb's option, a bad session or card, an extra word; --installation on a list
        vec!["console", "dev", "sessions", "dumps", "list", DS],
        vec!["console", "dev", "sessions", "dumps", "list", DS, ND1, "x"],
        vec!["console", "dev", "sessions", "dumps", "list", ND1, DS],
        vec![
            "console", "dev", "sessions", "dumps", "list", DS, "../cards",
        ],
        vec!["console", "dev", "sessions", "dumps", DS, ND1],
        vec!["console", "dev", "sessions", "dumps", "capture", DS, ND1],
        vec![
            "console",
            "dev",
            "sessions",
            "dumps",
            "capture",
            DS,
            ND1,
            "--installation",
            IN1,
            "--installation",
            IN1,
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "dumps",
            "capture",
            DS,
            ND1,
            "--installation",
            ND2,
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "dumps",
            "capture",
            DS,
            ND1,
            "--installation",
            "in_x",
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "dumps",
            "capture",
            DS,
            ND1,
            "--installation",
            "",
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "dumps",
            "capture",
            DS,
            ND1,
            "--installation",
            IN1,
            "--ttl",
            "60",
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "dumps",
            "capture",
            DS,
            ND1,
            "--installation",
            IN1,
            "--card",
            ND2,
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "dumps",
            "capture",
            "ds_x",
            ND1,
            "--installation",
            IN1,
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "dumps",
            "capture",
            DS,
            "../cards",
            "--installation",
            IN1,
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "dumps",
            "capture",
            DS,
            ND1,
            "x",
            "--installation",
            IN1,
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "dumps",
            "list",
            DS,
            ND1,
            "--installation",
            IN1,
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "state",
            DS,
            ND1,
            "--installation",
            IN1,
        ],
        CREATE
            .iter()
            .copied()
            .chain(["--installation", IN1])
            .collect(),
        // profiles start (S2.11 slice 3): no --installation or --seconds, seconds 0, 6 or not a decimal, hz 0 or 1000,
        // an option twice, another verb's option, an extra word; --seconds or --hz on another verb
        prof(&["--seconds", "2"]),
        prof(&["--installation", IN1]),
        prof(&["--installation", IN1, "--seconds", "0"]),
        prof(&["--installation", IN1, "--seconds", "6"]),
        prof(&["--installation", IN1, "--seconds", "+2"]),
        prof(&["--installation", IN1, "--seconds", "2", "--hz", "0"]),
        prof(&["--installation", IN1, "--seconds", "2", "--hz", "1000"]),
        prof(&["--installation", IN1, "--seconds", "2", "--seconds", "3"]),
        prof(&["--installation", IN1, "--seconds", "2", "--out", "/tmp/x"]),
        prof(&["--installation", IN1, "--seconds", "2", "x"]),
        prof(&["--installation", DS, "--seconds", "2"]),
        vec![
            "console",
            "dev",
            "sessions",
            "dumps",
            "list",
            DS,
            ND1,
            "--seconds",
            "2",
        ],
        vec!["console", "dev", "sessions", "show", DS, "--hz", "99"],
        // the create options on another verb
        vec!["console", "dev", "sessions", "list", "--card", ND1],
        vec!["console", "dev", "sessions", "show", DS, "--ttl", "60"],
        vec![
            "console",
            "dev",
            "sessions",
            "stop",
            DS,
            "--workspace",
            "ws",
        ],
        vec!["console", "devices", "list", "--operations", "builds"],
        vec!["console", "groups", "list", "--endpoint-allow", "h:1"],
        // other verbs' options on these, and no or an unknown verb
        with(&["--if-match", "1"]),
        with(&["--reason", "x"]),
        vec!["console", "dev", "sessions", "list", "--user-code", "ABCD"],
        vec!["console", "dev", "sessions"],
        vec!["console", "dev", "sessions", "rewind", DS],
        vec!["console", "dev", "sessions", "show"],
    ];
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// S2.11 slice 2b, ALLOW and DENY of `dumps fetch <ds> <nd> <cp_…> --out <file>`. ALLOW: two chunks, the first at
/// offset 0 carrying the size and recorded digest, are written in order to a new 0600 file and the summary is printed
/// (exit 0). DENY: a digest that does not match the bytes is exit 14 and the file is removed; an existing `--out`, a
/// missing `--out` and a bad capture ID are exit 2 with no connection.
#[test]
fn dev_sessions_dumps_fetch_writes_a_checked_0600_file() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = Fixture::new("ds-dump-fetch");
    let cp = "cp_00000000000000000000000001";
    let core: Vec<u8> = (0..61_445u32).map(|i| (i % 253) as u8).collect();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let digest = hex(&nv_stx_package::sha256(&core));
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    let first = |sha: &str| {
        leak(format!(
            r#"{{"offset":"0","total":"61445","data_hex":"{}","sha256":"{sha}"}}"#,
            hex(&core[..61_440])
        ))
    };
    let second = leak(format!(
        r#"{{"offset":"61440","total":"61445","data_hex":"{}","sha256":null}}"#,
        hex(&core[61_440..])
    ));
    // ALLOW
    let out_file = f.d.join("core-1");
    let file = out_file.to_str().unwrap();
    let verb = [
        "console", "dev", "sessions", "dumps", "fetch", DS, ND1, cp, "--out", file,
    ];
    let got = serve_script(&f.l, &f.cfg, vec![(200, first(&digest)), (200, second)]);
    let (code, out, err) = f.call(&f.pin, &verb);
    assert_eq!(code, 0, "{err}");
    for offset in [0, 61_440] {
        let (head, _) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with(&format!(
                "GET /dev/v1/sessions/{DS}/cards/{ND1}/dumps/{cp}/core?offset={offset}&length=61440 HTTP/1.1\r\n"
            )),
            "{head}"
        );
    }
    assert_eq!(std::fs::read(&out_file).unwrap(), core);
    assert_eq!(
        std::fs::metadata(&out_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        json(&out),
        serde_json::json!({"capture_id": cp, "size": "61445", "sha256": digest})
    );
    // DENY: an existing --out is refused before any connection
    let (code, _, err) = f.call(&f.pin, &verb);
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(no_connection(&f.l));
    // DENY: a recorded digest the bytes do not match: exit 14, no file left
    let bad_file = f.d.join("core-2");
    let bad = bad_file.to_str().unwrap();
    let got = serve_script(
        &f.l,
        &f.cfg,
        vec![(200, first(&"00".repeat(32))), (200, second)],
    );
    let (code, _, err) = f.call(
        &f.pin,
        &[
            "console", "dev", "sessions", "dumps", "fetch", DS, ND1, cp, "--out", bad,
        ],
    );
    assert_eq!(code, 14, "{err}");
    assert!(!bad_file.exists());
    drop(got);
    // DENY: no --out, or a capture ID that is not one
    for verb in [
        vec!["console", "dev", "sessions", "dumps", "fetch", DS, ND1, cp],
        vec![
            "console", "dev", "sessions", "dumps", "fetch", DS, ND1, IN1, "--out", bad,
        ],
    ] {
        let (code, _, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// `test-clock get` of the session's card.
const CLOCK_GET: [&str; 7] = ["console", "dev", "sessions", "test-clock", "get", DS, ND1];
/// A development test-clock script as the console renders it (its `TestClockView`): an offset, an uncertainty and two
/// steps, a forward jump then a rollback.
const SCRIPT: &str = r#"{"offset_ms":"-1500","uncertainty_ms":250,"steps":[{"at_ms":"1000","jump_ms":"60000"},{"at_ms":"2000","jump_ms":"-120000"}]}"#;
/// `MGT_FIELD_INVALID` as the console renders it: the card refused the script's bounds.
const FIELD_INVALID: &str = "{\"type\":\"urn:nv-stx:problem:validation_failed\",\"title\":\"Validation failed\",\
\"status\":422,\"code\":\"validation_failed\",\"detail_code\":\"MGT_FIELD_INVALID\",\
\"detail\":\"One or more fields failed validation.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// A new file `name` under `f.d` holding `text`, its path.
fn script_file(f: &Fixture, name: &str, text: &[u8]) -> String {
    let p = f.d.join(name);
    std::fs::write(&p, text).unwrap();
    p.to_str().unwrap().to_owned()
}

/// Test-clock slice (c) of SEAM-06, ALLOW: `test-clock get <ds> <nd>` sends `GET /dev/v1/sessions/{ds}/cards/{nd}/
/// test-clock` with the bearer and no body, and the card's script is printed byte for byte, exit 0.
#[test]
fn dev_sessions_test_clock_get_reads_the_cards_script() {
    let f = Fixture::new("ds-clock-get");
    let got = serve_script(&f.l, &f.cfg, vec![(200, SCRIPT)]);
    let (code, out, err) = f.call(&f.pin, &CLOCK_GET);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{SCRIPT}\n"));
    let (head, body) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with(&format!(
            "GET /dev/v1/sessions/{DS}/cards/{ND1}/test-clock HTTP/1.1\r\n"
        )),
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

/// Test-clock slice (c) of SEAM-06, ALLOW: `test-clock set <ds> <nd> --file <script.json>` sends
/// `PUT /dev/v1/sessions/{ds}/cards/{nd}/test-clock` with the bearer, a JSON content type and exactly the file's script
/// (a pretty-printed file is sent compact, member for member), whether `--file` comes before or after the IDs; the
/// card's 200 is printed and the exit is 0. A file of exactly the 64 KiB bound is still read and sent.
#[test]
fn dev_sessions_test_clock_set_sends_the_files_script() {
    let f = Fixture::new("ds-clock-set");
    let pretty = serde_json::to_string_pretty(&json(SCRIPT)).unwrap();
    let file = script_file(&f, "script.json", pretty.as_bytes());
    // the same script padded with whitespace to exactly the bound
    let bound = usize::try_from(super::super::dev_sessions::MAX_TEST_CLOCK_FILE).unwrap();
    let mut padded = SCRIPT.as_bytes().to_vec();
    padded.resize(bound, b' ');
    let at_bound = script_file(&f, "at-bound.json", &padded);
    for verb in [
        vec![
            "console",
            "dev",
            "sessions",
            "test-clock",
            "set",
            DS,
            ND1,
            "--file",
            &file,
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "test-clock",
            "set",
            "--file",
            &at_bound,
            DS,
            ND1,
        ],
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, SCRIPT)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{SCRIPT}\n"), "{verb:?}");
        let (head, body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with(&format!(
                "PUT /dev/v1/sessions/{DS}/cards/{ND1}/test-clock HTTP/1.1\r\n"
            )),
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
        assert_eq!(body, SCRIPT, "{verb:?}: compact, member for member");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// Test-clock slice (c) of SEAM-06, DENY: what the console refuses never exits 0. A session that is not the caller's,
/// not active or not pinning the card is the concealed 404 (5) on get and set alike, as is a card with no script on
/// get; a script out of the card's bounds is `MGT_FIELD_INVALID` (2); a card out of `Development` at the pinned epoch is
/// `CON_MODE_EPOCH_STALE`, `fenced` (by SEAM-20 §3.26's table, not 0).
#[test]
fn dev_sessions_test_clock_refusals_exit_by_their_problem() {
    let f = Fixture::new("ds-clock-deny");
    let file = script_file(&f, "script.json", SCRIPT.as_bytes());
    let set = [
        "console",
        "dev",
        "sessions",
        "test-clock",
        "set",
        DS,
        ND1,
        "--file",
        &file,
    ];
    let stale = "{\"type\":\"urn:nv-stx:problem:fenced\",\"title\":\"Fenced\",\"status\":409,\"code\":\"fenced\",\
\"detail_code\":\"CON_MODE_EPOCH_STALE\",\"detail\":\"The card's mode or development epoch is stale.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    // the oracle: nv-stx-errors' SEAM-20 CLI table, not this crate's code
    let fenced = nv_stx_errors::map::cli::exit_code(
        nv_stx_errors::ErrorKind::Fenced,
        nv_stx_errors::Effect::None,
    )
    .unwrap();
    for (verb, status, problem, exit, needle) in [
        (&CLOCK_GET[..], 404, CONCEALED, 5, "not_found"),
        (&set[..], 404, CONCEALED, 5, "not_found"),
        (&set[..], 422, FIELD_INVALID, 2, "MGT_FIELD_INVALID"),
        (&set[..], 409, stale, fenced, "CON_MODE_EPOCH_STALE"),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(status, problem)]);
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, exit, "{verb:?} {status}: {err}");
        assert_ne!(code, 0);
        assert!(out.contains(needle), "{verb:?}: {out}");
        assert!(!err.contains("may have"), "an answer was received: {err}");
        let _ = got.recv().unwrap();
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// Test-clock slice (c) of SEAM-06, DENY: a set whose answer was lost after the request went out is `outcome_unknown`
/// (12), never 0 and never "nothing done", and stderr says the card may have installed the script; a lost get is a
/// read (13).
#[test]
fn a_lost_answer_to_a_test_clock_set_is_outcome_unknown() {
    let f = Fixture::new("ds-clock-lost");
    let file = script_file(&f, "script.json", SCRIPT.as_bytes());
    let set = [
        "console",
        "dev",
        "sessions",
        "test-clock",
        "set",
        DS,
        ND1,
        "--file",
        &file,
    ];
    for (verb, exit, what) in [
        (
            &set[..],
            12,
            Some("may have installed the test-clock script"),
        ),
        (&CLOCK_GET[..], 13, None),
    ] {
        let got = serve_and_drop(&f.l, &f.cfg);
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, exit, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(err.contains("no response"), "{err}");
        match what {
            Some(w) => assert!(err.contains(w), "{err}"),
            None => assert!(!err.contains("may have"), "{err}"),
        }
        let sent = got.recv().unwrap();
        assert!(!sent.is_empty(), "the request went out");
        if verb == &set[..] {
            assert!(String::from_utf8(sent).unwrap().ends_with(SCRIPT));
        }
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// Test-clock slice (c) of SEAM-06, DENY: the `--file` bound and form, and the verb's arguments, are checked before any
/// connection (exit 2, nothing sent): a missing file, a directory, a file one byte over 64 KiB, a file that is not
/// JSON or not one script, a member the console's form does not have or lacks, a 64-bit member as a JSON number or
/// in a non-canonical decimal form (a `+`, a leading zero, `-0`, an empty string, out of its range), an uncertainty
/// that is not a u32; no `--file`, `--file` twice or empty, `--file` on `test-clock get` or another verb, and a
/// session or card that is not an ID.
#[test]
fn dev_sessions_test_clock_set_checks_its_file_before_any_connection() {
    let f = Fixture::new("ds-clock-file");
    let bound = usize::try_from(super::super::dev_sessions::MAX_TEST_CLOCK_FILE).unwrap();
    let mut over = SCRIPT.as_bytes().to_vec();
    over.resize(bound + 1, b' ');
    let script = |offset: &str, unc: &str, at: &str, jump: &str| {
        format!(
            r#"{{"offset_ms":{offset},"uncertainty_ms":{unc},"steps":[{{"at_ms":{at},"jump_ms":{jump}}}]}}"#
        )
    };
    let good = script("\"0\"", "0", "\"1\"", "\"-1\"");
    // the base form is accepted by the check (it is the ALLOW of this family)
    let ok = script_file(&f, "ok.json", good.as_bytes());
    assert!(super::super::dev_sessions::test_clock_body(std::path::Path::new(&ok)).is_ok());
    let bodies: Vec<(&str, Vec<u8>)> = vec![
        ("over", over),
        ("not-json", b"offset_ms=0".to_vec()),
        ("array", format!("[{good}]").into_bytes()),
        ("two", format!("{good}{good}").into_bytes()),
        (
            "extra",
            br#"{"offset_ms":"0","uncertainty_ms":0,"steps":[],"source":"x"}"#.to_vec(),
        ),
        (
            "step-extra",
            br#"{"offset_ms":"0","uncertainty_ms":0,"steps":[{"at_ms":"1","jump_ms":"1","x":1}]}"#
                .to_vec(),
        ),
        (
            "no-steps",
            br#"{"offset_ms":"0","uncertainty_ms":0}"#.to_vec(),
        ),
        ("no-offset", br#"{"uncertainty_ms":0,"steps":[]}"#.to_vec()),
        (
            "offset-number",
            script("0", "0", "\"1\"", "\"1\"").into_bytes(),
        ),
        ("at-number", script("\"0\"", "0", "1", "\"1\"").into_bytes()),
        (
            "jump-number",
            script("\"0\"", "0", "\"1\"", "1").into_bytes(),
        ),
        ("plus", script("\"+5\"", "0", "\"1\"", "\"1\"").into_bytes()),
        (
            "lead-zero",
            script("\"05\"", "0", "\"1\"", "\"1\"").into_bytes(),
        ),
        (
            "neg-zero",
            script("\"-0\"", "0", "\"1\"", "\"1\"").into_bytes(),
        ),
        ("empty", script("\"\"", "0", "\"1\"", "\"1\"").into_bytes()),
        (
            "at-negative",
            script("\"0\"", "0", "\"-1\"", "\"1\"").into_bytes(),
        ),
        (
            "at-lead-zero",
            script("\"0\"", "0", "\"01\"", "\"1\"").into_bytes(),
        ),
        (
            "at-overflow",
            script("\"0\"", "0", "\"18446744073709551616\"", "\"1\"").into_bytes(),
        ),
        (
            "jump-overflow",
            script("\"0\"", "0", "\"1\"", "\"9223372036854775808\"").into_bytes(),
        ),
        (
            "unc-string",
            script("\"0\"", "\"0\"", "\"1\"", "\"1\"").into_bytes(),
        ),
        (
            "unc-negative",
            script("\"0\"", "-1", "\"1\"", "\"1\"").into_bytes(),
        ),
        (
            "unc-over",
            script("\"0\"", "4294967296", "\"1\"", "\"1\"").into_bytes(),
        ),
    ];
    let mut paths: Vec<(String, String)> = bodies
        .into_iter()
        .map(|(n, b)| (n.to_owned(), script_file(&f, &format!("{n}.json"), &b)))
        .collect();
    paths.push((
        "missing".to_owned(),
        f.d.join("no-such.json").to_str().unwrap().to_owned(),
    ));
    paths.push(("directory".to_owned(), f.d.to_str().unwrap().to_owned()));
    for (why, p) in &paths {
        let verb = [
            "console",
            "dev",
            "sessions",
            "test-clock",
            "set",
            DS,
            ND1,
            "--file",
            p.as_str(),
        ];
        let (code, _, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{why}: {err}");
        assert!(err.contains("--file"), "{why}: {err}");
        assert!(no_connection(&f.l), "{why} connected");
    }
    let set = |extra: &[&'static str]| -> Vec<&'static str> {
        ["console", "dev", "sessions", "test-clock", "set", DS, ND1]
            .into_iter()
            .chain(extra.iter().copied())
            .collect()
    };
    let okp: &'static str = Box::leak(ok.into_boxed_str());
    let bad: Vec<Vec<&str>> = vec![
        set(&[]),
        set(&["--file", ""]),
        set(&["--file", okp, "--file", okp]),
        CLOCK_GET.iter().copied().chain(["--file", okp]).collect(),
        CREATE.iter().copied().chain(["--file", okp]).collect(),
        vec![
            "console",
            "dev",
            "sessions",
            "test-clock",
            "set",
            "ds_x",
            ND1,
            "--file",
            okp,
        ],
        vec![
            "console",
            "dev",
            "sessions",
            "test-clock",
            "set",
            DS,
            "../registered-devices",
            "--file",
            okp,
        ],
        vec!["console", "dev", "sessions", "test-clock", "get", DS],
        vec!["console", "dev", "sessions", "test-clock", "unset", DS, ND1],
    ];
    for verb in &bad {
        let (code, _, err) = f.call(&f.pin, verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
