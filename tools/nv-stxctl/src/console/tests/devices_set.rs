//! `console devices set <node_id> --if-match <rev> …` (WP-D1-14) through the console harness of [`super`]: ALLOW a
//! labels and groups replacement (path, `If-Match: "r3"`, bearer and exact body; 200, exit 0) and an actions change
//! the console answers 202 (exit 17 with the pending note); DENY `AUZ_DENIED`, a widening the console refuses, a stale
//! or missing `If-Match` (each exiting by its problem with exactly ONE request sent), a lost answer (12), and every
//! malformed argument before any connection.

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use nv_stx_errors::map::cli::EXIT_ACCEPTED;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::{DENIED, Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const ND: &str = "nd_00000000000000000000000001";
const GP: &str = "gp_00000000000000000000000001";
const GP2: &str = "gp_00000000000000000000000002";
const VIEW: &str = r#"{"node_id":"nd_00000000000000000000000001","state":"active","delegation_revision":1,"delegated_actions":["observe"],"labels":{"rack":"r1","role":"edge"},"groups":["gp_00000000000000000000000001"],"revision":4,"pending_delegation":null}"#;
const PENDING_VIEW: &str = r#"{"node_id":"nd_00000000000000000000000001","state":"active","delegation_revision":1,"delegated_actions":["observe","packages"],"labels":{},"groups":[],"revision":4,"pending_delegation":{"approval":["observe"],"proposed":2}}"#;
/// `patch_device`'s answer to another revision (services/nv-stx-console/src/api/enroll.rs, the `if_match !=
/// format!("\"r{}\"", d.revision())` check: 412, nothing written).
const STALE: &str = "{\"type\":\"urn:nv-stx:problem:revision_conflict\",\"title\":\"Revision conflict\",\"status\":412,\
\"code\":\"revision_conflict\",\"detail_code\":\"ERR_REVISION_CONFLICT\",\"detail\":\"Stale revision.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"refresh\"},\"effect\":\"none\"}";
/// `patch_device`'s answer to no `If-Match` (428).
const REQUIRED: &str = "{\"type\":\"urn:nv-stx:problem:precondition_required\",\"title\":\"Precondition required\",\
\"status\":428,\"code\":\"precondition_required\",\"detail_code\":\"ERR_PRECONDITION_REQUIRED\",\
\"detail\":\"If-Match required.\",\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\
\"effect\":\"none\"}";
/// `patch_device`'s answer to a widening with no live session: `CON_CHANNEL_DISCONNECTED` (`transport_failure`, 504),
/// nothing written.
const DISCONNECTED: &str = "{\"type\":\"urn:nv-stx:problem:transport_failure\",\"title\":\"Transport failure\",\
\"status\":504,\"code\":\"transport_failure\",\"detail_code\":\"CON_CHANNEL_DISCONNECTED\",\
\"detail\":\"The console channel was lost.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"reconcile\"},\"effect\":\"none\"}";

/// The head and the body a request sent.
fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap()
}

/// `set <ND>` followed by `args`.
fn set<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec!["console", "devices", "set", ND];
    v.extend(args);
    v
}

/// Harness only: serves one connection that reads the whole request (head and body), then closes the TLS session
/// without answering, so the request reached the console and its answer was lost.
fn serve_lost(l: &TcpListener, cfg: &Arc<ServerConfig>) -> Receiver<Vec<u8>> {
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
        let head = String::from_utf8_lossy(&got).to_ascii_lowercase();
        let len = head
            .split("\r\n")
            .find_map(|h| h.strip_prefix("content-length: "))
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap_or(0);
        let mut rest = vec![0u8; len];
        if len > 0 && tls.read_exact(&mut rest).is_ok() {
            got.extend_from_slice(&rest);
        }
        tls.conn.send_close_notify();
        let _ = tls.flush();
        let _ = tx.send(got);
    });
    rx
}

/// ALLOW: labels and groups replace the stored sets: the exact path, `If-Match: "r3"` (from `3`), the bearer and a body
/// holding only `labels` and `groups`; the 200 view is printed and exits 0. `--no-labels --no-groups` with `r3` and
/// `--output json` sends `{}` and `[]` and prints the view unchanged.
#[test]
fn a_labels_and_groups_set_sends_the_path_if_match_and_body() {
    let f = Fixture::new("devset-allow");
    for (verb, body, printed) in [
        (
            set(&[
                "--if-match",
                "3",
                "--label",
                "rack=r1",
                "--group",
                GP,
                "--label",
                "role=edge",
            ]),
            serde_json::json!({ "labels": { "rack": "r1", "role": "edge" }, "groups": [GP] }),
            format!("{VIEW}\n"),
        ),
        (
            set(&[
                "--if-match",
                "r3",
                "--no-labels",
                "--no-groups",
                "--output",
                "json",
            ]),
            serde_json::json!({ "labels": {}, "groups": [] }),
            VIEW.to_owned(),
        ),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, VIEW)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, printed, "{verb:?}");
        let (head, sent_body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with(&format!(
                "PATCH /v1/system/registered-devices/{ND} HTTP/1.1\r\n"
            )),
            "{head}"
        );
        assert!(head.contains("\r\nIf-Match: \"r3\"\r\n"), "{head}");
        assert!(
            head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret\r\n"),
            "{head}"
        );
        assert!(
            head.contains("\r\nContent-Type: application/json"),
            "{head}"
        );
        assert_eq!(json(&sent_body), body, "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?}: a second request");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: an actions change the console answers 202 (the change stored as pending, the card not yet answered) prints
/// the view, says on stderr that it is pending at the card and exits 17 (`EXIT_ACCEPTED`, never 0: per SEAM-20 §3.26 a
/// `202` is not completion). The body holds only `delegated_actions`, in the order given.
#[test]
fn an_actions_set_answered_202_exits_accepted_with_the_pending_note() {
    let f = Fixture::new("devset-202");
    let got = serve_script(&f.l, &f.cfg, vec![(202, PENDING_VIEW)]);
    let (code, out, err) = f.call(
        &f.pin,
        &set(&["--if-match", "4", "--actions", "packages,observe"]),
    );
    assert_eq!(code, EXIT_ACCEPTED, "{err}");
    assert_eq!(out, format!("{PENDING_VIEW}\n"));
    assert!(
        err.contains("the delegated_actions change is pending at the card"),
        "{err}"
    );
    let (head, body) = sent(&got.recv().unwrap());
    assert!(head.contains("\r\nIf-Match: \"r4\"\r\n"), "{head}");
    assert_eq!(
        json(&body),
        serde_json::json!({ "delegated_actions": ["packages", "observe"] })
    );
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a caller who may not delegate. The console holds no per-action rule for the caller: the PATCH requires
/// `console:devices.admin` (services/nv-stx-console/src/api/actions.rs, the `row("*",
/// "/v1/system/registered-devices/*", DEVICES_ADMIN, false)` row), refused in the router before any handler
/// (api.rs, `Ok(_) => return Answer::Problem(auz::AUZ_DENIED, None)` after `actions::holds`), and `patch_device` starts
/// with `grants::admit` (a restricted or must-change session, `AUZ_DENIED`). A read-only administrator's
/// `AUZ_DENIED` exits 4 by its problem, never 0, with one request and no retry.
#[test]
fn a_caller_without_devices_admin_is_refused_auz_denied() {
    let f = Fixture::new("devset-auz");
    let got = serve_script(&f.l, &f.cfg, vec![(403, DENIED)]);
    let (code, out, err) = f.call(
        &f.pin,
        &set(&["--if-match", "4", "--actions", "observe,transfer"]),
    );
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("HTTP 403"), "{err}");
    assert!(out.contains("AUZ_DENIED"), "{out}");
    let _ = got.recv().unwrap();
    assert!(no_connection(&f.l), "a second request after AUZ_DENIED");
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a widening of the delegated set with no live session of the card. `patch_device`
/// (services/nv-stx-console/src/api/enroll.rs, `if !narrowing && !c.channels.is_live(&node_id) { return
/// Err(con::CON_CHANNEL_DISCONNECTED); }`) refuses it with nothing written; the CLI exits by the problem
/// (`transport_failure`, effect `none`: 13), never 0, with one request. The console has no check of the new set
/// against the card's `requested_actions`: the card intersects an applied set with its own ceiling.
#[test]
fn a_widening_without_the_cards_session_exits_by_con_channel_disconnected() {
    let f = Fixture::new("devset-widen");
    let got = serve_script(&f.l, &f.cfg, vec![(504, DISCONNECTED)]);
    let (code, out, err) = f.call(
        &f.pin,
        &set(&["--if-match", "4", "--actions", "observe,packages,dev"]),
    );
    assert_eq!(code, 13, "{err}");
    assert!(err.contains("HTTP 504"), "{err}");
    assert!(out.contains("CON_CHANNEL_DISCONNECTED"), "{out}");
    let _ = got.recv().unwrap();
    assert!(no_connection(&f.l), "a second request after the refusal");
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a stale `--if-match` is 412 `ERR_REVISION_CONFLICT` and a missing `If-Match` at the console 428
/// `ERR_PRECONDITION_REQUIRED`; each exits 6 by its problem, nothing changed, and the CLI sent exactly ONE request: the
/// double would accept a second connection (a resend without `If-Match`, or a re-GET and a resend at a fresh
/// revision), and none comes.
#[test]
fn a_stale_or_missing_if_match_exits_by_its_problem_after_exactly_one_request() {
    let f = Fixture::new("devset-412");
    for (status, problem, code_name) in [
        (412, STALE, "ERR_REVISION_CONFLICT"),
        (428, REQUIRED, "ERR_PRECONDITION_REQUIRED"),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(status, problem)]);
        let (code, out, err) = f.call(&f.pin, &set(&["--if-match", "2", "--label", "rack=r2"]));
        assert_eq!(code, 6, "{status}: {err}");
        assert!(err.contains(&format!("HTTP {status}")), "{err}");
        assert!(out.contains(code_name), "{out}");
        let (head, body) = sent(&got.recv().unwrap());
        assert!(head.starts_with("PATCH "), "{head}");
        assert!(head.contains("\r\nIf-Match: \"r2\"\r\n"), "{head}");
        assert_eq!(
            json(&body),
            serde_json::json!({ "labels": { "rack": "r2" } })
        );
        assert!(no_connection(&f.l), "{status}: a second request");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a PATCH whose answer is lost is `outcome_unknown` (12), never 0 or "nothing done".
#[test]
fn a_lost_answer_is_outcome_unknown() {
    let f = Fixture::new("devset-lost");
    let got = serve_lost(&f.l, &f.cfg);
    let (code, out, err) = f.call(&f.pin, &set(&["--if-match", "4", "--group", GP]));
    assert_eq!(code, 12, "{err}");
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("no response"), "{err}");
    let (head, _) = sent(&got.recv().unwrap());
    assert!(head.starts_with("PATCH "), "{head}");
    assert!(no_connection(&f.l), "a second request after a lost answer");
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: every malformed argument is a usage error (2) before any connection: a bad or path-reshaping node ID, no
/// `--if-match` (or a bad one), no change flag, a bad label key or value, a bad or repeated group, an unknown,
/// repeated or empty action, a label with `--no-labels`, a group with `--no-groups`, and the set flags on other verbs.
#[test]
fn set_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("devset-opts");
    let long = "k".repeat(64);
    let long_label = format!("{long}=v");
    let mut bad: Vec<Vec<&str>> = vec![
        vec![
            "console",
            "devices",
            "set",
            "nd_x",
            "--if-match",
            "1",
            "--no-labels",
        ],
        vec![
            "console",
            "devices",
            "set",
            "../device-groups",
            "--if-match",
            "1",
            "--no-labels",
        ],
        vec![
            "console",
            "devices",
            "set",
            "nd_00000000000000000000000001/credentials/revoke",
            "--if-match",
            "1",
            "--no-labels",
        ],
        set(&["--label", "rack=r1"]),
        set(&["--if-match", "0", "--label", "rack=r1"]),
        set(&["--if-match", "\"r1\"", "--label", "rack=r1"]),
        set(&["--if-match", "1"]),
        set(&["--if-match", "1", "--label", "Rack=r1"]),
        set(&["--if-match", "1", "--label", "rack=r 1"]),
        set(&["--if-match", "1", "--label", "rack"]),
        set(&["--if-match", "1", "--label", "=r1"]),
        set(&["--if-match", "1", "--label", "rack=a", "--label", "rack=b"]),
        set(&["--if-match", "1", "--group", "gp_x"]),
        set(&["--if-match", "1", "--group", GP, "--group", GP]),
        set(&["--if-match", "1", "--actions", "observe,root"]),
        set(&["--if-match", "1", "--actions", "observe,observe"]),
        set(&["--if-match", "1", "--actions", "observe,"]),
        set(&["--if-match", "1", "--label", "rack=r1", "--no-labels"]),
        set(&["--if-match", "1", "--no-groups", "--group", GP2]),
        set(&["--if-match", "1", "--no-labels", "--fingerprint", "nvfp1:x"]),
        vec!["console", "devices", "show", ND, "--label", "rack=r1"],
        vec!["console", "devices", "list", "--no-labels"],
        vec!["console", "groups", "show", GP, "--group", GP],
        vec!["console", "authorizations", "list", "--no-groups"],
        vec!["console", "devices", "show", ND, "--if-match", "1"],
    ];
    bad.push(set(&["--if-match", "1", "--label"]));
    let with_long = {
        let mut v = set(&["--if-match", "1", "--label"]);
        v.push(&long_label);
        v
    };
    bad.push(with_long);
    for verb in &bad {
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
