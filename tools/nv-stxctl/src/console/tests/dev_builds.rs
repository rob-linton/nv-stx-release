//! `console dev builds …` (WP-D1-04) through the console harness of [`super`] (the in-process `console-tls-v1` server
//! that records every byte it is sent and answers what the test scripts, with the problem documents the real
//! `nv-stx-console` renders for the same refusals).
//!
//! - ALLOW: request sends `POST /dev/v1/sessions/{ds}/builds` with exactly `{package, profile}` (each profile, the
//!   package rule's edges, options in either order) and a 201 exits 0 with the view printed; list and show send
//!   `GET …/builds` and `GET …/builds/{seq}` with the bearer and no body; cancel sends `POST …/builds/{seq}/cancel`
//!   `{}`, and a repeat cancel answering the same cancelled record exits 0 both times with the same output.
//! - DENY: a session without the `builds` operation is `CON_ACTION_NOT_DELEGATED` (4); the session's 256-build cap is
//!   `ERR_LIMIT_EXCEEDED` (2); cancelling a succeeded or failed build is `ERR_OPERATION_NOT_CANCELLABLE` (6); a missing
//!   or foreign session, a console that is not `pdk` and a seq naming no build are the concealed 404 (5), and so is an
//!   expired or stopped session on request and cancel; a lost answer to request or cancel is 12; every malformed or
//!   missing argument and every other verb's option is 2 with no connection, and this verb's options on the other
//!   verbs are too.

use std::io::Read as _;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::{Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const DS: &str = "ds_00000000000000000000000001";
const ND1: &str = "nd_00000000000000000000000001";
const DIGEST: &str = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const PATH: &str = "/dev/v1/sessions/ds_00000000000000000000000001/builds";
/// The console's `BuildView` of a fresh request.
const VIEW: &str = r#"{"session_id":"ds_00000000000000000000000001","seq":1,"package":"nv-stx-plugin-hello","profile":"dev","state":"requested","artifact_digest":null,"created_at":"2026-11-09T00:00:00.000Z","finished_at":null}"#;
const ITEMS: &str = r#"{"items":[{"session_id":"ds_00000000000000000000000001","seq":1,"package":"nv-stx-plugin-hello","profile":"dev","state":"requested","artifact_digest":null,"created_at":"2026-11-09T00:00:00.000Z","finished_at":null}]}"#;
/// The same build once cancelled.
const CANCELLED: &str = r#"{"session_id":"ds_00000000000000000000000001","seq":1,"package":"nv-stx-plugin-hello","profile":"dev","state":"cancelled","artifact_digest":null,"created_at":"2026-11-09T00:00:00.000Z","finished_at":"2026-11-09T00:01:00.000Z"}"#;
/// `ERR_CONCEALED_NOT_FOUND` as the console renders it: no `detail_code` (per SEAM-20 INV-ERR-06).
const CONCEALED: &str = "{\"type\":\"urn:nv-stx:problem:not_found\",\"title\":\"Not found\",\"status\":404,\
\"code\":\"not_found\",\"detail\":\"The resource does not exist.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `CON_ACTION_NOT_DELEGATED`: the session's `permitted_operations` lacks `builds`.
const NOT_DELEGATED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"CON_ACTION_NOT_DELEGATED\",\
\"detail\":\"The route is not delegable over the console channel or its action group is not in effect.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `ERR_LIMIT_EXCEEDED`: the session already holds its 256 builds.
const LIMIT: &str = "{\"type\":\"urn:nv-stx:problem:limit_exceeded\",\"title\":\"Limit exceeded\",\
\"status\":400,\"code\":\"limit_exceeded\",\"detail_code\":\"ERR_LIMIT_EXCEEDED\",\
\"detail\":\"A documented limit was exceeded.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `ERR_OPERATION_NOT_CANCELLABLE` (`state_conflict`, 409): the build already succeeded or failed.
const NOT_CANCELLABLE: &str = "{\"type\":\"urn:nv-stx:problem:state_conflict\",\"title\":\"State conflict\",\
\"status\":409,\"code\":\"state_conflict\",\"detail_code\":\"ERR_OPERATION_NOT_CANCELLABLE\",\
\"detail\":\"The operation cannot be cancelled.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// A `dev` build of one package.
const REQUEST: [&str; 9] = [
    "console",
    "dev",
    "builds",
    "request",
    DS,
    "--build-package",
    "nv-stx-plugin-hello",
    "--build-profile",
    "dev",
];
const LIST: [&str; 5] = ["console", "dev", "builds", "list", DS];
const SHOW: [&str; 6] = ["console", "dev", "builds", "show", DS, "1"];
const CANCEL: [&str; 6] = ["console", "dev", "builds", "cancel", DS, "1"];

/// The head and the body a request sent.
fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap()
}

/// `REQUEST` with `extra` appended.
fn with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    REQUEST
        .iter()
        .copied()
        .chain(extra.iter().copied())
        .collect()
}

/// `REQUEST` with word `i` replaced by `s`.
fn replace(i: usize, s: &str) -> Vec<&str> {
    let mut v: Vec<&str> = REQUEST.to_vec();
    v[i] = s;
    v
}

/// `REQUEST` without the option at word `i` and its value.
fn without(i: usize) -> Vec<&'static str> {
    let mut v: Vec<&str> = REQUEST.to_vec();
    v.drain(i..=i + 1);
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

/// ALLOW: request sends `POST /dev/v1/sessions/{ds}/builds` with the bearer and exactly `{package, profile}`: a `dev`
/// and a `release` build, the package rule's edges (one letter; 64 bytes of every allowed class, an uppercase letter
/// first), and the options before the session ID and in the other order; the 201's view is printed and the exit is 0.
#[test]
fn dev_builds_request_sends_exactly_the_package_and_profile() {
    let f = Fixture::new("builds-request");
    let p64 = format!("Z{}", "a0_-B9".repeat(10) + "xyz");
    assert_eq!(p64.len(), 64);
    let cases: Vec<(Vec<&str>, serde_json::Value)> = vec![
        (
            REQUEST.to_vec(),
            serde_json::json!({"package": "nv-stx-plugin-hello", "profile": "dev"}),
        ),
        (
            replace(8, "release"),
            serde_json::json!({"package": "nv-stx-plugin-hello", "profile": "release"}),
        ),
        (
            replace(6, "a"),
            serde_json::json!({"package": "a", "profile": "dev"}),
        ),
        (
            {
                let mut v = replace(6, &p64);
                v[8] = "release";
                v
            },
            serde_json::json!({"package": p64, "profile": "release"}),
        ),
        (
            vec![
                "console",
                "dev",
                "builds",
                "request",
                "--build-profile",
                "release",
                "--build-package",
                "hello_plugin",
                DS,
            ],
            serde_json::json!({"package": "hello_plugin", "profile": "release"}),
        ),
    ];
    for (verb, want) in cases {
        let got = serve_script(&f.l, &f.cfg, vec![(201, VIEW)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{VIEW}\n"), "{verb:?}");
        let body = posted(&got.recv().unwrap(), PATH);
        // exactly the two members, byte for byte as JSON (so no other member can be among them)
        assert_eq!(json(&body), want, "{verb:?}");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: list sends `GET /dev/v1/sessions/{ds}/builds` and show `GET …/builds/{seq}` (seq 1 and `u32::MAX`), each
/// with the bearer and no body; the 200 is printed, exit 0.
#[test]
fn dev_builds_list_and_show_get_the_builds() {
    let f = Fixture::new("builds-read");
    assert_eq!(json(ITEMS)["items"][0], json(VIEW));
    let max = u32::MAX.to_string();
    let show_max = ["console", "dev", "builds", "show", DS, &max];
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

/// ALLOW: cancel sends `POST /dev/v1/sessions/{ds}/builds/{seq}/cancel` with the bearer and the body `{}` (seq 1 and
/// `u32::MAX`); the console's cancelled record is printed, exit 0. A repeat cancel, which the console answers with the
/// same record and writes nothing, sends the same request and exits 0 with the same output.
#[test]
fn dev_builds_cancel_posts_and_a_repeat_answers_the_same_record() {
    let f = Fixture::new("builds-cancel");
    let max = u32::MAX.to_string();
    let cancel_max = ["console", "dev", "builds", "cancel", DS, &max];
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
    assert_eq!(json(CANCELLED)["state"], "cancelled");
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

/// DENY: what the console refuses never exits 0. A session without the `builds` operation is
/// `CON_ACTION_NOT_DELEGATED` (4, both profiles); the 256-build cap is `ERR_LIMIT_EXCEEDED` (2); cancelling a
/// succeeded or failed build is `ERR_OPERATION_NOT_CANCELLABLE` (`state_conflict`, 6); a missing session, another
/// administrator's session and a console that is not `pdk` answer the same concealed 404 (5) on all four verbs, an
/// expired or stopped session on request and cancel, and a seq naming no build on show and cancel.
#[test]
fn dev_build_refusals_exit_by_their_problem() {
    let f = Fixture::new("builds-deny");
    let mut cases: Vec<Refusal<'_>> = vec![
        (
            "no builds operation",
            REQUEST.to_vec(),
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (
            "no builds operation, release",
            replace(8, "release"),
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (
            "the session's 256 builds",
            REQUEST.to_vec(),
            400,
            LIMIT,
            2,
            "ERR_LIMIT_EXCEEDED",
        ),
        (
            "a succeeded build",
            CANCEL.to_vec(),
            409,
            NOT_CANCELLABLE,
            6,
            "ERR_OPERATION_NOT_CANCELLABLE",
        ),
        (
            "a failed build",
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
        for verb in [&REQUEST[..], &LIST[..], &SHOW[..], &CANCEL[..]] {
            cases.push((why, verb.to_vec(), 404, CONCEALED, 5, "not_found"));
        }
    }
    for why in ["an expired session", "a stopped session"] {
        for verb in [&REQUEST[..], &CANCEL[..]] {
            cases.push((why, verb.to_vec(), 404, CONCEALED, 5, "not_found"));
        }
    }
    for verb in [&SHOW[..], &CANCEL[..]] {
        cases.push((
            "a seq naming no build",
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

/// DENY: a request or a cancel whose answer was lost after it went out is `outcome_unknown` (12), never 0 and never
/// "nothing done", and stderr says the build may have been requested or cancelled and how to check; a lost list or
/// show is a read (13).
#[test]
fn a_lost_answer_to_a_build_request_or_cancel_is_outcome_unknown() {
    let f = Fixture::new("builds-lost");
    let list_hint = format!("console dev builds list {DS}");
    let show_hint = format!("console dev builds show {DS} 1");
    for (verb, exit, may) in [
        (
            &REQUEST[..],
            12,
            Some(("may have requested the build", &list_hint)),
        ),
        (
            &CANCEL[..],
            12,
            Some(("may have cancelled the build", &show_hint)),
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

/// DENY: a session ID that is not one (or could reshape the path), a seq not in the console's form (on show and
/// cancel), a bad package or profile, a missing or repeated option, an option without its value, the request options
/// on any other verb (of this command, of the earlier `console dev` commands and of the console verbs), and the other
/// `console dev` verbs' options on request are usage errors (2) before any connection.
#[test]
fn dev_build_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("builds-opts");
    let hex64 = "0".repeat(64);
    let over = (u64::from(u32::MAX) + 1).to_string();
    let p65 = format!("a{}", "b".repeat(64));
    let mut bad: Vec<Vec<&str>> = vec![
        // session IDs: not an ID, a path, a reshaped path or query, another kind's ID, missing
        replace(4, "ds_x"),
        replace(4, "../../v1/system/registered-devices"),
        replace(4, "ds_00000000000000000000000001/artifacts"),
        replace(4, "ds_00000000000000000000000001?x=1"),
        replace(4, ND1),
        REQUEST[..4]
            .iter()
            .chain(REQUEST[5..].iter())
            .copied()
            .collect(),
        vec!["console", "dev", "builds", "list", "ds_x"],
        vec![
            "console",
            "dev",
            "builds",
            "list",
            "ds_00000000000000000000000001/../bundles",
        ],
        vec!["console", "dev", "builds", "list", ND1],
        vec!["console", "dev", "builds", "list"],
        vec!["console", "dev", "builds", "show", "ds_x", "1"],
        vec!["console", "dev", "builds", "show", DS],
        vec!["console", "dev", "builds", "cancel", "ds_x", "1"],
        vec!["console", "dev", "builds", "cancel", ND1, "1"],
        vec!["console", "dev", "builds", "cancel", DS],
        vec!["console", "dev", "builds", "cancel"],
        // packages: empty-ish forms, a digit, a dash or an underscore first, 65 bytes, a dot, a slash, a path, a
        // space, a colon, an at sign, non-ASCII
        replace(6, "1plugin"),
        replace(6, "-plugin"),
        replace(6, "_plugin"),
        replace(6, &p65),
        replace(6, "nv.stx"),
        replace(6, "nv/stx"),
        replace(6, "../etc"),
        replace(6, "nv stx"),
        replace(6, "nv:stx"),
        replace(6, "nv@1.0"),
        replace(6, "caf\u{e9}"),
        // profiles: another case, other words, a cargo profile name the console does not take, whitespace
        replace(8, "Dev"),
        replace(8, "RELEASE"),
        replace(8, "debug"),
        replace(8, "bench"),
        replace(8, "release-lto"),
        replace(8, "dev "),
        replace(8, "dev,release"),
        // each option missing, given twice, or without its value
        without(5),
        without(7),
        REQUEST[..5].to_vec(),
        with(&["--build-package", "other"]),
        with(&["--build-profile", "release"]),
        replace(6, ""),
        replace(8, ""),
        with(&["--build-package"]),
        with(&["--build-profile"]),
        // the request options on another verb of this command
        vec![
            "console",
            "dev",
            "builds",
            "list",
            DS,
            "--build-package",
            "p",
        ],
        vec![
            "console",
            "dev",
            "builds",
            "show",
            DS,
            "1",
            "--build-profile",
            "dev",
        ],
        vec![
            "console",
            "dev",
            "builds",
            "cancel",
            DS,
            "1",
            "--build-profile",
            "dev",
        ],
        vec![
            "console",
            "dev",
            "builds",
            "cancel",
            DS,
            "1",
            "--build-package",
            "p",
        ],
        // the request options on the earlier dev verbs and on console verbs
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
            "--build-profile",
            "dev",
        ],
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
            "--build-package",
            "p",
        ],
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
            "--build-package",
            "hello-plugin",
        ],
        vec![
            "console",
            "dev",
            "bundles",
            "create",
            DS,
            "--bundle-label",
            "repro-1",
            "--build-profile",
            "dev",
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
            "--build-package",
            "p",
        ],
        vec!["console", "devices", "list", "--build-package", "p"],
        vec!["console", "groups", "list", "--build-profile", "dev"],
        vec!["console", "authorizations", "list", "--build-package", "p"],
        // the earlier `console dev` verbs' options on request: one shared list, each verb refuses the rest
        with(&["--card", ND1]),
        with(&["--workspace", "ws1"]),
        with(&["--operations", "builds"]),
        with(&["--endpoint-allow", "e"]),
        with(&["--ttl", "60"]),
        with(&["--action", "restart"]),
        with(&["--unit", "x.service"]),
        with(&["--artifact-digest", DIGEST]),
        with(&["--package", "p"]),
        with(&["--artifact-target", "x"]),
        with(&["--abi", "x"]),
        with(&["--source-digest", &hex64]),
        with(&["--symbol-digest", &hex64]),
        with(&["--build-seq", "1"]),
        with(&["--bundle-label", "x"]),
        with(&["--bundle-card", ND1]),
        with(&["--bundle-artifact", DIGEST]),
        with(&["--host-key", "SHA256:x"]),
        with(&["--bootstrap-account", "ubuntu"]),
        with(&["--bootstrap-artifact", DIGEST]),
        with(&["--verification", "verified"]),
        with(&["--trust-anchor", "a"]),
        // other verbs' options, an option this verb does not have, no or an unknown verb or an extra word
        with(&["--label", "x"]),
        with(&["--if-match", "1"]),
        with(&["--reason", "x"]),
        with(&["--user-code", "ABCD"]),
        with(&["--fingerprint", "nvfp1:x"]),
        with(&["--actions", "dev"]),
        with(&["--target", "x"]),
        with(&["--build-target", "x"]),
        vec!["console", "dev", "builds"],
        vec!["console", "dev", "builds", "delete", DS, "1"],
        vec!["console", "dev", "builds", "create", DS],
        vec!["console", "dev", "builds", "list", DS, "extra"],
        vec!["console", "dev", "builds", "show", DS, "1", "extra"],
        vec!["console", "dev", "builds", "cancel", DS, "1", "extra"],
        vec!["console", "dev", "build", "list", DS],
        with(&["extra"]),
    ];
    // seqs on show and cancel: 0, a leading zero, negative, a sign, a fraction, hex, non-numeric, empty, 11 digits,
    // past u32::MAX, a path, a cancel shape, a query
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
            over.as_str(),
            "1/cancel",
            "1/",
            "1?x=1",
            "../1",
        ] {
            bad.push(vec!["console", "dev", "builds", verb, DS, n]);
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
