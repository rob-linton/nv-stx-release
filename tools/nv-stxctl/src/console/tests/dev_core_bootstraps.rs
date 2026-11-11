//! `console dev core-bootstraps …` (WP-D1-04) through the console harness of [`super`] (the in-process
//! `console-tls-v1` server that records every byte it is sent and answers what the test scripts, with the problem
//! documents the real `nv-stx-console` renders for the same refusals).
//!
//! - ALLOW: record sends `POST /dev/v1/sessions/{ds}/core-bootstraps` with exactly `host_key_fingerprint`, `account`,
//!   `artifact_digest`, `verification` and `trust_anchors` (no credential member), and a 201 exits 0 with the view
//!   printed; list and show send `GET …/core-bootstraps` and `GET …/core-bootstraps/{seq}` with the bearer and no body;
//!   the largest record the console's rules allow fits its body bound.
//! - DENY: a session without the `core_bootstraps` operation is `CON_ACTION_NOT_DELEGATED` (4); the session's record
//!   cap is `ERR_LIMIT_EXCEEDED` (2); an artifact the session did not record, a missing, expired, stopped or foreign
//!   session, a console that is not `pdk` and a seq naming no record are the concealed 404 (5); a lost answer to
//!   record is 12; every malformed or missing argument, every credential-shaped option and every other verb's option
//!   is 2 with no connection.

use std::io::Read as _;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::{Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const DS: &str = "ds_00000000000000000000000001";
const ND1: &str = "nd_00000000000000000000000001";
/// An OpenSSH SHA-256 host key fingerprint: `SHA256:` and 43 base64 characters, `+` and `/` included.
const HOST_KEY: &str = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJ+/01234";
const DIGEST: &str = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const PATH: &str = "/dev/v1/sessions/ds_00000000000000000000000001/core-bootstraps";
const VIEW: &str = r#"{"session_id":"ds_00000000000000000000000001","seq":1,"host_key_fingerprint":"SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJ+/01234","account":"ubuntu","artifact_digest":"sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","verification":"verified","trust_anchors":["nv-stx-dev-root"],"actor":"pr_00000000000000000000000001","installed_at":"2026-11-09T00:00:00.000Z"}"#;
const ITEMS: &str = r#"{"items":[{"session_id":"ds_00000000000000000000000001","seq":1,"host_key_fingerprint":"SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJ+/01234","account":"ubuntu","artifact_digest":"sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","verification":"verified","trust_anchors":["nv-stx-dev-root"],"actor":"pr_00000000000000000000000001","installed_at":"2026-11-09T00:00:00.000Z"}]}"#;
/// `ERR_CONCEALED_NOT_FOUND` as the console renders it: no `detail_code` (per SEAM-20 INV-ERR-06).
const CONCEALED: &str = "{\"type\":\"urn:nv-stx:problem:not_found\",\"title\":\"Not found\",\"status\":404,\
\"code\":\"not_found\",\"detail\":\"The resource does not exist.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `CON_ACTION_NOT_DELEGATED`: the session's `permitted_operations` lacks `core_bootstraps`.
const NOT_DELEGATED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"CON_ACTION_NOT_DELEGATED\",\
\"detail\":\"The route is not delegable over the console channel or its action group is not in effect.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `ERR_LIMIT_EXCEEDED`: the session already holds its 256 core-bootstrap records.
const LIMIT: &str = "{\"type\":\"urn:nv-stx:problem:limit_exceeded\",\"title\":\"Limit exceeded\",\
\"status\":400,\"code\":\"limit_exceeded\",\"detail_code\":\"ERR_LIMIT_EXCEEDED\",\
\"detail\":\"A documented limit was exceeded.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// A `verified` record with one trust anchor.
const RECORD: [&str; 15] = [
    "console",
    "dev",
    "core-bootstraps",
    "record",
    DS,
    "--host-key",
    HOST_KEY,
    "--bootstrap-account",
    "ubuntu",
    "--bootstrap-artifact",
    DIGEST,
    "--verification",
    "verified",
    "--trust-anchor",
    "nv-stx-dev-root",
];
/// A `not_required_development` record, which names no trust anchor.
const RECORD_DEV: [&str; 13] = [
    "console",
    "dev",
    "core-bootstraps",
    "record",
    DS,
    "--host-key",
    HOST_KEY,
    "--bootstrap-account",
    "ubuntu",
    "--bootstrap-artifact",
    DIGEST,
    "--verification",
    "not_required_development",
];
const LIST: [&str; 5] = ["console", "dev", "core-bootstraps", "list", DS];
const SHOW: [&str; 6] = ["console", "dev", "core-bootstraps", "show", DS, "1"];

/// The head and the body a request sent.
fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap()
}

/// `RECORD` with `extra` appended.
fn with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    RECORD
        .iter()
        .copied()
        .chain(extra.iter().copied())
        .collect()
}

/// `RECORD_DEV` with `extra` appended.
fn dev_with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    RECORD_DEV
        .iter()
        .copied()
        .chain(extra.iter().copied())
        .collect()
}

/// `RECORD` with word `i` replaced by `s`.
fn replace(i: usize, s: &str) -> Vec<&str> {
    let mut v: Vec<&str> = RECORD.to_vec();
    v[i] = s;
    v
}

/// `RECORD` without the option at word `i` and its value.
fn without(i: usize) -> Vec<&'static str> {
    let mut v: Vec<&str> = RECORD.to_vec();
    v.drain(i..=i + 1);
    v
}

/// `--trust-anchor` for each of `anchors`, as words.
fn anchor_flags(anchors: &[String]) -> Vec<&str> {
    anchors
        .iter()
        .flat_map(|a| ["--trust-anchor", a.as_str()])
        .collect()
}

/// `RECORD`'s words up to the verification, with `anchors` as its trust anchors.
fn verified_with(anchors: &[String]) -> Vec<&str> {
    let mut v: Vec<&str> = RECORD[..13].to_vec();
    v.extend(anchor_flags(anchors));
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

/// Sends `verb` to a scripted 201 and checks the request: `POST {PATH}` with the bearer, a JSON body of its
/// `Content-Length`, and exactly the five record members (so no key, password or token member can be among them).
/// Returns the sent body.
fn record_sends(f: &Fixture, verb: &[&str]) -> serde_json::Value {
    let got = serve_script(&f.l, &f.cfg, vec![(201, VIEW)]);
    let (code, out, err) = f.call(&f.pin, verb);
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
    let body = json(&body);
    let mut keys: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "account",
            "artifact_digest",
            "host_key_fingerprint",
            "trust_anchors",
            "verification"
        ],
        "{verb:?}"
    );
    body
}

/// ALLOW: record sends `POST /dev/v1/sessions/{ds}/core-bootstraps` with the bearer and exactly `{host_key_fingerprint,
/// account, artifact_digest, verification, trust_anchors}`: a `verified` core with one anchor, a
/// `not_required_development` core (`trust_anchors` empty), 8 anchors in the order given, at the edges of the
/// console's rules (a 32-byte account starting with `_`, a 64-byte anchor of every allowed byte class, a digest of
/// `f`s, a host key of every base64 class), and the options before the session ID; the 201's view is printed and the
/// exit is 0.
#[test]
fn dev_core_bootstraps_record_sends_exactly_the_record() {
    let f = Fixture::new("cbs-record");
    assert_eq!(HOST_KEY.len(), "SHA256:".len() + 43);
    let account32 = format!("_{}", "a0_-".repeat(7) + "bcd");
    let anchor64 = format!("{}z", "a.b_c-9".repeat(9));
    let eight: Vec<String> = (1..=7)
        .map(|n| format!("anchor-{n}"))
        .chain([anchor64.clone()])
        .collect();
    let fs = format!("sha256:{}", "f".repeat(64));
    let key2 = format!("SHA256:{}", "Zz9+/".repeat(8) + "AbC");
    assert_eq!(account32.len(), 32);
    assert_eq!(anchor64.len(), 64);
    assert_eq!(key2.len(), HOST_KEY.len());
    let cases: Vec<(Vec<&str>, serde_json::Value)> = vec![
        (
            RECORD.to_vec(),
            serde_json::json!({
                "host_key_fingerprint": HOST_KEY,
                "account": "ubuntu",
                "artifact_digest": DIGEST,
                "verification": "verified",
                "trust_anchors": ["nv-stx-dev-root"],
            }),
        ),
        (
            RECORD_DEV.to_vec(),
            serde_json::json!({
                "host_key_fingerprint": HOST_KEY,
                "account": "ubuntu",
                "artifact_digest": DIGEST,
                "verification": "not_required_development",
                "trust_anchors": [],
            }),
        ),
        (
            verified_with(&eight),
            serde_json::json!({
                "host_key_fingerprint": HOST_KEY,
                "account": "ubuntu",
                "artifact_digest": DIGEST,
                "verification": "verified",
                "trust_anchors": eight,
            }),
        ),
        (
            {
                let mut v = replace(6, &key2);
                v[8] = &account32;
                v[10] = &fs;
                v
            },
            serde_json::json!({
                "host_key_fingerprint": key2,
                "account": account32,
                "artifact_digest": fs,
                "verification": "verified",
                "trust_anchors": ["nv-stx-dev-root"],
            }),
        ),
        (
            vec![
                "console",
                "dev",
                "core-bootstraps",
                "record",
                "--trust-anchor",
                "b",
                "--verification",
                "verified",
                "--trust-anchor",
                "a",
                "--bootstrap-artifact",
                DIGEST,
                "--bootstrap-account",
                "a",
                "--host-key",
                HOST_KEY,
                DS,
            ],
            serde_json::json!({
                "host_key_fingerprint": HOST_KEY,
                "account": "a",
                "artifact_digest": DIGEST,
                "verification": "verified",
                "trust_anchors": ["b", "a"],
            }),
        ),
    ];
    for (verb, want) in cases {
        assert_eq!(record_sends(&f, &verb), want, "{verb:?}");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: list sends `GET /dev/v1/sessions/{ds}/core-bootstraps` and show `GET …/core-bootstraps/{seq}` (seq 1 and
/// `u32::MAX`), each with the bearer and no body; the 200 is printed, exit 0.
#[test]
fn dev_core_bootstraps_list_and_show_get_the_records() {
    let f = Fixture::new("cbs-read");
    assert_eq!(json(ITEMS)["items"][0], json(VIEW));
    let max = u32::MAX.to_string();
    let show_max = ["console", "dev", "core-bootstraps", "show", DS, &max];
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

/// ALLOW at the largest record the console's rules allow (a 32-byte account and 8 trust anchors of 64 bytes each): it
/// goes out whole and stays under the console's 16 KiB request bound, which therefore never binds for this route
/// (worked out independently of the CLI: the body is measured as sent).
#[test]
fn dev_core_bootstraps_largest_record_fits_the_consoles_body_bound() {
    let f = Fixture::new("cbs-max");
    let account32 = "a".repeat(32);
    let anchors: Vec<String> = (0..8).map(|n| format!("{n}{}", "x".repeat(63))).collect();
    let fs = format!("sha256:{}", "f".repeat(64));
    let mut verb = replace(8, &account32);
    verb[10] = &fs;
    verb.truncate(13);
    verb.extend(anchor_flags(&anchors));
    let got = serve_script(&f.l, &f.cfg, vec![(201, VIEW)]);
    let (code, _, err) = f.call(&f.pin, &verb);
    assert_eq!(code, 0, "{err}");
    let (_, body) = sent(&got.recv().unwrap());
    assert!(body.len() < 16 * 1024, "{}", body.len());
    assert!(body.len() < 1024, "{}", body.len());
    assert_eq!(json(&body)["trust_anchors"], serde_json::json!(anchors));
    assert_eq!(json(&body)["account"], account32);
    let _ = std::fs::remove_dir_all(&f.d);
}

/// One scripted refusal: why, the verb, the status and problem the console answers, the exit and a needle on stdout.
type Refusal<'a> = (&'a str, Vec<&'a str>, u16, &'static str, u8, &'a str);

/// DENY: what the console refuses never exits 0. A session without the `core_bootstraps` operation is
/// `CON_ACTION_NOT_DELEGATED` (4); the record cap is `ERR_LIMIT_EXCEEDED` (2); an artifact the session has not
/// recorded, a missing, expired or stopped session, another administrator's session and a console that is not `pdk`
/// all answer the same concealed 404 (5) on record (both verifications), and a missing or foreign session, a non-`pdk`
/// console and a seq naming no record on list and show.
#[test]
fn dev_core_bootstrap_refusals_exit_by_their_problem() {
    let f = Fixture::new("cbs-deny");
    let mut cases: Vec<Refusal<'_>> = vec![
        (
            "no core_bootstraps operation",
            RECORD.to_vec(),
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (
            "no core_bootstraps operation, development core",
            RECORD_DEV.to_vec(),
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (
            "the session's 256 records",
            RECORD.to_vec(),
            400,
            LIMIT,
            2,
            "ERR_LIMIT_EXCEEDED",
        ),
        (
            "an artifact the session has not recorded",
            replace(
                10,
                "sha256:ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
            ),
            404,
            CONCEALED,
            5,
            "not_found",
        ),
    ];
    for why in [
        "no such session",
        "an expired session",
        "a stopped session",
        "another administrator's session",
        "a console that is not pdk",
    ] {
        cases.push((why, RECORD.to_vec(), 404, CONCEALED, 5, "not_found"));
        cases.push((why, RECORD_DEV.to_vec(), 404, CONCEALED, 5, "not_found"));
    }
    for why in [
        "no such session",
        "another administrator's session",
        "a console that is not pdk",
    ] {
        cases.push((why, LIST.to_vec(), 404, CONCEALED, 5, "not_found"));
        cases.push((why, SHOW.to_vec(), 404, CONCEALED, 5, "not_found"));
    }
    cases.push((
        "a seq naming no record",
        SHOW.to_vec(),
        404,
        CONCEALED,
        5,
        "not_found",
    ));
    for (why, verb, status, problem, exit, needle) in cases {
        let got = serve_script(&f.l, &f.cfg, vec![(status, problem)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, exit, "{why}: {verb:?}: {err}");
        assert!(err.contains(&format!("HTTP {status}")), "{why}: {err}");
        assert!(out.contains(needle), "{why}: {out}");
        assert!(!err.contains("may have written"), "{why}: {err}");
        assert!(
            !got.recv().unwrap().is_empty(),
            "{why}: the request went out"
        );
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a record whose answer was lost after the request went out is `outcome_unknown` (12), never 0 and never
/// "nothing done", and stderr says the record may have been written and how to check; a lost list or show is a read
/// (13).
#[test]
fn a_lost_answer_to_a_core_bootstrap_record_is_outcome_unknown() {
    let f = Fixture::new("cbs-lost");
    for (verb, exit, may) in [
        (&RECORD[..], 12, true),
        (&RECORD_DEV[..], 12, true),
        (&LIST[..], 13, false),
        (&SHOW[..], 13, false),
    ] {
        let got = serve_and_drop(&f.l, &f.cfg);
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, exit, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(err.contains("no response"), "{err}");
        assert_eq!(
            err.contains("may have written the core-bootstrap record"),
            may,
            "{err}"
        );
        if may {
            assert!(
                err.contains(&format!("console dev core-bootstraps list {DS}")),
                "{err}"
            );
        }
        assert!(!got.recv().unwrap().is_empty(), "the request went out");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: the record never carries an SSH credential, so the CLI has no option that could take one: a key, a
/// password, a token or an identity file on record (or any other verb) is a usage error (2) before any connection,
/// and none of the record's options is credential-shaped.
#[test]
fn dev_core_bootstraps_record_takes_no_credential() {
    let f = Fixture::new("cbs-cred");
    for o in super::super::dev_core_bootstraps::FLAGS {
        for word in [
            "password", "secret", "token", "private", "ssh-key", "identity",
        ] {
            assert!(!o.contains(word), "{o}");
        }
    }
    for opt in [
        "--ssh-key",
        "--key",
        "--private-key",
        "--identity-file",
        "--password",
        "--passphrase",
        "--token",
        "--ssh-password",
        "--secret",
    ] {
        for verb in [
            with(&[opt, "x"]),
            dev_with(&[opt, "x"]),
            vec!["console", "dev", "core-bootstraps", "list", DS, opt, "x"],
        ] {
            let (code, out, err) = f.call(&f.pin, &verb);
            assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
            assert!(out.is_empty(), "{verb:?}");
            assert!(no_connection(&f.l), "{verb:?} connected");
        }
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a session ID that is not one (or could reshape the path), a seq not in the console's form, a bad host key,
/// account, artifact digest or verification, trust anchors the console refuses (0 or 9 on a verified core, any on a
/// development core, a bad form, a repeat), a missing or repeated option, an option without its value, the record
/// options on any other verb (and on `console dev bundles create` and the other dev verbs), and the other
/// `console dev` verbs' options on record are usage errors (2) before any connection.
#[test]
fn dev_core_bootstrap_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("cbs-opts");
    let hex64 = "0".repeat(64);
    let over = (u64::from(u32::MAX) + 1).to_string();
    let anchor65 = "a".repeat(65);
    let account33 = "a".repeat(33);
    let nine: Vec<String> = (1..=9).map(|n| format!("anchor-{n}")).collect();
    let b64_42 = format!("SHA256:{}", "A".repeat(42));
    let b64_44 = format!("SHA256:{}", "A".repeat(44));
    let b64_pad = format!("SHA256:{}=", "A".repeat(42));
    let b64_url = format!("SHA256:{}-", "A".repeat(42));
    let b64_url2 = format!("SHA256:{}_", "A".repeat(42));
    let b64_space = format!("SHA256:{} ", "A".repeat(42));
    let lower_prefix = format!("sha256:{}", "A".repeat(43));
    let no_prefix = "A".repeat(43);
    let md5 = format!("MD5:{}", ["aa"; 16].join(":"));
    let show = |n: &'static str| vec!["console", "dev", "core-bootstraps", "show", DS, n];
    let mut bad: Vec<Vec<&str>> = vec![
        // session IDs: not an ID, a path, a reshaped path or query, another kind's ID, missing
        replace(4, "ds_x"),
        replace(4, "../../v1/system/registered-devices"),
        replace(4, "ds_00000000000000000000000001/artifacts"),
        replace(4, "ds_00000000000000000000000001?x=1"),
        replace(4, ND1),
        RECORD[..4]
            .iter()
            .chain(RECORD[5..].iter())
            .copied()
            .collect(),
        vec!["console", "dev", "core-bootstraps", "list", "ds_x"],
        vec![
            "console",
            "dev",
            "core-bootstraps",
            "list",
            "ds_00000000000000000000000001/../bundles",
        ],
        vec!["console", "dev", "core-bootstraps", "list", ND1],
        vec!["console", "dev", "core-bootstraps", "list"],
        vec!["console", "dev", "core-bootstraps", "show", "ds_x", "1"],
        vec!["console", "dev", "core-bootstraps", "show", DS],
        // seqs: 0, a leading zero, negative, a sign, a fraction, hex, non-numeric, empty, 11 digits, a path, a query
        show("0"),
        show("01"),
        show("-1"),
        show("+1"),
        show("1.0"),
        show("0x1"),
        show("one"),
        show(""),
        show("10000000000"),
        show("1/cancel"),
        show("1?x=1"),
        show("../1"),
        // host keys: no prefix, a lowercase prefix, 42 or 44 characters, padding, base64url bytes, a space, MD5 form,
        // the bare prefix
        replace(6, &no_prefix),
        replace(6, &lower_prefix),
        replace(6, &b64_42),
        replace(6, &b64_44),
        replace(6, &b64_pad),
        replace(6, &b64_url),
        replace(6, &b64_url2),
        replace(6, &b64_space),
        replace(6, &md5),
        replace(6, "SHA256:"),
        // accounts: 33 bytes, uppercase, a digit or a dash first, a dot, an at sign, a space, a colon, non-ASCII
        replace(8, &account33),
        replace(8, "Ubuntu"),
        replace(8, "0admin"),
        replace(8, "-admin"),
        replace(8, "a.b"),
        replace(8, "a@b"),
        replace(8, "a b"),
        replace(8, "root:x"),
        replace(8, "caf\u{e9}"),
        // artifact digests: no prefix, another prefix, uppercase, short, long, a slash
        replace(10, &DIGEST["sha256:".len()..]),
        replace(10, "sha512:00"),
        replace(
            10,
            "SHA256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        replace(
            10,
            "sha256:00112233445566778899AABBCCDDEEFF00112233445566778899aabbccddeeff",
        ),
        replace(10, &DIGEST[..DIGEST.len() - 1]),
        replace(
            10,
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0",
        ),
        replace(
            10,
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddee/f",
        ),
        // verifications: another case, another separator, other words
        replace(12, "Verified"),
        replace(12, "VERIFIED"),
        replace(12, "not-required-development"),
        replace(12, "notRequiredDevelopment"),
        replace(12, "none"),
        replace(12, "signed"),
        replace(12, "verified "),
        // trust anchors: none or 9 on a verified core, any on a development core, empty, uppercase, 65 bytes, a slash,
        // a space, a colon, non-ASCII, repeated
        RECORD[..13].to_vec(),
        verified_with(&nine),
        dev_with(&["--trust-anchor", "nv-stx-dev-root"]),
        replace(14, "Root"),
        replace(14, &anchor65),
        replace(14, "a/b"),
        replace(14, "a b"),
        replace(14, "a:b"),
        replace(14, "caf\u{e9}"),
        with(&["--trust-anchor", "nv-stx-dev-root"]),
        with(&["--trust-anchor", "b", "--trust-anchor", "nv-stx-dev-root"]),
        // each required option missing, given twice, or without its value
        without(5),
        without(7),
        without(9),
        without(11),
        RECORD[..5].to_vec(),
        with(&["--host-key", HOST_KEY]),
        with(&["--bootstrap-account", "ubuntu"]),
        with(&["--bootstrap-artifact", DIGEST]),
        with(&["--verification", "verified"]),
        dev_with(&["--verification", "not_required_development"]),
        replace(6, ""),
        replace(8, ""),
        replace(10, ""),
        replace(12, ""),
        replace(14, ""),
        with(&["--trust-anchor"]),
        with(&["--host-key"]),
        // the record options on another verb of this command
        vec![
            "console",
            "dev",
            "core-bootstraps",
            "list",
            DS,
            "--host-key",
            HOST_KEY,
        ],
        vec![
            "console",
            "dev",
            "core-bootstraps",
            "show",
            DS,
            "1",
            "--trust-anchor",
            "a",
        ],
        // the record options on the earlier dev verbs and on console verbs
        vec![
            "console",
            "dev",
            "bundles",
            "create",
            DS,
            "--bundle-label",
            "repro-1",
            "--host-key",
            HOST_KEY,
        ],
        vec![
            "console",
            "dev",
            "bundles",
            "create",
            DS,
            "--bundle-label",
            "repro-1",
            "--bootstrap-artifact",
            DIGEST,
        ],
        vec![
            "console",
            "dev",
            "bundles",
            "create",
            DS,
            "--bundle-label",
            "repro-1",
            "--trust-anchor",
            "a",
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
            "--verification",
            "verified",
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
            "core_bootstraps",
            "--bootstrap-account",
            "ubuntu",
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
            "--host-key",
            HOST_KEY,
        ],
        vec!["console", "devices", "list", "--host-key", HOST_KEY],
        vec!["console", "groups", "list", "--trust-anchor", "a"],
        vec![
            "console",
            "authorizations",
            "list",
            "--bootstrap-artifact",
            DIGEST,
        ],
        // the earlier `console dev` verbs' options on record: one shared list, each verb refuses the rest
        with(&["--card", ND1]),
        with(&["--workspace", "ws1"]),
        with(&["--operations", "core_bootstraps"]),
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
        // other verbs' options, an option this verb does not have, no or an unknown verb or an extra word
        with(&["--label", "x"]),
        with(&["--if-match", "1"]),
        with(&["--reason", "x"]),
        with(&["--user-code", "ABCD"]),
        with(&["--fingerprint", "nvfp1:x"]),
        with(&["--actions", "dev"]),
        with(&["--account", "ubuntu"]),
        vec!["console", "dev", "core-bootstraps"],
        vec!["console", "dev", "core-bootstraps", "delete", DS, "1"],
        vec!["console", "dev", "core-bootstraps", "list", DS, "extra"],
        vec![
            "console",
            "dev",
            "core-bootstraps",
            "show",
            DS,
            "1",
            "extra",
        ],
        vec!["console", "dev", "core-bootstrap", "list", DS],
        with(&["extra"]),
    ];
    let seq_over: Vec<String> = ["console", "dev", "core-bootstraps", "show", DS, &over]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    bad.push(seq_over.iter().map(String::as_str).collect());
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
