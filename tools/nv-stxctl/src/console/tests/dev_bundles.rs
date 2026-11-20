//! `console dev bundles …` (WP-D1-04) through the console harness of [`super`] (the in-process `console-tls-v1`
//! server that records every byte it is sent and answers what the test scripts, with the problem documents the real
//! `nv-stx-console` renders for the same refusals).
//!
//! - ALLOW: create sends `POST /dev/v1/sessions/{ds}/bundles` with `label`, `cards` only when a card is given and
//!   `artifact_digests` always, and a 201 exits 0 with the view printed; list and show send `GET …/bundles` and
//!   `GET …/bundles/{seq}` with the bearer and no body.
//! - DENY: a card the session did not pin is `CON_TARGET_MISMATCH` (4); a session without the `bundles` operation is
//!   `CON_ACTION_NOT_DELEGATED` (4); the session's bundle cap is `ERR_LIMIT_EXCEEDED` (2); an artifact the session did
//!   not record, a missing, expired, stopped or foreign session, a console that is not `pdk` and a seq naming no
//!   bundle are the concealed 404 (5); a lost answer to create is 12; every malformed argument is 2 with no
//!   connection.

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
const DIGEST2: &str = "sha256:ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
const PATH: &str = "/dev/v1/sessions/ds_00000000000000000000000001/bundles";
const VIEW: &str = r#"{"session_id":"ds_00000000000000000000000001","seq":1,"label":"repro-1","cards":["nd_00000000000000000000000001"],"artifact_digests":["sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"],"consistency":"crash_consistent","state":"requested","bundle_digest":null,"created_at":"2026-11-09T00:00:00.000Z"}"#;
const ITEMS: &str = r#"{"items":[{"session_id":"ds_00000000000000000000000001","seq":1,"label":"repro-1","cards":["nd_00000000000000000000000001"],"artifact_digests":["sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"],"consistency":"crash_consistent","state":"requested","bundle_digest":null,"created_at":"2026-11-09T00:00:00.000Z"}]}"#;
/// `ERR_CONCEALED_NOT_FOUND` as the console renders it: no `detail_code` (per SEAM-20 INV-ERR-06).
const CONCEALED: &str = "{\"type\":\"urn:nv-stx:problem:not_found\",\"title\":\"Not found\",\"status\":404,\
\"code\":\"not_found\",\"detail\":\"The resource does not exist.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `CON_ACTION_NOT_DELEGATED`: the session's `permitted_operations` lacks `bundles`.
const NOT_DELEGATED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"CON_ACTION_NOT_DELEGATED\",\
\"detail\":\"The route is not delegable over the console channel or its action group is not in effect.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `CON_TARGET_MISMATCH`: a card the session did not pin (target confinement).
const TARGET_MISMATCH: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"CON_TARGET_MISMATCH\",\
\"detail\":\"The request targets another node.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `ERR_LIMIT_EXCEEDED`: the session already holds its 64 bundles.
const LIMIT: &str = "{\"type\":\"urn:nv-stx:problem:limit_exceeded\",\"title\":\"Limit exceeded\",\
\"status\":400,\"code\":\"limit_exceeded\",\"detail_code\":\"ERR_LIMIT_EXCEEDED\",\
\"detail\":\"A documented limit was exceeded.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

const CREATE: [&str; 7] = [
    "console",
    "dev",
    "bundles",
    "create",
    DS,
    "--bundle-label",
    "repro-1",
];
const LIST: [&str; 5] = ["console", "dev", "bundles", "list", DS];
const SHOW: [&str; 6] = ["console", "dev", "bundles", "show", DS, "1"];

/// The head and the body a request sent.
fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap()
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

/// Node ID `n` in canonical text (decimal digits are Crockford digits).
fn card(n: u32) -> String {
    format!("nd_{n:026}")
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

/// ALLOW: create sends `POST /dev/v1/sessions/{ds}/bundles` with the bearer and `{label, cards?, artifact_digests}`:
/// the label alone (no `cards`, so the console defaults to every card; `artifact_digests` empty), with cards, with
/// artifacts, with both (each in the order given), at the edges of the console's rules (a 64-byte label of every
/// allowed byte class, 16 cards, a digest of `f`s), and the options before the session ID; the 201's view is printed
/// and the exit is 0.
#[test]
fn dev_bundles_create_sends_label_cards_and_artifacts() {
    let f = Fixture::new("bun-create");
    let label64 = format!("{}z", "a.b_c-9".repeat(9));
    let sixteen: Vec<String> = (1..=16).map(card).collect();
    let sixteen_flags: Vec<&str> = sixteen
        .iter()
        .flat_map(|c| ["--bundle-card", c.as_str()])
        .collect();
    let fs = format!("sha256:{}", "f".repeat(64));
    let cases: Vec<(Vec<&str>, serde_json::Value)> = vec![
        (
            CREATE.to_vec(),
            serde_json::json!({ "label": "repro-1", "artifact_digests": [] }),
        ),
        (
            with(&["--bundle-card", ND2, "--bundle-card", ND1]),
            serde_json::json!({ "label": "repro-1", "cards": [ND2, ND1], "artifact_digests": [] }),
        ),
        (
            with(&["--bundle-artifact", DIGEST2, "--bundle-artifact", DIGEST]),
            serde_json::json!({ "label": "repro-1", "artifact_digests": [DIGEST2, DIGEST] }),
        ),
        (
            with(&[
                "--bundle-artifact",
                DIGEST,
                "--bundle-card",
                ND1,
                "--bundle-artifact",
                &fs,
            ]),
            serde_json::json!({ "label": "repro-1", "cards": [ND1], "artifact_digests": [DIGEST, fs] }),
        ),
        (
            {
                let mut v = replace(6, &label64);
                v.extend(sixteen_flags.iter().copied());
                v
            },
            serde_json::json!({ "label": label64, "cards": sixteen, "artifact_digests": [] }),
        ),
        (
            vec![
                "console",
                "dev",
                "bundles",
                "create",
                "--bundle-card",
                ND1,
                "--bundle-label",
                "a",
                DS,
            ],
            serde_json::json!({ "label": "a", "cards": [ND1], "artifact_digests": [] }),
        ),
    ];
    assert_eq!(label64.len(), 64);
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
        // exactly these members: no `cards: null` and no empty `cards` for an absent option
        assert_eq!(json(&body), want, "{verb:?}");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: list sends `GET /dev/v1/sessions/{ds}/bundles` and show `GET …/bundles/{seq}` (seq 1 and `u32::MAX`), each
/// with the bearer and no body; the 200 is printed, exit 0.
#[test]
fn dev_bundles_list_and_show_get_the_records() {
    let f = Fixture::new("bun-read");
    assert_eq!(json(ITEMS)["items"][0], json(VIEW));
    let max = u32::MAX.to_string();
    let show_max = ["console", "dev", "bundles", "show", DS, &max];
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

/// S2.13 EX-D1-15. ALLOW: export sends `POST /dev/v1/sessions/{ds}/bundles/{seq}/export` with the bearer and an empty
/// body, and prints the 200's document bytes unchanged under `--output json` (so their SHA-256 is the bundle digest).
/// DENY: the console's canary-scan refusal (`MGT_FIELD_INVALID`, 422) exits 2 and prints only the problem; a seq
/// outside the console's form is 2 with no connection.
#[test]
fn dev_bundles_export_posts_no_body_and_prints_the_document_bytes() {
    let f = Fixture::new("bun-export");
    let doc = r#"{"bundle_id":1,"schema":"nv-stx.repro-bundle.v1"}"#;
    let export = ["console", "dev", "bundles", "export", DS, "1"];
    let got = serve_script(&f.l, &f.cfg, vec![(200, doc)]);
    let (code, out, err) = f.call(&f.pin, &export);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with(doc), "{out}");
    let (head, body) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with(&format!("POST {PATH}/1/export HTTP/1.1\r\n")),
        "{head}"
    );
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
        "{head}"
    );
    assert!(head.contains("\r\nContent-Length: 0\r\n"), "{head}");
    assert_eq!(body, "");
    // the console's canary-scan refusal
    let refused = "{\"type\":\"urn:nv-stx:problem:validation_failed\",\"title\":\"Validation failed\",\
\"status\":422,\"code\":\"validation_failed\",\"detail_code\":\"MGT_FIELD_INVALID\",\
\"detail\":\"One or more fields failed validation.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    let got = serve_script(&f.l, &f.cfg, vec![(422, refused)]);
    let (code, out, _) = f.call(&f.pin, &export);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("MGT_FIELD_INVALID") && !out.contains("schema"),
        "{out}"
    );
    let _ = got.recv().unwrap();
    let _ = std::fs::remove_dir_all(&f.d);
}

/// One scripted refusal: why, the verb, the status and problem the console answers, the exit and a needle on stdout.
type Refusal<'a> = (&'a str, Vec<&'a str>, u16, &'static str, u8, &'a str);

/// DENY: what the console refuses never exits 0. A card outside the session is `CON_TARGET_MISMATCH` (4); a session
/// without the `bundles` operation is `CON_ACTION_NOT_DELEGATED` (4); the bundle cap is `ERR_LIMIT_EXCEEDED` (2); an
/// artifact the session has not recorded, a missing, expired or stopped session, another administrator's session and
/// a console that is not `pdk` all answer the same concealed 404 (5) on create, and a missing or foreign session, a
/// non-`pdk` console and a seq naming no bundle on list and show.
#[test]
fn dev_bundle_refusals_exit_by_their_problem() {
    let f = Fixture::new("bun-deny");
    let mut cases: Vec<Refusal<'_>> = vec![
        (
            "a card the session did not pin",
            with(&["--bundle-card", ND2]),
            403,
            TARGET_MISMATCH,
            4,
            "CON_TARGET_MISMATCH",
        ),
        (
            "no bundles operation",
            CREATE.to_vec(),
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (
            "the session's 64 bundles",
            CREATE.to_vec(),
            400,
            LIMIT,
            2,
            "ERR_LIMIT_EXCEEDED",
        ),
        (
            "an artifact the session has not recorded",
            with(&["--bundle-artifact", DIGEST2]),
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
        cases.push((why, CREATE.to_vec(), 404, CONCEALED, 5, "not_found"));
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
        "a seq naming no bundle",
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
        assert!(!err.contains("may have recorded"), "{why}: {err}");
        assert!(
            !got.recv().unwrap().is_empty(),
            "{why}: the request went out"
        );
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a create whose answer was lost after the request went out is `outcome_unknown` (12), never 0 and never
/// "nothing done", and stderr says the bundle may have been recorded and how to check; a lost list or show is a read
/// (13).
#[test]
fn a_lost_answer_to_create_is_outcome_unknown() {
    let f = Fixture::new("bun-lost");
    for (verb, exit, may) in [
        (&CREATE[..], 12, true),
        (&LIST[..], 13, false),
        (&SHOW[..], 13, false),
    ] {
        let got = serve_and_drop(&f.l, &f.cfg);
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, exit, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(err.contains("no response"), "{err}");
        assert_eq!(err.contains("may have recorded the bundle"), may, "{err}");
        if may {
            assert!(
                err.contains(&format!("console dev bundles list {DS}")),
                "{err}"
            );
        }
        assert!(!got.recv().unwrap().is_empty(), "the request went out");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a session ID that is not one (or could reshape the path), a seq not in the console's form, a bad label, card
/// or artifact digest, a repeated card or digest (the console refuses both), more cards or digests than it takes, a
/// missing or repeated `--bundle-label`, an option without its value, the create options on any other verb (and on
/// `console dev artifacts record`), and the other `console dev` verbs' options on create are usage errors (2) before
/// any connection.
#[test]
fn dev_bundle_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("bun-opts");
    let label65 = "a".repeat(65);
    let hex64 = "0".repeat(64);
    let over = (u64::from(u32::MAX) + 1).to_string();
    let seventeen: Vec<String> = (1..=17).map(card).collect();
    let digests: Vec<String> = (0..=256u32).map(|n| format!("sha256:{n:064x}")).collect();
    let show = |n: &'static str| vec!["console", "dev", "bundles", "show", DS, n];
    let mut bad: Vec<Vec<&str>> = vec![
        // session IDs: not an ID, a path, a reshaped path or query, another kind's ID, missing
        replace(4, "ds_x"),
        replace(4, "../../v1/system/registered-devices"),
        replace(4, "ds_00000000000000000000000001/artifacts"),
        replace(4, "ds_00000000000000000000000001?x=1"),
        replace(4, ND1),
        vec!["console", "dev", "bundles", "create", "--bundle-label", "x"],
        vec!["console", "dev", "bundles", "list", "ds_x"],
        vec![
            "console",
            "dev",
            "bundles",
            "list",
            "ds_00000000000000000000000001/../builds",
        ],
        vec!["console", "dev", "bundles", "list", ND1],
        vec!["console", "dev", "bundles", "list"],
        vec!["console", "dev", "bundles", "show", "ds_x", "1"],
        vec!["console", "dev", "bundles", "show", DS],
        // seqs: 0, a leading zero, negative, a sign, a fraction, hex, non-numeric, empty, past u32::MAX, 11 digits,
        // a path, a query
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
        // labels: empty, uppercase, 65 bytes, a slash, a space, a colon, non-ASCII
        replace(6, ""),
        replace(6, "Repro"),
        replace(6, &label65),
        replace(6, "a/b"),
        replace(6, "a b"),
        replace(6, "a:b"),
        replace(6, "caf\u{e9}"),
        // cards: not an ID, another kind's ID, uppercase prefix, all zeros, repeated
        with(&["--bundle-card", "nd_x"]),
        with(&["--bundle-card", DS]),
        with(&["--bundle-card", "ND_00000000000000000000000001"]),
        with(&["--bundle-card", "nd_00000000000000000000000000"]),
        with(&["--bundle-card", ""]),
        with(&[
            "--bundle-card",
            ND1,
            "--bundle-card",
            ND2,
            "--bundle-card",
            ND1,
        ]),
        // artifact digests: no prefix, another prefix, uppercase, short, long, a slash, empty, repeated
        with(&["--bundle-artifact", &DIGEST["sha256:".len()..]]),
        with(&["--bundle-artifact", "sha512:00"]),
        with(&[
            "--bundle-artifact",
            "SHA256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ]),
        with(&[
            "--bundle-artifact",
            "sha256:00112233445566778899AABBCCDDEEFF00112233445566778899aabbccddeeff",
        ]),
        with(&["--bundle-artifact", &DIGEST[..DIGEST.len() - 1]]),
        with(&[
            "--bundle-artifact",
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0",
        ]),
        with(&[
            "--bundle-artifact",
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddee/f",
        ]),
        with(&["--bundle-artifact", ""]),
        with(&["--bundle-artifact", DIGEST, "--bundle-artifact", DIGEST]),
        // the label missing, given twice, without a value
        CREATE[..5].to_vec(),
        vec![
            "console",
            "dev",
            "bundles",
            "create",
            DS,
            "--bundle-card",
            ND1,
        ],
        with(&["--bundle-label", "x"]),
        CREATE[..6].to_vec(),
        with(&["--bundle-card"]),
        with(&["--bundle-artifact"]),
        // the create options on another verb, and on `console dev artifacts record`
        vec![
            "console",
            "dev",
            "bundles",
            "list",
            DS,
            "--bundle-label",
            "x",
        ],
        vec![
            "console",
            "dev",
            "bundles",
            "show",
            DS,
            "1",
            "--bundle-card",
            ND1,
        ],
        vec![
            "console",
            "dev",
            "bundles",
            "list",
            DS,
            "--bundle-artifact",
            DIGEST,
        ],
        vec!["console", "devices", "list", "--bundle-label", "x"],
        vec!["console", "groups", "list", "--bundle-card", ND1],
        vec![
            "console",
            "authorizations",
            "list",
            "--bundle-artifact",
            DIGEST,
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
            "--bundle-label",
            "x",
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
            "bundles",
            "--bundle-card",
            ND1,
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
            "--bundle-label",
            "x",
        ],
        // the earlier `console dev` verbs' options on create: one shared list, each verb refuses the rest
        with(&["--card", ND1]),
        with(&["--workspace", "ws1"]),
        with(&["--operations", "bundles"]),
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
        // other verbs' options, an option this verb does not have, no or an unknown verb or an extra word
        with(&["--label", "x"]),
        with(&["--if-match", "1"]),
        with(&["--reason", "x"]),
        with(&["--user-code", "ABCD"]),
        with(&["--fingerprint", "nvfp1:x"]),
        with(&["--actions", "dev"]),
        vec!["console", "dev", "bundles"],
        vec!["console", "dev", "bundles", "delete", DS, "1"],
        vec!["console", "dev", "bundles", "list", DS, "extra"],
        vec!["console", "dev", "bundles", "show", DS, "1", "extra"],
        with(&["extra"]),
    ];
    let seq_over = show_owned(&over);
    bad.push(seq_over.iter().map(String::as_str).collect());
    // 17 cards and 257 artifact digests: one past what the console takes
    let mut many_cards = CREATE.to_vec();
    many_cards.extend(seventeen.iter().flat_map(|c| ["--bundle-card", c.as_str()]));
    bad.push(many_cards);
    let mut many_digests = CREATE.to_vec();
    many_digests.extend(
        digests
            .iter()
            .flat_map(|d| ["--bundle-artifact", d.as_str()]),
    );
    bad.push(many_digests);
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW and DENY at the console's 16 KiB request bound (`MAX_BODY_BYTES`, its 413 past it), which binds before its
/// 256-digest count: with no cards, 220 digests fit and 221 do not; with 16 cards, 213 fit and 214 do not (counts
/// worked out independently of this code, and the sent body's length is checked against the bound). What fits goes
/// out whole, in the order given; what does not is a usage error (2) with no connection.
#[test]
fn dev_bundles_create_fits_the_consoles_body_bound() {
    let f = Fixture::new("bun-max");
    let sixteen: Vec<String> = (1..=16).map(card).collect();
    for (cards, fits) in [(Vec::new(), 220u32), (sixteen, 213)] {
        let verb = |n: u32| -> (Vec<String>, Vec<String>) {
            let digests: Vec<String> = (0..n).map(|i| format!("sha256:{i:064x}")).collect();
            let mut v: Vec<String> = CREATE.iter().map(|s| (*s).to_owned()).collect();
            for d in &digests {
                v.extend(["--bundle-artifact".to_owned(), d.clone()]);
            }
            for c in &cards {
                v.extend(["--bundle-card".to_owned(), c.clone()]);
            }
            (v, digests)
        };
        let (over, _) = verb(fits + 1);
        let over: Vec<&str> = over.iter().map(String::as_str).collect();
        let (code, out, err) = f.call(&f.pin, &over);
        assert_eq!(code, EXIT_USAGE, "{} cards: {err}", cards.len());
        assert!(out.is_empty());
        assert!(err.contains("at most 16384"), "{err}");
        assert!(no_connection(&f.l), "{} cards: connected", cards.len());
        let (ok, digests) = verb(fits);
        let ok: Vec<&str> = ok.iter().map(String::as_str).collect();
        let got = serve_script(&f.l, &f.cfg, vec![(201, VIEW)]);
        let (code, _, err) = f.call(&f.pin, &ok);
        assert_eq!(code, 0, "{} cards: {err}", cards.len());
        let (_, body) = sent(&got.recv().unwrap());
        assert!(body.len() <= 16 * 1024, "{}", body.len());
        let mut want = serde_json::json!({ "label": "repro-1", "artifact_digests": digests });
        if !cards.is_empty() {
            want["cards"] = serde_json::json!(cards);
        }
        assert_eq!(json(&body), want);
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// `show <ds> <n>` as owned words.
fn show_owned(n: &str) -> Vec<String> {
    ["console", "dev", "bundles", "show", DS, n]
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}
