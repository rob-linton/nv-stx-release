//! `console dev artifacts …` (WP-D1-04) through the console harness of [`super`] (the in-process `console-tls-v1`
//! server that records every byte it is sent and answers what the test scripts, with the problem documents the real
//! `nv-stx-console` renders for the same refusals).
//!
//! - ALLOW: record sends exactly the members given to `POST /dev/v1/sessions/{ds}/artifacts` and a 201 exits 0 with
//!   the view printed; a repeated digest's 200 (the first record, nothing written) exits 0 and says so; list and show
//!   send `GET …/artifacts` and `GET …/artifacts/{digest}` with the bearer and no body.
//! - DENY: a session without the `artifacts` operation is `CON_ACTION_NOT_DELEGATED` (4); a build seq whose build
//!   carries another digest is `ERR_REVISION_CONFLICT` (6); a missing, expired or foreign session and a console that
//!   is not `pdk` are the concealed 404 (5); a lost answer to record is 12; every malformed argument is 2 with no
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
const DIGEST: &str = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const HEX: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
const PATH: &str = "/dev/v1/sessions/ds_00000000000000000000000001/artifacts";
const VIEW: &str = r#"{"session_id":"ds_00000000000000000000000001","artifact_digest":"sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","package":"hello-plugin","source_digest":null,"target":"aarch64-unknown-linux-gnu","abi":"nvx-abi-1","symbol_digest":null,"build_seq":null,"signature_status":"not_required_development","provenance_status":"unverified","created_at":"2026-11-09T00:00:00.000Z"}"#;
const ITEMS: &str = r#"{"items":[{"session_id":"ds_00000000000000000000000001","artifact_digest":"sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","package":"hello-plugin","source_digest":null,"target":"aarch64-unknown-linux-gnu","abi":"nvx-abi-1","symbol_digest":null,"build_seq":null,"signature_status":"not_required_development","provenance_status":"unverified","created_at":"2026-11-09T00:00:00.000Z"}]}"#;
/// `ERR_CONCEALED_NOT_FOUND` as the console renders it: no `detail_code` (per SEAM-20 INV-ERR-06).
const CONCEALED: &str = "{\"type\":\"urn:nv-stx:problem:not_found\",\"title\":\"Not found\",\"status\":404,\
\"code\":\"not_found\",\"detail\":\"The resource does not exist.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `CON_ACTION_NOT_DELEGATED`: the session's `permitted_operations` lacks `artifacts`.
const NOT_DELEGATED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"CON_ACTION_NOT_DELEGATED\",\
\"detail\":\"The route is not delegable over the console channel or its action group is not in effect.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `ERR_REVISION_CONFLICT`: the named build already carries another digest.
const REVISION_CONFLICT: &str = "{\"type\":\"urn:nv-stx:problem:revision_conflict\",\"title\":\"Revision conflict\",\
\"status\":412,\"code\":\"revision_conflict\",\"detail_code\":\"ERR_REVISION_CONFLICT\",\
\"detail\":\"The expected revision does not match.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"refresh\"},\"effect\":\"none\"}";

const RECORD: [&str; 13] = [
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
];
const LIST: [&str; 5] = ["console", "dev", "artifacts", "list", DS];
const SHOW: [&str; 6] = ["console", "dev", "artifacts", "show", DS, DIGEST];

/// The head and the body a request sent.
fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap()
}

/// `RECORD` with word `i` replaced by `s`.
fn replace(i: usize, s: &str) -> Vec<&str> {
    let mut v: Vec<&str> = RECORD.to_vec();
    v[i] = s;
    v
}

/// `RECORD` with `extra` appended.
fn with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    RECORD
        .iter()
        .copied()
        .chain(extra.iter().copied())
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

/// ALLOW: record sends `POST /dev/v1/sessions/{ds}/artifacts` with the bearer and exactly the members given: the four
/// required ones alone, each optional one alone and all of them, with values at the edges of the console's rules
/// (a 64-byte package, every allowed punctuation byte, build seq 1 and `u32::MAX`), and the options in another order
/// before the session ID; the 201's view is printed and the exit is 0.
#[test]
fn dev_artifacts_record_sends_exactly_the_given_members() {
    let f = Fixture::new("art-record");
    let req = serde_json::json!({
        "artifact_digest": DIGEST,
        "package": "hello-plugin",
        "target": "aarch64-unknown-linux-gnu",
        "abi": "nvx-abi-1",
    });
    let plus = |k: &str, v: serde_json::Value| {
        let mut r = req.clone();
        r[k] = v;
        r
    };
    let package64 = format!("P{}", "a_-9".repeat(15)) + "xyz";
    let max = u32::MAX.to_string();
    let cases: Vec<(Vec<&str>, serde_json::Value)> = vec![
        (RECORD.to_vec(), req.clone()),
        (
            with(&["--source-digest", HEX]),
            plus("source_digest", HEX.into()),
        ),
        (
            with(&["--symbol-digest", HEX]),
            plus("symbol_digest", HEX.into()),
        ),
        (with(&["--build-seq", "1"]), plus("build_seq", 1.into())),
        (
            with(&["--build-seq", &max]),
            plus("build_seq", u32::MAX.into()),
        ),
        (
            with(&[
                "--build-seq",
                "7",
                "--symbol-digest",
                HEX,
                "--source-digest",
                HEX,
            ]),
            serde_json::json!({
                "artifact_digest": DIGEST,
                "package": "hello-plugin",
                "target": "aarch64-unknown-linux-gnu",
                "abi": "nvx-abi-1",
                "source_digest": HEX,
                "symbol_digest": HEX,
                "build_seq": 7,
            }),
        ),
        (
            {
                let mut v = replace(8, &package64);
                v[10] = "x86_64-unknown-linux-gnu.v2";
                v[12] = "a";
                v
            },
            serde_json::json!({
                "artifact_digest": DIGEST,
                "package": package64,
                "target": "x86_64-unknown-linux-gnu.v2",
                "abi": "a",
            }),
        ),
        // the options in another order, before the session ID
        (
            vec![
                "console",
                "dev",
                "artifacts",
                "record",
                "--abi",
                "nvx-abi-1",
                "--artifact-target",
                "aarch64-unknown-linux-gnu",
                "--package",
                "hello-plugin",
                "--artifact-digest",
                DIGEST,
                DS,
            ],
            req.clone(),
        ),
    ];
    assert_eq!(package64.len(), 64);
    for (verb, want) in cases {
        let got = serve_script(&f.l, &f.cfg, vec![(201, VIEW)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{VIEW}\n"), "{verb:?}");
        assert!(!err.contains("nothing was written"), "{err}");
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
        // exactly the members given: no null, no default for an absent option
        assert_eq!(json(&body), want, "{verb:?}");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: a digest the session already holds is the console's 200 with the first record (nothing written): exit 0,
/// the view printed, and stderr says nothing was written.
#[test]
fn a_repeated_digest_prints_the_first_record() {
    let f = Fixture::new("art-repeat");
    let got = serve_script(&f.l, &f.cfg, vec![(200, VIEW)]);
    let (code, out, err) = f.call(&f.pin, &RECORD);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{VIEW}\n"));
    assert!(err.contains("already held this artifact digest"), "{err}");
    assert!(err.contains("nothing was written"), "{err}");
    let (head, _) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with(&format!("POST {PATH} HTTP/1.1\r\n")),
        "{head}"
    );
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: list sends `GET /dev/v1/sessions/{ds}/artifacts` and show `GET …/artifacts/{artifact_digest}`, each with the
/// bearer and no body; the 200 is printed, exit 0, with no repeated-digest note (a read).
#[test]
fn dev_artifacts_list_and_show_get_the_records() {
    let f = Fixture::new("art-read");
    assert_eq!(json(ITEMS)["items"][0], json(VIEW));
    for (verb, path, answer) in [
        (&LIST[..], PATH.to_owned(), ITEMS),
        (&SHOW[..], format!("{PATH}/{DIGEST}"), VIEW),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, answer)]);
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{answer}\n"), "{verb:?}");
        assert!(!err.contains("nothing was written"), "{err}");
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

/// DENY: what the console refuses never exits 0. A session without the `artifacts` operation is
/// `CON_ACTION_NOT_DELEGATED` (4); a build seq whose build carries another digest is `ERR_REVISION_CONFLICT` (6); a
/// missing, expired or stopped session, another administrator's session and a console that is not `pdk` all answer
/// the same concealed 404 (5) on record, and a missing or foreign session and a non-`pdk` console on list and show.
/// One scripted refusal: why, the verb, the status and problem the console answers, the exit and a needle on stdout.
type Refusal<'a> = (&'a str, Vec<&'a str>, u16, &'static str, u8, &'a str);

#[test]
fn dev_artifact_refusals_exit_by_their_problem() {
    let f = Fixture::new("art-deny");
    let conflict = with(&["--build-seq", "1"]);
    let mut cases: Vec<Refusal<'_>> = vec![
        (
            "no artifacts operation",
            RECORD.to_vec(),
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (
            "build 1 has another digest",
            conflict,
            412,
            REVISION_CONFLICT,
            6,
            "ERR_REVISION_CONFLICT",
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
    }
    for why in [
        "no such session",
        "another administrator's session",
        "a console that is not pdk",
    ] {
        cases.push((why, LIST.to_vec(), 404, CONCEALED, 5, "not_found"));
        cases.push((why, SHOW.to_vec(), 404, CONCEALED, 5, "not_found"));
    }
    for (why, verb, status, problem, exit, needle) in cases {
        let got = serve_script(&f.l, &f.cfg, vec![(status, problem)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, exit, "{why}: {verb:?}: {err}");
        assert!(err.contains(&format!("HTTP {status}")), "{why}: {err}");
        assert!(out.contains(needle), "{why}: {out}");
        assert!(!err.contains("nothing was written"), "{why}: {err}");
        assert!(
            !got.recv().unwrap().is_empty(),
            "{why}: the request went out"
        );
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a record whose answer was lost after the request went out is `outcome_unknown` (12), never 0 and never
/// "nothing done", and stderr says the artifact may have been recorded and how to check; a lost list or show is a
/// read (13).
#[test]
fn a_lost_answer_to_record_is_outcome_unknown() {
    let f = Fixture::new("art-lost");
    for (verb, exit, may) in [
        (&RECORD[..], 12, true),
        (&LIST[..], 13, false),
        (&SHOW[..], 13, false),
    ] {
        let got = serve_and_drop(&f.l, &f.cfg);
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, exit, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(err.contains("no response"), "{err}");
        assert_eq!(err.contains("may have recorded the artifact"), may, "{err}");
        if may {
            assert!(
                err.contains(&format!("console dev artifacts show {DS} {DIGEST}")),
                "{err}"
            );
        }
        assert!(!got.recv().unwrap().is_empty(), "the request went out");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a session ID that is not one (or could reshape the path), an artifact digest that is not canonical (on record
/// and on show), a bad source or symbol digest, package, target or ABI, a build seq that is not a build's number, a
/// missing or repeated option, an option without its value, the record options on any other verb, and other verbs'
/// options on these are usage errors (2) before any connection.
#[test]
fn dev_artifact_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("art-opts");
    let upper = DIGEST.to_ascii_uppercase();
    let upper_hex = format!("sha256:{}", HEX.to_ascii_uppercase());
    let short = &DIGEST[..DIGEST.len() - 1];
    let long = format!("{DIGEST}0");
    let bare = &DIGEST["sha256:".len()..];
    let slash = format!("{}/0", &DIGEST[..DIGEST.len() - 2]);
    let package65 = "p".repeat(65);
    let name65 = "a".repeat(65);
    let over = (u64::from(u32::MAX) + 1).to_string();
    /// `RECORD` without the option at word `i` and its value.
    fn without(i: usize) -> Vec<&'static str> {
        RECORD
            .iter()
            .enumerate()
            .filter(|(n, _)| *n != i && *n != i + 1)
            .map(|(_, w)| *w)
            .collect()
    }
    let show = |d: &'static str| vec!["console", "dev", "artifacts", "show", DS, d];
    let mut bad: Vec<Vec<&str>> = vec![
        // session IDs: not an ID, a path, a reshaped path or query, another kind's ID, missing
        replace(4, "ds_x"),
        replace(4, "../../v1/system/registered-devices"),
        replace(4, "ds_00000000000000000000000001/builds"),
        replace(4, "ds_00000000000000000000000001?x=1"),
        replace(4, ND1),
        vec!["console", "dev", "artifacts", "list", "ds_x"],
        vec![
            "console",
            "dev",
            "artifacts",
            "list",
            "ds_00000000000000000000000001/../builds",
        ],
        vec!["console", "dev", "artifacts", "list", ND1],
        vec!["console", "dev", "artifacts", "list"],
        vec!["console", "dev", "artifacts", "show", "ds_x", DIGEST],
        vec!["console", "dev", "artifacts", "show", DS],
        RECORD[..4]
            .iter()
            .copied()
            .chain(RECORD[5..].iter().copied())
            .collect(),
        // artifact digests that are not canonical: an empty one, no `sha256:`, another prefix, a space, a NUL
        replace(6, ""),
        replace(6, bare),
        replace(6, "sha512:00"),
        replace(
            6,
            " sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeef",
        ),
        show(""),
        show("sha256:../../../v1/system/registered-devices"),
        show("sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeef\0"),
        // source and symbol digests: uppercase, short, long, non-hex, prefixed, empty
        with(&[
            "--source-digest",
            "FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100",
        ]),
        with(&["--source-digest", &HEX[1..]]),
        with(&[
            "--source-digest",
            "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100f",
        ]),
        with(&[
            "--source-digest",
            "gfeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
        ]),
        with(&["--source-digest", DIGEST]),
        with(&[
            "--symbol-digest",
            "FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100",
        ]),
        with(&["--symbol-digest", &HEX[1..]]),
        with(&["--symbol-digest", "x"]),
        with(&["--symbol-digest", ""]),
        // packages: empty, a digit or `_` first, 65 bytes, a dot, a slash, a space, non-ASCII
        replace(8, ""),
        replace(8, "9lives"),
        replace(8, "_x"),
        replace(8, &package65),
        replace(8, "a.b"),
        replace(8, "a/b"),
        replace(8, "a b"),
        replace(8, "caf\u{e9}"),
        // targets and ABIs: empty, uppercase, 65 bytes, a slash, a space
        replace(10, ""),
        replace(10, "AARCH64-unknown-linux-gnu"),
        replace(10, &name65),
        replace(10, "aarch64/linux"),
        replace(10, "aarch64 linux"),
        replace(12, ""),
        replace(12, "ABI1"),
        replace(12, &name65),
        replace(12, "abi/1"),
        replace(12, "abi:1"),
        // build seqs: 0, a leading zero, negative, a sign, a fraction, hex, non-numeric, empty, past u32::MAX, 11 digits
        with(&["--build-seq", "0"]),
        with(&["--build-seq", "01"]),
        with(&["--build-seq", "-1"]),
        with(&["--build-seq", "+1"]),
        with(&["--build-seq", "1.0"]),
        with(&["--build-seq", "0x1"]),
        with(&["--build-seq", "one"]),
        with(&["--build-seq", ""]),
        with(&["--build-seq", &over]),
        with(&["--build-seq", "10000000000"]),
        // missing required options, an option given twice, an option without its value
        without(5),
        without(7),
        without(9),
        without(11),
        with(&["--artifact-digest", DIGEST]),
        with(&["--package", "x"]),
        with(&["--artifact-target", "x"]),
        with(&["--abi", "x"]),
        with(&["--source-digest", HEX, "--source-digest", HEX]),
        with(&["--symbol-digest", HEX, "--symbol-digest", HEX]),
        with(&["--build-seq", "1", "--build-seq", "1"]),
        with(&["--build-seq"]),
        RECORD[..12].to_vec(),
        // the record options on another verb
        vec!["console", "dev", "artifacts", "list", DS, "--package", "x"],
        vec![
            "console",
            "dev",
            "artifacts",
            "show",
            DS,
            DIGEST,
            "--abi",
            "x",
        ],
        vec![
            "console",
            "dev",
            "artifacts",
            "list",
            DS,
            "--build-seq",
            "1",
        ],
        vec!["console", "devices", "list", "--artifact-digest", DIGEST],
        vec!["console", "groups", "list", "--artifact-target", "x"],
        vec!["console", "authorizations", "list", "--source-digest", HEX],
        // the other `console dev` verbs' options share one list: each verb refuses the rest, both ways
        with(&["--workspace", "ws1"]),
        with(&["--unit", "x.service"]),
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
            "--package",
            "p",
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
            "--package",
            "p",
        ],
        // other verbs' options on these, and no or an unknown verb or an extra word
        with(&["--if-match", "1"]),
        with(&["--reason", "x"]),
        with(&["--user-code", "ABCD"]),
        with(&["--fingerprint", "nvfp1:x"]),
        with(&["--actions", "dev"]),
        vec!["console", "dev", "artifacts", "list", DS, "--reason", "x"],
        vec!["console", "dev", "artifacts"],
        vec!["console", "dev", "artifacts", "delete", DS, DIGEST],
        vec!["console", "dev", "artifacts", "list", DS, "extra"],
        vec!["console", "dev", "artifacts", "show", DS, DIGEST, "extra"],
        with(&["extra"]),
    ];
    // artifact digests that are not canonical, on record and on show: uppercase, short, long, a slash
    for d in [
        upper.as_str(),
        upper_hex.as_str(),
        short,
        long.as_str(),
        slash.as_str(),
    ] {
        bad.push(replace(6, d));
        bad.push(vec!["console", "dev", "artifacts", "show", DS, d]);
    }
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
