//! `backup|billing|platform status` (WP-D1-14 task 4) against the real `mgmt` chain of `remote::tests::card`, served
//! by a rustls thread built here. Every token here is an obvious fake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::*;
use crate::remote::tests::card;
use crate::remote::{Command, parse_argv, run};

static N: AtomicU32 = AtomicU32::new(0);

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nvstxctl-family-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

const UNAUTHENTICATED: &str = "{\"type\":\"urn:nv-stx:problem:unauthenticated\",\"title\":\"Unauthenticated\",\
\"status\":401,\"code\":\"unauthenticated\",\"detail_code\":\"AUZ_TOKEN_INVALID\",\"detail\":\"The token is not valid.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// A capabilities body whose features are an implemented API-B24 row, then `rows`.
fn caps(rows: &[String]) -> String {
    let mut features = vec![
        r#"{"feature_id":"API-B24","state":"implemented-unqualified","stage":"M0"}"#.to_owned(),
    ];
    features.extend(rows.iter().cloned());
    format!(
        r#"{{"authority_scope":"node","authority_id":"nd_00000000000000000000000001","api_versions":["v1"],"registry_version":1,"features":[{}]}}"#,
        features.join(",")
    )
}

/// Serves one connection: keeps the request head, answers `(status, body)`, closes.
fn serve(
    cfg: Arc<ServerConfig>,
    status: u16,
    body: String,
) -> (u16, std::sync::mpsc::Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok((tcp, _)) = l.accept() else { return };
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if tls.read(&mut b).unwrap_or(0) == 0 {
                return;
            }
            head.push(b[0]);
        }
        let _ = tx.send(String::from_utf8(head).unwrap());
        let kind = if status < 300 {
            "application/json"
        } else {
            "application/problem+json"
        };
        let resp = format!(
            "HTTP/1.1 {status} X\r\ncontent-type: {kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = tls.write_all(resp.as_bytes());
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });
    (port, rx)
}

/// `<word> status` at `127.0.0.1:<port>`, built through the parser (so the test follows the `Remote` fields).
fn remote(port: u16, ca: &Path, tok: Option<&Path>, output: Output, word: &str) -> Remote {
    let ep = format!("https://127.0.0.1:{port}");
    let mut argv = vec!["--endpoint", &ep, "--ca-file", ca.to_str().unwrap()];
    if let Some(t) = tok {
        argv.extend(["--token-file", t.to_str().unwrap()]);
    }
    let shown = match output {
        Output::Table => "table",
        Output::Json => "json",
    };
    argv.extend(["--output", shown, word, "status"]);
    parse_argv(&argv).unwrap()
}

/// One run of `<word> status` against one answer: the exit, stdout, stderr and the request line sent (checked to
/// carry the session token).
fn run_family(word: &str, output: Output, status: u16, body: &str) -> (u8, String, String, String) {
    use std::os::unix::fs::PermissionsExt;
    let d = tmp(word);
    let (cfg, ca) = card(&d);
    let (port, heads) = serve(cfg, status, body.to_owned());
    let tok = d.join("tok");
    std::fs::write(&tok, "nvx1a_fakesessiontoken\n").unwrap();
    std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600)).unwrap();
    let r = remote(port, &ca, Some(tok.as_path()), output, word);
    assert_eq!(r.command, Command::FamilyStatus(family(word).unwrap()));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(&r, &mut out, &mut err);
    let head = heads.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_fakesessiontoken\r\n"),
        "the session token, as capabilities show sends it: {head}"
    );
    let _ = std::fs::remove_dir_all(d);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
        head.lines().next().unwrap().to_owned(),
    )
}

/// The cells of each table line.
fn cells(t: &str) -> Vec<Vec<&str>> {
    t.lines().map(|l| l.split_whitespace().collect()).collect()
}

/// ALLOW: the three verbs parse to their table row. DENY: an unknown family, an extra word, a missing `status` and
/// another verb's option are usage errors.
#[test]
fn the_family_verbs_parse() {
    let base = ["--endpoint", "https://127.0.0.1:9", "--ca-file", "/x"];
    let parse = |words: &[&str]| {
        let argv: Vec<&str> = base.iter().chain(words).copied().collect();
        parse_argv(&argv).map(|r| r.command)
    };
    for (word, f) in [
        ("backup", &FAMILIES[0]),
        ("billing", &FAMILIES[1]),
        ("platform", &FAMILIES[2]),
    ] {
        assert_eq!(parse(&[word, "status"]), Ok(Command::FamilyStatus(f)));
        assert_eq!(f.word, word);
    }
    assert_eq!(
        parse(&["backup", "status", "--output", "json"]),
        Ok(Command::FamilyStatus(&FAMILIES[0]))
    );
    let e = parse(&["storage", "status"]).unwrap_err();
    assert!(
        e.contains("`backup status`, `billing status` and `platform status`"),
        "{e}"
    );
    for bad in [
        &["backup", "status", "now"][..],
        &["billing"][..],
        &["platform", "show"][..],
        &[
            "backup",
            "status",
            "--node",
            "nd_00000000000000000000000001",
        ][..],
        &[
            "backup",
            "status",
            "--resume",
            "pu_00000000000000000000000001",
        ][..],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
}

/// The table is the coverage manifest's (an independent source): each family's feature exists there with that
/// stage, and its honest code is a SEAM-20 kind that exits 9.
#[test]
fn the_family_table_is_the_manifest_s() {
    let m: Value = serde_json::from_str(include_str!(
        "../../../../../schemas/openapi/coverage-manifest.json"
    ))
    .unwrap();
    let features = m["features"].as_array().unwrap();
    for f in &FAMILIES {
        let row = features
            .iter()
            .find(|r| r["feature_id"] == f.feature_id)
            .unwrap_or_else(|| panic!("{} is not in the manifest", f.feature_id));
        assert_eq!(row["stage"], f.stage, "{}", f.feature_id);
        assert_eq!(code_exit(f.honest.public_code()), 9, "{}", f.feature_id);
    }
    assert_eq!(FAMILIES[0].honest.public_code(), "feature_not_installed");
    assert_eq!(FAMILIES[1].honest.public_code(), "unsupported_feature");
    assert_eq!(FAMILIES[2].honest.public_code(), "unsupported_feature");
    // the served-code mapping, through the registry
    assert_eq!(code_exit("feature_not_installed"), 9);
    assert_eq!(code_exit("unsupported_feature"), 9);
    assert_eq!(code_exit("dependency_unavailable"), 10);
    assert_eq!(code_exit("provider_unavailable"), 10);
    assert_eq!(code_exit("not_a_kind"), 9);
    assert_eq!(code_exit(""), 9);
}

/// `unavailable` + `feature_not_installed` exits 9 for every family, the table shows the served code and causes, and
/// `--output json` prints the served object byte-equal.
#[test]
fn an_unavailable_row_exits_by_its_code() {
    for f in &FAMILIES {
        let row = format!(
            r#"{{"feature_id":"{}","state":"unavailable","stage":"{}","code":"feature_not_installed","missing":[{{"provider_role":"backup"}}]}}"#,
            f.feature_id, f.stage
        );
        let body = caps(std::slice::from_ref(&row));
        let (code, out, err, line) = run_family(f.word, Output::Table, 200, &body);
        assert_eq!(line, "GET /v1/capabilities HTTP/1.1");
        assert_eq!(code, 9, "{err}");
        assert_eq!(
            cells(&out),
            vec![
                vec!["FAMILY", "FEATURE", "STATE", "STAGE", "CODE", "MISSING"],
                vec![
                    f.word,
                    f.feature_id,
                    "unavailable",
                    f.stage,
                    "feature_not_installed",
                    "provider_role=backup"
                ],
            ]
        );
        assert!(err.contains("unavailable: feature_not_installed"), "{err}");
        let (code, out, _, _) = run_family(f.word, Output::Json, 200, &body);
        assert_eq!((code, out.as_str()), (9, row.as_str()), "byte-equal");
    }
    // the served code decides: dependency_unavailable is 10, a code that is no kind is 9
    for (served, exit) in [("dependency_unavailable", 10), ("frobnicated", 9)] {
        let row = format!(
            r#"{{"feature_id":"API-B25","state":"unavailable","stage":"M1","code":"{served}","missing":[{{"dependency":"packages_store"}}]}}"#
        );
        let (code, out, _, _) = run_family("billing", Output::Table, 200, &caps(&[row]));
        assert_eq!(code, exit, "{served}");
        assert_eq!(cells(&out)[1][4], served);
    }
}

/// `planned` exits 9 with the plan's synthesized code; `--output json` still prints the served object byte-equal.
#[test]
fn a_planned_row_exits_9_with_the_plan_s_code() {
    for f in &FAMILIES {
        let row = format!(
            r#"{{"feature_id":"{}","state":"planned","stage":"{}"}}"#,
            f.feature_id, f.stage
        );
        let body = caps(std::slice::from_ref(&row));
        let (code, out, err, _) = run_family(f.word, Output::Table, 200, &body);
        assert_eq!(code, 9, "{err}");
        let honest = f.honest.public_code();
        assert_eq!(
            cells(&out)[1],
            vec![f.word, f.feature_id, "planned", f.stage, honest]
        );
        assert_eq!(cells(&out)[0].len(), 5, "no MISSING column without causes");
        assert!(err.contains(&format!("planned: {honest}")), "{err}");
        let (code, out, _, _) = run_family(f.word, Output::Json, 200, &body);
        assert_eq!((code, out.as_str()), (9, row.as_str()), "byte-equal");
    }
}

/// No row served (the live state while the families have no registry row): 9 with the plan's code, `state: absent`
/// and the manifest stage; `--output json` prints the synthesized object.
#[test]
fn an_absent_row_exits_9_with_the_plan_s_code() {
    let body = caps(&[]);
    for (f, want) in [
        (
            &FAMILIES[0],
            r#"{"feature_id":"API-B21","state":"absent","stage":"M1","code":"feature_not_installed"}"#,
        ),
        (
            &FAMILIES[1],
            r#"{"feature_id":"API-B25","state":"absent","stage":"M1","code":"unsupported_feature"}"#,
        ),
        (
            &FAMILIES[2],
            r#"{"feature_id":"API-P13","state":"absent","stage":"M0","code":"unsupported_feature"}"#,
        ),
    ] {
        let (code, out, err, _) = run_family(f.word, Output::Table, 200, &body);
        assert_eq!(code, 9, "{err}");
        assert_eq!(
            cells(&out)[1],
            vec![
                f.word,
                f.feature_id,
                "absent",
                f.stage,
                f.honest.public_code()
            ]
        );
        let (code, out, _, _) = run_family(f.word, Output::Json, 200, &body);
        assert_eq!((code, out.as_str()), (9, want));
    }
}

/// `implemented-unqualified` exits 0 with the stderr note; the json is the served object.
#[test]
fn an_implemented_row_exits_0_with_the_note() {
    for f in &FAMILIES {
        let row = format!(
            r#"{{"feature_id":"{}","state":"implemented-unqualified","stage":"{}"}}"#,
            f.feature_id, f.stage
        );
        let body = caps(std::slice::from_ref(&row));
        let (code, out, err, _) = run_family(f.word, Output::Table, 200, &body);
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            cells(&out)[1],
            vec![
                f.word,
                f.feature_id,
                "implemented-unqualified",
                f.stage,
                "-"
            ]
        );
        assert!(
            err.contains("implemented on the node; this nv-stxctl has no verbs for it yet"),
            "{err}"
        );
        let (code, out, _, _) = run_family(f.word, Output::Json, 200, &body);
        assert_eq!((code, out.as_str()), (0, row.as_str()));
    }
}

/// A refusal exits by its problem (401 is 3) and prints it; a 2xx that is no capabilities body, a state this
/// nv-stxctl does not know and a feature listed twice are 1, never a success; no connection is 13.
#[test]
fn refusals_and_unreadable_answers_are_never_a_success() {
    let (code, out, err, _) = run_family("backup", Output::Table, 401, UNAUTHENTICATED);
    assert_eq!(code, 3);
    assert_eq!(out, format!("{UNAUTHENTICATED}\n"));
    assert!(err.contains("HTTP 401"), "{err}");
    let (code, out, _, _) = run_family("backup", Output::Json, 401, UNAUTHENTICATED);
    assert_eq!((code, out.as_str()), (3, UNAUTHENTICATED));
    for body in [
        r#"{"status":"pass"}"#.to_owned(),
        r#"{"features":{}}"#.to_owned(),
        "not json".to_owned(),
        caps(&[r#"{"feature_id":"API-B21","state":"failed","stage":"M1"}"#.to_owned()]),
        caps(&[r#"{"feature_id":"API-B21","stage":"M1"}"#.to_owned()]),
        caps(&[
            r#"{"feature_id":"API-B21","state":"planned","stage":"M1"}"#.to_owned(),
            r#"{"feature_id":"API-B21","state":"implemented-unqualified","stage":"M1"}"#.to_owned(),
        ]),
    ] {
        let (code, _, err, _) = run_family("backup", Output::Table, 200, &body);
        assert_eq!(code, 1, "{body}: {err}");
    }
    // nothing listens: transport failure with nothing done
    let d = tmp("closed");
    let (_, ca) = card(&d);
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let r = remote(port, &ca, None, Output::Table, "billing");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(run(&r, &mut out, &mut err), 13);
    assert!(out.is_empty());
    let _ = std::fs::remove_dir_all(d);
}

/// Unknown members are tolerated (the XO's ruling of 8 November 2026): at the top level, in other rows and in the
/// family's own row, including nested values whose strings hold brackets, braces and escaped quotes; the json is the
/// served object byte-equal, whitespace and member order kept.
#[test]
fn unknown_members_are_tolerated_and_the_json_stays_byte_equal() {
    let row = "{ \"observed_at\" : \"2026-11-08T00:00:00.000Z\",\"feature_id\":\"API-B21\",\n \"state\":\"unavailable\",\
\"stage\":\"M1\",\"code\":\"feature_not_installed\",\"missing\":[{\"provider_role\":\"backup\",\"since\":7}],\
\"source\":{\"note\":\"a ]} \\\" tricky [{ value\",\"list\":[1,[2,{\"x\":null}],true]} }";
    let body = format!(
        "{{\"future\":{{\"a\":[1,2,\"]\"]}},\"authority_scope\":\"node\",\"features\":[{{\"feature_id\":\"API-B24\",\
\"state\":\"implemented-unqualified\",\"stage\":\"M0\",\"extra\":\"x\"}} , {row}],\"later\":\"z\"}}"
    );
    serde_json::from_str::<Value>(&body).unwrap();
    let (code, out, err, _) = run_family("backup", Output::Json, 200, &body);
    assert_eq!((code, out.as_str()), (9, row), "{err}");
    let (code, out, _, _) = run_family("backup", Output::Table, 200, &body);
    assert_eq!(code, 9);
    assert_eq!(
        cells(&out)[1],
        vec![
            "backup",
            "API-B21",
            "unavailable",
            "M1",
            "feature_not_installed",
            "provider_role=backup"
        ]
    );
    // the other rows' spans are exact too
    let spans = feature_spans(body.as_bytes()).unwrap();
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[1], row.as_bytes());
    assert!(spans[0].ends_with(br#""extra":"x"}"#));
}
