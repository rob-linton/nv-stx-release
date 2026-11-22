//! S2.19: `namespace keys rotate|revoke` and `namespace backups export|exports show` (cluster authority). Parsing and
//! the requests they build (each resolved through the generated route table to its own row, the revoke's body read
//! against the component schema the registry names for it), the refusals and option ownership, the key changes'
//! required `--idempotency-key` (refused before any connection without it, a listener confirms it), the authority gate
//! (nothing is sent at node authority), runs over the parent module's pinned rustls card with the exact request line,
//! headers and body, a 401 and a 403 problem printed on stdout with the SEAM-20 exit, and the tables. The key changes
//! are security-relevant: the agent and the KMS alone judge who may rotate or revoke (namespace.key-admin); the CLI
//! sends nothing at the wrong authority or without the caller's key, never names a version the caller did not, and
//! carries no key material. Every ID and key here is an obvious fake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::ErrorKind as IoKind;

use nv_stx_mgmt_api::route::{self, BodyKind, IdempotencyRule, Method, ROUTES, RevisionRule};
use serde_json::Value as Json;

use super::*;
use crate::remote::{
    EXIT_USAGE, KEY_REVOCATION_REASONS, KEY_REVOKE_MAX_BYTES, backup_export_table, get_target,
    installation_request, key_changed_table,
};

const NS: &str = "ns_00000000000000000000000001";
const KY: &str = "ky_00000000000000000000000001";
const CK: &str = "ck_00000000000000000000000001";
const XP: &str = "xp_00000000000000000000000001";
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
const TOKEN: &str = "nvx1a_nskbfaketoken";
const ROTATE: &str = "namespaces.keys.rotate";
const REVOKE: &str = "namespaces.keys.revoke";
const EXPORT: &str = "namespaces.backups.export";
const EXPORT_GET: &str = "namespaces.backups.exports.get";
/// The component schemas the server's OpenAPI document references: the bodies' independent oracle.
const COMPONENTS: &str = include_str!("../../../../schemas/openapi/components.v1.json");
/// The route registry source: which component schema each row's request and answer are.
const REGISTRY: &str = include_str!("../../../../schemas/openapi/route-registry.v1.json");

const UNAUTH: &str = "{\"type\":\"urn:nv-stx:problem:unauthenticated\",\"title\":\"T\",\"status\":401,\
\"code\":\"unauthenticated\",\"detail_code\":\"AUZ_UNAUTHENTICATED\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
const DENIED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"T\",\"status\":403,\
\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

fn row(operation: &str) -> &'static route::RouteSpec {
    ROUTES
        .iter()
        .find(|r| r.operation.0 == operation)
        .unwrap_or_else(|| panic!("no row {operation}"))
}

/// The registry source's `request_schema` or `response_schema` of `operation`'s row, as the component schema it names.
fn schema(operation: &str, which: &str) -> Json {
    let reg: Json = serde_json::from_str(REGISTRY).unwrap();
    let name = reg["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["operation"] == operation)
        .unwrap()[which]
        .as_str()
        .unwrap_or_else(|| panic!("{operation}: no {which}"))
        .to_owned();
    let doc: Json = serde_json::from_str(COMPONENTS).unwrap();
    let s = doc["components"]["schemas"][name.as_str()].clone();
    assert!(s.is_object(), "no schema {name}");
    s
}

/// `v` against an object schema of string members: every required member, no member outside the properties (the
/// schemas say `additionalProperties: false`), each member a string, and each `enum` member one of its words.
fn check(s: &Json, v: &Json) {
    let obj = v.as_object().unwrap();
    for r in s["required"].as_array().unwrap() {
        assert!(obj.contains_key(r.as_str().unwrap()), "no {r} in {v}");
    }
    assert_eq!(s["additionalProperties"], false);
    for (k, val) in obj {
        let p = &s["properties"][k];
        assert!(p.is_object(), "{k} is not a property");
        assert_eq!(p["type"], "string", "{k}");
        assert!(val.is_string(), "{k}: {val}");
        if let Some(words) = p["enum"].as_array() {
            assert!(words.contains(val), "{k}: {val} not in {words:?}");
        }
    }
}

fn own(w: &[&str]) -> Vec<String> {
    w.iter().map(|s| (*s).to_owned()).collect()
}

fn rotate_words() -> Vec<String> {
    own(&[
        "namespace",
        "keys",
        "rotate",
        "--namespace",
        NS,
        KY,
        "--idempotency-key",
        KEY,
    ])
}

fn revoke_words() -> Vec<String> {
    own(&[
        "namespace",
        "keys",
        "revoke",
        "--namespace",
        NS,
        KY,
        "--key-version",
        "3",
        "--reason",
        "key_compromised",
        "--idempotency-key",
        KEY,
    ])
}

fn export_words() -> Vec<String> {
    own(&["namespace", "backups", "export", "--namespace", NS, CK])
}

fn export_show_words() -> Vec<String> {
    own(&[
        "namespace",
        "backups",
        "exports",
        "show",
        "--namespace",
        NS,
        CK,
        XP,
    ])
}

fn parse(w: &[&str]) -> Result<Command, String> {
    let mut v = vec!["--endpoint", "https://h:1", "--ca-file", "/c"];
    v.extend_from_slice(w);
    parse_argv(&v).map(|r| r.command)
}

fn strs(w: &[String]) -> Vec<&str> {
    w.iter().map(String::as_str).collect()
}

/// `w` without `flag` and its value.
fn without(w: &[String], flag: &str) -> Vec<String> {
    let i = w.iter().position(|x| x == flag).unwrap();
    [&w[..i], &w[i + 2..]].concat()
}

/// `w` with `flag`'s value replaced by `value`.
fn with(w: &[String], flag: &str, value: &str) -> Vec<String> {
    let mut w = w.to_vec();
    let i = w.iter().position(|x| x == flag).unwrap();
    w[i + 1] = value.to_owned();
    w
}

/// The key rotate parses to its command with the caller's key, and builds exactly `POST …/keys/{ky}/rotate` with no
/// body and no `If-Match`, which the route table resolves to its own row: keyed, bodiless, no revision rule.
#[test]
fn s219_nskb_rotate_parses_and_builds_its_request() {
    let c = parse(&strs(&rotate_words())).unwrap();
    assert_eq!(
        c,
        Command::KeyRotate {
            namespace: NS.to_owned(),
            key_id: KY.to_owned(),
            key: Some(KEY.to_owned()),
        }
    );
    assert_eq!(get_target(&c), None);
    let (method, path, if_match, body, verb) = installation_request(&c).unwrap();
    assert_eq!(method, Method::Post);
    assert_eq!(path, format!("/v1/namespaces/{NS}/keys/{KY}/rotate"));
    assert_eq!(
        route::resolve(method.as_str(), &path).map(|(r, _)| r.operation.0),
        Some(ROTATE)
    );
    assert_eq!(if_match, None);
    assert_eq!(body, None);
    assert_eq!(verb, format!("namespace keys rotate --namespace {NS} {KY}"));
    let r = row(ROTATE);
    assert_eq!(r.idempotency, IdempotencyRule::Required);
    assert_eq!(r.revision, RevisionRule::None);
    assert_eq!(r.body, BodyKind::None);
    assert!(r.authorities.cluster && !r.authorities.node);
}

/// The key revoke parses to its command with the version and reason the caller named, and builds exactly `POST
/// …/keys/{ky}/revoke` with the `KeyRevoke` body `{"version": "3", "reason": "key_compromised"}` (the row's request
/// schema accepts it), no `If-Match`; the row is keyed, JSON-bodied to [`KEY_REVOKE_MAX_BYTES`] and has no revision
/// rule. The reason words equal the schema's enum (the independent oracle), and each one parses.
#[test]
fn s219_nskb_revoke_parses_and_builds_its_request() {
    let c = parse(&strs(&revoke_words())).unwrap();
    assert_eq!(
        c,
        Command::KeyRevoke {
            namespace: NS.to_owned(),
            key_id: KY.to_owned(),
            version: 3,
            reason: "key_compromised",
            key: Some(KEY.to_owned()),
        }
    );
    let (method, path, if_match, body, verb) = installation_request(&c).unwrap();
    assert_eq!(method, Method::Post);
    assert_eq!(path, format!("/v1/namespaces/{NS}/keys/{KY}/revoke"));
    assert_eq!(
        route::resolve(method.as_str(), &path).map(|(r, _)| r.operation.0),
        Some(REVOKE)
    );
    assert_eq!(if_match, None);
    let body = body.unwrap();
    assert_eq!(body, br#"{"version":"3","reason":"key_compromised"}"#);
    check(
        &schema(REVOKE, "request_schema"),
        &serde_json::from_slice(&body).unwrap(),
    );
    assert_eq!(
        verb,
        format!(
            "namespace keys revoke --namespace {NS} {KY} --key-version 3 --reason key_compromised"
        )
    );
    let r = row(REVOKE);
    assert_eq!(r.idempotency, IdempotencyRule::Required);
    assert_eq!(r.revision, RevisionRule::None);
    let BodyKind::Json { max_bytes } = r.body else {
        panic!("{:?}", r.body);
    };
    assert_eq!(usize::try_from(max_bytes).unwrap(), KEY_REVOKE_MAX_BYTES);
    assert!(r.authorities.cluster && !r.authorities.node);
    // the reasons are the schema's enum, word for word, and each parses
    let s = schema(REVOKE, "request_schema");
    let words: Vec<&str> = s["properties"]["reason"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert_eq!(words, KEY_REVOCATION_REASONS);
    for w in KEY_REVOCATION_REASONS {
        let Command::KeyRevoke { reason, .. } =
            parse(&strs(&with(&revoke_words(), "--reason", w))).unwrap()
        else {
            panic!("{w}");
        };
        assert_eq!(reason, w);
    }
    // the largest version still fits the bound
    let Command::KeyRevoke { version, .. } = parse(&strs(&with(
        &revoke_words(),
        "--key-version",
        "18446744073709551615",
    )))
    .unwrap() else {
        panic!();
    };
    assert_eq!(version, u64::MAX);
}

/// The export parses (with or without the caller's key) and builds exactly `POST …/backups/{ck}/export` with no body
/// and no `If-Match`; the export show is a single `GET …/backups/{ck}/exports/{xp}`. Both resolve to their own rows:
/// the export keyed and bodiless, the show neither keyed nor bodied, both cluster authority only.
#[test]
fn s219_nskb_export_and_show_parse_and_build_their_requests() {
    let c = parse(&strs(&export_words())).unwrap();
    assert_eq!(
        c,
        Command::BackupExport {
            namespace: NS.to_owned(),
            checkpoint: CK.to_owned(),
            key: None,
        }
    );
    let (method, path, if_match, body, verb) = installation_request(&c).unwrap();
    assert_eq!(method, Method::Post);
    assert_eq!(path, format!("/v1/namespaces/{NS}/backups/{CK}/export"));
    assert_eq!(
        route::resolve(method.as_str(), &path).map(|(r, _)| r.operation.0),
        Some(EXPORT)
    );
    assert_eq!((if_match, body), (None, None));
    assert_eq!(
        verb,
        format!("namespace backups export --namespace {NS} {CK}")
    );
    let mut w = export_words();
    w.extend(own(&["--idempotency-key", KEY]));
    let Command::BackupExport { key, .. } = parse(&strs(&w)).unwrap() else {
        panic!();
    };
    assert_eq!(key.as_deref(), Some(KEY));
    let r = row(EXPORT);
    assert_eq!(r.idempotency, IdempotencyRule::Required);
    assert_eq!((r.body, r.revision), (BodyKind::None, RevisionRule::None));
    assert!(r.authorities.cluster && !r.authorities.node);
    assert_eq!(r.async_kind, None, "the export's 202 names no operation");

    let c = parse(&strs(&export_show_words())).unwrap();
    assert_eq!(
        c,
        Command::BackupExportShow {
            namespace: NS.to_owned(),
            checkpoint: CK.to_owned(),
            export: XP.to_owned(),
        }
    );
    let target = get_target(&c).unwrap();
    assert_eq!(
        target,
        format!("/v1/namespaces/{NS}/backups/{CK}/exports/{XP}")
    );
    assert_eq!(
        route::resolve("GET", &target).map(|(r, _)| r.operation.0),
        Some(EXPORT_GET)
    );
    let r = row(EXPORT_GET);
    assert_eq!(r.idempotency, IdempotencyRule::NotApplicable);
    assert_eq!((r.body, r.revision), (BodyKind::None, RevisionRule::None));
    assert!(r.authorities.cluster && !r.authorities.node);
}

/// DENY, before anything is built: a key rotate or revoke without the caller's `--idempotency-key` is refused (the
/// key is never generated for a key change), and so is one with a key that is not a valid Idempotency-Key.
#[test]
fn s219_nskb_deny_key_change_without_the_callers_key() {
    for w in [rotate_words(), revoke_words()] {
        let e = parse(&strs(&without(&w, "--idempotency-key"))).unwrap_err();
        assert!(e.contains("needs --idempotency-key <key>"), "{e}");
        assert!(e.contains("never generated"), "{e}");
        let e = parse(&strs(&with(&w, "--idempotency-key", "short"))).unwrap_err();
        assert!(e.contains("Idempotency-Key"), "{e}");
    }
}

/// Refusals, each before anything is sent: a missing option or positional, an extra positional, a value that is not
/// its ID's canonical text (so no value can reshape the path), a revoke version that is 0, has a leading zero, is no
/// decimal or overflows u64, a reason outside the schema's seven words (billing is no reason), and each verb's option
/// on another verb.
#[test]
fn s219_nskb_refusals_bad_values_missing_options_and_option_ownership() {
    // missing --namespace, on every verb
    for w in [
        rotate_words(),
        revoke_words(),
        export_words(),
        export_show_words(),
    ] {
        let e = parse(&strs(&without(&w, "--namespace"))).unwrap_err();
        assert!(e.contains("needs --namespace <namespace_id>"), "{w:?}: {e}");
    }
    // the revoke's version and reason are required: no default version, no default reason
    let e = parse(&strs(&without(&revoke_words(), "--key-version"))).unwrap_err();
    assert!(e.contains("needs --key-version <n>"), "{e}");
    let e = parse(&strs(&without(&revoke_words(), "--reason"))).unwrap_err();
    assert!(e.contains("needs --reason <reason>"), "{e}");
    for v in ["0", "03", "x", "+3", "3.0", "18446744073709551616"] {
        let e = parse(&strs(&with(&revoke_words(), "--key-version", v))).unwrap_err();
        assert!(e.contains("is not a key version"), "{v}: {e}");
    }
    for r in [
        "billing",
        "licensing",
        "Operator_request",
        "operator_request ",
        "7",
    ] {
        let e = parse(&strs(&with(&revoke_words(), "--reason", r))).unwrap_err();
        assert!(e.contains("is not a key revocation reason"), "{r}: {e}");
    }
    // bad IDs and path-shaping values
    for (w, flag, value, says) in [
        (
            rotate_words(),
            "--namespace",
            "ns_x/../y",
            "is not a namespace ID",
        ),
        (
            revoke_words(),
            "--namespace",
            "tn_00000000000000000000000001",
            "is not a namespace ID",
        ),
        (
            export_words(),
            "--namespace",
            "ns_1",
            "is not a namespace ID",
        ),
    ] {
        let e = parse(&strs(&with(&w, flag, value))).unwrap_err();
        assert!(e.contains(says), "{flag} {value}: {e}");
    }
    let replace = |w: &[String], at: &str, by: &str| -> Vec<String> {
        w.iter()
            .map(|x| if x == at { by.to_owned() } else { x.clone() })
            .collect()
    };
    for (w, at, by, says) in [
        (rotate_words(), KY, "ky_x/../rotate", "is not a key ID"),
        (revoke_words(), KY, CK, "is not a key ID"),
        (
            export_words(),
            CK,
            "ck_00000000000000000000000001?x",
            "is not a backup checkpoint ID",
        ),
        (export_show_words(), CK, XP, "is not a backup checkpoint ID"),
        (export_show_words(), XP, CK, "is not an export ID"),
        (
            export_show_words(),
            XP,
            "xp_0000000000000000000000000\"",
            "is not an export ID",
        ),
    ] {
        let e = parse(&strs(&replace(&w, at, by))).unwrap_err();
        assert!(e.contains(says), "{at} -> {by}: {e}");
    }
    // a missing or an extra positional names no command
    for w in [
        own(&[
            "namespace",
            "keys",
            "rotate",
            "--namespace",
            NS,
            "--idempotency-key",
            KEY,
        ]),
        own(&[
            "namespace",
            "keys",
            "rotate",
            "--namespace",
            NS,
            KY,
            KY,
            "--idempotency-key",
            KEY,
        ]),
        own(&["namespace", "backups", "export", "--namespace", NS]),
        own(&[
            "namespace",
            "backups",
            "exports",
            "show",
            "--namespace",
            NS,
            CK,
        ]),
        own(&[
            "namespace",
            "backups",
            "exports",
            "show",
            "--namespace",
            NS,
            CK,
            XP,
            XP,
        ]),
    ] {
        assert!(parse(&strs(&w)).is_err(), "{w:?}");
    }
    // option ownership: --key-version is the revoke's alone, --reason the revoke's (and the plugin revoke's) alone, the
    // read verbs take no key and no If-Match goes to any of the four
    let mut w = rotate_words();
    w.extend(own(&["--key-version", "1"]));
    let e = parse(&strs(&w)).unwrap_err();
    assert!(
        e.contains("--key-version belongs to `namespace keys revoke` only"),
        "{e}"
    );
    let e = parse(&[
        "namespace",
        "keys",
        "show",
        "--namespace",
        NS,
        KY,
        "--key-version",
        "1",
    ])
    .unwrap_err();
    assert!(e.contains("--key-version belongs to"), "{e}");
    let mut w = rotate_words();
    w.extend(own(&["--reason", "operator_request"]));
    let e = parse(&strs(&w)).unwrap_err();
    assert!(e.contains("--reason belongs to"), "{e}");
    let mut w = revoke_words();
    w.extend(own(&["--mode", "drain"]));
    let e = parse(&strs(&w)).unwrap_err();
    assert!(
        e.contains("--mode to `plugins installations revoke` only"),
        "{e}"
    );
    let mut w = export_show_words();
    w.extend(own(&["--idempotency-key", KEY]));
    let e = parse(&strs(&w)).unwrap_err();
    assert!(e.contains("`namespace keys rotate|revoke`"), "{e}");
    assert!(e.contains("`namespace backups create|export`"), "{e}");
    for mut w in [rotate_words(), revoke_words(), export_words()] {
        w.extend(own(&["--if-match", "2"]));
        assert!(
            parse(&strs(&w))
                .unwrap_err()
                .contains("--if-match belongs to"),
            "{w:?}"
        );
    }
    let mut w = export_words();
    w.extend(own(&["--idempotency-key", "short"]));
    assert!(parse(&strs(&w)).unwrap_err().contains("Idempotency-Key"));
}

fn no_env(_: &str) -> Option<std::ffi::OsString> {
    None
}

/// `words` through the whole CLI (`run_cli`, with a token file and the CA a real call would have) against a listener
/// that must see no connection; `authority` adds `--authority <it>`. The exit and all the text printed.
fn run_refused(words: &[String], authority: Option<&str>) -> (u8, String) {
    let d = tmp("nskb-deny");
    std::fs::create_dir_all(&d).unwrap();
    let (_, ca) = card(&d);
    let tok = token_file(&d, "tok", &format!("{TOKEN}\n"), 0o600);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    let mut argv: Vec<String> = Vec::new();
    if let Some(a) = authority {
        argv.extend(own(&["--authority", a]));
    }
    argv.extend(own(&[
        "--endpoint",
        &ep,
        "--ca-file",
        ca.to_str().unwrap(),
        "--token-file",
        tok.to_str().unwrap(),
    ]));
    argv.extend(words.iter().cloned());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run_cli(Some(&strs(&argv)), &no_env, &mut out, &mut err);
    let all = format!(
        "{}{}",
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap()
    );
    match l.accept() {
        Err(e) if e.kind() == IoKind::WouldBlock => {}
        Ok(_) => panic!("a connection reached the listener: {words:?}"),
        Err(e) => panic!("{e}"),
    }
    let _ = std::fs::remove_dir_all(d);
    (code, all)
}

/// DENY over the whole CLI at cluster authority: a rotate or revoke without `--idempotency-key` exits 2 naming the
/// missing key, and a listener at its endpoint sees no connection (nothing is sent, no key is generated).
#[test]
fn s219_nskb_deny_key_change_without_key_nothing_sent() {
    for w in [rotate_words(), revoke_words()] {
        let (code, all) = run_refused(&without(&w, "--idempotency-key"), Some("cluster"));
        assert_eq!(code, EXIT_USAGE, "{all}");
        assert!(all.contains("needs --idempotency-key <key>"), "{all}");
    }
}

/// DENY (SEAM-17 INV-MGT-03): each of the four verbs at node authority exits 2 naming the cluster route, and a listener
/// at its endpoint sees no connection.
#[test]
fn s219_nskb_deny_at_node_authority_nothing_sent() {
    for w in [
        rotate_words(),
        revoke_words(),
        export_words(),
        export_show_words(),
    ] {
        let (code, all) = run_refused(&w, None);
        assert_eq!(code, EXIT_USAGE, "{w:?}: {all}");
        assert!(all.contains("is a cluster-authority route"), "{all}");
    }
}

/// Serves one connection over `cfg`: keeps the whole request (head, then its `Content-Length` body) and answers
/// `response`.
fn serve(
    cfg: Arc<ServerConfig>,
    response: Vec<u8>,
) -> (u16, std::sync::mpsc::Receiver<(String, Vec<u8>)>) {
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
        let head = String::from_utf8(head).unwrap();
        let len = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .map_or(0, |n| n.trim().parse::<usize>().unwrap());
        let mut body = vec![0u8; len];
        tls.read_exact(&mut body).unwrap();
        let _ = tx.send((head, body));
        let _ = tls.write_all(&response);
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });
    (port, rx)
}

fn response(status: u16, body: &str) -> Vec<u8> {
    let kind = if status < 300 {
        "application/json"
    } else {
        "application/problem+json"
    };
    format!(
        "HTTP/1.1 {status} X\r\ncontent-type: {kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// `words` at cluster authority through the real profile grammar and runner, `--output <output>`, against a card that
/// answers `answer`: the exit, stdout, stderr, the request head and its body.
fn run_at(
    words: &[String],
    output: &str,
    answer: Vec<u8>,
) -> (u8, String, String, String, Vec<u8>) {
    let d = tmp("nskb");
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let tok = token_file(&d, "tok", &format!("{TOKEN}\n"), 0o600);
    let (port, rx) = serve(cfg, answer);
    let ep = format!("https://127.0.0.1:{port}");
    let (ca, tok) = (ca.display().to_string(), tok.display().to_string());
    let mut argv: Vec<&str> = vec![
        "--authority",
        "cluster",
        "--endpoint",
        &ep,
        "--ca-file",
        &ca,
        "--token-file",
        &tok,
        "--output",
        output,
    ];
    argv.extend(strs(words));
    let Ok(crate::profile::Invocation::Remote(r)) = crate::profile::parse(&argv, &no_env) else {
        panic!("{argv:?} did not parse");
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_with(&r, &|_| true, &mut out, &mut err);
    let (head, body) = rx.recv_timeout(Duration::from_secs(10)).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&d);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
        head,
        body,
    )
}

/// Whether the request head carries header `name` at all.
fn has_header(head: &str, name: &str) -> bool {
    head.lines().any(|l| {
        l.split_once(':')
            .is_some_and(|(n, _)| n.eq_ignore_ascii_case(name))
    })
}

fn changed(change: &str) -> String {
    format!(r#"{{"key_id":"{KY}","change":"{change}","audit_index":"42"}}"#)
}

fn opened() -> String {
    format!(
        r#"{{"export_id":"{XP}","checkpoint_id":"{CK}","snapshot_ts":"4500000000000000","state":"open"}}"#
    )
}

fn completed() -> String {
    format!(
        r#"{{"export_id":"{XP}","checkpoint_id":"{CK}","snapshot_ts":"4500000000000000","export_root":"exp/nvstx-exp/v1/{XP}/","state":"completed","manifest_digest":"{}","objects":"12","bytes":"3456"}}"#,
        "ab".repeat(32)
    )
}

/// DENY: the agent's 401 and 403 (a caller without namespace.key-admin, or not the tenant root for the export) are
/// printed as received on stdout with the SEAM-20 exit by kind (3, 4); the keyed verbs name the replay key on stderr.
#[test]
fn s219_nskb_deny_401_and_403_problems_exit_by_kind() {
    let mut export = export_words();
    export.extend(own(&["--idempotency-key", KEY]));
    for (w, keyed) in [
        (rotate_words(), true),
        (revoke_words(), true),
        (export, true),
        (export_show_words(), false),
    ] {
        for (status, problem, exit) in [(401, UNAUTH, 3), (403, DENIED, 4)] {
            let (code, out, err, head, _) = run_at(&w, "json", response(status, problem));
            assert!(!head.is_empty(), "{w:?} {status}: nothing was sent");
            assert_eq!(code, exit, "{w:?} {status}: {out} {err}");
            assert_eq!(out.trim_end(), problem, "{status}");
            assert!(err.contains(&format!("HTTP {status}")), "{err}");
            assert_eq!(
                err.contains(&format!("idempotency key: {KEY}")),
                keyed,
                "{w:?}: {err}"
            );
        }
    }
}

/// ALLOW over the pinned TLS fixture: the rotate sends exactly `POST …/keys/{ky}/rotate` with the bearer and the
/// caller's `Idempotency-Key`, no `If-Match`, no body and no `Content-Length`; the revoke `POST …/keys/{ky}/revoke` with
/// the same headers, the JSON `Content-Type`, a `Content-Length` equal to the body and the body `{"version", "reason"}`
/// read as the row's request schema. Each `KeyChanged` answer (held to the row's response schema) is printed byte-equal,
/// exit 0, and under `--output table` as KEY, CHANGE and AUDIT INDEX rows. Nothing on stdout or stderr carries the
/// bearer.
#[test]
fn s219_nskb_allow_key_changes_exact_requests() {
    for (w, op, line, change, want) in [
        (
            rotate_words(),
            ROTATE,
            format!("POST /v1/namespaces/{NS}/keys/{KY}/rotate HTTP/1.1\r\n"),
            "rotated",
            None,
        ),
        (
            revoke_words(),
            REVOKE,
            format!("POST /v1/namespaces/{NS}/keys/{KY}/revoke HTTP/1.1\r\n"),
            "revoked",
            Some(br#"{"version":"3","reason":"key_compromised"}"#.as_slice()),
        ),
    ] {
        let a = changed(change);
        check(
            &schema(op, "response_schema"),
            &serde_json::from_str(&a).unwrap(),
        );
        let (code, out, err, head, body) = run_at(&w, "json", response(200, &a));
        assert_eq!(code, 0, "{op}: {err}");
        assert!(head.starts_with(&line), "{head}");
        for h in [
            format!("Authorization: Bearer {TOKEN}\r\n"),
            format!("Idempotency-Key: {KEY}\r\n"),
        ] {
            assert!(head.contains(&h), "{h:?} not in {head}");
        }
        assert!(!has_header(&head, "If-Match"), "{head}");
        match want {
            Some(want) => {
                assert!(
                    head.contains("Content-Type: application/json\r\n"),
                    "{head}"
                );
                assert!(
                    head.contains(&format!("Content-Length: {}\r\n", body.len())),
                    "{head}"
                );
                assert_eq!(body, want);
                check(
                    &schema(op, "request_schema"),
                    &serde_json::from_slice(&body).unwrap(),
                );
            }
            None => {
                assert!(!has_header(&head, "Content-Length"), "{head}");
                assert!(body.is_empty());
            }
        }
        assert_eq!(out, a, "{op}");
        assert!(!out.contains(TOKEN) && !err.contains(TOKEN), "{op}");
        let (code, out, err, _, _) = run_at(&w, "table", response(200, &a));
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            out,
            format!("KEY          {KY}\nCHANGE       {change}\nAUDIT INDEX  42\n")
        );
    }
}

/// ALLOW over the pinned TLS fixture: the export sends exactly `POST …/backups/{ck}/export` with the bearer and the
/// caller's key (or one of the SEAM-20 form generated when absent), no `If-Match` and no body; its 202
/// `BackupExportOpened` is printed byte-equal, exit 0. The export show sends a bodiless `GET …/exports/{xp}` with
/// neither a key nor an `If-Match`, and its `BackupExportView` is printed byte-equal and as a table.
#[test]
fn s219_nskb_allow_export_and_show_exact_requests() {
    let a = opened();
    check(
        &schema(EXPORT, "response_schema"),
        &serde_json::from_str(&a).unwrap(),
    );
    let mut w = export_words();
    w.extend(own(&["--idempotency-key", KEY]));
    let (code, out, err, head, body) = run_at(&w, "json", response(202, &a));
    assert_eq!(code, 0, "{err}");
    assert!(
        head.starts_with(&format!(
            "POST /v1/namespaces/{NS}/backups/{CK}/export HTTP/1.1\r\n"
        )),
        "{head}"
    );
    assert!(
        head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")),
        "{head}"
    );
    assert!(
        head.contains(&format!("Idempotency-Key: {KEY}\r\n")),
        "{head}"
    );
    assert!(
        !has_header(&head, "If-Match") && !has_header(&head, "Content-Length"),
        "{head}"
    );
    assert!(body.is_empty());
    assert_eq!(out, a);
    // with no key, a generated one of the SEAM-20 form
    let (code, _, err, head, _) = run_at(&export_words(), "json", response(202, &a));
    assert_eq!(code, 0, "{err}");
    let sent = head
        .lines()
        .find_map(|l| l.strip_prefix("Idempotency-Key: "))
        .unwrap();
    assert!(
        nv_stx_mgmt_api::package::idempotency(sent).is_ok(),
        "{sent}"
    );
    assert_ne!(sent, KEY);
    // the opened export as a table
    let (code, out, err, _, _) = run_at(&w, "table", response(202, &a));
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        format!(
            "EXPORT      {XP}\nCHECKPOINT  {CK}\nSNAPSHOT    4500000000000000\nSTATE       open\n"
        )
    );

    let v = completed();
    check(
        &schema(EXPORT_GET, "response_schema"),
        &serde_json::from_str(&v).unwrap(),
    );
    let (code, out, err, head, body) = run_at(&export_show_words(), "json", response(200, &v));
    assert_eq!(code, 0, "{err}");
    assert!(
        head.starts_with(&format!(
            "GET /v1/namespaces/{NS}/backups/{CK}/exports/{XP} HTTP/1.1\r\n"
        )),
        "{head}"
    );
    assert!(
        head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")),
        "{head}"
    );
    assert!(
        !has_header(&head, "Idempotency-Key") && !has_header(&head, "If-Match"),
        "{head}"
    );
    assert!(body.is_empty());
    assert_eq!(out, v);
    let (code, out, err, _, _) = run_at(&export_show_words(), "table", response(200, &v));
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        format!(
            "EXPORT      {XP}\nCHECKPOINT  {CK}\nSNAPSHOT    4500000000000000\nSTATE       completed\nROOT        \
             exp/nvstx-exp/v1/{XP}/\nMANIFEST    {}\nOBJECTS     12\nBYTES       3456\n",
            "ab".repeat(32)
        )
    );
}

/// The tables need their required members (else the raw body is printed), show a failed export's code, and ignore
/// members the schemas add later.
#[test]
fn s219_nskb_tables_need_their_members() {
    assert_eq!(
        key_changed_table(br#"{"key_id":"k","change":"rotated","audit_index":"0","later":1}"#)
            .unwrap(),
        "KEY          k\nCHANGE       rotated\nAUDIT INDEX  0\n"
    );
    for bad in [
        r#"{"key_id":"k","change":"rotated"}"#,
        r#"{"key_id":"k","audit_index":"0"}"#,
        r#"{"change":"rotated","audit_index":"0"}"#,
        "not json",
    ] {
        assert_eq!(key_changed_table(bad.as_bytes()), None, "{bad}");
    }
    assert_eq!(
        backup_export_table(
            br#"{"export_id":"x","checkpoint_id":"c","snapshot_ts":"1","export_root":"r","state":"failed","code":"ERR_X","later":1}"#
        )
        .unwrap(),
        "EXPORT      x\nCHECKPOINT  c\nSNAPSHOT    1\nSTATE       failed\nROOT        r\nCODE        ERR_X\n"
    );
    for bad in [
        r#"{"checkpoint_id":"c","snapshot_ts":"1","state":"open"}"#,
        r#"{"export_id":"x","snapshot_ts":"1","state":"open"}"#,
        r#"{"export_id":"x","checkpoint_id":"c","state":"open"}"#,
        r#"{"export_id":"x","checkpoint_id":"c","snapshot_ts":"1"}"#,
        "not json",
    ] {
        assert_eq!(backup_export_table(bad.as_bytes()), None, "{bad}");
    }
}
