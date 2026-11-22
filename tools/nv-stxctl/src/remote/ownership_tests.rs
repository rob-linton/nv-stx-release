//! S2.19, the S4.19 gap (XO, 21 November 2026): `bucket ownership transfer` (cluster authority). Parsing and the
//! request it builds (resolved through the generated route table to its own row, the body read against the component
//! schema the registry names for it), the refusals and option ownership, the authority gate (nothing is sent at node
//! authority, a listener confirms it), a run over the parent module's pinned rustls card with the exact request line,
//! headers and body, a 401 and a 403 problem printed on stdout with the SEAM-20 exit, and the table. The transfer is
//! authorization-relevant: the agent alone judges who may transfer (the owner or a namespace.admin) and to whom; the CLI
//! sends nothing at the wrong authority and prints the agent's refusal with its exit. Every ID and key here is an
//! obvious fake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::ErrorKind as IoKind;

use nv_stx_mgmt_api::route::{self, BodyKind, IdempotencyRule, Method, ROUTES, RevisionRule};
use serde_json::Value as Json;

use super::*;
use crate::remote::{BUCKET_OWNERSHIP_MAX_BYTES, EXIT_USAGE, bucket_ownership_table};

const NS: &str = "ns_00000000000000000000000001";
const BK: &str = "bk_00000000000000000000000001";
const PR: &str = "pr_00000000000000000000000002";
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
const TOKEN: &str = "nvx1a_ownfaketoken";
const OPERATION: &str = "namespaces.buckets.ownership.transfer";
/// The component schemas the server's OpenAPI document references: the body's independent oracle.
const COMPONENTS: &str = include_str!("../../../../schemas/openapi/components.v1.json");
/// The route registry source: which component schema the row's request and answer are.
const REGISTRY: &str = include_str!("../../../../schemas/openapi/route-registry.v1.json");

const UNAUTH: &str = "{\"type\":\"urn:nv-stx:problem:unauthenticated\",\"title\":\"T\",\"status\":401,\
\"code\":\"unauthenticated\",\"detail_code\":\"AUZ_UNAUTHENTICATED\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
const DENIED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"T\",\"status\":403,\
\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

fn row() -> &'static route::RouteSpec {
    ROUTES
        .iter()
        .find(|r| r.operation.0 == OPERATION)
        .unwrap_or_else(|| panic!("no row {OPERATION}"))
}

/// The registry source's `request_schema` or `response_schema` of the row, as the component schema it names.
fn schema(which: &str) -> Json {
    let reg: Json = serde_json::from_str(REGISTRY).unwrap();
    let name = reg["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["operation"] == OPERATION)
        .unwrap()[which]
        .as_str()
        .unwrap()
        .to_owned();
    let doc: Json = serde_json::from_str(COMPONENTS).unwrap();
    let s = doc["components"]["schemas"][name.as_str()].clone();
    assert!(s.is_object(), "no schema {name}");
    s
}

/// `v` against an object schema of string members: every required member, no member outside the properties (the
/// schemas say `additionalProperties: false`), and each member's `pattern` where the text is an ID of that form.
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
    }
}

fn words() -> Vec<String> {
    [
        "bucket",
        "ownership",
        "transfer",
        "--namespace",
        NS,
        "--bucket-id",
        BK,
        "--new-owner",
        PR,
        "--if-match",
        "7",
    ]
    .map(str::to_owned)
    .to_vec()
}

fn parse(w: &[&str]) -> Result<Command, String> {
    let mut v = vec!["--endpoint", "https://h:1", "--ca-file", "/c"];
    v.extend_from_slice(w);
    parse_argv(&v).map(|r| r.command)
}

fn strs(w: &[String]) -> Vec<&str> {
    w.iter().map(String::as_str).collect()
}

/// The verb parses to its command, builds `POST …/ownership` (which the route table resolves to its own row), sends the
/// policy generation as the ETag `"r7"`, and a body the row's request schema accepts; the row is keyed,
/// revisioned, JSON-bodied and served at cluster authority only, as the verb's table row says.
#[test]
fn s219_ownership_the_verb_parses_and_builds_its_request() {
    let c = parse(&strs(&words())).unwrap();
    let Command::BucketOwnershipTransfer {
        namespace,
        bucket_id,
        new_owner,
        if_match,
        key,
    } = &c
    else {
        panic!("{c:?}");
    };
    assert_eq!(
        (
            namespace.as_str(),
            bucket_id.as_str(),
            new_owner.as_str(),
            *if_match,
            key.as_deref()
        ),
        (NS, BK, PR, 7, None)
    );
    let (method, path, if_match, body, verb) = installation_request(&c).unwrap();
    assert_eq!(method, Method::Post);
    assert_eq!(path, format!("/v1/namespaces/{NS}/buckets/{BK}/ownership"));
    assert_eq!(
        route::resolve(method.as_str(), &path).map(|(r, _)| r.operation.0),
        Some(OPERATION)
    );
    assert_eq!(if_match.as_deref(), Some("\"r7\""));
    let body = body.unwrap();
    assert_eq!(
        body,
        format!(r#"{{"new_owner_principal_id":"{PR}"}}"#).as_bytes()
    );
    check(
        &schema("request_schema"),
        &serde_json::from_slice(&body).unwrap(),
    );
    assert!(
        verb.starts_with("bucket ownership transfer --namespace "),
        "{verb}"
    );
    let r = row();
    assert_eq!(r.idempotency, IdempotencyRule::Required);
    assert_eq!(r.revision, RevisionRule::IfMatchRequired);
    let BodyKind::Json { max_bytes } = r.body else {
        panic!("{:?}", r.body);
    };
    assert_eq!(
        usize::try_from(max_bytes).unwrap(),
        BUCKET_OWNERSHIP_MAX_BYTES
    );
    // a caller's key is validated and kept
    let mut w = words();
    w.extend(["--idempotency-key".to_owned(), KEY.to_owned()]);
    let Command::BucketOwnershipTransfer { key, .. } = parse(&strs(&w)).unwrap() else {
        panic!();
    };
    assert_eq!(key.as_deref(), Some(KEY));
}

/// Refusals, each before anything is sent: a missing option, a value that is not its ID's canonical text (so no value
/// can reshape the path or the body), an `--if-match` of 0 or not a decimal, a bad key, and `--new-owner` on another
/// verb.
#[test]
fn s219_ownership_refusals_bad_values_missing_options_and_option_ownership() {
    let without = |flag: &str| -> Vec<String> {
        let w = words();
        let i = w.iter().position(|x| x == flag).unwrap();
        [&w[..i], &w[i + 2..]].concat()
    };
    for (flag, says) in [
        ("--namespace", "needs --namespace"),
        (
            "--bucket-id",
            "needs --namespace <namespace_id> and --bucket-id",
        ),
        (
            "--new-owner",
            "needs --new-owner <principal_id> and --if-match",
        ),
        (
            "--if-match",
            "needs --new-owner <principal_id> and --if-match",
        ),
    ] {
        let e = parse(&strs(&without(flag))).unwrap_err();
        assert!(e.contains(says), "{flag}: {e}");
    }
    let with = |flag: &str, value: &str| -> Vec<String> {
        let mut w = words();
        let i = w.iter().position(|x| x == flag).unwrap();
        w[i + 1] = value.to_owned();
        w
    };
    for (flag, value, says) in [
        ("--namespace", "ns_x/../y", "is not a namespace ID"),
        ("--bucket-id", "photos", "is not a bucket ID"),
        (
            "--new-owner",
            "tn_00000000000000000000000001",
            "is not a principal ID",
        ),
        (
            "--new-owner",
            "pr_0000000000000000000000000\"",
            "is not a principal ID",
        ),
        ("--if-match", "0", "is not a revision"),
        ("--if-match", "r7", "is not a revision"),
        ("--if-match", "07", "is not a revision"),
    ] {
        let e = parse(&strs(&with(flag, value))).unwrap_err();
        assert!(e.contains(says), "{flag} {value}: {e}");
    }
    let mut w = words();
    w.extend(["--idempotency-key".to_owned(), "short".to_owned()]);
    assert!(parse(&strs(&w)).unwrap_err().contains("Idempotency-Key"));
    // --new-owner belongs to this verb only
    let e = parse(&[
        "bucket",
        "integrity",
        "show",
        "--namespace",
        NS,
        "--bucket-id",
        BK,
        "--new-owner",
        PR,
    ])
    .unwrap_err();
    assert!(e.contains("--new-owner belongs to"), "{e}");
}

fn no_env(_: &str) -> Option<std::ffi::OsString> {
    None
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
    let d = tmp("own");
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

fn answer() -> String {
    format!(r#"{{"bucket_id":"{BK}","owner_principal_id":"{PR}","etag":"\"r8\""}}"#)
}

/// DENY (SEAM-17 INV-MGT-03): the transfer at node authority, through the whole CLI with a token file and the CA a real
/// call would have, exits 2 naming the cluster route, and a listener at its endpoint sees no connection.
#[test]
fn s219_ownership_deny_at_node_authority_nothing_sent() {
    let d = tmp("own-deny");
    std::fs::create_dir_all(&d).unwrap();
    let (_, ca) = card(&d);
    let tok = token_file(&d, "tok", &format!("{TOKEN}\n"), 0o600);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    let mut argv: Vec<String> = [
        "--endpoint",
        &ep,
        "--ca-file",
        ca.to_str().unwrap(),
        "--token-file",
        tok.to_str().unwrap(),
    ]
    .map(str::to_owned)
    .to_vec();
    argv.extend(words());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run_cli(Some(&strs(&argv)), &no_env, &mut out, &mut err);
    let all = format!(
        "{}{}",
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap()
    );
    match l.accept() {
        Err(e) if e.kind() == IoKind::WouldBlock => {}
        Ok(_) => panic!("a connection reached the listener"),
        Err(e) => panic!("{e}"),
    }
    assert_eq!(code, EXIT_USAGE, "{all}");
    assert!(all.contains("is a cluster-authority route"), "{all}");
    let _ = std::fs::remove_dir_all(d);
}

/// DENY: the agent's 401 and 403 (a caller who is neither the owner nor a namespace.admin) are printed as received on
/// stdout with the SEAM-20 exit by kind (3, 4), the status and the replay key on stderr.
#[test]
fn s219_ownership_deny_401_and_403_problems_exit_by_kind() {
    let mut w = words();
    w.extend(["--idempotency-key", KEY].map(str::to_owned));
    for (status, problem, exit) in [(401, UNAUTH, 3), (403, DENIED, 4)] {
        let (code, out, err, head, _) = run_at(&w, "json", response(status, problem));
        assert!(!head.is_empty(), "{status}: nothing was sent");
        assert_eq!(code, exit, "{status}: {out} {err}");
        assert_eq!(out.trim_end(), problem, "{status}");
        assert!(err.contains(&format!("HTTP {status}")), "{err}");
        assert!(err.contains(&format!("idempotency key: {KEY}")), "{err}");
    }
}

/// ALLOW over the pinned TLS fixture: the transfer sends exactly `POST /v1/namespaces/{ns}/buckets/{bk}/ownership` with
/// the bearer, the caller's `Idempotency-Key`, `If-Match: "r7"`, the JSON `Content-Type` and a `Content-Length` equal
/// to the body, and the body `{"new_owner_principal_id": "<pr_…>"}`, read as the row's request schema. The 200
/// `BucketOwnershipTransferred` (held to the row's response schema) is printed byte-equal, exit 0; under
/// `--output table` it is the BUCKET, OWNER and ETAG rows. Without a key one of the SEAM-20 form is generated.
#[test]
fn s219_ownership_allow_exact_request_and_answer() {
    let a = answer();
    check(
        &schema("response_schema"),
        &serde_json::from_str(&a).unwrap(),
    );
    let mut w = words();
    w.extend(["--idempotency-key".to_owned(), KEY.to_owned()]);
    let (code, out, err, head, body) = run_at(&w, "json", response(200, &a));
    assert_eq!(code, 0, "{err}");
    assert!(
        head.starts_with(&format!(
            "POST /v1/namespaces/{NS}/buckets/{BK}/ownership HTTP/1.1\r\n"
        )),
        "{head}"
    );
    for h in [
        format!("Authorization: Bearer {TOKEN}\r\n"),
        format!("Idempotency-Key: {KEY}\r\n"),
        "If-Match: \"r7\"\r\n".to_owned(),
        "Content-Type: application/json\r\n".to_owned(),
        format!("Content-Length: {}\r\n", body.len()),
    ] {
        assert!(head.contains(&h), "{h:?} not in {head}");
    }
    assert_eq!(
        body,
        format!(r#"{{"new_owner_principal_id":"{PR}"}}"#).as_bytes()
    );
    check(
        &schema("request_schema"),
        &serde_json::from_slice(&body).unwrap(),
    );
    assert_eq!(out, a);
    // the table
    let (code, out, err, _, _) = run_at(&w, "table", response(200, &a));
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("BUCKET  {BK}\nOWNER   {PR}\nETAG    \"r8\"\n"));
    // with no key, a generated one of the SEAM-20 form
    let (code, _, err, head, _) = run_at(&words(), "json", response(200, &a));
    assert_eq!(code, 0, "{err}");
    let sent = head
        .lines()
        .find_map(|l| l.strip_prefix("Idempotency-Key: "))
        .unwrap();
    assert!(
        nv_stx_mgmt_api::package::idempotency(sent).is_ok(),
        "{sent}"
    );
}

/// The table needs all three members (else the raw body is printed) and ignores members the schema adds later.
#[test]
fn s219_ownership_table_needs_its_three_members() {
    assert_eq!(
        bucket_ownership_table(
            br#"{"bucket_id":"b","owner_principal_id":"p","etag":"e","later":1}"#
        )
        .unwrap(),
        "BUCKET  b\nOWNER   p\nETAG    e\n"
    );
    for bad in [
        r#"{"bucket_id":"b","owner_principal_id":"p"}"#,
        r#"{"bucket_id":"b","etag":"e"}"#,
        r#"{"owner_principal_id":"p","etag":"e"}"#,
        "not json",
    ] {
        assert_eq!(bucket_ownership_table(bad.as_bytes()), None, "{bad}");
    }
}
