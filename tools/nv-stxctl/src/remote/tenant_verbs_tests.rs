//! S2.19 tenant verbs: `tenant plugin-installations enable|disable`, `namespace create` and `user s3-credentials
//! create|revoke` (cluster authority), the five operations that were reachable through `api call` only. Parsing and the
//! requests they build (each resolved through the generated route table to its own row, the bodies read against the
//! component schemas the registry names for them), the refusals and option ownership, the authority gate (nothing is
//! sent at node authority, a listener confirms it), runs over the parent module's pinned rustls card with the exact
//! request line, headers and body, the key add's secret handling (only in a new 0600 file, never on stdout, stderr or
//! in the agent envelope; an existing or missing `--secret-out` refused before any request), a 401 and a 403 problem
//! printed on stdout with the SEAM-20 exit, and the tables. Every ID, token, key and secret here is an obvious fake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::ErrorKind as IoKind;

use nv_stx_mgmt_api::route::{self, BodyKind, IdempotencyRule, Method, ROUTES, RevisionRule};
use serde_json::{Value as Json, json};

use super::*;
use crate::remote::{
    CREDENTIAL_CREATED_PUBLIC, CREDENTIAL_MAX_BYTES, EXIT_USAGE, NAMESPACE_CREATE_MAX_BYTES,
    get_target, installation_request, tenant_verb_table,
};

const TN: &str = "tn_00000000000000000000000001";
const NS: &str = "ns_00000000000000000000000001";
const PR: &str = "pr_00000000000000000000000002";
const CR: &str = "cr_00000000000000000000000003";
const IN: &str = "in_00000000000000000000000004";
const NAME: &str = "photos-prod";
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
const TOKEN: &str = "nvx1a_tenfaketoken";
/// A fake access key ID of the schema's form `^NX[A-Z2-7]{18}$`.
const ACCESS: &str = "NXFAKEFAKEFAKEFAKE22";
/// A fake 40-character secret (the schema's length).
const SECRET: &str = "fakesecretfakesecretfakesecretfakesecret";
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

/// The five verbs in a fixed order (indexes into [`verbs`]).
const ENABLE: usize = 0;
const DISABLE: usize = 1;
const NS_CREATE: usize = 2;
const KEY_ADD: usize = 3;
const KEY_REVOKE: usize = 4;

fn row(operation: &str) -> &'static route::RouteSpec {
    ROUTES
        .iter()
        .find(|r| r.operation.0 == operation)
        .unwrap_or_else(|| panic!("no row {operation}"))
}

/// The registry source's `request_schema` or `response_schema` of `operation`, as the component schema it names
/// (`None` when the row names none).
fn schema(operation: &str, which: &str) -> Option<Json> {
    let reg: Json = serde_json::from_str(REGISTRY).unwrap();
    let r = reg["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["operation"] == operation)
        .unwrap_or_else(|| panic!("no registry row {operation}"))
        .clone();
    let name = r[which].as_str()?.to_owned();
    let doc: Json = serde_json::from_str(COMPONENTS).unwrap();
    let s = doc["components"]["schemas"][name.as_str()].clone();
    assert!(s.is_object(), "no schema {name}");
    Some(s)
}

/// `v` against an object schema: every required member, no member outside the properties (the schemas say
/// `additionalProperties: false`), and each member of an `enum` property one of its values.
fn check(s: &Json, v: &Json) {
    let obj = v.as_object().unwrap();
    for r in s["required"].as_array().unwrap() {
        assert!(obj.contains_key(r.as_str().unwrap()), "no {r} in {v}");
    }
    assert_eq!(s["additionalProperties"], false);
    for (k, val) in obj {
        let p = &s["properties"][k];
        assert!(p.is_object(), "{k} is not a property");
        if let Some(allowed) = p["enum"].as_array() {
            assert!(allowed.contains(val), "{k}: {val} is not in {allowed:?}");
        }
    }
}

/// The five verbs, each one valid invocation (the key add's secret file `<dir>/out`), with its operation.
fn verbs(dir: &str) -> [(Vec<String>, &'static str); 5] {
    let out = format!("{dir}/out");
    let s = |w: &[&str]| w.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    [
        (
            s(&[
                "tenant",
                "plugin-installations",
                "enable",
                "--tenant",
                TN,
                IN,
            ]),
            "tenants.plugin_installations.enable",
        ),
        (
            s(&[
                "tenant",
                "plugin-installations",
                "disable",
                "--tenant",
                TN,
                IN,
            ]),
            "tenants.plugin_installations.disable",
        ),
        (
            s(&["namespace", "create", "--tenant", TN, NAME]),
            "tenants.namespaces.create",
        ),
        (
            s(&[
                "user",
                "s3-credentials",
                "create",
                "--tenant",
                TN,
                "--user",
                PR,
                "--namespace",
                NS,
                "--secret-out",
                &out,
            ]),
            "tenants.users.s3_credentials.create",
        ),
        (
            s(&[
                "user",
                "s3-credentials",
                "revoke",
                "--tenant",
                TN,
                "--user",
                PR,
                "--namespace",
                NS,
                CR,
            ]),
            "tenants.users.s3_credentials.revoke",
        ),
    ]
}

fn strs(w: &[String]) -> Vec<&str> {
    w.iter().map(String::as_str).collect()
}

fn parse(w: &[&str]) -> Result<Command, String> {
    let mut v = vec!["--endpoint", "https://h:1", "--ca-file", "/c"];
    v.extend_from_slice(w);
    parse_argv(&v).map(|r| r.command)
}

/// The verb `i` of [`verbs`] (secret file under `dir`), with `extra` words after it.
fn verb(i: usize, dir: &str, extra: &[&str]) -> Vec<String> {
    let mut w = verbs(dir)[i].0.clone();
    w.extend(extra.iter().map(|x| (*x).to_owned()));
    w
}

/// The words of a verb (its command words, before the first option).
fn command_words(w: &[String]) -> String {
    w.iter()
        .take_while(|a| !a.starts_with("--"))
        .cloned()
        .collect::<Vec<_>>()
        .join(" ")
}

/// ALLOW: each verb parses to its command (no key unless given), builds exactly its request (method, path resolved
/// through the route table to its own row, no `If-Match`, the body), the typed bodies read as the row's request schema
/// and fit its byte bound, the bodiless rows get no body; every row is keyed, has no revision rule and is served at
/// cluster authority only; each verb is a `CLI_CALLS` row and has no GET target.
#[test]
fn s219_tenant_verbs_parse_and_build_their_requests() {
    let [enable, disable, ns_create, key_add, key_revoke] =
        verbs("/var/tmp/s219t").map(|(w, _)| parse(&strs(&w)).unwrap());
    assert_eq!(
        enable,
        Command::TenantInstallationEnable {
            tenant: TN.to_owned(),
            installation: IN.to_owned(),
            key: None,
        }
    );
    assert_eq!(
        disable,
        Command::TenantInstallationDisable {
            tenant: TN.to_owned(),
            installation: IN.to_owned(),
            key: None,
        }
    );
    assert_eq!(
        ns_create,
        Command::NamespaceCreate {
            tenant: TN.to_owned(),
            name: NAME.to_owned(),
            key: None,
        }
    );
    assert_eq!(
        key_add,
        Command::UserCredentialCreate {
            tenant: TN.to_owned(),
            user: PR.to_owned(),
            namespace: NS.to_owned(),
            secret_out: PathBuf::from("/var/tmp/s219t/out"),
            key: None,
        }
    );
    assert_eq!(
        key_revoke,
        Command::UserCredentialRevoke {
            tenant: TN.to_owned(),
            user: PR.to_owned(),
            namespace: NS.to_owned(),
            credential: CR.to_owned(),
            key: None,
        }
    );
    let expect: [(&Command, String, Option<Json>, String); 5] = [
        (
            &enable,
            format!("/v1/tenants/{TN}/plugin-installations/{IN}/enable"),
            None,
            format!("tenant plugin-installations enable --tenant {TN} {IN}"),
        ),
        (
            &disable,
            format!("/v1/tenants/{TN}/plugin-installations/{IN}/disable"),
            None,
            format!("tenant plugin-installations disable --tenant {TN} {IN}"),
        ),
        (
            &ns_create,
            format!("/v1/tenants/{TN}/namespaces"),
            Some(json!({"name": NAME})),
            format!("namespace create --tenant {TN} {NAME}"),
        ),
        (
            &key_add,
            format!("/v1/tenants/{TN}/users/{PR}/s3-credentials"),
            Some(json!({"namespace_id": NS})),
            format!(
                "user s3-credentials create --tenant {TN} --user {PR} --namespace {NS} --secret-out <a new file>"
            ),
        ),
        (
            &key_revoke,
            format!("/v1/tenants/{TN}/users/{PR}/s3-credentials/{CR}/revoke"),
            Some(json!({"namespace_id": NS})),
            format!("user s3-credentials revoke --tenant {TN} --user {PR} --namespace {NS} {CR}"),
        ),
    ];
    for ((c, path, body, replay), (w, operation)) in expect.into_iter().zip(verbs("/x")) {
        assert!(get_target(c).is_none(), "{c:?}");
        let (m, p, im, b, r) = installation_request(c).unwrap();
        assert_eq!((m, p.as_str(), im), (Method::Post, path.as_str(), None));
        assert_eq!(
            route::resolve(m.as_str(), &p).map(|(r, _)| r.operation.0),
            Some(operation)
        );
        assert_eq!(r, replay);
        let spec = row(operation);
        assert_eq!(spec.method, Method::Post, "{operation}");
        assert_eq!(spec.idempotency, IdempotencyRule::Required, "{operation}");
        assert_eq!(spec.revision, RevisionRule::None, "{operation}");
        assert_eq!(
            (spec.authorities.cluster, spec.authorities.node),
            (true, false),
            "{operation}"
        );
        match (body, b) {
            (None, None) => {
                assert_eq!(spec.body, BodyKind::None, "{operation}");
                assert!(schema(operation, "request_schema").is_none(), "{operation}");
            }
            (Some(want), Some(b)) => {
                let v: Json = serde_json::from_slice(&b).unwrap();
                assert_eq!(v, want, "{operation}");
                check(&schema(operation, "request_schema").unwrap(), &v);
                let BodyKind::Json { max_bytes } = spec.body else {
                    panic!("{operation}: {:?}", spec.body);
                };
                let bound = if operation == "tenants.namespaces.create" {
                    NAMESPACE_CREATE_MAX_BYTES
                } else {
                    CREDENTIAL_MAX_BYTES
                };
                assert_eq!(usize::try_from(max_bytes).unwrap(), bound, "{operation}");
            }
            (want, got) => panic!("{operation}: body {want:?} vs {got:?}"),
        }
        let words = command_words(&w);
        assert!(
            crate::remote::CLI_CALLS.contains(&(words.as_str(), operation)),
            "{words} {operation}"
        );
    }
    // a caller's key is validated and kept, on every verb
    for i in 0..5 {
        let w = verb(i, "/x", &["--idempotency-key", KEY]);
        let got = match parse(&strs(&w)).unwrap() {
            Command::TenantInstallationEnable { key, .. }
            | Command::TenantInstallationDisable { key, .. }
            | Command::NamespaceCreate { key, .. }
            | Command::UserCredentialCreate { key, .. }
            | Command::UserCredentialRevoke { key, .. } => key,
            c => panic!("{c:?}"),
        };
        assert_eq!(got.as_deref(), Some(KEY), "{w:?}");
    }
}

/// DENY, nothing built: each required option missing (the key add's `--secret-out` included: its secret is never
/// printed), a missing or extra positional, an ID that is not its kind's canonical text (or is path-shaped), a
/// namespace name outside the SEAM-02 rule (an uppercase one is refused, never folded), a bad key, a secret offered on
/// argv (its value never echoed), and each verb's options on another verb.
#[test]
fn s219_tenant_verbs_refusals_bad_values_missing_options_and_option_ownership() {
    let refused = |w: &[String], want: &str| {
        let e = parse(&strs(w)).unwrap_err();
        assert!(e.contains(want), "{w:?}: {e}");
    };
    let without = |i: usize, flag: &str| -> Vec<String> {
        let w = verb(i, "/x", &[]);
        let at = w.iter().position(|x| x == flag).unwrap();
        [&w[..at], &w[at + 2..]].concat()
    };
    for (i, flag, want) in [
        (ENABLE, "--tenant", "needs --tenant <tenant_id>"),
        (DISABLE, "--tenant", "needs --tenant <tenant_id>"),
        (NS_CREATE, "--tenant", "namespace create needs --tenant"),
        (
            KEY_ADD,
            "--tenant",
            "user s3-credentials create needs --tenant",
        ),
        (
            KEY_ADD,
            "--user",
            "user s3-credentials create needs --tenant",
        ),
        (
            KEY_ADD,
            "--namespace",
            "user s3-credentials create needs --tenant",
        ),
        (
            KEY_ADD,
            "--secret-out",
            "needs --secret-out <new file>: the new credential's secret is written only to a new 0600 file",
        ),
        (
            KEY_REVOKE,
            "--tenant",
            "user s3-credentials revoke needs --tenant",
        ),
        (
            KEY_REVOKE,
            "--user",
            "user s3-credentials revoke needs --tenant",
        ),
        (
            KEY_REVOKE,
            "--namespace",
            "user s3-credentials revoke needs --tenant",
        ),
    ] {
        refused(&without(i, flag), want);
    }
    // a missing or an extra positional names no command
    let s = |w: &[&str]| w.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    for w in [
        s(&["tenant", "plugin-installations", "enable", "--tenant", TN]),
        s(&[
            "tenant",
            "plugin-installations",
            "disable",
            "--tenant",
            TN,
            IN,
            IN,
        ]),
        s(&["namespace", "create", "--tenant", TN]),
        s(&["namespace", "create", "--tenant", TN, NAME, "extra"]),
        s(&[
            "user",
            "s3-credentials",
            "revoke",
            "--tenant",
            TN,
            "--user",
            PR,
            "--namespace",
            NS,
        ]),
        verb(KEY_ADD, "/x", &[CR]),
    ] {
        assert!(parse(&strs(&w)).is_err(), "{w:?}");
    }
    let with = |i: usize, at: &str, value: &str| -> Vec<String> {
        let mut w = verb(i, "/x", &[]);
        let p = w.iter().position(|x| x == at).unwrap();
        w[p + 1] = value.to_owned();
        w
    };
    for (i, flag, value, want) in [
        (ENABLE, "--tenant", "tn_x/../y", "is not a tenant ID"),
        (ENABLE, "--tenant", NS, "is not a tenant ID"),
        (NS_CREATE, "--tenant", PR, "is not a tenant ID"),
        (KEY_ADD, "--tenant", "acme", "is not a tenant ID"),
        (KEY_ADD, "--user", TN, "is not a principal ID"),
        (
            KEY_ADD,
            "--user",
            "pr_0000000000000000000000000\"",
            "is not a principal ID",
        ),
        (KEY_ADD, "--namespace", "ns_x?y", "is not a namespace ID"),
        (
            KEY_REVOKE,
            "--user",
            "pr_x/../../system",
            "is not a principal ID",
        ),
        (KEY_REVOKE, "--namespace", TN, "is not a namespace ID"),
    ] {
        refused(&with(i, flag, value), want);
    }
    // the positional IDs and the name
    let long = "a".repeat(64);
    let last = |i: usize, value: &str| -> Vec<String> {
        let mut w = verb(i, "/x", &[]);
        *w.last_mut().unwrap() = value.to_owned();
        w
    };
    for (i, value, want) in [
        (ENABLE, "in_x/../../system", "is not an installation ID"),
        (DISABLE, CR, "is not an installation ID"),
        (KEY_REVOKE, "cr_x/../y", "is not a credential ID"),
        (KEY_REVOKE, IN, "is not a credential ID"),
        (NS_CREATE, "Photos", "is not a namespace name"),
        (NS_CREATE, "-photos", "is not a namespace name"),
        (NS_CREATE, "a/b", "is not a namespace name"),
        (NS_CREATE, long.as_str(), "is not a namespace name"),
    ] {
        refused(&last(i, value), want);
    }
    // a bad key, on every verb
    for i in 0..5 {
        refused(
            &verb(i, "/x", &["--idempotency-key", "short"]),
            "Idempotency-Key",
        );
    }
    // no secret on argv: an unknown secret option is refused, and its value is never echoed
    let attached = format!("--secret={SECRET}");
    for extra in [
        &["--secret", SECRET][..],
        &[attached.as_str()],
        &["--secret-access-key", SECRET],
    ] {
        let e = parse(&strs(&verb(KEY_ADD, "/x", extra))).unwrap_err();
        assert!(!e.contains(SECRET), "{e}");
    }
    // option ownership: each verb's options on another verb, and other verbs' options on these
    for (w, want) in [
        (
            verb(KEY_REVOKE, "/x", &["--secret-out", "/s"]),
            "--secret-out belongs to `user create` and `user s3-credentials create` only",
        ),
        (
            verb(NS_CREATE, "/x", &["--secret-out", "/s"]),
            "--secret-out belongs to",
        ),
        (verb(NS_CREATE, "/x", &["--user", PR]), "--user belongs to"),
        (verb(ENABLE, "/x", &["--user", PR]), "--user belongs to"),
        (
            verb(NS_CREATE, "/x", &["--namespace", NS]),
            "--tenant and --namespace belong to",
        ),
        (
            verb(DISABLE, "/x", &["--namespace", NS]),
            "--tenant and --namespace belong to",
        ),
        (
            verb(ENABLE, "/x", &["--if-match", "1"]),
            "--if-match belongs to",
        ),
        (
            verb(KEY_REVOKE, "/x", &["--if-match", "1"]),
            "--if-match belongs to",
        ),
        (verb(NS_CREATE, "/x", &["--file", "/f"]), "--file to"),
        (
            verb(KEY_ADD, "/x", &["--hooks", "put.admit"]),
            "--hooks belongs to",
        ),
        (
            s(&["user", "list", "--tenant", TN, "--secret-out", "/s"]),
            "--secret-out belongs to",
        ),
    ] {
        refused(&w, want);
    }
    // the --idempotency-key message names the new keyed verbs
    let e = parse(&["trust", "show", "--idempotency-key", KEY]).unwrap_err();
    for v in [
        "`tenant plugin-installations create|enable|disable`",
        "`namespace create`",
        "`user s3-credentials create|revoke`",
    ] {
        assert!(e.contains(v), "{v}: {e}");
    }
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

/// What one run left: the exit, stdout, stderr, the request head and body the card received, and the run's directory
/// (left for the caller to inspect and remove).
struct Ran {
    code: u8,
    out: String,
    err: String,
    head: String,
    body: Vec<u8>,
    dir: PathBuf,
}

/// The verb `i` (with `extra` words) at cluster authority, against a card that answers `answer`, with `--output
/// <output>` through the real profile grammar and runner, or (`None`) through the whole CLI in its default agent
/// output (the envelope).
fn run_at(i: usize, extra: &[&str], output: Option<&str>, answer: Vec<u8>) -> Ran {
    let d = tmp("s219t");
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let tok = token_file(&d, "tok", &format!("{TOKEN}\n"), 0o600);
    let (port, rx) = serve(cfg, answer);
    let ep = format!("https://127.0.0.1:{port}");
    let (ca, tok) = (ca.display().to_string(), tok.display().to_string());
    let w = verb(i, d.to_str().unwrap(), extra);
    let mut argv: Vec<&str> = vec![
        "--authority",
        "cluster",
        "--endpoint",
        &ep,
        "--ca-file",
        &ca,
        "--token-file",
        &tok,
    ];
    if let Some(o) = output {
        argv.extend(["--output", o]);
    }
    argv.extend(strs(&w));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = if output.is_some() {
        let Ok(crate::profile::Invocation::Remote(r)) = crate::profile::parse(&argv, &no_env)
        else {
            panic!("{argv:?} did not parse");
        };
        run_with(&r, &|_| true, &mut out, &mut err)
    } else {
        crate::run_cli(Some(&argv), &no_env, &mut out, &mut err)
    };
    let (head, body) = rx.recv_timeout(Duration::from_secs(10)).unwrap_or_default();
    Ran {
        code,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
        head,
        body,
        dir: d,
    }
}

/// A plain TCP listener that must see no connection, and its endpoint.
fn silent_listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    (l, ep)
}

/// `words` through the whole CLI against a silent listener, with the card's CA `ca` and the token file `tok`, at cluster
/// authority when `cluster`: the exit and stdout with stderr; the listener is checked to have seen no connection.
fn run_silent(ca: &Path, tok: &Path, cluster: bool, words: &[String]) -> (u8, String) {
    let (l, ep) = silent_listener();
    let (ca, tok) = (ca.display().to_string(), tok.display().to_string());
    let mut argv: Vec<&str> = Vec::new();
    if cluster {
        argv.extend(["--authority", "cluster"]);
    }
    argv.extend(["--endpoint", &ep, "--ca-file", &ca, "--token-file", &tok]);
    argv.extend(strs(words));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run_cli(Some(&argv), &no_env, &mut out, &mut err);
    match l.accept() {
        Err(e) if e.kind() == IoKind::WouldBlock => {}
        Ok(_) => panic!("{words:?}: a connection reached the listener"),
        Err(e) => panic!("{words:?}: {e}"),
    }
    (
        code,
        format!(
            "{}{}",
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap()
        ),
    )
}

/// DENY (SEAM-17 INV-MGT-03): each verb at node authority, through the whole CLI with a token file and the CA a real
/// call would have, exits 2 naming the cluster route, the listener at its endpoint sees no connection, and the key
/// add creates no secret file.
#[test]
fn s219_tenant_verbs_deny_each_verb_at_node_authority_nothing_sent() {
    let d = tmp("s219t-node");
    std::fs::create_dir_all(&d).unwrap();
    let (_, ca) = card(&d);
    let tok = token_file(&d, "tok", &format!("{TOKEN}\n"), 0o600);
    for (w, operation) in verbs(d.to_str().unwrap()) {
        let (code, all) = run_silent(&ca, &tok, false, &w);
        assert_eq!(code, EXIT_USAGE, "{operation}: {all}");
        assert!(
            all.contains("is a cluster-authority route"),
            "{operation}: {all}"
        );
        assert!(all.contains(&command_words(&w)), "{operation}: {all}");
        assert!(
            !d.join("out").exists(),
            "{operation}: a secret file was created"
        );
    }
    let _ = std::fs::remove_dir_all(d);
}

/// DENY (the key add, before any request): a `--secret-out` path that exists already (a file, or a symlink to one) is
/// refused at cluster authority with no connection made and the existing file left as it was; and without
/// `--secret-out` the verb is refused, with no connection made either.
#[test]
fn s219_tenant_verbs_deny_key_add_existing_or_missing_secret_out_nothing_sent() {
    let d = tmp("s219t-exists");
    std::fs::create_dir_all(&d).unwrap();
    let (_, ca) = card(&d);
    let tok = token_file(&d, "tok", &format!("{TOKEN}\n"), 0o600);
    std::fs::write(d.join("out"), "keep\n").unwrap();
    std::os::unix::fs::symlink(d.join("out"), d.join("link")).unwrap();
    for name in ["out", "link"] {
        let mut w = verb(KEY_ADD, d.to_str().unwrap(), &[]);
        let at = w.iter().position(|x| x == "--secret-out").unwrap();
        w[at + 1] = d.join(name).to_str().unwrap().to_owned();
        let (code, all) = run_silent(&ca, &tok, true, &w);
        assert_eq!(code, EXIT_USAGE, "{name}: {all}");
        assert!(
            all.contains("--secret-out ") && all.contains("an existing path is refused"),
            "{name}: {all}"
        );
        assert_eq!(std::fs::read_to_string(d.join("out")).unwrap(), "keep\n");
    }
    let w = verb(KEY_ADD, d.to_str().unwrap(), &[]);
    let at = w.iter().position(|x| x == "--secret-out").unwrap();
    let missing = [&w[..at], &w[at + 2..]].concat();
    let (code, all) = run_silent(&ca, &tok, true, &missing);
    assert_eq!(code, EXIT_USAGE, "{all}");
    assert!(all.contains("needs --secret-out <new file>"), "{all}");
    let _ = std::fs::remove_dir_all(d);
}

/// A fresh `TenantUserS3CredentialCreated`.
fn key_added() -> String {
    format!(r#"{{"credential_id":"{CR}","access_key_id":"{ACCESS}","secret":"{SECRET}"}}"#)
}

/// The mode bits of `p`.
fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// ALLOW over the pinned TLS fixture (the key add): exactly `POST /v1/tenants/{t}/users/{u}/s3-credentials` with the
/// bearer, the caller's `Idempotency-Key`, the JSON `Content-Type`, a `Content-Length` equal to the body and no
/// `If-Match`, and the body `{"namespace_id"}` read as the row's request schema. The 201's secret goes only to the new
/// 0600 file in the s3 `--credentials` form; stdout (json, table and the default agent envelope) carries the credential
/// ID, the access key ID and the file's path, never the secret, and neither does stderr.
#[test]
fn s219_tenant_verbs_allow_key_add_secret_only_in_its_file() {
    let operation = "tenants.users.s3_credentials.create";
    check(
        &schema(operation, "response_schema").unwrap(),
        &serde_json::from_str(&key_added()).unwrap(),
    );
    for output in [Some("json"), Some("table"), None] {
        let r = run_at(
            KEY_ADD,
            &["--idempotency-key", KEY],
            output,
            response(201, &key_added()),
        );
        assert_eq!(r.code, 0, "{output:?}: {} {}", r.out, r.err);
        assert!(
            r.head.starts_with(&format!(
                "POST /v1/tenants/{TN}/users/{PR}/s3-credentials HTTP/1.1\r\n"
            )),
            "{}",
            r.head
        );
        for h in [
            format!("Authorization: Bearer {TOKEN}\r\n"),
            format!("Idempotency-Key: {KEY}\r\n"),
            "Content-Type: application/json\r\n".to_owned(),
            format!("Content-Length: {}\r\n", r.body.len()),
        ] {
            assert!(r.head.contains(&h), "{output:?}: {h:?} not in {}", r.head);
        }
        assert!(!r.head.contains("If-Match"), "{}", r.head);
        let sent: Json = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(sent, json!({"namespace_id": NS}));
        check(&schema(operation, "request_schema").unwrap(), &sent);
        // the secret: only in the file, never on either stream (the envelope included)
        assert!(
            !r.out.contains(SECRET) && !r.err.contains(SECRET),
            "{output:?}: {} {}",
            r.out,
            r.err
        );
        let file = r.dir.join("out");
        assert_eq!(mode(&file), 0o600);
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("access_key_id={ACCESS}\nsecret_access_key={SECRET}\n")
        );
        let path = file.to_str().unwrap();
        let shown = json!({"credential_id": CR, "access_key_id": ACCESS, "secret_out": path});
        match output {
            Some("json") => {
                assert_eq!(
                    serde_json::from_str::<Json>(r.out.trim_end()).unwrap(),
                    shown
                );
            }
            Some(_) => {
                for row in [
                    format!("credential_id\t{CR}"),
                    format!("access_key_id\t{ACCESS}"),
                    format!("secret_out\t{path}"),
                ] {
                    assert!(r.out.lines().any(|l| l == row), "{row:?} not in {}", r.out);
                }
            }
            None => {
                let env: Json = serde_json::from_str(r.out.trim_end()).unwrap();
                assert_eq!(env["ok"], true, "{env}");
                assert_eq!(env["exit"], 0, "{env}");
                assert_eq!(env["result"], shown, "{env}");
                assert!(
                    env["schema"]
                        .as_str()
                        .unwrap()
                        .ends_with("/user.s3-credentials.create"),
                    "{env}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&r.dir);
    }
    // the printed members are the schema's, the secret alone left out
    let doc: Json = serde_json::from_str(COMPONENTS).unwrap();
    let mut members: Vec<&str> =
        doc["components"]["schemas"]["TenantUserS3CredentialCreated"]["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .filter(|k| *k != "secret")
            .collect();
    members.sort_unstable();
    let mut public = CREDENTIAL_CREATED_PUBLIC.to_vec();
    public.sort_unstable();
    assert_eq!(members, public);
    // without a key, one of the SEAM-20 form is generated
    let r = run_at(KEY_ADD, &[], Some("json"), response(201, &key_added()));
    assert_eq!(r.code, 0, "{}", r.err);
    let sent = r
        .head
        .lines()
        .find_map(|l| l.strip_prefix("Idempotency-Key: "))
        .unwrap();
    assert!(
        nv_stx_mgmt_api::package::idempotency(sent).is_ok(),
        "{sent}"
    );
    let _ = std::fs::remove_dir_all(&r.dir);
}

/// The key add's other answers: a replay (`"secret": null`, `secret_status` `already_delivered`) prints the IDs and the
/// status, writes nothing and removes the reserved file (exit 0, said on stderr); a 2xx whose secret is not of the
/// schema's form, or that is not the document, prints nothing of itself, names the loss and exits 1, its secret
/// reaching neither stream nor the file; and a 403 leaves no file either.
#[test]
fn s219_tenant_verbs_key_add_replay_malformed_and_refused_answers() {
    let replayed = format!(
        r#"{{"credential_id":"{CR}","access_key_id":"{ACCESS}","secret":null,"secret_status":"already_delivered"}}"#
    );
    let r = run_at(KEY_ADD, &[], Some("json"), response(201, &replayed));
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(
        serde_json::from_str::<Json>(r.out.trim_end()).unwrap(),
        json!({"credential_id": CR, "access_key_id": ACCESS, "secret_status": "already_delivered"})
    );
    assert!(r.err.contains("never shown again"), "{}", r.err);
    assert!(!r.dir.join("out").exists(), "the reserved file stays");
    let _ = std::fs::remove_dir_all(&r.dir);
    let short = "fakesecretfake";
    for bad in [
        format!(r#"{{"credential_id":"{CR}","access_key_id":"{ACCESS}","secret":"{short}"}}"#),
        format!(
            r#"{{"credential_id":"{CR}","access_key_id":"{ACCESS}","secret":"{}\n{}"}}"#,
            &SECRET[..19],
            &SECRET[..20]
        ),
        format!(r#"{{"credential_id":"{CR}","access_key_id":"nx-bad","secret":"{SECRET}"}}"#),
        format!(r#"{{"access_key_id":"{ACCESS}","secret":"{SECRET}"}}"#),
        format!(r#"{{"credential_id":"{CR}","access_key_id":"{ACCESS}","secret":null}}"#),
        format!(r#"{{"credential_id":"{CR}","access_key_id":"{ACCESS}"}}"#),
        format!("not json {SECRET}"),
    ] {
        let r = run_at(KEY_ADD, &[], Some("json"), response(201, &bad));
        assert_eq!(r.code, 1, "{bad}: {} {}", r.out, r.err);
        assert!(r.out.is_empty(), "{bad}: {}", r.out);
        assert!(
            !r.err.contains(SECRET) && !r.err.contains(short),
            "{}",
            r.err
        );
        assert!(
            r.err.contains("user s3-credentials create") && r.err.contains("was not saved"),
            "{}",
            r.err
        );
        assert!(
            !r.dir.join("out").exists(),
            "{bad}: the reserved file stays"
        );
        let _ = std::fs::remove_dir_all(&r.dir);
    }
    let r = run_at(KEY_ADD, &[], Some("json"), response(403, DENIED));
    assert_eq!(r.code, 4, "{} {}", r.out, r.err);
    assert!(!r.head.is_empty(), "nothing was sent");
    assert!(!r.dir.join("out").exists(), "a refused add left its file");
    let _ = std::fs::remove_dir_all(&r.dir);
}

/// DENY: the agent's 401 and 403 to each verb (a caller who is not a system super administrator, or not the tenant
/// root) are printed as received on stdout with the SEAM-20 exit by kind (3, 4), the status and the replay key on
/// stderr.
#[test]
fn s219_tenant_verbs_deny_401_and_403_problems_exit_by_kind() {
    for i in 0..5 {
        for (status, problem, exit) in [(401, UNAUTH, 3), (403, DENIED, 4)] {
            let r = run_at(
                i,
                &["--idempotency-key", KEY],
                Some("json"),
                response(status, problem),
            );
            assert!(!r.head.is_empty(), "{i} {status}: nothing was sent");
            assert_eq!(r.code, exit, "{i} {status}: {} {}", r.out, r.err);
            assert_eq!(r.out.trim_end(), problem, "{i} {status}");
            assert!(r.err.contains(&format!("HTTP {status}")), "{}", r.err);
            assert!(
                r.err.contains(&format!("idempotency key: {KEY}")),
                "{}",
                r.err
            );
            let _ = std::fs::remove_dir_all(&r.dir);
        }
    }
}

/// ALLOW over the pinned TLS fixture (the four verbs with no secret): each sends exactly its request line with the
/// bearer and the caller's `Idempotency-Key` and no `If-Match`; the enable and disable send no body (and so no body
/// headers), the namespace create and the key revoke their typed JSON body with a matching `Content-Length`. The 2xx
/// (held to the row's response schema) is printed byte-equal under `--output json`, and as its table under `--output
/// table`.
#[test]
fn s219_tenant_verbs_allow_exact_requests_and_answers() {
    let cases: [(usize, u16, String, String, Option<Json>, String); 4] = [
        (
            ENABLE,
            200,
            format!("/v1/tenants/{TN}/plugin-installations/{IN}/enable"),
            format!(r#"{{"installation_id":"{IN}","generation":"5"}}"#),
            None,
            format!("INSTALLATION  {IN}\nGENERATION    5\n"),
        ),
        (
            DISABLE,
            200,
            format!("/v1/tenants/{TN}/plugin-installations/{IN}/disable"),
            format!(r#"{{"installation_id":"{IN}","generation":"6"}}"#),
            None,
            format!("INSTALLATION  {IN}\nGENERATION    6\n"),
        ),
        (
            NS_CREATE,
            201,
            format!("/v1/tenants/{TN}/namespaces"),
            format!(r#"{{"namespace_id":"{NS}","tenant_id":"{TN}","name":"{NAME}"}}"#),
            Some(json!({"name": NAME})),
            format!("NAMESPACE  {NS}\nTENANT     {TN}\nNAME       {NAME}\n"),
        ),
        (
            KEY_REVOKE,
            200,
            format!("/v1/tenants/{TN}/users/{PR}/s3-credentials/{CR}/revoke"),
            format!(r#"{{"credential_id":"{CR}","access_key_id":"{ACCESS}","state":"revoked"}}"#),
            Some(json!({"namespace_id": NS})),
            format!("CREDENTIAL  {CR}\nACCESS KEY  {ACCESS}\nSTATE       revoked\n"),
        ),
    ];
    for (i, status, path, answer, body, table) in cases {
        let operation = verbs("/x")[i].1;
        check(
            &schema(operation, "response_schema").unwrap(),
            &serde_json::from_str(&answer).unwrap(),
        );
        let r = run_at(
            i,
            &["--idempotency-key", KEY],
            Some("json"),
            response(status, &answer),
        );
        assert_eq!(r.code, 0, "{operation}: {}", r.err);
        assert!(
            r.head.starts_with(&format!("POST {path} HTTP/1.1\r\n")),
            "{}",
            r.head
        );
        for h in [
            format!("Authorization: Bearer {TOKEN}\r\n"),
            format!("Idempotency-Key: {KEY}\r\n"),
        ] {
            assert!(r.head.contains(&h), "{operation}: {h:?} not in {}", r.head);
        }
        assert!(!r.head.contains("If-Match"), "{}", r.head);
        match body {
            None => {
                assert!(r.body.is_empty(), "{operation}");
                assert!(
                    !r.head.contains("Content-Type") && !r.head.contains("Content-Length"),
                    "{operation}: {}",
                    r.head
                );
            }
            Some(want) => {
                assert!(
                    r.head.contains("Content-Type: application/json\r\n"),
                    "{}",
                    r.head
                );
                assert!(
                    r.head
                        .contains(&format!("Content-Length: {}\r\n", r.body.len())),
                    "{}",
                    r.head
                );
                let sent: Json = serde_json::from_slice(&r.body).unwrap();
                assert_eq!(sent, want, "{operation}");
                check(&schema(operation, "request_schema").unwrap(), &sent);
            }
        }
        assert_eq!(r.out, answer, "{operation}");
        let _ = std::fs::remove_dir_all(&r.dir);
        let r = run_at(
            i,
            &["--idempotency-key", KEY],
            Some("table"),
            response(status, &answer),
        );
        assert_eq!(r.code, 0, "{operation}: {}", r.err);
        assert_eq!(r.out, table, "{operation}");
        let _ = std::fs::remove_dir_all(&r.dir);
    }
}

/// The tables need every member (else the raw body is printed), ignore members the schema adds later, and serve only
/// the three answers they are for.
#[test]
fn s219_tenant_verbs_tables_need_their_members() {
    let [enable, _, ns_create, key_add, key_revoke] =
        verbs("/x").map(|(w, _)| parse(&strs(&w)).unwrap());
    assert_eq!(
        tenant_verb_table(
            &enable,
            br#"{"installation_id":"i","generation":"2","later":1}"#
        )
        .unwrap(),
        "INSTALLATION  i\nGENERATION    2\n"
    );
    for (c, bad) in [
        (&enable, r#"{"installation_id":"i"}"#),
        (&ns_create, r#"{"namespace_id":"n","tenant_id":"t"}"#),
        (&key_revoke, r#"{"credential_id":"c","state":"revoked"}"#),
        (&key_revoke, "not json"),
    ] {
        assert_eq!(tenant_verb_table(c, bad.as_bytes()), None, "{bad}");
    }
    // the key add has no table of its own here: its rows are deliver_secret's, without the secret
    assert_eq!(tenant_verb_table(&key_add, key_added().as_bytes()), None);
}
