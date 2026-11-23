//! S2.19 slice C19: `tenant create`, `namespace restores create|show|abort` and `bucket plugin-bindings config options`
//! (cluster authority). Parsing and the requests they build (each resolved through the generated route table to its
//! own row, every typed body read against the component schema the registry names for it), the refusals and option
//! ownership, the authority gate (nothing is sent at node authority, a listener confirms it), the runs over the parent
//! module's pinned rustls card with the exact request line, headers and body, and a 401 and a 403 problem printed on
//! stdout with the SEAM-20 exit. `tenant create` is tenancy-relevant: its answer is held to `TenantCreated`, whose
//! members carry no credential (the root has none yet), so it is printed as received. Every ID, key and anchor here is
//! an obvious fake (the anchor is base64 of zero bytes, never a key).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::ErrorKind as IoKind;

use nv_stx_mgmt_api::route::{self, BodyKind, IdempotencyRule, Method, ROUTES, RevisionRule};
use serde_json::{Value as Json, json};

use super::*;
use crate::remote::{
    CONFIG_OPTIONS_MAX_BYTES, EXIT_USAGE, FIELD_ID_MAX_BYTES, OPTIONS_CURSOR_MAX_BYTES,
    OPTIONS_PAGE_MAX, OPTIONS_SEARCH_MAX_CHARS, RESTORE_CREATE_MAX_BYTES, RESTORE_TARGET_MODES,
    TENANT_CREATE_MAX_BYTES,
};

const NS: &str = "ns_00000000000000000000000001";
const TN: &str = "tn_00000000000000000000000001";
const PR: &str = "pr_00000000000000000000000002";
const BP: &str = "bp_00000000000000000000000001";
const RD: &str = "rd_00000000000000000000000001";
const BK: &str = "bk_00000000000000000000000001";
const BD: &str = "bd_00000000000000000000000001";
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
const TOKEN: &str = "nvx1a_c19faketoken";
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

/// A fake trust anchor of the schema's form (`^[A-Za-z0-9+/]{122}==$`): base64 of zero bytes, no key.
fn anchor() -> String {
    format!("{}==", "A".repeat(122))
}

/// The registry row of `operation` (the generated route table).
fn row(operation: &str) -> &'static route::RouteSpec {
    ROUTES
        .iter()
        .find(|r| r.operation.0 == operation)
        .unwrap_or_else(|| panic!("no row {operation}"))
}

/// The operation `method path` resolves to through the route table.
fn op(m: Method, p: &str) -> &'static str {
    route::resolve(m.as_str(), p)
        .map(|(row, _)| row.operation.0)
        .unwrap_or("unresolved")
}

/// The registry source's `request_schema` or `response_schema` of `operation`.
fn registry_schema(operation: &str, which: &str) -> Option<String> {
    let doc: Json = serde_json::from_str(REGISTRY).unwrap();
    doc["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["operation"] == operation)
        .unwrap_or_else(|| panic!("no registry row {operation}"))[which]
        .as_str()
        .map(str::to_owned)
}

fn parse(w: &[&str]) -> Result<Command, String> {
    let mut v = vec!["--endpoint", "https://h:1", "--ca-file", "/c"];
    v.extend_from_slice(w);
    parse_argv(&v).map(|r| r.command)
}

/// `v` read against the component schema `s`: the type, every required member, no member outside the properties when
/// `additionalProperties` is false, `enum`, string lengths, integer bounds and object member counts, recursively.
fn check_shape(s: &Json, v: &Json, at: &str) {
    if let Some(allowed) = s["enum"].as_array() {
        assert!(allowed.contains(v), "{at}: {v} not in {allowed:?}");
    }
    match s["type"].as_str() {
        Some("object") => {
            let obj = v
                .as_object()
                .unwrap_or_else(|| panic!("{at}: not an object"));
            for r in s["required"].as_array().into_iter().flatten() {
                assert!(obj.contains_key(r.as_str().unwrap()), "{at}: no {r}");
            }
            let n = u64::try_from(obj.len()).unwrap();
            assert!(
                n >= s["minProperties"].as_u64().unwrap_or(0),
                "{at}: too few"
            );
            assert!(
                n <= s["maxProperties"].as_u64().unwrap_or(u64::MAX),
                "{at}: too many"
            );
            let props = s["properties"].as_object();
            for (k, val) in obj {
                match props.and_then(|p| p.get(k)) {
                    Some(p) => check_shape(p, val, &format!("{at}.{k}")),
                    None => assert!(
                        s["additionalProperties"] != false,
                        "{at}: {k} is not a property"
                    ),
                }
            }
        }
        Some("string") => {
            let t = v.as_str().unwrap_or_else(|| panic!("{at}: not a string"));
            let n = u64::try_from(t.chars().count()).unwrap();
            assert!(n >= s["minLength"].as_u64().unwrap_or(0), "{at}: too short");
            assert!(
                n <= s["maxLength"].as_u64().unwrap_or(u64::MAX),
                "{at}: too long"
            );
        }
        Some("integer") => {
            let n = v.as_i64().unwrap_or_else(|| panic!("{at}: not an integer"));
            assert!(n >= s["minimum"].as_i64().unwrap_or(i64::MIN), "{at}: low");
            assert!(n <= s["maximum"].as_i64().unwrap_or(i64::MAX), "{at}: high");
        }
        Some("boolean") => assert!(v.is_boolean(), "{at}: not a bool"),
        _ => {}
    }
}

/// `body` as the request schema the registry names for `operation`.
fn assert_request_schema(operation: &str, body: &[u8]) {
    let name = registry_schema(operation, "request_schema").unwrap();
    let doc: Json = serde_json::from_str(COMPONENTS).unwrap();
    let schema = &doc["components"]["schemas"][name.as_str()];
    assert!(schema.is_object(), "no schema {name}");
    check_shape(
        schema,
        &serde_json::from_slice::<Json>(body).unwrap(),
        &name,
    );
}

/// `answer` as the response schema the registry names for `operation`.
fn assert_response_schema(operation: &str, answer: &str) {
    let name = registry_schema(operation, "response_schema").unwrap();
    let doc: Json = serde_json::from_str(COMPONENTS).unwrap();
    check_shape(
        &doc["components"]["schemas"][name.as_str()],
        &serde_json::from_str::<Json>(answer).unwrap(),
        &name,
    );
}

/// The five verbs, each one valid invocation, with its operation and whether it is keyed.
fn verbs() -> [(Vec<String>, &'static str, bool); 5] {
    let s = |w: &[&str]| w.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let a = anchor();
    [
        (s(&["tenant", "create", "acme"]), "tenants.create", true),
        (
            s(&[
                "namespace",
                "restores",
                "create",
                "--namespace",
                NS,
                BP,
                "--target-mode",
                "replace",
                "--trust-anchor",
                &a,
            ]),
            "namespaces.restores.create",
            true,
        ),
        (
            s(&["namespace", "restores", "show", "--namespace", NS, RD]),
            "namespaces.restores.get",
            false,
        ),
        (
            s(&["namespace", "restores", "abort", "--namespace", NS, RD]),
            "namespaces.restores.abort",
            true,
        ),
        (
            s(&[
                "bucket",
                "plugin-bindings",
                "config",
                "options",
                "--namespace",
                NS,
                "--bucket-id",
                BK,
                BD,
                "--field",
                "mode",
            ]),
            "namespaces.buckets.plugin_bindings.config_options.query",
            false,
        ),
    ]
}

fn strs(w: &[String]) -> Vec<&str> {
    w.iter().map(String::as_str).collect()
}

/// The command words of an invocation (up to the first option or ID).
fn words_of(w: &[String]) -> String {
    w.iter()
        .take_while(|a| !a.starts_with("--") && !a.contains('_') && *a != "acme")
        .cloned()
        .collect::<Vec<_>>()
        .join(" ")
}

/// S2.19 slice C19, ALLOW: the five verbs parse to their commands and each builds exactly its request, resolved through
/// the route table to its own row: the tenant create `POST /v1/tenants` `{"name"}` and the restore create its
/// `RestoreCreate` (latest without `--seq`, the sequence with it), each read as the registry's request schema; the
/// show a `GET`; the abort a bodiless keyed `POST …/abort`; the options query its `PluginBindingConfigOptionsQuery`
/// (`{}` with nothing given), no key. No request carries an `If-Match` (no row has a revision rule). Every verb is a
/// cluster-only row and a `CLI_CALLS` row, keyed exactly when its row requires a key.
#[test]
fn s219_c19_the_verbs_parse_and_build_their_requests() {
    let [tenant, create, show, abort, options] = verbs().map(|(w, _, _)| parse(&strs(&w)).unwrap());
    assert_eq!(
        tenant,
        Command::TenantCreate {
            name: "acme".to_owned(),
            key: None
        }
    );
    assert_eq!(
        create,
        Command::RestoreCreate {
            namespace: NS.to_owned(),
            policy: BP.to_owned(),
            seq: None,
            target_mode: "replace",
            trust_anchor: anchor(),
            key: None,
        }
    );
    assert_eq!(
        show,
        Command::RestoreShow {
            namespace: NS.to_owned(),
            restore: RD.to_owned(),
        }
    );
    assert_eq!(
        abort,
        Command::RestoreAbort {
            namespace: NS.to_owned(),
            restore: RD.to_owned(),
            key: None,
        }
    );
    assert_eq!(
        options,
        Command::PluginBindingConfigOptions {
            namespace: NS.to_owned(),
            bucket_id: BK.to_owned(),
            binding: BD.to_owned(),
            field: "mode".to_owned(),
            search: None,
            cursor: None,
            page_size: None,
        }
    );
    // the show: one GET, no request of the bodied kind
    let target = get_target(&show).unwrap();
    assert_eq!(target, format!("/v1/namespaces/{NS}/restores/{RD}"));
    assert_eq!(op(Method::Get, &target), "namespaces.restores.get");
    assert!(installation_request(&show).is_none());
    // the four bodied or keyed requests
    let with = |i: usize, extra: &[&str]| {
        let mut w = verbs()[i].0.clone();
        w.extend(extra.iter().map(|x| (*x).to_owned()));
        parse(&strs(&w)).unwrap()
    };
    let cases: Vec<(Command, String, Option<Json>, &str)> = vec![
        (
            tenant.clone(),
            "/v1/tenants".to_owned(),
            Some(json!({"name": "acme"})),
            "tenant create acme",
        ),
        (
            create.clone(),
            format!("/v1/namespaces/{NS}/restores"),
            Some(
                json!({"policy_id": BP, "selector": {"latest": {}}, "target_mode": "replace",
                "scope": "namespace", "trust_anchor": anchor()}),
            ),
            "",
        ),
        (
            with(1, &["--seq", "7"]),
            format!("/v1/namespaces/{NS}/restores"),
            Some(
                json!({"policy_id": BP, "selector": {"seq": "7"}, "target_mode": "replace",
                "scope": "namespace", "trust_anchor": anchor()}),
            ),
            "",
        ),
        (
            abort.clone(),
            format!("/v1/namespaces/{NS}/restores/{RD}/abort"),
            None,
            "namespace restores abort --namespace ns_00000000000000000000000001 rd_00000000000000000000000001",
        ),
        (
            options.clone(),
            format!(
                "/v1/namespaces/{NS}/buckets/{BK}/plugin-bindings/{BD}/config-options/mode/queries"
            ),
            Some(json!({})),
            "",
        ),
        (
            with(
                4,
                &[
                    "--search",
                    "eu west",
                    "--cursor",
                    "c 1",
                    "--page-size",
                    "50",
                ],
            ),
            format!(
                "/v1/namespaces/{NS}/buckets/{BK}/plugin-bindings/{BD}/config-options/mode/queries"
            ),
            Some(json!({"search": "eu west", "cursor": "c 1", "page_size": 50})),
            "",
        ),
    ];
    for (c, path, want, replay) in cases {
        assert!(get_target(&c).is_none(), "{c:?}");
        let (m, p, im, b, line) = installation_request(&c).unwrap();
        assert_eq!((m, p.as_str(), im), (Method::Post, path.as_str(), None));
        let operation = op(m, &p);
        assert_ne!(operation, "unresolved", "{p}");
        match (b, want) {
            (Some(b), Some(want)) => {
                assert_eq!(serde_json::from_slice::<Json>(&b).unwrap(), want, "{c:?}");
                assert_request_schema(operation, &b);
            }
            (None, None) => assert_eq!(row(operation).body, BodyKind::None),
            (b, w) => panic!("{c:?}: {b:?} {w:?}"),
        }
        if !replay.is_empty() {
            assert_eq!(line, replay);
        }
    }
    // the restore create's replay line names every input, so a replay sends the same body
    let (.., line) = installation_request(&with(1, &["--seq", "7"])).unwrap();
    assert_eq!(
        line,
        format!(
            "namespace restores create --namespace {NS} {BP} --target-mode replace --trust-anchor {} --seq 7",
            anchor()
        )
    );
    // the rows: cluster only, no revision rule, keyed exactly as the verbs are, and the CLI_CALLS row
    for (w, operation, keyed) in verbs() {
        let r = row(operation);
        assert_eq!(
            (r.authorities.cluster, r.authorities.node),
            (true, false),
            "{operation}"
        );
        assert_eq!(r.revision, RevisionRule::None, "{operation}");
        let want = if keyed {
            IdempotencyRule::Required
        } else {
            IdempotencyRule::NotApplicable
        };
        assert_eq!(r.idempotency, want, "{operation}");
        let words = words_of(&w);
        assert!(
            crate::remote::CLI_CALLS.contains(&(words.as_str(), operation)),
            "{words} {operation}"
        );
    }
    // the caller's key is kept on the three keyed verbs
    for i in [0, 1, 3] {
        match with(i, &["--idempotency-key", KEY]) {
            Command::TenantCreate { key, .. }
            | Command::RestoreCreate { key, .. }
            | Command::RestoreAbort { key, .. } => assert_eq!(key.as_deref(), Some(KEY)),
            c => panic!("{c:?}"),
        }
    }
}

/// S2.19 slice C19, DENY, nothing built: names and IDs of the wrong form or kind (path-shaped ones included), a target
/// mode outside replace|rollback, a sequence of 0 or not a decimal, an anchor not of the schema's form, a field that
/// could reshape the path, search, cursor and page size outside the body schema's bounds, missing options, an invalid
/// key, and each verb's options on another verb.
#[test]
fn s219_c19_refusals_bad_values_missing_options_and_option_ownership() {
    let refused = |w: &[&str], want: &str| {
        let e = parse(w).unwrap_err();
        assert!(e.contains(want), "{w:?}: {e}");
    };
    let a = anchor();
    let rc = |extra: &[&str]| -> Vec<String> {
        let mut w: Vec<String> = [
            "namespace",
            "restores",
            "create",
            "--namespace",
            NS,
            BP,
            "--target-mode",
            "replace",
            "--trust-anchor",
            &a,
        ]
        .map(str::to_owned)
        .to_vec();
        w.extend(extra.iter().map(|x| (*x).to_owned()));
        w
    };
    let oq = |extra: &[&str]| -> Vec<String> {
        let mut w: Vec<String> = [
            "bucket",
            "plugin-bindings",
            "config",
            "options",
            "--namespace",
            NS,
            "--bucket-id",
            BK,
            BD,
            "--field",
            "mode",
        ]
        .map(str::to_owned)
        .to_vec();
        w.extend(extra.iter().map(|x| (*x).to_owned()));
        w
    };
    // tenant names: the SEAM-02 rule, never folded
    for n in [
        "Acme",
        "-acme",
        "acme-",
        "ac_me",
        "a/b",
        "..",
        &"a".repeat(64),
    ] {
        refused(&["tenant", "create", n], "is not a tenant name");
    }
    refused(&["tenant", "create"], "the commands are");
    // IDs
    let mut w = rc(&[]);
    w[5] = TN.to_owned();
    refused(&strs(&w), "is not a backup policy ID");
    refused(
        &["namespace", "restores", "show", "--namespace", NS, BP],
        "is not a restore ID",
    );
    refused(
        &[
            "namespace",
            "restores",
            "abort",
            "--namespace",
            NS,
            "rd_x/../y",
        ],
        "is not a restore ID",
    );
    refused(
        &["namespace", "restores", "show", "--namespace", TN, RD],
        "is not a namespace ID",
    );
    // the restore create's values
    for (extra, want) in [
        (&["--seq", "0"][..], "at least 1"),
        (&["--seq", "07"][..], "is not a checkpoint sequence"),
        (&["--seq", "x"][..], "is not a checkpoint sequence"),
    ] {
        refused(&strs(&rc(extra)), want);
    }
    let mut w = rc(&[]);
    w[7] = "merge".to_owned();
    refused(&strs(&w), "is not replace or rollback");
    let mut w = rc(&[]);
    w[9] = format!("{}=", "A".repeat(123));
    refused(&strs(&w), "--trust-anchor is not");
    // missing options
    refused(
        &[
            "namespace",
            "restores",
            "create",
            "--namespace",
            NS,
            BP,
            "--trust-anchor",
            &a,
        ],
        "needs --target-mode",
    );
    refused(
        &[
            "namespace",
            "restores",
            "create",
            "--namespace",
            NS,
            BP,
            "--target-mode",
            "replace",
        ],
        "needs --trust-anchor",
    );
    refused(&["namespace", "restores", "show", RD], "needs --namespace");
    refused(&["namespace", "restores", "abort", RD], "needs --namespace");
    refused(&strs(&oq(&[]))[..9], "needs --field");
    refused(
        &[
            "bucket",
            "plugin-bindings",
            "config",
            "options",
            "--namespace",
            NS,
            BD,
            "--field",
            "mode",
        ],
        "needs --namespace <namespace_id> and --bucket-id",
    );
    // the field: never a path-reshaping segment
    let long = "f".repeat(FIELD_ID_MAX_BYTES + 1);
    for f in ["../x", "a/b", ".x", "a?b", "a%2f", "a b", "", &long] {
        let mut w = oq(&[]);
        w[10] = f.to_owned();
        let e = parse(&strs(&w)).unwrap_err();
        assert!(
            e.contains("is not a field ID") || e.contains("needs a value"),
            "{f:?}: {e}"
        );
    }
    // the body's bounds (OPTIONS_* held equal to the schema in the bounds test)
    let search = "s".repeat(OPTIONS_SEARCH_MAX_CHARS + 1);
    let cursor = "c".repeat(OPTIONS_CURSOR_MAX_BYTES + 1);
    let page = (OPTIONS_PAGE_MAX + 1).to_string();
    for (extra, want) in [
        (vec!["--search", search.as_str()], "--search is longer"),
        (vec!["--search", "a\u{7}b"], "control character"),
        (vec!["--cursor", cursor.as_str()], "--cursor is not"),
        (vec!["--cursor", "c\u{e9}"], "--cursor is not"),
        (vec!["--page-size", "0"], "is not a decimal in 1..=200"),
        (
            vec!["--page-size", page.as_str()],
            "is not a decimal in 1..=200",
        ),
        (vec!["--page-size", "+5"], "is not a decimal in 1..=200"),
    ] {
        refused(&strs(&oq(&extra)), want);
    }
    // an invalid key
    refused(
        &["tenant", "create", "acme", "--idempotency-key", "short"],
        "not a valid Idempotency-Key",
    );
    // option ownership: each verb's options on another verb
    for (w, want) in [
        (oq(&["--idempotency-key", KEY]), "--idempotency-key to"),
        (oq(&["--if-match", "1"]), "--if-match belongs to"),
        (
            oq(&["--target-mode", "replace"]),
            "--target-mode belongs to",
        ),
        (rc(&["--field", "mode"]), "--field and --search belong to"),
        (rc(&["--search", "x"]), "--field and --search belong to"),
        (rc(&["--if-match", "1"]), "--if-match belongs to"),
        (rc(&["--tenant", TN]), "--tenant and --namespace belong to"),
        (
            [
                "namespace",
                "restores",
                "show",
                "--namespace",
                NS,
                RD,
                "--idempotency-key",
                KEY,
            ]
            .map(str::to_owned)
            .to_vec(),
            "--idempotency-key to",
        ),
        (
            [
                "namespace",
                "restores",
                "abort",
                "--namespace",
                NS,
                RD,
                "--seq",
                "1",
            ]
            .map(str::to_owned)
            .to_vec(),
            "--seq and --trust-anchor belong to",
        ),
        (
            [
                "namespace",
                "restores",
                "show",
                "--namespace",
                NS,
                RD,
                "--target-mode",
                "replace",
            ]
            .map(str::to_owned)
            .to_vec(),
            "--target-mode belongs to",
        ),
        (
            ["tenant", "create", "acme", "--namespace", NS]
                .map(str::to_owned)
                .to_vec(),
            "--tenant and --namespace belong to",
        ),
        (
            ["tenant", "create", "acme", "--tenant", TN]
                .map(str::to_owned)
                .to_vec(),
            "--tenant and --namespace belong to",
        ),
        (
            ["tenant", "create", "acme", "--page-size", "5"]
                .map(str::to_owned)
                .to_vec(),
            "--page-size and --cursor belong to",
        ),
        (
            [
                "bucket",
                "plugin-bindings",
                "config",
                "show",
                "--namespace",
                NS,
                "--bucket-id",
                BK,
                BD,
                "--field",
                "mode",
            ]
            .map(str::to_owned)
            .to_vec(),
            "--field and --search belong to",
        ),
        (
            ["system", "audit", "list", "--search", "x"]
                .map(str::to_owned)
                .to_vec(),
            "--field and --search belong to",
        ),
    ] {
        refused(&strs(&w), want);
    }
    // the backup verify still owns --seq and --trust-anchor beside the restore create, and the key message names the
    // new keyed verbs
    let e = parse(&["trust", "show", "--seq", "1"]).unwrap_err();
    assert!(e.contains("`namespace restores create`"), "{e}");
    let e = parse(&["trust", "show", "--idempotency-key", KEY]).unwrap_err();
    assert!(
        e.contains("`tenant create`") && e.contains("`namespace restores create|abort`"),
        "{e}"
    );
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

/// `words` at cluster authority through the real profile grammar and runner, `--output json`, against a card that
/// answers `answer`: the exit, stdout, stderr, the request head and its body.
fn run_at(words: &[String], answer: Vec<u8>) -> (u8, String, String, String, Vec<u8>) {
    let d = tmp("c19");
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
        "json",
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

/// S2.19 slice C19, DENY (SEAM-17 INV-MGT-03): each verb at node authority, through the whole CLI with a token file and
/// the CA a real call would have, exits 2 naming the cluster route, and a listener at its endpoint sees no connection.
/// The tenant create (a tenancy write) is among them.
#[test]
fn s219_c19_deny_each_verb_at_node_authority_nothing_sent() {
    let d = tmp("c19-deny");
    std::fs::create_dir_all(&d).unwrap();
    let (_, ca) = card(&d);
    let tok = token_file(&d, "tok", &format!("{TOKEN}\n"), 0o600);
    for (w, operation, _) in verbs() {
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
        argv.extend(w);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = crate::run_cli(Some(&strs(&argv)), &no_env, &mut out, &mut err);
        let all = format!(
            "{}{}",
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap()
        );
        match l.accept() {
            Err(e) if e.kind() == IoKind::WouldBlock => {}
            Ok(_) => panic!("{operation}: a connection reached the listener"),
            Err(e) => panic!("{operation}: {e}"),
        }
        assert_eq!(code, EXIT_USAGE, "{operation}: {all}");
        assert!(
            all.contains("is a cluster-authority route"),
            "{operation}: {all}"
        );
    }
    let _ = std::fs::remove_dir_all(d);
}

fn header_present(head: &str, h: &str) -> bool {
    head.lines().any(|l| l.starts_with(&format!("{h}: ")))
}

/// S2.19 slice C19, ALLOW over the pinned TLS fixture (tenancy, the allow half of the deny above): the tenant create
/// sends exactly `POST /v1/tenants` with the bearer, the caller's `Idempotency-Key`, the JSON `Content-Type`, a
/// `Content-Length` equal to the body and no `If-Match`, and the body `{"name": "acme"}`, read as `TenantCreate`. The
/// 201 `TenantCreated` (its members are the tenant's ID and name and the root principal's ID: no credential, the root
/// has none yet) is printed byte-equal, exit 0. Without a key one of the SEAM-20 form is generated.
#[test]
fn s219_c19_allow_tenant_create_exact_request() {
    let answer = format!(r#"{{"tenant_id":"{TN}","name":"acme","root_principal_id":"{PR}"}}"#);
    assert_response_schema("tenants.create", &answer);
    let mut w = verbs()[0].0.clone();
    w.extend(["--idempotency-key".to_owned(), KEY.to_owned()]);
    let (code, out, err, head, body) = run_at(&w, response(201, &answer));
    assert_eq!(code, 0, "{err}");
    assert!(head.starts_with("POST /v1/tenants HTTP/1.1\r\n"), "{head}");
    for h in [
        format!("Authorization: Bearer {TOKEN}\r\n"),
        format!("Idempotency-Key: {KEY}\r\n"),
        "Content-Type: application/json\r\n".to_owned(),
        format!("Content-Length: {}\r\n", body.len()),
    ] {
        assert!(head.contains(&h), "{h:?} not in {head}");
    }
    assert!(!header_present(&head, "If-Match"), "{head}");
    assert_eq!(body, br#"{"name":"acme"}"#);
    assert_request_schema("tenants.create", &body);
    assert_eq!(out, answer);
    // the answer schema names no secret, so printing it whole prints no credential
    let doc: Json = serde_json::from_str(COMPONENTS).unwrap();
    let mut members: Vec<&String> = doc["components"]["schemas"]["TenantCreated"]["properties"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    members.sort();
    assert_eq!(members, ["name", "root_principal_id", "tenant_id"]);
    // a create with no key sends a generated one of the SEAM-20 form
    let (code, _, err, head, _) = run_at(&verbs()[0].0, response(201, &answer));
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

/// One ALLOW run: the words, the answer's status and body, the operation, the request line, whether it is keyed and
/// the JSON body expected (`None`: no body).
type Case = (
    Vec<String>,
    u16,
    String,
    &'static str,
    String,
    bool,
    Option<Json>,
);

/// S2.19 slice C19, ALLOW over the pinned TLS fixture: the restore create, show and abort and the options query each
/// send exactly their request line with the bearer: the create its `RestoreCreate` JSON under the key, the show a
/// bodiless `GET` with no key, the abort a bodiless keyed `POST` (no `Content-Length`), the query its JSON body with
/// neither a key nor an `If-Match`. Each answer (held to its registry response schema) is printed byte-equal, exit 0.
#[test]
fn s219_c19_allow_restores_and_options_exact_requests() {
    let created = format!(r#"{{"restore_id":"{RD}","state":"planned"}}"#);
    let view = format!(
        r#"{{"restore_id":"{RD}","state":"aborted","source":{{"policy_id":"{BP}","seq":"7"}},"mode":"replace","dependencies":{{"missing_plugins":[],"missing_keys":[],"unsupported_schemas":[]}},"trust_anchor_fingerprint":"{}","stage_generation":"0","discard_pending":false}}"#,
        "ab".repeat(32)
    );
    let page = r#"{"options":[{"value":"eu-west","label":"EU West","available":true}],"next_cursor":null}"#;
    let mut create_w = verbs()[1].0.clone();
    create_w.extend(["--seq", "7", "--idempotency-key", KEY].map(str::to_owned));
    let mut abort_w = verbs()[3].0.clone();
    abort_w.extend(["--idempotency-key", KEY].map(str::to_owned));
    let mut options_w = verbs()[4].0.clone();
    options_w.extend(["--page-size", "50", "--search", "eu"].map(str::to_owned));
    let cases: [Case; 4] = [
        (
            create_w,
            202,
            created,
            "namespaces.restores.create",
            format!("POST /v1/namespaces/{NS}/restores"),
            true,
            Some(
                json!({"policy_id": BP, "selector": {"seq": "7"}, "target_mode": "replace",
                "scope": "namespace", "trust_anchor": anchor()}),
            ),
        ),
        (
            verbs()[2].0.clone(),
            200,
            view.clone(),
            "namespaces.restores.get",
            format!("GET /v1/namespaces/{NS}/restores/{RD}"),
            false,
            None,
        ),
        (
            abort_w,
            200,
            view,
            "namespaces.restores.abort",
            format!("POST /v1/namespaces/{NS}/restores/{RD}/abort"),
            true,
            None,
        ),
        (
            options_w,
            200,
            page.to_owned(),
            "namespaces.buckets.plugin_bindings.config_options.query",
            format!(
                "POST /v1/namespaces/{NS}/buckets/{BK}/plugin-bindings/{BD}/config-options/mode/queries"
            ),
            false,
            Some(json!({"search": "eu", "page_size": 50})),
        ),
    ];
    for (w, status, answer, operation, line, keyed, want) in cases {
        assert_response_schema(operation, &answer);
        let (code, out, err, head, body) = run_at(&w, response(status, &answer));
        assert_eq!(code, 0, "{operation}: {err}");
        assert!(head.starts_with(&format!("{line} HTTP/1.1\r\n")), "{head}");
        assert!(
            head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")),
            "{head}"
        );
        assert!(!header_present(&head, "If-Match"), "{operation}: {head}");
        assert_eq!(
            head.contains(&format!("Idempotency-Key: {KEY}\r\n")),
            keyed,
            "{operation}: {head}"
        );
        if !keyed {
            assert!(!header_present(&head, "Idempotency-Key"), "{head}");
        }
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
                assert_eq!(serde_json::from_slice::<Json>(&body).unwrap(), want);
                assert_request_schema(operation, &body);
            }
            None => {
                assert!(!header_present(&head, "Content-Length"), "{head}");
                assert!(body.is_empty());
            }
        }
        assert_eq!(out, answer, "{operation}");
    }
}

/// S2.19 slice C19, DENY over the wire: a 401 problem (no session) and a 403 problem (not a super administrator, not
/// the tenant root, not the bucket owner) on every verb are printed on stdout and exit with the SEAM-20 code of their
/// kind (`schemas/errors/cli-exit-codes.v1.toml`: 3 not authenticated, 4 permission denied); a refused keyed verb names
/// the key that replays it, a keyless one names none.
#[test]
fn s219_c19_deny_401_and_403_problems_exit_by_kind() {
    for (w, operation, keyed) in verbs() {
        let mut w = w;
        if keyed {
            w.extend(["--idempotency-key", KEY].map(str::to_owned));
        }
        for (status, problem, exit) in [(401, UNAUTH, 3), (403, DENIED, 4)] {
            let (code, out, err, head, _) = run_at(&w, response(status, problem));
            assert!(!head.is_empty(), "{operation}: nothing was sent");
            assert_eq!(code, exit, "{operation} {status}: {out} {err}");
            assert_eq!(out.trim_end(), problem, "{operation} {status}");
            assert!(
                err.contains(&format!("HTTP {status}")),
                "{operation}: {err}"
            );
            assert_eq!(
                err.contains(&format!("idempotency key: {KEY}")),
                keyed,
                "{operation}: {err}"
            );
        }
    }
}

/// The bodies' bounds are their rows' (`BodyKind::Json { max_bytes }`, the restore create's also CP-005's own
/// `RESTORE_CREATE_MAX_BODY_BYTES`), the largest body each verb builds fits, and the options query's local bounds are
/// its body schema's.
#[test]
fn s219_c19_the_bounds_are_the_rows_and_the_schema() {
    for (operation, bound) in [
        ("tenants.create", TENANT_CREATE_MAX_BYTES),
        ("namespaces.restores.create", RESTORE_CREATE_MAX_BYTES),
        (
            "namespaces.buckets.plugin_bindings.config_options.query",
            CONFIG_OPTIONS_MAX_BYTES,
        ),
    ] {
        assert_eq!(
            row(operation).body,
            BodyKind::Json {
                max_bytes: u32::try_from(bound).unwrap()
            },
            "{operation}"
        );
    }
    assert_eq!(
        RESTORE_CREATE_MAX_BYTES,
        nv_stx_mgmt_api::dispatch::RESTORE_CREATE_MAX_BODY_BYTES
    );
    assert_eq!(row("namespaces.restores.abort").body, BodyKind::None);
    let b = crate::remote::tenant_create_body(&"a".repeat(63)).unwrap();
    assert!(b.len() <= TENANT_CREATE_MAX_BYTES);
    let b = crate::remote::restore_create_body(BP, Some(u64::MAX), "rollback", &anchor()).unwrap();
    assert!(b.len() <= RESTORE_CREATE_MAX_BYTES);
    assert_request_schema("namespaces.restores.create", &b);
    let b = crate::remote::config_options_body(
        Some(&"\u{e9}".repeat(OPTIONS_SEARCH_MAX_CHARS)),
        Some(&"~".repeat(OPTIONS_CURSOR_MAX_BYTES)),
        Some(OPTIONS_PAGE_MAX),
    )
    .unwrap();
    assert!(b.len() <= CONFIG_OPTIONS_MAX_BYTES);
    assert_request_schema(
        "namespaces.buckets.plugin_bindings.config_options.query",
        &b,
    );
    let doc: Json = serde_json::from_str(COMPONENTS).unwrap();
    let q = &doc["components"]["schemas"]["PluginBindingConfigOptionsQuery"]["properties"];
    assert_eq!(
        q["search"]["maxLength"].as_u64(),
        Some(u64::try_from(OPTIONS_SEARCH_MAX_CHARS).unwrap())
    );
    assert_eq!(
        q["cursor"]["maxLength"].as_u64(),
        Some(u64::try_from(OPTIONS_CURSOR_MAX_BYTES).unwrap())
    );
    assert_eq!(
        q["page_size"]["maximum"].as_u64(),
        Some(u64::from(OPTIONS_PAGE_MAX))
    );
    let modes: Vec<&str> =
        doc["components"]["schemas"]["RestoreCreate"]["properties"]["target_mode"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap())
            .collect();
    assert_eq!(modes, RESTORE_TARGET_MODES);
}
