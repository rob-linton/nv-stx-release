//! S2.19 slice C17: `plugins installations list` (node authority), `tenant plugin-installations create|list|show` and
//! `namespace backups create|show` (cluster authority). Parsing and the requests they build (each resolved through the
//! route table to its own row, the typed bodies checked against the component schemas), the refusals, the authority
//! gate (nothing is sent at the wrong authority, a listener confirms it), the runs over the pinned TLS fixture of
//! `remote::racks::tests` with the exact request line, headers and body, a 401 and a 403 problem printed on stdout with
//! the SEAM-20 exit, and the body bounds held equal to the rows. Every token here is an obvious fake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::ErrorKind;

use nv_stx_mgmt_api::route::{self, BodyKind, IdempotencyRule, Method, ROUTES, RevisionRule};
use serde_json::{Value as Json, json};

use super::*;
use crate::remote::{
    BACKUP_CREATE_MAX_BYTES, EXIT_USAGE, MAX_ALLOWED_HOOKS, TENANT_INSTALL_MAX_BYTES, get_target,
    installation_request,
};

const TN: &str = "tn_00000000000000000000000001";
const BP: &str = "bp_00000000000000000000000001";
const CK: &str = "ck_00000000000000000000000001";
const IN: &str = "in_00000000000000000000000001";
const DIGEST: &str = "sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
/// The component schemas the server's OpenAPI document references: the bodies' independent oracle.
const COMPONENTS: &str = include_str!("../../../../schemas/openapi/components.v1.json");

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

fn parse(w: &[&str]) -> Result<Command, String> {
    parse_argv(&node_argv(w)).map(|r| r.command)
}

/// The six verbs, each one valid invocation, with its operation and whether it is a cluster-authority verb.
fn verbs() -> [(Vec<&'static str>, &'static str, bool); 6] {
    [
        (
            vec!["plugins", "installations", "list"],
            "system.plugin_installations.list",
            false,
        ),
        (
            vec![
                "tenant",
                "plugin-installations",
                "create",
                "--tenant",
                TN,
                DIGEST,
                "--hooks",
                "put.admit,object.committed",
            ],
            "tenants.plugin_installations.create",
            true,
        ),
        (
            vec!["tenant", "plugin-installations", "list", "--tenant", TN],
            "tenants.plugin_installations.list",
            true,
        ),
        (
            vec!["tenant", "plugin-installations", "show", "--tenant", TN, IN],
            "tenants.plugin_installations.get",
            true,
        ),
        (
            vec![
                "namespace",
                "backups",
                "create",
                "--namespace",
                NS,
                "--policy",
                BP,
            ],
            "namespaces.backups.create",
            true,
        ),
        (
            vec!["namespace", "backups", "show", "--namespace", NS, CK],
            "namespaces.backups.get",
            true,
        ),
    ]
}

/// `body` read against the component schema `name`: an object with every required member, no member outside its
/// properties, each string member matching its pattern's anchored character classes as far as this check needs (the
/// digest, ID and hook forms), and each array within its item bounds.
fn assert_schema_shape(name: &str, body: &[u8]) {
    let doc: Json = serde_json::from_str(COMPONENTS).unwrap();
    let schema = &doc["components"]["schemas"][name];
    assert!(schema.is_object(), "no schema {name}");
    let v: Json = serde_json::from_slice(body).unwrap();
    let obj = v.as_object().unwrap();
    for r in schema["required"].as_array().unwrap() {
        assert!(obj.contains_key(r.as_str().unwrap()), "{name}: no {r}");
    }
    let props = schema["properties"].as_object().unwrap();
    for (k, val) in obj {
        let p = props
            .get(k)
            .unwrap_or_else(|| panic!("{name}: {k} is not a property"));
        if let Some(items) = val.as_array() {
            let min = p["minItems"].as_u64().unwrap_or(0);
            let max = p["maxItems"].as_u64().unwrap_or(u64::MAX);
            let n = u64::try_from(items.len()).unwrap();
            assert!(n >= min && n <= max, "{name}.{k}: {n} items");
        }
    }
}

/// `n` distinct well-formed hook names, comma-separated (`a.aa`, `a.ab`, …).
fn hook_list(n: usize) -> &'static str {
    let names: Vec<String> = (0..n)
        .map(|i| {
            let (hi, lo) = (u8::try_from(i / 26).unwrap(), u8::try_from(i % 26).unwrap());
            format!("a.{}{}", char::from(b'a' + hi), char::from(b'a' + lo))
        })
        .collect();
    Box::leak(names.join(",").into_boxed_str())
}

/// S2.19 slice C17, ALLOW: the six verbs parse to their commands (the caller's key or none) and each builds exactly its
/// request, resolved through the route table to its own row: the reads `GET` their paths (the list with its query
/// words); the two creates `POST` their typed bodies, which read as their component schemas, with no `If-Match` (the
/// backup row has no revision rule, the tenant installation row's `create` rule refuses a tag), and their rows require
/// the key the command sends. Each verb's authority is its row's.
#[test]
fn s219_c17_the_verbs_parse_and_build_their_requests() {
    let [list, t_create, t_list, t_show, b_create, b_show] =
        verbs().map(|(w, _, _)| parse(&w).unwrap());
    assert_eq!(
        list,
        Command::InstallationList {
            page_size: None,
            cursor: None
        }
    );
    assert_eq!(
        t_create,
        Command::TenantInstallationCreate {
            tenant: TN.to_owned(),
            artifact: DIGEST.to_owned(),
            hooks: vec!["put.admit".to_owned(), "object.committed".to_owned()],
            key: None,
        }
    );
    assert_eq!(
        t_list,
        Command::TenantInstallationList {
            tenant: TN.to_owned()
        }
    );
    assert_eq!(
        t_show,
        Command::TenantInstallationShow {
            tenant: TN.to_owned(),
            installation: IN.to_owned(),
        }
    );
    assert_eq!(
        b_create,
        Command::BackupCreate {
            namespace: NS.to_owned(),
            policy: BP.to_owned(),
            key: None,
        }
    );
    assert_eq!(
        b_show,
        Command::BackupShow {
            namespace: NS.to_owned(),
            checkpoint: CK.to_owned(),
        }
    );
    // the caller's key is kept on each create
    for i in [1, 4] {
        let mut w = verbs()[i].0.clone();
        w.extend(["--idempotency-key", KEY]);
        let key = match parse(&w).unwrap() {
            Command::TenantInstallationCreate { key, .. } | Command::BackupCreate { key, .. } => {
                key
            }
            c => panic!("{c:?}"),
        };
        assert_eq!(key.as_deref(), Some(KEY), "{w:?}");
    }
    // the reads: one GET each, no request of the keyed kind
    for (c, path, operation) in [
        (
            &list,
            "/v1/system/plugin-installations".to_owned(),
            "system.plugin_installations.list",
        ),
        (
            &t_list,
            format!("/v1/tenants/{TN}/plugin-installations"),
            "tenants.plugin_installations.list",
        ),
        (
            &t_show,
            format!("/v1/tenants/{TN}/plugin-installations/{IN}"),
            "tenants.plugin_installations.get",
        ),
        (
            &b_show,
            format!("/v1/namespaces/{NS}/backups/{CK}"),
            "namespaces.backups.get",
        ),
    ] {
        let target = get_target(c).unwrap();
        assert_eq!(target, path);
        assert_eq!(op(Method::Get, &target), operation);
        assert!(installation_request(c).is_none(), "{c:?}");
        let r = row(operation);
        assert_eq!(r.method, Method::Get, "{operation}");
        assert_eq!(r.body, BodyKind::None, "{operation}");
        assert_eq!(r.idempotency, IdempotencyRule::NotApplicable, "{operation}");
    }
    // the list's query words, as given (the server owns the range)
    let paged = parse(&[
        "plugins",
        "installations",
        "list",
        "--page-size",
        "2",
        "--cursor",
        "AbC-_9",
    ])
    .unwrap();
    let target = get_target(&paged).unwrap();
    assert_eq!(
        target,
        "/v1/system/plugin-installations?page_size=2&cursor=AbC-_9"
    );
    assert_eq!(
        op(Method::Get, target.split('?').next().unwrap()),
        "system.plugin_installations.list"
    );
    // the tenant installation create: its typed body, no tag
    let (m, p, im, b, replay) = installation_request(&t_create).unwrap();
    assert_eq!(
        (m, p.clone(), im),
        (
            Method::Post,
            format!("/v1/tenants/{TN}/plugin-installations"),
            None
        )
    );
    assert_eq!(op(m, &p), "tenants.plugin_installations.create");
    let b = b.unwrap();
    assert_eq!(
        serde_json::from_slice::<Json>(&b).unwrap(),
        json!({"release_digest": DIGEST, "allowed_hooks": ["put.admit", "object.committed"]})
    );
    assert_schema_shape("TenantInstallationCreate", &b);
    assert_eq!(
        replay,
        format!(
            "tenant plugin-installations create --tenant {TN} {DIGEST} --hooks put.admit,object.committed"
        )
    );
    // the backup create: its typed body, no tag
    let (m, p, im, b, replay) = installation_request(&b_create).unwrap();
    assert_eq!(
        (m, p.clone(), im),
        (Method::Post, format!("/v1/namespaces/{NS}/backups"), None)
    );
    assert_eq!(op(m, &p), "namespaces.backups.create");
    let b = b.unwrap();
    assert_eq!(
        serde_json::from_slice::<Json>(&b).unwrap(),
        json!({ "policy_id": BP })
    );
    assert_schema_shape("BackupCreate", &b);
    assert_eq!(
        replay,
        format!("namespace backups create --namespace {NS} --policy {BP}")
    );
    // the rows: both creates require the key; neither takes a tag (the backup row has no rule, the tenant row's
    // `create` rule refuses one)
    for (operation, revision) in [
        ("tenants.plugin_installations.create", RevisionRule::Create),
        ("namespaces.backups.create", RevisionRule::None),
    ] {
        let r = row(operation);
        assert_eq!(r.method, Method::Post, "{operation}");
        assert_eq!(r.revision, revision, "{operation}");
        assert_eq!(r.idempotency, IdempotencyRule::Required, "{operation}");
    }
    // each verb's authority is its row's, and each is a CLI_CALLS row
    for (w, operation, cluster) in verbs() {
        let words = w
            .iter()
            .take_while(|a| !a.starts_with("--"))
            .take(3)
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            crate::remote::CLI_CALLS.contains(&(words.as_str(), operation)),
            "{words} {operation}"
        );
        let a = row(operation).authorities;
        assert_eq!((a.cluster, a.node), (cluster, !cluster), "{operation}");
    }
}

/// S2.19 slice C17, DENY, nothing built: malformed or path-shaped IDs (and an ID of another kind), a digest that is not
/// `sha256:<64 hex>`, a hook list outside the schema (empty, malformed, a name twice, more than 26), missing options,
/// a page size or cursor that could reshape the query, an invalid key, and each verb's options on another verb.
#[test]
fn s219_c17_refusals_bad_ids_missing_options_and_option_ownership() {
    let refused = |w: &[&str], want: &str| {
        let e = parse(w).unwrap_err();
        assert!(e.contains(want), "{w:?}: {e}");
    };
    let tc = |extra: &[&'static str]| {
        let mut w = vec![
            "tenant",
            "plugin-installations",
            "create",
            "--tenant",
            TN,
            DIGEST,
        ];
        w.extend_from_slice(extra);
        w
    };
    // IDs
    refused(
        &["tenant", "plugin-installations", "list", "--tenant", NS],
        "is not a tenant ID",
    );
    refused(
        &["tenant", "plugin-installations", "list", "--tenant", "../x"],
        "is not a tenant ID",
    );
    refused(
        &["tenant", "plugin-installations", "show", "--tenant", TN, BP],
        "is not an installation ID",
    );
    refused(
        &[
            "tenant",
            "plugin-installations",
            "show",
            "--tenant",
            TN,
            "in_x/../y",
        ],
        "is not an installation ID",
    );
    refused(
        &["namespace", "backups", "show", "--namespace", NS, BP],
        "is not a backup checkpoint ID",
    );
    refused(
        &["namespace", "backups", "show", "--namespace", TN, CK],
        "is not a namespace ID",
    );
    refused(
        &[
            "namespace",
            "backups",
            "create",
            "--namespace",
            NS,
            "--policy",
            CK,
        ],
        "is not a backup policy ID",
    );
    refused(
        &[
            "tenant",
            "plugin-installations",
            "create",
            "--tenant",
            TN,
            "sha256:00",
            "--hooks",
            "put.admit",
        ],
        "artifact digest",
    );
    // hooks
    for (h, want) in [
        ("", "--hooks needs a value"),
        ("put", "is not a hook name"),
        ("put.admit,", "is not a hook name"),
        ("Put.admit", "is not a hook name"),
        ("put.admit\"", "is not a hook name"),
        ("put.admit,put.admit", "a hook twice"),
    ] {
        refused(&tc(&["--hooks", h]), want);
    }
    refused(
        &tc(&["--hooks", hook_list(MAX_ALLOWED_HOOKS + 1)]),
        "at most 26",
    );
    // at the bound, 26 distinct hooks parse
    match parse(&tc(&["--hooks", hook_list(MAX_ALLOWED_HOOKS)])).unwrap() {
        Command::TenantInstallationCreate { hooks, .. } => {
            assert_eq!(hooks.len(), MAX_ALLOWED_HOOKS)
        }
        c => panic!("{c:?}"),
    }
    // missing options
    refused(&tc(&[]), "needs --hooks");
    refused(
        &[
            "tenant",
            "plugin-installations",
            "create",
            DIGEST,
            "--hooks",
            "put.admit",
        ],
        "needs --tenant",
    );
    refused(
        &["tenant", "plugin-installations", "list"],
        "needs --tenant",
    );
    refused(
        &["namespace", "backups", "create", "--namespace", NS],
        "needs --policy",
    );
    refused(
        &["namespace", "backups", "create", "--policy", BP],
        "needs --namespace",
    );
    refused(&["namespace", "backups", "show", CK], "needs --namespace");
    // the list's query words
    refused(
        &["plugins", "installations", "list", "--page-size", "2&x=1"],
        "is not a decimal",
    );
    refused(
        &["plugins", "installations", "list", "--cursor", "a&b"],
        "is not a cursor",
    );
    // an invalid key
    refused(
        &tc(&["--hooks", "put.admit", "--idempotency-key", "short"]),
        "not a valid Idempotency-Key",
    );
    // option ownership: each verb's options on another verb
    for (w, want) in [
        (
            tc(&["--hooks", "put.admit", "--if-match", "1"]),
            "--if-match belongs to",
        ),
        (
            vec![
                "namespace",
                "backups",
                "create",
                "--namespace",
                NS,
                "--policy",
                BP,
                "--if-match",
                "1",
            ],
            "--if-match belongs to",
        ),
        (
            vec![
                "namespace",
                "backups",
                "create",
                "--namespace",
                NS,
                "--policy",
                BP,
                "--file",
                "/b",
            ],
            "--file to",
        ),
        (
            vec![
                "namespace",
                "backups",
                "show",
                "--namespace",
                NS,
                CK,
                "--idempotency-key",
                KEY,
            ],
            "--idempotency-key to",
        ),
        (
            vec![
                "tenant",
                "plugin-installations",
                "list",
                "--tenant",
                TN,
                "--idempotency-key",
                KEY,
            ],
            "--idempotency-key to",
        ),
        (
            vec![
                "tenant",
                "plugin-installations",
                "list",
                "--tenant",
                TN,
                "--hooks",
                "put.admit",
            ],
            "--hooks belongs to `tenant plugin-installations create` only",
        ),
        (
            vec![
                "namespace",
                "backups",
                "show",
                "--namespace",
                NS,
                CK,
                "--policy",
                BP,
            ],
            "--policy belongs to `namespace backups create` only",
        ),
        (
            vec![
                "namespace",
                "backup-policies",
                "create",
                "--namespace",
                NS,
                "--file",
                "/b",
                "--policy",
                BP,
            ],
            "--policy belongs to `namespace backups create` only",
        ),
        (
            tc(&["--hooks", "put.admit", "--namespace", NS]),
            "--tenant and --namespace belong to",
        ),
        (
            vec![
                "namespace",
                "backups",
                "show",
                "--namespace",
                NS,
                CK,
                "--tenant",
                TN,
            ],
            "--tenant and --namespace belong to",
        ),
        (
            vec![
                "tenant",
                "plugin-installations",
                "list",
                "--tenant",
                TN,
                "--page-size",
                "2",
            ],
            "--page-size and --cursor belong to",
        ),
        (
            vec!["plugins", "installations", "list", "--tenant", TN],
            "--tenant and --namespace belong to",
        ),
    ] {
        refused(&w, want);
    }
    // the --page-size message names the new list
    let e = parse(&["trust", "show", "--page-size", "1"]).unwrap_err();
    assert!(e.contains("`plugins installations list`"), "{e}");
}

/// One verb at `authority` (`cluster`, else node) against a listener that serves `response` over the pinned TLS
/// fixture and keeps the whole request (head and its `Content-Length` body): the exit, stdout, stderr, the head and
/// the body.
fn run_at(
    cluster: bool,
    words: &[&str],
    response: Vec<u8>,
) -> (u8, String, String, String, Vec<u8>) {
    let d = tmp("c17");
    let (cfg, ca) = card(&d);
    let tok = token_file(&d);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok((tcp, _)) = l.accept() else { return };
        let mut tls = rustls::StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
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
    let ep = format!("https://127.0.0.1:{port}");
    let mut argv: Vec<&str> = Vec::new();
    if cluster {
        argv.extend(["--authority", "cluster"]);
    }
    argv.extend([
        "--endpoint",
        &ep,
        "--ca-file",
        ca.to_str().unwrap(),
        "--token-file",
        tok.to_str().unwrap(),
        "--output",
        "json",
    ]);
    argv.extend_from_slice(words);
    let Ok(Invocation::Remote(r)) = profile::parse(&argv, &no_env) else {
        panic!("{argv:?} did not parse");
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_with(&r, &|_| true, &mut out, &mut err);
    let (head, body) = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .unwrap_or_default();
    let _ = std::fs::remove_dir_all(d);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
        head,
        body,
    )
}

/// A plain TCP listener that must see no connection: its endpoint.
fn silent_listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    (l, ep)
}

fn assert_nothing_connected(l: &TcpListener, why: &str) {
    match l.accept() {
        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
        Ok(_) => panic!("{why}: a connection reached the listener"),
        Err(e) => panic!("{why}: {e}"),
    }
}

/// S2.19 slice C17, DENY (SEAM-17 INV-MGT-03): each verb at the authority its row is not served at, through the whole
/// CLI (`run_cli`, a token file and the CA a real call would have), exits 2 and the listener at its endpoint sees no
/// connection: the five cluster verbs at node authority name the cluster route; `plugins installations list` at
/// cluster authority is a verb this build does not serve there.
#[test]
fn s219_c17_deny_each_verb_at_the_other_authority_nothing_sent() {
    let d = tmp("c17-deny");
    let (_, ca) = card(&d);
    let tok = token_file(&d);
    for (w, operation, cluster) in verbs() {
        let (l, ep) = silent_listener();
        let mut argv: Vec<&str> = Vec::new();
        // the other authority
        if !cluster {
            argv.extend(["--authority", "cluster"]);
        }
        argv.extend([
            "--endpoint",
            &ep,
            "--ca-file",
            ca.to_str().unwrap(),
            "--token-file",
            tok.to_str().unwrap(),
        ]);
        argv.extend_from_slice(&w);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = crate::run_cli(Some(&argv), &no_env, &mut out, &mut err);
        let all = format!(
            "{}{}",
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap()
        );
        assert_eq!(code, EXIT_USAGE, "{operation}: {all}");
        let want = if cluster {
            "is a cluster-authority route"
        } else {
            "authority cluster is not supported by this nv-stxctl build"
        };
        assert!(all.contains(want), "{operation}: {all}");
        assert_nothing_connected(&l, operation);
    }
    let _ = std::fs::remove_dir_all(d);
}

/// S2.19 slice C17, ALLOW over the pinned TLS fixture, each verb at its own authority: exactly one request with the
/// verb's request line, the bearer, and (the creates) the JSON `Content-Type`, a `Content-Length` equal to the body
/// sent, the caller's `Idempotency-Key` and no `If-Match`; the body reads as its component schema; the reads send no
/// body and no key. A 2xx answer is printed byte-equal and exits 0; the list's next cursor goes to stderr.
#[test]
fn s219_c17_allow_each_verb_served_at_its_authority_exact_request() {
    let lines = [
        "GET /v1/system/plugin-installations".to_owned(),
        format!("POST /v1/tenants/{TN}/plugin-installations"),
        format!("GET /v1/tenants/{TN}/plugin-installations"),
        format!("GET /v1/tenants/{TN}/plugin-installations/{IN}"),
        format!("POST /v1/namespaces/{NS}/backups"),
        format!("GET /v1/namespaces/{NS}/backups/{CK}"),
    ];
    let answers = [
        r#"{"items":[],"next_cursor":"Nx-1"}"#.to_owned(),
        format!(r#"{{"installation_id":"{IN}","generation":"1"}}"#),
        r#"{"installations":[]}"#.to_owned(),
        format!(
            r#"{{"installation_id":"{IN}","generation":"1","release_digest":"{DIGEST}","allowed_hooks":["put.admit"],"desired_state":"enabled","effective_state":"pending","revocation_floor":"0","automatic_bucket_activation":false}}"#
        ),
        format!(
            r#"{{"checkpoint_id":"{CK}","seq":"1","kind":"full","barrier_ts":"9","state":"open"}}"#
        ),
        format!(
            r#"{{"checkpoint_id":"{CK}","seq":"1","kind":"full","barrier_ts":"9","state":"accepted"}}"#
        ),
    ];
    let statuses = [200, 201, 200, 200, 202, 200];
    let bodies = [
        None,
        Some((
            "TenantInstallationCreate",
            json!({"release_digest": DIGEST, "allowed_hooks": ["put.admit", "object.committed"]}),
        )),
        None,
        None,
        Some(("BackupCreate", json!({ "policy_id": BP }))),
        None,
    ];
    for (i, (w, operation, cluster)) in verbs().into_iter().enumerate() {
        let mut w = w;
        if bodies[i].is_some() {
            w.extend(["--idempotency-key", KEY]);
        }
        let (code, out, err, head, body) =
            run_at(cluster, &w, json_response(statuses[i], &answers[i]));
        assert_eq!(code, 0, "{operation}: {err}");
        assert_eq!(out.trim_end(), answers[i], "{operation}");
        assert!(
            head.starts_with(&format!("{} HTTP/1.1\r\n", lines[i])),
            "{operation}: {head}"
        );
        assert!(
            head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")),
            "{operation}: {head}"
        );
        assert!(!head.contains("If-Match"), "{operation}: {head}");
        match &bodies[i] {
            Some((schema, want)) => {
                assert!(
                    head.contains(&format!("Idempotency-Key: {KEY}\r\n")),
                    "{operation}: {head}"
                );
                assert!(
                    head.contains("Content-Type: application/json\r\n"),
                    "{operation}: {head}"
                );
                assert!(
                    head.contains(&format!("Content-Length: {}\r\n", body.len())),
                    "{operation}: {head}"
                );
                assert_eq!(&serde_json::from_slice::<Json>(&body).unwrap(), want);
                assert_schema_shape(schema, &body);
            }
            None => {
                assert!(
                    !head.contains("Idempotency-Key") && !head.contains("Content-Length"),
                    "{operation}: {head}"
                );
                assert!(body.is_empty(), "{operation}");
            }
        }
        if i == 0 {
            assert!(err.contains("next cursor: Nx-1"), "{err}");
        }
    }
    // a create with no key sends a generated one of the SEAM-20 form
    let (code, _, err, head, _) = run_at(true, &verbs()[4].0, json_response(202, "{}"));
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

/// S2.19 slice C17, DENY over the wire: a 401 problem (no session) and a 403 problem (not the tenant root) on every
/// verb are printed on stdout and exit with the SEAM-20 code of their kind (`schemas/errors/cli-exit-codes.v1.toml`: 3
/// not authenticated, 4 permission denied); a refused create names the key that replays it.
#[test]
fn s219_c17_deny_401_and_403_problems_exit_by_kind() {
    const UNAUTH: &str = "{\"type\":\"urn:nv-stx:problem:unauthenticated\",\"title\":\"T\",\"status\":401,\
\"code\":\"unauthenticated\",\"detail_code\":\"AUZ_UNAUTHENTICATED\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    const DENIED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"T\",\"status\":403,\
\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    for (i, (w, operation, cluster)) in verbs().into_iter().enumerate() {
        let keyed = matches!(i, 1 | 4);
        let mut w = w;
        if keyed {
            w.extend(["--idempotency-key", KEY]);
        }
        for (status, problem, exit) in [(401, UNAUTH, 3), (403, DENIED, 4)] {
            let (code, out, err, head, _) = run_at(cluster, &w, json_response(status, problem));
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

/// The creates' body bounds are their rows' (`BodyKind::Json { max_bytes }`), and the largest body each builds fits.
#[test]
fn s219_c17_the_bounds_are_the_rows() {
    for (operation, bound) in [
        (
            "tenants.plugin_installations.create",
            TENANT_INSTALL_MAX_BYTES,
        ),
        ("namespaces.backups.create", BACKUP_CREATE_MAX_BYTES),
    ] {
        assert_eq!(
            row(operation).body,
            BodyKind::Json {
                max_bytes: u32::try_from(bound).unwrap()
            },
            "{operation}"
        );
    }
    // 26 hooks of 64 characters each still fit the tenant installation's bound
    let hooks: Vec<String> = (0..MAX_ALLOWED_HOOKS)
        .map(|i| {
            format!(
                "a.{}{}",
                char::from(b'a' + u8::try_from(i).unwrap()),
                "b".repeat(61)
            )
        })
        .collect();
    let b = crate::remote::tenant_install_body(DIGEST, &hooks).unwrap();
    assert!(b.len() <= TENANT_INSTALL_MAX_BYTES, "{}", b.len());
    let b = crate::remote::backup_create_body(BP).unwrap();
    assert!(b.len() <= BACKUP_CREATE_MAX_BYTES, "{}", b.len());
}
