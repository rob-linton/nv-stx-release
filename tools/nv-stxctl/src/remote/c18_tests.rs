//! S2.19 slice C18: `user create`, `namespace keys list|show` and `racks sessions create` (cluster authority). Parsing
//! and the requests they build (each resolved through the route table to its own row, the typed bodies checked
//! against the component schemas), the refusals, the authority gate (nothing is sent at node authority, a listener
//! confirms it), the runs over the pinned TLS fixture of `remote::racks::tests` with the exact request line, headers
//! and body, the secret handling of the two answers that carry one (the secret only in a new 0600 file, never on
//! stdout or stderr; the reserved file removed when nothing is saved), a 401 and a 403 problem printed on stdout with
//! the SEAM-20 exit, and the body bounds held equal to the rows. Every token, key and secret here is an obvious fake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::ErrorKind;

use nv_stx_mgmt_api::route::{self, BodyKind, IdempotencyRule, Method, ROUTES, RevisionRule};
use serde_json::{Value as Json, json};

use super::*;
use crate::remote::{
    EXIT_USAGE, RACKS_SESSION_MAX_BYTES, TICKET_PUBLIC, USER_CREATE_MAX_BYTES, USER_CREATED_PUBLIC,
    get_target, installation_request,
};

const TN: &str = "tn_00000000000000000000000001";
const KY: &str = "ky_00000000000000000000000001";
const PR: &str = "pr_0000000000000000000000000z";
const CR: &str = "cr_00000000000000000000000001";
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
const PUBLISHER: &str = "0123456789abcdef0123456789abcdef";
/// A fake access key ID of the schema's form `^NX[A-Z2-7]{18}$`.
const ACCESS: &str = "NXFAKEFAKEFAKEFAKE22";
/// A fake 40-character secret (the schema's length).
const SECRET: &str = "fakesecretfakesecretfakesecretfakesecret";
/// A fake ticket (`rst1.<hex payload>.<hex signature>` in form only).
const TICKET: &str = "rst1.7b2276223a317d.00ff00ff";
/// The component schemas the server's OpenAPI document references: the bodies' independent oracle.
const COMPONENTS: &str = include_str!("../../../../schemas/openapi/components.v1.json");

const UNAUTH: &str = "{\"type\":\"urn:nv-stx:problem:unauthenticated\",\"title\":\"T\",\"status\":401,\
\"code\":\"unauthenticated\",\"detail_code\":\"AUZ_UNAUTHENTICATED\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
const DENIED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"T\",\"status\":403,\
\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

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

/// A fresh `TenantUserCreated`.
fn user_created() -> String {
    format!(
        r#"{{"user_id":"{PR}","credential_id":"{CR}","access_key_id":"{ACCESS}","secret":"{SECRET}"}}"#
    )
}

/// A `RacksSessionTicket`.
fn ticket_answer() -> String {
    format!(
        r#"{{"ticket":"{TICKET}","expires":"300000000123","not_before":"123","lifetime_s":300,"url":"https://127.0.0.1:4433/racks","endpoint_digest":"{}","publisher_id":"{PUBLISHER}","fast_source":"live"}}"#,
        "ab".repeat(32)
    )
}

/// The four verbs, each one valid invocation (a secret file named `<dir>/out` where the verb takes one), with its
/// operation.
fn verbs(dir: &str) -> [(Vec<String>, &'static str); 4] {
    let out = format!("{dir}/out");
    let s = |w: &[&str]| w.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    [
        (
            s(&[
                "user",
                "create",
                "--tenant",
                TN,
                "--namespace",
                NS,
                "--secret-out",
                &out,
            ]),
            "tenants.users.create",
        ),
        (
            s(&["namespace", "keys", "list", "--namespace", NS]),
            "namespaces.keys.list",
        ),
        (
            s(&["namespace", "keys", "show", "--namespace", NS, KY]),
            "namespaces.keys.get",
        ),
        (
            s(&[
                "racks",
                "sessions",
                "create",
                "--namespace",
                NS,
                "--ticket-out",
                &out,
            ]),
            "namespaces.observability.racks.sessions.create",
        ),
    ]
}

fn strs(w: &[String]) -> Vec<&str> {
    w.iter().map(String::as_str).collect()
}

/// `body` read against the component schema `name`: an object with every required member, no member outside its
/// properties, each member of an `enum` property one of its values, each `boolean` property a bool, and each array
/// within its item bounds.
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
        if let Some(allowed) = p["enum"].as_array() {
            assert!(
                allowed.contains(val),
                "{name}.{k}: {val} is not in {allowed:?}"
            );
        }
        if p["type"] == "boolean" {
            assert!(val.is_boolean(), "{name}.{k}: not a bool");
        }
        if let Some(items) = val.as_array() {
            let max = p["maxItems"].as_u64().unwrap_or(u64::MAX);
            assert!(u64::try_from(items.len()).unwrap() <= max, "{name}.{k}");
        }
    }
}

/// The members a component schema declares.
fn schema_members(name: &str) -> Vec<String> {
    let doc: Json = serde_json::from_str(COMPONENTS).unwrap();
    doc["components"]["schemas"][name]["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect()
}

/// S2.19 slice C18, ALLOW: the four verbs parse to their commands (the caller's key or none on the user create) and
/// each builds exactly its request, resolved through the route table to its own row: the key reads `GET` their paths;
/// the user create `POST`s `{"namespace_id", "initial_s3_credential": true}` and the session create `{"client_kind":
/// "native"}` (with the publisher when given), both read as their component schemas, with no `If-Match` (neither row
/// has a revision rule); the user create's row requires the key the command sends, the session's reads none. Every
/// verb is a cluster-authority row and a `CLI_CALLS` row.
#[test]
fn s219_c18_the_verbs_parse_and_build_their_requests() {
    let [user, list, show, session] = verbs("/var/tmp/c18").map(|(w, _)| parse(&strs(&w)).unwrap());
    assert_eq!(
        user,
        Command::UserCreate {
            tenant: TN.to_owned(),
            namespace: NS.to_owned(),
            secret_out: PathBuf::from("/var/tmp/c18/out"),
            key: None,
        }
    );
    assert_eq!(
        list,
        Command::KeyList {
            namespace: NS.to_owned()
        }
    );
    assert_eq!(
        show,
        Command::KeyShow {
            namespace: NS.to_owned(),
            key_id: KY.to_owned(),
        }
    );
    assert_eq!(
        session,
        Command::RacksSessionCreate {
            namespace: NS.to_owned(),
            publisher: None,
            ticket_out: PathBuf::from("/var/tmp/c18/out"),
        }
    );
    // the caller's key is kept on the user create; the publisher on the session create
    let mut w = verbs("/x")[0].0.clone();
    w.extend(["--idempotency-key".to_owned(), KEY.to_owned()]);
    match parse(&strs(&w)).unwrap() {
        Command::UserCreate { key, .. } => assert_eq!(key.as_deref(), Some(KEY)),
        c => panic!("{c:?}"),
    }
    let mut w = verbs("/x")[3].0.clone();
    w.extend(["--publisher".to_owned(), PUBLISHER.to_owned()]);
    let with_publisher = parse(&strs(&w)).unwrap();
    assert!(
        matches!(&with_publisher, Command::RacksSessionCreate { publisher: Some(p), .. } if p == PUBLISHER),
        "{with_publisher:?}"
    );
    // the reads: one GET each, no request of the bodied kind
    for (c, path, operation) in [
        (
            &list,
            format!("/v1/namespaces/{NS}/keys"),
            "namespaces.keys.list",
        ),
        (
            &show,
            format!("/v1/namespaces/{NS}/keys/{KY}"),
            "namespaces.keys.get",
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
        assert_eq!(r.revision, RevisionRule::None, "{operation}");
    }
    // the user create: its typed body, no tag, no secret in it
    assert!(get_target(&user).is_none());
    let (m, p, im, b, replay) = installation_request(&user).unwrap();
    assert_eq!(
        (m, p.clone(), im),
        (Method::Post, format!("/v1/tenants/{TN}/users"), None)
    );
    assert_eq!(op(m, &p), "tenants.users.create");
    let b = b.unwrap();
    assert_eq!(
        serde_json::from_slice::<Json>(&b).unwrap(),
        json!({"namespace_id": NS, "initial_s3_credential": true})
    );
    assert_schema_shape("TenantUserCreate", &b);
    assert_eq!(
        replay,
        format!("user create --tenant {TN} --namespace {NS} --secret-out <a new file>")
    );
    // the session create: its typed body, with and without the publisher, no tag
    assert!(get_target(&session).is_none());
    for (c, want) in [
        (&session, json!({"client_kind": "native"})),
        (
            &with_publisher,
            json!({"client_kind": "native", "publisher_id": PUBLISHER}),
        ),
    ] {
        let (m, p, im, b, _) = installation_request(c).unwrap();
        assert_eq!(
            (m, p.clone(), im),
            (
                Method::Post,
                format!("/v1/namespaces/{NS}/observability/racks/sessions"),
                None
            )
        );
        assert_eq!(op(m, &p), "namespaces.observability.racks.sessions.create");
        let b = b.unwrap();
        assert_eq!(serde_json::from_slice::<Json>(&b).unwrap(), want);
        assert_schema_shape("RacksSessionCreate", &b);
    }
    // the rows: the user create requires the key, the session create reads none; neither takes a tag
    for (operation, idem) in [
        ("tenants.users.create", IdempotencyRule::Required),
        (
            "namespaces.observability.racks.sessions.create",
            IdempotencyRule::NotApplicable,
        ),
    ] {
        let r = row(operation);
        assert_eq!(r.method, Method::Post, "{operation}");
        assert_eq!(r.revision, RevisionRule::None, "{operation}");
        assert_eq!(r.idempotency, idem, "{operation}");
    }
    // each verb is a cluster-authority row and a CLI_CALLS row
    for (w, operation) in verbs("/x") {
        let words = w
            .iter()
            .take_while(|a| !a.starts_with("--"))
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            crate::remote::CLI_CALLS.contains(&(words.as_str(), operation)),
            "{words} {operation}"
        );
        let a = row(operation).authorities;
        assert_eq!((a.cluster, a.node), (true, false), "{operation}");
    }
}

/// S2.19 slice C18, DENY, nothing built: malformed or path-shaped IDs (and IDs of another kind), a publisher that is
/// not 32 lowercase hex, missing options (the secret files are required: a secret is never printed), an invalid key,
/// a secret offered on argv or as a password file, and each verb's options on another verb.
#[test]
fn s219_c18_refusals_bad_ids_missing_options_and_option_ownership() {
    let refused = |w: &[&str], want: &str| {
        let e = parse(w).unwrap_err();
        assert!(e.contains(want), "{w:?}: {e}");
    };
    let uc = |extra: &[&'static str]| {
        let mut w = vec![
            "user",
            "create",
            "--tenant",
            TN,
            "--namespace",
            NS,
            "--secret-out",
            "/o",
        ];
        w.extend_from_slice(extra);
        w
    };
    let sc = |extra: &[&'static str]| {
        let mut w = vec![
            "racks",
            "sessions",
            "create",
            "--namespace",
            NS,
            "--ticket-out",
            "/o",
        ];
        w.extend_from_slice(extra);
        w
    };
    // IDs
    refused(
        &[
            "user",
            "create",
            "--tenant",
            NS,
            "--namespace",
            NS,
            "--secret-out",
            "/o",
        ],
        "is not a tenant ID",
    );
    refused(
        &[
            "user",
            "create",
            "--tenant",
            "../x",
            "--namespace",
            NS,
            "--secret-out",
            "/o",
        ],
        "is not a tenant ID",
    );
    refused(
        &[
            "user",
            "create",
            "--tenant",
            TN,
            "--namespace",
            TN,
            "--secret-out",
            "/o",
        ],
        "is not a namespace ID",
    );
    refused(
        &["namespace", "keys", "list", "--namespace", TN],
        "is not a namespace ID",
    );
    refused(
        &["namespace", "keys", "show", "--namespace", NS, PR],
        "is not a key ID",
    );
    refused(
        &["namespace", "keys", "show", "--namespace", NS, "ky_x/../y"],
        "is not a key ID",
    );
    refused(
        &[
            "racks",
            "sessions",
            "create",
            "--namespace",
            "ns_x",
            "--ticket-out",
            "/o",
        ],
        "is not a namespace ID",
    );
    // the publisher's form
    for p in [
        "0123456789ABCDEF0123456789abcdef",
        "0123456789abcdef",
        "0123456789abcdef0123456789abcdef00",
        "0123456789abcdef0123456789abcdeg",
    ] {
        refused(&sc(&["--publisher", p]), "is not a publisher ID");
    }
    // missing options
    refused(
        &["user", "create", "--tenant", TN, "--namespace", NS],
        "needs --secret-out",
    );
    refused(
        &["user", "create", "--namespace", NS, "--secret-out", "/o"],
        "needs --tenant",
    );
    refused(
        &["user", "create", "--tenant", TN, "--secret-out", "/o"],
        "needs --namespace",
    );
    refused(&["namespace", "keys", "list"], "needs --namespace");
    refused(&["namespace", "keys", "show", KY], "needs --namespace");
    refused(
        &["racks", "sessions", "create", "--namespace", NS],
        "needs --ticket-out",
    );
    refused(
        &["racks", "sessions", "create", "--ticket-out", "/o"],
        "needs --namespace",
    );
    // an invalid key
    refused(
        &uc(&["--idempotency-key", "short"]),
        "not a valid Idempotency-Key",
    );
    // SEAM-17 INV-MGT-37: no secret on argv, and the user create reads no password file
    refused(&uc(&["--secret", "x"]), "unknown option --secret");
    assert!(parse(&uc(&["--password", "x"])).is_err());
    refused(
        &uc(&["--password-file", "/p"]),
        "--username and --password-file belong to `login` only",
    );
    // option ownership: each verb's options on another verb
    for (w, want) in [
        (uc(&["--if-match", "1"]), "--if-match belongs to"),
        (uc(&["--user", PR]), "--user belongs to"),
        (
            uc(&["--ticket-out", "/t"]),
            "--ticket-out and --publisher belong to",
        ),
        (sc(&["--idempotency-key", KEY]), "--idempotency-key to"),
        (
            sc(&["--secret-out", "/s"]),
            "--secret-out belongs to `user create` and `user s3-credentials create` only",
        ),
        (sc(&["--tenant", TN]), "--tenant and --namespace belong to"),
        (
            vec![
                "namespace",
                "keys",
                "list",
                "--namespace",
                NS,
                "--idempotency-key",
                KEY,
            ],
            "--idempotency-key to",
        ),
        (
            vec![
                "namespace",
                "keys",
                "show",
                "--namespace",
                NS,
                KY,
                "--secret-out",
                "/s",
            ],
            "--secret-out belongs to `user create` and `user s3-credentials create` only",
        ),
        (
            vec![
                "namespace",
                "keys",
                "list",
                "--namespace",
                NS,
                "--publisher",
                PUBLISHER,
            ],
            "--ticket-out and --publisher belong to",
        ),
        (
            vec![
                "namespace",
                "keys",
                "list",
                "--namespace",
                NS,
                "--tenant",
                TN,
            ],
            "--tenant and --namespace belong to",
        ),
        (
            vec!["user", "list", "--tenant", TN, "--secret-out", "/s"],
            "--secret-out belongs to `user create` and `user s3-credentials create` only",
        ),
        (
            vec!["racks", "snapshot", "--namespace", NS, "--ticket-out", "/t"],
            "--ticket-out and --publisher belong to",
        ),
    ] {
        refused(&w, want);
    }
    // the --idempotency-key message names the user create
    let e = parse(&["trust", "show", "--idempotency-key", KEY]).unwrap_err();
    assert!(e.contains("`user create`"), "{e}");
}

/// One verb at cluster authority against a listener that serves `response` over the pinned TLS fixture and keeps the
/// whole request (head and its `Content-Length` body), with `--output <output>`; `<dir>/out` is the secret file the
/// verbs that take one name. The exit, stdout, stderr, the head, the body and the directory (left for the caller to
/// inspect and remove).
fn run_at(
    words: &dyn Fn(&str) -> Vec<String>,
    output: &str,
    response: Vec<u8>,
) -> (u8, String, String, String, Vec<u8>, PathBuf) {
    let d = tmp("c18");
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
    let w = words(d.to_str().unwrap());
    let mut argv: Vec<&str> = vec![
        "--authority",
        "cluster",
        "--endpoint",
        &ep,
        "--ca-file",
        ca.to_str().unwrap(),
        "--token-file",
        tok.to_str().unwrap(),
        "--output",
        output,
    ];
    argv.extend(strs(&w));
    let Ok(Invocation::Remote(r)) = profile::parse(&argv, &no_env) else {
        panic!("{argv:?} did not parse");
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_with(&r, &|_| true, &mut out, &mut err);
    let (head, body) = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .unwrap_or_default();
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
        head,
        body,
        d,
    )
}

/// The verb `i` of [`verbs`], with `extra` words after it.
fn verb(i: usize, extra: &'static [&'static str]) -> impl Fn(&str) -> Vec<String> {
    move |dir| {
        let mut w = verbs(dir)[i].0.clone();
        w.extend(extra.iter().map(|x| (*x).to_owned()));
        w
    }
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

/// `argv` through the whole CLI (`run_cli`) against a silent listener: the exit, stdout and stderr together, and the
/// listener checked to have seen no connection.
fn run_silent(argv_of: impl Fn(&str) -> Vec<String>, why: &str) -> (u8, String) {
    let (l, ep) = silent_listener();
    let w = argv_of(&ep);
    let argv = strs(&w);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run_cli(Some(&argv), &no_env, &mut out, &mut err);
    let all = format!(
        "{}{}",
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap()
    );
    assert_nothing_connected(&l, why);
    (code, all)
}

/// S2.19 slice C18, DENY (SEAM-17 INV-MGT-03): each verb at node authority, through the whole CLI with a token file
/// and the CA a real call would have, exits 2 naming the cluster route, the listener at its endpoint sees no
/// connection, and no secret file is created.
#[test]
fn s219_c18_deny_each_verb_at_node_authority_nothing_sent() {
    let d = tmp("c18-deny");
    let (_, ca) = card(&d);
    let tok = token_file(&d);
    for (w, operation) in verbs(d.to_str().unwrap()) {
        let (code, all) = run_silent(
            |ep| {
                let mut a: Vec<String> = [
                    "--endpoint",
                    ep,
                    "--ca-file",
                    ca.to_str().unwrap(),
                    "--token-file",
                    tok.to_str().unwrap(),
                ]
                .iter()
                .map(|x| (*x).to_owned())
                .collect();
                a.extend(w.iter().cloned());
                a
            },
            operation,
        );
        assert_eq!(code, EXIT_USAGE, "{operation}: {all}");
        assert!(
            all.contains("is a cluster-authority route"),
            "{operation}: {all}"
        );
        assert!(
            !d.join("out").exists(),
            "{operation}: a secret file was created"
        );
    }
    let _ = std::fs::remove_dir_all(d);
}

/// S2.19 slice C18, DENY: a secret file path that exists already (a file, or a symlink to one) is refused before any
/// connection, and the existing file is left as it was.
#[test]
fn s219_c18_deny_an_existing_secret_file_nothing_sent() {
    let d = tmp("c18-exists");
    let (_, ca) = card(&d);
    let tok = token_file(&d);
    std::fs::write(d.join("out"), "keep\n").unwrap();
    std::os::unix::fs::symlink(d.join("out"), d.join("link")).unwrap();
    for (i, flag, name) in [
        (0, "--secret-out", "out"),
        (3, "--ticket-out", "out"),
        (0, "--secret-out", "link"),
    ] {
        let (code, all) = run_silent(
            |ep| {
                let mut a: Vec<String> = [
                    "--authority",
                    "cluster",
                    "--endpoint",
                    ep,
                    "--ca-file",
                    ca.to_str().unwrap(),
                    "--token-file",
                    tok.to_str().unwrap(),
                ]
                .iter()
                .map(|x| (*x).to_owned())
                .collect();
                let mut w = verbs(d.to_str().unwrap())[i].0.clone();
                let at = w.iter().position(|x| x == flag).unwrap();
                w[at + 1] = d.join(name).to_str().unwrap().to_owned();
                a.extend(w);
                a
            },
            flag,
        );
        assert_eq!(code, EXIT_USAGE, "{flag} {name}: {all}");
        assert!(
            all.contains(&format!("{flag} ")) && all.contains("an existing path is refused"),
            "{all}"
        );
        assert_eq!(std::fs::read_to_string(d.join("out")).unwrap(), "keep\n");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// The mode bits of `p`.
fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// S2.19 slice C18, ALLOW over the pinned TLS fixture: the user create sends exactly `POST /v1/tenants/{t}/users`
/// with the bearer, the JSON `Content-Type`, a `Content-Length` equal to the body, the caller's `Idempotency-Key` and
/// no `If-Match`, and a body that reads as `TenantUserCreate`; the 201's secret goes only to the new 0600 file in the
/// s3 `--credentials` form, and stdout (json and table) carries the IDs, the access key ID and the file's path, never
/// the secret (nor does stderr). Without a key one of the SEAM-20 form is generated.
#[test]
fn s219_c18_allow_user_create_secret_only_in_its_file() {
    for output in ["json", "table"] {
        let (code, out, err, head, body, d) = run_at(
            &verb(0, &["--idempotency-key", KEY]),
            output,
            json_response(201, &user_created()),
        );
        assert_eq!(code, 0, "{output}: {err}");
        assert!(
            head.starts_with(&format!("POST /v1/tenants/{TN}/users HTTP/1.1\r\n")),
            "{head}"
        );
        for h in [
            format!("Authorization: Bearer {TOKEN}\r\n"),
            format!("Idempotency-Key: {KEY}\r\n"),
            "Content-Type: application/json\r\n".to_owned(),
            format!("Content-Length: {}\r\n", body.len()),
        ] {
            assert!(head.contains(&h), "{output}: {h:?} not in {head}");
        }
        assert!(!head.contains("If-Match"), "{head}");
        assert_eq!(
            serde_json::from_slice::<Json>(&body).unwrap(),
            json!({"namespace_id": NS, "initial_s3_credential": true})
        );
        assert_schema_shape("TenantUserCreate", &body);
        // the secret: only in the file
        assert!(
            !out.contains(SECRET) && !err.contains(SECRET),
            "{out} {err}"
        );
        let file = d.join("out");
        assert_eq!(mode(&file), 0o600);
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("access_key_id={ACCESS}\nsecret_access_key={SECRET}\n")
        );
        let path = file.to_str().unwrap();
        if output == "json" {
            assert_eq!(
                serde_json::from_str::<Json>(out.trim_end()).unwrap(),
                json!({"user_id": PR, "credential_id": CR, "access_key_id": ACCESS, "secret_out": path})
            );
        } else {
            for row in [
                format!("user_id\t{PR}"),
                format!("credential_id\t{CR}"),
                format!("access_key_id\t{ACCESS}"),
                format!("secret_out\t{path}"),
            ] {
                assert!(out.lines().any(|l| l == row), "{row:?} not in {out}");
            }
        }
        let _ = std::fs::remove_dir_all(d);
    }
    // a create with no key sends a generated one of the SEAM-20 form
    let (code, _, err, head, _, d) =
        run_at(&verb(0, &[]), "json", json_response(201, &user_created()));
    assert_eq!(code, 0, "{err}");
    let sent = head
        .lines()
        .find_map(|l| l.strip_prefix("Idempotency-Key: "))
        .unwrap();
    assert!(
        nv_stx_mgmt_api::package::idempotency(sent).is_ok(),
        "{sent}"
    );
    let _ = std::fs::remove_dir_all(d);
}

/// S2.19 slice C18: a replayed user create (`"secret": null`, `secret_status` `already_delivered`) prints the IDs and
/// the status, writes nothing and removes the reserved file (exit 0, said on stderr); a 2xx whose secret is not of
/// the schema's form, or that is not the document at all, prints nothing of itself, names the loss and exits 1, and
/// its secret reaches neither stream nor the file.
#[test]
fn s219_c18_user_create_replay_and_malformed_answers() {
    let replayed = format!(
        r#"{{"user_id":"{PR}","credential_id":"{CR}","access_key_id":"{ACCESS}","secret":null,"secret_status":"already_delivered"}}"#
    );
    let (code, out, err, _, _, d) = run_at(&verb(0, &[]), "json", json_response(201, &replayed));
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        serde_json::from_str::<Json>(out.trim_end()).unwrap(),
        json!({"user_id": PR, "credential_id": CR, "access_key_id": ACCESS, "secret_status": "already_delivered"})
    );
    assert!(err.contains("never shown again"), "{err}");
    assert!(!d.join("out").exists(), "the reserved file stays");
    let _ = std::fs::remove_dir_all(d);
    let short = "fakesecretfake";
    for bad in [
        // too short a secret
        format!(
            r#"{{"user_id":"{PR}","credential_id":"{CR}","access_key_id":"{ACCESS}","secret":"{short}"}}"#
        ),
        // a secret with a line break, which could add a line to the credentials file
        format!(
            r#"{{"user_id":"{PR}","credential_id":"{CR}","access_key_id":"{ACCESS}","secret":"{}\n{}"}}"#,
            &SECRET[..19],
            &SECRET[..20]
        ),
        // an access key ID outside the schema's form
        format!(
            r#"{{"user_id":"{PR}","credential_id":"{CR}","access_key_id":"nx-bad","secret":"{SECRET}"}}"#
        ),
        // a null secret without the replay's status
        format!(
            r#"{{"user_id":"{PR}","credential_id":"{CR}","access_key_id":"{ACCESS}","secret":null}}"#
        ),
        // no secret member
        format!(r#"{{"user_id":"{PR}","credential_id":"{CR}","access_key_id":"{ACCESS}"}}"#),
        format!("[\"{SECRET}\"]"),
        format!("not json {SECRET}"),
    ] {
        let (code, out, err, _, _, d) = run_at(&verb(0, &[]), "json", json_response(201, &bad));
        assert_eq!(code, 1, "{bad}: {out} {err}");
        assert!(out.is_empty(), "{bad}: {out}");
        assert!(!err.contains(SECRET) && !err.contains(short), "{err}");
        assert!(err.contains("was not saved"), "{err}");
        assert!(!d.join("out").exists(), "{bad}: the reserved file stays");
        let _ = std::fs::remove_dir_all(d);
    }
}

/// S2.19 slice C18, ALLOW over the pinned TLS fixture: the session create sends exactly `POST
/// …/observability/racks/sessions` with the bearer, the JSON body `RacksSessionCreate` and neither a key nor an
/// `If-Match`; the ticket (an S5 value) goes only to the new 0600 file, and stdout carries the answer's other members
/// and the file's path, never the ticket. An answer with no ticket string prints nothing of itself and exits 1.
#[test]
fn s219_c18_allow_racks_session_ticket_only_in_its_file() {
    let cases: [(&'static [&'static str], Json, &str); 2] = [
        (&[], json!({"client_kind": "native"}), "json"),
        (
            &["--publisher", PUBLISHER],
            json!({"client_kind": "native", "publisher_id": PUBLISHER}),
            "table",
        ),
    ];
    for (extra, want, output) in cases {
        let (code, out, err, head, body, d) = run_at(
            &verb(3, extra),
            output,
            json_response(200, &ticket_answer()),
        );
        assert_eq!(code, 0, "{err}");
        assert!(
            head.starts_with(&format!(
                "POST /v1/namespaces/{NS}/observability/racks/sessions HTTP/1.1\r\n"
            )),
            "{head}"
        );
        assert!(
            head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")),
            "{head}"
        );
        assert!(
            head.contains("Content-Type: application/json\r\n"),
            "{head}"
        );
        assert!(
            head.contains(&format!("Content-Length: {}\r\n", body.len())),
            "{head}"
        );
        assert!(
            !head.contains("Idempotency-Key") && !head.contains("If-Match"),
            "{head}"
        );
        assert_eq!(serde_json::from_slice::<Json>(&body).unwrap(), want);
        assert_schema_shape("RacksSessionCreate", &body);
        assert!(
            !out.contains(TICKET) && !err.contains(TICKET),
            "{out} {err}"
        );
        let file = d.join("out");
        assert_eq!(mode(&file), 0o600);
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("{TICKET}\n")
        );
        let path = file.to_str().unwrap();
        if output == "json" {
            let mut expect: Json = serde_json::from_str(&ticket_answer()).unwrap();
            let m = expect.as_object_mut().unwrap();
            m.remove("ticket");
            m.insert("ticket_out".to_owned(), path.into());
            assert_eq!(
                serde_json::from_str::<Json>(out.trim_end()).unwrap(),
                expect
            );
        } else {
            for row in [
                format!("ticket_out\t{path}"),
                "lifetime_s\t300".to_owned(),
                "url\thttps://127.0.0.1:4433/racks".to_owned(),
                format!("endpoint_digest\t{}", "ab".repeat(32)),
            ] {
                assert!(out.lines().any(|l| l == row), "{row:?} not in {out}");
            }
        }
        let _ = std::fs::remove_dir_all(d);
    }
    for bad in [
        r#"{"expires":"1","url":"u"}"#.to_owned(),
        format!(r#"{{"ticket":null,"note":"{TICKET}"}}"#),
        format!(r#"{{"ticket":"{TICKET} x"}}"#),
    ] {
        let (code, out, err, _, _, d) = run_at(&verb(3, &[]), "json", json_response(200, &bad));
        assert_eq!(code, 1, "{bad}: {out} {err}");
        assert!(out.is_empty() && !err.contains(TICKET), "{out} {err}");
        assert!(!d.join("out").exists(), "{bad}: the reserved file stays");
        let _ = std::fs::remove_dir_all(d);
    }
}

/// S2.19 slice C18, ALLOW over the pinned TLS fixture: the key reads send exactly their `GET` with the bearer and no
/// body, key or tag, and print the metadata answer byte-equal (exit 0).
#[test]
fn s219_c18_allow_key_reads_exact_request() {
    let list = format!(
        r#"{{"keys":[{{"key_id":"{KY}","current_active":"2","next_version":"3"}}],"more":false}}"#
    );
    let detail = format!(
        r#"{{"key_id":"{KY}","current_active":"2","next_version":"3","versions":[{{"version":"1","state":"decrypt_only"}},{{"version":"2","state":"active"}}],"more":false}}"#
    );
    for (i, line, answer, schema) in [
        (1, format!("GET /v1/namespaces/{NS}/keys"), list, "KeyList"),
        (
            2,
            format!("GET /v1/namespaces/{NS}/keys/{KY}"),
            detail,
            "KeyDetail",
        ),
    ] {
        // the fixtures are the schema's own members (the answer is metadata only)
        let v: Json = serde_json::from_str(&answer).unwrap();
        let members = schema_members(schema);
        assert!(
            v.as_object().unwrap().keys().all(|k| members.contains(k)),
            "{schema}"
        );
        let (code, out, err, head, body, d) =
            run_at(&verb(i, &[]), "json", json_response(200, &answer));
        assert_eq!(code, 0, "{err}");
        assert_eq!(out.trim_end(), answer);
        assert!(head.starts_with(&format!("{line} HTTP/1.1\r\n")), "{head}");
        assert!(
            head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")),
            "{head}"
        );
        for absent in ["Idempotency-Key", "If-Match", "Content-Length"] {
            assert!(!head.contains(absent), "{absent}: {head}");
        }
        assert!(body.is_empty());
        let _ = std::fs::remove_dir_all(d);
    }
}

/// S2.19 slice C18, DENY over the wire: a 401 problem (no session) and a 403 problem (not a super administrator, not
/// namespace.key-admin) on every verb are printed on stdout and exit with the SEAM-20 code of their kind
/// (`schemas/errors/cli-exit-codes.v1.toml`: 3 not authenticated, 4 permission denied); the refused user create names
/// the key that replays it; no secret file is left behind.
#[test]
fn s219_c18_deny_401_and_403_problems_exit_by_kind() {
    for (i, (_, operation)) in verbs("/x").into_iter().enumerate() {
        let keyed = i == 0;
        let extra: &'static [&'static str] = if keyed {
            &["--idempotency-key", KEY]
        } else {
            &[]
        };
        for (status, problem, exit) in [(401, UNAUTH, 3), (403, DENIED, 4)] {
            let (code, out, err, head, _, d) =
                run_at(&verb(i, extra), "json", json_response(status, problem));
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
            assert!(
                !d.join("out").exists(),
                "{operation}: a secret file was left"
            );
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

/// The creates' body bounds are their rows' (`BodyKind::Json { max_bytes }`), the largest body each builds fits, and
/// the members printed are the answer schemas' members less the secret.
#[test]
fn s219_c18_the_bounds_and_printed_members_are_the_schemas() {
    for (operation, bound) in [
        ("tenants.users.create", USER_CREATE_MAX_BYTES),
        (
            "namespaces.observability.racks.sessions.create",
            RACKS_SESSION_MAX_BYTES,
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
    let b = crate::remote::user_create_body(NS).unwrap();
    assert!(b.len() <= USER_CREATE_MAX_BYTES, "{}", b.len());
    let b = crate::remote::racks_session_body(Some(PUBLISHER)).unwrap();
    assert!(b.len() <= RACKS_SESSION_MAX_BYTES, "{}", b.len());
    for (schema, public, secret) in [
        ("TenantUserCreated", &USER_CREATED_PUBLIC[..], "secret"),
        ("RacksSessionTicket", &TICKET_PUBLIC[..], "ticket"),
    ] {
        let mut want = schema_members(schema);
        want.retain(|m| m != secret);
        want.sort();
        let mut got: Vec<String> = public.iter().map(|s| (*s).to_owned()).collect();
        got.sort();
        assert_eq!(got, want, "{schema}");
    }
}
