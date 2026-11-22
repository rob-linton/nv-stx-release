//! `bucket plugin-bindings create|show|enable|disable|config show|config set` (S2.19 slice 15): parsing and the
//! requests each verb builds, held to the registry rows and the agent's own `If-Match` rule; the refusals; the
//! cluster-authority gate (DENY at node authority with a listener that sees nothing, ALLOW at cluster authority); and an
//! end-to-end run over the pinned TLS fixture of `remote::racks::tests`. Every token here is an obvious fake.

use std::io::{Read, Write};
use std::net::TcpListener;

use nv_stx_mgmt_api::route::{self, BodyKind, IdempotencyRule, Method, RevisionRule};

use super::*;

const BK: &str = "bk_00000000000000000000000001";
const BD: &str = "bd_00000000000000000000000001";
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";

/// `bucket plugin-bindings <rest…>` with the namespace and bucket options first.
fn pb<'a>(rest: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec!["bucket", "plugin-bindings"];
    v.extend_from_slice(rest);
    v.extend_from_slice(&["--namespace", NS, "--bucket-id", BK]);
    v
}

/// The six verbs, each in its smallest valid form (files named, never read at parse).
fn six() -> [Vec<&'static str>; 6] {
    [
        pb(&["create", "--file", "/b.json"]),
        pb(&["show", BD]),
        pb(&["enable", BD]),
        pb(&["disable", BD]),
        pb(&["config", "show", BD]),
        pb(&["config", "set", BD, "--file", "/c.json", "--if-match", "3"]),
    ]
}

/// The registry row a method and path resolve to (the route table, an oracle independent of this crate's paths).
fn row_of(m: Method, p: &str) -> &'static route::RouteSpec {
    route::resolve(m.as_str(), p)
        .map(|(row, _)| row)
        .unwrap_or_else(|| panic!("{} {p}: no registry row", m.as_str()))
}

fn row(op: &str) -> &'static route::RouteSpec {
    route::ROUTES
        .iter()
        .find(|r| r.operation.0 == op)
        .unwrap_or_else(|| panic!("no row {op}"))
}

/// S2.19 slice 15, ALLOW: each verb parses to its command and builds exactly its request.
/// - `create`: `POST …/plugin-bindings`, no If-Match (the row's rule is `create`: the agent answers a sent tag 412),
///   the file's bytes (read at run), keyed.
/// - `show` and `config show`: one `GET` of the binding's path and its `/config`, with no key and no tag (the rows'
///   rules are `none` and `not_applicable`).
/// - `enable`: `POST …/enable`, no body (the row's body is `none`), no If-Match, keyed.
/// - `disable`: `POST …/disable` with `{"teardown":"drain"}` by default and `cancel` when asked, no If-Match, keyed.
/// - `config set`: `PATCH …/config` with `If-Match: "r3"`, which the agent's own rule (`revision_of`) reads as revision
///   3, keyed.
///
/// Each request resolves to its registry row, and each tag and key matches the row's revision and idempotency rules.
#[test]
fn s219_slice15_the_plugin_binding_verbs_parse_and_build_their_requests() {
    let parse = |w: &[&str]| parse_argv(&node_argv(w)).map(|r| r.command);
    let base = format!("/v1/namespaces/{NS}/buckets/{BK}/plugin-bindings");
    let (ns, bk, bd) = (NS.to_owned(), BK.to_owned(), BD.to_owned());
    let [create, show, enable, disable, config_show, config_set] = six();
    let mut keyed = create.clone();
    keyed.extend_from_slice(&["--idempotency-key", KEY]);
    let create = parse(&keyed).unwrap();
    assert_eq!(
        create,
        Command::PluginBindingCreate {
            namespace: ns.clone(),
            bucket_id: bk.clone(),
            file: PathBuf::from("/b.json"),
            key: Some(KEY.to_owned()),
        }
    );
    let show = parse(&show).unwrap();
    assert_eq!(
        show,
        Command::PluginBindingShow {
            namespace: ns.clone(),
            bucket_id: bk.clone(),
            binding: bd.clone(),
        }
    );
    let enable = parse(&enable).unwrap();
    assert_eq!(
        enable,
        Command::PluginBindingEnable {
            namespace: ns.clone(),
            bucket_id: bk.clone(),
            binding: bd.clone(),
            key: None,
        }
    );
    let disable = parse(&disable).unwrap();
    assert_eq!(
        disable,
        Command::PluginBindingDisable {
            namespace: ns.clone(),
            bucket_id: bk.clone(),
            binding: bd.clone(),
            teardown: "drain",
            key: None,
        }
    );
    let mut cancel = pb(&["disable", BD, "--teardown", "cancel"]);
    cancel.extend_from_slice(&["--idempotency-key", KEY]);
    let cancel = parse(&cancel).unwrap();
    let config_show = parse(&config_show).unwrap();
    assert_eq!(
        config_show,
        Command::PluginBindingConfigShow {
            namespace: ns.clone(),
            bucket_id: bk.clone(),
            binding: bd.clone(),
        }
    );
    let config_set = parse(&config_set).unwrap();
    assert_eq!(
        config_set,
        Command::PluginBindingConfigSet {
            namespace: ns,
            bucket_id: bk,
            binding: bd,
            file: PathBuf::from("/c.json"),
            if_match: 3,
            key: None,
        }
    );
    // the reads: one GET of the row's path, no key, no tag
    for (c, path, op) in [
        (
            &show,
            format!("{base}/{BD}"),
            "namespaces.buckets.plugin_bindings.get",
        ),
        (
            &config_show,
            format!("{base}/{BD}/config"),
            "namespaces.buckets.plugin_bindings.config.get",
        ),
    ] {
        assert_eq!(crate::remote::get_target(c).as_deref(), Some(path.as_str()));
        assert_eq!(crate::remote::installation_request(c), None);
        let r = row_of(Method::Get, &path);
        assert_eq!(r.operation.0, op);
        assert_eq!(
            (r.revision, r.idempotency),
            (RevisionRule::None, IdempotencyRule::NotApplicable)
        );
    }
    // the writes: method, path, tag, body and replay line, each against its row's rules
    let replay_base = format!("--namespace {NS} --bucket-id {BK}");
    for (c, method, path, tag, body, replay, op, rule) in [
        (
            &create,
            Method::Post,
            base.clone(),
            None,
            None,
            format!("bucket plugin-bindings create {replay_base} --file /b.json"),
            "namespaces.buckets.plugin_bindings.create",
            RevisionRule::Create,
        ),
        (
            &enable,
            Method::Post,
            format!("{base}/{BD}/enable"),
            None,
            None,
            format!("bucket plugin-bindings enable {replay_base} {BD}"),
            "namespaces.buckets.plugin_bindings.enable",
            RevisionRule::None,
        ),
        (
            &disable,
            Method::Post,
            format!("{base}/{BD}/disable"),
            None,
            Some(br#"{"teardown":"drain"}"#.to_vec()),
            format!("bucket plugin-bindings disable {replay_base} {BD} --teardown drain"),
            "namespaces.buckets.plugin_bindings.disable",
            RevisionRule::None,
        ),
        (
            &cancel,
            Method::Post,
            format!("{base}/{BD}/disable"),
            None,
            Some(br#"{"teardown":"cancel"}"#.to_vec()),
            format!("bucket plugin-bindings disable {replay_base} {BD} --teardown cancel"),
            "namespaces.buckets.plugin_bindings.disable",
            RevisionRule::None,
        ),
        (
            &config_set,
            Method::Patch,
            format!("{base}/{BD}/config"),
            Some("\"r3\"".to_owned()),
            None,
            format!(
                "bucket plugin-bindings config set {replay_base} {BD} --file /c.json --if-match 3"
            ),
            "namespaces.buckets.plugin_bindings.config.update",
            RevisionRule::IfMatchRequired,
        ),
    ] {
        let got = crate::remote::installation_request(c).unwrap();
        assert_eq!(got, (method, path.clone(), tag.clone(), body, replay));
        assert_eq!(
            crate::remote::get_target(c),
            None,
            "{op}: a write is never a GET"
        );
        let r = row_of(method, &path);
        assert_eq!(r.operation.0, op);
        assert_eq!(r.revision, rule, "{op}");
        // the agent's rule (`cluster_dispatch.rs` `outer_request_acting`): a tag only where the row requires one, and
        // then in the form `revision_of` reads
        match rule {
            RevisionRule::IfMatchRequired => {
                assert_eq!(tag.as_deref().and_then(agent_revision_of), Some(3), "{op}");
            }
            RevisionRule::Create | RevisionRule::None => assert_eq!(tag, None, "{op}"),
        }
        // every write is keyed: run sends the caller's key or a generated one
        assert_eq!(r.idempotency, IdempotencyRule::Required, "{op}");
    }
    // a key given is carried as given
    assert!(matches!(&cancel, Command::PluginBindingDisable { key: Some(k), .. } if k == KEY));
}

/// S2.19 slice 15, DENY, nothing built: a missing or malformed namespace, bucket or binding ID (path-shaped,
/// non-canonical and another kind's included), a teardown outside drain|cancel, a revision that is not a decimal of at
/// least 1, a missing --file or --if-match, a missing binding, and each verb's options on another verb (and the other
/// verbs' options on these).
#[test]
fn s219_slice15_bad_ids_missing_options_and_foreign_options_are_refused() {
    let parse = |w: &[&str]| parse_argv(&node_argv(w)).map(|r| r.command);
    let refused = |w: &[&str], want: &str| {
        let e = parse(w).err().unwrap_or_else(|| panic!("{w:?} parsed"));
        assert!(e.contains(want), "{w:?}: {e}");
    };
    let path_bd = format!("{BD}/x");
    let upper_bd = BD.to_uppercase();
    // IDs, on every verb that takes the binding
    for verb in [
        &["show"][..],
        &["enable"],
        &["disable"],
        &["config", "show"],
    ] {
        for bad in [
            "bd_nope",
            path_bd.as_str(),
            upper_bd.as_str(),
            "rb_00000000000000000000000001",
            "bd_00000000000000000000000000",
        ] {
            let mut w = vec!["bucket", "plugin-bindings"];
            w.extend_from_slice(verb);
            w.extend_from_slice(&[bad, "--namespace", NS, "--bucket-id", BK]);
            refused(&w, "is not a plugin binding ID (bd_…)");
        }
        let mut w = vec!["bucket", "plugin-bindings"];
        w.extend_from_slice(verb);
        w.extend_from_slice(&[BD, "--namespace", "ns_nope", "--bucket-id", BK]);
        refused(&w, "is not a namespace ID");
        let mut w = vec!["bucket", "plugin-bindings"];
        w.extend_from_slice(verb);
        w.extend_from_slice(&[BD, "--namespace", NS, "--bucket-id", "bk_nope/x"]);
        refused(&w, "is not a bucket ID");
        let mut w = vec!["bucket", "plugin-bindings"];
        w.extend_from_slice(verb);
        w.extend_from_slice(&[BD, "--bucket-id", BK]);
        refused(
            &w,
            "needs --namespace <namespace_id> and --bucket-id <bucket_id>",
        );
        let mut w = vec!["bucket", "plugin-bindings"];
        w.extend_from_slice(verb);
        w.extend_from_slice(&[BD, "--namespace", NS]);
        refused(
            &w,
            "needs --namespace <namespace_id> and --bucket-id <bucket_id>",
        );
        // no binding at all
        let mut w = vec!["bucket", "plugin-bindings"];
        w.extend_from_slice(verb);
        w.extend_from_slice(&["--namespace", NS, "--bucket-id", BK]);
        assert!(parse(&w).is_err(), "{w:?}");
    }
    refused(
        &pb(&[
            "config",
            "set",
            "bd_nope",
            "--file",
            "/c",
            "--if-match",
            "2",
        ]),
        "is not a plugin binding ID",
    );
    refused(
        &[
            "bucket",
            "plugin-bindings",
            "create",
            "--file",
            "/b",
            "--namespace",
            "tn_00000000000000000000000001",
            "--bucket-id",
            BK,
        ],
        "is not a namespace ID",
    );
    refused(
        &[
            "bucket",
            "plugin-bindings",
            "create",
            "--file",
            "/b",
            "--namespace",
            NS,
        ],
        "needs --namespace <namespace_id> and --bucket-id <bucket_id>",
    );
    // missing options
    refused(&pb(&["create"]), "needs --file <binding.json>");
    refused(
        &pb(&["config", "set", BD, "--if-match", "2"]),
        "needs --file <config.json> and --if-match <revision>",
    );
    refused(
        &pb(&["config", "set", BD, "--file", "/c"]),
        "needs --file <config.json> and --if-match <revision>",
    );
    for g in ["r2", "\"r2\"", "0", "02", "-1", "2x"] {
        refused(
            &pb(&["config", "set", BD, "--file", "/c", "--if-match", g]),
            "is not a revision",
        );
    }
    refused(&pb(&["disable", BD, "--teardown", "now"]), "drain");
    refused(
        &pb(&["create", "--file", "/b", "--idempotency-key", "short"]),
        "not a valid Idempotency-Key",
    );
    // option ownership: each verb's options on another verb
    for (w, want) in [
        (
            pb(&["create", "--file", "/b", "--if-match", "2"]),
            "--if-match belongs to",
        ),
        (pb(&["show", BD, "--file", "/b"]), "--file to"),
        (
            pb(&["show", BD, "--idempotency-key", KEY]),
            "--idempotency-key to",
        ),
        (
            pb(&["config", "show", BD, "--idempotency-key", KEY]),
            "--idempotency-key to",
        ),
        (
            pb(&["config", "show", BD, "--if-match", "2"]),
            "--if-match belongs to",
        ),
        (pb(&["enable", BD, "--file", "/b"]), "--file to"),
        (
            pb(&["enable", BD, "--if-match", "2"]),
            "--if-match belongs to",
        ),
        (
            pb(&["disable", BD, "--if-match", "2"]),
            "--if-match belongs to",
        ),
        (pb(&["disable", BD, "--file", "/d.json"]), "--file to"),
        (
            pb(&["enable", BD, "--teardown", "drain"]),
            "--teardown belongs to `plugins installations remove` and `bucket plugin-bindings disable` only",
        ),
        (
            pb(&[
                "config",
                "set",
                BD,
                "--file",
                "/c",
                "--if-match",
                "2",
                "--teardown",
                "drain",
            ]),
            "--teardown belongs to",
        ),
        (
            pb(&["show", BD, "--tenant", "tn_00000000000000000000000001"]),
            "--tenant and --namespace belong to",
        ),
        (
            pb(&["show", BD, "--principal", "pr_0000000000000000000000000z"]),
            "--principal and --role belong",
        ),
    ] {
        refused(&w, want);
    }
    // and these verbs' options stay off the verbs that had them before
    refused(
        &["metrics", "--namespace", NS, "--bucket-id", BK],
        "--bucket-id belongs to `index list`, `bucket versions`, `bucket show`, `bucket integrity show|set`, `bucket \
         ownership transfer` and the `bucket plugin-bindings` verbs only",
    );
    refused(
        &["bucket", "list", "--namespace", NS, "--file", "/b"],
        "--file to",
    );
}

/// S2.19 slice 15 (SEAM-17 INV-MGT-03), DENY: each of the six verbs at node authority goes through `main`'s own
/// [`crate::run_cli`] against a live listener, with a token file and a pinned CA, and is refused with "is a
/// cluster-authority route" before any connection: the listener accepts nothing. Paired with
/// `s219_slice15_all_six_are_served_at_cluster_authority`.
#[test]
fn s219_slice15_deny_all_six_are_refused_at_node_authority_and_nothing_is_sent() {
    let d = tmp("pb-deny");
    let (_, ca) = card(&d);
    let tok = token_file(&d);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let ep = format!(
        "https://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    );
    for w in six() {
        let mut argv = vec![
            "--endpoint",
            &ep,
            "--ca-file",
            ca.to_str().unwrap(),
            "--token-file",
            tok.to_str().unwrap(),
        ];
        argv.extend_from_slice(&w);
        let e = profile::parse(&argv, &no_env).err();
        assert!(
            e.as_deref()
                .is_some_and(|e| e.contains("is a cluster-authority route")),
            "{w:?}: {e:?}"
        );
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = crate::run_cli(Some(&argv), &no_env, &mut out, &mut err);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out),
            String::from_utf8_lossy(&err)
        );
        assert_ne!(code, 0, "{w:?}: {text}");
        assert!(
            text.contains("is a cluster-authority route"),
            "{w:?}: {text}"
        );
        match listener.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("{w:?}: the listener saw a connection: {other:?}"),
        }
    }
    let _ = std::fs::remove_dir_all(d);
}

/// S2.19 slice 15, ALLOW: each of the six verbs at `--authority cluster` parses to a remote invocation of its own
/// command (the agent.mgmt.cluster endpoint), the binding verbs' options included. Paired with the DENY above.
#[test]
fn s219_slice15_all_six_are_served_at_cluster_authority() {
    for w in six() {
        let mut v = node_argv(&["--authority", "cluster"]);
        v.extend_from_slice(&w);
        let parsed = profile::parse(&v, &no_env);
        let Ok(Invocation::Remote(r)) = parsed else {
            panic!("{w:?}: {:?}", parsed.err());
        };
        assert!(
            matches!(
                r.command,
                Command::PluginBindingCreate { .. }
                    | Command::PluginBindingShow { .. }
                    | Command::PluginBindingEnable { .. }
                    | Command::PluginBindingDisable { .. }
                    | Command::PluginBindingConfigShow { .. }
                    | Command::PluginBindingConfigSet { .. }
            ),
            "{w:?}: {:?}",
            r.command
        );
    }
}

/// Serves one connection: keeps the request head and the body its `Content-Length` names, writes `response` whole,
/// closes.
fn serve_whole(cfg: Arc<ServerConfig>, response: Vec<u8>) -> (u16, Receiver<(String, Vec<u8>)>) {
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
        if tls.read_exact(&mut body).is_err() {
            return;
        }
        let _ = tx.send((head, body));
        let _ = tls.write_all(&response);
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });
    (port, rx)
}

/// One verb at cluster authority against `response`, through the real profile grammar and runner: the exit, stdout,
/// stderr, the request head and the body sent.
fn run_pb(words: &[&str], response: Vec<u8>) -> (u8, String, String, String, Vec<u8>) {
    let d = tmp("pb-run");
    let (cfg, ca) = card(&d);
    let tok = token_file(&d);
    let (port, rx) = serve_whole(cfg, response);
    let ep = format!("https://127.0.0.1:{port}");
    let mut argv = vec![
        "--authority",
        "cluster",
        "--endpoint",
        &ep,
        "--ca-file",
        ca.to_str().unwrap(),
        "--token-file",
        tok.to_str().unwrap(),
        "--output",
        "json",
    ];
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

/// The value of header `name` in a request head, `None` when absent.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
}

/// S2.19 slice 15, end to end over the pinned TLS fixture at cluster authority, each verb once.
/// - ALLOW: each sends exactly one request with the row's method and path, the bearer in the Authorization header only,
///   and the answer on stdout byte for byte. `create` and `config set` send the file's exact bytes (Content-Length and
///   body); `disable` sends `{"teardown":"drain"}`; `enable` and the reads send no body. Only `config set` carries an
///   If-Match, `"r3"`, which the agent's rule reads as 3. Every write carries an Idempotency-Key: the caller's when
///   given, else a generated valid one; the reads carry none.
/// - DENY: a 412 `revision_conflict` to `config set` exits 6 with `HTTP 412` and the replay line naming the key; a 404
///   to `show` (the concealed not-found) exits 5.
#[test]
fn s219_slice15_the_verbs_run_over_tls_with_exact_bytes_and_headers() {
    const CREATED: &str = r#"{"binding_id":"bd_00000000000000000000000001","generation":"1","effective_state":"pending"}"#;
    const CHANGED: &str = r#"{"binding_id":"bd_00000000000000000000000001","generation":"2"}"#;
    const VIEW: &str = r#"{"binding_id":"bd_00000000000000000000000001","generation":"2","desired_state":"enabled","effective_state":"active","release_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","subscriptions":[{"hook":"put.admit","mode":"sync","required":true,"deadline_ms":5000}]}"#;
    const CONFIG: &str = r#"{"revision":"3","schema_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","values":{}}"#;
    const STALE: &str = "{\"type\":\"urn:nv-stx:problem:revision_conflict\",\"title\":\"T\",\"status\":412,\
\"code\":\"revision_conflict\",\"detail_code\":\"ERR_REVISION_CONFLICT\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"refresh\"},\"effect\":\"none\"}";
    let d = tmp("pb-files");
    let create_doc = br#"{"installation_id":"in_00000000000000000000000001","release_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","subscriptions":[{"hook":"put.admit","mode":"sync","deadline_ms":5000}]}  "#;
    let patch_doc = b"{\"schema_digest\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\",\"changes\":[{\"op\":\"set\",\"path\":\"/mode\",\"value\":\"strict\"}]}\n";
    let (cf, pf) = (d.join("binding.json"), d.join("config.json"));
    std::fs::write(&cf, create_doc).unwrap();
    std::fs::write(&pf, patch_doc).unwrap();
    let base = format!("/v1/namespaces/{NS}/buckets/{BK}/plugin-bindings");
    let mut create = pb(&["create", "--file", cf.to_str().unwrap()]);
    create.extend_from_slice(&["--idempotency-key", KEY]);
    let config_set = pb(&[
        "config",
        "set",
        BD,
        "--file",
        pf.to_str().unwrap(),
        "--if-match",
        "3",
    ]);
    let disable_body = br#"{"teardown":"drain"}"#.to_vec();
    let cases = [
        (
            create,
            201,
            "POST",
            base.clone(),
            Some(create_doc.to_vec()),
            true,
            CREATED,
        ),
        (
            pb(&["show", BD]),
            200,
            "GET",
            format!("{base}/{BD}"),
            None,
            false,
            VIEW,
        ),
        (
            pb(&["enable", BD]),
            200,
            "POST",
            format!("{base}/{BD}/enable"),
            None,
            true,
            CHANGED,
        ),
        (
            pb(&["disable", BD]),
            200,
            "POST",
            format!("{base}/{BD}/disable"),
            Some(disable_body),
            true,
            CHANGED,
        ),
        (
            pb(&["config", "show", BD]),
            200,
            "GET",
            format!("{base}/{BD}/config"),
            None,
            false,
            CONFIG,
        ),
        (
            config_set.clone(),
            200,
            "PATCH",
            format!("{base}/{BD}/config"),
            Some(patch_doc.to_vec()),
            true,
            CONFIG,
        ),
    ];
    for (w, status, method, path, body, keyed, answer) in cases {
        let (code, out, err, head, sent) = run_pb(&w, json_response(status, answer));
        assert_eq!(code, 0, "{w:?}: {err}");
        assert_eq!(out.trim_end(), answer, "{w:?}");
        let line = head.lines().next().unwrap_or_default();
        assert_eq!(line, format!("{method} {path} HTTP/1.1"), "{w:?}");
        assert!(!line.contains(TOKEN), "a credential in the URL: {line}");
        assert_eq!(
            header(&head, "Authorization"),
            Some(format!("Bearer {TOKEN}").as_str())
        );
        // the body: the file's exact bytes, the generated disable body, or nothing
        let want = body.unwrap_or_default();
        assert_eq!(sent, want, "{w:?}");
        let len = want.len().to_string();
        assert_eq!(
            header(&head, "Content-Length"),
            (!want.is_empty()).then_some(len.as_str()),
            "{w:?}: {head}"
        );
        // only the config PATCH carries a tag, in the agent's form
        let tag = header(&head, "If-Match");
        if method == "PATCH" {
            assert_eq!(tag.and_then(agent_revision_of), Some(3), "{head}");
        } else {
            assert_eq!(tag, None, "{w:?}: {head}");
        }
        let key = header(&head, "Idempotency-Key");
        if keyed {
            let k = key.unwrap_or_else(|| panic!("{w:?}: no key: {head}"));
            assert!(nv_stx_mgmt_api::package::idempotency(k).is_ok(), "{k}");
            if w.contains(&KEY) {
                assert_eq!(k, KEY);
            }
        } else {
            assert_eq!(key, None, "{w:?}: {head}");
        }
    }
    // DENY: a stale revision exits as a conflict and names the key that replays it
    let (code, _, err, head, _) = run_pb(&config_set, json_response(412, STALE));
    assert_eq!(code, 6, "{err}");
    assert!(err.contains("HTTP 412"), "{err}");
    let k = header(&head, "Idempotency-Key").unwrap();
    assert!(
        err.contains(&format!(
            "replay: nv-stxctl ... bucket plugin-bindings config set --namespace {NS} --bucket-id {BK} {BD} --file {} \
             --if-match 3 --idempotency-key {k}",
            pf.display()
        )),
        "{err}"
    );
    // DENY: the concealed not-found
    let (code, _, err, _, _) = run_pb(&pb(&["show", BD]), json_response(404, NOT_FOUND));
    assert_eq!(code, 5, "{err}");
    let _ = std::fs::remove_dir_all(d);
}

/// S2.19 slice 15, DENY: a create or config file over its row's bound, or one that cannot be read, exits 2 before any
/// connection (the listener accepts nothing). ALLOW, paired: a file of exactly the bound is not refused locally.
#[test]
fn s219_slice15_an_oversize_or_unreadable_file_is_refused_before_any_connection() {
    let d = tmp("pb-big");
    let (_, ca) = card(&d);
    let tok = token_file(&d);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let ep = format!(
        "https://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    );
    let (cf, pf) = (d.join("b.json"), d.join("c.json"));
    let missing = d.join("absent.json");
    std::fs::write(&cf, vec![b' '; crate::remote::PB_CREATE_MAX_BYTES + 1]).unwrap();
    std::fs::write(&pf, vec![b' '; crate::remote::PB_CONFIG_MAX_BYTES + 1]).unwrap();
    let run = |w: &[&str]| {
        let mut argv = vec![
            "--authority",
            "cluster",
            "--endpoint",
            &ep,
            "--ca-file",
            ca.to_str().unwrap(),
            "--token-file",
            tok.to_str().unwrap(),
        ];
        argv.extend_from_slice(w);
        let Ok(Invocation::Remote(r)) = profile::parse(&argv, &no_env) else {
            panic!("{argv:?} did not parse");
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_with(&r, &|_| true, &mut out, &mut err);
        (code, String::from_utf8(err).unwrap())
    };
    for (w, want) in [
        (
            pb(&["create", "--file", cf.to_str().unwrap()]),
            "the plugin binding create route takes at most 8192",
        ),
        (
            pb(&[
                "config",
                "set",
                BD,
                "--file",
                pf.to_str().unwrap(),
                "--if-match",
                "2",
            ]),
            "the plugin binding config route takes at most 32768",
        ),
        (
            pb(&["create", "--file", missing.to_str().unwrap()]),
            "cannot read",
        ),
        (
            pb(&[
                "config",
                "set",
                BD,
                "--file",
                missing.to_str().unwrap(),
                "--if-match",
                "2",
            ]),
            "cannot read",
        ),
    ] {
        let (code, err) = run(&w);
        assert_eq!(code, crate::remote::EXIT_USAGE, "{w:?}: {err}");
        assert!(err.contains(want), "{w:?}: {err}");
        match listener.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("{w:?}: the listener saw a connection: {other:?}"),
        }
    }
    // ALLOW: exactly the bound passes the local check (it is sent; the fixture answers)
    std::fs::write(&cf, vec![b' '; crate::remote::PB_CREATE_MAX_BYTES]).unwrap();
    let (code, _, err, _, sent) = run_pb(
        &pb(&["create", "--file", cf.to_str().unwrap()]),
        json_response(201, "{}"),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(sent.len(), crate::remote::PB_CREATE_MAX_BYTES);
    let _ = std::fs::remove_dir_all(d);
}

/// The bounds the binding verbs hold their bodies to are the registry rows' own (`route::ROUTES`, an independent
/// source): the create file's and the config file's constants, the disable body's largest form within its row's 256,
/// and the enable row takes no body (none is sent).
#[test]
fn s219_slice15_the_max_bytes_are_the_rows() {
    let json = |n: usize| BodyKind::Json {
        max_bytes: u32::try_from(n).unwrap(),
    };
    assert_eq!(
        row("namespaces.buckets.plugin_bindings.create").body,
        json(crate::remote::PB_CREATE_MAX_BYTES)
    );
    assert_eq!(
        row("namespaces.buckets.plugin_bindings.config.update").body,
        json(crate::remote::PB_CONFIG_MAX_BYTES)
    );
    let BodyKind::Json { max_bytes } = row("namespaces.buckets.plugin_bindings.disable").body
    else {
        panic!("the disable row takes no JSON body");
    };
    for t in ["drain", "cancel"] {
        let c = parse_argv(&node_argv(&pb(&["disable", BD, "--teardown", t])))
            .unwrap()
            .command;
        let (_, _, _, body, _) = crate::remote::installation_request(&c).unwrap();
        let n = body.unwrap().len();
        assert!(
            n <= usize::try_from(max_bytes).unwrap(),
            "{t}: {n} > {max_bytes}"
        );
    }
    assert_eq!(
        row("namespaces.buckets.plugin_bindings.enable").body,
        BodyKind::None
    );
}
