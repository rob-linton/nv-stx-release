//! S2.14 slice 2: `--authority cluster`, through the whole profile path against a test double of `agent.mgmt.cluster`
//! (the node's own `mgmt` chain, `remote::tests::card`, as the agent serves it until SEAM-13 OD-ID-23). Every token and
//! password here is an obvious fake.

use super::*;

/// The cluster session's access token.
const CLUSTER_ACCESS: &str = "nvx1a_clusterfake";
/// The node session's access token, in the node profile's file.
const NODE_ACCESS: &str = "nvx1a_nodefake";
const TENANT: &str = "tn_00000000000000000000000001";
/// The cluster login's session, as `cluster_login.rs` shapes it: cluster issuer and audience, access only.
const CLUSTER_SESSION: &str = r#"{"session_id":"cr_00000000000000000000000004","principal":{"principal_id":"pr_00000000000000000000000005","login":"root"},"issuer":"nv-stx-cluster:cl_00000000000000000000000006","audience":"nv-stx-mgmt:cluster:cl_00000000000000000000000006","mechanism":"local","assurance":["password"],"created_at":"2026-11-16T00:00:00.000Z","access_expires_at":"2026-11-16T00:15:00.000Z","refresh_expires_at":"2026-11-16T08:00:00.000Z","policy_generation":0,"restricted_host_maintenance":false}"#;
const FORBIDDEN: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"Denied.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
const USAGE_VIEW: &str = r#"{"tenant_id":"tn_00000000000000000000000001","usage":[]}"#;

/// The cluster's 201: an access token and no refresh token (S1.18, ruling Q6).
fn cluster_login_ok() -> String {
    format!(r#"{{"access_token":"{CLUSTER_ACCESS}","session":{CLUSTER_SESSION}}}"#)
}

/// Two profiles under one node's MK: `lab` (node authority, on `node_port`) and `clu` (cluster authority, on
/// `cluster_port`), no default.
fn profiles(d: &Path, node_port: u16, cluster_port: u16, ca: &Path) {
    let dir = d.join("config/nv-stxctl");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        format!(
            "version = 1\n\n[profiles.lab]\nauthority = \"node\"\nendpoint = \"https://127.0.0.1:{node_port}\"\n\
             ca_file = \"{ca}\"\n\n[profiles.clu]\nauthority = \"cluster\"\n\
             endpoint = \"https://127.0.0.1:{cluster_port}\"\nca_file = \"{ca}\"\n",
            ca = ca.display()
        ),
    )
    .unwrap();
}

fn token_named(d: &Path, name: &str) -> PathBuf {
    crate::profile::token_path(&xdg(d), name).unwrap()
}

/// `token` written as profile `name`'s 0600 token file.
fn put_token(d: &Path, name: &str, token: &str) -> PathBuf {
    let t = token_named(d, name);
    let dir = t.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, Permissions::from_mode(0o700)).unwrap();
    file(&t, format!("{token}\n").as_bytes(), 0o600)
}

fn owned_argv<'a>(head: &[&'a str], tail: &'a [String]) -> Vec<&'a str> {
    head.iter()
        .copied()
        .chain(tail.iter().map(String::as_str))
        .collect()
}

/// ALLOW (authn): `--profile clu login` against the cluster double writes the cluster's access token to `clu.token`
/// (0600, the only file, no refresh token anywhere); then `api call tenants.usage.get <tenant>` sends exactly that
/// token as the bearer and prints the 200 body, and `api call tenants.limits.update <tenant> --file --if-match
/// --idempotency-key` sends `PATCH /v1/tenants/<tenant>/limits` with that token, `If-Match`, the caller's key and the
/// 0600 file's exact bytes.
#[test]
fn s214_cluster_login_writes_the_token_and_the_cluster_rows_send_it() {
    let d = tmp("s214allow");
    let (cfg, ca) = card(&d);
    let (node_l, node_port) = silent();
    let (port, rx) = serve(
        cfg,
        vec![
            Answer::Reply(201, cluster_login_ok()),
            Answer::Reply(200, USAGE_VIEW.to_owned()),
            Answer::Reply(200, "{}".to_owned()),
        ],
    );
    profiles(&d, node_port, port, &ca);
    let pw = password_file(&d);

    // login at cluster authority: the password from the 0600 file, the token to the cluster profile's file
    let login = login_argv(&pw);
    let (code, out, err) = cli(
        &owned_argv(&["--profile", "clu"], &login),
        &d,
        &process_owns,
    );
    assert_eq!(code, 0, "{err}");
    no_token(&out, &err);
    assert!(!out.contains("clusterfake") && !err.contains("clusterfake"));
    let tok = token_named(&d, "clu");
    assert!(
        err.contains(&format!("logged in; token written to {}", tok.display())),
        "{err}"
    );
    assert!(err.contains("cluster endpoint on node nd_"), "{err}");
    assert!(
        out.contains("AUDIENCE  nv-stx-mgmt:cluster:cl_00000000000000000000000006"),
        "{out}"
    );
    assert_eq!(
        std::fs::read(&tok).unwrap(),
        format!("{CLUSTER_ACCESS}\n").as_bytes()
    );
    assert_eq!(mode(&tok), 0o600);
    assert_eq!(entries(tok.parent().unwrap()), ["clu.token"]);
    let (head, body) = next(&rx);
    assert!(
        head.starts_with("POST /v1/auth/sessions HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        !head.to_ascii_lowercase().contains("authorization"),
        "{head}"
    );
    let sent: LoginRequest = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (
            sent.mechanism.as_str(),
            sent.username.as_str(),
            sent.password.expose()
        ),
        ("local", "admin", PASSWORD)
    );

    // a usage read with that token
    let (code, out, err) = cli(
        &[
            "--profile",
            "clu",
            "--output",
            "json",
            "api",
            "call",
            "tenants.usage.get",
            TENANT,
        ],
        &d,
        &process_owns,
    );
    assert_eq!((code, out.as_str()), (0, USAGE_VIEW), "{err}");
    assert!(!err.contains("clusterfake"), "{err}");
    let (head, body) = next(&rx);
    assert!(
        head.starts_with(&format!("GET /v1/tenants/{TENANT}/usage HTTP/1.1\r\n")),
        "{head}"
    );
    assert!(
        head.contains(&format!("\r\nAuthorization: Bearer {CLUSTER_ACCESS}\r\n")),
        "{head}"
    );
    assert!(body.is_empty());

    // a limits update: PATCH, the exact body, If-Match and the caller's key
    let doc = br#"{"limits":{"storage_bytes":{"hard":1099511627776}}}"#;
    let lim = file(&d.join("limits.json"), doc, 0o600);
    let key = "s214-limits-key-00000001";
    let lim_s = lim.display().to_string();
    let (code, _out, err) = cli(
        &[
            "--profile",
            "clu",
            "api",
            "call",
            "tenants.limits.update",
            TENANT,
            "--file",
            &lim_s,
            "--if-match",
            "4",
            "--idempotency-key",
            key,
        ],
        &d,
        &process_owns,
    );
    assert_eq!(code, 0, "{err}");
    let (head, body) = next(&rx);
    assert!(
        head.starts_with(&format!("PATCH /v1/tenants/{TENANT}/limits HTTP/1.1\r\n")),
        "{head}"
    );
    assert!(
        head.contains(&format!("\r\nAuthorization: Bearer {CLUSTER_ACCESS}\r\n")),
        "{head}"
    );
    assert!(head.contains("\r\nIf-Match: \"4\"\r\n"), "{head}");
    assert!(
        head.contains(&format!("\r\nIdempotency-Key: {key}\r\n")),
        "{head}"
    );
    assert!(
        head.contains("\r\nContent-Type: application/json\r\n"),
        "{head}"
    );
    assert_eq!(body, doc, "the file's exact bytes");
    // the node endpoint saw nothing
    no_connection(&node_l);
    let _ = std::fs::remove_dir_all(d);
}

/// DENY (usage, nothing sent): a node-only row at cluster authority (by profile, and by `--authority cluster` with
/// explicit flags); a cluster row at node authority; a node verb and `logout` at cluster authority (the cluster listener
/// serves no logout; the token file is kept); the node profile with `--authority cluster`; and a cluster profile with
/// no token file of its own exits 3 (`unauthenticated`) unsent, never falling back to the node profile's token. Neither
/// endpoint sees a connection.
#[test]
fn s214_cluster_wrong_authority_rows_and_verbs_are_refused_unsent() {
    let d = tmp("s214deny");
    let (_cfg, ca) = card(&d);
    let (node_l, node_port) = silent();
    let (cluster_l, cluster_port) = silent();
    profiles(&d, node_port, cluster_port, &ca);
    put_token(&d, "lab", NODE_ACCESS);
    let ca_s = ca.display().to_string();
    let ep = format!("https://127.0.0.1:{cluster_port}");
    let tok_c = d.join("explicit.token");
    file(&tok_c, format!("{CLUSTER_ACCESS}\n").as_bytes(), 0o600);
    let tok_c_s = tok_c.display().to_string();

    // a cluster profile without its own token: unauthenticated, unsent, and the node token is not borrowed
    let (code, out, err) = cli(
        &[
            "--profile",
            "clu",
            "api",
            "call",
            "tenants.usage.get",
            TENANT,
        ],
        &d,
        &process_owns,
    );
    assert_eq!(code, 3, "{err}");
    assert!(
        err.contains("clu.token") && err.contains("no session"),
        "{err}"
    );
    assert!(!out.contains("nodefake") && !err.contains("nodefake"));
    no_connection(&cluster_l);
    no_connection(&node_l);

    put_token(&d, "clu", CLUSTER_ACCESS);
    let cases: [(&[&str], &str); 7] = [
        (
            &[
                "--profile",
                "clu",
                "api",
                "call",
                "system.nodes.get",
                "nd_7",
            ],
            "is served at node authority, not at --authority cluster",
        ),
        (
            &[
                "--authority",
                "cluster",
                "--endpoint",
                &ep,
                "--ca-file",
                &ca_s,
                "--token-file",
                &tok_c_s,
                "api",
                "call",
                "system.trust.get",
            ],
            "is served at node authority, not at --authority cluster",
        ),
        (
            &[
                "--profile",
                "lab",
                "api",
                "call",
                "tenants.usage.get",
                TENANT,
            ],
            "is a cluster-authority route: use --authority cluster",
        ),
        (
            &[
                "--profile",
                "lab",
                "api",
                "call",
                "tenants.limits.get",
                TENANT,
            ],
            "is a cluster-authority route: use --authority cluster",
        ),
        (
            &["--profile", "clu", "health", "show"],
            "at --authority cluster this build serves",
        ),
        (
            &["--profile", "clu", "logout"],
            "logout is not served at --authority cluster",
        ),
        (
            &[
                "--profile",
                "lab",
                "--authority",
                "cluster",
                "api",
                "call",
                "tenants.usage.get",
                TENANT,
            ],
            "--authority cluster does not match profile lab's authority node",
        ),
    ];
    for (argv, needle) in cases {
        let (code, out, err) = cli(argv, &d, &process_owns);
        assert_eq!(code, EXIT_USAGE, "{argv:?}: {err}");
        assert!(err.contains(needle), "{argv:?}: {err}");
        assert!(out.is_empty(), "{argv:?}: {out}");
        for t in ["nodefake", "clusterfake"] {
            assert!(!err.contains(t), "{argv:?}: {err}");
        }
        no_connection(&cluster_l);
        no_connection(&node_l);
    }
    // the refused logout kept the cluster token file
    assert_eq!(
        std::fs::read(token_named(&d, "clu")).unwrap(),
        format!("{CLUSTER_ACCESS}\n").as_bytes()
    );
    let _ = std::fs::remove_dir_all(d);
}

/// DENY (authn): each profile's token goes only to its own endpoint. With both token files present, the cluster call
/// carries the cluster token and never the node's, and the node call the node token and never the cluster's; the
/// cluster's 403 problem exits by its kind, never 0, and prints the problem; an explicit `--endpoint` on the cluster
/// profile (another target) carries no token at all.
#[test]
fn s214_cluster_tokens_stay_with_their_authority_and_a_403_exits_by_its_kind() {
    let d = tmp("s214tok");
    let (cfg, ca) = card(&d);
    let (cluster_port, cluster_rx) = serve(
        Arc::clone(&cfg),
        vec![Answer::Reply(403, FORBIDDEN.to_owned())],
    );
    let (node_port, node_rx) = serve(
        Arc::clone(&cfg),
        vec![Answer::Reply(200, r#"{"status":"pass"}"#.to_owned())],
    );
    let (other_port, other_rx) = serve(cfg, vec![Answer::Reply(200, USAGE_VIEW.to_owned())]);
    profiles(&d, node_port, cluster_port, &ca);
    put_token(&d, "lab", NODE_ACCESS);
    put_token(&d, "clu", CLUSTER_ACCESS);

    let (code, out, err) = cli(
        &[
            "--profile",
            "clu",
            "api",
            "call",
            "tenants.usage.get",
            TENANT,
        ],
        &d,
        &process_owns,
    );
    assert_eq!(code, problem_exit(FORBIDDEN.as_bytes()), "{err}");
    assert_ne!(code, 0);
    assert!(
        out.contains("AUZ_DENIED") && err.contains("HTTP 403"),
        "{out}{err}"
    );
    let (head, _) = next(&cluster_rx);
    assert!(
        head.contains(&format!("\r\nAuthorization: Bearer {CLUSTER_ACCESS}\r\n")),
        "{head}"
    );
    assert!(!head.contains(NODE_ACCESS), "{head}");

    let (code, _out, err) = cli(&["--profile", "lab", "health", "show"], &d, &process_owns);
    assert_eq!(code, 0, "{err}");
    let (head, _) = next(&node_rx);
    assert!(
        head.contains(&format!("\r\nAuthorization: Bearer {NODE_ACCESS}\r\n")),
        "{head}"
    );
    assert!(!head.contains(CLUSTER_ACCESS), "{head}");

    let other = format!("https://127.0.0.1:{other_port}");
    let (code, _out, err) = cli(
        &[
            "--profile",
            "clu",
            "--endpoint",
            &other,
            "api",
            "call",
            "tenants.usage.get",
            TENANT,
        ],
        &d,
        &process_owns,
    );
    assert_eq!(code, 0, "{err}");
    let (head, _) = next(&other_rx);
    assert!(
        !head.to_ascii_lowercase().contains("authorization"),
        "a retargeted call carries no profile token: {head}"
    );
    let _ = std::fs::remove_dir_all(d);
}

/// DENY (authn): the cluster's 401 `AUZ_LOGIN_FAILED` exits 3 and writes no token file; a 201 whose token cannot be
/// written (the directory turned group-writable meanwhile) exits 1, writes nothing and sends no logout (the cluster
/// listener serves none), saying the session stays live until it expires.
#[test]
fn s214_cluster_a_failed_login_writes_no_token_file() {
    let d = tmp("s214fail");
    let (cfg, ca) = card(&d);
    let (node_l, node_port) = silent();
    let tok = token_named(&d, "clu");
    let dir = tok.parent().unwrap().to_path_buf();
    let loosen = dir.clone();
    let (port, rx) = serve(
        cfg,
        vec![
            Answer::Reply(401, UNAUTHENTICATED.to_owned()),
            Answer::ReplyAfter(
                201,
                cluster_login_ok(),
                Box::new(move || {
                    std::fs::set_permissions(&loosen, Permissions::from_mode(0o770)).unwrap();
                }),
            ),
            // a logout the client must not send would be answered here, and seen on `rx`
            Answer::Reply(204, String::new()),
        ],
    );
    profiles(&d, node_port, port, &ca);
    let pw = password_file(&d);
    let login = login_argv(&pw);
    let argv = owned_argv(&["--profile", "clu"], &login);

    let (code, out, err) = cli(&argv, &d, &process_owns);
    assert_eq!(code, 3, "{err}");
    assert!(
        out.contains("AUZ_LOGIN_FAILED") && err.contains("HTTP 401"),
        "{out}{err}"
    );
    no_token(&out, &err);
    assert!(!tok.exists(), "a refused cluster login writes no token");
    let _ = next(&rx);

    let (code, out, err) = cli(&argv, &d, &process_owns);
    assert_eq!(code, EXIT_INTERNAL, "{err}");
    assert!(
        err.contains("serves no logout: the session stays live until it expires"),
        "{err}"
    );
    assert!(!out.contains("clusterfake") && !err.contains("clusterfake"));
    assert!(!tok.exists(), "no token written");
    assert!(entries(&dir).is_empty(), "no temporary file left");
    let (login, _) = next(&rx);
    assert!(login.starts_with("POST /v1/auth/sessions "), "{login}");
    assert!(
        rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "no logout is sent to the cluster endpoint"
    );
    no_connection(&node_l);
    let _ = std::fs::remove_dir_all(d);
}
