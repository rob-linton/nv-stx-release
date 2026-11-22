//! S2.19 slice 14: `tenant|namespace|user limits show|set` at cluster authority. A child of `racks::tests` (declared
//! there with a `path` attribute) so it shares that module's pinned TLS fixture and helpers. Every token here is an
//! obvious fake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use nv_stx_mgmt_api::route::{self, BodyKind, IdempotencyRule, Method, RevisionRule};
use rustls::{ServerConfig, ServerConnection};

use super::{
    NS, TOKEN, agent_revision_of, card, json_response, no_env, node_argv, tmp, token_file,
};
use crate::profile::{self, Invocation};
use crate::remote::{
    Command, EXIT_USAGE, Inventory, LIMITS_MAX_BYTES, LimitsScope, get_target,
    installation_request, parse_argv, run_with,
};

const TN: &str = "tn_00000000000000000000000001";
const PR: &str = "pr_0000000000000000000000000z";
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";

/// The three update rows, each with a `set` as typed (less --file) and the revision it sends.
fn sets() -> [(&'static str, Vec<&'static str>, u64); 3] {
    [
        (
            "tenants.limits.update",
            vec!["tenant", "limits", "set", "--tenant", TN],
            2,
        ),
        (
            "namespaces.limits.update",
            vec!["namespace", "limits", "set", "--namespace", NS],
            7,
        ),
        (
            "tenants.users.limits.update",
            vec!["user", "limits", "set", "--tenant", TN, "--user", PR],
            1,
        ),
    ]
}

/// The three read rows, each with its `show` as typed.
fn shows() -> [(&'static str, Vec<&'static str>); 3] {
    [
        (
            "tenants.limits.get",
            vec!["tenant", "limits", "show", "--tenant", TN],
        ),
        (
            "namespaces.limits.get",
            vec!["namespace", "limits", "show", "--namespace", NS],
        ),
        (
            "tenants.users.limits.get",
            vec!["user", "limits", "show", "--tenant", TN, "--user", PR],
        ),
    ]
}

fn op(m: &str, p: &str) -> &'static str {
    route::resolve(m, p)
        .map(|(row, _)| row.operation.0)
        .unwrap_or("unresolved")
}

fn row(operation: &str) -> &'static route::RouteSpec {
    route::ROUTES
        .iter()
        .find(|r| r.operation.0 == operation)
        .unwrap()
}

/// S2.19 slice 14, ALLOW: the six limits verbs parse to their commands, and each builds exactly its request, each
/// resolving to its registry row (the independent oracle: the route table, not this crate's paths). A show is one
/// `GET` of the scope's `/limits` path. A set is a `PATCH` of the same path, under the caller's key or none, with
/// `If-Match: "r<n>"`: the update rows are `IfMatchRequired` and `Idempotency-Key` `Required`, and the agent's own
/// reading of the tag (`cluster_dispatch.rs` `revision_of`) gives back exactly n (its body is the file's, read at run:
/// `s219_slice14_the_limits_verbs_run_over_tls_and_send_the_files_exact_bytes`).
#[test]
fn s219_slice14_the_limits_verbs_parse_and_build_their_requests() {
    let parse = |w: &[&str]| parse_argv(&node_argv(w)).map(|r| r.command);
    for (operation, w) in shows() {
        let c = parse(&w).unwrap();
        let Command::Inventory(Inventory::Limits(scope)) = &c else {
            panic!("{w:?}: {c:?}");
        };
        let target = get_target(&c).unwrap();
        assert_eq!(target, scope.path());
        assert_eq!(op("GET", &target), operation, "{w:?}");
        assert_eq!(row(operation).method, Method::Get);
    }
    assert_eq!(
        parse(&shows()[2].1).unwrap(),
        Command::Inventory(Inventory::Limits(LimitsScope::User {
            tenant: TN.to_owned(),
            user: PR.to_owned(),
        }))
    );
    for (operation, w, n) in sets() {
        let rev = n.to_string();
        let mut typed = w.clone();
        typed.extend_from_slice(&["--file", "/l.json", "--if-match", &rev]);
        let mut keyed = typed.clone();
        keyed.extend_from_slice(&["--idempotency-key", KEY]);
        let c = parse(&keyed).unwrap();
        let Command::LimitsSet {
            scope,
            file,
            if_match,
            key,
        } = &c
        else {
            panic!("{keyed:?}: {c:?}");
        };
        assert_eq!(
            (file, *if_match, key.as_deref()),
            (&PathBuf::from("/l.json"), n, Some(KEY))
        );
        // without the key, one is generated at run
        let Command::LimitsSet { key: None, .. } = parse(&typed).unwrap() else {
            panic!("{typed:?}");
        };
        let (m, p, im, b, replay) = installation_request(&c).unwrap();
        assert_eq!((m, p.clone(), b), (Method::Patch, scope.path(), None));
        assert_eq!(op(m.as_str(), &p), operation, "{keyed:?}");
        let r = row(operation);
        assert_eq!(
            (r.revision, r.idempotency),
            (RevisionRule::IfMatchRequired, IdempotencyRule::Required),
            "{operation}"
        );
        let tag = im.unwrap();
        assert_eq!(tag, format!("\"r{n}\""));
        assert_eq!(
            agent_revision_of(&tag),
            Some(n),
            "the agent cannot read If-Match {tag} (it answers 412)"
        );
        assert_eq!(
            replay,
            format!("{} --file /l.json --if-match {n}", w.join(" "))
        );
    }
    assert_eq!(
        parse(&[
            "namespace",
            "limits",
            "set",
            "--namespace",
            NS,
            "--file",
            "/l.json",
            "--if-match",
            "3",
        ])
        .unwrap(),
        Command::LimitsSet {
            scope: LimitsScope::Namespace {
                namespace: NS.to_owned()
            },
            file: PathBuf::from("/l.json"),
            if_match: 3,
            key: None,
        }
    );
}

/// S2.19 slice 14, DENY, nothing built: a missing or malformed ID (path-shaped and other-kind ones included), a missing
/// --file or --if-match, a revision the agent would not read as `"r<n>"` with n at least 1 (`r2`, `0`, `02`, `"r2"`,
/// `lim-1`, `-1`), an invalid key, each verb's ID options on another limits verb, and --file, --if-match and the key on
/// a show (or on another verb).
#[test]
fn s219_slice14_the_limits_verbs_refuse_bad_ids_missing_options_and_foreign_options() {
    let parse = |w: &[&str]| parse_argv(&node_argv(w)).map(|r| r.command);
    let with = |w: &[&str], extra: &[&str]| {
        let mut v = w.to_vec();
        v.extend_from_slice(extra);
        parse(&v)
    };
    let f = ["--file", "/l.json", "--if-match", "2"];
    let bad_ids: [&[&str]; 14] = [
        &["tenant", "limits", "show", "--tenant", "tn_nope"],
        &[
            "tenant",
            "limits",
            "show",
            "--tenant",
            "tn_00000000000000000000000001/x",
        ],
        &["tenant", "limits", "show", "--tenant", NS],
        &["tenant", "limits", "show"],
        &["namespace", "limits", "show", "--namespace", "ns_nope"],
        &[
            "namespace",
            "limits",
            "show",
            "--namespace",
            "ns_00000000000000000000000001/..",
        ],
        &["namespace", "limits", "show", "--namespace", TN],
        &["namespace", "limits", "show"],
        &[
            "user", "limits", "show", "--tenant", TN, "--user", "pr_nope",
        ],
        &["user", "limits", "show", "--tenant", TN, "--user", TN],
        &["user", "limits", "show", "--tenant", TN],
        &["user", "limits", "show", "--user", PR],
        &[
            "user", "limits", "show", "--tenant", "tn_nope", "--user", PR,
        ],
        &["tenant", "limits", "list", "--tenant", TN],
    ];
    for w in bad_ids {
        assert!(parse(w).is_err(), "{w:?}");
    }
    for (_, w, _) in sets() {
        // the same ID refusals on the set
        let mut broken = w.clone();
        let last = broken.len() - 1;
        broken[last] = "xx_nope";
        assert!(with(&broken, &f).is_err(), "{broken:?}");
        // a missing --file or --if-match
        let e = with(&w, &["--if-match", "2"]).unwrap_err();
        assert!(
            e.contains("needs --file <limits.json> and --if-match <revision>"),
            "{e}"
        );
        assert!(with(&w, &["--file", "/l.json"]).is_err(), "{w:?}");
        for g in ["r2", "0", "02", "\"r2\"", "lim-1", "-1", "2x", ""] {
            assert!(
                with(&w, &["--file", "/l.json", "--if-match", g]).is_err(),
                "{w:?} --if-match {g}"
            );
        }
        assert!(
            with(
                &w,
                &[
                    "--file",
                    "/l.json",
                    "--if-match",
                    "2",
                    "--idempotency-key",
                    "short"
                ]
            )
            .is_err(),
            "{w:?}"
        );
        assert!(
            with(
                &w,
                &[
                    "--file",
                    "/l.json",
                    "--if-match",
                    "2",
                    "--bucket-id",
                    "bk_00000000000000000000000001"
                ]
            )
            .is_err()
        );
    }
    // option ownership: another scope's ID option, and a set's options on a show or another verb
    let foreign: [&[&str]; 12] = [
        &[
            "tenant",
            "limits",
            "show",
            "--tenant",
            TN,
            "--namespace",
            NS,
        ],
        &["tenant", "limits", "show", "--tenant", TN, "--user", PR],
        &[
            "namespace",
            "limits",
            "show",
            "--namespace",
            NS,
            "--tenant",
            TN,
        ],
        &[
            "namespace",
            "limits",
            "show",
            "--namespace",
            NS,
            "--user",
            PR,
        ],
        &[
            "user",
            "limits",
            "show",
            "--tenant",
            TN,
            "--user",
            PR,
            "--namespace",
            NS,
        ],
        &[
            "tenant",
            "limits",
            "set",
            "--tenant",
            TN,
            "--user",
            PR,
            "--file",
            "/l.json",
            "--if-match",
            "2",
        ],
        &[
            "namespace",
            "limits",
            "set",
            "--namespace",
            NS,
            "--tenant",
            TN,
            "--file",
            "/l.json",
            "--if-match",
            "2",
        ],
        &[
            "tenant", "limits", "show", "--tenant", TN, "--file", "/l.json",
        ],
        &[
            "namespace",
            "limits",
            "show",
            "--namespace",
            NS,
            "--if-match",
            "2",
        ],
        &[
            "user",
            "limits",
            "show",
            "--tenant",
            TN,
            "--user",
            PR,
            "--idempotency-key",
            KEY,
        ],
        &["tenant", "show", "--tenant", TN, "--if-match", "2"],
        &["metrics", "--namespace", NS, "--user", PR],
    ];
    for w in foreign {
        assert!(parse(w).is_err(), "{w:?}");
    }
    let e = parse(&["tenant", "limits", "show", "--tenant", TN, "--user", PR]).unwrap_err();
    assert!(
        e.contains("--user does not belong to `tenant limits show`"),
        "{e}"
    );
}

/// S2.19 slice 14 (SEAM-17 INV-MGT-03), DENY: each of the six limits verbs at node authority is refused before any
/// connection, and nothing is sent: run through the whole CLI against a listener that never sees a connection.
#[test]
fn s219_slice14_deny_the_limits_verbs_at_node_authority_send_nothing() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    let all: Vec<Vec<&str>> = shows()
        .into_iter()
        .map(|(_, w)| w)
        .chain(sets().into_iter().map(|(_, mut w, _)| {
            w.extend_from_slice(&["--file", "/l.json", "--if-match", "2"]);
            w
        }))
        .collect();
    assert_eq!(all.len(), 6);
    for w in &all {
        let e = profile::parse(&node_argv(w), &no_env).err().unwrap();
        assert!(e.contains("is a cluster-authority route"), "{w:?}: {e}");
        let mut argv = vec!["--endpoint", ep.as_str(), "--ca-file", "/c"];
        argv.extend_from_slice(w);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = crate::run_cli(Some(&argv), &no_env, &mut out, &mut err);
        assert_eq!(code, EXIT_USAGE, "{w:?}: {}", String::from_utf8_lossy(&err));
        assert_eq!(
            l.accept().err().map(|e| e.kind()),
            Some(std::io::ErrorKind::WouldBlock),
            "{w:?} connected"
        );
    }
}

/// S2.19 slice 14, ALLOW: each of the six limits verbs parses to a remote invocation at `--authority cluster`.
#[test]
fn s219_slice14_allow_the_limits_verbs_at_cluster_authority() {
    let mut n = 0;
    for w in shows()
        .into_iter()
        .map(|(_, w)| w)
        .chain(sets().into_iter().map(|(_, mut w, _)| {
            w.extend_from_slice(&["--file", "/l.json", "--if-match", "2"]);
            w
        }))
    {
        let mut v = node_argv(&["--authority", "cluster"]);
        v.extend_from_slice(&w);
        assert!(
            matches!(profile::parse(&v, &no_env), Ok(Invocation::Remote(_))),
            "{w:?}: {:?}",
            profile::parse(&v, &no_env).err()
        );
        n += 1;
    }
    assert_eq!(n, 6);
}

/// Serves one connection: keeps the request head and its `Content-Length` body, writes `response` whole, closes.
fn serve_with_body(
    cfg: Arc<ServerConfig>,
    response: Vec<u8>,
) -> (u16, Receiver<(String, Vec<u8>)>) {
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
            .map_or(0, |v| v.trim().parse::<usize>().unwrap());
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
/// stderr, and the request head and body sent.
fn run_cluster(words: &[&str], response: Vec<u8>) -> (u8, String, String, String, Vec<u8>) {
    run_cluster_output("json", words, response)
}

/// [`run_cluster`] under `--output <output>` (S2.19: the usage verbs' tests run it under `table` too).
pub(super) fn run_cluster_output(
    output: &str,
    words: &[&str],
    response: Vec<u8>,
) -> (u8, String, String, String, Vec<u8>) {
    let d = tmp("limits");
    let (cfg, ca) = card(&d);
    let tok = token_file(&d);
    let (port, rx) = serve_with_body(cfg, response);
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
        output,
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

/// S2.19 slice 14, end to end over the pinned TLS fixture at cluster authority. ALLOW: each show sends one `GET` of its
/// scope's `/limits` path with the bearer in the Authorization header only, and prints the 200 body (exit 0). Each set
/// sends one `PATCH` of the same path with the file's exact bytes (its length and its content), `If-Match: "r<n>"`
/// the agent reads as n, and the caller's `Idempotency-Key` (or a generated one). DENY: a 403 exits 4, a stale
/// revision's 412 exits 6 and names the key that replays it; a file over the rows' bound, or an unreadable one, exits 2
/// before any connection.
#[test]
fn s219_slice14_the_limits_verbs_run_over_tls_and_send_the_files_exact_bytes() {
    const VIEW: &str = r#"{"scope":"tenant","configured_generation":"1","enforced_generation":"0","apply_state":"pending","etag":"\"r2\"","dimensions":[]}"#;
    const DENIED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"T\",\"status\":403,\
\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    const STALE: &str = "{\"type\":\"urn:nv-stx:problem:revision_conflict\",\"title\":\"T\",\"status\":412,\
\"code\":\"revision_conflict\",\"detail_code\":\"ERR_REVISION_CONFLICT\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"refresh\"},\"effect\":\"none\"}";
    for (operation, w) in shows() {
        let (code, out, err, head, body) = run_cluster(&w, json_response(200, VIEW));
        assert_eq!(code, 0, "{w:?}: {err}");
        assert_eq!(out.trim_end(), VIEW);
        let line = head.lines().next().unwrap();
        let path = line
            .strip_prefix("GET ")
            .and_then(|l| l.strip_suffix(" HTTP/1.1"))
            .unwrap_or_else(|| panic!("{line}"));
        assert_eq!(op("GET", path), operation);
        assert!(!line.contains(TOKEN), "a credential in the URL: {line}");
        assert!(
            head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")),
            "{head}"
        );
        assert!(!head.contains("If-Match"), "{head}");
        assert!(body.is_empty());
    }
    let d = tmp("limits-file");
    let f = d.join("l.json");
    let docs: [&[u8]; 3] = [
        br#"{"set":[{"dimension":"storage.bytes","ceiling":{"mode":"max","value":"1099511627776"},"guaranteed":"0","burst":{"mode":"none"}}]}"#,
        b"{\"unset\":[\"storage.bytes\"]}\n",
        br#"{"namespaces":[{"namespace_id":"ns_00000000000000000000000001","limits":{"set":[]}}]}"#,
    ];
    for ((operation, w, n), doc) in sets().into_iter().zip(docs) {
        std::fs::write(&f, doc).unwrap();
        let rev = n.to_string();
        let mut v = w.clone();
        v.extend_from_slice(&[
            "--file",
            f.to_str().unwrap(),
            "--if-match",
            &rev,
            "--idempotency-key",
            KEY,
        ]);
        let (code, _, err, head, body) = run_cluster(&v, json_response(200, "{}"));
        assert_eq!(code, 0, "{v:?}: {err}");
        let line = head.lines().next().unwrap();
        let path = line
            .strip_prefix("PATCH ")
            .and_then(|l| l.strip_suffix(" HTTP/1.1"))
            .unwrap_or_else(|| panic!("{line}"));
        assert_eq!(op("PATCH", path), operation);
        assert_eq!(body, doc, "{operation}: not the file's exact bytes");
        assert!(
            head.contains(&format!("Content-Length: {}\r\n", doc.len())),
            "{head}"
        );
        let tag = head
            .lines()
            .find_map(|l| l.strip_prefix("If-Match: "))
            .unwrap_or_else(|| panic!("no If-Match sent: {head}"));
        assert_eq!(agent_revision_of(tag), Some(n), "If-Match {tag}");
        assert!(
            head.contains(&format!("Idempotency-Key: {KEY}\r\n")),
            "{head}"
        );
        assert!(
            head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")),
            "{head}"
        );
        // without --idempotency-key, a generated key is sent
        let mut unkeyed = w.clone();
        unkeyed.extend_from_slice(&["--file", f.to_str().unwrap(), "--if-match", &rev]);
        let (code, _, err, head, _) = run_cluster(&unkeyed, json_response(200, "{}"));
        assert_eq!(code, 0, "{err}");
        let sent = head
            .lines()
            .find_map(|l| l.strip_prefix("Idempotency-Key: "))
            .unwrap_or_else(|| panic!("no key sent: {head}"));
        assert!(
            nv_stx_mgmt_api::package::idempotency(sent).is_ok(),
            "{sent}"
        );
    }
    // DENY: the server's refusals exit by their kinds; the 412 names the key that replays the change
    let mut user = sets()[2].1.clone();
    user.extend_from_slice(&[
        "--file",
        f.to_str().unwrap(),
        "--if-match",
        "1",
        "--idempotency-key",
        KEY,
    ]);
    let (code, _, err, _, _) = run_cluster(&user, json_response(403, DENIED));
    assert_eq!(code, 4, "{err}");
    let (code, _, err, _, _) = run_cluster(&user, json_response(412, STALE));
    assert_eq!(code, 6, "{err}");
    assert!(err.contains("HTTP 412"), "{err}");
    assert!(
        err.contains(&format!(
            "replay: nv-stxctl ... user limits set --tenant {TN} --user {PR} --file {} --if-match 1 --idempotency-key {KEY}",
            f.display()
        )),
        "{err}"
    );
    // DENY: a file over the route's bound, and a missing one, refused before any connection (nothing listens on port 1)
    std::fs::write(&f, vec![b' '; LIMITS_MAX_BYTES + 1]).unwrap();
    let missing = d.join("absent.json");
    let tok = token_file(&d);
    let (_, ca) = card(&d);
    for (file, says) in [
        (f.as_path(), format!("takes at most {LIMITS_MAX_BYTES}")),
        (missing.as_path(), "cannot read".to_owned()),
    ] {
        for (_, w, _) in sets() {
            let mut argv = vec![
                "--authority",
                "cluster",
                "--endpoint",
                "https://127.0.0.1:1",
                "--ca-file",
                ca.to_str().unwrap(),
                "--token-file",
                tok.to_str().unwrap(),
            ];
            argv.extend_from_slice(&w);
            argv.extend_from_slice(&["--file", file.to_str().unwrap(), "--if-match", "2"]);
            let Ok(Invocation::Remote(r)) = profile::parse(&argv, &no_env) else {
                panic!("{argv:?} did not parse");
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run_with(&r, &|_| true, &mut out, &mut err);
            let err = String::from_utf8(err).unwrap();
            assert_eq!(code, EXIT_USAGE, "{w:?}: {err}");
            assert!(err.contains(&says), "{w:?}: {err}");
        }
    }
    // PRESERVE: a file of exactly the bound is sent whole
    std::fs::write(&f, vec![b' '; LIMITS_MAX_BYTES]).unwrap();
    let mut v = sets()[1].1.clone();
    v.extend_from_slice(&["--file", f.to_str().unwrap(), "--if-match", "2"]);
    let (code, _, err, _, body) = run_cluster(&v, json_response(200, "{}"));
    assert_eq!(code, 0, "{err}");
    assert_eq!(body.len(), LIMITS_MAX_BYTES);
    let _ = std::fs::remove_dir_all(d);
}

/// The routes' own bound is the one the limits sets hold a file to: each of the three update rows' `max_bytes` (the
/// registry, an independent source).
#[test]
fn s219_slice14_the_limits_bound_is_each_rows() {
    for (operation, _, _) in sets() {
        assert_eq!(
            row(operation).body,
            BodyKind::Json {
                max_bytes: u32::try_from(LIMITS_MAX_BYTES).unwrap()
            },
            "{operation}"
        );
    }
}
