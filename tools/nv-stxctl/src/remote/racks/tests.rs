//! `racks snapshot` and `racks watch` (S4.21): argument parsing and the authority gate, the snapshot table from a
//! fixture body and its json passthrough over the real `mgmt` chain of `remote::tests::card`, and the watch against
//! canned event streams (in process) and once over TLS. Every token here is an obvious fake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::ffi::OsString;
use std::io::Read;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::Receiver;

use rustls::{ServerConfig, ServerConnection};

use super::*;
use crate::profile::{self, Invocation};
use crate::remote::tests::card;
use crate::remote::{Command, parse_argv, run_with};

const NS: &str = "ns_00000000000000000000000001";
const TOKEN: &str = "nvx1a_racksfaketoken";

static N: AtomicU32 = AtomicU32::new(0);

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nvstxctl-racks-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

const NOT_FOUND: &str = "{\"type\":\"urn:nv-stx:problem:not_found\",\"title\":\"Not found\",\"status\":404,\
\"code\":\"not_found\",\"detail_code\":\"ERR_NOT_FOUND\",\"detail\":\"Not found.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

const PROVIDER_DOWN: &str = "{\"type\":\"urn:nv-stx:problem:provider_unavailable\",\"title\":\"Provider unavailable\",\
\"status\":503,\"code\":\"provider_unavailable\",\"detail_code\":\"EXT_PROVIDER_UNAVAILABLE\",\"detail\":\"CP-020 is \
not reachable.\",\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"backoff\"},\"effect\":\"none\"}";

/// A snapshot as CP-020 builds it (`ProviderState::racks_snapshot`): a closed view with one missing collector and two
/// edges, one with no derivable rate.
const SNAPSHOT: &str = r#"{"schema":"nvstx.racks.snapshot.v1","scope":{"tenant_id":"tn_00000000000000000000000001","namespace_id":"ns_00000000000000000000000001"},"baseline_epoch":"0102030405060708","cursor":"c1.AAAA","generated_at":null,"clock":{"state":"unavailable"},"retained":{"seconds":3,"from_seq":"5","to_seq":"7"},"topology":{"state":"unavailable","reason":"no_inventory_feed"},"dictionary":{"state":"unavailable","reason":"no_dictionary"},"assignment":{"state":"unavailable","reason":"no_assignment_authority"},"view":{"seq":"7","expected":3,"reporting":2,"missing":["0a0b0c0d0e0f00010203040506070809"],"edges":[{"p":"11111111111111111111111111111111","s":1,"d":2,"c":1,"u":1,"t":0,"b":2,"r":"1000","v":"5000","q":"complete"},{"p":"22222222222222222222222222222222","s":2,"d":1,"c":8,"u":1,"t":0,"b":2,"r":null,"v":"42","q":"reset"}]},"placement":{"state":"unavailable","reason":"no_placement_feed"},"publishers":{"state":"unavailable","reason":"single_publisher_prototype"}}"#;

// ------------------------------------------------------------------------------------------------ parsing

fn node_argv<'a>(words: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec!["--endpoint", "https://h:1", "--ca-file", "/c"];
    v.extend_from_slice(words);
    v
}

/// ALLOW: both verbs parse with a namespace; the watch's bounds default to 10 events and 300 s and take values inside
/// them. DENY: a missing or malformed namespace, a bound out of range or not a whole number, a bare `--count`, the
/// watch's options on another verb and `--tenant` on a racks verb are usage errors.
#[test]
fn the_racks_verbs_parse_and_bound_their_arguments() {
    let parse = |w: &[&str]| parse_argv(&node_argv(w)).map(|r| r.command);
    assert_eq!(
        parse(&["racks", "snapshot", "--namespace", NS]),
        Ok(Command::RacksSnapshot {
            namespace: NS.to_owned()
        })
    );
    assert_eq!(
        parse(&["racks", "watch", "--namespace", NS]),
        Ok(Command::RacksWatch {
            namespace: NS.to_owned(),
            count: DEFAULT_COUNT,
            duration_s: MAX_DURATION_S,
        })
    );
    assert_eq!(
        parse(&[
            "racks",
            "watch",
            "--count",
            "1000",
            "--namespace",
            NS,
            "--duration",
            "1"
        ]),
        Ok(Command::RacksWatch {
            namespace: NS.to_owned(),
            count: 1000,
            duration_s: 1,
        })
    );
    let refused: [(&[&str], &str); 13] = [
        (&["racks", "snapshot"], "needs --namespace"),
        (&["racks", "watch"], "needs --namespace"),
        (
            &[
                "racks",
                "snapshot",
                "--namespace",
                "tn_00000000000000000000000001",
            ],
            "not a namespace ID",
        ),
        (
            &["racks", "snapshot", "--namespace", "../x"],
            "not a namespace ID",
        ),
        (
            &["racks", "watch", "--namespace", NS, "--count", "0"],
            "1..=1000",
        ),
        (
            &["racks", "watch", "--namespace", NS, "--count", "1001"],
            "1..=1000",
        ),
        (
            &["racks", "watch", "--namespace", NS, "--count"],
            "needs a whole number",
        ),
        (
            &["racks", "watch", "--namespace", NS, "--duration", "0"],
            "1..=300",
        ),
        (
            &["racks", "watch", "--namespace", NS, "--duration", "301"],
            "1..=300",
        ),
        (
            &["racks", "watch", "--namespace", NS, "--duration", "+5"],
            "1..=300",
        ),
        (
            &["racks", "snapshot", "--namespace", NS, "--count", "5"],
            "belong to `racks watch` only",
        ),
        (
            &["health", "show", "--duration", "5"],
            "belong to `racks watch` only",
        ),
        (
            &[
                "racks",
                "snapshot",
                "--namespace",
                NS,
                "--tenant",
                "tn_00000000000000000000000001",
            ],
            "--tenant and --namespace",
        ),
    ];
    for (w, needle) in refused {
        let e = parse(w).unwrap_err();
        assert!(e.contains(needle), "{w:?}: {e}");
    }
    // `search --count` stays a bare flag
    assert!(matches!(
        parse(&[
            "search",
            "--tenant",
            "tn_00000000000000000000000001",
            "--namespace",
            NS,
            "--bucket",
            "b",
            "--count"
        ]),
        Ok(Command::Search(s)) if s.want_count
    ));
}

fn no_env(_: &str) -> Option<OsString> {
    None
}

/// ALLOW: at `--authority cluster` the racks verbs, the password login and `api call` of a cluster row parse to remote
/// commands. DENY: the racks verbs at node authority, and every other verb at cluster authority (the key-pair login
/// and `logout` included), are refused before any connection.
#[test]
fn the_racks_verbs_are_served_only_at_cluster_authority() {
    let cluster = |w: &[&str]| {
        let mut v = node_argv(&["--authority", "cluster"]);
        v.extend_from_slice(w);
        profile::parse(&v, &no_env)
    };
    for w in [
        &["racks", "snapshot", "--namespace", NS][..],
        &["racks", "watch", "--namespace", NS, "--count", "3"],
        &[
            "login",
            "--username",
            "admin",
            "--password-file",
            "/var/tmp/nv-stxctl-example.secret",
        ],
        // S4.21 cluster logout: `auth.sessions.delete_current` is served at node and cluster authority
        &["logout"],
        &["api", "call", "namespaces.observability.racks.read", NS],
    ] {
        assert!(
            matches!(cluster(w), Ok(Invocation::Remote(_))),
            "{w:?}: {:?}",
            cluster(w).err()
        );
    }
    for w in [
        &["racks", "snapshot", "--namespace", NS][..],
        &["racks", "watch", "--namespace", NS],
    ] {
        let e = profile::parse(&node_argv(w), &no_env).err().unwrap();
        assert!(e.contains("is a cluster-authority route"), "{w:?}: {e}");
    }
    for w in [
        &["health", "show"][..],
        &["login", "--subject", "s", "--key-file", "/k"],
    ] {
        let e = cluster(w).err().unwrap();
        assert!(
            e.starts_with("authority cluster is not supported by this nv-stxctl build"),
            "{w:?}: {e}"
        );
    }
}

/// S4.21 `api call` at the authority of its registry row (SEAM-17 INV-MGT-03), decided before any connection.
/// - DENY: a node-only row at `--authority cluster` and a cluster-only row at node authority (a cluster-only row with a
///   body and `If-Match` too); the `auth.*` rows at cluster authority as at node authority (`login` and `logout`'s, a
///   token is never printed), `auth.sessions.create` included although its row is served at both.
/// - ALLOW, paired on the same rows' kinds: a cluster-only row at cluster authority, a node-only row at node authority.
#[test]
fn api_call_is_served_only_at_the_authority_of_its_row() {
    const TN: &str = "tn_00000000000000000000000001";
    let at = |authority: &str, w: &[&str]| {
        let mut v = node_argv(&["--authority", authority]);
        v.extend_from_slice(&["api", "call"]);
        v.extend_from_slice(w);
        profile::parse(&v, &no_env)
    };
    // DENY: the other authority's row
    let e = at("cluster", &["system.upgrades.list"]).err().unwrap();
    assert!(
        e.contains(
            "system.upgrades.list is a node-authority route, not served at --authority cluster"
        ),
        "{e}"
    );
    for w in [
        &["tenants.usage.get", TN][..],
        &[
            "namespaces.limits.update",
            NS,
            "--file",
            "/l.json",
            "--if-match",
            "1",
        ],
    ] {
        let e = at("node", w).err().unwrap();
        assert!(
            e.contains("is a cluster-authority route (agent.mgmt.cluster)"),
            "{w:?}: {e}"
        );
    }
    // DENY: the session rows stay `login` and `logout`'s at cluster authority
    for w in [
        &["auth.sessions.create", "--file", "/l.json"][..],
        &["auth.sessions.delete_current"],
    ] {
        let e = at("cluster", w).err().unwrap();
        assert!(e.contains("is `login` and `logout`'s"), "{w:?}: {e}");
    }
    // ALLOW: each row at its own authority
    let Ok(Invocation::Remote(r)) = at("cluster", &["tenants.usage.get", TN]) else {
        panic!("tenants.usage.get at cluster authority");
    };
    let Command::Call(c) = &r.command else {
        panic!("{:?}", r.command);
    };
    assert_eq!(c.path, format!("/v1/tenants/{TN}/usage"));
    assert!(matches!(
        at("node", &["system.upgrades.list"]),
        Ok(Invocation::Remote(_))
    ));
}

/// S4.21 ALLOW, end to end over the pinned TLS fixture at cluster authority: `api call` of a cluster row sends the
/// row's method and path, with the token file's bearer in the Authorization header only (never in the request line),
/// and prints the 200 body (exit 0). DENY, paired: the server's 403 problem exits by its kind, never 0.
#[test]
fn api_call_of_a_cluster_row_runs_over_tls() {
    const TN: &str = "tn_00000000000000000000000001";
    const USAGE: &str = r#"{"tenant_id":"tn_00000000000000000000000001"}"#;
    const FORBIDDEN: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Forbidden\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"Denied.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    let words = ["api", "call", "tenants.usage.get", TN];
    let (code, out, err, head) = run_racks(&words, "json", json_response(200, USAGE));
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, USAGE, "json is the body unchanged");
    let line = head.lines().next().unwrap();
    assert_eq!(line, format!("GET /v1/tenants/{TN}/usage HTTP/1.1"));
    assert!(!line.contains(TOKEN), "a credential in the URL: {line}");
    assert!(head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")));
    assert_eq!(
        head.matches(TOKEN).count(),
        1,
        "the token only in Authorization: {head}"
    );
    let (code, out, err, head) = run_racks(&words, "json", json_response(403, FORBIDDEN));
    assert!(!head.is_empty(), "the request reached the pinned server");
    assert_eq!(
        code,
        crate::remote::problem_exit(FORBIDDEN.as_bytes()),
        "{err}"
    );
    assert_ne!(code, 0);
    assert!(out.contains(FORBIDDEN), "the problem prints: {out}");
}

/// S4.2 (XO ruling A, 17 November 2026): the CP-019 broker verbs follow the racks verbs. ALLOW: `search`, `index list`
/// and `bucket versions` parse to remote commands at `--authority cluster`. DENY: at node authority each is refused as a
/// cluster-authority route before any connection.
#[test]
fn the_broker_verbs_are_served_only_at_cluster_authority() {
    let tn = nv_stx_types::id::TenantId::from_bytes([0x11; 16])
        .unwrap()
        .to_text();
    let bk = nv_stx_types::id::BucketId::from_bytes([0x42; 16])
        .unwrap()
        .to_text();
    let (tn, bk) = (tn.as_str(), bk.as_str());
    let verbs: [&[&str]; 3] = [
        &[
            "search",
            "--tenant",
            tn,
            "--namespace",
            NS,
            "--bucket",
            "photos",
        ],
        &[
            "index",
            "list",
            "--tenant",
            tn,
            "--namespace",
            NS,
            "--bucket-id",
            bk,
        ],
        &[
            "bucket",
            "versions",
            "--tenant",
            tn,
            "--namespace",
            NS,
            "--bucket-id",
            bk,
        ],
    ];
    for w in verbs {
        let mut v = node_argv(&["--authority", "cluster"]);
        v.extend_from_slice(w);
        let parsed = profile::parse(&v, &no_env);
        assert!(
            matches!(parsed, Ok(Invocation::Remote(_))),
            "{w:?}: {:?}",
            parsed.err()
        );
        let e = profile::parse(&node_argv(w), &no_env).err().unwrap();
        assert!(e.contains("is a cluster-authority route"), "{w:?}: {e}");
    }
}

// ------------------------------------------------------------------------------------------------ the snapshot table

/// The table keeps baseline age and the fast channel apart, says every absence, and lists each edge with its own rate
/// (never a sum); a body that is not a snapshot is not tabled (the raw body is printed).
/// A table with each run of spaces between cells collapsed to one, so a check does not depend on column widths.
fn norm(t: &str) -> String {
    t.lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_snapshot_table_from_a_fixture() {
    let t = snapshot_table(SNAPSHOT.as_bytes(), Some(1_000)).unwrap();
    let n = norm(&t);
    for line in [
        "FIELD VALUE",
        "TENANT tn_00000000000000000000000001",
        "NAMESPACE ns_00000000000000000000000001",
        "BASELINE-EPOCH 0102030405060708",
        "CURSOR c1.AAAA",
        "GENERATED-AT -",
        "CLOCK unavailable",
        "BASELINE-AGE unavailable (clock unavailable)",
        "FAST-CHANNEL not read (racks snapshot reads the reliable 1 Hz baseline only)",
        "RETAINED 3 s (seq 5..7)",
        "VIEW seq 7: 2 of 3 collectors reporting, 1 missing, 2 edges",
        "TOPOLOGY unavailable (no_inventory_feed)",
        "PUBLISHERS unavailable (single_publisher_prototype)",
        "MISSING-COLLECTOR",
        "0a0b0c0d0e0f00010203040506070809",
        "PRODUCER SRC DST CLASS PURPOSE TRANSPORT BASIS RATE-B/S CUMULATIVE QUALITY",
        "11111111111111111111111111111111 1 2 1 1 0 2 1000 5000 complete",
        "22222222222222222222222222222222 2 1 8 1 0 2 unavailable 42 reset",
    ] {
        assert!(n.lines().any(|l| l == line), "{line:?} missing in\n{t}");
    }
    let edge_rows: Vec<&str> = t
        .lines()
        .filter(|l| l.starts_with("1111") || l.starts_with("2222"))
        .collect();
    assert_eq!(edge_rows.len(), 2, "{t}");
    assert!(edge_rows[0].contains("  1000  ") && edge_rows[0].ends_with("complete"));
    assert!(edge_rows[1].contains("  unavailable  ") && edge_rows[1].ends_with("reset"));
    // no total: 1000 is the only rate, and nothing sums it with anything
    assert!(!t.contains("TOTAL"));
    // an empty ring: no view, no retained range, said as such
    let empty = SNAPSHOT.replace(
        r#""retained":{"seconds":3,"from_seq":"5","to_seq":"7"}"#,
        r#""retained":null"#,
    );
    let at = empty.find(r#""view":{"#).unwrap();
    let end = at + empty[at..].find(r#"]},"placement""#).unwrap() + 2;
    let empty = format!("{}\"view\":null{}", &empty[..at], &empty[end..]);
    let t = norm(&snapshot_table(empty.as_bytes(), None).unwrap());
    assert!(
        t.contains("RETAINED none (the ring holds no closed interval)"),
        "{t}"
    );
    assert!(t.contains("VIEW none (no closed interval yet)"), "{t}");
    assert!(!t.contains("PRODUCER") && !t.contains("MISSING"), "{t}");
    // a generated_at gives an age on this host's clock, and one ahead of it is no age
    let dated = SNAPSHOT.replace(
        r#""generated_at":null,"clock":{"state":"unavailable"}"#,
        r#""generated_at":"2026-11-16T00:00:00.000Z","clock":{"state":"synchronized"}"#,
    );
    let at_ms = nv_stx_mgmt_api::meta::Rfc3339Millis::parse("2026-11-16T00:00:00.000Z")
        .unwrap()
        .to_unix_millis()
        .unwrap();
    let t = snapshot_table(dated.as_bytes(), Some(at_ms + 1_250)).unwrap();
    assert!(norm(&t).contains("BASELINE-AGE 1.250 s"), "{t}");
    let t = snapshot_table(dated.as_bytes(), Some(at_ms - 1)).unwrap();
    assert!(
        t.contains("unavailable (generated_at is ahead of this host's clock)"),
        "{t}"
    );
    for other in [
        &b"{}"[..],
        b"not json",
        br#"{"schema":"nvstx.racks.snapshot.v2"}"#,
    ] {
        assert_eq!(snapshot_table(other, None), None);
    }
}

/// A token file the caller owns, mode 0600.
fn token_file(dir: &Path) -> PathBuf {
    let p = dir.join("tok");
    std::fs::write(&p, format!("{TOKEN}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p
}

/// Serves one connection: keeps the request head, writes `response` whole, closes.
fn serve(cfg: Arc<ServerConfig>, response: Vec<u8>) -> (u16, Receiver<String>) {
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
        let _ = tx.send(String::from_utf8(head).unwrap());
        let _ = tls.write_all(&response);
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });
    (port, rx)
}

fn json_response(status: u16, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// One `racks <verb>` at cluster authority against `response`, through the real profile grammar and runner: the exit,
/// stdout, stderr and the request head sent.
fn run_racks(words: &[&str], output: &str, response: Vec<u8>) -> (u8, String, String, String) {
    let d = tmp("run");
    let (cfg, ca) = card(&d);
    let tok = token_file(&d);
    let (port, rx) = serve(cfg, response);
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
    let head = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .unwrap_or_default();
    let _ = std::fs::remove_dir_all(d);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
        head,
    )
}

/// S4.21 cluster logout, end to end over the pinned TLS fixture at cluster authority. ALLOW: `logout` sends one `DELETE
/// /v1/auth/sessions/current` with the token file's bearer in the Authorization header only (never in the request
/// line), and the `204` exits 0. DENY, paired: a `503` problem (the session may still be live) exits non-zero and says
/// the session was not ended. The other `auth.*` rows stay refused at cluster authority
/// (`api_call_is_served_only_at_the_authority_of_its_row`).
#[test]
fn logout_at_cluster_authority_runs_over_tls() {
    const UNAVAILABLE: &str = "{\"type\":\"urn:nv-stx:problem:unavailable\",\"title\":\"Service Unavailable\",\
\"status\":503,\"code\":\"unavailable\",\"detail_code\":\"AUZ_DEPENDENCY_UNAVAILABLE\",\"detail\":\"Unavailable.\",\
\"request_id\":\"rq_00000000000000000000000001\"}";
    let (code, _, err, head) = run_racks(
        &["logout"],
        "table",
        b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n".to_vec(),
    );
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("logged out; session ended"), "{err}");
    let line = head.lines().next().unwrap();
    assert_eq!(line, "DELETE /v1/auth/sessions/current HTTP/1.1");
    assert!(!line.contains(TOKEN), "a credential in the URL: {line}");
    assert!(head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")));
    let (code, _, err, _) = run_racks(&["logout"], "table", json_response(503, UNAVAILABLE));
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("did not end the session"), "{err}");
}

/// ALLOW: over the pinned connection the snapshot is one GET of the namespace's path with the token in the
/// Authorization header only (never in the request line); the table renders, and `--output json` prints the body byte
/// for byte. DENY: a 404 and a 503 problem print and exit by their kinds (5 and 10), never as an empty table.
#[test]
fn the_snapshot_runs_over_tls_and_passes_json_through() {
    let (code, out, err, head) = run_racks(
        &["racks", "snapshot", "--namespace", NS],
        "json",
        json_response(200, SNAPSHOT),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, SNAPSHOT, "json is the body unchanged");
    let line = head.lines().next().unwrap();
    assert_eq!(
        line,
        format!("GET /v1/namespaces/{NS}/observability/racks/snapshot HTTP/1.1")
    );
    assert!(!line.contains(TOKEN), "a credential in the URL: {line}");
    assert!(head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")));
    let (code, out, _, _) = run_racks(
        &["racks", "snapshot", "--namespace", NS],
        "table",
        json_response(200, SNAPSHOT),
    );
    assert_eq!(code, 0);
    assert!(
        norm(&out).contains("VIEW seq 7: 2 of 3 collectors reporting"),
        "{out}"
    );
    for (status, body, exit) in [(404, NOT_FOUND, 5), (503, PROVIDER_DOWN, 10)] {
        let (code, out, err, _) = run_racks(
            &["racks", "snapshot", "--namespace", NS],
            "table",
            json_response(status, body),
        );
        assert_eq!(code, exit, "{status}: {err}");
        assert!(out.contains(body), "{status}: the problem prints: {out}");
        assert!(err.contains(&format!("HTTP {status}")), "{err}");
        assert!(!out.contains("FIELD"), "{status}: no table for a problem");
    }
}

/// One `racks snapshot` at cluster authority against a server presenting `cfg`, with `ca` as the pinned MK anchor and
/// `host` in the endpoint: the exit, stderr and the request head the server received (empty when none arrived).
fn snapshot_against(
    cfg: Arc<ServerConfig>,
    ca: &Path,
    host: &str,
    d: &Path,
) -> (u8, String, String) {
    let tok = token_file(d);
    let (port, rx) = serve(cfg, json_response(200, SNAPSHOT));
    let ep = format!("https://{host}:{port}");
    let argv = [
        "--authority",
        "cluster",
        "--endpoint",
        &ep,
        "--ca-file",
        ca.to_str().unwrap(),
        "--token-file",
        tok.to_str().unwrap(),
        "racks",
        "snapshot",
        "--namespace",
        NS,
    ];
    let Ok(Invocation::Remote(r)) = profile::parse(&argv, &no_env) else {
        panic!("{argv:?} did not parse");
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_with(&r, &|_| true, &mut out, &mut err);
    let head = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap_or_default();
    (code, String::from_utf8(err).unwrap(), head)
}

/// XO order on #2734 (pilot M1, auth): DENY at cluster authority, a server whose certificate does not chain to the
/// pinned MK anchor (another card's chain) is refused before any request is sent, so the token never leaves. ALLOW,
/// paired: the pinned card answers 200 and receives the request with the token in the Authorization header only.
///
/// Not a case here: a name outside the SAN. Under `mgmt-tls-v1` the SAN is "informational, because the pin
/// authenticates" (SEAM-13 §3.13 mgmt row, L1659), so the pinned card reached under another name is that card, and
/// the client accepts it as the node-authority verbs do (a run on 16 Nov showed it). The cluster listener presents
/// the node's own `mgmt` chain on main (agent `listener.rs`); when it moves to SEAM-13 L1814's `svc` leaf with SAN DNS
/// `mgmt.{cluster_zone}` (OD-ID-23), cluster verification becomes chain-to-bundle plus a SAN check, and that case
/// becomes a deny.
#[test]
fn a_server_outside_the_pinned_anchor_is_refused_at_cluster_authority_before_any_request() {
    let d = tmp("wrongca");
    for sub in ["a", "b", "e"] {
        std::fs::create_dir_all(d.join(sub)).unwrap();
    }
    // DENY: the anchor of card A, a server of card B
    let (_, ca_a) = card(&d.join("a"));
    let (cfg_b, _) = card(&d.join("b"));
    let (code, err, head) = snapshot_against(cfg_b, &ca_a, "127.0.0.1", &d);
    assert_ne!(code, 0, "another card's chain was accepted: {err}");
    assert!(
        head.is_empty(),
        "a request reached an unpinned server: {head}"
    );
    assert!(!err.contains(TOKEN), "the token in an error: {err}");
    // ALLOW: the pinned card
    let (cfg, ca) = card(&d.join("e"));
    let (code, err, head) = snapshot_against(cfg, &ca, "127.0.0.1", &d);
    assert_eq!(code, 0, "{err}");
    assert!(head.starts_with("GET /v1/namespaces/"), "{head}");
    assert!(!head.lines().next().unwrap().contains(TOKEN));
    assert!(head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")));
    let _ = std::fs::remove_dir_all(d);
}

// ------------------------------------------------------------------------------------------------ the watch

/// One step of a canned stream.
enum Piece {
    Bytes(Vec<u8>),
    /// Waits this long, then reports a read timeout.
    Stall(std::time::Duration),
}

/// A canned byte stream, read at most `step` bytes at a time (frames split anywhere); `Ok(0)` at its end.
struct Canned {
    pieces: VecDeque<Piece>,
    step: usize,
}

impl Canned {
    fn new(pieces: Vec<Piece>, step: usize) -> Self {
        Self {
            pieces: pieces.into(),
            step,
        }
    }
}

impl Read for Canned {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.pieces.pop_front() {
            None => Ok(0),
            Some(Piece::Stall(d)) => {
                std::thread::sleep(d);
                Err(io::Error::from(io::ErrorKind::TimedOut))
            }
            Some(Piece::Bytes(mut b)) => {
                let n = b.len().min(buf.len()).min(self.step);
                buf[..n].copy_from_slice(&b[..n]);
                if n < b.len() {
                    self.pieces.push_front(Piece::Bytes(b.split_off(n)));
                }
                Ok(n)
            }
        }
    }
}

impl TimedRead for Canned {
    fn set_timeout(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
    }
}

const SSE_HEAD: &str = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-store\r\nconnection: close\r\n\r\n";
const HELLO: &str = "event: hello\ndata: {\"schema\":\"nvstx.racks.stream.v1\",\"baseline_epoch\":\"0102030405060708\",\
\"scope\":{},\"retained\":{\"from_seq\":\"5\",\"to_seq\":\"7\"},\"period_ms\":1000}\n\n";

/// One `baseline` frame as the agent writes it (`racks_stream::frame`).
fn baseline(seq: u32) -> String {
    format!(
        "id: c1.{seq}\nevent: baseline\ndata: {{\"seq\":\"{seq}\",\"expected\":2,\"reporting\":2,\"missing\":[],\
         \"edges\":[]}}\n\n"
    )
}

fn watch_remote(output: &str) -> Remote {
    parse_argv(&node_argv(&[
        "--output",
        output,
        "racks",
        "watch",
        "--namespace",
        NS,
    ]))
    .unwrap()
}

/// Runs the watch over `pieces` read `step` bytes at a time.
fn watch_canned(
    pieces: Vec<Piece>,
    step: usize,
    count: u32,
    duration: Duration,
    output: &str,
) -> (u8, String, String) {
    let r = watch_remote(output);
    let mut src = Canned::new(pieces, step);
    let bounds = Bounds {
        count,
        deadline: Instant::now() + duration,
        silence: Duration::from_secs(30),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = watch_over(&r, &mut src, None, bounds, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn bytes(s: String) -> Piece {
    Piece::Bytes(s.into_bytes())
}

/// ALLOW: N baseline events (frames split at every byte, a keep-alive between them), then exit 0 without reading the
/// rest: one line per event, the hello included but not counted.
#[test]
fn the_watch_prints_n_events_then_exits_zero() {
    let stream = format!(
        "{SSE_HEAD}{HELLO}{}: ka\n\n{}{}",
        baseline(5),
        baseline(6),
        baseline(7)
    );
    for step in [1, 7, 8192] {
        let (code, out, err) = watch_canned(
            vec![bytes(stream.clone())],
            step,
            2,
            Duration::from_secs(60),
            "table",
        );
        assert_eq!(code, 0, "{err}");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines,
            [
                "hello schema=nvstx.racks.stream.v1 epoch=0102030405060708 retained=5..7 period_ms=1000 \
                 fast-channel=not-read",
                "baseline id=c1.5 seq=5 reporting=2/2 missing=0 edges=0",
                "baseline id=c1.6 seq=6 reporting=2/2 missing=0 edges=0",
            ],
            "step {step}"
        );
        assert!(
            err.contains("2 baseline event(s): --count reached"),
            "{err}"
        );
    }
    // --output json: each event's data, one JSON line each
    let (code, out, _) = watch_canned(
        vec![bytes(stream)],
        8192,
        1,
        Duration::from_secs(60),
        "json",
    );
    assert_eq!(code, 0);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2);
    for l in &lines {
        serde_json::from_str::<Value>(l).unwrap();
    }
    assert!(lines[1].starts_with("{\"seq\":\"5\""), "{out}");
}

/// ALLOW: the duration passing while the server is quiet is a clean end, exit 0.
#[test]
fn the_watch_ends_cleanly_at_its_duration() {
    let (code, out, err) = watch_canned(
        vec![
            bytes(format!("{SSE_HEAD}{HELLO}{}", baseline(5))),
            Piece::Stall(Duration::from_millis(80)),
        ],
        8192,
        10,
        Duration::from_millis(40),
        "table",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.lines().count(), 2);
    assert!(
        err.contains("1 baseline event(s): --duration reached"),
        "{err}"
    );
}

/// DENY: the server closing the stream before either bound, a reset event, a read timeout before the duration and a
/// stream that ends before its head are all non-zero (13), never a success.
#[test]
fn an_early_end_is_non_zero() {
    let long = Duration::from_secs(60);
    let (code, out, err) = watch_canned(
        vec![bytes(format!("{SSE_HEAD}{HELLO}{}", baseline(5)))],
        8192,
        3,
        long,
        "table",
    );
    assert_eq!(code, 13, "{err}");
    assert_eq!(out.lines().count(), 2, "what arrived is printed");
    assert!(
        err.contains("ended the stream after 1 of 3 baseline event(s)"),
        "{err}"
    );
    let reset = "event: reset\ndata: {\"reason\":\"expired\",\"new_baseline_epoch\":\"0a\",\"snapshot_required\":true}\n\n";
    let (code, out, err) = watch_canned(
        vec![bytes(format!("{SSE_HEAD}{HELLO}{reset}{}", baseline(9)))],
        8192,
        3,
        long,
        "table",
    );
    assert_eq!(code, 13, "{err}");
    assert!(
        out.ends_with("reset reason=expired new_baseline_epoch=0a snapshot_required=true\n"),
        "{out}"
    );
    assert!(err.contains("the stream was reset (expired)"), "{err}");
    let (code, _, _) = watch_canned(
        vec![
            bytes(format!("{SSE_HEAD}{HELLO}")),
            Piece::Stall(Duration::from_millis(1)),
        ],
        8192,
        3,
        long,
        "table",
    );
    assert_eq!(
        code, 13,
        "a silent connection before the duration is a failure"
    );
    let (code, out, _) = watch_canned(
        vec![bytes("HTTP/1.1 200 OK\r\ncontent-".to_owned())],
        8192,
        3,
        long,
        "table",
    );
    assert_eq!((code, out.as_str()), (13, ""));
}

/// DENY: an event over the bound is refused (exit 1) and nothing of it prints, at any split; one at the bound passes.
/// An event whose data is not JSON is refused too.
#[test]
fn an_oversize_or_malformed_event_is_refused() {
    let frame_of = |data_len: usize| {
        // `event: baseline\n` + `data: ` + data + `\n\n`
        let data = format!("\"{}\"", "x".repeat(data_len - 2));
        format!("event: baseline\ndata: {data}\n\n")
    };
    let overhead = "event: baseline\ndata: \n\n".len();
    let at_bound = frame_of(MAX_EVENT_BYTES - overhead);
    assert_eq!(at_bound.len(), MAX_EVENT_BYTES);
    let over = frame_of(MAX_EVENT_BYTES - overhead + 1);
    for step in [8192, 100_000] {
        let (code, out, err) = watch_canned(
            vec![bytes(format!("{SSE_HEAD}{HELLO}{over}{}", baseline(1)))],
            step,
            5,
            Duration::from_secs(60),
            "table",
        );
        assert_eq!(code, 1, "{err}");
        assert_eq!(out.lines().count(), 1, "only the hello prints: {out}");
        assert!(
            err.contains("larger than 262144 bytes was refused"),
            "{err}"
        );
    }
    let (code, out, err) = watch_canned(
        vec![bytes(format!("{SSE_HEAD}{at_bound}"))],
        8192,
        1,
        Duration::from_secs(60),
        "json",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.len(), MAX_EVENT_BYTES - overhead + 1);
    let (code, _, err) = watch_canned(
        vec![bytes(format!(
            "{SSE_HEAD}event: baseline\ndata: {{not json\n\n"
        ))],
        8192,
        1,
        Duration::from_secs(60),
        "table",
    );
    assert_eq!(code, 1);
    assert!(err.contains("not JSON"), "{err}");
}

/// DENY: a problem document instead of the stream prints and exits by its kind (404 is 5, 503 is 10), never 0.
#[test]
fn a_problem_document_is_an_error_exit() {
    for (status, body, exit) in [(404, NOT_FOUND, 5), (503, PROVIDER_DOWN, 10)] {
        let resp = String::from_utf8(json_response(status, body)).unwrap();
        let (code, out, err) =
            watch_canned(vec![bytes(resp)], 13, 1, Duration::from_secs(60), "table");
        assert_eq!(code, exit, "{status}: {err}");
        assert!(out.contains(body), "{out}");
        assert!(err.contains(&format!("HTTP {status}")), "{err}");
    }
}

/// The reader holds one event's bytes only: a long run of small events never grows it, a comment block resets it, and
/// an event split across pushes keeps counting.
#[test]
fn the_reader_bounds_one_event_not_the_stream() {
    let mut r = SseReader::new(64);
    for i in 0..1000 {
        let (ev, over) = r.push(format!("id: {i}\nevent: e\ndata: {{}}\n\n: ka\n\n").as_bytes());
        assert_eq!((ev.len(), over), (1, None));
    }
    let mut r = SseReader::new(32);
    assert_eq!(r.push(b"data: 0123456789"), (vec![], None));
    assert_eq!(r.push(b"0123456789").1, None);
    assert_eq!(r.push(b"0123456789").1, Some(Oversize));
}

/// ALLOW, end to end over the pinned connection: the watch sends one GET of the stream path, the token only in the
/// Authorization header, and prints the canned events until its count.
#[test]
fn the_watch_runs_over_tls() {
    let stream = format!("{SSE_HEAD}{HELLO}{}{}", baseline(1), baseline(2));
    let (code, out, err, head) = run_racks(
        &[
            "racks",
            "watch",
            "--namespace",
            NS,
            "--count",
            "2",
            "--duration",
            "30",
        ],
        "table",
        stream.into_bytes(),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.lines().count(), 3, "{out}");
    let line = head.lines().next().unwrap();
    assert_eq!(
        line,
        format!("GET /v1/namespaces/{NS}/observability/racks/stream HTTP/1.1")
    );
    assert!(head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")) && !line.contains(TOKEN));
    assert!(err.contains("verified: mgmt-tls-v1"), "{err}");
}

// ------------------------------------------------------------------------------- metrics (S4.22 task 2 slices 2-3)

/// One namespace's exposition as the agent serves it (A's request-duration count lines only).
const NS_EXPOSITION: &str = "# HELP nvstx_s3_request_duration_seconds GET/PUT/list/search latency percentiles (MVP §16 L1093)\n\
# TYPE nvstx_s3_request_duration_seconds histogram\n\
nvstx_s3_request_duration_seconds_count{op=\"GetObject\",outcome=\"ok\"} 3\n";

fn text_response(status: u16, content_type: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} X\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// S4.22 task 2 slices 2-3, `metrics --namespace <ns_…>`.
/// - ALLOW: at `--authority cluster` it parses to one GET of `/v1/namespaces/{ns}/observability/metrics`, json output
///   too.
/// - DENY: at node authority it is refused before any connection (a cluster-authority route); a missing or malformed
///   namespace, an extra word, `--tenant`, and the racks watch's `--count` on it are usage errors.
#[test]
fn the_ns_metrics_verb_parses_and_is_served_only_at_cluster_authority() {
    let cluster = |w: &[&str]| {
        let mut v = node_argv(&["--authority", "cluster"]);
        v.extend_from_slice(w);
        profile::parse(&v, &no_env)
    };
    let Ok(Invocation::Remote(r)) = cluster(&["metrics", "--namespace", NS]) else {
        panic!(
            "metrics at cluster authority: {:?}",
            cluster(&["metrics", "--namespace", NS]).err()
        );
    };
    assert_eq!(
        r.command,
        Command::NsMetrics {
            namespace: NS.to_owned()
        }
    );
    assert_eq!(
        crate::remote::get_target(&r.command),
        Some(format!("/v1/namespaces/{NS}/observability/metrics"))
    );
    assert!(matches!(
        cluster(&["--output", "json", "metrics", "--namespace", NS]),
        Ok(Invocation::Remote(_))
    ));
    let e = profile::parse(&node_argv(&["metrics", "--namespace", NS]), &no_env)
        .err()
        .unwrap();
    assert!(e.contains("is a cluster-authority route"), "{e}");
    for bad in [
        &["metrics"][..],
        &["metrics", "--namespace", "tn_00000000000000000000000001"],
        &["metrics", "--namespace", "ns_x/../../system"],
        &["metrics", "x", "--namespace", NS],
        &[
            "metrics",
            "--namespace",
            NS,
            "--tenant",
            "tn_00000000000000000000000001",
        ],
        &["metrics", "--namespace", NS, "--count", "3"],
    ] {
        assert!(cluster(bad).is_err(), "{bad:?}");
        assert!(parse_argv(&node_argv(bad)).is_err(), "{bad:?}");
    }
}

/// ALLOW: over the pinned connection at cluster authority, `metrics` sends one GET of the namespace's path with the
/// token in the Authorization header only; a 200 exposition goes to stdout byte for byte in table and json mode, and so
/// does the `not recorded (recorder cap)` line. DENY: the concealed 404 and a 503 problem print and exit by their kinds
/// (5 and 10), never as an empty exposition.
#[test]
fn the_ns_metrics_verb_runs_over_tls_and_prints_the_body_exactly() {
    const TEXT: &str = "text/plain; version=0.0.4; charset=utf-8";
    const NOT_RECORDED: &str = "not recorded (recorder cap)\n";
    const DEP_DOWN: &str = "{\"type\":\"urn:nv-stx:problem:dependency_unavailable\",\"title\":\"Dependency \
unavailable\",\"status\":503,\"code\":\"dependency_unavailable\",\"detail_code\":\"ERR_DEPENDENCY_UNAVAILABLE\",\
\"detail\":\"A required dependency is unavailable.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"backoff\"},\"effect\":\"none\"}";
    for output in ["table", "json"] {
        let (code, out, err, head) = run_racks(
            &["metrics", "--namespace", NS],
            output,
            text_response(200, TEXT, NS_EXPOSITION),
        );
        assert_eq!(code, 0, "{output}: {err}");
        assert_eq!(out, NS_EXPOSITION, "{output}: byte for byte");
        let line = head.lines().next().unwrap();
        assert_eq!(
            line,
            format!("GET /v1/namespaces/{NS}/observability/metrics HTTP/1.1")
        );
        assert!(!line.contains(TOKEN), "a credential in the URL: {line}");
        assert!(head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")));
        let (code, out, err, _) = run_racks(
            &["metrics", "--namespace", NS],
            output,
            text_response(200, "text/plain; charset=utf-8", NOT_RECORDED),
        );
        assert_eq!((code, out.as_str()), (0, NOT_RECORDED), "{output}: {err}");
    }
    for (status, body, exit) in [(404, NOT_FOUND, 5), (503, DEP_DOWN, 10)] {
        let (code, out, err, _) = run_racks(
            &["metrics", "--namespace", NS],
            "table",
            json_response(status, body),
        );
        assert_eq!(code, exit, "{status}: {err}");
        assert!(out.contains(body), "{status}: the problem prints: {out}");
        assert!(!out.contains("nvstx_"), "{status}: no exposition: {out}");
        assert!(err.contains(&format!("HTTP {status}")), "{err}");
    }
}

/// S2.19 slice C18: `user create`, `namespace keys list|show` and `racks sessions create` (their own file, with this
/// module's TLS fixture and helpers).
#[path = "../c18_tests.rs"]
mod c18_tests;

const PR: &str = "pr_0000000000000000000000000z";
const RB: &str = "rb_00000000000000000000000001";

/// S2.19 slice 11, ALLOW: the three namespace writes parse to their commands (the caller's key or none) and each builds
/// exactly its request: `PATCH …/security-profile` with `If-Match: "r<n>"` (its body is the file's, read at run), `POST
/// …/role-bindings` with `{"principal_id", "role"}`, `POST …/role-binding-revocations` with `{"role_binding_id"}`; each
/// request resolves to its registry row (the independent oracle: the route table, not this crate's paths). DENY,
/// nothing built: a missing or malformed namespace, principal or binding ID (path-shaped ones included), a role outside
/// the built-in namespace roles, a revision that is not a decimal of at least 1 (`r2`, `0`, `02`), a missing --file or
/// --if-match, and each verb's options on another verb.
#[test]
fn s219_slice11_the_namespace_writes_parse_and_build_their_requests() {
    use nv_stx_mgmt_api::route::{self, Method};
    let parse = |w: &[&str]| parse_argv(&node_argv(w)).map(|r| r.command);
    let key = "ik_0123456789ABCDEFGHJKMNPQRS";
    let set = parse(&[
        "namespace",
        "security-profile",
        "set",
        "--namespace",
        NS,
        "--file",
        "/p.json",
        "--if-match",
        "3",
        "--idempotency-key",
        key,
    ])
    .unwrap();
    assert_eq!(
        set,
        Command::NsSecurityProfileSet {
            namespace: NS.to_owned(),
            file: PathBuf::from("/p.json"),
            if_match: 3,
            key: Some(key.to_owned()),
        }
    );
    let grant = parse(&[
        "namespace",
        "role-bindings",
        "grant",
        "--namespace",
        NS,
        "--principal",
        PR,
        "--role",
        "namespace.admin",
    ])
    .unwrap();
    assert_eq!(
        grant,
        Command::NsRoleBindingGrant {
            namespace: NS.to_owned(),
            principal: PR.to_owned(),
            role: "namespace.admin",
            key: None,
        }
    );
    let revoke = parse(&[
        "namespace",
        "role-bindings",
        "revoke",
        "--namespace",
        NS,
        RB,
    ])
    .unwrap();
    assert_eq!(
        revoke,
        Command::NsRoleBindingRevoke {
            namespace: NS.to_owned(),
            binding: RB.to_owned(),
            key: None,
        }
    );
    let base = format!("/v1/namespaces/{NS}");
    let (m, p, im, b, r) = crate::remote::installation_request(&set).unwrap();
    assert_eq!(
        (m, p.clone(), im.as_deref(), b),
        (
            Method::Patch,
            format!("{base}/security-profile"),
            Some("\"r3\""),
            None
        )
    );
    assert_eq!(
        r,
        format!("namespace security-profile set --namespace {NS} --file /p.json --if-match 3")
    );
    let op = |m: Method, p: &str| {
        route::resolve(m.as_str(), p)
            .map(|(row, _)| row.operation.0)
            .unwrap_or("unresolved")
    };
    assert_eq!(op(m, &p), "namespaces.security_profile.update");
    let (m, p, im, b, _) = crate::remote::installation_request(&grant).unwrap();
    assert_eq!(
        (m, p.clone(), im),
        (Method::Post, format!("{base}/role-bindings"), None)
    );
    assert_eq!(op(m, &p), "namespaces.role_bindings.create");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&b.unwrap()).unwrap(),
        serde_json::json!({"principal_id": PR, "role": "namespace.admin"})
    );
    let (m, p, im, b, _) = crate::remote::installation_request(&revoke).unwrap();
    assert_eq!(
        (m, p.clone(), im),
        (
            Method::Post,
            format!("{base}/role-binding-revocations"),
            None
        )
    );
    assert_eq!(op(m, &p), "namespaces.role_bindings.revoke");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&b.unwrap()).unwrap(),
        serde_json::json!({"role_binding_id": RB})
    );
    // DENY: nothing parses
    let grant_w = |ns: &str, pr: &str, role: &str| {
        parse(&[
            "namespace",
            "role-bindings",
            "grant",
            "--namespace",
            ns,
            "--principal",
            pr,
            "--role",
            role,
        ])
    };
    for (why, r) in [
        ("namespace", grant_w("ns_nope", PR, "namespace.admin")),
        (
            "path-shaped namespace",
            grant_w(&format!("{NS}/x"), PR, "namespace.admin"),
        ),
        ("principal", grant_w(NS, "pr_nope", "namespace.admin")),
        ("principal kind", grant_w(NS, RB, "namespace.admin")),
        ("role", grant_w(NS, PR, "namespace.owner")),
        ("system role", grant_w(NS, PR, "system.admin")),
    ] {
        assert!(r.is_err(), "{why}: {r:?}");
    }
    let set_w = |g: &str| {
        parse(&[
            "namespace",
            "security-profile",
            "set",
            "--namespace",
            NS,
            "--file",
            "/p.json",
            "--if-match",
            g,
        ])
    };
    for g in ["r2", "0", "02", "-1", "2x"] {
        assert!(set_w(g).is_err(), "--if-match {g}");
    }
    for bad in [
        &[
            "namespace",
            "security-profile",
            "set",
            "--namespace",
            NS,
            "--if-match",
            "2",
        ][..],
        &[
            "namespace",
            "security-profile",
            "set",
            "--namespace",
            NS,
            "--file",
            "/p.json",
        ],
        &[
            "namespace",
            "security-profile",
            "set",
            "--file",
            "/p.json",
            "--if-match",
            "2",
        ],
        &[
            "namespace",
            "role-bindings",
            "grant",
            "--namespace",
            NS,
            "--principal",
            PR,
        ],
        &[
            "namespace",
            "role-bindings",
            "grant",
            "--namespace",
            NS,
            "--role",
            "namespace.admin",
        ],
        &["namespace", "role-bindings", "revoke", "--namespace", NS],
        &[
            "namespace",
            "role-bindings",
            "revoke",
            "--namespace",
            NS,
            "rb_nope",
        ],
        &[
            "namespace",
            "role-bindings",
            "revoke",
            "--namespace",
            NS,
            &format!("{RB}/x"),
        ],
        &["namespace", "role-bindings", "revoke", RB],
        &[
            "namespace",
            "role-bindings",
            "revoke",
            "--namespace",
            NS,
            RB,
            "--role",
            "namespace.admin",
        ],
        &[
            "namespace",
            "role-bindings",
            "revoke",
            "--namespace",
            NS,
            RB,
            "--if-match",
            "2",
        ],
        &["racks", "snapshot", "--namespace", NS, "--principal", PR],
        &["metrics", "--namespace", NS, "--idempotency-key", key],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
}

/// S2.19 slice 11 (SEAM-17 INV-MGT-03), decided before any connection. ALLOW: the three namespace writes at
/// `--authority cluster`. DENY: each at node authority (the route is agent.mgmt.cluster's; the node listener would
/// answer 421), and a verb outside slice 11's under `namespace` at cluster authority.
#[test]
fn s219_slice11_the_namespace_writes_are_served_only_at_cluster_authority() {
    let verbs: [&[&str]; 3] = [
        &[
            "namespace",
            "security-profile",
            "set",
            "--namespace",
            NS,
            "--file",
            "/p.json",
            "--if-match",
            "2",
        ],
        &[
            "namespace",
            "role-bindings",
            "grant",
            "--namespace",
            NS,
            "--principal",
            PR,
            "--role",
            "namespace.key-admin",
        ],
        &[
            "namespace",
            "role-bindings",
            "revoke",
            "--namespace",
            NS,
            RB,
        ],
    ];
    for w in verbs {
        let mut v = node_argv(&["--authority", "cluster"]);
        v.extend_from_slice(w);
        assert!(
            matches!(profile::parse(&v, &no_env), Ok(Invocation::Remote(_))),
            "{w:?}: {:?}",
            profile::parse(&v, &no_env).err()
        );
        let e = profile::parse(&node_argv(w), &no_env).err().unwrap();
        assert!(e.contains("is a cluster-authority route"), "{w:?}: {e}");
    }
    let mut v = node_argv(&["--authority", "cluster"]);
    // (`namespace show` is a cluster verb since S4.19; `health show` stays node-only)
    v.extend_from_slice(&["health", "show"]);
    assert!(profile::parse(&v, &no_env).is_err());
}

/// S2.19 slice 11, end to end over the pinned TLS fixture at cluster authority. ALLOW: the grant sends one `POST` of
/// the namespace's role-bindings path with the bearer in the Authorization header only, a JSON body of its length and
/// an Idempotency-Key, and a 201 exits 0; the profile set sends one `PATCH` with `If-Match: "r3"` and the file's length.
/// DENY: the server's refusals exit by their kinds and say so: 401 (no or an unverified cluster session) exits 3, 403
/// (`AUZ_DENIED`: another tenant's namespace, or not the tenant root) exits 4; a profile file over the row's bound
/// exits 2 before any connection; and nothing is sent without a token.
#[test]
fn s219_slice11_the_namespace_writes_run_over_tls_and_refusals_exit_by_kind() {
    const UNAUTH: &str = "{\"type\":\"urn:nv-stx:problem:unauthenticated\",\"title\":\"T\",\"status\":401,\
\"code\":\"unauthenticated\",\"detail_code\":\"AUZ_TOKEN_INVALID\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    const DENIED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"T\",\"status\":403,\
\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    const VIEW: &str =
        r#"{"role_binding_id":"rb_00000000000000000000000001","state":"active","revision":"1"}"#;
    let grant = [
        "namespace",
        "role-bindings",
        "grant",
        "--namespace",
        NS,
        "--principal",
        PR,
        "--role",
        "namespace.admin",
    ];
    let (code, out, err, head) = run_racks(&grant, "json", json_response(201, VIEW));
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.trim_end(), VIEW);
    let line = head.lines().next().unwrap();
    assert_eq!(
        line,
        format!("POST /v1/namespaces/{NS}/role-bindings HTTP/1.1")
    );
    assert!(!line.contains(TOKEN), "a credential in the URL: {line}");
    assert!(
        head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")),
        "{head}"
    );
    assert!(head.contains("Idempotency-Key: "), "{head}");
    let body =
        serde_json::to_vec(&serde_json::json!({"principal_id": PR, "role": "namespace.admin"}))
            .unwrap();
    assert!(
        head.contains(&format!("Content-Length: {}\r\n", body.len())),
        "{head}"
    );
    for (status, problem, exit) in [(401, UNAUTH, 3), (403, DENIED, 4)] {
        let (code, out, err, _) = run_racks(&grant, "table", json_response(status, problem));
        assert_eq!(code, exit, "{status}: {err}");
        assert!(
            out.contains(problem) || err.contains(&format!("HTTP {status}")),
            "{status}: {out} {err}"
        );
    }
    // the profile set: the file's bytes and the revision's ETag
    let d = tmp("ns-profile");
    let f = d.join("p.json");
    let doc = br#"{"encryption_default":{"kind":"none"}}"#;
    std::fs::write(&f, doc).unwrap();
    let set = [
        "namespace",
        "security-profile",
        "set",
        "--namespace",
        NS,
        "--file",
        f.to_str().unwrap(),
        "--if-match",
        "3",
    ];
    let (code, _, err, head) = run_racks(&set, "json", json_response(200, "{}"));
    assert_eq!(code, 0, "{err}");
    assert!(
        head.starts_with(&format!(
            "PATCH /v1/namespaces/{NS}/security-profile HTTP/1.1\r\n"
        )),
        "{head}"
    );
    assert!(head.contains("If-Match: \"r3\"\r\n"), "{head}");
    assert!(
        head.contains(&format!("Content-Length: {}\r\n", doc.len())),
        "{head}"
    );
    // DENY: a file over the route's bound, refused before any connection (nothing listens on port 1)
    std::fs::write(&f, vec![b' '; crate::remote::NS_PROFILE_MAX_BYTES + 1]).unwrap();
    let tok = token_file(&d);
    let (_, ca) = card(&d);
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
    argv.extend_from_slice(&set);
    let Ok(Invocation::Remote(r)) = profile::parse(&argv, &no_env) else {
        panic!("{argv:?} did not parse");
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_with(&r, &|_| true, &mut out, &mut err);
    let err = String::from_utf8(err).unwrap();
    assert_eq!(code, crate::remote::EXIT_USAGE, "{err}");
    assert!(err.contains("takes at most 4096"), "{err}");
    let _ = std::fs::remove_dir_all(d);
}

/// The route's own bound is the one `namespace security-profile set` holds a file to (the registry row, an independent
/// source).
#[test]
fn s219_slice11_the_profile_bound_is_the_rows() {
    let row = nv_stx_mgmt_api::route::ROUTES
        .iter()
        .find(|r| r.operation.0 == "namespaces.security_profile.update")
        .unwrap();
    assert_eq!(
        row.body,
        nv_stx_mgmt_api::route::BodyKind::Json {
            max_bytes: u32::try_from(crate::remote::NS_PROFILE_MAX_BYTES).unwrap()
        }
    );
}

/// The agent's own reading of a cluster row's `If-Match` (`services/nv-stx-agent/src/mgmt/cluster_dispatch.rs`
/// `revision_of`, SEAM-17 §3.3): the entity tag `"r<revision>"` through SEAM-02's `Revision::parse`, and nothing else
/// (any other value is 412 before anything is dispatched).
fn agent_revision_of(tag: &str) -> Option<u64> {
    let inner = tag.strip_prefix("\"r")?.strip_suffix('"')?;
    nv_stx_mgmt_api::meta::Revision::parse(inner)
        .ok()
        .map(nv_stx_mgmt_api::meta::Revision::get)
}

/// `api call` of a revision-guarded cluster row (`namespaces.security_profile.update`, `IfMatchRequired`) over the
/// pinned TLS fixture at cluster authority. ALLOW: `--if-match 3` is sent as the agent's entity tag, so the agent's own
/// rule reads revision 3 (a bare `"3"` reads as none: the agent answers 412 to every such call). DENY, paired: the
/// same row at node authority is refused before any connection. PRESERVE: a node row keeps its bare `"<n>"`.
#[test]
fn api_call_of_a_cluster_row_sends_if_match_as_the_agents_entity_tag() {
    let d = tmp("api-ifm");
    let f = d.join("p.json");
    std::fs::write(&f, br#"{"encryption_default":{"kind":"none"}}"#).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    let words = [
        "api",
        "call",
        "namespaces.security_profile.update",
        NS,
        "--file",
        f.to_str().unwrap(),
        "--if-match",
        "3",
    ];
    let (code, _, err, head) = run_racks(&words, "json", json_response(200, "{}"));
    assert_eq!(code, 0, "{err}");
    let tag = head
        .lines()
        .find_map(|l| l.strip_prefix("If-Match: "))
        .unwrap_or_else(|| panic!("no If-Match sent: {head}"));
    assert_eq!(
        agent_revision_of(tag),
        Some(3),
        "the agent cannot read If-Match {tag} (it answers 412)"
    );
    let e = profile::parse(&node_argv(&words), &no_env).err().unwrap();
    assert!(e.contains("is a cluster-authority route"), "{e}");
    // PRESERVE: a node row's If-Match stays the bare generation its handler compares (`system.trust.update`)
    let Command::Call(c) = parse_argv(&node_argv(&[
        "api",
        "call",
        "system.trust.update",
        "--file",
        "/t.json",
        "--if-match",
        "7",
    ]))
    .unwrap()
    .command
    else {
        panic!("not an api call")
    };
    assert_eq!(c.if_match_tag().as_deref(), Some("\"7\""));
    let _ = std::fs::remove_dir_all(d);
}

// S2.19 slice 15: the bucket plugin-binding verbs, beside this module's TLS fixture and helpers
#[path = "../plugin_bindings_tests.rs"]
mod plugin_bindings_tests;
// ------------------------------------------------------------------------------------------------ S2.19 slice 13

const ND13: &str = "nd_00000000000000000000000001";
const IG: &str = "ig_00000000000000000000000001";
const KEY13: &str = "ik_0123456789ABCDEFGHJKMNPQRS";

/// The eight slice 13 verbs, each with its minimal arguments (at whichever authority the caller prefixes).
fn slice13_verbs() -> [Vec<&'static str>; 8] {
    [
        vec!["system", "membership", "show"],
        vec!["system", "membership", "declare", ND13, "--if-match", "0"],
        vec!["system", "membership", "drain", ND13, "--if-match", "2"],
        vec!["system", "membership", "remove", ND13, "--if-match", "3"],
        vec![
            "system",
            "role-bindings",
            "grant",
            "--principal",
            PR,
            "--role",
            "system.infrastructure-admin",
        ],
        vec!["system", "ingress-groups", "show", IG],
        vec![
            "system",
            "ingress-groups",
            "frontend-config",
            IG,
            "--frontend",
            "public",
        ],
        vec![
            "system",
            "ingress-groups",
            "apply",
            IG,
            "--file",
            "/g.json",
            "--if-match",
            "0",
        ],
    ]
}

/// The agent's own reading of the declare and ingress group rows' `If-Match` (`cluster_dispatch.rs`, S6.23 R19 as
/// amended and S5.8 slice 2): `"r0"` names no record there (the create), any other tag is [`agent_revision_of`]'s.
fn agent_create_or_revision_of(tag: &str) -> Option<u64> {
    if tag == "\"r0\"" {
        Some(0)
    } else {
        agent_revision_of(tag)
    }
}

/// S2.19 slice 13, ALLOW: the eight cluster system verbs parse to their commands (the caller's key or none), and each
/// builds exactly its request, resolved to its registry row (the independent oracle: the route table, not this
/// crate's paths):
/// - `system membership show`: `GET /v1/system/membership`;
/// - `declare`: `PUT …/members/{node_id}`, body `{}`, `If-Match: "r0"` at `--if-match 0` (the agent's create form on
///   that row) and `"r<n>"` otherwise;
/// - `drain`: `POST …/members/{node_id}/drain`, body `{}`, `If-Match: "r<n>"`;
/// - `remove`: `DELETE …/members/{node_id}`, no body, `If-Match: "r<n>"`;
/// - `system role-bindings grant`: `POST /v1/system/role-bindings` with `{"principal_id", "role"[, "not_after"]}`;
/// - `system ingress-groups show` and `frontend-config`: `GET …/{ingress_group_id}[/frontend-config?frontend=<t>]`;
/// - `apply`: `PUT …/{ingress_group_id}` (its body is the file's, read at run) with `"r0"` or `"r<n>"`.
///
/// Each tag is one the agent's own If-Match rule reads as the revision given.
#[test]
fn s219_slice13_the_system_verbs_parse_and_build_their_requests() {
    use nv_stx_mgmt_api::route::{self, Method};
    let parse = |w: &[&str]| parse_argv(&node_argv(w)).map(|r| r.command);
    let op = |m: Method, p: &str| {
        let path = p.split_once('?').map_or(p, |(p, _)| p);
        route::resolve(m.as_str(), path)
            .map(|(row, _)| row.operation.0)
            .unwrap_or("unresolved")
    };
    let [
        show,
        declare,
        drain,
        remove,
        grant,
        ig_show,
        ig_frontend,
        ig_apply,
    ] = slice13_verbs().map(|w| parse(&w).unwrap());
    assert_eq!(show, Command::MembershipShow);
    assert_eq!(
        declare,
        Command::MembershipDeclare {
            node: ND13.to_owned(),
            if_match: 0,
            key: None,
        }
    );
    assert_eq!(
        drain,
        Command::MembershipDrain {
            node: ND13.to_owned(),
            if_match: 2,
            key: None,
        }
    );
    assert_eq!(
        remove,
        Command::MembershipRemove {
            node: ND13.to_owned(),
            if_match: 3,
            key: None,
        }
    );
    assert_eq!(
        grant,
        Command::SystemRoleBindingGrant {
            principal: PR.to_owned(),
            role: "system.infrastructure-admin",
            not_after: None,
            key: None,
        }
    );
    assert_eq!(
        ig_show,
        Command::IngressGroupShow {
            group: IG.to_owned()
        }
    );
    assert_eq!(
        ig_frontend,
        Command::IngressGroupFrontendConfig {
            group: IG.to_owned(),
            frontend: "public".to_owned(),
        }
    );
    assert_eq!(
        ig_apply,
        Command::IngressGroupApply {
            group: IG.to_owned(),
            file: PathBuf::from("/g.json"),
            if_match: 0,
            key: None,
        }
    );
    // the GETs
    for (c, path, want) in [
        (
            &show,
            "/v1/system/membership".to_owned(),
            "system.membership.get",
        ),
        (
            &ig_show,
            format!("/v1/system/ingress-groups/{IG}"),
            "system.ingress_groups.get",
        ),
        (
            &ig_frontend,
            format!("/v1/system/ingress-groups/{IG}/frontend-config?frontend=public"),
            "system.ingress_groups.frontend_config",
        ),
    ] {
        assert_eq!(crate::remote::get_target(c), Some(path.clone()));
        assert_eq!(crate::remote::installation_request(c), None);
        assert_eq!(op(Method::Get, &path), want);
    }
    // the writes
    let members = format!("/v1/system/membership/members/{ND13}");
    let (m, p, im, b, r) = crate::remote::installation_request(&declare).unwrap();
    assert_eq!(
        (m, p.clone(), im.as_deref(), b.as_deref()),
        (
            Method::Put,
            members.clone(),
            Some("\"r0\""),
            Some(&b"{}"[..])
        )
    );
    assert_eq!(op(m, &p), "system.membership.members.declare");
    assert_eq!(agent_create_or_revision_of(&im.unwrap()), Some(0));
    assert_eq!(r, format!("system membership declare {ND13} --if-match 0"));
    let declare7 = Command::MembershipDeclare {
        node: ND13.to_owned(),
        if_match: 7,
        key: Some(KEY13.to_owned()),
    };
    assert_eq!(
        parse(&[
            "system",
            "membership",
            "declare",
            ND13,
            "--if-match",
            "7",
            "--idempotency-key",
            KEY13,
        ]),
        Ok(declare7.clone())
    );
    let (_, _, im, _, _) = crate::remote::installation_request(&declare7).unwrap();
    assert_eq!(im.as_deref(), Some("\"r7\""));
    let (m, p, im, b, r) = crate::remote::installation_request(&drain).unwrap();
    assert_eq!(
        (m, p.clone(), im.as_deref(), b.as_deref()),
        (
            Method::Post,
            format!("{members}/drain"),
            Some("\"r2\""),
            Some(&b"{}"[..])
        )
    );
    assert_eq!(op(m, &p), "system.membership.members.drain");
    assert_eq!(agent_revision_of(&im.unwrap()), Some(2));
    assert_eq!(r, format!("system membership drain {ND13} --if-match 2"));
    let (m, p, im, b, _) = crate::remote::installation_request(&remove).unwrap();
    assert_eq!(
        (m, p.clone(), im.as_deref(), b),
        (Method::Delete, members, Some("\"r3\""), None)
    );
    assert_eq!(op(m, &p), "system.membership.members.remove");
    assert_eq!(agent_revision_of(&im.unwrap()), Some(3));
    let (m, p, im, b, r) = crate::remote::installation_request(&grant).unwrap();
    assert_eq!(
        (m, p.clone(), im),
        (Method::Post, "/v1/system/role-bindings".to_owned(), None)
    );
    assert_eq!(op(m, &p), "system.role_bindings.create");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&b.unwrap()).unwrap(),
        serde_json::json!({"principal_id": PR, "role": "system.infrastructure-admin"})
    );
    assert_eq!(
        r,
        format!("system role-bindings grant --principal {PR} --role system.infrastructure-admin")
    );
    // the optional expiry rides in the body and the replay line
    let bounded = parse(&[
        "system",
        "role-bindings",
        "grant",
        "--principal",
        PR,
        "--role",
        "system.super-admin",
        "--not-after",
        "2026-12-31T23:59:59.999Z",
    ])
    .unwrap();
    let (_, _, _, b, r) = crate::remote::installation_request(&bounded).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&b.unwrap()).unwrap(),
        serde_json::json!({"principal_id": PR, "role": "system.super-admin",
            "not_after": "2026-12-31T23:59:59.999Z"})
    );
    assert!(r.ends_with(" --not-after 2026-12-31T23:59:59.999Z"), "{r}");
    let (m, p, im, b, r) = crate::remote::installation_request(&ig_apply).unwrap();
    assert_eq!(
        (m, p.clone(), im.as_deref(), b),
        (
            Method::Put,
            format!("/v1/system/ingress-groups/{IG}"),
            Some("\"r0\""),
            None
        )
    );
    assert_eq!(op(m, &p), "system.ingress_groups.update");
    assert_eq!(agent_create_or_revision_of(&im.unwrap()), Some(0));
    assert_eq!(
        r,
        format!("system ingress-groups apply {IG} --file /g.json --if-match 0")
    );
    let apply5 = parse(&[
        "system",
        "ingress-groups",
        "apply",
        IG,
        "--file",
        "/g.json",
        "--if-match",
        "5",
    ])
    .unwrap();
    let (_, _, im, _, _) = crate::remote::installation_request(&apply5).unwrap();
    assert_eq!(im.as_deref(), Some("\"r5\""));
}

/// S2.19 slice 13, DENY, nothing parses (so nothing is built or sent): a missing or malformed node, principal or
/// ingress group ID (path-shaped and other-kind ones included), a role outside the two built-in system roles, a
/// frontend outside the SEAM-12 token form, an expiry outside SEAM-17 §3.4's form, a missing or malformed --if-match
/// (0 on a drain or remove, whose record must exist), a missing --file or --frontend, and each verb's options on
/// another verb.
#[test]
fn s219_slice13_bad_arguments_and_foreign_options_are_refused() {
    let parse = |w: &[&str]| parse_argv(&node_argv(w)).map(|r| r.command);
    let membership = |verb: &'static str, id: &str, g: &str| {
        parse(&["system", "membership", verb, id, "--if-match", g])
    };
    let grant = |p: &str, role: &str| {
        parse(&[
            "system",
            "role-bindings",
            "grant",
            "--principal",
            p,
            "--role",
            role,
        ])
    };
    let frontend = |id: &str, t: &str| {
        parse(&[
            "system",
            "ingress-groups",
            "frontend-config",
            id,
            "--frontend",
            t,
        ])
    };
    let apply = |id: &str, g: &str| {
        parse(&[
            "system",
            "ingress-groups",
            "apply",
            id,
            "--file",
            "/g.json",
            "--if-match",
            g,
        ])
    };
    let long = "a".repeat(33);
    let ig_path = format!("{IG}/frontend-config");
    let nd_path = format!("{ND13}/drain");
    for (why, r) in [
        // IDs
        ("node", membership("declare", "nd_nope", "0")),
        ("path-shaped node", membership("drain", &nd_path, "1")),
        ("node kind", membership("remove", IG, "1")),
        ("principal", grant("pr_nope", "system.super-admin")),
        ("principal kind", grant(ND13, "system.super-admin")),
        (
            "ingress group",
            parse(&["system", "ingress-groups", "show", "ig_nope"]),
        ),
        (
            "path-shaped group",
            parse(&["system", "ingress-groups", "show", &ig_path]),
        ),
        ("group kind", apply(ND13, "0")),
        ("group in frontend-config", frontend("ig_x", "public")),
        // roles
        ("namespace role", grant(PR, "namespace.admin")),
        ("unknown system role", grant(PR, "system.admin")),
        ("role case", grant(PR, "System.Super-Admin")),
        // frontend tokens
        ("leading digit token", frontend(IG, "9public")),
        ("upper case token", frontend(IG, "Public")),
        ("token with a dot", frontend(IG, "pub.lic")),
        ("token with a query", frontend(IG, "public&x=1")),
        ("token too long", frontend(IG, &long)),
        // revisions
        ("drain at r0", membership("drain", ND13, "0")),
        ("remove at r0", membership("remove", ND13, "0")),
        ("tag form", membership("declare", ND13, "r1")),
        ("leading zero", membership("declare", ND13, "01")),
        ("negative", membership("drain", ND13, "-1")),
        ("not a number", apply(IG, "2x")),
        ("leading zero apply", apply(IG, "00")),
        ("quoted", apply(IG, "\"r0\"")),
    ] {
        assert!(r.is_err(), "{why}: {r:?}");
    }
    let not_after = |t: &str| {
        parse(&[
            "system",
            "role-bindings",
            "grant",
            "--principal",
            PR,
            "--role",
            "system.super-admin",
            "--not-after",
            t,
        ])
    };
    for t in [
        "2026-12-31T00:00:00Z",          // no milliseconds
        "2026-12-31T00:00:00.000+00:00", // not UTC Z
        "2026-12-31 00:00:00.000Z",      // no T
        "2026-02-30T00:00:00.000Z",      // no such day
        "1969-12-31T23:59:59.999Z",      // before 1970: CP-023 refuses it
        "9999-12-31T23:59:59.999Z",      // past what CP-023's u64 nanoseconds hold
        "tomorrow",
    ] {
        assert!(not_after(t).is_err(), "--not-after {t}");
    }
    assert!(not_after("2554-07-21T23:34:33.709Z").is_ok());
    for bad in [
        // missing pieces
        &["system", "membership", "declare", ND13][..],
        &["system", "membership", "drain", ND13],
        &["system", "membership", "remove", ND13],
        &["system", "membership", "declare", "--if-match", "0"],
        &["system", "membership", "show", ND13],
        &["system", "role-bindings", "grant", "--principal", PR],
        &[
            "system",
            "role-bindings",
            "grant",
            "--role",
            "system.super-admin",
        ],
        &["system", "ingress-groups", "show"],
        &["system", "ingress-groups", "frontend-config", IG],
        &["system", "ingress-groups", "apply", IG, "--if-match", "0"],
        &["system", "ingress-groups", "apply", IG, "--file", "/g.json"],
        // option ownership
        &["system", "membership", "show", "--if-match", "1"],
        &["system", "membership", "show", "--idempotency-key", KEY13],
        &[
            "system",
            "membership",
            "declare",
            ND13,
            "--if-match",
            "0",
            "--file",
            "/g.json",
        ],
        &[
            "system",
            "membership",
            "drain",
            ND13,
            "--if-match",
            "1",
            "--principal",
            PR,
        ],
        &[
            "system",
            "membership",
            "remove",
            ND13,
            "--if-match",
            "1",
            "--node",
            ND13,
        ],
        &[
            "system",
            "membership",
            "declare",
            ND13,
            "--if-match",
            "0",
            "--namespace",
            NS,
        ],
        &[
            "system",
            "role-bindings",
            "grant",
            "--principal",
            PR,
            "--role",
            "system.super-admin",
            "--if-match",
            "1",
        ],
        &[
            "system",
            "role-bindings",
            "grant",
            "--principal",
            PR,
            "--role",
            "system.super-admin",
            "--frontend",
            "public",
        ],
        &[
            "system",
            "ingress-groups",
            "show",
            IG,
            "--frontend",
            "public",
        ],
        &[
            "system",
            "ingress-groups",
            "show",
            IG,
            "--idempotency-key",
            KEY13,
        ],
        &[
            "system",
            "ingress-groups",
            "frontend-config",
            IG,
            "--frontend",
            "public",
            "--idempotency-key",
            KEY13,
        ],
        &[
            "system",
            "ingress-groups",
            "frontend-config",
            IG,
            "--frontend",
            "public",
            "--if-match",
            "1",
        ],
        &[
            "system",
            "ingress-groups",
            "apply",
            IG,
            "--file",
            "/g.json",
            "--if-match",
            "0",
            "--not-after",
            "2026-12-31T00:00:00.000Z",
        ],
        // the new options on slice 11's grant, and slice 11's --namespace on the system grant
        &[
            "namespace",
            "role-bindings",
            "grant",
            "--namespace",
            NS,
            "--principal",
            PR,
            "--role",
            "namespace.admin",
            "--not-after",
            "2026-12-31T00:00:00.000Z",
        ],
        &[
            "system",
            "role-bindings",
            "grant",
            "--namespace",
            NS,
            "--principal",
            PR,
            "--role",
            "system.super-admin",
        ],
        &[
            "racks",
            "snapshot",
            "--namespace",
            NS,
            "--frontend",
            "public",
        ],
        // a bad key
        &[
            "system",
            "membership",
            "drain",
            ND13,
            "--if-match",
            "1",
            "--idempotency-key",
            "short",
        ],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
}

/// S2.19 slice 13 (SEAM-17 INV-MGT-03), decided before any connection.
/// - DENY: each of the eight verbs at node authority is refused (the routes are agent.mgmt.cluster's; the node
///   listener would answer 421) and nothing reaches the endpoint, a listener that sees no connection.
/// - ALLOW: each parses to a remote command at `--authority cluster`; a `system` verb outside slice 13's stays refused
///   there.
#[test]
fn s219_slice13_the_system_verbs_are_served_only_at_cluster_authority() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    for w in slice13_verbs() {
        let mut v = node_argv(&["--authority", "cluster"]);
        v.extend_from_slice(&w);
        assert!(
            matches!(profile::parse(&v, &no_env), Ok(Invocation::Remote(_))),
            "{w:?}: {:?}",
            profile::parse(&v, &no_env).err()
        );
        let mut node = vec!["--endpoint", ep.as_str(), "--ca-file", "/c"];
        node.extend_from_slice(&w);
        let e = profile::parse(&node, &no_env).err().unwrap();
        assert!(e.contains("is a cluster-authority route"), "{w:?}: {e}");
        assert!(
            e.contains(&w[..3].join(" ")),
            "the refusal names the verb: {e}"
        );
    }
    assert!(
        l.accept().is_err(),
        "a connection reached the endpoint at node authority"
    );
    for w in [
        &["system", "health", "show"][..],
        &["system", "metrics"],
        &["system", "observability", "show"],
    ] {
        let mut v = node_argv(&["--authority", "cluster"]);
        v.extend_from_slice(w);
        let e = profile::parse(&v, &no_env).err().unwrap();
        assert!(
            e.starts_with("authority cluster is not supported by this nv-stxctl build"),
            "{w:?}: {e}"
        );
    }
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

/// What one cluster verb run sent and printed.
struct Ran {
    code: u8,
    out: String,
    err: String,
    head: String,
    body: Vec<u8>,
}

/// One verb at cluster authority against `response`, through the real profile grammar and runner.
fn run_cluster(words: &[&str], response: Vec<u8>) -> Ran {
    let d = tmp("s13");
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
    Ran {
        code,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
        head,
        body,
    }
}

/// S2.19 slice 13, end to end over the pinned TLS fixture at cluster authority (the server keeps the request head and
/// body bytes). ALLOW, each verb sends exactly one request: its request line, the bearer in the Authorization header
/// only, the If-Match tag (`"r0"` for a declare or apply at 0), the Idempotency-Key on each write (the caller's when
/// given, else a generated valid one) and none on a read, and the body bytes: `{}` for a declare and a drain, none for
/// a remove, the grant's JSON, the apply file's exact bytes; a 2xx exits 0 and prints the body. DENY: a 403 exits 4
/// and names the key that replays the write; an apply file over the row's bound exits 2 before any connection.
#[test]
fn s219_slice13_the_system_verbs_run_over_tls_with_their_exact_requests() {
    const DENIED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"T\",\"status\":403,\
\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    let d = tmp("s13-files");
    let f = d.join("g.json");
    // the file's bytes go out as they are: no re-encoding, the odd spacing and trailing newline kept
    let doc = b"{ \"group_id\" : \"ig_00000000000000000000000001\",\"endpoints\":[] }\n";
    std::fs::write(&f, doc).unwrap();
    let file = f.to_str().unwrap().to_owned();
    let header = |head: &str, name: &str| {
        head.lines()
            .find_map(|l| l.strip_prefix(&format!("{name}: ")))
            .map(str::to_owned)
    };
    let grant_json = serde_json::to_vec(
        &serde_json::json!({"principal_id": PR, "role": "system.super-admin",
            "not_after": "2027-01-01T00:00:00.000Z"}),
    )
    .unwrap();
    // (words, request line, If-Match, keyed, body)
    type Case<'a> = (Vec<&'a str>, String, Option<&'a str>, bool, Vec<u8>);
    let cases: Vec<Case<'_>> = vec![
        (
            vec!["system", "membership", "show"],
            "GET /v1/system/membership HTTP/1.1".to_owned(),
            None,
            false,
            Vec::new(),
        ),
        (
            vec!["system", "membership", "declare", ND13, "--if-match", "0"],
            format!("PUT /v1/system/membership/members/{ND13} HTTP/1.1"),
            Some("\"r0\""),
            true,
            b"{}".to_vec(),
        ),
        (
            vec![
                "system",
                "membership",
                "drain",
                ND13,
                "--if-match",
                "4",
                "--idempotency-key",
                KEY13,
            ],
            format!("POST /v1/system/membership/members/{ND13}/drain HTTP/1.1"),
            Some("\"r4\""),
            true,
            b"{}".to_vec(),
        ),
        (
            vec!["system", "membership", "remove", ND13, "--if-match", "5"],
            format!("DELETE /v1/system/membership/members/{ND13} HTTP/1.1"),
            Some("\"r5\""),
            true,
            Vec::new(),
        ),
        (
            vec![
                "system",
                "role-bindings",
                "grant",
                "--principal",
                PR,
                "--role",
                "system.super-admin",
                "--not-after",
                "2027-01-01T00:00:00.000Z",
            ],
            "POST /v1/system/role-bindings HTTP/1.1".to_owned(),
            None,
            true,
            grant_json,
        ),
        (
            vec!["system", "ingress-groups", "show", IG],
            format!("GET /v1/system/ingress-groups/{IG} HTTP/1.1"),
            None,
            false,
            Vec::new(),
        ),
        (
            vec![
                "system",
                "ingress-groups",
                "frontend-config",
                IG,
                "--frontend",
                "edge-1",
            ],
            format!("GET /v1/system/ingress-groups/{IG}/frontend-config?frontend=edge-1 HTTP/1.1"),
            None,
            false,
            Vec::new(),
        ),
        (
            vec![
                "system",
                "ingress-groups",
                "apply",
                IG,
                "--file",
                &file,
                "--if-match",
                "0",
            ],
            format!("PUT /v1/system/ingress-groups/{IG} HTTP/1.1"),
            Some("\"r0\""),
            true,
            doc.to_vec(),
        ),
    ];
    for (words, line, tag, keyed, body) in &cases {
        let ran = run_cluster(words, json_response(200, "{\"ok\":true}"));
        assert_eq!(ran.code, 0, "{words:?}: {}", ran.err);
        assert_eq!(ran.out.trim_end(), "{\"ok\":true}", "{words:?}");
        assert_eq!(ran.head.lines().next(), Some(line.as_str()), "{}", ran.head);
        assert!(!line.contains(TOKEN), "a credential in the URL: {line}");
        assert_eq!(
            header(&ran.head, "Authorization").as_deref(),
            Some(format!("Bearer {TOKEN}").as_str())
        );
        assert_eq!(
            header(&ran.head, "If-Match").as_deref(),
            *tag,
            "{}",
            ran.head
        );
        let key = header(&ran.head, "Idempotency-Key");
        assert_eq!(key.is_some(), *keyed, "{}", ran.head);
        if let Some(k) = &key {
            assert!(nv_stx_mgmt_api::package::idempotency(k).is_ok(), "{k}");
            if words.contains(&"--idempotency-key") {
                assert_eq!(k, KEY13);
            }
        }
        assert_eq!(&ran.body, body, "{words:?}");
        assert_eq!(
            header(&ran.head, "Content-Length").is_some(),
            !body.is_empty(),
            "{}",
            ran.head
        );
    }
    // DENY: the server's refusal exits by its kind and names the key that replays the very same write
    let drain = [
        "system",
        "membership",
        "drain",
        ND13,
        "--if-match",
        "4",
        "--idempotency-key",
        KEY13,
    ];
    let ran = run_cluster(&drain, json_response(403, DENIED));
    assert_eq!(ran.code, 4, "{}", ran.err);
    assert!(
        ran.err.contains(&format!(
            "replay: nv-stxctl ... system membership drain {ND13} --if-match 4 --idempotency-key {KEY13}"
        )),
        "{}",
        ran.err
    );
    // DENY: a file over the route's bound, refused before any connection (nothing listens on port 1)
    std::fs::write(&f, vec![b' '; crate::remote::INGRESS_GROUP_MAX_BYTES + 1]).unwrap();
    let tok = token_file(&d);
    let (_, ca) = card(&d);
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
    argv.extend_from_slice(&[
        "system",
        "ingress-groups",
        "apply",
        IG,
        "--file",
        &file,
        "--if-match",
        "2",
    ]);
    let Ok(Invocation::Remote(r)) = profile::parse(&argv, &no_env) else {
        panic!("{argv:?} did not parse");
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_with(&r, &|_| true, &mut out, &mut err);
    let err = String::from_utf8(err).unwrap();
    assert_eq!(code, crate::remote::EXIT_USAGE, "{err}");
    assert!(err.contains("takes at most 16384"), "{err}");
    let _ = std::fs::remove_dir_all(d);
}

/// The route's own bound is the one `system ingress-groups apply` holds a file to (the registry row, an independent
/// source).
#[test]
fn s219_slice13_the_ingress_group_bound_is_the_rows() {
    let row = nv_stx_mgmt_api::route::ROUTES
        .iter()
        .find(|r| r.operation.0 == "system.ingress_groups.update")
        .unwrap();
    assert_eq!(
        row.body,
        nv_stx_mgmt_api::route::BodyKind::Json {
            max_bytes: u32::try_from(crate::remote::INGRESS_GROUP_MAX_BYTES).unwrap()
        }
    );
}

// S2.19 slice 14: the limits verbs' tests share this module's TLS fixture and helpers
#[path = "../limits_tests.rs"]
mod limits_tests;

// S2.19: the usage verbs' tests, with this module's TLS fixture and slice 14's cluster runner
#[path = "../scope_usage_tests.rs"]
mod scope_usage_tests;

/// S2.19 slice 16: the time policy, bucket integrity and backup policy verbs (their own file, with this module's TLS
/// fixture and helpers).
#[path = "../settings_tests.rs"]
mod settings_tests;

/// S2.19 slice C17: `plugins installations list`, `tenant plugin-installations create|list|show` and `namespace backups
/// create|show` (their own file, with this module's TLS fixture and helpers).
#[path = "../c17_tests.rs"]
mod c17_tests;
