//! S2.19: `tenant usage show` and `namespace usage show` at cluster authority (`tenants.usage.get`,
//! `namespaces.usage.get`, CP-023 forwarding to CP-019). A child of `racks::tests` (declared there with a `path`
//! attribute) so it shares that module's pinned TLS fixture and helpers and slice 14's cluster runner. Every token here
//! is an obvious fake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::TcpListener;

use nv_stx_mgmt_api::route::{self, BodyKind, IdempotencyRule, Method, RevisionRule};

use super::limits_tests::run_cluster_output;
use super::{NS, TOKEN, json_response, no_env, node_argv};
use crate::profile::{self, Invocation};
use crate::remote::{Command, EXIT_USAGE, Inventory, get_target, parse_argv, scope_usage_table};

const TN: &str = "tn_00000000000000000000000001";
const PR: &str = "pr_0000000000000000000000000z";

/// The two read rows, each with its `show` as typed.
fn shows() -> [(&'static str, Vec<&'static str>); 2] {
    [
        (
            "tenants.usage.get",
            vec!["tenant", "usage", "show", "--tenant", TN],
        ),
        (
            "namespaces.usage.get",
            vec!["namespace", "usage", "show", "--namespace", NS],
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

/// A tenant's view (CP-019's `metadata.tenant_usage.get` shape: no owners, an unreadable-namespace count).
const TENANT_VIEW: &str = r#"{"scope":"tenant","dimensions":[{"dimension":"logical_total_bytes","unit":"bytes","usage":{"committed":"4096","reserved":"0","coverage":"partial","uncounted_buckets":"1","unreadable_namespaces":"2"}}]}"#;
/// A namespace's view (owners, no unreadable-namespace count).
const NAMESPACE_VIEW: &str = r#"{"scope":"namespace","dimensions":[{"dimension":"logical_total_bytes","unit":"bytes","usage":{"committed":"18446744073709551615","reserved":"512","coverage":"complete","uncounted_buckets":"0"},"owners":[{"principal_id":"pr_0000000000000000000000000z","buckets":"3","committed":"4096","reserved":"512","counted":true},{"principal_id":"pr_00000000000000000000000010","buckets":"1","committed":"0","reserved":"0","counted":false}]}]}"#;

/// S2.19, ALLOW: the two usage verbs parse to their commands, and each builds exactly one `GET` of its scope's `/usage`
/// path, resolving to its registry row (the independent oracle: the route table, not this crate's paths). The rows
/// take no body, no revision and no idempotency key (usage is server-owned: no ETag).
#[test]
fn s219_usage_verbs_parse_and_build_their_requests() {
    let parse = |w: &[&str]| parse_argv(&node_argv(w)).map(|r| r.command);
    assert_eq!(
        parse(&shows()[0].1).unwrap(),
        Command::Inventory(Inventory::TenantUsage {
            tenant: TN.to_owned()
        })
    );
    assert_eq!(
        parse(&shows()[1].1).unwrap(),
        Command::Inventory(Inventory::NamespaceUsage {
            namespace: NS.to_owned()
        })
    );
    for (operation, w) in shows() {
        let c = parse(&w).unwrap();
        let target = get_target(&c).unwrap();
        assert_eq!(op("GET", &target), operation, "{w:?}");
        let r = row(operation);
        assert_eq!(
            (r.method, r.body, r.revision, r.idempotency),
            (
                Method::Get,
                BodyKind::None,
                RevisionRule::None,
                IdempotencyRule::NotApplicable
            ),
            "{operation}"
        );
        assert_eq!(
            (r.authorities.node, r.authorities.cluster),
            (false, true),
            "{operation}"
        );
    }
}

/// S2.19, DENY, nothing built: a missing or malformed ID (path-shaped and other-kind ones included), the other scope's
/// ID option, `--user`, `--bucket-id`, a write's options, `usage metered`'s range options, and a usage verb the
/// registry has no row for (`user usage show`, `tenant usage list`).
#[test]
fn s219_usage_verbs_refuse_bad_ids_and_foreign_options() {
    let parse = |w: &[&str]| parse_argv(&node_argv(w)).map(|r| r.command);
    let refused: [&[&str]; 18] = [
        &["tenant", "usage", "show"],
        &["tenant", "usage", "show", "--tenant", "tn_nope"],
        &[
            "tenant",
            "usage",
            "show",
            "--tenant",
            "tn_00000000000000000000000001/x",
        ],
        &["tenant", "usage", "show", "--tenant", NS],
        &["namespace", "usage", "show"],
        &["namespace", "usage", "show", "--namespace", "ns_nope"],
        &[
            "namespace",
            "usage",
            "show",
            "--namespace",
            "ns_00000000000000000000000001/..",
        ],
        &["namespace", "usage", "show", "--namespace", TN],
        &["tenant", "usage", "show", "--tenant", TN, "--namespace", NS],
        &[
            "namespace",
            "usage",
            "show",
            "--namespace",
            NS,
            "--tenant",
            TN,
        ],
        &["tenant", "usage", "show", "--tenant", TN, "--user", PR],
        &[
            "namespace",
            "usage",
            "show",
            "--namespace",
            NS,
            "--bucket-id",
            "bk_00000000000000000000000001",
        ],
        &[
            "tenant", "usage", "show", "--tenant", TN, "--file", "/u.json",
        ],
        &[
            "namespace",
            "usage",
            "show",
            "--namespace",
            NS,
            "--if-match",
            "2",
        ],
        &["tenant", "usage", "show", "--tenant", TN, "--from", "1"],
        &[
            "namespace",
            "usage",
            "show",
            "--namespace",
            NS,
            "--limit",
            "5",
        ],
        &["user", "usage", "show", "--tenant", TN, "--user", PR],
        &["tenant", "usage", "list", "--tenant", TN],
    ];
    for w in refused {
        assert!(parse(w).is_err(), "{w:?}: {:?}", parse(w));
    }
    let e = parse(&["tenant", "usage", "show", "--tenant", TN, "--namespace", NS]).unwrap_err();
    assert!(
        e.contains("--namespace does not belong to `tenant usage show`"),
        "{e}"
    );
    let e = parse(&["namespace", "usage", "show", "--namespace", "ns_nope"]).unwrap_err();
    assert!(e.contains("is not a namespace ID"), "{e}");
    // PRESERVE: `usage metered` is a different verb, unchanged
    assert!(matches!(
        parse(&[
            "usage",
            "metered",
            "--tenant",
            TN,
            "--namespace",
            NS,
            "--from",
            "1",
            "--to",
            "2",
        ]),
        Ok(Command::UsageMetered(_))
    ));
}

/// S2.19 (SEAM-17 INV-MGT-03), DENY: each usage verb at node authority is refused before any connection, and nothing
/// is sent: run through the whole CLI against a listener that never sees a connection.
#[test]
fn s219_deny_the_usage_verbs_at_node_authority_send_nothing() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    for (_, w) in shows() {
        let e = profile::parse(&node_argv(&w), &no_env).err().unwrap();
        assert!(e.contains("is a cluster-authority route"), "{w:?}: {e}");
        let mut argv = vec!["--endpoint", ep.as_str(), "--ca-file", "/c"];
        argv.extend_from_slice(&w);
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

/// S2.19, ALLOW: each usage verb parses to a remote invocation at `--authority cluster`.
#[test]
fn s219_allow_the_usage_verbs_at_cluster_authority() {
    for (_, w) in shows() {
        let mut v = node_argv(&["--authority", "cluster"]);
        v.extend_from_slice(&w);
        assert!(
            matches!(profile::parse(&v, &no_env), Ok(Invocation::Remote(_))),
            "{w:?}: {:?}",
            profile::parse(&v, &no_env).err()
        );
    }
}

/// S2.19, end to end over the pinned TLS fixture at cluster authority. ALLOW: each show sends one `GET` of its scope's
/// `/usage` path with the bearer in the Authorization header only, no body, no `If-Match` and no `Idempotency-Key`,
/// and prints the 200 body byte for byte (a 20-digit decimal kept exact). Under `--output table` it prints the usage
/// table. DENY: a 403 exits 4, a 503 `dependency_unavailable` (CP-023's answer when CP-019 is not reached) exits 10.
#[test]
fn s219_the_usage_verbs_run_over_tls() {
    const DENIED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"T\",\"status\":403,\
\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    const UNAVAILABLE: &str = "{\"type\":\"urn:nv-stx:problem:dependency_unavailable\",\"title\":\"T\",\
\"status\":503,\"code\":\"dependency_unavailable\",\"detail_code\":\"ERR_DEPENDENCY_UNAVAILABLE\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"backoff\"},\"effect\":\"none\"}";
    for ((operation, w), view) in shows().into_iter().zip([TENANT_VIEW, NAMESPACE_VIEW]) {
        let (code, out, err, head, body) = run_cluster_output("json", &w, json_response(200, view));
        assert_eq!(code, 0, "{w:?}: {err}");
        assert_eq!(out.trim_end(), view);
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
        assert!(!head.contains("Idempotency-Key"), "{head}");
        assert!(body.is_empty());
        // the table, from the same body
        let (code, out, err, _, _) = run_cluster_output("table", &w, json_response(200, view));
        assert_eq!(code, 0, "{w:?}: {err}");
        assert_eq!(out, scope_usage_table(view.as_bytes()).unwrap(), "{w:?}");
        // DENY: the server's refusals exit by their kinds
        let (code, _, err, _, _) = run_cluster_output("json", &w, json_response(403, DENIED));
        assert_eq!(code, 4, "{w:?}: {err}");
        let (code, _, err, _, _) = run_cluster_output("json", &w, json_response(503, UNAVAILABLE));
        assert_eq!(code, 10, "{w:?}: {err}");
    }
}

/// S2.19: the usage table. A tenant's view: SCOPE, then one row per dimension with its unreadable-namespace count. A
/// namespace's view: `-` for that count, then one row per bucket owner with COUNTED yes or no. The numbers are the
/// server's strings (a u64::MAX kept). A body that is not a `UsageView` gives no table (the raw body is printed).
#[test]
fn s219_the_usage_table() {
    let cells = |t: &str| -> Vec<Vec<String>> {
        t.lines()
            .map(|l| l.split_whitespace().map(str::to_owned).collect())
            .collect()
    };
    let t = scope_usage_table(TENANT_VIEW.as_bytes()).unwrap();
    assert_eq!(
        cells(&t),
        [
            vec!["SCOPE", "tenant"],
            vec![
                "DIMENSION",
                "UNIT",
                "COMMITTED",
                "RESERVED",
                "COVERAGE",
                "UNCOUNTED-BUCKETS",
                "UNREADABLE-NAMESPACES"
            ],
            vec![
                "logical_total_bytes",
                "bytes",
                "4096",
                "0",
                "partial",
                "1",
                "2"
            ],
        ]
    );
    let t = scope_usage_table(NAMESPACE_VIEW.as_bytes()).unwrap();
    assert_eq!(
        cells(&t),
        [
            vec!["SCOPE", "namespace"],
            vec![
                "DIMENSION",
                "UNIT",
                "COMMITTED",
                "RESERVED",
                "COVERAGE",
                "UNCOUNTED-BUCKETS",
                "UNREADABLE-NAMESPACES"
            ],
            vec![
                "logical_total_bytes",
                "bytes",
                "18446744073709551615",
                "512",
                "complete",
                "0",
                "-"
            ],
            vec![
                "OWNER",
                "DIMENSION",
                "BUCKETS",
                "COMMITTED",
                "RESERVED",
                "COUNTED"
            ],
            vec![PR, "logical_total_bytes", "3", "4096", "512", "yes"],
            vec![
                "pr_00000000000000000000000010",
                "logical_total_bytes",
                "1",
                "0",
                "0",
                "no"
            ],
        ]
    );
    // no dimension counted yet: the header alone, no owner section
    let t = scope_usage_table(br#"{"scope":"namespace","dimensions":[]}"#).unwrap();
    assert_eq!(cells(&t).len(), 2, "{t}");
    for bad in [
        &b"{}"[..],
        br#"{"scope":"tenant"}"#,
        br#"{"scope":"tenant","dimensions":[{"dimension":"d","unit":"u","usage":{"committed":1}}]}"#,
        b"not json",
    ] {
        assert!(
            scope_usage_table(bad).is_none(),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
}
