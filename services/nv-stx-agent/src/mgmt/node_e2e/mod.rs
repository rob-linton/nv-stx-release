//! S2.19 slice 8: the node real stack. The shipping `nv-stxctl` runs against `agent.mgmt` served in process over real
//! TLS ([`stack_tests::NodeStack`], once per test binary), for the 12 system and 9 node verbs (plan
//! `PLANS/implementation/notes/S2.19-agent-cli.md` §1.3, §3 "Node authority", D9: one test binary).
//!
//! - **Cases are rows** ([`SYSTEM`], [`NODE`]): the verb's argv, who runs it, and ALLOW or DENY with the error kind. A
//!   later slice adds rows, not functions.
//! - **ALLOW**: exit 0, and the envelope's `result` equals the body the test's own pinned client gets for the same
//!   request ([`stack::NodeStack::ask`]; method and path from the operation's registry row, never the CLI's builders),
//!   `operation` names the row's operation, and `http_status` is the oracle's.
//! - **DENY**: the exit code `schemas/errors/cli-exit-codes.v1.toml` gives the kind ([`stack::exit_for`]), `error.kind`
//!   is that kind, and `error.problem` is the problem the oracle gets for the same request with the same credential
//!   (request ID aside).
//! - **Which denies** ([`every_verb_has_the_cases_its_route_spec_requires`], from `RouteSpec`): every `agent.mgmt` row
//!   but the login needs a session (SEAM-17 OD-MGT-27), so every verb has an unauthenticated case (a token the node
//!   never issued, 401, exit 3); a row with `roles` also has a permission case (403, exit 4) for a caller holding none
//!   of them. None of the 21 operations is unauthenticated, so no verb lacks a protected case. `local.node.claim` is
//!   `LocalOnly` with no roles: its gate is the socket peer's uid, driven over the local socket
//!   ([`node_claim_allow_and_deny_over_the_local_socket`]).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

// a `*_tests.rs` file: the EX-D0-07 exec-site scanner skips test files, and this one runs cargo and nv-stxctl
mod stack_tests;
use stack_tests as stack;

use std::sync::Arc;

use nv_stx_mgmt_api::route::{ROUTES, RouteClass, RouteSpec};
use serde_json::{Value, json};

pub(crate) use stack::build_bin;
use stack::{NodeStack, PW, TRUST_GENERATION, Who, exit_for};

/// The `Idempotency-Key` every `trust update` row sends (the oracle replays it: the stored answer is the oracle body).
const TRUST_KEY: &str = "ik_nodee2etrustupdate000001";
/// The `--if-match` of `trust update`: the generation in force when the stack starts.
const TRUST_IF_MATCH: &str = "5";

/// What a row expects.
#[derive(Clone, Copy, Debug)]
enum Expect {
    /// Exit 0, `result` the oracle's body.
    Allow,
    /// Refused with this error kind.
    Deny(&'static str),
}

/// One row: `argv` after the profile flags, run as `who`. `{op}` is the stack's operation ID, `{policy}` the next
/// trust policy's file.
#[derive(Clone, Copy, Debug)]
struct Case {
    op: &'static str,
    argv: &'static [&'static str],
    who: Who,
    expect: Expect,
}

const fn allow(op: &'static str, argv: &'static [&'static str]) -> Case {
    Case {
        op,
        argv,
        who: Who::Admin,
        expect: Expect::Allow,
    }
}

const fn deny(
    op: &'static str,
    argv: &'static [&'static str],
    who: Who,
    kind: &'static str,
) -> Case {
    Case {
        op,
        argv,
        who,
        expect: Expect::Deny(kind),
    }
}

const UNAUTH: &str = "unauthenticated";
const DENIED: &str = "permission_denied";

const HEALTH: &[&str] = &["health", "show"];
const CAPS: &[&str] = &["capabilities", "show"];
const READY: &[&str] = &["readiness", "show"];
const MATRIX: &[&str] = &["api", "matrix"];
const SYS_HEALTH: &[&str] = &["system", "health", "show"];
const FOOTPRINT: &[&str] = &["node", "footprint"];
const CONFIG_SHOW: &[&str] = &["config", "show"];
const CONFIG_EXPORT: &[&str] = &["config", "export"];
const TRUST_SHOW: &[&str] = &["trust", "show"];
/// S2.19 slice 13: the declarative read, the same request as `trust show`.
const TRUST_GET: &[&str] = &["trust", "get"];
const TRUST_UPDATE: &[&str] = &[
    "trust",
    "update",
    "--file",
    "{policy}",
    "--if-match",
    TRUST_IF_MATCH,
    "--idempotency-key",
    TRUST_KEY,
];
const OPS_LIST: &[&str] = &["operations", "list"];
const OPS_SHOW: &[&str] = &["operations", "show", "{op}"];

/// The 12 system verbs (`trust get` is `system.trust.get` again, the declarative read of S2.19 slice 13). Order matters
/// only for `trust`: the `trust show` and `trust get` rows run before the `trust update` ALLOW.
#[rustfmt::skip]
const SYSTEM: &[Case] = &[
    allow("discovery.health.get", HEALTH),
    deny("discovery.health.get", HEALTH, Who::Unknown, UNAUTH),
    allow("discovery.capabilities.get", CAPS),
    deny("discovery.capabilities.get", CAPS, Who::Unknown, UNAUTH),
    allow("discovery.readiness.get", READY),
    deny("discovery.readiness.get", READY, Who::Unknown, UNAUTH),
    allow("discovery.openapi.get", MATRIX),
    deny("discovery.openapi.get", MATRIX, Who::Unknown, UNAUTH),
    allow("discovery.system_health.get", SYS_HEALTH),
    deny("discovery.system_health.get", SYS_HEALTH, Who::Unknown, UNAUTH),
    allow("system.footprint.get", FOOTPRINT),
    deny("system.footprint.get", FOOTPRINT, Who::Unknown, UNAUTH),
    deny("system.footprint.get", FOOTPRINT, Who::Restricted, DENIED),
    deny("system.footprint.get", FOOTPRINT, Who::ReadOnly, DENIED),
    allow("system.config.get", CONFIG_SHOW),
    deny("system.config.get", CONFIG_SHOW, Who::Unknown, UNAUTH),
    deny("system.config.get", CONFIG_SHOW, Who::Restricted, DENIED),
    deny("system.config.get", CONFIG_SHOW, Who::Operator, DENIED),
    allow("system.config.export", CONFIG_EXPORT),
    deny("system.config.export", CONFIG_EXPORT, Who::Unknown, UNAUTH),
    deny("system.config.export", CONFIG_EXPORT, Who::Restricted, DENIED),
    deny("system.config.export", CONFIG_EXPORT, Who::Operator, DENIED),
    allow("system.trust.get", TRUST_SHOW),
    deny("system.trust.get", TRUST_SHOW, Who::Unknown, UNAUTH),
    deny("system.trust.get", TRUST_SHOW, Who::Restricted, DENIED),
    deny("system.trust.get", TRUST_SHOW, Who::Operator, DENIED),
    allow("system.trust.get", TRUST_GET),
    deny("system.trust.get", TRUST_GET, Who::Unknown, UNAUTH),
    deny("system.trust.get", TRUST_GET, Who::Restricted, DENIED),
    deny("system.trust.get", TRUST_GET, Who::Operator, DENIED),
    deny("system.trust.update", TRUST_UPDATE, Who::Unknown, UNAUTH),
    deny("system.trust.update", TRUST_UPDATE, Who::Restricted, DENIED),
    deny("system.trust.update", TRUST_UPDATE, Who::Operator, DENIED),
    allow("system.trust.update", TRUST_UPDATE),
    allow("operations.list", OPS_LIST),
    deny("operations.list", OPS_LIST, Who::Unknown, UNAUTH),
    allow("operations.get", OPS_SHOW),
    deny("operations.get", OPS_SHOW, Who::Unknown, UNAUTH),
    // S6-R15: another principal's operation is the concealed 404, never its record
    deny("operations.get", OPS_SHOW, Who::ReadOnly, "not_found"),
];

const NODE_SHOW: &[&str] = &["node", "show"];
const NODE_ROLES: &[&str] = &["node", "roles"];
const NODE_SERVICES: &[&str] = &["node", "services"];
const NODE_OWNERSHIP: &[&str] = &["node", "ownership", "list"];
const NODE_TOPOLOGY: &[&str] = &["node", "topology", "show"];
const NODE_POLICY: &[&str] = &["node", "resource-policy", "get"];
const NODE_RESERVATIONS: &[&str] = &["node", "reservations", "show"];
const NODE_INVENTORY: &[&str] = &["node", "inventory", "show"];

/// The 8 node verbs on `agent.mgmt` (the ninth, `node claim`, is on the local socket). Rows of node.admin alone are
/// refused to a `node.operator`. No account `system.accounts.create` can make lacks all of node.admin, node.operator and
/// node.read-only (it grants only node.operator and node.read-only), so on those rows the caller holding none is the
/// claim's restricted host-maintenance session.
#[rustfmt::skip]
const NODE: &[Case] = &[
    allow("system.nodes.get", NODE_SHOW),
    deny("system.nodes.get", NODE_SHOW, Who::Unknown, UNAUTH),
    deny("system.nodes.get", NODE_SHOW, Who::Restricted, DENIED),
    allow("system.nodes.roles.list", NODE_ROLES),
    deny("system.nodes.roles.list", NODE_ROLES, Who::Unknown, UNAUTH),
    deny("system.nodes.roles.list", NODE_ROLES, Who::Restricted, DENIED),
    allow("system.nodes.services.list", NODE_SERVICES),
    deny("system.nodes.services.list", NODE_SERVICES, Who::Unknown, UNAUTH),
    deny("system.nodes.services.list", NODE_SERVICES, Who::Restricted, DENIED),
    allow("system.nodes.resource_ownership.get", NODE_OWNERSHIP),
    deny("system.nodes.resource_ownership.get", NODE_OWNERSHIP, Who::Unknown, UNAUTH),
    deny("system.nodes.resource_ownership.get", NODE_OWNERSHIP, Who::Restricted, DENIED),
    allow("system.nodes.topology.get", NODE_TOPOLOGY),
    deny("system.nodes.topology.get", NODE_TOPOLOGY, Who::Unknown, UNAUTH),
    deny("system.nodes.topology.get", NODE_TOPOLOGY, Who::Restricted, DENIED),
    allow("system.nodes.resource_policy.get", NODE_POLICY),
    deny("system.nodes.resource_policy.get", NODE_POLICY, Who::Unknown, UNAUTH),
    deny("system.nodes.resource_policy.get", NODE_POLICY, Who::Restricted, DENIED),
    allow("system.nodes.reservations.get", NODE_RESERVATIONS),
    deny("system.nodes.reservations.get", NODE_RESERVATIONS, Who::Unknown, UNAUTH),
    deny("system.nodes.reservations.get", NODE_RESERVATIONS, Who::Restricted, DENIED),
    deny("system.nodes.reservations.get", NODE_RESERVATIONS, Who::Operator, DENIED),
    allow("system.nodes.inventory.get", NODE_INVENTORY),
    deny("system.nodes.inventory.get", NODE_INVENTORY, Who::Unknown, UNAUTH),
    deny("system.nodes.inventory.get", NODE_INVENTORY, Who::Restricted, DENIED),
    deny("system.nodes.inventory.get", NODE_INVENTORY, Who::Operator, DENIED),
];

/// The registry row of `op`.
fn spec(op: &str) -> &'static RouteSpec {
    ROUTES
        .iter()
        .find(|r| r.operation.0 == op)
        .unwrap_or_else(|| panic!("no registry row {op}"))
}

/// `v` with every `as_of` (the wall time of the answer, a millisecond apart between two requests) and the top-level
/// `request_id` removed.
fn masked(mut v: Value) -> Value {
    fn walk(v: &mut Value) {
        match v {
            Value::Object(m) => {
                m.remove("as_of");
                m.values_mut().for_each(walk);
            }
            Value::Array(a) => a.iter_mut().for_each(walk),
            _ => {}
        }
    }
    if let Some(m) = v.as_object_mut() {
        m.remove("request_id");
    }
    walk(&mut v);
    v
}

/// Runs one row against the stack: `Err` names what differs.
fn run_case(s: &NodeStack, c: &Case) -> Result<(), String> {
    let policy = s.next_policy.to_str().unwrap().to_owned();
    let argv: Vec<&str> = c
        .argv
        .iter()
        .map(|a| match *a {
            "{op}" => s.op_id.as_str(),
            "{policy}" => policy.as_str(),
            other => other,
        })
        .collect();
    let ran = s.run_ctl_as(c.who, &argv);
    let env: Value = serde_json::from_str(&ran.stdout).map_err(|e| {
        format!(
            "no envelope ({e}): exit {} stdout {:?} stderr {:?}",
            ran.code, ran.stdout, ran.stderr
        )
    })?;
    // the oracle: the same request from this test's own pinned client, method and path from the registry row
    let row = spec(c.op);
    let target = row
        .path_template
        .replace("{node_id}", &s.node_id)
        .replace("{operation_id}", &s.op_id);
    // `trust update` sends its If-Match, key and policy bytes: the oracle's identical request replays the stored answer
    let tag = format!("\"{TRUST_IF_MATCH}\"");
    let (extra, body): (Vec<(&str, &str)>, Vec<u8>) = if c.op == "system.trust.update" {
        (
            vec![("if-match", tag.as_str()), ("idempotency-key", TRUST_KEY)],
            std::fs::read(&s.next_policy).unwrap(),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let oracle = s.ask(row.method.as_str(), &target, Some(c.who), &extra, &body);
    let ctx = || {
        format!(
            "exit {}, envelope {env}, oracle {} {}",
            ran.code, oracle.status, oracle.body
        )
    };
    if env["http_status"] != json!(oracle.status) {
        return Err(format!("http_status differs from the oracle's: {}", ctx()));
    }
    match c.expect {
        Expect::Allow => {
            if ran.code != 0 || env["ok"] != json!(true) {
                return Err(format!("ALLOW refused: {}", ctx()));
            }
            if env["operation"] != json!(c.op) {
                return Err(format!("operation is not {}: {}", c.op, ctx()));
            }
            if !(200..300).contains(&oracle.status) {
                return Err(format!("the oracle was refused: {}", ctx()));
            }
            if masked(env["result"].clone()) != masked(oracle.json()) {
                return Err(format!("result differs from the oracle body: {}", ctx()));
            }
        }
        Expect::Deny(kind) => {
            if ran.code != exit_for(kind) || env["ok"] != json!(false) {
                return Err(format!(
                    "DENY {kind}: exit {} not {}: {}",
                    ran.code,
                    exit_for(kind),
                    ctx()
                ));
            }
            if env["error"]["kind"] != json!(kind) {
                return Err(format!("error.kind is not {kind}: {}", ctx()));
            }
            if masked(env["error"]["problem"].clone()) != masked(oracle.json()) {
                return Err(format!(
                    "error.problem differs from the oracle's problem: {}",
                    ctx()
                ));
            }
        }
    }
    Ok(())
}

/// Runs every row of `table` in order; panics naming each failed row.
fn run_table(table: &[Case]) {
    let s = NodeStack::get();
    let started = std::time::Instant::now();
    let failed: Vec<String> = table
        .iter()
        .filter_map(|c| {
            run_case(s, c)
                .err()
                .map(|e| format!("[{} {} as {:?}] {e}", c.op, c.argv.join(" "), c.who))
        })
        .collect();
    tracing::info!(
        rows = table.len(),
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "node e2e: table run"
    );
    assert!(
        failed.is_empty(),
        "{} of {} rows failed:\n{}",
        failed.len(),
        table.len(),
        failed.join("\n")
    );
}

/// The harness itself: the in-process listener answers this test's pinned client, and the built nv-stxctl reaches it
/// over TLS pinned by the node's MK file (the envelope names the endpoint and the node ID it verified). DENY: with
/// another node's MK file as the anchor the handshake is refused (a transport failure, nothing done).
#[test]
fn harness_health_check() {
    let s = NodeStack::get();
    let r = s.ask("GET", "/v1/health", Some(Who::Admin), &[], b"");
    assert_eq!(
        (r.status, r.json()),
        (200, json!({"status": "pass"})),
        "{}",
        r.head
    );
    let ran = s.run_ctl(&["health", "show"]);
    let env = ran.envelope();
    assert_eq!(ran.code, 0, "{env}");
    assert_eq!(
        env["endpoint"],
        json!(format!("https://{}", s.addr())),
        "{env}"
    );
    assert_eq!(env["node_id"], json!(s.node_id), "{env}");
    assert_eq!(env["result"], json!({"status": "pass"}), "{env}");

    let other = stack::tmp_dir("foreign");
    let foreign = stack::node_identity(&other.join("node"));
    let ca = foreign.ca_file.to_str().unwrap().to_owned();
    let ran = s.run_ctl(&["--ca-file", &ca, "health", "show"]);
    let env = ran.envelope();
    assert_eq!(ran.code, exit_for("transport_failure"), "{env}");
    assert_eq!(env["error"]["kind"], json!("transport_failure"), "{env}");
    drop(foreign);
    let _ = std::fs::remove_dir_all(&other);
}

/// The 12 system verbs through the real stack, ALLOW and DENY per [`SYSTEM`].
#[test]
fn system_verbs_allow_and_deny_through_the_real_stack() {
    run_table(SYSTEM);
    // the trust update took effect: the generation after it is the one it sent
    let r = NodeStack::get().ask("GET", "/v1/system/trust", Some(Who::Admin), &[], b"");
    assert_eq!(
        r.json()["generation"],
        json!((TRUST_GENERATION + 1).to_string()),
        "{}",
        r.body
    );
}

/// The 8 node verbs of `agent.mgmt` through the real stack, ALLOW and DENY per [`NODE`].
#[test]
fn node_verbs_allow_and_deny_through_the_real_stack() {
    run_table(NODE);
}

/// The tables against the registry (no stack needed): each of the 20 `agent.mgmt` operations is a Builtin row served
/// at node authority with an ALLOW row and an unauthenticated DENY row, and a permission DENY row exactly when its
/// `RouteSpec::roles` is not empty (a row with no role is gated by the session alone; none of these is
/// unauthenticated). `local.node.claim` is LocalOnly with no role: the peer uid is its gate, driven by
/// [`node_claim_allow_and_deny_over_the_local_socket`].
#[test]
fn every_verb_has_the_cases_its_route_spec_requires() {
    let ops: std::collections::BTreeSet<&str> = SYSTEM.iter().chain(NODE).map(|c| c.op).collect();
    assert_eq!(
        ops.len(),
        20,
        "12 system verbs and 8 node verbs on agent.mgmt: {ops:?}"
    );
    for op in ops {
        let row = spec(op);
        assert!(
            row.authorities.node && row.class == RouteClass::Builtin,
            "{op}"
        );
        let rows: Vec<&Case> = SYSTEM.iter().chain(NODE).filter(|c| c.op == op).collect();
        let has = |k: Option<&str>| {
            rows.iter().any(|c| match (c.expect, k) {
                (Expect::Allow, None) => true,
                (Expect::Deny(x), Some(y)) => x == y,
                _ => false,
            })
        };
        assert!(has(None), "{op}: no ALLOW row");
        assert!(has(Some(UNAUTH)), "{op}: no unauthenticated row");
        assert_eq!(
            has(Some(DENIED)),
            !row.roles.is_empty(),
            "{op}: roles {:?}",
            row.roles
        );
    }
    let claim = spec("local.node.claim");
    assert!(claim.class == RouteClass::LocalOnly && claim.roles.is_empty());
}

/// `node claim` (`local.node.claim`) over a real Unix socket, the shipping CLI with the password on its stdin
/// (`--password-fd 0`).
/// - DENY (non-root peer): the real accept loop (`local::serve`) reads the peer's uid from `SO_PEERCRED`; this test's
///   uid is not 0, so it is 403 `MGT_LOCAL_ONLY_OPERATION`, exit 4, the oracle's problem, and the claim stays open.
/// - ALLOW: needs a uid-0 peer. Run as root it is the real accept loop; otherwise the socket is served by the tests'
///   door (`local::respond` with uid 0: only the kernel's `SO_PEERCRED` read is replaced). Exit 0, `result.account_id`
///   is the principal `/v1/me` names after a login with the claimed password.
/// - DENY (claimed): a second claim is the closed bootstrap (`AUZ_BOOTSTRAP_CLOSED`, not_found, exit 5), the problem
///   the oracle's own request on the same socket gets.
#[test]
fn node_claim_allow_and_deny_over_the_local_socket() {
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let cli = |d: &Path, sock: &Path| {
        let argv = [
            "node",
            "claim",
            "--admin",
            "admin",
            "--password-fd",
            "0",
            "--socket",
        ];
        let argv = [&argv[..], &[sock.to_str().unwrap()]].concat();
        let ran = stack::run(stack::ctl_bin(), d, &argv, Some(&format!("{PW}\n")));
        (ran.code, ran.envelope())
    };
    // the oracle: this test's own claim request on the same socket
    let oracle = |sock: &Path, key: &str| -> (u16, Value) {
        let mut u = std::os::unix::net::UnixStream::connect(sock).unwrap();
        u.write_all(&stack::claim_request(key)).unwrap();
        let mut out = String::new();
        u.read_to_string(&mut out).unwrap();
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        (
            head[9..12].parse().unwrap(),
            serde_json::from_str(body).unwrap(),
        )
    };
    let denied = |(rc, env): (i32, Value),
                  (st, problem): (u16, Value),
                  kind: &str,
                  status: u16,
                  code: &str| {
        assert_eq!((rc, st), (exit_for(kind), status), "{env}");
        assert_eq!(
            (&env["error"]["kind"], &problem["detail_code"]),
            (&json!(kind), &json!(code))
        );
        assert_eq!(
            masked(env["error"]["problem"].clone()),
            masked(problem),
            "{env}"
        );
    };
    let new_host = |tag: &str| {
        let d = stack::tmp_dir(tag);
        let id = stack::node_identity(&d.join("node"));
        let host = Arc::new(stack::bare_host(&id));
        let bound = rt.block_on(async { crate::mgmt::local::bind(&d.join("run")) });
        let (l, sock) = bound.unwrap();
        (d, id, host, l, sock)
    };
    let probe = stack::tmp_dir("uid");
    let root = std::fs::metadata(&probe).unwrap().uid() == 0;
    let _ = std::fs::remove_dir(&probe);

    if root {
        tracing::warn!(
            "node e2e: run as root, the non-root DENY of node claim has no peer (NOT_AVAILABLE)"
        );
    } else {
        let (d, id, host, l, sock) = new_host("claim-deny");
        rt.spawn(crate::mgmt::local::serve(l, Arc::clone(&host)));
        let ran = cli(&d, &sock);
        let o = oracle(&sock, "ik_nodee2eclaimdeny0000001");
        denied(ran, o, DENIED, 403, "MGT_LOCAL_ONLY_OPERATION");
        // nothing was consumed: the claim is still open to uid 0
        let again = stack::claim_request("ik_nodee2eclaimafter000001");
        assert_eq!(rt.block_on(stack::ask_local(&host, 0, &again)).0, 201);
        drop(id);
        let _ = std::fs::remove_dir_all(&d);
    }

    let (d, id, host, l, sock) = new_host("claim-allow");
    if root {
        rt.spawn(crate::mgmt::local::serve(l, Arc::clone(&host)));
    } else {
        let h = Arc::clone(&host);
        rt.spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let h = Arc::clone(&h);
                tokio::spawn(async move { crate::mgmt::local::respond(&mut s, 0, &h).await });
            }
        });
    }
    let (rc, env) = cli(&d, &sock);
    assert_eq!(
        (rc, &env["operation"]),
        (0, &json!("local.node.claim")),
        "{env}"
    );
    assert_eq!(
        env["result"]["session"]["restricted_host_maintenance"],
        json!(true),
        "{env}"
    );
    // the oracle: a login with the claimed password, then /v1/me, names the account the CLI printed
    let login = stack::login_body("admin");
    let login = format!(
        "POST /v1/auth/sessions HTTP/1.1\r\ncontent-length: {}\r\n\r\n{login}",
        login.len()
    );
    let (st, body) = rt.block_on(stack::ask_mgmt(&host, login.as_bytes()));
    assert_eq!(st, 201, "{body}");
    let token = serde_json::from_str::<Value>(&body).unwrap()["access_token"].clone();
    let me = format!(
        "GET /v1/me HTTP/1.1\r\nauthorization: Bearer {}\r\n\r\n",
        token.as_str().unwrap()
    );
    let (st, body) = rt.block_on(stack::ask_mgmt(&host, me.as_bytes()));
    let me: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (st, &env["result"]["account_id"]),
        (200, &me["principal_id"]),
        "{me}"
    );
    assert!(
        me["roles"]
            .as_array()
            .unwrap()
            .contains(&json!("node.admin")),
        "{me}"
    );

    // DENY: the claim is single-use
    let ran = cli(&d, &sock);
    let o = oracle(&sock, "ik_nodee2eclaimtwice000001");
    denied(ran, o, "not_found", 404, "AUZ_BOOTSTRAP_CLOSED");
    drop(rt);
    drop(id);
    let _ = std::fs::remove_dir_all(&d);
}
