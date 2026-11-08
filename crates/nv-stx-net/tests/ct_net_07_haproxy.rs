//! CT-NET-07 (SEAM-12 §3.10.2-§3.10.3, INV-NET-07, INV-NET-22, INV-NET-27): the renderer's output equals the golden
//! fixture, which was written by hand from §3.10.2's illustrative rendering (not produced by the renderer); the lint
//! refuses each forbidden directive and each missing required one; backend names hold no tenant or namespace ID.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use nv_stx_net::endpoint::AliasName;
use nv_stx_net::haproxy::{
    BackendModel, BackendName, CheckModel, FrontendListener, FrontendModel, LintRule, RenderError,
    ServerModel, SniRoute, Token, lint, render,
};
use nv_stx_types::generation::IngressRevision;

const GOLDEN: &str = "schemas/config/fixtures/haproxy/one-endpoint-three-members.cfg";
const BE: &str = "be_9f1c2a7d44e0b311";

fn golden() -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(GOLDEN);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn server(name: &str, addr: &str) -> ServerModel {
    ServerModel {
        name: Token::new(name).unwrap(),
        addr: addr.parse().unwrap(),
        weight: 100,
        proxy_v2: true,
    }
}

/// The golden fixture's model, with its lists out of order (the renderer sorts).
fn model() -> FrontendModel {
    FrontendModel {
        revision: IngressRevision::new(17).unwrap(),
        frontend: Token::new("fe-01").unwrap(),
        listeners: vec![FrontendListener {
            bind: "203.0.113.10:443".parse().unwrap(),
            routes: vec![SniRoute {
                alias: AliasName::new("prod.acme.s3.example.com").unwrap(),
                virtual_hosted: true,
                backend: BackendName::new(BE).unwrap(),
            }],
        }],
        backends: vec![BackendModel {
            name: BackendName::new(BE).unwrap(),
            servers: vec![
                server("m_b1", "10.20.2.11:8443"),
                server("m_a1", "10.20.1.11:8443"),
                server("m_a2", "10.20.1.12:8443"),
            ],
        }],
        check: CheckModel {
            pool: Token::new("p_5be0c1").unwrap(),
            port: 7444,
            inter_s: 2,
            fall: 3,
            rise: 2,
            slowstart_s: 60,
        },
    }
}

#[test]
fn render_equals_the_golden_fixture() {
    let r = render(&model()).expect("renders");
    assert_eq!(r.text, golden());
    assert_eq!(r.revision, IngressRevision::new(17).unwrap());
    // deterministic, and independent of the input order
    let mut m = model();
    m.backends[0].servers.reverse();
    assert_eq!(render(&m).unwrap().text, r.text);
    assert_eq!(lint(&golden()), Ok(()));
}

/// The golden text with `line` inserted after the first line that starts with `anchor`.
fn with(anchor: &str, line: &str) -> String {
    let g = golden();
    let mut out = String::new();
    let mut done = false;
    for l in g.lines() {
        out.push_str(l);
        out.push('\n');
        if !done && l.starts_with(anchor) {
            out.push_str(line);
            out.push('\n');
            done = true;
        }
    }
    assert!(done, "anchor {anchor}");
    out
}

fn rules(text: &str) -> Vec<LintRule> {
    lint(text)
        .err()
        .unwrap_or_default()
        .into_iter()
        .map(|v| v.rule)
        .collect()
}

#[test]
fn lint_refuses_each_forbidden_directive() {
    let be = format!("backend {BE}");
    let fe = "frontend fe_vip";
    for (anchor, line, rule) in [
        (be.as_str(), "    cookie SRV insert", LintRule::Affinity),
        (
            be.as_str(),
            "    stick-table type ip size 1m",
            LintRule::Affinity,
        ),
        (be.as_str(), "    stick on src", LintRule::Affinity),
        (be.as_str(), "    stick match src", LintRule::Affinity),
        (
            be.as_str(),
            "    stick store-request src",
            LintRule::Affinity,
        ),
        (
            be.as_str(),
            "    stick store-response src",
            LintRule::Affinity,
        ),
        (be.as_str(), "    persist rdp-cookie", LintRule::Affinity),
        (be.as_str(), "    balance source", LintRule::Affinity),
        (be.as_str(), "    balance uri", LintRule::Affinity),
        (be.as_str(), "    balance url_param id", LintRule::Affinity),
        (be.as_str(), "    balance hdr(host)", LintRule::Affinity),
        (be.as_str(), "    balance rdp-cookie", LintRule::Affinity),
        (be.as_str(), "    hash-type consistent", LintRule::Affinity),
        (
            be.as_str(),
            "    server m_c1 10.20.3.11:8443 weight 100 backup",
            LintRule::Backup,
        ),
        (be.as_str(), "    option allbackups", LintRule::Backup),
        (be.as_str(), "    mode http", LintRule::Termination),
        (
            fe,
            "    bind 203.0.113.10:8443 ssl crt /x.pem",
            LintRule::Termination,
        ),
        (
            be.as_str(),
            "    server m_c1 10.20.3.11:8443 weight 100 ssl",
            LintRule::Termination,
        ),
        (
            be.as_str(),
            "    http-request set-header X-A b",
            LintRule::Termination,
        ),
        (
            be.as_str(),
            "    http-response del-header X-A",
            LintRule::Termination,
        ),
        (be.as_str(), "    option forwardfor", LintRule::Termination),
        (fe, "    bind quic4@203.0.113.10:443", LintRule::Udp),
        (fe, "    bind udp@203.0.113.10:443", LintRule::Udp),
    ] {
        let got = rules(&with(anchor, line));
        assert!(got.contains(&rule), "{line}: {got:?}");
    }
    // PRESERVE: check-ssl and send-proxy-v2 are allowed (§3.10.3 "Allowed")
    assert_eq!(rules(&golden()), Vec::<LintRule>::new());
}

#[test]
fn lint_refuses_each_missing_required_directive() {
    let g = golden();
    let drop_first = |needle: &str| g.replacen(needle, "", 1);
    // mode tcp missing on the frontend, and on a backend
    assert!(rules(&drop_first("    mode tcp\n")).contains(&LintRule::ModeTcp));
    let no_be_mode = g.replacen(
        &format!("backend {BE}\n    mode tcp\n"),
        &format!("backend {BE}\n"),
        1,
    );
    assert!(rules(&no_be_mode).contains(&LintRule::ModeTcp));
    // balance roundrobin missing
    assert!(rules(&drop_first("    balance roundrobin\n")).contains(&LintRule::BalanceRoundrobin));
    // SNI routing without a default backend, and with a default backend that has servers
    assert!(
        rules(&drop_first("    default_backend be_reject\n")).contains(&LintRule::RejectBackend)
    );
    let to_members = g.replace(
        "default_backend be_reject",
        &format!("default_backend {BE}"),
    );
    assert!(rules(&to_members).contains(&LintRule::RejectBackend));
    // the readiness check on the S3 port, or no check at all
    assert!(rules(&g.replace("port 7444", "port 8443")).contains(&LintRule::ReadinessCheck));
    assert!(
        rules(&g.replace("default-server check check-ssl", "default-server check-ssl"))
            .contains(&LintRule::ReadinessCheck)
    );
}

#[test]
fn render_refuses_invalid_models() {
    let mut m = model();
    m.check.port = 8443;
    assert_eq!(render(&m).err(), Some(RenderError::CheckPort));
    let mut m = model();
    m.backends[0].servers[0].weight = 300;
    assert_eq!(render(&m).err(), Some(RenderError::Weight));
    let mut m = model();
    m.listeners[0].routes[0].backend = BackendName::new("be_0000000000000000").unwrap();
    assert_eq!(render(&m).err(), Some(RenderError::UnknownBackend));
    let mut m = model();
    m.backends.push(m.backends[0].clone());
    assert_eq!(render(&m).err(), Some(RenderError::Duplicate));
    let mut m = model();
    m.listeners.clear();
    assert_eq!(render(&m).err(), Some(RenderError::NoListeners));
    assert_eq!(
        RenderError::NoListeners.code(),
        nv_stx_errors::net::NET_FRONTEND_RENDER_INVALID
    );
}

/// INV-NET-27: a backend name is `be_` and 16 hex digits, so no tenant or namespace ID or name fits in it.
#[test]
fn backend_names_are_opaque() {
    assert!(BackendName::new(BE).is_some());
    for bad in [
        "be_prod_acme",
        "be_tn_0123456789abcdef",
        "be_9F1C2A7D44E0B311",
        "be_9f1c2a7d44e0b31",
        "be_9f1c2a7d44e0b3111",
        "ns_9f1c2a7d44e0b311",
        "be_reject",
    ] {
        assert!(BackendName::new(bad).is_none(), "{bad}");
    }
}
