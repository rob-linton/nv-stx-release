//! CT-NET-05 (SEAM-12 §3.3, INV-NET-05; WP-D0-16 P4a-2): the compiled `LISTENERS` table against two sources read
//! here on their own. `schemas/config/net-listeners.v1.toml` is the generator's input, parsed by `toml` rather than
//! by the generator, so a renderer bug shows as a mismatch. SEAM-12 §3.3 and §3.3.1 are the independent oracle: a
//! wrong value in the TOML (and so in the table and in `cargo xtask codegen --check`, which only compares the two)
//! fails here against the seam document's row.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use nv_stx_net::plane::NetworkPlane;
use nv_stx_net::registry::{
    EnableCondition, LISTENERS, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass,
    ServiceKind, listener, listener_by_name,
};
use nv_stx_types::topology::DeploymentRole;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn seam12() -> String {
    read("PLANS/architecture/seams/SEAM-12-network-topology.md")
}

/// The cells of the table rows (`| 0x....`) of the section starting at `heading`, keyed by the first cell.
fn table(doc: &str, heading: &str, cells: usize) -> Vec<Vec<String>> {
    let start = doc
        .find(heading)
        .unwrap_or_else(|| panic!("SEAM-12 {heading}"));
    let body = &doc[start + heading.len()..];
    // the section ends at the next heading of either level (§3.3's table stops before §3.3.1's)
    let end = [body.find("\n### "), body.find("\n#### ")]
        .into_iter()
        .flatten()
        .min()
        .expect("section end");
    body[..end]
        .lines()
        .filter(|l| l.starts_with("| 0x"))
        .map(|l| {
            let c: Vec<String> = l.split('|').map(|s| s.trim().to_string()).collect();
            assert_eq!(c.len(), cells + 2, "{l}");
            c[1..=cells].to_vec()
        })
        .collect()
}

fn id_hex(id: ListenerId) -> String {
    format!("0x{:04X}", id.0)
}

fn plane_name(p: NetworkPlane) -> String {
    format!("{p:?}")
}

/// The §3.3 `Service` cell's binary for a service kind.
fn service_binary(s: &ServiceKind) -> &'static str {
    match s {
        ServiceKind::Agent => "nv-stx-agent",
        ServiceKind::Lb => "nv-stx-lb",
        ServiceKind::Storage => "nv-stx-storage",
        ServiceKind::Kms => "nv-stx-kms",
        ServiceKind::Console => "nv-stx-console",
        ServiceKind::Verifier => "nv-stx-verifier",
        ServiceKind::Frontend => "nv-stx-frontend",
        other => panic!("extend CT-NET-05 for {other:?}"),
    }
}

fn preauth_name(p: PreAuthClass) -> &'static str {
    match p {
        PreAuthClass::S3 => "s3",
        PreAuthClass::Management => "mgmt",
        PreAuthClass::Service => "service-mtls",
        PreAuthClass::Kms => "kms",
        PreAuthClass::Local => "local",
    }
}

fn role_name(r: DeploymentRole) -> &'static str {
    match r {
        DeploymentRole::Ingress => "lb",
        DeploymentRole::Storage => "storage",
        other => panic!("extend CT-NET-05 for {other:?}"),
    }
}

#[test]
fn ids_are_unique_sorted_and_looked_up() {
    assert!(!LISTENERS.is_empty());
    for w in LISTENERS.windows(2) {
        assert!(
            w[0].id < w[1].id,
            "LISTENERS in strictly ascending ID order"
        );
    }
    for l in LISTENERS {
        assert_eq!(listener(l.id).map(|s| s.name), Some(l.name));
        assert_eq!(listener_by_name(l.name).map(|s| s.id), Some(l.id));
    }
    assert!(listener(ListenerId(0xFFFF)).is_none());
    assert!(listener_by_name("lb.s3.nonexistent").is_none());
    // the WP-D0-16 P4a-2 rows, under their §3.3 IDs
    for (id, name) in [
        (0x0006, "agent.admin.local"),
        (0x0010, "lb.s3"),
        (0x0021, "storage.rpc.local"),
        (0x0022, "storage.payload.local"),
    ] {
        assert_eq!(listener(ListenerId(id)).map(|s| s.name), Some(name));
    }
}

/// The TOML, parsed here, row for row and field for field against the compiled table.
#[test]
fn the_table_matches_the_toml() {
    let doc: toml::Table = read("schemas/config/net-listeners.v1.toml")
        .parse()
        .expect("TOML");
    assert_eq!(doc["x-nv-stx-seam"].as_str(), Some("SEAM-12"));
    let rows = doc["listener"].as_array().expect("[[listener]]");
    assert_eq!(rows.len(), LISTENERS.len(), "one table row per TOML row");
    for r in rows {
        let id = u16::try_from(r["id"].as_integer().expect("id")).expect("u16");
        let l: &ListenerSpec = listener(ListenerId(id)).unwrap_or_else(|| panic!("{id:#06x}"));
        let s = |k: &str| r.get(k).and_then(toml::Value::as_str);
        assert_eq!(s("name"), Some(l.name));
        let kebab = |v: String| {
            let mut o = String::new();
            for (i, ch) in v.chars().enumerate() {
                if ch.is_ascii_uppercase() && i > 0 {
                    o.push('-');
                }
                o.push(ch.to_ascii_lowercase());
            }
            o
        };
        assert_eq!(
            s("plane").map(str::to_owned),
            Some(kebab(plane_name(l.plane)))
        );
        assert_eq!(
            s("service").map(str::to_owned),
            Some(kebab(format!("{:?}", l.service)))
        );
        let (transport, alpn): (&str, &[&str]) = match l.transport {
            ListenerTransport::TcpTls { alpn } => ("tcp-tls", alpn),
            ListenerTransport::TcpProxyV2Tls { alpn } => ("tcp-proxy-v2-tls", alpn),
            ListenerTransport::UdpQuic { alpn } => ("udp-quic", alpn),
            ListenerTransport::UnixStream => ("unix-stream", &[]),
            ListenerTransport::UnixSeqpacket => ("unix-seqpacket", &[]),
            ListenerTransport::InheritedSocketpair => ("inherited-socketpair", &[]),
            ListenerTransport::RdmaCm => ("rdma-cm", &[]),
            ListenerTransport::Vendor => ("vendor", &[]),
        };
        assert_eq!(s("transport"), Some(transport));
        let toml_alpn: Vec<&str> = r
            .get("alpn")
            .and_then(toml::Value::as_array)
            .map(|a| a.iter().filter_map(toml::Value::as_str).collect())
            .unwrap_or_default();
        assert_eq!(toml_alpn, alpn);
        let int = |k: &str| r.get(k).and_then(toml::Value::as_integer);
        assert_eq!(int("default_port"), l.default_port.map(i64::from));
        assert_eq!(s("default_socket"), l.default_socket);
        assert_eq!(int("socket_mode"), l.socket_mode.map(i64::from));
        assert_eq!(s("tls_policy"), l.tls_policy);
        assert_eq!(s("preauth"), Some(preauth_name(l.preauth)));
        let enabled = match l.enabled_when {
            EnableCondition::HostEnabled => "host-enabled".to_owned(),
            EnableCondition::RoleAssigned(r) => {
                format!("role-assigned:{}", kebab(format!("{r:?}")))
            }
            EnableCondition::ProviderInstalled(p) => format!("provider-installed:{p}"),
            EnableCondition::ProfileSelected(p) => format!("profile-selected:{p}"),
            EnableCondition::AssignmentInstalled => "assignment-installed".to_owned(),
            EnableCondition::Reserved => "reserved".to_owned(),
        };
        assert_eq!(s("enabled_when"), Some(enabled.as_str()));
    }
}

/// Every compiled row against its SEAM-12 §3.3 row (the ten-column table) and §3.3.1 (the local socket modes).
#[test]
fn the_table_matches_the_seam_12_rows() {
    let doc = seam12();
    let rows = table(&doc, "### 3.3 Listener registry", 10);
    let modes = table(&doc, "#### 3.3.1 ", 5);
    for l in LISTENERS {
        let id = id_hex(l.id);
        let r = rows
            .iter()
            .find(|r| r[0] == id)
            .unwrap_or_else(|| panic!("§3.3 has no row {id}"));
        let ctx = format!("{id} {r:?}");
        assert!(r[1].starts_with(&format!("`{}`", l.name)), "{ctx}");
        assert!(r[2].starts_with(service_binary(&l.service)), "{ctx}");
        assert_eq!(r[3], plane_name(l.plane), "{ctx}");
        // the transport cell up to its first ';' (later notes are not this row's tokens)
        let t = r[4].split(';').next().expect("cell");
        match l.transport {
            ListenerTransport::TcpTls { alpn } => {
                assert!(t.starts_with("TCP, TLS"), "{ctx}");
                let ticks: Vec<&str> = t
                    .split(", ")
                    .filter_map(|p| p.strip_prefix('`').and_then(|p| p.strip_suffix('`')))
                    .collect();
                assert_eq!(ticks, alpn, "{ctx}");
            }
            ListenerTransport::UnixSeqpacket => {
                assert!(t.starts_with("`AF_UNIX` seqpacket"), "{ctx}");
            }
            ListenerTransport::UnixStream => assert!(t.starts_with("`AF_UNIX` stream"), "{ctx}"),
            other => panic!("extend CT-NET-05 for {other:?}"),
        }
        match l.tls_policy {
            None => assert!(!t.contains("TLS"), "{ctx}"),
            Some("tls.s3") => assert!(t.contains("TLS (S3 policy)"), "{ctx}"),
            Some(other) => panic!("extend CT-NET-05 for {other}"),
        }
        match (l.default_port, l.default_socket) {
            (Some(p), None) => assert_eq!(r[5].parse::<u16>().ok(), Some(p), "{ctx}"),
            (None, Some(s)) => assert!(r[5].starts_with(&format!("`{s}`")), "{ctx}"),
            other => panic!("{ctx}: port and socket {other:?}"),
        }
        match l.enabled_when {
            EnableCondition::HostEnabled => assert_eq!(r[7], "Host enabled", "{ctx}"),
            EnableCondition::RoleAssigned(role) => assert!(
                r[7].contains(&format!("{} role assigned", role_name(role))),
                "{ctx}"
            ),
            EnableCondition::ProviderInstalled(p) => assert!(
                r[7].contains(&format!("{} installed", p.to_ascii_uppercase())),
                "{ctx}"
            ),
            other => panic!("extend CT-NET-05 for {other:?}"),
        }
        assert_eq!(r[8], format!("`{}`", preauth_name(l.preauth)), "{ctx}");
        // §3.3.1 is the one source of a local socket's mode: absent there, `None` here (the unix Binder refuses it)
        let mode = modes.iter().find(|m| m[0] == id).map(|m| {
            u32::from_str_radix(&m[4], 8).unwrap_or_else(|e| panic!("§3.3.1 {id} mode: {e}"))
        });
        assert_eq!(l.socket_mode, mode, "{ctx}");
    }
}
