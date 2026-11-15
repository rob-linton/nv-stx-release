//! Generator `net-registry` (SEAM-12 §3.3, INV-NET-05; CT-NET-05 registry half): `schemas/config/net-listeners.v1.toml`
//! → `crates/nv-stx-net/src/generated/registry.rs` (`LISTENERS`).
//!
//! The registry is validated before anything is rendered: IDs are non-zero and unique, names are dotted lowercase
//! segments and unique, and `service`, `plane`, `transport`, `tls_policy`, `preauth` and `enabled_when` come from
//! closed forms. A TLS or QUIC transport needs ALPN tokens, a port and a TLS policy; a unix transport needs a plain
//! relative socket path on the `local` plane and no port; `socket_mode` is only for unix rows. A socket path may carry
//! one template component, exactly `<role>`, and only in a `role-service` row (0x0005 `svc.supervisor`: each role
//! service binds its own, the unix Binder resolves it from the process's role). A violation fails `cargo xtask
//! codegen` and `--check`.

use crate::codegen::header_for;
use crate::util::{read, sha256_hex};
use anyhow::{Result, bail};
use regex::Regex;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

/// Generator name in the header.
pub const NAME: &str = "net-registry";
/// Generator version in the header.
pub const VERSION: &str = "1";
/// Output directory.
pub const OUT_DIR: &str = "crates/nv-stx-net/src/generated";
/// Source schema.
pub const SOURCE: &str = "schemas/config/net-listeners.v1.toml";

/// `crate::registry::ServiceKind` variants without a payload.
const SERVICES: [(&str, &str); 10] = [
    ("agent", "Agent"),
    ("lb", "Lb"),
    ("storage", "Storage"),
    ("kms", "Kms"),
    ("console", "Console"),
    ("verifier", "Verifier"),
    ("role-service", "RoleService"),
    ("extension-host", "ExtensionHost"),
    ("frontend", "Frontend"),
    ("os", "Os"),
];
/// SEAM-12 §3.1 planes.
const PLANES: [(&str, &str); 9] = [
    ("local", "Local"),
    ("management", "Management"),
    ("frontend", "Frontend"),
    ("control", "Control"),
    ("fabric", "Fabric"),
    ("client-rdma", "ClientRdma"),
    ("kms-peer", "KmsPeer"),
    ("external", "External"),
    ("platform", "Platform"),
];
/// §3.3 transports: `(name, variant, takes ALPN, unix)`.
const TRANSPORTS: [(&str, &str, bool, bool); 8] = [
    ("tcp-tls", "TcpTls", true, false),
    ("tcp-proxy-v2-tls", "TcpProxyV2Tls", true, false),
    ("udp-quic", "UdpQuic", true, false),
    ("unix-stream", "UnixStream", false, true),
    ("unix-seqpacket", "UnixSeqpacket", false, true),
    ("inherited-socketpair", "InheritedSocketpair", false, false),
    ("rdma-cm", "RdmaCm", false, false),
    ("vendor", "Vendor", false, false),
];
/// §3.6 TLS policy IDs.
const TLS_POLICIES: [&str; 6] = [
    "tls.s3",
    "tls.mgmt",
    "tls.console",
    "tls.service",
    "tls.kms",
    "tls.quic",
];
/// §3.7 pre-authentication classes.
const PREAUTH: [(&str, &str); 6] = [
    ("s3", "S3"),
    ("mgmt", "Management"),
    ("service-mtls", "Service"),
    ("kms", "Kms"),
    ("local", "Local"),
    ("telemetry", "Telemetry"),
];
/// SEAM-11 §3.8 `DeploymentRole` names.
const ROLES: [(&str, &str); 11] = [
    ("ingress", "Ingress"),
    ("storage", "Storage"),
    ("metadata-store", "MetadataStore"),
    ("metadata-coordinator", "MetadataCoordinator"),
    ("kms", "Kms"),
    ("rack-telemetry-publisher", "RackTelemetryPublisher"),
    ("telemetry-baseline", "TelemetryBaseline"),
    ("frontend", "Frontend"),
    ("verifier", "Verifier"),
    ("management", "Management"),
    ("cluster-management", "ClusterManagement"),
];

/// The registry document.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    #[serde(rename = "x-nv-stx-seam")]
    seam: String,
    #[serde(rename = "x-nv-stx-seam-version")]
    seam_version: String,
    /// Registered listeners.
    #[serde(default)]
    pub listener: Vec<Listener>,
}

/// One registry row.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    /// The `u16` ID.
    pub id: i64,
    /// The name, for example `lb.s3`.
    pub name: String,
    /// The binding process.
    pub service: String,
    /// The plane.
    pub plane: String,
    /// The transport.
    pub transport: String,
    /// ALPN tokens (TLS and QUIC transports).
    #[serde(default)]
    pub alpn: Vec<String>,
    /// The default port (TCP and UDP transports).
    #[serde(default)]
    pub default_port: Option<i64>,
    /// The default socket path, relative to the SEAM-19 runtime directory (unix transports).
    #[serde(default)]
    pub default_socket: Option<String>,
    /// The §3.3.1 mode (unix transports).
    #[serde(default)]
    pub socket_mode: Option<i64>,
    /// The §3.6 TLS policy.
    #[serde(default)]
    pub tls_policy: Option<String>,
    /// The §3.7 class.
    pub preauth: String,
    /// When the listener is bound.
    pub enabled_when: String,
}

/// The per-role template component (`nv_stx_net::registry::ROLE_PLACEHOLDER`).
const ROLE_PLACEHOLDER: &str = "<role>";

/// Text rendered into a generated string literal: printable, no `"`, `\` or `*/`.
fn literal_safe(s: &str) -> bool {
    !s.chars().any(char::is_control) && !s.contains(['"', '\\']) && !s.contains("*/")
}

fn lookup<'a>(table: &[(&str, &'a str)], key: &str) -> Option<&'a str> {
    table.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

/// Whether `u` is a provider process unit name: the rule of `nv_stx_net::registry::ProviderUnit::new` (1-63 bytes of
/// lowercase ASCII letters, digits and `-`, starting with a letter), which the generated row's unit skips.
fn provider_unit_ok(u: &str) -> bool {
    (1..=63).contains(&u.len())
        && u.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && u.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The Rust expression of a `service` value; `None` when it is not one.
fn service_expr(s: &str) -> Option<String> {
    if let Some(v) = lookup(&SERVICES, s) {
        return Some(format!("crate::registry::ServiceKind::{v}"));
    }
    // a provider process unit, `nv-stx-provider@<unit>` (S4.21: 0x0013 `lb.telemetry.wt` of `provider:cp-020`)
    if let Some(unit) = s.strip_prefix("provider:") {
        return provider_unit_ok(unit).then(|| {
            format!(
                "crate::registry::ServiceKind::ProviderProcess(crate::registry::ProviderUnit::registered(\"{unit}\"))"
            )
        });
    }
    let name = s.strip_prefix("third-party:")?;
    let ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    ok.then(|| format!("crate::registry::ServiceKind::ThirdParty(\"{name}\")"))
}

/// The Rust expression of an `enabled_when` value; `None` when it is not one.
fn enabled_expr(s: &str) -> Option<String> {
    let e = "crate::registry::EnableCondition";
    let arg_ok = |a: &str| {
        !a.is_empty()
            && a.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    match s.split_once(':') {
        None => match s {
            "host-enabled" => Some(format!("{e}::HostEnabled")),
            "assignment-installed" => Some(format!("{e}::AssignmentInstalled")),
            "role-service-installed" => Some(format!("{e}::RoleServiceInstalled")),
            "reserved" => Some(format!("{e}::Reserved")),
            _ => None,
        },
        Some(("role-assigned", r)) => lookup(&ROLES, r)
            .map(|v| format!("{e}::RoleAssigned(nv_stx_types::topology::DeploymentRole::{v})")),
        Some(("provider-installed", p)) if arg_ok(p) => {
            Some(format!("{e}::ProviderInstalled(\"{p}\")"))
        }
        Some(("profile-selected", p)) if arg_ok(p) => {
            Some(format!("{e}::ProfileSelected(\"{p}\")"))
        }
        Some(_) => None,
    }
}

/// Whether `p` is a plain relative path: no leading `/`, no empty, `.` or `..` component.
fn plain_relative(p: &str) -> bool {
    !p.is_empty() && literal_safe(p) && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// Every rule violation in `r`, each prefixed `CT-NET-05:`; empty when the registry is valid.
pub fn validate(r: &Registry) -> Vec<String> {
    let mut e = vec![];
    let mut err = |s: String| e.push(format!("CT-NET-05: {SOURCE}: {s}"));
    if r.seam != "SEAM-12" {
        err(format!("x-nv-stx-seam is {}, not SEAM-12", r.seam));
    }
    if !literal_safe(&r.seam_version) {
        err("x-nv-stx-seam-version is not one printable line".into());
    }
    let (Ok(name_re), Ok(alpn_re)) = (
        Regex::new(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$"),
        Regex::new(r"^[a-z0-9][a-z0-9./-]*$"),
    ) else {
        err("internal: a validation pattern does not compile".into());
        return e;
    };
    let (mut ids, mut names) = (BTreeSet::new(), BTreeSet::new());
    for l in &r.listener {
        let what = format!("listener `{}` ({:#06x})", l.name, l.id);
        // SEAM-12 INV-NET-05: one row per listener; an ID is never shared or zero.
        if !(1..=i64::from(u16::MAX)).contains(&l.id) {
            err(format!("{what}: id is not a non-zero u16"));
        }
        if !ids.insert(l.id) {
            err(format!("{what}: id listed twice"));
        }
        if !name_re.is_match(&l.name) {
            err(format!("{what}: name is not dotted lowercase segments"));
        }
        if !names.insert(l.name.clone()) {
            err(format!("{what}: name listed twice"));
        }
        if service_expr(&l.service).is_none() {
            err(format!(
                "{what}: service `{}` is not a known form",
                l.service
            ));
        }
        if lookup(&PLANES, &l.plane).is_none() {
            err(format!("{what}: plane `{}` is not a §3.1 plane", l.plane));
        }
        if lookup(&PREAUTH, &l.preauth).is_none() {
            err(format!(
                "{what}: preauth `{}` is not a §3.7 class",
                l.preauth
            ));
        }
        if enabled_expr(&l.enabled_when).is_none() {
            err(format!(
                "{what}: enabled_when `{}` is not a known form",
                l.enabled_when
            ));
        }
        if let Some(p) = &l.tls_policy
            && !TLS_POLICIES.contains(&p.as_str())
        {
            err(format!("{what}: tls_policy `{p}` is not a §3.6 policy"));
        }
        let Some(&(_, _, tls, unix)) = TRANSPORTS.iter().find(|t| t.0 == l.transport) else {
            err(format!("{what}: transport `{}` is not known", l.transport));
            continue;
        };
        if tls {
            if l.alpn.is_empty() || !l.alpn.iter().all(|a| alpn_re.is_match(a)) {
                err(format!(
                    "{what}: a TLS transport needs well-formed ALPN tokens"
                ));
            }
            if l.tls_policy.is_none() {
                err(format!("{what}: a TLS transport needs a tls_policy"));
            }
        } else {
            if !l.alpn.is_empty() {
                err(format!("{what}: alpn is only for TLS transports"));
            }
            if l.tls_policy.is_some() {
                err(format!("{what}: tls_policy is only for TLS transports"));
            }
        }
        if tls
            && !l
                .default_port
                .is_some_and(|p| (1..=i64::from(u16::MAX)).contains(&p))
        {
            err(format!(
                "{what}: a TLS transport needs a default_port in 1..=65535"
            ));
        }
        if unix {
            if l.default_port.is_some() {
                err(format!("{what}: a unix transport has no default_port"));
            }
            if !l.default_socket.as_deref().is_some_and(plain_relative) {
                err(format!(
                    "{what}: a unix transport needs a plain relative default_socket"
                ));
            }
            // the one template: `<role>`, whole component, only where each role service binds its own instance
            let comps: Vec<&str> = l
                .default_socket
                .as_deref()
                .map(|p| p.split('/').collect())
                .unwrap_or_default();
            if comps
                .iter()
                .any(|c| c.contains(['<', '>']) && *c != ROLE_PLACEHOLDER)
            {
                err(format!(
                    "{what}: the only template component is a whole `{ROLE_PLACEHOLDER}`"
                ));
            }
            if comps.contains(&ROLE_PLACEHOLDER) && l.service != "role-service" {
                err(format!(
                    "{what}: `{ROLE_PLACEHOLDER}` is only for a role-service row"
                ));
            }
            if l.plane != "local" {
                err(format!("{what}: a unix transport is on the local plane"));
            }
            if l.socket_mode.is_some_and(|m| !(0..=0o777).contains(&m)) {
                err(format!("{what}: socket_mode is not permission bits"));
            }
        } else {
            if l.default_socket.is_some() {
                err(format!(
                    "{what}: default_socket is only for unix transports"
                ));
            }
            if l.socket_mode.is_some() {
                err(format!("{what}: socket_mode is only for unix transports"));
            }
            if l.default_port
                .is_some_and(|p| !(1..=i64::from(u16::MAX)).contains(&p))
            {
                err(format!("{what}: default_port is not in 1..=65535"));
            }
        }
    }
    e
}

fn opt_str(v: Option<&str>) -> String {
    v.map_or_else(|| "None".into(), |s| format!("Some(\"{s}\")"))
}

/// Renders `registry.rs` from a valid registry.
///
/// # Errors
/// A formatting failure, or a value [`validate`] would have refused.
pub fn render(r: &Registry, source_sha: &str) -> Result<String> {
    let mut b = String::new();
    // No seam version in the body: the stamp PR rewrites only line 1 of a generated file (seam-derived.toml).
    writeln!(
        b,
        "// The listener registry of SEAM-12 §3.3, generated from {SOURCE}."
    )?;
    writeln!(
        b,
        "// Declared as `crate::generated::registry`; read through `crate::registry::LISTENERS`."
    )?;
    writeln!(b)?;
    writeln!(b, "/// Every registered listener, in ID order.")?;
    writeln!(
        b,
        "pub static LISTENERS: &[crate::registry::ListenerSpec] = &["
    )?;
    let mut rows: Vec<&Listener> = r.listener.iter().collect();
    rows.sort_by_key(|l| l.id);
    for l in rows {
        let (
            Some(service),
            Some(plane),
            Some(&(_, transport, tls, _)),
            Some(preauth),
            Some(enabled),
        ) = (
            service_expr(&l.service),
            lookup(&PLANES, &l.plane),
            TRANSPORTS.iter().find(|t| t.0 == l.transport),
            lookup(&PREAUTH, &l.preauth),
            enabled_expr(&l.enabled_when),
        )
        else {
            bail!("listener `{}`: not validated", l.name);
        };
        let transport = if tls {
            let alpn: Vec<String> = l.alpn.iter().map(|a| format!("\"{a}\"")).collect();
            format!(
                "crate::registry::ListenerTransport::{transport} {{ alpn: &[{}] }}",
                alpn.join(", ")
            )
        } else {
            format!("crate::registry::ListenerTransport::{transport}")
        };
        writeln!(b, "    crate::registry::ListenerSpec {{")?;
        writeln!(
            b,
            "        id: crate::registry::ListenerId(0x{:04X}),",
            l.id
        )?;
        writeln!(b, "        name: \"{}\",", l.name)?;
        writeln!(b, "        service: {service},")?;
        writeln!(b, "        plane: crate::plane::NetworkPlane::{plane},")?;
        writeln!(b, "        transport: {transport},")?;
        let port = l
            .default_port
            .map_or_else(|| "None".into(), |p| format!("Some({p})"));
        writeln!(b, "        default_port: {port},")?;
        writeln!(
            b,
            "        default_socket: {},",
            opt_str(l.default_socket.as_deref())
        )?;
        let mode = l
            .socket_mode
            .map_or_else(|| "None".into(), |m| format!("Some(0o{m:o})"));
        writeln!(b, "        socket_mode: {mode},")?;
        writeln!(
            b,
            "        tls_policy: {},",
            opt_str(l.tls_policy.as_deref())
        )?;
        writeln!(
            b,
            "        preauth: crate::registry::PreAuthClass::{preauth},"
        )?;
        writeln!(b, "        enabled_when: {enabled},")?;
        writeln!(b, "    }},")?;
    }
    writeln!(b, "];")?;
    let h = header_for(NAME, VERSION, SOURCE, source_sha, &b);
    Ok(format!("{h}\n{b}"))
}

/// Validates the text and renders the output.
///
/// # Errors
/// A parse failure or any [`validate`] finding.
pub fn generate_from(text: &str) -> Result<Vec<(String, String)>> {
    let r: Registry = toml::from_str(text)?;
    let e = validate(&r);
    if !e.is_empty() {
        bail!("{}", e.join("\n"));
    }
    Ok(vec![(
        format!("{OUT_DIR}/registry.rs"),
        render(&r, &sha256_hex(text.as_bytes()))?,
    )])
}

/// Reads the registry from the workspace and renders the output.
///
/// # Errors
/// A read failure or any [`generate_from`] error.
pub fn generate(root: &Path) -> Result<Vec<(String, String)>> {
    generate_from(&read(&root.join(SOURCE))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "x-nv-stx-seam = \"SEAM-12\"\nx-nv-stx-seam-version = \"1.0\"\n";

    fn tcp(id: &str, name: &str) -> String {
        format!(
            "[[listener]]\nid = {id}\nname = \"{name}\"\nservice = \"lb\"\nplane = \"frontend\"\n\
             transport = \"tcp-tls\"\nalpn = [\"http/1.1\"]\ndefault_port = 443\ntls_policy = \"tls.s3\"\n\
             preauth = \"s3\"\nenabled_when = \"provider-installed:cp-021\"\n"
        )
    }

    fn unix(extra: &str) -> String {
        format!(
            "[[listener]]\nid = 0x0021\nname = \"storage.rpc.local\"\nservice = \"storage\"\nplane = \"local\"\n\
             transport = \"unix-seqpacket\"\ndefault_socket = \"storage/rpc.sock\"\npreauth = \"local\"\n\
             enabled_when = \"role-assigned:storage\"\n{extra}"
        )
    }

    fn refused(text: &str, needle: &str) {
        let err = generate_from(text).expect_err("refused").to_string();
        assert!(err.contains(needle), "{needle} not in: {err}");
    }

    #[test]
    fn valid_registry_renders_sorted_with_header() {
        let text = format!("{HEAD}{}{}", unix(""), tcp("0x0010", "lb.s3"));
        let out = generate_from(&text).expect("valid");
        assert_eq!(out.len(), 1);
        let (path, body) = &out[0];
        assert_eq!(path, "crates/nv-stx-net/src/generated/registry.rs");
        assert!(body.starts_with("// @generated by net-registry 1; source: schemas/config/"));
        let lb = body.find("ListenerId(0x0010)").expect("lb row");
        let st = body.find("ListenerId(0x0021)").expect("storage row");
        assert!(lb < st, "rows in ID order");
        assert!(body.contains("ListenerTransport::TcpTls { alpn: &[\"http/1.1\"] }"));
        assert!(body.contains(
            "EnableCondition::RoleAssigned(nv_stx_types::topology::DeploymentRole::Storage)"
        ));
        assert!(body.contains("socket_mode: None,"));
        // deterministic: the same text renders the same bytes
        assert_eq!(generate_from(&text).expect("valid"), out);
    }

    /// The per-role row (0x0005 `svc.supervisor`): PRESERVE the `<role>` template in a role-service row; DENY any
    /// other bracketed component, a partial one, and `<role>` in a row of one service.
    #[test]
    fn role_template_only_whole_and_only_for_role_services() {
        let sup = "[[listener]]\nid = 0x0005\nname = \"svc.supervisor\"\nservice = \"role-service\"\n\
                   plane = \"local\"\ntransport = \"unix-seqpacket\"\n\
                   default_socket = \"supervisor/<role>/supervisor.sock\"\nsocket_mode = 0o660\n\
                   preauth = \"local\"\nenabled_when = \"role-service-installed\"\n";
        let out = generate_from(&format!("{HEAD}{sup}")).expect("valid");
        assert!(
            out[0]
                .1
                .contains("service: crate::registry::ServiceKind::RoleService,")
        );
        assert!(
            out[0]
                .1
                .contains("default_socket: Some(\"supervisor/<role>/supervisor.sock\"),")
        );
        assert!(
            out[0]
                .1
                .contains("enabled_when: crate::registry::EnableCondition::RoleServiceInstalled,")
        );
        for bad in [
            "supervisor/<node>/supervisor.sock",
            "supervisor/x<role>/supervisor.sock",
            "supervisor/<role/supervisor.sock",
        ] {
            refused(
                &format!(
                    "{HEAD}{}",
                    sup.replace("supervisor/<role>/supervisor.sock", bad)
                ),
                "only template component",
            );
        }
        refused(
            &format!("{HEAD}{}", sup.replace("\"role-service\"", "\"kms\"")),
            "only for a role-service row",
        );
        refused(
            &format!(
                "{HEAD}{}",
                unix("").replace("storage/rpc.sock", "storage/<role>/rpc.sock")
            ),
            "only for a role-service row",
        );
    }

    /// S4.21: the CP-020 fast listener row (0x0013): a `provider:<unit>` service renders the provider process kind, and
    /// the `telemetry` class and a UDP/QUIC transport render as such.
    #[test]
    fn a_provider_row_renders_its_unit() {
        let row = "[[listener]]\nid = 0x0013\nname = \"lb.telemetry.wt\"\nservice = \"provider:cp-020\"\n\
                   plane = \"management\"\ntransport = \"udp-quic\"\nalpn = [\"h3\"]\ndefault_port = 7446\n\
                   tls_policy = \"tls.quic\"\npreauth = \"telemetry\"\nenabled_when = \"provider-installed:cp-020\"\n";
        let out = generate_from(&format!("{HEAD}{row}")).expect("valid");
        let body = &out[0].1;
        assert!(body.contains(
            "service: crate::registry::ServiceKind::ProviderProcess(crate::registry::ProviderUnit::registered(\"cp-020\")),"
        ));
        assert!(body.contains("ListenerTransport::UdpQuic { alpn: &[\"h3\"] }"));
        assert!(body.contains("preauth: crate::registry::PreAuthClass::Telemetry,"));
        assert!(body.contains("default_port: Some(7446),"));
        assert!(body.contains("tls_policy: Some(\"tls.quic\"),"));
    }

    #[test]
    fn socket_mode_renders_octal() {
        let out =
            generate_from(&format!("{HEAD}{}", unix("socket_mode = 0o660\n"))).expect("valid");
        assert!(out[0].1.contains("socket_mode: Some(0o660),"));
    }

    #[test]
    fn duplicate_id_and_name_refused() {
        refused(
            &format!(
                "{HEAD}{}{}",
                tcp("0x0010", "lb.s3"),
                tcp("0x0010", "lb.other")
            ),
            "id listed twice",
        );
        refused(
            &format!("{HEAD}{}{}", tcp("0x0010", "lb.s3"), tcp("0x0011", "lb.s3")),
            "name listed twice",
        );
        refused(&format!("{HEAD}{}", tcp("0", "lb.s3")), "non-zero u16");
        refused(
            &format!("{HEAD}{}", tcp("0x10000", "lb.s3")),
            "non-zero u16",
        );
    }

    #[test]
    fn closed_forms_refused() {
        let t = tcp("0x0010", "lb.s3");
        refused(
            &format!("{HEAD}{}", t.replace("\"frontend\"", "\"uplink\"")),
            "not a §3.1 plane",
        );
        refused(
            &format!("{HEAD}{}", t.replace("\"tls.s3\"", "\"tls.none\"")),
            "not a §3.6 policy",
        );
        refused(
            &format!("{HEAD}{}", t.replace("\"s3\"\n", "\"open\"\n")),
            "not a §3.7 class",
        );
        // a provider unit is `provider:<unit>` with the ProviderUnit rule; anything else is not a service form
        for bad in [
            "provider:",
            "provider:CP-020",
            "provider:cp_020",
            "provider:-cp",
            "providers:cp-020",
            "nv-stx-provider@cp-020",
        ] {
            refused(
                &format!("{HEAD}{}", t.replace("\"lb\"", &format!("\"{bad}\""))),
                "service",
            );
        }
        refused(
            &format!(
                "{HEAD}{}",
                t.replace("provider-installed:cp-021", "role-assigned:nobody")
            ),
            "enabled_when",
        );
        refused(
            &format!("{HEAD}{}", t.replace("tcp-tls", "tcp-plain")),
            "transport",
        );
        refused(
            &format!("{HEAD}{}", t.replace("preauth", "pre_auth")),
            "unknown field",
        );
        refused(&HEAD.replace("SEAM-12", "SEAM-13"), "not SEAM-12");
    }

    #[test]
    fn transport_shape_refused() {
        let t = tcp("0x0010", "lb.s3");
        refused(
            &format!("{HEAD}{}", t.replace("alpn = [\"http/1.1\"]\n", "")),
            "ALPN",
        );
        refused(
            &format!("{HEAD}{}", t.replace("tls_policy = \"tls.s3\"\n", "")),
            "needs a tls_policy",
        );
        refused(
            &format!("{HEAD}{}", t.replace("default_port = 443\n", "")),
            "default_port",
        );
        refused(
            &format!("{HEAD}{}", t.replace("443", "70000")),
            "default_port",
        );
        refused(
            &format!(
                "{HEAD}{}",
                t.replace("443\n", "443\ndefault_socket = \"lb/s3.sock\"\n")
            ),
            "only for unix",
        );
        refused(
            &format!("{HEAD}{}", unix("default_port = 7450\n")),
            "no default_port",
        );
        refused(
            &format!("{HEAD}{}", unix("tls_policy = \"tls.service\"\n")),
            "only for TLS",
        );
        refused(
            &format!("{HEAD}{}", unix("socket_mode = 0o1777\n")),
            "permission bits",
        );
        let u = unix("");
        refused(
            &format!(
                "{HEAD}{}",
                u.replace("\"local\"\ntransport", "\"control\"\ntransport")
            ),
            "local plane",
        );
        for bad in [
            "/storage/rpc.sock",
            "storage/../rpc.sock",
            "storage//rpc.sock",
            "storage/rpc.sock/",
            "./rpc.sock",
        ] {
            refused(
                &format!("{HEAD}{}", u.replace("storage/rpc.sock", bad)),
                "plain relative",
            );
        }
    }
}
