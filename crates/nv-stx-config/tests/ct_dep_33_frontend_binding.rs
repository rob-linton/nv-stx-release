//! S5.8 slice 9 (CT-DEP-33, the `[frontend]` half): node.toml's interim (D3) frontend binding, replaced by the
//! assignment record (SEAM-11/12), and CP-023's drop-in lines that carry it (SEAM-14 owner ruling, nv-stx7, 20 Nov 2026
//! (S5.8 slice 9, option b)).
//! - ALLOW: both binding keys with the documented defaults, and every key set; the drop-in lines name exactly the
//!   binding, for CP-023 only.
//! - DENY: an absent table binds nothing; a bad token, a non-canonical or foreign-kind group ID, a missing key, a
//!   relative or dotted check path, a poll period of 0 or over 3600, a wrong type and an unknown key all refuse the file
//!   with their path (the agent exits 78); a value that fails its rule is never written into a drop-in.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::bootstrap::{
    BootstrapError, CP023_ENV_FRONTEND_ID, CP023_ENV_FRONTEND_INGRESS_GROUP,
    DEFAULT_FRONTEND_HAPROXY, DEFAULT_FRONTEND_POLL_S, Frontend, NodeBootstrap,
    frontend_environment,
};
use nv_stx_types::id::IngressGroupId;

const MINIMAL: &str = r#"
schema = "nv-stx.node-bootstrap.v1"
instance_id = "bf-1"
[management]
bind = ["10.9.1.2:7443"]
interface = "oob_net0"
"#;

fn ig() -> String {
    IngressGroupId::from_bytes([7; 16]).unwrap().to_text()
}

fn with_frontend(lines: &str) -> String {
    format!("{MINIMAL}[frontend]\n{lines}\n")
}

fn invalid_path(text: &str) -> String {
    match NodeBootstrap::parse(text).expect_err("must be refused") {
        BootstrapError::Invalid { path, .. } | BootstrapError::Missing { path } => path,
        BootstrapError::UnknownKey { path } => format!("unknown:{path}"),
        e => panic!("unexpected refusal {e:?}"),
    }
}

#[test]
fn s58r_frontend_absent_binds_nothing() {
    let b = NodeBootstrap::parse(MINIMAL).unwrap();
    assert_eq!(b.frontend, None);
    assert_eq!(frontend_environment("cp-023", b.frontend.as_ref()), "");
}

#[test]
fn s58r_frontend_binding_parses_with_defaults_and_in_full() {
    let b = NodeBootstrap::parse(&with_frontend(&format!(
        "ingress_group = \"{}\"\nfrontend = \"fe-01\"",
        ig()
    )))
    .unwrap();
    assert_eq!(
        b.frontend,
        Some(Frontend {
            ingress_group: ig(),
            frontend: "fe-01".into(),
            haproxy: DEFAULT_FRONTEND_HAPROXY.into(),
            poll_s: DEFAULT_FRONTEND_POLL_S,
        })
    );
    let b = NodeBootstrap::parse(&with_frontend(&format!(
        "ingress_group = \"{}\"\nfrontend = \"fe_a\"\nhaproxy = \"/opt/haproxy/sbin/haproxy\"\npoll_s = 3600",
        ig()
    )))
    .unwrap();
    let f = b.frontend.unwrap();
    assert_eq!(
        (f.haproxy.as_str(), f.poll_s),
        ("/opt/haproxy/sbin/haproxy", 3600)
    );
}

#[test]
fn s58r_frontend_bad_values_refuse_the_file_with_their_path() {
    let g = ig();
    let cases = [
        (
            format!("ingress_group = \"{g}\"\nfrontend = \"Fe\""),
            "frontend.frontend",
        ),
        (
            format!("ingress_group = \"{g}\"\nfrontend = \"1fe\""),
            "frontend.frontend",
        ),
        (
            format!("ingress_group = \"{g}\"\nfrontend = \"{}\"", "a".repeat(33)),
            "frontend.frontend",
        ),
        (
            "ingress_group = \"ig_x\"\nfrontend = \"fe\"".to_owned(),
            "frontend.ingress_group",
        ),
        (
            format!(
                "ingress_group = \"{}\"\nfrontend = \"fe\"",
                g.to_uppercase()
            ),
            "frontend.ingress_group",
        ),
        (
            // another ID kind's text is never an ingress group
            format!(
                "ingress_group = \"{}\"\nfrontend = \"fe\"",
                g.replacen("ig_", "ep_", 1)
            ),
            "frontend.ingress_group",
        ),
        ("frontend = \"fe\"".to_owned(), "frontend.ingress_group"),
        (format!("ingress_group = \"{g}\""), "frontend.frontend"),
        (
            format!("ingress_group = \"{g}\"\nfrontend = \"fe\"\nhaproxy = \"haproxy\""),
            "frontend.haproxy",
        ),
        (
            format!("ingress_group = \"{g}\"\nfrontend = \"fe\"\nhaproxy = \"/usr/../bin/sh\""),
            "frontend.haproxy",
        ),
        (
            format!("ingress_group = \"{g}\"\nfrontend = \"fe\"\npoll_s = 0"),
            "frontend.poll_s",
        ),
        (
            format!("ingress_group = \"{g}\"\nfrontend = \"fe\"\npoll_s = 3601"),
            "frontend.poll_s",
        ),
        (
            format!("ingress_group = \"{g}\"\nfrontend = \"fe\"\npoll_s = \"5\""),
            "frontend.poll_s",
        ),
        (
            format!("ingress_group = \"{g}\"\nfrontend = \"fe\"\nmember = \"x\""),
            "unknown:frontend.member",
        ),
    ];
    for (lines, path) in cases {
        assert_eq!(invalid_path(&with_frontend(&lines)), path, "{lines}");
    }
    // not a table
    assert_eq!(
        invalid_path(&format!("frontend = \"fe\"\n{MINIMAL}")),
        "frontend"
    );
}

/// ALLOW: CP-023's drop-in carries exactly the binding. DENY: any other instance, no binding, and a value that fails
/// its rule (built by hand, past the parser) write nothing.
#[test]
fn s58r_frontend_environment_is_cp023_only_and_checked_again() {
    let f = Frontend {
        ingress_group: ig(),
        frontend: "fe-01".into(),
        haproxy: DEFAULT_FRONTEND_HAPROXY.into(),
        poll_s: 5,
    };
    assert_eq!(
        frontend_environment("cp-023", Some(&f)),
        format!(
            "Environment={CP023_ENV_FRONTEND_INGRESS_GROUP}={}\nEnvironment={CP023_ENV_FRONTEND_ID}=fe-01\n",
            ig()
        )
    );
    for other in ["cp-020", "cp-006", "nvi-11-bmc", "authn-reference"] {
        assert_eq!(frontend_environment(other, Some(&f)), "", "{other}");
    }
    assert_eq!(frontend_environment("cp-023", None), "");
    for bad in [
        Frontend {
            frontend: "fe\nEnvironment=X=1".into(),
            ..f.clone()
        },
        Frontend {
            ingress_group: format!("{}\n", ig()),
            ..f.clone()
        },
    ] {
        assert_eq!(frontend_environment("cp-023", Some(&bad)), "");
    }
}
