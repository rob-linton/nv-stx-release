//! CT-TOP-56 (SEAM-11 0.5 §3.8, INV-TOP-51): `DeploymentRole` codes and text forms, using the §3.8 table of the seam
//! document as the oracle. The type is reached through `nv-stx-topology`'s re-export, so this test also proves it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_topology::DeploymentRole;

const SEAM11: &str = include_str!("../../../PLANS/architecture/seams/SEAM-11-cluster-topology.md");

/// The §3.8 "Codes and text forms" table: (code, variant name, text form), in document order.
fn table() -> Vec<(u8, String, String)> {
    let mut lines = SEAM11
        .lines()
        .skip_while(|l| !l.starts_with("| Code (`u8`) | `DeploymentRole` | Text form |"));
    assert!(lines.next().is_some(), "§3.8 code table header");
    assert!(
        lines.next().is_some_and(|l| l.starts_with("|---")),
        "§3.8 code table separator"
    );
    lines
        .take_while(|l| l.starts_with('|'))
        .map(|l| {
            let cells: Vec<&str> = l.split('|').map(str::trim).collect();
            let unquote = |c: &str| c.trim_matches('`').to_owned();
            (
                cells[1].parse().expect("code"),
                unquote(cells[2]),
                unquote(cells[3]),
            )
        })
        .collect()
}

#[test]
fn ct_top_56_deployment_role_codes_and_text_forms() {
    let rows = table();
    assert_eq!(rows.len(), 11, "the §3.8 table has one row per role");

    // PRESERVE: every row parses from its code and its text and gives back the same row; ALL is the table, in order.
    for (code, name, text) in &rows {
        let by_code = DeploymentRole::from_code(*code).expect("listed code");
        let by_text: DeploymentRole = text.parse().expect("listed text");
        assert_eq!(by_code, by_text, "{code} {text}");
        assert_eq!(by_code.code(), *code);
        assert_eq!(by_code.as_str(), text);
        assert_eq!(by_code.to_string(), *text);
        assert_eq!(format!("{by_code:?}"), *name);
    }
    let all: Vec<u8> = DeploymentRole::ALL.iter().map(|r| r.code()).collect();
    let listed: Vec<u8> = rows.iter().map(|r| r.0).collect();
    assert_eq!(all, listed);

    // DENY: no other code, and no other spelling, is ever a role.
    for code in (0..=u8::MAX).filter(|c| !listed.contains(c)) {
        assert!(DeploymentRole::from_code(code).is_err(), "code {code}");
    }
    for (_, name, text) in &rows {
        let variants = [
            text.to_uppercase(),
            format!(" {text}"),
            format!("{text} "),
            text.replace('-', "_"),
            name.clone(),
        ];
        for v in variants.iter().filter(|v| *v != text) {
            assert!(v.parse::<DeploymentRole>().is_err(), "{v:?}");
        }
    }
    for alias in [
        "",
        "lb",
        "tikv",
        "pd",
        "agent",
        "cluster_management",
        "Ingress",
    ] {
        assert!(alias.parse::<DeploymentRole>().is_err(), "{alias:?}");
    }
}
