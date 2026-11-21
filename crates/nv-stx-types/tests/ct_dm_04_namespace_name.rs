//! CT-DM-04 (namespace half; S3.6 slice 1b, EN-D2-07): the SEAM-02 §3.3 `NamespaceName` rule, the `TenantName` rule.
//! The accepted bytes are the canonical form the per-tenant NamespaceNameIndex key stores, so nothing is folded.
#![allow(clippy::unwrap_used)]

use nv_stx_types::error::DomainError;
use nv_stx_types::name::{NameKind, NamespaceName, TenantName};

/// ALLOW: the edge cases the rule admits, kept byte-exact, each with the tenant rule's verdict.
#[test]
fn ct_dm_04_namespace_name_accepts_the_rule() {
    let max = "a".repeat(63);
    for ok in ["a", "7a", "prod", "acme-prod", "abc--d", max.as_str()] {
        let n = NamespaceName::parse(ok).unwrap_or_else(|e| panic!("{ok:?}: {e:?}"));
        assert_eq!(n.as_str(), ok);
        assert!(TenantName::parse(ok).is_ok());
    }
}

/// DENY: every refusal is `InvalidName { kind: NamespaceName }`, and the tenant rule refuses the same input.
#[test]
fn ct_dm_04_namespace_name_refuses_outside_the_rule() {
    let long = "a".repeat(64);
    for bad in [
        "",
        long.as_str(),
        "Prod", // uppercase is refused, never folded
        "-prod",
        "prod-",
        "xn--prod",
        "123",
        "pr.od",
        "pr_od",
        "prodé",
    ] {
        assert_eq!(
            NamespaceName::parse(bad).map(|_| ()),
            Err(DomainError::InvalidName {
                kind: NameKind::NamespaceName
            }),
            "{bad:?}"
        );
        assert!(TenantName::parse(bad).is_err(), "{bad:?}");
    }
}

/// SEAM-02 INV-DM-34: the name is customer data; `Debug` shows only its length.
#[test]
fn ct_dm_04_namespace_name_debug_is_redacted() {
    let n = NamespaceName::parse("prod").unwrap();
    assert_eq!(format!("{n:?}"), "NamespaceName(<4 bytes>)");
}
