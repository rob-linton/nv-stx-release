//! CT-DM-04 (tenant half): the SEAM-02 §3.3 `TenantName` table (P9 9b-3). The accepted bytes are the canonical form
//! TenantRecord `0x01` field 5 and the TenantNameIndex `0x02` key store, so nothing is folded: uppercase is refused.
#![allow(clippy::unwrap_used)]

use nv_stx_types::error::DomainError;
use nv_stx_types::name::{NameKind, TenantName};

/// ALLOW: the edge cases the rule admits, kept byte-exact.
#[test]
fn ct_dm_04_tenant_name_accepts_the_rule() {
    let max = "a".repeat(63);
    for ok in [
        "a",
        "7a",
        "a7",
        "acme",
        "acme-prod",
        "a-b-c",
        "ab-c--d",
        "a1b2",
        "abc--d",
        max.as_str(),
    ] {
        let n = TenantName::parse(ok).unwrap_or_else(|e| panic!("{ok:?}: {e:?}"));
        assert_eq!(n.as_str(), ok);
    }
}

/// DENY: every refusal is `InvalidName { kind: TenantName }`.
#[test]
fn ct_dm_04_tenant_name_refuses_outside_the_rule() {
    let long = "a".repeat(64);
    for bad in [
        "",
        long.as_str(),
        "Acme", // uppercase is refused, never folded
        "ACME",
        "-acme", // hyphen at an end
        "acme-",
        "xn--acme", // `--` at positions 3-4 (punycode)
        "ab--c",
        "123", // all digits
        "0",
        "ac.me", // characters outside [a-z0-9-]
        "ac_me",
        "ac me",
        "acmé",
    ] {
        assert_eq!(
            TenantName::parse(bad).map(|_| ()),
            Err(DomainError::InvalidName {
                kind: NameKind::TenantName
            }),
            "{bad:?}"
        );
    }
}

/// SEAM-02 INV-DM-34: the name is customer data; `Debug` shows only its length.
#[test]
fn ct_dm_04_tenant_name_debug_is_redacted() {
    let n = TenantName::parse("acme").unwrap();
    assert_eq!(format!("{n:?}"), "TenantName(<4 bytes>)");
}
