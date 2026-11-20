//! CT-ERR-02, the KMS domain (0x16) against its owner's text: the SEAM-22 §6 table, read from the seam document so
//! the fragment is not its own oracle. Its `KMS_*` codes in table order are ordinals 1, 2, ...; a row naming two codes
//! (`A`, `B` with `kind-a` / `kind-b`) gives them in order; the retired row keeps its ordinal reserved; the SEAM-18
//! row listed "for completeness" is not a KMS code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

#[cfg(feature = "serde")] // `map::problem` needs the `serde` feature
use nv_stx_errors::map::problem::http_status_for;
use nv_stx_errors::registry::{CodeStatus, entries, lookup_name};
use nv_stx_errors::{ErrorKind, RetryClass, kms};

const HEADER: &str =
    "| Code | SEAM-20 kind | Retry | Wire `KeyStatus` (clients) | Meaning / behaviour | Tag |";

/// (name, retired, kind, retry) for each `KMS_*` code of the §6 table in document order.
fn seam22_codes() -> Vec<(String, bool, String, String)> {
    let path = format!(
        "{}/../../PLANS/architecture/seams/SEAM-22-kms-service.md",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        text.matches(HEADER).count(),
        1,
        "SEAM-22 has one §6 code table"
    );
    let start = text.find(HEADER).unwrap();
    let mut out = Vec::new();
    for l in text[start..]
        .lines()
        .skip(2)
        .take_while(|l| l.starts_with("| "))
    {
        let c: Vec<&str> = l.trim_matches('|').split('|').map(str::trim).collect();
        let names: Vec<&str> = c[0]
            .split(',')
            .map(|n| n.split_whitespace().next().unwrap().trim_matches('`'))
            .collect();
        if !names[0].starts_with("KMS_") {
            continue; // TEL_AUDIT_RESERVE_FULL, SEAM-18's code
        }
        let retired = c[0].contains("(Retired)");
        let kinds: Vec<&str> = c[1]
            .split('/')
            .map(|k| k.trim().trim_matches('`'))
            .collect();
        let retries: Vec<&str> = c[2]
            .split('/')
            .map(|r| r.trim().trim_matches('`'))
            .collect();
        for (i, n) in names.iter().enumerate() {
            let pick = |v: &[&str]| v.get(i).or(v.first()).unwrap().to_string();
            out.push((n.to_string(), retired, pick(&kinds), pick(&retries)));
        }
    }
    out
}

#[test]
fn ct_err_02_kms_registry_equals_seam22_table() {
    let rows = seam22_codes();
    assert_eq!(rows.len(), 24, "SEAM-22 §6 names 24 KMS codes, one retired");
    for (index, (name, retired, kind, retry)) in rows.iter().enumerate() {
        let ordinal = u16::try_from(index + 1).unwrap();
        if *retired {
            // DENY: the retired code is never registered and its ordinal stays reserved.
            assert!(
                lookup_name(name).is_none(),
                "{name} is retired but registered"
            );
            assert!(
                kms::RESERVED.contains(&ordinal),
                "{name}: ordinal {ordinal} not reserved"
            );
            assert!(
                !entries().any(|e| e.code().domain() == 0x16 && e.code().ordinal() == ordinal),
                "retired KMS ordinal {ordinal} is registered"
            );
            continue;
        }
        // PRESERVE: every live row is registered at its table position with the owner's kind and retry.
        let e = lookup_name(name).unwrap_or_else(|| panic!("{name} not registered"));
        assert_eq!(e.status(), CodeStatus::Active, "{name}");
        assert_eq!(
            (e.code().domain(), e.code().ordinal()),
            (0x16, ordinal),
            "{name}"
        );
        assert_eq!(e.kind().public_code(), kind, "{name} kind");
        assert_eq!(e.retry().name(), retry, "{name} retry");
    }
    let registered = entries().filter(|e| e.code().domain() == 0x16).count();
    assert_eq!(
        registered, 23,
        "23 live KMS codes, nothing extra in domain 0x16"
    );
}

#[test]
fn ct_err_02_kms_state_conflict_renders_409() {
    // S4.14: a rotate or revoke the KMS refuses as an illegal transition reaches the caller as 409.
    let e = lookup_name("KMS_STATE_CONFLICT").unwrap();
    assert_eq!(e.kind(), ErrorKind::StateConflict);
    assert_eq!(e.retry(), RetryClass::No);
    #[cfg(feature = "serde")]
    assert_eq!(http_status_for(e), 409);
}
