//! CT-TEL-65: the credential-integrity and peer-namespace isolation alarm kinds (SEAM-18 0.16, §3.6 rows
//! 0x00010003 and 0x00010004, §3.7 "Integrity alarms"; INV-TEL-54).
//!
//! The generator accepts any of the eight stream classes, so `stream = "namespace"` on these rows would generate
//! green. This test is the guard: it pins what the seam document says about the two rows (system-only, never a
//! namespace stream; A1; SEAM-14's owed details), independently of the registry file the table is generated from.
//! The PRESERVE half pins the two neighbouring `s3.access.*` rows, which stay namespace-stream kinds.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_telemetry::audit::kinds::{self, KindName, KindRow, Requirement, Stream};

fn row(code: u32) -> &'static KindRow {
    kinds::lookup(code).unwrap_or_else(|| panic!("0x{code:08x}: not registered"))
}

/// DENY: neither alarm kind is ever a namespace (or tenant, or per-scope) stream kind; both are A1, owned by SEAM-14,
/// with SEAM-14's details still owed (so this crate never decodes a `details` member for them).
#[test]
fn ct_tel_65_alarm_kinds_are_system_only_a1() {
    for (code, constant, name, message) in [
        (
            0x0001_0003,
            kinds::AUZ_CREDENTIAL_SEAL_INTEGRITY_FAILED,
            "auz.credential.seal_integrity_failed",
            "auz-audit-details.v1.proto#CredentialSealIntegrityFailed",
        ),
        (
            0x0001_0004,
            kinds::AUZ_PEER_NAMESPACE_MISMATCH,
            "auz.peer.namespace_mismatch",
            "auz-audit-details.v1.proto#PeerNamespaceMismatch",
        ),
    ] {
        assert_eq!(constant, code, "{name}: generated constant");
        let k = row(code);
        assert_eq!(k.name, name);
        assert_eq!(KindName(code).to_string(), name, "{name}: rendered name");
        assert_eq!(
            k.streams,
            &[Stream::Infrastructure],
            "{name}: system-only, never a namespace or tenant stream (§3.7 Integrity alarms)"
        );
        assert!(!k.streams.contains(&Stream::Namespace), "{name}");
        assert!(!k.streams.contains(&Stream::PerScope), "{name}");
        assert_eq!(k.requirement, Requirement::A1, "{name}");
        assert_eq!(k.owner_seam, "SEAM-14", "{name}");
        assert_eq!(
            k.details_schema,
            format!("{message} (owed)"),
            "{name}: details owed by SEAM-14"
        );
        assert!(k.details_schema.ends_with(" (owed)"), "{name}");
        assert!(
            !k.details_in_envelope(),
            "{name}: SEAM-14's message, not the envelope's"
        );
        assert!(
            !k.action_zero_pre_parse_denial,
            "{name}: action is the C2 call's code, never 0"
        );
    }
}

/// PRESERVE: the two kinds already in domain 0x0001 keep their codes, names and namespace stream.
#[test]
fn ct_tel_65_s3_access_kinds_unchanged() {
    for (code, constant, name, requirement) in [
        (
            0x0001_0001,
            kinds::S3_ACCESS_ALLOWED,
            "s3.access.allowed",
            Requirement::A2,
        ),
        (
            0x0001_0002,
            kinds::S3_ACCESS_DENIED,
            "s3.access.denied",
            Requirement::A1,
        ),
    ] {
        assert_eq!(constant, code, "{name}: generated constant");
        let k = row(code);
        assert_eq!(k.name, name);
        assert_eq!(
            k.streams,
            &[Stream::Namespace],
            "{name}: still a namespace-stream kind"
        );
        assert_eq!(k.requirement, requirement, "{name}");
        assert_eq!(k.owner_seam, "SEAM-14", "{name}");
    }
    // The domain row still admits both name prefixes.
    let prefixes = kinds::DOMAINS
        .iter()
        .find(|(d, _)| *d == 0x0001)
        .map(|(_, p)| *p)
        .expect("domain 0x0001");
    assert_eq!(prefixes, &["s3", "auz"]);
}
