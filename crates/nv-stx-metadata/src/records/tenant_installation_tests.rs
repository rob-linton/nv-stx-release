//! (S2.7 task 3; nv-stx3's conditions a-d and nv-stx5's item 1, 14 November 2026) The TenantInstallation `0x07` body
//! v1: a valid body round-trips byte for byte, and each fail-closed rule refuses its case. The expected hook rule is
//! written from SEAM-16's catalogue (put.admit 0x0001 and object.committed 0x0008 subscribable, object.commit-check
//! 0x0007 never), not from the codec's table.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::publication::{decode_body, encode_body};
use super::tenant_installation::TenantInstallation;
use prost::Message;

fn good() -> TenantInstallation {
    TenantInstallation {
        install_id: vec![0x42; 16],
        generation: 1,
        release_digest: vec![0xAB; 32],
        schema_digest: vec![0xCD; 32],
        allowed_hooks: vec![1, 8],
        desired_state: 1,
        effective_state: 2,
        revocation_floor: 0,
    }
}

fn refused(t: &TenantInstallation, what: &str) {
    assert!(encode_body(t).is_err(), "encode: {what}");
    assert!(
        decode_body::<TenantInstallation>(&t.encode_to_vec()).is_err(),
        "decode: {what}"
    );
}

/// ALLOW: a valid body round-trips byte for byte; a configless release's all-zero schema digest, a Pending or
/// Disabled summary and a non-zero floor (stored, read as unusable) are each valid bytes.
#[test]
fn s27_a_tenant_installation_round_trips() {
    let t = good();
    let bytes = encode_body(&t).unwrap();
    assert_eq!(decode_body::<TenantInstallation>(&bytes).unwrap(), t);
    assert!(t.pinnable() && t.allows_hook(8) && !t.allows_hook(2));
    for (schema, effective, desired, floor) in [
        (vec![0; 32], 1, 1, 0),
        (vec![0xCD; 32], 6, 2, 0),
        (vec![0xCD; 32], 2, 1, 7),
    ] {
        let t = TenantInstallation {
            schema_digest: schema,
            effective_state: effective,
            desired_state: desired,
            revocation_floor: floor,
            ..good()
        };
        let bytes = encode_body(&t).unwrap();
        assert_eq!(decode_body::<TenantInstallation>(&bytes).unwrap(), t);
    }
    // nv-stx3's condition b: a non-zero floor, or a Disabled installation, is never pinnable
    let floored = TenantInstallation {
        revocation_floor: 7,
        ..good()
    };
    let disabled = TenantInstallation {
        desired_state: 2,
        ..good()
    };
    assert!(!floored.pinnable() && !disabled.pinnable());
}

/// DENY (nv-stx3's condition c, nv-stx5's item 1): every malformed field, and a reserved field present in the bytes.
#[test]
fn s27_a_malformed_tenant_installation_is_refused() {
    let cases: Vec<(TenantInstallation, &str)> = vec![
        (
            TenantInstallation {
                install_id: vec![0; 16],
                ..good()
            },
            "all-zero install_id",
        ),
        (
            TenantInstallation {
                install_id: vec![1; 15],
                ..good()
            },
            "short install_id",
        ),
        (
            TenantInstallation {
                generation: 0,
                ..good()
            },
            "generation 0",
        ),
        (
            TenantInstallation {
                release_digest: vec![0xAB; 31],
                ..good()
            },
            "31-byte release digest",
        ),
        (
            TenantInstallation {
                release_digest: vec![0; 32],
                ..good()
            },
            "all-zero release digest",
        ),
        (
            TenantInstallation {
                schema_digest: vec![0xCD; 33],
                ..good()
            },
            "33-byte schema digest",
        ),
        (
            TenantInstallation {
                allowed_hooks: vec![],
                ..good()
            },
            "no hook",
        ),
        (
            TenantInstallation {
                allowed_hooks: vec![7],
                ..good()
            },
            "object.commit-check, never subscribable",
        ),
        (
            TenantInstallation {
                allowed_hooks: vec![1, 999],
                ..good()
            },
            "a hook outside the catalogue",
        ),
        (
            TenantInstallation {
                allowed_hooks: vec![8, 1],
                ..good()
            },
            "hooks out of order",
        ),
        (
            TenantInstallation {
                allowed_hooks: vec![1, 1],
                ..good()
            },
            "a hook twice",
        ),
        (
            TenantInstallation {
                desired_state: 0,
                ..good()
            },
            "desired 0",
        ),
        (
            TenantInstallation {
                desired_state: 3,
                ..good()
            },
            "unknown desired",
        ),
        (
            TenantInstallation {
                effective_state: 3,
                ..good()
            },
            "Draining is not a v1 installation summary",
        ),
        (
            TenantInstallation {
                effective_state: 9,
                ..good()
            },
            "unknown effective",
        ),
    ];
    for (t, what) in &cases {
        refused(t, what);
    }
    // a reserved field (9, varint 1) appended to valid bytes: refused, never dropped
    let mut bytes = encode_body(&good()).unwrap();
    bytes.extend_from_slice(&[9 << 3, 1]);
    assert!(decode_body::<TenantInstallation>(&bytes).is_err());
}
