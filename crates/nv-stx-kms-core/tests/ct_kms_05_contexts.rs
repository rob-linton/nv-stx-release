//! CT-KMS-05 (partial, WP-M0-16 task 2a): every field of the four implemented `NXK1` contexts binds a
//! `kms-kwp-ctx-v1` wrap. Each DENY (a changed field, a wrong wrapping key) is paired with the unchanged unwrap
//! returning the original key bytes. Not covered here: the SEAM-15 `WrapContext v1` pool-DEK construction (SEAM-15)
//! and `kms-store-gcm-v1` / the three contexts waiting for SEAM-22 OD-KMS-25.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::num::NonZeroU32;

use nv_stx_kms_core::hierarchy::{
    EscrowContext, EscrowSecret, HierarchyError, Id16, KekWrapContext, NxkContext, SealContext,
    WorkingKeyWrapContext, commitment, kwp_ctx_v1_unwrap, kwp_ctx_v1_wrap, verify_commitment,
};

const WK: [u8; 32] = [0x5A; 32];
const KEY: [u8; 32] = [0x3C; 32];

fn id(b: u8) -> Id16 {
    Id16([b; 16])
}

/// Wraps under `base`, then checks that the base context unwraps (PRESERVE) and every variant fails (DENY).
fn assert_binds<C: NxkContext + core::fmt::Debug>(base: &C, variants: &[(&str, C)]) {
    let wrapped = kwp_ctx_v1_wrap(&WK, base, &KEY).unwrap();
    assert_eq!(wrapped.len(), 40, "KWP of 32 bytes is 40 bytes");
    assert_eq!(
        kwp_ctx_v1_unwrap(&WK, base, &wrapped).unwrap().as_slice(),
        &KEY
    );
    assert!(!variants.is_empty());
    for (field, v) in variants {
        assert_ne!(
            v.encode(),
            base.encode(),
            "{field}: the variant must change the context bytes"
        );
        assert_eq!(
            kwp_ctx_v1_unwrap(&WK, v, &wrapped).map(|_| ()),
            Err(HierarchyError::UnwrapFailed),
            "{field} is not bound"
        );
    }
}

fn escrow_nsk() -> EscrowContext {
    EscrowContext {
        authority_id: id(1),
        authority_epoch: 7,
        secret: EscrowSecret::Nsk {
            tenant_id: id(2),
            namespace_id: id(3),
        },
        recovery_generation: 3,
    }
}

#[test]
fn ct_kms_05_escrow_context_fields_bind() {
    let b = escrow_nsk();
    let sek = |g| EscrowSecret::Sek {
        generation: NonZeroU32::new(g).unwrap(),
    };
    assert_binds(
        &b,
        &[
            (
                "authority_id",
                EscrowContext {
                    authority_id: id(9),
                    ..b
                },
            ),
            (
                "authority_epoch",
                EscrowContext {
                    authority_epoch: 8,
                    ..b
                },
            ),
            (
                "tenant_id",
                EscrowContext {
                    secret: EscrowSecret::Nsk {
                        tenant_id: id(9),
                        namespace_id: id(3),
                    },
                    ..b
                },
            ),
            (
                "namespace_id",
                EscrowContext {
                    secret: EscrowSecret::Nsk {
                        tenant_id: id(2),
                        namespace_id: id(9),
                    },
                    ..b
                },
            ),
            (
                "recovery_generation",
                EscrowContext {
                    recovery_generation: 4,
                    ..b
                },
            ),
            (
                "secret_kind canary",
                EscrowContext {
                    secret: EscrowSecret::Canary,
                    ..b
                },
            ),
            (
                "secret_kind sek",
                EscrowContext {
                    secret: sek(1),
                    ..b
                },
            ),
        ],
    );
    // SEK escrows: the generation binds too.
    let s = EscrowContext {
        secret: sek(5),
        ..b
    };
    assert_binds(
        &s,
        &[(
            "secret_generation",
            EscrowContext {
                secret: sek(6),
                ..b
            },
        )],
    );
}

#[test]
fn ct_kms_05_seal_context_fields_bind() {
    let b = SealContext {
        authority_id: id(1),
        tenant_id: id(2),
        namespace_id: id(3),
        hierarchy_id: id(4),
        key_class: 4,
        key_id: id(5),
        key_version: 9,
        recovery_generation: 3,
    };
    assert_binds(
        &b,
        &[
            (
                "authority_id",
                SealContext {
                    authority_id: id(9),
                    ..b
                },
            ),
            (
                "tenant_id",
                SealContext {
                    tenant_id: id(9),
                    ..b
                },
            ),
            (
                "namespace_id",
                SealContext {
                    namespace_id: id(9),
                    ..b
                },
            ),
            (
                "hierarchy_id",
                SealContext {
                    hierarchy_id: id(9),
                    ..b
                },
            ),
            ("key_class", SealContext { key_class: 5, ..b }),
            ("key_id", SealContext { key_id: id(9), ..b }),
            (
                "key_version",
                SealContext {
                    key_version: 10,
                    ..b
                },
            ),
            (
                "recovery_generation",
                SealContext {
                    recovery_generation: 4,
                    ..b
                },
            ),
        ],
    );
}

#[test]
fn ct_kms_05_kek_wrap_context_fields_bind() {
    let b = KekWrapContext {
        authority_id: id(1),
        tenant_id: id(2),
        namespace_id: id(3),
        security_domain_id: id(4),
        purpose: 0x0102,
        kek_key_id: id(5),
        kek_version: 11,
        nrk_version: 2,
    };
    assert_binds(
        &b,
        &[
            (
                "authority_id",
                KekWrapContext {
                    authority_id: id(9),
                    ..b
                },
            ),
            (
                "tenant_id",
                KekWrapContext {
                    tenant_id: id(9),
                    ..b
                },
            ),
            (
                "namespace_id",
                KekWrapContext {
                    namespace_id: id(9),
                    ..b
                },
            ),
            (
                "security_domain_id",
                KekWrapContext {
                    security_domain_id: Id16::ZERO,
                    ..b
                },
            ),
            (
                "purpose",
                KekWrapContext {
                    purpose: 0x0103,
                    ..b
                },
            ),
            (
                "kek_key_id",
                KekWrapContext {
                    kek_key_id: id(9),
                    ..b
                },
            ),
            (
                "kek_version",
                KekWrapContext {
                    kek_version: 12,
                    ..b
                },
            ),
            (
                "nrk_version",
                KekWrapContext {
                    nrk_version: 3,
                    ..b
                },
            ),
        ],
    );
}

#[test]
fn ct_kms_05_working_key_wrap_context_fields_bind() {
    let b = WorkingKeyWrapContext {
        authority_id: id(1),
        tenant_id: id(2),
        namespace_id: id(3),
        security_domain_id: id(4),
        purpose: 0x0102,
        working_key_id: id(6),
        working_version: 13,
        kek_key_id: id(5),
        kek_version: 11,
    };
    assert_binds(
        &b,
        &[
            (
                "authority_id",
                WorkingKeyWrapContext {
                    authority_id: id(9),
                    ..b
                },
            ),
            (
                "tenant_id",
                WorkingKeyWrapContext {
                    tenant_id: id(9),
                    ..b
                },
            ),
            (
                "namespace_id",
                WorkingKeyWrapContext {
                    namespace_id: id(9),
                    ..b
                },
            ),
            (
                "security_domain_id",
                WorkingKeyWrapContext {
                    security_domain_id: id(9),
                    ..b
                },
            ),
            (
                "purpose",
                WorkingKeyWrapContext {
                    purpose: 0x0103,
                    ..b
                },
            ),
            (
                "working_key_id",
                WorkingKeyWrapContext {
                    working_key_id: id(9),
                    ..b
                },
            ),
            (
                "working_version",
                WorkingKeyWrapContext {
                    working_version: 14,
                    ..b
                },
            ),
            (
                "kek_key_id",
                WorkingKeyWrapContext {
                    kek_key_id: id(9),
                    ..b
                },
            ),
            (
                "kek_version",
                WorkingKeyWrapContext {
                    kek_version: 12,
                    ..b
                },
            ),
        ],
    );
}

#[test]
fn ct_kms_05_kind_binds_across_context_types() {
    // A KEK-wrap and a seal context share their first fields; the kind keeps a wrap under one from opening
    // under the other.
    let kek = KekWrapContext {
        authority_id: id(1),
        tenant_id: id(2),
        namespace_id: id(3),
        security_domain_id: id(4),
        purpose: 0x0102,
        kek_key_id: id(5),
        kek_version: 11,
        nrk_version: 2,
    };
    let seal = SealContext {
        authority_id: id(1),
        tenant_id: id(2),
        namespace_id: id(3),
        hierarchy_id: id(4),
        key_class: 0x0102,
        key_id: id(5),
        key_version: 11,
        recovery_generation: 2,
    };
    // Same field bytes after the header, different kind.
    assert_eq!(kek.encode()[6..], seal.encode()[6..]);
    let wrapped = kwp_ctx_v1_wrap(&WK, &kek, &KEY).unwrap();
    assert_eq!(
        kwp_ctx_v1_unwrap(&WK, &kek, &wrapped).unwrap().as_slice(),
        &KEY
    );
    assert_eq!(
        kwp_ctx_v1_unwrap(&WK, &seal, &wrapped).map(|_| ()),
        Err(HierarchyError::UnwrapFailed)
    );
}

#[test]
fn ct_kms_05_wrong_wrapping_key_rejected() {
    let c = escrow_nsk();
    let wrapped = kwp_ctx_v1_wrap(&WK, &c, &KEY).unwrap();
    let mut other = WK;
    other[31] ^= 1;
    assert_eq!(
        kwp_ctx_v1_unwrap(&other, &c, &wrapped).map(|_| ()),
        Err(HierarchyError::UnwrapFailed)
    );
    assert_eq!(
        kwp_ctx_v1_unwrap(&WK, &c, &wrapped).unwrap().as_slice(),
        &KEY
    );
    // Truncated and empty ciphertexts fail cleanly.
    assert!(kwp_ctx_v1_unwrap(&WK, &c, &wrapped[..wrapped.len() - 8]).is_err());
    assert!(kwp_ctx_v1_unwrap(&WK, &c, &[]).is_err());
    assert_eq!(
        kwp_ctx_v1_wrap(&WK, &c, &[]).map(|_| ()),
        Err(HierarchyError::BadKeyLength)
    );
}

#[test]
fn ct_kms_05_context_sizes_and_prefix() {
    let e = escrow_nsk();
    let s = SealContext {
        authority_id: id(1),
        tenant_id: id(2),
        namespace_id: id(3),
        hierarchy_id: id(4),
        key_class: 1,
        key_id: id(5),
        key_version: 1,
        recovery_generation: 1,
    };
    let k = KekWrapContext {
        authority_id: id(1),
        tenant_id: id(2),
        namespace_id: id(3),
        security_domain_id: id(4),
        purpose: 1,
        kek_key_id: id(5),
        kek_version: 1,
        nrk_version: 1,
    };
    let w = WorkingKeyWrapContext {
        authority_id: id(1),
        tenant_id: id(2),
        namespace_id: id(3),
        security_domain_id: id(4),
        purpose: 1,
        working_key_id: id(6),
        working_version: 1,
        kek_key_id: id(5),
        kek_version: 1,
    };
    for (bytes, len, kind) in [
        (e.encode(), EscrowContext::LEN, 0x0101u16),
        (s.encode(), SealContext::LEN, 0x0201),
        (k.encode(), KekWrapContext::LEN, 0x0301),
        (w.encode(), WorkingKeyWrapContext::LEN, 0x0302),
    ] {
        assert_eq!(bytes.len(), len);
        assert_eq!(&bytes[..4], b"NXK1");
        assert_eq!(u16::from_be_bytes([bytes[4], bytes[5]]), kind);
    }
    assert_eq!(
        [
            EscrowContext::LEN,
            SealContext::LEN,
            KekWrapContext::LEN,
            WorkingKeyWrapContext::LEN
        ],
        [76, 104, 104, 120]
    );
}

#[test]
fn ct_kms_05_escrow_secret_generation_presence() {
    let b = escrow_nsk();
    // NSK and canary: the last eight bytes (secret_generation) are zero.
    for c in [
        b,
        EscrowContext {
            secret: EscrowSecret::Canary,
            ..b
        },
    ] {
        assert_eq!(c.encode()[68..], [0u8; 8]);
    }
    // SEK: the generation, zero-extended; authority-scoped tenant and namespace are zero.
    let s = EscrowContext {
        secret: EscrowSecret::Sek {
            generation: NonZeroU32::new(0x0102_0304).unwrap(),
        },
        ..b
    };
    let bytes = s.encode();
    assert_eq!(bytes[68..], [0, 0, 0, 0, 1, 2, 3, 4]);
    assert_eq!(bytes[28..60], [0u8; 32]);
    // A SEK generation of 0 cannot be expressed (NonZeroU32).
    assert!(NonZeroU32::new(0).is_none());
}

#[test]
fn ct_kms_05_commitment_detects_wrong_secret() {
    let c = escrow_nsk();
    let com = commitment(&KEY, &c);
    assert!(verify_commitment(&KEY, &c, &com));
    let mut wrong = KEY;
    wrong[0] ^= 1;
    assert!(!verify_commitment(&wrong, &c, &com));
    // The commitment is context-bound as well.
    let other = EscrowContext {
        recovery_generation: 4,
        ..c
    };
    assert!(!verify_commitment(&KEY, &other, &com));
}
