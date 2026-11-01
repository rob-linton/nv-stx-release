//! SEAM-15 §3.7.2 `WrapContext v1` and §3.7.3 wrap-algorithm registry against the independent golden vectors of
//! `tools/fixture-ref/wrap_context.py` (`tests/vectors/wrap-context-v1.txt`), a field-by-field cross-check of the
//! first 80 bytes against SEAM-02 AAD kind 3, and the CT-KEY-10 unit half (every field is bound). CT-KEY-25 (unknown
//! wrap_alg, envelope_version, purpose refused) at unit/golden level.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_kms_proto::keyref::KeyVersion;
use nv_stx_kms_proto::registry::KeyPurpose;
use nv_stx_kms_proto::wrap_context::{
    AAD_KIND3_LEN, WRAP_CONTEXT_LEN, WrapAlg, WrapContext, WrapContextError, WrapContextFields,
};
use nv_stx_types::id::{BucketEncryptionProfileId, KeyId, NamespaceId, SecurityDomainId, TenantId};
use nv_stx_types::scope::NamespaceScope;

const VECTORS: &str = include_str!("vectors/wrap-context-v1.txt");

struct Case {
    name: String,
    bytes: Vec<u8>,
    fields: Option<String>,
    error: Option<String>,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cases() -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    for line in VECTORS.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line
            .strip_prefix("[case ")
            .and_then(|l| l.strip_suffix(']'))
        {
            out.push(Case {
                name: name.to_owned(),
                bytes: Vec::new(),
                fields: None,
                error: None,
            });
        } else if let Some(v) = line.strip_prefix("bytes=") {
            out.last_mut().unwrap().bytes = unhex(v);
        } else if let Some(v) = line.strip_prefix("fields=") {
            out.last_mut().unwrap().fields = Some(v.to_owned());
        } else if let Some(v) = line.strip_prefix("error=") {
            out.last_mut().unwrap().error = Some(v.to_owned());
        } else {
            panic!("unexpected vector line: {line}");
        }
    }
    out
}

/// The reference's summary of a decoded context.
fn summary(c: &WrapContext) -> String {
    format!(
        "purpose={} key_version={} suite=0x{:04x}/{} wrap_alg=0x{:04x} security_domain={}",
        c.purpose().name(),
        c.key_version().get(),
        c.suite_code(),
        c.suite_version(),
        c.wrap_alg().code(),
        if c.security_domain().is_some() {
            "set"
        } else {
            "zero"
        }
    )
}

#[test]
fn vectors_cover_both_halves() {
    let all = cases();
    assert_eq!(all.iter().filter(|c| c.fields.is_some()).count(), 4);
    assert_eq!(all.iter().filter(|c| c.error.is_some()).count(), 27);
}

#[test]
fn valid_vectors_round_trip_with_the_reference_fields() {
    for c in cases().iter().filter(|c| c.fields.is_some()) {
        let ctx = WrapContext::from_bytes(&c.bytes).unwrap_or_else(|e| panic!("{}: {e:?}", c.name));
        assert_eq!(ctx.to_bytes().as_slice(), c.bytes.as_slice(), "{}", c.name);
        assert_eq!(summary(&ctx), *c.fields.as_ref().unwrap(), "{}", c.name);
    }
}

#[test]
fn ct_key_25_invalid_vectors_are_refused_by_name() {
    for c in cases().iter().filter(|c| c.error.is_some()) {
        let e = WrapContext::from_bytes(&c.bytes).expect_err(&c.name);
        assert_eq!(format!("{e:?}"), *c.error.as_ref().unwrap(), "{}", c.name);
    }
}

fn b16(n: u128) -> [u8; 16] {
    n.to_be_bytes()
}

fn fields() -> WrapContextFields {
    WrapContextFields {
        scope: NamespaceScope {
            tenant: TenantId::from_bytes(b16(0x7E01)).unwrap(),
            namespace: NamespaceId::from_bytes(b16(0x5501)).unwrap(),
        },
        bep: BucketEncryptionProfileId::from_bytes(b16(0xBE01)).unwrap(),
        security_domain: Some(SecurityDomainId::from_bytes(b16(0x5D01)).unwrap()),
        purpose: KeyPurpose::ObjectRecord,
        key_version: KeyVersion::new(1).unwrap(),
        key_id: KeyId::from_bytes(b16(0x6B01)).unwrap(),
        suite_code: 0x0202,
        suite_version: 1,
        wrap_alg: WrapAlg::Aes256KwpCtxV1,
    }
}

#[test]
fn constructed_context_encodes_to_the_reference_bytes() {
    let want = &cases()
        .into_iter()
        .find(|c| c.name == "v-object-record-kwp")
        .unwrap()
        .bytes;
    let ctx = WrapContext::new(fields()).unwrap();
    assert_eq!(ctx.to_bytes().as_slice(), want.as_slice());
    assert_eq!(ctx.to_bytes().len(), WRAP_CONTEXT_LEN);
}

#[test]
fn first_80_bytes_are_seam_02_aad_kind_3() {
    // Second source: SEAM-02 §3.16 kind 3 row, built here field by field:
    // "NXA1"(4) ‖ kind u16 ‖ tenant(16) ‖ namespace(16) ‖ bucket_encryption_profile(16) ‖ security_domain(16) ‖
    // purpose u16 ‖ key_version u64 = 80 bytes.
    let mut kind3 = Vec::new();
    kind3.extend_from_slice(b"NXA1");
    kind3.extend_from_slice(&3u16.to_be_bytes());
    kind3.extend_from_slice(&b16(0x7E01));
    kind3.extend_from_slice(&b16(0x5501));
    kind3.extend_from_slice(&b16(0xBE01));
    kind3.extend_from_slice(&b16(0x5D01));
    kind3.extend_from_slice(&1u16.to_be_bytes());
    kind3.extend_from_slice(&1u64.to_be_bytes());
    assert_eq!(kind3.len(), AAD_KIND3_LEN);
    let ctx = WrapContext::new(fields()).unwrap();
    assert_eq!(ctx.aad_kind3_prefix().as_slice(), kind3.as_slice());
    assert_eq!(&ctx.to_bytes()[..AAD_KIND3_LEN], kind3.as_slice());
}

#[test]
fn construction_refuses_unencrypted_and_invalid_suites() {
    for (suite, err) in [
        (0x0201, WrapContextError::SuiteNone),
        (0x0000, WrapContextError::SuiteInvalid),
    ] {
        assert_eq!(
            WrapContext::new(WrapContextFields {
                suite_code: suite,
                ..fields()
            }),
            Err(err)
        );
    }
    WrapContext::new(fields()).unwrap();
}

#[test]
fn construction_applies_the_security_domain_column_both_ways() {
    // The §3.4 Security domain column (seam 0.4): required purposes need a non-zero domain, absent ones all-zero.
    for p in [
        KeyPurpose::ObjectRecord,
        KeyPurpose::ManifestAuth,
        KeyPurpose::KeyRecordVerify,
    ] {
        assert_eq!(
            WrapContext::new(WrapContextFields {
                purpose: p,
                security_domain: None,
                ..fields()
            }),
            Err(WrapContextError::SecurityDomainRequired),
            "{p:?}"
        );
        WrapContext::new(WrapContextFields {
            purpose: p,
            ..fields()
        })
        .unwrap();
    }
    for p in [
        KeyPurpose::Fingerprint,
        KeyPurpose::MetadataValue,
        KeyPurpose::AuditSeal,
        KeyPurpose::BackupWrap,
    ] {
        assert_eq!(
            WrapContext::new(WrapContextFields {
                purpose: p,
                ..fields()
            }),
            Err(WrapContextError::SecurityDomainForbidden),
            "{p:?}"
        );
        WrapContext::new(WrapContextFields {
            purpose: p,
            security_domain: None,
            ..fields()
        })
        .unwrap();
    }
}

#[test]
fn ct_key_10_every_field_is_bound() {
    // Changing any one field changes the bytes (SEAM-15 INV-KEY-14): no field is left out of the context.
    let base = WrapContext::new(fields()).unwrap().to_bytes();
    let variants: Vec<WrapContextFields> = vec![
        WrapContextFields {
            scope: NamespaceScope {
                tenant: TenantId::from_bytes(b16(0x7E02)).unwrap(),
                ..fields().scope
            },
            ..fields()
        },
        WrapContextFields {
            scope: NamespaceScope {
                namespace: NamespaceId::from_bytes(b16(0x5502)).unwrap(),
                ..fields().scope
            },
            ..fields()
        },
        WrapContextFields {
            bep: BucketEncryptionProfileId::from_bytes(b16(0xBE02)).unwrap(),
            ..fields()
        },
        WrapContextFields {
            security_domain: Some(SecurityDomainId::from_bytes(b16(0x5D02)).unwrap()),
            ..fields()
        },
        WrapContextFields {
            // another required-domain purpose, so the context stays valid (§3.4 0.4)
            purpose: KeyPurpose::ManifestAuth,
            ..fields()
        },
        WrapContextFields {
            key_version: KeyVersion::new(2).unwrap(),
            ..fields()
        },
        WrapContextFields {
            key_id: KeyId::from_bytes(b16(0x6B02)).unwrap(),
            ..fields()
        },
        WrapContextFields {
            suite_code: 0x0203,
            ..fields()
        },
        WrapContextFields {
            suite_version: 2,
            ..fields()
        },
        WrapContextFields {
            wrap_alg: WrapAlg::Aes256GcmWrapV1,
            ..fields()
        },
    ];
    for (i, v) in variants.into_iter().enumerate() {
        assert_ne!(WrapContext::new(v).unwrap().to_bytes(), base, "field {i}");
    }
}
