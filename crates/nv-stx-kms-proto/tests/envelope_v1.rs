//! SEAM-15 §3.7.1/§3.7.4 KEY_CONTEXT and WRAPPED_DEK values against the independent golden vectors of
//! `tools/fixture-ref/envelope_ref.py` (`tests/vectors/envelope-v1.txt`); `derive_wrap_context` against the independent
//! `WrapContext v1` reference vector; CT-KEY-25 (unknown envelope version, purpose, wrap_alg, sub-TLV, sig alg refused)
//! at golden-fixture level.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_kms_proto::envelope::{KeyContext, WrappedDek, derive_wrap_context};
use nv_stx_kms_proto::keyref::KeyVersion;
use nv_stx_kms_proto::registry::{KeyPurpose, ReleaseMode, SigAlg, SigAlgError};
use nv_stx_kms_proto::wrap_context::{WrapAlg, WrapContextError};
use nv_stx_types::id::{
    BucketEncryptionProfileId, KeyAuthorityId, KeyId, NamespaceId, SecurityDomainId, TenantId,
};
use nv_stx_types::scope::NamespaceScope;

const VECTORS: &str = include_str!("vectors/envelope-v1.txt");
const WRAP_VECTORS: &str = include_str!("vectors/wrap-context-v1.txt");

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

fn cases(text: &str) -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    for line in text.lines().map(str::trim) {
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

fn wd_summary(w: &WrappedDek) -> String {
    format!(
        "wrap_alg=0x{:04x} key_version={} wrapped_len={} release_mode={} sig_alg={} transport={}",
        w.wrap_alg.code(),
        w.key_version.get(),
        w.wrapped.len(),
        w.release_mode.code(),
        w.sig_alg
            .map_or("none".to_owned(), |a| format!("0x{:04x}", a.code())),
        w.release_transport.as_ref().map_or("none".to_owned(), |p| {
            format!("{}@{}", p.id.as_str(), p.version)
        })
    )
}

#[test]
fn vectors_cover_both_halves() {
    let all = cases(VECTORS);
    let kc = |c: &&Case| c.name.contains("-kc-");
    assert_eq!(
        all.iter().filter(kc).filter(|c| c.fields.is_some()).count(),
        2
    );
    assert_eq!(
        all.iter().filter(kc).filter(|c| c.error.is_some()).count(),
        10
    );
    assert_eq!(
        all.iter()
            .filter(|c| !kc(c))
            .filter(|c| c.fields.is_some())
            .count(),
        3
    );
    assert_eq!(
        all.iter()
            .filter(|c| !kc(c))
            .filter(|c| c.error.is_some())
            .count(),
        28
    );
}

#[test]
fn valid_vectors_round_trip_with_the_reference_fields() {
    for c in cases(VECTORS).iter().filter(|c| c.fields.is_some()) {
        if c.name.contains("-kc-") {
            let k =
                KeyContext::from_bytes(&c.bytes).unwrap_or_else(|e| panic!("{}: {e:?}", c.name));
            assert_eq!(k.to_bytes().as_slice(), c.bytes.as_slice(), "{}", c.name);
            assert_eq!(
                format!("purpose={}", k.purpose.name()),
                *c.fields.as_ref().unwrap()
            );
        } else {
            let w =
                WrappedDek::from_bytes(&c.bytes).unwrap_or_else(|e| panic!("{}: {e:?}", c.name));
            assert_eq!(w.to_bytes().unwrap(), c.bytes, "{}", c.name);
            assert_eq!(wd_summary(&w), *c.fields.as_ref().unwrap(), "{}", c.name);
        }
    }
}

#[test]
fn ct_key_25_invalid_vectors_are_refused_by_name() {
    for c in cases(VECTORS).iter().filter(|c| c.error.is_some()) {
        let got = if c.name.contains("-kc-") {
            format!("{:?}", KeyContext::from_bytes(&c.bytes).expect_err(&c.name))
        } else {
            format!("{:?}", WrappedDek::from_bytes(&c.bytes).expect_err(&c.name))
        };
        assert_eq!(got, *c.error.as_ref().unwrap(), "{}", c.name);
    }
}

fn b16(n: u128) -> [u8; 16] {
    n.to_be_bytes()
}

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(b16(0x7E01)).unwrap(),
        namespace: NamespaceId::from_bytes(b16(0x5501)).unwrap(),
    }
}

fn kc() -> KeyContext {
    KeyContext {
        purpose: KeyPurpose::ObjectRecord,
        key_provider: KeyAuthorityId::from_bytes(b16(0x0A01)).unwrap(),
        bep: BucketEncryptionProfileId::from_bytes(b16(0xBE01)).unwrap(),
    }
}

fn wd() -> WrappedDek {
    WrappedDek {
        wrap_alg: WrapAlg::Aes256KwpCtxV1,
        key_id: KeyId::from_bytes(b16(0x6B01)).unwrap(),
        key_version: KeyVersion::new(1).unwrap(),
        wrapped: vec![0xa5; 40],
        release_mode: ReleaseMode::LeasedWorkingKey,
        sig_alg: None,
        release_transport: None,
    }
}

#[test]
fn derived_wrap_context_equals_the_independent_reference() {
    // Same field values as wrap-context-v1.txt `v-object-record-kwp` (a different reference script): the record header
    // supplies scope, domain and suite; KEY_CONTEXT purpose and BEP; WRAPPED_DEK key ID, version and wrap_alg.
    let want = cases(WRAP_VECTORS)
        .into_iter()
        .find(|c| c.name == "v-object-record-kwp")
        .unwrap()
        .bytes;
    let sd = Some(SecurityDomainId::from_bytes(b16(0x5D01)).unwrap());
    let ctx = derive_wrap_context(scope(), sd, 0x0202, 1, &kc(), &wd()).unwrap();
    assert_eq!(ctx.to_bytes().as_slice(), want.as_slice());
}

#[test]
fn derivation_keeps_the_domain_and_suite_rules() {
    let sd = Some(SecurityDomainId::from_bytes(b16(0x5D01)).unwrap());
    // object-record needs a domain; backup-wrap must have none (SEAM-15 0.4 §3.4).
    assert_eq!(
        derive_wrap_context(scope(), None, 0x0202, 1, &kc(), &wd()),
        Err(WrapContextError::SecurityDomainRequired)
    );
    let backup = KeyContext {
        purpose: KeyPurpose::BackupWrap,
        ..kc()
    };
    assert_eq!(
        derive_wrap_context(scope(), sd, 0x0202, 1, &backup, &wd()),
        Err(WrapContextError::SecurityDomainForbidden)
    );
    derive_wrap_context(scope(), None, 0x0202, 1, &backup, &wd()).unwrap();
    // A `none` record has no envelope.
    assert_eq!(
        derive_wrap_context(scope(), sd, 0x0201, 1, &kc(), &wd()),
        Err(WrapContextError::SuiteNone)
    );
}

#[test]
fn to_bytes_refuses_a_wrapped_dek_of_the_wrong_length() {
    let short = WrappedDek {
        wrapped: vec![0; 39],
        ..wd()
    };
    assert!(short.to_bytes().is_err());
    assert!(wd().to_bytes().is_ok());
}

#[test]
fn sig_alg_registry() {
    assert_eq!(SigAlg::from_code(1), Ok(SigAlg::EcdsaP384Sha384));
    assert_eq!(SigAlg::from_code(2), Ok(SigAlg::MlDsa65));
    assert_eq!(SigAlg::from_code(0), Err(SigAlgError::Invalid));
    assert_eq!(SigAlg::from_code(3), Err(SigAlgError::Reserved));
    assert_eq!(SigAlg::from_code(9), Err(SigAlgError::Unknown(9)));
}
