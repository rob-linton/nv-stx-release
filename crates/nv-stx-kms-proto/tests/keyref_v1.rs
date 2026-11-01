//! SEAM-15 §3.3 `KeyRef v1` against the independent golden vectors of `tools/fixture-ref/key_ref.py`
//! (`tests/vectors/keyref-v1.txt`), plus construction rules. CT-KEY-25 (unknown purpose and schema version refused
//! before any key is issued) and the §3.3 ownership rules: every refusal is asserted by name, beside a valid twin.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_kms_proto::keyref::{KEYREF_LEN, KeyDomain, KeyRef, KeyRefError, KeyVersion};
use nv_stx_kms_proto::registry::{KeyPurpose, PurposeError};
use nv_stx_types::id::{KeyAuthorityId, KeyId, NamespaceId, SecurityDomainId, TenantId};
use nv_stx_types::scope::NamespaceScope;

const VECTORS: &str = include_str!("vectors/keyref-v1.txt");

struct Case {
    name: String,
    bytes: Vec<u8>,
    text: Option<String>,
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
                text: None,
                error: None,
            });
        } else {
            let (k, v) = line.split_once('=').unwrap();
            let c = out.last_mut().unwrap();
            match k {
                "bytes" => c.bytes = unhex(v),
                "text" => c.text = Some(v.to_owned()),
                "error" => c.error = Some(v.to_owned()),
                other => panic!("unknown key {other}"),
            }
        }
    }
    out
}

/// The expected error named by the vector file (spelled as `key_ref.py` writes it).
fn expected(e: &str) -> KeyRefError {
    let arg = |p: &str| e.strip_prefix(p).and_then(|r| r.strip_suffix(')')).unwrap();
    match e {
        "ZeroAuthority" => KeyRefError::ZeroAuthority,
        "ZeroTenant" => KeyRefError::ZeroTenant,
        "ZeroNamespace" => KeyRefError::ZeroNamespace,
        "ZeroKeyId" => KeyRefError::ZeroKeyId,
        "ReservedNonZero" => KeyRefError::ReservedNonZero,
        "ZeroVersion" => KeyRefError::ZeroVersion,
        "SecurityDomainRequired" => KeyRefError::SecurityDomainRequired,
        "SecurityDomainForbidden" => KeyRefError::SecurityDomainForbidden,
        "Purpose(Invalid)" => KeyRefError::Purpose(PurposeError::Invalid),
        "Purpose(NotImplemented)" => KeyRefError::Purpose(PurposeError::NotImplemented),
        "Purpose(TestOnly)" => KeyRefError::Purpose(PurposeError::TestOnly),
        "Purpose(Unknown)" => KeyRefError::Purpose(PurposeError::Unknown),
        _ if e.starts_with("WrongStructCode(0x") => KeyRefError::WrongStructCode(
            u16::from_str_radix(arg("WrongStructCode(0x"), 16).unwrap(),
        ),
        _ if e.starts_with("UnknownSchemaVersion(") => {
            KeyRefError::UnknownSchemaVersion(arg("UnknownSchemaVersion(").parse().unwrap())
        }
        other => panic!("unknown expected error {other}"),
    }
}

/// PRESERVE: every valid vector decodes, re-encodes byte-identically and has the reference text form.
#[test]
fn valid_vectors_round_trip_with_the_reference_text() {
    let mut n = 0;
    for c in cases().iter().filter(|c| c.text.is_some()) {
        assert_eq!(c.bytes.len(), KEYREF_LEN, "{}", c.name);
        let k = KeyRef::from_bytes(&c.bytes).unwrap_or_else(|e| panic!("{}: {e}", c.name));
        assert_eq!(k.to_bytes().to_vec(), c.bytes, "{}: re-encode", c.name);
        assert_eq!(&k.to_text(), c.text.as_ref().unwrap(), "{}: text", c.name);
        n += 1;
    }
    assert_eq!(n, 8, "one valid vector per purpose plus max values");
}

/// DENY (CT-KEY-25 and §3.3): every invalid vector is refused with the rule it breaks; each differs from the valid
/// `v-object-record` twin (or another valid vector) in exactly the field it names.
#[test]
fn invalid_vectors_are_refused_by_name() {
    let all = cases();
    let twin = all.iter().find(|c| c.name == "v-object-record").unwrap();
    assert!(
        KeyRef::from_bytes(&twin.bytes).is_ok(),
        "the twin itself decodes"
    );
    let mut n = 0;
    for c in all.iter().filter(|c| c.error.is_some()) {
        assert_eq!(c.bytes.len(), KEYREF_LEN, "{}", c.name);
        let got = KeyRef::from_bytes(&c.bytes).expect_err(&c.name);
        assert_eq!(got, expected(c.error.as_ref().unwrap()), "{}", c.name);
        n += 1;
    }
    assert_eq!(n, 17, "one invalid vector per refusal case");
}

#[test]
fn wrong_lengths_are_refused() {
    let twin = cases()
        .into_iter()
        .find(|c| c.name == "v-object-record")
        .unwrap()
        .bytes;
    assert_eq!(
        KeyRef::from_bytes(&twin[..95]),
        Err(KeyRefError::Length(95))
    );
    let mut long = twin.clone();
    long.push(0);
    assert_eq!(KeyRef::from_bytes(&long), Err(KeyRefError::Length(97)));
    assert_eq!(KeyRef::from_bytes(&[]), Err(KeyRefError::Length(0)));
}

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
    }
}

/// The security-domain rule at construction, both ways, beside the accepted forms.
#[test]
fn key_domain_security_domain_rule_both_ways() {
    let sd = SecurityDomainId::from_bytes([3; 16]).unwrap();
    for p in KeyPurpose::ALL {
        if p.is_namespace_wide() {
            assert!(KeyDomain::new(scope(), None, p).is_ok(), "{p:?}");
            assert_eq!(
                KeyDomain::new(scope(), Some(sd), p),
                Err(KeyRefError::SecurityDomainForbidden),
                "{p:?}"
            );
        } else {
            assert!(KeyDomain::new(scope(), Some(sd), p).is_ok(), "{p:?}");
            assert_eq!(
                KeyDomain::new(scope(), None, p),
                Err(KeyRefError::SecurityDomainRequired),
                "{p:?}"
            );
        }
    }
    let wide: Vec<_> = KeyPurpose::ALL
        .into_iter()
        .filter(|p| p.is_namespace_wide())
        .collect();
    assert_eq!(
        wide,
        [
            KeyPurpose::Fingerprint,
            KeyPurpose::MetadataValue,
            KeyPurpose::AuditSeal,
            KeyPurpose::BackupWrap
        ],
        "exactly the four namespace-wide purposes of §3.3"
    );
}

/// Every constructed value survives the canonical bytes unchanged.
#[test]
fn constructed_values_round_trip() {
    let sd = SecurityDomainId::from_bytes([9; 16]).unwrap();
    for (i, p) in KeyPurpose::ALL.into_iter().enumerate() {
        let i = i as u8;
        let domain = KeyDomain::new(scope(), (!p.is_namespace_wide()).then_some(sd), p).unwrap();
        let k = KeyRef::new(
            KeyAuthorityId::from_bytes([0xA0 ^ i; 16]).unwrap(),
            domain,
            KeyId::from_bytes([0x60 ^ i; 16]).unwrap(),
            KeyVersion::new(u64::from(i) + 1).unwrap(),
        );
        let back = KeyRef::from_bytes(&k.to_bytes()).unwrap();
        assert_eq!(back, k, "{p:?}");
        assert_eq!(format!("{k}"), k.to_text());
    }
}
