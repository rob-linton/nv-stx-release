//! S4.15 MV-c unit tests of metadata-value sealing (SEAM-03 §3.22; OD-KEY-14 interim construction), over the
//! in-process working-key source `TestWorkingKeys` (SEAM-15 TestKeyProvider rule: dev-dependency only):
//! - golden: the sealed body v1 bytes of fixed key, salt and nonce, against an independent Python `cryptography`
//!   reference (HKDF-SHA-384 + AES-256-GCM, computed outside this crate);
//! - allow: a sealed value opens into the exact `0x01` value it was, which CP-019's reader decodes;
//! - deny: a sealed body copied under another key, moved into another namespace, or under a tampered revision does not
//!   open; a sealed value with no sealer is refused (also by `decode_record` directly); a failing lease refuses the
//!   seal; a `0x01` value passes with no key call (SEAM-15 INV-KEY-01).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use nv_stx_kms_client::working::test_provider::TestWorkingKeys;
use nv_stx_metadata::authority::{NamespaceKey as _, PrincipalMirrorKey, Record as _};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::namespace_fence::NamespaceFence;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, decode_value, encode_value};
use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};

use super::*;

struct Clock;

impl MonotonicClock for Clock {
    fn boottime_ns(&self) -> u64 {
        1_000_000_000
    }
}

fn ns(t: u8, n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([t; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
}

fn sealer(keys: &Arc<TestWorkingKeys>) -> ValueSealer {
    let src: Arc<dyn WorkingKeySource> = Arc::clone(keys) as Arc<dyn WorkingKeySource>;
    ValueSealer::new(src, Arc::new(Clock)).unwrap()
}

const MARKER: &[u8] = b"PLAINTEXT-MARKER-of-a-metadata-body";

/// A principal-mirror key of `scope` and the 0x01 value of `body` stored under it at `revision`.
fn plain(scope: &NamespaceScope, principal: u8, body: &[u8], revision: u64) -> (Vec<u8>, Vec<u8>) {
    let k = PrincipalMirrorKey {
        principal: PrincipalId::from_bytes([principal; 16]).unwrap(),
    }
    .encode_in(scope)
    .unwrap();
    let (kh, _) = validate_key(&k).unwrap();
    let h = ValueHeader {
        domain: DomainClass::Namespace,
        family: kh.record_family,
        protection: ValueProtection::None,
        schema_id: 0x0399,
        schema_version: 1,
        flags: 0,
        owner_tenant: *scope.tenant.as_bytes(),
        owner_namespace: *scope.namespace.as_bytes(),
        record_revision: revision,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let v = encode_value(&kh, &h, body).unwrap();
    (k, v)
}

/// `value` (a 0x01 value at `key`) sealed as the commit loop stores it.
fn seal_stored(s: &ValueSealer, scope: NamespaceScope, key: &[u8], value: &[u8]) -> Vec<u8> {
    let (kh, _) = validate_key(key).unwrap();
    let v = decode_value(&kh, value, &[]).unwrap();
    assert!(seals(&v.header));
    let lease = rt().block_on(s.write_key(scope)).unwrap();
    let sealed = s.seal(&lease, key, &v.header, &v.body).unwrap();
    let mut h = v.header;
    h.protection = ValueProtection::Sealed;
    encode_value(&kh, &h, &sealed).unwrap()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn golden_sealed_body_v1_matches_the_independent_reference() {
    // tools: /var/tmp scratch seal_golden.py (Python `cryptography` 46: HKDF(SHA384, salt) + AESGCM), not this crate
    const GOLDEN: &str = "01333333333333333333333333333333330000000000000001a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5\
                          5a5a5a5a5a5a5a5a5a5a5a5ab8fbe104b3ca896f2f184cdda36ef6607489fd3f0d5c3f47824e79";
    let wk: Vec<u8> = (0u8..32).collect();
    let scope = ns(0x11, 0x22);
    let mut key = vec![0x01, 0x30];
    key.extend_from_slice(&[0x11; 16]);
    key.extend_from_slice(&[0x22; 16]);
    key.extend_from_slice(b"\x10golden-key");
    let header = ValueHeader {
        domain: DomainClass::Namespace,
        family: 0x10,
        protection: ValueProtection::None,
        schema_id: 0x0310,
        schema_version: 1,
        flags: 0,
        owner_tenant: [0x11; 16],
        owner_namespace: [0x22; 16],
        record_revision: 7,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let p = Prefix {
        key_id: [0x33; 16],
        key_version: 1,
        salt: [0xA5; 16],
        nonce: [0x5A; 12],
    };
    let aead = subkey(&wk, &p.salt, &scope).unwrap();
    let got = seal_body(&aead, &key, &header, p, b"golden body").unwrap();
    let hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, GOLDEN.replace(' ', ""));
    assert_eq!(got.len(), SEAL_OVERHEAD + b"golden body".len());
    let (q, ct) = parse_sealed(&got).unwrap();
    let aead = subkey(&wk, &q.salt, &scope).unwrap();
    assert_eq!(
        open_body(&aead, &key, &header, &q, ct).unwrap(),
        b"golden body"
    );
}

#[test]
fn allow_a_sealed_value_opens_into_the_value_it_was() {
    let scope = ns(1, 2);
    let keys = Arc::new(TestWorkingKeys::new(&[scope]).unwrap());
    let s = sealer(&keys);
    let (k, v) = plain(&scope, 9, MARKER, 3);
    let stored = seal_stored(&s, scope, &k, &v);
    // the stored bytes say 0x02 and never carry the plaintext
    assert!(is_sealed(&stored));
    assert!(!contains(&stored, MARKER));
    assert!(contains(&v, MARKER));
    let opened = rt().block_on(open_stored(Some(&s), &k, stored)).unwrap();
    assert_eq!(opened, v);
    // a real record round-trips through CP-019's own reader
    let fk = nv_stx_metadata::authority::NamespaceFenceKey
        .encode_in(&scope)
        .unwrap();
    let fv = crate::record_value::encode_owned(&scope, &fk, &NamespaceFence::active(4)).unwrap();
    let sealed = seal_stored(&s, scope, &fk, &fv);
    assert!(crate::authority::decode_record::<NamespaceFence>(&fk, &sealed).is_err());
    let opened = rt().block_on(open_stored(Some(&s), &fk, sealed)).unwrap();
    let got = crate::authority::decode_record::<NamespaceFence>(&fk, &opened).unwrap();
    assert_eq!(got.record, NamespaceFence::active(4));
    assert_eq!(
        NamespaceFence::FAMILY,
        validate_key(&fk).unwrap().0.record_family
    );
}

#[test]
fn deny_a_sealed_body_copied_under_another_key_does_not_open() {
    let scope = ns(1, 2);
    let keys = Arc::new(TestWorkingKeys::new(&[scope]).unwrap());
    let s = sealer(&keys);
    let (k1, v1) = plain(&scope, 9, MARKER, 3);
    let (k2, _) = plain(&scope, 10, MARKER, 3);
    let stored = seal_stored(&s, scope, &k1, &v1);
    // the same bytes under another key of the same family and namespace: the owner check passes, the AAD does not
    let e = rt()
        .block_on(open_stored(Some(&s), &k2, stored))
        .unwrap_err();
    assert_eq!(e, SealError::Malformed);
}

#[test]
fn deny_a_sealed_body_moved_into_another_namespace_does_not_open() {
    let (a, b) = (ns(1, 2), ns(1, 3));
    let keys = Arc::new(TestWorkingKeys::new(&[a, b]).unwrap());
    let s = sealer(&keys);
    let (ka, va) = plain(&a, 9, MARKER, 3);
    let stored = seal_stored(&s, a, &ka, &va);
    // re-stamped for namespace b (so its owner check passes) and stored under b's key: b's key and AAD refuse it
    let (kb, _) = plain(&b, 9, MARKER, 3);
    let (kha, _) = validate_key(&ka).unwrap();
    let (khb, _) = validate_key(&kb).unwrap();
    let mut moved = decode_value(&kha, &stored, &[]).unwrap();
    moved.header.owner_namespace = *b.namespace.as_bytes();
    let moved = encode_value(&khb, &moved.header, &moved.body).unwrap();
    let r = rt().block_on(open_stored(Some(&s), &kb, moved));
    assert!(matches!(
        r,
        Err(SealError::Malformed | SealError::KeyUnavailable)
    ));
    // the unmoved value still opens
    assert_eq!(
        rt().block_on(open_stored(Some(&s), &ka, stored)).unwrap(),
        va
    );
}

#[test]
fn deny_a_tampered_revision_does_not_open() {
    let scope = ns(1, 2);
    let keys = Arc::new(TestWorkingKeys::new(&[scope]).unwrap());
    let s = sealer(&keys);
    let (k, v) = plain(&scope, 9, MARKER, 3);
    let stored = seal_stored(&s, scope, &k, &v);
    let (kh, _) = validate_key(&k).unwrap();
    let mut t = decode_value(&kh, &stored, &[]).unwrap();
    t.header.record_revision += 1;
    let tampered = encode_value(&kh, &t.header, &t.body).unwrap();
    let e = rt()
        .block_on(open_stored(Some(&s), &k, tampered))
        .unwrap_err();
    assert_eq!(e, SealError::Malformed);
    // the read path's error is MD_VALUE_MALFORMED
    let md = crate::authority::map_client_error(&as_client_error(e), None);
    assert_eq!(md.code(), nv_stx_errors::md::MD_VALUE_MALFORMED);
}

#[test]
fn deny_a_sealed_value_with_no_sealer_is_refused() {
    let scope = ns(1, 2);
    let keys = Arc::new(TestWorkingKeys::new(&[scope]).unwrap());
    let s = sealer(&keys);
    let (k, v) = plain(&scope, 9, MARKER, 3);
    let stored = seal_stored(&s, scope, &k, &v);
    let e = rt()
        .block_on(open_stored(None, &k, stored.clone()))
        .unwrap_err();
    assert_eq!(e, SealError::NotWired);
    let md = crate::authority::map_client_error(&as_client_error(e), None);
    assert_eq!(md.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
    // and a sealed value that bypassed the choke point is never decoded as plaintext
    let fk = nv_stx_metadata::authority::NamespaceFenceKey
        .encode_in(&scope)
        .unwrap();
    let fv = crate::record_value::encode_owned(&scope, &fk, &NamespaceFence::active(4)).unwrap();
    let sealed = seal_stored(&s, scope, &fk, &fv);
    let e = crate::authority::decode_record::<NamespaceFence>(&fk, &sealed).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
}

#[test]
fn deny_a_failing_lease_refuses_the_seal_and_the_open() {
    let scope = ns(1, 2);
    // a source that serves no namespace: every lease fails, as an unreachable or refusing KMS
    let none = Arc::new(TestWorkingKeys::new(&[]).unwrap());
    let s = sealer(&none);
    let e = rt().block_on(s.write_key(scope)).unwrap_err();
    assert_eq!(e, SealError::KeyUnavailable);
    assert_eq!(
        as_md_error(e).code(),
        nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE
    );
    // a value sealed elsewhere cannot be opened without its key either
    let keys = Arc::new(TestWorkingKeys::new(&[scope]).unwrap());
    let (k, v) = plain(&scope, 9, MARKER, 3);
    let stored = seal_stored(&sealer(&keys), scope, &k, &v);
    let e = rt()
        .block_on(open_stored(Some(&s), &k, stored))
        .unwrap_err();
    assert_eq!(e, SealError::KeyUnavailable);
}

#[test]
fn a_plain_value_passes_with_no_key_call() {
    let scope = ns(1, 2);
    let keys = Arc::new(TestWorkingKeys::new(&[scope]).unwrap());
    let s = sealer(&keys);
    let (k, v) = plain(&scope, 9, MARKER, 3);
    // SEAM-15 INV-KEY-01: a 0x01 value is returned as stored, with or without a sealer, and no key is leased
    assert_eq!(
        rt().block_on(open_stored(Some(&s), &k, v.clone())).unwrap(),
        v
    );
    assert_eq!(rt().block_on(open_stored(None, &k, v.clone())).unwrap(), v);
    assert_eq!(keys.calls(), 0);
}

#[test]
fn leases_are_cached_until_their_deadline() {
    let scope = ns(1, 2);
    let keys = Arc::new(TestWorkingKeys::new(&[scope]).unwrap());
    let s = sealer(&keys);
    let (k, v) = plain(&scope, 9, MARKER, 3);
    let a = seal_stored(&s, scope, &k, &v);
    let b = seal_stored(&s, scope, &k, &v);
    assert_ne!(a, b, "a fresh nonce per seal");
    // one write lease, which also opens both values of its version
    assert_eq!(keys.calls(), 1);
    rt().block_on(open_stored(Some(&s), &k, a)).unwrap();
    rt().block_on(open_stored(Some(&s), &k, b)).unwrap();
    assert_eq!(keys.calls(), 1);
}

#[test]
fn only_namespace_values_other_than_the_profile_are_sealable() {
    let scope = ns(1, 2);
    let (k, v) = plain(&scope, 9, MARKER, 3);
    let (kh, _) = validate_key(&k).unwrap();
    let mut h = decode_value(&kh, &v, &[]).unwrap().header;
    assert!(seals(&h));
    h.family = FAMILY_NAMESPACE_SECURITY_PROFILE;
    assert!(!seals(&h));
    h.family = kh.record_family;
    h.domain = DomainClass::NamespaceStaging;
    assert!(!seals(&h));
    h.domain = DomainClass::Administrative;
    assert!(!seals(&h));
    h.domain = DomainClass::Namespace;
    h.protection = ValueProtection::Sealed;
    assert!(!seals(&h), "never sealed twice");
}
