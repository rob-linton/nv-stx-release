//! SEAM-13 CT-ID-03 and CT-ID-39 (0.17): the admission-decision codec (§3.10), both halves.
//!
//! Oracles:
//! - `tests/vectors/admission-decision-v1.txt`, written by the independent reference
//!   `tools/fixture-ref/admission_decision_ref.py` (its own deterministic-CBOR encoder and COSE Sig_structure, ES256
//!   with Python `cryptography`, a published test-only member key; `--check` reproduces the file and re-verifies every
//!   signature). The PRESERVE cases verify here, and our encoder reproduces each reference payload byte for byte.
//!   The CT-ID-39 negatives are signed by the reference too, so each reaches the payload rules it targets.
//! - The CT-ID-03 negatives are built here, each one field away from a decision that verifies in the same test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use nv_stx_dcbor::DValue;
use nv_stx_dcbor::cose::{CoseAlg, Sign1Header, sign1};
use nv_stx_identity::decision::codec::{
    CONTENT_TYPE, EXTERNAL_AAD, MAX_MEMBER_KEYS, decode_payload, encode_payload,
};
use nv_stx_identity::decision::{
    AdmissionDecision, DecisionError, DecisionKind, DecisionMode, MemberKey, Separation,
    VerifiedDecision, VerifyContext, sign_decision, verify_decision,
};
use nv_stx_identity::evidence::{IdCode, TrustRoot};

const VECTORS: &str = include_str!("vectors/admission-decision-v1.txt");
const CLUSTER: [u8; 16] = [
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
];
const NOW: u64 = 1_800_000_000_001;
const NOT_AFTER: u64 = 1_800_086_400_000;

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn sha256(b: &[u8]) -> [u8; 32] {
    digest(&SHA256, b).as_ref().try_into().unwrap()
}

struct Case {
    name: String,
    payload: Vec<u8>,
    cose: Vec<u8>,
    expect: String,
}

struct Vectors {
    member_pub: Vec<u8>,
    member_id: [u8; 16],
    cases: Vec<Case>,
}

fn vectors() -> Vectors {
    let mut member_pub = None;
    let mut member_id = None;
    let mut cases: Vec<Case> = Vec::new();
    for line in VECTORS.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(h) = line.strip_prefix("member_pub=") {
            member_pub = Some(unhex(h));
        } else if let Some(h) = line.strip_prefix("member_id=") {
            member_id = Some(unhex(h).try_into().unwrap());
        } else if let Some(n) = line
            .strip_prefix("[case ")
            .and_then(|l| l.strip_suffix(']'))
        {
            cases.push(Case {
                name: n.to_owned(),
                payload: Vec::new(),
                cose: Vec::new(),
                expect: String::new(),
            });
        } else if let Some(h) = line.strip_prefix("payload=") {
            cases.last_mut().unwrap().payload = unhex(h);
        } else if let Some(h) = line.strip_prefix("cose=") {
            cases.last_mut().unwrap().cose = unhex(h);
        } else if let Some(e) = line.strip_prefix("expect=") {
            cases.last_mut().unwrap().expect = e.to_owned();
        } else {
            panic!("unexpected vectors line: {line}");
        }
    }
    Vectors {
        member_pub: member_pub.unwrap(),
        member_id: member_id.unwrap(),
        cases,
    }
}

fn never_revoked(_: &[u8; 16], _: u64) -> bool {
    false
}

fn ctx<'a>(keys: &'a [MemberKey<'a>]) -> VerifyContext<'a> {
    VerifyContext {
        trust_domain: "prod",
        cluster_id: CLUSTER,
        audience: "kms",
        expected_kind: DecisionKind::Service,
        now_ms: NOW,
        member_keys: keys,
        require_production: true,
        is_revoked: &never_revoked,
        presented_spki_sha256: Some(sha256(b"service-spki")),
    }
}

fn field<'a>(expect: &'a str, key: &str) -> &'a str {
    expect
        .split(' ')
        .find_map(|kv| kv.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
        .unwrap()
}

/// Every vector case is used, and both halves are present.
#[test]
fn ct_id_03_vectors_cover_both_halves() {
    let v = vectors();
    assert_eq!(v.cases.len(), 14);
    assert_eq!(
        v.cases
            .iter()
            .filter(|c| c.expect.starts_with("ok"))
            .count(),
        4
    );
    assert_eq!(
        v.cases
            .iter()
            .filter(|c| c.expect.starts_with("err="))
            .count(),
        10
    );
}

/// CT-ID-03 PRESERVE (golden): each reference decision verifies with the reference member key and decodes to the
/// reference fields, and our encoder reproduces the reference payload byte for byte.
#[test]
fn ct_id_03_reference_decisions_verify_and_reencode() {
    let v = vectors();
    let keys = [MemberKey {
        member_id: v.member_id,
        public_key: &v.member_pub,
    }];
    let mut checked = 0;
    for c in v.cases.iter().filter(|c| c.expect.starts_with("ok")) {
        let mut cx = ctx(&keys);
        cx.expected_kind = match field(&c.expect, "kind") {
            "1" => DecisionKind::Device,
            _ => DecisionKind::Service,
        };
        let got =
            verify_decision(&c.cose, &cx).unwrap_or_else(|e| panic!("[{}] refused: {e:?}", c.name));
        assert_eq!(got.signer, v.member_id, "[{}]", c.name);
        let d = &got.decision;
        assert_eq!(
            d.kind().to_string(),
            field(&c.expect, "kind"),
            "[{}]",
            c.name
        );
        let sep = match d.common.separation {
            Separation::Dpu => "dpu",
            Separation::Host => "host",
        };
        assert_eq!(sep, field(&c.expect, "separation"), "[{}]", c.name);
        let root = match d.common.trust_root {
            None => "none",
            // the 0.25 neutral Rust names keep key 23's codes and text forms (vector bytes unchanged)
            Some(TrustRoot::HardwareVendor) => "tpm-vendor",
            Some(TrustRoot::CloudProvider) => "aws",
            Some(_) => "other",
        };
        assert_eq!(root, field(&c.expect, "trust_root"), "[{}]", c.name);
        assert_eq!(d.common.verifier.0, v.member_id);
        assert_eq!(d.common.mode, DecisionMode::Production);
        let ours = nv_stx_dcbor::encode(&encode_payload(d).unwrap()).unwrap();
        assert_eq!(ours, c.payload, "[{}] payload bytes", c.name);
        checked += 1;
    }
    assert_eq!(checked, 4);
}

/// CT-ID-39 (golden): each reference negative, signed by the reference so it reaches the payload rules, is refused
/// with its own error (`kind = 3`, version 2, an unknown key, a critical extension, a service key on a device
/// decision, trust_root 3, separation missing, trust_root with a DPU, a relabelled claim class, an unknown claim key),
/// all as `ID_ADMISSION_MISSING`. The non-critical extension case above is the PRESERVE beside them.
#[test]
fn ct_id_39_reference_negatives_are_refused() {
    let v = vectors();
    let keys = [MemberKey {
        member_id: v.member_id,
        public_key: &v.member_pub,
    }];
    let mut checked = 0;
    for c in v.cases.iter().filter(|c| c.expect.starts_with("err=")) {
        let want = c.expect.strip_prefix("err=").unwrap();
        let mut cx = ctx(&keys);
        cx.expected_kind = DecisionKind::Device; // every negative is a device-shaped payload
        let e = verify_decision(&c.cose, &cx)
            .err()
            .unwrap_or_else(|| panic!("[{}] accepted", c.name));
        let got = format!("{e:?}");
        assert!(
            got == want || got.starts_with(&format!("{want}(")),
            "[{}] want {want}, got {got}",
            c.name
        );
        assert_eq!(e.code(), IdCode::AdmissionMissing, "[{}]", c.name);
        checked += 1;
    }
    assert_eq!(checked, 10);
}

/// A signing member key generated for this test.
struct Member {
    id: [u8; 16],
    key: EcdsaKeyPair,
}

impl Member {
    fn new(tag: u8) -> Self {
        Self {
            id: [tag; 16],
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
        }
    }
    fn public(&self) -> MemberKey<'_> {
        MemberKey {
            member_id: self.id,
            public_key: self.key.public_key().as_ref(),
        }
    }
    fn sign(&self, d: &AdmissionDecision) -> Vec<u8> {
        sign_decision(d, |tbs| {
            self.key
                .sign(&SystemRandom::new(), tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .unwrap()
    }
}

/// The reference service decision, re-signed by `m` with its own member ID.
fn service_decision(m: &Member) -> AdmissionDecision {
    let v = vectors();
    let c = v
        .cases
        .iter()
        .find(|c| c.name == "v-service-generic-tpm")
        .unwrap();
    let mut d = decode_payload(&nv_stx_dcbor::decode(&c.payload, 4096).unwrap()).unwrap();
    d.common.verifier.0 = m.id;
    d
}

fn refused(r: Result<VerifiedDecision, DecisionError>) -> DecisionError {
    r.expect_err("must be refused")
}

/// CT-ID-03 / OD-ID-30 (a), the key trial, both halves (XO ruling, 3 November 2026: fail closed).
/// PRESERVE: exactly one of several current member keys verifies, and that member is the signer.
/// DENY: no key matches (a wrong signer, or the signer's key retired from the set); two keys match (the same key
/// listed under two members); the verifier field names another member; more than 16 keys offered.
#[test]
fn ct_id_03_key_trial_needs_exactly_one_match() {
    let a = Member::new(0xA1);
    let b = Member::new(0xB2);
    let c = Member::new(0xC3);
    let d = service_decision(&a);
    let bytes = a.sign(&d);

    let several = [b.public(), a.public(), c.public()];
    let ok = verify_decision(&bytes, &ctx(&several)).expect("one match among three");
    assert_eq!(ok.signer, a.id);
    assert_eq!(ok.decision, d);

    let wrong_signer = [b.public(), c.public()];
    let e = refused(verify_decision(&bytes, &ctx(&wrong_signer)));
    assert_eq!(e, DecisionError::UnknownSigner);
    assert_eq!(e.code(), IdCode::AdmissionMissing);
    assert_eq!(
        refused(verify_decision(&bytes, &ctx(&[]))),
        DecisionError::UnknownSigner
    );

    // The same key listed twice, under two member IDs: ambiguous, refused even though one listing is right.
    let twin = MemberKey {
        member_id: [0xEE; 16],
        public_key: a.key.public_key().as_ref(),
    };
    let ambiguous = [a.public(), b.public(), twin];
    let e = refused(verify_decision(&bytes, &ctx(&ambiguous)));
    assert_eq!(e, DecisionError::AmbiguousSigner);
    assert_eq!(e.code(), IdCode::AdmissionMissing);

    // A decision claiming member B, signed with A's key: the verifier field must be the verifying member.
    let mut claims_b = d.clone();
    claims_b.common.verifier.0 = b.id;
    let e = refused(verify_decision(&a.sign(&claims_b), &ctx(&several)));
    assert_eq!(e, DecisionError::VerifierMismatch);

    let many: Vec<MemberKey<'_>> = (0..=MAX_MEMBER_KEYS).map(|_| a.public()).collect();
    assert_eq!(
        refused(verify_decision(&bytes, &ctx(&many))),
        DecisionError::TooManyMemberKeys
    );
    // PRESERVE again after the DENYs.
    assert!(verify_decision(&bytes, &ctx(&several)).is_ok());
}

/// CT-ID-03, the consumer checks of §3.10 rule 2, each DENY beside the PRESERVE it differs from in one field, with
/// its §6.1 code.
#[test]
fn ct_id_03_consumer_checks() {
    let a = Member::new(0xA1);
    let keys = [a.public()];
    let d = service_decision(&a);
    let bytes = a.sign(&d);
    assert!(verify_decision(&bytes, &ctx(&keys)).is_ok());

    let mut other_cluster = ctx(&keys);
    other_cluster.cluster_id = [0x99; 16];
    let e = refused(verify_decision(&bytes, &other_cluster));
    assert_eq!(
        (e, e.code()),
        (
            DecisionError::TrustDomainMismatch,
            IdCode::TrustDomainMismatch
        )
    );

    let mut other_domain = ctx(&keys);
    other_domain.trust_domain = "dev-7";
    assert_eq!(
        refused(verify_decision(&bytes, &other_domain)),
        DecisionError::TrustDomainMismatch
    );

    let mut other_audience = ctx(&keys);
    other_audience.audience = "billing";
    let e = refused(verify_decision(&bytes, &other_audience));
    assert_eq!(
        (e, e.code()),
        (DecisionError::AudienceMismatch, IdCode::AudienceMismatch)
    );

    let mut at_expiry = ctx(&keys);
    at_expiry.now_ms = NOT_AFTER;
    let e = refused(verify_decision(&bytes, &at_expiry));
    assert_eq!(
        (e, e.code()),
        (DecisionError::Expired, IdCode::AdmissionExpired)
    );
    let mut before_expiry = ctx(&keys);
    before_expiry.now_ms = NOT_AFTER - 1;
    assert!(verify_decision(&bytes, &before_expiry).is_ok());

    let revoked = |id: &[u8; 16], generation: u64| *id == d.common.admission_id && generation == 7;
    let mut rv = ctx(&keys);
    rv.is_revoked = &revoked;
    let e = refused(verify_decision(&bytes, &rv));
    assert_eq!(
        (e, e.code()),
        (DecisionError::Revoked, IdCode::AdmissionRevoked)
    );

    let mut other_key = ctx(&keys);
    other_key.presented_spki_sha256 = Some(sha256(b"another-spki"));
    let e = refused(verify_decision(&bytes, &other_key));
    assert_eq!(
        (e, e.code()),
        (DecisionError::KeyHashMismatch, IdCode::KeyPossessionFailed)
    );
    let mut bare = ctx(&keys);
    bare.presented_spki_sha256 = None;
    assert_eq!(
        refused(verify_decision(&bytes, &bare)),
        DecisionError::PresentedKeyMissing
    );

    // A development decision: refused where production is required, accepted where it is not.
    let mut dev = d.clone();
    dev.common.trust_domain = "dev-7".into();
    dev.common.mode = DecisionMode::Development;
    let dev_bytes = a.sign(&dev);
    let mut dev_ctx = ctx(&keys);
    dev_ctx.trust_domain = "dev-7";
    let e = refused(verify_decision(&dev_bytes, &dev_ctx));
    assert_eq!(
        (e, e.code()),
        (
            DecisionError::DevelopmentMode,
            IdCode::DevelopmentModeForbidden
        )
    );
    dev_ctx.require_production = false;
    assert!(verify_decision(&dev_bytes, &dev_ctx).is_ok());
}

/// CT-ID-03 / INV-ID-08 (check-your-work finding): the consumer states the kind it expects. DENY: a valid,
/// correctly signed device decision (which binds no key) presented where a service decision is required, as in a
/// HELLO `admission_result`; and a service decision where a device decision is required. PRESERVE: each kind is
/// accepted where it is expected.
#[test]
fn ct_id_03_expected_kind_is_the_consumers() {
    let v = vectors();
    let ref_keys = [MemberKey {
        member_id: v.member_id,
        public_key: &v.member_pub,
    }];
    let device = &v
        .cases
        .iter()
        .find(|c| c.name == "v-device-generic-aws")
        .unwrap()
        .cose;
    let service = &v
        .cases
        .iter()
        .find(|c| c.name == "v-service-generic-tpm")
        .unwrap()
        .cose;

    let mut want_service = ctx(&ref_keys);
    want_service.expected_kind = DecisionKind::Service;
    let e = refused(verify_decision(device, &want_service));
    assert_eq!(
        (e, e.code()),
        (DecisionError::WrongKind, IdCode::AdmissionMissing)
    );
    assert!(verify_decision(service, &want_service).is_ok());

    let mut want_device = ctx(&ref_keys);
    want_device.expected_kind = DecisionKind::Device;
    assert_eq!(
        refused(verify_decision(service, &want_device)),
        DecisionError::WrongKind
    );
    assert!(verify_decision(device, &want_device).is_ok());
}

/// CT-ID-03, the object itself: size, content type, algorithm and signature integrity.
#[test]
fn ct_id_03_object_checks() {
    let a = Member::new(0xA1);
    let keys = [a.public()];
    let d = service_decision(&a);
    let bytes = a.sign(&d);

    let mut flipped = bytes.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert_eq!(
        refused(verify_decision(&flipped, &ctx(&keys))),
        DecisionError::UnknownSigner
    );

    assert_eq!(
        refused(verify_decision(&vec![0u8; 4097], &ctx(&keys))),
        DecisionError::TooLarge
    );

    let payload = encode_payload(&d).unwrap();
    let mut other_type = Sign1Header::new(CoseAlg::Es256);
    other_type.content_type = Some("application/nvstx-other+cbor;v=1".into());
    let wrong_ct = sign1(&other_type, &payload, EXTERNAL_AAD, |tbs| {
        a.key
            .sign(&SystemRandom::new(), tbs)
            .ok()
            .map(|s| s.as_ref().to_vec())
    })
    .unwrap();
    assert_eq!(
        refused(verify_decision(&wrong_ct, &ctx(&keys))),
        DecisionError::WrongContentType
    );

    let p384 = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
    let mut es384 = Sign1Header::new(CoseAlg::Es384);
    es384.content_type = Some(CONTENT_TYPE.into());
    let es384_bytes = sign1(&es384, &payload, EXTERNAL_AAD, |tbs| {
        p384.sign(&SystemRandom::new(), tbs)
            .ok()
            .map(|s| s.as_ref().to_vec())
    })
    .unwrap();
    assert_eq!(
        refused(verify_decision(&es384_bytes, &ctx(&keys))),
        DecisionError::UnsupportedAlg
    );

    // PRESERVE beside them.
    assert!(verify_decision(&bytes, &ctx(&keys)).is_ok());
}

/// S5.6-3a slice 1c, key 39 `instance_id` (nv-stx7's terms): kind 2 only, optional, exactly 16 bytes, never all zero.
/// PRESERVE: a service decision without key 39 still verifies (no instance); with it, it signs, verifies and returns it.
/// DENY, each `Malformed`: key 39 on a kind-1 device decision; a 15- or 17-byte value; an all-zero value (decoder and
/// encoder). Each negative is one key away from a reference payload that decodes in the same test.
#[test]
fn ct_id_03_key_39_instance_id() {
    let a = Member::new(0xA1);
    let keys = [a.public()];
    let instance_of = |d: &AdmissionDecision| {
        verify_decision(&a.sign(d), &ctx(&keys))
            .unwrap()
            .decision
            .service
            .unwrap()
            .instance_id
    };
    let mut d = service_decision(&a);
    assert_eq!(instance_of(&d), None);
    d.service.as_mut().unwrap().instance_id = Some([0x1D; 16]);
    assert_eq!(instance_of(&d), Some([0x1D; 16]));

    let v = vectors();
    let with_39 = |name: &str, value: Vec<u8>| {
        let c = v.cases.iter().find(|c| c.name == name).unwrap();
        let DValue::Map(mut m) = nv_stx_dcbor::decode(&c.payload, 4096).unwrap() else {
            panic!("{name}: not a map")
        };
        m.push((DValue::Uint(39), DValue::Bytes(value)));
        DValue::Map(m)
    };
    let malformed = |p: DValue| matches!(decode_payload(&p), Err(DecisionError::Malformed(_)));
    // PRESERVE beside the negatives: 16 non-zero bytes on the reference service payload
    assert_eq!(
        decode_payload(&with_39("v-service-generic-tpm", vec![0x1D; 16]))
            .unwrap()
            .service
            .unwrap()
            .instance_id,
        Some([0x1D; 16])
    );
    assert!(malformed(with_39("v-device-bf3", vec![0x1D; 16])), "kind 1");
    for bad in [vec![0x1D; 15], vec![0x1D; 17], vec![0; 16]] {
        let n = bad.len();
        assert!(
            malformed(with_39("v-service-generic-tpm", bad)),
            "{n} bytes"
        );
    }
    d.service.as_mut().unwrap().instance_id = Some([0; 16]);
    assert!(matches!(
        sign_decision(&d, |_| None),
        Err(DecisionError::Malformed(_))
    ));
}

/// The encoder holds the decoder's rules, so this crate never signs what its own verifier refuses: a DPU decision
/// with a trust root, and a production decision in a `dev-*` domain, are refused at signing.
#[test]
fn ct_id_03_encoder_refuses_what_the_decoder_refuses() {
    let a = Member::new(0xA1);
    let mut d = service_decision(&a);
    d.common.separation = Separation::Dpu;
    assert!(matches!(
        sign_decision(&d, |_| None),
        Err(DecisionError::Malformed(_))
    ));
    let mut d = service_decision(&a);
    d.common.trust_domain = "dev-7".into();
    assert!(matches!(
        sign_decision(&d, |_| None),
        Err(DecisionError::Malformed(_))
    ));
    // A signer that fails, or returns a DER signature, produces nothing.
    let d = service_decision(&a);
    assert_eq!(
        sign_decision(&d, |_| None),
        Err(DecisionError::SignerFailed)
    );
    assert_eq!(
        sign_decision(&d, |_| Some(vec![0x30; 70])),
        Err(DecisionError::SignerFailed)
    );
}
