//! CT-ID-52 (SEAM-13 §3.19.1, INV-ID-49): the `authz-assertion` signer check. Unit level, in memory.
//!
//! The PKI is issued here with rcgen directly (never the code under test), the assertions are signed with aws-lc-rs
//! over `nv_stx_dcbor::cose::sign1`, and the revocation feed is a real signed snapshot applied to a
//! [`RevocationView`]. Each DENY breaks exactly one step against the ALLOW fixture.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use nv_stx_dcbor::cose::sign1;
use nv_stx_types::id::AdmissionId;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber,
};

use super::*;
use crate::decision::MemberKey;
use crate::revocation::{RevocationEntry, RevocationFeed, Subject, sign_feed};

/// 2026-11-01T00:00:00Z.
const NOW_S: u64 = 1_793_491_200;
const NOW_MS: u64 = NOW_S * 1000;
const DAY: u64 = 86_400;
const STALENESS_MS: u64 = 300_000;
const TD: &str = "prod";

fn cluster() -> ClusterId {
    ClusterId::from_bytes([0xC1; 16]).unwrap()
}
fn kms_node() -> NodeId {
    NodeId::from_bytes([0x0A; 16]).unwrap()
}
fn storage_node() -> NodeId {
    NodeId::from_bytes([0x0B; 16]).unwrap()
}
fn lineage() -> AdmissionId {
    AdmissionId::from_bytes([0xAD; 16]).unwrap()
}

fn validity(p: &mut CertificateParams, nb: u64, na: u64) {
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    p.not_before = epoch + Duration::from_secs(nb);
    p.not_after = epoch + Duration::from_secs(na);
}

struct Ca {
    key: KeyPair,
    params: CertificateParams,
    der: Vec<u8>,
}

fn ca(name: &str) -> Ca {
    ca_valid(name, NOW_S - DAY, NOW_S + 365 * DAY)
}

/// A CA valid from `nb` to `na` (Unix seconds).
fn ca_valid(name: &str, nb: u64, na: u64) -> Ca {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::default();
    validity(&mut params, nb, na);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let der = params.self_signed(&key).unwrap().der().to_vec();
    Ca { key, params, der }
}

/// A leaf and its signing key.
struct Leaf {
    der: Vec<u8>,
    key: EcdsaKeyPair,
}

struct LeafSpec {
    td: String,
    cluster: ClusterId,
    node: NodeId,
    role: &'static str,
    lineage: bool,
    serial: u8,
    nb: u64,
    na: u64,
}

fn spec(role: &'static str, node: NodeId) -> LeafSpec {
    LeafSpec {
        td: TD.to_owned(),
        cluster: cluster(),
        node,
        role,
        lineage: true,
        serial: 0x01,
        nb: NOW_S - 300,
        na: NOW_S + DAY,
    }
}

fn leaf(issuer: &Ca, s: &LeafSpec) -> Leaf {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::default();
    validity(&mut p, s.nb, s.na);
    p.serial_number = Some(SerialNumber::from_slice(&[0x5E, s.serial]));
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "svc");
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let mut sans = vec![SanType::URI(
        format!(
            "nvstx://{}/{}/node/{}/role/{}",
            s.td, s.cluster, s.node, s.role
        )
        .try_into()
        .unwrap(),
    )];
    if s.lineage {
        sans.push(SanType::URI(
            format!("nvstx://{}/{}/admission/{}", s.td, s.cluster, lineage())
                .try_into()
                .unwrap(),
        ));
    }
    p.subject_alt_names = sans;
    let issuer = Issuer::from_params(&issuer.params, &issuer.key);
    let der = p.signed_by(&key, &issuer).unwrap().der().to_vec();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &key.serialize_der()).unwrap();
    Leaf { der, key }
}

fn sign_with(key: &EcdsaKeyPair, ct: &str, x5chain: Vec<Vec<u8>>, payload: &DValue) -> Vec<u8> {
    let mut h = Sign1Header::new(CoseAlg::Es256);
    h.content_type = Some(ct.to_owned());
    h.x5chain = x5chain;
    sign1(&h, payload, EXTERNAL_AAD, |tbs| {
        key.sign(&SystemRandom::new(), tbs)
            .ok()
            .map(|s| s.as_ref().to_vec())
    })
    .unwrap()
}

fn payload() -> DValue {
    DValue::Map(vec![(DValue::Uint(1), DValue::text("payload"))])
}

fn assertion(l: &Leaf, ca: &Ca) -> Vec<u8> {
    sign_with(
        &l.key,
        CONTENT_TYPE,
        vec![l.der.clone(), ca.der.clone()],
        &payload(),
    )
}

/// A verifier member key and a fresh snapshot with `entries`, applied to a view.
fn view(entries: Vec<Subject>, issued_at_ms: u64) -> RevocationView {
    let member = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let feed = RevocationFeed {
        cluster_id: *cluster().as_bytes(),
        trust_domain: TD.to_owned(),
        generation: 3,
        base_generation: 0,
        issued_at_ms,
        heartbeat: entries.is_empty(),
        entries: entries
            .into_iter()
            .enumerate()
            .map(|(i, subject)| RevocationEntry {
                id: [u8::try_from(i).unwrap() + 1; 16],
                subject,
                reason: 2,
                effective_generation: 3,
                effective_from_ms: issued_at_ms,
                issued_by: [0x4D; 16],
            })
            .collect(),
        trust_bundle_generation: 1,
    };
    let bytes = sign_feed(&feed, |tbs| {
        member
            .sign(&SystemRandom::new(), tbs)
            .ok()
            .map(|s| s.as_ref().to_vec())
    })
    .unwrap();
    let mut v = RevocationView::new(TD, *cluster().as_bytes());
    v.apply(
        &bytes,
        &[MemberKey {
            member_id: [0x4D; 16],
            public_key: member.public_key().as_ref(),
        }],
    )
    .unwrap();
    v
}

struct Fx {
    ca: Ca,
    cas: Vec<CertificateDer<'static>>,
    feed: RevocationView,
}

impl Fx {
    fn new() -> Self {
        let ca = ca("svc issuing CA");
        let cas = vec![CertificateDer::from(ca.der.clone())];
        Fx {
            ca,
            cas,
            feed: view(vec![], NOW_MS - 1_000),
        }
    }

    fn env(&self) -> SignerEnv<'_> {
        SignerEnv {
            now_ms: Some(NOW_MS),
            svc_issuing_cas: &self.cas,
            trust_domain: TD,
            cluster: cluster(),
            own_node: kms_node(),
            feed: Some(&self.feed),
            max_feed_staleness_ms: STALENESS_MS,
        }
    }

    fn storage(&self) -> Leaf {
        leaf(&self.ca, &spec("storage", storage_node()))
    }
}

fn refusal(r: Result<VerifiedAssertion, SignerRefusal>) -> SignerRefusal {
    r.expect_err("refused")
}

/// The refusal for `b` at cluster authority (op 0x0225's).
fn refused(b: &[u8], env: &SignerEnv<'_>) -> SignerRefusal {
    refusal(verify_authz_assertion(b, env, SignerAuthority::Cluster))
}

#[test]
fn ct_id_52_allow_a_storage_leaf_at_cluster_authority_and_this_cards_agent_at_node_authority() {
    let fx = Fx::new();
    let s = fx.storage();
    let v = verify_authz_assertion(&assertion(&s, &fx.ca), &fx.env(), SignerAuthority::Cluster)
        .unwrap();
    assert_eq!(v.signer().role(), ServiceRole::Storage);
    assert_eq!(v.payload(), &payload());
    let a = leaf(&fx.ca, &spec("agent", kms_node()));
    let v =
        verify_authz_assertion(&assertion(&a, &fx.ca), &fx.env(), SignerAuthority::Node).unwrap();
    assert_eq!(v.signer().node(), kms_node());
}

#[test]
fn ct_id_52_deny_untrusted_time_before_anything_else() {
    let fx = Fx::new();
    let env = SignerEnv {
        now_ms: None,
        ..fx.env()
    };
    assert_eq!(
        refused(&assertion(&fx.storage(), &fx.ca), &env),
        SignerRefusal::TimeUntrusted
    );
    // even for bytes that do not parse
    assert_eq!(refused(b"\x00", &env), SignerRefusal::TimeUntrusted);
    assert_eq!(
        SignerRefusal::TimeUntrusted.code(),
        Some("AUZ_TIME_UNTRUSTED")
    );
}

#[test]
fn ct_id_52_deny_a_chain_outside_the_current_svc_issuing_cas() {
    let fx = Fx::new();
    let foreign = ca("meta or retired CA");
    let l = leaf(&foreign, &spec("storage", storage_node()));
    let chain = SignerRefusal::Id(IdCode::CertChainInvalid);
    // a foreign CA named in x5chain
    assert_eq!(refused(&assertion(&l, &foreign), &fx.env()), chain);
    // a foreign leaf presented with the bundle's CA
    assert_eq!(refused(&assertion(&l, &fx.ca), &fx.env()), chain);
    // x5chain with the leaf only, or with an extra certificate
    let s = fx.storage();
    for x5 in [
        vec![s.der.clone(), fx.ca.der.clone(), fx.ca.der.clone()],
        vec![s.der.clone(), vec![0x30, 0x00]],
    ] {
        let b = sign_with(&s.key, CONTENT_TYPE, x5, &payload());
        assert_eq!(refused(&b, &fx.env()), chain);
    }
    // a one-certificate x5chain is encoded as a bare bstr: still not [leaf, CA]
    let b = sign_with(&s.key, CONTENT_TYPE, vec![s.der.clone()], &payload());
    assert_eq!(refused(&b, &fx.env()), chain);
    assert_eq!(chain.code(), Some("ID_CERT_CHAIN_INVALID"));
}

#[test]
fn ct_id_52_deny_an_expired_or_not_yet_valid_leaf() {
    let fx = Fx::new();
    // expired: ID_CERT_EXPIRED; not yet valid (this clock behind): ID_TIME_UNTRUSTED (XO ruling, 14 November 2026)
    for (nb, na, want) in [
        (NOW_S - 2 * DAY, NOW_S - 1, IdCode::CertExpired),
        (NOW_S + 60, NOW_S + DAY, IdCode::TimeUntrusted),
    ] {
        let l = leaf(
            &fx.ca,
            &LeafSpec {
                nb,
                na,
                ..spec("storage", storage_node())
            },
        );
        assert_eq!(
            refused(&assertion(&l, &fx.ca), &fx.env()),
            SignerRefusal::Id(want)
        );
    }
}

#[test]
fn ct_id_52_deny_another_trust_domain_or_cluster() {
    let fx = Fx::new();
    // a dev-* leaf at a prod authority (INV-ID-17)
    let dev = leaf(
        &fx.ca,
        &LeafSpec {
            td: "dev-0123456789abcdef".to_owned(),
            ..spec("storage", storage_node())
        },
    );
    let other_cluster = leaf(
        &fx.ca,
        &LeafSpec {
            cluster: ClusterId::from_bytes([0xC2; 16]).unwrap(),
            ..spec("storage", storage_node())
        },
    );
    for l in [dev, other_cluster] {
        assert_eq!(
            refused(&assertion(&l, &fx.ca), &fx.env()),
            SignerRefusal::Id(IdCode::TrustDomainMismatch)
        );
    }
}

#[test]
fn ct_id_52_deny_every_signer_but_this_cards_agent_and_a_storage_leaf() {
    let fx = Fx::new();
    let role = SignerRefusal::Id(IdCode::RoleMismatch);
    let check = |l: &Leaf, a: SignerAuthority| {
        refusal(verify_authz_assertion(&assertion(l, &fx.ca), &fx.env(), a))
    };
    // an agent leaf at cluster authority, even this card's
    let own_agent = leaf(&fx.ca, &spec("agent", kms_node()));
    assert_eq!(check(&own_agent, SignerAuthority::Cluster), role);
    // another card's agent at node authority
    let other_agent = leaf(&fx.ca, &spec("agent", storage_node()));
    assert_eq!(check(&other_agent, SignerAuthority::Node), role);
    // a storage leaf at node authority
    assert_eq!(check(&fx.storage(), SignerAuthority::Node), role);
    // every other role and a qualified storage leaf, at both authorities
    for r in [
        "lb",
        "kms",
        "verifier",
        "frontend",
        "plugin-worker/q/cp-023",
        "storage/q/cp-019",
    ] {
        let l = leaf(&fx.ca, &spec(r, kms_node()));
        assert_eq!(check(&l, SignerAuthority::Cluster), role, "{r}");
        assert_eq!(check(&l, SignerAuthority::Node), role, "{r}");
    }
}

#[test]
fn ct_id_52_deny_a_revoked_serial_node_or_lineage() {
    let base = Fx::new();
    let s = base.storage();
    let b = assertion(&s, &base.ca);
    let revoked = SignerRefusal::Id(IdCode::AdmissionRevoked);
    for subject in [
        Subject::Certificate {
            serial: vec![0x5E, 0x01],
        },
        Subject::Node {
            node_id: *storage_node().as_bytes(),
            below_key_epoch: None,
        },
        // a key-epoch bound cannot be compared without the decision: fail closed
        Subject::Node {
            node_id: *storage_node().as_bytes(),
            below_key_epoch: Some(2),
        },
        Subject::DeviceDecision {
            admission_id: *lineage().as_bytes(),
            below_generation: 4,
        },
    ] {
        let feed = view(vec![subject.clone()], NOW_MS - 1_000);
        let env = SignerEnv {
            feed: Some(&feed),
            ..base.env()
        };
        assert_eq!(refused(&b, &env), revoked, "{subject:?}");
    }
    // PRESERVE: entries for another serial, node and lineage, and a Service entry (not a §3.19.1 subject)
    let feed = view(
        vec![
            Subject::Certificate {
                serial: vec![0x5E, 0x02],
            },
            Subject::Node {
                node_id: *kms_node().as_bytes(),
                below_key_epoch: None,
            },
            Subject::DeviceDecision {
                admission_id: [0xAE; 16],
                below_generation: 4,
            },
            Subject::Service {
                node_id: *storage_node().as_bytes(),
                role: 3,
                qualifier: None,
                below_generation: 1,
            },
        ],
        NOW_MS - 1_000,
    );
    let env = SignerEnv {
        feed: Some(&feed),
        ..base.env()
    };
    assert!(verify_authz_assertion(&b, &env, SignerAuthority::Cluster).is_ok());
}

#[test]
fn ct_id_52_deny_a_stale_feed_and_no_feed() {
    let fx = Fx::new();
    let b = assertion(&fx.storage(), &fx.ca);
    let stale = SignerRefusal::Id(IdCode::RevocationFeedStale);
    // a feed older than max_staleness
    let old = view(vec![], NOW_MS - STALENESS_MS - 1);
    let env = SignerEnv {
        feed: Some(&old),
        ..fx.env()
    };
    assert_eq!(refused(&b, &env), stale);
    // PRESERVE: exactly max_staleness old is current
    let edge = view(vec![], NOW_MS - STALENESS_MS);
    let env = SignerEnv {
        feed: Some(&edge),
        ..fx.env()
    };
    assert!(verify_authz_assertion(&b, &env, SignerAuthority::Cluster).is_ok());
    // a view that holds no snapshot, and no feed configured at all
    let empty = RevocationView::new(TD, *cluster().as_bytes());
    let env = SignerEnv {
        feed: Some(&empty),
        ..fx.env()
    };
    assert_eq!(refused(&b, &env), stale);
    let env = SignerEnv {
        feed: None,
        ..fx.env()
    };
    assert_eq!(refused(&b, &env), stale);
}

#[test]
fn ct_id_52_deny_a_bad_signature_a_wrong_key_and_an_unreadable_object() {
    let fx = Fx::new();
    let s = fx.storage();
    let pop = SignerRefusal::Id(IdCode::KeyPossessionFailed);
    // a flipped signature byte (the signature is the object's last 64 bytes)
    let mut b = assertion(&s, &fx.ca);
    let n = b.len();
    b[n - 1] ^= 0x01;
    assert_eq!(refused(&b, &fx.env()), pop);
    // signed by another key under the real leaf's chain
    let other = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let b = sign_with(
        &other,
        CONTENT_TYPE,
        vec![s.der.clone(), fx.ca.der.clone()],
        &payload(),
    );
    assert_eq!(refused(&b, &fx.env()), pop);
    // another content type (a decision or a feed message signed by the same key) and garbage
    let b = sign_with(
        &s.key,
        "application/nvstx-admission+cbor;v=1",
        vec![s.der.clone(), fx.ca.der.clone()],
        &payload(),
    );
    assert_eq!(refused(&b, &fx.env()), pop);
    for junk in [&b""[..], b"\x84\x40\xa0\x40\x40", b"not cbor"] {
        assert_eq!(refused(junk, &fx.env()), pop);
    }
    assert_eq!(pop.code(), Some("ID_KEY_POSSESSION_FAILED"));
}

#[test]
fn ct_id_52_deny_an_assertion_that_outlives_its_leaf() {
    let fx = Fx::new();
    let l = leaf(
        &fx.ca,
        &LeafSpec {
            na: NOW_S + 30,
            ..spec("storage", storage_node())
        },
    );
    let v = verify_authz_assertion(&assertion(&l, &fx.ca), &fx.env(), SignerAuthority::Cluster)
        .unwrap();
    // PRESERVE: an expiry at the leaf's notAfter
    assert_eq!(v.check_lifetime(&fx.env(), (NOW_S + 30) * 1000), Ok(()));
    // DENY: one millisecond past it
    assert_eq!(
        v.check_lifetime(&fx.env(), (NOW_S + 30) * 1000 + 1),
        Err(SignerRefusal::Id(IdCode::CertExpired))
    );
    assert_eq!(v.not_after_ms(), (NOW_S + 30) * 1000);
}

/// A fixture whose only svc issuing CA is valid from `nb` to `na`.
fn fx_with_ca(nb: u64, na: u64) -> Fx {
    let ca = ca_valid("svc issuing CA", nb, na);
    let cas = vec![CertificateDer::from(ca.der.clone())];
    Fx {
        ca,
        cas,
        feed: view(vec![], NOW_MS - 1_000),
    }
}

#[test]
fn ct_id_52_deny_an_expired_or_not_yet_valid_issuing_ca_still_in_the_bundle() {
    let expired = SignerRefusal::Id(IdCode::CertExpired);
    // DENY: the CA expired a second ago (the leaf itself is inside its own window)
    let fx = fx_with_ca(NOW_S - 365 * DAY, NOW_S - 1);
    let b = assertion(&fx.storage(), &fx.ca);
    assert_eq!(refused(&b, &fx.env()), expired);
    // DENY: the CA is valid only from a minute from now: this clock is behind, ID_TIME_UNTRUSTED (XO ruling, 14
    // November 2026)
    let fx = fx_with_ca(NOW_S + 60, NOW_S + 365 * DAY);
    let b = assertion(&fx.storage(), &fx.ca);
    assert_eq!(
        refused(&b, &fx.env()),
        SignerRefusal::Id(IdCode::TimeUntrusted)
    );
    // PRESERVE: the CA's window edges are inclusive, as webpki's are for the leaf
    for (nb, na) in [(NOW_S, NOW_S + 365 * DAY), (NOW_S - DAY, NOW_S)] {
        let fx = fx_with_ca(nb, na);
        assert!(
            verify_authz_assertion(
                &assertion(&fx.storage(), &fx.ca),
                &fx.env(),
                SignerAuthority::Cluster
            )
            .is_ok()
        );
    }
}

#[test]
fn ct_id_52_deny_an_assertion_that_outlives_its_issuing_ca() {
    // the CA ends 30 s from now, the leaf a day from now
    let fx = fx_with_ca(NOW_S - DAY, NOW_S + 30);
    let v = verify_authz_assertion(
        &assertion(&fx.storage(), &fx.ca),
        &fx.env(),
        SignerAuthority::Cluster,
    )
    .unwrap();
    assert_eq!(v.not_after_ms(), (NOW_S + 30) * 1000);
    // PRESERVE: an expiry at the CA's notAfter
    assert_eq!(v.check_lifetime(&fx.env(), (NOW_S + 30) * 1000), Ok(()));
    // DENY: one millisecond past it
    assert_eq!(
        v.check_lifetime(&fx.env(), (NOW_S + 30) * 1000 + 1),
        Err(SignerRefusal::Id(IdCode::CertExpired))
    );
}

/// (S4.10b2-1, nv-stx7's SEAM-14 Q2 (a)) ALLOW: storage's own relayed assertion yields its payload. DENY: a flipped
/// signature byte, another key under the own leaf's chain, another storage leaf of the same CA (its own valid
/// signature), another content type, a chain of one, and an unreadable object.
#[test]
fn s410b2_own_assertion_verifies_only_under_the_own_leaf() {
    let fx = Fx::new();
    let own = fx.storage();
    let b = assertion(&own, &fx.ca);
    assert_eq!(verify_own_authz_assertion(&b, &own.der), Ok(payload()));
    let pop = SignerRefusal::Id(IdCode::KeyPossessionFailed);
    let chain = SignerRefusal::Id(IdCode::CertChainInvalid);
    let mut flipped = b.clone();
    let n = flipped.len();
    flipped[n - 1] ^= 0x01;
    assert_eq!(verify_own_authz_assertion(&flipped, &own.der), Err(pop));
    let other_key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let forged = sign_with(
        &other_key,
        CONTENT_TYPE,
        vec![own.der.clone(), fx.ca.der.clone()],
        &payload(),
    );
    assert_eq!(verify_own_authz_assertion(&forged, &own.der), Err(pop));
    // another storage leaf of the same CA: valid for the KMS, never storage's own
    let peer = fx.storage();
    let theirs = assertion(&peer, &fx.ca);
    assert!(verify_authz_assertion(&theirs, &fx.env(), SignerAuthority::Cluster).is_ok());
    assert_eq!(verify_own_authz_assertion(&theirs, &own.der), Err(chain));
    let ct = sign_with(
        &own.key,
        "application/nvstx-admission+cbor;v=1",
        vec![own.der.clone(), fx.ca.der.clone()],
        &payload(),
    );
    assert_eq!(verify_own_authz_assertion(&ct, &own.der), Err(pop));
    let one = sign_with(&own.key, CONTENT_TYPE, vec![own.der.clone()], &payload());
    assert_eq!(verify_own_authz_assertion(&one, &own.der), Err(chain));
    for junk in [&b""[..], b"\x84\x40\xa0\x40\x40", b"not cbor"] {
        assert_eq!(verify_own_authz_assertion(junk, &own.der), Err(pop));
    }
}
