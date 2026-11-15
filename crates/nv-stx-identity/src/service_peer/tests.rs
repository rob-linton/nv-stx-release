//! Service-peer admission (SEAM-13 §3.15 checks 1-7, §3.16 rule 3): one ALLOW and the DENY cases of the module table,
//! unit level, plus an in-memory rustls `tls.service` handshake end to end. The PKI is issued here with rcgen directly
//! (never `cert::bed_pki`, which stays behind its dev-only feature), decisions with the raw fixture signer and feeds
//! with the crate's feed signer, so neither the issuer nor the signer is the code under test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber,
};
use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, TrustAnchor};
use rustls::{ClientConfig, ClientConnection};

use super::*;
use crate::cert::verify_chain_to_bundle;
use crate::decision::{
    AdmissionDecision, DecisionCommon, DecisionMode, NamespaceScope, Separation, ServiceScope,
    ServiceTerms, sign_decision,
};
use crate::names::{PROD_TRUST_DOMAIN, role_token};
use crate::revocation::{REASON_SUPERSEDED, RevocationEntry, RevocationFeed, sign_feed};
use crate::tls::verifier_api::verifier_api_crypto_provider;

const TD: &str = "dev-0123456789abcdef";
/// 2026-11-01T00:00:00Z.
const NOW_S: u64 = 1_793_491_200;
const DAY: u64 = 86_400;
const HOUR_MS: u64 = 3_600_000;
const CP020: &str = "cp-020";
const ADM: [u8; 16] = [0xAD; 16];
static ALPN: [&[u8]; 1] = [b"nvtel-ckpt/1"];

fn cluster() -> ClusterId {
    ClusterId::from_bytes([0x11; 16]).unwrap()
}

fn node(tag: u8) -> NodeId {
    NodeId::from_bytes([tag; 16]).unwrap()
}

fn svc_uri(td: &str, node: NodeId, role: ServiceRole, q: Option<&str>) -> String {
    let q = q.map(|q| format!("/q/{q}")).unwrap_or_default();
    format!(
        "nvstx://{td}/{}/node/{}/role/{}{q}",
        cluster().to_text(),
        node.to_text(),
        role_token(role)
    )
}

fn adm_uri(td: &str, adm: [u8; 16]) -> String {
    format!(
        "nvstx://{td}/{}/admission/{}",
        cluster().to_text(),
        AdmissionId::from_bytes(adm).unwrap().to_text()
    )
}

fn validity(p: &mut CertificateParams, nb: u64, na: u64) {
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    p.not_before = epoch + Duration::from_secs(nb);
    p.not_after = epoch + Duration::from_secs(na);
}

/// An issuing CA (self-signed, pathLen 0).
struct Ca {
    key: KeyPair,
    params: CertificateParams,
    der: CertificateDer<'static>,
}

impl Ca {
    fn new(name: &str, now_s: u64) -> Self {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        validity(&mut params, now_s - DAY, now_s + 30 * DAY);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name);
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        params.key_identifier_method = KeyIdMethod::Sha256;
        let der = params.self_signed(&key).unwrap().der().clone();
        Ca { key, params, der }
    }

    /// A §3.12 `svc` leaf (serverAuth + clientAuth) with `uris` as its SAN URIs and serial `[serial; 16]`.
    fn issue(&self, uris: &[String], nb: u64, na: u64, serial: u8) -> Leaf {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::default();
        validity(&mut p, nb, na);
        p.serial_number = Some(SerialNumber::from_slice(&[serial; 16]));
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "peer");
        p.distinguished_name = dn;
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        p.use_authority_key_identifier_extension = true;
        p.key_identifier_method = KeyIdMethod::Sha256;
        p.subject_alt_names = uris
            .iter()
            .map(|u| SanType::URI(u.clone().try_into().unwrap()))
            .collect();
        let issuer = Issuer::from_params(&self.params, &self.key);
        let der = p.signed_by(&key, &issuer).unwrap().der().clone();
        Leaf {
            der,
            key: key.serialize_der(),
            serial: vec![serial; 16],
        }
    }

    /// The collector's leaf `plugin-worker/q/cp-020` on node 0x5A with lineage [`ADM`], valid around `now_s`.
    fn collector(&self, td: &str, now_s: u64, serial: u8) -> Leaf {
        self.issue(
            &[
                svc_uri(td, node(0x5A), ServiceRole::PluginWorker, Some(CP020)),
                adm_uri(td, ADM),
            ],
            now_s - 300,
            now_s + DAY,
            serial,
        )
    }
}

struct Leaf {
    der: CertificateDer<'static>,
    key: Vec<u8>,
    serial: Vec<u8>,
}

impl Leaf {
    fn chain(&self) -> Vec<CertificateDer<'static>> {
        vec![self.der.clone()]
    }

    fn spki(&self) -> [u8; 32] {
        leaf_spki_sha256(self.der.as_ref()).unwrap()
    }

    fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone()))
    }
}

/// An admission-signer member.
struct Member {
    id: [u8; 16],
    pair: EcdsaKeyPair,
}

impl Member {
    fn new(tag: u8) -> Self {
        Member {
            id: [tag; 16],
            pair: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
        }
    }

    fn key(&self) -> MemberKey<'_> {
        MemberKey {
            member_id: self.id,
            public_key: self.pair.public_key().as_ref(),
        }
    }

    fn sign_raw(&self, tbs: &[u8]) -> Option<Vec<u8>> {
        self.pair
            .sign(&SystemRandom::new(), tbs)
            .ok()
            .map(|s| s.as_ref().to_vec())
    }

    fn sign(&self, d: &AdmissionDecision) -> Vec<u8> {
        sign_decision(d, |tbs| self.sign_raw(tbs)).unwrap()
    }

    /// A verified snapshot view of the peer's cluster at generation 10, issued at `issued_at_ms`, holding `entries`.
    fn view(&self, td: &str, issued_at_ms: u64, entries: Vec<Subject>) -> RevocationView {
        self.view_of(td, cluster(), issued_at_ms, entries)
    }

    /// [`Member::view`] for a feed naming `feed_cluster`.
    fn view_of(
        &self,
        td: &str,
        feed_cluster: ClusterId,
        issued_at_ms: u64,
        entries: Vec<Subject>,
    ) -> RevocationView {
        let f = RevocationFeed {
            cluster_id: *feed_cluster.as_bytes(),
            trust_domain: td.to_owned(),
            generation: 10,
            base_generation: 0,
            issued_at_ms,
            heartbeat: entries.is_empty(),
            entries: entries
                .into_iter()
                .enumerate()
                .map(|(i, subject)| RevocationEntry {
                    id: [u8::try_from(i).unwrap() + 1; 16],
                    subject,
                    reason: REASON_SUPERSEDED,
                    effective_generation: 10,
                    effective_from_ms: issued_at_ms,
                    issued_by: self.id,
                })
                .collect(),
            trust_bundle_generation: 1,
        };
        let bytes = sign_feed(&f, |tbs| self.sign_raw(tbs)).unwrap();
        let mut v = RevocationView::new(td, *feed_cluster.as_bytes());
        assert_eq!(v.apply(&bytes, &[self.key()]), Ok(10));
        v
    }
}

/// The service decision for `leaf` as the collector: node 0x5A, `plugin-worker/q/cp-020`, lineage [`ADM`].
fn decision(td: &str, spki: [u8; 32], signer: &Member, now_ms: u64) -> AdmissionDecision {
    AdmissionDecision {
        common: DecisionCommon {
            admission_id: ADM,
            generation: 7,
            trust_domain: td.to_owned(),
            cluster_id: *cluster().as_bytes(),
            node_id: [0x5A; 16],
            key_epoch: 1,
            hardware_class: "fixture".to_owned(),
            evidence_digest: [0; 32],
            challenge_id: [0x0C; 16],
            claims: Vec::new(),
            policy: ([0x0D; 16], 1),
            reference_set: ([0x0E; 16], 1),
            collateral_generation: 1,
            verifier: (signer.id, "fixture".to_owned()),
            issued_at_ms: now_ms - 1_000,
            not_after_ms: now_ms + HOUR_MS,
            audience: vec![PEER_AUDIENCE.to_owned()],
            mode: if td == PROD_TRUST_DOMAIN {
                DecisionMode::Production
            } else {
                DecisionMode::Development
            },
            extensions: Vec::new(),
            separation: Separation::Host,
            trust_root: None,
        },
        service: Some(ServiceTerms {
            device_decision: ([0xDD; 16], 1),
            role: u64::from(ServiceRole::PluginWorker.code()),
            qualifier: Some(CP020.to_owned()),
            service_key_spki_sha256: spki,
            cert_serial: Vec::new(),
            software: Vec::new(),
            scope: ServiceScope {
                pools: Vec::new(),
                namespaces: NamespaceScope::Pool,
                scope_generation: 1,
            },
            config_generation: 1,
            development_epoch: 1,
            instance_id: None,
        }),
    }
}

fn policy(td: &str, anchors: &[&Ca], m: &Member) -> ServicePeerPolicy {
    policy_with_feed(td, cluster(), anchors, m)
}

/// [`policy`] whose revocation feed names `feed_cluster` (the peer's cluster stays [`cluster`]).
fn policy_with_feed(
    td: &str,
    feed_cluster: ClusterId,
    anchors: &[&Ca],
    m: &Member,
) -> ServicePeerPolicy {
    ServicePeerPolicy::new(
        td,
        cluster(),
        feed_cluster,
        anchors.iter().map(|a| a.der.clone()).collect(),
        &[m.key()],
        vec![(ServiceRole::PluginWorker, Some(CP020.to_owned()))],
        DEFAULT_MAX_STALENESS_MS,
    )
    .unwrap()
}

/// One acceptor's world: its CA and signer, a collector leaf with its decision, a fresh empty feed, the policy.
struct Bed {
    now_ms: u64,
    ca: Ca,
    member: Member,
    leaf: Leaf,
    decision: AdmissionDecision,
    view: RevocationView,
    policy: ServicePeerPolicy,
}

impl Bed {
    fn new(td: &str, now_s: u64) -> Self {
        let now_ms = now_s * 1000;
        let ca = Ca::new("svc-ca", now_s);
        let member = Member::new(0x4D);
        let leaf = ca.collector(td, now_s, 0x21);
        let decision = decision(td, leaf.spki(), &member, now_ms);
        let view = member.view(td, now_ms - 1_000, Vec::new());
        let policy = policy(td, &[&ca], &member);
        Bed {
            now_ms,
            ca,
            member,
            leaf,
            decision,
            view,
            policy,
        }
    }

    fn check(&self, leaf: &Leaf, d: &AdmissionDecision) -> Result<AdmittedService, IdCode> {
        verify_service_peer(
            &leaf.chain(),
            &self.member.sign(d),
            self.now_ms,
            &self.view,
            &self.policy,
        )
    }

    fn admit(&self) -> Result<AdmittedService, IdCode> {
        self.check(&self.leaf, &self.decision)
    }
}

// ---- ALLOW

// SEAM-13 INV-ID-08: a leaf of an accepted role with its own decision, under a fresh feed, is admitted
#[test]
fn an_attested_collector_with_its_decision_and_a_fresh_feed_is_admitted() {
    let b = Bed::new(TD, NOW_S);
    let a = b.admit().unwrap();
    assert_eq!(a.node_id(), node(0x5A));
    assert_eq!(a.role(), ServiceRole::PluginWorker);
    assert_eq!(a.qualifier(), Some(CP020));
    assert_eq!(a.admission_id().as_bytes(), &ADM);
    assert_eq!(
        (a.generation(), a.feed_generation(), a.not_after_ms()),
        (7, 10, b.now_ms + HOUR_MS)
    );
}

// ---- DENY: the handshake-time checks (1-4)

// SEAM-13 INV-ID-31: check 1, a chain to a CA outside the bundle (an unattested peer) is refused
#[test]
fn an_unattested_leaf_from_another_ca_is_refused() {
    let b = Bed::new(TD, NOW_S);
    let rogue = Ca::new("rogue-ca", NOW_S).collector(TD, NOW_S, 0x22);
    let d = decision(TD, rogue.spki(), &b.member, b.now_ms);
    assert_eq!(b.check(&rogue, &d), Err(IdCode::CertChainInvalid));
    // PRESERVE: the same decision shape for the bundle's own leaf
    assert!(b.admit().is_ok());
}

// SEAM-13 INV-ID-31: check 2, a leaf outside its validity at trusted time is refused
#[test]
fn an_expired_or_not_yet_valid_leaf_is_refused() {
    let b = Bed::new(TD, NOW_S);
    let uris = [
        svc_uri(TD, node(0x5A), ServiceRole::PluginWorker, Some(CP020)),
        adm_uri(TD, ADM),
    ];
    // expired: ID_CERT_EXPIRED; not yet valid (this clock behind): ID_TIME_UNTRUSTED (XO ruling, 14 November 2026)
    for (nb, na, want) in [
        (NOW_S - 2 * DAY, NOW_S - DAY, IdCode::CertExpired),
        (NOW_S + 600, NOW_S + DAY, IdCode::TimeUntrusted),
    ] {
        let leaf = b.ca.issue(&uris, nb, na, 0x23);
        let d = decision(TD, leaf.spki(), &b.member, b.now_ms);
        assert_eq!(b.check(&leaf, &d), Err(want));
    }
}

// SEAM-13 INV-ID-31: check 4, only the accepted (role, qualifier) pair: another qualifier, no qualifier and another
// role are refused, each with a decision that names exactly that leaf
#[test]
fn a_role_or_qualifier_that_is_not_accepted_is_refused() {
    let b = Bed::new(TD, NOW_S);
    for (role, q) in [
        (ServiceRole::PluginWorker, Some("cp-006")),
        (ServiceRole::PluginWorker, None),
        (ServiceRole::Lb, None),
    ] {
        let leaf = b.ca.issue(
            &[svc_uri(TD, node(0x5A), role, q), adm_uri(TD, ADM)],
            NOW_S - 300,
            NOW_S + DAY,
            0x24,
        );
        let mut d = decision(TD, leaf.spki(), &b.member, b.now_ms);
        let s = d.service.as_mut().unwrap();
        s.role = u64::from(role.code());
        s.qualifier = q.map(str::to_owned);
        assert_eq!(
            b.check(&leaf, &d),
            Err(IdCode::RoleMismatch),
            "{role:?} {q:?}"
        );
    }
}

// SEAM-13 INV-ID-37: a leaf without its admission URI is not a §3.12 svc leaf
#[test]
fn a_leaf_without_san_uri_2_is_refused() {
    let b = Bed::new(TD, NOW_S);
    let leaf = b.ca.issue(
        &[svc_uri(
            TD,
            node(0x5A),
            ServiceRole::PluginWorker,
            Some(CP020),
        )],
        NOW_S - 300,
        NOW_S + DAY,
        0x25,
    );
    let d = decision(TD, leaf.spki(), &b.member, b.now_ms);
    assert_eq!(b.check(&leaf, &d), Err(IdCode::CertChainInvalid));
}

// SEAM-13 INV-ID-17: the bed or test issuer's anchor never admits under production. A bed leaf with an otherwise valid
// decision is refused by a `prod` policy whose bundle holds only the production CA (check 1), and even if the bed anchor
// were wrongly in that bundle, by its `dev-*` domain (check 3); a production leaf with a development decision is refused
// at check 7; PRESERVE: a production leaf with a production decision is admitted
#[test]
fn a_bed_issued_leaf_is_refused_under_the_production_policy() {
    let bed = Bed::new(TD, NOW_S);
    let prod_ca = Ca::new("prod-svc-ca", NOW_S);
    let prod = policy(PROD_TRUST_DOMAIN, &[&prod_ca], &bed.member);
    let prod_view = bed
        .member
        .view(PROD_TRUST_DOMAIN, bed.now_ms - 1_000, Vec::new());
    let run = |leaf: &Leaf, d: &AdmissionDecision, p: &ServicePeerPolicy| {
        verify_service_peer(
            &leaf.chain(),
            &bed.member.sign(d),
            bed.now_ms,
            &prod_view,
            p,
        )
    };
    assert!(prod.requires_production());
    // the bed's own leaf and decision, which its dev policy admits
    assert!(bed.admit().is_ok());
    assert_eq!(
        run(&bed.leaf, &bed.decision, &prod),
        Err(IdCode::CertChainInvalid)
    );
    let misconfigured = policy(PROD_TRUST_DOMAIN, &[&prod_ca, &bed.ca], &bed.member);
    assert_eq!(
        run(&bed.leaf, &bed.decision, &misconfigured),
        Err(IdCode::TrustDomainMismatch)
    );
    let prod_leaf = prod_ca.collector(PROD_TRUST_DOMAIN, NOW_S, 0x26);
    let mut dev_decision = decision(PROD_TRUST_DOMAIN, prod_leaf.spki(), &bed.member, bed.now_ms);
    dev_decision.common.mode = DecisionMode::Development;
    assert_eq!(
        run(&prod_leaf, &dev_decision, &prod),
        Err(IdCode::DevelopmentModeForbidden)
    );
    let prod_decision = decision(PROD_TRUST_DOMAIN, prod_leaf.spki(), &bed.member, bed.now_ms);
    assert_eq!(
        run(&prod_leaf, &prod_decision, &prod).map(|a| a.node_id()),
        Ok(node(0x5A))
    );
}

// ---- DENY: the feed (§3.16 rule 3, fail closed)

// SEAM-13 INV-ID-10: no snapshot, a stale feed or another cluster's feed refuses the admission
#[test]
fn an_absent_stale_or_foreign_feed_is_refused() {
    let mut b = Bed::new(TD, NOW_S);
    b.view = RevocationView::new(TD, *cluster().as_bytes());
    assert_eq!(b.admit(), Err(IdCode::RevocationFeedStale), "no snapshot");
    b.view = b
        .member
        .view(TD, b.now_ms - DEFAULT_MAX_STALENESS_MS - 1, Vec::new());
    assert_eq!(b.admit(), Err(IdCode::RevocationFeedStale), "stale");
    // PRESERVE: exactly at the bound it is fresh
    b.view = b
        .member
        .view(TD, b.now_ms - DEFAULT_MAX_STALENESS_MS, Vec::new());
    assert!(b.admit().is_ok());
    let mut foreign = RevocationView::new(TD, [0x22; 16]);
    let f = RevocationFeed {
        cluster_id: [0x22; 16],
        trust_domain: TD.to_owned(),
        generation: 3,
        base_generation: 0,
        issued_at_ms: b.now_ms,
        heartbeat: true,
        entries: Vec::new(),
        trust_bundle_generation: 1,
    };
    foreign
        .apply(
            &sign_feed(&f, |t| b.member.sign_raw(t)).unwrap(),
            &[b.member.key()],
        )
        .unwrap();
    b.view = foreign;
    assert_eq!(
        b.admit(),
        Err(IdCode::RevocationFeedStale),
        "another cluster"
    );
}

/// The verifier's cluster, which its feed names: not the peer's ([`cluster`]).
fn verifier_cluster() -> ClusterId {
    ClusterId::from_bytes([0x33; 16]).unwrap()
}

// SEAM-13 INV-ID-10: ALLOW: a feed naming the verifier's cluster, which the policy configures as its feed cluster, admits
// a peer of another cluster (the development verifier on another card); its entries still apply (PRESERVE of the
// revocation through such a feed); the leaf and decision are still judged against the peer's cluster
#[test]
fn a_feed_of_the_configured_feed_cluster_admits_a_peer_of_another_cluster() {
    let mut b = Bed::new(TD, NOW_S);
    assert_ne!(verifier_cluster(), cluster());
    b.policy = policy_with_feed(TD, verifier_cluster(), &[&b.ca], &b.member);
    assert_eq!(b.policy.feed_cluster_id(), verifier_cluster());
    assert_eq!(b.policy.cluster_id(), cluster());
    b.view = b
        .member
        .view_of(TD, verifier_cluster(), b.now_ms - 1_000, Vec::new());
    let a = b.admit().expect("the configured feed cluster admits");
    assert_eq!((a.node_id(), a.qualifier()), (node(0x5A), Some(CP020)));
    // the same feed's entries revoke as before
    b.view = b.member.view_of(
        TD,
        verifier_cluster(),
        b.now_ms - 1_000,
        vec![Subject::Certificate {
            serial: b.leaf.serial.clone(),
        }],
    );
    assert_eq!(b.admit(), Err(IdCode::AdmissionRevoked));
    // DENY: under that policy, a feed of the peer's own cluster is not the configured feed
    b.view = b.member.view(TD, b.now_ms - 1_000, Vec::new());
    assert_eq!(b.admit(), Err(IdCode::RevocationFeedStale));
}

// SEAM-13 INV-ID-10: DENY: a feed of a third cluster, neither the peer's nor the configured feed cluster, is refused
// as stale; PRESERVE: the configured one admits
#[test]
fn a_feed_of_a_third_cluster_is_refused() {
    let mut b = Bed::new(TD, NOW_S);
    b.policy = policy_with_feed(TD, verifier_cluster(), &[&b.ca], &b.member);
    let third = ClusterId::from_bytes([0x44; 16]).unwrap();
    assert!(third != cluster() && third != verifier_cluster());
    b.view = b.member.view_of(TD, third, b.now_ms - 1_000, Vec::new());
    assert_eq!(b.admit(), Err(IdCode::RevocationFeedStale));
    b.view = b
        .member
        .view_of(TD, verifier_cluster(), b.now_ms - 1_000, Vec::new());
    assert!(b.admit().is_ok());
}

// SEAM-13 INV-ID-10: DENY (review L5): a feed of another trust domain, at the configured feed cluster and signed by a
// current member key, is refused as stale; PRESERVE: the policy's own domain admits
#[test]
fn a_feed_of_another_trust_domain_is_refused() {
    let mut b = Bed::new(TD, NOW_S);
    b.policy = policy_with_feed(TD, verifier_cluster(), &[&b.ca], &b.member);
    b.view = b.member.view_of(
        "dev-fedcba9876543210",
        verifier_cluster(),
        b.now_ms - 1_000,
        Vec::new(),
    );
    assert_eq!(b.admit(), Err(IdCode::RevocationFeedStale));
    b.view = b
        .member
        .view_of(TD, verifier_cluster(), b.now_ms - 1_000, Vec::new());
    assert!(b.admit().is_ok());
}

// ---- DENY: revocation (check 5, 6)

// SEAM-13 INV-ID-10: an installed Service, Certificate (by the decision's serial and by the leaf's own), Node or
// DeviceDecision entry refuses the admission
#[test]
fn a_revoked_peer_is_refused() {
    let mut b = Bed::new(TD, NOW_S);
    let service = Subject::Service {
        node_id: [0x5A; 16],
        role: u64::from(ServiceRole::PluginWorker.code()),
        qualifier: Some(CP020.to_owned()),
        below_generation: 8,
    };
    let leaf_serial = Subject::Certificate {
        serial: b.leaf.serial.clone(),
    };
    let node_entry = Subject::Node {
        node_id: [0x5A; 16],
        below_key_epoch: None,
    };
    let device = Subject::DeviceDecision {
        admission_id: [0xDD; 16],
        below_generation: 2,
    };
    for s in [service, leaf_serial.clone(), node_entry, device] {
        b.view = b.member.view(TD, b.now_ms - 1_000, vec![s.clone()]);
        assert_eq!(b.admit(), Err(IdCode::AdmissionRevoked), "{s:?}");
    }
    // the Certificate entry through the decision's key 34 as well
    b.decision.service.as_mut().unwrap().cert_serial = b.leaf.serial.clone();
    b.view = b.member.view(TD, b.now_ms - 1_000, vec![leaf_serial]);
    assert_eq!(b.admit(), Err(IdCode::AdmissionRevoked));
    // PRESERVE: entries for other subjects revoke nothing here
    b.view = b.member.view(
        TD,
        b.now_ms - 1_000,
        vec![
            Subject::Certificate {
                serial: vec![0x7E; 16],
            },
            Subject::Service {
                node_id: [0x5A; 16],
                role: u64::from(ServiceRole::PluginWorker.code()),
                qualifier: Some(CP020.to_owned()),
                below_generation: 7,
            },
        ],
    );
    assert!(b.admit().is_ok());
}

// ---- DENY: the decision is this leaf's

// SEAM-13 INV-ID-08: a decision bound to another key (key 33) is refused
#[test]
fn a_decision_for_another_leafs_key_is_refused() {
    let b = Bed::new(TD, NOW_S);
    let other = b.ca.collector(TD, NOW_S, 0x27);
    let d = decision(TD, other.spki(), &b.member, b.now_ms);
    assert_eq!(b.check(&b.leaf, &d), Err(IdCode::KeyPossessionFailed));
}

// SEAM-13 INV-ID-08: a decision naming another node, role, qualifier or lineage than the leaf's SAN is refused
#[test]
fn a_decision_naming_another_node_role_or_lineage_is_refused() {
    let b = Bed::new(TD, NOW_S);
    let mut d = b.decision.clone();
    d.common.node_id = [0x5B; 16];
    assert_eq!(b.check(&b.leaf, &d), Err(IdCode::AdmissionMissing), "node");
    let mut d = b.decision.clone();
    d.common.admission_id = [0xAE; 16];
    assert_eq!(
        b.check(&b.leaf, &d),
        Err(IdCode::AdmissionMissing),
        "lineage"
    );
    let mut d = b.decision.clone();
    d.service.as_mut().unwrap().role = u64::from(ServiceRole::Lb.code());
    assert_eq!(b.check(&b.leaf, &d), Err(IdCode::RoleMismatch), "role");
    let mut d = b.decision.clone();
    d.service.as_mut().unwrap().qualifier = Some("cp-006".to_owned());
    assert_eq!(b.check(&b.leaf, &d), Err(IdCode::RoleMismatch), "qualifier");
    // an unknown signer, another audience and an expired decision keep the decision codec's codes
    let stranger = Member::new(0x4E);
    assert_eq!(
        verify_service_peer(
            &b.leaf.chain(),
            &stranger.sign(&b.decision),
            b.now_ms,
            &b.view,
            &b.policy
        ),
        Err(IdCode::AdmissionMissing)
    );
    let mut d = b.decision.clone();
    d.common.audience = vec!["kms".to_owned()];
    assert_eq!(b.check(&b.leaf, &d), Err(IdCode::AudienceMismatch));
    let mut d = b.decision.clone();
    d.common.not_after_ms = b.now_ms;
    assert_eq!(b.check(&b.leaf, &d), Err(IdCode::AdmissionExpired));
}

#[test]
fn a_policy_that_could_only_refuse_or_is_malformed_is_not_built() {
    let b = Bed::new(TD, NOW_S);
    let accepted = || vec![(ServiceRole::PluginWorker, Some(CP020.to_owned()))];
    let anchors = || vec![b.ca.der.clone()];
    fn mk(
        td: &str,
        a: Vec<CertificateDer<'static>>,
        k: &[MemberKey<'_>],
        acc: Vec<(ServiceRole, Option<String>)>,
    ) -> Result<(), PolicyError> {
        ServicePeerPolicy::new(
            td,
            cluster(),
            cluster(),
            a,
            k,
            acc,
            DEFAULT_MAX_STALENESS_MS,
        )
        .map(|_| ())
    }
    let key = [b.member.key()];
    assert_eq!(
        mk("dev-", anchors(), &key, accepted()),
        Err(PolicyError::TrustDomain)
    );
    assert_eq!(
        mk(TD, Vec::new(), &key, accepted()),
        Err(PolicyError::Anchors)
    );
    assert_eq!(
        mk(TD, anchors(), &[], accepted()),
        Err(PolicyError::MemberKeys)
    );
    assert_eq!(
        mk(TD, anchors(), &[b.member.key(), b.member.key()], accepted()),
        Err(PolicyError::MemberKeys)
    );
    assert_eq!(
        mk(TD, anchors(), &key, Vec::new()),
        Err(PolicyError::Accepted)
    );
    assert_eq!(
        mk(
            TD,
            anchors(),
            &key,
            vec![(ServiceRole::PluginWorker, Some("CP-020".to_owned()))]
        ),
        Err(PolicyError::Accepted)
    );
    assert_eq!(mk(TD, anchors(), &key, accepted()), Ok(()));
}

// ---- rustls end to end (tls.service over an in-memory pair)

/// The client's check of the acceptor: its chain to the anchors with serverAuth.
#[derive(Debug)]
struct ServerCheck(Vec<TrustAnchor<'static>>);

impl ServerCertVerifier for ServerCheck {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let mut chain = vec![end_entity.clone()];
        chain.extend(intermediates.iter().cloned());
        verify_chain_to_bundle(&chain, &self.0, now, webpki::KeyUsage::server_auth())
            .map(|_| ServerCertVerified::assertion())
            .map_err(|_| Error::InvalidCertificate(CertificateError::UnknownIssuer))
    }

    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(m, c, d, &SIG_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn certified(leaf: &Leaf) -> Arc<CertifiedKey> {
    let key = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&leaf.private_key()).unwrap();
    Arc::new(CertifiedKey::new(leaf.chain(), key))
}

fn client(server_ca: &Ca, leaf: &Leaf) -> Arc<ClientConfig> {
    let anchor = webpki::anchor_from_trusted_cert(&server_ca.der)
        .unwrap()
        .to_owned();
    let mut c = ClientConfig::builder_with_provider(Arc::new(verifier_api_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ServerCheck(vec![anchor])))
        .with_client_auth_cert(leaf.chain(), leaf.private_key())
        .unwrap();
    c.alpn_protocols = ALPN.iter().map(|p| p.to_vec()).collect();
    Arc::new(c)
}

fn transfer_c2s(c: &mut ClientConnection, s: &mut ServerConnection) {
    let mut buf = Vec::new();
    while c.wants_write() {
        c.write_tls(&mut buf).unwrap();
    }
    let mut rd = buf.as_slice();
    while !rd.is_empty() {
        s.read_tls(&mut rd).unwrap();
    }
}

fn transfer_s2c(s: &mut ServerConnection, c: &mut ClientConnection) {
    let mut buf = Vec::new();
    while s.wants_write() {
        s.write_tls(&mut buf).unwrap();
    }
    let mut rd = buf.as_slice();
    while !rd.is_empty() {
        c.read_tls(&mut rd).unwrap();
    }
}

/// Runs the handshake to completion or to the server's first error.
fn handshake(
    cfg: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
) -> (ServerConnection, Result<(), Error>) {
    let mut c = ClientConnection::new(Arc::clone(cfg), ServerName::try_from("cp020.test").unwrap())
        .unwrap();
    let mut s = ServerConnection::new(Arc::clone(server)).unwrap();
    for _ in 0..16 {
        transfer_c2s(&mut c, &mut s);
        if let Err(e) = s.process_new_packets() {
            return (s, Err(e));
        }
        transfer_s2c(&mut s, &mut c);
        if let Err(e) = c.process_new_packets() {
            return (s, Err(e));
        }
        if !c.is_handshaking() && !s.is_handshaking() {
            return (s, Ok(()));
        }
    }
    (s, Err(Error::General("no progress".into())))
}

// SEAM-13 INV-ID-08: end to end over tls.service: the valid collector completes the handshake and is admitted; an
// unattested client fails the handshake; a revoked one completes it but admit refuses; before the handshake there is
// no admission at all
#[test]
fn tls_service_handshake_then_admit() {
    // rustls checks validity at the system time, so this bed is issued around it
    let now_s = UnixTime::now().as_secs();
    let b = Bed::new(TD, now_s);
    let baseline = b.ca.issue(
        &[
            svc_uri(TD, node(0x5C), ServiceRole::PluginWorker, Some(CP020)),
            adm_uri(TD, [0xAF; 16]),
        ],
        now_s - 300,
        now_s + DAY,
        0x30,
    );
    let verifier = Arc::new(ServicePeerVerifier::new(Arc::new(b.policy.clone())));
    let server =
        Arc::new(service_peer_server_config(certified(&baseline), verifier, &ALPN).unwrap());
    let decision = b.member.sign(&b.decision);

    // not admitted before the handshake completes
    let fresh = ServerConnection::new(Arc::clone(&server)).unwrap();
    assert_eq!(
        admit_service_peer(&fresh, &decision, b.now_ms, &b.view, &b.policy),
        Err(IdCode::CertChainInvalid)
    );

    // ALLOW
    let (conn, r) = handshake(&client(&b.ca, &b.leaf), &server);
    r.unwrap();
    assert_eq!(conn.alpn_protocol(), Some(&b"nvtel-ckpt/1"[..]));
    let a = admit_service_peer(&conn, &decision, b.now_ms, &b.view, &b.policy).unwrap();
    assert_eq!((a.node_id(), a.qualifier()), (node(0x5A), Some(CP020)));

    // DENY: unattested client, refused in the handshake
    let rogue = Ca::new("rogue-ca", now_s).collector(TD, now_s, 0x31);
    let (conn, r) = handshake(&client(&b.ca, &rogue), &server);
    assert_eq!(
        r,
        Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
    );
    assert!(admit_service_peer(&conn, &decision, b.now_ms, &b.view, &b.policy).is_err());

    // DENY: an unaccepted role, refused in the handshake
    let lb = b.ca.issue(
        &[
            svc_uri(TD, node(0x5A), ServiceRole::Lb, None),
            adm_uri(TD, ADM),
        ],
        now_s - 300,
        now_s + DAY,
        0x32,
    );
    let (_, r) = handshake(&client(&b.ca, &lb), &server);
    assert_eq!(
        r,
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure
        ))
    );

    // DENY: revoked, the handshake passes and admit refuses
    let revoked = b.member.view(
        TD,
        b.now_ms - 1_000,
        vec![Subject::Certificate {
            serial: b.leaf.serial.clone(),
        }],
    );
    let (conn, r) = handshake(&client(&b.ca, &b.leaf), &server);
    r.unwrap();
    assert_eq!(
        admit_service_peer(&conn, &decision, b.now_ms, &revoked, &b.policy),
        Err(IdCode::AdmissionRevoked)
    );
}
