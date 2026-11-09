//! SEAM-13 OD-ID-17 (c), the development root (S1.8 task 5, the SEAM-13 owner's rulings Q1-Q5 of 7 November 2026).
//! Unit level, on a real file-backed store in a temporary directory.
//!
//! Oracles independent of the code under test:
//! * `x509-parser` reads every certificate field (the issuer is rcgen);
//! * `rustls-webpki` (through `names::VerifiedLeaf::verify` and `cert::verify_chain_to_bundle`) verifies chains;
//! * the requester's key and proof are made with aws-lc-rs directly, the way a role's key store signs.
//!
//! Security-relevant, so both halves (CLAUDE.md "Definition of done"): every DENY has its PRESERVE in the same test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::X509Certificate;

use nv_stx_identity::cert::dev_root::{
    DEV_ROOT_ROLES, DevLeaf, DevRoot, DevRootError, LEAF_LIFETIME_S, MAX_OUTSTANDING_NONCES,
    NONCE_LEN, ROOT_COMMON_NAME, ROOT_LIFETIME_S, dev_svc_uri, pop_message,
};
use nv_stx_identity::cert::{IssueTime, KeyUsage, SKEW_S, UnixTime, verify_chain_to_bundle};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::keystore::KeyStoreError;
use nv_stx_identity::names::{
    LeafUsage, PROD_TRUST_DOMAIN, VerifiedLeaf, is_dev_trust_domain, parse_svc_uri, require_dev,
    svc_uri_of,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{ClusterId, NodeId};

/// 2026-11-01T00:00:00Z: the caller's trusted time in these tests.
const NOW: u64 = 1_793_491_200;

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A fresh scratch directory; the root store is `<it>/dev-identity`, as under the agent's state root.
fn tmp(tag: &str) -> (Tmp, PathBuf) {
    static N: AtomicU32 = AtomicU32::new(0);
    let base = std::env::temp_dir().join(format!(
        "nvstx-dev-root-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let dir = base.join("dev-identity");
    (Tmp(base), dir)
}

fn node() -> NodeId {
    NodeId::from_bytes([
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x08, 9, 10, 11, 12, 13, 14, 15, 16,
    ])
    .unwrap()
}

/// A requester: a P-256 key made with aws-lc-rs, as a role's key store holds it.
struct Requester(EcdsaKeyPair);

impl Requester {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        Self(EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap())
    }
    /// The uncompressed point (65 bytes, 0x04 prefix).
    fn point(&self) -> Vec<u8> {
        self.0.public_key().as_ref().to_vec()
    }
    /// An ASN.1 DER ECDSA P-256 SHA-256 signature over the ruled message.
    fn pop(
        &self,
        root: &DevRoot,
        node: &NodeId,
        role: ServiceRole,
        nonce: &[u8; NONCE_LEN],
    ) -> Vec<u8> {
        let msg = pop_message(root.trust_domain(), node, role, nonce);
        self.0
            .sign(&SystemRandom::new(), &msg)
            .unwrap()
            .as_ref()
            .to_vec()
    }
}

/// One valid issuance for `role` at `now`.
fn issue_ok(root: &DevRoot, who: &Requester, role: ServiceRole, now: u64) -> DevLeaf {
    let n = root.nonce().unwrap();
    let pop = who.pop(root, &node(), role, &n);
    root.issue(&who.point(), &pop, &node(), role, &n, IssueTime(now))
        .unwrap()
}

fn parse<'a>(der: &'a [u8]) -> X509Certificate<'a> {
    let (rest, c) = x509_parser::parse_x509_certificate(der).unwrap();
    assert!(rest.is_empty(), "no trailing bytes");
    c
}

fn unix(s: u64) -> UnixTime {
    UnixTime::since_unix_epoch(std::time::Duration::from_secs(s))
}

fn files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .map(|r| {
            r.map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Q2: the trust domain is `dev-<16 lowercase hex>`, parses through the §3.12 dev-domain grammar, and a URI built from
/// it round-trips through `parse_svc_uri`; a re-entry gets a new domain and a new root.
#[test]
fn the_trust_domain_round_trips_through_the_dev_grammar_and_is_new_per_entry() {
    let (_t, dir) = tmp("domain");
    let a = DevRoot::create(&dir, IssueTime(NOW)).unwrap();
    let td = a.trust_domain().to_owned();
    let id = td.strip_prefix("dev-").unwrap();
    assert_eq!(id.len(), 16);
    assert!(
        id.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{td}"
    );
    assert!(
        is_dev_trust_domain(&td),
        "the one §3.12 implementation accepts it"
    );
    for role in DEV_ROOT_ROLES {
        let uri = dev_svc_uri(&td, &node(), role).unwrap();
        let p = parse_svc_uri(&uri).unwrap();
        assert_eq!(p.trust_domain(), td);
        assert!(p.is_dev() && !p.is_prod());
        assert_eq!((p.node(), p.role(), p.qualifier()), (node(), role, None));
        assert_eq!(p.to_string(), uri, "Display writes back the exact URI");
    }
    drop(a);
    let b = DevRoot::create(&dir, IssueTime(NOW)).unwrap();
    assert_ne!(b.trust_domain(), td, "a re-entry gets a new domain");
    assert!(is_dev_trust_domain(b.trust_domain()));
}

/// Q4: the cluster is the `ClusterId` carrying the `NodeId`'s bits, so its text has the same 26 digits.
#[test]
fn the_cluster_carries_the_node_bits() {
    let (_t, dir) = tmp("cluster");
    let root = DevRoot::create(&dir, IssueTime(NOW)).unwrap();
    let leaf = issue_ok(&root, &Requester::new(), ServiceRole::Storage, NOW);
    let p = parse_svc_uri(&leaf.uri).unwrap();
    assert_eq!(p.cluster().as_bytes(), node().as_bytes());
    let (cl, nd) = (p.cluster().to_text(), node().to_text());
    assert_eq!(cl.strip_prefix("cl_"), nd.strip_prefix("nd_"));
    assert_eq!(
        leaf.uri,
        format!(
            "nvstx://{}/{cl}/node/{nd}/role/storage",
            root.trust_domain()
        )
    );
}

/// Q1: the root is a P-256 self-signed CA, pathLen 0, keyCertSign, CN "nv-stx development root", valid from
/// creation − 300 s for a year; its key, certificate and metadata are 0600 files in a 0700 directory.
#[test]
fn the_root_is_a_path_len_0_ca_in_a_private_store() {
    let (_t, dir) = tmp("root");
    let root = DevRoot::create(&dir, IssueTime(NOW)).unwrap();
    let der = root.certificate();
    let c = parse(der.as_ref());
    assert_eq!(c.version().0, 2);
    assert_eq!(c.subject().to_string(), format!("CN={ROOT_COMMON_NAME}"));
    assert_eq!(c.issuer(), c.subject(), "self-signed");
    let bc = c
        .basic_constraints()
        .unwrap()
        .expect("basicConstraints")
        .value;
    assert!(bc.ca && bc.path_len_constraint == Some(0));
    let ku = c.key_usage().unwrap().expect("keyUsage").value;
    assert!(ku.key_cert_sign() && !ku.digital_signature());
    assert_eq!(
        c.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.10045.4.3.2",
        "ecdsa-with-SHA256"
    );
    assert_eq!(c.validity().not_before.timestamp(), (NOW - SKEW_S) as i64);
    assert_eq!(
        c.validity().not_after.timestamp(),
        (NOW + ROOT_LIFETIME_S) as i64
    );
    assert_eq!(root.not_after(), NOW + ROOT_LIFETIME_S);
    let fp = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der.as_ref());
    assert_eq!(root.fingerprint_sha256().as_slice(), fp.as_ref());
    assert_eq!(root.fingerprint_hex().len(), 64);

    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(files(&dir), ["root.der", "root.meta", "root.p8"]);
    for f in files(&dir) {
        assert_eq!(
            fs::metadata(dir.join(&f)).unwrap().permissions().mode() & 0o777,
            0o600,
            "{f}"
        );
    }
}

/// Q3 PoP PRESERVE and Q4: a valid proof issues; the leaf chains to the root (webpki, both usages), its identity URI is
/// the only one and reads back exactly; every §3.12-profile field per the independent parser.
#[test]
fn a_valid_pop_issues_a_leaf_that_chains_to_the_root() {
    let (_t, dir) = tmp("preserve");
    let root = DevRoot::create(&dir, IssueTime(NOW)).unwrap();
    let who = Requester::new();
    let leaf = issue_ok(&root, &who, ServiceRole::Lb, NOW);
    let anchors = [root.certificate()];
    let chain = [leaf.cert_der.clone()];
    for usage in [LeafUsage::ClientAuth, LeafUsage::ServerAuth] {
        let v = VerifiedLeaf::verify(&chain, &anchors, unix(NOW), usage).unwrap();
        assert_eq!(v.trust_domain(), root.trust_domain());
        assert_eq!(v.uri().role(), ServiceRole::Lb);
    }
    let anchor = [webpki::anchor_from_trusted_cert(&root.certificate())
        .unwrap()
        .to_owned()];
    verify_chain_to_bundle(&chain, &anchor, unix(NOW), KeyUsage::client_auth()).unwrap();
    verify_chain_to_bundle(&chain, &anchor, unix(NOW), KeyUsage::server_auth()).unwrap();
    assert_eq!(
        svc_uri_of(leaf.cert_der.as_ref()).unwrap(),
        parse_svc_uri(&leaf.uri).unwrap()
    );

    let c = parse(leaf.cert_der.as_ref());
    let r = root.certificate();
    let rc = parse(r.as_ref());
    assert_eq!(c.issuer(), rc.subject());
    let bc = c
        .basic_constraints()
        .unwrap()
        .expect("BasicConstraints present")
        .value;
    assert!(!bc.ca, "CA=false");
    let ku = c.key_usage().unwrap().expect("keyUsage").value;
    assert!(ku.digital_signature() && !ku.key_cert_sign());
    let eku = c.extended_key_usage().unwrap().expect("EKU").value;
    assert!(eku.server_auth && eku.client_auth && !eku.any && eku.other.is_empty());
    let san = c.subject_alternative_name().unwrap().expect("SAN").value;
    assert_eq!(
        san.general_names,
        [GeneralName::URI(leaf.uri.as_str())],
        "SAN URI 1 only, no URI 2"
    );
    assert_eq!(
        c.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.10045.4.3.2"
    );
    let spki = c.public_key().raw;
    assert!(
        spki.len() == 91 && spki.ends_with(&who.point()),
        "the requester's key, as a P-256 SPKI"
    );
    assert_eq!(c.validity().not_before.timestamp(), (NOW - SKEW_S) as i64);
    assert_eq!(
        c.validity().not_after.timestamp(),
        (NOW + LEAF_LIFETIME_S) as i64
    );
    assert_eq!(leaf.not_after, NOW + LEAF_LIFETIME_S);
}

/// Q5 check 3: DENY a `prod` expectation refuses the leaf; PRESERVE the matching `dev-<id>` expectation accepts it
/// (and `require_dev` too). A leaf for another cluster or another dev domain is refused as well.
#[test]
fn check_3_a_prod_expectation_refuses_and_the_dev_expectation_accepts() {
    let (_t, dir) = tmp("check3");
    let root = DevRoot::create(&dir, IssueTime(NOW)).unwrap();
    let leaf = issue_ok(&root, &Requester::new(), ServiceRole::Storage, NOW);
    let v = VerifiedLeaf::verify(
        std::slice::from_ref(&leaf.cert_der),
        &[root.certificate()],
        unix(NOW),
        LeafUsage::ClientAuth,
    )
    .unwrap();
    let cluster = ClusterId::from_bytes(*node().as_bytes()).unwrap();
    // DENY
    assert_eq!(
        v.require_domain(PROD_TRUST_DOMAIN, cluster),
        Err(IdCode::TrustDomainMismatch)
    );
    assert_eq!(
        v.require_domain("dev-0000000000000000", cluster),
        Err(IdCode::TrustDomainMismatch)
    );
    let other = ClusterId::from_bytes([0x42; 16]).unwrap();
    assert_eq!(
        v.require_domain(root.trust_domain(), other),
        Err(IdCode::TrustDomainMismatch)
    );
    // PRESERVE
    assert_eq!(v.require_domain(root.trust_domain(), cluster), Ok(()));
    assert_eq!(require_dev(&[&v]), Ok(root.trust_domain().to_owned()));
}

/// Q5: DENY a leaf from a previous entry's root does not chain to the new root (webpki, the new root only);
/// PRESERVE the new root's own leaf chains.
#[test]
fn a_leaf_of_a_previous_entry_does_not_chain_to_the_new_root() {
    let (_t, dir) = tmp("reentry");
    let old = DevRoot::create(&dir, IssueTime(NOW)).unwrap();
    let old_leaf = issue_ok(&old, &Requester::new(), ServiceRole::Lb, NOW);
    drop(old);
    let new = DevRoot::create(&dir, IssueTime(NOW + 60)).unwrap();
    let new_leaf = issue_ok(&new, &Requester::new(), ServiceRole::Lb, NOW + 60);
    let anchor = [webpki::anchor_from_trusted_cert(&new.certificate())
        .unwrap()
        .to_owned()];
    // DENY
    assert_eq!(
        verify_chain_to_bundle(
            std::slice::from_ref(&old_leaf.cert_der),
            &anchor,
            unix(NOW + 60),
            KeyUsage::client_auth()
        ),
        Err(IdCode::CertChainInvalid)
    );
    assert_eq!(
        VerifiedLeaf::verify(
            std::slice::from_ref(&old_leaf.cert_der),
            &[new.certificate()],
            unix(NOW + 60),
            LeafUsage::ClientAuth
        ),
        Err(IdCode::CertChainInvalid)
    );
    // PRESERVE
    verify_chain_to_bundle(
        std::slice::from_ref(&new_leaf.cert_der),
        &anchor,
        unix(NOW + 60),
        KeyUsage::client_auth(),
    )
    .unwrap();
}

/// Q5 PoP DENY: a proof by another key, a replayed nonce, a proof for another role, a 64-byte key, an off-curve key and
/// a role outside the four are refused; PRESERVE the same request with the right key, a fresh nonce, the right role,
/// the 65-byte point and an allowed role issues.
#[test]
fn pop_denials_each_with_its_preserve() {
    let (_t, dir) = tmp("pop");
    let root = DevRoot::create(&dir, IssueTime(NOW)).unwrap();
    let who = Requester::new();
    let mallory = Requester::new();
    let issue = |key: &[u8], pop: &[u8], role, n: &[u8; NONCE_LEN]| {
        root.issue(key, pop, &node(), role, n, IssueTime(NOW))
    };

    // a proof made by another key
    let n = root.nonce().unwrap();
    let pop = mallory.pop(&root, &node(), ServiceRole::Lb, &n);
    assert!(matches!(
        issue(&who.point(), &pop, ServiceRole::Lb, &n),
        Err(DevRootError::PopInvalid)
    ));
    // the failed attempt spent the nonce: even the right proof cannot reuse it
    let good = who.pop(&root, &node(), ServiceRole::Lb, &n);
    assert!(matches!(
        issue(&who.point(), &good, ServiceRole::Lb, &n),
        Err(DevRootError::NonceUnknown)
    ));

    // a replayed nonce: the first use issues (PRESERVE), the second is refused
    let n = root.nonce().unwrap();
    let pop = who.pop(&root, &node(), ServiceRole::Lb, &n);
    issue(&who.point(), &pop, ServiceRole::Lb, &n).unwrap();
    assert!(matches!(
        issue(&who.point(), &pop, ServiceRole::Lb, &n),
        Err(DevRootError::NonceUnknown)
    ));
    // a nonce this root never issued
    assert!(matches!(
        issue(&who.point(), &pop, ServiceRole::Lb, &[7; NONCE_LEN]),
        Err(DevRootError::NonceUnknown)
    ));

    // a proof for another role
    let n = root.nonce().unwrap();
    let pop = who.pop(&root, &node(), ServiceRole::Lb, &n);
    assert!(matches!(
        issue(&who.point(), &pop, ServiceRole::Storage, &n),
        Err(DevRootError::PopInvalid)
    ));
    let n = root.nonce().unwrap();
    let pop = who.pop(&root, &node(), ServiceRole::Storage, &n);
    issue(&who.point(), &pop, ServiceRole::Storage, &n).unwrap();

    // a proof for another node
    let n = root.nonce().unwrap();
    let other = NodeId::from_bytes([0x5a; 16]).unwrap();
    let pop = who.pop(&root, &other, ServiceRole::Lb, &n);
    assert!(matches!(
        issue(&who.point(), &pop, ServiceRole::Lb, &n),
        Err(DevRootError::PopInvalid)
    ));

    // a 64-byte key (the point without its 0x04 prefix), and a 65-byte key with another prefix: refused before the
    // nonce is spent, so the same nonce then issues with the real point
    let n = root.nonce().unwrap();
    let pop = who.pop(&root, &node(), ServiceRole::Lb, &n);
    let point = who.point();
    assert!(matches!(
        issue(&point[1..], &pop, ServiceRole::Lb, &n),
        Err(DevRootError::KeyFormat)
    ));
    let mut compressed_tag = point.clone();
    compressed_tag[0] = 0x02;
    assert!(matches!(
        issue(&compressed_tag, &pop, ServiceRole::Lb, &n),
        Err(DevRootError::KeyFormat)
    ));
    // an off-curve point: the real x with the last bit of y flipped
    let mut off = point.clone();
    off[64] ^= 0x01;
    assert!(matches!(
        issue(&off, &pop, ServiceRole::Lb, &n),
        Err(DevRootError::KeyNotOnCurve)
    ));
    issue(&point, &pop, ServiceRole::Lb, &n).unwrap();

    // roles: only DEV_ROOT_ROLES (lb, storage, TiKV, PD, the development verifier's listener leaf, the agent and the
    // development KMS)
    for role in ServiceRole::ALL {
        let n = root.nonce().unwrap();
        let pop = who.pop(&root, &node(), role, &n);
        let r = issue(&who.point(), &pop, role, &n);
        if DEV_ROOT_ROLES.contains(&role) {
            let leaf = r.unwrap();
            assert_eq!(parse_svc_uri(&leaf.uri).unwrap().role(), role);
        } else {
            assert!(
                matches!(r, Err(DevRootError::RoleNotAllowed(x)) if x == role),
                "{role:?}"
            );
        }
    }
}

/// Q3: at most `MAX_OUTSTANDING_NONCES` are outstanding; the oldest is evicted and can no longer be spent, the newest
/// still can.
#[test]
fn an_evicted_nonce_is_refused() {
    let (_t, dir) = tmp("evict");
    let root = DevRoot::create(&dir, IssueTime(NOW)).unwrap();
    let who = Requester::new();
    let first = root.nonce().unwrap();
    let mut last = first;
    for _ in 0..MAX_OUTSTANDING_NONCES {
        last = root.nonce().unwrap();
    }
    let pop = who.pop(&root, &node(), ServiceRole::Lb, &first);
    assert!(matches!(
        root.issue(
            &who.point(),
            &pop,
            &node(),
            ServiceRole::Lb,
            &first,
            IssueTime(NOW)
        ),
        Err(DevRootError::NonceUnknown)
    ));
    let pop = who.pop(&root, &node(), ServiceRole::Lb, &last);
    root.issue(
        &who.point(),
        &pop,
        &node(),
        ServiceRole::Lb,
        &last,
        IssueTime(NOW),
    )
    .unwrap();
}

/// Q4 validity: `notAfter = min(root notAfter, issue + 24 h)`; at or after the root's `notAfter` nothing issues.
#[test]
fn a_leaf_never_outlives_the_root() {
    let (_t, dir) = tmp("clamp");
    let root = DevRoot::create(&dir, IssueTime(NOW)).unwrap();
    let who = Requester::new();
    let late = root.not_after() - 3_600;
    let leaf = issue_ok(&root, &who, ServiceRole::MetadataPd, late);
    assert_eq!(leaf.not_after, root.not_after());
    assert_eq!(
        parse(leaf.cert_der.as_ref())
            .validity()
            .not_after
            .timestamp(),
        root.not_after() as i64
    );
    let n = root.nonce().unwrap();
    let pop = who.pop(&root, &node(), ServiceRole::MetadataPd, &n);
    assert!(matches!(
        root.issue(
            &who.point(),
            &pop,
            &node(),
            ServiceRole::MetadataPd,
            &n,
            IssueTime(root.not_after())
        ),
        Err(DevRootError::RootExpired)
    ));
}

/// A restart reloads the same root, which still issues leaves chaining to the stored certificate; a destroy removes
/// every file (the next load is `Missing`) and is idempotent.
#[test]
fn reload_then_destroy() {
    let (_t, dir) = tmp("reload");
    let created = DevRoot::create(&dir, IssueTime(NOW)).unwrap();
    let (td, fp) = (
        created.trust_domain().to_owned(),
        created.fingerprint_sha256(),
    );
    drop(created);
    let root = DevRoot::load(&dir).unwrap();
    assert_eq!(
        (root.trust_domain(), root.fingerprint_sha256()),
        (td.as_str(), fp)
    );
    let leaf = issue_ok(&root, &Requester::new(), ServiceRole::MetadataTikv, NOW);
    VerifiedLeaf::verify(
        std::slice::from_ref(&leaf.cert_der),
        &[root.certificate()],
        unix(NOW),
        LeafUsage::ServerAuth,
    )
    .unwrap();
    drop(root);
    assert_eq!(DevRoot::destroy(&dir).unwrap(), 3);
    assert!(files(&dir).is_empty(), "the key files are gone");
    // the SEAM-13 owner's removal sequence: the store directory itself is removed (it exists only while a root does)
    assert!(!dir.exists(), "the store directory is gone");
    assert!(matches!(DevRoot::load(&dir), Err(DevRootError::Missing)));
    assert_eq!(DevRoot::destroy(&dir).unwrap(), 0, "idempotent");
    assert!(matches!(
        DevRoot::load(&dir.join("absent")),
        Err(DevRootError::Missing)
    ));
}

/// A partial, damaged or non-private root is refused, never repaired; PRESERVE the untouched root loads.
#[test]
fn a_damaged_root_is_refused() {
    type Damage = (&'static str, fn(&Path));
    let damage: [Damage; 5] = [
        ("no-cert", |d| fs::remove_file(d.join("root.der")).unwrap()),
        ("no-key", |d| fs::remove_file(d.join("root.p8")).unwrap()),
        ("bad-cert", |d| {
            fs::write(d.join("root.der"), b"not a certificate").unwrap()
        }),
        ("bad-meta", |d| {
            fs::write(
                d.join("root.meta"),
                b"nv-stx.dev-root.v1\ntrust_domain=prod\nnot_after=1\n",
            )
            .unwrap()
        }),
        ("other-cert", |d| {
            // a certificate of another root, so the certificate and the key differ
            let other = d.parent().unwrap().join("other");
            DevRoot::create(&other, IssueTime(NOW)).unwrap();
            fs::write(
                d.join("root.der"),
                fs::read(other.join("root.der")).unwrap(),
            )
            .unwrap();
        }),
    ];
    for (tag, f) in damage {
        let (_t, dir) = tmp(tag);
        DevRoot::create(&dir, IssueTime(NOW)).unwrap();
        DevRoot::load(&dir).unwrap();
        f(&dir);
        assert!(
            matches!(DevRoot::load(&dir), Err(DevRootError::Corrupt(_))),
            "{tag}"
        );
    }
    let (_t, dir) = tmp("mode");
    DevRoot::create(&dir, IssueTime(NOW)).unwrap();
    fs::set_permissions(dir.join("root.der"), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        DevRoot::load(&dir),
        Err(DevRootError::KeyStore(KeyStoreError::Insecure(_)))
    ));
}

/// INV-ID-14: no key bytes in `Debug`; the debug text names the domain and the fingerprint.
#[test]
fn debug_carries_no_key_material() {
    let (_t, dir) = tmp("debug");
    let root = DevRoot::create(&dir, IssueTime(NOW)).unwrap();
    let text = format!("{root:?}");
    assert!(text.contains(root.trust_domain()) && text.contains(&root.fingerprint_hex()));
    let key = fs::read(dir.join("root.p8")).unwrap();
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    // no 8-byte window of the PKCS#8 document, in hex, appears in the debug text
    for w in (0..hex.len().saturating_sub(16)).step_by(2) {
        assert!(!text.contains(&hex[w..w + 16]), "window {w}");
    }
    let leaf = issue_ok(&root, &Requester::new(), ServiceRole::Lb, NOW);
    assert!(format!("{leaf:?}").contains(&leaf.uri));
}
