//! `bed_source`, both halves (the XO's Q1 (b) ruling, C1, C2, C4, C5; SEAM-03 0.21 OD-MD-29).
//!
//! The trust-domain gate is exercised with real certificate chains (rcgen, verified by SEAM-13's `VerifiedLeaf`), never
//! with a string; the key files are real 0600 files in a private temporary directory.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use crate::token_seal::{Expect, TokenSealer};
use nv_stx_auth::s3cred::seal::seal_secret;
use nv_stx_identity::names::LeafUsage;
use nv_stx_types::ServiceRole;
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::token::{TokenHeader, TokenKind};
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, UnixTime};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::time::Duration;

const NOW_S: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn validity(p: &mut CertificateParams, not_before: u64, not_after: u64) {
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let at = |s: u64| {
        Duration::from_secs(s)
            .try_into()
            .ok()
            .and_then(|d| epoch.checked_add(d))
            .unwrap()
    };
    p.not_before = at(not_before);
    p.not_after = at(not_after);
}

fn dn(cn: &str) -> DistinguishedName {
    let mut d = DistinguishedName::new();
    d.push(DnType::CommonName, cn);
    d
}

fn ca() -> CertifiedIssuer<'static, KeyPair> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = dn("bed-issuing-test");
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    validity(&mut p, NOW_S - DAY, NOW_S + DAY);
    CertifiedIssuer::self_signed(p, key).unwrap()
}

fn cl() -> String {
    ClusterId::from_bytes([0x31; 16]).unwrap().to_text()
}

/// A `svc`/`meta` leaf of `domain` for `role` (§3.12 URI 1), verified to `ca` (§3.15 checks 1-3).
fn leaf(issuer: &CertifiedIssuer<'static, KeyPair>, domain: &str, role: &str) -> VerifiedLeaf {
    let uri = format!(
        "nvstx://{domain}/{}/node/{}/role/{role}",
        cl(),
        NodeId::from_bytes([0x42; 16]).unwrap().to_text()
    );
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = dn("bed.test");
    p.subject_alt_names = vec![SanType::URI(Ia5String::try_from(uri).unwrap())];
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    p.use_authority_key_identifier_extension = true;
    validity(&mut p, NOW_S - 300, NOW_S + DAY);
    let i: &Issuer<'_, KeyPair> = issuer;
    let der = CertificateDer::from(p.signed_by(&key, i).unwrap().der().to_vec());
    VerifiedLeaf::verify(
        &[der],
        &[CertificateDer::from(issuer.der().to_vec())],
        UnixTime::since_unix_epoch(Duration::from_secs(NOW_S)),
        LeafUsage::ClientAuth,
    )
    .unwrap()
}

fn dev_t1() -> DevTrustDomain {
    let ca = ca();
    DevTrustDomain::from_verified(&leaf(&ca, "dev-t1", "storage"), None).unwrap()
}

/// A private 0700 directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "nvstx-bed-source-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
    fn file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tn() -> String {
    TenantId::from_bytes([0x11; 16]).unwrap().to_text()
}
fn ns() -> String {
    NamespaceId::from_bytes([0x22; 16]).unwrap().to_text()
}
fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}

/// A complete, valid file over the ring key files `token` and `seal`.
fn doc(token: &Path, seal: &Path) -> serde_json::Value {
    serde_json::json!({
        "schema": SCHEMA,
        "trust_domain": "dev-t1",
        "cluster": cl(),
        "endpoints": [{
            "endpoint": EndpointId::from_bytes([0x45; 16]).unwrap().to_text(),
            "generation": 7,
            "tenant": tn(),
            "namespace": ns(),
        }],
        "assignments": [{
            "node": NodeId::from_bytes([0x4C; 16]).unwrap().to_text(),
            "tenant": tn(),
            "namespace": ns(),
        }],
        "namespaces": [{
            "tenant": tn(),
            "namespace": ns(),
            "tenant_mirror": 2,
            "principal_mirrors": [{
                "principal": PrincipalId::from_bytes([0x0F; 16]).unwrap().to_text(),
                "generation": 9,
            }],
            "owner": PrincipalId::from_bytes([0x5B; 16]).unwrap().to_text(),
            "default_bucket_profile": "none",
        }],
        "token_root": [{
            "key_id": 1,
            "state": "active",
            "not_after_ms": u64::MAX,
            "key_file": token,
        }],
        "token_root_active": 1,
        "s3_credential_seal": [{ "key_id": 1, "key_file": seal }],
    })
}

/// A key file's text: the 32-byte key `[b; 32]` as 64 lowercase hex characters (what an SSM `get --out` writes).
fn hex_key(b: u8) -> Vec<u8> {
    format!("{b:02x}").repeat(32).into_bytes()
}

fn keys(d: &Dir) -> (PathBuf, PathBuf) {
    (
        d.file("token-root-1", &hex_key(0x7C), 0o600),
        d.file("seal-1", &hex_key(0x6B), 0o600),
    )
}

fn load(v: &serde_json::Value) -> Result<BedConfigSource, BedSourceError> {
    BedConfigSource::from_json(&serde_json::to_vec(v).unwrap(), &dev_t1())
}

#[test]
fn c2_a_production_or_split_identity_never_starts_the_source() {
    let ca = ca();
    // DENY: a prod leaf, and a node whose two leaves name different dev domains
    assert_eq!(
        DevTrustDomain::from_verified(&leaf(&ca, "prod", "storage"), None),
        Err(BedSourceError::Identity(IdCode::TrustDomainMismatch))
    );
    assert_eq!(
        DevTrustDomain::from_verified(
            &leaf(&ca, "dev-t1", "storage"),
            Some(&leaf(&ca, "dev-t2", "storage"))
        ),
        Err(BedSourceError::Identity(IdCode::TrustDomainMismatch))
    );
    // PRESERVE: one dev domain on both leaves
    let d = DevTrustDomain::from_verified(
        &leaf(&ca, "dev-t1", "storage"),
        Some(&leaf(&ca, "dev-t1", "storage")),
    )
    .unwrap();
    assert_eq!(d.as_str(), "dev-t1");
    // the refusal's rule names the SEAM-13 code
    assert_eq!(
        BedSourceError::Identity(IdCode::TrustDomainMismatch).rule(),
        "ID_TRUST_DOMAIN_MISMATCH"
    );
}

#[test]
fn preserve_a_valid_file_answers_every_port() {
    let d = Dir::new("ok");
    let (token, seal) = keys(&d);
    let src = load(&doc(&token, &seal)).unwrap();
    let s = scope();
    let e = EndpointId::from_bytes([0x45; 16]).unwrap();
    assert_eq!(
        src.namespace_of(&e, EndpointGeneration::new(7).unwrap()),
        Some(s)
    );
    // a stale generation is unknown, never a guess
    assert_eq!(
        src.namespace_of(&e, EndpointGeneration::new(6).unwrap()),
        None
    );
    let lb = |n: u8| ServiceInstanceRef {
        node: NodeId::from_bytes([n; 16]).unwrap(),
        role: ServiceRole::Lb,
    };
    assert!(src.is_assigned(&lb(0x4C), &s));
    assert!(!src.is_assigned(&lb(0x4D), &s));
    assert_eq!(
        src.principal_mirror(&s, &PrincipalId::from_bytes([0x0F; 16]).unwrap()),
        NonZeroU64::new(9)
    );
    assert_eq!(src.tenant_mirror(&s), NonZeroU64::new(2));
    assert_eq!(
        src.namespace_owner(&s),
        Some(PrincipalId::from_bytes([0x5B; 16]).unwrap())
    );
    assert_eq!(
        src.default_bucket_profile(&s),
        Some(DefaultBucketProfile::None)
    );
    // another tenant's namespace with the same namespace ID holds nothing (INV-MD-02: the whole scope is the key)
    let other = NamespaceScope {
        tenant: TenantId::from_bytes([0x12; 16]).unwrap(),
        namespace: s.namespace,
    };
    assert_eq!(src.tenant_mirror(&other), None);
    assert_eq!(src.namespace_owner(&other), None);
    assert_eq!(src.cluster(), ClusterId::from_bytes([0x31; 16]).unwrap());
    assert_eq!(src.trust_domain().as_str(), "dev-t1");
    // the token-root ring seals and opens a token; the same token never opens in another namespace
    let authority = AuthorityScope::Cluster(src.cluster());
    let h = TokenHeader {
        kind: TokenKind::ReadPlan,
        authority,
        scope: s,
        bucket: Some(nv_stx_types::id::BucketId::from_bytes([0x42; 16]).unwrap()),
        scope_generation: 7,
        expires_at_ms: NonZeroU64::new(u64::MAX).unwrap(),
        sealing_key_id: 0,
    };
    let sealer = TokenSealer::new();
    let t = sealer.seal(&src, &h, b"plan", 5).unwrap();
    let want = Expect {
        kind: TokenKind::ReadPlan,
        authority,
        scope: s,
        bucket: h.bucket,
        scope_generation: 7,
        now_ms: 5,
    };
    assert_eq!(sealer.open(&src, &t, &want).unwrap().as_slice(), b"plan");
    assert!(
        sealer
            .open(
                &src,
                &t,
                &Expect {
                    scope: other,
                    ..want
                }
            )
            .is_err()
    );
    // the seal ring opens what the seed tool seals under the same key file, and only for its credential
    let cid = CredentialId::from_bytes([0x43; 16]).unwrap();
    let sealed = seal_secret(
        &Zeroizing::new([0x6B; 32]),
        1,
        s,
        cid,
        &Zeroizing::new([0x5A; SECRET_LEN]),
        &aws_lc_rs::rand::SystemRandom::new(),
    )
    .unwrap();
    assert_eq!(*src.open(s, cid, &sealed).unwrap(), [0x5A; SECRET_LEN]);
    assert!(
        src.open(s, CredentialId::from_bytes([0x44; 16]).unwrap(), &sealed)
            .is_err()
    );
    // key bytes never render
    let shown = format!("{src:?}");
    assert!(!shown.contains("124") && !shown.contains("107"), "{shown}");
}

#[test]
fn deny_every_field_rule_names_its_key_and_never_a_value() {
    let d = Dir::new("fields");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    type Edit = fn(&mut serde_json::Value);
    let cases: [(&str, Edit, &str); 10] = [
        (
            "unknown top-level key",
            |v| v["dev_mode"] = true.into(),
            "DEP_CONFIG_UNKNOWN_KEY",
        ),
        (
            "unknown nested key",
            |v| v["namespaces"][0]["fallback"] = 1.into(),
            "DEP_CONFIG_UNKNOWN_KEY",
        ),
        (
            "schema",
            |v| v["schema"] = "nv-stx.bed-metadata-source.v2".into(),
            "DEP_CONFIG_INVALID",
        ),
        (
            "trust_domain",
            |v| v["trust_domain"] = "dev-t2".into(),
            "DEP_CONFIG_INVALID",
        ),
        (
            "profile",
            |v| v["namespaces"][0]["default_bucket_profile"] = "zstd".into(),
            "DEP_CONFIG_INVALID",
        ),
        (
            "generation 0",
            |v| v["endpoints"][0]["generation"] = 0.into(),
            "DEP_CONFIG_INVALID",
        ),
        (
            "tenant_mirror 0",
            |v| v["namespaces"][0]["tenant_mirror"] = 0.into(),
            "DEP_CONFIG_INVALID",
        ),
        (
            "non-canonical ID",
            |v| v["cluster"] = "CL_X".into(),
            "DEP_CONFIG_INVALID",
        ),
        (
            "active not in ring",
            |v| v["token_root_active"] = 2.into(),
            "DEP_CONFIG_INVALID",
        ),
        (
            "ring state",
            |v| v["token_root"][0]["state"] = "on".into(),
            "DEP_CONFIG_INVALID",
        ),
    ];
    for (what, edit, rule) in cases {
        let mut v = base.clone();
        edit(&mut v);
        let e = load(&v).expect_err(what);
        assert_eq!(e.rule(), rule, "{what}: {e}");
        // the message names a key or a position, never the refused value
        let msg = e.to_string();
        for leak in ["zstd", "CL_X", "dev-t2"] {
            assert!(!msg.contains(leak), "{what}: {msg}");
        }
    }
    // duplicates make an answer depend on list order: refused
    let mut v = base.clone();
    let row = v["endpoints"][0].clone();
    v["endpoints"].as_array_mut().unwrap().push(row);
    assert!(load(&v).is_err());
    let mut v = base.clone();
    let row = v["namespaces"][0].clone();
    v["namespaces"].as_array_mut().unwrap().push(row);
    assert!(load(&v).is_err());
    // PRESERVE pair: the base document loads
    assert!(load(&base).is_ok());
}

#[test]
fn c5_key_files_are_private_regular_and_exact() {
    let d = Dir::new("keys");
    let (token, seal) = keys(&d);
    let target = d.file("target", &hex_key(0x6B), 0o600);
    let link = d.0.join("link");
    symlink(&target, &link).unwrap();
    let hex = "is not exactly 64 lowercase hex characters";
    let cases: [(&str, PathBuf, &str); 9] = [
        (
            "world-readable",
            d.file("open", &hex_key(0x6B), 0o644),
            "must be mode 0600 or tighter",
        ),
        ("symlink", link, "must be a regular file (no symlink)"),
        ("63 hex", d.file("short", &hex_key(0x6B)[..63], 0o600), hex),
        ("raw 32 bytes", d.file("raw", &[0x6B; 32], 0o600), hex),
        (
            "uppercase hex",
            d.file("upper", "6B".repeat(32).as_bytes(), 0o600),
            hex,
        ),
        (
            "65 bytes",
            d.file("long", &[hex_key(0x6B), b"0".to_vec()].concat(), 0o600),
            hex,
        ),
        (
            "66 bytes",
            d.file("longer", &[hex_key(0x6B), b"00".to_vec()].concat(), 0o600),
            "is longer than its format allows",
        ),
        (
            "relative",
            PathBuf::from("seal-1"),
            "must be an absolute path",
        ),
        ("missing", d.0.join("absent"), "cannot be read"),
    ];
    for (what, path, rule) in cases {
        let v = doc(&token, &path);
        match load(&v) {
            Err(BedSourceError::KeyFile { path: p, rule: r }) => {
                assert_eq!((p, r), (path, rule), "{what}");
            }
            other => panic!("{what}: {other:?}"),
        }
    }
    // the symlink's own target is accepted (PRESERVE pair of the symlink case), as is the original, and one trailing
    // newline (as a text tool may write it); the decoded key is the key the hex names
    assert!(load(&doc(&token, &target)).is_ok());
    assert!(load(&doc(&token, &seal)).is_ok());
    let nl = d.file("seal-nl", &[hex_key(0x6B), b"\n".to_vec()].concat(), 0o600);
    assert!(load(&doc(&token, &nl)).is_ok());
    assert_eq!(*read_key_file(&seal).unwrap(), [0x6B; 32]);
    // a file larger than 64 KiB is refused before it is parsed
    let big = d.file("big.json", &vec![b' '; 64 * 1024 + 1], 0o600);
    assert!(matches!(
        BedConfigSource::load(&big, &dev_t1()),
        Err(BedSourceError::File { .. })
    ));
    let ok = d.file(
        "ok.json",
        &serde_json::to_vec(&doc(&token, &seal)).unwrap(),
        0o600,
    );
    assert!(BedConfigSource::load(&ok, &dev_t1()).is_ok());
}

#[test]
fn the_host_clock_answers_after_1970() {
    assert!(
        BedHostClock
            .now_ms()
            .is_some_and(|ms| ms > 1_700_000_000_000)
    );
    assert_eq!(BedConfigSource::marker_len(), 24);
}
