//! `bed_source`, both halves (the XO's Q1 (b) ruling, C1, C2, C4, C5; SEAM-03 0.21 OD-MD-29).
//!
//! The trust-domain gate is exercised with real certificate chains (rcgen, verified by SEAM-13's `VerifiedLeaf`), never
//! with a string; the key files are real 0600 files in a private temporary directory.
// the B1 tests report on stderr which environment arm ran, and NO DATA when an arm cannot run here (the unshare -U
// children speak to their parent through it too)
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr
)]

use super::*;
// (S1.23 P6) the parser's types moved to `catalog`; the tests still build the same documents and stand-ins
use crate::lb_adapter::PrincipalFacts;
use crate::token_seal::{Expect, TokenSealer};
use core::num::NonZeroU16;
use nv_stx_auth::s3cred::seal::seal_secret;
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::names::LeafUsage;
use nv_stx_metadata::lb_adapter::{MembershipFact, ReadAudit};
use nv_stx_types::Selection;
use nv_stx_types::ServiceRole;
use nv_stx_types::generation::{
    InstanceGeneration, NamespaceEpoch, ProfileVersion, ProviderProfileGeneration,
};
use nv_stx_types::id::{InstanceId, NamespaceId, NamespaceProfileId, TenantId};
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::profile::TrustClass;
use nv_stx_types::token::{TokenHeader, TokenKind};
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, UnixTime};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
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

/// A valid SEAM-03 0.25 `namespace_authority` object, every field explicit.
fn authority_json() -> serde_json::Value {
    serde_json::json!({
        "profile_id": NamespaceProfileId::from_bytes([0x60; 16]).unwrap().to_text(),
        "profile_version": 2,
        "trust_class": "trusted-infrastructure",
        "namespace_epoch": 3,
        "storage_format_version": 1,
        "authz_selection": "0001",
        "read_audit": "not-required",
        "storage_provider_profile_generation": 5,
    })
}

/// The stand-in `authority_json` describes, built from the seam's types, not from the parser.
fn authority() -> NamespaceAuthorityStandIn {
    NamespaceAuthorityStandIn {
        profile_id: NamespaceProfileId::from_bytes([0x60; 16]).unwrap(),
        profile_version: ProfileVersion::new(2).unwrap(),
        trust_class: TrustClass::TrustedInfrastructure,
        namespace_epoch: NamespaceEpoch::new(3).unwrap(),
        storage_format_version: NonZeroU16::new(1).unwrap(),
        authz_selection: Selection::None,
        read_audit: ReadAudit::NotRequired,
        storage_provider_profile_generation: ProviderProfileGeneration::new(5).unwrap(),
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
                "kind": "local-user",
                "home": format!("tenant:{}", tn()),
                "membership": "active",
            }],
            "owner": PrincipalId::from_bytes([0x5B; 16]).unwrap().to_text(),
            "default_bucket_profile": "none",
            "namespace_authority": authority_json(),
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

/// The uid view of a mapped process: this process's own uid, and an overflow uid that can never equal it (`u32::MAX`,
/// the invalid uid `(uid_t)-1`). Every test except the real-view one loads with it, so each rule is proven in every
/// environment, the aarch64 leg's unmapped user namespace included (nv-stx-lb's `config/tests.rs` pattern).
fn mapped_uids() -> Result<ProcessIds, &'static str> {
    let me = process_uids()?.euid;
    Ok(ids(me, u32::MAX))
}

/// A simulated view of this process's ids (the test seam; the product takes its view from `proc_ids::current`).
const fn ids(euid: u32, overflow: u32) -> ProcessIds {
    ProcessIds { euid, overflow }
}

/// Whether this process runs in a user namespace that does not map its uid. The oracle is `/proc/self/uid_map`, which
/// has no lines in that case, a source the product does not read; the test asserts it agrees with the product's
/// `me == overflowuid` view. Two setups no leg has today break that agreement and panic here instead of reporting NO
/// DATA: a mapped namespace whose map does not cover this euid, and tests run as the overflow uid itself (65534).
fn unmapped() -> bool {
    let map = std::fs::read_to_string("/proc/self/uid_map").expect("harness: /proc/self/uid_map");
    let unmapped = map.lines().next().is_none();
    let ProcessIds { euid: me, overflow } = process_uids().expect("harness: the process uid view");
    assert_eq!(
        unmapped,
        me == overflow,
        "uid_map ({} lines) disagrees with me={me} overflowuid={overflow}",
        map.lines().count()
    );
    unmapped
}

fn load(v: &serde_json::Value) -> Result<BedConfigSource, BedSourceError> {
    BedConfigSource::from_json_with(&serde_json::to_vec(v).unwrap(), &dev_t1(), mapped_uids)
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
    // (SEAM-03 0.32) the row's facts, exactly as written, for that (namespace, principal) only
    let p0f = PrincipalId::from_bytes([0x0F; 16]).unwrap();
    // (§12 D13) with the generation of that same tuple (9), served together
    assert_eq!(
        src.principal_facts(&s, &p0f),
        Some(FencedFacts {
            facts: PrincipalFacts {
                kind: PrincipalKind::LocalUser,
                home: PrincipalHome::Tenant(s.tenant),
                membership: MembershipFact::Active,
            },
            mirror_generation: NonZeroU64::new(9).unwrap(),
        })
    );
    assert_eq!(
        src.principal_facts(&s, &PrincipalId::from_bytes([0x5B; 16]).unwrap()),
        None
    );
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
    assert_eq!(src.principal_facts(&other, &p0f), None);
    // the shared source forwards the same facts
    let shared = SharedBedSource::new(load(&doc(&token, &seal)).unwrap());
    assert_eq!(
        shared.principal_facts(&s, &p0f),
        src.principal_facts(&s, &p0f)
    );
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

/// SEAM-03 0.32 §3.16 item (e): every principal fact is required and explicit. A missing one (a pre-0.32 file) is
/// refused by its key with the re-seed fix, a bad one by its key, and a tenant home other than the row's own tenant is
/// refused at load (SEAM-02 INV-DM-30), never a value echoed and never a default.
#[test]
fn deny_principal_facts_missing_bad_or_foreign_named_by_key() {
    let d = Dir::new("facts");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    let foreign = format!(
        "tenant:{}",
        TenantId::from_bytes([0x12; 16]).unwrap().to_text()
    );
    let row = |v: &mut serde_json::Value| -> serde_json::Value {
        v["namespaces"][0]["principal_mirrors"][0].take()
    };
    let cases: Vec<(&str, serde_json::Value, &str, bool)> = vec![
        // (what, the row with the edit, the key named, whether the message names the re-seed)
        ("kind missing", serde_json::Value::Null, "kind", true),
        ("home missing", serde_json::Value::Null, "home", true),
        (
            "membership missing",
            serde_json::Value::Null,
            "membership",
            true,
        ),
        ("kind unknown", "svc-acct".into(), "kind", false),
        ("kind wrong case", "Local-User".into(), "kind", false),
        ("home variant", "realm:x".into(), "home", false),
        (
            "home tenant not canonical",
            "tenant:TN_X".into(),
            "home",
            false,
        ),
        ("home foreign tenant", foreign.clone().into(), "home", false),
        (
            "membership unknown",
            "suspended".into(),
            "membership",
            false,
        ),
    ];
    for (what, value, key, reseed) in cases {
        let mut v = base.clone();
        let mut r = row(&mut v);
        if value.is_null() {
            r.as_object_mut().unwrap().remove(key);
        } else {
            r[key] = value;
        }
        v["namespaces"][0]["principal_mirrors"][0] = r;
        let e = load(&v).expect_err(what);
        assert_eq!(e.rule(), "DEP_CONFIG_INVALID", "{what}: {e}");
        let msg = e.to_string();
        assert!(
            msg.contains(&format!("namespaces[].principal_mirrors[].{key}")),
            "{what}: {msg}"
        );
        assert_eq!(msg.contains("re-seed"), reseed, "{what}: {msg}");
        for leak in [
            "svc-acct",
            "Local-User",
            "realm",
            "TN_X",
            "suspended",
            foreign.as_str(),
        ] {
            assert!(!msg.contains(leak), "{what}: {msg}");
        }
    }
    // PRESERVE: an inactive local user and a system-homed service account load exactly as written
    let mut v = base.clone();
    let mut r = row(&mut v);
    r["membership"] = "inactive".into();
    v["namespaces"][0]["principal_mirrors"][0] = r;
    let p0f = PrincipalId::from_bytes([0x0F; 16]).unwrap();
    assert_eq!(
        load(&v)
            .unwrap()
            .principal_facts(&scope(), &p0f)
            .map(|f| f.facts),
        Some(PrincipalFacts {
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(scope().tenant),
            membership: MembershipFact::Inactive,
        })
    );
    for (text, kind) in [
        ("service-account", PrincipalKind::ServiceAccount),
        ("mapped-external", PrincipalKind::MappedExternal),
        ("service-identity", PrincipalKind::ServiceIdentity),
        ("node-maintenance", PrincipalKind::NodeMaintenance),
    ] {
        let mut v = base.clone();
        let mut r = row(&mut v);
        r["kind"] = text.into();
        r["home"] = "system".into();
        v["namespaces"][0]["principal_mirrors"][0] = r;
        assert_eq!(
            load(&v)
                .unwrap()
                .principal_facts(&scope(), &p0f)
                .map(|f| f.facts),
            Some(PrincipalFacts {
                kind,
                home: PrincipalHome::System,
                membership: MembershipFact::Active,
            }),
            "{text}"
        );
    }
}

/// SEAM-03 0.25 (OD-MD-36; lane nv-stx8's C3, plan-check M1): the namespace authority stand-in loads exactly as written
/// and is served only for its own scope; every field is required, checked by the wire rules at load, and refused with
/// its key named, never a value; `confidential-namespace` refuses the file.
#[test]
fn the_namespace_authority_stand_in_is_explicit_and_checked_at_load() {
    let d = Dir::new("authority");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    // PRESERVE: served for its scope only (INV-MD-02), and the selected-provider and required-audit forms load
    let src = load(&base).unwrap();
    assert_eq!(src.namespace_authority(&scope()), Some(authority()));
    let other = NamespaceScope {
        tenant: TenantId::from_bytes([0x12; 16]).unwrap(),
        namespace: scope().namespace,
    };
    assert_eq!(src.namespace_authority(&other), None);
    // D9 E3 (exec reads): PRESERVE the scope's endpoint rows at their generation; DENY another tenant's same
    // namespace ID
    let eid = EndpointId::from_bytes([0x45; 16]).unwrap();
    assert_eq!(
        src.endpoints_of(&scope()),
        vec![(eid, EndpointGeneration::new(7).unwrap())]
    );
    assert!(src.endpoints_of(&other).is_empty());
    let provider = format!(
        "0002{}{}{}",
        "61".repeat(16),
        "62".repeat(16),
        "63".repeat(32)
    );
    let mut v = base.clone();
    v["namespaces"][0]["namespace_authority"]["authz_selection"] = provider.into();
    v["namespaces"][0]["namespace_authority"]["read_audit"] = "required".into();
    v["namespaces"][0]["namespace_authority"]["storage_format_version"] = 65_535.into();
    let got = load(&v).unwrap().namespace_authority(&scope()).unwrap();
    assert_eq!(got.read_audit, ReadAudit::Required);
    assert_eq!(got.storage_format_version.get(), 65_535);
    assert!(matches!(got.authz_selection, Selection::Selected(_)));
    // DENY: a missing object or field is a load error, never a code default (C3); an unknown key is too
    for missing in [
        "profile_id",
        "profile_version",
        "trust_class",
        "namespace_epoch",
        "storage_format_version",
        "authz_selection",
        "read_audit",
        "storage_provider_profile_generation",
    ] {
        let mut v = base.clone();
        v["namespaces"][0]["namespace_authority"]
            .as_object_mut()
            .unwrap()
            .remove(missing);
        let e = load(&v).expect_err(missing);
        assert_eq!(e.rule(), "DEP_CONFIG_UNKNOWN_KEY", "{missing}: {e}");
    }
    let mut v = base.clone();
    v["namespaces"][0]
        .as_object_mut()
        .unwrap()
        .remove("namespace_authority");
    assert!(
        load(&v).is_err(),
        "a namespace without its authority object"
    );
    let mut v = base.clone();
    v["namespaces"][0]["namespace_authority"]["default"] = true.into();
    assert_eq!(load(&v).unwrap_err().rule(), "DEP_CONFIG_UNKNOWN_KEY");
    // DENY: each field's rule, named by key, never by value
    let cases: [(&str, serde_json::Value, &str); 16] = [
        ("profile_id", 1.into(), "DEP_CONFIG_UNKNOWN_KEY"),
        (
            "profile_id",
            "np_x".into(),
            "namespace_authority.profile_id",
        ),
        (
            "profile_version",
            0.into(),
            "namespace_authority.profile_version",
        ),
        (
            "trust_class",
            "confidential-namespace".into(),
            "namespace_authority.trust_class",
        ),
        (
            "trust_class",
            "untrusted".into(),
            "namespace_authority.trust_class",
        ),
        (
            "namespace_epoch",
            0.into(),
            "namespace_authority.namespace_epoch",
        ),
        (
            "storage_format_version",
            0.into(),
            "namespace_authority.storage_format_version",
        ),
        (
            "storage_format_version",
            65_536.into(),
            "namespace_authority.storage_format_version",
        ),
        (
            "authz_selection",
            "".into(),
            "namespace_authority.authz_selection",
        ),
        (
            "authz_selection",
            "000100".into(),
            "namespace_authority.authz_selection",
        ),
        (
            "authz_selection",
            "0003".into(),
            "namespace_authority.authz_selection",
        ),
        (
            "authz_selection",
            "0000".into(),
            "namespace_authority.authz_selection",
        ),
        (
            "authz_selection",
            "00A1".into(),
            "namespace_authority.authz_selection",
        ),
        (
            "read_audit",
            "unspecified".into(),
            "namespace_authority.read_audit",
        ),
        ("read_audit", 0.into(), "DEP_CONFIG_UNKNOWN_KEY"),
        (
            "storage_provider_profile_generation",
            0.into(),
            "namespace_authority.storage_provider_profile_generation",
        ),
    ];
    for (key, value, expect) in cases {
        let mut v = base.clone();
        v["namespaces"][0]["namespace_authority"][key] = value.clone();
        let e = load(&v).expect_err(key);
        if expect == "DEP_CONFIG_UNKNOWN_KEY" {
            assert_eq!(e.rule(), expect, "{key}={value}: {e}");
        } else {
            assert_eq!(e.rule(), "DEP_CONFIG_INVALID", "{key}={value}: {e}");
            assert!(e.to_string().contains(expect), "{key}={value}: {e}");
        }
        // the refused value never reaches the message
        if let Some(s) = value.as_str().filter(|s| s.len() > 2) {
            assert!(!e.to_string().contains(s), "{key}: {e}");
        }
    }
    // PRESERVE pair: the base document still loads
    assert!(load(&base).is_ok());
}

/// SEAM-03 0.25: the exact fragment shape `examples/bed-seed-credential/seed.rs` writes loads (copied here because the
/// fragment is built inside the example; keep the two in step).
#[test]
fn the_seed_tool_fragment_shape_loads() {
    let d = Dir::new("seed-shape");
    let (token, seal) = keys(&d);
    let principal = PrincipalId::from_bytes([0x5C; 16]).unwrap();
    let profile = NamespaceProfileId::from_bytes([0x5D; 16]).unwrap();
    let fragment = |read_audit: &str| {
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
                "tenant_mirror": 1,
                "principal_mirrors": [{
                    "principal": principal.to_text(),
                    "generation": 1,
                    "kind": "local-user",
                    "home": format!("tenant:{}", tn()),
                    "membership": "active",
                }],
                "owner": principal.to_text(),
                "default_bucket_profile": "none",
                "namespace_authority": {
                    "profile_id": profile.to_text(),
                    "profile_version": 1,
                    "trust_class": "trusted-infrastructure",
                    "namespace_epoch": 1,
                    "storage_format_version": 1,
                    "authz_selection": "0001",
                    "read_audit": read_audit,
                    "storage_provider_profile_generation": 1,
                },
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
    };
    for (text, want) in [
        ("not-required", ReadAudit::NotRequired),
        ("required", ReadAudit::Required),
    ] {
        let bytes = serde_json::to_vec_pretty(&fragment(text)).unwrap();
        let src = BedConfigSource::from_json_with(&bytes, &dev_t1(), mapped_uids).unwrap();
        let a = src.namespace_authority(&scope()).unwrap();
        assert_eq!(
            (a.profile_id, a.read_audit, a.authz_selection),
            (profile, want, Selection::None)
        );
    }
}

fn holder_node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn holder_instance(b: u8, g: u64) -> InstanceRef {
    InstanceRef {
        id: InstanceId::from_bytes([b; 16]).unwrap(),
        generation: InstanceGeneration::new(g).unwrap(),
    }
}

/// One `holders[]` row in the file's text form.
fn holder_row(node: u8, instance: u8, g: u64) -> serde_json::Value {
    serde_json::json!({
        "node": holder_node(node).to_text(),
        "instance": InstanceId::from_bytes([instance; 16]).unwrap().to_text(),
        "instance_generation": g,
    })
}

/// The base file with `rows` as its `holders[]`.
fn with_holders(base: &serde_json::Value, rows: Vec<serde_json::Value>) -> serde_json::Value {
    let mut v = base.clone();
    v["holders"] = serde_json::Value::Array(rows);
    v
}

/// The one refusal of a `holders[]` list that names a node or an instance twice: the key and the rule, never a value.
fn assert_holders_twice(got: Result<BedConfigSource, BedSourceError>, what: &str) {
    match got {
        Err(e @ BedSourceError::Field { .. }) => {
            assert_eq!(
                e,
                BedSourceError::Field {
                    key: "holders[]",
                    rule: "lists a node or an instance twice",
                },
                "{what}"
            );
            assert_eq!(e.rule(), "DEP_CONFIG_INVALID", "{what}");
        }
        Err(other) => panic!("{what}: {other:?}"),
        Ok(_) => panic!("{what}: a holders[] list that names one twice was accepted"),
    }
}

#[test]
fn preserve_holders_answer_each_listed_node_its_instance() {
    // The bed's holder directory (node -> storage InstanceRef) for ResolveRead, OD-MD-29 item (9)
    let d = Dir::new("holders-ok");
    let (token, seal) = keys(&d);
    let v = with_holders(
        &doc(&token, &seal),
        vec![holder_row(0x61, 0x71, 3), holder_row(0x62, 0x72, 1)],
    );
    let src = load(&v).unwrap();
    // PRESERVE: each listed node answers its own instance at its listed generation
    assert_eq!(
        src.instance_of(&holder_node(0x61)),
        Some(holder_instance(0x71, 3))
    );
    assert_eq!(
        src.instance_of(&holder_node(0x62)),
        Some(holder_instance(0x72, 1))
    );
    // DENY: a node the list does not name has no holder, never another row's instance; the lb assignment's node
    // (0x4C) is not a holder either (the two lists are separate)
    assert_eq!(src.instance_of(&holder_node(0x63)), None);
    assert_eq!(src.instance_of(&holder_node(0x4C)), None);
}

#[test]
fn assigned_namespaces_answer_only_the_asked_nodes_rows() {
    // D9-4 pilot: storage widens an lb's `pool` decision scope only through these rows (row 1 of exec::admit)
    let d = Dir::new("assigned-ns");
    let (token, seal) = keys(&d);
    let mut v = doc(&token, &seal);
    let other = |b: u8| NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([b; 16]).unwrap(),
    };
    let row = |node: u8, s: NamespaceScope| {
        serde_json::json!({
            "node": NodeId::from_bytes([node; 16]).unwrap().to_text(),
            "tenant": s.tenant.to_text(),
            "namespace": s.namespace.to_text(),
        })
    };
    v["assignments"] = serde_json::json!([
        row(0x4C, scope()),
        row(0x4D, other(0x33)),
        row(0x4C, other(0x44)),
    ]);
    let src = load(&v).unwrap();
    let lb = NodeId::from_bytes([0x4C; 16]).unwrap();
    // PRESERVE: the lb node's own rows, in file order
    assert_eq!(src.assigned_namespaces(&lb), vec![scope(), other(0x44)]);
    // DENY: another node's namespace never joins the lb node's set, and an unassigned node gets nothing
    assert!(!src.assigned_namespaces(&lb).contains(&other(0x33)));
    assert_eq!(
        src.assigned_namespaces(&NodeId::from_bytes([0x4D; 16]).unwrap()),
        vec![other(0x33)]
    );
    assert!(
        src.assigned_namespaces(&NodeId::from_bytes([0x4E; 16]).unwrap())
            .is_empty()
    );
}

#[test]
fn namespaces_lists_the_files_namespaces_whatever_the_assignment_rows_say() {
    // bed run hbed (9 November 2026): the rows named only the lb's node, so the storage start-time checks that took
    // the pool node's assigned namespaces saw none; `namespaces()` is the file's whole namespaces[] list
    let d = Dir::new("all-ns");
    let (token, seal) = keys(&d);
    let mut v = doc(&token, &seal);
    v["assignments"] = serde_json::json!([{
        "node": NodeId::from_bytes([0x4C; 16]).unwrap().to_text(),
        "tenant": scope().tenant.to_text(),
        "namespace": scope().namespace.to_text(),
    }]);
    let src = load(&v).unwrap();
    assert!(
        src.assigned_namespaces(&NodeId::from_bytes([0x4E; 16]).unwrap())
            .is_empty()
    );
    let all = src.namespaces();
    assert!(all.contains(&scope()), "{all:?}");
    let listed = v["namespaces"].as_array().map_or(0, Vec::len);
    assert_eq!(all.len(), listed);
}

#[test]
fn deny_holders_listing_a_node_twice() {
    let d = Dir::new("holders-node-twice");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    // DENY: one node, two instances (the answer would depend on list order)
    assert_holders_twice(
        load(&with_holders(
            &base,
            vec![holder_row(0x61, 0x71, 1), holder_row(0x61, 0x72, 1)],
        )),
        "node 0x61 twice",
    );
    // PRESERVE pair: the same two instances on two nodes
    assert!(
        load(&with_holders(
            &base,
            vec![holder_row(0x61, 0x71, 1), holder_row(0x62, 0x72, 1)],
        ))
        .is_ok()
    );
}

#[test]
fn deny_holders_listing_an_instance_twice() {
    let d = Dir::new("holders-instance-twice");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    // DENY: one instance (same ID, same generation) on two nodes
    assert_holders_twice(
        load(&with_holders(
            &base,
            vec![holder_row(0x61, 0x71, 1), holder_row(0x62, 0x71, 1)],
        )),
        "instance 0x71 twice",
    );
    // PRESERVE pair: two instances on the same two nodes
    assert!(
        load(&with_holders(
            &base,
            vec![holder_row(0x61, 0x71, 1), holder_row(0x62, 0x72, 1)],
        ))
        .is_ok()
    );
}

#[test]
fn deny_holders_listing_an_instance_twice_at_two_generations() {
    // §3.16 item (e) of SEAM-03 (0.22): "each node and each instance at most once". An instance is its InstanceId; the
    // generation fences it (SEAM-02 InstanceRef), so one ID at two generations is still one instance listed twice. The
    // bed refuses it here; ResolveRead, which merges candidates by InstanceId, would refuse such a port answer with
    // ERR_INTERNAL
    let d = Dir::new("holders-instance-two-gens");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    assert_holders_twice(
        load(&with_holders(
            &base,
            vec![holder_row(0x61, 0x71, 1), holder_row(0x62, 0x71, 2)],
        )),
        "instance 0x71 at generations 1 and 2",
    );
}

#[test]
fn deny_holders_row_with_an_unknown_key() {
    let d = Dir::new("holders-unknown-key");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    let mut row = holder_row(0x61, 0x71, 1);
    row["pool"] = "p1".into();
    // DENY: an unknown key in a row is a shape refusal (the parser's position only, never the key's value)
    match load(&with_holders(&base, vec![row])) {
        Err(e @ BedSourceError::Shape { .. }) => {
            assert_eq!(e.rule(), "DEP_CONFIG_UNKNOWN_KEY");
            assert!(!e.to_string().contains("p1"), "{e}");
        }
        other => panic!("an unknown holders[] key: {:?}", other.map(|_| ())),
    }
    // DENY: a row's generation 0 names its key and rule
    assert_eq!(
        load(&with_holders(&base, vec![holder_row(0x61, 0x71, 0)])).map(|_| ()),
        Err(BedSourceError::Field {
            key: "holders[].instance_generation",
            rule: "is 0; a generation starts at 1",
        })
    );
    // PRESERVE pair: the same row without the unknown key loads
    assert!(load(&with_holders(&base, vec![holder_row(0x61, 0x71, 1)])).is_ok());
}

#[test]
fn holders_absent_or_empty_give_no_candidates() {
    // D-open-2: no holder list is zero candidates (the LB falls back), never an error and never a guess
    let d = Dir::new("holders-none");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    assert!(
        base.get("holders").is_none(),
        "the base file lists no holders"
    );
    for (what, v) in [
        ("absent", base.clone()),
        ("empty", with_holders(&base, vec![])),
    ] {
        let src = load(&v).unwrap_or_else(|e| panic!("{what}: {e}"));
        for n in [0x61, 0x4C, 0x42] {
            assert_eq!(
                src.instance_of(&holder_node(n)),
                None,
                "{what}: node {n:#x}"
            );
        }
    }
}

// --- SEAM-03 0.28 (D9 E2b-0, OD-MD-29 item (11)): the bed pool rows, lane nv-stx's Q1 ruling of 5 November 2026 ---

fn pool_id(b: u8) -> nv_stx_types::id::PoolId {
    nv_stx_types::id::PoolId::from_bytes([b; 16]).unwrap()
}

/// The canonical text of the fs UUID `[b; 16]`: lowercase 8-4-4-4-12.
fn uuid_text(b: u8) -> String {
    let h = format!("{b:02x}");
    format!(
        "{}-{}-{}-{}-{}",
        h.repeat(4),
        h.repeat(2),
        h.repeat(2),
        h.repeat(2),
        h.repeat(6)
    )
}

/// One `pools[]` row in the file's text form.
fn pool_row(node: u8, mount: &str, pool: u8, uuid: u8, attachment: &str) -> serde_json::Value {
    serde_json::json!({
        "node": holder_node(node).to_text(),
        "mount": mount,
        "pool": pool_id(pool).to_text(),
        "fs_uuid": uuid_text(uuid),
        "attachment": attachment,
    })
}

/// The row `pool_row` describes, built from the seam's types, not from the parser.
fn bed_row(
    node: u8,
    mount: &str,
    pool: u8,
    uuid: u8,
    attachment: nv_stx_format::desc::AttachmentClass,
) -> BedPoolRow {
    BedPoolRow {
        node: holder_node(node),
        mount: PathBuf::from(mount),
        pool: pool_id(pool),
        fs_uuid: [uuid; 16],
        attachment,
    }
}

/// The base file with `holders` and `rows` as its `pools[]`.
fn with_pools(
    base: &serde_json::Value,
    holders: Vec<serde_json::Value>,
    rows: Vec<serde_json::Value>,
) -> serde_json::Value {
    let mut v = with_holders(base, holders);
    v["pools"] = serde_json::Value::Array(rows);
    v
}

/// The bed shape: one holder, node 0x61 (instance 0x71), and `rows` as its pools.
fn on_bed(base: &serde_json::Value, rows: Vec<serde_json::Value>) -> serde_json::Value {
    with_pools(base, vec![holder_row(0x61, 0x71, 1)], rows)
}

/// A pool-row refusal: exactly `Field { key, rule }`, a configuration refusal, and the refused value `bad` never in
/// the message.
fn assert_pools_field(
    got: Result<BedConfigSource, BedSourceError>,
    key: &'static str,
    rule: &'static str,
    bad: &str,
    what: &str,
) {
    match got {
        Err(e) => {
            assert_eq!(e, BedSourceError::Field { key, rule }, "{what}");
            assert_eq!(e.rule(), "DEP_CONFIG_INVALID", "{what}");
            if bad.len() > 2 {
                assert!(!e.to_string().contains(bad), "{what}: {e}");
            }
        }
        Ok(_) => panic!("{what}: accepted"),
    }
}

/// A shape refusal (unknown or missing key): the parser's position only.
fn assert_pools_shape(got: Result<BedConfigSource, BedSourceError>, what: &str) {
    match got {
        Err(e @ BedSourceError::Shape { .. }) => assert_eq!(e.rule(), "DEP_CONFIG_UNKNOWN_KEY"),
        Err(other) => panic!("{what}: {other:?}"),
        Ok(_) => panic!("{what}: accepted"),
    }
}

#[test]
fn pools_absent_or_empty_are_zero_pools() {
    // an absent or empty `pools` is zero pools, so every existing file still loads (no DENY half: nothing to refuse)
    let d = Dir::new("pools-none");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    assert!(base.get("pools").is_none(), "the base file lists no pools");
    let mut no_assignments = with_pools(&base, vec![holder_row(0x61, 0x71, 1)], vec![]);
    no_assignments["assignments"] = serde_json::json!([]);
    for (what, v) in [
        ("absent", base.clone()),
        ("empty", with_pools(&base, vec![], vec![])),
        ("empty with a holder", on_bed(&base, vec![])),
        ("empty with no assignment", no_assignments),
    ] {
        let src = load(&v).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(src.pools().is_empty(), "{what}");
        assert!(src.pool_nodes().is_empty(), "{what}");
    }
}

#[test]
fn deny_pools_listing_a_pool_twice() {
    let d = Dir::new("pools-pool-twice");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    // DENY: one pool ID on two rows (distinct mounts and fs UUIDs, so only the pool rule can refuse)
    assert_pools_field(
        load(&on_bed(
            &base,
            vec![
                pool_row(0x61, "/mnt/a", 0x81, 0xa1, "host-exported"),
                pool_row(0x61, "/mnt/b", 0x81, 0xa2, "host-exported"),
            ],
        )),
        "pools[].pool",
        "is listed twice",
        &pool_id(0x81).to_text(),
        "pool twice",
    );
    // PRESERVE: the same two rows with distinct pools load, in file order
    let src = load(&on_bed(
        &base,
        vec![
            pool_row(0x61, "/mnt/b", 0x82, 0xa2, "dpu-pcie"),
            pool_row(0x61, "/mnt/a", 0x81, 0xa1, "host-exported"),
        ],
    ))
    .unwrap();
    use nv_stx_format::desc::AttachmentClass as A;
    assert_eq!(
        src.pools(),
        [
            bed_row(0x61, "/mnt/b", 0x82, 0xa2, A::DpuPcie),
            bed_row(0x61, "/mnt/a", 0x81, 0xa1, A::HostExported),
        ]
    );
}

#[test]
fn deny_pools_with_equal_or_nested_mounts() {
    let d = Dir::new("pools-nested");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    let two = |a: &str, b: &str| {
        load(&on_bed(
            &base,
            vec![
                pool_row(0x61, a, 0x81, 0xa1, "host-exported"),
                pool_row(0x61, b, 0x82, 0xa2, "host-exported"),
            ],
        ))
    };
    // DENY: an equal mount, and a nested one in either order (no pool root lies under another)
    for (a, b) in [
        ("/mnt/a", "/mnt/a"),
        ("/mnt/a", "/mnt/a/b"),
        ("/mnt/a/b", "/mnt/a"),
    ] {
        assert_pools_field(
            two(a, b),
            "pools[].mount",
            "repeats or nests another row's mount",
            "/mnt/a",
            &format!("{a} + {b}"),
        );
    }
    // PRESERVE: siblings whose text shares a prefix are not nested (component-wise, never a string prefix)
    let src = two("/mnt/a", "/mnt/ab").unwrap();
    assert_eq!(src.pools().len(), 2);
}

#[test]
fn deny_pools_listing_an_fs_uuid_twice() {
    let d = Dir::new("pools-uuid-twice");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    let two = |u: u8| {
        load(&on_bed(
            &base,
            vec![
                pool_row(0x61, "/mnt/a", 0x81, 0xa1, "host-exported"),
                pool_row(0x61, "/mnt/b", 0x82, u, "host-exported"),
            ],
        ))
    };
    // DENY: one filesystem on two rows (distinct pools and mounts, so only the fs UUID rule can refuse)
    assert_pools_field(
        two(0xa1),
        "pools[].fs_uuid",
        "is listed twice",
        &uuid_text(0xa1),
        "fs_uuid twice",
    );
    // PRESERVE: distinct fs UUIDs
    let src = two(0xa2).unwrap();
    assert_eq!(
        src.pools().iter().map(|p| p.fs_uuid).collect::<Vec<_>>(),
        [[0xa1; 16], [0xa2; 16]]
    );
}

#[test]
fn deny_pools_fs_uuid_not_canonical() {
    let d = Dir::new("pools-uuid-form");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    let with_uuid = |u: &str| {
        let mut row = pool_row(0x61, "/mnt/a", 0x81, 0xaa, "host-exported");
        row["fs_uuid"] = u.into();
        load(&on_bed(&base, vec![row]))
    };
    let good = uuid_text(0xaa);
    let no_dashes = good.replace('-', "");
    let short = good.get(..35).unwrap().to_owned();
    let long = format!("{good}a");
    let plus = format!("+{}", good.get(1..).unwrap());
    let moved = format!(
        "{}-{}",
        no_dashes.get(..9).unwrap(),
        good.get(10..).unwrap()
    );
    // DENY: all zero, uppercase (whole or one digit), no dashes, a `+`-signed group, 35 and 37 characters, a moved dash
    for bad in [
        "00000000-0000-0000-0000-000000000000".to_owned(),
        good.to_uppercase(),
        format!("{}A", good.get(..35).unwrap()),
        no_dashes,
        plus,
        short,
        long,
        moved,
    ] {
        assert_pools_field(
            with_uuid(&bad),
            "pools[].fs_uuid",
            "is not a non-zero lowercase 8-4-4-4-12 UUID",
            &bad,
            &bad,
        );
    }
    // PRESERVE: the canonical lowercase text
    let src = with_uuid(&good).unwrap();
    assert_eq!(src.pools()[0].fs_uuid, [0xaa; 16]);
}

#[test]
fn deny_pools_mount_not_normalized() {
    let d = Dir::new("pools-mount-form");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    let with_mount = |m: &str| {
        load(&on_bed(
            &base,
            vec![pool_row(0x61, m, 0x81, 0xa1, "dpu-hba")],
        ))
    };
    let too_long = format!("/{}", "a".repeat(4095));
    assert_eq!(too_long.len(), 4096);
    // DENY: relative, `.`, `..`, a trailing `/`, an empty segment, the root, empty, a NUL, 4,096 bytes
    for bad in [
        "mnt/a",
        "/mnt/./a",
        "/mnt/../a",
        "/mnt/a/",
        "/mnt//a",
        "/",
        "",
        "/mnt/a\0b",
        // E2b (#679 review LOW 3): control characters, which a log line would otherwise carry raw
        "/mnt/a\nb",
        "/mnt/a\tb",
        "/mnt/a\rb",
        "/mnt/a\u{1b}[2Jb",
        "/mnt/a\u{7f}b",
        "/mnt/a\u{85}b",
        too_long.as_str(),
    ] {
        assert_pools_field(
            with_mount(bad),
            "pools[].mount",
            "is not an absolute path in its one normalized spelling",
            bad,
            &format!("{:?}", bad.get(..bad.len().min(16))),
        );
    }
    // PRESERVE: the bed's data mount, and a mount of exactly 4,095 bytes
    let src = with_mount("/mnt/kingston1tb").unwrap();
    assert_eq!(src.pools()[0].mount, PathBuf::from("/mnt/kingston1tb"));
    // PRESERVE: a space and a backslash are path bytes, kept verbatim
    for ok in ["/mnt/king ston", "/mnt/a\\b"] {
        assert_eq!(with_mount(ok).unwrap().pools()[0].mount, PathBuf::from(ok));
    }
    let longest = format!("/{}", "a".repeat(4094));
    assert_eq!(
        with_mount(&longest).unwrap().pools()[0]
            .mount
            .as_os_str()
            .len(),
        4095
    );
}

#[test]
fn deny_pools_attachment_outside_the_closed_set() {
    let d = Dir::new("pools-attachment");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    let with_attachment = |a: &str| {
        load(&on_bed(
            &base,
            vec![pool_row(0x61, "/mnt/a", 0x81, 0xa1, a)],
        ))
    };
    // DENY: `unknown` (a check needs a declared class), another case, a name no SEAM-04 code has yet, empty
    for bad in ["unknown", "HOST-EXPORTED", "host-pcie", ""] {
        assert_pools_field(
            with_attachment(bad),
            "pools[].attachment",
            "is not one of dpu-pcie, dpu-hba, host-exported",
            bad,
            bad,
        );
    }
    // PRESERVE: each name maps to its class. The oracle is SEAM-04 §3.10's attachment row (name -> code), read through
    // the format crate's own `from_code`, never through the mapping under test
    for (name, code) in [("dpu-pcie", 1), ("dpu-hba", 2), ("host-exported", 3)] {
        let src = with_attachment(name).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            src.pools()[0].attachment,
            nv_stx_format::desc::AttachmentClass::from_code(code).unwrap(),
            "{name}"
        );
    }
}

#[test]
fn deny_more_than_sixteen_pools() {
    let d = Dir::new("pools-bound");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    let rows = |n: u8| {
        (0..n)
            .map(|i| {
                pool_row(
                    0x61,
                    &format!("/mnt/p{i}"),
                    0x80 + i,
                    0x10 + i,
                    "host-exported",
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(MAX_POOLS, 16);
    // DENY: 17 rows
    assert_pools_field(
        load(&on_bed(&base, rows(17))),
        "pools",
        "lists more than 16 rows for one node",
        "",
        "17 rows",
    );
    // PRESERVE: 16 rows (`/mnt/p1` and `/mnt/p10` are siblings)
    assert_eq!(load(&on_bed(&base, rows(16))).unwrap().pools().len(), 16);
}

/// S6.29 H3: the pool bound is per node (storage's own `config::MAX_POOLS`), so a 3-host catalog may list 3 x 8 (up to
/// 3 x 16) rows. PRESERVE: 16 rows on each of 3 holders (48) loads. DENY: 17 rows on one node beside two nodes of 16;
/// and the whole file stays bounded by `MAX_FILE_LEN` (64 KiB): the same 48 rows with long mounts, one byte over, are
/// refused before they are parsed, and at exactly 64 KiB they load.
#[test]
fn pools_are_bounded_per_node_and_the_file_by_64_kib() {
    let d = Dir::new("pools-per-node");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    let holders = vec![
        holder_row(0x61, 0x71, 1),
        holder_row(0x62, 0x72, 1),
        holder_row(0x63, 0x73, 1),
    ];
    // `per[j]` rows on holder 0x61 + j; every pool and fs UUID distinct; each mount `pad` bytes longer
    let rows = |per: [u8; 3], pad: usize| {
        let mut v = Vec::new();
        let mut k = 0u8;
        for (j, n) in per.into_iter().enumerate() {
            for i in 0..n {
                let mount = format!("/mnt/{}p{i}", "x".repeat(pad));
                v.push(pool_row(
                    0x61 + j as u8,
                    &mount,
                    0x80 + k,
                    0x10 + k,
                    "host-exported",
                ));
                k += 1;
            }
        }
        v
    };
    // PRESERVE: 3 x 16
    let src = load(&with_pools(&base, holders.clone(), rows([16, 16, 16], 0))).unwrap();
    assert_eq!(src.pools().len(), 48);
    for n in [0x61, 0x62, 0x63] {
        assert_eq!(
            src.pools()
                .iter()
                .filter(|r| r.node == holder_node(n))
                .count(),
            16
        );
    }
    // DENY: 17 on the second node, the others at the bound
    assert_pools_field(
        load(&with_pools(&base, holders.clone(), rows([16, 17, 16], 0))),
        "pools",
        "lists more than 16 rows for one node",
        "",
        "17 rows on one node",
    );
    // the file cap: pad the mounts until the document is exactly 64 KiB (spaces after the JSON), then one byte more
    let bytes = |pad: usize| {
        serde_json::to_vec(&with_pools(&base, holders.clone(), rows([16, 16, 16], pad))).unwrap()
    };
    // each pad byte lengthens each of the 48 mounts by one
    let pad = (MAX_FILE_LEN as usize - 64 - bytes(0).len()) / 48;
    let mut at = bytes(pad);
    assert!(
        at.len() as u64 <= MAX_FILE_LEN && at.len() > 32 * 1024,
        "harness: {} bytes",
        at.len()
    );
    at.resize(MAX_FILE_LEN as usize, b' ');
    let exact = d.file("exact.json", &at, 0o600);
    assert!(
        BedConfigSource::load_with(&exact, &dev_t1(), mapped_uids).is_ok(),
        "64 KiB loads"
    );
    at.push(b' ');
    let over = d.file("over.json", &at, 0o600);
    assert!(matches!(
        BedConfigSource::load_with(&over, &dev_t1(), mapped_uids),
        Err(BedSourceError::File { .. })
    ));
}

#[test]
fn deny_pools_row_with_an_unknown_or_missing_key() {
    let d = Dir::new("pools-keys");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    let row = pool_row(0x61, "/mnt/a", 0x81, 0xa1, "host-exported");
    // DENY: an unknown key (pools are node-scoped: no tenant or namespace)
    for extra in ["tenant", "namespace"] {
        let mut r = row.clone();
        r[extra] = tn().into();
        assert_pools_shape(load(&on_bed(&base, vec![r])), extra);
    }
    // DENY: each of the five keys missing is a load error, never a default
    for missing in ["node", "mount", "pool", "fs_uuid", "attachment"] {
        let mut r = row.clone();
        r.as_object_mut().unwrap().remove(missing);
        assert_pools_shape(load(&on_bed(&base, vec![r])), missing);
    }
    // DENY (E2b, #679 review LOW 1): a non-string mount, and a key given twice inside one row (raw text, because a
    // JSON value cannot hold a duplicate); the second spelling never silently wins
    for not_text in [
        serde_json::json!(5),
        serde_json::json!(["/mnt/a"]),
        serde_json::Value::Null,
    ] {
        let mut r = row.clone();
        r["mount"] = not_text.clone();
        assert_pools_shape(load(&on_bed(&base, vec![r])), &format!("mount {not_text}"));
    }
    let text = serde_json::to_string(&on_bed(&base, vec![row.clone()])).unwrap();
    assert_eq!(
        text.matches(r#""mount":"/mnt/a""#).count(),
        1,
        "harness: one mount key"
    );
    let twice = text.replace(
        r#""mount":"/mnt/a""#,
        r#""mount":"/mnt/a","mount":"/mnt/b""#,
    );
    assert_pools_shape(
        BedConfigSource::from_json_with(twice.as_bytes(), &dev_t1(), mapped_uids),
        "a duplicate mount key",
    );
    // PRESERVE: the same row, complete
    assert_eq!(load(&on_bed(&base, vec![row])).unwrap().pools().len(), 1);
}

#[test]
fn deny_pools_pool_id_zero_or_of_another_kind() {
    let d = Dir::new("pools-pool-id");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    let with_pool = |p: &str| {
        let mut row = pool_row(0x61, "/mnt/a", 0x81, 0xa1, "host-exported");
        row["pool"] = p.into();
        load(&on_bed(&base, vec![row]))
    };
    // DENY: the zero pool, and a node ID where a pool ID belongs
    let zero = format!("pl_{}", "0".repeat(26));
    let node = holder_node(0x81).to_text();
    for bad in [zero.as_str(), node.as_str()] {
        assert_pools_field(
            with_pool(bad),
            "pools[].pool",
            "is not a canonical ID of its kind",
            bad,
            bad,
        );
    }
    // PRESERVE: a canonical `pl_` ID
    let src = with_pool(&pool_id(0x81).to_text()).unwrap();
    assert_eq!(src.pools()[0].pool, pool_id(0x81));
}

#[test]
fn deny_pools_on_a_node_that_is_not_a_holder() {
    // lane nv-stx's Q1 ruling (c): each row names its node, which must be a holders[] node; since E4 rows may name
    // several holders
    let d = Dir::new("pools-node");
    let (token, seal) = keys(&d);
    let base = doc(&token, &seal);
    let holders = vec![holder_row(0x61, 0x71, 1), holder_row(0x62, 0x72, 1)];
    // the refused node's own text, so each case's no-value check looks for the value that case wrote
    let not_holder = |what: &str, node: u8, v: serde_json::Value| {
        assert_pools_field(
            load(&v),
            "pools[].node",
            "is not a node in holders[]",
            &holder_node(node).to_text(),
            what,
        );
    };
    // DENY: a node holders[] does not list; the lb assignment's node (0x4C), which is not the storage node map; and
    // any row when the file lists no holders
    not_holder(
        "not a holder",
        0x63,
        with_pools(
            &base,
            holders.clone(),
            vec![pool_row(0x63, "/mnt/a", 0x81, 0xa1, "host-exported")],
        ),
    );
    not_holder(
        "the lb assignment's node",
        0x4C,
        with_pools(
            &base,
            holders.clone(),
            vec![pool_row(0x4C, "/mnt/a", 0x81, 0xa1, "host-exported")],
        ),
    );
    not_holder(
        "no holders",
        0x61,
        with_pools(
            &base,
            vec![],
            vec![pool_row(0x61, "/mnt/a", 0x81, 0xa1, "host-exported")],
        ),
    );
    // DENY: a nested mount on one node is still refused
    assert_pools_field(
        load(&with_pools(
            &base,
            holders.clone(),
            vec![
                pool_row(0x61, "/mnt/a", 0x81, 0xa1, "host-exported"),
                pool_row(0x61, "/mnt/a/b", 0x82, 0xa2, "host-exported"),
            ],
        )),
        "pools[].mount",
        "repeats or nests another row's mount",
        "/mnt/a/b",
        "nested on one node",
    );
    // PRESERVE: two rows on one holder; `pool_nodes()` is that node, not the lb assignment's 0x4C
    let src = load(&with_pools(
        &base,
        holders.clone(),
        vec![
            pool_row(0x61, "/mnt/a", 0x81, 0xa1, "host-exported"),
            pool_row(0x61, "/mnt/b", 0x82, 0xa2, "host-exported"),
        ],
    ))
    .unwrap();
    assert_eq!(src.pool_nodes(), vec![holder_node(0x61)]);
    assert!(src.pools().iter().all(|p| p.node == holder_node(0x61)));
    // ALLOW (E4, the single-node limit lifted): rows on two holder nodes, the same mount path on each (two hosts'
    // filesystems), each node's rows its own
    let src = load(&with_pools(
        &base,
        holders,
        vec![
            pool_row(0x61, "/mnt/a", 0x81, 0xa1, "host-exported"),
            pool_row(0x62, "/mnt/a", 0x82, 0xa2, "host-exported"),
        ],
    ))
    .unwrap();
    assert_eq!(src.pool_nodes(), vec![holder_node(0x61), holder_node(0x62)]);
    assert_eq!(
        src.pools()
            .iter()
            .map(|p| (p.node, p.pool))
            .collect::<Vec<_>>(),
        vec![
            (holder_node(0x61), pool_id(0x81)),
            (holder_node(0x62), pool_id(0x82))
        ]
    );
}

#[test]
fn the_shared_source_serves_the_same_pool_rows() {
    // PRESERVE: a later reader (E2b) reaches the rows through the one shared instance, equal to the by-value load;
    // Debug renders the count, never the mount
    let d = Dir::new("pools-shared");
    let (token, seal) = keys(&d);
    let v = on_bed(
        &doc(&token, &seal),
        vec![pool_row(
            0x61,
            "/mnt/kingston1tb",
            0x81,
            0xa1,
            "host-exported",
        )],
    );
    let by_value = load(&v).unwrap();
    let shared = SharedBedSource::new(load(&v).unwrap());
    assert_eq!(shared.source().pools(), by_value.pools());
    assert_eq!(shared.source().pool_nodes(), by_value.pool_nodes());
    assert_eq!(by_value.pools().len(), 1);
    for dbg in [format!("{by_value:?}"), format!("{shared:?}")] {
        assert!(dbg.contains("pools: 1"), "{dbg}");
        assert!(!dbg.contains("kingston1tb"), "{dbg}");
    }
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
    assert_eq!(*read_key_file_with(&seal, mapped_uids).unwrap(), [0x6B; 32]);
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
    assert!(BedConfigSource::load_with(&ok, &dev_t1(), mapped_uids).is_ok());
}

/// The owner of a file we just wrote, as the filesystem reports it: the uid every view below is built around, so the
/// rule is exercised the same way whether or not this process's uid is mapped.
fn owner_of(p: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(p).unwrap().uid()
}

#[test]
fn b1_the_owner_rule_holds_in_every_environment() {
    // the pure rule: DENY another owner, and our own uid when it is the overflow uid; PRESERVE our own mapped uid
    let unmapped_rule = "cannot establish file ownership (this process's uid is unmapped)";
    let other_rule = "must be owned by this process's uid";
    assert_eq!(check_owner(1000, ids(1000, 65534)), Ok(()));
    assert_eq!(check_owner(0, ids(1000, 65534)), Err(other_rule));
    assert_eq!(check_owner(1001, ids(1000, 65534)), Err(other_rule));
    assert_eq!(check_owner(65534, ids(65534, 65534)), Err(unmapped_rule));
    assert_eq!(check_owner(0, ids(65534, 65534)), Err(unmapped_rule));
    // through real files: every key read takes the view it is given, and refuses before it opens anything
    let d = Dir::new("owner");
    let (token, seal) = keys(&d);
    let owner = owner_of(&seal);
    thread_local!(static VIEW: core::cell::Cell<Result<ProcessIds, &'static str>> =
        const { core::cell::Cell::new(Err("unset")) });
    fn view() -> Result<ProcessIds, &'static str> {
        VIEW.with(core::cell::Cell::get)
    }
    let with = |v: Result<ProcessIds, &'static str>| {
        VIEW.with(|c| c.set(v));
        BedConfigSource::from_json_with(
            &serde_json::to_vec(&doc(&token, &seal)).unwrap(),
            &dev_t1(),
            view,
        )
    };
    let unreadable = "cannot read this process's uid";
    for (what, v, rule) in [
        (
            "another uid",
            Ok(ids(owner.wrapping_add(1), u32::MAX)),
            other_rule,
        ),
        ("our uid unmapped", Ok(ids(owner, owner)), unmapped_rule),
        ("an unreadable view", Err(unreadable), unreadable),
    ] {
        match with(v) {
            Err(BedSourceError::KeyFile { rule: r, .. }) => assert_eq!(r, rule, "{what}"),
            other => panic!("{what}: {other:?}"),
        }
        VIEW.with(|c| c.set(v));
        assert!(read_private_file_with(&seal, 65, view).is_err(), "{what}");
    }
    // PRESERVE: the same files, owned by the uid the view reports, mapped
    assert!(with(Ok(ids(owner, u32::MAX))).is_ok());
}

#[test]
fn b1_a_root_owned_private_file_is_refused_by_owner() {
    // A real root-owned 0600 regular file (an sshd host key), judged by our own mapped uid: refused for its owner. The
    // rule reads metadata only, before any open, so the file's contents are never read. Where no such file exists, or
    // this process is root, the pure table of `b1_the_owner_rule_holds_in_every_environment` (owner 0) carries it.
    use std::os::unix::fs::MetadataExt;
    let me = mapped_uids().unwrap().euid;
    let root_file = [
        "/etc/ssh/ssh_host_ed25519_key",
        "/etc/ssh/ssh_host_ecdsa_key",
        "/etc/ssh/ssh_host_rsa_key",
    ]
    .into_iter()
    .map(Path::new)
    .find(|p| {
        std::fs::symlink_metadata(p)
            .is_ok_and(|m| m.file_type().is_file() && m.uid() == 0 && m.mode() & 0o077 == 0)
    });
    match root_file {
        Some(p) if me != 0 => match read_private_file_with(p, 4096, mapped_uids) {
            Err(BedSourceError::KeyFile { rule, .. }) => {
                assert_eq!(
                    rule,
                    "must be owned by this process's uid",
                    "{}",
                    p.display()
                );
                eprintln!("b1 root-owned case: {} refused for its owner", p.display());
            }
            // the length only: were the check gone, `other` would hold the host key's bytes
            other => panic!(
                "a root-owned key was not refused for its owner: {:?}",
                other.map(|b| b.len())
            ),
        },
        _ => eprintln!(
            "b1 root-owned case: no root-owned 0600 host key here, or running as root; the pure table holds it"
        ),
    }
}

#[test]
fn b1_the_process_view_of_ownership_is_fail_closed() {
    // The product's own view (`process_uids`): in a user namespace that does not map this uid (the aarch64 leg), the
    // files are refused because ownership cannot be established; a mapped process takes its own files
    let d = Dir::new("real-view");
    let (token, seal) = keys(&d);
    let got =
        BedConfigSource::from_json(&serde_json::to_vec(&doc(&token, &seal)).unwrap(), &dev_t1());
    if unmapped() {
        match got {
            Err(BedSourceError::KeyFile { rule, .. }) => assert_eq!(
                rule,
                "cannot establish file ownership (this process's uid is unmapped)"
            ),
            other => panic!("an unmapped process must refuse: {other:?}"),
        }
        eprintln!("b1 process view: the unmapped arm ran (refused)");
    } else {
        assert!(got.is_ok(), "a mapped process takes its own files: {got:?}");
        // and the product view reports the euid that owns the files it just wrote
        assert_eq!(process_uids().unwrap().euid, owner_of(&seal));
        eprintln!("b1 process view: the mapped arm ran (accepted its own files)");
    }
}

/// The child's file path travels in this variable; its presence makes the test the child.
const UNMAPPED_CHILD: &str = "NVSTX_BED_SOURCE_UNMAPPED_CHILD_FILE";

#[test]
fn b1_the_product_view_refuses_in_an_unmapped_namespace() {
    // M4 (/check-your-plan on R1): the unmapped arm of the product view on every leg that can make a user namespace,
    // not only on a leg that already runs unmapped. The child is this test binary re-run by `unshare -U`
    // (unprivileged, no mapping written), confirmed unmapped by `/proc/self/uid_map`, which the product does not read.
    // A broken overflow read in `process_uids` (a constant, the wrong file) lets the child's file pass and fails here.
    if let Some(path) = std::env::var_os(UNMAPPED_CHILD) {
        eprintln!("nvstx-b1-child: start");
        let map =
            std::fs::read_to_string("/proc/self/uid_map").expect("harness: /proc/self/uid_map");
        if !map.trim().is_empty() {
            eprintln!("nvstx-b1-child: mapped");
            return;
        }
        let ProcessIds { euid: me, overflow } = process_uids().expect("the product view");
        assert_eq!(
            me, overflow,
            "an unmapped euid must read as the overflow uid"
        );
        match read_private_file(Path::new(&path), 64) {
            Err(BedSourceError::KeyFile { rule, .. }) => assert_eq!(
                rule,
                "cannot establish file ownership (this process's uid is unmapped)"
            ),
            other => panic!(
                "an unmapped process took a file: {:?}",
                other.map(|b| b.len())
            ),
        }
        eprintln!("nvstx-b1-child: refused");
        return;
    }
    let d = Dir::new("unmapped-child");
    let (_, seal) = keys(&d);
    if unmapped() {
        // this leg is itself unmapped: `b1_the_process_view_of_ownership_is_fail_closed` proves the refusal in
        // process, and a nested user namespace cannot be made from an unmapped uid
        eprintln!(
            "NO DATA: b1 unmapped child: this process is already unmapped (proven in process)"
        );
        return;
    }
    // PRESERVE: the product view takes the file in this (mapped) process
    assert!(
        read_private_file(&seal, 64).is_ok(),
        "a mapped process takes its own file"
    );
    let name = format!(
        "{}::b1_the_product_view_refuses_in_an_unmapped_namespace",
        module_path!().split_once("::").map_or("", |(_, rest)| rest)
    );
    let exe = std::env::current_exe().expect("harness: current_exe");
    let child = match std::process::Command::new("unshare")
        .arg("-U")
        .arg(&exe)
        .args(["--exact", &name, "--nocapture", "--test-threads=1"])
        .env(UNMAPPED_CHILD, &seal)
        .output()
    {
        Ok(c) => c,
        // only a missing `unshare` is a gap of this leg; any other spawn error is this harness's own fault
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("NO DATA: b1 unmapped child: no unshare on this leg ({e})");
            return;
        }
        Err(e) => panic!("harness: the unmapped child cannot be spawned: {e}"),
    };
    let stderr = String::from_utf8_lossy(&child.stderr);
    if !stderr.contains("nvstx-b1-child: start") {
        // the child never reached this test. Only unshare's own refusal (no unprivileged user namespaces here: it exits
        // non-zero, names itself and runs nothing) is a gap of this leg; a child that ran and found no test (a wrong
        // --exact name) is this harness's bug, never NO DATA
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(
            !child.status.success()
                && stderr.trim_start().starts_with("unshare:")
                && !stdout.contains("running "),
            "harness: the unmapped child ran no test (exit {:?}): {stdout} {stderr}",
            child.status.code()
        );
        eprintln!("NO DATA: b1 unmapped child: unshare refused here: {stderr}");
        return;
    }
    if stderr.contains("nvstx-b1-child: mapped") {
        eprintln!("NO DATA: b1 unmapped child: unshare -U gave a mapped namespace");
        return;
    }
    assert!(
        child.status.success(),
        "the unmapped child failed: {stderr}"
    );
    assert!(
        stderr.contains("nvstx-b1-child: refused"),
        "the child did not refuse: {stderr}"
    );
    eprintln!("b1 unmapped child: the child ran unmapped and the product view refused");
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

/// Q8 Task 0: one loaded source, shared through [`SharedBedSource`] (an `Arc`), answers every port exactly as the
/// by-value source does (PRESERVE), and a namespace the file does not list answers `None` through it too (DENY), so the
/// shared ports can fill one `LbAdapter` from a single load (SEAM-03 OD-MD-36 rule (3)).
#[test]
fn the_shared_arc_ports_answer_as_the_by_value_source() {
    // the generic bounds the adapter puts on its ports: a shared source that did not implement them would not compile
    fn ports<
        T: EndpointDirectory
            + ServiceAssignments
            + GuardStandIns
            + TokenRootRing
            + HolderDirectory
            + SecretOpener,
    >(
        t: &T,
    ) -> &T {
        t
    }
    let d = Dir::new("arc");
    let (token, seal) = keys(&d);
    let mut v = doc(&token, &seal);
    v["holders"] = serde_json::json!([holder_row(0x5A, 0x5A, 3)]);
    let by_value = load(&v).unwrap();
    let shared = SharedBedSource::new(load(&v).unwrap());
    let clone = shared.clone();
    // the clones share one loaded source (never a second load), and the read-only view is that source
    assert!(core::ptr::eq(clone.source(), shared.source()));
    assert_eq!(shared.source().cluster(), by_value.cluster());
    let arc = ports(&clone);
    let s = scope();
    let e = EndpointId::from_bytes([0x45; 16]).unwrap();
    let g7 = EndpointGeneration::new(7).unwrap();
    let lb = ServiceInstanceRef {
        node: NodeId::from_bytes([0x4C; 16]).unwrap(),
        role: ServiceRole::Lb,
    };
    let p = PrincipalId::from_bytes([0x0F; 16]).unwrap();
    let n = holder_node(0x5A);
    // PRESERVE: every port answers the same through the Arc as by value (and the answers are the file's)
    assert_eq!(arc.namespace_of(&e, g7), by_value.namespace_of(&e, g7));
    assert_eq!(arc.namespace_of(&e, g7), Some(s));
    assert_eq!(arc.is_assigned(&lb, &s), by_value.is_assigned(&lb, &s));
    assert!(arc.is_assigned(&lb, &s));
    assert_eq!(
        arc.principal_mirror(&s, &p),
        by_value.principal_mirror(&s, &p)
    );
    assert_eq!(arc.principal_mirror(&s, &p), NonZeroU64::new(9));
    assert_eq!(arc.tenant_mirror(&s), by_value.tenant_mirror(&s));
    assert_eq!(arc.namespace_owner(&s), by_value.namespace_owner(&s));
    assert_eq!(arc.namespace_authority(&s), Some(authority()));
    assert_eq!(arc.active(), by_value.active());
    assert_eq!(arc.active(), Some(1));
    assert_eq!(
        arc.key(1).map(|k| (**k.secret, k.state, k.not_after_ms)),
        by_value
            .key(1)
            .map(|k| (**k.secret, k.state, k.not_after_ms))
    );
    assert_eq!(arc.instance_of(&n), by_value.instance_of(&n));
    assert_eq!(arc.instance_of(&n), Some(holder_instance(0x5A, 3)));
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
    assert_eq!(*arc.open(s, cid, &sealed).unwrap(), [0x5A; SECRET_LEN]);
    // DENY: a namespace the file does not list (same namespace ID, another tenant) answers nothing through the Arc
    let other = NamespaceScope {
        tenant: TenantId::from_bytes([0x12; 16]).unwrap(),
        namespace: s.namespace,
    };
    assert!(!arc.is_assigned(&lb, &other));
    assert_eq!(arc.principal_mirror(&other, &p), None);
    assert_eq!(arc.tenant_mirror(&other), None);
    assert_eq!(arc.namespace_owner(&other), None);
    assert_eq!(arc.namespace_authority(&other), None);
    assert!(arc.endpoints_of(&other).is_empty());
    assert_eq!(arc.endpoints_of(&s), by_value.endpoints_of(&s));
    assert_eq!(arc.endpoints_of(&s), vec![(e, g7)]);
    assert!(arc.open(other, cid, &sealed).is_err());
    // DENY: an unknown endpoint generation, ring key and node
    assert_eq!(
        arc.namespace_of(&e, EndpointGeneration::new(6).unwrap()),
        None
    );
    assert!(arc.key(2).is_none());
    assert_eq!(arc.instance_of(&holder_node(0x5B)), None);
}

/// Q9 (nv-stx's correction 4): the bed GET path binds the OD-MD-24 mirrors only through this source's stand-ins,
/// never through a stored row. Over a store holding exactly what the two seeds write (the namespace's stripes and one
/// bucket, owned by a principal the file lists no mirror for), `ReadPolicyState`:
/// - PRESERVE: answers the file's principal mirror (9) and tenant mirror (2), values no row holds (the seeds write no
///   mirror row, and no 0x05 key of a mirror kind exists in the store);
/// - DENY: refuses a mirror of the bucket owner, whom the file does not list, as the concealed
///   `MD_GUARD_KEY_UNKNOWN`: an absent mirror is never read as a value (no generation 1 "by construction");
/// - DENY: a namespace row without its tenant mirror refuses the file, so `TenantMirror` is never answered absent.
#[test]
fn a_mirror_guard_is_bound_only_from_the_file_and_an_unlisted_mirror_fails_closed() {
    use crate::lb_adapter::{AdapterPorts, LbAdapter};
    use crate::test_doubles::MemPolicyStore;
    use nv_stx_metadata::lb_adapter::wire::{decode_policy_state_answer, encode_read_policy_state};
    use nv_stx_metadata::lb_adapter::{GuardRead, ReadPolicyState};
    use nv_stx_types::CredentialRef;
    use nv_stx_types::generation::CredentialGeneration;
    use nv_stx_types::guard::PolicyGuardKey;
    use std::task::{Context, Poll, Waker};

    fn run<F: core::future::Future>(f: F) -> F::Output {
        let mut f = core::pin::pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("an in-memory read waited"),
        }
    }

    let d = Dir::new("mirrors");
    let (token, seal) = keys(&d);
    let v = doc(&token, &seal);
    let shared = SharedBedSource::new(load(&v).unwrap());
    let s = scope();
    let listed = PrincipalId::from_bytes([0x0F; 16]).unwrap();
    let owner = PrincipalId::from_bytes([0x3C; 16]).unwrap();
    let bucket = BucketSeed {
        scope: s,
        bucket: BucketId::from_bytes([0x3B; 16]).unwrap(),
        name: b"mirrors".to_vec(),
        owner,
        encryption_profile: BucketEncryptionProfileId::from_bytes([0x3D; 16]).unwrap(),
        security_domain: SecurityDomainId::from_bytes([0x3E; 16]).unwrap(),
        created_at_ns: 1,
        policy_stripes: PolicyStripes::BED_DEFAULT,
        compression: nv_stx_types::Selection::None,
    };
    let mut store = MemPolicyStore::default();
    let mut rows = namespace_stripe_rows(&s, PolicyStripes::BED_DEFAULT).unwrap();
    rows.extend(bucket_rows(&bucket).unwrap());
    for (k, val) in &rows {
        // the seeds write no mirror row: every PolicyStripe they write is of the namespace or bucket kind
        if k[34] == 0x05 {
            assert!(matches!(k[35], 0x01 | 0x02), "a mirror-kind row");
        }
        store.insert(k.clone(), val.clone());
    }
    let adapter = LbAdapter::new(AdapterPorts {
        endpoints: shared.clone(),
        assignments: shared.clone(),
        store,
        guards: shared.clone(),
        opener: shared.clone(),
        clock: BedHostClock,
        ring: shared.clone(),
        holders: shared.clone(),
        cluster: shared.source().cluster(),
    });
    let lb = ServiceInstanceRef {
        node: NodeId::from_bytes([0x4C; 16]).unwrap(),
        role: ServiceRole::Lb,
    };
    let request = |keys: Vec<PolicyGuardKey>| ReadPolicyState {
        endpoint: EndpointId::from_bytes([0x45; 16]).unwrap(),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        credential: CredentialRef {
            id: CredentialId::from_bytes([0x43; 16]).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        guard_keys: keys,
        bucket: Some(b"mirrors".to_vec()),
        folder_chain: nv_stx_metadata::lb_adapter::FolderChain::default(),
        version_id: None,
    };
    let ask = |r: &ReadPolicyState| {
        run(adapter.read_policy_state(&lb, &encode_read_policy_state(r).unwrap()))
            .map(|b| decode_policy_state_answer(&b, r).unwrap())
            .map_err(|e| e.code())
    };
    // PRESERVE: the listed mirror and the tenant mirror, at the file's values, beside the seeded stripe and bucket
    let keys = vec![
        PolicyGuardKey::NsPolicy { stripe: 0 },
        PolicyGuardKey::PrincipalMirror { principal: listed },
        PolicyGuardKey::TenantMirror,
    ];
    let a = ask(&request(keys.clone())).unwrap();
    let present = |g: u64| GuardRead::Present(NonZeroU64::new(g).unwrap());
    assert_eq!(
        a.guards,
        keys.into_iter()
            .zip([present(1), present(9), present(2)])
            .collect::<Vec<_>>()
    );
    assert_eq!(a.bucket_owner, Some(owner));
    // DENY: the bucket owner has no mirror in the file; the seeded namespace and bucket do not make one up
    let r = request(vec![PolicyGuardKey::PrincipalMirror { principal: owner }]);
    assert_eq!(
        ask(&r).unwrap_err(),
        nv_stx_errors::md::MD_GUARD_KEY_UNKNOWN
    );
    // DENY: a namespace row without a tenant mirror is refused at load, never answered absent
    let mut no_tenant = v.clone();
    no_tenant["namespaces"][0]
        .as_object_mut()
        .unwrap()
        .remove("tenant_mirror");
    assert!(load(&no_tenant).is_err());
}

/// S1.14 task 3: `s3_credential_seal_active` names the member new secrets are sealed under (SEAM-14 INV-AUZ-42).
/// PRESERVE: a named member seals, and the bed's own opener (and the shared source) opens it back for that credential
/// only. DENY: a named ID that is no member is refused at load (by key, never the value); absent loads, and sealing is
/// refused `AUZ_DEPENDENCY_UNAVAILABLE`, never sealed under another member.
#[test]
fn s3_credential_seal_active_seals_with_its_member_and_absent_refuses() {
    let d = Dir::new("seal-active");
    let (token, seal) = keys(&d);
    let s = scope();
    let cid = CredentialId::from_bytes([0x43; 16]).unwrap();
    let secret = [0x5A; SECRET_LEN];
    let mut v = doc(&token, &seal);
    v["s3_credential_seal_active"] = 1.into();
    let src = load(&v).unwrap();
    let sealed = src.seal_active(s, cid, &secret).unwrap();
    assert_eq!(*src.open(s, cid, &sealed).unwrap(), secret);
    assert!(
        src.open(s, CredentialId::from_bytes([0x44; 16]).unwrap(), &sealed)
            .is_err()
    );
    let shared = SharedBedSource::new(load(&v).unwrap());
    let again = shared.seal_active(s, cid, &secret).unwrap();
    assert_eq!(*shared.open(s, cid, &again).unwrap(), secret);
    assert!(format!("{src:?}").contains("s3_credential_seal_active: Some(1)"));

    // DENY: an ID naming no member
    let mut bad = v.clone();
    bad["s3_credential_seal_active"] = 2.into();
    let e = load(&bad).expect_err("names no member");
    assert_eq!(e.rule(), "DEP_CONFIG_INVALID");
    assert!(e.to_string().contains("s3_credential_seal_active"), "{e}");

    // absent (the base document): loads, opens as before, seals nothing
    let none = load(&doc(&token, &seal)).unwrap();
    assert_eq!(
        none.seal_active(s, cid, &secret).map(|_| ()),
        Err(AuthError::DependencyUnavailable)
    );
    assert_eq!(*none.open(s, cid, &sealed).unwrap(), secret);
}

/// PluginBinding field 30 (SEAM-03 owner's condition 3): a later generation (enable or disable) carries the creator
/// byte-equal and never rewrites it; a binding with no creator gains none.
#[test]
fn a_later_binding_generation_keeps_its_creator() {
    use nv_stx_metadata::records::plugin_binding::{
        DesiredState, DisableMode, EffectiveState, PluginBinding,
    };
    let created = PluginBinding {
        generation: 1,
        desired_state: DesiredState::Enabled as i32,
        effective_state: EffectiveState::Active as i32,
        created_by: Some(vec![0x7A; 16]),
        ..Default::default()
    };
    let disabled = next_binding(&created, BindingChange::Disable(DisableMode::Drain))
        .unwrap()
        .unwrap();
    assert_eq!(disabled.generation, 2);
    assert_eq!(disabled.created_by, created.created_by);
    let enabled = next_binding(&disabled, BindingChange::Enable)
        .unwrap()
        .unwrap();
    assert_eq!(enabled.generation, 3);
    assert_eq!(enabled.created_by, created.created_by);
    let legacy = PluginBinding {
        created_by: None,
        ..created
    };
    let next = next_binding(&legacy, BindingChange::Disable(DisableMode::Cancel))
        .unwrap()
        .unwrap();
    assert_eq!(next.created_by, None);
}
