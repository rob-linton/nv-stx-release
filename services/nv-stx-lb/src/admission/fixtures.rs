//! Test fixtures: a bed's identity files (SEAM-13 §3.15a), written by writers independent of the lb's reader:
//! nv-stx-identity's `cert::bed_pki` (the service certificate, clientAuth and serverAuth), `cert::issue_mgmt_chain`
//! (the `lb.s3` certificate), `sign_decision` (the decision) and
//! `encode_admission_signers` (the signers file), over P-256 keys from aws-lc-rs; the negative signers files the encoder
//! refuses to write are built with nv-stx-dcbor's `DValue` encoder. Shared by `admission/tests.rs`, `config/tests.rs`
//! and `tests/ct_ffi_11_artifact.rs` (by path), so it names no item of the lb crate.
#![allow(
    dead_code,
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test fixtures; each includer uses a subset"
)]

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use nv_stx_dcbor::DValue;
use nv_stx_identity::cert::{IssueTime, MgmtSan, issue_mgmt_chain};
use nv_stx_identity::decision::codec::{NamespaceScope, Separation, ServiceScope, ServiceTerms};
use nv_stx_identity::decision::signers::{AdmissionSigners, encode_admission_signers};
use nv_stx_identity::decision::{AdmissionDecision, DecisionCommon, DecisionMode, sign_decision};
use nv_stx_identity::keystore::{KeyStoreError, ServiceKeyStore};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_types::id::NodeId;
use zeroize::Zeroizing;

/// A fixed issue time for the unit tests (15 January 2027); the load check is given its own `now_ms`.
pub(crate) const NOW_MS: u64 = 1_800_000_000_000;
/// The decisions' lifetime.
pub(crate) const TTL_MS: u64 = 3_600_000;
/// The bed trust domain and cluster.
pub(crate) const TD: &str = "dev-bed";
pub(crate) const CLUSTER: [u8; 16] = [0xC7; 16];

/// An in-memory `ServiceKeyStore` (the identity crate's issuance signs through the trait), whose PKCS#8 documents the
/// fixture can write out as the bed's key file.
#[derive(Clone, Default)]
pub(crate) struct MemStore(RefCell<Vec<(String, Zeroizing<Vec<u8>>)>>);

impl MemStore {
    fn pair(&self, name: &str) -> Result<EcdsaKeyPair, KeyStoreError> {
        let keys = self.0.borrow();
        let (_, doc) = keys
            .iter()
            .find(|(n, _)| n == name)
            .ok_or(KeyStoreError::NotFound)?;
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc)
            .map_err(|_| KeyStoreError::Malformed)
    }

    /// The PKCS#8 document of key `name`.
    pub(crate) fn pkcs8(&self, name: &str) -> Vec<u8> {
        let keys = self.0.borrow();
        keys.iter()
            .find(|(n, _)| n == name)
            .map(|(_, d)| d.to_vec())
            .expect("key")
    }
}

impl ServiceKeyStore for MemStore {
    fn generate(&self, name: &str) -> Result<Vec<u8>, KeyStoreError> {
        if self.pair(name).is_ok() {
            return Err(KeyStoreError::Exists);
        }
        let doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .map_err(|_| KeyStoreError::Crypto)?;
        self.0
            .borrow_mut()
            .push((name.to_owned(), Zeroizing::new(doc.as_ref().to_vec())));
        self.public_key_spki(name)
    }
    fn public_key_spki(&self, name: &str) -> Result<Vec<u8>, KeyStoreError> {
        let der = self
            .pair(name)?
            .public_key()
            .as_der()
            .map_err(|_| KeyStoreError::Crypto)?;
        Ok(der.as_ref().to_vec())
    }
    fn sign(&self, name: &str, msg: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        let sig = self
            .pair(name)?
            .sign(&SystemRandom::new(), msg)
            .map_err(|_| KeyStoreError::Crypto)?;
        Ok(sig.as_ref().to_vec())
    }
    fn derive_secret(&self, _: &str, _: &[u8]) -> Result<Zeroizing<[u8; 32]>, KeyStoreError> {
        Err(KeyStoreError::Crypto)
    }
}

/// RFC 7468 PEM with the standard base64 alphabet, 64 columns.
pub(crate) fn pem(label: &str, der: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for c in der.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(c.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(c.get(2).copied().unwrap_or(0));
        for i in 0..4 {
            if i <= c.len() {
                b64.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                b64.push('=');
            }
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("ascii"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// A service identity: its certificate chain and key as PEM, and the leaf's SPKI digest.
pub(crate) struct ServiceId {
    pub(crate) chain_pem: String,
    pub(crate) key_pem: String,
    pub(crate) spki_sha256: [u8; 32],
}

/// The lb's service identity (its HELLO chain and the key its decision binds): a `[leaf, issuer]` chain from SEAM-13
/// 0.23's scratch CA (`cert::bed_pki`), the leaf carrying serverAuth and clientAuth, valid `now_s - 300` to
/// `now_s + 30 d`. The lb is the initiator of its storage session, and storage requires clientAuth on its leaf
/// (SEAM-13 §3.15a "Symmetric bed checks", INV-ID-57), so the fixture carries what a real storage demands.
pub(crate) fn client_id(now_s: u64) -> ServiceId {
    use nv_stx_identity::cert::bed_pki::{BedCa, LeafUsage};
    const DAY_S: u64 = 86_400;
    let (nb, na) = (now_s.saturating_sub(300), now_s + 30 * DAY_S);
    let ca = BedCa::new("lb bed ca", nb, na).expect("bed ca");
    let leaf = ca
        .issue_leaf("lb", LeafUsage::Both, nb, na)
        .expect("lb leaf");
    ServiceId {
        chain_pem: format!(
            "{}{}",
            pem("CERTIFICATE", &leaf.cert_der),
            pem("CERTIFICATE", ca.cert_der())
        ),
        key_pem: pem("PRIVATE KEY", &leaf.key_pkcs8_der),
        spki_sha256: leaf_spki_sha256(&leaf.cert_der).expect("spki"),
    }
}

/// A fresh key and a `[leaf, issuer]` chain for it, issued at `now_s` by the identity crate's `mgmt` profile (a
/// serverAuth leaf with the DNS SAN `lb.bed.invalid`): the bed's `lb.s3` chain.
pub(crate) fn service_id(now_s: u64) -> ServiceId {
    let store = MemStore::default();
    store.generate("mk").expect("mk");
    let node = NodeId::from_bytes([0x5A; 16]).expect("node");
    let chain = issue_mgmt_chain(
        &store,
        "mk",
        "svc",
        &node,
        &[MgmtSan::Dns("lb.bed.invalid".to_owned())],
        IssueTime(now_s),
    )
    .expect("chain");
    let leaf = chain.chain.first().expect("leaf");
    let spki_sha256 = leaf_spki_sha256(leaf.as_ref()).expect("spki");
    let chain_pem = chain
        .chain
        .iter()
        .map(|c| pem("CERTIFICATE", c.as_ref()))
        .collect::<String>();
    ServiceId {
        chain_pem,
        key_pem: pem("PRIVATE KEY", &store.pkcs8("svc")),
        spki_sha256,
    }
}

/// One fixture admission-signer member.
pub(crate) struct Member {
    pub(crate) id: [u8; 16],
    pub(crate) point: [u8; 65],
    pair: EcdsaKeyPair,
}

impl Member {
    pub(crate) fn new(tag: u8) -> Member {
        let doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .expect("member key");
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref())
            .expect("member pair");
        let mut point = [0u8; 65];
        point.copy_from_slice(pair.public_key().as_ref());
        Member {
            id: [tag; 16],
            point,
            pair,
        }
    }

    /// The COSE_Sign1 bytes of `d`, signed by this member (`sign_decision`).
    pub(crate) fn sign(&self, d: &AdmissionDecision) -> Vec<u8> {
        sign_decision(d, |tbs| {
            self.pair
                .sign(&SystemRandom::new(), tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .expect("sign")
    }
}

/// A kind-2 development decision for the lb role (code 2), bound to `spki_sha256`, named for `signer`, issued at
/// `now_ms` for [`TTL_MS`].
pub(crate) fn lb_decision(
    spki_sha256: [u8; 32],
    signer: &Member,
    now_ms: u64,
) -> AdmissionDecision {
    AdmissionDecision {
        common: DecisionCommon {
            admission_id: [0xAD; 16],
            generation: 7,
            trust_domain: TD.to_owned(),
            cluster_id: CLUSTER,
            node_id: [0x5A; 16],
            key_epoch: 1,
            hardware_class: "dev-bed".to_owned(),
            evidence_digest: [0; 32],
            challenge_id: [0x0C; 16],
            claims: Vec::new(),
            policy: ([0x0D; 16], 1),
            reference_set: ([0x0E; 16], 1),
            collateral_generation: 1,
            verifier: (signer.id, "bed-fixture".to_owned()),
            issued_at_ms: now_ms,
            not_after_ms: now_ms + TTL_MS,
            audience: vec!["peers".to_owned()],
            mode: DecisionMode::Development,
            extensions: Vec::new(),
            separation: Separation::Host,
            trust_root: None,
        },
        service: Some(ServiceTerms {
            device_decision: ([0xDD; 16], 1),
            role: 2,
            qualifier: None,
            service_key_spki_sha256: spki_sha256,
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

/// The signers file naming `members`, written by `encode_admission_signers`.
pub(crate) fn signers_file(members: &[&Member]) -> Vec<u8> {
    let s = AdmissionSigners::new(
        TD,
        CLUSTER,
        members.iter().map(|m| (m.id, m.point)).collect(),
    )
    .expect("signers");
    encode_admission_signers(&s).expect("encode")
}

/// A signers map the encoder would refuse to write (a `prod` domain, duplicates, 17 members), built directly with
/// nv-stx-dcbor in the §3.15a layout.
pub(crate) fn raw_signers_file(td: &str, members: &[([u8; 16], [u8; 65])]) -> Vec<u8> {
    let m = members
        .iter()
        .map(|(id, key)| {
            DValue::Map(vec![
                (DValue::Uint(1), DValue::Bytes(id.to_vec())),
                (DValue::Uint(2), DValue::Bytes(key.to_vec())),
            ])
        })
        .collect();
    nv_stx_dcbor::encode(&DValue::Map(vec![
        (DValue::Uint(1), DValue::Uint(1)),
        (DValue::Uint(2), DValue::Text(td.to_owned())),
        (DValue::Uint(3), DValue::Bytes(CLUSTER.to_vec())),
        (DValue::Uint(4), DValue::Array(m)),
    ]))
    .expect("dcbor")
}

/// Writes `bytes` to `dir/name` with `mode`, replacing an earlier file.
pub(crate) fn write(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(name);
    let _ = std::fs::remove_file(&p);
    std::fs::write(&p, bytes).expect("write");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).expect("chmod");
    p
}

/// A complete bed identity in `dir`: every file of the lb's `identity.files` table, valid at `now_ms`.
pub(crate) struct Bed {
    pub(crate) dir: PathBuf,
    /// The lb's service identity (clientAuth and serverAuth, [`client_id`]); the decision binds its key.
    pub(crate) service: ServiceId,
    /// The `lb.s3` chain and key ([`service_id`], with a DNS SAN).
    pub(crate) s3: ServiceId,
    pub(crate) member: Member,
    pub(crate) decision: AdmissionDecision,
    pub(crate) decision_bytes: Vec<u8>,
    pub(crate) service_cert_chain: PathBuf,
    pub(crate) service_key: PathBuf,
    pub(crate) trust_bundle: PathBuf,
    pub(crate) s3_cert_chain: PathBuf,
    pub(crate) s3_key: PathBuf,
    pub(crate) admission_result: PathBuf,
    pub(crate) admission_signers: PathBuf,
}

impl Bed {
    pub(crate) fn new(dir: &Path, now_ms: u64) -> Bed {
        std::fs::create_dir_all(dir).expect("scratch");
        let service = client_id(now_ms / 1000);
        let s3 = service_id(now_ms / 1000);
        let member = Member::new(0x31);
        let decision = lb_decision(service.spki_sha256, &member, now_ms);
        let decision_bytes = member.sign(&decision);
        Bed {
            service_cert_chain: write(dir, "service.pem", service.service_chain(), 0o644),
            service_key: write(dir, "service.key", service.key_pem.as_bytes(), 0o600),
            trust_bundle: write(dir, "ca.pem", service.service_chain(), 0o644),
            s3_cert_chain: write(dir, "s3.pem", s3.service_chain(), 0o644),
            s3_key: write(dir, "s3.key", s3.key_pem.as_bytes(), 0o600),
            admission_result: write(dir, "admission.cose", &decision_bytes, 0o600),
            admission_signers: write(dir, "signers.cbor", &signers_file(&[&member]), 0o600),
            dir: dir.to_path_buf(),
            service,
            s3,
            member,
            decision,
            decision_bytes,
        }
    }

    /// The `identity` table of the lb's values.
    pub(crate) fn identity_json(&self) -> serde_json::Value {
        let s = |p: &PathBuf| serde_json::Value::String(p.to_str().expect("utf-8").to_owned());
        serde_json::json!({ "files": {
            "service_cert_chain": s(&self.service_cert_chain),
            "service_key": s(&self.service_key),
            "trust_bundle": s(&self.trust_bundle),
            "s3_cert_chain": s(&self.s3_cert_chain),
            "s3_key": s(&self.s3_key),
            "admission_result": s(&self.admission_result),
            "admission_signers": s(&self.admission_signers),
        }})
    }
}

impl ServiceId {
    fn service_chain(&self) -> &[u8] {
        self.chain_pem.as_bytes()
    }
}
