//! The bed fixtures (SEAM-13 0.23 §3.15a) for a `bed-file-identity` storage and its in-process lb.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::cert::bed_pki::{BedCa, BedLeaf, LeafUsage, pem};
use nv_stx_identity::decision::codec::{NamespaceScope, Separation, ServiceScope, ServiceTerms};
use nv_stx_identity::decision::signers::{AdmissionSigners, encode_admission_signers};
use nv_stx_identity::decision::{AdmissionDecision, DecisionCommon, DecisionMode, sign_decision};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use serde_json::{Value, json};

/// SEAM-02 role codes.
pub const ROLE_LB: u64 = 2;
pub const ROLE_STORAGE: u64 = 3;
/// The bed trust domain.
pub const TRUST_DOMAIN: &str = "dev-bed";

/// Unix seconds and milliseconds now (the storage binary reads the same system clock in a bed build).
#[allow(
    clippy::disallowed_methods,
    reason = "test harness: the bed-only system clock the storage binary also reads"
)]
pub fn now() -> (u64, u64) {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("harness: clock after 1970");
    (d.as_secs(), u64::try_from(d.as_millis()).expect("ms"))
}

fn random16() -> [u8; 16] {
    let mut b = [0u8; 16];
    SystemRandom::new().fill(&mut b).expect("harness: rng");
    b[0] |= 1;
    b
}

/// One bed: a scratch CA and one admission-signer member.
pub struct Bed {
    pub ca: BedCa,
    member: EcdsaKeyPair,
    member_id: [u8; 16],
    pub cluster: [u8; 16],
    pub signers: AdmissionSigners,
}

impl Bed {
    pub fn new() -> Self {
        let (s, _) = now();
        let ca = BedCa::new("bed-ca", s - 3600, s + 30 * 86_400).expect("harness: CA");
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("harness: member key");
        let member = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref())
            .expect("harness: member key");
        let mut point = [0u8; 65];
        point.copy_from_slice(member.public_key().as_ref());
        let member_id = random16();
        let cluster = random16();
        let signers = AdmissionSigners::new(TRUST_DOMAIN, cluster, vec![(member_id, point)])
            .expect("harness: signers");
        Bed {
            ca,
            member,
            member_id,
            cluster,
            signers,
        }
    }

    pub fn signers_bytes(&self) -> Vec<u8> {
        encode_admission_signers(&self.signers).expect("harness: signers file")
    }

    /// A leaf valid one hour back to one day ahead.
    pub fn leaf(&self, cn: &str, usage: LeafUsage) -> BedLeaf {
        let (s, _) = now();
        self.ca
            .issue_leaf(cn, usage, s - 3600, s + 86_400)
            .expect("harness: leaf")
    }

    /// The SEAM-13 §3.12 identity URI of `node` in this bed's cluster for `role` (`domain` is normally
    /// [`TRUST_DOMAIN`]).
    pub fn identity_uri(&self, domain: &str, node: [u8; 16], role: &str) -> String {
        use nv_stx_types::id::{ClusterId, NodeId};
        format!(
            "nvstx://{domain}/{}/node/{}/role/{role}",
            ClusterId::from_bytes(self.cluster)
                .expect("harness: cluster")
                .to_text(),
            NodeId::from_bytes(node).expect("harness: node").to_text()
        )
    }

    /// [`Bed::leaf`] with `uri` as its identity URI (Q8: the bed metadata host verifies the node's trust domain from
    /// it), issued by `ca` (normally this bed's).
    pub fn leaf_with_uri(&self, ca: &BedCa, cn: &str, usage: LeafUsage, uri: &str) -> BedLeaf {
        let (s, _) = now();
        ca.issue_leaf_with_uri(cn, usage, uri, s - 3600, s + 86_400)
            .expect("harness: leaf")
    }

    /// A kind-2 development decision for `role` bound to `bound_leaf`'s SPKI, valid for an hour, signed by the member,
    /// after `edit` (to break one field).
    pub fn decision(
        &self,
        bound_leaf: &[u8],
        role: u64,
        edit: impl FnOnce(&mut AdmissionDecision),
    ) -> (Vec<u8>, AdmissionDecision) {
        let (_, ms) = now();
        let mut d = AdmissionDecision {
            common: DecisionCommon {
                admission_id: random16(),
                generation: 1,
                trust_domain: TRUST_DOMAIN.to_owned(),
                cluster_id: self.cluster,
                node_id: random16(),
                key_epoch: 1,
                hardware_class: "dev-bed".to_owned(),
                evidence_digest: [0; 32],
                challenge_id: random16(),
                claims: Vec::new(),
                policy: (random16(), 1),
                reference_set: (random16(), 1),
                collateral_generation: 1,
                verifier: (self.member_id, "bed-fixture".to_owned()),
                issued_at_ms: ms - 60_000,
                not_after_ms: ms + 3_600_000,
                audience: vec!["peers".to_owned()],
                mode: DecisionMode::Development,
                extensions: Vec::new(),
                separation: Separation::Host,
                trust_root: None,
            },
            service: Some(ServiceTerms {
                device_decision: (random16(), 1),
                role,
                qualifier: None,
                service_key_spki_sha256: leaf_spki_sha256(bound_leaf).expect("harness: leaf"),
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
        };
        edit(&mut d);
        let rng = SystemRandom::new();
        let cose = sign_decision(&d, |tbs| {
            self.member
                .sign(&rng, tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .expect("harness: sign decision");
        (cose, d)
    }
}

impl Default for Bed {
    fn default() -> Self {
        Self::new()
    }
}

fn write(path: &Path, bytes: &[u8], mode: u32) -> String {
    let _ = std::fs::remove_file(path);
    std::fs::write(path, bytes).expect("harness: write");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("harness: chmod");
    path.to_str().expect("utf-8").to_owned()
}

/// What a storage's identity files are made of; each field can be replaced to break one rule.
pub struct StorageFiles {
    pub leaf: BedLeaf,
    pub decision: Vec<u8>,
    pub signers: Vec<u8>,
    pub bundle_pem: String,
    /// The PKCS#8 key written as `service_key` (normally the leaf's).
    pub key_pkcs8: Vec<u8>,
    /// Q8: storage's meta-plane leaf (clientAuth, the identity URI of storage's node, role `storage`), written as
    /// `metadata_cert_chain`, with its key as `metadata_key`.
    pub meta_leaf: BedLeaf,
    /// Q8: the meta-plane CA bundle written as `metadata_trust_bundle` (normally the bed CA, which issued both leaves;
    /// the two keys are still distinct files and distinct types in storage).
    pub meta_bundle_pem: String,
    /// A public file (`"service_cert_chain"`, `"trust_bundle"` or `"metadata_trust_bundle"`) written as a FIFO in
    /// place of its content (normally none).
    pub fifo: Option<&'static str>,
}

/// Replaces the file at `path` with a FIFO that no process writes.
fn make_fifo(path: &str) {
    let _ = std::fs::remove_file(path);
    rustix::fs::mknodat(
        rustix::fs::CWD,
        path,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_bits_truncate(0o644),
        0,
    )
    .expect("harness: mkfifo");
}

impl StorageFiles {
    /// A valid storage identity under `bed`: a serverAuth leaf with storage's identity URI, a Storage decision bound
    /// to it, and a clientAuth meta-plane leaf of the same node and trust domain (Q8).
    pub fn valid(bed: &Bed) -> Self {
        let node = random16();
        let uri = bed.identity_uri(TRUST_DOMAIN, node, "storage");
        let leaf = bed.leaf_with_uri(&bed.ca, "storage", LeafUsage::Server, &uri);
        let (decision, _) = bed.decision(&leaf.cert_der, ROLE_STORAGE, |d| {
            d.common.node_id = node;
        });
        let key_pkcs8 = leaf.key_pkcs8_der.to_vec();
        StorageFiles {
            leaf,
            decision,
            signers: bed.signers_bytes(),
            bundle_pem: bed.ca.cert_pem(),
            key_pkcs8,
            meta_leaf: bed.leaf_with_uri(&bed.ca, "storage-meta", LeafUsage::Client, &uri),
            meta_bundle_pem: bed.ca.cert_pem(),
            fifo: None,
        }
    }

    /// Writes the files under `dir`: the `identity` and `topology` config values.
    pub fn write(&self, dir: &Path) -> (Value, Value) {
        let chain = write(
            &dir.join("storage-chain.pem"),
            pem("CERTIFICATE", &self.leaf.cert_der).as_bytes(),
            0o644,
        );
        let bundle = write(&dir.join("bundle.pem"), self.bundle_pem.as_bytes(), 0o644);
        let meta_bundle = write(
            &dir.join("meta-bundle.pem"),
            self.meta_bundle_pem.as_bytes(),
            0o644,
        );
        match self.fifo {
            None => {}
            Some("service_cert_chain") => make_fifo(&chain),
            Some("trust_bundle") => make_fifo(&bundle),
            Some("metadata_trust_bundle") => make_fifo(&meta_bundle),
            Some(other) => panic!("harness: no public identity file {other}"),
        }
        let key = write(
            &dir.join("storage.key"),
            pem("PRIVATE KEY", &self.key_pkcs8).as_bytes(),
            0o600,
        );
        let meta_chain = write(
            &dir.join("meta-chain.pem"),
            pem("CERTIFICATE", &self.meta_leaf.cert_der).as_bytes(),
            0o644,
        );
        let meta_key = write(
            &dir.join("meta.key"),
            pem("PRIVATE KEY", &self.meta_leaf.key_pkcs8_der).as_bytes(),
            0o600,
        );
        let adm = write(&dir.join("storage-admission.cose"), &self.decision, 0o600);
        let signers = write(&dir.join("signers.cbor"), &self.signers, 0o600);
        (
            json!({ "files": {
                "service_cert_chain": chain,
                "service_key": key,
                "trust_bundle": bundle,
                "metadata_cert_chain": meta_chain,
                "metadata_key": meta_key,
                "metadata_trust_bundle": meta_bundle,
                "admission_result": adm,
                "admission_signers": signers
            }}),
            json!({ "site": "bed", "rack": "bed", "server": "storage-0" }),
        )
    }
}

/// Whether this process runs in a user namespace that does not map its uid (`/proc/self/uid_map` has no line, a
/// source the product does not read). A bed storage then refuses every private file (exit 78), by design.
pub fn unmapped() -> bool {
    std::fs::read_to_string("/proc/self/uid_map")
        .expect("harness: /proc/self/uid_map")
        .lines()
        .next()
        .is_none()
}
