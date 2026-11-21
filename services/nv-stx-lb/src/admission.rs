//! The lb's own identity: the bed admission files, read and checked at load (SEAM-13 §3.15a, 0.22; WP-D0-16 P5-3c-1),
//! or (P3a of the product data path, every build) the product `identity.store` ([`load_product`]: the signed SEAM-13
//! §3.4 trust bundle). The bed parts are built only with the `bed-file-identity` feature: a production build has no
//! `identity.files` table (SEAM-19 §3.10, INV-DEP-41) and links no unsigned-trust-root decoder (INV-ID-56).
//!
//! [`load`] runs after the configuration parses and before the lb binds or sends any HELLO. In order:
//! 1. the service certificate chain (PEM) gives the leaf, and the leaf its SPKI;
//! 2. the service key (PEM PKCS#8, a private file) becomes a one-key [`Pkcs8KeyStore`], and its public key must be the
//!    leaf's SPKI, so the lb's proofs and its decision bind one key (§3.15a);
//! 3. the admission-signers file (a private file, at most 4,096 bytes) decodes (`dev-*` only);
//! 4. the admission decision (a private file, at most 4,096 bytes) passes §3.10 rule 2 (`verify_decision`) against the
//!    signers file's member keys, trust domain and cluster, audience `peers`, kind Service, the system clock, no
//!    revocation feed, and the leaf's SPKI digest as the presented key;
//! 5. the decision names the lb role, and its `admission_ref` (`AdmissionId`, generation, `ServiceInstanceRef`) is
//!    derived from the payload, never configured.
//!
//! Every refusal is a configuration refusal (exit 78) that names the key and the rule, and nothing is logged of the
//! bytes. The check is refusal-only (§3.15a): storage's §3.15 checks 5-6 at HELLO stay the gate, and nothing here is
//! cached as an authority.

#[cfg(feature = "bed-file-identity")]
use std::io::Read as _;
#[cfg(feature = "bed-file-identity")]
use std::path::Path;
use std::sync::Arc;

use nv_stx_identity::cert::{CertificateDer, TrustAnchor, UnixTime};
#[cfg(feature = "bed-file-identity")]
use nv_stx_identity::decision::signers::{
    AdmissionSigners, SIGNERS_FILE_CAP, SignersError, decode_admission_signers,
};
use nv_stx_identity::decision::{DecisionError, MemberKey};
use nv_stx_identity::decision::{DecisionKind, VerifyContext, verify_decision};
use nv_stx_identity::endpoint::{EndpointResolver, EndpointSource};
#[cfg(feature = "bed-file-identity")]
use nv_stx_identity::keystore::Pkcs8KeyStore;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::names;
use nv_stx_identity::peer_binding::{leaf_spki, leaf_spki_sha256};
use nv_stx_identity::service_identity::{self, ServiceIdentitySource};
use nv_stx_identity::svcadmit;
use nv_stx_identity::trust::{Capability, Plane, VerifiedTrustBundle};
use nv_stx_types::context::AdmissionRef;
use nv_stx_types::generation::AdmissionGeneration;
use nv_stx_types::id::AdmissionId;
use nv_stx_types::id::NodeId;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
#[cfg(feature = "bed-file-identity")]
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
#[cfg(feature = "bed-file-identity")]
use rustix::io::Errno;
#[cfg(feature = "bed-file-identity")]
use rustls::pki_types::PrivatePkcs8KeyDer;
#[cfg(feature = "bed-file-identity")]
use rustls::pki_types::pem::PemObject;
#[cfg(feature = "bed-file-identity")]
use zeroize::{Zeroize as _, Zeroizing};

#[cfg(feature = "bed-file-identity")]
use crate::config::{IdentityFiles, KeyFileFacts, UidView, check_key_facts};
use crate::config::{IdentityStore, LbConfigError, field};

/// The largest admission decision (SEAM-13 §3.10 and §3.15a: at most 4,096 bytes; SEAM-08 `MAX_ADMISSION_RESULT`).
#[cfg(feature = "bed-file-identity")]
pub(crate) const ADMISSION_RESULT_CAP: usize = 4096;
/// The largest service-key file read (a P-256 PKCS#8 PEM is about 240 bytes).
#[cfg(feature = "bed-file-identity")]
const KEY_FILE_CAP: usize = 4096;
/// The largest service certificate chain read.
#[cfg(feature = "bed-file-identity")]
const CERT_CHAIN_CAP: usize = 64 * 1024;
/// The one key name of the lb's [`Pkcs8KeyStore`].
pub(crate) const SERVICE_KEY_NAME: &str = "service";
/// The lb's peer audience (SEAM-13 §3.15a: "the lb's peer audience").
pub(crate) const PEER_AUDIENCE: &str = "peers";
/// SEAM-13 §3.15a: until a `TrustBundle` exists, both sides of a bed session send and sign with generation 1.
#[cfg(feature = "bed-file-identity")]
pub(crate) const BED_TRUST_BUNDLE_GENERATION: u64 = 1;
/// The clock the load-time check reads, named in its log line (SEAM-13 §3.15a: the system clock, bed only).
#[cfg(feature = "bed-file-identity")]
pub(crate) const CLOCK_SOURCE: &str = "system-bed";

#[cfg(feature = "bed-file-identity")]
const K_RESULT: &str = "identity.files.admission_result";
#[cfg(feature = "bed-file-identity")]
const K_SIGNERS: &str = "identity.files.admission_signers";
#[cfg(feature = "bed-file-identity")]
const K_CERT: &str = "identity.files.service_cert_chain";
#[cfg(feature = "bed-file-identity")]
const K_KEY: &str = "identity.files.service_key";

/// What storage's decision is verified under at HELLO_ACK: the trust domain and cluster, the admission-sign members'
/// keys (uncompressed P-256 points), and whether a development decision is refused. From the bed's signers file, or
/// from the signed trust bundle ([`load_product`]).
#[derive(Clone, Debug)]
pub(crate) struct PeerTrust {
    pub(crate) trust_domain: String,
    pub(crate) cluster_id: [u8; 16],
    members: Vec<([u8; 16], Vec<u8>)>,
    pub(crate) require_production: bool,
}

impl PeerTrust {
    /// The bed's signers file as peer trust: development decisions accepted (its domain is always `dev-*`).
    #[cfg(feature = "bed-file-identity")]
    fn bed(signers: &AdmissionSigners) -> PeerTrust {
        PeerTrust {
            trust_domain: signers.trust_domain().to_owned(),
            cluster_id: *signers.cluster_id(),
            members: signers
                .member_keys()
                .iter()
                .map(|k| (k.member_id, k.public_key.to_vec()))
                .collect(),
            // SEAM-13 INV-ID-56: the bed's signers file is a dev-* trust root; its decisions are development ones
            require_production: false,
        }
    }

    /// The member keys a decision is tried against.
    pub(crate) fn member_keys(&self) -> Vec<MemberKey<'_>> {
        self.members
            .iter()
            .map(|(id, point)| MemberKey {
                member_id: *id,
                public_key: point,
            })
            .collect()
    }
}

/// The clock the lb's identity checks read: Unix milliseconds and webpki's time, `None` when unreadable. The bed's is
/// [`bed_clock`] (the system clock, §3.15a); a product identity takes SEAM-06 trusted time (P8), never the system clock.
pub(crate) type Clock = fn() -> Option<(u64, UnixTime)>;

/// The bed's clock (SEAM-13 §3.15a "Bed-only exception"): [`system_now_ms`].
#[cfg(feature = "bed-file-identity")]
pub(crate) fn bed_clock() -> Option<(u64, UnixTime)> {
    let ms = system_now_ms().ok()?;
    Some((
        ms,
        UnixTime::since_unix_epoch(std::time::Duration::from_millis(ms)),
    ))
}

/// The lb's verified identity, for the storage session (P5-3c-2). Holds no secret in its `Debug`.
pub(crate) struct Identity {
    /// The decision bytes, sent verbatim as HELLO `admission_result` (§3.15a).
    pub(crate) admission_result: Vec<u8>,
    /// Derived from the verified payload, never configured (§3.15a).
    pub(crate) admission_ref: AdmissionRef,
    /// The decision's `not_after_ms`.
    pub(crate) not_after_ms: u64,
    /// What storage's decision is verified under at HELLO_ACK (§3.15a; the bundle's members for a product identity).
    pub(crate) peers: PeerTrust,
    /// The clock every check reads (§3.15a's bed clock, or the product's trusted time).
    pub(crate) clock: Clock,
    /// How the clock is named in logs.
    pub(crate) clock_label: &'static str,
    /// The trust-bundle generation the lb sends and signs with, and expects of storage (the bed's 1).
    pub(crate) bundle_generation: u64,
    /// The lb's service key, whose public key is the leaf's SPKI (checked); it signs the HELLO_FINISH proof, (S5.6-3a)
    /// the `storage.rpc` TLS client's CertificateVerify and (WP-D3-17 L2) the service-admission proof the agent relays,
    /// so it is shared, by every refreshed identity too ([`Identity::adopt`]).
    pub(crate) service_key: Arc<dyn ServiceKeyStore + Send + Sync>,
    /// The service certificate chain, leaf first (HELLO `service_cert_chain`).
    pub(crate) service_cert_chain: Vec<CertificateDer<'static>>,
    /// (WP-D3-17 L2) The decision's `issued_at_ms`: with `not_after_ms`, the agent poll's period
    /// (`svcadmit::poll_interval_ms`).
    #[cfg_attr(
        not(any(feature = "provider-cp-021", feature = "bed-file-identity")),
        allow(dead_code, reason = "only the CP-021 refresh polls on it")
    )]
    pub(crate) issued_at_ms: u64,
    /// (CT-ID-12) The decision `admission_result` verified as: each Ready session's revocation gate also holds the lb's
    /// own decision to the feed, so a revoked lb fences itself (SEAM-13 INV-ID-11) whatever storage's feed has applied.
    pub(crate) decision: Arc<nv_stx_identity::decision::AdmissionDecision>,
}

/// What a served decision's terms are, once it verified ([`served_terms`]).
struct ServedTerms {
    admission_ref: AdmissionRef,
    issued_at_ms: u64,
    not_after_ms: u64,
    decision: Arc<nv_stx_identity::decision::AdmissionDecision>,
}

/// WP-D3-17 L2: an agent-served decision `bytes` for this lb, checked in full at `now_ms` (the checks the provisioned
/// file passes, then the XO's skew cap): §3.10 rule 2 under `peers` (exactly one admission member, the trust domain and
/// cluster, audience `peers`, kind Service, production unless `dev-*`), bound to the leaf whose SPKI digest is
/// `spki_sha256`, role Lb, node `node`, a non-zero id and generation, and a `not_after` at most
/// `SERVICE_TTL_MAX_MS` + `SERVICE_TTL_SKEW_SLACK_MS` ahead of `now_ms`. The rule broken is the refusal.
fn served_terms(
    peers: &PeerTrust,
    bytes: &[u8],
    spki_sha256: [u8; 32],
    node: NodeId,
    now_ms: u64,
) -> Result<ServedTerms, &'static str> {
    let keys = peers.member_keys();
    let never = |_: &[u8; 16], _: u64| false;
    let ctx = VerifyContext {
        trust_domain: &peers.trust_domain,
        cluster_id: peers.cluster_id,
        audience: PEER_AUDIENCE,
        expected_kind: DecisionKind::Service,
        now_ms,
        member_keys: &keys,
        // SEAM-13 INV-ID-17: outside a dev-* domain only a production decision
        require_production: peers.require_production,
        is_revoked: &never,
        // SEAM-13 INV-ID-08: the served decision binds the lb's own leaf key, never another
        presented_spki_sha256: Some(spki_sha256),
    };
    let v = verify_decision(bytes, &ctx).map_err(decision_rule)?;
    let d = &v.decision;
    let role = d
        .service
        .as_ref()
        .and_then(|s| u16::try_from(s.role).ok())
        .and_then(|c| ServiceRole::from_code(c).ok());
    // SEAM-13 INV-ID-08: a decision for another role is never the lb's
    if role != Some(ServiceRole::Lb) {
        return Err("the decision does not admit the lb role");
    }
    // SEAM-13 INV-ID-44: a decision for another node is never this lb's
    if d.common.node_id != *node.as_bytes() {
        return Err("the decision names another node");
    }
    // SEAM-13 INV-ID-09: the XO's skew bound: a served decision never lives longer than the TTL cap plus the slack
    if !svcadmit::served_not_after_ok(d.common.not_after_ms, now_ms) {
        return Err("not_after is further ahead than the service TTL cap plus the skew slack");
    }
    Ok(ServedTerms {
        admission_ref: AdmissionRef {
            admission: AdmissionId::from_bytes(d.common.admission_id)
                .map_err(|_| "the decision's admission id is all zero")?,
            generation: AdmissionGeneration::new(d.common.generation)
                .ok_or("the decision's generation is 0")?,
            service: ServiceInstanceRef {
                node,
                role: ServiceRole::Lb,
            },
        },
        issued_at_ms: d.common.issued_at_ms,
        not_after_ms: d.common.not_after_ms,
        decision: Arc::new(d.clone()),
    })
}

impl Identity {
    /// WP-D3-17 L2: this identity with the agent-served decision `bytes` in place of its own, checked in full at
    /// `now_ms` ([`served_terms`], bound to this identity's own leaf and node). Everything else (the key, the chain, the
    /// peer trust, the clock, the bundle generation) is this identity's. The rule broken is the refusal, and this
    /// identity stays the lb's.
    ///
    /// # Errors
    /// The rule the served decision broke.
    #[cfg_attr(
        not(any(feature = "provider-cp-021", feature = "bed-file-identity", test)),
        allow(
            dead_code,
            reason = "a zero-plugin product build holds one session and never refreshes it"
        )
    )]
    pub(crate) fn adopt(&self, bytes: &[u8], now_ms: u64) -> Result<Identity, &'static str> {
        let leaf = self
            .service_cert_chain
            .first()
            .ok_or("the identity holds no certificate")?;
        let spki = leaf_spki_sha256(leaf.as_ref()).ok_or("the leaf certificate does not parse")?;
        let t = served_terms(
            &self.peers,
            bytes,
            spki,
            self.admission_ref.service.node,
            now_ms,
        )?;
        Ok(Identity {
            admission_result: bytes.to_vec(),
            admission_ref: t.admission_ref,
            not_after_ms: t.not_after_ms,
            issued_at_ms: t.issued_at_ms,
            peers: self.peers.clone(),
            clock: self.clock,
            clock_label: self.clock_label,
            bundle_generation: self.bundle_generation,
            service_key: Arc::clone(&self.service_key),
            service_cert_chain: self.service_cert_chain.clone(),
            decision: t.decision,
        })
    }
}

/// The uncompressed P-256 point of `key`'s [`SERVICE_KEY_NAME`] (the last 65 bytes of its DER SPKI, leading `0x04`).
pub(crate) fn service_point(key: &(dyn ServiceKeyStore + Send + Sync)) -> Option<Vec<u8>> {
    let spki = key.public_key_spki(SERVICE_KEY_NAME).ok()?;
    let point = spki.get(spki.len().checked_sub(65)?..)?;
    (point.first() == Some(&0x04)).then(|| point.to_vec())
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-13 INV-ID-14: the key store prints its name only; no decision or certificate bytes either
        f.debug_struct("Identity")
            .field("admission_ref", &self.admission_ref)
            .field("not_after_ms", &self.not_after_ms)
            .field("admission_result_len", &self.admission_result.len())
            .field("clock", &self.clock_label)
            .field("certificates", &self.service_cert_chain.len())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "bed-file-identity")]
/// The system clock in Unix milliseconds: the bed's load-time clock (SEAM-13 §3.15a), never SEAM-06 trusted time.
///
/// # Errors
/// A clock before the Unix epoch (or past `u64` milliseconds) is a refusal of the decision.
pub(crate) fn system_now_ms() -> Result<u64, LbConfigError> {
    // SEAM-13 INV-ID-56: §3.15a's load-time precheck reads the system clock; it is refusal-only (a slow clock can only
    // refuse an unexpired decision as expired here, and storage's HELLO check stays the gate). Bed builds only.
    #[allow(
        clippy::disallowed_methods,
        reason = "SEAM-13 §3.15a: the bed's refusal-only load-time check reads the system clock"
    )]
    let now = std::time::SystemTime::now();
    now.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .ok_or(field(K_RESULT, "the system clock is before the Unix epoch"))
}

#[cfg(feature = "bed-file-identity")]
/// Opens `p` without following a final symlink and without blocking on a FIFO, then `fstat`s the descriptor: the
/// checks then judge the file actually opened, never a path that could be swapped between a check and the read.
pub(crate) fn open_regular(
    p: &Path,
    key: &'static str,
) -> Result<(std::fs::File, KeyFileFacts), LbConfigError> {
    let fd = open(
        p,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::LOOP => field(key, "must be a regular file (no symlink)"),
        Errno::NOENT => field(key, "does not exist"),
        _ => field(key, "cannot be opened"),
    })?;
    let st = fstat(&fd).map_err(|_| field(key, "cannot be read"))?;
    let facts = KeyFileFacts {
        regular: FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
        mode: st.st_mode,
        owner: st.st_uid,
    };
    if !facts.regular {
        return Err(field(key, "must be a regular file (no symlink)"));
    }
    Ok((std::fs::File::from(fd), facts))
}

#[cfg(feature = "bed-file-identity")]
/// Reads at most `cap` bytes of an opened file; one byte more is a refusal (never truncated).
pub(crate) fn read_bounded(
    f: std::fs::File,
    cap: usize,
    key: &'static str,
    too_large: &'static str,
) -> Result<Zeroizing<Vec<u8>>, LbConfigError> {
    let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
    // sized once (every cap here is at most 64 KiB), so `read_to_end` never reallocates and leaves no unwiped copy of
    // a key file behind (SEAM-13 INV-ID-14); `Zeroizing` wipes this one buffer
    let mut bytes = Zeroizing::new(Vec::with_capacity(cap.saturating_add(1)));
    f.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| field(key, "cannot be read"))?;
    if bytes.len() > cap {
        return Err(field(key, too_large));
    }
    Ok(bytes)
}

#[cfg(feature = "bed-file-identity")]
/// A private file: [`open_regular`], then the key-file rule on the opened descriptor ([`check_key_facts`]: mode 0600
/// or tighter, owned by the lb's uid, ownership established), then a bounded read.
fn read_private(
    p: &Path,
    key: &'static str,
    uids: UidView,
    cap: usize,
    too_large: &'static str,
) -> Result<Zeroizing<Vec<u8>>, LbConfigError> {
    let (f, facts) = open_regular(p, key)?;
    let ids = uids(key)?;
    // SEAM-13 INV-ID-56: the trust root and the decision are as private as the key: no other user can replace them
    check_key_facts(facts, ids, key)?;
    read_bounded(f, cap, key, too_large)
}

#[cfg(feature = "bed-file-identity")]
/// SEAM-13 §3.15a's load-time check of the bed admission files (module documentation), at `now_ms` on the system
/// clock ([`system_now_ms`]), with the private files judged against `uids`.
///
/// # Errors
/// The first refusal, as a field refusal of the key whose file broke the rule (exit 78).
pub(crate) fn load(
    files: &IdentityFiles,
    uids: UidView,
    now_ms: u64,
) -> Result<Identity, LbConfigError> {
    // 1. The service certificate chain: regular file, bounded, PEM, leaf first.
    let (f, _) = open_regular(&files.service_cert_chain, K_CERT)?;
    let pem = read_bounded(f, CERT_CHAIN_CAP, K_CERT, "larger than 65536 bytes")?;
    let chain = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| field(K_CERT, "not a PEM certificate chain"))?;
    let leaf = chain.first().ok_or(field(K_CERT, "holds no certificate"))?;
    let spki =
        leaf_spki(leaf.as_ref()).ok_or(field(K_CERT, "the leaf certificate does not parse"))?;
    let spki_sha256 = leaf_spki_sha256(leaf.as_ref())
        .ok_or(field(K_CERT, "the leaf certificate does not parse"))?;

    // 2. The service key: a private file, PKCS#8 PEM, into the one-key store; its public key must be the leaf's.
    let pem = read_private(
        &files.service_key,
        K_KEY,
        uids,
        KEY_FILE_CAP,
        "larger than 4096 bytes",
    )?;
    let mut der = PrivatePkcs8KeyDer::from_pem_slice(&pem)
        .map_err(|_| field(K_KEY, "not a PEM PKCS#8 private key"))?;
    let doc = Zeroizing::new(der.secret_pkcs8_der().to_vec());
    // SEAM-13 INV-ID-14: the decoded copy is wiped once the store holds its own (zeroized on drop)
    der.zeroize();
    let service_key = Pkcs8KeyStore::new(SERVICE_KEY_NAME, doc)
        .map_err(|_| field(K_KEY, "not a P-256 PKCS#8 private key"))?;
    let own_spki = service_key
        .public_key_spki(SERVICE_KEY_NAME)
        .map_err(|_| field(K_KEY, "not a P-256 PKCS#8 private key"))?;
    // SEAM-13 INV-ID-08: the key that signs the lb's proofs is the key its certificate and decision bind (§3.15a)
    if own_spki != spki {
        return Err(field(
            K_KEY,
            "is not the key of the service certificate's leaf",
        ));
    }

    // 3. The admission-signers file: a private file, bounded, strict decode, `dev-*` only.
    let bytes = read_private(
        &files.admission_signers,
        K_SIGNERS,
        uids,
        SIGNERS_FILE_CAP,
        "larger than 4096 bytes",
    )?;
    // SEAM-13 INV-ID-56: the unsigned file is a development trust root only; a `prod` domain is refused by the decoder
    let signers =
        decode_admission_signers(&bytes).map_err(|e| field(K_SIGNERS, signers_rule(e)))?;

    // 4. The admission decision: a private file, bounded, then §3.10 rule 2.
    let decision_bytes = read_private(
        &files.admission_result,
        K_RESULT,
        uids,
        ADMISSION_RESULT_CAP,
        "larger than 4096 bytes",
    )?;
    let members = signers.member_keys();
    // SEAM-13 INV-ID-56: a bed has no revocation feed (§3.15a); the check is refusal-only, storage's HELLO check the gate
    let not_revoked = |_: &[u8; 16], _: u64| false;
    let ctx = VerifyContext {
        trust_domain: signers.trust_domain(),
        cluster_id: *signers.cluster_id(),
        audience: PEER_AUDIENCE,
        expected_kind: DecisionKind::Service,
        now_ms,
        member_keys: &members,
        require_production: false,
        is_revoked: &not_revoked,
        // SEAM-13 INV-ID-08: a decision for another key is refused
        presented_spki_sha256: Some(spki_sha256),
    };
    let verified =
        verify_decision(&decision_bytes, &ctx).map_err(|e| LbConfigError::Admission {
            rule: decision_rule(e),
            id_code: e.code().as_str(),
        })?;
    drop(members);

    // 5. The lb role, and the derived admission_ref.
    let d = &verified.decision;
    let service = d.service.as_ref().ok_or(LbConfigError::Admission {
        rule: "not a service decision (kind 2)",
        id_code: DecisionError::WrongKind.code().as_str(),
    })?;
    let role = u16::try_from(service.role)
        .ok()
        .and_then(|c| ServiceRole::from_code(c).ok());
    if role != Some(ServiceRole::Lb) {
        return Err(field(K_RESULT, "the decision does not admit the lb role"));
    }
    let admission_ref = AdmissionRef {
        admission: AdmissionId::from_bytes(d.common.admission_id)
            .map_err(|_| field(K_RESULT, "the decision's admission id is all zero"))?,
        generation: AdmissionGeneration::new(d.common.generation)
            .ok_or(field(K_RESULT, "the decision's generation is 0"))?,
        service: ServiceInstanceRef {
            node: NodeId::from_bytes(d.common.node_id)
                .map_err(|_| field(K_RESULT, "the decision's node id is all zero"))?,
            role: ServiceRole::Lb,
        },
    };
    let not_after_ms = d.common.not_after_ms;
    Ok(Identity {
        admission_result: decision_bytes.to_vec(),
        admission_ref,
        not_after_ms,
        issued_at_ms: d.common.issued_at_ms,
        peers: PeerTrust::bed(&signers),
        clock: bed_clock,
        clock_label: CLOCK_SOURCE,
        bundle_generation: BED_TRUST_BUNDLE_GENERATION,
        service_key: Arc::new(service_key),
        service_cert_chain: chain,
        decision: Arc::new(d.clone()),
    })
}

#[cfg(feature = "bed-file-identity")]
/// The rule of a malformed signers file (`SignersError::Malformed`).
const SIGNERS_MALFORMED: &str = "malformed (not the canonical SEAM-13 §3.15a map, or a trust domain other than \
                                 dev- followed by 1 to 16 of [a-z0-9])";

#[cfg(feature = "bed-file-identity")]
/// The rule a refused signers file broke (`SignersError`, SEAM-13 §3.15a).
fn signers_rule(e: SignersError) -> &'static str {
    match e {
        SignersError::TooLarge => "larger than 4096 bytes",
        SignersError::Malformed => SIGNERS_MALFORMED,
        SignersError::UnsupportedVersion => "unsupported admission-signers version",
        SignersError::ProductionTrustDomain => {
            "names a non-development trust domain (only dev-<id>, INV-ID-56)"
        }
        SignersError::SignerCount => "must list 1 to 16 signers",
        SignersError::ZeroId => "has an all-zero cluster or member id",
        SignersError::Duplicate => "lists a member or a key twice",
        SignersError::InvalidKey => "has a key that is not a valid P-256 point",
    }
}

/// The SEAM-13 §3.10 rule 2 step a refused decision broke.
pub(crate) fn decision_rule(e: DecisionError) -> &'static str {
    match e {
        DecisionError::TooLarge => "larger than 4096 bytes",
        DecisionError::Malformed(_) => "not a v1 COSE_Sign1 admission decision",
        DecisionError::WrongContentType => "wrong COSE content type",
        DecisionError::UnsupportedAlg => "signature algorithm is not ES256",
        DecisionError::TooManyMemberKeys => "more than 16 member keys",
        DecisionError::UnknownSigner => "signed by no member of the signers file",
        DecisionError::AmbiguousSigner => "verified by more than one member key",
        DecisionError::VerifierMismatch => "names another member than the one whose key verified",
        DecisionError::UnsupportedVersion => "unsupported decision version",
        DecisionError::UnsupportedKind => "unsupported decision kind",
        DecisionError::UnknownKey => "carries a key v1 does not define",
        DecisionError::CriticalExtension => "carries a critical extension",
        DecisionError::UnknownClaimKey => "carries an unregistered claim key",
        DecisionError::ClaimClassMismatch => "carries a claim of the wrong class",
        DecisionError::TrustDomainMismatch => {
            "names another trust domain or cluster than the signers file"
        }
        DecisionError::AudienceMismatch => "does not list the audience peers",
        DecisionError::Expired => "expired on the system clock",
        DecisionError::Revoked => "revoked",
        DecisionError::PresentedKeyMissing => "no presented key",
        DecisionError::KeyHashMismatch => "binds another key than the service certificate's",
        DecisionError::DevelopmentMode => "a development decision where production is required",
        DecisionError::SignerFailed => "signer failed",
        DecisionError::WrongKind => "not a service decision (kind 2)",
        _ => "refused by SEAM-13 §3.10 rule 2",
    }
}

/// The `identity.store.*` key a [`service_identity::LoadError`] input names.
fn store_key(input: &str) -> &'static str {
    match input {
        "trust_bundle" => "identity.store.trust_bundle",
        "service_cert_chain" => "identity.store.service_cert_chain",
        "key_store" => "identity.store.key_store",
        "admission_result" => "identity.store.admission_result",
        "endpoint_ca" => "identity.store.endpoint_ca",
        "endpoint_cert_chain" => "identity.store.endpoint_cert_chain",
        "endpoint_alias" => "identity.store.endpoint_alias",
        _ => "identity.store",
    }
}

/// P4b of the product data path: the `lb.s3` endpoint certificate from `[identity.store]`'s `endpoint_*` keys at
/// `clock`'s time (SEAM-13 §3.18, the interim `EndpointIdentity`; `nv_stx_identity::endpoint`, refusal-only): the CA
/// under its pin, the leaf to that CA for serverAuth and covering the alias, the key store's named key the leaf's.
/// `None` when the store names no endpoint. The resolver answers only its alias (SEAM-12 INV-NET-25) and goes into
/// nv-stx-net's `tls.s3` configuration unchanged. `clock` is the product start's synchronised kernel clock (S1.23, P8:
/// `kernel_time::kernel_identity_now`).
///
/// # Errors
/// [`LbConfigError::Store`] naming the refused `identity.store.*` key; a field error without trusted time.
#[cfg_attr(
    all(feature = "bed-file-identity", not(test)),
    allow(
        dead_code,
        reason = "a bed start serves the bed resolver's identity.files certificate"
    )
)]
pub(crate) fn load_endpoint(
    store: &IdentityStore,
    clock: Clock,
) -> Result<Option<EndpointResolver>, LbConfigError> {
    let Some(ep) = &store.endpoint else {
        return Ok(None);
    };
    let (now_ms, _) = clock().ok_or(field("identity.store", "no trusted time"))?;
    let src = EndpointSource {
        endpoint_ca_spki_sha256: ep.ca_spki_sha256,
        endpoint_ca: ep.ca.clone(),
        endpoint_cert_chain: ep.cert_chain.clone(),
        key_store: store.key_store.clone(),
        endpoint_key_name: ep.key_name.clone(),
        endpoint_alias: ep.alias.clone(),
    };
    EndpointResolver::load(&src, now_ms)
        .map(Some)
        .map_err(|e| LbConfigError::Store {
            key: store_key(e.input),
            reason: e.reason,
            id_code: e.code.as_str(),
        })
}

/// P3a of the product data path: loads and checks the lb's own product identity from `[identity.store]` at `clock`'s
/// time (SEAM-13 §3.4; `nv_stx_identity::service_identity::load`, refusal-only): the bundle under the pinned root, the
/// lb's chain to its svc plane, the key store's key the leaf's (A4), its decision under the bundle's admission-sign
/// members for role `Lb`. Gives the identity, the svc-plane anchors (minus retired CAs) storage's chain is verified
/// to, and the verified bundle (S1.23 P11: the lb's catalog door verifies the metadata catalog under its root pin and
/// checks its trust domain and cluster). Storage is then checked against the bundle's admission-sign members, production outside `dev-*`. `clock` is the
/// product start's synchronised kernel clock (S1.23, P8), which the identity keeps for storage's HELLO_ACK.
///
/// # Errors
/// The first refusal, naming its `identity.store` key (exit 78).
#[cfg_attr(
    all(feature = "bed-file-identity", not(test)),
    allow(dead_code, reason = "a bed start loads its identity.files")
)]
pub(crate) fn load_product(
    store: &IdentityStore,
    clock: Clock,
    clock_label: &'static str,
) -> Result<(Identity, Vec<TrustAnchor<'static>>, VerifiedTrustBundle), LbConfigError> {
    let (now_ms, _) = clock().ok_or(field("identity.store", "no trusted time"))?;
    let src = ServiceIdentitySource {
        root_spki_sha256: store.root_spki_sha256,
        trust_bundle: store.trust_bundle.clone(),
        service_cert_chain: store.service_cert_chain.clone(),
        key_store: store.key_store.clone(),
        key_name: SERVICE_KEY_NAME.to_owned(),
        admission_result: store.admission_result.clone(),
        // a named residual: the held generation is not persisted yet (p3-plan "Config")
        min_bundle_generation: 0,
    };
    // SEAM-13 INV-ID-56: the product trust root is the signed bundle under the pinned root
    let si = service_identity::load(&src, ServiceRole::Lb, now_ms).map_err(|e| {
        LbConfigError::Store {
            key: store_key(e.input),
            reason: e.reason,
            id_code: e.code.as_str(),
        }
    })?;
    let bundle = si.bundle();
    // SEAM-13 INV-ID-12: a retired CA anchors no peer (plane_anchors drops it)
    let anchors = bundle
        .plane_anchors(Plane::Svc)
        .map_err(|_| field("identity.store.trust_bundle", "no usable svc plane"))?;
    let chain: Vec<CertificateDer<'static>> = si
        .chain()
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let leaf = chain.first().ok_or(field(
        "identity.store.service_cert_chain",
        "holds no certificate",
    ))?;
    // the store is reopened so the session owns its key; A4 is checked again on the reopened store
    let keystore = FileKeyStore::open(&store.key_store)
        .map_err(|_| field("identity.store.key_store", "cannot be opened"))?;
    let key_spki = keystore
        .public_key_spki(SERVICE_KEY_NAME)
        .map_err(|_| field("identity.store.key_store", "holds no key `service`"))?;
    // SEAM-13 INV-ID-08: the key that signs the lb's proofs is the key its certificate and decision bind
    if leaf_spki(leaf.as_ref()).as_deref() != Some(key_spki.as_slice()) {
        return Err(field(
            "identity.store.key_store",
            "is not the key of the service certificate's leaf",
        ));
    }
    let admission_ref = AdmissionRef {
        admission: AdmissionId::from_bytes(si.admission_id()).map_err(|_| {
            field(
                "identity.store.admission_result",
                "an all-zero admission id",
            )
        })?,
        generation: AdmissionGeneration::new(si.admission_generation())
            .ok_or(field("identity.store.admission_result", "generation 0"))?,
        service: ServiceInstanceRef {
            node: si.node_id(),
            role: ServiceRole::Lb,
        },
    };
    let peers = PeerTrust {
        trust_domain: bundle.trust_domain().to_owned(),
        cluster_id: bundle.cluster_id(),
        members: bundle
            .member_keys(Capability::AdmissionSign)
            .iter()
            .map(|k| (k.member_id, k.public_key.to_vec()))
            .collect(),
        // SEAM-13 INV-ID-17: a development decision only in a dev-* domain
        require_production: !names::is_dev_trust_domain(bundle.trust_domain()),
    };
    // the decision's not_after, for the start log: the decision just verified, verified again under the same members
    // (WP-D3-17 L2: and its issued_at, the agent poll's period)
    let (not_after_ms, issued_at_ms, decision) = {
        let keys = peers.member_keys();
        let never = |_: &[u8; 16], _: u64| false;
        let ctx = VerifyContext {
            trust_domain: &peers.trust_domain,
            cluster_id: peers.cluster_id,
            audience: PEER_AUDIENCE,
            expected_kind: DecisionKind::Service,
            now_ms,
            member_keys: &keys,
            require_production: peers.require_production,
            is_revoked: &never,
            presented_spki_sha256: leaf_spki_sha256(leaf.as_ref()),
        };
        verify_decision(si.admission_result(), &ctx)
            .map(|v| {
                (
                    v.decision.common.not_after_ms,
                    v.decision.common.issued_at_ms,
                    Arc::new(v.decision),
                )
            })
            .map_err(|e| field("identity.store.admission_result", decision_rule(e)))?
    };
    tracing::info!(
        generation = si.admission_generation(),
        bundle_generation = bundle.generation(),
        clock = clock_label,
        "lb product identity verified at load (refusal-only precheck)"
    );
    Ok((
        Identity {
            admission_result: si.admission_result().to_vec(),
            admission_ref,
            not_after_ms,
            issued_at_ms,
            peers,
            clock,
            clock_label,
            bundle_generation: bundle.generation(),
            service_key: Arc::new(keystore),
            service_cert_chain: chain,
            decision,
        },
        anchors,
        bundle.clone(),
    ))
}

/// The largest certificate-chain PEM the product base reads (`service_identity::MAX_CHAIN_PEM`).
#[cfg_attr(
    all(feature = "bed-file-identity", not(test)),
    allow(dead_code, reason = "a bed start loads its identity.files")
)]
const PRODUCT_CHAIN_CAP: u64 = service_identity::MAX_CHAIN_PEM;

/// WP-D3-17 L2: the lb's product identity apart from its decision, what an agent-served decision is verified under
/// ([`load_product_base`], then [`ProductBase::identity`]). Holds no decision, so it is never an identity by itself.
#[cfg_attr(
    all(feature = "bed-file-identity", not(test)),
    allow(dead_code, reason = "a bed start loads its identity.files")
)]
pub(crate) struct ProductBase {
    peers: PeerTrust,
    chain: Vec<CertificateDer<'static>>,
    keystore: Arc<dyn ServiceKeyStore + Send + Sync>,
    bundle_generation: u64,
    /// The node the leaf's identity URI names (§3.12).
    node: NodeId,
    spki_sha256: [u8; 32],
    clock: Clock,
    clock_label: &'static str,
}

#[cfg_attr(
    all(feature = "bed-file-identity", not(test)),
    allow(dead_code, reason = "a bed start loads its identity.files")
)]
impl ProductBase {
    /// Whether the bundle's trust domain is `dev-*` (the provisioned-file fallback is allowed only there).
    pub(crate) fn is_dev(&self) -> bool {
        names::is_dev_trust_domain(&self.peers.trust_domain)
    }

    /// The bundle's trust domain, for the logs.
    pub(crate) fn trust_domain(&self) -> &str {
        &self.peers.trust_domain
    }

    /// The service key (the agent fetch signs its proof with it).
    pub(crate) fn service_key(&self) -> Arc<dyn ServiceKeyStore + Send + Sync> {
        Arc::clone(&self.keystore)
    }

    /// The lb's identity on the agent-served decision `bytes`, checked in full at `now_ms` ([`served_terms`]).
    ///
    /// # Errors
    /// The rule the served decision broke.
    pub(crate) fn identity(&self, bytes: &[u8], now_ms: u64) -> Result<Identity, &'static str> {
        let t = served_terms(&self.peers, bytes, self.spki_sha256, self.node, now_ms)?;
        Ok(Identity {
            admission_result: bytes.to_vec(),
            admission_ref: t.admission_ref,
            not_after_ms: t.not_after_ms,
            issued_at_ms: t.issued_at_ms,
            peers: self.peers.clone(),
            clock: self.clock,
            clock_label: self.clock_label,
            bundle_generation: self.bundle_generation,
            service_key: Arc::clone(&self.keystore),
            service_cert_chain: self.chain.clone(),
            decision: t.decision,
        })
    }
}

/// A regular file (never through a symlink) of at most `cap` bytes, refused naming `key`.
#[cfg_attr(
    all(feature = "bed-file-identity", not(test)),
    allow(dead_code, reason = "a bed start loads its identity.files")
)]
fn read_store_file(
    path: &std::path::Path,
    cap: u64,
    key: &'static str,
) -> Result<Vec<u8>, LbConfigError> {
    use std::io::Read as _;
    let m = std::fs::symlink_metadata(path).map_err(|_| field(key, "cannot be read"))?;
    if !m.file_type().is_file() || m.len() > cap {
        return Err(field(key, "is not a regular file within its size bound"));
    }
    let mut out = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(cap.saturating_add(1)).read_to_end(&mut out))
        .map_err(|_| field(key, "cannot be read"))?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > cap {
        return Err(field(key, "is not a regular file within its size bound"));
    }
    Ok(out)
}

/// WP-D3-17 L2: the lb's product identity from `[identity.store]` at `clock`'s time, without its decision file: the
/// steps of [`load_product`] (`service_identity::load`) up to the decision, through the same public checks: the bundle
/// under the pinned root, the chain to its svc plane (clientAuth), the leaf's identity URI naming the bundle's trust
/// domain and cluster and the lb role, and the key store's key the leaf's (A4). Gives the base, the svc-plane anchors
/// and the bundle. Used only where a decision may come from the agent; [`load_product`] stays the file path.
///
/// # Errors
/// The first refusal, naming its `identity.store` key.
#[cfg_attr(
    all(feature = "bed-file-identity", not(test)),
    allow(dead_code, reason = "a bed start loads its identity.files")
)]
pub(crate) fn load_product_base(
    store: &IdentityStore,
    clock: Clock,
    clock_label: &'static str,
) -> Result<(ProductBase, Vec<TrustAnchor<'static>>, VerifiedTrustBundle), LbConfigError> {
    const BUNDLE: &str = "identity.store.trust_bundle";
    const CHAIN: &str = "identity.store.service_cert_chain";
    const KEYS: &str = "identity.store.key_store";
    let (_, now) = clock().ok_or(field("identity.store", "no trusted time"))?;
    let bytes = read_store_file(
        &store.trust_bundle,
        u64::try_from(nv_stx_identity::trust::TRUST_BUNDLE_CAP).unwrap_or(u64::MAX),
        BUNDLE,
    )?;
    // SEAM-13 INV-ID-56: the product trust root is the signed bundle under the pinned root
    let bundle = nv_stx_identity::trust::verify_trust_bundle(&bytes, &store.root_spki_sha256)
        .map_err(|_| field(BUNDLE, "does not verify under the pinned root"))?;
    let anchors = bundle
        .plane_anchors(Plane::Svc)
        .map_err(|_| field(BUNDLE, "no usable svc plane"))?;
    let pem = read_store_file(&store.service_cert_chain, PRODUCT_CHAIN_CAP, CHAIN)?;
    let chain = nv_stx_identity::cert::pem_certificates(&pem)
        .map_err(|_| field(CHAIN, "holds no certificate"))?;
    // SEAM-13 INV-ID-57: the lb's own chain reaches the bundle's svc plane
    let leaf = nv_stx_identity::cert::verify_chain_to_bundle(
        &chain,
        &anchors,
        now,
        nv_stx_identity::cert::KeyUsage::client_auth(),
    )
    .map_err(|_| field(CHAIN, "does not verify to the bundle's svc plane"))?;
    let leaf = leaf.as_ref().to_vec();
    let uri = names::svc_uri_of(&leaf).map_err(|_| field(CHAIN, "leaf identity URI"))?;
    if uri.trust_domain() != bundle.trust_domain()
        || *uri.cluster().as_bytes() != bundle.cluster_id()
        || uri.role() != ServiceRole::Lb
    {
        return Err(field(
            CHAIN,
            "leaf names another trust domain, cluster or role than the bundle and the lb",
        ));
    }
    let keystore =
        FileKeyStore::open(&store.key_store).map_err(|_| field(KEYS, "cannot be opened"))?;
    let key_spki = keystore
        .public_key_spki(SERVICE_KEY_NAME)
        .map_err(|_| field(KEYS, "holds no key `service`"))?;
    // SEAM-13 INV-ID-57: A4, the proof key, the leaf and the decision bind the same key
    if leaf_spki(&leaf).as_deref() != Some(key_spki.as_slice()) {
        return Err(field(
            KEYS,
            "is not the key of the service certificate's leaf",
        ));
    }
    let spki_sha256 =
        leaf_spki_sha256(&leaf).ok_or(field(CHAIN, "the leaf certificate does not parse"))?;
    let peers = PeerTrust {
        trust_domain: bundle.trust_domain().to_owned(),
        cluster_id: bundle.cluster_id(),
        members: bundle
            .member_keys(Capability::AdmissionSign)
            .iter()
            .map(|k| (k.member_id, k.public_key.to_vec()))
            .collect(),
        // SEAM-13 INV-ID-17: a development decision only in a dev-* domain
        require_production: !names::is_dev_trust_domain(bundle.trust_domain()),
    };
    Ok((
        ProductBase {
            peers,
            chain,
            keystore: Arc::new(keystore),
            bundle_generation: bundle.generation(),
            node: uri.node(),
            spki_sha256,
            clock,
            clock_label,
        },
        anchors,
        bundle,
    ))
}

// P3a: the product identity, at an injected clock (every build); its world is shared with the session's product tests
#[cfg(test)]
pub(crate) mod product_tests;

// the bed admission files' tests and fixtures (the session's tests use the fixtures too, and so does the product start
// test's storage acceptor: its in-memory key store)
#[cfg(test)]
pub(crate) mod fixtures;
#[cfg(feature = "bed-file-identity")]
#[cfg(test)]
mod tests;
