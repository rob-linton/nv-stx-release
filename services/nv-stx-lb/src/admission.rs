//! The bed admission files, read and checked at load (SEAM-13 §3.15a, 0.22; WP-D0-16 P5-3c-1). Built only with the
//! `bed-file-identity` feature: a production build has no `identity.files` table (SEAM-19 §3.10, INV-DEP-41) and links
//! no unsigned-trust-root decoder (INV-ID-56).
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

use std::io::Read as _;
use std::path::Path;

use nv_stx_identity::decision::signers::{
    AdmissionSigners, SIGNERS_FILE_CAP, SignersError, decode_admission_signers,
};
use nv_stx_identity::decision::{DecisionError, DecisionKind, VerifyContext, verify_decision};
use nv_stx_identity::keystore::{Pkcs8KeyStore, ServiceKeyStore};
use nv_stx_identity::peer_binding::{leaf_spki, leaf_spki_sha256};
use nv_stx_types::context::AdmissionRef;
use nv_stx_types::generation::AdmissionGeneration;
use nv_stx_types::id::{AdmissionId, NodeId};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use rustix::io::Errno;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use zeroize::{Zeroize as _, Zeroizing};

use crate::config::{IdentityFiles, KeyFileFacts, LbConfigError, UidView, check_key_facts, field};

/// The largest admission decision (SEAM-13 §3.10 and §3.15a: at most 4,096 bytes; SEAM-08 `MAX_ADMISSION_RESULT`).
pub(crate) const ADMISSION_RESULT_CAP: usize = 4096;
/// The largest service-key file read (a P-256 PKCS#8 PEM is about 240 bytes).
const KEY_FILE_CAP: usize = 4096;
/// The largest service certificate chain read.
const CERT_CHAIN_CAP: usize = 64 * 1024;
/// The one key name of the lb's [`Pkcs8KeyStore`].
pub(crate) const SERVICE_KEY_NAME: &str = "service";
/// The lb's peer audience (SEAM-13 §3.15a: "the lb's peer audience").
pub(crate) const PEER_AUDIENCE: &str = "peers";
/// The clock the load-time check reads, named in its log line (SEAM-13 §3.15a: the system clock, bed only).
pub(crate) const CLOCK_SOURCE: &str = "system-bed";

const K_RESULT: &str = "identity.files.admission_result";
const K_SIGNERS: &str = "identity.files.admission_signers";
const K_CERT: &str = "identity.files.service_cert_chain";
const K_KEY: &str = "identity.files.service_key";

/// What the load-time check produced, for the storage session (P5-3c-2). Holds no secret in its `Debug`.
pub(crate) struct BedIdentity {
    /// The decision bytes, sent verbatim as HELLO `admission_result` (§3.15a).
    #[allow(
        dead_code,
        reason = "sent as HELLO admission_result by the P5-3c-2 session driver"
    )]
    pub(crate) admission_result: Vec<u8>,
    /// Derived from the verified payload, never configured (§3.15a).
    pub(crate) admission_ref: AdmissionRef,
    /// The decision's `not_after_ms`.
    pub(crate) not_after_ms: u64,
    /// The signers file, for the HELLO_ACK check of storage's decision (§3.15a).
    #[allow(
        dead_code,
        reason = "verifies storage's decision at HELLO_ACK in P5-3c-2"
    )]
    pub(crate) signers: AdmissionSigners,
    /// The lb's service key, whose public key is the leaf's SPKI (checked).
    #[allow(dead_code, reason = "signs the HELLO_FINISH proof in P5-3c-2")]
    pub(crate) service_key: Pkcs8KeyStore,
    /// The service certificate chain, leaf first (HELLO `service_cert_chain`).
    #[allow(dead_code, reason = "sent as HELLO service_cert_chain in P5-3c-2")]
    pub(crate) service_cert_chain: Vec<CertificateDer<'static>>,
}

impl core::fmt::Debug for BedIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-13 INV-ID-14: the key store prints its name only; no decision or certificate bytes either
        f.debug_struct("BedIdentity")
            .field("admission_ref", &self.admission_ref)
            .field("not_after_ms", &self.not_after_ms)
            .field("admission_result_len", &self.admission_result.len())
            .field("service_key", &self.service_key)
            .field("certificates", &self.service_cert_chain.len())
            .finish_non_exhaustive()
    }
}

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

/// Opens `p` without following a final symlink and without blocking on a FIFO, then `fstat`s the descriptor: the
/// checks then judge the file actually opened, never a path that could be swapped between a check and the read.
fn open_regular(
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

/// Reads at most `cap` bytes of an opened file; one byte more is a refusal (never truncated).
fn read_bounded(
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
    let (me, overflow) = uids(key)?;
    // SEAM-13 INV-ID-56: the trust root and the decision are as private as the key: no other user can replace them
    check_key_facts(facts, me, overflow, key)?;
    read_bounded(f, cap, key, too_large)
}

/// SEAM-13 §3.15a's load-time check of the bed admission files (module documentation), at `now_ms` on the system
/// clock ([`system_now_ms`]), with the private files judged against `uids`.
///
/// # Errors
/// The first refusal, as a field refusal of the key whose file broke the rule (exit 78).
pub(crate) fn load(
    files: &IdentityFiles,
    uids: UidView,
    now_ms: u64,
) -> Result<BedIdentity, LbConfigError> {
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
    Ok(BedIdentity {
        admission_result: decision_bytes.to_vec(),
        admission_ref,
        not_after_ms,
        signers,
        service_key,
        service_cert_chain: chain,
    })
}

/// The rule of a malformed signers file (`SignersError::Malformed`).
const SIGNERS_MALFORMED: &str = "malformed (not the canonical SEAM-13 §3.15a map, or a trust domain other than \
                                 dev- followed by 1 to 16 of [a-z0-9])";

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
fn decision_rule(e: DecisionError) -> &'static str {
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

#[cfg(test)]
pub(crate) mod fixtures;
#[cfg(test)]
mod tests;
