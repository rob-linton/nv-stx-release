//! The keyless verification worker (SEAM-13 §3.17 task 1; SEAM-19: the signer spawns `nv-stx-verifier worker` as a
//! child).
//!
//! The signer takes the challenge from its own store (single use, check 2's consumption) and hands the worker one
//! [`WorkerRequest`]: the taken challenge in its wire form, the caller's inventory association, the trust domain kind,
//! the time and the four bundle parts. The worker runs SEAM-13 §3.8's checks (`attest::verify_evidence`) over a
//! one-shot store holding that challenge and answers one [`WorkerReply`]. It holds no key and reads no file: its
//! environment is cleared and its only input is the request on stdin. Untrusted vendor evidence is parsed only here
//! (INV-ID-32).
//!
//! **Interim encoding (private to this binary, never a wire of any seam).** Each message is a 4-byte big-endian length
//! then a protobuf body of the messages below, at most [`MAX_MESSAGE`] bytes. One request, one reply, then the worker
//! exits. Slice 1 serves `DevelopmentNone` only; a provider format is refused at check 1 (no parser is linked here).
//! Slice 2 adds [`OP_SERVICE_POP`]: a service admission's role and its key's proof of possession (§3.12).

use std::io::{Read, Write};
#[cfg(feature = "dev-host-verifier")]
use std::path::Path;
#[cfg(feature = "dev-host-verifier")]
use std::process::{Command, Stdio};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use nv_stx_identity::attest::{
    ChainVerifier, DeviceAssociation, DeviceIdentity, DeviceKey, EvidenceParser, FormatAdmission,
    ParseError, ParsedEvidence, TrustDomainKind, VerifyInputs, verify_evidence,
};
use nv_stx_identity::cert::dev_root::svc_pop_message;
use nv_stx_identity::evidence::bundle::{BundleWire, open_bundle};
use nv_stx_identity::evidence::wire::decode_challenge;
use nv_stx_identity::evidence::{
    Challenge, ChallengeRequest, ChallengeStore, EvidenceBundle, EvidenceFormat, IdCode,
    IssueError, ProviderRegistry,
};
use nv_stx_identity::policy::{Measurement, ReferenceSet};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;
use prost::Message as _;

use crate::types::{DEV_SERVICE_ROLES, VerifierTypes};

/// The largest request or reply body (a request at its bundle bounds is under 340 KiB).
pub(crate) const MAX_MESSAGE: usize = 1024 * 1024;

/// The signer's request to its worker.
#[derive(Clone, PartialEq, ::prost::Message)]
pub(crate) struct WorkerRequest {
    /// The verifier's trust domain is a development one.
    #[prost(bool, tag = "1")]
    pub development: bool,
    /// The node's hardware class from inventory.
    #[prost(string, tag = "2")]
    pub hardware_class: String,
    /// The signer's time, milliseconds.
    #[prost(uint64, tag = "3")]
    pub now_ms: u64,
    /// The challenge the signer took for this bundle, in its wire form v2.
    #[prost(bytes = "vec", tag = "4")]
    pub challenge: Vec<u8>,
    /// The association's node.
    #[prost(bytes = "vec", tag = "5")]
    pub node_id: Vec<u8>,
    /// The association's `MK` public key (uncompressed P-256 point).
    #[prost(bytes = "vec", tag = "6")]
    pub mk_public_key: Vec<u8>,
    /// The association's `MK` key epoch.
    #[prost(uint64, tag = "7")]
    pub key_epoch: u64,
    /// The bundle's manifest.
    #[prost(bytes = "vec", tag = "8")]
    pub manifest: Vec<u8>,
    /// The bundle's forwarder signature.
    #[prost(bytes = "vec", tag = "9")]
    pub forwarder_sig: Vec<u8>,
    /// The bundle's vendor evidence.
    #[prost(bytes = "vec", tag = "10")]
    pub vendor_evidence: Vec<u8>,
    /// The bundle's device chain.
    #[prost(bytes = "vec", repeated, tag = "11")]
    pub vendor_cert_chain: Vec<Vec<u8>>,
    /// What to verify: [`OP_EVIDENCE`] (fields 3-11) or [`OP_SERVICE_POP`] (fields 5, 13-18; slice 2).
    #[prost(uint32, tag = "12")]
    pub op: u32,
    /// The verifier's trust domain (the proof-of-possession message's domain).
    #[prost(string, tag = "13")]
    pub trust_domain: String,
    /// The requested SEAM-02 `ServiceRole` code.
    #[prost(uint64, tag = "14")]
    pub role: u64,
    /// The device decision's `AdmissionId` the request cites.
    #[prost(bytes = "vec", tag = "15")]
    pub device_admission_id: Vec<u8>,
    /// The request's configuration generation.
    #[prost(uint64, tag = "16")]
    pub config_generation: u64,
    /// The service key, an uncompressed P-256 point.
    #[prost(bytes = "vec", tag = "17")]
    pub service_key: Vec<u8>,
    /// The service key's proof of possession (ASN.1 DER ECDSA).
    #[prost(bytes = "vec", tag = "18")]
    pub service_pop: Vec<u8>,
}

/// `WorkerRequest.op`: verify an evidence bundle (slice 1).
pub(crate) const OP_EVIDENCE: u32 = 0;
/// `WorkerRequest.op`: verify a service admission's role and its key's proof of possession (slice 2, §3.12).
pub(crate) const OP_SERVICE_POP: u32 = 1;

/// The worker's answer: a refusal code, or the verified summary the signer builds the decision from.
#[derive(Clone, PartialEq, ::prost::Message)]
pub(crate) struct WorkerReply {
    /// Empty when verified; otherwise the registered `ID_*` code.
    #[prost(string, tag = "1")]
    pub code: String,
    /// The §3.8 check that failed (0 when verified).
    #[prost(uint32, tag = "2")]
    pub check: u32,
    /// The bundle digest (SHA-256 of the manifest), the decision's `evidence_digest`.
    #[prost(bytes = "vec", tag = "3")]
    pub evidence_digest: Vec<u8>,
    /// The verified format's wire code.
    #[prost(uint64, tag = "4")]
    pub format: u64,
    /// Whether the result may yield `HardwareMeasured` claims.
    #[prost(bool, tag = "5")]
    pub hardware_measured: bool,
}

impl WorkerReply {
    fn refused(code: IdCode, check: u8) -> Self {
        WorkerReply {
            code: code.as_str().to_owned(),
            check: u32::from(check),
            ..WorkerReply::default()
        }
    }
}

/// The store of exactly the challenge the signer took: one `take` for its node inside its window.
struct OneShot(Option<Challenge<VerifierTypes>>);

impl ChallengeStore<VerifierTypes> for OneShot {
    fn issue(
        &mut self,
        _req: ChallengeRequest<VerifierTypes>,
        _providers: &ProviderRegistry,
        _now_ms: u64,
    ) -> Result<Challenge<VerifierTypes>, IssueError> {
        // The worker never issues a challenge.
        Err(IssueError::Overloaded)
    }

    fn take(
        &mut self,
        id: &[u8; 16],
        node: &[u8; 16],
        now_ms: u64,
    ) -> Result<Challenge<VerifierTypes>, IdCode> {
        let c = self.0.take().ok_or(IdCode::EvidenceReplay)?;
        if c.id != *id || c.node != *node || now_ms < c.issued_at_ms || now_ms >= c.expires_at_ms {
            return Err(IdCode::EvidenceStale);
        }
        Ok(c)
    }
}

/// No vendor parser is linked into slice 1's worker: every provider format is refused.
struct NoParser;

impl EvidenceParser for NoParser {
    fn format(&self) -> EvidenceFormat {
        EvidenceFormat::DevelopmentNone
    }
    fn parse(&self, _vendor_evidence: &[u8]) -> Result<ParsedEvidence, ParseError> {
        Err(ParseError::NotQualified)
    }
}

/// No pinned device root in slice 1: every chain is refused.
struct NoChain;

impl ChainVerifier for NoChain {
    fn verify_chain(&self, _chain: &[Vec<u8>], _now_ms: u64) -> Result<DeviceKey, IdCode> {
        Err(IdCode::CertChainInvalid)
    }
}

fn node16(b: &[u8]) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(b)
        .ok()
        .filter(|n| n.iter().any(|x| *x != 0))
}

/// Verify one request (pure: no I/O, no key).
pub(crate) fn verify(req: WorkerRequest) -> WorkerReply {
    match req.op {
        OP_EVIDENCE => verify_evidence_request(req),
        OP_SERVICE_POP => verify_service_pop(&req),
        _ => WorkerReply::refused(IdCode::EvidenceMalformed, 0),
    }
}

/// SEAM-13 §3.12, the worker's half of a service admission: the role is one the development policy admits through
/// the verifier, and the service key signed [`svc_pop_message`] for this node, role, device decision and
/// configuration generation (INV-ID-08). The signer re-checks both before it issues anything.
fn verify_service_pop(req: &WorkerRequest) -> WorkerReply {
    let role = match u16::try_from(req.role).ok().map(ServiceRole::from_code) {
        Some(Ok(r)) => r,
        _ => return WorkerReply::refused(IdCode::RoleMismatch, 0),
    };
    if !DEV_SERVICE_ROLES.contains(&role) {
        return WorkerReply::refused(IdCode::RoleMismatch, 0);
    }
    let (Some(node), Ok(admission)) = (
        node16(&req.node_id).and_then(|n| NodeId::from_bytes(n).ok()),
        <[u8; 16]>::try_from(req.device_admission_id.as_slice()),
    ) else {
        return WorkerReply::refused(IdCode::AdmissionMissing, 0);
    };
    let msg = svc_pop_message(
        &req.trust_domain,
        &node,
        role,
        &admission,
        req.config_generation,
    );
    // SEAM-13 INV-ID-08: the key the leaf will certify signed this request
    if UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &req.service_key)
        .verify(&msg, &req.service_pop)
        .is_err()
    {
        return WorkerReply::refused(IdCode::KeyPossessionFailed, 0);
    }
    WorkerReply::default()
}

/// SEAM-13 §3.8 for one evidence bundle (slice 1).
fn verify_evidence_request(req: WorkerRequest) -> WorkerReply {
    let Ok(w) = decode_challenge(&req.challenge) else {
        return WorkerReply::refused(IdCode::EvidenceStale, 2);
    };
    let challenge = Challenge::<VerifierTypes> {
        id: w.challenge_id,
        nonce: w.nonce,
        node: w.node_id,
        purpose: w.purpose,
        format: w.format,
        request: w.request,
        issued_at_ms: w.issued_at_ms,
        expires_at_ms: w.expires_at_ms,
        verifier: w.verifier,
        policy_generation: w.policy_generation,
    };
    let Some(node) = node16(&req.node_id) else {
        return WorkerReply::refused(IdCode::DeviceAssociationMismatch, 9);
    };
    let wire = BundleWire {
        manifest: req.manifest,
        forwarder_sig: req.forwarder_sig,
        vendor_evidence: req.vendor_evidence,
        vendor_cert_chain: req.vendor_cert_chain,
    };
    let opened = match open_bundle(&wire) {
        Ok(o) => o,
        Err(e) => return WorkerReply::refused(e.code(), 3),
    };
    let m = &opened.manifest;
    let bundle = EvidenceBundle::<VerifierTypes> {
        id: m.evidence_id,
        challenge: m.challenge_id,
        format: m.format,
        format_version: m.format_version,
        node: m.node_id,
        key_epoch: m.key_epoch,
        vendor_evidence: wire.vendor_evidence,
        vendor_cert_chain: wire.vendor_cert_chain,
        forwarder_sig: wire.forwarder_sig,
    };
    let mut admission = FormatAdmission::<VerifierTypes>::new();
    if admission
        .admit(req.hardware_class.clone(), EvidenceFormat::DevelopmentNone)
        .is_err()
    {
        return WorkerReply::refused(IdCode::UnsupportedEvidenceFormat, 1);
    }
    // DevelopmentNone reads no reference value (check 1 then check 9 only); the set is a placeholder the inputs
    // require, never compared.
    let Ok(references) = ReferenceSet::new(
        vec![Measurement {
            index: 0,
            alg: 0,
            digest: vec![0; 32],
        }],
        0,
    ) else {
        return WorkerReply::refused(IdCode::ReferenceMismatch, 7);
    };
    let association = DeviceAssociation::<VerifierTypes> {
        node,
        device_identity: DeviceIdentity(Vec::new()),
        mk_public_key: req.mk_public_key,
        key_epoch: req.key_epoch,
    };
    let providers = ProviderRegistry::new();
    let inputs = VerifyInputs {
        domain: if req.development {
            TrustDomainKind::Development
        } else {
            TrustDomainKind::Production
        },
        admission: &admission,
        providers: &providers,
        hardware_class: &req.hardware_class,
        now_ms: req.now_ms,
        bundle: &bundle,
        bundle_digest: &opened.digest,
        parser: &NoParser,
        chain: &NoChain,
        requested: None,
        references: &references,
        association: &association,
    };
    let mut store = OneShot(Some(challenge));
    match verify_evidence(&mut store, &inputs) {
        Ok(v) => WorkerReply {
            code: String::new(),
            check: 0,
            evidence_digest: opened.digest.to_vec(),
            format: v.format.code(),
            hardware_measured: v.hardware_measured,
        },
        Err(e) => WorkerReply::refused(e.code, e.check),
    }
}

fn read_message(r: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let n = usize::try_from(u32::from_be_bytes(len)).unwrap_or(usize::MAX);
    if n > MAX_MESSAGE {
        return Err(std::io::Error::other("worker message too large"));
    }
    let mut body = vec![0u8; n];
    r.read_exact(&mut body)?;
    Ok(body)
}

fn write_message(w: &mut impl Write, body: &[u8]) -> std::io::Result<()> {
    let n =
        u32::try_from(body.len()).map_err(|_| std::io::Error::other("worker message too large"))?;
    w.write_all(&n.to_be_bytes())?;
    w.write_all(body)?;
    w.flush()
}

/// The `worker` subcommand: one request from stdin, one reply to stdout.
pub(crate) fn run_worker() -> std::io::Result<()> {
    let body = read_message(&mut std::io::stdin().lock())?;
    let req = WorkerRequest::decode(body.as_slice()).map_err(std::io::Error::other)?;
    let reply = verify(req);
    write_message(&mut std::io::stdout().lock(), &reply.encode_to_vec())
}

/// Run `exe worker` with an empty environment and no inherited stdin, stdout or stderr except the two pipes, send
/// `req` and read its reply (blocking). Only the development `serve` starts a worker, so this exists only with `dev-host-verifier`
/// (q74 (c)); the `worker` subcommand itself is in every build.
#[cfg(feature = "dev-host-verifier")]
pub(crate) fn call_worker(exe: &Path, req: &WorkerRequest) -> std::io::Result<WorkerReply> {
    let mut child = Command::new(exe)
        .arg("worker")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = match child.stdin.take() {
        Some(mut stdin) => write_message(&mut stdin, &req.encode_to_vec()),
        None => Err(std::io::Error::other("worker stdin")),
    };
    let reply = match (sent, child.stdout.take()) {
        (Ok(()), Some(mut stdout)) => read_message(&mut stdout),
        (Err(e), _) => Err(e),
        (_, None) => Err(std::io::Error::other("worker stdout")),
    };
    let status = child.wait()?;
    let body = reply?;
    if !status.success() {
        return Err(std::io::Error::other("worker failed"));
    }
    WorkerReply::decode(body.as_slice()).map_err(std::io::Error::other)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    };
    use nv_stx_identity::evidence::bundle::{BundleManifest, Collection, seal_bundle};
    use nv_stx_identity::evidence::wire::{ChallengeWire, encode_challenge};
    use nv_stx_identity::evidence::{ChallengePurpose, EvidenceRequest};

    const NODE: [u8; 16] = [7; 16];
    const NOW: u64 = 1_800_000_000_000;

    fn request(development: bool, challenge_node: [u8; 16]) -> WorkerRequest {
        let mk = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let challenge = encode_challenge(&ChallengeWire {
            challenge_id: [9; 16],
            nonce: [5; 32],
            node_id: challenge_node,
            purpose: ChallengePurpose::Enrollment,
            format: EvidenceFormat::DevelopmentNone,
            request: EvidenceRequest::None,
            issued_at_ms: NOW - 1,
            expires_at_ms: NOW + 120_000,
            verifier: [3; 16],
            policy_generation: 1,
            extensions: Vec::new(),
        })
        .unwrap();
        let m = BundleManifest {
            evidence_id: [8; 16],
            challenge_id: [9; 16],
            node_id: NODE,
            format: EvidenceFormat::DevelopmentNone,
            format_version: 1,
            key_epoch: 1,
            collection: Collection {
                elapsed_ms: 0,
                task_id: None,
                source: None,
            },
            observations: Vec::new(),
            extensions: Vec::new(),
        };
        let rng = SystemRandom::new();
        let w = seal_bundle(&m, Vec::new(), Vec::new(), |msg| {
            mk.sign(&rng, msg).ok()?.as_ref().try_into().ok()
        })
        .unwrap();
        WorkerRequest {
            development,
            hardware_class: crate::types::DEV_CLASS.to_owned(),
            now_ms: NOW,
            challenge,
            node_id: NODE.to_vec(),
            mk_public_key: mk.public_key().as_ref().to_vec(),
            key_epoch: 1,
            manifest: w.manifest,
            forwarder_sig: w.forwarder_sig,
            vendor_evidence: w.vendor_evidence,
            vendor_cert_chain: w.vendor_cert_chain,
            ..WorkerRequest::default()
        }
    }

    fn service_request(role: ServiceRole, sign_role: ServiceRole) -> WorkerRequest {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
        let node = NodeId::from_bytes(NODE).unwrap();
        let msg = svc_pop_message("dev-0123456789abcdef", &node, sign_role, &[4; 16], 2);
        WorkerRequest {
            op: OP_SERVICE_POP,
            development: true,
            trust_domain: "dev-0123456789abcdef".to_owned(),
            node_id: NODE.to_vec(),
            role: u64::from(role.code()),
            device_admission_id: vec![4; 16],
            config_generation: 2,
            service_key: key.public_key().as_ref().to_vec(),
            service_pop: key.sign(&rng, &msg).unwrap().as_ref().to_vec(),
            ..WorkerRequest::default()
        }
    }

    /// Slice 2 (SEAM-13 §3.12, INV-ID-08). ALLOW: a `kms` key that signed the request's message. DENY: a proof over
    /// another role's message (the key did not sign this request), and role `verifier`, which the development policy
    /// never admits through this call.
    #[test]
    fn service_pop_and_role_are_checked_in_the_worker() {
        let ok = verify(service_request(ServiceRole::Kms, ServiceRole::Kms));
        assert_eq!(ok.code, "", "{ok:?}");
        let bad_pop = verify(service_request(ServiceRole::Kms, ServiceRole::Lb));
        assert_eq!(bad_pop.code, "ID_KEY_POSSESSION_FAILED");
        let verifier = verify(service_request(
            ServiceRole::Verifier,
            ServiceRole::Verifier,
        ));
        assert_eq!(verifier.code, "ID_ROLE_MISMATCH");
    }

    /// INV-ID-45. DENY: a production trust domain refuses `DevelopmentNone` at check 1. ALLOW: the same bundle in a
    /// development domain verifies, never `hardware_measured`, with the manifest digest.
    #[test]
    fn development_none_verifies_only_in_a_development_domain() {
        let r = verify(request(false, NODE));
        assert_eq!(
            (r.code.as_str(), r.check),
            ("ID_DEVELOPMENT_MODE_FORBIDDEN", 1)
        );
        let ok = verify(request(true, NODE));
        assert_eq!(ok.code, "", "{ok:?}");
        assert_eq!(ok.format, EvidenceFormat::DevelopmentNone.code());
        assert!(!ok.hardware_measured);
        assert_eq!(ok.evidence_digest.len(), 32);
    }

    /// DENY: a challenge taken for another node is stale for this bundle (check 2).
    #[test]
    fn a_challenge_of_another_node_is_refused() {
        let r = verify(request(true, [6; 16]));
        assert_eq!((r.code.as_str(), r.check), ("ID_EVIDENCE_STALE", 2));
    }
}
