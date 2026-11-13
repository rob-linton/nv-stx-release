//! The admission-decision codec (SEAM-13 §3.10, 0.17; D35.2 slice 3b): `DeviceAdmissionDecision` and
//! `ServiceAdmissionDecision` as an untagged COSE_Sign1 (ES256) over a `nvstx-dcbor-v1` payload (SEAM-02 §3.16b,
//! `nv-stx-dcbor`), at most [`DECISION_CAP`] (4096) bytes, and the consumer check of §3.10 rule 2.
//!
//! **No `kid` (OD-ID-30 (a)).** The `nvstx-dcbor-v1` protected header carries only `alg`, `content type` and
//! `x5chain`, so the decision names no key. The consumer tries every current admission-signer member key it holds
//! (at most [`MAX_MEMBER_KEYS`]); exactly one must verify, and the payload's `verifier` member ID must be that key's
//! member. No match and two matches are both refusals.
//!
//! **Feature-free.** Every consumer (lb, storage, kms, agent, verifier) verifies decisions, so nothing here needs the
//! `verifier` feature, and nothing here parses device evidence (INV-ID-32).

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use nv_stx_dcbor::cose::{CoseAlg, Sign1Error, verify1};
#[cfg(any(feature = "bed-files", feature = "verifier"))]
use nv_stx_dcbor::cose::{Sign1Header, sign1};
use nv_stx_dcbor::{DECISION_CAP, DValue};
use nv_stx_types::ClaimClass;

use crate::claims::{Claim, ClaimKey, ClaimValue, Coverage};
use crate::evidence::{IdCode, TrustRoot};

/// The protected-header content type of every v1 decision (§3.10).
pub const CONTENT_TYPE: &str = "application/nvstx-admission+cbor;v=1";

/// The COSE `external_aad` of a decision: empty (§3.10, 0.17). The content type in the protected header already
/// separates decisions from every other COSE_Sign1 an nv-stx key signs.
pub const EXTERNAL_AAD: &[u8] = b"";

/// The most member keys a consumer tries for one decision (OD-ID-30 (a)). More is a caller error, refused before
/// any signature work, so a large bundle cannot make one decision cost unbounded verifications.
pub const MAX_MEMBER_KEYS: usize = 16;

/// The longest `cert_serial` (X.509: at most 20 octets).
const MAX_CERT_SERIAL: usize = 20;

// Payload keys (§3.10).
const K_VERSION: u64 = 1;
const K_KIND: u64 = 2;
const K_ADMISSION_ID: u64 = 3;
const K_GENERATION: u64 = 4;
const K_TRUST_DOMAIN: u64 = 5;
const K_CLUSTER_ID: u64 = 6;
const K_NODE_ID: u64 = 7;
const K_KEY_EPOCH: u64 = 8;
const K_HARDWARE_CLASS: u64 = 9;
const K_EVIDENCE_DIGEST: u64 = 10;
const K_CHALLENGE_ID: u64 = 11;
const K_CLAIMS: u64 = 12;
const K_POLICY: u64 = 13;
const K_REFERENCE_SET: u64 = 14;
const K_COLLATERAL_GENERATION: u64 = 15;
const K_VERIFIER: u64 = 16;
const K_ISSUED_AT_MS: u64 = 17;
const K_NOT_AFTER_MS: u64 = 18;
const K_AUDIENCE: u64 = 19;
const K_MODE: u64 = 20;
const K_EXTENSIONS: u64 = 21;
const K_SEPARATION: u64 = 22;
const K_TRUST_ROOT: u64 = 23;
const K_DEVICE_DECISION: u64 = 30;
const K_ROLE: u64 = 31;
const K_QUALIFIER: u64 = 32;
const K_SERVICE_KEY_SPKI_SHA256: u64 = 33;
const K_CERT_SERIAL: u64 = 34;
const K_SOFTWARE: u64 = 35;
const K_SCOPE: u64 = 36;
const K_CONFIG_GENERATION: u64 = 37;
const K_DEVELOPMENT_EPOCH: u64 = 38;
/// S5.6-3a slice 1c (nv-stx7's terms, XO ruling of 13 November 2026): the SEAM-11 `InstanceId` of the admitted
/// (node_id, role) assignment, kind 2 only.
const K_INSTANCE_ID: u64 = 39;

const COMMON_REQUIRED: [u64; 20] = [
    K_VERSION,
    K_KIND,
    K_ADMISSION_ID,
    K_GENERATION,
    K_TRUST_DOMAIN,
    K_CLUSTER_ID,
    K_NODE_ID,
    K_KEY_EPOCH,
    K_HARDWARE_CLASS,
    K_EVIDENCE_DIGEST,
    K_CHALLENGE_ID,
    K_CLAIMS,
    K_POLICY,
    K_REFERENCE_SET,
    K_COLLATERAL_GENERATION,
    K_VERIFIER,
    K_ISSUED_AT_MS,
    K_NOT_AFTER_MS,
    K_AUDIENCE,
    K_MODE,
];
const COMMON_OPTIONAL: [u64; 3] = [K_EXTENSIONS, K_SEPARATION, K_TRUST_ROOT];
const SERVICE_REQUIRED: [u64; 9] = [
    K_DEVICE_DECISION,
    K_ROLE,
    K_QUALIFIER,
    K_SERVICE_KEY_SPKI_SHA256,
    K_CERT_SERIAL,
    K_SOFTWARE,
    K_SCOPE,
    K_CONFIG_GENERATION,
    K_DEVELOPMENT_EPOCH,
];
/// Optional on a service decision: older bed fixtures omit key 39.
const SERVICE_OPTIONAL: [u64; 1] = [K_INSTANCE_ID];

/// `mode` (key 20).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionMode {
    /// 1: production.
    Production,
    /// 2: development (always in a `dev-*` trust domain).
    Development,
}

/// `separation` (key 22, 0.17; §3.27.1 item 6): what boundary separates the node's roles from its host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Separation {
    /// 1: a DPU boundary (a BlueField card).
    Dpu,
    /// 2: none beyond the host: the host OS and its root user are inside every role's trusted computing base.
    Host,
}

/// `namespaces` of a [`ServiceScope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamespaceScope {
    /// `"pool"`: every namespace of the scope's pools.
    Pool,
    /// An explicit namespace list.
    Explicit(Vec<[u8; 16]>),
}

/// `scope` (key 36, §3.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceScope {
    /// Pool IDs.
    pub pools: Vec<[u8; 16]>,
    /// Namespaces.
    pub namespaces: NamespaceScope,
    /// Scope generation.
    pub scope_generation: u64,
}

/// One claim as a decision carries it: `{ key, class, coverage, value }` (§3.10 key 12). The class is derived from
/// the key, never stored apart from it (SEAM-13 INV-ID-04), so no decision byte can relabel a claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionClaim {
    key: ClaimKey,
    coverage: Coverage,
    value: ClaimValue,
}

impl DecisionClaim {
    /// A decision claim; its class is the registry class of `key`.
    pub fn new(key: ClaimKey, coverage: Coverage, value: ClaimValue) -> Self {
        Self {
            key,
            coverage,
            value,
        }
    }

    /// The key.
    pub fn key(&self) -> &ClaimKey {
        &self.key
    }
    /// The class (the registry's, from the key).
    pub fn class(&self) -> ClaimClass {
        self.key.class()
    }
    /// The coverage.
    pub fn coverage(&self) -> Coverage {
        self.coverage
    }
    /// The value.
    pub fn value(&self) -> &ClaimValue {
        &self.value
    }
}

impl From<&Claim> for DecisionClaim {
    fn from(c: &Claim) -> Self {
        Self::new(c.key().clone(), c.coverage(), c.value().clone())
    }
}

/// The keys every decision carries (§3.10 keys 1-23).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionCommon {
    /// Key 3: the lineage's `AdmissionId`.
    pub admission_id: [u8; 16],
    /// Key 4: `AdmissionGeneration`.
    pub generation: u64,
    /// Key 5: `prod` or `dev-<id>`.
    pub trust_domain: String,
    /// Key 6.
    pub cluster_id: [u8; 16],
    /// Key 7.
    pub node_id: [u8; 16],
    /// Key 8: MK epoch at admission.
    pub key_epoch: u64,
    /// Key 9: the platform-matrix row.
    pub hardware_class: String,
    /// Key 10: SHA-256 of the canonical evidence bundle.
    pub evidence_digest: [u8; 32],
    /// Key 11.
    pub challenge_id: [u8; 16],
    /// Key 12.
    pub claims: Vec<DecisionClaim>,
    /// Key 13: policy ID and generation.
    pub policy: ([u8; 16], u64),
    /// Key 14: reference-set ID and generation.
    pub reference_set: ([u8; 16], u64),
    /// Key 15.
    pub collateral_generation: u64,
    /// Key 16: the signing member's ID and the verifier software version. The member ID must be the member whose
    /// key verifies the signature (OD-ID-30 (a)).
    pub verifier: ([u8; 16], String),
    /// Key 17.
    pub issued_at_ms: u64,
    /// Key 18.
    pub not_after_ms: u64,
    /// Key 19: the consumers that may accept the decision.
    pub audience: Vec<String>,
    /// Key 20.
    pub mode: DecisionMode,
    /// Key 21: non-critical extensions (unsigned or text keys), kept opaque. A critical extension (negative key) is
    /// unknown to v1 and refused.
    pub extensions: Vec<(DValue, DValue)>,
    /// Key 22 (0.17): `dpu` or `host` (§3.27.1 item 6).
    pub separation: Separation,
    /// Key 23 (0.17): the root a generic-host device's evidence chained to (§3.27.1 item 8); never with `Dpu`.
    pub trust_root: Option<TrustRoot>,
}

/// The keys a service decision adds (§3.10 keys 30-38).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceTerms {
    /// Key 30: the device decision's `AdmissionId` and generation.
    pub device_decision: ([u8; 16], u64),
    /// Key 31: SEAM-02 `ServiceRole` code.
    pub role: u64,
    /// Key 32: product-service package or remote worker identity.
    pub qualifier: Option<String>,
    /// Key 33: binds the decision to one key (INV-ID-08).
    pub service_key_spki_sha256: [u8; 32],
    /// Key 34: the certificate serial (at most 20 bytes).
    pub cert_serial: Vec<u8>,
    /// Key 35: approved release and loaded digest claims.
    pub software: Vec<DecisionClaim>,
    /// Key 36.
    pub scope: ServiceScope,
    /// Key 37.
    pub config_generation: u64,
    /// Key 38: must equal the node floor; production decisions require `mode` production.
    pub development_epoch: u64,
    /// Key 39 (optional): the SEAM-11 `InstanceId` of the admitted (node_id, role) assignment, set by the verifier
    /// only from the authoritative Instance record, never from the requester. Never all zero. A TCP `storage.rpc` peer
    /// is admitted only with it (nv-stx-lb's session check).
    pub instance_id: Option<[u8; 16]>,
}

/// A device (kind 1) or service (kind 2) admission decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionDecision {
    /// Keys 1-23.
    pub common: DecisionCommon,
    /// Keys 30-39, present exactly for a service decision.
    pub service: Option<ServiceTerms>,
}

impl AdmissionDecision {
    /// Key 2: 1 = device, 2 = service.
    pub fn kind(&self) -> u64 {
        if self.service.is_some() { 2 } else { 1 }
    }
}

/// Why a decision was refused or could not be built. [`DecisionError::code`] is the §6.1 code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecisionError {
    /// The object is larger than [`DECISION_CAP`].
    TooLarge,
    /// Not a `nvstx-dcbor-v1` COSE_Sign1, or a payload that does not decode; the detail names the rule.
    Malformed(&'static str),
    /// The protected content type is not [`CONTENT_TYPE`].
    WrongContentType,
    /// The signature algorithm is not ES256.
    UnsupportedAlg,
    /// More than [`MAX_MEMBER_KEYS`] member keys were offered (a caller error).
    TooManyMemberKeys,
    /// No current member key verifies the signature (OD-ID-30 (a): no match).
    UnknownSigner,
    /// Two or more current member keys verify the signature (OD-ID-30 (a): an ambiguous match is a refusal).
    AmbiguousSigner,
    /// The payload's `verifier` member is not the member whose key verified.
    VerifierMismatch,
    /// `version` is not 1.
    UnsupportedVersion,
    /// `kind` is neither 1 nor 2 (`kind = 3` included; CT-ID-39).
    UnsupportedKind,
    /// A top-level key v1 does not define, or a service key on a device decision.
    UnknownKey,
    /// A critical (negative-key) extension: v1 knows none (INV-ID-37).
    CriticalExtension,
    /// A claim key the registry does not know.
    UnknownClaimKey,
    /// A claim whose class differs from its key's registry class (INV-ID-04).
    ClaimClassMismatch,
    /// `trust_domain` or `cluster_id` differs from the consumer's.
    TrustDomainMismatch,
    /// The consumer's audience is not listed.
    AudienceMismatch,
    /// `now_ms ≥ not_after_ms`.
    Expired,
    /// The lineage is revoked at the consumer's feed generation.
    Revoked,
    /// A service decision presented without the presenter's key digest (INV-ID-08: never accepted bare).
    PresentedKeyMissing,
    /// The presented key's SPKI SHA-256 differs from key 33 (INV-ID-08).
    KeyHashMismatch,
    /// A development decision where the consumer requires production (INV-ID-17).
    DevelopmentMode,
    /// The signer failed, or returned a signature of the wrong length.
    SignerFailed,
    /// A device decision where the consumer expects a service decision, or the reverse. A device decision binds no
    /// key, so accepting one in place of a service decision would admit a bearer (INV-ID-08).
    WrongKind,
}

/// The decision kind a consumer expects (key 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionKind {
    /// 1: a device decision (service-admission requests, the KMS's member custody check).
    Device,
    /// 2: a service decision (every HELLO `admission_result`, SEAM-08 and SEAM-15).
    Service,
}

impl DecisionError {
    /// The §6.1 code (0.17 mapping): every structural, signature and key-trial failure is "no current decision
    /// presented" (`ID_ADMISSION_MISSING`), since an invalid decision is not a current one.
    pub fn code(self) -> IdCode {
        match self {
            DecisionError::TrustDomainMismatch => IdCode::TrustDomainMismatch,
            DecisionError::AudienceMismatch => IdCode::AudienceMismatch,
            DecisionError::Expired => IdCode::AdmissionExpired,
            DecisionError::Revoked => IdCode::AdmissionRevoked,
            DecisionError::PresentedKeyMissing | DecisionError::KeyHashMismatch => {
                IdCode::KeyPossessionFailed
            }
            DecisionError::DevelopmentMode => IdCode::DevelopmentModeForbidden,
            DecisionError::TooLarge
            | DecisionError::Malformed(_)
            | DecisionError::WrongContentType
            | DecisionError::UnsupportedAlg
            | DecisionError::TooManyMemberKeys
            | DecisionError::UnknownSigner
            | DecisionError::AmbiguousSigner
            | DecisionError::VerifierMismatch
            | DecisionError::UnsupportedVersion
            | DecisionError::UnsupportedKind
            | DecisionError::UnknownKey
            | DecisionError::CriticalExtension
            | DecisionError::UnknownClaimKey
            | DecisionError::ClaimClassMismatch
            | DecisionError::SignerFailed
            | DecisionError::WrongKind => IdCode::AdmissionMissing,
        }
    }
}

impl core::fmt::Display for DecisionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({self:?})", self.code())
    }
}

impl std::error::Error for DecisionError {}

// ---------------------------------------------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------------------------------------------

fn uint(n: u64) -> DValue {
    DValue::Uint(n)
}

fn bytes(b: &[u8]) -> DValue {
    DValue::Bytes(b.to_vec())
}

fn id_gen(id: &[u8; 16], generation: u64) -> DValue {
    DValue::Array(vec![bytes(id), uint(generation)])
}

fn coverage_code(c: Coverage) -> u64 {
    match c {
        Coverage::Covered => 1,
        Coverage::NotCovered => 2,
        Coverage::Unknown => 3,
    }
}

fn claim_value(v: &ClaimValue) -> DValue {
    match v {
        ClaimValue::Bytes(b) => bytes(b),
        ClaimValue::Text(t) => DValue::Text(t.clone()),
        ClaimValue::Uint(n) => uint(*n),
        ClaimValue::Bool(b) => DValue::Bool(*b),
        ClaimValue::Digest { alg, bytes: d } => {
            DValue::Array(vec![uint(u64::from(*alg)), bytes(d)])
        }
    }
}

/// The claim form a decision carries (key 12), shared by the evidence bundle's observations (§3.8, 0.20).
pub(crate) fn claims_value(claims: &[DecisionClaim]) -> DValue {
    DValue::Array(
        claims
            .iter()
            .map(|c| {
                DValue::Map(vec![
                    (DValue::text("key"), DValue::Text(c.key.text())),
                    (DValue::text("class"), uint(u64::from(c.class().code()))),
                    (DValue::text("coverage"), uint(coverage_code(c.coverage))),
                    (DValue::text("value"), claim_value(&c.value)),
                ])
            })
            .collect(),
    )
}

fn separation_code(s: Separation) -> u64 {
    match s {
        Separation::Dpu => 1,
        Separation::Host => 2,
    }
}

fn trust_root_code(t: TrustRoot) -> u64 {
    match t {
        // §3.10 key 23 codes 1 (`tpm-vendor`) and 2 (`aws`), unchanged by the 0.25 neutral Rust names
        TrustRoot::HardwareVendor => 1,
        TrustRoot::CloudProvider => 2,
    }
}

/// The rules an encoder and a decoder both hold, so this crate never signs a decision its own verifier refuses.
fn check_rules(d: &AdmissionDecision) -> Result<(), DecisionError> {
    let c = &d.common;
    // §3.27.1 item 8: a trust root exists only for generic-host evidence, never with a DPU boundary.
    if c.separation == Separation::Dpu && c.trust_root.is_some() {
        return Err(DecisionError::Malformed("trust_root with separation dpu"));
    }
    if c.issued_at_ms > c.not_after_ms {
        return Err(DecisionError::Malformed("issued_at after not_after"));
    }
    // §3.10 key 20: a `dev-*` trust domain only ever carries development decisions.
    if c.trust_domain.starts_with("dev-") && c.mode == DecisionMode::Production {
        return Err(DecisionError::Malformed(
            "production mode in a dev trust domain",
        ));
    }
    for (k, _) in &c.extensions {
        match k {
            DValue::Uint(_) | DValue::Text(_) => {}
            DValue::Nint(_) => return Err(DecisionError::CriticalExtension),
            _ => return Err(DecisionError::Malformed("extension key type")),
        }
    }
    if let Some(s) = &d.service
        && s.cert_serial.len() > MAX_CERT_SERIAL
    {
        return Err(DecisionError::Malformed("cert_serial over 20 bytes"));
    }
    // SEAM-02 INV-DM-24: an InstanceId is never all zero, so key 39 names an instance or is absent
    if let Some(s) = &d.service
        && s.instance_id == Some([0u8; 16])
    {
        return Err(DecisionError::Malformed("instance_id all zero"));
    }
    Ok(())
}

/// The deterministic-CBOR payload of `d` (§3.10).
pub fn encode_payload(d: &AdmissionDecision) -> Result<DValue, DecisionError> {
    check_rules(d)?;
    let c = &d.common;
    let mut m = vec![
        (uint(K_VERSION), uint(1)),
        (uint(K_KIND), uint(d.kind())),
        (uint(K_ADMISSION_ID), bytes(&c.admission_id)),
        (uint(K_GENERATION), uint(c.generation)),
        (uint(K_TRUST_DOMAIN), DValue::Text(c.trust_domain.clone())),
        (uint(K_CLUSTER_ID), bytes(&c.cluster_id)),
        (uint(K_NODE_ID), bytes(&c.node_id)),
        (uint(K_KEY_EPOCH), uint(c.key_epoch)),
        (
            uint(K_HARDWARE_CLASS),
            DValue::Text(c.hardware_class.clone()),
        ),
        (uint(K_EVIDENCE_DIGEST), bytes(&c.evidence_digest)),
        (uint(K_CHALLENGE_ID), bytes(&c.challenge_id)),
        (uint(K_CLAIMS), claims_value(&c.claims)),
        (uint(K_POLICY), id_gen(&c.policy.0, c.policy.1)),
        (
            uint(K_REFERENCE_SET),
            id_gen(&c.reference_set.0, c.reference_set.1),
        ),
        (uint(K_COLLATERAL_GENERATION), uint(c.collateral_generation)),
        (
            uint(K_VERIFIER),
            DValue::Array(vec![
                bytes(&c.verifier.0),
                DValue::Text(c.verifier.1.clone()),
            ]),
        ),
        (uint(K_ISSUED_AT_MS), uint(c.issued_at_ms)),
        (uint(K_NOT_AFTER_MS), uint(c.not_after_ms)),
        (
            uint(K_AUDIENCE),
            DValue::Array(c.audience.iter().map(|a| DValue::Text(a.clone())).collect()),
        ),
        (
            uint(K_MODE),
            uint(match c.mode {
                DecisionMode::Production => 1,
                DecisionMode::Development => 2,
            }),
        ),
        (uint(K_SEPARATION), uint(separation_code(c.separation))),
    ];
    if !c.extensions.is_empty() {
        m.push((uint(K_EXTENSIONS), DValue::Map(c.extensions.clone())));
    }
    if let Some(t) = c.trust_root {
        m.push((uint(K_TRUST_ROOT), uint(trust_root_code(t))));
    }
    if let Some(s) = &d.service {
        let namespaces = match &s.scope.namespaces {
            NamespaceScope::Pool => DValue::text("pool"),
            NamespaceScope::Explicit(ns) => DValue::Array(ns.iter().map(|n| bytes(n)).collect()),
        };
        m.extend([
            (
                uint(K_DEVICE_DECISION),
                id_gen(&s.device_decision.0, s.device_decision.1),
            ),
            (uint(K_ROLE), uint(s.role)),
            (
                uint(K_QUALIFIER),
                s.qualifier
                    .as_ref()
                    .map_or(DValue::Null, |q| DValue::Text(q.clone())),
            ),
            (
                uint(K_SERVICE_KEY_SPKI_SHA256),
                bytes(&s.service_key_spki_sha256),
            ),
            (uint(K_CERT_SERIAL), bytes(&s.cert_serial)),
            (uint(K_SOFTWARE), claims_value(&s.software)),
            (
                uint(K_SCOPE),
                DValue::Map(vec![
                    (
                        DValue::text("pools"),
                        DValue::Array(s.scope.pools.iter().map(|p| bytes(p)).collect()),
                    ),
                    (DValue::text("namespaces"), namespaces),
                    (
                        DValue::text("scope_generation"),
                        uint(s.scope.scope_generation),
                    ),
                ]),
            ),
            (uint(K_CONFIG_GENERATION), uint(s.config_generation)),
            (uint(K_DEVELOPMENT_EPOCH), uint(s.development_epoch)),
        ]);
        if let Some(i) = &s.instance_id {
            m.push((uint(K_INSTANCE_ID), bytes(i)));
        }
    }
    Ok(DValue::Map(m))
}

/// Sign `d` as a v1 decision: ES256, content type [`CONTENT_TYPE`], [`EXTERNAL_AAD`]. `sign` receives the
/// Sig_structure and returns the fixed-length 64-byte `r || s`. A result over [`DECISION_CAP`] is refused, so every
/// emitted decision fits the HELLO `admission_result` field (SEAM-08, SEAM-15).
///
/// This raw entry runs no self-approval check, so it exists only for bed and test fixtures (feature `bed-files`).
/// A product signer signs through `decision::signer::AdmissionSigner` (feature `verifier`), which runs SEAM-13
/// §3.17's guard first.
// SEAM-13 INV-ID-02: no product build reaches a member key's signature except through the guard
#[cfg(feature = "bed-files")]
pub fn sign_decision(
    d: &AdmissionDecision,
    sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, DecisionError> {
    sign_unchecked(d, sign)
}

/// The body of `sign_decision`, crate-private: `AdmissionSigner` calls it after the guard.
#[cfg(any(feature = "bed-files", feature = "verifier"))]
pub(crate) fn sign_unchecked(
    d: &AdmissionDecision,
    sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, DecisionError> {
    let payload = encode_payload(d)?;
    let mut header = Sign1Header::new(CoseAlg::Es256);
    header.content_type = Some(CONTENT_TYPE.to_owned());
    let out = sign1(&header, &payload, EXTERNAL_AAD, sign).map_err(|e| match e {
        Sign1Error::SignerFailed | Sign1Error::SignatureLength => DecisionError::SignerFailed,
        _ => DecisionError::Malformed("payload not encodable"),
    })?;
    if out.len() > DECISION_CAP {
        return Err(DecisionError::TooLarge);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------------------------------------------

struct Fields<'a>(&'a [(DValue, DValue)]);

impl<'a> Fields<'a> {
    fn get(&self, key: u64) -> Option<&'a DValue> {
        self.0.iter().find_map(|(k, v)| match k {
            DValue::Uint(n) if *n == key => Some(v),
            _ => None,
        })
    }
    fn req(&self, key: u64) -> Result<&'a DValue, DecisionError> {
        self.get(key)
            .ok_or(DecisionError::Malformed("required key missing"))
    }
    fn uint(&self, key: u64) -> Result<u64, DecisionError> {
        as_uint(self.req(key)?)
    }
    fn text(&self, key: u64) -> Result<String, DecisionError> {
        as_text(self.req(key)?)
    }
    fn b16(&self, key: u64) -> Result<[u8; 16], DecisionError> {
        as_b16(self.req(key)?)
    }
    fn b32(&self, key: u64) -> Result<[u8; 32], DecisionError> {
        as_b32(self.req(key)?)
    }
}

fn as_uint(v: &DValue) -> Result<u64, DecisionError> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(DecisionError::Malformed("expected uint")),
    }
}

fn as_text(v: &DValue) -> Result<String, DecisionError> {
    match v {
        DValue::Text(t) => Ok(t.clone()),
        _ => Err(DecisionError::Malformed("expected text")),
    }
}

fn as_b16(v: &DValue) -> Result<[u8; 16], DecisionError> {
    match v {
        DValue::Bytes(b) => b
            .as_slice()
            .try_into()
            .map_err(|_| DecisionError::Malformed("expected bstr 16")),
        _ => Err(DecisionError::Malformed("expected bstr 16")),
    }
}

fn as_b32(v: &DValue) -> Result<[u8; 32], DecisionError> {
    match v {
        DValue::Bytes(b) => b
            .as_slice()
            .try_into()
            .map_err(|_| DecisionError::Malformed("expected bstr 32")),
        _ => Err(DecisionError::Malformed("expected bstr 32")),
    }
}

fn as_id_gen(v: &DValue) -> Result<([u8; 16], u64), DecisionError> {
    match v {
        DValue::Array(a) => match a.as_slice() {
            [id, generation] => Ok((as_b16(id)?, as_uint(generation)?)),
            _ => Err(DecisionError::Malformed("expected [bstr 16, uint]")),
        },
        _ => Err(DecisionError::Malformed("expected [bstr 16, uint]")),
    }
}

fn as_coverage(n: u64) -> Result<Coverage, DecisionError> {
    match n {
        1 => Ok(Coverage::Covered),
        2 => Ok(Coverage::NotCovered),
        3 => Ok(Coverage::Unknown),
        _ => Err(DecisionError::Malformed("coverage code")),
    }
}

fn as_claim_value(v: &DValue) -> Result<ClaimValue, DecisionError> {
    match v {
        DValue::Bytes(b) => Ok(ClaimValue::Bytes(b.clone())),
        DValue::Text(t) => Ok(ClaimValue::Text(t.clone())),
        DValue::Uint(n) => Ok(ClaimValue::Uint(*n)),
        DValue::Bool(b) => Ok(ClaimValue::Bool(*b)),
        DValue::Array(a) => match a.as_slice() {
            [DValue::Uint(alg), DValue::Bytes(d)] => Ok(ClaimValue::Digest {
                alg: u16::try_from(*alg).map_err(|_| DecisionError::Malformed("digest alg"))?,
                bytes: d.clone(),
            }),
            _ => Err(DecisionError::Malformed("claim value")),
        },
        _ => Err(DecisionError::Malformed("claim value")),
    }
}

/// Decode the claim form of [`claims_value`]: every key registered, every stated class the key's registry class.
pub(crate) fn as_claims(v: &DValue) -> Result<Vec<DecisionClaim>, DecisionError> {
    let DValue::Array(items) = v else {
        return Err(DecisionError::Malformed("claims not an array"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let DValue::Map(entries) = item else {
            return Err(DecisionError::Malformed("claim not a map"));
        };
        let field = |name: &str| {
            entries
                .iter()
                .find_map(|(k, val)| matches!(k, DValue::Text(t) if t == name).then_some(val))
        };
        if entries.len() != 4 {
            return Err(DecisionError::Malformed("claim entries"));
        }
        let key_text = as_text(field("key").ok_or(DecisionError::Malformed("claim key"))?)?;
        let class = as_uint(field("class").ok_or(DecisionError::Malformed("claim class"))?)?;
        let coverage = as_coverage(as_uint(
            field("coverage").ok_or(DecisionError::Malformed("coverage"))?,
        )?)?;
        let value = as_claim_value(field("value").ok_or(DecisionError::Malformed("claim value"))?)?;
        let key = ClaimKey::parse(&key_text).ok_or(DecisionError::UnknownClaimKey)?;
        // SEAM-13 INV-ID-04: the class a decision states must be the registry class of its key; a decision can never
        // relabel a claim.
        if u64::from(key.class().code()) != class {
            return Err(DecisionError::ClaimClassMismatch);
        }
        out.push(DecisionClaim::new(key, coverage, value));
    }
    Ok(out)
}

fn as_scope(v: &DValue) -> Result<ServiceScope, DecisionError> {
    let DValue::Map(entries) = v else {
        return Err(DecisionError::Malformed("scope not a map"));
    };
    if entries.len() != 3 {
        return Err(DecisionError::Malformed("scope entries"));
    }
    let field = |name: &str| {
        entries
            .iter()
            .find_map(|(k, val)| matches!(k, DValue::Text(t) if t == name).then_some(val))
            .ok_or(DecisionError::Malformed("scope field"))
    };
    let ids = |v: &DValue| -> Result<Vec<[u8; 16]>, DecisionError> {
        match v {
            DValue::Array(a) => a.iter().map(as_b16).collect(),
            _ => Err(DecisionError::Malformed("expected [* bstr 16]")),
        }
    };
    let namespaces = match field("namespaces")? {
        DValue::Text(t) if t == "pool" => NamespaceScope::Pool,
        other => NamespaceScope::Explicit(ids(other)?),
    };
    Ok(ServiceScope {
        pools: ids(field("pools")?)?,
        namespaces,
        scope_generation: as_uint(field("scope_generation")?)?,
    })
}

/// Decode a verified payload under the v1 rules (§3.10, CT-ID-39): every key known for its kind, every required key
/// present, `version` 1, `kind` 1 or 2, no critical extension, claims with registry keys and classes.
pub fn decode_payload(payload: &DValue) -> Result<AdmissionDecision, DecisionError> {
    let DValue::Map(entries) = payload else {
        return Err(DecisionError::Malformed("payload not a map"));
    };
    let f = Fields(entries);
    if f.uint(K_VERSION)? != 1 {
        return Err(DecisionError::UnsupportedVersion);
    }
    let kind = f.uint(K_KIND)?;
    if kind != 1 && kind != 2 {
        return Err(DecisionError::UnsupportedKind);
    }
    // key 39 binds a service instance; a device decision admits no service, so carrying it is malformed
    if kind == 1 && f.get(K_INSTANCE_ID).is_some() {
        return Err(DecisionError::Malformed("instance_id on a device decision"));
    }
    // SEAM-13 INV-ID-37: every key must be one v1 defines for this kind; nothing unknown is skipped.
    for (k, _) in entries {
        let DValue::Uint(k) = k else {
            return Err(DecisionError::UnknownKey);
        };
        let known = COMMON_REQUIRED.contains(k)
            || COMMON_OPTIONAL.contains(k)
            || (kind == 2 && (SERVICE_REQUIRED.contains(k) || SERVICE_OPTIONAL.contains(k)));
        if !known {
            return Err(DecisionError::UnknownKey);
        }
    }
    let extensions = match f.get(K_EXTENSIONS) {
        None => Vec::new(),
        Some(DValue::Map(e)) => e.clone(),
        Some(_) => return Err(DecisionError::Malformed("extensions not a map")),
    };
    let separation = match f.uint(K_SEPARATION)? {
        1 => Separation::Dpu,
        2 => Separation::Host,
        _ => return Err(DecisionError::Malformed("separation code")),
    };
    let trust_root = match f.get(K_TRUST_ROOT) {
        None => None,
        Some(v) => Some(match as_uint(v)? {
            1 => TrustRoot::HardwareVendor,
            2 => TrustRoot::CloudProvider,
            _ => return Err(DecisionError::Malformed("trust_root code")),
        }),
    };
    let verifier = match f.req(K_VERIFIER)? {
        DValue::Array(a) => match a.as_slice() {
            [id, version] => (as_b16(id)?, as_text(version)?),
            _ => return Err(DecisionError::Malformed("verifier")),
        },
        _ => return Err(DecisionError::Malformed("verifier")),
    };
    let audience = match f.req(K_AUDIENCE)? {
        DValue::Array(a) => a.iter().map(as_text).collect::<Result<Vec<_>, _>>()?,
        _ => return Err(DecisionError::Malformed("audience")),
    };
    let mode = match f.uint(K_MODE)? {
        1 => DecisionMode::Production,
        2 => DecisionMode::Development,
        _ => return Err(DecisionError::Malformed("mode code")),
    };
    let common = DecisionCommon {
        admission_id: f.b16(K_ADMISSION_ID)?,
        generation: f.uint(K_GENERATION)?,
        trust_domain: f.text(K_TRUST_DOMAIN)?,
        cluster_id: f.b16(K_CLUSTER_ID)?,
        node_id: f.b16(K_NODE_ID)?,
        key_epoch: f.uint(K_KEY_EPOCH)?,
        hardware_class: f.text(K_HARDWARE_CLASS)?,
        evidence_digest: f.b32(K_EVIDENCE_DIGEST)?,
        challenge_id: f.b16(K_CHALLENGE_ID)?,
        claims: as_claims(f.req(K_CLAIMS)?)?,
        policy: as_id_gen(f.req(K_POLICY)?)?,
        reference_set: as_id_gen(f.req(K_REFERENCE_SET)?)?,
        collateral_generation: f.uint(K_COLLATERAL_GENERATION)?,
        verifier,
        issued_at_ms: f.uint(K_ISSUED_AT_MS)?,
        not_after_ms: f.uint(K_NOT_AFTER_MS)?,
        audience,
        mode,
        extensions,
        separation,
        trust_root,
    };
    let service = if kind == 2 {
        let cert_serial = match f.req(K_CERT_SERIAL)? {
            DValue::Bytes(b) => b.clone(),
            _ => return Err(DecisionError::Malformed("cert_serial")),
        };
        let qualifier = match f.req(K_QUALIFIER)? {
            DValue::Null => None,
            DValue::Text(t) => Some(t.clone()),
            _ => return Err(DecisionError::Malformed("qualifier")),
        };
        Some(ServiceTerms {
            device_decision: as_id_gen(f.req(K_DEVICE_DECISION)?)?,
            role: f.uint(K_ROLE)?,
            qualifier,
            service_key_spki_sha256: f.b32(K_SERVICE_KEY_SPKI_SHA256)?,
            cert_serial,
            software: as_claims(f.req(K_SOFTWARE)?)?,
            scope: as_scope(f.req(K_SCOPE)?)?,
            config_generation: f.uint(K_CONFIG_GENERATION)?,
            development_epoch: f.uint(K_DEVELOPMENT_EPOCH)?,
            // exactly 16 bytes (a 15- or 17-byte value is malformed); all zero is refused by check_rules below
            instance_id: match f.get(K_INSTANCE_ID) {
                None => None,
                Some(v) => Some(
                    as_b16(v).map_err(|_| DecisionError::Malformed("instance_id not bstr 16"))?,
                ),
            },
        })
    } else {
        None
    };
    let d = AdmissionDecision { common, service };
    check_rules(&d)?;
    Ok(d)
}

// ---------------------------------------------------------------------------------------------------------------
// Verification (§3.10 rule 2)
// ---------------------------------------------------------------------------------------------------------------

/// One current admission-signer member key of the consumer's trust bundle.
#[derive(Debug, Clone, Copy)]
pub struct MemberKey<'a> {
    /// The member's ID (the payload's `verifier[0]` must equal it).
    pub member_id: [u8; 16],
    /// Its ES256 public key, an uncompressed SEC 1 P-256 point.
    pub public_key: &'a [u8],
}

/// What a consumer checks a decision against.
pub struct VerifyContext<'a> {
    /// The consumer's trust domain.
    pub trust_domain: &'a str,
    /// The consumer's cluster.
    pub cluster_id: [u8; 16],
    /// The consumer's audience name (for example `kms`, `peers`, `svc-issuer`).
    pub audience: &'a str,
    /// The kind the consumer expects; the other kind is refused (a device decision is never a service admission).
    pub expected_kind: DecisionKind,
    /// Trusted time (SEAM-06), milliseconds; a caller without trusted time refuses with `ID_TIME_UNTRUSTED` first.
    pub now_ms: u64,
    /// The current admission-signer member keys (at most [`MAX_MEMBER_KEYS`]); retired keys are not listed.
    pub member_keys: &'a [MemberKey<'a>],
    /// Whether the consumer requires a production decision.
    pub require_production: bool,
    /// Whether `(admission_id, generation)` is revoked at the consumer's feed generation.
    pub is_revoked: &'a dyn Fn(&[u8; 16], u64) -> bool,
    /// For a service decision: SHA-256 of the SPKI of the key the presenter proved possession of (its TLS or local
    /// key). Required for kind 2; never used for kind 1.
    pub presented_spki_sha256: Option<[u8; 32]>,
}

/// A decision that passed §3.10 rule 2, with the member that signed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDecision {
    /// The decoded decision.
    pub decision: AdmissionDecision,
    /// The member whose key verified it.
    pub signer: [u8; 16],
}

#[derive(Default)]
struct Trial {
    content_type_ok: bool,
    alg_ok: bool,
    matched: Vec<usize>,
}

/// Verify a decision under §3.10 rule 2, in order, first failure wins: size; the COSE object and content type; the
/// signature with exactly one current member key (OD-ID-30 (a)); the payload; the verifier field; trust domain and
/// cluster; audience; expiry; production mode; revocation; and, for a service decision, the presented key.
pub fn verify_decision(
    bytes: &[u8],
    ctx: &VerifyContext<'_>,
) -> Result<VerifiedDecision, DecisionError> {
    verify_decision_with(bytes, ctx, &|_| false)
}

/// [`verify_decision`] with a second revocation predicate over the decoded decision, applied at the same step as
/// [`VerifyContext::is_revoked`] (either revokes). It is how `revocation::RevocationView::verify_decision` applies
/// feed subjects that name more than the lineage (a node, a service role, a certificate serial), so the §3.10 rule 2
/// order is unchanged.
pub(crate) fn verify_decision_with(
    bytes: &[u8],
    ctx: &VerifyContext<'_>,
    revoked: &dyn Fn(&AdmissionDecision) -> bool,
) -> Result<VerifiedDecision, DecisionError> {
    if bytes.len() > DECISION_CAP {
        return Err(DecisionError::TooLarge);
    }
    if ctx.member_keys.len() > MAX_MEMBER_KEYS {
        return Err(DecisionError::TooManyMemberKeys);
    }
    let mut trial = Trial::default();
    let verified = verify1(
        bytes,
        DECISION_CAP,
        EXTERNAL_AAD,
        |header, tbs, signature| {
            trial.content_type_ok = header.content_type.as_deref() == Some(CONTENT_TYPE);
            trial.alg_ok = header.alg == CoseAlg::Es256;
            if !trial.content_type_ok || !trial.alg_ok {
                return false;
            }
            // SEAM-13 OD-ID-30: every current member key is tried, with no early exit; exactly one must verify. No match
            // and an ambiguous match (one key listed under two members, or two members sharing a key) both refuse.
            for (i, k) in ctx.member_keys.iter().enumerate() {
                if UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, k.public_key)
                    .verify(tbs, signature)
                    .is_ok()
                {
                    trial.matched.push(i);
                }
            }
            trial.matched.len() == 1
        },
    );
    let verified = match verified {
        Ok(v) => v,
        Err(Sign1Error::BadSignature) => {
            return Err(if !trial.content_type_ok {
                DecisionError::WrongContentType
            } else if !trial.alg_ok {
                DecisionError::UnsupportedAlg
            } else if trial.matched.is_empty() {
                DecisionError::UnknownSigner
            } else {
                DecisionError::AmbiguousSigner
            });
        }
        Err(Sign1Error::UnknownAlg) => return Err(DecisionError::UnsupportedAlg),
        Err(_) => return Err(DecisionError::Malformed("not a v1 COSE_Sign1")),
    };
    let [signer_index] = trial.matched.as_slice() else {
        return Err(DecisionError::AmbiguousSigner);
    };
    let signer = ctx
        .member_keys
        .get(*signer_index)
        .ok_or(DecisionError::UnknownSigner)?
        .member_id;
    let d = decode_payload(&verified.payload)?;
    // SEAM-13 INV-ID-08: the kind is the consumer's to expect, never the decision's to choose; a device decision binds
    // no key, so it never stands in for a service decision.
    let kind = match ctx.expected_kind {
        DecisionKind::Device => 1,
        DecisionKind::Service => 2,
    };
    if d.kind() != kind {
        return Err(DecisionError::WrongKind);
    }
    let c = &d.common;
    // SEAM-13 OD-ID-30: the decision names its signing member, and that member's key is the one that verified.
    if c.verifier.0 != signer {
        return Err(DecisionError::VerifierMismatch);
    }
    if c.trust_domain != ctx.trust_domain || c.cluster_id != ctx.cluster_id {
        return Err(DecisionError::TrustDomainMismatch);
    }
    if !c.audience.iter().any(|a| a == ctx.audience) {
        return Err(DecisionError::AudienceMismatch);
    }
    // SEAM-13 INV-ID-09: valid only while now < not_after under trusted time; nothing extends it.
    if ctx.now_ms >= c.not_after_ms {
        return Err(DecisionError::Expired);
    }
    // SEAM-13 INV-ID-17: production consumers never accept a development decision.
    if ctx.require_production && c.mode != DecisionMode::Production {
        return Err(DecisionError::DevelopmentMode);
    }
    if (ctx.is_revoked)(&c.admission_id, c.generation) || revoked(&d) {
        return Err(DecisionError::Revoked);
    }
    if let Some(s) = &d.service {
        // SEAM-13 INV-ID-08: a service decision is never a bearer token; the presenter's proven key must be the bound one.
        let presented = ctx
            .presented_spki_sha256
            .ok_or(DecisionError::PresentedKeyMissing)?;
        if aws_lc_rs::constant_time::verify_slices_are_equal(&presented, &s.service_key_spki_sha256)
            .is_err()
        {
            return Err(DecisionError::KeyHashMismatch);
        }
    }
    Ok(VerifiedDecision {
        decision: d,
        signer,
    })
}

/// SHA-256 of a DER SubjectPublicKeyInfo, the form of key 33 and of [`VerifyContext::presented_spki_sha256`].
pub fn spki_sha256(spki_der: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, spki_der).as_ref());
    out
}
