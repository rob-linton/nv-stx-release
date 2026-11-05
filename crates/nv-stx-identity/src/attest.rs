//! Device-evidence verification (SEAM-13 §3.2 `src/attest.rs`, feature `verifier`; §3.8).
//!
//! [`verify_evidence`] runs the SEAM-13 §3.8 checklist in order, first failure wins, over a
//! vendor-neutral [`ParsedEvidence`] produced by a format's [`EvidenceParser`]. The pipeline owns
//! the checks; a parser only locates fields inside the vendor bytes. Nothing here knows a vendor
//! byte format (SEAM-16 INV-EXT-82): each hardware format is implemented by an attestation provider
//! (`providers/attest-*`, SEAM-16 §3.19.6), reached through [`FormatProvider`] and registered at
//! verifier start ([`LinkedProviders`]). The table-driven checks (INV-ID-53, row 6) stay here, in core,
//! reading the static format table (`evidence::FORMAT_TABLE`, SEAM-13 0.25): a provider never decides
//! them.
//!
//! The `AttestationProvider` trait and `VerifiedClaims` need `Claim`/`ClaimClass` (SEAM-02, via
//! `claims.rs`) and collateral types; a provider calls [`verify_evidence`] and turns the result into
//! claims. Feature `verifier` is enabled only by `services/nv-stx-verifier` and the workstation
//! bootstrap-verification artifact (SEAM-13 §3.2; SEAM-01 CT-WS-36), so evidence parsing never runs
//! inside a data service (INV-ID-32).

use core::fmt;
use std::collections::HashMap;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_ASN1, UnparsedPublicKey,
    VerificationAlgorithm,
};

use crate::evidence::bundle::forwarder_message;
use crate::evidence::{
    ChallengeStore, DeploymentProfile, EvidenceBundle, EvidenceFormat, EvidenceRequest,
    FormatOwner, IdCode, IdentityTypes, ProviderRegistry, RegistrationError, RequestError,
    TrustRoot, limits,
};
use crate::policy::{Measurement, ReferenceSet};

/// Which trust domain the verifier serves (SEAM-13 §3.4 `TrustDomain`; this two-valued view stands
/// in until `names.rs` defines the full `TrustDomain` name type, which is SEAM-13's own).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustDomainKind {
    /// A `prod` trust domain.
    Production,
    /// A `dev-*` trust domain.
    Development,
}

/// Why a hardware-class row could not be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdmissionRowError {
    /// The class already has a row; rows are replaced only by a new policy generation.
    DuplicateClass,
    /// The format does not belong to the class's deployment profile in the static format table: a `generic-host`
    /// format for a BlueField class, or a `bluefield` format for a generic host (SEAM-13 §3.8 0.13, INV-ID-52).
    ProfileMismatch,
}

/// The exact `HardwareClass → EvidenceFormat` admission table (SEAM-13 §3.8 check 1, §3.9).
///
/// Lookup is exact on the SEAM-02 `HardwareClass` value: a class without a row, a family name, or a
/// BF4/Vera class never resolves to the BF3 format (INV-ID-07, INV-ID-43; CT-ID-36, CT-ID-47).
pub struct FormatAdmission<T: IdentityTypes> {
    rows: HashMap<T::HardwareClass, EvidenceFormat>,
}

impl<T: IdentityTypes> Default for FormatAdmission<T> {
    fn default() -> Self {
        Self {
            rows: HashMap::new(),
        }
    }
}

impl<T: IdentityTypes> FormatAdmission<T> {
    /// An empty table: nothing is admitted.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one exact row. The format must belong to the class's deployment profile.
    pub fn admit(
        &mut self,
        class: T::HardwareClass,
        format: EvidenceFormat,
    ) -> Result<(), AdmissionRowError> {
        // SEAM-13 INV-ID-52: a class admits only its profile's formats, read from the static format table; the row is
        // refused when it is added, so no lookup can ever resolve across profiles.
        if !T::class_profile(&class).admits(format) {
            return Err(AdmissionRowError::ProfileMismatch);
        }
        if self.rows.contains_key(&class) {
            return Err(AdmissionRowError::DuplicateClass);
        }
        self.rows.insert(class, format);
        Ok(())
    }

    /// The admitted format for `class` in `domain` (check 1).
    pub fn resolve(
        &self,
        class: &T::HardwareClass,
        domain: TrustDomainKind,
    ) -> Result<EvidenceFormat, IdCode> {
        // SEAM-13 INV-ID-43: exact row only; no family-name or BF3 fallback.
        let format = *self
            .rows
            .get(class)
            .ok_or(IdCode::UnsupportedEvidenceFormat)?;
        // SEAM-13 INV-ID-07: a code the table gives no owner (BF4 until its schema and fixtures exist) is never
        // admitted.
        if format
            .row()
            .is_none_or(|r| matches!(r.owner, FormatOwner::Unowned))
        {
            return Err(IdCode::UnsupportedEvidenceFormat);
        }
        match (format, domain) {
            // SEAM-13 INV-ID-45: DevelopmentNone only in a development trust domain.
            (EvidenceFormat::DevelopmentNone, TrustDomainKind::Production) => {
                Err(IdCode::DevelopmentModeForbidden)
            }
            (f, _) => Ok(f),
        }
    }
}

/// Signature algorithm of the device evidence (reported separately from TLS, MKT L685).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SigAlg {
    /// ECDSA P-256 with SHA-256, ASN.1 DER signature.
    EcdsaP256Sha256,
    /// ECDSA P-384 with SHA-384, ASN.1 DER signature.
    EcdsaP384Sha384,
}

impl SigAlg {
    fn verification(self) -> &'static dyn VerificationAlgorithm {
        match self {
            SigAlg::EcdsaP256Sha256 => &ECDSA_P256_SHA256_ASN1,
            SigAlg::EcdsaP384Sha384 => &ECDSA_P384_SHA384_ASN1,
        }
    }
}

/// Redfish task/target correlation of a collection (check 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskCorrelation {
    /// Task identifier.
    pub task_id: String,
    /// Target component.
    pub target: String,
}

/// What a format parser locates inside the vendor evidence; the pipeline checks it.
#[derive(Clone)]
pub struct ParsedEvidence {
    /// The bytes the device signed.
    pub signed_bytes: Vec<u8>,
    /// Offset of the 32-byte nonce inside `signed_bytes`; check 3 reads it from there, so a nonce
    /// outside the signed bytes can never pass.
    pub nonce_offset: usize,
    /// The device signature over `signed_bytes`.
    pub signature: Vec<u8>,
    /// Its algorithm.
    pub signature_alg: SigAlg,
    /// Task/target correlation as reported in the response.
    pub task: TaskCorrelation,
    /// Measurements.
    pub measurements: Vec<Measurement>,
    /// Security version.
    pub security_version: u64,
    /// The signer the signed bytes themselves name, for a format whose table row says it names one (SEAM-13 0.15;
    /// `names_signer`, 0.25); `None` for a format that does not. Check 5 requires it to equal the name
    /// [`EvidenceParser::signer_key`] derives from the verifying key's public area (INV-ID-53).
    pub signer_name: Option<Vec<u8>>,
}

impl fmt::Debug for ParsedEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedEvidence")
            .field("signed_len", &self.signed_bytes.len())
            .field("nonce_offset", &self.nonce_offset)
            .field("signature_alg", &self.signature_alg)
            .field("task", &self.task)
            .field("measurements", &self.measurements.len())
            .field("security_version", &self.security_version)
            .field("signer_name_len", &self.signer_name.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

/// A signing key as its format names it: the name the signed bytes carry, and the point the signature verifies
/// with, both derived from one public area (SEAM-13 0.15, INV-ID-53).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerKey {
    /// The format's name for the key (defined by the format's provider; SEAM-13 §3.27.1 item 1 for code 4).
    pub name: Vec<u8>,
    /// The verifying key as an uncompressed SEC 1 point.
    pub sec1_point: Vec<u8>,
}

/// Why a parser produced nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// The bytes are not evidence of this format. Reported at check 3 as `ID_EVIDENCE_MALFORMED`,
    /// which also covers row 10: an HTTP 2xx with no signed response (SEAM-13 0.2 §3.8).
    Malformed,
    /// The parser exists but its format is not qualified yet: the format is not admitted.
    NotQualified,
}

/// A format's parser of untrusted vendor evidence (runs only in the verifier worker, INV-ID-32).
pub trait EvidenceParser {
    /// The format this parser reads.
    fn format(&self) -> EvidenceFormat;
    /// Locate the fields of `vendor_evidence`; never succeed on a partial parse.
    fn parse(&self, vendor_evidence: &[u8]) -> Result<ParsedEvidence, ParseError>;
    /// Derive the signer's name and verifying point from its public area (the chain step's
    /// [`DeviceKey::signer_public`]), for a format whose signed bytes name their signer. A format that names no
    /// signer keeps this default, which refuses: the pipeline then fails a chain result that carries a public area.
    fn signer_key(&self, _public_area: &[u8]) -> Result<SignerKey, ParseError> {
        Err(ParseError::Malformed)
    }
    /// Decode a challenge's provider selector into the task/target correlation row 6 compares with the parsed
    /// evidence's `task` (SEAM-13 §3.8, 0.25). Decode only: row 6's comparison stays in the core pipeline, so a
    /// provider never decides it. A format whose row takes no selector keeps this default, which refuses.
    fn selector_task(&self, _selector: &[u8]) -> Result<TaskCorrelation, ParseError> {
        Err(ParseError::Malformed)
    }
}

/// Opaque device identity from the NVIDIA chain (SEAM-13 §3.8 `VerifiedClaims.device_identity`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentity(pub Vec<u8>);

/// What chain validation yields.
#[derive(Debug, Clone)]
pub struct DeviceKey {
    /// Device identity carried by the validated chain.
    pub identity: DeviceIdentity,
    /// Device public key in the form `aws_lc_rs::signature::UnparsedPublicKey` takes for ECDSA
    /// (uncompressed SEC 1 point).
    pub public_key: Vec<u8>,
    /// The signer's public area as the chain step validated it, for a format whose signed bytes name their signer
    /// (`names_signer`); `None` otherwise. The pipeline derives the name and the point from these bytes itself
    /// through the format's parser (INV-ID-53), so a chain step cannot pair one key's name with another key.
    pub signer_public: Option<Vec<u8>>,
    /// The root the chain reached (SEAM-13 §3.27.1 item 8); required for a format whose row sets
    /// `needs_trust_root` (0.25), else `None`.
    pub trust_root: Option<TrustRoot>,
}

/// Validates the device certificate chain to a pinned root with collateral within its
/// allowed age (check 4). Real roots and revocation collateral qualify in M0.
pub trait ChainVerifier {
    /// Validate `chain` (DER, leaf first) at `now_ms`; `ID_CERT_CHAIN_INVALID` or
    /// `ID_COLLATERAL_STALE` on failure.
    fn verify_chain(&self, chain: &[Vec<u8>], now_ms: u64) -> Result<DeviceKey, IdCode>;
}

/// A reference set an attestation provider cannot build its selector from (a measurement outside what its format
/// can quote).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnfitReferenceSet;

/// The verifier half of one attestation provider (SEAM-16 §3.19.6 family `nv-stx.attest-verify.v1`; SEAM-13 §3.8,
/// 0.25): the trait nv-stx-verifier dispatches through, from a format code to that format's parser, chain verifier
/// and selector builder. It is linked into nv-stx-verifier only, behind the provider's `verify` feature, and called
/// only in `verifier-worker` (INV-ID-32). A provider parses; it never decides admission, row 6 or INV-ID-53, which the
/// core pipeline reads from the static format table.
pub trait FormatProvider {
    /// The evidence-format code it implements (a provider-owned code of the static table).
    fn code(&self) -> u64;
    /// The deployment profile it registers the code under; must be the table's (else the verifier does not start).
    fn profile(&self) -> DeploymentProfile;
    /// Its parser of untrusted vendor evidence.
    fn parser(&self) -> &dyn EvidenceParser;
    /// Its chain step (row 4).
    fn chain_verifier(&self) -> &dyn ChainVerifier;
    /// The selector a challenge for a class with approved `refs` carries, or `None` for a format whose row takes no
    /// selector.
    fn selector_for(&self, refs: &ReferenceSet) -> Result<Option<Vec<u8>>, UnfitReferenceSet>;
}

/// Why a challenge request could not be built through the linked providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestBuildError {
    /// No linked provider registered the format (SEAM-16 INV-EXT-83).
    NoProvider,
    /// The provider cannot build its selector from the class's reference set.
    UnfitReferenceSet,
    /// The provider's selector does not fit the format's table row.
    Request(RequestError),
}

/// The attestation providers linked into this verifier, registered at start (SEAM-16 §3.19.6 item 5; SEAM-13 §3.8,
/// 0.25). Registration checks each provider against the static format table and refuses a mismatch or a duplicate,
/// and the verifier does not start on a refusal. With none linked, every hardware format is refused.
#[derive(Default)]
pub struct LinkedProviders<'a> {
    registry: ProviderRegistry,
    providers: Vec<&'a dyn FormatProvider>,
}

impl<'a> LinkedProviders<'a> {
    /// No provider linked.
    pub fn new() -> Self {
        Self::default()
    }

    /// Link `provider`: its code and profile are registered against the static format table.
    pub fn link(&mut self, provider: &'a dyn FormatProvider) -> Result<(), RegistrationError> {
        // SEAM-16 INV-EXT-83: a mismatch or a duplicate is refused and the verifier does not start
        self.registry
            .register(provider.code(), provider.profile())?;
        self.providers.push(provider);
        Ok(())
    }

    /// The registered codes, for [`ChallengeStore::issue`] and [`VerifyInputs::providers`].
    pub fn registry(&self) -> &ProviderRegistry {
        &self.registry
    }

    /// The provider of `format`, if one is linked (`DevelopmentNone` has none: it is core's).
    pub fn get(&self, format: EvidenceFormat) -> Option<&'a dyn FormatProvider> {
        match format {
            EvidenceFormat::DevelopmentNone => None,
            EvidenceFormat::Provider(c) => {
                self.providers.iter().copied().find(|p| p.code() == c.get())
            }
        }
    }

    /// The request a challenge for `format` carries, built by the format's provider from the class's approved
    /// reference set and checked against the table ([`EvidenceRequest::for_format`]).
    pub fn request_for(
        &self,
        format: EvidenceFormat,
        refs: &ReferenceSet,
    ) -> Result<EvidenceRequest, RequestBuildError> {
        let selector = match format {
            EvidenceFormat::DevelopmentNone => None,
            EvidenceFormat::Provider(_) => self
                .get(format)
                .ok_or(RequestBuildError::NoProvider)?
                .selector_for(refs)
                .map_err(|_| RequestBuildError::UnfitReferenceSet)?,
        };
        EvidenceRequest::for_format(format, selector).map_err(RequestBuildError::Request)
    }
}

/// The administrator-authorized inventory association of a node (checks 8 and 9; always
/// `AdministratorAuthorized`, never `HardwareMeasured`, SEAM-13 §3.8).
#[derive(Debug, Clone)]
pub struct DeviceAssociation<T: IdentityTypes> {
    /// The node.
    pub node: T::NodeId,
    /// The device identity the administrator associated with it.
    pub device_identity: DeviceIdentity,
    /// The node's current MK public key (uncompressed P-256 point, §3.5).
    pub mk_public_key: Vec<u8>,
    /// The current MK key epoch.
    pub key_epoch: T::KeyEpoch,
}

/// The inputs of one verification.
pub struct VerifyInputs<'a, T: IdentityTypes> {
    /// Trust domain of the verifier.
    pub domain: TrustDomainKind,
    /// The admission table.
    pub admission: &'a FormatAdmission<T>,
    /// The formats the linked attestation providers registered ([`LinkedProviders::registry`], 0.25): a provider
    /// format absent here is refused at check 1 (SEAM-16 INV-EXT-83).
    pub providers: &'a ProviderRegistry,
    /// The node's hardware class from inventory.
    pub hardware_class: &'a T::HardwareClass,
    /// Verifier trusted time (SEAM-06), milliseconds.
    pub now_ms: u64,
    /// The submitted bundle.
    pub bundle: &'a EvidenceBundle<T>,
    /// The bundle digest: [`crate::evidence::bundle::OpenedBundle::digest`], SHA-256 of the manifest (§3.8, 0.20).
    /// The caller fills `bundle` and this from the same opened bundle. Check 9 verifies the forwarder signature over
    /// [`forwarder_message`] of these 32 bytes.
    pub bundle_digest: &'a [u8; 32],
    /// Parser for `bundle.format`.
    pub parser: &'a dyn EvidenceParser,
    /// Chain validation.
    pub chain: &'a dyn ChainVerifier,
    /// The task/target the verifier requested, for a challenge that carries no request (a format whose row takes no
    /// selector; for code 1 the task is created at collection). `None` when the challenge carries one (0.16): check 6
    /// then decodes the challenge's selector itself, and a value here fails check 6, so two sources can never disagree
    /// silently.
    pub requested: Option<&'a TaskCorrelation>,
    /// Approved reference values for the class.
    pub references: &'a ReferenceSet,
    /// The node's inventory association.
    pub association: &'a DeviceAssociation<T>,
}

/// A failed verification: the code and the §3.8 check number that failed first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyError {
    /// The registered code.
    pub code: IdCode,
    /// The §3.8 check (1-9).
    pub check: u8,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (check {})", self.code, self.check)
    }
}

impl std::error::Error for VerifyError {}

/// A successful verification.
#[derive(Debug, Clone)]
pub struct VerifiedEvidence {
    /// The format verified.
    pub format: EvidenceFormat,
    /// Device identity from the chain; `None` for `DevelopmentNone`.
    pub device_identity: Option<DeviceIdentity>,
    /// Whether the result may yield `HardwareMeasured` claims: only a production domain with real
    /// device evidence (INV-ID-45).
    pub hardware_measured: bool,
    /// Verified measurements (empty for `DevelopmentNone`).
    pub measurements: Vec<Measurement>,
    /// Device evidence signature algorithm (`None` for `DevelopmentNone`).
    pub signature_alg: Option<SigAlg>,
    /// The root the evidence chained to (SEAM-13 §3.27.1 item 8; always `Some` for a format whose row sets
    /// `needs_trust_root`, otherwise as the chain step reported it; `None` for `DevelopmentNone`).
    pub trust_root: Option<TrustRoot>,
}

const fn fail(code: IdCode, check: u8) -> VerifyError {
    VerifyError { code, check }
}

/// Run SEAM-13 §3.8 checks 1-9 in order; the first failure wins. Check 10 (an HTTP 2xx is never
/// evidence) holds by construction: success needs a parsed, signed response, and a 2xx without one
/// fails check 3 with `ID_EVIDENCE_MALFORMED`.
///
/// A challenge that passes check 2 is consumed even if a later check fails.
pub fn verify_evidence<T: IdentityTypes>(
    store: &mut dyn ChallengeStore<T>,
    v: &VerifyInputs<'_, T>,
) -> Result<VerifiedEvidence, VerifyError> {
    let b = v.bundle;

    // Check 1: the format admitted for the node's hardware class.
    let admitted = v
        .admission
        .resolve(v.hardware_class, v.domain)
        .map_err(|c| fail(c, 1))?;
    if b.format != admitted {
        return Err(fail(IdCode::UnsupportedEvidenceFormat, 1));
    }
    // SEAM-16 INV-EXT-83: a provider format no linked provider registered is refused (the zero-provider verifier
    // refuses every hardware format), before the challenge is consumed.
    if !v.providers.serves(b.format) {
        return Err(fail(IdCode::UnsupportedEvidenceFormat, 1));
    }
    // The table row the table-driven checks read (INV-ID-53 at rows 4 and 5); a code outside the table is refused.
    let row = b
        .format
        .row()
        .ok_or(fail(IdCode::UnsupportedEvidenceFormat, 1))?;
    // The parser must read the admitted format (checked before the challenge is consumed).
    if b.format != EvidenceFormat::DevelopmentNone && v.parser.format() != b.format {
        return Err(fail(IdCode::UnsupportedEvidenceFormat, 1));
    }

    // Check 2: challenge exists, unexpired, unused, issued for this node.
    // SEAM-13 INV-ID-06: single use; consumed here.
    let ch = store
        .take(&b.challenge, &b.node, v.now_ms)
        .map_err(|c| fail(c, 2))?;
    if ch.format != b.format {
        return Err(fail(IdCode::UnsupportedEvidenceFormat, 2));
    }

    if b.format == EvidenceFormat::DevelopmentNone {
        // SEAM-13 INV-ID-45: no device evidence, no HardwareMeasured result; only the forwarder
        // binding (check 9) applies. `resolve` already refused this format in production.
        check_forwarder(v)?;
        return Ok(VerifiedEvidence {
            format: b.format,
            device_identity: None,
            hardware_measured: false,
            measurements: Vec::new(),
            signature_alg: None,
            trust_root: None,
        });
    }

    // Check 3 (SEAM-13 0.2 §3.8 row 3): the vendor evidence is within the size limits and parses
    // (INV-ID-32: limits before any parsing), else ID_EVIDENCE_MALFORMED; this also covers row 10,
    // an HTTP 2xx without a signed response. Then the signed nonce is compared.
    if b.vendor_evidence.is_empty() || b.vendor_evidence.len() > limits::MAX_VENDOR_EVIDENCE {
        return Err(fail(IdCode::EvidenceMalformed, 3));
    }
    let parsed = v.parser.parse(&b.vendor_evidence).map_err(|e| match e {
        ParseError::NotQualified => fail(IdCode::UnsupportedEvidenceFormat, 1),
        ParseError::Malformed => fail(IdCode::EvidenceMalformed, 3),
    })?;
    // A nonce location outside the signed bytes is an inconsistent parse, not a nonce mismatch.
    let nonce_end = parsed
        .nonce_offset
        .checked_add(32)
        .ok_or(fail(IdCode::EvidenceMalformed, 3))?;
    let signed_nonce = parsed
        .signed_bytes
        .get(parsed.nonce_offset..nonce_end)
        .ok_or(fail(IdCode::EvidenceMalformed, 3))?;
    // SEAM-13 INV-ID-06: the signed nonce equals the challenge nonce.
    verify_slices_are_equal(signed_nonce, &ch.nonce)
        .map_err(|_| fail(IdCode::EvidenceNonceMismatch, 3))?;

    // Check 4: chain to a pinned root, collateral within age.
    if b.vendor_cert_chain.is_empty()
        || b.vendor_cert_chain.len() > limits::MAX_CHAIN_CERTS
        || b.vendor_cert_chain
            .iter()
            .any(|c| c.is_empty() || c.len() > limits::MAX_CERT_LEN)
    {
        return Err(fail(IdCode::CertChainInvalid, 4));
    }
    let device = v
        .chain
        .verify_chain(&b.vendor_cert_chain, v.now_ms)
        .map_err(|c| match c {
            IdCode::CollateralStale => fail(IdCode::CollateralStale, 4),
            _ => fail(IdCode::CertChainInvalid, 4),
        })?;
    // SEAM-13 INV-ID-53: a format whose table row sets `needs_trust_root` must have its chain say which root it
    // reached (§3.27.1 item 8); a chain that cannot name its root is not a validated chain for this format. Read from
    // the static table, never from the provider (0.25).
    if row.needs_trust_root && device.trust_root.is_none() {
        return Err(fail(IdCode::CertChainInvalid, 4));
    }

    // Check 5: the device signature over the signed bytes.
    UnparsedPublicKey::new(parsed.signature_alg.verification(), &device.public_key)
        .verify(&parsed.signed_bytes, &parsed.signature)
        .map_err(|_| fail(IdCode::EvidenceSignatureInvalid, 5))?;
    // SEAM-13 INV-ID-53: when the signed bytes name their signer, that name is the verifying key's own. The name and
    // the point both come from the chain step's public area through this format's parser, so a chain step cannot
    // pair one key's name with another key; a name or a public area on one side only fails.
    match (&parsed.signer_name, &device.signer_public) {
        (None, None) => {}
        (Some(named), Some(public_area)) => {
            let signer = v
                .parser
                .signer_key(public_area)
                .map_err(|_| fail(IdCode::EvidenceSignatureInvalid, 5))?;
            if verify_slices_are_equal(&signer.sec1_point, &device.public_key).is_err()
                || verify_slices_are_equal(&signer.name, named).is_err()
            {
                return Err(fail(IdCode::EvidenceSignatureInvalid, 5));
            }
        }
        _ => return Err(fail(IdCode::EvidenceSignatureInvalid, 5)),
    }
    if row.names_signer && parsed.signer_name.is_none() {
        // SEAM-13 INV-ID-53: a format whose table row sets `names_signer` always names its signer; a parser that
        // dropped it is not this format (0.25: read from the static table, never from the provider).
        return Err(fail(IdCode::EvidenceSignatureInvalid, 5));
    }

    // Check 6: task/target correlation. SEAM-13 INV-ID-06 (0.16): where the challenge carries the verifier's request
    // (a provider selector, 0.25), the request is read from the single-use challenge taken at check 2, never from the
    // caller; the caller's value is only for a challenge without one, and exactly one source must be present. The
    // provider only decodes the selector (`selector_task`); the comparison is here, in core.
    let challenge_task = match &ch.request {
        EvidenceRequest::Provider { selector, .. } if ch.request.fits(ch.format) => Some(
            v.parser
                .selector_task(selector.as_bytes())
                .map_err(|_| fail(IdCode::EvidenceTaskMismatch, 6))?,
        ),
        EvidenceRequest::None if ch.request.fits(ch.format) => None,
        // A store that issued a request unfit for its format: refuse rather than guess.
        _ => return Err(fail(IdCode::EvidenceTaskMismatch, 6)),
    };
    let requested = match (challenge_task.as_ref(), v.requested) {
        (Some(from_challenge), None) => from_challenge,
        (None, Some(from_caller)) => from_caller,
        _ => return Err(fail(IdCode::EvidenceTaskMismatch, 6)),
    };
    // SEAM-13 INV-ID-06: row 6 compares in core; a provider never decides it (SEAM-16 §3.19.6 item 5 "Providers parse")
    if parsed.task != *requested {
        return Err(fail(IdCode::EvidenceTaskMismatch, 6));
    }

    // Check 7: reference values, then the security-version floor.
    if !v.references.matches(&parsed.measurements) {
        return Err(fail(IdCode::ReferenceMismatch, 7));
    }
    if parsed.security_version < v.references.security_version_floor() {
        return Err(fail(IdCode::SecurityVersionBelowFloor, 7));
    }

    // Check 8: device identity equals the inventory association for this node.
    if v.association.node != b.node || v.association.device_identity != device.identity {
        return Err(fail(IdCode::DeviceAssociationMismatch, 8));
    }

    // Check 9: the forwarder signature with the node's current MK and key epoch.
    check_forwarder(v)?;

    Ok(VerifiedEvidence {
        format: b.format,
        device_identity: Some(device.identity),
        // SEAM-13 INV-ID-45: a development domain never yields HardwareMeasured, even with real
        // device evidence.
        hardware_measured: v.domain == TrustDomainKind::Production,
        measurements: parsed.measurements,
        signature_alg: Some(parsed.signature_alg),
        trust_root: device.trust_root,
    })
}

/// Check 9: `forwarder_sig` is the node's current MK (ECDSA P-256, §3.5) signature, fixed `r || s`, over
/// [`forwarder_message`] of the bundle digest (§3.8, 0.20), at the association's key epoch.
fn check_forwarder<T: IdentityTypes>(v: &VerifyInputs<'_, T>) -> Result<(), VerifyError> {
    let b = v.bundle;
    if v.association.node != b.node {
        return Err(fail(IdCode::DeviceAssociationMismatch, 8));
    }
    if b.key_epoch != v.association.key_epoch {
        return Err(fail(IdCode::KeyPossessionFailed, 9));
    }
    // SEAM-13 INV-ID-06: the forwarder signs the domain-separated message, never the bare digest, so no other MK
    // signature can stand in for it
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &v.association.mk_public_key)
        .verify(&forwarder_message(v.bundle_digest), &b.forwarder_sig)
        .map_err(|_| fail(IdCode::KeyPossessionFailed, 9))
}

#[cfg(test)]
mod tests {
    //! CT-ID-05 (pipeline part, **unit level**): a synthetic, test-only evidence format exercises
    //! every check with ephemeral in-memory keys. It is not a vendor format, exists in no non-test
    //! build and never satisfies CT-ID-05's captured-fixture requirement (MKT L553, INV-ID-45).

    use aws_lc_rs::digest::{SHA256, digest};
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING,
        ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
    };

    use super::*;
    use crate::evidence::test_types::T;
    use crate::evidence::{
        ChallengePurpose, ChallengeRequest, ChallengeTtl, IssueError, MemChallengeStore,
        SYNTHETIC_FORMAT_CODE,
    };

    const BF3: &str = "test-bf3-row";
    const BF4: &str = "test-bf4-row";
    const DEV: &str = "test-dev-row";
    /// A class admitted with the synthetic, test-only format (every table column set).
    const SYNTH: &str = "test-synth-row";

    /// The format of a table code, in a constant (an unlisted code would fail the `assert!` at compile time).
    const fn table_format(code: u64) -> EvidenceFormat {
        match EvidenceFormat::from_code(code) {
            Some(f) => f,
            None => EvidenceFormat::DevelopmentNone,
        }
    }
    /// Code 1: a provider-owned `bluefield` row, no selector, no signer, no trust root.
    const F1: EvidenceFormat = table_format(1);
    /// Code 2: the unowned `bluefield` row, always refused.
    const F2: EvidenceFormat = table_format(2);
    /// Code 4: a provider-owned `generic-host` row.
    const F4: EvidenceFormat = table_format(4);
    /// The synthetic test-only row: selector, signer name and trust root all required.
    const FS: EvidenceFormat = table_format(SYNTHETIC_FORMAT_CODE);
    const _: () = assert!(F1.code() == 1 && F2.code() == 2 && F4.code() == 4);
    const _: () = assert!(FS.code() == SYNTHETIC_FORMAT_CODE);

    /// Synthetic layout: `nonce(32) ‖ sv u64_be ‖ n u8 ‖ n × (index u32_be ‖ alg u16_be ‖ d(32)) ‖
    /// task_len u8 ‖ task ‖ target_len u8 ‖ target`, signed whole; evidence = signed ‖ sig.
    /// The signature length is the last byte.
    struct SyntheticParser;

    fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8], ParseError> {
        if b.len() < n {
            return Err(ParseError::Malformed);
        }
        let (h, t) = b.split_at(n);
        *b = t;
        Ok(h)
    }

    impl EvidenceParser for SyntheticParser {
        fn format(&self) -> EvidenceFormat {
            F1
        }
        fn parse(&self, ev: &[u8]) -> Result<ParsedEvidence, ParseError> {
            let (&sig_len, rest) = ev.split_last().ok_or(ParseError::Malformed)?;
            let sig_len = usize::from(sig_len);
            if rest.len() < sig_len {
                return Err(ParseError::Malformed);
            }
            let (signed, sig) = rest.split_at(rest.len() - sig_len);
            let mut b = signed;
            take(&mut b, 32)?;
            let sv = u64::from_be_bytes(take(&mut b, 8)?.try_into().expect("8"));
            let n = take(&mut b, 1)?[0];
            let mut measurements = Vec::new();
            for _ in 0..n {
                let index = u32::from_be_bytes(take(&mut b, 4)?.try_into().expect("4"));
                let alg = u16::from_be_bytes(take(&mut b, 2)?.try_into().expect("2"));
                let digest = take(&mut b, 32)?.to_vec();
                measurements.push(Measurement { index, alg, digest });
            }
            let tl = usize::from(take(&mut b, 1)?[0]);
            let task_id =
                String::from_utf8(take(&mut b, tl)?.to_vec()).map_err(|_| ParseError::Malformed)?;
            let gl = usize::from(take(&mut b, 1)?[0]);
            let target =
                String::from_utf8(take(&mut b, gl)?.to_vec()).map_err(|_| ParseError::Malformed)?;
            if !b.is_empty() {
                return Err(ParseError::Malformed);
            }
            Ok(ParsedEvidence {
                signed_bytes: signed.to_vec(),
                nonce_offset: 0,
                signature: sig.to_vec(),
                signature_alg: SigAlg::EcdsaP384Sha384,
                task: TaskCorrelation { task_id, target },
                measurements,
                security_version: sv,
                signer_name: None,
            })
        }
    }

    /// Accepts exactly one pinned "root" marker as the last chain element; the leaf carries the
    /// device public key and identity (test-only stand-in for X.509 validation).
    struct TestChain {
        pinned_root: Vec<u8>,
        device_pub: Vec<u8>,
        identity: Vec<u8>,
        collateral_fresh: bool,
        /// The signer public area the chain step hands over (the synthetic format's INV-ID-53 tests).
        signer_public: Option<Vec<u8>>,
        /// The root the chain step reports (the synthetic format's INV-ID-53 tests).
        trust_root: Option<TrustRoot>,
    }

    impl ChainVerifier for TestChain {
        fn verify_chain(&self, chain: &[Vec<u8>], _now: u64) -> Result<DeviceKey, IdCode> {
            if chain.last() != Some(&self.pinned_root) {
                return Err(IdCode::CertChainInvalid);
            }
            if !self.collateral_fresh {
                return Err(IdCode::CollateralStale);
            }
            Ok(DeviceKey {
                identity: DeviceIdentity(self.identity.clone()),
                public_key: self.device_pub.clone(),
                signer_public: self.signer_public.clone(),
                trust_root: self.trust_root,
            })
        }
    }

    struct World {
        device: EcdsaKeyPair,
        mk: EcdsaKeyPair,
        /// The same MK as a PKCS#8 document, so a test can sign with it in another encoding.
        mk_pkcs8: aws_lc_rs::pkcs8::Document,
        other_mk: EcdsaKeyPair,
        admission: FormatAdmission<T>,
        /// Code 1 and the synthetic code registered, as linked providers would at verifier start.
        providers: ProviderRegistry,
        refs: ReferenceSet,
        chain: TestChain,
        requested: TaskCorrelation,
        association: DeviceAssociation<T>,
        store: MemChallengeStore<T>,
        now: u64,
    }

    fn meas() -> Vec<Measurement> {
        vec![
            Measurement {
                index: 1,
                alg: 1,
                digest: vec![0xA1; 32],
            },
            Measurement {
                index: 2,
                alg: 1,
                digest: vec![0xB2; 32],
            },
        ]
    }

    impl World {
        fn new() -> Self {
            let device = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).expect("dev key");
            // the forwarder signature is fixed `r || s` over the §3.8 forwarder message (0.20)
            let mk_pkcs8 = EcdsaKeyPair::generate_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                &SystemRandom::new(),
            )
            .expect("mk");
            let mk = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, mk_pkcs8.as_ref())
                .expect("mk");
            let other_mk = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("mk2");
            let mut admission = FormatAdmission::new();
            admission.admit(BF3.into(), F1).expect("bf3");
            admission.admit(BF4.into(), F2).expect("bf4");
            admission
                .admit(DEV.into(), EvidenceFormat::DevelopmentNone)
                .expect("dev");
            admission.admit(SYNTH.into(), FS).expect("synthetic");
            let mut providers = ProviderRegistry::new();
            providers
                .register(1, DeploymentProfile::Bluefield)
                .expect("code 1");
            providers
                .register(SYNTHETIC_FORMAT_CODE, DeploymentProfile::Bluefield)
                .expect("synthetic");
            let chain = TestChain {
                pinned_root: b"pinned-root".to_vec(),
                device_pub: device.public_key().as_ref().to_vec(),
                identity: b"device-7".to_vec(),
                collateral_fresh: true,
                signer_public: None,
                trust_root: None,
            };
            let association = DeviceAssociation {
                node: 7,
                device_identity: DeviceIdentity(b"device-7".to_vec()),
                mk_public_key: mk.public_key().as_ref().to_vec(),
                key_epoch: 3,
            };
            Self {
                device,
                mk,
                mk_pkcs8,
                other_mk,
                admission,
                providers,
                refs: ReferenceSet::new(meas(), 5).expect("refs"),
                chain,
                requested: TaskCorrelation {
                    task_id: "task-1".into(),
                    target: "erot".into(),
                },
                association,
                store: MemChallengeStore::new(64, ChallengeTtl::default()),
                now: 5_000_000,
            }
        }

        fn issue(&mut self, id: u64, format: EvidenceFormat) -> [u8; 32] {
            self.issue_with(id, format, EvidenceRequest::None)
        }

        fn issue_with(
            &mut self,
            id: u64,
            format: EvidenceFormat,
            request: EvidenceRequest,
        ) -> [u8; 32] {
            self.store
                .issue(
                    ChallengeRequest {
                        id,
                        node: 7,
                        purpose: ChallengePurpose::Enrollment,
                        format,
                        request,
                        verifier: 1,
                        policy_generation: 1,
                    },
                    &self.providers,
                    self.now,
                )
                .expect("issue")
                .nonce
        }
    }

    /// Mutations applied to the honest synthetic bundle; each flips exactly one check.
    #[derive(Default, Clone)]
    struct Fault {
        nonce: bool,
        unpinned_root: bool,
        stale_collateral: bool,
        forge_signature: bool,
        task: bool,
        reference: bool,
        below_floor: bool,
        device_identity: bool,
        forwarder_other_mk: bool,
        key_epoch: bool,
        empty_evidence: bool,
        garbage_evidence: bool,
        oversized_evidence: bool,
        nonce_offset_out_of_range: bool,
        /// A challenge without a request (BF3) and no caller task either (CT-ID-61, 0.16: exactly one source).
        no_caller_task: bool,
    }

    /// A parser that reports a nonce location past the end of the signed bytes (an inconsistent
    /// parse): the pipeline must call it malformed, not a nonce mismatch.
    struct OutOfRangeNonceParser;

    impl EvidenceParser for OutOfRangeNonceParser {
        fn format(&self) -> EvidenceFormat {
            F1
        }
        fn parse(&self, ev: &[u8]) -> Result<ParsedEvidence, ParseError> {
            let mut p = SyntheticParser.parse(ev)?;
            p.nonce_offset = p.signed_bytes.len();
            Ok(p)
        }
    }

    fn signed_body(nonce: [u8; 32], f: &Fault) -> Vec<u8> {
        let mut s = Vec::new();
        let mut n = nonce;
        if f.nonce {
            n[0] ^= 1;
        }
        s.extend_from_slice(&n);
        s.extend_from_slice(&(if f.below_floor { 4u64 } else { 9u64 }).to_be_bytes());
        let mut ms = meas();
        if f.reference {
            ms[1].digest[0] ^= 1;
        }
        s.push(u8::try_from(ms.len()).expect("len"));
        for m in &ms {
            s.extend_from_slice(&m.index.to_be_bytes());
            s.extend_from_slice(&m.alg.to_be_bytes());
            s.extend_from_slice(&m.digest);
        }
        let task: &[u8] = if f.task { b"task-2" } else { b"task-1" };
        s.push(u8::try_from(task.len()).expect("len"));
        s.extend_from_slice(task);
        s.push(4);
        s.extend_from_slice(b"erot");
        s
    }

    fn run(w: &mut World, id: u64, f: &Fault) -> Result<VerifiedEvidence, VerifyError> {
        let nonce = w.issue(id, F1);
        let rng = SystemRandom::new();
        let signed = signed_body(nonce, f);
        let mut sig = w
            .device
            .sign(&rng, &signed)
            .expect("sign")
            .as_ref()
            .to_vec();
        if f.forge_signature {
            let last = sig.len() - 1;
            sig[last] ^= 0x01;
        }
        let mut ev = signed;
        ev.extend_from_slice(&sig);
        ev.push(u8::try_from(sig.len()).expect("sig len"));
        if f.empty_evidence {
            ev.clear();
        }
        if f.garbage_evidence {
            ev = vec![0xFF; 3];
        }
        if f.oversized_evidence {
            ev = vec![0u8; limits::MAX_VENDOR_EVIDENCE + 1];
        }
        let root: &[u8] = if f.unpinned_root {
            b"other-root"
        } else {
            b"pinned-root"
        };
        let bundle = EvidenceBundle::<T> {
            id: 100 + id,
            challenge: id,
            format: F1,
            format_version: 1,
            node: 7,
            key_epoch: if f.key_epoch { 2 } else { 3 },
            vendor_evidence: ev,
            vendor_cert_chain: vec![b"leaf".to_vec(), root.to_vec()],
            forwarder_sig: Vec::new(),
        };
        let digest_bytes: [u8; 32] = digest(&SHA256, &bundle.vendor_evidence)
            .as_ref()
            .try_into()
            .expect("32");
        let signer = if f.forwarder_other_mk {
            &w.other_mk
        } else {
            &w.mk
        };
        let fwd = signer
            .sign(&rng, &forwarder_message(&digest_bytes))
            .expect("fwd")
            .as_ref()
            .to_vec();
        let bundle = EvidenceBundle {
            forwarder_sig: fwd,
            ..bundle
        };
        w.chain.collateral_fresh = !f.stale_collateral;
        let mut association = w.association.clone();
        if f.device_identity {
            association.device_identity = DeviceIdentity(b"device-8".to_vec());
        }
        let class: String = BF3.into();
        let inputs = VerifyInputs {
            domain: TrustDomainKind::Production,
            admission: &w.admission,
            providers: &w.providers,
            hardware_class: &class,
            now_ms: w.now + 1,
            bundle: &bundle,
            bundle_digest: &digest_bytes,
            parser: if f.nonce_offset_out_of_range {
                &OutOfRangeNonceParser
            } else {
                &SyntheticParser
            },
            chain: &w.chain,
            requested: (!f.no_caller_task).then_some(&w.requested),
            references: &w.refs,
            association: &association,
        };
        verify_evidence(&mut w.store, &inputs)
    }

    /// CT-ID-05 (pipeline part, unit level): each single-mutation negative fails with its §3.8 code
    /// at its check, and the unmodified bundle verifies in the same test.
    #[test]
    fn ct_id_05_pipeline_negatives() {
        let mut w = World::new();
        // PRESERVE: the honest bundle verifies, hardware-measured in production.
        let ok = run(&mut w, 1, &Fault::default()).expect("honest bundle verifies");
        assert!(ok.hardware_measured);
        assert_eq!(
            ok.device_identity,
            Some(DeviceIdentity(b"device-7".to_vec()))
        );
        assert_eq!(ok.measurements, meas());
        assert_eq!(ok.signature_alg, Some(SigAlg::EcdsaP384Sha384));

        let cases: Vec<(&str, Fault, IdCode, u8)> = vec![
            (
                "nonce",
                Fault {
                    nonce: true,
                    ..Fault::default()
                },
                IdCode::EvidenceNonceMismatch,
                3,
            ),
            (
                // Rows 3 and 10 of the §3.8 checklist (seam version 0.2): malformed, not a nonce mismatch.
                "http 2xx, no evidence",
                Fault {
                    empty_evidence: true,
                    ..Fault::default()
                },
                IdCode::EvidenceMalformed,
                3,
            ),
            (
                "unparseable",
                Fault {
                    garbage_evidence: true,
                    ..Fault::default()
                },
                IdCode::EvidenceMalformed,
                3,
            ),
            (
                "oversized (256 KiB + 1)",
                Fault {
                    oversized_evidence: true,
                    ..Fault::default()
                },
                IdCode::EvidenceMalformed,
                3,
            ),
            (
                "nonce location outside the signed bytes",
                Fault {
                    nonce_offset_out_of_range: true,
                    ..Fault::default()
                },
                IdCode::EvidenceMalformed,
                3,
            ),
            (
                // The pair: a well-formed response that carries another nonce keeps its code.
                "well-formed, other nonce",
                Fault {
                    nonce: true,
                    ..Fault::default()
                },
                IdCode::EvidenceNonceMismatch,
                3,
            ),
            (
                // Malformed wins over a later fault (first failure wins within check 3 too).
                "unparseable and task",
                Fault {
                    garbage_evidence: true,
                    task: true,
                    ..Fault::default()
                },
                IdCode::EvidenceMalformed,
                3,
            ),
            (
                "unpinned root",
                Fault {
                    unpinned_root: true,
                    ..Fault::default()
                },
                IdCode::CertChainInvalid,
                4,
            ),
            (
                // CT-ID-61 (0.16): a challenge without a request needs the caller's task; none at all is refused.
                "no requested task from either source",
                Fault {
                    no_caller_task: true,
                    ..Fault::default()
                },
                IdCode::EvidenceTaskMismatch,
                6,
            ),
            (
                "stale collateral",
                Fault {
                    stale_collateral: true,
                    ..Fault::default()
                },
                IdCode::CollateralStale,
                4,
            ),
            (
                "forged signature",
                Fault {
                    forge_signature: true,
                    ..Fault::default()
                },
                IdCode::EvidenceSignatureInvalid,
                5,
            ),
            (
                "task",
                Fault {
                    task: true,
                    ..Fault::default()
                },
                IdCode::EvidenceTaskMismatch,
                6,
            ),
            (
                "reference",
                Fault {
                    reference: true,
                    ..Fault::default()
                },
                IdCode::ReferenceMismatch,
                7,
            ),
            (
                "below floor",
                Fault {
                    below_floor: true,
                    ..Fault::default()
                },
                IdCode::SecurityVersionBelowFloor,
                7,
            ),
            (
                "association",
                Fault {
                    device_identity: true,
                    ..Fault::default()
                },
                IdCode::DeviceAssociationMismatch,
                8,
            ),
            (
                "forwarder by other MK",
                Fault {
                    forwarder_other_mk: true,
                    ..Fault::default()
                },
                IdCode::KeyPossessionFailed,
                9,
            ),
            (
                "key epoch",
                Fault {
                    key_epoch: true,
                    ..Fault::default()
                },
                IdCode::KeyPossessionFailed,
                9,
            ),
            // First failure wins: nonce (3) before task (6) and forwarder (9).
            (
                "two faults",
                Fault {
                    nonce: true,
                    task: true,
                    forwarder_other_mk: true,
                    ..Fault::default()
                },
                IdCode::EvidenceNonceMismatch,
                3,
            ),
            (
                "two faults, later",
                Fault {
                    task: true,
                    below_floor: true,
                    ..Fault::default()
                },
                IdCode::EvidenceTaskMismatch,
                6,
            ),
        ];
        for (i, (name, fault, code, check)) in cases.into_iter().enumerate() {
            let id = 10 + u64::try_from(i).expect("id");
            let err = run(&mut w, id, &fault).expect_err(name);
            assert_eq!(err, VerifyError { code, check }, "{name}");
        }

        // PRESERVE again after the negatives: the pipeline still accepts honest evidence.
        assert!(run(&mut w, 99, &Fault::default()).is_ok());
        // The challenge of an accepted bundle is consumed: replay is refused at check 2.
        let err = run_replay(&mut w, 99);
        assert_eq!(
            err,
            VerifyError {
                code: IdCode::EvidenceReplay,
                check: 2
            }
        );
    }

    fn run_replay(w: &mut World, id: u64) -> VerifyError {
        let bundle = EvidenceBundle::<T> {
            id: 1,
            challenge: id,
            format: F1,
            format_version: 1,
            node: 7,
            key_epoch: 3,
            vendor_evidence: vec![1],
            vendor_cert_chain: vec![],
            forwarder_sig: vec![],
        };
        let class: String = BF3.into();
        let assoc = w.association.clone();
        let inputs = VerifyInputs {
            domain: TrustDomainKind::Production,
            admission: &w.admission,
            providers: &w.providers,
            hardware_class: &class,
            now_ms: w.now + 2,
            bundle: &bundle,
            bundle_digest: &[0u8; 32],
            parser: &SyntheticParser,
            chain: &w.chain,
            requested: Some(&w.requested),
            references: &w.refs,
            association: &assoc,
        };
        verify_evidence(&mut w.store, &inputs).expect_err("replay")
    }

    /// CT-ID-36 / CT-ID-47 (unit): a BF4 row never verifies; a class absent from the table (a
    /// family name, a Vera row) never resolves to the BF3 format. PRESERVE: the exact BF3 row does.
    #[test]
    fn ct_id_36_47_exact_hardware_class() {
        let w = World::new();
        let p = TrustDomainKind::Production;
        assert_eq!(w.admission.resolve(&BF3.into(), p), Ok(F1));
        assert_eq!(
            w.admission.resolve(&BF4.into(), p),
            Err(IdCode::UnsupportedEvidenceFormat)
        );
        assert_eq!(
            w.admission
                .resolve(&BF4.into(), TrustDomainKind::Development),
            Err(IdCode::UnsupportedEvidenceFormat)
        );
        for family in [
            "BlueField-3",
            "BlueField",
            "bf3",
            "BlueField-4",
            "Vera",
            "test-bf3-row ",
        ] {
            assert_eq!(
                w.admission.resolve(&family.into(), p),
                Err(IdCode::UnsupportedEvidenceFormat),
                "{family:?} never admitted"
            );
        }
        let mut a = FormatAdmission::<T>::new();
        a.admit("x".into(), F1).expect("x");
        assert_eq!(
            a.admit("x".into(), F2),
            Err(AdmissionRowError::DuplicateClass)
        );
    }

    /// CT-ID-55 / INV-ID-52 (SEAM-13 §3.8, 0.13): an admission row's format must belong to its class's deployment
    /// profile.
    #[test]
    fn ct_id_55_admission_rows_stay_within_their_profile() {
        let mut a = FormatAdmission::<T>::new();
        // DENY: a TPM quote for a BlueField class; NVIDIA evidence (BF3, BF4) for a generic host.
        assert_eq!(
            a.admit("bf3-b3220".into(), F4),
            Err(AdmissionRowError::ProfileMismatch)
        );
        for f in [F1, F2] {
            assert_eq!(
                a.admit("generic-x86_64-nvme".into(), f),
                Err(AdmissionRowError::ProfileMismatch),
                "{f:?}"
            );
        }
        // A refused row leaves nothing behind: the class still resolves to no format.
        assert_eq!(
            a.resolve(&"generic-x86_64-nvme".into(), TrustDomainKind::Production),
            Err(IdCode::UnsupportedEvidenceFormat)
        );
        // PRESERVE: each profile's own formats, and DevelopmentNone for either.
        a.admit("generic-x86_64-nvme".into(), F4)
            .expect("generic-host format 4");
        a.admit("bf3-b3220".into(), F1).expect("bf3");
        a.admit("generic-dev".into(), EvidenceFormat::DevelopmentNone)
            .expect("generic dev");
        a.admit("bf3-dev".into(), EvidenceFormat::DevelopmentNone)
            .expect("bf3 dev");
        assert_eq!(
            a.resolve(&"generic-x86_64-nvme".into(), TrustDomainKind::Production),
            Ok(F4)
        );
    }

    /// CT-ID-36 through the pipeline: a BF4 node's bundle (even claiming BF3) fails at check 1
    /// and does not consume its challenge.
    #[test]
    fn ct_id_36_bf4_bundle_unsupported() {
        let mut w = World::new();
        w.issue(1, F1);
        let bundle = EvidenceBundle::<T> {
            id: 1,
            challenge: 1,
            format: F1,
            format_version: 1,
            node: 7,
            key_epoch: 3,
            vendor_evidence: vec![1],
            vendor_cert_chain: vec![],
            forwarder_sig: vec![],
        };
        let class: String = BF4.into();
        let assoc = w.association.clone();
        let inputs = VerifyInputs {
            domain: TrustDomainKind::Production,
            admission: &w.admission,
            providers: &w.providers,
            hardware_class: &class,
            now_ms: w.now + 1,
            bundle: &bundle,
            bundle_digest: &[0u8; 32],
            parser: &SyntheticParser,
            chain: &w.chain,
            requested: Some(&w.requested),
            references: &w.refs,
            association: &assoc,
        };
        assert_eq!(
            verify_evidence(&mut w.store, &inputs).map(|_| ()),
            Err(VerifyError {
                code: IdCode::UnsupportedEvidenceFormat,
                check: 1
            })
        );
        assert_eq!(
            w.store.len_at(w.now + 1),
            1,
            "challenge not consumed by a check-1 failure"
        );

        // A parser for another format is refused at check 1 too, still without consuming.
        struct OtherParser;
        impl EvidenceParser for OtherParser {
            fn format(&self) -> EvidenceFormat {
                F2
            }
            fn parse(&self, _: &[u8]) -> Result<ParsedEvidence, ParseError> {
                Err(ParseError::Malformed)
            }
        }
        let bf3: String = BF3.into();
        let inputs = VerifyInputs {
            hardware_class: &bf3,
            parser: &OtherParser,
            ..inputs
        };
        assert_eq!(
            verify_evidence(&mut w.store, &inputs).map(|_| ()),
            Err(VerifyError {
                code: IdCode::UnsupportedEvidenceFormat,
                check: 1
            })
        );
        assert_eq!(w.store.len_at(w.now + 1), 1, "still not consumed");
        // PRESERVE: the right parser for the BF3 row reaches check 3 (the 1-byte evidence is
        // unparseable), which consumes the challenge.
        let inputs = VerifyInputs {
            parser: &SyntheticParser,
            ..inputs
        };
        assert_eq!(
            verify_evidence(&mut w.store, &inputs).map(|_| ()),
            Err(VerifyError {
                code: IdCode::EvidenceMalformed,
                check: 3
            })
        );
    }

    fn dev_bundle(w: &mut World, id: u64, signer_other: bool) -> (EvidenceBundle<T>, [u8; 32]) {
        w.issue(id, EvidenceFormat::DevelopmentNone);
        let digest_bytes = [0x5Au8; 32];
        let rng = SystemRandom::new();
        let signer = if signer_other { &w.other_mk } else { &w.mk };
        let sig = signer
            .sign(&rng, &forwarder_message(&digest_bytes))
            .expect("sig")
            .as_ref()
            .to_vec();
        (
            EvidenceBundle {
                id,
                challenge: id,
                format: EvidenceFormat::DevelopmentNone,
                format_version: 1,
                node: 7,
                key_epoch: 3,
                vendor_evidence: Vec::new(),
                vendor_cert_chain: Vec::new(),
                forwarder_sig: sig,
            },
            digest_bytes,
        )
    }

    /// INV-ID-45. DENY: `DevelopmentNone` is refused in production, and a development bundle
    /// forwarded by another MK is refused. PRESERVE: in the development domain it verifies with
    /// `hardware_measured = false`.
    #[test]
    fn development_none_never_measured() {
        let mut w = World::new();
        let class: String = DEV.into();
        let assoc = w.association.clone();
        for (domain, id, other, want) in [
            (
                TrustDomainKind::Production,
                1,
                false,
                Err(VerifyError {
                    code: IdCode::DevelopmentModeForbidden,
                    check: 1,
                }),
            ),
            (
                TrustDomainKind::Development,
                2,
                true,
                Err(VerifyError {
                    code: IdCode::KeyPossessionFailed,
                    check: 9,
                }),
            ),
        ] {
            let (bundle, d) = dev_bundle(&mut w, id, other);
            let inputs = VerifyInputs {
                domain,
                admission: &w.admission,
                providers: &w.providers,
                hardware_class: &class,
                now_ms: w.now + 1,
                bundle: &bundle,
                bundle_digest: &d,
                parser: &SyntheticParser,
                chain: &w.chain,
                requested: Some(&w.requested),
                references: &w.refs,
                association: &assoc,
            };
            assert_eq!(verify_evidence(&mut w.store, &inputs).map(|_| ()), want);
        }
        let (bundle, d) = dev_bundle(&mut w, 3, false);
        let inputs = VerifyInputs {
            domain: TrustDomainKind::Development,
            admission: &w.admission,
            providers: &w.providers,
            hardware_class: &class,
            now_ms: w.now + 1,
            bundle: &bundle,
            bundle_digest: &d,
            parser: &SyntheticParser,
            chain: &w.chain,
            requested: Some(&w.requested),
            references: &w.refs,
            association: &assoc,
        };
        let ok = verify_evidence(&mut w.store, &inputs).expect("dev verifies");
        assert!(!ok.hardware_measured);
        assert_eq!(ok.device_identity, None);
        assert!(ok.measurements.is_empty());
    }

    /// Check 9 (SEAM-13 §3.8, 0.20): the forwarder signs the domain-separated forwarder message, fixed `r || s`.
    /// DENY: the right MK's signature over the bare digest, and a DER signature over the right message, are refused.
    /// PRESERVE: the right signature over the forwarder message verifies (same world, same bundle shape).
    #[test]
    fn check_9_needs_the_forwarder_message_and_a_fixed_signature() {
        let mut w = World::new();
        let class: String = DEV.into();
        let assoc = w.association.clone();
        let digest_bytes = [0x5Au8; 32];
        let rng = SystemRandom::new();
        let der_mk = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, w.mk_pkcs8.as_ref())
            .expect("same MK, DER signer");
        let bare =
            w.mk.sign(&rng, &digest_bytes)
                .expect("sig")
                .as_ref()
                .to_vec();
        let der = der_mk
            .sign(&rng, &forwarder_message(&digest_bytes))
            .expect("sig")
            .as_ref()
            .to_vec();
        for (id, sig) in [(20, bare), (21, der)] {
            let (mut bundle, d) = dev_bundle(&mut w, id, false);
            bundle.forwarder_sig = sig;
            let inputs = VerifyInputs {
                domain: TrustDomainKind::Development,
                admission: &w.admission,
                providers: &w.providers,
                hardware_class: &class,
                now_ms: w.now + 1,
                bundle: &bundle,
                bundle_digest: &d,
                parser: &SyntheticParser,
                chain: &w.chain,
                requested: Some(&w.requested),
                references: &w.refs,
                association: &assoc,
            };
            assert_eq!(
                verify_evidence(&mut w.store, &inputs).map(|_| ()),
                Err(VerifyError {
                    code: IdCode::KeyPossessionFailed,
                    check: 9,
                }),
                "challenge {id}"
            );
        }
        let (bundle, d) = dev_bundle(&mut w, 22, false);
        let inputs = VerifyInputs {
            domain: TrustDomainKind::Development,
            admission: &w.admission,
            providers: &w.providers,
            hardware_class: &class,
            now_ms: w.now + 1,
            bundle: &bundle,
            bundle_digest: &d,
            parser: &SyntheticParser,
            chain: &w.chain,
            requested: Some(&w.requested),
            references: &w.refs,
            association: &assoc,
        };
        assert!(verify_evidence(&mut w.store, &inputs).is_ok());
    }

    /// INV-ID-45: real device evidence verified in a development domain is still not
    /// hardware-measured.
    #[test]
    fn development_domain_bf3_not_measured() {
        let mut w = World::new();
        // Same honest flow as the pipeline test, but in the development domain.
        let nonce = w.issue(1, F1);
        let rng = SystemRandom::new();
        let signed = signed_body(nonce, &Fault::default());
        let sig = w
            .device
            .sign(&rng, &signed)
            .expect("sign")
            .as_ref()
            .to_vec();
        let mut ev = signed;
        ev.extend_from_slice(&sig);
        ev.push(u8::try_from(sig.len()).expect("len"));
        let d = [7u8; 32];
        let fwd =
            w.mk.sign(&rng, &forwarder_message(&d))
                .expect("fwd")
                .as_ref()
                .to_vec();
        let bundle = EvidenceBundle::<T> {
            id: 1,
            challenge: 1,
            format: F1,
            format_version: 1,
            node: 7,
            key_epoch: 3,
            vendor_evidence: ev,
            vendor_cert_chain: vec![b"leaf".to_vec(), b"pinned-root".to_vec()],
            forwarder_sig: fwd,
        };
        let class: String = BF3.into();
        let assoc = w.association.clone();
        let inputs = VerifyInputs {
            domain: TrustDomainKind::Development,
            admission: &w.admission,
            providers: &w.providers,
            hardware_class: &class,
            now_ms: w.now + 1,
            bundle: &bundle,
            bundle_digest: &d,
            parser: &SyntheticParser,
            chain: &w.chain,
            requested: Some(&w.requested),
            references: &w.refs,
            association: &assoc,
        };
        let ok = verify_evidence(&mut w.store, &inputs).expect("verifies");
        assert!(!ok.hardware_measured);
        assert!(ok.device_identity.is_some());
    }

    // -----------------------------------------------------------------------------------------------------------
    // The synthetic test-only format (SEAM-13 0.25): every table column set, so the table-driven checks are tested
    // in core with no vendor format.
    // -----------------------------------------------------------------------------------------------------------

    /// The synthetic format's parser: the synthetic layout, plus a signer name (`name:` ‖ public area) and a
    /// selector that decodes to the target its bytes spell.
    struct SignerParser {
        /// The name the signed bytes report; `None` drops it (a parser that lost the name).
        signer_name: Option<Vec<u8>>,
    }

    fn synthetic_name(public_area: &[u8]) -> Vec<u8> {
        [b"name:".as_slice(), public_area].concat()
    }

    impl EvidenceParser for SignerParser {
        fn format(&self) -> EvidenceFormat {
            FS
        }
        fn parse(&self, ev: &[u8]) -> Result<ParsedEvidence, ParseError> {
            let mut p = SyntheticParser.parse(ev)?;
            p.signer_name = self.signer_name.clone();
            Ok(p)
        }
        fn signer_key(&self, public_area: &[u8]) -> Result<SignerKey, ParseError> {
            Ok(SignerKey {
                name: synthetic_name(public_area),
                sec1_point: public_area.to_vec(),
            })
        }
        fn selector_task(&self, selector: &[u8]) -> Result<TaskCorrelation, ParseError> {
            Ok(TaskCorrelation {
                task_id: "task-1".into(),
                target: String::from_utf8(selector.to_vec()).map_err(|_| ParseError::Malformed)?,
            })
        }
    }

    /// One field away from the honest synthetic flow.
    #[derive(Default, Clone, Copy)]
    struct SynthFault {
        /// The chain step reports no root.
        no_trust_root: bool,
        /// The parser drops the signer name and the chain hands over no public area: only the table's
        /// `names_signer` column can catch it.
        no_signer: bool,
        /// The challenge's selector decodes to another target than the evidence covers.
        other_selector: bool,
        /// The caller also passes a `requested` beside the challenge's selector.
        caller_requested: bool,
    }

    fn synth_run(w: &mut World, id: u64, f: SynthFault) -> Result<VerifiedEvidence, VerifyError> {
        let selector: &[u8] = if f.other_selector { b"other" } else { b"erot" };
        let request = EvidenceRequest::for_format(FS, Some(selector.to_vec())).expect("fits");
        let nonce = w.issue_with(id, FS, request);
        let rng = SystemRandom::new();
        let signed = signed_body(nonce, &Fault::default());
        let sig = w
            .device
            .sign(&rng, &signed)
            .expect("sign")
            .as_ref()
            .to_vec();
        let mut ev = signed;
        ev.extend_from_slice(&sig);
        ev.push(u8::try_from(sig.len()).expect("len"));
        let d = [9u8; 32];
        let fwd =
            w.mk.sign(&rng, &forwarder_message(&d))
                .expect("fwd")
                .as_ref()
                .to_vec();
        let bundle = EvidenceBundle::<T> {
            id: 500 + id,
            challenge: id,
            format: FS,
            format_version: 1,
            node: 7,
            key_epoch: 3,
            vendor_evidence: ev,
            vendor_cert_chain: vec![b"leaf".to_vec(), b"pinned-root".to_vec()],
            forwarder_sig: fwd,
        };
        let device_pub = w.device.public_key().as_ref().to_vec();
        let parser = SignerParser {
            signer_name: (!f.no_signer).then(|| synthetic_name(&device_pub)),
        };
        w.chain.signer_public = (!f.no_signer).then(|| device_pub.clone());
        w.chain.trust_root = (!f.no_trust_root).then_some(TrustRoot::HardwareVendor);
        let class: String = SYNTH.into();
        let assoc = w.association.clone();
        let inputs = VerifyInputs {
            domain: TrustDomainKind::Production,
            admission: &w.admission,
            providers: &w.providers,
            hardware_class: &class,
            now_ms: w.now + 1,
            bundle: &bundle,
            bundle_digest: &d,
            parser: &parser,
            chain: &w.chain,
            requested: f.caller_requested.then_some(&w.requested),
            references: &w.refs,
            association: &assoc,
        };
        let out = verify_evidence(&mut w.store, &inputs);
        w.chain.signer_public = None;
        w.chain.trust_root = None;
        out
    }

    /// INV-ID-53 in core (SEAM-13 0.25, CT-ID-69): the two checks read the static table's `needs_trust_root` and
    /// `names_signer` columns, never a vendor format. DENY on the synthetic row: a chain naming no root (row 4), and
    /// evidence with no signer name and no public area (row 5; the generic name/area pairing cannot see it, only the
    /// column can). PRESERVE: the honest synthetic flow verifies with its root; code 1's row sets neither column, so the
    /// same shape without signer or root verifies there (`ct_id_05_pipeline_negatives`).
    #[test]
    fn ct_id_69_inv_id_53_checks_read_the_table() {
        let mut w = World::new();
        let ok = synth_run(&mut w, 1, SynthFault::default()).expect("honest synthetic flow");
        assert_eq!(ok.trust_root, Some(TrustRoot::HardwareVendor));
        assert!(ok.hardware_measured);
        let deny = |w: &mut World, id, f| {
            let e = synth_run(w, id, f).expect_err("refused");
            (e.code, e.check)
        };
        assert_eq!(
            deny(
                &mut w,
                2,
                SynthFault {
                    no_trust_root: true,
                    ..SynthFault::default()
                }
            ),
            (IdCode::CertChainInvalid, 4)
        );
        assert_eq!(
            deny(
                &mut w,
                3,
                SynthFault {
                    no_signer: true,
                    ..SynthFault::default()
                }
            ),
            (IdCode::EvidenceSignatureInvalid, 5)
        );
        assert!(
            synth_run(&mut w, 4, SynthFault::default()).is_ok(),
            "PRESERVE still holds"
        );
        // The PRESERVE half on a row without the columns: code 1 accepts a chain with neither signer nor root.
        assert!(run(&mut w, 5, &Fault::default()).is_ok());
    }

    /// Row 6 in core (SEAM-13 0.25, INV-ID-06, CT-ID-69): the provider only decodes the challenge's selector
    /// (`selector_task`); the pipeline compares. DENY: a selector decoding to another target than the evidence covers,
    /// and a caller `requested` beside the challenge's selector (equal to the evidence's own task, so a row 6 that read
    /// the caller would pass). PRESERVE: the honest selector, before and after.
    #[test]
    fn ct_id_69_row_6_compares_the_decoded_selector_in_core() {
        let mut w = World::new();
        assert!(synth_run(&mut w, 1, SynthFault::default()).is_ok());
        for (id, f) in [
            (
                2,
                SynthFault {
                    other_selector: true,
                    ..SynthFault::default()
                },
            ),
            (
                3,
                SynthFault {
                    caller_requested: true,
                    ..SynthFault::default()
                },
            ),
        ] {
            let e = synth_run(&mut w, id, f).expect_err("refused");
            assert_eq!((e.code, e.check), (IdCode::EvidenceTaskMismatch, 6), "{id}");
        }
        assert!(synth_run(&mut w, 4, SynthFault::default()).is_ok());
    }

    /// CT-EXT-90 (verifier half; SEAM-16 INV-EXT-83) with CT-ID-69: zero providers refuse every hardware format. DENY:
    /// no challenge is issued for code 1 or code 4, and evidence of either is refused `ID_UNSUPPORTED_EVIDENCE_FORMAT`
    /// at row 1 without consuming a challenge. PRESERVE: with code 1 registered the honest evidence verifies, and with
    /// zero providers `DevelopmentNone` still verifies in the development trust domain.
    #[test]
    fn ct_ext_90_zero_providers_refuse_every_hardware_format() {
        let mut w = World::new();
        w.admission
            .admit("generic-test-row".into(), F4)
            .expect("generic row");
        // PRESERVE first, with code 1 registered.
        assert!(run(&mut w, 1, &Fault::default()).is_ok());
        let none = ProviderRegistry::new();
        for f in [F1, F4] {
            let req = ChallengeRequest::<T> {
                id: 900 + f.code(),
                node: 7,
                purpose: ChallengePurpose::Boot,
                format: f,
                request: if f == F4 {
                    EvidenceRequest::for_format(f, Some(vec![1])).expect("fits")
                } else {
                    EvidenceRequest::None
                },
                verifier: 1,
                policy_generation: 1,
            };
            assert_eq!(
                w.store.issue(req, &none, w.now).map(|c| c.id),
                Err(IssueError::NoProvider),
                "{f:?}"
            );
        }
        let held = w.store.len_at(w.now + 1);
        w.issue(77, F1);
        for (class, f) in [(BF3, F1), ("generic-test-row", F4)] {
            let bundle = EvidenceBundle::<T> {
                id: 1,
                challenge: 77,
                format: f,
                format_version: 1,
                node: 7,
                key_epoch: 3,
                vendor_evidence: vec![1],
                vendor_cert_chain: vec![b"leaf".to_vec(), b"pinned-root".to_vec()],
                forwarder_sig: vec![],
            };
            let class: String = class.into();
            let assoc = w.association.clone();
            let inputs = VerifyInputs {
                domain: TrustDomainKind::Production,
                admission: &w.admission,
                providers: &none,
                hardware_class: &class,
                now_ms: w.now + 1,
                bundle: &bundle,
                bundle_digest: &[0u8; 32],
                parser: &SyntheticParser,
                chain: &w.chain,
                requested: Some(&w.requested),
                references: &w.refs,
                association: &assoc,
            };
            assert_eq!(
                verify_evidence(&mut w.store, &inputs).map(|_| ()),
                Err(VerifyError {
                    code: IdCode::UnsupportedEvidenceFormat,
                    check: 1
                }),
                "{f:?}"
            );
        }
        assert_eq!(w.store.len_at(w.now + 1), held + 1, "no challenge consumed");
        // PRESERVE: DevelopmentNone needs no provider.
        let (bundle, d) = dev_bundle(&mut w, 78, false);
        let class: String = DEV.into();
        let assoc = w.association.clone();
        let inputs = VerifyInputs {
            domain: TrustDomainKind::Development,
            admission: &w.admission,
            providers: &none,
            hardware_class: &class,
            now_ms: w.now + 1,
            bundle: &bundle,
            bundle_digest: &d,
            parser: &SyntheticParser,
            chain: &w.chain,
            requested: Some(&w.requested),
            references: &w.refs,
            association: &assoc,
        };
        assert!(verify_evidence(&mut w.store, &inputs).is_ok());
    }

    /// A test provider of a table code, for `LinkedProviders`.
    struct TestProvider {
        code: u64,
        profile: DeploymentProfile,
        selector: Option<Vec<u8>>,
    }

    impl FormatProvider for TestProvider {
        fn code(&self) -> u64 {
            self.code
        }
        fn profile(&self) -> DeploymentProfile {
            self.profile
        }
        fn parser(&self) -> &dyn EvidenceParser {
            &SyntheticParser
        }
        fn chain_verifier(&self) -> &dyn ChainVerifier {
            &REFUSING_CHAIN
        }
        fn selector_for(&self, refs: &ReferenceSet) -> Result<Option<Vec<u8>>, UnfitReferenceSet> {
            if refs.security_version_floor() == 999 {
                return Err(UnfitReferenceSet);
            }
            Ok(self.selector.clone())
        }
    }

    struct RefusingChain;
    static REFUSING_CHAIN: RefusingChain = RefusingChain;
    impl ChainVerifier for RefusingChain {
        fn verify_chain(&self, _: &[Vec<u8>], _: u64) -> Result<DeviceKey, IdCode> {
            Err(IdCode::CertChainInvalid)
        }
    }

    /// Linking (SEAM-16 INV-EXT-83, CT-EXT-90 registration half; SEAM-13 CT-ID-69). DENY: a provider under another
    /// profile, an unknown code and a second provider of a held code are refused and leave nothing linked; a request
    /// for a format with no linked provider is `NoProvider`; a provider's selector that does not fit its row is
    /// refused. PRESERVE: the request is built through the provider (a selector for a selector-taking row, none for
    /// code 1, none for `DevelopmentNone`).
    #[test]
    fn ct_id_69_linked_providers_dispatch_by_code() {
        let card = TestProvider {
            code: 1,
            profile: DeploymentProfile::Bluefield,
            selector: None,
        };
        let synth = TestProvider {
            code: SYNTHETIC_FORMAT_CODE,
            profile: DeploymentProfile::Bluefield,
            selector: Some(b"erot".to_vec()),
        };
        let wrong_profile = TestProvider {
            code: 4,
            profile: DeploymentProfile::Bluefield,
            selector: Some(vec![1]),
        };
        let unknown = TestProvider {
            code: 77,
            profile: DeploymentProfile::GenericHost,
            selector: None,
        };
        let card_again = TestProvider {
            code: 1,
            profile: DeploymentProfile::Bluefield,
            selector: None,
        };
        let bad_selector = TestProvider {
            code: 1,
            profile: DeploymentProfile::Bluefield,
            selector: Some(vec![1]),
        };
        let mut linked = LinkedProviders::new();
        assert_eq!(
            linked.link(&wrong_profile).map_err(|e| e.to_string()),
            Err(RegistrationError::ProfileMismatch.to_string())
        );
        assert_eq!(
            linked.link(&unknown).err(),
            Some(RegistrationError::UnknownCode)
        );
        assert!(linked.get(F4).is_none() && linked.get(F1).is_none());
        linked.link(&card).expect("code 1");
        linked.link(&synth).expect("synthetic");
        assert_eq!(
            linked.link(&card_again).err(),
            Some(RegistrationError::Duplicate)
        );
        assert!(linked.registry().serves(F1) && linked.registry().serves(FS));
        assert!(!linked.registry().serves(F4));
        let refs = ReferenceSet::new(meas(), 5).expect("refs");
        assert_eq!(linked.request_for(F1, &refs), Ok(EvidenceRequest::None));
        assert_eq!(
            linked.request_for(EvidenceFormat::DevelopmentNone, &refs),
            Ok(EvidenceRequest::None)
        );
        assert_eq!(
            linked.request_for(FS, &refs),
            EvidenceRequest::for_format(FS, Some(b"erot".to_vec()))
                .map_err(RequestBuildError::Request)
        );
        assert_eq!(
            linked.request_for(F4, &refs),
            Err(RequestBuildError::NoProvider)
        );
        let unfit = ReferenceSet::new(meas(), 999).expect("refs");
        assert_eq!(
            linked.request_for(FS, &unfit),
            Err(RequestBuildError::UnfitReferenceSet)
        );
        let mut other = LinkedProviders::new();
        other.link(&bad_selector).expect("code 1");
        assert_eq!(
            other.request_for(F1, &refs),
            Err(RequestBuildError::Request(RequestError::SelectorNotTaken))
        );
        assert_eq!(
            linked.get(FS).map(|p| p.code()),
            Some(SYNTHETIC_FORMAT_CODE)
        );
    }
}
