//! The nv-stx-lb metadata adapter messages (SEAM-03 §3.16), for the operations whose SEAM-02 types exist today:
//! `LookupCredential`, `ReadTimeState`, `AppendMeterCheckpoint` and the answer side of `LookupLimits`. Each request
//! has a fixed shape with the bounds §3.16 states; `check_shape` refuses anything outside it before any read or write.
//! The wire status of a refusal belongs to the C2 envelope (SEAM-08); the meter-checkpoint kind rule is SEAM-25's
//! `BIL_EVIDENCE_REJECTED` (§3.16 rule row), marked by [`ShapeReject::is_evidence_rejection`].
//!
//! Since SEAM-03 0.5 also `CredentialAnswer`, `LbVerifiedContext`, `ResolveRead`, `PageWindow`, the `LookupLimits`
//! request, `LbReadPlan`, `PageSummary`, `LayoutTag` and the `ReleaseState` codes of the `0x81` release row; the
//! read-plan token payload is [`crate::read_plan`]. Also `ReadPolicyState` and its answer [`PolicyStateAnswer`]: the
//! guards and the SEAM-02 §3.13 `BucketContext` (SEAM-03 0.7), and since 0.25 the endpoint namespace's
//! [`NamespaceAuthorityView`].

use nv_stx_types::error::DomainError;
use nv_stx_types::generation::{
    EndpointGeneration, LimitsGeneration, NamespaceEpoch, PolicyGeneration, ProfileVersion,
    ProviderProfileGeneration,
};
use nv_stx_types::id::{
    BucketId, DerivedArtifactId, EndpointId, InternalGenerationId, NamespaceId, NamespaceProfileId,
    PrincipalId, ProducerId, UploadId,
};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use nv_stx_types::processing::ReleaseState;
use nv_stx_types::profile::{NamespaceSecurityProfile, TrustClass};
use nv_stx_types::{
    BucketContext, ByteRange, CredentialRef, InstanceRef, NamespaceScope, PolicyGuardKey,
    PolicyGuardSet, ProviderRef, PublicVersionId, PublicVersionSelector, Selection, VersionKind,
    VersionSeq,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use core::num::{NonZeroU16, NonZeroU64};

use crate::error::MdCodecError;

/// The wire form v1 of `md-lb-adapter.v1.proto` (SEAM-03 0.14).
pub mod wire;

/// S4.7: the folder half of `ReadPolicyState` (request fields 6 and 7, answer fields 8, 9 and 10).
pub mod folders;
pub use folders::{
    CallerSidMapping, ChainTooLong, FOLDER_KEY_MAX, FOLDER_PREFIXES_MAX, FolderAnswer, FolderChain,
    FolderDescriptor, FolderRead, SidRowState,
};

/// SEAM-07 §3.6.4 `AccessKeyId`: ASCII, at most 128 bytes, as received.
pub const ACCESS_KEY_ID_MAX: usize = 128;
/// SEAM-07 §3.6.4 `SigningRegion`: ASCII, at most 32 bytes.
pub const SIGNING_REGION_MAX: usize = 32;
/// §3.16 `AppendMeterCheckpoint.parts`: at most 52 parts.
pub const METER_PARTS_MAX: usize = 52;
/// §3.16 `AppendMeterCheckpoint.parts`: each at most 16 KiB.
pub const METER_PART_MAX: usize = 16 * 1024;
/// SEAM-18 §3.18 `ProducerKind::LbRelay`, the only kind the adapter accepts.
pub const PRODUCER_KIND_LB_RELAY: u8 = 1;
/// SEAM-21 §3.4 `DimensionCode` values a `LimitsAnswer` term may carry (0x0010-0x0013).
pub const LIMIT_DIMENSIONS: core::ops::RangeInclusive<u16> = 0x0010..=0x0013;

/// A request or answer outside its fixed §3.16 shape. The reason is for logs; the caller sees the C2 status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShapeReject {
    pub op: &'static str,
    pub why: &'static str,
    evidence: bool,
    key: bool,
}

impl ShapeReject {
    const fn shape(op: &'static str, why: &'static str) -> Self {
        Self {
            op,
            why,
            evidence: false,
            key: false,
        }
    }
    /// (S4.7 folder ACL slice C) A container request's own rules (`ReadPolicyState` field 9), which the broker answers
    /// `MD_KEY_MALFORMED`.
    const fn key(op: &'static str, why: &'static str) -> Self {
        Self {
            op,
            why,
            evidence: false,
            key: true,
        }
    }
    /// True for the meter-checkpoint evidence rules, which SEAM-25 reports as `BIL_EVIDENCE_REJECTED` (§3.16).
    pub fn is_evidence_rejection(&self) -> bool {
        self.evidence
    }
    /// (S4.7 folder ACL slice C, the SEAM-03 owner's ruling) True for a container `ReadPolicyState` outside its rules
    /// (a `version_id` beside it, or a listed prefix that is not one container prefix ending in `/` with its whole
    /// chain): the broker refuses it `MD_KEY_MALFORMED`, before any read.
    pub fn is_key_malformed(&self) -> bool {
        self.key
    }
}

/// `LookupCredential` (C2): the date- and region-scoped signing key for one access key at one endpoint generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LookupCredential {
    /// The namespace endpoint (SEAM-02 0x0015), never a listener.
    pub endpoint: EndpointId,
    pub endpoint_generation: EndpointGeneration,
    /// ASCII, ≤ 128 bytes, as received.
    pub access_key_id: Vec<u8>,
    /// ASCII `yyyymmdd` from the credential scope; calendar validity is SEAM-07's `SigV4Date`.
    pub date: [u8; 8],
    /// ASCII, ≤ 32 bytes.
    pub region: String,
}

impl LookupCredential {
    /// The §3.16 shape: all five fields (the type makes each present) within the SEAM-07 §3.6.4 bounds.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP: &str = "LookupCredential";
        // SEAM-03 INV-MD-34: the adapter answers only its fixed shapes; anything else is refused before any read
        if self.access_key_id.len() > ACCESS_KEY_ID_MAX || !self.access_key_id.is_ascii() {
            return Err(ShapeReject::shape(
                OP,
                "access_key_id is not ASCII of at most 128 bytes",
            ));
        }
        if !self.date.iter().all(u8::is_ascii_digit) {
            return Err(ShapeReject::shape(OP, "date is not yyyymmdd"));
        }
        if self.region.len() > SIGNING_REGION_MAX || !self.region.is_ascii() {
            return Err(ShapeReject::shape(
                OP,
                "region is not ASCII of at most 32 bytes",
            ));
        }
        Ok(())
    }
}

/// `ReadTimeState` (C2 method 9): no namespace scope, no fields.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReadTimeState;

/// The answer to `ReadTimeState`: the three infrastructure values byte-exact as stored, §3.5 header included. The
/// adapter never decodes or re-encodes them; nv-stx-lb decodes them with the value codec and `nv-stx-locks`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimeStateAnswer {
    /// Infrastructure `0x0F` TimePolicy value.
    pub time_policy: Vec<u8>,
    /// Infrastructure `0x16` TimeFrontier value.
    pub time_frontier: Vec<u8>,
    /// Infrastructure `0x17` RetentionExpiryBlock value.
    pub retention_expiry_block: Vec<u8>,
}

impl TimeStateAnswer {
    /// The answer from the three stored values, unchanged.
    pub fn from_stored(
        time_policy: &[u8],
        time_frontier: &[u8],
        retention_expiry_block: &[u8],
    ) -> Self {
        Self {
            time_policy: time_policy.to_vec(),
            time_frontier: time_frontier.to_vec(),
            retention_expiry_block: retention_expiry_block.to_vec(),
        }
    }
}

/// `AppendMeterCheckpoint` (C2): the adapter's single write, one counter checkpoint for one namespace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppendMeterCheckpoint {
    pub namespace: NamespaceId,
    /// SEAM-02 kind 0x00A0; the broker checks it equals the id recorded for (peer node, LbRelay, `producer_index`).
    pub producer_id: ProducerId,
    /// SEAM-18 `ProducerKind` code, a plain `u8`; must be 1 (LbRelay).
    pub producer_kind: u8,
    pub producer_index: u16,
    pub boot_epoch: u64,
    pub seq: u64,
    /// Encoded SEAM-25 MeteringEvidence: at most 52 parts of at most 16 KiB each.
    pub parts: Vec<Vec<u8>>,
}

impl AppendMeterCheckpoint {
    /// The §3.16 shape. A `producer_kind` other than 1 is an evidence rejection (SEAM-25 `BIL_EVIDENCE_REJECTED`).
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP: &str = "AppendMeterCheckpoint";
        if self.producer_kind != PRODUCER_KIND_LB_RELAY {
            return Err(ShapeReject {
                op: OP,
                why: "producer_kind is not LbRelay (1)",
                evidence: true,
                key: false,
            });
        }
        // SEAM-03 INV-MD-61: the single write is bounded (≤ 52 × 16 KiB fits one ≤ 1 MiB transaction, §3.8)
        if self.parts.len() > METER_PARTS_MAX {
            return Err(ShapeReject::shape(OP, "more than 52 parts"));
        }
        if self.parts.iter().any(|p| p.len() > METER_PART_MAX) {
            return Err(ShapeReject::shape(OP, "a part above 16 KiB"));
        }
        Ok(())
    }
}

/// The answer to `AppendMeterCheckpoint`: the commit order only (a resend answers `Duplicate` with the first append's
/// order; (S4.21 task 5) a stale-by-one resend, after the next seq committed and deleted its row, answers `Duplicate`
/// with the next checkpoint's order).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppendMeterCheckpointResult {
    Committed { commit_order: u64 },
    Duplicate { commit_order: u64 },
}

/// (S4.21 5b-2) The answer to `OwnMeterProducer` (C2): the calling lb's own SEAM-18 `LbRelay` producer, as the
/// TelemetryAssignment `0x11` record holds it for the authenticated peer's node. The request names nothing (an empty
/// message): the producer is always the peer's own node's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnMeterProducerAnswer {
    /// SEAM-02 kind 0x00A0, the id the lb stamps on its checkpoints.
    pub producer_id: ProducerId,
    /// The producer's index on its node (0 today: one `LbRelay` producer per lb node).
    pub producer_index: u16,
    /// The `assignment_generation` of the record that holds the producer when it was answered (≥ 1).
    pub assignment_generation: NonZeroU64,
}

/// A `LookupLimits` scope inside the request's namespace (SEAM-21 `QuotaScope` kinds with nv-stx-types IDs only).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaScopeRef {
    Namespace,
    Bucket(BucketId),
    PrincipalInNamespace(PrincipalId),
}

/// (SEAM-21 slice 1) A `LookupLimits` request names one scope, so the answer's generation is that scope's.
pub const LOOKUP_LIMITS_SCOPES: usize = 1;
/// (SEAM-21 slice 1) The largest SEAM-21 `LimitTerms` record form: ceiling 9 + guaranteed 8 + burst 9 bytes.
pub const LIMIT_TERMS_MAX: usize = 26;

/// The answer to `LookupLimits`: per scope and dimension, one SEAM-21 `LimitTerms` in its record-body encoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LimitsAnswer {
    pub terms: Vec<(QuotaScopeRef, u16, Vec<u8>)>,
    /// (SEAM-21 slice 1) The scope's limits document generation; `None` when it has no document (every term is the
    /// SEAM-21 registry default; the document's ETag is `"lim-0"`).
    pub limits_generation: Option<LimitsGeneration>,
}

impl LimitsAnswer {
    /// The §3.16 shape: every term's dimension is a SEAM-21 §3.4 code in 0x0010-0x0013, named once per scope, its terms
    /// 1..=[`LIMIT_TERMS_MAX`] bytes; at most four terms per scope of the one-scope request.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP: &str = "LookupLimits";
        if self
            .terms
            .iter()
            .any(|(_, d, _)| !LIMIT_DIMENSIONS.contains(d))
        {
            return Err(ShapeReject::shape(OP, "dimension outside 0x0010-0x0013"));
        }
        if self.terms.len() > LOOKUP_LIMITS_SCOPES * LIMIT_DIMENSIONS.len() {
            return Err(ShapeReject::shape(OP, "more than four terms"));
        }
        if self
            .terms
            .iter()
            .any(|(_, _, t)| t.is_empty() || t.len() > LIMIT_TERMS_MAX)
        {
            return Err(ShapeReject::shape(OP, "terms outside 1..=26 bytes"));
        }
        for (i, (s, d, _)) in self.terms.iter().enumerate() {
            if self
                .terms
                .iter()
                .take(i)
                .any(|(s2, d2, _)| s2 == s && d2 == d)
            {
                return Err(ShapeReject::shape(OP, "a scope's dimension named twice"));
            }
        }
        Ok(())
    }
}

/// §3.16 `CredentialAnswer.restriction`: at most 64 buckets.
pub const RESTRICTION_BUCKETS_MAX: usize = 64;
/// §3.16 `CredentialAnswer.restriction`: at most 64 SEAM-14 `ActionId` texts (their grammar is SEAM-14's).
pub const RESTRICTION_ACTIONS_MAX: usize = 64;
/// §3.16 `PageSummary.candidates`: at most 4 useful holders.
pub const CANDIDATES_MAX: usize = 4;

/// The SigV4 `kSigning` key of a `CredentialAnswer` (HMAC-SHA256, 32 bytes). Never logged: `Debug` is redacted and
/// there is no `Display`. Never duplicated: no `Clone`. Zeroised when dropped (§3.16: "zeroised by both ends after
/// use").
pub struct SigningKey([u8; 32]);

impl SigningKey {
    pub fn new(k: [u8; 32]) -> Self {
        Self(k)
    }
    /// A key copied from a borrowed buffer straight into this key's own storage: no by-value temporary of the key is
    /// made, and the source stays with its owner to wipe (for example a SEAM-14 `Zeroizing` key).
    pub fn from_bytes(k: &[u8; 32]) -> Self {
        let mut s = Self([0; 32]);
        s.0.copy_from_slice(k);
        s
    }
    /// The key bytes, for the HMAC that signs the request; never for logs, audit or errors.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Zeroize for SigningKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

// SEAM-03 INV-MD-34: the signing key leaves the adapter only inside its answer and is wiped when that answer goes
impl Drop for SigningKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SigningKey {}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SigningKey(<redacted>)")
    }
}

// SEAM-18 INV-TEL-07: kSigning is key material; it has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for SigningKey {}

/// The principal's membership state in the endpoint's namespace (SEAM-03 0.32 §3.16, `CredentialAnswer` wire field 9):
/// the input of SEAM-14 §3.8 check 4. There is deliberately no `Default` and no "unspecified" variant: wire 0 (an
/// absent field) is refused, never read as `Active`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum MembershipFact {
    /// Wire 1: the principal is `Active` **and** its membership in the endpoint's namespace is `Active`, as the
    /// namespace mirror holds them at the answer's read.
    Active,
    /// Wire 2: either is not `Active`. nv-stx-lb refuses it at check 4, after the signature; finer states stay in
    /// SEAM-14's records.
    Inactive,
}

impl MembershipFact {
    /// The wire code (`md-lb-adapter.v1.proto` `CredentialAnswer.membership`, `uint64` since §12 D16).
    pub const fn code(self) -> u64 {
        match self {
            Self::Active => 1,
            Self::Inactive => 2,
        }
    }

    /// The value of a wire code.
    ///
    /// # Errors
    /// A `ShapeReject` for 0 (absent) and every unlisted code, including every value above 2.
    pub fn from_code(c: u64) -> Result<Self, ShapeReject> {
        // SEAM-03 INV-MD-38: 0 is an absent field and fails closed, never "Active"; unlisted codes are refused
        // SEAM-03 INV-MD-34: (0.32 D16) the full u64 is matched, so 2^32 + 1 is refused instead of narrowing to Active
        match c {
            1 => Ok(Self::Active),
            2 => Ok(Self::Inactive),
            _ => Err(ShapeReject::shape(
                "LookupCredential",
                "membership absent or unknown",
            )),
        }
    }
}

/// The answer to `LookupCredential` (§3.16): the SEAM-07 §3.6.4 `SigningKeyGrant` fields as nv-stx-types and plain
/// values, plus (0.32) the principal's kind, home and membership state and the `PrincipalMirror(p)` generation that
/// fences them, which nv-stx-lb keeps beside the grant. Never the client secret. Not `Clone`, because the key has one
/// owner. Every field is required by type: a constructed answer always carries all three facts and their generation.
#[derive(Debug)]
pub struct CredentialAnswer {
    pub k_signing: SigningKey,
    pub credential: CredentialRef,
    pub principal: PrincipalId,
    /// Equals the endpoint's namespace.
    pub namespace_id: NamespaceId,
    /// At most 64 buckets and at most 64 SEAM-14 `ActionId` texts.
    pub restriction: Option<(Vec<BucketId>, Vec<String>)>,
    /// Calendar validity bound of the SigV4 scope date and the credential's expiry; not a deadline or TTL.
    pub not_after_ms: u64,
    /// (0.32) SEAM-02 §3.6 `PrincipalKind`, from the endpoint namespace's principal mirror.
    pub principal_kind: PrincipalKind,
    /// (0.32) SEAM-02 §3.6 `PrincipalHome`: the system or one tenant, never a namespace (INV-DM-30).
    pub principal_home: PrincipalHome,
    /// (0.32) SEAM-14 §3.8 check 4's input.
    pub membership: MembershipFact,
    /// (0.32, wire field 10) The `PrincipalMirror(p)` guard generation (guard kind `0x0005`) of the same namespace
    /// mirror row, read at the same read, as the three facts. nv-stx-lb binds exactly this generation as the
    /// decision's `PrincipalMirror(p)` pair, never one from a later `ReadPolicyState` (§3.16 "The principal's facts").
    pub principal_mirror_generation: NonZeroU64,
}

impl CredentialAnswer {
    /// The §3.16 shape: the restriction lists stay within 64 entries each.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP: &str = "LookupCredential";
        if let Some((buckets, actions)) = &self.restriction {
            if buckets.len() > RESTRICTION_BUCKETS_MAX {
                return Err(ShapeReject::shape(OP, "more than 64 restriction buckets"));
            }
            if actions.len() > RESTRICTION_ACTIONS_MAX {
                return Err(ShapeReject::shape(OP, "more than 64 restriction actions"));
            }
        }
        Ok(())
    }

    /// §3.16: the answer's namespace equals the endpoint's namespace. An answer for another namespace is refused.
    pub fn check_namespace(&self, endpoint_namespace: &NamespaceId) -> Result<(), ShapeReject> {
        // SEAM-03 INV-MD-34: a credential answer never crosses into another namespace's endpoint
        if &self.namespace_id != endpoint_namespace {
            return Err(ShapeReject::shape(
                "LookupCredential",
                "answer namespace differs from the endpoint's",
            ));
        }
        Ok(())
    }
}

/// One candidate holder of a page (§3.16): a worker instance and its useful local encoded bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CandidateHolder {
    pub worker: InstanceRef,
    pub local_encoded_bytes: u64,
}

/// What nv-stx-lb holds after SigV4 verification and its CP-018 evaluation (§3.16 "LB adapter types v1", 0.5). The
/// tenant is the scope's; there is no decision ID. The adapter compares `policy_generation` and every `guards` pair
/// with the values at its read timestamp (§3.16 acceptance rule; SEAM-14 §3.11 step 3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LbVerifiedContext {
    /// The namespace endpoint (SEAM-02 0x0015), never a listener.
    pub endpoint: EndpointId,
    pub endpoint_generation: EndpointGeneration,
    pub scope: NamespaceScope,
    pub principal: PrincipalId,
    /// From the verified SigningKeyGrant (SEAM-07 §3.6.4).
    pub credential: CredentialRef,
    /// SEAM-14 `DecisionBinding.policy_generation`.
    pub policy_generation: PolicyGeneration,
    /// SEAM-14 `DecisionBinding.guards`.
    pub guards: PolicyGuardSet,
}

/// Envelope bytes of a sealed read-plan token: the SEAM-02 §3.14 header (93), a payload of at most 2,048 bytes and
/// the 28-byte nonce and tag.
pub const READ_PLAN_TOKEN_MAX: usize = 93 + crate::read_plan::MAX_PAYLOAD + 28;

/// A sealed read-plan token (SEAM-02 `token_kind` 8): opaque to nv-stx-lb, which only passes it back. CP-019 alone
/// opens it and checks its payload with [`crate::read_plan`].
#[derive(Clone, Eq, PartialEq)]
pub struct ReadPlanToken(pub Vec<u8>);

impl core::fmt::Debug for ReadPlanToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ReadPlanToken({} bytes)", self.0.len())
    }
}

/// `ResolveRead` (C2): the authoritative resolution a GET or HEAD needs.
#[derive(Clone, Eq, PartialEq)]
pub struct ResolveRead {
    pub ctx: LbVerifiedContext,
    pub bucket: BucketId,
    /// The exact object key, 1..=1,024 bytes of UTF-8, never normalised.
    pub key: Vec<u8>,
    pub version: PublicVersionSelector,
    /// Half-open range; the S3 inclusive form is converted by SEAM-07.
    pub range: Option<ByteRange>,
    /// 1..=16.
    pub window_pages: u16,
    /// S3.5 slice 3a (field 7): the caller guards a lineage version's GET, HEAD and COPY source itself. `false` (a
    /// caller from before the field) has CP-019 refuse such a version with `EXT_LINEAGE_DENIED` instead of planning it.
    pub lineage_aware: bool,
    /// (S4.7 task 3, the oneof of fields 8 `expected_generation` and 9 `expected_none`; the M1 pin) The selection
    /// `ReadPolicyState` answered in `evaluated_selection` for the same selector (`Current` or `Null` only; refused
    /// beside `Id`). CP-019 compares it with what its own snapshot's head selects: a version for `Version(g)`, the same
    /// one; nothing for `NoVersion`, still nothing (then the usual no-such-key answer). Any difference refuses
    /// `MD_SELECTION_MOVED` and serves nothing (never the pinned older version). `None` behaves exactly as before the
    /// fields. Sent only on a session that negotiated SEAM-08 bit 24 `meta.resolve-pin`.
    pub expected_selection: Option<EvaluatedSelection>,
}

/// (S4.7 task 3, the M1 pin and the existence-oracle fix) What a head selection found, as `ReadPolicyState` answered it
/// beside `caller_is_owner` (answer oneof fields 13/14) and as nv-stx-lb pins it into `ResolveRead` (request oneof
/// fields 8/9). Never a magic generation: "no version" is its own variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvaluatedSelection {
    /// The head selected this version (an object or a delete marker), whose `owner_principal` was compared.
    Version(InternalGenerationId),
    /// The head selected nothing (no head, no current version, or no null version): no object, so the caller is not
    /// its owner (`caller_is_owner` is `Some(false)`, the SEAM-14 "Other" rule, never unknown).
    NoVersion,
}

impl core::fmt::Debug for ResolveRead {
    // SEAM-02 INV-DM-34: the object key is never rendered; only its length
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResolveRead")
            .field("ctx", &self.ctx)
            .field("bucket", &self.bucket)
            .field("key_len", &self.key.len())
            .field("version", &self.version)
            .field("range", &self.range)
            .field("window_pages", &self.window_pages)
            .field("lineage_aware", &self.lineage_aware)
            // SEAM-18 INV-TEL-10: whether a pin rides, never the generation
            .field("pinned", &self.expected_selection.is_some())
            .finish()
    }
}

impl ResolveRead {
    /// The §3.16 shape: a 1..=1,024-byte UTF-8 key and 1..=16 window pages.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP: &str = "ResolveRead";
        // SEAM-03 INV-MD-34: fixed shape, refused before any read
        if self.key.is_empty()
            || self.key.len() > crate::read_plan::KEY_MAX
            || core::str::from_utf8(&self.key).is_err()
        {
            return Err(ShapeReject::shape(OP, "key is not 1..=1024 bytes of UTF-8"));
        }
        if self.window_pages == 0 || self.window_pages > crate::read_plan::WINDOW_PAGES_MAX {
            return Err(ShapeReject::shape(OP, "window_pages outside 1..=16"));
        }
        // SEAM-03 INV-MD-34: (S4.7 task 3) a named version is already pinned; a second pin beside it is malformed
        if self.expected_selection.is_some() && matches!(self.version, PublicVersionSelector::Id(_))
        {
            return Err(ShapeReject::shape(
                OP,
                "expected_generation beside a named version",
            ));
        }
        Ok(())
    }
}

/// `PageWindow` (C2): the next bounded window of a pinned plan. The window rules run in CP-019 on the opened payload
/// ([`crate::read_plan::check_window`]); here only the token size and the count bound are checked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PageWindow {
    pub plan: ReadPlanToken,
    pub from_page: u32,
    pub count: u16,
}

impl PageWindow {
    /// The §3.16 shape: a token no larger than a sealed envelope and 1..=16 pages.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP: &str = "PageWindow";
        if self.plan.0.len() > READ_PLAN_TOKEN_MAX {
            return Err(ShapeReject::shape(
                OP,
                "plan token above the envelope bound",
            ));
        }
        if self.count == 0 || self.count > crate::read_plan::WINDOW_PAGES_MAX {
            return Err(ShapeReject::shape(OP, "count outside 1..=16"));
        }
        Ok(())
    }
}

/// The largest list prefix, delimiter or start-after: an object key's bound (SEAM-02 `ObjectKey`, 1,024 bytes).
pub const LIST_NAME_MAX: usize = crate::read_plan::KEY_MAX;
/// The most entries plus common prefixes one page holds (§3.10, [ARCH] MVP §7 L520).
pub const LIST_PAGE_MAX: u16 = 1_000;
/// Envelope bytes of a sealed list-continuation token: the SEAM-02 §3.14 header (93), a payload of at most 2,048
/// bytes and the 28-byte nonce and tag.
pub const LIST_TOKEN_MAX: usize = 93 + crate::token::MAX_PAYLOAD + 28;
/// The largest ETag a list entry carries: the stored ETag bound (§3.6.11 R3, `wire::ETAG_MAX`).
pub const LIST_ETAG_MAX: usize = 64;

/// `ListObjects` (C2 method 10; SEAM-03 §3.10 ListObjectsV2 on CP-019; XO ruling R1, 6 November 2026: the page is
/// served by the adapter, which derives the scope from the verified context, with no capability, SEAM-14 OD-AUZ-33 (a)).
/// Empty `prefix`, `delimiter` and `start_after` mean "not given".
#[derive(Clone, Eq, PartialEq)]
pub struct ListObjects {
    pub ctx: LbVerifiedContext,
    pub bucket: BucketId,
    pub prefix: Vec<u8>,
    pub delimiter: Vec<u8>,
    pub start_after: Vec<u8>,
    /// The sealed kind-1 token from the previous page, opaque to nv-stx-lb.
    pub continuation: Option<Vec<u8>>,
    /// 0..=1,000 (SEAM-07 §3.13: the lb clamps a larger `max-keys`; 0 is an empty, non-truncated page).
    pub max_keys: u16,
    /// `encoding-type=url`: changes only the rendering, but is a query fingerprint input (SEAM-07 §3.13), so a token
    /// never crosses between the two forms.
    pub encoding_url: bool,
    /// (S4.6 slice 3b) `Some`: a ListObjectVersions page of a versioned bucket, every version of each key from the
    /// ObjectVersionOrder `0x19` rows, newest first; `None`: the ObjectHead page.
    pub versions: Option<VersionListing>,
}

/// (S4.6 slice 3b) The versions mode of a `ListObjects` request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VersionListing {
    /// The client's `version-id-marker` (with `start_after` its `key-marker`): the page resumes after that version of
    /// that key. `None`: after every version of `start_after`.
    pub after: Option<VersionMarker>,
}

/// (S4.6 slice 3b) A `version-id-marker`: `null`, or the generation a versioned ID's token names (SEAM-02 OD-DM-02).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VersionMarker {
    Null,
    Generation(InternalGenerationId),
}

/// (S4.6 slice 3b) What a versions-mode entry says of its version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntryVersion {
    /// The version's generation; nv-stx-lb renders its public ID from it (and `null` when `null`).
    pub generation: InternalGenerationId,
    /// The key's null version (`VersionId` `null`).
    pub null: bool,
    /// The key's current version.
    pub latest: bool,
    /// A delete marker (no length or ETag).
    pub delete_marker: bool,
}

impl core::fmt::Debug for ListObjects {
    // SEAM-02 INV-DM-34: prefixes and keys are customer data; only their lengths are rendered
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ListObjects")
            .field("ctx", &self.ctx)
            .field("bucket", &self.bucket)
            .field("prefix_len", &self.prefix.len())
            .field("delimiter_len", &self.delimiter.len())
            .field("start_after_len", &self.start_after.len())
            .field(
                "continuation_len",
                &self.continuation.as_ref().map(Vec::len),
            )
            .field("max_keys", &self.max_keys)
            .field("encoding_url", &self.encoding_url)
            .field("versions", &self.versions)
            .finish()
    }
}

fn list_name(b: &[u8]) -> bool {
    b.len() <= LIST_NAME_MAX && core::str::from_utf8(b).is_ok()
}

impl ListObjects {
    /// The fixed shape: names of at most 1,024 bytes of UTF-8, a token no larger than a sealed envelope, at most 1,000
    /// keys.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP: &str = "ListObjects";
        // SEAM-03 INV-MD-34: fixed shape, refused before any read
        if !list_name(&self.prefix) || !list_name(&self.delimiter) || !list_name(&self.start_after)
        {
            return Err(ShapeReject::shape(
                OP,
                "prefix, delimiter or start_after is not 0..=1024 bytes of UTF-8",
            ));
        }
        if let Some(t) = &self.continuation
            && (t.is_empty() || t.len() > LIST_TOKEN_MAX)
        {
            return Err(ShapeReject::shape(
                OP,
                "continuation token outside 1..=envelope bound",
            ));
        }
        if self.max_keys > LIST_PAGE_MAX {
            return Err(ShapeReject::shape(OP, "max_keys above 1,000"));
        }
        // S3: a version-id-marker without a key-marker has no position
        if let Some(VersionListing { after: Some(_) }) = self.versions
            && self.start_after.is_empty()
        {
            return Err(ShapeReject::shape(
                OP,
                "a version marker without start_after",
            ));
        }
        Ok(())
    }
}

/// One listed object: the ObjectHead summary of its current version (§3.6.1 `HeadSummary`).
#[derive(Clone, Eq, PartialEq)]
pub struct ListEntry {
    /// The exact object key, 1..=1,024 bytes of UTF-8, never normalised.
    pub key: Vec<u8>,
    pub logical_length: u64,
    pub etag: Vec<u8>,
    /// Milliseconds since the Unix epoch.
    pub last_modified_ms: u64,
    /// (S4.6 slice 3b) The version, exactly on a versions-mode page.
    pub version: Option<EntryVersion>,
}

impl core::fmt::Debug for ListEntry {
    // SEAM-02 INV-DM-34: the object key is never rendered; only its length
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ListEntry")
            .field("key_len", &self.key.len())
            .field("logical_length", &self.logical_length)
            .field("last_modified_ms", &self.last_modified_ms)
            .finish_non_exhaustive()
    }
}

/// The `ListObjects` answer: one page in key order.
#[derive(Clone, Eq, PartialEq)]
pub struct ListObjectsAnswer {
    pub entries: Vec<ListEntry>,
    /// Each 1..=1,024 bytes, ending in the request's delimiter, in key order.
    pub common_prefixes: Vec<Vec<u8>>,
    pub is_truncated: bool,
    /// Present exactly when `is_truncated`.
    pub next_continuation: Option<Vec<u8>>,
}

impl core::fmt::Debug for ListObjectsAnswer {
    // SEAM-02 INV-DM-34: names are customer data; only counts are rendered
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ListObjectsAnswer")
            .field("entries", &self.entries.len())
            .field("common_prefixes", &self.common_prefixes.len())
            .field("is_truncated", &self.is_truncated)
            .finish_non_exhaustive()
    }
}

impl ListObjectsAnswer {
    /// The fixed shape: at most 1,000 items, every key and prefix 1..=1,024 bytes of UTF-8, bounded ETags, and a token
    /// exactly when truncated.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP: &str = "ListObjectsAnswer";
        let n = self
            .entries
            .len()
            .saturating_add(self.common_prefixes.len());
        if n > usize::from(LIST_PAGE_MAX) {
            return Err(ShapeReject::shape(OP, "more than 1,000 items"));
        }
        for e in &self.entries {
            if e.key.is_empty() || !list_name(&e.key) || e.etag.len() > LIST_ETAG_MAX {
                return Err(ShapeReject::shape(
                    OP,
                    "entry key or etag outside its bound",
                ));
            }
            // S4.6 slice 3b: a delete marker has no bytes and no ETag
            if e.version.is_some_and(|v| v.delete_marker)
                && (e.logical_length != 0 || !e.etag.is_empty())
            {
                return Err(ShapeReject::shape(
                    OP,
                    "a delete marker with a length or an ETag",
                ));
            }
        }
        if self
            .common_prefixes
            .iter()
            .any(|p| p.is_empty() || !list_name(p))
        {
            return Err(ShapeReject::shape(
                OP,
                "common prefix outside 1..=1024 bytes of UTF-8",
            ));
        }
        match &self.next_continuation {
            None if !self.is_truncated => Ok(()),
            Some(t) if self.is_truncated && !t.is_empty() && t.len() <= LIST_TOKEN_MAX => Ok(()),
            _ => Err(ShapeReject::shape(
                OP,
                "a continuation token exactly when truncated, within the envelope bound",
            )),
        }
    }
}

/// The most buckets one `ListBuckets` answer carries.
pub const LIST_BUCKETS_MAX: usize = 256;
/// The shortest bucket name (SEAM-07 §3.9.1); the longest is [`BUCKET_NAME_MAX`].
pub const BUCKET_NAME_MIN: usize = 3;

/// `ListBuckets` (C2 method 11): the namespace's buckets for a ListBuckets request; nv-stx-lb filters them per bucket.
/// Like `ListObjects`, the adapter derives the scope from the verified context, with no capability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListBuckets {
    pub ctx: LbVerifiedContext,
}

impl ListBuckets {
    /// The fixed shape: the context alone, whose fields the strict wire conversion already holds to their types (the
    /// same check `ListObjects` makes of its context); nothing else can be out of shape.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        Ok(())
    }
}

/// One listed bucket: the BucketRecord `0x03` fields a ListBuckets entry renders.
#[derive(Clone, Eq, PartialEq)]
pub struct ListedBucket {
    pub bucket: BucketId,
    /// 3..=63 bytes under the SEAM-07 §3.9.1 bucket-name rule.
    pub name: Vec<u8>,
    pub owner: PrincipalId,
    /// The bucket's `BucketPolicy(id)` guard generation read in the answer's snapshot (stripe 0, equal to
    /// BucketRecord `bucket_policy_generation`): the fence on `owner` the lb's owner-only evaluator needs. Never 0.
    pub policy_generation: NonZeroU64,
    /// Nanoseconds since the Unix epoch, never negative.
    pub created_at_ns: i64,
}

impl core::fmt::Debug for ListedBucket {
    // SEAM-02 INV-DM-34: a bucket name is customer data; only its length is rendered
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ListedBucket")
            .field("bucket", &self.bucket)
            .field("name_len", &self.name.len())
            .field("owner", &self.owner)
            .field("policy_generation", &self.policy_generation)
            .field("created_at_ns", &self.created_at_ns)
            .finish()
    }
}

/// The most uploads or parts one multipart listing page holds (SEAM-07: `max-uploads` and `max-parts` clamp to 1,000).
pub const MULTIPART_PAGE_MAX: u16 = 1_000;

/// `ListUploads` (C2 method 12; pilot multipart listing): the bucket's in-progress (`Initiated`) uploads, ordered by
/// key, then by upload ID bytes. Served by the adapter from the verified context with no capability, as
/// `ListObjects` is (SEAM-14 OD-AUZ-33 (a)); nv-stx-lb has authorized `s3:ListBucketMultipartUploads` on the bucket.
/// An empty `prefix` or `key_marker` means "not given". The page starts after the markers, as S3's do: keys above
/// `key_marker`, plus, with `upload_id_marker`, the uploads of `key_marker` itself whose ID is above it. No delimiter.
#[derive(Clone, Eq, PartialEq)]
pub struct ListUploads {
    pub ctx: LbVerifiedContext,
    pub bucket: BucketId,
    pub prefix: Vec<u8>,
    /// 0..=1,000 (0 is an empty, non-truncated page).
    pub max_uploads: u16,
    /// 0..=1,024 bytes of UTF-8; empty is "not given".
    pub key_marker: Vec<u8>,
    /// Only with a non-empty `key_marker` (S3 ignores it alone; CP-021 drops it).
    pub upload_id_marker: Option<UploadId>,
}

impl core::fmt::Debug for ListUploads {
    // SEAM-02 INV-DM-34: a prefix or marker is customer data; only its length is rendered
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ListUploads")
            .field("ctx", &self.ctx)
            .field("bucket", &self.bucket)
            .field("prefix_len", &self.prefix.len())
            .field("max_uploads", &self.max_uploads)
            .field("key_marker_len", &self.key_marker.len())
            .field("upload_id_marker", &self.upload_id_marker)
            .finish()
    }
}

/// The SEAM-07 §3.9.1 bucket-name rule (the rule CP-021 applies to a request's bucket): 3..=63 bytes of lowercase
/// `a-z`, `0-9`, `.` and `-`, the first and last alphanumeric.
pub fn bucket_name_ok(b: &[u8]) -> bool {
    let inner = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-';
    let edge = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    (BUCKET_NAME_MIN..=BUCKET_NAME_MAX).contains(&b.len())
        && b.iter().all(inner)
        && edge(b.first())
        && edge(b.last())
}

/// The `ListBuckets` answer: every bucket of the namespace, in name order.
#[derive(Clone, Eq, PartialEq)]
pub struct ListBucketsAnswer {
    pub buckets: Vec<ListedBucket>,
}

impl core::fmt::Debug for ListBucketsAnswer {
    // SEAM-02 INV-DM-34: names are customer data; only the count is rendered
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ListBucketsAnswer")
            .field("buckets", &self.buckets.len())
            .finish()
    }
}

impl ListBucketsAnswer {
    /// The fixed shape: at most 256 buckets, each name valid under the bucket-name rule, names strictly ascending by
    /// bytes (so unique), and no negative creation time. The IDs are non-zero by type.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP: &str = "ListBucketsAnswer";
        // SEAM-03 INV-MD-34: fixed shape, refused before anything is rendered
        if self.buckets.len() > LIST_BUCKETS_MAX {
            return Err(ShapeReject::shape(OP, "more than 256 buckets"));
        }
        if self.buckets.iter().any(|b| !bucket_name_ok(&b.name)) {
            return Err(ShapeReject::shape(
                OP,
                "a bucket name outside the bucket-name rule",
            ));
        }
        if self.buckets.iter().any(|b| b.created_at_ns < 0) {
            return Err(ShapeReject::shape(OP, "a negative created_at_ns"));
        }
        if self
            .buckets
            .windows(2)
            .any(|w| matches!(w, [a, b] if a.name >= b.name))
        {
            return Err(ShapeReject::shape(
                OP,
                "bucket names not strictly ascending",
            ));
        }
        Ok(())
    }
}

impl ListUploads {
    /// The fixed shape: a prefix and a key marker of at most 1,024 bytes of UTF-8 each, an upload-ID marker only with a
    /// key marker, at most 1,000 uploads.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP: &str = "ListUploads";
        if !list_name(&self.prefix) {
            return Err(ShapeReject::shape(
                OP,
                "prefix is not 0..=1024 bytes of UTF-8",
            ));
        }
        if !list_name(&self.key_marker) {
            return Err(ShapeReject::shape(
                OP,
                "key_marker is not 0..=1024 bytes of UTF-8",
            ));
        }
        if self.upload_id_marker.is_some() && self.key_marker.is_empty() {
            return Err(ShapeReject::shape(
                OP,
                "upload_id_marker without key_marker",
            ));
        }
        if self.max_uploads > MULTIPART_PAGE_MAX {
            return Err(ShapeReject::shape(OP, "max_uploads above 1,000"));
        }
        Ok(())
    }

    /// Whether `(key, upload)` lies after this request's markers (every upload does when no marker is given).
    #[must_use]
    pub fn after_markers(&self, key: &[u8], upload: &UploadId) -> bool {
        after_upload_markers(
            &self.key_marker,
            self.upload_id_marker.as_ref(),
            key,
            upload,
        )
    }
}

/// S3's ListMultipartUploads marker rule: with no `key_marker` every upload; else keys above it, plus, with
/// `upload_id_marker`, the uploads of `key_marker` itself whose ID bytes are above it.
#[must_use]
pub fn after_upload_markers(
    key_marker: &[u8],
    upload_id_marker: Option<&UploadId>,
    key: &[u8],
    upload: &UploadId,
) -> bool {
    if key_marker.is_empty() {
        return true;
    }
    match key.cmp(key_marker) {
        core::cmp::Ordering::Greater => true,
        core::cmp::Ordering::Less => false,
        core::cmp::Ordering::Equal => {
            upload_id_marker.is_some_and(|m| upload.as_bytes() > m.as_bytes())
        }
    }
}

/// One in-progress upload.
#[derive(Clone, Eq, PartialEq)]
pub struct UploadEntry {
    /// The exact object key, 1..=1,024 bytes of UTF-8.
    pub key: Vec<u8>,
    pub upload: UploadId,
    /// Milliseconds since the Unix epoch.
    pub initiated_ms: u64,
}

impl core::fmt::Debug for UploadEntry {
    // SEAM-02 INV-DM-34: the object key is never rendered; only its length
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UploadEntry")
            .field("key_len", &self.key.len())
            .field("upload", &self.upload)
            .field("initiated_ms", &self.initiated_ms)
            .finish()
    }
}

/// The `ListUploads` answer: one page in strictly ascending (key, upload ID bytes) order. `is_truncated` says more
/// uploads follow the page; the next page starts after its last upload (S3's `NextKeyMarker`/`NextUploadIdMarker`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListUploadsAnswer {
    pub uploads: Vec<UploadEntry>,
    pub is_truncated: bool,
}

impl ListUploadsAnswer {
    /// The fixed shape: at most 1,000 uploads in strictly ascending (key, upload ID) order, every key 1..=1,024 bytes
    /// of UTF-8, and a truncated page never empty (it would name no next marker).
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP_ORDER: &str = "ListUploadsAnswer";
        if self.is_truncated && self.uploads.is_empty() {
            return Err(ShapeReject::shape(OP_ORDER, "a truncated page is empty"));
        }
        if self.uploads.windows(2).any(|w| match w {
            [a, b] => (&a.key, a.upload.as_bytes()) >= (&b.key, b.upload.as_bytes()),
            _ => false,
        }) {
            return Err(ShapeReject::shape(
                OP_ORDER,
                "uploads are not in strictly ascending (key, upload) order",
            ));
        }
        self.check_entries()
    }

    fn check_entries(&self) -> Result<(), ShapeReject> {
        const OP: &str = "ListUploadsAnswer";
        if self.uploads.len() > usize::from(MULTIPART_PAGE_MAX) {
            return Err(ShapeReject::shape(OP, "more than 1,000 uploads"));
        }
        if self
            .uploads
            .iter()
            .any(|u| u.key.is_empty() || !list_name(&u.key))
        {
            return Err(ShapeReject::shape(
                OP,
                "upload key outside 1..=1024 bytes of UTF-8",
            ));
        }
        Ok(())
    }
}

/// `ListParts` (C2 method 13; pilot multipart listing): the staged parts of one `Initiated` upload of `key`, in part
/// order after `part_number_marker`. An upload that is absent, of another key or not `Initiated` is
/// `ERR_CONCEALED_NOT_FOUND` (NoSuchUpload). nv-stx-lb has authorized `s3:ListMultipartUploadParts` on the object.
#[derive(Clone, Eq, PartialEq)]
pub struct ListParts {
    pub ctx: LbVerifiedContext,
    pub bucket: BucketId,
    pub key: Vec<u8>,
    pub upload: UploadId,
    /// 0..=10,000: parts after this number (0: from the first).
    pub part_number_marker: u16,
    /// 0..=1,000 (0 is an empty, non-truncated page).
    pub max_parts: u16,
}

impl core::fmt::Debug for ListParts {
    // SEAM-02 INV-DM-34: the object key is never rendered; only its length
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ListParts")
            .field("ctx", &self.ctx)
            .field("bucket", &self.bucket)
            .field("key_len", &self.key.len())
            .field("upload", &self.upload)
            .field("part_number_marker", &self.part_number_marker)
            .field("max_parts", &self.max_parts)
            .finish()
    }
}

impl ListParts {
    /// The fixed shape: a key of 1..=1,024 bytes of UTF-8, a marker of at most 10,000, at most 1,000 parts.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP: &str = "ListParts";
        if self.key.is_empty() || !list_name(&self.key) {
            return Err(ShapeReject::shape(OP, "key is not 1..=1024 bytes of UTF-8"));
        }
        if self.part_number_marker > crate::records::multipart::MAX_PART_NUMBER {
            return Err(ShapeReject::shape(OP, "part_number_marker above 10,000"));
        }
        if self.max_parts > MULTIPART_PAGE_MAX {
            return Err(ShapeReject::shape(OP, "max_parts above 1,000"));
        }
        Ok(())
    }
}

/// One staged part.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PartEntry {
    /// SEAM-02 `PartNumber`, 1..=10,000.
    pub part_number: u16,
    pub size: u64,
    /// The part's ETag as stored (at most 64 bytes).
    pub etag: Vec<u8>,
    /// Milliseconds since the Unix epoch.
    pub last_modified_ms: u64,
}

/// The `ListParts` answer: one page in part order. `next_part_number_marker` is the last listed part's number when
/// `is_truncated`, else 0. `initiator` is the principal that created the upload, read from its record in the same
/// snapshot (the record's `initiator`, or its `owner_principal` when that is empty): wire field 4, a 16-byte non-zero
/// id, required (S3 `ListPartsResult.Initiator`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListPartsAnswer {
    pub initiator: PrincipalId,
    pub parts: Vec<PartEntry>,
    pub is_truncated: bool,
    pub next_part_number_marker: u16,
}

impl ListPartsAnswer {
    /// The fixed shape: at most 1,000 parts in strictly ascending part numbers 1..=10,000, bounded ETags, and a
    /// marker equal to the last part's number exactly when truncated.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP: &str = "ListPartsAnswer";
        if self.parts.len() > usize::from(MULTIPART_PAGE_MAX) {
            return Err(ShapeReject::shape(OP, "more than 1,000 parts"));
        }
        let mut prev = 0u16;
        for p in &self.parts {
            if p.part_number <= prev
                || p.part_number > crate::records::multipart::MAX_PART_NUMBER
                || p.etag.len() > LIST_ETAG_MAX
            {
                return Err(ShapeReject::shape(
                    OP,
                    "part numbers not ascending in 1..=10,000, or an etag above its bound",
                ));
            }
            prev = p.part_number;
        }
        let marker_ok = if self.is_truncated {
            self.parts.last().map(|p| p.part_number) == Some(self.next_part_number_marker)
        } else {
            self.next_part_number_marker == 0
        };
        if !marker_ok {
            return Err(ShapeReject::shape(
                OP,
                "next_part_number_marker is the last part's number exactly when truncated",
            ));
        }
        Ok(())
    }
}

/// `LookupLimits` (C2): effective rate and concurrency terms for scopes inside the context's namespace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LookupLimits {
    pub ctx: LbVerifiedContext,
    pub scopes: Vec<QuotaScopeRef>,
}

impl LookupLimits {
    /// (SEAM-21 slice 1) The fixed shape: exactly [`LOOKUP_LIMITS_SCOPES`] scope, so the answer's one generation is
    /// that scope's.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        if self.scopes.len() != LOOKUP_LIMITS_SCOPES {
            return Err(ShapeReject::shape("LookupLimits", "not exactly one scope"));
        }
        Ok(())
    }
}

/// Largest [`LayoutTag`], in bytes.
pub const LAYOUT_TAG_MAX: usize = 64;

/// The opaque codec/EC summary of a page (§3.16, 0.5): 1..=64 bytes, byte 0 the layout version 1..=255. It carries no
/// locator, key, path or authority (MVP §6 L487); nv-stx-lb never branches on it and only passes it back.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LayoutTag(Vec<u8>);

impl LayoutTag {
    /// A tag from its bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, ShapeReject> {
        const OP: &str = "LayoutTag";
        match bytes.first() {
            None => Err(ShapeReject::shape(OP, "empty")),
            Some(0) => Err(ShapeReject::shape(OP, "layout version 0")),
            Some(_) if bytes.len() > LAYOUT_TAG_MAX => {
                Err(ShapeReject::shape(OP, "above 64 bytes"))
            }
            Some(_) => Ok(Self(bytes)),
        }
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// One page of a read plan (§3.16).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PageSummary {
    pub page: u32,
    pub logical_start: u64,
    pub logical_len: u64,
    /// At most 4 useful holders.
    pub candidates: Vec<CandidateHolder>,
    pub layout: LayoutTag,
}

impl PageSummary {
    /// The §3.16 shape: at most 4 candidates.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        if self.candidates.len() > CANDIDATES_MAX {
            return Err(ShapeReject::shape("ResolveRead", "more than 4 candidates"));
        }
        Ok(())
    }
}

/// Largest `LbReadPlan.confidence`.
pub const CONFIDENCE_MAX: u8 = 100;

/// Largest `LbReadPlan.content_type`, in bytes (§3.6.11 R3, as stored).
pub const CONTENT_TYPE_MAX: usize = crate::records::publication::MAX_CONTENT_TYPE_LEN;
/// Largest `LbReadPlan.user_metadata`, names plus values, in bytes (§3.6.11 R3, as stored).
pub const USER_METADATA_MAX: usize = crate::records::publication::MAX_USER_METADATA;
/// Largest user-metadata name, in bytes; a name is never empty (§3.6.11 R3, 0.22), so there are at most 2,048
/// entries.
pub const USER_METADATA_NAME_MAX: usize = crate::records::publication::MAX_USER_METADATA_NAME;

/// One user-metadata entry of an `LbReadPlan`, as stored in the ObjectVersion (§3.6.11, `MetadataEntry`). Customer
/// data: `Debug` shows only the two lengths.
#[derive(Clone, Eq, PartialEq)]
pub struct UserMetadataEntry {
    /// 1..=2,048 bytes.
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

impl core::fmt::Debug for UserMetadataEntry {
    // SEAM-03 INV-MD-34: user metadata is customer data and is never rendered; only its lengths
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UserMetadataEntry")
            .field("name_len", &self.name.len())
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// The answer to `ResolveRead` and `PageWindow` (§3.16).
#[derive(Clone, Eq, PartialEq)]
pub struct LbReadPlan {
    /// Sealed; binds (tenant, namespace, bucket, exact key, generation, range).
    pub plan: ReadPlanToken,
    pub generation: InternalGenerationId,
    pub version_seq: VersionSeq,
    pub kind: VersionKind,
    pub logical_length: u64,
    pub etag: Vec<u8>,
    /// From the version release row (§3.6.7) at the version's snapshot.
    pub release_state: ReleaseState,
    pub pages: Vec<PageSummary>,
    pub placement_generation: u64,
    /// Validity relative to the response; never an absolute time.
    pub ttl_ms: u32,
    /// 0..=100.
    pub confidence: u8,
    /// The S3 `versionId` (SEAM-02 §3.4). `None` is the null version; `Some(PublicVersionId::Null)` is refused, so
    /// the null version has one spelling.
    pub public_version: Option<PublicVersionId>,
    /// The version's commit time in milliseconds since the Unix epoch, ≥ 1 (S3 `Last-Modified`).
    pub last_modified_ms: NonZeroU64,
    /// 0..=1,024 bytes as stored; empty is absent.
    pub content_type: Vec<u8>,
    /// As stored, in the stored order: every name 1..=2,048 bytes, names plus values ≤ 2,048 bytes.
    pub user_metadata: Vec<UserMetadataEntry>,
    /// The version's ObjectTags `0x15` set (S4.6, field 16), as stored: empty for none, else 1..=10 tags ascending by key
    /// ([`crate::records::object_tags::tag_set_rule`]).
    pub tags: Vec<TagEntry>,
    /// S3.5 slice 3a (field 17): ObjectVersion field 24, the `DerivedArtifactId` of a derived output's lineage row;
    /// `None` for an ordinary version and always for a delete marker. A reader never serves a version with `Some`
    /// (GET, HEAD, COPY source) until its lineage check passes (SEAM-16 INV-EXT-27); a DELETE is not a read.
    pub lineage_ref: Option<DerivedArtifactId>,
    /// S3.5 slice 3b-i (field 18): the sources of the DerivedArtifact `0x17` row `lineage_ref` names, as CP-019 found
    /// them in this plan's snapshot (each existing and Released), at most [`LINEAGE_SOURCES_MAX`]; empty for an ordinary
    /// version. Never present without `lineage_ref`. A plan with `lineage_ref` and no sources comes from a CP-019 before
    /// the field, and the lb refuses it (fail closed).
    pub lineage_sources: Vec<LineageSource>,
}

/// SEAM-16 §3.17: a lineage names at most 64 sources (the DerivedArtifact row's own bound).
pub const LINEAGE_SOURCES_MAX: usize = crate::records::derived_artifact::MAX_SOURCES;

/// (S3.5 slice 3b-i; SEAM-03 owner's condition 3) The largest encoded `LbReadPlan` an adapter answers: SEAM-08's META-1
/// carriage bound `nv_stx_rpc::meta::MAX_LB_READ_PLAN` (126 KiB), restated here because this crate has no nv-stx-rpc
/// edge (SEAM-01 §3.3); nv-stx-lb, which links both, asserts the two are equal. A plan encoded past it is refused, never
/// truncated (CT-MD-65 shows the largest valid plan, 103,655 bytes, fits).
pub const LB_READ_PLAN_ENCODED_MAX: usize = 126 * 1_024;

/// One source of a derived version (`LbReadPlan` field 18): an exact version of an object in the plan's own namespace
/// (SEAM-16 INV-EXT-28: the row names no namespace). Customer data: `Debug` shows the bucket ID and lengths only.
#[derive(Clone, Eq, PartialEq)]
pub struct LineageSource {
    /// The source's bucket, a bucket of the plan's namespace.
    pub bucket: BucketId,
    /// That bucket's name in the plan's snapshot (the SEAM-07 §3.9.1 rule), so the lb can read its policy state as a
    /// direct GetObject of the source does (`ReadPolicyState` names a bucket by name).
    pub bucket_name: Vec<u8>,
    /// The exact object key (SEAM-02 `ObjectKey`, 1..=1,024 bytes of UTF-8).
    pub key: Vec<u8>,
    /// The source's public version ID (SEAM-02 external form, never the internal generation); `None` when the source
    /// is its key's current version, so the lb evaluates `s3:GetObject`, else `s3:GetObjectVersion`.
    pub version_id: Option<PublicVersionId>,
    /// (S4.7 task 3, the lineage pin, wire field 5; graded MAJOR by the XO) The exact version the DerivedArtifact row
    /// names, as CP-019 found it Released in the plan's snapshot: always present, 16 bytes non-zero. lb-only and never
    /// rendered (`Debug` omits it). A source policy read that resolved `CREATOR OWNER` on a head-selected version
    /// (`PolicyStateAnswer` field 13) must name this generation, or the lb refuses `MD_SELECTION_MOVED`: the owner
    /// compared is then the owner of the bytes the derived output came from, never a later overwrite's.
    pub generation: InternalGenerationId,
}

impl core::fmt::Debug for LineageSource {
    // SEAM-03 INV-MD-34: a bucket name and an object key are customer data; only their lengths are rendered
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LineageSource")
            .field("bucket", &self.bucket)
            .field("bucket_name_len", &self.bucket_name.len())
            .field("key_len", &self.key.len())
            .field("versioned", &self.version_id.is_some())
            .finish()
    }
}

impl LineageSource {
    /// The shape: a bucket name under the SEAM-07 §3.9.1 rule and a SEAM-02 `ObjectKey`.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP: &str = "ResolveRead";
        if !bucket_name_ok(&self.bucket_name) {
            return Err(ShapeReject::shape(OP, "a lineage source's bucket name"));
        }
        if nv_stx_types::name::ObjectKey::from_wire_bytes(&self.key).is_err() {
            return Err(ShapeReject::shape(OP, "a lineage source's key"));
        }
        Ok(())
    }
}

/// One S3 tag of an `LbReadPlan` (field 16). Customer data: `Debug` shows only the two lengths.
#[derive(Clone, Eq, PartialEq)]
pub struct TagEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

impl core::fmt::Debug for TagEntry {
    // SEAM-03 INV-MD-34: a tag is customer data and is never rendered; only its lengths
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TagEntry")
            .field("key_len", &self.key.len())
            .field("value_len", &self.value.len())
            .finish()
    }
}

impl core::fmt::Debug for LbReadPlan {
    // SEAM-03 INV-MD-34: the content type and the user metadata are customer data and are never rendered; only
    // their lengths
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LbReadPlan")
            .field("plan", &self.plan)
            .field("generation", &self.generation)
            .field("version_seq", &self.version_seq)
            .field("kind", &self.kind)
            .field("logical_length", &self.logical_length)
            .field("etag_len", &self.etag.len())
            .field("release_state", &self.release_state)
            .field("pages", &self.pages)
            .field("placement_generation", &self.placement_generation)
            .field("ttl_ms", &self.ttl_ms)
            .field("confidence", &self.confidence)
            .field("public_version", &self.public_version)
            .field("last_modified_ms", &self.last_modified_ms)
            .field("content_type_len", &self.content_type.len())
            .field("user_metadata", &self.user_metadata)
            .field("tags", &self.tags)
            .field("lineage_ref", &self.lineage_ref)
            .field("lineage_sources", &self.lineage_sources)
            .finish()
    }
}

impl LbReadPlan {
    /// The §3.16 shape:
    /// - confidence ≤ 100, at most `window_pages` summaries, each with at most 4 candidates;
    /// - an `Object` carries a token of 1..=`READ_PLAN_TOKEN_MAX` bytes;
    /// - a `DeleteMarker` carries no token, no pages, no length, no etag, no content type and no user metadata (it
    ///   keeps `public_version` and `last_modified_ms`); the LB never dispatches a read for it;
    /// - `public_version` is never an explicit `Null`;
    /// - `content_type` ≤ 1,024 bytes and the user metadata within §3.6.11 R3.
    pub fn check_shape(&self, window_pages: u16) -> Result<(), ShapeReject> {
        const OP: &str = "ResolveRead";
        if self.confidence > CONFIDENCE_MAX {
            return Err(ShapeReject::shape(OP, "confidence above 100"));
        }
        if self.pages.len() > usize::from(window_pages) {
            return Err(ShapeReject::shape(OP, "more pages than the window"));
        }
        if self.plan.0.len() > READ_PLAN_TOKEN_MAX {
            return Err(ShapeReject::shape(
                OP,
                "plan token above the envelope bound",
            ));
        }
        // SEAM-03 INV-MD-34: D-open-1, the token is present exactly for an object; a delete marker is answered
        // without one and carries none of an object's content fields (M13)
        match self.kind {
            VersionKind::Object => {
                if self.plan.0.is_empty() {
                    return Err(ShapeReject::shape(OP, "an object without a plan token"));
                }
            }
            VersionKind::DeleteMarker => {
                if !self.plan.0.is_empty() {
                    return Err(ShapeReject::shape(OP, "a delete marker with a plan token"));
                }
                if !self.pages.is_empty() {
                    return Err(ShapeReject::shape(OP, "a delete marker with pages"));
                }
                if self.logical_length != 0 {
                    return Err(ShapeReject::shape(OP, "a delete marker with a length"));
                }
                if !self.etag.is_empty() {
                    return Err(ShapeReject::shape(OP, "a delete marker with an etag"));
                }
                if !self.content_type.is_empty() {
                    return Err(ShapeReject::shape(
                        OP,
                        "a delete marker with a content type",
                    ));
                }
                if !self.user_metadata.is_empty() {
                    return Err(ShapeReject::shape(OP, "a delete marker with user metadata"));
                }
                if !self.tags.is_empty() {
                    return Err(ShapeReject::shape(OP, "a delete marker with tags"));
                }
                // SEAM-03 INV-MD-38: S3.5 slice 3a, only an object has a lineage link (ObjectVersion's own rule)
                if self.lineage_ref.is_some() {
                    return Err(ShapeReject::shape(OP, "a delete marker with lineage_ref"));
                }
            }
        }
        // SEAM-02 INV-DM-42: one encoding per value; the null version is the absent field, never an explicit Null
        if self.public_version == Some(PublicVersionId::Null) {
            return Err(ShapeReject::shape(OP, "public_version is an explicit Null"));
        }
        if self.content_type.len() > CONTENT_TYPE_MAX {
            return Err(ShapeReject::shape(OP, "content_type above 1,024 bytes"));
        }
        crate::records::publication::user_metadata_rule(
            self.user_metadata
                .iter()
                .map(|e| (e.name.as_slice(), e.value.as_slice())),
        )
        .map_err(|why| ShapeReject::shape(OP, why))?;
        // SEAM-07 INV-S3-11: a tag set is empty or within S3's bounds, as the ObjectTags body stores it
        if !self.tags.is_empty() {
            crate::records::object_tags::tag_set_rule(
                self.tags
                    .iter()
                    .map(|t| (t.key.as_slice(), t.value.as_slice())),
            )
            .map_err(|why| ShapeReject::shape(OP, why))?;
        }
        // SEAM-16 INV-EXT-27: S3.5 slice 3b-i, sources only with the lineage link they belong to (so never on a delete
        // marker), and at most the row's 64. The link without sources is a valid plan of an older CP-019, which the lb
        // refuses as it reads it (fail closed), so it is not refused here
        if !self.lineage_sources.is_empty() && self.lineage_ref.is_none() {
            return Err(ShapeReject::shape(
                OP,
                "lineage sources without lineage_ref",
            ));
        }
        if self.lineage_sources.len() > LINEAGE_SOURCES_MAX {
            return Err(ShapeReject::shape(OP, "more than 64 lineage sources"));
        }
        self.lineage_sources
            .iter()
            .try_for_each(LineageSource::check_shape)?;
        self.pages.iter().try_for_each(PageSummary::check_shape)
    }
}

/// The proto3 code of a `ReleaseState` in the `0x81` release row (§3.6.7, 0.5): 1..6 in SEAM-16 order.
pub fn release_state_code(s: ReleaseState) -> u32 {
    match s {
        ReleaseState::Released => 1,
        ReleaseState::Pending => 2,
        ReleaseState::Denied => 3,
        ReleaseState::Indeterminate => 4,
        ReleaseState::Error => 5,
        ReleaseState::Expired => 6,
    }
}

/// The `ReleaseState` of a proto3 code read from the `0x81` release row.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for 0 (`RELEASE_STATE_UNSPECIFIED`) or any value above 6; never read as a default.
pub fn release_state_from_code(c: u32) -> Result<ReleaseState, MdCodecError> {
    // SEAM-03 INV-MD-38: a missing or unknown value is rejected, never read as a default state
    match c {
        1 => Ok(ReleaseState::Released),
        2 => Ok(ReleaseState::Pending),
        3 => Ok(ReleaseState::Denied),
        4 => Ok(ReleaseState::Indeterminate),
        5 => Ok(ReleaseState::Error),
        6 => Ok(ReleaseState::Expired),
        _ => Err(MdCodecError::ValueMalformed(
            "release_state unspecified or unknown",
        )),
    }
}

/// §3.16 `ReadPolicyState.guard_keys`: at most 32 SEAM-14 guard keys.
pub const POLICY_GUARD_KEYS_MAX: usize = 32;
/// §3.16 `ReadPolicyState.bucket`: a bucket name of at most 63 bytes.
pub const BUCKET_NAME_MAX: usize = 63;

/// Whether the data plane may read a guard kind (SEAM-02 §3.13b codes `0x0001`-`0x0006`). Data-plane guards are
/// namespace-local; principal and tenant state reach a namespace only through `PrincipalMirror` and `TenantMirror`.
/// The administrative kinds `Principal`, `Tenant` and `System` (`0x0008`-`0x000A`) are outside the namespace, and
/// `SystemMirror` (`0x0007`) has no v1 emitter (owner ruling, lane nv-stx, 2 November 2026).
fn is_readable_kind(k: &PolicyGuardKey) -> bool {
    match k {
        PolicyGuardKey::NsPolicy { .. }
        | PolicyGuardKey::BucketPolicy { .. }
        | PolicyGuardKey::Folder { .. }
        | PolicyGuardKey::Credential { .. }
        | PolicyGuardKey::PrincipalMirror { .. }
        | PolicyGuardKey::TenantMirror => true,
        PolicyGuardKey::SystemMirror
        | PolicyGuardKey::Principal { .. }
        | PolicyGuardKey::Tenant { .. }
        | PolicyGuardKey::System => false,
    }
}

/// `ReadPolicyState` (C2 method 8): a fixed-shape point read of guard values and bucket context for the LB's CP-018
/// evaluation (OD-MD-23; SEAM-14 §3.8). No ranges, no filters, no other families.
#[derive(Clone, Eq, PartialEq)]
pub struct ReadPolicyState {
    /// The namespace endpoint (SEAM-02 0x0015), never a listener.
    pub endpoint: EndpointId,
    pub endpoint_generation: EndpointGeneration,
    /// From the verified SigningKeyGrant (SEAM-07 §3.6.4).
    pub credential: CredentialRef,
    /// SEAM-14 §3.12 kinds inside the endpoint's namespace, at most 32.
    pub guard_keys: Vec<PolicyGuardKey>,
    /// The bucket name from the request, at most 63 bytes; its name rules are SEAM-02's `BucketName`.
    pub bucket: Option<Vec<u8>>,
    /// (S4.7, wire fields 6 and 7) One object key's candidate ancestors under `bucket` ([`FolderChain::of`]), at most
    /// [`FOLDER_PREFIXES_MAX`]; empty for every request but a read #2 under the folder layer (a GetObject's,
    /// HeadObject's or copy source's). (S4.7 folder ACL slice C, wire field 9 `container`) Or a listed prefix's own
    /// container chain ([`FolderChain::container_of`]: the prefix itself included), for a delimiter listing, which
    /// reads no owner and no version.
    pub folder_chain: FolderChain,
    /// (S4.7 task 3, wire field 8) The read's explicit `versionId` (`Null` or `Versioned`); `None`: the current
    /// version. Only beside a non-empty `folder_chain`: it names the version whose owner the answer's
    /// `caller_is_owner` compares with the caller.
    pub version_id: Option<PublicVersionId>,
}

impl core::fmt::Debug for ReadPolicyState {
    // SEAM-18 INV-TEL-10: a bucket name and a folder prefix are customer data; only their lengths are rendered
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReadPolicyState")
            .field("endpoint", &self.endpoint)
            .field("endpoint_generation", &self.endpoint_generation)
            .field("credential", &self.credential)
            .field("guard_keys", &self.guard_keys)
            .field("bucket_len", &self.bucket.as_ref().map(Vec::len))
            .field("folder_chain", &self.folder_chain)
            .field("version_id", &self.version_id.is_some())
            .finish()
    }
}

impl ReadPolicyState {
    /// The §3.16 shape: at most 32 guard keys, every one a readable namespace kind, and a bucket name of at most 63
    /// bytes.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        const OP: &str = "ReadPolicyState";
        // SEAM-03 INV-MD-34: a fixed-shape point read, never a query; the bound holds before any read
        if self.guard_keys.len() > POLICY_GUARD_KEYS_MAX {
            return Err(ShapeReject::shape(OP, "more than 32 guard keys"));
        }
        // SEAM-03 INV-MD-04: every key is read inside the endpoint's namespace; an administrative-domain key would
        // take the read outside that one scope, and SystemMirror has no v1 emitter
        if !self.guard_keys.iter().all(is_readable_kind) {
            return Err(ShapeReject::shape(OP, "a guard kind outside 0x0001-0x0006"));
        }
        if self
            .bucket
            .as_ref()
            .is_some_and(|b| b.len() > BUCKET_NAME_MAX)
        {
            return Err(ShapeReject::shape(OP, "bucket name above 63 bytes"));
        }
        // SEAM-03 INV-MD-04: (S4.7) folder prefixes are read under the named bucket only, inside the endpoint's
        // namespace; a chain without a bucket would name no folder. The chain's own rules hold by construction
        // (`FolderChain::from_wire`)
        if !self.folder_chain.is_empty() && self.bucket.is_none() {
            return Err(ShapeReject::shape(OP, "folder prefixes without a bucket"));
        }
        // SEAM-03 INV-MD-34: (S4.7 task 3) a version names the object whose owner is read beside a folder; with no
        // folder prefix nothing would read it, so a version alone is malformed, never ignored
        if self.version_id.is_some() && self.folder_chain.is_empty() {
            return Err(ShapeReject::shape(
                OP,
                "a version_id without folder prefixes",
            ));
        }
        // SEAM-03 INV-MD-34: (S4.7 folder ACL slice C, the SEAM-03 owner's ruling) a container ask reads no owner and
        // no version, so naming one is malformed (MD_KEY_MALFORMED), never ignored
        if self.folder_chain.is_container() && self.version_id.is_some() {
            return Err(ShapeReject::key(OP, "a container ask with a version_id"));
        }
        Ok(())
    }
}

/// What one guard read found (owner ruling, lane nv-stx, 2 November 2026): the record's generation, which is
/// non-zero by type, or an explicit `Absent` when the requested key has no record. Absence is never omitted and never
/// written as generation 0. It is never a `PolicyGuardSet` pair: under SEAM-14 OD-AUZ-28 (b) no guard is bound absent
/// (SEAM-03 0.8 §3.8). Only a `Folder` key may be `Absent` ("no record at that prefix", discovery only); every other
/// kind exists by construction, so [`PolicyStateAnswer::check_against`] refuses `Absent` for it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardRead {
    Present(NonZeroU64),
    Absent,
}

impl GuardRead {
    /// A present record's generation as read.
    ///
    /// # Errors
    /// A `ShapeReject` for generation 0, which no DM generation takes (SEAM-02 INV-DM-22).
    pub fn present(generation: u64) -> Result<Self, ShapeReject> {
        // SEAM-02 INV-DM-22: generations start at 1; a 0 is never read as "absent" or as a value
        NonZeroU64::new(generation)
            .map(Self::Present)
            .ok_or(ShapeReject::shape("ReadPolicyState", "guard generation 0"))
    }
}

/// §3.16 / R15 (0.16): a bucket policy document is at most 20,480 bytes (SEAM-14 §3.13).
pub const BUCKET_POLICY_DOCUMENT_MAX: usize = 20_480;

/// The bucket policy content of an answered bucket (§3.16, SEAM-03 0.16; D13): the bucket's BucketPolicy guard at
/// the read timestamp (nv-stx-lb's cache key) and the PolicyDocument `0x06` bytes, or `None` when that bucket has no
/// policy record. `Debug` shows the document's length only: it is never logged or rendered (owner ruling C3).
#[derive(Clone, Eq, PartialEq)]
pub struct BucketPolicyState {
    pub generation: NonZeroU64,
    pub document: Option<Vec<u8>>,
}

impl core::fmt::Debug for BucketPolicyState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BucketPolicyState")
            .field("generation", &self.generation)
            .field("document_len", &self.document.as_ref().map(Vec::len))
            .finish()
    }
}

/// Whether the namespace requires read-access audit (SEAM-03 0.25 §3.16 field 8; SEAM-05 R3/R7). The policy's owner
/// is SEAM-18 OD-TEL-05. There is deliberately no "unspecified" variant: wire 0 is refused, never "not required".
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ReadAudit {
    /// Wire 1, `READ_AUDIT_NOT_REQUIRED`.
    NotRequired,
    /// Wire 2, `READ_AUDIT_REQUIRED`.
    Required,
}

impl ReadAudit {
    /// The wire code (`md-lb-adapter.v1.proto` enum `ReadAudit`).
    pub const fn code(self) -> i32 {
        match self {
            Self::NotRequired => 1,
            Self::Required => 2,
        }
    }

    /// The value of a wire code.
    ///
    /// # Errors
    /// A `ShapeReject` for 0 (`READ_AUDIT_UNSPECIFIED`) and every unlisted code.
    pub fn from_code(c: i32) -> Result<Self, ShapeReject> {
        // SEAM-03 INV-MD-38 OD-MD-36: 0 is unspecified and fails closed, never "not required"; unlisted codes are refused
        match c {
            1 => Ok(Self::NotRequired),
            2 => Ok(Self::Required),
            _ => Err(ShapeReject::shape(
                "ReadPolicyState",
                "read_audit unspecified or unknown",
            )),
        }
    }
}

/// The endpoint namespace's authority facts (SEAM-03 0.25 §3.16 "Namespace authority view", OD-MD-36): what
/// nv-stx-lb copies into every SEAM-08 `EnvelopeScope` and its `RequestContext`, plus the SEAM-14 evaluator selection
/// and the read-audit requirement. Every field is non-optional and every generation non-zero by type; the one rule the
/// types cannot hold is the trust class, which [`check_shape`](Self::check_shape) applies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamespaceAuthorityView {
    /// SEAM-02 `NamespaceProfileId` (0x000D).
    pub profile_id: NamespaceProfileId,
    pub profile_version: ProfileVersion,
    /// Only `TrustedInfrastructure` is answered (SEAM-02 INV-DM-11).
    pub trust_class: TrustClass,
    /// NsPolicy stripe 0 at the read timestamp; equals every `NsPolicy` stripe answered `Present`.
    pub policy_generation: PolicyGeneration,
    /// SEAM-06 §3.17 NamespaceFence `0x0F`'s epoch.
    pub namespace_epoch: NamespaceEpoch,
    /// 1..=65535 (SEAM-08 `EnvelopeScope.storage_format_version`).
    pub storage_format_version: NonZeroU16,
    /// SEAM-14 §3.11.1 rule 8's input; on the wire exactly its DM-CBE bytes (2 or 66).
    pub authz_selection: Selection<ProviderRef>,
    pub read_audit: ReadAudit,
    /// The namespace's ProviderProfile `0x09` generation for `ServiceRole::Storage` (role fixed by definition).
    pub storage_provider_profile_generation: ProviderProfileGeneration,
}

impl NamespaceAuthorityView {
    /// The rule the types do not hold: a baseline broker answers only `TrustedInfrastructure`.
    ///
    /// # Errors
    /// A `ShapeReject` for `ConfidentialNamespace`.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        // SEAM-03 INV-MD-34 OD-MD-36: a baseline broker rejects ConfidentialNamespace as an unsupported required
        // profile (MVP §4 L333; SEAM-02 INV-DM-11), so no answer ever carries it
        if self.trust_class != TrustClass::TrustedInfrastructure {
            return Err(ShapeReject::shape(
                "ReadPolicyState",
                "trust_class is not trusted-infrastructure",
            ));
        }
        Ok(())
    }
}

// (S1.23 P11) The three stand-in types below moved here from CP-019's `lb_adapter` (which re-exports them) so that the
// one catalog parser, `crate::catalog`, can build them without CP-019; their fields and rules are unchanged.

/// A principal's facts in one namespace (SEAM-03 0.32 §3.16 "The principal's facts"): what `LookupCredential` adds to
/// its answer after `derive`. All three come from one (namespace, principal) row of the endpoint's namespace mirror
/// (OD-MD-29 item (3) until the OD-MD-24 mirror body and SEAM-14's `0x42` NamespaceMembership exist), never from the
/// administrative `0x04` Principal record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrincipalFacts {
    /// SEAM-02 §3.6 `PrincipalKind`.
    pub kind: PrincipalKind,
    /// SEAM-02 §3.6 `PrincipalHome`. Passed through, except that `lookup_credential` answers a tenant home outside the
    /// endpoint's tenant as an unknown key (defence in depth); the kernel refuses one too (INV-DM-30).
    pub home: PrincipalHome,
    /// `Active` only when the principal and its membership in the namespace are both `Active`.
    pub membership: MembershipFact,
}

/// (SEAM-03 0.32, §12 D13) A principal's facts and the `PrincipalMirror(p)` generation that fences them, both read
/// from one namespace-mirror row at one read. `LookupCredential` answers the generation as `CredentialAnswer` field 10,
/// and nv-stx-lb binds exactly it as the decision's `PrincipalMirror(p)` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FencedFacts {
    pub facts: PrincipalFacts,
    /// The row's `PrincipalMirror(p)` generation (guard kind `0x0005`); ≥ 1 by type.
    pub mirror_generation: NonZeroU64,
}

/// The stand-in part of a [`NamespaceAuthorityView`] (SEAM-03 0.25, OD-MD-36): every field but `policy_generation`,
/// which `ReadPolicyState` always reads from NsPolicy stripe 0 at its snapshot. Static configuration, not a snapshot
/// read; it leaves field by field with the records OD-MD-36 names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespaceAuthorityStandIn {
    /// NamespaceDescriptor `0x30`/`0x01` once it has a body.
    pub profile_id: NamespaceProfileId,
    pub profile_version: ProfileVersion,
    /// Only `TrustedInfrastructure` is ever answered (the answer check refuses the other class).
    pub trust_class: TrustClass,
    /// NamespaceFence `0x0F` (SEAM-06 §3.17).
    pub namespace_epoch: NamespaceEpoch,
    /// A NamespaceDescriptor field once that body is registered.
    pub storage_format_version: NonZeroU16,
    /// The ProviderProfile `0x09` body.
    pub authz_selection: Selection<ProviderRef>,
    /// SEAM-18 OD-TEL-05's namespace audit policy.
    pub read_audit: ReadAudit,
    /// The `ServiceRole::Storage` ProviderProfile `0x09` generation.
    pub storage_provider_profile_generation: ProviderProfileGeneration,
}

impl NamespaceAuthorityStandIn {
    /// The stand-in for a namespace whose `NamespaceSecurityProfile` (SEAM-02 §3.9) is held in full: the profile
    /// triple comes from the profile itself, after the baseline admission, so the view the adapter answers can never
    /// carry a profile a baseline build refuses. The other fields are the records OD-MD-36 names, as before.
    ///
    /// # Errors
    /// The profile's `admit_baseline` refusal: `ProfileNotImplemented` for the confidential class (never defaulted
    /// to baseline), `UnknownProfile`, `UnknownRequiredCapability`, `UnsupportedSchema` or `UnknownRepresentation`.
    pub fn from_profile(
        profile: &NamespaceSecurityProfile,
        namespace_epoch: NamespaceEpoch,
        storage_format_version: NonZeroU16,
        authz_selection: Selection<ProviderRef>,
        read_audit: ReadAudit,
        storage_provider_profile_generation: ProviderProfileGeneration,
    ) -> Result<Self, DomainError> {
        // SEAM-03 INV-MD-34 OD-MD-36: only a profile the baseline admits reaches the view (SEAM-02 INV-DM-11)
        profile.admit_baseline()?;
        let r = profile.reference();
        Ok(Self {
            profile_id: r.profile_id,
            profile_version: r.profile_version,
            trust_class: r.trust_class,
            namespace_epoch,
            storage_format_version,
            authz_selection,
            read_audit,
            storage_provider_profile_generation,
        })
    }

    /// The view, with `policy_generation` as read at the snapshot.
    pub fn view(&self, policy_generation: PolicyGeneration) -> NamespaceAuthorityView {
        NamespaceAuthorityView {
            profile_id: self.profile_id,
            profile_version: self.profile_version,
            trust_class: self.trust_class,
            policy_generation,
            namespace_epoch: self.namespace_epoch,
            storage_format_version: self.storage_format_version,
            authz_selection: self.authz_selection.clone(),
            read_audit: self.read_audit,
            storage_provider_profile_generation: self.storage_provider_profile_generation,
        }
    }
}

/// The answer to `ReadPolicyState` (§3.16, SEAM-03 0.7), all values at one read timestamp: every requested key
/// exactly once with what the read found, the named bucket's SEAM-02 §3.13 `BucketContext` (no provider settings,
/// key authority or envelope ever reaches the LB), and since 0.16 (D13) that bucket's policy content.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyStateAnswer {
    pub guards: Vec<(PolicyGuardKey, GuardRead)>,
    /// `Some` only for a bucket the request named; `None` also when that name is not a bucket of the endpoint's
    /// namespace (the same answer whether it exists elsewhere or nowhere).
    pub bucket: Option<BucketContext>,
    /// `Some` exactly when `bucket` is (0.16, D13): an owned bucket's policy state, never one of a concealed bucket.
    pub bucket_policy: Option<BucketPolicyState>,
    /// `Some` exactly when `bucket` is (0.18): the answered bucket's `owner_principal`, which its catalog entry and
    /// record agree on. Fenced by `BucketPolicy(bucket)`.
    pub bucket_owner: Option<PrincipalId>,
    /// The tenant root principal of the endpoint's namespace at the read timestamp (0.18; XO OD-AUZ-30 ruling).
    /// `None`: no value is held, and nv-stx-lb denies every namespace-scope action. Fenced by `TenantMirror(ns)`.
    pub namespace_owner: Option<PrincipalId>,
    /// The endpoint namespace's authority view (0.25), required in every answer (wire field 6).
    pub namespace_authority: NamespaceAuthorityView,
    /// `Some` exactly when `bucket` is (S4.6 slice 2, wire field 7, nv-stx5's approval): the answered bucket's stored
    /// versioning state from the BucketRecord the read already holds, Unversioned, Enabled or Suspended only.
    pub bucket_versioning: Option<crate::records::policy_state::Versioning>,
    /// (S4.7, wire field 8) The answered bucket's `BucketRecord.folders_ever`: false for no answered bucket. Only
    /// when true does the answer read and carry folders and the caller's mapping.
    pub bucket_has_folders: bool,
    /// (S4.7, wire field 9) With `bucket_has_folders`, one answer per requested folder prefix, in request order; else
    /// empty.
    pub folders: Vec<FolderAnswer>,
    /// (S4.7, wire field 10) The verified caller's IdentityMapping subject row, read only when a folder is `Present`;
    /// `None`: no mapping (or no folder present).
    pub caller_mapping: Option<CallerSidMapping>,
    /// (S4.7 slice 3, wire field 11) The verified caller's own `Active` NamespaceRoleBinding `0x43` rows in the
    /// endpoint's namespace (principal subjects only; groups are not held), read in this snapshot and fenced by
    /// `NsPolicy` (every stripe) or `BucketPolicy(b)`. At most [`ROLE_BINDINGS_ANSWERED_MAX`]; a namespace over the
    /// read bound answers none (refused, never truncated), so only ownership decides there.
    pub role_bindings: Vec<crate::records::role_binding::NamespaceRoleBinding>,
    /// (S4.7 task 3, wire field 12) Whether the object's owner (the `owner_principal` of the version the request's
    /// `version_id` names, or of the current version) is the verified caller's principal, compared in the same
    /// snapshot and namespace as `caller_mapping` and only when a folder is `Present`. (The SEAM-14 rule, the
    /// existence-oracle fix) No object (no head, the selector finds no version, or a token naming no version) is
    /// `Some(false)`, "Other", so a missing key and another's key decide alike; a delete marker compares the marker's
    /// own owner. `None` is a read error only: the owner is unknown, which is never `Some(false)`. Used only to resolve
    /// `CREATOR OWNER` inside nv-stx-lb's Windows layer.
    pub caller_is_owner: Option<bool>,
    /// (S4.7 task 3, the wire oneof of field 13 `evaluated_generation` and field 14 `evaluated_none`; the
    /// orchestrator's MAJOR M1, pin shape agreed with the SEAM-03 owner) What the head selected for the comparison,
    /// when the version was selected through the head (the request named no version, or `Null`): the version whose
    /// `owner_principal` `caller_is_owner` compared, or `NoVersion` (then `caller_is_owner` is `Some(false)`). `None`
    /// beside a `Versioned` token (already pinned) and whenever `caller_is_owner` is `None`. nv-stx-lb pins it into
    /// `ResolveRead` (`expected_selection`), so what is served is what the owner was compared on, or nothing.
    pub evaluated_selection: Option<EvaluatedSelection>,
    /// (S4.7 folder ACL, the SEAM-14 owner's ruling; wire field 15 `evaluated_delete_marker`) The version
    /// `evaluated_selection` names is a delete marker: the key does not visibly exist, so nv-stx-lb decides a PUT over
    /// it as a creation (`FILE_ADD_FILE` on the parent, no owner) while still pinning that generation. True only beside
    /// `Some(EvaluatedSelection::Version(_))`; false for an object version and from a broker before the field.
    pub evaluated_delete_marker: bool,
    /// (q143 PR 3, wire field 17 `bucket_requires_whole_sha256`; SEAM-03 owners nv-stx and nv-stx5) The answered
    /// bucket's `BucketRecord.require_whole_sha256`, read in this snapshot: nv-stx-lb then gives every PUT into the
    /// bucket a SHA-256 permit or refuses it, never a CRC-32C one. True only beside `bucket`; false for no answered
    /// bucket and from a broker before the field. The integrity choice stays the lb's alone; storage does not enforce
    /// the bucket flag.
    pub bucket_requires_whole_sha256: bool,
    /// (S3.3 task 6, wire field 16; SEAM-16 INV-EXT-22) The answered bucket's `BindingSetHead` binding-set generation,
    /// read in this snapshot: nv-stx-lb pins it as SEAM-08 `PinnedGenerations.binding`, and storage compares it with
    /// its own read before any bound gate runs. 0: no head row (R23), no answered bucket, or a broker before the
    /// field; nonzero only beside `bucket`.
    pub binding_set_generation: u64,
}

/// (S4.7 slice 3) The most role bindings one `PolicyStateAnswer` carries; more is refused at decode.
pub const ROLE_BINDINGS_ANSWERED_MAX: usize = 32;

impl PolicyStateAnswer {
    /// The answer holds every distinct requested key exactly once and no other key, and a bucket context only for a
    /// bucket the request named ("returns guard generations and bucket context only"; owner ruling 2 (a)/(b)). A
    /// refused answer is a failed read: nv-stx-lb fails the request closed (§3.16 rule row).
    pub fn check_against(&self, request: &ReadPolicyState) -> Result<(), ShapeReject> {
        const OP: &str = "ReadPolicyState";
        // SEAM-03 INV-MD-34: the answer never carries a guard the fixed-shape request did not name
        for (i, (k, _)) in self.guards.iter().enumerate() {
            if !request.guard_keys.contains(k) {
                return Err(ShapeReject::shape(OP, "an answered key was not requested"));
            }
            if self.guards.iter().take(i).any(|(earlier, _)| earlier == k) {
                return Err(ShapeReject::shape(OP, "a key answered twice"));
            }
        }
        // the answered keys are distinct and requested, so equal counts mean no requested key was left out
        let distinct = request
            .guard_keys
            .iter()
            .enumerate()
            .filter(|(i, k)| !request.guard_keys.iter().take(*i).any(|e| e == *k))
            .count();
        if self.guards.len() != distinct {
            return Err(ShapeReject::shape(OP, "a requested key was not answered"));
        }
        // SEAM-03 INV-MD-34: no bucket context the request did not ask for
        if request.bucket.is_none() && self.bucket.is_some() {
            return Err(ShapeReject::shape(
                OP,
                "a bucket context for a request that named no bucket",
            ));
        }
        // SEAM-03 INV-MD-34: (q143 PR 3) the integrity flag describes the answered bucket's record, so it travels only
        // with an answered bucket, never with a concealed one
        if self.bucket_requires_whole_sha256 && self.bucket.is_none() {
            return Err(ShapeReject::shape(
                OP,
                "bucket_requires_whole_sha256 without an answered bucket",
            ));
        }
        // SEAM-14 OD-AUZ-28: only a folder record may be absent; every other guard record exists by construction
        // (SEAM-03 §3.8 (b1)), so its absence is malformed state and the request fails closed
        if self
            .guards
            .iter()
            .any(|(k, r)| *r == GuardRead::Absent && !matches!(k, PolicyGuardKey::Folder { .. }))
        {
            return Err(ShapeReject::shape(
                OP,
                "an absent guard of a kind that exists by construction",
            ));
        }
        self.check_namespace_authority()?;
        self.check_bucket_policy()?;
        // SEAM-03 INV-MD-34: (S4.7 slice 3) a bounded set of active bindings, never a revoked one
        if self.role_bindings.len() > ROLE_BINDINGS_ANSWERED_MAX
            || self.role_bindings.iter().any(|b| {
                use crate::records::role_binding::{BindingBody as _, RoleBindingState};
                b.binding_state() != Some(RoleBindingState::Active)
            })
        {
            return Err(ShapeReject::shape(
                OP,
                "role bindings over the bound or not active",
            ));
        }
        // SEAM-03 INV-MD-34: (S4.7) the folder gate, one answer per requested prefix, the nearest descriptor only
        folders::check_folders(
            self.bucket.is_some(),
            self.bucket_has_folders,
            &self.folders,
            self.caller_mapping.as_ref(),
            request.folder_chain.len(),
        )?;
        // SEAM-03 INV-MD-34: (S4.7 folder ACL slice C, the SEAM-03 owner's ruling) a container ask is answered no owner
        // and no selection: fields 12-14 are never read for it
        if request.folder_chain.is_container()
            && (self.caller_is_owner.is_some() || self.evaluated_selection.is_some())
        {
            return Err(ShapeReject::shape(
                OP,
                "an owner or a selection answered for a container ask",
            ));
        }
        // SEAM-03 INV-MD-34: (S4.7 task 3) the owner comparison under the caller mapping's gate: behind an open gate
        // and beside a Present folder only
        folders::check_caller_is_owner(
            self.bucket_has_folders,
            &self.folders,
            self.caller_is_owner,
        )?;
        // SEAM-03 INV-MD-34: (S4.7 task 3, the M1 pin) field 13 under field 12's gate, beside it, never for a token
        folders::check_evaluated_generation(
            self.bucket_has_folders,
            &self.folders,
            self.caller_is_owner,
            self.evaluated_selection,
            request.version_id,
        )?;
        // SEAM-03 INV-MD-34: (S4.7 folder ACL, the SEAM-14 owner's ruling) field 15 describes the version field 13
        // names, so it is true only beside field 13 (never beside field 14, never alone); field 13's own rules above
        // already hold it to a head selection under an open gate
        if self.evaluated_delete_marker
            && !matches!(
                self.evaluated_selection,
                Some(EvaluatedSelection::Version(_))
            )
        {
            return Err(ShapeReject::shape(
                OP,
                "evaluated_delete_marker without evaluated_generation",
            ));
        }
        // SEAM-03 INV-MD-34: (S3.3 task 6) field 16 describes the answered bucket's head row, so it is nonzero only
        // beside a bucket context
        if self.binding_set_generation != 0 && self.bucket.is_none() {
            return Err(ShapeReject::shape(
                OP,
                "binding_set_generation without a bucket context",
            ));
        }
        Ok(())
    }

    /// The 0.25 view rules (§3.16 "Namespace authority view"): the view passes its own shape check, and every answered
    /// `NsPolicy` stripe, whichever stripe it is, carries the view's `policy_generation`.
    fn check_namespace_authority(&self) -> Result<(), ShapeReject> {
        let view = &self.namespace_authority;
        view.check_shape()?;
        // SEAM-03 INV-MD-16 OD-MD-36: all S stripes of a scope take one generation in one transaction (§3.8), so one
        // snapshot cannot disagree; a mismatch is malformed state and fails closed, never "the newer of the two"
        let disagrees = self.guards.iter().any(|(k, r)| match (k, r) {
            (PolicyGuardKey::NsPolicy { .. }, GuardRead::Present(g)) => {
                g.get() != view.policy_generation.get()
            }
            _ => false,
        });
        if disagrees {
            return Err(ShapeReject::shape(
                "ReadPolicyState",
                "an NsPolicy stripe differs from the view's policy_generation",
            ));
        }
        Ok(())
    }

    /// The D13 rules (§3.16, 0.16; owner ruling C5): policy content travels exactly with an answered (owned) bucket,
    /// its document is 1..=20,480 bytes when present, and a requested `BucketPolicy` guard for that bucket agrees with
    /// its generation.
    fn check_bucket_policy(&self) -> Result<(), ShapeReject> {
        const OP: &str = "ReadPolicyState";
        // SEAM-03 INV-MD-34: (0.18) the owner travels exactly with an answered (owned) bucket, never with a
        // concealed one
        if self.bucket.is_some() != self.bucket_owner.is_some() {
            return Err(ShapeReject::shape(
                OP,
                "bucket_owner is not present exactly with the bucket",
            ));
        }
        // SEAM-03 INV-MD-34: (S4.6 slice 2) the versioning state travels exactly with an answered bucket, and is a
        // state a record may hold, never Unspecified
        match (&self.bucket, self.bucket_versioning) {
            (None, None) => {}
            (Some(_), Some(v)) if v != crate::records::policy_state::Versioning::Unspecified => {}
            (Some(_), Some(_)) => {
                return Err(ShapeReject::shape(OP, "bucket_versioning is unspecified"));
            }
            _ => {
                return Err(ShapeReject::shape(
                    OP,
                    "bucket_versioning is not present exactly with the bucket",
                ));
            }
        }
        let (bucket, policy) = match (&self.bucket, &self.bucket_policy) {
            (None, None) => return Ok(()),
            (Some(b), Some(p)) => (b, p),
            // SEAM-03 INV-MD-34: a concealed bucket never carries policy state, and an answered bucket always does
            (None, Some(_)) => {
                return Err(ShapeReject::shape(
                    OP,
                    "bucket policy state without a bucket",
                ));
            }
            (Some(_), None) => {
                return Err(ShapeReject::shape(OP, "a bucket without its policy state"));
            }
        };
        if policy
            .document
            .as_ref()
            .is_some_and(|doc| doc.is_empty() || doc.len() > BUCKET_POLICY_DOCUMENT_MAX)
        {
            return Err(ShapeReject::shape(
                OP,
                "bucket policy document is not 1..=20,480 bytes",
            ));
        }
        // SEAM-14 INV-AUZ-29: the content and the guard read at the same timestamp name one policy generation; a
        // mismatch is a stale or torn read and fails closed (D13)
        let mismatch = self.guards.iter().any(|(k, r)| match (k, r) {
            (PolicyGuardKey::BucketPolicy { bucket: b }, GuardRead::Present(g)) => {
                *b == bucket.bucket && *g != policy.generation
            }
            _ => false,
        });
        if mismatch {
            return Err(ShapeReject::shape(
                OP,
                "bucket policy generation differs from the BucketPolicy guard read",
            ));
        }
        Ok(())
    }
}
