//! The nv-stx-lb metadata adapter messages (SEAM-03 §3.16), for the operations whose SEAM-02 types exist today:
//! `LookupCredential`, `ReadTimeState`, `AppendMeterCheckpoint` and the answer side of `LookupLimits`. Each request
//! has a fixed shape with the bounds §3.16 states; `check_shape` refuses anything outside it before any read or write.
//! The wire status of a refusal belongs to the C2 envelope (SEAM-08); the meter-checkpoint kind rule is SEAM-25's
//! `BIL_EVIDENCE_REJECTED` (§3.16 rule row), marked by [`ShapeReject::is_evidence_rejection`].
//!
//! `ResolveRead`, `PageWindow`, `ReadPolicyState`, the `LookupLimits` request and `CredentialAnswer` follow when their
//! SEAM-02 types (`PublicVersionSelector`, `ByteRange`, `CredentialRef`, `VersionSeq`, `VersionKind`, `PolicyGuardKey`,
//! the LB verified context) exist.

use nv_stx_types::generation::{EndpointGeneration, LimitsGeneration};
use nv_stx_types::id::{BucketId, EndpointId, NamespaceId, PrincipalId, ProducerId};
use nv_stx_types::{CredentialRef, InstanceRef};
use zeroize::{Zeroize, ZeroizeOnDrop};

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
}

impl ShapeReject {
    const fn shape(op: &'static str, why: &'static str) -> Self {
        Self {
            op,
            why,
            evidence: false,
        }
    }
    /// True for the meter-checkpoint evidence rules, which SEAM-25 reports as `BIL_EVIDENCE_REJECTED` (§3.16).
    pub fn is_evidence_rejection(&self) -> bool {
        self.evidence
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

/// The answer to `AppendMeterCheckpoint`: the commit order only (a resend answers `Duplicate`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppendMeterCheckpointResult {
    Committed { commit_order: u64 },
    Duplicate { commit_order: u64 },
}

/// A `LookupLimits` scope inside the request's namespace (SEAM-21 `QuotaScope` kinds with nv-stx-types IDs only).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaScopeRef {
    Namespace,
    Bucket(BucketId),
    PrincipalInNamespace(PrincipalId),
}

/// The answer to `LookupLimits`: per scope and dimension, one SEAM-21 `LimitTerms` in its record-body encoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LimitsAnswer {
    pub terms: Vec<(QuotaScopeRef, u16, Vec<u8>)>,
    pub limits_generation: LimitsGeneration,
}

impl LimitsAnswer {
    /// The §3.16 shape: every term's dimension is a SEAM-21 §3.4 code in 0x0010-0x0013.
    pub fn check_shape(&self) -> Result<(), ShapeReject> {
        if self
            .terms
            .iter()
            .any(|(_, d, _)| !LIMIT_DIMENSIONS.contains(d))
        {
            return Err(ShapeReject::shape(
                "LookupLimits",
                "dimension outside 0x0010-0x0013",
            ));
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

/// The answer to `LookupCredential` (§3.16): exactly the SEAM-07 §3.6.4 `SigningKeyGrant` fields as nv-stx-types and
/// plain values. Never the client secret. Not `Clone`, because the key has one owner.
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
