//! Request-context parts (SEAM-02 §3.13). This slice (0.10) has `BucketContext` and its `BucketEncryptionSummary`,
//! the bucket view SEAM-03 §3.16 returns in `PolicyStateAnswer.bucket`; `RequestContext` and `ContextClaim` arrive
//! later.

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;
use crate::generation::{BucketGeneration, PipelineGeneration};
use crate::id::{BucketEncryptionProfileId, BucketId, SecurityDomainId};
use crate::profile::{CodecSelection, DedupSelection, Selection};
use crate::repr::ReprTag;

/// A bucket payload suite (SEAM-02 §3.13, 0.10): `aes-256-gcm` or third-party 0x0280-0x02FF, never `none` or the
/// backup-segment suite. The field is private, so the only way to hold one is [`PayloadSuite::new`] or a decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PayloadSuite(ReprTag);

impl PayloadSuite {
    /// # Errors
    /// `UnknownRepresentation` unless `suite` is a bucket payload suite (SEAM-02 INV-DM-43).
    pub fn new(suite: ReprTag) -> Result<Self, DomainError> {
        Ok(Self(suite.admitted_by(ReprTag::is_payload_suite)?))
    }
    /// The suite's tag.
    pub fn tag(self) -> ReprTag {
        self.0
    }
}

/// The bucket's encryption mode as nv-stx-lb may see it (SEAM-02 §3.13, 0.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EncryptionSummary {
    /// The bucket's profile is explicit `none`.
    None,
    /// Encrypted with this payload suite.
    Encrypted {
        /// The payload suite; checked, so it is never `none` or the backup-segment suite.
        suite: PayloadSuite,
    },
}

impl EncryptionSummary {
    /// # Errors
    /// `UnknownRepresentation` unless `suite` is a bucket payload suite (SEAM-02 INV-DM-43).
    pub fn encrypted(suite: ReprTag) -> Result<Self, DomainError> {
        Ok(Self::Encrypted {
            suite: PayloadSuite::new(suite)?,
        })
    }
}

impl Cbe for EncryptionSummary {
    /// `0x0001` `None`; `0x0002` `Encrypted` then the suite; no struct header (SEAM-02 §3.16, 0.10).
    fn encode(&self, w: &mut Writer) {
        match self {
            Self::None => w.u16(0x0001),
            Self::Encrypted { suite } => {
                w.u16(0x0002);
                suite.tag().encode(w);
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        // SEAM-02 INV-DM-43: the decoded suite passes the same admission as construction
        match r.u16()? {
            0x0001 => Ok(Self::None),
            0x0002 => Self::encrypted(ReprTag::decode(r)?),
            _ => Err(DomainError::MalformedEncoding),
        }
    }
}

/// The LB-visible projection of a bucket's `BucketEncryptionProfile` (SEAM-02 §3.13, 0.10). It carries no
/// provider, settings, key-authority or envelope field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BucketEncryptionSummary {
    /// The bucket's encryption-profile record.
    pub id: BucketEncryptionProfileId,
    /// `None` or the payload suite.
    pub mode: EncryptionSummary,
    /// The security domain (present for both modes).
    pub security_domain: SecurityDomainId,
}

impl Cbe for BucketEncryptionSummary {
    /// `id` 16, `mode`, `security_domain` 16; no struct header (SEAM-02 §3.16, 0.10).
    fn encode(&self, w: &mut Writer) {
        self.id.encode(w);
        self.mode.encode(w);
        self.security_domain.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            id: BucketEncryptionProfileId::decode(r)?,
            mode: EncryptionSummary::decode(r)?,
            security_domain: SecurityDomainId::decode(r)?,
        })
    }
}

/// What the LB and storage see of a bucket for one request (SEAM-02 §3.13, 0.10).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BucketContext {
    /// The bucket.
    pub bucket: BucketId,
    /// Its generation.
    pub bucket_generation: BucketGeneration,
    /// Its pinned transform pipeline generation.
    pub pipeline_generation: PipelineGeneration,
    /// Deduplication: `None` means CP-014 raw framing, no content lookup.
    pub deduplication: Selection<DedupSelection>,
    /// Compression: `None` means uncompressed records.
    pub compression: Selection<CodecSelection>,
    /// The encryption summary.
    pub encryption: BucketEncryptionSummary,
}

impl Cbe for BucketContext {
    /// The §3.13 field order, embedded with no struct header: 70 to 210 bytes (SEAM-02 §3.16, 0.10).
    fn encode(&self, w: &mut Writer) {
        self.bucket.encode(w);
        self.bucket_generation.encode(w);
        self.pipeline_generation.encode(w);
        self.deduplication.encode(w);
        self.compression.encode(w);
        self.encryption.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            bucket: BucketId::decode(r)?,
            bucket_generation: BucketGeneration::decode(r)?,
            pipeline_generation: PipelineGeneration::decode(r)?,
            deduplication: Selection::decode(r)?,
            compression: Selection::decode(r)?,
            encryption: BucketEncryptionSummary::decode(r)?,
        })
    }
}
