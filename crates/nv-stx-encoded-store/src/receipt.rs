//! SEAM-04 §3.16 `DurabilityReceipt`, with §3.21a's mapping: `provider_digest` is SEAM-02 `ArtifactDigest` and
//! `flush_profile` is the §3.5 `FlushProfile`. The receipt's wire and on-disk encoding is deferred (§3.21a).

use nv_stx_format::desc::{FlushProfile, Qualification};
use nv_stx_format::locator::RecordLocatorV1;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{
    NamespaceId, NodeId, RecordId, ScopedCapabilityId, SecurityDomainId, StagingLeaseId, TenantId,
};

use crate::store::Representation;

/// The receipt version this crate issues (§3.16).
pub const RECEIPT_VERSION: u16 = 1;

/// §3.16 `DurabilityReceipt`: issued only after the `fdatasync` that covers every byte of its record (INV-PF-11). A
/// provider never fabricates one (CPD §5 L194). `DevelopmentOnly` receipts are refused in production profiles by the
/// kernel (INV-PF-32).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DurabilityReceipt {
    pub receipt_version: u16,
    pub record_id: RecordId,
    pub tenant: TenantId,
    pub namespace: NamespaceId,
    pub security_domain: SecurityDomainId,
    pub node: NodeId,
    pub locator: RecordLocatorV1,
    pub allocation_generation: u64,
    pub logical_length: u64,
    pub stored_length: u64,
    pub prefix_crc32c: u32,
    pub payload_crc32c: u32,
    /// Echoed from the written header, never from bucket defaults (INV-PF-30).
    pub representation: Representation,
    pub flush_profile: FlushProfile,
    pub qualification: Qualification,
    /// The lane's successful `fdatasync` count that made the record durable.
    pub sync_seq: u64,
    pub writer_epoch: u64,
    pub staging_lease_id: StagingLeaseId,
    /// §3.21a `PackageDigest`: the digest of the artifact containing the store (SEAM-02 `ArtifactDigest`).
    pub provider_digest: ArtifactDigest,
    pub scope_capability: ScopedCapabilityId,
}
