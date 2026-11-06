//! SEAM-03 §3.6.11 (WP-D0-11 (e) slice 2c): the AuditBatch `0x90` body, `schema_id` 0x1201 v1, SEAM-18 §3.8's
//! `AuditBatch` (`schemas/telemetry/audit-batch.v1.proto`) stored verbatim. MD never decodes or re-encodes it (no
//! `nv-stx-telemetry` edge, INV-MD-59): the sealer encodes it and the reader (`verify_chain`) checks it.

use super::publication::bad;
use crate::error::MdCodecError;
use crate::value::MAX_VALUE_LEN;

/// `schema_id` of the AuditBatch body (SEAM-18's high byte, 0x12).
pub const AUDIT_BATCH_SCHEMA_ID: u16 = 0x1201;
/// `schema_version` of the AuditBatch body.
pub const AUDIT_BATCH_SCHEMA_VERSION: u16 = 1;
/// The largest body one MD value holds: [`MAX_VALUE_LEN`] less 1 KiB for the §3.5 header (58 B with no capability or
/// extension). SEAM-18 §3.8 allows batches up to 1 MiB, but §3.5 paging is not implemented, so a sealer closes a batch
/// before its encoding passes this bound (the stated limit of slice 2c).
pub const MAX_AUDIT_BATCH_BODY: usize = MAX_VALUE_LEN - 1024;

/// One AuditBatch's encoded bytes, 1..=[`MAX_AUDIT_BATCH_BODY`], exactly as the sealer wrote them.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditBatchBody(Vec<u8>);

impl core::fmt::Debug for AuditBatchBody {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // the events are namespace-private audit records: only the length is rendered
        f.debug_struct("AuditBatchBody")
            .field("len", &self.0.len())
            .finish()
    }
}

impl AuditBatchBody {
    /// Wraps encoded batch bytes after the bound check.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an empty body or one above [`MAX_AUDIT_BATCH_BODY`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, MdCodecError> {
        // SEAM-03 INV-MD-38: never stored empty or past one value
        if bytes.is_empty() || bytes.len() > MAX_AUDIT_BATCH_BODY {
            return Err(bad("audit batch outside 1..=MAX_AUDIT_BATCH_BODY bytes"));
        }
        Ok(Self(bytes))
    }

    /// The batch bytes, exactly as written.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The batch bytes, exactly as written.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}
