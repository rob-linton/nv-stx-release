//! The PUT session (WP-D0-13 X5-b2b; SEAM-05 W2-W4): windows to durable records, with the engine's own running SHA-256
//! and length that the exec layer matches against the lb's permit (SEAM-05 INV-IO-19; SEAM-08 rule 14).
//!
//! The session admits the request against its kernel-minted context ([`super::engine::admit_put`]) and binds the
//! store scope ([`super::engine::bind_store_scope`]) before any I/O. Each record the [`RecordCutter`] completes is
//! written with one `EncodedStore::write_records` call, which returns only after that record's `fdatasync`
//! (SEAM-04 INV-PF-11). [`PutSession::finish`] hands back the length, the digest and the receipts; publication
//! ([`super::publication::publish`]) follows only after the permit matched and its verdict is durable. A store error
//! ends the session, and nothing is ever published from a session that saw one.

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{
    EncodedStore, RecordWrite, Representation, StoreOps, StoreScope, WriteBatch,
};
use nv_stx_errors::{NvStxError, err};
use nv_stx_format::desc::MediaClass;
use nv_stx_format::record::{RecordKind, TLV_CRITICAL, TLV_IN_AAD, TLV_PROFILE_CONTEXT, Tlv};
use nv_stx_format::segment::LaneClass;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{RecordId, StagingLeaseId};
use nv_stx_types::profile::TrustClass;
use nv_stx_types::repr::ReprTag;

use super::engine::{EngineLimits, PutRequest, RecordCutter, admit_put, bind_store_scope};

/// The skeleton's raw representation (SEAM-04 §3.21a; SEAM-02 §3.11): fixed raw framing, CRC32C-blocked checks,
/// compression `none`, encryption `none`. A selected transform is refused before any write (X5 plan; INV-IO-09).
pub const RAW: Representation = Representation {
    representation_version: 1,
    chunking: ReprTag {
        code: 0x0301,
        version: 1,
    },
    checksum_code: 1,
    compression: ReprTag {
        code: 0x0101,
        version: 1,
    },
    encryption: ReprTag {
        code: 0x0201,
        version: 1,
    },
};

/// Kernel-issued IDs for the session's records (the caller wraps `nv_stx_kernel::ids::mint`; object-io mints nothing).
pub trait RecordIds {
    /// A fresh record ID.
    ///
    /// # Errors
    /// The minter's entropy error, unchanged; never a fallback.
    fn record_id(&mut self) -> Result<RecordId, NvStxError>;
}

/// What a finished body hands to permit matching and publication.
#[derive(Debug)]
pub struct PutReady {
    /// The bytes received.
    pub logical_length: u64,
    /// Their SHA-256, the engine's own (INV-IO-19).
    pub sha256: [u8; 32],
    /// The records' durability receipts, in object order.
    pub receipts: Vec<DurabilityReceipt>,
}

/// One PUT's ingest. Not `Clone`; dropped on any error.
pub struct PutSession<'s, St: EncodedStore> {
    store: &'s St,
    scope: StoreScope,
    cutter: RecordCutter,
    sha: Context,
    receipts: Vec<DurabilityReceipt>,
    profile_context: Tlv,
    security_domain: nv_stx_types::id::SecurityDomainId,
    staging_lease: StagingLeaseId,
    failed: bool,
}

impl<St: EncodedStore> core::fmt::Debug for PutSession<'_, St> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PutSession")
            .field("received", &self.cutter.received())
            .field("records", &self.receipts.len())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}

/// The 40-byte SEAM-04 §3.9 PROFILE_CONTEXT value: profile ID, profile version (u64 LE), trust class (u16 LE, 1 for
/// `trusted-infrastructure`), 14 zero bytes.
fn profile_context(ctx: &RequestContext) -> Result<Tlv, NvStxError> {
    let p = ctx.profile();
    let trust: u16 = match p.trust_class {
        TrustClass::TrustedInfrastructure => 1,
        // SEAM-02 INV-DM-11: a baseline build serves trusted-infrastructure only
        TrustClass::ConfidentialNamespace => return Err(refuse(err::ERR_UNSUPPORTED)),
    };
    let mut v = vec![0u8; 40];
    v[..16].copy_from_slice(p.profile_id.as_bytes());
    v[16..24].copy_from_slice(&p.profile_version.get().to_le_bytes());
    v[24..26].copy_from_slice(&trust.to_le_bytes());
    Ok(Tlv {
        typ: TLV_PROFILE_CONTEXT,
        flags: TLV_CRITICAL | TLV_IN_AAD,
        value: v,
    })
}

impl<'s, St: EncodedStore> PutSession<'s, St> {
    /// Admits `req` under `ctx` and binds `scope`, before any I/O.
    ///
    /// # Errors
    /// `admit_put`'s and `bind_store_scope`'s errors; `ERR_UNSUPPORTED` for a selected transform (the skeleton writes
    /// raw records only) or a confidential profile.
    pub fn begin(
        ctx: &RequestContext,
        store: &'s St,
        scope: StoreScope,
        req: &PutRequest,
        limits: &EngineLimits,
        staging_lease: StagingLeaseId,
    ) -> Result<Self, NvStxError> {
        let plan = admit_put(ctx, req, limits)?;
        bind_store_scope(ctx, &scope, StoreOps::WRITE)?;
        let bucket = ctx
            .bucket()
            .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
        // SEAM-05 INV-IO-09: a selected transform is never silently written raw
        if !matches!(bucket.deduplication, nv_stx_types::profile::Selection::None)
            || !matches!(bucket.compression, nv_stx_types::profile::Selection::None)
            || !matches!(
                bucket.encryption.mode,
                nv_stx_types::context::EncryptionSummary::None
            )
        {
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
        Ok(Self {
            store,
            scope,
            cutter: RecordCutter::new(plan),
            sha: Context::new(&SHA256),
            receipts: Vec::new(),
            profile_context: profile_context(ctx)?,
            security_domain: bucket.encryption.security_domain,
            staging_lease,
            failed: false,
        })
    }

    /// Feeds one window; each completed record is written durably before this returns.
    ///
    /// # Errors
    /// The cutter's refusals (an over-length body), the minter's error, or the store's error. Any error ends the
    /// session: every later call is refused with `ERR_INTERNAL`.
    pub async fn write(
        &mut self,
        window: &[u8],
        ids: &mut impl RecordIds,
    ) -> Result<(), NvStxError> {
        if self.failed {
            return Err(refuse(err::ERR_INTERNAL));
        }
        self.sha.update(window);
        let mut done: Vec<Vec<u8>> = Vec::new();
        let fed = self.cutter.feed(window, |_, r| {
            done.push(r.to_vec());
            Ok(())
        });
        if let Err(e) = fed {
            self.failed = true;
            return Err(e);
        }
        for payload in done {
            if let Err(e) = self.write_one(&payload, ids).await {
                self.failed = true;
                return Err(e);
            }
        }
        Ok(())
    }

    async fn write_one(
        &mut self,
        payload: &[u8],
        ids: &mut impl RecordIds,
    ) -> Result<(), NvStxError> {
        let len = u64::try_from(payload.len()).map_err(|_| refuse(err::ERR_INTERNAL))?;
        let tlvs = [self.profile_context.clone()];
        let records = [RecordWrite {
            record_id: ids.record_id()?,
            kind: RecordKind::DataChunk,
            security_domain: self.security_domain,
            representation: RAW,
            logical_length: len,
            payload,
            tlvs: &tlvs,
            staging_lease: self.staging_lease,
        }];
        let mut receipts = self
            .store
            .write_records(
                &self.scope,
                WriteBatch {
                    lane: LaneClass::LargeSequential,
                    media: MediaClass::Nvme,
                    records: &records,
                },
            )
            .await?;
        // SEAM-04 INV-PF-11: exactly one receipt per written record, or the write is not durable
        match (receipts.pop(), receipts.is_empty()) {
            (Some(r), true) if r.record_id == records[0].record_id => {
                self.receipts.push(r);
                Ok(())
            }
            _ => Err(refuse(err::ERR_INTERNAL)),
        }
    }

    /// Ends the body: every planned record is durable. Returns the engine's own length and digest for the permit
    /// match, and the receipts for publication.
    ///
    /// # Errors
    /// `ERR_MALFORMED_MESSAGE` for a short body; `ERR_INTERNAL` after an earlier error.
    pub fn finish(self) -> Result<PutReady, NvStxError> {
        if self.failed {
            return Err(refuse(err::ERR_INTERNAL));
        }
        let logical_length = self.cutter.finish()?;
        let d = self.sha.finish();
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(d.as_ref());
        Ok(PutReady {
            logical_length,
            sha256,
            receipts: self.receipts,
        })
    }
}

#[cfg(test)]
#[path = "put_tests.rs"]
mod tests;
