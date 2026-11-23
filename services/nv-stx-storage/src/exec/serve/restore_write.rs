//! (S4.18 T4-3f-2a item 4) A restore's data records written into its own namespace's allocation on this node, each read
//! back: the store half of `StageMetadata`'s record staging (`recovery_methods::stage`). The kernel WRITE scope is the
//! one a PUT of the namespace takes ([`write_scopes`]: the allocation's placement verdict, the cluster repair reserve),
//! under a fresh kernel capability ID; the records go on the restore's own stream (its record lease), so a discarded
//! restore's segments hold only its records. Every copy is read back whole under a READ scope of the same allocation
//! and its SEAM-04 `record_image_v1` returned, which the caller checks against the signed inventory before anything is
//! staged.

use nv_stx_encoded_store::pool::MediaClass;
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{
    EncodedStore, ReadRequest, RecordWrite, StoreOps, StoreScope, WriteBatch, WriteIo,
};
use nv_stx_errors::{ErrorCode, err};
use nv_stx_format::segment::LaneClass;
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_types::id::{RecordId, ScopedCapabilityKind, SecurityDomainId, StagingLeaseId};
use nv_stx_types::scope::NamespaceScope;

use super::{DataPath, allocation_of, scope_of_ns, write_scopes_ns};
use crate::exec::entropy::OsEntropy;

/// One written and read-back copy: its receipt and its image.
pub(crate) struct RestoredWrite {
    pub(crate) receipt: DurabilityReceipt,
    pub(crate) image: Vec<u8>,
}

impl DataPath {
    /// Writes `records` (each under its source RecordId, its `staging_lease` `lease`) into `ns`'s allocation on its
    /// home pool, on `lease`'s stream, then reads each back whole: answers, in order, its receipt and image.
    ///
    /// # Errors
    /// `ERR_INTERNAL` (no capability, a receipt count other than the records'); the placement refusal's code; the
    /// store's `PF_*` code of a write or read that did not complete.
    pub(crate) async fn write_restored(
        &self,
        ns: &NamespaceScope,
        lease: StagingLeaseId,
        records: &[RecordWrite<'_>],
    ) -> Result<Vec<RestoredWrite>, ErrorCode> {
        let cap = ids::mint::<Storage, ScopedCapabilityKind>(&mut OsEntropy::new())
            .map_err(|_| err::ERR_INTERNAL)?;
        // SEAM-11 INV-TOP-12: the namespace's own allocation through the placement verdict a PUT of it takes
        let mut scopes = write_scopes_ns(&self.pools, ns, *cap.as_bytes()).map_err(|r| r.code())?;
        let h = self.home(&scopes);
        let scope = scopes.swap_remove(h).1;
        write_restored_on(&*self.drives, &scope, lease, records).await
    }

    /// (S4.18 T4-3f-2b item 2) The SEAM-04 `record_image_v1` of the restored record `row` of `ns`, read back whole from
    /// its first placement under a READ scope of `ns`'s own allocation on the pool the placement names: the read the
    /// write's read-back takes, before the restore is `Verified`. Reads only.
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` for a placement that does not decode or names no pool of this node holding `ns`'s
    /// allocation (a copy that is not there); `ERR_INTERNAL` (no capability); the store's `PF_*` code of a read that did
    /// not complete (a missing segment is `PF_OWNERSHIP_MISMATCH`, a damaged copy `PF_CHECKSUM_MISMATCH` or
    /// `PF_TORN_RECORD`).
    pub(crate) async fn read_restored(
        &self,
        ns: &NamespaceScope,
        row: &nv_stx_metadata::records::record_directory::RecordDirectoryEntry,
    ) -> Result<Vec<u8>, ErrorCode> {
        read_restored_on(&*self.drives, &self.pools, ns, row).await
    }
}

/// [`DataPath::read_restored`] over `drives` and this node's `pools`.
///
/// # Errors
/// As [`DataPath::read_restored`].
pub(super) async fn read_restored_on<D: EncodedStore>(
    drives: &D,
    pools: &[super::PoolData],
    ns: &NamespaceScope,
    row: &nv_stx_metadata::records::record_directory::RecordDirectoryEntry,
) -> Result<Vec<u8>, ErrorCode> {
    let cap = ids::mint::<Storage, ScopedCapabilityKind>(&mut OsEntropy::new())
        .map_err(|_| err::ERR_INTERNAL)?;
    let absent = nv_stx_errors::pf::PF_OWNERSHIP_MISMATCH;
    let locator = row
        .placements
        .first()
        .and_then(|p| nv_stx_format::locator::decode_locator(&p.locator).ok())
        .ok_or(absent)?;
    // SEAM-11 INV-TOP-12: a READ scope of the namespace's own allocation only, never a WRITE one
    let read = pools
        .iter()
        .filter(|p| p.id == locator.pool_id)
        .find_map(|p| {
            allocation_of(
                &p.allocations,
                *ns.tenant.as_bytes(),
                *ns.namespace.as_bytes(),
            )
        })
        .and_then(|a| scope_of_ns(a, ns, *cap.as_bytes(), StoreOps::READ))
        .ok_or(absent)?;
    let record_id =
        RecordId::from_bytes(<[u8; 16]>::try_from(row.record_id.as_slice()).map_err(|_| absent)?)
            .map_err(|_| absent)?;
    let security_domain = SecurityDomainId::from_bytes(
        <[u8; 16]>::try_from(row.security_domain.as_slice()).map_err(|_| absent)?,
    )
    .map_err(|_| absent)?;
    read_image_on(
        drives,
        &read,
        record_id,
        security_domain,
        locator,
        row.stored_length,
    )
    .await
}

/// The SEAM-04 `record_image_v1` of the record at `locator`, read whole under the READ scope `read` of `drives`.
async fn read_image_on<D: EncodedStore>(
    drives: &D,
    read: &StoreScope,
    record_id: RecordId,
    security_domain: SecurityDomainId,
    locator: nv_stx_format::locator::RecordLocatorV1,
    stored_length: u64,
) -> Result<Vec<u8>, ErrorCode> {
    let len = usize::try_from(stored_length).map_err(|_| err::ERR_INTERNAL)?;
    let mut buf = vec![0u8; len];
    let got = drives
        .read_record(
            read,
            ReadRequest {
                record_id,
                security_domain,
                locator,
                range: None,
            },
            &mut buf,
        )
        .await
        .map_err(|e| e.code())?;
    nv_stx_format::record::record_image_v1(&got.header, got.payload).map_err(|_| err::ERR_INTERNAL)
}

/// [`DataPath::write_restored`] under the kernel WRITE scope `scope` of `drives`: the write on `lease`'s stream, then
/// each copy read back whole under a READ scope of the same allocation, with its SEAM-04 `record_image_v1`.
///
/// # Errors
/// As [`DataPath::write_restored`].
pub(crate) async fn write_restored_on<D: EncodedStore>(
    drives: &D,
    scope: &StoreScope,
    lease: StagingLeaseId,
    records: &[RecordWrite<'_>],
) -> Result<Vec<RestoredWrite>, ErrorCode> {
    // SEAM-04 INV-PF-34: (Q-S04-1) a restore re-files the source authority's CSPRNG RecordId (SEAM-24 INV-BAK-29),
    // never a derived one; the stream keeps the restore's copies in segments of their own
    let receipts = drives
        .write_records(
            scope,
            WriteBatch {
                lane: LaneClass::LargeSequential,
                media: MediaClass::Nvme,
                records,
                stream: Some(lease),
                io: WriteIo::Pool,
            },
        )
        .await
        .map_err(|e| e.code())?;
    if receipts.len() != records.len() {
        return Err(err::ERR_INTERNAL);
    }
    // SEAM-11 INV-TOP-12: the read-back scope is READ only, of the allocation just written
    let read = StoreScope {
        ops: StoreOps::READ,
        writer_epoch: None,
        ..scope.clone()
    };
    let mut out = Vec::with_capacity(receipts.len());
    for r in receipts {
        let len = usize::try_from(r.stored_length).map_err(|_| err::ERR_INTERNAL)?;
        let mut buf = vec![0u8; len];
        let got = drives
            .read_record(
                &read,
                ReadRequest {
                    record_id: r.record_id,
                    security_domain: r.security_domain,
                    locator: r.locator,
                    range: None,
                },
                &mut buf,
            )
            .await
            .map_err(|e| e.code())?;
        let image = nv_stx_format::record::record_image_v1(&got.header, got.payload)
            .map_err(|_| err::ERR_INTERNAL)?;
        out.push(RestoredWrite { receipt: r, image });
    }
    Ok(out)
}
