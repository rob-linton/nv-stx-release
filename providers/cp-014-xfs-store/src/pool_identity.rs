//! The pre-write pool identity check (SEAM-04 §3.4 row "Before the first write after start or remount", 0.4).
//!
//! Before the first write after a start or remount, CP-014 confirms that the `statfs` type is XFS, that the pool
//! root is on the mount `mount_ref` names, that the fs UUID and `POOL.desc` match the registration, and that a
//! host-exported pool does not claim production. Any mismatch leaves the pool `failed` with zero writes
//! (`PF_POOL_UNAVAILABLE`). This module is the pure decision; the `statfs`, mount-ID and descriptor reads are the I/O
//! half.

use nv_stx_encoded_store::pool::{AttachmentClass, Qualification};
use nv_stx_errors::{NvStxError, pf};
use nv_stx_format::desc::{PoolDescriptorV1, decode_pool_descriptor};
use nv_stx_format::record::DecodeOptions;

/// The registration moved to the contract crate with `PoolLifecycle::open` (§3.21a, 0.13); re-exported unchanged.
pub use nv_stx_encoded_store::pool::PoolRegistration;

/// `statfs.f_type` of XFS: the same four bytes as the superblock magic `XFSB`.
pub const XFS_SUPER_MAGIC: u64 = 0x5846_5342;

/// What CP-014 observed at start or remount.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservedPool<'a> {
    pub statfs_type: u64,
    /// Mount ID of the pool root directory.
    pub pool_root_mount_id: u64,
    /// Mount ID of the mount `mount_ref` names. If the device is missing, the pool root sits on the parent filesystem
    /// and the two differ.
    pub mount_ref_mount_id: u64,
    /// fs UUID read from the mounted filesystem.
    pub fs_uuid: [u8; 16],
    /// Raw `nv-stx/POOL.desc` bytes, or `None` when the file is absent.
    pub descriptor: Option<&'a [u8]>,
}

/// Which check refused the pool. Travels only as the never-rendered source (SEAM-20 INV-ERR-05).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityMismatch {
    NotXfs,
    MountMismatch,
    FsUuid,
    DescriptorAbsent,
    DescriptorInvalid,
    Cluster,
    Node,
    Pool,
    DescriptorFsUuid,
    HostExportedProduction,
    /// `PoolLifecycle::open` (§3.21a, 0.13): `nv-stx` exists but cannot be opened beneath the mount as a directory (a
    /// symlink, a mount crossing, not a directory).
    PoolRootUnusable,
    /// `LOCK` exists but is not a regular file.
    LockNotRegular,
    /// Another owner holds the pool's `LOCK` (INV-PF-36).
    LockHeld,
    /// (q192 G5) The registration names a `pool_generation` (SEAM-03's Pool `0x08` record) other than `POOL.desc`'s.
    PoolGeneration,
}

impl std::fmt::Display for IdentityMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for IdentityMismatch {}

pub(crate) fn refuse(m: IdentityMismatch) -> NvStxError {
    NvStxError::builder(pf::PF_POOL_UNAVAILABLE)
        .source(m)
        .build()
}

/// Runs every pre-write check in order and returns the decoded descriptor when all pass.
pub fn verify_pool_identity(
    reg: &PoolRegistration,
    obs: &ObservedPool<'_>,
) -> Result<PoolDescriptorV1, NvStxError> {
    use IdentityMismatch as M;
    // SEAM-04 INV-PF-10: no write until fs type, mount identity, fs UUID and POOL.desc are verified; a missing mount
    // never lets writes land in the empty mountpoint
    if obs.statfs_type != XFS_SUPER_MAGIC {
        return Err(refuse(M::NotXfs));
    }
    if obs.pool_root_mount_id != obs.mount_ref_mount_id {
        return Err(refuse(M::MountMismatch));
    }
    if obs.fs_uuid != reg.fs_uuid {
        return Err(refuse(M::FsUuid));
    }
    let bytes = obs.descriptor.ok_or(refuse(M::DescriptorAbsent))?;
    let d = decode_pool_descriptor(bytes, DecodeOptions::default())
        .map_err(|_| refuse(M::DescriptorInvalid))?;
    for (ok, m) in [
        (d.cluster_id == reg.cluster_id, M::Cluster),
        (d.node_id == reg.node_id, M::Node),
        (d.pool_id == reg.pool_id, M::Pool),
        (d.fs_uuid == reg.fs_uuid, M::DescriptorFsUuid),
    ] {
        if !ok {
            return Err(refuse(m));
        }
    }
    // SEAM-04 INV-PF-10: (q192 G5) a registration that names the descriptor's generation (a Pool 0x08 record) binds the
    // pool to that descriptor; an adopted or rewritten POOL.desc at another generation is not the registered pool
    if reg.pool_generation.is_some_and(|g| g != d.pool_generation) {
        return Err(refuse(M::PoolGeneration));
    }
    // SEAM-04 INV-PF-42: a host-exported pool is never admitted as production, whatever its descriptor says
    if reg.attachment.class() == AttachmentClass::HostExported
        && d.qualification == Qualification::Production
    {
        return Err(refuse(M::HostExportedProduction));
    }
    Ok(d)
}
