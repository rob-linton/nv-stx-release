//! Storage's pool of worker slots (SEAM-19 §3.5, OD-DEP-06; SEAM-16 §12.2 R-02): `nvstx-worker@<uid>.service` for
//! the uids of `nv_stx_config::worker_slots::SlotUid`, with broker sockets in `/run/nv-stx/workers`. Starting,
//! stopping and killing a unit, and the systemd worker launcher, are `nv_stx_extension::sandbox::unit_launch::systemd`
//! over this pool; the polkit rule `50-nv-stx-worker.rules` is the second, independent range check.

use nv_stx_config::worker_slots::SlotUid;
use nv_stx_extension::sandbox::unit_launch::WORKER_SOCKET_DIR;
use nv_stx_extension::sandbox::unit_launch::systemd::SlotPool;

/// Storage's slot unit: `nvstx-worker@<uid>.service` for a storage slot, nothing for any other uid.
fn storage_unit(uid: u32) -> Option<String> {
    SlotUid::new(uid).map(SlotUid::unit_name)
}

/// Storage's pool: the storage slots, their units and their broker sockets.
pub(crate) const POOL: SlotPool = SlotPool::new(storage_unit, WORKER_SOCKET_DIR);

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// DENY: root, the uids next to the range and every lb slot are not storage slots; ALLOW: both edges are, with
    /// their unit and their socket under `/run/nv-stx/workers`.
    #[test]
    fn the_storage_pool_is_the_storage_slots_only() {
        for uid in [0, 999_999, 1_001_024, 1_065_536, 1_069_631, u32::MAX] {
            assert_eq!(POOL.unit(uid), None, "{uid}");
        }
        for uid in [1_000_000_u32, 1_001_023] {
            assert_eq!(
                POOL.unit(uid).as_deref(),
                Some(format!("nvstx-worker@{uid}.service").as_str())
            );
            assert_eq!(
                POOL.socket(uid),
                Path::new(&format!("/run/nv-stx/workers/{uid}.sock"))
            );
        }
    }
}
