//! Storage's pool of worker slots (SEAM-19 §3.5, OD-DEP-06; SEAM-16 §12.2 R-02): `nvstx-worker@<uid>.service` for
//! the uids of `nv_stx_config::worker_slots::SlotUid`, with broker sockets in `/run/nv-stx/workers`. Starting,
//! stopping and killing a unit, and the systemd worker launcher, are `nv_stx_extension::sandbox::unit_launch::systemd`
//! over this pool, through storage's root helper `nv-stx-worker-ctl` on `/run/nv-stx/worker-ctl/storage.sock`
//! (S4.23 task 5), whose own slot check (`src/bin/nv-stx-worker-ctl.rs`) is the second, independent one.

use nv_stx_config::worker_slots::SlotUid;
use nv_stx_extension::sandbox::unit_launch::WORKER_SOCKET_DIR;
use nv_stx_extension::sandbox::unit_launch::systemd::SlotPool;
use nv_stx_extension::sandbox::unit_launch::worker_ctl::STORAGE_SOCKET;

/// Storage's slot unit: `nvstx-worker@<uid>.service` for a storage slot, nothing for any other uid.
fn storage_unit(uid: u32) -> Option<String> {
    SlotUid::new(uid).map(SlotUid::unit_name)
}

/// Storage's pool: the storage slots, their units, their broker sockets and storage's worker-ctl socket.
pub(crate) const POOL: SlotPool = SlotPool::new(storage_unit, WORKER_SOCKET_DIR, STORAGE_SOCKET);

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
        // storage's units are controlled through storage's own helper socket, never the lb's
        assert_eq!(POOL.ctl_socket(), "/run/nv-stx/worker-ctl/storage.sock");
    }

    /// The client half against a stand-in helper on a temp socket: storage's `WorkerUnits` sends the fixed request
    /// for a storage slot (version 1, verb, uid LE; no unit name) and maps the helper's refusal to an error, and never
    /// sends anything for an lb slot or root.
    #[test]
    fn storage_unit_control_sends_the_fixed_request_and_maps_a_refusal() {
        use nv_stx_extension::sandbox::unit_launch::UnitControl;
        use nv_stx_extension::sandbox::unit_launch::systemd::WorkerUnits;
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        let dir = std::env::temp_dir().join(format!("nvstx-storage-ctl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("storage.sock");
        let listener = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::bind(&listener, &SocketAddrUnix::new(&path).unwrap()).unwrap();
        rustix::net::listen(&listener, 4).unwrap();
        // the stand-in helper answers Done to the first request and Peer (5) to the second
        let helper = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for reply in [[0_u8, 0, 0, 0, 0], [5, 0, 0, 0, 0]] {
                let conn = rustix::net::accept(&listener).unwrap();
                let mut buf = [0_u8; 32];
                let (n, _) =
                    rustix::net::recv(&conn, &mut buf, rustix::net::RecvFlags::empty()).unwrap();
                seen.push(buf[..n].to_vec());
                rustix::net::send(&conn, &reply, rustix::net::SendFlags::empty()).unwrap();
            }
            seen
        });
        let units = WorkerUnits::system(POOL).with_ctl_socket(path);
        // DENY: an lb slot and root never reach the helper
        assert!(UnitControl::start(&units, 1_065_536).is_err());
        assert!(UnitControl::start(&units, 0).is_err());
        // ALLOW: the fixed start request; then a refusal from the helper is an error
        assert!(UnitControl::start(&units, 1_000_000).is_ok());
        assert!(UnitControl::start(&units, 1_000_000).is_err());
        assert_eq!(
            helper.join().unwrap(),
            [
                vec![1_u8, 1, 0x40, 0x42, 0x0f, 0x00],
                vec![1, 1, 0x40, 0x42, 0x0f, 0x00]
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
