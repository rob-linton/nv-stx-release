//! `nv-stx-worker-launch`: the trusted worker launcher (SEAM-16 §12.2 R-20; SEAM-19 §3.5), a second bin target of the
//! `nv-stx-storage` package (R-30's artifact form, XO ruling of 10 November 2026), installed with the storage role
//! as `roles/storage/active/bin/nv-stx-worker-launch` and run only as `ExecStart` of an `nvstx-worker@<uid>.service`
//! instance, under the slot uid systemd set (never root). It accepts storage slots only (`SlotUid`); the lb role
//! ships its own launcher for its own slots. The argv, the checks and the exit codes are
//! `nv_stx_extension::sandbox::unit_launch::launcher`'s.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use nv_stx_config::worker_slots::SlotUid;
use nv_stx_extension::sandbox::unit_launch::launcher;

/// Storage's slot check: the canonical decimal of a storage slot.
fn storage_slot(s: &str) -> Option<u32> {
    SlotUid::parse(s).map(SlotUid::get)
}

/// sysexits `EX_SOFTWARE`, the launcher's own code for a failure after its checks: the process default could not be set.
#[cfg(feature = "provider-cp-019")]
const EX_SOFTWARE: u8 = 70;

fn main() -> ExitCode {
    // Rule (SEAM-01 INV-WS-52): this package's rustls carries the `ring` provider, so every artifact of it installs
    // aws-lc-rs as the process default first, as `nv-stx-storage` does (S2.7 3e: the shipped resolver starts every
    // bound worker through this bin, so it ships in the storage dist). It only sets an in-process default: nothing is
    // opened or connected before the identity check (R-03 (c)).
    #[cfg(feature = "provider-cp-019")]
    if nv_stx_cp_019_tikv_metadata::client::install_crypto_provider().is_err() {
        return ExitCode::from(EX_SOFTWARE);
    }
    launcher::run(storage_slot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use launcher::{Ids, slot_of};
    use std::ffi::OsString;

    fn argv(uid: &str) -> Vec<OsString> {
        ["--slot-uid", uid].iter().map(OsString::from).collect()
    }

    fn all(id: u32) -> Ids {
        Ids {
            uid: id,
            euid: id,
            gid: id,
            egid: id,
        }
    }

    /// DENY (R-03 (c)): non-canonical forms, the uids next to the range and every lb slot are refused, running as
    /// themselves; ALLOW: both ends of the storage range.
    #[test]
    fn the_storage_launcher_takes_storage_slots_only() {
        for (s, uid) in [
            ("999999", 999_999),
            ("1001024", 1_001_024),
            ("01000042", 1_000_042),
            ("+1000042", 1_000_042),
            ("1065536", 1_065_536),
            ("1069631", 1_069_631),
            ("0", 0),
        ] {
            assert_eq!(slot_of(&argv(s), all(uid), storage_slot), None, "{s}");
        }
        for uid in [1_000_000_u32, 1_000_042, 1_001_023] {
            assert_eq!(
                slot_of(&argv(&uid.to_string()), all(uid), storage_slot),
                Some(uid)
            );
        }
    }
}
