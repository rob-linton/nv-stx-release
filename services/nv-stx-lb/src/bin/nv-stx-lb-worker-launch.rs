//! `nv-stx-worker-launch` of the lb role (S2.7, SEAM-16 OD-EXT-04 (a); SEAM-16 §12.2 R-20): a second bin target of the
//! `nv-stx-lb` package, cargo name `nv-stx-lb-worker-launch` (never the storage bin's `nv-stx-worker-launch`: two bins of
//! one output name race in one target directory, cargo #6313; a train union lost its test step to that race on
//! 14 Nov 2026), installed with the lb role as `roles/lb/active/bin/nv-stx-worker-launch` and run only as
//! `ExecStart` of an `nvstx-lbworker@<uid>.service` instance, under the lb slot uid systemd set (never root). It
//! accepts lb slots only (`LbSlotUid`, [1065536, 1069631]); storage's launcher accepts storage slots only. The unit binds
//! the lb's broker socket `/run/nv-stx/lbworkers/<uid>.sock` at the launcher's fixed path. The argv, the checks and
//! the exit codes are `nv_stx_extension::sandbox::unit_launch::launcher`'s.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use nv_stx_config::worker_slots::LbSlotUid;
use nv_stx_extension::sandbox::unit_launch::launcher;

/// The lb's slot check: the canonical decimal of an lb slot.
fn lb_slot(s: &str) -> Option<u32> {
    LbSlotUid::parse(s).map(LbSlotUid::get)
}

fn main() -> ExitCode {
    launcher::run(lb_slot)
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

    /// DENY (R-03 (c)): non-canonical forms, the uids next to the lb range and every storage slot are refused, running
    /// as themselves, and so is an lb slot run as another lb uid; ALLOW: both ends of the lb range.
    #[test]
    fn the_lb_launcher_takes_lb_slots_only() {
        for (s, uid) in [
            ("1065535", 1_065_535),
            ("1069632", 1_069_632),
            ("01065536", 1_065_536),
            ("+1065536", 1_065_536),
            ("1000000", 1_000_000),
            ("1001023", 1_001_023),
            ("0", 0),
        ] {
            assert_eq!(slot_of(&argv(s), all(uid), lb_slot), None, "{s}");
        }
        assert_eq!(slot_of(&argv("1065536"), all(1_065_537), lb_slot), None);
        for uid in [1_065_536_u32, 1_069_631] {
            assert_eq!(
                slot_of(&argv(&uid.to_string()), all(uid), lb_slot),
                Some(uid)
            );
        }
    }
}
