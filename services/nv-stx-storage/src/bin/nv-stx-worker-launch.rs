//! `nv-stx-worker-launch`: the trusted worker launcher (SEAM-16 §12.2 R-20; SEAM-19 §3.5), a second bin target of the
//! `nv-stx-storage` package (R-30's artifact form, XO ruling of 10 November 2026), installed with the storage role
//! as `roles/storage/active/bin/nv-stx-worker-launch` and run only as `ExecStart` of an `nvstx-worker@<uid>.service`
//! instance (or, for the lb's slots, of an `nvstx-lbworker@<uid>.service` instance, OD-EXT-04 (a)), under the slot uid
//! systemd set (never root).
//!
//! | argv | action | exit |
//! |---|---|---|
//! | `--slot-uid <uid>`, the canonical decimal of a storage or lb slot, equal to the real and effective uid and gid | connect to `/run/nv-stx/workers/<uid>.sock` (an lb unit binds its lb socket there), receive the executable fd, apply the sandbox in place and exec it as the worker | none (the worker runs), or 70 if that fails |
//! | anything else, or a uid or gid that differs | nothing: refused as the first action (R-03 (c)), never restarted | 78 |
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs::File;
use std::io::stdin;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nv_stx_config::worker_slots::{LbSlotUid, SlotUid};
use nv_stx_extension::sandbox::unit_launch;

/// sysexits `EX_CONFIG`: the argv or the process identity is wrong; the unit is never restarted (R-03 (c)).
const EX_CONFIG: u8 = 78;
/// sysexits `EX_SOFTWARE`: the launch failed after the identity check.
const EX_SOFTWARE: u8 = 70;

/// The runtime-library directories the unit binds read-only (SEAM-16 §12.2 R-12); those present get a Landlock
/// read-and-execute rule. The unit's empty root has no `/proc`, so they cannot be read from the process's maps.
const LIBRARY_DIRS: [&str; 4] = ["/lib", "/lib64", "/usr/lib", "/usr/lib64"];

/// The process's real and effective ids.
#[derive(Debug, Clone, Copy)]
struct Ids {
    uid: u32,
    euid: u32,
    gid: u32,
    egid: u32,
}

/// R-03 (c): the slot uid, only when the argv is exactly `--slot-uid <canonical decimal>` of a storage slot or an lb
/// slot (OD-EXT-04 (a): the lb's `nvstx-lbworker@<uid>.service` runs this launcher too, with its broker socket bound
/// at the same path) and all four ids are that number. Pure: it reads no file and no environment variable.
fn slot_of(args: &[OsString], ids: Ids) -> Option<u32> {
    let [flag, value] = args else {
        return None;
    };
    if flag.to_str() != Some("--slot-uid") {
        return None;
    }
    let value = value.to_str()?;
    let s = SlotUid::parse(value)
        .map(SlotUid::get)
        .or_else(|| LbSlotUid::parse(value).map(LbSlotUid::get))?;
    (ids.uid == s && ids.euid == s && ids.gid == s && ids.egid == s).then_some(s)
}

/// fd 0 as the worker's `/dev/null` (the unit's `StandardInput=null`), refused if it is anything else.
fn devnull() -> Option<OwnedFd> {
    let fd = stdin().as_fd().try_clone_to_owned().ok()?;
    let file = File::from(fd);
    let m = file.metadata().ok()?;
    let rdev = m.rdev();
    (m.file_type().is_char_device() && rustix::fs::major(rdev) == 1 && rustix::fs::minor(rdev) == 3)
        .then(|| OwnedFd::from(file))
}

#[allow(
    clippy::print_stderr,
    reason = "the launcher has no telemetry subscriber: one line to the unit's journal, then exit"
)]
fn refuse(code: u8, why: &str) -> ExitCode {
    eprintln!("nv-stx-worker-launch: {why}");
    ExitCode::from(code)
}

fn main() -> ExitCode {
    // R-03 (c) (SEAM-16 §12.2): the first action; nothing is opened or connected before it
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let ids = Ids {
        uid: rustix::process::getuid().as_raw(),
        euid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
        egid: rustix::process::getegid().as_raw(),
    };
    let Some(slot) = slot_of(&args, ids) else {
        return refuse(
            EX_CONFIG,
            "refused: the argv is not --slot-uid <slot>, or the process is not that slot's uid and gid",
        );
    };
    let Some(null) = devnull() else {
        return refuse(EX_SOFTWARE, "fd 0 is not /dev/null");
    };
    let libraries: Vec<PathBuf> = LIBRARY_DIRS
        .iter()
        .map(Path::new)
        .filter(|p| p.is_dir())
        .map(Path::to_path_buf)
        .collect();
    let e =
        unit_launch::launch_in_unit(&unit_launch::socket_path(slot), &libraries, "worker", null);
    refuse(EX_SOFTWARE, &format!("launch failed: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    fn all(id: u32) -> Ids {
        Ids {
            uid: id,
            euid: id,
            gid: id,
            egid: id,
        }
    }

    /// DENY (R-03 (c), T-01's launcher half): a malformed or out-of-range argv, or any id that differs from the slot,
    /// root included, is refused before anything is opened.
    #[test]
    fn deny_a_wrong_argv_or_identity_is_refused() {
        let ok = all(1_000_042);
        for a in [
            &[][..],
            &["--slot-uid"],
            &["--slot-uid", "1000042", "extra"],
            &["--slot", "1000042"],
            &["--slot-uid", "01000042"],
            &["--slot-uid", "+1000042"],
            &["--slot-uid", " 1000042"],
            &["--slot-uid", "999999"],
            &["--slot-uid", "1001024"],
            &["--slot-uid", "1065535"],
            &["--slot-uid", "1069632"],
            &["--slot-uid", "01065536"],
            &["--slot-uid", "0"],
            &["--slot-uid", "../x"],
        ] {
            assert!(slot_of(&args(a), ok).is_none(), "{a:?}");
        }
        let good = args(&["--slot-uid", "1000042"]);
        for ids in [
            all(0),
            all(1_000_043),
            Ids { uid: 0, ..ok },
            Ids { euid: 0, ..ok },
            Ids { gid: 0, ..ok },
            Ids { egid: 0, ..ok },
        ] {
            assert!(slot_of(&good, ids).is_none(), "{ids:?}");
        }
    }

    /// ALLOW: the canonical slot with matching ids, at both ends of the storage range and of the lb range.
    #[test]
    fn allow_the_slot_uid_running_as_itself() {
        for uid in [1_000_000, 1_000_042, 1_001_023, 1_065_536, 1_069_631] {
            let got = slot_of(&args(&["--slot-uid", &uid.to_string()]), all(uid));
            assert_eq!(got, Some(uid));
        }
        // DENY: an lb slot argv run as a different lb uid
        assert_eq!(
            slot_of(&args(&["--slot-uid", "1065536"]), all(1_065_537)),
            None
        );
    }
}
