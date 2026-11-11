//! The trusted worker launcher's main (SEAM-16 §12.2 R-20, R-03 (c); SEAM-19 §3.5), shared by each role's
//! `nv-stx-worker-launch` bin: nv-stx-storage's (`nvstx-worker@<uid>.service`, storage slots) and nv-stx-lb's
//! (`nvstx-lbworker@<uid>.service`, lb slots; OD-EXT-04 (a)). The role supplies its own slot parse, so each launcher
//! accepts its own pool's slots only.
//!
//! | argv | action | exit |
//! |---|---|---|
//! | `--slot-uid <uid>`, the canonical decimal of a slot of the role's pool, equal to the real and effective uid and gid | connect to `/run/nv-stx/workers/<uid>.sock` (the unit binds the role's broker socket there), receive the executable fd, apply the sandbox in place and exec it as the worker | none (the worker runs), or 70 if that fails |
//! | anything else, or a uid or gid that differs | nothing: refused as the first action (R-03 (c)), never restarted | 78 |

use std::ffi::OsString;
use std::fs::File;
use std::io::stdin;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// sysexits `EX_CONFIG`: the argv or the process identity is wrong; the unit is never restarted (R-03 (c)).
const EX_CONFIG: u8 = 78;
/// sysexits `EX_SOFTWARE`: the launch failed after the identity check.
const EX_SOFTWARE: u8 = 70;

/// The runtime-library directories the unit binds read-only (SEAM-16 §12.2 R-12); those present get a Landlock
/// read-and-execute rule. The unit's empty root has no `/proc`, so they cannot be read from the process's maps.
const LIBRARY_DIRS: [&str; 4] = ["/lib", "/lib64", "/usr/lib", "/usr/lib64"];

/// A role's slot check: the slot uid of the canonical decimal `s`, or `None` when `s` is not a slot of the role's
/// pool (for example `|s| SlotUid::parse(s).map(SlotUid::get)`).
pub type SlotParse = fn(&str) -> Option<u32>;

/// The process's real and effective ids.
#[derive(Debug, Clone, Copy)]
pub struct Ids {
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
}

/// R-03 (c): the slot uid, only when the argv is exactly `--slot-uid <s>` with `parse(s)` a slot and all four ids are
/// that number. Pure: it reads no file and no environment variable.
#[must_use]
pub fn slot_of(args: &[OsString], ids: Ids, parse: SlotParse) -> Option<u32> {
    let [flag, value] = args else {
        return None;
    };
    if flag.to_str() != Some("--slot-uid") {
        return None;
    }
    let s = parse(value.to_str()?)?;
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

/// The launcher: the identity check first (nothing is opened or connected before it), then the launch. Returns only
/// on a refusal or a failed launch; on success the process is the worker.
#[must_use]
pub fn run(parse: SlotParse) -> ExitCode {
    // R-03 (c) (SEAM-16 §12.2): the first action
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let ids = Ids {
        uid: rustix::process::getuid().as_raw(),
        euid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
        egid: rustix::process::getegid().as_raw(),
    };
    let Some(slot) = slot_of(&args, ids, parse) else {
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
    let e = super::launch_in_unit(&super::socket_path(slot), &libraries, "worker", null);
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

    /// A pool of two slots, 1000 and 1001, parsed canonically (the roles' real parses are tested in their bins).
    fn two(s: &str) -> Option<u32> {
        match s {
            "1000" => Some(1000),
            "1001" => Some(1001),
            _ => None,
        }
    }

    /// DENY (R-03 (c)): a malformed argv, a uid the parse refuses, or any id that differs from the slot, root
    /// included, is refused.
    #[test]
    fn deny_a_wrong_argv_a_foreign_slot_or_identity() {
        let ok = all(1000);
        for a in [
            &[][..],
            &["--slot-uid"],
            &["--slot-uid", "1000", "extra"],
            &["--slot", "1000"],
            &["--slot-uid", "01000"],
            &["--slot-uid", "1002"],
            &["--slot-uid", "0"],
        ] {
            assert!(slot_of(&args(a), ok, two).is_none(), "{a:?}");
        }
        let good = args(&["--slot-uid", "1000"]);
        for ids in [
            all(0),
            all(1001),
            Ids { uid: 0, ..ok },
            Ids { euid: 0, ..ok },
            Ids { gid: 0, ..ok },
            Ids { egid: 0, ..ok },
        ] {
            assert!(slot_of(&good, ids, two).is_none(), "{ids:?}");
        }
    }

    /// ALLOW: a slot of the pool running as itself.
    #[test]
    fn allow_the_slot_uid_running_as_itself() {
        for uid in [1000, 1001] {
            assert_eq!(
                slot_of(&args(&["--slot-uid", &uid.to_string()]), all(uid), two),
                Some(uid)
            );
        }
    }
}
