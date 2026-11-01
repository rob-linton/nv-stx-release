//! `LandlockRule` → Landlock ABI v1 access masks (SEAM-16 0.3 §3.21 "Filesystem"; design note §3.1).
//!
//! Pure data; `sandbox::spawn` creates the rule set and restricts the child. The rule set handles every ABI v1
//! filesystem right, so a right no rule grants is denied everywhere. [DESIGN] The prototype handles the ABI v1 rights
//! only. The development card now runs Ubuntu 24.04.4 with kernel 6.8.0-1030-bluefield (operator decision D26). That
//! kernel offers a later Landlock ABI, whose added rights (truncate, network, ioctl, scopes) a v1 rule set leaves
//! unhandled and therefore unrestricted. Choosing the ABI to handle is a SEAM-16 §3.21 question for Gate B2, and
//! the card qualification records the ABI the kernel reports.

use super::policy::LandlockRule;

/// `LANDLOCK_ACCESS_FS_EXECUTE`.
pub const EXECUTE: u64 = 1 << 0;
/// `LANDLOCK_ACCESS_FS_WRITE_FILE`.
pub const WRITE_FILE: u64 = 1 << 1;
/// `LANDLOCK_ACCESS_FS_READ_FILE`.
pub const READ_FILE: u64 = 1 << 2;
/// `LANDLOCK_ACCESS_FS_READ_DIR`.
pub const READ_DIR: u64 = 1 << 3;
/// `LANDLOCK_ACCESS_FS_REMOVE_DIR`.
pub const REMOVE_DIR: u64 = 1 << 4;
/// `LANDLOCK_ACCESS_FS_REMOVE_FILE`.
pub const REMOVE_FILE: u64 = 1 << 5;
/// `LANDLOCK_ACCESS_FS_MAKE_DIR`.
pub const MAKE_DIR: u64 = 1 << 7;
/// `LANDLOCK_ACCESS_FS_MAKE_REG`.
pub const MAKE_REG: u64 = 1 << 8;
/// Every ABI v1 filesystem right (`EXECUTE` … `MAKE_SYM`, bits 0-12).
pub const HANDLED_V1: u64 = (1 << 13) - 1;

/// The rights a rule grants beneath its path.
pub fn access(rule: LandlockRule) -> u64 {
    match rule {
        LandlockRule::PackageReadExecute | LandlockRule::LibrariesReadExecute => {
            EXECUTE | READ_FILE | READ_DIR
        }
        LandlockRule::ScratchReadWrite => {
            READ_FILE | READ_DIR | WRITE_FILE | REMOVE_DIR | REMOVE_FILE | MAKE_DIR | MAKE_REG
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landlock_masks() {
        for r in [
            LandlockRule::PackageReadExecute,
            LandlockRule::LibrariesReadExecute,
        ] {
            // read and execute only: no write, remove or create right on the package or the libraries
            assert_eq!(access(r) & (WRITE_FILE | REMOVE_FILE | MAKE_REG), 0);
            assert_ne!(access(r) & EXECUTE, 0);
        }
        let s = access(LandlockRule::ScratchReadWrite);
        assert_eq!(s & EXECUTE, 0, "scratch is never executable");
        assert_ne!(s & WRITE_FILE, 0);
        // every granted right is a handled right
        for r in [
            LandlockRule::PackageReadExecute,
            LandlockRule::ScratchReadWrite,
        ] {
            assert_eq!(access(r) & !HANDLED_V1, 0);
        }
    }
}
