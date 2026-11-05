//! `bed-pool-init`: writes the development bed's pool root (`<mount>/nv-stx/`, `LOCK`, `t/`, the allocation
//! directories, one `ALLOC.desc` per allocation and `POOL.desc` last) on an existing, mounted, empty-of-nv-stx XFS
//! filesystem. Test tooling (SEAM-01 INV-WS-50): `dist --example` builds it as `artifact_kind = "example"`, it is never
//! packaged, and it stands in on the bed only for SEAM-04's adopt action (§3.2), which has no implementation yet
//! (OD-PF-06).
//!
//! - It never formats, mounts, wipes or cleans anything, and it refuses (exit 1, nothing written) unless the mount,
//!   its device, mount ID, filesystem type and udev fs UUID all match the flags, the device is not excluded, no
//!   descriptor exists and `nv-stx/` is absent or empty, 0700 and the caller's.
//! - The pool is development-only with flush profile 99 (INV-PF-42). Results on it are development storage evidence
//!   only (D24), never provisioning, durability or card-owned-disk evidence.
//! - `allocation_id`, `provisioning_policy_id` and `granted_by_capability` are drawn here from the OS random source
//!   (plan §7a, lane nv-stx's ruling): bed stand-ins, not their SEAM-02 issuers' IDs. The two audit links name no
//!   policy or capability, and nothing may read them as authority.
//! - The `--fs-uuid` value must come from the superblock (`blkid -p -s UUID`, `xfs_admin -u`), run separately: the
//!   tool compares it with udev's `ID_FS_UUID`, so a value copied from udev would compare udev with itself.
//!
//! Exit codes: 0 written (one JSON line on stdout), 1 refused (the kind on stderr), 2 usage.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a command-line tool reports on its own streams

mod args;
mod init;

use std::process::ExitCode;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

fn main() -> ExitCode {
    let argv: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect();
    let Ok(argv) = argv else {
        eprintln!("bed-pool-init: an argument is not UTF-8\n{}", args::USAGE);
        return ExitCode::from(2);
    };
    let args = match args::parse(&argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("bed-pool-init: {e}\n{}", args::USAGE);
            return ExitCode::from(2);
        }
    };
    // every ID is drawn before any write; a random-source failure refuses with nothing written
    let rng = SystemRandom::new();
    let ids = match init::draw(args.allocations.len(), &mut |b| rng.fill(b).map_err(|_| ())) {
        Ok(ids) => ids,
        Err(r) => {
            eprintln!("bed-pool-init: refused ({}): {}", r.kind.as_str(), r.detail);
            return ExitCode::from(1);
        }
    };
    let (outcome, _trace) = init::run(&args, &init::HostView::card(), &ids, &mut |_, _| false);
    match outcome {
        Ok(rep) => {
            println!("{}", init::report_json(&args, &ids, &rep));
            ExitCode::SUCCESS
        }
        Err(r) => {
            eprintln!("bed-pool-init: refused ({}): {}", r.kind.as_str(), r.detail);
            ExitCode::from(1)
        }
    }
}
