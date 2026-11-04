//! `nv-stx-agent`: node agent and built-in management host (skeleton created by WP-M0-02).
//!
//! First-party edges follow SEAM-01 §3.6 (core-only: no provider, TiKV, NVIDIA, kms-core, object engine or
//! extension host runtime). The skeleton only answers `--version` with the build information that
//! `cargo xtask dist` embeds (SEAM-01 §3.16), so WP-M0-03 task 8 can run it on the card behind the guard.
//! Every other invocation exits 69 (unavailable): the service itself arrives with WP-D0-04..-09.
#![forbid(unsafe_code)]

use std::process::ExitCode;

// WP-D0-04 slice 2: the host journal's durable store over the nv-stx-journal codec (SEAM-01 0.48); the service wires
// it in later.
#[cfg_attr(not(test), allow(dead_code))]
mod journal;

// WP-D0-05 slice S4b: the node activation claim and the node realm's accounts over the host journal (records 0x8023
// and 0x8060); the service wires it in with the routes (S4c).
#[cfg_attr(not(test), allow(dead_code))]
mod bootstrap_store;

// WP-D1-03 task 3b: reading the core updater's step journal through nv-stx-journal; the service wires it in with the
// upgrade path. Its reader's tests live in nv-stx-journal, so nothing here calls it in a test build either.
#[allow(dead_code)]
mod upgrade;

// WP-D0-04 T2d: startup step 2 (node.toml, exit 78) and the BOM preflight over one probe snapshot (exit 69); the
// service main wires them in when it lands.
#[cfg_attr(not(test), allow(dead_code))]
mod lifecycle;

mod build_info {
    //! Build information embedded by `cargo xtask dist` through `option_env!` (SEAM-01 §3.16).

    /// Git commit of the source tree, or `unknown` outside `xtask dist`.
    pub(crate) const SOURCE_REVISION: &str = match option_env!("NV_STX_SOURCE_REVISION") {
        Some(v) => v,
        None => "unknown",
    };
    /// `release` or `dev`.
    pub(crate) const BUILD_PROFILE: &str = match option_env!("NV_STX_BUILD_PROFILE") {
        Some(v) => v,
        None => "unknown",
    };
    /// SHA-256 of `Cargo.lock`.
    pub(crate) const LOCK_SHA256: &str = match option_env!("NV_STX_LOCK_SHA256") {
        Some(v) => v,
        None => "unknown",
    };
    /// First line of `rustc -V`.
    pub(crate) const TOOLCHAIN: &str = match option_env!("NV_STX_TOOLCHAIN") {
        Some(v) => v,
        None => "unknown",
    };
}

/// sysexits `EX_UNAVAILABLE`: never restarted by the supervisor (SEAM-19 INV-DEP-30).
const EX_UNAVAILABLE: u8 = 69;

fn main() -> ExitCode {
    let arg = std::env::args().nth(1);
    if arg.as_deref() == Some("--version") {
        #[allow(clippy::print_stdout)]
        // the --version contract is a stdout report; services log nothing else
        {
            println!("nv-stx-agent {}", env!("CARGO_PKG_VERSION"));
            println!("source_revision={}", build_info::SOURCE_REVISION);
            println!("build_profile={}", build_info::BUILD_PROFILE);
            println!("lock_sha256={}", build_info::LOCK_SHA256);
            println!("toolchain={}", build_info::TOOLCHAIN);
        }
        return ExitCode::SUCCESS;
    }
    #[allow(clippy::print_stderr)] // no telemetry subscriber exists in the skeleton
    {
        eprintln!("nv-stx-agent: skeleton build (WP-M0-02); only --version is implemented");
    }
    ExitCode::from(EX_UNAVAILABLE)
}
