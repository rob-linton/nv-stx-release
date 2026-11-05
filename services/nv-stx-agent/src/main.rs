//! `nv-stx-agent`: node agent and built-in management host.
//!
//! First-party edges follow SEAM-01 §3.6 (core-only: no provider, TiKV, NVIDIA, kms-core, object engine or
//! extension host runtime). `--version` reports the build information that `cargo xtask dist` embeds (SEAM-01
//! §3.16). `--config <path>` runs the service main (`lifecycle::serve`, WP-D0-04 tasks 1 and 2): `node.toml`, the
//! preset's BOM preflight over one probe snapshot, the watchdog, `READY=1` and a clean stop on `SIGTERM`. SEAM-19
//! §3.12 steps 3-10 (journal, identity, trust and mode, Binder, roles, console channel, reconcile) are later slices.
#![forbid(unsafe_code)]

// The sealed test feature `bed-probe-root` (`--probe-root`, `--preset-dir`, the test-only card-facts file; SEAM-01
// 0.58 §3.5) never enters a release build: `xtask dist` refuses it in every artifact graph, and this refuses the
// combination outright (nv-stx's B1.5 ruling keeps both).
#[cfg(all(feature = "bed-probe-root", not(debug_assertions)))]
compile_error!(
    "feature `bed-probe-root` is test-only (WP-D0-04 process tests) and is refused in a release build"
);

use std::process::ExitCode;

// WP-D0-04 slice 2: the host journal's durable store over the nv-stx-journal codec (SEAM-01 0.48); the service wires
// it in later.
#[cfg_attr(not(test), allow(dead_code))]
mod journal;

// WP-D0-05 slice S4b: the node activation claim and the node realm's accounts over the host journal (records 0x8023
// and 0x8060); the service wires it in with the routes (S4c).
#[cfg_attr(not(test), allow(dead_code))]
mod bootstrap_store;

// WP-D0-05 slice S1b: the card's identity floors over the host journal (record 0x8013, SEAM-13 §3.3); the service
// wires it in with activation (S4c).
#[cfg_attr(not(test), allow(dead_code))]
mod identity_floors;

// WP-D1-03 task 3b: reading the core updater's step journal through nv-stx-journal; the service wires it in with the
// upgrade path. Its reader's tests live in nv-stx-journal, so nothing here calls it in a test build either.
#[allow(dead_code)]
mod upgrade;

// WP-D0-04 task 9 (T4): the core footprint report over `nvstx-core.slice` (SEAM-19 0.36 §3.23), a library with its
// tests; it is served on demand once the first management or supervisor surface exists.
#[cfg_attr(not(test), allow(dead_code))]
mod footprint;

// WP-D0-04 T2d and tasks 1-2: startup step 2 (node.toml, exit 78), the BOM preflight over one probe snapshot (exit
// 69) and the service main. The items steps 3-10 will read (later slices) carry their own `dead_code` allows.
mod lifecycle;

// SEAM-01 INV-WS-66 (0.75): the seal canary's in-package row for `[mint.dev-only]` `nv-stx-agent/bed-probe-root`. The
// agent has no library target, so nothing outside it can name the constructor. The `ci` step "compile oracle (seal
// canary)" compiles this bin with `cargo rustc -- --cfg nvstx_seal_canary` and expects exactly one error on the next
// item with the feature off and none with it on. No product build sets that cfg.
#[cfg(nvstx_seal_canary)]
const _: fn(&std::path::Path) -> crate::lifecycle::probe::PlatformProber =
    crate::lifecycle::probe::PlatformProber::bed_probe_root;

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

fn main() -> ExitCode {
    ExitCode::from(lifecycle::serve::run(std::env::args_os().skip(1)))
}
