//! `nv-stx-agent`: node agent and built-in management host.
//!
//! First-party edges follow SEAM-01 §3.6 (core-only: no provider, TiKV, NVIDIA, kms-core, object engine or
//! extension host runtime). `--version` reports the build information that `cargo xtask dist` embeds (SEAM-01
//! §3.16). `--config <path>` runs the service main (`lifecycle::serve`, WP-D0-04 tasks 1 and 2): `node.toml`, the
//! preset's BOM preflight over one probe snapshot, the watchdog, `READY=1` and a clean stop on `SIGTERM`. SEAM-19
//! §3.12 steps 3-10 (journal, identity, trust and mode, Binder, roles, console channel, reconcile) are later slices.
//! `--probe-facts` (EX-D0-02, the card dry read) is read-only: it takes the same probe snapshot with no `node.toml`,
//! preset, socket, journal, watchdog or file write, prints one `<fact>=<value>` (or `<fact> absent|unreadable|
//! ambiguous`) line per fact to stdout, and exits 0 when every required fact has a value, else 78. In a
//! `bed-probe-root` build `--probe-root <dir>` points it at a fixture root, read through the production sources.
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

// Test-only (WP-D0-04 t3c-2, SEAM-19 0.44): the frozen 0.43 NVJ1 codec, the old reader whose outcome on every
// compaction crash state is checked (`journal::old_reader`; plan §8.12 condition 4, §8.17 N-3, §8.19.4). The four files
// are byte-exact copies of `crates/nv-stx-journal/src/{frame,crc32c,header,recover}.rs` at 12bfd9671, pinned by their
// git blob ids (`journal::old_reader`'s pin test); they name each other as `crate::frame` and `crate::crc32c`, so they
// sit at the crate root, unchanged, and never compile against 0.44 code.
#[cfg(test)]
#[allow(dead_code, unreachable_pub, missing_docs, clippy::all)]
#[path = "oracle043/crc32c.rs"]
mod crc32c;
#[cfg(test)]
#[allow(dead_code, unreachable_pub, missing_docs, clippy::all)]
#[path = "oracle043/frame.rs"]
mod frame;
#[cfg(test)]
#[allow(dead_code, unreachable_pub, missing_docs, clippy::all)]
#[path = "oracle043/header.rs"]
mod header;
#[cfg(test)]
#[allow(dead_code, unreachable_pub, missing_docs, clippy::all)]
#[path = "oracle043/recover.rs"]
mod recover;

// WP-D0-05 slice S4b: the node activation claim and the node realm's accounts over the host journal (records 0x8023
// and 0x8060); the service wires it in with the routes (S4c).
#[cfg_attr(not(test), allow(dead_code))]
mod bootstrap_store;

// WP-D0-05 slice S1b: the card's identity floors over the host journal (record 0x8013, SEAM-13 §3.3); the service
// wires it in with activation (S4c).
#[cfg_attr(not(test), allow(dead_code))]
mod identity_floors;

// S1.7 dev-mode policy and S1.8 tasks 2-3: the SEAM-19 §3.21 development-mode state machine behind agent.admin.local
// and the mode the package verification policy reads.
mod devmode;

// S2.12 (SEAM-19 §3.22): the persistent supervision state file recovery tooling verifies the card against.
mod supervision_state;

// WP-D3-17 B3 (operator ruling q74 (c)): a supervised unit's development leaf, issued on the card from the held
// development root over agent.svcadmit.local.
mod service_admission;

// WP-D3-17 L1: the card's device attestation loop (OpenChallenge, evidence, SubmitEvidence with MK) and the held
// device decision L2 reads.
mod attest;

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

// WP-D0-11 task 1: the agent's nvstx.log.v1 subscriber and its bounded log file
mod log_sink;

// S1.18 slice 1: the helper's `/etc/passwd` parse, the one parser (no copy), for the CP-023 supervisor's provider
// account. The agent uses only `parse_passwd`; the rest serves the helper bin, so its unused items are allowed here.
#[allow(dead_code, unreachable_pub)]
#[path = "bin/nv-stx-helper/accounts.rs"]
mod accounts;

// S1.18 slice 2a (R-D): the one admitted-release rule, shared with the helper's UnitControl (no copy)
#[path = "bin/nv-stx-helper/release.rs"]
mod release;

mod mgmt;
// WP-D1-18 slice 1a: the recovery policy (SEAM-17 §3.19)
mod recovery;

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
