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
// S4.13 task 5 (WP-D3-13): the node's RDMA ownership records (development seeding) and the claims storage gets
mod rdma_ownership;
// S5.8 slice 9: the HAProxy reconciler on a frontend host (SEAM-12 §3.10.4)
mod frontend;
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

/// S2.13 PR-3 (the storage/SEAM-05 owner's acceptance of 13 November 2026): the agent's `dev-failpoints` is the only
/// other edge into nv-stx-mgmt-api's feature of that name, and it never reaches a release set. Runs in every build; the
/// dist half (every feature set `build_matrix` gives the agent and helper artifacts, and the resolved graphs) is
/// xtask's `s213_dist_refuses_mgmt_api_dev_failpoints_in_the_resolved_graph`.
#[cfg(test)]
mod dev_failpoints_feature_is_dev_only {
    const MANIFEST: &str = include_str!("../Cargo.toml");
    const FP: &str = "dev-failpoints";

    /// `(name, value)` of every entry of `[features]`, values joined across continuation lines.
    fn features() -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        let mut inside = false;
        for line in MANIFEST.lines() {
            let t = line.trim();
            if t.starts_with('[') && !t.starts_with("[\"") {
                inside = t == "[features]";
                continue;
            }
            if !inside || t.is_empty() || t.starts_with('#') {
                continue;
            }
            match t.split_once('=') {
                Some((k, v)) if !k.trim().starts_with('"') => {
                    out.push((k.trim().to_string(), v.trim().to_string()));
                }
                _ => {
                    if let Some(last) = out.last_mut() {
                        last.1.push_str(t);
                    }
                }
            }
        }
        out
    }

    /// The feature names one `[features]` value lists.
    fn members(value: &str) -> Vec<String> {
        value
            .split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect()
    }

    /// Every feature `root` enables in this manifest, transitively (itself included).
    fn closure(f: &[(String, String)], root: &str) -> std::collections::BTreeSet<String> {
        let mut seen = std::collections::BTreeSet::new();
        let mut stack = vec![root.to_owned()];
        while let Some(x) = stack.pop() {
            if !seen.insert(x.clone()) {
                continue;
            }
            if let Some((_, v)) = f.iter().find(|(k, _)| *k == x) {
                stack.extend(members(v));
            }
        }
        seen
    }

    /// DENY: the feature names exactly nv-stx-mgmt-api's of the same name; no other feature lists any
    /// `*/dev-failpoints` or reaches it (`default` and `generic` included); the `nv-stx-mgmt-api` dependency entry
    /// enables nothing of the kind. PRESERVE: the parser sees the declared features and the dependency entry.
    #[test]
    fn dev_failpoints_is_never_in_a_release_set() {
        let f = features();
        let own = f
            .iter()
            .find(|(k, _)| k == FP)
            .unwrap_or_else(|| panic!("harness: the feature is not declared: {f:?}"));
        assert_eq!(
            members(&own.1),
            ["nv-stx-mgmt-api/dev-failpoints"],
            "{}",
            own.1
        );
        assert!(
            f.iter().any(|(k, _)| k == "generic"),
            "harness: generic: {f:?}"
        );
        for (k, v) in &f {
            if k != FP {
                assert!(
                    !members(v)
                        .iter()
                        .any(|m| m == FP || m.ends_with("/dev-failpoints")),
                    "{k} = {v}"
                );
                assert!(!closure(&f, k).contains(FP), "{k} reaches {FP}");
            }
        }
        for set in ["default", "generic"] {
            let c = closure(&f, set);
            assert!(!c.contains(FP), "{set} reaches {FP}: {c:?}");
        }
        let mut dep_lines = 0;
        let mut in_dep_table = false;
        for line in MANIFEST.lines().map(str::trim) {
            if line.starts_with('[') {
                in_dep_table = line.ends_with("dependencies.nv-stx-mgmt-api]");
                dep_lines += usize::from(in_dep_table);
                continue;
            }
            let inline =
                line.starts_with("nv-stx-mgmt-api ") || line.starts_with("nv-stx-mgmt-api=");
            dep_lines += usize::from(inline);
            if inline || in_dep_table {
                assert!(!line.contains("dev-failpoints"), "{line}");
            }
        }
        assert!(
            dep_lines >= 1,
            "harness: no nv-stx-mgmt-api dependency entry seen"
        );
    }
}
