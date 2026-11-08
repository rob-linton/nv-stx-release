//! `ci`'s "core release gates" step: the two gates that kept main from building its own core package on 8 November 2026
//! while every train stayed green, run on every train member (XO order, 8 November 2026).
//!
//! 1. SEAM-01 INV-WS-09 at the linked-artifact level: each core-only binary (`[core-only] bins`) is built as `xtask dist`
//!    builds it, one package per invocation with its default features, and `dist::check_linked` reads the crates its
//!    symbols name, exactly as `dist` does. A crate outside the binary's `[artifacts]` list (the helper's rule), or a
//!    banned crate in any core-only binary, fails the step. This is the check that refused main's helper after #1323.
//! 2. SEAM-01 §3.21 stamps: `dist`'s own stamp gate. Drift (an inconsistent tree) fails the step. Pending fragments are
//!    reported, never refused: under PROCESS: pilot rule 3 every code PR may add one and the daily docs stamp applies
//!    them, so refusing them here would refuse every such PR. `package-core`'s strict gate stays where it is.
//!
//! The build is the dev profile (the step shares the train's warm target directory); symbol names carry the defining
//! crate in both profiles, and a dev build keeps every symbol a release build keeps, so it is never laxer than `dist`.

use crate::dist::{check_linked, symbol_crates};
use crate::layers::Layers;
use crate::seam_stamp::{StampState, stamp_state};
use crate::util::{Findings, run_status};
use anyhow::{Context, Result};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The package that holds each core-only binary (bins of `nv-stx-agent` share its manifest).
pub fn package_of(bin: &str) -> &str {
    match bin {
        "nv-stx-helper" => "nv-stx-agent",
        other => other,
    }
}

/// The step's verdict from what it read: the crates each core-only binary links, and the tree's stamp state.
pub fn decide(
    linked: &[(String, BTreeSet<String>)],
    layers: &Layers,
    stamp: &StampState,
) -> Findings {
    let mut f = Findings::default();
    for (bin, crates) in linked {
        check_linked(bin, crates, layers, &mut f);
    }
    match stamp {
        StampState::Clean => {}
        StampState::Pending(n) => f.warn(format!(
            "stamps pending: {n} changelog fragment(s); the daily docs stamp applies them before package-core can run"
        )),
        StampState::Drift(v) => f.err(format!(
            "seam stamps drift (an inconsistent tree, SEAM-01 §3.21), so no core package can be built: {}",
            v.join("; ")
        )),
    }
    f
}

/// Builds each core-only binary, reads its symbols, and prints the verdict. `Ok(false)` fails the step.
pub fn run(root: &Path, jobs: &Option<String>) -> Result<bool> {
    let layers = Layers::load(root)?;
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"));
    let mut packages: Vec<&str> = layers
        .core_only
        .bins
        .iter()
        .map(|b| package_of(b))
        .collect();
    packages.dedup();
    for pkg in &packages {
        let mut c = Command::new("cargo");
        c.current_dir(root)
            .args(["build", "--locked", "-p", pkg, "--bins"]);
        if let Some(j) = jobs {
            c.args(["-j", j]);
        }
        if !run_status(&mut c)? {
            println!("  error: building {pkg} failed");
            return Ok(false);
        }
    }
    let mut linked = Vec::new();
    for bin in &layers.core_only.bins {
        let path = target.join("debug").join(bin);
        let data = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let crates = symbol_crates(&data);
        println!(
            "  {bin}: {} first-party crate(s) in its symbols",
            crates.len()
        );
        linked.push((bin.clone(), crates));
    }
    let f = decide(&linked, &layers, &stamp_state(root));
    for w in &f.warnings {
        println!("  note: {w}");
    }
    for e in &f.errors {
        println!("  error: {e}");
    }
    Ok(f.errors.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layers() -> Layers {
        Layers::parse(include_str!("../../../schemas/workspace/layers.toml")).unwrap()
    }
    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }
    /// The helper as #1323 linked it: the crates its symbols named at 365bb9de1 and 7ea3bded8.
    fn helper_as_built() -> BTreeSet<String> {
        set(&[
            "nv_stx_helper",
            "nv_stx_runtime",
            "nv_stx_config",
            "nv_stx_package",
            "nv_stx_types",
            "nv_stx_errors",
            "nv_stx_journal",
            "nv_stx_net",
            "nv_stx_dcbor",
            "nv_stx_mgmt_api",
        ])
    }

    /// DENY: a core-only binary linking a crate outside its `[artifacts]` list fails the step, and so does drift.
    #[test]
    fn a_crate_outside_the_allowlist_or_stamp_drift_fails_the_step() {
        let mut linked = helper_as_built();
        linked.insert("nv_stx_kernel".to_owned());
        let f = decide(
            &[("nv-stx-helper".to_owned(), linked)],
            &layers(),
            &StampState::Clean,
        );
        assert!(
            f.has("nv-stx-helper contains code of nv-stx-kernel, outside its [artifacts] list")
        );
        let banned = set(&["nv_stx_agent", "nv_stx_kms_core"]);
        let f = decide(
            &[("nv-stx-agent".to_owned(), banned)],
            &layers(),
            &StampState::Clean,
        );
        assert!(
            !f.errors.is_empty(),
            "a banned crate in a core-only binary fails: {f:?}"
        );
        let f = decide(
            &[("nv-stx-helper".to_owned(), helper_as_built())],
            &layers(),
            &StampState::Drift(vec!["SEAM-03 version row".to_owned()]),
        );
        assert!(f.has("seam stamps drift"));
    }

    /// ALLOW: the helper as #1323 built it passes against today's list, and pending fragments only note.
    #[test]
    fn the_listed_crates_and_pending_fragments_pass() {
        let f = decide(
            &[("nv-stx-helper".to_owned(), helper_as_built())],
            &layers(),
            &StampState::Pending(7),
        );
        assert!(f.errors.is_empty(), "{f:?}");
        assert!(f.warnings.iter().any(|w| w.contains("stamps pending: 7")));
        let f = decide(&[], &layers(), &StampState::Clean);
        assert!(f.errors.is_empty() && f.warnings.is_empty());
    }

    #[test]
    fn every_core_only_binary_has_a_package() {
        for bin in &layers().core_only.bins {
            assert!(
                layers()
                    .core_only
                    .packages
                    .iter()
                    .any(|p| p == package_of(bin)),
                "{bin}"
            );
        }
    }
}
