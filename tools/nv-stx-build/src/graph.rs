//! The resolved artifact graph (`cargo tree`) and the policy-free graph rules (SEAM-01 §3.9, §3.15). Moved from
//! `tools/xtask` `dist` in 0.15 (INV-WS-56).

use std::collections::BTreeMap;

/// One package of the resolved artifact graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Node {
    /// Name.
    pub name: String,
    /// Version.
    pub version: String,
    /// Resolved features.
    pub features: Vec<String>,
}

/// Parses `cargo tree -e normal --prefix none -f '{p}|{f}'` output.
pub fn parse_tree(out: &str) -> Vec<Node> {
    let mut seen = BTreeMap::new();
    for line in out.lines() {
        let line = line.trim_end_matches(" (*)");
        let Some((p, feats)) = line.split_once('|') else {
            continue;
        };
        let mut it = p.split_whitespace();
        let (Some(name), Some(ver)) = (it.next(), it.next()) else {
            continue;
        };
        let features: Vec<String> = feats
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
            .collect();
        seen.entry(name.to_owned()).or_insert(Node {
            name: name.to_owned(),
            version: ver.trim_start_matches('v').to_owned(),
            features,
        });
    }
    seen.into_values().collect()
}

/// Feature names that may never be resolved in a release artifact (SEAM-01 §3.9; INV-WS-15, -16). Since 0.49 this
/// includes `bed-test-pki`, the bed tests' scratch CA (SEAM-13 §3.15a), and since 0.58 `bed-probe-root`, the agent's
/// test-only probe-root injection (SEAM-19 §3.27); `xtask dist` also refuses every
/// `layers.toml` `[mint.dev-only]` key by itself, so this list is the belt, not the only copy.
pub fn forbidden_feature(name: &str) -> bool {
    [
        "insecure",
        "no-verify",
        "skip-",
        "allow-unsigned",
        "disable-auth",
        "fake-",
    ]
    .iter()
    .any(|p| name.starts_with(p))
        || [
            "dev-mode",
            "test-doubles",
            "hazmat",
            "deterministic-rng",
            "bed-test-pki",
            // since SEAM-01 0.58: the agent's sealed probe-root injection (SEAM-19 §3.27), command-line only
            "bed-probe-root",
            // operator ruling q74 (c), 9 November 2026: nv-stx-verifier's host development verifier (`serve`, which
            // loads a card's development root off the card), a command-line development tool, never in an artifact
            "dev-host-verifier",
            // storage's bench ceiling (XO GO 8 November 2026): acknowledges a PUT before its publication, not
            // crash-safe; a bench build is a plain `cargo build`, never an artifact
            "bench-ack-before-publish",
            // storage's SEAM-05 §3.29 `io.w7.after_ack` failpoint (S6.20 E3) and the agent's SEAM-17 §3.18.6 fault
            // points: never a release artifact; a fault point, so `xtask dist` admits it in a `dev` (development_only)
            // build only (`audit_built_graph`, S2.13)
            "dev-failpoints",
        ]
        .contains(&name)
}

/// A fault-point feature: the name rule `nv-stx-package::assemble::is_development_only` uses (`failpoint*`, and
/// `dev-failpoints`, the feature SEAM-17 §3.18.6 names, WP-D1-11). Such a build is `development_only`, so a release
/// artifact never resolves one on any package of its graph.
pub fn failpoint_feature(name: &str) -> bool {
    name.starts_with("failpoint") || name == "dev-failpoints"
}

/// Third-party crates of the test tier only (SEAM-01 0.33, INV-WS-59): the AWS SDK for Rust of the DEV-0 S3 test
/// driver. They are dev-dependencies of `nv-stx-scenarios` and may never be resolved in a release graph. `aws-lc-rs`
/// and `aws-lc-sys` (the workspace's crypto provider) are not SDK crates and never match.
pub fn test_tier_crate(name: &str) -> bool {
    name.starts_with("aws-sdk-")
        || name.starts_with("aws-smithy-")
        || [
            "aws-sigv4",
            "aws-runtime",
            "aws-types",
            "aws-credential-types",
            "aws-config",
        ]
        .contains(&name)
}

/// Features of a release-graph crate that only a test-tier crate turns on (SEAM-01 0.33, §3.10, §3.14):
/// aws-smithy-checksums enables crc-fast's default `ffi` (C ABI exports) and `panic-handler`, which the workspace pin
/// keeps off.
pub fn test_tier_feature(name: &str, feature: &str) -> bool {
    name == "crc-fast" && (feature == "ffi" || feature == "panic-handler")
}

/// First-party test-hook features (SEAM-15 OD-KEY-07 (b)): `nv-stx-secret-mem/test-hooks` exposes the locked arena's
/// address range, a slot's raw bytes as a heap copy (`raw_slot`) and a slot-to-arena handle, for the memory tests of
/// nv-stx-kms-core and nv-stx-kms-client, whose `[dev-dependencies]` alone enable it. A shipped graph never holds it.
/// It is not a `layers.toml` `[mint.dev-only]` seal because `xtask dist --example` audits an example's `normal,dev`
/// graph with the seals, and the off-card examples (`kms-feasibility`, `kms-client-canary`) legitimately hold it.
pub fn test_hook_feature(name: &str, feature: &str) -> bool {
    name == "nv-stx-secret-mem" && feature == "test-hooks"
}

/// The INV-WS-59 findings of one resolved release graph: every test-tier crate, test-tier feature and first-party
/// test-hook feature in it. Callers apply it to shipped graphs only: `xtask dist` for a binary (never `--example`) and
/// `check-deps` for every `[artifacts]` package on every build dist accepts.
pub fn test_tier_findings(nodes: &[Node]) -> Vec<String> {
    let mut out = Vec::new();
    for n in nodes {
        if test_tier_crate(&n.name) {
            out.push(format!(
                "test-tier crate {} {} is in the graph",
                n.name, n.version
            ));
        }
        for feat in n.features.iter().filter(|f| test_tier_feature(&n.name, f)) {
            out.push(format!(
                "{}/{feat} is resolved (only the test-tier S3 driver's aws-smithy-checksums enables it)",
                n.name
            ));
        }
        for feat in n.features.iter().filter(|f| test_hook_feature(&n.name, f)) {
            out.push(format!(
                "{}/{feat} is resolved (a test hook: raw secret-slot bytes; only the [dev-dependencies] of \
                 nv-stx-kms-core and nv-stx-kms-client may enable it)",
                n.name
            ));
        }
    }
    out
}

/// True when the first line of `rustc -V`/`-vV` is exactly release `channel` (`rustc 1.98.1 (…)`, not `1.98.10`).
pub fn rustc_matches_pin(rustc_v: &str, channel: &str) -> bool {
    rustc_v
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("rustc "))
        .and_then(|l| l.split_whitespace().next())
        .is_some_and(|v| v == channel)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, features: &[&str]) -> Node {
        Node {
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            features: features.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    /// CT-WS-06 (SEAM-01 0.49), the predicate. DENY: the test-tooling names, `bed-test-pki` (the bed's scratch CA)
    /// among them, and the prefixes. PRESERVE: the bed build's product features `bed-files` and `bed-file-identity`,
    /// and names that only contain a forbidden word.
    #[test]
    fn ct_ws_06_forbidden_feature_names() {
        for f in [
            "test-doubles",
            "hazmat",
            "deterministic-rng",
            "dev-mode",
            "bed-test-pki",
            "bed-probe-root",
            "dev-host-verifier",
            "bench-ack-before-publish",
            "dev-failpoints",
            "insecure-tls",
            "skip-verify",
            "fake-clock",
        ] {
            assert!(forbidden_feature(f), "{f}");
        }
        for f in [
            "bed-files",
            "bed-file-identity",
            "devmode-view",
            "my-test-doubles",
            "bed-test-pki-extra",
            "bed-probe-root-extra",
            "dev-host-verifier-extra",
            "bench-ack-before-publish-extra",
            "dev-failpoints-extra",
        ] {
            assert!(!forbidden_feature(f), "{f}");
        }
    }

    /// CT-WS-59 (SEAM-01 0.33, INV-WS-59), the predicate. DENY: every SDK crate of the driver's graph, and crc-fast
    /// with `ffi` or `panic-handler`. PRESERVE: the workspace's crypto provider (`aws-lc-rs`, `aws-lc-sys`, whose names
    /// also start with `aws-`), crc-fast with its pinned `std`/`alloc` features, and an unrelated `ffi` feature.
    #[test]
    fn ct_ws_59_test_tier_predicate() {
        for n in [
            "aws-sdk-s3",
            "aws-sdk-kms",
            "aws-smithy-http-client",
            "aws-smithy-types",
            "aws-smithy-runtime-api-macros",
            "aws-sigv4",
            "aws-runtime",
            "aws-types",
            "aws-credential-types",
            "aws-config",
        ] {
            assert!(test_tier_crate(n), "{n}");
            assert_eq!(test_tier_findings(&[node(n, &[])]).len(), 1, "{n}");
        }
        for n in [
            "aws-lc-rs",
            "aws-lc-sys",
            "aws-lc-fips-sys",
            "rustls",
            "hyper",
            "crc-fast",
        ] {
            assert!(!test_tier_crate(n), "{n}");
        }
        let f = test_tier_findings(&[node("crc-fast", &["std", "ffi", "panic-handler"])]);
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f[0].contains("crc-fast/ffi"), "{f:?}");
        assert!(
            test_tier_findings(&[
                node("crc-fast", &["std", "alloc", "digest"]),
                node("aws-lc-rs", &["aws-lc-sys", "alloc"]),
                node("other", &["ffi", "panic-handler"]),
            ])
            .is_empty()
        );
    }

    /// SEAM-15 OD-KEY-07 (b), the test-hook predicate on shipped graphs. DENY: a graph whose nv-stx-secret-mem
    /// resolves `test-hooks` (alone or beside `inherited-fd`). ALLOW: nv-stx-secret-mem with no feature (lb, storage)
    /// or `inherited-fd` (the KMS binary), and a `test-hooks` feature of any other crate.
    #[test]
    fn secret_mem_test_hooks_refused_in_a_shipped_graph() {
        for feats in [&["test-hooks"][..], &["inherited-fd", "test-hooks"][..]] {
            let f = test_tier_findings(&[node("nv-stx-secret-mem", feats)]);
            assert_eq!(f.len(), 1, "DENY {feats:?}: {f:?}");
            assert!(f[0].contains("nv-stx-secret-mem/test-hooks"), "{f:?}");
        }
        assert!(
            test_tier_findings(&[
                node("nv-stx-secret-mem", &[]),
                node("nv-stx-kms-client", &[]),
            ])
            .is_empty()
        );
        assert!(test_tier_findings(&[node("nv-stx-secret-mem", &["inherited-fd"])]).is_empty());
        assert!(test_tier_findings(&[node("other", &["test-hooks"])]).is_empty());
        assert!(!test_hook_feature("nv-stx-secret-mem", "inherited-fd"));
    }
}
