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

/// Feature names that may never be resolved in a release artifact (SEAM-01 §3.9; INV-WS-15, -16).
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
        || ["dev-mode", "test-doubles", "hazmat", "deterministic-rng"].contains(&name)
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
