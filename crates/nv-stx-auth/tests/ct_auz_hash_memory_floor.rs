//! The agent's memory preset must hold every password hash the agent may run at once (S0.20 t3 / WP-M0-20 MAJOR,
//! fsp01-bf3 27a3A-r2, 20 November 2026).
//!
//! `LocalAccountAuthenticator` runs at most [`HASH_PERMITS`] Argon2id computations at once, each with
//! [`PasswordPolicy::DEFAULT`]'s memory cost. On the card, four concurrent logins filled both permits: the agent's anon
//! memory went from 3.1 MB to 127.5 MB (2 x 64 MiB), over the unit's `MemoryHigh=112M`. With no swap the cgroup was
//! throttled in `mem_cgroup_handle_over_high` at 0.07 % CPU and the hashes never finished (memory.events high
//! 12783 -> 21267 with no operation running). So `MemoryHigh` of `nv-stx-agent.service`, in the packaged unit and in
//! every shipped resource preset, must be at least `HASH_PERMITS x DEFAULT.m` plus headroom for the rest of the agent,
//! and below its `MemoryMax`. The two hash figures come from the code, never from literals here, so a later rise in
//! either moves this floor with it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests
use nv_stx_auth::local::{HASH_PERMITS, password::PasswordPolicy};
use std::path::{Path, PathBuf};

const MIB: u64 = 1024 * 1024;
/// Headroom over the hashes for the rest of the agent, sized from the card data (20 November 2026): idle base 3.9 MB
/// (memory.current, s517img); the earlier 71.6 MB peak is one 64 MiB hash plus ~4.5 MB. 32 MiB is about 7x that base.
const HEADROOM: u64 = 32 * MIB;
const AGENT: &str = "nv-stx-agent.service";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn floor() -> u64 {
    HASH_PERMITS as u64 * u64::from(PasswordPolicy::DEFAULT.m_kib()) * 1024 + HEADROOM
}

/// A systemd memory value: bytes, or a K/M/G/T suffix in base 1024.
fn bytes(v: &str) -> u64 {
    let v = v.trim();
    let (n, mul) = match v.chars().last() {
        Some('K') => (&v[..v.len() - 1], 1024),
        Some('M') => (&v[..v.len() - 1], MIB),
        Some('G') => (&v[..v.len() - 1], 1024 * MIB),
        Some('T') => (&v[..v.len() - 1], 1024 * 1024 * MIB),
        _ => (v, 1),
    };
    n.parse::<u64>()
        .unwrap_or_else(|e| panic!("not a memory value {v:?}: {e}"))
        * mul
}

fn unit_value(text: &str, key: &str) -> u64 {
    let vals: Vec<&str> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix(key).and_then(|r| r.strip_prefix('=')))
        .collect();
    assert_eq!(
        vals.len(),
        1,
        "{AGENT} must set {key}= exactly once, found {vals:?}"
    );
    bytes(vals[0])
}

#[test]
fn packaged_agent_unit_memory_high_holds_every_concurrent_hash() {
    let p = root().join("packaging/core/systemd").join(AGENT);
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    let (high, max) = (
        unit_value(&text, "MemoryHigh"),
        unit_value(&text, "MemoryMax"),
    );
    assert!(
        high >= floor(),
        "{AGENT} MemoryHigh {high} B < HASH_PERMITS {HASH_PERMITS} x m {} KiB + {HEADROOM} B headroom = {} B: \
         concurrent logins throttle the agent at MemoryHigh",
        PasswordPolicy::DEFAULT.m_kib(),
        floor()
    );
    assert!(
        high < max,
        "{AGENT} MemoryHigh {high} B must stay below MemoryMax {max} B"
    );
}

fn agent_entries(v: &serde_json::Value, out: &mut Vec<(u64, u64)>) {
    match v {
        serde_json::Value::Object(m) => {
            if m.get("unit").and_then(|u| u.as_str()) == Some(AGENT) {
                let g = |k: &str| {
                    m.get(k)
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or_else(|| panic!("{AGENT}: no {k}"))
                };
                out.push((g("memory_high_bytes"), g("memory_max_bytes")));
            }
            m.values().for_each(|x| agent_entries(x, out));
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| agent_entries(x, out)),
        _ => {}
    }
}

#[test]
fn every_shipped_preset_holds_every_concurrent_hash() {
    let dir = root().join("packaging/core/share/presets");
    let mut seen = 0;
    for e in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let p = e.expect("preset dir entry").path();
        if p.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).expect("preset")).expect("json");
        let mut ents = Vec::new();
        agent_entries(&v, &mut ents);
        for (high, max) in ents {
            seen += 1;
            assert!(
                high >= floor(),
                "{}: {AGENT} memory_high_bytes {high} < floor {}",
                p.display(),
                floor()
            );
            assert!(
                high < max,
                "{}: {AGENT} memory_high_bytes {high} must stay below memory_max_bytes {max}",
                p.display()
            );
        }
    }
    assert!(
        seen > 0,
        "no shipped preset names {AGENT}: the check would be vacuous"
    );
}

#[test]
fn memory_values_parse_as_systemd_does() {
    assert_eq!(bytes("112M"), 112 * MIB);
    assert_eq!(bytes("192M"), 192 * MIB);
    assert_eq!(bytes("1G"), 1024 * MIB);
    assert_eq!(bytes("4096"), 4096);
    // the card's own reads: MemoryHigh=117440512 is 112M, MemoryMax=268435456 is 256M
    assert_eq!(bytes("117440512"), bytes("112M"));
    assert_eq!(bytes("268435456"), bytes("256M"));
}
