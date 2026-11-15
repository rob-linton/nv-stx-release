//! S6.23 P1 (design rev 2 §7): a deterministic simulation that drives the real membership code (`NodeWindows`,
//! `WriterLease`, the membership join and its own-entry rule) over a simulated TiKV and simulated clocks with injected
//! faults, and checks the safety rules from its own history log (`checker`, independent of the code's state).
//!
//! Events: PUT (one-sync after the listing, two-sync when the listing or the lease fails), background publication,
//! GET, DeleteObject, DeleteBucket (J1b), tick, refresh, lease renewal with the join, crash (with or without media
//! loss), restart with replay, partition and heal of node to TiKV, a late node's join (seeded or absent), planned
//! leave. Rules: S1, S2, S3, M8 on every run; L1 on the no-fault runs.
//!
//! Nightly: `NV_STX_SIM_SEEDS=10000 NV_STX_SIM_FROM=1000000 cargo test -p nv-stx-storage --features
//! bed-config-source,bed-file-identity -- --ignored s623_p1_sim_nightly` (through remote-cargo).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod checker;
mod model;

use std::fmt::Write as _;

use checker::{Counts, Violation, check, counts};
use model::{Cfg, World};

/// The fixed list run by `cargo test`.
const SEEDS: u64 = 500;
const EVENTS: usize = 300;

fn seed(n: u64) -> u64 {
    n.wrapping_mul(0x9E37_79B9).wrapping_add(7)
}

/// Runs one seed; on a violation, the rule and the last events of the trace.
fn run(cfg: Cfg) -> Result<(), String> {
    let w = World::new(cfg);
    w.run();
    let log = w.log();
    check(&log, !cfg.faults).map_err(|Violation { rule, at, what }| {
        let mut s = format!(
            "seed {:#x} ({cfg:?}): {rule} violated at log {at}: {what}\ntrace (last 120):\n",
            cfg.seed
        );
        for (n, e) in log
            .iter()
            .enumerate()
            .skip(at.saturating_sub(119))
            .take(121)
        {
            let _ = writeln!(s, "  {n:4} {e:?}");
        }
        s
    })
}

fn cfg(seed: u64, faults: bool) -> Cfg {
    Cfg {
        seed,
        events: EVENTS,
        faults,
        skip_listing: false,
    }
}

/// S1, S2, S3 and M8 on the fixed seeds, with every fault drawn.
#[test]
fn s623_p1_sim_fixed_seeds_with_faults_hold_s1_s2_s3_m8() {
    for n in 0..SEEDS {
        if let Err(e) = run(cfg(seed(n), true)) {
            panic!("{e}");
        }
    }
}

/// The fixed seeds exercise what they claim to: every event kind, and reads that meet another node's acked
/// unpublished write (both refused and, once it published during the wait, passed).
#[test]
fn s623_p1_sim_fixed_seeds_cover_every_event_and_contested_reads() {
    let mut c = Counts::default();
    for n in 0..SEEDS {
        let w = World::new(cfg(seed(n), true));
        w.run();
        counts(&w.log(), &mut c);
    }
    let floors = [
        ("one-sync acks", c.one_sync_acks),
        ("two-sync acks", c.two_sync_acks),
        ("deletes", c.deletes),
        ("contested reads passed", c.contested_passed),
        ("contested reads refused", c.contested_refused),
        ("DeleteBucket commits", c.delete_buckets),
        ("crashes", c.crashes),
        ("media losses", c.media_lost),
        ("starts", c.starts),
        ("planned stops", c.stops),
        ("partitions", c.partitions),
        ("membership writes", c.member_writes),
    ];
    for (what, n) in floors {
        assert!(n > 0, "the fixed seeds never exercised {what}: {c:?}");
    }
}

/// L1: with no faults, every node (late joiners too) is Joining or Active, and no read is a 503 after the drain; S1,
/// S2, S3 and M8 hold as well.
#[test]
fn s623_p1_sim_no_faults_every_node_joins_and_reads_settle() {
    for n in 0..SEEDS {
        if let Err(e) = run(cfg(seed(n), false)) {
            panic!("{e}");
        }
    }
}

/// The checker bites: with the sim driver's listing before the stamp switched off, S1 or S2 fails on some fixed seed.
#[test]
fn s623_p1_sim_checker_bites_without_listing_before_the_stamp() {
    let broken = (0..SEEDS)
        .filter_map(|n| {
            run(Cfg {
                skip_listing: true,
                ..cfg(seed(n), true)
            })
            .err()
        })
        .filter(|e| e.contains(": S1 violated") || e.contains(": S2"))
        .count();
    assert!(
        broken > 0,
        "no fixed seed broke S1 or S2 without the listing"
    );
}

/// Nightly: `NV_STX_SIM_SEEDS` seeds (default 10000) from `NV_STX_SIM_FROM` (default 1000000), faults on, then a fifth
/// as many without faults.
#[test]
#[ignore = "nightly batch; run with --ignored (module doc)"]
fn s623_p1_sim_nightly() {
    let env = |k: &str, d: u64| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let (count, from) = (
        env("NV_STX_SIM_SEEDS", 10_000),
        env("NV_STX_SIM_FROM", 1_000_000),
    );
    for n in from..from + count {
        if let Err(e) = run(cfg(seed(n), true)) {
            panic!("{e}");
        }
    }
    for n in from..from + count / 5 {
        if let Err(e) = run(cfg(seed(n), false)) {
            panic!("{e}");
        }
    }
}
