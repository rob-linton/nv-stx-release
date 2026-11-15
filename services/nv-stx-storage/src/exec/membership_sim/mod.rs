//! S6.23 P1 (design rev 2 §7): a deterministic simulation that drives the real membership code (`NodeWindows`,
//! `WriterLease`, the membership join and its own-entry rule) over a simulated TiKV and simulated clocks with injected
//! faults, and checks the safety rules from its own history log (`checker`, independent of the code's state).
//!
//! Events: PUT (one-sync after the listing, two-sync when the listing or the lease fails), background publication,
//! GET, DeleteObject, DeleteBucket (J1b), tick, refresh, lease renewal with the join, crash (with or without media
//! loss), restart with replay, partition and heal of node to TiKV, a late node's join (seeded or absent), planned
//! leave. Rules: S1, S2, S3, M8, A1 on every run; L1 on the no-fault runs.
//!
//! S6.23 M4: each lease renewal pass also runs the real Active check and CAS (`membership::activate`), and each
//! node's barrier is gated on its membership verdict while Joining (`NodeWindows::gate_on`). A1 (checker) judges every
//! Active commit against the lease writes the log holds; L1 needs every started node Active at the end.
//!
//! S6.23 M3 (e): with faults, a write port call (membership CAS, lease acquire or renewal, NodeWindow row write) may
//! commit and answer its still-running caller an error (`MD_AMBIGUOUS_COMMIT` or a transport error), each counted by a
//! coverage floor. The writer-lock change is not an event here (its J1b-style check would need its own rule); the
//! real code's DENY/ALLOW tests cover it.
//!
//! Slice 2: each node runs on its own lane and every port call is a yield point, where other nodes' operations start
//! and run and, with faults, this node is cut off or crashes mid-operation (`model`). That generates the q90 Q4 race
//! (a refresh whose snapshot predates another node's listing publishes `seen` after that node's `L′`), counted by the
//! coverage floor, and a refresh that publishes its row write's own TSO as `seen` breaks S1 on fixed seeds.
//! Not modelled (stated): two processes of one node at once (the pool's `flock`, SEAM-04 INV-PF-36), and the place
//! floor and own read-after-write through the real `BenchAck` (its place floor is the process-global
//! `node_window::floor_now`, shared by every simulated node and every parallel test in the binary).
//!
//! S6.23 M6a: a joined node's lease pass also runs the real release observer (`membership::release_pass`, T = twice the
//! lease TTL, the sim's own hook) over CP-019's release rule; a released node's restart rejoins when its replay left
//! nothing unpublished. Scripted scenarios (`model::Scenario`) give one seeded node a fate: never boots, crashes for
//! good, crashes and returns, or is cut off with its process running and healed after its release. The store applies
//! CP-019's per-victim release rule and its membership fence on every publication (review HIGH-2: no read within L of
//! the process's own last lease write on TiKV time, else its own lease row; fenced refuses), and the record is created
//! `created_on_empty` or not (`Cfg::created_on_empty`, the real-bed case).
//!
//! S6.23 M6b-2 (option R-a): a released node's restart withdraws every place the fence refused (unless it is cut off),
//! and its rejoin commits the FINAL record over its release's PROVISIONAL in the same step (`dropped` = the places
//! withdrawn and still above the replay floor); the checker's W1, F1 and F2 judge them.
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
use model::{Cfg, Scenario, World};

/// The fixed list run by `cargo test`.
const SEEDS: u64 = 500;
const EVENTS: usize = 300;

fn seed(n: u64) -> u64 {
    n.wrapping_mul(0x9E37_79B9).wrapping_add(7)
}

/// Runs one seed: its counts, or, on a violation, the rule and the last events of the trace.
fn run(cfg: Cfg) -> Result<Counts, String> {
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
    })?;
    let mut c = Counts::default();
    counts(&log, &mut c);
    Ok(c)
}

/// Runs `f` on seeds `from..from + n` over a few threads (each seed's run is still serial and seeded); results in seed
/// order.
fn par<T: Send>(from: u64, n: u64, f: impl Fn(u64) -> T + Sync) -> Vec<T> {
    let k = std::thread::available_parallelism().map_or(4, |p| p.get().min(8));
    let f = &f;
    let mut out: Vec<(u64, T)> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..k)
            .map(|c| {
                s.spawn(move || {
                    (from + c as u64..from + n)
                        .step_by(k)
                        .map(|x| (x, f(x)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    out.sort_by_key(|x| x.0);
    out.into_iter().map(|x| x.1).collect()
}

fn cfg(seed: u64, faults: bool) -> Cfg {
    Cfg {
        seed,
        events: EVENTS,
        faults,
        skip_listing: false,
        mutate_seen: false,
        m4_gate: true,
        scenario: Scenario::Random,
        created_on_empty: true,
        no_member_fence: false,
    }
}

/// Every seed of `from..from + n` holds the rules; the summed counts.
fn all_hold(from: u64, n: u64, faults: bool) -> Counts {
    let mut c = Counts::default();
    for r in par(from, n, |x| run(cfg(seed(x), faults))) {
        match r {
            Ok(one) => c.add(&one),
            Err(e) => panic!("{e}"),
        }
    }
    c
}

/// S1, S2, S3, M8 and A1 on the fixed seeds, with every fault drawn (between operations and at port calls), and the
/// coverage floor: every event kind, reads that meet another node's acked unpublished write (refused and passed), and
/// what slice 2 adds (cache passes, handshakes run out, the Q4 race, a restart's held bucket, J1a refusals, one-sync
/// acks after a takeover, crashes inside an operation), and S6.23 M3 (e)'s ambiguous commits (a membership CAS, a lease
/// acquire or renewal and a NodeWindow row write that committed while their caller, still running, got an error), and
/// S6.23 M4's Active CASes (plain and ambiguous) and the Joining node's 503s for an UNKNOWN member, and S6.23 M6a's
/// releases (of a running process too) and rejoins after one (T = 2 TTL in the sim).
#[test]
fn s623_p1_sim_fixed_seeds_with_faults_hold_s1_s2_s3_m8() {
    let c = all_hold(0, SEEDS, true);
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
        ("cache passes", c.fast_passes),
        ("handshakes run out", c.handshakes_lapsed),
        ("Q4 races", c.q4_races),
        ("held replayed buckets", c.holds_replayed),
        ("J1a refusals", c.j1a_refusals),
        ("one-sync acks after a takeover", c.acks_after_takeover),
        ("crashes inside an operation", c.mid_op_crashes),
        ("ambiguous membership CASes", c.ambiguous_members),
        ("ambiguous lease acquires or renewals", c.ambiguous_leases),
        ("ambiguous NodeWindow row writes", c.ambiguous_rows),
        ("Active CASes", c.active_cases),
        ("ambiguous Active CASes", c.ambiguous_actives),
        ("Joining 503s for an UNKNOWN member", c.unknown_refusals),
        ("releases (S6.23 M6a)", c.releases),
        ("releases of a running process", c.running_releases),
        ("rejoins after a release", c.rejoins),
    ];
    for (what, n) in floors {
        assert!(n > 0, "the fixed seeds never exercised {what}: {c:?}");
    }
}

/// L1: with no faults, every node (late joiners too) is Active once every seeded node started (S6.23 M4), and no read
/// is a 503 after the drain; S1, S2, S3, M8 and A1 hold as well, and the runs reach Active CASes and Joining 503s for an
/// UNKNOWN member.
#[test]
fn s623_p1_sim_no_faults_every_node_joins_and_reads_settle() {
    let c = all_hold(0, SEEDS, false);
    assert!(c.active_cases > 0 && c.unknown_refusals > 0, "{c:?}");
}

/// S6.23 M6a: the fixed seeds per scripted scenario.
const SCENARIO_SEEDS: u64 = 100;

/// S6.23 M6a: every seed of `scenario` (faults off: the script is the victim's only fault; short lease, T = 2 TTL)
/// holds S1, S2, S3 (accepting exactly the acks a release covered), M8 (with the release transition), A1, R1 and L1;
/// the summed counts.
fn scenario_holds(scenario: Scenario) -> Counts {
    scenario_holds_on(scenario, true)
}

/// [`scenario_holds`] on a record created `created_on_empty` or not (S6.23 M6a: a normal bed's source names its
/// namespaces, so its record is not, and only the per-victim rule releases).
fn scenario_holds_on(scenario: Scenario, created_on_empty: bool) -> Counts {
    let mut c = Counts::default();
    for r in par(0, SCENARIO_SEEDS, |x| {
        run(Cfg {
            scenario,
            created_on_empty,
            ..cfg(seed(x), false)
        })
    }) {
        match r {
            Ok(one) => c.add(&one),
            Err(e) => panic!("{e}"),
        }
    }
    c
}

/// S6.23 M6a (a): a seeded member never boots on a `created_on_empty` cluster: it is released after T and every other
/// node reaches Active with no operator step (L1).
#[test]
fn s623_m6a_sim_a_seed_that_never_boots_is_released_and_the_rest_go_active() {
    let c = scenario_holds(Scenario::NeverBoots);
    assert!(c.never_booted_releases > 0 && c.active_cases > 0, "{c:?}");
}

/// S6.23 M6a (b): a member crashes for good: it is released (its unpublished acks covered and reported) and the rest
/// are Active at the end.
#[test]
fn s623_m6a_sim_a_member_that_crashes_forever_is_released() {
    let c = scenario_holds(Scenario::CrashForever);
    assert!(c.releases > 0 && c.covered_acks > 0, "{c:?}");
}

/// S6.23 M6a (c): a released member comes back. Its replay publishes nothing its release covered (the membership fence,
/// review HIGH-2, R2): with nothing left unpublished it re-acquires its fenced lease row at a new generation and rejoins
/// (Fenced -> Joining), Active at the end (L1). S6.23 M6b-2: a covered write is withdrawn first (W1) and the rejoin
/// writes one FINAL counting it (F1, F2).
#[test]
fn s623_m6a_sim_a_released_member_that_returns_rejoins() {
    let c = scenario_holds(Scenario::Returns);
    assert!(
        c.releases > 0 && c.rejoins > 0 && c.rejoined_entries > 0,
        "{c:?}"
    );
    // S6.23 M6b-2: a return with covered writes withdraws them and writes one FINAL counting them (W1, F1, F2 held)
    assert!(
        c.withdrawals > 0 && c.finals > 0 && c.finals_dropping > 0,
        "{c:?}"
    );
}

/// S6.23 M6a (B2): a member is cut off with its process running: its lease lapses (self-fence), it is released after
/// T, and after the heal its process acks nothing one-sync (R1) and stays stopped for good.
#[test]
fn s623_m6a_sim_a_partitioned_member_is_released_and_never_acks_after() {
    let c = scenario_holds(Scenario::Partitioned);
    assert!(c.running_releases > 0, "{c:?}");
}

/// S6.23 M6a, the real-bed case (the record NOT `created_on_empty`: the bed source names its namespaces): every scripted
/// fate still holds every rule, and the per-victim rule releases there (a never-booted seed: no lease row, no window
/// row; a member whose lease row was seen), a running process included.
#[test]
fn s623_m6a_sim_named_namespace_beds_release_by_the_per_victim_rule() {
    let mut c = Counts::default();
    for s in [
        Scenario::NeverBoots,
        Scenario::CrashForever,
        Scenario::Returns,
        Scenario::Partitioned,
    ] {
        c.add(&scenario_holds_on(s, false));
    }
    assert!(
        c.releases > 0 && c.never_booted_releases > 0 && c.running_releases > 0,
        "{c:?}"
    );
}

/// S6.23 M6a (review HIGH-2): a released process's own replay and its healed pipeline are refused by the membership
/// fence (R2 holds in the scenario runs above), and the checker bites: with the fence off (sim store switch), a covered
/// write is published after its release (R2) on some seed of the returning or partitioned scenarios.
#[test]
fn s623_m6a_sim_the_member_fence_refuses_and_the_checker_bites_without_it() {
    let mut c = scenario_holds(Scenario::Returns);
    c.add(&scenario_holds(Scenario::Partitioned));
    assert!(c.fence_refusals > 0, "{c:?}");
    let hit = [Scenario::Returns, Scenario::Partitioned]
        .into_iter()
        .find_map(|scenario| {
            par(0, SCENARIO_SEEDS, |x| {
                run(Cfg {
                    scenario,
                    no_member_fence: true,
                    ..cfg(seed(x), false)
                })
                .err()
            })
            .into_iter()
            .flatten()
            .find(|e| e.contains(": R2 violated"))
        });
    assert!(
        hit.is_some(),
        "no seed published a covered write with the fence off"
    );
}

/// The first of the fixed seeds whose run under `broken` fails with a message containing one of `rules`, scanned in
/// order in batches (a bite test needs one).
fn first_broken(broken: impl Fn(Cfg) -> Cfg + Sync, rules: &[&str]) -> Option<String> {
    let batch = 32;
    (0..SEEDS).step_by(batch).find_map(|from| {
        par(from, (SEEDS - from).min(batch as u64), |n| {
            run(broken(cfg(seed(n), true))).err()
        })
        .into_iter()
        .flatten()
        .find(|e| rules.iter().any(|r| e.contains(r)))
    })
}

/// The checker bites: with the sim driver's listing before the stamp switched off, S1 or S2 fails on some fixed seed.
#[test]
fn s623_p1_sim_checker_bites_without_listing_before_the_stamp() {
    let hit = first_broken(
        |c| Cfg {
            skip_listing: true,
            ..c
        },
        &[": S1 violated", ": S2"],
    );
    assert!(
        hit.is_some(),
        "no fixed seed broke S1 or S2 without the listing"
    );
}

/// The oracle sees the Q4 race inside operations: with a refresh publishing its row write's own TSO as `seen` (not
/// its snapshot), a handshake passes before the other node's cache holds the listing, and S1 fails on some fixed seed
/// (4 of the 500 at slice 2: 18, 142, 223, 491). S6.23 M4: run with the M4 serving gate off, as through M3: the gate
/// refuses a Joining node's cross-node reads, which on the fixed seeds left no read for the race to reach (no seed
/// bit with it on); the product configuration is checked by the other tests.
#[test]
fn s623_p1_sim_checker_bites_on_seen_from_the_write_tso() {
    let hit = first_broken(
        |c| Cfg {
            mutate_seen: true,
            m4_gate: false,
            ..c
        },
        &[": S1 violated"],
    );
    assert!(
        hit.is_some(),
        "no fixed seed broke S1 with seen = the refresh write's own TSO"
    );
}

/// S6.23 M6b-1: the checker's P1 is live. DENY: a stream record with no committed release (a refused release that
/// wrote one) and a stream that starts past seq 1 are P1 violations; ALLOW: an empty stream with no release.
#[test]
fn s623_m6b1_p1_refuses_a_record_without_its_release() {
    use nv_stx_telemetry::audit::proto::TopMembershipStatus;
    let row = |seq: u64| model::Ev::AuditStream {
        rows: vec![(seq, 1, 0, 2, 0, TopMembershipStatus::Provisional as i32, 0)],
    };
    for log in [vec![row(1)], vec![row(2)]] {
        let v = check(&log, false).expect_err("P1");
        assert_eq!(v.rule, "P1", "{}", v.what);
    }
    assert!(check(&[model::Ev::AuditStream { rows: Vec::new() }], false).is_ok());
}

/// S6.23 M6b-2: the checker's W1, F1 and P1-for-FINAL are live. DENY: a withdrawal of a write no release covered (W1);
/// a FINAL by a node never released (F1); a FINAL record in the stream with no committed FINAL (P1).
#[test]
fn s623_m6b2_w1_f1_refuse_a_withdrawal_or_final_without_a_release() {
    use nv_stx_telemetry::audit::proto::TopMembershipStatus;
    let cases = [
        (vec![model::Ev::Withdraw { node: 1, vid: 7 }], "W1"),
        (
            vec![model::Ev::Final {
                node: 1,
                epoch: 2,
                dropped: 0,
                audit_seq: 1,
            }],
            "F1",
        ),
        (
            vec![model::Ev::AuditStream {
                rows: vec![(1, 1, 0, 2, 0, TopMembershipStatus::Final as i32, 0)],
            }],
            "P1",
        ),
    ];
    for (log, rule) in cases {
        let v = check(&log, false).expect_err(rule);
        assert_eq!(v.rule, rule, "{}", v.what);
    }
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
    all_hold(from, count, true);
    all_hold(from, count / 5, false);
}
