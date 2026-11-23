//! CT-MGT-75 (also SEAM-19's CT-DEP-78): the `committing` gate across agent restarts, `upgrade::committing_gate`
//! (SEAM-19 §3.18.2 "Inputs", INV-DEP-64). A crash-looping new core can never reset its own gate: a process that
//! finds `committing` has no start, so its gate is expired, never pending.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_mgmt_api::upgrade::{
    CoreUpgradeState as S, Gate, Loaded, ReconcileInputs, Reconciliation, UpgradeEvent as E,
    committing_gate, reconcile,
};

const TO: [u8; 32] = [0x11; 32];
const FROM: [u8; 32] = [0x22; 32];
const GATE_S: u32 = 10;

fn inputs(state: S, gate: Gate) -> ReconcileInputs {
    ReconcileInputs {
        state,
        to: TO,
        from: FROM,
        loaded: Loaded::Known(TO),
        updater_active: false,
        reached_installed: true,
        gate,
        from_fingerprint_matches: false,
    }
}

fn state_of(r: &Reconciliation) -> Option<S> {
    match r {
        Reconciliation::Resolve { state, .. } => Some(*state),
        _ => None,
    }
}

/// The crash loop: process 1 enters `committing` and crashes before readiness; every later process finds
/// `committing` with no start. None of them may wait (pending) or complete; each ends uncertain with `to` as evidence.
#[test]
fn ct_mgt_75_a_crash_loop_never_resets_the_gate() {
    // process 1: restarting, the updater done, L == to: R3 moves the record into committing and starts the gate
    let p1 = reconcile(&inputs(S::Restarting, Gate::Pending));
    assert_eq!(state_of(&p1), Some(S::Committing));
    let t0 = 1_000_000u64;
    assert_eq!(
        committing_gate(Some(t0), t0 + 1, GATE_S, false),
        Gate::Pending
    );
    // ... and crashes. Processes 2..=N each find committing; the readiness they see must not matter
    for process in 2..=50u64 {
        for ready in [false, true] {
            let now = t0 + process * 100; // all well inside the original gate
            let gate = committing_gate(None, now, GATE_S, ready);
            assert_eq!(gate, Gate::Expired, "process {process}, ready {ready}");
            let r = reconcile(&inputs(S::Committing, gate));
            assert_eq!(
                r,
                Reconciliation::Resolve {
                    events: vec![E::OutcomeUncertain],
                    state: S::ActivationUncertain,
                    dep_code: None,
                    loaded: Some(TO),
                },
                "process {process}, ready {ready}"
            );
            assert_ne!(r, Reconciliation::Defer);
            assert_ne!(state_of(&r), Some(S::Completed));
        }
    }
}

/// PRESERVE: the process that entered `committing` and sees readiness within the gate completes.
#[test]
fn ct_mgt_75_ready_within_the_gate_completes() {
    let t0 = 5_000u64;
    let gate = committing_gate(Some(t0), t0 + 1_000, GATE_S, true);
    assert_eq!(gate, Gate::Ready);
    assert_eq!(
        state_of(&reconcile(&inputs(S::Committing, gate))),
        Some(S::Completed)
    );
}

/// Both sides of every boundary.
#[test]
fn ct_mgt_75_boundaries() {
    let t0 = 5_000u64;
    let g = u64::from(GATE_S) * 1000;
    assert_eq!(committing_gate(Some(t0), t0, GATE_S, true), Gate::Ready);
    assert_eq!(committing_gate(Some(t0), t0 + g, GATE_S, true), Gate::Ready);
    assert_eq!(
        committing_gate(Some(t0), t0 + g + 1, GATE_S, true),
        Gate::Expired
    );
    assert_eq!(
        committing_gate(Some(t0), t0 + g, GATE_S, false),
        Gate::Pending
    );
    assert_eq!(
        committing_gate(Some(t0), t0 + g + 1, GATE_S, false),
        Gate::Expired
    );
    // a clock that ran backwards is expired, never pending
    assert_eq!(
        committing_gate(Some(t0), t0 - 1, GATE_S, false),
        Gate::Expired
    );
    assert_eq!(
        committing_gate(Some(t0), t0 - 1, GATE_S, true),
        Gate::Expired
    );
    // a zero gate: ready at once still counts; one millisecond later does not
    assert_eq!(committing_gate(Some(t0), t0, 0, true), Gate::Ready);
    assert_eq!(committing_gate(Some(t0), t0 + 1, 0, true), Gate::Expired);
    // the largest gate does not overflow
    assert_eq!(
        committing_gate(Some(0), u64::MAX, u32::MAX, false),
        Gate::Expired
    );
    assert_eq!(
        committing_gate(Some(0), u64::from(u32::MAX) * 1000, u32::MAX, false),
        Gate::Pending
    );
}

/// A grid against a second formulation of the rule, written independently of the function.
#[test]
fn ct_mgt_75_grid_equals_a_second_formulation() {
    let mut n = 0;
    for start in [None, Some(0u64), Some(5_000)] {
        for now in (0..=20_000u64).step_by(2_500) {
            for gate_s in [0u32, 5, 10] {
                for ready in [false, true] {
                    let want = match start {
                        None => Gate::Expired,
                        Some(s) if now < s => Gate::Expired,
                        Some(s) if (now - s) as f64 / 1000.0 > f64::from(gate_s) => Gate::Expired,
                        Some(_) if ready => Gate::Ready,
                        Some(_) => Gate::Pending,
                    };
                    assert_eq!(
                        committing_gate(start, now, gate_s, ready),
                        want,
                        "{start:?} {now} {gate_s} {ready}"
                    );
                    n += 1;
                }
            }
        }
    }
    assert_eq!(n, 3 * 9 * 3 * 2);
}

/// The rule is written in SEAM-19 §3.18.2 between its markers, with each outcome stated.
#[test]
fn ct_mgt_75_the_rule_is_in_the_seam_document() {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../PLANS/architecture/seams/SEAM-19-deployment-runtime.md"
    ))
    .unwrap();
    let (start, end) = (
        "<!-- committing-gate:begin -->",
        "<!-- committing-gate:end -->",
    );
    assert_eq!(
        (doc.matches(start).count(), doc.matches(end).count()),
        (1, 1),
        "gate markers"
    );
    // the document wraps its lines: compare with whitespace collapsed
    let body = doc.split(start).nth(1).unwrap().split(end).next().unwrap();
    let body = body.split_whitespace().collect::<Vec<_>>().join(" ");
    for phrase in [
        "With no start, the gate is expired",
        "A clock that ran backwards gives expired",
        "Readiness after the gate gives expired",
        "Readiness within the gate gives ready",
        "never persisted",
        "committing_gate",
    ] {
        assert!(body.contains(phrase), "missing: {phrase}");
    }
}
