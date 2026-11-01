//! WP-M0-15 F82, functional half (design note §5.1 M5/M6; SEAM-16 0.3 §3.10.4, §6.1): a `put.admit` whose real,
//! sandboxed worker is killed, crashes on a forbidden syscall or misses its deadline mid-invocation yields
//! `EXT_WORKER_CRASHED` or `EXT_HOOK_TIMEOUT` (kind `gate_indeterminate`), and `gate::decide` denies the request for a
//! required gate, never `Proceed`. Each failure is paired with a fresh worker whose `Continue` proceeds. The timing
//! half (kill-to-decision and expiry latency) is a card measurement for the hook-overhead harness. The kill is the
//! pidfd `SIGKILL`, the stand-in for `cgroup.kill` until the cgroup step exists.

use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{FailurePolicy, GateOutcome};

use super::allowlist::{Outcomes, Run, ctx, hook, md, one_put, run_worker, worker_plan};
use super::*;
use crate::gate::{GateDecision, decide};
use crate::rpc::session::BrokerSession;

/// The worker's `spin` gate takes 3 s; the kill lands 200 ms into the invocation.
const KILL_AFTER: Duration = Duration::from_millis(200);

fn put(s: &mut BrokerSession<UnixDatagram>, deadline: Duration) -> Result<GateOutcome, ExtError> {
    s.invoke(
        hook("put.admit"),
        ctx(),
        md(&[("dataset-id", "ds-42")]),
        deadline,
    )
}

/// One `put.admit` with a generous deadline; a scoped thread kills the worker while it is in flight.
fn put_then_kill(s: &mut BrokerSession<UnixDatagram>, w: &SpawnedWorker) -> Outcomes {
    thread::scope(|sc| {
        sc.spawn(|| {
            thread::sleep(KILL_AFTER);
            w.kill().unwrap();
        });
        vec![put(s, Duration::from_secs(10))]
    })
}

/// One `put.admit` with a 5 ms deadline against the 3 s gate; then the worker is killed, as the supervisor would after
/// `CANCEL` and its grace (not built yet).
fn put_with_short_deadline(s: &mut BrokerSession<UnixDatagram>, w: &SpawnedWorker) -> Outcomes {
    let r = vec![put(s, Duration::from_millis(5))];
    w.kill().unwrap();
    r
}

/// The paired positive: a fresh worker's `Continue` proceeds under the same required `deny` gate.
fn fresh_worker_proceeds(p: SpawnPlan) {
    let run = run_worker(p, one_put);
    assert_eq!(
        run,
        Run {
            outcomes: Some(vec![Ok(GateOutcome::Continue)]),
            exit: WorkerExit::Exited(0)
        }
    );
    let r = run.outcomes.unwrap().remove(0);
    assert_eq!(
        decide(r, true, FailurePolicy::Deny),
        GateDecision::Proceed { restriction: None }
    );
}

/// The failure's single outcome, and the required gate's decisions under `deny` and `queue`.
fn assert_denied(run: Run, code: ExtError) {
    let r = match run.outcomes.as_deref() {
        Some([r]) => r.clone(),
        other => panic!("expected one outcome, got {other:?}"),
    };
    assert_eq!(r, Err(code));
    assert_eq!(
        decide(r.clone(), true, FailurePolicy::Deny),
        GateDecision::Deny { code, reason: None }
    );
    assert_eq!(
        decide(r, true, FailurePolicy::Queue),
        GateDecision::Queue { code }
    );
}

#[test]
fn f82_killed_worker_mid_invocation_is_denied() {
    let run = run_worker(worker_plan(None, "spin"), put_then_kill);
    assert_eq!(run.exit, WorkerExit::Signaled(libc::SIGKILL), "{run:?}");
    assert_denied(run, ExtError::WorkerCrashed);
    fresh_worker_proceeds(worker_plan(None, "worker"));
}

#[test]
fn f82_deadline_expiry_is_denied() {
    let run = run_worker(worker_plan(None, "spin"), put_with_short_deadline);
    assert_eq!(run.exit, WorkerExit::Signaled(libc::SIGKILL), "{run:?}");
    assert_denied(run, ExtError::HookTimeout);
    fresh_worker_proceeds(worker_plan(None, "worker"));
}

#[test]
fn f82_spin_worker_answers_given_time() {
    // control for the two tests above: the `spin` gate itself answers `Continue` when its deadline allows, so the
    // failures come from the kill and the deadline, not from the fixture
    fn put_slowly(s: &mut BrokerSession<UnixDatagram>, _w: &SpawnedWorker) -> Outcomes {
        vec![put(s, Duration::from_secs(10))]
    }
    let run = run_worker(worker_plan(None, "spin"), put_slowly);
    assert_eq!(
        run,
        Run {
            outcomes: Some(vec![Ok(GateOutcome::Continue)]),
            exit: WorkerExit::Exited(0)
        }
    );
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn f82_sandbox_kill_mid_invocation_is_denied() {
    // the sandbox itself kills the worker in flight: `put.admit` makes the forbidden `socket` call under the
    // production program
    use crate::sandbox::policy::WORKER_ALLOW;
    let run = run_worker(worker_plan(Some(WORKER_ALLOW), "forbidden-hook"), one_put);
    assert_eq!(run.exit, WorkerExit::Signaled(libc::SIGSYS), "{run:?}");
    assert_denied(run, ExtError::WorkerCrashed);
    fresh_worker_proceeds(worker_plan(Some(WORKER_ALLOW), "worker"));
}
