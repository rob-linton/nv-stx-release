//! A tier-B `fault` step at run time (WP-D4-02 task 3; MVP §18 L1289; DEV-4 §1.2 tier B): one action of the EXTERNAL
//! lab fault controller, never a product route.
//!
//! The controller is a program bound at run time (`--fault-controller <path>`, [`super::run::Options`]); the driver
//! runs it with an argv, never a shell string, stdin closed, each run bounded by the step timeout (killed past it):
//!
//! 1. precheck: `<path> status <controller> <target>`; exit 0 and the first stdout line, trimmed, one of the
//!    controller's two states ([`FaultController::states`]), compared with `positive_precheck.state`;
//! 2. only on a match: `<path> <action> <controller> <target>`, which must exit 0;
//! 3. postcheck: `<path> status <controller> <target>` again, which must report the state the action leaves
//!    ([`transition`]): the fault is recorded as fired only once the controller shows it happened.
//!
//! A dry run (`--dry-run-faults`) runs every precheck and never runs an action ([`StepResult::DryRun`]). In a dry run a
//! fault step whose target an earlier, unfired fault step already named has a precheck that cannot be judged (the
//! earlier fault never changed the state it expects): its status is still run and recorded, with `ok = null`.
//!
//! The record ([`FaultReport`], a step's `fault` in `steps.json.raw`) names the controller program by role only
//! (`<fault-controller>`, never its path), keeps no stderr and no stdout beyond a recognised state word.

use super::run::{StepResult, utc};
use super::{FaultController, Step, transition};
use serde::Serialize;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

/// How the controller program appears in a recorded command: by role, never by its path.
pub const CONTROLLER_ARGV0: &str = "<fault-controller>";
/// The most of the controller's stdout read (a state word is a few bytes).
const STDOUT_KEPT: u64 = 4096;

/// One controller run's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommandReport {
    /// The argv, its program as [`CONTROLLER_ARGV0`].
    pub command: Vec<String>,
    /// The exit code; `None` when it did not exit by itself (not started, killed at the timeout, or a signal).
    pub exit: Option<i32>,
    pub started_utc: String,
    pub ended_utc: String,
    pub duration_ms: u64,
}

/// A precheck's or postcheck's record: the command, the expected state, the observed one and whether they match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReport {
    #[serde(flatten)]
    pub run: CommandReport,
    pub expected: String,
    /// The state the controller reported, when it reported one of its two states.
    pub observed: Option<String>,
    /// `observed == expected`; `None` when not judged (no state, or a dry run's precheck after an unfired fault on
    /// the same target).
    pub ok: Option<bool>,
}

/// A `fault` step's line in `steps.json.raw` (a step's `fault`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FaultReport {
    pub controller: &'static str,
    pub target: String,
    pub action: &'static str,
    /// The `id` of the step named as the positive precheck assertion (the record's `fault_injection.positive_precheck`).
    pub positive_precheck_step: String,
    /// `--dry-run-faults`: the action is never run.
    pub dry_run: bool,
    pub precheck: Option<CheckReport>,
    /// The action's run; absent when it was not run (a dry run, a failed or mismatched precheck).
    pub action_run: Option<CommandReport>,
    pub postcheck: Option<CheckReport>,
    /// The action ran, exited 0 and the postcheck showed the state it leaves.
    pub fired: bool,
}

impl FaultReport {
    /// `<controller> <action> <target>`, the record's `fault_injection.fault` text.
    pub fn describe(&self) -> String {
        format!("{} {} {}", self.controller, self.action, self.target)
    }
}

/// What one controller run gave.
struct Ran {
    exit: Option<i32>,
    stdout: Vec<u8>,
    report: CommandReport,
}

/// Runs `program args...` bounded by `timeout`; `Err` (with what was recorded) when it could not start or did not
/// exit in time (it is then killed).
async fn run_controller(
    program: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<Ran, (String, CommandReport)> {
    let command: Vec<String> = std::iter::once(CONTROLLER_ARGV0)
        .chain(args.iter().copied())
        .map(str::to_owned)
        .collect();
    // the driver clock of the record (per SEAM-01 §3.20 `driver_clock`)
    #[allow(clippy::disallowed_methods)]
    let started = SystemTime::now();
    let t0 = Instant::now();
    let report = |exit: Option<i32>| {
        #[allow(clippy::disallowed_methods)] // the driver clock of the record
        let ended = SystemTime::now();
        CommandReport {
            command: command.clone(),
            exit,
            started_utc: utc(started),
            ended_utc: utc(ended),
            duration_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    };
    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return Err((format!("the controller did not start: {e}"), report(None))),
    };
    let out = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut v = Vec::new();
        if let Some(mut r) = out {
            let _ = (&mut r).take(STDOUT_KEPT).read_to_end(&mut v);
            // drained, so the controller never blocks on a full pipe
            let _ = std::io::copy(&mut r, &mut std::io::sink());
        }
        v
    });
    let deadline = t0 + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err((
                    format!("the controller did not exit within {timeout:?} and was killed"),
                    report(None),
                ));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err((format!("the controller's wait failed: {e}"), report(None)));
            }
        }
    };
    // a grandchild may hold the pipe open: wait for the reader only until the deadline, then keep nothing
    while !reader.is_finished() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let stdout = if reader.is_finished() {
        reader.join().unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok(Ran {
        exit: status.code(),
        stdout,
        report: report(status.code()),
    })
}

/// A `status` run: its record (with the reported state when it is one of `c`'s two) and, when it failed, why.
async fn status(
    program: &Path,
    c: FaultController,
    target: &str,
    expected: &str,
    timeout: Duration,
) -> (CheckReport, Option<String>) {
    let check = |run: CommandReport, observed: Option<String>| CheckReport {
        run,
        expected: expected.to_owned(),
        ok: observed.as_deref().map(|o| o == expected),
        observed,
    };
    let ran = match run_controller(program, &["status", c.as_str(), target], timeout).await {
        Ok(r) => r,
        Err((why, run)) => return (check(run, None), Some(why)),
    };
    if ran.exit != Some(0) {
        let why = match ran.exit {
            Some(n) => format!("the controller's status exited {n}"),
            None => "the controller's status was ended by a signal".to_owned(),
        };
        return (check(ran.report, None), Some(why));
    }
    let text = String::from_utf8_lossy(&ran.stdout);
    let first = text.lines().next().unwrap_or_default().trim();
    match c.states().into_iter().find(|s| *s == first) {
        Some(s) => (check(ran.report, Some(s.to_owned())), None),
        // what it printed is never recorded: only a recognised state word is
        None => (
            check(ran.report, None),
            Some(format!(
                "the controller's status reported no {} state ({} bytes of stdout)",
                c.states().join("|"),
                ran.stdout.len()
            )),
        ),
    }
}

/// Runs one `fault` step (module docs). `program` is the bound controller; `unjudged` marks a dry run's precheck after
/// an unfired fault on the same target. Returns the step's result, its detail and its record.
pub(crate) async fn fault_step(
    s: &Step,
    program: Option<&Path>,
    dry_run: bool,
    unjudged: bool,
    timeout: Duration,
) -> (StepResult, Option<String>, Option<FaultReport>) {
    let (Some(c), Some(a), Some(target), Some(pre)) = (
        s.controller,
        s.action,
        s.target.as_deref(),
        s.positive_precheck.as_ref(),
    ) else {
        return (
            StepResult::NotSent,
            Some("not a checked fault step (Scenario::parse refuses it)".to_owned()),
            None,
        );
    };
    let Some((before, after)) = transition(c, a) else {
        return (
            StepResult::NotSent,
            Some("not a checked fault step (Scenario::parse refuses it)".to_owned()),
            None,
        );
    };
    let mut r = FaultReport {
        controller: c.as_str(),
        target: target.to_owned(),
        action: a.as_str(),
        positive_precheck_step: pre.step.clone(),
        dry_run,
        precheck: None,
        action_run: None,
        postcheck: None,
        fired: false,
    };
    let Some(program) = program else {
        return (
            StepResult::NotSent,
            Some("no --fault-controller is bound: nothing was fired".to_owned()),
            Some(r),
        );
    };
    let pre_check = match status(program, c, target, before, timeout).await {
        (chk, None) => chk,
        (chk, Some(why)) => {
            r.precheck = Some(chk);
            return (
                StepResult::ControllerFailed,
                Some(format!("precheck: {why}: nothing was fired")),
                Some(r),
            );
        }
    };
    let observed = pre_check.observed.clone().unwrap_or_default();
    if unjudged {
        r.precheck = Some(CheckReport {
            ok: None,
            ..pre_check
        });
        return (
            StepResult::DryRun,
            Some(format!(
                "dry run: not fired; precheck not judged ({c_s} {target} is `{observed}`): an earlier fault on this \
                 target did not fire",
                c_s = c.as_str()
            )),
            Some(r),
        );
    }
    let matched = pre_check.ok == Some(true);
    r.precheck = Some(pre_check);
    if !matched {
        return (
            StepResult::PrecheckFailed,
            Some(format!(
                "precheck: {} {target} is `{observed}`, expected `{before}`: nothing was fired",
                c.as_str()
            )),
            Some(r),
        );
    }
    if dry_run {
        return (
            StepResult::DryRun,
            Some(format!(
                "dry run: precheck held ({} {target} is `{before}`); {} not fired",
                c.as_str(),
                a.as_str()
            )),
            Some(r),
        );
    }
    match run_controller(program, &[a.as_str(), c.as_str(), target], timeout).await {
        Ok(ran) => {
            let exit = ran.exit;
            r.action_run = Some(ran.report);
            if exit != Some(0) {
                return (
                    StepResult::ControllerFailed,
                    Some(format!(
                        "action {}: the controller exited {}; the fault is unverified",
                        a.as_str(),
                        exit.map_or("by a signal".to_owned(), |n| n.to_string())
                    )),
                    Some(r),
                );
            }
        }
        Err((why, run)) => {
            r.action_run = Some(run);
            return (
                StepResult::ControllerFailed,
                Some(format!(
                    "action {}: {why}; the fault is unverified",
                    a.as_str()
                )),
                Some(r),
            );
        }
    }
    match status(program, c, target, after, timeout).await {
        (chk, None) if chk.ok == Some(true) => {
            r.postcheck = Some(chk);
            r.fired = true;
            (StepResult::AsExpected, None, Some(r))
        }
        (chk, None) => {
            let seen = chk.observed.clone().unwrap_or_default();
            r.postcheck = Some(chk);
            (
                StepResult::ControllerFailed,
                Some(format!(
                    "postcheck: the action exited 0 but {} {target} is `{seen}`, not `{after}`; the fault is \
                     unverified",
                    c.as_str()
                )),
                Some(r),
            )
        }
        (chk, Some(why)) => {
            r.postcheck = Some(chk);
            (
                StepResult::ControllerFailed,
                Some(format!("postcheck: {why}; the fault is unverified")),
                Some(r),
            )
        }
    }
}
