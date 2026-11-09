//! The production seccomp allowlist (`policy::WORKER_ALLOW`) against the real SDK worker (the `seccomp_worker`
//! example), exec'd under every implemented control, Landlock included (SEAM-16 0.3 §3.21; design note §3.5 step 3).
//! Development evidence toward CT-EXT-36, which is a real-card CT: these unit tests are not its qualification, and
//! the W.5 card window reruns them on the card's glibc.
//!
//! Landlock grants the worker what production grants: execute and read in its package tree (here the example's own
//! directory) and in the runtime-library directories (here every directory holding a shared object mapped into
//! this test process), read and write in scratch, nothing else.
//!
//! The kill-list-only runs (the production program over a default ALLOW) are the controls, and the target the
//! allowlist was derived from (`strace -f` of `kill_list_only_runs_the_exercise` and `kill_list_only_panic_aborts`;
//! the record is in the design note).

use std::collections::BTreeSet;
use std::fs::File;
use std::path::{Path, PathBuf};

use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{BoundedReason, GateOutcome, HookId};

use super::*;
use crate::rpc::hello::BrokerOffer;
use crate::rpc::proto as bp;
use crate::rpc::session::{BrokerSession, HELLO_DEADLINE};
use crate::sandbox::policy::LandlockRule;

const EXAMPLE: &str = "seccomp_worker";
const INVOKE_DEADLINE: Duration = Duration::from_secs(2);
/// Bounds one whole worker run (spawn, session, wait); a hang fails the test instead of stalling it.
const WATCHDOG: Duration = Duration::from_secs(15);

// cargo's dep-info staleness check, shared with tests/hook_overhead_selftest.rs (SEAM-16 0.22, the #525 follow-up)
#[path = "../../../../tests/support/dep_info.rs"]
mod dep_info;

/// The example executable in `<target>/<profile>/examples/`, next to the test binary's `deps` directory, under its
/// plain (uplifted) name. It must be at least as new as every source cargo's dep-info (`seccomp_worker.d`) lists, the
/// SDK's included, not only `examples/seccomp_worker.rs`. Missing, without its dep-info, or stale is a failure, never
/// a skip: a build that skips examples (`cargo test --test …`, `--lib`) can leave an executable older than its
/// sources, and a test run against it would prove nothing about the current code.
fn example_path() -> PathBuf {
    dep_info::example(EXAMPLE)
}

/// The runtime-library directories: each directory holding a shared object mapped into this process (the loader,
/// libc, libgcc_s), found at run time so no arch or distribution path is hard-coded.
fn library_rules() -> Vec<PathRule> {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let dirs: BTreeSet<PathBuf> = maps
        .lines()
        .filter_map(|l| l.split_whitespace().nth(5))
        .filter(|p| p.starts_with('/') && p.contains(".so"))
        .filter_map(|p| Path::new(p).parent().map(Path::to_path_buf))
        .collect();
    assert!(!dirs.is_empty(), "no shared object is mapped into the test");
    dirs.into_iter()
        .map(|path| PathRule {
            path,
            access: landlock::access(LandlockRule::LibrariesReadExecute),
        })
        .collect()
}

/// The worker's plan: every implemented control; seccomp is the production program with `allow` as its allowlist
/// and a default KILL, or, for `None`, the kill-list-only control (the same kill list and clone rules over a default
/// ALLOW). `mode` is the worker's `argv[0]`.
pub(super) fn worker_plan(allow: Option<&[&'static str]>, mode: &str) -> SpawnPlan {
    let mut sc = SandboxPolicy::for_worker(DEFAULT_LIMITS).seccomp;
    match allow {
        Some(a) => {
            assert!(sc.default_kill_process);
            sc.allow = a.to_vec();
        }
        None => {
            sc.default_kill_process = false;
            sc.allow.clear();
        }
    }
    let mut p = plan(&IMPLEMENTED, None);
    p.seccomp = seccomp::compile(&sc).unwrap();
    let exe_dir = example_path().parent().unwrap().to_path_buf();
    p.landlock.push(PathRule {
        path: exe_dir,
        access: landlock::access(LandlockRule::PackageReadExecute),
    });
    p.landlock.extend(library_rules());
    p.argv = vec![CString::new(mode).unwrap()];
    p
}

fn offer() -> BrokerOffer {
    BrokerOffer {
        rpc_min: 1,
        rpc_max: 1,
        known_features: 0,
        required_features: 0,
        pinned_digest: [0x22; 32],
        launched_digest: [0x22; 32],
        spawn_nonce: [0x11; 32],
        config: Default::default(),
    }
}

pub(super) fn hook(name: &str) -> HookId {
    HookId::from_name(name).unwrap()
}

pub(super) fn ctx() -> bp::InvocationContext {
    bp::InvocationContext {
        invocation_id: vec![1, 2, 3, 4],
        hook: 0,
        binding_set_generation: 7,
        deadline_ms: 0,
        correlation: Vec::new(),
    }
}

pub(super) fn md(pairs: &[(&str, &str)]) -> bp::MetadataInput {
    bp::MetadataInput {
        user_metadata: pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        content_type: "text/csv".to_owned(),
    }
}

pub(super) type Outcomes = Vec<Result<GateOutcome, ExtError>>;
/// A session script; it also gets the worker, so a test can kill it mid-invocation (the `cgroup.kill` stand-in).
pub(super) type Script = fn(&mut BrokerSession<UnixDatagram>, &SpawnedWorker) -> Outcomes;

/// What one worker run produced: the script's outcomes (`None` when the session never started, that is no valid
/// `HELLO`) and how the worker ended.
#[derive(Debug, PartialEq)]
pub(super) struct Run {
    pub(super) outcomes: Option<Outcomes>,
    pub(super) exit: WorkerExit,
}

/// The SDK loop's paths: HELLO, `put.admit` Continue and Deny, `head.admit`, and one input near the 64 KiB control
/// body limit (the allocator's growth path); then `GOAWAY` and close.
fn exercise(s: &mut BrokerSession<UnixDatagram>, _w: &SpawnedWorker) -> Outcomes {
    let big = "x".repeat(60 * 1024);
    vec![
        s.invoke(
            hook("put.admit"),
            ctx(),
            md(&[("dataset-id", "ds-42")]),
            INVOKE_DEADLINE,
        ),
        s.invoke(hook("put.admit"), ctx(), md(&[]), INVOKE_DEADLINE),
        s.invoke(hook("head.admit"), ctx(), md(&[]), INVOKE_DEADLINE),
        s.invoke(
            hook("put.admit"),
            ctx(),
            md(&[("dataset-id", big.as_str())]),
            INVOKE_DEADLINE,
        ),
    ]
}

fn exercise_ok() -> Outcomes {
    vec![
        Ok(GateOutcome::Continue),
        Ok(GateOutcome::Deny {
            reason: BoundedReason::new("dataset-id metadata is required"),
            code: None,
        }),
        Ok(GateOutcome::Continue),
        Ok(GateOutcome::Continue),
    ]
}

/// One `put.admit` (the `panic` mode panics in it).
pub(super) fn one_put(s: &mut BrokerSession<UnixDatagram>, _w: &SpawnedWorker) -> Outcomes {
    vec![s.invoke(
        hook("put.admit"),
        ctx(),
        md(&[("dataset-id", "ds-42")]),
        INVOKE_DEADLINE,
    )]
}

/// Spawns the worker under `p`, runs `script` over a checked session, closes it and waits. Everything runs on one
/// helper thread (the worker's parent-death signal is tied to the thread that spawned it), bounded by `WATCHDOG`.
/// The reaped worker must leave no process behind.
pub(super) fn run_worker(p: SpawnPlan, script: Script) -> Run {
    let exe = OwnedFd::from(File::open(example_path()).unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let (b, w) = pair();
        let child = spawn(&p, &exe, w).unwrap();
        let pid = child.pid();
        let peer = ExpectedPeer {
            pid,
            uid: rustix::process::getuid().as_raw(),
        };
        let outcomes = match BrokerSession::start(b, &offer(), HELLO_DEADLINE, &peer) {
            Ok(mut s) => {
                let r = script(&mut s, &child);
                s.goaway("test done");
                Some(r)
            }
            Err(_) => None,
        };
        let exit = child.wait().unwrap();
        let _ = tx.send((Run { outcomes, exit }, pid));
    });
    let (run, pid) = rx
        .recv_timeout(WATCHDOG)
        .expect("the worker run did not finish: a hang");
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "worker {pid} was not reaped"
    );
    run
}

#[test]
fn kill_list_only_runs_the_exercise() {
    // control: the real SDK worker, exec'd under every implemented control (Landlock included), serves the whole
    // exercise when only the kill list applies
    assert_eq!(
        run_worker(worker_plan(None, "worker"), exercise),
        Run {
            outcomes: Some(exercise_ok()),
            exit: WorkerExit::Exited(0)
        }
    );
}

#[test]
fn kill_list_only_lets_the_forbidden_worker_run() {
    // control for the DENY test: the `forbidden` worker's `socket` call is not on the kill list, so without the
    // allowlist's default KILL it serves normally
    assert_eq!(
        run_worker(worker_plan(None, "forbidden"), exercise),
        Run {
            outcomes: Some(exercise_ok()),
            exit: WorkerExit::Exited(0)
        }
    );
}

#[test]
fn ct_ext_54_control_kill_list_only_lets_the_listen_worker_serve() {
    // control for CT-EXT-54's DENY half: the `listen` worker's `TcpListener::bind` (socket, bind, listen) is not on
    // the kill list, so without the allowlist's default KILL the worker goes on to serve the whole exercise
    assert_eq!(
        run_worker(worker_plan(None, "listen"), exercise),
        Run {
            outcomes: Some(exercise_ok()),
            exit: WorkerExit::Exited(0)
        }
    );
}

#[test]
fn kill_list_only_panic_aborts() {
    // control for the panic test: a panicking hook ends the worker through the SDK's abort hook
    let run = run_worker(worker_plan(None, "panic"), one_put);
    assert_eq!(run.exit, WorkerExit::Signaled(libc::SIGABRT), "{run:?}");
    assert!(matches!(run.outcomes.as_deref(), Some([Err(_)])), "{run:?}");
}

/// The arches with a derived `WORKER_ALLOW` (x86_64; aarch64 since the builder derivation).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod derived {
    use super::*;
    use crate::sandbox::policy::WORKER_ALLOW;

    #[test]
    fn allowlist_runs_the_real_sdk_worker() {
        // PRESERVE: under the production program (default KILL plus WORKER_ALLOW) the real worker serves the whole
        // exercise and exits cleanly
        assert_eq!(
            run_worker(worker_plan(Some(WORKER_ALLOW), "worker"), exercise),
            Run {
                outcomes: Some(exercise_ok()),
                exit: WorkerExit::Exited(0)
            }
        );
    }

    #[test]
    fn allowlist_kills_a_forbidden_syscall() {
        // DENY: one `socket` call (not on the kill list, so only the default KILL can stop it) kills the worker
        // before its HELLO; `kill_list_only_lets_the_forbidden_worker_run` is the control
        assert_eq!(
            run_worker(worker_plan(Some(WORKER_ALLOW), "forbidden"), exercise),
            Run {
                outcomes: None,
                exit: WorkerExit::Signaled(libc::SIGSYS)
            }
        );
    }

    #[test]
    fn allowlist_plus_socket_lets_the_forbidden_worker_serve() {
        // control that keeps the DENY test honest: with only the forbidden path's own calls (`UdpSocket::bind`:
        // `socket`, `bind`) added to WORKER_ALLOW, the same `forbidden` worker serves the whole exercise, so
        // `allowlist_kills_a_forbidden_syscall`'s SIGSYS is that path and nothing else. On the card's glibc 2.39
        // (DCR-12, 7 November 2026) that test passed on an `fstat` kill (kernel audit `syscall=80`) while `fstat` was
        // missing from the list, and the forbidden worker would have been killed there with these allowed too,
        // failing this control
        let mut plus: Vec<&'static str> = WORKER_ALLOW.to_vec();
        plus.extend(["socket", "bind"]);
        assert_eq!(
            run_worker(worker_plan(Some(&plus), "forbidden"), exercise),
            Run {
                outcomes: Some(exercise_ok()),
                exit: WorkerExit::Exited(0)
            }
        );
    }

    #[test]
    fn ct_ext_54_a_plugin_cannot_open_a_listener() {
        // CT-EXT-54, EXT half (INV-EXT-50: no plugin opens a listener). DENY: under the production program a worker
        // that tries to open a TCP listener is killed at `socket`, before its HELLO, and serves nothing. PRESERVE is
        // `allowlist_runs_the_real_sdk_worker`, and `ct_ext_54_control_kill_list_only_lets_the_listen_worker_serve` is
        // the control (the kill is the allowlist's doing)
        assert_eq!(
            run_worker(worker_plan(Some(WORKER_ALLOW), "listen"), exercise),
            Run {
                outcomes: None,
                exit: WorkerExit::Signaled(libc::SIGSYS)
            }
        );
    }

    #[test]
    fn allowlist_is_not_vacuous() {
        // falsification of PRESERVE: without `recvfrom` (how the SDK reads LAUNCH) the same worker is killed before
        // its HELLO, so the positive test depends on the list, not on a filter that allows everything
        let short: Vec<&'static str> = WORKER_ALLOW
            .iter()
            .copied()
            .filter(|s| *s != "recvfrom")
            .collect();
        assert_eq!(short.len() + 1, WORKER_ALLOW.len());
        assert_eq!(
            run_worker(worker_plan(Some(&short), "worker"), exercise),
            Run {
                outcomes: None,
                exit: WorkerExit::Signaled(libc::SIGSYS)
            }
        );
    }

    #[test]
    fn local_dev_launch_serves_the_real_sdk_worker() {
        // Rule (SEAM-16 §3.21 "Local development launch"): `local_dev::launch` starts the real SDK worker under the
        // production seccomp program, Landlock and rlimits, and one put.admit continues with dataset-id (ALLOW) and is
        // denied without it (DENY); the worker then exits cleanly on GOAWAY
        let scratch = std::env::temp_dir().join(format!("nvstx-localdev-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).unwrap();
        let exe = example_path();
        let (tx, rx) = std::sync::mpsc::channel();
        let s2 = scratch.clone();
        thread::spawn(move || {
            let mut w = crate::sandbox::local_dev::launch(&exe, &s2).unwrap();
            let md = |pairs: &[(&str, &str)]| -> std::collections::BTreeMap<String, String> {
                pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect()
            };
            let allow = w.invoke(
                hook("put.admit"),
                md(&[("dataset-id", "ds-1")]),
                "text/csv",
                INVOKE_DEADLINE,
            );
            let deny = w.invoke(hook("put.admit"), md(&[]), "text/csv", INVOKE_DEADLINE);
            let exit = w.finish(Duration::from_secs(2)).unwrap();
            let _ = tx.send((allow, deny, exit));
        });
        let (allow, deny, exit) = rx
            .recv_timeout(WATCHDOG)
            .expect("the local-development run did not finish: a hang");
        std::fs::remove_dir_all(&scratch).unwrap();
        assert_eq!(allow, Ok(GateOutcome::Continue));
        assert_eq!(
            deny,
            Ok(GateOutcome::Deny {
                reason: BoundedReason::new("dataset-id metadata is required"),
                code: None,
            })
        );
        assert_eq!(exit, WorkerExit::Exited(0));
    }

    #[test]
    fn local_dev_config_reaches_the_worker() {
        // WP-D2-02 slice 4: `launch_configured` (what `nv-stx-plugin dev --config` calls) delivers the settings to the
        // real SDK worker: its `list.admit` denies with exactly the bytes offered (ALLOW), and a plain `launch` gives
        // `{}`. DENY: settings over 32 KiB are refused before anything is spawned (never truncated)
        use crate::rpc::session::StartFailure;
        use crate::sandbox::local_dev::{
            BindingConfigOffer, ConfigRefusal, LaunchError, MAX_SETTINGS_JSON, launch,
            launch_configured,
        };
        let scratch = std::env::temp_dir().join(format!("nvstx-localcfg-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).unwrap();
        let exe = example_path();
        let settings = br#"{"max_rows":1000,"required":["dataset-id"]}"#;
        let (tx, rx) = std::sync::mpsc::channel();
        let (s2, e2) = (scratch.clone(), exe.clone());
        thread::spawn(move || {
            let offer = BindingConfigOffer {
                settings_json: settings.to_vec(),
            };
            let echo = |w: &mut crate::sandbox::local_dev::LocalDevWorker| {
                w.invoke(
                    hook("list.admit"),
                    Default::default(),
                    "text/csv",
                    INVOKE_DEADLINE,
                )
            };
            let mut w = launch_configured(&e2, &s2, None, &offer).unwrap();
            let configured = echo(&mut w);
            let exit = w.finish(Duration::from_secs(2)).unwrap();
            let mut plain = launch(&e2, &s2).unwrap();
            let empty = echo(&mut plain);
            let _ = plain.finish(Duration::from_secs(2));
            let _ = tx.send((configured, empty, exit));
        });
        let (configured, empty, exit) = rx
            .recv_timeout(WATCHDOG)
            .expect("the local-development run did not finish: a hang");
        let deny = |r: &str| {
            Ok(GateOutcome::Deny {
                reason: BoundedReason::new(r),
                code: None,
            })
        };
        assert_eq!(configured, deny(std::str::from_utf8(settings).unwrap()));
        assert_eq!(empty, deny("{}"));
        assert_eq!(exit, WorkerExit::Exited(0));
        let mut over = vec![b' '; MAX_SETTINGS_JSON - 1];
        over.extend_from_slice(b"{}");
        let refused = launch_configured(
            &exe,
            &scratch,
            None,
            &BindingConfigOffer {
                settings_json: over,
            },
        );
        assert!(
            matches!(
                refused,
                Err(LaunchError::Hello(StartFailure::Config(
                    ConfigRefusal::TooLarge
                )))
            ),
            "settings over 32 KiB must not start a worker"
        );
        std::fs::remove_dir_all(&scratch).unwrap();
    }

    #[test]
    fn a_local_dev_worker_dropped_without_finish_is_killed_and_reaped() {
        // an early return or a panic between launch and finish leaves no worker behind: Drop kills and reaps it.
        // Paired positive: the worker is alive (its /proc entry exists) before the drop
        let scratch = std::env::temp_dir().join(format!("nvstx-localdrop-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).unwrap();
        let exe = example_path();
        let (tx, rx) = std::sync::mpsc::channel();
        let s2 = scratch.clone();
        thread::spawn(move || {
            let w = crate::sandbox::local_dev::launch(&exe, &s2).unwrap();
            let pid = w.pid();
            let alive_before = std::path::Path::new(&format!("/proc/{pid}")).exists();
            drop(w);
            let gone_after = !std::path::Path::new(&format!("/proc/{pid}")).exists();
            let _ = tx.send((alive_before, gone_after));
        });
        let (alive_before, gone_after) = rx
            .recv_timeout(WATCHDOG)
            .expect("the drop did not finish: a hang");
        std::fs::remove_dir_all(&scratch).unwrap();
        assert!(alive_before, "the worker was not running before the drop");
        assert!(
            gone_after,
            "the worker survived (or was not reaped by) the drop"
        );
    }

    #[test]
    fn allowlist_keeps_a_panic_a_panic() {
        // a plugin crash stays distinguishable from a sandbox violation: SIGABRT, as under the kill list alone
        let run = run_worker(worker_plan(Some(WORKER_ALLOW), "panic"), one_put);
        assert_eq!(run.exit, WorkerExit::Signaled(libc::SIGABRT), "{run:?}");
        assert!(matches!(run.outcomes.as_deref(), Some([Err(_)])), "{run:?}");
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[test]
fn unqualified_arch_fails_closed_at_exec() {
    // no list is derived for this arch yet: the production program (empty WORKER_ALLOW) kills the worker at
    // `execveat`, so an unqualified arch fails closed rather than running unconfined
    assert!(crate::sandbox::policy::WORKER_ALLOW.is_empty());
    assert_eq!(
        run_worker(
            worker_plan(Some(crate::sandbox::policy::WORKER_ALLOW), "worker"),
            exercise
        ),
        Run {
            outcomes: None,
            exit: WorkerExit::Signaled(libc::SIGSYS)
        }
    );
}
