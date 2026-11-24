#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use std::io::Write as _;
use std::process::{Command, Output};
use std::time::Duration;

use nv_stx_object_io::pipeline::batch::Batch;
use nv_stx_object_io::pipeline::stage::DEFAULT_RESPAWN;
use nv_stx_object_io::pipeline::write::{LostAt, Staged, start_write_path};

const CHILD: &str = "NVSTX_E2A_ABORT_CHILD";
const STARTED: &str = "e2a-child-started";
const PUBLISH_ENTERED: &str = "e2a-publish-entered";
const NEXT_OBJECT_OK: &str = "e2a-next-object-ok";

fn limits() -> WriteLimits {
    WriteLimits {
        stage_workers: 1,
        publish_workers: 1,
        depth: 4,
        batch: BatchLimits {
            max_items: 1,
            max_bytes: u64::MAX,
            linger: Duration::from_millis(1),
        },
        respawn: DEFAULT_RESPAWN,
    }
}

/// A registered-memory lease, standing in for CP-015's type until it exists.
struct RegisteredStandIn;
impl LeaseMemory for RegisteredStandIn {
    const REGISTERED: bool = true;
}

/// The derivation (lane nv-stx's Q1 condition): host leases never run stage and flush fail-stop.
#[test]
fn host_leases_never_run_stages_fail_stop() {
    let c = write_config::<HostLease>(limits());
    assert!(!c.fail_stop_stages);
    assert_eq!(
        c.fail_stop as usize, fail_stop_opener as fn(&'static str) -> FailStopToken as usize,
        "storage's own opener, always"
    );
}

/// The derivation's other half: a registered lease type runs stage and flush fail-stop.
#[test]
fn a_registered_lease_type_runs_stages_fail_stop() {
    assert!(write_config::<RegisteredStandIn>(limits()).fail_stop_stages);
}

fn marker(m: &str) {
    let _ = writeln!(std::io::stderr(), "{m}");
}

/// The longest a child may run before the harness kills it (LOW 1).
const CHILD_BOUND: Duration = Duration::from_secs(60);

/// Re-runs this test binary as a child running only [`child_entry`] with `case` and `env`. The child is polled until
/// `bound`, then killed: `None` is a child that did not finish, a harness failure, never a pass. Its stderr is
/// drained by a reader thread, so a full pipe cannot stall the poll; stdout is not kept.
fn run_child_within(case: &str, env: &[(&str, &str)], bound: Duration) -> Option<Output> {
    use std::io::Read as _;
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "engines::tests::child_entry",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(CHILD, case)
        .envs(env.iter().copied())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the child (harness)");
    let mut pipe = child.stderr.take().expect("the child's stderr (harness)");
    let reader = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = pipe.read_to_end(&mut b);
        b
    });
    let deadline = std::time::Instant::now() + bound;
    let status = loop {
        if let Some(s) = child.try_wait().expect("poll the child (harness)") {
            break Some(s);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stderr = reader.join().unwrap_or_default();
    status.map(|status| Output {
        status,
        stdout: Vec::new(),
        stderr,
    })
}

/// [`run_child_within`] with [`CHILD_BOUND`]; a child that runs past it fails the test as a harness failure.
fn run_child_env(case: &str, env: &[(&str, &str)]) -> Output {
    run_child_within(case, env, CHILD_BOUND).unwrap_or_else(|| {
        panic!("harness failure: the {case} child did not finish within {CHILD_BOUND:?}")
    })
}

fn run_child(case: &str) -> Output {
    run_child_env(case, &[])
}

fn lost(_: LostAt, _: &u32) -> &'static str {
    "lost"
}

/// One write path from storage's own configuration (`write_config::<HostLease>`), on a fresh runtime, with the
/// stage or the publication panicking on object 0; objects 0 and 1 are sent and their acks read.
fn child_path(panic_in_publish: bool) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime (harness)");
    rt.block_on(async move {
        let path = start_write_path(
            write_config::<HostLease>(limits()),
            |_: &u32| 1,
            |i: &u32| *i,
            move |i: u32| async move {
                if !panic_in_publish && i == 0 {
                    panic!("injected panic in an unflagged stage");
                }
                Ok::<u32, &'static str>(i)
            },
            |b: Batch<Staged<u32, u32, u32, &'static str>>| async move { (b, Ok(())) },
            move |s: u32| async move {
                if panic_in_publish && s == 0 {
                    marker(PUBLISH_ENTERED);
                    panic!("injected panic in a publication");
                }
                Ok::<u32, &'static str>(s)
            },
            lost,
        );
        let mut p = path.into_parts();
        p.input.send(0).await.unwrap();
        let first = tokio::time::timeout(ACK_BOUND, p.acks.next())
            .await
            .expect("an ack within the bound (harness)")
            .expect("an ack")
            .expect("no PathDown");
        assert_eq!(
            first.result,
            Err("lost"),
            "the panicked object is answered lost"
        );
        p.input.send(1).await.unwrap();
        let second = tokio::time::timeout(ACK_BOUND, p.acks.next())
            .await
            .expect("an ack within the bound (harness)")
            .expect("an ack")
            .expect("no PathDown");
        assert_eq!(second.result, Ok(1));
        marker(NEXT_OBJECT_OK);
    });
}

/// The child: does nothing unless the parent set [`CHILD`]. The `serve-run-policy` case branches before any install
/// (MED-2: only `serve::run` may install the policy there); every other case installs the service policy itself, as
/// `serve::run` does.
#[test]
fn child_entry() {
    let Ok(case) = std::env::var(CHILD) else {
        return;
    };
    if case == "serve-run-policy" {
        return child_serve_run_policy();
    }
    nv_stx_runtime::install_panic_policy(nv_stx_runtime::Policy::Service).expect("install");
    marker(STARTED);
    match case.as_str() {
        "publish-panics" => child_path(true),
        "stage-panics" => child_path(false),
        // LOW 1: a child that never finishes, for the harness bound's own test
        "hang" => std::thread::sleep(Duration::from_secs(3600)),
        other => panic!("unknown child case {other}"),
    }
}

/// MED-2, the child: a real `serve::run` with a valid configuration and the malformed `NOTIFY_SOCKET` the parent
/// set. The start is refused (70) after the policy install and the runtime build, before any pool or socket file;
/// then the policy `serve::run` installed must be the service policy.
fn child_serve_run_policy() {
    marker(STARTED);
    let cfg = crate::config::tests::valid_config("e2b-med2");
    assert_eq!(
        crate::serve::run(&cfg),
        70,
        "the malformed NOTIFY_SOCKET refuses"
    );
    let e = nv_stx_runtime::install_panic_policy(nv_stx_runtime::Policy::Worker)
        .expect_err("serve::run installed a policy");
    assert_eq!(e.installed, nv_stx_runtime::Policy::Service);
    marker(SERVICE_POLICY);
}

const SERVICE_POLICY: &str = "e2b-serve-run-installed-the-service-policy";
const ACK_BOUND: Duration = Duration::from_secs(10);

/// MED-2 (lane nv-stx's E2 condition, SEAM-01 §3.12): `serve::run` itself installs `Policy::Service` before any
/// thread. DENY half: a later install of another policy is refused with `installed: Service`; deleting the install
/// from `serve::run` turns this red (the child's `Worker` install would succeed).
#[test]
fn serve_run_installs_the_service_policy() {
    let o = run_child_env("serve-run-policy", &[("NOTIFY_SOCKET", "relative/notify")]);
    let err = stderr(&o);
    assert!(
        err.contains(STARTED),
        "no data: the child never started: {err}"
    );
    assert!(o.status.success(), "child failed: {:?} {err}", o.status);
    assert!(err.contains(SERVICE_POLICY), "{err}");
}

/// LOW 1: the harness bound fires. A child that never finishes is killed at the bound and reported as not finished
/// (a harness failure), never as a pass, and the harness returns well inside the bound plus its poll.
#[test]
fn a_hung_child_is_killed_at_the_bound() {
    let t = std::time::Instant::now();
    assert!(
        run_child_within("hang", &[], Duration::from_secs(2)).is_none(),
        "a hung child must not read as finished"
    );
    assert!(
        t.elapsed() < Duration::from_secs(30),
        "the bound held: {:?}",
        t.elapsed()
    );
}

const CONFIGURED: RoleFacts = RoleFacts {
    configured_pools: 1,
    pools_open: true,
};
const DOWN: Health = Health::NotReady {
    stage: nv_stx_telemetry::stage::Stage::Read,
    reason: NotReadyReason::NoLiveWorker,
};
const CAPPED: Health = Health::NotReady {
    stage: nv_stx_telemetry::stage::Stage::Verify,
    reason: NotReadyReason::RespawnCapReached,
};

fn not_ready(reasons: &[ReasonCode]) -> DataReady {
    DataReady::NotReady {
        reasons: reasons.to_vec(),
    }
}

/// Q4 (lane nv-stx's ruling, SEAM-19 L1139). DENY: a configured storage role is never `Unconfigured`; with its
/// pools not open it is `NotReady{pools_not_open}`, whatever its engines say. PRESERVE: the empty host (no pool
/// configured) is still `Unconfigured` (CT-DEP-04).
#[test]
fn a_configured_role_is_never_unconfigured_and_the_empty_host_is() {
    let closed_pools = RoleFacts {
        configured_pools: 3,
        pools_open: false,
    };
    assert_eq!(
        data_ready(closed_pools, &[]),
        not_ready(&[ReasonCode::PoolsNotOpen])
    );
    assert_eq!(
        data_ready(closed_pools, &[PathState::Health(Health::Ready)]),
        not_ready(&[ReasonCode::PoolsNotOpen])
    );
    let empty = RoleFacts {
        configured_pools: 0,
        pools_open: false,
    };
    assert_eq!(data_ready(empty, &[]), DataReady::Unconfigured);
}

/// PRESERVE: open pools and every engine path ready is `Ready`, the only ready state.
#[test]
fn every_path_ready_is_ready() {
    let r = data_ready(
        CONFIGURED,
        &[
            PathState::Health(Health::Ready),
            PathState::Health(Health::Ready),
        ],
    );
    assert_eq!(r, DataReady::Ready);
    assert!(r.is_ready());
}

/// DENY: a stage without a worker, a capped stage or a closed source is not ready with its reason, deduplicated
/// and ordered; an open role with no engine is not ready either.
#[test]
fn a_dead_stage_is_not_ready_with_its_reason() {
    assert_eq!(
        data_ready(CONFIGURED, &[PathState::Health(DOWN)]),
        not_ready(&[ReasonCode::EngineStageNoWorker])
    );
    assert_eq!(
        data_ready(
            CONFIGURED,
            &[
                PathState::Health(CAPPED),
                PathState::Health(DOWN),
                PathState::Closed
            ]
        ),
        not_ready(&[
            ReasonCode::EngineStageNoWorker,
            ReasonCode::EngineStageCapped
        ])
    );
    assert_eq!(
        data_ready(CONFIGURED, &[]),
        not_ready(&[ReasonCode::EngineStageNoWorker])
    );
}

async fn next_change(rx: &mut watch::Receiver<DataReady>) -> Option<DataReady> {
    match tokio::time::timeout(Duration::from_millis(200), rx.changed()).await {
        Ok(Ok(())) => Some(rx.borrow_and_update().clone()),
        _ => None,
    }
}

/// The bridge follows its source: Ready, then down (published), an unchanged write (not published), then
/// recovered (published).
#[tokio::test]
async fn the_bridge_publishes_only_changes_and_follows_recovery() {
    let (htx, hrx) = watch::channel(Health::Ready);
    let (mut rx, _task) = spawn_readiness_bridge(
        CONFIGURED,
        Sources {
            read: Some(hrx),
            write: None,
        },
    );
    assert_eq!(*rx.borrow_and_update(), DataReady::Ready);
    htx.send(DOWN).unwrap();
    assert_eq!(
        next_change(&mut rx).await,
        Some(not_ready(&[ReasonCode::EngineStageNoWorker]))
    );
    htx.send(DOWN).unwrap();
    assert_eq!(
        next_change(&mut rx).await,
        None,
        "no change, nothing published"
    );
    htx.send(Health::Ready).unwrap();
    assert_eq!(
        next_change(&mut rx).await,
        Some(DataReady::Ready),
        "recovery"
    );
}

/// Fail closed (check-your-plan H2). DENY: when a source's board is gone (its engine dropped), the role is not
/// ready, never left at the last `Ready`. PRESERVE: the other, live source alone being ready does not hide it, and
/// a live ready source keeps the role ready.
#[tokio::test]
async fn a_closed_health_source_is_not_ready() {
    let (rtx, rrx) = watch::channel(Health::Ready);
    let (_wtx, wrx) = watch::channel(Health::Ready);
    let (mut rx, _task) = spawn_readiness_bridge(
        CONFIGURED,
        Sources {
            read: Some(rrx),
            write: Some(wrx),
        },
    );
    assert_eq!(
        *rx.borrow_and_update(),
        DataReady::Ready,
        "both live and ready"
    );
    drop(rtx);
    assert_eq!(
        next_change(&mut rx).await,
        Some(not_ready(&[ReasonCode::EngineStageNoWorker])),
        "a gone engine is not ready"
    );
}

/// The interim (XO ruling, WP-M0-08 task 5 lifts it): a role's data readiness goes nowhere outside this process
/// today. Storage names no supervisor socket, module or listener anywhere in its sources (SEAM-12's supervisor
/// listener row, ID 0x0005, has no nv-stx-net constant yet, so it is matched by value and by name); the readiness types are
/// named only where the bridge, the STATUS text and their tests live; and the off-process constant is false. The
/// supervisor-channel work must flip all of it deliberately. Every needle is built with `concat!`, so the scan never
/// finds this test's own source (D9 E2b MED-1).
///
/// One file is exempt from the socket needles, by its exact path (XO ruling, 13 November 2026, KMS 2e (ii-a1)):
/// `scc_metadata.rs` binds storage's supervisor socket for the `ProductDispatch(Metadata)` channel only. It still may
/// not name the readiness types, and its own test `the_scc_session_sends_only_hello_ack_and_dispatch_results` is the
/// structural oracle that the channel carries no readiness: the session answers only `HelloAck` and
/// `ProductDispatchResult`.
#[test]
fn the_data_readiness_never_leaves_the_process_yet() {
    // at runtime (`black_box` keeps it out of const evaluation): flipping the constant turns this test red rather
    // than breaking the build
    assert!(
        !std::hint::black_box(DATA_READINESS_OFF_PROCESS),
        "the data readiness leaves the process"
    );
    let needles = [
        concat!("/run/nv-stx/", "supervisor"),
        concat!("supervisor", ".sock"),
        concat!("nv_stx_runtime::", "supervisor"),
        concat!("svc", ".supervisor"),
        concat!("ListenerId", "(5)"),
        concat!("ListenerId", "(0x0005)"),
        concat!("ListenerId", "(0x5)"),
    ];
    let types = [
        concat!("Data", "Ready"),
        concat!("Reason", "Code"),
        concat!("Dependency", "Ref"),
    ];
    // relative to src/: the bridge and its tests, the step-8 loop, and the open-pass tests that read the readiness
    let may_name_types = [
        "engines.rs",
        "engines/tests.rs",
        "serve.rs",
        "pools/tests.rs",
    ];
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src.clone()];
    let mut scanned = Vec::new();
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let rel = p.strip_prefix(&src).unwrap().to_string_lossy().into_owned();
                let text = std::fs::read_to_string(&p).unwrap();
                if rel != SUPERVISOR_SOCKET_OWNER {
                    for n in needles {
                        assert!(!text.contains(n), "{rel} names {n}");
                    }
                }
                if !may_name_types.contains(&rel.as_str()) {
                    for t in types {
                        assert!(!text.contains(t), "{rel} names {t}");
                    }
                }
                scanned.push(rel);
            }
        }
    }
    // harness: the scan read storage's sources, the allowlisted files among them, or it proves nothing
    assert!(scanned.len() > 5, "the scan read {scanned:?}");
    for f in may_name_types.iter().chain([&SUPERVISOR_SOCKET_OWNER]) {
        assert!(
            scanned.iter().any(|s| s == f),
            "harness: {f} not scanned: {scanned:?}"
        );
    }
}

/// The one storage source that may name the supervisor socket (relative to `src/`; the XO ruling above).
const SUPERVISOR_SOCKET_OWNER: &str = "scc_metadata.rs";

/// STATUS shows the readiness as text, with its reasons, within the notifier's limit.
#[test]
fn the_status_text_shows_the_data_readiness() {
    let t = status_text("base", &not_ready(&[ReasonCode::PoolsNotOpen]));
    assert_eq!(t, "base; data=not_ready (pools_not_open)");
    assert!(t.len() < nv_stx_runtime::notify::MAX_STATUS_BYTES);
    assert_eq!(status_text("base", &DataReady::Ready), "base; data=ready");
}

/// S4.32 S5m PRESERVE: the cross-server counters part (`exec::protection_metrics`) changes nothing the agent reads from
/// the STATUS line: the advisories and the last `;` part (`data=`) are the same with it as without it, and the line,
/// composed as `serve`'s `send_status` composes it, stays inside the notifier's limit.
#[cfg(feature = "data-path")]
#[test]
fn s432_s5m_the_counters_part_keeps_the_agents_reading() {
    use nv_stx_config::readiness::AdvisoryCode;
    use nv_stx_runtime::notify::MAX_STATUS_BYTES;
    let base = "product nvrpc/1 acceptor; time=synced; advisories: protection_rows_lost";
    for now in [DataReady::Ready, not_ready(&[ReasonCode::PoolsNotOpen])] {
        let without = status_text(base, &now);
        let part = crate::exec::protection_metrics::snapshot()
            .status_part(MAX_STATUS_BYTES - without.len());
        assert!(part.starts_with("; counters={"), "{part}");
        assert!(!part[1..].contains(';'), "one part: {part}");
        let with = status_text(&format!("{base}{part}"), &now);
        assert_eq!(
            AdvisoryCode::from_status(&with),
            AdvisoryCode::from_status(&without)
        );
        assert_eq!(with.rsplit(';').next(), without.rsplit(';').next());
        assert!(with.len() <= MAX_STATUS_BYTES);
    }
}

/// The change log names each path and, when it is not ready, its stage and reason (the aggregate `ReasonCode`
/// carries neither, SEAM-19 0.37); a ready path reads `ready`, and no hosted engine reads `none`.
#[test]
fn the_change_log_names_each_path_and_its_stage() {
    let d = path_detail(&[
        ("read", PathState::Health(CAPPED)),
        ("write", PathState::Closed),
    ]);
    assert!(d.starts_with("read="), "{d}");
    assert!(
        d.contains("Verify") && d.contains("RespawnCapReached"),
        "{d}"
    );
    assert!(d.ends_with("; write=closed"), "{d}");
    assert_eq!(
        path_detail(&[("read", PathState::Health(Health::Ready))]),
        "read=ready"
    );
    assert_eq!(path_detail(&[]), "none");
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// DENY (lane nv-stx's E2 condition; SEAM-01 §3.12): under storage's service policy, a panic in a publication
/// aborts the process (SIGABRT) before any unwind: the commit decision is never left half-observed and the path
/// never carries on.
#[cfg(unix)]
#[test]
fn a_panic_in_publish_aborts_the_storage_process() {
    use std::os::unix::process::ExitStatusExt as _;
    let o = run_child("publish-panics");
    let err = stderr(&o);
    // harness: a child that never started (or never reached the publication) is no data, not a pass
    assert!(
        err.contains(STARTED),
        "no data: the child never started: {err}"
    );
    assert!(
        err.contains(PUBLISH_ENTERED),
        "no data: the publication never ran: {err}"
    );
    assert_eq!(
        o.status.signal(),
        Some(6),
        "SIGABRT expected: {:?} {err}",
        o.status
    );
    assert!(
        !err.contains(NEXT_OBJECT_OK),
        "the path carried on after the panic: {err}"
    );
}

/// PRESERVE: the same policy and the same storage configuration, but the panic is in a stage that is not flagged
/// fail-stop (host leases): it is contained, the object is answered lost, the replacement serves the next object,
/// and the process exits normally.
#[test]
fn a_panic_in_an_unflagged_stage_is_contained() {
    let o = run_child("stage-panics");
    let err = stderr(&o);
    assert!(
        err.contains(STARTED),
        "no data: the child never started: {err}"
    );
    assert!(
        o.status.success(),
        "the child must not abort: {:?} {err}",
        o.status
    );
    assert!(
        err.contains(NEXT_OBJECT_OK),
        "the next object was not served: {err}"
    );
}
