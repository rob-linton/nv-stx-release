//! Storage as the engines' host (D9 EXEC slice E2a; plan `/var/tmp/nvstx-nv-stx5/plan-d9-e2.md`, lane nv-stx's
//! scope-check rulings).
//!
//! What hosting object-io's engines requires of storage (since E2b the GET engine is hosted over the one open pool,
//! `crate::pools`; E5 hosts the write path):
//! - The process's panic policy is `Policy::Service` (`serve::run`, before any thread), so a panic inside a fail-stop
//!   scope aborts the process and any other panic is contained (SEAM-01 §3.12, OD-WS-07).
//! - [`fail_stop_opener`] is the scope opener object-io's write path takes (`WriteConfig::fail_stop`): object-io cannot
//!   name nv-stx-runtime, so storage supplies it.
//! - [`write_config`] is the one place a write path's configuration is made. Whether its stage and flush run
//!   fail-stop comes from the type of lease its items hold ([`LeaseMemory`]), never from configuration: registered
//!   (DMA) memory that hardware may still write must abort, host memory is contained and its worker replaced.
//!
//! - The readiness bridge B: the engines' `Health` becomes the role's SEAM-19 `DataReady` ([`spawn_readiness_bridge`]).
//!   It stays in this process ([`DATA_READINESS_OFF_PROCESS`]) until the supervisor channel exists (WP-M0-08 task 5).
//!   The step-8 loop respawns it once the pools are open and hosted ([`OpenDriver`], [`Hosted`]).
//!
//! Owed (recorded, not done here): the read path has no fail-stop wrap, which is right for host leases; when CP-015's
//! registered read leases exist, its DMA-holding stages need the same wrap.

use nv_stx_config::readiness::{DataReady, ReasonCode};
use nv_stx_kernel::resources::buffers::HostLease;
use nv_stx_object_io::pipeline::durable::BatchLimits;
use nv_stx_object_io::pipeline::failstop::FailStopToken;
use nv_stx_object_io::pipeline::health::{Health, NotReadyReason};
use nv_stx_object_io::pipeline::stage::Respawn;
use nv_stx_object_io::pipeline::write::WriteConfig;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Storage's fail-stop scope opener: nv-stx-runtime's `fail_stop_scope`, held in object-io's opaque token. Under the
/// service policy a panic while the scope is open aborts the process before any unwind.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "a write path is hosted from E5 (D9 EXEC)")
)]
pub(crate) fn fail_stop_opener(reason: &'static str) -> FailStopToken {
    // SEAM-01 OD-WS-07: (§3.12) a publication, or a stage holding registered memory, is fail-stop
    FailStopToken::new(nv_stx_runtime::fail_stop_scope(reason))
}

/// Whether the leases a write path's items hold are registered (DMA) memory: the single source of
/// `WriteConfig::fail_stop_stages` (lane nv-stx's Q1 ruling). CP-015's registered lease implements it with `true`
/// when that type exists.
pub(crate) trait LeaseMemory {
    const REGISTERED: bool;
}

/// Host memory: a panic in a stage holding it is contained and the worker replaced.
impl LeaseMemory for HostLease {
    const REGISTERED: bool = false;
}

/// A write path's sizing: every `WriteConfig` field except the two fail-stop ones, which only [`write_config`] sets.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "a write path is hosted from E5 (D9 EXEC)")
)]
pub(crate) struct WriteLimits {
    pub(crate) stage_workers: usize,
    pub(crate) publish_workers: usize,
    pub(crate) depth: usize,
    pub(crate) batch: BatchLimits,
    pub(crate) respawn: Respawn,
}

/// The write path configuration for items holding leases of type `L`: storage's fail-stop opener, and stage and flush
/// fail-stop exactly when `L` is registered memory.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "a write path is hosted from E5 (D9 EXEC)")
)]
pub(crate) fn write_config<L: LeaseMemory>(limits: WriteLimits) -> WriteConfig {
    WriteConfig {
        stage_workers: limits.stage_workers,
        publish_workers: limits.publish_workers,
        depth: limits.depth,
        batch: limits.batch,
        respawn: limits.respawn,
        fail_stop: fail_stop_opener,
        fail_stop_stages: L::REGISTERED,
    }
}

/// What the bridge knows about the role besides its engines.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RoleFacts {
    /// Pools the configuration names (storage's config always names 1-16; 0 is the empty host).
    pub(crate) configured_pools: usize,
    /// Whether they are open (E2b opens them).
    pub(crate) pools_open: bool,
}

/// One engine path as the bridge sees it: its health, or `Closed` once its board is gone. A closed source is not ready
/// (fail closed): an engine that went away never leaves a stale `Ready` behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PathState {
    Health(Health),
    Closed,
}

/// The role's data readiness from its facts and its engine paths (SEAM-19 §3.11, lane nv-stx's rulings):
/// - no configured pool: the empty host, `Unconfigured`;
/// - a configured role is never `Unconfigured`: pools not open give `PoolsNotOpen`, an open role with no engine gives
///   `EngineStageNoWorker`, and each path not ready gives its reason (`NoLiveWorker` or a closed source:
///   `EngineStageNoWorker`; `RespawnCapReached`: `EngineStageCapped`), deduplicated and ordered;
/// - `Ready` only when none of those holds.
pub(crate) fn data_ready(role: RoleFacts, paths: &[PathState]) -> DataReady {
    if role.configured_pools == 0 {
        return DataReady::Unconfigured;
    }
    let mut reasons = Vec::new();
    if !role.pools_open {
        reasons.push(ReasonCode::PoolsNotOpen);
    } else if paths.is_empty() {
        reasons.push(ReasonCode::EngineStageNoWorker);
    }
    for p in paths {
        match p {
            PathState::Health(Health::Ready) => {}
            PathState::Health(Health::NotReady {
                reason: NotReadyReason::RespawnCapReached,
                ..
            }) => reasons.push(ReasonCode::EngineStageCapped),
            PathState::Health(Health::NotReady {
                reason: NotReadyReason::NoLiveWorker,
                ..
            })
            | PathState::Closed => reasons.push(ReasonCode::EngineStageNoWorker),
        }
    }
    reasons.sort_unstable();
    reasons.dedup();
    if reasons.is_empty() {
        DataReady::Ready
    } else {
        DataReady::NotReady { reasons }
    }
}

/// The engines whose health the bridge follows (E2b adds the GET engine's, E5 the write path's).
#[derive(Debug, Default)]
pub(crate) struct Sources {
    pub(crate) read: Option<watch::Receiver<Health>>,
    pub(crate) write: Option<watch::Receiver<Health>>,
}

impl Sources {
    /// No engine hosted.
    pub(crate) fn none() -> Self {
        Self::default()
    }
}

/// What hosting the opened pools gave the role (D9 E2b): the bridge's sources, and what must live as long as the
/// process (the engine, or the open pools when none is hosted).
#[cfg_attr(
    not(all(feature = "provider-cp-014", any(test, feature = "bed-config-source"))),
    allow(
        dead_code,
        reason = "built only by crate::pools, compiled with that module"
    )
)]
pub(crate) struct Hosted {
    pub(crate) sources: Sources,
    pub(crate) keep: Box<dyn std::any::Any + Send>,
}

/// The open pass as the step-8 loop sees it (`crate::pools::Opening` in a bed-config-source build).
pub(crate) trait OpenDriver {
    /// Resolves once, when every configured pool is open and hosted; pending forever otherwise. Cancel-safe: the
    /// step-8 `select!` drops it whenever another arm wins.
    fn next(&mut self) -> impl std::future::Future<Output = Hosted>;
    /// Stops a pass in flight (at stop).
    fn abort(&mut self);
}

/// No registration source: nothing is opened, so the role reads `pools_not_open`.
impl<T: OpenDriver> OpenDriver for Option<T> {
    async fn next(&mut self) -> Hosted {
        match self {
            Some(d) => d.next().await,
            None => std::future::pending().await,
        }
    }

    fn abort(&mut self) {
        if let Some(d) = self {
            d.abort();
        }
    }
}

/// The driver of a build with no registration source (never constructed: such a build holds `None::<NoOpen>`).
#[cfg_attr(
    feature = "bed-config-source",
    allow(
        dead_code,
        reason = "a bed-config-source build drives crate::pools::Opening"
    )
)]
pub(crate) enum NoOpen {}

impl OpenDriver for NoOpen {
    async fn next(&mut self) -> Hosted {
        match *self {}
    }

    fn abort(&mut self) {
        match *self {}
    }
}

/// Where a role's data readiness goes today: only into this process (the bridge's `watch`, its log and the STATUS
/// text). WP-M0-08 task 5 (the SEAM-19 §3.7 supervisor channel, lane nv-stx's) lifts this: it must flip this constant
/// and the test that pins it, deliberately.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "pinned by its test until WP-M0-08 task 5 flips it"
    )
)]
pub(crate) const DATA_READINESS_OFF_PROCESS: bool = false;

/// Starts the bridge: the role's data readiness on a `watch`, recomputed on every change of a source and published
/// only when it changes (event-driven, never polled: SEAM-19 §3.7), each change logged. The receiver's first value is
/// the readiness at the start. The task ends when every receiver is dropped.
pub(crate) fn spawn_readiness_bridge(
    role: RoleFacts,
    mut sources: Sources,
) -> (watch::Receiver<DataReady>, JoinHandle<()>) {
    let mut closed = [false; 2];
    let (first, labelled) = compute(role, &mut sources, closed);
    log_change(&first, &labelled);
    let (tx, rx) = watch::channel(first);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                r = changed(&mut sources.read), if sources.read.is_some() && !closed[0] => {
                    if r.is_err() {
                        closed[0] = true;
                    }
                }
                r = changed(&mut sources.write), if sources.write.is_some() && !closed[1] => {
                    if r.is_err() {
                        closed[1] = true;
                    }
                }
                () = tx.closed() => return,
            }
            let (now, labelled) = compute(role, &mut sources, closed);
            tx.send_if_modified(|current| {
                if *current == now {
                    return false;
                }
                log_change(&now, &labelled);
                *current = now;
                true
            });
        }
    });
    (rx, task)
}

async fn changed(rx: &mut Option<watch::Receiver<Health>>) -> Result<(), watch::error::RecvError> {
    match rx {
        Some(rx) => rx.changed().await,
        None => std::future::pending().await,
    }
}

/// Each hosted path's state, labelled by its engine (`read`, `write`), for the change log.
type Labelled = Vec<(&'static str, PathState)>;

fn compute(role: RoleFacts, sources: &mut Sources, closed: [bool; 2]) -> (DataReady, Labelled) {
    let mut labelled = Vec::with_capacity(2);
    for (label, rx, gone) in [
        ("read", &mut sources.read, closed[0]),
        ("write", &mut sources.write, closed[1]),
    ] {
        if let Some(rx) = rx {
            labelled.push((
                label,
                if gone {
                    PathState::Closed
                } else {
                    PathState::Health(*rx.borrow_and_update())
                },
            ));
        }
    }
    let paths: Vec<PathState> = labelled.iter().map(|(_, s)| *s).collect();
    (data_ready(role, &paths), labelled)
}

/// The per-path detail of a change, `read=…; write=…`: each hosted path with its stage and reason when not ready
/// (`Health`'s own `Debug`: stage names and counters only, no tenant data), or `none` when no engine is hosted.
fn path_detail(labelled: &[(&'static str, PathState)]) -> String {
    if labelled.is_empty() {
        return "none".to_owned();
    }
    labelled
        .iter()
        .map(|(label, state)| match state {
            PathState::Health(Health::Ready) => format!("{label}=ready"),
            PathState::Health(h) => format!("{label}={h:?}"),
            PathState::Closed => format!("{label}=closed"),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn log_change(now: &DataReady, labelled: &[(&'static str, PathState)]) {
    let reasons = match now {
        DataReady::NotReady { reasons } => reasons
            .iter()
            .map(|r| r.name())
            .collect::<Vec<_>>()
            .join(","),
        DataReady::Unavailable { dependency } => dependency.name().to_owned(),
        DataReady::Unconfigured | DataReady::Ready => String::new(),
    };
    tracing::info!(
        data_ready = now.name(),
        reasons = %reasons,
        paths = %path_detail(labelled),
        "storage: data readiness (SEAM-19 §3.11; held in this process until the supervisor channel)"
    );
}

/// The STATUS line: `base` and the data readiness, as display text only (SEAM-19 L547: sd_notify carries no
/// readiness), within the notifier's limit.
pub(crate) fn status_text(base: &str, now: &DataReady) -> String {
    let mut text = format!("{base}; data={}", now.name());
    if let DataReady::NotReady { reasons } = now {
        text.push_str(" (");
        let names: Vec<&str> = reasons.iter().map(|r| r.name()).collect();
        text.push_str(&names.join(","));
        text.push(')');
    }
    text
}

#[cfg(test)]
mod tests {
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
        let may_name_types = ["engines.rs", "serve.rs", "pools/tests.rs"];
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
                    for n in needles {
                        assert!(!text.contains(n), "{rel} names {n}");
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
        for f in may_name_types {
            assert!(
                scanned.iter().any(|s| s == f),
                "harness: {f} not scanned: {scanned:?}"
            );
        }
    }

    /// STATUS shows the readiness as text, with its reasons, within the notifier's limit.
    #[test]
    fn the_status_text_shows_the_data_readiness() {
        let t = status_text("base", &not_ready(&[ReasonCode::PoolsNotOpen]));
        assert_eq!(t, "base; data=not_ready (pools_not_open)");
        assert!(t.len() < nv_stx_runtime::notify::MAX_STATUS_BYTES);
        assert_eq!(status_text("base", &DataReady::Ready), "base; data=ready");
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
}
