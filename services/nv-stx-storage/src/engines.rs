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
    feature = "provider-cp-014",
    allow(
        dead_code,
        reason = "a build that links CP-014 drives crate::pools::Opening (P7: the bed's rows or the product stub)"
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
mod tests;
