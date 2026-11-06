//! The footprint report on demand: `GET /v1/system/footprint` on `agent.mgmt` (WP-D0-11 (S1.11), EX-D0-11
//! "footprint report served"; SEAM-19 0.36's owed serving change).
//!
//! - **Window.** A baseline [`Sample`] is taken when the management host starts ([`FootprintHost::start`]), and every
//!   request takes the end sample, so a report covers the agent's run from that start to the request (one
//!   `InvocationID`; a restart starts a new baseline, never a delta across invocations).
//! - **State.** `active_management`: the report is served only to a verified management session.
//! - **Off the async runtime.** The end sample (cgroup reads, the directory walk and the one `systemctl show` child)
//!   and the build run under `spawn_blocking`, bounded by [`REPORT_TIMEOUT`]; a timeout is 503
//!   `ERR_DEPENDENCY_UNAVAILABLE`, never a partial report. The `systemctl` child itself keeps its own D-Bus timeout;
//!   a child still running after the deadline finishes on the blocking pool and its result is dropped.
//! - **Scope.** Node inventory (`platform`): node authority only, for an unrestricted `node.admin` session (the caller
//!   checks), never a tenant audience.
//! - **Residuals.** The directory walk is the task-9 walk over the agent-owned `/var/lib/nv-stx/agent` (no entry or
//!   depth cap yet, task 9 LOW-1); requests are not rate-limited beyond the listener's connection cap; `limits` and
//!   `active_peaks` wait for report v2.

use std::sync::Arc;
use std::time::Duration;

use nv_stx_config::readiness::RunningState;
use nv_stx_package::PlatformFacts;

use super::sources::Location;
use super::{FootprintError, FootprintSources, ReportContext, Sample, locate, report};

/// How long one report may take before the request is answered 503.
pub(crate) const REPORT_TIMEOUT: Duration = Duration::from_secs(10);

/// Why no report was served.
#[derive(Debug)]
pub(crate) enum ServeError {
    /// The report could not be built (a clock).
    Build(FootprintError),
    /// The report did not finish within [`REPORT_TIMEOUT`], or its blocking task failed.
    Timeout,
    /// The report did not serialize.
    Encode,
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Build(e) => write!(f, "the report could not be built: {e}"),
            Self::Timeout => f.write_str("the report did not finish in time"),
            Self::Encode => f.write_str("the report did not serialize"),
        }
    }
}

/// The sources, the slice's location and the baseline sample of one agent run.
pub(crate) struct FootprintHost {
    src: Arc<dyn FootprintSources + Send + Sync>,
    at: Location,
    start: Sample,
    ctx: ReportContext,
}

impl std::fmt::Debug for FootprintHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FootprintHost").finish_non_exhaustive()
    }
}

impl FootprintHost {
    /// Locates the slice and takes the baseline sample now (blocking: one `systemctl show` and the cgroup reads).
    pub(crate) fn start(
        src: Arc<dyn FootprintSources + Send + Sync>,
        platform: PlatformFacts,
    ) -> Self {
        let at = locate(&*src);
        let start = Sample::start(&*src, &at);
        Self {
            src,
            at,
            start,
            ctx: ReportContext::new(platform, RunningState::ActiveManagement),
        }
    }

    /// The report from the baseline to now, as `footprint-report.v1` JSON.
    pub(crate) async fn report_json(self: &Arc<Self>) -> Result<Vec<u8>, ServeError> {
        let me = Arc::clone(self);
        let job = tokio::task::spawn_blocking(move || {
            let end = Sample::end(&*me.src, &me.at);
            report(&me.start, &end, &me.ctx)
                .map_err(ServeError::Build)
                .and_then(|r| serde_json::to_vec(&r).map_err(|_| ServeError::Encode))
        });
        match tokio::time::timeout(REPORT_TIMEOUT, job).await {
            Ok(Ok(out)) => out,
            Ok(Err(_)) | Err(_) => Err(ServeError::Timeout),
        }
    }
}
