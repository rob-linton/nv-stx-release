//! `FootprintReport` and its pure builder (SEAM-19 0.36 §3.23 sketch; field names exactly as the sketch writes them).
//!
//! The JSON form is `schemas/telemetry/footprint-report.v1.schema.json`: members in the sketch's order, `Measured<T>`
//! in SEAM-17 0.17's form, the monotonic times as canonical decimal strings (SEAM-17's `u64` rule). `Serialize` only:
//! the agent produces reports and nothing decodes them yet.

use std::fmt;

use nv_stx_config::ip_accounting::{IpDelta, ip_window};
use nv_stx_config::readiness::{FootprintState, RunningState};
use nv_stx_mgmt_api::footprint::Measured;
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_package::PlatformFacts;
use nv_stx_types::ArtifactDigest;
use serde::{Serialize, Serializer};

use super::sources::{Reading, Sample};

/// A `u64` as a canonical decimal string (SEAM-17's `u64` rule: digits only, no sign, no leading zero but `"0"`).
/// serde's `serialize_with` passes the field by reference.
fn u64_decimal<S: Serializer>(v: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(v)
}

/// The core's loaded artifact digest, or why it is unknown. No core install record exists yet, so the agent reports
/// `Unavailable { reason: "no-install-record" }` (SEAM-19 0.36). JSON: `{"status": "known", "digest": …}` or
/// `{"status": "unavailable", "reason": …}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum CoreArtifact {
    /// The loaded core's artifact digest.
    Known {
        /// SEAM-02 §3.7b `ArtifactDigest`.
        digest: ArtifactDigest,
    },
    /// No digest is available.
    Unavailable {
        /// Why; non-empty: an empty reason does not serialize (check-your-work A9), as `Measured`'s does not.
        #[serde(serialize_with = "non_empty")]
        reason: String,
    },
}

/// Serializes a reason, refusing an empty one so that no report carries an unexplained `unavailable`.
fn non_empty<S: Serializer>(reason: &str, serializer: S) -> Result<S::Ok, S::Error> {
    if reason.is_empty() {
        return Err(serde::ser::Error::custom("an unavailable reason is empty"));
    }
    serializer.serialize_str(reason)
}

/// The wall clock's quality over the interval: a report label only, never a SEAM-26 clock-quality observation and
/// never an input to a time decision. JSON: `"synchronized"` or `"unknown"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WallQuality {
    /// systemd-timesyncd's flag file existed at both ends.
    Synchronized,
    /// It did not (another daemon may still keep the clock, so this is never "unsynchronized").
    Unknown,
}

/// The report's measurement interval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct MeasurementInterval {
    /// The agent process's monotonic clock at the start, in ms (see `HostSources::monotonic_ms` for its origin); a
    /// decimal string in JSON.
    #[serde(serialize_with = "u64_decimal")]
    pub(crate) start_monotonic_ms: u64,
    /// The same clock at the end.
    #[serde(serialize_with = "u64_decimal")]
    pub(crate) end_monotonic_ms: u64,
    /// The wall clock at the start.
    pub(crate) start_wall: Rfc3339Millis,
    /// The wall clock at the end; every measured field's `as_of`.
    pub(crate) end_wall: Rfc3339Millis,
    /// The wall clock's quality label.
    pub(crate) wall_quality: WallQuality,
}

/// The agent's footprint over one interval (SEAM-19 §3.23). Every `Measured` field is a measurement or an explicit
/// `Unavailable { reason }`, never a 0 standing in for a missing source. The member order of the JSON form is the
/// field order here, which is the sketch's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct FootprintReport {
    pub(crate) core_version: String,
    pub(crate) core_artifact: CoreArtifact,
    pub(crate) platform: PlatformFacts,
    pub(crate) state: FootprintState,
    pub(crate) interval: MeasurementInterval,
    pub(crate) installed_delta_bytes: Measured<u64>,
    pub(crate) rss_bytes: Measured<u64>,
    pub(crate) pss_bytes: Measured<u64>,
    pub(crate) cgroup_memory_bytes: Measured<u64>,
    pub(crate) cgroup_memory_peak_bytes: Measured<u64>,
    pub(crate) cpu_usec: Measured<u64>,
    pub(crate) wakeups: Measured<u64>,
    pub(crate) write_bytes: Measured<u64>,
    pub(crate) network_bytes: Measured<u64>,
    pub(crate) ip_egress_packets: Measured<u64>,
    pub(crate) ip_ingress_packets: Measured<u64>,
    pub(crate) state_bytes: Measured<u64>,
    pub(crate) log_bytes: Measured<u64>,
    pub(crate) package_cache_bytes: Measured<u64>,
}

/// What the report takes from its caller rather than from the sources.
#[derive(Clone, Debug)]
pub(crate) struct ReportContext {
    pub(crate) core_version: String,
    pub(crate) core_artifact: CoreArtifact,
    /// The facts the lifecycle preflight probed (`lifecycle::facts::admit`).
    pub(crate) platform: PlatformFacts,
    /// A running agent's state, so the report can never carry `absent` or `dormant`.
    pub(crate) state: RunningState,
}

impl ReportContext {
    /// The agent's own version (`CARGO_PKG_VERSION`) and, until a core install record exists, no artifact digest.
    pub(crate) fn new(platform: PlatformFacts, state: RunningState) -> Self {
        Self {
            core_version: env!("CARGO_PKG_VERSION").to_owned(),
            core_artifact: CoreArtifact::Unavailable {
                reason: "no-install-record".to_owned(),
            },
            platform,
            state,
        }
    }
}

/// Why no report could be built at all (every measured field needs the interval and its end time).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FootprintError {
    /// A monotonic reading is missing.
    MonotonicClock,
    /// The monotonic end is before the start.
    IntervalBackwards,
    /// The interval does not fit `u32` seconds.
    IntervalTooLong,
    /// A wall reading is missing or outside `Rfc3339Millis`'s range.
    WallClock,
}

impl fmt::Display for FootprintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MonotonicClock => "the monotonic clock could not be read",
            Self::IntervalBackwards => "the monotonic clock went backwards",
            Self::IntervalTooLong => "the interval is longer than u32 seconds",
            Self::WallClock => "the wall clock could not be read",
        })
    }
}

impl std::error::Error for FootprintError {}

/// The interval in whole seconds, rounded up, at least 1 (SEAM-17 0.17: `interval_s` ≥ 1).
pub(super) fn interval_seconds(start_ms: u64, end_ms: u64) -> Result<u32, FootprintError> {
    let ms = end_ms
        .checked_sub(start_ms)
        .ok_or(FootprintError::IntervalBackwards)?;
    let secs = ms
        .checked_add(999)
        .and_then(|v| v.checked_div(1000))
        .ok_or(FootprintError::IntervalTooLong)?;
    u32::try_from(secs.max(1)).map_err(|_| FootprintError::IntervalTooLong)
}

const M_MEMORY_CURRENT: &str = "cgroup:nvstx-core.slice/memory.current at the interval end";
const M_MEMORY_PEAK: &str = "cgroup:nvstx-core.slice/memory.peak (since slice start)";
const M_CPU: &str = "cgroup:nvstx-core.slice/cpu.stat usage_usec end minus start within one InvocationID \
                     (includes the start-side systemctl show child)";
const M_WRITE: &str = "cgroup:nvstx-core.slice/io.stat wbytes summed over devices, end minus start within one InvocationID";
const M_RSS: &str = "proc:self/smaps_rollup Rss (kB x 1024) read just after the interval end";
const M_PSS: &str = "proc:self/smaps_rollup Pss (kB x 1024) read just after the interval end";
const M_STATE: &str = "dir:/var/lib/nv-stx/agent apparent size including log/ (do not add log_bytes), links \
     not followed, read just after the interval end";
const M_LOG: &str = "dir:/var/lib/nv-stx/agent/log apparent size (a part of state_bytes), links not followed, \
     read just after the interval end";
const M_NETWORK: &str =
    "systemd:nvstx-core.slice IPEgressBytes+IPIngressBytes end minus start within one InvocationID";
const M_EGRESS: &str =
    "systemd:nvstx-core.slice IPEgressPackets end minus start within one InvocationID";
const M_INGRESS: &str =
    "systemd:nvstx-core.slice IPIngressPackets end minus start within one InvocationID";

/// An explicit absence. Every reason here is a non-empty constant, so the fallback is unreachable in practice.
fn absent(reason: &'static str) -> Measured<u64> {
    Measured::unavailable(reason).unwrap_or_else(|_| Measured::Unavailable {
        reason: "unknown".to_owned(),
    })
}

/// A cgroup point reading counts only when this end's slice is loaded, has an invocation and is the located cgroup.
fn in_slice(s: &Sample, r: Reading<u64>) -> Reading<u64> {
    s.invocation.as_ref().map_err(|e| *e)?;
    s.cgroup?;
    r
}

/// Both ends' slice invocations, equal; otherwise why not (`restarted` when they differ).
fn one_invocation(start: &Sample, end: &Sample) -> Reading<()> {
    let a = start.invocation.as_ref().map_err(|e| *e)?;
    let b = end.invocation.as_ref().map_err(|e| *e)?;
    if a == b { Ok(()) } else { Err("restarted") }
}

/// A cgroup counter's end-minus-start within one invocation. A decrease is unavailable, never 0.
fn counter_delta(start: &Sample, end: &Sample, pick: fn(&Sample) -> Reading<u64>) -> Reading<u64> {
    one_invocation(start, end)?;
    let s = in_slice(start, pick(start))?;
    let e = in_slice(end, pick(end))?;
    e.checked_sub(s).ok_or("counter-decreased")
}

/// `ip_window`'s reasons as short kebab-case report reasons.
fn ip_reason(reason: &str) -> &'static str {
    let bare = reason
        .strip_prefix("start:")
        .or_else(|| reason.strip_prefix("end:"))
        .unwrap_or(reason);
    match bare {
        "accounting-off" => "ip-accounting-off",
        "not-loaded" => "slice-not-loaded",
        "no-invocation-id" => "no-invocation-id",
        "restarted" => "restarted",
        "counter-decreased" => "counter-decreased",
        "systemctl-failed" => "systemctl-failed",
        _ => "unreadable",
    }
}

/// The three network fields, `(bytes, egress packets, ingress packets)`, through SEAM-19 0.35's window rule.
fn network(start: &Sample, end: &Sample) -> [Reading<u64>; 3] {
    // SEAM-19 INV-DEP-67: a restart, an unloaded slice, accounting off or a bad counter is Unavailable, never 0
    if let Err(r) = one_invocation(start, end) {
        return [Err(r); 3];
    }
    match ip_window(start.ip.clone(), end.ip.clone()).delta {
        IpDelta::Measured { counters: c } => [
            c.egress_bytes
                .checked_add(c.ingress_bytes)
                .ok_or("overflow"),
            Ok(c.egress_packets),
            Ok(c.ingress_packets),
        ],
        IpDelta::Unavailable { reason } => [Err(ip_reason(&reason)); 3],
    }
}

/// Builds the report from the interval's two samples. Pure: every input is in `start`, `end` and `ctx`.
///
/// # Errors
/// A missing or backwards monotonic reading, or an unreadable wall clock at either end: every measured field needs
/// the interval's length and its end time, so no report is built rather than one with invented times.
pub(crate) fn report(
    start: &Sample,
    end: &Sample,
    ctx: &ReportContext,
) -> Result<FootprintReport, FootprintError> {
    let start_mono = start.monotonic_ms.ok_or(FootprintError::MonotonicClock)?;
    let end_mono = end.monotonic_ms.ok_or(FootprintError::MonotonicClock)?;
    let interval_s = interval_seconds(start_mono, end_mono)?;
    let wall = |ms: Option<u64>| {
        ms.and_then(Rfc3339Millis::from_unix_millis)
            .ok_or(FootprintError::WallClock)
    };
    let start_wall = wall(start.wall_unix_ms)?;
    let end_wall = wall(end.wall_unix_ms)?;
    let m = |r: Reading<u64>, method: &'static str| -> Measured<u64> {
        match r {
            Ok(v) => Measured::reading(v, interval_s, method, end_wall.clone())
                .unwrap_or_else(|_| absent("invalid-reading")),
            Err(reason) => absent(reason),
        }
    };
    let point = |pick: fn(&super::sources::EndReadings) -> Reading<u64>| -> Reading<u64> {
        end.end.as_ref().map_or(Err("not-sampled"), pick)
    };
    let [net_bytes, egress, ingress] = network(start, end);
    Ok(FootprintReport {
        core_version: ctx.core_version.clone(),
        core_artifact: ctx.core_artifact.clone(),
        platform: ctx.platform.clone(),
        state: FootprintState::from(ctx.state),
        interval: MeasurementInterval {
            start_monotonic_ms: start_mono,
            end_monotonic_ms: end_mono,
            start_wall,
            end_wall: end_wall.clone(),
            wall_quality: if start.wall_synchronized && end.wall_synchronized {
                WallQuality::Synchronized
            } else {
                WallQuality::Unknown
            },
        },
        installed_delta_bytes: absent("no-install-record"),
        rss_bytes: m(point(|e| e.rss_bytes), M_RSS),
        pss_bytes: m(point(|e| e.pss_bytes), M_PSS),
        cgroup_memory_bytes: m(in_slice(end, end.memory_current), M_MEMORY_CURRENT),
        cgroup_memory_peak_bytes: m(in_slice(end, end.memory_peak), M_MEMORY_PEAK),
        cpu_usec: m(counter_delta(start, end, |s| s.cpu_usage_usec), M_CPU),
        wakeups: absent("method-not-qualified"),
        write_bytes: m(counter_delta(start, end, |s| s.io_wbytes), M_WRITE),
        network_bytes: m(net_bytes, M_NETWORK),
        ip_egress_packets: m(egress, M_EGRESS),
        ip_ingress_packets: m(ingress, M_INGRESS),
        state_bytes: m(point(|e| e.state_bytes), M_STATE),
        log_bytes: m(point(|e| e.log_bytes), M_LOG),
        package_cache_bytes: absent("no-install-record"),
    })
}
