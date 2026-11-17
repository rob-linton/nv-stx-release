//! Node `/capabilities` `integrations[]` (S4.28 slice 1; SEAM-26 §3.12, §3.26): the SEAM-26 `IntegrationStatus` of each
//! installed NVIDIA integration, built from what the agent already holds, then projected to the SEAM-17 wire form.
//!
//! The integrations are `nvi-06-dts`, the read-only DTS adapter, and `nvi-11-bmc`, the read-only BMC
//! inventory adapter (S4.28 R2). Each entry exists only while the host journal holds a deciding `0x8032` installation
//! record for that adapter that is not a removal: no record, no entry (never a fabricated one). The facets come from
//! three sources, each named in its facet:
//!
//! | Facet | Source | Value |
//! |---|---|---|
//! | available, installed, admitted | journal | the record's artifact, generation and state; the descriptor's admission at install is not implemented yet, so an active installation is `not_admitted` with that reason, never `admitted` |
//! | running | agent | the supervisor's session: `running` since it came up, `unknown` without a session (the process may be starting or failed), `stopped` when the agent does not supervise it |
//! | qualified, ownership | agent | `unqualified` (no matrix binding exists); `confirmed` with no reference (the adapter requests no owned resource and holds no delegation) |
//! | healthy | adapter | its last `integration_status` report: healthy, degraded or unhealthy with reasons; `stale` once the report is older than three declared intervals or the session is gone; `unknown` before any report |
//!
//! An entry's `inventory` is the adapter's inventory summary from its last report (only the BMC adapter sends one),
//! with its age as of the read; `null` otherwise.
//!
//! Reading makes no call: no adapter request, no DTS or BMC read, no systemd query (SEAM-26 §3.12, "reading status
//! never triggers discovery").

use std::time::Instant;

use nv_stx_config::installation_record::{
    DesiredState as RecordDesired, InstallationRecord, InstallationState,
};
use nv_stx_mgmt_api::node::{
    IntegrationEntry, IntegrationFacet, IntegrationFirmware, IntegrationInventory,
};
use nv_stx_platform::status::{
    Admitted, Availability2, DesiredState, Effective, EffectiveContext, ExternalFacts, Facet,
    FacetFreshness, FacetSource, Healthy, InstallationRef, Installed, IntegrationId,
    IntegrationStatus, OwnershipOk, Qualified, ReasonCode, Running, is_optional_observability,
};
use nv_stx_types::id::NodeId;

use super::providers::{IntegrationContext, ProviderSpec, ProviderState};

/// The reason an active installation is not admitted in this slice.
pub(crate) const NOT_ADMITTED: &str = "descriptor_admission_not_implemented";
/// The reason it is not qualified.
pub(crate) const NO_MATRIX_BINDING: &str = "no_matrix_binding";
/// The reason the running facet is unknown while hosted with no session.
pub(crate) const NO_SESSION: &str = "no_nvpv_session";

/// Everything an integration adapter's status is built from, read once by the caller.
pub(crate) struct AdapterInputs<'a> {
    /// The adapter (one of `providers::INTEGRATION_ADAPTERS`).
    pub(crate) spec: &'static ProviderSpec,
    /// This node.
    pub(crate) node: NodeId,
    /// The deciding `0x8032` record and its journal seq, if any.
    pub(crate) record: Option<(u64, InstallationRecord)>,
    /// The supervisor's state.
    pub(crate) state: ProviderState,
    /// The session start and the last report.
    pub(crate) ctx: &'a IntegrationContext,
    /// The node is in development mode.
    pub(crate) development_mode: bool,
    /// `CLOCK_BOOTTIME` now, if it can be read.
    pub(crate) boot_now_ns: Option<u64>,
    /// This process's monotonic clock now.
    pub(crate) now: Instant,
}

fn hex(d: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(71);
    s.push_str("sha256:");
    for b in d {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The `CLOCK_BOOTTIME` of the monotonic instant `then`, given both clocks read `now`.
fn boottime_of(boot_now_ns: Option<u64>, now: Instant, then: Instant) -> Option<u64> {
    let ago = u64::try_from(now.saturating_duration_since(then).as_nanos()).ok()?;
    boot_now_ns?.checked_sub(ago)
}

/// An integration adapter's §3.12 status, or `None` when it is not installed (no deciding record, or a removal).
pub(crate) fn adapter_status(i: &AdapterInputs<'_>) -> Option<IntegrationStatus> {
    let (_, rec) = i.record.as_ref()?;
    if rec.state == InstallationState::Removed {
        return None;
    }
    fn journal<T>(v: T) -> Facet<T> {
        Facet::new(v, FacetSource::Journal, None, FacetFreshness::Fresh)
    }
    fn agent<T>(v: T, at: Option<u64>) -> Facet<T> {
        Facet::new(v, FacetSource::Agent, at, FacetFreshness::Fresh)
    }
    let release = hex(&rec.artifact);
    let installed = if rec.state == InstallationState::Activating {
        Installed::NotInstalled
    } else {
        Installed::Installed {
            generation: rec.generation,
            release: release.clone(),
        }
    };
    // SEAM-26 INV-NVP-12: unadmitted, unqualified and unknown are shown as such, never as absent or healthy
    let admitted = match rec.state {
        InstallationState::Revoked => Admitted::Revoked,
        InstallationState::Failed => Admitted::NotAdmitted {
            reason: ReasonCode::new(rec.dep_code.clone().unwrap_or_else(|| "failed".to_owned())),
        },
        _ => Admitted::NotAdmitted {
            reason: ReasonCode::new(NOT_ADMITTED),
        },
    };
    let mut failure_reasons = Vec::new();
    let running = match i.state {
        ProviderState::Running => match i
            .ctx
            .up_since()
            .and_then(|t| boottime_of(i.boot_now_ns, i.now, t))
        {
            Some(since_boottime_ns) => Running::Running { since_boottime_ns },
            None => Running::Unknown,
        },
        ProviderState::Unavailable => {
            failure_reasons.push(ReasonCode::new(NO_SESSION));
            Running::Unknown
        }
        ProviderState::NotInstalled => Running::Stopped,
    };
    let healthy = healthy_facet(i, &mut failure_reasons);
    let mut s = IntegrationStatus {
        node: i.node,
        integration: IntegrationId::new(i.spec.instance)?,
        installation: Some(InstallationRef(rec.installation_id.to_text())),
        available: journal(Availability2::Available { artifact: release }),
        installed: journal(installed),
        running: agent(running, i.boot_now_ns),
        admitted: journal(admitted),
        qualified: agent(
            Qualified::Unqualified {
                reason: ReasonCode::new(NO_MATRIX_BINDING),
            },
            i.boot_now_ns,
        ),
        healthy,
        // the adapter requests no owned resource and is granted none; nothing is claimed on its behalf
        ownership: agent(OwnershipOk::Confirmed { refs: Vec::new() }, i.boot_now_ns),
        desired: match rec.desired {
            RecordDesired::Enabled => DesiredState::Enabled,
            RecordDesired::Disabled => DesiredState::Disabled,
        },
        effective: Effective::NotEffective {
            blocking: Vec::new(),
        },
        observed_config_generation: None,
        external: ExternalFacts::default(),
        // SEAM-26 INV-NVP-35: an observe-only adapter supports no lifecycle operation
        supported_operations: Vec::new(),
        credential_requirements: Vec::new(),
        granted_resources: Vec::new(),
        failure_reasons,
    };
    s.effective = s.effective_for(EffectiveContext {
        development_mode: i.development_mode,
        optional_observability: is_optional_observability(&[i.spec.family.0], true, false),
        announced: false,
    });
    Some(s)
}

/// The `healthy` facet from the adapter's last report, pushing its reasons to `reasons`.
fn healthy_facet(i: &AdapterInputs<'_>, reasons: &mut Vec<ReasonCode>) -> Facet<Healthy> {
    let Some(last) = i.ctx.last() else {
        return Facet::new(
            Healthy::Unknown,
            FacetSource::Adapter,
            None,
            FacetFreshness::Unknown,
        );
    };
    let received_ago = i.now.saturating_duration_since(last.at);
    // when the last successful read ended, on this agent's boot clock
    let observed = last.report.last_success_age_ms.and_then(|age| {
        let ago = i
            .now
            .saturating_duration_since(last.at)
            .as_nanos()
            .saturating_add(u128::from(age).saturating_mul(1_000_000));
        i.boot_now_ns?.checked_sub(u64::try_from(ago).ok()?)
    });
    let fresh = last.report.freshness(received_ago);
    // SEAM-26 INV-NVP-12: a report too old, or one from a session that is gone, is stale, never healthy
    let value =
        if matches!(fresh, FacetFreshness::Stale { .. }) || i.state != ProviderState::Running {
            Healthy::Stale { last: observed }
        } else {
            last.report.healthy()
        };
    match &value {
        Healthy::Degraded { reasons: r } => reasons.extend(r.iter().cloned()),
        Healthy::Unhealthy { reason } => reasons.push(reason.clone()),
        _ => {}
    }
    let fresh = match (fresh, &value) {
        (FacetFreshness::Fresh, Healthy::Stale { .. }) => FacetFreshness::Stale {
            age_ms: u64::try_from(received_ago.as_millis()).unwrap_or(u64::MAX),
        },
        (f, _) => f,
    };
    Facet::new(value, FacetSource::Adapter, observed, fresh)
}

/// The adapter's inventory summary from its last report, with its age as of `i.now`; `None` without one (the DTS
/// adapter never sends one). Reading it calls nothing.
fn inventory(i: &AdapterInputs<'_>) -> Option<IntegrationInventory> {
    let last = i.ctx.last()?;
    let inv = last.report.inventory.as_ref()?;
    let received_ago =
        u64::try_from(i.now.saturating_duration_since(last.at).as_millis()).unwrap_or(u64::MAX);
    let items = |l: &[nv_stx_platform::status::FirmwareVersion]| {
        l.iter()
            .map(|f| IntegrationFirmware {
                name: f.name.clone(),
                version: f.version.clone(),
            })
            .collect()
    };
    // SEAM-26 INV-NVP-34: only the summary's bounded members cross (the report check refused any identifier-shaped text)
    Some(IntegrationInventory {
        system_model: inv.system_model.clone(),
        power_state: inv.power_state.clone(),
        firmware: items(&inv.firmware),
        manager_firmware: items(&inv.manager_firmware),
        truncated: inv.truncated,
        firmware_total: inv.firmware_total,
        age_ms: last
            .report
            .last_success_age_ms
            .map(|a| a.saturating_add(received_ago).to_string()),
    })
}

/// An installed adapter's node `/capabilities` entry: its §3.12 status in wire form with its inventory summary; `None`
/// when it is not installed.
pub(crate) fn adapter_entry(i: &AdapterInputs<'_>) -> Option<IntegrationEntry> {
    let mut e = entry(&adapter_status(i)?);
    e.inventory = inventory(i);
    Some(e)
}

/// One facet's wire form.
fn facet<T>(
    f: &Facet<T>,
    state: &str,
    reasons: Vec<String>,
    detail: &[(&str, String)],
) -> IntegrationFacet {
    let (freshness, age_ms) = match f.fresh {
        FacetFreshness::Fresh => ("fresh", None),
        FacetFreshness::Stale { age_ms } => ("stale", Some(age_ms.to_string())),
        FacetFreshness::Static => ("static", None),
        FacetFreshness::Unknown => ("unknown", None),
    };
    IntegrationFacet {
        state: state.to_owned(),
        reasons,
        detail: detail
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect(),
        source: f.source.as_str().to_owned(),
        observed_boottime_ns: f.observed_boottime_ns.map(|n| n.to_string()),
        freshness: freshness.to_owned(),
        age_ms,
    }
}

fn texts(r: &[ReasonCode]) -> Vec<String> {
    r.iter().map(|c| c.0.clone()).collect()
}

/// The SEAM-17 wire form of a §3.12 status (node `/capabilities` `integrations[]`), without an inventory
/// ([`adapter_entry`] adds the adapter's).
pub(crate) fn entry(s: &IntegrationStatus) -> IntegrationEntry {
    let available = match &s.available.value {
        Availability2::Available { artifact } => facet(
            &s.available,
            "available",
            Vec::new(),
            &[("artifact", artifact.clone())],
        ),
        Availability2::NotAvailable => facet(&s.available, "not_available", Vec::new(), &[]),
    };
    let installed = match &s.installed.value {
        Installed::Installed {
            generation,
            release,
        } => facet(
            &s.installed,
            "installed",
            Vec::new(),
            &[
                ("generation", generation.to_string()),
                ("release", release.clone()),
            ],
        ),
        Installed::NotInstalled => facet(&s.installed, "not_installed", Vec::new(), &[]),
    };
    let running = match &s.running.value {
        Running::Running { since_boottime_ns } => facet(
            &s.running,
            "running",
            Vec::new(),
            &[("since_boottime_ns", since_boottime_ns.to_string())],
        ),
        Running::Stopped => facet(&s.running, "stopped", Vec::new(), &[]),
        Running::Failed { reason } => facet(&s.running, "failed", vec![reason.0.clone()], &[]),
        Running::Unknown => facet(&s.running, "unknown", Vec::new(), &[]),
    };
    let admitted = match &s.admitted.value {
        Admitted::Admitted {
            decision,
            not_after,
        } => {
            let mut d = vec![("decision", decision.clone())];
            if let Some(n) = not_after {
                d.push(("not_after", n.to_string()));
            }
            facet(&s.admitted, "admitted", Vec::new(), &d)
        }
        Admitted::NotAdmitted { reason } => {
            facet(&s.admitted, "not_admitted", vec![reason.0.clone()], &[])
        }
        Admitted::Expired => facet(&s.admitted, "expired", Vec::new(), &[]),
        Admitted::Revoked => facet(&s.admitted, "revoked", Vec::new(), &[]),
    };
    let qualified = match &s.qualified.value {
        Qualified::Qualified { row } => facet(
            &s.qualified,
            "qualified",
            Vec::new(),
            &[("row", row.clone())],
        ),
        Qualified::Unqualified { reason } => {
            facet(&s.qualified, "unqualified", vec![reason.0.clone()], &[])
        }
        Qualified::DevelopmentOnly { label } => facet(
            &s.qualified,
            "development_only",
            Vec::new(),
            &[("label", label.clone())],
        ),
        Qualified::Unsupported => facet(&s.qualified, "unsupported", Vec::new(), &[]),
        // SEAM-26 INV-NVP-13: an announced integration shows as planned
        Qualified::Announced => facet(&s.qualified, "planned", Vec::new(), &[]),
    };
    let healthy = match &s.healthy.value {
        Healthy::Healthy => facet(&s.healthy, "healthy", Vec::new(), &[]),
        Healthy::Degraded { reasons } => facet(&s.healthy, "degraded", texts(reasons), &[]),
        Healthy::Unhealthy { reason } => {
            facet(&s.healthy, "unhealthy", vec![reason.0.clone()], &[])
        }
        Healthy::Stale { last } => {
            let d: Vec<(&str, String)> = last
                .iter()
                .map(|l| ("last_boottime_ns", l.to_string()))
                .collect();
            facet(&s.healthy, "stale", Vec::new(), &d)
        }
        Healthy::Unknown => facet(&s.healthy, "unknown", Vec::new(), &[]),
    };
    let ownership = match &s.ownership.value {
        OwnershipOk::Confirmed { refs } => facet(
            &s.ownership,
            "confirmed",
            Vec::new(),
            &[("refs", refs.len().to_string())],
        ),
        OwnershipOk::Missing { kinds } => facet(
            &s.ownership,
            "missing",
            kinds.iter().map(|k| format!("{k:?}")).collect(),
            &[],
        ),
        OwnershipOk::Disputed { refs } => facet(
            &s.ownership,
            "disputed",
            Vec::new(),
            &[("refs", refs.len().to_string())],
        ),
    };
    let (effective, blocking) = match &s.effective {
        Effective::Effective => ("effective", Vec::new()),
        Effective::NotEffective { blocking } => (
            "not_effective",
            blocking.iter().map(|b| b.as_str().to_owned()).collect(),
        ),
    };
    IntegrationEntry {
        integration: s.integration.as_str().to_owned(),
        installation: s.installation.as_ref().map(|r| r.0.clone()),
        available,
        installed,
        running,
        admitted,
        qualified,
        healthy,
        ownership,
        desired: match s.desired {
            DesiredState::Enabled => "enabled",
            DesiredState::Disabled => "disabled",
        }
        .to_owned(),
        effective: effective.to_owned(),
        blocking,
        observed_config_generation: s.observed_config_generation.map(|g| g.to_string()),
        supported_operations: s.supported_operations.iter().map(|o| o.0.clone()).collect(),
        failure_reasons: texts(&s.failure_reasons),
        inventory: None,
    }
}

#[cfg(test)]
mod tests;
