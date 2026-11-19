//! S4.28 slice 1: the DTS adapter's §3.12 status from the agent's own state. ALLOW: an installed adapter with a fresh
//! report has every facet with its source, time and freshness; DENY halves: no record, or a removal, is no entry (never
//! a fabricated one); a stale report or a lost session is never healthy; an unreadable DTS is unhealthy with its reason;
//! the installation is never shown admitted or effective while its descriptor admission is not implemented.

use super::*;

use nv_stx_config::installation_record::{InstallationRecord, Instance};
use nv_stx_platform::status::{FamilyObservation, Observation, ObservationReport};

const BOOT: u64 = 1_000_000_000_000;

fn record(state: InstallationState) -> (u64, InstallationRecord) {
    (
        7,
        InstallationRecord {
            installation_id: nv_stx_types::id::InstallationId::from_bytes([0x16; 16]).unwrap(),
            instance: Instance::Hosted("nvi-06-dts".parse().unwrap()),
            artifact: [0xab; 32],
            generation: 2,
            state,
            dep_code: (state == InstallationState::Failed).then(|| "DEP_HELPER_REFUSED".to_owned()),
            floor: (state == InstallationState::Revoked).then_some(2),
            desired: RecordDesired::Enabled,
            removal: None,
            reason: None,
        },
    )
}

fn report(latest: Observation, age_ms: u64) -> ObservationReport {
    ObservationReport {
        integration: "nvi-06-dts".to_owned(),
        declared_cadence_ms: 10_000,
        measured_cadence_ms: Some(10_002),
        last_success_age_ms: Some(age_ms),
        reads_ok: 4,
        reads_failed: 0,
        counter_resets: 1,
        latest,
        inventory: None,
    }
}

fn observed() -> Observation {
    Observation::Observed {
        families: vec![FamilyObservation {
            name: "fixture_rx_total".to_owned(),
            series: 1,
            resets: 1,
            update_interval_ms: Some(10_000),
        }],
        missing: Vec::new(),
    }
}

fn inputs<'a>(
    record: Option<(u64, InstallationRecord)>,
    state: ProviderState,
    ctx: &'a IntegrationContext,
) -> AdapterInputs<'a> {
    AdapterInputs {
        spec: &super::super::providers::NVI06DTS,
        node: NodeId::from_bytes([5; 16]).unwrap(),
        record,
        state,
        ctx,
        development_mode: true,
        boot_now_ns: Some(BOOT),
        now: Instant::now(),
    }
}

/// DENY: no installation record, or a removal, is no entry: `integrations: []`, never a fabricated one.
#[test]
fn not_installed_is_no_entry() {
    let ctx = IntegrationContext::default();
    assert!(adapter_status(&inputs(None, ProviderState::NotInstalled, &ctx)).is_none());
    assert!(
        adapter_status(&inputs(
            Some(record(InstallationState::Removed)),
            ProviderState::NotInstalled,
            &ctx
        ))
        .is_none()
    );
}

/// ALLOW: an active installation, its session up and a fresh report: every facet with its source and freshness; the
/// healthy facet is the adapter's, observed at the read's end on the agent's boot clock. It is not effective: not
/// admitted (descriptor admission is not implemented) and not qualified (no matrix row), each named.
#[test]
fn an_installed_adapter_with_a_fresh_report_shows_every_facet() {
    let ctx = IntegrationContext::default();
    ctx.set_up(Some(Instant::now()));
    ctx.keep(report(observed(), 40));
    let s = adapter_status(&inputs(
        Some(record(InstallationState::Active)),
        ProviderState::Running,
        &ctx,
    ))
    .unwrap();
    let e = entry(&s);
    assert_eq!(e.integration, "nvi-06-dts");
    assert_eq!(
        e.installation.as_deref(),
        Some(s.installation.as_ref().unwrap().0.as_str())
    );
    let release = format!("sha256:{}", "ab".repeat(32));
    assert_eq!(
        (
            e.available.state.as_str(),
            e.available.source.as_str(),
            e.available.freshness.as_str()
        ),
        ("available", "journal", "fresh")
    );
    assert_eq!(e.available.detail["artifact"], release);
    assert_eq!(e.installed.state, "installed");
    assert_eq!(e.installed.detail["generation"], "2");
    assert_eq!(e.installed.detail["release"], release);
    assert_eq!(
        (e.running.state.as_str(), e.running.source.as_str()),
        ("running", "agent")
    );
    let since: u64 = e.running.detail["since_boottime_ns"].parse().unwrap();
    assert!(since <= BOOT && BOOT - since < 5_000_000_000, "{since}");
    assert_eq!(e.admitted.state, "not_admitted");
    assert_eq!(e.admitted.reasons, [NOT_ADMITTED]);
    assert_eq!(e.qualified.state, "unqualified");
    assert_eq!(e.qualified.reasons, [NO_MATRIX_BINDING]);
    assert_eq!(
        (
            e.healthy.state.as_str(),
            e.healthy.source.as_str(),
            e.healthy.freshness.as_str()
        ),
        ("healthy", "adapter", "fresh")
    );
    let observed_at: u64 = e
        .healthy
        .observed_boottime_ns
        .as_deref()
        .unwrap()
        .parse()
        .unwrap();
    assert!(observed_at <= BOOT - 40_000_000, "{observed_at}");
    assert_eq!(e.ownership.state, "confirmed");
    assert_eq!(e.desired, "enabled");
    assert_eq!(e.effective, "not_effective");
    assert_eq!(e.blocking, ["admitted", "qualified"]);
    assert!(e.supported_operations.is_empty());
    assert!(e.failure_reasons.is_empty());
    // the wire form is the strict SEAM-17 body
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(
        serde_json::from_value::<nv_stx_mgmt_api::node::IntegrationEntry>(v).unwrap(),
        e
    );
}

/// DENY: a report older than three declared intervals is stale, never healthy; a lost session leaves the last report
/// stale and the running facet unknown with its reason; before any report the healthy facet is unknown.
#[test]
fn stale_and_unknown_are_never_healthy() {
    let ctx = IntegrationContext::default();
    let rec = || Some(record(InstallationState::Active));
    let none = entry(&adapter_status(&inputs(rec(), ProviderState::Running, &ctx)).unwrap());
    assert_eq!(
        (none.healthy.state.as_str(), none.healthy.freshness.as_str()),
        ("unknown", "unknown")
    );
    assert_eq!(none.running.state, "unknown", "no session start recorded");
    // a report whose last success was 31 s ago, against a 10 s declared interval
    ctx.keep(report(observed(), 31_000));
    let old = entry(&adapter_status(&inputs(rec(), ProviderState::Running, &ctx)).unwrap());
    assert_eq!(
        (old.healthy.state.as_str(), old.healthy.freshness.as_str()),
        ("stale", "stale")
    );
    assert!(
        old.healthy
            .age_ms
            .as_deref()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            >= 31_000
    );
    // a fresh report but the session is gone
    ctx.keep(report(observed(), 10));
    let gone = entry(&adapter_status(&inputs(rec(), ProviderState::Unavailable, &ctx)).unwrap());
    assert_eq!(gone.healthy.state, "stale");
    assert_eq!(gone.healthy.freshness, "stale");
    assert_eq!(gone.running.state, "unknown");
    assert_eq!(gone.failure_reasons, [NO_SESSION]);
    assert!(gone.blocking.contains(&"running".to_owned()));
    assert!(gone.blocking.contains(&"healthy".to_owned()));
}

/// DENY: DTS unreachable is `unhealthy` with its reason (never zeros, never healthy); a revoked installation is shown
/// revoked; a failed one not admitted with its code; an activating one not installed.
#[test]
fn an_unreadable_source_and_lifecycle_states_are_shown_as_they_are() {
    let ctx = IntegrationContext::default();
    ctx.set_up(Some(Instant::now()));
    ctx.keep(report(
        Observation::Unavailable {
            reason: "connect: connection refused".to_owned(),
        },
        5,
    ));
    let e = entry(
        &adapter_status(&inputs(
            Some(record(InstallationState::Active)),
            ProviderState::Running,
            &ctx,
        ))
        .unwrap(),
    );
    assert_eq!(e.healthy.state, "unhealthy");
    assert_eq!(
        e.healthy.reasons,
        ["source_unavailable: connect: connection refused"]
    );
    assert_eq!(e.failure_reasons, e.healthy.reasons);
    let state = |s| {
        entry(&adapter_status(&inputs(Some(record(s)), ProviderState::NotInstalled, &ctx)).unwrap())
    };
    assert_eq!(state(InstallationState::Revoked).admitted.state, "revoked");
    let failed = state(InstallationState::Failed);
    assert_eq!(failed.admitted.reasons, ["DEP_HELPER_REFUSED"]);
    assert_eq!(failed.running.state, "stopped");
    assert_eq!(
        state(InstallationState::Activating).installed.state,
        "not_installed"
    );
    // with no boot clock the observation times are null, never invented
    let mut i = inputs(
        Some(record(InstallationState::Active)),
        ProviderState::Running,
        &ctx,
    );
    i.boot_now_ns = None;
    let e = entry(&adapter_status(&i).unwrap());
    assert_eq!(e.healthy.observed_boottime_ns, None);
    assert_eq!(e.running.state, "unknown");
}
