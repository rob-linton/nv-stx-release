//! CT-NVP-15 (SEAM-26 §3.12, unit): the status facets' truth table for the effective rule; stale and unknown never shown
//! healthy; a static (descriptor) facet with the adapter stopped. Plus the S4.28 slice 1 report body that feeds the
//! `healthy` facet of an observe-only telemetry adapter, and the DENY half of the observe-only descriptor: its
//! `operations` list is empty, so there is no operation to dispatch (INV-NVP-35).
//!
//! Oracle: the rule's text in §3.12, transcribed by hand into [`expected`] below as one boolean per conjunct, independent
//! of `IntegrationStatus::effective_for`'s match arms.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use nv_stx_platform::descriptor::{InstallationCeiling, SoftwareIntegrationDescriptor};
use nv_stx_platform::status::{
    Admitted, Availability2, DesiredState, Effective, EffectiveContext, ExternalFacts, Facet,
    FacetFreshness, FacetName, FacetSource, FamilyObservation, Healthy, Installed, IntegrationId,
    IntegrationStatus, METHOD_INTEGRATION_STATUS, Observation, ObservationReport, OwnershipOk,
    Qualified, REPORT_MAX, ReasonCode, ReportError, Running, TELEMETRY_FAMILY,
    is_optional_observability,
};
use nv_stx_platform::status::{FirmwareVersion, INVENTORY_ENTRIES_MAX, InventorySummary};
use nv_stx_types::id::NodeId;

fn facet<T>(value: T) -> Facet<T> {
    Facet::new(value, FacetSource::Agent, Some(1), FacetFreshness::Fresh)
}

/// The all-good status: every conjunct holds.
fn good() -> IntegrationStatus {
    IntegrationStatus {
        node: NodeId::from_bytes([7; 16]).unwrap(),
        integration: IntegrationId::new("nvi-06-dts").unwrap(),
        installation: None,
        available: facet(Availability2::Available {
            artifact: "sha256:aa".to_owned(),
        }),
        installed: facet(Installed::Installed {
            generation: 1,
            release: "sha256:aa".to_owned(),
        }),
        running: facet(Running::Running {
            since_boottime_ns: 5,
        }),
        admitted: facet(Admitted::Admitted {
            decision: "d".to_owned(),
            not_after: None,
        }),
        qualified: facet(Qualified::Qualified {
            row: "r".to_owned(),
        }),
        healthy: facet(Healthy::Healthy),
        ownership: facet(OwnershipOk::Confirmed { refs: Vec::new() }),
        desired: DesiredState::Enabled,
        effective: Effective::Effective,
        observed_config_generation: None,
        external: ExternalFacts::default(),
        supported_operations: Vec::new(),
        credential_requirements: Vec::new(),
        granted_resources: Vec::new(),
        failure_reasons: Vec::new(),
    }
}

/// Every value each facet can take, with whether the §3.12 conjunct holds for it (hand-labelled from the rule's text).
fn installed_cases() -> Vec<(Installed, bool)> {
    vec![
        (
            Installed::Installed {
                generation: 3,
                release: "x".to_owned(),
            },
            true,
        ),
        (Installed::NotInstalled, false),
    ]
}

fn running_cases() -> Vec<(Running, bool)> {
    vec![
        (
            Running::Running {
                since_boottime_ns: 9,
            },
            true,
        ),
        (Running::Stopped, false),
        (
            Running::Failed {
                reason: ReasonCode::new("crash"),
            },
            false,
        ),
        (Running::Unknown, false),
    ]
}

fn admitted_cases() -> Vec<(Admitted, bool)> {
    vec![
        (
            Admitted::Admitted {
                decision: "d".to_owned(),
                not_after: Some(10),
            },
            true,
        ),
        (
            Admitted::NotAdmitted {
                reason: ReasonCode::new("no"),
            },
            false,
        ),
        (Admitted::Expired, false),
        (Admitted::Revoked, false),
    ]
}

/// `(value, holds in production, holds in development)`.
fn qualified_cases() -> Vec<(Qualified, bool, bool)> {
    vec![
        (
            Qualified::Qualified {
                row: "r".to_owned(),
            },
            true,
            true,
        ),
        (
            Qualified::Unqualified {
                reason: ReasonCode::new("no_row"),
            },
            false,
            false,
        ),
        (
            Qualified::DevelopmentOnly {
                label: "dev".to_owned(),
            },
            false,
            true,
        ),
        (Qualified::Unsupported, false, false),
        (Qualified::Announced, false, false),
    ]
}

/// `(value, holds for any adapter, holds for an optional observability adapter)`.
fn healthy_cases() -> Vec<(Healthy, bool, bool)> {
    vec![
        (Healthy::Healthy, true, true),
        (
            Healthy::Degraded {
                reasons: vec![ReasonCode::new("gap")],
            },
            false,
            true,
        ),
        (
            Healthy::Unhealthy {
                reason: ReasonCode::new("down"),
            },
            false,
            false,
        ),
        // stale and unknown are never healthy (INV-NVP-12)
        (Healthy::Stale { last: Some(1) }, false, false),
        (Healthy::Unknown, false, false),
    ]
}

fn ownership_cases() -> Vec<(OwnershipOk, bool)> {
    vec![
        (OwnershipOk::Confirmed { refs: Vec::new() }, true),
        (OwnershipOk::Missing { kinds: Vec::new() }, false),
        (OwnershipOk::Disputed { refs: Vec::new() }, false),
    ]
}

/// The rule's verdict from the conjuncts, as §3.12 writes it.
#[allow(clippy::fn_params_excessive_bools, clippy::too_many_arguments)] // one bool per conjunct of the rule's text
fn expected(
    desired: bool,
    announced: bool,
    installed: bool,
    running: bool,
    admitted: bool,
    qualified: bool,
    healthy: bool,
    ownership: bool,
) -> Vec<FacetName> {
    let mut b = Vec::new();
    for (holds, name) in [
        (desired, FacetName::Desired),
        (!announced, FacetName::Available),
        (installed, FacetName::Installed),
        (running, FacetName::Running),
        (admitted, FacetName::Admitted),
        (qualified, FacetName::Qualified),
        (healthy, FacetName::Healthy),
        (ownership, FacetName::Ownership),
    ] {
        if !holds {
            b.push(name);
        }
    }
    b
}

/// The full product of every facet value, desired state, development mode, optional observability and announcement:
/// the computed effective state equals the hand-labelled one in every row.
#[test]
fn ct_nvp_15_effective_truth_table() {
    let mut rows = 0usize;
    let mut effective_rows = 0usize;
    for (desired, d_ok) in [
        (DesiredState::Enabled, true),
        (DesiredState::Disabled, false),
    ] {
        for (inst, i_ok) in installed_cases() {
            for (run, r_ok) in running_cases() {
                for (adm, a_ok) in admitted_cases() {
                    for (qual, q_prod, q_dev) in qualified_cases() {
                        for (heal, h_any, h_obs) in healthy_cases() {
                            for (own, o_ok) in ownership_cases() {
                                for dev in [false, true] {
                                    for obs in [false, true] {
                                        for ann in [false, true] {
                                            let mut s = good();
                                            s.desired = desired;
                                            s.installed.value = inst.clone();
                                            s.running.value = run.clone();
                                            s.admitted.value = adm.clone();
                                            s.qualified.value = qual.clone();
                                            s.healthy.value = heal.clone();
                                            s.ownership.value = own.clone();
                                            let ctx = EffectiveContext {
                                                development_mode: dev,
                                                optional_observability: obs,
                                                announced: ann,
                                            };
                                            // an Announced qualification is the announced availability (INV-NVP-13)
                                            let announced = ann || qual == Qualified::Announced;
                                            let want = expected(
                                                d_ok,
                                                announced,
                                                i_ok,
                                                r_ok,
                                                a_ok,
                                                if dev { q_dev } else { q_prod },
                                                if obs { h_obs } else { h_any },
                                                o_ok,
                                            );
                                            let got = s.effective_for(ctx);
                                            if want.is_empty() {
                                                effective_rows += 1;
                                                assert_eq!(
                                                    got,
                                                    Effective::Effective,
                                                    "{s:?} {ctx:?}"
                                                );
                                            } else {
                                                assert_eq!(
                                                    got,
                                                    Effective::NotEffective { blocking: want },
                                                    "{s:?} {ctx:?}"
                                                );
                                            }
                                            rows += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // 2 * 2 * 4 * 4 * 5 * 5 * 3 * 2 * 2 * 2 rows; effective only with every conjunct true:
    // Qualified (both modes) or DevelopmentOnly (dev), Healthy (both) or Degraded (observability), not announced
    assert_eq!(rows, 38_400);
    // (Qualified, any dev) x (Healthy, any obs) = 2*2 = 4; (Qualified, any dev) x (Degraded, obs) = 2;
    // (DevelopmentOnly, dev) x (Healthy, any obs) = 2; (DevelopmentOnly, dev) x (Degraded, obs) = 1
    assert_eq!(effective_rows, 9);
}

/// An optional observability adapter may be effective while Degraded; any other adapter may not (§3.12; NVI §4 L148).
#[test]
fn ct_nvp_15_degraded_is_effective_only_for_optional_observability() {
    let mut s = good();
    s.healthy.value = Healthy::Degraded {
        reasons: vec![ReasonCode::new("family_missing: x")],
    };
    let ctx = |obs| EffectiveContext {
        development_mode: false,
        optional_observability: obs,
        announced: false,
    };
    assert_eq!(s.effective_for(ctx(true)), Effective::Effective);
    assert_eq!(
        s.effective_for(ctx(false)),
        Effective::NotEffective {
            blocking: vec![FacetName::Healthy]
        }
    );
    // the definition: only telemetry and/or security-signal families, no operations, no RequiredFresh dependant
    assert!(is_optional_observability(
        &["nv-stx.telemetry.v1"],
        true,
        false
    ));
    assert!(is_optional_observability(
        &["nv-stx.telemetry.v1", "nv-stx.platform.security-signal.v1"],
        true,
        false
    ));
    assert!(!is_optional_observability(
        &["nv-stx.telemetry.v1"],
        false,
        false
    ));
    assert!(!is_optional_observability(
        &["nv-stx.telemetry.v1"],
        true,
        true
    ));
    assert!(!is_optional_observability(
        &["nv-stx.telemetry.v1", "nv-stx.platform.lifecycle.v1"],
        true,
        false
    ));
    assert!(!is_optional_observability(&[], true, false));
}

/// A stopped adapter: its live facets keep their last source and show Stale or Unknown, never Healthy, and its static
/// facet is `Static` from the descriptor (§3.12, "reading status never triggers discovery").
#[test]
fn ct_nvp_15_a_stopped_adapter_is_never_shown_healthy() {
    let mut s = good();
    s.running = Facet::new(
        Running::Stopped,
        FacetSource::Agent,
        Some(50),
        FacetFreshness::Fresh,
    );
    s.healthy = Facet::new(
        Healthy::Stale { last: Some(40) },
        FacetSource::Adapter,
        Some(40),
        FacetFreshness::Stale { age_ms: 90_000 },
    );
    s.qualified = Facet::new(
        Qualified::Unqualified {
            reason: ReasonCode::new("no_matrix_binding"),
        },
        FacetSource::Descriptor,
        None,
        FacetFreshness::Static,
    );
    let ctx = EffectiveContext {
        development_mode: true,
        optional_observability: true,
        announced: false,
    };
    assert_eq!(
        s.effective_for(ctx),
        Effective::NotEffective {
            blocking: vec![FacetName::Running, FacetName::Qualified, FacetName::Healthy]
        }
    );
    assert_eq!(s.healthy.source, FacetSource::Adapter);
    assert_eq!(s.qualified.fresh, FacetFreshness::Static);
}

fn report(latest: Observation) -> ObservationReport {
    ObservationReport {
        integration: "nvi-06-dts".to_owned(),
        declared_cadence_ms: 10_000,
        measured_cadence_ms: Some(10_050),
        last_success_age_ms: Some(200),
        reads_ok: 3,
        reads_failed: 0,
        counter_resets: 1,
        latest,
        inventory: None,
    }
}

fn observed(missing: &[&str]) -> Observation {
    Observation::Observed {
        families: vec![FamilyObservation {
            name: "fixture_counter".to_owned(),
            series: 2,
            resets: 1,
            update_interval_ms: Some(10_000),
        }],
        missing: missing.iter().map(|m| (*m).to_owned()).collect(),
    }
}

/// The report's healthy facet: an unreadable source is Unhealthy with its reason (never a healthy zero); a missing
/// configured family or a read interval over twice the declared one is Degraded; else Healthy.
#[test]
fn the_report_maps_to_the_healthy_facet() {
    assert_eq!(report(observed(&[])).healthy(), Healthy::Healthy);
    assert_eq!(
        report(observed(&["absent_total"])).healthy(),
        Healthy::Degraded {
            reasons: vec![ReasonCode::new("family_missing: absent_total")]
        }
    );
    let mut slow = report(observed(&[]));
    slow.measured_cadence_ms = Some(20_001);
    assert_eq!(
        slow.healthy(),
        Healthy::Degraded {
            reasons: vec![ReasonCode::new("cadence_slower_than_declared")]
        }
    );
    let down = report(Observation::Unavailable {
        reason: "connect: connection refused".to_owned(),
    });
    assert_eq!(
        down.healthy(),
        Healthy::Unhealthy {
            reason: ReasonCode::new("source_unavailable: connect: connection refused")
        }
    );
    // freshness: within three declared intervals of the last success, else stale; no success yet is unknown
    let r = report(observed(&[]));
    assert_eq!(
        r.freshness(Duration::from_millis(100)),
        FacetFreshness::Fresh
    );
    assert_eq!(
        r.freshness(Duration::from_millis(30_000)),
        FacetFreshness::Stale { age_ms: 30_200 }
    );
    let mut none = report(down.latest.clone());
    none.last_success_age_ms = None;
    assert_eq!(none.freshness(Duration::ZERO), FacetFreshness::Unknown);
}

/// The body round-trips; an oversized, unknown-field, over-bound or malformed body is refused before it is used.
#[test]
fn the_report_body_is_bounded_and_strict() {
    let r = report(observed(&[]));
    assert_eq!(ObservationReport::decode(&r.encode().unwrap()).unwrap(), r);
    assert_eq!(
        ObservationReport::decode(&vec![b' '; REPORT_MAX + 1]),
        Err(ReportError::TooLarge)
    );
    let mut v: serde_json::Value = serde_json::from_slice(&r.encode().unwrap()).unwrap();
    v["extra"] = serde_json::json!(1);
    assert_eq!(
        ObservationReport::decode(&serde_json::to_vec(&v).unwrap()),
        Err(ReportError::Malformed)
    );
    let mut bad = r.clone();
    bad.integration = "NVI".to_owned();
    assert_eq!(bad.encode(), Err(ReportError::OverBound));
    let mut many = r;
    many.latest = Observation::Observed {
        families: (0..65)
            .map(|i| FamilyObservation {
                name: format!("f{i}"),
                series: 1,
                resets: 0,
                update_interval_ms: None,
            })
            .collect(),
        missing: Vec::new(),
    };
    assert_eq!(many.encode(), Err(ReportError::OverBound));
    assert_eq!(ObservationReport::decode(b"{"), Err(ReportError::Malformed));
    assert_eq!(TELEMETRY_FAMILY, ("nv-stx.telemetry.v1", 1));
    assert_eq!(METHOD_INTEGRATION_STATUS, 3);
}

/// DENY (INV-NVP-35): the observe-only descriptor (`nvi-06-dts`'s fixture) admits with an empty `operations` list, so
/// no lifecycle operation can be dispatched for it, and it is an optional observability adapter by §3.12's definition.
#[test]
fn ct_nvp_15_the_observe_only_descriptor_has_no_operation() {
    let p = format!(
        "{}/../../schemas/records/nvp/fixtures/integration-descriptor/v1/valid-observe-only.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let d = SoftwareIntegrationDescriptor::admit(
        &std::fs::read(p).unwrap(),
        InstallationCeiling::System,
    )
    .unwrap();
    assert_eq!(d.integration, "nvi-06-dts");
    assert!(d.operations.is_empty());
    assert!(d.privileges.is_empty());
    assert!(d.owned_resources.is_empty());
    let families: Vec<&str> = d.families.iter().map(String::as_str).collect();
    assert_eq!(families, [TELEMETRY_FAMILY.0]);
    assert!(is_optional_observability(
        &families,
        d.operations.is_empty(),
        false
    ));
}

/// S4.28 R2, the report's inventory summary. ALLOW: a bounded summary (model, power state, firmware names and versions)
/// round-trips; a report without one (the DTS adapter's, written before the member existed) still decodes, and encodes
/// without the member. DENY: a MAC, EUI-64 or UUID-shaped text anywhere in it, a text over the bound, an empty or
/// non-printable text, a list over [`INVENTORY_ENTRIES_MAX`], or an unknown member refuses the whole report.
#[test]
fn the_report_inventory_summary_is_bounded_and_never_an_identifier() {
    let fw = |n: &str, v: &str| FirmwareVersion {
        name: n.to_owned(),
        version: Some(v.to_owned()),
    };
    let summary = InventorySummary {
        system_model: Some("BlueField-3 DPU".to_owned()),
        power_state: Some("On".to_owned()),
        firmware: vec![
            fw("BMC_Firmware", "BF-24.04-5"),
            fw("Bluefield_FW_ERoT", "00.02.0182.0000_n02"),
        ],
        manager_firmware: vec![fw("Bluefield_BMC", "BF-24.04-5")],
    };
    let mut r = report(observed(&[]));
    r.integration = "nvi-11-redfish".to_owned();
    r.inventory = Some(summary.clone());
    let body = r.encode().unwrap();
    assert_eq!(ObservationReport::decode(&body).unwrap(), r);
    // no inventory: the member is absent, and a body without it decodes
    let plain = report(observed(&[]));
    let text = String::from_utf8(plain.encode().unwrap()).unwrap();
    assert!(!text.contains("inventory"), "{text}");
    assert_eq!(ObservationReport::decode(text.as_bytes()).unwrap(), plain);
    // DENY: identifiers and bounds
    let refused = |s: InventorySummary| {
        let mut r = r.clone();
        r.inventory = Some(s);
        assert_eq!(r.encode(), Err(ReportError::OverBound), "{:?}", r.inventory);
        let raw = serde_json::to_vec(&r).unwrap();
        assert_eq!(ObservationReport::decode(&raw), Err(ReportError::OverBound));
    };
    for bad in [
        "a0:88:c2:01:02:03",
        "A0-88-C2-01-02-03",
        "NIC_a088c2010203",
        "3d65e173-9468-4d7b-927e-b074a6685e9e",
        "00:11:22:ff:fe:33:44:55",
        "",
        "tab\there",
    ] {
        let mut s = summary.clone();
        s.system_model = Some(bad.to_owned());
        refused(s);
        let mut s = summary.clone();
        s.firmware.push(fw(bad, "1"));
        refused(s);
        let mut s = summary.clone();
        s.manager_firmware.push(fw("BMC", bad));
        refused(s);
    }
    let mut s = summary.clone();
    s.power_state = Some("x".repeat(129));
    refused(s);
    let mut s = summary.clone();
    s.firmware = (0..=INVENTORY_ENTRIES_MAX)
        .map(|i| fw(&format!("fw{i}"), "1"))
        .collect();
    refused(s);
    let mut v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    v["inventory"]["serial_number"] = serde_json::json!("SN-1");
    assert_eq!(
        ObservationReport::decode(&serde_json::to_vec(&v).unwrap()),
        Err(ReportError::Malformed)
    );
}
