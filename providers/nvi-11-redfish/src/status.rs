//! The adapter's status (SEAM-26 §3.12): its polls as the same `integration_status` report body the NVI-06 DTS adapter
//! sends ([`ObservationReport`], `nv_stx_platform::status`), the `healthy` facet that body stands for, and the
//! descriptor rule of an observe-only adapter. A later hosting slice (R2) sends [`RedfishAdapter::report`] through
//! the host method and nothing here changes.
//!
//! The report's mapping (SEAM-26 is silent on a Redfish report; these are this slice's choices):
//! - `integration` is [`INTEGRATION`]; `declared_cadence_ms` the configured poll interval; `measured_cadence_ms` the
//!   interval between the last two complete polls; `last_success_age_ms` the age of the last complete poll; `reads_ok`
//!   and `reads_failed` count complete and stopped polls; `counter_resets` is 0 (Redfish documents carry no counter).
//! - A complete poll is `Observed`, with one "family" per document read, named by its label (`service_root`,
//!   `system`, `managers`, `chassis`, `firmware_inventory`, `tasks`), `series` its entry count; `missing` is empty.
//! - A stopped poll is `Unavailable`, the reason `<document>: <error>` (a status code, a timeout; never a body), so
//!   the facet is `Unhealthy` with that reason, never a healthy zero. Before any poll it is `Unavailable` too.
//!
//! - `inventory` (S4.28 R2) is the [`summary`] of the last complete poll: the system's model and power state, the
//!   firmware inventory's names and versions and the managers' firmware; never a serial, UUID or MAC (the parser never
//!   reads them, and the platform's report check refuses an identifier-shaped text). It is kept across a stopped poll
//!   (the last complete one), and absent before the first.
//!
//! [`healthy_facet`] reads a report as nv-stx-agent does for NVI-06 (`mgmt/integrations.rs`): no report is `Unknown`, a
//! report whose last complete poll is older than three intervals is `Stale`; neither is ever `Healthy` (INV-NVP-12).

use std::time::{Duration, Instant};

use nv_stx_platform::descriptor::{ApiKind, SoftwareIntegrationDescriptor};
use nv_stx_platform::status::{
    Facet, FacetFreshness, FacetSource, FamilyObservation, FirmwareVersion, Healthy,
    InventorySummary, Observation, ObservationReport,
};

use crate::INTEGRATION;
use crate::client::RedfishClient;
use crate::inventory::{Inventory, PollOutcome, PollStop, poll};

/// The reason of a report before the first poll.
pub const NOT_POLLED: &str = "not_polled_yet";

/// The poll history a report is built from.
#[derive(Clone, Debug)]
pub struct Observer {
    declared: Duration,
    last_ok: Option<Instant>,
    prev_ok: Option<Instant>,
    reads_ok: u64,
    reads_failed: u64,
    latest: Option<Observation>,
    summary: Option<InventorySummary>,
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// The bounded summary of a complete poll's inventory (the report's `inventory`): model, power state, the firmware
/// inventory's `(ID, Version)` and the managers' `(ID, FirmwareVersion)`. Every text is one the parser kept (printable,
/// at most [`crate::inventory::TEXT_MAX`], not identifier-shaped). S4.28 R2b (XO ruling): the lists are capped by
/// [`InventorySummary::capped`], the first items in document order kept, `truncated` set when a cap dropped any, and
/// `firmware_total` the firmware collection's member count, so the encoded report always fits the platform's
/// `REPORT_MAX`. The poll reads member documents only up to the same caps (review M1), so an item past a cap is
/// neither requested nor listed: the report's visible cap state is `inventory.truncated = true` with
/// `inventory.firmware_total` the collection's `Members@odata.count` (else its member list length).
#[must_use]
pub fn summary(inv: &Inventory) -> InventorySummary {
    let items = |m: Option<&crate::inventory::Members>| -> Vec<FirmwareVersion> {
        m.map(|m| {
            m.entries
                .iter()
                .map(|e| FirmwareVersion {
                    name: e.id.clone(),
                    version: e.value.clone(),
                })
                .collect()
        })
        .unwrap_or_default()
    };
    InventorySummary::capped(
        inv.system.as_ref().and_then(|s| s.model.clone()),
        inv.system.as_ref().and_then(|s| s.power_state.clone()),
        items(inv.firmware.as_ref()),
        inv.firmware.as_ref().map_or(0, |m| m.count),
        items(inv.managers.as_ref()),
    )
}

impl Observer {
    /// An observer for polls every `declared`.
    #[must_use]
    pub const fn new(declared: Duration) -> Self {
        Self {
            declared,
            last_ok: None,
            prev_ok: None,
            reads_ok: 0,
            reads_failed: 0,
            latest: None,
            summary: None,
        }
    }

    /// Records one poll that ended at `at`.
    pub fn record(&mut self, outcome: &PollOutcome, at: Instant) {
        match &outcome.stopped {
            None => {
                self.reads_ok = self.reads_ok.saturating_add(1);
                self.prev_ok = self.last_ok.replace(at);
                let families = outcome
                    .read
                    .iter()
                    .map(|d| FamilyObservation {
                        name: d.label().to_owned(),
                        series: u32::try_from(outcome.inventory.entries(*d).unwrap_or(0))
                            .unwrap_or(u32::MAX),
                        resets: 0,
                        update_interval_ms: None,
                    })
                    .collect();
                self.latest = Some(Observation::Observed {
                    families,
                    missing: Vec::new(),
                });
                self.summary = Some(summary(&outcome.inventory));
            }
            Some(stop) => {
                self.reads_failed = self.reads_failed.saturating_add(1);
                // SEAM-26 INV-NVP-34: the reason is the document (`<label> member` for a member document) and the
                // error's short form; a body never reaches it
                self.latest = Some(Observation::Unavailable {
                    reason: format!("{}: {}", stop.label(), stop.error),
                });
            }
        }
    }

    /// The report as of `now`.
    #[must_use]
    pub fn report(&self, now: Instant) -> ObservationReport {
        ObservationReport {
            integration: INTEGRATION.to_owned(),
            declared_cadence_ms: millis(self.declared),
            measured_cadence_ms: self
                .last_ok
                .zip(self.prev_ok)
                .map(|(l, p)| millis(l.saturating_duration_since(p))),
            last_success_age_ms: self
                .last_ok
                .map(|l| millis(now.saturating_duration_since(l))),
            reads_ok: self.reads_ok,
            reads_failed: self.reads_failed,
            counter_resets: 0,
            latest: self
                .latest
                .clone()
                .unwrap_or_else(|| Observation::Unavailable {
                    reason: NOT_POLLED.to_owned(),
                }),
            inventory: self.summary.clone(),
        }
    }
}

/// The `healthy` facet of the last report received `received_ago` before now (module doc). Its observation time is
/// not known here (`None`): the host fills it on its own boot clock.
#[must_use]
pub fn healthy_facet(last: Option<(&ObservationReport, Duration)>) -> Facet<Healthy> {
    let Some((report, received_ago)) = last else {
        return Facet::new(
            Healthy::Unknown,
            FacetSource::Adapter,
            None,
            FacetFreshness::Unknown,
        );
    };
    let fresh = report.freshness(received_ago);
    // SEAM-26 INV-NVP-12: a report too old is stale, never healthy
    let value = match fresh {
        FacetFreshness::Stale { .. } => Healthy::Stale { last: None },
        _ => report.healthy(),
    };
    Facet::new(value, FacetSource::Adapter, None, fresh)
}

/// Why a descriptor is not this adapter's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorRefusal {
    /// Its `integration` is not [`INTEGRATION`].
    Integration,
    /// Its `api.kind` is not the BMC management API (`redfish`).
    ApiKind,
    /// It lists an operation: this adapter is observe-only (§3.11 L705, INV-NVP-35).
    Operations,
}

/// Checks an admitted descriptor against this adapter: its integration, `api.kind` `redfish`, and no `operations`
/// (observe-only; nothing dispatches, INV-NVP-35).
///
/// # Errors
/// The first [`DescriptorRefusal`].
pub fn check_descriptor(d: &SoftwareIntegrationDescriptor) -> Result<(), DescriptorRefusal> {
    if d.integration != INTEGRATION {
        return Err(DescriptorRefusal::Integration);
    }
    if d.api.kind != ApiKind::BmcRest {
        return Err(DescriptorRefusal::ApiKind);
    }
    // SEAM-26 INV-NVP-35: only listed operation IDs dispatch, and this adapter must list none
    if !d.operations.is_empty() {
        return Err(DescriptorRefusal::Operations);
    }
    Ok(())
}

/// The adapter: a client, its poll history and the last inventory. Hosting-neutral: whoever hosts it calls
/// [`RedfishAdapter::inventory`] on its schedule and sends [`RedfishAdapter::report`].
#[derive(Debug)]
pub struct RedfishAdapter {
    client: RedfishClient,
    observer: Observer,
    last: Option<Inventory>,
}

impl RedfishAdapter {
    /// An adapter polling with `client` every `interval`.
    #[must_use]
    pub const fn new(client: RedfishClient, interval: Duration) -> Self {
        Self {
            client,
            observer: Observer::new(interval),
            last: None,
        }
    }

    /// One poll (§3.16 `inventory()`, read-only `inventory.read`): the inventory of a complete poll, else the stop.
    /// Either way the poll is recorded for [`RedfishAdapter::report`]; a stopped poll keeps the last complete
    /// inventory (see [`RedfishAdapter::last_inventory`]), never a partial one.
    ///
    /// # Errors
    /// The [`PollStop`].
    pub fn inventory(&mut self) -> Result<Inventory, PollStop> {
        let outcome = poll(&self.client);
        self.observer.record(&outcome, Instant::now());
        match outcome.stopped {
            None => {
                self.last = Some(outcome.inventory.clone());
                Ok(outcome.inventory)
            }
            Some(stop) => Err(stop),
        }
    }

    /// The last complete inventory, if any.
    #[must_use]
    pub const fn last_inventory(&self) -> Option<&Inventory> {
        self.last.as_ref()
    }

    /// The `integration_status` report body as of now.
    #[must_use]
    pub fn report(&self) -> ObservationReport {
        self.observer.report(Instant::now())
    }
}
