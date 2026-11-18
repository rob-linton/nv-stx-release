//! SEAM-26 §3.12 integration state model: [`IntegrationStatus`], its facets and the effective rule, plus the one
//! generic body an observe-only telemetry adapter reports to its host ([`ObservationReport`], S4.28 slice 1).
//!
//! The facets are the seam's, no more: available, installed, running, admitted, qualified, healthy and ownership, each a
//! [`Facet`] with its source, observation time and freshness, plus the desired state and the computed [`Effective`].
//! Nothing here reads a vendor interface: the producer (nv-stx-agent) fills the facets from what it already holds, and
//! reading a status never triggers discovery (§3.12, ADMIN §9.7 L360).
//!
//! The effective rule ([`IntegrationStatus::effective_for`], §3.12):
//!
//! ```text
//! effective =  desired == Enabled
//!           ∧  installed ∧ running
//!           ∧  admitted (decision current)
//!           ∧  (qualified == Qualified  ∨  (development_mode ∧ qualified == DevelopmentOnly))
//!           ∧  healthy ∈ {Healthy, Degraded}  (Degraded only for optional observability adapters)
//!           ∧  ownership == Confirmed for every owned_resources entry
//!           ∧  availability.status ≠ Announced
//! ```
//!
//! "Decision current" is the producer's to establish: a decision past its `not_after` is reported [`Admitted::Expired`],
//! never [`Admitted::Admitted`], so the rule itself reads no clock.

use std::time::Duration;

use nv_stx_types::id::NodeId;
use nv_stx_types::platform::{PlatformResourceKind, ResourceOwnerRef};
use serde::{Deserialize, Serialize};

/// An integration's name, the descriptor's `integration` (`[a-z0-9-]{3,48}`, §3.11).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IntegrationId(String);

impl IntegrationId {
    /// `id` when it is `[a-z0-9-]{3,48}`, else `None`.
    #[must_use]
    pub fn new(id: &str) -> Option<Self> {
        let ok = (3..=48).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        ok.then(|| Self(id.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The installation an integration status belongs to (its installation ID text).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallationRef(pub String);

/// A lifecycle operation ID from the descriptor's `operations` (§3.16). An observe-only adapter has none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleOpId(pub String);

/// A machine-readable reason (`snake_case` words; never a secret, INV-NVP-34).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReasonCode(pub String);

impl ReasonCode {
    /// A reason from text.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }
}

/// `available`: whether the integration's artifact is available on this node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Availability2 {
    /// Available, from this artifact (its digest text).
    Available {
        /// The artifact.
        artifact: String,
    },
    /// Not available.
    NotAvailable,
}

/// `installed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Installed {
    /// Installed at this generation from this release (its digest text).
    Installed {
        /// The installation generation.
        generation: u64,
        /// The release.
        release: String,
    },
    /// Not installed.
    NotInstalled,
}

/// `running`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Running {
    /// Running since this `CLOCK_BOOTTIME`.
    Running {
        /// When it came up.
        since_boottime_ns: u64,
    },
    /// Stopped.
    Stopped,
    /// Failed.
    Failed {
        /// Why.
        reason: ReasonCode,
    },
    /// Not known.
    Unknown,
}

/// `admitted`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admitted {
    /// A current admission decision.
    Admitted {
        /// The decision's reference.
        decision: String,
        /// When the decision lapses (seconds), if it does.
        not_after: Option<u64>,
    },
    /// Not admitted.
    NotAdmitted {
        /// Why.
        reason: ReasonCode,
    },
    /// The decision lapsed.
    Expired,
    /// The decision was revoked.
    Revoked,
}

/// `qualified`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Qualified {
    /// Bound to a qualified matrix row.
    Qualified {
        /// The row.
        row: String,
    },
    /// Not qualified.
    Unqualified {
        /// Why.
        reason: ReasonCode,
    },
    /// Development evidence only.
    DevelopmentOnly {
        /// The development label.
        label: String,
    },
    /// Not supported here.
    Unsupported,
    /// Announced, not implemented (shown as `planned`, INV-NVP-13).
    Announced,
}

/// `healthy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Healthy {
    /// Healthy.
    Healthy,
    /// Degraded, for these reasons.
    Degraded {
        /// Why.
        reasons: Vec<ReasonCode>,
    },
    /// Unhealthy.
    Unhealthy {
        /// Why.
        reason: ReasonCode,
    },
    /// The last observation is too old to stand for now.
    Stale {
        /// When it was taken (`CLOCK_BOOTTIME`), if known.
        last: Option<u64>,
    },
    /// Not known.
    Unknown,
}

/// `ownership`: the owned resources the descriptor requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnershipOk {
    /// Every requested resource is confirmed (no reference when it requests none).
    Confirmed {
        /// The confirmed references.
        refs: Vec<ResourceOwnerRef>,
    },
    /// These kinds have no owner record for the integration.
    Missing {
        /// The kinds.
        kinds: Vec<PlatformResourceKind>,
    },
    /// These records are disputed.
    Disputed {
        /// The disputed references.
        refs: Vec<ResourceOwnerRef>,
    },
}

/// The administrator's desired state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesiredState {
    /// Enabled.
    Enabled,
    /// Disabled.
    Disabled,
}

/// A name in [`Effective::NotEffective`]'s `blocking` list: the seven facets, plus the desired state and the
/// descriptor's availability, which the effective rule also reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FacetName {
    /// `desired`.
    Desired,
    /// `available` (the descriptor's `availability.status` is `Announced`).
    Available,
    /// `installed`.
    Installed,
    /// `running`.
    Running,
    /// `admitted`.
    Admitted,
    /// `qualified`.
    Qualified,
    /// `healthy`.
    Healthy,
    /// `ownership`.
    Ownership,
}

impl FacetName {
    /// The wire word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Desired => "desired",
            Self::Available => "available",
            Self::Installed => "installed",
            Self::Running => "running",
            Self::Admitted => "admitted",
            Self::Qualified => "qualified",
            Self::Healthy => "healthy",
            Self::Ownership => "ownership",
        }
    }
}

/// The effective state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effective {
    /// Every conjunct of the rule holds.
    Effective,
    /// These conjuncts fail, in [`FacetName`] order.
    NotEffective {
        /// The failing conjuncts.
        blocking: Vec<FacetName>,
    },
}

/// External facts: device SKU and generation, BSP, firmware, DOCA, external API or CRD version, deployment mode. Each
/// is `None` until its source reports it; nothing is guessed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExternalFacts {
    /// The device SKU.
    pub device_sku: Option<String>,
    /// The device generation.
    pub device_generation: Option<String>,
    /// The BSP.
    pub bsp: Option<String>,
    /// The firmware.
    pub firmware: Option<String>,
    /// The DOCA version.
    pub doca: Option<String>,
    /// The external API or CRD version.
    pub external_api_version: Option<String>,
    /// The deployment mode.
    pub deployment_mode: Option<String>,
}

/// A credential requirement as status shows it: its name and whether it is satisfied, never its value (INV-NVP-34).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialRequirementView {
    /// The requirement's name.
    pub name: String,
    /// Whether a credential reference satisfies it.
    pub satisfied: bool,
}

/// Where a facet's value comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FacetSource {
    /// The admitted descriptor (static).
    Descriptor,
    /// The host journal's installation records.
    Journal,
    /// nv-stx-agent's own state (its supervisor, its registry).
    Agent,
    /// The adapter's last report over `nvpv/1`.
    Adapter,
}

impl FacetSource {
    /// The wire word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Descriptor => "descriptor",
            Self::Journal => "journal",
            Self::Agent => "agent",
            Self::Adapter => "adapter",
        }
    }
}

/// Status-facet freshness; distinct from TEL's telemetry `Freshness` (SEAM-18 §3.24), which also travels on the export
/// path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FacetFreshness {
    /// Current.
    Fresh,
    /// Older than its source's cadence allows.
    Stale {
        /// Its age.
        age_ms: u64,
    },
    /// From the descriptor, provider stopped.
    Static,
    /// Not known.
    Unknown,
}

/// One facet: its value, source, observation time and freshness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facet<T> {
    /// The value.
    pub value: T,
    /// Where it comes from.
    pub source: FacetSource,
    /// When it was observed (`CLOCK_BOOTTIME`), if known.
    pub observed_boottime_ns: Option<u64>,
    /// How fresh it is.
    pub fresh: FacetFreshness,
}

impl<T> Facet<T> {
    /// A facet.
    #[must_use]
    pub const fn new(
        value: T,
        source: FacetSource,
        observed_boottime_ns: Option<u64>,
        fresh: FacetFreshness,
    ) -> Self {
        Self {
            value,
            source,
            observed_boottime_ns,
            fresh,
        }
    }
}

/// One integration's status on one node (§3.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntegrationStatus {
    pub node: NodeId,
    pub integration: IntegrationId,
    pub installation: Option<InstallationRef>,
    pub available: Facet<Availability2>,
    pub installed: Facet<Installed>,
    pub running: Facet<Running>,
    pub admitted: Facet<Admitted>,
    pub qualified: Facet<Qualified>,
    pub healthy: Facet<Healthy>,
    pub ownership: Facet<OwnershipOk>,
    pub desired: DesiredState,
    pub effective: Effective,
    pub observed_config_generation: Option<u64>,
    pub external: ExternalFacts,
    pub supported_operations: Vec<LifecycleOpId>,
    pub credential_requirements: Vec<CredentialRequirementView>,
    pub granted_resources: Vec<ResourceOwnerRef>,
    pub failure_reasons: Vec<ReasonCode>,
}

/// What the effective rule reads besides the facets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectiveContext {
    /// The node is in development mode (a `DevelopmentOnly` qualification counts).
    pub development_mode: bool,
    /// The installation is an optional observability adapter ([`is_optional_observability`]): only such an adapter may
    /// be effective while `Degraded`.
    pub optional_observability: bool,
    /// The descriptor's `availability.status` is `Announced`.
    pub announced: bool,
}

/// Whether an installation is an *optional observability adapter* (§3.12): its descriptor `families` contain only
/// `nv-stx.telemetry.v1` and/or `nv-stx.platform.security-signal.v1` (at least one), its `operations` list is empty, and
/// no `RequiredFresh` advisor policy depends on it.
#[must_use]
pub fn is_optional_observability(
    families: &[&str],
    operations_empty: bool,
    required_fresh_dependent: bool,
) -> bool {
    !families.is_empty()
        && families
            .iter()
            .all(|f| *f == TELEMETRY_FAMILY.0 || *f == "nv-stx.platform.security-signal.v1")
        && operations_empty
        && !required_fresh_dependent
}

impl IntegrationStatus {
    /// The effective rule over this status's facets (§3.12): every failing conjunct is named, in [`FacetName`] order.
    #[must_use]
    pub fn effective_for(&self, ctx: EffectiveContext) -> Effective {
        let mut blocking = Vec::new();
        if self.desired != DesiredState::Enabled {
            blocking.push(FacetName::Desired);
        }
        // SEAM-26 INV-NVP-13: an announced integration is never effective
        if ctx.announced || self.qualified.value == Qualified::Announced {
            blocking.push(FacetName::Available);
        }
        if !matches!(self.installed.value, Installed::Installed { .. }) {
            blocking.push(FacetName::Installed);
        }
        if !matches!(self.running.value, Running::Running { .. }) {
            blocking.push(FacetName::Running);
        }
        if !matches!(self.admitted.value, Admitted::Admitted { .. }) {
            blocking.push(FacetName::Admitted);
        }
        let qualified = match self.qualified.value {
            Qualified::Qualified { .. } => true,
            Qualified::DevelopmentOnly { .. } => ctx.development_mode,
            _ => false,
        };
        if !qualified {
            blocking.push(FacetName::Qualified);
        }
        // SEAM-26 INV-NVP-12: stale and unknown never count as healthy; Degraded only for optional observability
        let healthy = match self.healthy.value {
            Healthy::Healthy => true,
            Healthy::Degraded { .. } => ctx.optional_observability,
            _ => false,
        };
        if !healthy {
            blocking.push(FacetName::Healthy);
        }
        if !matches!(self.ownership.value, OwnershipOk::Confirmed { .. }) {
            blocking.push(FacetName::Ownership);
        }
        if blocking.is_empty() {
            Effective::Effective
        } else {
            Effective::NotEffective { blocking }
        }
    }
}

// --- the observe-only telemetry adapter's report (S4.28 slice 1) ---

/// The `nvpv/1` family an observe-only telemetry adapter offers, `(id, major)`: its descriptor's family (§3.12's
/// optional observability adapter, SEAM-16 §3.19 registry).
pub const TELEMETRY_FAMILY: (&str, u32) = ("nv-stx.telemetry.v1", 1);

/// The host method `integration_status` of [`TELEMETRY_FAMILY`]: the adapter calls it with `REQUEST` and an
/// [`ObservationReport`] body; the host answers an empty body. Methods 1 and 2 of the family are CP-020's `checkpoint`
/// and `resume` dispatches (SEAM-18 §3.21); 3 is this host method.
pub const METHOD_INTEGRATION_STATUS: u16 = 3;

/// The largest [`ObservationReport`] body.
pub const REPORT_MAX: usize = 16 * 1024;

/// The most counter families one report lists.
pub const REPORT_FAMILIES_MAX: usize = 64;

/// The longest text in a report (a family name, a reason).
pub const REPORT_TEXT_MAX: usize = 128;

/// One adapter's report of what it observed (the body of [`METHOD_INTEGRATION_STATUS`]): bounded, strict JSON. Ages are
/// relative to the moment the adapter sent it, on its own monotonic clock, so no wall clock crosses (SEAM-06).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationReport {
    /// The integration (`nvi-06-dts`).
    pub integration: String,
    /// The configured read interval.
    pub declared_cadence_ms: u64,
    /// The measured interval between the last two successful reads; `None` before two.
    pub measured_cadence_ms: Option<u64>,
    /// How long ago the last successful read ended; `None` before one.
    pub last_success_age_ms: Option<u64>,
    /// Successful reads since the adapter started.
    pub reads_ok: u64,
    /// Failed reads since the adapter started.
    pub reads_failed: u64,
    /// Counter resets seen since the adapter started (a series whose value decreased).
    pub counter_resets: u64,
    /// The latest read.
    pub latest: Observation,
    /// A read-only inventory summary of the last complete read (S4.28 R2: the BMC inventory adapter's); absent for an
    /// adapter that reads no inventory (the DTS adapter), and absent from the JSON then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory: Option<InventorySummary>,
}

/// The most firmware items an [`InventorySummary`] lists (S4.28 R2b, XO ruling): with every text at
/// [`INVENTORY_TEXT_MAX`] (and JSON-escaped at twice that), the summary plus the rest of a BMC adapter's report fits
/// [`REPORT_MAX`] with margin, which `ct_nvp_15_a_worst_case_inventory_report_fits_report_max` proves by encoding it.
pub const INVENTORY_FIRMWARE_MAX: usize = 32;

/// The most manager firmware items (a BMC's own) an [`InventorySummary`] lists (S4.28 R2b).
pub const INVENTORY_MANAGER_FIRMWARE_MAX: usize = 4;

/// The longest inventory text (a model, a power state, a firmware name or version): the BMC adapter's own kept-text
/// bound (S4.28 R2b).
pub const INVENTORY_TEXT_MAX: usize = 64;

/// A bounded read-only inventory summary (S4.28 R2, SEAM-26 §3.16 `inventory.read`): the system's model and power
/// state, and firmware names with versions. Never a serial number, UUID or MAC address: no member names one, and a
/// text that looks like a hardware identifier ([`looks_like_hardware_id`]) refuses the whole report. Its lists are
/// capped (S4.28 R2b) so an encoded report always fits [`REPORT_MAX`]: [`Self::capped`] keeps the first items in
/// document order and says what it dropped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventorySummary {
    /// The system's model.
    pub system_model: Option<String>,
    /// The system's power state.
    pub power_state: Option<String>,
    /// The first firmware inventory items in document order, at most [`INVENTORY_FIRMWARE_MAX`].
    pub firmware: Vec<FirmwareVersion>,
    /// The first managers' firmware items (a BMC's own), at most [`INVENTORY_MANAGER_FIRMWARE_MAX`].
    pub manager_firmware: Vec<FirmwareVersion>,
    /// Whether a cap dropped items: the firmware list stopped at [`INVENTORY_FIRMWARE_MAX`] or the manager list at
    /// [`INVENTORY_MANAGER_FIRMWARE_MAX`] with items left over.
    pub truncated: bool,
    /// How many firmware items the source reported before any cap (its member count; at least `firmware`'s length).
    pub firmware_total: u32,
}

impl InventorySummary {
    /// The summary of a read (S4.28 R2b): the first [`INVENTORY_FIRMWARE_MAX`] of `firmware` and the first
    /// [`INVENTORY_MANAGER_FIRMWARE_MAX`] of `manager_firmware`, in document order, the rest dropped; `truncated` when
    /// either list was cut; `firmware_total` the source's count `reported` (never below the items given), saturating.
    #[must_use]
    pub fn capped(
        system_model: Option<String>,
        power_state: Option<String>,
        mut firmware: Vec<FirmwareVersion>,
        reported: u64,
        mut manager_firmware: Vec<FirmwareVersion>,
    ) -> Self {
        let given = u64::try_from(firmware.len()).unwrap_or(u64::MAX);
        let firmware_total = u32::try_from(reported.max(given)).unwrap_or(u32::MAX);
        let truncated = firmware.len() > INVENTORY_FIRMWARE_MAX
            || manager_firmware.len() > INVENTORY_MANAGER_FIRMWARE_MAX;
        firmware.truncate(INVENTORY_FIRMWARE_MAX);
        manager_firmware.truncate(INVENTORY_MANAGER_FIRMWARE_MAX);
        Self {
            system_model,
            power_state,
            firmware,
            manager_firmware,
            truncated,
            firmware_total,
        }
    }
}

/// One firmware item: its name (the inventory member's ID) and its version, if the source gave one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirmwareVersion {
    /// The name.
    pub name: String,
    /// The version.
    pub version: Option<String>,
}

/// Whether `s` holds a MAC or EUI-64 form (six or eight two-hex-digit groups joined by one `:` or `-` separator), or a
/// run of 12 or more hexadecimal digits (a packed MAC, EUI-64, UUID or GUID group). An inventory text of that shape is
/// never carried (S4.28: no serials, no MACs).
#[must_use]
pub fn looks_like_hardware_id(s: &str) -> bool {
    let mut run = 0usize;
    for c in s.as_bytes() {
        if c.is_ascii_hexdigit() {
            run = run.saturating_add(1);
            if run >= 12 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    for sep in [':', '-'] {
        for token in s.split(|c: char| !(c.is_ascii_hexdigit() || c == sep)) {
            let groups: Vec<&str> = token.split(sep).collect();
            if (groups.len() == 6 || groups.len() == 8) && groups.iter().all(|g| g.len() == 2) {
                return true;
            }
        }
    }
    false
}

impl InventorySummary {
    fn check(&self) -> Result<(), ReportError> {
        // printable ASCII, bounded, and never an identifier's shape
        let ok = |s: &str| {
            !s.is_empty()
                && s.len() <= INVENTORY_TEXT_MAX
                && s.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
                && !looks_like_hardware_id(s)
        };
        let opt = |s: &Option<String>| s.as_deref().is_none_or(ok);
        let listed = u64::try_from(self.firmware.len()).unwrap_or(u64::MAX);
        if self.firmware.len() > INVENTORY_FIRMWARE_MAX
            || self.manager_firmware.len() > INVENTORY_MANAGER_FIRMWARE_MAX
            || u64::from(self.firmware_total) < listed
            || !opt(&self.system_model)
            || !opt(&self.power_state)
            || !self
                .firmware
                .iter()
                .chain(&self.manager_firmware)
                .all(|f| ok(&f.name) && opt(&f.version))
        {
            return Err(ReportError::OverBound);
        }
        Ok(())
    }
}

/// The latest read's outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum Observation {
    /// The source answered.
    Observed {
        /// The counter families observed, at most [`REPORT_FAMILIES_MAX`].
        families: Vec<FamilyObservation>,
        /// Configured families the source did not export.
        missing: Vec<String>,
    },
    /// The source could not be read: there is no observation, never a zero.
    Unavailable {
        /// Why.
        reason: String,
    },
}

/// One counter family's summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FamilyObservation {
    /// The family name.
    pub name: String,
    /// Series read in the latest read.
    pub series: u32,
    /// Resets seen in this family since the adapter started.
    pub resets: u64,
    /// The measured interval between the family's last two observed changes; `None` before two.
    pub update_interval_ms: Option<u64>,
}

/// Why an [`ObservationReport`] body is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportError {
    /// Larger than [`REPORT_MAX`].
    TooLarge,
    /// Not the report's JSON.
    Malformed,
    /// Over a bound: too many families, or a text too long.
    OverBound,
}

impl ObservationReport {
    /// Encodes the report.
    ///
    /// # Errors
    /// [`ReportError::OverBound`] past a bound, [`ReportError::TooLarge`] past [`REPORT_MAX`].
    pub fn encode(&self) -> Result<Vec<u8>, ReportError> {
        self.check()?;
        let b = serde_json::to_vec(self).map_err(|_| ReportError::Malformed)?;
        if b.len() > REPORT_MAX {
            return Err(ReportError::TooLarge);
        }
        Ok(b)
    }

    /// Decodes a body: the size bound before parsing, the strict parse, then the bounds.
    ///
    /// # Errors
    /// [`ReportError`].
    pub fn decode(body: &[u8]) -> Result<Self, ReportError> {
        if body.len() > REPORT_MAX {
            return Err(ReportError::TooLarge);
        }
        let r: Self = serde_json::from_slice(body).map_err(|_| ReportError::Malformed)?;
        r.check()?;
        Ok(r)
    }

    fn check(&self) -> Result<(), ReportError> {
        let long = |s: &str| s.is_empty() || s.len() > REPORT_TEXT_MAX;
        if IntegrationId::new(&self.integration).is_none() {
            return Err(ReportError::OverBound);
        }
        match &self.latest {
            Observation::Observed { families, missing } => {
                if families.len() > REPORT_FAMILIES_MAX
                    || missing.len() > REPORT_FAMILIES_MAX
                    || families.iter().any(|f| long(&f.name))
                    || missing.iter().any(|m| long(m))
                {
                    return Err(ReportError::OverBound);
                }
            }
            Observation::Unavailable { reason } => {
                if long(reason) {
                    return Err(ReportError::OverBound);
                }
            }
        }
        if let Some(inv) = &self.inventory {
            inv.check()?;
        }
        Ok(())
    }

    /// The `healthy` facet value this report stands for (§3.12, NVI §4 L148): an unreadable source is `Unhealthy`
    /// with its reason, never a healthy zero; configured families the source did not export, or a measured read
    /// interval more than twice the declared one, are `Degraded`; otherwise `Healthy`.
    #[must_use]
    pub fn healthy(&self) -> Healthy {
        match &self.latest {
            Observation::Unavailable { reason } => Healthy::Unhealthy {
                reason: ReasonCode::new(format!("source_unavailable: {reason}")),
            },
            Observation::Observed { missing, .. } => {
                let mut reasons: Vec<ReasonCode> = missing
                    .iter()
                    .map(|m| ReasonCode::new(format!("family_missing: {m}")))
                    .collect();
                // SEAM-26 INV-NVP-31: the measured cadence is reported as it is, never replaced by the declared one
                if self
                    .measured_cadence_ms
                    .is_some_and(|m| m > self.declared_cadence_ms.saturating_mul(2))
                {
                    reasons.push(ReasonCode::new("cadence_slower_than_declared"));
                }
                if reasons.is_empty() {
                    Healthy::Healthy
                } else {
                    Healthy::Degraded { reasons }
                }
            }
        }
    }

    /// The freshness of a report received `received_ago` before now: `Fresh` while the last successful read is at
    /// most three declared intervals old, else `Stale`; `Unknown` before any successful read.
    #[must_use]
    pub fn freshness(&self, received_ago: Duration) -> FacetFreshness {
        let Some(age) = self.last_success_age_ms else {
            return FacetFreshness::Unknown;
        };
        let ago = u64::try_from(received_ago.as_millis()).unwrap_or(u64::MAX);
        let age_ms = age.saturating_add(ago);
        if age_ms <= self.declared_cadence_ms.saturating_mul(3) {
            FacetFreshness::Fresh
        } else {
            FacetFreshness::Stale { age_ms }
        }
    }
}
