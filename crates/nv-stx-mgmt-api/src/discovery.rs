//! Discovery bodies (SEAM-17 §3.11, §3.25): `GET /v1/capabilities`, `GET /v1/readiness` and `GET /v1/openapi.json`.
//!
//! The types are §3.11's, trimmed to the v1 body S1.6 S6-R4 rules: `Capabilities` has no `core`,
//! `descriptor_versions`, `admitted_provider_types`, `verification_policy`, `development` or `limits` yet, and
//! `FeatureStatus` carries `feature_id`, `state`, `stage`, `code` and `missing` only (no `observed_versions`, `source`
//! or `observed_at`). Readiness has no `features`, `admission`, `profile` or `journal` member yet. Each comes back as a
//! seam change when its source exists.
//!
//! The feature list and the served OpenAPI document are computed here, purely, from two compiled inputs, the coverage
//! manifest (`schemas/openapi/coverage-manifest.json`) and [`ROUTES`], and the host's [`HostFacts`] (S1.6 task 4,
//! rulings S4-R1..R7). A feature is reported when one of its operations is a registry row or its manifest
//! `owner.provider` names a [`ProviderRole`]. It is `unavailable` when its role is not installed
//! (`feature_not_installed`) or not available (`provider_unavailable`), or a served row needs a host dependency that
//! is missing ([`row_dependency`], `dependency_unavailable`); otherwise `implemented-unqualified` when one of its rows
//! is served (not `Reserved`, and not `ProductDispatch` while the agent has no dispatch), and `planned` when none is
//! (INV-MGT-34). The served document is the committed generated
//! one without the operations whose row is `Reserved` or whose feature is `planned` by its rows (§3.25 "Served
//! document"); an `unavailable` feature's operations stay in it.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::meta::{AuthorityScopeWire, Rfc3339Millis};
use crate::route::{ROUTES, RouteClass};

/// `GET /v1/capabilities`.
pub const CAPABILITIES_PATH: &str = "/v1/capabilities";
/// `GET /v1/readiness`.
pub const READINESS_PATH: &str = "/v1/readiness";
/// `GET /v1/openapi.json`.
pub const OPENAPI_PATH: &str = "/v1/openapi.json";
/// `GET /v1/system/health` (S1.6 S6-R10).
pub const SYSTEM_HEALTH_PATH: &str = "/v1/system/health";

/// The committed coverage manifest (SEAM-17 §3.26), compiled in.
const COVERAGE_MANIFEST: &str = include_str!("../../../schemas/openapi/coverage-manifest.json");
/// The committed generated OpenAPI document (SEAM-17 §3.25), compiled in.
const OPENAPI_DOCUMENT: &str =
    include_str!("../../../schemas/openapi/nv-stx-management.v1.openapi.json");

/// A feature's state (§3.11 `FeatureState`), trimmed to the three states the v1 host derives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FeatureState {
    /// Every registry row of the feature is `Reserved`: it answers `ERR_FEATURE_PLANNED`.
    Planned,
    /// A registry row of the feature is served, without qualification evidence.
    ImplementedUnqualified,
    /// The feature is known but cannot work on this host now: its provider is not installed or not available, or a
    /// host dependency of a served row is missing (S1.6 task 4, S4-R1). `code` and `missing` say why.
    Unavailable,
}

impl FeatureState {
    /// The wire text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::ImplementedUnqualified => "implemented-unqualified",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Why a feature is `unavailable` (S4-R1): a closed set; the first cause in this order is the one reported (S4-R5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableCode {
    /// The feature's provider role is not installed on this host.
    FeatureNotInstalled,
    /// The provider role is installed but not available.
    ProviderUnavailable,
    /// A served row needs a host dependency that is not available.
    DependencyUnavailable,
    /// Cluster authority is unavailable; never produced at node authority (INV-MGT-04).
    AuthorityUnavailable,
}

impl UnavailableCode {
    /// The wire text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FeatureNotInstalled => "feature_not_installed",
            Self::ProviderUnavailable => "provider_unavailable",
            Self::DependencyUnavailable => "dependency_unavailable",
            Self::AuthorityUnavailable => "authority_unavailable",
        }
    }
}

/// The handler role a product feature needs (SEAM-17 §3.2 `ProviderRole`), by its snake_case wire name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderRole {
    /// CP-023.
    ProductAdmin,
    /// CP-018 in nv-stx-storage.
    Authorization,
    /// CP-019 in nv-stx-storage.
    Metadata,
    /// CP-020.
    RackTelemetry,
    /// CP-006.
    TelemetryExport,
    /// CP-021 in nv-stx-lb.
    S3Adapter,
    /// CP-005.
    Backup,
    /// nv-stx-kms.
    KmsAdmin,
    /// FP-01, later.
    ServiceOperation,
}

impl ProviderRole {
    /// Every role, in §3.2 order.
    pub const ALL: [Self; 9] = [
        Self::ProductAdmin,
        Self::Authorization,
        Self::Metadata,
        Self::RackTelemetry,
        Self::TelemetryExport,
        Self::S3Adapter,
        Self::Backup,
        Self::KmsAdmin,
        Self::ServiceOperation,
    ];

    /// The wire text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProductAdmin => "product_admin",
            Self::Authorization => "authorization",
            Self::Metadata => "metadata",
            Self::RackTelemetry => "rack_telemetry",
            Self::TelemetryExport => "telemetry_export",
            Self::S3Adapter => "s3_adapter",
            Self::Backup => "backup",
            Self::KmsAdmin => "kms_admin",
            Self::ServiceOperation => "service_operation",
        }
    }
}

/// A host-side dependency a built-in handler needs (S4-R1): closed, one member today.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostDependency {
    /// The node's packages store (SEAM-19 §3.9), behind the upload and trust-update routes.
    PackagesStore,
}

impl HostDependency {
    /// The wire text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PackagesStore => "packages_store",
        }
    }
}

/// One cause of an `unavailable` feature (§3.11 `MissingDependency`): `{"provider_role": …}` or `{"dependency": …}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingDependency {
    /// A provider role that is not installed or not available.
    ProviderRole(ProviderRole),
    /// A host dependency that is not available.
    Dependency(HostDependency),
}

impl MissingDependency {
    /// `provider_role=<role>` or `dependency=<dependency>`, the CLI's cell text (S4-R7).
    #[must_use]
    pub fn text(self) -> String {
        match self {
            Self::ProviderRole(r) => format!("provider_role={}", r.as_str()),
            Self::Dependency(d) => format!("dependency={}", d.as_str()),
        }
    }
}

/// One feature of `/v1/capabilities` (§3.11 `FeatureStatus`, trimmed: no `observed_versions`, `source` or
/// `observed_at` yet). Decoding refuses unknown members (through [`FeatureStatusWire`]) and every body that breaks
/// [`FeatureStatus::check`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "FeatureStatusWire")]
pub struct FeatureStatus {
    /// The coverage-manifest key, e.g. `API-B24`.
    pub feature_id: String,
    /// Its state on this host.
    pub state: FeatureState,
    /// The manifest stage that ships it, e.g. `M0`.
    pub stage: String,
    /// Why it is `unavailable`; present exactly then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<UnavailableCode>,
    /// Every cause, roles first, then dependencies; non-empty exactly when `unavailable`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<MissingDependency>,
}

/// The decoded form of [`FeatureStatus`] before [`FeatureStatus::check`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeatureStatusWire {
    feature_id: String,
    state: FeatureState,
    stage: String,
    #[serde(default)]
    code: Option<UnavailableCode>,
    #[serde(default)]
    missing: Vec<MissingDependency>,
}

impl TryFrom<FeatureStatusWire> for FeatureStatus {
    type Error = DiscoveryError;
    fn try_from(w: FeatureStatusWire) -> Result<Self, DiscoveryError> {
        let s = Self {
            feature_id: w.feature_id,
            state: w.state,
            stage: w.stage,
            code: w.code,
            missing: w.missing,
        };
        s.check()?;
        Ok(s)
    }
}

impl FeatureStatus {
    /// The consistency rule (S4-R1): `state` is `unavailable` exactly when `code` is present, and exactly when
    /// `missing` is non-empty.
    ///
    /// # Errors
    /// [`DiscoveryError`] for any other combination.
    pub fn check(&self) -> Result<(), DiscoveryError> {
        let unavailable = self.state == FeatureState::Unavailable;
        if unavailable == self.code.is_some() && unavailable == !self.missing.is_empty() {
            Ok(())
        } else {
            Err(DiscoveryError)
        }
    }
}

/// What this host has, the inputs of [`features_of`] besides the manifest and the rows (S4-R2..R4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostFacts {
    /// The provider roles installed on this host (none on the zero-plugin host).
    pub installed_roles: BTreeSet<ProviderRole>,
    /// Installed roles that are not available now.
    pub unavailable_roles: BTreeSet<ProviderRole>,
    /// Host dependencies that are not available now.
    pub unavailable_dependencies: BTreeSet<HostDependency>,
}

impl HostFacts {
    /// Every role installed and available and every dependency available: the states the rows alone give.
    #[must_use]
    pub fn complete() -> Self {
        Self {
            installed_roles: ProviderRole::ALL.into_iter().collect(),
            ..Self::default()
        }
    }
}

/// The host dependency a registry row's handler needs (S4-R4): exactly the operations whose agent handler answers
/// `ERR_DEPENDENCY_UNAVAILABLE` when the packages store did not open (the upload routes, the trust update and, since
/// S1.7 PR-2, the installation create; since S2.2 task 5b, its update; since 5c, the staged-artifact removal; since
/// 5d-a, the installation removal; since the revoke writer, the installation revoke; since EX-D0-04, the staged-artifact
/// inspection).
#[must_use]
pub fn row_dependency(operation: &str) -> Option<HostDependency> {
    match operation {
        "system.plugin_packages.uploads.create"
        | "system.plugin_packages.uploads.get"
        | "system.plugin_packages.uploads.delete"
        | "system.plugin_packages.uploads.chunks.update"
        | "system.plugin_packages.uploads.complete"
        | "system.plugin_packages.staged.delete"
        | "system.plugin_packages.staged.get"
        | "system.trust.update"
        | "system.plugin_installations.create"
        | "system.plugin_installations.update"
        | "system.plugin_installations.delete"
        | "system.plugin_installations.revoke"
        | "system.plugin_installations.get"
        | "system.plugin_installations.list" => Some(HostDependency::PackagesStore),
        _ => None,
    }
}

/// `GET /v1/capabilities` (§3.11 `Capabilities`, trimmed v1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    /// The authority that answered.
    pub authority_scope: AuthorityScopeWire,
    /// Its ID text (the node ID at node authority).
    pub authority_id: String,
    /// `["v1"]`.
    pub api_versions: Vec<String>,
    /// The compiled route registry's version (§3.2).
    pub registry_version: u16,
    /// The features with a registry row, in manifest order.
    pub features: Vec<FeatureStatus>,
}

/// The exact v1 members of [`Readiness`], in wire order. A response view: a reader tolerates members it does not know
/// (SEAM-17 §3 "response types tolerate unknown members on read"; new optional response fields are additive within v1;
/// SEAM-17 owner ruling R40, 18 November 2026), so the view and its parts do not deny unknown fields; these lists pin
/// what v1 emits. `profile` and `ha` are additive and omitted when absent.
pub const READINESS_MEMBERS: [&str; 10] = [
    "authority_scope",
    "node_id",
    "as_of",
    "management",
    "data",
    "roles",
    "installed_count",
    "development",
    "profile",
    "ha",
];
/// The exact members of [`ManagementReadiness`] (`management`), in wire order; `clock` is omitted when absent.
pub const MANAGEMENT_MEMBERS: [&str; 3] = ["ready", "listeners", "clock"];
/// The exact members of [`ClockReadiness`] (`management.clock`), in wire order; `wall_high_water` and
/// `last_discontinuity` are omitted when absent.
pub const CLOCK_MEMBERS: [&str; 6] = [
    "source",
    "sync_state",
    "observed_at",
    "wall_high_water",
    "last_discontinuity",
    "mgmt_leaf_not_after",
];
/// The exact members of a [`ClockDiscontinuity`] (`management.clock.last_discontinuity`), in wire order.
pub const DISCONTINUITY_MEMBERS: [&str; 2] = ["at", "delta_ms"];

/// `management.clock.source` for what the agent itself observed: its own wall and monotonic clocks and the wall-clock
/// mark it persisted, never NTP (SEAM-01: no kernel-clock edge in the agent). A SEAM-26 clock-quality source may
/// replace it later.
pub const CLOCK_SOURCE_AGENT_OBSERVED: &str = "agent_observed";
/// `sync_state`: the wall clock reads more than the slack below the highest wall time this node has persisted, as it
/// did after the 18 November 2026 power cycle.
pub const SYNC_SUSPECT_BEHIND: &str = "suspect_behind";
/// `sync_state`: nothing the agent observes says the clock is wrong. Not "synced": the agent cannot see NTP.
pub const SYNC_NO_EVIDENCE: &str = "no_evidence";
/// `sync_state`: no persisted mark to compare with (absent or unreadable).
pub const SYNC_UNKNOWN: &str = "unknown";

/// `management.clock` (SEAM-17 owner ruling R40, 18 November 2026): what the agent observes about its own wall clock,
/// which the `agent.mgmt` leaf is minted from. Advisory: it never changes `ready`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockReadiness {
    /// Where the observation comes from: [`CLOCK_SOURCE_AGENT_OBSERVED`].
    pub source: String,
    /// An open set: [`SYNC_SUSPECT_BEHIND`], [`SYNC_NO_EVIDENCE`] or [`SYNC_UNKNOWN`] in v1; a reader treats any other
    /// word as unknown.
    pub sync_state: String,
    /// When the agent last observed its clock (the wall time it read then).
    pub observed_at: Rfc3339Millis,
    /// The highest wall time this node has observed and persisted; absent while there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall_high_water: Option<Rfc3339Millis>,
    /// The last wall-clock step the agent saw since it started; absent when none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_discontinuity: Option<ClockDiscontinuity>,
    /// When the `agent.mgmt` leaf served now expires.
    pub mgmt_leaf_not_after: Rfc3339Millis,
}

/// `management.clock.last_discontinuity`: a wall-clock step between two observations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockDiscontinuity {
    /// The wall time read just after the step.
    pub at: Rfc3339Millis,
    /// How far the wall clock moved beyond the monotonic clock, in ms: positive forward, negative backward. Within
    /// ±(2^53 − 1), so a JSON number stays exact.
    pub delta_ms: i64,
}
/// The exact members of [`DataReadiness`] (`data`), in wire order; `advisories` is omitted when empty.
pub const DATA_MEMBERS: [&str; 4] = ["ready", "state", "reasons", "advisories"];
/// The exact members of a [`RoleReadiness`] (`roles[]`), in wire order.
pub const ROLE_MEMBERS: [&str; 3] = ["role", "assigned", "ready"];
/// The exact members of [`DevelopmentSummary`] (`development`), in wire order.
pub const DEVELOPMENT_MEMBERS: [&str; 2] = ["mode", "development_epoch"];

/// `management` of [`Readiness`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementReadiness {
    /// The management host is ready (it answered).
    pub ready: bool,
    /// The management listeners this host serves.
    pub listeners: Vec<String>,
    /// (R40) What the agent observes about its wall clock; advisory, never a reason for `ready`. Additive and
    /// optional: omitted when the host has no observation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<ClockReadiness>,
}

/// `data` of [`Readiness`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataReadiness {
    /// Data service readiness.
    pub ready: bool,
    /// `unconfigured` on an empty host.
    pub state: String,
    /// Stable reason codes: each one means "not ready".
    pub reasons: Vec<String>,
    /// (WP-D3-17 L2b; the SEAM-19 key owner's condition (a)) Conditions an operator must see that never make the node
    /// not ready, from the closed `nv_stx_config::readiness::AdvisoryCode` set: an unknown name does not decode.
    /// Additive and optional: omitted when empty, and absent decodes as empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<nv_stx_config::readiness::AdvisoryCode>,
}

impl DataReadiness {
    /// Adds `advisory` once; `ready`, `state` and `reasons` are untouched (an advisory never makes the node not ready).
    pub fn advise(&mut self, advisory: nv_stx_config::readiness::AdvisoryCode) {
        if !self.advisories.contains(&advisory) {
            self.advisories.push(advisory);
        }
    }
}

/// One role of [`Readiness`] (MVP §3 L236: readiness is kept per role).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleReadiness {
    /// `lb`, `storage` or `kms`.
    pub role: String,
    /// The role is assigned to this card.
    pub assigned: bool,
    /// The role reported ready.
    pub ready: bool,
}

/// `development` of [`Readiness`]: the read-only mode projection (§3.18.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevelopmentSummary {
    /// The SEAM-19 §3.21 mode text, e.g. `production`.
    pub mode: String,
    /// The development epoch as a decimal string (starts at 1).
    pub development_epoch: String,
}

/// The exact members of [`ProfileSummary`] (`profile`), in wire order.
pub const PROFILE_MEMBERS: [&str; 2] = ["name", "single_node_development"];
/// `profile.name` of the single-card development profile.
pub const PROFILE_SINGLE_NODE_DEVELOPMENT: &str = "single_node_development";
/// The limitation codes `profile.single_node_development` lists (§3.11; MVP §3 L232), in this order.
pub const SINGLE_NODE_LIMITATIONS: [&str; 5] = [
    "no_node_failure_tolerance",
    "no_independent_successor",
    "single_publisher",
    "no_production_durability",
    "direct_ingress_without_haproxy",
];
/// `ha` of [`Readiness`]: no HA claim (SEAM-11 `HaClaim::None`), the only value a single-card profile reports.
pub const HA_NONE: &str = "none";

/// `profile` of [`Readiness`] (§3.11): the node's operating profile and, for the single-card development profile, its
/// limitation codes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSummary {
    /// The profile's name, e.g. [`PROFILE_SINGLE_NODE_DEVELOPMENT`].
    pub name: String,
    /// The limitation codes while a single-card development profile is active; `null` for any other profile.
    pub single_node_development: Option<Vec<String>>,
}

impl ProfileSummary {
    /// The single-card development profile with every [`SINGLE_NODE_LIMITATIONS`] code.
    #[must_use]
    pub fn single_node_development() -> Self {
        Self {
            name: PROFILE_SINGLE_NODE_DEVELOPMENT.to_owned(),
            // SEAM-17 INV-MGT-41: a single-card development profile reports its limitations
            single_node_development: Some(
                SINGLE_NODE_LIMITATIONS
                    .iter()
                    .map(|c| (*c).to_owned())
                    .collect(),
            ),
        }
    }
}

/// `GET /v1/readiness` (§3.11 `Readiness`, trimmed v1).
///
/// `C` is the type of `installed_count`: `u32` for `GET /v1/readiness`, the node view and the support bundle (an
/// unreadable count refuses those), and `Option<u32>` for the readiness member of `POST /v1/recovery/resume`
/// ([`crate::recovery::ResumeReadiness`]), where an unreadable count is JSON `null` (SEAM-17 owner ruling,
/// 13 November 2026). The member is required on decode for every `C`, so `null` is never confused with an omission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Readiness<C = u32> {
    /// The authority that answered.
    pub authority_scope: AuthorityScopeWire,
    /// The node ID text.
    pub node_id: String,
    /// When the answer was computed.
    pub as_of: Rfc3339Millis,
    /// Management readiness.
    pub management: ManagementReadiness,
    /// Data-service readiness.
    pub data: DataReadiness,
    /// Per-role readiness.
    pub roles: Vec<RoleReadiness>,
    /// Installed plugin and provider count. Always present on the wire: `deserialize_with` makes a missing member a
    /// decode error even when `C` is an `Option` (serde would otherwise read the omission as `None`).
    #[serde(
        deserialize_with = "required_member",
        bound(deserialize = "C: Deserialize<'de>")
    )]
    pub installed_count: C,
    /// The development-mode projection.
    pub development: DevelopmentSummary,
    /// The node's operating profile. Additive: omitted when `None`, and absent in an older view decodes as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProfileSummary>,
    /// The node's HA claim, [`HA_NONE`] on a single card. Additive: omitted when `None`, and absent in an older view
    /// decodes as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha: Option<String>,
}

/// Decodes a member as `C` itself; used through `deserialize_with` only so that serde refuses the member's absence.
fn required_member<'de, D, C>(d: D) -> Result<C, D::Error>
where
    D: serde::Deserializer<'de>,
    C: Deserialize<'de>,
{
    C::deserialize(d)
}

impl<C> Readiness<C> {
    /// This answer with its `installed_count` member replaced by `installed_count`, of count type `D`: the resume
    /// route's nullable count is built from the same answer `GET /v1/readiness` gives.
    #[must_use]
    pub fn with_count<D>(self, installed_count: D) -> Readiness<D> {
        let Self {
            authority_scope,
            node_id,
            as_of,
            management,
            data,
            roles,
            installed_count: _,
            development,
            profile,
            ha,
        } = self;
        Readiness {
            authority_scope,
            node_id,
            as_of,
            management,
            data,
            roles,
            installed_count,
            development,
            profile,
            ha,
        }
    }
}

impl Readiness {
    /// The empty, zero-plugin host's answer (§3.11; ADMIN §1.1 L42): management ready, data not ready and
    /// unconfigured, no role assigned, nothing installed.
    #[must_use]
    pub fn empty_host(
        node_id: String,
        as_of: Rfc3339Millis,
        listeners: Vec<String>,
        development: DevelopmentSummary,
    ) -> Self {
        Self {
            authority_scope: AuthorityScopeWire::Node,
            node_id,
            as_of,
            management: ManagementReadiness {
                ready: true,
                listeners,
                clock: None,
            },
            data: DataReadiness {
                ready: false,
                state: "unconfigured".to_owned(),
                reasons: vec!["no_storage_profile_installed".to_owned()],
                advisories: Vec::new(),
            },
            roles: crate::node::empty_host_roles(),
            installed_count: 0,
            development,
            profile: None,
            ha: None,
        }
    }

    /// This answer with `installed_count` set to `n`, the count the serving host read from its own installation
    /// state (§3.11 "installed count", ADMIN §1.1 L26). This crate does no I/O: the caller supplies the number.
    #[must_use]
    pub fn with_installed_count(mut self, n: u32) -> Self {
        self.installed_count = n;
        self
    }
}

/// One component of [`SystemHealth`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthComponent {
    /// A service name (`nv-stx-agent`) or a role (`lb`, `storage`, `kms`).
    pub name: String,
    /// `service` or `role`.
    pub kind: String,
    /// `pass` or `fail`; a role not assigned to this node is `not_assigned`.
    pub status: String,
}

/// One dependency of [`SystemHealth`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthDependency {
    /// `cluster`.
    pub name: String,
    /// `not_associated` while the node has no cluster association (DEV-0).
    pub status: String,
}

/// `GET /v1/system/health` (SEAM-17 §3.11 health inventory at node authority; S1.6 S6-R10 trimmed v1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemHealth {
    /// `node`.
    pub authority_scope: AuthorityScopeWire,
    /// The node ID text.
    pub node_id: String,
    /// When the answer was computed.
    pub as_of: Rfc3339Millis,
    /// `pass` when every service component passes, else `fail`.
    pub status: String,
    /// The installed services, then the roles.
    pub components: Vec<HealthComponent>,
    /// The external dependencies.
    pub dependencies: Vec<HealthDependency>,
}

impl SystemHealth {
    /// The health of a node with these `services` and `roles` (S6-R10): an installed service is a component that
    /// passes when `running`; a role is a component, `not_assigned` unless assigned, then `pass` when ready. A service
    /// not installed and an unassigned role are no failure on an empty host (INV-MGT-02): the overall status is `pass`
    /// when every service component and every assigned role passes (XO ruling 8 Nov). The cluster dependency is `not_associated` (no CP-023 association in DEV-0).
    #[must_use]
    pub fn of(
        node_id: String,
        as_of: Rfc3339Millis,
        services: &[crate::node::NodeService],
        roles: &[RoleReadiness],
    ) -> Self {
        let pass_fail = |ok: bool| if ok { "pass" } else { "fail" }.to_owned();
        let mut components: Vec<HealthComponent> = services
            .iter()
            .filter(|s| s.state != "not_installed")
            .map(|s| HealthComponent {
                name: s.service.clone(),
                kind: "service".to_owned(),
                status: pass_fail(s.state == "running"),
            })
            .collect();
        components.extend(roles.iter().map(|r| HealthComponent {
            name: r.role.clone(),
            kind: "role".to_owned(),
            status: if r.assigned {
                pass_fail(r.ready)
            } else {
                "not_assigned".to_owned()
            },
        }));
        // XO ruling 8 Nov: the worst over the service components and the ASSIGNED roles; not_assigned is ignored
        let status = pass_fail(
            components
                .iter()
                .filter(|c| c.status != "not_assigned")
                .all(|c| c.status == "pass"),
        );
        Self {
            authority_scope: AuthorityScopeWire::Node,
            node_id,
            as_of,
            status,
            components,
            dependencies: vec![HealthDependency {
                name: "cluster".to_owned(),
                status: "not_associated".to_owned(),
            }],
        }
    }

    /// The zero-plugin host's health, from the same role and service lists the node routes report.
    #[must_use]
    pub fn empty_host(node_id: String, as_of: Rfc3339Millis) -> Self {
        Self::of(
            node_id,
            as_of,
            &crate::node::empty_host_services(),
            &crate::node::empty_host_roles(),
        )
    }
}

/// Why a compiled input does not parse (a build defect; the route answers `ERR_INTERNAL`, never an empty list).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryError;

impl std::fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a discovery input or feature status is malformed or inconsistent")
    }
}

impl std::error::Error for DiscoveryError {}

/// The features of `manifest` (a coverage-manifest JSON text) on a host with `host`'s facts (module doc): every
/// feature with an operation in `routes` or an `owner.provider` role, with the state the rows give it, unless a cause
/// makes it `unavailable` (S4-R2..R5).
///
/// # Errors
/// [`DiscoveryError`] when the manifest is not JSON with a `features` array, or an `owner.provider` is not a
/// [`ProviderRole`].
pub fn features_of(
    manifest: &str,
    routes: &[crate::route::RouteSpec],
    host: &HostFacts,
) -> Result<Vec<FeatureStatus>, DiscoveryError> {
    let m: Value = serde_json::from_str(manifest).map_err(|_| DiscoveryError)?;
    let feats = m
        .get("features")
        .and_then(Value::as_array)
        .ok_or(DiscoveryError)?;
    let mut out = Vec::new();
    for f in feats {
        let id = f
            .get("feature_id")
            .and_then(Value::as_str)
            .ok_or(DiscoveryError)?;
        let ops: BTreeSet<&str> = f
            .get("operations")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        // S4-R2: the owner's provider role, from the manifest's `owner.provider`; an unknown role is a build defect
        let role = match f.get("owner").and_then(|o| o.get("provider")) {
            None | Some(Value::Null) => None,
            Some(p) => Some(
                serde_json::from_value::<ProviderRole>(p.clone()).map_err(|_| DiscoveryError)?,
            ),
        };
        let rows: Vec<_> = routes
            .iter()
            .filter(|r| ops.contains(r.operation.0))
            .collect();
        // SEAM-17 INV-MGT-04: a feature with a provider role is a known function; it is listed, never omitted
        if rows.is_empty() && role.is_none() {
            continue;
        }
        // SEAM-17 INV-MGT-34: a ProductDispatch row is not served until the agent's dispatch exists (KMS 2e (ii-a2): it
        // answers ERR_FEATURE_PLANNED), so like a Reserved row it never makes its feature implemented
        let served: Vec<_> = rows
            .iter()
            .filter(|r| {
                !matches!(
                    r.class,
                    RouteClass::Reserved { .. } | RouteClass::ProductDispatch { .. }
                )
            })
            .collect();
        // S4-R5: the code is the first cause; `missing` lists every cause, roles first, then dependencies
        let mut code = None;
        let mut missing = Vec::new();
        if let Some(r) = role {
            if !host.installed_roles.contains(&r) {
                code = Some(UnavailableCode::FeatureNotInstalled);
                missing.push(MissingDependency::ProviderRole(r));
            } else if host.unavailable_roles.contains(&r) {
                code = Some(UnavailableCode::ProviderUnavailable);
                missing.push(MissingDependency::ProviderRole(r));
            }
        }
        let deps: BTreeSet<HostDependency> = served
            .iter()
            .filter_map(|r| row_dependency(r.operation.0))
            .filter(|d| host.unavailable_dependencies.contains(d))
            .collect();
        if !deps.is_empty() {
            if code.is_none() {
                code = Some(UnavailableCode::DependencyUnavailable);
            }
            missing.extend(deps.into_iter().map(MissingDependency::Dependency));
        }
        let state = if code.is_some() {
            FeatureState::Unavailable
        } else if served.is_empty() {
            FeatureState::Planned
        } else {
            FeatureState::ImplementedUnqualified
        };
        let status = FeatureStatus {
            feature_id: id.to_owned(),
            state,
            stage: f
                .get("stage")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            code,
            missing,
        };
        // S4-R1: the producer checks the rule its consumers decode with
        status.check()?;
        out.push(status);
    }
    Ok(out)
}

/// The compiled manifest's features against [`ROUTES`] on a host with `host`'s facts.
///
/// # Errors
/// [`DiscoveryError`] when the compiled manifest does not parse.
pub fn features(host: &HostFacts) -> Result<Vec<FeatureStatus>, DiscoveryError> {
    features_of(COVERAGE_MANIFEST, ROUTES, host)
}

/// `GET /v1/capabilities` at node authority for `node_id` (its SEAM-02 text) on a host with `host`'s facts.
///
/// # Errors
/// [`DiscoveryError`] when the compiled manifest does not parse.
pub fn node_capabilities(
    node_id: String,
    host: &HostFacts,
) -> Result<Capabilities, DiscoveryError> {
    Ok(Capabilities {
        authority_scope: AuthorityScopeWire::Node,
        authority_id: node_id,
        api_versions: vec!["v1".to_owned()],
        registry_version: crate::route::REGISTRY_VERSION,
        features: features(host)?,
    })
}

/// `document` (an OpenAPI JSON text) without the operations whose `x-nv-stx-route-class` is `Reserved`, that carry
/// an `x-nv-stx-stage`, or whose `x-nv-stx-feature` is in `planned`; a path left with no operation is dropped.
///
/// # Errors
/// [`DiscoveryError`] when the document is not JSON with a `paths` object.
pub fn served_document_of(
    document: &str,
    planned: &BTreeSet<String>,
) -> Result<Value, DiscoveryError> {
    const METHODS: [&str; 7] = ["get", "put", "post", "delete", "patch", "head", "options"];
    let mut doc: Value = serde_json::from_str(document).map_err(|_| DiscoveryError)?;
    let paths = doc
        .get_mut("paths")
        .and_then(Value::as_object_mut)
        .ok_or(DiscoveryError)?;
    for item in paths.values_mut() {
        let Some(item) = item.as_object_mut() else {
            return Err(DiscoveryError);
        };
        item.retain(|k, op| {
            if !METHODS.contains(&k.as_str()) {
                return true;
            }
            // a ProductDispatch operation is planned on this host until the agent's dispatch exists (INV-MGT-34)
            let reserved = matches!(
                op.get("x-nv-stx-route-class").and_then(Value::as_str),
                Some("Reserved" | "ProductDispatch")
            ) || op.get("x-nv-stx-stage").is_some();
            let feature_planned = op
                .get("x-nv-stx-feature")
                .and_then(Value::as_str)
                .is_some_and(|f| planned.contains(f));
            !(reserved || feature_planned)
        });
    }
    paths.retain(|_, item| {
        item.as_object()
            .is_some_and(|o| o.keys().any(|k| METHODS.contains(&k.as_str())))
    });
    Ok(doc)
}

/// `GET /v1/openapi.json`: the committed document filtered to the non-planned operations. Planned comes from the rows
/// alone ([`HostFacts::complete`]): an `unavailable` feature's served operations stay in the document (S4-R6).
///
/// # Errors
/// [`DiscoveryError`] when a compiled input does not parse.
pub fn served_document() -> Result<Value, DiscoveryError> {
    let planned = features(&HostFacts::complete())?
        .into_iter()
        .filter(|f| f.state == FeatureState::Planned)
        .map(|f| f.feature_id)
        .collect();
    served_document_of(OPENAPI_DOCUMENT, &planned)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11
    use super::*;

    /// A status with no cause.
    fn plain(id: &str, state: FeatureState, stage: &str) -> FeatureStatus {
        FeatureStatus {
            feature_id: id.to_owned(),
            state,
            stage: stage.to_owned(),
            code: None,
            missing: Vec::new(),
        }
    }

    /// An `unavailable` status.
    fn unavailable(
        id: &str,
        stage: &str,
        code: UnavailableCode,
        missing: Vec<MissingDependency>,
    ) -> FeatureStatus {
        FeatureStatus {
            feature_id: id.to_owned(),
            state: FeatureState::Unavailable,
            stage: stage.to_owned(),
            code: Some(code),
            missing,
        }
    }

    #[test]
    fn features_follow_the_rows() {
        let f = features(&HostFacts::default()).unwrap();
        let state = |id: &str| f.iter().find(|x| x.feature_id == id).map(|x| x.state);
        assert_eq!(state("API-B24"), Some(FeatureState::ImplementedUnqualified));
        // WP-D1-03 T6a: the plan, view and start rows are served (the list stays Reserved)
        assert_eq!(state("API-B28"), Some(FeatureState::ImplementedUnqualified));
        // S6-R7: API-B01's node view row is served
        assert_eq!(state("API-B01"), Some(FeatureState::ImplementedUnqualified));
        // a manifest feature with no registry row and no provider role is not reported
        assert_eq!(state("API-B02"), None);
        // every row's feature is reported
        for r in ROUTES {
            assert!(f.iter().any(|x| x.feature_id == r.feature), "{}", r.feature);
        }
        let m = r#"{"features":[{"feature_id":"F","stage":"M1","operations":["system.upgrades.list"]},
            {"feature_id":"G","stage":"M0","operations":["system.upgrades.list","me.get"]}]}"#;
        assert_eq!(
            features_of(m, ROUTES, &HostFacts::default()).unwrap(),
            vec![
                plain("F", FeatureState::Planned, "M1"),
                plain("G", FeatureState::ImplementedUnqualified, "M0"),
            ]
        );
        assert_eq!(
            features_of("[]", ROUTES, &HostFacts::default()),
            Err(DiscoveryError)
        );
    }

    /// S4-R2..R5 from a small manifest and the compiled rows: each state, and two causes at once.
    #[test]
    fn each_feature_state_from_a_manifest_and_the_rows() {
        use MissingDependency::{Dependency, ProviderRole as Role};
        use UnavailableCode::{DependencyUnavailable, FeatureNotInstalled, ProviderUnavailable};
        let pa = ProviderRole::ProductAdmin;
        let store = HostDependency::PackagesStore;
        let m = r#"{"features":[
            {"feature_id":"IU","stage":"M0","operations":["me.get"]},
            {"feature_id":"PL","stage":"M1","operations":["system.upgrades.list"]},
            {"feature_id":"NR","stage":"M1","operations":[],"owner":{"seam":"SEAM-17","provider":"product_admin"}},
            {"feature_id":"WR","stage":"M0","operations":["me.get"],"owner":{"seam":"SEAM-17","provider":"product_admin"}},
            {"feature_id":"DU","stage":"M0","operations":["system.trust.get","system.trust.update"],"owner":{"seam":"SEAM-17","provider":null}},
            {"feature_id":"TWO","stage":"M0","operations":["system.plugin_packages.uploads.create","system.trust.update"],"owner":{"seam":"SEAM-17","provider":"product_admin"}},
            {"feature_id":"NONE","stage":"M1","operations":[]}]}"#;
        // nothing installed, the packages store missing
        let bare = HostFacts {
            unavailable_dependencies: BTreeSet::from([store]),
            ..HostFacts::default()
        };
        assert_eq!(
            features_of(m, ROUTES, &bare).unwrap(),
            vec![
                plain("IU", FeatureState::ImplementedUnqualified, "M0"),
                plain("PL", FeatureState::Planned, "M1"),
                // not installed, with no rows: listed, never omitted
                unavailable("NR", "M1", FeatureNotInstalled, vec![Role(pa)]),
                // not installed, with a served row: unavailable overrides implemented-unqualified
                unavailable("WR", "M0", FeatureNotInstalled, vec![Role(pa)]),
                unavailable("DU", "M0", DependencyUnavailable, vec![Dependency(store)]),
                // two causes: the code is the first, `missing` lists roles first, then the dependency once
                unavailable(
                    "TWO",
                    "M0",
                    FeatureNotInstalled,
                    vec![Role(pa), Dependency(store)]
                ),
            ]
        );
        // installed but unavailable: provider_unavailable, ahead of the dependency
        let down = HostFacts {
            installed_roles: BTreeSet::from([pa]),
            unavailable_roles: BTreeSet::from([pa]),
            unavailable_dependencies: BTreeSet::from([store]),
        };
        let f = features_of(m, ROUTES, &down).unwrap();
        assert_eq!(
            f[2],
            unavailable("NR", "M1", ProviderUnavailable, vec![Role(pa)])
        );
        assert_eq!(
            f[5],
            unavailable(
                "TWO",
                "M0",
                ProviderUnavailable,
                vec![Role(pa), Dependency(store)]
            )
        );
        // installed and available, the store present: the rows alone decide (NR has no row: planned)
        let up = HostFacts {
            installed_roles: BTreeSet::from([pa]),
            ..HostFacts::default()
        };
        assert_eq!(
            features_of(m, ROUTES, &up).unwrap(),
            vec![
                plain("IU", FeatureState::ImplementedUnqualified, "M0"),
                plain("PL", FeatureState::Planned, "M1"),
                plain("NR", FeatureState::Planned, "M1"),
                plain("WR", FeatureState::ImplementedUnqualified, "M0"),
                plain("DU", FeatureState::ImplementedUnqualified, "M0"),
                plain("TWO", FeatureState::ImplementedUnqualified, "M0"),
            ]
        );
        // a dependency counts only through a served row: a Reserved row needs nothing
        let reserved = r#"{"features":[{"feature_id":"R","stage":"M1","operations":["system.upgrades.list"]}]}"#;
        assert_eq!(
            features_of(reserved, ROUTES, &bare).unwrap(),
            vec![plain("R", FeatureState::Planned, "M1")]
        );
    }

    /// S4-R2: an `owner.provider` that is not a §3.2 role is a build defect, never a silently dropped feature.
    #[test]
    fn an_unknown_owner_provider_is_a_discovery_error() {
        for p in [r#""cp-023""#, r#""ProductAdmin""#, "7", r#"{"role":"x"}"#] {
            let m = format!(
                r#"{{"features":[{{"feature_id":"X","stage":"M1","operations":[],"owner":{{"seam":"SEAM-17","provider":{p}}}}}]}}"#
            );
            assert_eq!(
                features_of(&m, ROUTES, &HostFacts::default()),
                Err(DiscoveryError),
                "{p}"
            );
        }
        // ALLOW: every §3.2 role parses, by its wire name
        for r in ProviderRole::ALL {
            let m = format!(
                r#"{{"features":[{{"feature_id":"X","stage":"M1","operations":[],"owner":{{"seam":"SEAM-17","provider":"{}"}}}}]}}"#,
                r.as_str()
            );
            assert_eq!(
                features_of(&m, ROUTES, &HostFacts::default()).unwrap()[0].missing,
                vec![MissingDependency::ProviderRole(r)]
            );
        }
    }

    /// S4-R2 on the compiled manifest: API-B04 (owner product_admin) is not installed on the zero-plugin host, and
    /// API-B29's store-backed rows (S4-R4) make it dependency_unavailable without the packages store.
    #[test]
    fn the_compiled_manifest_reports_api_b04_not_installed() {
        let f = features(&HostFacts::default()).unwrap();
        let b04 = f.iter().find(|x| x.feature_id == "API-B04").unwrap();
        assert_eq!(
            serde_json::to_string(b04).unwrap(),
            r#"{"feature_id":"API-B04","state":"unavailable","stage":"M1","code":"feature_not_installed","missing":[{"provider_role":"product_admin"}]}"#
        );
        let no_store = HostFacts {
            unavailable_dependencies: BTreeSet::from([HostDependency::PackagesStore]),
            ..HostFacts::default()
        };
        let f = features(&no_store).unwrap();
        let b29 = f.iter().find(|x| x.feature_id == "API-B29").unwrap();
        assert_eq!(b29.code, Some(UnavailableCode::DependencyUnavailable));
        // every row the table names exists in the registry (no stale entry)
        let named: Vec<_> = ROUTES
            .iter()
            .filter(|r| row_dependency(r.operation.0).is_some())
            .map(|r| r.operation.0)
            .collect();
        // 7: S1.7 PR-2 adds system.plugin_installations.create; 8 and 9: S2.2 task 5b its update and its view;
        // 10: 5c the staged-artifact removal; 11: 5d-a the installation removal; 12: the installation revoke; 13: the
        // installation list; 14: EX-D0-04 the staged-artifact inspection
        assert_eq!(named.len(), 14, "{named:?}");
        // the served document keeps an unavailable feature's operations (S4-R6)
        let doc = served_document().unwrap();
        assert_eq!(
            doc["paths"]["/v1/system/plugin-packages/uploads"]["post"]["operationId"],
            "system.plugin_packages.uploads.create"
        );
    }

    /// S4-R1 on the wire: the §3.11 example (with this trimmed body's `stage`) round-trips byte for byte; each
    /// inconsistent or unknown form is refused.
    #[test]
    fn the_feature_status_wire_form() {
        let line = r#"{"feature_id":"API-B04","state":"unavailable","stage":"M1","code":"feature_not_installed","missing":[{"provider_role":"product_admin"}]}"#;
        let s: FeatureStatus = serde_json::from_str(line).unwrap();
        assert_eq!(serde_json::to_string(&s).unwrap(), line);
        let dep = r#"{"feature_id":"API-B29","state":"unavailable","stage":"M0","code":"dependency_unavailable","missing":[{"dependency":"packages_store"}]}"#;
        let d: FeatureStatus = serde_json::from_str(dep).unwrap();
        assert_eq!(serde_json::to_string(&d).unwrap(), dep);
        // ALLOW: the other states carry neither member
        let iu = r#"{"feature_id":"API-B24","state":"implemented-unqualified","stage":"M0"}"#;
        let p: FeatureStatus = serde_json::from_str(iu).unwrap();
        assert_eq!(serde_json::to_string(&p).unwrap(), iu);
        // the wire texts are the as_str texts
        for c in [
            UnavailableCode::FeatureNotInstalled,
            UnavailableCode::ProviderUnavailable,
            UnavailableCode::DependencyUnavailable,
            UnavailableCode::AuthorityUnavailable,
        ] {
            assert_eq!(serde_json::to_value(c).unwrap(), c.as_str());
        }
        for r in ProviderRole::ALL {
            assert_eq!(serde_json::to_value(r).unwrap(), r.as_str());
        }
        assert_eq!(
            serde_json::to_value(HostDependency::PackagesStore).unwrap(),
            "packages_store"
        );
        assert_eq!(
            serde_json::to_value(FeatureState::Unavailable).unwrap(),
            FeatureState::Unavailable.as_str()
        );
        // DENY
        for bad in [
            // unavailable with no code
            r#"{"feature_id":"F","state":"unavailable","stage":"M1","missing":[{"provider_role":"product_admin"}]}"#,
            // unavailable with a code and an empty missing (absent or [])
            r#"{"feature_id":"F","state":"unavailable","stage":"M1","code":"feature_not_installed"}"#,
            r#"{"feature_id":"F","state":"unavailable","stage":"M1","code":"feature_not_installed","missing":[]}"#,
            // a code on implemented-unqualified
            r#"{"feature_id":"F","state":"implemented-unqualified","stage":"M0","code":"feature_not_installed"}"#,
            // missing on planned
            r#"{"feature_id":"F","state":"planned","stage":"M1","missing":[{"provider_role":"product_admin"}]}"#,
            // an unknown code
            r#"{"feature_id":"F","state":"unavailable","stage":"M1","code":"not_installed","missing":[{"provider_role":"product_admin"}]}"#,
            // an unknown provider_role
            r#"{"feature_id":"F","state":"unavailable","stage":"M1","code":"feature_not_installed","missing":[{"provider_role":"cp_023"}]}"#,
            // an unknown dependency
            r#"{"feature_id":"F","state":"unavailable","stage":"M1","code":"dependency_unavailable","missing":[{"dependency":"journal"}]}"#,
            // a missing entry with two keys
            r#"{"feature_id":"F","state":"unavailable","stage":"M1","code":"feature_not_installed","missing":[{"provider_role":"product_admin","dependency":"packages_store"}]}"#,
            // an unknown missing kind and an unknown member
            r#"{"feature_id":"F","state":"unavailable","stage":"M1","code":"feature_not_installed","missing":[{"role":"product_admin"}]}"#,
            r#"{"feature_id":"F","state":"planned","stage":"M1","source":"x"}"#,
        ] {
            assert!(serde_json::from_str::<FeatureStatus>(bad).is_err(), "{bad}");
            // the same refusal through a Value (the agent tests' and the CLI's path)
            let v: Value = serde_json::from_str(bad).unwrap();
            assert!(serde_json::from_value::<FeatureStatus>(v).is_err(), "{bad}");
        }
        // the producer's check refuses what decoding refuses
        let mut odd = p.clone();
        odd.code = Some(UnavailableCode::FeatureNotInstalled);
        assert_eq!(odd.check(), Err(DiscoveryError));
        assert_eq!(p.check(), Ok(()));
    }

    #[test]
    fn the_served_document_has_every_served_row_and_no_reserved_one() {
        let doc = served_document().unwrap();
        for r in ROUTES {
            let op = &doc["paths"][r.path_template][r.method.as_str().to_lowercase()];
            if matches!(r.class, RouteClass::Reserved { .. }) {
                assert!(op.is_null(), "{} is Reserved", r.operation.0);
            } else if matches!(r.class, RouteClass::ProductDispatch { .. }) {
                // KMS 2e (ii-a2): planned on this host until the agent's dispatch exists (INV-MGT-34)
                assert!(op.is_null(), "{} is ProductDispatch", r.operation.0);
            } else if matches!(r.class, RouteClass::LocalOnly | RouteClass::Recovery { .. }) {
                // served on agent.mgmt.local or agent.recovery.local only: the network document has no operation for
                // it (its path may still carry a network row of another method, as the console-binding item's GET
                // beside its local DELETE)
                assert!(op.is_null(), "{} is LocalOnly or Recovery", r.operation.0);
                if r.path_template.starts_with("/local/") {
                    // a `/local/` path never appears in the network document at all
                    assert!(
                        doc["paths"].get(r.path_template).is_none(),
                        "{}",
                        r.operation.0
                    );
                }
            } else {
                assert_eq!(op["operationId"], r.operation.0);
            }
        }
        let paths = doc["paths"].as_object().unwrap();
        assert!(
            paths.keys().all(|p| p.starts_with("/v1/")),
            "{:?}",
            paths.keys()
        );
        // a Reserved operation is dropped from its path (WP-D1-03 T6a: the list's path keeps only the served plan)
        assert!(doc["paths"]["/v1/system/upgrades"].get("get").is_none());
        assert_eq!(
            doc["paths"]["/v1/system/upgrades"]["post"]["operationId"],
            "system.upgrades.create"
        );
        assert_eq!(
            doc["paths"]["/v1/operations"]["get"]["operationId"],
            "operations.list"
        );
        // the first ProductDispatch row's path is gone with it, and the row never makes its feature implemented: API-B14
        // with only its ProductDispatch row is planned; its served row (the KMS relay, #2233) makes it
        // implemented-unqualified
        assert!(
            doc["paths"]
                .get("/v1/namespaces/{namespace_id}/security-profile")
                .is_none()
        );
        let b14 = |routes: &[crate::route::RouteSpec]| {
            features_of(COVERAGE_MANIFEST, routes, &HostFacts::complete())
                .unwrap()
                .into_iter()
                .find(|f| f.feature_id == "API-B14")
                .expect("API-B14 has a registry row, so it is reported")
                .state
        };
        let without_served_b14: Vec<_> = ROUTES
            .iter()
            .filter(|r| {
                r.feature != "API-B14" || matches!(r.class, RouteClass::ProductDispatch { .. })
            })
            .copied()
            .collect();
        assert!(without_served_b14.iter().any(|r| r.feature == "API-B14"));
        assert_eq!(b14(&without_served_b14), FeatureState::Planned);
        assert_eq!(b14(ROUTES), FeatureState::ImplementedUnqualified);
        assert_eq!(doc["openapi"], "3.1.0");
    }

    #[test]
    fn a_planned_feature_is_filtered_by_feature_too() {
        let d = r#"{"paths":{"/a":{"get":{"x-nv-stx-feature":"P"},"post":{"x-nv-stx-feature":"Q"}},
            "/b":{"parameters":[],"get":{"x-nv-stx-feature":"P"}}}}"#;
        let planned = BTreeSet::from(["P".to_owned()]);
        let v = served_document_of(d, &planned).unwrap();
        assert!(v["paths"]["/a"].get("get").is_none());
        assert!(v["paths"]["/a"].get("post").is_some());
        assert!(v["paths"].get("/b").is_none(), "only parameters left");
    }

    #[test]
    fn the_empty_host_readiness_body() {
        let r = Readiness::empty_host(
            "nd_x".to_owned(),
            Rfc3339Millis::from_unix_millis(0).unwrap(),
            vec!["agent.mgmt".to_owned()],
            DevelopmentSummary {
                mode: "production".to_owned(),
                development_epoch: "1".to_owned(),
            },
        );
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["authority_scope"], "node");
        assert_eq!(v["management"]["ready"], true);
        assert_eq!(v["data"]["ready"], false);
        assert_eq!(v["data"]["state"], "unconfigured");
        assert_eq!(v["roles"].as_array().unwrap().len(), 3);
        assert_eq!(v["as_of"], "1970-01-01T00:00:00.000Z");
        // S6-R11: readiness's role list is the node routes' one source
        assert_eq!(r.roles, crate::node::empty_host_roles());
        assert_eq!(v["installed_count"], 0);
        let counted = r.clone().with_installed_count(1);
        assert_eq!(
            serde_json::to_value(&counted).unwrap()["installed_count"],
            1
        );
        assert_eq!(serde_json::from_value::<Readiness>(v).unwrap(), r);
    }

    /// WP-D3-17 L2b, the SEAM-19 key owner's condition (a): an advisory is never a reason. ALLOW: a ready data section
    /// with a stale revocation feed stays `ready: true` with `reasons` empty, and `advisories` names
    /// `revocation_feed_stale` (once, however often it is advised); the body round-trips. PRESERVE (additive): with no
    /// advisory the member is omitted, and a body without it decodes as empty. DENY: an advisory outside the closed set
    /// does not decode.
    #[test]
    fn l2b_a_stale_feed_is_an_advisory_never_a_reason() {
        use nv_stx_config::readiness::AdvisoryCode;
        let mut d = DataReadiness {
            ready: true,
            state: "ready".to_owned(),
            reasons: Vec::new(),
            advisories: Vec::new(),
        };
        // PRESERVE: omitted when empty, absent decodes as empty
        let quiet = serde_json::to_value(&d).unwrap();
        assert!(quiet.get("advisories").is_none(), "{quiet}");
        assert_eq!(serde_json::from_value::<DataReadiness>(quiet).unwrap(), d);
        // ALLOW
        d.advise(AdvisoryCode::RevocationFeedStale);
        d.advise(AdvisoryCode::RevocationFeedStale);
        assert!(d.ready);
        assert!(d.reasons.is_empty());
        assert_eq!(d.advisories, vec![AdvisoryCode::RevocationFeedStale]);
        let v = serde_json::to_value(&d).unwrap();
        assert_eq!(v["ready"], true);
        assert_eq!(v["reasons"], serde_json::json!([]));
        assert_eq!(
            v["advisories"],
            serde_json::json!(["revocation_feed_stale"])
        );
        assert_eq!(
            serde_json::from_value::<DataReadiness>(v.clone()).unwrap(),
            d
        );
        // DENY: the set is closed
        let mut unknown = v;
        unknown["advisories"] = serde_json::json!(["revocation_feed_gone"]);
        assert!(serde_json::from_value::<DataReadiness>(unknown).is_err());
    }

    /// The resume route's readiness (`ResumeReadiness`, owner ruling 13 November 2026): an unknown count is JSON
    /// `null` with the key present, a known one a number, and both round-trip. DENY: a body without the member is
    /// refused for the nullable form as for the `u32` one, and `null` is refused by the `u32` form.
    #[test]
    fn the_resume_readiness_count_is_nullable_and_required() {
        use crate::recovery::ResumeReadiness;
        let r = Readiness::empty_host(
            "nd_x".to_owned(),
            Rfc3339Millis::from_unix_millis(0).unwrap(),
            vec!["agent.mgmt".to_owned()],
            DevelopmentSummary {
                mode: "production".to_owned(),
                development_epoch: "1".to_owned(),
            },
        );
        let unknown: ResumeReadiness = r.clone().with_installed_count(3).with_count(None);
        let v = serde_json::to_value(&unknown).unwrap();
        assert_eq!(v.get("installed_count"), Some(&Value::Null));
        assert_eq!(v["node_id"], "nd_x");
        assert_eq!(
            serde_json::from_value::<ResumeReadiness>(v.clone()).unwrap(),
            unknown
        );
        let known: ResumeReadiness = r.clone().with_count(Some(2));
        let k = serde_json::to_value(&known).unwrap();
        assert_eq!(k["installed_count"], 2);
        assert_eq!(serde_json::from_value::<ResumeReadiness>(k).unwrap(), known);
        // DENY: the member is required in both forms, and only the resume form takes null
        let mut missing = v.clone();
        missing.as_object_mut().unwrap().remove("installed_count");
        assert!(serde_json::from_value::<ResumeReadiness>(missing.clone()).is_err());
        assert!(serde_json::from_value::<Readiness>(missing).is_err());
        assert!(serde_json::from_value::<Readiness>(v).is_err());
        // the u32 form is unchanged
        assert_eq!(serde_json::to_value(&r).unwrap()["installed_count"], 0);
    }

    /// A readiness body with every optional member present (an advisory in `data`).
    fn full_readiness() -> Readiness {
        let mut r = Readiness::empty_host(
            "nd_x".to_owned(),
            Rfc3339Millis::from_unix_millis(0).unwrap(),
            vec!["agent.mgmt".to_owned()],
            DevelopmentSummary {
                mode: "production".to_owned(),
                development_epoch: "1".to_owned(),
            },
        );
        r.data
            .advise(nv_stx_config::readiness::AdvisoryCode::RevocationFeedStale);
        let t = |ms| Rfc3339Millis::from_unix_millis(ms).unwrap();
        r.management.clock = Some(ClockReadiness {
            source: CLOCK_SOURCE_AGENT_OBSERVED.to_owned(),
            sync_state: SYNC_SUSPECT_BEHIND.to_owned(),
            observed_at: t(1_000),
            wall_high_water: Some(t(2_000)),
            last_discontinuity: Some(ClockDiscontinuity {
                at: t(1_000),
                delta_ms: -9_763_200_000,
            }),
            mgmt_leaf_not_after: t(3_000),
        });
        r.profile = Some(ProfileSummary::single_node_development());
        r.ha = Some(HA_NONE.to_owned());
        r
    }

    /// CT-MGT-41 (unit part): the single-card development profile's readiness lists every MVP §3 L232 limitation code
    /// under `profile.single_node_development` and reports `ha` as `none`. DENY: no HA word other than `none` and no
    /// limitation code is missing; the members round-trip.
    #[test]
    fn ct_mgt_41_single_card_profile_lists_limitations_and_no_ha() {
        let r = full_readiness();
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["profile"]["name"], "single_node_development");
        assert_eq!(
            v["profile"]["single_node_development"],
            serde_json::json!([
                "no_node_failure_tolerance",
                "no_independent_successor",
                "single_publisher",
                "no_production_durability",
                "direct_ingress_without_haproxy"
            ])
        );
        assert_eq!(v["ha"], "none");
        assert_eq!(serde_json::from_value::<Readiness>(v).unwrap(), r);
        // another profile carries an explicit null, never an empty list
        let other = ProfileSummary {
            name: "empty-host".to_owned(),
            single_node_development: None,
        };
        assert_eq!(
            serde_json::to_value(&other).unwrap(),
            serde_json::json!({"name": "empty-host", "single_node_development": null})
        );
    }

    /// Lenient decode: a view written before `profile` and `ha` existed still decodes, for the `u32` form and the
    /// resume form, with both `None`; and a `None` member is omitted on the wire, so such a view re-encodes unchanged.
    #[test]
    fn an_older_readiness_without_profile_and_ha_still_decodes() {
        use crate::recovery::ResumeReadiness;
        let mut v = serde_json::to_value(full_readiness()).unwrap();
        let o = v.as_object_mut().unwrap();
        o.remove("profile");
        o.remove("ha");
        let r = serde_json::from_value::<Readiness>(v.clone()).unwrap();
        assert_eq!((r.profile.as_ref(), r.ha.as_ref()), (None, None));
        assert_eq!(serde_json::to_value(&r).unwrap(), v);
        let resume = serde_json::from_value::<ResumeReadiness>(v).unwrap();
        assert_eq!((resume.profile, resume.ha), (None, None));
    }

    /// R40: `management.clock` is additive and advisory. PRESERVE: a host with no observation omits it, and a body
    /// without it decodes as `None`. ALLOW: a clock that reads behind (`suspect_behind`) leaves `management.ready`
    /// true; its signed `delta_ms` round-trips, and an unknown `sync_state` word still decodes (an open set).
    #[test]
    fn the_clock_member_is_optional_and_advisory() {
        let mut quiet = full_readiness();
        quiet.management.clock = None;
        let q = serde_json::to_value(&quiet).unwrap();
        assert!(q["management"].get("clock").is_none(), "{q}");
        assert_eq!(serde_json::from_value::<Readiness>(q).unwrap(), quiet);

        let r = full_readiness();
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["management"]["ready"], true);
        assert_eq!(v["management"]["clock"]["sync_state"], "suspect_behind");
        assert_eq!(v["management"]["clock"]["source"], "agent_observed");
        assert_eq!(
            v["management"]["clock"]["last_discontinuity"]["delta_ms"],
            -9_763_200_000_i64
        );
        assert_eq!(serde_json::from_value::<Readiness>(v.clone()).unwrap(), r);
        let mut later = v;
        later["management"]["clock"]["sync_state"] = serde_json::json!("synced");
        let d = serde_json::from_value::<Readiness>(later).unwrap();
        assert_eq!(d.management.clock.unwrap().sync_state, "synced");
    }

    /// SEAM-17 owner ruling R40 (18 November 2026): readiness is a response view, so a reader tolerates members it does
    /// not know. ALLOW: an extra member at every level (the body, `management`, `data`, `roles[]`, `development`)
    /// still decodes, to the same value, for the `u32` form and the resume form. PRESERVE: a required member is still
    /// required, and a closed value set (`advisories`) stays closed.
    #[test]
    fn readiness_tolerates_unknown_members_at_every_level() {
        use crate::recovery::ResumeReadiness;
        let r = full_readiness();
        let base = serde_json::to_value(&r).unwrap();
        for at in [
            None,
            Some("management"),
            Some("clock"),
            Some("data"),
            Some("development"),
            Some("profile"),
            Some("roles"),
        ] {
            let mut v = base.clone();
            let obj = match at {
                None => &mut v,
                Some("roles") => &mut v["roles"][0],
                Some("clock") => &mut v["management"]["clock"],
                Some(k) => &mut v[k],
            };
            obj.as_object_mut()
                .unwrap()
                .insert("added_later".to_owned(), serde_json::json!({"x": 1}));
            assert_ne!(v, base);
            assert_eq!(
                serde_json::from_value::<Readiness>(v.clone()).unwrap(),
                r,
                "{at:?}"
            );
            assert!(
                serde_json::from_value::<ResumeReadiness>(v).is_ok(),
                "{at:?}"
            );
        }
        // PRESERVE: tolerance is for unknown members only
        let mut missing = base.clone();
        missing["management"]
            .as_object_mut()
            .unwrap()
            .remove("ready");
        assert!(serde_json::from_value::<Readiness>(missing).is_err());
        let mut closed = base;
        closed["data"]["advisories"] = serde_json::json!(["revocation_feed_gone"]);
        assert!(serde_json::from_value::<Readiness>(closed).is_err());
    }

    /// R40: the members the server emits are pinned exactly at every level, and the body's in wire order.
    #[test]
    fn the_readiness_members_are_pinned_and_exact() {
        fn keys(v: &Value) -> BTreeSet<String> {
            v.as_object().unwrap().keys().cloned().collect()
        }
        fn set(want: &[&str]) -> BTreeSet<String> {
            want.iter().map(|w| (*w).to_owned()).collect()
        }
        let r = full_readiness();
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(keys(&v), set(&READINESS_MEMBERS));
        assert_eq!(keys(&v["management"]), set(&MANAGEMENT_MEMBERS));
        assert_eq!(keys(&v["data"]), set(&DATA_MEMBERS));
        assert_eq!(keys(&v["roles"][0]), set(&ROLE_MEMBERS));
        assert_eq!(keys(&v["development"]), set(&DEVELOPMENT_MEMBERS));
        assert_eq!(keys(&v["profile"]), set(&PROFILE_MEMBERS));
        assert_eq!(keys(&v["management"]["clock"]), set(&CLOCK_MEMBERS));
        assert_eq!(
            keys(&v["management"]["clock"]["last_discontinuity"]),
            set(&DISCONTINUITY_MEMBERS)
        );
        // wire order: the body's members are unique names in its serialised form
        let s = serde_json::to_string(&r).unwrap();
        let pos = |k: &str| s.find(&format!("\"{k}\":")).unwrap();
        assert!(
            READINESS_MEMBERS.windows(2).all(|w| pos(w[0]) < pos(w[1])),
            "{s}"
        );
    }

    /// S6-R10: the empty host passes (the agent service passes; the unassigned roles and the unassociated cluster are
    /// no failure), with the agent, then lb/storage/kms not_assigned, and the cluster not_associated. DENY: a service
    /// that is installed but not running fails the whole answer; an assigned role that is not ready is a failed
    /// component but, as a role, does not fail the answer.
    #[test]
    fn the_system_health_body() {
        let t = || Rfc3339Millis::from_unix_millis(0).unwrap();
        let h = SystemHealth::empty_host("nd_x".to_owned(), t());
        let v = serde_json::to_value(&h).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"authority_scope": "node", "node_id": "nd_x",
                "as_of": "1970-01-01T00:00:00.000Z", "status": "pass",
                "components": [
                    {"name": "nv-stx-agent", "kind": "service", "status": "pass"},
                    {"name": "lb", "kind": "role", "status": "not_assigned"},
                    {"name": "storage", "kind": "role", "status": "not_assigned"},
                    {"name": "kms", "kind": "role", "status": "not_assigned"}],
                "dependencies": [{"name": "cluster", "status": "not_associated"}]})
        );
        assert_eq!(serde_json::from_value::<SystemHealth>(v).unwrap(), h);

        let mut services = crate::node::empty_host_services();
        services[1].state = "failed".to_owned();
        let failed = SystemHealth::of("nd_x".to_owned(), t(), &services, &[]);
        assert_eq!(failed.status, "fail");
        assert_eq!(failed.components[1].status, "fail");
        let mut roles = crate::node::empty_host_roles();
        roles[0].assigned = true;
        let unready = SystemHealth::of(
            "nd_x".to_owned(),
            t(),
            &crate::node::empty_host_services(),
            &roles,
        );
        // DENY (XO ruling 8 Nov): an assigned role that is not ready makes the overall status fail
        assert_eq!(
            (
                unready.status.as_str(),
                unready.components[1].status.as_str()
            ),
            ("fail", "fail")
        );
        // ALLOW: an assigned ready role, and the unassigned ones, leave it pass
        roles[0].ready = true;
        let ready = SystemHealth::of(
            "nd_x".to_owned(),
            t(),
            &crate::node::empty_host_services(),
            &roles,
        );
        assert_eq!(ready.status, "pass");
    }
}
