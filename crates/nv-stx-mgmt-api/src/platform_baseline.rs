//! The node's platform baseline (SEAM-17 §3.12 node routes, self only; SEAM-26 §3.10, §3.26; S1.6 task 5, the SEAM-26
//! owner's ruling of 16 November 2026, "platform-baseline GET body, view v1"):
//! `GET /v1/system/nodes/{node_id}/platform-baseline`, view v1.
//!
//! In this view the baseline comes from one source only, the admitted resource preset's `budget.platform_baseline`
//! (SEAM-19 §3.8), held from startup: `source` is `preset`, and `preset_id` is the preset's `<name>@<revision>`. The
//! preset baseline has no revision and no entity tag. `declaration` (a SEAM-26 §3.10 operator declaration, a later
//! `PUT`) and `coexistence_report` (a later `measure`) are explicit JSON `null` in v1, never omitted. A measurement's
//! `evidence` is the reference the preset holds, never inline content. `memory_bytes` is a decimal string.
//!
//! This is a RESPONSE view: it tolerates unknown members when read (XO ruling, 8 November 2026), so a newer agent's
//! additions never break an older `nv-stxctl`. The tests pin the exact member sets instead.

use nv_stx_config::preset::{PlatformBaseline, ResourcePreset, cpu_list};
use serde::{Deserialize, Serialize};

use crate::node::NODES_PATH;

/// `GET /v1/system/nodes/{node_id}/platform-baseline` (SEAM-17 §3.12).
#[must_use]
pub fn platform_baseline_path(node_id: &str) -> String {
    format!("{NODES_PATH}/{node_id}/platform-baseline")
}

/// The route's operation name.
pub const OPERATION: &str = "system.nodes.platform_baseline.get";

/// `source` in view v1: the admitted resource preset.
pub const SOURCE_PRESET: &str = "preset";

/// The exact members of view v1, in their wire order.
pub const MEMBERS: [&str; 6] = [
    "node_id",
    "source",
    "preset_id",
    "declaration",
    "preset_baseline",
    "coexistence_report",
];
/// The members of `preset_baseline`, in their wire order (`reserved_cpus` and `measurement` are absent when the preset
/// has none).
pub const PRESET_BASELINE_MEMBERS: [&str; 4] =
    ["memory_bytes", "reserved_cpus", "services", "measurement"];
/// The exact members of `measurement`, in their wire order.
pub const MEASUREMENT_MEMBERS: [&str; 3] = ["cpu_millicores_idle", "method", "evidence"];

/// A recorded baseline measurement, as the preset holds it (SEAM-26 §3.10 `BaselineMeasurement`, the preset's parts).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineMeasurementView {
    /// Idle CPU of the baseline services, millicores.
    pub cpu_millicores_idle: u32,
    /// How it was measured.
    pub method: String,
    /// The reference to where the measurement is recorded (an ID or digest), never its content.
    pub evidence: String,
}

/// The admitted preset's `budget.platform_baseline` (SEAM-19 §3.8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetBaselineView {
    /// Memory the baseline services keep, bytes, a decimal string.
    pub memory_bytes: String,
    /// The CPUs nv-stx slices never pin to, as an `a-b,c` list; absent when the preset names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved_cpus: Option<String>,
    /// The baseline service names, in the preset's order.
    pub services: Vec<String>,
    /// The recorded measurement; absent when the preset has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurement: Option<BaselineMeasurementView>,
}

impl From<&PlatformBaseline> for PresetBaselineView {
    fn from(b: &PlatformBaseline) -> Self {
        Self {
            memory_bytes: b.memory_bytes.to_string(),
            reserved_cpus: b.reserved_cpus.as_ref().map(|c| cpu_list(c.cpus())),
            services: b.services.clone(),
            measurement: b.measurement.as_ref().map(|m| BaselineMeasurementView {
                cpu_millicores_idle: m.cpu_millicores_idle,
                method: m.method.clone(),
                evidence: m.evidence.clone(),
            }),
        }
    }
}

/// What the agent holds from startup for this route: the admitted preset's ID and its baseline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedPresetBaseline {
    /// The admitted preset's `<name>@<revision>`.
    pub preset_id: String,
    /// Its `budget.platform_baseline`.
    pub baseline: PresetBaselineView,
}

impl AdmittedPresetBaseline {
    /// The baseline of `preset`; `None` when the preset has no budget, so no `platform_baseline` (the route then
    /// answers 503, never an empty 200).
    #[must_use]
    pub fn from_preset(preset: &ResourcePreset) -> Option<Self> {
        let budget = preset.budget.as_ref()?;
        Some(Self {
            preset_id: preset.id.clone(),
            baseline: PresetBaselineView::from(&budget.platform_baseline),
        })
    }
}

/// `GET /v1/system/nodes/{node_id}/platform-baseline`: this node's platform baseline, view v1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePlatformBaselineView {
    /// This node's ID text.
    pub node_id: String,
    /// Where the baseline comes from: [`SOURCE_PRESET`] in v1.
    pub source: String,
    /// The admitted preset's `<name>@<revision>`.
    pub preset_id: String,
    /// An operator declaration (SEAM-26 §3.10); always `null` in v1, never omitted.
    pub declaration: Option<serde_json::Value>,
    /// The admitted preset's baseline.
    pub preset_baseline: PresetBaselineView,
    /// The last coexistence report (SEAM-26 §3.10); always `null` in v1, never omitted.
    pub coexistence_report: Option<serde_json::Value>,
}

impl NodePlatformBaselineView {
    /// The view of `held` for node `node_id`.
    #[must_use]
    pub fn from_preset(node_id: String, held: &AdmittedPresetBaseline) -> Self {
        Self {
            node_id,
            source: SOURCE_PRESET.to_owned(),
            preset_id: held.preset_id.clone(),
            declaration: None,
            preset_baseline: held.baseline.clone(),
            coexistence_report: None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use nv_stx_config::preset::BaselineMeasurement;

    use super::*;

    /// The checked-in preset fixture with a budget (SEAM-19 §3.8).
    const FIT: &str =
        include_str!("../../../schemas/config/fixtures/resource-preset/fit-bf3-8c@1.json");

    /// The view of `fit-bf3-8c@1` with a measurement added, written here as literal wire text.
    const FULL: &str = r#"{"node_id":"nd_x","source":"preset","preset_id":"fit-bf3-8c@1","declaration":null,"preset_baseline":{"memory_bytes":"4294967296","reserved_cpus":"0-1","services":["ovs-vswitchd","kubelet","doca-telemetry-service","dmsd"],"measurement":{"cpu_millicores_idle":350,"method":"pidstat-60s-idle","evidence":"sha256:00ff"}},"coexistence_report":null}"#;

    /// The same preset without reserved CPUs or a measurement: both members are absent.
    const BARE: &str = r#"{"node_id":"nd_x","source":"preset","preset_id":"fit-bf3-8c@1","declaration":null,"preset_baseline":{"memory_bytes":"4294967296","services":["ovs-vswitchd","kubelet","doca-telemetry-service","dmsd"]},"coexistence_report":null}"#;

    fn fit() -> ResourcePreset {
        ResourcePreset::from_json(FIT).unwrap()
    }

    fn measured() -> ResourcePreset {
        let mut p = fit();
        p.budget.as_mut().unwrap().platform_baseline.measurement = Some(BaselineMeasurement {
            cpu_millicores_idle: 350,
            method: "pidstat-60s-idle".into(),
            evidence: "sha256:00ff".into(),
        });
        p
    }

    #[test]
    fn the_platform_baseline_view_round_trips_in_its_wire_form() {
        let held = AdmittedPresetBaseline::from_preset(&measured()).unwrap();
        let v = NodePlatformBaselineView::from_preset("nd_x".into(), &held);
        assert_eq!(serde_json::to_string(&v).unwrap(), FULL);
        assert_eq!(
            serde_json::from_str::<NodePlatformBaselineView>(FULL).unwrap(),
            v
        );
        // the preset fields, each equal to the preset's own
        let b = &fit().budget.unwrap().platform_baseline;
        assert_eq!(v.preset_baseline.memory_bytes, b.memory_bytes.to_string());
        assert_eq!(v.preset_baseline.services, b.services);
        assert_eq!(
            v.preset_baseline.reserved_cpus.as_deref(),
            Some(cpu_list(b.reserved_cpus.as_ref().unwrap().cpus()).as_str())
        );
        // no reserved CPUs and no measurement: both members are absent, the two nulls stay
        let mut p = fit();
        p.budget.as_mut().unwrap().platform_baseline.reserved_cpus = None;
        let bare = NodePlatformBaselineView::from_preset(
            "nd_x".into(),
            &AdmittedPresetBaseline::from_preset(&p).unwrap(),
        );
        assert_eq!(serde_json::to_string(&bare).unwrap(), BARE);
        assert_eq!(
            serde_json::from_str::<NodePlatformBaselineView>(BARE).unwrap(),
            bare
        );
        // a response view tolerates an unknown member at every level
        let extra = FULL
            .replacen(r#""node_id""#, r#""x":1,"node_id""#, 1)
            .replacen(r#""memory_bytes""#, r#""y":[2],"memory_bytes""#, 1)
            .replacen(
                r#""cpu_millicores_idle""#,
                r#""z":{},"cpu_millicores_idle""#,
                1,
            );
        assert_ne!(extra, FULL);
        assert_eq!(
            serde_json::from_str::<NodePlatformBaselineView>(&extra).unwrap(),
            v
        );
    }

    #[test]
    fn a_preset_without_a_budget_has_no_baseline() {
        let mut p = fit();
        p.budget = None;
        assert_eq!(AdmittedPresetBaseline::from_preset(&p), None);
    }

    #[test]
    fn the_platform_baseline_words_and_members_are_pinned() {
        assert_eq!(
            platform_baseline_path("nd_x"),
            "/v1/system/nodes/nd_x/platform-baseline"
        );
        assert_eq!(OPERATION, "system.nodes.platform_baseline.get");
        assert_eq!(SOURCE_PRESET, "preset");
        let v: serde_json::Value = serde_json::from_str(FULL).unwrap();
        let keys = |v: &serde_json::Value| {
            let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            k.sort_unstable();
            k
        };
        let sorted = |m: &[&str]| {
            let mut m: Vec<String> = m.iter().map(|s| (*s).to_owned()).collect();
            m.sort_unstable();
            m
        };
        assert_eq!(keys(&v), sorted(&MEMBERS));
        assert_eq!(
            keys(&v["preset_baseline"]),
            sorted(&PRESET_BASELINE_MEMBERS)
        );
        assert_eq!(
            keys(&v["preset_baseline"]["measurement"]),
            sorted(&MEASUREMENT_MEMBERS)
        );
        // declaration and coexistence_report are present and null, never omitted
        assert!(v["declaration"].is_null() && v.get("declaration").is_some());
        assert!(v["coexistence_report"].is_null() && v.get("coexistence_report").is_some());
        // the wire order is the MEMBERS order
        let pos = |m: &str| FULL.find(&format!("\"{m}\":")).unwrap();
        assert!(MEMBERS.windows(2).all(|w| pos(w[0]) < pos(w[1])));
        assert!(
            PRESET_BASELINE_MEMBERS
                .windows(2)
                .all(|w| pos(w[0]) < pos(w[1]))
        );
        assert!(
            MEASUREMENT_MEMBERS
                .windows(2)
                .all(|w| pos(w[0]) < pos(w[1]))
        );
        // the preset baseline carries no revision or entity tag
        for word in ["revision", "etag", "generation"] {
            assert!(!FULL.contains(word), "{word}");
        }
    }
}
