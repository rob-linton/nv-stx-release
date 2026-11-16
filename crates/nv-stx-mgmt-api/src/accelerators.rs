//! The node's accelerator view (SEAM-17 §3.12 node routes, §3.20 node `/accelerators`; S4.13 slice 1, WP-D3-13 task 1;
//! the SEAM-17/19 owner's rulings R32 and R32a): `GET /v1/system/nodes/{node_id}/accelerators`, view v1.
//!
//! - **Source.** The agent asks nv-stx-storage over the SCC (`scc::query_capability_report`); storage answers from the
//!   SEAM-10 §3.12 report CP-015 made once at provider activation. Nothing is probed at request time.
//! - **Absent, never 0.** A definite "no report" answer (no CP-015 in the build, or no discovery source) is
//!   `state: "absent"` with `engines`, `counters` and `report` absent (`"absent"`, `"absent"`, `null`): no engine or
//!   counter is ever shown as a number it was not observed to be.
//! - **Observed.** `report` is the validated report (`scc::check_report_json`), `engines` one summary row per engine
//!   the report names. `counters` stay `"absent"` in this slice (the SEAM-09 transport report is reserved, not defined).
//! - **Ownership** (S4.13 slice 5b). `ownership` is `"absent"` with no report, else one [`DeviceOwnership`] row per
//!   device storage holds open under an ownership proof (`scc::DeviceClaim`, [`NodeAccelerators::with_claims`]); an
//!   unclaimed device has no row. A claim naming no device of the report is refused whole (503), never shown in part.
//! - **Unknown.** Storage unreachable, not offering `capability-report.v1`, no answer, or a malformed report is 503
//!   `ERR_DEPENDENCY_UNAVAILABLE`, never this view.
//! - **Display only.** No decision reads the view.
//!
//! This is a RESPONSE view: it tolerates unknown members when read, so a newer agent's additions never break an older
//! `nv-stxctl`; the server-side tests pin the exact member set instead.

use serde::{Deserialize, Serialize};

use crate::node::NODES_PATH;

/// `GET /v1/system/nodes/{node_id}/accelerators` (SEAM-17 §3.12).
#[must_use]
pub fn accelerators_path(node_id: &str) -> String {
    format!("{NODES_PATH}/{node_id}/accelerators")
}

/// The operation name of the route.
pub const OPERATION: &str = "system.nodes.accelerators.get";

/// The view's `schema`.
pub const SCHEMA: &str = "nv-stx.mgmt.node-accelerators/1";

/// The one word a facet the node did not observe carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Absent {
    /// `"absent"`: not observed, never 0.
    #[serde(rename = "absent")]
    Absent,
}

/// `state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcceleratorState {
    /// Storage holds a CP-015 report from activation.
    Observed,
    /// Storage answered definitely that it holds no report: no CP-015 in the build, or no discovery source.
    Absent,
}

/// One engine the report names: the device, the engine kind and its observed and effective states, as the report
/// words them (SEAM-10 §3.12).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineSummary {
    /// The device's name (`devices[].name`).
    pub device: String,
    /// The engine kind (`engines[].kind`), e.g. `doca_dma`.
    pub kind: String,
    /// What discovery observed (`engines[].observed`), e.g. `absent` or `present`.
    pub observed: String,
    /// The joined effective state (`engines[].effective.state`), e.g. `unsupported` or `usable`.
    pub effective: String,
}

/// `engines`: `"absent"`, or one row per engine of the report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Engines {
    /// The report's engines (possibly none: a report whose devices offer none).
    Observed(Vec<EngineSummary>),
    /// No report.
    Absent(Absent),
}

/// One device storage holds open under an ownership proof (S4.13 slice 5; SEAM-26 §3.8): who owns its function, and
/// the delegation and generations the open was checked under. u64s are decimal strings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceOwnership {
    /// The device's name (`devices[].name` of the report).
    pub device: String,
    /// The function the claim was checked on (`fn/<bdf>` or `sf/<bdf>/<sfnum>`).
    pub function: String,
    /// The function record's owner id (decimal string).
    pub owner_id: String,
    /// The owner's well-known name (`crate::ownership::owner_name`), or null.
    pub owner_name: Option<String>,
    /// The registry generation the claim was checked under (decimal string).
    pub registry_generation: String,
    /// The function record's generation at the check (decimal string).
    pub generation: String,
    /// The delegation's id.
    pub delegation_id: u32,
    /// The delegation's version.
    pub delegation_version: u32,
}

/// `ownership`: `"absent"` without a report, else one row per claimed device (an unclaimed device has none).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Ownership {
    /// The claimed devices (possibly none).
    Observed(Vec<DeviceOwnership>),
    /// No report.
    Absent(Absent),
}

/// The view (`NodeAccelerators`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NodeAccelerators {
    /// [`SCHEMA`].
    pub schema: String,
    /// This node's ID text.
    pub node_id: String,
    /// Whether storage holds a report.
    pub state: AcceleratorState,
    /// The report's engines, or `"absent"`.
    pub engines: Engines,
    /// Transfer and registration counters: `"absent"` in this slice.
    pub counters: Absent,
    /// The validated SEAM-10 §3.12 report, or `null`.
    pub report: Option<serde_json::Map<String, serde_json::Value>>,
    /// S4.13 slice 5: the devices storage holds open under an ownership proof, or `"absent"` without a report.
    pub ownership: Ownership,
}

impl NodeAccelerators {
    /// The view of a definite "no report" answer: every facet absent, no number anywhere.
    #[must_use]
    pub fn absent(node_id: String) -> Self {
        Self {
            schema: SCHEMA.to_owned(),
            node_id,
            state: AcceleratorState::Absent,
            engines: Engines::Absent(Absent::Absent),
            counters: Absent::Absent,
            report: None,
            ownership: Ownership::Absent(Absent::Absent),
        }
    }

    /// The view with storage's device `claims` (S4.13 slice 5); `None` when a claim names a device the report does not
    /// list, or the view has no report: an ownership is never shown without its device.
    #[must_use]
    pub fn with_claims(mut self, claims: &[crate::scc::DeviceClaim]) -> Option<Self> {
        use serde_json::Value;
        let names: Vec<&str> = self
            .report
            .as_ref()?
            .get("devices")?
            .as_array()?
            .iter()
            .filter_map(|d| d.get("name").and_then(Value::as_str))
            .collect();
        let mut rows = Vec::with_capacity(claims.len());
        for c in claims {
            if !names.contains(&c.device.as_str()) {
                return None;
            }
            rows.push(DeviceOwnership {
                device: c.device.clone(),
                function: c.function.clone(),
                owner_id: c.owner.to_string(),
                owner_name: crate::ownership::owner_name(u64::from(c.owner)).map(str::to_owned),
                registry_generation: c.registry_generation.to_string(),
                generation: c.generation.to_string(),
                delegation_id: c.delegation_id,
                delegation_version: c.delegation_version,
            });
        }
        self.ownership = Ownership::Observed(rows);
        Some(self)
    }

    /// The view of a report `scc::check_report_json` passed; `None` when a device or engine of it lacks a word the
    /// summary needs (`devices[].name`, `engines[].kind`, `engines[].observed`, `engines[].effective.state`), so a
    /// report the view cannot show completely is never shown in part.
    #[must_use]
    pub fn observed(
        node_id: String,
        report: serde_json::Map<String, serde_json::Value>,
    ) -> Option<Self> {
        use serde_json::Value;
        let mut engines = Vec::new();
        for d in report.get("devices")?.as_array()? {
            let device = d.get("name")?.as_str()?;
            for e in d.get("engines")?.as_array()? {
                engines.push(EngineSummary {
                    device: device.to_owned(),
                    kind: e.get("kind")?.as_str()?.to_owned(),
                    observed: e.get("observed")?.as_str()?.to_owned(),
                    effective: e
                        .get("effective")
                        .and_then(|x| x.get("state"))
                        .and_then(Value::as_str)?
                        .to_owned(),
                });
            }
        }
        Some(Self {
            schema: SCHEMA.to_owned(),
            node_id,
            state: AcceleratorState::Observed,
            engines: Engines::Observed(engines),
            counters: Absent::Absent,
            report: Some(report),
            ownership: Ownership::Observed(Vec::new()),
        })
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    /// The absent view's exact wire form: the words, no number, `report` null.
    #[test]
    fn the_absent_view_carries_no_number() {
        let v = serde_json::to_value(NodeAccelerators::absent("nd_x".to_owned())).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "schema": "nv-stx.mgmt.node-accelerators/1",
                "node_id": "nd_x",
                "state": "absent",
                "engines": "absent",
                "counters": "absent",
                "report": null,
                "ownership": "absent"
            })
        );
        let back: NodeAccelerators = serde_json::from_value(v).unwrap();
        assert_eq!(back, NodeAccelerators::absent("nd_x".to_owned()));
    }

    /// S4.13 slice 5: a claim on a device of the report is one ownership row (u64s as decimal strings, the owner's
    /// well-known name); an unclaimed device has no row; a claim on a device the report does not list, or any claim
    /// without a report, is no view at all.
    #[test]
    fn s413_claims_show_per_device_and_never_without_their_device() {
        let report = serde_json::json!({"devices": [
            {"name": "mlx5_0", "engines": []},
            {"name": "mlx5_1", "engines": []}
        ]});
        let map = report.as_object().unwrap().clone();
        let claim = crate::scc::DeviceClaim {
            device: "mlx5_0".to_owned(),
            function: "fn/0000:03:00.0".to_owned(),
            owner: 3,
            registry_generation: 7,
            generation: 2,
            delegation_id: 2,
            delegation_version: 1,
        };
        let v = NodeAccelerators::observed("nd_x".to_owned(), map.clone())
            .unwrap()
            .with_claims(std::slice::from_ref(&claim))
            .unwrap();
        let wire = serde_json::to_value(&v).unwrap();
        assert_eq!(
            wire["ownership"],
            serde_json::json!([{
                "device": "mlx5_0",
                "function": "fn/0000:03:00.0",
                "owner_id": "3",
                "owner_name": "platform-os",
                "registry_generation": "7",
                "generation": "2",
                "delegation_id": 2,
                "delegation_version": 1
            }])
        );
        let back: NodeAccelerators = serde_json::from_value(wire).unwrap();
        assert_eq!(back, v);
        // no claim: an empty list, never "absent" (the report exists)
        let none = NodeAccelerators::observed("nd_x".to_owned(), map.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(&none).unwrap()["ownership"],
            serde_json::json!([])
        );
        let mut stray = claim.clone();
        stray.device = "mlx5_9".to_owned();
        assert!(
            NodeAccelerators::observed("nd_x".to_owned(), map)
                .unwrap()
                .with_claims(&[stray])
                .is_none()
        );
        assert!(
            NodeAccelerators::absent("nd_x".to_owned())
                .with_claims(&[claim])
                .is_none()
        );
    }

    /// The observed view summarizes each engine; a device or engine without a needed word is no view at all.
    #[test]
    fn the_observed_view_summarizes_or_refuses() {
        let report = serde_json::json!({
            "devices": [{"name": "mlx5_0", "engines": [
                {"kind": "doca_dma", "observed": "absent", "effective": {"state": "unsupported"}},
                {"kind": "doca_ec", "observed": "present", "effective": {"state": "present_unqualified"}}
            ]}]
        });
        let map = report.as_object().unwrap().clone();
        let v = NodeAccelerators::observed("nd_x".to_owned(), map).unwrap();
        let Engines::Observed(rows) = &v.engines else {
            panic!("observed engines")
        };
        assert_eq!(rows.len(), 2);
        assert_eq!(
            (
                rows[0].kind.as_str(),
                rows[0].observed.as_str(),
                rows[0].effective.as_str()
            ),
            ("doca_dma", "absent", "unsupported")
        );
        let wire = serde_json::to_value(&v).unwrap();
        assert_eq!(wire["state"], "observed");
        assert_eq!(wire["counters"], "absent");
        let back: NodeAccelerators = serde_json::from_value(wire).unwrap();
        assert_eq!(back, v);
        let broken =
            serde_json::json!({"devices": [{"name": "mlx5_0", "engines": [{"kind": "doca_dma"}]}]});
        assert!(
            NodeAccelerators::observed("nd_x".to_owned(), broken.as_object().unwrap().clone())
                .is_none()
        );
    }
}
