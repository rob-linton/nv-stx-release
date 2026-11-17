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
        }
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
                "report": null
            })
        );
        let back: NodeAccelerators = serde_json::from_value(v).unwrap();
        assert_eq!(back, NodeAccelerators::absent("nd_x".to_owned()));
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
