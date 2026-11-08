//! The `device_desired_state` family of the console store (`0xC013`; WP-D3-29 desired state, nv-stx3's SEAM-23 rulings
//! D329d-R1..R8 of 8 November 2026): one record per registered device (SEAM-23 §3.15.2 `DeviceDesiredState`,
//! node-authority items only, OD-CON-10 (a)), upserted by `node_id`, JSON (serde, `deny_unknown_fields`).
//!
//! - The record holds the validated document (digests in their canonical `sha256:<64 hex>` text), the revision and
//!   the device's `binding_generation` at write time (R4). A record of an earlier binding generation reads as empty
//!   items, at its revision plus the generations since (`api::desired::effective_revision`), so a node's revisions
//!   only ever grow and a rebind moves the etag.
//! - Intent only: nothing here is a queued command (INV-CON-16); delivery and receipts are M1.

use serde::{Deserialize, Serialize};

use super::Enrollment;

/// An installation's desired state (§3.15.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum InstallState {
    Enabled,
    Disabled,
    Absent,
}

/// One desired installation. No `config` member in this slice (`ConfigDocRef` is not defined yet), so
/// `deny_unknown_fields` refuses one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Installation {
    /// `pk_…`.
    pub(crate) package_id: String,
    /// `sha256:<64 lowercase hex>`.
    pub(crate) artifact_digest: String,
    pub(crate) desired_state: InstallState,
}

/// The node configuration the device should hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodeConfigRef {
    /// `sha256:<64 lowercase hex>`.
    pub(crate) document_digest: String,
    /// A canonical decimal string, at least 1.
    pub(crate) revision: String,
}

/// One device's desired state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesiredState {
    /// `nd_…`.
    pub(crate) node_id: String,
    /// The device's `binding_generation` when this was written.
    pub(crate) binding_generation: u64,
    /// The revision `If-Match` takes (`"r<n>"`), 1 at the first write.
    pub(crate) revision: u64,
    /// The core artifact, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) core: Option<String>,
    /// Sorted and deduplicated.
    pub(crate) staged: Vec<String>,
    /// Sorted by `package_id`, which is unique.
    pub(crate) installations: Vec<Installation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) node_config: Option<NodeConfigRef>,
    /// Unix milliseconds (the console's system clock).
    pub(crate) updated_unix_ms: u64,
}

impl Enrollment {
    /// The desired-state record of `node_id`, whatever its binding generation.
    pub(crate) fn desired_state(&self, node_id: &str) -> Option<&DesiredState> {
        self.desired_states.iter().find(|s| s.node_id == node_id)
    }
}

/// Upserts `s` into `states` (by `node_id`).
pub(super) fn apply(states: &mut Vec<DesiredState>, s: DesiredState) {
    if let Some(slot) = states.iter_mut().find(|x| x.node_id == s.node_id) {
        *slot = s;
    } else {
        states.push(s);
    }
}
