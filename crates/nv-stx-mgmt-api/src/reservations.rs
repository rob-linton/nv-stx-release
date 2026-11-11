//! The node's package staging reservations (SEAM-17 §3.12 node routes, self only; SEAM-17 owner rulings G1-R1, G1-R2,
//! nv-stx3, 10 November 2026): `GET /v1/system/nodes/{node_id}/reservations`, view v1.
//!
//! A node-wide view: the enforced staging budget (the value the resource-policy view shows under
//! `enforced.staging_budget_bytes`), the bytes the open upload sessions reserve against it (the very sum the reserve
//! check enforces) and how many sessions that sum covers. No upload ID, principal or name is ever part of it.
//!
//! This is a RESPONSE view: it tolerates unknown members when read (XO ruling, 8 November 2026), so a newer agent's
//! additions never break an older `nv-stxctl`. The server-side tests pin the exact member sets instead.

use serde::{Deserialize, Serialize};

use crate::meta::AuthorityScopeWire;
use crate::node::NODES_PATH;

/// `GET /v1/system/nodes/{node_id}/reservations` (SEAM-17 §3.12).
#[must_use]
pub fn reservations_path(node_id: &str) -> String {
    format!("{NODES_PATH}/{node_id}/reservations")
}

/// The route's operation name.
pub const OPERATION: &str = "system.nodes.reservations.get";

/// The exact members of view v1, in their wire order.
pub const MEMBERS: [&str; 3] = ["node_id", "authority_scope", "staging"];
/// The exact members of `staging`, in their wire order.
pub const STAGING_MEMBERS: [&str; 3] = ["budget_bytes", "reserved_bytes", "sessions"];

/// `staging`: the package staging budget and what the open upload sessions reserve against it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagingReservationsView {
    /// The staging budget the agent enforces, in bytes, a decimal string, never `0`.
    pub budget_bytes: String,
    /// The sum of `total_size` over the sessions the reserve check counts, in bytes, a decimal string.
    pub reserved_bytes: String,
    /// How many sessions that sum covers.
    pub sessions: u32,
}

/// `GET /v1/system/nodes/{node_id}/reservations`: this node's staging reservations, node-wide.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeReservationsView {
    /// This node's ID text.
    pub node_id: String,
    /// Always `node`.
    pub authority_scope: AuthorityScopeWire,
    /// The staging reservations.
    pub staging: StagingReservationsView,
}

impl NodeReservationsView {
    /// The view v1 at node authority: `budget_bytes` and `reserved_bytes` as decimal strings.
    #[must_use]
    pub fn new(node_id: String, budget_bytes: u64, reserved_bytes: u64, sessions: u32) -> Self {
        Self {
            node_id,
            authority_scope: AuthorityScopeWire::Node,
            staging: StagingReservationsView {
                budget_bytes: budget_bytes.to_string(),
                reserved_bytes: reserved_bytes.to_string(),
                sessions,
            },
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const FULL: &str = r#"{"node_id":"nd_x","authority_scope":"node","staging":{"budget_bytes":"2147483648","reserved_bytes":"18446744073709551615","sessions":3}}"#;

    fn full() -> NodeReservationsView {
        NodeReservationsView::new("nd_x".to_owned(), 1 << 31, u64::MAX, 3)
    }

    #[test]
    fn the_reservations_view_round_trips_in_its_wire_form() {
        assert_eq!(serde_json::to_string(&full()).unwrap(), FULL);
        assert_eq!(
            serde_json::from_str::<NodeReservationsView>(FULL).unwrap(),
            full()
        );
        // a response view tolerates an unknown member at either level
        let extra = FULL
            .replacen(r#""node_id""#, r#""x":1,"node_id""#, 1)
            .replacen(r#""sessions""#, r#""y":[2],"sessions""#, 1);
        assert_ne!(extra, FULL);
        assert_eq!(
            serde_json::from_str::<NodeReservationsView>(&extra).unwrap(),
            full()
        );
    }

    #[test]
    fn the_reservations_words_and_members_are_pinned() {
        assert_eq!(
            reservations_path("nd_x"),
            "/v1/system/nodes/nd_x/reservations"
        );
        assert_eq!(OPERATION, "system.nodes.reservations.get");
        let v = serde_json::to_value(full()).unwrap();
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
        assert_eq!(keys(&v["staging"]), sorted(&STAGING_MEMBERS));
        // the wire order is the MEMBERS order
        let pos = |m: &str| FULL.find(&format!("\"{m}\":")).unwrap();
        assert!(MEMBERS.windows(2).all(|w| pos(w[0]) < pos(w[1])));
        assert!(STAGING_MEMBERS.windows(2).all(|w| pos(w[0]) < pos(w[1])));
        // no upload ID, principal or name: a node-wide view
        for word in ["upload", "principal", "name"] {
            assert!(!FULL.contains(word), "{word}");
        }
    }
}
