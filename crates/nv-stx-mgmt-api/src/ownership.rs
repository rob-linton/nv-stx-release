//! The node's platform resource-ownership view (SEAM-17 §3.12 node routes, §3.20; SEAM-26 §3.26):
//! `GET /v1/system/nodes/{node_id}/resource-ownership`, view v1.
//!
//! The agent converts the nv-stx-platform registry snapshot into these types (this crate never depends on
//! nv-stx-platform). Every u64 is a decimal string; `kind`, `state` and `rights` are closed wire words; the records
//! are sorted by (kind, resource) as byte strings and the owners by `owner_id` as a number. The 200 carries
//! `ETag: "<registry_generation>"`.

use serde::{Deserialize, Serialize};

use crate::node::NODES_PATH;

/// `GET /v1/system/nodes/{node_id}/resource-ownership` (SEAM-17 §3.12; SEAM-26 §3.26).
#[must_use]
pub fn resource_ownership_path(node_id: &str) -> String {
    format!("{NODES_PATH}/{node_id}/resource-ownership")
}

/// The record states' wire words (SEAM-26 §3.5), snake_case.
pub const STATE_WORDS: [&str; 6] = [
    "unassigned",
    "assigned",
    "disputed",
    "owner_unavailable",
    "releasing",
    "retired",
];

/// The delegated rights' wire words: one closed snake_case word, never parameterised.
pub const RIGHTS_WORDS: [&str; 3] = ["observe", "use", "own"];

/// The name of a well-known owner id: "nv-stx" for 1, "platform-os" for 2, otherwise none.
#[must_use]
pub const fn owner_name(owner_id: u64) -> Option<&'static str> {
    match owner_id {
        1 => Some("nv-stx"),
        2 => Some("platform-os"),
        _ => None,
    }
}

/// `GET /v1/system/nodes/{node_id}/resource-ownership`: the registry's records and the owners they name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeOwnershipView {
    /// This node's ID text.
    pub node_id: String,
    /// The registry generation (u64 decimal string); the 200's entity tag.
    pub registry_generation: String,
    /// Every distinct owner a record's owner or a delegation's delegate names, ascending by id; never id 0.
    pub owners: Vec<OwnerView>,
    /// The records, sorted by (kind, resource) as byte strings.
    pub records: Vec<OwnershipRecordView>,
}

/// One owner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerView {
    /// The owner id (u64 decimal string).
    pub owner_id: String,
    /// "nv-stx", "platform-os" or null ([`owner_name`]).
    pub name: Option<String>,
}

/// One resource's ownership record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipRecordView {
    /// The resource kind's name (`clock-servo`, `storage-controller`, `writable-disk`).
    pub kind: String,
    /// The resource within its kind (`system`, `nvme1n1`).
    pub resource: String,
    /// The record generation (u64 decimal string).
    pub generation: String,
    /// One of [`STATE_WORDS`].
    pub state: String,
    /// The owner id (u64 decimal string); "0" for no owner.
    pub owner_id: String,
    /// The record's delegations.
    pub delegations: Vec<DelegationView>,
}

/// One delegation of a record's owner to another owner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationView {
    /// The delegate's owner id (u64 decimal string).
    pub delegate_id: String,
    /// One of [`RIGHTS_WORDS`].
    pub rights: String,
    /// Whether the delegation counts.
    pub active: bool,
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const BASELINE: &str = r#"{"node_id":"nd_x","registry_generation":"1","owners":[{"owner_id":"1","name":"nv-stx"},{"owner_id":"2","name":"platform-os"}],"records":[{"kind":"clock-servo","resource":"system","generation":"1","state":"assigned","owner_id":"2","delegations":[{"delegate_id":"1","rights":"observe","active":true}]}]}"#;

    fn baseline() -> NodeOwnershipView {
        NodeOwnershipView {
            node_id: "nd_x".to_owned(),
            registry_generation: "1".to_owned(),
            owners: vec![
                OwnerView {
                    owner_id: "1".to_owned(),
                    name: Some("nv-stx".to_owned()),
                },
                OwnerView {
                    owner_id: "2".to_owned(),
                    name: Some("platform-os".to_owned()),
                },
            ],
            records: vec![OwnershipRecordView {
                kind: "clock-servo".to_owned(),
                resource: "system".to_owned(),
                generation: "1".to_owned(),
                state: "assigned".to_owned(),
                owner_id: "2".to_owned(),
                delegations: vec![DelegationView {
                    delegate_id: "1".to_owned(),
                    rights: "observe".to_owned(),
                    active: true,
                }],
            }],
        }
    }

    #[test]
    fn the_ownership_view_round_trips_in_its_wire_form() {
        assert_eq!(serde_json::to_string(&baseline()).unwrap(), BASELINE);
        assert_eq!(
            serde_json::from_str::<NodeOwnershipView>(BASELINE).unwrap(),
            baseline()
        );
        let unnamed = OwnerView {
            owner_id: "7".to_owned(),
            name: None,
        };
        assert_eq!(
            serde_json::to_string(&unnamed).unwrap(),
            r#"{"owner_id":"7","name":null}"#
        );
    }

    #[test]
    fn unknown_fields_are_refused_at_every_level() {
        for bad in [
            BASELINE.replacen(r#""node_id""#, r#""x":1,"node_id""#, 1),
            BASELINE.replacen(r#""owner_id":"1","#, r#""owner_id":"1","x":1,"#, 1),
            BASELINE.replacen(r#""kind""#, r#""x":1,"kind""#, 1),
            BASELINE.replacen(r#""delegate_id""#, r#""x":1,"delegate_id""#, 1),
        ] {
            assert_ne!(bad, BASELINE);
            assert!(
                serde_json::from_str::<NodeOwnershipView>(&bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_paths_and_owner_names_are_pinned() {
        assert_eq!(
            resource_ownership_path("nd_x"),
            "/v1/system/nodes/nd_x/resource-ownership"
        );
        assert_eq!(owner_name(0), None);
        assert_eq!(owner_name(1), Some("nv-stx"));
        assert_eq!(owner_name(2), Some("platform-os"));
        assert_eq!(owner_name(3), None);
    }
}
