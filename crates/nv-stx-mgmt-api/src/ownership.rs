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

/// The delegated rights' wire words: one closed snake_case word, never parameterised (`allocate` carries no quota).
pub const RIGHTS_WORDS: [&str; 4] = ["observe", "use", "allocate", "own"];

/// The name of a well-known owner id, from SEAM-26 §3.4's catalogue: "nv-stx" for 1, "operator-manual" for 2,
/// "platform-os" for 3, otherwise none.
#[must_use]
pub const fn owner_name(owner_id: u64) -> Option<&'static str> {
    match owner_id {
        1 => Some("nv-stx"),
        2 => Some("operator-manual"),
        3 => Some("platform-os"),
        _ => None,
    }
}

/// The exact v1 members of [`NodeOwnershipView`], in their wire order. A response view: a reader tolerates members it
/// does not know (XO ruling, 8 November 2026), so the view and its parts do not deny unknown fields; these lists pin
/// what v1 emits.
pub const MEMBERS: [&str; 4] = ["node_id", "registry_generation", "owners", "records"];
/// The exact members of an [`OwnerView`] (`owners[]`), in wire order.
pub const OWNER_MEMBERS: [&str; 2] = ["owner_id", "name"];
/// The exact members of an [`OwnershipRecordView`] (`records[]`), in wire order.
pub const RECORD_MEMBERS: [&str; 6] = [
    "kind",
    "resource",
    "generation",
    "state",
    "owner_id",
    "delegations",
];
/// The exact members of a [`DelegationView`] (`records[].delegations[]`), in wire order.
pub const DELEGATION_MEMBERS: [&str; 3] = ["delegate_id", "rights", "active"];

/// `GET /v1/system/nodes/{node_id}/resource-ownership`: the registry's records and the owners they name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
pub struct OwnerView {
    /// The owner id (u64 decimal string).
    pub owner_id: String,
    /// "nv-stx", "platform-os" or null ([`owner_name`]).
    pub name: Option<String>,
}

/// One resource's ownership record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnershipRecordView {
    /// The resource kind's name (`clock-servo`, `network-function`, `queue-allocation`, `storage-controller`,
    /// `writable-disk`).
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

    const BASELINE: &str = r#"{"node_id":"nd_x","registry_generation":"1","owners":[{"owner_id":"1","name":"nv-stx"},{"owner_id":"3","name":"platform-os"}],"records":[{"kind":"clock-servo","resource":"system","generation":"1","state":"assigned","owner_id":"3","delegations":[{"delegate_id":"1","rights":"observe","active":true}]}]}"#;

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
                    owner_id: "3".to_owned(),
                    name: Some("platform-os".to_owned()),
                },
            ],
            records: vec![OwnershipRecordView {
                kind: "clock-servo".to_owned(),
                resource: "system".to_owned(),
                generation: "1".to_owned(),
                state: "assigned".to_owned(),
                owner_id: "3".to_owned(),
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

    /// A response view tolerates unknown members (XO ruling, 8 November 2026): an extra member at each level still
    /// deserialises, to the same view. A missing member or a wrong type is still refused.
    #[test]
    fn extra_members_are_tolerated_at_every_level() {
        for extra in [
            BASELINE.replacen(r#""node_id""#, r#""x":1,"node_id""#, 1),
            BASELINE.replacen(r#""owner_id":"1","#, r#""owner_id":"1","x":1,"#, 1),
            BASELINE.replacen(r#""kind""#, r#""x":{"a":[1]},"kind""#, 1),
            BASELINE.replacen(r#""delegate_id""#, r#""x":1,"delegate_id""#, 1),
        ] {
            assert_ne!(extra, BASELINE);
            assert_eq!(
                serde_json::from_str::<NodeOwnershipView>(&extra).unwrap(),
                baseline(),
                "{extra}"
            );
        }
        for bad in [
            BASELINE.replacen(r#""registry_generation":"1","#, "", 1),
            BASELINE.replacen(r#""active":true"#, r#""active":"yes""#, 1),
        ] {
            assert_ne!(bad, BASELINE);
            assert!(
                serde_json::from_str::<NodeOwnershipView>(&bad).is_err(),
                "{bad}"
            );
        }
    }

    /// The member lists are pinned (a rename fails here) and are exactly what the view emits, at every level.
    #[test]
    fn the_ownership_members_are_pinned_and_exact() {
        assert_eq!(
            MEMBERS,
            ["node_id", "registry_generation", "owners", "records"]
        );
        let keys = |v: &serde_json::Value| {
            let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            k.sort_unstable();
            k
        };
        let sorted = |m: &[&str]| {
            let mut k: Vec<String> = m.iter().map(|s| (*s).to_owned()).collect();
            k.sort_unstable();
            k
        };
        let v = serde_json::to_value(baseline()).unwrap();
        assert_eq!(keys(&v), sorted(&MEMBERS));
        assert_eq!(keys(&v["owners"][0]), sorted(&OWNER_MEMBERS));
        assert_eq!(keys(&v["records"][0]), sorted(&RECORD_MEMBERS));
        assert_eq!(
            keys(&v["records"][0]["delegations"][0]),
            sorted(&DELEGATION_MEMBERS)
        );
    }

    #[test]
    fn the_paths_and_owner_names_are_pinned() {
        assert_eq!(
            resource_ownership_path("nd_x"),
            "/v1/system/nodes/nd_x/resource-ownership"
        );
        assert_eq!(owner_name(0), None);
        assert_eq!(owner_name(1), Some("nv-stx"));
        // the owner catalogue of SEAM-26 §3.4, the same as nv_stx_types::platform::OwnerId's
        assert_eq!(owner_name(2), Some("operator-manual"));
        assert_eq!(owner_name(3), Some("platform-os"));
        assert_eq!(owner_name(4), None);
    }
}
