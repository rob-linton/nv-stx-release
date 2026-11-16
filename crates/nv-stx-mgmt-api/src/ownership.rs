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
pub struct DelegationView {
    /// The delegate's owner id (u64 decimal string).
    pub delegate_id: String,
    /// One of [`RIGHTS_WORDS`].
    pub rights: String,
    /// Whether the delegation counts.
    pub active: bool,
}

/// The operation of `PATCH /v1/system/nodes/{node_id}/resource-ownership` (S4.13 slice 5).
pub const UPDATE_OPERATION: &str = "system.nodes.resource_ownership.update";

/// The change words the PATCH serves in this slice.
pub const CHANGE_WORDS: [&str; 2] = ["assign", "delegate"];
/// The SEAM-26 §3.26 change words that are planned: each is refused `unsupported_feature`, never a silent success.
pub const PLANNED_CHANGE_WORDS: [&str; 4] = ["release", "transfer", "revoke", "resolve"];

/// One change of the PATCH's JSON body (S4.13 slice 5): one change per request. A REQUEST body: unknown members are
/// refused.
///
/// - `{"change":"assign","kind":"network-function","resource":"fn/0000:03:00.0","owner":"platform-os"}`
/// - `{"change":"delegate","resource":"fn/0000:03:00.0","grantee":"nv-stx","rights":"use"}`
///
/// An owner or grantee is a §3.4 well-known name ([`owner_name`]) or a canonical decimal id 1..=65534; `rights` is one
/// of [`RIGHTS_WORDS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnershipChange {
    /// Assigns `(kind, resource)` to `owner`.
    Assign {
        /// The kind's wire name.
        kind: String,
        /// The resource (a §3.2 selector).
        resource: String,
        /// The owner id.
        owner: u64,
    },
    /// The resource's owner delegates `rights` to `grantee`.
    Delegate {
        /// The resource (a §3.2 selector; its prefix names the kind).
        resource: String,
        /// The delegate's owner id.
        grantee: u64,
        /// One of [`RIGHTS_WORDS`].
        rights: String,
    },
}

/// Why a PATCH body is no [`OwnershipChange`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeRefusal {
    /// A planned change word ([`PLANNED_CHANGE_WORDS`]) or a planned rights form (`allocate:N`, `operate:...`): the
    /// route answers `unsupported_feature`.
    Planned,
    /// The named member is missing, of the wrong type, unknown or out of its words.
    Field(&'static str),
}

/// An owner reference: a §3.4 well-known name, or a canonical decimal id 1..=65534 (no sign, no leading zero).
#[must_use]
pub fn parse_owner(text: &str) -> Option<u64> {
    for id in 1..=3 {
        if owner_name(id) == Some(text) {
            return Some(id);
        }
    }
    if text.is_empty()
        || text.len() > 5
        || text.starts_with('0')
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse::<u64>()
        .ok()
        .filter(|id| (1..=0xFFFE).contains(id))
}

/// The PATCH body as one [`OwnershipChange`] (the type's docs).
///
/// # Errors
/// [`ChangeRefusal`]: `Field("change")` for a body that is not a JSON object with a known `change` word, `Planned` for
/// a planned one, else the first member that is missing, unknown or malformed.
pub fn parse_change(body: &[u8]) -> Result<OwnershipChange, ChangeRefusal> {
    use serde_json::Value;
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else {
        return Err(ChangeRefusal::Field("change"));
    };
    let word = map
        .get("change")
        .and_then(Value::as_str)
        .ok_or(ChangeRefusal::Field("change"))?;
    if PLANNED_CHANGE_WORDS.contains(&word) {
        return Err(ChangeRefusal::Planned);
    }
    let members: &[&'static str] = match word {
        "assign" => &["change", "kind", "resource", "owner"],
        "delegate" => &["change", "resource", "grantee", "rights"],
        _ => return Err(ChangeRefusal::Field("change")),
    };
    if map.keys().any(|k| !members.contains(&k.as_str())) {
        return Err(ChangeRefusal::Field("body"));
    }
    let text = |name: &'static str| {
        map.get(name)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 200 && s.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or(ChangeRefusal::Field(name))
    };
    if word == "assign" {
        return Ok(OwnershipChange::Assign {
            kind: text("kind")?.to_owned(),
            resource: text("resource")?.to_owned(),
            owner: parse_owner(text("owner")?).ok_or(ChangeRefusal::Field("owner"))?,
        });
    }
    let resource = text("resource")?.to_owned();
    let grantee = parse_owner(text("grantee")?).ok_or(ChangeRefusal::Field("grantee"))?;
    let rights = text("rights")?;
    if rights.starts_with("allocate") || rights.starts_with("operate") {
        // the queue-allocate and operate rights are a later slice: refused as planned, never weakened to `use`
        return Err(ChangeRefusal::Planned);
    }
    if !RIGHTS_WORDS.contains(&rights) {
        return Err(ChangeRefusal::Field("rights"));
    }
    Ok(OwnershipChange::Delegate {
        resource,
        grantee,
        rights: rights.to_owned(),
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// S4.13 slice 5: the PATCH body's two served forms parse; every planned word and right is `Planned`; anything
    /// else names its member.
    #[test]
    fn s413_the_change_body_parses_or_names_its_member() {
        assert_eq!(
            parse_change(
                br#"{"change":"assign","kind":"network-function","resource":"fn/0000:03:00.0","owner":"platform-os"}"#
            ),
            Ok(OwnershipChange::Assign {
                kind: "network-function".to_owned(),
                resource: "fn/0000:03:00.0".to_owned(),
                owner: 3,
            })
        );
        assert_eq!(
            parse_change(br#"{"change":"delegate","resource":"fn/0000:03:00.0","grantee":"1","rights":"use"}"#),
            Ok(OwnershipChange::Delegate {
                resource: "fn/0000:03:00.0".to_owned(),
                grantee: 1,
                rights: "use".to_owned(),
            })
        );
        for planned in [
            br#"{"change":"release","resource":"fn/0000:03:00.0"}"#.as_slice(),
            br#"{"change":"transfer"}"#,
            br#"{"change":"revoke"}"#,
            br#"{"change":"resolve"}"#,
            br#"{"change":"delegate","resource":"q/x","grantee":"nv-stx","rights":"allocate:4"}"#,
        ] {
            assert_eq!(parse_change(planned), Err(ChangeRefusal::Planned));
        }
        for (body, field) in [
            (b"[]".as_slice(), "change"),
            (br#"{"change":"take"}"#, "change"),
            (br#"{"kind":"x"}"#, "change"),
            (
                br#"{"change":"assign","kind":"network-function","resource":"fn/0000:03:00.0","owner":"x","extra":1}"#,
                "body",
            ),
            (br#"{"change":"assign","resource":"fn/0000:03:00.0","owner":"1"}"#, "kind"),
            (
                br#"{"change":"assign","kind":"network-function","resource":"fn/0000:03:00.0","owner":"0"}"#,
                "owner",
            ),
            (
                br#"{"change":"assign","kind":"network-function","resource":"fn/0000:03:00.0","owner":"65535"}"#,
                "owner",
            ),
            (br#"{"change":"delegate","resource":"fn/0000:03:00.0","grantee":"nobody","rights":"use"}"#, "grantee"),
            (br#"{"change":"delegate","resource":"fn/0000:03:00.0","grantee":"nv-stx","rights":"all"}"#, "rights"),
            (br#"{"change":"delegate","resource":"a b","grantee":"nv-stx","rights":"use"}"#, "resource"),
        ] {
            assert_eq!(parse_change(body), Err(ChangeRefusal::Field(field)), "{}", String::from_utf8_lossy(body));
        }
        assert_eq!(parse_owner("nv-stx"), Some(1));
        assert_eq!(parse_owner("operator-manual"), Some(2));
        assert_eq!(parse_owner("65534"), Some(65_534));
        assert_eq!(parse_owner("007"), None);
        assert_eq!(UPDATE_OPERATION, "system.nodes.resource_ownership.update");
    }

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
