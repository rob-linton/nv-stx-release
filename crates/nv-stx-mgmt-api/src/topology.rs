//! The node's topology view (SEAM-17 §3.12 node routes; SEAM-11 §3.6 tags): `GET /v1/system/nodes/{node_id}/topology`,
//! view v1.
//!
//! The agent converts node.toml's `instance_id` and `[topology]` table and the build's deployment profile into these
//! types (this crate never depends on nv-stx-config or nv-stx-topology). Every wire word the view emits or reserves is
//! a const here, and nowhere else. The 200 carries no entity tag.

use serde::{Deserialize, Serialize};

use crate::meta::AuthorityScopeWire;
use crate::node::NODES_PATH;

/// `GET /v1/system/nodes/{node_id}/topology` (SEAM-17 §3.12).
#[must_use]
pub fn topology_path(node_id: &str) -> String {
    format!("{NODES_PATH}/{node_id}/topology")
}

/// `tag_status.state`: site, rack and server are present; §3.6 steps 2 (label rules) and 3 (operator inventory) have
/// not run on this route.
pub const STATE_UNVALIDATED: &str = "unvalidated";
/// `tag_status.state`: site, rack or server is unset (§3.6 step 1); `fields` lists the unset ones.
pub const STATE_MISSING: &str = "missing";
/// `tag_status.state`, reserved: the tags passed validation. Never emitted in v1.
pub const STATE_VALID: &str = "valid";
/// `tag_status.state`, reserved: the tags conflict with the operator inventory. Never emitted in v1.
pub const STATE_CONFLICTING: &str = "conflicting";
/// The emitted `tag_status.state` words, in their order of precedence.
pub const EMITTED_STATE_WORDS: [&str; 2] = [STATE_MISSING, STATE_UNVALIDATED];
/// The reserved `tag_status.state` words: never emitted in v1.
pub const RESERVED_STATE_WORDS: [&str; 2] = [STATE_VALID, STATE_CONFLICTING];

/// `tag_source`: the tags come from node.toml's `[topology]` table. The only source v1 emits.
pub const SOURCE_NODE_CONFIG: &str = "node_config";
/// `tag_source`, reserved: an operator edited the tags. Never emitted in v1.
pub const SOURCE_OPERATOR_EDIT: &str = "operator_edit";
/// `tag_source`, reserved: the operator inventory. Never emitted in v1.
pub const SOURCE_OPERATOR_INVENTORY: &str = "operator_inventory";
/// `tag_source`, reserved: enrollment. Never emitted in v1.
pub const SOURCE_ENROLLMENT: &str = "enrollment";
/// `tag_source`, reserved: fleet advice. Never emitted in v1.
pub const SOURCE_FLEET_ADVICE: &str = "fleet_advice";
/// The reserved `tag_source` words: never emitted in v1.
pub const RESERVED_SOURCE_WORDS: [&str; 4] = [
    SOURCE_OPERATOR_EDIT,
    SOURCE_OPERATOR_INVENTORY,
    SOURCE_ENROLLMENT,
    SOURCE_FLEET_ADVICE,
];

/// The tag `site`, as `tag_status.fields` names it.
pub const FIELD_SITE: &str = "site";
/// The tag `rack`, as `tag_status.fields` names it.
pub const FIELD_RACK: &str = "rack";
/// The tag `server`, as `tag_status.fields` names it.
pub const FIELD_SERVER: &str = "server";
/// The tags whose absence makes `tag_status` missing (§3.6 step 1), in the order `fields` lists them. An unset
/// `power_domain` never does.
pub const REQUIRED_TAG_FIELDS: [&str; 3] = [FIELD_SITE, FIELD_RACK, FIELD_SERVER];

/// The exact v1 members of [`NodeTopologyView`], in their wire order. A response view: a reader tolerates members it
/// does not know (XO ruling, 8 November 2026), so the view and its parts do not deny unknown fields; these lists pin
/// what v1 emits.
pub const MEMBERS: [&str; 7] = [
    "node_id",
    "authority_scope",
    "instance_label",
    "deployment_profile",
    "tags",
    "tag_status",
    "tag_source",
];
/// The exact members of `tags` ([`TopologyTagsView`]), in wire order: every one present, null when unset.
pub const TAGS_MEMBERS: [&str; 4] = [FIELD_SITE, FIELD_RACK, FIELD_SERVER, "power_domain"];
/// The members of `tag_status` ([`TagStatusView`]), in wire order; `fields` only with [`STATE_MISSING`].
pub const TAG_STATUS_MEMBERS: [&str; 2] = ["state", "fields"];

/// `GET /v1/system/nodes/{node_id}/topology`: the node's placement tags as its node.toml declares them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeTopologyView {
    /// This node's ID text.
    pub node_id: String,
    /// Always `node`.
    pub authority_scope: AuthorityScopeWire,
    /// node.toml's `instance_id`: the card's operator-chosen label, always a string (node.toml requires it). It is
    /// NOT a SEAM-02 `InstanceId`.
    pub instance_label: String,
    /// The build's deployment profile: `bluefield` or `generic-host`.
    pub deployment_profile: String,
    /// The placement tags; every member is present, null when unset.
    pub tags: TopologyTagsView,
    /// Whether the tags are complete ([`TagStatusView::of`]).
    pub tag_status: TagStatusView,
    /// Where the tags come from: [`SOURCE_NODE_CONFIG`] in v1.
    pub tag_source: String,
}

/// node.toml's `[topology]` tags (SEAM-11 owns their meaning).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyTagsView {
    /// `site`.
    pub site: Option<String>,
    /// `rack`.
    pub rack: Option<String>,
    /// `server`.
    pub server: Option<String>,
    /// JSON `power_domain` is node.toml's `power-domain`.
    pub power_domain: Option<String>,
}

/// `tag_status`: `{"state":"missing","fields":[..]}` or `{"state":"unvalidated"}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagStatusView {
    /// One of [`EMITTED_STATE_WORDS`].
    pub state: String,
    /// With [`STATE_MISSING`] only: the unset tags, in [`REQUIRED_TAG_FIELDS`] order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<String>>,
}

impl TagStatusView {
    /// The status of `tags` (§3.6 step 1 only): missing with the unset site, rack and server, in that order, else
    /// unvalidated. `power_domain` is never considered.
    #[must_use]
    pub fn of(tags: &TopologyTagsView) -> Self {
        let missing: Vec<String> = [&tags.site, &tags.rack, &tags.server]
            .into_iter()
            .zip(REQUIRED_TAG_FIELDS)
            .filter(|(v, _)| v.is_none())
            .map(|(_, f)| f.to_owned())
            .collect();
        if missing.is_empty() {
            Self {
                state: STATE_UNVALIDATED.to_owned(),
                fields: None,
            }
        } else {
            Self {
                state: STATE_MISSING.to_owned(),
                fields: Some(missing),
            }
        }
    }
}

impl NodeTopologyView {
    /// The view v1 of node.toml's label and tags: node authority, the status [`TagStatusView::of`] gives and the
    /// source [`SOURCE_NODE_CONFIG`].
    #[must_use]
    pub fn from_node_config(
        node_id: String,
        instance_label: String,
        deployment_profile: String,
        tags: TopologyTagsView,
    ) -> Self {
        let tag_status = TagStatusView::of(&tags);
        Self {
            node_id,
            authority_scope: AuthorityScopeWire::Node,
            instance_label,
            deployment_profile,
            tags,
            tag_status,
            tag_source: SOURCE_NODE_CONFIG.to_owned(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const FULL: &str = r#"{"node_id":"nd_x","authority_scope":"node","instance_label":"bf-instance-017","deployment_profile":"bluefield","tags":{"site":"melbourne-dc1","rack":"rack-07","server":"storage-server-012","power_domain":"feed-a-b"},"tag_status":{"state":"unvalidated"},"tag_source":"node_config"}"#;

    fn tags(site: bool, rack: bool, server: bool, power: bool) -> TopologyTagsView {
        let s = |on: bool, v: &str| on.then(|| v.to_owned());
        TopologyTagsView {
            site: s(site, "melbourne-dc1"),
            rack: s(rack, "rack-07"),
            server: s(server, "storage-server-012"),
            power_domain: s(power, "feed-a-b"),
        }
    }

    fn full() -> NodeTopologyView {
        NodeTopologyView::from_node_config(
            "nd_x".to_owned(),
            "bf-instance-017".to_owned(),
            "bluefield".to_owned(),
            tags(true, true, true, true),
        )
    }

    #[test]
    fn the_topology_view_round_trips_in_its_wire_form() {
        assert_eq!(serde_json::to_string(&full()).unwrap(), FULL);
        assert_eq!(
            serde_json::from_str::<NodeTopologyView>(FULL).unwrap(),
            full()
        );
        let missing = NodeTopologyView::from_node_config(
            "nd_x".to_owned(),
            "l".to_owned(),
            "generic-host".to_owned(),
            tags(true, false, true, false),
        );
        let text = serde_json::to_string(&missing).unwrap();
        assert!(
            text.contains(r#""tags":{"site":"melbourne-dc1","rack":null,"server":"storage-server-012","power_domain":null},"tag_status":{"state":"missing","fields":["rack"]}"#),
            "{text}"
        );
        assert_eq!(
            serde_json::from_str::<NodeTopologyView>(&text).unwrap(),
            missing
        );
    }

    /// A response view tolerates unknown members (XO ruling, 8 November 2026): an extra member at each level still
    /// deserialises, to the same view. An unknown authority word, a missing member or a wrong type is still refused.
    #[test]
    fn extra_members_are_tolerated_at_every_level() {
        for extra in [
            FULL.replacen(r#""node_id""#, r#""x":1,"node_id""#, 1),
            FULL.replacen(r#""site""#, r#""x":{"a":[1]},"site""#, 1),
            FULL.replacen(r#""state""#, r#""x":1,"state""#, 1),
        ] {
            assert_ne!(extra, FULL);
            assert_eq!(
                serde_json::from_str::<NodeTopologyView>(&extra).unwrap(),
                full(),
                "{extra}"
            );
        }
        for bad in [
            FULL.replacen(r#""node","#, r#""cluster_x","#, 1),
            FULL.replacen(r#""tag_source":"node_config""#, r#""tag_source":1"#, 1),
            FULL.replacen(r#""instance_label":"bf-instance-017","#, "", 1),
        ] {
            assert_ne!(bad, FULL);
            assert!(
                serde_json::from_str::<NodeTopologyView>(&bad).is_err(),
                "{bad}"
            );
        }
    }

    /// The member lists are pinned (a rename fails here) and are exactly what the view emits, at every level;
    /// `tag_status.fields` only when tags are missing.
    #[test]
    fn the_topology_members_are_pinned_and_exact() {
        assert_eq!(
            MEMBERS,
            [
                "node_id",
                "authority_scope",
                "instance_label",
                "deployment_profile",
                "tags",
                "tag_status",
                "tag_source"
            ]
        );
        assert_eq!(TAGS_MEMBERS, ["site", "rack", "server", "power_domain"]);
        assert_eq!(TAG_STATUS_MEMBERS, ["state", "fields"]);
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
        let v = serde_json::to_value(full()).unwrap();
        assert_eq!(keys(&v), sorted(&MEMBERS));
        assert_eq!(keys(&v["tags"]), sorted(&TAGS_MEMBERS));
        assert_eq!(keys(&v["tag_status"]), sorted(&TAG_STATUS_MEMBERS[..1]));
        let missing = serde_json::to_value(NodeTopologyView::from_node_config(
            "nd_x".to_owned(),
            "l".to_owned(),
            "bluefield".to_owned(),
            tags(false, true, true, true),
        ))
        .unwrap();
        assert_eq!(keys(&missing["tag_status"]), sorted(&TAG_STATUS_MEMBERS));
    }

    #[test]
    fn the_tag_status_considers_site_rack_and_server_in_order() {
        let fields = |t| TagStatusView::of(&t).fields.unwrap_or_default();
        assert_eq!(
            TagStatusView::of(&tags(true, true, true, true)).state,
            "unvalidated"
        );
        // an unset power_domain alone never makes the tags missing
        assert_eq!(
            TagStatusView::of(&tags(true, true, true, false)),
            TagStatusView {
                state: "unvalidated".to_owned(),
                fields: None
            }
        );
        assert_eq!(
            TagStatusView::of(&tags(true, false, true, true)).state,
            "missing"
        );
        assert_eq!(
            fields(tags(false, false, false, false)),
            ["site", "rack", "server"]
        );
        assert_eq!(fields(tags(false, true, false, true)), ["site", "server"]);
        assert_eq!(fields(tags(true, true, false, true)), ["server"]);
    }

    #[test]
    fn the_paths_and_words_are_pinned() {
        assert_eq!(topology_path("nd_x"), "/v1/system/nodes/nd_x/topology");
        assert_eq!(EMITTED_STATE_WORDS, ["missing", "unvalidated"]);
        assert_eq!(RESERVED_STATE_WORDS, ["valid", "conflicting"]);
        assert_eq!(SOURCE_NODE_CONFIG, "node_config");
        assert_eq!(
            RESERVED_SOURCE_WORDS,
            [
                "operator_edit",
                "operator_inventory",
                "enrollment",
                "fleet_advice"
            ]
        );
        assert_eq!(REQUIRED_TAG_FIELDS, ["site", "rack", "server"]);
    }
}
