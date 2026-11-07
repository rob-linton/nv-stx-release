//! The node's resource policy view (SEAM-17 §3.12 node routes; SEAM-19 §3.10 `[resources]`):
//! `GET /v1/system/nodes/{node_id}/resource-policy`, view v1.
//!
//! The agent converts node.toml's `[resources]` table, as loaded at start with its defaults applied, into this view
//! (this crate never depends on nv-stx-config). Every wire word the view emits or reserves is a const here, and nowhere
//! else. The 200 carries no entity tag while `policy_revision` is null, which it always is in v1.
//!
//! The budgets are declared at top level (node.toml's values after its defaults); `enforced` holds what the agent
//! applies; null = not enforced; state accounting fills `enforced.state_budget_bytes` in the same change. The staging
//! budget enforced is node.toml's value capped at the per-upload maximum (2 GiB), so a declared 4 GiB shows 4 GiB at top
//! level and 2 GiB under `enforced`.
//!
//! This is a RESPONSE view: it tolerates unknown members when read (XO ruling, 8 November 2026), so a newer agent's
//! additions never break an older `nv-stxctl`. The server-side tests pin the exact member set instead.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};

use crate::meta::AuthorityScopeWire;
use crate::node::NODES_PATH;

/// `GET /v1/system/nodes/{node_id}/resource-policy` (SEAM-17 §3.12).
#[must_use]
pub fn resource_policy_path(node_id: &str) -> String {
    format!("{NODES_PATH}/{node_id}/resource-policy")
}

/// `source`: the policy comes from node.toml's `[resources]` table. The only source v1 emits.
pub const SOURCE_NODE_CONFIG: &str = "node_config";
/// `source`, reserved: a journaled policy revision. Never emitted in v1.
pub const SOURCE_JOURNAL: &str = "journal";
/// The reserved `source` words: never emitted in v1.
pub const RESERVED_SOURCE_WORDS: [&str; 1] = [SOURCE_JOURNAL];

/// Member `node_id`.
pub const MEMBER_NODE_ID: &str = "node_id";
/// Member `authority_scope`.
pub const MEMBER_AUTHORITY_SCOPE: &str = "authority_scope";
/// Member `source`.
pub const MEMBER_SOURCE: &str = "source";
/// Member `policy_revision`.
pub const MEMBER_POLICY_REVISION: &str = "policy_revision";
/// Member `preset`.
pub const MEMBER_PRESET: &str = "preset";
/// Member `state_budget_bytes`.
pub const MEMBER_STATE_BUDGET_BYTES: &str = "state_budget_bytes";
/// Member `staging_budget_bytes`.
pub const MEMBER_STAGING_BUDGET_BYTES: &str = "staging_budget_bytes";
/// Member `enforced`: the budgets the agent applies ([`EnforcedBudgetsView`]).
pub const MEMBER_ENFORCED: &str = "enforced";
/// The exact members of view v1, in their wire order. A rename changes the struct's field and this list together.
pub const MEMBERS: [&str; 8] = [
    MEMBER_NODE_ID,
    MEMBER_AUTHORITY_SCOPE,
    MEMBER_SOURCE,
    MEMBER_POLICY_REVISION,
    MEMBER_PRESET,
    MEMBER_STATE_BUDGET_BYTES,
    MEMBER_STAGING_BUDGET_BYTES,
    MEMBER_ENFORCED,
];
/// The exact members of [`MEMBER_ENFORCED`], in their wire order; both are always present (null = not enforced).
pub const ENFORCED_MEMBERS: [&str; 2] = [MEMBER_STAGING_BUDGET_BYTES, MEMBER_STATE_BUDGET_BYTES];

/// The `enforced` member: the budgets the agent applies, each a decimal string or JSON null when that budget is not
/// enforced. Null is serialised, never omitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcedBudgetsView {
    /// The package staging budget the agent enforces at upload create, in the reservation sum and while staging a
    /// verification: node.toml's value capped at the per-upload maximum. A decimal string, never `0`.
    pub staging_budget_bytes: String,
    /// The state budget the agent enforces: null while state accounting does not exist; state accounting fills it in
    /// the same change.
    pub state_budget_bytes: Option<String>,
}

/// `GET /v1/system/nodes/{node_id}/resource-policy`: the resource preset and budgets as node.toml declares them after
/// its defaults (top level) and the budgets the agent applies ([`MEMBER_ENFORCED`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeResourcePolicyView {
    /// This node's ID text.
    pub node_id: String,
    /// Always `node`.
    pub authority_scope: AuthorityScopeWire,
    /// Where the policy comes from: [`SOURCE_NODE_CONFIG`] in v1.
    pub source: String,
    /// The policy revision: always JSON null in v1 (no journaled revision exists), and then no ETag is sent.
    pub policy_revision: Option<String>,
    /// The admitted preset reference, `<name>@<revision>`.
    pub preset: String,
    /// The declared core-owned mutable state budget in bytes, a decimal string, never `0`.
    pub state_budget_bytes: String,
    /// The declared package staging budget in bytes, a decimal string, never `0`.
    pub staging_budget_bytes: String,
    /// The budgets the agent applies.
    pub enforced: EnforcedBudgetsView,
}

impl NodeResourcePolicyView {
    /// The view v1 of node.toml's effective `[resources]`: node authority, source [`SOURCE_NODE_CONFIG`], no revision,
    /// the declared budgets as decimal strings, and under `enforced` the staging budget the agent applies
    /// (`enforced_staging_budget_bytes`) and a null state budget (not enforced).
    #[must_use]
    pub fn from_node_config(
        node_id: String,
        preset: String,
        state_budget_bytes: NonZeroU64,
        staging_budget_bytes: NonZeroU64,
        enforced_staging_budget_bytes: NonZeroU64,
    ) -> Self {
        Self {
            node_id,
            authority_scope: AuthorityScopeWire::Node,
            source: SOURCE_NODE_CONFIG.to_owned(),
            policy_revision: None,
            preset,
            state_budget_bytes: state_budget_bytes.to_string(),
            staging_budget_bytes: staging_budget_bytes.to_string(),
            enforced: EnforcedBudgetsView {
                staging_budget_bytes: enforced_staging_budget_bytes.to_string(),
                state_budget_bytes: None,
            },
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const FULL: &str = r#"{"node_id":"nd_x","authority_scope":"node","source":"node_config","policy_revision":null,"preset":"empty-core@2","state_budget_bytes":"1073741824","staging_budget_bytes":"4294967296","enforced":{"staging_budget_bytes":"2147483648","state_budget_bytes":null}}"#;

    fn full() -> NodeResourcePolicyView {
        NodeResourcePolicyView::from_node_config(
            "nd_x".to_owned(),
            "empty-core@2".to_owned(),
            NonZeroU64::new(1 << 30).unwrap(),
            NonZeroU64::new(1 << 32).unwrap(),
            NonZeroU64::new(1 << 31).unwrap(),
        )
    }

    #[test]
    fn the_resource_policy_view_round_trips_in_its_wire_form() {
        assert_eq!(serde_json::to_string(&full()).unwrap(), FULL);
        assert_eq!(
            serde_json::from_str::<NodeResourcePolicyView>(FULL).unwrap(),
            full()
        );
        // the exact integers, never a rounded unit, up to u64::MAX
        let big = NodeResourcePolicyView::from_node_config(
            "nd_x".to_owned(),
            "p@1".to_owned(),
            NonZeroU64::new(1).unwrap(),
            NonZeroU64::new(u64::MAX).unwrap(),
            NonZeroU64::new(u64::MAX).unwrap(),
        );
        let v = serde_json::to_value(&big).unwrap();
        assert_eq!(v["state_budget_bytes"], "1");
        assert_eq!(v["staging_budget_bytes"], "18446744073709551615");
        assert_eq!(
            v["enforced"]["staging_budget_bytes"],
            "18446744073709551615"
        );
        // a null enforced budget is present as null, never omitted, and round-trips
        assert!(v["enforced"]["state_budget_bytes"].is_null());
        assert!(
            v["enforced"]
                .as_object()
                .unwrap()
                .contains_key(MEMBER_STATE_BUDGET_BYTES)
        );
        let set = NodeResourcePolicyView {
            enforced: EnforcedBudgetsView {
                staging_budget_bytes: "5".to_owned(),
                state_budget_bytes: Some("7".to_owned()),
            },
            ..full()
        };
        let text = serde_json::to_string(&set).unwrap();
        assert!(
            text.ends_with(r#""enforced":{"staging_budget_bytes":"5","state_budget_bytes":"7"}}"#),
            "{text}"
        );
        assert_eq!(
            serde_json::from_str::<NodeResourcePolicyView>(&text).unwrap(),
            set
        );
        // a response view tolerates an unknown member
        let extra = FULL.replacen(r#""node_id""#, r#""x":1,"node_id""#, 1);
        assert_ne!(extra, FULL);
        assert_eq!(
            serde_json::from_str::<NodeResourcePolicyView>(&extra).unwrap(),
            full()
        );
    }

    #[test]
    fn the_resource_policy_words_and_members_are_pinned() {
        assert_eq!(
            resource_policy_path("nd_x"),
            "/v1/system/nodes/nd_x/resource-policy"
        );
        assert_eq!(SOURCE_NODE_CONFIG, "node_config");
        assert_eq!(RESERVED_SOURCE_WORDS, ["journal"]);
        assert_eq!(
            MEMBERS,
            [
                "node_id",
                "authority_scope",
                "source",
                "policy_revision",
                "preset",
                "state_budget_bytes",
                "staging_budget_bytes",
                "enforced"
            ]
        );
        assert_eq!(
            ENFORCED_MEMBERS,
            ["staging_budget_bytes", "state_budget_bytes"]
        );
        let v = serde_json::to_value(full()).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut want = MEMBERS.to_vec();
        want.sort_unstable();
        assert_eq!(keys, want, "exactly the v1 members");
        let mut keys: Vec<&str> = v[MEMBER_ENFORCED]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        let mut want = ENFORCED_MEMBERS.to_vec();
        want.sort_unstable();
        assert_eq!(keys, want, "exactly the enforced members");
        assert!(v[MEMBER_ENFORCED][MEMBER_STATE_BUDGET_BYTES].is_null());
        assert!(v[MEMBER_POLICY_REVISION].is_null());
        assert!(!FULL.contains(SOURCE_JOURNAL));
    }
}
