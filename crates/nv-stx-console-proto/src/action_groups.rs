//! The action groups of SEAM-23 §3.5.3: the codes a binding's card-side ceiling (`0x8021` key 12) and effective set
//! (key 11) hold, with their names. The table is append-only and no code is 0.

/// One SEAM-23 §3.5.3 action group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionGroup {
    /// 1 `observe`
    Observe,
    /// 2 `packages`
    Packages,
    /// 3 `installations`
    Installations,
    /// 4 `core_upgrade`
    CoreUpgrade,
    /// 5 `node_config`
    NodeConfig,
    /// 6 `service_ops`
    ServiceOps,
    /// 7 `dev`
    Dev,
    /// 8 `transfer`
    Transfer,
}

impl ActionGroup {
    /// Every group, in code order.
    pub const ALL: [ActionGroup; 8] = [
        ActionGroup::Observe,
        ActionGroup::Packages,
        ActionGroup::Installations,
        ActionGroup::CoreUpgrade,
        ActionGroup::NodeConfig,
        ActionGroup::ServiceOps,
        ActionGroup::Dev,
        ActionGroup::Transfer,
    ];

    /// `standard` (groups 1-6, SEAM-23 §3.5.3).
    pub const STANDARD: [ActionGroup; 6] = [
        ActionGroup::Observe,
        ActionGroup::Packages,
        ActionGroup::Installations,
        ActionGroup::CoreUpgrade,
        ActionGroup::NodeConfig,
        ActionGroup::ServiceOps,
    ];

    /// The card-side ceiling when the node administrator names none: `standard` plus `dev` (codes 1-7, SEAM-23
    /// §3.5.3). Group 8 `transfer` is never in a default (OD-CON-14).
    pub const DEFAULT_CEILING: [ActionGroup; 7] = [
        ActionGroup::Observe,
        ActionGroup::Packages,
        ActionGroup::Installations,
        ActionGroup::CoreUpgrade,
        ActionGroup::NodeConfig,
        ActionGroup::ServiceOps,
        ActionGroup::Dev,
    ];

    /// The group's code in a payload.
    pub const fn code(self) -> u8 {
        match self {
            ActionGroup::Observe => 1,
            ActionGroup::Packages => 2,
            ActionGroup::Installations => 3,
            ActionGroup::CoreUpgrade => 4,
            ActionGroup::NodeConfig => 5,
            ActionGroup::ServiceOps => 6,
            ActionGroup::Dev => 7,
            ActionGroup::Transfer => 8,
        }
    }

    /// The group's SEAM-23 §3.5.3 name.
    pub const fn name(self) -> &'static str {
        match self {
            ActionGroup::Observe => "observe",
            ActionGroup::Packages => "packages",
            ActionGroup::Installations => "installations",
            ActionGroup::CoreUpgrade => "core_upgrade",
            ActionGroup::NodeConfig => "node_config",
            ActionGroup::ServiceOps => "service_ops",
            ActionGroup::Dev => "dev",
            ActionGroup::Transfer => "transfer",
        }
    }

    /// The group of a payload code, or `None` for a code outside the table.
    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|g| u64::from(g.code()) == code)
    }

    /// The group of a name, or `None` for a name outside the table (exact spelling only).
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|g| g.name() == name)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11
    use super::*;

    /// The §3.5.3 table, read from the seam document (an oracle independent of this enum): every row's code and name
    /// round-trip, and the enum has no row the document does not.
    #[test]
    fn the_codes_and_names_are_the_seam_table() {
        let doc = include_str!("../../../PLANS/architecture/seams/SEAM-23-console-distribution.md");
        let section = doc
            .split("#### 3.5.3 Action groups and delegation")
            .nth(1)
            .and_then(|s| s.split("\n### ").next())
            .expect("harness: §3.5.3 in the seam document");
        let rows: Vec<(u64, String)> = section
            .lines()
            .filter_map(|l| {
                let cells: Vec<&str> = l.split('|').map(str::trim).collect();
                let code = cells.get(1)?.parse::<u64>().ok()?;
                let name = cells.get(2)?.trim_matches('`').to_owned();
                Some((code, name))
            })
            .collect();
        assert_eq!(rows.len(), 8, "the §3.5.3 table has eight rows");
        for (code, name) in &rows {
            let g = ActionGroup::from_code(*code).expect("a document code is an enum code");
            assert_eq!(g.name(), name, "code {code}");
            assert_eq!(ActionGroup::from_name(name), Some(g));
        }
        assert_eq!(ActionGroup::ALL.len(), rows.len());
        // DENY: 0, 9 and a near-miss spelling are not groups
        assert_eq!(ActionGroup::from_code(0), None);
        assert_eq!(ActionGroup::from_code(9), None);
        assert_eq!(ActionGroup::from_name("Observe"), None);
        assert_eq!(ActionGroup::from_name("core-upgrade"), None);
        // the default ceiling is standard + dev, never transfer
        assert_eq!(
            &ActionGroup::DEFAULT_CEILING[..6],
            &ActionGroup::STANDARD[..]
        );
        assert!(!ActionGroup::DEFAULT_CEILING.contains(&ActionGroup::Transfer));
    }
}
