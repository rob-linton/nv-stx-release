//! The `device_group` family of the console store (`0xC011`; WP-D3-29 task 5, nv-stx3's SEAM-23 rulings D329g-R1 and
//! R6 of 8 November 2026): one record per operator-defined group (SEAM-23 §3.24 `device_group` `gp`), upserted by `gp`,
//! JSON (serde, `deny_unknown_fields`).
//!
//! - The record holds the group's identity, name, revision and creation time only. Membership lives on the registered
//!   devices (`groups`, §3.15.1) and is derived when a group is read, never stored twice (R1).
//! - A delete writes a tombstone (`deleted`), so a deleted `gp` stays gone after a replay; a tombstoned group is never
//!   live again and its name is free for a new group.

use serde::{Deserialize, Serialize};

use super::Enrollment;

/// One device group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeviceGroup {
    /// `gp_…`.
    pub(crate) id: String,
    /// The group's name, unique among the live groups of this console.
    pub(crate) name: String,
    /// The record's revision for `If-Match` (`"r<n>"`), 1 at creation.
    pub(crate) revision: u64,
    /// Unix milliseconds (the console's system clock).
    pub(crate) created_unix_ms: u64,
    /// The tombstone: the group was deleted. Left out of the JSON while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) deleted: bool,
}

impl Enrollment {
    /// The live (not deleted) group `gp`.
    pub(crate) fn device_group(&self, gp: &str) -> Option<&DeviceGroup> {
        self.device_groups.iter().find(|g| g.id == gp && !g.deleted)
    }

    /// The live groups.
    pub(crate) fn live_device_groups(&self) -> impl Iterator<Item = &DeviceGroup> {
        self.device_groups.iter().filter(|g| !g.deleted)
    }

    /// The registered devices whose `groups` name `gp`, sorted (R1: derived at read time).
    pub(crate) fn device_group_members(&self, gp: &str) -> Vec<String> {
        let mut m: Vec<String> = self
            .devices
            .iter()
            .filter(|d| d.groups.iter().any(|g| g == gp))
            .map(|d| d.node_id.clone())
            .collect();
        m.sort();
        m
    }
}

/// Upserts `g` into `groups` (by `gp`).
pub(super) fn apply(groups: &mut Vec<DeviceGroup>, g: DeviceGroup) {
    if let Some(slot) = groups.iter_mut().find(|x| x.id == g.id) {
        *slot = g;
    } else {
        groups.push(g);
    }
}
