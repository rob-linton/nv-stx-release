//! The node's storage discoveries (SEAM-17 §3.12 node routes, self only; S1.6 task 5, the SEAM-17 co-owner's ruling
//! of 16 November 2026): `GET /v1/system/nodes/{node_id}/storage-discoveries`, view v1.
//!
//! What nv-stx-storage's read-only SEAM-04 §3.2 discovery pass found, as its `StorageDiscoveryReport` carried it over
//! the supervisor channel ([`crate::scc::StorageDiscoveryReport`]): one entry per discovered mount, sorted by
//! `mount_ref`, at most [`crate::scc::MAX_DISCOVERIES`], `truncated` when the pass found more. The descriptor is its
//! state only, never its bytes or IDs. Byte counts and the time are decimal strings.
//!
//! This is a RESPONSE view: it tolerates unknown members when read (XO ruling, 8 November 2026), so a newer agent's
//! additions never break an older `nv-stxctl`. The tests pin the exact member sets instead.

use serde::{Deserialize, Serialize};

use crate::node::NODES_PATH;
use crate::scc::{StorageDiscoveryEntry, StorageDiscoveryReport};

/// `GET /v1/system/nodes/{node_id}/storage-discoveries` (SEAM-17 §3.12).
#[must_use]
pub fn storage_discoveries_path(node_id: &str) -> String {
    format!("{NODES_PATH}/{node_id}/storage-discoveries")
}

/// The route's operation name.
pub const OPERATION: &str = "system.nodes.storage_discoveries.get";

/// The exact members of view v1, in their wire order.
pub const MEMBERS: [&str; 4] = ["node_id", "observed_unix_ms", "truncated", "discoveries"];
/// The exact members of one discovery, in their wire order.
pub const DISCOVERY_MEMBERS: [&str; 15] = [
    "mount_ref",
    "fs_uuid",
    "fs_uuid_source",
    "device_id_kind",
    "device_id",
    "device_serial",
    "attachment",
    "transport",
    "size_bytes",
    "free_bytes",
    "media_class",
    "descriptor",
    "occupied",
    "qualification",
    "excluded",
];

/// One discovered mount (SEAM-04 §3.2 `StorageDiscovery`, as the report's text).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageDiscoveryView {
    /// The configuration reference of the mount; never an identity.
    pub mount_ref: String,
    /// The canonical lowercase fs UUID; `null` when discovery found none (never guessed).
    pub fs_uuid: Option<String>,
    /// Where `fs_uuid` came from (`udev`); `null` with it.
    pub fs_uuid_source: Option<String>,
    /// `none`, `nguid`, `eui64` or `wwn`.
    pub device_id_kind: String,
    /// The device identity bytes in lowercase hex; empty for `none`.
    pub device_id: String,
    /// The device serial.
    pub device_serial: String,
    /// `dpu-pcie`, `dpu-hba`, `host-exported` or `unknown`.
    pub attachment: String,
    /// The fabric of a `host-exported` attachment (`rdma`, `tcp`, `fc`, `loop`); `null` otherwise.
    pub transport: Option<String>,
    /// The filesystem's size in bytes, a decimal string.
    pub size_bytes: String,
    /// Its free bytes, a decimal string.
    pub free_bytes: String,
    /// `nvme`, `hdd`, `ssd` or `emmc` (a guess the operator confirms).
    pub media_class: String,
    /// The state at `nv-stx/POOL.desc`: `none`, `ours` or `foreign`.
    pub descriptor: String,
    /// Non-nv-stx entries exist at the mount root.
    pub occupied: bool,
    /// `production`, `development-only` or `unqualified`.
    pub qualification: String,
    /// Why the device is never an enrollment candidate; `null` when it may be one.
    pub excluded: Option<String>,
}

/// `GET /v1/system/nodes/{node_id}/storage-discoveries`: this node's storage discoveries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStorageDiscoveriesView {
    /// This node's ID text.
    pub node_id: String,
    /// Storage's synchronised clock at the pass, Unix milliseconds as a decimal string; `"0"` when it had none.
    pub observed_unix_ms: String,
    /// Set when the pass found more mounts than `discoveries` lists.
    pub truncated: bool,
    /// The discovered mounts, sorted by `mount_ref`.
    pub discoveries: Vec<StorageDiscoveryView>,
}

/// An empty text field as `null`.
fn opt(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_owned())
}

impl From<&StorageDiscoveryEntry> for StorageDiscoveryView {
    fn from(e: &StorageDiscoveryEntry) -> Self {
        Self {
            mount_ref: e.mount_ref.clone(),
            fs_uuid: opt(&e.fs_uuid),
            fs_uuid_source: opt(&e.fs_uuid_source),
            device_id_kind: e.device_id_kind.clone(),
            device_id: e.device_id.clone(),
            device_serial: e.device_serial.clone(),
            attachment: e.attachment.clone(),
            transport: opt(&e.transport),
            size_bytes: e.size_bytes.to_string(),
            free_bytes: e.free_bytes.to_string(),
            media_class: e.media_class.clone(),
            descriptor: e.descriptor.clone(),
            occupied: e.occupied,
            qualification: e.qualification.clone(),
            excluded: opt(&e.excluded),
        }
    }
}

impl NodeStorageDiscoveriesView {
    /// The view of a report that [`crate::scc::check_report`] accepted and that names no error.
    #[must_use]
    pub fn from_report(node_id: String, report: &StorageDiscoveryReport) -> Self {
        Self {
            node_id,
            observed_unix_ms: report.observed_unix_ms.to_string(),
            truncated: report.truncated,
            discoveries: report.discoveries.iter().map(Into::into).collect(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const FULL: &str = r#"{"node_id":"nd_x","observed_unix_ms":"1800000000123","truncated":true,"discoveries":[{"mount_ref":"/mnt/kingston1tb","fs_uuid":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","fs_uuid_source":"udev","device_id_kind":"nguid","device_id":"00112233445566778899aabbccddeeff","device_serial":"S6XNNS0T123456","attachment":"host-exported","transport":"rdma","size_bytes":"18446744073709551615","free_bytes":"0","media_class":"nvme","descriptor":"ours","occupied":true,"qualification":"development-only","excluded":null},{"mount_ref":"/var","fs_uuid":null,"fs_uuid_source":null,"device_id_kind":"none","device_id":"","device_serial":"","attachment":"dpu-pcie","transport":null,"size_bytes":"1","free_bytes":"1","media_class":"emmc","descriptor":"none","occupied":false,"qualification":"unqualified","excluded":"root-or-os-state"}]}"#;

    fn report() -> StorageDiscoveryReport {
        StorageDiscoveryReport {
            discoveries: vec![
                StorageDiscoveryEntry {
                    mount_ref: "/mnt/kingston1tb".into(),
                    fs_uuid: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".into(),
                    fs_uuid_source: "udev".into(),
                    device_id_kind: "nguid".into(),
                    device_id: "00112233445566778899aabbccddeeff".into(),
                    device_serial: "S6XNNS0T123456".into(),
                    attachment: "host-exported".into(),
                    transport: "rdma".into(),
                    size_bytes: u64::MAX,
                    free_bytes: 0,
                    media_class: "nvme".into(),
                    descriptor: "ours".into(),
                    occupied: true,
                    qualification: "development-only".into(),
                    excluded: String::new(),
                },
                StorageDiscoveryEntry {
                    mount_ref: "/var".into(),
                    device_id_kind: "none".into(),
                    attachment: "dpu-pcie".into(),
                    size_bytes: 1,
                    free_bytes: 1,
                    media_class: "emmc".into(),
                    descriptor: "none".into(),
                    qualification: "unqualified".into(),
                    excluded: "root-or-os-state".into(),
                    ..StorageDiscoveryEntry::default()
                },
            ],
            truncated: true,
            observed_unix_ms: 1_800_000_000_123,
            request_id: 3,
            error: String::new(),
        }
    }

    #[test]
    fn the_storage_discoveries_view_round_trips_in_its_wire_form() {
        let v = NodeStorageDiscoveriesView::from_report("nd_x".into(), &report());
        assert_eq!(serde_json::to_string(&v).unwrap(), FULL);
        assert_eq!(
            serde_json::from_str::<NodeStorageDiscoveriesView>(FULL).unwrap(),
            v
        );
        // a response view tolerates an unknown member at either level
        let extra = FULL
            .replacen(r#""node_id""#, r#""x":1,"node_id""#, 1)
            .replacen(r#""mount_ref""#, r#""y":[2],"mount_ref""#, 1);
        assert_ne!(extra, FULL);
        assert_eq!(
            serde_json::from_str::<NodeStorageDiscoveriesView>(&extra).unwrap(),
            v
        );
    }

    #[test]
    fn the_storage_discoveries_words_and_members_are_pinned() {
        assert_eq!(
            storage_discoveries_path("nd_x"),
            "/v1/system/nodes/nd_x/storage-discoveries"
        );
        assert_eq!(OPERATION, "system.nodes.storage_discoveries.get");
        let v: serde_json::Value = serde_json::from_str(FULL).unwrap();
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
        assert_eq!(keys(&v["discoveries"][0]), sorted(&DISCOVERY_MEMBERS));
        assert_eq!(keys(&v["discoveries"][1]), sorted(&DISCOVERY_MEMBERS));
        // the wire order is the MEMBERS order
        let pos = |m: &str| FULL.find(&format!("\"{m}\":")).unwrap();
        assert!(MEMBERS.windows(2).all(|w| pos(w[0]) < pos(w[1])));
        assert!(DISCOVERY_MEMBERS.windows(2).all(|w| pos(w[0]) < pos(w[1])));
        // the descriptor is a state only: no pool or cluster ID travels
        for word in ["pool_id", "cluster_id", "generation"] {
            assert!(!FULL.contains(word), "{word}");
        }
    }
}
