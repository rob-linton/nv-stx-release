//! BlueField presence from inventory evidence (SEAM-26 INV-NVP-47, CT-NVP-43; S5.1 WP-D4-01).
//!
//! A physical BlueField's presence, its count and its DPU execution mode come only from inventory of the device
//! itself: the agent's probe of the actual tray, or the operator's inventory import (SEAM-26 §3.28 row 8). A fleet
//! manager's mode setting (Mission Control `DPU`/`noDPU`, BCM, DPF) and a count of management addresses are not counts
//! of physical devices: alone they never make a device present, never set its mode and never admit it, so such a
//! device stays [`DeviceStatus::Unassigned`]. Presence is not admission either: hardware presence never implies spare
//! capacity or permission to install nv-stx (MVP §19 L1392), so a [`PresenceReport`] admits nothing by itself.
//!
//! The claims' JSON form (`PresenceClaim`) is the golden-fixture input of CT-NVP-43.

use std::collections::BTreeMap;

use serde::Deserialize;

/// Where a presence claim about one device came from.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[non_exhaustive]
pub enum PresenceSource {
    /// The agent's probe of the actual tray (PCIe, RShim): device evidence. `dpu_mode` is the mode the probe read, when
    /// it read one.
    TrayInventory {
        /// Probe name.
        probe: String,
        /// The execution mode the probe observed (`dpu`, `nic`, ...), if any.
        #[serde(default)]
        dpu_mode: Option<String>,
    },
    /// The operator's inventory import: device evidence (administrator-authorized).
    OperatorInventory {
        /// Import identifier.
        import_id: u64,
    },
    /// A fleet manager's mode setting for the device (Mission Control `DPU`/`noDPU`, BCM, DPF): advisory only.
    FleetManagerMode {
        /// The fleet manager (`mission-control`, `bcm`, `dpf`, ...).
        manager: String,
        /// The mode it is set to.
        mode: String,
    },
    /// A management address attributed to the device: advisory only.
    ManagementAddress {
        /// The address.
        address: String,
    },
}

impl PresenceSource {
    /// Whether this source is inventory of the device itself (SEAM-26 INV-NVP-47).
    #[must_use]
    pub fn is_device_evidence(&self) -> bool {
        matches!(
            self,
            Self::TrayInventory { .. } | Self::OperatorInventory { .. }
        )
    }
}

/// One claim about one device, by its inventory name (serial or tray label).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresenceClaim {
    /// The device the claim is about.
    pub device: String,
    /// Where the claim came from.
    pub source: PresenceSource,
}

/// A device's presence status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceStatus {
    /// Inventory of the device itself shows it. Present is not admitted: admission is a separate decision.
    Present,
    /// Only fleet-manager settings or management addresses name it: not counted, no mode, not admitted.
    Unassigned,
}

/// One device's view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceView {
    /// Its status.
    pub status: DeviceStatus,
    /// Its DPU execution mode, only as the tray probe read it; never a fleet manager's setting.
    pub dpu_mode: Option<String>,
}

/// Every named device and its view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PresenceReport {
    devices: BTreeMap<String, DeviceView>,
}

impl PresenceReport {
    /// The physical BlueField count: devices with device evidence only.
    #[must_use]
    pub fn count(&self) -> usize {
        self.devices
            .values()
            .filter(|d| d.status == DeviceStatus::Present)
            .count()
    }

    /// The view of `device`, if any claim names it.
    #[must_use]
    pub fn device(&self, device: &str) -> Option<&DeviceView> {
        self.devices.get(device)
    }

    /// Every named device, in name order.
    pub fn devices(&self) -> impl Iterator<Item = (&str, &DeviceView)> {
        self.devices.iter().map(|(k, v)| (k.as_str(), v))
    }
}

/// Judges `claims` (SEAM-26 INV-NVP-47): a device is `Present` only with device evidence, and its mode comes only from
/// a tray probe; a device named only by fleet-manager settings or management addresses is `Unassigned`, with no mode.
#[must_use]
pub fn bluefield_presence(claims: &[PresenceClaim]) -> PresenceReport {
    let mut devices: BTreeMap<String, DeviceView> = BTreeMap::new();
    for c in claims {
        let view = devices.entry(c.device.clone()).or_insert(DeviceView {
            status: DeviceStatus::Unassigned,
            dpu_mode: None,
        });
        // SEAM-26 INV-NVP-47: only inventory of the device makes it present; a fleet setting or an address never does
        if c.source.is_device_evidence() {
            view.status = DeviceStatus::Present;
        }
        // SEAM-26 INV-NVP-47: the mode is the tray probe's reading, never a fleet manager's setting
        if let PresenceSource::TrayInventory {
            dpu_mode: Some(m), ..
        } = &c.source
        {
            view.dpu_mode = Some(m.clone());
        }
    }
    PresenceReport { devices }
}
