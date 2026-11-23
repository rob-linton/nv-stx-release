//! Pool discovery types (SEAM-04 §3.2) and the classification rules that belong to them.
//!
//! Discovery is read-only: a `StorageDiscovery` is reported to the management host and never acted on (CT-PF-30). The
//! code values come from `nv_stx_format::desc` (§3.10), so this crate declares no second copy of them.

pub use nv_stx_format::desc::{AttachmentClass, MediaClass, Qualification};

/// The NVMe-oF fabric a host-exported device is reached through (§3.2 step 3 table, 0.4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FabricTransport {
    Rdma,
    Tcp,
    Fc,
    /// nvme-loop: a software target in the same kernel; not DPU-owned media, so grouped with host-exported.
    Loop,
}

/// How the device is reached (§3.2 step 3, §3.10 `attachment`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Attachment {
    DpuPcie,
    DpuHba,
    HostExported { transport: FabricTransport },
    Unknown,
}

impl Attachment {
    /// The §3.10 code class of this attachment.
    pub fn class(self) -> AttachmentClass {
        match self {
            Self::DpuPcie => AttachmentClass::DpuPcie,
            Self::DpuHba => AttachmentClass::DpuHba,
            Self::HostExported { .. } => AttachmentClass::HostExported,
            Self::Unknown => AttachmentClass::Unknown,
        }
    }

    /// The qualification discovery reports for this attachment (§3.2 step 3 table, 0.4).
    pub fn discovery_qualification(self) -> Qualification {
        match self {
            // SEAM-04 INV-PF-42: a host-exported or host-serviced device is development-only, never production
            Self::HostExported { .. } => Qualification::DevelopmentOnly,
            // SEAM-04 INV-PF-32: discovery never reports production; that needs a qualified flush profile (§3.15),
            // which is not a discovery result
            Self::DpuPcie | Self::DpuHba | Self::Unknown => Qualification::Unqualified,
        }
    }

    /// Whether this attachment is one of the DPU-owned values (`dpu-pcie`, `dpu-hba`) that SEAM-19 INV-DEP-47 and
    /// SEAM-26 field 11 `qualification_eligible` refer to. Those seams own the field; this is only its input.
    pub fn is_dpu_owned(self) -> bool {
        matches!(self, Self::DpuPcie | Self::DpuHba)
    }
}

/// Kind of the device identity bytes (§3.2 step 2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceIdKind {
    /// No stable identity was read (the identity bytes are empty).
    None,
    Nguid,
    Eui64,
    Wwn,
}

/// Physical device identity: kind plus bytes (NGUID/EUI-64/WWN) and serial (§3.2 step 2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceIdentity {
    pub kind: DeviceIdKind,
    pub id: Vec<u8>,
    pub serial: String,
}

/// What discovery found at `nv-stx/POOL.desc` under the mount (§3.2 step 4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescriptorPresence {
    None,
    Ours { pool_id: [u8; 16], generation: u64 },
    Foreign { cluster_id: [u8; 16] },
}

/// Why a device is never a candidate for enrollment (§3.2 Never-candidates table).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exclusion {
    RootOrOsState,
    TrayCacheOrBoot,
    NotEnrolledForCoHosting,
    OtherOwner,
}

/// Where a reported fs UUID came from (§3.2 step 2, 0.6; OD-PF-22).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UuidSource {
    /// udev's probe (`ID_FS_UUID` of the mounted device number). Informational: the authoritative superblock read is
    /// the helper's, inside provision, adopt and MountPool.
    Udev,
}

/// An fs UUID as discovery reports it, with its source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReportedUuid {
    pub uuid: [u8; 16],
    pub source: UuidSource,
}

/// One discovery result (§3.2), served as node `/storage-discoveries` (SEAM-17).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageDiscovery {
    /// Configuration reference only, never an identity (INV-PF-10).
    pub mount_ref: String,
    /// `None` when udev has no usable record: absent, never guessed (§3.2 step 2, 0.6).
    pub fs_uuid: Option<ReportedUuid>,
    pub device: DeviceIdentity,
    pub attachment: Attachment,
    pub size_bytes: u64,
    pub free_bytes: u64,
    /// A guess; the operator confirms.
    pub media_class: MediaClass,
    pub descriptor: DescriptorPresence,
    /// Non-nv-stx entries exist at the mount root.
    pub occupied: bool,
    pub qualification: Qualification,
    /// `Some(_)` means approve, provision and adopt are refused (INV-PF-44, INV-PF-45).
    pub excluded: Option<Exclusion>,
}

impl StorageDiscovery {
    /// Whether approve/provision/adopt may even be considered for this device.
    pub fn enrollable(&self) -> bool {
        // SEAM-04 INV-PF-44: an excluded device (root/OS state, tray cache/boot, another owner) is never enrolled
        self.excluded.is_none()
    }
}

/// What the pool was registered with (SEAM-03 routing state; §3.2 registration). `attachment` is the attachment
/// observed at open, after the caller checked it against the registered class (§3.21a, 0.13).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PoolRegistration {
    pub cluster_id: [u8; 16],
    pub node_id: [u8; 16],
    pub pool_id: [u8; 16],
    pub fs_uuid: [u8; 16],
    pub attachment: Attachment,
    /// (q192 G5) The `POOL.desc` `pool_generation` the registration names, when its source records one (SEAM-03's
    /// infrastructure Pool `0x08` record does; the signed catalog's `pools[]` row does not): `open` refuses a
    /// descriptor at any other generation. `None` checks no generation.
    pub pool_generation: Option<u64>,
}

/// The `open` subset of §3.21 `PoolLifecycle` (§3.21a, 0.13): bind one registered pool on this node and return the
/// store over it. Every §3.4 "before the first write" check runs before the first write, and the pool's exclusive
/// `LOCK` is held for as long as the returned pool lives (INV-PF-10, INV-PF-36). Like the other §3.21a futures, v1
/// does its blocking I/O on the polling thread.
pub trait PoolLifecycle: Send + Sync + 'static {
    type Pool: crate::store::EncodedStore;

    /// Opens the pool `reg` names at `mount_ref`. `mount_ref` is a configuration reference, never an identity
    /// (INV-PF-10): the mount is identified by what the opened descriptor reports.
    fn open(
        &self,
        mount_ref: &std::path::Path,
        reg: &PoolRegistration,
    ) -> impl Future<Output = Result<Self::Pool, crate::store::PfError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Attachment; 7] = [
        Attachment::DpuPcie,
        Attachment::DpuHba,
        Attachment::HostExported {
            transport: FabricTransport::Rdma,
        },
        Attachment::HostExported {
            transport: FabricTransport::Tcp,
        },
        Attachment::HostExported {
            transport: FabricTransport::Fc,
        },
        Attachment::HostExported {
            transport: FabricTransport::Loop,
        },
        Attachment::Unknown,
    ];

    /// No attachment yields `production` at discovery, and exactly the host-exported ones yield development-only.
    #[test]
    fn discovery_never_reports_production() {
        for a in ALL {
            let q = a.discovery_qualification();
            assert_ne!(q, Qualification::Production, "{a:?}");
            assert_eq!(
                q == Qualification::DevelopmentOnly,
                a.class() == AttachmentClass::HostExported,
                "{a:?}"
            );
        }
    }

    /// The DPU-owned set is exactly `dpu-pcie` and `dpu-hba` (SEAM-19 L2051, copied as the independent source).
    #[test]
    fn dpu_owned_is_exactly_pcie_and_hba() {
        let owned: Vec<_> = ALL.into_iter().filter(|a| a.is_dpu_owned()).collect();
        assert_eq!(owned, vec![Attachment::DpuPcie, Attachment::DpuHba]);
        assert_eq!(
            owned.iter().map(|a| a.class().code()).collect::<Vec<_>>(),
            vec![1, 2]
        );
    }
}
