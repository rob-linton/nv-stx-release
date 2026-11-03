//! Node, role and instance base types (SEAM-02 §3.7). `ServiceRole` codes are SEAM-13's certificate field 31
//! values; SEAM-13 and SEAM-11 own what each role may do and how instances are minted.

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;
use crate::generation::InstanceGeneration;
use crate::id::{InstanceId, NodeId};

/// A service role. DM-CBE and SEAM-13 certificate field 31 carry the code; 0 is invalid; codes are append-only.
///
/// Deliberately not `Ord` (codes are not a privilege order) and exhaustive (a new role is a SEAM-02/SEAM-13
/// contract change that every `match` must handle).
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceRole {
    /// The resident agent and management host.
    Agent = 1,
    /// The S3 front end, nv-stx-lb.
    Lb = 2,
    /// The object engine, nv-stx-storage.
    Storage = 3,
    /// The key service, nv-stx-kms.
    Kms = 4,
    /// The console.
    Console = 5,
    /// The device verifier.
    Verifier = 6,
    /// A sandboxed plugin worker.
    PluginWorker = 7,
    /// A TiKV store.
    MetadataTikv = 8,
    /// A PD member.
    MetadataPd = 9,
    /// The HAProxy readiness-probe client, accepted only on SEAM-12 `lb.readiness` (SEAM-13 INV-ID-48).
    Frontend = 10,
}

impl ServiceRole {
    /// Every role, in code order.
    pub const ALL: [Self; 10] = [
        Self::Agent,
        Self::Lb,
        Self::Storage,
        Self::Kms,
        Self::Console,
        Self::Verifier,
        Self::PluginWorker,
        Self::MetadataTikv,
        Self::MetadataPd,
        Self::Frontend,
    ];

    /// The code.
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// The role with code `code`.
    ///
    /// # Errors
    /// `UnknownRepresentation { code }` for 0 and every unregistered code; never mapped to a role.
    pub const fn from_code(code: u16) -> Result<Self, DomainError> {
        Ok(match code {
            1 => Self::Agent,
            2 => Self::Lb,
            3 => Self::Storage,
            4 => Self::Kms,
            5 => Self::Console,
            6 => Self::Verifier,
            7 => Self::PluginWorker,
            8 => Self::MetadataTikv,
            9 => Self::MetadataPd,
            10 => Self::Frontend,
            _ => return Err(DomainError::UnknownRepresentation { code }),
        })
    }
}

impl Cbe for ServiceRole {
    /// The 2-byte variant code, no payload (SEAM-02 §3.16 enum rule).
    fn encode(&self, w: &mut Writer) {
        w.u16(self.code());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Self::from_code(r.u16()?)
    }
}

/// The address of one `(NodeId, ServiceRole)` assignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ServiceInstanceRef {
    /// The card.
    pub node: NodeId,
    /// The role on it.
    pub role: ServiceRole,
}

impl Cbe for ServiceInstanceRef {
    /// `node` (16) then `role` (u16); no struct header (SEAM-02 §3.16; 0.22).
    fn encode(&self, w: &mut Writer) {
        self.node.encode(w);
        self.role.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            node: NodeId::decode(r)?,
            role: ServiceRole::decode(r)?,
        })
    }
}

/// The fenced identity of one service-role instance, carried on the wire (shape from SEAM-11 §3.3; semantics
/// SEAM-11). A restarted, re-admitted or re-authorized instance has a higher `generation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InstanceRef {
    /// The instance.
    pub id: InstanceId,
    /// Its current generation.
    pub generation: InstanceGeneration,
}

impl Cbe for InstanceRef {
    /// `id` (16) then `generation` (u64); no struct header (SEAM-02 §3.16; 0.22).
    fn encode(&self, w: &mut Writer) {
        self.id.encode(w);
        self.generation.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            id: InstanceId::decode(r)?,
            generation: InstanceGeneration::decode(r)?,
        })
    }
}

/// The host class of a D35 `generic-host` node (SEAM-02 §3.7, 0.12; SEAM-11 OD-TOP-26). The text forms are SEAM-19
/// §3.28.1's. Closed and exhaustive: a new class is a SEAM-19 and SEAM-02 contract change that every `match` must
/// handle. Never derived from a product, DMI or model string; never a `DpuClass` (a generic host is not a DPU).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HostClass {
    /// `generic-x86_64-nvme`: an x86_64 host with NVMe on its own PCIe.
    GenericX86_64Nvme,
    /// `generic-aarch64-nvme`: an aarch64 host with NVMe on its own PCIe.
    GenericAarch64Nvme,
}

impl HostClass {
    /// Every class, in declaration order.
    pub const ALL: [Self; 2] = [Self::GenericX86_64Nvme, Self::GenericAarch64Nvme];

    /// The SEAM-19 text form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GenericX86_64Nvme => "generic-x86_64-nvme",
            Self::GenericAarch64Nvme => "generic-aarch64-nvme",
        }
    }

    /// The machine architecture (`uname -m`) a node of this class runs (SEAM-19 binds the class to the node's triple).
    #[must_use]
    pub const fn machine(self) -> &'static str {
        match self {
            Self::GenericX86_64Nvme => "x86_64",
            Self::GenericAarch64Nvme => "aarch64",
        }
    }
}

impl core::fmt::Display for HostClass {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for HostClass {
    type Err = DomainError;

    /// The exact SEAM-19 text form only; any other spelling is `NonCanonicalText`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|c| c.as_str() == s)
            .ok_or(DomainError::NonCanonicalText)
    }
}

/// A deployment role: the view SEAM-11 uses for placement, counting and listener enablement (SEAM-02 §3.7, 0.21).
/// The meaning, the `u8` codes and the text forms are SEAM-11 §3.8's; it is declared here so that L2 `nv-stx-net`
/// and `nv-stx-topology` share one type. Codes are append-only and 0 is invalid. Not a `ServiceRole`: several
/// deployment roles share one process role or have none (SEAM-11 §3.8 mapping).
#[non_exhaustive]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeploymentRole {
    /// `ingress`: nv-stx-lb.
    Ingress = 1,
    /// `storage`: nv-stx-storage execution and persistence.
    Storage = 2,
    /// `metadata-store`: a shared TiKV member.
    MetadataStore = 3,
    /// `metadata-coordinator`: a shared PD member.
    MetadataCoordinator = 4,
    /// `kms`: an nv-stx-kms member.
    Kms = 5,
    /// `rack-telemetry-publisher`: the CP-020 publisher role.
    RackTelemetryPublisher = 6,
    /// `telemetry-baseline`: the CP-020 baseline role.
    TelemetryBaseline = 7,
    /// `frontend`: nv-stx-frontend (HAProxy on a qualified BlueField).
    Frontend = 8,
    /// `verifier`: nv-stx-verifier workers on an admitted card.
    Verifier = 9,
    /// `management`: nv-stx-agent, implicit on every enabled node.
    Management = 10,
    /// `cluster-management`: hosts the cluster management authority (`agent.mgmt.cluster` with CP-023).
    ClusterManagement = 11,
}

impl DeploymentRole {
    /// Every role, in code order.
    pub const ALL: [Self; 11] = [
        Self::Ingress,
        Self::Storage,
        Self::MetadataStore,
        Self::MetadataCoordinator,
        Self::Kms,
        Self::RackTelemetryPublisher,
        Self::TelemetryBaseline,
        Self::Frontend,
        Self::Verifier,
        Self::Management,
        Self::ClusterManagement,
    ];

    /// The SEAM-11 §3.8 code.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The role with code `code`.
    ///
    /// # Errors
    /// `UnknownRepresentation { code }` for 0 and every unlisted code; never mapped to a role (SEAM-11 INV-TOP-51).
    pub const fn from_code(code: u8) -> Result<Self, DomainError> {
        Ok(match code {
            1 => Self::Ingress,
            2 => Self::Storage,
            3 => Self::MetadataStore,
            4 => Self::MetadataCoordinator,
            5 => Self::Kms,
            6 => Self::RackTelemetryPublisher,
            7 => Self::TelemetryBaseline,
            8 => Self::Frontend,
            9 => Self::Verifier,
            10 => Self::Management,
            11 => Self::ClusterManagement,
            _ => {
                return Err(DomainError::UnknownRepresentation { code: code as u16 });
            }
        })
    }

    /// The SEAM-11 §3.8 text form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Storage => "storage",
            Self::MetadataStore => "metadata-store",
            Self::MetadataCoordinator => "metadata-coordinator",
            Self::Kms => "kms",
            Self::RackTelemetryPublisher => "rack-telemetry-publisher",
            Self::TelemetryBaseline => "telemetry-baseline",
            Self::Frontend => "frontend",
            Self::Verifier => "verifier",
            Self::Management => "management",
            Self::ClusterManagement => "cluster-management",
        }
    }
}

impl core::fmt::Display for DeploymentRole {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for DeploymentRole {
    type Err = DomainError;

    /// The exact SEAM-11 text form only; any other spelling is `NonCanonicalText` (SEAM-11 INV-TOP-51).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|r| r.as_str() == s)
            .ok_or(DomainError::NonCanonicalText)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEAM02: &str = include_str!("../../../PLANS/architecture/seams/SEAM-02-domain-model.md");

    /// The roles and codes equal the §3.7 declaration, and exactly codes 1-10 are accepted.
    #[test]
    fn service_role_codes_match_section_3_7() {
        let decl = SEAM02
            .lines()
            .skip_while(|l| !l.starts_with("pub enum ServiceRole"))
            .take_while(|l| !l.starts_with('}'))
            .collect::<Vec<_>>()
            .join(" ");
        for r in ServiceRole::ALL {
            let entry = format!("{:?} = {}", r, r.code());
            assert!(decl.contains(&entry), "§3.7 lacks `{entry}`");
        }
        let accepted: Vec<u16> = (0..=u16::MAX)
            .filter(|c| ServiceRole::from_code(*c).is_ok())
            .collect();
        assert_eq!(accepted, (1..=10).collect::<Vec<_>>());
        assert_eq!(
            ServiceRole::from_code(0),
            Err(DomainError::UnknownRepresentation { code: 0 })
        );
    }

    /// The §3.7 `DeploymentRole` declaration lists every variant with its code, and exactly codes 1-11 parse (the codes
    /// and text forms themselves are SEAM-11 §3.8's; `nv-stx-topology`'s CT-TOP-56 checks them against that table).
    #[test]
    fn deployment_role_matches_section_3_7() {
        let decl = SEAM02
            .lines()
            .skip_while(|l| !l.starts_with("pub enum DeploymentRole"))
            .take_while(|l| !l.starts_with('}'))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            !decl.is_empty(),
            "§3.7 lacks the DeploymentRole declaration"
        );
        for r in DeploymentRole::ALL {
            let entry = format!("{:?} = {},", r, r.code());
            assert!(decl.contains(&entry), "§3.7 lacks `{entry}`");
        }
        let accepted: Vec<u8> = (0..=u8::MAX)
            .filter(|c| DeploymentRole::from_code(*c).is_ok())
            .collect();
        assert_eq!(accepted, (1..=11).collect::<Vec<_>>());
        assert_eq!(
            DeploymentRole::from_code(0),
            Err(DomainError::UnknownRepresentation { code: 0 })
        );
    }

    /// `HostClass` equals SEAM-19 §3.28.1's `generic-host` host classes (parsed from that document, the owner of the
    /// text forms) and the SEAM-02 §3.7 declaration; only the exact spellings parse.
    #[test]
    fn host_class_matches_seam_19_and_section_3_7() {
        const SEAM19: &str =
            include_str!("../../../PLANS/architecture/seams/SEAM-19-deployment-runtime.md");
        let row = SEAM19
            .lines()
            .find(|l| l.starts_with("| `generic-host` |"))
            .expect("SEAM-19 §3.28.1 generic-host row");
        let classes_cell = row.split('|').nth(2).expect("host classes cell");
        let seam19: Vec<&str> = classes_cell.split('`').skip(1).step_by(2).collect();
        let ours: Vec<&str> = HostClass::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(ours, seam19, "SEAM-19 §3.28.1 and HostClass differ");
        let decl = SEAM02
            .lines()
            .find(|l| l.starts_with("pub enum HostClass"))
            .expect("§3.7 HostClass declaration");
        for c in HostClass::ALL {
            assert_eq!(c.as_str().parse::<HostClass>(), Ok(c));
            assert_eq!(c.to_string(), c.as_str());
            assert!(
                decl.contains(&format!("{c:?}")) && decl.contains(c.as_str()),
                "§3.7 lacks {c:?}"
            );
        }
        for bad in [
            "Generic-x86_64-nvme",
            "generic-x86_64-nvme ",
            "generic-x86-64-nvme",
            "bf3_dpu",
            "",
        ] {
            assert_eq!(
                bad.parse::<HostClass>(),
                Err(DomainError::NonCanonicalText),
                "{bad:?}"
            );
        }
        assert_eq!(HostClass::GenericAarch64Nvme.machine(), "aarch64");
    }

    #[test]
    fn ct_dm_22_service_role_cbe() {
        assert_eq!(ServiceRole::Kms.to_cbe_vec(), [0, 4]);
        assert_eq!(
            ServiceRole::from_cbe_slice(&[0, 10]),
            Ok(ServiceRole::Frontend)
        );
        assert_eq!(
            ServiceRole::from_cbe_slice(&[0, 11]),
            Err(DomainError::UnknownRepresentation { code: 11 })
        );
    }
}
