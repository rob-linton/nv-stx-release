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

/// The fenced identity of one service-role instance, carried on the wire (shape from SEAM-11 §3.3; semantics
/// SEAM-11). A restarted, re-admitted or re-authorized instance has a higher `generation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InstanceRef {
    /// The instance.
    pub id: InstanceId,
    /// Its current generation.
    pub generation: InstanceGeneration,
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
