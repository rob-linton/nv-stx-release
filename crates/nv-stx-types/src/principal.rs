//! Principal and authority types (SEAM-02 §3.6): `CredentialRef`, and since 0.16 `AuthorityScope`, `PrincipalKind`,
//! `PrincipalHome` and `PrincipalContext`. SEAM-14 owns what a credential authenticates and when its generation
//! advances; a principal is an explicit product principal, never derived from a name or an email (ADMIN §3.1 L116).

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;
use crate::generation::CredentialGeneration;
use crate::id::{ClusterId, ConsoleId, CredentialId, NodeId, PrincipalId, TenantId};

/// Which authority a request acts under (SEAM-02 §3.6; ADMIN §1.1 L34; MKT §9 L283). Wire values 1, 2 and 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthorityScope {
    /// One node's local authority (wire value 1).
    Node(NodeId),
    /// The cluster's authority (wire value 2).
    Cluster(ClusterId),
    /// A console's own scope (wire value 3; [PROPOSED], SEAM-17 OD-MGT-12, SEAM-14 OD-AUZ-18, SEAM-23 OD-CON-05).
    Console(ConsoleId),
}

impl AuthorityScope {
    /// The registered wire value (SEAM-02 §3.6).
    pub const fn wire_value(&self) -> u16 {
        match self {
            Self::Node(_) => 1,
            Self::Cluster(_) => 2,
            Self::Console(_) => 3,
        }
    }
}

/// What kind of principal acted (SEAM-02 §3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrincipalKind {
    /// A local user account.
    LocalUser,
    /// A service account.
    ServiceAccount,
    /// An external identity mapped to an explicit product principal (MVP §1 L18).
    MappedExternal,
    /// A service identity (SEAM-13).
    ServiceIdentity,
    /// A node-maintenance principal.
    NodeMaintenance,
    /// (Interim, WP-D2-05 slice 1; XO ruling, 9 November 2026) An extension job publishing derived output: keyed by
    /// the extension's release digest and binding, homed in the source namespace's tenant, never a node authority. Its
    /// shape is SEAM-14's to confirm (nv-stx7); the kernel mints it only through `mint_job_context`.
    ExtensionJob,
}

/// Where a principal lives: the system, or one tenant; never a namespace (SEAM-02 INV-DM-30).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrincipalHome {
    /// A system principal.
    System,
    /// A principal of one tenant.
    Tenant(TenantId),
}

/// The authenticated principal a request acts as (SEAM-02 §3.6). Built by the authentication path (SEAM-14) and
/// carried, immutable, in the kernel-minted `RequestContext`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PrincipalContext {
    /// The product principal.
    pub principal: PrincipalId,
    /// Its kind.
    pub kind: PrincipalKind,
    /// Its home: system or one tenant, never a namespace (INV-DM-30).
    pub home: PrincipalHome,
    /// The credential it authenticated with, and the generation checked.
    pub credential: CredentialRef,
    /// The authority it acts under.
    pub authority: AuthorityScope,
}

/// The credential a principal authenticated with: the credential's ID and the generation it was checked at
/// (SEAM-02 §3.6 `PrincipalContext.credential`). DM-CBE: the 16 ID bytes then the generation u64, 24 bytes, no struct
/// header (an embedded value, §3.13 `principal` row, §3.16).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CredentialRef {
    /// The credential (kind `cr`, 0x0018).
    pub id: CredentialId,
    /// The credential generation at authentication (SEAM-02 §3.8).
    pub generation: CredentialGeneration,
}

// SEAM-02 INV-DM-42: one encoding per value; `0x0000` and every unlisted code are refused, never mapped (§3.16, 0.24)
impl Cbe for PrincipalKind {
    fn encode(&self, w: &mut Writer) {
        w.u16(match self {
            Self::LocalUser => 0x0001,
            Self::ServiceAccount => 0x0002,
            Self::MappedExternal => 0x0003,
            Self::ServiceIdentity => 0x0004,
            Self::NodeMaintenance => 0x0005,
            Self::ExtensionJob => 0x0006,
        });
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        match r.u16()? {
            0x0001 => Ok(Self::LocalUser),
            0x0002 => Ok(Self::ServiceAccount),
            0x0003 => Ok(Self::MappedExternal),
            0x0004 => Ok(Self::ServiceIdentity),
            0x0005 => Ok(Self::NodeMaintenance),
            0x0006 => Ok(Self::ExtensionJob),
            _ => Err(DomainError::MalformedEncoding),
        }
    }
}

// SEAM-02 INV-DM-30: a home is the system or one tenant; there is no code for a namespace (§3.16, 0.24)
impl Cbe for PrincipalHome {
    fn encode(&self, w: &mut Writer) {
        match self {
            Self::System => w.u16(0x0001),
            Self::Tenant(t) => {
                w.u16(0x0002);
                t.encode(w);
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        match r.u16()? {
            0x0001 => Ok(Self::System),
            0x0002 => Ok(Self::Tenant(TenantId::decode(r)?)),
            _ => Err(DomainError::MalformedEncoding),
        }
    }
}

// SEAM-02 INV-DM-42: the §3.6 wire value, then that scope's ID (§3.16, 0.24)
impl Cbe for AuthorityScope {
    fn encode(&self, w: &mut Writer) {
        w.u16(self.wire_value());
        match self {
            Self::Node(id) => id.encode(w),
            Self::Cluster(id) => id.encode(w),
            Self::Console(id) => id.encode(w),
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        match r.u16()? {
            1 => Ok(Self::Node(NodeId::decode(r)?)),
            2 => Ok(Self::Cluster(ClusterId::decode(r)?)),
            3 => Ok(Self::Console(ConsoleId::decode(r)?)),
            _ => Err(DomainError::MalformedEncoding),
        }
    }
}

impl Cbe for PrincipalContext {
    /// `principal` (16), `kind`, `home`, `credential` (24), `authority`; no struct header (§3.16, 0.24).
    fn encode(&self, w: &mut Writer) {
        self.principal.encode(w);
        self.kind.encode(w);
        self.home.encode(w);
        self.credential.encode(w);
        self.authority.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            principal: PrincipalId::decode(r)?,
            kind: PrincipalKind::decode(r)?,
            home: PrincipalHome::decode(r)?,
            credential: CredentialRef::decode(r)?,
            authority: AuthorityScope::decode(r)?,
        })
    }
}

impl Cbe for CredentialRef {
    fn encode(&self, w: &mut Writer) {
        self.id.encode(w);
        self.generation.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            id: CredentialId::decode(r)?,
            generation: CredentialGeneration::decode(r)?,
        })
    }
}
