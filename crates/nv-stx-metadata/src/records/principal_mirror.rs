//! SEAM-03 OD-MD-24 (a): the namespace's principal mirror, PolicyStripe `0x05` with `scope_kind` `0x03` (Principal),
//! `scope_id` = the principal, stripe 0 ([`crate::authority::PrincipalMirrorKey`]). One row per (namespace,
//! principal): the `PrincipalMirror(p)` guard generation (SEAM-14 §3.12, guard kind `0x0005`) and, fenced by it, the
//! principal's kind, home and membership state in this namespace (§3.16 "The principal's facts", 0.32), which
//! `LookupCredential` adds to its answer. A change of any fact bumps the generation (OD-MD-24's rule).
//!
//! Decoding goes through [`super::publication::decode_body`]: wire decode, the canonical re-encode check (R4), then
//! [`Body::check`]. Every value is explicit: a zero enum code, a missing tenant for a tenant home or a tenant for a
//! system home is `MD_VALUE_MALFORMED`, never a default. The body names its own principal, and a reader refuses a body
//! stored under another principal's key (R9's rule, [`crate::authority::Record::self_key`]).
//!
//! Pilot status (S1.14 task 3, the multipart pattern): `0x0312` is this pilot's allocation in MD's `0x03xx` range.
//! The §3.6.11 table row, a `principal-mirror.v1.proto`, the generated `key-layout.v1.toml` `schemas` entry and
//! reference-laid golden fixtures are owed with the seam text (the daily docs PR); until then this file is the only
//! definition of the bytes.

use super::publication::{Body, bad, id, required_enum};
use crate::error::MdCodecError;
use nv_stx_types::id::{PrincipalId, TenantId};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};

/// `schema_id` of [`PrincipalMirror`] (pilot allocation, see the module note).
pub const PRINCIPAL_MIRROR_SCHEMA_ID: u16 = 0x0312;
/// `schema_version` of [`PrincipalMirror`].
pub const PRINCIPAL_MIRROR_SCHEMA_VERSION: u16 = 1;

/// SEAM-02 §3.6 `PrincipalKind`, as a proto3 code (0 refused).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum PrincipalKindCode {
    Unspecified = 0,
    LocalUser = 1,
    ServiceAccount = 2,
    MappedExternal = 3,
    ServiceIdentity = 4,
    NodeMaintenance = 5,
}

/// SEAM-02 §3.6 `PrincipalHome`'s variant, as a proto3 code (0 refused).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum HomeCode {
    Unspecified = 0,
    System = 1,
    Tenant = 2,
}

/// The principal's membership state in the row's namespace, as a proto3 code (0 refused). `Active` only when the
/// principal and its membership are both active.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum MembershipCode {
    Unspecified = 0,
    Active = 1,
    Inactive = 2,
}

/// The principal mirror body v1 (pilot `0x0312`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PrincipalMirror {
    /// The principal this row mirrors: 16 bytes, equal to the key's `scope_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub principal_id: Vec<u8>,
    /// The `PrincipalMirror(p)` guard generation, ≥ 1.
    #[prost(uint64, tag = "2")]
    pub generation: u64,
    #[prost(enumeration = "PrincipalKindCode", tag = "3")]
    pub kind: i32,
    #[prost(enumeration = "HomeCode", tag = "4")]
    pub home: i32,
    /// The home tenant: 16 bytes exactly for a tenant home, empty for a system home.
    #[prost(bytes = "vec", tag = "5")]
    pub home_tenant: Vec<u8>,
    #[prost(enumeration = "MembershipCode", tag = "6")]
    pub membership: i32,
}

impl PrincipalMirror {
    /// The row of `principal` at `generation` with these facts.
    #[must_use]
    pub fn new(
        principal: &PrincipalId,
        generation: u64,
        kind: PrincipalKind,
        home: PrincipalHome,
        active: bool,
    ) -> Self {
        let (home, home_tenant) = match home {
            PrincipalHome::System => (HomeCode::System, Vec::new()),
            PrincipalHome::Tenant(t) => (HomeCode::Tenant, t.as_bytes().to_vec()),
        };
        Self {
            principal_id: principal.as_bytes().to_vec(),
            generation,
            kind: kind_code(kind) as i32,
            home: home as i32,
            home_tenant,
            membership: if active {
                MembershipCode::Active
            } else {
                MembershipCode::Inactive
            } as i32,
        }
    }

    /// The mirrored principal.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` when `principal_id` is not a `PrincipalId`.
    pub fn principal(&self) -> Result<PrincipalId, MdCodecError> {
        let b: [u8; 16] = self
            .principal_id
            .as_slice()
            .try_into()
            .map_err(|_| bad("principal_id is not 16 bytes"))?;
        PrincipalId::from_bytes(b).map_err(|_| bad("principal_id is not a PrincipalId"))
    }

    /// The principal's kind.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an unlisted or zero code.
    pub fn principal_kind(&self) -> Result<PrincipalKind, MdCodecError> {
        Ok(
            match required_enum::<PrincipalKindCode>(self.kind, "kind is not a listed kind")? {
                PrincipalKindCode::LocalUser => PrincipalKind::LocalUser,
                PrincipalKindCode::ServiceAccount => PrincipalKind::ServiceAccount,
                PrincipalKindCode::MappedExternal => PrincipalKind::MappedExternal,
                PrincipalKindCode::ServiceIdentity => PrincipalKind::ServiceIdentity,
                PrincipalKindCode::NodeMaintenance => PrincipalKind::NodeMaintenance,
                PrincipalKindCode::Unspecified => return Err(bad("kind is 0")),
            },
        )
    }

    /// The principal's home.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an unlisted or zero code, or a `home_tenant` that disagrees with it.
    pub fn principal_home(&self) -> Result<PrincipalHome, MdCodecError> {
        match required_enum::<HomeCode>(self.home, "home is not a listed home")? {
            HomeCode::System if self.home_tenant.is_empty() => Ok(PrincipalHome::System),
            HomeCode::Tenant => {
                let b: [u8; 16] = self
                    .home_tenant
                    .as_slice()
                    .try_into()
                    .map_err(|_| bad("home_tenant is not 16 bytes"))?;
                Ok(PrincipalHome::Tenant(
                    TenantId::from_bytes(b).map_err(|_| bad("home_tenant is not a TenantId"))?,
                ))
            }
            _ => Err(bad("home_tenant disagrees with home")),
        }
    }

    /// Whether the principal and its membership in the row's namespace are both active.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an unlisted or zero code.
    pub fn membership_active(&self) -> Result<bool, MdCodecError> {
        Ok(
            match required_enum::<MembershipCode>(self.membership, "membership is not listed")? {
                MembershipCode::Active => true,
                MembershipCode::Inactive => false,
                MembershipCode::Unspecified => return Err(bad("membership is 0")),
            },
        )
    }
}

fn kind_code(k: PrincipalKind) -> PrincipalKindCode {
    match k {
        PrincipalKind::LocalUser => PrincipalKindCode::LocalUser,
        PrincipalKind::ServiceAccount => PrincipalKindCode::ServiceAccount,
        PrincipalKind::MappedExternal => PrincipalKindCode::MappedExternal,
        PrincipalKind::ServiceIdentity => PrincipalKindCode::ServiceIdentity,
        PrincipalKind::NodeMaintenance => PrincipalKindCode::NodeMaintenance,
        // an extension job (WP-D2-05 slice 1) is never mirrored: it holds no credential. Code 0 fails the body's own
        // check, so such a row is refused at encode and never stored (INV-MD-38)
        // nor is a backup writer (S4.18 T2-1c): an in-memory system principal with no credential and no wire code
        PrincipalKind::ExtensionJob | PrincipalKind::BackupWriter => PrincipalKindCode::Unspecified,
    }
}

impl Body for PrincipalMirror {
    const SCHEMA_ID: u16 = PRINCIPAL_MIRROR_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: every value explicit; never a default generation, kind, home or membership
        id(
            &self.principal_id,
            "principal_id is not a 16-byte non-zero id",
        )?;
        self.principal()?;
        if self.generation == 0 {
            return Err(bad("generation is 0"));
        }
        self.principal_kind()?;
        self.principal_home()?;
        self.membership_active()?;
        Ok(())
    }
}
