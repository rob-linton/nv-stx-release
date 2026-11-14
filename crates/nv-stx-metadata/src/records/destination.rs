//! SEAM-03 §3.6 / SEAM-16 §3.8, §3.24 (S4.18 B3a; SEAM-16 owner nv-stx6's ruling of 14 November 2026): the Destination
//! `0x0E` body v1 (`schema_id` 0x0336, a pilot allocation in MD's `0x03xx` range), the hand-written prost mirror of
//! `schemas/records/md/destination.v1.proto`.
//!
//! One outbound connector destination of a namespace: the SEAM-12 `EgressGrant` it dials under and the subset of
//! SEAM-16's `ConnectorEgressPolicy` the broker enforces per request. The future `nv-stx-extension::broker::egress` maps
//! this record onto `ConnectorEgressPolicy`; nothing here is defined twice. A CP-005 backup destination (purpose E-11)
//! also carries the SEAM-24 `DestinationProfile` as opaque bytes ([`Destination::backup_profile`]): MD never decodes
//! them; `nv-stx-backup` does (the edge is backup → metadata, never the reverse).
//!
//! The tenant and namespace are the value header's (INV-MD-05): the policy's `namespace` is the scope the record is
//! read under, never a body field, so a destination of another namespace is never read under this scope.
//!
//! Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`]: wire decode,
//! the canonical re-encode check (R4), then [`Body::check`] (R1, R2); every refusal is `MD_VALUE_MALFORMED`. Rules
//! (nv-stx6's ruling): an owner is `Provider("cp-NNN")` or `Binding(BindingId)`, and it and the purpose are copies that
//! must equal the referenced grant's once grants are stored (the broker checks equality, never prefers one); the purpose
//! is a registered E-code (v1: E-11 only); `account` is reserved and must be absent; the method set is a non-empty set
//! of known bits; the path prefix is a canonical absolute path compared by bytes; the credential is a reference, never
//! a value; the credential mode is `Injected`; every limit and the generation are ≥ 1; the backup profile is present
//! exactly when the purpose is E-11.

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the Destination body (pilot allocation).
pub const DESTINATION_SCHEMA_ID: u16 = 0x0336;
/// `schema_version` of the Destination body.
pub const DESTINATION_SCHEMA_VERSION: u16 = 1;

/// Owner kind 1: a product provider process, `Provider("cp-NNN")`.
pub const OWNER_PROVIDER: u32 = 1;
/// Owner kind 2: a plugin binding, `Binding(BindingId)`.
pub const OWNER_BINDING: u32 = 2;

/// SEAM-12 egress purpose E-11, CP-005 backup destinations (the only purpose v1 admits).
pub const PURPOSE_E11_BACKUP: u32 = 11;

/// HTTP method bits of [`Destination::methods`] (append-only).
pub const METHOD_GET: u32 = 0x01;
/// `HEAD`.
pub const METHOD_HEAD: u32 = 0x02;
/// `PUT`.
pub const METHOD_PUT: u32 = 0x04;
/// `POST`.
pub const METHOD_POST: u32 = 0x08;
/// `DELETE`.
pub const METHOD_DELETE: u32 = 0x10;
const METHODS_KNOWN: u32 = METHOD_GET | METHOD_HEAD | METHOD_PUT | METHOD_POST | METHOD_DELETE;

/// Credential mode 1: the broker adds the credential; the caller never sees the secret (SEAM-16 §3.24). Mode 2,
/// `ScopedTokenToWorker`, is reserved (OD-EXT-10) and refused in v1, as is 0.
pub const CREDENTIAL_INJECTED: u32 = 1;

/// A secret reference's scope: the namespace (the only one a namespace destination may name; a namespace secret is
/// never promoted to a system credential, SEAM-16 §3.24).
pub const SECRET_SCOPE_NAMESPACE: u32 = 1;

/// The longest path prefix, in bytes.
pub const MAX_PATH_PREFIX: usize = 1024;

/// A secret reference `(scope, ref_id, version)`: never the value.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SecretRef {
    /// [`SECRET_SCOPE_NAMESPACE`].
    #[prost(uint32, tag = "1")]
    pub scope: u32,
    /// The SecretReference `0x0D` row's ID, 16 B.
    #[prost(bytes = "vec", tag = "2")]
    pub ref_id: Vec<u8>,
    /// ≥ 1.
    #[prost(uint64, tag = "3")]
    pub version: u64,
}

/// Destination body, family `0x0E`, keyed `(dest_id)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Destination {
    /// The destination ID, 16 B; equal to the key's `dest_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub dest_id: Vec<u8>,
    /// The SEAM-12 `EgressGrantId` (SEAM-02 0x0049 `xg`), 16 B.
    #[prost(bytes = "vec", tag = "2")]
    pub egress_grant: Vec<u8>,
    /// [`OWNER_PROVIDER`] or [`OWNER_BINDING`]; a copy of the grant's owner.
    #[prost(uint32, tag = "3")]
    pub owner_kind: u32,
    /// `cp-NNN` exactly when the owner kind is [`OWNER_PROVIDER`], else empty.
    #[prost(string, tag = "4")]
    pub owner_provider: String,
    /// The BindingId, 16 B, exactly when the owner kind is [`OWNER_BINDING`], else empty.
    #[prost(bytes = "vec", tag = "5")]
    pub owner_binding: Vec<u8>,
    /// A registered SEAM-12 egress purpose number (v1: [`PURPOSE_E11_BACKUP`]); a copy of the grant's purpose.
    #[prost(uint32, tag = "6")]
    pub purpose: u32,
    /// A non-empty set of the `METHOD_*` bits.
    #[prost(uint32, tag = "7")]
    pub methods: u32,
    /// The canonical absolute path prefix every request must fall under, compared by bytes.
    #[prost(string, tag = "8")]
    pub path_prefix: String,
    /// Reserved (SEAM-16 §3.24 `account`): absent in v1; a present one is refused, never dropped.
    #[prost(string, optional, tag = "9")]
    pub account: Option<String>,
    /// The credential reference, or absent (a destination that needs none, such as `DevelopmentLoopback`).
    #[prost(message, optional, tag = "10")]
    pub credential: Option<SecretRef>,
    /// [`CREDENTIAL_INJECTED`].
    #[prost(uint32, tag = "11")]
    pub credential_mode: u32,
    /// ≥ 1.
    #[prost(uint64, tag = "12")]
    pub max_request_bytes: u64,
    /// ≥ 1.
    #[prost(uint64, tag = "13")]
    pub max_response_bytes: u64,
    /// ≥ 1.
    #[prost(uint32, tag = "14")]
    pub timeout_ms: u32,
    /// ≥ 1; every writer advances it on every change.
    #[prost(uint64, tag = "15")]
    pub generation: u64,
    /// The SEAM-24 `DestinationProfile` v1 bytes, opaque to MD: non-empty exactly when the purpose is E-11.
    #[prost(bytes = "vec", tag = "16")]
    pub backup_profile: Vec<u8>,
}

/// `cp-` followed by exactly three ASCII digits.
fn provider_code(s: &str) -> bool {
    s.len() == 6
        && s.strip_prefix("cp-")
            .is_some_and(|n| n.bytes().all(|c| c.is_ascii_digit()))
}

/// 1..=[`MAX_PATH_PREFIX`] bytes, starting with `/`, no `.` or `..` segment, no `//`, no NUL or control character.
fn canonical_path(p: &str) -> bool {
    if p.is_empty() || p.len() > MAX_PATH_PREFIX || !p.starts_with('/') || p.contains("//") {
        return false;
    }
    if p.chars().any(char::is_control) {
        return false;
    }
    !p.split('/').any(|seg| seg == "." || seg == "..")
}

impl Body for Destination {
    const SCHEMA_ID: u16 = DESTINATION_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.dest_id,
            "destination dest_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.egress_grant,
            "destination egress_grant is not a 16-byte non-zero id",
        )?;
        match self.owner_kind {
            OWNER_PROVIDER
                if provider_code(&self.owner_provider) && self.owner_binding.is_empty() => {}
            OWNER_BINDING if self.owner_provider.is_empty() => id(
                &self.owner_binding,
                "destination owner_binding is not a 16-byte non-zero id",
            )?,
            _ => {
                return Err(bad(
                    "destination owner is not Provider(cp-NNN) or Binding(id)",
                ));
            }
        }
        if self.purpose != PURPOSE_E11_BACKUP {
            return Err(bad(
                "destination purpose is not a registered egress purpose",
            ));
        }
        if self.methods == 0 || self.methods & !METHODS_KNOWN != 0 {
            return Err(bad(
                "destination methods are empty or name an unknown method",
            ));
        }
        if !canonical_path(&self.path_prefix) {
            return Err(bad(
                "destination path_prefix is not a canonical absolute path",
            ));
        }
        if self.account.is_some() {
            return Err(bad("destination account is reserved"));
        }
        if let Some(c) = &self.credential {
            if c.scope != SECRET_SCOPE_NAMESPACE || c.version == 0 {
                return Err(bad(
                    "destination credential is not a namespace secret reference",
                ));
            }
            id(
                &c.ref_id,
                "destination credential ref_id is not a 16-byte non-zero id",
            )?;
        }
        if self.credential_mode != CREDENTIAL_INJECTED {
            return Err(bad("destination credential_mode is not Injected"));
        }
        if self.max_request_bytes == 0
            || self.max_response_bytes == 0
            || self.timeout_ms == 0
            || self.generation == 0
        {
            return Err(bad("destination limit or generation is 0"));
        }
        if self.backup_profile.is_empty() == (self.purpose == PURPOSE_E11_BACKUP) {
            return Err(bad(
                "destination backup_profile is not present exactly for E-11",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "destination_tests.rs"]
mod tests;
