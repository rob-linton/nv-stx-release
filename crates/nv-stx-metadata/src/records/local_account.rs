//! SEAM-03 §3.4.6 / SEAM-14 §3.4 (S1.18 cluster-session issuer, codecs slice): the product realm's local account
//! bodies, the hand-written prost mirror of `schemas/records/md/local-account.v1.proto`.
//!
//! - [`LoginNameEntry`], PrincipalByLoginName `0x05` (`schema_id` 0x0336), AdminScope System, keyed
//!   `(realm_id, login_name)` ([`crate::authority::LoginNameKey`]); its value names the principal, the credential and
//!   the principal's home scope.
//! - [`LocalCredentialBody`], LocalCredential `0x25` (0x0337), under the principal's home scope, keyed
//!   `(principal_id, credential_id)` ([`crate::authority::LocalCredentialKey`]): SEAM-14 `LocalCredentialRecord`
//!   (`nv_stx_auth::local`), whose Argon2id verifier is never printed ([`LocalCredentialBody`]'s `Debug` redacts it).
//! - [`ProductRealmBody`], ProductRealm `0x03` (0x0338), AdminScope System, keyed `(realm_id)`
//!   ([`crate::authority::ProductRealmKey`]).
//!
//! Layout (nv-stx5's SEAM-03 ruling and the XO's of 13 November 2026): `0x03` and `0x05` at System, `0x25` (and the
//! principal's `0x04`) at the principal's home, e.g. `Tenant(t)`. Login name and verifier stay out of `0x04` (nv-stx7's
//! SEAM-14 ruling Q1), so no row `session_resolve` reads carries a verifier. Each body is owner-stamped by CP-019 (the
//! §3.5 header) and key-checked on decode (`Record::self_key` / `Record::owns_key` in [`crate::authority`]); a foreign
//! or malformed row decodes to an error, which the account lookup answers exactly like an unknown login (SEAM-14 §3.8
//! placement rule). Nothing here reads or writes the store: P9 9b-3 writes the root's rows, S1.18's account lookup
//! reads them (later slices).

use core::fmt;

use super::publication::{Body, bad, id, opt_id};
use crate::error::MdCodecError;

/// `schema_id` of the LoginNameEntry body (nv-stx's SEAM-03 grant, 13 November 2026).
pub const LOGIN_NAME_ENTRY_SCHEMA_ID: u16 = 0x0336;
/// `schema_id` of the LocalCredential body.
pub const LOCAL_CREDENTIAL_SCHEMA_ID: u16 = 0x0337;
/// `schema_id` of the ProductRealm body.
pub const PRODUCT_REALM_SCHEMA_ID: u16 = 0x0338;
/// `schema_version` of all three bodies.
pub const LOCAL_ACCOUNT_SCHEMA_VERSION: u16 = 1;

/// Credential state `Active` (SEAM-14 `CredentialState`).
pub const CREDENTIAL_ACTIVE: u32 = 1;
/// Credential state `Disabled`.
pub const CREDENTIAL_DISABLED: u32 = 2;
/// Credential state `Revoked` (final).
pub const CREDENTIAL_REVOKED: u32 = 3;
/// Realm state `Active`: its local accounts may log in.
pub const REALM_ACTIVE: u32 = 1;
/// Realm state `Disabled`: no login in this realm.
pub const REALM_DISABLED: u32 = 2;
/// The longest stored verifier, in bytes (SEAM-14 §3.19's verifier bound; the policy ceiling's longest PHC is 99).
pub const MAX_VERIFIER_LEN: usize = 128;

/// PrincipalByLoginName `0x05` body: the login name's principal and credential, and the principal's home.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct LoginNameEntry {
    /// 16 B PrincipalId, non-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub principal_id: Vec<u8>,
    /// 16 B CredentialId, non-zero: the LocalCredential `0x25` row's.
    #[prost(bytes = "vec", tag = "2")]
    pub credential_id: Vec<u8>,
    /// The principal's AdministrativeScope: empty = System, else a 16 B TenantId (`0x04` and `0x25` live there).
    #[prost(bytes = "vec", tag = "3")]
    pub home_tenant_id: Vec<u8>,
}

/// LocalCredential `0x25` body: SEAM-14 `LocalCredentialRecord`. The verifier is never printed: `Debug` redacts it and
/// the type is SEAM-18 never-emit.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct LocalCredentialBody {
    /// 16 B CredentialId, non-zero (kind `LocalPassword`); equal to the key's.
    #[prost(bytes = "vec", tag = "1")]
    pub credential_id: Vec<u8>,
    /// 16 B PrincipalId, non-zero; equal to the key's.
    #[prost(bytes = "vec", tag = "2")]
    pub principal_id: Vec<u8>,
    /// 16 B RealmId, non-zero: the product realm the credential belongs to.
    #[prost(bytes = "vec", tag = "3")]
    pub realm_id: Vec<u8>,
    /// The Argon2id PHC verifier, 1..=128 bytes. Its parameters and form are checked by `nv_stx_auth`'s verify (a
    /// verifier outside the policy bounds is a verification miss there, never accepted).
    #[prost(string, tag = "4")]
    pub verifier: String,
    /// CredentialGeneration, non-zero: bumped by every password set, reset, disable or revoke.
    #[prost(uint64, tag = "5")]
    pub generation: u64,
    /// The holder must change the password before other operations.
    #[prost(bool, tag = "6")]
    pub must_change: bool,
    /// 1 Active, 2 Disabled, 3 Revoked.
    #[prost(uint32, tag = "7")]
    pub state: u32,
}

impl fmt::Debug for LocalCredentialBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: a verifier never appears in logs, traces or diagnostics
        f.debug_struct("LocalCredentialBody")
            .field("generation", &self.generation)
            .field("must_change", &self.must_change)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: a password verifier has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for LocalCredentialBody {}

/// ProductRealm `0x03` body (SEAM-14 `realm.v1`, minimal subset). Fields 3..15 are reserved for the rest of
/// `realm.v1` (authority, owner, public login alias, local accounts enabled, providers, generation).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ProductRealmBody {
    /// 16 B RealmId, non-zero; equal to the key's.
    #[prost(bytes = "vec", tag = "1")]
    pub realm_id: Vec<u8>,
    /// 1 Active, 2 Disabled.
    #[prost(uint32, tag = "2")]
    pub state: u32,
}

impl Body for LoginNameEntry {
    const SCHEMA_ID: u16 = LOGIN_NAME_ENTRY_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.principal_id,
            "login name principal_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.credential_id,
            "login name credential_id is not a 16-byte non-zero id",
        )?;
        opt_id(
            &self.home_tenant_id,
            "login name home_tenant_id is malformed",
        )
    }
}

impl Body for LocalCredentialBody {
    const SCHEMA_ID: u16 = LOCAL_CREDENTIAL_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.credential_id,
            "local credential credential_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.principal_id,
            "local credential principal_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.realm_id,
            "local credential realm_id is not a 16-byte non-zero id",
        )?;
        // the reason names the rule, never a verifier byte
        if self.verifier.is_empty() || self.verifier.len() > MAX_VERIFIER_LEN {
            return Err(bad("local credential verifier is not 1..=128 bytes"));
        }
        if self.generation == 0 {
            return Err(bad("local credential generation is 0"));
        }
        if !matches!(
            self.state,
            CREDENTIAL_ACTIVE | CREDENTIAL_DISABLED | CREDENTIAL_REVOKED
        ) {
            return Err(bad("local credential state is malformed"));
        }
        Ok(())
    }
}

impl Body for ProductRealmBody {
    const SCHEMA_ID: u16 = PRODUCT_REALM_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.realm_id,
            "product realm realm_id is not a 16-byte non-zero id",
        )?;
        if !matches!(self.state, REALM_ACTIVE | REALM_DISABLED) {
            return Err(bad("product realm state is malformed"));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "local_account_tests.rs"]
mod tests;
