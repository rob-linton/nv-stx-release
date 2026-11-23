//! SEAM-03 §3.6 / SEAM-14 §3.4 "Administrative reset" (S4.10 P2 part (a); the XO's rulings of 23 November 2026 and
//! nv-stx7's SEAM-14 conditions (a1)-(a3)): the administrative CredentialReset `0x27` body v1 (`schema_id` 0x0356, a
//! pilot allocation in MD's `0x03xx` range), the hand-written prost mirror of
//! `schemas/records/md/credential-reset.v1.proto`.
//!
//! Keyed `(credential_id)` under the target's home ([`crate::authority::CredentialResetKey`]). CP-019's
//! `credential_reset` writes it (issue: insert-if-absent, or a compare-and-set superseding an earlier reset of the same
//! credential) and consumes it (redeem: Outstanding to Consumed by a compare-and-set at the revision read). The token
//! is never stored, only its SHA-256; neither that hash nor the login name is ever printed (`Debug` redacts both, and
//! the type is SEAM-18 never-emit).

use core::fmt;

use super::publication::{Body, bad, id, opt_id};
use crate::error::MdCodecError;

/// `schema_id` of the CredentialReset body (pilot allocation granted by the XO in the number register, 24 November
/// 2026; 0x0355 is nv-stx6's q192 pool record).
pub const CREDENTIAL_RESET_SCHEMA_ID: u16 = 0x0356;
/// `schema_version` of the CredentialReset body.
pub const CREDENTIAL_RESET_SCHEMA_VERSION: u16 = 1;
/// `state` Outstanding: redeemable until `expires_at_ms`.
pub const RESET_OUTSTANDING: u32 = 1;
/// `state` Consumed: redeemed once; never redeemable again.
pub const RESET_CONSUMED: u32 = 2;
/// `state` Superseded (S4.10 P2 (b), the XO's MED2 fix; a compatible new value, v1 unchanged): a later issue for the
/// same target replaced it in its own transaction; never redeemable again.
pub const RESET_SUPERSEDED: u32 = 3;
/// The longest lifetime of a reset (SEAM-14 §3.4: default 1 h, max 24 h).
pub const MAX_RESET_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// The longest login name (SEAM-14 §3.3 grammar: 1-64 bytes).
pub const MAX_LOGIN_LEN: usize = 64;

/// CredentialReset body, administrative family `0x27`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct CredentialReset {
    /// 16 B CredentialId, non-zero: the LocalCredential `0x25` the reset sets; equal to the key's.
    #[prost(bytes = "vec", tag = "1")]
    pub credential_id: Vec<u8>,
    /// 16 B PrincipalId, non-zero: the principal whose password it sets.
    #[prost(bytes = "vec", tag = "2")]
    pub target_principal_id: Vec<u8>,
    /// The target's home: empty = System, else a 16 B TenantId.
    #[prost(bytes = "vec", tag = "3")]
    pub home_tenant_id: Vec<u8>,
    /// 16 B PrincipalId, non-zero: the issuer.
    #[prost(bytes = "vec", tag = "4")]
    pub issued_by: Vec<u8>,
    /// Issue time, ms since the epoch, non-zero.
    #[prost(uint64, tag = "5")]
    pub issued_at_ms: u64,
    /// Expiry, ms since the epoch: after `issued_at_ms`, at most [`MAX_RESET_TTL_MS`] later.
    #[prost(uint64, tag = "6")]
    pub expires_at_ms: u64,
    /// SHA-256 of the token text, 32 B, never all-zero.
    #[prost(bytes = "vec", tag = "7")]
    pub secret_hash: Vec<u8>,
    /// Always `true`.
    #[prost(bool, tag = "8")]
    pub single_use: bool,
    /// 16 B RealmId, non-zero.
    #[prost(bytes = "vec", tag = "9")]
    pub realm_id: Vec<u8>,
    /// Empty: reset the existing credential; else the first credential's canonical login name (1-64 bytes).
    #[prost(string, tag = "10")]
    pub login_name: String,
    /// [`RESET_OUTSTANDING`], [`RESET_CONSUMED`] or [`RESET_SUPERSEDED`].
    #[prost(uint32, tag = "11")]
    pub state: u32,
    /// 16 B CommitId, non-zero: the issuing transaction's.
    #[prost(bytes = "vec", tag = "12")]
    pub commit_id: Vec<u8>,
    /// Consumed: the redeeming transaction's 16 B CommitId; Superseded: the superseding issue's; Outstanding: empty.
    #[prost(bytes = "vec", tag = "13")]
    pub consumed_commit_id: Vec<u8>,
}

impl fmt::Debug for CredentialReset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: the token's hash and (INV-AUZ-41) the login name never appear in logs or diagnostics
        f.debug_struct("CredentialReset")
            .field("expires_at_ms", &self.expires_at_ms)
            .field("first_credential", &!self.login_name.is_empty())
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: a reset carries a secret's hash and a login name; it has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for CredentialReset {}

impl Body for CredentialReset {
    const SCHEMA_ID: u16 = CREDENTIAL_RESET_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.credential_id,
            "credential reset credential_id is malformed",
        )?;
        id(
            &self.target_principal_id,
            "credential reset target_principal_id is malformed",
        )?;
        opt_id(
            &self.home_tenant_id,
            "credential reset home_tenant_id is malformed",
        )?;
        id(&self.issued_by, "credential reset issued_by is malformed")?;
        id(&self.realm_id, "credential reset realm_id is malformed")?;
        id(&self.commit_id, "credential reset commit_id is malformed")?;
        if self.issued_at_ms == 0
            || self.expires_at_ms <= self.issued_at_ms
            || self.expires_at_ms.saturating_sub(self.issued_at_ms) > MAX_RESET_TTL_MS
        {
            return Err(bad("credential reset lifetime is not 1 ms..=24 h"));
        }
        // the reason names the rule, never a byte of the hash or the login
        if self.secret_hash.len() != 32 || self.secret_hash.iter().all(|b| *b == 0) {
            return Err(bad("credential reset secret_hash is not 32 non-zero bytes"));
        }
        if !self.single_use {
            return Err(bad("credential reset is not single use"));
        }
        if self.login_name.len() > MAX_LOGIN_LEN {
            return Err(bad("credential reset login_name is over 64 bytes"));
        }
        match self.state {
            RESET_OUTSTANDING if self.consumed_commit_id.is_empty() => Ok(()),
            RESET_CONSUMED | RESET_SUPERSEDED => id(
                &self.consumed_commit_id,
                "credential reset consumed_commit_id is malformed",
            ),
            _ => Err(bad("credential reset state is malformed")),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    fn reset() -> CredentialReset {
        CredentialReset {
            credential_id: vec![0x25; 16],
            target_principal_id: vec![0xA1; 16],
            home_tenant_id: vec![0x0E; 16],
            issued_by: vec![0x5A; 16],
            issued_at_ms: 1_000,
            expires_at_ms: 3_601_000,
            secret_hash: vec![0x77; 32],
            single_use: true,
            realm_id: vec![0x71; 16],
            login_name: "root".into(),
            state: RESET_OUTSTANDING,
            commit_id: vec![0xC0; 16],
            consumed_commit_id: Vec::new(),
        }
    }

    #[test]
    fn a_reset_round_trips_and_debug_names_no_secret() {
        let bytes = encode_body(&reset()).unwrap();
        assert_eq!(decode_body::<CredentialReset>(&bytes).unwrap(), reset());
        let shown = format!("{:?}", reset());
        assert!(!shown.contains("root") && !shown.contains("119"), "{shown}");
    }

    #[test]
    fn a_malformed_reset_is_refused() {
        for f in [
            |m: &mut CredentialReset| m.credential_id = vec![0; 16],
            |m: &mut CredentialReset| m.target_principal_id.clear(),
            |m: &mut CredentialReset| m.home_tenant_id = vec![1; 15],
            |m: &mut CredentialReset| m.issued_by = vec![0; 16],
            |m: &mut CredentialReset| m.realm_id.clear(),
            |m: &mut CredentialReset| m.commit_id.clear(),
            |m: &mut CredentialReset| m.issued_at_ms = 0,
            |m: &mut CredentialReset| m.expires_at_ms = m.issued_at_ms,
            |m: &mut CredentialReset| m.expires_at_ms = 1_001 + MAX_RESET_TTL_MS,
            |m: &mut CredentialReset| m.secret_hash = vec![0; 32],
            |m: &mut CredentialReset| m.secret_hash = vec![1; 31],
            |m: &mut CredentialReset| m.single_use = false,
            |m: &mut CredentialReset| m.login_name = "a".repeat(65),
            |m: &mut CredentialReset| m.state = 0,
            |m: &mut CredentialReset| m.state = 4,
            |m: &mut CredentialReset| m.consumed_commit_id = vec![0xC1; 16],
            |m: &mut CredentialReset| m.state = RESET_CONSUMED,
            |m: &mut CredentialReset| m.state = RESET_SUPERSEDED,
        ] {
            let mut m = reset();
            f(&mut m);
            assert!(encode_body(&m).is_err());
        }
        // (P2 (b)) Consumed and Superseded each name the transaction that ended the reset
        for state in [RESET_CONSUMED, RESET_SUPERSEDED] {
            let mut ended = reset();
            ended.state = state;
            ended.consumed_commit_id = vec![0xC1; 16];
            let bytes = encode_body(&ended).unwrap();
            assert_eq!(decode_body::<CredentialReset>(&bytes).unwrap(), ended);
        }
        // R4: an unknown field (14, varint 1) appended to a valid body is refused, never stripped
        let mut extra = encode_body(&reset()).unwrap();
        extra.extend_from_slice(&[0x70, 0x01]);
        assert!(decode_body::<CredentialReset>(&extra).is_err());
    }
}
