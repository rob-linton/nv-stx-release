//! SEAM-03 §3.6 / SEAM-14 §3.16 (WP-D2-05 task 2): the DestinationGrant `0x44` body v1 (`schema_id` 0x0321, a pilot
//! allocation in MD's `0x03xx` range), the hand-written prost mirror of `schemas/records/md/destination-grant.v1.proto`.
//!
//! A namespace owner grants one extension release the right to write derived output into one bucket of the same
//! namespace. Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`]: wire
//! decode, the canonical re-encode check (R4), then [`Body::check`] (R1, R2); every refusal is `MD_VALUE_MALFORMED`.
//! The tenant and namespace are the value header's (INV-MD-05): a grant of another tenant or namespace is never read
//! under this scope, so "no grant" and "another tenant's grant" are both decided by the scoped read, and
//! [`DestinationGrant::covers`] decides the rest.

use std::collections::BTreeSet;

use super::publication::{Body, bad, id, opt_id};
use crate::error::MdCodecError;

/// `schema_id` of the DestinationGrant body (pilot allocation).
pub const DESTINATION_GRANT_SCHEMA_ID: u16 = 0x0321;
/// `schema_version` of the DestinationGrant body.
pub const DESTINATION_GRANT_SCHEMA_VERSION: u16 = 1;
/// `destination-grant.v1.proto`: a grant names 1..=8 actions.
pub const MAX_GRANT_ACTIONS: usize = 8;
/// The action a derived-output grant must name (SEAM-14 §3.16).
pub const ACTION_DERIVED_CREATE: &str = "nvstx:derived.create";
/// The action a job's proposed delete needs its grant to name (S4.25 task 2; SEAM-16 §3.15 `MutationProposal::Delete`).
pub const ACTION_MUTATION_DELETE: &str = "nvstx:mutation.delete";

/// The grant's state, as `destination-grant.v1.proto` codes it (append-only; an unknown code never decodes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum GrantState {
    Active = 1,
    Revoked = 2,
}

impl GrantState {
    /// The state of `code`; `None` for any other code.
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Active),
            2 => Some(Self::Revoked),
            _ => None,
        }
    }

    /// The wire code.
    #[must_use]
    pub fn code(self) -> u8 {
        self as u8
    }
}

/// Why a grant does not cover an output ([`DestinationGrant::covers`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantDenied {
    /// The grant was revoked.
    Revoked,
    /// The grant's expiry has passed.
    Expired,
    /// The output is for another bucket.
    OtherBucket,
    /// The output comes from another extension release.
    OtherRelease,
    /// The grant does not name the action (`nvstx:derived.create` for an output).
    NoAction,
}

/// DestinationGrant body, family `0x44`, keyed `(grant_id)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DestinationGrant {
    /// DestinationGrantId (SEAM-02 0x00D8), 16 B; equal to the key's `grant_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub grant_id: Vec<u8>,
    /// The destination BucketId, 16 B.
    #[prost(bytes = "vec", tag = "2")]
    pub bucket: Vec<u8>,
    /// The extension release, 32 B.
    #[prost(bytes = "vec", tag = "3")]
    pub release_digest: Vec<u8>,
    /// BindingId, 16 B, or empty.
    #[prost(bytes = "vec", tag = "4")]
    pub binding_id: Vec<u8>,
    #[prost(uint64, tag = "5")]
    pub binding_generation: u64,
    /// 1..=[`MAX_GRANT_ACTIONS`] ActionIds, including [`ACTION_DERIVED_CREATE`].
    #[prost(string, repeated, tag = "6")]
    pub actions: Vec<String>,
    /// The granting PrincipalId, 16 B.
    #[prost(bytes = "vec", tag = "8")]
    pub granted_by: Vec<u8>,
    #[prost(uint64, tag = "9")]
    pub created_ms: u64,
    /// 0 = no expiry.
    #[prost(uint64, tag = "10")]
    pub expires_at_ms: u64,
    #[prost(uint64, tag = "11")]
    pub generation: u64,
    /// A [`GrantState`] code.
    #[prost(uint32, tag = "12")]
    pub state: u32,
    #[prost(uint64, tag = "13")]
    pub revoked_ms: u64,
}

impl DestinationGrant {
    /// The body's [`GrantState`] (`check` has refused every other code).
    #[must_use]
    pub fn grant_state(&self) -> Option<GrantState> {
        GrantState::from_code(self.state)
    }

    /// SEAM-14 §3.16: whether this grant (read under the output's own namespace scope) covers a derived output of the
    /// release `release_digest` into `bucket` at trusted time `now_ms`. Fail closed: a revoked or expired grant, another
    /// bucket or release, or a grant without `nvstx:derived.create` covers nothing.
    ///
    /// # Errors
    /// The first [`GrantDenied`] that applies, in that order.
    pub fn covers(
        &self,
        bucket: &[u8; 16],
        release_digest: &[u8; 32],
        now_ms: u64,
    ) -> Result<(), GrantDenied> {
        self.covers_action(bucket, release_digest, now_ms, ACTION_DERIVED_CREATE)
    }

    /// As [`Self::covers`], for the grant naming `action` instead of `nvstx:derived.create`: a job's proposed delete
    /// needs [`ACTION_MUTATION_DELETE`] (S4.25 task 2), so a grant to write outputs never lets the release delete.
    ///
    /// # Errors
    /// The first [`GrantDenied`] that applies, in [`Self::covers`]' order.
    pub fn covers_action(
        &self,
        bucket: &[u8; 16],
        release_digest: &[u8; 32],
        now_ms: u64,
        action: &str,
    ) -> Result<(), GrantDenied> {
        if self.grant_state() != Some(GrantState::Active) {
            return Err(GrantDenied::Revoked);
        }
        if self.expires_at_ms != 0 && now_ms >= self.expires_at_ms {
            return Err(GrantDenied::Expired);
        }
        if self.bucket.as_slice() != bucket {
            return Err(GrantDenied::OtherBucket);
        }
        if self.release_digest.as_slice() != release_digest {
            return Err(GrantDenied::OtherRelease);
        }
        if !self.actions.iter().any(|a| a == action) {
            return Err(GrantDenied::NoAction);
        }
        Ok(())
    }
}

impl Body for DestinationGrant {
    const SCHEMA_ID: u16 = DESTINATION_GRANT_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.grant_id, "grant_id is not a 16-byte non-zero id")?;
        id(&self.bucket, "grant bucket is not a 16-byte non-zero id")?;
        if self.release_digest.len() != 32 || self.release_digest.iter().all(|b| *b == 0) {
            return Err(bad("grant release_digest is not 32 non-zero bytes"));
        }
        opt_id(
            &self.binding_id,
            "grant binding_id is not a 16-byte non-zero id",
        )?;
        if self.binding_id.is_empty() != (self.binding_generation == 0) {
            return Err(bad("grant binding_id and binding_generation disagree"));
        }
        if self.actions.is_empty() || self.actions.len() > MAX_GRANT_ACTIONS {
            return Err(bad("grant actions are not 1..=8"));
        }
        let mut seen = BTreeSet::new();
        for a in &self.actions {
            if a.parse::<nv_stx_types::action::ActionId>().is_err() || !seen.insert(a.as_str()) {
                return Err(bad("grant action is not a distinct ActionId"));
            }
        }
        if !seen.contains(ACTION_DERIVED_CREATE) {
            return Err(bad("grant actions lack nvstx:derived.create"));
        }
        id(
            &self.granted_by,
            "grant granted_by is not a 16-byte non-zero id",
        )?;
        if self.created_ms == 0 {
            return Err(bad("grant created_ms is 0"));
        }
        if self.expires_at_ms != 0 && self.expires_at_ms <= self.created_ms {
            return Err(bad("grant expires_at_ms is not after created_ms"));
        }
        if self.generation == 0 {
            return Err(bad("grant generation is 0"));
        }
        match self.grant_state() {
            Some(GrantState::Active) if self.revoked_ms == 0 => Ok(()),
            Some(GrantState::Revoked) if self.revoked_ms != 0 => Ok(()),
            Some(_) => Err(bad("grant state and revoked_ms disagree")),
            None => Err(bad("grant state is not a GrantState code")),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    const BUCKET: [u8; 16] = [0x14; 16];
    const RELEASE: [u8; 32] = [0xD1; 32];

    pub(crate) fn active() -> DestinationGrant {
        DestinationGrant {
            grant_id: vec![0xD8; 16],
            bucket: BUCKET.to_vec(),
            release_digest: RELEASE.to_vec(),
            binding_id: Vec::new(),
            binding_generation: 0,
            actions: vec![ACTION_DERIVED_CREATE.into()],
            granted_by: vec![0x08; 16],
            created_ms: 1_000,
            expires_at_ms: 0,
            generation: 1,
            state: u32::from(GrantState::Active.code()),
            revoked_ms: 0,
        }
    }

    /// ALLOW: an active grant for the bucket and release, naming `nvstx:derived.create`, covers the output, also just
    /// before its expiry. DENY: revoked, expired, another bucket, another release, and no derived-create action.
    #[test]
    fn a_grant_covers_only_its_bucket_and_release_while_active() {
        let g = active();
        assert_eq!(g.covers(&BUCKET, &RELEASE, 5_000), Ok(()));
        let mut revoked = active();
        revoked.state = u32::from(GrantState::Revoked.code());
        revoked.revoked_ms = 2_000;
        revoked.generation = 2;
        assert_eq!(
            revoked.covers(&BUCKET, &RELEASE, 5_000),
            Err(GrantDenied::Revoked)
        );
        let mut expiring = active();
        expiring.expires_at_ms = 5_000;
        assert_eq!(expiring.covers(&BUCKET, &RELEASE, 4_999), Ok(()));
        assert_eq!(
            expiring.covers(&BUCKET, &RELEASE, 5_000),
            Err(GrantDenied::Expired)
        );
        assert_eq!(
            g.covers(&[0x15; 16], &RELEASE, 5_000),
            Err(GrantDenied::OtherBucket)
        );
        assert_eq!(
            g.covers(&BUCKET, &[0xD2; 32], 5_000),
            Err(GrantDenied::OtherRelease)
        );
        let mut other = active();
        other.actions = vec!["s3:PutObject".into()];
        assert_eq!(
            other.covers(&BUCKET, &RELEASE, 5_000),
            Err(GrantDenied::NoAction)
        );
    }

    #[test]
    fn the_body_round_trips_and_refuses_anything_outside_its_rules() {
        let g = active();
        assert_eq!(
            decode_body::<DestinationGrant>(&encode_body(&g).unwrap()).unwrap(),
            g
        );
        let mut bound = active();
        bound.binding_id = vec![0x43; 16];
        bound.binding_generation = 3;
        bound.expires_at_ms = 9_000;
        assert!(encode_body(&bound).is_ok());
        type Break = fn(&mut DestinationGrant);
        let cases: Vec<(&str, Break)> = vec![
            ("zero grant id", |g| g.grant_id = vec![0; 16]),
            ("short bucket", |g| g.bucket = vec![1; 15]),
            ("short release", |g| g.release_digest = vec![1; 31]),
            ("zero release", |g| g.release_digest = vec![0; 32]),
            ("binding without generation", |g| {
                g.binding_id = vec![0x43; 16]
            }),
            ("generation without binding", |g| g.binding_generation = 1),
            ("no actions", |g| g.actions.clear()),
            ("nine actions", |g| {
                g.actions = (0..9).map(|i| format!("nvstx:a{i}")).collect();
            }),
            ("duplicate action", |g| {
                g.actions = vec![ACTION_DERIVED_CREATE.into(), ACTION_DERIVED_CREATE.into()];
            }),
            ("no derived.create", |g| {
                g.actions = vec!["s3:PutObject".into()]
            }),
            ("bad action text", |g| {
                g.actions = vec![ACTION_DERIVED_CREATE.into(), "not an action".into()];
            }),
            ("zero granted_by", |g| g.granted_by = vec![0; 16]),
            ("zero created", |g| g.created_ms = 0),
            ("expiry before creation", |g| g.expires_at_ms = 500),
            ("zero generation", |g| g.generation = 0),
            ("state 0", |g| g.state = 0),
            ("state 3", |g| g.state = 3),
            ("active with revoked_ms", |g| g.revoked_ms = 7),
            ("revoked without revoked_ms", |g| {
                g.state = u32::from(GrantState::Revoked.code());
            }),
        ];
        for (what, f) in cases {
            let mut bad = active();
            f(&mut bad);
            assert!(encode_body(&bad).is_err(), "{what}");
        }
    }
}
