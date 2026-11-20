//! OQ-D0-17 (B) slice 3, pilot HIGH-2 (the SEAM-03 owner's yes for one infrastructure-scope roll-lease key, read and
//! written only by CP-019 for the agent's MetaRoll role): the cluster's one metadata-member roll lease.
//!
//! - **MetaRollLease** (infrastructure `0x25`, no key tuple, body [`MetaRollLease`] `0x034E` v1): the roll that may
//!   restart a TiKV store or PD member now, `{holder, member, expires_at_ms}`. CP-019 takes or renews it for a roll's
//!   holder (the roll's operation ID) in one optimistic transaction ([`lease_step`]): absent, expired, or already the
//!   holder's, it is written with a new expiry; another holder's live lease is never overwritten. Two concurrent
//!   takers both write the key, so at most one commits. The resume deletes it when the holder holds it
//!   ([`releases`]). `expires_at_ms` is PD's TSO physical milliseconds (never a host clock), so a dead holder blocks
//!   the next roll for at most the TTL.
//!
//! Pilot status: `0x034E` is this slice's allocation in MD's `0x03xx` range and infrastructure `0x25` its tag, both
//! checked free against main and every open `origin/PR/*` branch (20 November 2026). The §3.4.5 and §3.6 rows follow
//! in the daily docs PR; until then `schemas/records/md/meta-roll-lease.v1.proto` and this file define the bytes.

use super::publication::{Body, bad, decode_body, encode_body, id};
use crate::error::MdCodecError;
use crate::key::{DomainClass, KeyBuf, KeyHeader, read_header};
use crate::value::{ValueHeader, ValueProtection, decode_value, encode_value};

/// The infrastructure family tag of MetaRollLease.
pub const FAMILY_META_ROLL_LEASE: u8 = 0x25;
/// `schema_id` of [`MetaRollLease`] (pilot allocation, see the module note).
pub const META_ROLL_LEASE_SCHEMA_ID: u16 = 0x034E;
/// `schema_version` of [`MetaRollLease`].
pub const META_ROLL_LEASE_SCHEMA_VERSION: u16 = 1;
/// The longest member text a lease names (as the broker's PD member name bound).
pub const MEMBER_MAX: usize = 256;

/// The MetaRollLease body v1 (pilot `0x034E`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct MetaRollLease {
    /// The holding roll's 16-byte operation ID, non-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub holder: Vec<u8>,
    /// The member the roll restarts, for diagnosis (`store:<id>` or `pd:<name>`), 1..=256 bytes.
    #[prost(string, tag = "2")]
    pub member: String,
    /// PD's TSO physical milliseconds after which the lease is no longer live, non-zero.
    #[prost(uint64, tag = "3")]
    pub expires_at_ms: u64,
}

impl Body for MetaRollLease {
    const SCHEMA_ID: u16 = META_ROLL_LEASE_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.holder, "holder is not a 16-byte non-zero id")?;
        if self.member.is_empty() || self.member.len() > MEMBER_MAX {
            return Err(bad("member is not 1..=256 bytes"));
        }
        if self.expires_at_ms == 0 {
            return Err(bad("expires_at_ms is 0"));
        }
        Ok(())
    }
}

/// What a hold comes to over the stored lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeaseStep {
    /// Write this lease (taken or renewed for the holder).
    Write(MetaRollLease),
    /// Another holder's lease is live: nothing is written, the hold is refused.
    Held,
}

/// The hold of `holder` restarting `member` at PD time `now_ms` over `stored` (the row the transaction read, `None`
/// when absent), for `ttl_ms`: a new lease when the row is absent, expired (`expires_at_ms <= now_ms`) or already
/// `holder`'s; [`LeaseStep::Held`] while another holder's lease is live.
#[must_use]
pub fn lease_step(
    stored: Option<&MetaRollLease>,
    holder: &[u8; 16],
    member: &str,
    now_ms: u64,
    ttl_ms: u64,
) -> LeaseStep {
    match stored {
        Some(l) if l.holder.as_slice() != holder && l.expires_at_ms > now_ms => LeaseStep::Held,
        _ => LeaseStep::Write(MetaRollLease {
            holder: holder.to_vec(),
            member: member.to_owned(),
            expires_at_ms: now_ms.saturating_add(ttl_ms).max(1),
        }),
    }
}

/// Whether `holder`'s release deletes `stored`: only its own lease (another holder's, live or not, is never touched).
#[must_use]
pub fn releases(stored: Option<&MetaRollLease>, holder: &[u8; 16]) -> bool {
    stored.is_some_and(|l| l.holder.as_slice() == holder)
}

/// The MetaRollLease key `<infrastructure> 25` (no tuple).
///
/// # Errors
/// None in practice (the codec's).
pub fn meta_roll_lease_key() -> Result<Vec<u8>, MdCodecError> {
    KeyBuf::infrastructure(FAMILY_META_ROLL_LEASE).finish()
}

fn lease_header(key: &[u8]) -> Result<KeyHeader, MdCodecError> {
    let (kh, r) = read_header(key)?;
    if kh.domain != DomainClass::Infrastructure
        || kh.family != FAMILY_META_ROLL_LEASE
        || !r.remaining().is_empty()
    {
        return Err(bad("a key outside the MetaRollLease family"));
    }
    Ok(kh)
}

/// The stored value of `body` at `key`, at `revision` (≥ 1): the §3.5 header (infrastructure domain, no owner stamp,
/// no protection, no flags) and the checked body.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family, revision 0 or a body that breaks a rule.
pub fn encode_meta_roll_lease(
    key: &[u8],
    body: &MetaRollLease,
    revision: u64,
) -> Result<Vec<u8>, MdCodecError> {
    let kh = lease_header(key)?;
    if revision == 0 {
        return Err(bad("record_revision is 0"));
    }
    let h = ValueHeader {
        domain: DomainClass::Infrastructure,
        family: FAMILY_META_ROLL_LEASE,
        protection: ValueProtection::None,
        schema_id: META_ROLL_LEASE_SCHEMA_ID,
        schema_version: META_ROLL_LEASE_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: revision,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, &encode_body(body)?)
}

/// The lease stored as `bytes` at `key` and its revision (header, schema, version, protection and flags checked, then
/// the body rules).
///
/// # Errors
/// `MD_VALUE_MALFORMED`.
pub fn decode_meta_roll_lease(
    key: &[u8],
    bytes: &[u8],
) -> Result<(MetaRollLease, u64), MdCodecError> {
    let kh = lease_header(key)?;
    let v = decode_value(&kh, bytes, &[])?;
    if v.header.schema_id != META_ROLL_LEASE_SCHEMA_ID
        || v.header.schema_version != META_ROLL_LEASE_SCHEMA_VERSION
        || v.header.protection != ValueProtection::None
        || v.header.flags != 0
    {
        return Err(bad(
            "a meta roll lease with another schema, protection or flags",
        ));
    }
    Ok((decode_body(&v.body)?, v.header.record_revision))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    const A: [u8; 16] = [0xA1; 16];
    const B: [u8; 16] = [0xB2; 16];

    fn lease(holder: [u8; 16], expires_at_ms: u64) -> MetaRollLease {
        MetaRollLease {
            holder: holder.to_vec(),
            member: "store:1".into(),
            expires_at_ms,
        }
    }

    #[test]
    fn the_lease_round_trips_and_its_rules_are_refused() {
        let k = meta_roll_lease_key().unwrap();
        assert_eq!(k, [0x01, 0x10, 0x25]);
        let l = lease(A, 1_000);
        let v = encode_meta_roll_lease(&k, &l, 3).unwrap();
        assert_eq!(decode_meta_roll_lease(&k, &v).unwrap(), (l.clone(), 3));
        assert!(encode_meta_roll_lease(&k, &l, 0).is_err());
        for bad_row in [
            lease([0; 16], 1_000),
            lease(A, 0),
            MetaRollLease {
                member: String::new(),
                ..l.clone()
            },
            MetaRollLease {
                member: "m".repeat(MEMBER_MAX + 1),
                ..l.clone()
            },
        ] {
            assert!(
                encode_meta_roll_lease(&k, &bad_row, 1).is_err(),
                "{bad_row:?}"
            );
        }
        // a key of another family is refused
        let other = crate::records::delete_mark::delete_mark_floor_key().unwrap();
        assert!(encode_meta_roll_lease(&other, &l, 1).is_err());
        assert!(decode_meta_roll_lease(&other, &v).is_err());
    }

    /// DENY: another holder's live lease is never overwritten. ALLOW: absent, expired or the holder's own lease is
    /// (re)written with the new expiry.
    #[test]
    fn one_holder_at_a_time_and_an_expired_lease_is_taken() {
        assert_eq!(
            lease_step(Some(&lease(B, 2_000)), &A, "store:1", 1_000, 600),
            LeaseStep::Held
        );
        assert_eq!(
            lease_step(Some(&lease(B, 1_001)), &A, "store:1", 1_000, 600),
            LeaseStep::Held
        );
        let taken = LeaseStep::Write(lease(A, 1_600));
        assert_eq!(lease_step(None, &A, "store:1", 1_000, 600), taken);
        assert_eq!(
            lease_step(Some(&lease(B, 1_000)), &A, "store:1", 1_000, 600),
            taken
        );
        assert_eq!(
            lease_step(Some(&lease(A, 5_000)), &A, "store:1", 1_000, 600),
            taken
        );
        // the release deletes only the holder's own lease
        assert!(releases(Some(&lease(A, 1)), &A));
        assert!(!releases(Some(&lease(B, 9_999)), &A));
        assert!(!releases(None, &A));
    }
}
