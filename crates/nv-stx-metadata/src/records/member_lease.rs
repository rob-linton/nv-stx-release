//! The infrastructure MemberLease `0x21` body (S6.23 slice C1, the writer lease; S6.22 design v5 §5.5): one row per
//! storage node, keyed `(node_id)`, that is both the node's one-sync writer lease and its membership heartbeat.
//!
//! A node acks a one-sync write on a cluster only while it holds this lease (storage's `exec::writer_lease`): the
//! holder renews the row every `renew_ms` and judges its own lease on its own monotonic clock from the time each
//! successful renewal was sent, `ttl_ms` long. The row stores no deadline and no clock reading, wall or monotonic: a
//! node never compares its clock with another node's. Another reader judges the lease only as "the record revision
//! unchanged for `ttl_ms` on my own monotonic clock".
//!
//! - **Generation-bound** (lane nv-stx3's SEAM-11 condition 1, 15 November 2026): each acquire writes `generation` =
//!   the stored one + 1 (1 for a new row) and names the acquiring process's `instance`. Storage does not mint a SEAM-11
//!   `InstanceGeneration` per start yet (a bed's `holders[]` row names a fixed one), so this lease generation is the
//!   per-process generation and is named so. A renewal writes only over its own generation and instance, so an older
//!   process's renewal after a re-acquire is refused (lost) and never extends anything.
//! - **Fencing**: `fenced_at_generation` is 0 until membership fences the holder (S6.23 slice C2); a renewal that reads
//!   it non-zero stops for good, and an acquire over a fenced row is refused (a returning fenced node is quarantined,
//!   slice C3).
//! - **Not a failure declaration**: a lapsed lease only stops its node's one-sync acks. It changes no membership,
//!   health, fencing or replica state (SEAM-11 INV-TOP-16, INV-TOP-49).
//!
//! Access: CP-019's bed-only `bed_acquire_member_lease` / `bed_renew_member_lease`, each one optimistic transaction
//! that reads the row and writes it at the next record revision (a revision CAS, as the NodeWindow `0x1B` row's). The
//! body has no `Record` impl, so no tenant or namespace scope reaches the family. Encoding and decoding go through
//! [`encode_member_lease`] / [`decode_member_lease`]: the §3.5 header (infrastructure domain, no owner stamp), the key's
//! node equal to the body's (R9's rule), then [`super::publication::decode_body`] (wire decode, R4, [`Body::check`]).
//!
//! Pilot status: `0x033A` is this pilot's allocation in MD's `0x03xx` range (checked free against main and every open
//! `origin/PR/*` branch, 15 November 2026), and infrastructure `0x21` a tag cleared the same way. The §3.4.5 and
//! §3.6.11 rows and the generated `key-layout.v1.toml` `schemas` entry follow in the daily docs PR; until then
//! `schemas/records/md/member-lease.v1.proto` and this file define the bytes.

use super::publication::{Body, bad, decode_body, encode_body, id};
use crate::error::MdCodecError;
use crate::key::{DomainClass, KeyBuf, KeyHeader, read_header};
use crate::value::{ValueHeader, ValueProtection, decode_value, encode_value};

/// The infrastructure family tag of MemberLease.
pub const FAMILY_MEMBER_LEASE: u8 = 0x21;
/// `schema_id` of [`MemberLease`] (pilot allocation, see the module note).
pub const MEMBER_LEASE_SCHEMA_ID: u16 = 0x033A;
/// `schema_version` of [`MemberLease`].
pub const MEMBER_LEASE_SCHEMA_VERSION: u16 = 1;
/// SEAM-11 OD-TOP-07's minimum failure-declaration time T (60 s): a lease's TTL plus the ack margin stays below it,
/// so a node stops acking before any other node may declare it failed.
pub const FAILURE_DECLARATION_MIN_MS: u32 = 60_000;
/// The ack margin the holder keeps before its lease ends (S6.22 §5.5: 1 s).
pub const ACK_MARGIN_MS: u32 = 1_000;

/// The MemberLease body v1 (pilot `0x033A`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct MemberLease {
    /// The 16-byte NodeId the row is stored under.
    #[prost(bytes = "vec", tag = "1")]
    pub node: Vec<u8>,
    /// The holder process's 16-byte instance ID (non-zero).
    #[prost(bytes = "vec", tag = "2")]
    pub instance: Vec<u8>,
    /// The holder process's lease generation, ≥ 1: an acquire writes the stored one + 1.
    #[prost(uint64, tag = "3")]
    pub generation: u64,
    /// Renewals of this generation so far: 0 at the acquire, + 1 per renewal.
    #[prost(uint64, tag = "4")]
    pub renew_seq: u64,
    /// The lease's length, measured by each reader on its own monotonic clock (default 20 000).
    #[prost(uint32, tag = "5")]
    pub ttl_ms: u32,
    /// The holder's renewal interval (default 5 000), below `ttl_ms / 2`.
    #[prost(uint32, tag = "6")]
    pub renew_ms: u32,
    /// The generation membership fenced (S6.23 slice C2), 0 while unfenced; never above `generation`.
    #[prost(uint64, tag = "7")]
    pub fenced_at_generation: u64,
}

/// The timing rule both the config check and the body check apply: `ttl_ms + ACK_MARGIN_MS` below
/// [`FAILURE_DECLARATION_MIN_MS`], `ttl_ms` above [`ACK_MARGIN_MS`] (a lease that is never held is refused), and
/// `1 <= renew_ms < ttl_ms / 2` (at least two renewals per TTL).
///
/// # Errors
/// The value broken and the rule, as text.
pub fn check_timing(ttl_ms: u32, renew_ms: u32) -> Result<(), TimingRefusal> {
    if ttl_ms.saturating_add(ACK_MARGIN_MS) >= FAILURE_DECLARATION_MIN_MS {
        return Err(TimingRefusal::Ttl(
            "ttl + 1 s is not below 60 s (OD-TOP-07's failure-declaration minimum)",
        ));
    }
    if ttl_ms <= ACK_MARGIN_MS {
        return Err(TimingRefusal::Ttl(
            "ttl is not above the 1 s ack margin (the lease would never be held)",
        ));
    }
    if renew_ms == 0 || renew_ms >= ttl_ms / 2 {
        return Err(TimingRefusal::Renew("renew is not in 1..ttl/2"));
    }
    Ok(())
}

/// Which value [`check_timing`] refused, and the rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimingRefusal {
    /// The TTL.
    Ttl(&'static str),
    /// The renewal interval (against the TTL).
    Renew(&'static str),
}

impl TimingRefusal {
    /// The rule, as text.
    #[must_use]
    pub fn rule(self) -> &'static str {
        match self {
            Self::Ttl(r) | Self::Renew(r) => r,
        }
    }
}

impl Body for MemberLease {
    const SCHEMA_ID: u16 = MEMBER_LEASE_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.node, "node is not a 16-byte non-zero id")?;
        id(&self.instance, "instance is not a 16-byte non-zero id")?;
        if self.generation == 0 {
            return Err(bad("generation is 0"));
        }
        check_timing(self.ttl_ms, self.renew_ms).map_err(|r| bad(r.rule()))?;
        // SEAM-11 INV-TOP-15: a fence names the holder's generation or an earlier one, never a later one
        if self.fenced_at_generation > self.generation {
            return Err(bad("fenced_at_generation above generation"));
        }
        Ok(())
    }
}

/// The MemberLease key `<infrastructure> 21 <node_id>`.
///
/// # Errors
/// `MD_KEY_MALFORMED` for an all-zero `node`.
pub fn member_lease_key(node: &[u8; 16]) -> Result<Vec<u8>, MdCodecError> {
    let mut k = KeyBuf::infrastructure(FAMILY_MEMBER_LEASE);
    k.id(node)?;
    k.finish()
}

/// The key's header, checked against the family and, when given, the body's node (R9's rule).
fn lease_header(key: &[u8], body: Option<&MemberLease>) -> Result<KeyHeader, MdCodecError> {
    let (kh, mut r) = read_header(key)?;
    if kh.domain != DomainClass::Infrastructure || kh.family != FAMILY_MEMBER_LEASE {
        return Err(bad("a key outside the MemberLease family"));
    }
    let node = r.id()?;
    if !r.remaining().is_empty() {
        return Err(bad("a key outside the MemberLease family"));
    }
    // SEAM-03 INV-MD-05: a node's lease lives only under its own node's key
    if body.is_some_and(|b| b.node.as_slice() != node.as_slice()) {
        return Err(bad("a node's lease under another node's key"));
    }
    Ok(kh)
}

/// The stored value of `body` at `key` with `record_revision` `revision`: the §3.5 header (infrastructure domain, no
/// owner stamp, no protection, no flags) and the checked body.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family, a body under another node's key, or a body that breaks a rule.
pub fn encode_member_lease(
    key: &[u8],
    body: &MemberLease,
    revision: u64,
) -> Result<Vec<u8>, MdCodecError> {
    let kh = lease_header(key, Some(body))?;
    let h = ValueHeader {
        domain: DomainClass::Infrastructure,
        family: FAMILY_MEMBER_LEASE,
        protection: ValueProtection::None,
        schema_id: MEMBER_LEASE_SCHEMA_ID,
        schema_version: MEMBER_LEASE_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: revision,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, &encode_body(body)?)
}

/// The body and `record_revision` of the stored `bytes` at `key` (header, schema, version, protection and flags
/// checked, then the body rules and the key's node).
///
/// # Errors
/// `MD_VALUE_MALFORMED`.
pub fn decode_member_lease(key: &[u8], bytes: &[u8]) -> Result<(MemberLease, u64), MdCodecError> {
    let kh = lease_header(key, None)?;
    let v = decode_value(&kh, bytes, &[])?;
    if v.header.schema_id != MEMBER_LEASE_SCHEMA_ID
        || v.header.schema_version != MEMBER_LEASE_SCHEMA_VERSION
        || v.header.protection != ValueProtection::None
        || v.header.flags != 0
    {
        return Err(bad(
            "a member lease with another schema, protection or flags",
        ));
    }
    let body: MemberLease = decode_body(&v.body)?;
    lease_header(key, Some(&body))?;
    Ok((body, v.header.record_revision))
}

/// What a lease write decided over the stored row (pure; CP-019's acquire and renew apply it in one optimistic
/// transaction).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeaseStep {
    /// Write `row` at record revision `revision`.
    Write {
        /// The row to write.
        row: MemberLease,
        /// Its record revision (the stored one + 1; 1 for a new row).
        revision: u64,
        /// An acquire that replaced another generation's row: the new holder waits one TTL on its own clock before it
        /// acks, so the older holder's lease has run out.
        took_over: bool,
    },
    /// Another generation or instance holds the row, or the revision is not the one the holder last wrote: the lease
    /// is lost and nothing is written.
    Conflict,
    /// The row is fenced (`fenced_at_generation` non-zero): nothing is written, and the holder stops for good.
    Fenced,
}

/// The acquire decision over the `stored` row and revision: generation = stored + 1 (1 when absent), `renew_seq` 0,
/// `fenced_at_generation` 0. A fenced row is never acquired (slice C3 quarantines a returning fenced node).
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a malformed new row, or a generation or revision overflow.
pub fn acquire_step(
    stored: Option<(&MemberLease, u64)>,
    node: &[u8; 16],
    instance: &[u8; 16],
    ttl_ms: u32,
    renew_ms: u32,
) -> Result<LeaseStep, MdCodecError> {
    if stored.is_some_and(|(r, _)| r.fenced_at_generation != 0) {
        return Ok(LeaseStep::Fenced);
    }
    let (generation, revision) = match stored {
        None => (1, 1),
        Some((r, rev)) => (
            r.generation
                .checked_add(1)
                .ok_or(bad("generation overflow"))?,
            rev.checked_add(1).ok_or(bad("revision overflow"))?,
        ),
    };
    let row = MemberLease {
        node: node.to_vec(),
        instance: instance.to_vec(),
        generation,
        renew_seq: 0,
        ttl_ms,
        renew_ms,
        fenced_at_generation: 0,
    };
    row.check()?;
    Ok(LeaseStep::Write {
        row,
        revision,
        took_over: stored.is_some(),
    })
}

/// S6.23 M6a, the return of a released node: the acquire over a row its release fenced, as [`acquire_step`] with the
/// fence cleared (generation = stored + 1, so the fenced generation never holds again). CP-019 decides it only when the
/// node's ClusterMembership entry is Fenced, and storage asks only from a process whose start replay left no pending ack.
///
/// # Errors
/// As [`acquire_step`].
pub fn rejoin_step(
    stored: Option<(&MemberLease, u64)>,
    node: &[u8; 16],
    instance: &[u8; 16],
    ttl_ms: u32,
    renew_ms: u32,
) -> Result<LeaseStep, MdCodecError> {
    let cleared = stored.map(|(r, rev)| {
        let mut r = r.clone();
        r.fenced_at_generation = 0;
        (r, rev)
    });
    acquire_step(
        cleared.as_ref().map(|(r, rev)| (r, *rev)),
        node,
        instance,
        ttl_ms,
        renew_ms,
    )
}

/// The renewal decision over the `stored` row and revision for the holder `(instance, generation)`, which last wrote
/// revision `expected` (`None` after a write whose outcome it did not learn: the generation alone then identifies its
/// row). Another generation or instance, no row, or another revision is [`LeaseStep::Conflict`]; a fenced row is
/// [`LeaseStep::Fenced`]; otherwise the row is rewritten with `renew_seq + 1` at the next revision.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a `renew_seq` or revision overflow.
pub fn renew_step(
    stored: Option<(&MemberLease, u64)>,
    instance: &[u8; 16],
    generation: u64,
    expected: Option<u64>,
) -> Result<LeaseStep, MdCodecError> {
    let Some((row, rev)) = stored else {
        return Ok(LeaseStep::Conflict);
    };
    // SEAM-03 INV-MD-16: the row is written only over the state its holder wrote; an older process never renews
    if row.generation != generation
        || row.instance.as_slice() != instance.as_slice()
        || expected.is_some_and(|e| e != rev)
    {
        return Ok(LeaseStep::Conflict);
    }
    if row.fenced_at_generation != 0 {
        return Ok(LeaseStep::Fenced);
    }
    let mut next = row.clone();
    next.renew_seq = row
        .renew_seq
        .checked_add(1)
        .ok_or(bad("renew_seq overflow"))?;
    Ok(LeaseStep::Write {
        row: next,
        revision: rev.checked_add(1).ok_or(bad("revision overflow"))?,
        took_over: false,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;

    const NODE: [u8; 16] = [7; 16];
    const A: [u8; 16] = [0xA1; 16];
    const B: [u8; 16] = [0xB2; 16];

    fn lease(generation: u64) -> MemberLease {
        MemberLease {
            node: NODE.to_vec(),
            instance: A.to_vec(),
            generation,
            renew_seq: 3,
            ttl_ms: 20_000,
            renew_ms: 5_000,
            fenced_at_generation: 0,
        }
    }

    #[test]
    fn a_lease_round_trips_and_its_rules_are_refused() {
        let ok = lease(2);
        let bytes = encode_body(&ok).unwrap();
        assert_eq!(decode_body::<MemberLease>(&bytes).unwrap(), ok);
        let mut fenced_own = ok.clone();
        fenced_own.fenced_at_generation = 2;
        assert!(encode_body(&fenced_own).is_ok());
        // DENY: each rule broken once, refused by the writer and by the reader of the same bytes
        let mut bad_rows = Vec::new();
        for edit in [
            (|r: &mut MemberLease| r.node = vec![0; 16]) as fn(&mut MemberLease),
            |r| r.node = vec![7; 15],
            |r| r.instance = vec![0; 16],
            |r| r.instance = Vec::new(),
            |r| r.generation = 0,
            |r| r.fenced_at_generation = 3,
            |r| r.ttl_ms = 59_000,
            |r| r.ttl_ms = 1_000,
            |r| r.renew_ms = 0,
            |r| r.renew_ms = 10_000,
        ] {
            let mut r = ok.clone();
            edit(&mut r);
            bad_rows.push(r);
        }
        for r in bad_rows {
            assert!(encode_body(&r).is_err(), "{r:?}");
            assert!(decode_body::<MemberLease>(&prost::Message::encode_to_vec(&r)).is_err());
        }
    }

    /// Lane nv-stx3's condition 4: the defaults pass; TTL + 1 s at or above 60 s is refused, and so is a renewal
    /// interval at or above TTL / 2.
    #[test]
    fn the_timing_rule_holds_the_defaults_and_refuses_both_bounds() {
        assert!(check_timing(20_000, 5_000).is_ok());
        assert!(check_timing(58_999, 29_000).is_ok());
        assert!(check_timing(59_000, 5_000).is_err(), "ttl + 1 s = 60 s");
        assert!(check_timing(20_000, 10_000).is_err(), "renew = ttl / 2");
        assert!(check_timing(20_000, 9_999).is_ok());
        assert!(check_timing(20_000, 0).is_err());
        assert!(check_timing(1_000, 1).is_err(), "never held");
    }

    #[test]
    fn the_record_lives_only_under_its_own_node_key() {
        let key = member_lease_key(&NODE).unwrap();
        assert_eq!(&key[..3], &[0x01, 0x10, FAMILY_MEMBER_LEASE]);
        let v = encode_member_lease(&key, &lease(1), 4).unwrap();
        assert_eq!(decode_member_lease(&key, &v).unwrap(), (lease(1), 4));
        // DENY: another node's key, on write and on read
        let other = member_lease_key(&[9; 16]).unwrap();
        assert!(encode_member_lease(&other, &lease(1), 4).is_err());
        assert!(decode_member_lease(&other, &v).is_err());
        // DENY: another infrastructure family's key (NodeTimeStatus 0x18 has the same tuple)
        let mut time = key.clone();
        time[2] = 0x18;
        assert!(encode_member_lease(&time, &lease(1), 4).is_err());
        assert!(member_lease_key(&[0; 16]).is_err());
    }

    #[test]
    fn an_acquire_takes_the_next_generation_and_never_a_fenced_row() {
        // a new row: generation 1, revision 1, nothing taken over
        match acquire_step(None, &NODE, &A, 20_000, 5_000).unwrap() {
            LeaseStep::Write {
                row,
                revision,
                took_over,
            } => {
                assert_eq!(
                    (row.generation, row.renew_seq, revision, took_over),
                    (1, 0, 1, false)
                );
                assert_eq!(row.instance, A.to_vec());
            }
            s => panic!("{s:?}"),
        }
        // a restart over its predecessor's row: the stored generation + 1, at the next revision, a takeover
        let old = lease(4);
        match acquire_step(Some((&old, 9)), &NODE, &B, 20_000, 5_000).unwrap() {
            LeaseStep::Write {
                row,
                revision,
                took_over,
            } => {
                assert_eq!((row.generation, revision, took_over), (5, 10, true));
                assert_eq!(row.instance, B.to_vec());
            }
            s => panic!("{s:?}"),
        }
        // DENY: a fenced row is never acquired
        let mut fenced = lease(4);
        fenced.fenced_at_generation = 4;
        assert_eq!(
            acquire_step(Some((&fenced, 9)), &NODE, &B, 20_000, 5_000).unwrap(),
            LeaseStep::Fenced
        );
        // DENY: timing outside the rule is refused before anything is written
        assert!(acquire_step(None, &NODE, &A, 59_000, 5_000).is_err());
        // S6.23 M6a ALLOW: the rejoin over the fenced row takes the next generation, unfenced, as a takeover
        match rejoin_step(Some((&fenced, 9)), &NODE, &B, 20_000, 5_000).unwrap() {
            LeaseStep::Write {
                row,
                revision,
                took_over,
            } => assert_eq!(
                (
                    row.generation,
                    row.fenced_at_generation,
                    revision,
                    took_over
                ),
                (5, 0, 10, true)
            ),
            s => panic!("{s:?}"),
        }
    }

    #[test]
    fn a_renewal_writes_only_over_its_own_generation_and_revision() {
        let own = lease(4);
        // ALLOW: own generation, instance and revision
        match renew_step(Some((&own, 9)), &A, 4, Some(9)).unwrap() {
            LeaseStep::Write { row, revision, .. } => {
                assert_eq!((row.renew_seq, revision, row.generation), (4, 10, 4));
            }
            s => panic!("{s:?}"),
        }
        // ALLOW: an unknown last outcome is matched by the generation alone
        assert!(matches!(
            renew_step(Some((&own, 11)), &A, 4, None).unwrap(),
            LeaseStep::Write { revision: 12, .. }
        ));
        // DENY: an older generation after a re-acquire, another instance, another revision, no row
        assert_eq!(
            renew_step(Some((&own, 9)), &A, 3, Some(9)).unwrap(),
            LeaseStep::Conflict
        );
        assert_eq!(
            renew_step(Some((&own, 9)), &B, 4, Some(9)).unwrap(),
            LeaseStep::Conflict
        );
        assert_eq!(
            renew_step(Some((&own, 9)), &A, 4, Some(8)).unwrap(),
            LeaseStep::Conflict
        );
        assert_eq!(renew_step(None, &A, 4, None).unwrap(), LeaseStep::Conflict);
        // DENY: fenced at its own generation
        let mut fenced = own.clone();
        fenced.fenced_at_generation = 4;
        assert_eq!(
            renew_step(Some((&fenced, 9)), &A, 4, Some(9)).unwrap(),
            LeaseStep::Fenced
        );
    }
}
