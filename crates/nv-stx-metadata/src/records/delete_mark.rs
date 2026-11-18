//! S6.23 (b2), the SEAM-03 owner's yes (nv-stx5, 18 November 2026; XO GO): the two records that keep a released node's
//! late publication from resurrecting a key a DELETE with no order stamp removed.
//!
//! - **UnstampedDeleteMark** (namespace `0x1C`, key `(bucket_id)`, body [`UnstampedDeleteMark`] `0x0348` v1): one row
//!   per bucket, `unstamped_delete_at_tso` the start TSO of the latest head-clearing write in the bucket that carried no
//!   order stamp (`ObjectHead.cleared_at_tso` 0: the md.cleared_at gate was closed, unread or moved). Written in the
//!   SAME transaction as that head-clearing write, rate-limited by the writer's renewal interval ([`mark_step`]):
//!   absent, or stored below `txn_ts - window`, puts `txn_ts` (monotone, never lowered); otherwise nothing is written.
//!   A stored row that does not decode refuses the DELETE (`MD_VALUE_MALFORMED`), never skipped. Read by a released
//!   node's late publication of a key with no current version, in its publication transaction ([`mark_holds`]): the
//!   publication is held while `mark + window > at`. No `required_caps`: an older binary never reads the family.
//! - **DeleteMarkFloor** (infrastructure `0x24`, no key tuple, body [`DeleteMarkFloor`] `0x0349` v1): the cluster's one
//!   S6.23 floor `{floor_tso}`, insert-only and never deleted. CP-019 writes it only in a transaction whose own
//!   snapshot finds every member advertising both `md.cleared_at` (0x0006) and `md.delete-mark` (0x0007) at its
//!   current lease ([`floor_admits`]); from then on a member is added only when its NodeMdCapabilities `0x23` row lists
//!   both, and the add records `added_tso` in that row.
//!
//! Pilot status: `0x0348`/`0x0349` are this pilot's allocations in MD's `0x03xx` range, namespace `0x1C` and
//! infrastructure `0x24` tags, all checked free against main and every open `origin/PR/*` branch (18 November 2026).
//! The §3.4.4, §3.4.5 and §3.6.11 rows follow in the daily docs PR; until then `schemas/records/md/delete-mark.v1.proto`
//! and this file define the bytes.

use super::cluster_membership::ClusterMembership;
use super::member_lease::MemberLease;
use super::node_md_capabilities::{NodeMdCapabilities, capability_gate_of};
use super::publication::{Body, bad, decode_body, encode_body, id};
use crate::error::MdCodecError;
use crate::key::{DomainClass, KeyBuf, KeyHeader, read_header};
use crate::value::{ValueHeader, ValueProtection, decode_value, encode_value};

/// The namespace family tag of UnstampedDeleteMark.
pub const FAMILY_UNSTAMPED_DELETE_MARK: u8 = 0x1C;
/// `schema_id` of [`UnstampedDeleteMark`] (pilot allocation, see the module note).
pub const UNSTAMPED_DELETE_MARK_SCHEMA_ID: u16 = 0x0348;
/// `schema_version` of [`UnstampedDeleteMark`].
pub const UNSTAMPED_DELETE_MARK_SCHEMA_VERSION: u16 = 1;
/// The infrastructure family tag of DeleteMarkFloor.
pub const FAMILY_DELETE_MARK_FLOOR: u8 = 0x24;
/// `schema_id` of [`DeleteMarkFloor`] (pilot allocation, see the module note).
pub const DELETE_MARK_FLOOR_SCHEMA_ID: u16 = 0x0349;
/// `schema_version` of [`DeleteMarkFloor`].
pub const DELETE_MARK_FLOOR_SCHEMA_VERSION: u16 = 1;

/// The UnstampedDeleteMark body v1 (pilot `0x0348`); its revision is the value header's `record_revision`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct UnstampedDeleteMark {
    /// The 16-byte BucketId the row is stored under (equal to the key's).
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// The start TSO of the latest marked head-clearing write with no order stamp in the bucket, non-zero.
    #[prost(uint64, tag = "2")]
    pub unstamped_delete_at_tso: u64,
}

impl Body for UnstampedDeleteMark {
    const SCHEMA_ID: u16 = UNSTAMPED_DELETE_MARK_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.bucket, "bucket is not a 16-byte non-zero id")?;
        if self.unstamped_delete_at_tso == 0 {
            return Err(bad("unstamped_delete_at_tso is 0"));
        }
        Ok(())
    }
}

/// The mark a head-clearing write with no order stamp in `bucket` at start TSO `txn_ts` writes over `stored` (the
/// row its transaction read, `None` when absent), `window_ms` the writer's renewal interval in ms (0: every such write
/// writes): `Some` new row when the row is absent or its TSO is below `txn_ts - window` (in TSO terms, the window's
/// milliseconds shifted into the TSO's physical bits), never lowering it; `None` when the stored mark is recent enough
/// (the reader's `mark + window > at` still covers this write) or `txn_ts` is 0 (a store with no TSO: nothing to order).
#[must_use]
pub fn mark_step(
    bucket: &[u8; 16],
    stored: Option<&UnstampedDeleteMark>,
    txn_ts: u64,
    window_ms: u32,
) -> Option<UnstampedDeleteMark> {
    if txn_ts == 0 {
        return None;
    }
    let window = u64::from(window_ms) << 18;
    let due = match stored {
        None => true,
        // SEAM-03 INV-MD-38: monotone; a stored mark less than one window below this write's TSO already covers it
        // for the reader (`mark + window > at` for every answer at or before this write); at the edge it is rewritten
        Some(m) => {
            m.unstamped_delete_at_tso < txn_ts
                && m.unstamped_delete_at_tso <= txn_ts.saturating_sub(window)
        }
    };
    due.then(|| UnstampedDeleteMark {
        bucket: bucket.to_vec(),
        unstamped_delete_at_tso: txn_ts,
    })
}

/// Whether a mark at order time `mark_ns` (the TSO's order time) holds a late publication answered at `at` with a
/// window of `window_ns`: `mark_ns + window_ns > at` (saturating). A DELETE the writer skipped marking ran within the
/// window after the stored mark, so this covers it.
#[must_use]
pub fn mark_holds(mark_ns: i64, window_ns: i64, at: i64) -> bool {
    mark_ns.saturating_add(window_ns) > at
}

/// The DeleteMarkFloor body v1 (pilot `0x0349`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DeleteMarkFloor {
    /// The start TSO of the transaction that wrote the floor, non-zero.
    #[prost(uint64, tag = "1")]
    pub floor_tso: u64,
}

impl Body for DeleteMarkFloor {
    const SCHEMA_ID: u16 = DELETE_MARK_FLOOR_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.floor_tso == 0 {
            return Err(bad("floor_tso is 0"));
        }
        Ok(())
    }
}

/// The DeleteMarkFloor key `<infrastructure> 24` (no tuple).
///
/// # Errors
/// None in practice (the codec's).
pub fn delete_mark_floor_key() -> Result<Vec<u8>, MdCodecError> {
    KeyBuf::infrastructure(FAMILY_DELETE_MARK_FLOOR).finish()
}

fn floor_header(key: &[u8]) -> Result<KeyHeader, MdCodecError> {
    let (kh, r) = read_header(key)?;
    if kh.domain != DomainClass::Infrastructure
        || kh.family != FAMILY_DELETE_MARK_FLOOR
        || !r.remaining().is_empty()
    {
        return Err(bad("a key outside the DeleteMarkFloor family"));
    }
    Ok(kh)
}

/// The stored value of `body` at `key`, revision 1 (insert-only): the §3.5 header (infrastructure domain, no owner
/// stamp, no protection, no flags) and the checked body.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family or a body that breaks a rule.
pub fn encode_delete_mark_floor(
    key: &[u8],
    body: &DeleteMarkFloor,
) -> Result<Vec<u8>, MdCodecError> {
    let kh = floor_header(key)?;
    let h = ValueHeader {
        domain: DomainClass::Infrastructure,
        family: FAMILY_DELETE_MARK_FLOOR,
        protection: ValueProtection::None,
        schema_id: DELETE_MARK_FLOOR_SCHEMA_ID,
        schema_version: DELETE_MARK_FLOOR_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, &encode_body(body)?)
}

/// The floor stored as `bytes` at `key` (header, schema, version, protection and flags checked, then the body rules).
///
/// # Errors
/// `MD_VALUE_MALFORMED`.
pub fn decode_delete_mark_floor(key: &[u8], bytes: &[u8]) -> Result<DeleteMarkFloor, MdCodecError> {
    let kh = floor_header(key)?;
    let v = decode_value(&kh, bytes, &[])?;
    if v.header.schema_id != DELETE_MARK_FLOOR_SCHEMA_ID
        || v.header.schema_version != DELETE_MARK_FLOOR_SCHEMA_VERSION
        || v.header.protection != ValueProtection::None
        || v.header.flags != 0
    {
        return Err(bad(
            "a delete-mark floor with another schema, protection or flags",
        ));
    }
    decode_body(&v.body)
}

/// Whether the floor may be written over one snapshot's membership (`record`, `rows` as
/// [`capability_gate_of`] takes them): every member advertises BOTH `md.cleared_at` and `md.delete-mark` at its
/// current lease (each gate all-capable; no own row left out). Never derived from rows existing alone.
#[must_use]
pub fn floor_admits(
    record: Option<(&ClusterMembership, u64)>,
    rows: &[(Option<MemberLease>, Option<NodeMdCapabilities>)],
) -> bool {
    use super::binding_settings::{CLEARED_AT_CAP, DELETE_MARK_CAP};
    [CLEARED_AT_CAP, DELETE_MARK_CAP]
        .iter()
        .all(|cap| capability_gate_of(record, rows, *cap, None).all_capable)
}

/// Whether a joiner's NodeMdCapabilities row admits its add under the floor (the add transaction's rule): present,
/// listing both `md.cleared_at` and `md.delete-mark`, and either advertised with no lease (generation 0, valid only
/// while the node has no MemberLease row) or written at the node's current lease.
#[must_use]
pub fn joiner_admitted(caps: Option<&NodeMdCapabilities>, lease: Option<&MemberLease>) -> bool {
    use super::binding_settings::{CLEARED_AT_CAP, DELETE_MARK_CAP};
    let Some(c) = caps else {
        return false;
    };
    if !(c.lists(CLEARED_AT_CAP) && c.lists(DELETE_MARK_CAP)) {
        return false;
    }
    match lease {
        None => c.generation == 0,
        Some(l) => c.current_for(l),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    const B: [u8; 16] = [0x42; 16];

    #[test]
    fn s623_b2_bodies_round_trip_and_their_rules_are_refused() {
        let m = UnstampedDeleteMark {
            bucket: B.to_vec(),
            unstamped_delete_at_tso: 9 << 18,
        };
        assert_eq!(
            decode_body::<UnstampedDeleteMark>(&encode_body(&m).unwrap()).unwrap(),
            m
        );
        for bad_row in [
            UnstampedDeleteMark {
                bucket: vec![0; 16],
                ..m.clone()
            },
            UnstampedDeleteMark {
                bucket: vec![0x42; 15],
                ..m.clone()
            },
            UnstampedDeleteMark {
                unstamped_delete_at_tso: 0,
                ..m.clone()
            },
        ] {
            assert!(encode_body(&bad_row).is_err());
        }
        let key = delete_mark_floor_key().unwrap();
        assert_eq!(key, [0x01, 0x10, 0x24]);
        let f = DeleteMarkFloor { floor_tso: 7 << 18 };
        let v = encode_delete_mark_floor(&key, &f).unwrap();
        assert_eq!(decode_delete_mark_floor(&key, &v).unwrap(), f);
        assert!(encode_delete_mark_floor(&key, &DeleteMarkFloor { floor_tso: 0 }).is_err());
        let other = super::super::cluster_membership::cluster_membership_key().unwrap();
        assert!(decode_delete_mark_floor(&other, &v).is_err());
    }

    /// The rate limit: absent writes; a stored mark older than the window is raised; one inside the window, or at or
    /// above this TSO, writes nothing (never lowered); window 0 writes whenever the stored mark is older.
    #[test]
    fn s623_b2_the_mark_is_monotone_and_rate_limited() {
        let w = 5u32;
        let at = |ms: u64| ms << 18;
        let first = mark_step(&B, None, at(100), w).unwrap();
        assert_eq!(first.unstamped_delete_at_tso, at(100));
        assert_eq!(
            mark_step(&B, Some(&first), at(104), w),
            None,
            "inside the window"
        );
        assert_eq!(
            mark_step(&B, Some(&first), at(104) + (1 << 18) - 1, w),
            None,
            "inside the window"
        );
        assert_eq!(
            mark_step(&B, Some(&first), at(105), w)
                .unwrap()
                .unstamped_delete_at_tso,
            at(105),
            "at the window's edge it is rewritten"
        );
        assert_eq!(
            mark_step(&B, Some(&first), at(90), w),
            None,
            "never lowered"
        );
        assert_eq!(
            mark_step(&B, Some(&first), at(100), 0),
            None,
            "never lowered"
        );
        assert_eq!(
            mark_step(&B, Some(&first), at(100) + 1, 0)
                .unwrap()
                .unstamped_delete_at_tso,
            at(100) + 1
        );
        assert_eq!(mark_step(&B, None, 0, w), None, "no TSO, nothing to order");
        // the reader's rule covers every skipped write: one at 104 ms is held for an answer at 104 ms
        assert!(mark_holds(100_000_000, 5_000_000, 104_000_000));
        assert!(!mark_holds(100_000_000, 5_000_000, 105_000_000));
        assert!(mark_holds(i64::MAX, 5, i64::MAX - 1));
    }
}
