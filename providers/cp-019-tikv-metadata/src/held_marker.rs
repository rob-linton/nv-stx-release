//! (S6.23 MAJOR-B, H2 ruled (A); the SEAM-03 owner nv-stx5's yes of 18 November 2026, items 2 and 4) CP-019's half of
//! the HeldKeyMarker `0x1D` records ([`nv_stx_metadata::records::held_key_marker`]).
//!
//! - **The write** ([`marker_only`]): a transaction of the `HeldKeyMarker` scope (`ScopePurpose` 39) is decided from
//!   its DECODED write set alone. Every write is a put of a `0x1D` row inside the scope's own namespace (the scope gate
//!   already refused every other operation and family), at most [`MAX_MARKERS_PER_TXN`], and each body names THIS
//!   process: its node is the node the membership fence was installed for, its instance the instance this process
//!   bound (`TikvAuthority::bind_member_instance`). A set that breaks any rule is refused `MD_SCOPE_VIOLATION` with
//!   nothing written, fenced or not. A set that keeps them is the one write a released process may commit through its
//!   membership fence besides the withdraw-only batch (`crate::fence_exemption`).
//! - **The read** ([`not_found_answer`]): a read that would answer a key not found (`ERR_CONCEALED_NOT_FOUND`) reads the
//!   key's marker and the ClusterMembership record in the same snapshot. A marker whose holder is not Removed answers
//!   the retryable `MD_AUTHORITY_UNAVAILABLE` (S3 503); a Removed holder's marker answers the not found (and a
//!   rate-limited WARN: the marker waits for the GC sweep); a read that fails answers 503.

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{FAMILY_HELD_KEY_MARKER, MdError};
use nv_stx_metadata::key::{DomainClass, read_header};
use nv_stx_metadata::records::cluster_membership::{ClusterMembership, MemberState};
use nv_stx_metadata::records::held_key_marker::{HeldKeyMarker, MAX_MARKERS_PER_TXN};
use nv_stx_metadata::records::publication::decode_body;

/// One buffered mutation as [`marker_only`] sees it.
#[derive(Clone, Copy, Debug)]
pub struct MarkerWrite<'a> {
    /// The encoded key.
    pub key: &'a [u8],
    /// The put's encoded body; `None` for a delete.
    pub put: Option<&'a [u8]>,
}

/// Whether `writes`, a `HeldKeyMarker` transaction's whole write set in the namespace `(tenant, namespace)`, is a set
/// of markers of this process (module doc): `node` is the fence's node, `instance` the bound instance (`None` for
/// either: none known, every set refused). Answers the number of markers.
///
/// # Errors
/// The first rule the set breaks, named for the caller's log line (the commit is then refused `MD_SCOPE_VIOLATION`
/// with nothing written).
pub fn marker_only<'a>(
    writes: impl IntoIterator<Item = MarkerWrite<'a>>,
    ns: ([u8; 16], [u8; 16]),
    node: Option<[u8; 16]>,
    instance: Option<[u8; 16]>,
) -> Result<usize, &'static str> {
    // SEAM-03 INV-MD-02: the caller's verified node and process instance, never a body's own claim
    let Some(node) = node else {
        return Err("no membership fence: no verified node");
    };
    let Some(instance) = instance else {
        return Err("no bound process instance");
    };
    let mut n = 0usize;
    for w in writes {
        let (h, _) = read_header(w.key).map_err(|_| "a key that does not parse")?;
        if h.domain != DomainClass::Namespace || h.tenant != Some(ns.0) || h.namespace != Some(ns.1)
        {
            return Err("a write outside the transaction's namespace scope");
        }
        if h.family != FAMILY_HELD_KEY_MARKER {
            return Err("a write of another family");
        }
        let Some(body) = w.put else {
            return Err("a delete");
        };
        let m = decode_body::<HeldKeyMarker>(body).map_err(|_| "a marker that does not decode")?;
        if m.node.as_slice() != node.as_slice() {
            return Err("a marker naming another node");
        }
        if m.instance.as_slice() != instance.as_slice() {
            return Err("a marker naming another process instance");
        }
        n += 1;
    }
    if n == 0 {
        return Err("no marker");
    }
    if n > MAX_MARKERS_PER_TXN {
        return Err("more than 256 markers in one transaction");
    }
    Ok(n)
}

/// What a read that would answer not found answers instead (module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotFound {
    /// No marker: the not found stands.
    Absent,
    /// A marker whose holder is not Removed: the retryable 503.
    Held,
    /// A marker whose holder is Removed: the not found stands (WARN, rate-limited).
    RemovedHolder,
}

/// The answer of a not-found read from the key's marker and (only when a marker is present) the ClusterMembership
/// record, both read in the read's own snapshot.
///
/// # Errors
/// A read's failure, answered as the retryable `MD_AUTHORITY_UNAVAILABLE` (never the not found).
pub fn not_found_answer(
    marker: Result<Option<HeldKeyMarker>, MdError>,
    membership: Result<Option<ClusterMembership>, MdError>,
) -> Result<NotFound, NvStxError> {
    let m = match marker {
        Ok(None) => return Ok(NotFound::Absent),
        Ok(Some(m)) => m,
        Err(e) => return Err(unavailable("the marker read failed", &e)),
    };
    let record = membership.map_err(|e| unavailable("the membership read failed", &e))?;
    let removed = record.is_some_and(|r| {
        <[u8; 16]>::try_from(m.node.as_slice())
            .ok()
            .and_then(|n| {
                r.member(&n)
                    .map(|e| e.member_state() == MemberState::Removed)
            })
            .unwrap_or(false)
    });
    Ok(if removed {
        NotFound::RemovedHolder
    } else {
        NotFound::Held
    })
}

fn unavailable(why: &'static str, e: &MdError) -> NvStxError {
    tracing::warn!(
        code = ?e.code(),
        why,
        "S6.23 MAJOR-B: a not-found read could not read the key's HeldKeyMarker; answered retryable (503), never 404"
    );
    held_refusal()
}

/// The `Retry-After` a held key's 503 carries, in milliseconds (SEAM-20 §3.20: the S3 rendering sends `Retry-After`
/// for `MD_AUTHORITY_UNAVAILABLE` only with a known hint). A returning node resolves its held keys in its background
/// pass, so a client retrying after a second finds most of them resolved.
pub const HELD_RETRY_AFTER_MS: u32 = 1_000;

/// The retryable refusal a held key's not-found read answers (S3 503 with `Retry-After`).
#[must_use]
pub fn held_refusal() -> NvStxError {
    NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE)
        .retry_after(HELD_RETRY_AFTER_MS)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_metadata::authority::{HeldKeyMarkerKey, NamespaceKey as _, NodeWindowKey};
    use nv_stx_metadata::records::cluster_membership::Member;
    use nv_stx_metadata::records::publication::encode_body;
    use nv_stx_types::NamespaceScope;
    use nv_stx_types::id::{BucketId, NamespaceId, NodeId, TenantId};
    use nv_stx_types::name::ObjectKey;

    const NODE: [u8; 16] = [7; 16];
    const INSTANCE: [u8; 16] = [8; 16];

    fn ns(n: u8) -> NamespaceScope {
        NamespaceScope {
            tenant: TenantId::from_bytes([1; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
        }
    }

    fn marker(key: &[u8], node: [u8; 16], instance: [u8; 16]) -> (Vec<u8>, Vec<u8>) {
        let m = HeldKeyMarker {
            bucket: vec![3; 16],
            key: key.to_vec(),
            node: node.to_vec(),
            instance: instance.to_vec(),
            generation: 2,
            carrier: vec![9; 16],
            at_tso: 5,
        };
        let k = HeldKeyMarkerKey {
            bucket: BucketId::from_bytes([3; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
        }
        .encode_in(&ns(2))
        .unwrap();
        (k, encode_body(&m).unwrap())
    }

    fn set(rows: &[(Vec<u8>, Vec<u8>)]) -> Vec<MarkerWrite<'_>> {
        rows.iter()
            .map(|(k, v)| MarkerWrite {
                key: k,
                put: Some(v),
            })
            .collect()
    }

    fn own() -> ([u8; 16], [u8; 16]) {
        (*ns(2).tenant.as_bytes(), *ns(2).namespace.as_bytes())
    }

    /// S6.23 MAJOR-B exemption DENY/ALLOW: markers of this node and process instance pass; a marker naming another
    /// node or another instance, a write of another family (NodeWindow `0x1B`), a delete, another namespace's marker,
    /// an empty set, more than 256 markers, and a process with no fence node or no bound instance are refused.
    #[test]
    fn s623_majb_only_this_process_markers_pass() {
        let rows = vec![marker(b"a", NODE, INSTANCE), marker(b"b", NODE, INSTANCE)];
        // ALLOW
        assert_eq!(
            marker_only(set(&rows), own(), Some(NODE), Some(INSTANCE)),
            Ok(2)
        );
        // DENY: another node, another instance
        let other_node = vec![
            marker(b"a", NODE, INSTANCE),
            marker(b"b", [6; 16], INSTANCE),
        ];
        assert_eq!(
            marker_only(set(&other_node), own(), Some(NODE), Some(INSTANCE)),
            Err("a marker naming another node")
        );
        let other_instance = vec![marker(b"a", NODE, [5; 16])];
        assert_eq!(
            marker_only(set(&other_instance), own(), Some(NODE), Some(INSTANCE)),
            Err("a marker naming another process instance")
        );
        // DENY: no verified node or instance
        assert!(marker_only(set(&rows), own(), None, Some(INSTANCE)).is_err());
        assert!(marker_only(set(&rows), own(), Some(NODE), None).is_err());
        // DENY: another family
        let window = NodeWindowKey {
            node: NodeId::from_bytes(NODE).unwrap(),
        }
        .encode_in(&ns(2))
        .unwrap();
        let mixed = [
            MarkerWrite {
                key: &rows[0].0,
                put: Some(&rows[0].1),
            },
            MarkerWrite {
                key: &window,
                put: Some(&rows[0].1),
            },
        ];
        assert_eq!(
            marker_only(mixed, own(), Some(NODE), Some(INSTANCE)),
            Err("a write of another family")
        );
        // DENY: a delete
        let delete = [MarkerWrite {
            key: &rows[0].0,
            put: None,
        }];
        assert_eq!(
            marker_only(delete, own(), Some(NODE), Some(INSTANCE)),
            Err("a delete")
        );
        // DENY: another namespace's marker
        let foreign = (*ns(2).tenant.as_bytes(), *ns(4).namespace.as_bytes());
        assert!(marker_only(set(&rows), foreign, Some(NODE), Some(INSTANCE)).is_err());
        // DENY: an empty set, and one above the bound
        assert_eq!(
            marker_only([], own(), Some(NODE), Some(INSTANCE)),
            Err("no marker")
        );
        let many: Vec<_> = (0..=MAX_MARKERS_PER_TXN)
            .map(|i| marker(format!("k{i}").as_bytes(), NODE, INSTANCE))
            .collect();
        assert_eq!(
            marker_only(set(&many), own(), Some(NODE), Some(INSTANCE)),
            Err("more than 256 markers in one transaction")
        );
    }

    fn membership(state: MemberState) -> ClusterMembership {
        ClusterMembership {
            cluster_epoch: 1,
            protocol_floor: 1,
            created_on_empty: false,
            members: vec![Member {
                state: state as i32,
                ..Member::seeded(NODE)
            }],
        }
    }

    fn body() -> HeldKeyMarker {
        HeldKeyMarker {
            bucket: vec![3; 16],
            key: b"k".to_vec(),
            node: NODE.to_vec(),
            instance: INSTANCE.to_vec(),
            generation: 2,
            carrier: Vec::new(),
            at_tso: 5,
        }
    }

    /// S6.23 MAJOR-B read: no marker -> the not found; a marker of a Joining, Active or Fenced holder, or of a holder
    /// the record does not list -> 503; a Removed holder -> the not found; a failed marker or membership read -> 503.
    #[test]
    fn s623_majb_a_not_found_read_answers_from_the_marker() {
        let fail = || NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build();
        // the held refusal is retryable and carries its Retry-After hint (S3 renders 503 + Retry-After)
        let held = held_refusal();
        assert_eq!(held.code(), md::MD_AUTHORITY_UNAVAILABLE);
        assert!(held.retry_after().is_some());
        assert_eq!(
            not_found_answer(Ok(None), Err(fail())).ok(),
            Some(NotFound::Absent)
        );
        for s in [
            MemberState::Joining,
            MemberState::Active,
            MemberState::Fenced,
        ] {
            assert_eq!(
                not_found_answer(Ok(Some(body())), Ok(Some(membership(s)))).ok(),
                Some(NotFound::Held),
                "{s:?}"
            );
        }
        assert_eq!(
            not_found_answer(Ok(Some(body())), Ok(None)).ok(),
            Some(NotFound::Held),
            "no record: never Removed"
        );
        assert_eq!(
            not_found_answer(Ok(Some(body())), Ok(Some(membership(MemberState::Removed)))).ok(),
            Some(NotFound::RemovedHolder)
        );
        assert_eq!(
            not_found_answer(Err(fail()), Ok(None)).unwrap_err().code(),
            md::MD_AUTHORITY_UNAVAILABLE
        );
        assert_eq!(
            not_found_answer(Ok(Some(body())), Err(fail()))
                .unwrap_err()
                .code(),
            md::MD_AUTHORITY_UNAVAILABLE
        );
    }
}
