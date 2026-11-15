//! BED ONLY (S6.23 M6b-2, option R-a; the SEAM-05 owner's ruling of 16 November 2026, four conditions): the one write
//! set a released process may still commit through its membership fence (`TikvTxn::commit_many`, after
//! `check_member_fence` answered `MD_INSTANCE_FENCED`): the withdrawal of its own pending acks, object-io's
//! `withdraw_given_up_only` batch, which can never bring a key back.
//!
//! [`withdraw_only`] decides it from the DECODED write set alone (condition 1: family and value, never a caller flag):
//! - every write is a put inside the fenced process's own namespace scope (condition 4: the transaction's scope, no
//!   widening); a delete of any key is refused (condition 3);
//! - a PublicationMarker `0x16` put sits in its object's group, is expected absent and decodes `Abandoned` (condition 3;
//!   a `Committed` marker is a publication);
//! - an OutboxEvent `0x70` put is expected absent, of class `audit.required` or `gc.handoff`, and names the commit of a
//!   marker in the same set (condition 2);
//! - an OutboxPartitionHead `0x71` put comes only with an event;
//! - any other family refuses the whole set, and so does a set with no marker (an outbox-only batch, condition 2).
//!
//! INV-IO-33's kernel recheck stays the reclaim backstop; this check does not rely on it.

use std::collections::BTreeSet;

use nv_stx_metadata::authority::{
    FAMILY_OUTBOX_EVENT, FAMILY_OUTBOX_PARTITION_HEAD, FAMILY_PUBLICATION_MARKER,
};
use nv_stx_metadata::key::{DomainClass, FAMILY_OBJECT_GROUP, read_header};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::{OutboxEvent, OutboxPartitionHead, class_of};
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker, decode_body};

/// One buffered mutation as [`withdraw_only`] sees it.
#[derive(Clone, Copy, Debug)]
pub struct FencedWrite<'a> {
    /// The encoded key.
    pub key: &'a [u8],
    /// The put's encoded body; `None` for a delete.
    pub put: Option<&'a [u8]>,
    /// The write is expected absent (a compare-and-swap on absence).
    pub absent: bool,
}

/// Whether `writes`, a fenced transaction's whole write set in the namespace `(tenant, namespace)`, is a withdraw-only
/// batch (module doc); answers the number of `Abandoned` markers it writes.
///
/// # Errors
/// The first rule the set breaks, named for the caller's log line (the commit is then refused `MD_INSTANCE_FENCED`
/// with nothing written).
pub fn withdraw_only<'a>(
    writes: impl IntoIterator<Item = FencedWrite<'a>>,
    ns: ([u8; 16], [u8; 16]),
) -> Result<usize, &'static str> {
    let mut markers: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut named: Vec<Vec<u8>> = Vec::new();
    let mut heads = 0usize;
    for w in writes {
        let (h, _) = read_header(w.key).map_err(|_| "a key that does not parse")?;
        // condition 4: the fenced process's own namespace scope, never widened
        if h.domain != DomainClass::Namespace || h.tenant != Some(ns.0) || h.namespace != Some(ns.1)
        {
            return Err("a write outside the transaction's namespace scope");
        }
        // condition 3: a delete of any key
        let Some(body) = w.put else {
            return Err("a delete");
        };
        match (h.family, h.record_family) {
            (FAMILY_OBJECT_GROUP, FAMILY_PUBLICATION_MARKER) => {
                if !w.absent {
                    return Err("a marker not expected absent");
                }
                let m = decode_body::<PublicationMarker>(body)
                    .map_err(|_| "a marker that does not decode")?;
                if m.outcome != MarkerOutcome::Abandoned as i32 {
                    return Err("a marker that is not Abandoned (a publication)");
                }
                markers.insert(m.commit_id);
            }
            (FAMILY_OUTBOX_EVENT, _) => {
                if !w.absent {
                    return Err("an outbox event not expected absent");
                }
                let e = decode_body::<OutboxEvent>(body)
                    .map_err(|_| "an outbox event that does not decode")?;
                if !matches!(
                    class_of(&e.r#type),
                    Some(EventClass::AuditRequired | EventClass::GcHandoff)
                ) {
                    return Err("an outbox event of another class");
                }
                if e.commit_id.is_empty() {
                    return Err("an outbox event naming no commit");
                }
                named.push(e.commit_id);
            }
            (FAMILY_OUTBOX_PARTITION_HEAD, _) => {
                decode_body::<OutboxPartitionHead>(body)
                    .map_err(|_| "an outbox head that does not decode")?;
                heads += 1;
            }
            _ => return Err("a write of another family"),
        }
    }
    // condition 2: at least one Abandoned marker; an outbox-only batch is refused
    if markers.is_empty() {
        return Err("no Abandoned marker (an outbox-only batch)");
    }
    // condition 2: every event names the commit of a marker in this transaction
    if named.iter().any(|c| !markers.contains(c)) {
        return Err("an outbox event naming a commit no marker of the set settles");
    }
    if heads > 0 && named.is_empty() {
        return Err("an outbox head with no event");
    }
    Ok(markers.len())
}
