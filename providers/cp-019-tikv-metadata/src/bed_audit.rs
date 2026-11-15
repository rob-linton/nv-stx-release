//! WP-D0-11 (e) slice 2c-2: the bed's audit read, one namespace partition's T1 stream at one timestamp: its AuditBatch
//! `0x90` rows (stream T1, in `batch_seq` order) and its OutboxEvent `0x70` rows (the source a reader checks the
//! batches' completeness against). Bed tooling (`bed-config-source`, the `bed-audit-read` example): the read the
//! user calls (`tools/bed/bed-remote.py audit`); the product route (SEAM-17 N/audit) is a later slice.
//!
//! Both ranges are built by `nv_stx_metadata`'s codec under the caller's `NamespaceScope`, inside one family header
//! (SEAM-03 INV-MD-07), and every row passes the §3.5 owner check before it is returned (INV-MD-05). The read is
//! bounded: a partition holding more rows than [`MAX_ROWS`] is refused (`MD_BOUND_EXCEEDED`), never cut short.

use nv_stx_errors::NvStxError;
use nv_stx_metadata::authority::{
    AuditBatchKey, MdError, OutboxEventKey, audit_batch_range_in, check_outbox_run,
    outbox_after_range_in,
};
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::records::audit_batch::AuditBatchBody;
use nv_stx_metadata::records::outbox::OutboxEvent;
use nv_stx_types::NamespaceScope;

use crate::authority::decode_record;
use crate::lb_adapter::PolicySnapshot;

/// The most rows of each family one read returns.
pub const MAX_ROWS: u32 = 4_096;
/// `stream_kind` T1.
pub const STREAM_T1: u8 = 1;

/// One partition's T1 stream at one timestamp.
#[derive(Debug, Default)]
pub struct T1Stream {
    /// Every batch, in `batch_seq` order.
    pub batches: Vec<(AuditBatchKey, AuditBatchBody)>,
    /// Every outbox event from order 1, gap-free.
    pub events: Vec<(OutboxEventKey, OutboxEvent)>,
}

fn bounded(n: usize) -> Result<(), MdError> {
    if n >= usize::try_from(MAX_ROWS).unwrap_or(usize::MAX) {
        return Err(MdCodecError::BoundExceeded("audit read above MAX_ROWS rows").into());
    }
    Ok(())
}

/// Reads `ns`'s partition `partition` from `snap` (module doc).
///
/// # Errors
/// The store's failure class (never a short answer, INV-MD-19); `MD_BOUND_EXCEEDED` past [`MAX_ROWS`];
/// `MD_OWNERSHIP_MISMATCH` or `MD_VALUE_MALFORMED` for a row that fails decode, a gap in the outbox, or a row outside
/// its range.
pub async fn read_t1<S: PolicySnapshot>(
    snap: &mut S,
    ns: &NamespaceScope,
    partition: u16,
) -> Result<T1Stream, MdError> {
    // SEAM-03 INV-MD-07: both ranges come from the codec under the caller's namespace, one partition each
    let br = audit_batch_range_in(ns, STREAM_T1, partition)?;
    let rows = snap.scan(br.start, br.end, MAX_ROWS).await?;
    bounded(rows.len())?;
    let mut out = T1Stream::default();
    for (k, v) in rows {
        // SEAM-03 INV-MD-05: the owner stamp is checked against the key before the row is returned
        let body = decode_record::<AuditBatchBody>(&k, &v)?.record;
        let key = AuditBatchKey::decode_in(ns, &k)?;
        if key.stream_kind != STREAM_T1 || key.partition != partition {
            return Err(malformed());
        }
        out.batches.push((key, body));
    }
    let er = outbox_after_range_in(ns, partition, 0)?;
    let rows = snap.scan(er.start, er.end, MAX_ROWS).await?;
    bounded(rows.len())?;
    for (k, v) in rows {
        let event = decode_record::<OutboxEvent>(&k, &v)?.record;
        out.events.push((OutboxEventKey::decode_in(ns, &k)?, event));
    }
    check_outbox_run(partition, 0, MAX_ROWS, &out.events)?;
    Ok(out)
}

/// S6.23 M6b-1: the infrastructure T2 stream of `partition` at one timestamp: its AuditHead `0x13` and every
/// AuditEvent `0x12` from seq 1 below the head, in seq order, each as its stored SEAM-18 bytes (never re-encoded).
///
/// # Errors
/// The store's failure class; `MD_BOUND_EXCEEDED` past [`MAX_ROWS`]; `MD_VALUE_MALFORMED` for a row that fails decode,
/// a gap, a row at or past the head, or a head whose rows are missing.
pub async fn read_infra<S: PolicySnapshot>(
    snap: &mut S,
    partition: u16,
) -> Result<Vec<(u64, Vec<u8>)>, MdError> {
    use nv_stx_metadata::records::infra_audit::{
        decode_infra_audit_event, decode_infra_audit_event_key, decode_infra_audit_head,
        infra_audit_event_range, infra_audit_head_key,
    };
    let hk = infra_audit_head_key(partition)?;
    let next = match snap.get(hk.clone()).await? {
        None => 1,
        Some(v) => decode_infra_audit_head(&hk, &v)?.0.next_seq,
    };
    // SEAM-03 INV-MD-07: one partition of the 0x12 family, from seq 1
    let r = infra_audit_event_range(partition, 0)?;
    let rows = snap.scan(r.start, r.end, MAX_ROWS).await?;
    bounded(rows.len())?;
    let mut out = Vec::with_capacity(rows.len());
    for (k, v) in rows {
        let (p, seq) = decode_infra_audit_event_key(&k)?;
        let want = u64::try_from(out.len()).map_err(|_| malformed())? + 1;
        if p != partition || seq != want || seq >= next {
            return Err(malformed());
        }
        out.push((seq, decode_infra_audit_event(&k, &v)?.0.into_bytes()));
    }
    if u64::try_from(out.len()).map_err(|_| malformed())? + 1 != next {
        return Err(malformed());
    }
    Ok(out)
}

fn malformed() -> NvStxError {
    MdCodecError::ValueMalformed("audit read row outside its range").into()
}

#[cfg(test)]
#[path = "bed_audit_tests.rs"]
mod tests;
