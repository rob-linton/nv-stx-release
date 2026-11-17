//! S6.23 M6b-1 / M9-1: the infrastructure T2 stream read, built in every build. A released member's rejoin takes its
//! FINAL record over it, so it cannot live in the bed-only `bed_audit` module (which re-exports it for the
//! `bed-audit-read` example). The read is bounded: a partition holding more rows than [`MAX_ROWS`] is refused
//! (`MD_BOUND_EXCEEDED`), never cut short.

use nv_stx_errors::NvStxError;
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::records::infra_audit::{
    decode_infra_audit_event, decode_infra_audit_event_key, decode_infra_audit_head,
    infra_audit_event_range, infra_audit_head_key,
};

use crate::lb_adapter::PolicySnapshot;

/// The most rows one read returns.
pub const MAX_ROWS: u32 = 4_096;

/// The infrastructure T2 stream of `partition` at one timestamp: its AuditHead `0x13` and every AuditEvent `0x12` from
/// seq 1 below the head, in seq order, each as its stored SEAM-18 bytes (never re-encoded).
///
/// # Errors
/// The store's failure class; `MD_BOUND_EXCEEDED` past [`MAX_ROWS`]; `MD_VALUE_MALFORMED` for a row that fails decode,
/// a gap, a row at or past the head, or a head whose rows are missing.
pub async fn read_infra<S: PolicySnapshot>(
    snap: &mut S,
    partition: u16,
) -> Result<Vec<(u64, Vec<u8>)>, MdError> {
    let hk = infra_audit_head_key(partition)?;
    let next = match snap.get(hk.clone()).await? {
        None => 1,
        Some(v) => decode_infra_audit_head(&hk, &v)?.0.next_seq,
    };
    // SEAM-03 INV-MD-07: one partition of the 0x12 family, from seq 1
    let r = infra_audit_event_range(partition, 0)?;
    let rows = snap.scan(r.start, r.end, MAX_ROWS).await?;
    if rows.len() >= usize::try_from(MAX_ROWS).unwrap_or(usize::MAX) {
        return Err(MdCodecError::BoundExceeded("audit read above MAX_ROWS rows").into());
    }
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
#[path = "infra_audit_read_tests.rs"]
mod tests;
