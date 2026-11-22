//! OD-TEL-24 (borrowed for the infrastructure T2 sealer; SEAM-18 §3.8 for the infrastructure stream, partition 0): the
//! CP-019 half of the infrastructure audit sealer. It mirrors storage's T1 sealer (`exec::audit_sealer`) over the
//! infrastructure families of `nv_stx_metadata::records::infra_audit` (AuditEvent `0x12`, AuditHead `0x13`, AuditBatch
//! `0x14`), and the Administrative T2 reader's direction (`crate::audit_t2`).
//!
//! - **`sealed_through`** ([`sealed_through`], [`read_sealed_through`]): the newest AuditBatch `0x14` of the partition,
//!   snapshot-read in the appender's own transaction, decoded by SEAM-18's batch decoder and held to its row (stream T2
//!   at system scope, the row's partition and `batch_seq`, a head range): its `last_audit_seq`, 0 with no batch. A stale
//!   snapshot under-reports it, so the appender over-reports its lag: the reserve bound fails closed. A batch that seals
//!   past the head is corruption ([`crate::membership_audit::infra_append`]).
//! - **The seal** ([`TikvAuthority::seal_infra_audit`], pure half [`infra_seal_apply`]): ONE pessimistic transaction
//!   snapshot-reads the newest batch (its `batch_digest`, `batch_seq`, `last_audit_seq`) and the events after it (at
//!   most [`MAX_BATCH_EVENTS`]). With none, nothing is locked or written. Otherwise it locks the AuditBatch row at
//!   `batch_seq + 1`; a row already there means a concurrent sealer won ([`InfraSealOutcome::Lost`]: nothing written,
//!   retried on the next tick). Else the events are sealed (contiguous from `last_audit_seq + 1`, closed at 256 events
//!   or [`INFRA_BATCH_BUDGET`]), signed through the caller's signer (storage's `svc` leaf, SEAM-13 §3.19.2
//!   `audit-seal`; unsigned without one, OD-TEL-22, as the T1 sealer), stamped `Unqualified`, and written at that row.
//!   The head is never locked: appenders never serialise with the sealer.

use nv_stx_errors::{NvStxError, err};
use nv_stx_metadata::authority::{
    InfraAuditBatchRow, MdError, MetadataScope, infra_audit_batch_scope_range,
};
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::key::KeyRange;
use nv_stx_metadata::records::admin_audit::AdminAuditBatch;
use nv_stx_metadata::records::audit_batch::{AuditBatchBody, MAX_AUDIT_BATCH_BODY};
use nv_stx_metadata::records::infra_audit::{
    decode_infra_audit_batch, decode_infra_audit_batch_key, decode_infra_audit_event,
    decode_infra_audit_event_key, encode_infra_audit_batch, infra_audit_batch_key,
    infra_audit_batch_range, infra_audit_event_range,
};
use nv_stx_metadata::scope_gate::ScopeGate;
use nv_stx_telemetry::audit::batch::{
    AuditBatch, HeadRange, MAX_BATCH_EVENTS, ROLE_STORAGE, SealHeader, SealedBy, SourceRange,
    decode_batch, encode_batch, seal, source_range,
};
use nv_stx_telemetry::audit::proto::{
    AuditStreamRef, ClockQualityStamp, ClockState, ScopeKind, StreamKind, TelemetryScope,
};
use tikv_client::{CheckLevel, TimestampExt, Transaction, TransactionOptions};

use super::{TikvAuthority, map_client_error};
use crate::membership_audit::Writes;

/// The event bytes one batch may carry: one MD value less 8 KiB for the header, the leaf and the signature (the T1
/// sealer's `BATCH_BUDGET`; every infrastructure event fits, `MAX_ADMIN_AUDIT_EVENT_BODY`).
pub const INFRA_BATCH_BUDGET: usize = MAX_AUDIT_BATCH_BODY - 8 * 1024;

/// The caller's `audit-seal` signer: fills `sealed_by`'s key fields, `signature` and `sealer_cert_chain` in place.
pub type SealSign<'a> = &'a (dyn Fn(&mut AuditBatch) -> Result<(), NvStxError> + Sync);

/// Who seals, and when.
#[derive(Clone, Copy)]
pub struct InfraSealer<'a> {
    /// The sealing node (`sealed_by.node_id`).
    pub node: [u8; 16],
    /// The sealer's clock (`sealed_unix_ns`, stamped `Unqualified`).
    pub sealed_unix_ns: i64,
    /// The signer; `None` seals unsigned (SEAM-18 OD-TEL-22: a sealer without its leaf).
    pub sign: Option<SealSign<'a>>,
}

impl core::fmt::Debug for InfraSealer<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InfraSealer")
            .field("signed", &self.sign.is_some())
            .finish_non_exhaustive()
    }
}

/// What one seal did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InfraSealOutcome {
    /// A batch committed (once the caller's transaction commits) over head seqs `first_seq..=last_seq`.
    Sealed {
        /// Its `batch_seq`.
        batch_seq: u64,
        /// Its first audit seq.
        first_seq: u64,
        /// Its last audit seq: the stream's new `sealed_through`.
        last_seq: u64,
    },
    /// No event after the newest batch: nothing written.
    Nothing,
    /// The batch row was already there (a concurrent sealer won): nothing written; retry on the next tick.
    Lost,
}

fn corruption(why: &'static str) -> MdError {
    MdCodecError::ValueMalformed(why).into()
}

fn internal(why: &'static str) -> MdError {
    tracing::warn!(why, "infrastructure audit sealer: a seal was refused");
    NvStxError::builder(err::ERR_INTERNAL).build()
}

fn sha(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn system_scope() -> TelemetryScope {
    TelemetryScope {
        kind: ScopeKind::System as i32,
        ..Default::default()
    }
}

/// The batch stored at `key` (an AuditBatch `0x14` key of `partition`), decoded by SEAM-18's batch decoder and held to
/// its row: stream T2 at system scope in `partition`, the key's `batch_seq`, a head range of that partition.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a row that does not decode or does not belong to its key.
pub fn newest_batch(partition: u16, key: &[u8], value: &[u8]) -> Result<AuditBatch, MdError> {
    let (p, batch_seq) = decode_infra_audit_batch_key(key)?;
    let (body, _) = decode_infra_audit_batch(key, value)?;
    // SEAM-18 INV-TEL-05: the stored bytes are read through the one batch decoder, never re-encoded
    let b = decode_batch(body.as_bytes())
        .map_err(|_| corruption("infrastructure audit batch does not decode"))?;
    let stream_ok = b.stream.as_ref().is_some_and(|s| {
        s.stream_kind == StreamKind::T2 as i32
            && s.scope
                .as_ref()
                .is_some_and(|c| c.kind == ScopeKind::System as i32)
            && s.partition.as_slice() == partition.to_be_bytes()
    });
    let head_ok = matches!(
        b.source_range.as_ref().and_then(|r| r.range.as_ref()),
        Some(source_range::Range::Head(h)) if h.partition == u32::from(partition)
    );
    if p != partition || b.batch_seq != batch_seq || !stream_ok || !head_ok {
        return Err(corruption(
            "infrastructure audit batch does not belong to its row",
        ));
    }
    Ok(b)
}

/// `sealed_through` of `partition` from its newest batch row `(key, value)` (module doc): its `last_audit_seq`, 0 with
/// no batch.
///
/// # Errors
/// As [`newest_batch`].
pub fn sealed_through(partition: u16, newest: Option<(&[u8], &[u8])>) -> Result<u64, MdError> {
    newest.map_or(Ok(0), |(k, v)| {
        newest_batch(partition, k, v).map(|b| b.last_audit_seq)
    })
}

/// The newest AuditBatch `0x14` row of `partition`, read at `txn`'s start timestamp (never locked).
async fn newest_row(
    txn: &mut Transaction,
    partition: u16,
) -> Result<Option<(Vec<u8>, Vec<u8>)>, MdError> {
    // SEAM-03 INV-MD-07: one partition of the 0x14 family, newest first, one row
    let r = infra_audit_batch_range(partition)?;
    let mut rows = txn
        .scan_reverse(r.start..r.end, 1)
        .await
        .map_err(|e| map_client_error(&e, None))?;
    Ok(rows.next().map(|p| {
        let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
        (Vec::<u8>::from(k), v)
    }))
}

/// (OD-TEL-24 follow-up) The range of a typed transaction's newest-batch read (`GuardedTxn::last_infra_audit_batch`):
/// `partition`'s AuditBatch `0x14` range, built only under a `BudgetGrantAdmin` `scope` and passed through the
/// transaction's own `gate` before the store is asked. `TikvTxn` and the in-memory doubles share it, so the read they
/// answer is the one the parser ([`sealed_through`]) then holds to its partition.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` under another scope or for a range the gate does not pin (partition 0's only).
pub(crate) fn gated_batch_range(
    scope: &MetadataScope,
    gate: &ScopeGate,
    partition: u16,
) -> Result<KeyRange, MdError> {
    // SEAM-03 INV-MD-07: one partition of the 0x14 family, built under the scope and pinned by its gate
    let r = infra_audit_batch_scope_range(scope, partition)?;
    // SEAM-03 INV-MD-02: (nv-stx5's condition 3) the purpose's family gate and its exact partition-0 range
    gate.scan_range::<InfraAuditBatchRow>(&r)?;
    Ok(r)
}

/// `sealed_through` of `partition` in the caller's open transaction `txn`: its newest batch, snapshot-read (module doc;
/// a stale read over-reports the lag, so the bound fails closed).
///
/// # Errors
/// The store's failure class; as [`sealed_through`].
pub(crate) async fn read_sealed_through(
    txn: &mut Transaction,
    partition: u16,
) -> Result<u64, MdError> {
    let row = newest_row(txn, partition).await?;
    sealed_through(
        partition,
        row.as_ref().map(|(k, v)| (k.as_slice(), v.as_slice())),
    )
}

/// The AuditBatch key the next batch after `prev` takes (`batch_seq` 1 with none).
///
/// # Errors
/// `MD_BOUND_EXCEEDED` for an exhausted `batch_seq`.
pub fn next_batch_key(partition: u16, prev: Option<&AuditBatch>) -> Result<Vec<u8>, MdError> {
    let seq =
        prev.map_or(Some(1), |b| b.batch_seq.checked_add(1))
            .ok_or(MdCodecError::BoundExceeded(
                "infrastructure audit batch_seq exhausted",
            ))?;
    Ok(infra_audit_batch_key(partition, seq)?)
}

/// The seal's pure half over what [`TikvAuthority::seal_infra_audit`] read: the newest batch `prev` (decoded,
/// [`newest_batch`]), the AuditEvent rows `rows` after it (`(key, value)`, ascending), and the AuditBatch row at
/// `prev`'s `batch_seq + 1` read locked (`target`). A present `target` is [`InfraSealOutcome::Lost`] and no rows
/// [`InfraSealOutcome::Nothing`], both with no write. Otherwise the rows from `prev.last_audit_seq + 1` (contiguous:
/// a gap or a foreign row is corruption) are sealed, closed at [`MAX_BATCH_EVENTS`] or [`INFRA_BATCH_BUDGET`], signed
/// through `sealer`, and the one write is the batch at `prev.batch_seq + 1`. Answers the outcome and the writes.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a row that does not decode, is outside `partition` or breaks the contiguity, or a newest
/// batch whose digest is not 32 bytes; `MD_BOUND_EXCEEDED` for an exhausted seq; `ERR_INTERNAL` when the batch codec
/// refuses the batch, the signer fails, or the sealed batch does not fit one MD value.
pub fn infra_seal_apply(
    partition: u16,
    prev: Option<&AuditBatch>,
    rows: &[(Vec<u8>, Vec<u8>)],
    target: Option<&[u8]>,
    sealer: &InfraSealer<'_>,
) -> Result<(InfraSealOutcome, Writes), MdError> {
    // SEAM-03 INV-MD-16: (the single-sealer exclusion) the batch row is written once; a concurrent sealer's row stays
    if target.is_some() {
        return Ok((InfraSealOutcome::Lost, Vec::new()));
    }
    let (batch_seq, first_seq, prev_batch_digest) = match prev {
        None => (1, 1, [0u8; 32]),
        Some(b) => (
            b.batch_seq
                .checked_add(1)
                .ok_or(MdCodecError::BoundExceeded(
                    "infrastructure audit batch_seq exhausted",
                ))?,
            b.last_audit_seq
                .checked_add(1)
                .ok_or(MdCodecError::BoundExceeded(
                    "infrastructure audit seq exhausted",
                ))?,
            <[u8; 32]>::try_from(b.batch_digest.as_slice())
                .map_err(|_| corruption("infrastructure audit batch digest is not 32 bytes"))?,
        ),
    };
    let (mut events, mut bytes) = (Vec::new(), 0usize);
    for (k, v) in rows {
        let (p, seq) = decode_infra_audit_event_key(k)?;
        let want = u64::try_from(events.len())
            .ok()
            .and_then(|n| first_seq.checked_add(n));
        // SEAM-18 INV-TEL-05: the head is gap-free, so the batch is exactly the seqs after the newest batch, in order
        if p != partition || Some(seq) != want {
            return Err(corruption(
                "infrastructure audit rows are not contiguous after the newest batch",
            ));
        }
        let event = decode_infra_audit_event(k, v)?.0.into_bytes();
        let cost = event.len().saturating_add(4);
        if events.len() >= MAX_BATCH_EVENTS || bytes.saturating_add(cost) > INFRA_BATCH_BUDGET {
            break;
        }
        bytes = bytes.saturating_add(cost);
        events.push(event);
    }
    if events.is_empty() {
        return Ok((InfraSealOutcome::Nothing, Vec::new()));
    }
    let last_seq = u64::try_from(events.len())
        .ok()
        .and_then(|n| first_seq.checked_add(n))
        .and_then(|x| x.checked_sub(1))
        .ok_or(MdCodecError::BoundExceeded(
            "infrastructure audit seq exhausted",
        ))?;
    let header = SealHeader {
        stream: AuditStreamRef {
            scope: Some(system_scope()),
            stream_kind: StreamKind::T2 as i32,
            partition: partition.to_be_bytes().to_vec(),
        },
        batch_seq,
        first_audit_seq: first_seq,
        source_range: SourceRange {
            range: Some(source_range::Range::Head(HeadRange {
                partition: u32::from(partition),
                first_seq,
                last_seq,
            })),
        },
        prev_batch_digest,
        sealed_by: SealedBy {
            node_id: sealer.node.to_vec(),
            role: ROLE_STORAGE,
            identity_key_id: Vec::new(),
            sealer_cert_sha256: vec![0; 32],
        },
        sealed_unix_ns: sealer.sealed_unix_ns,
        // as the T1 sealer: an unqualified clock still seals, and its stamp says so
        clock: ClockQualityStamp {
            state: ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        },
    };
    let mut b = seal(header, events, sha).map_err(|e| {
        tracing::warn!(
            reason = e.reason(),
            "infrastructure audit sealer: the batch codec refused"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })?;
    if let Some(sign) = sealer.sign {
        sign(&mut b)?;
    }
    let body = encode_batch(&b)
        .ok()
        .and_then(|bytes| AuditBatchBody::new(bytes).ok())
        .ok_or_else(|| internal("the sealed batch does not fit one MD value"))?;
    let key = infra_audit_batch_key(partition, batch_seq)?;
    let value = encode_infra_audit_batch(&key, &AdminAuditBatch(body), 1)?;
    Ok((
        InfraSealOutcome::Sealed {
            batch_seq,
            first_seq,
            last_seq,
        },
        vec![(key, value)],
    ))
}

impl TikvAuthority {
    /// OD-TEL-24 (module doc): seals the next batch of the infrastructure stream's `partition` by `sealer`, in ONE
    /// pessimistic transaction. `Nothing` and `Lost` write nothing; an unknown commit outcome is the store's error, and
    /// the caller's next tick re-reads (a committed batch is then the newest).
    ///
    /// # Errors
    /// As [`infra_seal_apply`] and [`newest_batch`]; the metadata store's.
    pub async fn seal_infra_audit(
        &self,
        partition: u16,
        sealer: &InfraSealer<'_>,
    ) -> Result<InfraSealOutcome, MdError> {
        let active = self.gc_enter()?;
        let mut txn = self
            .client
            .begin_with_options(TransactionOptions::new_pessimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if let Some(a) = &active {
            a.started(txn.start_timestamp().version());
        }
        let applied: Result<(InfraSealOutcome, Writes), MdError> = async {
            let newest = newest_row(&mut txn, partition).await?;
            let prev = newest
                .as_ref()
                .map(|(k, v)| newest_batch(partition, k, v))
                .transpose()?;
            let er =
                infra_audit_event_range(partition, prev.as_ref().map_or(0, |b| b.last_audit_seq))?;
            let limit = u32::try_from(MAX_BATCH_EVENTS).unwrap_or(u32::MAX);
            let rows: Vec<(Vec<u8>, Vec<u8>)> = txn
                .scan(er.start..er.end, limit)
                .await
                .map_err(|e| map_client_error(&e, None))?
                .map(|p| {
                    let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
                    (Vec::<u8>::from(k), v)
                })
                .collect();
            // look before locking: an idle seal takes no lock (no pessimistic rollback per idle tick)
            if rows.is_empty() {
                return Ok((InfraSealOutcome::Nothing, Vec::new()));
            }
            // SEAM-03 INV-MD-16: the batch row locked before it is written; a concurrent sealer's commit is seen here
            let key = next_batch_key(partition, prev.as_ref())?;
            let target = txn
                .get_for_update(key)
                .await
                .map_err(|e| map_client_error(&e, None))?;
            infra_seal_apply(partition, prev.as_ref(), &rows, target.as_deref(), sealer)
        }
        .await;
        let (outcome, writes) = match applied {
            Ok(a) => a,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        if writes.is_empty() {
            let _ = txn.rollback().await;
            return Ok(outcome);
        }
        for (k, v) in writes {
            if let Err(e) = txn.put(k, v).await {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        }
        match txn.commit().await {
            Ok(_) => Ok(outcome),
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        }
    }
}

#[cfg(test)]
#[path = "infra_seal_tests.rs"]
mod tests;
