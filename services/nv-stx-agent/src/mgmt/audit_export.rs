//! R2 audit delivery, the host's side (S4.22 S4; SEAM-18 §3.7 R2, §3.8 "Audit acknowledgment contract", owner
//! rulings Q6 and Q8; nv-stx6's C3/C4): the agent batches its J1 audit records for each configured R2 sink, serves the
//! batches to CP-006 (`audit_batches`, host method 2) and moves that sink's R2 cursor on CP-006's `audit_ack` (host
//! method 3), journalled as the host-journal record `0x80B1` `AuditExportCursor` (SEAM-19 §3.20 register).
//!
//! - **Batches.** The J1 batcher ([`nv_stx_telemetry::export::r2::seal_j1`]): unsigned and hash-chained (OD-TEL-22
//!   (a)), the exact stored `0x0100` event bytes. A batch the host has served stays in memory, byte for byte, until it
//!   is acknowledged durably, so a re-send is the same bytes and the same digest. A sink with no durable batch starts at
//!   the stream's chain anchor, the genesis batch (CT-TEL-58: J1 carries no certificate chain). The batches live in
//!   memory only: after an agent restart the batches after the journalled cursor are sealed again from J1.
//! - **Cursor.** One per `(sink, stream)`, the last batch acknowledged `Durable` for the exact `batch_digest` the host
//!   sent ([`nv_stx_telemetry::export::r2::advance`]); `Received`, `Rejected`, a wrong digest, a replayed or older seq
//!   and a gap never move it (SEAM-18 INV-TEL-06). A move is journalled (one `0x80B1` record, one batch, `fdatasync`)
//!   before it is in force; a journal that refuses it leaves the cursor where it was. At open the cursor folds to the
//!   last frame per key, forward only: a frame at or below the folded `batch_seq` is ignored by rule and logged, never
//!   folded backwards.
//! - **R1 is untouched.** Nothing here removes, trims or rewrites a J1 record (SEAM-18 INV-TEL-05: R1 is compacted only
//!   after retention and, where policy requires, the R2 ack; this slice compacts nothing).
//! - **Scope.** Only a sink of the stored configuration with an `AuditSinkGrant` is served; `independent_copy` stays
//!   `unavailable` (acceptance is not qualification, §3.8; qualification is M2).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use nv_stx_config::audit_export_cursor_record::{
    self as rec, AuditExportCursorRecord, PAYLOAD_VERSION, RECORD_TYPE,
};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_mgmt_api::observability::R2CursorView;
use nv_stx_telemetry::audit::batch::ChainStart;
use nv_stx_telemetry::audit::proto::StreamKind;
use nv_stx_telemetry::export::r2::{
    self, AuditAckRequest, AuditAckResponse, AuditBatchesRequest, AuditBatchesResponse, R2Cursor,
    Sent,
};

use crate::bootstrap_store::{Journal, JournalBootstrapStore};
use crate::journal::fold::{FoldError, FoldKey, FoldOwner};

/// The stream this slice delivers: J1, the host journal.
const J1: u8 = StreamKind::J1 as u8;
/// The most bytes of batches one `audit_batches` answer carries (under the 256 KiB `nvpv/1` body); at least one
/// batch is always carried.
const MAX_ANSWER_BYTES: usize = 200 * 1024;
/// The most J1 records read for one sealing pass.
const MAX_RECORDS_READ: usize = 4096;

/// A `nvpv/1` status of this module (SEAM-20 registered names).
pub(crate) const STATUS_MALFORMED: &str = "ERR_MALFORMED_MESSAGE";
/// The sink is not an R2 sink of the stored configuration.
pub(crate) const STATUS_NOT_CONFIGURED: &str = "ERR_FAILED_PREREQUISITE";
/// J1 could not be read or sealed.
pub(crate) const STATUS_UNAVAILABLE: &str = "ERR_DEPENDENCY_UNAVAILABLE";
/// The cursor move was not journalled.
pub(crate) const STATUS_PERSIST: &str = "ERR_PERSISTENCE_FAILED";

/// Where the J1 audit records come from: the host journal's `0x0100` records above `after`, at most `limit`, as
/// `(seq, exact stored bytes)` in ascending seq.
pub(crate) trait AuditSource: Send + Sync {
    /// The records.
    ///
    /// # Errors
    /// The journal cannot be read now.
    fn records(&self, after: Option<u64>, limit: usize) -> Result<Vec<(u64, Vec<u8>)>, ()>;
}

impl AuditSource for JournalBootstrapStore {
    fn records(&self, after: Option<u64>, limit: usize) -> Result<Vec<(u64, Vec<u8>)>, ()> {
        // the compacted audit- files and the live log, each seq once (the GET /v1/system/audit reader)
        self.audit_records(after, limit)
            .map(|r| r.records)
            .map_err(|_| ())
    }
}

/// The R2 sinks the host serves now: the names of the stored configuration's `AuditSinkGrant`s.
pub(crate) trait AuditSinks: Send + Sync {
    /// The names.
    fn audit_sinks(&self) -> Vec<String>;
}

impl AuditSinks for super::observability_store::ObservabilityHost {
    fn audit_sinks(&self) -> Vec<String> {
        self.audit_sink_names()
    }
}

/// SHA-256 (aws-lc-rs), the function the batch codec takes.
fn sha256(b: &[u8]) -> [u8; 32] {
    nv_stx_package::sha256(b)
}

/// One sealed batch the host has served and not seen acknowledged durably.
struct Pending {
    sent: Sent,
    /// Where the chain continues after it.
    after: ChainStart,
    bytes: Vec<u8>,
}

/// One sink's delivery state.
#[derive(Default)]
struct SinkState {
    /// The journalled cursor (none until a first durable ack).
    cursor: Option<AuditExportCursorRecord>,
    /// Sealed after the cursor, in `batch_seq` order.
    pending: Vec<Pending>,
}

impl SinkState {
    fn r2(&self) -> R2Cursor {
        self.cursor.as_ref().map_or(R2Cursor::NONE, |c| R2Cursor {
            batch_seq: c.batch_seq,
            batch_digest: c.batch_digest,
        })
    }

    /// Where the next batch to seal continues: after the last pending batch, else after the cursor, else the anchor.
    fn next(&self) -> ChainStart {
        if let Some(p) = self.pending.last() {
            return p.after;
        }
        r2::delivery_start(self.cursor.as_ref().map(|c| ChainStart {
            batch_seq: c.batch_seq.saturating_add(1),
            prev_batch_digest: c.batch_digest,
            audit_seq: c.last_audit_seq.saturating_add(1),
            next_order: c.last_position.saturating_add(1),
        }))
    }
}

/// The host's R2 delivery: one [`SinkState`] per sink name.
pub(crate) struct AuditExportHost {
    /// The host journal the cursor records go to; locked after `state`, never before.
    journal: Arc<Mutex<dyn Journal>>,
    source: Arc<dyn AuditSource>,
    sinks: Arc<dyn AuditSinks>,
    node: [u8; 16],
    /// The wall clock, Unix ms (batch sealing time and the ack's display time).
    now_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    state: Mutex<BTreeMap<String, SinkState>>,
}

impl std::fmt::Debug for AuditExportHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditExportHost").finish_non_exhaustive()
    }
}

/// The cursors `frames` hold, folded to the last frame per `(sink, stream)` key, forward only.
///
/// # Errors
/// A static reason for a `0x80B1` frame that does not decode (a damaged history is never read as "no cursor").
pub(crate) fn fold_cursors<'a>(
    frames: impl Iterator<Item = &'a Frame>,
) -> Result<BTreeMap<(String, u8), AuditExportCursorRecord>, &'static str> {
    let mut out: BTreeMap<(String, u8), AuditExportCursorRecord> = BTreeMap::new();
    for f in frames.filter(|f| f.record_type == RECORD_TYPE) {
        let r = rec::decode(&f.payload, f.payload_version)
            .map_err(|_| "a 0x80B1 record does not decode")?;
        let key = r.key();
        // SEAM-18 INV-TEL-06: the cursor never moves back: a frame at or below the folded batch_seq is ignored
        if !r.moves_forward_from(out.get(&key)) {
            tracing::warn!(
                sink = %key.0,
                stream_kind = key.1,
                batch_seq = r.batch_seq,
                seq = f.seq,
                "audit export: a 0x80B1 frame would move the cursor back; ignored"
            );
            continue;
        }
        out.insert(key, r);
    }
    Ok(out)
}

impl AuditExportHost {
    /// The host over `journal`, its cursors folded from the `0x80B1` frames.
    ///
    /// # Errors
    /// A static reason when the journal cannot be read, has no node, or its `0x80B1` history is damaged.
    pub(crate) fn open(
        journal: Arc<Mutex<dyn Journal>>,
        source: Arc<dyn AuditSource>,
        sinks: Arc<dyn AuditSinks>,
        node: [u8; 16],
        now_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Result<Self, &'static str> {
        let cursors = {
            let j = journal.lock().map_err(|_| "the journal lock is poisoned")?;
            fold_cursors(j.frames().iter())?
        };
        let state = cursors
            .into_iter()
            .filter(|((_, kind), _)| *kind == J1)
            .map(|((sink, _), c)| {
                (
                    sink,
                    SinkState {
                        cursor: Some(c),
                        pending: Vec::new(),
                    },
                )
            })
            .collect();
        Ok(Self {
            journal,
            source,
            sinks,
            node,
            now_ms,
            state: Mutex::new(state),
        })
    }

    fn state(&self) -> MutexGuard<'_, BTreeMap<String, SinkState>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn configured(&self, sink: &str) -> bool {
        // SEAM-18 INV-TEL-06: only a sink holding an AuditSinkGrant of the stored configuration receives audit
        self.sinks.audit_sinks().iter().any(|s| s == sink)
    }

    /// `audit_batches`: the batches after `sink`'s journalled cursor, at most `max_count` and within the answer bound,
    /// sealing more from J1 when fewer are pending.
    ///
    /// # Errors
    /// A registered status name.
    pub(crate) fn batches(
        &self,
        req: &AuditBatchesRequest,
    ) -> Result<AuditBatchesResponse, &'static str> {
        if !self.configured(&req.sink) {
            return Err(STATUS_NOT_CONFIGURED);
        }
        let max = usize::try_from(req.max_count).unwrap_or(1);
        let mut st = self.state();
        let s = st.entry(req.sink.clone()).or_default();
        if s.pending.len() < max {
            let start = s.next();
            let after = start.next_order.checked_sub(1).filter(|a| *a > 0);
            let records = self.source.records(after, MAX_RECORDS_READ).map_err(|()| {
                tracing::warn!(sink = %req.sink, "audit export: J1 could not be read");
                STATUS_UNAVAILABLE
            })?;
            let now_ns =
                i64::try_from((self.now_ms)().saturating_mul(1_000_000)).unwrap_or(i64::MAX);
            let sealed = r2::seal_j1(
                start,
                &records,
                self.node,
                now_ns,
                max.saturating_sub(s.pending.len()),
                sha256,
            )
            .map_err(|e| {
                tracing::error!(sink = %req.sink, reason = %e.reason(), "audit export: J1 batch not sealed");
                STATUS_UNAVAILABLE
            })?;
            for (b, bytes) in sealed {
                let after = r2::after(&b).map_err(|_| STATUS_UNAVAILABLE)?;
                let digest = after.prev_batch_digest;
                s.pending.push(Pending {
                    sent: Sent {
                        batch_seq: b.batch_seq,
                        batch_digest: digest,
                    },
                    after,
                    bytes,
                });
            }
        }
        let mut batches = Vec::new();
        let mut size = 0usize;
        for p in s.pending.iter().take(max) {
            if !batches.is_empty() && size.saturating_add(p.bytes.len()) > MAX_ANSWER_BYTES {
                break;
            }
            size = size.saturating_add(p.bytes.len());
            // the stored bytes, byte for byte, on every send (SEAM-18 §3.5)
            batches.push(p.bytes.clone());
        }
        Ok(AuditBatchesResponse {
            cursor: Some(s.r2().position()),
            batches,
        })
    }

    /// `audit_ack`: moves `sink`'s cursor only on `Durable` for the exact digest of the next batch the host sent,
    /// journalled before it is in force.
    ///
    /// # Errors
    /// A registered status name: the sink is not configured, or the cursor record was not journalled.
    pub(crate) fn ack(&self, req: &AuditAckRequest) -> Result<AuditAckResponse, &'static str> {
        if !self.configured(&req.sink) {
            return Err(STATUS_NOT_CONFIGURED);
        }
        let mut st = self.state();
        let s = st.entry(req.sink.clone()).or_default();
        let cursor = s.r2();
        let sent = s
            .pending
            .iter()
            .find(|p| p.sent.batch_seq == req.batch_seq)
            .map(|p| (p.sent, p.after));
        // SEAM-18 INV-TEL-06: the cursor rule; only Durable for the exact digest of the batch sent moves it
        let moved = match r2::advance(cursor, sent.map(|(s, _)| s), req) {
            Ok(m) => m,
            Err(hold) => {
                tracing::warn!(
                    sink = %req.sink,
                    batch_seq = req.batch_seq,
                    hold = hold.reason(),
                    "audit export: ack does not move the R2 cursor"
                );
                return Ok(AuditAckResponse {
                    advanced: false,
                    cursor: Some(cursor.position()),
                    hold: hold.reason().to_owned(),
                });
            }
        };
        let Some((_, after)) = sent else {
            return Err(STATUS_UNAVAILABLE);
        };
        let record = AuditExportCursorRecord {
            sink: req.sink.clone(),
            stream_kind: J1,
            batch_seq: moved.batch_seq,
            batch_digest: moved.batch_digest,
            last_audit_seq: after.audit_seq.saturating_sub(1),
            last_position: after.next_order.saturating_sub(1),
            acked_unix_ms: (self.now_ms)(),
        };
        let payload = rec::encode(&record).map_err(|e| {
            tracing::error!(error = %e, "audit export: no 0x80B1 record");
            STATUS_PERSIST
        })?;
        {
            let mut j = self.journal.lock().map_err(|_| STATUS_PERSIST)?;
            // SEAM-19 INV-DEP-09: the cursor moves only once its record is durable (one batch, fdatasync)
            if let Err(e) = j.append_batch(&[(RECORD_TYPE, PAYLOAD_VERSION, payload)]) {
                tracing::warn!(sink = %req.sink, error = %e, "audit export: the 0x80B1 record was not journalled");
                return Err(STATUS_PERSIST);
            }
        }
        tracing::info!(
            sink = %req.sink,
            batch_seq = moved.batch_seq,
            "audit export: R2 cursor advanced on a durable ack"
        );
        s.pending.retain(|p| p.sent.batch_seq > moved.batch_seq);
        s.cursor = Some(record);
        Ok(AuditAckResponse {
            advanced: true,
            cursor: Some(moved.position()),
            hold: String::new(),
        })
    }

    /// Each sink's R2 cursor for `GET /v1/system/observability/config` (display only): the last durable `batch_seq`
    /// (`"0"` when none), its `batch_digest` and when the ack was journalled.
    pub(crate) fn cursor_views(&self) -> BTreeMap<String, R2CursorView> {
        self.state()
            .iter()
            .map(|(name, s)| (name.clone(), cursor_view(s.cursor.as_ref())))
            .collect()
    }
}

/// The view of one cursor (`None`: no durable batch yet).
pub(crate) fn cursor_view(c: Option<&AuditExportCursorRecord>) -> R2CursorView {
    R2CursorView {
        batch_seq: c.map_or(0, |c| c.batch_seq).to_string(),
        batch_digest: c.map(|c| c.batch_digest.iter().map(|x| format!("{x:02x}")).collect()),
        last_success: c
            .filter(|c| c.acked_unix_ms > 0)
            .and_then(|c| Rfc3339Millis::from_unix_millis(c.acked_unix_ms)),
    }
}

/// The `0x80B1` fold owner (S4.22 S4; nv-stx's register "last frame per (sink, stream)", forward only), for every
/// caller of `Store::compact`. The key is the decoded `(sink, stream_kind)`; a superseded frame is dropped only below
/// the kept frame's `batch_seq`, and the fold over what is kept must equal the start-up fold over everything.
// Store::compact has no service caller yet (owed to the journal wiring, WP-D0-05 S4c-2d, with the other owners)
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct AuditExportCursorFold;

fn decoded(f: &Frame) -> Result<AuditExportCursorRecord, FoldError> {
    rec::decode(&f.payload, f.payload_version)
        .map_err(|_| FoldError::Undecodable("a 0x80B1 record does not decode"))
}

impl FoldOwner for AuditExportCursorFold {
    fn record_types(&self) -> &'static [u16] {
        &[RECORD_TYPE]
    }

    fn key(&self, f: &Frame) -> Result<Option<FoldKey>, FoldError> {
        // the key comes from the decoded fields, never from the frame's position
        let r = decoded(f)?;
        let mut k = r.sink.into_bytes();
        k.push(0);
        k.push(r.stream_kind);
        Ok(Some(FoldKey(k)))
    }

    fn may_drop(&self, superseded: &Frame, kept: &Frame) -> Result<bool, FoldError> {
        Ok(decoded(superseded)?.batch_seq < decoded(kept)?.batch_seq)
    }

    fn check(&self, full: &[&Frame], folded: &[&Frame]) -> Result<(), FoldError> {
        let fold =
            |frames: &[&Frame]| fold_cursors(frames.iter().copied()).map_err(FoldError::Refused);
        if fold(full)? != fold(folded)? {
            return Err(FoldError::Refused(
                "the fold would change an R2 audit export cursor",
            ));
        }
        Ok(())
    }
}

/// The `audit_batches` answer to one request body.
///
/// # Errors
/// A registered status name.
pub(crate) fn batches_answer(host: &AuditExportHost, body: &[u8]) -> Result<Vec<u8>, &'static str> {
    use prost::Message as _;
    let req = r2::decode_batches_request(body).map_err(|_| STATUS_MALFORMED)?;
    host.batches(&req).map(|r| r.encode_to_vec())
}

/// The `audit_ack` answer to one request body.
///
/// # Errors
/// A registered status name.
pub(crate) fn ack_answer(host: &AuditExportHost, body: &[u8]) -> Result<Vec<u8>, &'static str> {
    use prost::Message as _;
    let req = r2::decode_ack_request(body).map_err(|_| STATUS_MALFORMED)?;
    host.ack(&req).map(|r| r.encode_to_vec())
}

#[cfg(test)]
mod tests;
