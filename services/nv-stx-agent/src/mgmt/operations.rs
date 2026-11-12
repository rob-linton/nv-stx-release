//! The agent's long-running operations (S1.6 S6-R15/R16; SEAM-17 §3.4, §3.7).
//!
//! - **Store.** Each operation's current state, folded from its host-journal `0x0040` records
//!   ([`nv_stx_mgmt_api::operation`], one [`OperationFold`] per operation) at start-up, then kept in step with every
//!   record the packages store journals. At most [`MAX_KEPT`] operations are kept in memory (the oldest terminal one
//!   goes first); compaction of `0x0040` is a residual (no compactor caller yet, as `0x0031`).
//! - **Corruption.** A record that does not decode, or breaks the fold (S6-R13), is refused and logged; its operation
//!   is not served (SEAM-17 INV-MGT-32: never "latest wins"). S6-R18: an undecodable record whose key 1 still names
//!   the operation marks it corrupt (one `error!`): never reconciled or appended to, left out of the list, its GET a
//!   500 to one who may see it (never an older rev), and its upload mints no new operation. S6-R18b: a record that names no
//!   operation makes the store unreadable for the life of the process (one `error!`): every operations GET is a 500
//!   to any session, and nothing is reconciled, appended or minted.
//! - **Mint.** Only [`mint`]: one `OperationId::generate` from the agent's CSPRNG per operation, never derived from the
//!   request, the upload ID or the Idempotency-Key (nv-stx ruling (a)).

use std::collections::BTreeMap;

use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::operation::{
    self as op, OperationCodecError, OperationFold, OperationKind, OperationRecord, OperationState,
    Origin,
};
use nv_stx_mgmt_api::package::UPLOADS_PATH;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{OperationId, PackageUploadId, PrincipalId};

use super::listener::OsEntropy;

/// Operations kept in memory.
pub(crate) const MAX_KEPT: usize = 1024;
/// Operations one `GET /v1/operations` lists (S6-R15; no cursor in v1).
pub(crate) const MAX_LISTED: usize = 100;
/// The operations collection.
pub(crate) const OPERATIONS_PATH: &str = "/v1/operations";

/// One journal batch entry: (record type, payload version, payload).
pub(crate) type Entry = (u16, u16, Vec<u8>);

/// The operations this agent serves.
#[derive(Debug, Default)]
pub(crate) struct OperationStore {
    ops: BTreeMap<OperationId, OperationFold>,
    /// Operations whose records broke the fold or did not decode (S6-R18): never served, reconciled or appended to;
    /// each with the initiator and target of its last decodable rev, when it had one.
    corrupt: BTreeMap<OperationId, Option<(PrincipalId, String)>>,
    /// A `0x0040` record named no operation (S6-R18b): for the life of this process every operations GET is a 500,
    /// and nothing is reconciled, appended or minted.
    unreadable: bool,
}

impl OperationStore {
    /// The store the journal's `0x0040` records prove.
    pub(crate) fn from_frames<'a>(frames: impl IntoIterator<Item = &'a Frame>) -> Self {
        let mut s = Self::default();
        for f in frames
            .into_iter()
            .filter(|f| f.record_type == op::RECORD_TYPE)
        {
            match op::decode_operation_record(&f.payload, f.payload_version) {
                Ok(rec) => {
                    s.apply(rec);
                }
                // S6-R18: key 1 still names the operation, which is corrupt from here on
                Err(e) => match op::operation_id_of(&f.payload) {
                    Some(id) => s.mark_corrupt(id, &e.to_string()),
                    // S6-R18b: the whole store is unreadable for the life of this process, logged once
                    None if !s.unreadable => {
                        s.unreadable = true;
                        tracing::error!(f.seq = f.seq, error = %e, "operations: a 0x0040 record names no operation; the operations store is unreadable: nothing is served, reconciled, appended or minted until restart");
                    }
                    None => {}
                },
            }
        }
        s.trim();
        s
    }

    /// Marks `id` corrupt (S6-R18), logged once with its operation_id; its last decodable rev leaves the store.
    fn mark_corrupt(&mut self, id: OperationId, error: &str) {
        if self.corrupt.contains_key(&id) {
            return;
        }
        let last = self.get(&id).map(|r| (r.initiated_by, r.target.clone()));
        tracing::error!(f.operation_id = %id.to_text(), error = %error, "operations: a 0x0040 record is corrupt; the operation is not served, reconciled or appended to");
        self.ops.remove(&id);
        self.corrupt.insert(id, last);
    }

    /// Applies the next record of its operation; `false` (logged) when the fold refuses it.
    pub(crate) fn apply(&mut self, rec: OperationRecord) -> bool {
        let id = rec.operation_id;
        if self.corrupt.contains_key(&id) {
            return false;
        }
        let last = self
            .get(&id)
            .map(|r| (r.initiated_by, r.target.clone()))
            .or_else(|| Some((rec.initiated_by, rec.target.clone())));
        let fold = self.ops.entry(id).or_default();
        if let Err(e) = fold.apply(rec) {
            tracing::error!(f.operation_id = %id.to_text(), error = %e, "operations: a 0x0040 record breaks the fold; the operation is not served");
            self.ops.remove(&id);
            self.corrupt.insert(id, last);
            return false;
        }
        self.trim();
        true
    }

    /// `Some(initiator of its last decodable rev)` when `id` is corrupt (S6-R18).
    pub(crate) fn corrupt_initiator(&self, id: &OperationId) -> Option<Option<PrincipalId>> {
        self.corrupt.get(id).map(|l| l.as_ref().map(|(p, _)| *p))
    }

    /// Whether a corrupt operation acts on `target` (S6-R18: its upload mints no new operation).
    pub(crate) fn is_corrupt_target(&self, target: &str) -> bool {
        self.corrupt
            .values()
            .any(|l| l.as_ref().is_some_and(|(_, t)| t == target))
    }

    /// The operations marked corrupt (S6-R18), in id order: their ids only, never a record or payload.
    pub(crate) fn corrupt_ids(&self) -> Vec<OperationId> {
        self.corrupt.keys().copied().collect()
    }

    /// Whether a `0x0040` record named no operation (S6-R18b: the store is unreadable for the life of this process).
    pub(crate) fn unreadable(&self) -> bool {
        self.unreadable
    }

    /// The current record of `id`.
    pub(crate) fn get(&self, id: &OperationId) -> Option<&OperationRecord> {
        self.ops.get(id).and_then(|f| f.get(id))
    }

    /// The newest operation acting on `target`.
    pub(crate) fn of_target(&self, target: &str) -> Option<&OperationRecord> {
        self.newest().into_iter().find(|r| r.target == target)
    }

    /// Every kept operation, newest first (accepted time, then ID).
    pub(crate) fn newest(&self) -> Vec<&OperationRecord> {
        let mut v: Vec<&OperationRecord> = self.ops.values().flat_map(|f| f.records()).collect();
        v.sort_by(|a, b| {
            (b.accepted_unix_ms, b.operation_id).cmp(&(a.accepted_unix_ms, a.operation_id))
        });
        v
    }

    /// Past [`MAX_KEPT`], the oldest terminal operation (else the oldest) leaves memory.
    fn trim(&mut self) {
        while self.ops.len() > MAX_KEPT {
            let all = self.newest();
            let victim = all
                .iter()
                .rev()
                .find(|r| r.state.is_terminal())
                .or_else(|| all.last())
                .map(|r| r.operation_id);
            match victim {
                Some(id) => {
                    self.ops.remove(&id);
                }
                None => break,
            }
        }
    }
}

/// The target of the `upload_complete` operation of `upload`.
pub(crate) fn upload_target(upload: &PackageUploadId) -> String {
    format!("{UPLOADS_PATH}/{}", upload.to_text())
}

/// The upload an `upload_complete` target names.
pub(crate) fn upload_of_target(target: &str) -> Option<PackageUploadId> {
    target
        .strip_prefix(UPLOADS_PATH)
        .and_then(|t| t.strip_prefix('/'))
        .and_then(|t| PackageUploadId::parse_text(t).ok())
}

/// Rev 1 (running) of a new `upload_complete` operation on `upload`, with a freshly minted ID; `None` when the CSPRNG
/// is unavailable (SEAM-02 INV-DM-24: no ID).
pub(crate) fn mint(
    upload: &PackageUploadId,
    initiated_by: PrincipalId,
    idempotency_key: Option<String>,
    development_epoch: DevelopmentEpoch,
    now_unix_ms: u64,
) -> Option<OperationRecord> {
    // nv-stx ruling (a): the ID comes only from the agent's entropy, never from the request, upload or key
    let operation_id =
        OperationId::generate(&mut OsEntropy(aws_lc_rs::rand::SystemRandom::new())).ok()?;
    Some(OperationRecord {
        operation_id,
        kind: OperationKind::UploadComplete,
        state: OperationState::Running,
        target: upload_target(upload),
        initiated_by,
        origin: Origin::HttpNode,
        idempotency_key,
        development_epoch,
        accepted_unix_ms: now_unix_ms,
        finished_unix_ms: None,
        error_detail_code: None,
        rev: 1,
    })
}

/// The next rev of `prev` in `state` (with `detail_code` when failed), at `now_unix_ms` when terminal.
pub(crate) fn next(
    prev: &OperationRecord,
    state: OperationState,
    detail_code: Option<&str>,
    now_unix_ms: u64,
) -> OperationRecord {
    OperationRecord {
        state,
        finished_unix_ms: state.is_terminal().then_some(now_unix_ms),
        error_detail_code: (state == OperationState::Failed)
            .then(|| detail_code.unwrap_or_default().to_owned()),
        rev: prev.rev.saturating_add(1),
        ..prev.clone()
    }
}

/// `rec` as a journal batch entry.
pub(crate) fn entry(rec: &OperationRecord) -> Result<Entry, OperationCodecError> {
    Ok((
        op::RECORD_TYPE,
        op::PAYLOAD_VERSION,
        op::encode_operation_record(rec)?,
    ))
}
