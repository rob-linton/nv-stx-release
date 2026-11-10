//! The `import_operation` family of the console store (`0xC015`; WP-D3-29 task 2 slice 3a, nv-stx3's SEAM-23 rulings
//! D329g-R1..R8 of 8 November 2026): one record per package import (SEAM-23 §3.16.2, the import is an operation),
//! upserted by `op` (`OperationId`, `op_…`), JSON (serde, `deny_unknown_fields`).
//!
//! - Written at exactly three points, each one durable batch: the creation as `pending` (alone in its batch, before the
//!   202, SEAM-17 INV-MGT-07), the terminal state (`cached` in the cache entry's batch, or `failed`, each with the
//!   slice-2 audit record when the import reached the dial step), and the open-time sweep that turns an interrupted `pending` record into `failed`
//!   `CON_IMPORT_UNAVAILABLE`. The intermediate states `downloading` and `verifying` are never journaled.
//! - The Idempotency-Key is kept only as its SHA-256 (`key_sha256`), bound to the creating principal (`owner`), with
//!   the SHA-256 of the canonical request body (`body_sha256`), for the life of the record.
//! - At most [`MAX_IMPORT_OPERATIONS`] records are kept. Creating one more first removes the oldest terminal records
//!   with a tombstone: the record rewritten with `removed: true`, as #1423's `0xC012` `deleted` tombstone, so a removed
//!   `op` stays gone after a replay; replay drops it from memory. With no terminal record to remove the creation is
//!   refused (`ERR_LIMIT_EXCEEDED`).
//! - A record that does not decode, or whose state and outcome disagree, fails the open (the journal's rule).

use nv_stx_errors::{ErrorCode, con, err};
use nv_stx_types::id::{OperationId, PrincipalId};
use serde::{Deserialize, Serialize};

use super::{ConsoleStore, Enrollment, Rec, TxnError};

/// The most import operation records kept (R3).
pub(crate) const MAX_IMPORT_OPERATIONS: usize = 64;

/// An import's state (SEAM-23 §3.16.2: Pending → Downloading → Verifying → Cached | Failed).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ImportState {
    Pending,
    /// In memory only.
    Downloading,
    /// In memory only.
    Verifying,
    /// In the console cache (slice 3b). Slice 3a's terminal `staged` never shipped and decodes as this (D329h-R5).
    #[serde(alias = "staged")]
    Cached,
    Failed,
}

impl ImportState {
    /// `cached` or `failed`.
    pub(crate) const fn is_terminal(self) -> bool {
        matches!(self, Self::Cached | Self::Failed)
    }
}

/// A cached import's outcome: the cache entry's identity, size, stream digest, release and precheck statuses
/// (D329h-R5). The release and status fields default to empty for a slice-3a record, which had none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ImportResult {
    pub(crate) artifact_digest: String,
    pub(crate) size: u64,
    pub(crate) stream_sha256: String,
    #[serde(default)]
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) package_id: String,
    #[serde(default)]
    pub(crate) release_id: String,
    #[serde(default)]
    pub(crate) version: String,
    #[serde(default)]
    pub(crate) signature_status: String,
    #[serde(default)]
    pub(crate) provenance_status: String,
}

/// A failed import's registered code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ImportFailure {
    pub(crate) code: String,
}

/// One import operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ImportOperation {
    /// `op_…`.
    pub(crate) op: String,
    /// The creating principal (`pr_…`), the only one that sees it.
    pub(crate) owner: String,
    pub(crate) source_id: String,
    pub(crate) reference: String,
    pub(crate) expected_artifact_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expected_size: Option<u64>,
    /// The SHA-256 (lowercase hex) of the Idempotency-Key, never the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) key_sha256: Option<String>,
    /// The SHA-256 (lowercase hex) of the canonical request body.
    pub(crate) body_sha256: String,
    pub(crate) state: ImportState,
    pub(crate) created_at_unix_ms: u64,
    pub(crate) updated_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) result: Option<ImportResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) failure: Option<ImportFailure>,
    /// The tombstone: removed by the bound. Left out of the JSON while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) removed: bool,
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl ImportOperation {
    /// Whether the record is one this console writes: valid IDs and digests, a journaled state, and an outcome that
    /// matches it.
    pub(crate) fn valid(&self) -> bool {
        let outcome = match self.state {
            ImportState::Pending => self.result.is_none() && self.failure.is_none(),
            ImportState::Cached => self.result.is_some() && self.failure.is_none(),
            ImportState::Failed => self.result.is_none() && self.failure.is_some(),
            ImportState::Downloading | ImportState::Verifying => false,
        };
        outcome
            && OperationId::parse_text(&self.op).is_ok()
            && PrincipalId::parse_text(&self.owner).is_ok()
            && hex64(&self.body_sha256)
            && self.key_sha256.as_deref().is_none_or(hex64)
    }

    /// This record ended as `failed` with `code` at `now`.
    pub(crate) fn failed(&self, code: ErrorCode, now: u64) -> Self {
        self.failed_with(code.name().unwrap_or("ERR_INTERNAL"), now)
    }

    /// This record ended as `failed` with the code named `code` at `now` (a precheck's `DEP_*` or `CON_*` code is a
    /// name, as an upload's failure records it).
    pub(crate) fn failed_with(&self, code: &str, now: u64) -> Self {
        Self {
            state: ImportState::Failed,
            updated_at_unix_ms: now,
            result: None,
            failure: Some(ImportFailure {
                code: code.to_owned(),
            }),
            ..self.clone()
        }
    }
}

impl Enrollment {
    /// The live import operation `op`.
    pub(crate) fn import_operation(&self, op: &str) -> Option<&ImportOperation> {
        self.import_operations.iter().find(|o| o.op == op)
    }

    /// The live import operation `owner` created under the key whose SHA-256 is `key_sha256`.
    fn import_by_key(&self, owner: &str, key_sha256: &str) -> Option<&ImportOperation> {
        self.import_operations
            .iter()
            .find(|o| o.owner == owner && o.key_sha256.as_deref() == Some(key_sha256))
    }
}

/// Upserts `o` (by `op`); a tombstone removes the record.
pub(super) fn apply(ops: &mut Vec<ImportOperation>, o: ImportOperation) {
    if o.removed {
        ops.retain(|x| x.op != o.op);
    } else if let Some(slot) = ops.iter_mut().find(|x| x.op == o.op) {
        *slot = o;
    } else {
        ops.push(o);
    }
}

/// What [`create`] did.
#[derive(Debug)]
pub(crate) enum Created {
    /// The new record, durable.
    New(ImportOperation),
    /// The same key and body from the same principal: the existing record, nothing started.
    Replay(ImportOperation),
}

enum Refusal {
    Full,
    Code(ErrorCode),
}

fn store_code<E>(e: &TxnError<E>) -> ErrorCode {
    match e {
        TxnError::Store(_) => nv_stx_errors::auz::AUZ_DEPENDENCY_UNAVAILABLE,
        TxnError::Refused(_) => err::ERR_INTERNAL,
    }
}

/// Creates `new` (state `pending`) as one durable batch holding only it, or answers the record its Idempotency-Key
/// already names. When [`MAX_IMPORT_OPERATIONS`] records exist, the oldest terminal ones are removed first (their own
/// batch of tombstones).
///
/// # Errors
/// `ERR_IDEMPOTENCY_KEY_REUSED` for the same key with another body; `ERR_LIMIT_EXCEEDED` when every kept record is
/// still running; `AUZ_DEPENDENCY_UNAVAILABLE` when the store cannot write.
pub(crate) fn create(store: &ConsoleStore, new: &ImportOperation) -> Result<Created, ErrorCode> {
    for _ in 0..2 {
        let attempt = store.transact(|e: &Enrollment| {
            if let Some(k) = new.key_sha256.as_deref()
                && let Some(old) = e.import_by_key(&new.owner, k)
            {
                // SEAM-17 INV-MGT-10: the same key and body replay; another body is refused and nothing runs
                return if old.body_sha256 == new.body_sha256 {
                    Ok((Vec::new(), Created::Replay(old.clone())))
                } else {
                    Err(Refusal::Code(err::ERR_IDEMPOTENCY_KEY_REUSED))
                };
            }
            if e.import_operations.len() >= MAX_IMPORT_OPERATIONS {
                return Err(Refusal::Full);
            }
            // SEAM-17 INV-MGT-07: the operation is durable, alone in its batch, before the 202
            Ok((vec![Rec::ImportOp(new.clone())], Created::New(new.clone())))
        });
        match attempt {
            Ok(c) => return Ok(c),
            Err(TxnError::Refused(Refusal::Code(c))) => return Err(c),
            Err(TxnError::Refused(Refusal::Full)) => evict(store)?,
            Err(e @ TxnError::Store(_)) => return Err(store_code(&e)),
        }
    }
    Err(err::ERR_LIMIT_EXCEEDED)
}

/// Removes the oldest terminal records so one more fits.
fn evict(store: &ConsoleStore) -> Result<(), ErrorCode> {
    store
        .transact(|e: &Enrollment| {
            let over = (e.import_operations.len() + 1).saturating_sub(MAX_IMPORT_OPERATIONS);
            if over == 0 {
                return Ok((Vec::new(), ()));
            }
            let mut terminal: Vec<&ImportOperation> = e
                .import_operations
                .iter()
                .filter(|o| o.state.is_terminal())
                .collect();
            if terminal.is_empty() {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            terminal
                .sort_by(|a, b| (a.created_at_unix_ms, &a.op).cmp(&(b.created_at_unix_ms, &b.op)));
            let recs = terminal
                .into_iter()
                .take(over)
                .map(|o| {
                    Rec::ImportOp(ImportOperation {
                        removed: true,
                        ..o.clone()
                    })
                })
                .collect();
            Ok((recs, ()))
        })
        .map_err(|e| match e {
            TxnError::Refused(c) => c,
            e @ TxnError::Store(_) => store_code(&e),
        })
}

/// The `failed` terminal write (a `cached` one is part of the cache entry's batch): `done` with `audit` (the slice-2 record, when the import reached the dial
/// step), one durable batch.
///
/// # Errors
/// The store's refusal.
pub(crate) fn finish(
    store: &ConsoleStore,
    done: &ImportOperation,
    audit: Option<Rec>,
) -> Result<(), ErrorCode> {
    store
        .transact(|_: &Enrollment| {
            let mut recs = vec![Rec::ImportOp(done.clone())];
            recs.extend(audit);
            Ok::<_, ErrorCode>((recs, ()))
        })
        .map_err(|e| store_code(&e))
}

/// The open-time sweep: every `pending` record was interrupted by a restart and becomes `failed`
/// `CON_IMPORT_UNAVAILABLE`, in one batch. Returns how many.
///
/// # Errors
/// The store's refusal.
pub(crate) fn sweep_interrupted(store: &ConsoleStore, now: u64) -> Result<usize, ErrorCode> {
    store
        .transact(|e: &Enrollment| {
            let recs: Vec<Rec> = e
                .import_operations
                .iter()
                .filter(|o| !o.state.is_terminal())
                .map(|o| Rec::ImportOp(o.failed(con::CON_IMPORT_UNAVAILABLE, now)))
                .collect();
            let n = recs.len();
            Ok::<_, ErrorCode>((recs, n))
        })
        .map_err(|e| store_code(&e))
}
