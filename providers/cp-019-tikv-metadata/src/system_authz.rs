//! S5.8 slice 1 part D, SEAM-14 part I (nv-stx7's ruling of 15 November 2026; nv-stx5's SEAM-03 ruling on
//! `RoleBindingRead` (25) of 15 November 2026): the CP-019 half of one `internal.auz.evaluate` over a `[System]` target.
//! Storage's Authorization role decides; this reads, under the `RoleBindingRead` scope only (built from a kernel-minted
//! `RoleBindingReadGrant`, `MetadataScope::for_role_binding_read`), what one system authorization decision needs, in
//! ONE read-only transaction (one start timestamp):
//!
//! - the subject's Principal `0x04` row at the system home, by exact key (item (c));
//! - the System administrative RoleBinding `0x06` rows, ONE bounded range read of at most [`MAX_SCAN_READ`] rows over
//!   the System `0x06` header (item (b); a tenant's `0x06` rows lie under another header and are never read). The
//!   System scope at that bound is `MD_BOUND_EXCEEDED`, fail closed as `namespace_authz`'s reader is, never truncated.
//!
//! Every row read leaves: which bindings are `Active`, the subject's and grant is the evaluator's question, not the
//! store's (item (e)). A row under the System header whose body names another scope or another binding fails the read.
//!
//! STALE (nv-stx5's ruling, "STALE"): main has no System generation key, so the facts carry the read's snapshot TSO and
//! [`SystemAuthzFacts::digest`], the SHA-256 of the `(binding_id, record_revision)` of every `0x06` row read and the
//! subject's `0x04` `record_revision` ([`facts_digest`]). A decision is valid for its snapshot; a cached one is STALE
//! past the evaluate cache bound or when the caller presents a newer digest.
//!
//! Every error is the store's or the row's own, never an empty answer: quorum loss stays `MD_QUORUM_UNAVAILABLE`, and a
//! row that fails its checks fails the read. Nothing is cached across dispatches, and nothing here logs a key.

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    GuardedTxn, MAX_SCAN_READ, MdError, MetadataAuthority, MetadataScope, PrincipalKey,
    ScopePurpose, ScopedRange, TxnMode, TxnOptions, Versioned,
};
use nv_stx_metadata::key::AdminScope;
use nv_stx_metadata::records::cluster_session::PrincipalRecord;
use nv_stx_metadata::records::role_binding::{RoleBinding, admin_scope_of};

/// The domain-separation prefix of [`facts_digest`].
pub const FACTS_DIGEST_TAG: &[u8] = b"nvstx.system-authz-facts.v1";

/// What one read found for the scope's subject in the System scope.
#[derive(Clone, PartialEq, Eq)]
pub struct SystemAuthzFacts {
    /// The subject's `0x04` row at the system home with its `record_revision`; `None`: no such row.
    pub principal: Option<Versioned<PrincipalRecord>>,
    /// Every System-scope `0x06` row read, in `binding_id` order, each with its `record_revision` (Active or not, the
    /// subject's or not: the evaluator filters).
    pub bindings: Vec<Versioned<RoleBinding>>,
    /// The read's snapshot timestamp (the transaction's start TSO).
    pub snapshot_ts: u64,
    /// [`facts_digest`] over the rows above.
    pub digest: [u8; 32],
}

impl core::fmt::Debug for SystemAuthzFacts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SystemAuthzFacts")
            .field("principal_found", &self.principal.is_some())
            .field("bindings", &self.bindings.len())
            .field("snapshot_ts", &self.snapshot_ts)
            .finish_non_exhaustive()
    }
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn malformed() -> MdError {
    NvStxError::builder(md::MD_VALUE_MALFORMED).build()
}

/// The facts digest (nv-stx5's STALE ruling (i)): SHA-256 over [`FACTS_DIGEST_TAG`], the number of bindings as a
/// big-endian `u32`, then per binding in ascending `binding_id` order its 16-byte `binding_id` and its `record_revision`
/// as a big-endian `u64`, then the subject's `0x04`: `0x00` when absent, else `0x01` and its `record_revision` as a
/// big-endian `u64`. `bindings` may come in any order; each `binding_id` is 16 bytes (the row's checks hold it).
#[must_use]
pub fn facts_digest(bindings: &[(&[u8], u64)], principal_revision: Option<u64>) -> [u8; 32] {
    let mut sorted: Vec<(&[u8], u64)> = bindings.to_vec();
    sorted.sort_unstable();
    let mut ctx = Context::new(&SHA256);
    ctx.update(FACTS_DIGEST_TAG);
    ctx.update(
        &u32::try_from(sorted.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for (id, rev) in sorted {
        ctx.update(id);
        ctx.update(&rev.to_be_bytes());
    }
    match principal_revision {
        None => ctx.update(&[0x00]),
        Some(rev) => {
            ctx.update(&[0x01]);
            ctx.update(&rev.to_be_bytes());
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// Reads [`SystemAuthzFacts`] for `subject` under `scope` (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a `RoleBindingRead` scope bound to `subject`, before any read.
/// - `MD_BOUND_EXCEEDED`: the System scope holds [`MAX_SCAN_READ`] or more `0x06` rows.
/// - `MD_VALUE_MALFORMED`: a row under the System header whose body names another scope or binding, or a `0x04` row
///   naming another principal; a row's own failure (`MD_OWNERSHIP_MISMATCH`, ...) or the store's failure class
///   (`MD_QUORUM_UNAVAILABLE`, `MD_DEADLINE`, ...): never an empty answer.
pub async fn read_system_authz<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    subject: nv_stx_types::id::PrincipalId,
) -> Result<SystemAuthzFacts, MdError> {
    // SEAM-03 INV-MD-02: (nv-stx5's item (a)) only the grant's read-only scope reads here, for its own subject
    if scope.purpose() != ScopePurpose::RoleBindingRead
        || scope.binding_subject() != Some(&subject)
        || scope.tenant_id().is_some()
        || scope.namespace_id().is_some()
    {
        return Err(violation());
    }
    let options = TxnOptions {
        mode: TxnMode::Optimistic,
        max_mutations: 0,
        max_write_bytes: 0,
        deadline: scope.deadline(),
    };
    // SEAM-03 INV-MD-02: one transaction, one start timestamp, for every row below
    let mut txn = authority.begin(scope, options).await?;
    let snapshot_ts = txn.start_ts();
    let read = async {
        // (item (c)) the subject's 0x04 at the system home, one exact key
        let principal = txn
            .get::<PrincipalRecord>(&PrincipalKey {
                home: None,
                principal: subject,
            })
            .await?;
        // (item (b)) the one bounded range read of the System 0x06 rows
        let rows = txn
            .scan(&ScopedRange::<RoleBinding>::family(), MAX_SCAN_READ)
            .await?;
        Ok::<_, MdError>((principal, rows))
    }
    .await;
    let _ = txn.rollback().await;
    let (principal, rows) = read?;
    // SEAM-03 INV-MD-19: (nv-stx5's item (b), as #2293's reader) the System scope at the bound is refused, never
    // answered from a truncated read
    if u32::try_from(rows.len()).unwrap_or(u32::MAX) >= MAX_SCAN_READ {
        tracing::warn!(
            limit = MAX_SCAN_READ,
            "system authz read: the System role bindings reach the scan bound; refused"
        );
        return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
    }
    if let Some(p) = &principal {
        // SEAM-03 INV-MD-38: the row read under the subject's key names the subject
        if p.record.principal_id.as_slice() != subject.as_bytes().as_slice() {
            return Err(malformed());
        }
    }
    let mut bindings = Vec::with_capacity(rows.len());
    for (key, v) in rows {
        // SEAM-03 INV-MD-05: a System row names the System scope and its own binding_id (INV-MD-38; the store's
        // decoder checks both; a row failing either fails the read, it is never skipped)
        if admin_scope_of(&v.record)? != AdminScope::System
            || v.record.binding_id.as_slice() != key.binding.as_bytes().as_slice()
        {
            tracing::warn!(
                "system authz read: a System 0x06 row names another scope or binding; refused"
            );
            return Err(malformed());
        }
        bindings.push(v);
    }
    bindings.sort_unstable_by(|a, b| a.record.binding_id.cmp(&b.record.binding_id));
    let pairs: Vec<(&[u8], u64)> = bindings
        .iter()
        .map(|v| (v.record.binding_id.as_slice(), v.revision))
        .collect();
    let digest = facts_digest(&pairs, principal.as_ref().map(|p| p.revision));
    Ok(SystemAuthzFacts {
        principal,
        bindings,
        snapshot_ts,
        digest,
    })
}

#[cfg(test)]
#[path = "system_authz_tests.rs"]
mod tests;
