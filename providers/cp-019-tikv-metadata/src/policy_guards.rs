//! (S3.5 key-on item 7; XO ruling of 14 November 2026; SEAM-03 §3.8 `Guard::PolicyGuards`, co-owner nv-stx5's
//! conditions) The publication commit's re-check of a decision's policy guards: a revocation of the derived writer's
//! owner read rights between that read and the publication commit aborts the commit, with nothing written.
//!
//! [`check_policy_guards`] runs over any [`PolicySnapshot`]: in the product, CP-019's `TikvTxn` wraps itself so every
//! read is a locking point read of its own transaction (`authority::LockedGuardReads`), and the unit tests run it over
//! an in-memory snapshot. The reads and the comparison are the lb's own ([`read_guard_set`], `compare_guards`), with
//! the product's [`NoStandIns`]: a commit decides on stored records only.
//!
//! - Kinds: `NsPolicy` (stripe), `BucketPolicy` and `PrincipalMirror` only. A set holding any other kind (`Folder`,
//!   `Credential`, `TenantMirror` and the system and administrative kinds) is refused whole with
//!   `ERR_FEATURE_DISABLED`, before any read; no entry is skipped.
//! - A moved generation (or, as for the lb, a stored NsPolicy stripe that disagrees with stripe 0, `MD_VALUE_MALFORMED`)
//!   refuses: `AUZ_POLICY_CHANGED`, the code `ResolveRead`'s context check answers for a moved guard (OD-MD-32).
//! - A caller-named key with no record in the transaction's namespace (a bucket or principal of another namespace,
//!   deleted or invented) is read under this scope only (INV-MD-02), so nothing outside it is reached; it refuses as a
//!   moved guard, `AUZ_POLICY_CHANGED`, as the lb answers a guard naming no record (OD-MD-32; the SEAM-03 co-owner's
//!   ruling on #2342 M1). `MD_SCOPE_VIOLATION` stays for a read the scoped gate itself refuses (a scan, another family).
//! - `expected_digest`: SEAM-03 §3.8 types it (`[u8; 16]`) without defining it, so it is taken as SEAM-14 §3.12's
//!   `guard_digest` (the first 16 bytes of SHA-256 over the set's DM-CBE bytes, `nv_stx_auth::capability`), recomputed
//!   here over the pairs as read, never the caller's copy; a mismatch is `ERR_INTERNAL` (the caller bound a digest of
//!   another set).
//!
//! Every refusal is an error of the guard, before the commit: effect none, never `MD_AMBIGUOUS_COMMIT`.

use core::num::NonZeroU64;

use nv_stx_errors::{NvStxError, auz, err};
use nv_stx_metadata::authority::MdError;
use nv_stx_types::{NamespaceScope, PolicyGuardKey, PolicyGuardSet};

use super::exec_reads::{guard_set_first_keys, read_guard_set};
use super::{GuardsRead, NoStandIns, PolicySnapshot};

/// The kind a commit does not re-check, as a log label; `None` for the three it does.
fn unsupported_kind(k: &PolicyGuardKey) -> Option<&'static str> {
    match k {
        PolicyGuardKey::NsPolicy { .. }
        | PolicyGuardKey::BucketPolicy { .. }
        | PolicyGuardKey::PrincipalMirror { .. } => None,
        PolicyGuardKey::Folder { .. } => Some("folder"),
        PolicyGuardKey::Credential { .. } => Some("credential"),
        _ => Some("mirror-or-administrative"),
    }
}

/// Whether every pair of `set` is current in `snap` under `scope` (the module doc's rules), with `expected_digest` the
/// digest of the pairs as read.
///
/// # Errors
/// `ERR_FEATURE_DISABLED` for a kind the commit does not re-check; `AUZ_POLICY_CHANGED` for a moved pair;
/// `MD_SCOPE_VIOLATION` for a caller-named key with no record in the namespace; `ERR_INTERNAL` for an empty set or a
/// digest mismatch; `MD_VALUE_MALFORMED` for malformed or structurally absent state; the store's failure class.
pub(crate) async fn check_policy_guards<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    set: &PolicyGuardSet,
    expected_digest: [u8; 16],
) -> Result<(), MdError> {
    admit_set(set)?;
    let mut as_read: Vec<(PolicyGuardKey, NonZeroU64)> = Vec::with_capacity(set.len());
    match read_guard_set(snap, &NoStandIns, scope, set, Some(&mut as_read)).await? {
        GuardsRead::Current => {}
        // SEAM-14 INV-AUZ-28: a decision whose guard moved before the commit never publishes
        GuardsRead::Moved => {
            tracing::warn!(
                code = "AUZ_POLICY_CHANGED",
                "cp-019: a publication's policy guard moved since its decision; refused, nothing committed"
            );
            return Err(NvStxError::builder(auz::AUZ_POLICY_CHANGED).build());
        }
        // SEAM-03 OD-MD-32: a guard naming no record of this namespace (a deleted mirror or bucket policy, or another
        // namespace's id, read under this scope so nothing outside it was reached) is a moved guard, as the lb answers
        // it: refused, retried, and the redelivery re-decides (SEAM-03 co-owner's ruling on #2342 M1)
        GuardsRead::Unknown => {
            tracing::warn!(
                code = "AUZ_POLICY_CHANGED",
                "cp-019: a publication's policy guard names no record of its namespace; refused, nothing committed"
            );
            return Err(NvStxError::builder(auz::AUZ_POLICY_CHANGED).build());
        }
    }
    let read =
        PolicyGuardSet::new(as_read).map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())?;
    if read.len() != set.len() || nv_stx_auth::capability::guard_digest(&read) != expected_digest {
        tracing::error!(
            code = "ERR_INTERNAL",
            "cp-019: a PolicyGuards digest is not the digest of its pairs as read; refused, nothing committed"
        );
        return Err(NvStxError::builder(err::ERR_INTERNAL).build());
    }
    Ok(())
}

/// The checks of `set` that need no read: an empty set, and a set naming a kind the commit does not re-check (refused
/// whole, before any key of it is read or locked).
///
/// # Errors
/// `ERR_INTERNAL` for an empty set; `ERR_FEATURE_DISABLED` for a kind the commit does not re-check.
pub(crate) fn admit_set(set: &PolicyGuardSet) -> Result<(), MdError> {
    if set.is_empty() {
        tracing::error!("cp-019: a PolicyGuards guard holds no pair; refused, nothing committed");
        return Err(NvStxError::builder(err::ERR_INTERNAL).build());
    }
    // SEAM-03 INV-MD-16: fail closed on the whole set, never committing on the pairs that could be read
    if let Some(kind) = set.pairs().find_map(|(k, _)| unsupported_kind(k)) {
        tracing::warn!(
            kind,
            code = "ERR_FEATURE_DISABLED",
            "cp-019: a PolicyGuards guard names a kind the commit does not re-check; refused, nothing committed"
        );
        return Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build());
    }
    Ok(())
}

/// (S3.5 key-on M2, the SEAM-03 co-owner's #2342 M2) The `Guard::PolicyGuards` a transaction declared before its lock
/// request, as `Guard::NoWriterLock` is declared (D37 cut 4). Their keys ([`guard_set_first_keys`]: every key
/// [`check_policy_guards`] reads for the three kinds it admits) join that request right after its first key, so they
/// are locked before the outbox partition head, which stays last (SEAM-03 OD-MD-06). The sets are checked in `apply`,
/// from the values that request locked, before the commit request. A guard declared once the lock request was sent is
/// checked when declared, as before.
#[derive(Debug, Default)]
pub(crate) struct Deferred {
    /// A lock request with a first key was sent: a guard declared now is checked at once.
    taken: bool,
    /// The keys the declared sets read, distinct, in declaration order.
    keys: Vec<Vec<u8>>,
    /// The declared sets with their digests, checked in `apply`.
    sets: Vec<(PolicyGuardSet, [u8; 16])>,
}

impl Deferred {
    /// Declares `set` for `scope`: refused whole before any read ([`admit_set`]); before the lock request its keys are
    /// recorded and `None` is returned (checked in `apply`); after it, the set is returned for the caller to check now.
    ///
    /// # Errors
    /// As [`admit_set`]; the key codec's.
    pub(crate) fn declare(
        &mut self,
        scope: &NamespaceScope,
        set: PolicyGuardSet,
        expected_digest: [u8; 16],
    ) -> Result<Option<(PolicyGuardSet, [u8; 16])>, MdError> {
        admit_set(&set)?;
        if self.taken {
            return Ok(Some((set, expected_digest)));
        }
        let kinds: Vec<PolicyGuardKey> = set.pairs().map(|(k, _)| k.clone()).collect();
        // SEAM-03 INV-MD-02: built under the transaction's own namespace by the shared mapping, never from the set
        for k in guard_set_first_keys(scope, &kinds)? {
            if !self.keys.contains(&k) {
                self.keys.push(k);
            }
        }
        self.sets.push((set, expected_digest));
        Ok(None)
    }

    /// The keys that join the next lock request after its first key.
    pub(crate) fn keys(&self) -> &[Vec<u8>] {
        &self.keys
    }

    /// A lock request with a first key was sent (its keys included these).
    ///
    /// (key-on L2) Any non-empty `ahead_keys` call marks it, so a caller that lock_aheads an unrelated key before
    /// declaring its guard falls back to declare-time checking: correct, but its guard keys are then locked after that
    /// request, losing the before-the-outbox-head order. The publication always declares before its one lock request.
    pub(crate) fn mark_taken(&mut self) {
        self.taken = true;
    }

    /// The declared sets, for `apply` to check (once).
    pub(crate) fn take_sets(&mut self) -> Vec<(PolicyGuardSet, [u8; 16])> {
        core::mem::take(&mut self.sets)
    }
}

#[cfg(test)]
#[path = "policy_guards_tests.rs"]
mod tests;
