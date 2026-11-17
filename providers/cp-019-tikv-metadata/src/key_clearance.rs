//! SEAM-06 §3.18 `KeyRetentionClearance` issuer (key-destruction row; INV-LK-45, CT-LK-37): the kernel's check that
//! nothing retained depends on one exact SEAM-15 `KeyRef`, read in the caller's ONE SEAM-03 snapshot. nv-stx-kms
//! refuses a destroy unless a current clearance covers that `KeyRef` (SEAM-22 §3.20 guard 2).
//!
//! In order, each read at the snapshot's timestamp:
//! 1. SEAM-24 backup dependency ([`backup_dependency_in`]): `Found` → [`ClearanceRefusal::BackupDependency`],
//!    `Unknown` → [`ClearanceRefusal::BackupCoverageUnknown`], `None` → go on. Then any open backup ticket in the
//!    namespace (a BackupState `0xB0` kind `0x03` row with `open` set: its key versions have no `0x0B` row before the
//!    A-commit) → [`ClearanceRefusal::BackupCoverageUnknown`]; so does a namespace BackupReader lease (deployment-GC
//!    `0x05`, Active or Expired) whose `protected_ts` is at or before the snapshot: a ticket takes its read point T with
//!    that lease before its own row commits.
//! 2. NamespaceFence `0x0F` `protection_state`: anything but `reconciled` (`uncertain`, an absent or unreadable fence)
//!    → [`ClearanceRefusal::Uncertain`].
//! 3. RecordDirectory `0x22` (top level and in object groups): an entry whose `key_ref` equals the key and whose
//!    `protection_state` is not `Retired` → [`ClearanceRefusal::RetainedRecords`].
//! 4. SupersedingEnvelope `0x26`: a row whose body `key_ref` equals the key → [`ClearanceRefusal::RetainedRecords`].
//!
//! Fail-closed: a snapshot without a read timestamp, a `KeyRef` without a key ID or version, any read or decode failure,
//! and a walk over [`CLEARANCE_SCAN_MAX_ROWS`] are [`ClearanceRefusal::Uncertain`]; a clearance is never issued on
//! doubt. Neither `0x22` nor `0x26` is indexed by key, so steps 3 and 4 walk the namespace's ranges.

use nv_stx_errors::Deadline;
use nv_stx_locks::retention::{ClearanceRefusal, KEY_REF_V1_LEN, KeyRetentionClearance};
use nv_stx_metadata::authority::{
    BACKUP_KIND_STATE, BackupKeyDependencyKey, BackupStateKey, FAMILY_RECORD_DIRECTORY,
    FAMILY_SUPERSEDING_ENVELOPE, MdError, NamespaceFenceKey, NamespaceKey as _,
};
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::key::{FAMILY_OBJECT_GROUP, ScopeHeader, read_header, strinc};
use nv_stx_metadata::records::backup_state::BackupState;
use nv_stx_metadata::records::deployment_gc::{self as dg, LeaseKind, LeaseState, OwnerScopeKind};
use nv_stx_metadata::records::namespace_fence::{
    NamespaceFence, ProtectionState as NamespaceProtection,
};
use nv_stx_metadata::records::record_directory::{
    ProtectionState as RecordState, RecordDirectoryEntry, SupersedingEnvelope,
};
use nv_stx_types::id::BackupPolicyId;
use nv_stx_types::{NamespaceScope, ServiceInstanceRef};

use crate::authority::decode_record;
use crate::backup_coverage::{Dependency, backup_dependency_in};
use crate::backup_snapshot::walk;
use crate::gc_safepoint::MAX_LEASES;
use crate::lb_adapter::PolicySnapshot;

/// The most stored rows one clearance walks over its RecordDirectory and SupersedingEnvelope ranges together; past it
/// the check cannot decide and refuses [`ClearanceRefusal::Uncertain`] (SEAM-03 §3.23: every read is bounded).
pub const CLEARANCE_SCAN_MAX_ROWS: usize = 100_000;

/// What the RecordDirectory and SupersedingEnvelope walk found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Walk {
    Clear,
    Retained,
    OverBound,
}

/// The `key_id` and `key_version` of a SEAM-15 `KeyRef v1`, through the one offset table nv-stx-metadata keeps
/// ([`SupersedingEnvelope::key_of_ref`]); `None` for a zero version (no key version is 0).
fn key_of(key_ref: &[u8; KEY_REF_V1_LEN]) -> Option<([u8; 16], u64)> {
    let probe = SupersedingEnvelope {
        key_ref: key_ref.to_vec(),
        ..SupersedingEnvelope::default()
    };
    probe.key_of_ref().filter(|(_, v)| *v != 0)
}

/// Whether `key_ref` is a SEAM-15 `KeyRef v1` (struct `0x1501`, schema version 1) owned by exactly `scope`: tenant at
/// 20..36 and namespace at 36..52 (crates/nv-stx-kms-proto/src/keyref.rs table). The clearance names only the KeyRef,
/// so every check must have run in the KeyRef's own namespace.
fn owned_by(key_ref: &[u8; KEY_REF_V1_LEN], scope: &NamespaceScope) -> bool {
    key_ref[0..2] == [0x15, 0x01]
        && key_ref[2..4] == [0x00, 0x01]
        && key_ref[20..36] == *scope.tenant.as_bytes()
        && key_ref[36..52] == *scope.namespace.as_bytes()
}

/// A `KeyRetentionClearance` for exactly `key_ref` in `scope`, every read in `snap` (one SEAM-03 snapshot), stamped
/// with the snapshot's read timestamp and `issued_by`. `deadline` bounds the walks.
///
/// # Errors
/// The [`ClearanceRefusal`] of the first check that finds a dependency or cannot decide (module docs).
pub async fn key_retention_clearance<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    key_ref: &[u8; KEY_REF_V1_LEN],
    issued_by: ServiceInstanceRef,
    deadline: Deadline,
) -> Result<KeyRetentionClearance, ClearanceRefusal> {
    // SEAM-06 INV-LK-45: the clearance names the one timestamp all of its reads saw; a snapshot without one cannot
    let Some(at) = snap.read_ts() else {
        tracing::warn!("cp-019: a key clearance snapshot has no read timestamp; no clearance");
        return Err(ClearanceRefusal::Uncertain);
    };
    // SEAM-06 INV-LK-45: a clearance computed in another namespace than the KeyRef's would clear a key whose own
    // namespace's records were never read (pilot-review H1)
    if !owned_by(key_ref, scope) {
        tracing::warn!(
            "cp-019: a key clearance KeyRef is not owned by the checked namespace; no clearance"
        );
        return Err(ClearanceRefusal::Uncertain);
    }
    let Some((key_id, key_version)) = key_of(key_ref) else {
        tracing::warn!("cp-019: a key clearance KeyRef names no key version; no clearance");
        return Err(ClearanceRefusal::Uncertain);
    };
    // SEAM-06 INV-LK-45: a backup that must stay restorable keeps its key version (SEAM-24 §3.12.1)
    match backup_dependency_in(
        snap,
        scope,
        BackupKeyDependencyKey {
            key_id,
            key_version,
        },
    )
    .await
    {
        Dependency::Found => return Err(ClearanceRefusal::BackupDependency),
        Dependency::Unknown => return Err(ClearanceRefusal::BackupCoverageUnknown),
        Dependency::None => {}
    }
    // SEAM-06 INV-LK-45: between a backup's ticket and its A-commit no 0x0B row protects the key version yet, so an
    // open ticket in the namespace may depend on it (nv-stx5's e-2 review L4; XO, 17 Nov 2026)
    match backup_ticket_open(snap, scope, deadline).await {
        Ok(false) => {}
        Ok(true) => return Err(ClearanceRefusal::BackupCoverageUnknown),
        Err(e) => {
            tracing::warn!(code = %e.code(), "cp-019: a key clearance BackupState walk does not read; no clearance");
            return Err(ClearanceRefusal::Uncertain);
        }
    }
    // SEAM-06 INV-LK-45: a ticket's read point T is taken with its namespace BackupReader lease before the ticket row
    // commits, so a held lease with T <= S may back up records this snapshot no longer sees (XO ruling on nv-stx5's
    // T-gap, 17 Nov 2026)
    match backup_reader_held(snap, scope, at, deadline).await {
        Ok(false) => {}
        Ok(true) => return Err(ClearanceRefusal::BackupCoverageUnknown),
        Err(e) => {
            tracing::warn!(code = %e.code(), "cp-019: a key clearance lease walk does not read; no clearance");
            return Err(ClearanceRefusal::Uncertain);
        }
    }
    namespace_reconciled(snap, scope).await?;
    match retained_under(snap, scope, key_ref, deadline).await {
        Ok(Walk::Clear) => Ok(KeyRetentionClearance {
            key_ref: *key_ref,
            // SEAM-06 INV-LK-45: no ProtectionGeneration record exists yet to observe (version protection is the
            // provider's attachment since SEAM-06 0.5), so the check observed none
            checked_protection_generation_watermark: 0,
            computed_at_commit_ts: at,
            issued_by,
        }),
        Ok(Walk::Retained) => Err(ClearanceRefusal::RetainedRecords),
        Ok(Walk::OverBound) => {
            tracing::warn!(
                max_rows = CLEARANCE_SCAN_MAX_ROWS,
                "cp-019: a key clearance walk passed its bound; no clearance"
            );
            Err(ClearanceRefusal::Uncertain)
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "cp-019: a key clearance walk does not read; no clearance");
            Err(ClearanceRefusal::Uncertain)
        }
    }
}

/// The most BackupState rows (one per backup policy) a clearance reads; past it the answer is "open" (fail-closed).
pub const CLEARANCE_MAX_BACKUP_STATES: usize = 1_024;

/// Whether any of the namespace's BackupState `0xB0` kind `0x03` rows holds an open ticket (`open` set), or the walk
/// passes [`CLEARANCE_MAX_BACKUP_STATES`]. Every row passes the §3.5 owner check and its body rules.
async fn backup_ticket_open<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    deadline: Deadline,
) -> Result<bool, MdError> {
    // The kind-0x03 prefix: a BackupState key less its 16-byte policy id (`u8(kind).id(policy)`, raw bytes).
    let any = BackupStateKey {
        policy: BackupPolicyId::from_bytes([0xFF; 16]).map_err(|_| refused("policy id"))?,
    }
    .encode_in(scope)?;
    let start = any[..any.len() - 16].to_vec();
    if start.last() != Some(&BACKUP_KIND_STATE) {
        return Err(refused("BackupState key prefix"));
    }
    let end = strinc(&start)?;
    let mut rows = 0usize;
    let mut open = false;
    walk(snap, start, end, deadline, |k, v| {
        rows += 1;
        if rows > CLEARANCE_MAX_BACKUP_STATES {
            open = true;
            return Ok(false);
        }
        if decode_record::<BackupState>(k, v)?.record.open.is_some() {
            open = true;
            return Ok(false);
        }
        Ok(true)
    })
    .await?;
    Ok(open)
}

/// Whether a ProtectedTimestampLease (deployment-GC `0x05`, keyed by lease id, so the whole range is walked, at most
/// `MAX_LEASES` rows) is a BackupReader lease of `scope`'s namespace, still Active or Expired (not yet Fenced or
/// Released), protecting a read point at or before `at`. Past the bound the answer is "held" (fail-closed).
async fn backup_reader_held<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    at: u64,
    deadline: Deadline,
) -> Result<bool, MdError> {
    let (start, end) = dg::lease_range()?;
    let bound = usize::try_from(MAX_LEASES).unwrap_or(usize::MAX);
    let mut rows = 0usize;
    let mut held = false;
    walk(snap, start, end, deadline, |k, v| {
        rows += 1;
        if rows > bound {
            held = true;
            return Ok(false);
        }
        let (l, _) = dg::decode_lease(k, v)?;
        let live = l.state == LeaseState::Active as i32 || l.state == LeaseState::Expired as i32;
        if live
            && l.kind == LeaseKind::BackupReader as i32
            && l.owner_scope == OwnerScopeKind::Namespace as i32
            && l.owner_tenant.as_slice() == scope.tenant.as_bytes().as_slice()
            && l.owner_namespace.as_slice() == scope.namespace.as_bytes().as_slice()
            && l.protected_ts <= at
        {
            held = true;
            return Ok(false);
        }
        Ok(true)
    })
    .await?;
    Ok(held)
}

fn refused(why: &'static str) -> MdError {
    MdCodecError::KeyMalformed(why).into()
}

/// `Ok` only when the namespace's NamespaceFence `0x0F` reads and its `protection_state` is `reconciled`.
async fn namespace_reconciled<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
) -> Result<(), ClearanceRefusal> {
    let fence = match NamespaceFenceKey.encode_in(scope) {
        Ok(k) => snap.get_decoded::<NamespaceFence>(k).await,
        Err(e) => Err(e),
    };
    match fence {
        // SEAM-06 INV-LK-45: no clearance while protection_state = uncertain (§3.17)
        Ok(Some(f)) if f.record.protection_state == NamespaceProtection::Reconciled as i32 => {
            Ok(())
        }
        Ok(Some(_)) => Err(ClearanceRefusal::Uncertain),
        // SEAM-06 INV-LK-47: an unknown protection state is treated as protected
        Ok(None) => {
            tracing::warn!("cp-019: a key clearance namespace has no NamespaceFence; no clearance");
            Err(ClearanceRefusal::Uncertain)
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "cp-019: a NamespaceFence row does not read; no clearance");
            Err(ClearanceRefusal::Uncertain)
        }
    }
}

/// Walks the namespace's RecordDirectory `0x22` rows (top level, then in object groups) and its SupersedingEnvelope
/// `0x26` rows for one held under exactly `key_ref`, at most [`CLEARANCE_SCAN_MAX_ROWS`] rows in all. Every examined
/// row passes the §3.5 owner check and its body rules.
async fn retained_under<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    key_ref: &[u8; KEY_REF_V1_LEN],
    deadline: Deadline,
) -> Result<Walk, MdError> {
    let h = ScopeHeader::namespace(scope.tenant.as_bytes(), scope.namespace.as_bytes())?;
    let mut walked = 0usize;
    let mut verdict = Walk::Clear;
    for fam in [
        FAMILY_RECORD_DIRECTORY,
        FAMILY_OBJECT_GROUP,
        FAMILY_SUPERSEDING_ENVELOPE,
    ] {
        let lo = h.family(fam);
        let hi = strinc(&lo)?;
        walk(snap, lo, hi, deadline, |k, v| {
            walked += 1;
            if walked > CLEARANCE_SCAN_MAX_ROWS {
                verdict = Walk::OverBound;
                return Ok(false);
            }
            let family = read_header(k)?.0.record_family;
            // SEAM-06 INV-LK-45: exactly this KeyRef's bytes (authority, domain, purpose, key ID and version)
            let held = if family == FAMILY_RECORD_DIRECTORY {
                let e = decode_record::<RecordDirectoryEntry>(k, v)?.record;
                e.key_ref.as_slice() == key_ref.as_slice() && e.state()? != RecordState::Retired
            } else if family == FAMILY_SUPERSEDING_ENVELOPE {
                decode_record::<SupersedingEnvelope>(k, v)?
                    .record
                    .key_ref
                    .as_slice()
                    == key_ref.as_slice()
            } else {
                false
            };
            if held {
                verdict = Walk::Retained;
                return Ok(false);
            }
            Ok(true)
        })
        .await?;
        if verdict != Walk::Clear {
            break;
        }
    }
    Ok(verdict)
}

#[cfg(test)]
#[path = "key_clearance_tests.rs"]
mod tests;
