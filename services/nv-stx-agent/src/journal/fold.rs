//! Compaction folding (SEAM-19 §3.20, 0.44; nv-stx's ruling of 5 November 2026 on Q-E1 (b), constraints 1-3, and the
//! operator's acceptance of the MVP §3 L206 reading: "keep the current security state and its rollback floors, plus
//! every security event; older same-key copies may fold").
//!
//! The store never decodes a payload. Liveness belongs to each record type's payload owner, which registers a
//! [`FoldOwner`] in its own module (`identity_floors.rs` for `0x8013`, `bootstrap_store.rs` for `0x8023` kind 4 and
//! `0x8060`). An owner is a pure value: it holds codecs, step functions and key handles, never a lock or a journal
//! handle, because [`super::store::Store::compact`] runs under the journal lock.
//!
//! The per-type table:
//! - **Folds under an owner rule:** [`FOLD_ELIGIBLE`] (`0x8013`, `0x8023` kind 4, `0x8060`, `0x0031`, `0x80B0`, `0x80B1`,
//!   `0x8010`, `0x8081`, `0x0044`, `0x0045`), and
//!   nothing else. An eligible type with no owner is kept whole.
//! - **May drop a whole group:** [`WHOLE_GROUP_ELIGIBLE`] (`0x0031` upload progress, whose owner in `mgmt/package.rs`
//!   drops every frame of a settled upload; `0x0044` from fingerprints, whose owner in `upgrade/fingerprint.rs` drops
//!   those of a settled upgrade): the owner's [`FoldOwner::drops_group`] says so for the group, and the
//!   post-condition re-derives it. Every other type keeps its groups' max-seq frames.
//! - **Never folds:** the event-type security records (`0x8050` mode transitions, `0x8020` consumed claims, `0x8012`
//!   recovery policy, `0x80A2` NVP controller tasks), `0x0100` audit (moved to `audit-`, never dropped) and the store's
//!   own `0x8001`/`0x8002`. An owner claiming one is refused.
//! - **Kept until the payload owner registers a rule** (a SEAM-19 version change to [`FOLD_ELIGIBLE`]): every other
//!   type, `0x0061` included (kept whole in 0.44; a later version may fold it under operator ruling q10 and SEAM-14
//!   0.25 §3.19).
//!
//! The procedure ([`plan`]): owners are validated against the allowlist; each owner sees only the frames of the types
//! it claims; frames are grouped by `(record_type, key)`; a group of a [`WHOLE_GROUP_ELIGIBLE`] type whose owner's
//! `drops_group(group)` holds is dropped whole; otherwise the max-seq frame of the group is kept and every other
//! frame of the group is dropped only if the owner's `may_drop(superseded, kept)` says so; the owner's `check(full,
//! folded)` must then hold; and a store-side post-condition, independent of every owner, is checked before anything is
//! written. Any refusal writes nothing and leaves the store writable.

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_journal::frame::Frame;

// SEAM-19 INV-DEP-09: the allowlist of record types an owner may fold (nv-stx MED-1 (a)); adding one is a SEAM-19
// version change under the router, except 0x0031, added code first under pilot (XO ruling on S1.7 PR-2a HIGH-1) with
// the SEAM-19 note in the PR body; 0x80B0 (S4.22 S1, nv-stx's assignment "folds to the last frame per key", owner TEL)
// the same way, its owner `mgmt::observability::ObservabilityConfigFold`, the §3.20 fold-table row owed; 0x80B1
// (S4.22 S4, nv-stx's register "last frame per (sink, stream)", owner TEL) the same way, its owner
// `mgmt::audit_export::AuditExportCursorFold`, keyed by the decoded (sink, stream), forward only; 0x8010 (S5.5
// slice 2, nv-stx's must-have 1 as SEAM-19 owner, 15 November 2026: the `MK` rotation record, owned by the floors fold
// `identity_floors::IdentityFloorsFold`, latest per NodeId), its §3.20 row owed to the docs PR; 0x8081
// NodeDesiredConfig (S1.6 part 3, one document per node, the last frame) the same way, its owner
// `mgmt::desired_config::DesiredConfigFold`, the §3.20 fold-table row owed to the docs PR; 0x0044
// CoreUpgradeFromFingerprint (the XO's ruling on #3905's MAJOR, point 5: kept while its upgrade is unsettled, dropped
// once it is settled), its owner `upgrade::fingerprint::FromFingerprintFold`, the §3.20 rows owed to the docs PR
// host-journal type 0x0045
// WebhookFileDelivery (CP-001 / S4.23 T2 (b) P1, XO grant of 23 November 2026: the last record per (name, kind)), its
// owner `mgmt::webhook_files::WebhookFileFold`, the §3.20 rows owed to the docs PR
pub(crate) const FOLD_ELIGIBLE: &[u16] = &[
    0x8013, 0x8023, 0x8060, 0x0031, 0x80B0, 0x80B1, 0x8010, 0x8081, 0x0044, 0x0045,
];

// SEAM-19 INV-DEP-09: the fold-eligible types whose groups an owner may drop whole, max-seq frame included (0x0031:
// a settled upload proves nothing a restart could resume; 0x0044: a settled upgrade's from fingerprint decides
// nothing more); the open-time re-verify exempts only these from LOW-8
pub(crate) const WHOLE_GROUP_ELIGIBLE: &[u16] = &[0x0031, 0x0044];

/// An owner-defined key, opaque to the store: frames of one record type with equal keys are copies of one live value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FoldKey(pub(crate) Vec<u8>);

/// Why an owner refuses a compaction (named in the store's `tracing::warn!`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FoldError {
    /// The frame's payload does not decode far enough to key it: damage, never a drop.
    Undecodable(&'static str),
    /// The history fails the owner's rule (a lowered floor, a reopened claim, a generation decrease).
    Refused(&'static str),
}

/// A record type's payload owner's fold rule (nv-stx MED-2: a pure value, never a handle).
pub(crate) trait FoldOwner {
    /// The record types this owner folds; each must be in [`FOLD_ELIGIBLE`] and claimed by no other owner.
    fn record_types(&self) -> &'static [u16];
    /// The frame's key, or `None` to keep this frame verbatim (a kind the owner does not fold).
    fn key(&self, f: &Frame) -> Result<Option<FoldKey>, FoldError>;
    /// Whether `superseded` (an older frame of `kept`'s group) may be dropped beside `kept`, the group's max-seq frame.
    fn may_drop(&self, superseded: &Frame, kept: &Frame) -> Result<bool, FoldError>;
    /// Whether the whole `group` (every frame of one `(record_type, key)`, in seq order) may be dropped, its max-seq
    /// frame included. Honoured only for [`WHOLE_GROUP_ELIGIBLE`] types; by default no group is.
    fn drops_group(&self, _group: &[&Frame]) -> Result<bool, FoldError> {
        Ok(false)
    }
    /// The whole-fold proof: the owner's own fold over `full` (every frame of its types) succeeds and equals its fold
    /// over `folded` (what the snapshot keeps of them); every `None`-keyed frame is in `folded`.
    fn check(&self, full: &[&Frame], folded: &[&Frame]) -> Result<(), FoldError>;
}

/// What a fold drops: the seqs, and the record type of each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FoldPlan {
    /// The dropped frames, as `(seq, record_type)`.
    pub(crate) dropped: BTreeSet<(u64, u16)>,
}

/// Why a fold was refused: the record type (0 for an owner-set refusal) and the reason, for the store's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FoldRefusal {
    /// The record type concerned, or 0.
    pub(crate) record_type: u16,
    /// The reason.
    pub(crate) why: &'static str,
}

/// Plans the fold of `base` (every state frame of the snapshot and the live chain: no `0x8001`, no `0x0100`, no
/// `0x8002`; in seq order) under `owners`.
///
/// # Errors
/// [`FoldRefusal`]: an owner outside the allowlist or claiming a type twice, a key or `may_drop` error, a failed
/// `check`, or the store-side post-condition.
pub(crate) fn plan(base: &[Frame], owners: &[&dyn FoldOwner]) -> Result<FoldPlan, FoldRefusal> {
    validate(owners)?;
    let mut dropped = BTreeSet::new();
    for owner in owners {
        let types = owner.record_types();
        let mine: Vec<&Frame> = base
            .iter()
            .filter(|f| types.contains(&f.record_type))
            .collect();
        // groups by (record type, key): one key never spans two types (M3)
        let mut groups: BTreeMap<(u16, FoldKey), Vec<&Frame>> = BTreeMap::new();
        for f in &mine {
            match owner.key(f) {
                Ok(Some(k)) => groups.entry((f.record_type, k)).or_default().push(f),
                Ok(None) => {}
                Err(e) => return Err(refusal(f.record_type, e)),
            }
        }
        for ((ty, _), group) in &groups {
            let Some(kept) = group.iter().max_by_key(|f| f.seq) else {
                continue;
            };
            if WHOLE_GROUP_ELIGIBLE.contains(ty)
                && owner.drops_group(group).map_err(|e| refusal(*ty, e))?
            {
                dropped.extend(group.iter().map(|f| (f.seq, *ty)));
                continue;
            }
            for f in group {
                if f.seq == kept.seq {
                    continue;
                }
                if owner.may_drop(f, kept).map_err(|e| refusal(*ty, e))? {
                    dropped.insert((f.seq, *ty));
                }
            }
        }
        let folded: Vec<&Frame> = mine
            .iter()
            .copied()
            .filter(|f| !dropped.contains(&(f.seq, f.record_type)))
            .collect();
        owner
            .check(&mine, &folded)
            .map_err(|e| refusal(types.first().copied().unwrap_or(0), e))?;
    }
    // SEAM-19 INV-DEP-09: the store's own proof, independent of the grouping above (MED-1 (d))
    postcondition(base, owners, &dropped)?;
    Ok(FoldPlan { dropped })
}

/// The owner set against the allowlist: every claimed type eligible, none claimed twice (MED-1 (a), (b)).
fn validate(owners: &[&dyn FoldOwner]) -> Result<(), FoldRefusal> {
    let mut seen = BTreeSet::new();
    for owner in owners {
        for ty in owner.record_types() {
            // SEAM-19 INV-DEP-09: 0x0100, 0x8001, 0x8002 and every event type are outside the allowlist
            if !FOLD_ELIGIBLE.contains(ty) {
                return Err(FoldRefusal {
                    record_type: *ty,
                    why: "the record type is not fold-eligible",
                });
            }
            if !seen.insert(*ty) {
                return Err(FoldRefusal {
                    record_type: *ty,
                    why: "two owners claim the record type",
                });
            }
        }
    }
    Ok(())
}

fn refusal(record_type: u16, e: FoldError) -> FoldRefusal {
    FoldRefusal {
        record_type,
        why: match e {
            FoldError::Undecodable(w) | FoldError::Refused(w) => w,
        },
    }
}

/// The store-side post-condition (MED-1 (d)), independent of the plan's own grouping: only claimed eligible types are
/// dropped (never `0x0100`, `0x8001`, `0x8002` or an unclaimed type), and the max-seq frame of every `(record_type,
/// key)` group, recomputed here from the owners' keys, is kept, unless the group is dropped whole: then its type is in
/// [`WHOLE_GROUP_ELIGIBLE`], no frame of it is kept, and its owner's `drops_group` holds for it.
///
/// # Errors
/// [`FoldRefusal`] naming the first violation.
pub(crate) fn postcondition(
    base: &[Frame],
    owners: &[&dyn FoldOwner],
    dropped: &BTreeSet<(u64, u16)>,
) -> Result<(), FoldRefusal> {
    validate(owners)?;
    let no = |record_type: u16, why: &'static str| Err(FoldRefusal { record_type, why });
    let by_seq: BTreeMap<u64, &Frame> = base.iter().map(|f| (f.seq, f)).collect();
    let claimed = |ty: u16| owners.iter().any(|o| o.record_types().contains(&ty));
    for (seq, ty) in dropped {
        let Some(f) = by_seq.get(seq) else {
            return no(*ty, "a dropped seq is not in the base");
        };
        if f.record_type != *ty {
            return no(*ty, "a dropped seq names another record type");
        }
        // SEAM-18 INV-TEL-05: never an audit, header, tombstone or unclaimed frame
        if !FOLD_ELIGIBLE.contains(ty) || !claimed(*ty) {
            return no(*ty, "a dropped frame's type is not claimed and eligible");
        }
    }
    // the max-seq frame of every (record type, key) group stays, or the group goes whole; a None-keyed frame is never
    // dropped
    let mut groups: BTreeMap<(u16, FoldKey), (&dyn FoldOwner, Vec<&Frame>)> = BTreeMap::new();
    for owner in owners {
        for f in base
            .iter()
            .filter(|f| owner.record_types().contains(&f.record_type))
        {
            let key = owner.key(f).map_err(|e| refusal(f.record_type, e))?;
            match key {
                Some(k) => groups
                    .entry((f.record_type, k))
                    .or_insert_with(|| (*owner, Vec::new()))
                    .1
                    .push(f),
                None if dropped.contains(&(f.seq, f.record_type)) => {
                    return no(f.record_type, "a frame the owner keeps verbatim is dropped");
                }
                None => {}
            }
        }
    }
    for ((ty, _), (owner, group)) in &groups {
        let Some(max) = group.iter().map(|f| f.seq).max() else {
            continue;
        };
        if !dropped.contains(&(max, *ty)) {
            continue;
        }
        // SEAM-19 INV-DEP-09: only a whole-group type, wholly dropped, under its owner's own rule
        let whole = WHOLE_GROUP_ELIGIBLE.contains(ty)
            && group.iter().all(|f| dropped.contains(&(f.seq, *ty)))
            && owner.drops_group(group).map_err(|e| refusal(*ty, e))?;
        if !whole {
            return no(*ty, "a key's max-seq frame is dropped");
        }
    }
    Ok(())
}
