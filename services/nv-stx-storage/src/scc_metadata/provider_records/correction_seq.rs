//! (S4.20 P5a; XO G1 and G2 of 24 November 2026; SEAM-25 §3.12.3, §3.13, §3.24) A namespace's UsageCorrection
//! sequence, its index and the carries' fold, as storage holds them for every CP-023 commit, the tick's and a route's
//! alike:
//!
//! - **The sequence.** BillingSystem `0x1F` kind 1 `tenant ‖ "INV-UC" ‖ namespace` counts the UsageCorrection `0x1B`
//!   rows the namespace ever inserted. A commit inserting n of them moves it by exactly n: an insert at n, or a
//!   compare-and-set whose new value is the stored one (read in the same transaction) plus n. A commit that moves it
//!   without inserting corrections, or inserts corrections without moving it, is refused before any grant
//!   ([`check_shape`]); one whose move does not start at the stored value is refused in the transaction
//!   ([`check_stored`]). Two writers inserting corrections in one namespace (two accepts, an accept and the intake)
//!   CAS the same row: exactly one commits, the other is `MD_CONFLICT` with nothing applied.
//! - **The index.** (S4.20 P5a c4, review MED-1) The commit's i-th correction (in commit order) is the sequence's
//!   old + i. Each level correction (nonzero `level_delta`) has exactly one kind-2 row `tenant ‖ namespace ‖ seq` at
//!   that seq, inserted (never replaced) and naming it field for field ([`CorrectionIndexEntry::of`]); a counter-only
//!   correction (the tick's late evidence) has none. The sequence still counts every correction (accept's stale check
//!   rests on it), so index seqs are sparse, and the closer's fold and the reconciliation's ledger levels, which scan
//!   the index, count only level corrections against their bound.
//! - **The fold.** A LevelCarry `0x18` write's `corrections_seq` never goes backwards from the stored carry's and never
//!   past the sequence after the commit.
//!
//! The tick writes no other BillingSystem row: a tick commit's `0x1F` write that is neither is refused.

use nv_stx_billing::records::{
    BILLING_SYSTEM_KIND_CORRECTION_INDEX, BILLING_SYSTEM_SCHEMA_ID, BillingSystem,
    CORRECTION_SEQUENCE_PREFIX, CorrectionIndexEntry, LEVEL_CARRY_SCHEMA_ID, LevelCarry,
    UsageCorrection, correction_sequence_key, decode_billing_system, decode_level_carry,
    decode_usage_correction,
};
use nv_stx_metadata::authority::GuardedTxn;
use nv_stx_metadata::key::{AdminScope, KeyBuf};
use nv_stx_metadata::records::provider_owned::{ProviderOwnedBody, ProviderOwnedKey};
use nv_stx_types::NamespaceScope;

use super::{Caller, CheckedWrite, Failure, MdError, Refusal};

const FAMILY_CARRY: u8 = 0x18;
const FAMILY_CORRECTION: u8 = 0x1B;
const FAMILY_SYSTEM: u8 = 0x1F;

/// The sequence move a commit makes (its counter write).
#[derive(Debug)]
pub(crate) struct Move {
    /// Its new value.
    to: u64,
    /// The compare-and-set revision; `None` for the insert.
    expected: Option<u64>,
    /// How many corrections the commit inserts.
    n: u64,
}

/// What a BillingSystem write of the namespace is.
enum System {
    /// The namespace's correction sequence counter.
    Sequence(BillingSystem),
    /// A correction index row.
    Index(BillingSystem),
    /// Any other row (a route's number counter or marker: `route_audit` judges it).
    Other,
}

fn system_of(w: &CheckedWrite, ns: &NamespaceScope) -> Result<System, Refusal> {
    let b = decode_billing_system(&w.body).map_err(|_| Refusal::Undecodable)?;
    if b.kind == BILLING_SYSTEM_KIND_CORRECTION_INDEX {
        // its key names the chain's namespace (`check_key_tenant`) and its body the key (`check_body_key`)
        return Ok(System::Index(b));
    }
    if b.key == correction_sequence_key(ns.tenant.as_bytes(), ns.namespace.as_bytes()) {
        return Ok(System::Sequence(b));
    }
    // a kind-1 key of the sequence prefix in any other shape is no number counter either: refused
    if b.key
        .get(16..)
        .is_some_and(|r| r.starts_with(CORRECTION_SEQUENCE_PREFIX.as_bytes()))
    {
        return Err(Refusal::CorrectionSequence);
    }
    Ok(System::Other)
}

/// (S4.20 P5a) Whether `w` is a correction sequence counter or index row of `ns` (judged here, not by `route_audit`'s
/// counter rules).
pub(crate) fn is_sequence_row(w: &CheckedWrite, ns: &NamespaceScope) -> bool {
    w.family == FAMILY_SYSTEM
        && matches!(system_of(w, ns), Ok(System::Sequence(_) | System::Index(_)))
}

/// The commit's sequence move (module docs): `None` for a commit that inserts no correction and moves nothing.
fn shape(
    caller: Caller,
    ns: &NamespaceScope,
    writes: &[CheckedWrite],
) -> Result<Option<Move>, Refusal> {
    let bad = Refusal::CorrectionSequence;
    let mut corrections: Vec<UsageCorrection> = Vec::new();
    let mut sequence: Option<(&CheckedWrite, BillingSystem)> = None;
    let mut index: Vec<(&CheckedWrite, BillingSystem)> = Vec::new();
    for w in writes {
        match w.family {
            FAMILY_CORRECTION => {
                corrections
                    .push(decode_usage_correction(&w.body).map_err(|_| Refusal::Undecodable)?);
            }
            FAMILY_SYSTEM => match system_of(w, ns)? {
                System::Sequence(b) => {
                    if sequence.replace((w, b)).is_some() {
                        return Err(bad);
                    }
                }
                System::Index(b) => index.push((w, b)),
                // SEAM-03 INV-MD-02: (S4.20 P5a) the tick writes no number counter or marker
                System::Other if caller == Caller::Tick => return Err(Refusal::FamilyNotOwned),
                System::Other => {}
            },
            _ => {}
        }
    }
    let n = u64::try_from(corrections.len()).map_err(|_| bad)?;
    // SEAM-25 INV-BIL-32: (XO G1) no sequence move without its corrections, and no corrections without the move
    let Some((sw, sb)) = sequence else {
        return if n == 0 && index.is_empty() {
            Ok(None)
        } else {
            Err(bad)
        };
    };
    let to = sb.last_number;
    if n == 0 || to < n || (sw.expected.is_none() && to != n) {
        return Err(bad);
    }
    // SEAM-25 INV-BIL-32: (XO G2; S4.20 P5a c4, review MED-1) the commit's i-th correction (in commit order) takes seq
    // to − n + i; a level correction (nonzero `level_delta`) has exactly one index row, at its seq, inserted once and
    // naming it field for field, and a counter-only one has none, so the index is sparse and its readers' bound counts
    // only level corrections
    let mut want: std::collections::BTreeMap<u64, CorrectionIndexEntry> =
        std::collections::BTreeMap::new();
    for (seq, c) in (to - n + 1..=to).zip(&corrections) {
        if c.level_delta != 0 {
            want.insert(seq, CorrectionIndexEntry::of(c));
        }
    }
    if index.len() != want.len() {
        return Err(bad);
    }
    for (iw, ib) in index {
        let entry = ib.correction.as_ref().ok_or(bad)?;
        if iw.expected.is_some() || want.remove(&ib.last_number).as_ref() != Some(entry) {
            return Err(bad);
        }
    }
    Ok(Some(Move {
        to,
        expected: sw.expected,
        n,
    }))
}

/// (S4.20 P5a) The commit's correction sequence shape (module docs), before any grant.
///
/// # Errors
/// [`Refusal::CorrectionSequence`]; [`Refusal::FamilyNotOwned`] for a tick's BillingSystem write that is neither the
/// sequence counter nor an index row; [`Refusal::Undecodable`].
pub(crate) fn check_shape(
    caller: Caller,
    ns: &NamespaceScope,
    writes: &[CheckedWrite],
) -> Result<(), Refusal> {
    shape(caller, ns, writes).map(|_| ())
}

/// The namespace's stored correction sequence, read in `t`: its value (0 when absent) and revision.
async fn stored_sequence<T: GuardedTxn>(
    t: &mut T,
    ns: &NamespaceScope,
) -> Result<(u64, Option<u64>), Failure> {
    let bad = || Failure::Refused(Refusal::CorrectionSequence);
    let mut k = KeyBuf::administrative(AdminScope::System, FAMILY_SYSTEM).map_err(|_| bad())?;
    k.u8(1).esc(&correction_sequence_key(
        ns.tenant.as_bytes(),
        ns.namespace.as_bytes(),
    ));
    let key = k.finish().map_err(|_| bad())?;
    let row = t
        .get::<ProviderOwnedBody<FAMILY_SYSTEM, BILLING_SYSTEM_SCHEMA_ID>>(&ProviderOwnedKey::<
            FAMILY_SYSTEM,
        >::new(key))
        .await?;
    match row {
        None => Ok((0, None)),
        Some(v) => {
            let b = decode_billing_system(v.record.as_bytes()).map_err(|_| bad())?;
            Ok((b.last_number, Some(v.revision)))
        }
    }
}

/// A stored carry's `corrections_seq` and revision at `key`, read in `t`.
async fn stored_carry<T: GuardedTxn>(
    t: &mut T,
    key: &[u8],
) -> Result<Option<(LevelCarry, u64)>, MdError> {
    let row = t
        .get::<ProviderOwnedBody<FAMILY_CARRY, LEVEL_CARRY_SCHEMA_ID>>(&ProviderOwnedKey::<
            FAMILY_CARRY,
        >::new(key.to_vec()))
        .await?;
    Ok(row.and_then(|v| {
        decode_level_carry(v.record.as_bytes())
            .ok()
            .map(|c| (c, v.revision))
    }))
}

/// (S4.20 P5a) The commit's sequence move starts at the stored value, and no carry's fold goes backwards or past the
/// sequence (module docs), judged in `t` before its writes are queued. A stale expectation (the counter or a carry moved
/// since the provider read it) is left to the store's `MD_CONFLICT` at commit.
///
/// # Errors
/// [`Refusal::CorrectionSequence`]; the store's.
pub(crate) async fn check_stored<T: GuardedTxn>(
    t: &mut T,
    writes: &[CheckedWrite],
    ns: &NamespaceScope,
) -> Result<(), Failure> {
    let refused = |why: &'static str| {
        tracing::warn!(
            why,
            "provider records: a commit whose correction sequence or carry fold the stored rows do not admit; refused, nothing written"
        );
        Failure::Refused(Refusal::CorrectionSequence)
    };
    // the caller's own shape was checked before the grant; here only the move and the carries matter
    let mv = shape(Caller::Route, ns, writes).map_err(Failure::Refused)?;
    let carries: Vec<(&CheckedWrite, LevelCarry)> = writes
        .iter()
        .filter(|w| w.family == FAMILY_CARRY)
        .map(|w| decode_level_carry(&w.body).map(|c| (w, c)))
        .collect::<Result<_, _>>()
        .map_err(|_| Failure::Refused(Refusal::Undecodable))?;
    if mv.is_none() && carries.iter().all(|(_, c)| c.corrections_seq == 0) {
        return Ok(());
    }
    let (stored, revision) = stored_sequence(t, ns).await?;
    if let Some(m) = &mv {
        // SEAM-25 INV-BIL-32: (XO G1) the move starts at the stored value: by exactly the commit's corrections
        if let (Some(e), Some(r)) = (m.expected, revision)
            && e == r
            && stored.checked_add(m.n) != Some(m.to)
        {
            return Err(refused("a sequence move that is not its corrections"));
        }
    }
    let after = mv.as_ref().map_or(stored, |m| m.to);
    for (w, c) in carries {
        // SEAM-25 INV-BIL-39: (XO G2) a carry folds only corrections the sequence has
        if c.corrections_seq > after {
            return Err(refused("a carry folded past the correction sequence"));
        }
        // SEAM-25 INV-BIL-39: (XO G2) a fold never goes backwards: a correction once in the carry stays in it
        if let Some(e) = w.expected
            && let Some((s, r)) = stored_carry(t, &w.key).await?
            && r == e
            && c.corrections_seq < s.corrections_seq
        {
            return Err(refused("a carry whose fold goes backwards"));
        }
    }
    Ok(())
}
