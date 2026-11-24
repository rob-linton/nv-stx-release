//! (S4.20 P5a c3; XO ruling 24 Nov (0x009A tick lend, ≤4); SEAM-25 §3.11, §3.13, INV-BIL-12; CT-BIL-41 intake half)
//! The CP-023 TICK's BillingDocument `0x1E` writes, judged before any grant: the intake turns each SEAM-21
//! `ReconcileDelta` into one Reconciliation document, and storage admits a tick commit's `0x1E` write only when it is
//! one, of the dispatch chain's namespace:
//!
//! - **The kind.** doc_kind 4 (a reconciliation), inserted (the family row admits insert only, and the kernel gate a
//!   tick's doc_kind 4 insert-if-absent only); any other doc_kind is a route's.
//! - **The namespace.** The body's `namespace_id` (the key's second ID, `check_body_key`) is the chain's.
//! - **The body.** It records its ReconcileDelta source (`source_reconciliation_id` and the fields after it: the codec's
//!   rules), carries no idempotency key, and proposes only its source's drift: at most one proposal per reconciled meter
//!   (`storage.logical_retained`, `storage.staged`), each of the source bucket at the reconciled interval's start, with a
//!   non-zero δ and no level. These are checked here, independently of the codec's looser bound (64 proposals).
//! - **The count.** At most [`MAX_TICK_RECONCILIATIONS`] per commit (the agent lends that many per tick).
//!
//! Whether the document's ID was lent to this tick is the agent's relay's check (exactly as for the tick's 0x009B
//! gap and 0x009C correction IDs); storage does not see the tick's lend set. Route-created reconciliations keep their
//! own rule (`route_audit`).

use std::collections::BTreeSet;

use nv_stx_billing::meter::{MeterOrdinal, by_ordinal};
use nv_stx_billing::records::{DOC_KIND_RECONCILIATION, decode_billing_document};
use nv_stx_types::NamespaceScope;

use super::{CheckedWrite, Refusal};

const FAMILY_DOCUMENT: u8 = 0x1E;
/// The most intake-made reconciliations one tick commit inserts (XO ruling 24 Nov (0x009A tick lend, ≤4)).
pub(crate) const MAX_TICK_RECONCILIATIONS: usize = 4;
/// The two meters a ReconcileDelta drifts (SEAM-25 §3.13).
const RECONCILED: [&str; 2] = ["storage.logical_retained", "storage.staged"];

/// (S4.20 P5a c3) A tick commit's `0x1E` writes (module docs).
///
/// # Errors
/// [`Refusal::TickReconciliation`]; [`Refusal::OtherNamespace`] for a document of another namespace;
/// [`Refusal::Undecodable`].
pub(crate) fn check(ns: &NamespaceScope, writes: &[CheckedWrite]) -> Result<(), Refusal> {
    let bad = Refusal::TickReconciliation;
    let mut n = 0usize;
    for w in writes.iter().filter(|w| w.family == FAMILY_DOCUMENT) {
        n = n.saturating_add(1);
        if n > MAX_TICK_RECONCILIATIONS || w.expected.is_some() {
            return Err(bad);
        }
        let d = decode_billing_document(&w.body).map_err(|_| Refusal::Undecodable)?;
        // SEAM-03 INV-MD-16: (S4.20 P5a c3) the tick writes one document kind: an intake-made reconciliation
        if d.doc_kind != DOC_KIND_RECONCILIATION {
            return Err(bad);
        }
        // SEAM-03 INV-MD-02: one commit, one namespace: the chain's (the key's second ID names it, check_body_key)
        if d.namespace().ok() != Some(*ns.namespace.as_bytes()) {
            return Err(Refusal::OtherNamespace);
        }
        let r = d.reconciliation.as_ref().ok_or(bad)?;
        // SEAM-25 INV-BIL-12: (S4.20 P5a c3) made from a ReconcileDelta, answering no client request
        if !r.has_source() || !d.idempotency_key.is_empty() {
            return Err(bad);
        }
        // SEAM-25 INV-BIL-12: (§3.13) only its source's drift: one proposal per reconciled meter at most, of its bucket
        // at the reconciled interval, δ non-zero, no level read
        if r.proposals.len() > RECONCILED.len() {
            return Err(bad);
        }
        let mut meters = BTreeSet::new();
        for p in &r.proposals {
            let reconciled = u16::try_from(p.meter_ordinal)
                .ok()
                .and_then(|o| by_ordinal(MeterOrdinal(o)))
                .is_some_and(|m| RECONCILED.contains(&m.id.as_str()));
            if !reconciled
                || !meters.insert(p.meter_ordinal)
                || p.bucket_id != r.source_bucket_id
                || p.interval_start_ms != r.interval_start_ms
                || p.delta == 0
                || p.ledger_level != 0
                || p.adm_level != 0
            {
                return Err(bad);
            }
        }
    }
    if n > 0 {
        tracing::info!(
            reconciliations = n,
            "provider records: a tick commit inserts intake-made reconciliations"
        );
    }
    Ok(())
}
