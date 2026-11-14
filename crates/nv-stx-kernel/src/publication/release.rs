//! Required-receipt aggregation and the release decision (SEAM-05 §3.13 `RequiredReceiptSet`/`ReleaseDecision`, G6/G7;
//! SEAM-16 §3.16.2-§3.16.3; WP-D2-03 task 2, M1).
//!
//! [`decide`] is the kernel's verdict on one exact candidate under `validate-before-publication`. It releases the
//! candidate only when every gate in the required set has a `clean` receipt bound to that candidate and to the set's
//! binding-set generation, and that receipt has not expired. A missing receipt leaves its gate `pending`. A receipt
//! for another candidate or another generation counts as missing. A receipt with no expiry counts as expired. A
//! required gate therefore never fails open (SEAM-16 INV-EXT-18, SEAM-20 INV-ERR-30). One success never releases the
//! candidate while another required gate is pending, denied or failed, and a denial for a gate is never outweighed by
//! another receipt's success for that same gate (SEAM-05 §3.13; MVP §20 L1509, CPD §3 L135). With no required gate
//! (the cached empty plan) the candidate is released.
//!
//! M1 scope: one publication profile (`validate-before-publication`), so the decision carries no profile. Since S3.3 it
//! carries its counted receipts as [`ReceiptRef`]s, which the publication persists in the version release row (SEAM-03
//! ProcessingState `0x81`). The caller supplies the receipts' facts. The receipt type itself is
//! SEAM-16's (`nv-stx-extension-api::receipts`), which the kernel does not link.

use nv_stx_types::generation::BindingSetGeneration;
use nv_stx_types::id::{BindingId, InternalGenerationId, ReceiptId};
use nv_stx_types::processing::{EvidenceState, ReceiptRef, ReleaseState};

/// One gate the plan requires: a binding's hook (SEAM-16 §3.9 code).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RequiredGate {
    /// The binding.
    pub binding: BindingId,
    /// The hook code.
    pub hook: u16,
}

/// The gates a candidate must pass, under the bucket's hook-plan generation (SEAM-05 §3.13; OD-IO-22 (a)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequiredReceiptSet {
    /// The bucket's binding-set generation the plan was taken at.
    pub binding_set_generation: BindingSetGeneration,
    /// The required gates, in the plan's order.
    pub gates: Vec<RequiredGate>,
}

/// The facts of one receipt the kernel aggregates (from a SEAM-16 `ProcessingReceipt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GateReceipt {
    /// The receipt.
    pub receipt: ReceiptId,
    /// The binding that answered.
    pub binding: BindingId,
    /// The hook it answered.
    pub hook: u16,
    /// The candidate it is bound to.
    pub candidate: InternalGenerationId,
    /// The binding-set generation it was given under.
    pub binding_set_generation: BindingSetGeneration,
    /// The evidence it established.
    pub evidence: EvidenceState,
    /// Its expiry, Unix ms; `None` counts as expired.
    pub expires_at_ms: Option<u64>,
}

/// The kernel's release decision for one candidate (SEAM-05 §3.13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseDecision {
    /// The required set it was decided against.
    pub required: RequiredReceiptSet,
    /// The receipts that counted, in gate order.
    pub receipts: Vec<ReceiptId>,
    /// S3.3 (WP-D2-03): the same receipts as the references the version release row persists, in gate order, each with
    /// the evidence it counted as (a clean receipt past or without its expiry counted as `Expired`).
    pub refs: Vec<ReceiptRef>,
    /// The aggregate evidence over the required gates.
    pub evidence: EvidenceState,
    /// The release state.
    pub state: ReleaseState,
}

impl ReleaseDecision {
    /// The binding-set generation the decision was taken at (the required set's).
    pub fn binding_set_generation(&self) -> BindingSetGeneration {
        self.required.binding_set_generation
    }
}

// SEAM-16 OD-EXT-02: default (a); the persisted ref is the receipt's facts less the candidate (the row's key names it) and the
// generation (the row carries it)
impl From<&GateReceipt> for ReceiptRef {
    fn from(r: &GateReceipt) -> Self {
        Self {
            receipt: r.receipt,
            binding: r.binding,
            hook: r.hook,
            evidence: r.evidence,
            expires_at_ms: r.expires_at_ms,
        }
    }
}

/// How much an evidence state outweighs others when aggregated: a denial over a failure over an indeterminate answer
/// over an expiry over a missing receipt over `clean`.
fn weight(e: EvidenceState) -> u8 {
    match e {
        EvidenceState::Clean => 0,
        EvidenceState::Pending => 1,
        EvidenceState::Expired => 2,
        EvidenceState::Indeterminate => 3,
        EvidenceState::Error => 4,
        EvidenceState::Malicious => 5,
    }
}

fn worst(a: EvidenceState, b: EvidenceState) -> EvidenceState {
    if weight(b) > weight(a) { b } else { a }
}

/// The release state an aggregate evidence state yields (SEAM-16 §3.16.3, `validate-before-publication`).
pub fn release_state(e: EvidenceState) -> ReleaseState {
    match e {
        EvidenceState::Clean => ReleaseState::Released,
        EvidenceState::Pending => ReleaseState::Pending,
        EvidenceState::Malicious => ReleaseState::Denied,
        EvidenceState::Indeterminate => ReleaseState::Indeterminate,
        EvidenceState::Error => ReleaseState::Error,
        EvidenceState::Expired => ReleaseState::Expired,
    }
}

/// The release decision for `candidate` under `required`, from `receipts`, at `now_ms`.
pub fn decide(
    required: RequiredReceiptSet,
    candidate: InternalGenerationId,
    receipts: &[GateReceipt],
    now_ms: u64,
) -> ReleaseDecision {
    let mut evidence = EvidenceState::Clean;
    let mut counted = Vec::new();
    let mut refs = Vec::new();
    for gate in &required.gates {
        // SEAM-16 INV-EXT-18: a gate with no receipt for this exact candidate and plan generation stays pending
        let mut gate_evidence: Option<EvidenceState> = None;
        for r in receipts.iter().filter(|r| {
            r.binding == gate.binding
                && r.hook == gate.hook
                && r.candidate == candidate
                && r.binding_set_generation == required.binding_set_generation
        }) {
            let e = match (r.evidence, r.expires_at_ms) {
                // a clean receipt past (or without) its expiry no longer counts as clean
                (EvidenceState::Clean, Some(t)) if now_ms < t => EvidenceState::Clean,
                (EvidenceState::Clean, _) => EvidenceState::Expired,
                (e, _) => e,
            };
            gate_evidence = Some(gate_evidence.map_or(e, |g| worst(g, e)));
            counted.push(r.receipt);
            refs.push(ReceiptRef {
                evidence: e,
                ..ReceiptRef::from(r)
            });
        }
        evidence = worst(evidence, gate_evidence.unwrap_or(EvidenceState::Pending));
    }
    ReleaseDecision {
        required,
        receipts: counted,
        refs,
        evidence,
        state: release_state(evidence),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // tests; SEAM-01 §3.11
mod tests {
    use super::*;

    fn id<K: nv_stx_types::id::IdKind>(b: u8) -> nv_stx_types::id::TypedId<K> {
        nv_stx_types::id::TypedId::from_bytes([b; 16]).unwrap()
    }

    const PRE: u16 = 0x0006;
    const VALIDATE: u16 = 0x0005;
    const NOW: u64 = 1_000;

    fn set(gates: &[(u8, u16)]) -> RequiredReceiptSet {
        RequiredReceiptSet {
            binding_set_generation: BindingSetGeneration::new(2).unwrap(),
            gates: gates
                .iter()
                .map(|&(b, hook)| RequiredGate {
                    binding: id(b),
                    hook,
                })
                .collect(),
        }
    }

    fn receipt(r: u8, binding: u8, hook: u16, evidence: EvidenceState) -> GateReceipt {
        GateReceipt {
            receipt: id(r),
            binding: id(binding),
            hook,
            candidate: id(0xCA),
            binding_set_generation: BindingSetGeneration::new(2).unwrap(),
            evidence,
            expires_at_ms: Some(NOW + 1),
        }
    }

    fn state(required: &[(u8, u16)], receipts: &[GateReceipt]) -> ReleaseState {
        decide(set(required), id(0xCA), receipts, NOW).state
    }

    // ALLOW: every required gate clean for the exact candidate releases it, and the decision records the set, its
    // generation and the receipts that counted
    #[test]
    fn every_required_gate_clean_releases_the_candidate() {
        let rs = [
            receipt(1, 0xB1, VALIDATE, EvidenceState::Clean),
            receipt(2, 0xB2, PRE, EvidenceState::Clean),
        ];
        let d = decide(set(&[(0xB1, VALIDATE), (0xB2, PRE)]), id(0xCA), &rs, NOW);
        assert_eq!(
            (d.state, d.evidence),
            (ReleaseState::Released, EvidenceState::Clean)
        );
        assert_eq!(d.receipts, vec![id(1), id(2)]);
        assert_eq!(d.required.binding_set_generation.get(), 2);
        // the cached empty plan: nothing required, released with no receipt
        assert_eq!(state(&[], &[]), ReleaseState::Released);
    }

    // DENY: a missing required receipt leaves the candidate pending, even beside another gate's success
    #[test]
    fn a_missing_required_receipt_never_releases() {
        let clean = receipt(1, 0xB1, VALIDATE, EvidenceState::Clean);
        assert_eq!(state(&[(0xB1, VALIDATE)], &[]), ReleaseState::Pending);
        assert_eq!(
            state(&[(0xB1, VALIDATE), (0xB2, PRE)], &[clean]),
            ReleaseState::Pending
        );
        // a receipt for another candidate, another plan generation, another binding or another hook is missing
        let mut other = clean;
        other.candidate = id(0xCB);
        assert_eq!(state(&[(0xB1, VALIDATE)], &[other]), ReleaseState::Pending);
        let mut stale = clean;
        stale.binding_set_generation = BindingSetGeneration::new(1).unwrap();
        assert_eq!(state(&[(0xB1, VALIDATE)], &[stale]), ReleaseState::Pending);
        assert_eq!(state(&[(0xB2, VALIDATE)], &[clean]), ReleaseState::Pending);
        assert_eq!(state(&[(0xB1, PRE)], &[clean]), ReleaseState::Pending);
    }

    // DENY: a required receipt that is not clean never releases, each with its own release state
    #[test]
    fn a_required_receipt_that_is_not_clean_never_releases() {
        for (e, want) in [
            (EvidenceState::Pending, ReleaseState::Pending),
            (EvidenceState::Malicious, ReleaseState::Denied),
            (EvidenceState::Indeterminate, ReleaseState::Indeterminate),
            (EvidenceState::Error, ReleaseState::Error),
            (EvidenceState::Expired, ReleaseState::Expired),
        ] {
            let rs = [
                receipt(1, 0xB1, VALIDATE, EvidenceState::Clean),
                receipt(2, 0xB2, PRE, e),
            ];
            assert_eq!(state(&[(0xB1, VALIDATE), (0xB2, PRE)], &rs), want, "{e:?}");
        }
    }

    // DENY: a clean receipt at or past its expiry, or with none, is expired
    #[test]
    fn an_expired_or_unexpiring_clean_receipt_never_releases() {
        let mut r = receipt(1, 0xB1, PRE, EvidenceState::Clean);
        r.expires_at_ms = Some(NOW);
        assert_eq!(state(&[(0xB1, PRE)], &[r]), ReleaseState::Expired);
        r.expires_at_ms = None;
        assert_eq!(state(&[(0xB1, PRE)], &[r]), ReleaseState::Expired);
    }

    // DENY: a denial is never outweighed, neither by another receipt's success for the same gate nor by other gates
    #[test]
    fn a_denial_outweighs_every_success() {
        let rs = [
            receipt(1, 0xB1, PRE, EvidenceState::Clean),
            receipt(2, 0xB1, PRE, EvidenceState::Malicious),
            receipt(3, 0xB2, VALIDATE, EvidenceState::Error),
        ];
        let d = decide(set(&[(0xB1, PRE), (0xB2, VALIDATE)]), id(0xCA), &rs, NOW);
        assert_eq!(
            (d.state, d.evidence),
            (ReleaseState::Denied, EvidenceState::Malicious)
        );
        assert_eq!(d.receipts, vec![id(1), id(2), id(3)]);
    }

    // S3.3: a gate receipt's ref keeps its receipt, binding, hook, evidence and expiry, and nothing else
    #[test]
    fn a_receipt_ref_is_the_gate_receipt_less_candidate_and_generation() {
        let r = receipt(1, 0xB1, PRE, EvidenceState::Malicious);
        assert_eq!(
            ReceiptRef::from(&r),
            ReceiptRef {
                receipt: id(1),
                binding: id(0xB1),
                hook: PRE,
                evidence: EvidenceState::Malicious,
                expires_at_ms: Some(NOW + 1),
            }
        );
    }

    // S3.3: the decision carries the counted receipts as refs, in gate order, with the evidence each counted as, and
    // its binding-set generation
    #[test]
    fn the_decision_carries_its_counted_receipts_as_refs() {
        let mut late = receipt(2, 0xB2, PRE, EvidenceState::Clean);
        late.expires_at_ms = Some(NOW);
        let rs = [receipt(1, 0xB1, VALIDATE, EvidenceState::Clean), late];
        let d = decide(set(&[(0xB1, VALIDATE), (0xB2, PRE)]), id(0xCA), &rs, NOW);
        assert_eq!(d.state, ReleaseState::Expired);
        assert_eq!(
            d.refs,
            vec![
                ReceiptRef::from(&rs[0]),
                ReceiptRef {
                    evidence: EvidenceState::Expired,
                    ..ReceiptRef::from(&late)
                },
            ]
        );
        assert_eq!(d.binding_set_generation().get(), 2);
        // a receipt that did not count (another candidate) has no ref
        let mut other = receipt(3, 0xB1, VALIDATE, EvidenceState::Clean);
        other.candidate = id(0xCB);
        assert!(
            decide(set(&[(0xB1, VALIDATE)]), id(0xCA), &[other], NOW)
                .refs
                .is_empty()
        );
    }
}
