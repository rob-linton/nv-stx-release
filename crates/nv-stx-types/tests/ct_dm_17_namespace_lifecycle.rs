//! CT-DM-17 (SEAM-02 §10), the unit half of its first clause: every allowed namespace lifecycle transition succeeds
//! and every other pair returns `IllegalTransition` (§3.15, INV-DM-28; OD-DM-21 for `dr_fenced`).
//!
//! Two oracles, neither derived from the code: `ALLOWED` is written from the §3.15 transition table, and the set of
//! state-to-state edges it produces is compared with the `stateDiagram-v2` block of the seam document itself. The
//! clauses on IDs, endpoint tokens, epochs, key domains and DR fence evidence belong to the seams that run those
//! guards and effects, and stay open.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeSet;

use nv_stx_errors::dm;
use nv_stx_types::error::DomainError;
use nv_stx_types::lifecycle::{
    NamespaceEvent as E, NamespaceState as S, NamespaceSuspensionReason as R,
};

const SEAM02: &str = include_str!("../../../PLANS/architecture/seams/SEAM-02-domain-model.md");

const STATES: [S; 8] = [
    S::Provisioning,
    S::Unavailable,
    S::Active,
    S::Suspended(R::Operator),
    S::Suspended(R::DrFenced),
    S::Restoring,
    S::Deleting,
    S::Tombstoned,
];

const EVENTS: [E; 12] = [
    E::RecordsCommitted,
    E::CreationAborted,
    E::Publish,
    E::Suspend,
    E::DrFence,
    E::Reactivate,
    E::RestorePromotionBegins,
    E::DrPromotionBegins,
    E::PromotionCompleteActive,
    E::PromotionCompleteSuspended,
    E::Delete,
    E::TeardownComplete,
];

/// The §3.15 table, row by row (plus the diagram's `Provisioning --> Tombstoned: creation aborted`).
const ALLOWED: &[(S, E, S)] = &[
    (S::Provisioning, E::RecordsCommitted, S::Unavailable),
    (S::Provisioning, E::CreationAborted, S::Tombstoned),
    (S::Unavailable, E::Publish, S::Active),
    (S::Active, E::Suspend, S::Suspended(R::Operator)),
    (S::Unavailable, E::DrFence, S::Suspended(R::DrFenced)),
    (S::Active, E::DrFence, S::Suspended(R::DrFenced)),
    (
        S::Suspended(R::Operator),
        E::DrFence,
        S::Suspended(R::DrFenced),
    ),
    (S::Suspended(R::Operator), E::Reactivate, S::Active),
    (S::Active, E::RestorePromotionBegins, S::Restoring),
    (
        S::Suspended(R::Operator),
        E::RestorePromotionBegins,
        S::Restoring,
    ),
    (S::Unavailable, E::DrPromotionBegins, S::Restoring),
    (S::Restoring, E::PromotionCompleteActive, S::Active),
    (
        S::Restoring,
        E::PromotionCompleteSuspended,
        S::Suspended(R::Operator),
    ),
    (S::Unavailable, E::Delete, S::Deleting),
    (S::Active, E::Delete, S::Deleting),
    (S::Suspended(R::Operator), E::Delete, S::Deleting),
    (S::Suspended(R::DrFenced), E::Delete, S::Deleting),
    (S::Deleting, E::TeardownComplete, S::Tombstoned),
];

fn name(s: S) -> &'static str {
    match s {
        S::Provisioning => "Provisioning",
        S::Unavailable => "Unavailable",
        S::Active => "Active",
        S::Suspended(_) => "Suspended",
        S::Restoring => "Restoring",
        S::Deleting => "Deleting",
        S::Tombstoned => "Tombstoned",
    }
}

#[test]
fn ct_dm_17_every_allowed_transition_succeeds_and_every_other_pair_is_illegal() {
    let mut allowed = 0;
    for from in STATES {
        for ev in EVENTS {
            let got = from.apply(ev);
            match ALLOWED.iter().find(|(f, e, _)| *f == from && *e == ev) {
                Some((_, _, to)) => {
                    allowed += 1;
                    assert_eq!(got, Ok(*to), "{from:?} --{ev:?}-->");
                }
                None => {
                    assert_eq!(
                        got,
                        Err(DomainError::IllegalTransition {
                            from: from.code(),
                            event: ev as u16
                        }),
                        "{from:?} --{ev:?}--> must be illegal"
                    );
                    assert_eq!(got.unwrap_err().code(), dm::DM_ILLEGAL_TRANSITION);
                }
            }
        }
    }
    assert_eq!(allowed, ALLOWED.len());
    assert_eq!(STATES.len() * EVENTS.len() - allowed, 78);
}

#[test]
fn ct_dm_17_transitions_match_the_seam_state_diagram() {
    let sec = &SEAM02[SEAM02.find("### 3.15 Lifecycle state machines").unwrap()..];
    let block = &sec[sec.find("stateDiagram-v2").unwrap()..];
    let block = &block[..block.find("```").unwrap()];
    let diagram: BTreeSet<(String, String)> = block
        .lines()
        .filter_map(|l| {
            let (edge, _) = l.trim().split_once(':')?;
            let (a, b) = edge.split_once("-->")?;
            let (a, b) = (a.trim(), b.trim());
            (a != "[*]" && b != "[*]").then(|| (a.to_owned(), b.to_owned()))
        })
        .collect();
    assert_eq!(diagram.len(), 16, "{diagram:?}");
    let ours: BTreeSet<(String, String)> = ALLOWED
        .iter()
        .map(|(f, _, t)| (name(*f).to_owned(), name(*t).to_owned()))
        .collect();
    assert_eq!(ours, diagram);
    assert_eq!(S::CREATED, S::Provisioning);
    assert_eq!(S::DR_TARGET_REGISTERED, S::Unavailable);
}

#[test]
fn ct_dm_17_a_dr_fenced_namespace_leaves_only_through_delete() {
    let fenced = S::Active.apply(E::DrFence).unwrap();
    assert_eq!(fenced.suspension_reason(), Some(R::DrFenced));
    for ev in EVENTS {
        let r = fenced.apply(ev);
        if ev == E::Delete {
            assert_eq!(r, Ok(S::Deleting));
        } else {
            assert!(
                matches!(r, Err(DomainError::IllegalTransition { .. })),
                "{ev:?}"
            );
        }
    }
    // the reason is present exactly in Suspended, and every way out of Suspended clears it
    for s in STATES {
        assert_eq!(
            s.suspension_reason().is_some(),
            matches!(s, S::Suspended(_)),
            "{s:?}"
        );
    }
    assert_eq!(
        S::Suspended(R::Operator)
            .apply(E::Reactivate)
            .unwrap()
            .suspension_reason(),
        None
    );
}
