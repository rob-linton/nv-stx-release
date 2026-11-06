//! SEAM-03 §3.8 (b1), the unit half of CT-MD-13 for mirror writes: every `PrincipalMirror`/`TenantMirror` write
//! strictly advances the stored generation (nv-stx7's SEAM-14 0.30 finding, 6 November 2026).
#![allow(clippy::unwrap_used)]

use core::num::NonZeroU64;

use nv_stx_metadata::authority::{MirrorWrite, mirror_generation_after};

fn g(v: u64) -> NonZeroU64 {
    NonZeroU64::new(v).unwrap()
}

fn propagation(administrative: u64) -> MirrorWrite {
    MirrorWrite::Propagation {
        administrative: g(administrative),
    }
}

#[test]
fn ct_md_13_a_suspend_after_a_membership_change_still_moves_the_mirror() {
    // DENY. The administrative generation is 5 and the mirror is created at 5. A membership change moves the mirror
    // to 6, and a decision binds 6. A suspend's step 1 moves the administrative generation to 6; its step 2 must move
    // the mirror, so the decision bound at 6 no longer matches the guard and is refused.
    let created = mirror_generation_after(None, propagation(5)).unwrap();
    assert_eq!(created, g(5));
    let bound = mirror_generation_after(Some(created), MirrorWrite::FactsChange).unwrap();
    assert_eq!(bound, g(6));
    let suspended = mirror_generation_after(Some(bound), propagation(6)).unwrap();
    assert_eq!(suspended, g(7));
    assert_ne!(suspended, bound, "the pre-suspend decision must not match");
    // the refused rule, max(stored, administrative), would have left the mirror at the bound value
    assert_eq!(bound.max(g(6)), bound);

    // a write that cannot advance is refused, never stored unchanged
    assert_eq!(
        mirror_generation_after(None, MirrorWrite::FactsChange),
        None
    );
    assert_eq!(
        mirror_generation_after(Some(g(u64::MAX)), MirrorWrite::FactsChange),
        None
    );
    assert_eq!(
        mirror_generation_after(Some(g(u64::MAX)), propagation(u64::MAX)),
        None
    );
}

#[test]
fn ct_md_13_legitimate_mirror_writes_land_where_a_fresh_decision_reads_them() {
    // ALLOW. A propagation whose administrative generation is ahead writes it exactly, a facts change writes
    // stored + 1, and a decision that re-reads the mirror after either binds the stored value and matches.
    let caught_up = mirror_generation_after(Some(g(3)), propagation(9)).unwrap();
    assert_eq!(caught_up, g(9));
    let changed = mirror_generation_after(Some(caught_up), MirrorWrite::FactsChange).unwrap();
    assert_eq!(changed, g(10));

    // two concurrent step-2 writes land in either order: each moves the mirror, and both orders end at or above
    // both administrative generations
    let a_then_b = mirror_generation_after(
        mirror_generation_after(Some(g(4)), propagation(6)),
        propagation(5),
    );
    let b_then_a = mirror_generation_after(
        mirror_generation_after(Some(g(4)), propagation(5)),
        propagation(6),
    );
    assert_eq!(a_then_b, Some(g(7)));
    assert_eq!(b_then_a, Some(g(6)));
}
