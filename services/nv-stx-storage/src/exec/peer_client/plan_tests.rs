//! S4.32 S4: the cross-server copy plan and its one re-place (design §3.5).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_types::id::NodeId;

use super::plan::{CopyPlan, CopyTarget, Replace};

fn n(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

/// Distinct targets only; local and peer slots side by side; a local-only plan has no peer slot (today's path).
#[test]
fn s432_s4_copy_plan_targets_local_or_peer_all_distinct() {
    let local = CopyTarget::Local([0xE1; 16]);
    let p = CopyPlan::new(&[local, CopyTarget::Peer(n(2)), CopyTarget::Peer(n(3))]).unwrap();
    assert!(p.has_peer());
    assert_eq!(p.peer_slots(), vec![(1, n(2)), (2, n(3))]);
    assert_eq!(
        CopyPlan::new(&[local, CopyTarget::Peer(n(2)), CopyTarget::Peer(n(2))]),
        None
    );
    assert_eq!(CopyPlan::new(&[local, local]), None);
    assert_eq!(CopyPlan::new(&[]), None);
    let only_local = CopyPlan::new(&[local, CopyTarget::Local([0xE2; 16])]).unwrap();
    assert!(!only_local.has_peer());
    assert!(only_local.peer_slots().is_empty());
}

/// A failed peer slot is re-placed ONCE on the next eligible peer that is neither excluded nor already a target; a
/// second failure of the same slot is final; with no eligible peer left the slot stays failed; a local slot is never
/// re-placed over C4.
#[test]
fn s432_s4_one_re_place_per_failed_slot() {
    let eligible = [n(2), n(3), n(4), n(5)];
    let mut p = CopyPlan::new(&[
        CopyTarget::Local([0xE1; 16]),
        CopyTarget::Peer(n(2)),
        CopyTarget::Peer(n(3)),
    ])
    .unwrap();
    assert_eq!(p.replace(1, &eligible), Replace::Replaced(n(4)));
    assert_eq!(p.target(1), Some(CopyTarget::Peer(n(4))));
    assert_eq!(p.excluded(), &[n(2)]);
    assert_eq!(p.replace(1, &eligible), Replace::AlreadyReplaced);
    assert_eq!(p.excluded(), &[n(2), n(4)]);
    // slot 2's re-place skips the excluded 2 and 4 and the taken... 4 (still slot 1's target), so 5
    assert_eq!(p.replace(2, &eligible), Replace::Replaced(n(5)));
    assert_eq!(p.replace(0, &eligible), Replace::NotPeer);
    let mut q = CopyPlan::new(&[CopyTarget::Local([0xE1; 16]), CopyTarget::Peer(n(2))]).unwrap();
    assert_eq!(
        q.replace(1, &[n(2)]),
        Replace::NoneLeft,
        "2 servers: nobody left"
    );
}
