//! S4.32 S5 prerequisite (S5.6 3a-R2; Q3b, nv-stx7's ruling): the storage node's view of which peer nodes C4 admits,
//! fed from the cluster's one ClusterMembership `0x22` record.
//!
//! A peer node is in the admitted set while its `0x22` member entry is in any state but Fenced or Removed (and
//! `MEMBER_STATE_UNSPECIFIED`, which never decodes, fails closed). A node the record does not name is not admitted, and
//! an empty set (no record read yet) admits no one. One [`PeerAdmittedSet`] is shared by the C4 acceptor
//! ([`super::storage_peer::StoragePeers`]) and the dialler ([`super::peer_dial::DialIdentity`]):
//!
//! - **HELLO, both directions.** The acceptor refuses a HELLO from a node outside the set before HELLO_ACK, and the
//!   dialler refuses to connect to one; each takes a [`PeerLink`] for the session it opens ([`PeerAdmittedSet::link`]),
//!   in the same lock as the check, so no update can fall between the check and the registration.
//! - **Close on leave.** Each update ([`PeerAdmittedSet::update`], [`PeerAdmittedSet::refresh_from_record`]) diffs the
//!   set and marks every live link of a departed node as left; a dialler's link also shuts its TCP stream down, so a
//!   request in flight on it ends at once with a typed error. An acceptor session sees the mark within one receive
//!   slice, closes with GOAWAY `REVOKED` and SESSION_ERROR `ID_ADMISSION_MISSING`, and never sends the answer of a stage
//!   that was in flight.
//!
//! This is routing input only: the set never writes membership, never fences a node and never deletes a replica
//! (SEAM-13 INV-ID-11).
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S5 wires the writer-lease pass's 0x22 read into the set with storage_peers"
    )
)]

use std::collections::BTreeSet;
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use nv_stx_metadata::records::cluster_membership::{ClusterMembership, MemberState};
use nv_stx_types::id::NodeId;

/// Whether a `0x22` member in state `s` is an admitted C4 peer: every state but Fenced and Removed.
pub(crate) fn admits_state(s: MemberState) -> bool {
    !matches!(
        s,
        MemberState::Fenced | MemberState::Removed | MemberState::Unspecified
    )
}

/// The admitted C4 peers `rec` names: every member whose state [`admits_state`], `own` excluded (a node is never its
/// own peer, S4.32 M1). An entry whose node bytes are not a `NodeId` is skipped (fail closed).
pub(crate) fn admitted_from_record(rec: &ClusterMembership, own: &NodeId) -> BTreeSet<NodeId> {
    rec.members
        .iter()
        .filter(|m| admits_state(m.member_state()))
        .filter_map(|m| <[u8; 16]>::try_from(m.node.as_slice()).ok())
        .filter_map(|b| NodeId::from_bytes(b).ok())
        .filter(|n| n != own)
        .collect()
}

/// One live C4 session's tie to the admitted set: marked left when its node departs.
pub(crate) struct PeerLink {
    node: NodeId,
    left: AtomicBool,
    /// The dialler's TCP stream (a clone), shut down when the node departs so a blocked read ends at once; `None` on
    /// the acceptor, whose session thread looks at [`PeerLink::left`] every receive slice.
    sock: Mutex<Option<TcpStream>>,
}

impl PeerLink {
    fn new(node: NodeId) -> Self {
        Self {
            node,
            left: AtomicBool::new(false),
            sock: Mutex::new(None),
        }
    }

    /// Whether the node left the admitted set since the session was opened.
    pub(crate) fn left(&self) -> bool {
        self.left.load(Ordering::SeqCst)
    }

    /// The dialler's TCP stream, shut down on leave; shut down at once when the node already left.
    pub(crate) fn attach(&self, sock: TcpStream) {
        let mut s = self.sock.lock().unwrap_or_else(PoisonError::into_inner);
        if self.left() {
            let _ = sock.shutdown(Shutdown::Both);
        }
        *s = Some(sock);
    }

    fn leave(&self) {
        self.left.store(true, Ordering::SeqCst);
        if let Some(s) = self
            .sock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}

#[derive(Default)]
struct Inner {
    nodes: BTreeSet<NodeId>,
    links: Vec<Weak<PeerLink>>,
}

/// The admitted C4 peer set and the live sessions' links (module doc).
#[derive(Default)]
pub(crate) struct PeerAdmittedSet {
    inner: Mutex<Inner>,
}

impl PeerAdmittedSet {
    /// A set admitting exactly `nodes`.
    pub(crate) fn new(nodes: impl IntoIterator<Item = NodeId>) -> Self {
        Self {
            inner: Mutex::new(Inner {
                nodes: nodes.into_iter().collect(),
                links: Vec::new(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `node` is admitted now.
    pub(crate) fn admits(&self, node: &NodeId) -> bool {
        self.lock().nodes.contains(node)
    }

    /// A link for a new session to `node`, or `None` when `node` is not admitted (checked in the same lock).
    pub(crate) fn link(&self, node: NodeId) -> Option<Arc<PeerLink>> {
        let mut g = self.lock();
        if !g.nodes.contains(&node) {
            return None;
        }
        g.links.retain(|w| w.strong_count() > 0);
        let l = Arc::new(PeerLink::new(node));
        g.links.push(Arc::downgrade(&l));
        Some(l)
    }

    /// Replaces the set with `next` and closes the sessions of every node that left it (the close-on-leave hook).
    /// Returns the departed nodes, each logged once at warn.
    pub(crate) fn update(&self, next: BTreeSet<NodeId>) -> Vec<NodeId> {
        let mut g = self.lock();
        let departed: Vec<NodeId> = g.nodes.difference(&next).copied().collect();
        g.nodes = next;
        g.links.retain(|w| w.strong_count() > 0);
        for n in &departed {
            let mut closed = 0usize;
            for l in g.links.iter().filter_map(Weak::upgrade) {
                if l.node == *n {
                    // SEAM-13 INV-ID-11: a departed peer's live C4 sessions are closed, never its replicas touched
                    l.leave();
                    closed += 1;
                }
            }
            tracing::warn!(
                role = "storage",
                peer_node = %n.to_text(),
                sessions = closed,
                "C4 peer left the admitted set (0x22 Fenced, Removed or gone): its live C4 sessions are closed"
            );
        }
        departed
    }

    /// [`PeerAdmittedSet::update`] with the admitted peers `rec` names ([`admitted_from_record`]).
    pub(crate) fn refresh_from_record(&self, rec: &ClusterMembership, own: &NodeId) -> Vec<NodeId> {
        self.update(admitted_from_record(rec, own))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use nv_stx_metadata::records::cluster_membership::Member;

    fn n(b: u8) -> NodeId {
        NodeId::from_bytes([b; 16]).unwrap()
    }

    fn member(b: u8, s: MemberState) -> Member {
        Member {
            node: vec![b; 16],
            state: s as i32,
            ..Default::default()
        }
    }

    /// Every state but Fenced and Removed is admitted; the own node and a malformed entry never are.
    #[test]
    fn s432_admitted_set_from_record_drops_fenced_removed_own_and_malformed() {
        let mut rec = ClusterMembership {
            cluster_epoch: 1,
            protocol_floor: 3,
            ..Default::default()
        };
        let states = [
            (1, MemberState::DeclaredSeeded, true),
            (2, MemberState::DeclaredApi, true),
            (3, MemberState::Joining, true),
            (4, MemberState::Active, true),
            (5, MemberState::Draining, true),
            (6, MemberState::Drained, true),
            (7, MemberState::Fenced, false),
            (8, MemberState::Removed, false),
        ];
        for (b, s, _) in states {
            rec.members.push(member(b, s));
        }
        rec.members.push(member(9, MemberState::Active));
        rec.members.push(Member {
            node: vec![0x0A; 15],
            state: MemberState::Active as i32,
            ..Default::default()
        });
        let got = admitted_from_record(&rec, &n(9));
        let want: BTreeSet<NodeId> = states
            .iter()
            .filter(|(_, _, a)| *a)
            .map(|(b, _, _)| n(*b))
            .collect();
        assert_eq!(got, want);
    }

    /// The hook marks exactly the departed node's live links; a link to a node outside the set is never handed out.
    #[test]
    fn s432_admitted_set_update_marks_only_departed_links() {
        let set = PeerAdmittedSet::new([n(1), n(2)]);
        let a = set.link(n(1)).unwrap();
        let b = set.link(n(2)).unwrap();
        assert!(set.link(n(3)).is_none());
        assert_eq!(set.update([n(2)].into_iter().collect()), vec![n(1)]);
        assert!(a.left() && !b.left());
        assert!(!set.admits(&n(1)) && set.admits(&n(2)));
        assert!(set.link(n(1)).is_none());
        assert!(set.update(BTreeSet::new()).contains(&n(2)));
        assert!(b.left());
    }
}
