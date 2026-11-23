//! #4097 review M3 (XO: MAJOR once wired): the product's membership port (`MdMembership`, exec/membership.rs) answers
//! `read` and `leases` through `Handle::block_on`, which panics when called on a thread already inside the runtime.
//! The pass is async, so [`MemberFacts`] must make those calls on the blocking pool. `BlockOnPort` makes them exactly
//! the way `MdMembership` does (a held runtime `Handle`, `block_on` of an async read): a direct call from inside the
//! runtime panics (the oracle that the double has `MdMembership`'s hazard), and the same port read through
//! `MemberFacts::facts` from inside the runtime answers. A literal `MdMembership` needs a connected `TikvAuthority`
//! (no in-memory one exists); the wiring PR's real-TiKV run drives it.

use std::collections::BTreeSet;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_errors::NvStxError;
use nv_stx_metadata::records::cluster_membership::{ClusterMembership, MemberState};
use nv_stx_metadata::records::member_lease::MemberLease;
use nv_stx_types::id::{BucketId, NodeId};

use super::super::super::super::cross_server::{W1Source, W1View};
use super::super::super::super::member_clock::WindowClock;
use super::super::super::super::membership::{LeaseWatch, MembershipPort};
use super::super::{Absence, FactsSource, MemberFacts};
use super::{facts, membership, node};

/// `MdMembership`'s calling convention: every read is `self.rt.block_on(<async read>)`.
struct BlockOnPort {
    rt: tokio::runtime::Handle,
    rec: ClusterMembership,
    seq: AtomicU64,
}

impl MembershipPort for BlockOnPort {
    fn read(&self) -> Result<Option<(ClusterMembership, u64)>, NvStxError> {
        let rec = self.rec.clone();
        self.rt.block_on(async move { Ok(Some((rec, 1))) })
    }
    fn put(&self, _: NodeId, _: Option<u64>, _: &ClusterMembership) -> Result<u64, NvStxError> {
        Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build())
    }
    fn add_pending_bucket(
        &self,
        _: NodeId,
        _: BucketId,
        _: u64,
    ) -> Result<nv_stx_cp_019_tikv_metadata::authority::PendingAddOutcome, NvStxError> {
        Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build())
    }
    fn leases(&self, nodes: &[NodeId]) -> Result<Vec<Option<MemberLease>>, NvStxError> {
        // each read renews every lease, so a second read sees them change within their TTL
        let seq = self.seq.fetch_add(1, SeqCst);
        let rows = nodes
            .iter()
            .map(|n| {
                Some(MemberLease {
                    node: n.as_bytes().to_vec(),
                    instance: vec![0x11; 16],
                    generation: 1,
                    renew_seq: seq,
                    ttl_ms: 20_000,
                    renew_ms: 5_000,
                    ..MemberLease::default()
                })
            })
            .collect();
        self.rt.block_on(async move { Ok(rows) })
    }
}

struct View(W1View);

impl W1Source for View {
    fn view(&self) -> Option<W1View> {
        Some(self.0.clone())
    }
}

struct Clock(Instant);

impl WindowClock for Clock {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

fn member_facts(port: Arc<dyn MembershipPort>) -> MemberFacts {
    let f = facts(
        3,
        |_| 1 << 30,
        |_| nv_stx_topology::placement::PoolState::Active,
    );
    MemberFacts {
        own: node(1),
        w1: Arc::new(View(W1View {
            snapshot: f.snapshot,
            eligible: vec![node(2), node(3)],
            coordinator: node(1),
            voters: vec![node(1), node(2), node(3)],
            target: nv_stx_topology::placement::ProtectionPolicyId::Replica3Server1,
            default_layout: nv_stx_topology::layout::DefaultLayout::default(),
        })),
        port,
        clock: Arc::new(Clock(Instant::now())),
        watch: LeaseWatch::default(),
        absence: Mutex::new(Absence::default()),
        absent_after: Duration::from_secs(600),
    }
}

/// #4097 M3: facts over a `block_on` port, asked from inside the runtime (as the pass asks), answer; the same port
/// called inline from inside the runtime panics.
#[test]
fn s432_s6r_m3_member_facts_read_a_block_on_port_from_inside_the_runtime() {
    for multi_thread in [true, false] {
        let rt = if multi_thread {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .build()
                .unwrap()
        } else {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
        };
        let port = Arc::new(BlockOnPort {
            rt: rt.handle().clone(),
            rec: membership(&[
                (1, MemberState::Active),
                (2, MemberState::Active),
                (3, MemberState::Active),
            ]),
            seq: AtomicU64::new(1),
        });
        // the oracle: MdMembership's convention, called inline from inside the runtime, panics
        let inline = Arc::clone(&port);
        let direct = std::panic::catch_unwind(AssertUnwindSafe(|| {
            rt.block_on(async move { inline.read().map(|r| r.is_some()) })
        }));
        assert!(
            direct.is_err(),
            "a block_on port read inline inside the runtime must panic (multi_thread={multi_thread})"
        );
        // the pass's path: MemberFacts asked from inside the runtime, twice (the first lease read is a first sighting)
        let f = member_facts(port);
        let holders = BTreeSet::new();
        let first = rt.block_on(f.facts(&holders));
        assert!(
            first.is_some(),
            "facts answer (multi_thread={multi_thread})"
        );
        let second = rt.block_on(f.facts(&holders)).expect("facts answer again");
        assert!(
            second.live.contains(&node(2)) && second.live.contains(&node(3)),
            "{:?}",
            second.live
        );
        assert!(second.absent.is_empty());
        assert!(second.multi_member);
    }
}
