//! S6.29-P4b: the cross-node fences on DeleteBucket and on writer-lock changes in a product build (built in every
//! `data-path` test build, the product's included). Which start fences how ([`product_fences`]): a bed keeps its own
//! fences unchanged; a multi-holder product node (S6.29-P4c, P4b review M3: decided by its catalog, whether or not it
//! kept a window) fences in the change's own CP-019 transaction with
//! the ClusterMembership `0x22` record point-read locked there (CP-019 `delete_bucket_member_fenced`, object-io
//! `WindowGuard::membership`; their deny/allow and in-transaction order tests live with them, and the lock change's over
//! `lock_change` in `put_tests`); a lone product node takes no fence and makes no NodeWindow or `0x22` call. The rows a
//! fence skips are exactly those of the members `membership::activate` lets pass.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::sync::Arc;

use nv_stx_errors::NvStxError;
use nv_stx_metadata::records::cluster_membership::{
    ClusterMembership, Member, MemberState, window_row_counts,
};
use nv_stx_metadata::records::node_window::NodeWindow;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::NodeId;

use super::bench_ack::{BenchAck, object_meta_gate, product_fences};
use super::node_window::{NodeWindows, WindowPort, product_multi_holder};
use super::writer_lease::WriterLease;

fn id(n: u8) -> NodeId {
    NodeId::from_bytes([n; 16]).unwrap()
}

/// A window port that is never asked (the decision reads only whether a window is set).
struct NoPort;

impl WindowPort for NoPort {
    fn tso(&self) -> Result<u64, NvStxError> {
        panic!("no metadata call")
    }
    fn read(&self, _: &NamespaceScope, _: NodeId) -> Result<Option<(NodeWindow, u64)>, NvStxError> {
        panic!("no metadata call")
    }
    fn rows(&self, _: &NamespaceScope) -> Result<(u64, Vec<NodeWindow>), NvStxError> {
        panic!("no metadata call")
    }
    fn write(&self, _: &NamespaceScope, _: &NodeWindow, _: Option<u64>) -> Result<u64, NvStxError> {
        panic!("no metadata call")
    }
}

fn windowed() -> Arc<BenchAck> {
    let ack = object_meta_gate(None, true).unwrap();
    ack.set_window(Arc::new(NodeWindows::new(id(1), Arc::new(NoPort))));
    ack
}

/// ALLOW (no single-node change) and DENY. S6.29-P4c (P4b review M3): the decision is the catalog's
/// (`node_window::product_multi_holder`, the start's own window decision), never whether this node kept a window. A
/// lone product node (one holder, membership off, or a declared node whose membership count is known to be one) takes
/// no product fence, window or not; a multi-holder product node does, window or not (one-sync off, a failed window
/// start); a declared node whose count is not known yet does (fail closed); a bed never does (its own fences,
/// unchanged), and a source with no catalog (a bed's) is never multi-holder. Makes no metadata call (`NoPort` panics on
/// one).
#[test]
fn p4b_only_a_multi_holder_product_start_takes_the_product_fences() {
    let fences = |catalog: Option<usize>, ack: Option<&BenchAck>, bed: bool| {
        let lease = ack.and_then(BenchAck::lease);
        product_fences(product_multi_holder(catalog, lease.as_deref()), bed)
    };
    let lone = object_meta_gate(None, true).unwrap();
    let windowed = windowed();
    assert!(!fences(Some(1), None, false), "a lone node, one-sync off");
    assert!(
        !fences(Some(1), Some(&lone), false),
        "a lone node, one-sync on"
    );
    assert!(
        !fences(Some(1), Some(&windowed), false),
        "a lone node: never by its window"
    );
    assert!(
        fences(Some(2), None, false),
        "DENY: a multi-holder node with one-sync off (no window)"
    );
    assert!(
        fences(Some(2), Some(&lone), false),
        "DENY: a multi-holder node whose window did not start"
    );
    assert!(
        fences(Some(2), Some(&windowed), false),
        "a multi-holder node"
    );
    assert!(!fences(Some(2), Some(&windowed), true), "a bed node");
    assert!(!fences(Some(2), None, true));
    assert!(!fences(None, Some(&windowed), false), "no catalog");
    // a declared node: the membership record's ack-capable count, unknown = multi-holder (fail closed)
    let lease = WriterLease::new(true, id(1), [7; 16], 20_000, 5_000);
    assert!(product_fences(
        product_multi_holder(Some(1), Some(&lease)),
        false
    ));
    lease.note_members(Some(&membership(&[1])));
    assert!(!product_fences(
        product_multi_holder(Some(1), Some(&lease)),
        false
    ));
    lease.note_members(Some(&membership(&[1, 2])));
    assert!(product_fences(
        product_multi_holder(Some(1), Some(&lease)),
        false
    ));
}

/// A ClusterMembership record naming `nodes`, every one Active.
fn membership(nodes: &[u8]) -> ClusterMembership {
    ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: false,
        members: nodes
            .iter()
            .map(|n| Member {
                node: vec![*n; 16],
                state: MemberState::Active as i32,
                instance_generation: 1,
                protocol: 1,
                fenced_at_generation: 0,
                windowless_acks: false,
                pending_buckets: Vec::new(),
                pending_all: false,
            })
            .collect(),
    }
}

/// `exec/serve.rs`, comments and whitespace removed (the handlers run over a live CP-019 authority, so their arms are
/// pinned in the source, as `membership_product_tests` does).
fn serve_src() -> String {
    include_str!("serve.rs")
        .lines()
        .map(|l| l.find("//").map_or(l, |c| &l[..c]))
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn once(src: &str, needle: &str) -> usize {
    assert_eq!(src.matches(needle).count(), 1, "once: {needle}");
    src.find(needle).unwrap()
}

/// The DeleteBucket handler: a multi-holder product node calls the member-fenced delete as its service identity (no
/// identity: refused retryably, never unfenced); every other start calls `delete_bucket_fenced` exactly as before, a
/// product start (lone) with no rows and no `own`, so CP-019 reads no NodeWindow row and no `0x22` record (ALLOW: no
/// single-node change). Goes red if the lone path gains a scan or the product path loses its fence.
#[test]
fn p4b_delete_bucket_fences_a_multi_holder_product_and_leaves_a_lone_node_unfenced() {
    let src = serve_src();
    let product = once(
        &src,
        "letdeleted=ifproduct{letSome(own)=node()else{tracing::error!(\"exec:DeleteBucketonamulti-holderproductnodewithnonodeidentity;refusedasunavailable\");returncode(RpcStatus::AuthorityUnavailable,md::MD_AUTHORITY_UNAVAILABLE,);};self.host.rt.block_on(delete_bucket_member_fenced(self.host.meta.authority(),&req,own,))}else{self.host.rt.block_on(delete_bucket_fenced(self.host.meta.authority(),&req,others.as_deref().unwrap_or(&[]),own,))};",
    );
    let decided = once(
        &src,
        "letproduct=super::bench_ack::product_fences(self.host.catalog_multi_holder(),bed);#[cfg(feature=\"bed-config-source\")]letothers=ifbed{",
    );
    assert!(decided < product);
    let own = once(
        &src,
        "letown=ifbed{self.host.bench.as_ref().and_then(|_|node())}else{None};",
    );
    let others = once(
        &src,
        "letothers=ifbed{self.host.bench.as_deref().and_then(|ack|super::bench_ack::fence_nodes(ack,self.host.source.holder_nodes()))}else{None};",
    );
    assert!(decided < others && others < own && own < product);
}

/// S6.29-P4c (P4b review M3): both handlers' decision input is the host's catalog reading, which counts the signed
/// catalog's `holders[]` (and a declared node's cached membership count) and never looks at this node's window.
#[test]
fn p4c_the_fence_decision_reads_the_catalog_never_the_window() {
    let src = serve_src();
    let at = once(&src, "fncatalog_multi_holder(&self)->bool{");
    let body = &src[at..at + src[at..].find("}").unwrap()];
    assert_eq!(
        body,
        "fncatalog_multi_holder(&self)->bool{letcatalog=self.source.product_holder_count();\
         letlease=self.bench.as_ref().and_then(|b|b.lease());\
         super::node_window::product_multi_holder(catalog,lease.as_deref())"
    );
    assert!(!body.contains("window_kept") && !body.contains("window.get"));
    assert_eq!(
        src.matches("super::bench_ack::product_fences(self.host.catalog_multi_holder(),bed)")
            .count(),
        2,
        "DeleteBucket and the lock change"
    );
}

/// The writer-lock handler: the row source is passed for a bed or a multi-holder product node only (a lone product node
/// passes none, so `lock_change` reads no row and no `0x22` record), and `membership` is exactly the product decision
/// (a bed's fence counts every row, as before).
#[test]
fn p4b_lock_change_passes_rows_and_membership_only_to_a_multi_holder_product() {
    let src = serve_src();
    let decided = once(
        &src,
        "letbed=self.host.bed_source();letproduct=super::bench_ack::product_fences(self.host.catalog_multi_holder(),bed);letwindows:Option<&dynnv_stx_object_io::pipeline::writer_lock::FreshWindows>=ifbed||product{Some(&rows)}else{None};",
    );
    let call = once(
        &src,
        "super::writer_lock::lock_change(self.host.meta.authority(),&self.host.rt,self.host.bench.as_ref(),windows,product,own,",
    );
    assert!(decided < call);
}

/// The rows a fence skips are exactly the members `membership::activate` lets pass: for every state, a record with one
/// other member in it passes `active_check` with no live lease iff `MemberState::holds_no_ack`, iff the fence skips
/// that member's row (`window_row_counts`). A live-but-stale may-hold-ack member (no live lease) blocks both.
#[test]
fn p4b_the_skipped_set_is_the_set_activate_lets_pass() {
    let all = [
        MemberState::Unspecified,
        MemberState::DeclaredSeeded,
        MemberState::DeclaredApi,
        MemberState::Joining,
        MemberState::Active,
        MemberState::Draining,
        MemberState::Drained,
        MemberState::Fenced,
        MemberState::Removed,
    ];
    let me = id(1);
    for s in all {
        let entry = |n: u8, s: MemberState| Member {
            node: vec![n; 16],
            state: s as i32,
            instance_generation: 1,
            protocol: 1,
            fenced_at_generation: 0,
            windowless_acks: false,
            pending_buckets: Vec::new(),
            pending_all: false,
        };
        let rec = ClusterMembership {
            cluster_epoch: 1,
            protocol_floor: 1,
            created_on_empty: false,
            members: vec![entry(1, MemberState::Joining), entry(2, s)],
        };
        let passes = super::membership::active_check(&rec, me, &BTreeSet::new()).active;
        assert_eq!(passes, s.holds_no_ack(), "{s:?}");
        assert_eq!(window_row_counts(Some(&rec), &[2; 16]), !passes, "{s:?}");
    }
}
