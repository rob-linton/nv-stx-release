//! S6.29-P4b: the cross-node fences on DeleteBucket and on writer-lock changes in a product build (built in every
//! `data-path` test build, the product's included). Which start fences how ([`product_fences`]): a bed keeps its own
//! fences unchanged; a multi-holder product node (its window kept) fences in the change's own CP-019 transaction with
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
use super::node_window::{NodeWindows, WindowPort};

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

/// ALLOW (no single-node change) and DENY. A lone product node (no `BenchAck`, or one with no window: one-sync on a
/// single-holder catalog) takes no product fence; a multi-holder product node (its window kept) does; a bed never does
/// (its own fences, unchanged), window or not.
#[test]
fn p4b_only_a_product_node_that_keeps_a_window_takes_the_product_fences() {
    let lone = object_meta_gate(None, true).unwrap();
    let multi = windowed();
    assert!(!product_fences(None, false), "a lone node, one-sync off");
    assert!(
        !product_fences(Some(&lone), false),
        "a lone node, one-sync on"
    );
    assert!(product_fences(Some(&multi), false), "a multi-holder node");
    assert!(!product_fences(Some(&multi), true), "a bed node");
    assert!(!product_fences(Some(&lone), true));
    assert!(!product_fences(None, true));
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
        "letproduct=super::bench_ack::product_fences(self.host.bench.as_deref(),bed);#[cfg(feature=\"bed-config-source\")]letothers=ifbed{",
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

/// The writer-lock handler: the row source is passed for a bed or a multi-holder product node only (a lone product node
/// passes none, so `lock_change` reads no row and no `0x22` record), and `membership` is exactly the product decision
/// (a bed's fence counts every row, as before).
#[test]
fn p4b_lock_change_passes_rows_and_membership_only_to_a_multi_holder_product() {
    let src = serve_src();
    let decided = once(
        &src,
        "letbed=self.host.bed_source();letproduct=super::bench_ack::product_fences(self.host.bench.as_deref(),bed);letwindows:Option<&dynnv_stx_object_io::pipeline::writer_lock::FreshWindows>=ifbed||product{Some(&rows)}else{None};",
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
