//! S3.4 (XO MAJOR (A); SEAM-25 owner ruling B2 as amended and conditions (1)-(6), 19 November 2026): a product node's
//! plugin-work producer, from the cluster's TelemetryAssignment `0x11` records to a counted binding call. The records
//! are CP-019's, written and read by its own record half (`own_extension_host_producer`) over the in-memory authority
//! whose `AssignmentStore` half the product META tests use (`exec::audit_sealer::run_tests::Mem`); the producer is
//! [`product`]'s; the call is a put.admit through [`Resolver`] exactly as the product binding route makes it
//! (`Resolver::bound`, then `BoundWorker::metadata_gate` with the kernel's request context, which charges it), on the
//! resolver's real release-tree reader with the test launcher (`exec::resolver::tests`). The oracle is the sealed
//! checkpoint, decoded, and the stored record.
//!
//! The counting tests open the producer without its period task (`open`), so no background cut races the test's own
//! `cut`; [`product`] itself (the period task started) is what the restart and the DENY cases run.
//!
//! - ALLOW: the first start records `(node, ExtensionHost, 0)` and its producer counts a charged put.admit in the
//!   binding's namespace; a restart answers the same `ProducerId` with the next epoch (boot_seq 2), minting nothing.
//! - DENY: an unreadable assignment family is no producer (nothing counted, no counter file written); another node's
//!   ExtensionHost producer is never this node's; an unmetered resolver counts nothing and serves.
//! - Tenancy (ct_bil_32 style): a call on namespace A's binding adds a series to A only, and B's to B only.
//! - Stop (owner condition (b)): a call in flight when the resolver stops is joined before the final seal, so its count
//!   is in the `final` checkpoint; no worker is started after the stop.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::time::Duration;

use nv_stx_billing::evidence::{Body, decode};
use nv_stx_billing::producer::{ProducerKind, SealedCheckpoint};
use nv_stx_cp_019_tikv_metadata::lb_adapter::ScanPairs;
use nv_stx_errors::{NvStxError, err};
use nv_stx_extension_api::dispatch::{HookDispatcher, MetadataView};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::records::telemetry_assignment::{
    Producer, TelemetryAssignmentKey, decode_telemetry_assignment, telemetry_assignment_prefix,
};
use nv_stx_types::id::{NodeId, ProducerId, ShardId};

use super::*;
use crate::exec::audit_sealer::run_tests::{Mem, ctx};
use crate::exec::binding_gate::Bound;
use crate::exec::resolver::Resolver;
use crate::exec::resolver::tests::{Answer, resolver};
use crate::releases::tests::{Plugin, WORKER, scratch};

const NODE: [u8; 16] = [0x5E; 16];
const NS_A: [u8; 16] = [0xA1; 16];
const NS_B: [u8; 16] = [0xB2; 16];
const DEADLINE: Duration = Duration::from_secs(2);
const DS: &[(&[u8], &[u8])] = &[(b"dataset-id", b"ds-1")];

fn block<F: core::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn node(b: [u8; 16]) -> NodeId {
    NodeId::from_bytes(b).unwrap()
}

/// The binding `n` of `release` in namespace `ns`.
fn bound_in(n: u8, release: [u8; 32], ns: [u8; 16]) -> Bound {
    Bound {
        binding: [n; 16],
        generation: 1,
        release,
        settings: None,
        namespace: Some(ns),
        output: None,
        tenant: None,
        bucket: None,
        set_generation: 1,
    }
}

/// One put.admit through `r` on binding `b`, as the product binding route makes it (charged from the kernel's context).
fn put_admit(r: &Resolver, b: &Bound) -> Result<GateOutcome, ExtError> {
    r.bound(b)?.metadata_gate(
        &ctx(),
        HookId::from_name("put.admit").unwrap(),
        MetadataView {
            content_type: b"text/csv",
            user_metadata: DS,
        },
        DEADLINE,
    )
}

/// `plugin.invocations`' meter ordinal (SEAM-25 §3.4).
const INVOCATIONS: u32 = 0x0030;

/// The (namespace, `plugin.invocations` delta) of each sealed checkpoint.
fn invocations(sealed: &[SealedCheckpoint]) -> Vec<([u8; 16], u64)> {
    sealed
        .iter()
        .map(|s| {
            let Some(Body::Counter(c)) = decode(&s.parts[0]).unwrap().body else {
                panic!("not a counter checkpoint");
            };
            (
                *s.namespace.as_bytes(),
                c.series
                    .iter()
                    .filter(|d| d.meter_ordinal == INVOCATIONS)
                    .map(|d| d.delta)
                    .sum(),
            )
        })
        .collect()
}

/// This node's assigned producer over `md`, opened from the counter in `state` without its period task.
fn assigned_meters(md: &Mem, state: &std::path::Path) -> Arc<PluginMeters> {
    let (id, index) = block(assigned(md, &node(NODE))).expect("assigned");
    Arc::new(open(id, index, state).unwrap())
}

/// The producers the stored TelemetryAssignment records hold, as (node, kind, index, id).
fn stored(md: &Mem) -> Vec<(NodeId, u8, u16, ProducerId)> {
    md.rows
        .lock()
        .unwrap()
        .iter()
        .filter(|(k, _)| k.starts_with(&telemetry_assignment_prefix()))
        .flat_map(|(k, (_, v))| {
            let (_, body) = decode_telemetry_assignment(k, v).unwrap();
            body.producers
                .iter()
                .map(|p| p.parts().unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// An assignment store whose every read fails (the family cannot be read).
struct Unreadable;

impl nv_stx_cp_019_tikv_metadata::infra_assign::AssignmentStore for Unreadable {
    async fn read_write<T, F>(&self, _key: Vec<u8>, _decide: F) -> Result<T, MdError>
    where
        T: Send,
        F: FnOnce(Option<&[u8]>) -> Result<(Option<Vec<u8>>, T), MdError> + Send,
    {
        Err(NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build())
    }

    async fn scan(
        &self,
        _start: Vec<u8>,
        _end: Vec<u8>,
        _limit: u32,
    ) -> Result<ScanPairs, MdError> {
        Err(NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build())
    }

    async fn delete_if<F>(&self, _key: Vec<u8>, _decide: F) -> Result<(), MdError>
    where
        F: FnOnce(Option<&[u8]>) -> Result<bool, MdError> + Send,
    {
        Err(NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build())
    }
}

/// ALLOW + restart: the first start records this node's ExtensionHost producer and a charged product-route put.admit
/// is counted under it in the binding's namespace; a restart gets the same producer with the next epoch.
#[test]
fn s34_allow_an_assigned_product_node_counts_a_product_route_put_and_keeps_its_id_across_a_restart()
{
    let md = Arc::new(Mem::default());
    let state = scratch("pm-product-allow");
    let meters = assigned_meters(&md, &state);
    let p = meters.counters().producer();
    assert_eq!(
        (p.kind, p.index, p.epoch.boot_seq),
        (ProducerKind::ExtensionHost, 0, 1)
    );
    // the oracle: the stored record holds exactly this node's (ExtensionHost, 0) with that id
    assert_eq!(stored(&md), vec![(node(NODE), 6, 0, p.id)]);
    let root = scratch("pm-product-allow-tree");
    let release = Plugin::new(WORKER).install(&root);
    let (r, _) = resolver(&root, 2, Answer::Policy);
    let r = r.with_meters(Some(Arc::clone(&meters)));
    assert_eq!(
        put_admit(&r, &bound_in(1, release, NS_A)),
        Ok(GateOutcome::Continue)
    );
    assert_eq!(invocations(&meters.cut(false, true)), vec![(NS_A, 1)]);
    // a restart: the same id, the next epoch, nothing minted (the record is unchanged)
    let before = md.rows.lock().unwrap().clone();
    let again = block(product(&*md, &node(NODE), &state)).expect("a producer");
    let q = again.counters().producer();
    assert_eq!((q.id, q.epoch.boot_seq), (p.id, 2));
    assert_eq!(*md.rows.lock().unwrap(), before);
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&root);
}

/// DENY: an unreadable family is no producer, and no counter file is written; another node's ExtensionHost producer is
/// never this node's; an unmetered resolver serves and counts nothing (owner conditions (3), (5)(d), (6)).
#[test]
fn s34_deny_no_readable_assignment_or_another_nodes_is_never_this_nodes_producer() {
    let state = scratch("pm-product-deny");
    assert!(block(product(&Unreadable, &node(NODE), &state)).is_none());
    assert!(!state.join(BOOT_SEQ_FILE).exists(), "no epoch was taken");
    // another node's producer, already recorded, is never answered for this node
    let md = Arc::new(Mem::default());
    let other = ProducerId::from_bytes([0x0B; 16]).unwrap();
    block(
        nv_stx_cp_019_tikv_metadata::infra_assign::put_telemetry_assignment(
            &*md,
            &TelemetryAssignmentKey {
                site_rack: nv_stx_cp_019_tikv_metadata::own_producer::CLUSTER_SITE_RACK.to_vec(),
                shard: ShardId::from_bytes([0x5A; 16]).unwrap(),
            },
            vec![Producer::new(&node([0x0C; 16]), 6, 0, &other)],
            None,
        ),
    )
    .unwrap();
    let mine = block(product(&*md, &node(NODE), &state)).expect("its own producer");
    assert_ne!(mine.counters().producer().id, other);
    mine.drain();
    assert!(
        stored(&md).contains(&(node([0x0C; 16]), 6, 0, other)),
        "theirs unchanged"
    );
    // an unmetered resolver: served, nothing counted, no panic
    let root = scratch("pm-product-deny-tree");
    let release = Plugin::new(WORKER).install(&root);
    let (r, _) = resolver(&root, 2, Answer::Policy);
    let r = r.with_meters(None);
    assert_eq!(
        put_admit(&r, &bound_in(1, release, NS_A)),
        Ok(GateOutcome::Continue)
    );
    assert!(
        mine.cut(false, true).is_empty(),
        "the unmetered resolver counted nothing"
    );
    assert_eq!(r.stop_all(DEADLINE), 1, "its worker stops; nothing panics");
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&root);
}

/// Tenancy (ct_bil_32 style; owner condition (c)). DENY: a put.admit on namespace A's binding adds no series to B.
/// ALLOW: each namespace sees its own count. The namespace is the binding's verified scope's, never the caller's.
#[test]
fn s34_tenancy_a_put_on_namespace_a_never_counts_in_namespace_b() {
    let md = Arc::new(Mem::default());
    let state = scratch("pm-product-tenancy");
    let meters = assigned_meters(&md, &state);
    let root = scratch("pm-product-tenancy-tree");
    let release = Plugin::new(WORKER).install(&root);
    let (r, _) = resolver(&root, 2, Answer::Policy);
    let r = r.with_meters(Some(Arc::clone(&meters)));
    assert_eq!(
        put_admit(&r, &bound_in(1, release, NS_A)),
        Ok(GateOutcome::Continue)
    );
    assert_eq!(
        invocations(&meters.cut(false, true)),
        vec![(NS_A, 1)],
        "B has no series"
    );
    assert_eq!(
        put_admit(&r, &bound_in(2, release, NS_B)),
        Ok(GateOutcome::Continue)
    );
    assert_eq!(
        put_admit(&r, &bound_in(2, release, NS_B)),
        Ok(GateOutcome::Continue)
    );
    assert_eq!(
        invocations(&meters.cut(false, true)),
        vec![(NS_B, 2)],
        "A gained nothing"
    );
    assert!(meters.cut(false, true).is_empty());
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&root);
}

/// Owner condition (b): a call in flight when the resolver stops is joined before the final seal, so its count is in
/// the `final` checkpoint and none comes after it; after the stop no worker starts (`ProviderUnavailable`).
#[test]
fn s34_stop_joins_an_in_flight_call_before_the_final_seal() {
    let md = Arc::new(Mem::default());
    let state = scratch("pm-product-stop");
    let meters = assigned_meters(&md, &state);
    let root = scratch("pm-product-stop-tree");
    let release = Plugin::new(WORKER).install(&root);
    let (r, _) = resolver(&root, 2, Answer::Policy);
    let r = Arc::new(r.with_meters(Some(Arc::clone(&meters))));
    let b = bound_in(1, release, NS_A);
    // the in-flight request: it holds its bound worker, then makes its call after the stop has begun
    let held = r.bound(&b).unwrap();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let caller = std::thread::spawn(move || {
        wait.recv().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let out = held.metadata_gate(
            &ctx(),
            HookId::from_name("put.admit").unwrap(),
            MetadataView {
                content_type: b"text/csv",
                user_metadata: DS,
            },
            DEADLINE,
        );
        drop(held);
        out
    });
    go.send(()).unwrap();
    assert_eq!(r.stop_all(Duration::from_secs(5)), 1);
    assert_eq!(caller.join().unwrap(), Ok(GateOutcome::Continue));
    let sealed = meters.drain();
    assert!(sealed.iter().all(|s| s.r#final));
    assert_eq!(
        invocations(&sealed),
        vec![(NS_A, 1)],
        "counted before final"
    );
    // nothing starts after the stop
    assert_eq!(put_admit(&r, &b).err(), Some(ExtError::ProviderUnavailable));
    let _ = std::fs::remove_dir_all(&state);
    let _ = std::fs::remove_dir_all(&root);
}
