//! S4.23 slice 1c: the product port over the binding resolver, its real release-tree reader and the resolver's test
//! slots (the in-process worker is the only stand-in, `crate::exec::resolver::tests`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11

use super::*;
use crate::exec::resolver::tests::{Answer, bound, resolver};
use crate::releases::tests::{Plugin, WORKER, scratch};
use nv_stx_types::id::BucketId;

const EV_NS: [u8; 16] = [0x5E; 16];

fn event(binding: Option<Bound>, md: &[(&[u8], &[u8])]) -> CommittedEvent {
    CommittedEvent {
        operation_id: u128::from_be_bytes([0x21; 16]),
        bucket: b"b1".to_vec(),
        key: b"k1".to_vec(),
        size: 3,
        content_type: b"text/csv".to_vec(),
        user_metadata: md.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect(),
        generation: [0x31; 16],
        bucket_id: BucketId::from_bytes([0x33; 16]).unwrap(),
        binding: binding.map(Arc::new),
        namespace: EV_NS,
        invoker: None,
    }
}

const DS: &[(&[u8], &[u8])] = &[(b"dataset-id", b"ds-1")];

/// ALLOW: the event is delivered to the worker of its own binding: the release that
/// binding pins, launched once with the binding's key (generation, release, and the event's namespace) and settings;
/// the worker's answer decides (an ack is delivered, its denial is refused for good).
#[test]
fn s423_an_event_is_delivered_to_the_worker_of_its_own_binding() {
    let root = scratch("rdeliver-allow");
    let release = Plugin::new(WORKER).install(&root);
    let (r, launches) = resolver(&root, 2, Answer::Policy);
    let port = ResolverDeliver::new(Arc::new(r)).unwrap();
    let b = bound(1, 4, release, Some(br#"{"mode":"enforce"}"#));

    let ev = event(Some(b.clone()), DS);
    assert_eq!(port.package_of(&ev), Some(release));
    assert!(port.resolves() && port.takes_job());
    assert_eq!(port.deliver(&ev), (Delivery::Delivered, super::super::ACK));
    // the worker's own denial is a refusal for good (dead-lettered, the PUT stands)
    let (d, _) = port.deliver(&event(Some(b), &[]));
    assert_eq!(d, Delivery::Refused);

    let l = launches.lock().unwrap();
    assert_eq!(l.len(), 1, "one worker per binding key, launched once");
    let (_, key, settings) = &l[0];
    assert_eq!(key.binding, [1; 16]);
    assert_eq!(key.generation, 4);
    assert_eq!(key.digest, release);
    // keyed to the namespace whose outbox the event came from, never the read scope's default
    assert_eq!(key.namespace, Some(EV_NS));
    assert_eq!(settings.as_slice(), br#"{"mode":"enforce"}"#);
}

/// DENY: an event without its binding, or whose binding pins a release not on this node, is never delivered to any
/// worker: nothing is launched and the event is held for a later delivery (the PUT stands, INV-EXT-39).
#[test]
fn s423_an_event_without_its_binding_or_release_reaches_no_worker() {
    let root = scratch("rdeliver-deny");
    let release = Plugin::new(WORKER).install(&root);
    let (r, launches) = resolver(&root, 2, Answer::Policy);
    let port = ResolverDeliver::new(Arc::new(r)).unwrap();

    let ev = event(None, DS);
    assert_eq!(port.package_of(&ev), None);
    assert_eq!(port.deliver(&ev).0, Delivery::Retry);

    let mut missing = release;
    missing[0] ^= 0xFF;
    let (d, _) = port.deliver(&event(Some(bound(2, 1, missing, None)), DS));
    assert_eq!(d, Delivery::Retry);

    assert!(
        launches.lock().unwrap().is_empty(),
        "nothing was launched for an unbound or missing release"
    );
}
