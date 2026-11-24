//! q193 (b): the DELETE grouper's lead, its eligibility and its key, over the sealer's in-memory metadata double (its
//! default `commit_many` groups nothing, so every group there ends per key: the fallback the object-io tests prove
//! member by member). The group transaction's own behaviour is object-io's (`delete_group_tests.rs`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::Ordering;

use super::delete_group::DeleteGrouper;
use crate::exec::audit_sealer::run_tests::{Mem, block_on, ctx, tid};
use nv_stx_errors::NvStxError;
use nv_stx_object_io::pipeline::delete::{
    DeleteRequest, OrderStamp, WithdrawalIds, delete_current_ordered,
};
use nv_stx_types::context::RequestContext;
use nv_stx_types::name::ObjectKey;

/// The bucket of the double's context (`run_tests::bucket()`).
const BUCKET: u8 = 0x14;

/// A DELETE of `key` in `bucket` (the context's: [`BUCKET`]), commit `0x60 + n`, under this thread's versioning provider.
fn req<'a>(ctx: &'a RequestContext, key: &'a ObjectKey, n: u8, bucket: u8) -> DeleteRequest<'a> {
    DeleteRequest {
        ctx,
        bucket: tid(bucket),
        key,
        generation: tid(0x40 + n),
        commit_id: tid(0x60 + n),
        handoff_event_id: tid(0x80 + n),
        removed_event_id: None,
        now_ns: 0,
        withdraw: &[],
        withdraw_ids: &[],
        withdraw_chunks: &[],
        // as the DELETE arm passes it
        versioning: crate::exec::versioning::object_policy(),
        marker_generation: None,
        bypass_governance: false,
        metered: false,
        metering_event_id: None,
    }
}

fn key(s: &str) -> ObjectKey {
    ObjectKey::from_wire_bytes(s.as_bytes()).unwrap()
}

/// (6) Off by default: the grouper takes no DELETE: a queued DELETE of the same bucket stays queued and undecided, and
/// the DELETE answers exactly what the per-key path answers on the same store.
#[test]
fn q193_off_by_default_no_delete_groups_and_the_answer_is_the_per_key_one() {
    let g = DeleteGrouper::default();
    assert!(!g.is_on(), "off by default");
    let mem = Mem::default();
    let ctx = ctx();
    let (a, b) = (key("a"), key("b"));
    let waiting = g
        .queue_for_test(&req(&ctx, &b, 2, BUCKET), OrderStamp::None)
        .unwrap();
    let got = block_on(g.delete(&mem, &req(&ctx, &a, 1, BUCKET), OrderStamp::None));
    let want = block_on(delete_current_ordered(
        &mem,
        &req(&ctx, &a, 1, BUCKET),
        OrderStamp::None,
    ));
    assert_eq!(
        got.as_ref().map_err(NvStxError::code),
        want.as_ref().map_err(NvStxError::code)
    );
    assert_eq!(g.decided(waiting), None, "nothing grouped while off");
    assert_eq!(g.queued(), 1);
}

/// On: a DELETE that finds no lead of its bucket leads at once, and its group takes every queued DELETE that may share
/// its transaction (ALLOW: the same bucket, another key) and none that may not (DENY: another bucket; the same key).
/// Every member the group gives back answers the per-key path's answer.
#[test]
fn q193_on_a_lead_takes_its_buckets_compatible_deletes_only() {
    let g = DeleteGrouper::default();
    g.set_on(true);
    let mem = Mem::default();
    let ctx = ctx();
    let (a, b, c) = (key("a"), key("b"), key("c"));
    let same_bucket = g
        .queue_for_test(&req(&ctx, &b, 2, BUCKET), OrderStamp::None)
        .unwrap();
    let other_bucket = g
        .queue_for_test(&req(&ctx, &c, 3, BUCKET + 1), OrderStamp::None)
        .unwrap();
    let same_key = g
        .queue_for_test(&req(&ctx, &a, 4, BUCKET), OrderStamp::None)
        .unwrap();
    let got = block_on(g.delete(&mem, &req(&ctx, &a, 1, BUCKET), OrderStamp::None));
    let want = block_on(delete_current_ordered(
        &mem,
        &req(&ctx, &a, 1, BUCKET),
        OrderStamp::None,
    ));
    assert_eq!(
        got.as_ref().map_err(NvStxError::code),
        want.as_ref().map_err(NvStxError::code)
    );
    assert!(
        g.decided(same_bucket).is_some(),
        "taken into the lead's group"
    );
    assert_eq!(
        g.decided(other_bucket),
        None,
        "another bucket never shares a group"
    );
    assert_eq!(
        g.decided(same_key),
        None,
        "the same key never shares a group"
    );
    assert_eq!(g.queued(), 2);
    assert_eq!(
        g.groups.load(Ordering::Relaxed),
        0,
        "the double commits no group"
    );
}

/// A DELETE that withdraws given-up PUTs, or whose order stamp decision differs, never groups: its own per-key path.
#[test]
fn q193_a_withdrawing_delete_never_groups() {
    let ctx = ctx();
    let k = key("w");
    let w = [(tid(0x11), tid(0x12))];
    let ids = [WithdrawalIds {
        audit_event_id: tid(0x13),
        outbox_event_id: tid(0x14),
        wake: None,
    }];
    let withdrawing = DeleteRequest {
        withdraw: &w,
        withdraw_ids: &ids,
        ..req(&ctx, &k, 1, BUCKET)
    };
    let g = DeleteGrouper::default();
    g.set_on(true);
    assert_eq!(g.queue_for_test(&withdrawing, OrderStamp::None), None);
    let other = key("x");
    let a = g
        .queue_for_test(&req(&ctx, &k, 1, BUCKET), OrderStamp::None)
        .unwrap();
    let b = g
        .queue_for_test(
            &req(&ctx, &other, 2, BUCKET),
            OrderStamp::Closed { mark_window_ms: 5 },
        )
        .unwrap();
    assert_eq!(
        g.take_for_test(a),
        vec![a],
        "another stamp decision never shares a group"
    );
    assert_eq!(g.queued(), 1, "{b} stays queued");
}

/// Concurrent DELETEs of one bucket on many threads, the key on: every one is answered (no lead is lost, no thread
/// waits for ever), each with the per-key path's answer, and none is left queued.
#[test]
fn q193_concurrent_deletes_are_each_answered_once() {
    let g = std::sync::Arc::new(DeleteGrouper::default());
    g.set_on(true);
    let mem = std::sync::Arc::new(Mem::default());
    let ctx = ctx();
    assert_eq!(
        tid::<nv_stx_types::id::BucketKind>(BUCKET),
        crate::exec::audit_sealer::run_tests::bucket()
    );
    let want = block_on(delete_current_ordered(
        &*mem,
        &req(&ctx, &key("k0"), 0, BUCKET),
        OrderStamp::None,
    ))
    .map(|_| ())
    .map_err(|e| e.code());
    let answers: Vec<_> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..12u8)
            .map(|n| {
                let (g, mem, ctx) = (&g, &mem, &ctx);
                s.spawn(move || {
                    let k = key(&format!("k{n}"));
                    block_on(g.delete(&**mem, &req(ctx, &k, n, BUCKET), OrderStamp::None))
                        .map(|_| ())
                        .map_err(|e| e.code())
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for a in answers {
        assert_eq!(a, want);
    }
    assert_eq!(g.queued(), 0);
}
