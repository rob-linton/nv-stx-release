//! S4.32 S4e-3 (SEAM-04 owner ruling OD-PF-14 (b), 21 November 2026): "A node that holds or reads an EC member loads
//! the decoder whatever the current write layout is, so degraded reads and repair of existing stripes keep working
//! after a switch back to copies."
//!
//! A node's coder here is the one both starts compute (`serve.rs`: `ec::at_start` for the write setup and
//! `ec::read_coder_at_start` for the read/repair-only decoder) and `ExecHost`'s spawn hands the GET engine and the
//! reclaimer (`ec::decoder`). The stripes are 4+2 over six real CP-014 pools, written as a node with `ec_layout = "4+2"`
//! wrote them; the node then runs without `ec_layout`.

use nv_stx_object_io::pipeline::ec::ParityCoder;
use nv_stx_object_io::pipeline::repair::RepairQueue;

use super::*;
use crate::exec::reclaim::Reclaimer;

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut d = [0u8; 32];
    d.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref());
    d
}

/// A node's start with `ec_layout` `layout` and `[ec_provider]` `provider`: its write setup and the decoder its GET
/// engine and reclaimer take, each computed as the product computes it.
fn node(
    layout: Option<crate::ec::EcLayout>,
    provider: Option<&crate::ec::EcProviderConfig>,
) -> (Option<crate::ec::EcSetup>, Option<Arc<dyn ParityCoder>>) {
    let write = crate::ec::at_start(layout, provider).expect("the write setup");
    let read = crate::ec::read_coder_at_start(layout, provider).expect("the read decoder");
    let decoder = crate::ec::decoder(write.as_ref(), read.as_ref());
    (write, decoder)
}

/// A copy of `md`'s rows (a GET engine owns its source).
fn copy(md: &Mem) -> Mem {
    let m = Mem::default();
    *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
    m
}

/// The kernel's READ and RECLAIM scopes of every pool of `bed`, as the reclaimer's pass takes them.
fn scopes(
    bed: &Bed,
) -> impl Fn(&nv_stx_types::context::RequestContext, [u8; 16]) -> Vec<(StoreScope, StoreScope)> + '_
{
    |ctx, cap| {
        bed.pools
            .iter()
            .filter_map(|p| {
                Some((
                    crate::exec::serve::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                    crate::exec::serve::reclaim_scope(&p.allocations, ctx, cap)?,
                ))
            })
            .collect()
    }
}

/// The whole object, read with the pools `lost` not open on this node.
async fn whole(
    engine: &GetEngine<Snaps>,
    req: &PutRequest,
    bed: &Bed,
    lost: &[usize],
) -> (Vec<u8>, Option<GetError>) {
    read(engine, req, None, scopes_without(&bed.pools, lost)).await
}

/// ALLOW. A stripe written with `ec_layout = "4+2"` and CP-012's library (loaded through the provider C ABI); the node
/// then starts with `[ec_provider]` and no `ec_layout`. It builds no write setup (its PUTs are copies), and its GET
/// engine and reclaimer take the decoder:
/// - a degraded GET (data member 0 lost; member 3; members 0 and 5) returns the PUT's bytes, sha256-equal, and ranges
///   read back exact;
/// - a lost data member no GET reads (member 1, corrupt on disk) is found by the reclaimer's scrub and repaired, after
///   which the object reads back exact with members 0 and 4 lost (which needs the repaired member);
/// - nothing on this node is reported uncoded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s432_s4e3_allow_a_node_switched_back_to_copies_still_decodes_and_repairs_its_stripes() {
    let provider = crate::ec::cabi::tests::cp012_provider();
    let bed = bed("s4e3-allow");
    let body = body();
    let want = sha256(&body);
    // the stripe, as the node wrote it under ec_layout = "4+2"
    let (was, _) = node(Some(crate::ec::EcLayout { k: 4, m: 2 }), Some(&provider));
    let was = was.expect("the EC write setup");
    let (md, req) = put_with(&bed, b"s4e3-allow", &body, Some(Arc::clone(&was.coder))).await;
    assert_eq!(md.rows_of::<StripeDescriptorBody>().len(), 1, "one stripe");

    // the node switched back to copies: no ec_layout, [ec_provider] kept
    let (write, decoder) = node(None, Some(&provider));
    assert!(write.is_none(), "no write setup: PUTs are copies");
    let decoder = decoder.expect("the decoder is loaded without ec_layout");
    assert_eq!(
        decoder.scheme(),
        (
            nv_stx_format::stripe::CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
            nv_stx_format::stripe::CODING_MATRIX_VERSION_1
        )
    );
    let engine = engine_with(&bed, copy(&md), Arc::clone(&decoder));
    for lost in [&[0][..], &[3], &[0, 5]] {
        let (got, e) = whole(&engine, &req, &bed, lost).await;
        assert!(e.is_none(), "lost {lost:?}: {e:?}");
        assert_eq!(sha256(&got), want, "lost {lost:?}: not the PUT's bytes");
    }
    reads_exact(&engine, &req, &body, &bed.pools, &[0]).await;
    assert_eq!(engine.uncoded_stripe_records(), 0);

    // repair of the existing stripe, with the same decoder
    let queue = Arc::new(RepairQueue::new());
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    assert!(reclaim.set_parity_coder(Arc::clone(&decoder)));
    reclaim.note(&ctx(), CAP);
    corrupt(&bed.roots[1]);
    let first = Box::pin(reclaim.run_once(&md, &*bed.set, scopes(&bed))).await;
    assert_eq!(
        first.scrub_bad, 1,
        "the scrub found data member 1: {first:?}"
    );
    assert_eq!(queue.len(), 1, "and queued it");
    let second = Box::pin(reclaim.run_once(&md, &*bed.set, scopes(&bed))).await;
    assert_eq!(second.repaired_members, 1, "{second:?}");
    assert!(!reclaim.uncoded_stripes_seen());
    let engine = engine_with(&bed, copy(&md), decoder);
    let (got, e) = whole(&engine, &req, &bed, &[0, 4]).await;
    assert!(e.is_none(), "after the repair, [0, 4] lost: {e:?}");
    assert_eq!(sha256(&got), want, "after the repair: not the PUT's bytes");
}

/// DENY. A node with no `[ec_provider]` (and no `ec_layout`) loads no decoder.
/// - Holding a stripe, it reads a healthy object back exact as a plain read (today's behaviour), and a GET with data
///   member 0 lost releases no byte and fails, never rebuilt and never wrong bytes; the engine reports the uncoded
///   records (ERROR once). The reclaimer's pass over the stripe with member 1 corrupt finds and queues nothing and
///   reports the stripes it cannot repair (ERROR once).
/// - PRESERVE, a node with no EC member: a plain PUT (copies) reads back exact, and neither the engine nor the
///   reclaimer reports anything uncoded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s432_s4e3_deny_no_ec_provider_loads_no_decoder_and_a_lost_member_is_refused_loudly() {
    let (write, decoder) = node(None, None);
    assert!(
        write.is_none() && decoder.is_none(),
        "no decoder without [ec_provider]"
    );

    let plain = bed("s4e3-plain");
    let bed = bed("s4e3-deny");
    let body = body();
    let (md, req) = put(&bed, b"s4e3-deny", &body, true).await;
    let engine = engine_uncoded(&bed, Snaps(copy(&md), None));
    let (got, e) = whole(&engine, &req, &bed, &[]).await;
    assert!(e.is_none() && got == body, "healthy: {e:?}");
    assert!(engine.uncoded_stripe_records() > 0, "reported uncoded");
    let (got, e) = whole(&engine, &req, &bed, &[0]).await;
    assert!(got.is_empty(), "{} bytes released", got.len());
    assert!(e.is_some(), "a lost member without a decoder fails");

    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    reclaim.note(&ctx(), CAP);
    corrupt(&bed.roots[1]);
    let run = Box::pin(reclaim.run_once(&md, &*bed.set, scopes(&bed))).await;
    assert_eq!(
        run.scrub_bad, 0,
        "nothing scrubbed without a decoder: {run:?}"
    );
    assert_eq!(run.repaired_members, 0, "{run:?}");
    assert!(reclaim.uncoded_stripes_seen(), "reported uncoded");

    // PRESERVE: no EC member, nothing uncoded
    let (md, req) = put(&plain, b"s4e3-plain", &body, false).await;
    assert!(md.rows_of::<StripeDescriptorBody>().is_empty(), "copies");
    let engine = engine_uncoded(&plain, Snaps(copy(&md), None));
    let (got, e) = whole(&engine, &req, &plain, &[]).await;
    assert!(e.is_none() && got == body, "plain: {e:?}");
    assert_eq!(engine.uncoded_stripe_records(), 0);
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    reclaim.note(&ctx(), CAP);
    let run = Box::pin(reclaim.run_once(&md, &*plain.set, scopes(&plain))).await;
    assert_eq!(run.scrub_bad, 0, "{run:?}");
    assert!(
        !reclaim.uncoded_stripes_seen(),
        "no stripe, nothing reported"
    );
}
