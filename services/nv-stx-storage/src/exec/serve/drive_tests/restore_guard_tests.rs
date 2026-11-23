//! S4.18 T4-3f-2a item 6 (nv-stx's Q-S05-1 ruling, conditions (a)-(c); CT-BAK-21): the product reclaimer holds an open
//! restore's record lease (RestoreRecord field 32) for each namespace pass, so the row-less copies a restore wrote
//! before promotion are never taken as orphans while its driver renews the lease. Three row-less records written under
//! the lease and never published stand for a restore's staged copies (their segment holds nothing else), on a real
//! CP-014 pool, swept by the product reclaimer with a zero delay over several passes; the restore rows sit in the
//! metadata double read through the real scope gate under the reclaimer's own maintenance scope.

use super::*;

use nv_stx_metadata::authority::{
    MetadataScope, Record, RecordKey, RestoreHeadKey, RestoreRecordKey,
};
use nv_stx_metadata::records::restore::{
    RestoreDependenciesBody, RestoreHead, RestoreRecord, RestoreRecordState, RestoreSelectorBody,
};
use nv_stx_object_io::pipeline::reclaim::RESTORE_LEASE_TTL;
use nv_stx_types::context::RequestContext;

use crate::exec::reclaim::{RESTORE_LEASE_READ_SKIPS, Reclaimer};

/// The record lease the PUT session writes the stand-in copies under (and the restore record names).
const LEASE: [u8; 16] = [0x43; 16];
const RD: [u8; 16] = [0xD6; 16];

/// What the namespace's restore rows hold.
#[derive(Clone, Copy, Debug)]
enum Head {
    /// No RestoreHead row at all.
    None,
    /// A RestoreHead naming the restore, its record in `state` with the lease (and a discard owed when terminal).
    Open(RestoreRecordState),
    /// A RestoreHead that names nothing (the discard drained and cleared it).
    Cleared,
    /// A RestoreHead row whose bytes do not decode (a read error).
    Unreadable,
}

/// How the restore's driver renewed its lease.
#[derive(Clone, Copy, Debug)]
enum Renew {
    Never,
    Now,
    /// Last renewed longer than the TTL ago.
    Lapsed,
}

fn record(state: RestoreRecordState) -> RestoreRecord {
    let terminal = matches!(
        state,
        RestoreRecordState::Failed | RestoreRecordState::Aborted
    );
    RestoreRecord {
        restore_id: RD.to_vec(),
        policy_id: vec![0xB1; 16],
        dest_id: vec![0xD1; 16],
        repository_id: vec![0xB2; 16],
        selector: Some(RestoreSelectorBody {
            kind: 2,
            requested_seq: 3,
        }),
        resolved_seq: 3,
        target_mode: 1,
        scope: 1,
        trust_anchor_spki: vec![0x30; 91],
        trust_anchor_sha256: vec![0xA5; 32],
        checkpoint_id: vec![0xC4; 16],
        manifest_digest: vec![0xD9; 32],
        base_seq: 3,
        plan_digest: vec![0x9D; 32],
        stage_generation: 1,
        state: state as i32,
        failure_code: if state == RestoreRecordState::Failed {
            "BAK_REPOSITORY_INTEGRITY".to_owned()
        } else {
            String::new()
        },
        dependencies: Some(RestoreDependenciesBody::default()),
        requested_by: vec![0x5A; 16],
        staged_batches: 1,
        staged_rows: 3,
        stage_chain: vec![0xC7; 32],
        last_batch_digest: vec![0xD7; 32],
        discard_pending: terminal,
        reserve_estimate: Some(0),
        record_lease: LEASE.to_vec(),
        // (S4.18 T4-3f-2b) a started restore names its driver
        driver_node: vec![0xA1; 16],
        ..Default::default()
    }
}

fn body<R: Record>(r: &R) -> Vec<u8> {
    let mut b = Vec::new();
    r.encode_body(&mut b).unwrap();
    b
}

/// Seeds `head` for `ctx`'s namespace into the double, under the keys the reclaimer's maintenance scope reads.
fn seed(md: &Mem, ctx: &RequestContext, head: Head) {
    let scope = MetadataScope::for_maintenance(
        ctx,
        nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(30)),
    );
    let n = ctx.scope().namespace;
    let head_key = RestoreHeadKey { namespace: n }.encode(&scope).unwrap();
    let record_key = RestoreRecordKey {
        restore: nv_stx_types::id::RestoreId::from_bytes(RD).unwrap(),
    }
    .encode(&scope)
    .unwrap();
    let mut rows = md.rows.lock().unwrap();
    match head {
        Head::None => {}
        Head::Open(state) => {
            rows.insert(
                head_key,
                (
                    1,
                    body(&RestoreHead {
                        open: Some(RD.to_vec()),
                    }),
                ),
            );
            rows.insert(record_key, (1, body(&record(state))));
        }
        Head::Cleared => {
            rows.insert(head_key, (2, body(&RestoreHead { open: None })));
        }
        Head::Unreadable => {
            rows.insert(head_key, (1, vec![0xFF, 0xFF, 0xFF]));
        }
    }
}

/// A real CP-014 pool holding namespace `ns`'s allocation `alloc` (`real_pool_on` for a namespace of the test's
/// choosing), and that allocation.
fn ns_pool(
    tag: &str,
    pool_id: DriveId,
    alloc: [u8; 16],
    ids: &Arc<SegIds>,
    ctx: &RequestContext,
) -> (Root, XfsStore, Allocation) {
    use nv_stx_cp_014_xfs_store::lane::allocation_dir;
    use nv_stx_format::desc::{
        AllocationDescriptorV1, AllocationState, encode_allocation_descriptor,
    };
    raise_nofile();
    let s = ctx.scope();
    let a = Allocation {
        tenant: *s.tenant.as_bytes(),
        namespace: *s.namespace.as_bytes(),
        id: alloc,
        generation: 1,
        gate: Arc::new(placement::WriteGate::new(Ok(()), std::time::Instant::now())),
    };
    let path = std::env::temp_dir().join(format!("nvstx-t43f2-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(path.join(allocation_dir(&alloc))).unwrap();
    let image = encode_allocation_descriptor(&AllocationDescriptorV1 {
        optional_features: 0,
        xfs_project_id: 0,
        allocation_id: alloc,
        pool_id,
        tenant_id: a.tenant,
        namespace_id: a.namespace,
        allocation_generation: 1,
        segment_generation_reserved_to: 1024,
        state: AllocationState::Active,
        granted_by_capability: CAP,
        descriptor_seq: 1,
        tlvs: Vec::new(),
    })
    .unwrap();
    std::fs::write(
        path.join(format!("{}/ALLOC.desc", allocation_dir(&alloc))),
        image,
    )
    .unwrap();
    std::fs::create_dir(path.join("t")).unwrap();
    let store = open_store_on(&path, pool_id, ids, 1 << 26, [8; 16]);
    (Root(path), store, a)
}

/// The drive set over the real CP-014 pools.
type Set = DriveSet<XfsStore>;

/// Three row-less records of `ctx`'s namespace written under [`LEASE`] (never published).
async fn rowless(
    set: &Set,
    pools: &[PoolData],
    ctx: &Arc<RequestContext>,
    id: u8,
) -> Vec<RecordId> {
    rowless_receipts(set, pools, ctx, id)
        .await
        .iter()
        .map(|r| r.record_id)
        .collect()
}

/// [`rowless`]'s durability receipts.
async fn rowless_receipts(
    set: &Set,
    pools: &[PoolData],
    ctx: &Arc<RequestContext>,
    id: u8,
) -> Vec<DurabilityReceipt> {
    let scopes = write_scopes(pools, ctx, CAP).unwrap();
    let home = scopes[0].1.clone();
    let body = vec![0x5Au8; 3 << 20];
    let req = put_req(body.len() as u64, b"t43f2");
    let limits = EngineLimits {
        record_size: 1 << 20,
        ..EngineLimits::DEFAULT
    };
    let mut s = PutSession::begin(
        ctx,
        set,
        home,
        &req,
        &limits,
        StagingLeaseId::from_bytes(LEASE).unwrap(),
    )
    .unwrap();
    let mut rids = Ids(id, 0);
    s.write(&body, &mut rids).await.unwrap();
    let ready = s.finish().unwrap();
    let receipts = ready.receipts().to_vec();
    assert_eq!(receipts.len(), 3, "harness: three records");
    receipts
}

/// Four passes of the product reclaimer over `pools`; the segments it unlinked.
async fn sweep(reclaim: &Reclaimer, md: &Mem, set: &Set, pools: &[PoolData]) -> usize {
    passes(reclaim, md, set, pools, 4).await
}

/// `n` passes of the product reclaimer over `pools`; the segments it unlinked.
async fn passes(reclaim: &Reclaimer, md: &Mem, set: &Set, pools: &[PoolData], n: usize) -> usize {
    let mut unlinked = 0;
    for _ in 0..n {
        let run = Box::pin(reclaim.run_once(md, set, |ctx, cap| {
            pools
                .iter()
                .filter_map(|p| {
                    Some((
                        super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                        super::super::store_scope(&p.allocations, ctx, cap, StoreOps::RECLAIM)?,
                    ))
                })
                .collect()
        }))
        .await;
        unlinked += run.unlinked_segments;
    }
    unlinked
}

/// The records still on `pool`.
async fn on_pool(set: &Set, pool: &PoolData, ctx: &RequestContext) -> Vec<RecordId> {
    set.scan_segments(&store_scope_only(pool, ctx))
        .await
        .unwrap()
        .iter()
        .flat_map(|g| g.records.iter().map(|r| r.record_id))
        .collect()
}

/// DENY: an open restore (Staging, Staged, Verified) whose driver renews its lease keeps every row-less copy.
/// ALLOW: once the discard drained (the head cleared, or the head still naming the restore but terminal with its
/// discard owed) or with no restore at all, the same copies are reclaimed. (a): a restore still staging whose driver
/// never renewed, or last renewed longer than the TTL ago, with no live stage lease, never pins: its copies go after the
/// grace like an abandoned PUT's. (T4-3f-2b, the XO's durability ruling) DENY: a completed restore (Verified) is held by
/// its state, with no driver at all; Failed and Aborted are never held, even just renewed. (Promoting is not stored
/// before T4-4: the codec refuses it, so its hold is [`ct_bak_21_t43f2b_held_by_state_is_verified_and_promoting_only`].)
#[cfg(feature = "data-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ct_bak_21_t43f2_open_restore_lease_keeps_rowless_copies_until_it_lapses_or_drains() {
    use RestoreRecordState::{Aborted, Failed, Staged, Staging, Verified};
    let cases = [
        ("staging", Head::Open(Staging), Renew::Now, true),
        ("staged", Head::Open(Staged), Renew::Now, true),
        ("verified", Head::Open(Verified), Renew::Now, true),
        ("cleared", Head::Cleared, Renew::Now, false),
        ("none", Head::None, Renew::Now, false),
        ("aborted", Head::Open(Aborted), Renew::Now, false),
        ("failed", Head::Open(Failed), Renew::Now, false),
        ("never", Head::Open(Staging), Renew::Never, false),
        ("lapsed", Head::Open(Staged), Renew::Lapsed, false),
        ("verified-lapsed", Head::Open(Verified), Renew::Lapsed, true),
        ("verified-never", Head::Open(Verified), Renew::Never, true),
    ];
    for (i, (tag, head, renew, kept)) in cases.into_iter().enumerate() {
        let ids = Arc::new(SegIds(AtomicU64::new(0)));
        let ctx = ctx();
        let (p0, a0) = ([0xB5; 16], [0xC5; 16]);
        let (_root, s0, a) = ns_pool(&format!("guard-{tag}"), p0, a0, &ids, &ctx);
        let pools = vec![PoolData {
            id: p0,
            allocations: vec![a],
            placement: None,
        }];
        let set = Arc::new(DriveSet::new(vec![s0], DriveConfig::GENERIC).unwrap());
        set.bind_allocation(a0, p0).unwrap();
        let records = rowless(&set, &pools, &ctx, 0xA0 + u8::try_from(i).unwrap()).await;
        let md = Mem::default();
        seed(&md, &ctx, head);
        let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
        reclaim.note(&ctx, CAP);
        let lease = StagingLeaseId::from_bytes(LEASE).unwrap();
        match renew {
            Renew::Never => {}
            Renew::Now => reclaim.live().renew_restore(lease),
            Renew::Lapsed => reclaim.live().renew_restore_at(
                lease,
                std::time::Instant::now()
                    .checked_sub(RESTORE_LEASE_TTL + Duration::from_secs(1))
                    .expect("harness: the monotonic clock is past the TTL"),
            ),
        }
        let unlinked = sweep(&reclaim, &md, &set, &pools).await;
        let on = on_pool(&set, &pools[0], &ctx).await;
        if kept {
            assert_eq!(unlinked, 0, "{tag}: DENY, nothing unlinked");
            assert!(
                records.iter().all(|r| on.contains(r)),
                "{tag}: DENY, every row-less copy of the open restore survives the delay"
            );
        } else {
            assert!(unlinked > 0, "{tag}: ALLOW, the copies are reclaimed");
            assert!(
                records.iter().any(|r| !on.contains(r)),
                "{tag}: ALLOW, row-less copies are unlinked"
            );
        }
        // the hold lasts the pass only: nothing stays held once the sweep ended
        assert!(
            !reclaim.live().is_live(lease),
            "{tag}: no hold outlives the pass"
        );
    }
}

/// (b) fail closed per scope: namespace A's RestoreHead does not decode, so A takes no orphan this pass (every copy
/// survives) and the skip is counted, while namespace B, swept by the same passes, reclaims its own row-less copies.
#[cfg(feature = "data-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ct_bak_21_t43f2_unreadable_restore_head_holds_that_namespace_only() {
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let ctx_a = ctx();
    let ctx_b = crate::exec::audit_sealer::run_tests::ctx_for(
        nv_stx_types::NamespaceScope {
            tenant: ctx_a.scope().tenant,
            namespace: nv_stx_types::id::NamespaceId::from_bytes([0x0B; 16]).unwrap(),
        },
        nv_stx_types::context::BucketEncryptionSummary {
            id: crate::exec::audit_sealer::run_tests::tid(0x0E),
            mode: nv_stx_types::context::EncryptionSummary::None,
            security_domain: crate::exec::audit_sealer::run_tests::tid(0x0F),
        },
    );
    let (pa, aa) = ([0xB6; 16], [0xC6; 16]);
    let (pb, ab) = ([0xB7; 16], [0xC7; 16]);
    let (_ra, sa, alloc_a) = ns_pool("failclosed-a", pa, aa, &ids, &ctx_a);
    let (_rb, sb, alloc_b) = ns_pool("failclosed-b", pb, ab, &ids, &ctx_b);
    let pools = vec![
        PoolData {
            id: pa,
            allocations: vec![alloc_a],
            placement: None,
        },
        PoolData {
            id: pb,
            allocations: vec![alloc_b],
            placement: None,
        },
    ];
    let set = Arc::new(DriveSet::new(vec![sa, sb], DriveConfig::GENERIC).unwrap());
    set.bind_allocation(aa, pa).unwrap();
    set.bind_allocation(ab, pb).unwrap();
    let records_a = rowless(&set, &pools[..1], &ctx_a, 0xE1).await;
    let records_b = rowless(&set, &pools[1..], &ctx_b, 0xE2).await;
    let md = Mem::default();
    seed(&md, &ctx_a, Head::Unreadable);
    seed(&md, &ctx_b, Head::None);
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    reclaim.note(&ctx_a, CAP);
    reclaim.note(&ctx_b, CAP);
    let before = RESTORE_LEASE_READ_SKIPS.load(Ordering::SeqCst);
    let unlinked = sweep(&reclaim, &md, &set, &pools).await;
    let on_a = on_pool(&set, &pools[0], &ctx_a).await;
    let on_b = on_pool(&set, &pools[1], &ctx_b).await;
    assert!(
        records_a.iter().all(|r| on_a.contains(r)),
        "DENY: namespace A (head unreadable) keeps every row-less copy"
    );
    assert!(
        RESTORE_LEASE_READ_SKIPS.load(Ordering::SeqCst) >= before + 4,
        "each of A's four passes is counted as skipped"
    );
    assert!(unlinked > 0, "ALLOW: the other namespace proceeds");
    assert!(
        records_b.iter().any(|r| !on_b.contains(r)),
        "ALLOW: namespace B's row-less copies are unlinked in the same passes"
    );
}

/// The SHA-256 of each copy's SEAM-04 record image, read back whole under `pool`'s READ scope (as `restore_write`).
async fn images(
    set: &Set,
    pool: &PoolData,
    ctx: &RequestContext,
    receipts: &[DurabilityReceipt],
) -> Vec<[u8; 32]> {
    let read = store_scope_only(pool, ctx);
    let mut out = Vec::new();
    for r in receipts {
        let mut buf = vec![0u8; usize::try_from(r.stored_length).unwrap()];
        let got = set
            .read_record(
                &read,
                ReadRequest {
                    record_id: r.record_id,
                    security_domain: r.security_domain,
                    locator: r.locator,
                    range: None,
                },
                &mut buf,
            )
            .await
            .unwrap();
        let image = nv_stx_format::record::record_image_v1(&got.header, got.payload).unwrap();
        out.push(crate::recovery_methods::sha256(&image));
    }
    out
}

/// One namespace on one real pool holding three row-less copies under [`LEASE`], its restore rows seeded as `head`.
async fn one_pool(
    tag: &str,
    id: u8,
    head: Head,
) -> (
    Root,
    Arc<Set>,
    Vec<PoolData>,
    Arc<RequestContext>,
    Mem,
    Vec<DurabilityReceipt>,
) {
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let ctx = ctx();
    let (p0, a0) = ([0xB8; 16], [0xC8; 16]);
    let (root, s0, a) = ns_pool(tag, p0, a0, &ids, &ctx);
    let pools = vec![PoolData {
        id: p0,
        allocations: vec![a],
        placement: None,
    }];
    let set = Arc::new(DriveSet::new(vec![s0], DriveConfig::GENERIC).unwrap());
    set.bind_allocation(a0, p0).unwrap();
    let receipts = rowless_receipts(&set, &pools, &ctx, id).await;
    let md = Mem::default();
    seed(&md, &ctx, head);
    (root, set, pools, ctx, md, receipts)
}

fn lapse(reclaim: &Reclaimer, lease: StagingLeaseId) {
    reclaim.live().renew_restore_at(
        lease,
        std::time::Instant::now()
            .checked_sub(RESTORE_LEASE_TTL + Duration::from_secs(1))
            .expect("harness: the monotonic clock is past the TTL"),
    );
}

/// (S4.18 T4-3f-2b; the XO's durability ruling, nv-stx's conditions C2 and C6) DENY: a Verified restore whose driver
/// last renewed its record lease longer than one TTL ago, with no stage lease and no driver at all, keeps every copy past
/// TTL + grace: none is unlinked and each reads back with its image's SHA-256 unchanged. ALLOW drain: once its abort
/// commits (Aborted, discard owed; the reservation's release in that same commit is CP-019's
/// `ct_bak_21_t43f2b_abort_of_a_verified_restore_releases_its_reservation_in_the_abort_commit`), the copies are
/// reclaimed one grace after the first pass that sees it.
#[cfg(feature = "data-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ct_bak_21_t43f2b_verified_restore_keeps_copies_past_ttl_and_grace_with_no_driver() {
    let grace = Duration::from_millis(300);
    let (_root, set, pools, ctx, md, receipts) = one_pool(
        "verified-held",
        0xF1,
        Head::Open(RestoreRecordState::Verified),
    )
    .await;
    let records: Vec<RecordId> = receipts.iter().map(|r| r.record_id).collect();
    let before = images(&set, &pools[0], &ctx, &receipts).await;
    let reclaim = Reclaimer::new(grace, crate::stamp::tests::ANY);
    reclaim.note(&ctx, CAP);
    let lease = StagingLeaseId::from_bytes(LEASE).unwrap();
    // the driver's last renewal is older than one TTL: it went away
    lapse(&reclaim, lease);
    let mut unlinked = sweep(&reclaim, &md, &set, &pools).await;
    std::thread::sleep(grace + Duration::from_millis(200));
    unlinked += sweep(&reclaim, &md, &set, &pools).await;
    assert_eq!(unlinked, 0, "DENY: nothing unlinked past TTL + grace");
    let on = on_pool(&set, &pools[0], &ctx).await;
    assert!(
        records.iter().all(|r| on.contains(r)),
        "DENY: every copy of the Verified restore survives"
    );
    assert_eq!(
        images(&set, &pools[0], &ctx, &receipts).await,
        before,
        "DENY: each copy reads back SHA-equal"
    );
    assert!(
        reclaim.live().restore_alive(lease),
        "the pass renewed the lease by state"
    );
    // ALLOW drain: the abort committed
    seed(&md, &ctx, Head::Open(RestoreRecordState::Aborted));
    let mut freed = passes(&reclaim, &md, &set, &pools, 1).await;
    std::thread::sleep(grace + Duration::from_millis(200));
    freed += sweep(&reclaim, &md, &set, &pools).await;
    assert!(
        freed > 0,
        "ALLOW: the aborted restore's copies are reclaimed"
    );
    let on = on_pool(&set, &pools[0], &ctx).await;
    assert!(
        records.iter().all(|r| !on.contains(r)),
        "ALLOW: every copy of the aborted restore is unlinked"
    );
}

/// (S4.18 T4-3f-2b; nv-stx's conditions C5 and C6) A Staged restore with no live stage lease (its driver is gone):
/// - DENY: while its driver's last renewal is within the TTL it is held, longer than the grace, and accumulates no
///   sighting meanwhile;
/// - PRESERVE: at the first pass that sees its lease lapsed its copies stay (the grace starts there, not at the first
///   sighting while held);
/// - ALLOW: one grace after that pass they are reclaimed.
#[cfg(feature = "data-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ct_bak_21_t43f2b_staged_restore_without_a_stage_lease_goes_only_after_lapse_and_grace() {
    let grace = Duration::from_millis(1500);
    let (_root, set, pools, ctx, md, receipts) =
        one_pool("staged-lapse", 0xF2, Head::Open(RestoreRecordState::Staged)).await;
    let records: Vec<RecordId> = receipts.iter().map(|r| r.record_id).collect();
    let reclaim = Reclaimer::new(grace, crate::stamp::tests::ANY).with_stages(Arc::new(
        crate::recovery_methods::stage::OpenStages::default(),
    ));
    reclaim.note(&ctx, CAP);
    let lease = StagingLeaseId::from_bytes(LEASE).unwrap();
    reclaim.live().renew_restore(lease);
    let mut unlinked = passes(&reclaim, &md, &set, &pools, 1).await;
    std::thread::sleep(grace + Duration::from_millis(200));
    unlinked += passes(&reclaim, &md, &set, &pools, 1).await;
    assert_eq!(unlinked, 0, "DENY: held for longer than the grace");
    // the lease lapses (no stage lease renews it)
    lapse(&reclaim, lease);
    assert_eq!(
        passes(&reclaim, &md, &set, &pools, 1).await,
        0,
        "PRESERVE: the first pass after the lapse takes nothing"
    );
    let on = on_pool(&set, &pools[0], &ctx).await;
    assert!(
        records.iter().all(|r| on.contains(r)),
        "PRESERVE: every copy survives the lapse's first pass"
    );
    std::thread::sleep(grace + Duration::from_millis(200));
    assert!(
        passes(&reclaim, &md, &set, &pools, 1).await > 0,
        "ALLOW: one grace after the lapse the copies are reclaimed"
    );
    let on = on_pool(&set, &pools[0], &ctx).await;
    assert!(
        records.iter().all(|r| !on.contains(r)),
        "ALLOW: every copy is unlinked"
    );
}

/// (S4.18 T4-3f-2b) A Staging restore whose `StageRestore` dispatch runs here (its stage lease live) is renewed by the
/// pass itself, so its copies are kept even when the driver's own last renewal is older than the TTL (DENY). Once the
/// dispatch ended (the stage lease is no longer live) nothing renews it, and its copies go (ALLOW, zero grace).
#[cfg(feature = "data-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ct_bak_21_t43f2b_a_live_stage_lease_renews_a_staging_restore() {
    use crate::recovery_methods::stage::{OpenStages, StageRequester};
    use nv_stx_types::generation::CredentialGeneration;
    use nv_stx_types::id::{ClusterId, CredentialId, PrincipalId, RestoreId};
    use nv_stx_types::principal::{
        AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
    };
    let (_root, set, pools, ctx, md, receipts) =
        one_pool("stage-live", 0xF3, Head::Open(RestoreRecordState::Staging)).await;
    let records: Vec<RecordId> = receipts.iter().map(|r| r.record_id).collect();
    let stages = Arc::new(OpenStages::default());
    let (restore, generation) = (
        RestoreId::from_bytes(RD).unwrap(),
        core::num::NonZeroU64::new(1).unwrap(),
    );
    let requester = StageRequester {
        principal: PrincipalContext {
            principal: PrincipalId::from_bytes([0x5A; 16]).unwrap(),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(ctx.scope().tenant),
            credential: CredentialRef {
                id: CredentialId::from_bytes([0x6C; 16]).unwrap(),
                generation: CredentialGeneration::new(3).unwrap(),
            },
            authority: AuthorityScope::Cluster(ClusterId::from_bytes([0xC1; 16]).unwrap()),
        },
        state_generation: 1,
        resumed: None,
    };
    assert!(stages.kernel_started(*ctx.scope(), restore, generation, requester));
    stages.set_live(&restore, generation, true);
    let reclaim =
        Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY).with_stages(Arc::clone(&stages));
    reclaim.note(&ctx, CAP);
    let lease = StagingLeaseId::from_bytes(LEASE).unwrap();
    lapse(&reclaim, lease);
    assert_eq!(
        sweep(&reclaim, &md, &set, &pools).await,
        0,
        "DENY: nothing unlinked"
    );
    let on = on_pool(&set, &pools[0], &ctx).await;
    assert!(
        records.iter().all(|r| on.contains(r)),
        "DENY: the driven restore keeps every copy"
    );
    assert!(reclaim.live().restore_alive(lease), "the pass renewed it");
    // the dispatch ended: nothing renews it any more
    stages.set_live(&restore, generation, false);
    lapse(&reclaim, lease);
    assert!(
        sweep(&reclaim, &md, &set, &pools).await > 0,
        "ALLOW: the copies go"
    );
    let on = on_pool(&set, &pools[0], &ctx).await;
    assert!(
        records.iter().all(|r| !on.contains(r)),
        "ALLOW: every copy is unlinked"
    );
}

/// (S4.18 T4-3f-2b) The states held without a driver: Verified and Promoting (T4-4 stores Promoting; v1's codec refuses
/// it today, so the store-backed tests cannot seed it) and no other.
#[test]
fn ct_bak_21_t43f2b_held_by_state_is_verified_and_promoting_only() {
    use crate::exec::reclaim::OpenRestore;
    use RestoreRecordState::{
        Aborted, Failed, Planned, Planning, Promoting, Staged, Staging, Validated, Verified,
    };
    for (state, held) in [
        (Verified, true),
        (Promoting, true),
        (Staging, false),
        (Staged, false),
        (Failed, false),
        (Aborted, false),
        (Planning, false),
        (Planned, false),
        (Validated, false),
    ] {
        let open = OpenRestore {
            restore: nv_stx_types::id::RestoreId::from_bytes(RD).unwrap(),
            state,
            generation: 1,
            lease: StagingLeaseId::from_bytes(LEASE).unwrap(),
        };
        assert_eq!(open.held_by_state(), held, "{state:?}");
    }
}
