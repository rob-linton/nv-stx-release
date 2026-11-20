//! q87 MP2b: [`super::complete_sync::complete_early`] over fake ports (a fake plan and a fake carrier store).

use std::cell::RefCell;

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::Representation;
use nv_stx_errors::{NvStxError, err, io};
use nv_stx_format::desc::{FlushProfile, Qualification};
use nv_stx_format::locator::RecordLocatorV1;
use nv_stx_format::object_meta::ObjectMetaV1;
use nv_stx_object_io::pipeline::multipart::{
    CompletePlan, CompleteRequest, ListedPart, page_sha256,
};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{InternalGenerationId, RecordId, UploadId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::repr::ReprTag;

use super::complete_sync::{
    COMPLETE_TWO_SYNC, CompletePorts, EarlyComplete, EarlyIds, complete_early, upload_of,
};
use crate::exec::audit_sealer::run_tests::{bucket, ctx, tid};

const PAGE: &[u8] = b"an ASSEMBLY root page, as plan_complete pins it";

/// What the fake store answers for the carrier.
#[derive(Clone, Copy)]
enum Store {
    Durable,
    /// A receipt naming another record.
    Foreign,
    Fails(nv_stx_errors::ErrorCode),
}

/// The fake plan's answer.
type PlanFn = Box<dyn Fn() -> Result<CompletePlan, NvStxError>>;
/// One carrier written: its record, payload and OBJECT_META.
type Written = (RecordId, Vec<u8>, Vec<u8>);

struct Fake {
    plan: PlanFn,
    store: Store,
    writes: RefCell<Vec<Written>>,
}

impl Fake {
    fn new(plan: impl Fn() -> Result<CompletePlan, NvStxError> + 'static, store: Store) -> Self {
        Self {
            plan: Box::new(plan),
            store,
            writes: RefCell::new(Vec::new()),
        }
    }
}

fn receipt(record_id: RecordId, len: u64) -> DurabilityReceipt {
    let tag = |code| ReprTag { code, version: 1 };
    DurabilityReceipt {
        receipt_version: 1,
        record_id,
        tenant: tid(0x01),
        namespace: tid(0x02),
        security_domain: tid(0x0F),
        node: tid(0x05),
        locator: RecordLocatorV1 {
            span_len: 8192,
            offset: 8192,
            segment_generation: 1,
            pool_id: [0x31; 16],
            allocation_id: [0x32; 16],
            segment_id: [0x33; 16],
            prefix_crc: 7,
        },
        allocation_generation: 1,
        logical_length: len,
        stored_length: len,
        prefix_crc32c: 7,
        payload_crc32c: 2,
        representation: Representation {
            representation_version: 1,
            chunking: tag(0x0301),
            checksum_code: 1,
            compression: tag(0x0101),
            encryption: tag(0x0201),
        },
        flush_profile: FlushProfile::XfsBufferedFdatasync,
        qualification: Qualification::DevelopmentOnly,
        sync_seq: 0,
        writer_epoch: 1,
        staging_lease_id: tid(0x70),
        provider_digest: ArtifactDigest::from_cbe([0x42; 32]),
        scope_capability: tid(0x71),
    }
}

impl CompletePorts for Fake {
    fn plan(&self, _req: &CompleteRequest<'_>) -> Result<CompletePlan, NvStxError> {
        (self.plan)()
    }

    fn write_carrier(
        &self,
        record_id: RecordId,
        page: &[u8],
        meta: Vec<u8>,
    ) -> Result<DurabilityReceipt, NvStxError> {
        self.writes
            .borrow_mut()
            .push((record_id, page.to_vec(), meta));
        let len = u64::try_from(page.len()).unwrap();
        match self.store {
            Store::Durable => Ok(receipt(record_id, len)),
            Store::Foreign => Ok(receipt(tid(0x6F), len)),
            Store::Fails(code) => Err(NvStxError::builder(code).build()),
        }
    }
}

fn ids() -> EarlyIds {
    EarlyIds {
        record_id: tid(0x61),
        audit_event_id: tid(0x62),
        outbox_event_id: tid(0x63),
    }
}

fn upload() -> UploadId {
    tid(0x55)
}

/// Runs `complete_early` for a two-part list of `upload()` on `bucket()`, key `k`.
fn run(fake: &Fake) -> EarlyComplete {
    run_pinned(fake, None)
}

/// [`run`] for a Complete carrying `expected_head` (S4.7 folder ACL slice B).
fn run_pinned(
    fake: &Fake,
    expected_head: Option<nv_stx_object_io::pipeline::engine::ExpectedHead>,
) -> EarlyComplete {
    let ctx = ctx();
    let key = ObjectKey::from_wire_bytes(b"k").unwrap();
    let parts = [
        ListedPart {
            part_number: 1,
            etag: b"\"e1\"",
            checksum_alg: 0,
            checksum: &[],
        },
        ListedPart {
            part_number: 2,
            etag: b"\"e2\"",
            checksum_alg: 0,
            checksum: &[],
        },
    ];
    let req = CompleteRequest {
        expected_head,
        if_none_match_any: false,
        versioning: None,
        retention_time: None,
        ctx: &ctx,
        bucket: bucket(),
        key: &key,
        upload_id: upload(),
        generation: tid(0xD1),
        commit_id: tid(0xC1),
        manifest_id: tid(0x4D),
        parts: &parts,
        committed_at_ns: 1_000,
        placement_generation: 1,
        handoff_event_id: tid(0x64),
        committed_event_id: None,
        audit: nv_stx_object_io::pipeline::multipart::CompleteAudit {
            audit_event_id: tid(0xA7),
            outbox_event_id: tid(0xA8),
        },
        metadata: None,
        gated: None,
        gate: None,
        release: None,
        metered: false,
    };
    complete_early(fake, &req, ids())
}

fn assembled() -> Result<CompletePlan, NvStxError> {
    Ok(CompletePlan::Assembled {
        root_page: PAGE.to_vec(),
        logical_length: 10 << 20,
        etag: b"\"m-2\"".to_vec(),
    })
}

#[test]
fn mp2b_an_assembled_complete_writes_one_v4_carrier_of_its_root_page_and_is_answered_before_its_publication()
 {
    let fake = Fake::new(assembled, Store::Durable);
    let EarlyComplete::Acked(outcome, job) = run(&fake) else {
        panic!("an assembled Complete with a durable carrier is answered early");
    };
    // the answer: the request's generation and commit, the assembled length, the multipart ETag
    let generation: InternalGenerationId = tid(0xD1);
    assert_eq!(outcome.generation, generation);
    assert_eq!(outcome.commit_id, tid(0xC1));
    assert_eq!(outcome.logical_length, 10 << 20);
    assert_eq!(outcome.etag, b"\"m-2\"".to_vec());
    // exactly one record: the pinned page as its payload, OBJECT_META v4 naming the upload
    let writes = fake.writes.borrow();
    assert_eq!(writes.len(), 1);
    let (record, page, meta) = &writes[0];
    assert_eq!(*record, ids().record_id);
    assert_eq!(page.as_slice(), PAGE);
    let m = ObjectMetaV1::decode(meta).unwrap();
    assert_eq!(m.complete.unwrap().upload_id, *upload().as_bytes());
    assert!(m.part.is_none());
    assert!(m.carrier_is_object);
    // SEAM-04 INV-PF-33: the digest is the carrier's payload's (the replay checks the page against it)
    assert_eq!(m.sha256, Some(page_sha256(PAGE)));
    assert_eq!(m.logical_length, 10 << 20);
    assert_eq!(
        m.audit.unwrap().audit_event_id,
        *ids().audit_event_id.as_bytes()
    );
    assert_eq!(m.committed_at_ns, 1_000);
    // the publication: TSO-ordered, the Complete's own section with the page it pins
    assert!(job.tso_ordered);
    assert!(job.part.is_none());
    assert_eq!(upload_of(&job), Some(upload()));
    let c = job.complete.as_ref().unwrap();
    assert_eq!(c.root_page.as_slice(), PAGE);
    assert_eq!(c.logical_length, 10 << 20);
    assert_eq!(job.commit_id, tid(0xC1));
}

#[test]
fn mp2b_a_repeated_complete_is_answered_with_the_first_ones_generation_and_writes_nothing() {
    let first: InternalGenerationId = tid(0xD0);
    let fake = Fake::new(
        move || {
            Ok(CompletePlan::Repeated {
                etag: b"\"m-2\"".to_vec(),
                generation: first,
            })
        },
        Store::Durable,
    );
    let EarlyComplete::Answer(Ok(o)) = run(&fake) else {
        panic!("a repeat is answered 200");
    };
    assert_eq!(o.generation, first);
    assert_eq!(o.etag, b"\"m-2\"".to_vec());
    assert!(fake.writes.borrow().is_empty());
}

#[test]
fn mp2b_more_than_one_root_page_takes_two_sync_counted_and_writes_nothing() {
    let fake = Fake::new(|| Ok(CompletePlan::TooManyParts), Store::Durable);
    let before = COMPLETE_TWO_SYNC.load(std::sync::atomic::Ordering::Relaxed);
    assert!(matches!(run(&fake), EarlyComplete::TwoSync));
    assert!(COMPLETE_TWO_SYNC.load(std::sync::atomic::Ordering::Relaxed) > before);
    assert!(fake.writes.borrow().is_empty());
}

/// q150 P1 review H1: a bucket the plan reads as versioned (made so after the start, e.g. by a lock-enabled
/// CreateBucket) takes two-sync, never a refusal, and nothing is written.
#[test]
fn q150_p1_a_bucket_versioned_after_the_start_takes_two_sync_and_writes_nothing() {
    let fake = Fake::new(|| Ok(CompletePlan::Versioned), Store::Durable);
    assert!(matches!(run(&fake), EarlyComplete::TwoSync));
    assert!(fake.writes.borrow().is_empty());
}

#[test]
fn mp2b_a_refused_plan_is_the_answer_and_writes_nothing() {
    let fake = Fake::new(
        || Err(NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build()),
        Store::Durable,
    );
    let EarlyComplete::Answer(Err(e)) = run(&fake) else {
        panic!("a refused plan is answered as refused");
    };
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    assert!(fake.writes.borrow().is_empty());
}

#[test]
fn mp2b_a_carrier_whose_durability_is_unknown_is_never_answered_as_a_definite_outcome() {
    // SEAM-20 INV-ERR-13: an internal store error or a receipt naming another record may be durable: open outcome
    for store in [Store::Fails(err::ERR_INTERNAL), Store::Foreign] {
        let fake = Fake::new(assembled, store);
        let EarlyComplete::Answer(Err(e)) = run(&fake) else {
            panic!("an unknown carrier outcome is never Acked");
        };
        assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
    }
    // a store refusal that wrote nothing durable stays a definite refusal
    let fake = Fake::new(assembled, Store::Fails(err::ERR_UNSUPPORTED));
    let EarlyComplete::Answer(Err(e)) = run(&fake) else {
        panic!("a refused carrier is answered as refused");
    };
    assert_eq!(e.code(), err::ERR_UNSUPPORTED);
}

/// SEAM-21 INV-ADM-02 (#1743 over q87 MP2b): only an unlimited bucket's Complete takes one-sync. DENY: a limited
/// bucket and a failed probe take two-sync, and a limited reading is never served from the cache. ALLOW: an unlimited
/// bucket takes one-sync, and its fresh reading skips the next probe.
#[test]
fn one_sync_complete_only_for_an_unlimited_bucket() {
    use super::complete_sync::one_sync_unlimited;
    use super::quota_cache::QuotaCeilingCache;
    use nv_stx_kernel::resources::admission::{QuotaCommit, QuotaMode};
    let cache = QuotaCeilingCache::default();
    let now = std::time::Instant::now();
    let key = (*ctx().scope(), bucket());
    let limited = || {
        Ok(Some(QuotaCommit {
            ceiling: 100,
            mode: QuotaMode::AdmittedLocal,
        }))
    };
    assert!(!one_sync_unlimited(&cache, key, now, limited));
    assert!(
        !one_sync_unlimited(&cache, key, now, limited),
        "a limited reading is probed again, never served"
    );
    let down = || Err(NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build());
    assert!(!one_sync_unlimited(&cache, key, now, down));
    assert!(one_sync_unlimited(&cache, key, now, || Ok(None)));
    assert!(
        one_sync_unlimited(&cache, key, now, || panic!(
            "a fresh unlimited reading needs no probe"
        )),
        "served from the cache"
    );
}

/// q79 C8a (nv-stx's SEAM-05 ruling (iii) and condition 1), pinned in the source (the bed arm has no in-process serve
/// harness): (a) `SessionExec::complete_one_sync` takes the upload's pending-Complete hold before `complete_early`
/// (whose plan pins the parts) and hands it to the job, which drops it when its publication ends; (b) the start spawns
/// CP-017's reclaimer only after the crash replay succeeded (`replay_until_done` loops until it does), so a restart's
/// unpublished Complete is published or quarantined (held) before any kind 7 or kind 8 is consumed.
#[test]
fn c8a_the_complete_hold_precedes_the_plan_and_the_reclaimer_follows_the_replay() {
    let src = include_str!("serve.rs");
    let arm = src
        .split("fn complete_one_sync(")
        .nth(1)
        .expect("SessionExec::complete_one_sync");
    let at = |s: &str, needle: &str| {
        s.find(needle)
            .unwrap_or_else(|| panic!("{needle} not found"))
    };
    let hold = at(arm, ".hold_complete(req.upload_id)");
    assert!(
        hold < at(arm, "complete_early(&ports"),
        "held before the plan"
    );
    assert!(
        at(arm, "c.pending = Some(pending)") < at(arm, "slot.send(job)"),
        "handed to the job"
    );
    let replay = at(src, "super::bench_ack::replay_until_done(");
    let reclaimer = at(src, "        spawn_reclaimer(\n");
    assert!(replay < reclaimer, "the reclaimer starts after the replay");
    assert_eq!(
        src.matches("        spawn_reclaimer(\n").count(),
        1,
        "one spawn site"
    );
}

/// q79 C10 (lifts q120's interim; nv-stx's SEAM-05 GATE and C8d condition 3), S6.23 M3: a Complete answers one-sync
/// only on a start that keeps a window and with CP-017's cross-node barrier (installed and advertised); the member
/// count no longer decides (every bed node keeps rows, M1). DENY: no window, or no barrier, take two-sync and are
/// counted (the two-sync Complete records its completion before its answer, `multipart::complete_upload`). ALLOW:
/// a window under the barrier keeps one-sync (a lone node's included: its gate over the record is
/// `node_window_q4_tests::s623_m3_a_completes_one_sync_follows_the_membership_record`).
#[test]
fn c10_a_complete_answers_one_sync_only_where_its_membership_is_covered() {
    use super::complete_sync::{COMPLETE_MULTI_HOLDER, one_sync_membership};
    use std::sync::atomic::Ordering;
    for (window, cross_node, one_sync) in [
        (true, false, false),
        (false, false, false),
        (false, true, false),
        (true, true, true),
    ] {
        let before = COMPLETE_MULTI_HOLDER.load(Ordering::Relaxed);
        assert_eq!(
            one_sync_membership(window, cross_node),
            one_sync,
            "window {window}, barrier {cross_node}"
        );
        let counted = COMPLETE_MULTI_HOLDER.load(Ordering::Relaxed) > before;
        assert_eq!(counted, !one_sync, "window {window}: a fallback is counted");
    }
}

/// q79 C10: the bed Complete arm (`SessionExec::complete_one_sync`) consults [`one_sync_membership`] with whether the
/// start keeps a window and whether the barrier is installed and advertised, before the key's place, the carrier and
/// the ceiling probe, so a bed's Complete without the barrier writes nothing one-sync. And the start installs the barrier before it
/// publishes its data path, which the arm needs, so a served Complete never sees a barrier still to come. (The arm has
/// no in-process serve harness; this pins the order in the source, as the metering publisher guard does.)
#[test]
fn c10_the_bed_complete_arm_checks_its_membership_before_anything_else() {
    let src = include_str!("serve.rs");
    let arm = src
        .split("fn complete_one_sync(")
        .nth(1)
        .expect("SessionExec::complete_one_sync");
    let at = |needle: &str| {
        arm.find(needle)
            .unwrap_or_else(|| panic!("{needle} not in the arm"))
    };
    // q150 P1: the bed's gate is the window branch, which every start keeping a window takes (S6.29-P4c: a kept
    // product window too, never the windowless gate); a start with no window (a product start) asks
    // `one_sync_windowless` instead (`q150_p1_the_product_branch_is_checked_before_anything_else`)
    let gate = at(
        "let admitted = if window || ack.window_kept() {\n            super::complete_sync::one_sync_membership(\n                window,\n                self.host.reclaim.live().has_remote()\n                    && super::bench_ack::holders_advertise_barrier(ack, a.ctx.scope()),\n            )\n        } else {",
    );
    assert!(
        at("self.host.data.get()?") < gate,
        "the arm needs the data path"
    );
    assert!(gate < at("one_sync_unlimited("), "before the ceiling probe");
    assert!(gate < at("complete_gate("), "before the audit reserve");
    assert!(gate < at("bench.start("), "before the key's place");
    assert!(gate < at("complete_early("), "before the carrier");
    let start = |needle: &str| {
        src.find(needle)
            .unwrap_or_else(|| panic!("{needle} not in serve.rs"))
    };
    assert!(
        start("self.reclaim.live().set_remote(remote)") < start("let _ = self.data.set(DataPath {"),
        "the barrier is installed before the data path is published"
    );
}

/// S4.7 folder ACL slice B (nv-stx's SEAM-08 ruling of 16 November 2026): a Complete carrying
/// `CompleteTarget.expected_head` is never answered early. DENY: `complete_early` answers a pinned request (a version or
/// "no version") `TwoSync`, with no plan read and no carrier written. ALLOW / PRESERVE: the same request unpinned is
/// planned and answered early exactly as before.
#[test]
fn s47_folder_put_complete_early_never_answers_a_pinned_complete() {
    use nv_stx_object_io::pipeline::engine::ExpectedHead;
    for pin in [ExpectedHead::Version(tid(0x99)), ExpectedHead::NoVersion] {
        let fake = Fake::new(
            || panic!("a pinned Complete is never planned on the early path"),
            Store::Durable,
        );
        assert!(
            matches!(run_pinned(&fake, Some(pin)), EarlyComplete::TwoSync),
            "{pin:?} takes two-sync"
        );
        assert!(fake.writes.borrow().is_empty(), "no carrier written");
    }
    let fake = Fake::new(assembled, Store::Durable);
    assert!(matches!(run(&fake), EarlyComplete::Acked(..)));
    assert_eq!(fake.writes.borrow().len(), 1);
}

/// S6.23 C1 (check 1, shared by a PUT and a Complete: both take their place through `BenchPut::start`, i.e.
/// `BenchAck::admit`): on a cluster, a writer lease that is not held gives no place, counted (the Complete then takes
/// two-sync); once held, the place is taken. On one storage node (no lease) the place is taken as before.
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_c1_admission_takes_no_place_without_a_held_lease() {
    use std::sync::Arc;
    use std::time::Duration;

    use crate::exec::bench_ack::BenchAck;
    use crate::exec::node_window::WindowClock;
    use crate::exec::writer_lease::{LeaseCas, LeasePort, Renewal, WriterLease};

    struct Fixed;
    impl WindowClock for Fixed {
        fn now(&self) -> Duration {
            Duration::from_secs(100)
        }
        fn sleep(&self, _: Duration) {}
    }
    struct Grant;
    impl LeasePort for Grant {
        fn acquire(
            &self,
            _: nv_stx_types::id::NodeId,
            _: [u8; 16],
            _: u32,
            _: u32,
        ) -> Result<LeaseCas, NvStxError> {
            Ok(LeaseCas::Written {
                generation: 1,
                revision: 1,
                took_over: false,
            })
        }
        fn renew(
            &self,
            _: nv_stx_types::id::NodeId,
            _: [u8; 16],
            _: u64,
            _: Option<u64>,
        ) -> Result<LeaseCas, NvStxError> {
            Ok(LeaseCas::Conflict)
        }
    }
    let key = b"k".as_slice();
    // PRESERVE: one storage node (no lease installed): the place is taken
    let one = BenchAck::default();
    let t = one.admit(bucket(), key).expect("one node takes its place");
    one.finish(&t);
    // DENY: a cluster's lease not written yet
    let ack = BenchAck::default();
    let lease = Arc::new(WriterLease::with_clock(
        true,
        nv_stx_types::id::NodeId::from_bytes([0x4E; 16]).unwrap(),
        [0xA1; 16],
        20_000,
        5_000,
        Arc::new(Fixed),
    ));
    ack.set_lease(Arc::clone(&lease));
    assert!(ack.admit(bucket(), key).is_none());
    assert_eq!(ack.no_lease_count(), 1);
    assert_eq!(ack.pending(bucket()), 0);
    // ALLOW: held once written
    assert_eq!(lease.renew_once(&Grant), Renewal::Renewed);
    let t = ack
        .admit(bucket(), key)
        .expect("a held lease takes its place");
    assert_eq!(ack.pending(bucket()), 1);
    ack.finish(&t);
    // DENY: lost (a conflict) never takes a place again
    assert_eq!(lease.renew_once(&Grant), Renewal::Lost);
    assert!(ack.admit(bucket(), key).is_none());
    assert_eq!(ack.no_lease_count(), 2);
}

/// S6.23 C1 (check 2): the bed Complete arm checks the writer lease immediately before its one-sync ack, after the job
/// was handed to its publication (`slot.send`: the place stays held, never dropped), and answers a lapse with
/// [`super::route_put::lease_lapsed`] (outcome unknown), before the Ok answer. Check 1 is its place (`bench.start(`)
/// before the carrier. (The arm has no in-process serve harness; this pins the order in the source, as the c10 test
/// does.) The answer itself is checked here too: `IO_COMMIT_AMBIGUOUS`, effect unknown, retry `reconcile`, the
/// Complete's commit as its reconcile identity, rendered as RPC OUTCOME_UNKNOWN. q150 P1: the arm compiles in every
/// data-path build, so this runs in a product build too.
#[test]
fn s623_c1_the_complete_arm_checks_the_lease_after_the_hand_off_and_before_the_ack() {
    let src = include_str!("serve.rs");
    let arm = src
        .split("fn complete_one_sync(")
        .nth(1)
        .expect("SessionExec::complete_one_sync")
        .split("\n    }\n}\n")
        .next()
        .unwrap();
    let at = |needle: &str| {
        arm.find(needle)
            .unwrap_or_else(|| panic!("{needle} not in the arm"))
    };
    assert!(
        at("bench.start(") < at("complete_early("),
        "check 1 before the carrier"
    );
    let acked = at("EarlyComplete::Acked(");
    let send = acked + arm[acked..].find("slot.send(job)").unwrap();
    let check = acked + arm[acked..].find("if !ack.lease_held() {").unwrap();
    let lapsed = acked + arm[acked..].find("lease_lapsed(").unwrap();
    let ok = acked + arm[acked..].rfind("complete_answer(Ok(outcome))").unwrap();
    assert!(
        send < check && check < lapsed && lapsed < ok,
        "{send} {check} {lapsed} {ok}"
    );
    let e = super::route_put::lease_lapsed(tid(0x77));
    assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
    assert_eq!(e.effect(), nv_stx_errors::Effect::Unknown);
    assert_eq!(e.retry(), nv_stx_errors::RetryClass::Reconcile);
    assert_eq!(
        e.reconcile(),
        Some(&nv_stx_errors::ReconcileRef::Commit {
            commit_id: u128::from_be_bytes(*tid::<nv_stx_types::id::CommitKind>(0x77).as_bytes()),
        })
    );
    assert_eq!(
        super::put::engine_status(&e),
        nv_stx_rpc::status::RpcStatus::OutcomeUnknown
    );
}

/// q150 P1: a product Complete's gate, read for each Complete, never at the start. Step 1 is
/// [`super::complete_sync::one_sync_windowless`]: only a windowless node with a writer lease set tries (DENY, each
/// counted in `COMPLETE_MULTI_HOLDER`: no windowless state, no lease, neither). Step 2 is the one-sync PUT's own
/// admission at the Complete's place (`BenchPut::start`, i.e. `BenchAck::admit`), on one `BenchAck` whose state moves
/// between calls. DENY: the lease never acquired; acquired but not joined. ALLOW: acquired and joined (a sole member's
/// join, under its own windowless flag). DENY after an ALLOW: demoted (`one_sync_off`); and, on a second node, the
/// process fallback. The full join, demotion and flag-clear sequence is in `membership_tests`.
#[test]
fn q150_p1_a_product_complete_is_one_sync_only_while_the_put_admission_admits_it() {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use nv_stx_types::id::NodeId;

    use super::complete_sync::{COMPLETE_MULTI_HOLDER, one_sync_windowless};
    use super::writer_lease::{DEFAULT_RENEW_MS, DEFAULT_TTL_MS, LeaseCas, LeasePort, WriterLease};

    /// Grants every write of the lease row at generation 1.
    struct Grant;
    impl LeasePort for Grant {
        fn acquire(&self, _: NodeId, _: [u8; 16], _: u32, _: u32) -> Result<LeaseCas, NvStxError> {
            Ok(LeaseCas::Written {
                generation: 1,
                revision: 1,
                took_over: false,
            })
        }
        fn renew(
            &self,
            _: NodeId,
            _: [u8; 16],
            generation: u64,
            _: Option<u64>,
        ) -> Result<LeaseCas, NvStxError> {
            Ok(LeaseCas::Written {
                generation,
                revision: 2,
                took_over: false,
            })
        }
    }

    // step 1
    for (windowless, lease) in [(false, false), (true, false), (false, true)] {
        let before = COMPLETE_MULTI_HOLDER.load(Ordering::Relaxed);
        assert!(!one_sync_windowless(windowless, lease), "DENY");
        // other tests bump the process-wide count concurrently: a no always adds at least one
        assert!(
            COMPLETE_MULTI_HOLDER.load(Ordering::Relaxed) > before,
            "counted"
        );
    }
    assert!(
        one_sync_windowless(true, true),
        "ALLOW: a windowless node with a lease"
    );
    // step 2, on one BenchAck whose state moves between Completes
    let product = || {
        let ack = super::bench_ack::object_meta_gate(None, true).expect("one-sync on");
        let lease = Arc::new(
            WriterLease::new(
                true,
                NodeId::from_bytes([0x4C; 16]).unwrap(),
                [0xA1; 16],
                DEFAULT_TTL_MS,
                DEFAULT_RENEW_MS,
            )
            .require_join(),
        );
        ack.set_lease(Arc::clone(&lease));
        (ack, lease)
    };
    let (ack, lease) = product();
    let key = b"k".as_slice();
    assert!(
        ack.admit(bucket(), key).is_none(),
        "DENY: the lease never acquired"
    );
    let _ = lease.renew_once(&Grant);
    assert!(ack.admit(bucket(), key).is_none(), "DENY: not joined yet");
    lease.note_joined();
    let t = ack
        .admit(bucket(), key)
        .expect("ALLOW: held, joined, not demoted, no fallback");
    ack.finish(&t);
    lease.note_one_sync_off("q150 P1 test");
    assert!(
        ack.admit(bucket(), key).is_none(),
        "DENY: demoted after an ALLOW (read per Complete)"
    );
    assert_eq!(ack.pending(bucket()), 0, "no place left behind");
    let (ack2, lease2) = product();
    let _ = lease2.renew_once(&Grant);
    lease2.note_joined();
    let t = ack2.admit(bucket(), key).expect("ALLOW");
    ack2.finish(&t);
    ack2.two_sync_process("q150 P1 test");
    assert!(
        ack2.admit(bucket(), key).is_none(),
        "DENY: the process fallback"
    );
}

/// q150 P1: in the Complete arm (`SessionExec::complete_one_sync`) a start with no window asks the product gate
/// (`one_sync_windowless`) before the ceiling probe, the audit reserve, the key's place and the carrier, and its place
/// is the one-sync PUT's admission (`bench.start(`, before the carrier), so a product Complete the PUT's rule would not
/// admit writes nothing one-sync; the arm is not bed-only. The product start decides nothing for Completes: it sets the
/// windowless state on its `BenchAck` (and the lease, membership on) and the lease thread moves it.
#[test]
fn q150_p1_the_product_branch_is_checked_before_anything_else() {
    let src = include_str!("serve.rs");
    assert!(
        !src.contains("#[cfg(feature = \"bed-config-source\")]\nimpl<S: ExecSource> SessionExec<S> {\n    /// q87 MP2b"),
        "the one-sync Complete arm compiles in every data-path build"
    );
    let arm = src
        .split("fn complete_one_sync(")
        .nth(1)
        .expect("SessionExec::complete_one_sync");
    let at = |needle: &str| {
        arm.find(needle)
            .unwrap_or_else(|| panic!("{needle} not in the arm"))
    };
    let gate = at(
        "        } else {\n            super::complete_sync::one_sync_windowless(\n                ack.windowless().is_some(),\n                ack.lease().is_some(),\n            )\n        };\n        if !admitted {\n            ack.fell_back();\n            return two_sync();\n        }",
    );
    assert!(
        at("let admitted = if window || ack.window_kept() {") < gate,
        "the product branch is the no-window one"
    );
    assert!(gate < at("one_sync_unlimited("), "before the ceiling probe");
    assert!(gate < at("complete_gate("), "before the audit reserve");
    let place = at(
        "let Some(slot) = bench.start(a.ctx.scope(), bucket, key, lease) else {\n            ack.fell_back();\n            return two_sync();\n        };",
    );
    assert!(gate < place, "before the key's place");
    assert!(
        place < at("complete_early("),
        "the place before the carrier"
    );
    let start = include_str!("../serve.rs");
    assert!(
        start.contains("ack.set_windowless(Arc::new(crate::exec::membership::Windowless {"),
        "the product start sets the windowless state"
    );
}

/// q150 P1: a product start arms no T1 audit sealer, so the Complete arm's reserve step answers `OneSync` (as a product
/// one-sync PUT reads no reserve), counting no fallback.
#[test]
fn q150_p1_the_complete_gate_without_a_sealer_is_one_sync() {
    use super::audit_reserve::{CompleteGate, complete_gate};
    let ack = super::bench_ack::object_meta_gate(None, true).expect("one-sync on");
    assert!(ack.sealer().is_none());
    assert!(matches!(
        complete_gate(&ack, &ctx(), bucket()),
        CompleteGate::OneSync
    ));
    assert_eq!(ack.fallbacks(), 0);
}

/// q150 P1 (plan risk 2): a versioned bucket's Complete never reaches `plan_complete` on the product path (which would
/// answer it ERR_UNSUPPORTED, a refusal): the start's versioning rule marks the bucket two-sync
/// (`OneSyncFallback::apply`), so the arm's place (`BenchPut::start`, i.e. `BenchAck::admit`) is refused and the arm
/// takes two-sync before the carrier. DENY: no place for the versioned bucket. PRESERVE: an unversioned bucket's place
/// is taken. The arm's handling of a refused place is pinned in the source.
#[test]
fn q150_p1_a_versioned_bucket_complete_takes_two_sync_before_the_plan() {
    use super::bench_ack::OneSyncFallback;
    let ack = super::bench_ack::object_meta_gate(None, true).expect("one-sync on");
    let versioned = bucket();
    let plain: nv_stx_types::id::BucketId = tid(0x5B);
    OneSyncFallback {
        process: None,
        buckets: vec![versioned],
        puts_only: Vec::new(),
        multi_holder: false,
    }
    .apply(&ack);
    assert!(ack.admit(versioned, b"k").is_none(), "DENY: no place");
    assert_eq!(ack.pending(versioned), 0);
    let t = ack
        .admit(plain, b"k")
        .expect("PRESERVE: an unversioned place");
    ack.finish(&t);
    let src = include_str!("serve.rs");
    let arm = src
        .split("fn complete_one_sync(")
        .nth(1)
        .expect("SessionExec::complete_one_sync");
    let place = arm
        .find("let Some(slot) = bench.start(a.ctx.scope(), bucket, key, lease) else {\n            ack.fell_back();\n            return two_sync();\n        };")
        .expect("a refused place takes two-sync");
    assert!(
        place < arm.find("complete_early(").unwrap(),
        "before the plan"
    );
}
