//! S4.32 S6r part 2, M1 of the #4088 review (XO HARD condition, MAJOR): an EC stripe is acted on as ONE unit, every
//! member row read, locked and guarded by its revision in the act's one transaction. Over the storage tests' metadata
//! double ([`Mem`]: the engine's own transactions, every read's revision checked at commit, locks counted), seeded with
//! a k = 2, m = 1 stripe (SEAM-04's encoder's descriptor, a RecordOwner intent and a 0x22 row per member). The step is
//! a test step (no EC step is wired in product): it rebuilds one member onto a target under a per-server cap of 1,
//! counted over the unit's rows. Test-only; the real-TiKV half (pessimistic locks) is CP-019's.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_errors::{Deadline, NvStxError};
use nv_stx_format::stripe::{
    CODING_MATRIX_VERSION_1, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, StripeDescriptorV1,
    StripeFragment, StripeMember, encode_stripe_descriptor,
};
use nv_stx_metadata::authority::{
    GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope, RecordDirectoryKey, RecordOwnerKey,
    StripeDescriptorKey, TxnOptions, Versioned, commit_placed,
};
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_metadata::records::record_directory::{
    Placement, ProtectionState, RecordDirectoryEntry, RecordOwner, RecordRepresentation, ReprTag,
    StripeDescriptorBody, StripeRef,
};
use nv_stx_topology::placement::PoolState;
use nv_stx_types::context::{ProtectionCensusGrant, RequestContext};
use nv_stx_types::id::{BucketId, CommitId, EcGroupId, RecordId, ServerId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::NamespaceScope;

use super::super::{
    Acted, Facts, FactsFuture, FactsSource, MintFuture, PASS_MAX_ROWS, Pass, PassAuthority,
    StepFactory, Throttle, UnitAuthority,
};
use super::{facts, node};
use crate::exec::audit_sealer::run_tests::{Mem, Pace, ctx};
use crate::exec::reprotect::{
    CasWrite, ReprotectStep, ReprotectView, StageFuture, StepKind, Unit, holders,
};

const STRIPE: [u8; 16] = [0x5E; 16];

/// The record of member `i`.
fn member(i: u8) -> RecordId {
    RecordId::from_bytes([0xA0 + i; 16]).unwrap()
}

fn bucket() -> BucketId {
    BucketId::from_bytes([0xB0; 16]).unwrap()
}

fn object() -> ObjectKey {
    ObjectKey::from_wire_bytes(b"s6r/stripe").unwrap()
}

fn key(i: u8) -> RecordDirectoryKey {
    RecordDirectoryKey {
        bucket: bucket(),
        key: object(),
        record: member(i),
    }
}

/// One placement on node `n`'s pool.
fn placement(n: u8) -> Placement {
    Placement {
        node_id: vec![n; 16],
        pool_id: vec![0x90 + n; 16],
        locator: vec![0xAA; 80],
        placement_generation: 1,
        allocation_generation: 1,
        flush_profile: 1,
        qualification: 2,
        writer_epoch: 1,
    }
}

/// Member `i` of [`STRIPE`], held on node `on`.
fn member_row(i: u8, on: u8) -> RecordDirectoryEntry {
    let tag = |code| Some(ReprTag { code, version: 1 });
    RecordDirectoryEntry {
        record_id: member(i).as_bytes().to_vec(),
        security_domain: vec![0x53; 16],
        representation: Some(RecordRepresentation {
            compression: tag(0x0101),
            encryption: tag(0x0201),
            chunking: tag(0x0301),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: 4096,
        stored_length: 4096,
        placements: vec![placement(on)],
        protection_state: ProtectionState::Protected as i32,
        live_generation: 1,
        stripe: Some(StripeRef {
            stripe_id: STRIPE.to_vec(),
            member_index: u32::from(i),
        }),
        ..RecordDirectoryEntry::default()
    }
}

/// [`STRIPE`]'s k = 2, m = 1 descriptor over members 0..3, as SEAM-04's encoder writes it.
fn descriptor() -> Vec<u8> {
    const F: u64 = 4096;
    let ns = *ctx().scope();
    encode_stripe_descriptor(&StripeDescriptorV1 {
        k: 2,
        m: 1,
        coding_scheme: CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
        coding_matrix_version: CODING_MATRIX_VERSION_1,
        stripe_id: STRIPE,
        tenant_id: *ns.tenant.as_bytes(),
        namespace_id: *ns.namespace.as_bytes(),
        security_domain_id: [0x53; 16],
        stripe_generation: 1,
        topology_generation: 1,
        stripe_data_length: 2 * F,
        fragment_length: F,
        members: (0..3u8)
            .map(|i| StripeMember {
                record_id: *member(i).as_bytes(),
                group_offset: u64::from(i) * F,
                span: 4096,
            })
            .collect(),
        fragments: (0..3u8)
            .map(|i| StripeFragment {
                fragment_index: i,
                fragment_crc32c: 7,
            })
            .collect(),
        group_sha256: [0x33; 32],
    })
    .unwrap()
}

fn marker(b: u8) -> PublicationMarker {
    PublicationMarker {
        commit_id: vec![b; 16],
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket().as_bytes().to_vec(),
        key: Vec::new(),
        generation: vec![b; 16],
        expires_after_ns: 0,
    }
}

fn scope() -> MetadataScope {
    let c = ctx();
    MetadataScope::for_maintenance(&c, c.deadline())
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// How a seeded stripe is spoiled (a partial unit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Spoil {
    Whole,
    /// Member 1 has its RecordOwner intent but no 0x22 row.
    NoMemberRow,
    /// No StripeDescriptor row.
    NoDescriptor,
    /// Member 1's row names member index 0.
    WrongIndex,
}

/// Commits [`STRIPE`] (member `i` on node `i + 1`) into `mem`, spoiled as `spoil`.
fn seed(rt: &tokio::runtime::Runtime, mem: &Mem, spoil: Spoil) {
    rt.block_on(async {
        let sc = scope();
        let mut t = mem
            .begin(&sc, TxnOptions::publication(sc.deadline()))
            .await
            .unwrap();
        for i in 0..3u8 {
            t.put(
                &RecordOwnerKey { record: member(i) },
                &RecordOwner {
                    record_id: member(i).as_bytes().to_vec(),
                    bucket_id: bucket().as_bytes().to_vec(),
                    key: object().as_bytes().to_vec(),
                    generation: vec![0x61; 16],
                    staging_lease: vec![0x62; 16],
                },
            )
            .unwrap();
            if spoil == Spoil::NoMemberRow && i == 1 {
                continue;
            }
            let mut row = member_row(i, i + 1);
            if spoil == Spoil::WrongIndex && i == 1 {
                row.stripe.as_mut().unwrap().member_index = 0;
            }
            t.put(&key(i), &row).unwrap();
        }
        if spoil != Spoil::NoDescriptor {
            t.put(
                &StripeDescriptorKey {
                    stripe: EcGroupId::from_bytes(STRIPE).unwrap(),
                },
                &StripeDescriptorBody::new(descriptor()).unwrap(),
            )
            .unwrap();
        }
        commit_placed(t, MarkerPut::standalone, marker(0x31))
            .await
            .unwrap();
    });
}

/// The stored member rows, each with its revision (`None`: absent).
fn stored(rt: &tokio::runtime::Runtime, mem: &Mem) -> Vec<Option<Versioned<RecordDirectoryEntry>>> {
    rt.block_on(async {
        let sc = scope();
        let mut t = mem
            .begin(&sc, TxnOptions::publication(sc.deadline()))
            .await
            .unwrap();
        let mut out = Vec::new();
        for i in 0..3u8 {
            out.push(t.get::<RecordDirectoryEntry>(&key(i)).await.unwrap());
        }
        let _ = t.rollback().await;
        out
    })
}

/// Facts of nodes 1..=4 (node b on server b, all with room) with node `lost` protection-absent.
fn losing(lost: u8) -> Facts {
    let mut f = facts(4, |_| 1 << 30, |_| PoolState::Active);
    f.live.remove(&node(lost));
    f.absent.insert(node(lost));
    f.eligible.retain(|n| *n != node(lost));
    f
}

struct Fixed(Facts);

impl FactsSource for Fixed {
    fn facts<'a>(&'a self, _: &'a BTreeSet<nv_stx_types::id::NodeId>) -> FactsFuture<'a> {
        Box::pin(std::future::ready(Some(self.0.clone())))
    }
}

/// `act` mints nothing (the unit's authority is given).
struct NoMints;

impl PassAuthority for NoMints {
    fn census_grant(&self, _: NamespaceScope) -> MintFuture<'_, ProtectionCensusGrant> {
        Box::pin(std::future::ready(None))
    }
    fn repair_ctx(&self, _: NamespaceScope) -> MintFuture<'_, Arc<RequestContext>> {
        Box::pin(std::future::ready(None))
    }
}

/// What one owner's test step saw and did.
struct Rebuild {
    /// The member it rebuilds.
    member: usize,
    /// Its target node (every owner here picks node 4, server 4).
    to: u8,
    /// Held by every owner's stage, so each read its unit before any commits.
    gate: Arc<tokio::sync::Barrier>,
    /// (member index, revision) of each unit row the stage got.
    seen: Mutex<Vec<(u32, u64)>>,
    staged: AtomicUsize,
    abandoned: AtomicUsize,
}

impl Rebuild {
    fn new(member: usize, gate: &Arc<tokio::sync::Barrier>) -> Arc<Self> {
        Arc::new(Self {
            member,
            to: 4,
            gate: Arc::clone(gate),
            seen: Mutex::new(Vec::new()),
            staged: AtomicUsize::new(0),
            abandoned: AtomicUsize::new(0),
        })
    }
}

struct Steps(Arc<Rebuild>);

struct Step(Arc<Rebuild>);

impl StepFactory for Steps {
    type Step = Step;
    fn step(&self, _: UnitAuthority) -> Step {
        Step(Arc::clone(&self.0))
    }
}

fn refused() -> NvStxError {
    NvStxError::builder(nv_stx_errors::io::IO_ADMISSION_REJECTED).build()
}

impl ReprotectStep for Step {
    type Staged = usize;
    fn kind(&self) -> StepKind {
        StepKind::EcRebuild
    }
    fn applies(&self, unit: &Unit, view: &ReprotectView<'_>) -> bool {
        unit.rows.len() == 3 && view.is_live(&node(self.0.to))
    }
    fn stage<'a>(&'a self, unit: &'a Unit, _: &'a ReprotectView<'a>) -> StageFuture<'a, usize> {
        Box::pin(async move {
            self.0
                .seen
                .lock()
                .unwrap()
                .extend(unit.rows.iter().map(|u| {
                    (
                        u.row.stripe.as_ref().map_or(u32::MAX, |s| s.member_index),
                        u.revision,
                    )
                }));
            self.0.staged.fetch_add(1, SeqCst);
            self.0.gate.wait().await;
            Ok(self.0.member)
        })
    }
    /// The per-server cap (1 here), counted over the members as written: every other member's holders, and the target.
    fn recheck(
        &self,
        unit: &Unit,
        staged: &usize,
        fresh: &ReprotectView<'_>,
    ) -> Result<(), NvStxError> {
        let mut servers: Vec<Option<ServerId>> = unit
            .rows
            .iter()
            .enumerate()
            .filter(|(i, _)| i != staged)
            .flat_map(|(_, u)| holders(&u.row))
            .map(|n| fresh.server(&n))
            .collect();
        servers.push(fresh.server(&node(self.0.to)));
        let distinct: BTreeSet<Option<ServerId>> = servers.iter().copied().collect();
        if servers.iter().all(Option::is_some) && distinct.len() == servers.len() {
            Ok(())
        } else {
            Err(refused())
        }
    }
    fn confirm<'a>(&'a self, _: &'a Unit, _: &'a usize, _: Deadline) -> StageFuture<'a, ()> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn writes(
        &self,
        unit: &Unit,
        staged: &usize,
        _: &ReprotectView<'_>,
    ) -> Result<Vec<CasWrite>, NvStxError> {
        let u = unit.rows.get(*staged).ok_or_else(refused)?;
        let mut next = u.row.clone();
        next.placements = vec![placement(self.0.to)];
        Ok(vec![CasWrite {
            key: u.key.clone(),
            next,
            expected: u.revision,
        }])
    }
    fn abandon(&self, _: usize) {
        self.0.abandoned.fetch_add(1, SeqCst);
    }
}

/// The pass of node `me` over `mem`.
fn pass<'a>(mem: &'a Mem, me: u8, facts: &'a Fixed, steps: &'a Steps) -> Pass<'a, Mem, Mem, Steps> {
    Pass {
        me: node(me),
        md: mem,
        snaps: mem,
        facts,
        authority: &NoMints,
        steps,
        max_rows: PASS_MAX_ROWS,
    }
}

fn unit_authority(b: u8) -> UnitAuthority {
    UnitAuthority {
        ctx: ctx(),
        commit: CommitId::from_bytes([b; 16]).unwrap(),
    }
}

/// The nodes of every member's placements, in member order (node b is on server b).
fn nodes_of(rows: &[Option<Versioned<RecordDirectoryEntry>>]) -> Vec<Vec<u8>> {
    rows.iter()
        .flat_map(|r| r.as_ref().unwrap().record.placements.iter())
        .map(|p| p.node_id.clone())
        .collect()
}

/// DENY (M1 of #4088): two owners with different views (node 1 sees node 3 lost, node 2 sees node 1 lost) each rebuild
/// a DIFFERENT member of one 3-member stripe, and both pick node 4 (server 4), each under the per-server cap of 1 on the
/// rows it read. Both read their whole unit before either commits (the stages meet at a barrier). Exactly one commits;
/// the other is refused (the earlier commit's write is a row of its unit: `Changed` at its locked re-read, or
/// `Abandoned` when its commit fails `MD_CONFLICT` after the two transactions overlapped), and its stage is abandoned.
/// The stripe ends with one member on server 4, every member on its own server. Run with the double's transactions
/// running straight through, and with each locking read and commit yielding (so the two transactions interleave and
/// hold the same rows at once, counted as lock clashes: on TiKV the second would wait).
#[test]
fn s432_s6r_two_owners_of_one_stripe_never_both_commit_onto_one_server() {
    for interleave in [false, true] {
        let rt = rt();
        let mem = Mem::default();
        seed(&rt, &mem, Spoil::Whole);
        mem.set_pace(Pace {
            yields: interleave,
            commit_delay: None,
        });
        let gate = Arc::new(tokio::sync::Barrier::new(2));
        let (a, b) = (Rebuild::new(2, &gate), Rebuild::new(0, &gate));
        let (fa, fb) = (Fixed(losing(3)), Fixed(losing(1)));
        let (sa, sb) = (Steps(Arc::clone(&a)), Steps(Arc::clone(&b)));
        let (pa, pb) = (pass(&mem, 1, &fa, &sa), pass(&mem, 2, &fb, &sb));
        let (mut ta, mut tb) = (Throttle::per_source(), Throttle::per_source());
        let (ra, rb) = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(20), async {
                tokio::join!(
                    Box::pin(pa.act(unit_authority(0x41), member(2), &mut ta)),
                    Box::pin(pb.act(unit_authority(0x42), member(0), &mut tb)),
                )
            })
            .await
            .expect("both owners staged (each acted on its unit)")
        });
        let (ra, rb) = (ra.unwrap(), rb.unwrap());
        assert_eq!(
            (a.staged.load(SeqCst), b.staged.load(SeqCst)),
            (1, 1),
            "interleave {interleave}: harness: both owners staged"
        );
        let outcomes = [ra, rb];
        assert_eq!(
            outcomes.iter().filter(|o| **o == Acted::Repaired).count(),
            1,
            "interleave {interleave}: exactly one commits: {outcomes:?}"
        );
        assert!(
            outcomes
                .iter()
                .all(|o| matches!(o, Acted::Repaired | Acted::Changed | Acted::Abandoned)),
            "interleave {interleave}: the other is refused: {outcomes:?}"
        );
        let loser = if ra == Acted::Repaired { &b } else { &a };
        let winner = if ra == Acted::Repaired { &a } else { &b };
        assert_eq!(
            (loser.abandoned.load(SeqCst), winner.abandoned.load(SeqCst)),
            (1, 0),
            "interleave {interleave}: the refused owner's stage is abandoned"
        );
        if interleave {
            assert!(
                mem.clashes() > 0,
                "harness: the two transactions held the stripe's rows at once"
            );
        }
        let after = stored(&rt, &mem);
        let nodes = nodes_of(&after);
        let distinct: BTreeSet<&Vec<u8>> = nodes.iter().collect();
        assert_eq!(
            (nodes.len(), distinct.len()),
            (3, 3),
            "interleave {interleave}: every member on its own server: {nodes:?}"
        );
        assert_eq!(
            nodes.iter().filter(|n| **n == vec![4u8; 16]).count(),
            1,
            "interleave {interleave}: one member rebuilt onto server 4"
        );
    }
}

/// ALLOW: one owner acts on a whole stripe: its step gets every member row, in member order, each at its stored
/// revision; it commits its one member onto node 4, and the members it did not write keep their rows and revisions
/// (locked and guarded, never written).
#[test]
fn s432_s6r_one_owner_rebuilds_a_member_of_a_whole_stripe() {
    let rt = rt();
    let mem = Mem::default();
    seed(&rt, &mem, Spoil::Whole);
    let before = stored(&rt, &mem);
    let gate = Arc::new(tokio::sync::Barrier::new(1));
    let a = Rebuild::new(2, &gate);
    let fa = Fixed(losing(3));
    let sa = Steps(Arc::clone(&a));
    let pass = pass(&mem, 1, &fa, &sa);
    let got = rt
        .block_on(Box::pin(pass.act(
            unit_authority(0x41),
            member(2),
            &mut Throttle::per_source(),
        )))
        .unwrap();
    assert_eq!(got, Acted::Repaired);
    let want: Vec<(u32, u64)> = before
        .iter()
        .enumerate()
        .map(|(i, r)| (u32::try_from(i).unwrap(), r.as_ref().unwrap().revision))
        .collect();
    assert_eq!(
        *a.seen.lock().unwrap(),
        want,
        "every member row, in member order, at its stored revision"
    );
    assert_eq!(a.abandoned.load(SeqCst), 0);
    let after = stored(&rt, &mem);
    assert_eq!(after[0], before[0], "member 0 untouched");
    assert_eq!(after[1], before[1], "member 1 untouched");
    let m2 = after[2].as_ref().unwrap();
    assert_eq!(
        m2.record.placements,
        vec![placement(4)],
        "member 2 on node 4"
    );
    assert!(m2.revision > before[2].as_ref().unwrap().revision);
}

/// DENY: a stripe unit with a member row that cannot be read (absent), with no descriptor, or with a member row that
/// names another index is never acted on: nothing staged, nothing written. (PRESERVE: the whole stripe is acted on,
/// test `s432_s6r_one_owner_rebuilds_a_member_of_a_whole_stripe`.)
#[test]
fn s432_s6r_a_partial_stripe_unit_is_not_acted_on() {
    for spoil in [Spoil::NoMemberRow, Spoil::NoDescriptor, Spoil::WrongIndex] {
        let rt = rt();
        let mem = Mem::default();
        seed(&rt, &mem, spoil);
        let before = stored(&rt, &mem);
        let gate = Arc::new(tokio::sync::Barrier::new(1));
        let a = Rebuild::new(2, &gate);
        let fa = Fixed(losing(3));
        let sa = Steps(Arc::clone(&a));
        let pass = pass(&mem, 1, &fa, &sa);
        let got = rt
            .block_on(Box::pin(pass.act(
                unit_authority(0x41),
                member(2),
                &mut Throttle::per_source(),
            )))
            .unwrap();
        assert_eq!(got, Acted::Skipped, "{spoil:?}");
        assert_eq!(a.staged.load(SeqCst), 0, "{spoil:?}: nothing staged");
        assert_eq!(stored(&rt, &mem), before, "{spoil:?}: nothing written");
    }
}
