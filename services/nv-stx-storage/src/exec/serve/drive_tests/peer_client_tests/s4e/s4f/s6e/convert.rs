//! S4.32 slice S6e (c) part 1: the convert-to-copies step (`exec::reprotect::convert::ConvertToCopies`) over S6e
//! (a)'s bed, in process. The stripe is written by S4e's real PUT session and published; a server is lost and the
//! stripe's owner (the coordinator) converts it, one action per invocation: each data member's further copy read from
//! a live placement (local, or fetched from its holder's real S2f target with purpose `Repair`) or decoded with the
//! test coder from `k` live members, staged as one whole copy (`StageProtected` role Replica) on a real C4 target that
//! pins its stages (the #4068 form), then the parity rows retired last. A small engine below drives the step as S6r
//! part 2 will (applies, stage, recheck on the fresh view, writes applied at revision + 1), and "crashes" it at every
//! boundary: the staged result dropped (or abandoned), every target's stage pins dropped, and a NEW step instance
//! resumed from the rows. At EVERY step of every run: (i) once any parity row is `Retiring`, every data member is on
//! two distinct live servers; (ii) no data member's live placement count or live server count ever drops; (iii) a GET
//! of the object (the coordinator's real GET engine over the rows as written, its fetcher reaching the live holders)
//! is SHA-256-equal to the PUT's body, and every live placement a row names reads back SHA-256-equal to its member's
//! original bytes (read before the loss: the independent oracle). The EC gate stays closed: nothing here is reached
//! from a product path.
//!
//! The 3-server case runs twice: with a second node on the coordinator's server ([`SIB`], a C4 peer there), and with ONE
//! node per server (S4.32 S6e (c) part 2), where the copy that must land on the owner's own server is written on one of
//! the owner's own pools by the peer rule ([`bed1`]: one holding no placement of the stripe first, else one holding no
//! placement of the member), through its drive set, pinned against its reclaim sweep until the CAS. With no qualifying
//! target the parity is kept ([`s432_s6e_convert_deny_no_qualifying_local_pool_keeps_the_parity`]). A placement counts as live only on a live node
//! AND an Active pool of the view (M2), in the step and in the oracle below alike.

use nv_stx_kernel::resources::buffers::{HostPool, PoolConfig};
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_metadata::records::record_directory::{Placement, ProtectionState};
use nv_stx_object_io::pipeline::engine::{GetRequest, VersionSelector};
use nv_stx_object_io::pipeline::get::{GetEngine, ReadScopes};
use nv_stx_object_io::pipeline::read::ReadConfig;
use nv_stx_object_io::pipeline::reclaim::{
    DeadSegment, OrphanClock, Orphans, apply_sweep, plan_sweep,
};
use nv_stx_types::generation::ExecutionGeneration;

use super::super::super::super::super::{Snaps, store_scope_only};
use super::*;
use crate::exec::peer_client::fetch::FETCH_EXCHANGE_MS;
use crate::exec::reprotect::convert::{ConvertStaged, ConvertToCopies, Next};
use crate::exec::reprotect::ec_rebuild::EcRebuild;

/// A second node of the coordinator's server, added after the PUT (a server with two DPUs).
const SIB: [u8; 16] = [0x95; 16];

/// The clock the retire stamps (ms).
const NOW_MS: u64 = 1_000;

/// The convert step of the stripe's owner, the coordinator, for `ec4p2-server1` stripes under that target.
fn converter(io: Arc<dyn RebuildIo>) -> ConvertToCopies {
    ConvertToCopies::new(
        node(COORD),
        (
            ProtectionPolicyId::Ec4p2Server1,
            ProtectionPolicyId::Ec4p2Server1,
        ),
        crate::ec::tests::test_coder(),
        io,
        Arc::new(|| NOW_MS),
    )
}

fn rebuilder(b: &Bed6) -> EcRebuild {
    step(b.io(ctx()))
}

/// E3 at S = 3 (2, 2, 2) with [`SIB`] added on the coordinator's server: members 0, 1 on the coordinator, 2, 3 on the
/// first peer, 4, 5 (parity) on the second.
fn bed3(tag: &str, sib: bool) -> Bed6 {
    let grow: &[[u8; 16]] = if sib { &[SIB] } else { &[] };
    let b = bed_grown(tag, 2, grow);
    assert_eq!(
        b.members_on(COORD),
        vec![0, 1],
        "harness: 0, 1 on the coordinator"
    );
    assert_eq!(b.members_on(b.holder_of(2)), vec![2, 3]);
    assert_eq!(b.members_on(b.holder_of(4)), vec![4, 5]);
    b
}

/// The physical server of node `n` (the bed's own map, [`SIB`] on the coordinator's server): the oracle every
/// invariant below counts with, independent of the step's view.
fn srv(b: &Bed6, n: [u8; 16]) -> ServerId {
    b.c.server_of(&node(if n == SIB { COORD } else { n }))
}

/// `f` with [`SIB`] bound to `server` in its snapshot (`None`: unknown).
fn bind_sib(mut f: Facts, server: Option<ServerId>) -> Facts {
    if let Some(v) = f.snapshot.nodes.iter_mut().find(|x| x.node == node(SIB)) {
        v.server = server;
    }
    f
}

/// The 3-server facts: `lost` lost, [`SIB`] (when present) on the coordinator's server.
fn facts3(b: &Bed6, lost: &[[u8; 16]]) -> Facts {
    bind_sib(b.lose_all(lost), Some(b.c.server_of(&node(COORD))))
}

/// The node a placement names.
fn node_of_p(p: &Placement) -> [u8; 16] {
    p.node_id.as_slice().try_into().unwrap()
}

/// E3 at S = 3 (2, 2, 2) with ONE node per server, the coordinator with `pools` pools: members 0, 1 on the coordinator,
/// 2, 3 on the first peer, 4, 5 (parity) on the second.
fn bed1(tag: &str, pools: u8) -> Bed6 {
    let b = bed_with(tag, 2, pools, &[]);
    assert_eq!(
        b.members_on(COORD),
        vec![0, 1],
        "harness: 0, 1 on the coordinator"
    );
    assert_eq!(b.members_on(b.holder_of(2)), vec![2, 3]);
    assert_eq!(b.members_on(b.holder_of(4)), vec![4, 5]);
    b
}

/// The coordinator's pools the PUT left without a member.
fn free_pools(b: &Bed6) -> Vec<DriveId> {
    let used: BTreeSet<DriveId> = b.receipts.iter().map(|r| r.locator.pool_id).collect();
    b.c.coord
        .pools
        .iter()
        .map(|(p, _)| *p)
        .filter(|p| !used.contains(p))
        .collect()
}

/// Whether placement `p` is live under `f`, by the facts themselves: its node live and not absent, its pool Active.
fn placed_live(f: &Facts, p: &Placement) -> bool {
    let n = node(node_of_p(p));
    f.live.contains(&n)
        && !f.absent.contains(&n)
        && f.snapshot.pools.iter().any(|q| {
            q.node == n
                && q.pool.as_bytes().as_slice() == p.pool_id.as_slice()
                && q.state == PoolState::Active
        })
}

/// The metadata of the bed with every stripe row as `unit` has it, at its stored key.
fn md_of(b: &Bed6, unit: &Unit) -> Mem {
    let md = Mem::default();
    *md.rows.lock().unwrap() = b.md.rows.lock().unwrap().clone();
    {
        let mut rows = md.rows.lock().unwrap();
        let mut n = 0;
        for (k, e) in b.md.keyed_rows_of::<RecordDirectoryEntry>() {
            if let Some(u) = unit.rows.iter().find(|u| u.row.record_id == e.record_id) {
                let mut body = Vec::new();
                nv_stx_metadata::authority::Record::encode_body(&u.row, &mut body).unwrap();
                rows.get_mut(&k).unwrap().1 = body;
                n += 1;
            }
        }
        assert_eq!(
            n,
            unit.rows.len(),
            "harness: every stripe row as the unit has it"
        );
    }
    md
}

/// The stored bytes of `row`'s placement `p`, read back from the node it names.
fn read_placement(b: &Bed6, row: &RecordDirectoryEntry, p: usize) -> Vec<u8> {
    let pl = &row.placements[p];
    let r = DurabilityReceipt {
        record_id: RecordId::from_bytes(row.record_id.as_slice().try_into().unwrap()).unwrap(),
        security_domain: SecurityDomainId::from_bytes(
            row.security_domain.as_slice().try_into().unwrap(),
        )
        .unwrap(),
        locator: decode_locator(&pl.locator).unwrap(),
        stored_length: row.stored_length,
        logical_length: row.logical_length,
        ..b.receipts[0].clone()
    };
    read_member(&b.rt, b.node_of(node_of_p(pl)), &r)
}

/// The whole object read by node `at`'s real GET engine over the rows of `unit` (every other row as published), its
/// fetcher reaching every node no session marks dead; `Err` names the GET's error.
fn get_at(b: &Bed6, at: [u8; 16], unit: &Unit) -> Result<Vec<u8>, String> {
    let md = md_of(b, unit);
    let ledger: Ledger = Arc::new(Mutex::new(Vec::new()));
    let calls = b
        .c
        .nodes()
        .iter()
        .enumerate()
        .filter(|(_, n)| n.node != at)
        .map(|(i, n)| {
            (
                n.node,
                Box::new(HolderCall {
                    c: Arc::clone(&b.c),
                    holder: i,
                    rt: Arc::clone(&b.rt),
                    session: PeerSession::new(ServiceRole::Storage, node(at), key(), negotiated()),
                    key: key(),
                    stream: 1,
                    ledger: Arc::clone(&ledger),
                    faults: Arc::new(Faults::default()),
                }) as Box<dyn FetchCall + Send>,
            )
        })
        .collect();
    let fetcher: Arc<dyn MemberFetcher> = Arc::new(PeerMemberFetcher::with_exchange_ms(
        node(at),
        HolderConn {
            me: at,
            calls,
            dead: Arc::clone(&b.wire.dead),
        },
        1,
        scope_of(),
        minter(),
        FETCH_EXCHANGE_MS,
    ));
    let n = b.node_of(at);
    // the GET's warnings, from every thread of its runtime: the evidence of a refused GET
    let log = WarnLog::default();
    let w = log.clone();
    let dispatch = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish(),
    );
    let d = dispatch.clone();
    let get_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .on_thread_start(move || {
            GET_LOG.with(|g| *g.borrow_mut() = Some(tracing::dispatcher::set_default(&d)));
        })
        .build()
        .unwrap();
    let _here = tracing::dispatcher::set_default(&dispatch);
    let got = get_rt.block_on(async {
        let slots = HostPool::new(PoolConfig {
            slots: 8,
            slot_bytes: crate::pools::GET_SLOT_BYTES,
            align: 64,
        })
        .unwrap();
        let engine = GetEngine::start(
            Snaps(md, None),
            Arc::clone(&n.set),
            slots,
            ReadConfig {
                read_workers: 2,
                verify_workers: 2,
                decode_workers: 1,
                depth: 4,
                max_streams: 2,
                readahead: 2,
                respawn: nv_stx_object_io::pipeline::stage::DEFAULT_RESPAWN,
            },
        );
        assert!(engine.set_parity_coder(crate::ec::tests::test_coder()));
        assert!(engine.set_member_fetcher(fetcher));
        let own = ctx();
        let pools = pool_data(&n.pools);
        let scopes = ReadScopes::new(
            pools.iter().map(|p| store_scope_only(p, &own)).collect(),
            pools.iter().map(|p| p.id).collect(),
        )
        .unwrap();
        let req = put_req(LEN as u64, b"s4e/across");
        let get = GetRequest {
            bucket: req.bucket,
            key: req.key.clone(),
            version: VersionSelector::Current,
            range: None.into(),
        };
        let mut g = engine
            .get(ctx(), &get, scopes, ExecutionGeneration::new(1).unwrap())
            .await
            .map_err(|e| format!("open: {e:?}"))?;
        let mut got = Vec::new();
        while let Some(item) = g.next().await {
            got.extend_from_slice(item.map_err(|e| format!("read: {e:?}"))?.view());
        }
        Ok::<Vec<u8>, String>(got)
    });
    // the evidence of a refused GET: every fetch it made (holder, records, accepted, windows posted)
    got.map_err(|e| {
        format!(
            "{e}; fetches: {:?}; warnings:\n{}",
            ledger.lock().unwrap(),
            String::from_utf8_lossy(&log.0.lock().unwrap())
        )
    })
}

thread_local! {
    /// Each GET runtime thread's log dispatcher, held for the thread's life.
    static GET_LOG: std::cell::RefCell<Option<tracing::dispatcher::DefaultGuard>> =
        const { std::cell::RefCell::new(None) };
}

/// A log sink shared by the GET runtime's threads.
#[derive(Clone, Default)]
struct WarnLog(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for WarnLog {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The invariants every step of every run is held to (module doc), with what they compare against.
struct Watch {
    /// Each data member's original bytes, read from its holder before the loss.
    originals: Vec<Vec<u8>>,
    /// The PUT's body digest.
    body: Vec<u8>,
    /// Each data member's (live placements, live servers) at the last check.
    prev: Vec<(usize, usize)>,
    /// The node whose GET is checked.
    reader: [u8; 16],
    checks: usize,
}

impl Watch {
    fn new(b: &Bed6, reader: [u8; 16]) -> Self {
        Self {
            originals: (0..4)
                .map(|i| read_member(&b.rt, b.node_of(b.holder_of(i)), &b.receipts[i]))
                .collect(),
            body: sha(&body_of(LEN)),
            prev: vec![(0, 0); 4],
            reader,
            checks: 0,
        }
    }

    /// Data member `i`'s (live placements, live servers) in `u` under `f`, by the bed's own server map; a placement on a
    /// pool that is not Active in `f` is not live (M2).
    fn live_of(b: &Bed6, f: &Facts, u: &Unit, i: usize) -> (Vec<usize>, BTreeSet<ServerId>) {
        let at: Vec<usize> = (0..u.rows[i].row.placements.len())
            .filter(|p| placed_live(f, &u.rows[i].row.placements[*p]))
            .collect();
        let servers = at
            .iter()
            .map(|p| srv(b, node_of_p(&u.rows[i].row.placements[*p])))
            .collect();
        (at, servers)
    }

    fn check(&mut self, b: &Bed6, f: &Facts, u: &Unit, label: &str) {
        self.checks += 1;
        let retiring = u.rows[4..]
            .iter()
            .any(|r| r.row.protection_state == ProtectionState::Retiring as i32);
        for i in 0..4 {
            let (at, servers) = Self::live_of(b, f, u, i);
            // (ii) no data member's live placements or live servers ever drop
            assert!(
                at.len() >= self.prev[i].0 && servers.len() >= self.prev[i].1,
                "{label}: member {i} live count dropped: {:?} -> {:?}",
                self.prev[i],
                (at.len(), servers.len())
            );
            self.prev[i] = (at.len(), servers.len());
            // (i) once parity is Retiring, every data member is on two distinct live servers
            assert!(
                !retiring || servers.len() >= 2,
                "{label}: parity Retiring while member {i} is on {} live servers",
                servers.len()
            );
            // every live placement a row names is its member's bytes
            for p in at {
                assert_eq!(
                    sha(&read_placement(b, &u.rows[i].row, p)),
                    sha(&self.originals[i]),
                    "{label}: member {i} placement {p} sha256-equal to the original"
                );
            }
        }
        // (iii) no acknowledged byte is unrecoverable: the GET is the body
        let got = get_at(b, self.reader, u).unwrap_or_else(|e| panic!("{label}: GET: {e}"));
        assert_eq!(
            sha(&got),
            self.body,
            "{label}: GET sha256-equal to the body"
        );
    }
}

/// Where a run "crashes" in the action of that index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Boundary {
    /// The stage is durable (pinned); the process dies before the commit's re-check: nothing abandoned.
    Staged,
    /// The engine refuses after the stage (a lost CAS) and abandons it; no restart.
    Abandoned,
    /// The re-check and its one probe passed; the process dies before the commit.
    Probed,
    /// The writes committed; the process dies before anything else.
    Committed,
}

/// What one committed action did.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Did {
    Copy {
        member: usize,
        to: [u8; 16],
        decoded: bool,
    },
    Retire,
}

/// A restart: every target's stage pins dropped (what a crashed coordinator held is no longer pinned).
fn restart(b: &Bed6) {
    for n in b.c.nodes() {
        n.target.expire_pins();
    }
}

/// Drives the convert step on `u` in `f` until it no longer applies, as S6r part 2's engine will, checking `w` at every
/// step; with `crash`, the action of that index stops at that boundary once and the run resumes (module doc).
fn convert_all(
    b: &Bed6,
    f: &Facts,
    u: &mut Unit,
    w: &mut Watch,
    crash: Option<(usize, Boundary)>,
) -> Vec<Did> {
    convert_all_with(b, f, u, w, crash, true)
}

/// [`convert_all`] with the coordinator's local write offered only when `local`.
fn convert_all_with(
    b: &Bed6,
    f: &Facts,
    u: &mut Unit,
    w: &mut Watch,
    crash: Option<(usize, Boundary)>,
    local: bool,
) -> Vec<Did> {
    let srt = step_rt();
    let mut s = converter(b.io_local(ctx(), local));
    let mut crash = crash;
    let mut done: Vec<Did> = Vec::new();
    w.check(b, f, u, "start");
    loop {
        if !s.applies(u, &f.view(5)) {
            break;
        }
        assert!(done.len() < 12, "the conversion ends: {done:?}");
        let n = done.len();
        let hit = |c: &Option<(usize, Boundary)>, at: Boundary| *c == Some((n, at));
        let label = format!("action {n}");
        let v = f.view(5);
        let staged = srt.block_on(s.stage(u, &v)).expect("staged");
        let before = u.clone();
        let target = match &staged {
            ConvertStaged::Copy(c) => {
                let t = *c.target.node.as_bytes();
                // the target: a live node, never a lost one, on a server without a live copy; this node only through
                // its own write, on an Active pool of it holding no placement of the member, one holding no placement
                // of the stripe whenever it has one (the peer rule)
                assert!(f.live.contains(&node(t)), "{label}: target {t:?}");
                assert_eq!(
                    t == COORD,
                    c.is_local(),
                    "{label}: local exactly on this node"
                );
                if t == COORD {
                    let used: BTreeSet<Vec<u8>> = u
                        .rows
                        .iter()
                        .flat_map(|r| &r.row.placements)
                        .map(|p| p.pool_id.clone())
                        .collect();
                    let tp = c.target.pool.to_vec();
                    assert!(
                        u.rows[c.member]
                            .row
                            .placements
                            .iter()
                            .all(|p| node_of_p(p) != COORD && p.pool_id != tp),
                        "{label}: never a second copy of the member on this node"
                    );
                    let free_left = f.snapshot.pools.iter().any(|p| {
                        p.node == node(COORD)
                            && p.state == PoolState::Active
                            && !used.contains(p.pool.as_bytes().as_slice())
                    });
                    assert!(
                        !free_left || !used.contains(&tp),
                        "{label}: a pool holding no placement of the stripe while there is one"
                    );
                }
                let (_, servers) = Watch::live_of(b, f, u, c.member);
                assert!(!servers.contains(&srv(b, t)), "{label}: a new live server");
                // the staged copy is the member's original bytes, pinned on its target until the commit
                let back = read_member(&b.rt, b.node_of(t), &c.receipt);
                assert_eq!(
                    sha(&back),
                    sha(&w.originals[c.member]),
                    "{label}: copy sha256"
                );
                assert!(
                    b.pins_of(t).is_pinned(c.receipt.record_id),
                    "{label}: pinned"
                );
                Some(t)
            }
            ConvertStaged::Retire => None,
        };
        assert!(b.probes().is_empty(), "{label}: no probe before the commit");
        let copy_of = match &staged {
            ConvertStaged::Copy(c) => Some(c.member),
            ConvertStaged::Retire => None,
        };
        if hit(&crash, Boundary::Staged) {
            drop(staged);
            restart(b);
            s = converter(b.io_local(ctx(), local));
            crash = None;
            // the crashed coordinator's copy is named by no row, and no longer pinned: its target's sweep may take it
            if let (Some(t), Some(m)) = (target, copy_of) {
                let record = before.rows[m].key.record;
                assert!(!b.pins_of(t).is_pinned(record), "{label}: unpinned");
                assert!(
                    u.rows[m].row.placements.iter().all(|p| node_of_p(p) != t),
                    "{label}: named by no row"
                );
            }
            w.check(b, f, u, &format!("{label}: crashed after the stage"));
            continue;
        }
        if hit(&crash, Boundary::Abandoned) {
            s.abandon(staged);
            match (target, copy_of) {
                // a local copy's pin is released: its sweep may take it
                (Some(COORD), Some(m)) => assert!(
                    !b.pins_of(COORD).is_pinned(before.rows[m].key.record),
                    "{label}: unpinned"
                ),
                (Some(t), _) => {
                    assert_eq!(b.last_stage_state(t), Some(state::ABANDONED), "{label}")
                }
                _ => {}
            }
            crash = None;
            w.check(b, f, u, &format!("{label}: abandoned"));
            continue;
        }
        s.recheck(u, &staged, &f.view(5))
            .unwrap_or_else(|e| panic!("{label}: recheck {:?}", e.code()));
        assert_eq!(
            b.probes(),
            target
                .filter(|t| *t != COORD)
                .map(|t| vec![t])
                .unwrap_or_default(),
            "{label}: a peer copy probed exactly once, a local copy or a retire never"
        );
        if hit(&crash, Boundary::Probed) {
            drop(staged);
            restart(b);
            s = converter(b.io_local(ctx(), local));
            crash = None;
            w.check(b, f, u, &format!("{label}: crashed after the probe"));
            continue;
        }
        let writes = s.writes(u, &staged, &f.view(5)).expect("writes");
        let did = match &staged {
            ConvertStaged::Copy(c) => {
                assert_eq!(writes.len(), 1, "{label}: one write");
                let (old, new) = (
                    &before.rows[c.member].row.placements,
                    &writes[0].next.placements,
                );
                assert_eq!(new.len(), old.len() + 1, "{label}: a placement added");
                assert_eq!(
                    &new[..old.len()],
                    &old[..],
                    "{label}: none removed or changed"
                );
                assert_eq!(node_of_p(&new[old.len()]), target.unwrap());
                Did::Copy {
                    member: c.member,
                    to: target.unwrap(),
                    decoded: c.decoded,
                }
            }
            ConvertStaged::Retire => Did::Retire,
        };
        apply(u, &writes);
        done.push(did);
        w.check(b, f, u, &label);
        if hit(&crash, Boundary::Committed) {
            drop(staged);
            restart(b);
            s = converter(b.io_local(ctx(), local));
            crash = None;
            w.check(b, f, u, &format!("{label}: crashed after the commit"));
        }
    }
    done
}

/// The end state of a conversion: parity `Retiring` at the clock, every data member on two distinct live servers
/// (`f`), field 16 `(below_policy, distinct, tolerated)` = `want` on every data row; nothing more applies.
fn assert_converted(b: &Bed6, f: &Facts, u: &Unit, want: (bool, u32, u32)) {
    for r in &u.rows[4..] {
        assert_eq!(r.row.protection_state, ProtectionState::Retiring as i32);
        assert_eq!(r.row.retiring_since_ts, Some(NOW_MS));
        assert_eq!(r.row.placements.len(), 1, "parity placements untouched");
    }
    for (i, r) in u.rows[..4].iter().enumerate() {
        assert_eq!(Watch::live_of(b, f, u, i).1.len(), 2, "member {i}");
        assert_eq!(
            r.row.coverage,
            Some(coverage_of(want.0, want.1, want.2)),
            "member {i}"
        );
        assert_eq!(r.row.stripe.as_ref().unwrap().member_count, 6);
        assert_eq!(r.row.protection_state, ProtectionState::Protected as i32);
    }
    assert!(
        !converter(b.io(ctx())).applies(u, &f.view(5)),
        "converted: nothing applies"
    );
}

/// ALLOW (DESIGN §3.7 step 4 (c), the lost-member case): E3 on 3 servers (2, 2, 2); the server holding DATA members 2
/// and 3 dies. The rebuild has no target (no server takes a third member) and the stripe tolerates 0, so the
/// coordinator converts it: members 0 and 1 (its own, read locally, no fetch) get one copy each on the parity server;
/// members 2 and 3, decoded from the 4 live members, land on BOTH survivors (the coordinator's server through its
/// second node, and the parity server), each copy its own stage, probe and CAS; the parity is retired LAST. End: every
/// data member on 2 live servers, field 16 distinct 2, tolerating 1, below policy; GET sha256-equal. Then ONE more
/// server goes down, either survivor: the GET (from the other) is still sha256-equal, without the parity.
#[test]
fn s432_s6e_convert_allow_3_servers_a_lost_data_server_lands_on_both_survivors() {
    let b = bed3("s6ec-allow3", true);
    let lost = b.holder_of(2);
    let parity = b.holder_of(4);
    let mut w = Watch::new(&b, COORD);
    let f = facts3(&b, &[lost]);
    let mut u = b.unit();
    assert!(
        !rebuilder(&b).applies(&u, &f.view(5)),
        "the rebuild has no target"
    );
    b.ledger.lock().unwrap().clear();
    let done = convert_all(&b, &f, &mut u, &mut w, None);
    assert_eq!(done.len(), 7, "{done:?}");
    assert_eq!(done[6], Did::Retire, "the parity is retired last");
    let copies: Vec<(usize, [u8; 16], bool)> = done[..6]
        .iter()
        .map(|d| match d {
            Did::Copy {
                member,
                to,
                decoded,
            } => (*member, *to, *decoded),
            Did::Retire => panic!("{done:?}"),
        })
        .collect();
    assert_eq!(copies[0], (0, parity, false), "member 0 read locally");
    assert_eq!(copies[1], (1, parity, false));
    for m in [2, 3] {
        let of: Vec<_> = copies.iter().filter(|c| c.0 == m).collect();
        assert_eq!(of.len(), 2, "member {m}: two copies");
        let to: BTreeSet<[u8; 16]> = of.iter().map(|c| c.1).collect();
        assert_eq!(
            to,
            [SIB, parity].into_iter().collect(),
            "member {m}: both survivors"
        );
        assert!(of[0].2 && !of[1].2, "member {m}: decoded once, then copied");
    }
    assert_converted(&b, &f, &u, (true, 2, 1));
    // ONE more server down: the parity server (then the coordinator's server reads 2, 3 from its second node)
    b.wire.dead.lock().unwrap().push(parity);
    assert_eq!(
        sha(&get_at(&b, COORD, &u).unwrap()),
        w.body,
        "parity server down"
    );
    // or the coordinator's server (both its nodes): the parity server reads every data member locally
    b.wire.dead.lock().unwrap().retain(|n| *n != parity);
    b.wire.dead.lock().unwrap().extend([COORD, SIB]);
    assert_eq!(
        sha(&get_at(&b, parity, &u).unwrap()),
        w.body,
        "coordinator's server down"
    );
    // PRESERVE: below the stripe floor the retire turns the parity Retiring and writes no field 16; (M1) every data row
    // is still written, unchanged, at its read revision
    let mut pre = b.unit();
    for (i, r) in u.rows.iter().enumerate().take(4) {
        pre.rows[i].row.placements = r.row.placements.clone();
    }
    let low = converter(b.io(ctx()))
        .writes(&pre, &ConvertStaged::Retire, &f.view(4))
        .expect("retire at floor 4");
    assert_eq!(low.len(), 6, "every row of the stripe");
    assert!(low.iter().all(|w| w.next.coverage.is_none()));
    for (i, r) in pre.rows.iter().enumerate() {
        let w = low.iter().find(|w| w.key.record == r.key.record).unwrap();
        assert_eq!(w.expected, r.revision, "row {i}: its read revision");
        assert_eq!(
            w.next == r.row,
            i < 4,
            "row {i}: data unchanged, parity Retiring"
        );
    }
}

/// ALLOW (S4.32 S6e (c) part 2, XO ruling of 24 November 2026: the owner-local copy): E3 on 3 servers with ONE node per
/// server, the coordinator with two pools beyond its two members; the server holding data members 2 and 3 dies. Members
/// 0 and 1 get one copy each on the parity server (C4); members 2 and 3, decoded once, land on BOTH survivors: the
/// parity server through C4, and the OWNER's server through its own write on one of its pools holding no placement of
/// the stripe (each local copy on its own free pool, pinned until its CAS, never probed); the parity is retired LAST.
/// End: every data member on 2 live servers, field 16 distinct 2, tolerating 1, below policy; GET sha256-equal at every
/// step; then with either survivor down, from the other; no pin left.
#[test]
fn s432_s6e_convert_allow_3_servers_one_node_each_the_owner_copies_locally() {
    let b = bed1("s6ec-local", 4);
    let free = free_pools(&b);
    assert_eq!(free.len(), 2, "harness: two free pools on the coordinator");
    let lost = b.holder_of(2);
    let parity = b.holder_of(4);
    let f = b.lose(lost);
    let mut u = b.unit();
    assert!(
        !rebuilder(&b).applies(&u, &f.view(5)),
        "the rebuild has no target"
    );
    let mut w = Watch::new(&b, COORD);
    let done = convert_all(&b, &f, &mut u, &mut w, None);
    assert_eq!(done.len(), 7, "{done:?}");
    assert_eq!(done[6], Did::Retire, "the parity is retired last");
    let copies: Vec<(usize, [u8; 16], bool)> = done[..6]
        .iter()
        .map(|d| match d {
            Did::Copy {
                member,
                to,
                decoded,
            } => (*member, *to, *decoded),
            Did::Retire => panic!("{done:?}"),
        })
        .collect();
    assert_eq!(copies[0], (0, parity, false), "member 0 read locally");
    assert_eq!(copies[1], (1, parity, false));
    for m in [2, 3] {
        let of: Vec<_> = copies.iter().filter(|c| c.0 == m).collect();
        assert_eq!(of.len(), 2, "member {m}: two copies");
        let to: BTreeSet<[u8; 16]> = of.iter().map(|c| c.1).collect();
        assert_eq!(
            to,
            [COORD, parity].into_iter().collect(),
            "member {m}: both survivors, the owner's own node one"
        );
        assert!(of[0].2 && !of[1].2, "member {m}: decoded once, then copied");
    }
    // each local copy on its own free pool
    let local: BTreeSet<DriveId> = [2, 3]
        .iter()
        .map(|m| {
            let p = u.rows[*m]
                .row
                .placements
                .iter()
                .find(|p| node_of_p(p) == COORD)
                .unwrap();
            p.pool_id.as_slice().try_into().unwrap()
        })
        .collect();
    assert_eq!(local, free.iter().copied().collect(), "the two free pools");
    assert_converted(&b, &f, &u, (true, 2, 1));
    assert_eq!(b.pins_of(COORD).stage_pins().pinned(), 0, "no pin left");
    // ONE more server down: the parity server (the coordinator reads 2 and 3 from its own copies)
    b.wire.dead.lock().unwrap().push(parity);
    assert_eq!(
        sha(&get_at(&b, COORD, &u).unwrap()),
        w.body,
        "parity server down"
    );
    // or the coordinator's: the parity server reads every data member locally
    b.wire.dead.lock().unwrap().retain(|n| *n != parity);
    b.wire.dead.lock().unwrap().push(COORD);
    assert_eq!(
        sha(&get_at(&b, parity, &u).unwrap()),
        w.body,
        "coordinator's server down"
    );
}

/// ALLOW (S4.32 S6e (c) part 2, the XO's required case at a realistic pool count): E3 on 3 servers with ONE node per
/// server, the coordinator with 3 pools (one beyond its two members), then with only its 2: the data server dies and
/// the stripe converts FULLY. Members 0 and 1 get a copy on the parity server; members 2 and 3, decoded once, land on
/// the parity server and on the owner's own pools by the peer rule (a pool holding no placement of the stripe while
/// there is one, then one holding another member's record: a converted stripe is counted per server). Parity retired
/// last; field 16 distinct 2, tolerating 1, below policy; GET sha256-equal at every step and with either survivor down;
/// no pin left.
#[test]
fn s432_s6e_convert_allow_3_servers_one_node_each_3_or_2_pools_converts_fully() {
    for pools in [3u8, 2] {
        let b = bed1(&format!("s6ec-local{pools}"), pools);
        let free = free_pools(&b);
        assert_eq!(free.len(), usize::from(pools - 2), "harness: {pools} pools");
        let lost = b.holder_of(2);
        let parity = b.holder_of(4);
        let f = b.lose(lost);
        let mut u = b.unit();
        assert!(
            !rebuilder(&b).applies(&u, &f.view(5)),
            "{pools}: the rebuild has no target"
        );
        let mut w = Watch::new(&b, COORD);
        let done = convert_all(&b, &f, &mut u, &mut w, None);
        assert_eq!(done.len(), 7, "{pools}: {done:?}");
        assert_eq!(done[6], Did::Retire, "{pools}: the parity is retired last");
        for m in [2, 3] {
            let to: BTreeSet<[u8; 16]> = done
                .iter()
                .filter_map(|d| match d {
                    Did::Copy { member, to, .. } if *member == m => Some(*to),
                    _ => None,
                })
                .collect();
            assert_eq!(
                to,
                [COORD, parity].into_iter().collect(),
                "{pools}: member {m} on both survivors"
            );
        }
        // with a free pool, the first local copy took it
        let local: Vec<Vec<u8>> = done
            .iter()
            .filter_map(|d| match d {
                Did::Copy { member, to, .. } if *to == COORD => Some(
                    u.rows[*member]
                        .row
                        .placements
                        .iter()
                        .find(|p| node_of_p(p) == COORD)
                        .unwrap()
                        .pool_id
                        .clone(),
                ),
                _ => None,
            })
            .collect();
        assert_eq!(local.len(), 2, "{pools}: two local copies");
        if let Some(fp) = free.first() {
            assert_eq!(local[0], fp.to_vec(), "{pools}: the free pool first");
        }
        assert_converted(&b, &f, &u, (true, 2, 1));
        assert_eq!(
            b.pins_of(COORD).stage_pins().pinned(),
            0,
            "{pools}: no pin left"
        );
        b.wire.dead.lock().unwrap().push(parity);
        assert_eq!(
            sha(&get_at(&b, COORD, &u).unwrap()),
            w.body,
            "{pools}: parity server down"
        );
        b.wire.dead.lock().unwrap().retain(|n| *n != parity);
        b.wire.dead.lock().unwrap().push(COORD);
        assert_eq!(
            sha(&get_at(&b, parity, &u).unwrap()),
            w.body,
            "{pools}: coordinator's server down"
        );
    }
}

/// CRASH (XO MAJOR: durability), the one-node-per-server case, crashed at each boundary of EACH local copy (between its
/// fdatasync and its CAS: after the write, after the pin's confirm; after the CAS; and an abandon after the write), one
/// run per (copy, boundary): the run resumes from the rows with a new step instance, converts the stripe completely,
/// holds every invariant at every step, and leaves no pin.
#[test]
fn s432_s6e_convert_crash_around_each_local_copy_resumes() {
    let b = bed1("s6ec-local-crash", 4);
    let lost = b.holder_of(2);
    let f = b.lose(lost);
    let fresh = b.unit();
    let mut u = fresh.clone();
    let mut w = Watch::new(&b, COORD);
    let done = convert_all(&b, &f, &mut u, &mut w, None);
    let local: Vec<usize> = done
        .iter()
        .enumerate()
        .filter(|(_, d)| matches!(d, Did::Copy { to, .. } if *to == COORD))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(local.len(), 2, "harness: two local copies: {done:?}");
    for boundary in [
        Boundary::Staged,
        Boundary::Abandoned,
        Boundary::Probed,
        Boundary::Committed,
    ] {
        for &n in &local {
            let mut u = fresh.clone();
            let mut w = Watch::new(&b, COORD);
            let run = convert_all(&b, &f, &mut u, &mut w, Some((n, boundary)));
            assert_eq!(run, done, "{boundary:?} at {n}: the same conversion");
            assert_converted(&b, &f, &u, (true, 2, 1));
            assert!(w.checks >= 9, "{boundary:?} at {n}: checked every step");
            assert_eq!(
                b.pins_of(COORD).stage_pins().pinned(),
                0,
                "{boundary:?} at {n}: no pin outlives its run"
            );
        }
    }
}

/// One pass of the coordinator's reclaim sweep (object-io `plan_sweep`, then `apply_sweep` on each proposal) over its
/// pool `pool`, against the bed's metadata with the stripe rows as `u` has them, its pins in the coordinator's
/// `LiveLeases`, grace 0 (a moved copy or an orphan that is not pinned is due at its first sighting). Returns the
/// segments proposed, each of them unlinked.
fn sweep(b: &Bed6, u: &Unit, pool: DriveId) -> Vec<DeadSegment> {
    let md = md_of(b, u);
    let ctx = ctx();
    let pd = pool_data(&b.c.coord.pools)
        .into_iter()
        .find(|p| p.id == pool)
        .unwrap();
    let read = store_scope_only(&pd, &ctx);
    let rc = crate::exec::serve::reclaim_scope(&pd.allocations, &ctx, CAP).unwrap();
    let clock = OrphanClock::default();
    let o = Orphans {
        live: b.pins_of(COORD),
        clock: &clock,
        grace_ms: 0,
    };
    let scope = MetadataScope::for_maintenance(
        &ctx,
        Deadline::after(
            std::time::Instant::now(),
            std::time::Duration::from_secs(60),
        ),
    );
    b.rt.block_on(async {
        let plan = plan_sweep(&md, &*b.c.coord.set, &scope, &read, SWEEP_MS, 0, Some(o))
            .await
            .unwrap();
        for d in &plan {
            assert!(
                apply_sweep(&md, &*b.c.coord.set, &scope, &rc, d, SWEEP_MS, 0, Some(o))
                    .await
                    .unwrap(),
                "a proposal is unlinked under the lock: {d:?}"
            );
        }
        plan
    })
}

/// The sweep's clock (ms).
const SWEEP_MS: u64 = 1_000_000;

/// Whether `receipt`'s record still reads back from node `n`, SHA-256-equal to `want`.
fn reads_back(b: &Bed6, n: [u8; 16], receipt: &DurabilityReceipt, want: &[u8]) -> bool {
    let c = ctx();
    let sc = c.scope();
    let scope = StoreScope {
        capability: tid(0x99),
        tenant: sc.tenant,
        namespace: sc.namespace,
        allocation: AllocationId::from_bytes(receipt.locator.allocation_id).unwrap(),
        allocation_generation: 1,
        ops: StoreOps::READ,
        writer_epoch: None,
    };
    let mut buf = vec![0u8; usize::try_from(receipt.stored_length).unwrap() + 4096];
    b.rt.block_on(b.node_of(n).set.read_record(
        &scope,
        ReadRequest {
            record_id: receipt.record_id,
            security_domain: receipt.security_domain,
            locator: receipt.locator,
            range: None,
        },
        &mut buf,
    ))
    .is_ok_and(|got| {
        sha(&got.payload[..usize::try_from(receipt.logical_length).unwrap()]) == sha(want)
    })
}

/// DENY/PRESERVE (the owner-local copy and this node's reclaim sweep, XO ruling (A)): on the one-node-per-server bed,
/// the coordinator's real sweep (plan and apply over its real CP-014 pool) runs between each local copy's write and
/// its CAS.
/// - DENY: the copy, written and pinned but named by no row (a MOVED copy to the sweep), is never proposed nor
///   unlinked; it reads back sha256-equal; after its CAS (the row names it) neither.
/// - DENY (a lost pin at commit): the next local copy's pin lapses before its commit: the re-check refuses (no probe,
///   nothing written), the engine abandons, and the sweep then DOES take that copy (oracle: the sweep sees and unlinks
///   what is not pinned; the copy no longer reads back).
/// - PRESERVE: a copy abandoned straight after its write is taken the same way; the next attempt converts the stripe
///   fully, and a sweep after the retire takes nothing a row names (every local copy reads back, the GET sha256-equal).
#[test]
fn s432_s6e_convert_local_copy_is_kept_from_the_sweep_until_its_cas_and_taken_once_abandoned() {
    let b = bed1("s6ec-local-sweep", 4);
    let lost = b.holder_of(2);
    let f = b.lose(lost);
    let mut u = b.unit();
    let w = Watch::new(&b, COORD);
    let s = converter(b.io(ctx()));
    let srt = step_rt();
    let stage = |u: &Unit| {
        let v = f.view(5);
        srt.block_on(s.stage(u, &v)).expect("staged")
    };
    let commit = |u: &mut Unit, staged: &ConvertStaged| {
        s.recheck(u, staged, &f.view(5)).expect("recheck");
        let writes = s.writes(u, staged, &f.view(5)).expect("writes");
        apply(u, &writes);
    };
    let local = |staged: &ConvertStaged| match staged {
        ConvertStaged::Copy(c) if c.is_local() => {
            Some((c.member, c.target.pool, c.receipt.clone()))
        }
        _ => None,
    };
    // every action up to the first local copy
    let first = loop {
        let staged = stage(&u);
        if local(&staged).is_some() {
            break staged;
        }
        commit(&mut u, &staged);
    };
    b.probes();
    let (m1, pool1, r1) = local(&first).unwrap();
    assert!(
        b.pins_of(COORD).is_pinned(r1.record_id),
        "pinned from the write"
    );
    assert!(
        reads_back(&b, COORD, &r1, &w.originals[m1]),
        "the copy is the member"
    );
    for p in free_pools(&b) {
        let taken = sweep(&b, &u, p);
        assert!(
            taken.iter().all(|d| !d.records.contains(&r1.record_id)),
            "DENY: the pinned copy is never swept: {taken:?}"
        );
    }
    assert!(
        reads_back(&b, COORD, &r1, &w.originals[m1]),
        "after the sweep"
    );
    commit(&mut u, &first);
    assert!(b.probes().is_empty(), "a local copy is never probed");
    drop(first);
    assert!(
        !b.pins_of(COORD).is_pinned(r1.record_id),
        "released after its CAS"
    );
    assert!(sweep(&b, &u, pool1).is_empty(), "named by its row: kept");
    assert!(
        reads_back(&b, COORD, &r1, &w.originals[m1]),
        "after the CAS"
    );
    // every action up to the next local copy
    let second = loop {
        let staged = stage(&u);
        if local(&staged).is_some() {
            break staged;
        }
        commit(&mut u, &staged);
    };
    b.probes();
    let (m2, pool2, r2) = local(&second).unwrap();
    assert_ne!(
        pool2, pool1,
        "a pool holding no placement of the stripe, while there is one"
    );
    // DENY: the pin lapses before the commit: refused, nothing written, no probe
    let ConvertStaged::Copy(c) = &second else {
        panic!("a local copy")
    };
    c.expire_local_pin();
    assert!(
        s.recheck(&u, &second, &f.view(5)).is_err(),
        "a lost pin refuses"
    );
    assert!(b.probes().is_empty(), "no probe");
    // the engine writes nothing after a refused re-check and abandons
    s.abandon(second);
    // ... and the sweep takes the unpinned copy
    let taken = sweep(&b, &u, pool2);
    assert!(
        taken.iter().any(|d| d.records.contains(&r2.record_id)),
        "the unpinned copy is swept: {taken:?}"
    );
    assert!(!reads_back(&b, COORD, &r2, &w.originals[m2]), "unlinked");
    // PRESERVE: an abandon straight after the write leaves it to the sweep too
    let third = stage(&u);
    let (m3, pool3, r3) = local(&third).expect("the same local copy again");
    assert_eq!((m3, pool3), (m2, pool2));
    assert!(reads_back(&b, COORD, &r3, &w.originals[m3]));
    s.abandon(third);
    let taken = sweep(&b, &u, pool3);
    assert!(
        taken.iter().any(|d| d.records.contains(&r3.record_id)),
        "the abandoned copy is swept: {taken:?}"
    );
    assert!(!reads_back(&b, COORD, &r3, &w.originals[m3]), "unlinked");
    // the next attempt converts the stripe fully
    while s.applies(&u, &f.view(5)) {
        let staged = stage(&u);
        commit(&mut u, &staged);
    }
    b.probes();
    assert_converted(&b, &f, &u, (true, 2, 1));
    for p in free_pools(&b) {
        assert!(sweep(&b, &u, p).is_empty(), "nothing a row names is swept");
    }
    for m in [2, 3] {
        let row = &u.rows[m].row;
        let at = row
            .placements
            .iter()
            .position(|p| node_of_p(p) == COORD)
            .unwrap();
        assert_eq!(
            sha(&read_placement(&b, row, at)),
            sha(&w.originals[m]),
            "member {m}'s local copy"
        );
    }
    assert_eq!(sha(&get_at(&b, COORD, &u).unwrap()), w.body, "GET");
}

/// The engine's ONE transaction over `store` (each write at its expected revision, all or none): `Err` names the first
/// write whose row moved on since the read.
fn cas(store: &mut Unit, writes: &[CasWrite]) -> Result<(), usize> {
    for (i, w) in writes.iter().enumerate() {
        let u = store
            .rows
            .iter()
            .find(|u| u.key.record == w.key.record)
            .unwrap();
        if u.revision != w.expected {
            return Err(i);
        }
    }
    apply(store, writes);
    Ok(())
}

/// DENY (S4.32 S6e (c) M1, durability): below the record floor that lets a stripe row carry field 16, the retire still
/// writes EVERY data row it relies on, unchanged, at its read revision, so a concurrent writer that removes a data
/// placement between the read and the commit makes the retire's transaction fail (the parity stays `Protected`).
/// PRESERVE: on unchanged rows the same writes commit and retire exactly the parity.
#[test]
fn s432_s6e_convert_m1_a_retire_below_the_floor_fails_on_a_data_row_changed_since_the_read() {
    let b = bed3("s6ec-m1", true);
    let parity = b.holder_of(4);
    let f = facts3(&b, &[b.holder_of(2)]);
    let mut u = b.unit();
    copies_only(&b, &f, &mut u);
    let s = converter(b.io(ctx()));
    assert_eq!(s.next(&u, &f.view(4)), Some(Next::Retire));
    s.recheck(&u, &ConvertStaged::Retire, &f.view(4))
        .expect("ready");
    let writes = s.writes(&u, &ConvertStaged::Retire, &f.view(4)).unwrap();
    assert_eq!(writes.len(), 6, "every row of the stripe");
    // a concurrent writer drops member 0's copy on the parity server after the read
    let mut store = u.clone();
    store.rows[0]
        .row
        .placements
        .retain(|p| node_of_p(p) != parity);
    store.rows[0].revision += 1;
    assert_eq!(cas(&mut store, &writes), Err(0), "the retire's CAS fails");
    assert!(
        store.rows[4..]
            .iter()
            .all(|r| r.row.protection_state == ProtectionState::Protected as i32),
        "the parity is kept"
    );
    // PRESERVE
    let mut same = u.clone();
    cas(&mut same, &writes).expect("unchanged rows commit");
    for (i, r) in same.rows.iter().enumerate() {
        assert_eq!(
            r.row.protection_state == ProtectionState::Retiring as i32,
            i >= 4,
            "row {i}"
        );
        assert_eq!(r.row.placements, u.rows[i].row.placements, "row {i}");
    }
    assert!(b.probes().is_empty());
}

/// DENY (S4.32 S6e (c) M2, durability): every data member copied, but member 0's copy on the parity server sits on a
/// pool that is Failed in the FRESH view (its node live): it is not counted, so the retire is refused in the re-check
/// and in the writes, the step's next action is never the retire (no target is left for member 0: the parity is
/// kept), and the oracle counts member 0 on one live server. The same with the pool absent from the snapshot. A
/// staged copy whose source placement's pool fails before the commit is refused at its re-check, before its probe.
/// PRESERVE: with the pool Active the retire is ready.
#[test]
fn s432_s6e_convert_m2_a_copy_on_a_failed_pool_is_not_counted() {
    let b = bed3("s6ec-m2", true);
    let lost = b.holder_of(2);
    let parity = b.holder_of(4);
    let f = facts3(&b, &[lost]);
    let mut u = b.unit();
    copies_only(&b, &f, &mut u);
    let s = converter(b.io(ctx()));
    assert_eq!(s.next(&u, &f.view(5)), Some(Next::Retire), "PRESERVE");
    let p0 = u.rows[0]
        .row
        .placements
        .iter()
        .find(|p| node_of_p(p) == parity)
        .unwrap()
        .pool_id
        .clone();
    let mut failed = facts3(&b, &[lost]);
    for p in failed.snapshot.pools.iter_mut() {
        if p.node == node(parity) && p.pool.as_bytes().as_slice() == p0.as_slice() {
            p.state = PoolState::Failed;
        }
    }
    let mut absent = facts3(&b, &[lost]);
    absent
        .snapshot
        .pools
        .retain(|p| !(p.node == node(parity) && p.pool.as_bytes().as_slice() == p0.as_slice()));
    for (case, fresh) in [("failed", &failed), ("absent", &absent)] {
        assert_eq!(
            Watch::live_of(&b, fresh, &u, 0).1.len(),
            1,
            "{case}: oracle"
        );
        assert!(
            s.recheck(&u, &ConvertStaged::Retire, &fresh.view(5))
                .is_err(),
            "{case}: re-check"
        );
        assert!(
            s.writes(&u, &ConvertStaged::Retire, &fresh.view(5))
                .is_err(),
            "{case}: writes"
        );
        assert_ne!(
            s.next(&u, &fresh.view(5)),
            Some(Next::Retire),
            "{case}: kept"
        );
    }
    // a staged copy (member 0's, from the coordinator's pool) whose source pool fails before the commit
    let fresh_unit = b.unit();
    let v = f.view(5);
    let staged = step_rt()
        .block_on(s.stage(&fresh_unit, &v))
        .expect("staged");
    let ConvertStaged::Copy(c) = &staged else {
        panic!("a copy first")
    };
    assert_eq!(c.member, 0);
    let src = c.live_at_pass[0];
    let mut gone = facts3(&b, &[lost]);
    for p in gone.snapshot.pools.iter_mut() {
        if p.node == src.0 && *p.pool.as_bytes() == src.1 {
            p.state = PoolState::Failed;
        }
    }
    assert!(s.recheck(&fresh_unit, &staged, &gone.view(5)).is_err());
    assert!(b.probes().is_empty(), "before any probe");
    s.abandon(staged);
}

/// ALLOW (#4127 review M1, XO MAJOR): as the 3-server case, with the lost data server's node gone from the snapshot
/// (neither it nor its pools named, so its server is unknown). The rebuild still has no target, and ConvertToCopies
/// still converts the stripe fully (7 actions, the parity retired last; field 16 distinct 2, tolerating 1, below
/// policy): the forgotten node stops neither step.
#[test]
fn s432_s6e_convert_allow_3_servers_the_lost_node_missing_from_the_snapshot_still_converts() {
    let b = bed3("s6ec-allow3f", true);
    let lost = b.holder_of(2);
    let mut w = Watch::new(&b, COORD);
    let mut f = facts3(&b, &[lost]);
    f.snapshot.nodes.retain(|x| x.node != node(lost));
    f.snapshot.pools.retain(|p| p.node != node(lost));
    let mut u = b.unit();
    assert!(
        !rebuilder(&b).applies(&u, &f.view(5)),
        "the rebuild has no target"
    );
    b.ledger.lock().unwrap().clear();
    let done = convert_all(&b, &f, &mut u, &mut w, None);
    assert_eq!(done.len(), 7, "{done:?}");
    assert_eq!(done[6], Did::Retire, "the parity is retired last");
    assert_converted(&b, &f, &u, (true, 2, 1));
}

/// The 4-server facts of [`s432_s6e_convert_allow_4_servers_2_2_1_1_losing_a_2_pool_server`]: the node holding data
/// members 2 and 3 lost, and each one-member survivor's spare pool not Active (so the rebuild has no target).
fn facts4(b: &Bed6) -> (Facts, [u8; 16]) {
    let lost = b.holder_of(2);
    let mut f = b.lose(lost);
    let used: BTreeSet<DriveId> = b.receipts.iter().map(|r| r.locator.pool_id).collect();
    let (x, y) = singles(b);
    for p in f.snapshot.pools.iter_mut() {
        if (p.node == node(x) || p.node == node(y)) && !used.contains(p.pool.as_bytes()) {
            p.state = PoolState::Failed;
        }
    }
    (f, lost)
}

/// ALLOW (DESIGN §3.7 step 4 (c), "4 servers with pools 2, 2, 1, 1 losing a 2-pool server"): the peer holding data
/// members 2 and 3 is lost and the one-member survivors have no spare pool, so the rebuild has no target (PRESERVE:
/// with the spare pools Active it has one, and the convert step does not apply). The coordinator converts: its own
/// members get a copy on a one-member survivor; 2 and 3, decoded, land on two of the survivors without a live copy (the
/// one-member survivors through C4, or the owner's own server through its local write on a pool holding no placement
/// of the member: S6e (c) part 2's peer rule); the parity is retired last. Field 16: the data on 3 distinct servers, tolerating 1, below policy. GET sha256-equal at every step,
/// and with one more survivor down.
#[test]
fn s432_s6e_convert_allow_4_servers_2_2_1_1_losing_a_2_pool_server() {
    let b = bed6("s6ec-allow4", false);
    let (f, lost) = facts4(&b);
    let mut u = b.unit();
    // PRESERVE: with the spare pools Active the rebuild restores the EC layout, and this step stays out
    let open = b.lose(lost);
    assert!(
        rebuilder(&b).applies(&u, &open.view(5)),
        "the rebuild's stripe"
    );
    assert!(
        !converter(b.io(ctx())).applies(&u, &open.view(5)),
        "not converted"
    );
    assert!(!rebuilder(&b).applies(&u, &f.view(5)), "no rebuild target");
    let mut w = Watch::new(&b, COORD);
    let done = convert_all(&b, &f, &mut u, &mut w, None);
    assert_eq!(done.len(), 7, "{done:?}");
    assert_eq!(done[6], Did::Retire);
    let (x, y) = singles(&b);
    let own = b.members_on(COORD);
    for d in &done[..6] {
        let Did::Copy { member, to, .. } = d else {
            panic!("{done:?}")
        };
        // the owner's own members onto a one-member survivor; a lost member also onto the owner's server (locally)
        assert!(
            *to == x || *to == y || (*to == COORD && !own.contains(member)),
            "member {member}: onto a survivor without a live copy, got {to:?}"
        );
    }
    for m in [2, 3] {
        let to: BTreeSet<[u8; 16]> = done
            .iter()
            .filter_map(|d| match d {
                Did::Copy { member, to, .. } if *member == m => Some(*to),
                _ => None,
            })
            .collect();
        assert_eq!(to.len(), 2, "member {m}: two copies on two survivors");
    }
    assert_converted(&b, &f, &u, (true, 3, 1));
    b.wire.dead.lock().unwrap().push(x);
    assert_eq!(
        sha(&get_at(&b, COORD, &u).unwrap()),
        w.body,
        "one more survivor down"
    );
}

/// CRASH (XO MAJOR: durability), the 3-server case, crashed at each `boundary` of EVERY action (each copy, and the
/// retire), one run per action: the run resumes from the rows with a new step instance, converts the stripe completely,
/// and holds every invariant at every step (module doc). Returns the actions of each run.
fn crash_runs(tag: &str, boundary: Boundary) {
    let b = bed3(tag, true);
    let lost = b.holder_of(2);
    let f = facts3(&b, &[lost]);
    let fresh = b.unit();
    for n in 0..7 {
        let mut u = fresh.clone();
        let mut w = Watch::new(&b, COORD);
        let done = convert_all(&b, &f, &mut u, &mut w, Some((n, boundary)));
        assert_eq!(done.len(), 7, "{boundary:?} at {n}: {done:?}");
        assert_eq!(done[6], Did::Retire, "{boundary:?} at {n}: parity last");
        assert_converted(&b, &f, &u, (true, 2, 1));
        assert!(w.checks >= 9, "{boundary:?} at {n}: checked every step");
    }
}

/// CRASH: after each stage (durable and pinned on its target, never committed): the rows are unchanged, the copy is
/// named by no row, and the restart stages the action again. Includes the decoded members' stages.
#[test]
fn s432_s6e_convert_crash_after_each_stage_resumes() {
    crash_runs("s6ec-crash-staged", Boundary::Staged);
}

/// CRASH: after each re-check and its one probe (before the commit), the retire's included (between the last decode
/// and the parity retire): nothing is written; the restart resumes.
#[test]
fn s432_s6e_convert_crash_after_each_probe_resumes() {
    crash_runs("s6ec-crash-probed", Boundary::Probed);
}

/// CRASH: after each commit (each copy's CAS, and the retire's): the restart resumes from the rows as written (after
/// the retire: nothing is left to do).
#[test]
fn s432_s6e_convert_crash_after_each_commit_resumes() {
    crash_runs("s6ec-crash-committed", Boundary::Committed);
}

/// The engine refuses after each stage (a lost CAS) and abandons it: the target's stage is `Abandoned`, nothing is
/// written, and the next invocation stages the action again.
#[test]
fn s432_s6e_convert_abandon_after_each_stage_resumes() {
    crash_runs("s6ec-crash-abandoned", Boundary::Abandoned);
}

/// DENY: the step does not apply, and nothing is read or staged, when the stripe still tolerates a server (nothing
/// lost), when the rebuild has a target (4 servers, spare pools Active), or when fewer than `k` members are live (two
/// of 3 servers lost: refused and logged, never acted on; the rebuild cannot either).
#[test]
fn s432_s6e_convert_deny_applies_only_to_an_exposed_decodable_stripe() {
    let b = bed6("s6ec-deny", false);
    let u = b.unit();
    let s = converter(b.io(ctx()));
    assert!(
        !s.applies(&u, &b.lose_all(&[]).view(5)),
        "nothing lost: tolerates 1"
    );
    let open = b.lose(b.holder_of(2));
    assert!(!s.applies(&u, &open.view(5)), "the rebuild has a target");
    let b3 = bed3("s6ec-deny3", true);
    let u3 = b3.unit();
    let two = facts3(&b3, &[b3.holder_of(2), b3.holder_of(4)]);
    let s3 = converter(b3.io(ctx()));
    assert!(!s3.applies(&u3, &two.view(5)), "fewer than k live");
    assert!(!rebuilder(&b3).applies(&u3, &two.view(5)));
    let v = two.view(5);
    let e = step_rt().block_on(s3.stage(&u3, &v)).expect_err("refused");
    assert_eq!(e.code(), nv_stx_errors::io::IO_ADMISSION_REJECTED);
    assert!(b.ledger.lock().unwrap().is_empty() && b3.ledger.lock().unwrap().is_empty());
    assert!(b.wire.stages.lock().unwrap().is_empty() && b3.wire.stages.lock().unwrap().is_empty());
}

/// Runs the convert step on `u` until its next action is the retire (every copy committed), returning the unit as it
/// was before the last copy.
fn copies_only(b: &Bed6, f: &Facts, u: &mut Unit) -> Unit {
    let srt = step_rt();
    let s = converter(b.io(ctx()));
    let mut prev = u.clone();
    while let Some(Next::Copy { .. }) = s.next(u, &f.view(5)) {
        let v = f.view(5);
        let staged = srt.block_on(s.stage(u, &v)).expect("staged");
        s.recheck(u, &staged, &f.view(5)).expect("recheck");
        let writes = s.writes(u, &staged, &f.view(5)).unwrap();
        prev = u.clone();
        apply(u, &writes);
    }
    b.probes();
    prev
}

/// DENY (the retire's precondition, SEAM-05 INV-IO-35): with one data member on a single live server (the rows before
/// its last copy), the retire is refused in the re-check AND in the writes, with no probe, and the rows are unchanged;
/// with every copy written but the parity server absent in the FRESH view (its placements still listed, never counted)
/// it is refused too. ALLOW beside it: the same rows and a view with the parity server live pass, and the writes turn
/// exactly the parity rows Retiring.
#[test]
fn s432_s6e_convert_deny_retire_while_a_data_member_has_one_live_server() {
    let b = bed3("s6ec-retire", true);
    let lost = b.holder_of(2);
    let parity = b.holder_of(4);
    let f = facts3(&b, &[lost]);
    let mut u = b.unit();
    let short = copies_only(&b, &f, &mut u);
    let s = converter(b.io(ctx()));
    assert_eq!(
        s.next(&short, &f.view(5))
            .map(|n| matches!(n, Next::Copy { .. })),
        Some(true)
    );
    assert!(
        s.recheck(&short, &ConvertStaged::Retire, &f.view(5))
            .is_err(),
        "re-check"
    );
    assert!(
        s.writes(&short, &ConvertStaged::Retire, &f.view(5))
            .is_err(),
        "writes"
    );
    let gone = facts3(&b, &[lost, parity]);
    assert!(
        s.recheck(&u, &ConvertStaged::Retire, &gone.view(5))
            .is_err(),
        "absent placements"
    );
    assert!(s.writes(&u, &ConvertStaged::Retire, &gone.view(5)).is_err());
    assert!(b.probes().is_empty(), "a retire never probes");
    b.wire.dead.lock().unwrap().retain(|n| *n != parity);
    assert_eq!(s.next(&u, &f.view(5)), Some(Next::Retire));
    s.recheck(&u, &ConvertStaged::Retire, &f.view(5))
        .expect("ready");
    let writes = s.writes(&u, &ConvertStaged::Retire, &f.view(5)).unwrap();
    let retired: Vec<usize> = writes
        .iter()
        .filter(|w| w.next.protection_state == ProtectionState::Retiring as i32)
        .map(|w| {
            u.rows
                .iter()
                .position(|r| r.key.record == w.key.record)
                .unwrap()
        })
        .collect();
    assert_eq!(retired, vec![4, 5], "exactly the parity rows");
}

/// DENY (the owner's own server with NO qualifying target; part 2 converts every case with one: [`bed1`]): E3 on 3
/// servers with ONE node per server, the data server lost.
/// - Without a local write (a node that offers none), and with a second node on the owner's server whose server binding
///   is UNKNOWN (never a target, SEAM-11 INV-TOP-04): the owner converts what C4 can reach (members 0 and 1 on the
///   parity server, members 2 and 3 their first, decoded copy there too); their second copy could only go to the
///   owner's own server, so the step stops applying with the parity NOT retired, every member at or above its live
///   count and the GET sha256-equal at every step.
/// - A local copy landed (3 pools: on the free one), then its pool is Failed in the view: the member it holds is on one
///   live server again, and the owner is named by its row (never a second copy of one member on one node), so it has
///   no target: the step converts what else it can and keeps the parity; the retire is refused.
#[test]
fn s432_s6e_convert_deny_no_qualifying_local_pool_keeps_the_parity() {
    for (tag, sib) in [("s6ec-own-nolocal", false), ("s6ec-own-unknown", true)] {
        let b = bed3(tag, sib);
        let lost = b.holder_of(2);
        let parity = b.holder_of(4);
        let f = bind_sib(b.lose(lost), None);
        let mut u = b.unit();
        let mut w = Watch::new(&b, COORD);
        let done = convert_all_with(&b, &f, &mut u, &mut w, None, false);
        assert_eq!(done.len(), 4, "{tag}: {done:?}");
        assert!(
            done.iter()
                .all(|d| matches!(d, Did::Copy { to, .. } if *to == parity)),
            "{tag}: {done:?}"
        );
        assert!(
            u.rows[4..]
                .iter()
                .all(|r| r.row.protection_state == ProtectionState::Protected as i32)
        );
        for i in [2, 3] {
            assert_eq!(
                Watch::live_of(&b, &f, &u, i).1.len(),
                1,
                "{tag}: member {i}"
            );
        }
    }
    // a local copy's pool Failed after its CAS
    let b = bed1("s6ec-own-failed", 3);
    let lost = b.holder_of(2);
    let f = b.lose(lost);
    let mut u = b.unit();
    let s = converter(b.io(ctx()));
    let srt = step_rt();
    let (m, pool) = loop {
        let v = f.view(5);
        let staged = srt.block_on(s.stage(&u, &v)).expect("staged");
        s.recheck(&u, &staged, &f.view(5)).expect("recheck");
        let writes = s.writes(&u, &staged, &f.view(5)).expect("writes");
        apply(&mut u, &writes);
        if let ConvertStaged::Copy(c) = &staged
            && c.is_local()
        {
            break (c.member, c.target.pool);
        }
    };
    b.probes();
    assert_eq!(free_pools(&b), vec![pool], "harness: on the free pool");
    let mut failed = b.lose(lost);
    for p in failed.snapshot.pools.iter_mut() {
        if p.node == node(COORD) && *p.pool.as_bytes() == pool {
            p.state = PoolState::Failed;
        }
    }
    let mut w = Watch::new(&b, COORD);
    let done = convert_all(&b, &failed, &mut u, &mut w, None);
    assert!(!done.contains(&Did::Retire), "{done:?}");
    assert!(
        u.rows[4..]
            .iter()
            .all(|r| r.row.protection_state == ProtectionState::Protected as i32),
        "the parity is kept"
    );
    assert_eq!(
        Watch::live_of(&b, &failed, &u, m).1.len(),
        1,
        "member {m} on one live server"
    );
    assert!(
        s.recheck(&u, &ConvertStaged::Retire, &failed.view(5))
            .is_err()
    );
    assert!(b.probes().is_empty());
}

/// DENY (SEAM-11 INV-TOP-41, #4068): a staged copy whose target's placement epoch moved, or one of the member's
/// placements live at the pass no longer live, is refused at the re-check before any probe; one whose pin lapsed is
/// refused by its ONE probe. Each is then abandoned (`Abandoned` on the target) and nothing is written. DENY (a receipt
/// that does not fit): a receipt naming another record, node or pool is never written.
#[test]
fn s432_s6e_convert_deny_recheck_pin_and_foreign_receipt() {
    let b = bed3("s6ec-commit", true);
    let lost = b.holder_of(2);
    let parity = b.holder_of(4);
    let f = facts3(&b, &[lost]);
    let u = b.unit();
    let s = converter(b.io(ctx()));
    let srt = step_rt();
    for case in ["epoch", "holder", "pin"] {
        let v = f.view(5);
        let staged = srt.block_on(s.stage(&u, &v)).expect("staged");
        let ConvertStaged::Copy(c) = &staged else {
            panic!("a copy first")
        };
        assert_eq!((c.member, *c.target.node.as_bytes()), (0, parity));
        match case {
            "epoch" => {
                let mut moved = facts3(&b, &[lost]);
                let t = moved
                    .snapshot
                    .nodes
                    .iter_mut()
                    .find(|x| x.node == node(parity))
                    .unwrap();
                t.placement_epoch = t.placement_epoch.next().unwrap();
                assert!(s.recheck(&u, &staged, &moved.view(5)).is_err());
                assert!(b.probes().is_empty(), "{case}: before any probe");
            }
            "holder" => {
                // the coordinator (member 0's live holder at the pass) shown absent in the fresh view
                let mut fresh = facts3(&b, &[lost]);
                fresh.live.remove(&node(COORD));
                assert!(s.recheck(&u, &staged, &fresh.view(5)).is_err());
                assert!(b.probes().is_empty(), "{case}: before any probe");
            }
            _ => {
                b.node_of(parity).target.expire_pins();
                assert!(s.recheck(&u, &staged, &f.view(5)).is_err());
                assert_eq!(b.probes(), vec![parity], "{case}: probed exactly once");
            }
        }
        s.abandon(staged);
        assert_eq!(b.last_stage_state(parity), Some(state::ABANDONED), "{case}");
    }
    let v = f.view(5);
    let mut staged = srt.block_on(s.stage(&u, &v)).expect("staged");
    let ConvertStaged::Copy(c) = &mut staged else {
        panic!("a copy")
    };
    let own = c.receipt.clone();
    c.receipt.record_id = b.receipts[1].record_id;
    assert!(s.writes(&u, &staged, &f.view(5)).is_err(), "another record");
    let ConvertStaged::Copy(c) = &mut staged else {
        panic!("a copy")
    };
    c.receipt = own.clone();
    c.receipt.node = node(SIB);
    assert!(s.writes(&u, &staged, &f.view(5)).is_err(), "another node");
    let ConvertStaged::Copy(c) = &mut staged else {
        panic!("a copy")
    };
    c.receipt = own.clone();
    c.receipt.locator.pool_id = b.receipts[0].locator.pool_id;
    assert!(s.writes(&u, &staged, &f.view(5)).is_err(), "another pool");
    let ConvertStaged::Copy(c) = &mut staged else {
        panic!("a copy")
    };
    c.receipt = own;
    assert_eq!(
        s.writes(&u, &staged, &f.view(5)).unwrap().len(),
        1,
        "PRESERVE: its own"
    );
    s.abandon(staged);
}

/// DENY (SEAM-14 INV-AUZ-31, isolation, the Repair fetch): once members 0 and 1 are copied, the next action decodes
/// member 2 from members fetched from the parity server; a step whose fetches are minted from another namespace's
/// context (same tenant, or another tenant) is refused by the holder (`IO_NOT_FOUND`, no window posted) and nothing is
/// staged. ALLOW beside it: the stripe's own namespace decodes and stages member 2, sha256-equal to its original.
#[test]
fn s432_s6e_convert_isolation_another_namespaces_repair_fetch_is_refused() {
    let b = bed3("s6ec-iso", true);
    let lost = b.holder_of(2);
    let f = facts3(&b, &[lost]);
    let mut u = b.unit();
    let original = read_member(&b.rt, b.node_of(lost), &b.receipts[2]);
    let srt = step_rt();
    let own = converter(b.io(ctx()));
    for _ in 0..2 {
        let v = f.view(5);
        let staged = srt.block_on(own.stage(&u, &v)).unwrap();
        own.recheck(&u, &staged, &f.view(5)).unwrap();
        let writes = own.writes(&u, &staged, &f.view(5)).unwrap();
        apply(&mut u, &writes);
    }
    b.probes();
    b.ledger.lock().unwrap().clear();
    let stages = b.wire.stages.lock().unwrap().len();
    let enc = || BucketEncryptionSummary {
        id: tid(0x0E),
        mode: EncryptionSummary::None,
        security_domain: tid(0x0F),
    };
    for other in [
        ctx_for(
            NamespaceScope {
                tenant: ctx().scope().tenant,
                namespace: tid(0x03),
            },
            enc(),
        ),
        ctx_for(
            NamespaceScope {
                tenant: tid(0x05),
                namespace: tid(0x06),
            },
            enc(),
        ),
    ] {
        let s = converter(b.io(other));
        let v = f.view(5);
        let e = srt.block_on(s.stage(&u, &v)).expect_err("refused");
        assert_eq!(e.code(), nv_stx_errors::io::IO_NOT_FOUND);
        let asked = std::mem::take(&mut *b.ledger.lock().unwrap());
        assert!(
            !asked.is_empty() && asked.iter().all(|a| !a.accepted && a.posted == 0),
            "{asked:?}"
        );
        assert_eq!(
            b.wire.stages.lock().unwrap().len(),
            stages,
            "nothing staged"
        );
    }
    let v = f.view(5);
    let staged = srt
        .block_on(own.stage(&u, &v))
        .expect("the own namespace stages");
    let ConvertStaged::Copy(c) = &staged else {
        panic!("a copy")
    };
    assert!(c.member == 2 && c.decoded);
    let asked = std::mem::take(&mut *b.ledger.lock().unwrap());
    assert!(!asked.is_empty() && asked.iter().all(|a| a.accepted && a.holder != lost));
    let back = read_member(&b.rt, b.node_of(*c.target.node.as_bytes()), &c.receipt);
    assert_eq!(sha(&back), sha(&original));
    own.abandon(staged);
}
