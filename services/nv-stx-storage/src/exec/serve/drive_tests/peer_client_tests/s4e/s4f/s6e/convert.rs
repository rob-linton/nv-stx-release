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
//! The 3-server case needs a second node on the coordinator's server ([`SIB`]): a copy goes through C4 only, never to
//! the owner's own node, so with one node per server the owner's server can take no copy (see
//! [`s432_s6e_convert_deny_owner_server_only_converts_what_it_can_and_keeps_the_parity`]).

use nv_stx_kernel::resources::buffers::{HostPool, PoolConfig};
use nv_stx_metadata::records::record_directory::ProtectionState;
use nv_stx_object_io::pipeline::engine::{GetRequest, VersionSelector};
use nv_stx_object_io::pipeline::get::{GetEngine, ReadScopes};
use nv_stx_object_io::pipeline::read::ReadConfig;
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
fn node_of_p(p: &nv_stx_metadata::records::record_directory::Placement) -> [u8; 16] {
    p.node_id.as_slice().try_into().unwrap()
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
    let md = Mem::default();
    *md.rows.lock().unwrap() = b.md.rows.lock().unwrap().clone();
    {
        // each stripe row as the unit has it, at its stored key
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

    /// Data member `i`'s (live placements, live servers) in `u` under `f`, by the bed's own server map.
    fn live_of(b: &Bed6, f: &Facts, u: &Unit, i: usize) -> (Vec<usize>, BTreeSet<ServerId>) {
        let live = |n: [u8; 16]| f.live.contains(&node(n)) && !f.absent.contains(&node(n));
        let at: Vec<usize> = (0..u.rows[i].row.placements.len())
            .filter(|p| live(node_of_p(&u.rows[i].row.placements[*p])))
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
    let srt = step_rt();
    let mut s = converter(b.io(ctx()));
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
                // the target: a live peer, never this node or a lost one, on a server without a live copy
                assert!(
                    t != COORD && f.live.contains(&node(t)),
                    "{label}: target {t:?}"
                );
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
            s = converter(b.io(ctx()));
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
            if let Some(t) = target {
                assert_eq!(b.last_stage_state(t), Some(state::ABANDONED), "{label}");
            }
            crash = None;
            w.check(b, f, u, &format!("{label}: abandoned"));
            continue;
        }
        s.recheck(u, &staged, &f.view(5))
            .unwrap_or_else(|e| panic!("{label}: recheck {:?}", e.code()));
        assert_eq!(
            b.probes(),
            target.map(|t| vec![t]).unwrap_or_default(),
            "{label}: a copy probed exactly once, a retire never"
        );
        if hit(&crash, Boundary::Probed) {
            drop(staged);
            restart(b);
            s = converter(b.io(ctx()));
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
            s = converter(b.io(ctx()));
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
    // PRESERVE: below the stripe floor the retire turns the parity Retiring and writes no field 16
    let mut pre = b.unit();
    for (i, r) in u.rows.iter().enumerate().take(4) {
        pre.rows[i].row.placements = r.row.placements.clone();
    }
    let low = converter(b.io(ctx()))
        .writes(&pre, &ConvertStaged::Retire, &f.view(4))
        .expect("retire at floor 4");
    assert_eq!(low.len(), 2, "only the parity rows");
    assert!(low.iter().all(|w| w.next.coverage.is_none()));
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
/// with the spare pools Active it has one, and the convert step does not apply). The coordinator converts: members 0
/// and 1 get a copy on a one-member survivor; 2 and 3, decoded, land on both one-member survivors; the parity is
/// retired last. Field 16: the data on 3 distinct servers, tolerating 1, below policy. GET sha256-equal at every step,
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
    for d in &done[..6] {
        let Did::Copy { member, to, .. } = d else {
            panic!("{done:?}")
        };
        assert!(
            *to == x || *to == y,
            "member {member}: onto a one-member survivor"
        );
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

/// DENY (the owner's own server, an open design point of part 1): E3 on 3 servers with ONE node per server, the data
/// server lost. The owner converts what C4 can reach: members 0 and 1 get their copy on the parity server, members 2
/// and 3 their first (decoded) copy there too; their second copy could only go to the owner's own node, which is never
/// a target, so the step stops applying with the parity NOT retired, every member at or above its live count and the
/// GET sha256-equal. The same holds with a second node on the owner's server whose server binding is UNKNOWN (never a
/// target, SEAM-11 INV-TOP-04).
#[test]
fn s432_s6e_convert_deny_owner_server_only_converts_what_it_can_and_keeps_the_parity() {
    for (tag, sib) in [("s6ec-own", false), ("s6ec-own-unknown", true)] {
        let b = bed3(tag, sib);
        let lost = b.holder_of(2);
        let parity = b.holder_of(4);
        let f = bind_sib(b.lose(lost), None);
        let mut u = b.unit();
        let mut w = Watch::new(&b, COORD);
        let done = convert_all(&b, &f, &mut u, &mut w, None);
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
