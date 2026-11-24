//! S4.32 slice S6e (b): the EC move step (`exec::reprotect::ec_move::EcMove`) over S6e (a)'s bed, in process. The
//! stripe is written by S4e's real PUT session and published; the cluster then GROWS (nodes on new servers, holding no
//! member) and the stripe's owner (the coordinator) moves members onto them: its own member read locally, a peer's
//! fetched from its holder's real S2f target with purpose `Repair`, each staged on a real C4 target that pins its
//! stages (the #4068 form). No decode anywhere. The EC gate stays closed: nothing here is reached from a product path.

use super::*;
use crate::exec::reprotect::ec_move::EcMove;

/// The three nodes a 3-server cluster grows by (each its own new server).
const GROW: [[u8; 16]; 3] = [SPARE5, [0x71; 16], [0x81; 16]];

/// The move step of the stripe's owner, the coordinator, for `ec4p2-server1` stripes under the namespace's `target`.
fn mover(io: Arc<dyn RebuildIo>, target: ProtectionPolicyId) -> EcMove {
    EcMove::new(node(COORD), (ProtectionPolicyId::Ec4p2Server1, target), io)
}

/// The node `unit`'s row `i` names (its one placement).
fn named(unit: &Unit, i: usize) -> [u8; 16] {
    unit.rows[i].row.placements[0]
        .node_id
        .as_slice()
        .try_into()
        .unwrap()
}

/// An independent oracle of field 16's server tolerance for a 4 + 2 stripe of `counts` members per server: the most
/// servers whose loss, the fullest first, still leaves `k = 4` members.
fn tolerated_oracle(counts: &[usize]) -> u32 {
    let mut c = counts.to_vec();
    c.sort_unstable_by(|a, b| b.cmp(a));
    let mut left: usize = c.iter().sum();
    let mut t = 0;
    for n in c {
        if left - n < 4 {
            break;
        }
        left -= n;
        t += 1;
    }
    t
}

/// What one committed move did: the member, its old holder, its target.
struct Moved {
    member: usize,
    from: [u8; 16],
    to: [u8; 16],
}

/// Runs the move step on `u` in `f` until it no longer applies (re-reading the unit between steps: each step's writes
/// applied at revision + 1), checking for each step: the moved bytes SHA-256-equal to `originals`; until the CAS the
/// row names the old copy, the old holder still holds it and the target pins the new one; the commit-time re-check
/// probes the target exactly once; the one write names the target and keeps the placement generation; field 16 as
/// written matches an independent count (the bed's server map) under `target`'s floor of 2 tolerated servers when
/// `server2`.
fn move_all(
    b: &Bed6,
    s: &EcMove,
    u: &mut Unit,
    f: &Facts,
    originals: &[Vec<u8>],
    server2: bool,
) -> Vec<Moved> {
    let srt = step_rt();
    let mut done: Vec<Moved> = Vec::new();
    while s.applies(u, &f.view(5)) {
        assert!(done.len() < 6, "a move never repeats");
        b.ledger.lock().unwrap().clear();
        let v = f.view(5);
        let staged = srt.block_on(s.stage(u, &v)).expect("staged");
        let i = staged.member;
        let from = named(u, i);
        let to = *staged.target.node.as_bytes();
        assert_eq!(from, b.holder_of(i), "a member moves at most once");
        assert!(to != COORD && to != from, "a peer target");
        // DESIGN §3.7 (b): only onto a server holding no member
        let target_server = b.c.server_of(&staged.target.node);
        assert!(
            (0..6).all(|j| b.c.server_of(&node(named(u, j))) != target_server),
            "the target's server holds no member"
        );
        // the read: local for the coordinator's own member (no fetch), else one Repair fetch from its holder
        let asked = std::mem::take(&mut *b.ledger.lock().unwrap());
        if from == COORD {
            assert!(
                asked.is_empty(),
                "a local member is never fetched: {asked:?}"
            );
        } else {
            assert_eq!(asked.len(), 1, "{asked:?}");
            assert!(asked[0].holder == from && asked[0].accepted && asked[0].posted > 0);
        }
        // the independent oracle: the target's stored bytes are the original member's
        let back = read_member(&b.rt, b.node_of(to), &staged.receipt);
        assert_eq!(sha(&back), sha(&originals[i]), "member {i} sha256-equal");
        // PRESERVE: until the CAS the row names the old copy, its holder still holds it, and the target pins the new
        assert_eq!(
            named(u, i),
            from,
            "the row names the old copy until the commit"
        );
        let old = read_member(&b.rt, b.node_of(from), &b.receipts[i]);
        assert_eq!(sha(&old), sha(&originals[i]), "the old copy is kept");
        assert!(b.pins_of(to).is_pinned(staged.receipt.record_id));
        assert!(b.probes().is_empty(), "no probe before the commit");
        s.recheck(u, &staged, &f.view(5))
            .expect("re-check and confirm");
        assert_eq!(b.probes(), vec![to], "probed exactly once, the target");
        let writes = s.writes(u, &staged, &f.view(5)).expect("writes");
        let w = writes
            .iter()
            .find(|w| w.key.record == staged.receipt.record_id)
            .expect("the moved row is written");
        assert_eq!(w.expected, u.rows[i].revision);
        let p = &w.next.placements;
        assert_eq!(p.len(), 1, "the placement swapped, never added beside");
        assert_eq!(p[0].node_id, to.to_vec());
        assert_eq!(p[0].pool_id, staged.target.pool.to_vec());
        assert_eq!(
            p[0].placement_generation, u.rows[i].row.placements[0].placement_generation,
            "the placement generation is kept"
        );
        apply(u, &writes);
        // SEAM-03 INV-MD-38: field 16 as written, against the bed's own server map
        let per = holding_spread(b, u, &[]);
        let counts: Vec<usize> = per.values().copied().collect();
        let tolerated = tolerated_oracle(&counts);
        let floor = if server2 { 2 } else { 1 };
        let want = coverage_of(
            tolerated < floor || per.len() < 3,
            u32::try_from(per.len()).unwrap(),
            tolerated,
        );
        for r in &u.rows {
            assert_eq!(
                r.row.coverage,
                Some(want.clone()),
                "field 16 after member {i}"
            );
            assert_eq!(r.row.stripe.as_ref().unwrap().member_count, 6);
        }
        done.push(Moved {
            member: i,
            from,
            to,
        });
    }
    done
}

/// Every member's original bytes, read from its holder before any move.
fn originals(b: &Bed6) -> Vec<Vec<u8>> {
    (0..6)
        .map(|i| read_member(&b.rt, b.node_of(b.holder_of(i)), &b.receipts[i]))
        .collect()
}

/// ALLOW (DESIGN §3.7 step 4 (b), the slice row's "6→7 growth ⇒ E3 rows moved to E6"): an E3 stripe written 2, 2, 2
/// on 3 servers; the cluster grows to 6 servers. Three move steps (the unit re-read between them) end one member per
/// server on 6 servers: the first moves the coordinator's own member (no fetch), the later ones a doubled peer's
/// (one Repair fetch each). Every moved member is SHA-256-equal to its original (read before any move), each step
/// probes once, and field 16 at the end says 6 distinct servers tolerating 2, not below `ec4p2-server2` (checked
/// against the bed's own server count). No row names an old copy any more: each is now its old holder's moved copy,
/// for its reclaim sweep after the grace.
#[test]
fn s432_s6e_allow_growth_moves_an_e3_stripe_to_e6() {
    let b = bed_grown("s6eb-e6", 2, &GROW);
    let mut u = b.unit();
    assert_eq!(spread(&b, &u), vec![2, 2, 2], "harness: E3 at S = 3");
    let originals = originals(&b);
    let f = b.lose_all(&[]);
    let s = mover(b.io(ctx()), ProtectionPolicyId::Ec4p2Server2);
    let done = move_all(&b, &s, &mut u, &f, &originals, true);
    assert_eq!(done.len(), 3, "three moves");
    assert_eq!(done[0].from, COORD, "the owner's own member moves first");
    assert!(done.iter().skip(1).all(|m| m.from != COORD));
    let to: BTreeSet<[u8; 16]> = done.iter().map(|m| m.to).collect();
    assert_eq!(to, GROW.into_iter().collect(), "one onto each new server");
    assert_eq!(spread(&b, &u), vec![1; 6], "E6: one member per server");
    let servers: BTreeSet<ServerId> = (0..6).map(|i| b.c.server_of(&node(named(&u, i)))).collect();
    assert_eq!(servers.len(), 6, "the independent server count");
    for r in &u.rows {
        assert_eq!(
            r.row.coverage,
            Some(coverage_of(false, 6, 2)),
            "E6 under ec4p2-server2"
        );
    }
    // the old copies are named by no row
    for m in &done {
        let old = &b.receipts[m.member];
        assert!(u.rows.iter().all(|r| r.row.placements.iter().all(|p| {
            p.node_id != m.from.to_vec() || p.pool_id != old.locator.pool_id.to_vec()
        })));
    }
    assert!(!s.applies(&u, &f.view(5)), "nothing left to move");
}

/// ALLOW (DESIGN §3.7 step 4 (b), a rebalance onto a joined server): E3 at S = 4 (2, 2, 1, 1), a fifth server joins:
/// ONE move off a doubled server, the coordinator's own member preferred (its bytes local: no fetch issued at all),
/// to 2, 1, 1, 1, 1 on 5 servers, tolerating 1 under `ec4p2-server1`; then nothing applies.
#[test]
fn s432_s6e_allow_rebalance_onto_a_joined_server_moves_the_local_member_without_a_fetch() {
    let b = bed6("s6eb-rebal", true);
    let mut u = b.unit();
    assert_eq!(spread(&b, &u), vec![1, 1, 2, 2]);
    let originals = originals(&b);
    let f = b.lose_all(&[]);
    let s = mover(b.io(ctx()), ProtectionPolicyId::Ec4p2Server1);
    let done = move_all(&b, &s, &mut u, &f, &originals, false);
    assert_eq!(done.len(), 1, "one move");
    assert_eq!(
        (done[0].from, done[0].to),
        (COORD, SPARE5),
        "the local member, onto the joined server"
    );
    assert_eq!(spread(&b, &u), vec![1, 1, 1, 1, 2]);
    for r in &u.rows {
        assert_eq!(r.row.coverage, Some(coverage_of(false, 5, 1)));
    }
}

/// DENY: the move does not apply when no move improves the spread (2, 2, 1, 1 with no empty server), when the only
/// empty server is absent or not eligible, or when a member is lost (PRESERVE: that stripe is the rebuild's, which
/// applies). Nothing is read or staged.
#[test]
fn s432_s6e_deny_move_needs_an_empty_eligible_server_and_every_member_live() {
    let b = bed6("s6eb-deny", false);
    let u = b.unit();
    let s = mover(b.io(ctx()), ProtectionPolicyId::Ec4p2Server1);
    assert!(!s.applies(&u, &b.lose_all(&[]).view(5)), "no empty server");
    let b = bed6("s6eb-deny-x", true);
    let u = b.unit();
    let s = mover(b.io(ctx()), ProtectionPolicyId::Ec4p2Server1);
    let mut off = b.lose_all(&[]);
    off.eligible.retain(|n| *n != node(SPARE5));
    assert!(
        !s.applies(&u, &off.view(5)),
        "the empty server not eligible"
    );
    let (lost_node, _) = singles(&b);
    let lost = b.lose(lost_node);
    assert!(!s.applies(&u, &lost.view(5)), "a member lost: not a move");
    assert!(
        step(b.io(ctx())).applies(&u, &lost.view(5)),
        "the rebuild's"
    );
    b.wire.dead.lock().unwrap().clear();
    let gone = b.lose(SPARE5);
    assert!(!s.applies(&u, &gone.view(5)), "the empty server absent");
    assert!(b.ledger.lock().unwrap().is_empty(), "nothing read");
    assert!(b.wire.stages.lock().unwrap().is_empty(), "nothing staged");
}

/// DENY (SEAM-11 INV-TOP-41): the target's placement epoch moved between the pass and the commit: the re-check refuses
/// before any probe, the stage is abandoned on the target, and the row still names the OLD placement (no write), whose
/// copy its holder still holds. DENY (#4068): the target's pin lapsed before the commit: the confirm probes exactly
/// once and refuses, the stage is abandoned, the old placement kept.
#[test]
fn s432_s6e_deny_move_epoch_moved_or_pin_lapsed_keeps_the_old_placement() {
    for lapse in [false, true] {
        let b = bed6(&format!("s6eb-commit-{lapse}"), true);
        let u = b.unit();
        let originals = originals(&b);
        let f = b.lose_all(&[]);
        let s = mover(b.io(ctx()), ProtectionPolicyId::Ec4p2Server1);
        let srt = step_rt();
        let v = f.view(5);
        let staged = srt.block_on(s.stage(&u, &v)).expect("staged");
        let (i, to) = (staged.member, *staged.target.node.as_bytes());
        assert_eq!(to, SPARE5);
        let from = named(&u, i);
        if lapse {
            b.node_of(to).target.expire_pins();
            assert!(
                !b.pins_of(to).is_pinned(staged.receipt.record_id),
                "the pin lapsed"
            );
            assert!(
                s.recheck(&u, &staged, &f.view(5)).is_err(),
                "refused at commit"
            );
            assert_eq!(b.probes(), vec![to], "probed exactly once");
        } else {
            let mut moved = Facts {
                snapshot: f.snapshot.clone(),
                live: f.live.clone(),
                absent: f.absent.clone(),
                eligible: f.eligible.clone(),
            };
            let t = moved
                .snapshot
                .nodes
                .iter_mut()
                .find(|x| x.node == node(to))
                .unwrap();
            t.placement_epoch = t.placement_epoch.next().unwrap();
            assert!(s.recheck(&u, &staged, &moved.view(5)).is_err(), "refused");
            assert!(b.probes().is_empty(), "refused before any probe");
        }
        s.abandon(staged);
        assert_eq!(b.last_stage_state(to), Some(state::ABANDONED), "abandoned");
        // the row as read names the old placement still (nothing was written), and its copy is intact
        assert_eq!(named(&u, i), from);
        assert_eq!(b.unit().rows[i].row, u.rows[i].row);
        let old = read_member(&b.rt, b.node_of(from), &b.receipts[i]);
        assert_eq!(sha(&old), sha(&originals[i]));
    }
}

/// DENY: a stage that never became durable (the target unreachable) is refused with nothing to write; a staged move's
/// receipt naming another record, node or pool is never written; the stage is then abandoned.
#[test]
fn s432_s6e_deny_move_never_durable_or_a_foreign_receipt_writes_nothing() {
    let b = bed6("s6eb-receipt", true);
    let u = b.unit();
    let f = b.lose_all(&[]);
    let s = mover(b.io(ctx()), ProtectionPolicyId::Ec4p2Server1);
    let srt = step_rt();
    // the view still shows the target eligible, but no session reaches it
    b.wire.dead.lock().unwrap().push(SPARE5);
    let v = f.view(5);
    assert!(
        srt.block_on(s.stage(&u, &v)).is_err(),
        "never durable: refused"
    );
    assert!(b.probes().is_empty());
    b.wire.dead.lock().unwrap().clear();
    let v = f.view(5);
    let mut staged = srt.block_on(s.stage(&u, &v)).expect("staged");
    let own = staged.receipt.clone();
    staged.receipt.record_id = b.receipts[(staged.member + 1) % 6].record_id;
    assert!(s.writes(&u, &staged, &f.view(5)).is_err(), "another record");
    staged.receipt = own.clone();
    staged.receipt.node = node(COORD);
    assert!(s.writes(&u, &staged, &f.view(5)).is_err(), "another node");
    staged.receipt = own.clone();
    staged.receipt.locator.pool_id = b.receipts[0].locator.pool_id;
    assert!(s.writes(&u, &staged, &f.view(5)).is_err(), "another pool");
    staged.receipt = own;
    s.abandon(staged);
    assert_eq!(b.last_stage_state(SPARE5), Some(state::ABANDONED));
}

/// DENY (SEAM-14 INV-AUZ-31, isolation, the fetched-member path): after the coordinator's own member moved, the next
/// move's member is a peer's, fetched from its holder; a move whose fetch is minted from another namespace's context
/// (of the same tenant, or of another tenant) is refused by the holder (`IO_NOT_FOUND`, no window posted) and nothing
/// is staged. ALLOW beside it: the stripe's own namespace's move fetches it once and stages it, SHA-256-equal.
#[test]
fn s432_s6e_isolation_another_namespaces_move_fetch_is_refused_and_nothing_is_staged() {
    let b = bed_grown("s6eb-iso", 3, &[SPARE5, [0x71; 16]]);
    let mut u = b.unit();
    let originals = originals(&b);
    let f = b.lose_all(&[]);
    let s = mover(b.io(ctx()), ProtectionPolicyId::Ec4p2Server1);
    let srt = step_rt();
    // the first move: the coordinator's own member
    let v = f.view(5);
    let staged = srt.block_on(s.stage(&u, &v)).expect("staged");
    assert_eq!(named(&u, staged.member), COORD);
    s.recheck(&u, &staged, &f.view(5)).unwrap();
    let w = s.writes(&u, &staged, &f.view(5)).unwrap();
    apply(&mut u, &w);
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
        let s = mover(b.io(other), ProtectionPolicyId::Ec4p2Server1);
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
        .block_on(s.stage(&u, &v))
        .expect("the own namespace's move stages");
    let from = named(&u, staged.member);
    assert_ne!(from, COORD, "a peer's member");
    let asked = std::mem::take(&mut *b.ledger.lock().unwrap());
    assert!(asked.len() == 1 && asked[0].holder == from && asked[0].accepted);
    let back = read_member(
        &b.rt,
        b.node_of(*staged.target.node.as_bytes()),
        &staged.receipt,
    );
    assert_eq!(sha(&back), sha(&originals[staged.member]));
    s.abandon(staged);
}
