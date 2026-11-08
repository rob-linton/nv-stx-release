//! CT-TEL-35 unit half, WP-D3-21 slice 2: the four review MEDs on slice 1, rulings S1-S4 (SEAM-18 §3.21;
//! INV-TEL-09, INV-TEL-26, INV-TEL-27).
//!
//! - S1, resume paging: the widest view the intake can build encodes within one page; a view's edges take the
//!   per-view limit and refuse one more with no state change; a ring larger than a page is returned oldest first in
//!   pages with `more`, each next cursor naming the first entry not returned, with no entry lost or repeated.
//! - S2, skip watermark: the reviewer's scenario (anchor at k0, a null-cursor resume gives the k0 cursor, 100 s idle)
//!   resets that cursor `expired`, also for a scope whose ring never existed.
//! - S3, per-scope reporting: a collector expected in A whose on-time checkpoint carries only B's section is missing
//!   in A and reporting in B.
//! - S4, scope slot expiry: every slot filled, then idle past the window, and a new scope is accepted; a scope still
//!   receiving checkpoints is never freed; after B takes A's freed slot, A's old cursor resets and never resumes.
//! - Review HIGH on slice 2 (owner ruling): a resume outcome depends on the caller's scope alone. Tenant A's
//!   outcomes are byte-identical whether or not another scope B received checkpoints, went idle and was freed,
//!   including A's null-cursor cursor on a scope with no ring (INV-TEL-09); and a winding-down scope pages through its
//!   whole ring even after another scope with a higher last entry was freed (review MED1).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

mod common;

use std::time::Instant;

use common::*;
use nv_stx_cp_020_rack_telemetry::baseline::{
    Baseline, BaselineConfig, Completeness, Edge, MAX_COLLECTORS_PER_SCOPE, MAX_SCOPES,
    MAX_VIEW_EDGES, PAGE_BYTES, REPLY_BUDGET, REPLY_ENVELOPE, Refused, ResetReason, Resume, Scope,
    View, cursor,
};
use nv_stx_extension_api::provider_channel::frame::DEFAULT_MAX_BODY;
use nv_stx_telemetry::live::traffic::{
    ByteBasis, CounterKey, KeyLevel, TrafficClass, TransferPurpose,
};

fn with(cfg: impl FnOnce(&mut BaselineConfig)) -> Baseline {
    let mut c = BaselineConfig::default();
    cfg(&mut c);
    Baseline::new(&KEY, EPOCH, c)
}

/// A distinct collector per `i`.
fn coll(i: u32) -> [u8; 16] {
    let mut c = [0xee; 16];
    c[0] = (i as u8).wrapping_add(0x10);
    c[1..5].copy_from_slice(&i.to_be_bytes());
    c
}

/// A distinct namespace scope per `i` (never zero).
fn scope_n(i: u32) -> Scope {
    let mut tenant = [0x51; 16];
    tenant[..4].copy_from_slice(&(i + 1).to_be_bytes());
    let mut namespace = [0x52; 16];
    namespace[..4].copy_from_slice(&(i + 1).to_be_bytes());
    Scope { tenant, namespace }
}

/// Everything a refused checkpoint must leave as it was.
#[derive(Debug, PartialEq, Eq)]
struct State {
    accepted: u64,
    pending: usize,
    pending_bytes: usize,
    collectors: usize,
    series: usize,
    scopes: usize,
}

fn state(b: &Baseline) -> State {
    State {
        accepted: b.counters().accepted,
        pending: b.pending(),
        pending_bytes: b.pending_bytes(),
        collectors: b.collectors(),
        series: b.counter_series(),
        scopes: b.scopes(),
    }
}

// ---- S1: resume paging ----

#[test]
fn s1_the_budget_sits_below_the_nvpv_max_body_and_the_widest_view_fits_one_page() {
    // the provider SDK answers a DISPATCH_RESULT over the host's max_body with ERR_LIMIT_EXCEEDED, so a page plus its
    // envelope (and the few bytes of DISPATCH_RESULT framing) must stay below it
    assert!(REPLY_BUDGET + 64 <= DEFAULT_MAX_BODY as usize);
    assert_eq!(PAGE_BYTES + REPLY_ENVELOPE, REPLY_BUDGET);
    let c = BaselineConfig::default();
    assert_eq!(
        (c.max_view_edges, c.page_bytes),
        (MAX_VIEW_EDGES, PAGE_BYTES)
    );
    // every field at its widest: the most edges the intake admits, every expected collector missing, the longest
    // decimal and enum text in each slot
    let edge = Edge {
        producer: [0xff; 16],
        key: CounterKey {
            src_ix: u16::MAX,
            dst_ix: u16::MAX,
            class: TrafficClass::ClientIngressEgress,
            purpose: TransferPurpose::Foreground,
            transport: u8::MAX,
            basis: ByteBasis::Logical,
            level: KeyLevel::NodeEdge,
        },
        bytes_per_s: Some(u64::MAX),
        cumulative: u64::MAX,
        completeness: Completeness::GapAverage,
    };
    let widest = View {
        seq: u64::MAX,
        expected: u32::MAX,
        reporting: u32::MAX,
        missing: vec![[0xff; 16]; MAX_COLLECTORS_PER_SCOPE],
        edges: vec![edge; MAX_VIEW_EDGES],
    };
    let len = widest.encoded_len();
    assert!(
        len < PAGE_BYTES,
        "the widest view is {len} bytes, over a page of {PAGE_BYTES}"
    );
}

#[test]
fn s1_view_edges_take_the_limit_and_refuse_one_more_with_no_state_change() {
    let mut b = baseline();
    let t0 = Instant::now();
    let a = scope_a();
    let k = 10u64;
    // 1000 + 24 edges for (A, k): exactly the limit
    b.ingest(&wide(coll(1), k, &a, 1000), t0).unwrap();
    b.ingest(&wide(coll(2), k, &a, 24), t0).unwrap();
    let before = state(&b);
    assert_eq!(
        b.ingest(&wide(coll(3), k, &a, 1), t0),
        Err(Refused::ViewEdges)
    );
    assert_eq!(state(&b), before, "a refused checkpoint changes nothing");
    assert_eq!(b.counters().refused_limits, 1);
    // a retransmission adds nothing to the view (it takes one checkpoint per collector and subset), so it still fits
    b.ingest(&wide(coll(1), k, &a, 1000), t0 + MS).unwrap();
    // the limit is per view: the next interval takes its own 1024
    b.ingest(&wide(coll(3), k + 1, &a, 1024), t0).unwrap();
    b.close_due(t0 + SECOND * 2);
    assert_eq!(b.retained(&a), Some((k, k + 1)));
    // two full views are more than one page: one each
    let (_, first, next, more) = page(b.resume(&a, None));
    assert_eq!((seqs(&first), more), (vec![k], true));
    let (_, second, _, more) = page(b.resume(&a, Some(&next)));
    assert_eq!((seqs(&second), more), (vec![k + 1], false));
    assert_eq!(first[0].edges.len(), MAX_VIEW_EDGES);
    assert_eq!(second[0].edges.len(), MAX_VIEW_EDGES);
}

#[test]
fn s1_a_ring_over_one_page_resumes_in_pages_oldest_first_with_no_loss_or_duplication() {
    let mut b = baseline();
    let t0 = Instant::now();
    let a = scope_a();
    let k0 = 100u64;
    let last = k0 + 7;
    for k in k0..=last {
        let end = t0 + SECOND * u32::try_from(k - k0).unwrap();
        b.close_due(end);
        b.ingest(&wide(C1, k, &a, 1024), end + MS * 10).unwrap();
    }
    b.close_due(t0 + SECOND * u32::try_from(last - k0).unwrap() + MS * 500);
    let all: Vec<u64> = (k0..=last).collect();
    assert_eq!(b.retained(&a), Some((k0, last)));

    let mut got: Vec<u64> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let (_, entries, next, more) = page(b.resume(&a, cursor.as_deref()));
        pages += 1;
        assert!(
            !entries.is_empty(),
            "a page of a non-empty rest holds an entry"
        );
        let used: usize = entries.iter().map(|v| v.encoded_len() + 1).sum();
        assert!(used <= PAGE_BYTES, "page {pages} carries {used} bytes");
        got.extend(seqs(&entries));
        if more {
            // the next cursor names the first entry not returned
            let first_left = all[got.len()];
            assert_eq!(next, b.cursor(&a, first_left), "page {pages}");
            cursor = Some(next);
        } else {
            assert_eq!(next, b.cursor(&a, b.next_interval()));
            break;
        }
        assert!(pages < 20, "paging must end");
    }
    assert!(pages >= 3, "the ring spans several pages ({pages})");
    assert_eq!(got, all, "every entry exactly once, oldest first");
    // the final cursor resumes to nothing more
    let (_, rest, _, more) = page(b.resume(&a, Some(&b.cursor(&a, b.next_interval()))));
    assert!(rest.is_empty() && !more);
}

// ---- S2: skip watermark ----

#[test]
fn s2_reviewer_scenario_the_anchor_cursor_resets_expired_after_100_s_idle() {
    let mut b = baseline();
    let t0 = Instant::now();
    let a = scope_a();
    let k0 = 5_000u64;
    b.ingest(&checkpoint(C1, k0, &[a]), t0).unwrap();
    // before anything closes, a null-cursor resume names k0 as the first entry not received
    let (retained, entries, next) = resumed(b.resume(&a, None));
    assert_eq!((retained, entries.len()), (None, 0));
    assert_eq!(next, b.cursor(&a, k0));
    // 100 s pass with no dispatch: more than a ring window is due at once, so k0.. are skipped
    b.close_due(t0 + SECOND * 100);
    assert!(b.counters().skipped_intervals > 0);
    assert_eq!(
        reset(b.resume(&a, Some(&next))),
        ResetReason::Expired,
        "the k0 cursor must not resume past the skipped intervals"
    );
    // whether or not the scope's ring existed: B never had one
    let b_scope = scope_b();
    assert_eq!(
        reset(b.resume(&b_scope, Some(&b.cursor(&b_scope, k0)))),
        ResetReason::Expired
    );
    // the paired positive: a cursor issued after the skip resumes
    let (_, _, fresh) = resumed(b.resume(&a, None));
    let (_, again, _) = resumed(b.resume(&a, Some(&fresh)));
    assert!(again.is_empty());
}

// ---- S3: per-scope reporting ----

#[test]
fn s3_a_collector_whose_on_time_checkpoint_carries_only_b_is_missing_in_a_and_reporting_in_b() {
    let mut b = baseline();
    let t0 = Instant::now();
    let (sa, sb) = (scope_a(), scope_b());
    let k0 = 20u64;
    // k0: C1 reports in both, so it is expected in both
    b.ingest(&checkpoint(C1, k0, &[sa, sb]), t0 + MS * 10)
        .unwrap();
    b.close_due(t0 + SECOND);
    // k0 + 1: C1's on-time checkpoint carries only B's section
    b.ingest(&checkpoint(C1, k0 + 1, &[sb]), t0 + SECOND + MS * 10)
        .unwrap();
    b.close_due(t0 + SECOND + MS * 500);
    let (_, in_a, _) = resumed(b.resume(&sa, None));
    let (_, in_b, _) = resumed(b.resume(&sb, None));
    assert_eq!(seqs(&in_a), vec![k0, k0 + 1]);
    assert_eq!(seqs(&in_b), vec![k0, k0 + 1]);
    // the paired positive at k0: reporting in both
    assert_eq!((in_a[0].expected, in_a[0].reporting), (1, 1));
    assert!(in_a[0].missing.is_empty());
    // k0 + 1: missing in A, reporting in B
    assert_eq!((in_a[1].expected, in_a[1].reporting), (1, 0));
    assert_eq!(in_a[1].missing, vec![C1]);
    assert!(in_a[1].edges.is_empty());
    assert_eq!((in_b[1].expected, in_b[1].reporting), (1, 1));
    assert!(in_b[1].missing.is_empty());
    assert_eq!(in_b[1].edges.len(), 1);
}

// ---- S4: scope slot expiry ----

#[test]
fn s4_every_slot_filled_then_idle_past_the_window_and_a_new_scope_is_accepted() {
    let mut b = baseline();
    let t0 = Instant::now();
    let k0 = 1u64;
    let scopes: Vec<Scope> = (0..u32::try_from(MAX_SCOPES).unwrap())
        .map(scope_n)
        .collect();
    b.ingest(&checkpoint(C1, k0, &scopes), t0).unwrap();
    assert_eq!(b.scopes(), MAX_SCOPES);
    // the paired negative: a new scope finds no slot while every slot is held
    let extra = scope_n(5_000);
    let r = b.ingest(&checkpoint(C2, k0, &[extra]), t0).unwrap();
    assert_eq!((r.sections, r.ignored_sections), (0, 1));
    assert_eq!(b.scopes(), MAX_SCOPES);
    // idle well past the ring window: no ring entry from the last 60 intervals, no expected collector
    let now = t0 + SECOND * 200;
    b.close_due(now);
    assert_eq!(b.scopes(), 0, "every idle slot is freed");
    assert_eq!(b.retained(&scopes[0]), None);
    // the new scope is accepted and gets a ring
    let k = b.next_interval();
    let r = b.ingest(&checkpoint(C2, k, &[extra]), now).unwrap();
    assert_eq!((r.sections, r.ignored_sections), (1, 0));
    b.close_due(now + MS * 500);
    assert_eq!(b.retained(&extra), Some((k, k)));
}

#[test]
fn s4_a_scope_still_receiving_checkpoints_is_never_freed() {
    let mut b = with(|c| c.max_scopes = 2);
    let t0 = Instant::now();
    let (sa, sb) = (scope_a(), scope_b());
    let k0 = 1u64;
    b.ingest(&checkpoint(C2, k0, &[sb]), t0 + MS * 10).unwrap();
    for k in k0..=k0 + 200 {
        let end = t0 + SECOND * u32::try_from(k - k0).unwrap();
        b.close_due(end);
        b.ingest(&checkpoint(C1, k, &[sa]), end + MS * 10).unwrap();
        if k > k0 {
            // A's ring has never been dropped: it holds every closed interval up to the window
            let held = (k - k0).min(60);
            assert_eq!(b.retained(&sa), Some((k - held, k - 1)), "at {k}");
        }
    }
    // B (idle since k0) was freed, so a new scope takes its slot; A kept its slot throughout
    let k = b.next_interval();
    let now = t0 + SECOND * u32::try_from(k - k0).unwrap();
    let c = Scope {
        tenant: [0x03; 16],
        namespace: [0x0c; 16],
    };
    let r = b.ingest(&checkpoint(C2, k, &[c]), now).unwrap();
    assert_eq!((r.sections, r.ignored_sections), (1, 0));
    assert_eq!(b.retained(&sb), None);
    let (_, views, _) = resumed(b.resume(&sa, None));
    assert_eq!(views.len(), 60);
}

#[test]
fn s4_tenancy_after_b_takes_a_freed_slot_a_old_cursor_resets_and_never_resumes() {
    let mut b = with(|c| c.max_scopes = 1);
    let t0 = Instant::now();
    let (sa, sb) = (scope_a(), scope_b());
    let k0 = 1u64;
    run(&mut b, t0, k0, k0..=k0 + 4, &[sa]);
    let (_, a_views, a_end) = resumed(b.resume(&sa, None));
    assert_eq!(seqs(&a_views), (k0..=k0 + 4).collect::<Vec<_>>());
    let a_mid = b.cursor(&sa, k0 + 2);
    // B finds no slot while A holds the only one
    let r = b
        .ingest(&checkpoint(C2, k0 + 5, &[sb]), t0 + SECOND * 5)
        .unwrap();
    assert_eq!(r.ignored_sections, 1);
    // one interval at a time (no skip) until A is freed; by then A's old cursors are a ring window behind
    let mut i = 5u32;
    while b.retained(&sa).is_some() || b.scopes() > 0 {
        b.close_due(t0 + SECOND * i + MS * 500);
        i += 1;
        assert!(i < 400, "A must be freed once idle past the window");
    }
    assert_eq!(b.counters().skipped_intervals, 0);
    // B takes the freed slot and gets entries
    let k = b.next_interval();
    let now = t0 + SECOND * i;
    let r = b.ingest(&checkpoint(C2, k, &[sb]), now).unwrap();
    assert_eq!((r.sections, r.ignored_sections), (1, 0));
    b.close_due(now + MS * 500);
    let (_, b_views, b_cursor) = resumed(b.resume(&sb, None));
    assert_eq!(seqs(&b_views), vec![k]);
    // A's old cursors reset expired: never a resume past A's lost entries, never anything of B's
    for old in [&a_mid, &a_end] {
        match b.resume(&sa, Some(old)) {
            Resume::Reset(reason) => assert_eq!(reason, ResetReason::Expired),
            Resume::Resumed { entries, .. } => panic!(
                "A's old cursor resumed with {:?} after its slot was freed",
                entries.iter().map(|v| v.seq).collect::<Vec<_>>()
            ),
        }
        // B presenting A's cursor: the tag binds the scope
        assert_eq!(
            reset(b.resume(&sb, Some(old))),
            ResetReason::SnapshotRequired
        );
    }
    // the paired positive: B's own cursor resumes
    let (_, rest, _) = resumed(b.resume(&sb, Some(&b_cursor)));
    assert!(rest.is_empty());
}

// ---- Review HIGH on slice 2: a resume outcome depends on the caller's scope alone ----

/// The `seq` a cursor names.
fn cursor_seq(text: &str) -> u64 {
    cursor::decode(text)
        .expect("a cursor this baseline issued")
        .seq
}

/// The `next_cursor` of a resume, or a panic naming the reset.
fn next_of(r: Resume) -> String {
    resumed(r).2
}

/// A third collector, feeding tenant A's winding-down scope.
const C3: [u8; 16] = [0xc3; 16];

/// Tenant A's resume outcomes over one fixed sequence of cursors and instants, in a baseline where scope B (another
/// tenant, fed by its own collector C2) either received checkpoints for its first six intervals, then went idle and
/// was freed (`with_b`), or never appeared. A's inputs, the instants and the cursors are the same in both runs.
///
/// Tenant A has three scopes: `a_ring`, fed every interval; `a_bare`, never fed, so never with a ring; and `a_wind`,
/// fed by C3 one interval longer than B, so it winds down and is freed one interval after B. In the interval between
/// the two, `a_wind`'s ring still holds entries at or below B's last entry.
fn tenant_a_outcomes(t0: Instant, with_b: bool) -> Vec<(String, Resume)> {
    let mut b = baseline();
    let k0 = 1u64;
    let a_ring = scope_a();
    let a_bare = Scope {
        tenant: scope_a().tenant,
        namespace: [0x0d; 16],
    };
    let a_wind = Scope {
        tenant: scope_a().tenant,
        namespace: [0x0e; 16],
    };
    let a_scopes = [("bare", a_bare), ("ring", a_ring), ("wind", a_wind)];
    let sb = scope_b();
    let at = |k: u64| t0 + SECOND * u32::try_from(k - k0).unwrap();
    let mut out: Vec<(String, Resume)> = Vec::new();
    // k0: A's checkpoint anchors the schedule in both runs
    b.ingest(&checkpoint(C1, k0, &[a_ring]), at(k0)).unwrap();
    b.ingest(&checkpoint(C3, k0, &[a_wind]), at(k0)).unwrap();
    if with_b {
        b.ingest(&checkpoint(C2, k0, &[sb]), at(k0)).unwrap();
    }
    // before anything closes: null-cursor resumes name k0, the next interval, as the first entry not received
    let r = b.resume(&a_bare, None);
    let null_bare = next_of(r.clone());
    assert_eq!(cursor_seq(&null_bare), k0);
    out.push(("k0 a_bare null".into(), r));
    let r = b.resume(&a_ring, None);
    let null_ring = next_of(r.clone());
    out.push(("k0 a_ring null".into(), r));
    let mut held: Vec<(&str, String)> = vec![("null_bare", null_bare), ("null_ring", null_ring)];
    let b_freed_at = k0 + 5 + 59 + 60; // B's last view (missing C2) is k0 + 64; freed once k0 + 124 has closed
    let mut b_had_a_ring = false;
    for k in k0 + 1..=b_freed_at + 12 {
        // closes k - 1 (its deadline is 400 ms after its end), then A (and B while it is fed) checkpoint k
        b.close_due(at(k));
        b.ingest(&checkpoint(C1, k, &[a_ring]), at(k) + MS * 10)
            .unwrap();
        if k <= k0 + 6 {
            b.ingest(&checkpoint(C3, k, &[a_wind]), at(k) + MS * 10)
                .unwrap();
        }
        if with_b && k <= k0 + 5 {
            b.ingest(&checkpoint(C2, k, &[sb]), at(k) + MS * 10)
                .unwrap();
        }
        b_had_a_ring |= b.retained(&sb).is_some();
        if k == k0 + 10 {
            held.push(("ring_mid", b.cursor(&a_ring, k0 + 3)));
            held.push(("bare_mid", next_of(b.resume(&a_bare, None))));
            // cursors into a_wind's ring: after a_wind winds down it keeps k0+6..=k0+65, and B's last entry is
            // k0+64
            held.push(("wind_first", b.cursor(&a_wind, k0 + 6)));
            held.push(("wind_30", b.cursor(&a_wind, k0 + 30)));
            held.push(("wind_64", b.cursor(&a_wind, k0 + 64)));
        }
        if k == b_freed_at {
            // taken just before B is freed (B is freed by the close at the start of the next step)
            held.push(("bare_late", next_of(b.resume(&a_bare, None))));
            held.push(("ring_late", next_of(b.resume(&a_ring, None))));
        }
        // every held cursor on every scope of A (a cursor on another scope of A resets: the tag binds the scope)
        for (name, c) in &held {
            for (s_name, s) in &a_scopes {
                out.push((
                    format!("k0+{} {name} @{s_name}", k - k0),
                    b.resume(s, Some(c)),
                ));
            }
        }
        for (s_name, s) in &a_scopes {
            out.push((format!("k0+{} {s_name} null", k - k0), b.resume(s, None)));
        }
    }
    // the two runs really differ in B: with B, B held a ring and was then freed
    assert_eq!(b_had_a_ring, with_b);
    assert_eq!(b.retained(&sb), None);
    assert_eq!(b.retained(&a_wind), None, "a_wind is freed too by the end");
    assert_eq!(b.scopes(), 1, "only a_ring holds a slot");
    out
}

#[test]
fn high_tenant_a_resume_outcomes_are_identical_whether_or_not_scope_b_was_fed_and_freed() {
    let t0 = Instant::now();
    let with_b = tenant_a_outcomes(t0, true);
    let without_b = tenant_a_outcomes(t0, false);
    assert_eq!(with_b.len(), without_b.len());
    for ((label, x), (label_y, y)) in with_b.iter().zip(&without_b) {
        assert_eq!(label, label_y);
        // byte-identical: outcome, entries and next_cursor, through their full Debug text
        assert_eq!(
            format!("{x:?}"),
            format!("{y:?}"),
            "{label}: tenant A's outcome depends on whether scope B was fed and freed"
        );
        assert_eq!(x, y, "{label}");
    }
    let find = |label: &str| {
        with_b
            .iter()
            .find(|(l, _)| l == label)
            .map(|(_, r)| r.clone())
            .unwrap_or_else(|| panic!("no outcome {label}"))
    };
    // A's null-cursor cursor on its ring-less scope, presented after B was freed: a ring window behind, expired in
    // both runs (it resumed without B and reset with B before the owner ruling)
    assert_eq!(
        reset(find("k0+125 null_bare @bare")),
        ResetReason::Expired,
        "k0 + 60 <= next_k"
    );
    // the paired positives: a fresh ring-less cursor resumes empty; A's ring resumes with its entries
    let (retained, entries, _) = resumed(find("k0+125 bare_late @bare"));
    assert_eq!((retained, entries.len()), (None, 0));
    // after B was freed and before a_wind is: a_wind's cursors at or below B's last entry (k0+64) still resume over
    // its winding-down ring (review MED1), with exactly the entries from the cursor on
    let (retained, entries, _) = resumed(find("k0+125 wind_30 @wind"));
    assert_eq!(retained, Some((7, 66)));
    assert_eq!(seqs(&entries), (31..=66).collect::<Vec<_>>());
    let (_, entries, _) = resumed(find("k0+125 wind_64 @wind"));
    assert_eq!(seqs(&entries), vec![65, 66]);
    // once a_wind itself is freed its cursors are a ring window behind: expired
    assert_eq!(reset(find("k0+126 wind_30 @wind")), ResetReason::Expired);
    // a cursor of one scope of A presented on another resets
    assert_eq!(
        reset(find("k0+125 wind_30 @ring")),
        ResetReason::SnapshotRequired
    );
    let (_, entries, _) = resumed(find("k0+125 ring_late @ring"));
    assert_eq!(seqs(&entries), vec![125]);
    let (_, entries, _) = resumed(find("k0+20 null_ring @ring"));
    assert_eq!(seqs(&entries), (1..=20).collect::<Vec<_>>());
    // the outcomes are not all of one kind
    assert!(
        with_b
            .iter()
            .any(|(_, r)| matches!(r, Resume::Reset(ResetReason::Expired)))
    );
    assert!(
        with_b
            .iter()
            .any(|(_, r)| matches!(r, Resume::Resumed { entries, .. } if !entries.is_empty()))
    );
}

#[test]
fn med1_a_winding_down_scope_pages_its_whole_ring_after_a_scope_with_a_higher_last_entry_was_freed()
{
    // a small page, so the winding-down ring spans several pages
    let mut b = with(|c| c.page_bytes = 2048);
    let t0 = Instant::now();
    let (sx, sy) = (scope_a(), scope_b());
    let k0 = 1u64;
    let (last_y, last_x) = (k0 + 9, k0 + 10);
    let at = |k: u64| t0 + SECOND * u32::try_from(k - k0).unwrap();
    for k in k0..=last_x {
        b.close_due(at(k));
        b.ingest(&checkpoint(C1, k, &[sx]), at(k) + MS * 10)
            .unwrap();
        if k <= last_y {
            b.ingest(&checkpoint(C2, k, &[sy]), at(k) + MS * 10)
                .unwrap();
        }
    }
    // both collectors stop; one interval at a time until Y is freed
    let mut k = last_x;
    let mut y_last = 0u64;
    while let Some((_, to)) = b.retained(&sy) {
        y_last = to;
        b.close_due(at(k) + MS * 500);
        k += 1;
        assert!(
            k < last_x + 400,
            "Y must be freed once idle past the window"
        );
    }
    // X winds down: no expected collector left, its ring still held, its slot not yet freed
    assert_eq!(b.collectors(), 0);
    assert_eq!(b.scopes(), 1);
    let (x_first, x_last) = b.retained(&sx).expect("X is not freed yet");
    assert_eq!((x_first, x_last), (last_x, last_x + 59));
    assert_eq!(y_last, last_y + 59);
    assert!(
        y_last > x_first,
        "Y's last entry lies above X's first page cursors"
    );

    let all: Vec<u64> = (x_first..=x_last).collect();
    let mut got: Vec<u64> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    let mut covered = 0; // page cursors at or below Y's last entry: the ones a baseline-wide watermark expired
    loop {
        let (_, entries, next, more) = page(b.resume(&sx, cursor.as_deref()));
        pages += 1;
        assert!(
            !entries.is_empty(),
            "page {pages} of a non-empty rest holds an entry"
        );
        let used: usize = entries.iter().map(|v| v.encoded_len() + 1).sum();
        assert!(used <= 2048, "page {pages} carries {used} bytes");
        got.extend(seqs(&entries));
        if !more {
            assert_eq!(next, b.cursor(&sx, b.next_interval()));
            break;
        }
        assert_eq!(next, b.cursor(&sx, all[got.len()]), "page {pages}");
        if cursor_seq(&next) <= y_last {
            covered += 1;
        }
        cursor = Some(next);
        assert!(pages < 100, "paging must end");
    }
    assert!(pages >= 2, "the ring spans more than one page ({pages})");
    assert!(
        covered >= 1,
        "a page cursor at or below Y's last entry was resumed"
    );
    assert_eq!(got, all, "every entry exactly once, oldest first");
}
