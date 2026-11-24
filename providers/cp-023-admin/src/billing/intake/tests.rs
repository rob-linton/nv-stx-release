//! S4.20 P1b-3b2: the billing intake tick over a fake forwarder that answers storage's five operations from an
//! in-memory model, honouring CAS revisions (insert-if-absent, replace at the stored revision, all writes of a commit or
//! none, the ack only forward), as storage's `provider_records` does. CT-BIL-08/09 intake parts (SEAM-25 §3.11).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use nv_stx_billing::evidence::{
    Body, CounterCheckpoint, LevelDelta, LifecycleDelta, MeteringEvidence, SeriesDelta, encode,
};
use nv_stx_billing::ledger::LedgerInterval;
use nv_stx_billing::records::{self, CursorKey};
use nv_stx_metadata::families::{tuple_id, validate_key};
use nv_stx_metadata::key::{AdminScope, KeyBuf, read_header};
use nv_stx_metadata::value::decode_value;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::provider_records::{
    CommitAnswer, ConsumerNamespaces, ConsumerRead, ConsumerReadAnswer, ConsumerReadTime, LentIds,
    NamespacePair, NamespacesAnswer, PartitionPage, ReadEvent, RecordRow, RecordsCommit,
    RecordsRead, RecordsReadAnswer, TickBody, WriteKind, hex, unhex,
};

use super::*;

// S4.20 P2-4: the closer's tests, over this file's fake storage
mod closer;
// S4.20 P2-5: late evidence for a production-closed interval as UsageCorrections, over this file's fake storage
mod corrections;
// S4.20 P5a c3: a SEAM-21 ReconcileDelta becomes a Reconciliation proposal (CT-BIL-41 intake half)
mod reconcile;
// S4.20 P5a c3: the rows of a real intake-made reconciliation, the accept test's input
pub(crate) use reconcile::intake_reconciliation_rows;
// S4.20 P2-6: the closer run step by step, the usage route's watermark oracle
pub(crate) use closer::closer_steps;
// S4.20 P2-5: the rows of a real correction, the usage route's corrections oracle
pub(crate) use corrections::corrections_written;

const TA: [u8; 16] = [0x7A; 16];
const NA: [u8; 16] = [0x4A; 16];
const TB: [u8; 16] = [0x7B; 16];
const NB: [u8; 16] = [0x4B; 16];
const BUCKET: [u8; 16] = [0xB1; 16];
const OWNER: [u8; 16] = [0x01; 16];
const ACTOR: [u8; 16] = [0xAC; 16];
const P1: [u8; 16] = [0x9D; 16];
/// An hour-aligned UTC time (2026-10-01T00:00Z).
const T0: i64 = 1_790_812_800_000;
const E1: u64 = (1 << 32) | 0x1111;
const E2: u64 = (2 << 32) | 0x2222;
const READS: u32 = 0x10; // requests.read
const STORAGE: u32 = 1; // storage.logical_retained

fn ckpt_of(producer: [u8; 16], epoch: u64, seq: u64, start: i64, reads: u64) -> Vec<u8> {
    encode(&MeteringEvidence {
        schema_version: 1,
        body: Some(Body::Counter(CounterCheckpoint {
            producer_id: producer.to_vec(),
            producer_kind: 1,
            producer_index: 0,
            boot_epoch: epoch,
            seq,
            interval_start_ms: start,
            interval_end_ms: start + 60_000,
            monotonic_elapsed_ms: 60_000,
            time_quality: 1,
            r#final: false,
            part: 0,
            parts: 1,
            topology_generation: 1,
            series: vec![SeriesDelta {
                bucket_id: BUCKET.to_vec(),
                principal_id: ACTOR.to_vec(),
                principal_kind: 1,
                binding_id: Vec::new(),
                binding_generation: 0,
                meter_ordinal: READS,
                delta: reads,
                cumulative: reads,
            }],
        })),
    })
    .unwrap()
}

/// Checkpoint `seq` of producer P1's `epoch`, one minute from `T0 + seq` minutes, with `reads` read requests.
fn ckpt(epoch: u64, seq: u64, reads: u64) -> Vec<u8> {
    ckpt_of(
        P1,
        epoch,
        seq,
        T0 + i64::try_from(seq).unwrap() * 60_000,
        reads,
    )
}

fn lifecycle(bytes: i64) -> Vec<u8> {
    lifecycle_q(bytes, 1)
}

/// A lifecycle delta of `bytes` at `T0 + 1 s` whose evidence carries SEAM-06 `time_quality`.
fn lifecycle_q(bytes: i64, time_quality: u32) -> Vec<u8> {
    encode(&MeteringEvidence {
        schema_version: 1,
        body: Some(Body::Lifecycle(LifecycleDelta {
            bucket_id: BUCKET.to_vec(),
            owner_principal: OWNER.to_vec(),
            actor_principal: ACTOR.to_vec(),
            transition: 1,
            deltas: vec![LevelDelta {
                meter_ordinal: STORAGE,
                delta: bytes,
            }],
            effective_ms: T0 + 1_000,
            time_quality,
            commit_ref: Vec::new(),
        })),
    })
    .unwrap()
}

// ---- the fake storage

#[derive(Default)]
struct Model {
    /// Whole key -> (body, revision).
    rows: BTreeMap<Vec<u8>, (Vec<u8>, u64)>,
    revision: u64,
    namespaces: Vec<([u8; 16], [u8; 16])>,
    /// (namespace, partition) -> events in commit order.
    outbox: BTreeMap<([u8; 16], u16), Events>,
    feed_gap: BTreeSet<([u8; 16], u16)>,
    acked: BTreeMap<([u8; 16], u16), u64>,
    /// Every commit that applied.
    commits: Vec<RecordsCommit>,
    /// Commits refused for a lost CAS.
    conflicts: u64,
    /// Every operation called, in order.
    calls: Vec<String>,
    /// (S4.20 P2-3) The read time `outbox.consumer_read` answers.
    read_time: Option<ConsumerReadTime>,
}

impl Model {
    fn push(&mut self, ns: [u8; 16], partition: u16, payload: Vec<u8>) {
        let events = self.outbox.entry((ns, partition)).or_default();
        let order = events.last().map_or(1, |(o, _)| o + 1);
        events.push((order, payload));
    }

    /// An event at `order`, past every one retained in the partition: the orders before it were trimmed.
    fn push_at(&mut self, ns: [u8; 16], partition: u16, order: u64, payload: Vec<u8>) {
        let events = self.outbox.entry((ns, partition)).or_default();
        assert!(events.last().is_none_or(|(o, _)| *o < order));
        events.push((order, payload));
    }

    /// The rows of `family`.
    fn family(&self, family: u8) -> Vec<(&Vec<u8>, &Row)> {
        self.rows
            .iter()
            .filter(|(k, _)| validate_key(k).unwrap().0.family == family)
            .collect()
    }

    /// The GapRecord IDs stored.
    fn gap_ids(&self) -> BTreeSet<[u8; 16]> {
        self.family(0x1A)
            .into_iter()
            .map(|(k, _)| tuple_id(k, "gap_id").unwrap().unwrap())
            .collect()
    }

    /// The partition cursor of `ns`'s `partition`.
    fn cursor(&self, tenant: [u8; 16], ns: [u8; 16], partition: u16) -> Option<u64> {
        let mut k = KeyBuf::administrative(AdminScope::Tenant(tenant), 0x14).unwrap();
        k.id(&ns)
            .unwrap()
            .u8(1)
            .esc(&CursorKey::Partition(partition).key_bytes());
        let (body, _) = self.rows.get(&k.finish().unwrap())?;
        Some(
            records::decode_intake_cursor(body)
                .unwrap()
                .last_applied_order,
        )
    }

    /// The whole `0x17` key of `(TA, NA)`'s interval `start`.
    fn status_key(start: i64) -> Vec<u8> {
        let mut k = KeyBuf::administrative(AdminScope::Tenant(TA), 0x17).unwrap();
        k.id(&NA).unwrap().u64(u64::try_from(start).unwrap());
        k.finish().unwrap()
    }

    /// `(TA, NA)`'s IntervalStatus of interval `start` and its revision.
    fn status(&self, start: i64) -> Option<(IntervalStatus, u64)> {
        let (body, rev) = self.rows.get(&Self::status_key(start))?;
        Some((records::decode_interval_status(body).unwrap(), *rev))
    }

    /// The closer's CAS-replace of `(TA, NA)`'s Open interval `start` to ClosedWithGaps `reconciliation-not-run`
    /// (owner ruling R2), `development_clock` on the test clock when asked.
    fn close(&mut self, start: i64, development_clock: bool) {
        let (mut s, _) = self.status(start).expect("an Open row to close");
        assert_eq!(s.state, interval_state::OPEN);
        s.state = interval_state::CLOSED_WITH_GAPS;
        s.reasons = vec![records::close_reason::RECONCILIATION_NOT_RUN];
        s.barrier_time_ms = start + 400_000;
        s.closed_at_ms = start + 400_000;
        s.time_quality = if development_clock { 3 } else { 1 };
        s.development_clock = development_clock;
        self.revision += 1;
        let rev = self.revision;
        self.rows.insert(
            Self::status_key(start),
            (records::encode_interval_status(&s).unwrap(), rev),
        );
    }

    /// The sum of every IntervalUsage quantity of `meter`.
    fn total(&self, meter: u32) -> i128 {
        self.family(0x16)
            .into_iter()
            .filter(|(k, _)| {
                let (_, mut r) = read_header(k).unwrap();
                r.u64().unwrap();
                u32::from(r.u16().unwrap()) == meter
            })
            .map(|(_, (b, _))| {
                records::decode_interval_usage(b)
                    .unwrap()
                    .quantity()
                    .unwrap()
                    .0
            })
            .sum()
    }
}

/// Answers each nested call from the model; `hook` runs once, just before the first `records.commit` is answered, and
/// (S4.20 P2-5) `status_hook` once, just before the `n`-th `records.read` of family 0x17 is answered.
#[derive(Default)]
struct Fake {
    m: RefCell<Model>,
    hook: RefCell<Option<Hook>>,
    status_hook: RefCell<Option<(u32, Hook)>>,
    status_reads: std::cell::Cell<u32>,
}

/// A stored row: (body, revision).
type Row = (Vec<u8>, u64);
/// One partition's events: (commit order, payload).
type Events = Vec<(u64, Vec<u8>)>;
/// What runs before the first commit.
type Hook = Box<dyn FnOnce(&Fake)>;

const RID: [u8; 16] = [7; 16];

fn ok<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, nv_stx_errors::ErrorCode> {
    Ok(serde_json::to_vec(v).unwrap())
}

impl MetadataForward for Fake {
    fn forward(&self, r: &DispatchRequest) -> Forwarded {
        // the agent's relay rules: no idempotency binding, no authority, no principal state generation
        assert!(r.idempotency.is_none() && r.authority.is_none());
        assert_eq!(r.principal_state_generation, 0);
        if r.operation == OPERATION_RECORDS_COMMIT {
            let hook = self.hook.borrow_mut().take();
            if let Some(h) = hook {
                h(self);
            }
        }
        if r.operation == OPERATION_RECORDS_READ
            && serde_json::from_slice::<RecordsRead>(&r.body).is_ok_and(|b| b.family == 0x17)
        {
            let n = self.status_reads.get() + 1;
            self.status_reads.set(n);
            let due = self
                .status_hook
                .borrow()
                .as_ref()
                .is_some_and(|(at, _)| *at == n);
            if due {
                let hook = self.status_hook.borrow_mut().take();
                if let Some((_, h)) = hook {
                    h(self);
                }
            }
        }
        let mut m = self.m.borrow_mut();
        m.calls.push(r.operation.clone());
        let answer = match r.operation.as_str() {
            OPERATION_CONSUMER_NAMESPACES => namespaces(&m, r),
            OPERATION_RECORDS_READ => read(&m, r),
            OPERATION_CONSUMER_READ => consumer_read(&m, r),
            OPERATION_RECORDS_COMMIT => commit(&mut m, r),
            other => panic!("an operation outside the tick's set: {other}"),
        };
        Forwarded::Answered(match answer {
            Ok(body) => DispatchResponse {
                status: 200,
                body,
                etag_revision: None,
                audit_ref: Vec::new(),
            },
            Err(code) => dispatch::problem_response(code, &RID).unwrap(),
        })
    }
}

fn chain_of(r: &DispatchRequest) -> ([u8; 16], [u8; 16]) {
    assert_eq!(r.target_chain.len(), 2);
    (
        r.target_chain[0].id.clone().try_into().unwrap(),
        r.target_chain[1].id.clone().try_into().unwrap(),
    )
}

fn namespaces(m: &Model, r: &DispatchRequest) -> Result<Vec<u8>, nv_stx_errors::ErrorCode> {
    assert!(r.target_chain.is_empty());
    let b: ConsumerNamespaces = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(b.consumer, CONSUMER);
    let mut all = m.namespaces.clone();
    all.sort_unstable();
    let after = b
        .after
        .map(|p| (id16(&p.tenant_id).unwrap(), id16(&p.namespace_id).unwrap()));
    let rest: Vec<_> = all
        .into_iter()
        .filter(|p| after.is_none_or(|a| *p > a))
        .collect();
    let limit = usize::try_from(b.limit).unwrap();
    let page: Vec<_> = rest.iter().take(limit).copied().collect();
    let pair = |(t, n): ([u8; 16], [u8; 16])| NamespacePair {
        tenant_id: hex(&t),
        namespace_id: hex(&n),
    };
    ok(&NamespacesAnswer {
        next: (rest.len() > limit).then(|| pair(*page.last().unwrap())),
        namespaces: page.into_iter().map(pair).collect(),
    })
}

fn read(m: &Model, r: &DispatchRequest) -> Result<Vec<u8>, nv_stx_errors::ErrorCode> {
    let (t, n) = chain_of(r);
    let b: RecordsRead = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(unhex(&b.namespace_id).unwrap(), n);
    // storage's C1 amendment and nv-stx5's Q3: the tick reads 0x16 by key, or under exactly interval ‖ meter ‖
    // namespace (26 bytes) with no cursor
    assert!(
        b.family != 0x16
            || (b.after.is_none()
                && b.prefix
                    .as_ref()
                    .is_none_or(|p| unhex(p).unwrap().len() == 26))
    );
    // (S4.20 P5a) BillingSystem 0x1F is SYSTEM-scoped (the correction sequence and index rows), read by key, (c4) or
    // as exactly the namespace's index range `2 ‖ esc(tenant ‖ namespace)`
    let scope = if b.family == 0x1F {
        assert!(
            b.keys.is_some()
                || b.prefix.as_deref().and_then(unhex)
                    == Some(nv_stx_metadata::authority::correction_index_prefix(&t, &n)),
            "BillingSystem by key, or as its namespace's index range"
        );
        AdminScope::System
    } else {
        AdminScope::Tenant(t)
    };
    let header = KeyBuf::administrative(scope, b.family)
        .unwrap()
        .as_bytes()
        .to_vec();
    let whole = |s: &str| [header.clone(), unhex(s).unwrap()].concat();
    let mut rows = Vec::new();
    let mut next = None;
    if let Some(keys) = b.keys {
        for s in keys {
            rows.push(match m.rows.get(&whole(&s)) {
                Some((body, rev)) => RecordRow {
                    key: s,
                    value: hex(body),
                    revision: *rev,
                    absent: false,
                },
                None => RecordRow {
                    key: s,
                    value: String::new(),
                    revision: 0,
                    absent: true,
                },
            });
        }
    } else {
        let prefix = whole(&b.prefix.unwrap());
        let after = b.after.map(|a| whole(&a));
        let limit = usize::try_from(b.limit).unwrap();
        let all: Vec<_> = m
            .rows
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix) && after.as_ref().is_none_or(|a| *k > a))
            .collect();
        for (k, (body, rev)) in all.iter().take(limit) {
            rows.push(RecordRow {
                key: hex(&k[header.len()..]),
                value: hex(body),
                revision: *rev,
                absent: false,
            });
        }
        if all.len() > limit {
            next = rows.last().map(|r| r.key.clone());
        }
    }
    ok(&RecordsReadAnswer {
        rows,
        next,
        read_time: None,
    })
}

fn consumer_read(m: &Model, r: &DispatchRequest) -> Result<Vec<u8>, nv_stx_errors::ErrorCode> {
    let (_, n) = chain_of(r);
    let b: ConsumerRead = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(b.classes, [CLASS]);
    assert!(b.max_bytes <= 1 << 20);
    let mut partitions = Vec::new();
    for ((ns, part), events) in &m.outbox {
        if *ns != n {
            continue;
        }
        let acked = m.acked.get(&(n, *part)).copied().unwrap_or(0);
        if m.feed_gap.contains(&(n, *part)) {
            partitions.push(PartitionPage {
                partition: *part,
                acked_order: acked,
                through: acked,
                more: true,
                feed_gap: true,
                events: Vec::new(),
            });
            continue;
        }
        let page: Vec<_> = events.iter().filter(|(o, _)| *o > acked).collect();
        partitions.push(PartitionPage {
            partition: *part,
            acked_order: acked,
            through: page.last().map_or(acked, |(o, _)| *o),
            more: false,
            feed_gap: false,
            events: page
                .iter()
                .map(|(o, p)| ReadEvent {
                    commit_order: *o,
                    event_id: hex(&o.to_be_bytes()),
                    class: CLASS.to_owned(),
                    time_ns: 0,
                    data: hex(p),
                })
                .collect(),
        });
    }
    ok(&ConsumerReadAnswer {
        partitions,
        next_partition: None,
        // (S4.20 P2-2) the intake uses only the development flag (P2-3); the closer (P2-4) reads the time
        read_time: m.read_time.clone(),
    })
}

/// (S4.20 P5a) The namespace a whole BillingSystem `0x1F` key names (a correction sequence or index row).
fn system_key_namespace(key: &[u8]) -> Option<[u8; 16]> {
    let (_, mut r) = read_header(key).ok()?;
    let kind = r.byte().ok()?;
    let prefix = r.esc().ok()?;
    nv_stx_billing::records::billing_system_key_namespace(u32::from(kind), &prefix)
}

/// (S4.20 P5a, XO G1/G2) Storage's `correction_seq` rule on a tick commit, a defect of the code under test when broken
/// (it panics): n UsageCorrection inserts move the namespace's sequence by exactly n (an insert at n when absent, else
/// a compare-and-set from the stored value) with one index row per correction at (old, new], field for field; no
/// correction, no sequence or index write.
fn sequence_rule(m: &Model, r: &DispatchRequest, c: &RecordsCommit) {
    let (t, n) = chain_of(r);
    let body = |w: &nv_stx_mgmt_api::provider_records::RecordWrite| {
        let key = unhex(&w.key).unwrap();
        let (h, _) = validate_key(&key).unwrap();
        decode_value(&h, &unhex(&w.value).unwrap(), &[])
            .unwrap()
            .body
    };
    let corrections: Vec<_> = c
        .writes
        .iter()
        .filter(|w| w.family == 0x1B)
        .map(|w| nv_stx_billing::records::decode_usage_correction(&body(w)).unwrap())
        .collect();
    let systems: Vec<_> = c
        .writes
        .iter()
        .filter(|w| w.family == 0x1F)
        .map(|w| {
            (
                w,
                nv_stx_billing::records::decode_billing_system(&body(w)).unwrap(),
            )
        })
        .collect();
    let seq_key = nv_stx_billing::records::correction_sequence_key(&t, &n);
    let seqs: Vec<_> = systems.iter().filter(|(_, b)| b.key == seq_key).collect();
    let index: Vec<_> = systems
        .iter()
        .filter(|(_, b)| b.kind == nv_stx_billing::records::BILLING_SYSTEM_KIND_CORRECTION_INDEX)
        .collect();
    assert_eq!(
        seqs.len() + index.len(),
        systems.len(),
        "the tick writes no other 0x1F row"
    );
    let k = u64::try_from(corrections.len()).unwrap();
    if k == 0 {
        assert!(
            systems.is_empty(),
            "a sequence or index write without corrections"
        );
        return;
    }
    assert_eq!(seqs.len(), 1, "one sequence move");
    let (sw, sb) = seqs[0];
    let stored = m.rows.get(&unhex(&sw.key).unwrap()).map(|(b, rev)| {
        (
            nv_stx_billing::records::decode_billing_system(b)
                .unwrap()
                .last_number,
            *rev,
        )
    });
    let from = match (sw.expected_revision, stored) {
        (None, None) => 0,
        (Some(e), Some((v, rev))) if e == rev => v,
        // stale: the store's MD_CONFLICT already refused it above
        _ => panic!("a sequence write the store would refuse got past its precondition"),
    };
    assert_eq!(
        sb.last_number,
        from + k,
        "the sequence moves by the corrections"
    );
    // (S4.20 P5a c4, review MED-1) the i-th correction is seq from + i; a level correction has its one index row there,
    // a counter-only one none
    let mut want: BTreeMap<u64, nv_stx_billing::records::CorrectionIndexEntry> = ((from + 1)
        ..=(from + k))
        .zip(&corrections)
        .filter(|(_, c)| c.level_delta != 0)
        .map(|(s, c)| (s, nv_stx_billing::records::CorrectionIndexEntry::of(c)))
        .collect();
    assert_eq!(
        index.len(),
        want.len(),
        "one index row per level correction"
    );
    for (iw, ib) in &index {
        assert_eq!(iw.kind, WriteKind::Insert, "an index row is inserted");
        assert_eq!(
            want.remove(&ib.last_number).as_ref(),
            ib.correction.as_ref(),
            "an index row at its level correction's seq, naming it"
        );
    }
}

fn commit(m: &mut Model, r: &DispatchRequest) -> Result<Vec<u8>, nv_stx_errors::ErrorCode> {
    let (_, n) = chain_of(r);
    let c: RecordsCommit = serde_json::from_slice(&r.body).unwrap();
    assert!(c.writes.len() <= MAX_COMMIT_WRITES && r.body.len() <= 1 << 20);
    let keys: BTreeSet<&String> = c.writes.iter().map(|w| &w.key).collect();
    assert_eq!(keys.len(), c.writes.len(), "one write per key");
    // all or nothing: every precondition before any write
    for w in &c.writes {
        let stored = m.rows.get(&unhex(&w.key).unwrap()).map(|(_, rev)| *rev);
        let ok = match (w.kind, stored) {
            (WriteKind::Insert, None) => w.expected_revision.is_none(),
            (WriteKind::Replace, Some(rev)) => w.expected_revision == Some(rev),
            _ => false,
        };
        if !ok {
            m.conflicts += 1;
            return Err(nv_stx_errors::md::MD_CONFLICT);
        }
    }
    if let Some(a) = &c.ack {
        let acked = m.acked.get(&(n, a.partition)).copied().unwrap_or(0);
        let last = m
            .outbox
            .get(&(n, a.partition))
            .and_then(|e| e.last())
            .map_or(0, |(o, _)| *o);
        assert!(a.order <= last, "an ack past the partition's last order");
        if a.order < acked {
            m.conflicts += 1;
            return Err(nv_stx_errors::md::MD_CONFLICT);
        }
    }
    sequence_rule(m, r, &c);
    for w in &c.writes {
        let key = unhex(&w.key).unwrap();
        let (h, _) = validate_key(&key).unwrap();
        if w.family == 0x1F {
            // (S4.20 P5a) a namespaced BillingSystem key names the chain's namespace
            assert_eq!(system_key_namespace(&key), Some(n));
        } else if w.family == 0x1E {
            // (S4.20 P5a c3) storage's tick rule: an inserted reconciliation (doc_kind 4) keyed by the chain's namespace
            let (_, mut kr) = read_header(&key).unwrap();
            assert_eq!(kr.byte().unwrap(), 4, "the tick writes doc_kind 4 only");
            assert_eq!(tuple_id(&key, "invoice_id").unwrap(), Some(n));
            assert_eq!(w.kind, WriteKind::Insert);
        } else {
            assert_eq!(tuple_id(&key, "namespace_id").unwrap(), Some(n));
        }
        let v = decode_value(&h, &unhex(&w.value).unwrap(), &[]).unwrap();
        m.revision += 1;
        let rev = m.revision;
        m.rows.insert(key, (v.body, rev));
    }
    let acked_order = c.ack.as_ref().map(|a| {
        m.acked.insert((n, a.partition), a.order);
        a.order
    });
    let written = u32::try_from(c.writes.len()).unwrap();
    m.commits.push(c);
    ok(&CommitAnswer {
        written,
        acked_order,
        audit_ref: None,
        replayed_resource: None,
    })
}

// ---- the tick

/// `count` lent GapRecordIds of tick `tick_no`, distinct across ticks.
fn lent(tick_no: u8, count: usize) -> Vec<[u8; 16]> {
    (0..count)
        .map(|i| {
            let mut id = [0xA5; 16];
            id[0] = tick_no;
            id[1] = u8::try_from(i).unwrap();
            id
        })
        .collect()
}

fn tick_request(ids: &[[u8; 16]]) -> DispatchRequest {
    let body = TickBody {
        lent_ids: vec![LentIds {
            kind: 0x009B,
            ids: ids.iter().map(|i| hex(i)).collect(),
        }],
    };
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: dispatch::OPERATION_PROVIDER_TICK.to_owned(),
        principal: Some(dispatch::PrincipalContext::default()),
        body: serde_json::to_vec(&body).unwrap(),
        deadline_unix_ms: dispatch::DEADLINE_NO_WALL_CLOCK,
        ..DispatchRequest::default()
    }
}

fn run(fake: &Fake, intake: &mut Intake, ids: &[[u8; 16]]) -> TickReport {
    tick(intake, &tick_request(ids), fake)
}

fn intake() -> Intake {
    Intake::with_interval(LedgerInterval::DEVELOPMENT)
}

fn fake_with(namespaces: &[([u8; 16], [u8; 16])]) -> Fake {
    let f = Fake::default();
    f.m.borrow_mut().namespaces = namespaces.to_vec();
    f
}

/// Every stored row: whole key -> (body, revision).
pub(crate) type StoredRows = BTreeMap<Vec<u8>, (Vec<u8>, u64)>;

/// (S4.20 P1b-3c1) What one tick writes for `(TA, NA)` over [`skipped_seq`] plus a 100-byte lifecycle delta, at the
/// 60 s development interval, as the usage route's ALLOW test reads it back: every stored row (whole key -> (body,
/// revision)), the tenant and the namespace. Its IntervalUsage rows are READS at `T0 + 1 min` and `T0 + 3 min` and
/// STORAGE at `T0`; its GapRecords are producer-restart gaps under the lent IDs.
pub(crate) fn intake_written() -> (StoredRows, [u8; 16], [u8; 16]) {
    let f = fake_with(&[(TA, NA)]);
    skipped_seq(&f);
    f.m.borrow_mut().push(NA, 1, lifecycle(100));
    let r = run(&f, &mut intake(), &lent(1, 16));
    assert_eq!(r.conflicts, 0);
    let rows = f.m.borrow().rows.clone();
    (rows, TA, NA)
}

/// P1 epoch 1 seq 1, a skipped seq 2 (seq 3 arrives), then epoch 2 seq 1: the plan records gaps.
fn skipped_seq(f: &Fake) {
    let mut m = f.m.borrow_mut();
    m.push(NA, 0, ckpt(E1, 1, 5));
    m.push(NA, 0, ckpt(E1, 3, 7));
    m.push(NA, 0, ckpt(E2, 1, 11));
}

/// One tick over two namespaces commits, in each, the producer cursor and its UsageBatch, the lifecycle partition's
/// cursor and UsageBatch, and the IntervalUsage rows, then acks both partitions to their new cursors.
#[test]
fn p1b3b2_one_tick_over_two_namespaces_commits_cursors_batches_usage_then_acks() {
    let f = fake_with(&[(TA, NA), (TB, NB)]);
    for ns in [NA, NB] {
        let mut m = f.m.borrow_mut();
        m.push(ns, 0, ckpt(E1, 1, 5));
        m.push(ns, 1, lifecycle(100));
    }
    let r = run(&f, &mut intake(), &lent(1, 16));
    assert_eq!((r.namespaces, r.events, r.conflicts), (2, 4, 0));
    assert_eq!(r.committed, 4, "one commit per partition");
    let m = f.m.borrow();
    for (t, ns) in [(TA, NA), (TB, NB)] {
        assert_eq!(m.cursor(t, ns, 0), Some(1));
        assert_eq!(m.cursor(t, ns, 1), Some(1));
        assert_eq!(m.acked.get(&(ns, 0)), Some(&1));
        assert_eq!(m.acked.get(&(ns, 1)), Some(&1));
    }
    // per namespace: the producer cursor and its batch, the lifecycle partition's batch
    assert_eq!(m.family(0x15).len(), 4);
    assert_eq!(
        m.family(0x14).len(),
        6,
        "two partition cursors and one producer cursor each"
    );
    assert_eq!(m.total(READS), 10);
    // the level meter: 100 bytes for the rest of the 60 s interval from T0 + 1 s, in each namespace
    assert_eq!(m.total(STORAGE), 2 * 100 * 59_000);
    assert!(m.gap_ids().is_empty());
    // each ack travels in the commit that carries its partition cursor
    assert!(m.commits.iter().all(|c| c.ack.is_some()));
}

/// A duplicate checkpoint (the same producer, epoch, seq and part delivered twice) is counted once, and a second tick
/// over nothing new changes nothing.
#[test]
fn p1b3b2_a_duplicate_checkpoint_is_counted_once() {
    let f = fake_with(&[(TA, NA)]);
    {
        let mut m = f.m.borrow_mut();
        m.push(NA, 0, ckpt(E1, 1, 5));
        m.push(NA, 0, ckpt(E1, 1, 5));
    }
    let mut i = intake();
    let r = run(&f, &mut i, &lent(1, 16));
    assert!(r.duplicates >= 1, "{r:?}");
    assert_eq!(f.m.borrow().total(READS), 5);
    assert_eq!(f.m.borrow().cursor(TA, NA, 0), Some(2));
    let r = run(&f, &mut i, &lent(2, 16));
    assert_eq!(r.committed, 0);
    assert_eq!(f.m.borrow().total(READS), 5);
}

/// A skipped seq gives visible GapRecords, each under one of the tick's lent IDs: the same evidence under another
/// tick's lent IDs gives that tick's IDs, so the ID never derives from the gap's fields (SEAM-02 INV-DM-24).
#[test]
fn p1b3b2_a_skipped_seq_gives_gap_records_under_lent_ids() {
    let mut seen = Vec::new();
    for tick_no in [1, 2] {
        let f = fake_with(&[(TA, NA)]);
        skipped_seq(&f);
        let ids = lent(tick_no, 16);
        let r = run(&f, &mut intake(), &ids);
        assert_eq!(r.conflicts, 0);
        let m = f.m.borrow();
        let gaps = m.gap_ids();
        assert!(!gaps.is_empty());
        let lent_set: BTreeSet<[u8; 16]> = ids.iter().copied().collect();
        assert!(gaps.is_subset(&lent_set), "{gaps:?}");
        for (_, (body, _)) in m.family(0x1A) {
            let g = records::decode_gap_record(body).unwrap();
            assert_eq!(g.reason, records::gap_reason::PRODUCER_RESTART);
            assert_eq!(g.producer_id, P1.to_vec());
        }
        assert_eq!(m.cursor(TA, NA, 0), Some(3));
        assert_eq!(m.total(READS), 5 + 7 + 11);
        seen.push(gaps);
    }
    assert!(seen[0].is_disjoint(&seen[1]));
}

/// Race (nv-stx's condition 3; SEAM-02 YES (2)): two ticks read the same cursor revisions; the one that commits first
/// wins, the other's commit is refused `MD_CONFLICT` and writes nothing (no GapRecord, no usage, no ack); every event
/// is counted exactly once and every GapRecord carries the winner's lent IDs.
#[test]
fn p1b3b2_race_two_ticks_on_one_cursor_advance_once_and_the_loser_writes_no_gap() {
    let f = fake_with(&[(TA, NA)]);
    skipped_seq(&f);
    let ids_b = lent(2, 16);
    {
        let ids_b = ids_b.clone();
        *f.hook.borrow_mut() = Some(Box::new(move |fake: &Fake| {
            // tick B runs whole between tick A's reads and tick A's first commit
            let r = run(fake, &mut intake(), &ids_b);
            assert_eq!(r.conflicts, 0);
            assert!(r.committed >= 1);
        }));
    }
    let ids_a = lent(1, 16);
    let a = run(&f, &mut intake(), &ids_a);
    assert_eq!(a.conflicts, 1, "{a:?}");
    assert_eq!(a.committed, 0);
    assert!(f.hook.borrow().is_none(), "tick B ran");
    let m = f.m.borrow();
    assert_eq!(m.conflicts, 1);
    let gaps = m.gap_ids();
    assert!(!gaps.is_empty());
    assert!(
        gaps.iter().all(|g| ids_b.contains(g)),
        "only the winner's IDs"
    );
    assert!(
        gaps.iter().all(|g| !ids_a.contains(g)),
        "the loser wrote no GapRecord"
    );
    assert_eq!(m.total(READS), 5 + 7 + 11, "each event counted once");
    assert_eq!(m.cursor(TA, NA, 0), Some(3));
    assert_eq!(m.acked.get(&(NA, 0)), Some(&3));
}

/// Two ticks over the same gap leave exactly one GapRecord set: the first commits the gaps with its cursor CAS; the
/// second re-reads the advanced cursor, re-plans nothing and writes nothing.
#[test]
fn p1b3b2_two_ticks_over_the_same_gap_leave_one_gap_record_set() {
    let f = fake_with(&[(TA, NA)]);
    skipped_seq(&f);
    let mut i = intake();
    run(&f, &mut i, &lent(1, 16));
    let first = f.m.borrow().gap_ids();
    assert!(!first.is_empty());
    let r = run(&f, &mut i, &lent(2, 16));
    assert_eq!(r.committed, 0);
    assert_eq!(f.m.borrow().gap_ids(), first);
}

/// A held checkpoint (seq 3 before seq 2) is not lost: the cursor and the ack stop below it (the MIN over the applied
/// cursors), the next read returns it, and once seq 2 arrives both apply, with no gap.
#[test]
fn p1b3b2_a_held_checkpoint_is_reread_next_tick_and_not_lost() {
    let f = fake_with(&[(TA, NA)]);
    {
        let mut m = f.m.borrow_mut();
        m.push(NA, 0, ckpt(E1, 1, 5));
        m.push(NA, 0, ckpt(E1, 3, 7));
    }
    let mut i = intake();
    run(&f, &mut i, &lent(1, 16));
    {
        let m = f.m.borrow();
        assert_eq!(m.cursor(TA, NA, 0), Some(1));
        assert_eq!(m.acked.get(&(NA, 0)), Some(&1));
        assert_eq!(m.total(READS), 5);
    }
    f.m.borrow_mut().push(NA, 0, ckpt(E1, 2, 3));
    run(&f, &mut i, &lent(2, 16));
    let m = f.m.borrow();
    assert_eq!(m.cursor(TA, NA, 0), Some(3));
    assert_eq!(m.acked.get(&(NA, 0)), Some(&3));
    assert_eq!(m.total(READS), 5 + 7 + 3);
    assert!(m.gap_ids().is_empty());
}

/// The cursor a 0x14 or 0x15 key names: its `(cursor_kind, cursor_key)`.
fn cursor_of(key: &str) -> (u8, Vec<u8>) {
    let k = unhex(key).unwrap();
    let (_, mut r) = read_header(&k).unwrap();
    r.id().unwrap();
    (r.byte().unwrap(), r.esc().unwrap())
}

/// A plan over 256 writes (300 producers, each a cursor and a UsageBatch) splits into commits of at most 256 writes in
/// which every UsageBatch travels with its own cursor's CAS row, and the ack only in the last; the totals are whole.
#[test]
fn p1b3b2_a_plan_over_256_writes_splits_with_each_cursor_beside_its_records() {
    let f = fake_with(&[(TA, NA)]);
    {
        let mut m = f.m.borrow_mut();
        for p in 1..=300u16 {
            let mut producer = [0x9E; 16];
            producer[..2].copy_from_slice(&p.to_be_bytes());
            m.push(NA, 0, ckpt_of(producer, E1, 1, T0, 1));
        }
    }
    let r = run(&f, &mut intake(), &lent(1, 16));
    assert_eq!(r.conflicts, 0);
    let m = f.m.borrow();
    assert!(m.commits.len() >= 3, "{}", m.commits.len());
    for (i, c) in m.commits.iter().enumerate() {
        assert!(c.writes.len() <= 256);
        assert_eq!(
            c.ack.is_some(),
            i + 1 == m.commits.len(),
            "the ack in the last commit only"
        );
        let cursors: BTreeSet<(u8, Vec<u8>)> = c
            .writes
            .iter()
            .filter(|w| w.family == 0x14)
            .map(|w| cursor_of(&w.key))
            .collect();
        for w in c.writes.iter().filter(|w| w.family == 0x15) {
            assert!(
                cursors.contains(&cursor_of(&w.key)),
                "a batch without its cursor in commit {i}"
            );
        }
    }
    assert_eq!(m.total(READS), 300);
    assert_eq!(m.cursor(TA, NA, 0), Some(300));
    assert_eq!(m.family(0x15).len(), 300);
}

/// No namespaces: the tick lists once and does nothing else.
#[test]
fn p1b3b2_no_namespaces_is_a_no_op() {
    let f = fake_with(&[]);
    let r = run(&f, &mut intake(), &lent(1, 16));
    assert_eq!(r, TickReport::default());
    let m = f.m.borrow();
    assert_eq!(m.calls, [OPERATION_CONSUMER_NAMESPACES]);
    assert!(m.rows.is_empty() && m.commits.is_empty());
}

/// A gap past the lent batch defers (SEAM-02 YES (1)): with one lent ID and a plan of two gaps, the cursor stops
/// before the checkpoint that needs them and nothing of it is written; the next tick, lent 16, writes both under its
/// own IDs.
#[test]
fn p1b3b2_a_gap_past_the_lent_batch_defers_to_the_next_tick() {
    let f = fake_with(&[(TA, NA)]);
    skipped_seq(&f);
    let mut i = intake();
    let r = run(&f, &mut i, &lent(1, 1));
    assert_eq!(r.deferred, 1, "{r:?}");
    {
        let m = f.m.borrow();
        assert!(m.gap_ids().is_empty());
        assert_eq!(m.cursor(TA, NA, 0), Some(1));
        assert_eq!(m.total(READS), 5);
    }
    let ids = lent(2, 16);
    let r = run(&f, &mut i, &ids);
    assert_eq!(r.deferred, 0);
    let m = f.m.borrow();
    assert_eq!(m.gap_ids().len(), 2);
    assert!(m.gap_ids().iter().all(|g| ids.contains(g)));
    assert_eq!(m.cursor(TA, NA, 0), Some(3));
}

/// A partition answered with `feed_gap` is warned and left open: nothing is written for it, and the namespace's other
/// partitions still advance.
#[test]
fn p1b3b2_a_feed_gap_is_left_open_and_the_other_partitions_advance() {
    let f = fake_with(&[(TA, NA)]);
    {
        let mut m = f.m.borrow_mut();
        m.push(NA, 0, ckpt(E1, 1, 5));
        m.push(NA, 1, lifecycle(100));
        m.feed_gap.insert((NA, 1));
    }
    let r = run(&f, &mut intake(), &lent(1, 16));
    assert_eq!(r.feed_gaps, 1);
    let m = f.m.borrow();
    assert_eq!(m.cursor(TA, NA, 1), None);
    assert_eq!(m.acked.get(&(NA, 1)), None);
    assert_eq!(m.cursor(TA, NA, 0), Some(1));
    assert!(m.gap_ids().is_empty());
}

/// S4.20 review H1: a partition whose first retained evidence lies past order 1 (other-class events 1..=3 trimmed
/// ahead of it, storage's class-held resume) is planned and acked like any other: the cursor and the ack move to its
/// last order, and no gap is recorded, because nothing of the consumer's class is missing.
#[test]
fn s420_h1_a_partition_whose_first_retained_order_is_past_1_advances_the_cursor_and_acks() {
    let f = fake_with(&[(TA, NA)]);
    {
        let mut m = f.m.borrow_mut();
        m.push_at(NA, 1, 4, lifecycle(100));
        m.push_at(NA, 1, 5, lifecycle(50));
    }
    let r = run(&f, &mut intake(), &lent(1, 16));
    assert_eq!((r.feed_gaps, r.events, r.conflicts), (0, 2, 0));
    let m = f.m.borrow();
    assert_eq!(m.cursor(TA, NA, 1), Some(5));
    assert_eq!(m.acked.get(&(NA, 1)), Some(&5));
    assert!(m.gap_ids().is_empty());
    assert!(m.commits.iter().all(|c| c.ack.is_some()));
    // a second tick over nothing new changes nothing
    drop(m);
    let again = run(&f, &mut intake(), &lent(2, 16));
    assert_eq!((again.events, again.committed), (0, 0));
    assert_eq!(f.m.borrow().acked.get(&(NA, 1)), Some(&5));
}

/// The tick's lent IDs are the body's kind-0x009B entries only; another kind, a zero or malformed ID, and an empty or
/// unreadable body lend nothing.
#[test]
fn p1b3b2_only_the_bodys_gap_kind_ids_are_lent() {
    let body = TickBody {
        lent_ids: vec![
            LentIds {
                kind: 0x009B,
                ids: vec![hex(&[1; 16]), hex(&[0; 16]), "zz".into(), hex(&[2; 16])],
            },
            LentIds {
                kind: 0x0090,
                ids: vec![hex(&[3; 16])],
            },
        ],
    };
    assert_eq!(
        lent_gap_ids(&serde_json::to_vec(&body).unwrap()),
        [[1; 16], [2; 16]]
    );
    assert!(lent_gap_ids(b"").is_empty());
    assert!(lent_gap_ids(b"{\"x\":1}").is_empty());
}

// ---- S4.20 P2-3: the closer cursor and the intake guard (SEAM-25 §3.12.2, INV-BIL-32/33, XO Q10)

/// The interval a `0x16` or `0x17` key (whole, hex) names.
fn interval_of(family: u8, key: &str) -> u64 {
    let k = unhex(key).unwrap();
    let (_, mut r) = read_header(&k).unwrap();
    if family == 0x17 {
        r.id().unwrap();
    }
    r.u64().unwrap()
}

/// A namespace holding the closer's cursor row (kind 3, empty key) is still taken in: the 0x14 scan skips the row
/// (no halt, no partition or producer cursor), the evidence applies, and the closer's row is left as it was.
#[test]
fn s420_p2_3_a_closer_cursor_row_is_skipped_by_the_intake_scan() {
    let f = fake_with(&[(TA, NA)]);
    let mut k = KeyBuf::administrative(AdminScope::Tenant(TA), 0x14).unwrap();
    k.id(&NA).unwrap().u8(3).esc(&CursorKey::Closer.key_bytes());
    let closer_key = k.finish().unwrap();
    let body = records::encode_intake_cursor(
        &CloserCursor {
            closed_through_ms: T0,
        }
        .to_record(),
    )
    .unwrap();
    {
        let mut m = f.m.borrow_mut();
        m.revision += 1;
        let rev = m.revision;
        m.rows.insert(closer_key.clone(), (body.clone(), rev));
        m.push(NA, 0, ckpt(E1, 1, 5));
        m.push(NA, 1, lifecycle(100));
    }
    let r = run(&f, &mut intake(), &lent(1, 16));
    assert_eq!((r.conflicts, r.stopped, r.committed), (0, 0, 2), "{r:?}");
    let m = f.m.borrow();
    assert_eq!(m.cursor(TA, NA, 0), Some(1));
    assert_eq!(m.cursor(TA, NA, 1), Some(1));
    assert_eq!(m.total(READS), 5);
    assert_eq!(m.rows.get(&closer_key), Some(&(body, 1)));
}

/// Each intake commit inserts an Open IntervalStatus row for every interval its IntervalUsage rows fall in, in the same
/// commit as the cursor CAS (and the ack), carrying the namespace and the plan's evidence quality.
#[test]
fn s420_p2_3_an_intake_commit_opens_each_touched_interval_beside_its_cursor() {
    let f = fake_with(&[(TA, NA)]);
    {
        let mut m = f.m.borrow_mut();
        m.push(NA, 0, ckpt(E1, 1, 5));
        m.push(NA, 1, lifecycle(100));
    }
    let r = run(&f, &mut intake(), &lent(1, 16));
    assert_eq!(r.conflicts, 0);
    let m = f.m.borrow();
    for start in [T0, T0 + 60_000] {
        let (s, _) = m.status(start).expect("an Open row");
        assert_eq!(s.state, interval_state::OPEN);
        assert!(!s.evidence_unqualified);
        assert!(s.development_interval, "the 60 s development interval");
        assert_eq!(s.namespace_id, NA.to_vec());
    }
    assert_eq!(m.family(0x17).len(), 2);
    for c in &m.commits {
        let of = |family: u8| -> BTreeSet<u64> {
            c.writes
                .iter()
                .filter(|w| w.family == family)
                .map(|w| interval_of(family, &w.key))
                .collect()
        };
        assert!(c.writes.iter().any(|w| w.family == 0x14) && c.ack.is_some());
        assert_eq!(
            of(0x17),
            of(0x16),
            "each interval's status beside its usage"
        );
        assert!(
            c.writes
                .iter()
                .filter(|w| w.family == 0x17)
                .all(|w| w.kind == WriteKind::Insert)
        );
    }
}

/// Intake vs closer: the closer CAS-replaces the interval's row to ClosedWithGaps between the intake's reads and its
/// commit. The intake's commit loses its CAS on the 0x17 row and applies nothing; the next tick holds the event. One
/// winner, and the closed row is never changed.
#[test]
fn s420_p2_3_intake_vs_closer_race_one_winner_and_no_closed_row_changed() {
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut().push(NA, 1, lifecycle(100));
    let mut i = intake();
    run(&f, &mut i, &lent(1, 16));
    let before = f.m.borrow().total(STORAGE);
    assert_eq!(before, 100 * 59_000);
    f.m.borrow_mut().push(NA, 1, lifecycle(50));
    *f.hook.borrow_mut() = Some(Box::new(|fake: &Fake| {
        fake.m.borrow_mut().close(T0, false);
    }));
    let r = run(&f, &mut i, &lent(2, 16));
    assert_eq!((r.conflicts, r.committed), (1, 0), "{r:?}");
    let closed = {
        let m = f.m.borrow();
        assert_eq!(m.conflicts, 1);
        assert_eq!(m.total(STORAGE), before, "the loser applied nothing");
        assert_eq!(m.cursor(TA, NA, 1), Some(1));
        assert_eq!(m.acked.get(&(NA, 1)), Some(&1));
        m.status(T0).unwrap()
    };
    assert_eq!(closed.0.state, interval_state::CLOSED_WITH_GAPS);
    // the next tick sees the closed row: it holds, writes nothing and changes no closed row
    let r = run(&f, &mut i, &lent(3, 16));
    assert_eq!((r.conflicts, r.committed, r.held), (0, 0, 1), "{r:?}");
    let m = f.m.borrow();
    assert_eq!(m.status(T0), Some(closed));
    assert_eq!(m.total(STORAGE), before);
    assert_eq!(m.acked.get(&(NA, 1)), Some(&1));
}

/// P1's seq 1 (interval T0 + 1 min) is applied and that interval then closed; the next page holds P1's seq 2 (T0 +
/// 2 min), a late checkpoint of producer P2 for the closed interval, then P1's seq 3. Seq 2 applies; the cursor and the
/// ack stop before P2's checkpoint, so it and seq 3 stay in the outbox. One WARN names the interval and the count.
fn hold_setup() -> (Fake, Intake, (IntervalStatus, u64)) {
    const P2: [u8; 16] = [0x9F; 16];
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut().push(NA, 0, ckpt(E1, 1, 5));
    let mut i = intake();
    run(&f, &mut i, &lent(1, 16));
    let closed = {
        let mut m = f.m.borrow_mut();
        m.close(T0 + 60_000, false);
        m.push(NA, 0, ckpt(E1, 2, 3));
        m.push(NA, 0, ckpt_of(P2, E1, 1, T0 + 60_000, 4));
        m.push(NA, 0, ckpt(E1, 3, 2));
        m.status(T0 + 60_000).unwrap()
    };
    (f, i, closed)
}

/// The hold (XO Q10 conditions 1-3): nothing of the closed interval applies, the events before it do, the cursor and
/// the ack stop before it, the closed row is untouched and the WARN fires once with the count.
#[test]
fn s420_p2_3_evidence_for_a_closed_interval_is_held_at_its_cursor_with_one_warn() {
    let (f, mut i, closed) = hold_setup();
    let (r, log) = crate::provider::tests::captured(|| run(&f, &mut i, &lent(2, 16)));
    assert_eq!((r.conflicts, r.held, r.events), (0, 2, 3), "{r:?}");
    let m = f.m.borrow();
    assert_eq!(
        m.total(READS),
        5 + 3,
        "seq 2 applies; P2's late checkpoint does not"
    );
    assert_eq!(
        m.cursor(TA, NA, 0),
        Some(2),
        "the cursor stops before the held event"
    );
    assert_eq!(m.acked.get(&(NA, 0)), Some(&2), "the ack does not pass it");
    assert_eq!(
        m.status(T0 + 60_000),
        Some(closed),
        "no closed row is written"
    );
    assert_eq!(
        m.outbox[&(NA, 0)].len(),
        4,
        "the held events are still in the outbox"
    );
    let warns: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("evidence for a closed interval is held"))
        .collect();
    assert_eq!(warns.len(), 1, "{log}");
    assert!(warns[0].starts_with("WARN"), "{log}");
    assert!(
        warns[0].contains(&format!("interval_start_ms={}", T0 + 60_000))
            && warns[0].contains("held_events=2"),
        "{log}"
    );
    assert!(!warns[0].contains(&hex(&NA)), "no tenant data: {log}");
}

/// Across a reopen (XO Q10 condition 1): the harness rebuilt over the same backing store after a hold, with a fresh
/// intake, re-reads the held events from the outbox and holds them again: nothing is lost or applied.
#[test]
fn s420_p2_3_held_evidence_survives_a_reopen_and_is_reread() {
    let (f, mut i, closed) = hold_setup();
    run(&f, &mut i, &lent(2, 16));
    let store = std::mem::take(&mut *f.m.borrow_mut());
    drop((f, i));
    let reopened = Fake::default();
    *reopened.m.borrow_mut() = store;
    let r = run(&reopened, &mut intake(), &lent(3, 16));
    assert_eq!((r.events, r.held, r.committed), (2, 2, 0), "{r:?}");
    let m = reopened.m.borrow();
    assert_eq!(m.outbox[&(NA, 0)].len(), 4);
    assert_eq!(m.acked.get(&(NA, 0)), Some(&2));
    assert_eq!(m.total(READS), 5 + 3);
    assert_eq!(m.status(T0 + 60_000), Some(closed));
}

/// `evidence_unqualified` turns true with the first unqualified evidence and never back; an unchanged Open row is
/// still replaced at its revision (the guard a concurrent close races against).
#[test]
fn s420_p2_3_evidence_unqualified_flips_only_false_to_true() {
    let f = fake_with(&[(TA, NA)]);
    let mut i = intake();
    let mut last_rev = 0;
    for (bytes, quality, want) in [(100, 1, false), (50, 2, true), (25, 1, true)] {
        f.m.borrow_mut().push(NA, 1, lifecycle_q(bytes, quality));
        let r = run(&f, &mut i, &lent(1, 16));
        assert_eq!((r.conflicts, r.stopped), (0, 0), "{r:?}");
        let (s, rev) = f.m.borrow().status(T0).unwrap();
        assert_eq!(s.state, interval_state::OPEN);
        assert_eq!(s.evidence_unqualified, want, "after quality {quality}");
        assert!(rev > last_rev, "every applying commit writes the row");
        last_rev = rev;
    }
    assert_eq!(f.m.borrow().total(STORAGE), (100 + 50 + 25) * 59_000);
}

/// A development-clock closure: held while the read time is absent, but on production time (present, development
/// false) it counts as Open, the evidence applies and the row is not rewritten (the closer re-closes it, P2-4).
#[test]
fn s420_p2_3_a_development_clock_closure_holds_until_production_time_and_is_not_rewritten() {
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut().push(NA, 1, lifecycle(100));
    let mut i = intake();
    run(&f, &mut i, &lent(1, 16));
    {
        let mut m = f.m.borrow_mut();
        m.close(T0, true);
        m.push(NA, 1, lifecycle(50));
    }
    let dev = f.m.borrow().status(T0).unwrap();
    let r = run(&f, &mut i, &lent(2, 16));
    assert_eq!(r.held, 1, "no read time: not production, so it holds");
    assert_eq!(f.m.borrow().total(STORAGE), 100 * 59_000);
    f.m.borrow_mut().read_time = Some(ConsumerReadTime {
        qualified_now: "00".repeat(48),
        quality: 1,
        development: false,
    });
    let r = run(&f, &mut i, &lent(3, 16));
    assert_eq!((r.held, r.conflicts), (0, 0), "{r:?}");
    let m = f.m.borrow();
    assert_eq!(m.total(STORAGE), 150 * 59_000);
    assert_eq!(m.status(T0), Some(dev), "not rewritten by intake");
}
