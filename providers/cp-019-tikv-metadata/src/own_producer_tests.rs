//! S4.21 5b-2: [`own_lb_producer`], the record half of C2 `OwnMeterProducer`, over in-memory [`AssignmentStore`]s. The
//! oracle is the stored bytes, decoded by the record codec (never the function's own answer alone).
//!
//! - ALLOW: the cluster's first ask creates the [`CLUSTER_SITE_RACK`] record (the issuer's shard, generation 1) holding
//!   the node's LbRelay producer at index 0; asking again answers the same id and generation and mints nothing; a second
//!   node gets a different id in the same record (generation 2); a producer recorded in another site/rack's record is
//!   answered as stored.
//! - RACE: two concurrent first asks for one node over one interleaving store (each read and write is a separate step,
//!   a write over a changed key is `MD_CONFLICT`, as TiKV's optimistic commit) end with ONE cluster record holding ONE
//!   producer for the node, and both asks answer it; two concurrent first asks for two nodes end with one record
//!   holding both; two records already present converge on the smaller key with every producer kept once and the
//!   larger record deleted.
//! - DENY: a family past the reader's bound is refused before any mint or write; the delete helper refuses a stale
//!   generation and an absent record (`MD_CONFLICT`, nothing deleted).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::collections::BTreeMap;
use std::sync::Mutex;

use super::*;
use crate::infra_assign::tests::{MemAssignments, block};
use crate::lb_adapter::ScanPairs;

/// A deterministic issuer: producer and shard bytes from a per-issuer tag and a counter (a test stand-in for the storage
/// kernel's CSPRNG draws).
struct Issuer {
    tag: u8,
    next: AtomicU8,
    producers: AtomicUsize,
    shards: AtomicUsize,
}

impl Issuer {
    fn new(tag: u8) -> Self {
        Self {
            tag,
            next: AtomicU8::new(1),
            producers: AtomicUsize::new(0),
            shards: AtomicUsize::new(0),
        }
    }

    fn bytes(&self) -> [u8; 16] {
        let mut b = [self.tag; 16];
        b[15] = self.next.fetch_add(1, Ordering::SeqCst);
        b
    }
}

impl ProducerIssuer for Issuer {
    fn producer(&self) -> Result<ProducerId, NvStxError> {
        self.producers.fetch_add(1, Ordering::SeqCst);
        Ok(ProducerId::from_bytes(self.bytes()).unwrap())
    }
    fn shard(&self) -> Result<ShardId, NvStxError> {
        self.shards.fetch_add(1, Ordering::SeqCst);
        Ok(ShardId::from_bytes(self.bytes()).unwrap())
    }
}

fn node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

/// Every stored TelemetryAssignment record, decoded: (site_rack, shard bytes) → (generation, producers as (node byte,
/// kind, index, producer id)).
type Family = BTreeMap<(Vec<u8>, [u8; 16]), (u64, Vec<(u8, u32, u32, [u8; 16])>)>;

fn family(rows: &BTreeMap<Vec<u8>, Vec<u8>>) -> Family {
    rows.iter()
        .filter(|(k, _)| k.starts_with(&telemetry_assignment_prefix()))
        .map(|(k, v)| {
            let (id, body) = decode_telemetry_assignment(k, v).unwrap();
            let ps = body
                .producers
                .iter()
                .map(|p| {
                    (
                        p.node_id[0],
                        p.producer_kind,
                        p.producer_index,
                        p.producer_id.as_slice().try_into().unwrap(),
                    )
                })
                .collect();
            (
                (id.site_rack, *id.shard.as_bytes()),
                (body.assignment_generation, ps),
            )
        })
        .collect()
}

fn mem_family(m: &MemAssignments) -> Family {
    family(&m.rows.lock().unwrap())
}

/// The producers recorded for node `n` across the family (node byte → ids).
fn producers_of(f: &Family, n: u8) -> Vec<[u8; 16]> {
    f.values()
        .flat_map(|(_, ps)| ps.iter())
        .filter(|p| p.0 == n)
        .map(|p| p.3)
        .collect()
}

fn ask(store: &impl AssignmentStore, issuer: &Issuer, n: u8) -> OwnMeterProducerAnswer {
    block(own_lb_producer(store, issuer, &node(n))).unwrap()
}

#[test]
fn s421_allow_first_ask_mints_and_records_then_answers_the_same() {
    let m = MemAssignments::default();
    let issuer = Issuer::new(0xA0);
    let first = ask(&m, &issuer, 0x4C);
    assert_eq!(first.producer_index, 0);
    assert_eq!(first.assignment_generation.get(), 1);
    // the oracle: the stored record, the cluster's one, under the issuer's shard
    let f = mem_family(&m);
    assert_eq!(f.len(), 1);
    let ((site_rack, _), (generation, ps)) = f.iter().next().unwrap();
    assert_eq!(site_rack.as_slice(), CLUSTER_SITE_RACK);
    assert_eq!(*generation, 1);
    assert_eq!(ps, &vec![(0x4C, 1, 0, *first.producer_id.as_bytes())]);
    assert_eq!(issuer.shards.load(Ordering::SeqCst), 1);
    // asking again: the same id and generation, nothing minted or written
    let before = m.rows.lock().unwrap().clone();
    assert_eq!(ask(&m, &issuer, 0x4C), first);
    assert_eq!(issuer.producers.load(Ordering::SeqCst), 1);
    assert_eq!(*m.rows.lock().unwrap(), before);
    // a second lb node: a different id, in the same record, at generation 2
    let second = ask(&m, &issuer, 0x4B);
    assert_ne!(second.producer_id, first.producer_id);
    assert_eq!(second.assignment_generation.get(), 2);
    let f = mem_family(&m);
    assert_eq!(f.len(), 1, "one record");
    assert_eq!(producers_of(&f, 0x4C), vec![*first.producer_id.as_bytes()]);
    assert_eq!(producers_of(&f, 0x4B), vec![*second.producer_id.as_bytes()]);
    assert_eq!(issuer.shards.load(Ordering::SeqCst), 1, "no second shard");
    // the first node again: its id, at the record's generation now
    let again = ask(&m, &issuer, 0x4C);
    assert_eq!(again.producer_id, first.producer_id);
    assert_eq!(again.assignment_generation.get(), 2);
}

#[test]
fn s421_allow_a_producer_recorded_in_another_record_is_answered_as_stored() {
    let m = MemAssignments::default();
    let rack = TelemetryAssignmentKey {
        site_rack: b"site-a/rack-1".to_vec(),
        shard: ShardId::from_bytes([0x5D; 16]).unwrap(),
    };
    let seeded = ProducerId::from_bytes([0x4D; 16]).unwrap();
    block(put_telemetry_assignment(
        &m,
        &rack,
        vec![Producer::new(&node(0x4C), 1, 0, &seeded)],
        None,
    ))
    .unwrap();
    let issuer = Issuer::new(0xA0);
    let a = ask(&m, &issuer, 0x4C);
    assert_eq!(a.producer_id, seeded);
    assert_eq!(a.assignment_generation.get(), 1);
    assert_eq!(issuer.producers.load(Ordering::SeqCst), 0, "nothing minted");
    assert_eq!(mem_family(&m).len(), 1, "no cluster record created");
    // PRESERVE: a StorageWorker producer or another index of the node is not the lb's LbRelay index 0
    let m = MemAssignments::default();
    block(put_telemetry_assignment(
        &m,
        &rack,
        vec![
            Producer::new(&node(0x4C), 2, 0, &seeded),
            Producer::new(
                &node(0x4C),
                1,
                7,
                &ProducerId::from_bytes([0x4E; 16]).unwrap(),
            ),
        ],
        None,
    ))
    .unwrap();
    let a = ask(&m, &issuer, 0x4C);
    assert_ne!(a.producer_id, seeded);
    assert_eq!(a.producer_index, 0);
    assert_eq!(issuer.producers.load(Ordering::SeqCst), 1);
}

/// One record's key at (`site_rack`, `shard` bytes).
fn key_of(site_rack: &[u8], shard: u8) -> TelemetryAssignmentKey {
    TelemetryAssignmentKey {
        site_rack: site_rack.to_vec(),
        shard: ShardId::from_bytes([shard; 16]).unwrap(),
    }
}

#[test]
fn s421_race_two_records_present_converge_on_the_smaller_key() {
    let m = MemAssignments::default();
    // two cluster records, as two racing creates leave them: 0x10 holds node 0x4C, 0x20 holds 0x4B and (the same node
    // recorded twice by two racers) another id for 0x4C
    let small = key_of(CLUSTER_SITE_RACK, 0x10);
    let large = key_of(CLUSTER_SITE_RACK, 0x20);
    let p = |b: u8| ProducerId::from_bytes([b; 16]).unwrap();
    block(put_telemetry_assignment(
        &m,
        &small,
        vec![Producer::new(&node(0x4C), 1, 0, &p(0x61))],
        None,
    ))
    .unwrap();
    block(put_telemetry_assignment(
        &m,
        &large,
        vec![
            Producer::new(&node(0x4B), 1, 0, &p(0x62)),
            Producer::new(&node(0x4C), 1, 0, &p(0x63)),
        ],
        None,
    ))
    .unwrap();
    let issuer = Issuer::new(0xA0);
    // node 0x4C asks: the family converges first, and the smaller key's id for it stands
    let a = ask(&m, &issuer, 0x4C);
    assert_eq!(a.producer_id, p(0x61));
    let f = mem_family(&m);
    assert_eq!(f.len(), 1, "the larger record is deleted");
    let ((_, shard), (generation, _)) = f.iter().next().unwrap();
    assert_eq!(*shard, [0x10; 16]);
    assert_eq!(*generation, 2, "one move into the smaller record");
    assert_eq!(producers_of(&f, 0x4C), vec![[0x61; 16]]);
    assert_eq!(
        producers_of(&f, 0x4B),
        vec![[0x62; 16]],
        "moved, its id kept"
    );
    assert_eq!(issuer.producers.load(Ordering::SeqCst), 0);
    // the store's reader loads the converged family (no producer twice)
    let accept = crate::assign_cache::RecordAcceptance::new(std::sync::Arc::new(m));
    block(accept.refresh()).unwrap();
}

/// A store whose read and write of one `read_write` (or `delete_if`) are separate steps with a yield between them: a
/// write over a key that changed since its read is `MD_CONFLICT`, nothing written (TiKV's optimistic commit). Two
/// tasks on one thread interleave at every yield.
#[derive(Default)]
struct Interleaving {
    rows: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
}

async fn yield_once() {
    let mut yielded = false;
    core::future::poll_fn(|cx| {
        if yielded {
            core::task::Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            core::task::Poll::Pending
        }
    })
    .await;
}

impl AssignmentStore for Interleaving {
    async fn read_write<T, F>(&self, key: Vec<u8>, decide: F) -> Result<T, MdError>
    where
        T: Send,
        F: FnOnce(Option<&[u8]>) -> Result<(Option<Vec<u8>>, T), MdError> + Send,
    {
        let read = self.rows.lock().unwrap().get(&key).cloned();
        yield_once().await;
        let (write, answer) = decide(read.as_deref())?;
        let Some(v) = write else {
            return Ok(answer);
        };
        let mut rows = self.rows.lock().unwrap();
        if rows.get(&key) != read.as_ref() {
            return Err(conflict());
        }
        rows.insert(key, v);
        Ok(answer)
    }

    async fn scan(&self, start: Vec<u8>, end: Vec<u8>, limit: u32) -> Result<ScanPairs, MdError> {
        let rows: ScanPairs = self
            .rows
            .lock()
            .unwrap()
            .range(start..end)
            .take(usize::try_from(limit).unwrap())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        yield_once().await;
        Ok(rows)
    }

    async fn delete_if<F>(&self, key: Vec<u8>, decide: F) -> Result<(), MdError>
    where
        F: FnOnce(Option<&[u8]>) -> Result<bool, MdError> + Send,
    {
        let read = self.rows.lock().unwrap().get(&key).cloned();
        yield_once().await;
        if !decide(read.as_deref())? {
            return Ok(());
        }
        let mut rows = self.rows.lock().unwrap();
        if rows.get(&key) != read.as_ref() {
            return Err(conflict());
        }
        rows.remove(&key);
        Ok(())
    }
}

/// Runs `a` and `b` concurrently on one thread, interleaved at every yield.
fn race<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    block(async {
        let mut a = core::pin::pin!(a);
        let mut b = core::pin::pin!(b);
        let (mut ra, mut rb) = (None, None);
        core::future::poll_fn(|cx| {
            if ra.is_none()
                && let core::task::Poll::Ready(v) = a.as_mut().poll(cx)
            {
                ra = Some(v);
            }
            if rb.is_none()
                && let core::task::Poll::Ready(v) = b.as_mut().poll(cx)
            {
                rb = Some(v);
            }
            if ra.is_some() && rb.is_some() {
                core::task::Poll::Ready(())
            } else {
                core::task::Poll::Pending
            }
        })
        .await;
        (ra.unwrap(), rb.unwrap())
    })
}

#[test]
fn s421_race_two_first_asks_for_one_node_converge_on_one_record_and_one_producer() {
    let store = Interleaving::default();
    // two storage nodes, each with its own kernel issuer, answer the same lb node's first ask at once
    let (one, two) = (Issuer::new(0xA1), Issuer::new(0xA2));
    let (a, b) = race(
        own_lb_producer(&store, &one, &node(0x4C)),
        own_lb_producer(&store, &two, &node(0x4C)),
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    // both minted and both created a record (the race really happened), and both answer the one surviving producer
    assert_eq!(one.shards.load(Ordering::SeqCst), 1);
    assert_eq!(two.shards.load(Ordering::SeqCst), 1);
    assert_eq!(a, b);
    let f = family(&store.rows.lock().unwrap());
    assert_eq!(f.len(), 1, "ONE record for the site/rack: {f:?}");
    assert_eq!(f.keys().next().unwrap().0.as_slice(), CLUSTER_SITE_RACK);
    assert_eq!(
        producers_of(&f, 0x4C),
        vec![*a.producer_id.as_bytes()],
        "ONE producer for the node"
    );
    // and a later ask answers it with nothing minted
    let later = Issuer::new(0xA3);
    assert_eq!(
        block(own_lb_producer(&store, &later, &node(0x4C))).unwrap(),
        a
    );
    assert_eq!(later.producers.load(Ordering::SeqCst), 0);
    // the reader loads the converged family
    let accept = crate::assign_cache::RecordAcceptance::new(std::sync::Arc::new(store));
    block(accept.refresh()).unwrap();
}

#[test]
fn s421_race_two_first_asks_for_two_nodes_keep_both_in_one_record() {
    let store = Interleaving::default();
    let (one, two) = (Issuer::new(0xA1), Issuer::new(0xA2));
    let (a, b) = race(
        own_lb_producer(&store, &one, &node(0x4C)),
        own_lb_producer(&store, &two, &node(0x4B)),
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_ne!(a.producer_id, b.producer_id);
    let f = family(&store.rows.lock().unwrap());
    assert_eq!(f.len(), 1, "one record: {f:?}");
    assert_eq!(producers_of(&f, 0x4C), vec![*a.producer_id.as_bytes()]);
    assert_eq!(producers_of(&f, 0x4B), vec![*b.producer_id.as_bytes()]);
    // the same two asks against a record that already exists race on its generation: one re-reads and adds
    let (three, four) = (Issuer::new(0xA3), Issuer::new(0xA4));
    let (c, d) = race(
        own_lb_producer(&store, &three, &node(0x4A)),
        own_lb_producer(&store, &four, &node(0x49)),
    );
    let (c, d) = (c.unwrap(), d.unwrap());
    let f = family(&store.rows.lock().unwrap());
    assert_eq!(f.len(), 1);
    assert_eq!(producers_of(&f, 0x4A), vec![*c.producer_id.as_bytes()]);
    assert_eq!(producers_of(&f, 0x49), vec![*d.producer_id.as_bytes()]);
    assert_eq!(
        three.shards.load(Ordering::SeqCst) + four.shards.load(Ordering::SeqCst),
        0
    );
    let (_, (generation, ps)) = f.iter().next().unwrap();
    assert_eq!(ps.len(), 4);
    assert_eq!(
        *generation,
        c.assignment_generation
            .get()
            .max(d.assignment_generation.get())
    );
}

#[test]
fn s421_deny_a_family_past_the_bound_and_a_stale_delete() {
    // DENY: past MAX_TELEMETRY_RECORDS records the ask is refused, nothing minted or written
    let m = MemAssignments::default();
    for i in 0..=MAX_TELEMETRY_RECORDS {
        let mut shard = [0x30; 16];
        shard[..4].copy_from_slice(&i.to_be_bytes());
        let id = TelemetryAssignmentKey {
            site_rack: b"site-b".to_vec(),
            shard: ShardId::from_bytes(shard).unwrap(),
        };
        block(put_telemetry_assignment(&m, &id, Vec::new(), None)).unwrap();
    }
    let before = m.rows.lock().unwrap().clone();
    let issuer = Issuer::new(0xA0);
    let e = block(own_lb_producer(&m, &issuer, &node(0x4C))).unwrap_err();
    assert_eq!(e.code(), md::MD_BOUND_EXCEEDED);
    assert_eq!(issuer.producers.load(Ordering::SeqCst), 0);
    assert_eq!(*m.rows.lock().unwrap(), before);
    // DENY: the delete helper refuses a stale generation and an absent record (MD_CONFLICT, nothing deleted)
    let m = MemAssignments::default();
    let id = key_of(CLUSTER_SITE_RACK, 0x10);
    block(put_telemetry_assignment(&m, &id, Vec::new(), None)).unwrap();
    for stale in [0, 2] {
        let e = block(delete_telemetry_assignment(&m, &id, stale)).unwrap_err();
        assert_eq!(e.code(), md::MD_CONFLICT);
    }
    assert_eq!(mem_family(&m).len(), 1);
    block(delete_telemetry_assignment(&m, &id, 1)).unwrap();
    assert!(mem_family(&m).is_empty());
    let e = block(delete_telemetry_assignment(&m, &id, 1)).unwrap_err();
    assert_eq!(e.code(), md::MD_CONFLICT);
}

/// S3.4 (SEAM-25 owner ruling B2 as amended, conditions (1) and (6), 19 November 2026): a storage node's plugin-work
/// producer, `(node, ExtensionHost, 0)`, through the same record half. ALLOW: the first ask mints and records kind 6,
/// index 0; asking again (a restart) answers the same id and mints nothing. DENY: another node's ExtensionHost producer
/// and this node's own LbRelay producer are never answered for it: each slot keeps its own id.
#[test]
fn s34_extension_host_producer_is_its_nodes_own_slot_and_survives_a_restart() {
    let m = MemAssignments::default();
    let issuer = Issuer::new(0xE0);
    let other = block(own_extension_host_producer(&m, &issuer, &node(0x51))).unwrap();
    let lb_same_node = ask(&m, &issuer, 0x53);
    let mine = block(own_extension_host_producer(&m, &issuer, &node(0x53))).unwrap();
    assert_eq!(mine.producer_index, EXTENSION_HOST_PRODUCER_INDEX);
    assert_ne!(mine.producer_id, other.producer_id, "never another node's");
    assert_ne!(mine.producer_id, lb_same_node.producer_id, "never its lb's");
    // the oracle: the stored record holds each slot once with its own id
    let f = mem_family(&m);
    assert_eq!(f.len(), 1);
    let (_, ps) = f.values().next().unwrap();
    assert!(ps.contains(&(0x51, 6, 0, *other.producer_id.as_bytes())));
    assert!(ps.contains(&(0x53, 1, 0, *lb_same_node.producer_id.as_bytes())));
    assert!(ps.contains(&(0x53, 6, 0, *mine.producer_id.as_bytes())));
    // a restart asks again: the same id, nothing minted or written
    let draws = issuer.producers.load(Ordering::SeqCst);
    let before = m.rows.lock().unwrap().clone();
    let again = block(own_extension_host_producer(&m, &issuer, &node(0x53))).unwrap();
    assert_eq!(again.producer_id, mine.producer_id);
    assert_eq!(issuer.producers.load(Ordering::SeqCst), draws);
    assert_eq!(*m.rows.lock().unwrap(), before);
}
