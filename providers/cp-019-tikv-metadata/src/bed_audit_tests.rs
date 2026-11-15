//! `read_t1` over real encoded values in the in-memory store: a namespace reads its own batches in order and its
//! outbox from order 1 (ALLOW); another namespace's rows at the same partition are not in its ranges, and another
//! namespace's correctly stamped row planted in its range is refused (DENY, INV-MD-05); a gap is refused.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_metadata::authority::NamespaceKey;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::event_type;
use nv_stx_types::id::{NamespaceId, OutboxEventId, TenantId};

use super::*;
use crate::lb_adapter::PolicyStateStore;
use crate::record_value::encode_owned;
use crate::test_doubles::MemPolicyStore;

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn batch(m: &mut MemPolicyStore, owner: &NamespaceScope, at: &NamespaceScope, seq: u64, p: u16) {
    let k = AuditBatchKey {
        stream_kind: STREAM_T1,
        partition: p,
        batch_seq: seq,
    };
    let body = AuditBatchBody::new(vec![u8::try_from(seq).unwrap(); 30]).unwrap();
    let v = encode_owned(owner, &k.encode_in(owner).unwrap(), &body).unwrap();
    m.insert(k.encode_in(at).unwrap(), v);
}

fn event(m: &mut MemPolicyStore, owner: &NamespaceScope, order: u64, p: u16) {
    let id = OutboxEventId::from_bytes([u8::try_from(order).unwrap(); 16]).unwrap();
    let k = OutboxEventKey {
        partition: p,
        commit_order: order,
        event: id,
    };
    let e = OutboxEvent {
        id: id.as_bytes().to_vec(),
        r#type: event_type(EventClass::AuditRequired),
        time_ns: 1,
        partition: u32::from(p),
        commit_order: order,
        commit_id: Vec::new(),
        policy_generation: 1,
        trace_id: Vec::new(),
        data: vec![7; 8],
        bytes_through: None,
    };
    let key = k.encode_in(owner).unwrap();
    m.insert(key.clone(), encode_owned(owner, &key, &e).unwrap());
}

fn read(m: &MemPolicyStore, at: &NamespaceScope, p: u16) -> Result<T1Stream, MdError> {
    futures_lite(async {
        let mut s = m.snapshot().await.unwrap();
        read_t1(&mut s, at, p).await
    })
}

fn futures_lite<F: core::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn a_namespace_reads_its_own_partition_and_nothing_else() {
    let (a, b) = (ns(2), ns(3));
    let mut m = MemPolicyStore::default();
    for s in [2, 1] {
        batch(&mut m, &a, &a, s, 5);
    }
    batch(&mut m, &a, &a, 1, 6);
    batch(&mut m, &b, &b, 1, 5);
    for o in 1..=3 {
        event(&mut m, &a, o, 5);
    }
    event(&mut m, &b, 1, 5);
    let got = read(&m, &a, 5).unwrap();
    let seqs: Vec<u64> = got.batches.iter().map(|(k, _)| k.batch_seq).collect();
    assert_eq!(seqs, vec![1, 2]);
    assert_eq!(got.batches[1].1.as_bytes(), &[2; 30][..]);
    let orders: Vec<u64> = got.events.iter().map(|(k, _)| k.commit_order).collect();
    assert_eq!(orders, vec![1, 2, 3]);
    // B reads only its own rows at the same partition
    let gb = read(&m, &b, 5).unwrap();
    assert_eq!((gb.batches.len(), gb.events.len()), (1, 1));
    // an empty partition is empty, never an error
    let empty = read(&m, &a, 9).unwrap();
    assert!(empty.batches.is_empty() && empty.events.is_empty());
}

#[test]
fn a_foreign_row_in_the_range_and_a_gap_are_refused() {
    let (a, b) = (ns(2), ns(3));
    let mut m = MemPolicyStore::default();
    batch(&mut m, &a, &a, 1, 5);
    // B's correctly stamped batch planted at A's key for batch 2
    batch(&mut m, &b, &a, 2, 5);
    assert_eq!(
        read(&m, &a, 5).unwrap_err().code(),
        nv_stx_errors::md::MD_OWNERSHIP_MISMATCH
    );
    let mut g = MemPolicyStore::default();
    event(&mut g, &a, 1, 5);
    event(&mut g, &a, 3, 5);
    assert_eq!(
        read(&g, &a, 5).unwrap_err().code(),
        nv_stx_errors::md::MD_VALUE_MALFORMED
    );
}

/// S6.23 M6b-1: `read_infra` returns the infrastructure stream's events from seq 1 to below its head, verbatim
/// (ALLOW; an empty stream reads empty); a gap, a row at the head, and a head past its rows are refused (DENY).
#[test]
fn the_infrastructure_stream_reads_gap_free_below_its_head() {
    use nv_stx_metadata::records::admin_audit::{AdminAuditEvent, AdminAuditHead};
    use nv_stx_metadata::records::infra_audit::{
        encode_infra_audit_event, encode_infra_audit_head, infra_audit_event_key,
        infra_audit_head_key,
    };
    let put_event = |m: &mut MemPolicyStore, seq: u64| {
        let k = infra_audit_event_key(0, seq).unwrap();
        let body = AdminAuditEvent::new(vec![u8::try_from(seq).unwrap(); 4]).unwrap();
        m.insert(k.clone(), encode_infra_audit_event(&k, &body, 1).unwrap());
    };
    let put_head = |m: &mut MemPolicyStore, next: u64| {
        let k = infra_audit_head_key(0).unwrap();
        let v = encode_infra_audit_head(&k, &AdminAuditHead { next_seq: next }, next - 1).unwrap();
        m.insert(k, v);
    };
    let read_infra_of = |m: &MemPolicyStore| {
        futures_lite(async {
            let mut s = m.snapshot().await.unwrap();
            read_infra(&mut s, 0).await
        })
    };
    assert!(
        read_infra_of(&MemPolicyStore::default())
            .unwrap()
            .is_empty()
    );
    let mut m = MemPolicyStore::default();
    put_event(&mut m, 1);
    put_event(&mut m, 2);
    put_head(&mut m, 3);
    assert_eq!(
        read_infra_of(&m).unwrap(),
        vec![(1, vec![1; 4]), (2, vec![2; 4])]
    );
    // DENY: a head past its rows (a row missing), a row at the head, a gap
    put_head(&mut m, 4);
    assert!(read_infra_of(&m).is_err());
    put_head(&mut m, 2);
    assert!(read_infra_of(&m).is_err());
    let mut g = MemPolicyStore::default();
    put_event(&mut g, 1);
    put_event(&mut g, 3);
    put_head(&mut g, 4);
    assert_eq!(
        read_infra_of(&g).unwrap_err().code(),
        nv_stx_errors::md::MD_VALUE_MALFORMED
    );
}
