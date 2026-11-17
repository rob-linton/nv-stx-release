//! `read_infra` over real encoded values in the in-memory store (moved from `bed_audit_tests.rs` when the read left the
//! bed-only module).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_metadata::records::admin_audit::{AdminAuditEvent, AdminAuditHead};
use nv_stx_metadata::records::infra_audit::{
    encode_infra_audit_event, encode_infra_audit_head, infra_audit_event_key, infra_audit_head_key,
};

use super::*;
use crate::lb_adapter::PolicyStateStore;
use crate::test_doubles::MemPolicyStore;

fn futures_lite<F: core::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

/// S6.23 M6b-1: `read_infra` returns the infrastructure stream's events from seq 1 to below its head, verbatim
/// (ALLOW; an empty stream reads empty); a gap, a row at the head, and a head past its rows are refused (DENY).
#[test]
fn the_infrastructure_stream_reads_gap_free_below_its_head() {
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
