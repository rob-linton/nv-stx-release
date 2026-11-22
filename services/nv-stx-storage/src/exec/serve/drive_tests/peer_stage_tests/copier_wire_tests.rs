//! S4.32 S5 copier (item 2): the coordinator's inverses of the C4 target's wire conversions
//! ([`crate::exec::peer_stage::receipt_from_wire`], [`crate::exec::peer_stage::staged_from_owned`]).
//!
//! - ALLOW: every `DurabilityReceipt` of a REAL stage (a real CP-014 pool's `fdatasync`) decodes, re-encodes to the
//!   exact wire bytes the target sent, names the target node, its pool and allocation, and carries the synced digest;
//!   an owned record of gathered parts round-trips through the wire form to the same record with its bytes joined, and
//!   its digest is the SHA-256 of those bytes (an independent digest, not the record's word).
//! - DENY: a receipt with a malformed field (a short locator, an unknown flush profile or qualification, a short
//!   digest) decodes to nothing; an empty record has no wire form.

use super::*;
use crate::exec::peer_stage::{owned_record, receipt_from_wire, receipt_wire, staged_from_owned};

/// The wire receipts of one real stage of records 1 and 2 on a fresh bed.
async fn real_receipts(tag: &str, pool: DriveId) -> (Bed, Vec<pp::DurabilityReceipt>) {
    let b = bed(tag, pool);
    let mut s = session(ServiceRole::Storage, COORD);
    let r = b
        .target
        .serve(
            &mut s,
            &stage_env(stage_body(token(&Grant::ok()), ALLOC, 1)),
        )
        .await;
    let Some(Resp::StageReceipt(rc)) = r.body.as_ref() else {
        panic!("{r:?}")
    };
    (b, rc.receipts.clone())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s5_receipt_from_wire_round_trips_a_real_stage() {
    let (b, wire) = real_receipts("cw-rt", [0xE7; 16]).await;
    assert_eq!(wire.len(), 2);
    for (w, n) in wire.iter().zip([1u8, 2]) {
        let (d, synced) = receipt_from_wire(w).expect("a real receipt decodes");
        assert_eq!(d.node, node(NODE), "the target's own node");
        assert_eq!(d.record_id, RecordId::from_bytes(record_id(n)).unwrap());
        assert_eq!(d.locator.pool_id, b.pool, "the target's pool");
        assert_eq!(d.locator.allocation_id, ALLOC, "the target's allocation");
        // the independent oracle: the SHA-256 of the payload staged, computed here
        assert_eq!(synced.to_vec(), sha(&payload(n)));
        assert_eq!(
            receipt_wire(&d, synced).as_ref(),
            Some(w),
            "decode then encode is the wire the target sent, field for field"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s5_receipt_from_wire_refuses_a_malformed_field() {
    let (_b, wire) = real_receipts("cw-deny", [0xE8; 16]).await;
    let w = &wire[0];
    type Edit = fn(&mut pp::DurabilityReceipt);
    #[rustfmt::skip]
    let rows: [(&str, Edit); 6] = [
        ("short locator", |w| { w.locator.pop(); }),
        ("unknown flush profile", |w| w.flush_profile = 0xFFFF),
        ("unknown qualification", |w| w.qualification = 0xFFFF),
        ("short synced digest", |w| { w.payload_sha256.pop(); }),
        ("short node", |w| { w.node.pop(); }),
        ("no representation", |w| w.representation = None),
    ];
    assert!(receipt_from_wire(w).is_some(), "harness: the base decodes");
    for (name, edit) in rows {
        let mut bad = w.clone();
        edit(&mut bad);
        assert!(receipt_from_wire(&bad).is_none(), "{name}: decoded");
    }
}

/// The decoded receipts of one real stage of records 1 and 2 (they agree on pool, allocation and generation).
async fn decoded_receipts(
    tag: &str,
    pool: DriveId,
) -> Vec<nv_stx_encoded_store::receipt::DurabilityReceipt> {
    let (_b, wire) = real_receipts(tag, pool).await;
    wire.iter()
        .map(|w| receipt_from_wire(w).expect("a real receipt decodes").0)
        .collect()
}

// S4.32 S5 part 3 (XO MAJOR, nv-stx8 LOW): DENY: a target-chosen job whose receipts all name the marker as their
// allocation is refused by the copier's one-location check (the `_` arm of `stage_job`: nothing counted, no ack)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s5_one_location_refuses_a_target_chosen_receipt_naming_the_marker() {
    use nv_stx_auth::capability::{ReplicaAllocation, TARGET_CHOSEN_WIRE};
    let mut rs = decoded_receipts("cw-marker", [0xE9; 16]).await;
    for r in &mut rs {
        r.locator.allocation_id = TARGET_CHOSEN_WIRE;
    }
    assert!(
        !crate::exec::copier::one_location(&rs, ReplicaAllocation::TargetChosen),
        "the marker is never a location of record"
    );
}

// S4.32 S5 part 3 (XO MAJOR, nv-stx8 LOW): ALLOW: the same job with the target's real allocation is one location
// (end to end: put_tests' s432_s5_target_chosen_c3_records_each_peers_own_location records it)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s5_one_location_takes_a_target_chosen_receipt_naming_its_allocation() {
    use nv_stx_auth::capability::ReplicaAllocation;
    let rs = decoded_receipts("cw-real", [0xEA; 16]).await;
    assert_eq!(
        rs[0].locator.allocation_id, ALLOC,
        "harness: the real allocation"
    );
    assert!(crate::exec::copier::one_location(
        &rs,
        ReplicaAllocation::TargetChosen
    ));
}

#[test]
fn s432_s5_staged_from_owned_round_trips_a_gathered_record() {
    let mut staged = staged(3);
    let whole = staged.payload.clone();
    let owned = owned_record(staged.clone()).unwrap();
    // the PUT's records hold the received windows as parts (S6.27): split the same bytes into three
    let gathered = nv_stx_object_io::pipeline::drive_io::OwnedRecord {
        payload: Vec::new(),
        parts: vec![
            prost::bytes::Bytes::copy_from_slice(&whole[..100]),
            prost::bytes::Bytes::copy_from_slice(&whole[100..5000]),
            prost::bytes::Bytes::copy_from_slice(&whole[5000..]),
        ],
        ..owned.clone()
    };
    for (what, rec) in [("flat", &owned), ("gathered", &gathered)] {
        let w = staged_from_owned(rec).unwrap_or_else(|| panic!("{what}: a wire form"));
        assert_eq!(w.payload, whole, "{what}: the stored bytes, in order");
        assert_eq!(w.payload_sha256, sha(&whole), "{what}: their own digest");
        assert_eq!(w.payload_len, 0, "{what}: inline");
        assert_eq!(w, staged, "{what}: the wire form the target decodes");
        let back = owned_record(w).unwrap();
        assert_eq!(back.record_id, owned.record_id);
        assert_eq!(back.kind, owned.kind);
        assert_eq!(back.security_domain, owned.security_domain);
        assert_eq!(back.representation, owned.representation);
        assert_eq!(back.logical_length, owned.logical_length);
        assert_eq!(back.payload, whole);
        assert_eq!(back.staging_lease, owned.staging_lease);
        assert_eq!(back.tlvs.len(), owned.tlvs.len());
    }
    // DENY: a record with no bytes has no wire form
    staged.payload = Vec::new();
    let mut empty = owned;
    empty.payload = Vec::new();
    assert!(staged_from_owned(&empty).is_none());
}
