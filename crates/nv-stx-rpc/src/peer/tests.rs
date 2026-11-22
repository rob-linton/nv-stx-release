//! Both halves of the C4 PEER rules (S4.32 slice S2): the mirror against `peer.proto`, a byte-exact round trip, the
//! session gate (DENY an lb session, ALLOW Storage<->Storage), the envelope checks and the coordinator's receipt check.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use prost::Message;

use super::*;
use crate::proto::envelope::Body as Req;
use crate::proto::{EnvelopeScope, InstanceRef, RequestIds};

fn negotiated() -> FeatureSet {
    FeatureSet::default()
        .with(Feature::CORE_V1)
        .with(Feature::PEER_PROTECT_V1)
}

fn record(n: u8) -> pp::StagedRecord {
    pp::StagedRecord {
        record_id: vec![n; 16],
        kind: 1,
        security_domain: vec![0x0F; 16],
        representation: Some(pp::Representation {
            representation_version: 1,
            checksum_code: 1,
            ..pp::Representation::default()
        }),
        logical_length: 3,
        staging_lease: vec![0x5A; 16],
        payload: vec![n, n, n],
        payload_sha256: vec![0xD1; 32],
        tlvs: vec![pp::RecordTlv {
            typ: 7,
            flags: 0,
            value: vec![1, 2],
        }],
        payload_len: 0,
    }
}

fn stage() -> pp::StageProtected {
    pp::StageProtected {
        stage_id: vec![0x51; 16],
        allocation: vec![0xA1; 16],
        role: role::REPLICA,
        index: 1,
        placement_generation: 3,
        topology_generation: 1,
        capability: vec![0xCA; 200],
        records: vec![record(1), record(2)],
    }
}

fn envelope(method: u32, body: Req) -> proto::Envelope {
    proto::Envelope {
        service: service::PEER,
        method,
        required: Some(negotiated().into()),
        ids: Some(RequestIds {
            request_id: vec![0x44; 16],
            route_attempt: 1,
            delegation_depth: 1,
            commit_id: vec![0xC0; 16],
        }),
        scope: Some(EnvelopeScope {
            tenant: vec![0x11; 16],
            namespace: vec![0x22; 16],
            profile_id: vec![0x33; 16],
            profile_version: 1,
            policy_generation: 4,
            namespace_epoch: 2,
            storage_format_version: 1,
        }),
        budget_ms: 2_000,
        trace: vec![0xAA; 32],
        config_generation: 7,
        ext: vec![],
        body: Some(body),
    }
}

fn name(e: &proto::Envelope, n: FeatureSet) -> &'static str {
    match validate_peer_envelope(e, n) {
        Ok(_) => "ok",
        Err(e) => e.name(),
    }
}

/// The mirror's field names and tags, checked against `schemas/rpc/v1/peer.proto` (and the envelope members against
/// `envelope.proto`).
const FIELDS: &[(&str, &str, &str, u32)] = &[
    ("peer", "StageProtected", "stage_id", 1),
    ("peer", "StageProtected", "allocation", 2),
    ("peer", "StageProtected", "role", 3),
    ("peer", "StageProtected", "index", 4),
    ("peer", "StageProtected", "placement_generation", 5),
    ("peer", "StageProtected", "topology_generation", 6),
    ("peer", "StageProtected", "capability", 7),
    ("peer", "StageProtected", "records", 8),
    ("peer", "StagedRecord", "record_id", 1),
    ("peer", "StagedRecord", "kind", 2),
    ("peer", "StagedRecord", "security_domain", 3),
    ("peer", "StagedRecord", "representation", 4),
    ("peer", "StagedRecord", "logical_length", 5),
    ("peer", "StagedRecord", "staging_lease", 6),
    ("peer", "StagedRecord", "payload", 7),
    ("peer", "StagedRecord", "payload_sha256", 8),
    ("peer", "StagedRecord", "tlvs", 9),
    ("peer", "RecordTlv", "typ", 1),
    ("peer", "RecordTlv", "flags", 2),
    ("peer", "RecordTlv", "value", 3),
    ("peer", "Representation", "representation_version", 1),
    ("peer", "Representation", "encryption_version", 8),
    ("peer", "DurabilityReceipt", "receipt_version", 1),
    ("peer", "DurabilityReceipt", "node", 6),
    ("peer", "DurabilityReceipt", "locator", 7),
    ("peer", "DurabilityReceipt", "prefix_crc32c", 11),
    ("peer", "DurabilityReceipt", "payload_crc32c", 12),
    ("peer", "DurabilityReceipt", "writer_epoch", 17),
    ("peer", "DurabilityReceipt", "scope_capability", 20),
    ("peer", "DurabilityReceipt", "payload_sha256", 21),
    ("peer", "StageReceipt", "stage_id", 1),
    ("peer", "StageReceipt", "target", 2),
    ("peer", "StageReceipt", "placement_generation", 3),
    ("peer", "StageReceipt", "topology_generation", 4),
    ("peer", "StageReceipt", "receipts", 5),
    ("peer", "StageReceipt", "target_node", 6),
    ("peer", "AbandonStage", "stage_id", 1),
    ("peer", "StageAbandoned", "abandoned", 1),
    ("peer", "StageState", "stage_id", 1),
    ("peer", "StageState", "state", 2),
    ("peer", "StageStatusAnswer", "stages", 1),
    ("envelope", "Envelope", "stage_protected", 31),
    ("envelope", "Envelope", "abandon_stage", 32),
    ("envelope", "Envelope", "stage_status", 33),
    ("envelope", "ResponseEnvelope", "stage_receipt", 29),
    ("envelope", "ResponseEnvelope", "stage_abandoned", 30),
    ("envelope", "ResponseEnvelope", "stage_status_answer", 31),
    // S2b
    ("peer", "StagedRecord", "payload_len", 10),
    ("peer", "StageAccepted", "windows", 1),
    ("peer", "StageAccepted", "payload_bind", 2),
    ("envelope", "ResponseEnvelope", "stage_accepted", 32),
    // S2f
    ("peer", "FetchRecordRef", "record_id", 1),
    ("peer", "FetchRecordRef", "security_domain", 2),
    ("peer", "FetchRecordRef", "locator", 3),
    ("peer", "FetchSource", "purpose", 1),
    ("peer", "FetchSource", "read_generation", 2),
    ("peer", "FetchSource", "capability", 3),
    ("peer", "FetchSource", "records", 4),
    ("peer", "FetchSource", "generation", 6),
    ("peer", "FetchedRecord", "record_id", 1),
    ("peer", "FetchedRecord", "kind", 2),
    ("peer", "FetchedRecord", "representation", 3),
    ("peer", "FetchedRecord", "logical_length", 4),
    ("peer", "FetchedRecord", "stored_length", 5),
    ("peer", "FetchedRecord", "payload_sha256", 6),
    ("peer", "FetchedRecord", "tlvs", 7),
    ("peer", "FetchAccepted", "records", 1),
    ("peer", "FetchAccepted", "payload_bind", 2),
    ("envelope", "Envelope", "fetch_source", 34),
    ("envelope", "ResponseEnvelope", "fetch_accepted", 33),
];

fn proto_file(file: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/../../schemas/rpc/v1/{file}.proto",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("proto file")
}

#[test]
fn s432_s2_the_peer_mirror_matches_the_proto_files() {
    let p = proto_file("peer");
    assert!(p.contains("// x-nv-stx-seam: SEAM-08\n"));
    assert!(p.contains(&format!(
        "// x-nv-stx-seam-version: {}\n",
        crate::SEAM_VERSION
    )));
    for (file, message, field, tag) in FIELDS {
        let p = proto_file(file);
        let start = p
            .find(&format!("message {message} {{"))
            .unwrap_or_else(|| panic!("{file}: message {message}"));
        let block = &p[start..];
        let block = &block[..block.find("\n}").expect("block end")];
        let hit = block.lines().any(|l| {
            let l = l.split("//").next().unwrap_or("").trim();
            l.ends_with(&format!(" {field} = {tag};"))
        });
        assert!(hit, "{file}.{message}.{field} = {tag}");
    }
}

#[test]
fn s432_s2_a_stage_envelope_round_trips_byte_exact() {
    let e = envelope(method::STAGE_PROTECTED, Req::StageProtected(stage()));
    let bytes = e.encode_to_vec();
    let back = proto::Envelope::decode(bytes.as_slice()).expect("decode");
    assert_eq!(back, e);
    assert_eq!(back.encode_to_vec(), bytes);
    let r = proto::ResponseEnvelope {
        status: 0,
        error: None,
        required: None,
        body: Some(proto::response_envelope::Body::StageReceipt(receipt())),
    };
    let rb = r.encode_to_vec();
    let rback = proto::ResponseEnvelope::decode(rb.as_slice()).expect("decode");
    assert_eq!(rback, r);
    assert_eq!(rback.encode_to_vec(), rb);
    // the Debug of a stage shows sizes, never the tenant's payload bytes
    let dbg = format!("{:?}", e.body.as_ref().unwrap());
    assert!(
        dbg.contains("2 records") && dbg.contains("6 payload bytes"),
        "{dbg}"
    );
}

#[test]
fn s432_s2_deny_an_lb_session_allow_storage_to_storage() {
    // DENY: either end an lb (or any role but Storage)
    assert!(!session_allowed(ServiceRole::Storage, ServiceRole::Lb));
    assert!(!session_allowed(ServiceRole::Lb, ServiceRole::Storage));
    assert!(!session_allowed(ServiceRole::Lb, ServiceRole::Lb));
    // ALLOW: two storage instances
    assert!(session_allowed(ServiceRole::Storage, ServiceRole::Storage));
    // DENY: a session that did not negotiate bit 6 (an lb session never does: no storage offers it to an lb)
    let e = envelope(method::STAGE_PROTECTED, Req::StageProtected(stage()));
    let lb = FeatureSet::default().with(Feature::CORE_V1);
    assert_eq!(name(&e, lb), "MethodUnsupported");
    assert_eq!(name(&e, negotiated()), "ok");
}

/// ALLOW at the rpc layer: two storage instances whose HELLO offers both carry bit 6 (`peer.protect-v1`, the existing
/// `Feature::PEER_PROTECT_V1`) negotiate it, their session passes the gate, and a `StageProtected` request that crossed
/// the wire (encoded, then decoded) validates as that stage, its records intact.
#[test]
fn s432_s2_allow_storage_to_storage_with_bit_6_negotiated() {
    let storage = crate::session::Offer::new(negotiated(), FeatureSet::default()).unwrap();
    let enabled = crate::session::negotiate_features(storage, storage.into()).unwrap();
    assert!(enabled.contains(Feature::PEER_PROTECT_V1));
    assert!(session_allowed(ServiceRole::Storage, ServiceRole::Storage));
    let wire = envelope(method::STAGE_PROTECTED, Req::StageProtected(stage())).encode_to_vec();
    let e = proto::Envelope::decode(wire.as_slice()).unwrap();
    match validate_peer_envelope(&e, enabled).unwrap() {
        PeerRequest::StageProtected { commit_id, body } => {
            assert_eq!(commit_id, [0xC0; 16]);
            assert_eq!(body.stage_id, vec![0x51; 16]);
            assert_eq!(body.records.len(), 2);
            assert_eq!(body.records[1].payload, vec![2, 2, 2]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn s432_s2_peer_envelope_checks_both_halves() {
    let ok = envelope(method::STAGE_PROTECTED, Req::StageProtected(stage()));
    assert_eq!(name(&ok, negotiated()), "ok");
    match validate_peer_envelope(&ok, negotiated()).unwrap() {
        PeerRequest::StageProtected { commit_id, body } => {
            assert_eq!(commit_id, [0xC0; 16]);
            assert_eq!(body.records.len(), 2);
        }
        other => panic!("{other:?}"),
    }
    let abandon = envelope(
        method::ABANDON_STAGE,
        Req::AbandonStage(pp::AbandonStage { stage_id: vec![] }),
    );
    assert_eq!(
        validate_peer_envelope(&abandon, negotiated()).unwrap(),
        PeerRequest::AbandonStage {
            commit_id: [0xC0; 16],
            stage_id: None
        }
    );
    let status = envelope(method::STAGE_STATUS, Req::StageStatus(pp::StageStatus {}));
    assert_eq!(name(&status, negotiated()), "ok");

    type Edit = fn(&mut proto::Envelope);
    #[rustfmt::skip]
    let deny: &[(&str, Edit, &str)] = &[
        ("EXEC service", |e| e.service = service::EXEC, "MethodUnsupported"),
        // S2f: method 2 is served; a stage body under it is another method's body
        ("FetchSource method, stage body", |e| e.method = method::FETCH_SOURCE, "Unexpected"),
        ("method 5", |e| e.method = 5, "MethodUnsupported"),
        ("bit 6 not required", |e| e.required = Some(FeatureSet::default().with(Feature::CORE_V1).into()), "Missing"),
        ("no commit", |e| e.ids.as_mut().unwrap().commit_id.clear(), "BadId"),
        ("no scope", |e| e.scope = None, "Missing"),
        ("depth 2", |e| e.ids.as_mut().unwrap().delegation_depth = 2, "DelegationDepth"),
        ("body mismatch", |e| e.body = Some(Req::StageStatus(pp::StageStatus {})), "BodyMismatch"),
        ("no body", |e| e.body = None, "Missing"),
    ];
    for (what, edit, want) in deny {
        let mut e = ok.clone();
        edit(&mut e);
        assert_eq!(name(&e, negotiated()), *want, "{what}");
    }

    type StageEdit = fn(&mut pp::StageProtected);
    #[rustfmt::skip]
    let body_deny: &[(&str, StageEdit, &str)] = &[
        ("zero stage", |b| b.stage_id = vec![0; 16], "BadId"),
        ("short allocation", |b| b.allocation = vec![1; 15], "BadId"),
        ("long allocation", |b| b.allocation = vec![1; 17], "BadId"),
        ("no allocation", |b| b.allocation.clear(), "BadId"),
        ("role 3", |b| b.role = 3, "BadCode"),
        ("placement 0", |b| b.placement_generation = 0, "Zero"),
        ("topology 0", |b| b.topology_generation = 0, "Zero"),
        ("no capability", |b| b.capability.clear(), "Length"),
        ("capability 4097", |b| b.capability = vec![1; 4097], "Length"),
        ("no records", |b| b.records.clear(), "Length"),
        ("129 records", |b| b.records = (0..129u32).map(|i| record((i % 250) as u8 + 1)).collect(), "Length"),
        ("repeated record", |b| b.records[1].record_id = vec![1; 16], "Inconsistent"),
        ("kind 5", |b| b.records[0].kind = 5, "BadCode"),
        ("empty payload", |b| b.records[0].payload.clear(), "Length"),
        ("payload over the derived bound", |b| b.records[0].payload = vec![1; MAX_STAGED_PAYLOAD + 1], "Length"),
        ("payload of 64 KiB + 1", |b| b.records[0].payload = vec![1; 64 * 1024 + 1], "Length"),
        // each record within its bounds, the body over FRAME_BODY_MAX: 2 records of MAX_STAGED_PAYLOAD
        ("body over 64 KiB", |b| {
            b.records[0].payload = vec![1; MAX_STAGED_PAYLOAD];
            b.records[1].payload = vec![2; MAX_STAGED_PAYLOAD];
        }, "Length"),
        ("short digest", |b| b.records[0].payload_sha256 = vec![1; 31], "Length"),
        ("no representation", |b| b.records[0].representation = None, "Missing"),
        ("logical 0", |b| b.records[0].logical_length = 0, "Zero"),
        ("tlv typ over u16", |b| b.records[0].tlvs[0].typ = 0x1_0000, "BadCode"),
    ];
    for (what, edit, want) in body_deny {
        let mut b = stage();
        edit(&mut b);
        let e = envelope(method::STAGE_PROTECTED, Req::StageProtected(b));
        assert_eq!(name(&e, negotiated()), *want, "{what}");
    }
    // PRESERVE at the derived bound: one TLV-free record of MAX_STAGED_PAYLOAD under a maximal capability passes, and
    // its whole envelope fits FRAME_BODY_MAX (the derivation holds: the receiver's INV-RPC-28 bound never fires)
    let mut b = stage();
    b.records.truncate(1);
    b.records[0].tlvs.clear();
    b.capability = vec![0xCA; MAX_CAPABILITY];
    b.records[0].payload = vec![1; MAX_STAGED_PAYLOAD];
    let e = envelope(method::STAGE_PROTECTED, Req::StageProtected(b));
    assert!(e.encoded_len() <= crate::exec::FRAME_BODY_MAX as usize);
    assert_eq!(name(&e, negotiated()), "ok");
    // PRESERVE: 128 records
    let mut b = stage();
    b.records = (1..=128u8).map(record).collect();
    let e = envelope(method::STAGE_PROTECTED, Req::StageProtected(b));
    assert_eq!(name(&e, negotiated()), "ok");
    // ALLOW (S4.32 S5, SEAM-08 INV-RPC-03): the all-zero allocation is the target-chosen marker, 16 bytes like any other
    let mut b = stage();
    b.allocation = vec![0; 16];
    let e = envelope(method::STAGE_PROTECTED, Req::StageProtected(b));
    assert_eq!(name(&e, negotiated()), "ok");
}

fn receipt_of(n: u8, node: u8, sha: u8) -> pp::DurabilityReceipt {
    pp::DurabilityReceipt {
        receipt_version: 1,
        record_id: vec![n; 16],
        node: vec![node; 16],
        locator: vec![0x10; LOCATOR_LEN],
        writer_epoch: 1,
        payload_sha256: vec![sha; 32],
        ..pp::DurabilityReceipt::default()
    }
}

fn receipt() -> pp::StageReceipt {
    pp::StageReceipt {
        stage_id: vec![0x51; 16],
        target: Some(InstanceRef {
            instance_id: vec![0x1A; 16],
            generation: 1,
        }),
        placement_generation: 3,
        topology_generation: 1,
        receipts: vec![receipt_of(1, 0x77, 0xD1), receipt_of(2, 0x77, 0xD2)],
        target_node: vec![0x77; 16],
    }
}

#[test]
fn s432_s2_the_coordinators_receipt_check_both_halves() {
    let stage_id = [0x51; 16];
    let node = [0x77; 16];
    let records = [([1u8; 16], [0xD1u8; 32]), ([2u8; 16], [0xD2u8; 32])];
    let x = ReceiptExpect {
        stage_id: &stage_id,
        target_node: &node,
        placement_generation: 3,
        topology_generation: 1,
        records: &records,
    };
    // ALLOW: the stage's receipt, from the dialled node, digests equal to those sent
    assert_eq!(validate_stage_receipt(&receipt(), &x), Ok(()));
    type Edit = fn(&mut pp::StageReceipt);
    #[rustfmt::skip]
    let deny: &[(&str, Edit)] = &[
        ("another stage", |r| r.stage_id = vec![0x52; 16]),
        ("another target node", |r| r.target_node = vec![0x78; 16]),
        ("a receipt naming another node", |r| r.receipts[1].node = vec![0x78; 16]),
        ("a torn write's digest", |r| r.receipts[0].payload_sha256 = vec![0xEE; 32]),
        ("out of order", |r| r.receipts.swap(0, 1)),
        ("a missing receipt", |r| { r.receipts.pop(); }),
        ("another placement generation", |r| r.placement_generation = 4),
        ("a short locator", |r| r.receipts[0].locator = vec![0; 79]),
        ("no target instance", |r| r.target = None),
    ];
    for (what, edit) in deny {
        let mut r = receipt();
        edit(&mut r);
        assert!(validate_stage_receipt(&r, &x).is_err(), "{what}");
    }
}

/// A windowed record (S2b): no payload bytes, its length and digest declared.
fn windowed(n: u8, len: u64) -> pp::StagedRecord {
    pp::StagedRecord {
        payload: vec![],
        payload_len: len,
        ..record(n)
    }
}

/// S2b: the windowed form, both halves. ALLOW a stage whose records each declare 64 KiB + 1, 1 MiB, 4 MiB and 16 MiB
/// (and a small one beside them); DENY a record split across forms (a mixed stage, either way round), a windowed record
/// carrying bytes, a declared length of 0 or over 16 MiB. PRESERVE: an inline stage is not windowed.
#[test]
fn s432_s2b_windowed_stage_checks_both_halves() {
    let mut b = stage();
    b.records = vec![
        windowed(1, 64 * 1024 + 1),
        windowed(2, 1 << 20),
        windowed(3, 4 << 20),
        windowed(4, MAX_WINDOWED_PAYLOAD),
        windowed(5, 1),
    ];
    assert!(is_windowed(&b));
    let e = envelope(method::STAGE_PROTECTED, Req::StageProtected(b.clone()));
    assert_eq!(name(&e, negotiated()), "ok");
    // the request itself stays a small control frame
    assert!(e.encoded_len() < 2048);
    assert!(!is_windowed(&stage()));

    type StageEdit = fn(&mut pp::StageProtected);
    #[rustfmt::skip]
    let deny: &[(&str, StageEdit, &str)] = &[
        ("inline record in a windowed stage", |b| b.records[1] = record(2), "Inconsistent"),
        ("windowed record in an inline stage", |b| { b.records = vec![record(1), windowed(2, 1 << 20)]; }, "Inconsistent"),
        ("windowed record carrying bytes", |b| b.records[2].payload = vec![1; 10], "Inconsistent"),
        ("declared 16 MiB + 1", |b| b.records[3].payload_len = MAX_WINDOWED_PAYLOAD + 1, "Length"),
        ("declared u64::MAX", |b| b.records[0].payload_len = u64::MAX, "Length"),
        // a later record of 0 is an inline record with no bytes in a windowed stage
        ("declared 0", |b| b.records[4].payload_len = 0, "Length"),
    ];
    for (what, edit, want) in deny {
        let mut s = b.clone();
        edit(&mut s);
        let e = envelope(method::STAGE_PROTECTED, Req::StageProtected(s));
        assert_eq!(name(&e, negotiated()), *want, "{what}");
    }
}

fn posted(seq: u32, offset: u64, bytes: Vec<u8>) -> px::StreamEvent {
    px::StreamEvent {
        event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
            seq,
            logical_offset: offset,
            len: u32::try_from(bytes.len()).unwrap(),
            window: bytes,
            crc32c: u32::MAX,
        })),
    }
}

/// S2b: a coordinator's window event, both halves, and the INV-RPC-28 fit: a `WindowPosted` of [`MAX_WINDOW_POST`]
/// bytes with every other field at its longest encoding is within `WINDOW_BODY_MAX` and admitted by
/// `exec::body_within_bound` (the existing window exception, no new one); one byte more is refused here.
#[test]
fn s432_s2b_a_window_event_fits_the_existing_bound_and_checks_both_halves() {
    let max = posted(
        u32::MAX,
        u64::MAX - u64::from(MAX_WINDOW_POST),
        vec![7; MAX_WINDOW_POST as usize],
    );
    let body = max.encode_to_vec();
    assert!(body.len() <= WINDOW_BODY_MAX as usize, "{}", body.len());
    assert!(crate::exec::body_within_bound(
        crate::frame::FrameType::Event,
        &body
    ));
    assert!(
        matches!(stage_window(&max), Ok(StageWindow::Posted { bytes, .. }) if bytes.len() == MAX_WINDOW_POST as usize)
    );
    let end = px::StreamEvent {
        event: Some(px::stream_event::Event::StreamEnd(px::StreamEnd {
            total_len: 9,
        })),
    };
    assert_eq!(stage_window(&end), Ok(StageWindow::End { total_len: 9 }));

    let name_of = |e: &px::StreamEvent| stage_window(e).map(|_| "ok").unwrap_or_else(|e| e.name());
    assert_eq!(
        name_of(&posted(0, 0, vec![1; MAX_WINDOW_POST as usize + 1])),
        "Length"
    );
    assert_eq!(name_of(&posted(0, 0, vec![])), "Length");
    let mut short = posted(0, 0, vec![1; 10]);
    if let Some(px::stream_event::Event::WindowPosted(w)) = short.event.as_mut() {
        w.len = 11;
    }
    assert_eq!(name_of(&short), "Unexpected");
    assert_eq!(name_of(&posted(0, u64::MAX, vec![1])), "Inconsistent");
    for other in [
        px::stream_event::Event::WindowGrant(px::WindowGrant { grants: vec![] }),
        px::stream_event::Event::WindowReleased(px::WindowReleased { seq: 0 }),
    ] {
        assert_eq!(
            name_of(&px::StreamEvent { event: Some(other) }),
            "Unexpected"
        );
    }
    assert_eq!(name_of(&px::StreamEvent { event: None }), "Missing");
}

/// S2b: `StageAccepted` round-trips byte-exact in its `ResponseEnvelope` member 32.
#[test]
fn s432_s2b_stage_accepted_round_trips_byte_exact() {
    let r = proto::ResponseEnvelope {
        status: 0,
        error: None,
        required: Some(negotiated().into()),
        body: Some(proto::response_envelope::Body::StageAccepted(
            pp::StageAccepted {
                windows: (0..8u32)
                    .map(|window_seq| px::WindowGrantEntry {
                        window_seq,
                        remote_window: vec![],
                    })
                    .collect(),
                payload_bind: None,
            },
        )),
    };
    let b = r.encode_to_vec();
    let back = proto::ResponseEnvelope::decode(b.as_slice()).expect("decode");
    assert_eq!(back, r);
    assert_eq!(back.encode_to_vec(), b);
    assert_eq!(format!("{:?}", r.body.unwrap()), "StageAccepted(8 windows)");
}

/// CT-RPC-40 (unit part): a receipt that echoes another topology generation than the stage's is refused as
/// inconsistent, never counted as a durable copy, while the same receipt at the stage's generation is accepted.
#[test]
fn ct_rpc_40_deny_a_receipt_from_a_moved_topology_generation() {
    let stage_id = [0x51; 16];
    let node = [0x77; 16];
    let records = [([1u8; 16], [0xD1u8; 32]), ([2u8; 16], [0xD2u8; 32])];
    let x = ReceiptExpect {
        stage_id: &stage_id,
        target_node: &node,
        placement_generation: 3,
        topology_generation: 1,
        records: &records,
    };
    // ALLOW: the stage's own topology generation
    assert_eq!(validate_stage_receipt(&receipt(), &x), Ok(()));
    // DENY: the topology moved on (or back) between the stage and its receipt
    for g in [2, u64::MAX] {
        let mut r = receipt();
        r.topology_generation = g;
        assert!(
            matches!(
                validate_stage_receipt(&r, &x),
                Err(ExecError::Inconsistent {
                    rule: "the receipt echoes other generations"
                })
            ),
            "topology generation {g}"
        );
    }
}

fn fetch_ref(n: u8) -> pp::FetchRecordRef {
    pp::FetchRecordRef {
        record_id: vec![n; 16],
        security_domain: vec![0x0F; 16],
        locator: vec![0x4C; LOCATOR_LEN],
    }
}

fn fetch() -> pp::FetchSource {
    pp::FetchSource {
        purpose: purpose::READ,
        read_generation: 3,
        capability: vec![0xCA; 200],
        records: vec![fetch_ref(1), fetch_ref(2)],
        generation: vec![0x6E; 16],
    }
}

fn fetch_envelope(b: pp::FetchSource) -> proto::Envelope {
    let mut e = envelope(method::FETCH_SOURCE, Req::FetchSource(b));
    e.ids.as_mut().unwrap().commit_id.clear();
    e
}

/// S2f: `FetchSource` round-trips byte-exact in `Envelope` member 34, `FetchAccepted` in `ResponseEnvelope` member 33,
/// and the Debug of a fetch shows counts and lengths only (never the token's bytes).
#[test]
fn s432_s2f_fetch_bodies_round_trip_byte_exact() {
    let e = fetch_envelope(fetch());
    let bytes = e.encode_to_vec();
    let back = proto::Envelope::decode(bytes.as_slice()).unwrap();
    assert_eq!(back, e);
    assert_eq!(back.encode_to_vec(), bytes);
    assert_eq!(
        format!("{:?}", back.body.unwrap()),
        "FetchSource(purpose 4, 2 records, capability 200 bytes)"
    );
    let r = proto::ResponseEnvelope {
        status: 0,
        error: None,
        required: None,
        body: Some(proto::response_envelope::Body::FetchAccepted(accepted())),
    };
    let rb = r.encode_to_vec();
    let rback = proto::ResponseEnvelope::decode(rb.as_slice()).unwrap();
    assert_eq!(rback, r);
    assert_eq!(rback.encode_to_vec(), rb);
    assert_eq!(
        format!("{:?}", rback.body.unwrap()),
        "FetchAccepted(2 records)"
    );
}

/// S2f, both halves of the holder's request check. ALLOW: each served purpose, 128 records, and the request after a
/// wire round trip. DENY: ComputeOffload (not served), purpose 0 and 5, a commit named on a fetch, read generation 0,
/// no or a zero object generation,
/// no or an over-long token, no or 129 records, a repeated record, a zero ID or security domain, a short locator, a
/// stage body under method 2 and a fetch body under method 1.
#[test]
fn s432_s2f_fetch_source_checks_both_halves() {
    for p in purpose::SERVED {
        let e = fetch_envelope(pp::FetchSource {
            purpose: p,
            ..fetch()
        });
        match validate_peer_envelope(&e, negotiated()).unwrap() {
            PeerRequest::FetchSource { body } => assert_eq!(body.purpose, p),
            other => panic!("{other:?}"),
        }
    }
    let mut many = fetch();
    many.records = (1..=128u8).map(fetch_ref).collect();
    assert_eq!(name(&fetch_envelope(many), negotiated()), "ok");
    // DENY: the session gate holds for method 2 as for the others
    let lb = FeatureSet::default().with(Feature::CORE_V1);
    assert_eq!(name(&fetch_envelope(fetch()), lb), "MethodUnsupported");

    type Edit = fn(&mut pp::FetchSource);
    #[rustfmt::skip]
    let deny: &[(&str, Edit, &str)] = &[
        ("ComputeOffload", |b| b.purpose = purpose::COMPUTE_OFFLOAD, "MethodUnsupported"),
        ("purpose 0", |b| b.purpose = purpose::UNSPECIFIED, "BadCode"),
        ("purpose 5", |b| b.purpose = 5, "BadCode"),
        ("read generation 0", |b| b.read_generation = 0, "Zero"),
        ("no object generation", |b| b.generation.clear(), "BadId"),
        ("zero object generation", |b| b.generation = vec![0; 16], "BadId"),
        ("no capability", |b| b.capability.clear(), "Length"),
        ("capability 4097", |b| b.capability = vec![1; 4097], "Length"),
        ("no records", |b| b.records.clear(), "Length"),
        ("129 records", |b| b.records = (0..129u32).map(|i| fetch_ref((i % 250) as u8 + 1)).collect(), "Length"),
        ("repeated record", |b| b.records[1].record_id = vec![1; 16], "Inconsistent"),
        ("zero record id", |b| b.records[0].record_id = vec![0; 16], "BadId"),
        ("zero security domain", |b| b.records[0].security_domain = vec![0; 16], "BadId"),
        ("short locator", |b| b.records[0].locator = vec![1; LOCATOR_LEN - 1], "Length"),
    ];
    for (what, edit, want) in deny {
        let mut b = fetch();
        edit(&mut b);
        assert_eq!(name(&fetch_envelope(b), negotiated()), *want, "{what}");
    }
    let mut with_commit = fetch_envelope(fetch());
    with_commit.ids.as_mut().unwrap().commit_id = vec![0xC0; 16];
    assert_eq!(name(&with_commit, negotiated()), "Unexpected");
    let mut stage_under_2 = fetch_envelope(fetch());
    stage_under_2.body = Some(Req::StageProtected(stage()));
    assert_eq!(name(&stage_under_2, negotiated()), "BodyMismatch");
    let fetch_under_1 = envelope(method::STAGE_PROTECTED, Req::FetchSource(fetch()));
    assert_eq!(name(&fetch_under_1, negotiated()), "BodyMismatch");
}

fn fetched(n: u8, len: u64) -> pp::FetchedRecord {
    pp::FetchedRecord {
        record_id: vec![n; 16],
        kind: 1,
        representation: Some(pp::Representation {
            representation_version: 1,
            checksum_code: 1,
            ..pp::Representation::default()
        }),
        logical_length: len,
        stored_length: len,
        payload_sha256: vec![0xD1; 32],
        tlvs: vec![],
    }
}

fn accepted() -> pp::FetchAccepted {
    pp::FetchAccepted {
        records: vec![fetched(1, 4 << 20), fetched(2, 5)],
        payload_bind: None,
    }
}

/// S2f, both halves of the coordinator's `FetchAccepted` check. ALLOW: the answer to the records asked, in order,
/// totalling their stored lengths. DENY: another order, a missing or extra record, a payload channel, kind 0, no
/// representation, stored length 0 or over 16 MiB, logical length 0, a short digest and 17 TLVs.
#[test]
fn s432_s2f_fetch_accepted_checks_both_halves() {
    let asked = [[1u8; 16], [2u8; 16]];
    assert_eq!(
        validate_fetch_accepted(&accepted(), &asked),
        Ok((4 << 20) + 5)
    );
    type Edit = fn(&mut pp::FetchAccepted);
    #[rustfmt::skip]
    let deny: &[(&str, Edit, &str)] = &[
        ("another order", |a| a.records.swap(0, 1), "Inconsistent"),
        ("a missing record", |a| { a.records.pop(); }, "Inconsistent"),
        ("an extra record", |a| a.records.push(fetched(3, 1)), "Inconsistent"),
        ("a payload channel", |a| a.payload_bind = Some(px::PayloadChannelToken::default()), "Unexpected"),
        ("kind 0", |a| a.records[0].kind = 0, "BadCode"),
        ("no representation", |a| a.records[0].representation = None, "Missing"),
        ("stored 0", |a| a.records[0].stored_length = 0, "Length"),
        ("stored over 16 MiB", |a| a.records[0].stored_length = MAX_WINDOWED_PAYLOAD + 1, "Length"),
        ("logical 0", |a| a.records[0].logical_length = 0, "Zero"),
        ("short digest", |a| a.records[0].payload_sha256 = vec![1; 31], "Length"),
        ("17 tlvs", |a| a.records[0].tlvs = vec![pp::RecordTlv::default(); 17], "Length"),
    ];
    for (what, edit, want) in deny {
        let mut a = accepted();
        edit(&mut a);
        let got = validate_fetch_accepted(&a, &asked).map_err(|e| e.name());
        assert_eq!(got, Err(*want), "{what}");
    }
}

/// S2f, both halves of the holder's check of a coordinator event. ALLOW: a grant of 1 and of 8 inline windows, a
/// release. DENY: an empty grant, 9 windows, a remote window, a post and an end (the holder's own members) and no event.
#[test]
fn s432_s2f_fetch_window_checks_both_halves() {
    use px::stream_event::Event;
    let grant = |n: u32, remote: bool| px::StreamEvent {
        event: Some(Event::WindowGrant(px::WindowGrant {
            grants: (0..n)
                .map(|s| px::WindowGrantEntry {
                    window_seq: s,
                    remote_window: if remote { vec![1] } else { vec![] },
                })
                .collect(),
        })),
    };
    assert!(matches!(fetch_window(&grant(1, false)), Ok(FetchWindow::Grant(g)) if g.len() == 1));
    assert!(matches!(fetch_window(&grant(8, false)), Ok(FetchWindow::Grant(g)) if g.len() == 8));
    let rel = px::StreamEvent {
        event: Some(Event::WindowReleased(px::WindowReleased { seq: 3 })),
    };
    assert_eq!(fetch_window(&rel), Ok(FetchWindow::Released { seq: 3 }));
    let end = px::StreamEvent {
        event: Some(Event::StreamEnd(px::StreamEnd { total_len: 1 })),
    };
    for (what, ev, want) in [
        ("empty grant", grant(0, false), "Length"),
        ("9 windows", grant(9, false), "Length"),
        ("a remote window", grant(1, true), "Unexpected"),
        ("a post", posted(0, 0, vec![1]), "Unexpected"),
        ("an end", end, "Unexpected"),
        ("no event", px::StreamEvent { event: None }, "Missing"),
    ] {
        assert_eq!(fetch_window(&ev).map_err(|e| e.name()), Err(want), "{what}");
    }
}
