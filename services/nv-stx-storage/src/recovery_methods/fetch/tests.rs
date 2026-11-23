//! S4.18 T2-1e-1a: `FetchRecords` (0x0216), the `rec/` gate of 0x0219 and A13's served set, through the host methods
//! over the scripted port (`recovery_methods::tests::Fake`, whose acceptance runs the kernel's real
//! `accept_checkpoint`). The record's row key is a grouped one (`0xE7`, as every product `0x22` row is).
//!
//! - nv-stx6 C8: ALLOW multi-chunk reassembly to the `record_image_v1` with `sha == image_sha256`; the C4 resend
//!   identity. DENY another attempt's ref, a tampered ref, another `T`, another scope's row (C1), striped and Retired
//!   rows (nothing read), an out-of-order offset, each cap, an oversize request and a lease fenced at the read.
//! - S4.18 T2-1e-2a (nv-stx7's SEAM-15 P2-P6, the SEAM-04/SEAM-24 owner's rulings; the strict nv-stx-kms-proto
//!   parsers per SEAM-15 §3.1 dependency rules (L139: lb/storage link nv-stx-kms-client and nv-stx-kms-proto)):
//!   ALLOW a sealed record served as its ciphertext image, its envelope and key from its own header, an agreeing or
//!   empty `key_ref`; its `env/` part; the proposal holding exactly its key and envelope is Accepted. DENY a
//!   disagreeing `key_ref`, a malformed WRAPPED_DEK or KEY_CONTEXT (an unknown sub-TLV included), WRAPPED_DEK missing
//!   or twice, a row saying none over a sealed header (`IO_INTEGRITY_FAILURE`); another attempt's `env/` part
//!   (concealed) and a body other than the served envelopes; a proposal missing, adding or forging a key or short of
//!   envelopes (`BAK_PROPOSAL_GAP`). No envelope or key bytes reach a log line, and the backup path holds no key
//!   provider (P4).
//! - nv-stx6 C12 and nv-stx7 S7: ALLOW a served part, its idempotent repeat (read back identical); DENY an unserved
//!   record, a wrong index, a body mismatch, another attempt's ticket, a writer-named key not the derived form,
//!   existing different bytes (never overwritten) and development off.
//! - A13: the proposal whose inventory and data are the served set is Accepted; one whose data leaves out a part the
//!   kernel stored is `BAK_PROPOSAL_GAP` (Rejected).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use nv_stx_backup::container::{Container, ContainerHeader};
use nv_stx_backup::proposal::CheckpointProposal;
use nv_stx_backup::recovery_family::{
    FETCH_RECORDS, OPEN_CHECKPOINT, PUT_REPOSITORY_OBJECT, READ_SNAPSHOT,
};
use nv_stx_backup::verify::data_record_key;
use nv_stx_backup::wire::{
    FetchRecordsAnswer, FetchRecordsRequest, PutRepositoryObjectRequest, ReadSnapshotRequest,
    SnapshotPage,
};
use nv_stx_cp_019_tikv_metadata::backup_snapshot::SnapshotRecord;
use nv_stx_format::record::{RecordKind, Tlv};
use nv_stx_metadata::key::KeyBuf;
use nv_stx_metadata::records::record_directory::{
    Placement, ProtectionState, RecordDirectoryEntry, RecordRepresentation, ReprTag, StripeRef,
};
use nv_stx_types::Id128;
use prost::Message as _;

use super::*;
use crate::exec::repository_write::{KeyScope, check_request};
use crate::recovery_host::RecoveryMethods as _;
use crate::recovery_methods::RepositoryPut as _;
use crate::recovery_methods::seal::{AttemptMac, BackupSealer, record_ref};
use crate::recovery_methods::tests::{
    ATTEMPT, Fake, REPO, attempt, build_with, leaf, methods, ns, open_body, propose, put_body,
};
use crate::recovery_methods::{CheckpointPort, StorageRecoveryMethods};

pub(crate) const RID: [u8; 16] = [0x77; 16];
const PAYLOAD_LEN: usize = 250;
/// The chunk length the tests ask for: the 442-byte image in 200 + 200 + 42.
const CHUNK: u32 = 200;
/// The ticket's `T` (`recovery_methods::tests::ticket`).
const T: u64 = 7;

fn payload() -> Vec<u8> {
    (0..PAYLOAD_LEN).map(|i| (i % 251) as u8).collect()
}

/// The stored header of record `rid` of namespace `n`.
fn header(rid: [u8; 16], n: u8) -> RecordHeaderV1 {
    header_in(rid, ns(n))
}

/// The stored header of record `rid` of namespace `s`.
pub(crate) fn header_in(rid: [u8; 16], s: NamespaceScope) -> RecordHeaderV1 {
    RecordHeaderV1 {
        required_features: 0,
        optional_features: 0,
        kind: RecordKind::DataChunk,
        representation_version: 1,
        chunking_code: 0x0301,
        chunking_version: 1,
        checksum_code: 1,
        compression_code: 0x0101,
        compression_version: 1,
        encryption_code: 0x0201,
        encryption_version: 1,
        tenant: *s.tenant.as_bytes(),
        namespace: *s.namespace.as_bytes(),
        security_domain: [0x53; 16],
        record_id: rid,
        allocation_id: [0xA1; 16],
        allocation_generation: 3,
        segment_generation: 4,
        logical_length: PAYLOAD_LEN as u64,
        stored_length: PAYLOAD_LEN as u64,
        check_block_size: 4096,
        record_sequence: 9,
        staging_lease_id: [0x5E; 16],
        tlvs: Vec::new(),
    }
}

/// The RecordDirectory row of record `rid` (one placement), as CP-019 answers it at `T`.
pub(crate) fn row(rid: [u8; 16]) -> RecordDirectoryEntry {
    let tag = |code| Some(ReprTag { code, version: 1 });
    RecordDirectoryEntry {
        record_id: rid.to_vec(),
        security_domain: vec![0x53; 16],
        representation: Some(RecordRepresentation {
            compression: tag(0x0101),
            encryption: tag(0x0201),
            chunking: tag(0x0301),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: PAYLOAD_LEN as u64,
        stored_length: PAYLOAD_LEN as u64,
        placements: vec![Placement {
            node_id: vec![0x4E; 16],
            pool_id: vec![0x50; 16],
            locator: vec![0xAA; 80],
            placement_generation: 1,
            allocation_generation: 3,
            flush_profile: 1,
            qualification: 2,
            writer_epoch: 1,
        }],
        protection_state: ProtectionState::Protected as i32,
        live_generation: 1,
        payload_crc32c: nv_stx_format::crc32c::crc32c(&payload()),
        ..Default::default()
    }
}

/// The grouped stored key (`0xE7`) of record `rid`'s row under object `k` of a bucket of namespace `n`.
fn row_key(rid: [u8; 16], n: u8) -> Vec<u8> {
    row_key_in(rid, ns(n))
}

/// [`row_key`] in namespace `s`.
pub(crate) fn row_key_in(rid: [u8; 16], s: NamespaceScope) -> Vec<u8> {
    let mut k = KeyBuf::object_group(
        s.tenant.as_bytes(),
        s.namespace.as_bytes(),
        &[0x3B; 16],
        b"k",
        0x22,
    )
    .unwrap();
    k.id(&rid).unwrap();
    k.finish().unwrap()
}

/// The scripted port holding record `RID` of namespace 2 (and its snapshot row), edited by `edit`.
fn port(edit: impl FnOnce(&mut Fake)) -> Fake {
    let mut f = Fake::with_ticket(ns(2));
    seed(&mut f, ns(2));
    edit(&mut f);
    f
}

/// Record `RID` of namespace `s` in `f`: its snapshot row, its row at `T` and its stored record.
pub(crate) fn seed(f: &mut Fake, s: NamespaceScope) {
    let key = row_key_in(RID, s);
    f.rows = vec![(key.clone(), vec![0xC0; 9])];
    f.page_records = vec![SnapshotRecord {
        record_id: RID,
        stored_length: PAYLOAD_LEN as u64,
        key: key.clone(),
    }];
    f.at_t.insert(key, row(RID));
    f.records.insert(RID, (header_in(RID, s), payload()));
}

/// The methods over `f`, the ticket adopted, and record `RID`'s `record_ref` from the first snapshot page.
fn opened(f: Fake) -> (StorageRecoveryMethods<Fake>, Vec<u8>) {
    opened_with(f, None)
}

/// [`opened`] with seal signer `sealer`.
fn opened_with(f: Fake, sealer: Option<BackupSealer>) -> (StorageRecoveryMethods<Fake>, Vec<u8>) {
    let m = methods(f, sealer);
    m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
    let r = record_ref_of(&m);
    (m, r)
}

/// Record `RID`'s `record_ref` from the held attempt's first snapshot page.
pub(crate) fn record_ref_of<W: CheckpointPort>(m: &StorageRecoveryMethods<W>) -> Vec<u8> {
    let page = SnapshotPage::decode(
        &*m.handle(
            READ_SNAPSHOT,
            &ReadSnapshotRequest {
                attempt: ATTEMPT.to_vec(),
                cursor: Vec::new(),
                limit: 10,
            }
            .encode_to_vec(),
        )
        .unwrap(),
    )
    .unwrap();
    let r = page
        .records
        .iter()
        .find(|r| r.record_id == RID.to_vec())
        .unwrap();
    assert_eq!(r.stored_length, PAYLOAD_LEN as u64);
    r.record_ref.clone()
}

fn fetch_as<W: CheckpointPort>(
    m: &StorageRecoveryMethods<W>,
    attempt: [u8; 16],
    r: &[u8],
    offset: u64,
    max_len: u32,
) -> Result<FetchRecordsAnswer, ErrorCode> {
    let body = FetchRecordsRequest {
        attempt: attempt.to_vec(),
        record_ref: r.to_vec(),
        offset,
        max_len,
    }
    .encode_to_vec();
    m.handle(FETCH_RECORDS, &body)
        .map(|a| FetchRecordsAnswer::decode(&*a).unwrap())
}

fn fetch<W: CheckpointPort>(
    m: &StorageRecoveryMethods<W>,
    r: &[u8],
    offset: u64,
    max_len: u32,
) -> Result<FetchRecordsAnswer, ErrorCode> {
    fetch_as(m, ATTEMPT, r, offset, max_len)
}

/// Every chunk of the record, in order.
pub(crate) fn fetch_all<W: CheckpointPort>(
    m: &StorageRecoveryMethods<W>,
    r: &[u8],
) -> Vec<FetchRecordsAnswer> {
    let mut out: Vec<FetchRecordsAnswer> = Vec::new();
    let mut offset = 0;
    loop {
        let a = fetch(m, r, offset, CHUNK).unwrap();
        offset += a.bytes.len() as u64;
        let done = offset == a.image_len;
        out.push(a);
        if done {
            return out;
        }
    }
}

fn image() -> Vec<u8> {
    record_image_v1(&header(RID, 2), &payload()).unwrap()
}

fn served(m: &StorageRecoveryMethods<Fake>) -> (usize, u64) {
    m.attempts
        .get(&attempt())
        .unwrap()
        .served
        .lock()
        .unwrap()
        .summary()
}

fn reads(m: &StorageRecoveryMethods<Fake>) -> usize {
    *m.writer.reads.lock().unwrap()
}

#[test]
fn c8_allow_the_chunks_reassemble_to_the_record_image_and_a_resend_is_identical() {
    let (m, r) = opened(port(|_| {}));
    let all = fetch_all(&m, &r);
    let image = image();
    assert_eq!(image.len(), 192 + PAYLOAD_LEN);
    assert_eq!(all.len(), 3);
    let joined: Vec<u8> = all.iter().flat_map(|a| a.bytes.clone()).collect();
    assert_eq!(joined, image);
    for (i, a) in all.iter().enumerate() {
        assert_eq!(a.record_id, RID.to_vec());
        assert_eq!(a.image_len, image.len() as u64);
        // the image digest with the last chunk only, and it is the kernel's own over the bytes
        if i + 1 == all.len() {
            assert_eq!(a.image_sha256, sha256(&image).to_vec());
        } else {
            assert!(a.image_sha256.is_empty());
        }
    }
    // the record was read once and its image kept for the next chunks
    assert_eq!(reads(&m), 1);
    assert_eq!(served(&m), (1, image.len() as u64));
    // C4: a resend of a served chunk (same offset and max_len) is byte-identical and changes nothing
    let again = fetch(&m, &r, u64::from(CHUNK), CHUNK).unwrap();
    assert_eq!(again, all[1]);
    let last = fetch(&m, &r, 2 * u64::from(CHUNK), CHUNK).unwrap();
    assert_eq!(last, all[2]);
    assert_eq!(served(&m), (1, image.len() as u64));
    // C4 DENY: another max_len at a served offset
    assert_eq!(
        fetch(&m, &r, u64::from(CHUNK), CHUNK - 1),
        Err(err::ERR_REVISION_CONFLICT)
    );
    // past the image: nothing left to serve
    assert_eq!(
        fetch(&m, &r, image.len() as u64, CHUNK),
        Err(err::ERR_REVISION_CONFLICT)
    );
}

#[test]
fn c8_deny_another_attempts_a_tampered_or_another_ts_reference_reads_nothing() {
    let (m, r) = opened(port(|_| {}));
    let mac = m.attempts.get(&attempt()).unwrap().mac;
    let key = row_key(RID, 2);
    // the attempt's own key, tagged the way the page tags it: the control
    assert_eq!(record_ref(&*mac, &ATTEMPT, T, &RID, &key), r);
    let concealed = Err(err::ERR_CONCEALED_NOT_FOUND);
    // another attempt's key tagged it
    let other = AttemptMac::fresh().unwrap();
    assert_eq!(
        fetch(&m, &record_ref(&other, &ATTEMPT, T, &RID, &key), 0, CHUNK),
        concealed
    );
    // another T, or another attempt ID, under this attempt's key
    assert_eq!(
        fetch(
            &m,
            &record_ref(&*mac, &ATTEMPT, T + 1, &RID, &key),
            0,
            CHUNK
        ),
        concealed
    );
    assert_eq!(
        fetch(&m, &record_ref(&*mac, &[0xBB; 16], T, &RID, &key), 0, CHUNK),
        concealed
    );
    // a flipped byte anywhere: record ID, key or tag
    for at in [0, 20, r.len() - 1] {
        let mut t = r.clone();
        t[at] ^= 1;
        assert_eq!(fetch(&m, &t, 0, CHUNK), concealed, "byte {at}");
    }
    // another attempt (not held) with the right reference
    assert_eq!(fetch_as(&m, [0xBB; 16], &r, 0, CHUNK), concealed);
    assert_eq!(reads(&m), 0);
    assert_eq!(served(&m), (0, 0));
}

#[test]
fn c8_deny_another_scopes_row_or_record_is_concealed_or_integrity() {
    // C1: a reference to a row of namespace 3 (CP-019 reads under the ticket's scope: none there for it)
    let foreign = row_key(RID, 3);
    let (m, _) = opened(port(|_| {}));
    let mac = m.attempts.get(&attempt()).unwrap().mac;
    let r3 = record_ref(&*mac, &ATTEMPT, T, &RID, &foreign);
    assert_eq!(fetch(&m, &r3, 0, CHUNK), Err(err::ERR_CONCEALED_NOT_FOUND));
    // a row whose record is not the one the reference names
    let (m, r) = opened(port(|f| {
        f.at_t.insert(row_key(RID, 2), row([0x78; 16]));
    }));
    assert_eq!(fetch(&m, &r, 0, CHUNK), Err(err::ERR_CONCEALED_NOT_FOUND));
    assert_eq!(reads(&m), 0);
    // the record the pools answer names another namespace: never served
    let (m, r) = opened(port(|f| {
        f.records.insert(RID, (header(RID, 3), payload()));
    }));
    assert_eq!(fetch(&m, &r, 0, CHUNK), Err(io::IO_INTEGRITY_FAILURE));
    // or other bytes than the row's CRC-32C
    let (m, r) = opened(port(|f| {
        let mut p = payload();
        p[7] ^= 1;
        f.records.insert(RID, (header(RID, 2), p));
    }));
    assert_eq!(fetch(&m, &r, 0, CHUNK), Err(io::IO_INTEGRITY_FAILURE));
    assert_eq!(served(&m), (0, 0));
}

/// (S4.18 T2-1e-2 lifts encrypted and keyed rows: `sealed_tests`) Retired and striped rows stay planned before any read.
/// DENY: a row whose encryption or `key_ref` says sealed over a plaintext header, or a plaintext header carrying a key
/// TLV, is `IO_INTEGRITY_FAILURE` after the read, never served.
#[test]
fn c8_deny_retired_and_striped_rows_are_planned_before_any_read() {
    let edits: [fn(&mut RecordDirectoryEntry); 2] = [
        |e| {
            e.protection_state = ProtectionState::Retired as i32;
            e.retiring_since_ts = Some(1);
        },
        |e| {
            e.stripe = Some(StripeRef {
                stripe_id: vec![0x51; 16],
                member_index: 0,
                member_count: 0,
            });
        },
    ];
    for (i, edit) in edits.into_iter().enumerate() {
        let (m, r) = opened(port(|f| {
            let e = f.at_t.get_mut(&row_key(RID, 2)).unwrap();
            edit(e);
        }));
        assert_eq!(
            fetch(&m, &r, 0, CHUNK),
            Err(err::ERR_FEATURE_PLANNED),
            "{i}"
        );
        assert_eq!(reads(&m), 0, "{i}");
    }
    let integrity: [fn(&mut Fake); 3] = [
        // the row says encrypted, the header says none
        |f| {
            let e = f.at_t.get_mut(&row_key(RID, 2)).unwrap();
            e.representation.as_mut().unwrap().encryption = Some(ReprTag {
                code: 0x0202,
                version: 1,
            });
        },
        // a key_ref on a row of a plaintext record
        |f| f.at_t.get_mut(&row_key(RID, 2)).unwrap().key_ref = vec![0x4B; 96],
        // a plaintext header carrying a key TLV
        |f| {
            let mut h = header(RID, 2);
            h.tlvs.push(Tlv {
                typ: TLV_KEY_CONTEXT,
                flags: 3,
                value: vec![1; 40],
            });
            f.records.insert(RID, (h, payload()));
        },
    ];
    for (i, edit) in integrity.into_iter().enumerate() {
        let (m, r) = opened(port(edit));
        assert_eq!(
            fetch(&m, &r, 0, CHUNK),
            Err(io::IO_INTEGRITY_FAILURE),
            "{i}"
        );
        assert_eq!(served(&m), (0, 0), "{i}");
    }
}

#[test]
fn c8_deny_out_of_order_offsets_caps_oversize_a_fence_and_development_off() {
    let (m, r) = opened(port(|_| {}));
    // offsets run in order from 0
    assert_eq!(
        fetch(&m, &r, u64::from(CHUNK), CHUNK),
        Err(err::ERR_REVISION_CONFLICT)
    );
    fetch(&m, &r, 0, CHUNK).unwrap();
    assert_eq!(fetch(&m, &r, 300, CHUNK), Err(err::ERR_REVISION_CONFLICT));
    // a request over one rec/ part's chunk, or of nothing
    let over = fetch_chunk(m.writer.inline_max()) as u32 + 1;
    assert_eq!(
        fetch(&m, &r, u64::from(CHUNK), over),
        Err(err::ERR_LIMIT_EXCEEDED)
    );
    assert_eq!(
        fetch(&m, &r, u64::from(CHUNK), 0),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
    // C6: the byte cap refuses the next chunk, never a shorter one
    let b = m.attempts.get(&attempt()).unwrap();
    b.served
        .lock()
        .unwrap()
        .set_caps(SERVED_MAX, u64::from(CHUNK) + 10);
    assert_eq!(
        fetch(&m, &r, u64::from(CHUNK), CHUNK),
        Err(err::ERR_LIMIT_EXCEEDED)
    );
    // the record cap refuses a second record
    let (m, r) = opened(port(|f| {
        let k2 = row_key([0x78; 16], 2);
        f.at_t.insert(k2.clone(), row([0x78; 16]));
        f.rows.push((k2.clone(), vec![0xC1; 9]));
        f.page_records.push(SnapshotRecord {
            record_id: [0x78; 16],
            stored_length: PAYLOAD_LEN as u64,
            key: k2,
        });
    }));
    fetch_all(&m, &r);
    m.attempts
        .get(&attempt())
        .unwrap()
        .served
        .lock()
        .unwrap()
        .set_caps(1, BYTES_MAX);
    let mac = m.attempts.get(&attempt()).unwrap().mac;
    let r2 = record_ref(&*mac, &ATTEMPT, T, &[0x78; 16], &row_key([0x78; 16], 2));
    assert_eq!(fetch(&m, &r2, 0, CHUNK), Err(err::ERR_LIMIT_EXCEEDED));
    assert_eq!(served(&m).0, 1);
    // a lease fenced at the read: BAK_SNAPSHOT_FENCED (S4.18 T6-1b), the kernel abandons the attempt with that code
    // (D-3a) and it ends (never a newer snapshot)
    let (m, r) = opened(port(|_| {}));
    *m.writer.fenced.lock().unwrap() = true;
    assert_eq!(fetch(&m, &r, 0, CHUNK), Err(bak::BAK_SNAPSHOT_FENCED));
    assert!(m.attempts.get(&attempt()).is_none());
    assert_eq!(
        m.writer.writes(),
        vec!["abandon BAK_SNAPSHOT_FENCED".to_string()]
    );
    // V1: without the development switch, a distinct refusal before anything
    let (m, r) = opened(port(|f| f.no_development = true));
    assert_eq!(
        fetch(&m, &r, 0, CHUNK),
        Err(bak::BAK_DESTINATION_NOT_QUALIFIED)
    );
    assert_eq!(reads(&m), 0);
}

// ---- rec/ parts (C10-C12, S1-S7) ------------------------------------------------------------------------------

/// The `rec/` part object of `body` (an `NXBK` kind 6 of namespace `n`'s repository `repo`, sequence `seq`).
fn part_object(n: u8, repo: [u8; 16], seq: u64, body: &[u8]) -> Vec<u8> {
    part_object_in(ns(n), repo, seq, body)
}

/// [`part_object`] in namespace `s`.
pub(crate) fn part_object_in(s: NamespaceScope, repo: [u8; 16], seq: u64, body: &[u8]) -> Vec<u8> {
    container::encode(
        &Container {
            header: ContainerHeader {
                kind: ObjectKind::DataRecord,
                flags: 0,
                tenant: s.tenant,
                namespace: s.namespace,
                subject: Id128::from_bytes(repo).unwrap(),
                checkpoint_seq: seq,
                encryption_code: container::ENCRYPTION_NONE,
                required_caps: Vec::new(),
                ext: Vec::new(),
            },
            body: body.to_vec(),
            trailer: None,
        },
        &sha256,
    )
    .unwrap()
}

fn put_as<W: CheckpointPort>(
    m: &StorageRecoveryMethods<W>,
    attempt: [u8; 16],
    key: &str,
    bytes: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    let body = PutRepositoryObjectRequest {
        attempt: attempt.to_vec(),
        key: key.into(),
        bytes: bytes.to_vec(),
        sha256: sha256(bytes).to_vec(),
    }
    .encode_to_vec();
    m.handle(PUT_REPOSITORY_OBJECT, &body)
}

pub(crate) fn put<W: CheckpointPort>(
    m: &StorageRecoveryMethods<W>,
    key: &str,
    bytes: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    put_as(m, ATTEMPT, key, bytes)
}

/// The methods with the record served whole (3 chunks), and the chunks.
fn served_fx(edit: impl FnOnce(&mut Fake)) -> (StorageRecoveryMethods<Fake>, Vec<Vec<u8>>) {
    let (m, r) = opened(port(edit));
    let chunks = fetch_all(&m, &r).into_iter().map(|a| a.bytes).collect();
    (m, chunks)
}

#[test]
fn a_rec_key_is_the_derived_part_form_only() {
    let key = data_record_key(&RID, 3);
    let got = check_request(&put_body(&key, b"x"), 1 << 20).unwrap();
    assert_eq!(
        got.scope,
        KeyScope::Rec {
            record_id: RID,
            part: 3
        }
    );
    // S1: a writer-named key that is not the derived form never reaches the gate
    for bad in [
        "rec/77/77777777777777777777777777777777.rc".to_owned(),
        "rec/78/77777777777777777777777777777777/00000000.rc".to_owned(),
        key.to_uppercase(),
        format!("{key}/x"),
    ] {
        assert_eq!(
            check_request(&put_body(&bad, b"x"), 1 << 20),
            Err(err::ERR_MALFORMED_MESSAGE),
            "{bad}"
        );
    }
}

#[test]
fn c12_s7_allow_a_served_part_is_stored_and_its_repeat_answers_identical() {
    let (m, chunks) = served_fx(|_| {});
    for (i, c) in chunks.iter().enumerate() {
        let key = data_record_key(&RID, i as u32);
        let object = part_object(2, REPO, 0, c);
        let first = put(&m, &key, &object).unwrap();
        // S3: the repeat is idempotent only because the bytes are identical; it reads back identical
        assert_eq!(put(&m, &key, &object).unwrap(), first);
        assert_eq!(m.writer.stored.lock().unwrap()[&key], object);
    }
    let writes = m.writer.writes();
    assert_eq!(
        writes.iter().filter(|w| w.starts_with("put rec/")).count(),
        3,
        "{writes:?}"
    );
    // the kernel's set: every part it stored, by key
    let (records, rec, env) = m
        .attempts
        .get(&attempt())
        .unwrap()
        .served
        .lock()
        .unwrap()
        .snapshot();
    assert_eq!(records.len(), 1);
    assert!(records[0].complete && records[0].parts == 3);
    assert_eq!(records[0].entry.sha256, sha256(&image()));
    assert_eq!(rec.len(), 3);
    // a plaintext record: no key, no envelope, no env/ part (S4.18 T2-1e-2)
    assert_eq!((records[0].key, records[0].envelope), (None, None));
    assert!(env.is_empty());
}

#[test]
fn c12_s7_deny_unserved_wrong_index_mismatch_foreign_ticket_existing_bytes_and_development_off() {
    let (m, chunks) = served_fx(|_| {});
    let concealed = Err(err::ERR_CONCEALED_NOT_FOUND);
    let integrity = Err(bak::BAK_REPOSITORY_INTEGRITY);
    let good = part_object(2, REPO, 0, &chunks[0]);
    // S1/S2: a record never served to this attempt, and a part index with no served chunk
    assert_eq!(put(&m, &data_record_key(&[0x78; 16], 0), &good), concealed);
    assert_eq!(put(&m, &data_record_key(&RID, 3), &good), concealed);
    // C10: part 1 with part 0's bytes, and part 0 with a flipped body byte
    assert_eq!(put(&m, &data_record_key(&RID, 1), &good), integrity);
    let mut flipped = chunks[0].clone();
    flipped[5] ^= 1;
    let key0 = data_record_key(&RID, 0);
    assert_eq!(
        put(&m, &key0, &part_object(2, REPO, 0, &flipped)),
        integrity
    );
    // the container must be the ticket's own: another namespace, repository or a sequence
    assert_eq!(
        put(&m, &key0, &part_object(3, REPO, 0, &chunks[0])),
        integrity
    );
    assert_eq!(
        put(&m, &key0, &part_object(2, [0xB3; 16], 0, &chunks[0])),
        integrity
    );
    assert_eq!(
        put(&m, &key0, &part_object(2, REPO, 1, &chunks[0])),
        integrity
    );
    // S7: another attempt's ticket (an attempt the kernel does not hold for it)
    assert_eq!(put_as(&m, [0xBB; 16], &key0, &good), concealed);
    assert!(m.writer.stored.lock().unwrap().get(&key0).is_none());
    // C11/S3: an existing part with other bytes is refused, never overwritten
    m.writer
        .stored
        .lock()
        .unwrap()
        .insert(key0.clone(), b"other bytes".to_vec());
    assert_eq!(put(&m, &key0, &good), integrity);
    assert_eq!(
        m.writer.stored.lock().unwrap()[&key0],
        b"other bytes".to_vec()
    );
    // nothing counted toward the kernel's data
    let (_, rec, _) = m
        .attempts
        .get(&attempt())
        .unwrap()
        .served
        .lock()
        .unwrap()
        .snapshot();
    assert!(rec.is_empty());
    // V1: development off refuses with its own code
    let (m, chunks) = served_fx(|_| {});
    let off = StorageRecoveryMethods::new(
        Arc::clone(&m.attempts),
        {
            let mut f = Fake::default();
            f.no_development = true;
            f
        },
        m.release,
        None,
    );
    assert_eq!(
        put(&off, &key0, &part_object(2, REPO, 0, &chunks[0])),
        Err(bak::BAK_DESTINATION_NOT_QUALIFIED)
    );
    assert!(off.writer.writes().is_empty());
}

// ---- A13 ---------------------------------------------------------------------------------------------------------

/// The methods (with a seal signer) with the record served and parts `parts` put, CP-019's recount the one record.
fn stored_fx(parts: &[usize]) -> StorageRecoveryMethods<Fake> {
    let (_, _, sealer, _) = leaf();
    let (m, r) = opened_with(port(|f| f.recount = (1, PAYLOAD_LEN as u64)), Some(sealer));
    let chunks: Vec<Vec<u8>> = fetch_all(&m, &r).into_iter().map(|a| a.bytes).collect();
    for &i in parts {
        let key = data_record_key(&RID, i as u32);
        put(&m, &key, &part_object(2, REPO, 0, &chunks[i])).unwrap();
    }
    m
}

/// The proposal whose inventory is the record and whose data is `rec`'s (key, object) parts.
fn proposal_of(m: &StorageRecoveryMethods<Fake>, rec: &[(String, Vec<u8>)]) -> CheckpointProposal {
    let entry = Entry {
        record_id: RID,
        stored_len: PAYLOAD_LEN as u64,
        sha256: sha256(&image()),
        representation: 0x0201,
        security_domain: [0x53; 16],
        op: OP_PRESENT,
    };
    let mut objects: Vec<RecObject> = rec
        .iter()
        .map(|(k, o)| (k.clone(), sha256(o), o.len() as u64))
        .collect();
    objects.sort();
    build_with(
        m,
        ns(2),
        |p| {
            p.inventory.merkle_root =
                nv_stx_backup::inventory::merkle_root(&[entry], &sha256).unwrap();
            p.inventory.records = 1;
            p.inventory.stored_bytes = PAYLOAD_LEN as u64;
            p.data = nv_stx_backup::inventory::data_commitment(&objects, &sha256).unwrap();
        },
        |_| {},
    )
}

/// The stored `rec/` parts `idx` of the record.
fn parts(m: &StorageRecoveryMethods<Fake>, idx: &[usize]) -> Vec<(String, Vec<u8>)> {
    idx.iter()
        .map(|&i| {
            let k = data_record_key(&RID, i as u32);
            let o = m.writer.stored.lock().unwrap()[&k].clone();
            (k, o)
        })
        .collect()
}

#[test]
fn a13_allow_the_proposal_of_the_kernels_served_set_is_accepted() {
    let m = stored_fx(&[0, 1, 2]);
    let p = proposal_of(&m, &parts(&m, &[0, 1, 2]));
    assert!(propose(&m, &p).is_ok());
    assert!(m.writer.writes().contains(&"accept".to_owned()));
}

#[test]
fn a13_deny_a_proposal_that_leaves_out_a_stored_part_or_a_part_never_stored_is_a_gap() {
    // the data leaves out a part the kernel stored: BAK_PROPOSAL_GAP ends the attempt (its SEAM-20 class)
    let m = stored_fx(&[0, 1, 2]);
    let p = proposal_of(&m, &parts(&m, &[0, 1]));
    assert_eq!(propose(&m, &p), Err(err::ERR_FAILED_PREREQUISITE));
    assert!(m.writer.writes().contains(&"reject".to_owned()));
    assert!(!m.writer.writes().contains(&"accept".to_owned()));
    // a record served whole but a part never put: the kernel's own set refuses even an honest data commitment
    let m = stored_fx(&[0, 1]);
    let p = proposal_of(&m, &parts(&m, &[0, 1]));
    assert_eq!(propose(&m, &p), Err(err::ERR_FAILED_PREREQUISITE));
    assert!(!m.writer.writes().contains(&"accept".to_owned()));
}

/// nv-stx7's S6: a `rec/` outcome is exactly one of `written`, `idempotent_identical` or `refused(<condition>)`.
#[test]
fn s6_a_rec_outcome_is_written_idempotent_identical_or_refused_with_its_condition() {
    use crate::recovery_methods::RecOutcome;
    assert_eq!(RecOutcome::Written.to_string(), "written");
    assert_eq!(
        RecOutcome::IdempotentIdentical.to_string(),
        "idempotent_identical"
    );
    assert_eq!(RecOutcome::Refused("S2").to_string(), "refused(S2)");
    assert_eq!(RecOutcome::Refused("V3'").to_string(), "refused(V3')");
}

// ---- S4.18 T2-1e-2a: sealed records (nv-stx7's SEAM-15 P2-P6; strict parsers per SEAM-15 §3.1) --------------------

use nv_stx_backup::envelope::{EnvelopeCommitment, EnvelopeEntry, encode_part};
use nv_stx_backup::proposal::{KeyDependency, key_dependencies_digest};
use nv_stx_backup::verify::envelope_part_key;
use nv_stx_backup::wire::KeyDep;
use nv_stx_format::record::{REQ_ENCRYPTED, TLV_CRITICAL, TLV_IN_AAD};
use nv_stx_kms_proto::envelope::{KeyContext, WrappedDek};
use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::registry::{KeyPurpose, ReleaseMode};
use nv_stx_kms_proto::wrap_context::WrapAlg;
use nv_stx_types::id::{BucketEncryptionProfileId, KeyAuthorityId, KeyId};

/// A second record of the namespace.
const RID2: [u8; 16] = [0x78; 16];
/// SEAM-02 `aes-256-gcm` (CP-011's record suite).
const SEALED_CODE: u16 = 0x0202;
/// The wrapped DEK bytes of the sealed fixtures: a marker no other field holds, so a log line carrying it is found.
const DEK_FILL: u8 = 0xD7;

/// The key version the sealed fixtures name, as the kernel takes it from the header.
const SEALED_KEY: KeyDependency = KeyDependency {
    security_domain: [0x53; 16],
    bep: [0xBE; 16],
    purpose: 0x0001,
    key_id: [0x8C; 16],
    key_version: 3,
    provider: [0xA0; 16],
    wrap_alg: 0x0001,
};

fn key_context(bep: u8) -> Vec<u8> {
    KeyContext {
        purpose: KeyPurpose::ObjectRecord,
        key_provider: KeyAuthorityId::from_bytes([0xA0; 16]).unwrap(),
        bep: BucketEncryptionProfileId::from_bytes([bep; 16]).unwrap(),
    }
    .to_bytes()
    .to_vec()
}

fn wrapped_dek(version: u64) -> Vec<u8> {
    WrappedDek {
        wrap_alg: WrapAlg::Aes256KwpCtxV1,
        key_id: KeyId::from_bytes([0x8C; 16]).unwrap(),
        key_version: KeyVersion::new(version).unwrap(),
        wrapped: vec![DEK_FILL; 40],
        release_mode: ReleaseMode::PrewrappedPool,
        sig_alg: None,
        release_transport: None,
    }
    .to_bytes()
    .unwrap()
}

/// Record `rid` of namespace 2 sealed as CP-011 writes it: KEY_CONTEXT, AEAD_PARAMS, WRAPPED_DEK once each.
fn sealed_header(rid: [u8; 16], kc: Vec<u8>, wd: Vec<u8>) -> RecordHeaderV1 {
    let mut h = header_in(rid, ns(2));
    h.required_features = REQ_ENCRYPTED;
    h.encryption_code = SEALED_CODE;
    let tlv = |typ, flags, value| Tlv { typ, flags, value };
    h.tlvs.extend([
        tlv(TLV_KEY_CONTEXT, TLV_CRITICAL | TLV_IN_AAD, kc),
        tlv(
            TLV_AEAD_PARAMS,
            TLV_CRITICAL,
            [3u8; 28].into_iter().chain([0; 4]).collect(),
        ),
        tlv(TLV_WRAPPED_DEK, TLV_CRITICAL, wd),
    ]);
    h
}

/// The KeyRef v1 bytes of `SEALED_KEY` at `version` in namespace 2.
fn key_ref(version: u64) -> Vec<u8> {
    KeyRef::new(
        KeyAuthorityId::from_bytes([0xA0; 16]).unwrap(),
        KeyDomain::new(
            ns(2),
            Some(nv_stx_types::id::SecurityDomainId::from_bytes([0x53; 16]).unwrap()),
            KeyPurpose::ObjectRecord,
        )
        .unwrap(),
        KeyId::from_bytes([0x8C; 16]).unwrap(),
        KeyVersion::new(version).unwrap(),
    )
    .to_bytes()
    .to_vec()
}

/// Record `rid` of namespace 2 in `f` with header `h`: its snapshot row, its row at `T` (the row's encryption the
/// header's) and its stored record.
fn seed_one(f: &mut Fake, rid: [u8; 16], h: RecordHeaderV1) {
    let key = row_key_in(rid, ns(2));
    f.rows.push((key.clone(), vec![0xC0; 9]));
    f.page_records.push(SnapshotRecord {
        record_id: rid,
        stored_length: PAYLOAD_LEN as u64,
        key: key.clone(),
    });
    let mut e = row(rid);
    e.representation.as_mut().unwrap().encryption = Some(ReprTag {
        code: u32::from(h.encryption_code),
        version: 1,
    });
    f.at_t.insert(key, e);
    f.records.insert(rid, (h, payload()));
}

/// The port holding sealed record `RID` (header `h`), its row edited by `edit_row`.
fn sealed_port(h: RecordHeaderV1, edit_row: impl FnOnce(&mut RecordDirectoryEntry)) -> Fake {
    let mut f = Fake::with_ticket(ns(2));
    seed_one(&mut f, RID, h);
    edit_row(f.at_t.get_mut(&row_key(RID, 2)).unwrap());
    f
}

/// Record `rid`'s `record_ref` from the held attempt's first snapshot page.
fn ref_of(m: &StorageRecoveryMethods<Fake>, rid: [u8; 16]) -> Vec<u8> {
    let page = SnapshotPage::decode(
        &*m.handle(
            READ_SNAPSHOT,
            &ReadSnapshotRequest {
                attempt: ATTEMPT.to_vec(),
                cursor: Vec::new(),
                limit: 10,
            }
            .encode_to_vec(),
        )
        .unwrap(),
    )
    .unwrap();
    page.records
        .iter()
        .find(|r| r.record_id == rid.to_vec())
        .unwrap()
        .record_ref
        .clone()
}

/// Every chunk of record `rid`, in order.
fn fetch_rid(
    m: &StorageRecoveryMethods<Fake>,
    rid: [u8; 16],
) -> Result<Vec<FetchRecordsAnswer>, ErrorCode> {
    let r = ref_of(m, rid);
    let mut out: Vec<FetchRecordsAnswer> = Vec::new();
    let mut offset = 0;
    loop {
        let a = fetch(m, &r, offset, CHUNK)?;
        offset += a.bytes.len() as u64;
        let done = offset == a.image_len;
        out.push(a);
        if done {
            return Ok(out);
        }
    }
}

/// The `env/` part object of `body` (an `NXBK` kind 13 of namespace 2's repository, sequence `seq`).
fn env_object(seq: u64, body: &[u8]) -> Vec<u8> {
    container::encode(
        &Container {
            header: ContainerHeader {
                kind: ObjectKind::EnvelopePart,
                flags: 0,
                tenant: ns(2).tenant,
                namespace: ns(2).namespace,
                subject: Id128::from_bytes(REPO).unwrap(),
                checkpoint_seq: seq,
                encryption_code: container::ENCRYPTION_NONE,
                required_caps: Vec::new(),
                ext: Vec::new(),
            },
            body: body.to_vec(),
            trailer: None,
        },
        &sha256,
    )
    .unwrap()
}

/// The ticket's `env/` part 0 key (seq 1, its CheckpointId).
fn env_key(part: u32) -> String {
    envelope_part_key(
        1,
        &nv_stx_types::id::CheckpointId::from_bytes(crate::recovery_methods::tests::CK).unwrap(),
        part,
    )
}

/// The envelope entry of `rid` sealed under `wrapped_dek(3)`.
fn entry_of(rid: [u8; 16]) -> EnvelopeEntry {
    EnvelopeEntry {
        record_id: rid,
        envelope: wrapped_dek(3),
    }
}

/// Strict parse, P2, P3, P6 ALLOW: a sealed record is served as its ciphertext image (no WRAPPED_DEK in it, the AEAD
/// bytes as stored), with its envelope (the WRAPPED_DEK value) and its key version from its own header in every
/// answer, under an empty `key_ref` and under one that agrees.
#[test]
fn e2_allow_a_sealed_record_is_served_verbatim_with_its_envelope_and_key() {
    let h = sealed_header(RID, key_context(0xBE), wrapped_dek(3));
    for key_ref_bytes in [Vec::new(), key_ref(3)] {
        let f = sealed_port(h.clone(), |e| e.key_ref = key_ref_bytes.clone());
        let m = methods(f, None);
        m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
        let answers = fetch_rid(&m, RID).unwrap();
        let image: Vec<u8> = answers.iter().flat_map(|a| a.bytes.clone()).collect();
        // the oracle: SEAM-04's record_image_v1 of the stored header, which leaves WRAPPED_DEK out
        assert_eq!(image, record_image_v1(&h, &payload()).unwrap());
        assert!(
            !image.windows(40).any(|w| w == [DEK_FILL; 40]),
            "the image never holds the wrapped DEK"
        );
        for a in &answers {
            assert_eq!(a.representation, u32::from(SEALED_CODE));
            assert_eq!(
                a.envelope,
                wrapped_dek(3),
                "the stored WRAPPED_DEK, verbatim"
            );
            assert_eq!(a.key, Some(KeyDep::from(&SEALED_KEY)));
        }
        // one dependency for the record, and its envelope's leaf
        let (records, _, _) = m
            .attempts
            .get(&attempt())
            .unwrap()
            .served
            .lock()
            .unwrap()
            .snapshot();
        assert_eq!(records[0].key, Some(SEALED_KEY));
        assert_eq!(records[0].envelope, entry_of(RID).leaf_hash(&sha256));
    }
}

/// P6 and strict-parse DENY, each `IO_INTEGRITY_FAILURE` after the read and nothing served: a `key_ref` naming another
/// version, another scope or garbage; a WRAPPED_DEK with an unknown sub-TLV, a refused wrap algorithm or truncated; a
/// KEY_CONTEXT of envelope version 2; WRAPPED_DEK missing or twice; a row saying none over a sealed header.
#[test]
fn e2_deny_a_sealed_header_that_is_not_exactly_one_key_versions_is_integrity() {
    let integrity = Err(io::IO_INTEGRITY_FAILURE);
    let good = || sealed_header(RID, key_context(0xBE), wrapped_dek(3));
    let mut cases: Vec<(&str, Fake)> = Vec::new();
    cases.push((
        "key_ref of another version",
        sealed_port(good(), |e| e.key_ref = key_ref(4)),
    ));
    cases.push((
        "key_ref that does not decode",
        sealed_port(good(), |e| e.key_ref = vec![0x4B; 96]),
    ));
    let mut other_scope = key_ref(3);
    other_scope[36] ^= 1; // namespace_id (KeyRef v1 bytes 36..52)
    cases.push((
        "key_ref of another namespace",
        sealed_port(good(), |e| e.key_ref = other_scope),
    ));
    let mut unknown_sub = wrapped_dek(3);
    unknown_sub.extend_from_slice(&[0x00, 0x09, 0x00, 0x01, 0x00]);
    cases.push((
        "WRAPPED_DEK unknown sub-TLV",
        sealed_port(sealed_header(RID, key_context(0xBE), unknown_sub), |_| {}),
    ));
    let mut kem = wrapped_dek(3);
    kem[0..2].copy_from_slice(&0x0003u16.to_be_bytes());
    cases.push((
        "WRAPPED_DEK reserved wrap_alg",
        sealed_port(sealed_header(RID, key_context(0xBE), kem), |_| {}),
    ));
    let short = wrapped_dek(3)[..50].to_vec();
    cases.push((
        "WRAPPED_DEK truncated",
        sealed_port(sealed_header(RID, key_context(0xBE), short), |_| {}),
    ));
    let mut v2 = key_context(0xBE);
    v2[0..2].copy_from_slice(&2u16.to_be_bytes());
    cases.push((
        "KEY_CONTEXT envelope_version 2",
        sealed_port(sealed_header(RID, v2, wrapped_dek(3)), |_| {}),
    ));
    let mut missing = good();
    missing.tlvs.retain(|t| t.typ != TLV_WRAPPED_DEK);
    cases.push(("WRAPPED_DEK missing", sealed_port(missing, |_| {})));
    let mut twice = good();
    let dek = twice.tlvs.last().unwrap().clone();
    twice.tlvs.push(dek);
    cases.push(("WRAPPED_DEK twice", sealed_port(twice, |_| {})));
    cases.push((
        "a row saying none over a sealed header",
        sealed_port(good(), |e| {
            e.representation.as_mut().unwrap().encryption = Some(ReprTag {
                code: 0x0201,
                version: 1,
            });
        }),
    ));
    for (name, f) in cases {
        let (m, r) = opened(f);
        let (got, logs) = crate::exec::tests::captured(|| fetch(&m, &r, 0, CHUNK));
        assert_eq!(got, integrity, "{name}");
        assert_eq!(served(&m), (0, 0), "{name}");
        // P5: a refusal's log line names the record, never an envelope or key byte
        assert!(!logs.contains("215, 215"), "{name}: {logs}");
        assert!(
            !logs.to_ascii_lowercase().contains("d7d7"),
            "{name}: {logs}"
        );
    }
}

/// P6: one dependency per (key_id, key_version). ALLOW: two records sealed under one key version give one dependency
/// in the kernel's union. DENY: a second record naming that version with another BEP is `IO_INTEGRITY_FAILURE`.
#[test]
fn e2_one_dependency_per_key_version() {
    let mut f = Fake::with_ticket(ns(2));
    seed_one(
        &mut f,
        RID,
        sealed_header(RID, key_context(0xBE), wrapped_dek(3)),
    );
    seed_one(
        &mut f,
        RID2,
        sealed_header(RID2, key_context(0xBE), wrapped_dek(3)),
    );
    let m = methods(f, None);
    m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
    fetch_rid(&m, RID).unwrap();
    fetch_rid(&m, RID2).unwrap();
    let (records, _, _) = m
        .attempts
        .get(&attempt())
        .unwrap()
        .served
        .lock()
        .unwrap()
        .snapshot();
    let union = nv_stx_backup::proposal::key_union(records.iter().filter_map(|r| r.key));
    assert_eq!(union, vec![SEALED_KEY]);
    let mut f = Fake::with_ticket(ns(2));
    seed_one(
        &mut f,
        RID,
        sealed_header(RID, key_context(0xBE), wrapped_dek(3)),
    );
    seed_one(
        &mut f,
        RID2,
        sealed_header(RID2, key_context(0xBF), wrapped_dek(3)),
    );
    let m = methods(f, None);
    m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
    fetch_rid(&m, RID).unwrap();
    assert_eq!(fetch_rid(&m, RID2).unwrap_err(), io::IO_INTEGRITY_FAILURE);
}

/// P4: unencrypted gives 0 dependencies and no envelope; and the source side of the backup path holds no key provider
/// at all (the oracle is the source the binary is built from: no KMS client, key provider, unwrap request or record
/// opener is named in the files of the serve, gate and accept path, so no call can be made). The repository writer's
/// handle (`exec::repository_write`) is the loopback destination bucket's own `admit`, never a source record's key.
#[test]
fn e2_p4_the_raw_path_makes_no_key_call_and_has_no_dependency() {
    let (m, r) = opened(port(|_| {}));
    for a in fetch_all(&m, &r) {
        assert!(a.envelope.is_empty());
        assert_eq!(a.key, None);
    }
    let (records, _, env) = m
        .attempts
        .get(&attempt())
        .unwrap()
        .served
        .lock()
        .unwrap()
        .snapshot();
    assert_eq!((records[0].key, records[0].envelope), (None, None));
    assert!(env.is_empty());
    for (file, text) in [
        ("fetch.rs", include_str!("../fetch.rs")),
        (
            "recovery_methods.rs",
            include_str!("../../recovery_methods.rs"),
        ),
        ("port.rs", include_str!("../port.rs")),
    ] {
        for name in [
            "nv_stx_kms_client",
            "KeyProviderHandle",
            "KmsProvider",
            "UnwrapRequest",
            "Cp011Opener",
            "RecordOpener",
            "unwrap_deks",
        ] {
            assert!(!text.contains(name), "{file} names {name}");
        }
    }
}

/// The methods with sealed record `RID` served whole and its `rec/` parts put; CP-019's recount the one record.
fn sealed_stored() -> StorageRecoveryMethods<Fake> {
    let (_, _, sealer, _) = leaf();
    let mut f = sealed_port(
        sealed_header(RID, key_context(0xBE), wrapped_dek(3)),
        |_| {},
    );
    f.recount = (1, PAYLOAD_LEN as u64);
    let m = methods(f, Some(sealer));
    m.handle(OPEN_CHECKPOINT, &open_body(0)).unwrap();
    let chunks: Vec<Vec<u8>> = fetch_rid(&m, RID)
        .unwrap()
        .into_iter()
        .map(|a| a.bytes)
        .collect();
    for (i, c) in chunks.iter().enumerate() {
        put(
            &m,
            &data_record_key(&RID, i as u32),
            &part_object(2, REPO, 0, c),
        )
        .unwrap();
    }
    m
}

/// The `env/` gate (the SEAM-24 owner's ruling). ALLOW: a kind-13 part whose body is the served envelope, and its
/// identical repeat. DENY: another attempt's key (concealed); a body with a tampered envelope, an envelope never
/// served, a plaintext record's, another sequence's container, or a second part holding an envelope another holds
/// (`BAK_REPOSITORY_INTEGRITY`, nothing stored).
#[test]
fn e2_the_env_part_is_exactly_the_served_envelopes_in_the_attempts_prefix() {
    let m = sealed_stored();
    let good = env_object(1, &encode_part(&[entry_of(RID)]).unwrap());
    let integrity = Err(nv_stx_errors::bak::BAK_REPOSITORY_INTEGRITY);
    // another attempt's prefix: the same sequence, another CheckpointId
    let other_ck = envelope_part_key(
        1,
        &nv_stx_types::id::CheckpointId::from_bytes([0xC5; 16]).unwrap(),
        0,
    );
    assert_eq!(put(&m, &other_ck, &good), Err(err::ERR_CONCEALED_NOT_FOUND));
    let other_seq = envelope_part_key(
        2,
        &nv_stx_types::id::CheckpointId::from_bytes(crate::recovery_methods::tests::CK).unwrap(),
        0,
    );
    assert_eq!(
        put(&m, &other_seq, &good),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    let mut tampered = entry_of(RID);
    tampered.envelope[40] ^= 1;
    let unserved = EnvelopeEntry {
        record_id: RID2,
        envelope: wrapped_dek(3),
    };
    for (name, body) in [
        (
            "tampered",
            env_object(1, &encode_part(&[tampered]).unwrap()),
        ),
        (
            "never served",
            env_object(1, &encode_part(&[entry_of(RID), unserved]).unwrap()),
        ),
        (
            "another sequence's container",
            env_object(2, &encode_part(&[entry_of(RID)]).unwrap()),
        ),
        (
            "not an envelope part",
            part_object(2, REPO, 1, &encode_part(&[entry_of(RID)]).unwrap()),
        ),
        ("garbled", env_object(1, &[1, 2, 3])),
    ] {
        let (got, logs) = crate::exec::tests::captured(|| put(&m, &env_key(0), &body));
        assert_eq!(got, integrity, "{name}");
        assert!(!logs.contains("215, 215"), "{name}: {logs}");
    }
    assert!(!m.writer.stored.lock().unwrap().contains_key(&env_key(0)));
    // ALLOW: the served envelope, then its identical repeat
    assert!(put(&m, &env_key(0), &good).is_ok());
    assert!(put(&m, &env_key(0), &good).is_ok());
    // a second part holding the same envelope
    assert_eq!(put(&m, &env_key(1), &good), integrity);
    let (_, _, env) = m
        .attempts
        .get(&attempt())
        .unwrap()
        .served
        .lock()
        .unwrap()
        .snapshot();
    assert_eq!(env.len(), 1);
    assert_eq!(env[0].records, vec![RID]);
    // a plaintext record has no envelope to put
    let (m, _) = served_fx(|_| {});
    let plain = EnvelopeEntry {
        record_id: RID,
        envelope: vec![0x11; 40],
    };
    assert_eq!(
        put(
            &m,
            &env_key(0),
            &env_object(1, &encode_part(&[plain]).unwrap())
        ),
        integrity
    );
}

/// The proposal of the sealed record: its inventory and data, keys `keys`, and the stored `env/` part (if any).
fn sealed_proposal(
    m: &StorageRecoveryMethods<Fake>,
    keys: Vec<KeyDependency>,
    env_part: bool,
) -> CheckpointProposal {
    let image = record_image_v1(
        &sealed_header(RID, key_context(0xBE), wrapped_dek(3)),
        &payload(),
    )
    .unwrap();
    let entry = Entry {
        record_id: RID,
        stored_len: PAYLOAD_LEN as u64,
        sha256: sha256(&image),
        representation: SEALED_CODE,
        security_domain: [0x53; 16],
        op: OP_PRESENT,
    };
    let mut objects: Vec<RecObject> = (0..3)
        .map(|i| {
            let k = data_record_key(&RID, i);
            let o = m.writer.stored.lock().unwrap()[&k].clone();
            (k, sha256(&o), o.len() as u64)
        })
        .collect();
    objects.sort();
    let env_receipt = env_part.then(|| {
        let body = env_object(1, &encode_part(&[entry_of(RID)]).unwrap());
        nv_stx_backup::wire::Receipt::decode(&*put(m, &env_key(0), &body).unwrap()).unwrap()
    });
    let mut p = build_with(
        m,
        ns(2),
        |p| {
            p.inventory.merkle_root =
                nv_stx_backup::inventory::merkle_root(&[entry], &sha256).unwrap();
            p.inventory.records = 1;
            p.inventory.stored_bytes = PAYLOAD_LEN as u64;
            p.data = nv_stx_backup::inventory::data_commitment(&objects, &sha256).unwrap();
            p.key_dependencies_digest = key_dependencies_digest(&keys, &sha256).unwrap();
            p.key_dependencies = keys;
            p.envelopes = EnvelopeCommitment {
                merkle_root: nv_stx_backup::envelope::merkle_root(&[entry_of(RID)], &sha256)
                    .unwrap(),
                records: 1,
                parts: env_receipt
                    .iter()
                    .map(|r| nv_stx_backup::receipt::ObjectReceipt::try_from(r).unwrap())
                    .collect(),
            };
        },
        |_| {},
    );
    // the readback follows every other object, the env/ part included (its MAC covers no index)
    p.manifest_readback.read_after_receipt_index = 2;
    p
}

/// A13 through the host (the SEAM-24 owner's ruling, EXACT). ALLOW: the proposal holding exactly the sealed record's
/// key and envelope is Accepted, with nothing logged of either. DENY (`BAK_PROPOSAL_GAP`, Rejected): the key missing,
/// an extra key, a forged key, and a proposal without the stored `env/` part.
#[test]
fn e2_a13_allow_exactly_the_served_key_and_envelope_deny_missing_extra_forged_or_short() {
    let m = sealed_stored();
    let p = sealed_proposal(&m, vec![SEALED_KEY], true);
    let (got, logs) = crate::exec::tests::captured(|| propose(&m, &p));
    assert!(got.is_ok(), "{got:?}");
    assert!(m.writer.writes().contains(&"accept".to_owned()));
    assert!(
        !logs.contains("215, 215") && !logs.to_ascii_lowercase().contains("d7d7"),
        "{logs}"
    );
    let extra = KeyDependency {
        key_version: 4,
        ..SEALED_KEY
    };
    let forged = KeyDependency {
        provider: [0xA1; 16],
        ..SEALED_KEY
    };
    for (name, keys, env_part) in [
        ("missing", Vec::new(), true),
        ("extra", vec![SEALED_KEY, extra], true),
        ("forged", vec![forged], true),
        ("short of envelopes", vec![SEALED_KEY], false),
    ] {
        let m = sealed_stored();
        let p = sealed_proposal(&m, keys, env_part);
        assert_eq!(propose(&m, &p), Err(err::ERR_FAILED_PREREQUISITE), "{name}");
        assert!(!m.writer.writes().contains(&"accept".to_owned()), "{name}");
    }
}

/// S4.18 T2-1e-2b: the kernel's `key_ref` parser is SEAM-15's strict `KeyRef v1` decoder. ALLOW: a KeyRef of the sealed
/// key gives every field it names, each of which the served dependency meets. DENY: bytes the decoder refuses (a short
/// value, a wrong struct code, all zero) give `None`, never a partial key.
#[test]
fn t21e2b_the_key_ref_parser_is_the_strict_keyref_decoder() {
    let k = crate::recovery_methods::needed_key(&key_ref(3)).expect("a KeyRef v1");
    assert_eq!((k.tenant, k.namespace), (ns(2).tenant, ns(2).namespace));
    assert_eq!(
        (
            k.security_domain,
            k.purpose,
            k.key_id,
            k.key_version,
            k.provider
        ),
        (Some([0x53; 16]), 0x0001, [0x8C; 16], 3, [0xA0; 16])
    );
    assert!(k.is_met_by(&SEALED_KEY));
    assert!(
        !crate::recovery_methods::needed_key(&key_ref(4))
            .unwrap()
            .is_met_by(&SEALED_KEY)
    );
    let good = key_ref(3);
    let mut code = good.clone();
    code[0] ^= 0xFF;
    for bad in [&good[..95], &code[..], &[0u8; 96][..]] {
        assert!(crate::recovery_methods::needed_key(bad).is_none());
    }
}
