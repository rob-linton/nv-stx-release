//! S4.18 T2-1e-1a: `FetchRecords` (0x0216), the `rec/` gate of 0x0219 and A13's served set, through the host methods
//! over the scripted port (`recovery_methods::tests::Fake`, whose acceptance runs the kernel's real
//! `accept_checkpoint`). The record's row key is a grouped one (`0xE7`, as every product `0x22` row is).
//!
//! - nv-stx6 C8: ALLOW multi-chunk reassembly to the `record_image_v1` with `sha == image_sha256`; the C4 resend
//!   identity. DENY another attempt's ref, a tampered ref, another `T`, another scope's row (C1), encrypted, keyed,
//!   striped and Retired rows (nothing read), an out-of-order offset, each cap, an oversize request and a lease fenced
//!   at the read.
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

#[test]
fn c8_deny_retired_encrypted_keyed_and_striped_rows_are_planned_before_any_read() {
    let edits: [fn(&mut RecordDirectoryEntry); 4] = [
        |e| {
            e.protection_state = ProtectionState::Retired as i32;
            e.retiring_since_ts = Some(1);
        },
        |e| {
            e.representation.as_mut().unwrap().encryption = Some(ReprTag {
                code: 0x0203,
                version: 1,
            });
        },
        |e| e.key_ref = vec![0x4B; 96],
        |e| {
            e.stripe = Some(StripeRef {
                stripe_id: vec![0x51; 16],
                member_index: 0,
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
    // S5: a stored header with a key TLV is refused too, after the read, never served
    let (m, r) = opened(port(|f| {
        let mut h = header(RID, 2);
        h.tlvs.push(Tlv {
            typ: TLV_KEY_CONTEXT,
            flags: 3,
            value: vec![1; 40],
        });
        f.records.insert(RID, (h, payload()));
    }));
    assert_eq!(fetch(&m, &r, 0, CHUNK), Err(err::ERR_FEATURE_PLANNED));
    assert_eq!(served(&m), (0, 0));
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
    // a lease fenced at the read: ERR_SNAPSHOT_EXPIRED and the attempt ends (never a newer snapshot)
    let (m, r) = opened(port(|_| {}));
    *m.writer.fenced.lock().unwrap() = true;
    assert_eq!(fetch(&m, &r, 0, CHUNK), Err(err::ERR_SNAPSHOT_EXPIRED));
    assert!(m.attempts.get(&attempt()).is_none());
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
    let (records, rec) = m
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
    let (_, rec) = m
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
