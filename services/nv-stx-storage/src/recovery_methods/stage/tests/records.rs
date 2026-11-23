//! S4.18 T4-3f-2a item 4: `StageMetadata` stages a batch's data records (the SEAM-24 owner's rulings Q-S24-1,
//! Q-S04-1/2; nv-stx6's SEAM-16 Q-S16-1, nv-stx7's SEAM-14 Q-S14-1, nv-stx8's SEAM-21 Q-S21-1, nv-stx2's SEAM-03
//! Q-S03-2, the record_lease renewal ruling), over the scripted port (`Script`: CP-019, the repository, the record
//! store) with real signed `NXBK` containers, a real signed inventory and real SEAM-04 record images.
//!
//! - ALLOW (CT-BAK-20): a listed two-record batch is read from exactly the `rec/` parts its signed entries name,
//!   written once under the source RecordIds, read back with the entries' image SHA-256, staged with one fill per
//!   `0x22` row, and the restore completes and verifies; the record lease is renewed at every step; `reserve_record`
//!   point-reads exactly the batch's RecordIds; a `rec/` part no entry names is never read.
//! - DENY, nothing written and nothing staged: a flipped `rec/` byte (CT-BAK-35); a `rec/` container of another
//!   namespace (`BAK_SCOPE_MISMATCH`); a named part missing; an over-cap `rec/` part; a read-back copy whose image
//!   differs (the staging fails); a restored RecordId live with the same row facts (`BAK_SCHEMA_UNSUPPORTED`) or other
//!   ones (`BAK_REPOSITORY_INTEGRITY`); a batch whose record bytes would pass field 31 (the running Σ); a requester
//!   revoked between batches (no new record written).
//! - Replay: a replayed batch writes no record; a re-call after a refusal that came after the write stages the
//!   batch's copies without writing them again.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use nv_stx_backup::inventory::{self, Entry, OP_PRESENT};
use nv_stx_errors::auz;
use nv_stx_format::record::{
    RecordKind, TLV_CRITICAL, TLV_IN_AAD, TLV_PROFILE_CONTEXT, Tlv, record_image_v1,
};
use nv_stx_metadata::key::{DomainClass, KeyBuf};
use nv_stx_metadata::records::record_directory::{
    ProtectionState, RECORD_DIRECTORY_SCHEMA_ID, RecordRepresentation, ReprTag,
};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};

use super::*;

const SD: [u8; 16] = [0x5D; 16];
const BKT: [u8; 16] = [0xB7; 16];
const LEASE: [u8; 16] = [0x4C; 16];
/// The `rec/` part size the fixtures split images at (a 100 000-byte record is two parts).
const CHUNK: usize = 64 * 1024;

/// The placement the scripted store answers for a copy of `rid`.
pub(super) fn copy_placement(rid: [u8; 16]) -> Placement {
    Placement {
        node_id: vec![0x4E; 16],
        pool_id: vec![0x50; 16],
        locator: rid.to_vec(),
        placement_generation: 1,
        ..Placement::default()
    }
}

pub(super) fn rid(i: u8) -> [u8; 16] {
    let mut r = [0x40; 16];
    r[15] = i;
    r
}

pub(super) fn lease() -> StagingLeaseId {
    StagingLeaseId::from_bytes(LEASE).unwrap()
}

fn record_header(rid: [u8; 16], stored: u64) -> RecordHeaderV1 {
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
        encryption_code: ENCRYPTION_NONE,
        encryption_version: 1,
        tenant: TENANT,
        namespace: NS,
        security_domain: SD,
        record_id: rid,
        allocation_id: [0; 16],
        allocation_generation: 0,
        segment_generation: 0,
        logical_length: stored,
        stored_length: stored,
        check_block_size: 4096,
        record_sequence: 0,
        staging_lease_id: [0; 16],
        tlvs: vec![Tlv {
            typ: TLV_PROFILE_CONTEXT,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value: [0x50u8; 16]
                .into_iter()
                .chain(1u64.to_le_bytes())
                .chain(1u16.to_le_bytes())
                .chain([0u8; 14])
                .collect(),
        }],
    }
}

/// Record `i`'s image (`stored` payload bytes) and its inventory entry.
fn record(i: u8, stored: u64) -> (Vec<u8>, Entry) {
    let payload: Vec<u8> = (0..stored).map(|b| (b % 251) as u8 ^ i).collect();
    let image = record_image_v1(&record_header(rid(i), stored), &payload).unwrap();
    let entry = Entry {
        record_id: rid(i),
        stored_len: stored,
        sha256: sha(&image),
        representation: ENCRYPTION_NONE,
        security_domain: SD,
        op: OP_PRESENT,
    };
    (image, entry)
}

/// The snapshot body of record `rid` (no placement, as a backup carries it).
fn entry_of(rid: [u8; 16], stored: u64) -> RecordDirectoryEntry {
    let tag = |code| Some(ReprTag { code, version: 1 });
    RecordDirectoryEntry {
        record_id: rid.to_vec(),
        security_domain: SD.to_vec(),
        representation: Some(RecordRepresentation {
            compression: tag(0x0101),
            encryption: tag(0x0201),
            chunking: tag(0x0301),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: stored,
        stored_length: stored,
        protection_state: ProtectionState::Protected as i32,
        live_generation: 1,
        payload_crc32c: 0x1EDC_6F41,
        ..RecordDirectoryEntry::default()
    }
}

/// The snapshot frame of record `rid`'s `0x22` row in the group of object `object`.
fn push_record_row(out: &mut Vec<u8>, rid: [u8; 16], stored: u64, object: &[u8]) {
    let mut k = KeyBuf::object_group(&TENANT, &NS, &BKT, object, 0x22).unwrap();
    k.id(&rid).unwrap();
    let key = k.finish().unwrap();
    let (kh, _) = nv_stx_metadata::families::validate_key(&key).unwrap();
    let header = ValueHeader {
        domain: DomainClass::Namespace,
        family: kh.record_family,
        protection: ValueProtection::None,
        schema_id: RECORD_DIRECTORY_SCHEMA_ID,
        schema_version: 1,
        flags: 0,
        owner_tenant: TENANT,
        owner_namespace: NS,
        record_revision: 5,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let value = encode_value(&kh, &header, &entry_of(rid, stored).snapshot_body()).unwrap();
    let (h, r) = nv_stx_metadata::key::read_header(&key).unwrap();
    snapshot::push_row(out, h.family, r.remaining(), &value).unwrap();
}

fn push_fillers(out: &mut Vec<u8>, from: usize, n: usize) {
    for i in from..from + n {
        snapshot::push_row(out, 0x03, format!("f{i:06}").as_bytes(), &value()).unwrap();
    }
}

/// A kind-`kind` container of namespace `ns` at `seq` with `body` (unsigned, explicit none).
fn object_of(kind: ObjectKind, ns: [u8; 16], seq: u64, body: Vec<u8>) -> Vec<u8> {
    let mut h = header(kind, 0, seq);
    h.namespace = NamespaceId::from_bytes(ns).unwrap();
    container::encode(
        &Container {
            header: h,
            body,
            trailer: None,
        },
        &sha,
    )
    .unwrap()
}

/// `image`'s `rec/` parts of [`CHUNK`] bytes.
fn rec_parts(rid: &[u8; 16], image: &[u8]) -> Vec<(String, Vec<u8>)> {
    image
        .chunks(CHUNK)
        .enumerate()
        .map(|(i, c)| {
            (
                verify::data_record_key(rid, u32::try_from(i).unwrap()),
                object_of(ObjectKind::DataRecord, NS, 0, c.to_vec()),
            )
        })
        .collect()
}

/// A restore `Staging(1)` of a repository whose one snapshot part is `frames` and whose signed inventory lists
/// `records` (`(i, stored)`), with every `rec/` part present; `edit` changes the objects before they are signed in.
pub(super) fn world(
    frames: &[u8],
    records: &[(u8, u64)],
    edit: impl FnOnce(&mut HashMap<String, Vec<u8>>),
) -> Env {
    let mut extra = HashMap::new();
    let mut entries = Vec::new();
    for (i, stored) in records {
        let (image, entry) = record(*i, *stored);
        extra.extend(rec_parts(&entry.record_id, &image));
        entries.push(entry);
    }
    entries.sort();
    let body: Vec<u8> = entries.iter().flat_map(Entry::encode).collect();
    let inv = object_of(ObjectKind::InventoryPart, NS, SEQ, body);
    let stored: u64 = entries.iter().map(|e| e.stored_len).sum();
    let inventory = wire::Inventory {
        merkle_root: inventory::merkle_root(&entries, &sha).unwrap().to_vec(),
        records: entries.len() as u64,
        stored_bytes: stored,
        parts: vec![wire::Receipt {
            key: verify::inventory_part_key(SEQ, &ck(), 0),
            size: inv.len() as u64,
            sha256: sha(&inv).to_vec(),
            ..wire::Receipt::default()
        }],
        ..wire::Inventory::default()
    };
    extra.insert(verify::inventory_part_key(SEQ, &ck(), 0), inv);
    edit(&mut extra);
    let op = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let repo = repository_of(&op, &[frames.to_vec()], extra, Some(inventory));
    let e = env_of(&op, repo);
    {
        let mut r = e.script.record.lock().unwrap();
        r.reserve_estimate = Some(stored);
        r.record_lease = LEASE.to_vec();
    }
    e
}

/// Two records (100 000 bytes: two `rec/` parts; 3 000 bytes: one) and a plain row, one batch.
pub(super) fn two_records() -> (Vec<u8>, Vec<(u8, u64)>) {
    let mut f = Vec::new();
    push_record_row(&mut f, rid(1), 100_000, b"big");
    push_record_row(&mut f, rid(2), 3_000, b"big");
    push_fillers(&mut f, 0, 1);
    (f, vec![(1, 100_000), (2, 3_000)])
}

pub(super) fn writes(e: &Env) -> Vec<Vec<[u8; 16]>> {
    e.script.rec.writes.lock().unwrap().clone()
}

fn rec_reads(e: &Env) -> Vec<String> {
    e.script
        .reads
        .lock()
        .unwrap()
        .iter()
        .filter(|k| k.starts_with("rec/"))
        .cloned()
        .collect()
}

fn fails(e: &Env) -> Vec<(ErrorCode, FailStep)> {
    e.script.fails.lock().unwrap().clone()
}

/// CT-BAK-20 ALLOW (nv-stx7's Q-S14-1, Q-S04-2, Q-S03-2 (a), the renewal ruling).
#[test]
fn ct_bak_20_t43f2_allow_a_listed_record_batch_is_written_read_back_and_staged() {
    let (f, recs) = two_records();
    let stray = verify::data_record_key(&rid(9), 0);
    let e = world(&f, &recs, |o| {
        // a rec/ part no signed entry names
        o.insert(
            stray.clone(),
            object_of(ObjectKind::DataRecord, NS, 0, vec![1; 64]),
        );
    });
    let t = begin(&e);
    let ack = stage(&e, &t, 0, 0).unwrap();
    assert!(!ack.replayed && ack.done);
    // written once, under the source RecordIds, in the batch's order
    assert_eq!(writes(&e), vec![vec![rid(1), rid(2)]]);
    // SEAM-14 INV-AUZ-30: exactly the parts the entries name: two for record 1, one for record 2; never the stray
    assert_eq!(
        rec_reads(&e),
        vec![
            verify::data_record_key(&rid(1), 0),
            verify::data_record_key(&rid(1), 1),
            verify::data_record_key(&rid(2), 0),
        ]
    );
    assert!(!e.script.reads.lock().unwrap().contains(&stray));
    // one fill per 0x22 row, with the copies' placements
    let fills = e.script.rec.fills.lock().unwrap().clone();
    assert_eq!(fills.len(), 1);
    assert_eq!(fills[0].0, 0);
    assert_eq!(
        fills[0].1,
        vec![
            RecordFill {
                record_id: rid(1),
                placements: vec![copy_placement(rid(1))],
            },
            RecordFill {
                record_id: rid(2),
                placements: vec![copy_placement(rid(2))],
            },
        ]
    );
    // reserve_record: one call, exactly the batch's RecordIds
    let live = e.script.rec.live_reads.lock().unwrap().clone();
    assert_eq!(live.len(), 1);
    assert_eq!(
        live[0]
            .iter()
            .map(|k| *k.record.as_bytes())
            .collect::<Vec<_>>(),
        vec![rid(1), rid(2)]
    );
    complete(&e, &t, cursor(&e)).unwrap();
    assert_eq!(state(&e), RestoreRecordState::Verified);
    assert!(fails(&e).is_empty());
    // the record lease is renewed at BeginStage, at the batch (and before its write) and at CompleteStage
    let renewals = e.script.rec.renewals.lock().unwrap().clone();
    assert!(renewals.len() >= 4, "{}", renewals.len());
    assert!(renewals.iter().all(|l| *l == lease()));
}

/// The one refusal every content DENY below shares: the staging fails at step 1 with `code`; no record was written
/// and no batch staged.
fn assert_refused(e: &Env, code: ErrorCode, wrote: usize) {
    let t = begin(e);
    assert_eq!(stage(e, &t, 0, 0).unwrap_err(), code);
    assert_eq!(fails(e), vec![(code, FailStep::Stage)]);
    assert_eq!(writes(e).len(), wrote);
    assert!(e.script.rec.fills.lock().unwrap().is_empty());
    assert!(staged(e).is_empty());
}

/// CT-BAK-35 DENY: one flipped byte of a `rec/` part (a well-formed container): the image SHA-256 is not the entry's.
#[test]
fn ct_bak_35_t43f2_deny_a_flipped_rec_byte_writes_nothing() {
    let (f, recs) = two_records();
    let e = world(&f, &recs, |o| {
        let (image, _) = record(1, 100_000);
        let mut c = image[..CHUNK].to_vec();
        c[100] ^= 0x01;
        o.insert(
            verify::data_record_key(&rid(1), 0),
            object_of(ObjectKind::DataRecord, NS, 0, c),
        );
    });
    assert_refused(&e, bak::BAK_REPOSITORY_INTEGRITY, 0);
}

/// DENY: a `rec/` container naming another namespace is refused as another scope's, before any write.
#[test]
fn ct_bak_20_t43f2_deny_a_rec_part_of_another_namespace() {
    let (f, recs) = two_records();
    let e = world(&f, &recs, |o| {
        let (image, _) = record(2, 3_000);
        o.insert(
            verify::data_record_key(&rid(2), 0),
            object_of(ObjectKind::DataRecord, [0x33; 16], 0, image),
        );
    });
    assert_refused(&e, bak::BAK_SCOPE_MISMATCH, 0);
}

/// DENY (nv-stx7 (1)): a part the entry names that is missing fails the batch.
#[test]
fn ct_bak_20_t43f2_deny_a_named_rec_part_missing() {
    let (f, recs) = two_records();
    let e = world(&f, &recs, |o| {
        o.remove(&verify::data_record_key(&rid(1), 1));
    });
    assert_refused(&e, bak::BAK_REPOSITORY_INTEGRITY, 0);
}

/// DENY (nv-stx7 (2)): a `rec/` part over the 960 KiB cap is refused, never split.
#[test]
fn ct_bak_20_t43f2_deny_an_over_cap_rec_part() {
    let mut f = Vec::new();
    push_record_row(&mut f, rid(1), 1_000_000, b"big");
    let e = world(&f, &[(1, 1_000_000)], |o| {
        o.retain(|k, _| !k.starts_with("rec/"));
        let (image, _) = record(1, 1_000_000);
        assert!(image.len() > PART_READ_MAX);
        o.insert(
            verify::data_record_key(&rid(1), 0),
            object_of(ObjectKind::DataRecord, NS, 0, image),
        );
    });
    assert_refused(&e, bak::BAK_REPOSITORY_INTEGRITY, 0);
}

/// DENY (Q-S04-2): a copy whose read-back image differs fails the staging; nothing is staged.
#[test]
fn ct_bak_20_t43f2_deny_a_read_back_image_that_differs() {
    let (f, recs) = two_records();
    let e = world(&f, &recs, |_| {});
    *e.script.rec.flip_copy.lock().unwrap() = true;
    assert_refused(&e, bak::BAK_REPOSITORY_INTEGRITY, 1);
}

/// DENY `reserve_record` (nv-stx2's Q-S03-2 (a)): a restored RecordId with a live `0x22` row; the same row facts are
/// T4-3f-2d's Rollback reuse (`BAK_SCHEMA_UNSUPPORTED`), others `BAK_REPOSITORY_INTEGRITY`; no `rec/` part is read.
#[test]
fn ct_bak_20_t43f2_deny_a_restored_record_id_that_is_live() {
    for (live, code) in [
        (entry_of(rid(2), 3_000), bak::BAK_SCHEMA_UNSUPPORTED),
        (entry_of(rid(2), 2_999), bak::BAK_REPOSITORY_INTEGRITY),
    ] {
        let (f, recs) = two_records();
        let e = world(&f, &recs, |_| {});
        let live = RecordDirectoryEntry {
            placements: vec![copy_placement(rid(2))],
            ..live
        };
        e.script.rec.live.lock().unwrap().insert(rid(2), live);
        assert_refused(&e, code, 0);
        assert!(rec_reads(&e).is_empty());
    }
}

/// DENY (nv-stx8's Q-S21-1 (1)): the running Σ of record bytes would pass field 31 (the same record under a second
/// object, in a later batch): refused before its bytes; the first batch's write stands alone.
#[test]
fn ct_bak_20_t43f2_deny_a_batch_whose_record_bytes_pass_field_31() {
    let mut f = Vec::new();
    push_record_row(&mut f, rid(1), 3_000, b"a");
    push_fillers(&mut f, 0, 255);
    push_record_row(&mut f, rid(1), 3_000, b"b");
    let e = world(&f, &[(1, 3_000)], |_| {});
    let t = begin(&e);
    let ack = stage(&e, &t, 0, 0).unwrap();
    assert!(!ack.done);
    assert_eq!(
        stage(&e, &t, 1, 0).unwrap_err(),
        bak::BAK_REPOSITORY_INTEGRITY
    );
    assert_eq!(writes(&e), vec![vec![rid(1)]]);
    assert_eq!(staged(&e), vec![0]);
    assert_eq!(
        fails(&e),
        vec![(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Stage)]
    );
}

/// DENY (nv-stx7 d1b): the requester revoked between batches: the next batch reads and writes nothing.
#[test]
fn ct_bak_20_t43f2_deny_a_requester_revoked_between_record_batches() {
    let mut f = Vec::new();
    push_record_row(&mut f, rid(1), 3_000, b"a");
    push_fillers(&mut f, 0, 255);
    push_record_row(&mut f, rid(2), 3_000, b"b");
    let e = world(&f, &[(1, 3_000), (2, 3_000)], |_| {});
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    let reads = rec_reads(&e).len();
    *e.script.rec.requester_fault.lock().unwrap() = Some(auz::AUZ_DENIED);
    assert_eq!(stage(&e, &t, 1, 0).unwrap_err(), auz::AUZ_DENIED);
    assert_eq!(writes(&e), vec![vec![rid(1)]]);
    assert_eq!(rec_reads(&e).len(), reads);
    assert_eq!(staged(&e), vec![0]);
}

/// A replayed batch (CP-005 counts no replayed ack) writes no record and makes no CP-019 call.
#[test]
fn ct_bak_20_t43f2_a_replayed_record_batch_writes_nothing() {
    let (f, recs) = two_records();
    let e = world(&f, &recs, |_| {});
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    let ack = stage(&e, &t, 0, 0).unwrap();
    assert!(ack.replayed);
    assert_eq!(writes(&e).len(), 1);
    assert_eq!(staged(&e), vec![0]);
}

/// nv-stx6's Q-S16-1 (2): the call times out after its records are written (CP-019 refuses the batch transiently);
/// the re-call of the same batch stages the copies already written and never writes them again: a clear outcome.
#[test]
fn ct_bak_20_t43f2_a_re_call_after_a_timeout_mid_batch_never_writes_twice() {
    let (f, recs) = two_records();
    let e = world(&f, &recs, |_| {});
    *e.script.stage_fault.lock().unwrap() = Some((0, md::MD_QUORUM_UNAVAILABLE));
    let t = begin(&e);
    assert_eq!(stage(&e, &t, 0, 0).unwrap_err(), md::MD_QUORUM_UNAVAILABLE);
    assert_eq!(writes(&e).len(), 1);
    let ack = stage(&e, &t, 0, 0).unwrap();
    assert!(!ack.replayed && ack.done);
    assert_eq!(writes(&e).len(), 1, "the re-call wrote no record again");
    assert_eq!(staged(&e), vec![0]);
    assert_eq!(cursor(&e).batches, 1);
    assert!(fails(&e).is_empty());
}

/// (S4.18 T4-3f-2b item 2) ALLOW: before Verified, every staged record's copy is read back and its image's SHA-256 is
/// the signed inventory entry's: all present, so the restore verifies.
#[test]
fn ct_bak_20_t43f2b_allow_the_verify_re_read_finds_every_record_and_verifies() {
    let (f, recs) = two_records();
    let e = world(&f, &recs, |_| {});
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    complete(&e, &t, cursor(&e)).unwrap();
    assert_eq!(state(&e), RestoreRecordState::Verified);
    assert_eq!(*e.script.rec.rereads.lock().unwrap(), vec![rid(1), rid(2)]);
    assert!(fails(&e).is_empty());
}

/// (S4.18 T4-3f-2b item 2) DENY: a record deleted between its staging and the verify (its copy no longer there), or
/// one whose copy changed, fails the restore at step 3 with BAK_REPOSITORY_INTEGRITY before CP-019's verification:
/// Failed, never Verified (CP-019's failure releases the reservation in that transaction and owes the discard).
#[test]
fn ct_bak_20_t43f2b_deny_a_record_deleted_or_changed_before_verify_fails_the_restore() {
    for deleted in [true, false] {
        let (f, recs) = two_records();
        let e = world(&f, &recs, |_| {});
        let t = begin(&e);
        stage(&e, &t, 0, 0).unwrap();
        {
            let mut c = e.script.rec.copies.lock().unwrap();
            if deleted {
                c.remove(&rid(2));
            } else {
                *c.get_mut(&rid(2)).unwrap().last_mut().unwrap() ^= 0x01;
            }
        }
        assert_eq!(
            complete(&e, &t, cursor(&e)),
            Err(bak::BAK_REPOSITORY_INTEGRITY),
            "deleted {deleted}"
        );
        assert_eq!(state(&e), RestoreRecordState::Failed, "deleted {deleted}");
        assert_eq!(
            fails(&e),
            vec![(bak::BAK_REPOSITORY_INTEGRITY, FailStep::Verify)],
            "deleted {deleted}"
        );
        assert!(
            !e.script.calls.lock().unwrap().contains(&"verify"),
            "deleted {deleted}: nothing verified"
        );
    }
}

/// (S4.18 T4-3f-2b item 2) PRESERVE: a re-read that does not complete (a transient store error) keeps the restore
/// Staged with nothing failed; the automatic re-drive reads again and verifies it.
#[test]
fn ct_bak_20_t43f2b_a_transient_re_read_error_keeps_staged_and_the_re_drive_verifies() {
    let (f, recs) = two_records();
    let e = world(&f, &recs, |_| {});
    let t = begin(&e);
    stage(&e, &t, 0, 0).unwrap();
    *e.script.rec.read_fault.lock().unwrap() = Some(nv_stx_errors::pf::PF_IO);
    assert_eq!(complete(&e, &t, cursor(&e)), Err(nv_stx_errors::pf::PF_IO));
    assert_eq!(state(&e), RestoreRecordState::Staged);
    assert!(fails(&e).is_empty());
    let run = e.methods.redrive_pass(None);
    assert_eq!(run.verified, 1);
    assert_eq!(state(&e), RestoreRecordState::Verified);
    assert!(fails(&e).is_empty());
}
