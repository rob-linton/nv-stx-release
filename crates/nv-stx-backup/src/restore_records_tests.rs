//! SEAM-24 §3.14.3 (S4.18 T4-3f-2a items 1 and 2): the pure record path of a restore over real `NXBK` containers and
//! real SEAM-04 record images.
//!
//! - CT-BAK-28 inventory: ALLOW the signed root; DENY a flipped entry, unsorted entries, a count or Σ mismatch, a part
//!   SHA-256 mismatch (before decode), a foreign container, an encrypted representation.
//! - CT-BAK-35 image: ALLOW multi-part reassembly that requests exactly the parts the entry names (nv-stx7 (1)); DENY a
//!   flipped byte, a missing middle part, an overshoot, an over-cap part; the image is never parsed before its digest.
//! - CT-BAK-20 scope: DENY a record of another namespace (`BAK_SCOPE_MISMATCH`); ALLOW the restore's own.
//! - V4: ALLOW a plaintext inventory with records once staging is on; DENY envelopes or key dependencies; with staging
//!   off (this commit set) every record is refused. The record plan's parts each sit at their exact key.
//! - Weighted batches: with weight 0 exactly T4-3d's batches (the oracle is T4-3d d1b's `plan_batches`, copied below);
//!   the 32 MiB record bound holds.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::cell::RefCell;
use std::collections::BTreeMap;

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use nv_stx_format::record::{
    RecordKind, TLV_CRITICAL, TLV_IN_AAD, TLV_PROFILE_CONTEXT, Tlv, record_image_v1,
};
use nv_stx_types::id::{CheckpointId, Id128};

use super::*;
use crate::container::{self, Container, ContainerHeader};
use crate::inventory::encode_part;
use crate::restore::PlanCode;
use crate::verify::P256_SPKI_PREFIX;

struct AwsLc;

impl TrailerCrypto for AwsLc {
    fn sha256(&self, b: &[u8]) -> [u8; 32] {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
        d.as_ref().try_into().unwrap()
    }
    fn verify_es256(&self, point: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(msg, sig)
            .is_ok()
    }
}

fn sha(b: &[u8]) -> [u8; 32] {
    AwsLc.sha256(b)
}

const T: [u8; 16] = [0x11; 16];
const N: [u8; 16] = [0x22; 16];
const REPO: [u8; 16] = [0x33; 16];
const SEQ: u64 = 9;
const CK: [u8; 16] = [0xC9; 16];
const SD: [u8; 16] = [0x5D; 16];

fn scope_of(n: [u8; 16], repo: [u8; 16]) -> RepositoryScope {
    RepositoryScope {
        tenant: TenantId::from_bytes(T).unwrap(),
        namespace: NamespaceId::from_bytes(n).unwrap(),
        repository: Id128::from_bytes(repo).unwrap(),
    }
}

fn anchor() -> TrustAnchor {
    let kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let mut der = P256_SPKI_PREFIX.to_vec();
    der.extend_from_slice(kp.public_key().as_ref());
    TrustAnchor::from_spki_der(&der).unwrap()
}

/// An unsigned explicit-none container of `kind` for `n`/`repo` at `seq` with `body`.
fn object(kind: ObjectKind, n: [u8; 16], repo: [u8; 16], seq: u64, body: Vec<u8>) -> Vec<u8> {
    container::encode(
        &Container {
            header: ContainerHeader {
                kind,
                flags: 0,
                tenant: TenantId::from_bytes(T).unwrap(),
                namespace: NamespaceId::from_bytes(n).unwrap(),
                subject: Id128::from_bytes(repo).unwrap(),
                checkpoint_seq: seq,
                encryption_code: ENCRYPTION_NONE,
                required_caps: Vec::new(),
                ext: Vec::new(),
            },
            body,
            trailer: None,
        },
        &sha,
    )
    .unwrap()
}

fn rid(i: u8) -> [u8; 16] {
    let mut r = [0x40; 16];
    r[15] = i;
    r
}

fn header(rid: [u8; 16], n: [u8; 16], stored: u64) -> RecordHeaderV1 {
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
        tenant: T,
        namespace: n,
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
        // PROFILE_CONTEXT on every record (SEAM-04 §3.9) (profile id, version, trust class 1 = baseline)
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

/// Record `i`'s image (`stored` payload bytes) in namespace `n`, and its entry.
fn record(i: u8, n: [u8; 16], stored: u64) -> (Vec<u8>, Entry) {
    let payload: Vec<u8> = (0..stored).map(|b| (b % 251) as u8 ^ i).collect();
    let image = record_image_v1(&header(rid(i), n, stored), &payload).unwrap();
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

fn row_of(e: &Entry) -> RowFacts {
    RowFacts {
        record_id: e.record_id,
        stored_length: e.stored_len,
        security_domain: e.security_domain,
        encryption_code: Some(u32::from(e.representation)),
    }
}

/// `image` as `rec/` parts of `chunk` bytes, keyed by `data_record_key(rid, i)`.
fn rec_parts(rid: &[u8; 16], image: &[u8], chunk: usize) -> BTreeMap<String, Vec<u8>> {
    image
        .chunks(chunk)
        .enumerate()
        .map(|(i, c)| {
            (
                verify::data_record_key(rid, u32::try_from(i).unwrap()),
                object(ObjectKind::DataRecord, N, REPO, 0, c.to_vec()),
            )
        })
        .collect()
}

fn ctx_run<R>(f: impl FnOnce(&RepoCtx<'_>) -> R) -> R {
    let scope = scope_of(N, REPO);
    let a = anchor();
    f(&RepoCtx {
        scope: &scope,
        anchor: &a,
        crypto: &AwsLc,
    })
}

/// The inventory parts holding `parts` (each a list of entries) and their record plan.
fn inventory_of(parts: &[Vec<Entry>]) -> (RecordPlan, Vec<Vec<u8>>) {
    let mut all: Vec<Entry> = parts.iter().flatten().copied().collect();
    let objects: Vec<Vec<u8>> = parts
        .iter()
        .map(|p| {
            let body: Vec<u8> = p.iter().flat_map(Entry::encode).collect();
            object(ObjectKind::InventoryPart, N, REPO, SEQ, body)
        })
        .collect();
    all.sort();
    let ck = CheckpointId::from_bytes(CK).unwrap();
    let plan = RecordPlan {
        merkle_root: inventory::merkle_root(&all, &sha).unwrap_or([0; 32]),
        records: all.len() as u64,
        stored_bytes: all.iter().map(|e| e.stored_len).sum(),
        parts: objects
            .iter()
            .enumerate()
            .map(|(i, o)| RepoPart {
                index: u32::try_from(i).unwrap(),
                key: verify::inventory_part_key(SEQ, &ck, u32::try_from(i).unwrap()),
                size: o.len() as u64,
                sha256: sha(o),
            })
            .collect(),
    };
    (plan, objects)
}

fn entries(n: u8) -> Vec<Entry> {
    (1..=n)
        .map(|i| record(i, N, 100 + u64::from(i)).1)
        .collect()
}

fn load(plan: &RecordPlan, objects: &[Vec<u8>]) -> Result<InventoryIndex, StageCode> {
    let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
    ctx_run(|c| InventoryIndex::load(plan, &refs, c))
}

#[test]
fn ct_bak_28_t43f2_inventory_allow_matching_root() {
    let e = entries(5);
    let (plan, objects) = inventory_of(&[e[..3].to_vec(), e[3..].to_vec()]);
    let idx = load(&plan, &objects).unwrap();
    assert_eq!(idx.entries().len(), 5);
    assert_eq!(idx.get(&rid(4)), Some(&e[3]));
    assert_eq!(idx.get(&rid(9)), None);
}

#[test]
fn ct_bak_28_t43f2_inventory_deny_tampered_unsorted_count_sum_sha_foreign() {
    let e = entries(5);
    let (good_plan, good) = inventory_of(&[e[..3].to_vec(), e[3..].to_vec()]);
    // a flipped entry: the part re-sealed and its plan entry matching, but the signed root is the original's
    let mut flipped = e.clone();
    flipped[1].sha256[0] ^= 1;
    let (mut plan, objects) = inventory_of(&[flipped[..3].to_vec(), flipped[3..].to_vec()]);
    plan.merkle_root = good_plan.merkle_root;
    assert_eq!(load(&plan, &objects), Err(StageCode::Integrity));
    // entries not ascending across parts
    let (mut plan, objects) = inventory_of(&[e[3..].to_vec(), e[..3].to_vec()]);
    plan.merkle_root = good_plan.merkle_root;
    assert_eq!(load(&plan, &objects), Err(StageCode::Integrity));
    // count and Σ stored_len other than the commitment's
    let mut plan = good_plan.clone();
    plan.records += 1;
    assert_eq!(load(&plan, &good), Err(StageCode::Integrity));
    let mut plan = good_plan.clone();
    plan.stored_bytes += 1;
    assert_eq!(load(&plan, &good), Err(StageCode::Integrity));
    // a part whose SHA-256 is not the plan's, checked before the part is decoded (garbage bytes: same verdict)
    let mut plan = good_plan.clone();
    plan.parts[1].sha256[0] ^= 1;
    assert_eq!(load(&plan, &good), Err(StageCode::Integrity));
    let mut garbage = good.clone();
    garbage[0] = vec![0xEE; good[0].len()];
    assert_eq!(load(&good_plan, &garbage), Err(StageCode::Integrity));
    // a missing part
    assert_eq!(load(&good_plan, &good[..1]), Err(StageCode::Integrity));
    // a container of another namespace whose bytes the plan lists: scope mismatch
    let foreign = object(
        ObjectKind::InventoryPart,
        [0x23; 16],
        REPO,
        SEQ,
        encode_part(&e[..3]).unwrap(),
    );
    let mut plan = good_plan.clone();
    plan.parts[0].size = foreign.len() as u64;
    plan.parts[0].sha256 = sha(&foreign);
    assert_eq!(
        load(&plan, &[foreign, good[1].clone()]),
        Err(StageCode::ScopeMismatch)
    );
}

#[test]
fn ct_bak_28_t43f2_inventory_deny_encrypted_representation_unsupported() {
    let mut e = entries(3);
    e[2].representation = 0x0203;
    let (plan, objects) = inventory_of(&[e]);
    assert_eq!(load(&plan, &objects), Err(StageCode::SchemaUnsupported));
}

/// Assembles `entry` from `repo`, recording every key requested.
fn assembled(
    entry: Entry,
    repo: &BTreeMap<String, Vec<u8>>,
) -> (Result<Vec<u8>, StageCode>, Vec<String>) {
    let asked = RefCell::new(Vec::new());
    let out = ctx_run(|c| {
        assemble(entry, c, &mut |k: &str| {
            asked.borrow_mut().push(k.to_owned());
            repo.get(k).cloned()
        })
    });
    (out, asked.into_inner())
}

#[test]
fn ct_bak_35_t43f2_image_allow_multi_part_requests_only_named_parts() {
    let (image, entry) = record(1, N, 700);
    let mut repo = rec_parts(&entry.record_id, &image, 128);
    let n = repo.len();
    assert!(n > 3, "several parts");
    // a part past the end and another record's parts sit in the repository too: never requested
    repo.insert(
        verify::data_record_key(&entry.record_id, u32::try_from(n).unwrap()),
        object(ObjectKind::DataRecord, N, REPO, 0, vec![0xAB; 64]),
    );
    let (other, oe) = record(2, N, 50);
    repo.extend(rec_parts(&oe.record_id, &other, 128));
    let (out, asked) = assembled(entry, &repo);
    assert_eq!(out.unwrap(), image);
    let want: Vec<String> = (0..n)
        .map(|i| verify::data_record_key(&entry.record_id, u32::try_from(i).unwrap()))
        .collect();
    // SEAM-24 INV-BAK-07: (nv-stx7 (1)) exactly the entry's parts, in order, and none past the end
    assert_eq!(asked, want);
    // one part holding the whole image
    let (out, asked) = assembled(entry, &rec_parts(&entry.record_id, &image, PART_READ_MAX));
    assert_eq!((out.unwrap(), asked.len()), (image, 1));
}

#[test]
fn ct_bak_35_t43f2_image_deny_flipped_missing_overshoot_over_cap() {
    let (image, entry) = record(1, N, 700);
    let parts = rec_parts(&entry.record_id, &image, 128);
    let key = |i: u32| verify::data_record_key(&entry.record_id, i);
    // one flipped byte (the container re-sealed, so only the image digest can tell)
    let mut flipped = image.clone();
    flipped[300] ^= 1;
    let (out, _) = assembled(entry, &rec_parts(&entry.record_id, &flipped, 128));
    assert_eq!(out, Err(StageCode::Integrity));
    // a missing middle part
    let mut missing = parts.clone();
    missing.remove(&key(2));
    let (out, asked) = assembled(entry, &missing);
    assert_eq!(out, Err(StageCode::Integrity));
    assert_eq!(
        asked.last(),
        Some(&key(2)),
        "nothing read past the missing part"
    );
    // an overshoot: the last part carries bytes past the largest image the entry allows
    let mut long = image.clone();
    long.extend_from_slice(&[0u8; MAX_TOTAL_HEADER_LEN]);
    let (out, _) = assembled(entry, &rec_parts(&entry.record_id, &long, 128));
    assert_eq!(out, Err(StageCode::Integrity));
    // an over-cap part is refused whole, never split
    let big = record(3, N, PART_READ_MAX as u64);
    let (out, asked) = assembled(
        big.1,
        &rec_parts(&big.1.record_id, &big.0, PART_READ_MAX + 4096),
    );
    assert_eq!((out, asked.len()), (Err(StageCode::Integrity), 1));
    // a part of another namespace
    let foreign: BTreeMap<String, Vec<u8>> = image
        .chunks(128)
        .enumerate()
        .map(|(i, c)| {
            (
                key(u32::try_from(i).unwrap()),
                object(ObjectKind::DataRecord, [0x23; 16], REPO, 0, c.to_vec()),
            )
        })
        .collect();
    assert_eq!(assembled(entry, &foreign).0, Err(StageCode::ScopeMismatch));
    // pushing past the end
    ctx_run(|c| {
        let mut a = ImageAssembler::new(entry).unwrap();
        let one = rec_parts(&entry.record_id, &image, PART_READ_MAX);
        assert!(
            a.push(one.get(&key(0)).map(Vec::as_slice), c)
                .unwrap()
                .is_some()
        );
        assert_eq!(a.next_key(), None);
        assert_eq!(
            a.push(one.get(&key(0)).map(Vec::as_slice), c),
            Err(StageCode::Integrity)
        );
    });
}

#[test]
fn ct_bak_35_t43f2_image_digest_before_any_parse() {
    // bytes that are no record image at all, named by an entry with their digest: assembled without being parsed,
    // and refused only by record_of, which runs after the digest matched
    let junk = vec![0x5Au8; 100 + FIXED_HEADER_LEN];
    let entry = Entry {
        record_id: rid(7),
        stored_len: 100,
        sha256: sha(&junk),
        representation: ENCRYPTION_NONE,
        security_domain: SD,
        op: OP_PRESENT,
    };
    let (out, _) = assembled(entry, &rec_parts(&entry.record_id, &junk, 64));
    let image = out.unwrap();
    let (t, n) = (
        TenantId::from_bytes(T).unwrap(),
        NamespaceId::from_bytes(N).unwrap(),
    );
    assert_eq!(
        record_of(&image, &entry, &row_of(&entry), &t, &n).map(|_| ()),
        Err(StageCode::Integrity)
    );
}

#[test]
fn ct_bak_20_t43f2_record_of_scope_deny_other_namespace_allow_own() {
    let (t, n) = (
        TenantId::from_bytes(T).unwrap(),
        NamespaceId::from_bytes(N).unwrap(),
    );
    // ALLOW: the restore's own record
    let (image, entry) = record(1, N, 300);
    let (h, payload) = record_of(&image, &entry, &row_of(&entry), &t, &n).unwrap();
    assert_eq!((h.record_id, payload.len()), (entry.record_id, 300));
    // DENY: a record of another namespace (its entry and row agree with it)
    let (image, entry) = record(1, [0x23; 16], 300);
    assert_eq!(
        record_of(&image, &entry, &row_of(&entry), &t, &n).map(|_| ()),
        Err(StageCode::ScopeMismatch)
    );
    // DENY: a row or entry that names other lengths or domains
    let (image, entry) = record(1, N, 300);
    let mut row = row_of(&entry);
    row.stored_length = 301;
    assert_eq!(
        record_of(&image, &entry, &row, &t, &n).map(|_| ()),
        Err(StageCode::Integrity)
    );
    let mut other = entry;
    other.security_domain = [0x5E; 16];
    assert_eq!(
        record_of(&image, &other, &row_of(&entry), &t, &n).map(|_| ()),
        Err(StageCode::Integrity)
    );
}

#[test]
fn ct_bak_28_t43f2_v4_allow_plaintext_records_deny_encrypted() {
    let inv = wire::Inventory {
        records: 3,
        stored_bytes: 4096,
        ..Default::default()
    };
    // this commit set: staging off, every record refused as before (T4-3b)
    assert_eq!(
        v4_record_items(Some(&inv), 0, None, RECORD_STAGING),
        vec!["inventory records (3)".to_owned()]
    );
    const { assert!(!RECORD_STAGING) };
    // ALLOW (staging on): a plaintext manifest with records
    assert!(v4_record_items(Some(&inv), 0, None, true).is_empty());
    assert!(
        v4_record_items(None, 2, None, true).is_empty(),
        "no record, no record item"
    );
    // DENY: key dependencies or envelopes
    let env = wire::Envelopes {
        records: 3,
        ..Default::default()
    };
    for items in [
        v4_record_items(Some(&inv), 1, None, true),
        v4_record_items(Some(&inv), 0, Some(&env), true),
    ] {
        assert_eq!(items, vec!["encrypted inventory records (3)".to_owned()]);
    }
    // DENY: more records than the bounded index holds
    let many = wire::Inventory {
        records: MAX_VERIFY_ROWS + 1,
        ..inv
    };
    assert_eq!(v4_record_items(Some(&many), 0, None, true).len(), 1);
}

fn plan_at() -> Plan {
    Plan {
        seq: SEQ,
        checkpoint_id: CheckpointId::from_bytes(CK).unwrap(),
        manifest_digest: [0; 32],
        base_seq: SEQ,
        profile_version: 1,
        key_dependencies: 0,
        stored_bytes: 4096,
    }
}

#[test]
fn ct_bak_28_t43f2_record_plan_parts_at_exact_keys() {
    let ck = CheckpointId::from_bytes(CK).unwrap();
    let receipt = |i: u32, size: u64| wire::Receipt {
        key: verify::inventory_part_key(SEQ, &ck, i),
        sha256: vec![0xA5; 32],
        size,
        ..Default::default()
    };
    let inv = wire::Inventory {
        merkle_root: vec![0x3E; 32],
        records: 3,
        stored_bytes: 4096,
        parts: vec![receipt(0, 300), receipt(1, 75)],
        ..Default::default()
    };
    let rp = record_plan(&plan_at(), Some(&inv)).unwrap();
    assert_eq!((rp.records, rp.stored_bytes, rp.parts.len()), (3, 4096, 2));
    assert_eq!(rp.parts[1].key, verify::inventory_part_key(SEQ, &ck, 1));
    assert_eq!(
        record_plan(&plan_at(), None).unwrap(),
        RecordPlan::default()
    );
    let deny = |f: &dyn Fn(&mut wire::Inventory)| {
        let mut i = inv.clone();
        f(&mut i);
        let r = record_plan(&plan_at(), Some(&i)).unwrap_err();
        assert_eq!(r.code, PlanCode::RepositoryIntegrity);
    };
    deny(&|i| i.parts.swap(0, 1));
    deny(&|i| i.parts[0].size = 0);
    deny(&|i| i.parts[0].size = PART_READ_MAX as u64 + 1);
    deny(&|i| i.parts[1].sha256.pop().map(|_| ()).unwrap_or(()));
    deny(&|i| i.merkle_root.pop().map(|_| ()).unwrap_or(()));
    deny(&|i| i.parts.clear());
    deny(&|i| i.records = 0);
}

/// T4-3d d1b's `plan_batches` (origin/PR/s418-t4-3d1b-part-read 6deaaa8728, restore_stage.rs:284), verbatim: the
/// oracle the weighted planner must equal with every weight 0. Replaced by the real function when d1b lands.
fn d1b_plan_batches(frames: &[u8]) -> Option<Vec<Range<usize>>> {
    let rows = crate::snapshot::rows(frames)?;
    if rows.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    let (mut start, mut at, mut n, mut bytes) = (0usize, 0usize, 0usize, 0usize);
    for (_, tuple, value) in rows {
        let row = tuple.len().checked_add(value.len())?;
        if row > MAX_BATCH_BYTES {
            return None;
        }
        if n == MAX_BATCH_ROWS || bytes + row > MAX_BATCH_BYTES {
            out.push(start..at);
            (start, n, bytes) = (at, 0, 0);
        }
        at = at.checked_add(8)?.checked_add(row)?;
        n += 1;
        bytes += row;
    }
    out.push(start..at);
    Some(out)
}

fn frames_of(sizes: &[usize]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, s) in sizes.iter().enumerate() {
        let tuple = (i as u32).to_be_bytes();
        crate::snapshot::push_row(&mut out, 0x22, &tuple, &vec![0x77; *s]).unwrap();
    }
    out
}

#[test]
fn t43f2_weighted_batches_equal_d1_at_weight_zero_and_bound_record_bytes() {
    let zero = |_: u8, _: &[u8], _: &[u8]| Some(0);
    for sizes in [
        vec![10; 600],
        (0..900).map(|i| (i * 37) % 4000).collect::<Vec<_>>(),
        vec![100_000, 100_000, 90_000, 1, 1],
        vec![MAX_BATCH_BYTES - 4],
    ] {
        let f = frames_of(&sizes);
        assert_eq!(plan_batches_weighted(&f, &zero), d1b_plan_batches(&f));
    }
    assert_eq!(plan_batches_weighted(&[], &zero), None);
    assert_eq!(plan_batches_weighted(&[0x99], &zero), None);
    // 10 MiB per record: three records per batch (30 MiB), never four
    let f = frames_of(&[10; 7]);
    let ten = |_: u8, _: &[u8], _: &[u8]| Some(10 << 20);
    let b = plan_batches_weighted(&f, &ten).unwrap();
    let rows_in = |r: &Range<usize>| crate::snapshot::rows(&f[r.clone()]).unwrap().len();
    assert_eq!(b.iter().map(rows_in).collect::<Vec<_>>(), vec![3, 3, 1]);
    // one record above the bound is refused, and an unknown weight refuses the frames
    let over = |_: u8, _: &[u8], _: &[u8]| Some(MAX_BATCH_RECORD_BYTES + 1);
    assert_eq!(plan_batches_weighted(&f, &over), None);
    assert_eq!(plan_batches_weighted(&f, &|_, _, _| None), None);
}
