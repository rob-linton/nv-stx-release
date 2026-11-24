//! S6.21 3f(i) B, slice B1 tests (`s621_3f_sealed_*`): K_meta's derivation against independent goldens
//! (`tools/fixture-ref/object_meta_seal_ref.py`: Python `hmac`/`hashlib` HKDF and `cryptography` AES-GCM, sharing no
//! code with aws-lc-rs), one DEK exposure per record, the seal and open round trip, the one error class for every
//! failure, and no plaintext of the object's metadata in the sealed TLV or the record header. DEKs are synthetic
//! patterns in a test-owned locked arena (`nv-stx-kms-client` feature `test-provider`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::SystemRandom;
use nv_stx_format::object_meta::{MetaAudit, ObjectMetaV1, TLV_OBJECT_META};
use nv_stx_format::object_meta_sealed::{
    META_KEY_SALT, TLV_OBJECT_META_SEALED, object_meta_sealed_aad_into,
};
use nv_stx_format::record::{
    RecordHeaderV1, RecordKind, TLV_AEAD_PARAMS, TLV_CRITICAL, TLV_IN_AAD, TLV_KEY_CONTEXT,
    TLV_PROFILE_CONTEXT, TLV_WRAPPED_DEK, Tlv, encode_record_prefix,
};
use nv_stx_kms_client::secret::{
    DEK_LEN, KeyImportSink, SecretArena, SubKey, SubKeyLabel, test_dek,
};
use nv_stx_types::repr;

use super::{SealedMetaRefused, open_object_meta, open_value, seal_object_meta, seal_value};
use crate::cp011::{Cp011Repr, Cp011Sealer, SUITE, record_keys};

/// The independent vectors (module doc).
const VECTORS: &str =
    include_str!("../../../../../schemas/records/fixtures/ext/cp-011/object-meta-sealed.v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Every vector block as `key = value` pairs, in file order.
fn vectors() -> Vec<HashMap<String, String>> {
    VECTORS
        .split("\n\n")
        .filter(|b| b.contains("case = "))
        .map(|b| {
            b.lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| l.split_once(" = "))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect()
        })
        .collect()
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().unwrap()
}

/// A locked arena for the tests' DEK slots.
fn arena() -> SecretArena {
    SecretArena::new(4096, DEK_LEN).unwrap()
}

/// Copies the bytes it is lent (synthetic test keys only): the tests' window onto a key held in a locked slot.
#[derive(Default)]
struct Capture(Vec<Vec<u8>>);

impl KeyImportSink for Capture {
    fn import(&mut self, key: &[u8]) {
        self.0.push(key.to_vec());
    }
}

fn bytes_of(k: &SubKey) -> Vec<u8> {
    let mut c = Capture::default();
    k.expose_to(&mut c).unwrap();
    assert_eq!(c.0.len(), 1);
    c.0.remove(0)
}

/// K_meta of `dek` for (`kc`, `rid`), derived through the sealer's own [`record_keys`].
fn k_meta(arena: &SecretArena, dek: &[u8; 32], kc: &[u8; 40], rid: &[u8; 16]) -> SubKey {
    let d = test_dek::single_use(arena.alloc().unwrap(), dek).unwrap();
    record_keys(d, Some((kc, rid))).unwrap().1.unwrap()
}

/// PROFILE_CONTEXT as the reference script writes it: profile_id 0x55 × 16, version 7, trust class 1, policy 3.
fn profile_context() -> Vec<u8> {
    let mut v = vec![0x55; 16];
    v.extend_from_slice(&7u64.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&[0; 6]);
    v.extend_from_slice(&3u64.to_le_bytes());
    v
}

/// An encrypted data-chunk header whose AAD fields are the reference's sealed-tlv case, with CP-011's envelope TLVs
/// in CP-011's order (KEY_CONTEXT, AEAD_PARAMS, WRAPPED_DEK after PROFILE_CONTEXT).
fn header(kc: &[u8; 40], rid: [u8; 16]) -> RecordHeaderV1 {
    let mut aead = vec![0xA3; 32];
    aead[28..].fill(0);
    RecordHeaderV1 {
        required_features: nv_stx_format::record::REQ_ENCRYPTED,
        optional_features: 0,
        kind: RecordKind::DataChunk,
        representation_version: 1,
        chunking_code: repr::CHUNKING_RAW_FRAMING,
        chunking_version: 1,
        checksum_code: 1,
        compression_code: repr::COMPRESSION_NONE,
        compression_version: 1,
        encryption_code: repr::ENCRYPTION_AES_256_GCM,
        encryption_version: 1,
        tenant: [0x11; 16],
        namespace: [0x22; 16],
        security_domain: [0x44; 16],
        record_id: rid,
        allocation_id: [0x77; 16],
        allocation_generation: 3,
        segment_generation: 4,
        logical_length: 4096,
        stored_length: 4096,
        check_block_size: 4096,
        record_sequence: 1,
        staging_lease_id: [0x88; 16],
        tlvs: vec![
            Tlv {
                typ: TLV_PROFILE_CONTEXT,
                flags: TLV_CRITICAL | TLV_IN_AAD,
                value: profile_context(),
            },
            Tlv {
                typ: TLV_KEY_CONTEXT,
                flags: TLV_CRITICAL | TLV_IN_AAD,
                value: kc.to_vec(),
            },
            Tlv {
                typ: TLV_AEAD_PARAMS,
                flags: TLV_CRITICAL,
                value: aead,
            },
            Tlv {
                typ: TLV_WRAPPED_DEK,
                flags: TLV_CRITICAL,
                value: vec![0x7D; 72],
            },
        ],
    }
}

/// The reference's KEY_CONTEXT with key provider byte `p` (`envelope_version` 1, purpose 1, BEP 0xBE × 16).
fn kc(p: u8) -> [u8; 40] {
    let mut v = [0u8; 40];
    v[..8].copy_from_slice(&[1, 0, 1, 0, 0, 0, 0, 0]);
    v[8..24].fill(p);
    v[24..].fill(0xBE);
    v
}

// Distinctive values the no-plaintext search looks for (none occurs by chance in AES-GCM output of this size).
const KEY: &[u8] = b"s621-3f-objkey/zebra-quartz-0001.bin";
const META_NAME: &[u8] = b"x-amz-meta-falconsigil";
const META_VALUE: &[u8] = b"marigold-telescope-77";
const TAG_KEY: &[u8] = b"tagkey-obsidian";
const TAG_VALUE: &[u8] = b"tagval-periwinkle";
const PRINCIPAL: &[u8] = b"principal-ctx:wombat-ledger-4242";
const ETAG: &[u8] = b"\"5e3c0ffee5e3c0ffee5e3c0ffee5e3c0\"";
const CONTENT_TYPE: &[u8] = b"application/x-nightjar";

/// A one-sync carrier's v9 meta (carrier code 1) with the distinctive values above.
fn meta() -> ObjectMetaV1 {
    ObjectMetaV1 {
        bucket: [0xB1; 16],
        generation: [0xB2; 16],
        commit_id: [0xB3; 16],
        manifest_id: [0xB4; 16],
        policy_generation: 5,
        placement_generation: 6,
        committed_at_ns: 1_763_900_000_000_000_000,
        logical_length: 4096,
        sha256: None,
        etag: ETAG.to_vec(),
        key: KEY.to_vec(),
        content_type: CONTENT_TYPE.to_vec(),
        principal: PRINCIPAL.to_vec(),
        user_metadata: vec![(META_NAME.to_vec(), META_VALUE.to_vec())],
        tags: vec![(TAG_KEY.to_vec(), TAG_VALUE.to_vec())],
        records: vec![],
        carrier_is_object: true,
        audit: Some(MetaAudit {
            request_id: [0xC1; 16],
            audit_event_id: [0xC2; 16],
        }),
        part: None,
        complete: None,
        earlier: vec![],
        chain: None,
        condition: None,
        dedup_key_version: None,
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// A named one-field change of a header.
type HeaderEdit<'a> = (&'a str, &'a dyn Fn(&mut RecordHeaderV1));

/// s621_3f_sealed (SEAM-15 owner condition 1, C6): K_meta = HKDF-SHA256(DEK, "nvstx-object-meta-seal-v1",
/// KEY_CONTEXT ‖ record_id) equals the independent reference for every case (a pattern DEK, a ramp DEK, another record,
/// another KEY_CONTEXT), on the write side ([`record_keys`], the seal's own path) and the read side
/// (`Dek::expose_deriving`). Each derivation is exactly ONE DEK exposure (the kms-client's per-thread count), and the
/// payload key that same exposure built is the DEK itself (it opens what the raw DEK seals), never K_meta: the sink
/// was lent the DEK before the sub-key overwrote it. Without a meta label the seal still makes one exposure and keeps
/// no K_meta.
#[test]
fn s621_3f_sealed_k_meta_matches_the_independent_goldens_in_one_exposure() {
    let arena = arena();
    let kdf: Vec<_> = vectors()
        .into_iter()
        .filter(|v| v["case"] != "sealed-tlv")
        .collect();
    assert_eq!(kdf.len(), 4, "the reference's four derivation cases");
    let mut seen = Vec::new();
    for v in &kdf {
        let dek: [u8; 32] = arr(&unhex(&v["dek"]));
        let kc: [u8; 40] = arr(&unhex(&v["key_context"]));
        let rid: [u8; 16] = arr(&unhex(&v["record_id"]));
        let want = unhex(&v["k_meta"]);
        let d = test_dek::single_use(arena.alloc().unwrap(), &dek).unwrap();
        let before = test_dek::exposures();
        let (payload, k) = record_keys(d, Some((&kc, &rid))).unwrap();
        assert_eq!(
            test_dek::exposures() - before,
            1,
            "{}: one exposure",
            v["case"]
        );
        let k = k.unwrap();
        assert_eq!(bytes_of(&k), want, "{}: K_meta", v["case"]);
        assert_ne!(want, dek.to_vec(), "{}: K_meta is not the DEK", v["case"]);
        // the payload key is the DEK: what it seals opens under the raw DEK
        let mut buf = b"payload".to_vec();
        let tag = LessSafeKey::new(payload)
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key([9; 12]),
                Aad::empty(),
                &mut buf,
            )
            .unwrap();
        buf.extend_from_slice(tag.as_ref());
        let raw = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &dek).unwrap());
        let pt = raw
            .open_in_place(
                Nonce::assume_unique_for_key([9; 12]),
                Aad::empty(),
                &mut buf,
            )
            .unwrap();
        assert_eq!(pt, b"payload", "{}: the payload key is the DEK", v["case"]);
        // the read side derives the same K_meta inside its one exposure
        let info: [&[u8]; 2] = [&kc, &rid];
        let r = test_dek::read(arena.alloc().unwrap(), &dek).unwrap();
        let before = test_dek::exposures();
        let k2 = r
            .expose_deriving(
                None,
                &SubKeyLabel {
                    salt: META_KEY_SALT,
                    info: &info,
                },
            )
            .unwrap();
        assert_eq!(test_dek::exposures() - before, 1);
        assert_eq!(bytes_of(&k2), want, "{}: read-side K_meta", v["case"]);
        seen.push(want);
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 4, "every input changes K_meta");
    // no meta label: the seal's plain path, one exposure, no K_meta
    let d = test_dek::single_use(arena.alloc().unwrap(), &[0x11; 32]).unwrap();
    let before = test_dek::exposures();
    let (_, none) = record_keys(d, None).unwrap();
    assert_eq!(test_dek::exposures() - before, 1);
    assert!(none.is_none());
}

/// s621_3f_sealed (C6): the full sealed TLV value equals the independent reference's: the AAD this crate builds
/// (`object_meta_sealed_aad_into` over the header named by the vector's fields) is the reference's §3.11 AAD ‖ 0x000C ‖
/// KEY_CONTEXT, and nonce ‖ AES-256-GCM(K_meta) under the reference's nonce is its `value`; it opens back to the
/// plaintext.
#[test]
fn s621_3f_sealed_full_tlv_matches_the_independent_golden() {
    let arena = arena();
    let v = vectors()
        .into_iter()
        .find(|v| v["case"] == "sealed-tlv")
        .unwrap();
    let kc: [u8; 40] = arr(&unhex(&v["key_context"]));
    let rid: [u8; 16] = arr(&unhex(&v["record_id"]));
    let mut h = header(&kc, rid);
    assert_eq!(unhex(&v["profile_context"]), h.tlvs[0].value);
    h.tenant = arr(&unhex(&v["tenant"]));
    h.namespace = arr(&unhex(&v["namespace"]));
    h.security_domain = arr(&unhex(&v["security_domain"]));
    h.logical_length = v["logical_length"].parse().unwrap();
    h.stored_length = v["stored_length"].parse().unwrap();
    let mut aad = Vec::new();
    object_meta_sealed_aad_into(&h, &mut aad).unwrap();
    assert_eq!(aad, unhex(&v["aad"]), "the AAD");
    let k = k_meta(&arena, &arr(&unhex(&v["dek"])), &kc, &rid);
    assert_eq!(bytes_of(&k), unhex(&v["k_meta"]));
    let pt = unhex(&v["plaintext"]);
    let value = v
        .get("value")
        .expect("the reference was run with `cryptography` installed");
    let tlv = seal_value(&k, arr(&unhex(&v["nonce"])), &h, pt.clone()).unwrap();
    assert_eq!((tlv.typ, tlv.flags), (TLV_OBJECT_META_SEALED, TLV_CRITICAL));
    assert_eq!(tlv.value, unhex(value), "the sealed value");
    assert_eq!(open_value(&k, &h, &tlv).unwrap(), pt);
}

/// s621_3f_sealed: ALLOW, a v9 meta sealed under one record's K_meta opens back to the same `ObjectMetaV1` under that
/// record's K_meta derived again (write side and read side from the same DEK), and two seals of one meta differ (a
/// fresh random nonce each); the record encodes with the TLV (the format admits it). DENY ("never decodes without its
/// DEK", XO MAJOR): K_meta from another DEK, and from the same DEK for another record ID, is [`SealedMetaRefused`].
#[test]
fn s621_3f_sealed_round_trip_and_never_without_its_dek() {
    let arena = arena();
    let rng = SystemRandom::new();
    let (kc, rid) = (kc(0x4B), [0x66; 16]);
    let h = header(&kc, rid);
    let k = k_meta(&arena, &[0x11; 32], &kc, &rid);
    let m = meta();
    let tlv = seal_object_meta(&rng, &k, &h, &m).unwrap();
    let again = seal_object_meta(&rng, &k, &h, &m).unwrap();
    assert_ne!(tlv.value[..12], again.value[..12], "a fresh nonce per seal");
    assert_eq!(open_object_meta(&k, &h, &tlv).unwrap(), m);
    let info: [&[u8]; 2] = [&kc, &rid];
    let r = test_dek::read(arena.alloc().unwrap(), &[0x11; 32])
        .unwrap()
        .expose_deriving(
            None,
            &SubKeyLabel {
                salt: META_KEY_SALT,
                info: &info,
            },
        )
        .unwrap();
    assert_eq!(
        open_object_meta(&r, &h, &tlv).unwrap(),
        m,
        "the read side opens it"
    );
    let mut rec = h.clone();
    rec.tlvs.push(tlv.clone());
    encode_record_prefix(&rec, &[0], &Cp011Repr).unwrap();
    // DENY: another DEK, or another record's K_meta of the same DEK
    let other_dek = k_meta(&arena, &[0x12; 32], &kc, &rid);
    assert_eq!(
        open_object_meta(&other_dek, &h, &tlv),
        Err(SealedMetaRefused)
    );
    let other_rec = k_meta(&arena, &[0x11; 32], &kc, &[0x67; 16]);
    assert_eq!(
        open_object_meta(&other_rec, &h, &tlv),
        Err(SealedMetaRefused)
    );
}

/// s621_3f_sealed (XO MAJOR "AAD binds it to its record"; SEAM-05 owner B(3)). DENY, every one [`SealedMetaRefused`]
/// (one error class, no plaintext): the TLV moved to another record (another record ID, under the same K_meta, so only
/// the AAD refuses it) or to a header that differs in one AAD field (tenant, namespace, security domain, a length, the
/// suite version, the KEY_CONTEXT, the PROFILE_CONTEXT); every single flipped byte of the value (nonce, ciphertext and
/// tag); a value one byte short, one byte long, or below the nonce and tag; another type or flags; and a chained
/// header. PRESERVE: a physical field (segment generation, record sequence, staging lease) and the WRAPPED_DEK are out
/// of the AAD (SEAM-04 INV-PF-19: relocation and rewrap keep the record), so it still opens.
#[test]
fn s621_3f_sealed_aad_binds_the_tlv_to_its_record_and_every_flip_is_refused() {
    let arena = arena();
    let rng = SystemRandom::new();
    let (kc, rid) = (kc(0x4B), [0x66; 16]);
    let h = header(&kc, rid);
    let k = k_meta(&arena, &[0x11; 32], &kc, &rid);
    let tlv = seal_object_meta(&rng, &k, &h, &meta()).unwrap();
    let refused = |hh: &RecordHeaderV1, t: &Tlv, why: &str| {
        assert_eq!(open_object_meta(&k, hh, t), Err(SealedMetaRefused), "{why}");
    };
    let edits: [HeaderEdit<'_>; 8] = [
        ("another record", &|h| h.record_id = [0x67; 16]),
        ("tenant", &|h| h.tenant[0] ^= 1),
        ("namespace", &|h| h.namespace[7] ^= 1),
        ("security domain", &|h| h.security_domain[15] ^= 1),
        ("logical length", &|h| h.logical_length -= 1),
        ("suite version", &|h| h.encryption_version = 2),
        ("KEY_CONTEXT", &|h| h.tlvs[1].value[30] ^= 1),
        ("PROFILE_CONTEXT", &|h| h.tlvs[0].value[3] ^= 1),
    ];
    for (why, edit) in edits {
        let mut o = h.clone();
        edit(&mut o);
        refused(&o, &tlv, why);
    }
    for i in 0..tlv.value.len() {
        let mut t = tlv.clone();
        t.value[i] ^= 0x01;
        refused(&h, &t, &format!("flipped byte {i}"));
    }
    let mut short = tlv.clone();
    short.value.pop();
    refused(&h, &short, "one byte short");
    let mut long = tlv.clone();
    long.value.push(0);
    refused(&h, &long, "one byte long");
    let mut tiny = tlv.clone();
    tiny.value.truncate(28);
    refused(&h, &tiny, "no ciphertext");
    let mut typ = tlv.clone();
    typ.typ = TLV_OBJECT_META;
    refused(&h, &typ, "another type");
    let mut flags = tlv.clone();
    flags.flags = TLV_CRITICAL | TLV_IN_AAD;
    refused(&h, &flags, "IN_AAD flags");
    let mut chained = h.clone();
    chained.required_features |= nv_stx_format::record::REQ_CHAINED;
    refused(&chained, &tlv, "a chained header");
    // PRESERVE: physical fields and the WRAPPED_DEK are outside the AAD
    let mut moved = h.clone();
    moved.segment_generation += 9;
    moved.record_sequence += 9;
    moved.staging_lease_id = [0x99; 16];
    moved.tlvs[3].value = vec![0x7E; 80];
    assert_eq!(open_object_meta(&k, &moved, &tlv).unwrap(), meta());
}

/// s621_3f_sealed (XO MAJOR "no-plaintext on-disk grep test"; SEAM-05 owner B(1)). DENY: neither the sealed TLV's
/// bytes nor the whole encoded record header (prefix, TLV area and block table, as written to disk) contains the
/// object key, a user-metadata name or value, a tag key or value, the principal, the ETag or the content type.
/// Control (the search is a real oracle): the same meta as a plain OBJECT_META in a raw record's header contains every
/// one of them.
#[test]
fn s621_3f_sealed_no_plaintext_in_the_sealed_tlv_or_the_record_header() {
    let arena = arena();
    let rng = SystemRandom::new();
    let (kc, rid) = (kc(0x4B), [0x66; 16]);
    let mut h = header(&kc, rid);
    let k = k_meta(&arena, &[0x11; 32], &kc, &rid);
    let m = meta();
    let tlv = seal_object_meta(&rng, &k, &h, &m).unwrap();
    h.tlvs.push(tlv.clone());
    let (prefix, _) = encode_record_prefix(&h, &[0], &Cp011Repr).unwrap();
    let secrets: [(&str, &[u8]); 8] = [
        ("object key", KEY),
        ("metadata name", META_NAME),
        ("metadata value", META_VALUE),
        ("tag key", TAG_KEY),
        ("tag value", TAG_VALUE),
        ("principal", PRINCIPAL),
        ("etag", ETAG),
        ("content type", CONTENT_TYPE),
    ];
    for (why, s) in secrets {
        assert!(!contains(&tlv.value, s), "{why} in the sealed TLV");
        assert!(!contains(&prefix, s), "{why} in the encoded header");
    }
    // control: the plain form carries each of them in clear
    let mut raw = header(&kc, rid);
    raw.required_features = 0;
    raw.encryption_code = repr::ENCRYPTION_NONE;
    raw.tlvs.truncate(1);
    raw.tlvs.push(Tlv {
        typ: TLV_OBJECT_META,
        flags: TLV_CRITICAL | TLV_IN_AAD,
        value: m.encode().unwrap(),
    });
    let (plain, _) = encode_record_prefix(&raw, &[0], &Cp011Repr).unwrap();
    for (why, s) in secrets {
        assert!(
            contains(&plain, s),
            "control: {why} not found in a plain carrier"
        );
    }
}

/// s621_3f_sealed: the seal refuses what it must not write. A meta whose sealed form would not fit the header
/// (over `MAX_SEALED_META_PLAINTEXT` encoded) and a chained header are `ERR_UNSUPPORTED` (the caller stays two-sync);
/// a raw header (no KEY_CONTEXT) is `ERR_INTERNAL`. PRESERVE: the same K_meta and header seal the ordinary meta.
#[test]
fn s621_3f_sealed_the_seal_refuses_an_oversized_chained_or_unencrypted_case() {
    use nv_stx_errors::err;
    let arena = arena();
    let rng = SystemRandom::new();
    let (kc, rid) = (kc(0x4B), [0x66; 16]);
    let h = header(&kc, rid);
    let k = k_meta(&arena, &[0x11; 32], &kc, &rid);
    let mut big = meta();
    // 6 entries of 1,200 bytes: past the sealed bound (7,308), inside the plain one (7,936)
    big.user_metadata = (0..6u8)
        .map(|i| (vec![b'n', i], vec![b'v'; 1200]))
        .collect();
    let plain_len = big.encode().unwrap().len();
    assert!(
        plain_len > nv_stx_format::object_meta_sealed::MAX_SEALED_META_PLAINTEXT,
        "{plain_len}"
    );
    assert_eq!(
        seal_object_meta(&rng, &k, &h, &big).unwrap_err().code(),
        err::ERR_UNSUPPORTED
    );
    let mut chained = h.clone();
    chained.required_features |= nv_stx_format::record::REQ_CHAINED;
    assert_eq!(
        seal_object_meta(&rng, &k, &chained, &meta())
            .unwrap_err()
            .code(),
        err::ERR_UNSUPPORTED
    );
    seal_object_meta(&rng, &k, &h, &meta()).unwrap();
    let mut raw = h.clone();
    raw.encryption_code = repr::ENCRYPTION_NONE;
    raw.tlvs.truncate(1);
    assert_eq!(
        seal_object_meta(&rng, &k, &raw, &meta())
            .unwrap_err()
            .code(),
        err::ERR_INTERNAL
    );
}

/// s621_3f_sealed (no live behaviour change): a sealer keeps no K_meta unless asked ([`Cp011Sealer::with_meta_keys`],
/// which nothing on a live path calls in B1); once asked, it hands the held record's K_meta out once, and only for that
/// record's ID (another record's ID leaves it held).
#[test]
fn s621_3f_sealed_the_sealer_derives_no_k_meta_by_default_and_hands_out_the_held_ones_once() {
    let arena = arena();
    let ctx = crate::cp011::tests::encrypted(SUITE);
    let plain = Cp011Sealer::new(nv_stx_kms_client::KeyProviderHandle::Absent, &ctx, 1).unwrap();
    assert!(!plain.meta_keys && plain.meta_key.is_none());
    let mut s = plain.with_meta_keys();
    assert!(s.meta_keys);
    let (kc, rid) = (kc(0x4B), [0x66; 16]);
    s.meta_key = Some((rid, k_meta(&arena, &[0x11; 32], &kc, &rid)));
    assert!(
        s.take_meta_key(&[0x67; 16]).is_none(),
        "another record's ID"
    );
    let k = s.take_meta_key(&rid).expect("the held record's K_meta");
    assert_eq!(
        bytes_of(&k),
        bytes_of(&k_meta(&arena, &[0x11; 32], &kc, &rid))
    );
    assert!(s.take_meta_key(&rid).is_none(), "taken once");
}
