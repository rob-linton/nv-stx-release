//! q192 G5 PR3 (part A): the Pool `0x08` body, key and stored value against the golden fixtures of
//! `tools/fixture-ref/md_pool_body.py` (an independent encoder): every `ok-*` decodes to the row built here and re-encodes
//! byte for byte; every other fixture is refused by the reader, and its value by the writer.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::PathBuf;

use super::super::publication::{decode_body, encode_body};
use super::*;

const DIR: &str = "../../schemas/records/md/fixtures/pool-bodies/v1";

/// `(name, bytes)` of every fixture, sorted.
fn fixtures() -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(DIR);
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .map(|n| {
            let hex = std::fs::read_to_string(dir.join(&n)).unwrap();
            let hex = hex.trim();
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            (n, bytes)
        })
        .collect();
    out.sort();
    out
}

/// The row `ok-pool-dpu-pcie-g1.hex` lays, built here independently.
fn row() -> PoolRow {
    PoolRow {
        pool: PoolId::from_bytes([0x50; 16]).unwrap(),
        node: NodeId::from_bytes([0x02; 16]).unwrap(),
        mount: PathBuf::from("/var/lib/nv-stx/pools/p1"),
        fs_uuid: [0x65; 16],
        attachment: AttachmentClass::DpuPcie,
        pool_generation: 1,
    }
}

#[test]
fn q192_pool_goldens_decode_to_the_built_rows_and_every_negative_is_refused() {
    let want = |name: &str| match name {
        "ok-pool-dpu-pcie-g1.hex" => row(),
        "ok-pool-host-exported-g7.hex" => PoolRow {
            mount: PathBuf::from("/mnt/data disk"),
            attachment: AttachmentClass::HostExported,
            pool_generation: 7,
            ..row()
        },
        other => panic!("no built row for {other}"),
    };
    let (mut ok, mut refused) = (0, 0);
    for (name, bytes) in fixtures() {
        if name.starts_with("ok-") {
            let body: PoolRecord = decode_body(&bytes).expect(&name);
            assert_eq!(body.row().unwrap(), want(&name), "{name}");
            assert_eq!(PoolRecord::of(&want(&name)), body, "{name}");
            assert_eq!(encode_body(&body).unwrap(), bytes, "{name}: byte for byte");
            ok += 1;
        } else {
            // DENY: the reader refuses the bytes, and a writer never stores the value they decode to
            assert!(
                matches!(
                    decode_body::<PoolRecord>(&bytes),
                    Err(MdCodecError::ValueMalformed(_))
                ),
                "{name} decoded"
            );
            if let Ok(v) = <PoolRecord as prost::Message>::decode(bytes.as_slice())
                && v.check().is_err()
            {
                assert!(encode_body(&v).is_err(), "{name} encoded");
            }
            refused += 1;
        }
    }
    // non-vacuity: the fixture set is the reference's
    assert_eq!((ok, refused), (2, 17));
}

/// DENY: a mount one byte over the catalog's 4095-byte bound is refused; the bound itself is accepted.
#[test]
fn q192_pool_mount_bound_is_the_catalogs() {
    let mut body = PoolRecord::of(&row());
    body.mount = format!("/{}", "a".repeat(4094));
    assert!(body.check().is_ok(), "4095 bytes");
    body.mount = format!("/{}", "a".repeat(4095));
    assert!(body.check().is_err(), "4096 bytes");
}

#[test]
fn q192_pool_key_round_trips_and_refuses_another_family_or_a_zero_id() {
    let k = pool_key(&row().pool).unwrap();
    let mut want = vec![0x01, 0x10, FAMILY_POOL];
    want.extend([0x50; 16]);
    assert_eq!(k, want, "01 10 08 pool_id");
    assert_eq!(decode_pool_key(&k).unwrap(), row().pool);
    assert!(k.starts_with(&pool_prefix()));
    let mut zero = want.clone();
    zero[3..19].fill(0);
    assert!(decode_pool_key(&zero).is_err());
    let mut long = want.clone();
    long.push(0);
    assert!(decode_pool_key(&long).is_err());
    // the Node 0x07 family has the same tuple shape: never read as a pool
    let mut node = want.clone();
    node[2] = 0x07;
    assert!(decode_pool_key(&node).is_err());
}

#[test]
fn q192_pool_stored_value_round_trips_and_refuses_another_key_or_header() {
    let (k, v) = encode_pool_record(&row()).unwrap();
    assert_eq!(k, pool_key(&row().pool).unwrap());
    assert_eq!(decode_pool_record(&k, &v).unwrap(), row());
    // DENY: the same value read under another pool's key (the body names its own pool)
    let other = pool_key(&PoolId::from_bytes([0x51; 16]).unwrap()).unwrap();
    assert!(decode_pool_record(&other, &v).is_err());
    // DENY: another schema id, or a revision other than 1, under the family
    let (kh, _) = read_header(&k).unwrap();
    let h = ValueHeader {
        domain: DomainClass::Infrastructure,
        family: FAMILY_POOL,
        protection: ValueProtection::None,
        schema_id: POOL_RECORD_SCHEMA_ID,
        schema_version: POOL_RECORD_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: 2,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let body = encode_body(&PoolRecord::of(&row())).unwrap();
    let revised = encode_value(&kh, &h, &body).unwrap();
    assert!(decode_pool_record(&k, &revised).is_err());
    let mut h_other = h.clone();
    h_other.record_revision = 1;
    h_other.schema_id = 0x0343;
    let other_schema = encode_value(&kh, &h_other, &body).unwrap();
    assert!(decode_pool_record(&k, &other_schema).is_err());
    // DENY: the writer refuses a row that breaks a rule
    let mut unknown = row();
    unknown.attachment = AttachmentClass::Unknown;
    assert!(encode_pool_record(&unknown).is_err());
    let mut zero_gen = row();
    zero_gen.pool_generation = 0;
    assert!(encode_pool_record(&zero_gen).is_err());
    let mut relative = row();
    relative.mount = PathBuf::from("pools/p1");
    assert!(encode_pool_record(&relative).is_err());
}

#[test]
fn q192_pool_differing_fields_names_fields_only() {
    assert!(differing_fields(&row(), &row()).is_empty());
    let mut b = row();
    b.mount = PathBuf::from("/var/lib/other");
    b.pool_generation = 2;
    assert_eq!(
        differing_fields(&row(), &b),
        vec!["mount", "pool_generation"]
    );
    b = row();
    b.node = NodeId::from_bytes([0x09; 16]).unwrap();
    b.fs_uuid = [0x66; 16];
    b.attachment = AttachmentClass::HostExported;
    assert_eq!(
        differing_fields(&row(), &b),
        vec!["node_id", "fs_uuid", "attachment"]
    );
}
