//! WP-M0-11 task 8 (MASTER_PLAN §9.2.16): SEAM-03 key and value-header sizes, measured from the codec, as input to
//! SEAM-02 OD-DM-01 (entity-ID width; recommended (a) 128-bit random, "MD may later map to a compact internal prefix
//! only if M0 key-size measurements require it").
//!
//! For every registered family a real key is built with `KeyBuf`, accepted by `validate_key` (oracle 1), and measured.
//! Its 16-byte IDs are counted from the encoded bytes by marker, not taken from the registry (oracle 2). The report
//! `tests/benchmarks/m0/md-key-sizes.md` is generated here: `NVSTX_WRITE_MD_KEY_SIZES=1 cargo test -p nv-stx-metadata
//! --test md_key_sizes` writes it, and otherwise the committed file must match. Measurement, not a decision: OD-DM-01
//! belongs to SEAM-02 and the M0 freeze. TiKV's per-key storage overhead and the value bodies (no proto body exists
//! yet) are not measured here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_metadata::families::{
    Comp, Domain, Family, READ_LEASED, Shape, all, lookup, validate_key,
};
use nv_stx_metadata::key::{AdminScope, KeyBuf, MAX_KEY_LEN, TypedValue};
use std::fmt::Write as _;
use std::path::PathBuf;

/// ID marker bytes lie in 0xE0..: no registered family tag (highest 0xC2), no fixed value the builder writes (0x02,
/// 0x07, 'k', 0xD1) and no escape byte, so a marker run can never merge with a neighbouring byte. The first version of
/// this test used 0x22 for the namespace and double-counted RecordDirectory, whose tag is 0x22: the ID oracle caught it.
const TENANT: u8 = 0xE0;
const NAMESPACE: u8 = 0xE1;
/// Tuple IDs get distinct markers 0xE2, 0xE3, ... so every ID shows up exactly once as a 16-byte run.
const FIRST_ID_MARKER: u8 = 0xE2;
/// SEAM-02 / value.rs `FIXED_LEN`: the fixed MD value header (magic .. ext length), with no capabilities and no ext.
const VALUE_HEADER: usize = 54;
/// IDs inside the value header: `owner_tenant`, `owner_namespace`.
const VALUE_HEADER_IDS: usize = 2;
/// S3 object key limit (SEAM-07): 1024 bytes.
const S3_KEY_MAX: usize = 1024;
/// AccountMapping issuer/subject bound (SEAM-03 §3.4.6; `validate_key`).
const ACCOUNT_ESC_MAX: usize = 512;
const OBJECT_KEY_LENGTHS: [usize; 4] = [16, 64, 256, 1024];

/// Fields carrying an S3 object key or a key fragment.
fn object_key_like(field: &str) -> bool {
    matches!(field, "key" | "parent" | "child_segment" | "prefix")
}

/// Representative unescaped length of an esc field (object-key-like fields take the measured length `l`).
fn esc_len(field: &str, l: usize) -> usize {
    match field {
        f if object_key_like(f) => l,
        "bucket_name" => 16,
        "access_key_id" => 20,
        "idem_key" => 32,
        "issuer" | "subject" => 64,
        _ => 16,
    }
}

/// Worst-case unescaped length where a seam gives a bound; `None` keeps the representative length. Object-key-like
/// fields in one key are fragments of one S3 key (ChildPrefixIndex `parent` + `child_segment`), so they share the
/// 1024-byte budget instead of taking it each.
fn esc_worst(field: &str, object_key_fields: usize) -> Option<usize> {
    match field {
        f if object_key_like(f) => Some(S3_KEY_MAX / object_key_fields.max(1)),
        "issuer" | "subject" => Some(ACCOUNT_ESC_MAX),
        _ => None,
    }
}

/// The family whose key a row of `f` carries: for a ReadLease row, the leased family with the longest worst-case key
/// (its lease row is that key with `0x1A` inserted before the family byte); otherwise `f` itself.
fn subject(f: &'static Family) -> &'static Family {
    if f.shape != Shape::ReadLease {
        return f;
    }
    READ_LEASED
        .iter()
        .map(|t| lookup(Domain::Namespace, *t).unwrap())
        .max_by_key(|g| (build(g, 0, 0x00, true).len(), std::cmp::Reverse(g.tag)))
        .unwrap()
}

/// Builds one valid key of `f`. `fill` is the byte esc content is made of ('k' typical, 0x00 the escaping worst case);
/// `worst` uses the bounded maximum length where one exists.
fn build(f: &'static Family, l: usize, fill: u8, worst: bool) -> Vec<u8> {
    if f.shape == Shape::ReadLease {
        let inner = build(subject(f), l, fill, worst);
        let mut k = inner[..34].to_vec();
        k.push(f.tag);
        k.extend_from_slice(&inner[34..]);
        return k;
    }
    let t = [TENANT; 16];
    let n = [NAMESPACE; 16];
    let mut k = match f.domain {
        Domain::Namespace => KeyBuf::namespace(&t, &n, f.tag).unwrap(),
        Domain::Infrastructure => KeyBuf::infrastructure(f.tag),
        Domain::Administrative => KeyBuf::administrative(AdminScope::Tenant(t), f.tag).unwrap(),
        Domain::Deployment => KeyBuf::deployment(f.tag),
    };
    let object_key_fields = f
        .tuple
        .iter()
        .filter(|(name, c)| *c == Comp::Esc && object_key_like(name))
        .count();
    let mut marker = FIRST_ID_MARKER;
    for (name, c) in f.tuple {
        match c {
            Comp::Id => {
                k.id(&[marker; 16]).unwrap();
                marker += 1;
            }
            // 0x02 satisfies every shape rule: a bucket-scope stripe, a non-system quota scope, a Group subject, a
            // backup kind without suffix, a full budget grant
            // ObjectGroup's logical family byte: WriterLock 0x12, a grouped family with no further tuple (D37 K-6)
            Comp::U8 if f.shape == Shape::ObjectGroup => {
                k.u8(0x12);
            }
            Comp::U8 => {
                k.u8(0x02);
            }
            Comp::U16 => {
                k.u16(7);
            }
            Comp::U32 => {
                k.u32(7);
            }
            Comp::U64 => {
                k.u64(7);
            }
            Comp::InvU64 => {
                k.inv_u64(7);
            }
            Comp::Esc => {
                let len = if worst {
                    esc_worst(name, object_key_fields).unwrap_or_else(|| esc_len(name, l))
                } else {
                    esc_len(name, l)
                };
                k.esc(&vec![fill; len]);
            }
            Comp::Digest => {
                k.digest_sha256(&[0xD1; 32]);
            }
            Comp::Typed => {
                k.typed(TypedValue::U64(7)).unwrap();
            }
        }
    }
    k.finish().unwrap()
}

/// 16-byte IDs counted in the encoded bytes (the scope IDs and every tuple marker), independently of the registry.
fn measured_ids(key: &[u8]) -> usize {
    let mut markers = vec![TENANT, NAMESPACE];
    markers.extend((0..16).map(|i| FIRST_ID_MARKER + i));
    markers
        .iter()
        .map(|m| key.windows(16).filter(|w| w.iter().all(|b| b == m)).count())
        .sum()
}

/// What the registry says the ID count is: header IDs plus the tuple's Id components.
fn registry_ids(f: &'static Family) -> usize {
    let f = subject(f);
    let header = match f.domain {
        Domain::Namespace => 2,
        Domain::Administrative => 1, // tenant-scope form
        Domain::Infrastructure | Domain::Deployment => 0,
    };
    header + f.tuple.iter().filter(|(_, c)| *c == Comp::Id).count()
}

struct Row {
    f: &'static Family,
    ids: usize,
    esc: usize,
    fixed: usize,
    typical64: usize,
    worst: usize,
}

fn measure() -> Vec<Row> {
    all()
        .iter()
        .map(|f| {
            let typical = build(f, 64, b'k', false);
            let (h, fam) = validate_key(&typical)
                .unwrap_or_else(|e| panic!("{} {:#04x}: {e:?}", f.name, f.tag));
            assert_eq!(
                (fam.domain, fam.tag),
                (f.domain, f.tag),
                "{}: parsed as another family",
                f.name
            );
            let _ = h;
            let ids = measured_ids(&typical);
            assert_eq!(
                ids,
                registry_ids(f),
                "{}: IDs in the bytes differ from the registry",
                f.name
            );
            let empty = build(f, 0, b'k', false);
            validate_key(&empty).unwrap();
            let worst = build(f, 0, 0x00, true);
            validate_key(&worst).unwrap();
            Row {
                f,
                ids,
                esc: subject(f)
                    .tuple
                    .iter()
                    .filter(|(_, c)| *c == Comp::Esc)
                    .count(),
                fixed: empty.len(),
                typical64: typical.len(),
                worst: worst.len(),
            }
        })
        .collect()
}

/// The SEAM-03 §3.9 simple-PUT write set: (family tag, key count, writes a value).
const PUT_SET: &[(u8, usize, bool, &str)] = &[
    (0x10, 1, true, "ObjectHead"),
    (0x11, 1, true, "ObjectVersion"),
    (0x19, 1, true, "ObjectVersionOrder"),
    (0x16, 1, true, "PublicationMarker"),
    (0x50, 2, true, "IndexEntry put"),
    (0x50, 2, false, "IndexEntry delete (old generation)"),
    (0x70, 3, true, "OutboxEvent (1 to 3; maximum)"),
    (0x71, 1, true, "OutboxPartitionHead"),
    (0x60, 1, true, "QuotaReservation"),
    (0x61, 1, true, "UsageCounterShard"),
    (0x81, 1, true, "ProcessingState version release row"),
    (
        0x05,
        2,
        true,
        "PolicyStripe guards (namespace, bucket; same length)",
    ),
    (0x08, 1, true, "S3Credential guard"),
    (0x0F, 1, true, "NamespaceFence epoch guard"),
];

fn report(rows: &[Row]) -> String {
    let mut s = String::new();
    s.push_str("# WP-M0-11 task 8: SEAM-03 key and value-header sizes (input to OD-DM-01)\n\n");
    s.push_str(
        "Generated by `crates/nv-stx-metadata/tests/md_key_sizes.rs` (`NVSTX_WRITE_MD_KEY_SIZES=1 cargo test -p \
         nv-stx-metadata --test md_key_sizes`); never edit by hand. **Measurement input only**: OD-DM-01 (entity-ID \
         width) belongs to SEAM-02 and is decided at the M0 freeze. Its recommended default (a), 128-bit random IDs, \
         holds unless these measurements require a compact internal prefix.\n\n",
    );
    s.push_str(
        "Method: every key is built by the SEAM-03 codec (`KeyBuf`) and accepted by `validate_key`. 16-byte IDs are \
         counted in the bytes by marker and checked against the registry. Esc fields at representative lengths: \
         object-key-like fields (`key`, `parent`, `child_segment`, `prefix`) as stated, `bucket_name` 16, \
         `access_key_id` 20, `idem_key` 32, `issuer`/`subject` 64, others 16. The worst case uses the bounds a seam \
         gives (S3 object key 1024 B, AccountMapping issuer/subject 512 B) made entirely of `0x00`, which the escape \
         doubles; other esc fields stay representative. Object-key fragments in one key (ChildPrefixIndex `parent` + \
         `child_segment`) share the 1024-B budget; counting each at 1024 B of `0x00` would put that key above the \
         4096-B bound, which no real key can reach. The 8-byte-ID column is the same key with every 16-byte ID \
         replaced by 8 bytes: a what-if, not a codec. **Not measured:** TiKV's per-key storage overhead (MVCC \
         versions, RocksDB encoding) and value bodies (no proto body exists yet). Those are the open half, for the \
         card runs (tasks 2 and 4) and the record schemas.\n\n",
    );
    // simple-PUT write set
    s.push_str("## Simple-PUT write set (SEAM-03 §3.9, upper bound: 19 keys)\n\n");
    s.push_str("| Object key B | Keys | Key bytes, 16-B IDs | Key bytes, 8-B IDs | Saving | Value headers (17 written), 16-B IDs | Value headers, 8-B IDs | Total saving |\n|---|---|---|---|---|---|---|---|\n");
    let mut put_lines = Vec::new();
    for l in OBJECT_KEY_LENGTHS {
        let (mut keys, mut bytes, mut ids, mut values) = (0, 0, 0, 0);
        for (tag, count, value, _) in PUT_SET {
            let f = lookup(Domain::Namespace, *tag).unwrap();
            let k = build(f, l, b'k', false);
            keys += count;
            bytes += count * k.len();
            ids += count * measured_ids(&k);
            if *value {
                values += count;
            }
        }
        let bytes8 = bytes - 8 * ids;
        let vh = values * VALUE_HEADER;
        let vh8 = vh - values * VALUE_HEADER_IDS * 8;
        let total = bytes + vh;
        let total8 = bytes8 + vh8;
        put_lines.push((l, keys, bytes, bytes8, vh, vh8));
        let _ = writeln!(
            s,
            "| {l} | {keys} | {bytes} | {bytes8} | {} B ({:.1} %) | {vh} | {vh8} | {} B of {total} ({:.1} %) |",
            bytes - bytes8,
            100.0 * (bytes - bytes8) as f64 / bytes as f64,
            total - total8,
            100.0 * (total - total8) as f64 / total as f64,
        );
    }
    s.push_str(
        "\nThe write set's members: ObjectHead, ObjectVersion, ObjectVersionOrder, PublicationMarker, 2 IndexEntry \
         puts and 2 deletes, 3 OutboxEvent (the maximum), OutboxPartitionHead, QuotaReservation, UsageCounterShard, \
         the ProcessingState release row, 2 PolicyStripe guards, the S3Credential guard and the NamespaceFence epoch \
         guard. The SEAM-03 §3.8 transaction bounds are 256 mutations and 1 MiB written. Values are counted as headers \
         only (54 B, 2 IDs each).\n\n",
    );
    // findings
    let max = rows.iter().max_by_key(|r| r.worst).unwrap();
    let max_typ = rows.iter().max_by_key(|r| r.typical64).unwrap();
    let (_, _, b1024, b1024_8, vh, vh8) = put_lines[3];
    s.push_str("## Findings (input to OD-DM-01, no decision)\n\n");
    let _ = writeln!(
        s,
        "- Key bound: the largest worst-case key is `{}` (`{:#04x}`) at {} B, against the {MAX_KEY_LEN}-B key limit \
         ({:.0} % of it). With object keys at 64 B the largest key is `{}` at {} B. No family comes near the bound with \
         16-byte IDs, so the key limit does not require a compact ID.",
        max.f.name,
        max.f.tag,
        max.worst,
        100.0 * max.worst as f64 / MAX_KEY_LEN as f64,
        max_typ.f.name,
        max_typ.typical64
    );
    let _ = writeln!(
        s,
        "- Transaction bound: the simple-PUT write set at a 1024-B object key is {} key bytes plus {} value-header \
         bytes, far inside the 1 MiB write bound. 8-byte IDs would save {} B of that per PUT.",
        b1024,
        vh,
        (b1024 - b1024_8) + (vh - vh8)
    );
    let ids_total: usize = rows.iter().map(|r| r.ids).sum();
    let _ = writeln!(
        s,
        "- IDs dominate the fixed part of most keys: the {} families carry {ids_total} 16-byte IDs in their keys \
         (scope IDs included). The per-PUT saving of 8-byte IDs is in the table above; whether it matters depends on \
         TiKV's per-key overhead and the value bodies, which this codec-level measurement does not include.",
        rows.len()
    );
    // per-family table
    s.push_str("\n## Every family (16-byte IDs; Administrative keys measured in the tenant-scope form)\n\n");
    s.push_str("| Domain | Tag | Family | IDs | Esc fields | Bytes, esc empty | Bytes, object key 64 B | Worst case | 8-B-ID saving |\n|---|---|---|---|---|---|---|---|---|\n");
    for r in rows {
        let _ = writeln!(
            s,
            "| {} | `{:#04x}` | {} | {} | {} | {} | {} | {} | {} |",
            r.f.domain.name(),
            r.f.tag,
            r.f.name,
            r.ids,
            r.esc,
            r.fixed,
            r.typical64,
            r.worst,
            8 * r.ids
        );
    }
    s
}

fn report_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/benchmarks/m0/md-key-sizes.md")
}

#[test]
fn every_family_builds_validates_and_counts_its_ids() {
    let rows = measure();
    assert_eq!(
        rows.len(),
        147,
        "registry size (SEAM-03 v0.16, + D37 K-6 ObjectGroup, ReadLease 0x1A, D37 K2 RecordOwner 0x2B, \
         WP-D2-04 JobIdempotencyIndex 0x86, q90 NodeWindow 0x1B, P9 9b-1 administrative ClusterBootstrap 0x2B, \
         S6.23 C1 infrastructure MemberLease 0x21, S6.23 M2 infrastructure ClusterMembership 0x22, \
         S6.23 infrastructure NodeMdCapabilities 0x23, S6.23 (b2) UnstampedDeleteMark 0x1C, DeleteMarkFloor 0x24, \
         S4.2-C administrative SystemFirstGrant 0x2C, S4.19 UsageDelta 0x64, S4.2-D administrative SystemRoot 0x2D)"
    );
    for r in &rows {
        assert!(
            r.worst <= MAX_KEY_LEN,
            "{}: worst case {} B",
            r.f.name,
            r.worst
        );
        assert!(r.fixed <= r.typical64 && r.typical64 <= r.worst.max(r.typical64));
    }
}

#[test]
fn simple_put_write_set_is_nineteen_keys_of_registered_families() {
    let n: usize = PUT_SET.iter().map(|(_, c, _, _)| c).sum();
    assert_eq!(n, 19, "SEAM-03 §3.9: at most about 19 keys");
    for (tag, _, _, what) in PUT_SET {
        assert!(lookup(Domain::Namespace, *tag).is_some(), "{what}");
    }
}

/// S5.8 slice 3: the SystemFirstGrant `0x2C` second key shape, the bare key plus one 16-byte role_id. The bare System
/// key is 4 bytes and the suffixed one 20 (the tenant-scope form of the report, 20 and 36); both validate, and they
/// never alias (different lengths).
#[test]
fn the_system_first_grant_role_suffixed_key_is_the_bare_key_plus_one_id() {
    let infra = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x03];
    let bare = KeyBuf::administrative(AdminScope::System, 0x2C)
        .unwrap()
        .finish()
        .unwrap();
    let mut k = KeyBuf::administrative(AdminScope::System, 0x2C).unwrap();
    k.id(&infra).unwrap();
    let suffixed = k.finish().unwrap();
    assert_eq!((bare.len(), suffixed.len()), (4, 20));
    assert_eq!(&suffixed[..4], bare.as_slice());
    assert_eq!(&suffixed[4..], infra.as_slice());
    assert_eq!(validate_key(&bare).unwrap().1.name, "SystemFirstGrant");
    assert_eq!(validate_key(&suffixed).unwrap().1.name, "SystemFirstGrant");
    // the tenant-scope form the report measures: bare 20 (its row), suffixed 36
    let t = [TENANT; 16];
    let mut k = KeyBuf::administrative(AdminScope::Tenant(t), 0x2C).unwrap();
    k.id(&infra).unwrap();
    assert_eq!(k.finish().unwrap().len(), 36);
}

#[test]
fn committed_report_matches_the_measurement() {
    let got = report(&measure());
    let p = report_path();
    if std::env::var_os("NVSTX_WRITE_MD_KEY_SIZES").is_some() {
        std::fs::write(&p, &got).unwrap();
    }
    let committed = std::fs::read_to_string(&p).unwrap_or_default();
    assert!(
        committed == got,
        "tests/benchmarks/m0/md-key-sizes.md differs from the measurement; regenerate with \
         NVSTX_WRITE_MD_KEY_SIZES=1 cargo test -p nv-stx-metadata --test md_key_sizes"
    );
}
