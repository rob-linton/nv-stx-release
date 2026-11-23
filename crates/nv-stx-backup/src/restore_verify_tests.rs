//! S4.18 T4-3b: the Staged → Verified fold (CT-BAK-28 unit half: a staged snapshot that breaks a rule is refused with
//! its registered code; CT-BAK-46: the §3.7.4 table holds at verification too; CT-BAK-12: a foreign owner).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

const T: [u8; 16] = [0x11; 16];
const N: [u8; 16] = [0x22; 16];
const B1: [u8; 16] = [0xB1; 16];
const B2: [u8; 16] = [0xB2; 16];
const G1: [u8; 16] = [0x01; 16];
const G2: [u8; 16] = [0x02; 16];
const G3: [u8; 16] = [0x03; 16];

/// The §3.5 fixed bytes of an MD value of `family` owned by (`tenant`, `namespace`), explicit none, and a body.
fn value_of(family: u8, tenant: [u8; 16], namespace: [u8; 16]) -> Vec<u8> {
    let mut v = b"MD\x01".to_vec();
    v.extend_from_slice(&[0x30, family, 0x01, 0x03, 0x01, 0, 1, 0, 0]);
    v.extend_from_slice(&tenant);
    v.extend_from_slice(&namespace);
    v.extend_from_slice(&[0; 8]);
    v.extend_from_slice(b"body");
    v
}

fn own(family: u8) -> Vec<u8> {
    value_of(family, T, N)
}

/// One staged row: family, tuple, value and fact.
type R = (u8, Vec<u8>, Vec<u8>, Fact<'static>);

fn tuple(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn bucket(b: [u8; 16]) -> R {
    (0x03, b.to_vec(), own(0x03), Fact::Bucket { bucket: b })
}

fn name(n: &[u8], b: [u8; 16]) -> R {
    (0x02, n.to_vec(), own(0x02), Fact::BucketName { bucket: b })
}

fn head(b: [u8; 16], key: &'static [u8], current: Option<([u8; 16], EntryKind)>, last: u64) -> R {
    (
        0x10,
        tuple(&[&b, key]),
        own(0x10),
        Fact::Head {
            bucket: b,
            key,
            current,
            last_version_seq: last,
        },
    )
}

fn version(b: [u8; 16], key: &'static [u8], g: [u8; 16], kind: EntryKind, seq: u64, len: u64) -> R {
    (
        0x11,
        tuple(&[&b, key, &g]),
        own(0x11),
        Fact::Version {
            bucket: b,
            key,
            generation: g,
            body_generation: g,
            kind,
            version_seq: seq,
            logical_length: len,
            inline: kind == EntryKind::Object,
        },
    )
}

fn order(b: [u8; 16], key: &'static [u8], seq: u8, g: [u8; 16], kind: EntryKind) -> R {
    (
        0x19,
        tuple(&[&b, key, &[seq]]),
        own(0x19),
        Fact::Order {
            bucket: b,
            key,
            generation: g,
            kind,
        },
    )
}

fn child(family: u8, b: [u8; 16], key: &'static [u8], g: [u8; 16]) -> R {
    (
        family,
        tuple(&[&b, key, &g]),
        own(family),
        Fact::Child {
            bucket: b,
            key,
            generation: g,
        },
    )
}

/// A clean namespace: two buckets (B2 empty), key "k" with two Object versions and a delete marker, its tags, its
/// order rows and its head, and a backup policy row.
fn clean() -> Vec<R> {
    vec![
        name(b"one", B1),
        name(b"two", B2),
        bucket(B1),
        bucket(B2),
        head(B1, b"k", Some((G3, EntryKind::DeleteMarker)), 3),
        version(B1, b"k", G1, EntryKind::Object, 1, 100),
        version(B1, b"k", G2, EntryKind::Object, 2, 23),
        version(B1, b"k", G3, EntryKind::DeleteMarker, 3, 0),
        child(0x15, B1, b"k", G1),
        order(B1, b"k", 1, G3, EntryKind::DeleteMarker),
        order(B1, b"k", 2, G2, EntryKind::Object),
        (0xB0, vec![0x01, 9], own(0xB0), Fact::Plain),
    ]
}

fn run(rows: &[R]) -> Result<Verified, StageCode> {
    run_counted(rows, u64::try_from(rows.len()).unwrap())
}

fn run_counted(rows: &[R], expected: u64) -> Result<Verified, StageCode> {
    let mut f = VerifyFold::new(
        TenantId::from_bytes(T).unwrap(),
        NamespaceId::from_bytes(N).unwrap(),
        expected,
    )?;
    for (family, t, v, fact) in rows {
        f.push_row(*family, t, v, || Ok(*fact))?;
    }
    f.finish()
}

#[test]
fn ct_bak_28_t43b_allow_clean_stage_verifies_and_folds_levels() {
    let v = run(&clean()).unwrap();
    assert_eq!(v.rows, 12);
    assert_eq!(
        v.levels,
        vec![
            RestoredLevel {
                bucket_id: B1,
                logical_total_bytes: 123,
                versions: 3,
            },
            RestoredLevel {
                bucket_id: B2,
                logical_total_bytes: 0,
                versions: 0,
            },
        ]
    );
    assert_eq!((v.versions(), v.logical_total_bytes()), (3, 123));
}

#[test]
fn ct_bak_28_t43b_allow_a_version_without_a_head() {
    // ruling Q-F: a Retiring 0x11 can outlive its head
    let rows = vec![
        bucket(B1),
        version(B1, b"gone", G1, EntryKind::Object, 7, 5),
    ];
    assert_eq!(run(&rows).unwrap().logical_total_bytes(), 5);
}

#[test]
fn ct_bak_12_t43b_deny_foreign_owner_scope_mismatch() {
    for v in [value_of(0x03, [0x99; 16], N), value_of(0x03, T, [0x98; 16])] {
        let rows = vec![(0x03, B1.to_vec(), v, Fact::Bucket { bucket: B1 })];
        assert_eq!(run(&rows), Err(StageCode::ScopeMismatch));
    }
}

#[test]
fn ct_bak_46_t43b_deny_excluded_or_held_family() {
    // 0x0B Idempotency excluded, 0x08 S3Credential and 0x45 held, 0xB0 kind 0x06 not carried
    for (family, t) in [
        (0x0B, &b"k"[..]),
        (0x08, b"k"),
        (0x45, b"k"),
        (0xB0, &[0x06][..]),
    ] {
        let rows = vec![(family, t.to_vec(), own(family), Fact::Plain)];
        assert_eq!(
            run(&rows),
            Err(StageCode::SchemaUnsupported),
            "family {family:#04x}"
        );
    }
    // (S4.18 T4-3f) a grouped family §3.7.4 excludes: 0x16 PublicationMarker under an ObjectGroup 0xE7 key
    let marker = group(B1, 0x16, |k| {
        k.id(&[0xC1; 16]).unwrap();
    });
    let rows = vec![
        bucket(B1),
        (0xE7, marker, own(0x16), Fact::Grouped { bucket: B1 }),
    ];
    assert_eq!(run(&rows), Err(StageCode::SchemaUnsupported));
}

/// The tuple after the family byte of an ObjectGroup `0xE7` key of object `k` in bucket `b` of (T, N), grouping
/// `family`, its tail written by `tail` (SEAM-03's own key builder, as main writes it).
fn group(b: [u8; 16], family: u8, tail: impl FnOnce(&mut nv_stx_metadata::key::KeyBuf)) -> Vec<u8> {
    let mut k = nv_stx_metadata::key::KeyBuf::object_group(&T, &N, &b, b"k", family).unwrap();
    tail(&mut k);
    // format, domain, tenant, namespace, 0xE7
    k.finish().unwrap()[35..].to_vec()
}

fn g_version(b: [u8; 16], g: [u8; 16], kind: EntryKind, seq: u64, len: u64) -> R {
    let (_, _, v, fact) = version(b, b"k", g, kind, seq, len);
    let t = group(b, 0x11, |k| {
        k.id(&g).unwrap();
    });
    (0xE7, t, v, fact)
}

fn g_order(b: [u8; 16], seq: u64, g: [u8; 16], kind: EntryKind) -> R {
    let (_, _, v, fact) = order(b, b"k", 0, g, kind);
    let t = group(b, 0x19, |k| {
        k.inv_u64(seq);
    });
    (0xE7, t, v, fact)
}

fn g_lock(b: [u8; 16]) -> R {
    (
        0xE7,
        group(b, 0x12, |_| {}),
        own(0x12),
        Fact::Grouped { bucket: b },
    )
}

fn g_release(b: [u8; 16], g: [u8; 16]) -> R {
    let t = group(b, 0x81, |k| {
        k.id_or_zero(None).unwrap().u64(0).id(&g).unwrap();
    });
    (
        0xE7,
        t,
        own(0x81),
        Fact::Release {
            bucket: b,
            key: b"k",
            generation: g,
        },
    )
}

/// The clean namespace of [`clean`] in main's layout (D37 K1): versions, order rows, the writer lock and a release row
/// under the object's ObjectGroup `0xE7` key, buckets, the head and the tag row top-level; in `0x31` key order.
fn clean_grouped() -> Vec<R> {
    let mut rows = vec![
        name(b"one", B1),
        name(b"two", B2),
        bucket(B1),
        bucket(B2),
        head(B1, b"k", Some((G3, EntryKind::DeleteMarker)), 3),
        child(0x15, B1, b"k", G1),
        (0xB0, vec![0x01, 9], own(0xB0), Fact::Plain),
        g_version(B1, G1, EntryKind::Object, 1, 100),
        g_version(B1, G2, EntryKind::Object, 2, 23),
        g_version(B1, G3, EntryKind::DeleteMarker, 3, 0),
        g_lock(B1),
        g_order(B1, 3, G3, EntryKind::DeleteMarker),
        g_order(B1, 2, G2, EntryKind::Object),
        g_release(B1, G1),
    ];
    rows.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    rows
}

/// CT-BAK-28 ALLOW (S4.18 T4-3f): the clean namespace in main's grouped layout verifies to the same levels as the
/// top-level fixture, with the tag row sorted BEFORE the grouped version it names.
#[test]
fn ct_bak_28_t43f_allow_group_layout_verifies_and_folds_levels() {
    let rows = clean_grouped();
    let tag = rows.iter().position(|r| r.0 == 0x15).unwrap();
    let first_group = rows.iter().position(|r| r.0 == 0xE7).unwrap();
    assert!(tag < first_group, "the child row sorts before the versions");
    let v = run(&rows).unwrap();
    assert_eq!(v.levels, run(&clean()).unwrap().levels);
    assert_eq!(v.rows, 14);
    assert_eq!(
        v.levels,
        vec![
            RestoredLevel {
                bucket_id: B1,
                logical_total_bytes: 123,
                versions: 3,
            },
            RestoredLevel {
                bucket_id: B2,
                logical_total_bytes: 0,
                versions: 0,
            },
        ]
    );
}

/// CT-BAK-28 DENY (S4.18 T4-3f): in the grouped layout, a grouped order or release row, or a top-level child row, of
/// a version not staged; a grouped version above its head's last sequence; a grouped row in a bucket not staged; a
/// malformed group tuple; a grouped value naming `0xE7`: each `BAK_REPOSITORY_INTEGRITY`. Grouped data records
/// (`0x20`, `0x22`) stay `BAK_SCHEMA_UNSUPPORTED`; a grouped value of another owner is `BAK_SCOPE_MISMATCH`.
#[test]
fn ct_bak_28_t43f_deny_grouped_rows() {
    let base = || {
        vec![
            bucket(B1),
            head(B1, b"k", Some((G1, EntryKind::Object)), 1),
            g_version(B1, G1, EntryKind::Object, 1, 1),
        ]
    };
    let sorted = |mut rows: Vec<R>| {
        rows.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        rows
    };
    assert!(run(&sorted(base())).is_ok());
    let integrity: Vec<(&str, Vec<R>)> = vec![
        (
            "order of an absent version",
            vec![g_order(B1, 2, G2, EntryKind::Object)],
        ),
        (
            "order of another kind",
            vec![g_order(B1, 1, G1, EntryKind::DeleteMarker)],
        ),
        ("release of an absent version", vec![g_release(B1, G2)]),
        (
            "child of an absent version",
            vec![child(0x14, B1, b"k", G2)],
        ),
        (
            "version above the head",
            vec![g_version(B1, G2, EntryKind::Object, 2, 1)],
        ),
        ("grouped row of an unstaged bucket", vec![g_lock(B2)]),
        (
            "malformed group tuple",
            vec![(0xE7, b"k".to_vec(), own(0x11), Fact::Grouped { bucket: B1 })],
        ),
        (
            "grouped value naming 0xE7",
            vec![(
                0xE7,
                group(B1, 0x12, |_| {}),
                own(0xE7),
                Fact::Grouped { bucket: B1 },
            )],
        ),
        (
            "grouped fact of another shape",
            vec![(0xE7, group(B1, 0x12, |_| {}), own(0x12), Fact::Plain)],
        ),
    ];
    for (what, extra) in integrity {
        let mut rows = base();
        rows.extend(extra);
        assert_eq!(run(&sorted(rows)), Err(StageCode::Integrity), "{what}");
    }
    for family in [0x20, 0x22] {
        let mut rows = base();
        rows.push((
            0xE7,
            group(B1, family, |k| {
                k.id(&[7; 16]).unwrap();
                if family == 0x20 {
                    k.u32(0);
                }
            }),
            own(family),
            Fact::Grouped { bucket: B1 },
        ));
        assert_eq!(
            run(&sorted(rows)),
            Err(StageCode::SchemaUnsupported),
            "{family:#04x}"
        );
    }
    let mut rows = base();
    rows.push((
        0xE7,
        group(B1, 0x12, |_| {}),
        value_of(0x12, [0x99; 16], N),
        Fact::Grouped { bucket: B1 },
    ));
    assert_eq!(run(&sorted(rows)), Err(StageCode::ScopeMismatch));
}

#[test]
fn ct_bak_28_t43b_deny_acl_0x40_0x41_q10() {
    for family in [0x40, 0x41] {
        let rows = vec![(family, b"a".to_vec(), own(family), Fact::Plain)];
        assert_eq!(run(&rows), Err(StageCode::SchemaUnsupported));
    }
}

/// A parse that passes every ACL row (CP-019's real CP-018 parse is tested in CP-019's own tests).
#[derive(Debug)]
struct PassAcl;

impl AclParse for PassAcl {
    fn check(
        &self,
        _: u8,
        _: &[u8],
        _: &[u8],
        _: &TenantId,
        _: &NamespaceId,
    ) -> Result<(), StageCode> {
        Ok(())
    }
}

const D1: [u8; 16] = [0xD1; 16];
const D2: [u8; 16] = [0xD2; 16];

fn folder(b: [u8; 16], prefix: &[u8], d: [u8; 16], g: u64) -> R {
    (
        0x40,
        tuple(&[&b, prefix]),
        own(0x40),
        Fact::Folder {
            bucket: b,
            descriptor_id: d,
            descriptor_generation: g,
        },
    )
}

fn descriptor(d: [u8; 16], g: u64) -> R {
    (
        0x41,
        d.to_vec(),
        own(0x41),
        Fact::Descriptor {
            descriptor_id: d,
            generation: g,
        },
    )
}

fn run_acl(mut rows: Vec<R>) -> Result<Verified, StageCode> {
    rows.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let mut f = VerifyFold::with_acl(
        TenantId::from_bytes(T).unwrap(),
        NamespaceId::from_bytes(N).unwrap(),
        u64::try_from(rows.len()).unwrap(),
        &PassAcl,
    )?;
    for (family, t, v, fact) in &rows {
        f.push_row(*family, t, v, || Ok(*fact))?;
    }
    f.finish()
}

/// S4.18 T4-3f ALLOW: with a parse that passes them, folder `0x40` and descriptor `0x41` rows verify when every folder
/// names a staged descriptor at its generation on a staged bucket; the levels are the clean fixture's.
#[test]
fn ct_bak_28_t43f_allow_acl_pairs_verify() {
    let mut rows = clean();
    rows.extend([
        folder(B1, b"a/", D1, 2),
        descriptor(D1, 2),
        folder(B2, b"x", D2, 1),
        descriptor(D2, 1),
    ]);
    let v = run_acl(rows).unwrap();
    assert_eq!(v.rows, 16);
    assert_eq!(v.levels, run(&clean()).unwrap().levels);
}

/// S4.18 T4-3f DENY: a folder whose descriptor is not staged, or staged at another generation, an orphan descriptor,
/// a folder on a bucket the restore does not restore and an ACL row whose fact is not its family's each fail
/// `BAK_REPOSITORY_INTEGRITY`.
#[test]
fn ct_bak_28_t43f_deny_acl_pairs() {
    let cases: [(&str, Vec<R>); 5] = [
        (
            "folder without its descriptor",
            vec![folder(B1, b"a/", D1, 1)],
        ),
        (
            "descriptor at another generation",
            vec![folder(B1, b"a/", D1, 2), descriptor(D1, 1)],
        ),
        ("orphan descriptor", vec![descriptor(D1, 1)]),
        (
            "folder on an unrestored bucket",
            vec![folder([0xB3; 16], b"a/", D1, 1), descriptor(D1, 1)],
        ),
        (
            "an ACL row with a plain fact",
            vec![(0x41, D1.to_vec(), own(0x41), Fact::Plain)],
        ),
    ];
    for (what, extra) in cases {
        let mut rows = clean();
        rows.extend(extra);
        assert_eq!(run_acl(rows), Err(StageCode::Integrity), "{what}");
    }
}

#[test]
fn ct_bak_28_t43b_deny_data_record_rows_and_manifest_root_q10() {
    for family in [0x20, 0x22, 0x26] {
        let rows = vec![(family, [7u8; 16].to_vec(), own(family), Fact::Plain)];
        assert_eq!(
            run(&rows),
            Err(StageCode::SchemaUnsupported),
            "{family:#04x}"
        );
    }
    let mut v = version(B1, b"k", G1, EntryKind::Object, 1, 1 << 20);
    if let Fact::Version { inline, .. } = &mut v.3 {
        *inline = false;
    }
    assert_eq!(run(&[bucket(B1), v]), Err(StageCode::SchemaUnsupported));
}

#[test]
fn ct_bak_28_t43b_deny_unordered_or_count_mismatch() {
    let mut rows = clean();
    rows.swap(2, 3);
    assert_eq!(run(&rows), Err(StageCode::Integrity));
    let mut dup = clean();
    dup.insert(3, bucket(B1));
    assert_eq!(run(&dup), Err(StageCode::Integrity));
    // fewer rows than the record counted, and more
    assert_eq!(run_counted(&clean(), 13), Err(StageCode::Integrity));
    assert_eq!(run_counted(&clean(), 11), Err(StageCode::Integrity));
    // a fact that is not its family's
    let wrong = vec![(0x03, B1.to_vec(), own(0x03), Fact::Plain)];
    assert_eq!(run(&wrong), Err(StageCode::Integrity));
    let wrong = vec![(0x0C, b"p".to_vec(), own(0x0C), Fact::Bucket { bucket: B1 })];
    assert_eq!(run(&wrong), Err(StageCode::Integrity));
}

#[test]
fn ct_bak_28_t43b_deny_version_without_bucket() {
    let rows = vec![bucket(B2), version(B1, b"k", G1, EntryKind::Object, 1, 1)];
    assert_eq!(run(&rows), Err(StageCode::Integrity));
    // I1: the key's generation is the body's
    let mut v = version(B1, b"k", G1, EntryKind::Object, 1, 1);
    if let Fact::Version {
        body_generation, ..
    } = &mut v.3
    {
        *body_generation = G2;
    }
    assert_eq!(run(&[bucket(B1), v]), Err(StageCode::Integrity));
}

#[test]
fn ct_bak_28_t43b_deny_head_or_order_or_child_without_version() {
    let base = || vec![bucket(B1), version(B1, b"k", G1, EntryKind::Object, 1, 1)];
    let cases: Vec<(usize, R)> = vec![
        // a head whose current version is not staged, or of another kind
        (1, head(B1, b"k", Some((G2, EntryKind::Object)), 1)),
        (1, head(B1, b"k", Some((G1, EntryKind::DeleteMarker)), 1)),
        // a head in a bucket that is not staged
        (1, head(B2, b"k", None, 1)),
        // a version above its head's last sequence
        (1, head(B1, b"k", Some((G1, EntryKind::Object)), 0)),
        // an order row of an absent version, or of another kind
        (2, order(B1, b"k", 1, G2, EntryKind::Object)),
        (2, order(B1, b"k", 1, G1, EntryKind::DeleteMarker)),
        // a child of an absent version
        (2, child(0x14, B1, b"k", G2)),
        (2, child(0x17, B1, b"other", G1)),
    ];
    for (i, (at, row)) in cases.into_iter().enumerate() {
        let mut rows = base();
        rows.insert(at, row);
        assert_eq!(run(&rows), Err(StageCode::Integrity), "case {i}");
    }
}

#[test]
fn ct_bak_28_t43b_deny_refused_rows_are_never_decoded() {
    let t = TenantId::from_bytes(T).unwrap();
    let n = NamespaceId::from_bytes(N).unwrap();
    let mut f = VerifyFold::new(t, n, 2).unwrap();
    let foreign = value_of(0x03, [0x99; 16], N);
    let mut decoded = false;
    let r = f.push_row(0x03, &B1, &foreign, || {
        decoded = true;
        Ok(Fact::Bucket { bucket: B1 })
    });
    assert_eq!(r, Err(StageCode::ScopeMismatch));
    assert!(
        !decoded,
        "a foreign row is refused before its body is decoded"
    );
    // a decode refusal is the row's verdict
    let mut f = VerifyFold::new(t, n, 1).unwrap();
    assert_eq!(
        f.push_row(0x03, &B1, &own(0x03), || Err(StageCode::Integrity)),
        Err(StageCode::Integrity)
    );
}

#[test]
fn ct_bak_28_t43b_deny_name_without_bucket() {
    let rows = vec![name(b"one", B2), bucket(B1)];
    assert_eq!(run(&rows), Err(StageCode::Integrity));
}

#[test]
fn ct_bak_28_t43b_deny_over_row_and_level_bounds() {
    let t = TenantId::from_bytes(T).unwrap();
    let n = NamespaceId::from_bytes(N).unwrap();
    assert_eq!(
        VerifyFold::new(t, n, MAX_VERIFY_ROWS + 1).unwrap_err(),
        StageCode::SchemaUnsupported
    );
    assert!(VerifyFold::new(t, n, MAX_VERIFY_ROWS).is_ok());
    assert_eq!(VerifyFold::new(t, n, 0).unwrap_err(), StageCode::Integrity);
    let buckets: Vec<R> = (0..=MAX_RESTORED_LEVELS)
        .map(|i| {
            let mut b = [0xB0; 16];
            b[14..].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
            bucket(b)
        })
        .collect();
    assert_eq!(run(&buckets), Err(StageCode::SchemaUnsupported));
    assert_eq!(
        run(&buckets[..MAX_RESTORED_LEVELS]).unwrap().levels.len(),
        MAX_RESTORED_LEVELS
    );
}
