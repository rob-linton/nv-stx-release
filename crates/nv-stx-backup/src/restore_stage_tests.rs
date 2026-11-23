//! S4.18 T4-3a: the staging batch check, the batch digest and chain (golden values from Python's hashlib, an
//! independent SHA-256) and the cursor's admit rule (CT-BAK-20 unit half).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::snapshot;

const T: [u8; 16] = [0x11; 16];
const N: [u8; 16] = [0x22; 16];

fn t() -> TenantId {
    TenantId::from_bytes(T).unwrap()
}
fn n() -> NamespaceId {
    NamespaceId::from_bytes(N).unwrap()
}

/// The §3.5 fixed bytes of an MD value of `family` owned by (`tenant`, `namespace`) with `protection`, and a body.
fn value(family: u8, protection: u8, tenant: [u8; 16], namespace: [u8; 16]) -> Vec<u8> {
    let mut v = b"MD\x01".to_vec();
    v.extend_from_slice(&[0x30, family, protection, 0x03, 0x01, 0, 1, 0, 0]);
    v.extend_from_slice(&tenant);
    v.extend_from_slice(&namespace);
    v.extend_from_slice(&[0; 8]);
    v.extend_from_slice(b"body");
    v
}

fn own(family: u8) -> Vec<u8> {
    value(family, 0x01, T, N)
}

#[test]
fn ct_bak_20_check_allows_ordered_owned_plain_rows() {
    let (a, b, c) = (own(0x03), own(0x03), own(0xB0));
    let rows: Vec<Row<'_>> = vec![(0x03, b"a", &a), (0x03, b"b", &b), (0xB0, &[0x01, 9], &c)];
    assert_eq!(check_batch(&rows, &t(), &n()), Ok(()));
}

#[test]
fn ct_bak_20_check_refuses_excluded_held_and_unlisted_kind_families() {
    // 0x0B Idempotency is excluded, 0x08 S3Credential held, 0xB0 kind 0x06 (a restore record) not carried
    for (family, tuple) in [(0x0B, &b"k"[..]), (0x08, b"k"), (0xB0, &[0x06][..])] {
        let v = own(family);
        assert_eq!(
            check_batch(&[(family, tuple, &v)], &t(), &n()),
            Err(StageCode::SchemaUnsupported),
            "family {family:#04x}"
        );
    }
    // (S4.18 T4-3f) a grouped family §3.7.4 excludes (0x16 PublicationMarker under an ObjectGroup key) likewise
    let marker = group(0x16, |k| {
        k.id(&[0xC1; 16]).unwrap();
    });
    assert_eq!(
        check_batch(&[(0xE7, &marker, &own(0x16))], &t(), &n()),
        Err(StageCode::SchemaUnsupported)
    );
}

/// The tuple after the family byte of an ObjectGroup `0xE7` key of object `k` in bucket `0xB1…` of (T, N), grouping
/// `family`, its tail written by `tail` (SEAM-03's own key builder).
fn group(family: u8, tail: impl FnOnce(&mut nv_stx_metadata::key::KeyBuf)) -> Vec<u8> {
    let mut k =
        nv_stx_metadata::key::KeyBuf::object_group(&T, &N, &[0xB1; 16], b"k", family).unwrap();
    tail(&mut k);
    // format, domain, tenant, namespace, 0xE7
    k.finish().unwrap()[35..].to_vec()
}

/// The grouped rows main writes for one object (D37 K1): version, writer lock, order row, release row, ascending.
fn grouped_rows() -> Vec<(u8, Vec<u8>)> {
    vec![
        (
            0x11,
            group(0x11, |k| {
                k.id(&[0x01; 16]).unwrap();
            }),
        ),
        (0x12, group(0x12, |_| {})),
        (
            0x19,
            group(0x19, |k| {
                k.inv_u64(1);
            }),
        ),
        (
            0x81,
            group(0x81, |k| {
                k.id_or_zero(None).unwrap().u64(0).id(&[0x01; 16]).unwrap();
            }),
        ),
    ]
}

/// S4.18 T4-3f ALLOW: an object's grouped rows (ObjectGroup `0xE7`, every version, writer-lock, order and release row
/// on main) stage after the bucket row, each judged by the family it groups, its value naming that family.
#[test]
fn ct_bak_20_t43f_check_allows_grouped_rows() {
    let rows = grouped_rows();
    let values: Vec<Vec<u8>> = rows.iter().map(|(f, _)| own(*f)).collect();
    let bucket = own(0x03);
    let mut batch: Vec<Row<'_>> = vec![(0x03, &[0xB1; 16][..], &bucket)];
    for ((_, t), v) in rows.iter().zip(&values) {
        batch.push((0xE7, t, v));
    }
    assert_eq!(check_batch(&batch, &t(), &n()), Ok(()));
}

/// S4.18 T4-3f DENY: a malformed group tuple or a family SEAM-03 does not group (a head `0x10`, the layout-4 stored
/// form) is `BAK_REPOSITORY_INTEGRITY`; a grouped value naming `0xE7` or another family is `BAK_REPOSITORY_INTEGRITY`;
/// a grouped value stamped for another tenant or namespace is `BAK_SCOPE_MISMATCH` (CT-BAK-12).
#[test]
fn ct_bak_20_t43f_check_refuses_bad_grouped_rows() {
    let version = group(0x11, |k| {
        k.id(&[0x01; 16]).unwrap();
    });
    let head = group(0x10, |_| {});
    for (tuple, v) in [
        (b"k".to_vec(), own(0x11)),
        (version[..10].to_vec(), own(0x11)),
        (head, own(0x10)),
        (version.clone(), own(0xE7)),
        (version.clone(), own(0x19)),
    ] {
        assert_eq!(
            check_batch(&[(0xE7, &tuple, &v)], &t(), &n()),
            Err(StageCode::Integrity),
            "{tuple:02x?}"
        );
    }
    for v in [value(0x11, 1, [0x99; 16], N), value(0x11, 1, T, [0x98; 16])] {
        assert_eq!(
            check_batch(&[(0xE7, &version, &v)], &t(), &n()),
            Err(StageCode::ScopeMismatch)
        );
    }
}

#[test]
fn ct_bak_20_check_refuses_a_foreign_owner_as_scope_mismatch() {
    for v in [value(0x03, 1, [0x99; 16], N), value(0x03, 1, T, [0x98; 16])] {
        assert_eq!(
            check_batch(&[(0x03, b"a", &v)], &t(), &n()),
            Err(StageCode::ScopeMismatch)
        );
    }
}

#[test]
fn ct_bak_20_check_refuses_a_sealed_value_and_an_acl_row() {
    let sealed = value(0x03, 0x02, T, N);
    assert_eq!(
        check_batch(&[(0x03, b"a", &sealed)], &t(), &n()),
        Err(StageCode::SchemaUnsupported)
    );
    // ruling Q10: staged 0x40/0x41 rows wait for CP-018's parse
    for family in [0x40, 0x41] {
        let v = own(family);
        assert_eq!(
            check_batch(&[(family, b"a", &v)], &t(), &n()),
            Err(StageCode::SchemaUnsupported)
        );
    }
}

/// A test parse: refuses (or passes) every ACL row and counts its calls.
#[derive(Debug, Default)]
struct CountAcl {
    refuse: bool,
    calls: core::sync::atomic::AtomicU32,
}

impl AclParse for CountAcl {
    fn check(
        &self,
        family: u8,
        _: &[u8],
        _: &[u8],
        _: &TenantId,
        _: &NamespaceId,
    ) -> Result<(), StageCode> {
        assert!(ACL_FAMILIES.contains(&family));
        self.calls
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if self.refuse {
            Err(StageCode::SchemaUnsupported)
        } else {
            Ok(())
        }
    }
}

/// S4.18 T4-3f ALLOW and DENY: with a parse, ACL rows stage when it passes them (and only ACL rows reach it); a parse
/// refusal refuses the batch; a foreign-owned ACL row is `BAK_SCOPE_MISMATCH` before the parse ever sees it.
#[test]
fn ct_bak_20_t43f_check_with_acl_parse() {
    let (b, f, d) = (own(0x03), own(0x40), own(0x41));
    let rows: Vec<Row<'_>> = vec![(0x03, b"a", &b), (0x40, b"f", &f), (0x41, b"d", &d)];
    let pass = CountAcl::default();
    assert_eq!(check_batch_with(&rows, &t(), &n(), &pass), Ok(()));
    assert_eq!(pass.calls.into_inner(), 2);
    let refuse = CountAcl {
        refuse: true,
        ..CountAcl::default()
    };
    assert_eq!(
        check_batch_with(&rows, &t(), &n(), &refuse),
        Err(StageCode::SchemaUnsupported)
    );
    let foreign = value(0x41, 1, [0x99; 16], N);
    let pass = CountAcl::default();
    assert_eq!(
        check_batch_with(&[(0x41, b"d", &foreign)], &t(), &n(), &pass),
        Err(StageCode::ScopeMismatch)
    );
    assert_eq!(pass.calls.into_inner(), 0, "never parsed");
}

#[test]
fn ct_bak_20_check_refuses_unsorted_duplicate_empty_oversized_and_malformed() {
    let (a, b) = (own(0x03), own(0x03));
    let unsorted: Vec<Row<'_>> = vec![(0x03, b"b", &a), (0x03, b"a", &b)];
    assert_eq!(
        check_batch(&unsorted, &t(), &n()),
        Err(StageCode::Integrity)
    );
    let dup: Vec<Row<'_>> = vec![(0x03, b"a", &a), (0x03, b"a", &b)];
    assert_eq!(check_batch(&dup, &t(), &n()), Err(StageCode::Integrity));
    assert_eq!(check_batch(&[], &t(), &n()), Err(StageCode::Integrity));
    // 256 rows: one more than a transaction holds beside the record
    let tuples: Vec<[u8; 2]> = (0..256u16).map(u16::to_be_bytes).collect();
    let many: Vec<Row<'_>> = tuples.iter().map(|k| (0x03, &k[..], &a[..])).collect();
    assert_eq!(check_batch(&many, &t(), &n()), Err(StageCode::Integrity));
    assert_eq!(check_batch(&many[..255], &t(), &n()), Ok(()));
    // bytes over the page bound
    let big = [own(0x03), vec![0; MAX_BATCH_BYTES]].concat();
    assert_eq!(
        check_batch(&[(0x03, b"a", &big)], &t(), &n()),
        Err(StageCode::Integrity)
    );
    // a value of another family, another domain, or short of its ownership stamp
    let mut other = own(0x05);
    assert_eq!(
        check_batch(&[(0x03, b"a", &other)], &t(), &n()),
        Err(StageCode::Integrity)
    );
    other[3] = 0x31;
    assert_eq!(
        check_batch(&[(0x05, b"a", &other)], &t(), &n()),
        Err(StageCode::Integrity)
    );
    let short = own(0x03)[..40].to_vec();
    assert_eq!(
        check_batch(&[(0x03, b"a", &short)], &t(), &n()),
        Err(StageCode::Integrity)
    );
}

#[test]
fn ct_bak_20_golden_batch_digest_and_chain() {
    let mut frames = Vec::new();
    snapshot::push_row(&mut frames, 0x03, &[0xAA, 0xBB], b"xyz").unwrap();
    let d = batch_digest(&frames);
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(
        hex(&d),
        "a21c1a302cf8d7505cd19b7a412965d37120d92dfd35c5b3bb944aa4c2d26cb6"
    );
    let c1 = next_chain(&CHAIN_ZERO, &d);
    assert_eq!(
        hex(&c1),
        "e8f2d88639fd9579c4fa180085af9bda1cc66fc57d820655d0c6773e6f3ae114"
    );
    let c2 = next_chain(&c1, &batch_digest(&[]));
    assert_eq!(
        hex(&c2),
        "07bd799abf84e7e758dfc4e33d36a950cd1e5bb4c40c2682c22c12006253fc60"
    );
}

#[test]
fn ct_bak_20_admit_applies_the_next_replays_the_last_and_refuses_gaps_and_stale() {
    let d0 = [0xD0; 32];
    let d1 = [0xD1; 32];
    assert_eq!(StageCursor::EMPTY.admit(0, &d0), Admit::Apply);
    assert_eq!(StageCursor::EMPTY.admit(1, &d0), Admit::Conflict, "a gap");
    let c1 = StageCursor::EMPTY.advance(3, d0).unwrap();
    assert_eq!((c1.batches, c1.rows, c1.last_digest), (1, 3, d0));
    assert_eq!(c1.chain, next_chain(&CHAIN_ZERO, &d0));
    assert_eq!(c1.admit(1, &d1), Admit::Apply);
    assert_eq!(c1.admit(0, &d0), Admit::Replay);
    assert_eq!(
        c1.admit(0, &d1),
        Admit::Conflict,
        "the last index with other content"
    );
    assert_eq!(c1.admit(2, &d1), Admit::Conflict, "i + 2");
    let c2 = c1.advance(2, d1).unwrap();
    assert_eq!(c2.admit(0, &d0), Admit::Conflict, "a stale replay");
    assert_eq!(c2.admit(1, &d1), Admit::Replay);
    // the report must be the cursor exactly, with something staged
    let report = CompleteReport {
        batches: 2,
        rows: 5,
        chain: c2.chain,
    };
    assert!(report.matches(&c2));
    assert!(!CompleteReport { rows: 4, ..report }.matches(&c2));
    assert!(
        !CompleteReport {
            chain: c1.chain,
            ..report
        }
        .matches(&c2)
    );
    let none = CompleteReport {
        batches: 0,
        rows: 0,
        chain: CHAIN_ZERO,
    };
    assert!(!none.matches(&StageCursor::EMPTY));
    // counters never wrap
    let full = StageCursor {
        batches: u32::MAX,
        ..c2
    };
    assert!(full.advance(1, d0).is_none());
}
