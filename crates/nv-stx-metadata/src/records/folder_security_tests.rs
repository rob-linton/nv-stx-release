//! The 0x40 and 0x41 bodies' codec rules (golden bytes, the 60 KiB bound at decode, the reserved tags), the exact
//! prefix keys, the bounded ancestor walk and the pure lifecycle plans. DENY: a body past the bound or carrying a
//! reserved tag never decodes; a delete of nothing is `NotFound`; a broken stored pair is `Inconsistent`; a 65-deep
//! prefix is refused, never truncated. ALLOW: create (b2 to the nearest ancestor, else `BucketPolicy`), replace (same
//! descriptor, generation + 1, own guard + 1, no b2), an identical re-put (nothing written), delete (b2).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::super::publication::{decode_body, encode_body};
use super::*;
use crate::authority::{FolderSecurityKey, NamespaceKey as _, SecurityDescriptorKey};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, DescriptorId, NamespaceId, TenantId};

const D1: [u8; 16] = [0xD7; 16];
const D2: [u8; 16] = [0xD8; 16];

/// The shortest self-relative header (revision 1, `SE_SELF_RELATIVE`, no owner, group or ACL): 20 bytes. MD never
/// parses it; it is only bytes here.
fn sd() -> Vec<u8> {
    let mut b = vec![0x01, 0x00, 0x04, 0x80];
    b.extend_from_slice(&[0u8; 16]);
    b
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn folder(id: [u8; 16], dg: u64, gg: u64) -> FolderSecurity {
    FolderSecurity {
        descriptor_id: id.to_vec(),
        descriptor_generation: dg,
        guard_generation: gg,
    }
}

fn descriptor(id: [u8; 16], g: u64, canonical: Vec<u8>) -> SecurityDescriptorBody {
    SecurityDescriptorBody {
        descriptor_id: id.to_vec(),
        generation: g,
        canonical,
    }
}

/// Golden: the FolderSecurity body is exactly tags 1-3 in order (an independent hand encoding of the protobuf wire).
#[test]
fn folder_security_body_golden_bytes() {
    let f = folder(D1, 2, 3);
    let want = format!("0a10{}10021803", "d7".repeat(16));
    assert_eq!(hex(&encode_body(&f).unwrap()), want);
    assert_eq!(
        decode_body::<FolderSecurity>(&encode_body(&f).unwrap()).unwrap(),
        f
    );
}

/// Golden: the SecurityDescriptor body is tags 1-3; its canonical bytes travel unchanged.
#[test]
fn security_descriptor_body_golden_bytes() {
    let d = descriptor(D1, 1, sd());
    let want = format!("0a10{}10011a14{}", "d7".repeat(16), hex(&sd()));
    assert_eq!(hex(&encode_body(&d).unwrap()), want);
    assert_eq!(
        decode_body::<SecurityDescriptorBody>(&encode_body(&d).unwrap()).unwrap(),
        d
    );
}

/// SEAM-03 §3.6.10 (the SEAM-03 owner's ruling): the 60 KiB bound holds at decode. ALLOW exactly 61,440 bytes; DENY
/// 61,441 (hand-encoded, since the encoder refuses it too) and an empty descriptor.
#[test]
fn security_descriptor_bound_is_enforced_at_decode() {
    assert_eq!(MAX_DESCRIPTOR_BYTES, 61_440);
    let at = descriptor(D1, 1, vec![0x5A; 61_440]);
    let bytes = encode_body(&at).unwrap();
    assert_eq!(decode_body::<SecurityDescriptorBody>(&bytes).unwrap(), at);
    // one byte past it: the writer refuses, and so does a reader of bytes another writer stored
    let over = descriptor(D1, 1, vec![0x5A; 61_441]);
    assert!(encode_body(&over).is_err());
    let mut raw = vec![0x0a, 0x10];
    raw.extend_from_slice(&D1);
    raw.extend_from_slice(&[0x10, 0x01, 0x1a]);
    // 61,441 as a protobuf varint: 0x81 0xE0 0x03
    raw.extend_from_slice(&[0x81, 0xE0, 0x03]);
    raw.extend_from_slice(&[0x5A; 61_441]);
    assert!(decode_body::<SecurityDescriptorBody>(&raw).is_err());
    assert!(encode_body(&descriptor(D1, 1, Vec::new())).is_err());
}

/// DENY: a body carrying a reserved tag (FolderSecurity 4, 5; SecurityDescriptor 4-9) is refused, never stripped; so
/// are a zero generation and an all-zero descriptor ID.
#[test]
fn reserved_tags_and_zero_fields_never_decode() {
    let base = encode_body(&folder(D1, 1, 1)).unwrap();
    for extra in [[0x20u8, 0x01], [0x28, 0x01]] {
        let mut b = base.clone();
        b.extend_from_slice(&extra);
        assert!(decode_body::<FolderSecurity>(&b).is_err(), "{extra:?}");
    }
    let base = encode_body(&descriptor(D1, 1, sd())).unwrap();
    for tag in 4u8..=9 {
        let mut b = base.clone();
        b.extend_from_slice(&[tag << 3, 0x01]);
        assert!(
            decode_body::<SecurityDescriptorBody>(&b).is_err(),
            "tag {tag}"
        );
    }
    assert!(encode_body(&folder(D1, 0, 1)).is_err());
    assert!(encode_body(&folder(D1, 1, 0)).is_err());
    assert!(encode_body(&folder([0; 16], 1, 1)).is_err());
    assert!(encode_body(&descriptor(D1, 0, sd())).is_err());
    assert!(encode_body(&descriptor([0; 16], 1, sd())).is_err());
}

/// MVP §13 L985: `a`, `a/` and `a/b` are three records (three keys); another namespace's `a` is a fourth. DENY: an
/// empty prefix and one past 1,024 bytes form no key.
#[test]
fn exact_prefixes_are_distinct_keys() {
    let ns = |n: u8| NamespaceScope {
        tenant: TenantId::from_bytes([0x01; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    };
    let bucket = BucketId::from_bytes([0x14; 16]).unwrap();
    let key = |p: &[u8], n: u8| {
        FolderSecurityKey {
            bucket,
            prefix: p.to_vec(),
        }
        .encode_in(&ns(n))
    };
    let keys: std::collections::BTreeSet<Vec<u8>> = [
        key(b"a", 2).unwrap(),
        key(b"a/", 2).unwrap(),
        key(b"a/b", 2).unwrap(),
        key(b"a", 3).unwrap(),
    ]
    .into();
    assert_eq!(keys.len(), 4);
    assert!(key(b"", 2).is_err());
    assert!(key(&[b'k'; 1_025], 2).is_err());
    assert!(key(&[b'k'; 1_024], 2).is_ok());
    let d = SecurityDescriptorKey {
        descriptor: DescriptorId::from_bytes(D1).unwrap(),
    };
    assert_ne!(d.encode_in(&ns(2)).unwrap(), d.encode_in(&ns(3)).unwrap());
}

/// The candidate ancestors: strict prefixes ending in `/`, nearest first. `a` and `a/` have none; `a/b` has `a/`; a
/// 64-candidate prefix is walked whole; a 65-candidate one is refused (never truncated to 64).
#[test]
fn ancestor_walk_is_bounded_and_never_truncated() {
    assert_eq!(ancestor_candidates(b"a").unwrap(), Vec::<&[u8]>::new());
    assert_eq!(ancestor_candidates(b"a/").unwrap(), Vec::<&[u8]>::new());
    assert_eq!(ancestor_candidates(b"a/b").unwrap(), vec![&b"a/"[..]]);
    assert_eq!(
        ancestor_candidates(b"a/b/c/").unwrap(),
        vec![&b"a/b/"[..], &b"a/"[..]]
    );
    assert_eq!(ancestor_candidates(b"/").unwrap(), Vec::<&[u8]>::new());
    assert_eq!(ancestor_candidates(b"//").unwrap(), vec![&b"/"[..]]);
    let deep = |n: usize| {
        let mut p = b"x/".repeat(n);
        p.push(b'y');
        p
    };
    assert_eq!(ancestor_candidates(&deep(64)).unwrap().len(), 64);
    assert_eq!(
        ancestor_candidates(&deep(65)),
        Err(AncestorRefused::TooDeep)
    );
    assert_eq!(ancestor_candidates(b""), Err(AncestorRefused::Prefix));
    assert_eq!(
        ancestor_candidates(&[b'k'; 1_025]),
        Err(AncestorRefused::Prefix)
    );
}

/// ALLOW: a create mints generation 1 for both rows and bumps the nearest ancestor's guard (b2), or `BucketPolicy`
/// with no ancestor.
#[test]
fn create_bumps_the_nearest_ancestor_or_bucket_policy() {
    let p = plan_put(None, None, None, D2, &sd()).unwrap().unwrap();
    assert_eq!(p.folder, Some(folder(D2, 1, 1)));
    assert_eq!(p.descriptor, Some(descriptor(D2, 1, sd())));
    assert_eq!(p.bump, AncestorBump::BucketPolicy);
    let a = folder(D1, 4, 7);
    let p = plan_put(None, None, Some((b"a/", &a)), D2, &sd())
        .unwrap()
        .unwrap();
    assert_eq!(
        p.bump,
        AncestorBump::Folder {
            prefix: b"a/".to_vec(),
            record: folder(D1, 4, 8),
        }
    );
}

/// ALLOW: a replace keeps the descriptor ID, advances its generation and the folder's own guard, and makes no (b2)
/// bump; identical bytes write nothing. DENY: a folder whose descriptor row is missing or at another generation.
#[test]
fn replace_advances_its_own_guard_only() {
    let f = folder(D1, 3, 5);
    let d = descriptor(D1, 3, sd());
    let mut other = sd();
    other[1] = 0x01;
    let p = plan_put(Some(&f), Some(&d), None, D2, &other)
        .unwrap()
        .unwrap();
    assert_eq!(p.folder, Some(folder(D1, 4, 6)));
    assert_eq!(p.descriptor, Some(descriptor(D1, 4, other.clone())));
    assert_eq!(p.bump, AncestorBump::None);
    assert_eq!(plan_put(Some(&f), Some(&d), None, D2, &sd()).unwrap(), None);
    assert_eq!(
        plan_put(Some(&f), None, None, D2, &sd()),
        Err(FolderRefused::Inconsistent)
    );
    assert_eq!(
        plan_put(Some(&f), Some(&descriptor(D1, 2, sd())), None, D2, &sd()),
        Err(FolderRefused::Inconsistent)
    );
}

/// ALLOW: a delete removes both rows with the (b2) bump. DENY: nothing to delete is `NotFound`.
#[test]
fn delete_removes_both_rows_with_the_b2_bump() {
    let f = folder(D1, 1, 1);
    let d = descriptor(D1, 1, sd());
    let p = plan_delete(Some(&f), Some(&d), None).unwrap();
    assert_eq!(p.folder, None);
    assert_eq!(p.delete_descriptor, Some(D1));
    assert_eq!(p.bump, AncestorBump::BucketPolicy);
    let a = folder(D2, 1, u64::MAX);
    assert_eq!(
        plan_delete(Some(&f), Some(&d), Some((b"a/", &a))),
        Err(FolderRefused::Exhausted)
    );
    assert_eq!(plan_delete(None, None, None), Err(FolderRefused::NotFound));
}
