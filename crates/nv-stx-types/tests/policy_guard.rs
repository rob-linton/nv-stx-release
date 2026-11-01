//! SEAM-02 §3.13b policy guard keys and §3.3 `FolderPrefix` (0.7; SEAM-03 OD-MD-25 (a)). Golden bytes come from an
//! independent Python reference (`struct.pack` of the §3.13b table), recorded in the verification manifest; they are
//! not derived from this crate's codec.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::num::NonZeroU64;

use nv_stx_types::id::{BucketId, CredentialId, PrincipalId, TenantId};
use nv_stx_types::{Cbe, DomainError, FolderPrefix, NameKind, PolicyGuardKey, PolicyGuardSet};

const B: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
];
const C: [u8; 16] = [
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn g(v: u64) -> NonZeroU64 {
    NonZeroU64::new(v).unwrap()
}

fn every_key() -> Vec<(PolicyGuardKey, &'static str)> {
    let bucket = BucketId::from_bytes(B).unwrap();
    vec![
        (PolicyGuardKey::NsPolicy { stripe: 3 }, "00010003"),
        (
            PolicyGuardKey::BucketPolicy { bucket },
            "00020123456789abcdef0011223344556677",
        ),
        (
            PolicyGuardKey::Folder {
                bucket,
                prefix: FolderPrefix::new(b"a/b/").unwrap(),
            },
            "00030123456789abcdef00112233445566770004612f622f",
        ),
        (
            PolicyGuardKey::Credential {
                credential: CredentialId::from_bytes(C).unwrap(),
            },
            "0004fedcba98765432100011223344556677",
        ),
        (
            PolicyGuardKey::PrincipalMirror {
                principal: PrincipalId::from_bytes(C).unwrap(),
            },
            "0005fedcba98765432100011223344556677",
        ),
        (PolicyGuardKey::TenantMirror, "0006"),
        (PolicyGuardKey::SystemMirror, "0007"),
        (
            PolicyGuardKey::Principal {
                principal: PrincipalId::from_bytes(C).unwrap(),
            },
            "0008fedcba98765432100011223344556677",
        ),
        (
            PolicyGuardKey::Tenant {
                tenant: TenantId::from_bytes(B).unwrap(),
            },
            "00090123456789abcdef0011223344556677",
        ),
        (PolicyGuardKey::System, "000a"),
    ]
}

#[test]
fn every_policy_guard_key_matches_the_independent_golden_and_round_trips() {
    for (key, golden) in every_key() {
        assert_eq!(key.to_cbe_vec(), hex(golden), "{key:?}");
        assert_eq!(PolicyGuardKey::from_cbe_slice(&hex(golden)).unwrap(), key);
    }
}

#[test]
fn unknown_or_malformed_policy_guard_keys_are_refused() {
    // code 0, the next unassigned code and the top of the range: never mapped to a neighbour
    for bad in ["0000", "000b", "ffff"] {
        assert_eq!(
            PolicyGuardKey::from_cbe_slice(&hex(bad)),
            Err(DomainError::MalformedEncoding),
            "{bad}"
        );
    }
    // trailing bytes, a truncated payload, a zero bucket ID
    assert!(PolicyGuardKey::from_cbe_slice(&hex("000a00")).is_err());
    assert!(PolicyGuardKey::from_cbe_slice(&hex("00020123")).is_err());
    assert!(PolicyGuardKey::from_cbe_slice(&hex(&format!("0002{}", "00".repeat(16)))).is_err());
}

#[test]
fn a_policy_guard_set_is_canonical_and_one_generation_per_key() {
    let bucket = BucketId::from_bytes(B).unwrap();
    let a = vec![
        (PolicyGuardKey::TenantMirror, g(1)),
        (PolicyGuardKey::NsPolicy { stripe: 3 }, g(7)),
        (PolicyGuardKey::BucketPolicy { bucket }, g(2)),
    ];
    let mut b = a.clone();
    b.reverse();
    let sa = PolicyGuardSet::new(a).unwrap();
    let sb = PolicyGuardSet::new(b).unwrap();
    // order independence: one canonical form; the golden is Python's sorted struct.pack
    let golden = hex(
        "0000000300010003000000000000000700020123456789abcdef0011223344556677000000000000000200060000000000000001",
    );
    assert_eq!(sa.to_cbe_vec(), golden);
    assert_eq!(sb.to_cbe_vec(), golden);
    assert_eq!(PolicyGuardSet::from_cbe_slice(&golden).unwrap(), sa);
    assert_eq!(sa.len(), 3);
    assert_eq!(
        sa.pairs()
            .map(|(k, v)| (k.code(), v.get()))
            .collect::<Vec<_>>(),
        [(1, 7), (2, 2), (6, 1)]
    );
    // DENY: one key with two generations, the same pair twice, more than 1,024 pairs
    assert_eq!(
        PolicyGuardSet::new(vec![
            (PolicyGuardKey::TenantMirror, g(1)),
            (PolicyGuardKey::TenantMirror, g(2)),
        ]),
        Err(DomainError::MalformedEncoding)
    );
    assert!(
        PolicyGuardSet::new(vec![
            (PolicyGuardKey::System, g(1)),
            (PolicyGuardKey::System, g(1)),
        ])
        .is_err()
    );
    let too_many: Vec<_> = (0..=1024u16)
        .map(|s| (PolicyGuardKey::NsPolicy { stripe: s }, g(1)))
        .collect();
    assert!(PolicyGuardSet::new(too_many).is_err());
    // PRESERVE: exactly 1,024 pairs and the empty set are fine
    let max: Vec<_> = (0..1024u16)
        .map(|s| (PolicyGuardKey::NsPolicy { stripe: s }, g(1)))
        .collect();
    assert_eq!(PolicyGuardSet::new(max).unwrap().len(), 1024);
    assert!(PolicyGuardSet::new(vec![]).unwrap().is_empty());
}

#[test]
fn a_decoded_policy_guard_set_rechecks_every_rule() {
    // the same key with two generations, encoded sorted (the pairs differ, so the set rule alone passes it)
    let mut two_generations = hex("00000002");
    two_generations.extend(hex("0006"));
    two_generations.extend(1u64.to_be_bytes());
    two_generations.extend(hex("0006"));
    two_generations.extend(2u64.to_be_bytes());
    assert_eq!(
        PolicyGuardSet::from_cbe_slice(&two_generations),
        Err(DomainError::MalformedEncoding)
    );
    // unsorted pairs
    let mut unsorted = hex("00000002");
    unsorted.extend(hex("000a"));
    unsorted.extend(1u64.to_be_bytes());
    unsorted.extend(hex("0006"));
    unsorted.extend(1u64.to_be_bytes());
    assert!(PolicyGuardSet::from_cbe_slice(&unsorted).is_err());
    // a zero generation
    let mut zero = hex("00000001");
    zero.extend(hex("000a"));
    zero.extend(0u64.to_be_bytes());
    assert!(PolicyGuardSet::from_cbe_slice(&zero).is_err());
    // a count the bytes cannot hold
    assert!(PolicyGuardSet::from_cbe_slice(&hex("ffffffff")).is_err());
}

#[test]
fn folder_prefix_rules_and_redaction() {
    assert!(FolderPrefix::root().is_root());
    assert_eq!(FolderPrefix::new(b"").unwrap(), FolderPrefix::root());
    assert_eq!(
        FolderPrefix::new(&[b'a'; 1024]).unwrap().as_bytes().len(),
        1024
    );
    assert_eq!(
        FolderPrefix::new(&[b'a'; 1025]),
        Err(DomainError::InvalidName {
            kind: NameKind::FolderPrefix
        })
    );
    assert!(FolderPrefix::new(&[0xff, 0xfe]).is_err());
    // `a` and `a/` are different values; bytes are kept exactly
    assert_ne!(
        FolderPrefix::new(b"a").unwrap(),
        FolderPrefix::new(b"a/").unwrap()
    );
    assert_eq!(FolderPrefix::new(b"A//b").unwrap().as_bytes(), b"A//b");
    // Debug never shows tenant data
    let p = FolderPrefix::new(b"secret-tenant-folder/").unwrap();
    let d = format!("{p:?}");
    assert!(!d.contains("secret"), "{d}");
    assert!(d.contains("21 bytes"), "{d}");
    // DM-CBE: 2-byte length then bytes; a decoded prefix passes the constructor's rules
    assert_eq!(p.to_cbe_vec()[..2], [0, 21]);
    let mut long = vec![0x04, 0x01];
    long.extend([b'a'; 1025]);
    assert!(FolderPrefix::from_cbe_slice(&long).is_err());
}
