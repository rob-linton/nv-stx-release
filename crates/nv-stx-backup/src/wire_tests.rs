//! S4.18 T2-1a: the pure recovery contract's bytes. Golden digests computed from the seam's formulas by an independent
//! Python reference (hashlib/struct, recorded in the commit), barrier dominance edges (§3.7.2), the manifest-vs-seal
//! domain separation, the §3.7.4 family table against SEAM-03's key layout (CT-BAK-46), and the fail-closed decoding
//! of the recovery.v1 bodies (INV-BAK-09).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_types::id::TypedId;
use prost::Message;

use super::*;
use crate::barrier::BarrierVector;
use crate::families::{self, Coverage};
use crate::manifest;
use crate::proposal::{BackupEncryption, CheckpointKind, CheckpointTicket, KeyDependency};
use crate::receipt::{ReceiptScope, mac_input};

fn sha(b: &[u8]) -> [u8; 32] {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
        .as_ref()
        .try_into()
        .unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn tid<K: nv_stx_types::id::IdKind>(n: u8) -> TypedId<K> {
    TypedId::from_bytes([n; 16]).unwrap()
}

fn bv(ts: u64, orders: &[u64]) -> BarrierVector {
    BarrierVector {
        barrier_ts: ts,
        partitions: u16::try_from(orders.len()).unwrap(),
        last_order: orders.to_vec(),
    }
}

#[test]
fn golden_barrier_key_dependency_and_receipt_digests() {
    let b = bv(0x0102_0304_0506_0708, &[1, 0, u64::MAX]);
    assert_eq!(
        hex(&b.digest(&sha)),
        "db5670c1e2a82ae96cb3ab6c557700cd2b6be88d527c8694f2f6d80ef247ff21"
    );
    let k = |key_id: u8, key_version: u64| KeyDependency {
        security_domain: [7; 16],
        bep: [0xBE; 16],
        purpose: 6,
        key_id: [key_id; 16],
        key_version,
        provider: [0xA0; 16],
        wrap_alg: 1,
    };
    let keys = [k(8, 3), k(9, 1)];
    // digest v2 (S4.18 T2-1e-2), the values from Python's hashlib over the layout written out by hand:
    // sha256(b"NXBK-keys-v2" + count u32 + per entry sd16 bep16 purpose u16 key_id16 version u64 provider16 wrap_alg u16)
    assert_eq!(
        hex(&crate::proposal::key_dependencies_digest(&keys, &sha).unwrap()),
        "5d90084c5b4ee21f3a7c6692ea14b0bb61e4b0dec6d89328c8768acf9158bf53"
    );
    assert_eq!(
        hex(&crate::proposal::key_dependencies_digest(&[], &sha).unwrap()),
        "495b3911b869af2f42ca46be8bc6871b105a777965502b64caf6a74a17cbb79a"
    );
    // unsorted or duplicated: no digest
    assert!(crate::proposal::key_dependencies_digest(&[k(9, 1), k(8, 3)], &sha).is_none());
    assert!(crate::proposal::key_dependencies_digest(&[k(8, 3), k(8, 3)], &sha).is_none());
    // nv-stx7's P6: one dependency per (key_id, key_version); a second entry naming it with another field is refused
    let mut other_bep = k(8, 3);
    other_bep.bep = [0xBF; 16];
    assert!(crate::proposal::key_dependencies_digest(&[k(8, 3), other_bep], &sha).is_none());
    let scope = ReceiptScope {
        namespace: tid(2),
        repository: tid(4),
        attempt: tid(10),
        seq: 2,
    };
    let key = "ckpt/0000000000000002.mf";
    let input = mac_input(&scope, key, 101, &[1; 32], Some("v1"));
    assert_eq!(input.len(), 151);
    assert_eq!(
        hex(&sha(&input)),
        "9c8258cfb561b091fc9c0aad54fab39627ac977d47825837fe925c3c4b8b20e1"
    );
    assert_eq!(
        hex(&sha(&mac_input(&scope, key, 101, &[1; 32], None))),
        "969caf63ce89ed1223a6cf5cae68d5f9a648237534cc5924710c6da443eeeb10"
    );
    // the same object under another namespace, repository, attempt or seq has another input
    for other in [
        ReceiptScope {
            namespace: tid(3),
            ..scope
        },
        ReceiptScope {
            repository: tid(5),
            ..scope
        },
        ReceiptScope {
            attempt: tid(11),
            ..scope
        },
        ReceiptScope { seq: 3, ..scope },
    ] {
        assert_ne!(mac_input(&other, key, 101, &[1; 32], Some("v1")), input);
    }
}

#[test]
fn golden_manifest_commitment_is_the_bodys_one_byte_form() {
    // seq (field 3) = 2, kind (field 4) = Full: 18 02 20 01
    let m = Manifest {
        seq: 2,
        kind: 1,
        ..Manifest::default()
    };
    assert_eq!(hex(&m.encode_to_vec()), "18022001");
    assert_eq!(
        hex(&manifest::commitment(&m, &sha)),
        "2cafc82551b019653163d259a9187a1282fad9297a3e9ef43aa4e0e4a74e323c"
    );
    // re-encoding a decoded body is byte-identical (a retried write carries the same bytes, INV-BAK-22)
    let full = Manifest {
        families: families::snapshot_families()
            .into_iter()
            .map(u32::from)
            .collect(),
        barrier: Some(Barrier::from(&bv(9, &[1, 2]))),
        ..m
    };
    let bytes = full.encode_to_vec();
    assert_eq!(
        Manifest::decode(bytes.as_slice()).unwrap().encode_to_vec(),
        bytes
    );
    // created_tso is advisory: stripped bodies compare equal, their commitments differ
    let later = Manifest {
        created_tso: 77,
        ..full.clone()
    };
    assert_eq!(manifest::strip(&later), manifest::strip(&full));
    assert_ne!(
        manifest::commitment(&later, &sha),
        manifest::commitment(&full, &sha)
    );
}

#[test]
fn manifest_and_seal_signing_inputs_are_domain_separated() {
    let c = [0x42u8; 32];
    let as_manifest = manifest::manifest_signing_input(&c);
    let as_seal = [manifest::SEAL_PREFIX, c.as_slice()].concat();
    assert_ne!(as_manifest, as_seal);
    assert!(as_manifest.starts_with(b"nv-stx backup-manifest v1"));
    // neither prefix is a prefix of the other, so no input of one kind is an input of the other
    assert!(!manifest::MANIFEST_PREFIX.starts_with(manifest::SEAL_PREFIX));
    assert!(!manifest::SEAL_PREFIX.starts_with(manifest::MANIFEST_PREFIX));
    // the seal input leaves out the signature and chain it produces
    let acc = Acceptance {
        checkpoint_id: vec![11; 16],
        seq: 2,
        manifest_digest: c.to_vec(),
        ..Acceptance::default()
    };
    let signed = Acceptance {
        signature: vec![1, 2, 3],
        chain: vec![vec![4], vec![5]],
        ..acc.clone()
    };
    assert_eq!(manifest::seal_input(&signed), acc.encode_to_vec());
    assert!(manifest::seal_signing_input(&signed).starts_with(b"nv-stx backup-seal v1"));
    // a changed commitment changes the seal input
    let other = Acceptance {
        manifest_digest: vec![0x43; 32],
        ..signed
    };
    assert_ne!(manifest::seal_input(&other), manifest::seal_input(&acc));
}

#[test]
fn barrier_dominance_is_strict_per_partition_and_needs_the_same_partitions() {
    let prev = bv(100, &[5, 0, 7]);
    assert!(
        bv(101, &[5, 0, 7]).dominates(&prev),
        "later, nothing behind"
    );
    assert!(bv(101, &[6, 1, 7]).dominates(&prev));
    assert!(!prev.dominates(&prev), "equal does not dominate");
    assert!(!bv(100, &[6, 1, 8]).dominates(&prev), "same timestamp");
    assert!(
        !bv(101, &[4, 9, 9]).dominates(&prev),
        "one partition behind"
    );
    assert!(!bv(99, &[9, 9, 9]).dominates(&prev), "earlier");
    assert!(
        !bv(101, &[5, 0, 7, 0]).dominates(&prev),
        "another partition count"
    );
    let malformed = BarrierVector {
        barrier_ts: 101,
        partitions: 4,
        last_order: vec![5, 0, 7],
    };
    assert!(!malformed.is_well_formed());
    assert!(!malformed.dominates(&prev));
    assert!(!bv(0, &[1]).is_well_formed(), "no timestamp");
}

/// CT-BAK-46: every namespace-domain family SEAM-03's key layout registers is either named by the §3.7.4 table or one
/// of the families it does not name yet, which are excluded until it does; and every family the table backs up is a
/// registered namespace-domain family.
#[test]
fn ct_bak_46_the_family_table_against_seam_03s_key_layout() {
    let layout = include_str!("../../../schemas/records/md/key-layout.v1.toml");
    let registered: Vec<u8> = layout
        .split("domain = \"namespace\", tag = 0x")
        .skip(1)
        .map(|rest| u8::from_str_radix(&rest[..2], 16).unwrap())
        .collect();
    assert!(registered.len() > 60, "{} families read", registered.len());
    let unnamed: Vec<u8> = registered
        .iter()
        .copied()
        .filter(|f| !families::TABLE.iter().any(|(t, _)| t == f))
        .collect();
    // not in §3.7.4 today: excluded until the seam names them (reported for the docs PR); 0x1C UnstampedDeleteMark
    // is main's (#2977); 0x1D HeldKeyMarker is main's (S6.23, #2997); 0x64 UsageDelta is main's (S4.19, #3080)
    assert_eq!(unnamed, [0x86, 0xE7, 0x2B, 0x1B, 0x1C, 0x1D, 0x64]);
    for f in &unnamed {
        assert_eq!(families::coverage(*f), Coverage::Excluded);
    }
    for f in families::snapshot_families() {
        assert!(
            registered.contains(&f),
            "{f:#04x} backed up but not registered"
        );
    }
    // OD-MD-31: 0x08 and 0x45 are held, never in a snapshot
    assert_eq!(families::coverage(0x08), Coverage::Held);
    assert!(!families::in_snapshot(0x45));
    assert_eq!(
        families::coverage(0xB0),
        Coverage::Kinds(&[0x01, 0x02, 0x0B])
    );
    assert!(
        families::TABLE.windows(2).all(|w| w[0].0 < w[1].0),
        "ascending"
    );
}

fn ticket() -> CheckpointTicket {
    CheckpointTicket {
        attempt: tid(10),
        checkpoint_id: tid(11),
        tenant: tid(1),
        namespace: tid(2),
        policy: tid(3),
        policy_generation: 6,
        repository: tid(4),
        seq: 1,
        kind: CheckpointKind::Full,
        base_seq: 1,
        barrier: bv(2_000, &[5, 0]),
        prev: None,
        snapshot_lease: tid(12),
        builder_fence: 7,
        encryption: BackupEncryption::None,
        expires_at_tso_ms: 60_000,
        profile_version: 4,
        provider_profile_generation: 5,
    }
}

#[test]
fn a_ticket_round_trips_and_bad_bytes_are_refused_never_defaulted() {
    let t = ticket();
    let bytes = Ticket::from(&t).encode_to_vec();
    let back = CheckpointTicket::try_from(&Ticket::decode(bytes.as_slice()).unwrap()).unwrap();
    assert_eq!(back, t);
    let bad = |edit: &dyn Fn(&mut Ticket)| {
        let mut w = Ticket::from(&t);
        edit(&mut w);
        CheckpointTicket::try_from(&w).unwrap_err()
    };
    assert_eq!(bad(&|w| w.namespace = vec![0; 16]), WireError("namespace"));
    assert_eq!(bad(&|w| w.attempt.truncate(15)), WireError("attempt"));
    assert_eq!(bad(&|w| w.kind = 0), WireError("kind"));
    // SEAM-24 INV-BAK-09: code 0 or a code of another family is never read as none
    assert_eq!(
        bad(&|w| w.encryption = Some(Encryption {
            code: 0,
            key_version: 0
        })),
        WireError("encryption")
    );
    assert_eq!(
        bad(&|w| w.encryption = Some(Encryption {
            code: 0x0101,
            key_version: 0
        })),
        WireError("encryption")
    );
    assert_eq!(bad(&|w| w.encryption = None), WireError("encryption"));
    assert_eq!(
        bad(&|w| w.barrier.as_mut().unwrap().partitions = 3),
        WireError("barrier")
    );
}

#[test]
fn a_receipt_round_trips_and_an_unknown_durability_or_lock_mode_is_refused() {
    let r = crate::receipt::ObjectReceipt {
        key: "snap/0000000000000001/00000000.sp".into(),
        size: 9,
        sha256: [3; 32],
        dest_version_id: None,
        etag: "\"e\"".into(),
        retain_until_ms: Some(5),
        lock_mode: None,
        durability: crate::destination::DurabilityClass::QualifiedS3Durable {
            qualification_id: [2; 16],
        },
        binding_mac: [4; 32],
    };
    let w = Receipt::from(&r);
    assert_eq!(crate::receipt::ObjectReceipt::try_from(&w).unwrap(), r);
    for (edit, field) in [
        (
            Receipt {
                durability: 0,
                ..w.clone()
            },
            "receipt.durability",
        ),
        (
            Receipt {
                lock_mode: 3,
                ..w.clone()
            },
            "receipt.lock_mode",
        ),
        (
            Receipt {
                qualification_id: vec![0; 16],
                ..w.clone()
            },
            "receipt.qualification_id",
        ),
        (
            Receipt {
                binding_mac: vec![4; 31],
                ..w.clone()
            },
            "receipt.binding_mac",
        ),
    ] {
        assert_eq!(
            crate::receipt::ObjectReceipt::try_from(&edit).unwrap_err(),
            WireError(field)
        );
    }
}
