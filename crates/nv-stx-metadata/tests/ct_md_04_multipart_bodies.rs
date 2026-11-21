//! Multipart pilot (SEAM-03 §3.6.4, §3.4.4): MultipartUpload `0x30` and MultipartPart `0x31`.
//!
//! - **Round trip.** Each body encodes and decodes back to itself, through the codec and through `Record`.
//! - **Refusals.** A part number of 0 or 10,001 is `MD_VALUE_MALFORMED` on decode and on encode, and never forms a
//!   key (`MD_KEY_MALFORMED`); IDs follow R1.
//! - **Keys.** `(bucket_id, upload_id)` and `(bucket_id, upload_id, part:u16)` under the namespace header, accepted by
//!   the family registry, and one upload's parts sort by part number inside its own range.
//!
//! Pilot: no golden fixtures yet (owed with the §3.6.11 rows); the bytes here are built in the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    FAMILY_MULTIPART_PART, FAMILY_MULTIPART_UPLOAD, MultipartPartKey, MultipartUploadKey,
    NamespaceKey, Record,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::KeyBuf;
use nv_stx_metadata::records::multipart::{
    HELD_ATTEMPT_REPLACED, HELD_ATTEMPT_STAGED_PAGES, HeldAttempt, MULTIPART_PART_SCHEMA_ID,
    MULTIPART_UPLOAD_SCHEMA_ID, MultipartPart, MultipartUpload, UploadCompletion, UploadHold,
    UploadState,
};
use nv_stx_metadata::records::publication::{
    Checksum, ChecksumScope, MetadataEntry, decode_body, encode_body,
};
use nv_stx_metadata::records::writer_lock::WriterFencePin;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, NamespaceId, TenantId, UploadId};
use prost::Message;

fn code(e: impl Into<NvStxError>) -> nv_stx_errors::ErrorCode {
    e.into().code()
}

fn upload() -> MultipartUpload {
    MultipartUpload {
        upload_id: vec![0x55; 16],
        key: b"photos/2026/a b.jpg".to_vec(),
        initiated_ns: 1_762_400_000_000_000_000,
        initiator: Vec::new(),
        owner_principal: vec![0x0F; 16],
        state: UploadState::Initiated as i32,
        pipeline_generation: 3,
        provider_profile_generation: 0,
        policy_generation: 7,
        placement_generation: 0,
        encryption_profile: vec![0x0E; 16],
        writer_fence: Vec::new(),
        content_type: b"image/jpeg".to_vec(),
        user_metadata: vec![MetadataEntry {
            name: b"camera".to_vec(),
            value: b"x100".to_vec(),
        }],
        checksum_alg: 0,
        staging_id: Vec::new(),
        quota_reservation_id: Vec::new(),
        abort_ts: 0,
        completed_ts: 0,
        completions: Vec::new(),
        holds: Vec::new(),
        held_attempts: Vec::new(),
    }
}

fn staged_attempt(part_number: u32, m: u8) -> HeldAttempt {
    HeldAttempt {
        kind: HELD_ATTEMPT_STAGED_PAGES,
        part_number,
        manifest_id: vec![m; 16],
        generation: vec![m ^ 0x0F; 16],
        staging_lease: vec![m ^ 0x30; 16],
        leaves: 3,
        root_sha256: Vec::new(),
    }
}

fn replaced_attempt(part_number: u32, m: u8) -> HeldAttempt {
    HeldAttempt {
        kind: HELD_ATTEMPT_REPLACED,
        part_number,
        manifest_id: vec![m; 16],
        generation: vec![m ^ 0x0F; 16],
        staging_lease: Vec::new(),
        leaves: 0,
        root_sha256: vec![m; 32],
    }
}

/// q79 C8c (nv-stx's ruling, rider 1): a held upload's attempts round-trip, kinds 7 and 8, up to 64; the largest legal
/// row (1 KiB content type, 2 KiB of user metadata, 16 completions, 16 holds, 64 held attempts, 509-leaf kind 7s) fits
/// the value limit with room. DENY: a 65th attempt, an attempt listed twice (kind, part number, manifest), a kind
/// other than 7 or 8, a part number of 0 or 10,001, a kind 7 with 0 or 510 leaves, no lease or a root digest, a kind
/// 8 with a 31-byte digest, a lease or leaves, or a zero manifest or generation is `MD_VALUE_MALFORMED`.
#[test]
fn c8c_held_attempts_round_trip_within_their_bounds_and_the_largest_row_fits() {
    let mut held = upload();
    held.state = UploadState::Aborted as i32;
    held.holds = vec![UploadHold {
        commit_id: vec![0xC3; 16],
        order_ts: 5,
    }];
    held.held_attempts = vec![
        staged_attempt(1, 0x41),
        replaced_attempt(1, 0x42),
        staged_attempt(2, 0x41),
    ];
    assert_eq!(
        decode_body::<MultipartUpload>(&encode_body(&held).unwrap()).unwrap(),
        held
    );
    // the largest legal row
    let mut big = upload();
    big.state = UploadState::Completed as i32;
    big.completed_ts = 9;
    big.content_type = vec![b'a'; 1024];
    big.user_metadata = (0..16u8)
        .map(|i| MetadataEntry {
            name: format!("k{i:02}").into_bytes(),
            value: vec![b'v'; 120],
        })
        .collect();
    big.completions = (0..16u8).map(|i| completion(0x20 + i)).collect();
    big.holds = (0..16u8)
        .map(|i| UploadHold {
            commit_id: vec![0x60 + i; 16],
            order_ts: u64::MAX,
        })
        .collect();
    big.held_attempts = (0..64u32)
        .map(|i| HeldAttempt {
            leaves: 509,
            ..staged_attempt(10_000 - i, 0x80 + u8::try_from(i).unwrap())
        })
        .collect();
    let bytes = encode_body(&big).unwrap();
    assert!(
        bytes.len() < nv_stx_metadata::value::MAX_VALUE_LEN / 2,
        "the largest legal upload row is {} bytes",
        bytes.len()
    );
    assert_eq!(decode_body::<MultipartUpload>(&bytes).unwrap(), big);
    let with = |a: Vec<HeldAttempt>| MultipartUpload {
        held_attempts: a,
        ..held.clone()
    };
    let bad: Vec<(&str, MultipartUpload)> = vec![
        (
            "65 attempts",
            with((0..65u32).map(|i| staged_attempt(i + 1, 0x41)).collect()),
        ),
        (
            "listed twice",
            with(vec![staged_attempt(1, 0x41), staged_attempt(1, 0x41)]),
        ),
        (
            "kind 6",
            with(vec![HeldAttempt {
                kind: 6,
                ..staged_attempt(1, 0x41)
            }]),
        ),
        ("part 0", with(vec![staged_attempt(0, 0x41)])),
        ("part 10,001", with(vec![staged_attempt(10_001, 0x41)])),
        (
            "0 leaves",
            with(vec![HeldAttempt {
                leaves: 0,
                ..staged_attempt(1, 0x41)
            }]),
        ),
        (
            "510 leaves",
            with(vec![HeldAttempt {
                leaves: 510,
                ..staged_attempt(1, 0x41)
            }]),
        ),
        (
            "kind 7 no lease",
            with(vec![HeldAttempt {
                staging_lease: Vec::new(),
                ..staged_attempt(1, 0x41)
            }]),
        ),
        (
            "kind 7 digest",
            with(vec![HeldAttempt {
                root_sha256: vec![1; 32],
                ..staged_attempt(1, 0x41)
            }]),
        ),
        (
            "kind 8 short digest",
            with(vec![HeldAttempt {
                root_sha256: vec![1; 31],
                ..replaced_attempt(1, 0x42)
            }]),
        ),
        (
            "kind 8 lease",
            with(vec![HeldAttempt {
                staging_lease: vec![1; 16],
                ..replaced_attempt(1, 0x42)
            }]),
        ),
        (
            "kind 8 leaves",
            with(vec![HeldAttempt {
                leaves: 1,
                ..replaced_attempt(1, 0x42)
            }]),
        ),
        (
            "zero manifest",
            with(vec![HeldAttempt {
                manifest_id: vec![0; 16],
                ..staged_attempt(1, 0x41)
            }]),
        ),
        (
            "zero generation",
            with(vec![HeldAttempt {
                generation: vec![0; 16],
                ..replaced_attempt(1, 0x42)
            }]),
        ),
    ];
    for (what, u) in bad {
        assert_eq!(
            code(decode_body::<MultipartUpload>(&u.encode_to_vec()).unwrap_err()),
            md::MD_VALUE_MALFORMED,
            "{what}"
        );
    }
}

fn completion(c: u8) -> UploadCompletion {
    UploadCompletion {
        commit_id: vec![c; 16],
        generation: vec![c ^ 0x0F; 16],
        order_ts: 1_762_400_000_000_000_100,
        manifest_id: vec![c ^ 0x60; 16],
        root_sha256: vec![c; 32],
    }
}

/// q87 MP2: the completion set, the holds and the two stamps round-trip in their states; ALLOW: an upload completed
/// before MP2 (no completion) still decodes. DENY: a stamp or a completion outside its state, a 17th completion or
/// hold, a zero order stamp, a short root digest or a zero id is `MD_VALUE_MALFORMED`.
#[test]
fn mp2_upload_completions_holds_and_stamps_belong_to_their_state() {
    let mut done = upload();
    done.state = UploadState::Completed as i32;
    done.completed_ts = 9;
    done.completions = vec![completion(0xC1), completion(0xC2)];
    done.holds = vec![UploadHold {
        commit_id: vec![0xC3; 16],
        order_ts: 5,
    }];
    let bytes = encode_body(&done).unwrap();
    assert_eq!(decode_body::<MultipartUpload>(&bytes).unwrap(), done);
    let mut legacy = upload();
    legacy.state = UploadState::Completed as i32;
    decode_body::<MultipartUpload>(&legacy.encode_to_vec()).unwrap();
    let mut gone = upload();
    gone.state = UploadState::Reclaimed as i32;
    gone.abort_ts = 7;
    decode_body::<MultipartUpload>(&encode_body(&gone).unwrap()).unwrap();
    let bad: Vec<(&str, MultipartUpload)> = vec![
        (
            "abort_ts while Initiated",
            MultipartUpload {
                abort_ts: 1,
                ..upload()
            },
        ),
        (
            "completed_ts while Initiated",
            MultipartUpload {
                completed_ts: 1,
                ..upload()
            },
        ),
        (
            "a completion while Initiated",
            MultipartUpload {
                completions: vec![completion(0xC1)],
                ..upload()
            },
        ),
        (
            "17 completions",
            MultipartUpload {
                completions: (0..17u8).map(|i| completion(0x20 + i)).collect(),
                ..done.clone()
            },
        ),
        (
            "17 holds",
            MultipartUpload {
                holds: (0..17u8)
                    .map(|i| UploadHold {
                        commit_id: vec![0x20 + i; 16],
                        order_ts: 1,
                    })
                    .collect(),
                ..upload()
            },
        ),
        (
            "order_ts 0",
            MultipartUpload {
                completions: vec![UploadCompletion {
                    order_ts: 0,
                    ..completion(0xC1)
                }],
                ..done.clone()
            },
        ),
        (
            "a 31-byte root",
            MultipartUpload {
                completions: vec![UploadCompletion {
                    root_sha256: vec![1; 31],
                    ..completion(0xC1)
                }],
                ..done.clone()
            },
        ),
        (
            "a zero commit",
            MultipartUpload {
                holds: vec![UploadHold {
                    commit_id: vec![0; 16],
                    order_ts: 1,
                }],
                ..upload()
            },
        ),
    ];
    for (what, u) in bad {
        assert_eq!(
            code(decode_body::<MultipartUpload>(&u.encode_to_vec()).unwrap_err()),
            md::MD_VALUE_MALFORMED,
            "{what}"
        );
    }
}

fn part(part_number: u32) -> MultipartPart {
    MultipartPart {
        part_number,
        part_generation: 1,
        attempt: 1,
        size: 5 * 1024 * 1024,
        etag: b"0123456789abcdef0123456789abcdef".to_vec(),
        checksum: Some(Checksum {
            alg: 1,
            scope: ChecksumScope::Full as i32,
            value: vec![0xC5; 4],
        }),
        staged_manifest_id: vec![0x07; 16],
        receipt_set_ref: Vec::new(),
        uploaded_ns: 1_762_400_000_000_000_001,
    }
}

#[test]
fn multipart_upload_round_trip() {
    let u = upload();
    let bytes = encode_body(&u).unwrap();
    assert_eq!(decode_body::<MultipartUpload>(&bytes).unwrap(), u);
    let mut out = Vec::new();
    Record::encode_body(&u, &mut out).unwrap();
    assert_eq!(out, bytes);
    assert_eq!(
        <MultipartUpload as Record>::decode_body(&out, 1).unwrap(),
        u
    );
    assert_eq!(u.upload_state().unwrap(), UploadState::Initiated);
    assert_eq!(
        (
            <MultipartUpload as Record>::FAMILY,
            <MultipartUpload as Record>::SCHEMA_ID
        ),
        (FAMILY_MULTIPART_UPLOAD, MULTIPART_UPLOAD_SCHEMA_ID)
    );
    // every optional field filled also round-trips
    let full = MultipartUpload {
        initiator: vec![0x10; 16],
        state: UploadState::Completing as i32,
        checksum_alg: 1,
        staging_id: vec![0x20; 16],
        quota_reservation_id: vec![0xB0; 16],
        ..upload()
    };
    let bytes = encode_body(&full).unwrap();
    assert_eq!(decode_body::<MultipartUpload>(&bytes).unwrap(), full);
    // S5.12 steps 2a and 2b: an upload pinning any writer-fence form round-trips
    for pin in [
        WriterFencePin::Absent,
        WriterFencePin::Released { fencing_counter: 7 },
        WriterFencePin::Held {
            fencing_counter: 7,
            session: [0x5E; 16],
        },
    ] {
        let pinned = MultipartUpload {
            writer_fence: pin.to_bytes(),
            ..upload()
        };
        let back = decode_body::<MultipartUpload>(&encode_body(&pinned).unwrap()).unwrap();
        assert_eq!(back, pinned);
        assert_eq!(
            WriterFencePin::from_bytes(&back.writer_fence).unwrap(),
            Some(pin)
        );
    }
    // a newer schema_version is never read as v1
    assert_eq!(
        <MultipartUpload as Record>::decode_body(&bytes, 2)
            .unwrap_err()
            .code(),
        md::MD_SCHEMA_TOO_NEW
    );
}

#[test]
fn multipart_part_round_trip() {
    for n in [1, 2, 10_000] {
        let p = part(n);
        let bytes = encode_body(&p).unwrap();
        assert_eq!(decode_body::<MultipartPart>(&bytes).unwrap(), p);
        let mut out = Vec::new();
        Record::encode_body(&p, &mut out).unwrap();
        assert_eq!(out, bytes);
        assert_eq!(<MultipartPart as Record>::decode_body(&out, 1).unwrap(), p);
    }
    assert_eq!(
        (
            <MultipartPart as Record>::FAMILY,
            <MultipartPart as Record>::SCHEMA_ID
        ),
        (FAMILY_MULTIPART_PART, MULTIPART_PART_SCHEMA_ID)
    );
}

#[test]
fn multipart_part_decode_rejects_part_number_0_and_10001() {
    for n in [0, 10_001] {
        // DENY: bytes laid without the rules (as a foreign writer would) are refused on read
        let raw = part(n).encode_to_vec();
        assert_eq!(
            code(decode_body::<MultipartPart>(&raw).unwrap_err()),
            md::MD_VALUE_MALFORMED,
            "part_number {n}"
        );
        assert_eq!(
            <MultipartPart as Record>::decode_body(&raw, 1)
                .unwrap_err()
                .code(),
            md::MD_VALUE_MALFORMED
        );
        // and a writer never stores them
        assert_eq!(
            code(encode_body(&part(n)).unwrap_err()),
            md::MD_VALUE_MALFORMED
        );
    }
    // PRESERVE: the bounds themselves are accepted
    for n in [1, 10_000] {
        let raw = part(n).encode_to_vec();
        assert_eq!(decode_body::<MultipartPart>(&raw).unwrap().part_number, n);
    }
}

#[test]
fn multipart_decode_rejects_bad_ids_and_codes() {
    let uploads = [
        MultipartUpload {
            upload_id: vec![0; 16],
            ..upload()
        },
        MultipartUpload {
            upload_id: vec![0x55; 15],
            ..upload()
        },
        MultipartUpload {
            owner_principal: Vec::new(),
            ..upload()
        },
        MultipartUpload {
            encryption_profile: Vec::new(),
            ..upload()
        },
        MultipartUpload {
            state: UploadState::Unspecified as i32,
            ..upload()
        },
        // the first unknown state code (6 is q87 MP2's Reclaimed)
        MultipartUpload {
            state: 7,
            ..upload()
        },
        MultipartUpload {
            key: Vec::new(),
            ..upload()
        },
        MultipartUpload {
            key: vec![b'k'; 1025],
            ..upload()
        },
        MultipartUpload {
            policy_generation: 0,
            ..upload()
        },
        // S5.12 steps 2a and 2b: `[0x01]` is now the Absent pin; an unknown form, a form of another length (the held
        // tag alone) or a held form at counter 0 is refused
        MultipartUpload {
            writer_fence: vec![0x09],
            ..upload()
        },
        MultipartUpload {
            writer_fence: vec![0x03],
            ..upload()
        },
        MultipartUpload {
            writer_fence: [vec![0x03], vec![0; 8], vec![0x5E; 16]].concat(),
            ..upload()
        },
        MultipartUpload {
            writer_fence: vec![0x01, 0x00],
            ..upload()
        },
        MultipartUpload {
            writer_fence: vec![0x02, 0, 0, 0, 0, 0, 0, 0, 0],
            ..upload()
        },
    ];
    for u in &uploads {
        let raw = u.encode_to_vec();
        assert_eq!(
            code(decode_body::<MultipartUpload>(&raw).unwrap_err()),
            md::MD_VALUE_MALFORMED,
            "{u:?}"
        );
    }
    let parts = [
        MultipartPart {
            staged_manifest_id: vec![0; 16],
            ..part(1)
        },
        MultipartPart {
            part_generation: 0,
            ..part(1)
        },
        MultipartPart {
            etag: Vec::new(),
            ..part(1)
        },
        MultipartPart {
            receipt_set_ref: vec![1],
            ..part(1)
        },
    ];
    for p in &parts {
        let raw = p.encode_to_vec();
        assert_eq!(
            code(decode_body::<MultipartPart>(&raw).unwrap_err()),
            md::MD_VALUE_MALFORMED,
            "{p:?}"
        );
    }
}

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}

#[test]
fn multipart_keys_layout_and_order() {
    let bucket = BucketId::from_bytes([0x33; 16]).unwrap();
    let upload = UploadId::from_bytes([0x55; 16]).unwrap();
    let key = MultipartUploadKey { bucket, upload }
        .encode_in(&ns())
        .unwrap();
    let mut want = KeyBuf::namespace(&[0x11; 16], &[0x22; 16], FAMILY_MULTIPART_UPLOAD).unwrap();
    want.id(&[0x33; 16]).unwrap().id(&[0x55; 16]).unwrap();
    assert_eq!(key, want.finish().unwrap());
    assert_eq!(validate_key(&key).unwrap().1.name, "MultipartUpload");

    let pk = |p: u16| {
        MultipartPartKey {
            bucket,
            upload,
            part: p,
        }
        .encode_in(&ns())
    };
    let k1 = pk(1).unwrap();
    let mut want = KeyBuf::namespace(&[0x11; 16], &[0x22; 16], FAMILY_MULTIPART_PART).unwrap();
    want.id(&[0x33; 16])
        .unwrap()
        .id(&[0x55; 16])
        .unwrap()
        .u16(1);
    assert_eq!(k1, want.finish().unwrap());
    assert_eq!(validate_key(&k1).unwrap().1.name, "MultipartPart");
    // one upload's parts are one range, in part-number order
    let (k2, k256, k10000) = (pk(2).unwrap(), pk(256).unwrap(), pk(10_000).unwrap());
    assert!(k1 < k2 && k2 < k256 && k256 < k10000);
    let prefix = &k1[..k1.len() - 2];
    assert!([&k2, &k256, &k10000].iter().all(|k| k.starts_with(prefix)));
    // DENY: part 0 and 10,001 never form a key
    for p in [0, 10_001] {
        assert_eq!(pk(p).unwrap_err().code(), md::MD_KEY_MALFORMED, "part {p}");
    }
}
