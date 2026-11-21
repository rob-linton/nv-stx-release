//! Both halves of the SEAM-08 0.6 permit MAC (§3.28): a permit signed under the session key verifies (PRESERVE), and
//! every defect is refused with its named error (DENY). The byte-exact agreement with the independent Python reference
//! is `tests/ct_rpc_01_exec_bodies.rs`.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::num::NonZeroU64;

use super::*;
use crate::proto::EnvelopeScope;
use crate::proto::InstanceRef;
use crate::proto::exec::*;

const TENANT: [u8; 16] = [0x11; 16];
const NS: [u8; 16] = [0x22; 16];
const COMMIT: [u8; 16] = [0xC0; 16];

fn key() -> PermitKey {
    PermitKey::new(
        [0x6B; 16],
        NonZeroU64::new((1 << 33) + 3).expect("non-zero"),
        [0x4B; 32],
    )
}

fn exec_ref() -> ExecutionRef {
    ExecutionRef {
        worker: vec![0x99; 16],
        instance_generation: 3,
        execution_generation: (1 << 40) + 41,
    }
}

fn scope() -> EnvelopeScope {
    EnvelopeScope {
        tenant: TENANT.to_vec(),
        namespace: NS.to_vec(),
        ..Default::default()
    }
}

fn unsigned() -> FinalValidationPermit {
    FinalValidationPermit {
        permit_id: vec![0xDD; 16],
        tenant: TENANT.to_vec(),
        namespace: NS.to_vec(),
        target: Some(PermitTarget {
            kind: Some(permit_target::Kind::Put(PermitPut {
                commit_id: COMMIT.to_vec(),
            })),
        }),
        exec: Some(exec_ref()),
        actual_len: 5,
        digest: Some(Digest {
            alg: 1,
            value: vec![0xEE; 32],
        }),
        content_md5: vec![0x5D; 16],
        checksums: vec![
            ChecksumValue {
                algorithm: b"CRC32C".to_vec(),
                value: vec![1, 2, 3, 4],
            },
            ChecksumValue {
                algorithm: b"SHA256".to_vec(),
                value: vec![0x5A; 32],
            },
        ],
        validated: 0b11,
        issuer: Some(InstanceRef {
            instance_id: vec![0x12; 16],
            generation: 1,
        }),
        auth: None,
    }
}

/// The session peer the permits below were issued by (their `issuer`).
fn peer() -> InstanceRef {
    InstanceRef {
        instance_id: vec![0x12; 16],
        generation: 1,
    }
}

fn signed() -> FinalValidationPermit {
    let mut p = unsigned();
    sign_permit(&mut p, &key()).expect("sign");
    p
}

fn check(p: &FinalValidationPermit, keys: &impl PermitKeys) -> Result<(), ExecError> {
    let (s, x, i) = (scope(), exec_ref(), peer());
    let cx = PermitContext {
        scope: &s,
        exec: &x,
        commit_id: &COMMIT,
        total_len: p.actual_len,
        issuer: &i,
        digest_alg: p.digest.as_ref().map_or(exec::DIGEST_SHA256, |d| d.alg),
    };
    verify_permit(p, &cx, keys)
}

#[test]
fn a_signed_permit_verifies_and_carries_its_key_name() {
    let p = signed();
    let a = p.auth.as_ref().expect("auth");
    assert_eq!(a.alg, PERMIT_ALG_HMAC_SHA256);
    assert_eq!(a.key_ref, vec![0x6B; 16]);
    assert_eq!(a.key_generation, (1 << 33) + 3);
    assert_eq!(a.value.len(), PERMIT_TAG_LEN);
    assert_eq!(check(&p, &key()), Ok(()));
    // The input starts with the label, NUL included, and ends with the key name and generation.
    let m = permit_mac_input(&p).expect("input");
    assert_eq!(m.get(..17), Some(PERMIT_MAC_LABEL.as_slice()));
    assert_eq!(
        m.get(m.len() - 24..m.len() - 8),
        Some([0x6B; 16].as_slice())
    );
    assert_eq!(
        m.get(m.len() - 8..),
        Some(((1u64 << 33) + 3).to_be_bytes().as_slice())
    );
}

/// Pilot multipart, the Part permit target. PRESERVE: a part permit signed under the session key verifies, its MAC input
/// holds kind 2 then commit ‖ upload ‖ part_number u32 ‖ generation, and `validate_permit_part` passes for the worker's
/// own target. DENY: each part field changes the tag; another commit is a binding failure; part 0 cannot be encoded;
/// another upload, part number or generation, or a Put permit, is refused by `validate_permit_part`.
#[test]
fn a_part_permit_binds_upload_part_and_generation() {
    fn part_permit(upload: u8, n: u32, generation: u8, commit: [u8; 16]) -> FinalValidationPermit {
        let mut p = unsigned();
        p.target = Some(PermitTarget {
            kind: Some(permit_target::Kind::Part(PermitPart {
                commit_id: commit.to_vec(),
                upload_id: vec![upload; 16],
                part_number: n,
                generation: vec![generation; 16],
            })),
        });
        sign_permit(&mut p, &key()).expect("sign");
        p
    }
    let p = part_permit(0xAB, 7, 0x5A, COMMIT);
    assert_eq!(check(&p, &key()), Ok(()));
    let m = permit_mac_input(&p).expect("input");
    let mut want = vec![2u8];
    want.extend_from_slice(&COMMIT);
    want.extend_from_slice(&[0xAB; 16]);
    want.extend_from_slice(&7u32.to_be_bytes());
    want.extend_from_slice(&[0x5A; 16]);
    // label 17 ‖ permit_id 16 ‖ tenant 16 ‖ namespace 16, then the target
    assert_eq!(m.get(65..65 + want.len()), Some(want.as_slice()));
    let tag = |p: &FinalValidationPermit| p.auth.as_ref().expect("auth").value.clone();
    let put_tag = tag(&signed());
    for (what, other) in [
        ("upload", part_permit(0xAC, 7, 0x5A, COMMIT)),
        ("part", part_permit(0xAB, 8, 0x5A, COMMIT)),
        ("generation", part_permit(0xAB, 7, 0x5B, COMMIT)),
    ] {
        assert_ne!(tag(&other), tag(&p), "{what}");
    }
    assert_ne!(tag(&p), put_tag, "a part never signs as a put");
    assert_eq!(
        check(&part_permit(0xAB, 7, 0x5A, [0xC1; 16]), &key()),
        Err(ExecError::PermitBinding { field: "commit_id" })
    );
    let mut zero = unsigned();
    zero.target = Some(PermitTarget {
        kind: Some(permit_target::Kind::Part(PermitPart {
            commit_id: COMMIT.to_vec(),
            upload_id: vec![0xAB; 16],
            part_number: 0,
            generation: vec![0x5A; 16],
        })),
    });
    // with an auth, so the part number is what the input refuses
    zero.auth = signed().auth;
    assert_eq!(
        permit_mac_input(&zero).map_err(ExecError::name),
        Err("BadCode")
    );
    let mine = PartTarget {
        bucket: vec![0x66; 16],
        key: b"k".to_vec(),
        upload_id: vec![0xAB; 16],
        part_number: 7,
        declared_len: Some(5),
        generation: vec![0x5A; 16],
        checksum_alg: 0,
        lock_token: Vec::new(),
    };
    assert_eq!(exec::validate_permit_part(&p, &mine), Ok(()));
    for (what, other, field) in [
        ("upload", part_permit(0xAC, 7, 0x5A, COMMIT), "upload_id"),
        ("part", part_permit(0xAB, 8, 0x5A, COMMIT), "part_number"),
        (
            "generation",
            part_permit(0xAB, 7, 0x5B, COMMIT),
            "generation",
        ),
        ("a put", signed(), "target"),
    ] {
        assert_eq!(
            exec::validate_permit_part(&other, &mine),
            Err(ExecError::PermitBinding { field }),
            "{what}"
        );
    }
}

#[test]
fn every_covered_field_changes_the_tag() {
    // One mutation per covered field. The tag is recomputed honestly under the same key, so a field left out of the
    // input would leave the tag unchanged.
    let base = signed().auth.expect("auth").value;
    type M = fn(&mut FinalValidationPermit);
    #[rustfmt::skip]
    let fields: &[(&str, M)] = &[
        ("permit_id", |p| p.permit_id[15] ^= 1),
        ("tenant", |p| p.tenant[0] ^= 1),
        ("namespace", |p| p.namespace[0] ^= 1),
        ("commit_id", |p| p.target = Some(PermitTarget { kind: Some(permit_target::Kind::Put(PermitPut { commit_id: vec![0xC1; 16] })) })),
        ("exec.worker", |p| p.exec.as_mut().expect("e").worker[0] ^= 1),
        ("exec.instance_generation", |p| p.exec.as_mut().expect("e").instance_generation += 1),
        ("exec.execution_generation", |p| p.exec.as_mut().expect("e").execution_generation += 1),
        ("actual_len", |p| p.actual_len += 1),
        ("digest.value", |p| p.digest.as_mut().expect("d").value[0] ^= 1),
        ("content_md5", |p| p.content_md5[0] ^= 1),
        ("validated", |p| p.validated ^= 0b100),
        ("checksum algorithm", |p| p.checksums[0].algorithm = b"CRC32".to_vec()),
        ("checksum value", |p| p.checksums[1].value[0] ^= 1),
        ("checksum order", |p| p.checksums.swap(0, 1)),
        ("checksum count", |p| { p.checksums.pop(); }),
        ("issuer.instance_id", |p| p.issuer.as_mut().expect("i").instance_id[0] ^= 1),
        ("issuer.generation", |p| p.issuer.as_mut().expect("i").generation += 1),
    ];
    for (what, m) in fields {
        let mut p = unsigned();
        m(&mut p);
        sign_permit(&mut p, &key()).expect(what);
        assert_ne!(p.auth.expect("auth").value, base, "{what} is not covered");
    }
    // The key name and generation are covered too: a key that differs only in them gives another tag.
    for k in [
        PermitKey::new([0x6C; 16], key().generation(), [0x4B; 32]),
        PermitKey::new(
            [0x6B; 16],
            NonZeroU64::new((1 << 33) + 4).expect("nz"),
            [0x4B; 32],
        ),
    ] {
        let mut p = unsigned();
        sign_permit(&mut p, &k).expect("sign");
        assert_ne!(p.auth.expect("auth").value, base, "{k:?}");
    }
}

#[test]
fn every_auth_defect_is_refused() {
    let k = key();
    // PRESERVE first, so the denials below cannot pass vacuously.
    assert_eq!(check(&signed(), &k), Ok(()));
    type M = fn(&mut FinalValidationPermit);
    #[rustfmt::skip]
    let deny: &[(&str, M, &str)] = &[
        ("alg 0", |p| p.auth.as_mut().expect("a").alg = 0, "PermitAuthUnsupported"),
        ("alg 2", |p| p.auth.as_mut().expect("a").alg = 2, "PermitAuthUnsupported"),
        ("key_ref 15 bytes", |p| p.auth.as_mut().expect("a").key_ref = vec![0x6B; 15], "PermitAuthMalformed"),
        ("key_generation 0", |p| p.auth.as_mut().expect("a").key_generation = 0, "PermitAuthMalformed"),
        ("tag 31 bytes", |p| { p.auth.as_mut().expect("a").value.pop(); }, "PermitAuthMalformed"),
        ("tag 33 bytes", |p| p.auth.as_mut().expect("a").value.push(0), "PermitAuthMalformed"),
        ("key_generation + 1", |p| p.auth.as_mut().expect("a").key_generation += 1, "PermitKeyUnknown"),
        ("unknown key_ref", |p| p.auth.as_mut().expect("a").key_ref = vec![0x6C; 16], "PermitKeyUnknown"),
        ("tag bit flipped", |p| p.auth.as_mut().expect("a").value[31] ^= 0x80, "PermitTagInvalid"),
        ("field changed after signing", |p| p.content_md5[3] ^= 1, "PermitTagInvalid"),
        ("checksums reordered after signing", |p| p.checksums.swap(0, 1), "PermitTagInvalid"),
    ];
    for (what, m, name) in deny {
        let mut p = signed();
        m(&mut p);
        let e = check(&p, &k).expect_err(what);
        assert_eq!(e.name(), *name, "{what}: {e:?}");
        assert_eq!(
            e.status(),
            crate::status::RpcStatus::PermitMismatch,
            "{what}"
        );
    }
    // A tag made under another session's key, with the same name and generation, does not verify.
    let other = PermitKey::new([0x6B; 16], k.generation(), [0x4C; 32]);
    let mut p = unsigned();
    sign_permit(&mut p, &other).expect("sign");
    assert_eq!(check(&p, &k), Err(ExecError::PermitTagInvalid));
    // A missing auth is refused by the binding check before any MAC work.
    let mut p = signed();
    p.auth = None;
    assert_eq!(check(&p, &k).map_err(ExecError::name), Err("Missing"));
    // Rule (SEAM-08 §3.28, 0.12): a permit signed under the session key but naming another issuer, or the peer at
    // another generation, is refused by the binding check (15), before the MAC: the issuer is the session peer
    type I = fn(&mut InstanceRef);
    let issuers: &[(&str, I)] = &[
        ("foreign issuer", |i| i.instance_id = vec![0x13; 16]),
        ("issuer generation + 1", |i| i.generation += 1),
    ];
    for (what, m) in issuers {
        let mut p = unsigned();
        m(p.issuer.as_mut().expect("issuer"));
        sign_permit(&mut p, &k).expect(what);
        let e = check(&p, &k).expect_err(what);
        assert_eq!(e, ExecError::PermitBinding { field: "issuer" }, "{what}");
        assert_eq!(
            e.status(),
            crate::status::RpcStatus::PermitMismatch,
            "{what}"
        );
    }
}

#[test]
fn the_input_rejects_what_it_cannot_encode() {
    // permit_mac_input validates every field it covers, so a signer cannot MAC a malformed permit.
    type M = fn(&mut FinalValidationPermit);
    #[rustfmt::skip]
    let deny: &[(&str, M, &str)] = &[
        ("no auth", |p| p.auth = None, "Missing"),
        ("zero tenant", |p| p.tenant = vec![0; 16], "BadId"),
        ("no target", |p| p.target = None, "Missing"),
        ("unknown target", |p| p.target = Some(PermitTarget { kind: None }), "UnknownVariant"),
        ("execution generation 0", |p| p.exec.as_mut().expect("e").execution_generation = 0, "Zero"),
        ("digest alg 3", |p| p.digest.as_mut().expect("d").alg = 3, "BadCode"),
        ("digest 31 bytes", |p| { p.digest.as_mut().expect("d").value.pop(); }, "Length"),
        ("md5 17 bytes", |p| p.content_md5.push(0), "Length"),
        ("9 checksums", |p| p.checksums = vec![p.checksums[0].clone(); 9], "Length"),
        ("empty checksum value", |p| p.checksums[0].value.clear(), "Length"),
        ("checksum value 65 bytes", |p| p.checksums[0].value = vec![1; 65], "Length"),
        ("non-ascii algorithm", |p| p.checksums[0].algorithm = vec![0xC3, 0xA9], "Length"),
        ("unknown validated bit", |p| p.validated = 0x20, "BadCode"),
        ("issuer generation 0", |p| p.issuer.as_mut().expect("i").generation = 0, "Zero"),
    ];
    for (what, m, name) in deny {
        let mut p = signed();
        m(&mut p);
        let e = permit_mac_input(&p).expect_err(what);
        assert_eq!(e.name(), *name, "{what}: {e:?}");
    }
    // Signing a malformed permit fails and leaves its previous auth in place, never a half-signed one.
    let mut p = unsigned();
    p.content_md5.push(0);
    assert_eq!(
        sign_permit(&mut p, &key()).map_err(ExecError::name),
        Err("Length")
    );
    assert_eq!(p.auth, None);
}

#[test]
fn generated_keys_are_fresh_and_sign() {
    let g = NonZeroU64::new(9).expect("nz");
    let (a, b) = (
        PermitKey::generate(g).expect("rng"),
        PermitKey::generate(g).expect("rng"),
    );
    assert_eq!(a.generation(), g);
    // Two sessions never share a name or a key (2^-128 odds of a false failure).
    assert_ne!(a.key_ref(), b.key_ref());
    assert_ne!(a, b);
    assert_ne!(a.key_ref(), &[0; 16]);
    assert!(format!("{a:?}").contains("<redacted>"));
    // A permit signed with a generated key verifies under it and not under another.
    let mut p = unsigned();
    sign_permit(&mut p, &a).expect("sign");
    assert_eq!(check(&p, &a), Ok(()));
    assert_eq!(check(&p, &b), Err(ExecError::PermitKeyUnknown));
}

#[test]
fn from_slices_takes_exactly_thirty_two_bytes() {
    let g = NonZeroU64::new(3).expect("nz");
    // PRESERVE: 32 bytes make the same key as new().
    assert_eq!(PERMIT_KEY_LEN, 32);
    assert_eq!(
        PermitKey::from_slices(&[0x6B; 16], g, &[0x4B; 32]),
        Some(PermitKey::new([0x6B; 16], g, [0x4B; 32]))
    );
    // DENY: a 0.6-length (16-byte) key, as the XO asked, and every other length.
    assert!(PermitKey::from_slices(&[0x6B; 16], g, &[0x4B; 16]).is_none());
    for len in [0, 1, 16, 31, 33, 64] {
        assert!(
            PermitKey::from_slices(&[0x6B; 16], g, &vec![0x4B; len]).is_none(),
            "{len}"
        );
    }
}

#[test]
fn the_key_is_never_shown_and_lookup_needs_both_name_and_generation() {
    let k = key();
    let shown = format!("{k:?}");
    assert!(!shown.contains("75, 75"), "Debug leaks the key: {shown}");
    assert!(shown.contains("<redacted>"));
    // CT-TEL-03 (SEAM-18 §3.2): NeverEmit, and the key bytes in no text, hex or byte-list form; the name is still shown.
    assert!(nv_stx_telemetry::scope::debug_names_none_of(
        &k,
        &[0x4B; 32]
    ));
    assert!(shown.contains("107, 107"), "{shown}");
    assert!(k.permit_key(&[0x6B; 16], (1 << 33) + 3).is_some());
    assert!(k.permit_key(&[0x6B; 16], (1 << 33) + 2).is_none());
    assert!(k.permit_key(&[0x6C; 16], (1 << 33) + 3).is_none());
    assert!(k.permit_key(&[0x6B; 15], (1 << 33) + 3).is_none());
    // Equality looks at the key bytes as well as the name.
    assert_eq!(k, key());
    assert_ne!(k, PermitKey::new([0x6B; 16], k.generation(), [0x4C; 32]));
}

/// Bit 18 (nv-stx condition 2): the digest algorithm is inside the MAC. PRESERVE: a CRC-32C permit (4-byte value) signs
/// and verifies, its input holding alg 2 then the 4 bytes. DENY: relabelled to alg 1 with its value padded to 32 bytes
/// under the old tag (`Tag`); a 32-byte value under alg 2 cannot be encoded (`Length`); alg 3 (`BadCode`).
#[test]
fn the_digest_alg_is_inside_the_mac() {
    let mut p = unsigned();
    p.digest = Some(Digest {
        alg: exec::DIGEST_CRC32C,
        value: vec![0xE3, 0x06, 0x92, 0x83],
    });
    sign_permit(&mut p, &key()).expect("sign");
    assert_eq!(check(&p, &key()), Ok(()));
    let m = permit_mac_input(&p).expect("input");
    let tail = [0, 0, 0, 2, 0xE3, 0x06, 0x92, 0x83];
    assert!(
        m.windows(tail.len()).any(|w| w == tail),
        "alg ‖ value in the input"
    );
    let mut relabelled = p.clone();
    let d = relabelled.digest.as_mut().expect("digest");
    d.alg = exec::DIGEST_SHA256;
    d.value.resize(32, 0);
    assert_eq!(
        check(&relabelled, &key()).map_err(|e| e.name()),
        Err("PermitTagInvalid")
    );
    let mut long = p.clone();
    long.digest.as_mut().expect("digest").value = vec![0xEE; 32];
    assert_eq!(permit_mac_input(&long).map_err(|e| e.name()), Err("Length"));
    let mut unknown = p;
    unknown.digest.as_mut().expect("digest").alg = 3;
    assert_eq!(
        permit_mac_input(&unknown).map_err(|e| e.name()),
        Err("BadCode")
    );
}
