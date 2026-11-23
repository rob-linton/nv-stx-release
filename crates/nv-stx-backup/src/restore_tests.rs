//! SEAM-24 §3.14 restore planning (S4.18 T4-1a). CT-BAK-28 unit part: the pure plan check V1/V2/V4 over a repository
//! of real `NXBK` objects signed with a fresh P-256 key. ALLOW: a sealed `Full` checkpoint under the operator's anchor
//! plans. DENY: another anchor, a tampered seal, a rejected attempt's manifest, a missing object and a `Full` whose base
//! is not itself are `BAK_REPOSITORY_INTEGRITY`; a foreign tenant, namespace, repository or descriptor is
//! `BAK_SCOPE_MISMATCH` with one uniform reason; an unknown format, capability, code or family and an incremental,
//! encrypted or key-dependent checkpoint are `BAK_SCHEMA_UNSUPPORTED` with each item listed. Also the §3.14.2 state
//! diagram and the plan digest's binding of every input.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use prost::Message as _;

use super::*;
use crate::container::{
    self, Container, ContainerHeader, ENCRYPTION_AES_256_GCM_SEG_V1, FLAG_SIGNED_TRAILER,
    ObjectKind, SIG_ALG_ECDSA_P256_SHA256, SignedTrailer,
};
use crate::verify::P256_SPKI_PREFIX;
use crate::wire;

struct AwsLc;

impl TrailerCrypto for AwsLc {
    fn sha256(&self, b: &[u8]) -> [u8; 32] {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
        d.as_ref().try_into().unwrap()
    }
    fn verify_es256(&self, point: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(msg, sig)
            .is_ok()
    }
}

fn sha(b: &[u8]) -> [u8; 32] {
    AwsLc.sha256(b)
}

const SEQ: u64 = 9;
const CK: [u8; 16] = [0xC9; 16];

/// Where an object says it belongs.
#[derive(Clone, Copy)]
struct Src {
    tenant: [u8; 16],
    namespace: [u8; 16],
    repository: [u8; 16],
}

/// The restore target's tenant and namespace and its policy's repository.
const HOME: Src = Src {
    tenant: [0x11; 16],
    namespace: [0x22; 16],
    repository: [0x33; 16],
};

fn key() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap()
}

fn spki(kp: &EcdsaKeyPair) -> Vec<u8> {
    let mut der = P256_SPKI_PREFIX.to_vec();
    der.extend_from_slice(kp.public_key().as_ref());
    der
}

fn anchor(kp: &EcdsaKeyPair) -> TrustAnchor {
    TrustAnchor::from_spki_der(&spki(kp)).unwrap()
}

fn sign(kp: &EcdsaKeyPair, msg: &[u8]) -> Vec<u8> {
    kp.sign(&aws_lc_rs::rand::SystemRandom::new(), msg)
        .unwrap()
        .as_ref()
        .to_vec()
}

fn header(kind: ObjectKind, flags: u16, src: Src, seq: u64) -> ContainerHeader {
    ContainerHeader {
        kind,
        flags,
        tenant: TenantId::from_bytes(src.tenant).unwrap(),
        namespace: NamespaceId::from_bytes(src.namespace).unwrap(),
        subject: Id128::from_bytes(src.repository).unwrap(),
        checkpoint_seq: seq,
        encryption_code: ENCRYPTION_NONE,
        required_caps: Vec::new(),
        ext: Vec::new(),
    }
}

fn encode(c: &Container) -> Vec<u8> {
    container::encode(c, &sha).unwrap()
}

/// The manifest body of the sealed `Full` at [`SEQ`] of `src`, as T2-1 writes it (unencrypted, no key dependencies,
/// the §3.7.4 families).
fn manifest(src: Src) -> wire::Manifest {
    wire::Manifest {
        repository: src.repository.to_vec(),
        checkpoint_id: CK.to_vec(),
        seq: SEQ,
        kind: 1,
        base_seq: SEQ,
        tenant: src.tenant.to_vec(),
        namespace: src.namespace.to_vec(),
        encryption: Some(wire::Encryption {
            code: u32::from(ENCRYPTION_NONE),
            key_version: 0,
        }),
        families: families::snapshot_families()
            .into_iter()
            .map(u32::from)
            .collect(),
        ..wire::Manifest::default()
    }
}

/// `m` as a signed kind-2 container of `src`, signed by `signer`, its trailer naming `named`.
fn signed_manifest(m: &wire::Manifest, src: Src, signer: &EcdsaKeyPair, named: &[u8]) -> Vec<u8> {
    let h = header(ObjectKind::Manifest, FLAG_SIGNED_TRAILER, src, m.seq);
    let body = m.encode_to_vec();
    let input = container::signing_input(&h, &body, &sha).unwrap();
    encode(&Container {
        header: h,
        body,
        trailer: Some(SignedTrailer {
            alg: SIG_ALG_ECDSA_P256_SHA256,
            signer_spki_sha256: sha(named),
            signature: sign(signer, &input),
        }),
    })
}

/// The acceptance of `ck` at `seq` with `digest`, signed by `signer` over the seal signing input.
fn acceptance(
    seq: u64,
    ck: [u8; 16],
    digest: [u8; 32],
    signer: &EcdsaKeyPair,
    named: &[u8],
) -> wire::Acceptance {
    let mut a = wire::Acceptance {
        checkpoint_id: ck.to_vec(),
        seq,
        barrier_ts: 7,
        manifest_digest: digest.to_vec(),
        accepted_commit_ts: 9,
        signer_spki_sha256: sha(named).to_vec(),
        ..wire::Acceptance::default()
    };
    a.signature = sign(signer, &crate::manifest::seal_signing_input(&a));
    a
}

/// The stored seal (kind 8 at `seq`) whose body is `a`.
fn seal_of(a: &wire::Acceptance, named: &[u8]) -> Vec<u8> {
    encode(&Container {
        header: header(ObjectKind::Seal, FLAG_SIGNED_TRAILER, HOME, a.seq),
        body: a.encode_to_vec(),
        trailer: Some(SignedTrailer {
            alg: SIG_ALG_ECDSA_P256_SHA256,
            signer_spki_sha256: sha(named),
            signature: a.signature.clone(),
        }),
    })
}

fn descriptor(src: Src) -> Vec<u8> {
    encode(&Container {
        header: header(ObjectKind::Repository, 0, src, 0),
        body: b"repository descriptor".to_vec(),
        trailer: None,
    })
}

fn digest_of(m: &wire::Manifest) -> [u8; 32] {
    crate::manifest::commitment(&crate::manifest::strip(m), &sha)
}

/// The three objects a plan reads.
struct Repo {
    seal: Vec<u8>,
    manifest: Vec<u8>,
    descriptor: Vec<u8>,
}

/// A repository of `src` whose seal at [`SEQ`] accepts `m`, everything signed by `op`.
fn repo_of(op: &EcdsaKeyPair, m: &wire::Manifest, src: Src) -> Repo {
    let der = spki(op);
    let ck: [u8; 16] = m.checkpoint_id.as_slice().try_into().unwrap();
    Repo {
        seal: seal_of(&acceptance(SEQ, ck, digest_of(m), op, &der), &der),
        manifest: signed_manifest(m, src, op, &der),
        descriptor: descriptor(src),
    }
}

fn input<'a>(r: &'a Repo, a: &'a TrustAnchor, target: Src) -> PlanInput<'a> {
    PlanInput {
        seq: SEQ,
        seal: Some(&r.seal),
        manifest: Some(&r.manifest),
        descriptor: Some(&r.descriptor),
        anchor: a,
        tenant: TenantId::from_bytes(target.tenant).unwrap(),
        namespace: NamespaceId::from_bytes(target.namespace).unwrap(),
        repository: RepositoryId::from_bytes(target.repository).unwrap(),
        crypto: &AwsLc,
    }
}

fn plan(r: &Repo, a: &TrustAnchor) -> Result<Plan, PlanRefusal> {
    check_plan(input(r, a, HOME))
}

fn refused(r: Result<Plan, PlanRefusal>) -> PlanRefusal {
    r.expect_err("the plan must be refused")
}

/// `bytes` (an unsigned or signed container) after `f` patched its header, the header CRC and the digest re-sealed.
fn repatched(bytes: &[u8], f: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let hl = usize::from(u16::from_be_bytes([bytes[8], bytes[9]]));
    let mut b = bytes[..bytes.len() - 32].to_vec();
    f(&mut b);
    let crc = nv_stx_format::crc32c::crc32c(&b[..hl - 4]);
    b[hl - 4..hl].copy_from_slice(&crc.to_be_bytes());
    let d = sha(&b);
    b.extend_from_slice(&d);
    b
}

/// An unsigned container with no caps and no TLVs (`header_len` 80) re-encoded listing required capability `cap`.
fn with_capability(bytes: &[u8], cap: u16) -> Vec<u8> {
    assert_eq!(u16::from_be_bytes([bytes[8], bytes[9]]), 80);
    let mut b = bytes[..70].to_vec();
    b[8..10].copy_from_slice(&82u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&cap.to_be_bytes());
    b.extend_from_slice(&bytes[72..76]);
    let crc = nv_stx_format::crc32c::crc32c(&b);
    b.extend_from_slice(&crc.to_be_bytes());
    b.extend_from_slice(&bytes[80..bytes.len() - 32]);
    let d = sha(&b);
    b.extend_from_slice(&d);
    b
}

fn assert_integrity(r: &PlanRefusal, object: Option<RepositoryObject>) {
    assert_eq!(r.code, PlanCode::RepositoryIntegrity, "{r:?}");
    assert_eq!(r.code.as_str(), "BAK_REPOSITORY_INTEGRITY");
    assert_eq!(r.object, object, "{r:?}");
    assert!(r.unsupported.is_empty(), "{r:?}");
}

/// V2 refusals are uniform: one code, one reason, no object and nothing listed.
fn assert_scope_mismatch(r: &PlanRefusal) {
    assert_eq!(r.code, PlanCode::ScopeMismatch, "{r:?}");
    assert_eq!(r.code.as_str(), "BAK_SCOPE_MISMATCH");
    assert_eq!(r.reason, SCOPE_MISMATCH_REASON);
    assert_eq!(r.object, None);
    assert!(r.unsupported.is_empty());
}

fn assert_unsupported(r: &PlanRefusal, items: &[&str]) {
    assert_eq!(r.code, PlanCode::SchemaUnsupported, "{r:?}");
    assert_eq!(r.code.as_str(), "BAK_SCHEMA_UNSUPPORTED");
    assert_eq!(r.unsupported, items, "{r:?}");
}

/// CT-BAK-28 ALLOW: the seal of seq 9 verifies under the anchor, names the checkpoint whose manifest key the reader
/// derives, and the plan is that sealed `Full`.
#[test]
fn ct_bak_28_allow_a_sealed_full_checkpoint_under_the_anchor_plans() {
    let op = key();
    let a = anchor(&op);
    let m = manifest(HOME);
    let r = repo_of(&op, &m, HOME);
    let sealed = read_seal(SEQ, &r.seal, &a, &AwsLc).unwrap();
    let ck = CheckpointId::from_bytes(CK).unwrap();
    assert_eq!(sealed.checkpoint, ck);
    assert_eq!(
        verify::manifest_key(SEQ, &sealed.checkpoint),
        "ckpt/0000000000000009-c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9.mf"
    );
    let p = plan(&r, &a).unwrap();
    assert_eq!(
        p,
        Plan {
            seq: SEQ,
            checkpoint_id: ck,
            manifest_digest: digest_of(&m),
            base_seq: SEQ,
            profile_version: 0,
            key_dependencies: 0,
            stored_bytes: 0,
        }
    );
    assert_eq!(p.manifest_digest, sealed.manifest_digest);
}

/// CT-BAK-28 DENY (wrong trust anchor): a repository signed by another key, whether its trailers name that key or the
/// anchor, is refused at the seal.
#[test]
fn ct_bak_28_deny_another_anchor_is_repository_integrity() {
    let op = key();
    let other = key();
    let r = repo_of(&op, &manifest(HOME), HOME);
    let e = refused(plan(&r, &anchor(&other)));
    assert_integrity(&e, Some(RepositoryObject::Seal));
    // a forger names the anchor's SPKI but cannot sign under it
    let der = spki(&op);
    let m = manifest(HOME);
    let forged = Repo {
        seal: seal_of(&acceptance(SEQ, CK, digest_of(&m), &other, &der), &der),
        manifest: signed_manifest(&m, HOME, &other, &der),
        descriptor: descriptor(HOME),
    };
    assert_integrity(
        &refused(plan(&forged, &anchor(&op))),
        Some(RepositoryObject::Seal),
    );
    // a good seal with a manifest signed by another key
    let mixed = Repo {
        manifest: signed_manifest(&m, HOME, &other, &spki(&other)),
        ..repo_of(&op, &m, HOME)
    };
    assert_integrity(
        &refused(plan(&mixed, &anchor(&op))),
        Some(RepositoryObject::Manifest),
    );
}

/// CT-BAK-28 DENY (broken chain): a flipped stored byte, a header changed with the digest re-sealed, an acceptance
/// changed after signing, a seal of another sequence and a container that is no acceptance are each refused at the
/// seal, never planned. None is reported as unsupported.
#[test]
fn ct_bak_28_deny_a_tampered_seal_is_repository_integrity() {
    let op = key();
    let der = spki(&op);
    let a = anchor(&op);
    let m = manifest(HOME);
    let good = repo_of(&op, &m, HOME);
    let mut flipped = good.seal.clone();
    let at = flipped.len() - 50;
    flipped[at] ^= 0x01;
    // the header CRC no longer matches (digest re-sealed, CRC not)
    let mut crc_broken = good.seal[..good.seal.len() - 32].to_vec();
    crc_broken[40] ^= 0x01;
    let d = sha(&crc_broken);
    crc_broken.extend_from_slice(&d);
    // the acceptance's manifest digest changed after it was signed
    let mut acc = acceptance(SEQ, CK, digest_of(&m), &op, &der);
    acc.manifest_digest[0] ^= 0x01;
    let resigned_body = seal_of(&acc, &der);
    // the seal of sequence 10 read under seq 9's key
    let seq10 = seal_of(&acceptance(10, CK, digest_of(&m), &op, &der), &der);
    // an acceptance naming no checkpoint
    let no_ck = seal_of(&acceptance(SEQ, [0; 16], digest_of(&m), &op, &der), &der);
    for (name, seal) in [
        ("flipped", flipped),
        ("crc", crc_broken),
        ("body", resigned_body),
        ("seq", seq10),
        ("no-ck", no_ck),
    ] {
        let r = Repo {
            seal: seal.clone(),
            ..repo_of(&op, &m, HOME)
        };
        let e = refused(plan(&r, &a));
        assert_integrity(&e, Some(RepositoryObject::Seal));
        assert_eq!(read_seal(SEQ, &seal, &a, &AwsLc), Err(e), "{name}");
    }
}

/// CT-BAK-28 DENY (broken chain): the seal accepted checkpoint 0xC9..; a manifest of another attempt at the same
/// sequence (0xCA..), a manifest of the accepted attempt whose content differs from the sealed digest and a manifest
/// of another sequence are each refused, though each is signed by the anchor.
#[test]
fn ct_bak_28_deny_a_rejected_attempts_manifest_is_repository_integrity() {
    let op = key();
    let der = spki(&op);
    let a = anchor(&op);
    let accepted = manifest(HOME);
    let good = repo_of(&op, &accepted, HOME);
    let other_attempt = wire::Manifest {
        checkpoint_id: vec![0xCA; 16],
        ..accepted.clone()
    };
    let other_content = wire::Manifest {
        policy_generation: 2,
        ..accepted.clone()
    };
    let other_seq = wire::Manifest {
        seq: 10,
        base_seq: 10,
        ..accepted.clone()
    };
    for m in [other_attempt, other_content, other_seq] {
        let r = Repo {
            seal: good.seal.clone(),
            manifest: signed_manifest(&m, HOME, &op, &der),
            descriptor: good.descriptor.clone(),
        };
        assert_integrity(&refused(plan(&r, &a)), Some(RepositoryObject::Manifest));
    }
}

/// CT-BAK-28 DENY: a missing seal, manifest or descriptor is V1.
#[test]
fn ct_bak_28_deny_a_missing_object_is_repository_integrity() {
    let op = key();
    let a = anchor(&op);
    let r = repo_of(&op, &manifest(HOME), HOME);
    let mut i = input(&r, &a, HOME);
    i.seal = None;
    assert_integrity(&refused(check_plan(i)), Some(RepositoryObject::Seal));
    let mut i = input(&r, &a, HOME);
    i.manifest = None;
    assert_integrity(&refused(check_plan(i)), Some(RepositoryObject::Manifest));
    let mut i = input(&r, &a, HOME);
    i.descriptor = None;
    assert_integrity(&refused(check_plan(i)), Some(RepositoryObject::Descriptor));
}

/// CT-BAK-28 DENY: a sealed `Full` whose `base_seq` is not its own sequence is V1 (a `Full` has no base).
#[test]
fn ct_bak_28_deny_a_full_whose_base_is_not_itself_is_repository_integrity() {
    let op = key();
    let m = wire::Manifest {
        base_seq: 8,
        ..manifest(HOME)
    };
    let e = refused(plan(&repo_of(&op, &m, HOME), &anchor(&op)));
    assert_integrity(&e, Some(RepositoryObject::Manifest));
}

/// CT-BAK-28 DENY (foreign repository): a repository of another namespace or tenant, sealed and signed by the anchor,
/// is refused for this namespace, with the one uniform reason.
#[test]
fn ct_bak_28_deny_a_foreign_namespace_manifest_is_scope_mismatch() {
    let op = key();
    let a = anchor(&op);
    let other_ns = Src {
        namespace: [0x99; 16],
        ..HOME
    };
    let other_tenant = Src {
        tenant: [0x98; 16],
        ..HOME
    };
    for src in [other_ns, other_tenant] {
        // the whole repository is the other namespace's
        assert_scope_mismatch(&refused(plan(&repo_of(&op, &manifest(src), src), &a)));
        // the descriptor is ours, the sealed manifest another namespace's
        let r = Repo {
            descriptor: descriptor(HOME),
            ..repo_of(&op, &manifest(src), src)
        };
        assert_scope_mismatch(&refused(plan(&r, &a)));
        // our repository, restored into the other namespace
        let r = repo_of(&op, &manifest(HOME), HOME);
        assert_scope_mismatch(&refused(check_plan(input(&r, &a, src))));
    }
}

/// CT-BAK-28 DENY (foreign repository): another repository's descriptor, and a repository other than the policy's,
/// are refused with the same uniform reason as a foreign namespace.
#[test]
fn ct_bak_28_deny_another_repositorys_descriptor_is_scope_mismatch() {
    let op = key();
    let a = anchor(&op);
    let theirs = Src {
        repository: [0x44; 16],
        ..HOME
    };
    let r = Repo {
        descriptor: descriptor(theirs),
        ..repo_of(&op, &manifest(HOME), HOME)
    };
    let by_descriptor = refused(plan(&r, &a));
    assert_scope_mismatch(&by_descriptor);
    // the policy names another repository than the one read
    let r = repo_of(&op, &manifest(HOME), HOME);
    let by_policy = refused(check_plan(input(&r, &a, theirs)));
    assert_scope_mismatch(&by_policy);
    // no disclosure: the refusals are indistinguishable
    assert_eq!(by_descriptor, by_policy);
}

/// CT-BAK-28 DENY (unknown schema): a manifest of format 2.0, a descriptor listing a required capability, of an
/// unknown encryption code or of an unknown object kind are each V4 with the item listed; never read as none.
#[test]
fn ct_bak_28_deny_an_unknown_format_or_capability_is_schema_unsupported() {
    let op = key();
    let a = anchor(&op);
    let good = repo_of(&op, &manifest(HOME), HOME);
    let format2 = Repo {
        manifest: repatched(&good.manifest, |b| b[5] = 2),
        ..repo_of(&op, &manifest(HOME), HOME)
    };
    let e = refused(plan(&format2, &a));
    assert_unsupported(&e, &["format 2.0"]);
    assert_eq!(e.object, Some(RepositoryObject::Manifest));
    let cases: [(Vec<u8>, &str); 3] = [
        (
            with_capability(&good.descriptor, 0x0001),
            "required capability 0x0001",
        ),
        (
            repatched(&good.descriptor, |b| {
                b[68..70].copy_from_slice(&[0x02, 0x02])
            }),
            "encryption 0x0202",
        ),
        // main's #3614 took kind 13 (EnvelopePart): 14 is the first unknown kind
        (repatched(&good.descriptor, |b| b[4] = 14), "object kind 14"),
    ];
    for (descriptor, item) in cases {
        let r = Repo {
            descriptor,
            ..repo_of(&op, &manifest(HOME), HOME)
        };
        let e = refused(plan(&r, &a));
        assert_unsupported(&e, &[item]);
        assert_eq!(e.object, Some(RepositoryObject::Descriptor));
    }
    // a seal of format 2.0 is unsupported too
    let r = Repo {
        seal: repatched(&good.seal, |b| b[5] = 2),
        ..repo_of(&op, &manifest(HOME), HOME)
    };
    assert_unsupported(&refused(plan(&r, &a)), &["format 2.0"]);
}

/// CT-BAK-28 / CT-BAK-46 DENY: a sealed manifest listing a family §3.7.4 holds (0x08), excludes (0x0B), does not name
/// (0x1B) or that is no family byte (0x100) is V4, each listed.
#[test]
fn ct_bak_28_deny_a_family_outside_3_7_4_is_schema_unsupported() {
    let op = key();
    let mut m = manifest(HOME);
    m.families.extend([0x08, 0x0B, 0x1B, 0x100]);
    let e = refused(plan(&repo_of(&op, &m, HOME), &anchor(&op)));
    assert_unsupported(
        &e,
        &[
            "md family 0x08",
            "md family 0x0b",
            "md family 0x1b",
            "md family 0x100",
        ],
    );
    assert_eq!(e.object, None);
}

/// CT-BAK-28 DENY (T4-1 restores unencrypted `Full`s only): an incremental checkpoint, an encrypted backup, a key
/// dependency, an absent encryption and an unknown checkpoint kind are V4; together, every one is listed.
#[test]
fn ct_bak_28_deny_incremental_or_encrypted_is_schema_unsupported() {
    let op = key();
    let a = anchor(&op);
    let incremental = wire::Manifest {
        kind: 2,
        base_seq: 3,
        ..manifest(HOME)
    };
    let encrypted = wire::Manifest {
        encryption: Some(wire::Encryption {
            code: u32::from(ENCRYPTION_AES_256_GCM_SEG_V1),
            key_version: 4,
        }),
        ..manifest(HOME)
    };
    let keyed = wire::Manifest {
        key_dependencies: vec![wire::KeyDep {
            security_domain: vec![0x22; 16],
            purpose: 6,
            key_id: vec![0x55; 16],
            key_version: 4,
            ..Default::default()
        }],
        ..manifest(HOME)
    };
    let absent = wire::Manifest {
        encryption: None,
        ..manifest(HOME)
    };
    let unknown_kind = wire::Manifest {
        kind: 7,
        ..manifest(HOME)
    };
    for (m, item) in [
        (incremental.clone(), "checkpoint kind incremental"),
        (encrypted, "backup encryption 0x0203"),
        (keyed.clone(), "key dependencies (1)"),
        (absent, "backup encryption absent"),
        (unknown_kind, "checkpoint kind 7"),
    ] {
        assert_unsupported(&refused(plan(&repo_of(&op, &m, HOME), &a)), &[item]);
    }
    let all = wire::Manifest {
        encryption: Some(wire::Encryption {
            code: u32::from(ENCRYPTION_AES_256_GCM_SEG_V1),
            key_version: 4,
        }),
        key_dependencies: keyed.key_dependencies,
        ..incremental
    };
    assert_unsupported(
        &refused(plan(&repo_of(&op, &all, HOME), &a)),
        &[
            "checkpoint kind incremental",
            "backup encryption 0x0203",
            "key dependencies (1)",
        ],
    );
}

/// CT-BAK-28 (S4.18 T4-3f-2a item 4 lifts T4-3b's V4 for plaintext records): ALLOW a checkpoint whose inventory lists
/// plaintext data records plans (staging writes their bytes); DENY an encrypted one (key dependencies or envelopes:
/// T4-3f-2c), refused at planning so nothing is staged.
#[test]
fn ct_bak_28_t43f2_v4_plaintext_records_plan_encrypted_records_refused() {
    let op = key();
    let a = anchor(&op);
    let m = wire::Manifest {
        inventory: Some(wire::Inventory {
            records: 3,
            stored_bytes: 4096,
            ..Default::default()
        }),
        ..manifest(HOME)
    };
    // ALLOW: plaintext records are no V4 item now
    assert!(plan(&repo_of(&op, &m, HOME), &a).is_ok());
    // DENY: the same records under an envelope set (encrypted records wait for T4-3f-2c)
    let enc = wire::Manifest {
        envelopes: Some(wire::Envelopes {
            records: 3,
            ..Default::default()
        }),
        ..m
    };
    assert_unsupported(
        &refused(plan(&repo_of(&op, &enc, HOME), &a)),
        &["encrypted inventory records (3)"],
    );
}

/// CT-BAK-28 ALLOW (S4.18 T4-3f-2a): a checkpoint without records plans with an empty record plan.
#[test]
fn ct_bak_28_t43f2_allow_record_plan_of_a_checkpoint_without_records() {
    let op = key();
    let a = anchor(&op);
    let repo = repo_of(&op, &manifest(HOME), HOME);
    let (p, parts, records) = check_stage_plan(input(&repo, &a, HOME)).unwrap();
    assert!(parts.is_empty());
    assert_eq!(p, plan(&repo, &a).unwrap());
    assert_eq!(records, crate::restore_records::RecordPlan::default());
}

/// DENY (S4.18 T4-3f, the SEAM-24 owner's Q-3; replaces T4-3e's D2 interim refusal): an inventory whose records and
/// stored bytes disagree (stored bytes with no records, or records with no stored bytes) is not one an accepted
/// checkpoint signed: refused at planning (create and validate) as BAK_REPOSITORY_INTEGRITY, so a recorded estimate of 0
/// always means no records.
#[test]
fn t43f_deny_inventory_bytes_and_records_disagree_integrity() {
    let op = key();
    let a = anchor(&op);
    for (records, stored_bytes) in [(0, 4096), (3, 0)] {
        let m = wire::Manifest {
            inventory: Some(wire::Inventory {
                records,
                stored_bytes,
                ..Default::default()
            }),
            ..manifest(HOME)
        };
        assert_integrity(
            &refused(plan(&repo_of(&op, &m, HOME), &a)),
            Some(RepositoryObject::Manifest),
        );
    }
}

/// CT-BAK-28 ALLOW (S4.18 T4-3b): an inventory of zero records, as T2-1 writes it, still plans.
#[test]
fn ct_bak_28_t43b_allow_zero_inventory_plans() {
    let op = key();
    let a = anchor(&op);
    let m = wire::Manifest {
        inventory: Some(wire::Inventory {
            merkle_root: vec![0; 32],
            ..Default::default()
        }),
        ..manifest(HOME)
    };
    let p = plan(&repo_of(&op, &m, HOME), &a).unwrap();
    // (S4.18 T4-3f) an empty inventory carries an explicit estimate of 0
    assert_eq!((p.seq, p.stored_bytes), (SEQ, 0));
}

const ALL_STATES: [RestoreState; 10] = [
    RestoreState::Planning,
    RestoreState::Planned,
    RestoreState::Validated,
    RestoreState::Staging,
    RestoreState::Staged,
    RestoreState::Verified,
    RestoreState::Promoting,
    RestoreState::Completed,
    RestoreState::Failed,
    RestoreState::Aborted,
];

/// The §3.14.2 diagram: every pair of states is admitted exactly when it is an edge; abort before promotion only;
/// `Failed`, `Aborted` and `Completed` end the restore.
#[test]
fn t41_restore_transitions_follow_the_3_14_2_diagram() {
    use RestoreState as S;
    let edges = [
        (S::Planning, S::Planned),
        (S::Planning, S::Failed),
        (S::Planned, S::Validated),
        (S::Planned, S::Failed),
        (S::Validated, S::Staging),
        (S::Staging, S::Staged),
        (S::Staging, S::Staging),
        (S::Staged, S::Verified),
        (S::Staging, S::Failed),
        (S::Staged, S::Failed),
        (S::Planning, S::Aborted),
        (S::Planned, S::Aborted),
        (S::Validated, S::Aborted),
        (S::Staging, S::Aborted),
        (S::Staged, S::Aborted),
        (S::Verified, S::Aborted),
        (S::Verified, S::Promoting),
        (S::Promoting, S::Promoting),
        (S::Promoting, S::Completed),
        (S::Completed, S::Completed),
    ];
    let mut admitted = 0;
    for from in ALL_STATES {
        for to in ALL_STATES {
            let want = edges.contains(&(from, to));
            let got = from.check_transition(to);
            if want {
                admitted += 1;
                assert_eq!(got, Ok(()), "{from:?} -> {to:?}");
            } else {
                assert_eq!(
                    got,
                    Err(IllegalTransition { from, to }),
                    "{from:?} -> {to:?}"
                );
            }
        }
    }
    assert_eq!(admitted, edges.len());
    let abortable = [
        S::Planning,
        S::Planned,
        S::Validated,
        S::Staging,
        S::Staged,
        S::Verified,
    ];
    for s in ALL_STATES {
        assert_eq!(s.can_abort(), abortable.contains(&s), "{s:?}");
        assert_eq!(
            s.is_terminal(),
            matches!(s, S::Completed | S::Failed | S::Aborted),
            "{s:?}"
        );
        // a terminal state is never abortable and never leaves for another state
        if s.is_terminal() {
            assert!(!s.can_abort());
            assert!(
                ALL_STATES
                    .iter()
                    .filter(|t| **t != s)
                    .all(|t| s.check_transition(*t).is_err())
            );
        }
    }
}

/// The plan digest is the SHA-256 of the fixed-width, domain-tagged layout, and changes when any bound input does.
#[test]
fn t41_plan_digest_changes_when_any_input_changes() {
    let rd = RestoreId::from_bytes([0xD1; 16]).unwrap();
    let p = Plan {
        seq: SEQ,
        checkpoint_id: CheckpointId::from_bytes(CK).unwrap(),
        manifest_digest: [0x4D; 32],
        base_seq: SEQ,
        profile_version: 3,
        key_dependencies: 0,
        stored_bytes: 0,
    };
    let anchor_sha = [0xA5; 32];
    let base = plan_digest(&rd, &p, TargetMode::Replace, &anchor_sha, &sha);
    let input = plan_digest_input(&rd, &p, TargetMode::Replace, &anchor_sha);
    assert_eq!(input.len(), PLAN_DIGEST_INPUT_LEN);
    assert_eq!(base, sha(&input));
    let t = PLAN_DIGEST_TAG.len();
    assert_eq!(&input[..t], b"nv-stx restore-plan v1");
    assert_eq!(&input[t..t + 16], &[0xD1; 16]);
    assert_eq!(&input[t + 16..t + 24], &SEQ.to_be_bytes());
    assert_eq!(&input[t + 24..t + 40], &CK);
    assert_eq!(&input[t + 40..t + 72], &[0x4D; 32]);
    assert_eq!(input[t + 72], 1);
    assert_eq!(&input[t + 73..], &[0xA5; 32]);

    let rd2 = RestoreId::from_bytes([0xD2; 16]).unwrap();
    let mut changed = vec![
        plan_digest(&rd2, &p, TargetMode::Replace, &anchor_sha, &sha),
        plan_digest(&rd, &p, TargetMode::Rollback, &anchor_sha, &sha),
        plan_digest(&rd, &p, TargetMode::Replace, &[0xA6; 32], &sha),
    ];
    for q in [
        Plan { seq: 10, ..p },
        Plan {
            checkpoint_id: CheckpointId::from_bytes([0xCA; 16]).unwrap(),
            ..p
        },
        Plan {
            manifest_digest: [0x4E; 32],
            ..p
        },
    ] {
        changed.push(plan_digest(&rd, &q, TargetMode::Replace, &anchor_sha, &sha));
    }
    for d in &changed {
        assert_ne!(*d, base);
    }
    changed.push(base);
    changed.sort_unstable();
    changed.dedup();
    assert_eq!(
        changed.len(),
        7,
        "every input change gives a distinct digest"
    );
}

/// (S4.18 T4-2) The plan carries the manifest's profile version and key-dependency count, and the digest input stays
/// the T4-1 layout (neither new field is bound into it).
#[test]
fn t42_plan_carries_the_manifest_profile_version() {
    let op = key();
    let a = anchor(&op);
    let m = wire::Manifest {
        profile_version: 5,
        ..manifest(HOME)
    };
    let p = plan(&repo_of(&op, &m, HOME), &a).unwrap();
    assert_eq!(p.profile_version, 5);
    assert_eq!(p.key_dependencies, 0);
    let rd = RestoreId::from_bytes([0xD1; 16]).unwrap();
    let other = Plan {
        profile_version: 6,
        key_dependencies: 1,
        ..p
    };
    assert_eq!(
        plan_digest_input(&rd, &p, TargetMode::Replace, &[0xA5; 32]),
        plan_digest_input(&rd, &other, TargetMode::Replace, &[0xA5; 32])
    );
}

fn validation(plan: Plan) -> ValidationInput {
    ValidationInput {
        plan,
        target_profile_version: plan.profile_version,
        target_baseline: true,
        storage_admitted: true,
    }
}

fn a_plan() -> Plan {
    Plan {
        seq: SEQ,
        checkpoint_id: CheckpointId::from_bytes(CK).unwrap(),
        manifest_digest: [0x4D; 32],
        base_seq: SEQ,
        profile_version: 4,
        key_dependencies: 0,
        stored_bytes: 0,
    }
}

/// CT-BAK-28 V3 ALLOW / DENY (the SEAM-24 owner's ruling R-b): the same profile version into a baseline namespace
/// passes; another profile version, or a target that is not TrustedInfrastructure, is BAK_TRUST_CLASS_MISMATCH.
#[test]
fn ct_bak_28_v3_profile_and_trust_class() {
    assert_eq!(check_validation(validation(a_plan())), Ok(()));
    for target_profile_version in [3, 5, 0] {
        let i = ValidationInput {
            target_profile_version,
            ..validation(a_plan())
        };
        assert_eq!(check_validation(i), Err(ValidationCode::TrustClassMismatch));
    }
    let confidential = ValidationInput {
        target_baseline: false,
        ..validation(a_plan())
    };
    assert_eq!(
        check_validation(confidential),
        Err(ValidationCode::TrustClassMismatch)
    );
    assert_eq!(
        ValidationCode::TrustClassMismatch.as_str(),
        "BAK_TRUST_CLASS_MISMATCH"
    );
}

/// CT-BAK-28 V6 ALLOW / DENY (ruling R-d): storage's own admission gates validation.
#[test]
fn ct_bak_28_v6_storage_admission() {
    let denied = ValidationInput {
        storage_admitted: false,
        ..validation(a_plan())
    };
    assert_eq!(
        check_validation(denied),
        Err(ValidationCode::TargetNotAdmitted)
    );
    assert_eq!(
        ValidationCode::TargetNotAdmitted.as_str(),
        "BAK_TARGET_NOT_ADMITTED"
    );
    assert_eq!(check_validation(validation(a_plan())), Ok(()));
    // V3 runs first: a profile mismatch on an unadmitted target is still the V3 refusal
    let both = ValidationInput {
        target_profile_version: 9,
        storage_admitted: false,
        ..validation(a_plan())
    };
    assert_eq!(
        check_validation(both),
        Err(ValidationCode::TrustClassMismatch)
    );
}

/// CT-BAK-28 V5 (defense in depth): a plan listing a key dependency is refused, never sent to a KMS.
#[test]
fn ct_bak_28_v5_refuses_key_dependencies() {
    let keyed = Plan {
        key_dependencies: 1,
        ..a_plan()
    };
    assert_eq!(
        check_validation(validation(keyed)),
        Err(ValidationCode::SchemaUnsupported)
    );
    assert_eq!(
        ValidationCode::SchemaUnsupported.as_str(),
        "BAK_SCHEMA_UNSUPPORTED"
    );
}

/// The stage fence's §3.3 payload: 56 bytes, big-endian generation, round-trips; zero IDs, generation 0 and other
/// lengths are refused.
#[test]
fn t42_stage_fence_payload_round_trips() {
    let f = StageFence {
        restore: RestoreId::from_bytes([0xD1; 16]).unwrap(),
        plan_digest: [0x5E; 32],
        generation: NonZeroU64::new(0x0102_0304_0506_0708).unwrap(),
    };
    let b = f.handle_payload();
    assert_eq!(b.len(), STAGE_FENCE_PAYLOAD_LEN);
    assert_eq!(STAGE_FENCE_PAYLOAD_LEN, 56);
    assert_eq!(&b[..16], &[0xD1; 16]);
    assert_eq!(&b[16..48], &[0x5E; 32]);
    assert_eq!(&b[48..], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(StageFence::from_payload(&b), Ok(f));
    assert_eq!(
        StageFence::from_payload(&b[..55]),
        Err(StageFenceError::Length)
    );
    let mut long = b.to_vec();
    long.push(0);
    assert_eq!(
        StageFence::from_payload(&long),
        Err(StageFenceError::Length)
    );
    let mut zero_id = b;
    zero_id[..16].fill(0);
    assert_eq!(
        StageFence::from_payload(&zero_id),
        Err(StageFenceError::ZeroId)
    );
    let mut zero_g = b;
    zero_g[48..].fill(0);
    assert_eq!(
        StageFence::from_payload(&zero_g),
        Err(StageFenceError::ZeroGeneration)
    );
}

/// The stage fence (ruling R-c): only the record's own generation and plan, in Staging, are current; a stale
/// generation, another plan or another state is refused.
#[test]
fn t42_stage_fence_refuses_a_stale_generation() {
    let g1 = StageFence {
        restore: RestoreId::from_bytes([0xD1; 16]).unwrap(),
        plan_digest: [0x5E; 32],
        generation: NonZeroU64::new(1).unwrap(),
    };
    assert!(g1.is_current(RestoreState::Staging, 1, &[0x5E; 32]));
    assert!(!g1.is_current(RestoreState::Staging, 2, &[0x5E; 32]));
    assert!(!g1.is_current(RestoreState::Staging, 1, &[0x5F; 32]));
    for s in ALL_STATES {
        if s != RestoreState::Staging {
            assert!(!g1.is_current(s, 1, &[0x5E; 32]), "{s:?}");
        }
    }
}

/// (T4-2) The resume edge Staging -> Staging exists, and nothing goes back from Staging to Validated or Planned.
#[test]
fn t42_staging_resumes_and_never_goes_back() {
    use RestoreState as S;
    assert_eq!(S::Staging.check_transition(S::Staging), Ok(()));
    assert_eq!(S::Validated.check_transition(S::Staging), Ok(()));
    for back in [S::Validated, S::Planned, S::Planning] {
        assert!(S::Staging.check_transition(back).is_err(), "{back:?}");
    }
    assert!(S::Validated.check_transition(S::Validated).is_err());
}

/// (T4-2, ruling R-a) start moves 0 → 1 and g → g + 1, and refuses to wrap at the maximum.
#[test]
fn t42_next_stage_generation_never_wraps() {
    assert_eq!(next_stage_generation(0).unwrap().get(), 1);
    assert_eq!(next_stage_generation(1).unwrap().get(), 2);
    assert_eq!(next_stage_generation(u64::MAX - 1).unwrap().get(), u64::MAX);
    assert_eq!(
        next_stage_generation(u64::MAX),
        Err(DomainError::GenerationOverflow)
    );
}

fn receipt(key: String, size: u64, sha256: Vec<u8>) -> wire::Receipt {
    wire::Receipt {
        key,
        size,
        sha256,
        ..wire::Receipt::default()
    }
}

/// (T4-3d, ruling Q-1 (B)) ALLOW: the verified manifest's snapshot parts, each at its exact key, come back with the
/// plan check_plan gives.
#[test]
fn t43d_stage_plan_lists_the_manifests_snapshot_parts() {
    let op = key();
    let a = anchor(&op);
    let ck = CheckpointId::from_bytes(CK).unwrap();
    let mut m = manifest(HOME);
    m.snapshot_parts = vec![
        receipt(verify::snapshot_part_key(SEQ, &ck, 0), 100, vec![0xA0; 32]),
        receipt(verify::snapshot_part_key(SEQ, &ck, 1), 7, vec![0xA1; 32]),
    ];
    let r = repo_of(&op, &m, HOME);
    let (p, parts, records) = check_stage_plan(input(&r, &a, HOME)).unwrap();
    assert_eq!(records, crate::restore_records::RecordPlan::default());
    assert_eq!(p, plan(&r, &a).unwrap());
    assert_eq!(
        parts,
        vec![
            crate::restore_stage::StagePart {
                index: 0,
                key: "snap/0000000000000009-c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9/00000000.sp".into(),
                size: 100,
                sha256: [0xA0; 32],
            },
            crate::restore_stage::StagePart {
                index: 1,
                key: "snap/0000000000000009-c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9/00000001.sp".into(),
                size: 7,
                sha256: [0xA1; 32],
            },
        ]
    );
}

/// (T4-3d, nv-stx7's Q-6) DENY: a part entry out of place, of another key, empty, over the read cap or without a
/// 32-byte digest is repository integrity, and nothing is listed.
#[test]
fn t43d_stage_plan_refuses_a_part_entry_it_cannot_read() {
    let op = key();
    let a = anchor(&op);
    let ck = CheckpointId::from_bytes(CK).unwrap();
    let k = |i| verify::snapshot_part_key(SEQ, &ck, i);
    let cap = crate::restore_stage::PART_READ_MAX as u64;
    for (why, parts) in [
        ("index 1 first", vec![receipt(k(1), 1, vec![1; 32])]),
        (
            "an inventory key",
            vec![receipt(
                verify::inventory_part_key(SEQ, &ck, 0),
                1,
                vec![1; 32],
            )],
        ),
        ("empty", vec![receipt(k(0), 0, vec![1; 32])]),
        ("over the cap", vec![receipt(k(0), cap + 1, vec![1; 32])]),
        ("short digest", vec![receipt(k(0), 1, vec![1; 31])]),
    ] {
        let mut m = manifest(HOME);
        m.snapshot_parts = parts;
        let r = repo_of(&op, &m, HOME);
        let e = check_stage_plan(input(&r, &a, HOME)).expect_err(why);
        assert_integrity(&e, Some(RepositoryObject::Manifest));
    }
    // the cap itself is admitted
    let mut m = manifest(HOME);
    m.snapshot_parts = vec![receipt(k(0), cap, vec![1; 32])];
    let r = repo_of(&op, &m, HOME);
    assert!(check_stage_plan(input(&r, &a, HOME)).is_ok());
}
