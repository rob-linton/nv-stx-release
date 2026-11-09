//! `nv-stx-kms backup export` process tests (S4.14 slice 2; SEAM-22 §3.21, INV-KMS-13). The state is a genesis of the
//! product store written with kms-core's public store API (2-of-3 officers, ARR split with Shamir, an AuSK-signed
//! unseal manifest at `unseal/manifest.v1`, the AuSK sealed in the store, two namespaces, a rotated lineage whose v1 is
//! revoked). Officer shares are 0600 files the shell opens onto descriptors 3.. for the built binary, so the binary
//! reads real inherited descriptors; one test pipes a share onto descriptor 3 instead.
//!
//! ALLOW: exactly k right shares export; `backup verify` with the store's AuSK public key passes; every section opens
//! under the ARR the test rebuilds from its own shares and carries what the fixture wrote. DENY: a foreign share, a
//! corrupted share, k-1 shares, a repeated share, a manifest committing to another ARR and a state with no store each
//! exit 1 with their reason and leave the output directory empty (no file, no temporary); a share on argv exits 64; an
//! unopened descriptor and an existing `--out` exit 78. The bundle holds no share, ARR or AuSK private scalar. A
//! bundle whose header floor is lowered below its manifest's and re-signed is refused by `backup verify` (exit 1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test target; SEAM-01 §3.11

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::num::NonZeroU32;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_kms_core::backup::layout::{InfraLayoutV1, NamespaceLayoutV1};
use nv_stx_kms_core::backup::{BundleHeader, assemble_bundle, open_section, section_body};
use nv_stx_kms_core::hierarchy::{
    ArrCommitContext, EscrowContext, EscrowSecret, Id16, KEY_LEN, commitment, kwp_ctx_v1_wrap,
};
use nv_stx_kms_core::policy::{AuditIndex, DomainState, KeyVersionState};
use nv_stx_kms_core::seal::manifest::{
    EscrowRecord, EscrowScope, OfficerEntry, PinnedKey, RecordSignature, ReleaseFloor, SecretKind,
    UnsealManifest, WRAPPED_LEN,
};
use nv_stx_kms_core::seal::shamir::{self, ShamirParams, Share};
use nv_stx_kms_core::secret_memory::SecretArena;
use nv_stx_kms_core::state::ausk::{AUSK_SLOT_LEN, AuskSigner};
use nv_stx_kms_core::state::records::{
    AuthorityRecord, KeyClass, KeyMaterialRef, NamespaceKeyDomainRecord, OfficerPolicy,
    RevocationClass, RevocationReason, TrustDomain, WRAP_ALG_KMS_KWP_CTX_V1,
};
use nv_stx_kms_core::state::{
    EntryContext, LineageCreate, OpenOptions, SekSource, Store, VersionCreate,
};
use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::AuthorityStamp;
use nv_stx_kms_proto::registry::{KeyPurpose, SigAlg};
use nv_stx_locks::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_types::generation::{RecoveryGeneration, TimePolicyGeneration};
use nv_stx_types::id::{
    CustodyProviderId, KeyAuthorityId, KeyHierarchyId, KeyId, KmsApprovalId, KmsMemberId,
    NamespaceId, NodeId, SecurityDomainId, TenantId,
};
use nv_stx_types::profile::ProfileRef;
use nv_stx_types::scope::NamespaceScope;
use zeroize::Zeroizing;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-kms");

/// A fresh directory, removed on drop.
struct Tmp(PathBuf);
impl Tmp {
    fn new(tag: &str) -> Tmp {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "nvstx-kms-bx-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
    fn entries(&self) -> Vec<String> {
        fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rand16(rng: &SystemRandom) -> [u8; 16] {
    let mut b = [0u8; 16];
    rng.fill(&mut b).unwrap();
    b[0] |= 1;
    b
}

fn rand32(rng: &SystemRandom) -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    rng.fill(k.as_mut_slice()).unwrap();
    k
}

struct TestSek([u8; KEY_LEN]);
impl SekSource for TestSek {
    fn with_current(&self, f: &mut dyn FnMut(u32, &[u8; KEY_LEN])) -> bool {
        f(1, &self.0);
        true
    }
    fn with_generation(&self, generation: u32, f: &mut dyn FnMut(&[u8; KEY_LEN])) -> bool {
        if generation != 1 {
            return false;
        }
        f(&self.0);
        true
    }
}

fn profile(id: &str) -> ProfileRef {
    ProfileRef {
        id: id.parse().unwrap(),
        version: 1,
    }
}

fn software() -> ReleaseFloor {
    ReleaseFloor {
        artifact_name: "nv-stx-kms".to_owned(),
        security_version: 1,
    }
}

/// What the fixture wrote into one namespace.
struct NsFacts {
    scope: NamespaceScope,
    sd: Option<SecurityDomainId>,
    key_id: KeyId,
    purpose: KeyPurpose,
    states: Vec<KeyVersionState>,
}

/// A product genesis: the state directory, the officer share files (outside it), the AuSK public key file.
struct Authority {
    state: Tmp,
    keys: Tmp,
    m: UnsealManifest,
    share_files: Vec<PathBuf>,
    ausk_public_file: PathBuf,
    ausk_public: Vec<u8>,
    ausk_key_id: Id16,
    ausk_pkcs8: Zeroizing<Vec<u8>>,
    ausk_scalar: Zeroizing<Vec<u8>>,
    namespaces: Vec<NsFacts>,
}

fn write_private(path: &Path, bytes: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
}

fn genesis(tag: &str) -> Authority {
    let (k, n) = (2u8, 3u8);
    let rng = SystemRandom::new();
    let state = Tmp::new(tag);
    let keys = Tmp::new(&format!("{tag}-keys"));
    let (arr, sek, canary) = (rand32(&rng), rand32(&rng), rand32(&rng));
    let authority_id = Id16(rand16(&rng));
    let authority = KeyAuthorityId::from_bytes(authority_id.0).unwrap();
    let (epoch, recovery_generation) = (1u32, 1u64);
    let ctx = |secret| EscrowContext {
        authority_id,
        authority_epoch: epoch,
        secret,
        recovery_generation,
    };
    let sek_ctx = ctx(EscrowSecret::Sek {
        generation: NonZeroU32::MIN,
    });
    let canary_ctx = ctx(EscrowSecret::Canary);
    let wrap = |c: &EscrowContext, s: &[u8]| -> [u8; WRAPPED_LEN] {
        kwp_ctx_v1_wrap(&arr, c, s).unwrap().try_into().unwrap()
    };
    let split = shamir::split(&arr, ShamirParams::production(k, n).unwrap(), &rng).unwrap();
    let officers: Vec<OfficerEntry> = split
        .iter()
        .map(|s| OfficerEntry {
            officer_id: Id16(rand16(&rng)),
            principal_id: Id16(rand16(&rng)),
            share_x: s.x(),
        })
        .collect();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, doc.as_ref()).unwrap();
    let ausk_key_id = Id16(rand16(&rng));
    let ausk_public = kp.public_key().as_ref().to_vec();
    let ausk_scalar = Zeroizing::new(kp.private_key().as_be_bytes().unwrap().as_ref().to_vec());
    let mut m = UnsealManifest {
        authority_id,
        epoch,
        recovery_generation,
        threshold: k,
        share_count: n,
        officers,
        arr_commitment: commitment(
            arr.as_slice(),
            &ArrCommitContext {
                authority_id,
                authority_epoch: epoch,
                recovery_generation,
            },
        ),
        sek_escrows: vec![EscrowRecord {
            scope: EscrowScope::Authority,
            secret_kind: SecretKind::Sek,
            recovery_generation,
            secret_generation: Some(NonZeroU32::MIN),
            wrapped: wrap(&sek_ctx, sek.as_slice()),
            commitment: commitment(sek.as_slice(), &sek_ctx),
        }],
        canary_escrow: EscrowRecord {
            scope: EscrowScope::Authority,
            secret_kind: SecretKind::Canary,
            recovery_generation,
            secret_generation: None,
            wrapped: wrap(&canary_ctx, canary.as_slice()),
            commitment: commitment(canary.as_slice(), &canary_ctx),
        },
        min_software: software(),
        store_format: 1,
        signatures: Vec::new(),
    };
    m.sign_ecdsa_p384(&kp, ausk_key_id, &rng).unwrap();
    fs::create_dir(state.0.join("unseal")).unwrap();
    write_private(
        &state.0.join("unseal").join("manifest.v1"),
        &m.to_cbe_bytes().unwrap(),
    );

    let arena = SecretArena::new(4096, AUSK_SLOT_LEN).unwrap();
    let signer = Arc::new(AuskSigner::from_pkcs8(&arena, ausk_key_id, doc.as_ref()).unwrap());
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: ausk_key_id,
        public_key: &ausk_public,
    }];
    // serve's layout: the store below <state>/state
    let store_dir = state.0.join("state");
    fs::create_dir(&store_dir).unwrap();
    let store = Store::genesis(
        &store_dir,
        &OpenOptions::new(authority, software()),
        &pinned,
        Arc::new(TestSek(*sek)),
        signer.clone(),
    )
    .unwrap();
    let member = KmsMemberId::from_bytes(rand16(&rng)).unwrap();
    let node = NodeId::from_bytes(rand16(&rng)).unwrap();
    let mut index = 0u64;
    let mut next = || {
        index += 1;
        let lower = 1_793_577_600_000 + i64::try_from(index).unwrap();
        EntryContext {
            stamp: AuthorityStamp::new(u64::from(epoch), index, member),
            audit: AuditIndex(index),
            now: QualifiedNow::new(
                UnixMillis::from_millis(lower),
                UnixMillis::from_millis(lower + 1500),
                TimePolicyGeneration::new(1).unwrap(),
                TimeEvidenceId::new(1).unwrap(),
                node,
            )
            .unwrap(),
        }
    };
    store
        .init_authority(
            &next(),
            &AuthorityRecord {
                authority_id: authority,
                epoch,
                trust_domain: TrustDomain::new("dev-export").unwrap(),
                custody: profile("kms-custody-colocated-dev"),
                admitted_transport: [profile("hybrid-kms")].into_iter().collect(),
                officers: OfficerPolicy {
                    share_count: n,
                    threshold: k,
                    recovery_generation: RecoveryGeneration::new(recovery_generation).unwrap(),
                },
                sek_generation: 1,
                min_software: software(),
                ausk_public: vec![ausk_public.clone()],
                genesis_approval: KmsApprovalId::from_bytes(rand16(&rng)).unwrap(),
            },
        )
        .unwrap();
    assert!(store.put_ausk(&next(), &signer).unwrap());
    let provider = CustodyProviderId::from_bytes(rand16(&rng)).unwrap();
    let mut namespaces = Vec::new();
    for (sd, purpose) in [
        (
            Some(SecurityDomainId::from_bytes(rand16(&rng)).unwrap()),
            KeyPurpose::ObjectRecord,
        ),
        (None, KeyPurpose::MetadataValue),
    ] {
        let scope = NamespaceScope {
            tenant: TenantId::from_bytes(rand16(&rng)).unwrap(),
            namespace: NamespaceId::from_bytes(rand16(&rng)).unwrap(),
        };
        let kref = |id: [u8; 16]| {
            let d = KeyDomain::new(scope, None, KeyPurpose::MetadataValue).unwrap();
            KeyRef::new(
                authority,
                d,
                KeyId::from_bytes(id).unwrap(),
                KeyVersion::new(1).unwrap(),
            )
        };
        let e = next();
        store
            .ensure_domain(
                &e,
                &NamespaceKeyDomainRecord {
                    scope,
                    hierarchy_id: KeyHierarchyId::from_bytes(rand16(&rng)).unwrap(),
                    state: DomainState::Active,
                    custody: profile("kms-custody-colocated-dev"),
                    required_transport: profile("hybrid-kms"),
                    revocation_class: RevocationClass::Standard,
                    recovery_generation: RecoveryGeneration::new(1).unwrap(),
                    nrk: kref(rand16(&rng)),
                    nrsk: kref(rand16(&rng)),
                    security_domains: sd.into_iter().collect::<BTreeSet<_>>(),
                    provider,
                    restore: None,
                    created: e.audit,
                    state_stamp: e.stamp,
                },
            )
            .unwrap();
        let key_id = KeyId::from_bytes(rand16(&rng)).unwrap();
        store
            .create_lineage(
                &next(),
                &LineageCreate {
                    key_id,
                    domain: KeyDomain::new(scope, sd, purpose).unwrap(),
                    class: KeyClass::Kek,
                    parent: None,
                    provider,
                    rotation: None,
                },
            )
            .unwrap();
        let version = || VersionCreate {
            material: KeyMaterialRef::Software {
                blob: vec![0x5a; 40],
            },
            wrap_alg: WRAP_ALG_KMS_KWP_CTX_V1,
            wrapped_under: None,
            export_permitted: false,
        };
        store
            .add_version(&next(), &scope, &key_id, &version())
            .unwrap();
        let mut states = vec![KeyVersionState::Active];
        if sd.is_some() {
            store
                .add_version(&next(), &scope, &key_id, &version())
                .unwrap();
            store
                .transition_version(
                    &next(),
                    &scope,
                    &key_id,
                    KeyVersion::new(1).unwrap(),
                    KeyVersionState::Revoked,
                    Some(RevocationReason::KeyCompromised),
                )
                .unwrap();
            states = vec![KeyVersionState::Revoked, KeyVersionState::Active];
        }
        namespaces.push(NsFacts {
            scope,
            sd,
            key_id,
            purpose,
            states,
        });
    }
    drop(store);
    namespaces.sort_by_key(|n| (*n.scope.tenant.as_bytes(), *n.scope.namespace.as_bytes()));
    let mut share_files = Vec::new();
    for (i, s) in split.iter().enumerate() {
        let p = keys.0.join(format!("share-{i}"));
        write_private(&p, s.encode().as_slice());
        share_files.push(p);
    }
    let ausk_public_file = keys.0.join("ausk.pub");
    fs::write(&ausk_public_file, &ausk_public).unwrap();
    Authority {
        state,
        keys,
        m,
        share_files,
        ausk_public_file,
        ausk_public,
        ausk_key_id,
        ausk_pkcs8: Zeroizing::new(doc.as_ref().to_vec()),
        ausk_scalar,
        namespaces,
    }
}

/// Runs the export with each share file opened by the shell onto descriptor 3, 4, ... and inherited by the binary.
fn export(state: &Path, out: &Path, shares: &[&Path]) -> Output {
    assert!(shares.len() <= 7, "descriptors 3..=9");
    let mut script = String::from(r#"exec "$0" backup export --state "$1" --out "$2""#);
    for i in 0..shares.len() {
        script.push_str(&format!(" --share-fd {}", 3 + i));
    }
    for i in 0..shares.len() {
        script.push_str(&format!(r#" {fd}<"${fd}""#, fd = 3 + i));
    }
    Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .arg(BIN)
        .arg(state)
        .arg(out)
        .args(shares)
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn field<'a>(line: &'a str, name: &str) -> &'a str {
    line.split(' ')
        .find_map(|w| w.strip_prefix(name).and_then(|w| w.strip_prefix('=')))
        .unwrap_or_else(|| panic!("no {name}= in {line}"))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// ARR from the test's own share files, outside the binary.
fn arr_of(a: &Authority, idx: &[usize]) -> Zeroizing<[u8; KEY_LEN]> {
    let shares: Vec<Share> = idx
        .iter()
        .map(|&i| Share::decode(&fs::read(&a.share_files[i]).unwrap()).unwrap())
        .collect();
    let s = shamir::combine(&shares, a.m.threshold).unwrap();
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    k.copy_from_slice(s.as_slice());
    k
}

/// ALLOW: two of three right shares export; `backup verify` with the store's AuSK public key passes; each section
/// opens under the rebuilt ARR and carries the records the fixture wrote; the file is 0600 and nothing else is left.
#[test]
fn export_with_k_right_shares_verifies_and_carries_the_store() {
    let a = genesis("allow");
    let out_dir = Tmp::new("allow-out");
    let out = out_dir.0.join("bundle.v1");
    let o = export(&a.state.0, &out, &[&a.share_files[2], &a.share_files[0]]);
    let line = stdout(&o);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{line} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(line.lines().count(), 1);
    assert!(line.ends_with("verdict=EXPORTED\n"), "{line}");
    assert_eq!(field(&line, "authority"), hex(&a.m.authority_id.0));
    assert_eq!(field(&line, "signer"), hex(&a.ausk_key_id.0));
    assert_eq!(field(&line, "sections"), "4");
    assert_eq!(field(&line, "rejected_shares"), "none");
    assert_eq!(
        out_dir.entries(),
        vec!["bundle.v1".to_owned()],
        "no temporary left"
    );
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let v = Command::new(BIN)
        .args(["backup", "verify", "--in"])
        .arg(&out)
        .arg("--ausk-public")
        .arg(&a.ausk_public_file)
        .output()
        .unwrap();
    let vline = stdout(&v);
    assert_eq!(v.status.code(), Some(0), "{vline}");
    assert!(vline.ends_with("verdict=VERIFIED\n"), "{vline}");
    assert_eq!(field(&vline, "backup_id"), field(&line, "backup_id"));

    let bytes = fs::read(&out).unwrap();
    let (h, _) = BundleHeader::decode(&bytes).unwrap();
    assert_eq!(
        section_body(&bytes, &h.sections[0]).unwrap(),
        fs::read(a.state.0.join("unseal").join("manifest.v1"))
            .unwrap()
            .as_slice()
    );
    let arr = arr_of(&a, &[0, 1]);
    let open = |i: usize| {
        let e = &h.sections[i];
        open_section(
            &arr,
            &h.section_context(e),
            section_body(&bytes, e).unwrap(),
        )
        .unwrap()
    };
    let infra = InfraLayoutV1::decode(&open(1)).unwrap();
    assert_eq!(infra.authority_id, a.m.authority_id);
    assert_eq!(
        (infra.epoch, infra.recovery_generation, infra.sek_generation),
        (1, 1, 1)
    );
    assert_eq!(
        (infra.ausk_key_id, &infra.ausk_public),
        (a.ausk_key_id, &a.ausk_public)
    );
    assert_eq!((infra.threshold, infra.share_count), (2, 3));
    assert_eq!(infra.officers, a.m.officers);
    assert!(infra.members.is_empty());
    assert_eq!(infra.revocation_seq, 1, "one revocation committed");
    for (i, ns) in a.namespaces.iter().enumerate() {
        let got = NamespaceLayoutV1::decode(&open(2 + i)).unwrap();
        assert_eq!(got.tenant_id.0, *ns.scope.tenant.as_bytes());
        assert_eq!(got.namespace_id.0, *ns.scope.namespace.as_bytes());
        assert_eq!(
            got.security_domain_id.0,
            ns.sd.map_or([0; 16], |s| *s.as_bytes())
        );
        assert_eq!(got.lineages.len(), 1);
        let l = &got.lineages[0];
        assert_eq!(l.key_id.0, *ns.key_id.as_bytes());
        assert_eq!(l.purpose, ns.purpose.code());
        let want: Vec<(u64, u16)> = ns
            .states
            .iter()
            .enumerate()
            .map(|(n, s)| (u64::try_from(n + 1).unwrap(), *s as u16))
            .collect();
        assert_eq!(l.versions, want);
    }

    // No share, no ARR and no AuSK private scalar in the bundle, raw or hex. Non-vacuous: each is first found where
    // it must be, and a copy planted after the bundle is found.
    assert!(
        contains(&a.ausk_pkcs8, &a.ausk_scalar),
        "the scalar is inside the AuSK PKCS#8"
    );
    let mut needles = vec![
        ("ARR", arr.to_vec()),
        ("AuSK scalar", a.ausk_scalar.to_vec()),
    ];
    for p in &a.share_files {
        let s = fs::read(p).unwrap();
        assert_eq!(s.len(), 33);
        needles.push(("share", s.clone()));
        needles.push(("share y", s[1..].to_vec()));
    }
    for (what, needle) in needles {
        for form in [needle.clone(), hex(&needle).into_bytes()] {
            let mut planted = bytes.clone();
            planted.extend(&form);
            assert!(contains(&planted, &form), "{what}: a planted copy is found");
            assert!(!contains(&bytes, &form), "{what} is in the bundle");
        }
    }
}

/// ALLOW (SEAM-22 INV-KMS-13): a share on a pipe. The shell pipes one share file through `cat` onto descriptor 3
/// (a pipe the binary cannot reopen through `/dev/fd/3` as a file of its own) and opens the other onto descriptor 4;
/// the export reads both inherited descriptors as they are, exits 0 and the bundle verifies. The pipe stands in for
/// the cross-uid case (an officer's 0600 share file opened by the officer's shell, read by the service uid), which
/// needs a second uid: that run happens on the card under card sudo in the next card window.
#[test]
fn export_reads_a_share_from_a_pipe_descriptor() {
    let a = genesis("pipe");
    let out_dir = Tmp::new("pipe-out");
    let out = out_dir.0.join("bundle.v1");
    let script = r#"cat "$3" | { exec 3<&0 0</dev/null; exec "$0" backup export --state "$1" --out "$2" --share-fd 3 --share-fd 4 4<"$4"; }"#;
    let o = Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .arg(BIN)
        .arg(&a.state.0)
        .arg(&out)
        .arg(&a.share_files[1])
        .arg(&a.share_files[2])
        .output()
        .unwrap();
    let line = stdout(&o);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{line} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(line.ends_with("verdict=EXPORTED\n"), "{line}");
    assert_eq!(field(&line, "rejected_shares"), "none");
    assert_eq!(out_dir.entries(), vec!["bundle.v1".to_owned()]);
    let v = verify(&out, &a.ausk_public_file);
    assert_eq!(v.status.code(), Some(0), "{}", stdout(&v));
}

#[track_caller]
fn assert_refused(o: &Output, reason: &str, out_dir: &Tmp) {
    let line = stdout(o);
    assert_eq!(
        o.status.code(),
        Some(1),
        "{line} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(
        line,
        format!("backup export verdict=REFUSED reason={reason}\n")
    );
    assert!(
        out_dir.entries().is_empty(),
        "nothing written: {:?}",
        out_dir.entries()
    );
}

/// DENY: one right share and a valid share of another authority's genesis; a share with one flipped byte.
#[test]
fn export_refuses_a_foreign_or_corrupted_share() {
    let a = genesis("deny-share");
    let b = genesis("deny-share-other");
    let out_dir = Tmp::new("deny-share-out");
    let out = out_dir.0.join("bundle.v1");
    assert_refused(
        &export(&a.state.0, &out, &[&a.share_files[0], &b.share_files[1]]),
        "arr-mismatch",
        &out_dir,
    );
    let mut s = fs::read(&a.share_files[1]).unwrap();
    s[9] ^= 0x40;
    let corrupt = a.keys.0.join("share-1-corrupt");
    write_private(&corrupt, &s);
    assert_refused(
        &export(&a.state.0, &out, &[&a.share_files[0], &corrupt]),
        "arr-mismatch",
        &out_dir,
    );
    let short = a.keys.0.join("share-short");
    write_private(&short, &s[..32]);
    assert_refused(
        &export(&a.state.0, &out, &[&a.share_files[0], &short]),
        "malformed-share",
        &out_dir,
    );
}

/// DENY (no secret on a refusal's lines): an export refused after both shares were read (arr-mismatch) writes its
/// result line to stdout and its detail to stderr, and neither holds a share's bytes, whole or its `y`, raw or in hex.
/// Non-vacuous: the bytes scanned for are the share files' contents (the input), and the same scan finds a planted
/// copy.
#[test]
fn export_refusal_lines_carry_no_share_bytes() {
    let a = genesis("deny-scan");
    let b = genesis("deny-scan-other");
    let out_dir = Tmp::new("deny-scan-out");
    let out = out_dir.0.join("bundle.v1");
    let o = export(&a.state.0, &out, &[&a.share_files[0], &b.share_files[1]]);
    assert_refused(&o, "arr-mismatch", &out_dir);
    assert!(!o.stderr.is_empty(), "the refusal detail is on stderr");
    for f in [&a.share_files[0], &b.share_files[1]] {
        let share = fs::read(f).unwrap();
        assert_eq!(share.len(), 33, "the input is a share");
        let y = share[1..].to_vec();
        for form in [
            share.clone(),
            hex(&share).into_bytes(),
            y.clone(),
            hex(&y).into_bytes(),
        ] {
            for (stream, bytes) in [("stdout", &o.stdout), ("stderr", &o.stderr)] {
                let mut planted = bytes.clone();
                planted.extend(&form);
                assert!(contains(&planted, &form), "a planted copy is found");
                assert!(!contains(bytes, &form), "a share is on {stream}");
            }
        }
    }
}

/// DENY: k-1 shares; the same share on two descriptors.
#[test]
fn export_refuses_too_few_or_duplicate_shares() {
    let a = genesis("deny-count");
    let out_dir = Tmp::new("deny-count-out");
    let out = out_dir.0.join("bundle.v1");
    assert_refused(
        &export(&a.state.0, &out, &[&a.share_files[1]]),
        "too-few-shares",
        &out_dir,
    );
    let copy = a.keys.0.join("share-0-copy");
    write_private(&copy, &fs::read(&a.share_files[0]).unwrap());
    assert_refused(
        &export(&a.state.0, &out, &[&a.share_files[0], &copy]),
        "duplicate-share",
        &out_dir,
    );
}

/// DENY: the right shares against a manifest whose `arr_commitment` is not their ARR (checked before the manifest
/// signature, which the edit also breaks); a state directory where genesis never ran.
#[test]
fn export_refuses_an_arr_commitment_mismatch_or_no_genesis() {
    let a = genesis("deny-commit");
    let out_dir = Tmp::new("deny-commit-out");
    let out = out_dir.0.join("bundle.v1");
    let manifest = a.state.0.join("unseal").join("manifest.v1");
    let mut m = a.m.clone();
    m.arr_commitment[31] ^= 0x01;
    fs::remove_file(&manifest).unwrap();
    write_private(&manifest, &m.to_cbe_bytes().unwrap());
    assert_refused(
        &export(&a.state.0, &out, &[&a.share_files[0], &a.share_files[1]]),
        "arr-mismatch",
        &out_dir,
    );
    let empty = Tmp::new("deny-empty-state");
    assert_refused(
        &export(&empty.0, &out, &[&a.share_files[0], &a.share_files[1]]),
        "uninitialized",
        &out_dir,
    );
    fs::create_dir(empty.0.join("unseal")).unwrap();
    write_private(
        &empty.0.join("unseal").join("manifest.v1"),
        &a.m.to_cbe_bytes().unwrap(),
    );
    assert_refused(
        &export(&empty.0, &out, &[&a.share_files[0], &a.share_files[1]]),
        "uninitialized",
        &out_dir,
    );
}

/// DENY: a share on argv exits 64 before anything is read; an unopened descriptor and an existing `--out` exit 78
/// (the existing file is left as it was).
#[test]
fn export_refuses_a_share_on_argv_an_unopened_descriptor_and_an_existing_out() {
    let a = genesis("deny-argv");
    let out_dir = Tmp::new("deny-argv-out");
    let out = out_dir.0.join("bundle.v1");
    let share_hex = hex(&fs::read(&a.share_files[0]).unwrap());
    for extra in [
        vec!["--share", share_hex.as_str()],
        vec!["--share-fd", "3", share_hex.as_str()],
    ] {
        let o = Command::new(BIN)
            .args(["backup", "export", "--state"])
            .arg(&a.state.0)
            .arg("--out")
            .arg(&out)
            .args(&extra)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(64), "{extra:?}");
        assert!(o.stdout.is_empty());
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!err.contains(&share_hex), "the share is never echoed");
        assert!(out_dir.entries().is_empty());
    }
    let o = Command::new(BIN)
        .args(["backup", "export", "--state"])
        .arg(&a.state.0)
        .arg("--out")
        .arg(&out)
        .args(["--share-fd", "47", "--share-fd", "48"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(78));
    assert!(o.stdout.is_empty());
    assert!(out_dir.entries().is_empty());
    fs::write(&out, b"keep").unwrap();
    let o = export(&a.state.0, &out, &[&a.share_files[0], &a.share_files[1]]);
    assert_eq!(o.status.code(), Some(78));
    assert_eq!(fs::read(&out).unwrap(), b"keep");
    assert_eq!(out_dir.entries(), vec!["bundle.v1".to_owned()]);
}

fn verify(bundle: &Path, public: &Path) -> Output {
    Command::new(BIN)
        .args(["backup", "verify", "--in"])
        .arg(bundle)
        .arg("--ausk-public")
        .arg(public)
        .output()
        .unwrap()
}

/// DENY (SEAM-22 INV-KMS-29): an exported bundle whose header `min_software` is lowered below its escrow manifest's
/// floor and re-signed with the real AuSK (a valid signature) is refused by `backup verify` with exit 1. PRESERVE:
/// the same re-signing at the manifest's floor verifies, so the refusal is the floor check's.
#[test]
fn verify_refuses_a_bundle_whose_header_floor_is_below_its_manifest() {
    let a = genesis("floor-down");
    let out_dir = Tmp::new("floor-down-out");
    let out = out_dir.0.join("bundle.v1");
    let o = export(&a.state.0, &out, &[&a.share_files[0], &a.share_files[1]]);
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    let bytes = fs::read(&out).unwrap();
    let resigned = |security_version: u32| -> Vec<u8> {
        let (mut h, _) = BundleHeader::decode(&bytes).unwrap();
        let bodies: Vec<Vec<u8>> = h
            .sections
            .iter()
            .map(|e| section_body(&bytes, e).unwrap().to_vec())
            .collect();
        h.min_software = ReleaseFloor {
            artifact_name: "nv-stx-kms".to_owned(),
            security_version,
        };
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &a.ausk_pkcs8).unwrap();
        assemble_bundle(&mut h, &bodies, |input| {
            Ok(vec![RecordSignature {
                sig_alg: SigAlg::EcdsaP384Sha384,
                signer_key_id: a.ausk_key_id,
                signature: kp
                    .sign(&SystemRandom::new(), input)
                    .unwrap()
                    .as_ref()
                    .to_vec(),
            }])
        })
        .unwrap()
    };
    assert_eq!(a.m.min_software.security_version, 1);
    let same = out_dir.0.join("same.v1");
    fs::write(&same, resigned(1)).unwrap();
    let v = verify(&same, &a.ausk_public_file);
    assert_eq!(v.status.code(), Some(0), "{}", stdout(&v));
    let down = out_dir.0.join("down.v1");
    fs::write(&down, resigned(0)).unwrap();
    let v = verify(&down, &a.ausk_public_file);
    assert_eq!(v.status.code(), Some(1));
    assert_eq!(
        stdout(&v),
        "backup verify verdict=REFUSED reason=min-software-below-floor\n"
    );
}

/// Runs `backup restore` with each share file opened by the shell onto descriptor 3, 4, ... (S4.14 slice 3).
fn restore(bundle: &Path, public: &Path, state: &Path, out: &Path, shares: &[&Path]) -> Output {
    assert!(shares.len() <= 5, "descriptors 3..=7");
    let mut script = String::from(
        r#"exec "$0" backup restore --in "$1" --ausk-public "$2" --state "$3" --ausk-public-out "$4""#,
    );
    for i in 0..shares.len() {
        script.push_str(&format!(" --share-fd {}", 3 + i));
    }
    for i in 0..shares.len() {
        script.push_str(&format!(r#" {}<"${{{}}}""#, 3 + i, 5 + i));
    }
    Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .arg(BIN)
        .arg(bundle)
        .arg(public)
        .arg(state)
        .arg(out)
        .args(shares)
        .output()
        .unwrap()
}

/// S4.14 slice 3 (SEAM-22 §3.21 R3), the user's whole loop through the binary. ALLOW: export with two shares, restore
/// into a fresh state directory with two other shares of the same officers (epoch + 1, a new member and AuSK, every
/// version reported lost), then export the restored member and `backup verify` that bundle under the new AuSK file.
/// DENY (keys): a restore onto the restored member (`existing-state`), with one share (`too-few-shares`) and with a
/// share of another authority's officer (`arr-mismatch`); none of them writes a state file or an AuSK file.
#[test]
fn restore_rebuilds_the_member_and_its_bundle_verifies_under_the_new_ausk() {
    let a = genesis("restore");
    let b = genesis("restore-foreign");
    let out_dir = Tmp::new("restore-out");
    let bundle = out_dir.0.join("bundle.v1");
    let o = export(&a.state.0, &bundle, &[&a.share_files[0], &a.share_files[1]]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );

    let card = Tmp::new("restore-card");
    let keys = Tmp::new("restore-keys");
    let public = keys.0.join("ausk.pub");
    let o = restore(
        &bundle,
        &a.ausk_public_file,
        &card.0,
        &public,
        &[&a.share_files[2], &a.share_files[1]],
    );
    let line = stdout(&o);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{line} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(field(&line, "verdict"), "RESTORED\n");
    assert_eq!(field(&line, "authority"), hex(&a.m.authority_id.0));
    assert_eq!(field(&line, "epoch"), (a.m.epoch + 1).to_string());
    let versions: usize = a.namespaces.iter().map(|n| n.states.len()).sum();
    assert_eq!(field(&line, "lost_versions"), versions.to_string());
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(stderr.matches("lost_version tenant=").count(), versions);
    let new_public = fs::read(&public).unwrap();
    assert_eq!(new_public.len(), 97);
    assert_ne!(new_public, a.ausk_public);
    let mut names = card.entries();
    names.sort();
    assert_eq!(names, ["state", "unseal"]);

    let again = out_dir.0.join("restored.v1");
    let o = export(&card.0, &again, &[&a.share_files[0], &a.share_files[2]]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v = verify(&again, &public);
    assert_eq!(v.status.code(), Some(0), "{}", stdout(&v));
    // the old AuSK no longer verifies the restored member's bundle
    assert_eq!(verify(&again, &a.ausk_public_file).status.code(), Some(1));

    for (shares, reason) in [
        (vec![&a.share_files[0]], "too-few-shares"),
        (vec![&a.share_files[0], &b.share_files[1]], "arr-mismatch"),
    ] {
        let fresh = Tmp::new("restore-deny");
        let keys = Tmp::new("restore-deny-keys");
        let shares: Vec<&Path> = shares.iter().map(|p| p.as_path()).collect();
        let o = restore(
            &bundle,
            &a.ausk_public_file,
            &fresh.0,
            &keys.0.join("ausk.pub"),
            &shares,
        );
        assert_eq!(
            o.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(
            stdout(&o),
            format!("backup restore verdict=REFUSED reason={reason}\n")
        );
        assert!(
            fresh.entries().is_empty(),
            "{reason}: {:?}",
            fresh.entries()
        );
        assert!(keys.entries().is_empty(), "{reason}: {:?}", keys.entries());
    }
    let keys2 = Tmp::new("restore-twice-keys");
    let o = restore(
        &bundle,
        &a.ausk_public_file,
        &card.0,
        &keys2.0.join("ausk.pub"),
        &[&a.share_files[0], &a.share_files[1]],
    );
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(
        stdout(&o),
        "backup restore verdict=REFUSED reason=existing-state\n"
    );
    assert!(keys2.entries().is_empty());
    assert_eq!(fs::read(&public).unwrap(), new_public);
}
