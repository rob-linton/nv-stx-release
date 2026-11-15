//! The product export from the state store (S4.14 slice 2; SEAM-22 §3.21, INV-KMS-12/13/41). The fixture is a
//! genesis of the product store written with the store's own write API (2-of-3 officers, ARR split with Shamir, an
//! AuSK-signed unseal manifest, the AuSK sealed in the store, two namespaces, a rotated lineage with a revoked
//! version). ALLOW: k right shares export a bundle that verifies with the AuSK public key only, and every section
//! opens under the rebuilt ARR with the bytes the layout table gives for what the fixture wrote. DENY: a foreign
//! share, a corrupted share, k-1 shares, a repeated index, a manifest committing to another ARR, no store; none of
//! them returns a bundle. The bundle holds no share, ARR, SEK or AuSK private scalar.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::AuthorityStamp;
use nv_stx_kms_proto::registry::KeyPurpose;
use nv_stx_locks::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_types::generation::{RecoveryGeneration, TimePolicyGeneration};
use nv_stx_types::id::{
    CustodyProviderId, KeyHierarchyId, KeyId, KmsApprovalId, KmsMemberId, NamespaceId, NodeId,
    SecurityDomainId, TenantId,
};
use nv_stx_types::profile::ProfileRef;
use nv_stx_types::scope::NamespaceScope;

use super::*;
use crate::backup::{BundleRefusal, RefusalKind, open_section, section_body};
use crate::hierarchy::{EscrowContext, EscrowSecret, commitment, kwp_ctx_v1_wrap};
use crate::policy::{AuditIndex, AuditReserveTier, DomainState, KeyVersionState};
use crate::seal::manifest::{EscrowScope, OfficerEntry, SecretKind, WRAPPED_LEN};
use crate::seal::shamir::ShamirParams;
use crate::state::ausk::AuskSigner;
use crate::state::records::{
    AuthorityRecord, KeyClass, KeyMaterialRef, NamespaceKeyDomainRecord, OfficerPolicy,
    RevocationClass, RevocationReason, TrustDomain, WRAP_ALG_KMS_KWP_CTX_V1,
};
use crate::state::store::{DomainCustody, EntryContext, LineageCreate, VersionCreate, ViewContext};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) struct TempDir(pub(crate) PathBuf);
impl TempDir {
    pub(crate) fn new(tag: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!(
            "nvstx-kms-export-{}-{tag}-{}",
            std::process::id(),
            DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn software() -> ReleaseFloor {
    floor(1)
}

fn floor(security_version: u32) -> ReleaseFloor {
    ReleaseFloor {
        artifact_name: "nv-stx-kms".to_owned(),
        security_version,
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

/// One namespace the fixture wrote: its scope, security domain and lineage with the version states it left.
pub(crate) struct NsFacts {
    scope: NamespaceScope,
    sd: Option<SecurityDomainId>,
    key_id: KeyId,
    purpose: KeyPurpose,
    pub(crate) states: Vec<KeyVersionState>,
}

/// A product genesis: the state directory with the store, the manifest bytes and every fact the tests compare.
pub(crate) struct Product {
    pub(crate) dir: TempDir,
    pub(crate) manifest: Vec<u8>,
    pub(crate) m: UnsealManifest,
    pub(crate) shares: Vec<Zeroizing<[u8; SHARE_LEN]>>,
    pub(crate) arr: Zeroizing<[u8; KEY_LEN]>,
    sek: Zeroizing<[u8; KEY_LEN]>,
    pub(crate) ausk_public: Vec<u8>,
    ausk_key_id: Id16,
    ausk_pkcs8: Zeroizing<Vec<u8>>,
    ausk_scalar: Zeroizing<Vec<u8>>,
    pub(crate) applied: AuthorityStamp,
    pub(crate) namespaces: Vec<NsFacts>,
    /// The `local-software` namespace of a [`genesis_software`] product.
    pub(crate) software: Option<SoftwareNs>,
}

pub(crate) fn genesis(tag: &str, k: u8, n: u8) -> Product {
    genesis_full(tag, k, n, 1, false)
}

/// [`genesis`] with its object-record namespace in `local-software` custody (S4.14 CP-022): the domain is created with
/// its roots under the genesis ARR, and its lineage has v1 (revoked), v2 (`DecryptOnly`) and v3 (`Active`), each a
/// fresh KEK wrapped under the NRK. The KEKs are kept in [`Product::software`] for the restore oracle.
pub(crate) fn genesis_software(tag: &str, k: u8, n: u8) -> Product {
    genesis_full(tag, k, n, 1, true)
}

/// A genesis whose store (Meta and `AuthorityRecord`) carries release floor `nv-stx-kms@store_floor`; the unseal
/// manifest's floor stays `nv-stx-kms@1`.
fn genesis_with_store_floor(tag: &str, k: u8, n: u8, store_floor: u32) -> Product {
    genesis_full(tag, k, n, store_floor, false)
}

/// The `local-software` namespace of a [`genesis_software`] product: its scope, lineage and the plain KEK of each
/// version (test-only copies, the oracle).
pub(crate) struct SoftwareNs {
    pub(crate) scope: NamespaceScope,
    pub(crate) key_id: KeyId,
    pub(crate) keks: Vec<Zeroizing<[u8; KEY_LEN]>>,
}

/// The NRK of `d`, opened from its family-0x15 record with ARR (the export test's own unwrap, contexts built here).
fn genesis_nrk(store: &Store, arr: &[u8; KEY_LEN], d: &NamespaceKeyDomainRecord) -> [u8; KEY_LEN] {
    let rec = store.namespace_roots_record(&d.scope, 1).unwrap().unwrap();
    let authority_id = Id16(*d.nrk.authority().as_bytes());
    let ectx = EscrowContext {
        authority_id,
        authority_epoch: 1,
        secret: EscrowSecret::Nsk {
            tenant_id: Id16(*d.scope.tenant.as_bytes()),
            namespace_id: Id16(*d.scope.namespace.as_bytes()),
        },
        recovery_generation: 1,
    };
    let nsk: [u8; KEY_LEN] = crate::hierarchy::kwp_ctx_v1_unwrap(arr, &ectx, &rec.nsk.wrapped)
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let sctx = crate::hierarchy::SealContext {
        authority_id,
        tenant_id: Id16(*d.scope.tenant.as_bytes()),
        namespace_id: Id16(*d.scope.namespace.as_bytes()),
        hierarchy_id: Id16(*d.hierarchy_id.as_bytes()),
        key_class: 3,
        key_id: Id16(*d.nrk.key_id().as_bytes()),
        key_version: d.nrk.version().get(),
        recovery_generation: 1,
    };
    crate::hierarchy::kwp_ctx_v1_unwrap(&nsk, &sctx, &rec.nrk_sealed)
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap()
}

fn genesis_full(tag: &str, k: u8, n: u8, store_floor: u32, with_roots: bool) -> Product {
    let rng = SystemRandom::new();
    let dir = TempDir::new(tag);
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
    // The AuSK: one PKCS#8, signing the manifest here and sealed into the store below.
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
        officers: officers.clone(),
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
    let manifest = m.to_cbe_bytes().unwrap();

    // The store, through its write API only.
    let arena = SecretArena::new(rustix::param::page_size(), AUSK_SLOT_LEN).unwrap();
    let signer = Arc::new(AuskSigner::from_pkcs8(&arena, ausk_key_id, doc.as_ref()).unwrap());
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: ausk_key_id,
        public_key: &ausk_public,
    }];
    let opts = OpenOptions::new(authority, floor(store_floor));
    let store = Store::genesis(
        dir.path(),
        &opts,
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
                min_software: floor(store_floor),
                ausk_public: vec![ausk_public.clone()],
                genesis_approval: KmsApprovalId::from_bytes(rand16(&rng)).unwrap(),
            },
        )
        .unwrap();
    assert!(store.put_ausk(&next(), &signer).unwrap());
    let provider = CustodyProviderId::from_bytes(rand16(&rng)).unwrap();
    // Two namespaces: one with a security domain and an object-record lineage rotated once with v1 revoked; one
    // with no security domain and a namespace-wide metadata-value lineage.
    let mut namespaces = Vec::new();
    let mut software_ns = None;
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
        let domain_rec = NamespaceKeyDomainRecord {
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
        };
        // the object-record namespace of a software genesis holds roots (S4.14 CP-022)
        let roots = with_roots && sd.is_some();
        let custody = if roots {
            DomainCustody::LocalSoftware { arr: Some(&*arr) }
        } else {
            DomainCustody::DecisionOnly
        };
        assert!(store.ensure_key_domain(&e, &domain_rec, custody).unwrap());
        let nrk = roots.then(|| genesis_nrk(&store, &arr, &domain_rec));
        let key_id = KeyId::from_bytes(rand16(&rng)).unwrap();
        let domain = KeyDomain::new(scope, sd, purpose).unwrap();
        store
            .create_lineage(
                &next(),
                &LineageCreate {
                    key_id,
                    domain,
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
        if let Some(root) = nrk {
            // v1..v3, each a fresh KEK wrapped under the NRK; v1 revoked, v2 DecryptOnly, v3 Active
            let mut keks = Vec::new();
            for v in 1..=3u64 {
                let kek = rand32(&rng);
                let kref_v = KeyRef::new(authority, domain, key_id, KeyVersion::new(v).unwrap());
                let ctx = crate::custody::kek_wrap_context(&kref_v, &domain_rec.nrk);
                let c = VersionCreate {
                    material: KeyMaterialRef::Software {
                        blob: kwp_ctx_v1_wrap(&root, &ctx, kek.as_slice()).unwrap(),
                    },
                    wrap_alg: WRAP_ALG_KMS_KWP_CTX_V1,
                    wrapped_under: Some(domain_rec.nrk),
                    export_permitted: false,
                };
                store.add_version(&next(), &scope, &key_id, &c).unwrap();
                keks.push(kek);
            }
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
            software_ns = Some(SoftwareNs {
                scope,
                key_id,
                keks,
            });
            namespaces.push(NsFacts {
                scope,
                sd,
                key_id,
                purpose,
                states: vec![
                    KeyVersionState::Revoked,
                    KeyVersionState::DecryptOnly,
                    KeyVersionState::Active,
                ],
            });
            continue;
        }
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
    let applied = AuthorityStamp::new(u64::from(epoch), index, member);
    drop(store);
    namespaces.sort_by_key(|n| (*n.scope.tenant.as_bytes(), *n.scope.namespace.as_bytes()));
    let shares = split.iter().map(Share::encode).collect();
    Product {
        dir,
        manifest,
        m,
        shares,
        arr,
        sek,
        ausk_public,
        ausk_key_id,
        ausk_pkcs8: Zeroizing::new(doc.as_ref().to_vec()),
        ausk_scalar,
        applied,
        namespaces,
        software: software_ns,
    }
}

/// The given share encodings, each read into a locked slot through [`read_share`].
pub(crate) fn slots(arena: &SecretArena, raw: &[&[u8]]) -> Vec<SecretSlot> {
    raw.iter()
        .map(|r| read_share(arena, &mut &r[..]).unwrap())
        .collect()
}

fn request<'a>(p: &'a Product, manifest: &'a [u8], sw: &'a ReleaseFloor) -> ExportRequest<'a> {
    ExportRequest {
        state_dir: p.dir.path(),
        manifest,
        software: sw,
        created_at: 1_793_577_700_000,
        time_quality: TimeQuality::Unqualified,
    }
}

pub(crate) fn export_with(p: &Product, raw: &[&[u8]]) -> Result<ExportedBundle, ExportRefusal> {
    let arena = share_arena().unwrap();
    let sw = software();
    export_bundle(
        &request(p, &p.manifest, &sw),
        &slots(&arena, raw),
        &SystemRandom::new(),
    )
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn hex(b: &[u8]) -> Vec<u8> {
    b.iter()
        .flat_map(|x| format!("{x:02x}").into_bytes())
        .collect()
}

fn store_digest(p: &Product) -> Vec<u8> {
    let bytes = std::fs::read(p.dir.path().join(STORE_FILE)).unwrap();
    digest(&SHA256, &bytes).as_ref().to_vec()
}

/// ALLOW: exactly k right shares export a bundle of the store that verifies with the AuSK public key only; its
/// escrow block is the manifest verbatim; each section opens under the rebuilt ARR, and its plaintext is the byte
/// string the layout table gives for the records the fixture wrote (built here by hand, not by the layout codec).
#[test]
fn export_allows_k_right_shares_and_carries_the_store_records() {
    let p = genesis("allow", 2, 3);
    let before = store_digest(&p);
    let b = export_with(&p, &[&p.shares[0][..], &p.shares[2][..]]).unwrap();
    assert_eq!(
        store_digest(&p),
        before,
        "export writes nothing to the store"
    );
    let v = verify_bundle(&b.bytes, &p.ausk_public).unwrap();
    assert_eq!(v.header, b.header);
    assert_eq!(v.signer_key_id, p.ausk_key_id);
    assert_eq!(
        (b.ausk_key_id, &b.ausk_public),
        (p.ausk_key_id, &p.ausk_public)
    );
    assert!(b.rejected_shares.is_empty());
    let h = &v.header;
    assert_eq!(h.authority_id, p.m.authority_id);
    assert_eq!(
        (h.epoch, h.recovery_generation, h.sek_generation),
        (1, 1, 1)
    );
    assert_eq!(
        (h.snapshot_term, h.snapshot_index),
        (p.applied.term(), p.applied.commit_index()),
        "the snapshot position is the store's last applied stamp"
    );
    assert_eq!(h.sections.len(), 2 + p.namespaces.len());
    assert_eq!(
        section_body(&b.bytes, &h.sections[0]).unwrap(),
        p.manifest.as_slice()
    );

    let open = |i: usize| {
        let e = &h.sections[i];
        open_section(
            &p.arr,
            &h.section_context(e),
            section_body(&b.bytes, e).unwrap(),
        )
        .unwrap()
    };
    // layout 2 (S4.14 slice 4): layout 1's body, then the records
    let mut want = vec![0, 2];
    want.extend(p.m.authority_id.0);
    want.extend(1u32.to_be_bytes());
    want.extend(1u64.to_be_bytes());
    want.extend(1u32.to_be_bytes());
    want.extend(1u16.to_be_bytes());
    want.extend(p.ausk_key_id.0);
    want.extend(97u16.to_be_bytes());
    want.extend(&p.ausk_public);
    want.extend([2, 3]);
    want.extend(3u32.to_be_bytes());
    for o in &p.m.officers {
        want.extend(o.officer_id.0);
        want.extend(o.principal_id.0);
        want.push(o.share_x);
    }
    want.extend(0u32.to_be_bytes());
    want.extend(1u64.to_be_bytes());
    let infra_plain = open(1);
    let tail = infra_plain
        .strip_prefix(want.as_slice())
        .expect("infrastructure, layout 2: layout 1's body first");
    // the tail by hand: one record, family 0x01 at the authority key, then its DM-CBE value
    let key = crate::state::families::authority_key();
    let mut head = 1u32.to_be_bytes().to_vec();
    head.push(0x01);
    head.extend(u16::try_from(key.len()).unwrap().to_be_bytes());
    head.extend(&key);
    let value = tail
        .strip_prefix(head.as_slice())
        .expect("one authority record");
    let (len, value) = value.split_at(4);
    assert_eq!(
        u32::from_be_bytes(len.try_into().unwrap()) as usize,
        value.len()
    );
    let a =
        <crate::state::records::AuthorityRecord as crate::state::codec::Record>::from_record_bytes(
            value,
        )
        .unwrap();
    assert_eq!(a.authority_id.as_bytes(), &p.m.authority_id.0);
    for (i, ns) in p.namespaces.iter().enumerate() {
        let e = &h.sections[2 + i];
        assert_eq!(
            (e.tenant.0, e.namespace.0),
            (*ns.scope.tenant.as_bytes(), *ns.scope.namespace.as_bytes())
        );
        let mut want = vec![0, 2];
        want.extend(ns.scope.tenant.as_bytes());
        want.extend(ns.scope.namespace.as_bytes());
        want.extend(ns.sd.map_or([0; 16], |s| *s.as_bytes()));
        want.extend(1u32.to_be_bytes());
        want.extend(ns.key_id.as_bytes());
        want.extend(ns.purpose.code().to_be_bytes());
        want.extend(u32::try_from(ns.states.len()).unwrap().to_be_bytes());
        for (n, st) in ns.states.iter().enumerate() {
            want.extend(u64::try_from(n + 1).unwrap().to_be_bytes());
            want.extend((*st as u16).to_be_bytes());
        }
        let plain = open(2 + i);
        assert!(
            plain.starts_with(want.as_slice()),
            "namespace {i}, layout 2: layout 1's body first"
        );
        // the records: each keyed under this namespace, one domain, one lineage, every version
        let recs = NamespaceLayoutV1::decode(&plain).unwrap().records;
        let count = |f: u8| recs.iter().filter(|r| r.family == f).count();
        for r in &recs {
            assert_eq!(r.key[0], r.family);
            assert_eq!(&r.key[1..17], ns.scope.tenant.as_bytes());
            assert_eq!(&r.key[17..33], ns.scope.namespace.as_bytes());
        }
        assert_eq!((count(0x10), count(0x13)), (1, 1), "namespace {i}");
        assert_eq!(count(0x14), ns.states.len(), "namespace {i}");
    }
    // The layout codec reads back what it wrote.
    let infra = InfraLayoutV1::decode(&open(1)).unwrap();
    assert_eq!(infra.officers, p.m.officers);
    assert_eq!(infra.revocation_seq, 1);
    let ns0 = NamespaceLayoutV1::decode(&open(2)).unwrap();
    assert_eq!(ns0.lineages.len(), 1);
}

/// ALLOW with more than k shares, one of them foreign: a passing k-subset gives ARR and the foreign index is named.
#[test]
fn export_names_a_foreign_share_among_more_than_k() {
    let p = genesis("extra", 2, 3);
    let q = genesis("extra-other", 2, 3);
    // The foreign share comes first, so the first k-subset fails and the subset search names it.
    let b = export_with(&p, &[&q.shares[0][..], &p.shares[1][..], &p.shares[2][..]]).unwrap();
    assert_eq!(b.rejected_shares, vec![1]);
    verify_bundle(&b.bytes, &p.ausk_public).unwrap();
}

#[track_caller]
fn refused(r: Result<ExportedBundle, ExportRefusal>, kind: ExportRefusalKind) {
    let e = r.unwrap_err();
    assert_eq!(e.kind(), kind, "{e}");
}

/// DENY: one right share and one valid share of another authority's genesis (same index) rebuild another ARR.
#[test]
fn export_refuses_a_share_of_another_authority() {
    let p = genesis("foreign", 2, 3);
    let q = genesis("foreign-other", 2, 3);
    refused(
        export_with(&p, &[&p.shares[0][..], &q.shares[1][..]]),
        ExportRefusalKind::ArrMismatch,
    );
}

/// DENY: a share with one flipped `y` byte rebuilds another ARR; a share with index 0 or of the wrong length is
/// malformed.
#[test]
fn export_refuses_a_corrupted_share() {
    let p = genesis("corrupt", 2, 3);
    let mut bad = *p.shares[1];
    bad[7] ^= 0x01;
    refused(
        export_with(&p, &[&p.shares[0][..], &bad[..]]),
        ExportRefusalKind::ArrMismatch,
    );
    let mut zero = *p.shares[1];
    zero[0] = 0;
    refused(
        export_with(&p, &[&p.shares[0][..], &zero[..]]),
        ExportRefusalKind::MalformedShare,
    );
    let arena = share_arena().unwrap();
    for len in [0, SHARE_LEN - 1, SHARE_LEN + 1] {
        let raw = vec![1u8; len];
        let e = read_share(&arena, &mut raw.as_slice()).unwrap_err();
        assert_eq!(e.kind(), ExportRefusalKind::MalformedShare, "{len} bytes");
    }
}

/// The read end of a pipe holding `bytes` (write end closed) as a bare descriptor number that no `OwnedFd` owns, as an
/// argv-named descriptor is; never closed, so the number is not reused in the test process.
fn piped(bytes: &[u8]) -> i32 {
    use std::io::Write;
    use std::os::fd::IntoRawFd;
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(bytes).unwrap();
    drop(writer);
    reader.into_raw_fd()
}

/// ALLOW: shares on pipe descriptors read into locked slots and export. DENY: one byte short or long on a pipe is a
/// malformed share; descriptors 0-2, negative and unopened descriptors are unreadable; a number read once is
/// unreadable in a later call.
#[test]
fn read_share_fds_takes_pipes_and_refuses_bad_lengths_or_descriptors() {
    let p = genesis("share-fd", 2, 3);
    let arena = share_arena().unwrap();
    let fds = [piped(&p.shares[0][..]), piped(&p.shares[2][..])];
    let shares = read_share_fds(&arena, &fds).unwrap();
    let sw = software();
    let rng = SystemRandom::new();
    assert!(export_bundle(&request(&p, &p.manifest, &sw), &shares, &rng).is_ok());
    let again = read_share_fds(&arena, &fds[..1]).unwrap_err();
    assert_eq!(again.kind(), ExportRefusalKind::Unreadable, "read twice");
    for len in [SHARE_LEN - 1, SHARE_LEN + 1] {
        let e = read_share_fds(&arena, &[piped(&vec![1u8; len])]).unwrap_err();
        assert_eq!(e.kind(), ExportRefusalKind::MalformedShare, "{len} bytes");
    }
    for fd in [0, 1, 2, -1, 1_000_000] {
        let e = read_share_fds(&arena, &[fd]).unwrap_err();
        assert_eq!(e.kind(), ExportRefusalKind::Unreadable, "descriptor {fd}");
    }
}

/// DENY: the same descriptor number given twice in one call is refused before any descriptor is read: the pipe
/// still holds its share and reads in a later call; a reserved number after a good one is refused the same way.
#[test]
fn read_share_fds_refuses_a_repeated_number_before_any_read() {
    let p = genesis("share-fd-twice", 2, 3);
    let arena = share_arena().unwrap();
    let a = piped(&p.shares[0][..]);
    let b = piped(&p.shares[1][..]);
    let e = read_share_fds(&arena, &[a, b, a]).unwrap_err();
    assert_eq!(e.kind(), ExportRefusalKind::DuplicateShare);
    let e = read_share_fds(&arena, &[a, 2]).unwrap_err();
    assert_eq!(e.kind(), ExportRefusalKind::Unreadable);
    let shares = read_share_fds(&arena, &[a, b]).unwrap();
    let sw = software();
    let rng = SystemRandom::new();
    assert!(export_bundle(&request(&p, &p.manifest, &sw), &shares, &rng).is_ok());
}

/// DENY: k-1 shares; the same share twice; two different shares claiming one index.
#[test]
fn export_refuses_too_few_or_repeated_shares() {
    let p = genesis("few", 2, 3);
    refused(
        export_with(&p, &[&p.shares[0][..]]),
        ExportRefusalKind::TooFewShares,
    );
    refused(export_with(&p, &[]), ExportRefusalKind::TooFewShares);
    refused(
        export_with(&p, &[&p.shares[0][..], &p.shares[0][..]]),
        ExportRefusalKind::DuplicateShare,
    );
    let mut same_x = *p.shares[1];
    same_x[0] = p.shares[0][0];
    refused(
        export_with(&p, &[&p.shares[0][..], &same_x[..]]),
        ExportRefusalKind::DuplicateShare,
    );
}

/// DENY: the right shares against a manifest whose `arr_commitment` is not this ARR's. The commitment is checked
/// before the manifest's signature (which the edit breaks too), so this is the ARR check itself refusing.
#[test]
fn export_refuses_a_manifest_committing_to_another_arr() {
    let p = genesis("commit", 2, 3);
    let mut m = p.m.clone();
    m.arr_commitment[0] ^= 0x01;
    let tampered = m.to_cbe_bytes().unwrap();
    let arena = share_arena().unwrap();
    let sw = software();
    let r = export_bundle(
        &request(&p, &tampered, &sw),
        &slots(&arena, &[&p.shares[0][..], &p.shares[1][..]]),
        &SystemRandom::new(),
    );
    refused(r, ExportRefusalKind::ArrMismatch);
}

/// DENY: no store in the state directory (genesis never ran); a release floor above this binary.
#[test]
fn export_refuses_without_a_store_or_above_the_floor() {
    let p = genesis("nostore", 2, 3);
    std::fs::remove_file(p.dir.path().join(STORE_FILE)).unwrap();
    refused(
        export_with(&p, &[&p.shares[0][..], &p.shares[1][..]]),
        ExportRefusalKind::Uninitialized,
    );
    let q = genesis("floor", 2, 3);
    let arena = share_arena().unwrap();
    let old = ReleaseFloor {
        artifact_name: "nv-stx-kms".to_owned(),
        security_version: 0,
    };
    let r = export_bundle(
        &request(&q, &q.manifest, &old),
        &slots(&arena, &[&q.shares[0][..], &q.shares[1][..]]),
        &SystemRandom::new(),
    );
    refused(r, ExportRefusalKind::ReleaseFloor);
}

/// DENY: a section opens only under its own context and the right ARR; a section of the wrong length is refused.
#[test]
fn open_section_refuses_another_context_or_arr() {
    let p = genesis("open", 2, 3);
    let b = export_with(&p, &[&p.shares[1][..], &p.shares[2][..]]).unwrap();
    let h = &b.header;
    let e = &h.sections[2];
    let body = section_body(&b.bytes, e).unwrap();
    // PRESERVE: its own context and ARR.
    open_section(&p.arr, &h.section_context(e), body).unwrap();
    let mut other = e.clone();
    other.kind = SECTION_INFRA;
    let kind = |r: Result<Zeroizing<Vec<u8>>, BundleRefusal>| r.unwrap_err().kind();
    assert_eq!(
        kind(open_section(&p.arr, &h.section_context(&other), body)),
        RefusalKind::SectionOpen
    );
    let mut wrong = *p.arr;
    wrong[0] ^= 1;
    assert_eq!(
        kind(open_section(&wrong, &h.section_context(e), body)),
        RefusalKind::SectionOpen
    );
    assert_eq!(
        kind(open_section(&p.arr, &h.section_context(e), &body[..60])),
        RefusalKind::SectionOpen
    );
}

/// No secret in the bundle, raw or hex: every share, ARR, the SEK and the AuSK private scalar. Non-vacuous: each
/// needle is first found where it must be (the share in what `read_share` was given, ARR in the Shamir result, the
/// scalar inside the AuSK PKCS#8 the store sealed), and a bundle with the needle appended is caught.
#[test]
fn the_bundle_holds_no_share_arr_sek_or_ausk_scalar() {
    let p = genesis("scan", 2, 3);
    let b = export_with(&p, &[&p.shares[0][..], &p.shares[1][..]]).unwrap();
    let rebuilt = shamir::combine(
        &[
            Share::decode(&p.shares[0][..]).unwrap(),
            Share::decode(&p.shares[1][..]).unwrap(),
        ],
        2,
    )
    .unwrap();
    assert_eq!(
        rebuilt.as_slice(),
        p.arr.as_slice(),
        "ARR is where it must be"
    );
    assert!(
        contains(&p.ausk_pkcs8, &p.ausk_scalar),
        "the scalar is inside the AuSK PKCS#8"
    );
    assert_eq!(p.ausk_scalar.len(), 48);
    let mut needles: Vec<(String, Vec<u8>)> = vec![
        ("ARR".to_owned(), p.arr.to_vec()),
        ("SEK".to_owned(), p.sek.to_vec()),
        ("AuSK scalar".to_owned(), p.ausk_scalar.to_vec()),
    ];
    for (i, s) in p.shares.iter().enumerate() {
        needles.push((format!("share {i}"), s.to_vec()));
        needles.push((format!("share {i} y"), s[1..].to_vec()));
    }
    for (what, needle) in needles {
        for form in [needle.clone(), hex(&needle)] {
            let mut planted = b.bytes.clone();
            planted.extend(&form);
            assert!(
                contains(&planted, &form),
                "{what}: the scan finds a planted copy"
            );
            assert!(!contains(&b.bytes, &form), "{what} is in the bundle");
        }
    }
}

/// The release floor of the store's own `AuthorityRecord`, read back through the store's view (the oracle of the
/// floor tests: what the store holds, not what the export computed).
fn stored_authority_floor(p: &Product, sv: u32) -> ReleaseFloor {
    let arena = SecretArena::new(rustix::param::page_size(), AUSK_SLOT_LEN).unwrap();
    let signer = Arc::new(AuskSigner::from_pkcs8(&arena, p.ausk_key_id, &p.ausk_pkcs8).unwrap());
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: p.ausk_key_id,
        public_key: &p.ausk_public,
    }];
    let authority = KeyAuthorityId::from_bytes(p.m.authority_id.0).unwrap();
    let store = Store::open(
        p.dir.path(),
        &OpenOptions::new(authority, floor(sv)),
        &pinned,
        Arc::new(TestSek(*p.sek)),
        signer,
    )
    .unwrap();
    let now = QualifiedNow::new(
        UnixMillis::from_millis(1_793_577_900_000),
        UnixMillis::from_millis(1_793_577_901_500),
        TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(1).unwrap(),
        NodeId::from_bytes([7; 16]).unwrap(),
    )
    .unwrap();
    let view = store
        .view(ViewContext {
            entry: EntryContext {
                stamp: p.applied,
                audit: AuditIndex(0),
                now,
            },
            audit_tier: AuditReserveTier::Normal,
        })
        .unwrap();
    view.authority_record().unwrap().unwrap().min_software
}

/// The product's store opened as its member, so a test can change it through the store's API before an export.
pub(crate) fn open_source(p: &Product) -> Store {
    let arena = SecretArena::new(rustix::param::page_size(), AUSK_SLOT_LEN).unwrap();
    let signer = Arc::new(AuskSigner::from_pkcs8(&arena, p.ausk_key_id, &p.ausk_pkcs8).unwrap());
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: p.ausk_key_id,
        public_key: &p.ausk_public,
    }];
    let authority = KeyAuthorityId::from_bytes(p.m.authority_id.0).unwrap();
    Store::open(
        p.dir.path(),
        &OpenOptions::new(authority, software()),
        &pinned,
        Arc::new(TestSek(*p.sek)),
        signer,
    )
    .unwrap()
}

/// A copy of bundle `b` with the header's `min_software` set to `to`, laid out again and signed by the real AuSK, so
/// only the floor check can refuse it.
fn with_header_floor(p: &Product, b: &[u8], to: ReleaseFloor) -> Vec<u8> {
    let (mut h, _) = BundleHeader::decode(b).unwrap();
    let bodies: Vec<Vec<u8>> = h
        .sections
        .iter()
        .map(|e| section_body(b, e).unwrap().to_vec())
        .collect();
    h.min_software = to;
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &p.ausk_pkcs8).unwrap();
    assemble_bundle(&mut h, &bodies, |input| {
        Ok(vec![RecordSignature {
            sig_alg: SigAlg::EcdsaP384Sha384,
            signer_key_id: p.ausk_key_id,
            signature: kp
                .sign(&SystemRandom::new(), input)
                .unwrap()
                .as_ref()
                .to_vec(),
        }])
    })
    .unwrap()
}

/// ALLOW (SEAM-22 INV-KMS-29): a store whose floor was raised above the manifest's exports a header carrying the
/// store's floor (oracle: the store's `AuthorityRecord`), and the bundle verifies. DENY: a binary below the raised
/// store floor is refused by the store's format guard. PRESERVE: a store at the manifest's floor carries that floor.
#[test]
fn export_header_floor_is_the_raised_store_floor() {
    let p = genesis_with_store_floor("floor-up", 2, 3, 2);
    let record = stored_authority_floor(&p, 2);
    assert_eq!(record, floor(2), "the store holds the raised floor");
    assert_eq!(p.m.min_software, floor(1), "the manifest's floor is lower");
    let arena = share_arena().unwrap();
    let sw = floor(2);
    let shares = slots(&arena, &[&p.shares[0][..], &p.shares[1][..]]);
    let b = export_bundle(
        &request(&p, &p.manifest, &sw),
        &shares,
        &SystemRandom::new(),
    )
    .unwrap();
    assert_eq!(b.header.min_software, record);
    let v = verify_bundle(&b.bytes, &p.ausk_public).unwrap();
    assert_eq!(v.header.min_software, record);
    refused(
        export_with(&p, &[&p.shares[0][..], &p.shares[1][..]]),
        ExportRefusalKind::StateRefused,
    );
    let q = genesis("floor-same", 2, 3);
    let b = export_with(&q, &[&q.shares[0][..], &q.shares[1][..]]).unwrap();
    assert_eq!(b.header.min_software, q.m.min_software);
}

/// The bundle floor is the highest floor in the anti-rollback order; floors of two artifacts are refused, never
/// ordered by name.
#[test]
fn bundle_floor_takes_the_maximum_and_refuses_another_artifact() {
    assert_eq!(
        bundle_floor(&floor(1), &[&floor(3), &floor(2)]).unwrap(),
        floor(3)
    );
    assert_eq!(
        bundle_floor(&floor(4), &[&floor(3), &floor(2)]).unwrap(),
        floor(4)
    );
    let other = ReleaseFloor {
        artifact_name: "kms-feasibility".to_owned(),
        security_version: 9,
    };
    assert_eq!(
        bundle_floor(&floor(1), &[&other]).unwrap_err().kind(),
        ExportRefusalKind::FloorIncomparable
    );
    assert_eq!(
        bundle_floor(&other, &[&floor(1)]).unwrap_err().kind(),
        ExportRefusalKind::FloorIncomparable
    );
}

/// DENY: a bundle whose header floor is lowered below its escrow manifest's floor (or names another artifact),
/// re-signed so the signature is valid, is refused by `verify_bundle`. PRESERVE: the same re-signing at the
/// manifest's floor verifies, so the refusal is the floor check's.
#[test]
fn verify_refuses_a_header_floor_below_the_manifest() {
    let p = genesis("floor-down", 2, 3);
    let b = export_with(&p, &[&p.shares[0][..], &p.shares[1][..]]).unwrap();
    let same = with_header_floor(&p, &b.bytes, p.m.min_software.clone());
    verify_bundle(&same, &p.ausk_public).unwrap();
    let other = ReleaseFloor {
        artifact_name: "kms-feasibility".to_owned(),
        security_version: 1,
    };
    for low in [floor(0), other] {
        let down = with_header_floor(&p, &b.bytes, low.clone());
        let e = verify_bundle(&down, &p.ausk_public).unwrap_err();
        assert_eq!(e.kind(), RefusalKind::MinSoftwareBelowFloor, "{low:?}: {e}");
        assert_eq!(e.kind().as_str(), "min-software-below-floor");
    }
}

/// SEAM-22 INV-KMS-31. ALLOW: the export's SEK generations (here three, the newest escrowed first) are held in
/// `SecretSlot`s of one locked SEK arena: while `EscrowedSek` lives, every slot of that arena is taken, one per
/// generation; `SekSource` lends each generation's exact key and the highest as current; once it drops, every slot is
/// free again and reads zero. DENY: an escrow whose commitment is not its SEK's is refused, and no SEK is returned.
#[test]
fn export_holds_every_sek_generation_in_a_locked_arena_slot() {
    let p = genesis("sek-slots", 2, 3);
    let rng = SystemRandom::new();
    let mut m = p.m.clone();
    let mut want = vec![(1u32, p.sek.to_vec())];
    for generation in [3u32, 2] {
        let sek = rand32(&rng);
        let ctx = EscrowContext {
            authority_id: m.authority_id,
            authority_epoch: m.epoch,
            secret: EscrowSecret::Sek {
                generation: NonZeroU32::new(generation).unwrap(),
            },
            recovery_generation: m.recovery_generation,
        };
        m.sek_escrows.push(EscrowRecord {
            scope: EscrowScope::Authority,
            secret_kind: SecretKind::Sek,
            recovery_generation: m.recovery_generation,
            secret_generation: NonZeroU32::new(generation),
            wrapped: kwp_ctx_v1_wrap(&p.arr, &ctx, sek.as_slice())
                .unwrap()
                .try_into()
                .unwrap(),
            commitment: commitment(sek.as_slice(), &ctx),
        });
        want.push((generation, sek.to_vec()));
    }
    let keys_arena = SecretArena::new(rustix::param::page_size(), KEY_LEN).unwrap();
    let mut arr = keys_arena.alloc().unwrap();
    arr.fill(|b| b.copy_from_slice(p.arr.as_slice())).unwrap();

    let sek: EscrowedSek = open_seks(&arr, &m).unwrap();
    // The type: every generation is a `SecretSlot`, never a heap buffer.
    let newest: &SecretSlot = &sek.newest.1;
    let arena = newest.arena();
    assert_eq!(arena.slot_len(), KEY_LEN);
    assert_eq!(arena.slots(), want.len(), "one slot per generation");
    assert_eq!(arena.available().unwrap(), 0, "every SEK is in the arena");
    let indices: Vec<usize> = std::iter::once(&sek.newest)
        .chain(&sek.older)
        .map(|(_, s)| s.index())
        .collect();
    assert_eq!(sek.newest.0, 3, "the highest generation is current");
    let mut current = None;
    assert!(sek.with_current(&mut |g, k| current = Some((g, k.to_vec()))));
    assert_eq!(current, Some((3, want[1].1.clone())));
    for (generation, key) in &want {
        let mut lent = None;
        assert!(sek.with_generation(*generation, &mut |k| lent = Some(k.to_vec())));
        assert_eq!(lent.as_ref(), Some(key), "generation {generation}");
    }
    assert!(!sek.with_generation(4, &mut |_| panic!("no generation 4")));
    drop(sek);
    assert_eq!(arena.available().unwrap(), want.len(), "every slot is free");
    for i in indices {
        assert_eq!(arena.raw_slot(i), vec![0; KEY_LEN], "slot {i} zeroized");
    }

    let mut bad = m.clone();
    bad.sek_escrows[1].commitment[0] ^= 1;
    let e = open_seks(&arr, &bad).map(|_| ()).unwrap_err();
    assert_eq!(e.kind(), ExportRefusalKind::Escrow, "{e}");
}
