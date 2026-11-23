//! Test fixtures shared by `serve`'s in-crate tests ([`crate::tests`]) and the end-to-end test that runs the real
//! binary (`tests/client_e2e.rs`, which includes this file by `#[path]`): scratch directories, the development genesis
//! of the SEAM-22 state (`kms-feasibility genesis`, through kms-core's public APIs: the manifest codec, Shamir, the
//! escrow constructions, `Store::genesis` and its write API), and PEM writing. Test code only: compiled under
//! `#[cfg(test)]` here and in the integration test crate, so it names nothing of `serve` or `session`; the state
//! layout and release floor it writes are stated here ([`manifest_path`], [`store_dir`], [`STORE_FLOOR`]), not taken
//! from the code under test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::num::NonZeroU32;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_kms_core::custody::working_key_wrap_context;
use nv_stx_kms_core::hierarchy::{
    ArrCommitContext, EscrowContext, EscrowSecret, Id16, KEY_LEN, KekWrapContext, SealContext,
    commitment, kwp_ctx_v1_unwrap, kwp_ctx_v1_wrap,
};
use nv_stx_kms_core::policy::{AuditIndex, DomainState, KeyVersionState};
use nv_stx_kms_core::seal::manifest::{
    EscrowRecord, EscrowScope, OfficerEntry, PinnedKey, ReleaseFloor, SecretKind, UnsealManifest,
};
use nv_stx_kms_core::seal::shamir::{self, ShamirParams, Share};
use nv_stx_kms_core::seal::unseal::SekKeys;
use nv_stx_kms_core::secret_memory::SecretArena;
use nv_stx_kms_core::state::ausk::AUSK_SLOT_LEN;
use nv_stx_kms_core::state::records::{
    AdmissionFeedRecord, AssignmentRecord, AuthorityRecord, BepRecord, KeyClass, KeyMaterialRef,
    KeyPolicyRecord, NamespaceKeyDomainRecord, OfficerPolicy, PolicyPool, PolicyRate,
    RevocationClass, RevocationReason, TrustDomain, WRAP_ALG_KMS_KWP_CTX_V1,
};
use nv_stx_kms_core::state::store::DomainCustody;
use nv_stx_kms_core::state::{
    AuskSigner, AuthoritySigner, EntryContext, LineageCreate, OpenOptions as StoreOptions, Store,
    VersionCreate, with_current_sek,
};
use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::AuthorityStamp;
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KmsClientRole, ReleaseMode, SigAlg};
use nv_stx_locks::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_types::generation::{KeyPolicyGeneration, RecoveryGeneration, TimePolicyGeneration};
use nv_stx_types::id::{
    BucketEncryptionProfileId, CustodyProviderId, InstanceId, KeyAuthorityId, KeyHierarchyId,
    KeyId, KmsApprovalId, KmsMemberId, NamespaceId, NodeId, SecurityDomainId, TenantId,
};
use nv_stx_types::profile::ProfileRef;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceRole;
use zeroize::Zeroizing;

// ---- the state layout `serve` reads (serve.rs module docs "The state")

/// The unseal manifest under the state directory.
fn manifest_path(state_dir: &Path) -> PathBuf {
    state_dir.join("unseal").join("manifest.v1")
}

/// The state store's directory under the state directory.
fn store_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("state")
}

/// The release floor genesis writes into the store: the `nv-stx-kms` artifact at security version 1.
const STORE_FLOOR: (&str, u32) = ("nv-stx-kms", 1);

// ---- scratch directories

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A fresh 0700 directory under the temp root, removed on drop.
pub(crate) struct Scratch(pub(crate) PathBuf);

impl Scratch {
    pub(crate) fn new(tag: &str) -> Scratch {
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("nvkms-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        // whatever the umask
        fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        Scratch(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn write_file(path: &Path, bytes: &[u8], mode: u32) {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
}

pub(crate) fn random16() -> [u8; 16] {
    let mut b = [0u8; 16];
    loop {
        SystemRandom::new().fill(&mut b).unwrap();
        if b != [0u8; 16] {
            return b;
        }
    }
}

fn profile(id: &str) -> ProfileRef {
    ProfileRef {
        id: id.parse().unwrap(),
        version: 1,
    }
}

/// The wall clock in Unix milliseconds (test code: the entries genesis writes need a time interval).
#[allow(
    clippy::disallowed_methods,
    reason = "test fixture: genesis entries are stamped with the wall clock, as serve's development stand-in is"
)]
fn wall_ms() -> i64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(d.as_millis()).unwrap()
}

/// The wall clock ± 1 s as a qualified time on a random node.
pub(crate) fn test_now() -> QualifiedNow {
    let ms = wall_ms();
    QualifiedNow::new(
        UnixMillis::from_millis(ms - 1_000),
        UnixMillis::from_millis(ms + 1_000),
        TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(1).unwrap(),
        NodeId::from_bytes(random16()).unwrap(),
    )
    .unwrap()
}

// ---- the persisted state (`kms-feasibility genesis`, through kms-core's public APIs)

/// The development genesis's facts the client and the tests need.
#[derive(Clone)]
pub(crate) struct Fixture {
    pub(crate) authority: [u8; 16],
    /// The member that applied genesis's entries (the stamp member of every later entry); zero without a store.
    pub(crate) member: [u8; 16],
    pub(crate) node: [u8; 16],
    pub(crate) instance: [u8; 16],
    pub(crate) scope: NamespaceScope,
    pub(crate) domain: KeyDomain,
    pub(crate) key_id: KeyId,
    pub(crate) ausk_public: Vec<u8>,
    /// The encoded officer shares (`x ‖ y`).
    pub(crate) shares: Vec<Vec<u8>>,
    /// The pool-DEK facts of a [`Genesis::pool`] genesis.
    pub(crate) pool: Option<PoolFixture>,
    /// The manifest-auth facts of a [`Genesis::manifest_auth`] genesis.
    pub(crate) manifest_auth: Option<ManifestAuthFixture>,
    /// The `metadata-value` facts of a [`Genesis::metadata_value`] genesis.
    pub(crate) metadata_value: Option<MetadataValueFixture>,
}

/// A working-key domain a genesis adds (mode 1, [`populate_working_key`]): the domain, its policy (storage may lease
/// a working key, mode 1, export permitted), a KEK lineage (v1, under the NRK) and a working-key lineage below it (v1,
/// a fresh key of the purpose's length wrapped under the KEK with `kms-kwp-ctx-v1` and the `NXK1` 0x0302 context).
#[derive(Clone)]
pub(crate) struct WorkingKeyFixture {
    /// The working key's domain.
    pub(crate) domain: KeyDomain,
    /// Its KEK lineage.
    pub(crate) kek_id: KeyId,
    /// Its working-key lineage.
    pub(crate) working_id: KeyId,
    /// The working key's bytes (test only: the oracle a leased key is compared with).
    pub(crate) working_key: Zeroizing<Vec<u8>>,
}

/// What a [`Genesis::manifest_auth`] genesis adds (S4.12b C2b-1): the `manifest-auth` domain of [`Fixture::scope`]
/// in [`Fixture::domain`]'s security domain, storage `MAC|MAC_VERIFY`, a 48-byte MAC key.
pub(crate) type ManifestAuthFixture = WorkingKeyFixture;

/// What a [`Genesis::metadata_value`] genesis adds (S4.15 MV-a): the genesis namespace's `metadata-value` domain
/// (namespace-wide, no security domain), storage `SEAL|OPEN`, a 32-byte working key.
pub(crate) type MetadataValueFixture = WorkingKeyFixture;

/// What a [`Genesis::pool`] genesis adds (WP-M0-20 task 4c slice 2a): a BEP of [`Fixture::domain`], and a second
/// namespace B in the same `local-software` custody with its own domain, BEP, policy, assignment of the genesis
/// instance, and key (version 1 active, a KEK under B's NRK).
#[derive(Clone, Copy)]
pub(crate) struct PoolFixture {
    /// The BEP of [`Fixture::domain`] (suite [`POOL_SUITE`]).
    pub(crate) bep: BucketEncryptionProfileId,
    /// Namespace B's scope.
    pub(crate) other_scope: NamespaceScope,
    /// Namespace B's `object-record` domain.
    pub(crate) other_domain: KeyDomain,
    /// Namespace B's key.
    pub(crate) other_key_id: KeyId,
    /// Namespace B's BEP (suite [`POOL_SUITE`]).
    pub(crate) other_bep: BucketEncryptionProfileId,
    /// (S4.10d, [`Genesis::second_bep`]) A second BEP of [`Fixture::domain`] (suite [`POOL_SUITE`]), so a test holds
    /// two encrypted buckets of one namespace under different BEPs; `None` otherwise.
    pub(crate) second_bep: Option<BucketEncryptionProfileId>,
    /// (S4.3, [`Genesis::rotated`]) The KEK bytes of [`Fixture::key_id`] version 1, so a test can wrap a DEK under
    /// the now `DecryptOnly` version itself; `None` otherwise.
    pub(crate) v1_kek: Option<[u8; KEY_LEN]>,
}

/// The record suite of a pool genesis's BEPs (a payload suite: not `none` 0x0201, not invalid 0x0000), version 1.
pub(crate) const POOL_SUITE: (u16, u16) = (0x0202, 1);

impl Fixture {
    pub(crate) fn shares(&self, idx: &[usize]) -> Vec<Share> {
        idx.iter()
            .map(|&i| Share::decode(&self.shares[i]).unwrap())
            .collect()
    }
    pub(crate) fn all_shares(&self) -> Vec<Share> {
        (0..self.shares.len())
            .map(|i| Share::decode(&self.shares[i]).unwrap())
            .collect()
    }
}

/// How genesis writes the state.
#[derive(Clone, Copy)]
pub(crate) struct Genesis {
    pub(crate) k: u8,
    pub(crate) n: u8,
    /// Create the state store (otherwise only the manifest exists).
    pub(crate) store: bool,
    /// Rotate to version 2 and revoke version 1.
    pub(crate) revoke_v1: bool,
    /// `local-software` custody (S4.14 CP-022): the domain is created with its roots under the genesis ARR, and every
    /// version holds a fresh KEK wrapped under the NRK (`Software` material) instead of the decision-only reference.
    pub(crate) software: bool,
    /// Pool DEKs (needs `software`): after the entries above, the domain's BEP and namespace B ([`PoolFixture`]), in
    /// [`POOL_ENTRIES`] more entries.
    pub(crate) pool: bool,
    /// A manifest-auth working key (needs `software`): after the entries above (the rotation's included),
    /// [`ManifestAuthFixture`] in [`manifest_auth_entries`] more entries.
    pub(crate) manifest_auth: bool,
    /// (S4.3; needs `pool`, not `revoke_v1`) After the pool entries, rotate [`Fixture::key_id`] to version 2 (`Active`;
    /// version 1 becomes `DecryptOnly`) in [`ROTATED_ENTRIES`] more entry, and keep version 1's KEK bytes in
    /// [`PoolFixture::v1_kek`].
    pub(crate) rotated: bool,
    /// (S4.15 MV-a; needs `software`) After the manifest-auth entries, the genesis namespace's `metadata-value` domain
    /// ([`MetadataValueFixture`]) in [`METADATA_VALUE_ENTRIES`] more entries (its working key is never revoked).
    pub(crate) metadata_value: bool,
    /// (S4.10d; needs `pool`) After every entry above, a second BEP of the domain ([`PoolFixture::second_bep`]) in
    /// [`SECOND_BEP_ENTRIES`] more entry.
    pub(crate) second_bep: bool,
    /// The domain's namespace scope, (tenant, namespace), when a caller pins it (S4.12b C2b-2: storage's route test
    /// admits one fixed namespace); `None`, every other caller: a fresh random scope.
    pub(crate) scope: Option<([u8; 16], [u8; 16])>,
}

/// The entries a [`Genesis::metadata_value`] genesis adds: the `metadata-value` policy, its KEK lineage and version 1,
/// its working-key lineage and version 1.
pub(crate) const METADATA_VALUE_ENTRIES: u64 = 5;

/// The entries a [`Genesis::rotated`] genesis adds after the pool's: the rotation to version 2.
pub(crate) const ROTATED_ENTRIES: u64 = 1;

/// The entries a [`Genesis::second_bep`] genesis adds after all the others: the second BEP.
pub(crate) const SECOND_BEP_ENTRIES: u64 = 1;

/// The development genesis: 1-of-1, a store, version 1 active. It writes entries 1..=8 (10 with `revoke_v1`, and
/// [`POOL_ENTRIES`] more with `pool`).
pub(crate) const DEV: Genesis = Genesis {
    k: 1,
    n: 1,
    store: true,
    revoke_v1: false,
    software: false,
    pool: false,
    manifest_auth: false,
    rotated: false,
    metadata_value: false,
    second_bep: false,
    scope: None,
};

impl Genesis {
    /// The genesis a test starts from ([`DEV`]); a test names only the fields it is about, with
    /// `..Genesis::test_default()`, so a new field is added in [`DEV`] alone. Const, as the tests' genesis consts need.
    pub(crate) const fn test_default() -> Self {
        DEV
    }
}

/// The entries a `manifest_auth` genesis adds: the domain's policy, the KEK lineage and version, the working-key
/// lineage and version, and with `revoke_v1` the working key's revocation.
pub(crate) const fn manifest_auth_entries(manifest_auth: bool, revoke_v1: bool) -> u64 {
    match (manifest_auth, revoke_v1) {
        (false, _) => 0,
        (true, false) => 5,
        (true, true) => 6,
    }
}

/// The entries a `pool` genesis adds: the domain's BEP, then namespace B's domain, policy, assignment, lineage,
/// version and BEP.
pub(crate) const POOL_ENTRIES: u64 = 7;

/// Writes `unseal/manifest.v1` (AuSK-signed, k-of-n escrow) and, with `g.store`, the state store under `state/` with
/// the development facts (`kms-feasibility genesis_store`).
pub(crate) fn genesis(state_dir: &Path, g: Genesis) -> Fixture {
    let rng = SystemRandom::new();
    let key = || {
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        rng.fill(k.as_mut_slice()).unwrap();
        k
    };
    let (arr, canary) = (key(), key());
    // SEAM-22 INV-KMS-31: the SEK is drawn into its locked arena slot, as kms-feasibility genesis does
    let sek = SekKeys::generate(NonZeroU32::MIN, &rng).unwrap();
    let authority_id = Id16(random16());
    let (epoch, recovery_generation) = (1u32, 1u64);
    let ctx = |secret| EscrowContext {
        authority_id,
        authority_epoch: epoch,
        secret,
        recovery_generation,
    };
    let sek_generation = NonZeroU32::MIN;
    let sek_ctx = ctx(EscrowSecret::Sek {
        generation: sek_generation,
    });
    let canary_ctx = ctx(EscrowSecret::Canary);
    let wrap = |c: &EscrowContext, k: &[u8]| -> [u8; 40] {
        kwp_ctx_v1_wrap(&arr, c, k).unwrap().try_into().unwrap()
    };
    let params = if g.k == 1 && g.n == 1 {
        ShamirParams::development()
    } else {
        ShamirParams::production(g.k, g.n).unwrap()
    };
    let (sek_wrapped, sek_commitment) =
        with_current_sek(&sek, |_, k| (wrap(&sek_ctx, k), commitment(k, &sek_ctx))).unwrap();
    let shares = shamir::split(&arr, params, &rng).unwrap();
    let officers = shares
        .iter()
        .map(|s| OfficerEntry {
            officer_id: Id16(random16()),
            principal_id: Id16(random16()),
            share_x: s.x(),
        })
        .collect();
    let mut manifest = UnsealManifest {
        authority_id,
        epoch,
        recovery_generation,
        threshold: params.k(),
        share_count: params.n(),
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
            secret_generation: Some(sek_generation),
            wrapped: sek_wrapped,
            commitment: sek_commitment,
        }],
        canary_escrow: EscrowRecord {
            scope: EscrowScope::Authority,
            secret_kind: SecretKind::Canary,
            recovery_generation,
            secret_generation: None,
            wrapped: wrap(&canary_ctx, canary.as_slice()),
            commitment: commitment(canary.as_slice(), &canary_ctx),
        },
        min_software: ReleaseFloor {
            artifact_name: "kms-feasibility".to_owned(),
            security_version: 1,
        },
        store_format: 1,
        signatures: Vec::new(),
    };
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
    let ausk = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
    let ausk_key_id = Id16(random16());
    manifest.sign_ecdsa_p384(&ausk, ausk_key_id, &rng).unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(state_dir.join("unseal"))
        .unwrap();
    write_file(
        &manifest_path(state_dir),
        &manifest.to_cbe_bytes().unwrap(),
        0o600,
    );
    let (tenant, namespace) = g.scope.unwrap_or_else(|| (random16(), random16()));
    let scope = NamespaceScope {
        tenant: TenantId::from_bytes(tenant).unwrap(),
        namespace: NamespaceId::from_bytes(namespace).unwrap(),
    };
    let mut f = Fixture {
        authority: authority_id.0,
        member: [0u8; 16],
        node: random16(),
        instance: random16(),
        scope,
        domain: KeyDomain::new(
            scope,
            Some(SecurityDomainId::from_bytes(random16()).unwrap()),
            KeyPurpose::ObjectRecord,
        )
        .unwrap(),
        key_id: KeyId::from_bytes(random16()).unwrap(),
        ausk_public: ausk.public_key().as_ref().to_vec(),
        shares: shares.iter().map(|s| s.encode().to_vec()).collect(),
        pool: None,
        manifest_auth: None,
        metadata_value: None,
    };
    if g.metadata_value {
        assert!(
            g.store && g.software,
            "harness: a metadata-value genesis needs a software store"
        );
        let mut working_key = Zeroizing::new(vec![0u8; KEY_LEN]);
        rng.fill(working_key.as_mut_slice()).unwrap();
        f.metadata_value = Some(MetadataValueFixture {
            domain: KeyDomain::new(scope, None, KeyPurpose::MetadataValue).unwrap(),
            kek_id: KeyId::from_bytes(random16()).unwrap(),
            working_id: KeyId::from_bytes(random16()).unwrap(),
            working_key,
        });
    }
    if g.manifest_auth {
        assert!(
            g.store && g.software,
            "harness: a manifest-auth genesis needs a software store"
        );
        let mut working_key = Zeroizing::new(vec![0u8; 48]);
        rng.fill(working_key.as_mut_slice()).unwrap();
        f.manifest_auth = Some(ManifestAuthFixture {
            domain: KeyDomain::new(scope, f.domain.security_domain(), KeyPurpose::ManifestAuth)
                .unwrap(),
            kek_id: KeyId::from_bytes(random16()).unwrap(),
            working_id: KeyId::from_bytes(random16()).unwrap(),
            working_key,
        });
    }
    if g.pool {
        assert!(
            g.store && g.software,
            "harness: a pool genesis needs a software store"
        );
        let other_scope = NamespaceScope {
            tenant: TenantId::from_bytes(random16()).unwrap(),
            namespace: NamespaceId::from_bytes(random16()).unwrap(),
        };
        f.pool = Some(PoolFixture {
            bep: BucketEncryptionProfileId::from_bytes(random16()).unwrap(),
            other_scope,
            other_domain: KeyDomain::new(
                other_scope,
                Some(SecurityDomainId::from_bytes(random16()).unwrap()),
                KeyPurpose::ObjectRecord,
            )
            .unwrap(),
            other_key_id: KeyId::from_bytes(random16()).unwrap(),
            other_bep: BucketEncryptionProfileId::from_bytes(random16()).unwrap(),
            second_bep: g
                .second_bep
                .then(|| BucketEncryptionProfileId::from_bytes(random16()).unwrap()),
            v1_kek: None,
        });
    }
    assert!(
        !g.second_bep || g.pool,
        "harness: a second-BEP genesis is a pool genesis"
    );
    assert!(
        !g.rotated || (g.pool && !g.revoke_v1),
        "harness: a rotated genesis is a pool genesis without revoke_v1"
    );
    if g.store {
        f.member = random16();
        let arena = SecretArena::new(4096, AUSK_SLOT_LEN).unwrap();
        let signer = Arc::new(AuskSigner::from_pkcs8(&arena, ausk_key_id, pkcs8.as_ref()).unwrap());
        let v1_kek = populate_store(
            state_dir,
            &f,
            params,
            sek,
            signer,
            ausk.public_key().as_der().unwrap().as_ref().to_vec(),
            g.revoke_v1,
            g.rotated,
            g.software.then_some(&*arr),
        );
        if let Some(pool) = f.pool.as_mut() {
            pool.v1_kek = v1_kek;
        }
    }
    f
}

/// The NRK of `d`, opened by the fixture from its family-0x15 record with the genesis ARR (contexts built here
/// field by field, SEAM-22 §3.4), so genesis can wrap its KEKs under it.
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
    let nsk: [u8; KEY_LEN] = kwp_ctx_v1_unwrap(arr, &ectx, &rec.nsk.wrapped)
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let sctx = SealContext {
        authority_id,
        tenant_id: Id16(*d.scope.tenant.as_bytes()),
        namespace_id: Id16(*d.scope.namespace.as_bytes()),
        hierarchy_id: Id16(*d.hierarchy_id.as_bytes()),
        key_class: 3,
        key_id: Id16(*d.nrk.key_id().as_bytes()),
        key_version: d.nrk.version().get(),
        recovery_generation: 1,
    };
    kwp_ctx_v1_unwrap(&nsk, &sctx, &rec.nrk_sealed)
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap()
}

/// The NRK→KEK context of `kek` under `nrk` (SEAM-22 §3.4, 0x0301), built field by field (the tests' oracle).
pub(crate) fn kek_ctx(kek: &KeyRef, nrk: &KeyRef) -> KekWrapContext {
    let d = kek.domain();
    KekWrapContext {
        authority_id: Id16(*kek.authority().as_bytes()),
        tenant_id: Id16(*d.scope().tenant.as_bytes()),
        namespace_id: Id16(*d.scope().namespace.as_bytes()),
        security_domain_id: d
            .security_domain()
            .map_or(Id16::ZERO, |x| Id16(*x.as_bytes())),
        purpose: d.purpose().code(),
        kek_key_id: Id16(*kek.key_id().as_bytes()),
        kek_version: kek.version().get(),
        nrk_version: nrk.version().get(),
    }
}

#[allow(clippy::too_many_arguments)]
fn populate_store(
    state_dir: &Path,
    f: &Fixture,
    params: ShamirParams,
    sek: SekKeys,
    signer: Arc<AuskSigner>,
    ausk_spki: Vec<u8>,
    revoke_v1: bool,
    rotated: bool,
    software: Option<&[u8; KEY_LEN]>,
) -> Option<[u8; KEY_LEN]> {
    let dir = store_dir(state_dir);
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let authority = KeyAuthorityId::from_bytes(f.authority).unwrap();
    let member = KmsMemberId::from_bytes(f.member).unwrap();
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer.key_id(),
        public_key: signer.public_key(),
    }];
    let opts = StoreOptions::new(
        authority,
        ReleaseFloor {
            artifact_name: STORE_FLOOR.0.to_owned(),
            security_version: STORE_FLOOR.1,
        },
    );
    let store = Store::genesis(&dir, &opts, &pinned, Arc::new(sek), signer.clone()).unwrap();
    let e = |i: u64| EntryContext {
        stamp: AuthorityStamp::new(1, i, member),
        audit: AuditIndex(i),
        now: test_now(),
    };
    let hybrid = profile("hybrid-kms");
    let custody = profile("kms-custody-colocated-dev");
    let one = RecoveryGeneration::new(1).unwrap();
    let provider = CustodyProviderId::from_bytes(random16()).unwrap();
    let reference = || {
        KeyRef::new(
            authority,
            f.domain,
            KeyId::from_bytes(random16()).unwrap(),
            KeyVersion::new(1).unwrap(),
        )
    };
    store
        .init_authority(
            &e(1),
            &AuthorityRecord {
                authority_id: authority,
                epoch: 1,
                trust_domain: TrustDomain::new("dev-test").unwrap(),
                custody: custody.clone(),
                admitted_transport: [hybrid.clone()].into_iter().collect(),
                officers: OfficerPolicy {
                    share_count: params.n(),
                    threshold: params.k(),
                    recovery_generation: one,
                },
                sek_generation: 1,
                min_software: opts.software.clone(),
                ausk_public: vec![ausk_spki],
                genesis_approval: KmsApprovalId::from_bytes(random16()).unwrap(),
            },
        )
        .unwrap();
    assert!(store.put_ausk(&e(2), &signer).unwrap());
    let e3 = e(3);
    let domain = NamespaceKeyDomainRecord {
        scope: f.scope,
        hierarchy_id: KeyHierarchyId::from_bytes(random16()).unwrap(),
        state: DomainState::Active,
        custody,
        required_transport: hybrid.clone(),
        revocation_class: RevocationClass::Standard,
        recovery_generation: one,
        nrk: reference(),
        nrsk: reference(),
        security_domains: f.domain.security_domain().into_iter().collect(),
        provider,
        restore: None,
        created: e3.audit,
        state_stamp: e3.stamp,
    };
    let custody = match software {
        Some(arr) => DomainCustody::LocalSoftware { arr: Some(arr) },
        None => DomainCustody::DecisionOnly,
    };
    assert!(store.ensure_key_domain(&e3, &domain, custody).unwrap());
    // version n's material: decision-only, or (software) a fresh KEK wrapped under the NRK
    let nrk = software.map(|arr| genesis_nrk(&store, arr, &domain));
    // (rotated) version 1's KEK bytes, kept for the test; every other version's are dropped after wrapping
    let mut v1_material = [0u8; KEY_LEN];
    SystemRandom::new().fill(&mut v1_material).unwrap();
    let version = |n: u64| match nrk {
        None => VersionCreate {
            material: KeyMaterialRef::Provider {
                provider,
                handle: b"nv-stx-dev:decision-only".to_vec(),
            },
            wrap_alg: WRAP_ALG_KMS_KWP_CTX_V1,
            wrapped_under: None,
            export_permitted: true,
        },
        Some(root) => {
            let kek = KeyRef::new(authority, f.domain, f.key_id, KeyVersion::new(n).unwrap());
            if rotated && n == 1 {
                software_version_from(&root, kek, domain.nrk, &v1_material)
            } else {
                software_version(&root, kek, domain.nrk)
            }
        }
    };
    let e4 = e(4);
    store
        .put_policy(&e4, &dev_policy(f.domain, &e4, hybrid.clone()))
        .unwrap();
    let assign = |e: &EntryContext, scope: &NamespaceScope| {
        store
            .put_assignment(
                e,
                scope,
                &NodeId::from_bytes(f.node).unwrap(),
                &InstanceId::from_bytes(f.instance).unwrap(),
                &AssignmentRecord {
                    admitted_role: ServiceRole::Storage,
                    lb_purposes: BTreeSet::new(),
                },
            )
            .unwrap();
    };
    assign(&e(5), &f.scope);
    let e6 = e(6);
    store
        .ingest_admission_feed(
            &e6,
            &AdmissionFeedRecord {
                feed_generation: 1,
                valid_until: e6.now.upper().checked_add_ms(86_400_000).unwrap(),
            },
            &[],
        )
        .unwrap();
    store
        .create_lineage(
            &e(7),
            &LineageCreate {
                key_id: f.key_id,
                domain: f.domain,
                class: KeyClass::Kek,
                parent: None,
                provider,
                rotation: None,
            },
        )
        .unwrap();
    store
        .add_version(&e(8), &f.scope, &f.key_id, &version(1))
        .unwrap();
    if revoke_v1 {
        store
            .add_version(&e(9), &f.scope, &f.key_id, &version(2))
            .unwrap();
        store
            .transition_version(
                &e(10),
                &f.scope,
                &f.key_id,
                KeyVersion::new(1).unwrap(),
                KeyVersionState::Revoked,
                Some(RevocationReason::OperatorRequest),
            )
            .unwrap();
    }
    let mut index = if revoke_v1 { 10 } else { 8 };
    // (rotated) version 1's KEK bytes, returned only when the rotation ran
    let mut v1_kek = None;
    if let Some(pool) = f.pool {
        let arr = software.expect("harness: a pool genesis is in local-software custody");
        populate_pool(
            &store, f, &pool, arr, &mut index, &e, &hybrid, provider, one, &assign,
        );
        // the rotation's entry comes right after the pool's, before any manifest-auth entries
        if rotated {
            // SEAM-22 INV-KMS-20: rotation keeps version 1 readable (DecryptOnly) and makes version 2 the Active one
            index += 1;
            let v2 = store
                .add_version(&e(index), &f.scope, &f.key_id, &version(2))
                .unwrap();
            assert_eq!(v2.version().get(), 2);
            assert_eq!(
                index,
                8 + POOL_ENTRIES + ROTATED_ENTRIES,
                "harness: ROTATED_ENTRIES counts the rotation"
            );
            v1_kek = Some(v1_material);
        }
    }
    let mut next = || {
        index += 1;
        e(index)
    };
    if let Some(m) = &f.manifest_auth {
        let nrk = nrk.expect("harness: a manifest-auth genesis is in local-software custody");
        let policy = |ep: &EntryContext| manifest_auth_policy(m.domain, ep, hybrid.clone());
        // with `revoke_v1`, the working key's only version is revoked too (no successor: nothing is current)
        populate_working_key(
            &store,
            &f.scope,
            authority,
            (domain.nrk, &nrk),
            provider,
            m,
            &policy,
            revoke_v1,
            &mut next,
        );
    }
    // S4.15 MV-a: the namespace-wide metadata-value working key, on the same mode-1 mechanism
    if let Some(mv) = &f.metadata_value {
        let nrk = nrk.expect("harness: a metadata-value genesis is in local-software custody");
        let policy = |ep: &EntryContext| metadata_value_policy(mv.domain, ep, hybrid.clone());
        populate_working_key(
            &store,
            &f.scope,
            authority,
            (domain.nrk, &nrk),
            provider,
            mv,
            &policy,
            false,
            &mut next,
        );
    }
    // S4.10d: a second BEP of the domain (the same security domain and suite as the pool's), after every other entry
    let second_bep = f.pool.and_then(|p| p.second_bep);
    if let Some(second) = second_bep {
        let security_domain = f
            .domain
            .security_domain()
            .expect("harness: a pool genesis's domain names its security domain");
        store
            .put_bep(
                &next(),
                &f.scope,
                &second,
                &BepRecord {
                    security_domain,
                    suite_code: POOL_SUITE.0,
                    suite_version: POOL_SUITE.1,
                },
            )
            .unwrap();
    }
    let base = if revoke_v1 { 10 } else { 8 };
    let want = base
        + if f.pool.is_some() { POOL_ENTRIES } else { 0 }
        + if v1_kek.is_some() { ROTATED_ENTRIES } else { 0 }
        + manifest_auth_entries(f.manifest_auth.is_some(), revoke_v1)
        + if f.metadata_value.is_some() {
            METADATA_VALUE_ENTRIES
        } else {
            0
        }
        + if second_bep.is_some() {
            SECOND_BEP_ENTRIES
        } else {
            0
        };
    assert_eq!(
        index, want,
        "harness: the entry constants count the entries"
    );
    v1_kek
}

/// A working-key domain's genesis entries ([`WorkingKeyFixture`]): its policy, the KEK lineage and version 1 (a fresh
/// KEK under the NRK `nrk`), the working-key lineage below it and version 1 (`w.working_key` wrapped under the KEK with
/// `kms-kwp-ctx-v1` and the `NXK1` 0x0302 context); with `revoke`, the working key's version 1 is then revoked.
#[allow(clippy::too_many_arguments)]
fn populate_working_key(
    store: &Store,
    scope: &NamespaceScope,
    authority: KeyAuthorityId,
    nrk: (KeyRef, &[u8; KEY_LEN]),
    provider: CustodyProviderId,
    w: &WorkingKeyFixture,
    policy: &dyn Fn(&EntryContext) -> KeyPolicyRecord,
    revoke: bool,
    next: &mut dyn FnMut() -> EntryContext,
) {
    let (nrk_ref, nrk) = nrk;
    let ep = next();
    store.put_policy(&ep, &policy(&ep)).unwrap();
    let lineage = |key_id, class, parent| LineageCreate {
        key_id,
        domain: w.domain,
        class,
        parent,
        provider,
        rotation: None,
    };
    store
        .create_lineage(&next(), &lineage(w.kek_id, KeyClass::Kek, None))
        .unwrap();
    let v1 = KeyVersion::new(1).unwrap();
    let kek_ref = KeyRef::new(authority, w.domain, w.kek_id, v1);
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    SystemRandom::new().fill(kek.as_mut_slice()).unwrap();
    let kek_version = VersionCreate {
        material: KeyMaterialRef::Software {
            blob: kwp_ctx_v1_wrap(nrk, &kek_ctx(&kek_ref, &nrk_ref), kek.as_slice()).unwrap(),
        },
        wrap_alg: WRAP_ALG_KMS_KWP_CTX_V1,
        wrapped_under: Some(nrk_ref),
        export_permitted: false,
    };
    store
        .add_version(&next(), scope, &w.kek_id, &kek_version)
        .unwrap();
    store
        .create_lineage(
            &next(),
            &lineage(w.working_id, KeyClass::WorkingKey, Some(w.kek_id)),
        )
        .unwrap();
    let working_ref = KeyRef::new(authority, w.domain, w.working_id, v1);
    let working_version = VersionCreate {
        material: KeyMaterialRef::Software {
            blob: kwp_ctx_v1_wrap(
                &kek,
                &working_key_wrap_context(&working_ref, &kek_ref),
                w.working_key.as_slice(),
            )
            .unwrap(),
        },
        wrap_alg: WRAP_ALG_KMS_KWP_CTX_V1,
        wrapped_under: Some(kek_ref),
        export_permitted: true,
    };
    store
        .add_version(&next(), scope, &w.working_id, &working_version)
        .unwrap();
    if revoke {
        store
            .transition_version(
                &next(),
                scope,
                &w.working_id,
                v1,
                KeyVersionState::Revoked,
                Some(RevocationReason::OperatorRequest),
            )
            .unwrap();
    }
}

/// The `pool` genesis's entries (namespace B and the BEPs, [`PoolFixture`]).
#[allow(clippy::too_many_arguments)]
fn populate_pool(
    store: &Store,
    f: &Fixture,
    pool: &PoolFixture,
    arr: &[u8; KEY_LEN],
    index: &mut u64,
    e: &dyn Fn(u64) -> EntryContext,
    hybrid: &ProfileRef,
    provider: CustodyProviderId,
    one: RecoveryGeneration,
    assign: &dyn Fn(&EntryContext, &NamespaceScope),
) {
    let pool = *pool;
    let hybrid = hybrid.clone();
    let authority = KeyAuthorityId::from_bytes(f.authority).unwrap();
    let mut next = || {
        *index += 1;
        e(*index)
    };
    let bep = |security_domain| BepRecord {
        security_domain,
        suite_code: POOL_SUITE.0,
        suite_version: POOL_SUITE.1,
    };
    store
        .put_bep(
            &next(),
            &f.scope,
            &pool.bep,
            &bep(f.domain.security_domain().unwrap()),
        )
        .unwrap();
    // namespace B: its own roots under the genesis ARR, policy, assignment of the genesis instance, and key
    let eb = next();
    let other = NamespaceKeyDomainRecord {
        scope: pool.other_scope,
        hierarchy_id: KeyHierarchyId::from_bytes(random16()).unwrap(),
        state: DomainState::Active,
        custody: profile("kms-custody-colocated-dev"),
        required_transport: hybrid.clone(),
        revocation_class: RevocationClass::Standard,
        recovery_generation: one,
        nrk: KeyRef::new(
            authority,
            pool.other_domain,
            KeyId::from_bytes(random16()).unwrap(),
            KeyVersion::new(1).unwrap(),
        ),
        nrsk: KeyRef::new(
            authority,
            pool.other_domain,
            KeyId::from_bytes(random16()).unwrap(),
            KeyVersion::new(1).unwrap(),
        ),
        security_domains: pool.other_domain.security_domain().into_iter().collect(),
        provider,
        restore: None,
        created: eb.audit,
        state_stamp: eb.stamp,
    };
    assert!(
        store
            .ensure_key_domain(&eb, &other, DomainCustody::LocalSoftware { arr: Some(arr) })
            .unwrap()
    );
    let other_nrk = genesis_nrk(store, arr, &other);
    let ep = next();
    store
        .put_policy(&ep, &dev_policy(pool.other_domain, &ep, hybrid))
        .unwrap();
    assign(&next(), &pool.other_scope);
    store
        .create_lineage(
            &next(),
            &LineageCreate {
                key_id: pool.other_key_id,
                domain: pool.other_domain,
                class: KeyClass::Kek,
                parent: None,
                provider,
                rotation: None,
            },
        )
        .unwrap();
    let other_v1 = software_version(
        &other_nrk,
        KeyRef::new(
            authority,
            pool.other_domain,
            pool.other_key_id,
            KeyVersion::new(1).unwrap(),
        ),
        other.nrk,
    );
    store
        .add_version(&next(), &pool.other_scope, &pool.other_key_id, &other_v1)
        .unwrap();
    store
        .put_bep(
            &next(),
            &pool.other_scope,
            &pool.other_bep,
            &bep(pool.other_domain.security_domain().unwrap()),
        )
        .unwrap();
}

/// A version whose material is a fresh KEK wrapped under `root` (the NRK `nrk`) for `kek` (`Software` material).
fn software_version(root: &[u8; KEY_LEN], kek: KeyRef, nrk: KeyRef) -> VersionCreate {
    let mut material = Zeroizing::new([0u8; KEY_LEN]);
    SystemRandom::new().fill(material.as_mut_slice()).unwrap();
    software_version_from(root, kek, nrk, &material)
}

/// A version whose material is the KEK `material` wrapped under `root` (the NRK `nrk`) for `kek`.
fn software_version_from(
    root: &[u8; KEY_LEN],
    kek: KeyRef,
    nrk: KeyRef,
    material: &[u8; KEY_LEN],
) -> VersionCreate {
    VersionCreate {
        material: KeyMaterialRef::Software {
            blob: kwp_ctx_v1_wrap(root, &kek_ctx(&kek, &nrk), material.as_slice()).unwrap(),
        },
        wrap_alg: WRAP_ALG_KMS_KWP_CTX_V1,
        wrapped_under: Some(nrk),
        export_permitted: true,
    }
}

/// The manifest-auth policy of `domain` (S4.12b C2b-1): storage may lease the working key (mode 1) for `MAC` and
/// `MAC_VERIFY`, export permitted; otherwise as [`dev_policy`].
fn manifest_auth_policy(
    domain: KeyDomain,
    e: &EntryContext,
    hybrid: ProfileRef,
) -> KeyPolicyRecord {
    KeyPolicyRecord {
        allowed_roles: vec![(
            KmsClientRole::Storage,
            KeyOps::MAC.union(KeyOps::MAC_VERIFY),
        )],
        modes: vec![ReleaseMode::LeasedWorkingKey],
        ..dev_policy(domain, e, hybrid)
    }
}

/// The metadata-value policy of `domain` (S4.15 MV-a): storage may lease the working key (mode 1) for `SEAL` and
/// `OPEN`, export permitted; otherwise as [`dev_policy`].
fn metadata_value_policy(
    domain: KeyDomain,
    e: &EntryContext,
    hybrid: ProfileRef,
) -> KeyPolicyRecord {
    KeyPolicyRecord {
        allowed_roles: vec![(KmsClientRole::Storage, KeyOps::SEAL.union(KeyOps::OPEN))],
        modes: vec![ReleaseMode::LeasedWorkingKey],
        ..dev_policy(domain, e, hybrid)
    }
}

/// The development policy of `domain`: storage may use every op in pool mode, leases up to 900 s, batches up to 256.
fn dev_policy(domain: KeyDomain, e: &EntryContext, hybrid: ProfileRef) -> KeyPolicyRecord {
    KeyPolicyRecord {
        domain,
        policy_generation: KeyPolicyGeneration::new(1).unwrap(),
        allowed_roles: vec![(KmsClientRole::Storage, KeyOps::ALL)],
        modes: vec![ReleaseMode::PrewrappedPool],
        export_permitted: true,
        all_secrets_in_hsm: false,
        max_ttl_ms: 900_000,
        revocation_class: RevocationClass::Standard,
        confirm_within_ms: 0,
        rate: PolicyRate {
            leases_per_s: 200,
            unwraps_per_s: 2000,
            burst: 800,
        },
        pool: PolicyPool {
            target: 64,
            refill_at: 16,
            max_batch: 256,
        },
        required_transport: hybrid,
        wrap_algs: [WRAP_ALG_KMS_KWP_CTX_V1].into_iter().collect(),
        destroy_approvals: 2,
        not_before: e.now.lower(),
        not_after: e.now.upper().checked_add_ms(86_400_000).unwrap(),
        signatures: Vec::new(),
    }
}

// ---- SEAM-13 admission decisions (a fixture verifier member)

/// The `IdentityTypes` of the fixture signer's self-approval guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdmTy;

impl nv_stx_identity::evidence::IdentityTypes for AdmTy {
    type NodeId = [u8; 16];
    type ChallengeId = u64;
    type EvidenceId = u64;
    type VerifierMemberId = [u8; 16];
    type KeyEpoch = u32;
    type PolicyGeneration = u64;
    type HardwareClass = String;
    type Requester = ([u8; 16], &'static str);

    fn is_verifier_on(requester: &Self::Requester, node: &[u8; 16]) -> bool {
        requester.0 == *node && requester.1 == "verifier"
    }

    fn class_profile(_: &String) -> nv_stx_identity::evidence::DeploymentProfile {
        nv_stx_identity::evidence::DeploymentProfile::Bluefield
    }
}

/// One fixture admission-signer member of `trust_domain` and `cluster_id`, signing through the identity crate's
/// `AdmissionSigner` (the guarded signer, on a verifier host node of its own), and the SEAM-13 §3.15a signers file
/// naming it (`encode_admission_signers`).
pub(crate) struct AdmissionFixture {
    signer: nv_stx_identity::decision::signer::AdmissionSigner<AdmTy>,
    host: [u8; 16],
    public: [u8; 65],
    pub(crate) trust_domain: String,
    pub(crate) cluster_id: [u8; 16],
}

impl AdmissionFixture {
    pub(crate) fn new(trust_domain: &str, cluster_id: [u8; 16]) -> AdmissionFixture {
        use aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING;
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let public: [u8; 65] = key.public_key().as_ref().try_into().unwrap();
        let host = random16();
        let signer = nv_stx_identity::decision::signer::AdmissionSigner::new(
            nv_stx_identity::decision::SelfApprovalGuard::new(
                host,
                (host, "verifier"),
                (host, "worker"),
            ),
            random16(),
            key,
        );
        AdmissionFixture {
            signer,
            host,
            public,
            trust_domain: trust_domain.to_owned(),
            cluster_id,
        }
    }

    /// This member's ID and public key, as a signers file or the signed trust bundle would name it.
    pub(crate) fn member_key(&self) -> ([u8; 16], [u8; 65]) {
        (self.signer.member_id(), self.public)
    }

    /// The signers file naming this member. Only in builds with the package feature `dev-admission-signers`, the
    /// only builds whose `nv-stx-identity` edge has `bed-files` (SEAM-13 §3.15a, INV-ID-56).
    #[cfg(feature = "dev-admission-signers")]
    pub(crate) fn signers_file(&self) -> Vec<u8> {
        use nv_stx_identity::decision::signers::{AdmissionSigners, encode_admission_signers};
        let s = AdmissionSigners::new(
            &self.trust_domain,
            self.cluster_id,
            vec![(self.signer.member_id(), self.public)],
        )
        .unwrap();
        encode_admission_signers(&s).unwrap()
    }

    /// A current development service decision for `role` on `node`, bound to the key whose SPKI hashes to `spki`,
    /// for the `kms` audience, in this member's domain and cluster, valid from a minute ago for an hour.
    pub(crate) fn decision(
        &self,
        node: [u8; 16],
        role: ServiceRole,
        spki: [u8; 32],
    ) -> nv_stx_identity::decision::AdmissionDecision {
        use nv_stx_identity::decision::codec::{
            NamespaceScope as DecisionNamespaces, Separation, ServiceScope, ServiceTerms,
        };
        use nv_stx_identity::decision::{AdmissionDecision, DecisionCommon, DecisionMode};
        let now = u64::try_from(wall_ms()).unwrap();
        AdmissionDecision {
            common: DecisionCommon {
                admission_id: random16(),
                generation: 1,
                trust_domain: self.trust_domain.clone(),
                cluster_id: self.cluster_id,
                node_id: node,
                key_epoch: 1,
                hardware_class: "dev-bed".to_owned(),
                evidence_digest: [0; 32],
                challenge_id: random16(),
                claims: Vec::new(),
                policy: (random16(), 1),
                reference_set: (random16(), 1),
                collateral_generation: 1,
                verifier: (self.signer.member_id(), "kms-fixture".to_owned()),
                issued_at_ms: now - 60_000,
                not_after_ms: now + 3_600_000,
                audience: vec!["kms".to_owned()],
                mode: DecisionMode::Development,
                extensions: Vec::new(),
                separation: Separation::Dpu,
                trust_root: None,
            },
            service: Some(ServiceTerms {
                device_decision: (random16(), 1),
                role: u64::from(role.code()),
                qualifier: None,
                service_key_spki_sha256: spki,
                cert_serial: Vec::new(),
                software: Vec::new(),
                scope: ServiceScope {
                    pools: Vec::new(),
                    namespaces: DecisionNamespaces::Pool,
                    scope_generation: 1,
                },
                config_generation: 1,
                development_epoch: 1,
                instance_id: None,
            }),
        }
    }

    /// `d` signed by this member: as a service decision, or (no service terms) as a device decision.
    pub(crate) fn sign(&self, d: &nv_stx_identity::decision::AdmissionDecision) -> Vec<u8> {
        // requested by the subject node's agent, never by the member itself; the verdict is the member's own worker's
        let requester = (d.common.node_id, "agent");
        let origin = (self.host, "worker");
        if d.service.is_some() {
            self.signer.sign_service(d, &requester, &origin).unwrap()
        } else {
            self.signer.sign_device(d, &requester, &origin).unwrap()
        }
    }

    /// [`Self::decision`], signed.
    pub(crate) fn service(&self, node: [u8; 16], role: ServiceRole, spki: [u8; 32]) -> Vec<u8> {
        self.sign(&self.decision(node, role, spki))
    }
}

// ---- PEM

pub(crate) fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in input.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= c.len() {
                char::from(T[((n >> shift) & 63) as usize])
            } else {
                '='
            });
        }
    }
    out
}

pub(crate) fn pem(label: &str, der: &[u8]) -> String {
    let b = base64(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for line in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}
