//! The SEK stays in the locked arena (SEAM-22 INV-KMS-31; #1479 review M1).
//!
//! - DENY (fail closed): with `RLIMIT_MEMLOCK` lowered in a child process (lowering the soft limit needs no
//!   privilege), genesis cannot make a SEK and unseal refuses, at ARR's arena (limit 0) and at the SEK's own arena
//!   (one page: ARR's arena locks, the SEK's does not), holding no locked memory afterwards; ALLOW: at two pages the
//!   store unseals, opens and seals and opens a value.
//! - NO-COPY: after unseal and a seal/open round-trip (every aws-lc key object of those operations dropped), this
//!   process's readable writable or anonymous memory (`/proc/self/maps`, read through `/proc/self/mem`) holds the SEK
//!   exactly once, in its slot of the SEK arena; a planted heap copy is found (the scan's falsification).
//! - ZEROIZE: after `SekKeys` drops, its slots read zero and the SEK is nowhere in this process.
//! - HMAC-KEY NO-COPY: while the SEK, the canary or ARR keys its commitment HMAC (genesis and unseal), the HMAC adds
//!   no copy of it; the SEK and the canary are only in their locked slots.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::fs::File;
use std::num::NonZeroU32;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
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
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use zeroize::{Zeroize, Zeroizing};

use super::{
    SekKeys, SekKeysError, UnsealError, UnsealedStore, open_store, open_store_keys, unseal_sek,
};
use crate::hierarchy::derive_probe;
use crate::hierarchy::{
    ArrCommitContext, EscrowContext, EscrowSecret, Id16, KEY_LEN, commitment, kwp_ctx_v1_wrap,
};
use crate::policy::{AuditIndex, AuditReserveTier, DomainState};
use crate::seal::manifest::{
    EscrowRecord, EscrowScope, OfficerEntry, PinnedKey, ReleaseFloor, SecretKind, UnsealManifest,
};
use crate::seal::shamir::{self, ShamirParams, Share};
use crate::secret_memory::{ArenaError, SecretArena};
use crate::state::ausk::{AUSK_SLOT_LEN, AuskSigner, AuthoritySigner, ausk_seal_context};
use crate::state::records::{
    AuthorityRecord, NamespaceKeyDomainRecord, OfficerPolicy, RevocationClass, TrustDomain,
};
use crate::state::store::{
    EntryContext, OpenOptions, SekSource, Store, ViewContext, with_current_sek,
};

// ---- fixture: a genesis-created store and its unseal manifest -----------------------------------------------

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);
struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!(
            "nvstx-kms-unseal-{}-{tag}-{}",
            std::process::id(),
            DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn random16() -> [u8; 16] {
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
const T0: i64 = 1_793_577_600_000;

/// What genesis left on disk and hands to the officers; no secret but the shares, and no arena.
struct Genesis {
    dir: TempDir,
    opts: OpenOptions,
    ausk_key_id: Id16,
    ausk_public: Vec<u8>,
    manifest: UnsealManifest,
    shares: Vec<Share>,
    authority: KeyAuthorityId,
    member: KmsMemberId,
    node: NodeId,
}

impl Genesis {
    fn pinned(&self) -> PinnedKey<'_> {
        PinnedKey {
            sig_alg: SigAlg::EcdsaP384Sha384,
            signer_key_id: self.ausk_key_id,
            public_key: &self.ausk_public,
        }
    }
    fn open(&self) -> Result<UnsealedStore, UnsealError> {
        open_store(
            self.dir.path(),
            &self.opts,
            &[self.pinned()],
            &self.manifest,
            &self.shares,
        )
    }
    fn open_keys(&self) -> Result<(UnsealedStore, Arc<SekKeys>), UnsealError> {
        open_store_keys(
            self.dir.path(),
            &self.opts,
            &[self.pinned()],
            &self.manifest,
            &self.shares,
        )
    }
    fn entry(&self, index: u64) -> EntryContext {
        EntryContext {
            stamp: AuthorityStamp::new(1, index, self.member),
            audit: AuditIndex(index),
            now: QualifiedNow::new(
                UnixMillis::from_millis(T0),
                UnixMillis::from_millis(T0 + 1500),
                TimePolicyGeneration::new(1).unwrap(),
                TimeEvidenceId::new(42).unwrap(),
                self.node,
            )
            .unwrap(),
        }
    }
}

/// Genesis as `kms-feasibility genesis` runs it: the SEK drawn into its arena, escrowed under ARR (1-of-1), the store
/// created with the authority and the AuSK sealed under the SEK (entries 1 and 2); every arena is dropped on return.
fn genesis(tag: &str) -> Genesis {
    genesis_with(tag, ShamirParams::development())
}

/// [`genesis`] with ARR split under `params`.
fn genesis_with(tag: &str, params: ShamirParams) -> Genesis {
    let rng = SystemRandom::new();
    // ARR and the canary are the test's own (the scans look for the SEK only)
    let mut arr = Zeroizing::new([0u8; KEY_LEN]);
    rng.fill(arr.as_mut_slice()).unwrap();
    let mut canary = Zeroizing::new([0u8; KEY_LEN]);
    rng.fill(canary.as_mut_slice()).unwrap();
    let sek = SekKeys::generate(NonZeroU32::MIN, &rng).unwrap();
    let authority_id = Id16(random16());
    let ctx = |secret| EscrowContext {
        authority_id,
        authority_epoch: 1,
        secret,
        recovery_generation: 1,
    };
    let sek_ctx = ctx(EscrowSecret::Sek {
        generation: NonZeroU32::MIN,
    });
    let canary_ctx = ctx(EscrowSecret::Canary);
    let wrap = |c: &EscrowContext, k: &[u8]| -> [u8; 40] {
        kwp_ctx_v1_wrap(&arr, c, k).unwrap().try_into().unwrap()
    };
    let (sek_wrapped, sek_commitment) =
        with_current_sek(&sek, |_, k| (wrap(&sek_ctx, k), commitment(k, &sek_ctx))).unwrap();
    let shares = shamir::split(&arr, params, &rng).unwrap();
    let mut manifest = UnsealManifest {
        authority_id,
        epoch: 1,
        recovery_generation: 1,
        threshold: params.k(),
        share_count: params.n(),
        officers: shares
            .iter()
            .map(|s| OfficerEntry {
                officer_id: Id16(random16()),
                principal_id: Id16(random16()),
                share_x: s.x(),
            })
            .collect(),
        arr_commitment: commitment(
            arr.as_slice(),
            &ArrCommitContext {
                authority_id,
                authority_epoch: 1,
                recovery_generation: 1,
            },
        ),
        sek_escrows: vec![EscrowRecord {
            scope: EscrowScope::Authority,
            secret_kind: SecretKind::Sek,
            recovery_generation: 1,
            secret_generation: Some(NonZeroU32::MIN),
            wrapped: sek_wrapped,
            commitment: sek_commitment,
        }],
        canary_escrow: EscrowRecord {
            scope: EscrowScope::Authority,
            secret_kind: SecretKind::Canary,
            recovery_generation: 1,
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
    let authority = KeyAuthorityId::from_bytes(authority_id.0).unwrap();
    let opts = OpenOptions::new(
        authority,
        ReleaseFloor {
            artifact_name: "nv-stx-kms".to_owned(),
            security_version: 1,
        },
    );
    let g = Genesis {
        dir: TempDir::new(tag),
        opts,
        ausk_key_id,
        ausk_public: ausk.public_key().as_ref().to_vec(),
        manifest,
        shares,
        authority,
        member: KmsMemberId::from_bytes(random16()).unwrap(),
        node: NodeId::from_bytes(random16()).unwrap(),
    };
    let arena = SecretArena::new(rustix::param::page_size(), AUSK_SLOT_LEN).unwrap();
    let signer = Arc::new(AuskSigner::from_pkcs8(&arena, ausk_key_id, pkcs8.as_ref()).unwrap());
    let signer_dyn: Arc<dyn AuthoritySigner> = signer.clone();
    let store = Store::genesis(
        g.dir.path(),
        &g.opts,
        &[g.pinned()],
        Arc::new(sek),
        signer_dyn,
    )
    .unwrap();
    store
        .init_authority(
            &g.entry(1),
            &AuthorityRecord {
                authority_id: authority,
                epoch: 1,
                trust_domain: TrustDomain::new("dev-test").unwrap(),
                custody: profile("kms-custody-colocated-dev"),
                admitted_transport: [profile("hybrid-kms")].into_iter().collect(),
                officers: OfficerPolicy {
                    share_count: params.n(),
                    threshold: params.k(),
                    recovery_generation: RecoveryGeneration::new(1).unwrap(),
                },
                sek_generation: 1,
                min_software: g.opts.software.clone(),
                ausk_public: vec![vec![0x30; 8]],
                genesis_approval: KmsApprovalId::from_bytes(random16()).unwrap(),
            },
        )
        .unwrap();
    assert!(store.put_ausk(&g.entry(2), &signer).unwrap());
    drop((store, signer, arena));
    g
}

/// One sealed write after unseal (entry 3) and its read back, then every stored value opened.
fn round_trip(g: &Genesis, store: &Store) {
    let scope = NamespaceScope {
        tenant: TenantId::from_bytes(random16()).unwrap(),
        namespace: NamespaceId::from_bytes(random16()).unwrap(),
    };
    let sd = SecurityDomainId::from_bytes(random16()).unwrap();
    let domain = KeyDomain::new(scope, Some(sd), KeyPurpose::ObjectRecord).unwrap();
    let reference = || {
        KeyRef::new(
            g.authority,
            domain,
            KeyId::from_bytes(random16()).unwrap(),
            KeyVersion::new(1).unwrap(),
        )
    };
    let e = g.entry(3);
    let rec = NamespaceKeyDomainRecord {
        scope,
        hierarchy_id: KeyHierarchyId::from_bytes(random16()).unwrap(),
        state: DomainState::Active,
        custody: profile("kms-custody-colocated-dev"),
        required_transport: profile("hybrid-kms"),
        revocation_class: RevocationClass::Standard,
        recovery_generation: RecoveryGeneration::new(1).unwrap(),
        nrk: reference(),
        nrsk: reference(),
        security_domains: [sd].into_iter().collect(),
        provider: CustodyProviderId::from_bytes(random16()).unwrap(),
        restore: None,
        created: e.audit,
        state_stamp: e.stamp,
    };
    assert!(
        store.ensure_domain(&e, &rec).unwrap(),
        "sealed under the SEK"
    );
    let view = store
        .view(ViewContext {
            entry: g.entry(4),
            audit_tier: AuditReserveTier::Normal,
        })
        .unwrap();
    assert_eq!(
        view.domain_record(&scope).unwrap(),
        Some(rec),
        "opened under it"
    );
    drop(view);
    assert!(store.verify_records().unwrap() >= 3);
}

// ---- child processes and the memlock limit ------------------------------------------------------------------

const CHILD_ENV: &str = "NVSTX_KMS_UNSEAL_ARENA_CHILD";

/// Runs test `name` of this module alone in a child process with [`CHILD_ENV`] set; the child must pass.
fn run_in_child(name: &str) {
    let module = module_path!();
    let module = module.split_once("::").map_or(module, |(_, rest)| rest);
    let test = format!("{module}::{name}");
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test, "--nocapture", "--test-threads", "1"])
        .env(CHILD_ENV, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "child {test}: {}\n--- stdout\n{stdout}\n--- stderr\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Sets this process's soft `RLIMIT_MEMLOCK` (the hard limit stays).
fn set_memlock(bytes: u64) {
    let hard = getrlimit(Resource::Memlock).maximum;
    setrlimit(
        Resource::Memlock,
        Rlimit {
            current: Some(bytes),
            maximum: hard,
        },
    )
    .expect("HARNESS: setting the soft memlock limit at or below the hard one needs no privilege");
}

/// `VmLck` of this process, in kB.
fn locked_kb() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status
        .lines()
        .find_map(|l| l.strip_prefix("VmLck:"))
        .expect("HARNESS: VmLck in /proc/self/status");
    line.trim().trim_end_matches("kB").trim().parse().unwrap()
}

/// DENY: no locked memory, no SEK. Limit 0: genesis cannot make a SEK and unseal is refused at ARR's arena. One page:
/// ARR's arena locks (control) and unseal is refused at the SEK's own arena. Neither leaves locked memory behind.
/// ALLOW: at two pages (ARR and SEK, then SEK and AuSK) the store unseals, opens and seals and opens a value.
#[test]
fn unseal_refuses_when_the_sek_arena_cannot_be_locked() {
    if std::env::var_os(CHILD_ENV).is_none() {
        run_in_child("unseal_refuses_when_the_sek_arena_cannot_be_locked");
        return;
    }
    let g = genesis("deny");
    assert_eq!(
        locked_kb(),
        0,
        "HARNESS: the child holds no locked memory before the case"
    );
    let page = rustix::param::page_size();
    let refused =
        |r: &Result<_, UnsealError>| matches!(r, Err(UnsealError::Arena(ArenaError::LockFailed)));

    set_memlock(0);
    assert_eq!(
        SekKeys::generate(NonZeroU32::MIN, &SystemRandom::new()).map(|_| ()),
        Err(SekKeysError::Arena(ArenaError::LockFailed)),
        "genesis makes no SEK without locked memory"
    );
    assert!(refused(&unseal_sek(&g.manifest, &g.shares).map(|_| ())));
    assert!(refused(&g.open().map(|_| ())));
    assert_eq!(locked_kb(), 0);

    set_memlock(page as u64);
    drop(
        SecretArena::new(page, KEY_LEN)
            .expect("HARNESS: one arena page locks under a one-page limit (ARR's arena fits)"),
    );
    let e = unseal_sek(&g.manifest, &g.shares).map(|_| ());
    assert!(refused(&e), "the SEK arena is refused: {e:?}");
    assert!(
        e.as_ref().unwrap_err().to_string().contains("mlock failed"),
        "the reason names the arena refusal: {e:?}"
    );
    assert!(refused(&g.open().map(|_| ())));
    assert_eq!(locked_kb(), 0, "a refused unseal holds no ARR and no SEK");

    set_memlock(2 * page as u64);
    let opened = g.open().unwrap();
    round_trip(&g, &opened.store);
}

// ---- the memory scan ----------------------------------------------------------------------------------------

/// Where this process's readable memory holds the bytes whose bitwise complement is `inv` (the scans never hold the
/// secret they look for), over every readable mapping that is writable or anonymous, except `skip` (never read) and
/// the scan's own buffer (wiped after the scan).
struct Scan {
    hits: BTreeSet<usize>,
    scanned: u64,
    unreadable: u64,
}

/// Serialises the scans of concurrent tests: a scan's buffer holds a copy of whatever it read (another test's secret
/// included) until it is wiped at the end of that scan, so two scans at once can each find the other's copy.
static SCAN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn scan(inv: &[u8], skip: &[(usize, usize)]) -> Scan {
    const CHUNK: usize = 1 << 20;
    let _one_scan_at_a_time = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let n = inv.len();
    let mut buf = vec![0u8; CHUNK + n];
    let own = (buf.as_ptr() as usize, buf.as_ptr() as usize + buf.len());
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mem = File::open("/proc/self/mem").unwrap();
    let mut out = Scan {
        hits: BTreeSet::new(),
        scanned: 0,
        unreadable: 0,
    };
    for line in maps.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(range), Some(perms), Some(inode)) = (f.first(), f.get(1), f.get(4)) else {
            continue;
        };
        let path = f.get(5).copied().unwrap_or("");
        let p = perms.as_bytes();
        let anonymous = *inode == "0";
        if p.first() != Some(&b'r')
            || !(p.get(1) == Some(&b'w') || anonymous)
            || matches!(path, "[vvar]" | "[vvar_vclock]" | "[vsyscall]" | "[vdso]")
        {
            continue;
        }
        let (a, b) = range.split_once('-').unwrap();
        let (a, b) = (
            usize::from_str_radix(a, 16).unwrap(),
            usize::from_str_radix(b, 16).unwrap(),
        );
        // the mapping minus the skipped ranges and the scan buffer
        let mut parts = vec![(a, b)];
        for &(s, e) in skip.iter().chain([&own]) {
            parts = parts
                .into_iter()
                .flat_map(|(x, y)| {
                    if e <= x || y <= s {
                        vec![(x, y)]
                    } else {
                        [(x, s.max(x)), (e.min(y), y)]
                            .into_iter()
                            .filter(|(u, v)| u < v)
                            .collect()
                    }
                })
                .collect();
        }
        for (x, y) in parts {
            let mut pos = x;
            while pos < y {
                let len = (y - pos).min(CHUNK + n - 1);
                match mem.read_at(&mut buf[..len], pos as u64) {
                    Ok(got) => {
                        out.scanned += got as u64;
                        // first-byte prefilter: the unoptimised test build is otherwise slow over tens of MiB
                        let first = !inv[0];
                        for i in 0..got.saturating_sub(n - 1) {
                            if buf[i] == first
                                && buf[i..i + n].iter().zip(inv).all(|(m, v)| *m == !*v)
                            {
                                out.hits.insert(pos + i);
                            }
                        }
                    }
                    Err(_) => out.unreadable += len as u64,
                }
                pos += CHUNK;
            }
        }
    }
    buf.zeroize();
    out
}

/// NO-COPY and ZEROIZE (module docs).
#[test]
fn sek_lives_only_in_its_arena_slot_and_is_wiped_on_drop() {
    let g = genesis("scan");
    let (opened, keys) = g.open_keys().unwrap();
    round_trip(&g, &opened.store);
    // the SEK's complement, never the SEK itself
    let inv: Vec<u8> =
        with_current_sek(keys.as_ref(), |_, k| k.iter().map(|b| !b).collect()).unwrap();
    let (start, end) = keys.arena().range();
    let [slot] = keys.slot_indices()[..] else {
        panic!("one SEK generation")
    };
    let at = start + slot * KEY_LEN;

    // falsification: a planted heap copy is found outside the arena, and the arena's copy where the slot is
    let planted = Zeroizing::new(inv.iter().map(|b| !b).collect::<Vec<u8>>());
    let s = scan(&inv, &[]);
    assert!(
        s.hits.contains(&at) && s.hits.contains(&(planted.as_ptr() as usize)),
        "the scan sees the arena slot {at:#x} and the planted copy {:#x}: {:?}",
        planted.as_ptr() as usize,
        s.hits
    );
    drop(planted);

    // NO-COPY: the slot is the SEK's only place in this process
    let s = scan(&inv, &[]);
    let outside: Vec<String> = s
        .hits
        .iter()
        .filter(|&&h| !(start..end).contains(&h))
        .map(|h| format!("{h:#x}"))
        .collect();
    assert!(
        outside.is_empty(),
        "SEK copies outside the arena {start:#x}-{end:#x}: {outside:?}"
    );
    assert_eq!(
        s.hits.into_iter().collect::<Vec<_>>(),
        vec![at],
        "exactly one copy, in the slot"
    );
    assert!(
        s.scanned > 1 << 20,
        "HARNESS: scanned only {} bytes ({} unreadable)",
        s.scanned,
        s.unreadable
    );

    // ZEROIZE: dropping the store and SekKeys wipes the slot; the mapping is kept alive by a test handle to read it
    let arena = keys.arena();
    drop(opened);
    assert_eq!(
        Arc::strong_count(&keys),
        1,
        "the store held the only other reference"
    );
    drop(keys);
    assert_eq!(
        arena.raw_slot(slot),
        vec![0u8; KEY_LEN],
        "the slot is zeroized"
    );
    let s = scan(&inv, &[]);
    assert!(
        s.hits.is_empty(),
        "the SEK outlived SekKeys at {:?}",
        s.hits
    );
    drop(arena);
    drop(g);
}

/// IN-FLIGHT NO-COPY (SEAM-22 INV-KMS-31; #1479 review M1, XO HIGH): while a store seal, store opens, an AuSK
/// unwrap and an AuSK wrap run under the SEK, the derivation probe (fired after each PRK exists and before its
/// HKDF-Expand, at both sites: `store_key` and `derive_kwp_key`) scans this process: the SEK is in memory exactly
/// once, at its arena slot. Falsified by hand with the old `hkdf::Salt::extract` restored at both sites: each of the
/// 8 probes (6 `store_key`, 2 `derive_kwp_key`) found two copies, the second outside the arena on the heap (the
/// `Prk`'s box), while the after-the-fact scan of `sek_lives_only_in_its_arena_slot_and_is_wiped_on_drop` stayed
/// green (the box is zeroized when the `Prk` drops).
#[test]
fn sek_is_not_copied_while_a_derivation_is_in_flight() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let g = genesis("inflight");
    let (opened, keys) = g.open_keys().unwrap();
    // the SEK's complement, never the SEK itself
    let inv: Vec<u8> =
        with_current_sek(keys.as_ref(), |_, k| k.iter().map(|b| !b).collect()).unwrap();
    let (start, end) = keys.arena().range();
    let [slot] = keys.slot_indices()[..] else {
        panic!("one SEK generation")
    };
    let at = start + slot * KEY_LEN;

    type Seen = Vec<(&'static str, Vec<usize>, u64)>;
    let seen: Rc<RefCell<Seen>> = Rc::default();
    let record = Rc::clone(&seen);
    let probe_inv = inv.clone();
    let previous = derive_probe::set(Some(Box::new(move |site| {
        let s = scan(&probe_inv, &[]);
        record
            .borrow_mut()
            .push((site, s.hits.into_iter().collect(), s.scanned));
    })));
    assert!(previous.is_none(), "HARNESS: no probe was installed");

    // store seal (entry 3) and store opens
    round_trip(&g, &opened.store);
    // store open of the AuSK record and its kms-kwp-ctx-v1 unwrap under the SEK (the store file is released first;
    // `keys` keeps the SEK)
    drop(opened);
    let arena = SecretArena::new(rustix::param::page_size(), AUSK_SLOT_LEN).unwrap();
    let signer =
        Store::unseal_ausk(g.dir.path(), &g.opts, &[g.pinned()], keys.as_ref(), &arena).unwrap();
    // kms-kwp-ctx-v1 wrap of the AuSK under the SEK (what `put_ausk` stores)
    let ctx = ausk_seal_context(Id16(*g.authority.as_bytes()), g.ausk_key_id);
    with_current_sek(keys.as_ref(), |_, sek| signer.seal(sek, &ctx))
        .unwrap()
        .unwrap();
    drop(derive_probe::set(None));

    let seen = seen.take();
    for site in ["store_key", "derive_kwp_key"] {
        assert!(
            seen.iter().any(|(s, ..)| *s == site),
            "HARNESS: the probe fired at {site}: {:?}",
            seen.iter().map(|(s, ..)| *s).collect::<Vec<_>>()
        );
    }
    for (site, hits, scanned) in &seen {
        let outside: Vec<String> = hits
            .iter()
            .filter(|&&h| !(start..end).contains(&h))
            .map(|h| format!("{h:#x}"))
            .collect();
        assert!(
            outside.is_empty(),
            "{site}: SEK copies outside the arena {start:#x}-{end:#x} during the derivation: {outside:?}"
        );
        assert_eq!(hits, &vec![at], "{site}: exactly one copy, in the slot");
        assert!(
            *scanned > 1 << 20,
            "HARNESS: {site}: scanned only {scanned} bytes"
        );
    }
    drop((signer, arena, keys, g));
}

/// The mapping of `addr` in `/proc/self/smaps`: `locked` (its `Locked:` is non-zero), `[heap]`, `thread-stack` (the
/// mapping holds `stack_local`, an address on this thread's stack), else its path or `anon`; with its range.
fn mapping_of(addr: usize, stack_local: usize) -> String {
    let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let mut current: Option<(usize, usize, String)> = None;
    let mut found: Option<(usize, usize, String, u64)> = None;
    for line in smaps.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if let Some((a, b)) = f.first().and_then(|r| r.split_once('-'))
            && let (Ok(a), Ok(b)) = (usize::from_str_radix(a, 16), usize::from_str_radix(b, 16))
            && f.len() >= 5
        {
            current = Some((a, b, f.get(5).copied().unwrap_or("").to_owned()));
            continue;
        }
        if let (Some(&"Locked:"), Some((a, b, path))) = (f.first(), &current)
            && (*a..*b).contains(&addr)
        {
            found = Some((*a, *b, path.clone(), f[1].parse().unwrap()));
        }
    }
    let (a, b, path, locked) = found.expect("HARNESS: the address is mapped");
    let kind = if locked > 0 {
        "locked".to_owned()
    } else if path == "[heap]" {
        path
    } else if (a..b).contains(&stack_local) {
        "thread-stack".to_owned()
    } else if path.is_empty() {
        "anon".to_owned()
    } else {
        path
    };
    format!("{kind} {a:#x}-{b:#x}")
}

/// The bitwise complement of the `KEY_LEN` bytes at `addr`, read through `/proc/self/mem` into a stack buffer that is
/// complemented in place (the test keeps only the complement).
fn complement_at(addr: usize) -> Vec<u8> {
    let mut b = [0u8; KEY_LEN];
    File::open("/proc/self/mem")
        .unwrap()
        .read_exact_at(&mut b, addr as u64)
        .unwrap();
    for x in &mut b {
        *x = !*x;
    }
    b.to_vec()
}

/// One commitment probe: function, phase, the secret's address and mapping, and every hit with its mapping.
#[derive(Debug)]
struct CommitSeen {
    site: &'static str,
    phase: &'static str,
    at: usize,
    at_map: String,
    hits: Vec<(usize, String)>,
    scanned: u64,
}

/// Installs a commitment probe that scans, at every phase of every call, for the secret keying that call (its
/// complement read at `enter`); returns the record and the complements in call order.
#[allow(clippy::type_complexity)]
fn install_commit_probe() -> (
    std::rc::Rc<std::cell::RefCell<Vec<CommitSeen>>>,
    std::rc::Rc<std::cell::RefCell<Vec<Vec<u8>>>>,
) {
    use std::cell::RefCell;
    use std::rc::Rc;
    let seen: Rc<RefCell<Vec<CommitSeen>>> = Rc::default();
    let invs: Rc<RefCell<Vec<Vec<u8>>>> = Rc::default();
    let (record, keep) = (Rc::clone(&seen), Rc::clone(&invs));
    let previous = crate::hierarchy::commit_probe::set(Some(Box::new(move |site, phase, at| {
        if phase == "enter" {
            keep.borrow_mut().push(complement_at(at));
        }
        let inv = keep.borrow().last().cloned().unwrap();
        let local = 0u8;
        let stack_local = core::ptr::addr_of!(local) as usize;
        let s = scan(&inv, &[]);
        record.borrow_mut().push(CommitSeen {
            site,
            phase,
            at,
            at_map: mapping_of(at, stack_local),
            hits: s
                .hits
                .iter()
                .map(|&h| (h, mapping_of(h, stack_local)))
                .collect(),
            scanned: s.scanned,
        });
    })));
    assert!(
        previous.is_none(),
        "HARNESS: no commitment probe was installed"
    );
    (seen, invs)
}

/// Checks the three probes of one commitment call (`enter`, `keyed`, `dropped`, one site, one secret address): the
/// scan sees the secret where the caller holds it (the positive control) and over 1 MiB, and keying, using and
/// dropping the `hmac::Key` adds no copy (every `keyed` and `dropped` hit was already there at `enter`). With
/// `strict`, the secret's address is its only place in this process at every phase.
fn check_commit_call(label: &str, call: &[CommitSeen], strict: bool) {
    let [enter, keyed, dropped] = call else {
        panic!("{label}: three probes per call: {call:?}")
    };
    let addrs = |e: &CommitSeen| e.hits.iter().map(|(h, _)| *h).collect::<BTreeSet<_>>();
    let before = addrs(enter);
    for (e, phase) in [(enter, "enter"), (keyed, "keyed"), (dropped, "dropped")] {
        assert_eq!(
            (e.phase, e.site, e.at),
            (phase, enter.site, enter.at),
            "{label}: probe order"
        );
        assert!(
            addrs(e).contains(&e.at),
            "{label} {phase}: the scan sees the secret at {:#x} [{}]: {:?}",
            e.at,
            e.at_map,
            e.hits
        );
        assert!(
            e.scanned > 1 << 20,
            "HARNESS: {label} {phase}: scanned only {} bytes",
            e.scanned
        );
        let new: Vec<_> = e.hits.iter().filter(|(h, _)| !before.contains(h)).collect();
        assert!(
            new.is_empty(),
            "{label} {phase}: the HMAC key left copies: {new:x?}"
        );
        if strict {
            assert_eq!(
                addrs(e).into_iter().collect::<Vec<_>>(),
                vec![e.at],
                "{label} {phase}: copies besides the secret's own place: {:x?}",
                e.hits
            );
        }
    }
}

/// HMAC-KEY NO-COPY (SEAM-22 INV-KMS-31; #1479 follow-up to the HKDF fix): `commitment` and `verify_commitment` key
/// HMAC-SHA-256 with the secret itself. Their probe (`enter` before the `hmac::Key`, `keyed` while it lives, in
/// `commitment` beside its `hmac::Context`, `dropped` after) scans this process for the keying secret, whose complement
/// the probe reads at `enter` from the secret's own address:
///
/// - genesis (2-of-3), `commitment` of the SEK (its locked arena slot), ARR and the canary (the fixture's own
///   zeroizing stack values): at every phase the secret is only where the caller holds it, and after genesis returns
///   none of the three is anywhere in this process;
/// - unseal at the threshold, `verify_commitment` of the ARR candidate, the SEK (its slot of the SEK arena) and the
///   canary (its locked slot beside ARR): SEK and canary are only in their slots at every phase; the HMAC adds no copy
///   of ARR; after unseal returns ARR and the canary are gone and the SEK is only in its slot.
///
/// aws-lc-rs 1.18.2 keeps the `HMAC_CTX` inline in the `hmac::Key`, and `HMAC_Init_ex` cleanses its stack key block
/// before it returns, so the key bytes are never copied. Not asserted here, measured on 9 November 2026: the ARR
/// candidate `verify_commitment` checks is the reconstruction's `Zeroizing` value on the thread stack, outside the
/// locked arena, and the stack holds 3 to 4 more ARR copies already at `enter` (left by the reconstruction, not the
/// HMAC); they were gone by the time `unseal_sek` returned. The `HMAC_CTX` (the SHA-256 states after `K ^ ipad` and
/// `K ^ opad`, key-equivalent for this HMAC, not the key bytes) is outside the arena while it lives.
#[test]
fn commitment_hmac_keys_are_not_copied() {
    // ---- genesis: commitment(SEK), commitment(ARR) (arr_commitment), commitment(canary), in that order
    let (seen, invs) = install_commit_probe();
    let g = genesis_with(
        "commit",
        ShamirParams::production(2, 3).expect("HARNESS: 2-of-3"),
    );
    drop(crate::hierarchy::commit_probe::set(None));
    let genesis_seen = seen.take();
    let genesis_invs = invs.take();
    assert_eq!(
        genesis_seen.len(),
        9,
        "HARNESS: three commitments at genesis"
    );
    for (i, (label, call)) in ["SEK", "ARR", "canary"]
        .into_iter()
        .zip(genesis_seen.chunks(3))
        .enumerate()
    {
        assert!(call.iter().all(|e| e.site == "commitment"), "{call:?}");
        check_commit_call(&format!("genesis commitment({label})"), call, true);
        if i == 0 {
            assert!(
                call[0].at_map.starts_with("locked"),
                "the SEK keys its commitment from its locked slot: {}",
                call[0].at_map
            );
        }
    }
    for (label, inv) in ["SEK", "ARR", "canary"].into_iter().zip(&genesis_invs) {
        let s = scan(inv, &[]);
        assert!(
            s.hits.is_empty(),
            "{label} outlived genesis at {:x?}",
            s.hits
        );
    }

    // ---- unseal at the threshold: verify(ARR candidate), verify(SEK), verify(canary), in that order
    let (seen, invs) = install_commit_probe();
    let unsealed = unseal_sek(&g.manifest, &g.shares[..2]).unwrap();
    drop(crate::hierarchy::commit_probe::set(None));
    let unseal_seen = seen.take();
    let unseal_invs = invs.take();
    assert_eq!(
        unseal_seen.len(),
        9,
        "HARNESS: three verifications at unseal"
    );
    // the labels are right: unseal checked the same three secrets genesis committed to
    assert_eq!(unseal_invs[0], genesis_invs[1], "HARNESS: ARR first");
    assert_eq!(unseal_invs[1], genesis_invs[0], "HARNESS: then the SEK");
    assert_eq!(unseal_invs[2], genesis_invs[2], "HARNESS: then the canary");
    let (start, _) = unsealed.sek.arena().range();
    let [slot] = unsealed.sek.slot_indices()[..] else {
        panic!("one SEK generation")
    };
    let sek_at = start + slot * KEY_LEN;
    for (label, call) in ["ARR", "SEK", "canary"]
        .into_iter()
        .zip(unseal_seen.chunks(3))
    {
        assert!(
            call.iter().all(|e| e.site == "verify_commitment"),
            "{call:?}"
        );
        check_commit_call(
            &format!("unseal verify_commitment({label})"),
            call,
            label != "ARR",
        );
    }
    assert_eq!(unseal_seen[3].at, sek_at, "the SEK is checked in its slot");
    assert!(
        unseal_seen[6].at_map.starts_with("locked"),
        "the canary is checked in its locked slot: {}",
        unseal_seen[6].at_map
    );
    for (label, inv, expected) in [
        ("ARR", &unseal_invs[0], vec![]),
        ("SEK", &unseal_invs[1], vec![sek_at]),
        ("canary", &unseal_invs[2], vec![]),
    ] {
        assert_eq!(
            scan(inv, &[]).hits.into_iter().collect::<Vec<_>>(),
            expected,
            "{label} after unseal returned"
        );
    }
    drop((unsealed, g));
}

/// The SekSource contract on `SekKeys`: a held generation is lent once, an unknown one is not lent.
#[test]
fn sek_keys_lend_only_held_generations() {
    let keys = SekKeys::generate(NonZeroU32::new(7).unwrap(), &SystemRandom::new()).unwrap();
    let mut calls = 0;
    assert!(keys.with_current(&mut |generation, _| {
        assert_eq!(generation, 7);
        calls += 1;
    }));
    assert!(keys.with_generation(7, &mut |_| calls += 1));
    assert!(!keys.with_generation(6, &mut |_| calls += 1));
    assert_eq!(calls, 2);
    assert_eq!(keys.arena().slot_len(), KEY_LEN);
}
