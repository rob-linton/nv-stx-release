//! `kms-feasibility`: WP-M0-16 test tooling (MASTER_PLAN §9.2.21 task 3; method
//! `PLANS/implementation/notes/WP-M0-16-kms-feasibility-method.md` §4). Built off card, never packaged (SEAM-01
//! INV-WS-50; operator decision, 31 October 2026 (D17)). It is not `services/nv-stx-kms`.
//!
//! Slice 1a (this file) holds only what SEAM-22 already fixes. Persisted genesis, seal and unseal across processes
//! wait for slice 1b, the SEAM-22 contract for the `EscrowRecord` and `UnsealManifest` bytes and the ARR commitment
//! context. This tool never invents those bytes.
//!
//! Subcommands:
//! - `status [--profile development] [--arena-bytes N]`: one `key=value` line with the colocated development labels
//!   (SEAM-22 §3.22; SEAM-15 CT-KEY-39), the page size, the memlock soft and hard limits, and whether a locked,
//!   non-dumpable arena of N bytes (default 1 MiB) could be created. It refuses (exit 2) if N exceeds the soft limit
//!   or the arena cannot be locked; there is never an unlocked fallback (SEAM-22 INV-KMS-31). Only the development
//!   profile exists in M0 (operator decision, 31 October 2026 (D9)).
//! - `scan --canary-fd N [--planted P]... PATH...`: the canary-falsified absence scanner (method §4 steps 9 and 12,
//!   F17; CT-KMS-11 and CT-KMS-13 class). The canary is read from an inherited descriptor only (`/dev/fd/N`; a
//!   regular file is reopened at offset 0, a pipe is the pipe), never from argv. Every regular file under each PATH
//!   (symbolic links are not followed; FIFOs, sockets and devices are skipped) is read in 64 KiB chunks with an
//!   overlap carry, so memory stays bounded, and searched for the canary as raw bytes, lowercase and uppercase hex,
//!   and standard and URL-safe base64 at each of the three byte alignments. Verdicts: `NO_DATA` (exit 3) if a planted
//!   path was not found or a file could not be read; `FOUND` (exit 1) if the canary is in a file outside the planted
//!   paths; otherwise `CLEAN` (exit 0). Output names paths and encodings, never the canary.
//! - `ceremony-selftest --k K --n N`: the officer ceremony in one process over constructions SEAM-22 §3.6 and §3.14
//!   fix: ARR, SEK (generation 1) and the canary are generated into locked arena slots; ARR is split with
//!   `shamir-gf256-v1`; SEK and the canary are escrowed under ARR (`kms-kwp-ctx-v1`, `EscrowContext`, commitments);
//!   the secrets are dropped ("seal"); shares are combined and each candidate ARR is checked by unwrapping the canary
//!   escrow and verifying its commitment (the §3.14 protected recovery-test mechanism), then the SEK escrow is
//!   unwrapped and its commitment verified. It reports the CT-KMS-14 clauses (k-1 cannot unseal; k can; a duplicate
//!   does not count toward k; a corrupted share is attributed by its x) and a wrong-context unwrap failing. The
//!   `arr_commitment` is not computed: its context bytes are not fixed yet (slice 1b). No share leaves the process.
//!   The candidate ARR is reconstructed and checked inside a locked arena slot (`shamir::combine_verified`), as on
//!   the slice 1b unseal path.
//! - `wipe --state-dir D --verified-copy M --ausk-public P` and `restore --state-dir D --from M --ausk-public P`:
//!   method §4 steps 6 and 7 for the escrow part (EX-M0-13 single-card rehearsal). `wipe` removes only this tool's
//!   `unseal/` state, only after M verifies and matches the live manifest's SHA-256, and refuses a directory
//!   holding anything else; `restore` reinstates a manifest copy only after its AuSK signature and
//!   release floor check, never over an existing one (`wipe_core`, `restore_core`).
//!
//! - `lease --state-dir D --ausk-public P --separation dpu|host [--socket S] [--version current|N]` (task 3 (a)):
//!   one `decide_lease` answered on the colocated `kms.local` socket (section "lease" below). `key-revoke --state-dir D
//!   --version N --ausk-public P --share-fd F...` revokes a key version in the state store (after unseal with k
//!   shares, `nv_stx_kms_core::seal::unseal`) and then in the persisted key state, so the next `nv-stx-kms serve`
//!   decision and the next `lease` for it are `KEY_REVOKED`. A store held open by a running serve refuses the write:
//!   the key is then NOT revoked, `key-revoke` exits 2 with `verdict=NOT_REVOKED`, and nothing retries it (stop serve,
//!   then run `key-revoke` again).
//! - `genesis` also creates the SEAM-22 state store `nv-stx-kms serve` reads, under `<state-dir>/state` (0700), with
//!   `Store::genesis` (the only creator) while the SEK and the AuSK are in memory, and writes the development facts
//!   into it (`genesis_store`). It refuses, before writing anything, when that directory already exists.
//!
//! - `export --state-dir D --ausk-public P --share-fd F... --out B` and `verify-bundle --in B --ausk-public P`
//!   (task 3 (b)): a `KmsBackupBundle v1` (`schemas/records/kms/backup-bundle.v1.md`) of the persisted state, written
//!   only by an unsealed instance (k shares → ARR → SEK → the sealed AuSK signs), and its off-card check, which needs
//!   no share and no ARR (section "export and verify-bundle" below). Genesis keeps the AuSK private key sealed under
//!   the SEK in `feasibility/ausk.v1` (0600), never in plaintext.
//!
//! - `canary-hold --arena-canary-fd A --heap-canary-fd H` (CT-KMS-30, method §4 step 8; `tools/kms-card-run/
//!   ct-kms-30.sh`): reads two 32-byte canaries from descriptors, copies the first into a slot of a locked
//!   `MADV_DONTDUMP` arena and keeps the second in ordinary heap, prints `ready pid=<pid>` and blocks until killed,
//!   so a core dump taken meanwhile can be scanned: the heap canary must be in it (the dump is real), the arena
//!   canary must not (SEAM-22 INV-KMS-31). The arena canary's descriptor buffer is zeroized before `ready`.
//!
//! - `memlock-check [--arena-bytes N]` and `zeroize-check` (CT-KMS-30, the memlock-limit and zeroization halves;
//!   S0.19): the preset arena locked within the host's limit and an arena over a lowered limit refused; canaries held
//!   by a child (`zeroize-hold`, internal) present in its arena and gone from its whole address space after evict, seal
//!   and removal, read through `/proc/<pid>/mem` of that child (no privilege, no dump). Sections below.
//!
//! Every argument is checked before anything runs: one that looks like a secret is refused (exit 2), following SEAM-22
//! §3.14 ("a secret-looking argument is rejected"). This tool's rule: a run of 64 or more hex digits, or, within one
//! path component, a run of 20 or more `[A-Za-z0-9+]` characters that has a digit, an upper-case and a lower-case
//! letter. It is a guard against accidental pasting, not a proof: every secret input is a descriptor. A path
//! component that is a 64-hex digest is refused too (fail closed); scan its parent directory instead.
//!
//! No BlueField path, device or fact is assumed (operator directive D35): paths are arguments, and the limits are
//! read from the running host.

#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a command-line tool reports on stdout/stderr (SEAM-01 §3.11)

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::num::NonZeroU32;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
};
use nv_stx_identity::cert::{
    CredentialRequest, IssueTime, MgmtSan, issue_device_mgmt_ca, issue_mgmt_chain,
    issue_mgmt_credential,
};
use nv_stx_identity::keystore::{KeyStoreError, ServiceKeyStore};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::tls::{
    NegotiatedSecurity, PeerAuthAlg, TlsProfile, kms_client_config, kms_server_config,
    verify_negotiated,
};
use nv_stx_kms_core::backup::layout::{InfraLayoutV1, LineageV1, NamespaceLayoutV1};
use nv_stx_kms_core::backup::{
    BUNDLE_MAX, BundleEncodeError, BundleHeader, SCOPE_AUTHORITY, SCOPE_NAMESPACE, SECTION_ESCROW,
    SECTION_INFRA, SECTION_NAMESPACE, SectionEntry, assemble_bundle, seal_section, verify_bundle,
};
use nv_stx_kms_core::hierarchy::{
    ArrCommitContext, BackupSectionContext, EscrowContext, EscrowSecret, Id16, KEY_LEN,
    KekWrapContext, SealContext, commitment, kwp_ctx_v1_unwrap, kwp_ctx_v1_wrap, verify_commitment,
};
use nv_stx_kms_core::policy::{
    AuditIndex, AuditReserveTier, BepView, DenyRow, DomainState, DomainView, KeyVersionState,
    LeaseDecision, LeaseKind, LeaseProposal, LeaseRecord, PolicyView, Recipient, RevocationSeq,
    SessionFacts, StateView, VersionView, decide_lease,
};
use nv_stx_kms_core::seal::manifest::{
    EscrowRecord, EscrowScope, OfficerEntry, PinnedKey, RecordSignature, ReleaseFloor, SecretKind,
    UnsealManifest, WRAPPED_LEN,
};
use nv_stx_kms_core::seal::shamir::{self, SECRET_LEN, ShamirError, ShamirParams, Share};
use nv_stx_kms_core::seal::unseal::{SekKeys, UnsealedStore, open_store};
use nv_stx_kms_core::secret_memory::{ArenaError, SecretArena, SecretSlot};
use nv_stx_kms_core::state::ausk::AUSK_SLOT_LEN;
use nv_stx_kms_core::state::records::{
    AdmissionFeedRecord, AssignmentRecord, AuthorityRecord, KeyClass, KeyMaterialRef,
    KeyPolicyRecord, NamespaceKeyDomainRecord, OfficerPolicy, PolicyPool, PolicyRate,
    RevocationClass, RevocationReason, TrustDomain, WRAP_ALG_KMS_KWP_CTX_V1,
};
use nv_stx_kms_core::state::store::DomainCustody;
use nv_stx_kms_core::state::{
    AuskSigner, AuthoritySigner, EntryContext, LineageCreate, OpenOptions as StoreOpenOptions,
    Store, StoreError, with_current_sek,
};
use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::{
    AuthClass, AuthorityStamp, KeySelector, KeyTransportReport, KeyTransportReportParts, KxClass,
    Separation, TransportKind,
};
use nv_stx_kms_proto::registry::SigAlg;
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KeyStatus, KmsClientRole, ReleaseMode};
use nv_stx_locks::{QualifiedNow, TimeEvidenceId, TimeQuality, UnixMillis};
use nv_stx_net::bind::{BindPlan, UnixListenerHandle, bind_unix};
use nv_stx_net::plane::NetworkPlane;
use nv_stx_net::proc_ids::{self, OwnerRefusal, ProcessIds};
use nv_stx_net::registry::{
    EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
};
use nv_stx_types::canon::{Cbe, Reader, Writer};
use nv_stx_types::generation::{InstanceGeneration, KeyPolicyGeneration, TimePolicyGeneration};
use nv_stx_types::id::{
    AdmissionId, BucketEncryptionProfileId, ConsoleId, CustodyProviderId, InstanceId,
    KeyAuthorityId, KeyHierarchyId, KeyId, KeyRequestId, KmsApprovalId, KmsMemberId, LeaseId,
    NamespaceId, NodeId, SecurityDomainId, TenantId,
};
use nv_stx_types::profile::ProfileRef;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceRole;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use zeroize::Zeroizing;

const EXIT_OK: u8 = 0;
const EXIT_FOUND_OR_FAILED: u8 = 1;
const EXIT_REFUSED: u8 = 2;
const EXIT_NO_DATA: u8 = 3;

/// Scan chunk size (bounded memory, plan H1).
const CHUNK: usize = 64 * 1024;
/// Canary length bounds: long enough that every encoding has a distinctive stable run, short enough to bound memory.
const CANARY_MIN: usize = 16;
const CANARY_MAX: usize = 4096;
/// Argv guard thresholds (module doc).
const HEX_RUN: usize = 64;
const MIXED_RUN: usize = 20;

const PROFILE_DEVELOPMENT: &str = "development";
const CUSTODY_DEV: &str = "kms-custody-colocated-dev";

fn main() -> ExitCode {
    // `args_os`, so a non-UTF-8 argument is refused rather than panicking.
    let args: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect()
    {
        Ok(a) => a,
        Err(_) => {
            eprintln!("kms-feasibility: arguments must be UTF-8");
            return ExitCode::from(EXIT_REFUSED);
        }
    };
    // SEAM-22 INV-KMS-13: a share or key never travels as an argument.
    if let Some(i) = args.iter().position(|a| secret_looking(a)) {
        eprintln!(
            "kms-feasibility: argument {} looks like a secret; secrets are read from a descriptor only",
            i + 1
        );
        return ExitCode::from(EXIT_REFUSED);
    }
    let code = match args.split_first() {
        Some((cmd, rest)) if cmd == "status" => cmd_status(rest),
        Some((cmd, rest)) if cmd == "scan" => cmd_scan(rest),
        Some((cmd, rest)) if cmd == "ceremony-selftest" => cmd_ceremony(rest),
        Some((cmd, rest)) if cmd == "genesis" => cmd_genesis(rest),
        Some((cmd, rest)) if cmd == "unseal" => cmd_unseal(rest),
        Some((cmd, rest)) if cmd == "wipe" => cmd_wipe(rest),
        Some((cmd, rest)) if cmd == "restore" => cmd_restore(rest),
        Some((cmd, rest)) if cmd == "lease" => cmd_lease(rest),
        Some((cmd, rest)) if cmd == "key-revoke" => cmd_key_revoke(rest),
        Some((cmd, rest)) if cmd == "material-check" => cmd_material_check(rest),
        Some((cmd, rest)) if cmd == "export" => cmd_export(rest),
        Some((cmd, rest)) if cmd == "verify-bundle" => cmd_verify_bundle(rest),
        Some((cmd, rest)) if cmd == "canary-hold" => cmd_canary_hold(rest),
        Some((cmd, rest)) if cmd == "memlock-check" => cmd_memlock_check(rest),
        Some((cmd, rest)) if cmd == "zeroize-check" => cmd_zeroize_check(rest),
        Some((cmd, rest)) if cmd == "zeroize-hold" && rest.is_empty() => zeroize_hold(false),
        _ => {
            eprintln!(
                "usage: kms-feasibility status [--profile development] [--arena-bytes N]\n       \
                 kms-feasibility scan --canary-fd N [--planted P]... PATH...\n       \
                 kms-feasibility ceremony-selftest --k K --n N\n       \
                 kms-feasibility genesis --state-dir D --k K --n N --share-out-fd F... --ausk-public-out P\n       \
                 kms-feasibility unseal --state-dir D --ausk-public P --share-fd F...\n       \
                 kms-feasibility wipe --state-dir D --verified-copy M --ausk-public P\n       \
                 kms-feasibility restore --state-dir D --from M --ausk-public P\n       \
                 kms-feasibility lease --state-dir D --ausk-public P --separation dpu|host [--socket S] \
                 [--version current|N]\n       \
                 kms-feasibility key-revoke --state-dir D --version N --ausk-public P --share-fd F...\n       \
                 kms-feasibility material-check --state-dir D --ausk-public P --share-fd F...\n       \
                 kms-feasibility export --state-dir D --ausk-public P --share-fd F... --out B\n       \
                 kms-feasibility verify-bundle --in B --ausk-public P\n       \
                 kms-feasibility canary-hold --arena-canary-fd A --heap-canary-fd H\n       \
                 kms-feasibility memlock-check [--arena-bytes N]\n       \
                 kms-feasibility zeroize-check"
            );
            EXIT_REFUSED
        }
    };
    ExitCode::from(code)
}

// ---------------------------------------------------------------------------------------------------------------
// Argument guard and parsing

fn longest_run(s: &str, class: impl Fn(char) -> bool) -> (usize, String) {
    let mut best = String::new();
    let mut cur = String::new();
    for c in s.chars() {
        if class(c) {
            cur.push(c);
            if cur.len() > best.len() {
                best.clone_from(&cur);
            }
        } else {
            cur.clear();
        }
    }
    (best.chars().count(), best)
}

/// True when `arg` looks like a pasted secret (module doc rule).
fn secret_looking(arg: &str) -> bool {
    if longest_run(arg, |c| c.is_ascii_hexdigit()).0 >= HEX_RUN {
        return true;
    }
    arg.split('/').any(|component| {
        let mut run = String::new();
        let mut hit = false;
        for c in component.chars().chain(std::iter::once(' ')) {
            if c.is_ascii_alphanumeric() || c == '+' {
                run.push(c);
            } else {
                if run.len() >= MIXED_RUN
                    && run.chars().any(|x| x.is_ascii_digit())
                    && run.chars().any(|x| x.is_ascii_uppercase())
                    && run.chars().any(|x| x.is_ascii_lowercase())
                {
                    hit = true;
                }
                run.clear();
            }
        }
        hit
    })
}

/// Parsed options (`--name value` pairs in order) and positional arguments.
type Parsed = (Vec<(String, String)>, Vec<String>);

/// Splits `--name value` and `--name=value` options from positional arguments.
fn parse(args: &[String]) -> Result<Parsed, String> {
    let mut opts = Vec::new();
    let mut pos = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some(name) = a.strip_prefix("--") {
            if let Some((n, v)) = name.split_once('=') {
                opts.push((n.to_owned(), v.to_owned()));
            } else {
                let v = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
                opts.push((name.to_owned(), v.clone()));
            }
        } else {
            pos.push(a.clone());
        }
    }
    Ok((opts, pos))
}

fn one<'a>(opts: &'a [(String, String)], name: &str) -> Result<Option<&'a str>, String> {
    let mut found = opts.iter().filter(|(n, _)| n == name);
    let first = found.next().map(|(_, v)| v.as_str());
    if found.next().is_some() {
        return Err(format!("--{name} given twice"));
    }
    Ok(first)
}

fn known(opts: &[(String, String)], allowed: &[&str]) -> Result<(), String> {
    match opts.iter().find(|(n, _)| !allowed.contains(&n.as_str())) {
        Some((n, _)) => Err(format!("unknown option --{n}")),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Descriptor input

/// Reads a secret from inherited descriptor `fd` through `/dev/fd/N` (no `unsafe`). Errors on an unknown descriptor
/// and on a value outside `min..=max` bytes; never returns an empty secret. The buffer is preallocated so it never
/// reallocates (no stray copy) and is zeroized on drop.
fn read_fd_secret(fd: &str, min: usize, max: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let n: u32 = fd
        .parse()
        .map_err(|_| format!("descriptor `{fd}` is not a number"))?;
    let mut f = File::open(format!("/dev/fd/{n}")).map_err(|e| format!("descriptor {n}: {e}"))?;
    let cap = max.saturating_add(1);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    let limit = u64::try_from(cap).map_err(|_| "descriptor read limit".to_owned())?;
    (&mut f)
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("descriptor {n}: {e}"))?;
    if buf.len() < min || buf.len() > max {
        return Err(format!(
            "descriptor {n}: value of {} bytes is outside {min}..={max}",
            buf.len()
        ));
    }
    Ok(buf)
}

// ---------------------------------------------------------------------------------------------------------------
// status

/// The arena pre-check: a request (rounded up to whole pages) above the soft memlock limit is refused before any
/// `mlock` is attempted. `None` is an unlimited soft limit.
fn arena_fits(requested: usize, page: usize, soft: Option<u64>) -> Result<u64, String> {
    let page = page.max(1);
    let pages = requested.div_ceil(page);
    let bytes = pages
        .checked_mul(page)
        .and_then(|b| u64::try_from(b).ok())
        .ok_or_else(|| "arena size overflows".to_owned())?;
    match soft {
        Some(limit) if bytes > limit => Err(format!(
            "arena of {bytes} bytes exceeds the memlock soft limit of {limit} bytes"
        )),
        _ => Ok(bytes),
    }
}

fn limit_text(v: Option<u64>) -> String {
    v.map_or_else(|| "unlimited".to_owned(), |b| b.to_string())
}

fn cmd_status(args: &[String]) -> u8 {
    let run = || -> Result<u8, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["profile", "arena-bytes"])?;
        if !pos.is_empty() {
            return Err("status takes no positional arguments".to_owned());
        }
        let profile = one(&opts, "profile")?.unwrap_or(PROFILE_DEVELOPMENT);
        if profile != PROFILE_DEVELOPMENT {
            // SEAM-22 INV-KMS-27: M0 offers only the colocated development KMS (§3.22, D9), always reported as one.
            return Err(format!(
                "profile `{profile}` is not offered in M0; only `development`"
            ));
        }
        let requested: usize = one(&opts, "arena-bytes")?
            .unwrap_or("1048576")
            .parse()
            .map_err(|_| "--arena-bytes is not a number".to_owned())?;
        let page = rustix::param::page_size();
        let rl = rustix::process::getrlimit(rustix::process::Resource::Memlock);
        let facts = format!(
            "custody={CUSTODY_DEV} development_boundary=true auth_class=classical page_size={page} \
             memlock_soft={} memlock_hard={} arena_bytes={requested}",
            limit_text(rl.current),
            limit_text(rl.maximum)
        );
        // SEAM-22 INV-KMS-31: refuse rather than run with secrets in swappable or dumpable memory.
        let bytes = match arena_fits(requested, page, rl.current) {
            Ok(b) => b,
            Err(e) => {
                println!("{facts} arena=refused");
                return Err(e);
            }
        };
        match SecretArena::new(usize::try_from(bytes).unwrap_or(usize::MAX), 64) {
            Ok(_) => {
                println!("{facts} arena=locked");
                Ok(EXIT_OK)
            }
            Err(e) => {
                println!("{facts} arena=refused");
                Err(e.to_string())
            }
        }
    };
    run().unwrap_or_else(|e| {
        eprintln!("kms-feasibility status: {e}");
        EXIT_REFUSED
    })
}

// ---------------------------------------------------------------------------------------------------------------
// canary-hold (CT-KMS-30)

/// The canary length `ct-kms-30.sh` writes (`head -c 32 /dev/urandom`).
const CANARY_LEN: usize = 32;

/// What `canary-hold` keeps while it blocks: the arena canary in a slot of a locked `MADV_DONTDUMP` arena, and the
/// heap canary in ordinary heap memory.
struct Held {
    slot: SecretSlot,
    heap: Vec<u8>,
    _arena: SecretArena,
}

/// Reads both canaries from their descriptors and places them (module doc, `canary-hold`). The arena canary's read
/// buffer is zeroized as soon as it is copied into the slot, so the arena is its only copy in this process.
fn canary_hold_setup(args: &[String]) -> Result<Held, String> {
    let (opts, pos) = parse(args)?;
    known(&opts, &["arena-canary-fd", "heap-canary-fd"])?;
    if !pos.is_empty() {
        return Err("canary-hold takes no positional arguments".to_owned());
    }
    let arena_fd = one(&opts, "arena-canary-fd")?.ok_or("--arena-canary-fd is required")?;
    let heap_fd = one(&opts, "heap-canary-fd")?.ok_or("--heap-canary-fd is required")?;
    if arena_fd == heap_fd {
        return Err("the two canaries need two descriptors".to_owned());
    }
    // SEAM-22 INV-KMS-31: the arena is locked and excluded from dumps, or there is no arena (never a fallback)
    let arena =
        SecretArena::new(rustix::param::page_size(), CANARY_LEN).map_err(|e| e.to_string())?;
    let mut slot = arena.alloc().map_err(|e| e.to_string())?;
    // ordinary memory on purpose: the dump must show this one (the falsification half)
    let heap = read_fd_secret(heap_fd, CANARY_LEN, CANARY_LEN)?.to_vec();
    {
        let canary = read_fd_secret(arena_fd, CANARY_LEN, CANARY_LEN)?;
        // CT-KMS-30: equal canaries make the scan unattributable (a heap hit would also read as an arena leak, and
        // the falsification half could pass for the arena canary), so the two must differ
        if canary.as_slice() == heap.as_slice() {
            return Err(
                "the two canaries must differ, or a dump hit cannot be attributed".to_owned(),
            );
        }
        let copied = slot
            .fill(|b| {
                (b.len() == canary.len())
                    .then(|| b.copy_from_slice(&canary))
                    .is_some()
            })
            .unwrap_or(false);
        if !copied {
            return Err("arena slot unavailable or not 32 bytes".to_owned());
        }
        // `canary` (Zeroizing) is wiped here, before `ready`
    }
    Ok(Held {
        slot,
        heap,
        _arena: arena,
    })
}

/// Blocks until the process is killed, keeping both canaries live.
fn hold_forever(held: Held) -> ! {
    loop {
        std::hint::black_box(&held.heap);
        let _ = held.slot.expose(|b| std::hint::black_box(b.len()));
        std::thread::park();
    }
}

fn cmd_canary_hold(args: &[String]) -> u8 {
    match canary_hold_setup(args) {
        Ok(held) => {
            println!("ready pid={}", std::process::id());
            let _ = io::Write::flush(&mut io::stdout());
            hold_forever(held)
        }
        Err(e) => {
            eprintln!("kms-feasibility canary-hold: {e}");
            EXIT_REFUSED
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// memlock-check, zeroize-check, zeroize-hold (CT-KMS-30, the memlock and zeroization halves; S0.19)

/// The `dev-combined-kms` preset's locked secret memory (SEAM-22 §3.25 budget row: 64 MiB).
const PRESET_ARENA_BYTES: usize = 64 << 20;

/// One `/proc/<pid>/smaps` entry: address range, permissions, path or pseudo-name, `Locked:` kB and `VmFlags` words.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MapEntry {
    start: u64,
    end: u64,
    perms: String,
    name: String,
    locked_kb: u64,
    flags: Vec<String>,
}

impl MapEntry {
    /// The kernel's view of a secret arena: locked (`lo`) and excluded from dumps (`dd`).
    fn is_arena(&self) -> bool {
        self.flags.iter().any(|f| f == "lo") && self.flags.iter().any(|f| f == "dd")
    }
    fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }
}

/// Parses smaps text. A header line is `start-end perms offset dev inode [name]`; `Locked:` and `VmFlags:` belong to
/// the entry above them.
fn parse_smaps(text: &str) -> Vec<MapEntry> {
    let mut out: Vec<MapEntry> = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let Some(first) = words.next() else { continue };
        if let Some((a, b)) = first.split_once('-')
            && let (Ok(start), Ok(end)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16))
        {
            let perms = words.next().unwrap_or_default().to_owned();
            let name = words.nth(3).unwrap_or_default().to_owned();
            out.push(MapEntry {
                start,
                end,
                perms,
                name,
                locked_kb: 0,
                flags: Vec::new(),
            });
        } else if let Some(e) = out.last_mut() {
            match first {
                "Locked:" => e.locked_kb = words.next().and_then(|v| v.parse().ok()).unwrap_or(0),
                "VmFlags:" => e.flags = words.map(str::to_owned).collect(),
                _ => {}
            }
        }
    }
    out
}

fn read_smaps(pid: &str) -> Result<Vec<MapEntry>, String> {
    fs::read_to_string(format!("/proc/{pid}/smaps"))
        .map(|t| parse_smaps(&t))
        .map_err(|e| format!("/proc/{pid}/smaps: {e}"))
}

/// Whether this process holds `CAP_IPC_LOCK` (bit 14 of `CapEff`), which lets `mlock` ignore `RLIMIT_MEMLOCK`.
fn has_cap_ipc_lock() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("CapEff:"))
                .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        })
        .is_some_and(|caps| caps & (1 << 14) != 0)
}

/// `memlock-check [--arena-bytes N]` (CT-KMS-30, memlock half). In this process only, unprivileged:
/// 1. reads the memlock soft and hard limits;
/// 2. locks one arena of N bytes (default the `dev-combined-kms` preset, 64 MiB) and checks the kernel's view: exactly
///    one new `lo dd` mapping, `Locked:` equal to its size; releases it (the mapping must be gone);
/// 3. lowers its **own** soft limit to two pages (hard unchanged) and asks for four: the arena must be refused
///    (`LockFailed`, the kernel's `mlock` refusal, not this tool's pre-check) with no mapping left behind;
/// 4. the paired positive: one page under the lowered limit is locked; then the soft limit is put back.
///
/// `Pass` (exit 0), `Fail` (exit 1), `NoData` (exit 3: root or `CAP_IPC_LOCK`, which bypass the limit, or an unlimited
/// soft limit, or unreadable smaps). One `key=value` line, then `ct-kms-30-memlock result=…`.
fn cmd_memlock_check(args: &[String]) -> u8 {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let run = || -> Result<(u8, String, String), String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["arena-bytes"])?;
        if !pos.is_empty() {
            return Err("memlock-check takes no positional arguments".to_owned());
        }
        let bytes: usize = match one(&opts, "arena-bytes")? {
            Some(v) => v.parse().map_err(|_| "--arena-bytes is not a number")?,
            None => PRESET_ARENA_BYTES,
        };
        let page = rustix::param::page_size();
        let host = getrlimit(Resource::Memlock);
        let mut facts = format!(
            "memlock_soft={} memlock_hard={} page_size={page} preset_bytes={bytes}",
            limit_text(host.current),
            limit_text(host.maximum)
        );
        type Out = Result<(u8, String, String), String>;
        let nodata =
            |why: &str, facts: String| -> Out { Ok((EXIT_NO_DATA, facts, why.to_owned())) };
        let fail = |why: String, facts: String| -> Out { Ok((EXIT_FOUND_OR_FAILED, facts, why)) };
        if rustix::process::geteuid().is_root() || has_cap_ipc_lock() {
            return nodata(
                "root or CAP_IPC_LOCK: the memlock limit does not bind here",
                facts,
            );
        }
        let Some(soft) = host.current else {
            return nodata(
                "memlock soft limit unlimited: no limit to check against",
                facts,
            );
        };
        let me = std::process::id().to_string();
        if read_smaps(&me)?.iter().any(MapEntry::is_arena) {
            return nodata(
                "a locked non-dumpable mapping existed before the check",
                facts,
            );
        }
        // 2. the preset arena within the card's limit
        if let Err(e) = arena_fits(bytes, page, Some(soft)) {
            return fail(
                format!("the preset arena does not fit the soft limit: {e}"),
                facts,
            );
        }
        {
            let arena = match SecretArena::new(bytes, 32) {
                Ok(a) => a,
                Err(e) => return fail(format!("preset arena refused: {e}"), facts),
            };
            let arenas: Vec<MapEntry> = read_smaps(&me)?
                .into_iter()
                .filter(MapEntry::is_arena)
                .collect();
            let [m] = arenas.as_slice() else {
                return fail(
                    format!(
                        "{} lo+dd mappings after the preset arena, want 1",
                        arenas.len()
                    ),
                    facts,
                );
            };
            facts.push_str(&format!(
                " preset_mapping_bytes={} preset_locked_kb={} preset_flags_lo_dd=yes",
                m.len(),
                m.locked_kb
            ));
            if m.len() < bytes as u64 || m.locked_kb.saturating_mul(1024) != m.len() {
                return fail("the preset arena is not wholly locked".to_owned(), facts);
            }
            drop(arena);
        }
        if read_smaps(&me)?.iter().any(MapEntry::is_arena) {
            return fail(
                "the preset arena's mapping outlived the arena".to_owned(),
                facts,
            );
        }
        // 3. over a lowered limit: refused by the kernel, nothing left behind
        let lowered = (2 * page) as u64;
        setrlimit(
            Resource::Memlock,
            Rlimit {
                current: Some(lowered),
                maximum: host.maximum,
            },
        )
        .map_err(|e| format!("lowering the own soft memlock limit: {e}"))?;
        let restore = || setrlimit(Resource::Memlock, host);
        facts.push_str(&format!(" lowered_soft={lowered}"));
        let before = read_smaps(&me)?;
        let over = SecretArena::new(4 * page, 32).map(|_| ());
        let after = read_smaps(&me)?;
        let left = after
            .iter()
            .filter(|e| e.len() == (4 * page) as u64 && !before.contains(e))
            .count();
        facts.push_str(&format!(
            " over_limit={} leftover_mappings={left}",
            match over {
                Ok(()) => "locked".to_owned(),
                Err(e) => format!("{e:?}"),
            }
        ));
        // 4. the paired positive under the same lowered limit
        let within = SecretArena::new(page, 32);
        let within_lo_dd =
            within.is_ok() && read_smaps(&me)?.iter().filter(|e| e.is_arena()).count() == 1;
        facts.push_str(&format!(
            " within_limit={}",
            if within_lo_dd { "locked" } else { "refused" }
        ));
        drop(within);
        restore().map_err(|e| format!("restoring the soft memlock limit: {e}"))?;
        // SEAM-22 INV-KMS-31: beyond the limit there is no arena at all, never an unlocked one.
        if over != Err(ArenaError::LockFailed) {
            return fail(
                "an arena over the lowered limit was not refused with LockFailed".to_owned(),
                facts,
            );
        }
        if left != 0 {
            return fail("the refused arena left a mapping behind".to_owned(), facts);
        }
        if !within_lo_dd {
            return fail(
                "one page under the lowered limit was not locked (paired positive)".to_owned(),
                facts,
            );
        }
        Ok((
            EXIT_OK,
            facts,
            "preset locked within the limit; over the limit refused; within it locked".to_owned(),
        ))
    };
    match run() {
        Ok((code, facts, why)) => {
            println!("{facts}");
            println!(
                "ct-kms-30-memlock result={} reason={why}",
                verdict_word(code)
            );
            code
        }
        Err(e) => {
            eprintln!("kms-feasibility memlock-check: {e}");
            EXIT_REFUSED
        }
    }
}

fn verdict_word(code: u8) -> &'static str {
    match code {
        EXIT_OK => "Pass",
        EXIT_FOUND_OR_FAILED => "Fail",
        EXIT_NO_DATA => "NoData",
        _ => "Refused",
    }
}

/// The zeroize holder's commands (one byte each on its stdin) and its replies.
const HOLD_EVICT: u8 = b'E';
const HOLD_SEAL: u8 = b'S';
const HOLD_REMOVE: u8 = b'R';
const HOLD_QUIT: u8 = b'Q';

/// `zeroize-hold` (the child of `zeroize-check`; not for direct use). Reads four 32-byte canaries from stdin, a pipe
/// from its parent (never argv): A into one slot, B into two slots (the SEK generations `SekKeys` holds, released
/// together at seal), C into one slot, all in one locked `MADV_DONTDUMP` arena; H stays in ordinary heap as the control.
/// Prints `ready pid=<pid>`, then on `E` drops A's slot (evict), on `S` both B slots (seal), on `R` C's slot and the
/// arena (removal), answering `done <event>` after each; `Q` or end of input ends it. `leak_on_evict` (tests only)
/// keeps an unzeroized heap copy of A, so the check can be shown to catch a leak.
fn zeroize_hold(leak_on_evict: bool) -> u8 {
    let run = || -> Result<(), String> {
        let mut input = File::open("/dev/fd/0").map_err(|e| format!("stdin: {e}"))?;
        let arena =
            SecretArena::new(rustix::param::page_size(), CANARY_LEN).map_err(|e| e.to_string())?;
        let mut slots: [Option<SecretSlot>; 4] = [None, None, None, None];
        {
            let mut buf = Zeroizing::new([0u8; CANARY_LEN]);
            for (i, fills) in [(0usize, 1usize), (1, 2), (3, 1)] {
                input
                    .read_exact(buf.as_mut_slice())
                    .map_err(|e| format!("canary: {e}"))?;
                for k in i..i + fills {
                    let mut slot = arena.alloc().map_err(|e| e.to_string())?;
                    slot.fill(|b| b.copy_from_slice(buf.as_slice()))
                        .ok_or("slot fill")?;
                    if let Some(s) = slots.get_mut(k) {
                        *s = Some(slot);
                    }
                }
            }
            // `buf` (Zeroizing) is wiped here: from now on the arena holds the only copies of A, B and C
        }
        let mut heap = vec![0u8; CANARY_LEN];
        input
            .read_exact(&mut heap)
            .map_err(|e| format!("heap canary: {e}"))?;
        let mut leaked: Vec<u8> = Vec::new();
        let mut arena = Some(arena);
        println!("ready pid={}", std::process::id());
        io::Write::flush(&mut io::stdout()).map_err(|e| e.to_string())?;
        let mut cmd = [0u8; 1];
        loop {
            if input.read(&mut cmd).map_err(|e| e.to_string())? == 0 {
                return Ok(());
            }
            let event = match cmd[0] {
                HOLD_EVICT => {
                    if leak_on_evict && let Some(Some(s)) = slots.first() {
                        let _ = s.expose(|b| leaked.extend_from_slice(b));
                    }
                    slots[0] = None;
                    "evict"
                }
                HOLD_SEAL => {
                    slots[1] = None;
                    slots[2] = None;
                    "seal"
                }
                HOLD_REMOVE => {
                    slots[3] = None;
                    arena = None;
                    "remove"
                }
                HOLD_QUIT => return Ok(()),
                other => return Err(format!("unknown command byte {other}")),
            };
            std::hint::black_box((&heap, &leaked, &arena));
            println!("done {event}");
            io::Write::flush(&mut io::stdout()).map_err(|e| e.to_string())?;
        }
    };
    match run() {
        Ok(()) => EXIT_OK,
        Err(e) => {
            eprintln!("kms-feasibility zeroize-hold: {e}");
            EXIT_REFUSED
        }
    }
}

/// How often `needle` occurs in the readable memory of process `pid`, inside and outside `arena` (address ranges).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Hits {
    in_arena: usize,
    outside: usize,
}

impl Hits {
    fn total(self) -> usize {
        self.in_arena + self.outside
    }
}

/// Reads every readable mapping of `pid` through `/proc/<pid>/mem` (the kernel's view, not the arena's accessors) in
/// 64 KiB chunks with an overlap carry, counting each needle. Returns the counts per needle, the bytes of the arena
/// mappings, and the number of readable mappings the kernel refused (`[vvar]` and the like).
fn scan_process(
    pid: &str,
    maps: &[MapEntry],
    needles: &[&[u8]],
) -> Result<(Vec<Hits>, Vec<u8>, usize), String> {
    use std::os::unix::fs::FileExt;
    let mem =
        File::open(format!("/proc/{pid}/mem")).map_err(|e| format!("/proc/{pid}/mem: {e}"))?;
    let longest = needles.iter().map(|n| n.len()).max().unwrap_or(1).max(1);
    let mut hits = vec![Hits::default(); needles.len()];
    let mut arena_bytes = Vec::new();
    let mut refused = 0usize;
    for m in maps.iter().filter(|m| m.perms.starts_with('r')) {
        let in_arena = m.is_arena();
        let mut carry: Vec<u8> = Vec::new();
        let mut at = m.start;
        let mut chunk = vec![0u8; CHUNK];
        while at < m.end {
            let want = usize::try_from(m.end - at).unwrap_or(CHUNK).min(CHUNK);
            let got = match mem.read_at(chunk.get_mut(..want).unwrap_or_default(), at) {
                Ok(0) | Err(_) if in_arena => {
                    return Err(format!("the arena mapping at {at:#x} could not be read"));
                }
                Ok(0) | Err(_) => {
                    refused += 1;
                    break;
                }
                Ok(n) => n,
            };
            let data = chunk.get(..got).unwrap_or_default();
            if in_arena {
                arena_bytes.extend_from_slice(data);
            }
            let mut window = std::mem::take(&mut carry);
            window.extend_from_slice(data);
            for (n, h) in needles.iter().zip(hits.iter_mut()) {
                // count only matches that end inside the new data, so the carry is never counted twice
                let fresh = window.len().saturating_sub(data.len());
                let c = window
                    .windows(n.len())
                    .enumerate()
                    .filter(|(i, w)| i + n.len() > fresh && w == n)
                    .count();
                if in_arena {
                    h.in_arena += c;
                } else {
                    h.outside += c;
                }
            }
            let keep = window.len().saturating_sub(longest - 1);
            carry = window.split_off(keep);
            window.fill(0);
            at += got as u64;
        }
        chunk.fill(0);
    }
    Ok((hits, arena_bytes, refused))
}

/// Whether `bytes` is all zero once every occurrence of each of `keep` is blanked (the slots still in use).
fn zero_but(bytes: &[u8], keep: &[&[u8]]) -> bool {
    let mut b = bytes.to_vec();
    for k in keep {
        let mut i = 0;
        while i + k.len() <= b.len() {
            if b.get(i..i + k.len()) == Some(*k) {
                b.get_mut(i..i + k.len()).unwrap_or_default().fill(0);
                i += k.len();
            } else {
                i += 1;
            }
        }
    }
    b.iter().all(|&x| x == 0)
}

/// `zeroize-check` (CT-KMS-30, zeroization half; method §4 step 8 and F17 "after evict, read the arena page and show
/// zeros"). Spawns `holder` (this binary's `zeroize-hold`), sends it four fresh random canaries over its stdin, and
/// after `ready`, evict, seal and removal reads the holder's memory through `/proc/<pid>/mem` (a descendant, so
/// `ptrace_scope` 1 allows it; no privilege, no dump). The arena mapping is the one smaps marks `lo` and `dd`.
///
/// Each phase records `key=value` facts; the verdict:
/// - `NoData` when the reader cannot show it sees the memory: not exactly one arena mapping at `ready`, A, B (twice) or
///   C not found in it, H (heap control) missing in any phase, or an arena canary already outside the arena at `ready`
///   (a harness copy);
/// - `Fail` when the arena is not wholly locked at `ready`, or a canary is still anywhere in the process after its
///   event, or the arena holds anything but the live canaries after evict and seal, or the arena mapping outlives
///   removal;
/// - otherwise `Pass`.
fn zeroize_check(mut holder: std::process::Command) -> (Vec<String>, u8) {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let mut lines: Vec<String> = Vec::new();
    let rng = SystemRandom::new();
    let mut canaries = [[0u8; CANARY_LEN]; 4];
    for c in canaries.iter_mut() {
        if rng.fill(c).is_err() {
            lines.push("reason=random canaries unavailable".to_owned());
            return (lines, EXIT_NO_DATA);
        }
    }
    let distinct = (0..4).all(|i| (i + 1..4).all(|j| canaries[i] != canaries[j]));
    let [a, b, c, h] = canaries;
    let mut child = match holder.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn() {
        Ok(ch) => ch,
        Err(e) => {
            lines.push(format!("reason=holder did not start: {e}"));
            return (lines, EXIT_NO_DATA);
        }
    };
    let pid = child.id().to_string();
    let (Some(mut to), Some(from)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        lines.push("reason=holder pipes missing".to_owned());
        return (lines, EXIT_NO_DATA);
    };
    let code = {
        let mut from = BufReader::new(from).lines();
        let mut wait_for = |prefix: &str| -> bool {
            from.by_ref()
                .map_while(Result::ok)
                .any(|l| l.contains(prefix))
        };
        let mut verdict = |lines: &mut Vec<String>| -> u8 {
            if !distinct {
                lines.push("reason=two canaries are equal: hits cannot be attributed".to_owned());
                return EXIT_NO_DATA;
            }
            let mut send = |bytes: &[u8]| {
                io::Write::write_all(&mut to, bytes).and_then(|()| io::Write::flush(&mut to))
            };
            if send(&[a, b, c, h].concat()).is_err() || !wait_for("ready pid=") {
                lines.push("reason=holder never reported ready".to_owned());
                return EXIT_NO_DATA;
            }
            let needles: [&[u8]; 4] = [&a, &b, &c, &h];
            let mut worst = EXIT_OK;
            for phase in ["ready", "evict", "seal", "remove"] {
                if phase != "ready" {
                    let byte = match phase {
                        "evict" => HOLD_EVICT,
                        "seal" => HOLD_SEAL,
                        _ => HOLD_REMOVE,
                    };
                    if send(&[byte]).is_err() || !wait_for(&format!("done {phase}")) {
                        lines.push(format!("reason=holder did not finish {phase}"));
                        return EXIT_NO_DATA;
                    }
                }
                let maps = match read_smaps(&pid) {
                    Ok(m) => m,
                    Err(e) => {
                        lines.push(format!("reason={e}"));
                        return EXIT_NO_DATA;
                    }
                };
                let arenas: Vec<&MapEntry> = maps.iter().filter(|m| m.is_arena()).collect();
                let (hits, arena_bytes, refused) = match scan_process(&pid, &maps, &needles) {
                    Ok(r) => r,
                    Err(e) => {
                        lines.push(format!("reason={e}"));
                        return EXIT_NO_DATA;
                    }
                };
                let [ha, hb, hc, hh] = [hits[0], hits[1], hits[2], hits[3]];
                let rest_zero = match phase {
                    "evict" => zero_but(&arena_bytes, &[&b, &c]),
                    "seal" => zero_but(&arena_bytes, &[&c]),
                    _ => true,
                };
                lines.push(format!(
                "phase={phase} arena_mappings={} arena_bytes={} arena_locked_kb={} A={}/{} B={}/{} C={}/{} H={}/{} \
                 unreadable_mappings={refused} arena_rest_zero={rest_zero}",
                arenas.len(),
                arena_bytes.len(),
                arenas.iter().map(|m| m.locked_kb).sum::<u64>(),
                ha.in_arena,
                ha.outside,
                hb.in_arena,
                hb.outside,
                hc.in_arena,
                hc.outside,
                hh.in_arena,
                hh.outside,
            ));
                // the control: the reader sees the holder's ordinary memory in every phase
                if hh.outside == 0 {
                    lines.push(format!(
                        "reason=heap control not found at {phase}: the reader proves nothing"
                    ));
                    return EXIT_NO_DATA;
                }
                let (nodata, fail): (Option<&str>, Option<&str>) = match phase {
                    "ready" => (
                        if arenas.len() != 1 {
                            Some("not exactly one lo+dd mapping")
                        } else if (ha.in_arena, hb.in_arena, hc.in_arena) != (1, 2, 1) {
                            Some(
                                "the arena canaries are not where they were put: the reader cannot see the arena",
                            )
                        } else if ha.outside + hb.outside + hc.outside != 0 {
                            Some(
                                "an arena canary was outside the arena before any event (a harness copy)",
                            )
                        } else {
                            None
                        },
                        arenas
                            .first()
                            .filter(|m| m.locked_kb.saturating_mul(1024) != m.len())
                            .map(|_| "the arena is not wholly locked"),
                    ),
                    "evict" => (
                        ((hb.in_arena, hc.in_arena) != (2, 1)).then_some(
                            "the live canaries vanished: the reader cannot see the arena",
                        ),
                        if ha.total() != 0 {
                            Some("A is still in the process after evict")
                        } else if !rest_zero {
                            Some("the evicted slot is not zero")
                        } else {
                            None
                        },
                    ),
                    "seal" => (
                        (hc.in_arena != 1).then_some(
                            "C vanished before removal: the reader cannot see the arena",
                        ),
                        if hb.total() != 0 {
                            Some("B is still in the process after seal")
                        } else if !rest_zero {
                            Some("the sealed slots are not zero")
                        } else {
                            None
                        },
                    ),
                    _ => (
                        None,
                        if hc.total() != 0 {
                            Some("C is still in the process after removal")
                        } else if !arenas.is_empty() {
                            Some("the arena mapping outlived removal")
                        } else {
                            None
                        },
                    ),
                };
                if let Some(why) = nodata {
                    lines.push(format!("reason={phase}: {why}"));
                    return EXIT_NO_DATA;
                }
                if let Some(why) = fail {
                    lines.push(format!("reason={phase}: {why}"));
                    worst = EXIT_FOUND_OR_FAILED;
                }
            }
            let _ = send(&[HOLD_QUIT]);
            worst
        };
        let code = verdict(&mut lines);
        if code == EXIT_OK {
            // the holder has quit: read its output to the end, so nothing it still writes meets a closed pipe
            from.by_ref().for_each(drop);
        }
        code
    };
    // closing the pipe ends the holder (end of input) on every path; a phase that stopped early also kills it
    drop(to);
    if code != EXIT_OK {
        let _ = child.kill();
    }
    let status = child.wait();
    if code == EXIT_OK {
        match status {
            Ok(s) if s.success() => {
                lines.push("reason=every canary present before its event and gone after it; arena zero; mapping released".to_owned());
            }
            _ => {
                lines.push("reason=the holder did not exit cleanly".to_owned());
                return (lines, EXIT_NO_DATA);
            }
        }
    }
    (lines, code)
}

fn cmd_zeroize_check(args: &[String]) -> u8 {
    if !args.is_empty() {
        eprintln!("kms-feasibility zeroize-check: takes no arguments");
        return EXIT_REFUSED;
    }
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("kms-feasibility zeroize-check: own path: {e}");
            return EXIT_NO_DATA;
        }
    };
    let mut holder = std::process::Command::new(exe);
    holder.arg("zeroize-hold");
    let (lines, code) = zeroize_check(holder);
    lines.iter().for_each(|l| println!("{l}"));
    println!("ct-kms-30-zeroize result={}", verdict_word(code));
    code
}

// ---------------------------------------------------------------------------------------------------------------
// scan

/// One encoded form of the canary. The bytes are derived from the canary, so they are zeroized too (plan M2).
struct Pattern {
    name: &'static str,
    bytes: Zeroizing<Vec<u8>>,
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64(input: &[u8], alphabet: &[u8; 64]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(
        input.len().div_ceil(3).saturating_mul(4),
    ));
    let sym = |v: u32| alphabet.get((v & 0x3f) as usize).copied().unwrap_or(b'?');
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let v = (b0 << 16) | (b1 << 8) | b2;
        out.push(sym(v >> 18));
        out.push(sym(v >> 12));
        out.push(if chunk.len() > 1 { sym(v >> 6) } else { b'=' });
        out.push(if chunk.len() > 2 { sym(v) } else { b'=' });
    }
    out
}

/// The base64 characters that depend only on the canary when it sits `align` bytes into the encoded data: encode it
/// with two different fillers around it and keep the longest run where the encodings agree. A character that covers
/// any filler bit differs between the all-zero and the all-one filler, so the run is exactly the canary-only part.
fn b64_stable(canary: &[u8], align: usize, alphabet: &[u8; 64]) -> Zeroizing<Vec<u8>> {
    let framed = |fill: u8| {
        let mut v = Zeroizing::new(Vec::with_capacity(
            canary.len().saturating_add(align).saturating_add(3),
        ));
        v.extend(std::iter::repeat_n(fill, align));
        v.extend_from_slice(canary);
        v.extend(std::iter::repeat_n(fill, 3));
        base64(&v, alphabet)
    };
    let a = framed(0x00);
    let b = framed(0xff);
    let (mut best_start, mut best_len, mut start, mut len) = (0usize, 0usize, 0usize, 0usize);
    for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
        if x == y {
            if len == 0 {
                start = i;
            }
            len += 1;
            if len > best_len {
                best_start = start;
                best_len = len;
            }
        } else {
            len = 0;
        }
    }
    Zeroizing::new(
        a.get(best_start..best_start.saturating_add(best_len))
            .map(<[u8]>::to_vec)
            .unwrap_or_default(),
    )
}

fn hex(input: &[u8], upper: bool) -> Zeroizing<Vec<u8>> {
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = Zeroizing::new(Vec::with_capacity(input.len().saturating_mul(2)));
    for b in input {
        out.push(digits.get(usize::from(b >> 4)).copied().unwrap_or(b'?'));
        out.push(digits.get(usize::from(b & 0x0f)).copied().unwrap_or(b'?'));
    }
    out
}

fn patterns(canary: &[u8]) -> Vec<Pattern> {
    let mut p = vec![
        Pattern {
            name: "raw",
            bytes: Zeroizing::new(canary.to_vec()),
        },
        Pattern {
            name: "hex-lower",
            bytes: hex(canary, false),
        },
        Pattern {
            name: "hex-upper",
            bytes: hex(canary, true),
        },
    ];
    const STD: [&str; 3] = ["b64-a0", "b64-a1", "b64-a2"];
    const URL: [&str; 3] = ["b64url-a0", "b64url-a1", "b64url-a2"];
    for (align, (s, u)) in STD.iter().zip(URL.iter()).enumerate() {
        p.push(Pattern {
            name: s,
            bytes: b64_stable(canary, align, B64_STD),
        });
        p.push(Pattern {
            name: u,
            bytes: b64_stable(canary, align, B64_URL),
        });
    }
    p
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Searches a stream in `chunk`-byte reads, carrying the last (longest pattern - 1) bytes into the next window, so a
/// match across a chunk boundary is found and memory stays at `chunk + carry` bytes.
fn scan_reader(
    mut r: impl Read,
    pats: &[Pattern],
    chunk: usize,
) -> io::Result<BTreeSet<&'static str>> {
    let chunk = chunk.max(1);
    let carry = pats
        .iter()
        .map(|p| p.bytes.len())
        .max()
        .unwrap_or(1)
        .saturating_sub(1);
    let mut window = Zeroizing::new(Vec::with_capacity(chunk.saturating_add(carry)));
    let mut block = Zeroizing::new(vec![0u8; chunk]);
    let mut found = BTreeSet::new();
    loop {
        let n = r.read(&mut block)?;
        if n == 0 {
            return Ok(found);
        }
        window.extend_from_slice(block.get(..n).unwrap_or_default());
        for p in pats {
            if !found.contains(p.name) && contains(&window, &p.bytes) {
                found.insert(p.name);
            }
        }
        let drop_to = window.len().saturating_sub(carry);
        window.drain(..drop_to);
    }
}

/// Every regular file under `root`; symbolic links are not followed, other file types are skipped.
fn walk(root: &Path, files: &mut Vec<PathBuf>, skipped: &mut usize, errors: &mut Vec<String>) {
    match fs::symlink_metadata(root) {
        Ok(m) if m.is_dir() => match fs::read_dir(root) {
            Ok(entries) => {
                let mut children: Vec<PathBuf> = Vec::new();
                for e in entries {
                    match e {
                        Ok(e) => children.push(e.path()),
                        Err(err) => errors.push(format!("{}: {err}", root.display())),
                    }
                }
                children.sort();
                for c in children {
                    walk(&c, files, skipped, errors);
                }
            }
            Err(err) => errors.push(format!("{}: {err}", root.display())),
        },
        Ok(m) if m.is_file() => files.push(root.to_path_buf()),
        Ok(_) => *skipped += 1,
        Err(err) => errors.push(format!("{}: {err}", root.display())),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Clean,
    Found,
    NoData,
}

/// The scan proper, independent of argv and descriptors (so the tests drive it directly).
fn scan(
    canary: &[u8],
    planted: &[PathBuf],
    roots: &[PathBuf],
    chunk: usize,
    report: &mut Vec<String>,
) -> Verdict {
    let pats = patterns(canary);
    let (mut files, mut skipped, mut errors) = (Vec::new(), 0usize, Vec::new());
    for r in roots {
        walk(r, &mut files, &mut skipped, &mut errors);
    }
    let mut planted_hits: Vec<BTreeSet<&'static str>> = vec![BTreeSet::new(); planted.len()];
    let mut planted_seen = vec![false; planted.len()];
    let mut foreign = false;
    for f in &files {
        let hits = match File::open(f).and_then(|h| scan_reader(h, &pats, chunk)) {
            Ok(h) => h,
            Err(err) => {
                errors.push(format!("{}: {err}", f.display()));
                continue;
            }
        };
        let mut is_planted = false;
        for (i, p) in planted.iter().enumerate() {
            if f.starts_with(p) {
                is_planted = true;
                if let Some(seen) = planted_seen.get_mut(i) {
                    *seen = true;
                }
                if let Some(set) = planted_hits.get_mut(i) {
                    set.extend(hits.iter().copied());
                }
            }
        }
        if !is_planted && !hits.is_empty() {
            foreign = true;
            let forms: Vec<&str> = hits.iter().copied().collect();
            report.push(format!(
                "found path={} forms={}",
                f.display(),
                forms.join(",")
            ));
        }
    }
    report.insert(
        0,
        format!(
            "scan files={} skipped={skipped} unreadable={}",
            files.len(),
            errors.len()
        ),
    );
    for e in &errors {
        report.push(format!("unreadable {e}"));
    }
    let mut planted_ok = true;
    for ((p, hits), seen) in planted.iter().zip(&planted_hits).zip(&planted_seen) {
        let forms: Vec<&str> = hits.iter().copied().collect();
        let state = if !seen {
            "not-scanned".to_owned()
        } else if forms.is_empty() {
            "none".to_owned()
        } else {
            forms.join(",")
        };
        report.push(format!("planted path={} found={state}", p.display()));
        planted_ok &= *seen && !hits.is_empty();
    }
    // F17: a scan that cannot find its planted canary, or could not read a file, proves nothing.
    let v = if !planted_ok || !errors.is_empty() {
        Verdict::NoData
    } else if foreign {
        Verdict::Found
    } else {
        Verdict::Clean
    };
    report.push(format!(
        "verdict={}",
        match v {
            Verdict::Clean => "CLEAN",
            Verdict::Found => "FOUND",
            Verdict::NoData => "NO_DATA",
        }
    ));
    v
}

fn cmd_scan(args: &[String]) -> u8 {
    let run = || -> Result<u8, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["canary-fd", "planted"])?;
        let fd = one(&opts, "canary-fd")?.ok_or("--canary-fd is required")?;
        if pos.is_empty() {
            return Err("scan needs at least one PATH".to_owned());
        }
        let canary = read_fd_secret(fd, CANARY_MIN, CANARY_MAX)?;
        let planted: Vec<PathBuf> = opts
            .iter()
            .filter(|(n, _)| n == "planted")
            .map(|(_, v)| PathBuf::from(v))
            .collect();
        let roots: Vec<PathBuf> = pos.iter().map(PathBuf::from).collect();
        let mut report = Vec::new();
        let v = scan(&canary, &planted, &roots, CHUNK, &mut report);
        for line in report {
            println!("{line}");
        }
        Ok(match v {
            Verdict::Clean => EXIT_OK,
            Verdict::Found => EXIT_FOUND_OR_FAILED,
            Verdict::NoData => EXIT_NO_DATA,
        })
    };
    run().unwrap_or_else(|e| {
        eprintln!("kms-feasibility scan: {e}");
        EXIT_REFUSED
    })
}

// ---------------------------------------------------------------------------------------------------------------
// ceremony-selftest

#[derive(Debug, PartialEq, Eq)]
enum Clause {
    Pass,
    Fail(String),
    NotApplicable(&'static str),
}

/// What survives "seal": wrapped escrows, commitments and contexts. No secret.
struct Sealed {
    k: u8,
    sek_ctx: EscrowContext,
    canary_ctx: EscrowContext,
    sek_wrapped: Vec<u8>,
    canary_wrapped: Vec<u8>,
    sek_commit: [u8; 32],
    canary_commit: [u8; 32],
}

fn copy_share(s: &Share) -> Result<Share, String> {
    Share::decode(s.encode().as_slice()).map_err(|e| format!("share copy: {e:?}"))
}

fn corrupt_share(s: &Share) -> Result<Share, String> {
    let mut bytes = s.encode();
    if let Some(b) = bytes.get_mut(1) {
        *b ^= 0x01; // flip one y bit; x is kept so the share is attributed by its own x
    }
    Share::decode(bytes.as_slice()).map_err(|e| format!("share corrupt: {e:?}"))
}

/// Genesis then seal: returns the shares (the only path to ARR) and the sealed, secret-free state.
fn selftest_genesis(
    params: ShamirParams,
    rng: &SystemRandom,
) -> Result<(Vec<Share>, Sealed), String> {
    // SEAM-22 INV-KMS-31: secrets live in the locked, non-dumpable arena.
    let page = rustix::param::page_size();
    let arena = SecretArena::new(page, SECRET_LEN).map_err(|e| e.to_string())?;
    let mut arr = arena.alloc().map_err(|e| e.to_string())?;
    let mut sek = arena.alloc().map_err(|e| e.to_string())?;
    let mut canary = arena.alloc().map_err(|e| e.to_string())?;
    for slot in [&mut arr, &mut sek, &mut canary] {
        slot.fill(|b| rng.fill(b))
            .ok_or("arena slot unavailable")?
            .map_err(|_| "system random failed".to_owned())?;
    }
    let mut id = [0u8; 16];
    rng.fill(&mut id)
        .map_err(|_| "system random failed".to_owned())?;
    let authority_id = Id16(id);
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
    // A slot of any other length is an error, never a zero-filled key (fail closed).
    let as_key = |b: &[u8]| -> Option<Zeroizing<[u8; KEY_LEN]>> {
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        (b.len() == KEY_LEN).then(|| {
            k.copy_from_slice(b);
            k
        })
    };
    let key_of = |slot: &nv_stx_kms_core::secret_memory::SecretSlot| {
        slot.expose(as_key)
            .flatten()
            .ok_or("arena slot unavailable or not 32 bytes")
    };
    let arr_key = key_of(&arr)?;
    let sek_key = key_of(&sek)?;
    let canary_key = key_of(&canary)?;
    let shares = shamir::split(&arr_key, params, rng).map_err(|e| format!("split: {e:?}"))?;
    // SEAM-22 INV-KMS-41: ARR wraps only escrow material (SEK and the canary here).
    let sealed = Sealed {
        k: params.k(),
        sek_wrapped: kwp_ctx_v1_wrap(&arr_key, &sek_ctx, sek_key.as_slice())
            .map_err(|e| format!("wrap: {e:?}"))?,
        canary_wrapped: kwp_ctx_v1_wrap(&arr_key, &canary_ctx, canary_key.as_slice())
            .map_err(|e| format!("wrap: {e:?}"))?,
        sek_commit: commitment(sek_key.as_slice(), &sek_ctx),
        canary_commit: commitment(canary_key.as_slice(), &canary_ctx),
        sek_ctx,
        canary_ctx,
    };
    // "Seal": every secret is dropped here (the slots zeroize on drop, the copies are Zeroizing).
    drop((arr_key, sek_key, canary_key, arr, sek, canary));
    Ok((shares, sealed))
}

/// Officer-ceremony unseal: reconstruct ARR, checked by the canary escrow (the §3.14 recovery-test mechanism), then
/// unwrap the SEK escrow and verify its commitment. Returns the x values attributed as wrong.
fn unseal(sealed: &Sealed, shares: &[Share]) -> Result<Vec<u8>, ShamirError> {
    let check = |cand: &[u8; SECRET_LEN]| {
        kwp_ctx_v1_unwrap(cand, &sealed.canary_ctx, &sealed.canary_wrapped)
            .map(|c| verify_commitment(c.as_slice(), &sealed.canary_ctx, &sealed.canary_commit))
            .unwrap_or(false)
    };
    // SEAM-22 INV-KMS-31: the candidate ARR is reconstructed and checked inside a locked slot (no arena, no unseal)
    let arena =
        SecretArena::new(rustix::param::page_size(), SECRET_LEN).map_err(|_| ShamirError::Slot)?;
    let mut arr = arena.alloc().map_err(|_| ShamirError::Slot)?;
    let rejected = shamir::combine_verified(shares, sealed.k, &mut arr, check)?;
    let sek_ok = arr
        .expose(|b| {
            let arr: &[u8; SECRET_LEN] = b.try_into().ok()?;
            let sek = kwp_ctx_v1_unwrap(arr, &sealed.sek_ctx, &sealed.sek_wrapped).ok()?;
            Some(verify_commitment(
                sek.as_slice(),
                &sealed.sek_ctx,
                &sealed.sek_commit,
            ))
        })
        .flatten()
        .unwrap_or(false);
    if !sek_ok {
        return Err(ShamirError::CommitmentMismatch);
    }
    Ok(rejected)
}

fn ceremony(k: u8, n: u8) -> Result<Vec<(&'static str, Clause)>, String> {
    let params = if k == 1 && n == 1 {
        ShamirParams::development()
    } else {
        ShamirParams::production(k, n).map_err(|e| format!("parameters: {e:?}"))?
    };
    let rng = SystemRandom::new();
    let (shares, sealed) = selftest_genesis(params, &rng)?;
    let take = |idx: &[usize]| -> Result<Vec<Share>, String> {
        idx.iter()
            .map(|&i| {
                shares
                    .get(i)
                    .ok_or_else(|| format!("no share {i}"))
                    .and_then(copy_share)
            })
            .collect()
    };
    let ku = usize::from(k);
    let first_k: Vec<usize> = (0..ku).collect();
    let mut out = Vec::new();

    // k-1 cannot unseal.
    out.push((
        "k_minus_1_cannot_unseal",
        if k == 1 {
            Clause::NotApplicable("k = 1")
        } else {
            match unseal(&sealed, &take(&first_k[..ku - 1])?) {
                Err(ShamirError::Insufficient { .. }) => Clause::Pass,
                other => Clause::Fail(format!("{other:?}")),
            }
        },
    ));
    // k can.
    out.push((
        "k_unseal",
        match unseal(&sealed, &take(&first_k)?) {
            Ok(rejected) if rejected.is_empty() => Clause::Pass,
            other => Clause::Fail(format!("{other:?}")),
        },
    ));
    // A duplicate does not count toward k (k-1 distinct plus a duplicate), and is harmless with k distinct.
    out.push((
        "duplicate_not_counted",
        if k == 1 {
            Clause::NotApplicable("k = 1")
        } else {
            let mut idx: Vec<usize> = first_k[..ku - 1].to_vec();
            idx.push(0);
            match unseal(&sealed, &take(&idx)?) {
                Err(ShamirError::Insufficient { .. }) => Clause::Pass,
                other => Clause::Fail(format!("{other:?}")),
            }
        },
    ));
    out.push(("duplicate_with_k_distinct_unseals", {
        let mut idx = first_k.clone();
        idx.push(0);
        match unseal(&sealed, &take(&idx)?) {
            Ok(rejected) if rejected.is_empty() => Clause::Pass,
            other => Clause::Fail(format!("{other:?}")),
        }
    }));
    // A corrupted share among k+1 is attributed by its x, and the ceremony still unseals.
    out.push((
        "corrupted_share_attributed",
        if usize::from(n) <= ku {
            Clause::NotApplicable("n = k leaves no spare share")
        } else {
            let mut set = vec![corrupt_share(shares.first().ok_or("no share")?)?];
            set.extend(take(&(1..=ku).collect::<Vec<_>>())?);
            let bad_x = set.first().map(Share::x).unwrap_or(0);
            match unseal(&sealed, &set) {
                Ok(rejected) if rejected == vec![bad_x] => Clause::Pass,
                other => Clause::Fail(format!("{other:?}")),
            }
        },
    ));
    // The SEK escrow cannot be opened under the canary's context (context binding, CT-KMS-05 property).
    out.push(("wrong_context_refused", {
        let check = |_: &[u8; SECRET_LEN]| true;
        let arena =
            SecretArena::new(rustix::param::page_size(), SECRET_LEN).map_err(|e| e.to_string())?;
        let mut arr = arena.alloc().map_err(|e| e.to_string())?;
        match shamir::combine_verified(&take(&first_k)?, k, &mut arr, check) {
            Ok(_) => match arr.expose(|b| {
                <&[u8; SECRET_LEN]>::try_from(b)
                    .ok()
                    .map(|a| kwp_ctx_v1_unwrap(a, &sealed.canary_ctx, &sealed.sek_wrapped).is_ok())
            }) {
                Some(Some(false)) => Clause::Pass,
                Some(Some(true)) => {
                    Clause::Fail("SEK escrow opened under the canary context".to_owned())
                }
                _ => Clause::Fail("ARR slot unavailable".to_owned()),
            },
            Err(e) => Clause::Fail(format!("{e:?}")),
        }
    }));
    Ok(out)
}

fn cmd_ceremony(args: &[String]) -> u8 {
    let run = || -> Result<u8, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["k", "n"])?;
        if !pos.is_empty() {
            return Err("ceremony-selftest takes no positional arguments".to_owned());
        }
        let num = |name: &str| -> Result<u8, String> {
            one(&opts, name)?
                .ok_or_else(|| format!("--{name} is required"))?
                .parse()
                .map_err(|_| format!("--{name} is not a number in 1..=16"))
        };
        let (k, n) = (num("k")?, num("n")?);
        let clauses = ceremony(k, n)?;
        let mut ok = true;
        for (name, c) in &clauses {
            let text = match c {
                Clause::Pass => "pass".to_owned(),
                Clause::Fail(why) => {
                    ok = false;
                    format!("FAIL ({why})")
                }
                Clause::NotApplicable(why) => format!("n/a ({why})"),
            };
            println!("ceremony k={k} n={n} clause={name} result={text}");
        }
        println!(
            "ceremony arr_commitment=not-computed (its context bytes are not fixed in SEAM-22 yet; slice 1b) \
             custody={CUSTODY_DEV} development_boundary=true verdict={}",
            if ok { "PASS" } else { "FAIL" }
        );
        Ok(if ok { EXIT_OK } else { EXIT_FOUND_OR_FAILED })
    };
    run().unwrap_or_else(|e| {
        eprintln!("kms-feasibility ceremony-selftest: {e}");
        EXIT_REFUSED
    })
}

// ---------------------------------------------------------------------------------------------------------------
// genesis and unseal across processes (slice 2)
//
// Genesis generates ARR, SEK (generation 1), the canary and an AuSK ECDSA P-384 key, writes the shares to
// descriptors, the AuSK public key (the development trust anchor, SEAM-22 §3.18) to a file, and the signed unseal
// manifest (SEAM-22 §3.14) to `<state-dir>/unseal/manifest.v1`; then it exits, which is the seal: nothing secret is
// persisted. This slice persists no SEK-encrypted state (the state-store records are not encoded yet), so the AuSK
// private key is dropped after signing, and unseal verifies the manifest against the pinned public key. Unseal
// reconstructs ARR from shares read from descriptors, checks `arr_commitment`, unwraps SEK and the canary, verifies
// the AuSK signature and the release floor, and drops everything.

/// The artifact name this tool writes into `min_software` and accepts.
const TOOL_ARTIFACT: &str = "kms-feasibility";
/// This build's SEAM-19 `security_version`; a manifest whose floor is higher is refused (INV-KMS-29).
const TOOL_SECURITY_VERSION: u32 = 1;
/// Largest manifest this tool reads (a 16-officer, 64-escrow, 2-signature manifest is well under it).
const MANIFEST_MAX: u64 = 1 << 20;

/// What genesis reports (no secret).
#[derive(Debug)]
struct GenesisReport {
    authority_id: Id16,
    ausk_key_id: Id16,
    manifest: PathBuf,
}

/// What unseal reports (no secret).
#[derive(Debug, PartialEq, Eq)]
struct UnsealReport {
    authority_id: Id16,
    epoch: u32,
    recovery_generation: u64,
    threshold: u8,
    share_count: u8,
    rejected: Vec<u8>,
}

fn hex16(id: &Id16) -> String {
    id.0.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_id(rng: &SystemRandom) -> Result<Id16, String> {
    loop {
        let mut b = [0u8; 16];
        rng.fill(&mut b)
            .map_err(|_| "system random failed".to_owned())?;
        if b != [0u8; 16] {
            return Ok(Id16(b));
        }
    }
}

/// Opens descriptor `fd` for a share, under SEAM-22 §3.14 ("only to a descriptor or a 0600 file, never to the
/// terminal"): descriptors 0-2, character devices (terminals) and group- or other-accessible regular files are refused.
fn share_sink(fd: &str) -> Result<File, String> {
    let n: u32 = fd
        .parse()
        .map_err(|_| format!("descriptor `{fd}` is not a number"))?;
    if n <= 2 {
        return Err(format!(
            "descriptor {n} is refused: a share never goes to stdin, stdout or stderr"
        ));
    }
    let path = format!("/dev/fd/{n}");
    let meta = fs::metadata(&path).map_err(|e| format!("descriptor {n}: {e}"))?;
    // SEAM-22 INV-KMS-13: a share is never written where a terminal or another user could read it.
    if meta.file_type().is_char_device() {
        return Err(format!(
            "descriptor {n} is a character device (a terminal?); refused"
        ));
    }
    if meta.is_file() && meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "descriptor {n} is a file readable by group or others; it must be 0600"
        ));
    }
    OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| format!("descriptor {n}: {e}"))
}

/// Publishes `bytes` at `path` atomically and durably, never replacing an existing file: write a temporary file
/// (`O_EXCL`, mode `mode`), fsync it, hard-link it to the final name (fails if that exists), remove the temporary
/// name and fsync the directory.
fn publish_no_clobber(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let dir = path.parent().ok_or("path has no directory")?;
    let tmp = path.with_extension("tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    let linked = written.and_then(|()| fs::hard_link(&tmp, path));
    let removed = fs::remove_file(&tmp);
    linked.map_err(|e| format!("{}: {e}", path.display()))?;
    removed.map_err(|e| format!("{}: {e}", tmp.display()))?;
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: {e}", dir.display()))
}

fn manifest_path(state_dir: &Path) -> PathBuf {
    state_dir.join("unseal").join("manifest.v1")
}

/// The state store's directory (`nv-stx-kms serve` reads the same path).
fn store_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("state")
}

/// The artifact the state store's release floor names: the store is `nv-stx-kms`'s, which this tool writes at genesis
/// and revocation as its development stand-in.
const STORE_ARTIFACT: &str = "nv-stx-kms";
/// How long the genesis admission-feed record stays fresh: the colocated development KMS has no verifier feed, so
/// genesis stands in for one fixed horizon (one year), after which serve refuses every grant (row 2a).
const DEV_FEED_HORIZON_MS: u64 = 365 * 86_400_000;

/// The store options of `authority`'s store at this tool's release.
fn store_options(authority: Id16, security_version: u32) -> Result<StoreOpenOptions, String> {
    Ok(StoreOpenOptions::new(
        KeyAuthorityId::from_bytes(authority.0).map_err(id_err("authority"))?,
        ReleaseFloor {
            artifact_name: STORE_ARTIFACT.to_owned(),
            security_version,
        },
    ))
}

/// The pinned AuSK: the manifest's ECDSA P-384 signer key ID with the operator's public key.
fn pinned_ausk<'a>(m: &UnsealManifest, ausk_public: &'a [u8]) -> Result<PinnedKey<'a>, String> {
    let signer = m
        .signatures
        .iter()
        .find(|s| s.sig_alg == SigAlg::EcdsaP384Sha384)
        .map(|s| s.signer_key_id)
        .ok_or("manifest has no ecdsa-p384-sha384 signature")?;
    Ok(PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: ausk_public,
    })
}

/// Entry `index` of the development authority (term 1, the genesis member), at the wall clock.
fn dev_entry(applied: &AuthorityStamp, index: u64, node: NodeId) -> Result<EntryContext, String> {
    Ok(EntryContext {
        stamp: AuthorityStamp::new(applied.term(), index, applied.member_id()),
        audit: AuditIndex(index),
        now: qualified_now(node)?,
    })
}

/// Creates the state store under `<state-dir>/state` (0700) with `Store::genesis`, the only creator, and writes the
/// development facts `nv-stx-kms serve` decides over: the authority and its sealed AuSK, one `Active` key domain
/// (`hybrid-kms@1`, colocated development custody), its policy (role `Storage` with every operation,
/// `prewrapped-pool` only, at most 900 s, generation 1, export permitted), the development recipient's assignment as
/// storage, a fresh admission feed with no floor, and one KEK lineage of purpose `object-record` with version 1
/// `Active`. `ids` are in `KEY_STATE_IDS` order (the same IDs the key state carries). The domain is `local-software`
/// (S4.14 CP-022): its roots are created under `arr` (the genesis ARR, alive only here) and version 1 holds a KEK
/// wrapped under the NRK. (S4.15 MV-a) The namespace's `metadata-value` domain follows: its policy
/// (`leased-working-key`, storage SEAL|OPEN), a KEK lineage and a working-key lineage under it, each at version 1.
#[allow(clippy::too_many_arguments)]
fn genesis_store(
    state_dir: &Path,
    ids: &[Id16; KEY_STATE_IDS.len()],
    arr: &[u8; KEY_LEN],
    params: ShamirParams,
    security_version: u32,
    sek: SekKeys,
    signer: AuskSigner,
    ausk_spki: Vec<u8>,
) -> Result<(), String> {
    let store_err = |what: &'static str| {
        move |e: StoreError| format!("{what}: {} ({e})", e.code().unwrap_or("no SEAM-22 code"))
    };
    let dir = store_dir(state_dir);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let [
        authority,
        member,
        node,
        instance,
        _admission,
        tenant,
        namespace,
        sd,
        key,
    ] = *ids;
    let authority_id = KeyAuthorityId::from_bytes(authority.0).map_err(id_err("authority"))?;
    let member = KmsMemberId::from_bytes(member.0).map_err(id_err("member"))?;
    let node = NodeId::from_bytes(node.0).map_err(id_err("node"))?;
    let instance = InstanceId::from_bytes(instance.0).map_err(id_err("instance"))?;
    let scope = NamespaceScope {
        tenant: TenantId::from_bytes(tenant.0).map_err(id_err("tenant"))?,
        namespace: NamespaceId::from_bytes(namespace.0).map_err(id_err("namespace"))?,
    };
    let sd = SecurityDomainId::from_bytes(sd.0).map_err(id_err("security domain"))?;
    let key_id = KeyId::from_bytes(key.0).map_err(id_err("key"))?;
    let domain = KeyDomain::new(scope, Some(sd), KeyPurpose::ObjectRecord)
        .map_err(|e| format!("key domain: {e:?}"))?;
    let rng = SystemRandom::new();
    let fresh = |what: &'static str| -> Result<[u8; 16], String> {
        random_id(&rng)
            .map(|i| i.0)
            .map_err(|e| format!("{what}: {e}"))
    };
    let provider = CustodyProviderId::from_bytes(fresh("provider")?).map_err(id_err("provider"))?;
    let v1 = KeyVersion::new(1).map_err(|e| format!("key version: {e:?}"))?;
    let reference = |what: &'static str| -> Result<KeyRef, String> {
        let k = KeyId::from_bytes(fresh(what)?).map_err(id_err(what))?;
        Ok(KeyRef::new(authority_id, domain, k, v1))
    };
    let signer = Arc::new(signer);
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer.key_id(),
        public_key: signer.public_key(),
    }];
    let opts = store_options(authority, security_version)?;
    let store = Store::genesis(&dir, &opts, &pinned, Arc::new(sek), signer.clone())
        .map_err(store_err("store genesis"))?;
    let genesis = AuthorityStamp::new(1, 0, member);
    let e = |index: u64| dev_entry(&genesis, index, node);
    let hybrid = profile_ref("hybrid-kms")?;
    let custody = profile_ref(CUSTODY_DEV)?;
    let one = nv_stx_types::generation::RecoveryGeneration::new(1).ok_or("recovery generation")?;
    let mut trust = [0u8; 8];
    rng.fill(&mut trust)
        .map_err(|_| "system random failed".to_owned())?;
    let trust_domain: String = std::iter::once("dev-".to_owned())
        .chain(trust.iter().map(|b| format!("{b:02x}")))
        .collect();
    store
        .init_authority(
            &e(1)?,
            &AuthorityRecord {
                authority_id,
                epoch: 1,
                trust_domain: TrustDomain::new(&trust_domain)
                    .map_err(|e| format!("trust domain: {e:?}"))?,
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
                genesis_approval: KmsApprovalId::from_bytes(fresh("approval")?)
                    .map_err(id_err("approval"))?,
            },
        )
        .map_err(store_err("authority"))?;
    // SEAM-22 INV-KMS-03: the AuSK private key is stored only sealed under the SEK
    store.put_ausk(&e(2)?, &signer).map_err(store_err("AuSK"))?;
    let e3 = e(3)?;
    // S4.14 CP-022: the colocated development profile's custody is `local-software`, so the domain is created with its
    // roots (NSK escrowed under the genesis ARR, NRK sealed under the NSK) in the same entry
    store
        .ensure_key_domain(
            &e3,
            &NamespaceKeyDomainRecord {
                scope,
                hierarchy_id: KeyHierarchyId::from_bytes(fresh("hierarchy")?)
                    .map_err(id_err("hierarchy"))?,
                state: DomainState::Active,
                custody,
                required_transport: hybrid.clone(),
                revocation_class: RevocationClass::Standard,
                recovery_generation: one,
                // the NRK's material is created with the domain (family 0x15); the NRSK is a reference only (owed)
                nrk: reference("nrk")?,
                nrsk: reference("nrsk")?,
                security_domains: [sd].into_iter().collect(),
                provider,
                restore: None,
                created: e3.audit,
                state_stamp: e3.stamp,
            },
            DomainCustody::LocalSoftware { arr: Some(arr) },
        )
        .map_err(store_err("key domain"))?;
    let e4 = e(4)?;
    let policy = KeyPolicyRecord {
        domain,
        policy_generation: KeyPolicyGeneration::new(1).ok_or("policy generation")?,
        allowed_roles: vec![(KmsClientRole::Storage, KeyOps::ALL)],
        // decision only: a grant of this slice carries no material, which only the pool mode allows
        modes: vec![ReleaseMode::PrewrappedPool],
        export_permitted: true,
        all_secrets_in_hsm: false,
        max_ttl_ms: DEV_MAX_TTL_MS,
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
        not_before: e4.now.lower(),
        not_after: e4
            .now
            .upper()
            .checked_add_ms(DEV_FEED_HORIZON_MS)
            .ok_or("policy horizon")?,
        signatures: Vec::new(),
    };
    store
        .put_policy(&e4, &policy)
        .map_err(store_err("policy"))?;
    store
        .put_assignment(
            &e(5)?,
            &scope,
            &node,
            &instance,
            &AssignmentRecord {
                admitted_role: ServiceRole::Storage,
                lb_purposes: BTreeSet::new(),
            },
        )
        .map_err(store_err("assignment"))?;
    let e6 = e(6)?;
    store
        .ingest_admission_feed(
            &e6,
            &AdmissionFeedRecord {
                feed_generation: 1,
                valid_until: e6
                    .now
                    .upper()
                    .checked_add_ms(DEV_FEED_HORIZON_MS)
                    .ok_or("feed horizon")?,
            },
            &[],
        )
        .map_err(store_err("admission feed"))?;
    store
        .create_lineage(
            &e(7)?,
            &LineageCreate {
                key_id,
                domain,
                class: KeyClass::Kek,
                parent: None,
                provider,
                rotation: None,
            },
        )
        .map_err(store_err("lineage"))?;
    // S4.14 CP-022: version 1 is a fresh KEK wrapped under the NRK (`Software` material), so serve's RotateKey carries
    // the lineage on with CP-022; serve's leases still release no key byte
    store
        .add_genesis_kek_version(&e(8)?, &scope, &key_id, arr, true)
        .map_err(store_err("key version"))?;
    // S4.15 MV-a: the namespace's `metadata-value` domain (namespace-wide), its policy (role `Storage` with SEAL|OPEN,
    // `leased-working-key` only, export permitted, the same 900 s), a KEK lineage with version 1 under the NRK and a
    // working-key lineage under that KEK with version 1, a fresh 32-byte working key (entries 9-13)
    let mv = KeyDomain::new(scope, None, KeyPurpose::MetadataValue)
        .map_err(|e| format!("metadata-value domain: {e:?}"))?;
    let e9 = e(9)?;
    store
        .put_policy(
            &e9,
            &KeyPolicyRecord {
                domain: mv,
                allowed_roles: vec![(KmsClientRole::Storage, KeyOps::SEAL.union(KeyOps::OPEN))],
                modes: vec![ReleaseMode::LeasedWorkingKey],
                ..policy
            },
        )
        .map_err(store_err("metadata-value policy"))?;
    let mv_kek = KeyId::from_bytes(fresh("metadata-value kek")?).map_err(id_err("kek"))?;
    let mv_wk = KeyId::from_bytes(fresh("metadata-value working key")?).map_err(id_err("wk"))?;
    let lineage = |key_id, class, parent| LineageCreate {
        key_id,
        domain: mv,
        class,
        parent,
        provider,
        rotation: None,
    };
    store
        .create_lineage(&e(10)?, &lineage(mv_kek, KeyClass::Kek, None))
        .map_err(store_err("metadata-value kek lineage"))?;
    store
        .add_genesis_kek_version(&e(11)?, &scope, &mv_kek, arr, true)
        .map_err(store_err("metadata-value kek version"))?;
    store
        .create_lineage(&e(12)?, &lineage(mv_wk, KeyClass::WorkingKey, Some(mv_kek)))
        .map_err(store_err("metadata-value working-key lineage"))?;
    store
        .add_genesis_working_key_version(&e(13)?, &scope, &mv_wk, arr, true)
        .map_err(store_err("metadata-value working-key version"))?;
    Ok(())
}

/// Opens the state store under `state_dir` after unseal (`nv_stx_kms_core::seal::unseal::open_store`), for this
/// tool's writes. The manifest's release floor has been checked by the caller.
fn open_dev_store(
    state_dir: &Path,
    m: &UnsealManifest,
    ausk_public: &[u8],
    shares: &[Share],
) -> Result<UnsealedStore, String> {
    let pinned = [pinned_ausk(m, ausk_public)?];
    let opts = store_options(m.authority_id, TOOL_SECURITY_VERSION)?;
    open_store(&store_dir(state_dir), &opts, &pinned, m, shares).map_err(|e| e.to_string())
}

/// Genesis proper (argv-free, so the tests drive it with plain files).
fn genesis_core(
    state_dir: &Path,
    params: ShamirParams,
    mut sinks: Vec<File>,
    ausk_public_out: &Path,
    security_version: u32,
) -> Result<GenesisReport, String> {
    if sinks.len() != usize::from(params.n()) {
        return Err(format!(
            "{} share descriptors for n = {}",
            sinks.len(),
            params.n()
        ));
    }
    let manifest_file = manifest_path(state_dir);
    if fs::symlink_metadata(&manifest_file).is_ok() {
        return Err(format!(
            "{} exists; genesis never replaces a manifest",
            manifest_file.display()
        ));
    }
    // The key state is written after the manifest commits and the shares are out, so a leftover key-state directory
    // must refuse here, before anything is written: otherwise genesis would fail with its shares already handed out.
    let key_dir = key_state_path(state_dir)
        .parent()
        .ok_or("key state path has no directory")?
        .to_path_buf();
    if fs::symlink_metadata(&key_dir).is_ok() {
        return Err(format!(
            "{} exists (key state of an earlier authority?); genesis writes nothing",
            key_dir.display()
        ));
    }
    // SEAM-22 INV-KMS-06: a leftover state store (with its revocations) is never re-initialised or taken over
    let store = store_dir(state_dir);
    if fs::symlink_metadata(&store).is_ok() {
        return Err(format!(
            "{} exists (state store of an earlier authority?); genesis writes nothing",
            store.display()
        ));
    }
    let unseal_dir = state_dir.join("unseal");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&unseal_dir)
        .map_err(|e| format!("{}: {e}", unseal_dir.display()))?;
    let rng = SystemRandom::new();
    // SEAM-22 INV-KMS-31: ARR, SEK and the canary live in the locked, non-dumpable arena; the SEK in its own arena
    // slot for its whole life here (SekKeys), lent only to the escrow wrap, its commitment and the store.
    let sek_generation = NonZeroU32::MIN;
    let sek = SekKeys::generate(sek_generation, &rng).map_err(|e| e.to_string())?;
    let arena =
        SecretArena::new(rustix::param::page_size(), SECRET_LEN).map_err(|e| e.to_string())?;
    let mut slots = Vec::with_capacity(2);
    for _ in 0..2 {
        let mut s = arena.alloc().map_err(|e| e.to_string())?;
        s.fill(|b| rng.fill(b))
            .ok_or("arena slot unavailable")?
            .map_err(|_| "system random failed".to_owned())?;
        slots.push(s);
    }
    let key_of = |i: usize| -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
        let slot = slots.get(i).ok_or("arena slot unavailable")?;
        slot.expose(|b| {
            let mut k = Zeroizing::new([0u8; KEY_LEN]);
            (b.len() == KEY_LEN).then(|| {
                k.copy_from_slice(b);
                k
            })
        })
        .flatten()
        .ok_or_else(|| "arena slot unavailable or not 32 bytes".to_owned())
    };
    let (arr, canary) = (key_of(0)?, key_of(1)?);
    let authority_id = random_id(&rng)?;
    let (epoch, recovery_generation) = (1u32, 1u64);
    let ctx = |secret| EscrowContext {
        authority_id,
        authority_epoch: epoch,
        secret,
        recovery_generation,
    };
    let sek_ctx = ctx(EscrowSecret::Sek {
        generation: sek_generation,
    });
    let canary_ctx = ctx(EscrowSecret::Canary);
    let wrap = |c: &EscrowContext, k: &[u8]| -> Result<[u8; WRAPPED_LEN], String> {
        kwp_ctx_v1_wrap(&arr, c, k)
            .map_err(|e| format!("wrap: {e:?}"))?
            .try_into()
            .map_err(|_| "wrapped length is not 40".to_owned())
    };
    let (sek_wrapped, sek_commitment) = with_current_sek(&sek, |_, k| {
        wrap(&sek_ctx, k).map(|w| (w, commitment(k, &sek_ctx)))
    })
    .ok_or("SEK arena slot unavailable")??;
    let shares = shamir::split(&arr, params, &rng).map_err(|e| format!("split: {e:?}"))?;
    let mut officers = Vec::with_capacity(shares.len());
    for s in &shares {
        officers.push(OfficerEntry {
            officer_id: random_id(&rng)?,
            principal_id: random_id(&rng)?,
            share_x: s.x(),
        });
    }
    let arr_ctx = ArrCommitContext {
        authority_id,
        authority_epoch: epoch,
        recovery_generation,
    };
    let mut manifest = UnsealManifest {
        authority_id,
        epoch,
        recovery_generation,
        threshold: params.k(),
        share_count: params.n(),
        officers,
        arr_commitment: commitment(arr.as_slice(), &arr_ctx),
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
            wrapped: wrap(&canary_ctx, canary.as_slice())?,
            commitment: commitment(canary.as_slice(), &canary_ctx),
        },
        min_software: ReleaseFloor {
            artifact_name: TOOL_ARTIFACT.to_owned(),
            security_version,
        },
        store_format: 1,
        signatures: Vec::new(),
    };
    // SEAM-15 OD-KEY-23: the AuSK key state lives in aws-lc's heap while it signs the manifest; its PKCS#8 is held in a
    // zeroizing document, then in a locked arena slot for the store's signer, and both are dropped at the end of genesis.
    let ausk_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
        .map_err(|_| "AuSK generation failed")?;
    let ausk = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, ausk_pkcs8.as_ref())
        .map_err(|_| "AuSK generation failed")?;
    let ausk_key_id = random_id(&rng)?;
    manifest
        .sign_ecdsa_p384(&ausk, ausk_key_id, &rng)
        .map_err(|e| e.to_string())?;
    let bytes = manifest.to_cbe_bytes().map_err(|e| e.to_string())?;
    // SEAM-22 INV-KMS-03: the AuSK private key is persisted only sealed under the SEK (§3.5 "Private part sealed
    // under SEK"), with kms-kwp-ctx-v1 and the AuSK's SealContext; never in plaintext and never on a descriptor.
    let sealed_ausk = {
        let pkcs8 = ausk
            .to_pkcs8v1()
            .map_err(|_| "AuSK encoding failed".to_owned())?;
        let ctx = ausk_seal_context(authority_id, ausk_key_id, recovery_generation);
        // SEAM-22 INV-KMS-31: the SEK is lent from its arena slot to the wrap only, never copied out
        let wrapped = with_current_sek(&sek, |_, k| {
            kwp_ctx_v1_wrap(k, &ctx, pkcs8.as_ref()).map_err(|e| format!("AuSK seal: {e:?}"))
        })
        .ok_or("SEK arena slot unavailable")??;
        encode_sealed_ausk(ausk_key_id, sek_generation, &wrapped)
    };
    let mut ids = [Id16::default(); KEY_STATE_IDS.len()];
    for (i, id) in ids.iter_mut().enumerate() {
        *id = if i == 0 {
            authority_id
        } else {
            random_id(&rng)?
        };
    }
    // The state store `nv-stx-kms serve` reads, while the SEK and the AuSK are in memory (the only point that can
    // sign it): written before anything leaves the process, so a failed store write hands out no share. A genesis
    // cut short here leaves a store without a manifest, which serve refuses, and which a rerun refuses to reuse.
    let ausk_arena =
        SecretArena::new(rustix::param::page_size(), AUSK_SLOT_LEN).map_err(|e| e.to_string())?;
    let signer = AuskSigner::from_pkcs8(&ausk_arena, ausk_key_id, ausk_pkcs8.as_ref())
        .map_err(|e| e.to_string())?;
    let ausk_spki = ausk
        .public_key()
        .as_der()
        .map_err(|_| "AuSK public key encoding failed")?
        .as_ref()
        .to_vec();
    genesis_store(
        state_dir,
        &ids,
        &arr,
        params,
        security_version,
        sek,
        signer,
        ausk_spki,
    )?;
    // Shares and the trust anchor next; the manifest is the commit point, written last.
    publish_no_clobber(ausk_public_out, ausk.public_key().as_ref(), 0o644)?;
    for (s, sink) in shares.iter().zip(sinks.iter_mut()) {
        sink.write_all(s.encode().as_slice())
            .and_then(|()| sink.flush())
            .map_err(|e| format!("share sink: {e}"))?;
    }
    publish_no_clobber(&manifest_file, &bytes, 0o600)?;
    // "Seal": every secret (slots, copies, shares, AuSK) is dropped here (the SEK went with the store genesis_store
    // opened, its slot zeroized); the process then exits. The AuSK survives only as `sealed_ausk` and in the store,
    // each of which opens under the SEK, which opens only under ARR from k shares.
    drop((arr, canary, slots, shares, ausk, ausk_pkcs8));
    // The `lease` key state (no secret), after the commit point: a genesis cut short here leaves a manifest without
    // key state, which `lease` refuses, and never a key state a rerun would collide with.
    write_key_state(
        state_dir,
        &KeyState {
            ids,
            revocation_seq: 0,
            versions: vec![KeyVersionState::Active],
        },
        true,
    )?;
    // The sealed AuSK last, beside the key state (0600 in the 0700 `feasibility/`): a genesis cut short before it
    // leaves an instance that `lease` serves and `export` refuses ("no sealed AuSK"), never a plaintext key.
    publish_no_clobber(&ausk_sealed_path(state_dir), &sealed_ausk, 0o600)?;
    Ok(GenesisReport {
        authority_id,
        ausk_key_id,
        manifest: manifest_file,
    })
}

/// Reads and decodes the manifest under `state_dir` (bounded); the signature is the caller's to check.
fn read_manifest(state_dir: &Path) -> Result<UnsealManifest, String> {
    let path = manifest_path(state_dir);
    let mut raw = Vec::new();
    File::open(&path)
        .and_then(|f| f.take(MANIFEST_MAX + 1).read_to_end(&mut raw))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if raw.len() as u64 > MANIFEST_MAX {
        return Err("manifest larger than this tool reads".to_owned());
    }
    // SEAM-22 INV-KMS-29: an unknown struct code, schema version or malformed manifest is refused.
    UnsealManifest::from_cbe_bytes(&raw).map_err(|e| format!("manifest refused: {e}"))
}

/// Runs `f` on the 32-byte key held in an arena slot, without copying it out.
fn with_key<R>(
    slot: &SecretSlot,
    f: impl FnOnce(&[u8; KEY_LEN]) -> Result<R, String>,
) -> Result<R, String> {
    slot.expose(|b| match <&[u8; KEY_LEN]>::try_from(b) {
        Ok(k) => f(k),
        Err(_) => Err("arena slot is not 32 bytes".to_owned()),
    })
    .unwrap_or_else(|| Err("arena slot unavailable".to_owned()))
}

/// Opens one escrow record under ARR and verifies its commitment; with `sink`, the secret moves into that slot.
fn open_escrow(
    arr: &SecretSlot,
    m: &UnsealManifest,
    rec: &EscrowRecord,
    sink: Option<&mut SecretSlot>,
) -> Result<(), String> {
    let refused = || "escrow does not open under the reconstructed ARR".to_owned();
    let ctx = rec
        .escrow_context(m.authority_id, m.epoch)
        .map_err(|e| e.to_string())?;
    let secret = with_key(arr, |a| {
        kwp_ctx_v1_unwrap(a, &ctx, &rec.wrapped).map_err(|_| refused())
    })?;
    if !verify_commitment(secret.as_slice(), &ctx, &rec.commitment) {
        return Err(refused());
    }
    if let Some(slot) = sink {
        if secret.len() != SECRET_LEN {
            return Err("escrowed secret is not 32 bytes".to_owned());
        }
        slot.fill(|b| b.copy_from_slice(secret.as_slice()))
            .ok_or("arena slot unavailable")?;
    }
    Ok(())
}

/// An unsealed instance: ARR and the newest SEK in locked arena slots (SEAM-22 INV-KMS-31), held only after every
/// escrow opened under the reconstructed ARR, the manifest's AuSK signature verified against the pinned key and its
/// release floor admitted this tool. Dropping it zeroizes both ("seal").
struct Unsealed {
    /// The manifest bytes as read (the bundle's escrow block is exactly these).
    raw: Vec<u8>,
    m: UnsealManifest,
    arena: SecretArena,
    arr: SecretSlot,
    sek: SecretSlot,
    sek_generation: NonZeroU32,
    rejected: Vec<u8>,
}

/// The unseal path shared by `unseal` and `export`: k shares → ARR in the arena → escrows open → SEK in the arena.
fn unseal_to_arena(
    state_dir: &Path,
    ausk_public: &[u8],
    shares: &[Share],
) -> Result<Unsealed, String> {
    let raw = read_manifest_bytes(&manifest_path(state_dir))?;
    // SEAM-22 INV-KMS-29: an unknown struct code, schema version or malformed manifest is refused.
    let m = UnsealManifest::from_cbe_bytes(&raw).map_err(|e| format!("manifest refused: {e}"))?;
    let arr_ctx = ArrCommitContext {
        authority_id: m.authority_id,
        authority_epoch: m.epoch,
        recovery_generation: m.recovery_generation,
    };
    let check = |cand: &[u8; SECRET_LEN]| verify_commitment(cand, &arr_ctx, &m.arr_commitment);
    // SEAM-22 INV-KMS-31: ARR's slot is locked before any ARR byte exists; `shamir::combine_verified` reconstructs and
    // checks each candidate inside it, as `unseal_sek` does on the serve path (no ARR value outside the slot).
    let arena =
        SecretArena::new(rustix::param::page_size(), SECRET_LEN).map_err(|e| e.to_string())?;
    let mut arr = arena.alloc().map_err(|e| e.to_string())?;
    let rejected = shamir::combine_verified(shares, m.threshold, &mut arr, check)
        .map_err(|e| format!("shares refused: {e:?}"))?;
    // SEAM-22 INV-KMS-31: the SEK lives in a locked arena of its own, as `SekKeys` holds it on the serve path; when that
    // arena cannot be created or locked, unseal refuses (the slot keeps the mapping alive)
    let mut sek = SecretArena::new(KEY_LEN, KEY_LEN)
        .and_then(|a| a.alloc())
        .map_err(|e| e.to_string())?;
    let (newest, older) = m
        .sek_escrows
        .split_last()
        .ok_or("manifest has no SEK escrow")?;
    for rec in older {
        open_escrow(&arr, &m, rec, None)?;
    }
    open_escrow(&arr, &m, newest, Some(&mut sek))?;
    let sek_generation = newest
        .secret_generation
        .ok_or("SEK escrow without a generation")?;
    open_escrow(&arr, &m, &m.canary_escrow, None)?;
    // The AuSK signature is checked after unseal (SEAM-22 §3.14), against the pinned trust anchor (§3.18).
    let signer = m
        .signatures
        .iter()
        .find(|s| s.sig_alg == SigAlg::EcdsaP384Sha384)
        .map(|s| s.signer_key_id)
        .ok_or("manifest has no ecdsa-p384-sha384 signature")?;
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: ausk_public,
    }];
    m.verify_signatures(&pinned)
        .map_err(|e| format!("manifest signature refused: {e}"))?;
    // SEAM-22 INV-KMS-29: refuse a binary below the manifest's release floor.
    if m.min_software.artifact_name != TOOL_ARTIFACT
        || m.min_software.security_version > TOOL_SECURITY_VERSION
    {
        return Err(format!(
            "release floor {}@{} is above this tool ({TOOL_ARTIFACT}@{TOOL_SECURITY_VERSION})",
            m.min_software.artifact_name, m.min_software.security_version
        ));
    }
    Ok(Unsealed {
        raw,
        m,
        arena,
        arr,
        sek,
        sek_generation,
        rejected,
    })
}

/// Unseal proper (argv-free): the shared unseal path, reported, then sealed again (the slots drop).
fn unseal_core(
    state_dir: &Path,
    ausk_public: &[u8],
    shares: &[Share],
) -> Result<UnsealReport, String> {
    let u = unseal_to_arena(state_dir, ausk_public, shares)?;
    Ok(UnsealReport {
        authority_id: u.m.authority_id,
        epoch: u.m.epoch,
        recovery_generation: u.m.recovery_generation,
        threshold: u.m.threshold,
        share_count: u.m.share_count,
        rejected: u.rejected.clone(),
    })
}

/// The names `wipe` may remove from `<state-dir>/unseal`: the manifest, and the temporary name an interrupted
/// `publish_no_clobber` can leave. Any other entry means the directory is not one this tool wrote.
const WIPE_NAMES: [&str; 2] = ["manifest.v1", "manifest.tmp"];

/// Wipe proper (argv-free): removes this tool's state under `<state-dir>/unseal` and nothing else. It refuses, and
/// removes nothing, unless `unseal` is a real directory (not a symbolic link) holding a regular `manifest.v1` and no
/// entry outside `WIPE_NAMES`. The state directory itself is kept: it is the SEAM-19 path the operator creates
/// (method §4 step 6). Returns the number of files removed.
///
/// A wipe is irreversible: the manifest exists nowhere else unless a copy was taken, and the AuSK that could sign a
/// new one opens only under the SEK, which the wiped manifest's escrow holds. Wipe
/// therefore requires `verified_copy`, a copy held outside the state directory, and removes nothing unless that copy
/// passes `restore`'s checks (`read_verified_manifest` under `ausk_public`), its SHA-256 equals the live manifest's,
/// and it is not the live manifest's own inode (a hard link or the file itself is no copy).
fn wipe_core(state_dir: &Path, verified_copy: &Path, ausk_public: &[u8]) -> Result<usize, String> {
    let unseal_dir = state_dir.join("unseal");
    let meta =
        fs::symlink_metadata(&unseal_dir).map_err(|e| format!("{}: {e}", unseal_dir.display()))?;
    if !meta.file_type().is_dir() {
        return Err(format!("{} is not a directory", unseal_dir.display()));
    }
    let mut found = Vec::new();
    for entry in fs::read_dir(&unseal_dir).map_err(|e| format!("{}: {e}", unseal_dir.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", unseal_dir.display()))?;
        let name = entry.file_name();
        let name = name.to_str().unwrap_or_default();
        let is_file = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
        if !WIPE_NAMES.contains(&name) || !is_file {
            return Err(format!(
                "{} holds {:?}, which this tool did not write; nothing removed",
                unseal_dir.display(),
                entry.file_name()
            ));
        }
        found.push(entry.path());
    }
    let live = manifest_path(state_dir);
    if !found.iter().any(|p| p == &live) {
        return Err(format!(
            "{} has no manifest.v1; not a kms-feasibility state directory, nothing removed",
            unseal_dir.display()
        ));
    }
    // The irreversibility gate: a verified, byte-identical copy that is not the live file itself.
    let refuse = |why: String| format!("--verified-copy refused: {why}; nothing removed");
    let (copy_raw, _) = read_verified_manifest(verified_copy, ausk_public).map_err(refuse)?;
    let live_raw = read_manifest_bytes(&live).map_err(refuse)?;
    let sha = |b: &[u8]| aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    if sha(&copy_raw).as_ref() != sha(&live_raw).as_ref() {
        return Err(refuse(
            "its SHA-256 differs from the live manifest".to_owned(),
        ));
    }
    let (cm, lm) = (
        fs::metadata(verified_copy).map_err(|e| refuse(e.to_string()))?,
        fs::metadata(&live).map_err(|e| refuse(e.to_string()))?,
    );
    if (cm.dev(), cm.ino()) == (lm.dev(), lm.ino()) {
        return Err(refuse("it is the live manifest itself".to_owned()));
    }
    // The temporary name goes first and the manifest last, so an interrupted wipe can be re-run.
    found.sort_by_key(|p| p == &live);
    for p in &found {
        fs::remove_file(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    fs::remove_dir(&unseal_dir).map_err(|e| format!("{}: {e}", unseal_dir.display()))?;
    File::open(state_dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: {e}", state_dir.display()))?;
    Ok(found.len())
}

/// Restore proper (argv-free): reinstates an `UnsealManifest` copy taken off the card (method §4 step 7, the escrow
/// part of the bundle). The copy is checked before anything is written: it must decode, carry a valid AuSK
/// signature under the pinned public key and name a release floor this tool meets. It is then published with
/// `publish_no_clobber`, so an existing manifest is never replaced. No share is read: the manifest is non-secret
/// (SEAM-22 §3.14) and `unseal` checks the shares against it afterwards.
///
/// The bytes are restored unchanged, so the epoch does not move. INV-KMS-32's raise needs the AuSK and the lease and
/// revocation state, which arrive with the `KmsBackupBundle` and `lease` slices; this tool holds no lease state yet,
/// so nothing issued before the wipe can be dominated or revived.
fn restore_core(
    state_dir: &Path,
    from: &Path,
    ausk_public: &[u8],
) -> Result<UnsealManifest, String> {
    let manifest_file = manifest_path(state_dir);
    if fs::symlink_metadata(&manifest_file).is_ok() {
        return Err(format!(
            "{} exists; restore never replaces a manifest (wipe first)",
            manifest_file.display()
        ));
    }
    let (raw, m) = read_verified_manifest(from, ausk_public)?;
    let unseal_dir = state_dir.join("unseal");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&unseal_dir)
        .map_err(|e| format!("{}: {e}", unseal_dir.display()))?;
    publish_no_clobber(&manifest_file, &raw, 0o600)?;
    Ok(m)
}

/// Reads at most `MANIFEST_MAX` bytes of a manifest file.
fn read_manifest_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MANIFEST_MAX + 1).read_to_end(&mut raw))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if raw.len() as u64 > MANIFEST_MAX {
        return Err("manifest larger than this tool reads".to_owned());
    }
    Ok(raw)
}

/// Reads a manifest copy and checks it as `restore` would: it decodes, carries a valid AuSK signature under the
/// pinned public key and names a release floor this tool meets. Returns the bytes and the decoded manifest.
fn read_verified_manifest(
    path: &Path,
    ausk_public: &[u8],
) -> Result<(Vec<u8>, UnsealManifest), String> {
    let raw = read_manifest_bytes(path)?;
    // SEAM-22 INV-KMS-29: an unknown struct code, schema version or malformed manifest is refused.
    let m = UnsealManifest::from_cbe_bytes(&raw).map_err(|e| format!("manifest refused: {e}"))?;
    let signer = m
        .signatures
        .iter()
        .find(|s| s.sig_alg == SigAlg::EcdsaP384Sha384)
        .map(|s| s.signer_key_id)
        .ok_or("manifest has no ecdsa-p384-sha384 signature")?;
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: ausk_public,
    }];
    m.verify_signatures(&pinned)
        .map_err(|e| format!("manifest signature refused: {e}"))?;
    if m.min_software.artifact_name != TOOL_ARTIFACT
        || m.min_software.security_version > TOOL_SECURITY_VERSION
    {
        return Err(format!(
            "release floor {}@{} is above this tool ({TOOL_ARTIFACT}@{TOOL_SECURITY_VERSION})",
            m.min_software.artifact_name, m.min_software.security_version
        ));
    }
    Ok((raw, m))
}

fn cmd_genesis(args: &[String]) -> u8 {
    let run = || -> Result<u8, String> {
        let (opts, pos) = parse(args)?;
        known(
            &opts,
            &["state-dir", "k", "n", "share-out-fd", "ausk-public-out"],
        )?;
        if !pos.is_empty() {
            return Err("genesis takes no positional arguments".to_owned());
        }
        let num = |name: &str| -> Result<u8, String> {
            one(&opts, name)?
                .ok_or_else(|| format!("--{name} is required"))?
                .parse()
                .map_err(|_| format!("--{name} is not a number in 1..=16"))
        };
        let (k, n) = (num("k")?, num("n")?);
        let params = if k == 1 && n == 1 {
            ShamirParams::development()
        } else {
            ShamirParams::production(k, n).map_err(|e| format!("parameters: {e:?}"))?
        };
        let state_dir = PathBuf::from(one(&opts, "state-dir")?.ok_or("--state-dir is required")?);
        let public_out =
            PathBuf::from(one(&opts, "ausk-public-out")?.ok_or("--ausk-public-out is required")?);
        // Every sink is checked before any secret exists.
        let sinks = opts
            .iter()
            .filter(|(o, _)| o == "share-out-fd")
            .map(|(_, v)| share_sink(v))
            .collect::<Result<Vec<_>, _>>()?;
        let r = genesis_core(
            &state_dir,
            params,
            sinks,
            &public_out,
            TOOL_SECURITY_VERSION,
        )?;
        println!(
            "genesis authority={} epoch=1 recovery_generation=1 k={k} n={n} ausk_key_id={} manifest={} \
             custody={CUSTODY_DEV} development_boundary=true verdict=SEALED",
            hex16(&r.authority_id),
            hex16(&r.ausk_key_id),
            r.manifest.display()
        );
        Ok(EXIT_OK)
    };
    run().unwrap_or_else(|e| {
        eprintln!("kms-feasibility genesis: {e}");
        EXIT_REFUSED
    })
}

fn cmd_unseal(args: &[String]) -> u8 {
    let run = || -> Result<Result<UnsealReport, String>, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["state-dir", "ausk-public", "share-fd"])?;
        if !pos.is_empty() {
            return Err("unseal takes no positional arguments".to_owned());
        }
        let state_dir = PathBuf::from(one(&opts, "state-dir")?.ok_or("--state-dir is required")?);
        let public = fs::read(one(&opts, "ausk-public")?.ok_or("--ausk-public is required")?)
            .map_err(|e| format!("--ausk-public: {e}"))?;
        let mut shares = Vec::new();
        for (_, fd) in opts.iter().filter(|(o, _)| o == "share-fd") {
            let raw = read_fd_secret(fd, shamir::SHARE_LEN, shamir::SHARE_LEN)?;
            shares.push(
                Share::decode(raw.as_slice())
                    .map_err(|e| format!("share on descriptor {fd}: {e:?}"))?,
            );
        }
        Ok(unseal_core(&state_dir, &public, &shares))
    };
    match run() {
        Err(e) => {
            eprintln!("kms-feasibility unseal: {e}");
            EXIT_REFUSED
        }
        Ok(Err(e)) => {
            println!("unseal verdict=REFUSED reason={e}");
            EXIT_FOUND_OR_FAILED
        }
        Ok(Ok(r)) => {
            println!(
                "unseal authority={} epoch={} recovery_generation={} k={} n={} rejected_x={:?} \
                 custody={CUSTODY_DEV} development_boundary=true verdict=UNSEALED",
                hex16(&r.authority_id),
                r.epoch,
                r.recovery_generation,
                r.threshold,
                r.share_count,
                r.rejected
            );
            EXIT_OK
        }
    }
}

fn cmd_wipe(args: &[String]) -> u8 {
    let run = || -> Result<usize, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["state-dir", "verified-copy", "ausk-public"])?;
        if !pos.is_empty() {
            return Err("wipe takes no positional arguments".to_owned());
        }
        let state_dir = PathBuf::from(one(&opts, "state-dir")?.ok_or("--state-dir is required")?);
        let copy = PathBuf::from(one(&opts, "verified-copy")?.ok_or(
            "--verified-copy is required: a wipe without a verified copy is irreversible",
        )?);
        let public = fs::read(one(&opts, "ausk-public")?.ok_or("--ausk-public is required")?)
            .map_err(|e| format!("--ausk-public: {e}"))?;
        wipe_core(&state_dir, &copy, &public)
    };
    match run() {
        Ok(n) => {
            println!("wipe removed={n} verdict=WIPED");
            EXIT_OK
        }
        Err(e) => {
            eprintln!("kms-feasibility wipe: {e}");
            EXIT_REFUSED
        }
    }
}

fn cmd_restore(args: &[String]) -> u8 {
    let run = || -> Result<UnsealManifest, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["state-dir", "from", "ausk-public"])?;
        if !pos.is_empty() {
            return Err("restore takes no positional arguments".to_owned());
        }
        let state_dir = PathBuf::from(one(&opts, "state-dir")?.ok_or("--state-dir is required")?);
        let from = PathBuf::from(one(&opts, "from")?.ok_or("--from is required")?);
        let public = fs::read(one(&opts, "ausk-public")?.ok_or("--ausk-public is required")?)
            .map_err(|e| format!("--ausk-public: {e}"))?;
        restore_core(&state_dir, &from, &public)
    };
    match run() {
        Ok(m) => {
            println!(
                "restore authority={} epoch={} recovery_generation={} k={} n={} custody={CUSTODY_DEV} \
                 development_boundary=true verdict=RESTORED_SEALED",
                hex16(&m.authority_id),
                m.epoch,
                m.recovery_generation,
                m.threshold,
                m.share_count
            );
            EXIT_OK
        }
        Err(e) => {
            println!("restore verdict=REFUSED reason={e}");
            EXIT_FOUND_OR_FAILED
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// lease (WP-M0-16 task 3 (a))
//
// One `decide_lease` over the persisted state, answered on the colocated development socket `kms.local` (SEAM-12
// 0x0032) the way the KMS would answer a storage client. This tool is both ends, in one process.
//
// - Transport. The `kms-mtls-v1` session runs over the Unix stream socket (SEAM-15 OD-KEY-05 (a), closed in draft).
//   The server is `nv_stx_identity::tls::kms_server_config`, and both sides run `verify_negotiated` before the first
//   frame (SEAM-15 INV-KEY-15). Before any byte is read, the peer's `SO_PEERCRED` uid is judged with SEAM-13's one
//   owner rule (`proc_ids::owner_rule`): only this process's own uid is admitted.
// - The socket. `--socket` (default `/run/nv-stx/kms/local.sock`) must be `<runtime>/kms/local.sock`. The runtime
//   directory must be a real directory (`lstat`, never a symlink); `kms/` is created 0700 under it (mkdir(2) never
//   follows a final symlink), or must already be a 0700 directory. nv-stx-net's unix Binder, started at the runtime
//   directory, then checks both directories are ours and no symlink, refuses a foreign or live socket at the path, and creates
//   the socket 0600 before `listen`. SEAM-19 §3.9 lays out `nvstx-kms:nvstx-kmsclient 0750` for the product service,
//   whose clients run as other accounts; this tool's one peer is itself, so it keeps the directory private.
// - The test PKI. It is run-scoped, held in memory and never written. It comes from nv-stx-identity's public issuers
//   over an in-memory `ServiceKeyStore`. The server presents a `mgmt`-profile chain with the SAN `kms.local`, and the
//   client a management-credential chain (the profile with clientAuth). No KMS certificate profile is issued yet;
//   these two stand in because they exist, are ECDSA P-256 and carry the needed extended key usages.
// - Framing. nvkms/1 has no frame codec yet (kms-proto holds only the lease-path value types), so the smallest
//   tool-private framing carries those types: a u32 big-endian length (at most 16 KiB), then a body.
//   - Request: `KFQ1`, then the DM-CBE forms of `KeyRequestId`, `KeyDomain`, `KeySelector`, `KeyOps`, `ReleaseMode`
//     and a u32 TTL.
//   - Answer: `KFA1`, then either 1, `renew_after_ms` (u32) and the `LeaseRecord` v1 bytes (struct 0x2220), or 2, the
//     `KeyStatus` code and a tool-private `DenyRow` index.
// - The state view.
//   - From the manifest, read only after its AuSK signature verifies against the pinned public key and its release
//     floor admits this tool: the authority ID, and the epoch as the `AuthorityStamp` term.
//   - From the key state genesis writes (`feasibility/keys.v1`, 0600): one namespace key domain (purpose
//     `object-record`), its key versions and their states, the revocation sequence, and the development recipient
//     (node, instance and admission IDs). The file holds IDs and states only, no secret. Its format is tool-private
//     text, not the SEAM-22 store encoding, which is not fixed yet.
//   - Leases granted in a run are kept in memory for that run (Acquire's collision check); the commit index counts
//     them.
// - Development stand-ins for facts this tool has no source for:
//   - the policy: Storage may lease with every operation, `LeasedWorkingKey` only, at most 900 s, `hybrid-kms@1`;
//   - the admission and evidence expiry and the feed freshness: one hour past receipt, as the colocated development
//     KMS has no verifier;
//   - the audit tier: `Normal`, as there is no K1 store;
//   - the time: the wall clock ± 1 s, not SEAM-06 trusted time;
//   - the lease ID: drawn from `SystemRandom`, not the kernel allocation route of SEAM-22 OD-KMS-27.
//
// The answer is a decision only: no key is generated or released.

/// The colocated socket's file name (SEAM-12 0x0032 `kms/local.sock`).
const KMS_LOCAL_FILE: &str = "local.sock";
/// The socket's directory under the runtime directory, and the socket path relative to it (SEAM-19's
/// `/run/nv-stx/kms/local.sock`); `bind_unix` checks every directory from the runtime directory down.
const KMS_LOCAL_DIR: &str = "kms";
const KMS_LOCAL_REL: &str = "kms/local.sock";
/// The default `--socket` (SEAM-19 §3.9 `/run/nv-stx/kms/local.sock`).
const KMS_LOCAL_DEFAULT: &str = "/run/nv-stx/kms/local.sock";
/// The server certificate's DNS name, and the name the client verifies.
const KMS_SERVER_NAME: &str = "kms.local";
/// Bound on the accept and on every socket read and write of a run.
const LEASE_IO_TIMEOUT: Duration = Duration::from_secs(20);
/// Largest frame body either side reads.
const FRAME_MAX: usize = 16 * 1024;
const REQ_MAGIC: [u8; 4] = *b"KFQ1";
const ANS_MAGIC: [u8; 4] = *b"KFA1";
/// The development admission, evidence and feed horizon past receipt.
const DEV_FACTS_MS: u64 = 3_600_000;
/// Half-width of the development time interval.
const CLOCK_UNCERTAINTY_MS: i64 = 1_000;
/// The TTL the client asks for, and the development policy's longest lease.
const ASK_TTL_MS: u32 = 600_000;
const DEV_MAX_TTL_MS: u32 = 900_000;
/// TLS `SignatureScheme` codes of the `KeyTransportReport` auth algorithms: `ecdsa_secp256r1_sha256` and
/// `ecdsa_secp384r1_sha384`.
const SIG_ECDSA_P256: u16 = 0x0403;
const SIG_ECDSA_P384: u16 = 0x0503;

/// The `kms.local` registry row (SEAM-12 §3.3 0x0032), as this tool binds it.
fn kms_local_spec() -> ListenerSpec {
    ListenerSpec {
        id: ListenerId(0x0032),
        name: "kms.local",
        service: ServiceKind::Kms,
        plane: NetworkPlane::Local,
        transport: ListenerTransport::UnixStream,
        default_port: None,
        default_socket: Some("kms/local.sock"),
        // SEAM-12 INV-NET-40: owner only, since this tool's one peer is itself (§3.3.1 has no 0x0032 row yet)
        socket_mode: Some(0o600),
        // SEAM-15 OD-KEY-05: (a), the kms-mtls-v1 session runs inside the socket; SEAM-12 §3.6 lists tls.kms for the
        // TCP rows only, so the row names no policy
        tls_policy: None,
        preauth: PreAuthClass::Local,
        enabled_when: EnableCondition::ProfileSelected(CUSTODY_DEV),
    }
}

// ---- persisted key state

/// The key state's ID lines, in file order. Index 0 is the authority, which must be the manifest's.
const KEY_STATE_IDS: [&str; 9] = [
    "authority",
    "member",
    "node",
    "instance",
    "admission",
    "tenant",
    "namespace",
    "security_domain",
    "key",
];
const KEY_STATE_HEADER: &str = "nv-stx-kms-feasibility-keys v1";
const KEY_STATE_MAX: u64 = 64 * 1024;

/// The persisted key state `lease` reads (module section "lease").
#[derive(Debug, Clone, PartialEq, Eq)]
struct KeyState {
    /// In [`KEY_STATE_IDS`] order.
    ids: [Id16; KEY_STATE_IDS.len()],
    /// Revocations so far (SEAM-22 §3.11 `RevocationSeq`).
    revocation_seq: u64,
    /// The states of key versions 1..=n, in order.
    versions: Vec<KeyVersionState>,
}

fn key_state_path(state_dir: &Path) -> PathBuf {
    state_dir.join("feasibility").join("keys.v1")
}

// ---- the sealed AuSK (XO ruling, 8 November 2026: kept wrapped under the SEK in the tool's 0600 state)
//
// `feasibility/ausk.v1`, tool-private bytes: `0x01 ‖ ausk_key_id[16] ‖ sek_generation u32 ‖ wrapped`, where `wrapped`
// is `kms-kwp-ctx-v1(SEK of that generation, SealContext, PKCS#8 v1 DER of the P-384 private key)`. SEAM-22 §3.5 says
// "Private part sealed under SEK" and kms-core's SealContext (0x0201) names "SEK→AuSK seals", so the existing context
// is used: tenant, namespace and hierarchy zero (the AuSK is authority-scoped), key_id the AuSK `key_id`, version 1,
// the manifest's recovery generation. SEAM-22 §3.7 `KeyClass` has no authority-signing code; this tool uses 6, the
// code after `KeyClass::RecordSigning` (5) that the kms-core state store's SEK→AuSK seal also uses (XO ruling, 8
// November 2026; kept out of the lineage enum because an AuSK is never a lineage; a docs-PR point).

const AUSK_SEALED_FILE: &str = "ausk.v1";
const AUSK_SEALED_VERSION: u8 = 1;
/// `key_class` of the SEK→AuSK seal: 6, the code after `KeyClass::RecordSigning` (SEAM-22 §3.7), the state store's value.
const AUSK_KEY_CLASS: u16 = 6;
const AUSK_KEY_VERSION: u64 = 1;
/// Largest sealed AuSK this tool reads (a P-384 PKCS#8 v1 document is under 200 bytes).
const AUSK_SEALED_MAX: u64 = 4096;

fn ausk_sealed_path(state_dir: &Path) -> PathBuf {
    state_dir.join("feasibility").join(AUSK_SEALED_FILE)
}

fn ausk_seal_context(authority_id: Id16, key_id: Id16, recovery_generation: u64) -> SealContext {
    SealContext {
        authority_id,
        tenant_id: Id16::ZERO,
        namespace_id: Id16::ZERO,
        hierarchy_id: Id16::ZERO,
        key_class: AUSK_KEY_CLASS,
        key_id,
        key_version: AUSK_KEY_VERSION,
        recovery_generation,
    }
}

fn encode_sealed_ausk(key_id: Id16, sek_generation: NonZeroU32, wrapped: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(21usize.saturating_add(wrapped.len()));
    v.push(AUSK_SEALED_VERSION);
    v.extend_from_slice(&key_id.0);
    v.extend_from_slice(&sek_generation.get().to_be_bytes());
    v.extend_from_slice(wrapped);
    v
}

/// Unwraps the sealed AuSK under the unsealed SEK. Refused unless it opens under this authority's context, is a P-384
/// key, its public key is the pinned trust anchor and its `key_id` is the manifest's AuSK signer.
fn open_ausk(
    state_dir: &Path,
    u: &Unsealed,
    ausk_public: &[u8],
) -> Result<(EcdsaKeyPair, Id16), String> {
    let path = ausk_sealed_path(state_dir);
    let mut raw = Vec::new();
    File::open(&path)
        .and_then(|f| f.take(AUSK_SEALED_MAX + 1).read_to_end(&mut raw))
        .map_err(|e| format!("no sealed AuSK: {}: {e}", path.display()))?;
    let mut r = Reader::new(&raw);
    let cbe = |_| "sealed AuSK is malformed".to_owned();
    if raw.len() as u64 > AUSK_SEALED_MAX || r.u8().map_err(cbe)? != AUSK_SEALED_VERSION {
        return Err("sealed AuSK: unknown version or too large".to_owned());
    }
    let key_id = Id16(r.array().map_err(cbe)?);
    let generation = r.u32().map_err(cbe)?;
    let wrapped = r.take(r.remaining()).map_err(cbe)?;
    if generation != u.sek_generation.get() {
        return Err(format!(
            "sealed AuSK names SEK generation {generation}, the unsealed SEK is {}",
            u.sek_generation
        ));
    }
    let ctx = ausk_seal_context(u.m.authority_id, key_id, u.m.recovery_generation);
    let pkcs8 = with_key(&u.sek, |sek| {
        kwp_ctx_v1_unwrap(sek, &ctx, wrapped)
            .map_err(|_| "the sealed AuSK does not open under the SEK".to_owned())
    })?;
    // SEAM-15 OD-KEY-23: the AuSK signing key's state lives in aws-lc's heap, outside the locked arena.
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8.as_slice())
        .map_err(|_| "the sealed AuSK is not an ECDSA P-384 key".to_owned())?;
    drop(pkcs8);
    if key.public_key().as_ref() != ausk_public {
        return Err("the unsealed AuSK is not the pinned AuSK public key".to_owned());
    }
    if !u
        .m
        .signatures
        .iter()
        .any(|s| s.sig_alg == SigAlg::EcdsaP384Sha384 && s.signer_key_id == key_id)
    {
        return Err("the sealed AuSK's key_id is not the manifest's signer".to_owned());
    }
    Ok((key, key_id))
}

/// A decimal `u64` with no sign, no leading zero and at least one digit.
fn decimal_u64(s: &str) -> Option<u64> {
    let canonical =
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    canonical.then(|| s.parse().ok()).flatten()
}

/// 32 lowercase hex digits.
fn unhex16(s: &str) -> Option<Id16> {
    if s.len() != 32 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(Id16(out))
}

impl KeyState {
    fn encode(&self) -> Result<String, String> {
        let mut s = format!("{KEY_STATE_HEADER}\n");
        for (name, id) in KEY_STATE_IDS.iter().zip(&self.ids) {
            s.push_str(&format!("{name} {}\n", hex16(id)));
        }
        s.push_str(&format!("revocation_seq {}\n", self.revocation_seq));
        for (i, st) in self.versions.iter().enumerate() {
            let text = match st {
                KeyVersionState::Active => "active",
                KeyVersionState::Revoked => "revoked",
                other => return Err(format!("this tool never writes a {other:?} version")),
            };
            s.push_str(&format!("version {} {text}\n", i + 1));
        }
        Ok(s)
    }

    /// Strict: the header, every ID line once in order, the sequence, then versions 1..=n (n ≥ 1) in order.
    fn decode(text: &str) -> Result<KeyState, String> {
        let body = text
            .strip_suffix('\n')
            .ok_or("key state does not end with a newline")?;
        let mut lines = body.split('\n');
        if lines.next() != Some(KEY_STATE_HEADER) {
            return Err("key state header refused".to_owned());
        }
        let mut ids = [Id16::default(); KEY_STATE_IDS.len()];
        for (name, id) in KEY_STATE_IDS.iter().zip(ids.iter_mut()) {
            let v = lines
                .next()
                .and_then(|l| l.strip_prefix(name))
                .and_then(|l| l.strip_prefix(' '))
                .ok_or_else(|| format!("key state: the `{name}` line is missing"))?;
            *id = unhex16(v)
                .ok_or_else(|| format!("key state: `{name}` is not 32 lowercase hex digits"))?;
        }
        let revocation_seq = lines
            .next()
            .and_then(|l| l.strip_prefix("revocation_seq "))
            .and_then(decimal_u64)
            .ok_or("key state: the `revocation_seq` line is refused")?;
        let mut versions = Vec::new();
        for l in lines {
            let (n, st) = l
                .strip_prefix("version ")
                .and_then(|r| r.split_once(' '))
                .ok_or_else(|| format!("key state: unexpected line `{l}`"))?;
            if decimal_u64(n) != u64::try_from(versions.len() + 1).ok() {
                return Err("key state: versions are numbered 1, 2, ... in order".to_owned());
            }
            versions.push(match st {
                "active" => KeyVersionState::Active,
                "revoked" => KeyVersionState::Revoked,
                _ => return Err(format!("key state: unknown version state `{st}`")),
            });
        }
        if versions.is_empty() {
            return Err("key state: no key version".to_owned());
        }
        Ok(KeyState {
            ids,
            revocation_seq,
            versions,
        })
    }
}

/// Writes the key state: `create` publishes a new file (never replacing one) in a new 0700 directory, otherwise the
/// file is replaced atomically and durably (temporary, fsync, rename, directory fsync).
fn write_key_state(state_dir: &Path, ks: &KeyState, create: bool) -> Result<(), String> {
    let path = key_state_path(state_dir);
    let dir = path.parent().ok_or("key state path has no directory")?;
    let text = ks.encode()?;
    if create {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        return publish_no_clobber(&path, text.as_bytes(), 0o600);
    }
    let tmp = path.with_extension("tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    let written = f.write_all(text.as_bytes()).and_then(|()| f.sync_all());
    drop(f);
    let renamed = written.and_then(|()| fs::rename(&tmp, &path));
    if renamed.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    renamed.map_err(|e| format!("{}: {e}", path.display()))?;
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: {e}", dir.display()))
}

fn read_key_state(state_dir: &Path) -> Result<KeyState, String> {
    let path = key_state_path(state_dir);
    let mut text = String::new();
    File::open(&path)
        .and_then(|f| f.take(KEY_STATE_MAX + 1).read_to_string(&mut text))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if text.len() as u64 > KEY_STATE_MAX {
        return Err("key state larger than this tool reads".to_owned());
    }
    KeyState::decode(&text)
}

/// Revokes key version `version` in the persisted key state and advances the revocation sequence.
fn revoke_version(state_dir: &Path, version: u64) -> Result<KeyState, String> {
    let mut ks = read_key_state(state_dir)?;
    let slot = usize::try_from(version)
        .ok()
        .and_then(|v| v.checked_sub(1))
        .and_then(|i| ks.versions.get_mut(i))
        .ok_or_else(|| format!("no key version {version}"))?;
    if *slot != KeyVersionState::Active {
        return Err(format!("key version {version} is not active"));
    }
    // SEAM-22 INV-KMS-06: the revocation is durable before it is reported, and every later decision reads it
    *slot = KeyVersionState::Revoked;
    ks.revocation_seq = ks
        .revocation_seq
        .checked_add(1)
        .ok_or("revocation sequence overflow")?;
    write_key_state(state_dir, &ks, false)?;
    Ok(ks)
}

/// The manifest, trusted only after its AuSK signature verifies against the pinned key and its release floor admits
/// this tool (SEAM-22 INV-KMS-29).
fn signed_manifest(state_dir: &Path, ausk_public: &[u8]) -> Result<UnsealManifest, String> {
    let m = read_manifest(state_dir)?;
    let signer = m
        .signatures
        .iter()
        .find(|s| s.sig_alg == SigAlg::EcdsaP384Sha384)
        .map(|s| s.signer_key_id)
        .ok_or("manifest has no ecdsa-p384-sha384 signature")?;
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: ausk_public,
    }];
    m.verify_signatures(&pinned)
        .map_err(|e| format!("manifest signature refused: {e}"))?;
    if m.min_software.artifact_name != TOOL_ARTIFACT
        || m.min_software.security_version > TOOL_SECURITY_VERSION
    {
        return Err(format!(
            "release floor {}@{} is above this tool ({TOOL_ARTIFACT}@{TOOL_SECURITY_VERSION})",
            m.min_software.artifact_name, m.min_software.security_version
        ));
    }
    Ok(m)
}

// ---- the state view

fn id_err(what: &'static str) -> impl Fn(nv_stx_types::error::DomainError) -> String {
    move |e| format!("{what}: {e:?}")
}

fn profile_ref(id: &str) -> Result<ProfileRef, String> {
    Ok(ProfileRef {
        id: id.parse().map_err(|e| format!("profile {id}: {e:?}"))?,
        version: 1,
    })
}

/// The applied state `decide_lease` reads, built from the manifest and the key state (module section "lease").
#[derive(Debug)]
struct DevView {
    authority: KeyAuthorityId,
    /// The manifest's epoch: the `AuthorityStamp` term.
    term: u64,
    member: KmsMemberId,
    node: NodeId,
    instance: InstanceId,
    admission: AdmissionId,
    scope: NamespaceScope,
    security_domain: SecurityDomainId,
    domain: KeyDomain,
    key_id: KeyId,
    versions: Vec<(KeyVersion, KeyVersionState)>,
    revocation_seq: RevocationSeq,
    required: ProfileRef,
    policy_generation: KeyPolicyGeneration,
    /// The development horizon of the current request (admission, evidence, feed); `None` before the first.
    facts_until: Option<UnixMillis>,
    /// Leases granted in this run.
    leases: Vec<LeaseRecord>,
}

impl DevView {
    fn load(state_dir: &Path, ausk_public: &[u8]) -> Result<DevView, String> {
        let m = signed_manifest(state_dir, ausk_public)?;
        let ks = read_key_state(state_dir)?;
        let [
            authority,
            member,
            node,
            instance,
            admission,
            tenant,
            namespace,
            sd,
            key,
        ] = ks.ids;
        // SEAM-22 INV-KMS-29: state that is not this authority's is refused, never merged
        if authority != m.authority_id {
            return Err("the key state belongs to another authority than the manifest".to_owned());
        }
        let scope = NamespaceScope {
            tenant: TenantId::from_bytes(tenant.0).map_err(id_err("tenant"))?,
            namespace: NamespaceId::from_bytes(namespace.0).map_err(id_err("namespace"))?,
        };
        let security_domain =
            SecurityDomainId::from_bytes(sd.0).map_err(id_err("security domain"))?;
        let domain = KeyDomain::new(scope, Some(security_domain), KeyPurpose::ObjectRecord)
            .map_err(|e| format!("key domain: {e:?}"))?;
        let mut versions = Vec::with_capacity(ks.versions.len());
        for (i, st) in ks.versions.iter().enumerate() {
            let n = u64::try_from(i + 1).map_err(|_| "too many key versions")?;
            versions.push((
                KeyVersion::new(n).map_err(|e| format!("key version: {e:?}"))?,
                *st,
            ));
        }
        Ok(DevView {
            authority: KeyAuthorityId::from_bytes(authority.0).map_err(id_err("authority"))?,
            term: u64::from(m.epoch),
            member: KmsMemberId::from_bytes(member.0).map_err(id_err("member"))?,
            node: NodeId::from_bytes(node.0).map_err(id_err("node"))?,
            instance: InstanceId::from_bytes(instance.0).map_err(id_err("instance"))?,
            admission: AdmissionId::from_bytes(admission.0).map_err(id_err("admission"))?,
            scope,
            security_domain,
            domain,
            key_id: KeyId::from_bytes(key.0).map_err(id_err("key"))?,
            versions,
            revocation_seq: RevocationSeq(ks.revocation_seq),
            required: profile_ref("hybrid-kms")?,
            policy_generation: KeyPolicyGeneration::new(1).ok_or("policy generation")?,
            facts_until: None,
            leases: Vec::new(),
        })
    }

    fn version_view(&self, v: KeyVersion, state: KeyVersionState) -> VersionView {
        VersionView {
            key: KeyRef::new(self.authority, self.domain, self.key_id, v),
            state,
            export_permitted: true,
        }
    }
}

impl StateView for DevView {
    fn authority_id(&self) -> KeyAuthorityId {
        self.authority
    }
    fn applying(&self) -> (AuthorityStamp, AuditIndex) {
        // the entry this decision would commit: one past the run's grants
        let index = u64::try_from(self.leases.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        (
            AuthorityStamp::new(self.term, index, self.member),
            AuditIndex(index),
        )
    }
    fn revocation_seq(&self) -> RevocationSeq {
        self.revocation_seq
    }
    fn audit_tier(&self) -> AuditReserveTier {
        // development stand-in: this tool keeps no K1 audit store
        AuditReserveTier::Normal
    }
    fn admission_floored(&self, admission: AdmissionId) -> bool {
        // development stand-in: no verifier feed; only the development recipient's admission is known
        admission != self.admission
    }
    fn admission_feed_valid_until(&self) -> Option<UnixMillis> {
        self.facts_until
    }
    fn domain(&self, scope: &NamespaceScope) -> Option<DomainView> {
        (*scope == self.scope).then(|| DomainView {
            state: DomainState::Active,
            restore_phase: None,
            security_domains: [self.security_domain].into_iter().collect(),
            required_transport: self.required.clone(),
        })
    }
    fn policy(&self, domain: &KeyDomain) -> Option<PolicyView> {
        (*domain == self.domain).then(|| PolicyView {
            policy_generation: self.policy_generation,
            allowed_roles: vec![(KmsClientRole::Storage, KeyOps::ALL)],
            modes: vec![ReleaseMode::LeasedWorkingKey],
            export_permitted: true,
            max_ttl_ms: DEV_MAX_TTL_MS,
            required_transport: self.required.clone(),
            pool_max_batch: 0,
        })
    }
    fn current_version(&self, domain: &KeyDomain) -> Option<VersionView> {
        if *domain != self.domain {
            return None;
        }
        self.versions
            .iter()
            .rev()
            .find(|(_, st)| *st == KeyVersionState::Active)
            .map(|&(v, st)| self.version_view(v, st))
    }
    fn version(
        &self,
        scope: &NamespaceScope,
        key_id: KeyId,
        version: KeyVersion,
    ) -> Option<VersionView> {
        // looked up only within the namespace (row 6 of SEAM-22 §3.10)
        if *scope != self.scope || key_id != self.key_id {
            return None;
        }
        self.versions
            .iter()
            .find(|(v, _)| *v == version)
            .map(|&(v, st)| self.version_view(v, st))
    }
    fn lease(&self, scope: &NamespaceScope, lease_id: LeaseId) -> Option<LeaseRecord> {
        if *scope != self.scope {
            return None;
        }
        self.leases.iter().find(|l| l.lease_id == lease_id).cloned()
    }
    fn instance_assigned(&self, scope: &NamespaceScope, recipient: &Recipient) -> bool {
        *scope == self.scope && recipient.instance_id == self.instance
    }
    fn lb_configured(&self, _scope: &NamespaceScope) -> Vec<KeyPurpose> {
        Vec::new()
    }
    fn is_restore_target(&self, _scope: &NamespaceScope, _recipient: &Recipient) -> bool {
        false
    }
    fn bep(&self, _scope: &NamespaceScope, _bep: BucketEncryptionProfileId) -> Option<BepView> {
        None
    }
    fn read_fault(&self) -> bool {
        // Every answer comes from memory loaded before the decision; no read here can fail.
        false
    }
}

// ---- the run-scoped test PKI

/// An in-memory `ServiceKeyStore` for the test PKI: P-256 PKCS#8 documents, zeroized on drop, never written.
#[derive(Default)]
struct MemKeyStore {
    keys: RefCell<BTreeMap<String, Zeroizing<Vec<u8>>>>,
}

impl MemKeyStore {
    fn pair(&self, name: &str) -> Result<EcdsaKeyPair, KeyStoreError> {
        let keys = self.keys.borrow();
        let pkcs8 = keys.get(name).ok_or(KeyStoreError::NotFound)?;
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8)
            .map_err(|_| KeyStoreError::Malformed)
    }

    /// The key for rustls (test material: rustls keeps its own copy).
    fn tls_key(&self, name: &str) -> Result<PrivateKeyDer<'static>, String> {
        let keys = self.keys.borrow();
        let pkcs8 = keys
            .get(name)
            .ok_or_else(|| format!("test PKI: no key {name}"))?;
        Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            pkcs8.to_vec(),
        )))
    }
}

impl ServiceKeyStore for MemKeyStore {
    fn generate(&self, name: &str) -> Result<Vec<u8>, KeyStoreError> {
        if self.keys.borrow().contains_key(name) {
            return Err(KeyStoreError::Exists);
        }
        let doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .map_err(|_| KeyStoreError::Crypto)?;
        self.keys
            .borrow_mut()
            .insert(name.to_owned(), Zeroizing::new(doc.as_ref().to_vec()));
        self.public_key_spki(name)
    }
    fn public_key_spki(&self, name: &str) -> Result<Vec<u8>, KeyStoreError> {
        let der = self
            .pair(name)?
            .public_key()
            .as_der()
            .map_err(|_| KeyStoreError::Crypto)?;
        Ok(der.as_ref().to_vec())
    }
    fn sign(&self, name: &str, msg: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        let sig = self
            .pair(name)?
            .sign(&SystemRandom::new(), msg)
            .map_err(|_| KeyStoreError::Crypto)?;
        Ok(sig.as_ref().to_vec())
    }
    fn derive_secret(
        &self,
        _name: &str,
        _info: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, KeyStoreError> {
        // the certificate issuers never derive, and a test PKI has nothing to derive
        Err(KeyStoreError::Crypto)
    }
}

/// One side's chain and key.
type ChainAndKey = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

struct TestPki {
    server: ChainAndKey,
    client: ChainAndKey,
    /// The client's anchor for the server chain (the `mgmt` chain's CA).
    server_roots: Arc<RootCertStore>,
    /// The server's anchor for client chains (the device-management CA).
    client_roots: Arc<RootCertStore>,
}

fn pki_err<E: std::fmt::Debug>(what: &'static str) -> impl Fn(E) -> String {
    move |e| format!("test PKI, {what}: {e:?}")
}

fn anchors(ca: CertificateDer<'static>) -> Result<Arc<RootCertStore>, String> {
    let mut roots = RootCertStore::empty();
    roots.add(ca).map_err(pki_err("anchor"))?;
    Ok(Arc::new(roots))
}

/// The run-scoped test PKI (module section "lease"), issued at `now` (Unix seconds) for `node`.
fn test_pki(node: &NodeId, now_s: u64) -> Result<TestPki, String> {
    let store = MemKeyStore::default();
    let now = IssueTime(now_s);
    store.generate("mk").map_err(pki_err("server CA key"))?;
    let server = issue_mgmt_chain(
        &store,
        "mk",
        "mtk",
        node,
        &[MgmtSan::Dns(KMS_SERVER_NAME.to_owned())],
        now,
    )
    .map_err(pki_err("server chain"))?;
    let server_ca = server
        .chain
        .get(1)
        .cloned()
        .ok_or("test PKI: the server chain has no CA certificate")?;
    let server_key = store.tls_key(&server.mtk_name)?;
    let console = ConsoleId::from_bytes(random_id(&SystemRandom::new())?.0)
        .map_err(pki_err("client CA identity"))?;
    store.generate("ca").map_err(pki_err("client CA key"))?;
    let ca = issue_device_mgmt_ca(&store, "ca", &console, now).map_err(pki_err("client CA"))?;
    let client_spki = store.generate("client").map_err(pki_err("client key"))?;
    let client = issue_mgmt_credential(
        &store,
        "ca",
        &ca,
        &console,
        &CredentialRequest {
            mk_spki: &client_spki,
            console_identity: KMS_SERVER_NAME,
            node_id: node,
            binding_generation: 1,
        },
        now,
    )
    .map_err(pki_err("client chain"))?;
    Ok(TestPki {
        server: (server.chain, server_key),
        client: (client.chain, store.tls_key("client")?),
        server_roots: anchors(server_ca)?,
        client_roots: anchors(ca)?,
    })
}

// ---- time, session facts and the codec

/// The wall clock in Unix milliseconds: the development stand-in for SEAM-06 trusted time.
fn wall_clock_ms() -> Result<i64, String> {
    #[allow(
        clippy::disallowed_methods,
        reason = "WP-M0-16 test tooling: the colocated development KMS has no SEAM-06 time source; the interval is labelled a stand-in"
    )]
    let now = std::time::SystemTime::now();
    let d = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "the wall clock is before 1970".to_owned())?;
    i64::try_from(d.as_millis()).map_err(|_| "the wall clock is out of range".to_owned())
}

fn qualified_now(node: NodeId) -> Result<QualifiedNow, String> {
    let ms = wall_clock_ms()?;
    QualifiedNow::new(
        UnixMillis::from_millis(ms.saturating_sub(CLOCK_UNCERTAINTY_MS)),
        UnixMillis::from_millis(ms.saturating_add(CLOCK_UNCERTAINTY_MS)),
        TimePolicyGeneration::new(1).ok_or("time policy generation")?,
        TimeEvidenceId::new(1).ok_or("time evidence")?,
        node,
    )
    .map_err(|e| format!("time interval: {e:?}"))
}

/// The session as this member observed it (SEAM-22 §3.10 `SessionFacts`): the negotiated transport, the client
/// leaf's SPKI digest, and the development recipient and horizon.
fn session_facts(
    view: &DevView,
    neg: &NegotiatedSecurity,
    client_spki_sha256: [u8; 32],
    separation: Separation,
    until: UnixMillis,
) -> Result<SessionFacts, String> {
    let client_auth_alg = match neg.peer_auth_alg {
        PeerAuthAlg::EcdsaP256 => SIG_ECDSA_P256,
        PeerAuthAlg::EcdsaP384 => SIG_ECDSA_P384,
        _ => return Err("the client certificate key is not ECDSA P-256 or P-384".to_owned()),
    };
    // SEAM-15 INV-KEY-39: the observed values (INV-KEY-20), the colocated custody and its development boundary
    let transport = KeyTransportReport::new(KeyTransportReportParts {
        authority: view.authority,
        profile: view.required.clone(),
        transport: TransportKind::LocalUds,
        tls_version: neg.tls_version,
        cipher_suite: neg.cipher_suite,
        kx_group: neg.kx_group,
        kx_class: if neg.pq_key_establishment {
            KxClass::HybridPq
        } else {
            KxClass::Classical
        },
        server_auth_alg: SIG_ECDSA_P256,
        client_auth_alg,
        auth_class: AuthClass::Classical,
        resumed: neg.resumed,
        fresh_kx_on_resumption: false,
        custody: profile_ref(CUSTODY_DEV)?,
        downstream_hops: Vec::new(),
        development_boundary: true,
        separation: Some(separation),
    })
    .map_err(|e| format!("transport report refused: {e:?}"))?;
    Ok(SessionFacts {
        recipient: Recipient {
            node_id: view.node,
            admitted_role: ServiceRole::Storage,
            role: KmsClientRole::Storage,
            instance_id: view.instance,
            instance_generation: InstanceGeneration::new(1).ok_or("instance generation")?,
            admission_id: view.admission,
            client_spki_sha256,
        },
        admission_expires: until,
        evidence_expires: until,
        admission_feed_generation: 1,
        scope: view.scope,
        transport,
    })
}

/// What the client asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LeaseAsk {
    request_id: KeyRequestId,
    domain: KeyDomain,
    selector: KeySelector,
    ops: KeyOps,
    mode: ReleaseMode,
    ttl_ms: u32,
}

fn cbe_err(what: &'static str) -> impl Fn(nv_stx_types::error::DomainError) -> String {
    move |e| format!("{what} refused: {e:?}")
}

impl LeaseAsk {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&REQ_MAGIC);
        self.request_id.encode(&mut w);
        self.domain.encode(&mut w);
        self.selector.encode(&mut w);
        self.ops.encode(&mut w);
        self.mode.encode(&mut w);
        w.u32(self.ttl_ms);
        w.into_bytes()
    }

    fn decode(body: &[u8]) -> Result<LeaseAsk, String> {
        let bad = cbe_err("lease request");
        let mut r = Reader::new(body);
        if r.array::<4>().map_err(&bad)? != REQ_MAGIC {
            return Err("lease request: not a KFQ1 body".to_owned());
        }
        let ask = LeaseAsk {
            request_id: KeyRequestId::decode(&mut r).map_err(&bad)?,
            domain: KeyDomain::decode(&mut r).map_err(&bad)?,
            selector: KeySelector::decode(&mut r).map_err(&bad)?,
            ops: KeyOps::decode(&mut r).map_err(&bad)?,
            mode: ReleaseMode::decode(&mut r).map_err(&bad)?,
            ttl_ms: r.u32().map_err(&bad)?,
        };
        r.finish().map_err(&bad)?;
        Ok(ask)
    }
}

/// The answer: the committed lease record, or the refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LeaseAnswer {
    Granted {
        /// Boxed: it is much larger than a refusal.
        record: Box<LeaseRecord>,
        renew_after_ms: u32,
    },
    Denied {
        status: KeyStatus,
        row: DenyRow,
    },
}

/// The tool-private index of each refusing row.
const DENY_ROWS: [DenyRow; 14] = [
    DenyRow::Proposal,
    DenyRow::Renewal,
    DenyRow::Transport,
    DenyRow::AdmissionExpiry,
    DenyRow::AdmissionFloor,
    DenyRow::DomainState,
    DenyRow::Role,
    DenyRow::Namespace,
    DenyRow::KeyVersion,
    DenyRow::Mode,
    DenyRow::Ttl,
    DenyRow::AuditReserve,
    DenyRow::PoolBatch,
    DenyRow::StateFault,
];

impl LeaseAnswer {
    fn encode(&self) -> Result<Vec<u8>, String> {
        let mut w = Writer::new();
        w.raw(&ANS_MAGIC);
        match self {
            LeaseAnswer::Granted {
                record,
                renew_after_ms,
            } => {
                w.u8(1);
                w.u32(*renew_after_ms);
                w.raw(&record.to_cbe_bytes());
            }
            LeaseAnswer::Denied { status, row } => {
                let i = DENY_ROWS
                    .iter()
                    .position(|r| r == row)
                    .and_then(|i| u8::try_from(i).ok())
                    .ok_or("a deny row this tool has no index for")?;
                w.u8(2);
                w.u8(status.code());
                w.u8(i);
            }
        }
        Ok(w.into_bytes())
    }

    fn decode(body: &[u8]) -> Result<LeaseAnswer, String> {
        let bad = cbe_err("lease answer");
        let mut r = Reader::new(body);
        if r.array::<4>().map_err(&bad)? != ANS_MAGIC {
            return Err("lease answer: not a KFA1 body".to_owned());
        }
        match r.u8().map_err(&bad)? {
            1 => {
                let renew_after_ms = r.u32().map_err(&bad)?;
                let rest = r.take(r.remaining()).map_err(&bad)?;
                let record = LeaseRecord::from_cbe_bytes(rest)
                    .map_err(|e| format!("lease record refused: {e}"))?;
                Ok(LeaseAnswer::Granted {
                    record: Box::new(record),
                    renew_after_ms,
                })
            }
            2 => {
                let status = KeyStatus::from_code(r.u8().map_err(&bad)?)
                    .ok_or("lease answer: unknown status code")?;
                let row = DENY_ROWS
                    .get(usize::from(r.u8().map_err(&bad)?))
                    .copied()
                    .ok_or("lease answer: unknown deny row")?;
                r.finish().map_err(&bad)?;
                Ok(LeaseAnswer::Denied { status, row })
            }
            t => Err(format!("lease answer: unknown tag {t}")),
        }
    }
}

fn write_frame(w: &mut impl Write, body: &[u8]) -> Result<(), String> {
    if body.len() > FRAME_MAX {
        return Err("frame larger than 16 KiB".to_owned());
    }
    let len = u32::try_from(body.len()).map_err(|_| "frame length".to_owned())?;
    w.write_all(&len.to_be_bytes())
        .and_then(|()| w.write_all(body))
        .and_then(|()| w.flush())
        .map_err(|e| format!("write: {e}"))
}

fn read_frame(r: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).map_err(|e| format!("read: {e}"))?;
    let len = usize::try_from(u32::from_be_bytes(len)).map_err(|_| "frame length".to_owned())?;
    if len > FRAME_MAX {
        return Err("frame larger than 16 KiB refused".to_owned());
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(|e| format!("read: {e}"))?;
    Ok(body)
}

// ---- the socket and the two ends

/// SEAM-13 INV-ID-58: the peer's `SO_PEERCRED` uid is judged with the one owner rule, as nv-stx-lb's
/// `session::check_peer` and nv-stx-storage's `admit_peer` do: only this process's own uid, and no peer at all under
/// an unmapped view. `own` is injected so a test can run the rule on simulated ids.
fn admit_peer_uid(peer_uid: u32, own: ProcessIds) -> Result<(), String> {
    match proc_ids::owner_rule(peer_uid, own) {
        Ok(()) => Ok(()),
        Err(OwnerRefusal::NotOwner) => Err(format!(
            "peer uid {peer_uid} is not this process's uid {}",
            own.euid
        )),
        Err(_) => Err("this process's uid is unmapped, so no peer can be told apart".to_owned()),
    }
}

/// Prepares the socket's directory at the product's depth (module section "lease") and returns the runtime directory
/// `bind_unix` starts from: the socket is `<runtime>/kms/local.sock` (`KMS_LOCAL_REL`), the path absolute and in plain
/// form. The runtime directory is `lstat`ed first and must be a real directory, so no symlink there is followed by the
/// `mkdir` below; `kms/` is then created 0700 or must already be a 0700 directory (`lstat`, so a symlink is refused).
/// `bind_unix` re-checks both directories (owner, no symlink, not writable by others) and the inode at the socket path.
fn prepare_socket_dir(socket: &Path) -> Result<PathBuf, String> {
    if socket.file_name().and_then(|n| n.to_str()) != Some(KMS_LOCAL_FILE) {
        return Err(format!("the socket must be named {KMS_LOCAL_FILE}"));
    }
    let dir = socket.parent().ok_or("the socket path has no directory")?;
    if dir.file_name().and_then(|n| n.to_str()) != Some(KMS_LOCAL_DIR) {
        return Err(format!(
            "the socket must be <runtime>/{KMS_LOCAL_REL}, the product's depth"
        ));
    }
    let plain = dir.is_absolute()
        && dir
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        && dir.components().collect::<PathBuf>().as_os_str() == dir.as_os_str();
    if !plain {
        return Err(format!(
            "{}: the socket directory must be absolute and in plain form",
            dir.display()
        ));
    }
    let runtime = dir.parent().ok_or("the socket directory has no parent")?;
    let rmeta = fs::symlink_metadata(runtime).map_err(|e| format!("{}: {e}", runtime.display()))?;
    if !rmeta.file_type().is_dir() {
        return Err(format!(
            "{}: the runtime directory must be a directory, not a symlink",
            runtime.display()
        ));
    }
    // SEAM-12 INV-NET-40: mkdir(2) creates the directory 0700 and fails on any existing path, a symlink included
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !meta.file_type().is_dir() || meta.permissions().mode() & 0o7777 != 0o700 {
        return Err(format!(
            "{}: the socket directory must be a directory with mode 0700",
            dir.display()
        ));
    }
    Ok(runtime.to_path_buf())
}

/// Accepts one connection by `deadline` (the listener is polled nonblocking; the accepted stream is blocking).
fn accept_by(
    listener: &UnixListenerHandle,
    deadline: Instant,
) -> Result<(UnixStream, nv_stx_net::bind::PeerCred), String> {
    listener
        .listener()
        .set_nonblocking(true)
        .map_err(|e| format!("listener: {e}"))?;
    let again = rustix::io::Errno::AGAIN.raw_os_error();
    loop {
        match listener.accept() {
            Ok((sock, cred)) => {
                sock.set_nonblocking(false)
                    .map_err(|e| format!("accepted socket: {e}"))?;
                return Ok((sock, cred));
            }
            Err(nv_stx_net::error::NetError::SocketIo { errno, .. })
                if errno == again && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("accept: {e:?}")),
        }
    }
}

fn timeouts(sock: &UnixStream) -> Result<(), String> {
    sock.set_read_timeout(Some(LEASE_IO_TIMEOUT))
        .and_then(|()| sock.set_write_timeout(Some(LEASE_IO_TIMEOUT)))
        .map_err(|e| format!("socket timeouts: {e}"))
}

/// Why a run gave no decision.
#[derive(Debug)]
enum LeaseError {
    /// The peer was refused before any of its bytes was read.
    PeerRefused(String),
    /// The run failed (no decision).
    Failed(String),
}

/// The server end: one connection, one decision.
fn serve_one(
    listener: &UnixListenerHandle,
    own: ProcessIds,
    cfg: Arc<ServerConfig>,
    view: &mut DevView,
    separation: Separation,
    deadline: Instant,
) -> Result<(LeaseAnswer, NegotiatedSecurity), LeaseError> {
    let f = LeaseError::Failed;
    let (sock, cred) = accept_by(listener, deadline).map_err(f)?;
    // SEAM-13 INV-ID-58: the SO_PEERCRED uid (SEAM-12 0x0032) is judged before any byte of the peer is read; a
    // refused peer's connection is closed unread
    if let Err(why) = admit_peer_uid(cred.uid(), own) {
        drop(sock);
        return Err(LeaseError::PeerRefused(why));
    }
    timeouts(&sock).map_err(f)?;
    let conn = ServerConnection::new(cfg).map_err(|e| f(format!("TLS server: {e:?}")))?;
    let mut tls = StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| f(format!("TLS handshake: {e}")))?;
    }
    // SEAM-15 INV-KEY-15: the version, group and suite are checked before the first frame is read
    let neg = verify_negotiated(&tls.conn, TlsProfile::KmsMtlsV1)
        .map_err(|e| f(format!("negotiated security refused: {e:?}")))?;
    let spki = tls
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|leaf| leaf_spki_sha256(leaf.as_ref()))
        .ok_or_else(|| f("the client presented no readable leaf".to_owned()))?;
    let body = read_frame(&mut tls).map_err(f)?;
    let ask = LeaseAsk::decode(&body).map_err(f)?;
    let at = qualified_now(view.node).map_err(f)?;
    let until = at
        .upper()
        .checked_add_ms(DEV_FACTS_MS)
        .ok_or_else(|| f("development horizon out of range".to_owned()))?;
    view.facts_until = Some(until);
    let session = session_facts(view, &neg, spki, separation, until).map_err(f)?;
    let body_digest: [u8; 32] = digest(&SHA256, &body)
        .as_ref()
        .try_into()
        .map_err(|_| f("digest length".to_owned()))?;
    let lease_id = random_id(&SystemRandom::new())
        .and_then(|id| LeaseId::from_bytes(id.0).map_err(id_err("lease id")))
        .map_err(f)?;
    let proposal = LeaseProposal {
        request_id: ask.request_id,
        body_digest,
        lease_id,
        session,
        kind: LeaseKind::Acquire,
        domain: ask.domain,
        selector: ask.selector,
        ops: ask.ops,
        mode: ask.mode,
        requested_ttl_ms: ask.ttl_ms,
        leader_received_at: at,
    };
    // SEAM-22 INV-KMS-05: the answer is the pure decision over the state view, and a grant is recorded before it is
    // answered
    let answer = match decide_lease(&*view, &proposal) {
        LeaseDecision::Granted {
            record,
            renew_after_ms,
        } => {
            view.leases.push((*record).clone());
            LeaseAnswer::Granted {
                record,
                renew_after_ms,
            }
        }
        LeaseDecision::Denied(status, detail) => LeaseAnswer::Denied {
            status,
            row: detail.row,
        },
        other => return Err(f(format!("an Acquire decided as {other:?}"))),
    };
    write_frame(&mut tls, &answer.encode().map_err(f)?).map_err(f)?;
    tls.conn.send_close_notify();
    let _ = tls.flush();
    Ok((answer, neg))
}

/// The client end: connect, the profile handshake and its check, one request, one answer.
fn ask_lease(socket: &Path, cfg: Arc<ClientConfig>, ask: &LeaseAsk) -> Result<LeaseAnswer, String> {
    let sock = UnixStream::connect(socket).map_err(|e| format!("connect: {e}"))?;
    timeouts(&sock)?;
    let name = ServerName::try_from(KMS_SERVER_NAME)
        .map_err(|e| format!("server name: {e}"))?
        .to_owned();
    let conn = ClientConnection::new(cfg, name).map_err(|e| format!("TLS client: {e:?}"))?;
    let mut tls = StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("TLS handshake: {e}"))?;
    }
    // SEAM-15 INV-KEY-15: both sides check the negotiated values before the first frame
    verify_negotiated(&tls.conn, TlsProfile::KmsMtlsV1)
        .map_err(|e| format!("negotiated security refused: {e:?}"))?;
    write_frame(&mut tls, &ask.encode())?;
    let body = read_frame(&mut tls)?;
    LeaseAnswer::decode(&body)
}

/// What a `lease` run reports: the answer (the client's, equal to the server's) and the session as the server checked
/// it.
#[derive(Debug)]
struct LeaseRun {
    answer: LeaseAnswer,
    negotiated: NegotiatedSecurity,
}

/// `lease` proper (argv-free; `own` is the process's ids, injected so a test can simulate another owner).
fn lease_core(
    state_dir: &Path,
    ausk_public: &[u8],
    socket: &Path,
    separation: Separation,
    version: Option<u64>,
    own: ProcessIds,
) -> Result<LeaseRun, LeaseError> {
    let f = LeaseError::Failed;
    let mut view = DevView::load(state_dir, ausk_public).map_err(f)?;
    let now_s = u64::try_from(wall_clock_ms().map_err(f)? / 1000)
        .map_err(|_| f("the wall clock is before 1970".to_owned()))?;
    let pki = test_pki(&view.node, now_s).map_err(f)?;
    let server_cfg = kms_server_config(pki.server.0, pki.server.1, pki.client_roots)
        .map_err(|e| f(format!("server config: {e:?}")))?;
    let client_cfg = kms_client_config(pki.server_roots, pki.client.0, pki.client.1)
        .map_err(|e| f(format!("client config: {e:?}")))?;
    let selector = match version {
        None => KeySelector::CurrentForWrite,
        Some(v) => KeySelector::Exact {
            key_id: view.key_id,
            version: KeyVersion::new(v).map_err(|e| f(format!("--version: {e:?}")))?,
        },
    };
    let request_id = random_id(&SystemRandom::new())
        .and_then(|id| KeyRequestId::from_bytes(id.0).map_err(id_err("request id")))
        .map_err(f)?;
    let ask = LeaseAsk {
        request_id,
        domain: view.domain,
        selector,
        ops: KeyOps::WRAP.union(KeyOps::UNWRAP),
        mode: ReleaseMode::LeasedWorkingKey,
        ttl_ms: ASK_TTL_MS,
    };
    let runtime = prepare_socket_dir(socket).map_err(f)?;
    // SEAM-12 INV-NET-05: the registry row, bound through the Binder from the runtime directory down
    let listener = bind_unix(
        &kms_local_spec(),
        &BindPlan::Unix {
            path: KMS_LOCAL_REL,
        },
        &runtime,
        None,
    )
    .map_err(|e| f(format!("bind {}: {e:?}", socket.display())))?;
    let bound = listener.path().to_path_buf();
    let deadline = Instant::now() + LEASE_IO_TIMEOUT;
    let (served, asked) = std::thread::scope(|s| {
        let client = s.spawn(|| ask_lease(&bound, Arc::new(client_cfg), &ask));
        let served = serve_one(
            &listener,
            own,
            Arc::new(server_cfg),
            &mut view,
            separation,
            deadline,
        );
        let asked = client
            .join()
            .unwrap_or_else(|_| Err("the client thread panicked".to_owned()));
        (served, asked)
    });
    drop(listener);
    let _ = fs::remove_file(&bound);
    let (answer, negotiated) = served?;
    let got = asked.map_err(|e| f(format!("client: {e}")))?;
    if got != answer {
        return Err(f(
            "the client and the server disagree on the answer".to_owned()
        ));
    }
    Ok(LeaseRun { answer, negotiated })
}

fn cmd_lease(args: &[String]) -> u8 {
    let run = || -> Result<Result<LeaseRun, LeaseError>, String> {
        let (opts, pos) = parse(args)?;
        known(
            &opts,
            &[
                "state-dir",
                "ausk-public",
                "separation",
                "socket",
                "version",
            ],
        )?;
        if !pos.is_empty() {
            return Err("lease takes no positional arguments".to_owned());
        }
        let state_dir = PathBuf::from(one(&opts, "state-dir")?.ok_or("--state-dir is required")?);
        let public = fs::read(one(&opts, "ausk-public")?.ok_or("--ausk-public is required")?)
            .map_err(|e| format!("--ausk-public: {e}"))?;
        // D35: no BlueField fact is assumed; the operator states where the colocated boundary sits
        let separation = match one(&opts, "separation")?.ok_or("--separation is required")? {
            "dpu" => Separation::Dpu,
            "host" => Separation::Host,
            other => return Err(format!("--separation {other}: expected dpu or host")),
        };
        let socket = PathBuf::from(one(&opts, "socket")?.unwrap_or(KMS_LOCAL_DEFAULT));
        let version = match one(&opts, "version")? {
            None | Some("current") => None,
            Some(v) => Some(
                decimal_u64(v)
                    .filter(|&n| n > 0)
                    .ok_or("--version is `current` or a version number")?,
            ),
        };
        let own = proc_ids::current().map_err(|e| format!("this process's uid: {e}"))?;
        Ok(lease_core(
            &state_dir, &public, &socket, separation, version, own,
        ))
    };
    match run() {
        Err(e) => {
            eprintln!("kms-feasibility lease: {e}");
            EXIT_REFUSED
        }
        Ok(Err(LeaseError::Failed(e))) => {
            eprintln!("kms-feasibility lease: {e}");
            println!("lease verdict=NO_DATA");
            EXIT_NO_DATA
        }
        Ok(Err(LeaseError::PeerRefused(e))) => {
            println!("lease verdict=PEER_REFUSED reason={e}");
            EXIT_FOUND_OR_FAILED
        }
        Ok(Ok(LeaseRun { answer, negotiated })) => {
            let n = &negotiated;
            match answer {
                LeaseAnswer::Granted {
                    record,
                    renew_after_ms,
                } => {
                    println!(
                        "lease verdict=GRANTED key_version={} ttl_ms={} renew_after_ms={renew_after_ms} term={} \
                         commit_index={} revocation_seq_at_issue={} transport=local-uds tls=0x{:04x} \
                         suite=0x{:04x} kx=0x{:04x} custody={CUSTODY_DEV} development_boundary=true",
                        record.key.version().get(),
                        record.ttl_ms,
                        record.issued.term(),
                        record.issued.commit_index(),
                        record.revocation_seq_at_issue.0,
                        n.tls_version,
                        n.cipher_suite,
                        n.kx_group
                    );
                    EXIT_OK
                }
                LeaseAnswer::Denied { status, row } => {
                    println!(
                        "lease verdict=DENIED status={} row={row:?} tls=0x{:04x} kx=0x{:04x}",
                        status.name(),
                        n.tls_version,
                        n.kx_group
                    );
                    EXIT_FOUND_OR_FAILED
                }
            }
        }
    }
}

/// Revokes key version `version` in the state store, then in the key state (`revoke_version`), so `nv-stx-kms serve`
/// and this tool's `lease` both refuse it. The store write needs the unsealed SEK and AuSK: the manifest is verified
/// and its release floor checked, then the store is opened with k shares (`open_dev_store`). The store is written
/// first: it is what serve decides over, so a revocation that fails there is reported and never half-applied to the
/// key state only. A store held open by a running serve (redb's exclusive lock) refuses the write: nothing is revoked,
/// in the store or the key state, the caller reports the key as NOT revoked, and nothing retries it. Returns the key
/// state and the store's revocation sequence.
fn revoke_core(
    state_dir: &Path,
    ausk_public: &[u8],
    shares: &[Share],
    version: u64,
) -> Result<(KeyState, RevocationSeq), String> {
    let m = signed_manifest(state_dir, ausk_public)?;
    let [authority, _, node, _, _, tenant, namespace, _, key] = read_key_state(state_dir)?.ids;
    // SEAM-22 INV-KMS-29: state that is not this authority's is refused, never merged
    if authority != m.authority_id {
        return Err("the key state belongs to another authority than the manifest".to_owned());
    }
    let opened = open_dev_store(state_dir, &m, ausk_public, shares)?;
    let scope = NamespaceScope {
        tenant: TenantId::from_bytes(tenant.0).map_err(id_err("tenant"))?,
        namespace: NamespaceId::from_bytes(namespace.0).map_err(id_err("namespace"))?,
    };
    let key_id = KeyId::from_bytes(key.0).map_err(id_err("key"))?;
    let node = NodeId::from_bytes(node.0).map_err(id_err("node"))?;
    let index = opened
        .applied
        .commit_index()
        .checked_add(1)
        .ok_or("entry index overflow")?;
    let e = dev_entry(&opened.applied, index, node)?;
    // SEAM-22 INV-KMS-06: the revocation commits (version state and RevocationSeq + 1 in one transaction) before it
    // is reported, and every later decision over the store reads it
    let seq = opened
        .store
        .transition_version(
            &e,
            &scope,
            &key_id,
            KeyVersion::new(version).map_err(|e| format!("key version: {e:?}"))?,
            KeyVersionState::Revoked,
            Some(RevocationReason::OperatorRequest),
        )
        .map_err(|e| {
            format!(
                "store revocation refused: {} ({e})",
                e.code().unwrap_or("no SEAM-22 code")
            )
        })?
        .ok_or("the store reported no revocation sequence")?;
    drop(opened);
    let ks = revoke_version(state_dir, version)?;
    Ok((ks, seq))
}

/// One version as `material-check` found it: its number, state, whether it holds `Software` material wrapped under
/// the domain's NRK, and the SHA-256 of its KEK when that opened (compared, never printed).
struct MaterialRow {
    version: u64,
    state: KeyVersionState,
    software: bool,
    kek_digest: Option<[u8; 32]>,
}

/// The NRK→KEK context (`NXK1` 0x0301) of `kek` under NRK version `nrk_version`, built here field by field from
/// SEAM-22 §3.4 (the card oracle's own, not serve's).
fn oracle_kek_ctx(kek: &KeyRef, nrk_version: u64) -> KekWrapContext {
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
        nrk_version,
    }
}

/// `material-check` (S4.14 CP-022 card oracle): unseals with k shares (the NRK opens through ARR → NSK), then opens
/// every version of the development lineage under the NRK with this tool's own context. Read-only: nothing is written.
fn material_core(
    state_dir: &Path,
    ausk_public: &[u8],
    shares: &[Share],
) -> Result<(u64, Vec<MaterialRow>), String> {
    let m = signed_manifest(state_dir, ausk_public)?;
    let [authority, _, node, _, _, tenant, namespace, _, key] = read_key_state(state_dir)?.ids;
    // SEAM-22 INV-KMS-29: state that is not this authority's is refused
    if authority != m.authority_id {
        return Err("the key state belongs to another authority than the manifest".to_owned());
    }
    let opened = open_dev_store(state_dir, &m, ausk_public, shares)?;
    let scope = NamespaceScope {
        tenant: TenantId::from_bytes(tenant.0).map_err(id_err("tenant"))?,
        namespace: NamespaceId::from_bytes(namespace.0).map_err(id_err("namespace"))?,
    };
    let key_id = KeyId::from_bytes(key.0).map_err(id_err("key"))?;
    let node = NodeId::from_bytes(node.0).map_err(id_err("node"))?;
    let view = opened
        .store
        .view(nv_stx_kms_core::state::ViewContext {
            entry: dev_entry(&opened.applied, opened.applied.commit_index(), node)?,
            audit_tier: AuditReserveTier::Normal,
        })
        .map_err(|e| format!("view: {e}"))?;
    let domain = view
        .domain_record(&scope)
        .map_err(|e| format!("domain: {e}"))?
        .ok_or("no key domain")?;
    let lineage = view
        .lineage(&scope, &key_id)
        .map_err(|e| format!("lineage: {e}"))?
        .ok_or("no lineage")?;
    let mut rows = Vec::new();
    for n in 1..lineage.next_version.get() {
        let v = KeyVersion::new(n).map_err(|e| format!("version: {e:?}"))?;
        let rec = view
            .version_record(&scope, &key_id, v)
            .map_err(|e| format!("version {n}: {e}"))?
            .ok_or_else(|| format!("version {n} missing"))?;
        let blob = match (&rec.material, rec.wrapped_under) {
            (KeyMaterialRef::Software { blob }, Some(under)) if under == domain.nrk => Some(blob),
            _ => None,
        };
        let kek_digest = blob.and_then(|b| {
            let ctx = oracle_kek_ctx(&rec.key, domain.nrk.version().get());
            opened
                .roots
                .with_nrk(&scope, |_, nrk| {
                    kwp_ctx_v1_unwrap(nrk, &ctx, b).ok().and_then(|k| {
                        (k.len() == KEY_LEN)
                            .then(|| digest(&SHA256, &k).as_ref().try_into().ok())
                            .flatten()
                    })
                })
                .flatten()
        });
        rows.push(MaterialRow {
            version: n,
            state: rec.state,
            software: blob.is_some(),
            kek_digest,
        });
    }
    Ok((lineage.current_active.map_or(0, |v| v.get()), rows))
}

/// The verdict over `material_core`'s rows: at least one `Software` version exists, every one opens, the KEKs are
/// pairwise distinct, and when the lineage has a current `Active` version (`current` > 0) it is one of them. A lineage
/// whose only version was revoked (`current` = 0) is judged on its material alone: the lifecycle is the lease's check.
fn material_ok(current: u64, rows: &[MaterialRow]) -> bool {
    let opened: Vec<&[u8; 32]> = rows.iter().filter_map(|r| r.kek_digest.as_ref()).collect();
    let distinct = opened
        .iter()
        .enumerate()
        .all(|(i, a)| opened.iter().skip(i + 1).all(|b| a != b));
    !opened.is_empty()
        && rows.iter().all(|r| !r.software || r.kek_digest.is_some())
        && distinct
        && (current == 0
            || rows.iter().any(|r| {
                r.version == current && r.state == KeyVersionState::Active && r.kek_digest.is_some()
            }))
}

fn cmd_material_check(args: &[String]) -> u8 {
    let run = || -> Result<u8, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["state-dir", "ausk-public", "share-fd"])?;
        if !pos.is_empty() {
            return Err("material-check takes no positional arguments".to_owned());
        }
        let state_dir = PathBuf::from(one(&opts, "state-dir")?.ok_or("--state-dir is required")?);
        let public = fs::read(one(&opts, "ausk-public")?.ok_or("--ausk-public is required")?)
            .map_err(|e| format!("--ausk-public: {e}"))?;
        let mut shares = Vec::new();
        for (_, fd) in opts.iter().filter(|(o, _)| o == "share-fd") {
            let raw = read_fd_secret(fd, shamir::SHARE_LEN, shamir::SHARE_LEN)?;
            shares.push(
                Share::decode(raw.as_slice())
                    .map_err(|e| format!("share on descriptor {fd}: {e:?}"))?,
            );
        }
        let (current, rows) = material_core(&state_dir, &public, &shares)?;
        // SEAM-22 INV-KMS-30: states and booleans only, never a key byte or digest
        for r in &rows {
            println!(
                "material version={} state={:?} software={} opens_under_nrk={}",
                r.version,
                r.state,
                r.software,
                r.kek_digest.is_some()
            );
        }
        let ok = material_ok(current, &rows);
        println!(
            "material versions={} current={current} custody={CUSTODY_DEV} verdict={}",
            rows.len(),
            if ok { "MATERIAL_OK" } else { "MATERIAL_FAILED" }
        );
        Ok(if ok { EXIT_OK } else { EXIT_FOUND_OR_FAILED })
    };
    run().unwrap_or_else(|e| {
        eprintln!("kms-feasibility material-check: {e}");
        EXIT_REFUSED
    })
}

fn cmd_key_revoke(args: &[String]) -> u8 {
    let run = || -> Result<u8, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["state-dir", "version", "ausk-public", "share-fd"])?;
        if !pos.is_empty() {
            return Err("key-revoke takes no positional arguments".to_owned());
        }
        let state_dir = PathBuf::from(one(&opts, "state-dir")?.ok_or("--state-dir is required")?);
        let version = one(&opts, "version")?
            .and_then(decimal_u64)
            .filter(|&n| n > 0)
            .ok_or("--version N is required")?;
        let public = fs::read(one(&opts, "ausk-public")?.ok_or("--ausk-public is required")?)
            .map_err(|e| format!("--ausk-public: {e}"))?;
        let mut shares = Vec::new();
        for (_, fd) in opts.iter().filter(|(o, _)| o == "share-fd") {
            let raw = read_fd_secret(fd, shamir::SHARE_LEN, shamir::SHARE_LEN)?;
            shares.push(
                Share::decode(raw.as_slice())
                    .map_err(|e| format!("share on descriptor {fd}: {e:?}"))?,
            );
        }
        let (ks, seq) = revoke_core(&state_dir, &public, &shares, version)?;
        println!(
            "key-revoke version={version} revocation_seq={} store_revocation_seq={} verdict=REVOKED",
            ks.revocation_seq, seq.0
        );
        Ok(EXIT_OK)
    };
    // SEAM-22 INV-KMS-06: a revocation is reported only once committed; any refusal says the key is NOT revoked, and
    // nothing queues or retries it
    run().unwrap_or_else(|e| {
        eprintln!(
            "kms-feasibility key-revoke: verdict=NOT_REVOKED: the key is NOT revoked and nothing retries this \
             (stop nv-stx-kms serve if it holds the store, then run key-revoke again): {e}"
        );
        EXIT_REFUSED
    })
}

// ---------------------------------------------------------------------------------------------------------------
// export and verify-bundle (WP-M0-16 task 3 (b))
//
// `KmsBackupBundle v1` (SEAM-22 §3.21 [PROPOSED]), byte layout `schemas/records/kms/backup-bundle.v1.md`: header ‖
// escrow block ‖ infrastructure section ‖ one namespace section ‖ signature block. Feasibility scope, not the product
// emitter.
//
// - `export` works only on an unsealed instance: it takes k shares, reconstructs ARR into the arena (the `unseal`
//   path), opens the SEK escrow, unwraps the sealed AuSK under the SEK and signs. Each wrapped section has its own
//   random section key (`BK_infra`, `BK_ns`) in the arena, wrapped under ARR with its `BackupSectionContext` (NXK1
//   0x0501; ARR's second permitted use, INV-KMS-41) and used once for AES-256-GCM with the context as AAD.
// - Contents come from the persisted state only: the manifest bytes verbatim (escrow block); the authority, AuSK
//   public key, officers, member history and revocation floor (infrastructure); the namespace, security domain and
//   key-version states of `feasibility/keys.v1` (namespace). Leases, request dedup, sessions (the development
//   recipient's instance and admission IDs) and every unwrapped key are excluded.
// - `verify-bundle` needs the bundle and the pinned AuSK public key only (method F35, off card): no share, no ARR.
// - The format (header, table, sections, signature block), its one encoder and the verification live in
//   `nv-stx-kms-core::backup` (S4.14 slice 1); this tool builds the plaintexts from its persisted state and calls it.

/// One wrapped section with ARR and `BK` exposed from their arena slots only for the call.
fn seal_section_slots(
    arr: &SecretSlot,
    bk: &SecretSlot,
    ctx: &BackupSectionContext,
    plaintext: &[u8],
    rng: &SystemRandom,
) -> Result<Vec<u8>, String> {
    with_key(arr, |a| {
        with_key(bk, |k| {
            seal_section(a, k, ctx, plaintext, rng).map_err(|e| e.to_string())
        })
    })
}

/// Infrastructure plaintext, layout 1 (`backup-bundle.v1.md` §4.1), through kms-core's one layout codec.
fn infra_plaintext(
    m: &UnsealManifest,
    ks: &KeyState,
    sek_generation: NonZeroU32,
    ausk_key_id: Id16,
    ausk_public: &[u8],
) -> Result<Vec<u8>, String> {
    let [_, member, node, ..] = ks.ids;
    InfraLayoutV1 {
        authority_id: m.authority_id,
        epoch: m.epoch,
        recovery_generation: m.recovery_generation,
        sek_generation: sek_generation.get(),
        ausk_key_id,
        ausk_public: ausk_public.to_vec(),
        threshold: m.threshold,
        share_count: m.share_count,
        officers: m.officers.clone(),
        // Members, history only: this single-member tool has one.
        members: vec![(member, node)],
        revocation_seq: ks.revocation_seq,
        // layout 1: the tool carries no store records
        records: Vec::new(),
    }
    .encode()
    .map_err(|e| e.to_string())
}

/// Namespace plaintext, layout 1 (`backup-bundle.v1.md` §4.2): one lineage, its versions' states.
fn namespace_plaintext(ks: &KeyState) -> Result<Vec<u8>, String> {
    let [_, _, _, _, _, tenant, namespace, sd, key] = ks.ids;
    let mut versions = Vec::with_capacity(ks.versions.len());
    for (i, st) in ks.versions.iter().enumerate() {
        let n = u64::try_from(i + 1).map_err(|_| "too many key versions".to_owned())?;
        versions.push((n, *st as u16));
    }
    NamespaceLayoutV1 {
        tenant_id: tenant,
        namespace_id: namespace,
        security_domain_id: sd,
        lineages: vec![LineageV1 {
            key_id: key,
            purpose: KeyPurpose::ObjectRecord.code(),
            versions,
        }],
        records: Vec::new(),
    }
    .encode()
    .map_err(|e| e.to_string())
}

/// What export reports (no secret).
#[derive(Debug)]
struct ExportReport {
    authority_id: Id16,
    backup_id: Id16,
    sections: usize,
    bytes: usize,
}

/// Export proper (argv-free).
fn export_core(
    state_dir: &Path,
    ausk_public: &[u8],
    shares: &[Share],
    out: &Path,
) -> Result<ExportReport, String> {
    if fs::symlink_metadata(out).is_ok() {
        return Err(format!(
            "{} exists; export never replaces a file",
            out.display()
        ));
    }
    // An unsealed instance only: without k valid shares there is no ARR, no SEK and no AuSK, so nothing is written.
    let u = unseal_to_arena(state_dir, ausk_public, shares)?;
    let (ausk, ausk_key_id) = open_ausk(state_dir, &u, ausk_public)?;
    let ks = read_key_state(state_dir)?;
    // SEAM-22 INV-KMS-29: state that is not this authority's is refused, never merged.
    if ks.ids[0] != u.m.authority_id {
        return Err("the key state belongs to another authority than the manifest".to_owned());
    }
    let [_, _, _, _, _, tenant, namespace, ..] = ks.ids;
    let rng = SystemRandom::new();
    let backup_id = random_id(&rng)?;
    let entry = |kind, scope, tenant, namespace| SectionEntry {
        kind,
        scope,
        tenant,
        namespace,
        offset: 0,
        len: 0,
        sha256: [0; 32],
    };
    let mut header = BundleHeader {
        authority_id: u.m.authority_id,
        epoch: u.m.epoch,
        backup_id,
        // A single-member tool has no replicated log: (0, 0) is "no snapshot position".
        snapshot_term: 0,
        snapshot_index: 0,
        // The wall clock, labelled unqualified: this tool has no SEAM-06 time source.
        created_at: wall_clock_ms()?,
        time_quality: TimeQuality::Unqualified.code(),
        recovery_generation: u.m.recovery_generation,
        sek_generation: u.sek_generation.get(),
        min_software: u.m.min_software.clone(),
        // No K1 audit stream in this tool.
        audit_anchor: None,
        signatures_offset: 0,
        sections: vec![
            entry(SECTION_ESCROW, SCOPE_AUTHORITY, Id16::ZERO, Id16::ZERO),
            entry(SECTION_INFRA, SCOPE_AUTHORITY, Id16::ZERO, Id16::ZERO),
            entry(SECTION_NAMESPACE, SCOPE_NAMESPACE, tenant, namespace),
        ],
    };
    let plaintexts = [
        infra_plaintext(&u.m, &ks, u.sek_generation, ausk_key_id, ausk_public)?,
        namespace_plaintext(&ks)?,
    ];
    let mut bodies = vec![u.raw.clone()];
    for (e, plain) in header.sections.iter().skip(1).zip(&plaintexts) {
        // SEAM-22 INV-KMS-31: each section key is fresh from the OS CSPRNG into the arena and dropped after use.
        let mut bk = u.arena.alloc().map_err(|e| e.to_string())?;
        bk.fill(|b| rng.fill(b))
            .ok_or("arena slot unavailable")?
            .map_err(|_| "system random failed".to_owned())?;
        bodies.push(seal_section_slots(
            &u.arr,
            &bk,
            &header.section_context(e),
            plain,
            &rng,
        )?);
    }
    // SEAM-15 OD-KEY-23: the AuSK signing key's state lives in aws-lc's heap; the signer owns it, so it is dropped
    // right after signing.
    let bundle = assemble_bundle(&mut header, &bodies, move |input| {
        let sig = ausk
            .sign(&rng, input)
            .map_err(|_| BundleEncodeError::new("bundle signing failed"))?;
        Ok(vec![RecordSignature {
            sig_alg: SigAlg::EcdsaP384Sha384,
            signer_key_id: ausk_key_id,
            signature: sig.as_ref().to_vec(),
        }])
    })
    .map_err(|e| e.to_string())?;
    publish_no_clobber(out, &bundle, 0o600)?;
    Ok(ExportReport {
        authority_id: header.authority_id,
        backup_id,
        sections: header.sections.len(),
        bytes: bundle.len(),
    })
}

/// What verify-bundle reports.
#[derive(Debug)]
struct VerifyReport {
    authority_id: Id16,
    backup_id: Id16,
    recovery_generation: u64,
    sections: usize,
}

fn read_bundle(path: &Path) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    File::open(path)
        .and_then(|f| f.take(BUNDLE_MAX + 1).read_to_end(&mut raw))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if raw.len() as u64 > BUNDLE_MAX {
        return Err("bundle larger than this tool reads".to_owned());
    }
    Ok(raw)
}

/// verify-bundle proper: the bundle bytes and the pinned AuSK public key only (no share, no ARR), through
/// `nv-stx-kms-core::backup::verify_bundle`.
fn verify_bundle_core(bytes: &[u8], ausk_public: &[u8]) -> Result<VerifyReport, String> {
    let v = verify_bundle(bytes, ausk_public).map_err(|e| e.to_string())?;
    Ok(VerifyReport {
        authority_id: v.header.authority_id,
        backup_id: v.header.backup_id,
        recovery_generation: v.header.recovery_generation,
        sections: v.header.sections.len(),
    })
}

/// Reads every `--share-fd` share (descriptors only, SEAM-22 INV-KMS-13).
fn read_shares(opts: &[(String, String)]) -> Result<Vec<Share>, String> {
    let mut shares = Vec::new();
    for (_, fd) in opts.iter().filter(|(o, _)| o == "share-fd") {
        let raw = read_fd_secret(fd, shamir::SHARE_LEN, shamir::SHARE_LEN)?;
        shares.push(
            Share::decode(raw.as_slice())
                .map_err(|e| format!("share on descriptor {fd}: {e:?}"))?,
        );
    }
    Ok(shares)
}

fn cmd_export(args: &[String]) -> u8 {
    let run = || -> Result<Result<ExportReport, String>, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["state-dir", "ausk-public", "share-fd", "out"])?;
        if !pos.is_empty() {
            return Err("export takes no positional arguments".to_owned());
        }
        let state_dir = PathBuf::from(one(&opts, "state-dir")?.ok_or("--state-dir is required")?);
        let public = fs::read(one(&opts, "ausk-public")?.ok_or("--ausk-public is required")?)
            .map_err(|e| format!("--ausk-public: {e}"))?;
        let out = PathBuf::from(one(&opts, "out")?.ok_or("--out is required")?);
        // publish_no_clobber syncs the parent directory, so a bare file name gets an explicit `./`.
        let out = if out.parent().is_none_or(|p| p.as_os_str().is_empty()) {
            Path::new(".").join(out)
        } else {
            out
        };
        let shares = read_shares(&opts)?;
        Ok(export_core(&state_dir, &public, &shares, &out))
    };
    match run() {
        Err(e) => {
            eprintln!("kms-feasibility export: {e}");
            EXIT_REFUSED
        }
        Ok(Err(e)) => {
            println!("export verdict=REFUSED reason={e}");
            EXIT_FOUND_OR_FAILED
        }
        Ok(Ok(r)) => {
            println!(
                "export authority={} backup_id={} sections={} bytes={} signatures=ecdsa-p384-sha384 \
                 custody={CUSTODY_DEV} development_boundary=true verdict=EXPORTED",
                hex16(&r.authority_id),
                hex16(&r.backup_id),
                r.sections,
                r.bytes
            );
            EXIT_OK
        }
    }
}

fn cmd_verify_bundle(args: &[String]) -> u8 {
    let run = || -> Result<Result<VerifyReport, String>, String> {
        let (opts, pos) = parse(args)?;
        known(&opts, &["in", "ausk-public"])?;
        if !pos.is_empty() {
            return Err("verify-bundle takes no positional arguments".to_owned());
        }
        let public = fs::read(one(&opts, "ausk-public")?.ok_or("--ausk-public is required")?)
            .map_err(|e| format!("--ausk-public: {e}"))?;
        let bundle = read_bundle(Path::new(one(&opts, "in")?.ok_or("--in is required")?))?;
        Ok(verify_bundle_core(&bundle, &public))
    };
    match run() {
        Err(e) => {
            eprintln!("kms-feasibility verify-bundle: {e}");
            EXIT_REFUSED
        }
        Ok(Err(e)) => {
            println!("verify-bundle verdict=REFUSED reason={e}");
            EXIT_FOUND_OR_FAILED
        }
        Ok(Ok(r)) => {
            println!(
                "verify-bundle authority={} backup_id={} recovery_generation={} sections={} \
                 signatures=ecdsa-p384-sha384 verdict=VERIFIED",
                hex16(&r.authority_id),
                hex16(&r.backup_id),
                r.recovery_generation,
                r.sections
            );
            EXIT_OK
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    use nv_stx_kms_core::backup::{
        GCM_NONCE_LEN, decode_signature_block, encode_signature_block, section_name,
    };
    use nv_stx_kms_core::hierarchy::NxkContext;
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            static N: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "kms-feasibility-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&p).unwrap();
            // private whatever the umask: bind_unix refuses a runtime directory writable by others
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
            TempDir(p)
        }
        fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let p = self.0.join(name);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&p, bytes).unwrap();
            p
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    struct Hit {
        form: String,
        start: usize,
        len: usize,
        hay: Vec<u8>,
    }
    struct Group {
        canary: Vec<u8>,
        hits: Vec<Hit>,
        misses: Vec<(String, Vec<u8>)>,
    }

    /// The independent reference's vectors (tools/fixture-ref/canary_scan_ref.py).
    fn vectors() -> Vec<Group> {
        let text = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/canary-scan-v1.txt"),
        )
        .unwrap();
        let mut groups: Vec<Group> = Vec::new();
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "canary" => groups.push(Group {
                    canary: unhex(f[1]),
                    hits: vec![],
                    misses: vec![],
                }),
                "hit" => groups.last_mut().unwrap().hits.push(Hit {
                    form: f[1].to_owned(),
                    start: f[2].parse().unwrap(),
                    len: f[3].parse().unwrap(),
                    hay: unhex(f[4]),
                }),
                "miss" => groups
                    .last_mut()
                    .unwrap()
                    .misses
                    .push((f[1].to_owned(), unhex(f[2]))),
                other => panic!("unknown vector line {other}"),
            }
        }
        assert_eq!(groups.len(), 2);
        groups
    }

    fn scan_bytes(canary: &[u8], data: &[u8], chunk: usize) -> BTreeSet<&'static str> {
        scan_reader(data, &patterns(canary), chunk).unwrap()
    }

    #[test]
    fn ct_kms_13_scanner_matches_the_reference_vectors() {
        let mut hits = 0;
        let mut misses = 0;
        for g in vectors() {
            let pats = patterns(&g.canary);
            for h in &g.hits {
                // The Rust pattern equals the reference's span (two independent derivations).
                let p = pats.iter().find(|p| p.name == h.form).unwrap();
                assert_eq!(
                    p.bytes.as_slice(),
                    &h.hay[h.start..h.start + h.len],
                    "pattern {}",
                    h.form
                );
                // PRESERVE: every reference form at every alignment is found, by name.
                assert!(
                    scan_bytes(&g.canary, &h.hay, CHUNK).contains(h.form.as_str()),
                    "hit {}",
                    h.form
                );
                hits += 1;
            }
            for (label, hay) in &g.misses {
                // DENY: near misses (one canary byte flipped) and noise report nothing.
                assert!(scan_bytes(&g.canary, hay, CHUNK).is_empty(), "miss {label}");
                misses += 1;
            }
        }
        // The reference file holds 26 hit and 20 miss lines; a truncated or emptied file fails here.
        assert_eq!((hits, misses), (26, 20));
    }

    #[test]
    fn ct_kms_13_scanner_finds_across_chunk_boundaries() {
        for g in vectors() {
            for h in &g.hits {
                // Straddle a 64 KiB boundary: the pattern starts before it and ends after it.
                let pad = CHUNK - h.start - h.len / 2;
                let mut data = vec![b'\n'; pad];
                data.extend_from_slice(&h.hay);
                assert!(
                    scan_bytes(&g.canary, &data, CHUNK).contains(h.form.as_str()),
                    "straddle {}",
                    h.form
                );
                // Paired: the same data inside one chunk.
                assert!(scan_bytes(&g.canary, &data, 2 * CHUNK).contains(h.form.as_str()));
                // And with tiny chunks, which exercises the carry on every read.
                assert!(
                    scan_bytes(&g.canary, &h.hay, 7).contains(h.form.as_str()),
                    "chunk 7 {}",
                    h.form
                );
            }
            for (label, hay) in &g.misses {
                let mut data = vec![b'\n'; CHUNK - hay.len() / 2];
                data.extend_from_slice(hay);
                assert!(
                    scan_bytes(&g.canary, &data, CHUNK).is_empty(),
                    "straddle miss {label}"
                );
                assert!(
                    scan_bytes(&g.canary, hay, 7).is_empty(),
                    "chunk 7 miss {label}"
                );
            }
        }
    }

    #[test]
    fn ct_kms_13_scan_verdicts() {
        let g = vectors().remove(0);
        let hex_hit = g.hits.iter().find(|h| h.form == "hex-lower").unwrap();
        let d = TempDir::new("verdict");
        d.file("state/clean.bin", b"nothing to see");
        let log = d.file("logs/kms.log", &hex_hit.hay);
        let file = d.file("state/planted.bin", &g.canary);
        let roots = vec![d.0.clone()];
        let mut r = Vec::new();
        // PRESERVE: planted canaries found, nothing else: CLEAN.
        assert_eq!(
            scan(
                &g.canary,
                &[log.clone(), file.clone()],
                &roots,
                CHUNK,
                &mut r
            ),
            Verdict::Clean
        );
        assert!(
            r.iter()
                .any(|l| l.starts_with("planted path=") && l.contains("hex-lower"))
        );
        // DENY: the canary outside a planted path: FOUND.
        r.clear();
        assert_eq!(
            scan(&g.canary, std::slice::from_ref(&log), &roots, CHUNK, &mut r),
            Verdict::Found
        );
        assert!(r.iter().any(|l| l.starts_with("found path=")
            && l.contains("planted.bin")
            && l.contains("raw")));
        // DENY: a planted path without the canary: NO_DATA.
        let empty = d.file("logs/empty.log", b"no canary here");
        r.clear();
        assert_eq!(
            scan(&g.canary, &[empty, file.clone()], &roots, CHUNK, &mut r),
            Verdict::NoData
        );
        // DENY: a planted path that was not scanned proves nothing: NO_DATA.
        let other = TempDir::new("outside");
        let outside = other.file("x.log", &g.canary);
        r.clear();
        assert_eq!(
            scan(&g.canary, &[outside, file], &roots, CHUNK, &mut r),
            Verdict::NoData
        );
        // No line ever carries the canary (raw or hex).
        let canary_hex = String::from_utf8(hex(&g.canary, false).to_vec()).unwrap();
        assert!(r.iter().all(|l| !l.contains(&canary_hex)));
    }

    #[test]
    fn inv_kms_13_argv_guard_refuses_secret_looking_arguments() {
        let hex64 = "ab".repeat(32);
        let b64 = "kdI6hwgRAwQPbPBZzF31zKhTu1yhrXPq44PZ8yN01DMPbzWm"; // a 33-byte share in base64, no '/'
        // DENY
        assert!(secret_looking(&hex64));
        assert!(secret_looking(&format!("--share={hex64}")));
        assert!(secret_looking(b64));
        assert!(secret_looking(&format!("--x={b64}")));
        assert!(secret_looking(&format!("/tmp/{b64}/y")));
        // PRESERVE
        for ok in [
            "scan",
            "--canary-fd",
            "3",
            "--planted=/var/lib/nv-stx/dev/kms/logs/kms.log",
            "/home/developer/src/nv-stx7/crates/nv-stx-kms-core/tests",
            "evidence/verification/2026/kms-svc-leaf-audit-seal.json",
            "PLANS/implementation/notes/WP-M0-16-impl-plan-tasks-1-3.md",
            &"ab".repeat(31),
        ] {
            assert!(!secret_looking(ok), "{ok}");
        }
    }

    #[test]
    fn inv_kms_13_secrets_come_from_descriptors_only() {
        let d = TempDir::new("fd");
        let p = d.file("canary", &[7u8; 33]);
        let f = File::open(&p).unwrap();
        let fd = f.as_raw_fd().to_string();
        // PRESERVE: a real descriptor yields the exact bytes.
        assert_eq!(
            read_fd_secret(&fd, CANARY_MIN, CANARY_MAX)
                .unwrap()
                .as_slice(),
            &[7u8; 33]
        );
        // DENY: an unknown descriptor, a non-number, a too-short and a too-long value.
        assert!(read_fd_secret("999999", CANARY_MIN, CANARY_MAX).is_err());
        assert!(read_fd_secret("three", CANARY_MIN, CANARY_MAX).is_err());
        let short = File::open(d.file("short", &[1u8; 15])).unwrap();
        assert!(read_fd_secret(&short.as_raw_fd().to_string(), CANARY_MIN, CANARY_MAX).is_err());
        let mut long = File::create(d.0.join("long")).unwrap();
        long.write_all(&vec![1u8; CANARY_MAX + 1]).unwrap();
        let long = File::open(d.0.join("long")).unwrap();
        assert!(read_fd_secret(&long.as_raw_fd().to_string(), CANARY_MIN, CANARY_MAX).is_err());
    }

    #[test]
    fn inv_kms_31_arena_refused_above_the_soft_limit() {
        // DENY: above the soft limit, refused before any mlock (rounded up to whole pages).
        assert!(arena_fits(2 << 20, 4096, Some(1 << 20)).is_err());
        assert!(arena_fits((1 << 20) + 1, 4096, Some(1 << 20)).is_err());
        // PRESERVE: within the limit, or unlimited.
        assert_eq!(arena_fits(1 << 20, 4096, Some(1 << 20)).unwrap(), 1 << 20);
        assert_eq!(arena_fits(1, 4096, None).unwrap(), 4096);
        // PRESERVE at the real limit: one page locks on this host.
        let page = rustix::param::page_size();
        let soft = rustix::process::getrlimit(rustix::process::Resource::Memlock).current;
        arena_fits(page, page, soft).unwrap();
        SecretArena::new(page, 32).unwrap();
    }

    fn all_pass(k: u8, n: u8) -> Vec<(&'static str, Clause)> {
        let clauses = ceremony(k, n).unwrap();
        for (name, c) in &clauses {
            assert!(!matches!(c, Clause::Fail(_)), "k={k} n={n} {name}: {c:?}");
        }
        clauses
    }

    #[test]
    fn ct_kms_14_ceremony_clauses_hold() {
        // 2-of-3 (the SEAM-22 §9 test set): every clause applies and passes.
        let c = all_pass(2, 3);
        assert!(c.iter().all(|(_, c)| *c == Clause::Pass), "{c:?}");
        assert_eq!(c.len(), 6);
        // 3-of-5 and the k = n = 1 development profile.
        let c = all_pass(3, 5);
        assert!(c.iter().all(|(_, c)| *c == Clause::Pass), "{c:?}");
        let c = all_pass(1, 1);
        assert!(
            c.iter()
                .any(|(n, c)| *n == "k_unseal" && *c == Clause::Pass)
        );
        // Production parameters below the floor are refused (k = 1 with n = 3).
        assert!(ceremony(1, 3).is_err());
    }

    // ---- slice 2: genesis and unseal across calls, through files

    fn share_file(d: &TempDir, name: &str) -> (PathBuf, File) {
        let p = d.0.join(name);
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .unwrap();
        (p, f)
    }

    struct Authority {
        state: TempDir,
        public: Vec<u8>,
        shares: Vec<Vec<u8>>,
    }

    fn make_authority(tag: &str, k: u8, n: u8, security_version: u32) -> Authority {
        let state = TempDir::new(tag);
        let params = if k == 1 && n == 1 {
            ShamirParams::development()
        } else {
            ShamirParams::production(k, n).unwrap()
        };
        let mut paths = Vec::new();
        let mut sinks = Vec::new();
        for i in 0..n {
            let (p, f) = share_file(&state, &format!("share-{i}"));
            paths.push(p);
            sinks.push(f);
        }
        let public_out = state.0.join("ausk.pub");
        genesis_core(&state.0, params, sinks, &public_out, security_version).unwrap();
        let shares = paths.iter().map(|p| fs::read(p).unwrap()).collect();
        Authority {
            public: fs::read(&public_out).unwrap(),
            shares,
            state,
        }
    }

    fn shares_of(a: &Authority, idx: &[usize]) -> Vec<Share> {
        idx.iter()
            .map(|&i| Share::decode(&a.shares[i]).unwrap())
            .collect()
    }

    const ARENA_CHILD_ENV: &str = "NVSTX_KMS_FEASIBILITY_ARENA_CHILD";

    /// Sets this process's soft `RLIMIT_MEMLOCK` (the hard limit stays; lowering needs no privilege).
    fn set_memlock(bytes: u64) {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        let hard = getrlimit(Resource::Memlock).maximum;
        setrlimit(
            Resource::Memlock,
            Rlimit {
                current: Some(bytes),
                maximum: hard,
            },
        )
        .expect("HARNESS: a soft memlock limit at or below the hard one needs no privilege");
    }

    /// DENY (SEAM-22 INV-KMS-31, run in a child process whose soft `RLIMIT_MEMLOCK` it lowers): with no lockable
    /// memory `genesis` refuses and writes no manifest, `unseal` and the store open refuse naming the mlock refusal,
    /// and `key-revoke` exits `EXIT_REFUSED`; with one page (ARR's arena locks, the SEK's does not) `unseal` still
    /// refuses; with two pages the store open (which also locks the local-software NRKs' arena) refuses. ALLOW: with
    /// two pages `unseal` succeeds, with three the store open.
    #[test]
    fn inv_kms_31_unseal_paths_refuse_without_locked_memory() {
        if std::env::var_os(ARENA_CHILD_ENV).is_none() {
            let module = module_path!();
            let test = format!(
                "{}::inv_kms_31_unseal_paths_refuse_without_locked_memory",
                module.split_once("::").map_or(module, |(_, rest)| rest)
            );
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &test, "--nocapture", "--test-threads", "1"])
                .env(ARENA_CHILD_ENV, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains("1 passed"),
                "child {test}: {}\n--- stdout\n{stdout}\n--- stderr\n{}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        let a = make_authority("arena", 1, 1, TOOL_SECURITY_VERSION);
        let inputs = TempDir::new("arena-in");
        let public = inputs.file("ausk.pub", &a.public);
        let share = inputs.file("share", &a.shares[0]);
        let m = read_manifest(&a.state.0).unwrap();
        let page = rustix::param::page_size();

        set_memlock(0);
        let fresh = TempDir::new("arena-genesis");
        let (_p, sink) = share_file(&fresh, "share-0");
        let e = genesis_core(
            &fresh.0,
            ShamirParams::development(),
            vec![sink],
            &fresh.0.join("ausk.pub"),
            TOOL_SECURITY_VERSION,
        )
        .unwrap_err();
        assert!(e.contains("mlock failed"), "{e}");
        assert!(
            !manifest_path(&fresh.0).exists(),
            "a refused genesis writes no manifest"
        );
        let e = unseal_core(&a.state.0, &a.public, &shares_of(&a, &[0])).unwrap_err();
        assert!(e.contains("mlock failed"), "{e}");
        let e = open_dev_store(&a.state.0, &m, &a.public, &shares_of(&a, &[0])).unwrap_err();
        assert!(e.contains("mlock failed"), "{e}");
        let f = File::open(&share).unwrap();
        let args: Vec<String> = vec![
            "--state-dir".into(),
            a.state.0.display().to_string(),
            "--version".into(),
            "1".into(),
            "--ausk-public".into(),
            public.display().to_string(),
            "--share-fd".into(),
            f.as_raw_fd().to_string(),
        ];
        assert_eq!(cmd_key_revoke(&args), EXIT_REFUSED);

        set_memlock(page as u64);
        drop(SecretArena::new(page, 32).expect("HARNESS: one page locks under a one-page limit"));
        let e = unseal_core(&a.state.0, &a.public, &shares_of(&a, &[0])).unwrap_err();
        assert!(e.contains("mlock failed"), "the SEK arena is refused: {e}");

        set_memlock(2 * page as u64);
        unseal_core(&a.state.0, &a.public, &shares_of(&a, &[0])).unwrap();
        // S4.14 CP-022: the genesis domain is local-software, so opening the store also locks the NRKs' arena (ARR
        // and the SEK, then the SEK, the NRKs and the AuSK). Under two pages the roots arena is refused and nothing
        // opens on unlocked memory; three pages open it.
        let e = open_dev_store(&a.state.0, &m, &a.public, &shares_of(&a, &[0])).unwrap_err();
        assert!(
            e.contains("mlock failed"),
            "the NRKs' arena is refused: {e}"
        );
        set_memlock(3 * page as u64);
        open_dev_store(&a.state.0, &m, &a.public, &shares_of(&a, &[0])).unwrap();
    }

    /// DENY: `key-revoke` while a running serve holds the store exits non-zero (`EXIT_REFUSED`, `NOT_REVOKED`) and the
    /// version stays active in the store and the key state, with no later retry; ALLOW: the same command commits once
    /// the store is free.
    #[test]
    fn ct_kms_06_refused_key_revoke_fails_and_revokes_nothing() {
        let a = make_authority("krheld", 1, 1, TOOL_SECURITY_VERSION);
        let inputs = TempDir::new("krheld-in");
        let public = inputs.file("ausk.pub", &a.public);
        let share = inputs.file("share", &a.shares[0]);
        let run = || {
            let f = File::open(&share).unwrap();
            let args: Vec<String> = vec![
                "--state-dir".into(),
                a.state.0.display().to_string(),
                "--version".into(),
                "1".into(),
                "--ausk-public".into(),
                public.display().to_string(),
                "--share-fd".into(),
                f.as_raw_fd().to_string(),
            ];
            cmd_key_revoke(&args)
        };
        let version_state = |s: &UnsealedStore| {
            let ks = read_key_state(&a.state.0).unwrap();
            let scope = NamespaceScope {
                tenant: TenantId::from_bytes(ks.ids[5].0).unwrap(),
                namespace: NamespaceId::from_bytes(ks.ids[6].0).unwrap(),
            };
            let key_id = KeyId::from_bytes(ks.ids[8].0).unwrap();
            let view = s.store.view(store_view_ctx(s)).unwrap();
            view.version(&scope, key_id, KeyVersion::new(1).unwrap())
                .unwrap()
                .state
        };
        let open = || {
            open_dev_store(
                &a.state.0,
                &read_manifest(&a.state.0).unwrap(),
                &a.public,
                &shares_of(&a, &[0]),
            )
            .unwrap()
        };
        {
            // a running serve holds the store
            let held = open();
            assert_eq!(run(), EXIT_REFUSED);
            assert_eq!(version_state(&held), KeyVersionState::Active);
        }
        // nothing landed later: the store and the key state still hold the version active
        assert_eq!(version_state(&open()), KeyVersionState::Active);
        assert_eq!(
            read_key_state(&a.state.0).unwrap().versions,
            vec![KeyVersionState::Active]
        );
        // ALLOW: with the store free the same command commits
        assert_eq!(run(), EXIT_OK);
        assert_eq!(version_state(&open()), KeyVersionState::Revoked);
        assert_eq!(
            read_key_state(&a.state.0).unwrap().versions,
            vec![KeyVersionState::Revoked]
        );
    }

    #[test]
    fn ct_kms_14_genesis_then_unseal_across_calls() {
        let a = make_authority("g23", 2, 3, TOOL_SECURITY_VERSION);
        assert_eq!(a.public.len(), 97);
        assert!(a.shares.iter().all(|s| s.len() == shamir::SHARE_LEN));
        // No secret in the state directory: only the manifest, which is non-secret by design (SEAM-22 §3.14).
        let listed: Vec<String> = fs::read_dir(a.state.0.join("unseal"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            listed,
            vec!["manifest.v1".to_owned()],
            "no temporary file is left"
        );
        // PRESERVE: any two shares unseal.
        for pair in [[0, 1], [0, 2], [1, 2]] {
            let r = unseal_core(&a.state.0, &a.public, &shares_of(&a, &pair)).unwrap();
            assert_eq!(
                (r.threshold, r.share_count, r.epoch, r.recovery_generation),
                (2, 3, 1, 1)
            );
            assert!(r.rejected.is_empty());
        }
        // PRESERVE: three shares with one corrupted unseal, and the corrupted share is attributed by its x.
        let mut bad = a.shares[0].clone();
        bad[5] ^= 1;
        let mut set = vec![Share::decode(&bad).unwrap()];
        set.extend(shares_of(&a, &[1, 2]));
        let r = unseal_core(&a.state.0, &a.public, &set).unwrap();
        assert_eq!(r.rejected, vec![a.shares[0][0]]);
        // DENY: one share is not enough.
        assert!(unseal_core(&a.state.0, &a.public, &shares_of(&a, &[0])).is_err());
        // DENY: a share from another authority cannot complete this one.
        let b = make_authority("g23b", 2, 3, TOOL_SECURITY_VERSION);
        let mut mixed = shares_of(&a, &[0]);
        mixed.extend(shares_of(&b, &[1]));
        assert!(unseal_core(&a.state.0, &a.public, &mixed).is_err());
    }

    #[test]
    fn inv_kms_29_unseal_refuses_a_tampered_or_foreign_manifest_and_a_higher_floor() {
        let a = make_authority("tamper", 2, 3, TOOL_SECURITY_VERSION);
        let path = manifest_path(&a.state.0);
        let good = fs::read(&path).unwrap();
        // DENY: one flipped byte in the body (inside the epoch field) or in the signature is refused.
        for at in [22usize, good.len() - 3] {
            let mut t = good.clone();
            t[at] ^= 1;
            fs::write(&path, &t).unwrap();
            assert!(
                unseal_core(&a.state.0, &a.public, &shares_of(&a, &[0, 1])).is_err(),
                "byte {at}"
            );
        }
        fs::write(&path, &good).unwrap();
        // DENY: another authority's AuSK public key; PRESERVE: the right one.
        let b = make_authority("tamper-b", 2, 3, TOOL_SECURITY_VERSION);
        assert!(unseal_core(&a.state.0, &b.public, &shares_of(&a, &[0, 1])).is_err());
        assert!(unseal_core(&a.state.0, &a.public, &shares_of(&a, &[0, 1])).is_ok());
        // DENY: a manifest signed with a release floor above this tool.
        let high = make_authority("floor", 2, 3, TOOL_SECURITY_VERSION + 1);
        let e = unseal_core(&high.state.0, &high.public, &shares_of(&high, &[0, 1])).unwrap_err();
        assert!(e.contains("release floor"), "{e}");
    }

    #[test]
    fn genesis_never_replaces_a_manifest_and_development_is_one_of_one() {
        let a = make_authority("noclobber", 1, 1, TOOL_SECURITY_VERSION);
        let path = manifest_path(&a.state.0);
        let before = fs::read(&path).unwrap();
        let (_, sink) = share_file(&a.state, "again");
        let e = genesis_core(
            &a.state.0,
            ShamirParams::development(),
            vec![sink],
            &a.state.0.join("ausk2.pub"),
            TOOL_SECURITY_VERSION,
        )
        .unwrap_err();
        assert!(e.contains("never replaces"), "{e}");
        assert_eq!(
            fs::read(&path).unwrap(),
            before,
            "the manifest is unchanged"
        );
        // PRESERVE: the 1-of-1 development authority unseals with its single share.
        assert!(unseal_core(&a.state.0, &a.public, &shares_of(&a, &[0])).is_ok());
    }

    #[test]
    fn ex_m0_13_genesis_wipe_restore_unseal() {
        let a = make_authority("wr", 2, 3, TOOL_SECURITY_VERSION);
        let path = manifest_path(&a.state.0);
        let (_off, copy) = copy_off(&a);
        assert_eq!(wipe_core(&a.state.0, &copy, &a.public).unwrap(), 1);
        assert!(!a.state.0.join("unseal").exists());
        assert!(a.state.0.exists(), "the state directory itself is kept");
        // DENY: after the wipe nothing unseals, even with k shares.
        assert!(unseal_core(&a.state.0, &a.public, &shares_of(&a, &[0, 1])).is_err());
        // PRESERVE: restore from the copy, then k shares unseal.
        let m = restore_core(&a.state.0, &copy, &a.public).unwrap();
        assert_eq!((m.threshold, m.share_count, m.epoch), (2, 3, 1));
        assert_eq!(fs::read(&path).unwrap(), fs::read(&copy).unwrap());
        assert!(unseal_core(&a.state.0, &a.public, &shares_of(&a, &[1, 2])).is_ok());
        // DENY: restore never replaces an existing manifest.
        let e = restore_core(&a.state.0, &copy, &a.public).unwrap_err();
        assert!(e.contains("never replaces"), "{e}");
    }

    #[test]
    fn restore_refuses_a_tampered_copy_or_a_foreign_key_and_writes_nothing() {
        let a = make_authority("rd", 2, 3, TOOL_SECURITY_VERSION);
        let b = make_authority("rd-b", 2, 3, TOOL_SECURITY_VERSION);
        let good = fs::read(manifest_path(&a.state.0)).unwrap();
        let off_card = TempDir::new("rd-copy");
        let (_off, copy) = copy_off(&a);
        wipe_core(&a.state.0, &copy, &a.public).unwrap();
        // DENY: one flipped byte in the body or in the signature.
        for at in [22usize, good.len() - 3] {
            let mut t = good.clone();
            t[at] ^= 1;
            let p = off_card.file(&format!("t{at}"), &t);
            assert!(
                restore_core(&a.state.0, &p, &a.public).is_err(),
                "byte {at}"
            );
        }
        // DENY: another authority's AuSK public key.
        let p = off_card.file("good", &good);
        assert!(restore_core(&a.state.0, &p, &b.public).is_err());
        // DENY: a manifest with a release floor above this tool.
        let high = make_authority("rd-floor", 2, 3, TOOL_SECURITY_VERSION + 1);
        let hp = off_card.file("high", &fs::read(manifest_path(&high.state.0)).unwrap());
        let e = restore_core(&a.state.0, &hp, &high.public).unwrap_err();
        assert!(e.contains("release floor"), "{e}");
        assert!(
            !manifest_path(&a.state.0).exists(),
            "no refused copy was written"
        );
        // PRESERVE: the untouched copy under the right key restores.
        assert!(restore_core(&a.state.0, &p, &a.public).is_ok());
    }

    #[test]
    fn wipe_refuses_a_directory_this_tool_did_not_write() {
        // DENY: no unseal directory; an unseal directory with no manifest; a foreign entry beside the manifest.
        let a = make_authority("wipe-foreign", 1, 1, TOOL_SECURITY_VERSION);
        let (_off, copy) = copy_off(&a);
        let d = TempDir::new("wipe-empty");
        assert!(wipe_core(&d.0, &copy, &a.public).is_err());
        fs::create_dir(d.0.join("unseal")).unwrap();
        assert!(wipe_core(&d.0, &copy, &a.public).is_err());
        a.state.file("unseal/other", b"x");
        let e = wipe_core(&a.state.0, &copy, &a.public).unwrap_err();
        assert!(e.contains("nothing removed"), "{e}");
        assert!(manifest_path(&a.state.0).exists(), "the manifest is kept");
        // PRESERVE: once the foreign entry is gone, wipe removes the manifest and the leftover temporary name.
        fs::remove_file(a.state.0.join("unseal/other")).unwrap();
        a.state.file("unseal/manifest.tmp", b"partial");
        assert_eq!(wipe_core(&a.state.0, &copy, &a.public).unwrap(), 2);
    }

    /// A copy of the live manifest held outside the state directory, as fetched off the card.
    fn copy_off(a: &Authority) -> (TempDir, PathBuf) {
        let off = TempDir::new("off-card");
        let p = off.file(
            "manifest.copy",
            &fs::read(manifest_path(&a.state.0)).unwrap(),
        );
        (off, p)
    }

    #[test]
    fn wipe_refuses_without_a_verified_matching_copy_and_removes_nothing() {
        let a = make_authority("wg", 2, 3, TOOL_SECURITY_VERSION);
        let b = make_authority("wg-b", 2, 3, TOOL_SECURITY_VERSION);
        let live = manifest_path(&a.state.0);
        let before = fs::read(&live).unwrap();
        let (off, copy) = copy_off(&a);
        let (_off_b, copy_b) = copy_off(&b);
        let mut flipped = before.clone();
        let at = flipped.len() - 3;
        flipped[at] ^= 1;
        let cases: Vec<(&str, PathBuf, &[u8])> = vec![
            // a missing copy
            ("missing", off.0.join("absent"), &a.public),
            // a copy that does not verify (one flipped signature byte)
            ("unverifiable", off.file("flipped", &flipped), &a.public),
            // a verified copy under the wrong pinned key
            ("foreign key", copy.clone(), &b.public),
            // a valid, verified manifest that is not this one (another authority's, under its own key)
            ("mismatched", copy_b, &b.public),
            // the live manifest itself is no copy
            ("itself", live.clone(), &a.public),
        ];
        for (what, p, key) in cases {
            let e = wipe_core(&a.state.0, &p, key).unwrap_err();
            assert!(e.contains("nothing removed"), "{what}: {e}");
            assert_eq!(fs::read(&live).unwrap(), before, "{what}: manifest kept");
        }
        // PRESERVE: the verified, byte-identical copy lets the wipe proceed.
        assert_eq!(wipe_core(&a.state.0, &copy, &a.public).unwrap(), 1);
        assert!(!live.exists());
    }

    #[test]
    fn publish_no_clobber_never_replaces_and_leaves_no_temporary() {
        let d = TempDir::new("publish");
        let p = d.0.join("doc");
        // PRESERVE: a new path is published with the bytes and the requested mode, with no temporary left.
        publish_no_clobber(&p, b"first", 0o600).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"first");
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!p.with_extension("tmp").exists());
        // DENY: an existing path is never replaced (the publish itself refuses, independent of any caller check).
        assert!(publish_no_clobber(&p, b"second", 0o600).is_err());
        assert_eq!(fs::read(&p).unwrap(), b"first");
        assert!(!p.with_extension("tmp").exists());
    }

    #[test]
    fn inv_kms_13_share_sinks_refuse_terminals_and_readable_files() {
        let d = TempDir::new("sink");
        // DENY: stdin, stdout and stderr; a group- or world-readable file.
        for fd in ["0", "1", "2"] {
            assert!(share_sink(fd).is_err());
        }
        let p = d.0.join("loose");
        let loose = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&p)
            .unwrap();
        assert!(share_sink(&loose.as_raw_fd().to_string()).is_err());
        // PRESERVE: a 0600 file.
        let (_, tight) = share_file(&d, "tight");
        assert!(share_sink(&tight.as_raw_fd().to_string()).is_ok());
    }

    // ---- task 3 (a): lease over kms.local

    const fn ids(euid: u32, overflow: u32) -> ProcessIds {
        ProcessIds { euid, overflow }
    }

    fn socket_of(a: &Authority) -> PathBuf {
        a.state.0.join("kms").join(KMS_LOCAL_FILE)
    }

    fn lease(a: &Authority, version: Option<u64>, own: ProcessIds) -> Result<LeaseRun, LeaseError> {
        lease_core(
            &a.state.0,
            &a.public,
            &socket_of(a),
            Separation::Host,
            version,
            own,
        )
    }

    fn me() -> ProcessIds {
        proc_ids::current().unwrap()
    }

    #[track_caller]
    fn granted_record(r: &LeaseRun) -> &LeaseRecord {
        match &r.answer {
            LeaseAnswer::Granted { record, .. } => record,
            other => panic!("expected a grant, got {other:?}"),
        }
    }

    /// SEAM-13 INV-ID-58 through the pure owner-rule seam with injected ids (as lb's `check_peer` and storage's
    /// `admit_peer` tests): DENY another uid and any peer under an unmapped view; PRESERVE the process's own uid.
    #[test]
    fn inv_id_58_kms_local_peer_of_another_uid_is_refused() {
        let e = admit_peer_uid(1001, ids(1000, 65_534)).unwrap_err();
        assert!(e.contains("not this process's uid"), "{e}");
        assert!(
            admit_peer_uid(0, ids(1000, 65_534)).is_err(),
            "root is not the owner either"
        );
        let e = admit_peer_uid(65_534, ids(65_534, 65_534)).unwrap_err();
        assert!(e.contains("unmapped"), "{e}");
        assert!(admit_peer_uid(1000, ids(1000, 65_534)).is_ok());
    }

    /// The same rule at the socket: a process whose (simulated) uid is not the connecting peer's refuses it before
    /// reading anything, so the client never gets an answer; with the real ids the same state is granted.
    #[test]
    fn inv_id_58_kms_local_refuses_a_foreign_peer_before_any_request() {
        let a = make_authority("lpeer", 1, 1, TOOL_SECURITY_VERSION);
        let real = me();
        let other = ids(real.euid.wrapping_add(1), real.overflow);
        match lease(&a, None, other) {
            Err(LeaseError::PeerRefused(why)) => assert!(
                why.contains("not this process's uid") || why.contains("unmapped"),
                "{why}"
            ),
            other => panic!("expected the peer to be refused, got {other:?}"),
        }
        assert!(
            !socket_of(&a).exists(),
            "the socket is removed after the run"
        );
        assert!(lease(&a, None, real).is_ok());
    }

    /// ALLOW: the owner asks over the `kms-mtls-v1` session and gets a grant computed from what genesis persisted: the
    /// manifest's authority and epoch, the key state's version 1 and revocation sequence.
    #[test]
    fn ct_kms_06_kms_local_owner_is_granted_from_the_persisted_state() {
        let a = make_authority("lgrant", 1, 1, TOOL_SECURITY_VERSION);
        let m = read_manifest(&a.state.0).unwrap();
        let ks = read_key_state(&a.state.0).unwrap();
        let r = lease(&a, None, me()).unwrap();
        let rec = granted_record(&r);
        assert_eq!(rec.key.authority().as_bytes(), &m.authority_id.0);
        assert_eq!(rec.key.key_id().as_bytes(), &ks.ids[8].0);
        assert_eq!(rec.key.version().get(), 1);
        assert_eq!(rec.issued.term(), u64::from(m.epoch));
        assert_eq!(rec.revocation_seq_at_issue, RevocationSeq(0));
        assert_eq!(rec.ttl_ms, ASK_TTL_MS);
        assert_eq!(rec.recipient.role, KmsClientRole::Storage);
        assert_eq!(rec.ops, KeyOps::WRAP.union(KeyOps::UNWRAP));
        // the session the decision read is the pinned profile, negotiated over the socket
        assert_eq!(
            (
                r.negotiated.tls_version,
                r.negotiated.cipher_suite,
                r.negotiated.kx_group
            ),
            (0x0304, 0x1302, 0x11EC)
        );
        // the socket directory is private and the socket is gone after the run
        let dir = fs::symlink_metadata(a.state.0.join("kms")).unwrap();
        assert_eq!(dir.permissions().mode() & 0o7777, 0o700);
        assert_eq!(kms_local_spec().socket_mode, Some(0o600));
        assert!(!socket_of(&a).exists());
        // the key state is owner-only and holds no secret beside the manifest
        let st = fs::metadata(key_state_path(&a.state.0)).unwrap();
        assert_eq!(st.permissions().mode() & 0o777, 0o600);
    }

    /// DENY from state: after a persisted revocation the same request is `KEY_REVOKED` at row 6, `current` finds no
    /// active version, an unknown version is unavailable, and a second revocation is refused; PRESERVE: the grant
    /// before it.
    #[test]
    fn ct_kms_06_kms_local_decision_follows_a_persisted_revocation() {
        let a = make_authority("lrevoke", 1, 1, TOOL_SECURITY_VERSION);
        assert_eq!(
            granted_record(&lease(&a, Some(1), me()).unwrap())
                .key
                .version()
                .get(),
            1
        );
        // DENY: fewer than k shares open no store, so nothing is revoked; and a store held open (a running serve)
        // refuses the write, which is reported, never applied to the key state alone
        let e = revoke_core(&a.state.0, &a.public, &[], 1).unwrap_err();
        assert!(e.contains("shares refused"), "{e}");
        {
            let held = open_dev_store(
                &a.state.0,
                &read_manifest(&a.state.0).unwrap(),
                &a.public,
                &shares_of(&a, &[0]),
            )
            .unwrap();
            assert!(revoke_core(&a.state.0, &a.public, &shares_of(&a, &[0]), 1).is_err());
            drop(held);
        }
        assert_eq!(
            read_key_state(&a.state.0).unwrap().versions,
            vec![KeyVersionState::Active],
            "a refused revocation changes nothing"
        );
        let (ks, seq) = revoke_core(&a.state.0, &a.public, &shares_of(&a, &[0]), 1).unwrap();
        assert_eq!(ks.revocation_seq, 1);
        assert_eq!(seq, RevocationSeq(1));
        assert_eq!(
            read_key_state(&a.state.0).unwrap(),
            ks,
            "the revocation is persisted"
        );
        // the store, which `nv-stx-kms serve` decides over, holds the revocation too
        {
            let s = open_dev_store(
                &a.state.0,
                &read_manifest(&a.state.0).unwrap(),
                &a.public,
                &shares_of(&a, &[0]),
            )
            .unwrap();
            let view = s.store.view(store_view_ctx(&s)).unwrap();
            let scope = NamespaceScope {
                tenant: TenantId::from_bytes(ks.ids[5].0).unwrap(),
                namespace: NamespaceId::from_bytes(ks.ids[6].0).unwrap(),
            };
            let key_id = KeyId::from_bytes(ks.ids[8].0).unwrap();
            assert_eq!(
                view.version(&scope, key_id, KeyVersion::new(1).unwrap())
                    .unwrap()
                    .state,
                KeyVersionState::Revoked
            );
            assert_eq!(view.revocation_seq(), RevocationSeq(1));
        }
        // DENY: a second revocation of the same version is refused by the store
        assert!(revoke_core(&a.state.0, &a.public, &shares_of(&a, &[0]), 1).is_err());
        let denied = |v| match lease(&a, v, me()).unwrap().answer {
            LeaseAnswer::Denied { status, row } => (status, row),
            other => panic!("expected a refusal, got {other:?}"),
        };
        assert_eq!(
            denied(Some(1)),
            (KeyStatus::KeyRevoked, DenyRow::KeyVersion)
        );
        assert_eq!(
            denied(None),
            (KeyStatus::KeyUnavailable, DenyRow::KeyVersion)
        );
        assert_eq!(
            denied(Some(2)),
            (KeyStatus::KeyUnavailable, DenyRow::KeyVersion)
        );
        assert!(revoke_version(&a.state.0, 1).is_err());
        assert!(revoke_version(&a.state.0, 2).is_err());
        // DENY: another authority's key state beside this manifest is refused, never merged
        let b = make_authority("lrevoke-b", 1, 1, TOOL_SECURITY_VERSION);
        fs::copy(key_state_path(&b.state.0), key_state_path(&a.state.0)).unwrap();
        match lease(&a, None, me()) {
            Err(LeaseError::Failed(e)) => assert!(e.contains("another authority"), "{e}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        // DENY: the manifest under another authority's AuSK key
        let wrong = lease_core(
            &b.state.0,
            &a.public,
            &socket_of(&b),
            Separation::Host,
            None,
            me(),
        );
        assert!(matches!(wrong, Err(LeaseError::Failed(e)) if e.contains("signature")));
    }

    /// The socket directory: created 0700, or an existing 0700 directory; DENY a looser directory, a symlink to a
    /// private directory, and another file name.
    #[test]
    fn inv_net_40_kms_local_socket_directory_is_private_and_never_followed() {
        let d = TempDir::new("ldir");
        let fresh = d.0.join("kms").join(KMS_LOCAL_FILE);
        assert_eq!(
            prepare_socket_dir(&fresh).unwrap(),
            d.0,
            "bind_unix starts at the runtime directory"
        );
        assert!(
            prepare_socket_dir(&fresh).is_ok(),
            "an existing 0700 directory"
        );
        let loose = d.0.join("loose").join("kms");
        fs::create_dir_all(&loose).unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(prepare_socket_dir(&loose.join(KMS_LOCAL_FILE)).is_err());
        // DENY: `kms` itself a symlink to a private directory.
        let r3 = d.0.join("r3");
        fs::create_dir(&r3).unwrap();
        std::os::unix::fs::symlink(d.0.join("kms"), r3.join("kms")).unwrap();
        assert!(prepare_socket_dir(&r3.join("kms").join(KMS_LOCAL_FILE)).is_err());
        assert!(prepare_socket_dir(&d.0.join("kms").join("other.sock")).is_err());
        assert!(
            prepare_socket_dir(&d.0.join("other").join(KMS_LOCAL_FILE)).is_err(),
            "not the product's depth"
        );
        assert!(
            prepare_socket_dir(Path::new("kms/local.sock")).is_err(),
            "relative"
        );
    }

    /// DENY: a symlinked runtime directory (an ancestor of `kms/`) is refused and nothing is created through it, by
    /// the directory step and by `bind_unix`; PRESERVE: the same layout through the real directory binds.
    #[test]
    fn inv_net_40_kms_local_symlinked_ancestor_is_refused_and_never_followed() {
        let d = TempDir::new("lanc");
        let real = d.0.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        let link = d.0.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let via_link = link.join(KMS_LOCAL_REL);
        let e = prepare_socket_dir(&via_link).unwrap_err();
        assert!(e.contains("not a symlink"), "{e}");
        assert!(
            !real.join(KMS_LOCAL_DIR).exists(),
            "no directory was created through the symlink"
        );
        // bind_unix alone also refuses the symlinked runtime directory.
        let bound = bind_unix(
            &kms_local_spec(),
            &BindPlan::Unix {
                path: KMS_LOCAL_REL,
            },
            &link,
            None,
        );
        assert!(bound.is_err());
        // PRESERVE: through the real directory the socket binds 0600.
        let runtime = prepare_socket_dir(&real.join(KMS_LOCAL_REL)).unwrap();
        let l = bind_unix(
            &kms_local_spec(),
            &BindPlan::Unix {
                path: KMS_LOCAL_REL,
            },
            &runtime,
            None,
        )
        .unwrap();
        let mode = fs::symlink_metadata(l.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    /// DENY: a leftover key-state directory makes genesis refuse before any share, trust anchor or manifest is
    /// written; PRESERVE: once it is gone, genesis completes.
    #[test]
    fn genesis_refuses_a_leftover_key_state_before_writing_anything() {
        let state = TempDir::new("gleft");
        let key_dir = key_state_path(&state.0).parent().unwrap().to_path_buf();
        fs::create_dir_all(&key_dir).unwrap();
        let (sp, sink) = share_file(&state, "share-0");
        let public = state.0.join("ausk.pub");
        let e = genesis_core(
            &state.0,
            ShamirParams::development(),
            vec![sink],
            &public,
            TOOL_SECURITY_VERSION,
        )
        .unwrap_err();
        assert!(e.contains("writes nothing"), "{e}");
        assert!(fs::read(&sp).unwrap().is_empty(), "no share was written");
        assert!(!public.exists() && !manifest_path(&state.0).exists());
        fs::remove_dir(&key_dir).unwrap();
        let (_, sink) = share_file(&state, "share-1");
        assert!(
            genesis_core(
                &state.0,
                ShamirParams::development(),
                vec![sink],
                &public,
                TOOL_SECURITY_VERSION,
            )
            .is_ok()
        );
    }

    /// DENY: a leftover state-store directory makes genesis refuse before any share, trust anchor, manifest or key
    /// state is written, and the directory's content is untouched; PRESERVE: once it is gone, genesis completes.
    #[test]
    fn genesis_refuses_a_leftover_state_store_before_writing_anything() {
        let state = TempDir::new("gstore");
        let dir = store_dir(&state.0);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("marker"), b"earlier authority").unwrap();
        let (sp, sink) = share_file(&state, "share-0");
        let public = state.0.join("ausk.pub");
        let e = genesis_core(
            &state.0,
            ShamirParams::development(),
            vec![sink],
            &public,
            TOOL_SECURITY_VERSION,
        )
        .unwrap_err();
        assert!(e.contains("writes nothing"), "{e}");
        assert!(fs::read(&sp).unwrap().is_empty(), "no share was written");
        assert!(!public.exists() && !manifest_path(&state.0).exists());
        assert!(!key_state_path(&state.0).exists());
        assert!(!dir.join(nv_stx_kms_core::state::store::STORE_FILE).exists());
        assert_eq!(fs::read(dir.join("marker")).unwrap(), b"earlier authority");
        fs::remove_dir_all(&dir).unwrap();
        let (_, sink) = share_file(&state, "share-1");
        assert!(
            genesis_core(
                &state.0,
                ShamirParams::development(),
                vec![sink],
                &public,
                TOOL_SECURITY_VERSION,
            )
            .is_ok()
        );
    }

    /// ALLOW: genesis creates the state store (0700 directory) that opens with k shares and holds the development
    /// facts serve decides over: this authority, its key domain `Active`, the pool-only policy, the recipient's
    /// assignment, a fresh feed and version 1 `Active` (serve's grant over it is `nv-stx-kms`'s end-to-end test).
    /// DENY: fewer than k shares, or another authority's AuSK key, open nothing.
    #[test]
    fn genesis_creates_the_state_store_serve_reads() {
        let a = make_authority("gstate", 2, 3, TOOL_SECURITY_VERSION);
        let dir = fs::symlink_metadata(store_dir(&a.state.0)).unwrap();
        assert!(dir.is_dir());
        assert_eq!(dir.permissions().mode() & 0o7777, 0o700);
        let m = read_manifest(&a.state.0).unwrap();
        let e = open_dev_store(&a.state.0, &m, &a.public, &shares_of(&a, &[0])).unwrap_err();
        assert!(e.contains("shares refused"), "{e}");
        let b = make_authority("gstate-b", 2, 3, TOOL_SECURITY_VERSION);
        assert!(open_dev_store(&a.state.0, &m, &b.public, &shares_of(&a, &[0, 1])).is_err());
        let s = open_dev_store(&a.state.0, &m, &a.public, &shares_of(&a, &[1, 2])).unwrap();
        assert_eq!(
            s.applied.commit_index(),
            13,
            "genesis wrote thirteen entries (S4.15 MV-a: five for metadata-value)"
        );
        let ks = read_key_state(&a.state.0).unwrap();
        let [
            authority,
            member,
            node,
            instance,
            admission,
            tenant,
            namespace,
            sd,
            key,
        ] = ks.ids;
        assert_eq!(s.applied.member_id().as_bytes(), &member.0);
        let view = s.store.view(store_view_ctx(&s)).unwrap();
        let rec = view.authority_record().unwrap().unwrap();
        assert_eq!(rec.authority_id.as_bytes(), &authority.0);
        assert_eq!((rec.officers.threshold, rec.officers.share_count), (2, 3));
        let scope = NamespaceScope {
            tenant: TenantId::from_bytes(tenant.0).unwrap(),
            namespace: NamespaceId::from_bytes(namespace.0).unwrap(),
        };
        let domain = KeyDomain::new(
            scope,
            Some(SecurityDomainId::from_bytes(sd.0).unwrap()),
            KeyPurpose::ObjectRecord,
        )
        .unwrap();
        assert_eq!(view.domain(&scope).unwrap().state, DomainState::Active);
        let policy = view.policy(&domain).unwrap();
        assert_eq!(policy.modes, vec![ReleaseMode::PrewrappedPool]);
        assert_eq!(policy.max_ttl_ms, DEV_MAX_TTL_MS);
        let current = view.current_version(&domain).unwrap();
        assert_eq!(current.key.key_id().as_bytes(), &key.0);
        assert_eq!(current.key.version().get(), 1);
        assert_eq!(current.state, KeyVersionState::Active);
        let recipient = Recipient {
            node_id: NodeId::from_bytes(node.0).unwrap(),
            admitted_role: ServiceRole::Storage,
            role: KmsClientRole::Storage,
            instance_id: InstanceId::from_bytes(instance.0).unwrap(),
            instance_generation: InstanceGeneration::new(1).unwrap(),
            admission_id: AdmissionId::from_bytes(admission.0).unwrap(),
            client_spki_sha256: [5; 32],
        };
        assert!(view.instance_assigned(&scope, &recipient));
        assert!(!view.admission_floored(recipient.admission_id));
        // S4.15 MV-a: the metadata-value domain's policy, KEK and working key; the working key opens under the KEK
        // (itself opened under the unsealed NRK) to 32 bytes, and the KEK's own form does not open as a working key
        let mv = KeyDomain::new(scope, None, KeyPurpose::MetadataValue).unwrap();
        let mv_policy = view.policy(&mv).unwrap();
        assert_eq!(mv_policy.modes, vec![ReleaseMode::LeasedWorkingKey]);
        assert!(mv_policy.export_permitted);
        assert_eq!(
            mv_policy.allowed_roles,
            vec![(KmsClientRole::Storage, KeyOps::SEAL.union(KeyOps::OPEN))]
        );
        // the domain's current version is its working key's (a KEK lineage and one working-key lineage below it)
        let wk = view.current_version(&mv).unwrap();
        assert_eq!(
            (wk.key.version().get(), wk.state),
            (1, KeyVersionState::Active)
        );
        let wk_rec = view
            .version_record(&scope, wk.key.key_id(), wk.key.version())
            .unwrap()
            .unwrap();
        let kek = wk_rec.wrapped_under.unwrap();
        assert_ne!(kek.key_id(), wk.key.key_id());
        assert_eq!(kek.domain(), &mv);
        let kek_lineage = view.lineage(&scope, kek.key_id()).unwrap().unwrap();
        assert_eq!(
            (kek_lineage.class, kek_lineage.current_active),
            (KeyClass::Kek, Some(kek.version()))
        );
        let kek_rec = view
            .version_record(&scope, kek.key_id(), kek.version())
            .unwrap()
            .unwrap();
        let (nrk_ref, nrk) = s.roots.nrk_slot(&scope).unwrap();
        let (
            KeyMaterialRef::Software { blob: kek_blob },
            KeyMaterialRef::Software { blob: wk_blob },
        ) = (&kek_rec.material, &wk_rec.material)
        else {
            panic!("software material");
        };
        let kek_bytes = nrk
            .expose(|n| {
                let n: &[u8; KEY_LEN] = n.try_into().unwrap();
                kwp_ctx_v1_unwrap(
                    n,
                    &nv_stx_kms_core::custody::kek_wrap_context(&kek, nrk_ref),
                    kek_blob,
                )
                .unwrap()
            })
            .unwrap();
        let k: &[u8; KEY_LEN] = kek_bytes.as_slice().try_into().unwrap();
        let wctx = nv_stx_kms_core::custody::working_key_wrap_context(&wk.key, &kek);
        assert_eq!(kwp_ctx_v1_unwrap(k, &wctx, wk_blob).unwrap().len(), KEY_LEN);
        assert!(kwp_ctx_v1_unwrap(k, &wctx, kek_blob).is_err());
        assert!(view.fault().is_none());
        assert_eq!(s.store.lease_count().unwrap(), 0);
    }

    fn store_view_ctx(s: &UnsealedStore) -> nv_stx_kms_core::state::ViewContext {
        nv_stx_kms_core::state::ViewContext {
            entry: dev_entry(
                &s.applied,
                s.applied.commit_index() + 1,
                NodeId::from_bytes([1; 16]).unwrap(),
            )
            .unwrap(),
            audit_tier: AuditReserveTier::Normal,
        }
    }

    /// S4.14 CP-022: genesis (the colocated development profile) creates a `local-software` domain with its roots, and
    /// version 1 is a KEK wrapped under the NRK. ALLOW: `material-check` unseals with k shares and v1 opens under the
    /// NRK (MATERIAL_OK) and unseal holds the namespace's NRK. DENY: too few shares open nothing;
    /// a Software row that does not open, or two equal KEKs, fail the verdict.
    #[test]
    fn genesis_writes_a_local_software_kek_that_material_check_opens() {
        let a = make_authority("gmaterial", 2, 3, TOOL_SECURITY_VERSION);
        let (current, rows) =
            material_core(&a.state.0, &a.public, &shares_of(&a, &[0, 2])).unwrap();
        assert_eq!(current, 1);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].software && rows[0].kek_digest.is_some());
        assert!(material_ok(current, &rows));
        // the store side: v1's material is Software under the domain's NRK, and the roots record exists
        let m = read_manifest(&a.state.0).unwrap();
        let s = open_dev_store(&a.state.0, &m, &a.public, &shares_of(&a, &[1, 2])).unwrap();
        assert_eq!(
            s.roots.len(),
            1,
            "the genesis namespace's NRK opened at unseal"
        );
        drop(s);
        // DENY: k - 1 shares unseal nothing, so no material is read
        assert!(material_core(&a.state.0, &a.public, &shares_of(&a, &[1])).is_err());
        // the verdict: a Software version that does not open, or a repeated KEK, fails
        let row = |version, software, d: Option<u8>| MaterialRow {
            version,
            state: if version == 2 {
                KeyVersionState::Active
            } else {
                KeyVersionState::DecryptOnly
            },
            software,
            kek_digest: d.map(|b| [b; 32]),
        };
        assert!(material_ok(
            2,
            &[row(1, true, Some(1)), row(2, true, Some(2))]
        ));
        assert!(!material_ok(
            2,
            &[row(1, true, None), row(2, true, Some(2))]
        ));
        assert!(!material_ok(
            2,
            &[row(1, true, Some(2)), row(2, true, Some(2))]
        ));
        assert!(!material_ok(
            2,
            &[row(1, true, Some(1)), row(2, false, None)]
        ));
        // DENY: no material at all is never OK
        assert!(!material_ok(0, &[]));
        assert!(!material_ok(0, &[row(1, false, None)]));
        // ALLOW (the card run's order): after `key-revoke` of the only version there is no current `Active` version,
        // and the revoked KEK still opens under the NRK
        revoke_core(&a.state.0, &a.public, &shares_of(&a, &[0, 1]), 1).unwrap();
        let (current, rows) =
            material_core(&a.state.0, &a.public, &shares_of(&a, &[1, 2])).unwrap();
        assert_eq!(current, 0);
        assert_eq!(rows[0].state, KeyVersionState::Revoked);
        assert!(rows[0].kek_digest.is_some());
        assert!(material_ok(current, &rows));
    }

    /// The key state codec: round trip; DENY a wrong header, versions out of order, an unknown state, no version and
    /// trailing text.
    #[test]
    fn key_state_codec_is_strict() {
        let ks = KeyState {
            ids: [Id16([7; 16]); KEY_STATE_IDS.len()],
            revocation_seq: 3,
            versions: vec![KeyVersionState::Revoked, KeyVersionState::Active],
        };
        let text = ks.encode().unwrap();
        assert_eq!(KeyState::decode(&text).unwrap(), ks);
        for bad in [
            text.replace("keys v1", "keys v2"),
            text.replace("version 2 active", "version 3 active"),
            text.replace("version 2 active", "version 2 retired"),
            text.replace("version 1 revoked\nversion 2 active\n", ""),
            format!("{text}junk\n"),
            text.trim_end().to_owned(),
            text.replace("revocation_seq 3", "revocation_seq 03"),
        ] {
            assert!(KeyState::decode(&bad).is_err(), "{bad}");
        }
    }

    /// The tool-private frames round-trip, and a wrong magic or tag is refused.
    #[test]
    fn lease_frames_round_trip() {
        let a = make_authority("lframe", 1, 1, TOOL_SECURITY_VERSION);
        let view = DevView::load(&a.state.0, &a.public).unwrap();
        let ask = LeaseAsk {
            request_id: KeyRequestId::from_bytes([9; 16]).unwrap(),
            domain: view.domain,
            selector: KeySelector::CurrentForWrite,
            ops: KeyOps::UNWRAP,
            mode: ReleaseMode::LeasedWorkingKey,
            ttl_ms: 1,
        };
        assert_eq!(LeaseAsk::decode(&ask.encode()).unwrap(), ask);
        let mut bad = ask.encode();
        bad[0] ^= 1;
        assert!(LeaseAsk::decode(&bad).is_err());
        let mut trailing = ask.encode();
        trailing.push(0);
        assert!(LeaseAsk::decode(&trailing).is_err());
        let d = LeaseAnswer::Denied {
            status: KeyStatus::KeyRevoked,
            row: DenyRow::KeyVersion,
        };
        assert_eq!(LeaseAnswer::decode(&d.encode().unwrap()).unwrap(), d);
        let mut t = d.encode().unwrap();
        t[4] = 9;
        assert!(LeaseAnswer::decode(&t).is_err());
        let mut buf = Vec::new();
        write_frame(&mut buf, b"abc").unwrap();
        assert_eq!(read_frame(&mut buf.as_slice()).unwrap(), b"abc");
        let mut huge = u32::try_from(FRAME_MAX + 1).unwrap().to_be_bytes().to_vec();
        huge.extend([0; 8]);
        assert!(read_frame(&mut huge.as_slice()).is_err());
    }

    // ---- task 3 (b): export and verify-bundle

    /// ARR, reconstructed from the test's own shares outside the tool's unseal path and checked against the
    /// manifest's ARR commitment.
    fn arr_of(a: &Authority, idx: &[usize]) -> Zeroizing<[u8; KEY_LEN]> {
        let m = read_manifest(&a.state.0).unwrap();
        let ctx = ArrCommitContext {
            authority_id: m.authority_id,
            authority_epoch: m.epoch,
            recovery_generation: m.recovery_generation,
        };
        let arena = SecretArena::new(rustix::param::page_size(), SECRET_LEN).unwrap();
        let mut slot = arena.alloc().unwrap();
        shamir::combine_verified(&shares_of(a, idx), m.threshold, &mut slot, |x| {
            verify_commitment(x, &ctx, &m.arr_commitment)
        })
        .unwrap();
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        slot.expose(|b| k.copy_from_slice(b)).unwrap();
        k
    }

    fn escrowed(arr: &[u8; KEY_LEN], m: &UnsealManifest, rec: &EscrowRecord) -> Zeroizing<Vec<u8>> {
        let ctx = rec.escrow_context(m.authority_id, m.epoch).unwrap();
        kwp_ctx_v1_unwrap(arr, &ctx, &rec.wrapped).unwrap()
    }

    /// The AuSK private scalar (48 B) from the sealed file through the unseal path. `open_ausk` refuses a key whose
    /// public half is not the one genesis published, and the test checks that again, so this is the real AuSK.
    fn ausk_scalar(a: &Authority) -> Zeroizing<Vec<u8>> {
        use aws_lc_rs::encoding::AsBigEndian;
        let u = unseal_to_arena(&a.state.0, &a.public, &shares_of(a, &[0, 1])).unwrap();
        let (key, _) = open_ausk(&a.state.0, &u, &a.public).unwrap();
        assert_eq!(key.public_key().as_ref(), a.public.as_slice());
        let be = key.private_key().as_be_bytes().unwrap();
        Zeroizing::new(be.as_ref().to_vec())
    }

    fn export_to(a: &Authority, idx: &[usize], tag: &str) -> (TempDir, Result<PathBuf, String>) {
        let d = TempDir::new(tag);
        let out = d.0.join("bundle.v1");
        let r = export_core(&a.state.0, &a.public, &shares_of(a, idx), &out).map(|_| out);
        (d, r)
    }

    fn body<'a>(bytes: &'a [u8], e: &SectionEntry) -> &'a [u8] {
        &bytes[usize::try_from(e.offset).unwrap()..usize::try_from(e.offset + e.len).unwrap()]
    }

    /// Opens one wrapped section with ARR, returning (BK, plaintext): the test side of `backup-bundle.v1.md` §4.
    fn open_section(
        arr: &[u8; KEY_LEN],
        h: &BundleHeader,
        e: &SectionEntry,
        bytes: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), String> {
        let s = body(bytes, e);
        let ctx = h.section_context(e);
        let bk = kwp_ctx_v1_unwrap(arr, &ctx, &s[..WRAPPED_LEN]).map_err(|e| format!("{e:?}"))?;
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &bk).unwrap());
        let nonce: [u8; GCM_NONCE_LEN] = s[WRAPPED_LEN..WRAPPED_LEN + GCM_NONCE_LEN]
            .try_into()
            .unwrap();
        let mut plain = s[WRAPPED_LEN + GCM_NONCE_LEN..].to_vec();
        let n = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(ctx.encode().as_slice()),
                &mut plain,
            )
            .map_err(|_| "section does not open".to_owned())?
            .len();
        plain.truncate(n);
        Ok((bk, plain))
    }

    /// The canary-falsified scan (raw, hex, base64): `secret` is planted in a separate file, which must be found.
    fn scan_is_clean(secret: &[u8], root: &Path, what: &str) {
        let planted = TempDir::new("planted");
        let p = planted.file("canary", secret);
        let mut report = Vec::new();
        let v = scan(
            secret,
            &[p],
            &[root.to_path_buf(), planted.0.clone()],
            CHUNK,
            &mut report,
        );
        assert_eq!(v, Verdict::Clean, "{what}: {report:?}");
    }

    /// Round trip: genesis, an unsealed export, then verify-bundle passes with the bundle and the pinned key only.
    /// The sections open under an independently reconstructed ARR and carry the persisted state (after a revocation),
    /// and the excluded session IDs appear nowhere.
    #[test]
    fn kex_genesis_export_then_verify_bundle_round_trip() {
        let a = make_authority("kex", 2, 3, TOOL_SECURITY_VERSION);
        revoke_version(&a.state.0, 1).unwrap();
        let (_d, out) = export_to(&a, &[0, 2], "kex-out");
        let out = out.unwrap();
        assert_eq!(
            fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let bytes = fs::read(&out).unwrap();
        // ALLOW: verify-bundle needs no share and no ARR.
        let r = verify_bundle_core(&bytes, &a.public).unwrap();
        let m = read_manifest(&a.state.0).unwrap();
        assert_eq!(
            (r.authority_id, r.recovery_generation, r.sections),
            (m.authority_id, 1, 3)
        );
        let (h, _) = BundleHeader::decode(&bytes).unwrap();
        assert_eq!(&bytes[..8], b"NVKMSBK1");
        assert_eq!(
            body(&bytes, &h.sections[0]),
            fs::read(manifest_path(&a.state.0)).unwrap().as_slice(),
            "the escrow block is the manifest, verbatim"
        );
        let arr = arr_of(&a, &[1, 2]);
        let ks = read_key_state(&a.state.0).unwrap();
        let (_, infra) = open_section(&arr, &h, &h.sections[1], &bytes).unwrap();
        assert_eq!(&infra[..2], &[0, 1], "layout 1");
        assert_eq!(&infra[2..18], &m.authority_id.0);
        assert!(contains(&infra, &a.public), "the AuSK public key");
        assert!(m.officers.iter().all(|o| contains(&infra, &o.officer_id.0)));
        assert!(contains(&infra, &ks.ids[1].0) && contains(&infra, &ks.ids[2].0));
        assert!(
            infra.ends_with(&1u64.to_be_bytes()),
            "revocation floor after one revocation"
        );
        let (_, ns) = open_section(&arr, &h, &h.sections[2], &bytes).unwrap();
        // Expected bytes from the layout table (SEAM-15 purpose 1 object-record; SEAM-22 §3.7 Revoked = 4).
        let mut want = vec![0, 1];
        for id in &ks.ids[5..8] {
            want.extend(id.0);
        }
        want.extend(1u32.to_be_bytes());
        want.extend(ks.ids[8].0);
        want.extend(1u16.to_be_bytes());
        want.extend(1u32.to_be_bytes());
        want.extend(1u64.to_be_bytes());
        want.extend(4u16.to_be_bytes());
        assert_eq!(ns, want);
        assert_eq!(
            (h.sections[2].tenant, h.sections[2].namespace),
            (ks.ids[5], ks.ids[6])
        );
        // DENY: a section key opens only under its own section's context.
        let mut other = h.sections[2].clone();
        other.kind = SECTION_INFRA;
        assert!(open_section(&arr, &h, &other, &bytes).is_err());
        // Excluded: the development recipient's instance and admission IDs (session facts).
        for id in [ks.ids[3], ks.ids[4]] {
            assert!(!contains(&infra, &id.0) && !contains(&ns, &id.0) && !contains(&bytes, &id.0));
        }
    }

    /// DENY: a flipped byte inside any section, or in the signed header, is refused; another authority's pinned key
    /// is refused. ALLOW: the intact bundle verifies.
    #[test]
    fn kex_verify_bundle_refuses_a_flipped_byte() {
        let a = make_authority("kexflip", 2, 3, TOOL_SECURITY_VERSION);
        let (_d, out) = export_to(&a, &[0, 1], "kexflip-out");
        let good = fs::read(out.unwrap()).unwrap();
        assert!(verify_bundle_core(&good, &a.public).is_ok());
        let (h, header_len) = BundleHeader::decode(&good).unwrap();
        for e in &h.sections {
            for at in [e.offset, e.offset + e.len / 2, e.offset + e.len - 1] {
                let mut bad = good.clone();
                bad[usize::try_from(at).unwrap()] ^= 0x01;
                let err = verify_bundle_core(&bad, &a.public).unwrap_err();
                assert!(
                    err.contains("SHA-256"),
                    "{} byte {at}: {err}",
                    section_name(e.kind)
                );
            }
        }
        // The epoch (header bytes 26..30) and the last table digest are covered by the signature.
        let mut bad = good.clone();
        bad[29] ^= 0x01;
        let err = verify_bundle_core(&bad, &a.public).unwrap_err();
        assert!(err.contains("signature"), "{err}");
        let mut bad = good.clone();
        bad[header_len - 1] ^= 0x01;
        assert!(verify_bundle_core(&bad, &a.public).is_err());
        let b = make_authority("kexflip-b", 2, 3, TOOL_SECURITY_VERSION);
        assert!(verify_bundle_core(&good, &b.public).is_err());
        assert!(verify_bundle_core(&good, &a.public).is_ok());
    }

    /// DENY: a stripped signature block, an empty one, an ml-dsa-65 entry (M2, not implemented: fails closed) and a
    /// signature taken from another bundle are refused. ALLOW: the original block verifies again.
    #[test]
    fn kex_verify_bundle_refuses_a_missing_signature() {
        let a = make_authority("kexsig", 2, 3, TOOL_SECURITY_VERSION);
        let (_d, out) = export_to(&a, &[0, 1], "kexsig-out");
        let good = fs::read(out.unwrap()).unwrap();
        assert!(verify_bundle_core(&good, &a.public).is_ok());
        let (h, _) = BundleHeader::decode(&good).unwrap();
        let cut = usize::try_from(h.signatures_offset).unwrap();
        let stripped = &good[..cut];
        assert!(verify_bundle_core(stripped, &a.public).is_err());
        let mut none = stripped.to_vec();
        none.extend(0u32.to_be_bytes());
        let err = verify_bundle_core(&none, &a.public).unwrap_err();
        assert!(err.contains("no signature"), "{err}");
        let sigs = decode_signature_block(&good[cut..]).unwrap();
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].sig_alg, SigAlg::EcdsaP384Sha384);
        let mut ml = stripped.to_vec();
        ml.extend(
            encode_signature_block(&[RecordSignature {
                sig_alg: SigAlg::MlDsa65,
                signer_key_id: sigs[0].signer_key_id,
                signature: vec![0; 64],
            }])
            .unwrap(),
        );
        let err = verify_bundle_core(&ml, &a.public).unwrap_err();
        assert!(err.contains("M2"), "{err}");
        let (_d2, out2) = export_to(&a, &[1, 2], "kexsig-out2");
        let other = fs::read(out2.unwrap()).unwrap();
        let (other_header, _) = BundleHeader::decode(&other).unwrap();
        let mut spliced = stripped.to_vec();
        spliced.extend(&other[usize::try_from(other_header.signatures_offset).unwrap()..]);
        let err = verify_bundle_core(&spliced, &a.public).unwrap_err();
        assert!(err.contains("does not verify"), "{err}");
        let mut back = stripped.to_vec();
        back.extend(&good[cut..]);
        assert!(verify_bundle_core(&back, &a.public).is_ok());
    }

    /// The bundle holds no unwrapped key in any encoding the scanner knows: ARR, SEK, the canary, both section keys,
    /// the AuSK private scalar and every share are each planted (so the scan can fail) and absent from the bundle.
    /// PRESERVE: a bundle with a raw section key appended is FOUND.
    #[test]
    fn kex_bundle_holds_no_unwrapped_key() {
        let a = make_authority("kexscan", 2, 3, TOOL_SECURITY_VERSION);
        let (d, out) = export_to(&a, &[0, 1], "kexscan-out");
        let bytes = fs::read(out.unwrap()).unwrap();
        let (h, _) = BundleHeader::decode(&bytes).unwrap();
        let m = read_manifest(&a.state.0).unwrap();
        let arr = arr_of(&a, &[0, 2]);
        let sek = escrowed(&arr, &m, &m.sek_escrows[0]);
        let canary = escrowed(&arr, &m, &m.canary_escrow);
        let (bk_infra, _) = open_section(&arr, &h, &h.sections[1], &bytes).unwrap();
        let (bk_ns, _) = open_section(&arr, &h, &h.sections[2], &bytes).unwrap();
        let ausk = ausk_scalar(&a);
        assert_eq!(ausk.len(), 48);
        assert_ne!(bk_infra.as_slice(), bk_ns.as_slice());
        let secrets: [(&str, &[u8]); 6] = [
            ("ARR", arr.as_slice()),
            ("SEK", &sek),
            ("canary", &canary),
            ("BK_infra", &bk_infra),
            ("BK_ns", &bk_ns),
            ("AuSK private scalar", &ausk),
        ];
        for (what, s) in secrets {
            scan_is_clean(s, &d.0, what);
        }
        for (i, share) in a.shares.iter().enumerate() {
            scan_is_clean(share, &d.0, &format!("share {i}"));
        }
        let leaky = TempDir::new("kexscan-leak");
        let mut lb = bytes.clone();
        lb.extend(bk_ns.as_slice());
        leaky.file("bundle.v1", &lb);
        let planted = TempDir::new("planted");
        let p = planted.file("canary", &bk_ns);
        let mut report = Vec::new();
        assert_eq!(
            scan(
                &bk_ns,
                &[p],
                &[leaky.0.clone(), planted.0.clone()],
                CHUNK,
                &mut report
            ),
            Verdict::Found
        );
    }

    /// XO ruling: genesis keeps the AuSK private key sealed under the SEK in 0600 state, never in plaintext.
    /// ALLOW: it opens under the unsealed SEK and is the pinned AuSK. DENY: the state directory holds no plaintext
    /// AuSK scalar in any scanned encoding; a tampered sealed AuSK does not open and export then refuses.
    #[test]
    fn kex_genesis_keeps_the_ausk_sealed_never_plaintext() {
        let a = make_authority("kexausk", 2, 3, TOOL_SECURITY_VERSION);
        let sealed = ausk_sealed_path(&a.state.0);
        assert_eq!(
            fs::metadata(&sealed).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let scalar = ausk_scalar(&a);
        scan_is_clean(&scalar, &a.state.0, "AuSK scalar in the state directory");
        let mut raw = fs::read(&sealed).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        fs::write(&sealed, &raw).unwrap();
        let u = unseal_to_arena(&a.state.0, &a.public, &shares_of(&a, &[0, 1])).unwrap();
        assert!(open_ausk(&a.state.0, &u, &a.public).is_err());
        drop(u);
        let (_d, r) = export_to(&a, &[0, 1], "kexausk-out");
        let e = r.unwrap_err();
        assert!(e.contains("does not open"), "{e}");
    }

    /// DENY: export on a sealed instance (no share, one share of k = 2, a foreign share completing k) or under
    /// another authority's pinned key is refused and writes nothing; export never replaces a file. ALLOW: k shares
    /// export.
    #[test]
    fn kex_export_on_a_sealed_instance_is_refused() {
        let a = make_authority("kexsealed", 2, 3, TOOL_SECURITY_VERSION);
        let b = make_authority("kexsealed-b", 2, 3, TOOL_SECURITY_VERSION);
        let mut mixed = shares_of(&a, &[0]);
        mixed.extend(shares_of(&b, &[1]));
        for (what, shares) in [
            ("no share", Vec::new()),
            ("one share", shares_of(&a, &[0])),
            ("foreign share", mixed),
        ] {
            let d = TempDir::new("kexsealed-out");
            let out = d.0.join("bundle.v1");
            let e = export_core(&a.state.0, &a.public, &shares, &out).unwrap_err();
            assert!(e.contains("shares refused"), "{what}: {e}");
            assert!(!out.exists(), "{what}: nothing written");
        }
        let d = TempDir::new("kexsealed-pin");
        let out = d.0.join("bundle.v1");
        assert!(export_core(&a.state.0, &b.public, &shares_of(&a, &[0, 1]), &out).is_err());
        assert!(!out.exists());
        let (_d, r) = export_to(&a, &[1, 2], "kexsealed-ok");
        let out = r.unwrap();
        let e = export_core(&a.state.0, &a.public, &shares_of(&a, &[0, 1]), &out).unwrap_err();
        assert!(e.contains("exists"), "{e}");
    }

    /// The VmFlags words of the `/proc/self/smaps` entry that contains `addr`.
    fn vm_flags(addr: usize) -> Vec<String> {
        let smaps = fs::read_to_string("/proc/self/smaps").unwrap();
        let mut inside = false;
        for line in smaps.lines() {
            if let Some((range, _)) = line.split_once(' ')
                && let Some((a, b)) = range.split_once('-')
                && let (Ok(s), Ok(e)) = (usize::from_str_radix(a, 16), usize::from_str_radix(b, 16))
            {
                inside = s <= addr && addr < e;
                continue;
            }
            if inside && let Some(flags) = line.strip_prefix("VmFlags:") {
                return flags.split_whitespace().map(str::to_owned).collect();
            }
        }
        panic!("{addr:#x} is in no smaps entry");
    }

    /// CT-KMS-30's hook, ALLOW: `canary-hold` puts the arena canary, byte for byte, in memory the kernel reports locked
    /// (`lo`) and excluded from core dumps (`dd`), and keeps the heap canary in memory a dump includes (no `dd`), so a
    /// dump of the held process can show the one and must not show the other.
    #[test]
    fn ct_kms_30_canary_hold_places_the_arena_canary_undumpable_and_the_heap_canary_dumpable() {
        let d = TempDir::new("canary-hold");
        let (arena_c, heap_c) = ([0xA5u8; CANARY_LEN], [0x5Au8; CANARY_LEN]);
        let fa = File::open(d.file("arena", &arena_c)).unwrap();
        let fh = File::open(d.file("heap", &heap_c)).unwrap();
        let args: Vec<String> = [
            "--arena-canary-fd",
            &fa.as_raw_fd().to_string(),
            "--heap-canary-fd",
            &fh.as_raw_fd().to_string(),
        ]
        .map(str::to_owned)
        .to_vec();
        let held = canary_hold_setup(&args).unwrap();
        let (equal, at) = held
            .slot
            .expose(|b| (b == arena_c, b.as_ptr().addr()))
            .unwrap();
        assert!(equal, "the arena slot holds the arena canary");
        let flags = vm_flags(at);
        assert!(
            flags.iter().any(|f| f == "lo"),
            "arena canary not locked: {flags:?}"
        );
        assert!(
            flags.iter().any(|f| f == "dd"),
            "arena canary dumpable: {flags:?}"
        );
        assert_eq!(held.heap, heap_c, "the heap canary as read");
        let heap_flags = vm_flags(held.heap.as_ptr().addr());
        assert!(
            !heap_flags.iter().any(|f| f == "dd"),
            "the heap canary must be dumpable (the falsification half): {heap_flags:?}"
        );
    }

    /// CT-KMS-30's hook, DENY: a canary of 31 or 33 bytes, one descriptor for both canaries, a missing descriptor, an
    /// unknown option and a positional argument are each refused before anything is held.
    #[test]
    fn ct_kms_30_canary_hold_refuses_a_bad_canary_or_bad_arguments() {
        let d = TempDir::new("canary-hold-deny");
        let ok = File::open(d.file("ok", &[1u8; CANARY_LEN])).unwrap();
        let short = File::open(d.file("short", &[1u8; CANARY_LEN - 1])).unwrap();
        let long = File::open(d.file("long", &[1u8; CANARY_LEN + 1])).unwrap();
        let ok2 = File::open(d.file("ok2", &[2u8; CANARY_LEN])).unwrap();
        let same = File::open(d.file("same", &[1u8; CANARY_LEN])).unwrap();
        let fd = |f: &File| f.as_raw_fd().to_string();
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<String>>();
        for (case, args) in [
            (
                "short arena",
                a(&[
                    "--arena-canary-fd",
                    &fd(&short),
                    "--heap-canary-fd",
                    &fd(&ok),
                ]),
            ),
            (
                "long heap",
                a(&[
                    "--arena-canary-fd",
                    &fd(&ok),
                    "--heap-canary-fd",
                    &fd(&long),
                ]),
            ),
            (
                "one fd",
                a(&["--arena-canary-fd", &fd(&ok), "--heap-canary-fd", &fd(&ok)]),
            ),
            (
                // two descriptors, equal bytes: a dump hit could not be attributed to one canary
                "equal canaries",
                a(&[
                    "--arena-canary-fd",
                    &fd(&ok),
                    "--heap-canary-fd",
                    &fd(&same),
                ]),
            ),
            ("no heap fd", a(&["--arena-canary-fd", &fd(&ok)])),
            (
                "unknown option",
                a(&[
                    "--arena-canary-fd",
                    &fd(&ok),
                    "--heap-canary-fd",
                    &fd(&ok2),
                    "--x",
                    "1",
                ]),
            ),
            (
                "positional",
                a(&[
                    "--arena-canary-fd",
                    &fd(&ok),
                    "--heap-canary-fd",
                    &fd(&ok2),
                    "p",
                ]),
            ),
        ] {
            assert!(canary_hold_setup(&args).is_err(), "DENY {case}");
        }
        // PRESERVE on the same files: two good descriptors are held
        assert!(
            canary_hold_setup(&a(&[
                "--arena-canary-fd",
                &fd(&ok),
                "--heap-canary-fd",
                &fd(&ok2)
            ]))
            .is_ok()
        );
    }

    // --- CT-KMS-30 memlock and zeroization halves (S0.19) ---------------------------------------------------------

    /// The variable that turns [`s019_child_entry`] into a child process: `hold`, `leak` or `memlock`.
    const CHILD_VAR: &str = "NVSTX_S019_CHILD";

    /// This test binary started again with only [`s019_child_entry`] (`--ignored --exact`), as role `role`. Each run
    /// gets its own process, so the lowered memlock limit and the arena counts never meet a concurrent test.
    fn child(role: &str) -> std::process::Command {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        c.args([
            "--exact",
            "tests::s019_child_entry",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
            "-q",
        ])
        .env(CHILD_VAR, role);
        c
    }

    /// Not a test: the child entry point that the CT-KMS-30 tests below start in a process of their own (role from
    /// [`CHILD_VAR`]); the process exits 0 only when the role's code is `EXIT_OK` (otherwise this entry fails and the
    /// harness exits non-zero; the parent reads the role's own lines for the reason). Ignored, so a normal test run
    /// never executes it.
    #[test]
    #[ignore = "child entry point of the ct_kms_30_*_child tests; started only by them"]
    fn s019_child_entry() {
        let code = match std::env::var(CHILD_VAR).as_deref() {
            Ok("hold") => zeroize_hold(false),
            Ok("leak") => zeroize_hold(true),
            Ok("memlock") => cmd_memlock_check(&["--arena-bytes".to_owned(), "65536".to_owned()]),
            _ => return,
        };
        assert_eq!(code, EXIT_OK, "child role exit code");
    }

    #[test]
    fn ct_kms_30_parse_smaps_reads_ranges_locked_and_flags() {
        let text = "\
7f00a0000000-7f00a0001000 rw-p 00000000 00:00 0
Size:                  4 kB
Locked:                4 kB
VmFlags: rd wr mr mw me lo dd ac
7f00a0001000-7f00a0003000 r--p 00000000 103:02 1234                       /usr/lib/libc.so.6
Locked:                0 kB
VmFlags: rd mr mw me sd
";
        let m = parse_smaps(text);
        assert_eq!(m.len(), 2);
        assert_eq!(
            (m[0].start, m[0].end, m[0].len()),
            (0x7f00_a000_0000, 0x7f00_a000_1000, 4096)
        );
        assert_eq!((m[0].perms.as_str(), m[0].locked_kb), ("rw-p", 4));
        assert!(m[0].is_arena());
        assert_eq!(m[1].name, "/usr/lib/libc.so.6");
        assert!(!m[1].is_arena(), "dd and lo are both required");
    }

    #[test]
    fn ct_kms_30_zero_but_blanks_only_the_live_canaries() {
        let (b, c) = ([7u8; 32], [9u8; 32]);
        let mut arena = vec![0u8; 256];
        arena[32..64].copy_from_slice(&b);
        arena[128..160].copy_from_slice(&c);
        assert!(zero_but(&arena, &[&b, &c]));
        assert!(!zero_but(&arena, &[&c]), "B is not blanked");
        arena[200] = 1;
        assert!(!zero_but(&arena, &[&b, &c]), "a stray byte");
    }

    /// CT-KMS-30 zeroization half, both ways (S0.19). PRESERVE: the holder's canaries are found in its locked
    /// non-dumpable arena before each event and nowhere in its address space after it; the freed slots read zero; the
    /// mapping is released at removal. DENY: a holder that keeps one unzeroized copy of the evicted canary is caught
    /// (`Fail`, "A is still in the process after evict").
    #[test]
    fn ct_kms_30_zeroize_check_child_pass_and_leak_caught() {
        let (lines, code) = zeroize_check(child("hold"));
        assert_eq!(code, EXIT_OK, "{lines:#?}");
        assert!(
            lines[0].starts_with("phase=ready arena_mappings=1 "),
            "{lines:#?}"
        );
        assert!(lines[0].contains(" A=1/0 B=2/0 C=1/0 "), "{lines:#?}");
        assert!(
            lines[1].contains(" A=0/0 B=2/0 C=1/0 ") && lines[1].ends_with("arena_rest_zero=true")
        );
        assert!(
            lines[2].contains(" A=0/0 B=0/0 C=1/0 ") && lines[2].ends_with("arena_rest_zero=true")
        );
        assert!(
            lines[3].starts_with("phase=remove arena_mappings=0 ") && lines[3].contains(" C=0/0 ")
        );
        let (lines, code) = zeroize_check(child("leak"));
        assert_eq!(code, EXIT_FOUND_OR_FAILED, "{lines:#?}");
        assert!(
            lines
                .iter()
                .any(|l| l == "reason=evict: A is still in the process after evict"),
            "{lines:#?}"
        );
    }

    /// CT-KMS-30 memlock half on this host, in a process of its own: an arena within the soft limit is locked, one over
    /// a lowered soft limit is refused with nothing left behind, one page under it is locked. `NoData` only for root or
    /// `CAP_IPC_LOCK` (the limit does not bind then), which the line says.
    #[test]
    fn ct_kms_30_memlock_check_child() {
        let out = child("memlock").output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        if text.contains("ct-kms-30-memlock result=NoData") {
            // the only NoData this host may give: the limit does not bind a privileged process
            assert!(text.contains("root or CAP_IPC_LOCK"), "{text}");
            return;
        }
        assert!(out.status.success(), "{text}");
        assert!(text.contains("ct-kms-30-memlock result=Pass"), "{text}");
        assert!(text.contains(" preset_flags_lo_dd=yes"), "{text}");
        assert!(
            text.contains(" over_limit=LockFailed leftover_mappings=0 within_limit=locked"),
            "{text}"
        );
    }
}
