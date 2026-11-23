//! The console store (SEAM-23 §3.24; OD-CON-01 (a)): one local append-only `NVJ1` journal, `console.journal` in the
//! state directory, reusing the SEAM-19 frame ([`nv_stx_journal::frame`]) with console-owned record types in `0xC0xx`.
//!
//! Families (slice 1, then slice 2's enrollment records):
//! - `0xC001` `console.identity` (singleton, written once by `init`): the role, the `ConsoleId` and the console realm.
//! - `0xC002` console administrator (upsert by `PrincipalId`): the account and its local password credential
//!   (SEAM-14 §3.4: the Argon2id verifier only, never the password).
//! - `0xC003` `device_authorization` (upsert by `dz`) and `0xC004` `registered_device` (upsert by `node_id`): the
//!   SEAM-23 §3.4 ceremony and §3.15.1 registry, as JSON payloads ([`enrollment`]). A redeem writes both in one batch.
//! - `0xC005` `dev_session` (upsert by `ds`; WP-D1-01 T1, PDK role only): the SEAM-17 §3.18.5 session pin, JSON.
//! - `0xC006` `os_action` (append by (`ds`, `seq`); WP-D1-01 T1, PDK role only): an SSH/OS action the tooling
//!   reported in a session (SEAM-23 §3.20.4 `OsActionRecord`), JSON.
//! - `0xC007` `dev_build` (upsert by (`ds`, `seq`); WP-D1-01 T1, PDK role only): a `D/builds` record (SEAM-17
//!   §3.18.5), its produced `artifact_digest` once a build has one, JSON.
//! - `0xC008` `dev_artifact` (insert by (`ds`, `artifact_digest`); WP-D1-01 T1, PDK role only): a `D/artifacts`
//!   record (SEAM-17 §3.18.5, SEAM-23 §3.20.1 unsigned artifacts), JSON.
//! - `0xC009` `dev_bundle` (upsert by (`ds`, `seq`); WP-D1-01 T1, PDK role only): a `D/bundles` reproduction-bundle
//!   record (SEAM-17 §3.18.5-§3.18.6), JSON.
//! - `0xC00A` `core_bootstrap` (insert by (`ds`, `seq`); WP-D1-01 T1, PDK role only): an `nv-stx-plugin core
//!   bootstrap` record (SEAM-23 §3.20 "Bootstrap record"): never a binding, never an SSH credential, JSON.
//! - `0xC00B` `enrollment_grant` (upsert by `eg`; WP-D1-01 task 4): an unattended enrollment grant's metadata and
//!   consumption state (SEAM-23 §3.4.5, content SEAM-13 §3.6 rule 7), with the SHA-256 of its signed bytes; the signed
//!   bytes themselves are never stored, JSON.
//! - `0xC011` `device_group` (upsert by `gp`, tombstone on delete; WP-D3-29 task 5): a device group, JSON ([`groups`]).
//! - `0xC017` `dev_run` (upsert by (`ds`, `seq`); WP-D1-09, PDK role only): a `D/runs` record (SEAM-17 §3.18.5): the
//!   scenario, seed, cards, heartbeat and run cap a run was submitted with, its state and, once it has one, its
//!   `RunOutcome`, JSON. The code is coordinated with nv-stx3: `0xC00D`-`0xC015` are held by families on open
//!   branches and `0xC016` is left for nv-stx3's import-cache work.
//! - `0xC018` `dev_fault` (upsert by (`ds`, `seq`), tombstone when the per-session bound of 256 removes it; S2.13
//!   WP-D1-13, PDK role only): a `D/faults` record (SEAM-17 §3.18.5, §3.18.6): the fault the console relayed to the
//!   card's `dev.faults.arm`, the card's answer (armed, refused or unknown) and, once removed, the card's
//!   `dev.faults.disarm` answer and hit count, JSON. The console only relays: the card decides. `0xC019` stays
//!   skipped (named on an open branch).
//! - `0xC010` `trust_policy` (singleton upsert; WP-D3-29 task 4): the console's `S/trust` package trust policy, the
//!   accepted PUT body's exact bytes, re-parsed at every open ([`trust`]), JSON.
//! - `0xC00D` `package_cache` (upsert by artifact digest; WP-D1-14 slice 7, both roles): a cached `.nvx` artifact
//!   (SEAM-23 §3.16.4) and its target-independent precheck (§3.16.3), JSON. The bytes are `packages/cache/<hex>.nvx`,
//!   made durable and renamed into place before this record commits; a file with no record is removed at start.
//! - `0xC00E` `deployment_job` (upsert by `dj`; WP-D1-02 slice 1): a deployment job's frozen spec (one digest, one
//!   card, the action), its state and how it was created (SEAM-23 §3.18.1), JSON.
//! - `0xC00F` `device_rollout` (upsert by (`dj`, `node_id`); WP-D1-02 slice 1): one card's §3.18.2 rollout state in a
//!   job, its wait reason or error code and the card's upload session, JSON. WP-D1-02 task 6 adds optional members
//!   (absent in older records, read as absent): `staged_unix_ms`, and for a `core_upgrade` job the card's
//!   `upgrade_id`, `upgrade_started`, the `loaded_digest` it reported and `disconnected_unix_ms`; `0xC00E` gains
//!   `drain` (a `core_upgrade` job only). WP-D1-02 task 5 adds optional members the same way: `0xC00E`
//!   `target_instance` and `expected_generation` (`install`, `update`), `installation_id`, `desired_state` and
//!   `expected_revision` (`set_state`); `0xC00F` the card's `installation_id`, `operation_id`, `effective_generation`
//!   and `warnings`. S2.6 (WP-D1-06 task 6) adds `0xC00E` `dev_session` the same way: the PDK session whose
//!   `D/deployments` created the job.
//! - `0xC00C` `audit` (append): the console's C1 audit stream (SEAM-18 §3.7; WP-D1-01 C1a, nv-stx3's rulings of 8
//!   November 2026), each record written in the same batch as the change it records, before the answer. Payload v2:
//!   `index u64 ‖ prev [32] ‖ event`, one canonical SEAM-18 `AuditEvent` on stream C1, the index assigned at write
//!   (from 1, strictly increasing, never reused; next = the highest stored + 1) and the records hash-chained (`prev` =
//!   SHA-256 of the previous payload; a broken chain fails the open). Payload v1 is the legacy interim JSON of WP-D1-01
//!   task 4 (a development bed only): read explicitly as legacy, never written again, never a C1 event. Every other
//!   family is payload v1. No secret, grant bytes or credential.
//! - `0xC014` `cache_evicted` (append; WP-D3-29): removes the `0xC00D` entry of one artifact digest
//!   ([`cache_evict`]), JSON. A later `0xC00D` for the digest adds the entry again.
//! - `0xC012` `package_source` (upsert by `po`, tombstone on delete; WP-D3-29 task 2): a package source, JSON
//!   ([`sources`]).
//! - `0xC015` `import_operation` (upsert by `op`, tombstone when the 64-record bound removes it; WP-D3-29 task 2 slice
//!   3a): a package import operation, JSON ([`import_op`]).
//! - `0xC01A` `profile_deployment` (upsert by its `dj`; WP-D1-02 task 8): a profile deployment, one card's pinned set of
//!   provider digests in dependency order, each step's install job (`0xC00E`) once created, its state and how it was
//!   created, JSON. The code skips `0xC013`, `0xC016`, `0xC018` and `0xC019`, held or named on open branches
//!   (12 November 2026).
//! - `0xC01B` `budget_counter` (upsert by (`kind`, `key`); S5.16, nv-stx3's lock-out ruling, 23 November 2026): one
//!   SEAM-23 §3.4.6 pre-authentication budget counter, the seam's (kind, key, window) row: its kind, its key (a source
//!   key's hex, or a node ID and a source key's hex), the start of its fixed window and the count in that window, JSON
//!   ([`BudgetCounter`]). A record of a later window replaces the key's earlier one, and every window that has ended
//!   before the newest record's window began is dropped from memory, so the live set never grows past the live windows.
//! - `0xC01C` `authorization_pruned` (append; S5.16, nv-stx3's retention ruling M1, 23 November 2026): removes the
//!   `0xC003` authorization of one ID, a terminal one the create's bounded retention dropped ([`auth_prune`]), JSON.
//!   No C1 record: the audit chain is never pruned.
//!
//! Interim: the payloads are a fixed binary layout (below) or JSON, not the deterministic CBOR §3.24 proposes; a
//! batch is applied only once its `BATCH_END` frame is read; there are no snapshots or compaction; any torn, damaged, unknown or out-of-order frame fails
//! the open (nothing is repaired or skipped). Each commit is durable (`fdatasync`) before it returns.
//!
//! Payload v1 layouts (integers big-endian):
//! - `0xC001`: `role u8 (1 = pdk) ‖ console_id [16] ‖ realm [16]`.
//! - `0xC002`: `principal [16] ‖ credential [16] ‖ generation u64 ‖ state u8 (1 active, 2 disabled, 3 revoked) ‖
//!   must_change u8 (0/1) ‖ login_len u8 ‖ login ‖ verifier_len u16 ‖ verifier (PHC string)`.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use nv_stx_auth::local::{
    CredentialState, LocalCredentialRecord, LocalCredentialStore, LoginName, PhcString, Recorded,
    StoreError,
};
use nv_stx_journal::frame::{self, Decoded, FLAG_BATCH_END, FLAG_BATCH_START, Frame};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ConsoleId, CredentialId, PrincipalId, RealmId};
use nv_stx_types::principal::AuthorityScope;

mod auth_prune;
pub(crate) mod budget;
mod cache_evict;
mod enrollment;
pub(crate) mod groups;
pub(crate) use auth_prune::AuthorizationPruning;
pub(crate) use cache_evict::{CacheEviction, canonical_digest_hex};
pub(crate) mod import_op;
pub(crate) mod sources;
pub(crate) mod trust;
pub(crate) use enrollment::{
    AuditRecord, AuthState, BootstrapVerification, BuildProfile, BuildState, BundleState, C1Record,
    CacheEntry, CacheStep, CardWorkspace, CardWorkspaceOutcome, CoreBootstrap, CorePrecheck,
    DeploymentJob, DesiredInstallation, DesiredNodeConfig, DesiredReceipt, DesiredState,
    DevArtifact, DevBuild, DevBundle, DevFault, DevRun, DevSession, DevSessionState,
    DeviceAuthorization, DeviceRollout, Enrollment, EnrollmentGrant, ExcludedTarget, FaultAction,
    FaultCleanup, FaultLifetime, FaultProbability, FaultSelector, FaultState, FaultTarget,
    FaultTrigger, GrantState, HeartbeatSource, OsAction, OsActionKind, PendingDelegation,
    ProfileDeployment, ProfileFailure, ProfileStep, Rec, ReceiptState, RegisteredDevice,
    RunHeartbeat, RunOutcome, RunState, SshRecoveryScope, TargetWarning, TxnError, WorkspaceReset,
    WorkspaceResetKind,
};

/// The journal's file name in the state directory.
pub(crate) const JOURNAL_FILE: &str = "console.journal";
/// `console.identity`.
pub(crate) const REC_IDENTITY: u16 = 0xC001;
/// A console administrator (upsert).
pub(crate) const REC_ADMIN: u16 = 0xC002;
/// A device authorization (SEAM-23 §3.4, upsert by `dz`; JSON payload, WP-D0-10 slice 2).
pub(crate) const REC_DEVICE_AUTHORIZATION: u16 = 0xC003;
/// A registered device (SEAM-23 §3.15.1, upsert by `node_id`; JSON payload, WP-D0-10 slice 2).
pub(crate) const REC_REGISTERED_DEVICE: u16 = 0xC004;
/// A PDK development session (SEAM-23 §3.20.1, §3.24 `dev_session`, upsert by `ds`; JSON payload, WP-D1-01 T1).
pub(crate) const REC_DEV_SESSION: u16 = 0xC005;
/// An SSH/OS action reported in a PDK session (SEAM-23 §3.20.4, §3.24 `os_action`; JSON payload, WP-D1-01 T1).
pub(crate) const REC_OS_ACTION: u16 = 0xC006;
/// A `D/builds` record of a PDK session (SEAM-17 §3.18.5, SEAM-23 §3.20.3; JSON payload, WP-D1-01 T1).
pub(crate) const REC_DEV_BUILD: u16 = 0xC007;
/// A `D/artifacts` record of a PDK session (SEAM-17 §3.18.5, SEAM-23 §3.20.1; JSON payload, WP-D1-01 T1).
pub(crate) const REC_DEV_ARTIFACT: u16 = 0xC008;
/// A `D/bundles` record of a PDK session (SEAM-17 §3.18.5-§3.18.6; JSON payload, WP-D1-01 T1).
pub(crate) const REC_DEV_BUNDLE: u16 = 0xC009;
/// An `nv-stx-plugin core bootstrap` record of a PDK session (SEAM-23 §3.20 "Bootstrap record"; JSON payload,
/// WP-D1-01 T1).
pub(crate) const REC_CORE_BOOTSTRAP: u16 = 0xC00A;
/// An unattended enrollment grant's record (SEAM-23 §3.4.5; JSON payload, WP-D1-01 task 4).
pub(crate) const REC_ENROLLMENT_GRANT: u16 = 0xC00B;
/// An interim `con.*` audit record (JSON payload, WP-D1-01 task 4; SEAM-18 path C1 is owed).
pub(crate) const REC_AUDIT: u16 = 0xC00C;
/// A device group (SEAM-23 §3.24 `device_group`, upsert by `gp`; JSON payload, WP-D3-29 task 5).
pub(crate) const REC_DEVICE_GROUP: u16 = 0xC011;
/// A `D/runs` record of a PDK session (SEAM-17 §3.18.5; JSON payload, WP-D1-09).
pub(crate) const REC_DEV_RUN: u16 = 0xC017;
/// A `D/faults` record of a PDK session (SEAM-17 §3.18.5, §3.18.6; JSON payload, S2.13 WP-D1-13).
pub(crate) const REC_DEV_FAULT: u16 = 0xC018;
/// The console's package trust policy (`S/trust`, singleton upsert; JSON payload, WP-D3-29 task 4).
pub(crate) const REC_TRUST_POLICY: u16 = 0xC010;
/// A package-cache entry (SEAM-23 §3.16.4; JSON payload, WP-D1-14 slice 7), upserted by artifact digest.
pub(crate) const REC_PACKAGE_CACHE: u16 = 0xC00D;
/// A deployment job (SEAM-23 §3.18.1 `deployment_job`, upsert by `dj`; JSON payload, WP-D1-02 slice 1).
pub(crate) const REC_DEPLOYMENT_JOB: u16 = 0xC00E;
/// One card's rollout in a job (SEAM-23 §3.18.2 `device_rollout`, upsert by (`dj`, `node_id`); JSON payload).
pub(crate) const REC_DEVICE_ROLLOUT: u16 = 0xC00F;
/// A package-cache eviction (SEAM-23 §3.16.4; JSON payload, WP-D3-29): removes the `0xC00D` entry of its digest.
pub(crate) const REC_CACHE_EVICTED: u16 = 0xC014;
/// A package source (SEAM-23 §3.16.1, upsert by `po`; JSON payload, WP-D3-29 task 2).
pub(crate) const REC_PACKAGE_SOURCE: u16 = 0xC012;
/// A package import operation (SEAM-23 §3.16.2, upsert by `op`; JSON payload, WP-D3-29 task 2 slice 3a).
pub(crate) const REC_IMPORT_OPERATION: u16 = 0xC015;
/// A profile deployment (upsert by its `dj`; JSON payload, WP-D1-02 task 8).
pub(crate) const REC_PROFILE_DEPLOYMENT: u16 = 0xC01A;
/// `budget_counter` (S5.16).
pub(crate) const REC_BUDGET_COUNTER: u16 = 0xC01B;
/// A pruned terminal device authorization (S5.16 retention; JSON payload): removes the `0xC003` record of its ID.
pub(crate) const REC_AUTHORIZATION_PRUNED: u16 = 0xC01C;
/// The only payload version slice 1 writes or reads.
use enrollment::{PAYLOAD_C1, PAYLOAD_V1};
/// The role byte of a production console (SEAM-23 `console_role` code 0; D329a-R2).
pub(crate) const ROLE_PRODUCTION: u8 = 0;
/// The role byte of a PDK console (SEAM-23 `console_role` code 1).
pub(crate) const ROLE_PDK: u8 = 1;

/// The `console_role` wire name of role byte `role` (SEAM-23: `production` | `pdk`). Only [`ROLE_PDK`] is `pdk`: any
/// other byte reads as `production`, the role that never serves `/dev/v1`, so an unknown role is never presented as a
/// development console. [`decode_identity`] admits only [`ROLE_PRODUCTION`] and [`ROLE_PDK`], so a stored identity
/// only ever reaches this with a known byte.
pub(crate) fn role_name(role: u8) -> &'static str {
    if role == ROLE_PDK {
        "pdk"
    } else {
        "production"
    }
}
/// The `console.admin` preset's name (SEAM-23 §11): every console action.
pub(crate) const CONSOLE_ADMIN_ROLE: &str = "console.admin";
/// The `console.read-only` preset's name (SEAM-23 §11): the `console:*.read` actions only.
pub(crate) const CONSOLE_READ_ONLY_ROLE: &str = "console.read-only";

/// A console administrator's role (WP-D1-01 T3; SEAM-23 §11 presets; nv-stx7's SEAM-14 conditions, 8 November 2026).
/// Stored as one code byte at the end of the `0xC002` record: every record written carries it; only a legacy record
/// without it is [`ConsoleRole::Admin`], and a code this build does not know is [`ConsoleRole::Unknown`], which holds
/// no console action (fail closed), never `console.admin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsoleRole {
    /// `console.admin` (code 1).
    Admin,
    /// `console.read-only` (code 2).
    ReadOnly,
    /// Any other code, kept as read so a rewrite never changes it.
    Unknown(u8),
}

impl ConsoleRole {
    /// The stored code.
    pub(crate) const fn code(self) -> u8 {
        match self {
            ConsoleRole::Admin => 1,
            ConsoleRole::ReadOnly => 2,
            ConsoleRole::Unknown(c) => c,
        }
    }

    /// The role of stored code `c`.
    pub(crate) const fn from_code(c: u8) -> Self {
        match c {
            1 => ConsoleRole::Admin,
            2 => ConsoleRole::ReadOnly,
            c => ConsoleRole::Unknown(c),
        }
    }

    /// The preset name `GET /v1/me` reports (`unknown` for an unknown code).
    pub(crate) const fn name(self) -> &'static str {
        match self {
            ConsoleRole::Admin => CONSOLE_ADMIN_ROLE,
            ConsoleRole::ReadOnly => CONSOLE_READ_ONLY_ROLE,
            ConsoleRole::Unknown(_) => "unknown",
        }
    }
}

/// The console's identity record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Identity {
    /// The role byte ([`ROLE_PDK`]).
    pub(crate) role: u8,
    /// The console.
    pub(crate) console_id: ConsoleId,
    /// The console's local realm (its administrators' realm).
    pub(crate) realm: RealmId,
}

/// One console administrator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Admin {
    /// The administrator.
    pub(crate) principal_id: PrincipalId,
    /// The login name.
    pub(crate) login: LoginName,
    /// Its password credential.
    pub(crate) credential_id: CredentialId,
    /// The Argon2id verifier.
    pub(crate) verifier: PhcString,
    /// Bumped by every password set.
    pub(crate) generation: CredentialGeneration,
    /// Must change the password (not enforced in slice 1).
    pub(crate) must_change: bool,
    /// Active, disabled or revoked.
    pub(crate) state: CredentialState,
    /// Its console role.
    pub(crate) role: ConsoleRole,
}

/// Why the store could not be opened, created or written.
#[derive(Debug)]
pub(crate) enum ConsoleStoreError {
    /// An I/O error (the open or write failed; a failed write's outcome is decided by the next open's replay).
    Io(io::Error),
    /// The journal is damaged: a torn, invalid, unknown or out-of-order frame, or no identity record.
    Damaged(&'static str),
    /// `init` found an existing journal.
    Exists,
    /// A record could not be encoded (a field over its bound).
    Encode,
}

impl std::fmt::Display for ConsoleStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "console store I/O error: {}", e.kind()),
            Self::Damaged(why) => write!(f, "console store damaged: {why}"),
            Self::Exists => f.write_str("the console store already exists"),
            Self::Encode => f.write_str("a console store record is over its bound"),
        }
    }
}

impl From<io::Error> for ConsoleStoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

struct State {
    file: File,
    next_seq: u64,
    admins: Vec<Admin>,
    enrollment: Enrollment,
    /// The `0xC010` trust policy ([`trust`]).
    trust: Option<trust::StoredTrust>,
    /// A write failed: the file may end in a partial frame, so nothing more is appended until a restart replays it.
    broken: bool,
    /// Opened under a same-boot [`POISON_FILE`] marker (or one that could not be judged): nothing was replayed, and every
    /// read and write answers [`StoreError::Unavailable`] ([`ConsoleStore::live`]).
    refused: bool,
    /// The store directory (where [`POISON_FILE`] is written).
    dir: PathBuf,
    /// Test fault hook: a batch's bytes are written, then its `fdatasync` fails (an outcome-unknown batch).
    #[cfg(test)]
    fail_sync: bool,
}

/// Writes one batch's bytes and makes them durable (`fdatasync`). An error leaves the batch possibly durable: it
/// poisons the store for this boot ([`poison`]) before it returns, and the store never retries the sync.
fn write_batch(s: &mut State, bytes: &[u8]) -> io::Result<()> {
    let r = write_and_sync(s, bytes);
    if r.is_err() {
        poison(&s.dir);
    }
    r
}

fn write_and_sync(s: &mut State, bytes: &[u8]) -> io::Result<()> {
    s.file.write_all(bytes)?;
    #[cfg(test)]
    if s.fail_sync {
        return Err(io::Error::other("injected fdatasync failure"));
    }
    s.file.sync_data()
}

/// The boot-scoped poison marker in the store directory, holding the `boot_id` of the boot whose journal write or
/// `fdatasync` failed. After such a failure the page cache may hold frames the disk does not, so a restart in the same
/// boot would replay records a later power loss drops (and the request ID lookup would answer `found: true` for one):
/// a same-boot open is refused instead, and only a reboot (a different `boot_id`) replays from the disk again.
pub(crate) const POISON_FILE: &str = "POISONED";

/// The kernel's ID of the running boot.
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// Test override of [`boot_id`], per store directory: the console's writes run on tokio worker threads, so a
/// thread-local would not reach them, and per-directory entries keep concurrent tests apart.
#[cfg(test)]
static BOOT_ID_FOR_TEST: Mutex<Vec<(PathBuf, String)>> = Mutex::new(Vec::new());

/// Makes [`boot_id`] answer `boot_id` for the store in `dir` (tests: a same-boot restart or a reboot).
#[cfg(test)]
pub(crate) fn set_boot_id_for_test(dir: &Path, boot_id: &str) {
    let mut m = BOOT_ID_FOR_TEST.lock().unwrap();
    m.retain(|(d, _)| d != dir);
    m.push((dir.to_path_buf(), boot_id.to_owned()));
}

/// The running boot's ID (trimmed), as the store in `dir` sees it.
#[cfg_attr(
    not(test),
    allow(unused_variables, reason = "`dir` keys the test override only")
)]
fn boot_id(dir: &Path) -> io::Result<String> {
    #[cfg(test)]
    if let Some((_, b)) = BOOT_ID_FOR_TEST
        .lock()
        .map_err(|_| io::Error::other("boot id override lock"))?
        .iter()
        .find(|(d, _)| d == dir)
    {
        return Ok(b.clone());
    }
    std::fs::read_to_string(BOOT_ID_PATH).map(|s| s.trim().to_owned())
}

/// Whether `id` is a boot ID as the kernel writes it: 36 characters, lowercase hex with `-` at 8, 13, 18 and 23.
fn well_formed_boot_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}

/// The 16 bytes of a [`well_formed_boot_id`] (its 32 hex digits in order), or `None`.
fn boot_id_bytes(id: &str) -> Option<[u8; 16]> {
    if !well_formed_boot_id(id) {
        return None;
    }
    let hex: Vec<u8> = id.bytes().filter(|b| *b != b'-').collect();
    let mut out = [0u8; 16];
    for (o, pair) in out.iter_mut().zip(hex.chunks(2)) {
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// Test fault hook: the store directories whose next open starts with failing syncs, so the recovery batch an open
/// writes ([`ConsoleStore::recover`]) fails.
#[cfg(test)]
static FAIL_SYNC_AT_OPEN_FOR_TEST: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Makes the next [`ConsoleStore::open`] of `dir` start with failing syncs (once).
#[cfg(test)]
pub(crate) fn fail_syncs_at_open_for_test(dir: &Path) {
    FAIL_SYNC_AT_OPEN_FOR_TEST
        .lock()
        .unwrap()
        .push(dir.to_path_buf());
}

/// Whether this open of `dir` starts with failing syncs (consumes the request).
#[cfg(test)]
fn fail_sync_at_open(dir: &Path) -> bool {
    let mut m = FAIL_SYNC_AT_OPEN_FOR_TEST.lock().unwrap();
    let before = m.len();
    m.retain(|d| d != dir);
    m.len() != before
}

/// Writes [`POISON_FILE`] in `dir` with the running boot's ID: mode 0600, never through a symlink (an existing marker
/// is unlinked, then created with `O_CREAT | O_EXCL`, which never follows one). Not synced: it only has to survive a
/// same-boot restart. A failure is logged and the store stays broken; it never panics.
fn poison(dir: &Path) {
    let path = dir.join(POISON_FILE);
    let written = boot_id(dir).and_then(|b| {
        if !well_formed_boot_id(&b) {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?
            .write_all(format!("{b}\n").as_bytes())
    });
    if let Err(e) = written {
        tracing::error!(
            f.errno_class = ?e.kind(),
            "console store: a journal write failed and the boot-scoped poison marker could not be written; the store \
             stays broken, but a restart in this boot would replay what the page cache holds"
        );
    }
}

/// What the store directory's [`POISON_FILE`] says about this open.
#[derive(Debug, PartialEq, Eq)]
enum Poison {
    /// No marker: open as usual.
    Clear,
    /// Refuse the open: the marker names this boot, or it or the running boot's ID cannot be read or parsed (fail
    /// closed).
    Refuse(&'static str),
    /// The marker names another boot: the disk is all a replay can see, so replay, then remove the marker.
    Rebooted { marker: String, current: String },
}

fn poison_state(dir: &Path) -> Poison {
    let path = dir.join(POISON_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Poison::Clear,
        Err(_) => return Poison::Refuse("the poison marker cannot be read"),
        Ok(m) if !m.file_type().is_file() => {
            return Poison::Refuse("the poison marker is not a regular file");
        }
        Ok(_) => {}
    }
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Poison::Refuse("the poison marker cannot be read");
    };
    let marker = text.trim();
    if !well_formed_boot_id(marker) {
        return Poison::Refuse("the poison marker is not a boot ID");
    }
    let current = match boot_id(dir) {
        Ok(c) if well_formed_boot_id(&c) => c,
        _ => return Poison::Refuse("the running boot's ID cannot be read"),
    };
    if marker == current {
        Poison::Refuse("a journal write failed earlier in this boot")
    } else {
        Poison::Rebooted {
            marker: marker.to_owned(),
            current,
        }
    }
}

/// The identity record of `bytes`' first frame (a refused open reads only that: the console's ID and realm).
fn first_identity(bytes: &[u8]) -> Result<Identity, ConsoleStoreError> {
    match frame::decode(bytes) {
        Decoded::Ok(f, _) if f.seq == 1 && f.record_type == REC_IDENTITY => {
            decode_identity(&f.payload).ok_or(ConsoleStoreError::Damaged("identity record"))
        }
        _ => Err(ConsoleStoreError::Damaged("no identity record")),
    }
}

/// The journal-backed console store.
pub(crate) struct ConsoleStore {
    identity: Identity,
    state: Mutex<State>,
}

impl std::fmt::Debug for ConsoleStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsoleStore")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

fn journal_path(dir: &Path) -> PathBuf {
    dir.join(JOURNAL_FILE)
}

fn encode_identity(i: &Identity) -> Vec<u8> {
    let mut p = Vec::with_capacity(33);
    p.push(i.role);
    p.extend_from_slice(i.console_id.as_bytes());
    p.extend_from_slice(i.realm.as_bytes());
    p
}

const fn state_code(s: CredentialState) -> u8 {
    match s {
        CredentialState::Active => 1,
        CredentialState::Disabled => 2,
        CredentialState::Revoked => 3,
    }
}

fn encode_admin(a: &Admin) -> Result<Vec<u8>, ConsoleStoreError> {
    let login = a.login.as_str().as_bytes();
    let verifier = a.verifier.as_str().as_bytes();
    let login_len = u8::try_from(login.len()).map_err(|_| ConsoleStoreError::Encode)?;
    let verifier_len = u16::try_from(verifier.len()).map_err(|_| ConsoleStoreError::Encode)?;
    let mut p = Vec::with_capacity(47 + login.len() + verifier.len());
    p.extend_from_slice(a.principal_id.as_bytes());
    p.extend_from_slice(a.credential_id.as_bytes());
    p.extend_from_slice(&a.generation.get().to_be_bytes());
    p.push(state_code(a.state));
    p.push(u8::from(a.must_change));
    p.push(login_len);
    p.extend_from_slice(login);
    p.extend_from_slice(&verifier_len.to_be_bytes());
    p.extend_from_slice(verifier);
    // WP-D1-01 T3: the role, always written (nv-stx7's condition 1)
    p.push(a.role.code());
    Ok(p)
}

/// A cursor over a payload that refuses to read past its end.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }
    fn id(&mut self) -> Option<[u8; 16]> {
        self.take(16)?.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }
}

fn decode_identity(p: &[u8]) -> Option<Identity> {
    let mut c = Cursor(p);
    let role = c.u8()?;
    let console_id = ConsoleId::from_bytes(c.id()?).ok()?;
    let realm = RealmId::from_bytes(c.id()?).ok()?;
    // D329a-R2: production or pdk; any other byte fails the open (unknown is refused, never read as production)
    (c.0.is_empty() && matches!(role, ROLE_PRODUCTION | ROLE_PDK)).then_some(Identity {
        role,
        console_id,
        realm,
    })
}

fn decode_admin(p: &[u8]) -> Option<Admin> {
    let mut c = Cursor(p);
    let principal_id = PrincipalId::from_bytes(c.id()?).ok()?;
    let credential_id = CredentialId::from_bytes(c.id()?).ok()?;
    let generation = CredentialGeneration::new(u64::from_be_bytes(c.take(8)?.try_into().ok()?))?;
    let state = match c.u8()? {
        1 => CredentialState::Active,
        2 => CredentialState::Disabled,
        3 => CredentialState::Revoked,
        _ => return None,
    };
    let must_change = match c.u8()? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let login_len = usize::from(c.u8()?);
    let login = LoginName::new(std::str::from_utf8(c.take(login_len)?).ok()?).ok()?;
    let verifier_len = usize::from(u16::from_be_bytes(c.take(2)?.try_into().ok()?));
    let verifier = std::str::from_utf8(c.take(verifier_len)?).ok()?.to_owned();
    // a record written before WP-D1-01 T3 has no role byte: console.admin, so no administrator loses access
    let role = match c.0 {
        [] => ConsoleRole::Admin,
        [code] => ConsoleRole::from_code(*code),
        _ => return None,
    };
    Some(Admin {
        principal_id,
        login,
        credential_id,
        verifier: PhcString::from_stored(verifier),
        generation,
        must_change,
        state,
        role,
    })
}

/// Appends one single-frame batch and makes it durable.
fn append(file: &mut File, seq: u64, record_type: u16, payload: Vec<u8>) -> io::Result<()> {
    let bytes = Frame {
        flags: FLAG_BATCH_START | FLAG_BATCH_END,
        seq,
        record_type,
        payload_version: PAYLOAD_V1,
        payload,
    }
    .encode()
    .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    file.write_all(&bytes)?;
    file.sync_data()
}

/// Commits one administrator batch under the held lock: `updated`'s `0xC002` record, then `recs`, which must all be C1
/// records continuing the chain (else nothing is written). One durable batch (`fdatasync` before return); a failed
/// write or `fdatasync` breaks the store until the next open's replay decides, and reports the batch to
/// [`crate::api::audit::note_unknown`] so the request may reconcile by its ID.
fn commit_admin<E>(s: &mut State, updated: Admin, recs: Vec<Rec>) -> Result<(), TxnError<E>> {
    let mut link = s.enrollment.c1_next();
    for r in &recs {
        let Rec::C1(c) = r else {
            return Err(TxnError::Store(StoreError::Unavailable));
        };
        if (c.index, c.prev) != link {
            return Err(TxnError::Store(StoreError::Unavailable));
        }
        link = (c.index.saturating_add(1), c.digest());
    }
    if s.broken {
        return Err(TxnError::Store(StoreError::Unavailable));
    }
    let mut frames = vec![(
        REC_ADMIN,
        PAYLOAD_V1,
        encode_admin(&updated).map_err(|_| TxnError::Store(StoreError::Unavailable))?,
    )];
    for r in &recs {
        frames.push(r.encode().ok_or(TxnError::Store(StoreError::Unavailable))?);
    }
    let n = frames.len();
    let mut bytes = Vec::new();
    for (i, (record_type, payload_version, payload)) in frames.into_iter().enumerate() {
        let mut flags = 0;
        if i == 0 {
            flags |= FLAG_BATCH_START;
        }
        if i + 1 == n {
            flags |= FLAG_BATCH_END;
        }
        let frame = Frame {
            flags,
            seq: s.next_seq.saturating_add(i as u64),
            record_type,
            payload_version,
            payload,
        }
        .encode()
        .map_err(|_| TxnError::Store(StoreError::Unavailable))?;
        bytes.extend_from_slice(&frame);
    }
    if write_batch(s, &bytes).is_err() {
        s.broken = true;
        crate::api::audit::note_unknown(&recs);
        return Err(TxnError::Store(StoreError::OutcomeUnknown));
    }
    s.next_seq = s.next_seq.saturating_add(n as u64);
    apply_admin(&mut s.admins, updated);
    for r in recs {
        s.enrollment.apply(r);
    }
    Ok(())
}

/// Upserts `a` into `admins` (by principal).
fn apply_admin(admins: &mut Vec<Admin>, a: Admin) {
    if let Some(slot) = admins.iter_mut().find(|x| x.principal_id == a.principal_id) {
        *slot = a;
    } else {
        admins.push(a);
    }
}

impl ConsoleStore {
    /// Creates the journal in `dir` (an existing directory) with the identity and the first administrator, both durable
    /// (file and directory synced) before it returns.
    ///
    /// # Errors
    /// [`ConsoleStoreError::Exists`] when a journal is already there; I/O and encode errors.
    pub(crate) fn create(
        dir: &Path,
        identity: Identity,
        admin: Admin,
    ) -> Result<Arc<Self>, ConsoleStoreError> {
        let path = journal_path(dir);
        let mut file = match OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(ConsoleStoreError::Exists);
            }
            Err(e) => return Err(e.into()),
        };
        let admin_payload = encode_admin(&admin)?;
        append(&mut file, 1, REC_IDENTITY, encode_identity(&identity))?;
        append(&mut file, 2, REC_ADMIN, admin_payload)?;
        // the new name is durable only once its directory is
        File::open(dir)?.sync_all()?;
        Ok(Arc::new(Self {
            identity,
            state: Mutex::new(State {
                file,
                next_seq: 3,
                admins: vec![admin],
                enrollment: Enrollment::default(),
                trust: None,
                broken: false,
                refused: false,
                dir: dir.to_path_buf(),
                #[cfg(test)]
                fail_sync: false,
            }),
        }))
    }

    /// Opens the journal in `dir` and replays it, unless a [`POISON_FILE`] marker of this boot (or one that cannot be
    /// judged) is there: then only the identity is read, nothing is replayed, and the store answers every read and
    /// write [`StoreError::Unavailable`] while the process stays up. A marker of another boot is removed after the
    /// replay, once the `con.store.recovered` C1 record is durable ([`Self::recover`]).
    ///
    /// # Errors
    /// I/O errors, and [`ConsoleStoreError::Damaged`] for anything but a clean sequence of known v1 frames that starts
    /// with the identity.
    pub(crate) fn open(dir: &Path) -> Result<Arc<Self>, ConsoleStoreError> {
        let path = journal_path(dir);
        let bytes = std::fs::read(&path)?;
        let poison = poison_state(dir);
        if let Poison::Refuse(reason) = poison {
            tracing::error!(
                f.reason = reason,
                "console store refused at open: a journal write may not be durable and this boot's page cache could \
                 replay it; every read and write answers unavailable until a reboot"
            );
            return Ok(Arc::new(Self {
                identity: first_identity(&bytes)?,
                state: Mutex::new(State {
                    file: OpenOptions::new().append(true).open(&path)?,
                    // never written: the store is broken and refused
                    next_seq: 0,
                    admins: Vec::new(),
                    enrollment: Enrollment::default(),
                    trust: None,
                    broken: true,
                    refused: true,
                    dir: dir.to_path_buf(),
                    #[cfg(test)]
                    fail_sync: false,
                }),
            }));
        }
        let mut at = 0usize;
        let mut expect_seq = 1u64;
        let mut identity = None;
        let mut admins = Vec::new();
        let mut enrollment = Enrollment::default();
        let mut trust = None;
        // the frames of the batch being read: applied only once its BATCH_END frame is read
        let mut batch: Vec<Frame> = Vec::new();
        while at < bytes.len() {
            let rest = bytes
                .get(at..)
                .ok_or(ConsoleStoreError::Damaged("offset"))?;
            let (f, len) = match frame::decode(rest) {
                Decoded::Ok(f, len) => (f, len),
                Decoded::Short => return Err(ConsoleStoreError::Damaged("torn final frame")),
                Decoded::Invalid { .. } => return Err(ConsoleStoreError::Damaged("invalid frame")),
            };
            let starts = f.flags & FLAG_BATCH_START != 0;
            if f.seq != expect_seq
                || f.flags & !(FLAG_BATCH_START | FLAG_BATCH_END) != 0
                || starts != batch.is_empty()
                || !(f.payload_version == PAYLOAD_V1
                    || (f.payload_version == PAYLOAD_C1 && f.record_type == REC_AUDIT))
            {
                return Err(ConsoleStoreError::Damaged(
                    "frame out of order, outside a batch or of another version",
                ));
            }
            let ends = f.flags & FLAG_BATCH_END != 0;
            batch.push(f);
            if ends {
                for f in batch.drain(..) {
                    match (f.record_type, identity.is_some()) {
                        (REC_IDENTITY, false) => {
                            identity = Some(
                                decode_identity(&f.payload)
                                    .ok_or(ConsoleStoreError::Damaged("identity record"))?,
                            );
                        }
                        (REC_ADMIN, true) => apply_admin(
                            &mut admins,
                            decode_admin(&f.payload)
                                .ok_or(ConsoleStoreError::Damaged("admin record"))?,
                        ),
                        (
                            REC_DEVICE_AUTHORIZATION
                            | REC_REGISTERED_DEVICE
                            | REC_DEV_SESSION
                            | REC_OS_ACTION
                            | REC_DEV_BUILD
                            | REC_DEV_ARTIFACT
                            | REC_DEV_BUNDLE
                            | REC_CORE_BOOTSTRAP
                            | REC_ENROLLMENT_GRANT
                            | REC_AUDIT
                            | REC_DEVICE_GROUP
                            | REC_DEV_RUN
                            | REC_DEV_FAULT
                            | REC_PACKAGE_CACHE
                            | REC_DEPLOYMENT_JOB
                            | REC_DEVICE_ROLLOUT
                            | REC_CACHE_EVICTED
                            | REC_PACKAGE_SOURCE
                            | REC_IMPORT_OPERATION
                            | REC_PROFILE_DEPLOYMENT
                            | REC_BUDGET_COUNTER
                            | REC_AUTHORIZATION_PRUNED,
                            true,
                        ) => enrollment.apply(
                            Rec::decode(f.record_type, f.payload_version, &f.payload)
                                .ok_or(ConsoleStoreError::Damaged("enrollment record"))?,
                        ),
                        (REC_TRUST_POLICY, true) => {
                            trust = Some(
                                trust::StoredTrust::decode(&f.payload)
                                    .ok_or(ConsoleStoreError::Damaged("trust policy record"))?,
                            );
                        }
                        // a second identity, a record before the identity, or a type this build does not know (all
                        // critical)
                        _ => return Err(ConsoleStoreError::Damaged("unexpected record type")),
                    }
                }
            }
            at = at.saturating_add(len);
            expect_seq = expect_seq.saturating_add(1);
        }
        if !batch.is_empty() {
            return Err(ConsoleStoreError::Damaged("torn batch"));
        }
        let identity = identity.ok_or(ConsoleStoreError::Damaged("no identity record"))?;
        // the C1 records are one hash chain (SEAM-18 OD-TEL-22 (a), C1a)
        if !enrollment.c1_chained() {
            return Err(ConsoleStoreError::Damaged("C1 audit chain"));
        }
        let file = OpenOptions::new().append(true).open(&path)?;
        let store = Arc::new(Self {
            identity,
            state: Mutex::new(State {
                file,
                next_seq: expect_seq,
                admins,
                enrollment,
                trust,
                broken: false,
                refused: false,
                dir: dir.to_path_buf(),
                #[cfg(test)]
                fail_sync: fail_sync_at_open(dir),
            }),
        });
        // a marker of an earlier boot: the replay above read what the disk holds, so the marker has done its work once
        // the recovery is on the C1 chain
        if let Poison::Rebooted { marker, current } = poison {
            store.recover(dir, &marker, &current);
        }
        Ok(store)
    }

    /// After a replay under an earlier boot's poison marker (`marker`, the running boot `current`): writes the
    /// `con.store.recovered` C1 record (SEAM-23 0x000B001F, action 70) in its own batch, and only once it is durable
    /// removes the marker. A batch that fails poisons the store again ([`write_batch`] rewrites the marker with this
    /// boot's ID) and leaves it broken, so a same-boot reopen is refused; a record that cannot be built leaves the marker
    /// and the store as they are (the next open in another boot tries again).
    fn recover(&self, dir: &Path, marker: &str, current: &str) {
        let (Some(poisoned), Some(now_boot)) = (boot_id_bytes(marker), boot_id_bytes(current))
        else {
            tracing::error!(
                f.marker_boot_id = %marker,
                f.boot_id = %current,
                "console store replayed after a reboot but the boot IDs do not convert; the recovery is not recorded \
                 and the poison marker stays"
            );
            return;
        };
        let console_id = self.console_id_bytes();
        let written = self.transact(|e: &Enrollment| {
            let chain_index = e.c1.last().map_or(0, |r| r.index);
            let draft = crate::api::audit::store_recovered(poisoned, now_boot, chain_index);
            crate::api::audit::record(e, console_id, crate::now_unix().1, &draft)
                .map(|r| (vec![r], chain_index))
        });
        let chain_index = match written {
            Ok(i) => i,
            Err(e) => {
                tracing::error!(
                    f.marker_boot_id = %marker,
                    f.boot_id = %current,
                    f.outcome_unknown = matches!(e, TxnError::Store(StoreError::OutcomeUnknown)),
                    "console store replayed after a reboot but its con.store.recovered record was not written; the \
                     store stays broken and poisoned"
                );
                return;
            }
        };
        match std::fs::remove_file(dir.join(POISON_FILE)) {
            Ok(()) => tracing::warn!(
                f.marker_boot_id = %marker,
                f.boot_id = %current,
                f.chain_index = chain_index,
                "console store recovered after a reboot: a journal write had failed in an earlier boot; replayed from \
                 the disk, recorded con.store.recovered and removed the poison marker"
            ),
            Err(e) => tracing::error!(
                f.errno_class = ?e.kind(),
                f.marker_boot_id = %marker,
                f.boot_id = %current,
                "console store replayed after a reboot and recorded con.store.recovered but could not remove the poison \
                 marker"
            ),
        }
    }

    /// The state under the lock, unless the open was refused ([`POISON_FILE`]).
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] if the lock is poisoned or the open was refused.
    fn live(&self) -> Result<std::sync::MutexGuard<'_, State>, StoreError> {
        let s = self.state.lock().map_err(|_| StoreError::Unavailable)?;
        if s.refused {
            return Err(StoreError::Unavailable);
        }
        Ok(s)
    }

    /// Whether the open was refused by a same-boot (or unjudgeable) [`POISON_FILE`] marker (a poisoned lock counts as
    /// refused). Startup asks it so a refused store keeps the process up without deciding anything from its (unread)
    /// state.
    pub(crate) fn refused(&self) -> bool {
        match self.state.lock() {
            Ok(s) => s.refused,
            Err(_) => true,
        }
    }

    /// Reads the enrollment state.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] if the store's lock is poisoned or the open was refused.
    pub(crate) fn read<R>(&self, f: impl FnOnce(&Enrollment) -> R) -> Result<R, StoreError> {
        let s = self.live()?;
        Ok(f(&s.enrollment))
    }

    /// Reads the enrollment state only while every batch's outcome is known: after a batch whose write or
    /// `fdatasync` failed, the state may lack a record that is durable after all (the next open's replay decides), so
    /// an answer about a record's absence would be a guess.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] if the store's lock is poisoned or a batch's outcome is unknown.
    pub(crate) fn read_settled<R>(
        &self,
        f: impl FnOnce(&Enrollment) -> R,
    ) -> Result<R, StoreError> {
        let s = self.live()?;
        if s.broken {
            return Err(StoreError::Unavailable);
        }
        Ok(f(&s.enrollment))
    }

    /// One enrollment transaction under the store lock: `f` reads the state and returns the records to commit (one
    /// durable batch, `fdatasync` before return) and its answer. The records are applied to the state only once the
    /// batch is durable; with no records nothing is written.
    ///
    /// # Errors
    /// `f`'s error; [`TxnError::Store`] when the batch is refused before its first write or may or may not be
    /// durable (the next open's replay decides; nothing more is appended until then).
    pub(crate) fn transact<R, E>(
        &self,
        f: impl FnOnce(&Enrollment) -> Result<(Vec<Rec>, R), E>,
    ) -> Result<R, TxnError<E>> {
        let mut s = self.live().map_err(TxnError::Store)?;
        let (recs, answer) = f(&s.enrollment).map_err(TxnError::Refused)?;
        if recs.is_empty() {
            return Ok(answer);
        }
        // the batch's C1 records continue the chain (index and link from the state), else nothing is written
        let mut link = s.enrollment.c1_next();
        for r in &recs {
            if let Rec::C1(c) = r {
                if (c.index, c.prev) != link {
                    return Err(TxnError::Store(StoreError::Unavailable));
                }
                link = (c.index.saturating_add(1), c.digest());
            }
        }
        if s.broken {
            return Err(TxnError::Store(StoreError::Unavailable));
        }
        let mut bytes = Vec::new();
        let n = recs.len();
        for (i, r) in recs.iter().enumerate() {
            let mut flags = 0;
            if i == 0 {
                flags |= FLAG_BATCH_START;
            }
            if i + 1 == n {
                flags |= FLAG_BATCH_END;
            }
            let (record_type, payload_version, payload) =
                r.encode().ok_or(TxnError::Store(StoreError::Unavailable))?;
            let frame = Frame {
                flags,
                seq: s.next_seq.saturating_add(i as u64),
                record_type,
                payload_version,
                payload,
            }
            .encode()
            .map_err(|_| TxnError::Store(StoreError::Unavailable))?;
            bytes.extend_from_slice(&frame);
        }
        if write_batch(&mut s, &bytes).is_err() {
            s.broken = true;
            crate::api::audit::note_unknown(&recs);
            return Err(TxnError::Store(StoreError::OutcomeUnknown));
        }
        s.next_seq = s.next_seq.saturating_add(n as u64);
        for r in recs {
            s.enrollment.apply(r);
        }
        Ok(answer)
    }

    /// The console's identity.
    /// This console's `ConsoleId` bytes: the producer of its C1 audit records.
    /// Appends one raw single-frame batch at the next sequence number, bypassing every check: how a test plants a
    /// legacy or a damaged record.
    #[cfg(test)]
    pub(crate) fn append_raw(&self, record_type: u16, payload_version: u16, payload: Vec<u8>) {
        let mut s = self.state.lock().unwrap();
        let bytes = Frame {
            flags: FLAG_BATCH_START | FLAG_BATCH_END,
            seq: s.next_seq,
            record_type,
            payload_version,
            payload,
        }
        .encode()
        .unwrap();
        s.file.write_all(&bytes).unwrap();
        s.file.sync_data().unwrap();
        s.next_seq += 1;
    }

    /// Test fault hook: every later batch is written and then its `fdatasync` fails, so its outcome is unknown.
    #[cfg(test)]
    pub(crate) fn fail_syncs(&self) {
        self.state.lock().unwrap().fail_sync = true;
    }

    /// Swaps the journal's handle for a read-only one on `journal`, so the next batch's write fails as a disk would:
    /// how a test fails a batch (the store is then broken until it is reopened).
    #[cfg(test)]
    pub(crate) fn fail_writes(&self, journal: &std::path::Path) {
        self.state.lock().unwrap().file = File::open(journal).unwrap();
    }

    pub(crate) const fn console_id_bytes(&self) -> [u8; 16] {
        *self.identity.console_id.as_bytes()
    }

    pub(crate) const fn identity(&self) -> Identity {
        self.identity
    }

    /// The active administrator `principal`, if any: its login and credential generation.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] if the store's lock is poisoned.
    pub(crate) fn active_admin(
        &self,
        principal: PrincipalId,
    ) -> Result<Option<(LoginName, CredentialGeneration)>, StoreError> {
        let s = self.live()?;
        Ok(s.admins
            .iter()
            .find(|a| a.principal_id == principal && a.state == CredentialState::Active)
            .map(|a| (a.login.clone(), a.generation)))
    }

    /// Changes the active administrator `principal`'s password (C1c, `POST /v1/me/login-credentials`): one durable batch
    /// of its `0xC002` record (the new `verifier`, the generation after `expected`, `must_change` cleared) and the C1
    /// records `audit` builds from the state, so the change and its record are written together or not at all. The
    /// generation advance ends every session of the principal (SEAM-14 §3.7 `session_generation`).
    ///
    /// # Errors
    /// [`TxnError::Refused`] with `AUZ_STALE_GENERATION` when the administrator is no longer active at `expected` (a
    /// concurrent change), or `audit`'s code; [`TxnError::Store`] when the batch is refused or its outcome unknown.
    pub(crate) fn change_admin_password(
        &self,
        principal: PrincipalId,
        expected: CredentialGeneration,
        verifier: PhcString,
        audit: impl FnOnce(&Enrollment, CredentialId) -> Result<Vec<Rec>, nv_stx_errors::ErrorCode>,
    ) -> Result<(), TxnError<nv_stx_errors::ErrorCode>> {
        let mut s = self.live().map_err(TxnError::Store)?;
        let current = s
            .admins
            .iter()
            .find(|a| {
                a.principal_id == principal
                    && a.generation == expected
                    && a.state == CredentialState::Active
            })
            .cloned()
            .ok_or(TxnError::Refused(nv_stx_errors::auz::AUZ_STALE_GENERATION))?;
        let generation = expected
            .next()
            .map_err(|_| TxnError::Refused(nv_stx_errors::auz::AUZ_STALE_GENERATION))?;
        let updated = Admin {
            verifier,
            generation,
            must_change: false,
            ..current
        };
        let recs = audit(&s.enrollment, updated.credential_id).map_err(TxnError::Refused)?;
        commit_admin(&mut s, updated, recs)
    }

    /// One administrator change under the store lock (WP-D1-01 T3): `f` reads every administrator and the enrollment
    /// state and returns the record to write with its C1 `con.admin.role_changed` record (built from that state, so
    /// it continues the chain), or `None` for no change. Both are one durable batch (`fdatasync` before return), so a
    /// failed audit fails the change, and `f`'s checks (the last `console.admin`, a taken login) see the same state the
    /// write applies to: two concurrent changes can never both pass a check the second would fail.
    ///
    /// # Errors
    /// `f`'s error; [`TxnError::Store`] when the batch is refused before its first write (also when it carries no C1
    /// record, or one out of chain) or may or may not be durable.
    pub(crate) fn change_admin<E>(
        &self,
        f: impl FnOnce(&[Admin], &Enrollment) -> Result<Option<(Admin, Vec<Rec>)>, E>,
    ) -> Result<Option<Admin>, TxnError<E>> {
        let mut s = self.live().map_err(TxnError::Store)?;
        let Some((admin, recs)) = f(&s.admins, &s.enrollment).map_err(TxnError::Refused)? else {
            return Ok(None);
        };
        // an administrator change is never written without its audit record
        if recs.is_empty() {
            return Err(TxnError::Store(StoreError::Unavailable));
        }
        commit_admin(&mut s, admin.clone(), recs)?;
        Ok(Some(admin))
    }

    /// Every administrator record as held in memory (tests: the secrets a byte scan looks for, the roles after a
    /// failed batch).
    #[cfg(test)]
    pub(crate) fn admins(&self) -> Vec<Admin> {
        self.state.lock().unwrap().admins.clone()
    }

    /// The active administrator `principal`'s current role (`None`: no such administrator), read at every request so a
    /// role change applies to the next one.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] if the store's lock is poisoned.
    pub(crate) fn admin_role(
        &self,
        principal: PrincipalId,
    ) -> Result<Option<ConsoleRole>, StoreError> {
        let s = self.live()?;
        Ok(s.admins
            .iter()
            .find(|a| a.principal_id == principal && a.state == CredentialState::Active)
            .map(|a| a.role))
    }

    /// Sets the administrator `principal`'s role durably, its generation unchanged (tests: no role-change route exists
    /// yet, so a test changes it here and the same session's next request sees it).
    #[cfg(test)]
    pub(crate) fn set_role(
        &self,
        principal: PrincipalId,
        role: ConsoleRole,
    ) -> Result<(), StoreError> {
        let mut s = self.state.lock().map_err(|_| StoreError::Unavailable)?;
        let current = s
            .admins
            .iter()
            .find(|a| a.principal_id == principal)
            .cloned()
            .ok_or(StoreError::Unavailable)?;
        let updated = Admin { role, ..current };
        let payload = encode_admin(&updated).map_err(|_| StoreError::Unavailable)?;
        let seq = s.next_seq;
        append(&mut s.file, seq, REC_ADMIN, payload).map_err(|_| StoreError::OutcomeUnknown)?;
        s.next_seq = seq.saturating_add(1);
        apply_admin(&mut s.admins, updated);
        Ok(())
    }

    /// Whether the active administrator `principal` must change its password first (`None`: no such administrator).
    ///
    /// # Errors
    /// [`StoreError::Unavailable`] if the store's lock is poisoned.
    pub(crate) fn admin_must_change(
        &self,
        principal: PrincipalId,
    ) -> Result<Option<bool>, StoreError> {
        let s = self.live()?;
        Ok(s.admins
            .iter()
            .find(|a| a.principal_id == principal && a.state == CredentialState::Active)
            .map(|a| a.must_change))
    }

    /// Sets the administrator `principal`'s `must_change` flag durably, its generation unchanged (tests: a session
    /// issued before stays valid, so the routes' own refusal is what a test sees).
    #[cfg(test)]
    pub(crate) fn set_must_change(
        &self,
        principal: PrincipalId,
        must_change: bool,
    ) -> Result<(), StoreError> {
        let mut s = self.state.lock().map_err(|_| StoreError::Unavailable)?;
        let current = s
            .admins
            .iter()
            .find(|a| a.principal_id == principal)
            .cloned()
            .ok_or(StoreError::Unavailable)?;
        let updated = Admin {
            must_change,
            ..current
        };
        let payload = encode_admin(&updated).map_err(|_| StoreError::Unavailable)?;
        let seq = s.next_seq;
        append(&mut s.file, seq, REC_ADMIN, payload).map_err(|_| StoreError::OutcomeUnknown)?;
        s.next_seq = seq.saturating_add(1);
        apply_admin(&mut s.admins, updated);
        Ok(())
    }
}

/// The store as SEAM-14's local credential store for the console realm.
#[derive(Clone, Debug)]
pub(crate) struct Accounts(pub(crate) Arc<ConsoleStore>);

impl LocalCredentialStore for Accounts {
    fn store_scope(&self) -> AuthorityScope {
        AuthorityScope::Console(self.0.identity.console_id)
    }

    fn lookup(
        &self,
        realm: RealmId,
        login: &LoginName,
    ) -> Result<Option<LocalCredentialRecord>, StoreError> {
        // SEAM-14 INV-AUZ-04: only the console realm's accounts live here
        if realm != self.0.identity.realm {
            return Ok(None);
        }
        let s = self.0.live()?;
        Ok(s.admins
            .iter()
            .find(|a| a.login == *login)
            .map(|a| LocalCredentialRecord {
                credential_id: a.credential_id,
                principal_id: a.principal_id,
                realm,
                verifier: a.verifier.clone(),
                generation: a.generation,
                must_change: a.must_change,
                state: a.state,
            }))
    }

    fn record_verified(
        &self,
        credential: CredentialId,
        generation: CredentialGeneration,
        rehash: Option<PhcString>,
    ) -> Result<Recorded, StoreError> {
        let mut s = self.0.live()?;
        let Some(current) = s
            .admins
            .iter()
            .find(|a| {
                a.credential_id == credential
                    && a.generation == generation
                    && a.state == CredentialState::Active
            })
            .cloned()
        else {
            return Ok(Recorded::Stale);
        };
        if let Some(verifier) = rehash {
            let updated = Admin {
                verifier,
                ..current
            };
            if s.broken {
                return Err(StoreError::Unavailable);
            }
            let payload = encode_admin(&updated).map_err(|_| StoreError::Unavailable)?;
            let seq = s.next_seq;
            // a failed write may or may not be durable: the next open's replay decides (SEAM-20 INV-ERR-13), and no
            // later frame is appended after a possibly partial one
            if append(&mut s.file, seq, REC_ADMIN, payload).is_err() {
                s.broken = true;
                poison(&s.dir);
                return Err(StoreError::OutcomeUnknown);
            }
            s.next_seq = seq.saturating_add(1);
            apply_admin(&mut s.admins, updated);
        }
        Ok(Recorded::Current)
    }
}

#[cfg(test)]
pub(crate) mod tests;
