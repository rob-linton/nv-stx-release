//! Package upload sessions on `agent.mgmt` (SEAM-17 §3.14.2; SEAM-19 §3.9, §3.15; WP-D0-07 S1.7 PR-1): reserve,
//! chunk, inspect, complete (verify and stage) and abort under `/v1/system/plugin-packages/uploads`.
//!
//! - **Authority.** Every upload route needs an unrestricted session of a `node.admin` (the claim's restricted
//!   host-maintenance session is `AUZ_DENIED`, XO ruling Q5). A session belongs to the principal that reserved it; any
//!   other caller gets the concealed 404.
//! - **Kinds.** Every `artifact_kind`. The retired `debug-tool` (operator ruling q78; never reuse), which an older peer
//!   may still send, is `ERR_UNSUPPORTED`, never a malformed message.
//! - **Chunks.** At most [`MAX_CHUNK_BYTES`] each, digest-checked before the range is recorded; identical overlapping
//!   bytes are idempotent, different bytes `MGT_UPLOAD_RANGE_CONFLICT`; at most four writes per session at once.
//! - **Complete** answers 202 and verifies in the background (SEAM-19 §3.15 steps 2-14, production mode, the trust
//!   policy at [`PRODUCTION_TRUST_POLICY`]), then checks the verified manifest against the reservation (step 1,
//!   `DEP_UPLOAD_UNBOUND`). A verified tree is renamed into `staged/<artifact-digest>/`: inert, nothing installed.
//!   Anything else leaves nothing staged. The client polls `GET` for `verified` or `failed`.
//! - **Durable resume (S1.7 PR-2a).** Every lifecycle change of a session is one host-journal `0x0031 UploadProgress`
//!   record (one batch, one `fdatasync`) written before the 2xx: reserve (`open`), complete (`completing`, the full
//!   ranges) and each terminal state. A failed append answers the persistence error and the in-memory session does not
//!   change. A reserve needs [`JOURNAL_FLOOR`] left in the journal's state share. Compaction folds the
//!   records under [`UploadProgressFold`]: a settled upload's frames all go. At start the store folds the
//!   records ([`fold_progress`]): the last record of an upload wins, and only an `open` or `completing` session that has not
//!   expired and whose artifact file still holds every received byte comes back, as `open`. Everything else, and every
//!   upload with a record that does not decode, is dropped with its directory.
//! - **Chunk progress (SEAM-17 R42, R43).** A chunk answered 200 survives a kill. Its bytes are `fdatasync`ed, then
//!   the session's whole received set is written to [`PROGRESS_FILE`] in the upload directory (temporary file,
//!   `fdatasync`, rename, directory `fsync`), under the sessions' lock, before the 200. So the file only ever holds
//!   ranges whose bytes are durable, and a chunk still in flight never appears in another chunk's answer or in the
//!   file. Chunks journal nothing, so the journal stays flat per upload. At start a resumed session takes the file's
//!   ranges when the file is well formed and every range lies within `total_size` and the artifact's length; otherwise
//!   it falls back to the last journalled ranges with one warning ([`read_progress`]).
//! - **Durable staging (S1.7 PR-2b).** A verified artifact is journalled as one host-journal `0x8030` record
//!   (VerificationRecord + staged state, [`staged_rec`]) in the same batch as the session's `0x0031` `verified`
//!   record, one record per staged digest (a digest already recorded gets only the `0x0031`). If that batch fails, the
//!   session fails with the persistence code and a tree this verification created is removed. At start the last
//!   `0x8030` per digest is served when its `staged/<digest>` tree exists ([`fold_staged`]); a tree with no record is
//!   removed, a digest with an undecodable record is not served, and a session whose last `0x0031` is `verified` comes
//!   back verified until its expiry when its digest is served. `verified_at_journal_seq` is the journal's next seq when
//!   the batch is built, under the append's lock: the frame's own seq unless the append rolls a segment, whose header
//!   then takes that seq and the frame the next one.
//! - **Development mode (S1.8 task 3).** The verification policy's mode is the node's persisted mode
//!   ([`crate::devmode::ModeState::admission`]): `Development { epoch }` only in `Development`, so an unsigned artifact
//!   is accepted only there. Before a development outcome is journalled the mode's read lock is taken (after `inner`,
//!   before the journal) and held across the append; an epoch that is no longer current settles the session `failed`
//!   with `DEP_MODE_EPOCH_STALE` and removes a tree this verification created.
//! - **Eligibility after a mode change (S1.8 task 7, ruling R2).** Derived, never a journal state: a served `0x8030`
//!   record of mode `development` is eligible only while the node is in `Development` at that record's epoch. Otherwise
//!   [`PackageHost::staged_record`] refuses it with `DEP_DEV_ONLY_ARTIFACT` (nothing usable for install) and a verified
//!   session of it is shown `failed` with that code. Production-verified records are unaffected. A new verification of
//!   a digest whose record is ineligible journals a fresh `0x8030` record, which supersedes it.
//! - **Sessions are bound to the mode (ruling R3; SEAM-17 §3.14.2 "Mode change").** A session records the node's
//!   `(mode, epoch)` at reservation (a session resumed at start: the mode the journal held before the session's first
//!   surviving `0x0031` record). A complete, or a verified outcome, under another `(mode, epoch)` settles it `failed`
//!   with kind `fenced` `DEP_MODE_EPOCH_STALE` and stages nothing.
//!
//! Residuals (in the PR body): `Store::compact` has no service caller yet (owed
//! to WP-D0-05 S4c-2d), so the fold owner takes effect when it lands; no `0x0040` operation for the 202; the
//! verification clock is the start-up
//! system clock plus the monotonic clock, not SEAM-06 trusted time; the reservation is bound to the principal only (no console binding or epoch yet); uploads are
//! logged with `tracing`, not audited. Staging admits a dependency the requester's own verified session supplies
//! ([`PackageHost::supplied_dependencies`], per the "or supplied" of SEAM-19 §3.15 step 7), but nothing installs yet;
//! the install path, when it lands, must re-resolve each dependency at its exact digest, against the installed set or a
//! still verified same-owner session, and fail closed with `DEP_DEPENDENCY_MISSING` (see [`PackageHost::staged_record`]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::num::NonZeroU64;
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Instant;

use nv_stx_auth::node::journal::NODE_ADMIN_ROLE;
use nv_stx_auth::session::{Restriction, VerifiedSession};
use nv_stx_config::devmode::NodeMode;
use nv_stx_config::staged_artifact::{
    self as staged_rec, CodeTable, Mode, PlatformFact, ProvenanceCode, SignatureCode, Signer,
    SignerAlg, StagedArtifactRecord, StagedState,
};
use nv_stx_config::upload_progress::{self as progress, ProgressState, UploadProgressRecord};
use nv_stx_errors::{ErrorCode, auz, dep, err, mgt, registry};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_mgmt_api::operation::{OperationKind, OperationRecord, OperationState};
use nv_stx_mgmt_api::package::{
    ByteRange, CHUNK_SHA256_HEADER, DEFAULT_EXPIRES_IN_S, MAX_EXPIRES_IN_S, MAX_TOTAL_SIZE,
    ReleaseIdentity, UPLOADS_PATH, UploadFailure, UploadReservation, UploadSession, UploadState,
    VerificationResult,
};
use nv_stx_package::verify::{
    AbiBasis, AdmissionMode, PlatformFacts, StagingSink, VerificationPolicy, Verified,
    verify_stream,
};
use nv_stx_package::{Ceilings, InstallAuthority, TrustPolicy, VerifyError, sha256};
use nv_stx_types::id::{OperationId, PackageUploadId, PrincipalId, RequestId};
use nv_stx_types::{ArtifactDigest, ArtifactKind};
use tokio::io::AsyncRead;

use crate::bootstrap_store::Journal;
use crate::devmode::ModeState;
use crate::journal::fold::{FoldError, FoldKey, FoldOwner};
use crate::journal::store::PersistPhase;
use crate::lifecycle::facts::platform_release_abis;
use crate::mgmt::package_audit::Terminal;

use super::listener::OsEntropy;
use super::local::{ClaimHost, Headers, MAX_BODY_BYTES, Refusal, valid_idempotency_key};
use super::operations::{self as ops, OperationStore};
use super::session::{Answer, Head, read_body};
use super::trust_record::{JournalTrust, fold_trust};

/// The production packages directory (SEAM-19 §3.9; `nvstx-agent` 0750, created by the core `tmpfiles.d`).
pub(crate) const PRODUCTION_PACKAGES_DIR: &str = "/var/lib/nv-stx/packages";
/// The production trust policy (XO ruling Q4; seam note in the PR body).
pub(crate) const PRODUCTION_TRUST_POLICY: &str = "/etc/nv-stx/trust/policy.json";
/// The core package's built-in trust anchors, relative to the share directory (WP-D0-02 task 4; `xtask package-core`
/// installs the pre-release policy there): `/usr/lib/nv-stx/core/share/trust/policy.json` in production.
pub(crate) const BUILTIN_TRUST_REL: &str = "trust/policy.json";
/// The chunk bound (interim: below SEAM-17's 8 MiB default because a chunk is held in memory once).
pub(crate) const MAX_CHUNK_BYTES: u32 = 1024 * 1024;
/// [`MAX_CHUNK_BYTES`] as a length.
const MAX_CHUNK_LEN: usize = 1024 * 1024;
/// Chunk writes per session at once (SEAM-17 §3.14.2).
const MAX_CHUNKS_IN_FLIGHT: usize = 4;
/// Sessions in any state (interim aggregate bound; a terminal one is dropped by `DELETE`).
const MAX_SESSIONS: usize = 32;
/// The node's effective package staging budget (SEAM-19 §3.10 `[resources]`, XO ruling on #1279): node.toml's
/// `staging_budget_bytes` capped at [`MAX_TOTAL_SIZE`]. One value bounds a reservation's `total_size`, the reserved
/// bytes of open and completing sessions together, and the unpacked bytes [`DirSink`] stages for one verification;
/// the resource-policy view's `enforced` member reports this same value (the top level stays declared).
#[must_use]
pub(crate) fn effective_staging_budget(configured: NonZeroU64) -> NonZeroU64 {
    // both operands are non-zero, so the fallback is never taken
    NonZeroU64::new(configured.get().min(MAX_TOTAL_SIZE)).unwrap_or(configured)
}
/// The free space a staged file must leave on the packages filesystem (it also holds the journal and audit).
const STAGING_FREE_FLOOR: u64 = 1024 * 1024 * 1024;
/// The artifact's file inside its upload directory.
const ARTIFACT_FILE: &str = "artifact";
/// A reserve is refused while the journal's state share has less than this left (XO ruling on PR-2a HIGH-1).
const JOURNAL_FLOOR: u64 = 256 * 1024;
/// A session's chunk progress inside its upload directory (SEAM-17 R43): its received ranges, rewritten whole before
/// every chunk's 200 that grows them. 0600, removed with the upload directory.
const PROGRESS_FILE: &str = "progress";
/// [`PROGRESS_FILE`] while it is written; renamed over it once durable.
const PROGRESS_TMP: &str = "progress.tmp";
/// [`PROGRESS_FILE`]'s first bytes.
const PROGRESS_MAGIC: &[u8; 8] = b"NVSTXUP1";
/// [`PROGRESS_FILE`]'s size bound: the magic, a `u16` count, at most [`progress::MAX_RANGES`] ranges of two `u64`s, and
/// a SHA-256. A larger file is never written: a chunk that would take the received set past
/// [`progress::MAX_RANGES`] ranges is refused `ERR_LIMIT_EXCEEDED` before its write. The staging budget stays the
/// artifact bytes (R43 condition 4, option (b), nv-stx3, 18 Nov 2026): every session's file fits inside
/// [`STAGING_FREE_FLOOR`], the free space staging leaves on the same filesystem.
const PROGRESS_FILE_MAX: u64 = 8 + 2 + (progress::MAX_RANGES as u64) * 16 + 32;
const _: () = assert!(PROGRESS_FILE_MAX == 4138);
const _: () = assert!((MAX_SESSIONS as u64) * PROGRESS_FILE_MAX <= STAGING_FREE_FLOOR);
/// The `0x8030` record's `verifier_version`: the agent that ran SEAM-19 §3.15.
const VERIFIER_VERSION: &str = concat!("nv-stx-agent/", env!("CARGO_PKG_VERSION"));

/// The node's packages store (SEAM-19 §3.9): [`PRODUCTION_PACKAGES_DIR`] and [`PRODUCTION_TRUST_POLICY`], or on a bed
/// (`bed_state`, the test-only state root) `<state>/packages` and `<state>/trust/policy.json`. The sessions are
/// journalled in, and resumed from, the node's host `journal`. `None`, with a warning, when it cannot be opened: the
/// agent still serves management, and the upload routes answer dependency_unavailable. `staging_budget` is node.toml's
/// `[resources] staging_budget_bytes`; the store enforces [`effective_staging_budget`] of it.
#[allow(clippy::too_many_arguments)] // the agent's one call site names each of the store's inputs
pub(crate) fn open_for_node(
    bed_state: Option<&Path>,
    platform: PlatformFacts,
    wall_origin_ms: u64,
    journal: Arc<Mutex<dyn Journal>>,
    devmode: Option<Arc<crate::devmode::DevMode>>,
    share: &Path,
    staging_budget: NonZeroU64,
    retention: super::idempotency::Retention,
) -> Option<Arc<PackageHost>> {
    let builtin = share.join(BUILTIN_TRUST_REL);
    let (dir, trust) = bed_state.map_or_else(
        || {
            (
                PathBuf::from(PRODUCTION_PACKAGES_DIR),
                PathBuf::from(PRODUCTION_TRUST_POLICY),
            )
        },
        |s| (s.join("packages"), s.join("trust").join("policy.json")),
    );
    match PackageHost::open_with_budget(
        &dir,
        trust,
        platform,
        wall_origin_ms,
        journal,
        effective_staging_budget(staging_budget),
    ) {
        Ok(p) => {
            let p = p
                .with_devmode(devmode)
                .with_builtin_trust(builtin)
                .with_card_sources(&dir)
                .with_retention(retention);
            // the release layout the provider supervisors walk (`SupervisorConfig::bed`): a bed's state root, owned by
            // its owner, only in the test-only bed-probe-root build
            #[cfg(feature = "bed-probe-root")]
            let p = match bed_state {
                Some(s) => p.with_release_layout(ReleaseLayout {
                    root: s.to_path_buf(),
                    state: &[],
                    owner: fs::metadata(s)
                        .map_or(u32::MAX, |m| std::os::unix::fs::MetadataExt::uid(&m)),
                }),
                None => p,
            };
            Some(Arc::new(p))
        }
        Err(e) => {
            tracing::warn!(
                f.path = %dir.display(),
                error = %e,
                "the packages store is unavailable; the upload routes answer dependency_unavailable"
            );
            None
        }
    }
}

/// The packages store and its upload sessions.
pub(crate) struct PackageHost {
    uploads: PathBuf,
    staged: PathBuf,
    trust_path: PathBuf,
    /// The installed core's built-in trust anchors (WP-D0-02 task 4), read only while `trust_path` does not exist.
    builtin_trust: Option<PathBuf>,
    platform: PlatformFacts,
    /// The host ABIs the nv-stx release defines ([`platform_release_abis`]): staging's ABI basis (nv-stx ruling R2).
    /// `platform.installed_abis` is the installed host's, which installation re-checks against.
    release_abis: BTreeMap<String, Vec<String>>,
    origin: Instant,
    wall_origin_ms: u64,
    /// The node's host journal, shared with the claim store; locked after `inner`, never before.
    journal: Arc<Mutex<dyn Journal>>,
    /// The effective staging budget ([`effective_staging_budget`]; [`MAX_TOTAL_SIZE`] when opened without one): the
    /// largest `total_size` a reservation may declare, the reserved bytes of open and completing sessions together,
    /// and the unpacked bytes one verification may stage, enforced by [`DirSink`] as each file begins (review H1: the
    /// verifier streams files into the sink before the signature is checked, so this bound is the only one before
    /// step 10).
    staging_budget: NonZeroU64,
    /// The node's development-mode state (S1.8 task 3): the verification policy's mode, and the stale-epoch check
    /// before a verified outcome is journalled. `None` verifies under the production policy.
    devmode: Option<Arc<crate::devmode::DevMode>>,
    /// The latest `0x8011` record the journal holds (S6-R23), folded at start and replaced only after a durable
    /// append ([`PackageHost::set_journal_trust`]).
    journal_trust: Mutex<JournalTrust>,
    /// Held across a whole trust PUT or reprovision, so two never both pass the If-Match check. The PUT's replays are
    /// the journal's `0x0042` records ([`super::idempotency`]), which a restart keeps.
    trust_updates: Mutex<()>,
    /// The boot clock and node the `0x0042` records are stamped with and expire by ([`PackageHost::with_retention`];
    /// unwired: never stamped, never expired).
    retention: super::idempotency::Retention,
    /// The journal's `0x0042` frames, each decoded once ([`super::idempotency::Decoded`]).
    idem_decoded: super::idempotency::Decoded,
    /// The core upgrade's facts (WP-D1-03 T6a, task 1): the plan checks' sources and the restart reconciliation's. The
    /// agent's store has the card's ([`PackageHost::with_card_sources`], `crate::upgrade::sources::CardSources`); a
    /// store opened without them has [`crate::upgrade::start::NoSources`], which fails every plan closed.
    upgrade_sources: Arc<dyn crate::upgrade::reconcile::UpgradeSources>,
    /// Where an upgrade's start queues the updater's request (`UPDATER_QUEUE_DIR`; a test's own directory).
    updater_queue: PathBuf,
    /// The core-upgrade routes' process memory: the `committing` gate starts, readiness, view times. Locked after the
    /// journal, never before.
    upgrades: Mutex<crate::upgrade::reconcile::UpgradeMem>,
    /// The upgrade routes' answers by (principal, Idempotency-Key, route), newest last, at most
    /// [`crate::upgrade::reconcile::MAX_REPLAYS`]; held across a whole plan or start (taken before every other lock),
    /// so one key never runs twice (a restart forgets them).
    upgrade_replays: Mutex<Vec<crate::upgrade::reconcile::Replay>>,
    /// HELLO keys 15-16 as [`Self::core_facts`] last read them, published after every reconciliation pass (row 26r3
    /// attempt 6, MAJOR): a core upgrade completes inside a live console session (at its `GET` or the readiness
    /// driver), and the session watches this to re-HELLO, so the console never plans from a stale `core_generation`.
    core_watch: tokio::sync::watch::Sender<([u8; 32], Option<u64>)>,
    /// `GET /v1/system/config` over the console channel (WP-D1-03 T6a): the node and its footprint host, as the
    /// `agent.mgmt` route reads them from the claim host. Unset: the channel's config route is unavailable.
    channel_config: std::sync::OnceLock<ChannelConfig>,
    /// S1.7 PR-2 (`super::installations`): where an installation queues its helper requests and reads their results
    /// (`HELPER_QUEUE_DIR`, `HELPER_RESULTS_DIR`; a test's own directories), and how long it waits for one result.
    helper: (PathBuf, PathBuf, std::time::Duration),
    /// S4.22 (row 43r8c R3): systemd's reason the helper's unit could not start, asked while a request sits untaken
    /// (`nv_stx_config::helper::submit_watched`). The card's reads `systemctl show` of `nv-stx-helper.service`
    /// (`super::installations::helper_start_refused`); unset (a test's own queue, which no unit drains), nothing is
    /// asked.
    helper_start: Option<HelperStartProbe>,
    /// S2.2 task 5d-b-1 (`super::installations`): the provider supervisors the run set drives, reconciled after every
    /// `0x8032` append. Unset (a test's store): no supervisor is started or stopped. Their statuses are also which
    /// provider process has a session up from which admitted release (S2.2 task 5d-a); unset (a test's store, or
    /// before they start), no provider process is known to run.
    providers: std::sync::OnceLock<Arc<super::providers::ProviderSet>>,
    /// Storage admission PR2 (`service_upgrades`, data-service): the storage card's launcher, which the data-service
    /// service upgrade activates and launches storage through without an agent restart. Unset (not a storage card, or a
    /// test's store): a data-service upgrade is refused `ERR_FAILED_PREREQUISITE` before any write.
    storage: std::sync::OnceLock<Arc<super::storage_launch::StorageLauncher>>,
    /// S4.22 (the XO's option (b)): the lb card's launcher, which the data-service service upgrade of an lb release
    /// activates and launches the lb through, as storage's. Unset (not an lb card, or a test's store): an lb
    /// data-service upgrade is refused `ERR_FAILED_PREREQUISITE` before any write.
    lb: std::sync::OnceLock<Arc<super::lb_launch::LbLauncher>>,
    /// Where the restart reconciliation of an installation left `activating` reads `installations/<instance>/`
    /// (`super::installations::reconcile`): the card's layout unless [`PackageHost::with_release_layout`] sets a bed's.
    release_layout: ReleaseLayout,
    /// S1.4 (a) (`super::installations`): the admitted preset's drop-ins by unit, sent before a provider's Start. Unset
    /// (a test's store, an unbudgeted preset): none is sent.
    preset_dropins: std::sync::OnceLock<super::unit_requests::PresetDropins>,
    /// S2.13 PR-4 (`super::dev_bundles`): the admitted node facts and the BOM that admitted them, `dev.bundles.capture`'s
    /// platform facts. Unset (a test's store): the capture is `ERR_UNSUPPORTED`.
    card_facts: std::sync::OnceLock<Arc<super::dev_bundles::CardFacts>>,
    /// OQ-D0-17 (B) slice 1 (`roll_safety`): the CP-019 broker client (`storage.broker.local`) the third-party-runtime
    /// roll's quorum gate reads PD's view through. Unset (a test's store): no view can be read, so every roll is refused.
    broker: std::sync::OnceLock<Arc<dyn super::search::BrokerClient>>,
    /// TPR first install (`meta_first`): the host facts the first-install inference and job read (`roles/<role>/`,
    /// systemd, the member's `services/` directory). Unset (a test's store): no first install is ever inferred, and a
    /// third-party-runtime plan takes the roll gate as before.
    meta_host: std::sync::OnceLock<Arc<dyn meta_first::MetaHost>>,
    /// Held by a metadata member roll's job for its whole run and by `meta_roll::reconcile_left_scheduler` while it
    /// reads and acts: the reconcile never resumes a store a roll is draining.
    pub(crate) roll_guard: Mutex<()>,
    inner: Mutex<Inner>,
}

/// The root, the directories from it to the state directory and the owner every component must have, as
/// `crate::release::ReleaseRoot` takes them: `/`, `var/lib/nv-stx` and root on a card; a bed's state root, none and
/// its owner on a bed (as `super::providers::SupervisorConfig::bed`).
#[derive(Clone, Debug)]
pub(crate) struct ReleaseLayout {
    pub(crate) root: PathBuf,
    pub(crate) state: &'static [&'static str],
    pub(crate) owner: u32,
}

impl ReleaseLayout {
    /// The card's layout.
    pub(crate) fn card() -> Self {
        Self {
            root: PathBuf::from(super::providers::PRODUCTION_ROOT),
            state: &crate::release::CARD_STATE,
            owner: 0,
        }
    }
}

/// What one installation step holds (S1.7 PR-2, `super::installations`): the operation store and served staged
/// records (`inner`), the mode read under the development-mode read lock, and the host journal, taken in that order
/// (`crate::devmode` "Lock order"), so no other change lands between the step's checks and its batch.
pub(crate) struct InstallTxn<'a> {
    pub(crate) journal: &'a mut (dyn Journal + 'static),
    pub(crate) ops: &'a mut OperationStore,
    pub(crate) staged: &'a HashMap<[u8; 32], StagedArtifactRecord>,
    pub(crate) mode: ModeState,
    pub(crate) now_unix_ms: u64,
}

/// Why the helper's unit could not start, or `None` (S4.22; [`PackageHost::helper_start_refused`]).
pub(crate) type HelperStartProbe = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// How long an installation waits for one helper result in production.
const HELPER_WAIT: std::time::Duration = std::time::Duration::from_secs(300);

/// What `GET /v1/system/config` needs besides the packages store (WP-D1-03 T6a, the channel's `observe` route).
pub(crate) struct ChannelConfig {
    pub(crate) node: nv_stx_types::id::NodeId,
    pub(crate) footprint: Option<Arc<crate::footprint::FootprintHost>>,
    /// S1.6 part 3: the applied desired configuration, the agent.mgmt route's own store (`None`: 503, never "0").
    pub(crate) desired: Option<Arc<super::desired_config::DesiredConfigHost>>,
}

/// The trust PUT's operation name (route registry `system.trust.update`), the idempotency binding's operation.
const TRUST_UPDATE_OPERATION: &str = "system.trust.update";

/// The trust PUT's replay renderer for a view over 1 KiB (SEAM-20 §3.16 "digest + resource link"): the view of the
/// journal's `0x8011` record whose generation the recorded entity tag names, rendered as the PUT rendered it.
fn trust_replay_body(
    frames: &[nv_stx_journal::frame::Frame],
    link: &str,
    etag: Option<&str>,
) -> Option<Vec<u8>> {
    use super::trust_record::{RECORD_TYPE, decode_trust_record};
    if link != nv_stx_mgmt_api::trust::TRUST_PATH {
        return None;
    }
    let generation: u64 = etag?.strip_prefix('"')?.strip_suffix('"')?.parse().ok()?;
    let policy = frames
        .iter()
        .rev()
        .filter(|f| f.record_type == RECORD_TYPE)
        .filter_map(|f| decode_trust_record(&f.payload, f.payload_version).ok())
        .map(|(_, p)| p)
        .find(|p| p.generation == generation)?;
    trust_view((TrustSource::Journal, Some(policy))).and_then(|(v, _)| serde_json::to_vec(&v).ok())
}

impl std::fmt::Debug for PackageHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackageHost")
            .field("uploads", &self.uploads)
            .finish_non_exhaustive()
    }
}

/// The bytes reserved against the staging budget and how many sessions hold them: the sum of `total_size` over the
/// open and completing sessions. The ONE computation the reserve check enforces and `GET
/// /v1/system/nodes/{node_id}/reservations` reports (SEAM-17 owner ruling G1-R2), so the two never disagree.
fn reserved_against_budget(inner: &Inner) -> (u64, usize) {
    inner
        .sessions
        .values()
        .filter(|u| matches!(u.state, UploadState::Open | UploadState::Completing))
        .fold((0u64, 0usize), |(bytes, n), u| {
            (
                bytes.saturating_add(u.reservation.total_size),
                n.saturating_add(1),
            )
        })
}

#[derive(Default)]
struct Inner {
    sessions: HashMap<String, Upload>,
    /// (principal, Idempotency-Key) → (the reservation body's SHA-256, upload ID), while the session exists.
    keys: HashMap<(String, String), ([u8; 32], String)>,
    /// Artifact digest → its served `0x8030` record (the record and its `staged/<digest>` tree both exist).
    staged: HashMap<[u8; 32], StagedArtifactRecord>,
    /// The `upload_complete` operations (S6-R15/R16), journalled in the same batches as their sessions' records.
    ops: OperationStore,
}

/// A verified tree in `staged/<digest>/`; `created` when this verification put it there.
struct Staged {
    verified: Verified,
    created: bool,
}

struct Upload {
    upload_id: PackageUploadId,
    owner: PrincipalId,
    key: (String, String),
    /// The reservation body's SHA-256 (the idempotency comparison, journalled so a replay survives a restart).
    request_digest: [u8; 32],
    reservation: UploadReservation,
    state: UploadState,
    received: Vec<ByteRange>,
    /// The bytes `received` covers in its last durable form (the progress file or, after a restart, its source).
    durable: u64,
    in_flight: Vec<ByteRange>,
    /// On the monotonic clock.
    expires_ms: u64,
    /// The artifact file; `None` for a verified session restored at start (its bytes are staged, not uploaded).
    file: Option<Arc<File>>,
    verification: Option<VerificationResult>,
    failure: Option<UploadFailure>,
    /// The node's `(mode, epoch)` the session is bound to (ruling R3); `None` when it could not be read (fail closed:
    /// the session can never complete).
    bound: Option<ModeState>,
    /// The mode and epoch of the served `0x8030` record of a verified session (ruling R2, its eligibility).
    staged_as: Option<(Mode, Option<u64>)>,
    /// The session's `upload_complete` operation (S6-R16): minted by its first complete, recovered at start from the
    /// `0x0040` record whose target names the session.
    operation: Option<OperationId>,
}

/// Whether a staged record of `mode` at `epoch` is eligible under the node's `now` (S1.8 task 7, ruling R2): a
/// production-verified one always; a development-verified one only in `Development` at its own epoch.
/// S2.3 task 5: the core upgrade's `signature_policy` plan check, the staged record's eligibility ([`eligible`]) at the
/// persisted mode and epoch `now`, with a detail either way. A failure is `DEP_DEV_ONLY_ARTIFACT` (ruling R2).
pub(crate) fn signature_policy_check(
    mode: Mode,
    epoch: Option<u64>,
    now: ModeState,
) -> crate::upgrade::start::Check {
    use crate::upgrade::start::Check;
    let at = epoch.map_or_else(|| "none".to_owned(), |e| e.to_string());
    if eligible(mode, epoch, Some(now)) {
        Check::Pass(format!(
            "staged {mode:?} (development epoch {at}) at mode {}, epoch {}",
            now.mode.as_str(),
            now.epoch.get()
        ))
    } else {
        Check::Fail(
            dep::DEP_DEV_ONLY_ARTIFACT,
            format!(
                "signature_policy: a {mode:?} core accepted at development epoch {at} is not usable at mode {}, epoch {}",
                now.mode.as_str(),
                now.epoch.get()
            ),
        )
    }
}

pub(crate) fn eligible(mode: Mode, epoch: Option<u64>, now: Option<ModeState>) -> bool {
    match mode {
        Mode::Production => true,
        Mode::Development => {
            now.is_some_and(|s| s.mode == NodeMode::Development && epoch == Some(s.epoch.get()))
        }
    }
}

/// Why [`PackageHost::staged_record`] gives nothing usable for install.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StagedRefusal {
    /// No served `0x8030` record for the digest (or its tree is gone).
    NotServed,
    /// Served, but not eligible: `DEP_DEV_ONLY_ARTIFACT` (ruling R2).
    Ineligible(ErrorCode),
}

/// A queued core update (`PackageHost::start_core_update`).
#[derive(Debug)]
pub(crate) struct CoreUpdateStarted {
    /// The upgrade's operation ID (the `0x8041` record's key 1).
    pub(crate) upgrade_id: OperationId,
    /// The `started` (or, for a plan, `planned`) record's seq, which the request names.
    pub(crate) journal_seq: u64,
    /// The queued request file; `None` for a plan, which queues nothing.
    pub(crate) request: Option<PathBuf>,
}

/// What [`PackageHost::core_upgrade`] is asked for.
enum CoreAsk<'a> {
    /// The local `core update` verb (#1473): a fresh upgrade, planned and started at once, journalled `started` (one
    /// `0x8041` record, no `planned` one) with node-root `(gid, pid)`'s `dep.upgrade.started` record (action 79).
    Local {
        digest: &'a ArtifactDigest,
        queue: &'a Path,
        root: (u32, u32),
    },
    /// `POST /v1/system/upgrades`: a plan for these expected values, journalled `planned` with `by`'s
    /// `dep.upgrade.planned` record, nothing queued.
    Plan {
        digest: &'a ArtifactDigest,
        expect: crate::upgrade::start::Planned,
        by: &'a super::upgrade_audit::UpgradeActor,
    },
    /// `POST /v1/system/upgrades/{id}/start`: journalled `started` with `by`'s `dep.upgrade.started` record.
    Start {
        id: OperationId,
        queue: &'a Path,
        by: &'a super::upgrade_audit::UpgradeActor,
    },
    /// The agent's self-revert of the unsettled upgrade `of` (R8 (d); q134, XO 22 Nov: settled by the product, no
    /// operator step): a fresh upgrade to `of`'s `from_digest`, planned and started at once like the local verb,
    /// journalled `started` with the system agent's `dep.upgrade.started` record, and queued for the same updater.
    Revert {
        of: &'a nv_stx_config::upgrade_record::CoreUpgradeRecord,
        queue: &'a Path,
    },
}

/// Why no core update was queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CoreUpdateRefusal {
    /// Refused before a plan was journalled.
    Code(ErrorCode),
    /// The plan was journalled `failed_before_boundary` with this first failing check's code.
    Plan {
        code: ErrorCode,
        upgrade_id: OperationId,
    },
}

/// The seq of an upgrade batch's `0x8041` record, its first frame, from the batch's `last` seq (what `append_batch`
/// returns) and its `frames`: one batch's frames take consecutive seqs (SEAM-19 §3.20). The updater's request and the
/// local verb's reply name this record (`CoreUpdateRequest::journal_seq`, "the `0x8041` `Started` record"), never the
/// audit frame that closes the batch.
fn record_seq(last: u64, frames: usize) -> u64 {
    last.saturating_sub(u64::try_from(frames.saturating_sub(1)).unwrap_or(u64::MAX))
}

/// The refusal of a `0x8041` batch the journal did not take. An audited batch (a route's plan or start, or the local
/// verb's start) refused at the audit share's floor is `TEL_AUDIT_RESERVE_FULL`, as every audited mutation's; an I/O
/// error is `ERR_OUTCOME_UNKNOWN`; anything else stays `ERR_PERSISTENCE_FAILED`, #1473's answer.
fn upgrade_persist_refusal(
    e: &crate::journal::store::PersistError,
    audited: bool,
) -> CoreUpdateRefusal {
    use crate::journal::store::PersistError;
    // SEAM-18 INV-TEL-02: the tier is checked before any side effect; the mutation is refused, never done unaudited
    if audited && matches!(e, PersistError::AuditReserveFull) {
        return CoreUpdateRefusal::Code(e.code(PersistPhase::Append));
    }
    // SEAM-20 INV-ERR-13: a failed write or sync may have left the batch durable, so the answer is unknown, never a
    // definite failure (a retry would otherwise plan or start twice); the trust and upload paths answer the same
    if matches!(e, PersistError::Io(_)) {
        return CoreUpdateRefusal::Code(e.code(PersistPhase::Append));
    }
    CoreUpdateRefusal::Code(err::ERR_PERSISTENCE_FAILED)
}

/// The ceilings node-scope staging verifies against (SEAM-16 §3.6 V11, OD-EXT-34 interim (a)): the interim node
/// ceilings, the capability registry and SEAM-16 §3.30's sandbox maxima, standing in for SEAM-21's resource ceilings.
/// Built once; a registry that cannot load is logged once and gives `None`, which step 8 refuses (fail closed).
/// The package verifier's admission mode for a development-mode state machine (SEAM-19 INV-DEP-14): the persisted
/// node mode decides, never a request; `Development { epoch }` only in `Development`, and without a state machine
/// `Production`. [`PackageHost::admission_mode`] and `GET /v1/system/config` both read it from here.
pub(crate) fn admission_mode(devmode: Option<&crate::devmode::DevMode>) -> AdmissionMode {
    devmode.map_or(AdmissionMode::Production, |d| d.state().admission())
}

fn interim_node_ceilings() -> Option<&'static Ceilings> {
    static CEILINGS: OnceLock<Option<Ceilings>> = OnceLock::new();
    CEILINGS
        .get_or_init(|| match Ceilings::interim_node() {
            Ok(c) => Some(c),
            Err(e) => {
                // SEAM-16 INV-EXT-08: a missing ceiling input never passes; every plugin and provider is refused
                tracing::warn!(
                    error = %e,
                    "package staging: the capability registry did not load; no ceilings, step 8 refuses every plugin and provider"
                );
                None
            }
        })
        .as_ref()
}

/// The trust policy a verification runs under (SEAM-19 §3.15; WP-D0-02 task 4). The operator-provisioned policy at
/// `operator` wins whenever it exists; one that cannot be read or parsed, or is not admissible, gives no policy, and
/// never falls back, so a damaged operator policy fails closed. Only when `operator` does not exist are the installed
/// core's built-in anchors (`builtin`) read, under the same admissibility rule. This is the chain of a journal with no
/// `0x8011` record; the verifier and the view run [`load_trust_with_source`] with the journal's latest record first.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn load_trust(operator: &Path, builtin: Option<&Path>) -> Option<TrustPolicy> {
    load_trust_with_source(&JournalTrust::Absent, operator, builtin).1
}

/// Where [`load_trust_with_source`]'s policy came from (S1.6 S6-R20, S6-R23).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrustSource {
    Journal,
    Operator,
    Builtin,
    None,
}

/// The effective trust policy and its source (S6-R23); `TrustSource::None` exactly when the policy is `None`. If the
/// journal holds any `0x8011` record, its latest one alone decides: its policy when it decodes and is admissible,
/// otherwise no policy, never an older record, the operator file or the built-in anchors. With no `0x8011` record,
/// the operator file, else the built-in anchors ([`load_trust`]).
pub(crate) fn load_trust_with_source(
    journal: &JournalTrust,
    operator: &Path,
    builtin: Option<&Path>,
) -> (TrustSource, Option<TrustPolicy>) {
    match journal {
        JournalTrust::Policy { policy, .. } if admissible_policy(policy) => {
            warn_retired(policy, TrustSource::Journal);
            return (TrustSource::Journal, Some(policy.clone()));
        }
        // SEAM-19 INV-DEP-52: a corrupt or inadmissible latest 0x8011 record fails closed (S6-R23)
        JournalTrust::Policy { .. } | JournalTrust::Corrupt { .. } => {
            return (TrustSource::None, None);
        }
        JournalTrust::Absent => {}
    }
    let parse = |b: Vec<u8>| TrustPolicy::from_json(&b).ok().filter(admissible_policy);
    let (source, policy) = match fs::read(operator) {
        Ok(b) => (TrustSource::Operator, parse(b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (
            TrustSource::Builtin,
            builtin.and_then(|p| fs::read(p).ok()).and_then(parse),
        ),
        // SEAM-19 INV-DEP-52: an unreadable operator policy fails closed, never the built-in anchors
        Err(_) => (TrustSource::None, None),
    };
    match policy {
        Some(p) => {
            warn_retired(&p, source);
            (source, Some(p))
        }
        None => (TrustSource::None, None),
    }
}

/// One WARN per retired `allowed_kinds`/`allowed_classes` entry the effective policy named (operator ruling q78): the
/// entry was skipped and is never allowed, and the rest of the policy is in force, so no reprovision is needed.
fn warn_retired(policy: &TrustPolicy, source: TrustSource) {
    for entry in &policy.retired_skipped {
        tracing::warn!(
            entry = %entry,
            source = ?source,
            "trust policy names a retired kind or class (operator ruling q78): skipped, never allowed"
        );
    }
}

/// The view of a trust key: ID, algorithm and fingerprint, never the public key bytes (S1.6 S6-R20).
fn key_view(k: &nv_stx_package::trust::TrustKeyRef) -> nv_stx_mgmt_api::trust::KeyView {
    nv_stx_mgmt_api::trust::KeyView {
        key_id: k.key_id.clone(),
        alg: k.alg.as_str().to_owned(),
        fingerprint: nv_stx_package::digest::hex(&k.fingerprint),
    }
}

/// `TrustView` of the effective policy [`load_trust_with_source`] gives (S1.6 S6-R20, S6-R23), with the policy's
/// generation for the ETag; `None` when a freshness time has no RFC 3339 form.
pub(crate) fn trust_view(
    effective: (TrustSource, Option<TrustPolicy>),
) -> Option<(nv_stx_mgmt_api::trust::TrustView, Option<u64>)> {
    use nv_stx_mgmt_api::trust::{
        BuilderView, FreshnessView, PublisherView, TrustSourceWire, TrustView,
    };
    let (source, policy) = effective;
    let Some(p) = policy else {
        return Some((TrustView::unavailable(), None));
    };
    let at = |s: u64| Rfc3339Millis::from_unix_millis(s.checked_mul(1000)?);
    let freshness = FreshnessView {
        sequence: p.freshness.sequence,
        issued_at: at(p.freshness.issued_at_s)?,
        expires_at: at(p.freshness.expires_at_s)?,
        revoked_digests: p
            .freshness
            .revoked_digests
            .iter()
            .map(ToString::to_string)
            .collect(),
        revoked_keys: p.freshness.revoked_keys.clone(),
        min_security_version: p.freshness.min_security_version.clone(),
    };
    let generation = p.generation.to_string();
    let view = TrustView {
        authority_scope: nv_stx_mgmt_api::meta::AuthorityScopeWire::Node,
        source: match source {
            TrustSource::Journal => TrustSourceWire::Journal,
            TrustSource::Operator => TrustSourceWire::Operator,
            TrustSource::Builtin => TrustSourceWire::Builtin,
            TrustSource::None => TrustSourceWire::None,
        },
        revision: Some(generation.clone()),
        policy_class: Some(
            match p.policy_class {
                nv_stx_package::PolicyClass::Production => "production",
                nv_stx_package::PolicyClass::PreRelease => "pre-release",
                nv_stx_package::PolicyClass::Fixture => "fixture",
            }
            .to_owned(),
        ),
        generation: Some(generation),
        roots: p.roots.iter().map(key_view).collect(),
        publishers: p
            .publishers
            .iter()
            .map(|r| PublisherView {
                publisher_id: r.publisher_id.clone(),
                keys: r.keys.iter().map(key_view).collect(),
                allowed_kinds: r
                    .allowed_kinds
                    .iter()
                    .map(|k| k.as_str().to_owned())
                    .collect(),
                // the schema's kebab-case string: the enum's own serde form
                allowed_classes: r
                    .allowed_classes
                    .iter()
                    .filter_map(|c| match serde_json::to_value(c) {
                        Ok(serde_json::Value::String(s)) => Some(s),
                        _ => None,
                    })
                    .collect(),
            })
            .collect(),
        builders: p
            .builders
            .iter()
            .map(|r| BuilderView {
                builder_id: r.builder_id.clone(),
                keys: r.keys.iter().map(key_view).collect(),
                allowed_source_repos: r.allowed_source_repos.clone(),
            })
            .collect(),
        freshness: Some(freshness),
        freshness_max_age_s: Some(p.freshness_max_age_s),
        anti_rollback: p.anti_rollback.clone(),
        unavailable_reason: None,
        latest_record_seq: None,
    };
    Some((view, Some(p.generation)))
}

/// `GET /v1/system/trust` (`system.trust.get`, S1.6 S6-R20): node.admin only; the policy the package verifier runs
/// under, read through the same [`load_trust`] from the same paths. Without a packages store there is no verifier
/// policy either: `source` `none`.
pub(crate) fn trust_route(v: &VerifiedSession, host: &ClaimHost) -> Answer {
    // SEAM-14 INV-AUZ-13: node configuration is node.admin's, never the claim's restricted session
    if let Err(r) = host.require_node_admin(v) {
        return Answer::Refused(r);
    }
    match trust_body(host.packages.as_deref()) {
        Ok((b, Some(g))) => Answer::Tagged(200, b, format!("\"{g}\"")),
        Ok((b, None)) => Answer::Json(200, b),
        Err(code) => Answer::Refused(Refusal::problem(code)),
    }
}

/// The `system.trust.get` body and its generation (the ETag), for the local route and the console channel alike
/// (SEAM-23 §3.12 step 10: a channel request runs the same handler as the route).
///
/// # Errors
/// `ERR_INTERNAL` when the view cannot be built or encoded.
pub(crate) fn trust_body(
    packages: Option<&PackageHost>,
) -> Result<(Vec<u8>, Option<u64>), ErrorCode> {
    let view = match packages {
        // S6i C5: when the latest 0x8011 record is why no policy is in force, the view names it (reason and seq);
        // it still serves no policy (SEAM-19 INV-DEP-52)
        Some(p) => match trust_view(p.effective_trust()) {
            Some((v, None)) if v.source == nv_stx_mgmt_api::trust::TrustSourceWire::None => {
                Some(match p.latest_trust_failure() {
                    Some((seq, f)) => (
                        nv_stx_mgmt_api::trust::TrustView::latest_record_failed(f.reason(), seq),
                        None,
                    ),
                    None => (v, None),
                })
            }
            other => other,
        },
        None => Some((nv_stx_mgmt_api::trust::TrustView::unavailable(), None)),
    };
    let (view, generation) = view.ok_or(err::ERR_INTERNAL)?;
    let body = serde_json::to_vec(&view).map_err(|_| err::ERR_INTERNAL)?;
    Ok((body, generation))
}

/// `PUT /v1/system/trust` (`system.trust.update`, S1.6 S6-R24), in the ruling's order: node.admin (the session is
/// verified by the caller: 401 before this), Idempotency-Key, If-Match present (428), the body within
/// [`MAX_BODY_BYTES`] (413), then [`PackageHost::update_trust`] with every `X-Nv-Stx-Trust-Timestamp` value (F3 of
/// #2150). Every refusal journals nothing. Never channel-delegable (registry row), so this is its only caller.
pub(crate) async fn trust_update_route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    v: &VerifiedSession,
    host: &ClaimHost,
    request: &RequestId,
) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    // SEAM-14 INV-AUZ-13: node configuration is node.admin's, never the claim's restricted session
    if let Err(r) = host.require_node_admin(v) {
        return refuse(r);
    }
    let key = match idempotency_key(&head) {
        Ok(k) => k,
        Err(r) => return refuse(r),
    };
    // SEAM-17 INV-MGT-11: a revision-guarded mutation without If-Match is 428, never applied blind
    let if_match = match head.headers.all("if-match").as_slice() {
        [] => return refuse(Refusal::problem(err::ERR_PRECONDITION_REQUIRED)),
        [one] => (*one).to_owned(),
        _ => return refuse(Refusal::problem(err::ERR_REVISION_CONFLICT)),
    };
    let body = match read_body(s, &head, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(r) => return refuse(r),
    };
    // F3 of #2150: every trust timestamp header value (the head parser stores names lowercase)
    let timestamp = head.headers.all(TRUST_TIMESTAMP_HEADER_LC);
    match host.packages.as_deref() {
        Some(p) => p.update_trust(v.principal_id, &key, &if_match, &timestamp, &body, request),
        // SEAM-17 INV-MGT-34: no packages store, no verifier policy to replace
        None => refuse(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE)),
    }
}

/// [`nv_stx_mgmt_api::trust::TRUST_TIMESTAMP_HEADER`] as the head parser stores it (lowercase).
pub(crate) const TRUST_TIMESTAMP_HEADER_LC: &str = "x-nv-stx-trust-timestamp";

/// How far ahead of trusted time a trust timestamp's `issued_at_s` may be (the console's bound, F3 of #2150).
pub(crate) const MAX_ISSUED_AHEAD_S: u64 = 300;

/// The field problem `freshness` of a trust PUT whose timestamp is refused for `reason`, logged (never the envelope's
/// bytes) and journalling nothing.
fn freshness_refused(actor: PrincipalId, reason: &'static str) -> Refusal {
    tracing::warn!(
        f.principal_id = %actor.to_text(),
        f.reason = reason,
        "trust update refused: its freshness is not a trust-root-signed timestamp"
    );
    Refusal::field("freshness")
}

/// The decoded trust timestamp envelope of a trust PUT's [`TRUST_TIMESTAMP_HEADER_LC`] `values`: `None` without the
/// header; one value of at most `MAX_TRUST_TIMESTAMP_HEADER_BYTES`, checked before any decoding, that is unpadded
/// base64url, else the field problem `freshness`.
fn trust_timestamp_envelope(
    values: &[&str],
    actor: PrincipalId,
) -> Result<Option<Vec<u8>>, Refusal> {
    use nv_stx_mgmt_api::trust::MAX_TRUST_TIMESTAMP_HEADER_BYTES;
    let text = match values {
        [] => return Ok(None),
        [one] => *one,
        _ => return Err(freshness_refused(actor, "timestamp_repeated")),
    };
    if text.len() > MAX_TRUST_TIMESTAMP_HEADER_BYTES {
        return Err(freshness_refused(actor, "timestamp_too_large"));
    }
    nv_stx_mgmt_api::recovery::b64url_decode(text)
        .map(Some)
        .ok_or_else(|| freshness_refused(actor, "timestamp_not_base64url"))
}

/// The SEAM-20 §3.16 `body_digest` a trust PUT binds its Idempotency-Key to: the body's [`super::idempotency::body_digest`]
/// alone without a timestamp, else SHA-256 over a domain tag, that digest and the decoded envelope's SHA-256, so the
/// same key and body with another envelope (or none) is a conflict, never a replay of the first answer.
fn trust_put_digest(body: &[u8], envelope: Option<&[u8]>) -> [u8; 32] {
    let digest = super::idempotency::body_digest(body);
    let Some(e) = envelope else {
        return digest;
    };
    let mut input = b"nv-stx/mgt/trust-put/v1\0".to_vec();
    input.extend_from_slice(&digest);
    input.extend_from_slice(&sha256(e));
    sha256(&input)
}

/// The trust-timestamp rule of a trust PUT replacing `current` with `next` (finding F3 of #2150; the console's rule,
/// `services/nv-stx-console/src/api/trust.rs`): the SHA-256 of the envelope that verified, `None` when none was sent,
/// or the refusal. When `next.freshness` differs from `current`'s, the envelope is required: it must verify under
/// `verify_trust_timestamp` against the STORED policy's roots (so a rotation is two PUTs: the new roots with the
/// freshness unchanged, then the new root's timestamp), its block must equal `next.freshness` exactly, its `sequence`
/// must be above the stored one (else `DEP_ROLLBACK_REFUSED`), and with trusted time `trusted_now_s` its `issued_at_s`
/// at most [`MAX_ISSUED_AHEAD_S`] ahead. Without trusted time only that bound is skipped, with a WARN. An unchanged
/// freshness needs no envelope; one sent anyway must still verify and equal. Every refusal is logged, never the bytes.
// SEAM-19 INV-DEP-11: the revocation state step 12 judges comes only from a trust-root-signed timestamp, and its
// sequence never goes back
pub(crate) fn check_trust_timestamp(
    envelope: Option<&[u8]>,
    current: &TrustPolicy,
    next: &TrustPolicy,
    trusted_now_s: Option<u64>,
    actor: PrincipalId,
) -> Result<Option<[u8; 32]>, Refusal> {
    let changed = next.freshness != current.freshness;
    let Some(envelope) = envelope else {
        return if changed {
            Err(freshness_refused(actor, "timestamp_missing"))
        } else {
            Ok(None)
        };
    };
    let verified = nv_stx_package::trust::verify_trust_timestamp(envelope, &current.roots)
        .map_err(|e| freshness_refused(actor, e.reason()))?;
    if verified != next.freshness {
        return Err(freshness_refused(actor, "timestamp_mismatch"));
    }
    if !changed {
        return Ok(Some(sha256(envelope)));
    }
    if verified.sequence <= current.freshness.sequence {
        tracing::warn!(
            f.principal_id = %actor.to_text(),
            f.seq = verified.sequence,
            "trust update refused: the timestamp sequence is not above the stored sequence"
        );
        return Err(Refusal::problem(dep::DEP_ROLLBACK_REFUSED));
    }
    match trusted_now_s {
        Some(now) if verified.issued_at_s > now.saturating_add(MAX_ISSUED_AHEAD_S) => {
            return Err(freshness_refused(actor, "timestamp_issued_in_future"));
        }
        Some(_) => {}
        None => tracing::warn!(
            f.principal_id = %actor.to_text(),
            f.seq = verified.sequence,
            f.clk = "unqualified",
            "trust update: no trusted time, so the timestamp's issued_at bound is not checked"
        ),
    }
    Ok(Some(sha256(envelope)))
}

/// Whether the agent may verify under `policy`: never a `fixture`-class policy, except in a build with the sealed
/// test feature `bed-probe-root`, whose bed reads the policy from its state root.
fn admissible_policy(policy: &TrustPolicy) -> bool {
    class_admissible(policy.policy_class)
}

/// Whether this build may verify under a policy of `class`, the class half of [`admissible_policy`] and the only
/// filter on a reprovision's C2 class (nv-stx's ruling on #1249 MED-2, condition 1).
fn class_admissible(class: nv_stx_package::PolicyClass) -> bool {
    // SEAM-19 INV-DEP-52: no card accepts a fixture policy; dropped, production verification refuses at step 10
    cfg!(feature = "bed-probe-root") || class != nv_stx_package::PolicyClass::Fixture
}

/// Creates `d` 0750 if absent; it must then be a directory, never a symlink.
fn ensure_dir(d: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o750).create(d) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }?;
    if fs::symlink_metadata(d)?.is_dir() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{} is not a directory",
            d.display()
        )))
    }
}

/// [`PackageHost::reprovision_trust`]'s answer (S1.6 S6-R27).
pub(crate) enum Reprovision {
    /// In force: the `TrustView` body and its ETag.
    Done { body: Vec<u8>, tag: String },
    /// Refused; nothing journalled.
    Refused {
        code: ErrorCode,
        field: Option<&'static str>,
        params: Option<BTreeMap<String, nv_stx_errors::map::problem::ParamValue>>,
    },
}

/// `ERR_RESERVE_EXHAUSTED` with `params.budget` naming the budget that is exhausted (DoD-2, EX-D0-04): `sessions`,
/// `staging_bytes`, `journal_floor` or `busy`, so a refusal shows which one decided it. The call site logs the numbers.
fn reserve_exhausted(budget: &'static str) -> Answer {
    use nv_stx_errors::map::problem::ParamValue;
    let params = BTreeMap::from([("budget".to_owned(), ParamValue::Text(budget.to_owned()))]);
    Answer::RefusedWith(err::ERR_RESERVE_EXHAUSTED, params)
}

/// The code a refusal renders, by name from the registry (never a second local spelling).
fn name(code: ErrorCode) -> String {
    registry::lookup(code).map_or_else(String::new, |e| e.name().to_owned())
}

impl PackageHost {
    /// The store under `root` (`uploads/` and `staged/` are created 0750 if absent), with the sessions `journal`'s
    /// `0x0031` records prove resumable ([`fold_progress`], [`PackageHost::resumable`]). Every other upload directory
    /// and any staging left by an earlier process is reclaimed: nothing can reach it.
    ///
    /// # Errors
    /// `root` is missing or not a directory, or a subdirectory cannot be created.
    #[cfg(test)]
    pub(crate) fn open(
        root: &Path,
        trust_path: PathBuf,
        platform: PlatformFacts,
        wall_origin_ms: u64,
        journal: Arc<Mutex<dyn Journal>>,
    ) -> io::Result<Self> {
        Self::open_with_budget(
            root,
            trust_path,
            platform,
            wall_origin_ms,
            journal,
            effective_staging_budget(NonZeroU64::MAX),
        )
    }

    /// [`PackageHost::open`] enforcing `staging_budget` (already [`effective_staging_budget`]) from the start: the
    /// sessions resumed from the journal are held to it too.
    ///
    /// # Errors
    /// As [`PackageHost::open`].
    pub(crate) fn open_with_budget(
        root: &Path,
        trust_path: PathBuf,
        platform: PlatformFacts,
        wall_origin_ms: u64,
        journal: Arc<Mutex<dyn Journal>>,
        staging_budget: NonZeroU64,
    ) -> io::Result<Self> {
        let staging_budget = effective_staging_budget(staging_budget);
        if !fs::symlink_metadata(root)?.is_dir() {
            return Err(io::Error::other(format!(
                "{} is not a directory",
                root.display()
            )));
        }
        let (uploads, staged) = (root.join("uploads"), root.join("staged"));
        ensure_dir(&uploads)?;
        ensure_dir(&staged)?;
        // S6-R23: the latest 0x8011 record, folded once; an unreadable journal is no policy (fail closed)
        let journal_trust = match journal.lock() {
            Ok(j) => fold_trust(j.frames()),
            Err(_) => JournalTrust::Corrupt { seq: None },
        };
        let host = Self {
            uploads,
            staged,
            trust_path,
            builtin_trust: None,
            platform,
            release_abis: platform_release_abis(),
            origin: Instant::now(),
            wall_origin_ms,
            journal,
            staging_budget,
            devmode: None,
            journal_trust: Mutex::new(journal_trust),
            trust_updates: Mutex::new(()),
            retention: super::idempotency::Retention::unwired(),
            idem_decoded: super::idempotency::Decoded::default(),
            upgrade_sources: Arc::new(crate::upgrade::start::NoSources),
            updater_queue: PathBuf::from(nv_stx_config::core_update::UPDATER_QUEUE_DIR),
            upgrades: Mutex::new(crate::upgrade::reconcile::UpgradeMem::default()),
            upgrade_replays: Mutex::new(Vec::new()),
            core_watch: tokio::sync::watch::Sender::new(([0; 32], None)),
            channel_config: std::sync::OnceLock::new(),
            helper: (
                PathBuf::from(nv_stx_config::helper::HELPER_QUEUE_DIR),
                PathBuf::from(nv_stx_config::helper::HELPER_RESULTS_DIR),
                HELPER_WAIT,
            ),
            helper_start: Some(Arc::new(|| {
                super::installations::helper_start_refused(&crate::footprint::HostSources)
            })),
            providers: std::sync::OnceLock::new(),
            storage: std::sync::OnceLock::new(),
            lb: std::sync::OnceLock::new(),
            release_layout: ReleaseLayout::card(),
            preset_dropins: std::sync::OnceLock::new(),
            card_facts: std::sync::OnceLock::new(),
            broker: std::sync::OnceLock::new(),
            meta_host: std::sync::OnceLock::new(),
            roll_guard: Mutex::new(()),
            inner: Mutex::new(Inner::default()),
        };
        let staged = host.load_staged()?;
        let mut resumed = host.resume(&staged);
        for e in fs::read_dir(&host.uploads)?.flatten() {
            if !resumed
                .sessions
                .contains_key(&*e.file_name().to_string_lossy())
            {
                let _ = fs::remove_dir_all(e.path());
            }
        }
        resumed.staged = staged;
        host.recover_operations(&mut resumed);
        *host.lock() = resumed;
        Ok(host)
    }

    /// S6-R16 at start: the operation store the journal's `0x0040` records prove. A non-terminal operation takes its
    /// upload session's replayed outcome when that is `verified` (succeeded) or `failed`; otherwise it becomes
    /// `awaiting_reconciliation` (SEAM-17 §3.7). The new revs are one batch; a failed append leaves the store as
    /// journalled. Each resumed session is linked to its operation by target.
    fn recover_operations(&self, inner: &mut Inner) {
        let Ok(mut journal) = self.journal.lock() else {
            tracing::warn!("operations: the host journal is unavailable; no operation is served");
            return;
        };
        let mut store = OperationStore::from_frames(journal.frames());
        let outcomes: HashMap<[u8; 16], ProgressState> = fold_progress(journal.frames())
            .into_iter()
            .map(|r| (*r.upload_id.as_bytes(), r.state))
            .collect();
        let now = self.wall_now_ms();
        let (mut batch, mut revs) = (Vec::new(), Vec::new());
        // S6-R18b: a 0x0040 record whose operation could not be named makes the store unreadable (logged once by
        // `from_frames`): nothing is reconciled
        let reconcile = if store.unreadable() {
            Vec::new()
        } else {
            store.newest()
        };
        for rec in reconcile {
            // S2.2 task 7b: a service upgrade is `service_upgrades::resume`'s alone. A planned one stays planned
            // until its /start, and a running one is re-asked there; reconciling it here would make resume install
            // an upgrade that was never started
            if rec.state.is_terminal() || rec.kind == OperationKind::ServiceUpgrade {
                continue;
            }
            let outcome = ops::upload_of_target(&rec.target)
                .and_then(|u| outcomes.get(u.as_bytes()).copied());
            let (state, code) = match outcome {
                Some(ProgressState::Verified) => (OperationState::Succeeded, None),
                // the 0x0031 record keeps no failure code: the outcome is known, its detail is not
                Some(ProgressState::Failed) => {
                    (OperationState::Failed, Some(name(err::ERR_INTERNAL)))
                }
                _ if rec.state == OperationState::AwaitingReconciliation => continue,
                _ => (OperationState::AwaitingReconciliation, None),
            };
            let n = ops::next(rec, state, code.as_deref(), now);
            match ops::entry(&n) {
                Ok(e) => {
                    batch.push(e);
                    revs.push(n);
                }
                Err(e) => {
                    tracing::warn!(f.operation_id = %n.operation_id.to_text(), error = %e, "operations: no reconciled record");
                }
            }
        }
        if !batch.is_empty() {
            // SEAM-19 INV-DEP-09: the reconciled revs are one batch, applied only once durable
            match journal.append_batch(&batch) {
                Ok(_) => {
                    for n in revs {
                        store.apply(n);
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "operations: the reconciled states were not journalled");
                }
            }
        }
        drop(journal);
        // S6-R18b: an unreadable store links no session to an operation, so no answer names one
        let unreadable = store.unreadable();
        for u in inner.sessions.values_mut() {
            u.operation = store
                .of_target(&ops::upload_target(&u.upload_id))
                .filter(|_| !unreadable)
                .map(|r| r.operation_id);
        }
        inner.ops = store;
    }

    /// The agent's wall clock, in Unix milliseconds.
    fn wall_now_ms(&self) -> u64 {
        self.wall_origin_ms.saturating_add(self.now_ms())
    }

    /// The next rev of `u`'s operation in `state`, when it has one that is not terminal.
    fn op_next(
        &self,
        store: &OperationStore,
        u: &Upload,
        state: OperationState,
        code: Option<&str>,
    ) -> Option<OperationRecord> {
        // S6-R18b: an unreadable store is never appended to
        if store.unreadable() {
            return None;
        }
        let prev = store.get(&u.operation?)?;
        (!prev.state.is_terminal()).then(|| ops::next(prev, state, code, self.wall_now_ms()))
    }

    /// The operations `principal` may see (S6-R15): every one for `admin`, otherwise only those it initiated; newest
    /// first, at most [`ops::MAX_LISTED`]. `Err` while the store is unreadable (S6-R18b), for every caller.
    pub(crate) fn operations(
        &self,
        principal: PrincipalId,
        admin: bool,
    ) -> Result<Vec<OperationRecord>, ()> {
        let inner = self.lock();
        if inner.ops.unreadable() {
            return Err(());
        }
        Ok(inner
            .ops
            .newest()
            .into_iter()
            // SEAM-17 INV-MGT-09: another principal's operation is not listed
            .filter(|r| admin || r.initiated_by == principal)
            .take(ops::MAX_LISTED)
            .cloned()
            .collect())
    }

    /// Every non-terminal operation the store keeps in memory, newest first, and the ids of the operations marked
    /// corrupt (S6-R18), for `GET /v1/recovery/evidence` (the folded store only; no journal read). `Err` while the
    /// store is unreadable (S6-R18b).
    #[allow(clippy::type_complexity)]
    pub(crate) fn pending_operations(
        &self,
    ) -> Result<(Vec<OperationRecord>, Vec<OperationId>), ()> {
        let inner = self.lock();
        if inner.ops.unreadable() {
            return Err(());
        }
        let pending = inner
            .ops
            .newest()
            .into_iter()
            .filter(|r| !r.state.is_terminal())
            .cloned()
            .collect();
        Ok((pending, inner.ops.corrupt_ids()))
    }

    /// Whether the operations store is unreadable (S6-R18b): every operations GET is then a 500 to any session.
    pub(crate) fn operations_unreadable(&self) -> bool {
        self.lock().ops.unreadable()
    }

    /// The operation `id` if `principal` may see it (S6-R15); another's is `None`, as an unknown one.
    pub(crate) fn operation(
        &self,
        principal: PrincipalId,
        admin: bool,
        id: &OperationId,
    ) -> Option<Result<OperationRecord, ()>> {
        let inner = self.lock();
        // S6-R18b: an unreadable store is the defined error for every ID and every caller (it reveals no ID)
        if inner.ops.unreadable() {
            return Some(Err(()));
        }
        // S6-R18 (amended): a corrupt operation is a defined error to one who may see it, never an older rev
        if let Some(by) = inner.ops.corrupt_initiator(id) {
            return (admin || by == Some(principal)).then_some(Err(()));
        }
        inner
            .ops
            .get(id)
            .filter(|r| admin || r.initiated_by == principal)
            .cloned()
            .map(Ok)
    }

    /// The ABI basis staging verifies against and its view names (nv-stx ruling R2; ADMIN §5.2 L196, L200): upload
    /// completion is verified, inert staging, so SEAM-19 §3.15 step 6 checks an artifact's `abi` keys against the
    /// platform release's host ABIs. Installation re-checks every key against the installed host
    /// (`AbiBasis::InstalledHost`) and refuses `DEP_ABI_INCOMPATIBLE` when no compatible host is installed.
    fn abi_basis(&self) -> AbiBasis<'_> {
        AbiBasis::PlatformRelease(&self.release_abis)
    }

    /// The platform facts the lifecycle preflight admitted (`lifecycle::facts::admit`), which this store verifies
    /// against; the node view (`GET /v1/system/nodes/{node_id}`, S6-R7) reports them from here.
    pub(crate) fn platform(&self) -> &PlatformFacts {
        &self.platform
    }

    /// The store verifying under the node's development-mode state (S1.8 task 3).
    pub(crate) fn with_devmode(mut self, devmode: Option<Arc<crate::devmode::DevMode>>) -> Self {
        self.devmode = devmode;
        self
    }

    /// The admission mode this store verifies uploads under: the one source of staging's `VerificationPolicy.mode`
    /// and of `verification_policy` in `GET /v1/system/config` (S5c-R3), so the two cannot disagree.
    pub(crate) fn admission_mode(&self) -> AdmissionMode {
        admission_mode(self.devmode.as_deref())
    }

    /// The installed core's built-in trust anchors (WP-D0-02 task 4; SEAM-19 §3.15), used only while no operator
    /// policy exists at the trust path.
    /// The effective trust policy and its source (S6-R23): the one source of the verifier and `GET /v1/system/trust`.
    pub(crate) fn effective_trust(&self) -> (TrustSource, Option<TrustPolicy>) {
        match self.journal_trust.lock() {
            Ok(j) => load_trust_with_source(&j, &self.trust_path, self.builtin_trust.as_deref()),
            // a poisoned holder is no policy, never the file (fail closed)
            Err(_) => (TrustSource::None, None),
        }
    }

    /// Replaces the journal-held latest `0x8011` record with `policy` (exact JSON bytes `json`). The caller calls it
    /// only after the batch holding that record is durable (S6-R23; the PUT route, S6h-2).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn set_journal_trust(&self, json: Vec<u8>, policy: TrustPolicy) {
        // the seq of the journal's latest 0x8011 record, the one just made durable (the journal is locked alone)
        let seq = self
            .journal
            .lock()
            .ok()
            .and_then(|j| {
                j.frames()
                    .iter()
                    .filter(|f| f.record_type == super::trust_record::RECORD_TYPE)
                    .map(|f| f.seq)
                    .max()
            })
            .unwrap_or(0);
        let next = JournalTrust::Policy { json, policy, seq };
        match self.journal_trust.lock() {
            Ok(mut j) => *j = next,
            Err(p) => *p.into_inner() = next,
        }
    }

    /// The trust PUT after its head checks (S1.6 S6-R24): replay or conflict on the key (the journal's `0x0042`
    /// records, [`super::idempotency`]), If-Match against the current effective policy's ETag (stale when there is
    /// none), the body parses, is admissible and keeps the current `policy_class`, its generation is strictly
    /// greater, and a changed `freshness` comes from a trust-root-signed timestamp in `timestamp` (the
    /// [`TRUST_TIMESTAMP_HEADER_LC`] values; [`check_trust_timestamp`]); then ONE batch of the `0x8011` record, its
    /// `0x0042` idempotency record and its `mgt.trust.updated` audit record, and only once it is durable the new policy
    /// takes effect. The key binds the body and the decoded envelope together ([`trust_put_digest`]).
    pub(crate) fn update_trust(
        &self,
        principal: PrincipalId,
        key: &str,
        if_match: &str,
        timestamp: &[&str],
        body: &[u8],
        request: &RequestId,
    ) -> Answer {
        use super::idempotency::{self as idem, Prior};
        let refuse = |c: ErrorCode| Answer::Refused(Refusal::problem(c));
        let now = self.wall_origin_ms.saturating_add(self.now_ms());
        // F3 of #2150: the header is bounded and decoded before the key's binding, which covers its bytes
        let envelope = match trust_timestamp_envelope(timestamp, principal) {
            Ok(e) => e,
            Err(r) => return Answer::Refused(r),
        };
        // held to the end: the If-Match check and the append are one step for every PUT
        let _serial = match self.trust_updates.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let binding = {
            // Per SEAM-20 §3.16, an idempotency store that cannot be read runs nothing
            let Ok(journal) = self.journal.lock() else {
                return refuse(err::ERR_IDEMPOTENCY_STORE_UNAVAILABLE);
            };
            let Some(node) = journal.node_id() else {
                return refuse(err::ERR_INTERNAL);
            };
            let binding = match idem::Binding::new(
                node,
                principal,
                key,
                TRUST_UPDATE_OPERATION,
                nv_stx_mgmt_api::trust::TRUST_PATH,
                Some(if_match),
                trust_put_digest(body, envelope.as_deref()),
            ) {
                Ok(b) => b,
                Err(c) => return refuse(c),
            };
            // SEAM-17 INV-MGT-10: the same key, body and timestamp replay the first answer, across restarts; another
            // body or timestamp is a conflict and nothing runs
            match idem::prior(
                &self.idem_decoded,
                journal.frames(),
                &binding,
                &self.retention.at(Some(node)),
            ) {
                Ok(Prior::Fresh) => binding,
                Ok(Prior::Replay(r)) => {
                    return idem::replay(&r, journal.frames(), &trust_replay_body);
                }
                Ok(Prior::Conflict) => return refuse(err::ERR_IDEMPOTENCY_KEY_REUSED),
                Err(c) => return refuse(c),
            }
        };
        let (_, current) = self.effective_trust();
        // Per SEAM-19 §3.15, with no current policy every If-Match is stale (the first comes from operator provisioning)
        // S6i C5: the 412 names why and the recovery verb, so an operator is not left guessing
        let Some(current) = current else {
            use nv_stx_errors::map::problem::ParamValue;
            let params = [
                ("reason", "no_current_policy"),
                ("recovery", "nv-stxctl trust reprovision"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), ParamValue::Text(v.to_owned())))
            .collect();
            return Answer::RefusedWith(err::ERR_REVISION_CONFLICT, params);
        };
        if if_match != format!("\"{}\"", current.generation) {
            return refuse(err::ERR_REVISION_CONFLICT);
        }
        let Ok(next) = TrustPolicy::from_json(body) else {
            return Answer::Refused(Refusal::field("policy"));
        };
        // SEAM-19 INV-DEP-52: a policy this build may not verify under is never recorded
        if !admissible_policy(&next) {
            return Answer::Refused(Refusal::field("policy_class"));
        }
        // S6-R24: no class change through this route
        if next.policy_class != current.policy_class {
            return Answer::Refused(Refusal::field("policy_class"));
        }
        // Per SEAM-19 §3.15, the trust generation never goes back or repeats
        if next.generation <= current.generation {
            return refuse(dep::DEP_ROLLBACK_REFUSED);
        }
        // F3 of #2150: a changed freshness block only from a timestamp signed by a stored root. The agent has no trusted
        // time of SEAM-06 (`now_unix_s`: the start-up system clock plus the monotonic clock; every audit stamp is
        // `ClockState::Unqualified`), so the issued_at bound is skipped with a WARN and the audit clock says so
        let timestamp_sha256 =
            match check_trust_timestamp(envelope.as_deref(), &current, &next, None, principal) {
                Ok(s) => s,
                Err(r) => return Answer::Refused(r),
            };
        let payload = match super::trust_record::encode_trust_record(body, &next) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "trust update: no 0x8011 record");
                return refuse(err::ERR_LIMIT_EXCEEDED);
            }
        };
        let Some(at) = super::claim_audit::unix_ns(now) else {
            return refuse(err::ERR_INTERNAL);
        };
        // the answer is rendered before the batch, so its idempotency record is in the same batch as the change
        let generation = next.generation;
        let tag = format!("\"{generation}\"");
        let view = trust_view((TrustSource::Journal, Some(next.clone())))
            .and_then(|(v, _)| serde_json::to_vec(&v).ok());
        let Some(view) = view else {
            return refuse(err::ERR_INTERNAL);
        };
        {
            let Ok(mut journal) = self.journal.lock() else {
                return refuse(mgt::MGT_LOCAL_PERSIST_FAILED);
            };
            let Some(node) = journal.node_id() else {
                return refuse(err::ERR_INTERNAL);
            };
            // the batch's audit record carries this request's ID (field 12), so an unknown outcome reconciles by it
            let audit = match super::claim_audit::in_request(request, || {
                super::trust_record::update_audit_record(
                    node,
                    at,
                    *principal.as_bytes(),
                    current.generation,
                    &next,
                    body,
                    timestamp_sha256.as_ref(),
                )
            }) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(error = %e, "trust update: no audit record");
                    return refuse(err::ERR_INTERNAL);
                }
            };
            let Some(audit_ref) = idem::audit_ref(&audit) else {
                return refuse(err::ERR_INTERNAL);
            };
            let outcome = idem::Outcome {
                status: 200,
                body: &view,
                link: nv_stx_mgmt_api::trust::TRUST_PATH,
                etag: Some(&tag),
                resource_id: None,
            };
            // the boot clock at the terminal outcome: the record's stamp, and the clock the last check runs at
            let at = self.retention.at(Some(node));
            let record = match idem::record(&binding, &outcome, audit_ref, now, at.boot) {
                Ok(r) => r,
                Err(c) => return refuse(c),
            };
            // Per SEAM-20 §3.16, under the append's lock, the key is still unrecorded and the capacity holds
            if let Err(e) = idem::admit(
                &self.idem_decoded,
                journal.frames(),
                &binding,
                &at,
                record.2.len(),
            ) {
                return refuse(e.code());
            }
            // SEAM-17 INV-MGT-07: the change, its idempotency record and its audit record are one fdatasync'd batch
            let batch = vec![
                (
                    super::trust_record::RECORD_TYPE,
                    super::trust_record::PAYLOAD_VERSION,
                    payload,
                ),
                record,
                audit,
            ];
            // SEAM-19 INV-DEP-09: one change is one batch, in force only after its fdatasync
            if let Err(e) = journal.append_batch(&batch) {
                tracing::warn!(error = %e, "trust update: the 0x8011 batch was not journalled");
                let code = e.code(PersistPhase::Append);
                // SEAM-20 INV-ERR-13: the batch may be durable; its trust audit record holds `request`
                // (built under `in_request` above), so that record's presence is the batch's durability
                if code == err::ERR_OUTCOME_UNKNOWN {
                    return Answer::Refused(Refusal::outcome_unknown(
                        super::local::request_reconcile(request),
                    ));
                }
                return refuse(code);
            }
        }
        self.set_journal_trust(body.to_vec(), next);
        Answer::Tagged(200, view, tag)
    }

    /// The journal's latest `0x8011` record's seq and why it gives no policy (S6i C5), or `None`.
    pub(crate) fn latest_trust_failure(&self) -> Option<(u64, super::trust_record::LatestFailure)> {
        use super::trust_record::LatestFailure;
        match &*self.journal_trust.lock().ok()? {
            JournalTrust::Corrupt { seq: Some(s) } => Some((*s, LatestFailure::Unreadable)),
            JournalTrust::Policy { policy, seq, .. } if !admissible_policy(policy) => {
                Some((*seq, LatestFailure::Inadmissible))
            }
            _ => None,
        }
    }

    /// `POST /local/v1/trust/reprovision` after the socket's checks (S1.6 S6-R27): node-root `root` (gid, pid)
    /// replaces the trust policy with `json` whatever the latest `0x8011` record says. In order: the policy parses
    /// and is admissible; C2 its class is the class of the highest record whose policy parses and whose class this
    /// build admits (any admissible class when there is none; a fixture-class record never pins it); C1 its
    /// generation is strictly greater than the highest generation any record gives, and when a record's generation cannot be read `over_unreadable` equals their count (the refusal
    /// names their seqs); then C4 ONE batch of the `0x8011` record and `mgt.trust.reprovisioned`, in force only once
    /// durable. Every refusal journals nothing.
    pub(crate) fn reprovision_trust(
        &self,
        root: (u32, u32),
        json: &[u8],
        over_unreadable: Option<u64>,
    ) -> Reprovision {
        use super::trust_record::{self as tr, Reprovisioned};
        let refuse = |code: ErrorCode, field: Option<&'static str>| Reprovision::Refused {
            code,
            field,
            params: None,
        };
        // one step with every trust PUT: the checks and the append never interleave with another change
        let _serial = match self.trust_updates.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let Ok(next) = TrustPolicy::from_json(json) else {
            return refuse(mgt::MGT_FIELD_INVALID, Some("policy"));
        };
        // SEAM-19 INV-DEP-52: a policy this build may not verify under is never recorded
        if !admissible_policy(&next) {
            return refuse(mgt::MGT_FIELD_INVALID, Some("policy_class"));
        }
        let payload = match tr::encode_trust_record(json, &next) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "trust reprovision: no 0x8011 record");
                return refuse(err::ERR_LIMIT_EXCEEDED, None);
            }
        };
        let Some(at) =
            super::claim_audit::unix_ns(self.wall_origin_ms.saturating_add(self.now_ms()))
        else {
            return refuse(err::ERR_INTERNAL, None);
        };
        {
            let Ok(mut journal) = self.journal.lock() else {
                return refuse(mgt::MGT_LOCAL_PERSIST_FAILED, None);
            };
            // S6-R27 C1: every 0x8011 record, not only the latest
            let h = tr::fold_history(journal.frames(), admissible_policy, class_admissible);
            // S6-R27 C2: no class change through recovery either
            if h.class.is_some_and(|c| c != next.policy_class) {
                return refuse(mgt::MGT_FIELD_INVALID, Some("policy_class"));
            }
            // Per SEAM-19 §3.15 and S6-R27 C1, the generation never goes back or repeats, corrupt records included
            if h.highest.is_some_and(|g| next.generation <= g) {
                return refuse(dep::DEP_ROLLBACK_REFUSED, None);
            }
            let count = h.unreadable.len();
            // absent means none skipped; otherwise it must name exactly how many are
            if over_unreadable.unwrap_or(0) != u64::try_from(count).unwrap_or(u64::MAX) {
                use nv_stx_errors::map::problem::ParamValue;
                let mut params = BTreeMap::new();
                params.insert(
                    "unreadable_seqs".to_owned(),
                    ParamValue::List(
                        h.unreadable
                            .iter()
                            .map(|s| ParamValue::Text(s.to_string()))
                            .collect(),
                    ),
                );
                return Reprovision::Refused {
                    code: mgt::MGT_FIELD_INVALID,
                    field: Some("over_unreadable"),
                    params: Some(params),
                };
            }
            let Some(node) = journal.node_id() else {
                return refuse(err::ERR_INTERNAL, None);
            };
            let audit = match tr::reprovision_audit_record(
                node,
                at,
                root,
                &Reprovisioned {
                    from: h.highest,
                    to: &next,
                    json,
                    unreadable_skipped: u32::try_from(count).unwrap_or(u32::MAX),
                },
            ) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(error = %e, "trust reprovision: no audit record");
                    return refuse(err::ERR_INTERNAL, None);
                }
            };
            let batch = vec![(tr::RECORD_TYPE, tr::PAYLOAD_VERSION, payload), audit];
            // SEAM-19 INV-DEP-09: one change is one batch, in force only after its fdatasync
            if let Err(e) = journal.append_batch(&batch) {
                tracing::warn!(error = %e, "trust reprovision: the 0x8011 batch was not journalled");
                return refuse(e.code(PersistPhase::Append), None);
            }
            tracing::warn!(
                from_generation = ?h.highest,
                to_generation = next.generation,
                unreadable_skipped = count,
                "trust reprovision: node-root replaced the trust policy"
            );
        }
        let generation = next.generation;
        self.set_journal_trust(json.to_vec(), next.clone());
        let view = trust_view((TrustSource::Journal, Some(next)))
            .and_then(|(v, _)| serde_json::to_vec(&v).ok());
        match view {
            Some(body) => Reprovision::Done {
                body,
                tag: format!("\"{generation}\""),
            },
            // in force and journalled; only the view failed to render
            None => refuse(err::ERR_INTERNAL, None),
        }
    }

    pub(crate) fn with_builtin_trust(mut self, path: PathBuf) -> Self {
        self.builtin_trust = Some(path);
        self
    }

    /// The boot clock and node the trust PUT's `0x0042` records are stamped with and expire by (SEAM-20 §3.16; XO
    /// ruling, 10 November 2026).
    pub(crate) fn with_retention(mut self, retention: super::idempotency::Retention) -> Self {
        self.retention = retention;
        self
    }

    /// The staged artifacts the journal's `0x8030` records prove ([`fold_staged`]), each served only while its
    /// `staged/<digest>` tree exists. Staging left by an earlier process and every tree no record names are removed.
    fn load_staged(&self) -> io::Result<HashMap<[u8; 32], StagedArtifactRecord>> {
        let Ok(journal) = self.journal.lock() else {
            tracing::warn!(
                "package staging: the host journal is unavailable; no staged artifact is served"
            );
            return Ok(HashMap::new());
        };
        let (mut served, known) = fold_staged(journal.frames());
        drop(journal);
        for e in fs::read_dir(&self.staged)?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            // a tree `<digest>`, or its kept manifest `<digest>.manifest.json` (staged_manifest)
            let recorded = ArtifactDigest::from_str(&name)
                .ok()
                .or_else(|| staged_manifest::digest_of_name(&name))
                .is_some_and(|d| known.contains(&d.0));
            if !recorded {
                if !name.starts_with(".tmp-") {
                    tracing::warn!(f.path = %e.path().display(), "package staging: a staged entry no 0x8030 record names is removed");
                }
                // SEAM-19 INV-DEP-13: a tree the journal does not prove verified is never kept staged
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    let _ = fs::remove_dir_all(e.path());
                } else {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
        served.retain(|digest, _| {
            let tree = self.staged.join(ArtifactDigest(*digest).to_string());
            let present = fs::symlink_metadata(&tree).is_ok_and(|m| m.is_dir());
            if !present {
                tracing::warn!(f.path = %tree.display(), "package staging: a 0x8030 record's tree is missing; not served");
            }
            present
        });
        Ok(served)
    }

    /// The served `0x8030` record of `digest` (its record and its `staged/<digest>` tree both exist), when it is
    /// eligible under the node's mode now (ruling R2): the one view the install path will read.
    ///
    /// Staging admits a dependency that is only supplied (see [`PackageHost::supplied_dependencies`]), never installed.
    /// So the install path that will read this view owes the obligation of SEAM-19 §3.15 step 7: before it installs an
    /// artifact, it re-resolves each declared dependency at its exact digest, against the installed set or a still
    /// verified, eligible upload session of the same principal, and fails closed with `DEP_DEPENDENCY_MISSING` when
    /// neither holds it. A dependency that was supplied at staging time may have been deleted or expired since.
    ///
    /// # Errors
    /// [`StagedRefusal::NotServed`], or [`StagedRefusal::Ineligible`] with `DEP_DEV_ONLY_ARTIFACT` for a
    /// development-verified record outside `Development` at its epoch.
    pub(crate) fn staged_record(
        &self,
        digest: &ArtifactDigest,
    ) -> Result<StagedArtifactRecord, StagedRefusal> {
        let inner = self.lock();
        let rec = inner
            .staged
            .get(&digest.0)
            .ok_or(StagedRefusal::NotServed)?;
        // SEAM-19 INV-DEP-14: a development-verified artifact is never usable outside its development epoch (§3.21)
        if !eligible(rec.mode, rec.development_epoch, self.mode_now()) {
            return Err(StagedRefusal::Ineligible(dep::DEP_DEV_ONLY_ARTIFACT));
        }
        Ok(rec.clone())
    }

    /// The served `0x8030` record of `digest` whatever its eligibility, with whether it is eligible under the node's
    /// mode now (ruling R2): for the recovery import's re-verification (`crate::recovery::bundles`), which names the
    /// record it finds ineligible. Anything that installs reads [`Self::staged_record`] instead.
    pub(crate) fn served_record(
        &self,
        digest: &ArtifactDigest,
    ) -> Option<(StagedArtifactRecord, bool)> {
        let inner = self.lock();
        let rec = inner.staged.get(&digest.0)?;
        Some((
            rec.clone(),
            eligible(rec.mode, rec.development_epoch, self.mode_now()),
        ))
    }

    /// S4.13 slice 2 (R34 (2)): the journal's facts of the installed native-dependency release `digest`, for the
    /// admitted-native document: its served `0x8030` record (eligible under the node's mode now), of kind
    /// `native-dependency`, installed by a succeeded service upgrade, and its kept manifest bytes (re-hashed against
    /// the digest by [`staged_manifest::read`]).
    ///
    /// # Errors
    /// What is missing, for the launch's warn.
    pub(crate) fn installed_native(
        &self,
        digest: &ArtifactDigest,
    ) -> Result<(StagedArtifactRecord, Vec<u8>), &'static str> {
        let rec = self.staged_record(digest).map_err(|r| match r {
            StagedRefusal::NotServed => "no staged 0x8030 record of the selected release",
            StagedRefusal::Ineligible(_) => {
                "the selected release is not eligible under the node's mode and epoch"
            }
        })?;
        if rec.kind != ArtifactKind::NativeDependency {
            return Err("the selected release is not a native-dependency");
        }
        let installed = {
            let j = self
                .journal
                .lock()
                .map_err(|_| "the host journal is unavailable")?;
            service_upgrades::installed(j.frames(), &digest.0)
        };
        if !installed {
            return Err("no succeeded service upgrade installed the selected release");
        }
        let manifest = staged_manifest::read(&self.staged, digest).map_err(
            |_| "the selected release's kept manifest is missing or does not hash to it",
        )?;
        Ok((rec, manifest))
    }

    /// CP-012 PR 3c (the XO's ruling on 3b's M1): whether any `0x8030` record ever named `digest` (staged, then
    /// perhaps removed): such a release had a kept manifest, so a missing one is a loss, never an adopted release's
    /// absence. A journal that cannot be read answers `true` (fail closed).
    pub(crate) fn ever_staged(&self, digest: &ArtifactDigest) -> bool {
        let Ok(j) = self.journal.lock() else {
            return true;
        };
        j.frames()
            .iter()
            .filter(|f| f.record_type == staged_rec::RECORD_TYPE)
            .any(|f| {
                staged_rec::decode(&f.payload, f.payload_version)
                    .map(|r| r.artifact)
                    .ok()
                    .or_else(|| staged_rec::artifact_hint(&f.payload))
                    == Some(digest.0)
            })
    }

    /// The `dependencies[]` of the staged `digest`'s kept manifest ([`staged_manifest::read`]: its bytes re-checked
    /// against the digest, so they are the bytes the verifier admitted); `None` when the manifest is missing, does not
    /// hash to the digest, or its `dependencies` (absent: none) do not parse. A `profile`'s pins (SEAM-19 #1613).
    pub(crate) fn kept_dependencies(
        &self,
        digest: &ArtifactDigest,
    ) -> Option<Vec<nv_stx_package::manifest::Dependency>> {
        /// Only the member this reader needs: the verifier already checked the whole manifest at staging.
        #[derive(serde::Deserialize)]
        struct Pins {
            #[serde(default)]
            dependencies: Vec<nv_stx_package::manifest::Dependency>,
        }
        let bytes = staged_manifest::read(&self.staged, digest).ok()?;
        serde_json::from_slice::<Pins>(&bytes)
            .ok()
            .map(|p| p.dependencies)
    }

    /// `core update` (WP-D1-03; `crate::upgrade::start`): plans the upgrade to the staged core `digest`, journals its
    /// `0x8041` record, and only when every check passes queues the updater's request in `queue` naming that record.
    /// Plan and start are one call, so the one record is `started` (never a separate `planned`), and it is journalled
    /// in one batch with node-root `root` = `(gid, pid)`'s `dep.upgrade.started` audit record (action 79,
    /// `local.core.update`; `crate::mgmt::upgrade_audit`), before the caller's 202.
    ///
    /// # Errors
    /// [`CoreUpdateRefusal`]: nothing is queued in any case; a refused plan is journalled first
    /// (`failed_before_boundary`), without an audit record; a full audit reserve is `TEL_AUDIT_RESERVE_FULL` with
    /// nothing journalled.
    pub(crate) fn start_core_update(
        &self,
        digest: &ArtifactDigest,
        queue: &Path,
        root: (u32, u32),
        sources: &dyn crate::upgrade::start::PlanSources,
    ) -> Result<CoreUpdateStarted, CoreUpdateRefusal> {
        self.core_upgrade(
            CoreAsk::Local {
                digest,
                queue,
                root,
            },
            sources,
        )
    }

    /// `POST /v1/system/upgrades` (WP-D1-03 T6a): #1473's plan over the staged core `digest`, for the plan's own
    /// expected values. Its six checks run as at a start; an all-pass plan is journalled `planned` (one `0x8041`
    /// record) and nothing is queued. A failing check, an expected value that is not the node's
    /// (`ERR_REVISION_CONFLICT`) or any earlier refusal journals nothing (SEAM-17 §3.15: no operation is created).
    pub(crate) fn plan_core_upgrade(
        &self,
        digest: &ArtifactDigest,
        expect: crate::upgrade::start::Planned,
        by: &super::upgrade_audit::UpgradeActor,
        sources: &dyn crate::upgrade::start::PlanSources,
    ) -> Result<CoreUpdateStarted, CoreUpdateRefusal> {
        self.core_upgrade(CoreAsk::Plan { digest, expect, by }, sources)
    }

    /// `POST /v1/system/upgrades/{id}/start` (WP-D1-03 T6a): the planned upgrade `id` through #1473's start path, for
    /// its own ID and expected values: the same eligibility, the same `0x8041` `started` (or `failed_before_boundary`)
    /// record and the same updater request in `queue`. Only an upgrade whose latest record is still `planned` starts
    /// (else `ERR_FAILED_PREREQUISITE`); an unknown one is the concealed 404.
    pub(crate) fn start_planned_upgrade(
        &self,
        id: OperationId,
        queue: &Path,
        by: &super::upgrade_audit::UpgradeActor,
        sources: &dyn crate::upgrade::start::PlanSources,
    ) -> Result<CoreUpdateStarted, CoreUpdateRefusal> {
        self.core_upgrade(CoreAsk::Start { id, queue, by }, sources)
    }

    /// The one plan-and-start path behind [`Self::start_core_update`], [`Self::plan_core_upgrade`] and
    /// [`Self::start_planned_upgrade`] (#1473's, never forked).
    #[allow(
        clippy::too_many_lines,
        reason = "#1473's start path, one lock span from the eligibility re-check to the queue write"
    )]
    fn core_upgrade(
        &self,
        ask: CoreAsk<'_>,
        sources: &dyn crate::upgrade::start::PlanSources,
    ) -> Result<CoreUpdateStarted, CoreUpdateRefusal> {
        use crate::upgrade::request::{CoreUpdate, queue_core_update};
        use crate::upgrade::start::{self, HistoryError, PlanTarget};
        use nv_stx_config::upgrade_record as urec;
        // a start reads its plan first (the journal alone, released before the staged record's lock)
        // who asked: the route's actor or node-root, whose audit record joins the 0x8041 record's batch
        let by = match &ask {
            CoreAsk::Local {
                root: (gid, pid), ..
            } => super::upgrade_audit::Asker::LocalRoot {
                gid: *gid,
                pid: *pid,
            },
            CoreAsk::Plan { by, .. } | CoreAsk::Start { by, .. } => {
                super::upgrade_audit::Asker::Route(by)
            }
            CoreAsk::Revert { .. } => super::upgrade_audit::Asker::Agent,
        };
        // the self-revert's upgrade: not counted in flight against its own revert, re-checked under the lock below
        let reverting = match &ask {
            CoreAsk::Revert { of, .. } => Some(*of),
            _ => None,
        };
        let (digest, planned, queue, starting) = match ask {
            CoreAsk::Local { digest, queue, .. } => (*digest, None, Some(queue), false),
            CoreAsk::Revert { of, queue } => {
                (ArtifactDigest(of.from_digest), None, Some(queue), false)
            }
            CoreAsk::Plan { digest, expect, .. } => (*digest, Some(expect), None, false),
            CoreAsk::Start { id, queue, .. } => {
                let found = {
                    let j = self
                        .journal
                        .lock()
                        .map_err(|_| CoreUpdateRefusal::Code(err::ERR_DEPENDENCY_UNAVAILABLE))?;
                    start::latest(j.frames(), &id)
                        .map_err(|()| CoreUpdateRefusal::Code(err::ERR_DEPENDENCY_UNAVAILABLE))?
                };
                let Some((_, r, _)) = found else {
                    return Err(CoreUpdateRefusal::Code(err::ERR_CONCEALED_NOT_FOUND));
                };
                if r.state != urec::StateCode::Planned {
                    return Err(CoreUpdateRefusal::Code(err::ERR_FAILED_PREREQUISITE));
                }
                (
                    ArtifactDigest(r.to_digest),
                    Some(start::Planned::of(&r)),
                    Some(queue),
                    true,
                )
            }
        };
        let digest = &digest;
        // #1466 review M1: the staged record must be served and eligible at the node's mode and epoch now (ruling R2:
        // an ineligible core is refused with nothing journalled); the `signature_policy` check re-decides it under the
        // mode lock below
        let rec = self.staged_record(digest).map_err(|r| match r {
            StagedRefusal::NotServed => CoreUpdateRefusal::Code(err::ERR_CONCEALED_NOT_FOUND),
            StagedRefusal::Ineligible(c) => CoreUpdateRefusal::Code(c),
        })?;
        if rec.kind != ArtifactKind::Core {
            return Err(CoreUpdateRefusal::Code(err::ERR_FAILED_PREREQUISITE));
        }
        // WP-D1-03 task 1: the staged core's kept manifest (digest-checked), read at every plan and start before any
        // lock; unusable, it fails the checks that read it
        let manifest = staged_manifest::read(&self.staged, digest)
            .ok()
            .and_then(|b| serde_json::from_slice::<nv_stx_package::ArtifactManifest>(&b).ok());
        let mut rng = OsEntropy(aws_lc_rs::rand::SystemRandom::new());
        let upgrade_id = match &planned {
            Some(p) => p.upgrade_id,
            None => OperationId::generate(&mut rng)
                .map_err(|_| CoreUpdateRefusal::Code(err::ERR_INTERNAL))?,
        };
        let request_id = OperationId::generate(&mut rng)
            .map_err(|_| CoreUpdateRefusal::Code(err::ERR_INTERNAL))?;
        // #1473 review M1 (XO: HIGH, fail closed): the mode's read lock, before the journal's and held across the
        // eligibility re-check, the 0x8041 append and the queue write, so no transition lands between them
        // (crate::devmode "Lock order"; as journal_verified); a store without one reads the mode under the journal's lock
        let held = self.devmode.as_ref().map(|d| d.read());
        // one upgrade at a time: the history check and the append hold the journal lock together
        let mut j = self
            .journal
            .lock()
            .map_err(|_| CoreUpdateRefusal::Code(err::ERR_DEPENDENCY_UNAVAILABLE))?;
        let mode = match held.as_deref() {
            Some(s) => *s,
            None => crate::identity_floors::persisted_mode(j.frames())
                .map(|(mode, epoch)| ModeState { mode, epoch })
                .map_err(|_| CoreUpdateRefusal::Code(err::ERR_DEPENDENCY_UNAVAILABLE))?,
        };
        // SEAM-19 INV-DEP-14: the staged core is usable at the persisted mode and epoch, re-read under the lock (S2.3
        // task 5: a real `signature_policy` check; it fails when a transition landed after the read above)
        let signature_policy = signature_policy_check(rec.mode, rec.development_epoch, mode);
        let epoch =
            NonZeroU64::new(mode.epoch.get()).ok_or(CoreUpdateRefusal::Code(err::ERR_INTERNAL))?;
        let node = j
            .node_id()
            .ok_or(CoreUpdateRefusal::Code(err::ERR_INTERNAL))?;
        // a start re-reads its plan under the lock: still `planned`, with the values it was read with (two starts of one
        // plan under different keys queue one request)
        if starting {
            let now = start::latest(j.frames(), &upgrade_id)
                .map_err(|()| CoreUpdateRefusal::Code(err::ERR_DEPENDENCY_UNAVAILABLE))?;
            let still = now.is_some_and(|(_, r, _)| {
                r.state == urec::StateCode::Planned && Some(start::Planned::of(&r)) == planned
            });
            if !still {
                return Err(CoreUpdateRefusal::Code(err::ERR_FAILED_PREREQUISITE));
            }
        }
        let inputs = start::PlanInputs {
            frames: j.frames(),
            manifest: manifest.as_ref(),
        };
        // the plan's expected values are the node's now (SEAM-17 §3.15 revision_conflict), at the plan and its start
        if let Some(p) = &planned {
            let refused = if p.expected_development_epoch == epoch {
                start::generations_match(
                    p.expected_core_generation,
                    p.expected_config_generation,
                    sources,
                    &inputs,
                )
                .err()
            } else {
                Some(err::ERR_REVISION_CONFLICT)
            };
            if let Some(code) = refused {
                // row 26r3 attempt 5: this refusal journals nothing, so the line is the card's one record of it
                let node = sources.generations(&inputs).ok();
                tracing::warn!(
                    f.code = %code,
                    f.expected_development_epoch = p.expected_development_epoch.get(),
                    f.development_epoch = epoch.get(),
                    f.expected_core_generation = p.expected_core_generation,
                    f.expected_config_generation = p.expected_config_generation,
                    f.core_generation = ?node.map(|g| g.0),
                    f.config_generation = ?node.map(|g| g.1),
                    "agent: a core upgrade's expected values are not the node's"
                );
                return Err(CoreUpdateRefusal::Code(code));
            }
        }
        // a self-revert re-reads its upgrade under the lock: still the unsettled latest record it was decided for, with
        // no revert of it journalled since (two passes start one revert)
        if let Some(of) = reverting {
            let now = start::latest(j.frames(), &of.upgrade_id)
                .map_err(|()| CoreUpdateRefusal::Code(err::ERR_DEPENDENCY_UNAVAILABLE))?;
            if now.is_none_or(|(_, r, _)| r != *of)
                || crate::upgrade::reconcile::revert_of(j.frames(), of)
                    .map_err(|()| CoreUpdateRefusal::Code(err::ERR_DEPENDENCY_UNAVAILABLE))?
                    .is_some()
            {
                return Err(CoreUpdateRefusal::Code(err::ERR_FAILED_PREREQUISITE));
            }
        }
        let exclude = match reverting {
            Some(of) => Some(of.upgrade_id),
            None => starting.then_some(upgrade_id),
        };
        let from_digest =
            start::from_digest(j.frames(), exclude.as_ref()).map_err(|e| match e {
                HistoryError::InFlight => CoreUpdateRefusal::Code(err::ERR_FAILED_PREREQUISITE),
                HistoryError::Damaged => CoreUpdateRefusal::Code(err::ERR_DEPENDENCY_UNAVAILABLE),
            })?;
        let pass_state = if queue.is_some() {
            urec::StateCode::Started
        } else {
            urec::StateCode::Planned
        };
        let target = PlanTarget {
            upgrade_id,
            to_digest: digest.0,
            from_digest,
            epoch,
            // S2.3 task 5: from the staged core's kept, digest-checked manifest (SEAM-19 §3.15 steps 1-4)
            target_identity: sources.target_identity(&inputs),
            signature_policy,
            planned: planned.clone(),
            pass_state,
        };
        let (record, failure) = start::plan(&target, sources, &inputs);
        // a plan with a failing check creates no operation, so the POST journals nothing (SEAM-17 §3.15)
        let Some(queue) = queue else {
            if let Some(code) = failure {
                tracing::warn!(
                    f.artifact = %digest,
                    f.dep_code = code.name().unwrap_or("?"),
                    "core upgrade plan: a check failed; nothing journalled"
                );
                return Err(CoreUpdateRefusal::Code(code));
            }
            let payload =
                urec::encode(&record).map_err(|_| CoreUpdateRefusal::Code(err::ERR_INTERNAL))?;
            let batch = self.upgrade_batch(payload, Some(by), node, &record, mode)?;
            let last = j
                .append_batch(&batch)
                .map_err(|e| upgrade_persist_refusal(&e, true))?;
            let seq = record_seq(last, batch.len());
            self.upgrade_touched(&upgrade_id, true);
            tracing::info!(
                f.upgrade_id = %upgrade_id.to_text(),
                f.artifact = %digest,
                f.journal_seq = seq,
                "core upgrade planned"
            );
            return Ok(CoreUpdateStarted {
                upgrade_id,
                journal_seq: seq,
                request: None,
            });
        };
        let payload =
            urec::encode(&record).map_err(|_| CoreUpdateRefusal::Code(err::ERR_INTERNAL))?;
        // a failing check journals `failed_before_boundary` and is a refusal: no audit record (the trust pattern); a
        // route's start and the local verb otherwise write their `dep.upgrade.started` record in this batch
        let audited = failure.is_none().then_some(by);
        let mut batch = self.upgrade_batch(payload, audited, node, &record, mode)?;
        // XO ruling on #3905's MAJOR: a start from the bootstrap core journals this process's executable SHA-256
        // (hashed at agent start, before the boundary) as the 0x0044 from fingerprint, in the `started` record's own
        // batch, after it and before the audit record that closes the batch; never for a failed plan or a real from
        if failure.is_none() {
            let fingerprint = crate::upgrade::fingerprint::start_frame(
                upgrade_id,
                &record.from_digest,
                self.upgrade_sources.exe_sha256(),
            )
            .map_err(|e| {
                tracing::error!(f.upgrade_id = %upgrade_id.to_text(), error = %e, "core upgrade: the from fingerprint does not encode; nothing journalled");
                CoreUpdateRefusal::Code(err::ERR_INTERNAL)
            })?;
            if let Some(frame) = fingerprint {
                batch.insert(1, frame);
            }
        }
        let last = j
            .append_batch(&batch)
            .map_err(|e| upgrade_persist_refusal(&e, audited.is_some()))?;
        // the updater's request names the started record, never the audit frame that closes its batch
        let seq = record_seq(last, batch.len());
        self.upgrade_touched(&upgrade_id, !starting);
        if let Some(code) = failure {
            tracing::warn!(
                f.upgrade_id = %upgrade_id.to_text(),
                f.artifact = %digest,
                f.dep_code = code.name().unwrap_or("?"),
                "core update: the plan has a failing check; journalled failed_before_boundary, nothing queued"
            );
            return Err(CoreUpdateRefusal::Plan { code, upgrade_id });
        }
        let u = CoreUpdate {
            request_id,
            node_id: nv_stx_types::id::NodeId::from_bytes(node)
                .map_err(|_| CoreUpdateRefusal::Code(err::ERR_INTERNAL))?,
            journal_seq: seq,
            expected_development_epoch: mode.epoch,
            upgrade_id,
            artifact: *digest,
        };
        match queue_core_update(queue, &self.staged, &u) {
            Ok(path) => Ok(CoreUpdateStarted {
                upgrade_id,
                journal_seq: seq,
                request: Some(path),
            }),
            Err(e) => {
                // the started record must not stand without a request: fail it before the boundary
                let mut failed = record;
                failed.state = urec::StateCode::FailedBeforeBoundary;
                failed.dep_code = dep::DEP_HELPER_REFUSED.name().map(str::to_owned);
                let wrote = urec::encode(&failed)
                    .ok()
                    .map(|p| j.append_batch(&[(urec::RECORD_TYPE, urec::PAYLOAD_VERSION, p)]));
                tracing::error!(
                    f.upgrade_id = %upgrade_id.to_text(),
                    error = ?e,
                    failed_recorded = matches!(wrote, Some(Ok(_))),
                    "core update: the request could not be queued"
                );
                Err(CoreUpdateRefusal::Code(err::ERR_INTERNAL))
            }
        }
    }

    /// The batch of a `0x8041` record `payload`: the record, then, when `by` is audited (a route's caller or the local
    /// verb's node-root, never a refusal), its `dep.upgrade.*` audit record (WP-D0-10 task 2), so both are durable by
    /// one `fdatasync` or neither is.
    fn upgrade_batch(
        &self,
        payload: Vec<u8>,
        by: Option<super::upgrade_audit::Asker<'_>>,
        node: [u8; 16],
        record: &nv_stx_config::upgrade_record::CoreUpgradeRecord,
        mode: ModeState,
    ) -> Result<Vec<(u16, u16, Vec<u8>)>, CoreUpdateRefusal> {
        use nv_stx_config::upgrade_record as urec;
        let mut batch = vec![(urec::RECORD_TYPE, urec::PAYLOAD_VERSION, payload)];
        if let Some(by) = by {
            let at = super::claim_audit::unix_ns(self.wall_origin_ms.saturating_add(self.now_ms()))
                .ok_or(CoreUpdateRefusal::Code(err::ERR_INTERNAL))?;
            // SEAM-17 INV-MGT-07: the audit record is in the record's own batch, before the 2xx
            // SEAM-18 INV-TEL-02: no 2xx unless the record's A1 audit event is durable with it
            let audit =
                super::upgrade_audit::audit_record(node, at, by, record, mode).map_err(|e| {
                    tracing::warn!(error = %e, "core upgrade: no audit record; nothing journalled");
                    CoreUpdateRefusal::Code(err::ERR_INTERNAL)
                })?;
            batch.push(audit);
        }
        Ok(batch)
    }

    /// The dependency digests `owner`'s own upload sessions supply to a staging verification, the "or supplied" of
    /// SEAM-19 §3.15 step 7 (rulings R1 and R2 of the XO and the seam's co-owner). A session other than `except` counts
    /// only when all of these hold:
    /// - it is `verified`: an open, completing, failed, aborted or expired session never supplies anything;
    /// - it belongs to `owner`: another principal's session counts as absent, like an absent one;
    /// - it is not past its expiry, which a verified session keeps until it is forgotten;
    /// - it is bound to the node's mode and epoch now, and the record it staged as is still eligible (a
    ///   development-verified one only in its own development epoch);
    /// - its artifact's `0x8030` record is still served.
    ///
    /// The digest is the session's verified one, never the reservation's expected digest, so step 7's exact-digest
    /// match sees only what was verified. Supplying installs nothing (INV-DEP-07, in prose): this set is computed per
    /// request, passed in a copy of the platform facts, and never joins `PackageHost.platform`, the installed basis the
    /// node view and the footprint report show. Called under `inner`; the mode is read after it (crate::devmode "Lock
    /// order").
    fn supplied_dependencies(
        &self,
        inner: &Inner,
        owner: PrincipalId,
        except: &str,
    ) -> Vec<ArtifactDigest> {
        let now = self.now_ms();
        let mode = self.mode_now();
        let mut out: Vec<ArtifactDigest> = inner
            .sessions
            .iter()
            .filter(|(id, u)| {
                id.as_str() != except
                    && u.owner == owner
                    && u.state == UploadState::Verified
                    && now < u.expires_ms
                    && u.bound.is_some()
                    && u.bound == mode
                    && u.staged_as.is_some_and(|(m, e)| eligible(m, e, mode))
            })
            .filter_map(|(_, u)| u.verification.as_ref().map(|v| v.artifact_digest))
            .filter(|d| inner.staged.contains_key(&d.0))
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// SEAM-19 §3.28.2 step 7's vendor-linked set for one verification: the digests among `candidates` (the installed
    /// and supplied dependencies) that are vendor-linked, computed on demand from what is staged under each digest,
    /// never recorded: its kept manifest (`staged/<digest>.manifest.json`, re-checked against the digest) and its
    /// tree (`staged/<digest>/`), read by [`nv_stx_package::files_vendor_linked`] (the verifier's own step-7 ELF
    /// reader), then each of its own dependencies the same way, transitively. Unknown counts as linked (fail closed): a
    /// missing, unreadable or mismatched manifest or file, a dependency nothing stages here, a cycle, or a chain deeper
    /// than [`VENDOR_LINK_DEPTH`]. Content-addressed, so a status never changes; runs without the lock, and a tree
    /// removed meanwhile reads as unknown.
    fn vendor_linked_set(&self, candidates: &[ArtifactDigest]) -> Vec<ArtifactDigest> {
        let mut memo = HashMap::new();
        candidates
            .iter()
            .copied()
            .filter(|d| self.vendor_linked(d, &mut memo, 0))
            .collect()
    }

    /// Whether the staged artifact `d` is vendor-linked ([`Self::vendor_linked_set`]), memoized in `memo`.
    fn vendor_linked(
        &self,
        d: &ArtifactDigest,
        memo: &mut HashMap<[u8; 32], bool>,
        depth: usize,
    ) -> bool {
        if let Some(v) = memo.get(&d.0) {
            return *v;
        }
        // linked until shown otherwise: a cycle meets this entry and stays linked
        memo.insert(d.0, true);
        let known = (depth < VENDOR_LINK_DEPTH)
            .then(|| self.staged_vendor_link(d, memo, depth))
            .flatten();
        if known.is_none() {
            tracing::warn!(
                f.artifact_digest = %d,
                "package staging: a dependency's vendor-linked status is unknown; it counts as linked (SEAM-19 §3.28.2 step 7)"
            );
        }
        let linked = known.unwrap_or(true);
        memo.insert(d.0, linked);
        linked
    }

    /// `d`'s status from its kept manifest and tree; `None` when either cannot be read (unknown).
    fn staged_vendor_link(
        &self,
        d: &ArtifactDigest,
        memo: &mut HashMap<[u8; 32], bool>,
        depth: usize,
    ) -> Option<bool> {
        let bytes = staged_manifest::read(&self.staged, d).ok()?;
        let m: nv_stx_package::ArtifactManifest = serde_json::from_slice(&bytes).ok()?;
        let tree = self.staged.join(d.to_string());
        if !fs::symlink_metadata(&tree).is_ok_and(|t| t.is_dir()) {
            return None;
        }
        let own = nv_stx_package::files_vendor_linked(&m, |p| open_staged_file(&tree, p));
        Some(
            own || m.dependencies.iter().any(|x| {
                ArtifactDigest::from_str(&x.artifact_digest)
                    .ok()
                    .is_none_or(|x| self.vendor_linked(&x, memo, depth.saturating_add(1)))
            }),
        )
    }

    /// Re-checks a staged outcome's dependencies under `inner`, just before its verified outcome is journalled: the
    /// verifier ran without the lock, so a supplying session may have been deleted, aborted or expired meanwhile. Each
    /// declared dependency must still be installed or in `supplied` (computed under this lock); otherwise the outcome
    /// is `DEP_DEPENDENCY_MISSING` at step 7, and a tree this verification created is removed unless an eligible
    /// record already serves it (INV-DEP-13, in prose).
    fn recheck_supplied(
        &self,
        s: Staged,
        supplied: &[ArtifactDigest],
        staged: &HashMap<[u8; 32], StagedArtifactRecord>,
    ) -> Result<Staged, UploadFailure> {
        let missing = s.verified.manifest.dependencies.iter().find(|d| {
            !ArtifactDigest::from_str(&d.artifact_digest).is_ok_and(|x| {
                self.platform.installed_dependencies.contains(&x) || supplied.contains(&x)
            })
        });
        let Some(d) = missing else {
            return Ok(s);
        };
        let digest = s.verified.artifact_digest;
        let recorded = staged
            .get(&digest.0)
            .is_some_and(|r| eligible(r.mode, r.development_epoch, self.mode_now()));
        if s.created && !recorded {
            let _ = fs::remove_dir_all(self.staged.join(digest.to_string()));
        }
        tracing::warn!(
            f.artifact_digest = %digest,
            f.dependency = %d.name,
            "package staging: a supplied dependency is gone before the outcome is journalled"
        );
        Err(UploadFailure {
            code: name(dep::DEP_DEPENDENCY_MISSING),
            step: Some(7),
            detail: d.name.clone(),
        })
    }

    /// The card's core-upgrade sources (WP-D1-03 task 1, `crate::upgrade::sources`): this store's admitted platform
    /// facts and kept manifests, free space on the filesystem holding `root` (the packages store, on the state
    /// filesystem), the core updater's step journal, systemd, and the running executable's SHA-256, hashed here once at
    /// agent start.
    pub(crate) fn with_card_sources(mut self, root: &Path) -> Self {
        use crate::upgrade::sources::{CardSources, SELF_EXE, exe_digest};
        self.upgrade_sources = Arc::new(CardSources::new(
            self.platform.clone(),
            self.staged.clone(),
            root.to_path_buf(),
            nv_stx_config::updater_journal::JOURNAL_DIR,
            exe_digest(Path::new(SELF_EXE)),
            Box::new(crate::footprint::HostSources),
        ));
        self
    }

    /// The core upgrade's sources and the updater queue (a test's double and directory; the product's are
    /// [`Self::with_card_sources`] and `UPDATER_QUEUE_DIR`).
    #[cfg(test)]
    pub(crate) fn with_upgrade_sources(
        mut self,
        sources: Arc<dyn crate::upgrade::reconcile::UpgradeSources>,
        queue: PathBuf,
    ) -> Self {
        self.upgrade_sources = sources;
        self.updater_queue = queue;
        self
    }

    /// An installation's helper queue, results directory and wait for one result (a test's own; S1.7 PR-2).
    #[cfg(test)]
    pub(crate) fn with_helper(
        mut self,
        queue: PathBuf,
        results: PathBuf,
        wait: std::time::Duration,
    ) -> Self {
        self.helper = (queue, results, wait);
        // a test's own queue: no systemd unit drains it
        self.helper_start = None;
        self
    }

    /// A test's double of the helper start check (S4.22; the card's is `systemctl show`).
    #[cfg(test)]
    pub(crate) fn with_helper_start(mut self, probe: HelperStartProbe) -> Self {
        self.helper_start = Some(probe);
        self
    }

    /// Why the helper's unit could not start, if it could not (see the field); `None` when nothing is asked.
    pub(crate) fn helper_start_refused(&self) -> Option<String> {
        self.helper_start.as_ref().and_then(|f| f())
    }

    /// A bed's (or a test's) release layout for the restart reconciliation ([`ReleaseLayout`]; the card's is the
    /// default).
    #[cfg(any(test, feature = "bed-probe-root"))]
    #[must_use]
    pub(crate) fn with_release_layout(mut self, layout: ReleaseLayout) -> Self {
        self.release_layout = layout;
        self
    }

    /// See [`Self::with_release_layout`].
    pub(crate) fn release_layout(&self) -> &ReleaseLayout {
        &self.release_layout
    }

    /// Where an installation queues its helper requests, where it reads their results, and how long it waits.
    pub(crate) fn helper(&self) -> (&Path, &Path, std::time::Duration) {
        (&self.helper.0, &self.helper.1, self.helper.2)
    }

    /// Runs one installation step `f` over [`InstallTxn`]: `inner`, then the development-mode read lock (a store
    /// without one reads the journal's persisted mode under the journal's lock), then the journal.
    ///
    /// # Errors
    /// `ERR_DEPENDENCY_UNAVAILABLE` when the journal or its mode cannot be read; otherwise `f`'s.
    pub(crate) fn install_txn<T>(
        &self,
        f: impl FnOnce(InstallTxn<'_>) -> Result<T, ErrorCode>,
    ) -> Result<T, ErrorCode> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let held = self.devmode.as_ref().map(|d| d.read());
        let mut j = self
            .journal
            .lock()
            .map_err(|_| err::ERR_DEPENDENCY_UNAVAILABLE)?;
        let mode = match held.as_deref() {
            Some(s) => *s,
            None => crate::identity_floors::persisted_mode(j.frames())
                .map(|(mode, epoch)| ModeState { mode, epoch })
                .map_err(|_| err::ERR_DEPENDENCY_UNAVAILABLE)?,
        };
        let now_unix_ms = self.wall_now_ms();
        f(InstallTxn {
            journal: &mut *j,
            ops: &mut inner.ops,
            staged: &inner.staged,
            mode,
            now_unix_ms,
        })
    }

    /// The core upgrade's sources (the plan checks' and the restart reconciliation's).
    pub(crate) fn upgrade_sources(&self) -> &dyn crate::upgrade::reconcile::UpgradeSources {
        &*self.upgrade_sources
    }

    /// Where an upgrade's start queues the updater's request.
    pub(crate) fn updater_queue(&self) -> &Path {
        &self.updater_queue
    }

    /// The upgrade routes' replays, held across one whole plan or start (taken before every other lock).
    pub(crate) fn upgrade_replays(&self) -> MutexGuard<'_, Vec<crate::upgrade::reconcile::Replay>> {
        self.upgrade_replays
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The node and footprint host the channel's `GET /v1/system/config` reads (set once, at agent start).
    pub(crate) fn set_channel_config(&self, c: ChannelConfig) {
        let _ = self.channel_config.set(c);
    }

    /// S2.2 task 5d-b-1: the provider supervisors an installation's `0x8032` appends reconcile (set once at start).
    pub(crate) fn set_providers(&self, set: Arc<super::providers::ProviderSet>) {
        let _ = self.providers.set(set);
    }

    /// Storage admission PR2: the storage card's launcher the data-service service upgrade reaches (set once, at agent
    /// start, on a storage card only).
    pub(crate) fn set_storage_launcher(&self, l: Arc<super::storage_launch::StorageLauncher>) {
        let _ = self.storage.set(l);
    }

    /// See [`Self::set_storage_launcher`]; `None` on a node that is not a storage card.
    pub(crate) fn storage_launcher(&self) -> Option<&Arc<super::storage_launch::StorageLauncher>> {
        self.storage.get()
    }

    /// S4.22: the lb card's launcher the data-service service upgrade of an lb release reaches (set once, at agent
    /// start, on an lb card only, after the launcher's own start returned).
    pub(crate) fn set_lb_launcher(&self, l: Arc<super::lb_launch::LbLauncher>) {
        let _ = self.lb.set(l);
    }

    /// See [`Self::set_lb_launcher`]; `None` on a node that is not an lb card.
    pub(crate) fn lb_launcher(&self) -> Option<&Arc<super::lb_launch::LbLauncher>> {
        self.lb.get()
    }

    /// The `units[].unit` names of the staged `digest`'s kept manifest ([`staged_manifest::read`]: its bytes re-checked
    /// against the digest, so they are the bytes the verifier admitted under the trust policy); `None` when the
    /// manifest is missing, does not hash to the digest, or its `units` (absent: none) do not parse. The role a
    /// data-service release is activated as (S4.22: storage and the lb share the kind; `service_upgrades::data_role`).
    pub(crate) fn kept_units(&self, digest: &ArtifactDigest) -> Option<Vec<String>> {
        /// Only the members this reader needs: the verifier already checked the whole manifest at staging.
        #[derive(serde::Deserialize)]
        struct Unit {
            unit: String,
        }
        #[derive(serde::Deserialize)]
        struct Units {
            #[serde(default)]
            units: Vec<Unit>,
        }
        let bytes = staged_manifest::read(&self.staged, digest).ok()?;
        serde_json::from_slice::<Units>(&bytes)
            .ok()
            .map(|u| u.units.into_iter().map(|u| u.unit).collect())
    }

    /// Sets the admitted preset's drop-ins (S1.4 (a)), once, at agent start.
    pub(crate) fn set_preset_dropins(&self, dropins: super::unit_requests::PresetDropins) {
        let _ = self.preset_dropins.set(dropins);
    }

    /// The admitted preset's drop-ins; empty when none were set.
    pub(crate) fn preset_dropins(&self) -> super::unit_requests::PresetDropins {
        self.preset_dropins.get().cloned().unwrap_or_default()
    }

    /// Sets the CP-019 broker client (OQ-D0-17 (B) slice 1, `roll_safety`), once, at agent start.
    pub(crate) fn set_broker(&self, b: Arc<dyn super::search::BrokerClient>) {
        let _ = self.broker.set(b);
    }

    /// The CP-019 broker client; `None` before [`Self::set_broker`] (a test's store).
    pub(crate) fn broker(&self) -> Option<Arc<dyn super::search::BrokerClient>> {
        self.broker.get().cloned()
    }

    /// Sets the host facts of a TPR first install (`meta_first`), once, at agent start.
    pub(crate) fn set_meta_host(&self, h: Arc<dyn meta_first::MetaHost>) {
        let _ = self.meta_host.set(h);
    }

    /// The host facts of a TPR first install; `None` before [`Self::set_meta_host`] (a test's store).
    pub(crate) fn meta_host(&self) -> Option<Arc<dyn meta_first::MetaHost>> {
        self.meta_host.get().cloned()
    }

    /// Sets the admitted node facts and their BOM (S2.13 PR-4, `dev.bundles.capture`), once, at agent start.
    pub(crate) fn set_card_facts(&self, facts: Arc<super::dev_bundles::CardFacts>) {
        let _ = self.card_facts.set(facts);
    }

    /// See [`Self::set_card_facts`]; `None` before it (a test's store).
    pub(crate) fn card_facts(&self) -> Option<&Arc<super::dev_bundles::CardFacts>> {
        self.card_facts.get()
    }

    /// See [`Self::set_providers`]; `None` before it (a test's store). `dev.processes.list` reads the statuses here.
    pub(crate) fn providers(&self) -> Option<&Arc<super::providers::ProviderSet>> {
        self.providers.get()
    }

    /// Recomputes the run set from the host journal and matches the supervisors to it (plan decision 1; A1 on an
    /// unreadable journal). Takes the journal's lock alone, never under `inner`. Blocking when a supervisor stops.
    ///
    /// S2.2 task 5d-a, condition 2 (an instance whose current installation is removed is not supervised, even when
    /// `[providers]` hosts it) is the run set's own rule: the journal decides for every instance it has a record of,
    /// through its current installation (`nv_stx_config::provider_run::Fold::deciding`), and node.toml only for one
    /// with none.
    pub(crate) fn reconcile_providers(&self) {
        if let Some(set) = self.providers.get() {
            set.reconcile(&self.journal);
        }
    }

    /// Asks the provider set's ticker to recompute the run set and the stop set at its next tick (S2.2 task 5d-b), for
    /// an append made on the async runtime; non-blocking. Unset (a test's store): nothing.
    pub(crate) fn request_provider_reconcile(&self) {
        if let Some(set) = self.providers.get() {
            set.request_reconcile();
        }
    }

    /// Whether a provider set is attached, so [`Self::request_provider_reconcile`] asks one (set once at start, never
    /// unset; `POST /v1/recovery/resume` reports it before it asks).
    pub(crate) fn has_provider_set(&self) -> bool {
        self.providers.get().is_some()
    }

    /// Hands the provider set a committed revoke's `mode` for `instance`'s `revoked` record at `seq` (S2.2 M3,
    /// `ProviderSet::note_revoke`); non-blocking. Unset (a test's store): nothing, so the stop is a cancel.
    pub(crate) fn note_revoke(
        &self,
        instance: &str,
        seq: u64,
        mode: nv_stx_config::installation_record::Teardown,
    ) {
        if let Some(set) = self.providers.get() {
            set.note_revoke(instance, seq, mode);
        }
    }

    /// Hands the provider set a committed removal's `teardown` for `instance`'s `removed` record at `seq`, with the
    /// removal's operation end (S2.2 task 5d-b-3, `ProviderSet::note_removal`); non-blocking. Unset (a test's store):
    /// the end is told `NotStopped` at once (nothing will stop the provider here).
    pub(crate) fn note_removal(
        &self,
        instance: &str,
        seq: u64,
        mode: nv_stx_config::installation_record::Teardown,
        on_end: Option<super::providers::OnTeardownEnd>,
    ) {
        match self.providers.get() {
            Some(set) => set.note_removal(instance, seq, mode, on_end),
            None => {
                if let Some(f) = on_end {
                    f(super::providers::TeardownEnd::NotStopped);
                }
            }
        }
    }

    /// Before a new installation of `instance` journals anything (S2.2 M3, the XO's fail-closed ruling; S2.2 task
    /// 5d-b-3: a removal's drain too): a pending revoke or removal drain of the instance stops its provider now
    /// (`ProviderSet::preempt_drain`). True when nothing is pending
    /// or the Stop executed; false refuses the installation. Unset (a test's store): true. Blocking.
    pub(crate) fn preempt_drain(&self, instance: &str) -> bool {
        self.providers
            .get()
            .is_none_or(|set| set.preempt_drain(instance, &self.journal))
    }

    /// The `security_version` of staged release `digest`, read from its kept manifest (digest-checked) (SEAM-16 §3.3
    /// `RevocationFloor`); `None` when the manifest is gone, unreadable or holds no `u32` `security_version`. Callers
    /// fail closed on `None`.
    pub(crate) fn release_security_version(&self, digest: &ArtifactDigest) -> Option<u32> {
        let bytes = staged_manifest::read(&self.staged, digest).ok()?;
        let manifest: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        u32::try_from(manifest.get("security_version")?.as_u64()?).ok()
    }

    /// The admitted release digest of the provider session up now for `instance`, if any (S2.2 task 5d-a): the one
    /// source the agent has for a provider process running from a release (SEAM-16 owner ruling 5c-1, "mapped").
    pub(crate) fn running_release(&self, instance: &str) -> Option<[u8; 32]> {
        self.providers.get()?.running_release(instance)
    }

    /// Whether any hosted provider has a session up from release `digest` (S2.2 task 5c-1, "mapped"; it holds even
    /// after the installation that started it is gone).
    pub(crate) fn release_running(&self, digest: &[u8; 32]) -> bool {
        self.providers
            .get()
            .is_some_and(|set| set.release_running(digest))
    }

    /// The node's installed plugin and provider count, read from the host journal's `0x8032` records
    /// (`super::installations::installed_count`), for `GET /v1/readiness` and the node view. Takes the journal's lock
    /// alone, never under `inner`. `None` when the lock is poisoned or a `0x8032` record does not decode: callers fail
    /// closed, never report an invented count (SEAM-17 INV-MGT-04).
    pub(crate) fn installed_count(&self) -> Option<u32> {
        let j = self.journal.lock().ok()?;
        super::installations::installed_count(j.frames())
            .map_err(|e| {
                tracing::warn!(
                    f.seq = e.seq,
                    error = e.error.class(),
                    "installations: no installed count, a 0x8032 record does not decode"
                );
            })
            .ok()
    }

    /// See [`Self::set_channel_config`].
    pub(crate) fn channel_config(&self) -> Option<&ChannelConfig> {
        self.channel_config.get()
    }

    /// The development-mode state machine this store verifies under.
    pub(crate) fn devmode(&self) -> Option<&crate::devmode::DevMode> {
        self.devmode.as_deref()
    }

    fn upgrade_mem(&self) -> MutexGuard<'_, crate::upgrade::reconcile::UpgradeMem> {
        self.upgrades
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// This process wrote a record of upgrade `id` (`created`: its first).
    fn upgrade_touched(&self, id: &OperationId, created: bool) {
        let now = self.wall_now_ms();
        crate::upgrade::reconcile::touch(&mut self.upgrade_mem(), id, now, created);
    }

    /// SEAM-19 §3.18.2 (WP-D1-03 T6a): appends the records [`crate::upgrade::reconcile::due`] decides, in order. Run at
    /// agent start over every record (`at_start`), then once management is ready ([`Self::set_management_ready`]) and
    /// before every upgrade view over `committing` records only, so a `committing` record completes at the first look
    /// after readiness, without a restart or a reconnect. A record that cannot be appended stops the pass (logged); the
    /// next pass decides again.
    pub(crate) fn reconcile_upgrades(&self, at_start: bool) {
        self.reconcile_upgrades_pass(at_start);
        // after the pass, with no lock held (core_facts takes the journal's): a completed record moved key 16
        self.publish_core_facts();
    }

    /// The live core facts for a console session (HELLO keys 15-16), current as of the call.
    pub(crate) fn subscribe_core_facts(
        &self,
    ) -> tokio::sync::watch::Receiver<([u8; 32], Option<u64>)> {
        self.publish_core_facts();
        self.core_watch.subscribe()
    }

    /// Publishes [`Self::core_facts`] when they differ from the last published value (a watcher wakes only on a change).
    fn publish_core_facts(&self) {
        let now = self.core_facts();
        self.core_watch.send_if_modified(|v| {
            let changed = *v != now;
            *v = now;
            changed
        });
    }

    fn reconcile_upgrades_pass(&self, at_start: bool) {
        use crate::upgrade::reconcile::{self as rc, self_settles};
        use nv_stx_config::upgrade_record as urec;
        // the mode only stamps a self-settle's audit record; read before the journal's lock (crate::devmode "Lock order")
        let mode = self.devmode.as_ref().map(|d| *d.read());
        let (reverts, mode) = {
            let Ok(mut j) = self.journal.lock() else {
                tracing::warn!("core upgrade: the host journal is unavailable; not reconciled");
                return;
            };
            let mode = match mode {
                Some(m) => Some(m),
                None => crate::identity_floors::persisted_mode(j.frames())
                    .ok()
                    .map(|(mode, epoch)| ModeState { mode, epoch }),
            };
            let now = self.now_ms();
            let wall = self.wall_now_ms();
            let mut m = self.upgrade_mem();
            // R8 (q134, XO 22 Nov: settled by the product, no operator step): only a record this start pass itself
            // moves out of `committing` gets this process's self-settle gate (below). One already found in an R8 state
            // had its gate in an earlier process, so it is expired (SEAM-19 INV-DEP-64: never restarted, so a crash loop
            // before readiness reverts instead of holding the record pending)
            let due = match rc::due_all(j.frames(), &*self.upgrade_sources, &m, now, at_start) {
                Ok(d) => d,
                Err(()) => {
                    tracing::warn!("core upgrade: a 0x8041 record does not decode; not reconciled");
                    return;
                }
            };
            for (r, committing) in due.append {
                let id = r.upgrade_id;
                let Ok(payload) = urec::encode(&r) else {
                    tracing::error!(f.upgrade_id = %id.to_text(), "core upgrade: the reconciled record does not encode");
                    return;
                };
                let mut batch = vec![(urec::RECORD_TYPE, urec::PAYLOAD_VERSION, payload)];
                // SEAM-18 INV-TEL-02: a self-settle is journalled with its dep.upgrade.settled record, or not at all
                if due.settled.contains(id.as_bytes()) {
                    match self.settled_audit(j.node_id(), &r, mode) {
                        Some(a) => batch.push(a),
                        None => return,
                    }
                }
                if let Err(e) = j.append_batch(&batch) {
                    tracing::error!(
                        f.upgrade_id = %id.to_text(),
                        f.state = r.state.name(),
                        error = ?e,
                        "core upgrade: the reconciled record could not be journalled"
                    );
                    return;
                }
                if committing {
                    m.committing.insert(*id.as_bytes(), now);
                }
                // a record this start pass left in an R8 state gets this process's gate too
                if at_start && self_settles(r.state) {
                    m.settling.entry(*id.as_bytes()).or_insert(now);
                }
                rc::touch(&mut m, &id, wall, false);
            }
            (due.revert, mode)
        };
        // R8 (d), with no lock held: the revert takes the mode's and the journal's locks itself (core_upgrade)
        for (of, inputs) in reverts {
            self.self_revert(&of, &inputs, mode);
        }
    }

    /// The `dep.upgrade.settled` record of the self-settle `r` (`None`, logged, when it cannot be built: then nothing
    /// is journalled).
    fn settled_audit(
        &self,
        node: Option<[u8; 16]>,
        r: &nv_stx_config::upgrade_record::CoreUpgradeRecord,
        mode: Option<ModeState>,
    ) -> Option<(u16, u16, Vec<u8>)> {
        let built = (|| {
            let at = super::claim_audit::unix_ns(self.wall_now_ms())?;
            super::upgrade_audit::settled_audit_record(node?, at, r, mode?).ok()
        })();
        if built.is_none() {
            tracing::error!(
                f.upgrade_id = %r.upgrade_id.to_text(),
                f.state = r.state.name(),
                "core upgrade: no dep.upgrade.settled audit record; the self-settle is not journalled"
            );
        }
        built
    }

    /// R8 (d) for the unsettled upgrade `of` (q134, XO 22 Nov: settled by the product, no operator step): reinstall its
    /// `from_digest` through the one start path and the updater ([`CoreAsk::Revert`]); the restart after it settles
    /// `of` under R8 (c). Nothing is started while a revert of it is in flight. When the artifact is not available, or
    /// a revert of it already ran without reinstalling it, [`Self::supersede_or_stay`] decides.
    fn self_revert(
        &self,
        of: &nv_stx_config::upgrade_record::CoreUpgradeRecord,
        inputs: &nv_stx_mgmt_api::upgrade::ReconcileInputs,
        mode: Option<ModeState>,
    ) {
        let prior = match self.journal.lock() {
            Ok(j) => crate::upgrade::reconcile::revert_of(j.frames(), of),
            Err(_) => Err(()),
        };
        let why = match prior {
            Err(()) => {
                tracing::warn!(f.upgrade_id = %of.upgrade_id.to_text(), "core upgrade: the journal cannot be read; no self-revert");
                return;
            }
            // the revert is in flight: its restart settles `of` (R8 (c)) or fails it
            Ok(Some(s)) if !s.is_settled() => return,
            Ok(Some(_)) => "a revert to from_digest already ran and the card does not run it",
            Ok(None) => match self.revert_unavailable(of) {
                Some(why) => why,
                None => {
                    let queue = self.updater_queue.clone();
                    match self.core_upgrade(
                        CoreAsk::Revert { of, queue: &queue },
                        &*self.upgrade_sources,
                    ) {
                        Ok(s) => tracing::warn!(
                            f.upgrade_id = %of.upgrade_id.to_text(),
                            f.revert_id = %s.upgrade_id.to_text(),
                            f.artifact = %ArtifactDigest(of.from_digest),
                            f.journal_seq = s.journal_seq,
                            "core upgrade: self-revert started, reinstalling from_digest through the updater (q134)"
                        ),
                        Err(e) => tracing::warn!(
                            f.upgrade_id = %of.upgrade_id.to_text(),
                            error = ?e,
                            "core upgrade: the self-revert was not started; the next pass decides again"
                        ),
                    }
                    return;
                }
            },
        };
        self.supersede_or_stay(of, inputs, mode, why);
    }

    /// Why `of`'s `from_digest` cannot be reinstalled, or `None` when it can: its staged record is served and eligible
    /// at the node's mode and epoch now, is a core, and its kept manifest reads (what a start checks).
    fn revert_unavailable(
        &self,
        of: &nv_stx_config::upgrade_record::CoreUpgradeRecord,
    ) -> Option<&'static str> {
        let from = ArtifactDigest(of.from_digest);
        if crate::upgrade::start::known(&of.from_digest).is_none() {
            return Some("from_digest is the bootstrap core, which was never staged");
        }
        if of.from_digest == of.to_digest {
            return Some("from_digest is the core that did not settle");
        }
        match self.staged_record(&from) {
            Err(_) => Some("from_digest's staged artifact is not served"),
            Ok(r) if r.kind != ArtifactKind::Core => {
                Some("from_digest's staged artifact is not a core")
            }
            Ok(_) if staged_manifest::read(&self.staged, &from).is_err() => {
                Some("from_digest's kept manifest cannot be read")
            }
            Ok(_) => None,
        }
    }

    /// R8's fallback when `of`'s `from_digest` cannot be reinstalled (`why`): a loaded core that verifies as an accepted
    /// signed core (served, eligible at the node's mode and epoch now and a core: what a plan or start checks) settles
    /// `of` `superseded_by_loaded`, journalled with its `dep.upgrade.settled` record; the alert
    /// `CoreUpgradeArtifactMissing` names the missing digest ([`Self::core_artifact_missing`]). Otherwise `of` stays
    /// unsettled with its DEP code: the card is not running a trusted core.
    fn supersede_or_stay(
        &self,
        of: &nv_stx_config::upgrade_record::CoreUpgradeRecord,
        inputs: &nv_stx_mgmt_api::upgrade::ReconcileInputs,
        mode: Option<ModeState>,
        why: &'static str,
    ) {
        use nv_stx_config::upgrade_record as urec;
        use nv_stx_mgmt_api::upgrade::{Loaded, Reconciliation, supersede};
        let accepted = match inputs.loaded {
            Loaded::Known(l) => self
                .staged_record(&ArtifactDigest(l))
                .is_ok_and(|r| r.kind == ArtifactKind::Core),
            Loaded::Unknown => false,
        };
        let Reconciliation::Resolve { loaded, .. } = supersede(inputs, accepted) else {
            tracing::warn!(
                f.upgrade_id = %of.upgrade_id.to_text(),
                f.state = of.state.name(),
                f.dep_code = of.dep_code.as_deref().unwrap_or(dep::DEP_DEPENDENCY_MISSING.name().unwrap_or("")),
                f.missing_artifact = %ArtifactDigest(of.from_digest),
                f.reason = why,
                "core upgrade: from_digest cannot be reinstalled and the loaded core is not an accepted signed core; \
                 the upgrade stays unsettled"
            );
            return;
        };
        let Ok(mut j) = self.journal.lock() else {
            return;
        };
        // still the record it was decided for
        if !matches!(crate::upgrade::start::latest(j.frames(), &of.upgrade_id), Ok(Some((_, r, _))) if r == *of)
        {
            return;
        }
        let mut r = of.clone();
        r.state = urec::StateCode::SupersededByLoaded;
        r.dep_code = None;
        r.loaded_digest_after_restart = loaded;
        let Ok(payload) = urec::encode(&r) else {
            return;
        };
        let Some(audit) = self.settled_audit(j.node_id(), &r, mode) else {
            return;
        };
        match j.append_batch(&[(urec::RECORD_TYPE, urec::PAYLOAD_VERSION, payload), audit]) {
            Ok(_) => {
                tracing::warn!(
                    f.upgrade_id = %of.upgrade_id.to_text(),
                    f.missing_artifact = %ArtifactDigest(of.from_digest),
                    f.loaded = %loaded.map(ArtifactDigest).map(|d| d.to_string()).unwrap_or_default(),
                    f.reason = why,
                    "core upgrade: from_digest's artifact is missing; settled superseded_by_loaded on the loaded core (q134)"
                );
                drop(j);
                self.upgrade_touched(&of.upgrade_id, false);
            }
            Err(e) => tracing::error!(
                f.upgrade_id = %of.upgrade_id.to_text(),
                error = ?e,
                "core upgrade: the superseded_by_loaded record could not be journalled"
            ),
        }
    }

    /// `CoreUpgradeArtifactMissing` (q134): the detail when a core upgrade's `from_digest` artifact is missing, naming
    /// its digest only: the newest core upgrade settled `superseded_by_loaded`, or an `activation_uncertain` or
    /// `failed_after_boundary` upgrade cannot be reverted. `Ok(None)` when neither holds; `Err(())` when the journal
    /// cannot say.
    pub(crate) fn core_artifact_missing(&self) -> Result<Option<String>, ()> {
        use nv_stx_config::upgrade_record::{self as urec, StateCode};
        let latest: Vec<urec::CoreUpgradeRecord> = {
            let j = self.journal.lock().map_err(|_| ())?;
            let mut out: Vec<urec::CoreUpgradeRecord> = Vec::new();
            for f in j
                .frames()
                .iter()
                .filter(|f| f.record_type == urec::RECORD_TYPE)
            {
                let r = urec::decode(&f.payload, f.payload_version).map_err(|_| ())?;
                out.retain(|o| o.upgrade_id != r.upgrade_id);
                out.push(r);
            }
            out
        };
        let missing = |r: &urec::CoreUpgradeRecord, how: &str| {
            Some(format!(
                "core upgrade {}: the core artifact {} it would revert to is missing; {how}",
                r.upgrade_id.to_text(),
                ArtifactDigest(r.from_digest)
            ))
        };
        // the newest upgrade's latest record is the last in the list
        if let Some(r) = latest.last()
            && r.state == StateCode::SupersededByLoaded
        {
            return Ok(missing(
                r,
                "settled superseded_by_loaded on the loaded core",
            ));
        }
        Ok(latest
            .iter()
            .filter(|r| crate::upgrade::reconcile::self_settles(r.state))
            .find(|r| self.revert_unavailable(r).is_some())
            .and_then(|r| {
                missing(
                    r,
                    "the upgrade stays unsettled until the loaded core verifies",
                )
            }))
    }

    /// Management readiness was reached (the listeners serve): a `committing` upgrade this process entered completes
    /// within its gate (SEAM-19 §3.18.2 R6).
    pub(crate) fn set_management_ready(&self) {
        self.upgrade_mem().ready = true;
        self.reconcile_upgrades(false);
    }

    /// The deciding `0x8032` installation record of the provider `instance` with its journal seq (S4.28 slice 1, node
    /// `/capabilities`): `Ok(None)` when the journal holds none. Takes the journal's lock alone.
    ///
    /// # Errors
    /// Why, when the journal's lock is poisoned or a `0x8032` frame does not decode: which installation decides is
    /// then unknown, never guessed.
    pub(crate) fn deciding_installation(
        &self,
        instance: &str,
    ) -> Result<Option<(u64, nv_stx_config::installation_record::InstallationRecord)>, &'static str>
    {
        let j = self
            .journal
            .lock()
            .map_err(|_| "the host journal's lock is poisoned")?;
        let fold = nv_stx_config::provider_run::fold(j.frames().iter().map(|f| {
            (
                f.seq,
                f.record_type,
                f.payload_version,
                f.payload.as_slice(),
            )
        }))
        .map_err(|_| "a 0x8032 record does not decode")?;
        Ok(fold.deciding(instance).map(|(seq, r)| (seq, r.clone())))
    }

    /// The package facts a requalification reads (S5.5, SEAM-19 §3.21 `Requalification` keys 5.1-5.3): how many
    /// staged artifacts are not signature-verified (development-verified trees still on the card), whether the running
    /// core's staged record says `verified`, and whether every active installation's artifact does. Takes the journal's
    /// lock alone, then `inner`. Every fact that cannot be read is `None`, and a core or artifact with no staged record
    /// is not verified: the caller fails closed, never reports an invented fact.
    pub(crate) fn requalification_facts(&self) -> crate::devmode::PackageFacts {
        use nv_stx_config::installation_record::InstallationState;
        use nv_stx_mgmt_api::upgrade::Loaded;
        let installed: Option<Vec<[u8; 32]>> = self.journal.lock().ok().and_then(|j| {
            let fold = nv_stx_config::provider_run::fold(j.frames().iter().map(|f| {
                (
                    f.seq,
                    f.record_type,
                    f.payload_version,
                    f.payload.as_slice(),
                )
            }))
            .ok()?;
            Some(
                nv_stx_config::bootstrap::HOSTABLE_PROVIDERS
                    .iter()
                    .filter_map(|i| fold.deciding(i))
                    .filter(|(_, r)| r.state == InstallationState::Active)
                    .map(|(_, r)| r.artifact)
                    .collect(),
            )
        });
        let loaded = self.upgrade_sources.loaded();
        let inner = self.lock();
        let verified = |d: &[u8; 32]| {
            inner
                .staged
                .get(d)
                .is_some_and(|s| s.signature_status == SignatureCode::Verified)
        };
        crate::devmode::PackageFacts {
            development_artifacts: Some(
                inner
                    .staged
                    .values()
                    .filter(|s| s.signature_status != SignatureCode::Verified)
                    .count(),
            ),
            core_verified: match loaded {
                Loaded::Known(d) => Some(verified(&d)),
                Loaded::Unknown => None,
            },
            providers_verified: installed.map(|v| v.iter().all(verified)),
        }
    }

    /// S2.3 G1 (WP-D1-03 task 3): after readiness, repeat the after-start pass while an upgrade is still `installing`,
    /// `restarting` or `committing` (each pass moves a record one step), at most `passes` times with `sleep` between
    /// them, so the upgrade reaches its outcome without anyone's `GET`. Returns the passes run. Bounded: it never
    /// outlives `passes`, and each pass is [`Self::reconcile_upgrades`]'s own (the committing gate still decides).
    pub(crate) fn drive_upgrade_reconcile(&self, passes: u32, sleep: &dyn Fn()) -> u32 {
        let pending = || {
            self.journal
                .lock()
                .is_ok_and(|j| crate::upgrade::reconcile::pending(j.frames()))
        };
        let mut ran = 0;
        while ran < passes && pending() {
            sleep();
            self.reconcile_upgrades(false);
            ran += 1;
        }
        ran
    }

    /// HELLO keys 15 and 16 (SEAM-23 §3.10.1): the running core's measured digest (all zero while it is unknown, as
    /// `from_digest`'s bootstrap sentinel) and the journal's `core_generation` (`None` when it cannot be read).
    pub(crate) fn core_facts(&self) -> ([u8; 32], Option<u64>) {
        use nv_stx_mgmt_api::upgrade::Loaded;
        let loaded = match self.upgrade_sources.loaded() {
            Loaded::Known(d) => d,
            Loaded::Unknown => crate::upgrade::start::BOOTSTRAP_FROM_DIGEST,
        };
        let generation = self
            .journal
            .lock()
            .ok()
            .and_then(|j| crate::upgrade::start::core_generation(j.frames()));
        (loaded, generation)
    }

    /// The facts of `GET /v1/system/upgrades/{id}` after a reconciliation pass: the latest record of `id`, its
    /// revision (records of it so far), the node, this process's (created, updated) wall ms, and the staged record's
    /// statuses. `ERR_CONCEALED_NOT_FOUND` for an unknown ID.
    pub(crate) fn upgrade_facts(
        &self,
        id: &OperationId,
    ) -> Result<super::upgrades::UpgradeFacts, ErrorCode> {
        self.reconcile_upgrades(false);
        let (record, revision, node) = {
            let j = self
                .journal
                .lock()
                .map_err(|_| err::ERR_DEPENDENCY_UNAVAILABLE)?;
            let node = j
                .node_id()
                .and_then(|n| nv_stx_types::id::NodeId::from_bytes(n).ok())
                .ok_or(err::ERR_INTERNAL)?;
            match crate::upgrade::start::latest(j.frames(), id) {
                Ok(Some((_, r, rev))) => (r, rev, node),
                Ok(None) => return Err(err::ERR_CONCEALED_NOT_FOUND),
                Err(()) => return Err(err::ERR_DEPENDENCY_UNAVAILABLE),
            }
        };
        let times = self.upgrade_mem().times.get(id.as_bytes()).copied();
        let statuses = self.lock().staged.get(&record.to_digest).map(|s| {
            (
                s.signature_status.as_str().to_owned(),
                s.provenance_status.as_str().to_owned(),
            )
        });
        Ok(super::upgrades::UpgradeFacts {
            record,
            revision,
            node,
            times: times.unwrap_or((self.wall_origin_ms, self.wall_origin_ms)),
            statuses,
        })
    }

    /// The node's `(mode, epoch)` now: the development-mode state, or for a store without one the journal's persisted
    /// mode; `None` when neither can be read. Taken after `inner`, never before (crate::devmode "Lock order").
    fn mode_now(&self) -> Option<ModeState> {
        match &self.devmode {
            Some(d) => Some(d.state()),
            None => {
                let j = self.journal.lock().ok()?;
                crate::identity_floors::persisted_mode(j.frames())
                    .ok()
                    .map(|(mode, epoch)| ModeState { mode, epoch })
            }
        }
    }

    /// The sessions the journal proves resumable, within [`MAX_SESSIONS`] and the staging budget: open or completing
    /// ones ([`PackageHost::resumable`]) and verified ones whose artifact is served ([`PackageHost::restorable`]).
    fn resume(&self, staged: &HashMap<[u8; 32], StagedArtifactRecord>) -> Inner {
        let (records, bindings) = match self.journal.lock() {
            Ok(j) => {
                let records = fold_progress(j.frames());
                let bindings = reservation_modes(j.frames(), &records);
                (records, bindings)
            }
            Err(_) => {
                tracing::warn!(
                    "package uploads: the host journal is unavailable; no upload is resumed"
                );
                (Vec::new(), HashMap::new())
            }
        };
        let now_wall = self.wall_origin_ms.saturating_add(self.now_ms());
        let mut inner = Inner::default();
        for rec in records {
            let id = rec.upload_id.to_text();
            let u = if rec.state == ProgressState::Verified {
                self.restorable(&rec, now_wall, staged)
            } else {
                self.resumable(&rec, now_wall)
            };
            let u = match u {
                // ruling R3: a resumed session keeps the mode it was reserved under, never the mode at this start
                Ok(u) => Upload {
                    bound: bindings.get(rec.upload_id.as_bytes()).copied(),
                    ..u
                },
                Err(why) => {
                    tracing::info!(f.upload_id = %id, reason = why, "package upload not resumed");
                    continue;
                }
            };
            let reserved: u64 = inner
                .sessions
                .values()
                .filter(|s| s.state == UploadState::Open)
                .map(|s| s.reservation.total_size)
                .sum();
            if inner.sessions.len() >= MAX_SESSIONS
                || (u.state == UploadState::Open
                    && reserved.saturating_add(u.reservation.total_size)
                        > self.staging_budget.get())
                || inner.keys.contains_key(&u.key)
            {
                tracing::warn!(f.upload_id = %id, "package upload not resumed: past the session bounds");
                continue;
            }
            tracing::info!(
                f.upload_id = %id,
                f.principal_id = %u.owner.to_text(),
                f.received_ranges = u.received.len(),
                "package upload resumed"
            );
            inner
                .keys
                .insert(u.key.clone(), (u.request_digest, id.clone()));
            inner.sessions.insert(id, u);
        }
        inner
    }

    /// The `open` session `rec` describes, or why it cannot be proven: a settled state, an expiry not in the future of
    /// the agent's wall clock, a reservation this host refuses, or an upload directory or artifact file that is gone,
    /// not what it should be, or shorter than the received bytes. A `completing` session comes back `open`: its
    /// verification never finished, and the client may complete again.
    fn resumable(&self, rec: &UploadProgressRecord, now_wall: u64) -> Result<Upload, &'static str> {
        if !rec.state.is_live() {
            return Err("the session is settled");
        }
        let Some(expires_ms) = rec
            .expires_at_ms
            .checked_sub(self.wall_origin_ms)
            .filter(|_| rec.expires_at_ms > now_wall)
        else {
            return Err("the session has expired");
        };
        if rec.total_size.get() > self.staging_budget.get() {
            return Err("the reservation is not admitted here");
        }
        let dir = self.dir_of(&rec.upload_id.to_text());
        if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return Err("the upload directory is missing");
        }
        let path = dir.join(ARTIFACT_FILE);
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            return Err("the artifact file is missing");
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|_| "the artifact file cannot be opened")?;
        let len = file
            .metadata()
            .map_err(|_| "the artifact file cannot be read")?
            .len();
        if rec.received.last().is_some_and(|&(_, end)| len < end) {
            return Err("the artifact file is shorter than the received bytes");
        }
        let mut u = upload_of(rec, expires_ms);
        // SEAM-17 INV-MGT-07: the progress file's ranges when it proves them, else the journal's (R43 condition 2)
        match read_progress(&dir, &rec.upload_id, rec.total_size.get(), len) {
            Ok(ranges) => {
                for r in ranges {
                    merge(&mut u.received, r);
                }
                u.durable = covered(&u.received);
            }
            Err(why) => tracing::warn!(
                f.upload_id = %rec.upload_id.to_text(),
                reason = why,
                "package upload: the progress file is not used; resuming from the journalled ranges"
            ),
        }
        Ok(Upload {
            file: Some(Arc::new(file)),
            ..u
        })
    }

    /// The `verified` session `rec` describes, or why it cannot be proven: an expiry not in the future of the agent's
    /// wall clock, or no served `0x8030` record for the reserved digest (which step 4 made the verified one). Its
    /// `verification` comes from that record.
    fn restorable(
        &self,
        rec: &UploadProgressRecord,
        now_wall: u64,
        staged: &HashMap<[u8; 32], StagedArtifactRecord>,
    ) -> Result<Upload, &'static str> {
        let Some(expires_ms) = rec
            .expires_at_ms
            .checked_sub(self.wall_origin_ms)
            .filter(|_| rec.expires_at_ms > now_wall)
        else {
            return Err("the session has expired");
        };
        let Some(s) = staged.get(&rec.expected_digest) else {
            return Err("no served 0x8030 record proves its staged artifact");
        };
        Ok(Upload {
            state: UploadState::Verified,
            verification: Some(VerificationResult {
                artifact_digest: ArtifactDigest(s.artifact),
                signature_status: s.signature_status.as_str().to_owned(),
                provenance_status: s.provenance_status.as_str().to_owned(),
                // served only: the 0x8030 record keeps no basis, and every staged artifact was verified on staging's
                abi_basis: self.abi_basis().as_str().to_owned(),
            }),
            staged_as: Some((s.mode, s.development_epoch)),
            ..upload_of(rec, expires_ms)
        })
    }

    /// Journals `u` in `state` with `received` as one `0x0031` batch, acknowledged only after its `fdatasync`.
    ///
    /// # Errors
    /// The code to answer: the journal's persistence refusal (nothing is applied), or `ERR_LIMIT_EXCEEDED` when the
    /// record is past the payload's bounds (more than 256 received ranges).
    fn persist(
        &self,
        u: &Upload,
        state: ProgressState,
        received: &[ByteRange],
    ) -> Result<(), ErrorCode> {
        self.persist_with(u, state, received, None)
    }

    /// [`Self::persist`] of a terminal state with its J1 audit record (WP-D0-11, [`super::package_audit`]) in the same
    /// batch: the state and its audit record are durable together or not at all. A record that cannot be built writes
    /// nothing (`ERR_INTERNAL`).
    fn persist_with(
        &self,
        u: &Upload,
        state: ProgressState,
        received: &[ByteRange],
        audit: Option<Terminal<'_>>,
    ) -> Result<(), ErrorCode> {
        self.persist_batch(u, state, received, audit, None)
    }

    /// [`Self::persist_with`] with `op`, a `0x0040` record of the session's operation (S6-R16), in the same batch: the
    /// session's state and its operation's are durable together or not at all.
    fn persist_batch(
        &self,
        u: &Upload,
        state: ProgressState,
        received: &[ByteRange],
        audit: Option<Terminal<'_>>,
        op: Option<&OperationRecord>,
    ) -> Result<(), ErrorCode> {
        let payload = self.progress_payload(u, state, received)?;
        let op = op
            .map(|r| {
                ops::entry(r).map_err(|e| {
                    tracing::warn!(f.upload_id = %u.upload_id.to_text(), error = %e, "package upload: no 0x0040 record");
                    err::ERR_INTERNAL
                })
            })
            .transpose()?;
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| mgt::MGT_LOCAL_PERSIST_FAILED)?;
        let mut batch = vec![(progress::RECORD_TYPE, progress::PAYLOAD_VERSION, payload)];
        batch.extend(op);
        if let Some(t) = audit {
            batch.push(self.audit_record(&*journal, u, t)?);
        }
        // SEAM-19 INV-DEP-09: one change is one batch, acknowledged only after its fdatasync
        journal.append_batch(&batch).map(|_| ()).map_err(|e| {
            tracing::warn!(
                f.upload_id = %u.upload_id.to_text(),
                error = %e,
                "package upload: the 0x0031 record was not journalled"
            );
            e.code(PersistPhase::Append)
        })
    }

    /// The J1 audit record of `u` reaching `t`, on the journal's node at the agent's clock.
    ///
    /// # Errors
    /// `ERR_INTERNAL`: a journal with no node, a clock past `i64`, no event ID, or an event the codec refuses.
    fn audit_record(
        &self,
        journal: &dyn Journal,
        u: &Upload,
        t: Terminal<'_>,
    ) -> Result<(u16, u16, Vec<u8>), ErrorCode> {
        let node = journal.node_id().ok_or(err::ERR_INTERNAL)?;
        let at = super::claim_audit::unix_ns(self.wall_origin_ms.saturating_add(self.now_ms()))
            .ok_or(err::ERR_INTERNAL)?;
        super::package_audit::record(node, at, *u.owner.as_bytes(), *u.upload_id.as_bytes(), t)
            .map_err(|e| {
                tracing::warn!(f.upload_id = %u.upload_id.to_text(), error = %e, "package upload: no audit record");
                err::ERR_INTERNAL
            })
    }

    /// `u`'s `0x0031` payload in `state` with `received`.
    ///
    /// # Errors
    /// `ERR_LIMIT_EXCEEDED` when the record is past the payload's bounds.
    fn progress_payload(
        &self,
        u: &Upload,
        state: ProgressState,
        received: &[ByteRange],
    ) -> Result<Vec<u8>, ErrorCode> {
        let rec = UploadProgressRecord {
            upload_id: u.upload_id,
            owner: u.owner,
            artifact_kind: u.reservation.artifact_kind,
            package_id: u.reservation.release.package_id.clone(),
            release_id: u.reservation.release.release_id.clone(),
            version: u.reservation.release.version.clone(),
            expected_digest: u.reservation.expected_digest.0,
            total_size: NonZeroU64::new(u.reservation.total_size).ok_or(err::ERR_INTERNAL)?,
            expires_at_ms: self.wall_origin_ms.saturating_add(u.expires_ms),
            state,
            received: received.iter().map(|r| (r.start, r.end)).collect(),
            idempotency_key: u.key.1.clone(),
            request_digest: u.request_digest,
        };
        progress::encode(&rec).map_err(|e| {
            tracing::warn!(f.upload_id = %u.upload_id.to_text(), error = %e, "package upload: not journalled");
            err::ERR_LIMIT_EXCEEDED
        })
    }

    /// Journals a verified outcome of `u`: one batch of the `0x8030` record (unless `staged` already holds one for the
    /// digest) and the `0x0031` `verified` record, so the session is verified exactly when both are durable. A failed
    /// batch removes the tree this verification created.
    ///
    /// # Errors
    /// The failure the session settles with: the persistence code, or `ERR_INTERNAL` when the record cannot be built.
    fn journal_verified(
        &self,
        u: &Upload,
        staged: &mut HashMap<[u8; 32], StagedArtifactRecord>,
        store: &mut OperationStore,
        s: Staged,
    ) -> Result<VerificationResult, UploadFailure> {
        let digest = s.verified.artifact_digest;
        // the mode's read lock, before the journal's and held across the checks and the append: no transition lands
        // between them (crate::devmode "Lock order"); a store without one reads the journal's mode first
        let mode = self.devmode.as_ref().map(|d| d.read());
        let now = match mode.as_deref() {
            Some(m) => Some(*m),
            None => self.mode_now(),
        };
        // one 0x8030 per staged digest, unless the served one is no longer eligible (ruling R2: the new verification's
        // record supersedes it): the critical frames stay bounded by the staging budget and the mode changes
        let recorded = staged
            .get(&digest.0)
            .is_some_and(|r| eligible(r.mode, r.development_epoch, now));
        let failed = |code: ErrorCode, detail: &str| {
            if s.created && !recorded {
                // SEAM-19 INV-DEP-13: a tree the journal does not prove verified is never left staged
                let _ = fs::remove_dir_all(self.staged.join(digest.to_string()));
                staged_manifest::remove(&self.staged, &digest);
            }
            UploadFailure {
                code: name(code),
                step: None,
                detail: detail.to_owned(),
            }
        };
        let not_journalled = "the verified outcome could not be journalled";
        let verified = self
            .progress_payload(u, ProgressState::Verified, &u.received)
            .map_err(|c| failed(c, not_journalled))?;
        {
            let current = now.map_or(AdmissionMode::Production, ModeState::admission);
            // SEAM-19 INV-DEP-14: an outcome verified under a development epoch is journalled only while that epoch is
            // current, and any outcome only under the mode its session was reserved under (ruling R3); after a disable
            // or a new enable it is DEP_MODE_EPOCH_STALE and nothing is staged
            let dev_stale = matches!(s.verified.mode, AdmissionMode::Development { .. })
                && current != s.verified.mode;
            if dev_stale || u.bound.is_none() || u.bound != now {
                let code = name(dep::DEP_MODE_EPOCH_STALE);
                let op = self.op_next(store, u, OperationState::Failed, Some(&code));
                match self.persist_batch(
                    u,
                    ProgressState::Failed,
                    &u.received,
                    Some(Terminal::Rejected(&code)),
                    op.as_ref(),
                ) {
                    Ok(()) => {
                        if let Some(n) = op {
                            store.apply(n);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(f.upload_id = %u.upload_id.to_text(), f.code = ?e, "package upload: the stale outcome was not journalled");
                    }
                }
                return Err(failed(
                    dep::DEP_MODE_EPOCH_STALE,
                    "the development epoch the artifact was verified under is no longer current",
                ));
            }
        }
        let Ok(mut journal) = self.journal.lock() else {
            return Err(failed(mgt::MGT_LOCAL_PERSIST_FAILED, not_journalled));
        };
        let mut batch = Vec::with_capacity(2);
        let mut record = None;
        if !recorded {
            // the seq the batch's first frame gets, read under the append's lock (a segment roll's header would take it)
            let seq = journal
                .frames()
                .last()
                .map_or(1, |f| f.seq.saturating_add(1));
            let Some(rec) = record_of(&s.verified, u, seq) else {
                return Err(failed(
                    err::ERR_INTERNAL,
                    "the verification has no 0x8030 record form",
                ));
            };
            let payload = staged_rec::encode(&rec).map_err(|e| {
                tracing::warn!(f.upload_id = %u.upload_id.to_text(), error = %e, "package staging: no 0x8030 record");
                failed(err::ERR_INTERNAL, "the 0x8030 record breaks its rules")
            })?;
            // the version is the record's own: a staged record is version 1 (only `removed` is ever version 2)
            batch.push((staged_rec::RECORD_TYPE, rec.payload_version(), payload));
            record = Some(rec);
        }
        batch.push((progress::RECORD_TYPE, progress::PAYLOAD_VERSION, verified));
        // S6-R16: the operation's succeeded rev is in the batch that records the outcome
        let op = self.op_next(store, u, OperationState::Succeeded, None);
        if let Some(n) = &op {
            let e = ops::entry(n).map_err(|e| {
                tracing::warn!(f.upload_id = %u.upload_id.to_text(), error = %e, "package upload: no 0x0040 record");
                failed(err::ERR_INTERNAL, not_journalled)
            })?;
            batch.push(e);
        }
        // WP-D0-11: the ext.package.verified record closes the same batch
        let audit = self
            .audit_record(&*journal, u, Terminal::Verified)
            .map_err(|c| failed(c, not_journalled))?;
        batch.push(audit);
        // SEAM-19 INV-DEP-09: the staged record and the verified session are one batch, one fdatasync
        if let Err(e) = journal.append_batch(&batch) {
            tracing::warn!(
                f.upload_id = %u.upload_id.to_text(),
                error = %e,
                "package staging: the verified outcome was not journalled"
            );
            return Err(failed(e.code(PersistPhase::Append), not_journalled));
        }
        drop(journal);
        drop(mode);
        if let Some(rec) = record {
            staged.insert(digest.0, rec);
        }
        if let Some(n) = op {
            store.apply(n);
        }
        Ok(VerificationResult {
            artifact_digest: digest,
            signature_status: s.verified.signature_status.as_str().to_owned(),
            provenance_status: s.verified.provenance_status.as_str().to_owned(),
            abi_basis: self.abi_basis().as_str().to_owned(),
        })
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Seconds since the Unix epoch for the verifier's step 12: the start-up system clock plus the monotonic clock
    /// (no SEAM-06 trusted time in the agent yet; residual).
    fn now_unix_s(&self) -> u64 {
        self.wall_origin_ms.saturating_add(self.now_ms()) / 1000
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // a poisoned lock only means a panicking request; the map itself is never left half-written
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn dir_of(&self, id: &str) -> PathBuf {
        self.uploads.join(id)
    }

    /// Open sessions past their expiry become `expired`, and their bytes are reclaimed. The `expired` record is
    /// journalled where it can be; expiry needs no record to hold, since a restart drops a session whose journalled
    /// `expires_at_ms` has passed.
    fn expire(&self, inner: &mut Inner) {
        let now = self.now_ms();
        for (id, u) in &mut inner.sessions {
            if u.state == UploadState::Open && now >= u.expires_ms {
                if self.persist(u, ProgressState::Expired, &[]).is_err() {
                    tracing::warn!(f.upload_id = %id, "package upload expired; the expiry is not journalled");
                }
                u.state = UploadState::Expired;
                u.received.clear();
                let _ = fs::remove_dir_all(self.uploads.join(id));
            }
        }
    }

    /// Forgets the settled sessions a restart would not restore: failed, aborted and expired ones, and verified ones
    /// past their expiry. Their idempotency keys and upload directories go with them, as `DELETE` does; a staged tree
    /// stays, and nothing is journalled, because the start-up fold drops them already. Open, completing and live
    /// verified sessions are never touched.
    fn forget_settled(&self, inner: &mut Inner) {
        let now = self.now_ms();
        let gone: Vec<String> = inner
            .sessions
            .iter()
            .filter(|(_, u)| match u.state {
                UploadState::Failed | UploadState::Aborted | UploadState::Expired => true,
                UploadState::Verified => now >= u.expires_ms,
                UploadState::Open | UploadState::Completing => false,
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in gone {
            if let Some(u) = inner.sessions.remove(&id) {
                inner.keys.remove(&u.key);
            }
            let _ = fs::remove_dir_all(self.dir_of(&id));
            tracing::info!(f.upload_id = %id, "settled package upload forgotten at the session bound");
        }
    }

    fn view(&self, id: &str, u: &Upload) -> Option<UploadSession> {
        // ruling R2: a verified session of a development-verified artifact outside its epoch is shown failed with
        // DEP_DEV_ONLY_ARTIFACT (derived at every read, never journalled)
        let ineligible = u.state == UploadState::Verified
            && u.staged_as
                .is_some_and(|(m, e)| !eligible(m, e, self.mode_now()));
        let (state, verification, failure) = if ineligible {
            (
                UploadState::Failed,
                None,
                Some(UploadFailure {
                    code: name(dep::DEP_DEV_ONLY_ARTIFACT),
                    step: None,
                    detail: "the artifact was verified under a development epoch that is no longer current; it \
                             is not eligible"
                        .to_owned(),
                }),
            )
        } else {
            (u.state, u.verification.clone(), u.failure.clone())
        };
        Some(UploadSession {
            upload_id: id.to_owned(),
            reservation: u.reservation.clone(),
            state,
            received: u.received.clone(),
            max_chunk_bytes: MAX_CHUNK_BYTES,
            expires_at: Rfc3339Millis::from_unix_millis(
                self.wall_origin_ms.saturating_add(u.expires_ms),
            )?,
            verification,
            failure,
            operation_id: u.operation,
        })
    }

    fn answer(&self, status: u16, id: &str, u: &Upload) -> Answer {
        self.view(id, u)
            .and_then(|v| serde_json::to_vec(&v).ok())
            .map_or_else(
                || Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
                |b| Answer::Json(status, b),
            )
    }

    /// The session `id` of `owner`; another principal's session is the concealed 404, like an absent one.
    fn owned<'a>(
        inner: &'a mut Inner,
        id: &str,
        owner: PrincipalId,
    ) -> Result<&'a mut Upload, Answer> {
        match inner.sessions.get_mut(id) {
            // SEAM-17 INV-MGT-09: a foreign session and an absent one are the same answer
            Some(u) if u.owner == owner => Ok(u),
            _ => Err(Answer::Refused(Refusal::problem(
                err::ERR_CONCEALED_NOT_FOUND,
            ))),
        }
    }

    /// The `artifact_kind` of `owner`'s session `id`, if it has one: a console channel request's group follows it
    /// (WP-D1-02 E1; SEAM-17 §3.14 `ByArtifactKind`). Another principal's session is `None`, like an absent one.
    pub(crate) fn session_kind(&self, owner: PrincipalId, id: &str) -> Option<ArtifactKind> {
        self.lock()
            .sessions
            .get(id)
            .filter(|u| u.owner == owner)
            .map(|u| u.reservation.artifact_kind)
    }

    /// The kind of the served staged artifact `digest` when `owner` staged it (S2.2 task 5c fix: the console
    /// channel's staged removal takes the group its upload chose by kind); `None` for another owner's, an unknown or a
    /// malformed digest, which the route answers with the concealed 404.
    pub(crate) fn staged_kind(&self, owner: PrincipalId, digest: &str) -> Option<ArtifactKind> {
        let d = ArtifactDigest::from_str(digest).ok()?;
        self.lock()
            .staged
            .get(&d.0)
            .filter(|r| r.owner == owner)
            .map(|r| r.kind)
    }

    /// `POST .../uploads`.
    fn reserve(&self, owner: PrincipalId, key: &str, body: &[u8]) -> Answer {
        let refuse = |r: Refusal| Answer::Refused(r);
        let malformed = || refuse(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
            return malformed();
        };
        if !value.is_object() {
            return malformed();
        }
        // an older peer's retired `debug-tool` (operator ruling q78; never reuse) is unsupported, not malformed
        if value
            .get("artifact_kind")
            .and_then(serde_json::Value::as_str)
            .is_some_and(ArtifactKind::is_retired)
        {
            return refuse(Refusal::problem(err::ERR_UNSUPPORTED));
        }
        let Ok(r) = serde_json::from_value::<UploadReservation>(value) else {
            return malformed();
        };
        if r.total_size == 0 {
            return refuse(Refusal::field("total_size"));
        }
        // the effective staging budget (node.toml's, capped at MAX_TOTAL_SIZE) bounds one reservation
        if r.total_size > self.staging_budget.get() {
            return refuse(Refusal::status(err::ERR_LIMIT_EXCEEDED, 413));
        }
        let expires_in_s = r.expires_in_s.unwrap_or(DEFAULT_EXPIRES_IN_S);
        if expires_in_s == 0 || expires_in_s > MAX_EXPIRES_IN_S {
            return refuse(Refusal::field("expires_in_s"));
        }
        // the release identity is journalled with the session, within the 0x0031 payload's text bound
        if ![
            &r.release.package_id,
            &r.release.release_id,
            &r.release.version,
        ]
        .into_iter()
        .all(|s| progress::text_ok(s))
        {
            return refuse(Refusal::field("release"));
        }
        let digest = sha256(body);
        let idem = (owner.to_text(), key.to_owned());
        let mut inner = self.lock();
        self.expire(&mut inner);
        // SEAM-17 INV-MGT-10: the same key and body replay; a different body is a conflict and nothing runs
        if let Some((d, id)) = inner.keys.get(&idem).cloned() {
            if d != digest {
                return refuse(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_REUSED));
            }
            return match inner.sessions.get(&id) {
                Some(u) => self.answer(201, &id, u),
                None => refuse(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_REUSED)),
            };
        }
        // at the session bound, first forget what a restart would forget, so settled sessions give their slots back
        if inner.sessions.len() >= MAX_SESSIONS {
            self.forget_settled(&mut inner);
        }
        let (reserved, _) = reserved_against_budget(&inner);
        // `after_change`, not `no`: the refusal clears after a change. The byte sum frees when an open session
        // completes, aborts or expires. The session count frees when a session settles and is forgotten (above), and a
        // live verified one frees at its expiry or DELETE. So the answer is ERR_RESERVE_EXHAUSTED. A reservation
        // larger than the whole budget (above) can never fit and stays ERR_LIMIT_EXCEEDED (SEAM-17 owner ruling,
        // nv-stx3, 8 Nov 2026)
        if inner.sessions.len() >= MAX_SESSIONS {
            tracing::warn!(
                f.budget = "sessions",
                f.sessions = inner.sessions.len(),
                f.max_sessions = MAX_SESSIONS,
                "package upload: reserve refused, the session bound is full"
            );
            return reserve_exhausted("sessions");
        }
        if reserved.saturating_add(r.total_size) > self.staging_budget.get() {
            tracing::warn!(
                f.budget = "staging_bytes",
                f.reserved = reserved,
                f.total_size = r.total_size,
                f.staging_budget = self.staging_budget.get(),
                "package upload: reserve refused, the open sessions' reserved bytes leave no room for this one"
            );
            return reserve_exhausted("staging_bytes");
        }
        // a new session needs JOURNAL_FLOOR left in the journal's state share, so uploads never crowd out the node's
        // other writes; a journal that cannot report its share refuses too
        let share = self.journal.lock().ok().and_then(|j| j.state_share());
        match share {
            None => {
                tracing::warn!(
                    f.budget = "journal_floor",
                    f.journal_floor = JOURNAL_FLOOR,
                    "package upload: reserve refused, the journal's state share is unreported"
                );
                return reserve_exhausted("journal_floor");
            }
            Some((used, budget)) if used.saturating_add(JOURNAL_FLOOR) >= budget => {
                tracing::warn!(
                    f.budget = "journal_floor",
                    f.journal_used = used,
                    f.journal_floor = JOURNAL_FLOOR,
                    f.journal_budget = budget,
                    "package upload: reserve refused, less than the floor is left in the journal's state share"
                );
                return reserve_exhausted("journal_floor");
            }
            Some(_) => {}
        }
        // SEAM-02 INV-DM-24: an unavailable CSPRNG yields no ID
        let Ok(upload_id) =
            PackageUploadId::generate(&mut OsEntropy(aws_lc_rs::rand::SystemRandom::new()))
        else {
            return refuse(Refusal::problem(err::ERR_INTERNAL));
        };
        let id = upload_id.to_text();
        let dir = self.dir_of(&id);
        let file = DirBuilder::new()
            .mode(0o750)
            .create(&dir)
            .and_then(|()| {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o640)
                    .open(dir.join(ARTIFACT_FILE))
            })
            .and_then(|f| f.set_len(r.total_size).map(|()| f))
            // an empty progress file from the start, so a missing one at a restart is an anomaly worth a warning
            .and_then(|f| write_progress(&dir, &upload_id, &[]).map(|()| f));
        let file = match file {
            Ok(f) => f,
            Err(e) => {
                let _ = fs::remove_dir_all(&dir);
                tracing::warn!(error = %e, "package upload: the upload file could not be created");
                return refuse(Refusal::problem(err::ERR_INTERNAL));
            }
        };
        let u = Upload {
            upload_id,
            owner,
            key: idem.clone(),
            request_digest: digest,
            expires_ms: self
                .now_ms()
                .saturating_add(u64::from(expires_in_s).saturating_mul(1000)),
            reservation: r,
            state: UploadState::Open,
            received: Vec::new(),
            durable: 0,
            in_flight: Vec::new(),
            file: Some(Arc::new(file)),
            verification: None,
            failure: None,
            // ruling R3: the session is bound to the node's mode and epoch at reservation
            bound: self.mode_now(),
            staged_as: None,
            operation: None,
        };
        // the session exists only once its open record is durable; otherwise its directory goes with it
        if let Err(code) = self.persist(&u, ProgressState::Open, &[]) {
            let _ = fs::remove_dir_all(&dir);
            return refuse(Refusal::problem(code));
        }
        tracing::info!(
            f.upload_id = %id,
            f.principal_id = %owner.to_text(),
            f.total_size = u.reservation.total_size,
            "package upload reserved"
        );
        let answer = self.answer(201, &id, &u);
        inner.keys.insert(idem, (digest, id.clone()));
        inner.sessions.insert(id, u);
        answer
    }

    /// The node's staging reservations (SEAM-17 owner ruling G1-R2): the enforced staging budget, and the bytes and
    /// session count [`reserved_against_budget`] gives after the same expiry the reserve check runs first, read under
    /// one lock, so the view is the state a reserve would be checked against.
    pub(crate) fn reservations(&self) -> (NonZeroU64, u64, usize) {
        let mut inner = self.lock();
        self.expire(&mut inner);
        let (bytes, sessions) = reserved_against_budget(&inner);
        (self.staging_budget, bytes, sessions)
    }

    /// `GET .../uploads/{id}`.
    fn inspect(&self, owner: PrincipalId, id: &str) -> Answer {
        let mut inner = self.lock();
        self.expire(&mut inner);
        match Self::owned(&mut inner, id, owner) {
            Ok(u) => self.answer(200, id, u),
            Err(a) => a,
        }
    }

    /// `DELETE .../uploads/{id}`: an open session is aborted and its bytes reclaimed; a settled one is forgotten (a
    /// staged tree stays).
    fn abort(&self, owner: PrincipalId, id: &str) -> Answer {
        let mut inner = self.lock();
        self.expire(&mut inner);
        let u = match Self::owned(&mut inner, id, owner) {
            Ok(u) => u,
            Err(a) => return a,
        };
        match u.state {
            UploadState::Completing => {
                return Answer::Refused(Refusal::problem(err::ERR_OPERATION_NOT_CANCELLABLE));
            }
            // an open session ends only once its aborted record is durable; so does a verified one, which a restart
            // would otherwise restore (PR-2b review H1): the record after the settled one drops it from the fold
            UploadState::Open | UploadState::Verified => {
                if let Err(code) = self.persist_with(
                    u,
                    ProgressState::Aborted,
                    &u.received,
                    Some(Terminal::Aborted),
                ) {
                    return Answer::Refused(Refusal::problem(code));
                }
            }
            // never restored at start, so nothing to journal
            UploadState::Failed | UploadState::Aborted | UploadState::Expired => {}
        }
        if let Some(u) = inner.sessions.remove(id) {
            inner.keys.remove(&u.key);
        }
        let _ = fs::remove_dir_all(self.dir_of(id));
        tracing::info!(f.upload_id = %id, "package upload removed");
        Answer::NoContent
    }

    /// `PUT .../uploads/{id}/chunks/{offset}`.
    async fn chunk<S: AsyncRead + Unpin>(
        &self,
        s: &mut S,
        head: &Head,
        owner: PrincipalId,
        id: &str,
        offset: &str,
    ) -> Answer {
        let refuse = |r: Refusal| Answer::Refused(r);
        // a canonical decimal: no sign, no leading zero
        let Some(offset) = (!offset.is_empty()
            && offset.bytes().all(|b| b.is_ascii_digit())
            && (offset == "0" || !offset.starts_with('0')))
        .then(|| offset.parse::<u64>().ok())
        .flatten() else {
            return refuse(Refusal::field("offset"));
        };
        let expected = match head.headers.all(CHUNK_SHA256_HEADER).as_slice() {
            [h] if h.len() == 64
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
            {
                (*h).to_owned()
            }
            _ => return refuse(Refusal::field(CHUNK_SHA256_HEADER)),
        };
        let len = head.declared;
        if len == 0 {
            return refuse(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
        }
        if len > MAX_CHUNK_LEN {
            return refuse(Refusal::status(err::ERR_LIMIT_EXCEEDED, 413));
        }
        let Some(end) = u64::try_from(len).ok().and_then(|l| offset.checked_add(l)) else {
            return refuse(Refusal::field("offset"));
        };
        let range = ByteRange { start: offset, end };
        // the range is checked and claimed before a byte of the body is read
        let (file, overlaps) = {
            let mut inner = self.lock();
            self.expire(&mut inner);
            let u = match Self::owned(&mut inner, id, owner) {
                Ok(u) => u,
                Err(a) => return a,
            };
            match u.state {
                UploadState::Open => {}
                UploadState::Expired => return refuse(Refusal::problem(mgt::MGT_UPLOAD_EXPIRED)),
                _ => return refuse(Refusal::problem(mgt::MGT_UPLOAD_RANGE_CONFLICT)),
            }
            if end > u.reservation.total_size {
                return refuse(Refusal::field("offset"));
            }
            // an open session always has its file; only a restored verified one has none
            let Some(file) = u.file.as_ref().map(Arc::clone) else {
                return refuse(Refusal::problem(mgt::MGT_UPLOAD_RANGE_CONFLICT));
            };
            // Per SEAM-17 §3.14.2, at most four writes at once, and never two over the same bytes
            if u.in_flight.len() >= MAX_CHUNKS_IN_FLIGHT
                || u.in_flight.iter().any(|r| overlap(*r, range).is_some())
            {
                return refuse(Refusal::problem(err::ERR_LIMIT_EXCEEDED));
            }
            u.in_flight.push(range);
            let overlaps: Vec<ByteRange> = u
                .received
                .iter()
                .filter_map(|r| overlap(*r, range))
                .collect();
            (file, overlaps)
        };
        let _claim = Claimed {
            host: self,
            id,
            range,
        };
        let body = match read_body(s, head, MAX_CHUNK_LEN).await {
            Ok(b) => b,
            Err(r) => return refuse(r),
        };
        // Per SEAM-17 §3.14.2, the digest is checked before the range is recorded
        if hex(&sha256(&body)) != expected {
            return refuse(Refusal::field(CHUNK_SHA256_HEADER));
        }
        let written =
            tokio::task::spawn_blocking(move || write_chunk(&file, offset, &body, &overlaps))
                .await
                .unwrap_or(Err(ChunkError::Io));
        match written {
            Ok(()) => {}
            Err(ChunkError::Conflict) => {
                return refuse(Refusal::problem(mgt::MGT_UPLOAD_RANGE_CONFLICT));
            }
            Err(ChunkError::Io) => return refuse(Refusal::problem(err::ERR_INTERNAL)),
        }
        let mut inner = self.lock();
        match inner.sessions.get_mut(id) {
            Some(u) if u.state == UploadState::Open => {
                let mut received = u.received.clone();
                merge(&mut received, range);
                // SEAM-17 INV-MGT-07: (R42, R43) a chunk that grows the ranges rewrites the progress file before its
                // 200, after its own bytes were fdatasynced, under this lock, so the file holds only ranges whose
                // bytes are durable (a chunk still in flight is not in `received`) and an acknowledged range survives
                // a kill. An identical re-send adds nothing and writes nothing. The range is kept only once it is
                // durable; nothing is journalled
                let now = covered(&received);
                if now > u.durable {
                    if received.len() > progress::MAX_RANGES {
                        return refuse(Refusal::problem(err::ERR_LIMIT_EXCEEDED));
                    }
                    if let Err(e) = write_progress(&self.dir_of(id), &u.upload_id, &received) {
                        tracing::warn!(
                            f.upload_id = %id,
                            error = %e,
                            "package upload: the progress file was not written; the chunk is not acknowledged"
                        );
                        return refuse(Refusal::problem(err::ERR_INTERNAL));
                    }
                    u.durable = now;
                }
                u.received = received;
                self.answer(200, id, u)
            }
            // aborted or expired while the bytes were written: nothing is recorded
            Some(u) if u.state == UploadState::Expired => {
                refuse(Refusal::problem(mgt::MGT_UPLOAD_EXPIRED))
            }
            _ => refuse(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND)),
        }
    }

    /// `POST .../uploads/{id}/complete`: 202, and the verification runs on its own thread.
    fn complete(self: &Arc<Self>, owner: PrincipalId, id: &str, key: &str) -> Answer {
        let mut inner = self.lock();
        self.expire(&mut inner);
        // review H1: one verification stages at a time, so the staging budget is also the aggregate one
        let busy = inner
            .sessions
            .iter()
            .find(|(k, u)| *k != id && u.state == UploadState::Completing)
            .map(|(k, _)| k.clone());
        let Inner {
            sessions,
            ops: store,
            ..
        } = &mut *inner;
        let u = match sessions.get_mut(id) {
            // SEAM-17 INV-MGT-09: a foreign session and an absent one are the same answer
            Some(u) if u.owner == owner => u,
            _ => {
                return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
            }
        };
        match u.state {
            UploadState::Open => {}
            // a repeated complete answers the session as it is, with the same operation (S6-R16)
            UploadState::Completing | UploadState::Verified | UploadState::Failed => {
                return self.accepted(id, u);
            }
            UploadState::Expired | UploadState::Aborted => {
                return Answer::Refused(Refusal::problem(mgt::MGT_UPLOAD_EXPIRED));
            }
        }
        // SEAM-19 INV-DEP-18: a session completes only under the mode and epoch it was reserved under (ruling R3, and
        // the "Mode change" rule of SEAM-17 §3.14.2); otherwise it settles failed, fenced, and nothing is staged
        let now = self.mode_now();
        if u.bound.is_none() || u.bound != now {
            let code = name(dep::DEP_MODE_EPOCH_STALE);
            // no operation is created; one left awaiting reconciliation by a restart settles failed with the session
            let op = self.op_next(store, u, OperationState::Failed, Some(&code));
            if let Err(c) = self.persist_batch(
                u,
                ProgressState::Failed,
                &u.received,
                Some(Terminal::Rejected(&code)),
                op.as_ref(),
            ) {
                return Answer::Refused(Refusal::problem(c));
            }
            if let Some(n) = op {
                store.apply(n);
            }
            tracing::warn!(
                f.upload_id = %id,
                f.bound = ?u.bound,
                f.now = ?now,
                "package upload: the session's mode and epoch are no longer current; it is fenced"
            );
            u.state = UploadState::Failed;
            u.failure = Some(UploadFailure {
                code,
                step: None,
                detail: "the session was reserved under a mode and development epoch that are no longer current"
                    .to_owned(),
            });
            let _ = fs::remove_dir_all(self.dir_of(id));
            return Answer::Refused(Refusal::problem(dep::DEP_MODE_EPOCH_STALE));
        }
        if !u.in_flight.is_empty() {
            return Answer::Refused(Refusal::problem(err::ERR_LIMIT_EXCEEDED));
        }
        if let Some(other) = busy {
            tracing::warn!(
                f.budget = "busy",
                f.upload_id = %id,
                f.completing_upload_id = %other,
                "package upload: complete refused, another session's verification is staging (one at a time)"
            );
            return reserve_exhausted("busy");
        }
        // SEAM-19 INV-DEP-13: only a fully received artifact is verified; nothing partial is ever staged
        let whole = ByteRange {
            start: 0,
            end: u.reservation.total_size,
        };
        if u.received.as_slice() != [whole] {
            return Answer::Refused(Refusal::problem(mgt::MGT_UPLOAD_RANGE_CONFLICT));
        }
        // S6-R16: the first complete mints the session's one operation; a session a restart reopened keeps the one it
        // has (awaiting reconciliation), which runs again. Its record is in the 0x0031 completing batch, so the 202
        // that names it follows its fdatasync; a failed batch creates no operation.
        // S6-R18: a session whose target links to a corrupt operation mints none; its complete answers without one.
        // S6-R18b: neither does any session while the store is unreadable
        let op = match self.op_next(store, u, OperationState::Running, None) {
            Some(n) => Some(n),
            None if store.unreadable() => None,
            None if store.is_corrupt_target(&ops::upload_target(&u.upload_id)) => None,
            None => {
                let Some(epoch) = now.map(|s| s.epoch) else {
                    return Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
                };
                let Some(rec) = ops::mint(
                    &u.upload_id,
                    owner,
                    Some(key.to_owned()),
                    epoch,
                    self.wall_now_ms(),
                ) else {
                    return Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
                };
                Some(rec)
            }
        };
        if let Err(code) =
            self.persist_batch(u, ProgressState::Completing, &u.received, None, op.as_ref())
        {
            return Answer::Refused(Refusal::problem(code));
        }
        if let Some(op) = op {
            u.operation = Some(op.operation_id);
            store.apply(op);
        }
        u.state = UploadState::Completing;
        let answer = self.accepted(id, u);
        let (host, upload) = (Arc::clone(self), id.to_owned());
        let spawned = std::thread::Builder::new()
            .name("nvstx-pkg-verify".to_owned())
            .spawn(move || host.verify(&upload));
        if spawned.is_err() {
            // unjournalled, a restart finds the session completing with its bytes intact and resumes it open
            let code = name(err::ERR_INTERNAL);
            let op = self.op_next(store, u, OperationState::Failed, Some(&code));
            if self
                .persist_batch(
                    u,
                    ProgressState::Failed,
                    &u.received,
                    Some(Terminal::Rejected(&code)),
                    op.as_ref(),
                )
                .is_ok()
                && let Some(n) = op
            {
                store.apply(n);
            }
            u.state = UploadState::Failed;
            u.failure = Some(UploadFailure {
                code,
                step: None,
                detail: "the verification could not start".to_owned(),
            });
        }
        answer
    }

    /// The complete's 202 (S6-R16): the session, naming its operation, with `Location: /v1/operations/<id>`.
    fn accepted(&self, id: &str, u: &Upload) -> Answer {
        match (self.answer(202, id, u), u.operation) {
            (Answer::Json(status, body), Some(op)) => Answer::Located(
                status,
                body,
                format!("{}/{}", ops::OPERATIONS_PATH, op.to_text()),
            ),
            (a, _) => a,
        }
    }

    /// Verifies the complete upload `id` and settles its session.
    fn verify(&self, id: &str) {
        // the reservation, its owner and the dependencies the owner's sessions supply, read under one lock
        let first = {
            let inner = self.lock();
            inner.sessions.get(id).map(|u| {
                let supplied = self.supplied_dependencies(&inner, u.owner, id);
                (u.reservation.clone(), u.owner, supplied)
            })
        };
        let Some((reservation, owner, supplied)) = first else {
            return;
        };
        let outcome = self.stage_with(id, &reservation, &supplied);
        let _ = fs::remove_dir_all(self.dir_of(id));
        let mut inner = self.lock();
        // check, then use: the supplied set again, under the lock the verified outcome is journalled under
        let supplied_now = self.supplied_dependencies(&inner, owner, id);
        let Inner {
            sessions,
            staged,
            ops: store,
            ..
        } = &mut *inner;
        let Some(u) = sessions.get_mut(id) else {
            return;
        };
        // a dependency supplied when the verifier ran must still be supplied now (SEAM-19 §3.15 step 7); if not, the
        // outcome takes the failed path below
        let outcome = outcome.and_then(|s| self.recheck_supplied(s, &supplied_now, &*staged));
        // the upload's bytes are gone, so an unjournalled outcome leaves nothing a restart could resume; a verified
        // outcome that is not durable is never shown as verified
        let outcome = match outcome {
            Ok(s) => self.journal_verified(u, staged, store, s),
            Err(f) => {
                // S6-R16: the operation's failed rev, with the outcome's detail code, in the outcome's batch
                let op = self.op_next(store, u, OperationState::Failed, Some(&f.code));
                if self
                    .persist_batch(
                        u,
                        ProgressState::Failed,
                        &u.received,
                        Some(Terminal::Rejected(&f.code)),
                        op.as_ref(),
                    )
                    .is_ok()
                    && let Some(n) = op
                {
                    store.apply(n);
                }
                Err(f)
            }
        };
        match outcome {
            Ok(v) => {
                tracing::info!(
                    f.upload_id = %id,
                    f.artifact_digest = %v.artifact_digest,
                    "package upload verified and staged"
                );
                u.state = UploadState::Verified;
                // the served record this session resolved to (new, or the eligible one already recorded)
                u.staged_as = staged
                    .get(&v.artifact_digest.0)
                    .map(|r| (r.mode, r.development_epoch));
                u.verification = Some(v);
            }
            Err(f) => {
                tracing::warn!(
                    f.upload_id = %id,
                    f.code = %f.code,
                    f.step = ?f.step,
                    "package upload refused"
                );
                u.state = UploadState::Failed;
                u.failure = Some(f);
            }
        }
    }

    /// [`PackageHost::stage_with`] with nothing supplied.
    #[cfg(test)]
    fn verify_and_stage(
        &self,
        id: &str,
        reservation: &UploadReservation,
    ) -> Result<Staged, UploadFailure> {
        self.stage_with(id, reservation, &[])
    }

    /// Verifies the complete upload `id` and stages its tree; `supplied` is what the requester's own sessions supply
    /// ([`PackageHost::supplied_dependencies`]).
    fn stage_with(
        &self,
        id: &str,
        reservation: &UploadReservation,
        supplied: &[ArtifactDigest],
    ) -> Result<Staged, UploadFailure> {
        let internal = |detail: &str| UploadFailure {
            code: name(err::ERR_INTERNAL),
            step: None,
            detail: detail.to_owned(),
        };
        // a missing or unreadable trust policy verifies with none: production then refuses DEP_SIGNATURE_REQUIRED
        let trust = self.effective_trust().1;
        let artifact = File::open(self.dir_of(id).join(ARTIFACT_FILE))
            .map_err(|_| internal("the uploaded artifact could not be read"))?;
        let tmp = self.staged.join(format!(".tmp-{id}"));
        let _ = fs::remove_dir_all(&tmp);
        DirBuilder::new()
            .mode(0o750)
            .create(&tmp)
            .map_err(|_| internal("the staging directory could not be created"))?;
        let mut sink = DirSink::new(tmp.clone(), self.staging_budget.get(), STAGING_FREE_FLOOR);
        // SEAM-19 INV-DEP-14: the mode comes only from the persisted node mode (Development { epoch } only in
        // Development), never from the request; journal_verified re-checks the epoch before the outcome is durable
        let mode = self.admission_mode();
        // For this verification only, the verifier's `installed_dependencies` holds the node's installed set together
        // with what the requester's own verified sessions supply (SEAM-19 §3.15 step 7 "or supplied"); the verifier
        // keeps the field's name. `self.platform` stays the installed basis, which nothing here changes
        let mut platform = self.platform.clone();
        for d in supplied {
            if !platform.installed_dependencies.contains(d) {
                platform.installed_dependencies.push(*d);
            }
        }
        // SEAM-19 INV-DEP-58: step 7 refuses a generic-host core artifact pinning a vendor-linked dependency, whatever
        // its kind or name, transitively (the XO's ruling, 12 November 2026); the verifier reads the set only then
        if nv_stx_package::vendor_pins_apply(reservation.artifact_kind, platform.deployment_profile)
        {
            platform.vendor_linked_dependencies =
                self.vendor_linked_set(&platform.installed_dependencies);
        }
        let policy = VerificationPolicy {
            mode,
            trust: trust.as_ref(),
            platform: &platform,
            // ruling R2: staging checks the platform release's host ABIs (a worker plugin stages on a core-only node)
            abi_basis: self.abi_basis(),
            staging_budget_bytes: self.staging_budget.get(),
            expected_digest: Some(reservation.expected_digest),
            now_unix_s: Some(self.now_unix_s()),
            // node-scope staging: the uploader is the node's administrator (SEAM-17 §3.14.2)
            install_authority: InstallAuthority::Node,
            // SEAM-16 INV-EXT-08 OD-EXT-34: node-scope staging verifies against the interim node ceilings (the
            // capability registry and SEAM-16 §3.30's sandbox maxima, `Ceilings::interim_node`), in both modes, until the
            // resource ceilings come from SEAM-21; a registry that cannot load passes none, which refuses
            ceilings: interim_node_ceilings(),
        };
        let verified = verify_stream(BufReader::new(artifact), &policy, &mut sink);
        drop(sink);
        let discard = |f: UploadFailure| {
            // SEAM-19 INV-DEP-13: a refused artifact leaves nothing staged
            let _ = fs::remove_dir_all(&tmp);
            f
        };
        let v = match verified {
            Ok(v) => v,
            Err(VerifyError::Rejected(r)) => {
                return Err(discard(UploadFailure {
                    code: r.code.as_str().to_owned(),
                    step: Some(r.step()),
                    detail: r.detail,
                }));
            }
            Err(VerifyError::Sink(e)) if e.kind() == io::ErrorKind::StorageFull => {
                return Err(discard(internal(&format!(
                    "the artifact was not unpacked: {e}"
                ))));
            }
            Err(VerifyError::Io(_) | VerifyError::Sink(_)) => {
                return Err(discard(internal(
                    "the artifact could not be read or unpacked",
                )));
            }
        };
        let m = &v.manifest;
        // Per SEAM-19 §3.15 step 1, the verified artifact is the one the session was reserved for
        if m.artifact_kind != reservation.artifact_kind
            || m.name != reservation.release.package_id
            || m.version != reservation.release.version
            || m.release_id != reservation.release.release_id
        {
            return Err(discard(UploadFailure {
                code: name(dep::DEP_UPLOAD_UNBOUND),
                step: Some(1),
                detail: "the verified manifest's artifact_kind, name, version or release_id differ from the \
                         reservation"
                    .to_owned(),
            }));
        }
        let dest = self.staged.join(v.artifact_digest.to_string());
        let created = if fs::symlink_metadata(&dest).is_ok() {
            // the immutable staged record exists already: resolve to it
            let _ = fs::remove_dir_all(&tmp);
            false
        } else if fs::rename(&tmp, &dest).is_err() {
            return Err(discard(internal("the staged tree could not be published")));
        } else {
            true
        };
        // the SEAM-19 owner ruling Q1 (8 November 2026): the verified manifest bytes beside the tree, for the core updater
        // and the debug-tool installer to re-check against the digest
        if staged_manifest::write(&self.staged, &v.artifact_digest, &v.manifest_bytes, id).is_err()
        {
            if created {
                let _ = fs::remove_dir_all(&dest);
            }
            return Err(internal("the staged manifest could not be written"));
        }
        if let Ok(d) = File::open(&self.staged) {
            let _ = d.sync_all();
        }
        Ok(Staged {
            verified: v,
            created,
        })
    }
}

/// The `0x0031` fold: per upload, its last record, in the order of those last records (which compaction keeps). An
/// upload is dropped when one of its records does not decode (the record still names it), when a record changes what
/// the reservation fixed, or when any record follows a settled one. A record that names no upload at all drops every
/// upload, since none can then be proven. An undecodable record never stops the agent and never resurrects anything.
fn fold_progress<'a>(frames: impl IntoIterator<Item = &'a Frame>) -> Vec<UploadProgressRecord> {
    fold_records(frames, true)
}

/// [`fold_progress`]; `warn` logs each record that does not decode (the start-up fold does, the compaction's owner
/// does not).
fn fold_records<'a>(
    frames: impl IntoIterator<Item = &'a Frame>,
    warn: bool,
) -> Vec<UploadProgressRecord> {
    // per upload: the seq and value of its last record, or None once it is dropped for good
    let mut last: HashMap<[u8; 16], Option<(u64, UploadProgressRecord)>> = HashMap::new();
    for f in frames
        .into_iter()
        .filter(|f| f.record_type == progress::RECORD_TYPE)
    {
        match progress::decode(&f.payload, f.payload_version) {
            Ok(rec) => {
                let key = *rec.upload_id.as_bytes();
                let next = match last.get(&key) {
                    None => Some((f.seq, rec)),
                    Some(None) => None,
                    Some(Some((_, prev))) => (prev.state.is_live() && same_reservation(prev, &rec))
                        .then_some((f.seq, rec)),
                };
                last.insert(key, next);
            }
            Err(e) => {
                let Some(id) = progress_hint(f) else {
                    if warn {
                        tracing::warn!(
                            f.seq = f.seq,
                            error = %e,
                            "package uploads: a 0x0031 record names no upload; no upload is resumed"
                        );
                    }
                    return Vec::new();
                };
                if warn {
                    tracing::warn!(
                        f.seq = f.seq,
                        f.upload_id = %id.to_text(),
                        error = %e,
                        "package uploads: a 0x0031 record does not decode; its upload is not resumed"
                    );
                }
                last.insert(*id.as_bytes(), None);
            }
        }
    }
    let mut out: Vec<(u64, UploadProgressRecord)> = last.into_values().flatten().collect();
    out.sort_by_key(|(seq, _)| *seq);
    out.into_iter().map(|(_, r)| r).collect()
}

/// The upload a `0x0031` record that does not decode still names: key 1 of a `payload_version` 1 map, if any.
fn progress_hint(f: &Frame) -> Option<PackageUploadId> {
    (f.payload_version == progress::PAYLOAD_VERSION)
        .then(|| progress::upload_id_hint(&f.payload))
        .flatten()
}

/// The `0x0031` fold owner (XO ruling on S1.7 PR-2a HIGH-1), for every caller of `Store::compact`. Frames are keyed by
/// the upload they name (a record naming none is kept verbatim). A group is dropped whole when the start-up fold could
/// never resume it from that group: its last record is settled, or the group alone folds to nothing (an undecodable
/// record, a changed reservation, a record after a settled one). Otherwise only its last frame is kept. The journal
/// then holds about one frame per open or completing upload, whatever the node's age.
// Store::compact has no service caller yet (owed to the journal wiring, WP-D0-05 S4c-2d, with the other owners)
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct UploadProgressFold;

impl FoldOwner for UploadProgressFold {
    fn record_types(&self) -> &'static [u16] {
        &[progress::RECORD_TYPE]
    }

    fn key(&self, f: &Frame) -> Result<Option<FoldKey>, FoldError> {
        let id = match progress::decode(&f.payload, f.payload_version) {
            Ok(r) => Some(r.upload_id),
            Err(_) => progress_hint(f),
        };
        Ok(id.map(|i| FoldKey(i.as_bytes().to_vec())))
    }

    fn may_drop(&self, _superseded: &Frame, _kept: &Frame) -> Result<bool, FoldError> {
        // reached only for a group drops_group keeps: it folds to its last record, so older frames add nothing
        Ok(true)
    }

    fn drops_group(&self, group: &[&Frame]) -> Result<bool, FoldError> {
        Ok(fold_records(group.iter().copied(), false)
            .first()
            .is_none_or(|r| !r.state.is_live()))
    }

    fn check(&self, full: &[&Frame], folded: &[&Frame]) -> Result<(), FoldError> {
        let live = |frames: &[&Frame]| {
            let mut v = fold_records(frames.iter().copied(), false);
            v.retain(|r| r.state.is_live());
            v
        };
        // Per the XO ruling on PR-2a HIGH-1, the start-up fold gives the same open and completing sessions before
        // and after the compaction
        if live(full) != live(folded) {
            return Err(FoldError::Refused(
                "the fold would change the resumable upload sessions",
            ));
        }
        for f in full {
            if self.key(f)?.is_none() && !folded.iter().any(|g| g.seq == f.seq) {
                return Err(FoldError::Refused(
                    "a 0x0031 record naming no upload is not kept",
                ));
            }
        }
        Ok(())
    }
}

/// The `open` session a `0x0031` record describes, with no artifact file.
fn upload_of(rec: &UploadProgressRecord, expires_ms: u64) -> Upload {
    let mut received = Vec::with_capacity(rec.received.len());
    for &(start, end) in &rec.received {
        merge(&mut received, ByteRange { start, end });
    }
    Upload {
        upload_id: rec.upload_id,
        owner: rec.owner,
        key: (rec.owner.to_text(), rec.idempotency_key.clone()),
        request_digest: rec.request_digest,
        reservation: UploadReservation {
            artifact_kind: rec.artifact_kind,
            release: ReleaseIdentity {
                package_id: rec.package_id.clone(),
                release_id: rec.release_id.clone(),
                version: rec.version.clone(),
            },
            expected_digest: ArtifactDigest(rec.expected_digest),
            total_size: rec.total_size.get(),
            expires_in_s: None,
        },
        state: UploadState::Open,
        durable: covered(&received),
        received,
        in_flight: Vec::new(),
        expires_ms,
        file: None,
        verification: None,
        failure: None,
        // resume binds it from the journal (reservation_modes); unbound, it can never complete
        bound: None,
        staged_as: None,
        // open links it from the operation store (by target)
        operation: None,
    }
}

/// The `(mode, epoch)` each live upload of `records` was reserved under (ruling R3): the persisted mode of the
/// journal's frames before that upload's first surviving `0x0031` frame. An upload whose prefix does not read gets none
/// (it can never complete). After a compaction the first surviving frame is the upload's last record, so a mode change
/// between the reservation and that record is not seen (residual: `Store::compact` has no service caller yet).
fn reservation_modes(
    frames: &[Frame],
    records: &[UploadProgressRecord],
) -> HashMap<[u8; 16], ModeState> {
    let wanted: HashSet<[u8; 16]> = records.iter().map(|r| *r.upload_id.as_bytes()).collect();
    let mut first: HashMap<[u8; 16], usize> = HashMap::new();
    for (i, f) in frames.iter().enumerate() {
        if f.record_type != progress::RECORD_TYPE {
            continue;
        }
        let id = match progress::decode(&f.payload, f.payload_version) {
            Ok(r) => Some(r.upload_id),
            Err(_) => progress_hint(f),
        };
        if let Some(id) = id.filter(|id| wanted.contains(id.as_bytes())) {
            first.entry(*id.as_bytes()).or_insert(i);
        }
    }
    first
        .into_iter()
        .filter_map(|(id, i)| {
            let prefix = frames.get(..i)?;
            let (mode, epoch) = crate::identity_floors::persisted_mode(prefix).ok()?;
            Some((id, ModeState { mode, epoch }))
        })
        .collect()
}

/// The `0x8030` fold: per artifact digest, its last record. A digest with a record that does not decode (key 1 still
/// names it) is never served; a record that names no digest is skipped with a warning. A digest whose last record is
/// `removed` (S2.2 task 5c, [`staged_remove`]) is neither served nor kept, so its tree is removed at start; a later
/// `staged` record of it (a re-upload) serves it again. Returns the served records and every digest whose tree the
/// store keeps.
fn fold_staged<'a>(
    frames: impl IntoIterator<Item = &'a Frame>,
) -> (HashMap<[u8; 32], StagedArtifactRecord>, HashSet<[u8; 32]>) {
    let mut last: HashMap<[u8; 32], Option<StagedArtifactRecord>> = HashMap::new();
    for f in frames
        .into_iter()
        .filter(|f| f.record_type == staged_rec::RECORD_TYPE)
    {
        match staged_rec::decode(&f.payload, f.payload_version) {
            Ok(rec) => {
                if matches!(last.get(&rec.artifact), Some(None)) {
                    // never served again once a record of it did not decode
                } else if rec.staged_state == StagedState::Removed {
                    last.remove(&rec.artifact);
                } else {
                    last.insert(rec.artifact, Some(rec));
                }
            }
            Err(e) => {
                let hint = staged_rec::artifact_hint(&f.payload);
                tracing::warn!(
                    f.seq = f.seq,
                    error = %e,
                    named = hint.is_some(),
                    "package staging: a 0x8030 record does not decode; the artifact it names is not served"
                );
                if let Some(d) = hint {
                    last.insert(d, None);
                }
            }
        }
    }
    let known = last.keys().copied().collect();
    let served = last
        .into_iter()
        .filter_map(|(k, v)| v.map(|r| (k, r)))
        .collect();
    (served, known)
}

/// The `0x8030` record of a verification of `u`'s artifact, journalled at `seq`; `None` when a verifier value has no
/// code in the record's tables.
fn record_of(v: &Verified, u: &Upload, seq: u64) -> Option<StagedArtifactRecord> {
    record_of_ids(v, u.upload_id, u.owner, seq)
}

/// [`record_of`] for the session `upload_id` of `owner`.
fn record_of_ids(
    v: &Verified,
    upload_id: PackageUploadId,
    owner: PrincipalId,
    seq: u64,
) -> Option<StagedArtifactRecord> {
    let m = &v.manifest;
    let (mode, development_epoch) = match v.mode {
        AdmissionMode::Production => (Mode::Production, None),
        AdmissionMode::Development { epoch } => (Mode::Development, Some(epoch.get())),
    };
    Some(StagedArtifactRecord {
        artifact: v.artifact_digest.0,
        kind: m.artifact_kind,
        name: m.name.clone(),
        version: m.version.clone(),
        mode,
        development_epoch,
        signature_status: SignatureCode::from_text(v.signature_status.as_str())?,
        provenance_status: ProvenanceCode::from_text(v.provenance_status.as_str())?,
        signers: v
            .signers
            .iter()
            .map(|s| {
                Some(Signer {
                    key_id: s.key_id.clone(),
                    alg: SignerAlg::from_text(s.alg.as_str())?,
                    publisher_id: s.publisher_id.clone(),
                })
            })
            .collect::<Option<_>>()?,
        builder: v.builder.clone(),
        trust_generation: v.trust_generation,
        trust_timestamp_sequence: v.trust_timestamp_sequence,
        platform_match: v
            .platform_match
            .iter()
            .map(|p| PlatformFact::from_text(p))
            .collect::<Option<_>>()?,
        verified_at_journal_seq: seq,
        verifier_version: VERIFIER_VERSION.to_owned(),
        staged_state: StagedState::Staged,
        upload_id,
        owner,
        release_id: m.release_id.clone(),
        removal: None,
    })
}

/// Whether two records of one upload agree on everything the reservation fixed.
fn same_reservation(a: &UploadProgressRecord, b: &UploadProgressRecord) -> bool {
    a.owner == b.owner
        && a.artifact_kind == b.artifact_kind
        && a.package_id == b.package_id
        && a.release_id == b.release_id
        && a.version == b.version
        && a.expected_digest == b.expected_digest
        && a.total_size == b.total_size
        && a.expires_at_ms == b.expires_at_ms
        && a.idempotency_key == b.idempotency_key
        && a.request_digest == b.request_digest
}

/// Releases a chunk's in-flight claim however the request ends.
struct Claimed<'a> {
    host: &'a PackageHost,
    id: &'a str,
    range: ByteRange,
}

impl Drop for Claimed<'_> {
    fn drop(&mut self) {
        if let Some(u) = self.host.lock().sessions.get_mut(self.id) {
            u.in_flight.retain(|r| *r != self.range);
        }
    }
}

enum ChunkError {
    Conflict,
    Io,
}

/// Compares the bytes already received in `overlaps` with the chunk's, then writes the chunk at `offset` and
/// `fdatasync`s it, so the range the caller then journals is backed by durable bytes.
fn write_chunk(
    file: &File,
    offset: u64,
    body: &[u8],
    overlaps: &[ByteRange],
) -> Result<(), ChunkError> {
    for r in overlaps {
        let (Ok(from), Ok(to)) = (
            usize::try_from(r.start.saturating_sub(offset)),
            usize::try_from(r.end.saturating_sub(offset)),
        ) else {
            return Err(ChunkError::Io);
        };
        let Some(mine) = body.get(from..to) else {
            return Err(ChunkError::Io);
        };
        let mut theirs = vec![0u8; mine.len()];
        file.read_exact_at(&mut theirs, r.start)
            .map_err(|_| ChunkError::Io)?;
        if theirs != mine {
            return Err(ChunkError::Conflict);
        }
    }
    file.write_all_at(body, offset)
        .map_err(|_| ChunkError::Io)?;
    file.sync_data().map_err(|_| ChunkError::Io)
}

/// [`PROGRESS_FILE`]'s bytes for `ranges` of upload `id`: the magic, a little-endian `u16` count, each range's start
/// and end as little-endian `u64`s, then the SHA-256 of the upload ID's bytes followed by everything before it (so a
/// file is bound to its upload). `None` past [`progress::MAX_RANGES`] ranges.
fn encode_progress(id: &PackageUploadId, ranges: &[ByteRange]) -> Option<Vec<u8>> {
    let n = u16::try_from(ranges.len())
        .ok()
        .filter(|&n| usize::from(n) <= progress::MAX_RANGES)?;
    let mut out = Vec::with_capacity(10 + ranges.len() * 16 + 32);
    out.extend_from_slice(PROGRESS_MAGIC);
    out.extend_from_slice(&n.to_le_bytes());
    for r in ranges {
        out.extend_from_slice(&r.start.to_le_bytes());
        out.extend_from_slice(&r.end.to_le_bytes());
    }
    let mut bound = id.as_bytes().to_vec();
    bound.extend_from_slice(&out);
    out.extend_from_slice(&sha256(&bound));
    Some(out)
}

/// Replaces `dir`'s [`PROGRESS_FILE`] with `ranges` durably: a 0600 temporary file, written and `fdatasync`ed, renamed
/// over it, then the directory `fsync`ed, so after a crash the file is the old set or the new one, never a mix.
fn write_progress(dir: &Path, id: &PackageUploadId, ranges: &[ByteRange]) -> io::Result<()> {
    let bytes = encode_progress(id, ranges)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "too many received ranges"))?;
    let tmp = dir.join(PROGRESS_TMP);
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(&bytes)?;
    f.sync_data()?;
    drop(f);
    fs::rename(&tmp, dir.join(PROGRESS_FILE))?;
    File::open(dir)?.sync_all()
}

/// `dir`'s [`PROGRESS_FILE`] ranges for upload `id`, or why they are not proven (SEAM-17 R43 condition 2): the file is
/// missing, not a regular file, past [`PROGRESS_FILE_MAX`], of the wrong form or digest (another upload's, truncated or
/// corrupt), or a range is empty, out of order, or past `total_size` or the artifact file's length `artifact_len`.
///
/// The artifact file is preallocated to `total_size` at reserve (and may be sparse), so the length check is weak: it
/// cannot show the bytes were written. The ranges are trusted because the file is written only after their bytes'
/// `fdatasync`; the whole-artifact digest at complete (SEAM-19 §3.15 step 4) is the backstop.
fn read_progress(
    dir: &Path,
    id: &PackageUploadId,
    total_size: u64,
    artifact_len: u64,
) -> Result<Vec<ByteRange>, &'static str> {
    let path = dir.join(PROGRESS_FILE);
    let meta = fs::symlink_metadata(&path).map_err(|_| "the progress file is missing")?;
    if !meta.is_file() {
        return Err("the progress file is not a regular file");
    }
    if meta.len() > PROGRESS_FILE_MAX {
        return Err("the progress file is past its bound");
    }
    let bytes = fs::read(&path).map_err(|_| "the progress file cannot be read")?;
    let body_len = bytes
        .len()
        .checked_sub(32)
        .ok_or("the progress file is truncated")?;
    let (body, digest) = bytes.split_at(body_len);
    let mut bound = id.as_bytes().to_vec();
    bound.extend_from_slice(body);
    if sha256(&bound).as_slice() != digest {
        return Err("the progress file's digest does not match");
    }
    let rest = body
        .strip_prefix(PROGRESS_MAGIC.as_slice())
        .ok_or("the progress file has the wrong magic")?;
    let (n, rest) = rest
        .split_first_chunk::<2>()
        .ok_or("the progress file is truncated")?;
    let n = usize::from(u16::from_le_bytes(*n));
    if n > progress::MAX_RANGES || rest.len() != n * 16 {
        return Err("the progress file's count does not match its length");
    }
    let mut out: Vec<ByteRange> = Vec::with_capacity(n);
    for pair in rest.as_chunks::<16>().0 {
        let (s, e) = pair.split_at(8);
        let (Ok(s), Ok(e)) = (<[u8; 8]>::try_from(s), <[u8; 8]>::try_from(e)) else {
            return Err("the progress file is truncated");
        };
        let r = ByteRange {
            start: u64::from_le_bytes(s),
            end: u64::from_le_bytes(e),
        };
        if r.start >= r.end || out.last().is_some_and(|p| r.start <= p.end) {
            return Err("the progress file's ranges are empty or out of order");
        }
        if r.end > total_size || r.end > artifact_len {
            return Err("a progress range lies past the reservation or the artifact file");
        }
        out.push(r);
    }
    Ok(out)
}

/// The bytes the disjoint `ranges` cover.
fn covered(ranges: &[ByteRange]) -> u64 {
    ranges
        .iter()
        .map(|r| r.end.saturating_sub(r.start))
        .fold(0, u64::saturating_add)
}

/// The intersection of two ranges, if not empty.
fn overlap(a: ByteRange, b: ByteRange) -> Option<ByteRange> {
    let (start, end) = (a.start.max(b.start), a.end.min(b.end));
    (start < end).then_some(ByteRange { start, end })
}

/// Adds `r` to the ascending, disjoint, non-adjacent `ranges`.
fn merge(ranges: &mut Vec<ByteRange>, r: ByteRange) {
    let mut out = Vec::with_capacity(ranges.len().saturating_add(1));
    let mut cur = r;
    for x in ranges.drain(..) {
        if x.end < cur.start || cur.end < x.start {
            out.push(x);
        } else {
            cur = ByteRange {
                start: cur.start.min(x.start),
                end: cur.end.max(x.end),
            };
        }
    }
    out.push(cur);
    out.sort_by_key(|x| x.start);
    *ranges = out;
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Unpacks verified files into the staging directory. Only plain relative paths are written (the verifier checks the
/// layout first; this is the second line), each created new, so nothing outside the directory is touched.
///
/// The verifier streams every file here before the manifest's signature is checked, and each file's size comes from
/// that unverified manifest, so the sink bounds what it writes itself (review H1): the declared sizes together stay
/// within `budget`, a file never receives more than its declared size, and each file must leave `floor` bytes free.
struct DirSink {
    root: PathBuf,
    current: Option<File>,
    budget: u64,
    floor: u64,
    /// Declared bytes of the files begun so far.
    declared: u64,
    /// Bytes the current file may still receive.
    left: u64,
}

impl DirSink {
    fn new(root: PathBuf, budget: u64, floor: u64) -> Self {
        Self {
            root,
            current: None,
            budget,
            floor,
            declared: 0,
            left: 0,
        }
    }
}

fn exhausted(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::StorageFull, what.to_owned())
}

/// How many dependency hops [`PackageHost::vendor_linked_set`] follows; a deeper chain counts as linked (fail closed).
const VENDOR_LINK_DEPTH: usize = 16;

/// The staged file `path` of the tree `root`, for [`nv_stx_package::files_vendor_linked`]: a plain relative path,
/// opened without following a symlink at its last component (the tree is the agent's own, 0750).
fn open_staged_file(root: &Path, path: &str) -> io::Result<File> {
    if !plain_relative(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a plain relative path",
        ));
    }
    OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(root.join(path))
}

fn plain_relative(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && !p.contains('\0')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

impl StagingSink for DirSink {
    fn begin_file(&mut self, path: &str, size: u64) -> io::Result<()> {
        if !plain_relative(path) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a plain relative path",
            ));
        }
        let declared = self
            .declared
            .checked_add(size)
            .filter(|d| *d <= self.budget)
            .ok_or_else(|| exhausted("the staging budget is exhausted"))?;
        let vfs = rustix::fs::statvfs(&self.root).map_err(io::Error::from)?;
        let free = vfs.f_bavail.saturating_mul(vfs.f_frsize);
        if free < size.saturating_add(self.floor) {
            return Err(exhausted(
                "the file would leave the packages filesystem below its floor",
            ));
        }
        self.declared = declared;
        self.left = size;
        let full = self.root.join(path);
        if let Some(parent) = full.parent() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o750)
                .create(parent)?;
        }
        self.current = Some(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o640)
                .open(full)?,
        );
        Ok(())
    }

    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.left = u64::try_from(data.len())
            .ok()
            .and_then(|n| self.left.checked_sub(n))
            .ok_or_else(|| exhausted("a file received more than its declared size"))?;
        self.current
            .as_mut()
            .ok_or_else(|| io::Error::other("no file begun"))?
            .write_all(data)
    }

    fn end_file(&mut self) -> io::Result<()> {
        self.current
            .take()
            .ok_or_else(|| io::Error::other("no file begun"))?
            .sync_all()
    }
}

/// The upload routes: `head.target` starts with [`UPLOADS_PATH`]. `session` is verified for this node.
pub(crate) async fn route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    session: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    // SEAM-14 INV-AUZ-13: the claim's restricted session is host maintenance only; uploads need node.admin
    if session.restriction == Restriction::HostMaintenance {
        return refuse(Refusal::problem(auz::AUZ_DENIED));
    }
    match host.store.active_account_of(session.principal_id) {
        Ok(Some((_, _, roles))) if roles.iter().any(|r| r == NODE_ADMIN_ROLE) => {}
        Ok(_) => return refuse(Refusal::problem(auz::AUZ_DENIED)),
        Err(_) => return refuse(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE)),
    }
    let Some(p) = host.packages.as_ref() else {
        // SEAM-17 INV-MGT-34: no packages store on this host is an error, never a silent success
        return refuse(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    serve(s, head, session.principal_id, p).await
}

/// The upload routes for `owner`, once the caller is authorized: a `node.admin` session ([`route`]) or a console
/// channel request that passed SEAM-23 §3.12 as the binding's console delegate (WP-D1-02 E1). Each session is
/// visible to its owner only.
pub(crate) async fn serve<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    owner: PrincipalId,
    p: &Arc<PackageHost>,
) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    let rest = head
        .target
        .strip_prefix(UPLOADS_PATH)
        .unwrap_or_default()
        .to_owned();
    let parts: Vec<&str> = rest.split('/').collect();
    match (head.method.as_str(), parts.as_slice()) {
        ("PUT", ["", id, "chunks", offset]) => p.chunk(s, &head, owner, id, offset).await,
        (method, parts) => {
            // every other upload route has a small JSON body or none
            let body = match read_body(s, &head, MAX_BODY_BYTES).await {
                Ok(b) => b,
                Err(r) => return refuse(r),
            };
            match (method, parts) {
                ("POST", [""]) => match idempotency_key(&head) {
                    Ok(k) => p.reserve(owner, &k, &body),
                    Err(r) => refuse(r),
                },
                ("GET", ["", id]) => p.inspect(owner, id),
                ("DELETE", ["", id]) => p.abort(owner, id),
                ("POST", ["", id, "complete"]) => match idempotency_key(&head) {
                    Ok(k) => p.complete(owner, id, &k),
                    Err(r) => refuse(r),
                },
                // SEAM-20 INV-ERR-06: an unknown route is the concealed not_found
                _ => refuse(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND)),
            }
        }
    }
}

/// The request's one `Idempotency-Key` (SEAM-20 §3.17): required, 16-128 bytes of `[A-Za-z0-9._~-]`. Read from the head,
/// so a route checks it before a byte of the body (the upload routes and `POST /v1/system/console-bindings`).
pub(crate) fn idempotency_key(head: &Head) -> Result<String, Refusal> {
    idempotency_key_of(&head.headers)
}

/// [`idempotency_key`] of a parsed head's `headers` (the recovery socket's `POST /v1/recovery/providers`).
pub(crate) fn idempotency_key_of(headers: &Headers) -> Result<String, Refusal> {
    match headers.all("idempotency-key").as_slice() {
        [] => Err(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_REQUIRED)),
        [k] if valid_idempotency_key(k) => Ok((*k).to_owned()),
        _ => Err(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_INVALID)),
    }
}

/// S2.2 task 7b: `/v1/system/service-upgrades` for native-dependency (InstallRelease only).
/// OQ-D0-17 (B) slice 1: the quorum gate of a third-party-runtime (TiKV/PD) member roll.
/// TPR first install: the inference, the job and the renderer of a single-member PD or TiKV.
pub(crate) mod meta_first;
pub(crate) mod meta_roll;
pub(crate) mod roll_safety;
pub(crate) mod service_upgrades;
/// EX-D0-04: `GET /v1/system/plugin-packages/staged/{artifact_digest}`, the staged artifact's configuration descriptor.
pub(crate) mod staged_get;
pub(crate) mod staged_manifest;
pub(crate) mod staged_remove;

#[cfg(test)]
mod tests;
