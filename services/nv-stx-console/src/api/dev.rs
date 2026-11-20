//! `/dev/v1/sessions` on the PDK console (SEAM-17 §3.18.5, SEAM-23 §3.20.1; WP-D1-01 T1): the first caller of the
//! `dev_session` store family.
//!
//! - `POST /dev/v1/sessions` (console session): pins the exact cards, the disposable workspace, the permitted
//!   operations and the external test endpoints. Session admission (§3.20.1): every card is registered to this
//!   console and its binding delegates the `dev` group; an unknown card is the concealed 404, a card without `dev` is
//!   `CON_ACTION_NOT_DELEGATED`. The session is durable before the answer and starts `created`. An optional
//!   `ssh_recovery` {`card`, `host_key_sha256`, `account`, `actions`} (SEAM-17 §3.18.5 `SshRecoveryScope`; WP-D1-12
//!   task 1) names the one session card SSH/OS recovery may reach (`card` may be left out when the session pins one
//!   card), that card's SSH host key fingerprint pin (`SHA256:` and 43 base64, as `ssh-keygen -l` prints it), the login
//!   account and a non-empty set of `inspect` and `restart`; anything else is malformed. It is stored with the session
//!   and returned on every session read (`null` when absent). The console never reaches the card over SSH: the tool
//!   (`nv-stx-plugin core recover`) reads the scope and refuses anything outside it.
//! - `GET /dev/v1/sessions`, `GET /dev/v1/sessions/{ds}` (console session).
//! - `POST /dev/v1/sessions/{ds}/os-actions`, `GET …/os-actions` (console session): the SSH/OS actions the tooling
//!   reports in a session (SEAM-23 §3.20.4 `OsActionRecord`): `inspect` or `restart` of a discovered unit on one of the
//!   session's pinned cards (target confinement, §3.20.1: another card is `CON_TARGET_MISMATCH`). A missing or
//!   expired session is the concealed 404. Each record is durable before the 201, numbered 1, 2, … in the session,
//!   and starts unreconciled: reconciliation with the card's recovered host audit waits for the channel.
//! - `POST /dev/v1/sessions/{ds}/builds`, `GET …/builds`, `GET …/builds/{seq}`, `POST …/builds/{seq}/cancel`
//!   (console session): SEAM-17 §3.18.5's `D/builds` create/list/detail/cancel. A build is keyed by (`ds`, `seq`)
//!   and carries its produced `artifact_digest` once it has one (SEAM-23 names artifacts by digest only). The create
//!   records a `requested` build of one package and profile, durable before the 201; the off-card runner (WP-D1-05,
//!   `cargo xtask dist`) moves it on. Cancel turns `requested` or `running` into `cancelled` (a repeat answers the
//!   same record); a succeeded or failed build is `ERR_OPERATION_NOT_CANCELLABLE`.
//! - `POST /dev/v1/sessions/{ds}/artifacts`, `GET …/artifacts`, `GET …/artifacts/{artifact_digest}` (console session):
//!   `D/artifacts`, keyed by the package digest (`sha256:<hex>`, the `ArtifactDigest` text form), with the source, target, ABI and symbol identities (WP-D1-05 task 4).
//!   A record naming a `build_seq` fills that build's empty `artifact_digest` in the same batch (another digest there
//!   is `ERR_REVISION_CONFLICT`); a repeated digest answers the first record (200, nothing written).
//!
//! - `POST /dev/v1/sessions/{ds}/bundles`, `GET …/bundles`, `GET …/bundles/{seq}` (console session): `D/bundles`
//!   create/list/detail (SEAM-17 §3.18.5-§3.18.6). A bundle names a subset of the session's cards (default all) and
//!   of its recorded artifacts and is labelled `crash_consistent` (no real quiescing yet, so never `consistent`). In
//!   an `active` session the create then captures it ([`create_bundle`], S2.13 PR-4): each bundle card's
//!   `dev.bundles.capture` at its pinned epoch, the `nv-stx.repro-bundle.v1` document built from typed values only,
//!   its RFC 8785 JCS digest, and the record settled `captured` or `failed`. In a `created` session it stays
//!   `requested` and no card is asked. The document also carries the cards' console device labels, the armed faults'
//!   trigger seeds, the caller's optional `workload` and `fixtures`, and the EX-D1-14 labels (`signature_bypass`,
//!   `dev_limitations`, `restore: "unsupported_feature"`). Restore is not built (its route stays planned).
//! - `POST /dev/v1/sessions/{ds}/bundles/{seq}/export` ([`export_bundle`], S2.13 EX-D1-15): a captured bundle's
//!   document, its exact JCS bytes, answered to the caller only after the CT-TEL-04 canary scan; nothing is uploaded.
//! - `POST /dev/v1/sessions/{ds}/core-bootstraps`, `GET …/core-bootstraps`, `GET …/core-bootstraps/{seq}` (console
//!   session): the `nv-stx-plugin core bootstrap` records of SEAM-23 §3.20 ("Bootstrap record"): the target's SSH host
//!   key fingerprint, the account, the installed core package (one of the session's recorded artifacts), how it was
//!   verified and the trust anchors used, keyed by (`ds`, `seq`), durable before the 201 and never replaced. A record
//!   is SSH activity in the session only: it never creates or changes a binding or a registered device and is never
//!   enrollment, and it never holds an SSH credential (the request takes only these fields, so a key, password or
//!   token field is refused before anything is written). Needs the session's `core_bootstraps` operation. The
//!   readiness projection's "core installed" state is a later slice.
//! - `POST /dev/v1/sessions/{ds}/runs`, `GET …/runs`, `GET …/runs/{seq}`, `POST …/runs/{seq}/cancel` (console
//!   session): SEAM-17 §3.18.5's `D/runs` submit/list/detail/cancel (WP-D1-09). A run is keyed by (`ds`, `seq`) as a
//!   build is. The submit records a `requested` run of one `<code>/<scenario>` with its seed (a u64 as a decimal string,
//!   in and out; any other form, a JSON number included, is 422 `MGT_FIELD_INVALID` on `seed`), its cards (a subset of
//!   the session's, default all; another card is `CON_TARGET_MISMATCH`), its heartbeat source and timeout (WP-D1-09
//!   task 8; default 15 s, at most 1800 s) and its run cap (default 600 s, at most 1800 s: D2, no run over 30 minutes
//!   on fsp01), durable before the 201 and with no outcome. Nothing runs here: the runner (`nv-stx-scenarios`) is a
//!   later slice, and no route sets an outcome. Cancel turns `requested` or `running` into `cancelled` (a repeat
//!   answers the same record); a finished run is `ERR_OPERATION_NOT_CANCELLABLE`. Needs the session's `runs`
//!   operation. A submit and a state-changing cancel each write their `con.dev_session.operation` record (audit codes
//!   71 and 72, op 8 and 9) in the run's batch, as a build's create and cancel do; a refusal or a repeat cancel writes
//!   nothing.
//! - `POST /dev/v1/sessions/{ds}/faults`, `GET …/faults`, `GET …/faults/{seq}`, `DELETE …/faults/{seq}` (console
//!   session; [`create_fault`], [`remove_fault`]; S2.13 WP-D1-13): SEAM-17 §3.18.5 `D/faults`. The console only
//!   relays: a create is the card's `dev.faults.arm` and a remove its `dev.faults.disarm`, over the target card's live
//!   `nvcc/1` session at the epoch the session pinned, and the card decides (its §3.12 checks, its mode, whether its
//!   build has the failpoint); a refusal is answered with the card's code unchanged. Each record (`0xC018`, keyed by
//!   (`ds`, `seq`), at most [`MAX_FAULTS`] per session with a tombstone on eviction) and each arm and disarm's
//!   `con.dev_session.fault` audit record (audit codes 91 and 92: ds, seq, failpoint and card, never a payload) are
//!   durable before the request goes out. Needs the session's `faults` operation. A production console serves none of
//!   these (the `pdk` role check below).
//! - `POST /dev/v1/sessions/{ds}/deployments`, `GET …/deployments`, `GET …/deployments/{dj}` (console session;
//!   [`create_deployment`]; S2.6, WP-D1-06 task 6 slice 1 and task 3): SEAM-17 §3.18.5 `D/deployments` for
//!   `artifact_kind` `core`, `plugin` and `provider` (another kind is `ERR_UNSUPPORTED`, nothing recorded). A
//!   deployment is the ordinary `S/deployment-jobs` job of the artifact on one of the session's pinned cards (another
//!   card is `CON_TARGET_MISMATCH`): `core_upgrade` for a core, the request's `install`, `update` or `set_state` for a
//!   plugin or provider ([`job_body`]). It is built and recorded by the same rules with its `con.job.created` record,
//!   under the request's `Idempotency-Key` (scoped to the session), and linked to the session: its ID is the job's
//!   `dj_…`, and only this session's list and item show it. Needs the session's `deployments` operation. Activation
//!   is the job's own `/v1/system/upgrades` plan and start, or the card's own installation activation; nothing here
//!   changes the card's mode or epoch, and nothing binds a bucket.
//!
//! Operations (SEAM-17 §3.18.5 "permitted_operations"): creating a build needs `builds`, recording an artifact needs
//! `artifacts`, submitting a run needs `runs` and creating a deployment needs `deployments` in the session's list (else
//! `CON_ACTION_NOT_DELEGATED`); every write needs a live session.
//!
//! - `POST /dev/v1/sessions/{ds}/start` (WP-D1-01 T6b; nv-stx3's rulings, 8 November 2026): the caller must own
//!   the session (another administrator's, a dead or an unknown one is the concealed 404). A `created` session pins,
//!   per card in order, the development epoch of that card's CURRENT live `nvcc/1` session's HELLO: no live session is
//!   `CON_CHANNEL_DISCONNECTED`, `channel.dev` not enabled on it `CON_ACTION_NOT_DELEGATED`, a mode other than
//!   `Development` `CON_MODE_EPOCH_STALE`; the first failing card refuses the start with nothing written. The pins,
//!   the state `active` and `con.dev_session.started` (action 23) are one durable batch. A repeat on an `active`
//!   session answers it unchanged (no re-pin, no record).
//!   T6c: start also re-checks, per card, that the registry still delegates `dev` (`CON_ACTION_NOT_DELEGATED`, as
//!   at create), so a delegation narrowed after create never starts.
//! - `GET /dev/v1/sessions/{ds}/cards/{node_id}/capabilities` ([`capabilities`], WP-D1-01 T6c): the card's
//!   `dev.capabilities.get` over its live `nvcc/1` session, for the session's owner, only for a card the active
//!   session pinned; a read, not audited. `…/cards/{node_id}/state` (T6d) is the same for `dev.state.snapshot`, and
//!   `…/cards/{node_id}/processes` (S2.11 WP-D1-11) for `dev.processes.list` (the card's hosted provider processes;
//!   providers only in this build, plugin workers are not listed).
//!   `GET …/cards/{node_id}/dumps` (S2.11 slice 2, WP-D1-11) for `dev.dumps.list` (the card's controlled dumps, from
//!   their capture labels).
//! - `POST /dev/v1/sessions/{ds}/cards/{node_id}/dumps` ([`capture_dump`], S2.11 slice 2, WP-D1-11):
//!   `{"installation_id": "in_…"}`, relayed under the same checks as the card reads to the card's `dev.dumps.capture`
//!   (a mutation, with a fresh operation key and an 8.5 s TTL); the card writes the core file and decides, and its
//!   refusal passes through with its code. The console stores no record of a capture; the card records it
//!   (`tel.capture.created`, J1) before it answers.
//! - `POST /dev/v1/sessions/{ds}/cards/{node_id}/profiles` ([`start_profile`], S2.11 slice 3):
//!   `{"installation_id": "in_…", "seconds": 1..=5, "hz": 1..=999}` (`hz` defaults to 99), relayed as a capture is to
//!   the card's `dev.profiles.start`; the card samples the provider process synchronously and records it
//!   (`tel.profile.created`, J1) before it answers. The profile is listed (`kind` `profile`) and fetched as a dump.
//! - `GET /dev/v1/sessions/{ds}/cards/{node_id}/dumps/{capture_id}/core?offset=<u64>&length=<1..=61440>`
//!   ([`fetch_dump`], S2.11 slice 2b): one chunk of a capture's core file, relayed under the same checks as the card
//!   reads to the card's `dev.dumps.fetch`; the chunk at offset 0 carries the core's SHA-256 from the card's
//!   `tel.capture.created` record. A read, not audited; the console stores none of it.
//! - `GET` and `PUT /dev/v1/sessions/{ds}/cards/{node_id}/test-clock` (SEAM-06 test-clock slice (c); [`card_read`],
//!   [`set_test_clock`]): the card's development test-clock script, read through `dev.test_clock.get` (none is the
//!   card's concealed 404) and set through `dev.test_clock.set` (a mutation with a fresh operation key) under the same
//!   checks as the card reads. The body is `{offset_ms, uncertainty_ms, steps: [{at_ms, jump_ms}]}`, the 64-bit members
//!   decimal strings; a body out of that form is `MGT_FIELD_INVALID` with nothing sent, and the card refuses a script
//!   out of bounds with the same code before its storage is asked. The console stores no record of a script.
//! - Epoch fencing ([`fence`], SEAM-23 §3.20.1): on every accepted HELLO, every `active` session pinning that card at
//!   another epoch, or whose card's HELLO is out of `Development`, becomes `invalidated`, with one
//!   `con.dev_session.invalidated` record each (action 24), in one durable batch before the console acts on that HELLO
//!   further. A lost channel alone invalidates nothing. No queued `dev.*` work or debug grant exists yet to discard.
//!
//! - `POST /dev/v1/sessions/{ds}/stop` ([`stop`], WP-D1-04 task 2): the creator ends the session and its open builds
//!   in one batch.
//! - `GET /dev/v1/sessions/{ds}/readiness` ([`readiness`], WP-D1-04 task 3): each session card's five PDE readiness
//!   states (core installed, card registered, development enabled, development channel authenticated, data stack
//!   ready) from the registry and the card's live HELLO.
//! - `POST /dev/v1/sessions/{ds}/reset` and `…/reseed` ([`reset_workspace`], WP-D1-04 task 5): the creator asks for
//!   a new disposable workspace; the session's workspace generation goes up by one and nothing else changes (pins,
//!   binding, floors, registry). For an active session it then sends `dev.workspace.reset|reseed` to each pinned
//!   card over its live channel; the card replaces the workspace and drops the session's armed faults, and its answer
//!   is stored as `applied`, `refused` or `unknown`. A created session's card, or one with no live channel, stays
//!   `pending`.
//! - Planned rows ([`planned`]; nv-stx3's rulings of 10 November 2026, INV-MGT-34, and (a) on #1798): every operation
//!   `schemas/openapi/nv-stx-dev.v1.openapi.json` marks with `x-nv-stx-stage` ([`planned_rows`] reads the list from
//!   the document; the `debug-sessions` family is retired, not planned) answers `ERR_FEATURE_PLANNED` (501
//!   `unsupported_feature`), after the router's session, action and owner checks: no session is the 401, a role
//!   without console.admin the 403, another creator's or an unknown session the concealed 404, and an unknown path
//!   stays the concealed 404.
//!
//! Only the `pdk` role serves `/dev/v1` (SEAM-23 role table; OD-CON-25 (a)); any other role answers the concealed
//! 404. Interim (PR body): no `If-Match` or `Idempotency-Key`;
//! expiry reads the system clock. Every session write is on the C1 chain in its own batch: the create
//! (`con.dev_session.created`, audit code 62), `start` and the fence, and stop, OS actions, builds, build cancels,
//! artifacts, bundles and core bootstraps (one `con.dev_session.operation` kind, audit codes 63-69; nv-stx3's ruling,
//! 9 November 2026), run submits and cancels (the same kind, audit codes 71 and 72; nv-stx3's ruling, 10 November
//! 2026), and workspace resets and reseeds (the same kind, audit codes 89 and 90, ops 10 and 11; 12 November 2026).

use std::num::{NonZeroU32, NonZeroU64};
use std::sync::{Arc, LazyLock};

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{ErrorCode, auz, con, err, mgt};
use nv_stx_mgmt_api::installation::secret_shaped;
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_types::id::{
    BucketId, CaptureId, DeploymentJobId, DevSessionId, IdEntropy, InstallationId, NamespaceId,
    NodeId,
};
use nv_stx_types::{ArtifactDigest, ArtifactKind, DomainError};
use serde::{Deserialize, Serialize};

use nv_stx_console_proto::envelope::{
    self as wire, DEV_BUNDLES_CAPTURE_OP, DEV_CAPABILITIES_GET_OP, DEV_DUMPS_CAPTURE_OP,
    DEV_DUMPS_FETCH_OP, DEV_DUMPS_LIST_OP, DEV_FAULTS_ARM_OP, DEV_FAULTS_DISARM_OP,
    DEV_PROCESSES_LIST_OP, DEV_PROFILES_START_OP, DEV_STATE_SNAPSHOT_OP, DEV_TEST_CLOCK_GET_OP,
    DEV_TEST_CLOCK_SET_OP, DEV_WORKSPACE_RESEED_OP, DEV_WORKSPACE_RESET_OP, DevCapabilities,
    DevDumpCapture, DevDumpCaptured, DevDumpChunk, DevDumpFetch, DevDumps, DevFaultArmed,
    DevFaultDisarm, DevFaultDisarmed, DevProcesses, DevProfileStart, DevProfileStarted,
    DevStateSnapshot, DevTestClock, DevTestClockStep, DevWorkspaceReset, DevWorkspaceResult,
    FaultDisarmState, MAX_DEV_DUMP_CHUNK,
};
use nv_stx_console_proto::hello::ModeCode;
use nv_stx_telemetry::audit::kinds::{
    CON_DEV_SESSION_CREATED, CON_DEV_SESSION_INVALIDATED, CON_DEV_SESSION_STARTED,
};
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_telemetry::audit::proto::{ConDevSessionCreated, ConDevSessionInvalidated};

use super::enroll::{Items, json, now_ms, parse, store_answer, valid_action};
use super::rollout::{code_name, hex};
use super::{Answer, Console, audit, entropy, jobs};
use crate::store::{
    BootstrapVerification, BuildProfile, BuildState, BundleState, CardWorkspace,
    CardWorkspaceOutcome, CoreBootstrap, DevArtifact, DevBuild, DevBundle, DevFault, DevRun,
    DevSession, DevSessionState, Enrollment, FaultAction, FaultCleanup, FaultLifetime,
    FaultProbability, FaultSelector, FaultState, FaultTarget, FaultTrigger, HeartbeatSource,
    OsAction, OsActionKind, ROLE_PDK, Rec, RunHeartbeat, RunOutcome, RunState, SshRecoveryScope,
    TxnError, WorkspaceReset, WorkspaceResetKind,
};

/// The session collection.
pub(crate) const DEV_SESSIONS_PATH: &str = "/dev/v1/sessions";
/// The action group a card's binding must delegate (SEAM-23 §3.20.1 "Session admission").
const DEV_GROUP: &str = "dev";
/// Cards per session.
const MAX_CARDS: usize = 16;
/// Permitted operations per session.
const MAX_OPERATIONS: usize = 64;
/// External test endpoints per session, and the length of one.
const MAX_ENDPOINTS: usize = 16;
const MAX_ENDPOINT_LEN: usize = 256;
/// Sessions that are not `stopped` or `invalidated`, per console.
const MAX_LIVE: usize = 64;
/// Sessions the store keeps (no compaction yet).
const MAX_RETAINED: usize = 4096;
/// The session lifetime: default 8 h, at most 24 h, at least 1 min.
const DEFAULT_TTL_S: u64 = 28_800;
const TTL_S: std::ops::RangeInclusive<u64> = 60..=86_400;
/// The OS-action collection under a session.
pub(crate) const OS_ACTIONS_SUFFIX: &str = "/os-actions";
/// The permitted-operation names of `D/builds` and `D/artifacts` (interim names, the SEAM-17 §3.18.5 family rows).
const OP_BUILDS: &str = "builds";
const OP_ARTIFACTS: &str = "artifacts";
const OP_BUNDLES: &str = "bundles";
const OP_CORE_BOOTSTRAPS: &str = "core_bootstraps";
const OP_RUNS: &str = "runs";
/// The permitted-operation name of `D/deployments` (S2.6; the SEAM-17 §3.18.5 family row).
const OP_DEPLOYMENTS: &str = "deployments";
/// Runs per session.
const MAX_RUNS: usize = 256;
/// A run's heartbeat timeout (WP-D1-09 task 8: M0's 15 s default) and run cap (D2: a 10-minute default), and the
/// bound both share (D2: no run over 30 minutes on fsp01), in seconds.
const DEFAULT_HEARTBEAT_TIMEOUT_S: u32 = 15;
const DEFAULT_RUN_CAP_S: u32 = 600;
const RUN_SECONDS: std::ops::RangeInclusive<u32> = 1..=1800;
/// A scenario path's length.
const MAX_SCENARIO_LEN: usize = 128;
/// Core bootstrap records per session, and trust anchors per record.
const MAX_CORE_BOOTSTRAPS: usize = 256;
const MAX_TRUST_ANCHORS: usize = 8;
/// Bundles per session.
const MAX_BUNDLES: usize = 64;
/// Artifacts per session.
const MAX_ARTIFACTS: usize = 256;
/// Builds per session.
const MAX_BUILDS: usize = 256;
/// OS actions per session.
const MAX_OS_ACTIONS: usize = 1024;
/// A unit name's length.
const MAX_UNIT_LEN: usize = 256;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    cards: Vec<String>,
    workspace: String,
    permitted_operations: Vec<String>,
    #[serde(default)]
    external_test_endpoints: Vec<String>,
    #[serde(default)]
    ttl_s: Option<u64>,
    #[serde(default)]
    ssh_recovery: Option<SshRecoveryRequest>,
}

/// The create's `ssh_recovery` (SEAM-17 §3.18.5; WP-D1-12 task 1). Only these members, so no key, password or token
/// can reach the store. `card` may be left out when the session pins exactly one card.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SshRecoveryRequest {
    #[serde(default)]
    card: Option<String>,
    host_key_sha256: String,
    account: String,
    actions: Vec<OsActionKind>,
}

impl SshRecoveryRequest {
    /// The stored scope for a session pinning `cards` (canonical `nd_…`), or `None` when the request is malformed: a
    /// card outside the session (or none named while the session has several), a fingerprint not in OpenSSH's SHA-256
    /// form, an account that is not a login name, or an action list that is empty or repeats an action.
    fn scope(self, cards: &[String]) -> Option<SshRecoveryScope> {
        let card = match self.card {
            Some(c) => NodeId::parse_text(&c).ok()?.to_text(),
            None if cards.len() == 1 => cards.first()?.clone(),
            None => return None,
        };
        let distinct = self
            .actions
            .iter()
            .enumerate()
            .all(|(i, a)| !self.actions.iter().take(i).any(|b| b == a));
        (cards.contains(&card)
            && valid_host_key_fingerprint(&self.host_key_sha256)
            && valid_account(&self.account)
            && !self.actions.is_empty()
            && distinct)
            .then_some(SshRecoveryScope {
                card,
                host_key_sha256: self.host_key_sha256,
                account: self.account,
                // filled from the card's registration inside the create transaction
                management_key_fingerprint: String::new(),
                actions: self.actions,
            })
    }
}

#[derive(Debug, Serialize)]
struct SshRecoveryView {
    card: String,
    host_key_sha256: String,
    account: String,
    /// The card's registered management-key fingerprint (`nvfp1:…`).
    management_key_fingerprint: String,
    actions: Vec<OsActionKind>,
}

#[derive(Debug, Serialize)]
struct SessionView {
    session_id: String,
    cards: Vec<String>,
    development_epochs: Vec<EpochPin>,
    workspace: String,
    /// 1, then one more per `D/reset` or `D/reseed`; a generation, so a decimal string (SEAM-17 §3.4).
    workspace_generation: String,
    /// The last `D/reset` or `D/reseed`, `null` before the first.
    workspace_reset: Option<WorkspaceResetView>,
    permitted_operations: Vec<String>,
    external_test_endpoints: Vec<String>,
    state: DevSessionState,
    created_at: Option<Rfc3339Millis>,
    expires_at: Option<Rfc3339Millis>,
    /// The SSH recovery scope, `null` when the session grants none.
    ssh_recovery: Option<SshRecoveryView>,
}

/// The last workspace replacement asked for, and each session card's answer to its `dev.workspace.reset|reseed`.
/// `card_state` sums them up: `refused` when any card refused, else `unknown` when any answer was lost, else `pending`
/// when any card has not answered, else `applied`.
#[derive(Debug, Serialize)]
struct WorkspaceResetView {
    kind: WorkspaceResetKind,
    requested_at: Option<Rfc3339Millis>,
    card_state: &'static str,
    cards: Vec<CardWorkspaceView>,
}

/// One session card's answer: `state` `applied`, `refused`, `unknown` or `pending`; the counts (decimal strings) only
/// when applied, `detail_code` only when refused.
#[derive(Debug, Serialize)]
struct CardWorkspaceView {
    node_id: String,
    state: &'static str,
    detail_code: Option<String>,
    faults_cleared: Option<String>,
    fixtures_reseeded: Option<String>,
}

fn workspace_view(x: &DevSession, r: &WorkspaceReset) -> WorkspaceResetView {
    let cards: Vec<CardWorkspaceView> = x
        .cards
        .iter()
        .map(|n| match r.cards.iter().find(|c| &c.node_id == n) {
            Some(c) => CardWorkspaceView {
                node_id: n.clone(),
                state: match c.outcome {
                    CardWorkspaceOutcome::Applied => "applied",
                    CardWorkspaceOutcome::Refused => "refused",
                    CardWorkspaceOutcome::Unknown => "unknown",
                },
                detail_code: c.detail_code.clone(),
                faults_cleared: c.faults_cleared.map(|v| v.to_string()),
                fixtures_reseeded: c.fixtures_reseeded.map(|v| v.to_string()),
            },
            None => CardWorkspaceView {
                node_id: n.clone(),
                state: CARD_STATE_PENDING,
                detail_code: None,
                faults_cleared: None,
                fixtures_reseeded: None,
            },
        })
        .collect();
    let any = |s: &str| cards.iter().any(|c| c.state == s);
    let card_state = ["refused", "unknown", CARD_STATE_PENDING]
        .into_iter()
        .find(|s| any(s))
        .unwrap_or("applied");
    WorkspaceResetView {
        kind: r.kind,
        requested_at: Rfc3339Millis::from_unix_millis(r.at_unix_ms),
        card_state,
        cards,
    }
}

/// One card's pinned epoch. `development_epoch` is a generation, so it travels as its canonical decimal string (SEAM-17
/// §3.4, nv-stx3's ruling of 10 November 2026), the form `nv_stx_mgmt_api::config::EpochText` renders; the stored
/// record keeps the number.
#[derive(Debug, Serialize)]
struct EpochPin {
    node_id: String,
    development_epoch: String,
}

fn view(x: &DevSession) -> SessionView {
    SessionView {
        session_id: x.id.clone(),
        cards: x.cards.clone(),
        development_epochs: x
            .development_epochs
            .iter()
            .map(|(n, e)| EpochPin {
                node_id: n.clone(),
                development_epoch: e.to_string(),
            })
            .collect(),
        workspace: x.workspace.clone(),
        workspace_generation: x.workspace_generation().to_string(),
        workspace_reset: x.workspace_reset.as_ref().map(|r| workspace_view(x, r)),
        permitted_operations: x.permitted_operations.clone(),
        external_test_endpoints: x.external_test_endpoints.clone(),
        state: x.state,
        created_at: Rfc3339Millis::from_unix_millis(x.created_unix_ms),
        expires_at: Rfc3339Millis::from_unix_millis(x.expires_unix_ms),
        ssh_recovery: x.ssh_recovery.as_ref().map(|r| SshRecoveryView {
            card: r.card.clone(),
            host_key_sha256: r.host_key_sha256.clone(),
            account: r.account.clone(),
            management_key_fingerprint: r.management_key_fingerprint.clone(),
            actions: r.actions.clone(),
        }),
    }
}

/// An endpoint: 1-256 bytes of printable ASCII without spaces.
fn valid_endpoint(e: &str) -> bool {
    (1..=MAX_ENDPOINT_LEN).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_graphic())
}

fn live(x: &DevSession, now: u64) -> bool {
    !matches!(
        x.state,
        DevSessionState::Stopped | DevSessionState::Invalidated
    ) && now < x.expires_unix_ms
}

/// Whether the session's `permitted_operations` lists `op`.
fn permits(x: &DevSession, op: &str) -> bool {
    x.permitted_operations.iter().any(|o| o == op)
}

/// The C1 `con.dev_session.operation` record (nv-stx3's ruling, 9 November 2026: one kind, one SEAM-17 audit code per
/// route) of a write `op` (`(audit code, operation code)`) in session `ds` by `who`, next in `e`'s chain: the record's
/// `seq` when it has one and the artifact digest (canonical text) it names, if any. A stored ID or digest that no longer
/// parses is an internal fault, and the caller writes nothing.
#[allow(clippy::too_many_arguments)]
fn op_record(
    e: &Enrollment,
    console: &Console,
    now: u64,
    who: audit::Who,
    ds: &str,
    op: (u32, u32),
    seq: Option<u32>,
    digest: Option<&str>,
) -> Result<Rec, ErrorCode> {
    let id = DevSessionId::parse_text(ds).map_err(|_| err::ERR_INTERNAL)?;
    let digest = digest
        .map(|d| d.parse::<ArtifactDigest>().map(|a| *a.as_bytes()))
        .transpose()
        .map_err(|_| err::ERR_INTERNAL)?;
    let (action, code) = op;
    audit::record(
        e,
        console.store.console_id_bytes(),
        now,
        &audit::dev_operation(who, *id.as_bytes(), action, code, seq, digest),
    )
}

/// The `con.dev_session.operation` routes: (SEAM-17 audit code, operation code).
const OP_STOP: (u32, u32) = (audit::ACTION_DEV_SESSIONS_STOP, 1);
const OP_OS_ACTION: (u32, u32) = (audit::ACTION_DEV_OS_ACTIONS_CREATE, 2);
const OP_BUILD: (u32, u32) = (audit::ACTION_DEV_BUILDS_CREATE, 3);
const OP_BUILD_CANCEL: (u32, u32) = (audit::ACTION_DEV_BUILDS_CANCEL, 4);
const OP_ARTIFACT: (u32, u32) = (audit::ACTION_DEV_ARTIFACTS_CREATE, 5);
const OP_BUNDLE: (u32, u32) = (audit::ACTION_DEV_BUNDLES_CREATE, 6);
/// The bundle's settle (S2.13): the same op 6, its own audit code.
const OP_BUNDLE_CAPTURE: (u32, u32) = (audit::ACTION_DEV_BUNDLES_CAPTURE, 6);
const OP_CORE_BOOTSTRAP: (u32, u32) = (audit::ACTION_DEV_CORE_BOOTSTRAPS_CREATE, 7);
const OP_RUN: (u32, u32) = (audit::ACTION_DEV_RUNS_CREATE, 8);
const OP_RUN_CANCEL: (u32, u32) = (audit::ACTION_DEV_RUNS_CANCEL, 9);
const OP_WORKSPACE_RESET: (u32, u32) = (audit::ACTION_DEV_SESSIONS_RESET, 10);
const OP_WORKSPACE_RESEED: (u32, u32) = (audit::ACTION_DEV_SESSIONS_RESEED, 11);

/// `/dev/v1` exists only on a `pdk` console.
fn pdk(console: &Console) -> bool {
    console.store.identity().role == ROLE_PDK
}

/// The `/dev/v1` schema document (SEAM-17 §3.18.5, §3.26). Its `x-nv-stx-stage` markers are the planned rows, so the
/// code's list and the document cannot drift (nv-stx3's ruling (a) on #1798, 10 November 2026).
const DEV_V1_DOC: &str = include_str!("../../../../schemas/openapi/nv-stx-dev.v1.openapi.json");

/// The planned `D/…` rows, read once from [`DEV_V1_DOC`].
static PLANNED: LazyLock<Vec<(String, String)>> = LazyLock::new(|| planned_rows(DEV_V1_DOC));

/// Every operation of `doc` that carries `x-nv-stx-stage` (planned, not served), as (METHOD, pattern) with each
/// `{name}` segment a `*` (one non-empty segment, [`super::actions::matches`]). An unreadable document lists none, so
/// each of its paths stays the unknown path's concealed 404 (the document is compiled in, and the console's tests read
/// the same file). The whole `debug-sessions` family is retired (q78; nv-stx3's ruling with docs PR #1637) and is not
/// in the document, so its paths are unknown, never planned.
pub(crate) fn planned_rows(doc: &str) -> Vec<(String, String)> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(doc) else {
        return Vec::new();
    };
    let Some(paths) = v.get("paths").and_then(serde_json::Value::as_object) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (path, item) in paths {
        let Some(item) = item.as_object() else {
            continue;
        };
        for (method, op) in item {
            if method != "parameters" && op.get("x-nv-stx-stage").is_some() {
                let pattern = path
                    .split('/')
                    .map(|s| if s.starts_with('{') { "*" } else { s })
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((method.to_ascii_uppercase(), pattern));
            }
        }
    }
    out
}

/// Whether `method` `target` is a planned row ([`PLANNED`]). The router answers one `ERR_FEATURE_PLANNED` (INV-MGT-34:
/// a planned feature is `unsupported_feature`, never a concealed 404 or a silent no-op), only after the session (401),
/// the action gate (403: a planned row has no gate row, so it needs console.admin) and the session's owner check (the
/// concealed 404) have passed, so a caller without them never learns the planned surface exists.
pub(crate) fn planned(method: &str, target: &str) -> bool {
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    PLANNED
        .iter()
        .any(|(m, p)| m == method && super::actions::matches(p, path))
}

/// `POST /dev/v1/sessions`.
pub(crate) async fn create(
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let malformed = || Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    let Some(req) = parse::<CreateRequest>(body) else {
        return malformed();
    };
    let ttl_s = req.ttl_s.unwrap_or(DEFAULT_TTL_S);
    let mut cards = Vec::with_capacity(req.cards.len());
    for c in &req.cards {
        let Ok(n) = NodeId::parse_text(c) else {
            return malformed();
        };
        cards.push(n.to_text());
    }
    let mut unique = cards.clone();
    unique.sort_unstable();
    unique.dedup();
    if cards.is_empty()
        || cards.len() > MAX_CARDS
        || unique.len() != cards.len()
        || !valid_action(&req.workspace)
        || req.permitted_operations.is_empty()
        || req.permitted_operations.len() > MAX_OPERATIONS
        || !req.permitted_operations.iter().all(|o| valid_action(o))
        || req.external_test_endpoints.len() > MAX_ENDPOINTS
        || !req
            .external_test_endpoints
            .iter()
            .all(|e| valid_endpoint(e))
        || !TTL_S.contains(&ttl_s)
    {
        return malformed();
    }
    let ssh_recovery = match req.ssh_recovery.map(|r| r.scope(&cards)) {
        None => None,
        Some(Some(s)) => Some(s),
        Some(None) => return malformed(),
    };
    let Ok(ds) = DevSessionId::generate(&mut entropy()) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let now = now_ms();
    let Some(expires) = ttl_s.checked_mul(1000).and_then(|t| now.checked_add(t)) else {
        return malformed();
    };
    let rec = DevSession {
        id: ds.to_text(),
        cards,
        development_epochs: Vec::new(),
        workspace: req.workspace,
        permitted_operations: req.permitted_operations,
        external_test_endpoints: req.external_test_endpoints,
        state: DevSessionState::Created,
        created_by: session.principal_id.to_text(),
        created_unix_ms: now,
        expires_unix_ms: expires,
        workspace_reset: None,
        ssh_recovery,
    };
    let who = audit::admin(session);
    let c = Arc::clone(console);
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            // session admission (the SEAM-23 §3.20.1 row): registered to this console, `dev` delegated
            for n in &rec.cards {
                let Some(d) = e.device(n) else {
                    return Err(err::ERR_CONCEALED_NOT_FOUND);
                };
                if !d.delegates(DEV_GROUP) {
                    return Err(con::CON_ACTION_NOT_DELEGATED);
                }
            }
            if e.sessions.len() >= MAX_RETAINED
                || e.sessions.iter().filter(|x| live(x, now)).count() >= MAX_LIVE
            {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            // the scope pins the card's registered management key, read here under the same lock as the admission
            let mut rec = rec;
            if let Some(s) = rec.ssh_recovery.as_mut() {
                s.management_key_fingerprint = e
                    .device(&s.card)
                    .map(|d| d.fingerprint.clone())
                    .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
            }
            let answer = view(&rec);
            // con.dev_session.created (audit code 62): the session and its pinned cards, in the session's order
            let mut node_ids = Vec::with_capacity(rec.cards.len() * 16);
            for n in &rec.cards {
                let n = NodeId::parse_text(n).map_err(|_| err::ERR_INTERNAL)?;
                node_ids.extend_from_slice(n.as_bytes());
            }
            let record = audit::record(
                e,
                c.store.console_id_bytes(),
                now,
                &audit::Draft {
                    kind: CON_DEV_SESSION_CREATED,
                    action: audit::ACTION_DEV_SESSIONS_CREATE,
                    who,
                    what: audit::What::DevSession(*ds.as_bytes()),
                    refused: None,
                    details: Some(Details::ConDevSessionCreated(ConDevSessionCreated {
                        session_id: ds.as_bytes().to_vec(),
                        node_ids,
                    })),
                },
            )?;
            Ok((vec![Rec::Session(rec), record], answer))
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.cards = v.cards.len(),
                f.principal_id = %session.principal_id.to_text(),
                "console: development session created"
            );
            json(201, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// The session a `/dev/v1/sessions/{ds}…` target names (the segment after the collection, up to the next `/` or
/// `?`), or `None` for the collection itself and anything else.
pub(crate) fn session_of(target: &str) -> Option<&str> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    rest.get(..rest.find(['/', '?']).unwrap_or(rest.len()))
}

/// The owner rule of every `D/…` route (WP-D1-04; XO, 8 November 2026; nv-stx3's T6b ruling for `D/start`): whether
/// the session `ds` exists and `caller` created it. The router answers anything else with the concealed 404 before
/// any handler runs, so another principal's session is indistinguishable from none and nothing is written.
///
/// # Errors
/// The store's lock is poisoned.
pub(crate) fn owned_by(
    console: &Console,
    ds: &str,
    caller: &VerifiedSession,
) -> Result<bool, nv_stx_auth::local::StoreError> {
    let caller = caller.principal_id.to_text();
    console
        .store
        .read(|e| e.session(ds).is_some_and(|x| x.created_by == caller))
}

/// `GET /dev/v1/sessions`: the caller's own sessions only.
pub(crate) fn list(session: &VerifiedSession, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let caller = session.principal_id.to_text();
    match console.store.read(|e| {
        e.sessions
            .iter()
            .filter(|x| x.created_by == caller)
            .map(view)
            .collect::<Vec<_>>()
    }) {
        Ok(items) => json(200, &Items { items }),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}`.
pub(crate) fn get(ds: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| e.session(ds).map(view)) {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// The `D/stop` suffix.
pub(crate) const STOP_SUFFIX: &str = "/stop";

/// `POST /dev/v1/sessions/{ds}/stop` (WP-D1-04 task 2; SEAM-17 §3.18.5 session lifecycle): the session's creator ends
/// it. `created`, `active` or `stopping` becomes `stopped`, and the session's `requested` or `running` builds and runs
/// are cancelled in the same store batch; a stopped or invalidated session is answered unchanged with nothing written.
/// The session's faults the card may still hold are disarmed after that batch, each with its remove's audit record in
/// it ([`disarm_at_stop`]); a card that does not disarm one leaves its record `unknown`, and the stop still completes.
/// Another principal's session, or none, is the concealed 404 (the owner rule of `D/start`, nv-stx3's T6b ruling). A
/// stopped session takes no new work: every `D/…` write already requires a live session.
pub(crate) async fn stop(ds: &str, session: &VerifiedSession, console: &Arc<Console>) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let (c, ds, now) = (Arc::clone(console), ds.to_owned(), now_ms());
    let caller = session.principal_id.to_text();
    let who = audit::admin(session);
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| x.created_by == caller) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            match x.state {
                DevSessionState::Stopped | DevSessionState::Invalidated => {
                    Ok((Vec::new(), (view(x), 0, 0, Vec::new())))
                }
                DevSessionState::Created | DevSessionState::Active | DevSessionState::Stopping => {
                    let stopped = DevSession {
                        state: DevSessionState::Stopped,
                        ..x.clone()
                    };
                    let mut recs: Vec<Rec> = e
                        .builds
                        .iter()
                        .filter(|b| {
                            b.session == ds
                                && matches!(b.state, BuildState::Requested | BuildState::Running)
                        })
                        .map(|b| {
                            Rec::Build(DevBuild {
                                state: BuildState::Cancelled,
                                finished_unix_ms: Some(now),
                                ..b.clone()
                            })
                        })
                        .collect();
                    let cancelled = recs.len();
                    // WP-D1-09: its pending runs end with it, in the same batch
                    recs.extend(
                        e.runs
                            .iter()
                            .filter(|r| {
                                r.session == ds
                                    && matches!(r.state, RunState::Requested | RunState::Running)
                            })
                            .map(|r| {
                                Rec::Run(DevRun {
                                    state: RunState::Cancelled,
                                    finished_unix_ms: Some(now),
                                    ..r.clone()
                                })
                            }),
                    );
                    let run_seqs: Vec<u32> = recs[cancelled..]
                        .iter()
                        .filter_map(|r| match r {
                            Rec::Run(r) => Some(r.seq),
                            _ => None,
                        })
                        .collect();
                    let cancelled_runs = run_seqs.len();
                    // WP-D1-13 task 3: every fault the card may still hold (armed, its arm in flight, or an arm whose
                    // answer was lost) is disarmed after this batch, each with its remove's audit record in it
                    let live_faults: Vec<(DevFault, Option<NonZeroU64>)> = e
                        .faults
                        .iter()
                        .filter(|f| f.session == ds && !f.state.is_terminal())
                        .map(|f| (f.clone(), pinned_epoch(x, &f.target.node_id)))
                        .collect();
                    let answer = (
                        view(&stopped),
                        cancelled,
                        cancelled_runs,
                        live_faults.clone(),
                    );
                    recs.insert(0, Rec::Session(stopped));
                    // SEAM-18 INV-TEL-43: each run the stop cancels gets its own run_cancel record (op 9) after the
                    // stop's, in this batch, so an audit search by run finds the cancellation (owner ruling, 10 Nov 2026)
                    let id = DevSessionId::parse_text(&ds).map_err(|_| err::ERR_INTERNAL)?;
                    let mut drafts = vec![audit::dev_operation(
                        who,
                        *id.as_bytes(),
                        OP_STOP.0,
                        OP_STOP.1,
                        None,
                        None,
                    )];
                    drafts.extend(run_seqs.iter().map(|&seq| {
                        audit::dev_operation(
                            who,
                            *id.as_bytes(),
                            OP_RUN_CANCEL.0,
                            OP_RUN_CANCEL.1,
                            Some(seq),
                            None,
                        )
                    }));
                    for (f, _) in &live_faults {
                        let node =
                            NodeId::parse_text(&f.target.node_id).map_err(|_| err::ERR_INTERNAL)?;
                        drafts.push(audit::dev_fault(
                            who,
                            *id.as_bytes(),
                            2,
                            f.seq,
                            &f.failpoint,
                            *node.as_bytes(),
                        ));
                    }
                    recs.extend(audit::records(e, c.store.console_id_bytes(), now, &drafts)?);
                    Ok((recs, answer))
                }
            }
        })
    })
    .await;
    match done {
        Ok(Ok((v, cancelled, cancelled_runs, live_faults))) => {
            let (disarmed_faults, unsettled_faults) =
                disarm_at_stop(console, session, &v.session_id, live_faults).await;
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.cancelled_builds = cancelled,
                f.cancelled_runs = cancelled_runs,
                f.disarmed_faults = disarmed_faults,
                f.unsettled_faults = unsettled_faults,
                f.principal_id = %session.principal_id.to_text(),
                "console: development session stopped"
            );
            json(200, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// WP-D1-13 task 3 (SEAM-17 §3.18.6 `cleanup`: disarmed on session stop): after the stop's batch, the card's
/// `dev.faults.disarm` for each of session `ds`'s `faults` the card may still hold, one at a time (the card's channel
/// takes one command at a time), through [`disarm_on_card`] as `remove` relays it. Then one batch settles them: a
/// disarmed fault is `removed` as `remove` leaves it; one the card did not disarm (no live channel, a lost answer, a
/// refusal, no pinned epoch) is `unknown` with that code in `detail_code`, never left reading `armed` (the card's own
/// expiry, at most an hour, ends it). Once a card is unreachable (`CON_CHANNEL_DISCONNECTED`, `CON_REQUEST_EXPIRED`)
/// its remaining faults are settled with the same code without another wait. A record already terminal by then
/// (settled by its own create or remove meanwhile) is left as it is. A failure to store the outcomes is logged and the
/// stop still answers. Returns (disarmed, unsettled).
async fn disarm_at_stop(
    console: &Arc<Console>,
    session: &VerifiedSession,
    ds: &str,
    live_faults: Vec<(DevFault, Option<NonZeroU64>)>,
) -> (usize, usize) {
    if live_faults.is_empty() {
        return (0, 0);
    }
    let Ok(id) = DevSessionId::parse_text(ds) else {
        return (0, live_faults.len());
    };
    let mut unreachable: Vec<(String, ErrorCode)> = Vec::new();
    let mut outcomes: Vec<(DevFault, Result<DevFaultDisarmed, ErrorCode>)> = Vec::new();
    for (f, epoch) in live_faults {
        let node = f.target.node_id.clone();
        let outcome = if let Some(&(_, code)) = unreachable.iter().find(|(n, _)| *n == node) {
            Err(code)
        } else {
            match (NonZeroU32::new(f.seq), epoch) {
                (Some(seq), Some(epoch)) => {
                    disarm_on_card(console, session.principal_id, id, seq, &node, epoch).await
                }
                _ => Err(con::CON_TARGET_MISMATCH),
            }
        };
        if let Err(code) = outcome {
            tracing::warn!(
                f.dev_session_id = %ds,
                f.seq = f.seq,
                f.node_id = %node,
                f.code = code.get(),
                "console: session stop did not disarm a development fault; its record reads unknown"
            );
            if code == con::CON_CHANNEL_DISCONNECTED || code == con::CON_REQUEST_EXPIRED {
                unreachable.push((node, code));
            }
        }
        outcomes.push((f, outcome));
    }
    let disarmed_n = outcomes.iter().filter(|(_, o)| o.is_ok()).count();
    let unsettled = outcomes.len() - disarmed_n;
    let (c, at) = (Arc::clone(console), now_ms());
    let stored = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let recs = outcomes
                .iter()
                .filter_map(|(f, o)| {
                    let cur = e
                        .faults
                        .iter()
                        .find(|x| x.session == f.session && x.seq == f.seq)?;
                    if cur.state.is_terminal() {
                        return None;
                    }
                    Some(Rec::Fault(match o {
                        // the arm was still in flight at the stop and the card answers absent: the disarm may have
                        // overtaken it, so the card may arm it after this; never claim removed (it ends at expiry)
                        Ok(answer)
                            if f.state == FaultState::Requested
                                && answer.state == FaultDisarmState::Absent =>
                        {
                            tracing::warn!(
                                f.dev_session_id = %f.session,
                                f.seq = f.seq,
                                "console: session stop's disarm may have overtaken the fault's arm; its record reads unknown"
                            );
                            DevFault {
                                state: FaultState::Unknown,
                                detail_code: err::ERR_OUTCOME_UNKNOWN.name().map(str::to_owned),
                                ..cur.clone()
                            }
                        }
                        Ok(answer) => disarmed(cur, answer, at),
                        Err(code) => DevFault {
                            state: FaultState::Unknown,
                            detail_code: code.name().map(str::to_owned),
                            ..cur.clone()
                        },
                    }))
                })
                .collect::<Vec<_>>();
            Ok::<_, ErrorCode>((recs, ()))
        })
    })
    .await;
    if !matches!(stored, Ok(Ok(()))) {
        tracing::error!(
            f.dev_session_id = %ds,
            "console: session stop could not store its faults' disarm outcomes"
        );
    }
    (disarmed_n, unsettled)
}

/// The `D/reset` and `D/reseed` suffixes.
pub(crate) const RESET_SUFFIX: &str = "/reset";
pub(crate) const RESEED_SUFFIX: &str = "/reseed";
/// A card that has not answered a workspace replacement yet.
const CARD_STATE_PENDING: &str = "pending";
/// The TTL of a `dev.workspace.*` call, both keys (the card refuses it once passed).
const DEV_WORKSPACE_TTL_MS: u64 = 10_000;

/// The request of `D/reset` and `D/reseed`: no body, or an object with no members.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NoFields {}

/// `POST /dev/v1/sessions/{ds}/reset` and `…/reseed` (WP-D1-04 task 5; PDE §2 L37): the session's creator asks for a
/// new disposable workspace (`reseed` also reseeds its synthetic fixtures).
///
/// 1. A `created` or `active` session gets the next workspace generation and the request's kind, with its
///    `con.dev_session.operation` record (audit code 89 or 90, op 10 or 11), in one batch. Another principal's
///    session, an unknown, expired, stopping, stopped or invalidated one is the concealed 404 with nothing written.
/// 2. Each card the session pinned (an `active` session's) is sent `dev.workspace.reset|reseed` over its live
///    `nvcc/1` session, with the generation, the pinned epoch and an operation key per (session, generation). The card
///    runs its §3.12 checks (its own binding, delegation and mode decide) and replaces the session's disposable
///    workspace there.
/// 3. The answers are stored with the generation, unless a later request replaced it: `applied` with what the card
///    replaced, `refused` with the card's code, `unknown` when the request went out and no answer came back. A card
///    with no live channel (or a `created` session's, which has no pins) has no entry: still `pending`.
///
/// Nothing else changes on either side: the epoch pins, the cards, the card's binding and its credential and
/// revocation floors and the registry record are untouched (SEAM-23 §3.20.1 "Workspace reset"). Each request is a new
/// generation (no `Idempotency-Key` yet, as for every `D/…` write).
pub(crate) async fn reset_workspace(
    ds: &str,
    kind: WorkspaceResetKind,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    if !body.is_empty() && parse::<NoFields>(body).is_none() {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let Ok(id) = DevSessionId::parse_text(ds) else {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    };
    let (op, card_op) = match kind {
        WorkspaceResetKind::Reset => (OP_WORKSPACE_RESET, DEV_WORKSPACE_RESET_OP),
        WorkspaceResetKind::Reseed => (OP_WORKSPACE_RESEED, DEV_WORKSPACE_RESEED_OP),
    };
    let (c, ds, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let who = audit::admin(session);
    let ds1 = ds.clone();
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e
                .session(&ds1)
                .filter(|x| live(x, now) && x.created_by == by)
                .filter(|x| matches!(x.state, DevSessionState::Created | DevSessionState::Active))
            else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            let generation = x
                .workspace_generation()
                .checked_add(1)
                .ok_or(err::ERR_LIMIT_EXCEEDED)?;
            let next = DevSession {
                workspace_reset: Some(WorkspaceReset {
                    generation,
                    kind,
                    at_unix_ms: now,
                    cards: Vec::new(),
                }),
                ..x.clone()
            };
            let record = op_record(e, &c, now, who, &ds1, op, None, None)?;
            Ok((vec![Rec::Session(next.clone()), record], next))
        })
    })
    .await;
    let x = match done {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => return store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    };
    let generation = x.workspace_generation();
    let Some(g) = std::num::NonZeroU64::new(generation) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let Ok(body) = (DevWorkspaceReset {
        generation: g,
        critical_keys: Vec::new(),
    })
    .encode() else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    // 2. every pinned card at once (each over its own session), then each answer
    let mut sent = Vec::new();
    for (node, epoch) in &x.development_epochs {
        let Some(epoch) = std::num::NonZeroU64::new(*epoch) else {
            continue;
        };
        let call = super::channel::DevCall {
            op: card_op,
            principal: session.principal_id,
            dev_session_id: id,
            development_epoch: epoch,
            ttl_ms: DEV_WORKSPACE_TTL_MS,
            body: Some(body.clone()),
            operation_key: Some(format!("con-dev-workspace-{ds}-g{generation}")),
        };
        match console.channels.send_dev(node, call) {
            Ok(rx) => sent.push((node.clone(), rx)),
            Err(code) => tracing::info!(
                f.node_id = %node,
                f.code = code.get(),
                "console: workspace replacement not sent, the card's stays pending"
            ),
        }
    }
    let wait = std::time::Duration::from_millis(DEV_WORKSPACE_TTL_MS + 1_000);
    let mut cards = Vec::with_capacity(sent.len());
    for (node, rx) in sent {
        let answer = match tokio::time::timeout(wait, rx).await {
            Ok(Ok(a)) => Some(a),
            Ok(Err(_)) | Err(_) => None,
        };
        cards.push(card_outcome(node, g, answer));
    }
    if cards.is_empty() {
        return json(200, &view(&x));
    }
    // 3. the answers, kept only while this request's generation is the session's
    let (c, ds2) = (Arc::clone(console), ds.clone());
    let stored = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(cur) = e.session(&ds2) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            match &cur.workspace_reset {
                Some(r) if r.generation == generation => {
                    let next = DevSession {
                        workspace_reset: Some(WorkspaceReset { cards, ..r.clone() }),
                        ..cur.clone()
                    };
                    Ok((vec![Rec::Session(next.clone())], next))
                }
                _ => Ok((Vec::new(), cur.clone())),
            }
        })
    })
    .await;
    match stored {
        Ok(Ok(x)) => {
            tracing::info!(
                f.dev_session_id = %x.id,
                f.workspace_generation = generation,
                f.kind = ?kind,
                f.principal_id = %session.principal_id.to_text(),
                "console: development session workspace replacement recorded with the cards' answers"
            );
            json(200, &view(&x))
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// A card's answer to `dev.workspace.*` at generation `g`: the card's 200 body (it must name `g`), its refusal, or
/// `None` when the answer was lost (the session ended or the wait passed). The session's own TTL expiry is lost too:
/// the request went out, so the card may have applied it.
fn card_outcome(
    node: String,
    g: std::num::NonZeroU64,
    answer: Option<super::channel::DevAnswer>,
) -> CardWorkspace {
    let unknown = |node: String| CardWorkspace {
        node_id: node,
        outcome: CardWorkspaceOutcome::Unknown,
        detail_code: None,
        faults_cleared: None,
        fixtures_reseeded: None,
    };
    match answer {
        Some(Ok(b)) => match DevWorkspaceResult::decode(&b) {
            Ok(r) if r.generation == g => CardWorkspace {
                node_id: node,
                outcome: CardWorkspaceOutcome::Applied,
                detail_code: None,
                faults_cleared: Some(r.faults_cleared),
                fixtures_reseeded: Some(r.fixtures_reseeded),
            },
            _ => {
                tracing::warn!(f.node_id = %node, "console: the card's workspace answer does not decode or names another generation");
                unknown(node)
            }
        },
        Some(Err(code)) if code != con::CON_REQUEST_EXPIRED => CardWorkspace {
            detail_code: code.name().map(str::to_owned),
            node_id: node,
            outcome: CardWorkspaceOutcome::Refused,
            faults_cleared: None,
            fixtures_reseeded: None,
        },
        _ => unknown(node),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OsActionRequest {
    card: String,
    action: OsActionKind,
    unit: String,
}

#[derive(Debug, Serialize)]
struct OsActionView {
    session_id: String,
    seq: u32,
    card: String,
    action: OsActionKind,
    unit: String,
    at: Option<Rfc3339Millis>,
    reconciled: bool,
}

fn os_action_view(x: &OsAction) -> OsActionView {
    OsActionView {
        session_id: x.session.clone(),
        seq: x.seq,
        card: x.card.clone(),
        action: x.action,
        unit: x.unit.clone(),
        at: Rfc3339Millis::from_unix_millis(x.at_unix_ms),
        reconciled: x.reconciled,
    }
}

/// A systemd unit name: 1-256 bytes of `[A-Za-z0-9:_.@\\-]`.
fn valid_unit(u: &str) -> bool {
    (1..=MAX_UNIT_LEN).contains(&u.len())
        && u.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'\\' | b'-')
        })
}

/// `POST /dev/v1/sessions/{ds}/os-actions`.
pub(crate) async fn report_os_action(
    ds: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Some(req) = parse::<OsActionRequest>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let Ok(card) = NodeId::parse_text(&req.card) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    if !valid_unit(&req.unit) {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let (c, ds, card, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        card.to_text(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let who = audit::admin(session);
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| live(x, now)) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            // target confinement: only a card the session pinned
            if !x.cards.contains(&card) {
                return Err(con::CON_TARGET_MISMATCH);
            }
            let n = e.os_actions.iter().filter(|a| a.session == ds).count();
            if n >= MAX_OS_ACTIONS {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let rec = OsAction {
                session: ds.clone(),
                seq: u32::try_from(n + 1).map_err(|_| err::ERR_LIMIT_EXCEEDED)?,
                card,
                action: req.action,
                unit: req.unit,
                reported_by: by,
                at_unix_ms: now,
                reconciled: false,
            };
            let answer = os_action_view(&rec);
            let record = op_record(e, &c, now, who, &ds, OP_OS_ACTION, Some(rec.seq), None)?;
            Ok((vec![Rec::OsAction(rec), record], answer))
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.node_id = %v.card,
                f.principal_id = %session.principal_id.to_text(),
                "console: development session OS action recorded"
            );
            json(201, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// The suffix of `POST /dev/v1/sessions/{ds}/start`.
pub(crate) const START_SUFFIX: &str = "/start";

/// `POST /dev/v1/sessions/{ds}/start` (see the module documentation).
pub(crate) async fn start(ds: &str, session: &VerifiedSession, console: &Arc<Console>) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Ok(id) = DevSessionId::parse_text(ds) else {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    };
    let (c, ds, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let who = audit::Who::Admin {
        principal: *session.principal_id.as_bytes(),
        session: Some(*session.session_id.as_bytes()),
    };
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            // the owner check first: another administrator's session is as unknown as a dead one
            let Some(x) = e
                .session(&ds)
                .filter(|x| live(x, now) && x.created_by == by)
            else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            match x.state {
                DevSessionState::Active => return Ok((Vec::new(), x.clone())),
                DevSessionState::Created => {}
                _ => return Err(err::ERR_CONCEALED_NOT_FOUND),
            }
            // each card's CURRENT live session's HELLO, in the session's card order; the first failure refuses all.
            // T6c (the XO's T6b MED): the registry must still delegate `dev`, as at create
            let mut pins = Vec::with_capacity(x.cards.len());
            for card in &x.cards {
                if !e.device(card).is_some_and(|d| d.delegates(DEV_GROUP)) {
                    return Err(con::CON_ACTION_NOT_DELEGATED);
                }
                let o = c
                    .channels
                    .observed(card)
                    .ok_or(con::CON_CHANNEL_DISCONNECTED)?;
                if !o.dev {
                    return Err(con::CON_ACTION_NOT_DELEGATED);
                }
                if o.mode != ModeCode::Development {
                    return Err(con::CON_MODE_EPOCH_STALE);
                }
                pins.push((card.clone(), o.epoch));
            }
            let next = DevSession {
                development_epochs: pins,
                state: DevSessionState::Active,
                ..x.clone()
            };
            let record = audit::record(
                e,
                c.store.console_id_bytes(),
                now,
                &audit::Draft {
                    kind: CON_DEV_SESSION_STARTED,
                    action: audit::ACTION_DEV_SESSIONS_START,
                    who,
                    what: audit::What::DevSession(*id.as_bytes()),
                    refused: None,
                    details: None,
                },
            )?;
            Ok((vec![Rec::Session(next.clone()), record], next))
        })
    })
    .await;
    match done {
        Ok(Ok(x)) => {
            tracing::info!(
                f.dev_session_id = %x.id,
                f.principal_id = %session.principal_id.to_text(),
                f.state = ?x.state,
                "console: development session started"
            );
            json(200, &view(&x))
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// The `D/readiness` suffix.
pub(crate) const READINESS_SUFFIX: &str = "/readiness";
const READY: &str = "ready";
const NOT_READY: &str = "not_ready";
const UNKNOWN: &str = "unknown";

/// `GET /dev/v1/sessions/{ds}/readiness`.
#[derive(Debug, Serialize)]
struct ReadinessView {
    session_id: String,
    cards: Vec<CardReadinessView>,
}

/// One session card's five PDE §2 L31 states, each `ready`, `not_ready` or `unknown`, and the running core's digest
/// when the card reports one.
#[derive(Debug, Serialize)]
struct CardReadinessView {
    node_id: String,
    core_installed: &'static str,
    card_registered: &'static str,
    development_enabled: &'static str,
    development_channel_authenticated: &'static str,
    data_stack_ready: &'static str,
    loaded_core: Option<String>,
}

/// `GET /dev/v1/sessions/{ds}/readiness` (WP-D1-04 task 3; PDE §2 L31 and §4 L82): the readiness projection of each
/// card of the caller's session, from what the console holds now, never a call to the card:
/// - `card_registered`: the card's registry record on this console (`ready`), or none (`not_ready`);
/// - `development_channel_authenticated`: a live `nvcc/1` session from the card with `channel.dev` negotiated
///   (`ready`), a live one without it or none at all (`not_ready`);
/// - from that live session's HELLO only (`unknown` without one): `core_installed` (a HELLO comes from a running core:
///   `ready`, with `loaded_core` when key 15 names it), `development_enabled` (mode `Development`, else `not_ready`)
///   and `data_stack_ready` (key 20.2).
///
/// Another principal's session or none is the concealed 404 (the router's owner rule; checked here too). A read: not
/// audited, nothing written.
pub(crate) fn readiness(ds: &str, session: &VerifiedSession, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let by = session.principal_id.to_text();
    let read = console.store.read(|e| {
        e.session(ds).filter(|x| x.created_by == by).map(|x| {
            x.cards
                .iter()
                // a removed or revoked record stays in the registry but is not a registered card (no channel, no
                // renewal: channel::not_revoked)
                .map(|n| {
                    let registered = e.device(n).is_some_and(|d| {
                        d.state != super::channel::REMOVED && d.state != super::channel::REVOKED
                    });
                    (n.clone(), registered)
                })
                .collect::<Vec<_>>()
        })
    });
    let cards = match read {
        Ok(Some(c)) => c,
        Ok(None) => return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    };
    let state = |b: bool| if b { READY } else { NOT_READY };
    let cards = cards
        .into_iter()
        .map(|(node_id, registered)| {
            let o = console.channels.observed(&node_id);
            let core = o.as_ref().map(|o| o.loaded_core).filter(|d| d.0 != [0; 32]);
            CardReadinessView {
                core_installed: if o.is_some() { READY } else { UNKNOWN },
                card_registered: state(registered),
                development_enabled: o
                    .as_ref()
                    .map_or(UNKNOWN, |o| state(o.mode == ModeCode::Development)),
                development_channel_authenticated: state(o.as_ref().is_some_and(|o| o.dev)),
                data_stack_ready: o.as_ref().map_or(UNKNOWN, |o| state(o.data_ready)),
                loaded_core: core.map(|d| d.to_string()),
                node_id,
            }
        })
        .collect();
    json(
        200,
        &ReadinessView {
            session_id: ds.to_owned(),
            cards,
        },
    )
}

/// A card read of a development session (WP-D1-01 T6c, T6d; S2.11 WP-D1-11 and slice 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CardRead {
    /// `D/cards/{node_id}/capabilities`: `dev.capabilities.get`.
    Capabilities,
    /// `D/cards/{node_id}/state`: `dev.state.snapshot`.
    State,
    /// `D/cards/{node_id}/processes`: `dev.processes.list` (providers only in this build).
    Processes,
    /// `GET D/cards/{node_id}/dumps`: `dev.dumps.list` (the same path's `POST` is [`capture_dump`]).
    Dumps,
    /// `GET D/cards/{node_id}/test-clock`: `dev.test_clock.get` (SEAM-06 test-clock slice (c); the same path's `PUT` is
    /// [`set_test_clock`]).
    TestClock,
}

impl CardRead {
    fn op(self) -> &'static str {
        match self {
            CardRead::Capabilities => DEV_CAPABILITIES_GET_OP,
            CardRead::State => DEV_STATE_SNAPSHOT_OP,
            CardRead::Processes => DEV_PROCESSES_LIST_OP,
            CardRead::Dumps => DEV_DUMPS_LIST_OP,
            CardRead::TestClock => DEV_TEST_CLOCK_GET_OP,
        }
    }
}

/// `…/{ds}/cards/{node_id}/capabilities`, `…/state`, `…/processes`, `…/dumps` or `…/test-clock`: `(ds, node_id,
/// read)`.
pub(crate) fn card_read_path(target: &str) -> Option<(&str, &str, CardRead)> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (rest, what) = if let Some(r) = rest.strip_suffix(CAPABILITIES_SUFFIX) {
        (r, CardRead::Capabilities)
    } else if let Some(r) = rest.strip_suffix(PROCESSES_SUFFIX) {
        (r, CardRead::Processes)
    } else if let Some(r) = rest.strip_suffix(DUMPS_SUFFIX) {
        (r, CardRead::Dumps)
    } else if let Some(r) = rest.strip_suffix(TEST_CLOCK_SUFFIX) {
        (r, CardRead::TestClock)
    } else {
        (rest.strip_suffix(STATE_SUFFIX)?, CardRead::State)
    };
    let (ds, node) = rest.split_once(CARDS_SEGMENT)?;
    (!ds.is_empty() && !ds.contains('/') && !node.is_empty() && !node.contains('/'))
        .then_some((ds, node, what))
}

/// A parsed [`dump_fetch_path`]: `(ds, node_id, capture_id, Some((offset, length)))`.
pub(crate) type DumpFetchPath<'a> = (&'a str, &'a str, &'a str, Option<(u64, u64)>);

/// `…/{ds}/cards/{node_id}/dumps/{capture_id}/core?offset=<u64>&length=<u64>`: `(ds, node_id, capture_id, query)`,
/// the query `Some((offset, length))` only when it is exactly those two decimal parameters, in that order.
pub(crate) fn dump_fetch_path(target: &str) -> Option<DumpFetchPath<'_>> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let rest = path
        .strip_prefix(DEV_SESSIONS_PATH)?
        .strip_prefix('/')?
        .strip_suffix(CORE_SUFFIX)?;
    let (rest, capture) = rest.rsplit_once(DUMPS_SEGMENT)?;
    let (ds, node) = rest.split_once(CARDS_SEGMENT)?;
    let one = |s: &str| !s.is_empty() && !s.contains('/');
    if !(one(ds) && one(node) && one(capture)) {
        return None;
    }
    let decimal = |s: &str| {
        (!s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    let q = query.split_once('&').and_then(|(o, l)| {
        Some((
            decimal(o.strip_prefix("offset=")?)?,
            decimal(l.strip_prefix("length=")?)?,
        ))
    });
    Some((ds, node, capture, q))
}

/// The segment before a capture in a dump path.
const DUMPS_SEGMENT: &str = "/dumps/";
/// The suffix of `GET D/cards/{node_id}/dumps/{capture_id}/core`.
const CORE_SUFFIX: &str = "/core";

/// The segment before a card in a session path.
const CARDS_SEGMENT: &str = "/cards/";
/// The suffix of `GET D/cards/{node_id}/capabilities`.
const CAPABILITIES_SUFFIX: &str = "/capabilities";
/// The suffix of `GET D/cards/{node_id}/state`.
const STATE_SUFFIX: &str = "/state";
/// The suffix of `GET D/cards/{node_id}/processes`.
const PROCESSES_SUFFIX: &str = "/processes";
/// The suffix of `GET` and `POST D/cards/{node_id}/dumps`.
const DUMPS_SUFFIX: &str = "/dumps";
/// The suffix of `GET` and `PUT D/cards/{node_id}/test-clock` (SEAM-06 test-clock slice (c)).
const TEST_CLOCK_SUFFIX: &str = "/test-clock";
/// The TTL of a `dev.test_clock.set` (keys 12 and 14.7): the card asks its storage once over the SCC, well inside the
/// console's 10 s HTTP deadline.
const DEV_TEST_CLOCK_TTL_MS: u64 = 5_000;
/// The suffix of `POST D/cards/{node_id}/profiles`.
const PROFILES_SUFFIX: &str = "/profiles";

/// `…/{ds}/cards/{node_id}/profiles`: `(ds, node_id)`.
pub(crate) fn profiles_path(target: &str) -> Option<(&str, &str)> {
    let rest = target
        .strip_prefix(DEV_SESSIONS_PATH)?
        .strip_prefix('/')?
        .strip_suffix(PROFILES_SUFFIX)?;
    let (ds, node) = rest.split_once(CARDS_SEGMENT)?;
    (!ds.is_empty() && !ds.contains('/') && !node.is_empty() && !node.contains('/'))
        .then_some((ds, node))
}
/// The TTL of a console `dev.*` read (keys 12 and 14.7), well inside the HTTP deadline.
const DEV_READ_TTL_MS: u64 = 5_000;
/// The TTL of a `dev.dumps.capture` (keys 12 and 14.7): inside the console's 10 s HTTP deadline
/// (`super::REQUEST_DEADLINE`) and nv-stxctl's 10 s read timeout, with the wait's 1 s margin. The card waits for its
/// helper only within it; a dump that takes longer is answered `ERR_OUTCOME_UNKNOWN` by the card and still completes
/// (it shows in `GET …/dumps`). A longer capture needs a longer route deadline, which this slice does not change.
const DEV_DUMP_TTL_MS: u64 = 8_500;

/// The JSON of a card's `dev.capabilities.get` answer (nv-stx3's ruling: the CBOR members' names).
#[derive(Debug, Serialize)]
struct CapabilitiesView {
    ops: Vec<String>,
    debug: Vec<u64>,
    faults: Vec<String>,
}

/// The JSON of a card's `dev.state.snapshot` answer (nv-stx3's ruling (5)): every u64 a decimal string, `mode` the
/// SEAM-19 `NodeMode` name, `loaded_core` `sha256:<hex>` or `null`.
#[derive(Debug, Serialize)]
struct StateView {
    binding_generation: String,
    credential_generation: String,
    delegation_revision: String,
    key_epoch: String,
    mode: &'static str,
    development_epoch: String,
    journal_high_seq: String,
    loaded_core: Option<String>,
}

/// The JSON of a card's `dev.processes.list` answer: its hosted provider processes in instance order (providers only in
/// this build).
#[derive(Debug, Serialize)]
struct ProcessesView {
    processes: Vec<ProcessView>,
}

/// One process of a [`ProcessesView`]: `running_release` `sha256:<hex>` or `null`, `up_for_s` a decimal string (u64)
/// or `null`, both `null` while the instance has no session up.
#[derive(Debug, Serialize)]
struct ProcessView {
    instance: String,
    state: String,
    running_release: Option<String>,
    up_for_s: Option<String>,
}

/// The JSON of a card's `dev.dumps.list` answer: its controlled dumps in capture-ID order, and how many labels the
/// card's bound left out (a u64 decimal string).
#[derive(Debug, Serialize)]
struct DumpsView {
    dumps: Vec<DumpView>,
    omitted: String,
}

/// One dump of a [`DumpsView`]: the IDs in their text forms, every u64 a decimal string.
#[derive(Debug, Serialize)]
struct DumpView {
    capture_id: String,
    installation_id: String,
    instance: String,
    size: String,
    truncated_bytes: String,
    unreadable_segments: String,
    development_epoch: String,
    /// `core` or `profile` (S2.11 slice 3).
    kind: &'static str,
}

/// The JSON of a card's `dev.dumps.fetch` answer: the chunk's offset and the core's size when read (u64s as decimal
/// strings), the chunk's bytes as lowercase hex, and at offset 0 the core's SHA-256 (64 lowercase hex digits) from the
/// card's `tel.capture.created` record (`null` at any other offset).
#[derive(Debug, Serialize)]
struct DumpChunkView {
    offset: String,
    total: String,
    data_hex: String,
    sha256: Option<String>,
}

/// The body of `POST D/cards/{node_id}/dumps`: the installation whose provider process the card dumps.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DumpCaptureRequest {
    installation_id: String,
}

/// The body of `POST D/cards/{node_id}/profiles`: the installation whose provider process the card samples, for how
/// many seconds and at what frequency.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileStartRequest {
    installation_id: String,
    seconds: u64,
    #[serde(default = "default_profile_hz")]
    hz: u64,
}

/// The default sampling frequency of `POST D/cards/{node_id}/profiles` (perf's conventional 99 Hz, off any timer
/// tick).
fn default_profile_hz() -> u64 {
    99
}

/// The JSON of a card's `dev.profiles.start` answer: the capture ID's text form, the profile file's size and SHA-256
/// (64 lowercase hex digits) and the seconds and frequency the card used (u64s as decimal strings).
#[derive(Debug, Serialize)]
struct ProfileStartedView {
    capture_id: String,
    size: String,
    sha256: String,
    seconds: String,
    hz: String,
}

/// The JSON of a card's `dev.dumps.capture` answer: the capture ID's text form, the core file's size and SHA-256
/// (64 lowercase hex digits, no prefix) and the readable bytes the size cap left out (u64s as decimal strings).
#[derive(Debug, Serialize)]
struct DumpCapturedView {
    capture_id: String,
    size: String,
    sha256: String,
    truncated_bytes: String,
}

/// The JSON of a development test-clock script (SEAM-06 test-clock slice (c)): the body of `PUT D/cards/{node_id}/
/// test-clock` and of both answers. The 64-bit members are decimal strings (SEAM-17 §3.4; `offset_ms` and `jump_ms`
/// signed, `-` first, no `+` and no leading zero), `uncertainty_ms` a JSON integer (u32). `at_ms` counts from the
/// moment the card's storage installs the script.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TestClockView {
    offset_ms: String,
    uncertainty_ms: u32,
    steps: Vec<TestClockStepView>,
}

/// One step of a [`TestClockView`].
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TestClockStepView {
    at_ms: String,
    jump_ms: String,
}

/// A canonical u64 decimal string (`"0"`, `"42"`; never `"01"`, `"+1"`, `""` or an overflow).
fn u64_text(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

/// A canonical i64 decimal string (`"0"`, `"-5"`; never `"-0"`, `"+5"`, `"05"` or an overflow).
fn i64_text(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || (digits.len() > 1 && digits.starts_with('0'))
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

impl TestClockView {
    /// The wire body of this view; `None` for a member out of its form (the console checks the form only: the bounds
    /// are the card's).
    fn wire(&self) -> Option<DevTestClock> {
        Some(DevTestClock {
            offset_ms: i64_text(&self.offset_ms)?,
            uncertainty_ms: self.uncertainty_ms,
            steps: self
                .steps
                .iter()
                .map(|s| {
                    Some(DevTestClockStep {
                        at_ms: u64_text(&s.at_ms)?,
                        jump_ms: i64_text(&s.jump_ms)?,
                    })
                })
                .collect::<Option<Vec<_>>>()?,
            critical_keys: Vec::new(),
        })
    }

    /// The view of a card's answer.
    fn of(x: &DevTestClock) -> Self {
        Self {
            offset_ms: x.offset_ms.to_string(),
            uncertainty_ms: x.uncertainty_ms,
            steps: x
                .steps
                .iter()
                .map(|s| TestClockStepView {
                    at_ms: s.at_ms.to_string(),
                    jump_ms: s.jump_ms.to_string(),
                })
                .collect(),
        }
    }
}

/// The SEAM-19 §3.21 `NodeMode` name of a HELLO mode code (the same codes; `nv_stx_config::devmode::NodeMode`'s
/// snake_case wire names).
fn mode_name(m: ModeCode) -> &'static str {
    match m {
        ModeCode::Production => "production",
        ModeCode::EnteringDevelopment => "entering_development",
        ModeCode::Development => "development",
        ModeCode::Disabling => "disabling",
        ModeCode::ProductionIneligible => "production_ineligible",
    }
}

/// The JSON answer of the card's 200 body `b` for `what`, or `None` when it does not decode.
fn card_view(what: CardRead, b: &[u8]) -> Option<Answer> {
    Some(match what {
        CardRead::Capabilities => {
            let c = DevCapabilities::decode(b).ok()?;
            json(
                200,
                &CapabilitiesView {
                    ops: c.ops,
                    debug: c.debug,
                    faults: c.faults,
                },
            )
        }
        CardRead::State => {
            let x = DevStateSnapshot::decode(b).ok()?;
            json(
                200,
                &StateView {
                    binding_generation: x.binding_generation.to_string(),
                    credential_generation: x.credential_generation.to_string(),
                    delegation_revision: x.delegation_revision.to_string(),
                    key_epoch: x.key_epoch.to_string(),
                    mode: mode_name(x.mode),
                    development_epoch: x.development_epoch.to_string(),
                    journal_high_seq: x.journal_high_seq.to_string(),
                    loaded_core: x.loaded_core.map(|d| d.to_string()),
                },
            )
        }
        CardRead::Processes => {
            let x = DevProcesses::decode(b).ok()?;
            json(
                200,
                &ProcessesView {
                    processes: x
                        .processes
                        .into_iter()
                        .map(|p| ProcessView {
                            instance: p.instance,
                            state: p.state,
                            running_release: p.running_release.map(|d| d.to_string()),
                            up_for_s: p.up_for_s.map(|s| s.to_string()),
                        })
                        .collect(),
                },
            )
        }
        CardRead::Dumps => {
            let x = DevDumps::decode(b).ok()?;
            json(
                200,
                &DumpsView {
                    dumps: x
                        .dumps
                        .into_iter()
                        .map(|d| DumpView {
                            capture_id: d.capture_id.to_text(),
                            installation_id: d.installation_id.to_text(),
                            instance: d.instance,
                            size: d.size.to_string(),
                            truncated_bytes: d.truncated_bytes.to_string(),
                            unreadable_segments: d.unreadable_segments.to_string(),
                            development_epoch: d.development_epoch.to_string(),
                            kind: d.kind.as_str(),
                        })
                        .collect(),
                    omitted: x.omitted.to_string(),
                },
            )
        }
        CardRead::TestClock => json(200, &TestClockView::of(&DevTestClock::decode(b).ok()?)),
    })
}

/// `GET /dev/v1/sessions/{ds}/cards/{node_id}/capabilities`, `…/state`, `…/processes` and `…/dumps` (WP-D1-01 T6c,
/// T6d; S2.11 WP-D1-11 and slice 2; nv-stx3's rulings): in
/// order, the caller owns the live session (else the concealed 404, as for a dead one), it is `active` and pins the
/// card (else the concealed 404), and the card has a live channel (`CON_CHANNEL_DISCONNECTED`). The console then
/// sends the read's op with key 14 = {the card, its binding generation, the caller, the session, its pinned epoch, no
/// grant, [`DEV_READ_TTL_MS`]}; a card refusal passes through with the card's code, no answer within the TTL is
/// `CON_REQUEST_EXPIRED`. A read: no C1 record.
pub(crate) async fn card_read(
    ds: &str,
    node: &str,
    what: CardRead,
    session: &VerifiedSession,
    console: &Console,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Ok(id) = DevSessionId::parse_text(ds) else {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    };
    let by = session.principal_id.to_text();
    let now = now_ms();
    let pinned = console.store.read(|e| {
        e.session(ds)
            .filter(|x| live(x, now) && x.created_by == by && x.state == DevSessionState::Active)
            .and_then(|x| x.development_epochs.iter().find(|(n, _)| n == node))
            .map(|&(_, epoch)| epoch)
    });
    let epoch = match pinned {
        Ok(Some(p)) => p,
        Ok(None) => return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    };
    let Some(epoch) = std::num::NonZeroU64::new(epoch) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let call = super::channel::DevCall {
        op: what.op(),
        principal: session.principal_id,
        dev_session_id: id,
        development_epoch: epoch,
        ttl_ms: DEV_READ_TTL_MS,
        body: None,
        operation_key: None,
    };
    let rx = match console.channels.send_dev(node, call) {
        Ok(rx) => rx,
        Err(code) => return Answer::Problem(code, None),
    };
    // the session answers CON_REQUEST_EXPIRED at the TTL; the margin covers its timer, never a second wait
    let wait = std::time::Duration::from_millis(DEV_READ_TTL_MS + 1_000);
    let answer = match tokio::time::timeout(wait, rx).await {
        Ok(Ok(a)) => a,
        // the session ended before the card answered
        Ok(Err(_)) => Err(con::CON_CHANNEL_DISCONNECTED),
        Err(_) => Err(con::CON_REQUEST_EXPIRED),
    };
    match answer {
        Ok(b) => {
            if let Some(a) = card_view(what, &b) {
                tracing::info!(
                    f.dev_session_id = %ds,
                    f.node_id = %node,
                    f.op = what.op(),
                    "console: card read over the channel"
                );
                a
            } else {
                tracing::warn!(f.node_id = %node, f.op = what.op(), "console: the card's answer does not decode");
                Answer::Problem(err::ERR_INTERNAL, None)
            }
        }
        Err(code) => Answer::Problem(code, None),
    }
}

/// `POST /dev/v1/sessions/{ds}/cards/{node_id}/dumps` (S2.11 slice 2, WP-D1-11): relays one controlled dump to the
/// card's `dev.dumps.capture`; the card decides (its §3.12 checks, its mode and epoch, whether the installation is one
/// its binding created and has a provider process up) and writes the core file.
///
/// 1. The checks of [`card_read`], in its order: the caller owns the live `active` session that pinned the card (else
///    the concealed 404).
/// 2. The body is `{"installation_id": "in_…"}` and nothing else (else `ERR_MALFORMED_MESSAGE`, nothing sent).
/// 3. `dev.dumps.capture` over the card's live session at the pinned epoch, with a fresh operation key
///    `con-dev-dump-{ds}-{32 hex}` (each request is a new capture) and [`DEV_DUMP_TTL_MS`].
/// 4. The card's 200 is answered 200 as [`DumpCapturedView`]; its refusal is answered with its code unchanged; no live
///    channel is `CON_CHANNEL_DISCONNECTED`, a lost answer `CON_REQUEST_EXPIRED` or `CON_CHANNEL_DISCONNECTED`.
///
/// The console stores no record of a capture: the card's capture labels (`GET …/dumps`) are the record. The session's
/// `permitted_operations` do not apply; the `dev.session` action gate does.
///
/// Known limit, reported to the lane: the console's HTTP/1.1 connection deadline (`api::REQUEST_DEADLINE`, 10 s from
/// accept, handshake to answer) is far shorter than this route's wait, so a capture the card takes longer than that
/// to answer is cut off at the deadline with no answer to the caller, while the card still writes the dump.
pub(crate) async fn capture_dump(
    ds: &str,
    node: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Console,
) -> Answer {
    let (id, epoch) = match pinned_session(ds, node, session, console) {
        Ok(p) => p,
        Err(a) => return a,
    };
    let Some(req) = parse::<DumpCaptureRequest>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let Ok(installation) = InstallationId::parse_text(&req.installation_id) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let Ok(wire_body) = (DevDumpCapture {
        installation_id: installation,
        critical_keys: Vec::new(),
    })
    .encode() else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let answer = relay_capture(
        ds,
        node,
        session,
        console,
        (id, epoch),
        DEV_DUMPS_CAPTURE_OP,
        "dump",
        wire_body,
    )
    .await;
    let b = match answer {
        Ok(b) => b,
        Err(code) => {
            tracing::info!(
                f.dev_session_id = %ds,
                f.node_id = %node,
                f.installation_id = %req.installation_id,
                f.code = code.get(),
                "console: development dump not captured, the card's answer relayed"
            );
            return Answer::Problem(code, None);
        }
    };
    let Ok(x) = DevDumpCaptured::decode(&b) else {
        tracing::warn!(f.node_id = %node, f.op = DEV_DUMPS_CAPTURE_OP, "console: the card's answer does not decode");
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let capture_id = x.capture_id.to_text();
    // the card recorded the capture (`tel.capture.created`, J1) before it answered; the console stores none of it
    tracing::info!(
        f.dev_session_id = %ds,
        f.node_id = %node,
        f.installation_id = %req.installation_id,
        f.capture_id = %capture_id,
        f.principal_id = %session.principal_id.to_text(),
        "console: development dump captured by the card"
    );
    json(
        200,
        &DumpCapturedView {
            capture_id,
            size: x.size.to_string(),
            sha256: hex(&x.sha256),
            truncated_bytes: x.truncated_bytes.to_string(),
        },
    )
}

/// Step 1 of [`capture_dump`] and [`start_profile`]: the caller owns the live `active` session `ds` that pinned
/// `node` (else the concealed 404); its ID and the card's pinned epoch.
fn pinned_session(
    ds: &str,
    node: &str,
    session: &VerifiedSession,
    console: &Console,
) -> Result<(DevSessionId, NonZeroU64), Answer> {
    if !pdk(console) {
        return Err(Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None));
    }
    let Ok(id) = DevSessionId::parse_text(ds) else {
        return Err(Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None));
    };
    let by = session.principal_id.to_text();
    let now = now_ms();
    let pinned = console.store.read(|e| {
        e.session(ds)
            .filter(|x| live(x, now) && x.created_by == by && x.state == DevSessionState::Active)
            .and_then(|x| pinned_epoch(x, node))
    });
    match pinned {
        Ok(Some(p)) => Ok((id, p)),
        Ok(None) => Err(Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None)),
        Err(_) => Err(Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None)),
    }
}

/// Step 3 of [`capture_dump`] and [`start_profile`]: `op` with `wire_body` over the card's live session at the pinned
/// epoch, with a fresh operation key `con-dev-{what}-{ds}-{32 hex}` (each request is a new capture) and
/// [`DEV_DUMP_TTL_MS`]; the card's 200 body, or its code (no live channel `CON_CHANNEL_DISCONNECTED`, a lost answer
/// `CON_REQUEST_EXPIRED` or `CON_CHANNEL_DISCONNECTED`).
#[allow(clippy::too_many_arguments)]
async fn relay_capture(
    ds: &str,
    node: &str,
    session: &VerifiedSession,
    console: &Console,
    (id, epoch): (DevSessionId, NonZeroU64),
    op: &'static str,
    what: &str,
    wire_body: Vec<u8>,
) -> Result<Vec<u8>, ErrorCode> {
    let mut token = [0u8; 16];
    if IdEntropy::fill(&mut entropy(), &mut token).is_err() {
        return Err(err::ERR_INTERNAL);
    }
    let call = super::channel::DevCall {
        op,
        principal: session.principal_id,
        dev_session_id: id,
        development_epoch: epoch,
        ttl_ms: DEV_DUMP_TTL_MS,
        body: Some(wire_body),
        operation_key: Some(format!("con-dev-{what}-{ds}-{}", hex(&token))),
    };
    let rx = console.channels.send_dev(node, call)?;
    // the session answers CON_REQUEST_EXPIRED at the TTL; the margin covers its timer, never a second wait
    let wait = std::time::Duration::from_millis(DEV_DUMP_TTL_MS + 1_000);
    match tokio::time::timeout(wait, rx).await {
        Ok(Ok(a)) => a,
        // the session ended before the card answered
        Ok(Err(_)) => Err(con::CON_CHANNEL_DISCONNECTED),
        Err(_) => Err(con::CON_REQUEST_EXPIRED),
    }
}

/// `POST /dev/v1/sessions/{ds}/cards/{node_id}/profiles` (S2.11 slice 3; XO, 18 November 2026: synchronous, at most
/// 5 s): relays one CPU profile to the card's `dev.profiles.start`; the card decides as for a capture and samples the
/// provider process as its own user with `CAP_PERFMON` only.
///
/// 1. As [`capture_dump`]'s step 1.
/// 2. The body is `{"installation_id": "in_…", "seconds": 1..=5, "hz": 1..=999}` (`hz` optional, 99), nothing else
///    (else `ERR_MALFORMED_MESSAGE`, nothing sent).
/// 3. As [`capture_dump`]'s step 3 with `dev.profiles.start` and the key `con-dev-profile-{ds}-{32 hex}`.
/// 4. The card's 200 is answered 200 as [`ProfileStartedView`]; its refusal with its code unchanged.
///
/// The console stores no record of a profile: the card records it (`tel.profile.created`, J1) before it answers.
pub(crate) async fn start_profile(
    ds: &str,
    node: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Console,
) -> Answer {
    let pinned = match pinned_session(ds, node, session, console) {
        Ok(p) => p,
        Err(a) => return a,
    };
    let Some(req) = parse::<ProfileStartRequest>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let Ok(installation) = InstallationId::parse_text(&req.installation_id) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    // the encoder refuses seconds or hz out of range: malformed, nothing sent
    let Ok(wire_body) = (DevProfileStart {
        installation_id: installation,
        seconds: req.seconds,
        hz: req.hz,
        critical_keys: Vec::new(),
    })
    .encode() else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let b = match relay_capture(
        ds,
        node,
        session,
        console,
        pinned,
        DEV_PROFILES_START_OP,
        "profile",
        wire_body,
    )
    .await
    {
        Ok(b) => b,
        Err(code) => {
            tracing::info!(
                f.dev_session_id = %ds,
                f.node_id = %node,
                f.installation_id = %req.installation_id,
                f.code = code.get(),
                "console: development profile not taken, the card's answer relayed"
            );
            return Answer::Problem(code, None);
        }
    };
    let Ok(x) = DevProfileStarted::decode(&b) else {
        tracing::warn!(f.node_id = %node, f.op = DEV_PROFILES_START_OP, "console: the card's answer does not decode");
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let capture_id = x.capture_id.to_text();
    tracing::info!(
        f.dev_session_id = %ds,
        f.node_id = %node,
        f.installation_id = %req.installation_id,
        f.capture_id = %capture_id,
        f.principal_id = %session.principal_id.to_text(),
        "console: development profile taken by the card"
    );
    json(
        200,
        &ProfileStartedView {
            capture_id,
            size: x.size.to_string(),
            sha256: hex(&x.sha256),
            seconds: x.seconds.to_string(),
            hz: x.hz.to_string(),
        },
    )
}

/// `GET /dev/v1/sessions/{ds}/cards/{node_id}/dumps/{capture_id}/core?offset=&length=` (S2.11 slice 2b): one chunk
/// of a capture's core file from the card's `dev.dumps.fetch`.
///
/// 1. The checks of [`card_read`], in its order: the caller owns the live `active` session that pinned the card (else
///    the concealed 404).
/// 2. The capture ID parses and the query is `offset=<u64>&length=<1..=61440>` (else `ERR_MALFORMED_MESSAGE`,
///    nothing sent).
/// 3. `dev.dumps.fetch` over the card's live session at the pinned epoch, [`DEV_READ_TTL_MS`]; the card decides
///    (whose capture, recorded, sealed) and its refusal passes through with its code.
/// 4. The card's 200 is answered 200 as [`DumpChunkView`]. A read: no C1 record, and nothing stored.
pub(crate) async fn fetch_dump(
    ds: &str,
    node: &str,
    capture: &str,
    query: Option<(u64, u64)>,
    session: &VerifiedSession,
    console: &Console,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Ok(id) = DevSessionId::parse_text(ds) else {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    };
    let by = session.principal_id.to_text();
    let now = now_ms();
    let pinned = console.store.read(|e| {
        e.session(ds)
            .filter(|x| live(x, now) && x.created_by == by && x.state == DevSessionState::Active)
            .and_then(|x| pinned_epoch(x, node))
    });
    let epoch = match pinned {
        Ok(Some(p)) => p,
        Ok(None) => return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    };
    let (Ok(capture_id), Some((offset, length))) = (CaptureId::parse_text(capture), query) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    if length == 0 || length > MAX_DEV_DUMP_CHUNK {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let Ok(wire_body) = (DevDumpFetch {
        capture_id,
        offset,
        length,
        critical_keys: Vec::new(),
    })
    .encode() else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let call = super::channel::DevCall {
        op: DEV_DUMPS_FETCH_OP,
        principal: session.principal_id,
        dev_session_id: id,
        development_epoch: epoch,
        ttl_ms: DEV_READ_TTL_MS,
        body: Some(wire_body),
        operation_key: None,
    };
    let rx = match console.channels.send_dev(node, call) {
        Ok(rx) => rx,
        Err(code) => return Answer::Problem(code, None),
    };
    // the session answers CON_REQUEST_EXPIRED at the TTL; the margin covers its timer, never a second wait
    let wait = std::time::Duration::from_millis(DEV_READ_TTL_MS + 1_000);
    let answer = match tokio::time::timeout(wait, rx).await {
        Ok(Ok(a)) => a,
        Ok(Err(_)) => Err(con::CON_CHANNEL_DISCONNECTED),
        Err(_) => Err(con::CON_REQUEST_EXPIRED),
    };
    let b = match answer {
        Ok(b) => b,
        Err(code) => return Answer::Problem(code, None),
    };
    let Ok(x) = DevDumpChunk::decode(&b) else {
        tracing::warn!(f.node_id = %node, f.op = DEV_DUMPS_FETCH_OP, "console: the card's answer does not decode");
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    if x.offset != offset {
        tracing::warn!(f.node_id = %node, f.op = DEV_DUMPS_FETCH_OP, "console: the card answered another offset");
        return Answer::Problem(err::ERR_INTERNAL, None);
    }
    json(
        200,
        &DumpChunkView {
            offset: x.offset.to_string(),
            total: x.total.to_string(),
            data_hex: hex(&x.data),
            sha256: x.sha256.map(|h| hex(&h)),
        },
    )
}

/// `PUT /dev/v1/sessions/{ds}/cards/{node_id}/test-clock` (SEAM-06 test-clock slice (c); nv-stx3's ruling (i), 20
/// November 2026): relays one development test-clock script to the card's `dev.test_clock.set`; the card decides (its
/// §3.12 checks, its mode at the session's pinned epoch, the script's bounds through the one constructor) and its
/// storage holds the script for that development epoch only.
///
/// 1. The checks of [`card_read`], in its order: the caller owns the live `active` session that pinned the card (else
///    the concealed 404, as every dev route answers).
/// 2. The body is a [`TestClockView`] and nothing else, each 64-bit member in its decimal-string form (else
///    `MGT_FIELD_INVALID`, nothing sent). The bounds are not checked here: the card refuses a script out of them with
///    `MGT_FIELD_INVALID` before its storage is asked.
/// 3. `dev.test_clock.set` over the card's live session at the pinned epoch, with a fresh operation key
///    `con-dev-tclk-{ds}-{32 hex}` and [`DEV_TEST_CLOCK_TTL_MS`].
/// 4. The card's 200 is answered 200 with the script its storage holds; its refusal is answered with its code
///    unchanged (a card out of `Development` is `CON_MODE_EPOCH_STALE`, its storage out of the epoch
///    `MGT_DEV_MODE_REQUIRED`); no live channel is `CON_CHANNEL_DISCONNECTED`, a lost answer `CON_REQUEST_EXPIRED`.
///
/// The console stores no record of a script; the session's `permitted_operations` do not apply, the `dev.session`
/// action gate does.
pub(crate) async fn set_test_clock(
    ds: &str,
    node: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Console,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Ok(id) = DevSessionId::parse_text(ds) else {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    };
    let by = session.principal_id.to_text();
    let now = now_ms();
    let pinned = console.store.read(|e| {
        e.session(ds)
            .filter(|x| live(x, now) && x.created_by == by && x.state == DevSessionState::Active)
            .and_then(|x| pinned_epoch(x, node))
    });
    let epoch = match pinned {
        Ok(Some(p)) => p,
        Ok(None) => return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    };
    // the body's 64-bit numbers are read from their decimal text, never through a JSON number
    let Some(script) = parse::<TestClockView>(body).and_then(|v| v.wire()) else {
        return Answer::Problem(mgt::MGT_FIELD_INVALID, None);
    };
    let Ok(wire_body) = script.encode() else {
        return Answer::Problem(mgt::MGT_FIELD_INVALID, None);
    };
    let mut token = [0u8; 16];
    if IdEntropy::fill(&mut entropy(), &mut token).is_err() {
        return Answer::Problem(err::ERR_INTERNAL, None);
    }
    let call = super::channel::DevCall {
        op: DEV_TEST_CLOCK_SET_OP,
        principal: session.principal_id,
        dev_session_id: id,
        development_epoch: epoch,
        ttl_ms: DEV_TEST_CLOCK_TTL_MS,
        body: Some(wire_body),
        operation_key: Some(format!("con-dev-tclk-{ds}-{}", hex(&token))),
    };
    let rx = match console.channels.send_dev(node, call) {
        Ok(rx) => rx,
        Err(code) => return Answer::Problem(code, None),
    };
    // the session answers CON_REQUEST_EXPIRED at the TTL; the margin covers its timer, never a second wait
    let wait = std::time::Duration::from_millis(DEV_TEST_CLOCK_TTL_MS + 1_000);
    let answer = match tokio::time::timeout(wait, rx).await {
        Ok(Ok(a)) => a,
        // the session ended before the card answered
        Ok(Err(_)) => Err(con::CON_CHANNEL_DISCONNECTED),
        Err(_) => Err(con::CON_REQUEST_EXPIRED),
    };
    let b = match answer {
        Ok(b) => b,
        Err(code) => {
            tracing::info!(
                f.dev_session_id = %ds,
                f.node_id = %node,
                f.code = code.get(),
                "console: development test-clock script not set, the card's answer relayed"
            );
            return Answer::Problem(code, None);
        }
    };
    let Ok(x) = DevTestClock::decode(&b) else {
        tracing::warn!(f.node_id = %node, f.op = DEV_TEST_CLOCK_SET_OP, "console: the card's answer does not decode");
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    tracing::info!(
        f.dev_session_id = %ds,
        f.node_id = %node,
        f.development_epoch = epoch.get(),
        f.steps = x.steps.len(),
        f.principal_id = %session.principal_id.to_text(),
        "console: development test-clock script set by the card"
    );
    json(200, &TestClockView::of(&x))
}

/// SEAM-23 §3.20.1 epoch fencing on an accepted HELLO of `node` at (`mode`, `epoch`): every `active` session pinning
/// `node` at another epoch, or any when `mode` is not `Development`, is invalidated with its
/// `con.dev_session.invalidated` record, all in one durable batch. The number invalidated, or `Err` when the batch was
/// not written (the caller then refuses the session: the console never acts on a HELLO it could not fence).
pub(crate) fn fence(
    console: &Console,
    node: &str,
    mode: ModeCode,
    epoch: u64,
) -> Result<usize, ()> {
    let Ok(node_id) = NodeId::parse_text(node) else {
        return Err(());
    };
    let now = now_ms();
    let r: Result<usize, TxnError<ErrorCode>> = console.store.transact(|e: &Enrollment| {
        let mut recs = Vec::new();
        let mut drafts = Vec::new();
        for x in e
            .sessions
            .iter()
            .filter(|x| x.state == DevSessionState::Active)
        {
            let Some(&(_, pinned)) = x.development_epochs.iter().find(|(n, _)| n == node) else {
                continue;
            };
            if pinned == epoch && mode == ModeCode::Development {
                continue;
            }
            let id = DevSessionId::parse_text(&x.id).map_err(|_| err::ERR_INTERNAL)?;
            recs.push(Rec::Session(DevSession {
                state: DevSessionState::Invalidated,
                ..x.clone()
            }));
            drafts.push(audit::Draft {
                kind: CON_DEV_SESSION_INVALIDATED,
                action: audit::ACTION_DEV_SESSIONS_INVALIDATE,
                who: audit::Who::System,
                what: audit::What::DevSession(*id.as_bytes()),
                refused: None,
                details: Some(Details::ConDevSessionInvalidated(
                    ConDevSessionInvalidated {
                        node_id: node_id.as_bytes().to_vec(),
                        pinned_epoch: pinned,
                        observed_epoch: epoch,
                        observed_mode: u32::try_from(mode.code()).map_err(|_| err::ERR_INTERNAL)?,
                    },
                )),
            });
        }
        if recs.is_empty() {
            return Ok((Vec::new(), 0));
        }
        let n = recs.len();
        recs.extend(audit::records(
            e,
            console.store.console_id_bytes(),
            now,
            &drafts,
        )?);
        Ok((recs, n))
    });
    match r {
        Ok(n) => {
            if n > 0 {
                tracing::warn!(
                    f.node_id = %node,
                    f.development_epoch = epoch,
                    f.mode = mode.code(),
                    f.invalidated = n,
                    "console: development sessions invalidated by the card's HELLO (epoch fence)"
                );
            }
            Ok(n)
        }
        Err(e) => {
            tracing::error!(f.node_id = %node, error = ?e, "console: the epoch fence could not be written");
            Err(())
        }
    }
}

/// `GET /dev/v1/sessions/{ds}/os-actions`.
pub(crate) fn os_actions(ds: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.session(ds).map(|_| {
            e.os_actions
                .iter()
                .filter(|a| a.session == ds)
                .map(os_action_view)
                .collect::<Vec<_>>()
        })
    }) {
        Ok(Some(items)) => json(200, &Items { items }),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// A `D/builds` path under `/dev/v1/sessions/{ds}`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BuildPath<'a> {
    /// `…/builds`.
    Collection(&'a str),
    /// `…/builds/{seq}`.
    Item(&'a str, u32),
    /// `…/builds/{seq}/cancel`.
    Cancel(&'a str, u32),
}

/// `seq`: 1-10 ASCII digits without a leading zero.
fn seq(s: &str) -> Option<u32> {
    (!s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0'))
        .then(|| s.parse().ok())
        .flatten()
}

/// Parses a `D/builds` target, or `None`.
pub(crate) fn build_path(target: &str) -> Option<BuildPath<'_>> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (ds, rest) = rest.split_once("/builds")?;
    if ds.is_empty() || ds.contains('/') {
        return None;
    }
    match rest {
        "" => Some(BuildPath::Collection(ds)),
        r => {
            let r = r.strip_prefix('/')?;
            match r.split_once('/') {
                None => seq(r).map(|n| BuildPath::Item(ds, n)),
                Some((n, "cancel")) => seq(n).map(|n| BuildPath::Cancel(ds, n)),
                Some(_) => None,
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildRequest {
    package: String,
    profile: BuildProfile,
}

#[derive(Debug, Serialize)]
struct BuildView {
    session_id: String,
    seq: u32,
    package: String,
    profile: BuildProfile,
    state: BuildState,
    artifact_digest: Option<String>,
    created_at: Option<Rfc3339Millis>,
    finished_at: Option<Rfc3339Millis>,
}

fn build_view(x: &DevBuild) -> BuildView {
    BuildView {
        session_id: x.session.clone(),
        seq: x.seq,
        package: x.package.clone(),
        profile: x.profile,
        state: x.state,
        artifact_digest: x.artifact_digest.clone(),
        created_at: Rfc3339Millis::from_unix_millis(x.created_unix_ms),
        finished_at: x.finished_unix_ms.and_then(Rfc3339Millis::from_unix_millis),
    }
}

/// A Cargo package name: 1-64 bytes of `[A-Za-z0-9_-]`, starting with a letter.
fn valid_package(p: &str) -> bool {
    (1..=64).contains(&p.len())
        && p.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// `POST /dev/v1/sessions/{ds}/builds`.
pub(crate) async fn create_build(
    ds: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Some(req) = parse::<BuildRequest>(body).filter(|r| valid_package(&r.package)) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let (c, ds, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let who = audit::admin(session);
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| live(x, now)) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if !permits(x, OP_BUILDS) {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            let n = e.builds.iter().filter(|b| b.session == ds).count();
            if n >= MAX_BUILDS {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let rec = DevBuild {
                session: ds.clone(),
                seq: u32::try_from(n + 1).map_err(|_| err::ERR_LIMIT_EXCEEDED)?,
                package: req.package,
                profile: req.profile,
                state: BuildState::Requested,
                artifact_digest: None,
                requested_by: by,
                created_unix_ms: now,
                finished_unix_ms: None,
            };
            let answer = build_view(&rec);
            let record = op_record(e, &c, now, who, &ds, OP_BUILD, Some(rec.seq), None)?;
            Ok((vec![Rec::Build(rec), record], answer))
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.principal_id = %session.principal_id.to_text(),
                "console: development build requested"
            );
            json(201, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/builds`.
pub(crate) fn builds(ds: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.session(ds).map(|_| {
            e.builds
                .iter()
                .filter(|b| b.session == ds)
                .map(build_view)
                .collect::<Vec<_>>()
        })
    }) {
        Ok(Some(items)) => json(200, &Items { items }),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/builds/{seq}`.
pub(crate) fn build(ds: &str, n: u32, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.builds
            .iter()
            .find(|b| b.session == ds && b.seq == n)
            .map(build_view)
    }) {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `POST /dev/v1/sessions/{ds}/builds/{seq}/cancel`.
pub(crate) async fn cancel_build(
    ds: &str,
    n: u32,
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let (c, ds, now) = (Arc::clone(console), ds.to_owned(), now_ms());
    let who = audit::admin(session);
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            if e.session(&ds).filter(|x| live(x, now)).is_none() {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            }
            let Some(b) = e.builds.iter().find(|b| b.session == ds && b.seq == n) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            match b.state {
                BuildState::Cancelled => Ok((Vec::new(), build_view(b))),
                BuildState::Succeeded | BuildState::Failed => {
                    Err(err::ERR_OPERATION_NOT_CANCELLABLE)
                }
                BuildState::Requested | BuildState::Running => {
                    let rec = DevBuild {
                        state: BuildState::Cancelled,
                        finished_unix_ms: Some(now),
                        ..b.clone()
                    };
                    let answer = build_view(&rec);
                    let record = op_record(
                        e,
                        &c,
                        now,
                        who,
                        &ds,
                        OP_BUILD_CANCEL,
                        Some(rec.seq),
                        rec.artifact_digest.as_deref(),
                    )?;
                    Ok((vec![Rec::Build(rec), record], answer))
                }
            }
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.principal_id = %session.principal_id.to_text(),
                "console: development build cancelled"
            );
            json(200, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// A `D/runs` path under `/dev/v1/sessions/{ds}`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RunPath<'a> {
    /// `…/runs`.
    Collection(&'a str),
    /// `…/runs/{seq}`.
    Item(&'a str, u32),
    /// `…/runs/{seq}/cancel`.
    Cancel(&'a str, u32),
}

/// Parses a `D/runs` target, or `None`.
pub(crate) fn run_path(target: &str) -> Option<RunPath<'_>> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (ds, rest) = rest.split_once("/runs")?;
    if ds.is_empty() || ds.contains('/') {
        return None;
    }
    match rest {
        "" => Some(RunPath::Collection(ds)),
        r => {
            let r = r.strip_prefix('/')?;
            match r.split_once('/') {
                None => seq(r).map(|n| RunPath::Item(ds, n)),
                Some((n, "cancel")) => seq(n).map(|n| RunPath::Cancel(ds, n)),
                Some(_) => None,
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeartbeatRequest {
    source: HeartbeatSource,
    #[serde(default)]
    timeout_s: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunRequest {
    scenario: String,
    /// Read raw, so that any other form is the field problem `seed` ([`seed_of`]).
    seed: serde_json::Value,
    #[serde(default)]
    cards: Option<Vec<String>>,
    heartbeat: HeartbeatRequest,
    #[serde(default)]
    run_cap_s: Option<u32>,
}

#[derive(Debug, Serialize)]
struct RunView {
    session_id: String,
    seq: u32,
    scenario: String,
    /// The u64 as a decimal string ([`seed_of`]'s form).
    seed: String,
    cards: Vec<String>,
    heartbeat: RunHeartbeat,
    run_cap_s: u32,
    state: RunState,
    /// Absent until the runner reports one.
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<RunOutcome>,
    submitted_at: Option<Rfc3339Millis>,
    finished_at: Option<Rfc3339Millis>,
}

fn run_view(x: &DevRun) -> RunView {
    RunView {
        session_id: x.session.clone(),
        seq: x.seq,
        scenario: x.scenario.clone(),
        seed: x.seed.to_string(),
        cards: x.cards.clone(),
        heartbeat: x.heartbeat,
        run_cap_s: x.run_cap_s,
        state: x.state,
        outcome: x.outcome,
        submitted_at: Rfc3339Millis::from_unix_millis(x.submitted_unix_ms),
        finished_at: x.finished_unix_ms.and_then(Rfc3339Millis::from_unix_millis),
    }
}

/// A scenario path, `<code>/<scenario>`: 1-128 bytes of `[a-z0-9._/-]` with exactly one `/`, and neither part empty
/// nor starting with `-` or `.` (so the whole path never starts with `-`, `.` or `/`, and no part is `.` or `..`).
pub(crate) fn valid_scenario(s: &str) -> bool {
    let part = |p: &str| {
        p.bytes().next().is_some_and(|b| !matches!(b, b'-' | b'.'))
            && p.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
    };
    (1..=MAX_SCENARIO_LEN).contains(&s.len())
        && s.split_once('/')
            .is_some_and(|(code, name)| part(code) && part(name))
}

/// A run seed's one wire form (nv-stx3's SEAM-17 ruling, 10 November 2026; §3.4's rule for revisions and
/// generations): a JSON string of decimal digits, `0` or without a leading zero, no sign, at most `u64::MAX`. A JSON
/// number, `null` or any other string is `None`.
pub(crate) fn seed_of(v: &serde_json::Value) -> Option<u64> {
    let s = v.as_str()?;
    let canonical = s == "0"
        || ((1..=20).contains(&s.len())
            && !s.starts_with('0')
            && s.bytes().all(|b| b.is_ascii_digit()));
    // above u64::MAX the parse fails
    canonical.then(|| s.parse().ok()).flatten()
}

impl RunRequest {
    /// The run definition this request names, the defaults filled, or `None` for a value out of its bounds. The
    /// cards are checked against the session in the store transaction.
    fn definition(&self) -> Option<(RunHeartbeat, u32, Option<Vec<String>>)> {
        let timeout_s = self
            .heartbeat
            .timeout_s
            .unwrap_or(DEFAULT_HEARTBEAT_TIMEOUT_S);
        let run_cap_s = self.run_cap_s.unwrap_or(DEFAULT_RUN_CAP_S);
        if !valid_scenario(&self.scenario)
            || !RUN_SECONDS.contains(&timeout_s)
            || !RUN_SECONDS.contains(&run_cap_s)
        {
            return None;
        }
        let cards = match &self.cards {
            None => None,
            Some(cs) => {
                if cs.is_empty() || cs.len() > MAX_CARDS {
                    return None;
                }
                let mut out: Vec<String> = Vec::with_capacity(cs.len());
                for c in cs {
                    let n = NodeId::parse_text(c).ok()?.to_text();
                    if out.contains(&n) {
                        return None;
                    }
                    out.push(n);
                }
                Some(out)
            }
        };
        Some((
            RunHeartbeat {
                source: self.heartbeat.source,
                timeout_s,
            },
            run_cap_s,
            cards,
        ))
    }
}

/// `POST /dev/v1/sessions/{ds}/runs`: records a `requested` run; nothing runs here.
pub(crate) async fn submit_run(
    ds: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Some(req) = parse::<RunRequest>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let Some((heartbeat, run_cap_s, cards)) = req.definition() else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let Some(seed) = seed_of(&req.seed) else {
        return super::field_invalid(
            "seed",
            "/seed".to_owned(),
            "a decimal string: 0, or digits without a leading zero, no sign, at most 18446744073709551615",
        );
    };
    let (c, ds, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let who = audit::admin(session);
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| live(x, now)) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if !permits(x, OP_RUNS) {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            let cards = cards.unwrap_or_else(|| x.cards.clone());
            // target confinement: only the session's cards
            if !cards.iter().all(|n| x.cards.contains(n)) {
                return Err(con::CON_TARGET_MISMATCH);
            }
            let n = e.runs.iter().filter(|r| r.session == ds).count();
            if n >= MAX_RUNS {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let rec = DevRun {
                session: ds.clone(),
                seq: u32::try_from(n + 1).map_err(|_| err::ERR_LIMIT_EXCEEDED)?,
                scenario: req.scenario,
                seed,
                cards,
                heartbeat,
                run_cap_s,
                state: RunState::Requested,
                outcome: None,
                requested_by: by,
                submitted_unix_ms: now,
                finished_unix_ms: None,
            };
            let answer = run_view(&rec);
            // SEAM-18 INV-TEL-02: the submit's C1 record rides the run's batch, so no run is durable unaudited
            let record = op_record(e, &c, now, who, &ds, OP_RUN, Some(rec.seq), None)?;
            Ok((vec![Rec::Run(rec), record], answer))
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.principal_id = %session.principal_id.to_text(),
                "console: development run requested"
            );
            json(201, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/runs`.
pub(crate) fn runs(ds: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.session(ds).map(|_| {
            e.runs
                .iter()
                .filter(|r| r.session == ds)
                .map(run_view)
                .collect::<Vec<_>>()
        })
    }) {
        Ok(Some(items)) => json(200, &Items { items }),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/runs/{seq}`.
pub(crate) fn run(ds: &str, n: u32, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.runs
            .iter()
            .find(|r| r.session == ds && r.seq == n)
            .map(run_view)
    }) {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `POST /dev/v1/sessions/{ds}/runs/{seq}/cancel`.
pub(crate) async fn cancel_run(
    ds: &str,
    n: u32,
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let (c, ds, now) = (Arc::clone(console), ds.to_owned(), now_ms());
    let who = audit::admin(session);
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            if e.session(&ds).filter(|x| live(x, now)).is_none() {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            }
            let Some(r) = e.runs.iter().find(|r| r.session == ds && r.seq == n) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            match r.state {
                RunState::Cancelled => Ok((Vec::new(), run_view(r))),
                RunState::Finished => Err(err::ERR_OPERATION_NOT_CANCELLABLE),
                RunState::Requested | RunState::Running => {
                    let rec = DevRun {
                        state: RunState::Cancelled,
                        finished_unix_ms: Some(now),
                        ..r.clone()
                    };
                    let answer = run_view(&rec);
                    // SEAM-18 INV-TEL-02: the cancel's C1 record rides the run's batch
                    let record =
                        op_record(e, &c, now, who, &ds, OP_RUN_CANCEL, Some(rec.seq), None)?;
                    Ok((vec![Rec::Run(rec), record], answer))
                }
            }
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.principal_id = %session.principal_id.to_text(),
                "console: development run cancelled"
            );
            json(200, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// The `faults` permitted operation (SEAM-17 §3.18.5).
const OP_FAULTS: &str = "faults";
/// Faults kept per session (S2.13 condition (4)): creating one more first evicts the session's oldest terminal record
/// with a tombstone, as `0xC015` does; with none terminal the create is `ERR_LIMIT_EXCEEDED`.
pub(crate) const MAX_FAULTS: usize = 256;
/// The TTL of a `dev.faults.*` call (the card refuses it once passed).
const DEV_FAULT_TTL_MS: u64 = 10_000;

/// A `D/faults` path under `/dev/v1/sessions/{ds}`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FaultPath<'a> {
    /// `…/faults`.
    Collection(&'a str),
    /// `…/faults/{seq}`.
    Item(&'a str, u32),
}

/// Parses a `D/faults` target, or `None`.
pub(crate) fn fault_path(target: &str) -> Option<FaultPath<'_>> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (ds, rest) = rest.split_once("/faults")?;
    if ds.is_empty() || ds.contains('/') {
        return None;
    }
    match rest {
        "" => Some(FaultPath::Collection(ds)),
        r => seq(r.strip_prefix('/')?).map(|n| FaultPath::Item(ds, n)),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FaultRequest {
    failpoint: String,
    target: FaultTarget,
    action: FaultAction,
    trigger: FaultTrigger,
    lifetime: FaultLifetime,
    #[serde(default)]
    cleanup: FaultCleanup,
    /// S2.13 PR-3: required when `target.service` is [`STORAGE_SERVICE`], refused otherwise.
    #[serde(default)]
    selector: Option<FaultSelector>,
}

/// The service whose failpoints (SEAM-05 §3.29 `io.w6.*`, `io.w7.*`) fire only on a selected write (S2.13 PR-3).
const STORAGE_SERVICE: &str = "nv-stx-storage";

#[derive(Debug, Serialize)]
struct FaultView {
    session_id: String,
    seq: u32,
    failpoint: String,
    target: FaultTarget,
    action: FaultAction,
    trigger: FaultTrigger,
    lifetime: FaultLifetime,
    cleanup: FaultCleanup,
    selector: Option<FaultSelector>,
    state: FaultState,
    armed_id: Option<u64>,
    expires_at: Option<Rfc3339Millis>,
    detail_code: Option<String>,
    hits: Option<u64>,
    card_disarm: Option<String>,
    created_at: Option<Rfc3339Millis>,
    removed_at: Option<Rfc3339Millis>,
}

fn fault_view(x: &DevFault) -> FaultView {
    FaultView {
        session_id: x.session.clone(),
        seq: x.seq,
        failpoint: x.failpoint.clone(),
        target: x.target.clone(),
        action: x.action.clone(),
        trigger: x.trigger.clone(),
        lifetime: x.lifetime,
        cleanup: x.cleanup,
        selector: x.selector.clone(),
        state: x.state,
        armed_id: x.armed_id,
        expires_at: x.expires_unix_ms.and_then(Rfc3339Millis::from_unix_millis),
        detail_code: x.detail_code.clone(),
        hits: x.hits,
        card_disarm: x.card_disarm.clone(),
        created_at: Rfc3339Millis::from_unix_millis(x.created_unix_ms),
        removed_at: x.removed_unix_ms.and_then(Rfc3339Millis::from_unix_millis),
    }
}

/// The card's `dev.faults.arm` body for request `r` at `seq`, or `None` when a member is out of its form or bounds:
/// the bounds are the wire type's own (`DevFaultArm::validate`, the card's check), never a second copy here. Whether
/// the failpoint, action and service are registered in the card's build is the card's decision at arming.
pub(crate) fn wire_arm(seq: NonZeroU32, r: &FaultRequest) -> Option<wire::DevFaultArm> {
    let action = match &r.action {
        FaultAction::Delay { ms } => wire::FaultAction::Delay { ms: *ms },
        FaultAction::Error { code } => wire::FaultAction::Error { code: code.clone() },
        FaultAction::KillProcess => wire::FaultAction::KillProcess,
        FaultAction::DropConnection => wire::FaultAction::DropConnection,
        FaultAction::ExhaustBudget { resource } => wire::FaultAction::ExhaustBudget {
            resource: resource.clone(),
        },
        FaultAction::WithholdDestination => wire::FaultAction::WithholdDestination,
        FaultAction::Reorder { window } => wire::FaultAction::Reorder { window: *window },
        FaultAction::Crash => wire::FaultAction::Crash,
    };
    let trigger = match &r.trigger {
        FaultTrigger::Always => wire::FaultTrigger::Always,
        FaultTrigger::Nth { n } => wire::FaultTrigger::Nth { n: *n },
        FaultTrigger::Probability(FaultProbability { p, seed }) => {
            wire::FaultTrigger::Probability {
                p: p.clone(),
                seed: seed_of(&serde_json::Value::String(seed.clone()))?,
            }
        }
        FaultTrigger::After { ms } => wire::FaultTrigger::After { ms: *ms },
    };
    let arm = wire::DevFaultArm {
        seq,
        failpoint: r.failpoint.clone(),
        target: wire::FaultTarget {
            node_id: NodeId::parse_text(&r.target.node_id).ok()?,
            service: r.target.service.clone(),
            instance: r.target.instance.clone(),
        },
        action,
        trigger,
        lifetime: wire::FaultLifetime {
            max_hits: r.lifetime.max_hits,
            expires_ms: r.lifetime.expires_ms,
        },
        cleanup: match r.cleanup {
            FaultCleanup::Auto => wire::FaultCleanup::Auto,
            FaultCleanup::OnSessionStop => wire::FaultCleanup::OnSessionStop,
        },
        // S2.13 PR-3: the selector travels unchanged; the card checks it against the point's process again
        selector: match &r.selector {
            Some(s) => Some(wire::FaultSelector {
                namespace_id: NamespaceId::parse_text(&s.namespace_id).ok()?,
                bucket_id: BucketId::parse_text(&s.bucket_id).ok()?,
                key_prefix: s.key_prefix.as_bytes().to_vec(),
            }),
            None => None,
        },
        critical_keys: Vec::new(),
    };
    arm.validate().ok().map(|()| arm)
}

/// The tombstone that makes room for one more of session `ds`'s faults: none below [`MAX_FAULTS`], else the oldest
/// terminal record's. `ERR_LIMIT_EXCEEDED` when none is terminal (the card may still hold every one of them).
pub(crate) fn fault_evictions(e: &Enrollment, ds: &str) -> Result<Vec<Rec>, ErrorCode> {
    let mine: Vec<&DevFault> = e.faults.iter().filter(|f| f.session == ds).collect();
    if mine.len() < MAX_FAULTS {
        return Ok(Vec::new());
    }
    let mut terminal: Vec<&&DevFault> = mine.iter().filter(|f| f.state.is_terminal()).collect();
    terminal.sort_by_key(|f| f.seq);
    let over = mine.len() + 1 - MAX_FAULTS;
    if terminal.len() < over {
        return Err(err::ERR_LIMIT_EXCEEDED);
    }
    Ok(terminal
        .into_iter()
        .take(over)
        .map(|f| {
            Rec::Fault(DevFault {
                evicted: true,
                ..(*f).clone()
            })
        })
        .collect())
}

/// What a relayed `dev.faults.*` call came back with.
enum Relayed {
    /// The card's 200 body.
    Answer(Vec<u8>),
    /// The card's refusal, or nothing was sent (no live channel, or it is busy): the card holds no new entry.
    Refused(ErrorCode),
    /// The request went out and no answer came back: the card may have applied it.
    Lost(ErrorCode),
}

/// Hands `call` to `node`'s live `nvcc/1` session and waits for the card's answer, at most the call's own TTL plus a
/// 1 s margin. The card runs its §3.12 checks (binding, delegation, mode and epoch) and decides; the console never
/// answers in its place. `dev.faults.*` and `dev.bundles.capture` relay through it.
async fn relay_fault(console: &Console, node: &str, call: super::channel::DevCall) -> Relayed {
    let ttl_ms = call.ttl_ms;
    let rx = match console.channels.send_dev(node, call) {
        Ok(rx) => rx,
        Err(code) => return Relayed::Refused(code),
    };
    // the session answers CON_REQUEST_EXPIRED at the TTL; the margin covers its timer, never a second wait
    let wait = std::time::Duration::from_millis(ttl_ms.saturating_add(1_000));
    match tokio::time::timeout(wait, rx).await {
        Ok(Ok(Ok(b))) => Relayed::Answer(b),
        Ok(Ok(Err(code))) if code == con::CON_REQUEST_EXPIRED => Relayed::Lost(code),
        Ok(Ok(Err(code))) => Relayed::Refused(code),
        Ok(Err(_)) => Relayed::Lost(con::CON_CHANNEL_DISCONNECTED),
        Err(_) => Relayed::Lost(con::CON_REQUEST_EXPIRED),
    }
}

/// The pinned development epoch of `node` in session `x`, or `None` (a `created` session pins none).
fn pinned_epoch(x: &DevSession, node: &str) -> Option<NonZeroU64> {
    x.development_epochs
        .iter()
        .find(|(n, _)| n == node)
        .and_then(|&(_, epoch)| NonZeroU64::new(epoch))
}

/// `POST /dev/v1/sessions/{ds}/faults` (S2.13 WP-D1-13): relays one fault to the card's `dev.faults.arm`; the card
/// decides.
///
/// 1. The body converts to the card's wire form and passes its bounds (else `ERR_MALFORMED_MESSAGE`).
/// 2. One batch: the caller's live session (else the concealed 404), its `faults` operation (else
///    `CON_ACTION_NOT_DELEGATED`), a target card it pinned at start (else `CON_TARGET_MISMATCH`), room under
///    [`MAX_FAULTS`] (a tombstone for the oldest terminal record, else `ERR_LIMIT_EXCEEDED`), the `requested` record
///    and its `con.dev_session.fault` audit record (action 91, op 1).
/// 3. `dev.faults.arm` over the card's live session with the pinned epoch and the operation key
///    `con-dev-fault-{ds}-{seq}`.
/// 4. The card's answer is stored while the record is still `requested`: its 200 `armed` (answered 201), its refusal
///    `refused` (the card's code answered unchanged), a lost answer `unknown`.
pub(crate) async fn create_fault(
    ds: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Ok(id) = DevSessionId::parse_text(ds) else {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    };
    let Some(req) = parse::<FaultRequest>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    // S2.13 PR-3 (nv-stx's SEAM-05 §3.29 condition 3): a storage point fires only on its selected bucket's writes, so
    // it needs a selector and every other point refuses one; refused here, before any record or relay, with the
    // code the card answers for the same body
    if (req.target.service == STORAGE_SERVICE) != req.selector.is_some() {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let Some(mut arm) = wire_arm(NonZeroU32::MIN, &req) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let node = arm.target.node_id;
    let node_text = node.to_text();
    let (c, ds1, by, now, card) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
        node_text.clone(),
    );
    let who = audit::admin(session);
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e
                .session(&ds1)
                .filter(|x| live(x, now) && x.created_by == by)
            else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if !permits(x, OP_FAULTS) {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            // Per SEAM-17 §3.18.6: the target "must be owned by the session", a card its start pinned
            let Some(epoch) = pinned_epoch(x, &card) else {
                return Err(con::CON_TARGET_MISMATCH);
            };
            let seq = e
                .fault_seqs
                .get(&ds1)
                .copied()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or(err::ERR_LIMIT_EXCEEDED)?;
            let mut recs = fault_evictions(e, &ds1)?;
            let rec = DevFault {
                session: ds1.clone(),
                seq,
                failpoint: req.failpoint,
                target: FaultTarget {
                    node_id: card,
                    ..req.target
                },
                action: req.action,
                trigger: req.trigger,
                lifetime: req.lifetime,
                cleanup: req.cleanup,
                selector: req.selector,
                state: FaultState::Requested,
                requested_by: by,
                created_unix_ms: now,
                armed_id: None,
                expires_unix_ms: None,
                detail_code: None,
                hits: None,
                card_disarm: None,
                removed_unix_ms: None,
                evicted: false,
            };
            let draft = audit::dev_fault(
                who,
                *id.as_bytes(),
                1,
                seq,
                &rec.failpoint,
                *node.as_bytes(),
            );
            let record = audit::record(e, c.store.console_id_bytes(), now, &draft)?;
            recs.push(Rec::Fault(rec.clone()));
            recs.push(record);
            Ok((recs, (rec, epoch)))
        })
    })
    .await;
    let (rec, epoch) = match done {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => return store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    };
    let Some(seq) = NonZeroU32::new(rec.seq) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    arm.seq = seq;
    let Ok(body) = arm.encode() else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let call = super::channel::DevCall {
        op: DEV_FAULTS_ARM_OP,
        principal: session.principal_id,
        dev_session_id: id,
        development_epoch: epoch,
        ttl_ms: DEV_FAULT_TTL_MS,
        body: Some(body),
        operation_key: Some(format!("con-dev-fault-{ds}-{seq}")),
    };
    let relayed = relay_fault(console, &node_text, call).await;
    let at = now_ms();
    let (next, refusal) = match relayed {
        Relayed::Answer(b) => match DevFaultArmed::decode(&b) {
            Ok(a) => (
                DevFault {
                    state: FaultState::Armed,
                    armed_id: Some(a.armed_id.get()),
                    expires_unix_ms: Some(at.saturating_add(a.expires_in_ms)),
                    ..rec
                },
                None,
            ),
            Err(_) => {
                tracing::warn!(f.node_id = %node_text, "console: the card's fault arm answer does not decode");
                let code = err::ERR_INTERNAL;
                (
                    DevFault {
                        state: FaultState::Unknown,
                        detail_code: code.name().map(str::to_owned),
                        ..rec
                    },
                    Some(code),
                )
            }
        },
        Relayed::Refused(code) => (
            DevFault {
                state: FaultState::Refused,
                detail_code: code.name().map(str::to_owned),
                ..rec
            },
            Some(code),
        ),
        Relayed::Lost(code) => (
            DevFault {
                state: FaultState::Unknown,
                detail_code: code.name().map(str::to_owned),
                ..rec
            },
            Some(code),
        ),
    };
    let c = Arc::clone(console);
    let stored = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            match e
                .faults
                .iter()
                .find(|f| f.session == next.session && f.seq == next.seq)
            {
                Some(cur) if cur.state == FaultState::Requested => {
                    let v = fault_view(&next);
                    Ok((vec![Rec::Fault(next)], v))
                }
                Some(cur) => Ok((Vec::new(), fault_view(cur))),
                None => Err(err::ERR_CONCEALED_NOT_FOUND),
            }
        })
    })
    .await;
    match (stored, refusal) {
        (Ok(Ok(v)), None) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.failpoint = %v.failpoint,
                f.node_id = %node_text,
                f.principal_id = %session.principal_id.to_text(),
                "console: development fault armed by the card"
            );
            json(201, &v)
        }
        (Ok(Ok(v)), Some(code)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.node_id = %node_text,
                f.code = code.get(),
                "console: development fault not armed, the card's answer relayed"
            );
            Answer::Problem(code, None)
        }
        (Ok(Err(e)), _) => store_answer(e, |code| Answer::Problem(code, None)),
        (Err(_), _) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/faults`.
pub(crate) fn faults(ds: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.session(ds).map(|_| {
            e.faults
                .iter()
                .filter(|f| f.session == ds)
                .map(fault_view)
                .collect::<Vec<_>>()
        })
    }) {
        Ok(Some(items)) => json(200, &Items { items }),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/faults/{seq}`.
pub(crate) fn fault(ds: &str, n: u32, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.faults
            .iter()
            .find(|f| f.session == ds && f.seq == n)
            .map(fault_view)
    }) {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// The card's disarm state as the view names it.
fn disarm_name(s: FaultDisarmState) -> &'static str {
    match s {
        FaultDisarmState::Disarmed => "disarmed",
        FaultDisarmState::Ended => "ended",
        FaultDisarmState::Absent => "absent",
    }
}

/// Relays the card's `dev.faults.disarm` of session `id`'s fault `seq` to `node` at `epoch` for `principal` (the
/// operation key `con-dev-fault-{ds}-{seq}-disarm`, so a repeat is the card's same answer): the card's answer, or the
/// code to answer (the card's refusal, a lost answer, or `ERR_INTERNAL` for an answer that does not decode).
/// [`remove_fault`] and the session stop ([`stop`]) relay through it.
async fn disarm_on_card(
    console: &Console,
    principal: nv_stx_types::id::PrincipalId,
    id: DevSessionId,
    seq: NonZeroU32,
    node: &str,
    epoch: NonZeroU64,
) -> Result<DevFaultDisarmed, ErrorCode> {
    let body = DevFaultDisarm {
        seq,
        critical_keys: Vec::new(),
    }
    .encode()
    .map_err(|_| err::ERR_INTERNAL)?;
    let call = super::channel::DevCall {
        op: DEV_FAULTS_DISARM_OP,
        principal,
        dev_session_id: id,
        development_epoch: epoch,
        ttl_ms: DEV_FAULT_TTL_MS,
        body: Some(body),
        operation_key: Some(format!("con-dev-fault-{}-{seq}-disarm", id.to_text())),
    };
    match relay_fault(console, node, call).await {
        Relayed::Answer(b) => DevFaultDisarmed::decode(&b).map_err(|_| {
            tracing::warn!(f.node_id = %node, "console: the card's fault disarm answer does not decode");
            err::ERR_INTERNAL
        }),
        Relayed::Refused(code) | Relayed::Lost(code) => Err(code),
    }
}

/// `cur` as the card's disarm `answer` at `at` leaves it: `removed`, with the card's hit count and disarm state.
fn disarmed(cur: &DevFault, answer: &DevFaultDisarmed, at: u64) -> DevFault {
    DevFault {
        state: FaultState::Removed,
        hits: Some(answer.hits),
        card_disarm: Some(disarm_name(answer.state).to_owned()),
        removed_unix_ms: Some(at),
        ..cur.clone()
    }
}

/// What [`remove_fault`]'s first batch decided.
enum RemoveStep {
    /// Answer this record (already removed, or removed here: the card never armed it).
    Done(DevFault),
    /// Relay `dev.faults.disarm` at this epoch.
    Relay(DevFault, NonZeroU64),
}

/// `DELETE /dev/v1/sessions/{ds}/faults/{seq}` (S2.13 WP-D1-13; no body): relays the card's `dev.faults.disarm`.
///
/// One batch first: the caller's live session and the record (else the concealed 404). A `removed` record is a repeat,
/// answered unchanged with nothing written. A `refused` one was never armed: it becomes `removed` here with its
/// `con.dev_session.fault` audit record (action 92, op 2). A `requested` one still has its arm in flight
/// (`ERR_FAILED_PREREQUISITE`). Otherwise the audit record is written and `dev.faults.disarm` goes to the card at the
/// pinned epoch: its 200 makes the record `removed` with the card's hit count and disarm state; its refusal is answered
/// unchanged and the record stays as it was.
pub(crate) async fn remove_fault(
    ds: &str,
    n: u32,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    if !body.is_empty() {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let (Ok(id), Some(seq)) = (DevSessionId::parse_text(ds), NonZeroU32::new(n)) else {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    };
    let (c, ds1, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let who = audit::admin(session);
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e
                .session(&ds1)
                .filter(|x| live(x, now) && x.created_by == by)
            else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            let Some(f) = e.faults.iter().find(|f| f.session == ds1 && f.seq == n) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if f.state == FaultState::Removed {
                return Ok((Vec::new(), RemoveStep::Done(f.clone())));
            }
            if f.state == FaultState::Requested {
                return Err(err::ERR_FAILED_PREREQUISITE);
            }
            let node = NodeId::parse_text(&f.target.node_id).map_err(|_| err::ERR_INTERNAL)?;
            let draft = audit::dev_fault(
                who,
                *id.as_bytes(),
                2,
                f.seq,
                &f.failpoint,
                *node.as_bytes(),
            );
            let record = audit::record(e, c.store.console_id_bytes(), now, &draft)?;
            if f.state == FaultState::Refused {
                let rec = DevFault {
                    state: FaultState::Removed,
                    removed_unix_ms: Some(now),
                    ..f.clone()
                };
                return Ok((vec![Rec::Fault(rec.clone()), record], RemoveStep::Done(rec)));
            }
            let epoch = pinned_epoch(x, &f.target.node_id).ok_or(con::CON_TARGET_MISMATCH)?;
            Ok((vec![record], RemoveStep::Relay(f.clone(), epoch)))
        })
    })
    .await;
    let (f, epoch) = match done {
        Ok(Ok(RemoveStep::Done(v))) => return json(200, &fault_view(&v)),
        Ok(Ok(RemoveStep::Relay(f, epoch))) => (f, epoch),
        Ok(Err(e)) => return store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    };
    let node = f.target.node_id.clone();
    let answer = match disarm_on_card(console, session.principal_id, id, seq, &node, epoch).await {
        Ok(d) => d,
        Err(code) => {
            tracing::info!(
                f.dev_session_id = %ds,
                f.seq = n,
                f.node_id = %node,
                f.code = code.get(),
                "console: development fault not disarmed, the card's answer relayed"
            );
            return Answer::Problem(code, None);
        }
    };
    let (c, at) = (Arc::clone(console), now_ms());
    let stored = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(cur) = e
                .faults
                .iter()
                .find(|x| x.session == f.session && x.seq == f.seq)
            else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if cur.state == FaultState::Removed {
                return Ok((Vec::new(), fault_view(cur)));
            }
            let rec = disarmed(cur, &answer, at);
            let v = fault_view(&rec);
            Ok((vec![Rec::Fault(rec)], v))
        })
    })
    .await;
    match stored {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.node_id = %node,
                f.hits = v.hits.unwrap_or(0),
                f.principal_id = %session.principal_id.to_text(),
                "console: development fault disarmed by the card"
            );
            json(200, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// A `D/artifacts` path under `/dev/v1/sessions/{ds}`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ArtifactPath<'a> {
    /// `…/artifacts`.
    Collection(&'a str),
    /// `…/artifacts/{artifact_digest}`.
    Item(&'a str, &'a str),
}

/// Parses a `D/artifacts` target, or `None`.
pub(crate) fn artifact_path(target: &str) -> Option<ArtifactPath<'_>> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (ds, rest) = rest.split_once("/artifacts")?;
    if ds.is_empty() || ds.contains('/') {
        return None;
    }
    match rest {
        "" => Some(ArtifactPath::Collection(ds)),
        r => r
            .strip_prefix('/')
            .filter(|d| canonical_artifact_digest(d))
            .map(|d| ArtifactPath::Item(ds, d)),
    }
}

/// An artifact digest in its one canonical text form, `sha256:` plus 64 lowercase hex (SEAM-02 §3.16, SEAM-19
/// §3.14: `ArtifactDigest`'s `FromStr`, which `nv-stx-package` and the runner's serde form produce).
fn canonical_artifact_digest(d: &str) -> bool {
    d.parse::<ArtifactDigest>().is_ok()
}

/// A SHA-256 in lowercase hex (the source and symbol digests).
fn valid_digest(d: &str) -> bool {
    d.len() == 64
        && d.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactRequest {
    artifact_digest: String,
    package: String,
    #[serde(default)]
    source_digest: Option<String>,
    target: String,
    abi: String,
    #[serde(default)]
    symbol_digest: Option<String>,
    #[serde(default)]
    build_seq: Option<u32>,
}

#[derive(Debug, Serialize)]
struct ArtifactView {
    session_id: String,
    artifact_digest: String,
    package: String,
    source_digest: Option<String>,
    target: String,
    abi: String,
    symbol_digest: Option<String>,
    build_seq: Option<u32>,
    /// Always `not_required_development` (SEAM-23 §3.20.1).
    signature_status: &'static str,
    /// Always `unverified` (SEAM-23 §3.20.1).
    provenance_status: &'static str,
    created_at: Option<Rfc3339Millis>,
}

fn artifact_view(x: &DevArtifact) -> ArtifactView {
    ArtifactView {
        session_id: x.session.clone(),
        artifact_digest: x.artifact_digest.clone(),
        package: x.package.clone(),
        source_digest: x.source_digest.clone(),
        target: x.target.clone(),
        abi: x.abi.clone(),
        symbol_digest: x.symbol_digest.clone(),
        build_seq: x.build_seq,
        signature_status: "not_required_development",
        provenance_status: "unverified",
        created_at: Rfc3339Millis::from_unix_millis(x.created_unix_ms),
    }
}

/// `POST /dev/v1/sessions/{ds}/artifacts`.
pub(crate) async fn create_artifact(
    ds: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Some(req) = parse::<ArtifactRequest>(body).filter(|r| {
        canonical_artifact_digest(&r.artifact_digest)
            && valid_package(&r.package)
            && r.source_digest.as_deref().is_none_or(valid_digest)
            && r.symbol_digest.as_deref().is_none_or(valid_digest)
            && valid_action(&r.target)
            && valid_action(&r.abi)
    }) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let (c, ds, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let who = audit::admin(session);
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| live(x, now)) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if !permits(x, OP_ARTIFACTS) {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            // a repeated digest answers the first record
            if let Some(a) = e
                .artifacts
                .iter()
                .find(|a| a.session == ds && a.artifact_digest == req.artifact_digest)
            {
                return Ok((Vec::new(), (200, artifact_view(a))));
            }
            if e.artifacts.iter().filter(|a| a.session == ds).count() >= MAX_ARTIFACTS {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let mut recs = Vec::with_capacity(2);
            if let Some(n) = req.build_seq {
                let Some(b) = e.builds.iter().find(|b| b.session == ds && b.seq == n) else {
                    return Err(err::ERR_CONCEALED_NOT_FOUND);
                };
                match &b.artifact_digest {
                    Some(d) if *d != req.artifact_digest => return Err(err::ERR_REVISION_CONFLICT),
                    Some(_) => {}
                    None => recs.push(Rec::Build(DevBuild {
                        artifact_digest: Some(req.artifact_digest.clone()),
                        ..b.clone()
                    })),
                }
            }
            let rec = DevArtifact {
                session: ds.clone(),
                artifact_digest: req.artifact_digest,
                package: req.package,
                source_digest: req.source_digest,
                target: req.target,
                abi: req.abi,
                symbol_digest: req.symbol_digest,
                build_seq: req.build_seq,
                recorded_by: by,
                created_unix_ms: now,
            };
            let answer = artifact_view(&rec);
            let record = op_record(
                e,
                &c,
                now,
                who,
                &ds,
                OP_ARTIFACT,
                None,
                Some(&rec.artifact_digest),
            )?;
            recs.push(Rec::Artifact(rec));
            recs.push(record);
            Ok((recs, (201, answer)))
        })
    })
    .await;
    match done {
        Ok(Ok((status, v))) => {
            if status == 201 {
                tracing::info!(
                    f.dev_session_id = %v.session_id,
                    f.artifact_digest = %v.artifact_digest,
                    f.principal_id = %session.principal_id.to_text(),
                    "console: development artifact recorded"
                );
            }
            json(status, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/artifacts`.
pub(crate) fn artifacts(ds: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.session(ds).map(|_| {
            e.artifacts
                .iter()
                .filter(|a| a.session == ds)
                .map(artifact_view)
                .collect::<Vec<_>>()
        })
    }) {
        Ok(Some(items)) => json(200, &Items { items }),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/artifacts/{artifact_digest}`.
pub(crate) fn artifact(ds: &str, digest: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.artifacts
            .iter()
            .find(|a| a.session == ds && a.artifact_digest == digest)
            .map(artifact_view)
    }) {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// Parses a `D/bundles` target: `(ds, None)` for the collection, `(ds, Some(seq))` for one bundle.
pub(crate) fn bundle_path(target: &str) -> Option<(&str, Option<u32>)> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (ds, rest) = rest.split_once("/bundles")?;
    if ds.is_empty() || ds.contains('/') {
        return None;
    }
    match rest {
        "" => Some((ds, None)),
        r => r.strip_prefix('/').and_then(seq).map(|n| (ds, Some(n))),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleRequest {
    label: String,
    #[serde(default)]
    cards: Option<Vec<String>>,
    #[serde(default)]
    artifact_digests: Vec<String>,
    /// The caller's (or its runner's) workload order and seed (S2.13 EX-D1-10); absent or `null` leaves the document's
    /// `workload` `null`. Optional, so a create body without it is accepted as before.
    #[serde(default)]
    workload: Option<BundleWorkloadRequest>,
    /// The fixtures the caller's workload used, each a bounded name and a digest; absent or `null` leaves the
    /// document's `fixtures` empty.
    #[serde(default)]
    fixtures: Option<Vec<BundleFixtureRequest>>,
}

/// A create's `workload`: the scenario paths in the order they ran (1-[`MAX_BUNDLE_WORKLOAD`], each [`valid_scenario`])
/// and the seed in its one wire form ([`seed_of`]). IDs and a decimal seed only: no free text reaches the document.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleWorkloadRequest {
    order: Vec<String>,
    /// Read raw, so that any other form is the field problem `workload.seed`.
    seed: serde_json::Value,
}

/// One of a create's `fixtures`: a name (the label rule, [`valid_action`]) and the fixture's canonical
/// `sha256:` digest ([`canonical_artifact_digest`]).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleFixtureRequest {
    name: String,
    digest: String,
}

/// A create's workload steps and fixtures, at most each.
const MAX_BUNDLE_WORKLOAD: usize = 64;
const MAX_BUNDLE_FIXTURES: usize = 64;

/// The caller-supplied part of a bundle's document, checked: `(order, seed)` and `(name, digest)` pairs.
#[derive(Clone, Debug, Default)]
struct BundleInputs {
    workload: Option<(Vec<String>, u64)>,
    fixtures: Vec<(String, String)>,
}

/// Checks a create's optional `workload` and `fixtures` (S2.13 EX-D1-10): bounded ASCII IDs, canonical digests and a
/// decimal seed only, and none shaped like a secret (the export gate's rule, [`secret_shaped`]), so no free-form or
/// secret value can reach the document. The first member refused, as a field problem (`MGT_FIELD_INVALID`).
fn bundle_inputs(req: &BundleRequest) -> Result<BundleInputs, Answer> {
    let bad = |field: &str, pointer: String, constraint: &str| {
        Err(super::field_invalid(field, pointer, constraint))
    };
    let workload = match &req.workload {
        None => None,
        Some(w) => {
            if w.order.is_empty() || w.order.len() > MAX_BUNDLE_WORKLOAD {
                return bad(
                    "workload.order",
                    "/workload/order".to_owned(),
                    "1-64 scenario paths",
                );
            }
            for (i, s) in w.order.iter().enumerate() {
                if !valid_scenario(s) || secret_shaped(s) {
                    return bad(
                        "workload.order",
                        format!("/workload/order/{i}"),
                        "a scenario path <code>/<scenario>: 1-128 bytes of [a-z0-9._/-], never shaped like a secret",
                    );
                }
            }
            let Some(seed) = seed_of(&w.seed) else {
                return bad(
                    "workload.seed",
                    "/workload/seed".to_owned(),
                    "a decimal string: 0, or digits without a leading zero, no sign, at most 18446744073709551615",
                );
            };
            Some((w.order.clone(), seed))
        }
    };
    let fixtures = req.fixtures.as_deref().unwrap_or_default();
    if fixtures.len() > MAX_BUNDLE_FIXTURES {
        return bad("fixtures", "/fixtures".to_owned(), "at most 64 fixtures");
    }
    let mut out: Vec<(String, String)> = Vec::with_capacity(fixtures.len());
    for (i, f) in fixtures.iter().enumerate() {
        if !valid_action(&f.name) || secret_shaped(&f.name) || out.iter().any(|(n, _)| *n == f.name)
        {
            return bad(
                "fixtures.name",
                format!("/fixtures/{i}/name"),
                "1-64 bytes of [a-z0-9._-], distinct, never shaped like a secret",
            );
        }
        if !canonical_artifact_digest(&f.digest) {
            return bad(
                "fixtures.digest",
                format!("/fixtures/{i}/digest"),
                "sha256: and 64 lowercase hex digits",
            );
        }
        out.push((f.name.clone(), f.digest.clone()));
    }
    Ok(BundleInputs {
        workload,
        fixtures: out,
    })
}

#[derive(Debug, Serialize)]
struct BundleView {
    session_id: String,
    seq: u32,
    label: String,
    cards: Vec<String>,
    artifact_digests: Vec<String>,
    /// Always `crash_consistent` until real quiescing exists (SEAM-17 §3.18.6).
    consistency: &'static str,
    state: BundleState,
    /// `sha256:` and the lowercase hex SHA-256 of the document's RFC 8785 JCS text, once `captured`.
    bundle_digest: Option<String>,
    /// A `failed` bundle's code name.
    detail_code: Option<String>,
    created_at: Option<Rfc3339Millis>,
    captured_at: Option<Rfc3339Millis>,
    /// The captured `nv-stx.repro-bundle.v1` document: on the create answer and the detail only, and only once
    /// `captured` (never in the list, which stays small).
    #[serde(skip_serializing_if = "Option::is_none")]
    document: Option<serde_json::Value>,
}

/// The list form of a bundle: no document.
fn bundle_view(x: &DevBundle) -> BundleView {
    BundleView {
        session_id: x.session.clone(),
        seq: x.seq,
        label: x.label.clone(),
        cards: x.cards.clone(),
        artifact_digests: x.artifact_digests.clone(),
        consistency: "crash_consistent",
        state: x.state,
        bundle_digest: x.bundle_digest.clone(),
        detail_code: x.detail_code.clone(),
        created_at: Rfc3339Millis::from_unix_millis(x.created_unix_ms),
        captured_at: x.captured_unix_ms.and_then(Rfc3339Millis::from_unix_millis),
        document: None,
    }
}

/// The create answer's and the detail's form of a bundle: the list form plus the captured document.
///
/// The stored document passes the CT-TEL-04 canary scan ([`secret_in_document`]) before it is served: one a pre-scan
/// console stored with a secret-shaped string is answered without its `document`, the value never echoed (S2.13 M1).
fn bundle_detail(x: &DevBundle) -> BundleView {
    BundleView {
        document: x
            .document
            .as_deref()
            .and_then(|t| serde_json::from_str(t).ok())
            .filter(|v| !secret_in_document(v, None)),
        ..bundle_view(x)
    }
}

/// The TTL of a `dev.bundles.capture` (keys 12 and 14.7): a read, so the read TTL, well inside the console's 10 s HTTP
/// deadline (`super::REQUEST_DEADLINE`) with the relay's 1 s margin.
const DEV_BUNDLE_TTL_MS: u64 = 5_000;
/// The largest captured document, its JCS text in bytes (XO ruling OQ5: inline only; the export answers these bytes):
/// the record carrying it must fit the journal's 64 KiB frame.
const MAX_BUNDLE_DOCUMENT: usize = 48 * 1024;
/// The document's `schema` member.
const REPRO_BUNDLE_SCHEMA: &str = "nv-stx.repro-bundle.v1";

/// What an `active` session's bundle create reads for its capture in the create's own transaction: each bundle card
/// with the epoch the session's start pinned (in the bundle's card order), the bundle's artifact records and the
/// session's fault records; each bundle card's console device labels (the registry's selection labels, by node), and
/// the create's checked workload and fixtures.
struct BundleCapture {
    pins: Vec<(String, NonZeroU64)>,
    artifacts: Vec<DevArtifact>,
    faults: Vec<DevFault>,
    labels: Vec<(String, std::collections::BTreeMap<String, String>)>,
    inputs: BundleInputs,
}

/// The document's `dev_limitations` (EX-D1-14), in the registered vocabulary of SEAM-01 §3.20
/// (`schemas/evidence/run-record.v1.schema.json`): every capture is a development-mode one of unsigned development
/// artifacts with no real quiescing, and a bundle of one card is a single-card capture.
fn bundle_limitations(cards: usize) -> Vec<&'static str> {
    let mut out = vec![
        "development-mode",
        "unsigned-development",
        "crash-consistency-only",
    ];
    if cards == 1 {
        out.push("single-card");
    }
    out
}

/// Whether a captured document holds a string (a value, or a member name) shaped like a secret (SEAM-18 CT-TEL-04, the
/// export gate of EX-D1-15): nv-stx-mgmt-api's [`secret_shaped`] rule (an `nvx1` token prefix, PEM armour, or 43 or
/// more bytes of base64 alphabet only), the rule a revoke reason and nv-stxctl's argument guard already apply. The one
/// exemption is the bare SHA-256 hex the document's `source_digest` and `symbol_digest` carry by schema: exactly 64
/// lowercase hex digits under exactly those member names.
fn secret_in_document(v: &serde_json::Value, member: Option<&str>) -> bool {
    use serde_json::Value;
    match v {
        Value::String(s) => {
            let hex_digest =
                matches!(member, Some("source_digest" | "symbol_digest")) && valid_digest(s);
            !hex_digest && secret_shaped(s)
        }
        Value::Array(xs) => xs.iter().any(|x| secret_in_document(x, None)),
        Value::Object(m) => m
            .iter()
            .any(|(k, x)| secret_shaped(k) || secret_in_document(x, Some(k))),
        _ => false,
    }
}

/// The canary scan's refusal, at the settle and at the export alike: 422 `MGT_FIELD_INVALID` on `/document`, never
/// echoing the value.
fn secret_refusal() -> Answer {
    super::field_invalid(
        "document",
        "/document".to_owned(),
        "no string shaped like a secret (an nvx1 token, PEM armour, or 43 or more bytes of base64 alphabet only)",
    )
}

/// Every JSON number in `v` as its decimal string (the document's u64 rule: a JCS number is a double and would round
/// a u64 above 2^53).
fn decimal_strings(v: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Number(n) => Value::String(n.to_string()),
        Value::Array(xs) => Value::Array(xs.into_iter().map(decimal_strings).collect()),
        Value::Object(m) => Value::Object(
            m.into_iter()
                .map(|(k, x)| (k, decimal_strings(x)))
                .collect(),
        ),
        x => x,
    }
}

/// The `nv-stx.repro-bundle.v1` document (`schemas/records/mgmt/repro-bundle.v1.schema.json`) of bundle `rec`, from
/// typed values only: IDs, digests, counters as decimal strings, the cards' bounded ASCII facts and state words, and
/// the console's own artifact and fault records (never a fault's selector, which names a key prefix). No principal,
/// token, key or password and no free-form card text can reach it (SEAM-18 CT-TEL-04). `got` is each card's
/// contribution in `cap.pins` order.
///
/// S2.13 EX-D1-10 and EX-D1-14 content:
/// - each card's `labels`: its console device labels (the registry's bounded selection labels; `{}` when none);
/// - `seeds`: the trigger seed of each fault a card reports armed whose console definition is a `probability` trigger;
/// - `workload` (`{order, seed}`) and `fixtures` (`[{name, digest}]`): the create's checked caller values, else `null`
///   and `[]`;
/// - `signature_bypass` (every development artifact is `not_required_development` and `unverified`),
///   `dev_limitations` ([`bundle_limitations`]) and `restore: "unsupported_feature"` (restore is not built).
///
/// Still empty or `null`, with the reason: `grants` (q78 retired grants); `traces` (the console keeps no `D/traces`
/// record: the trace query is a planned route); each card's `storage` (neither the console's registry nor the card's
/// `dev.bundles.capture` contribution carries the storage attachment or its qualification label, OQ4); `outcome` (no
/// run outcome is linked to a bundle).
fn bundle_document(
    rec: &DevBundle,
    cap: &BundleCapture,
    got: &[(String, wire::DevBundleContribution)],
) -> serde_json::Value {
    use serde_json::{Value, json};
    let cards: Vec<Value> = got
        .iter()
        .map(|(node, x)| {
            let p = &x.platform;
            let labels = cap
                .labels
                .iter()
                .find(|(n, _)| n == node)
                .map(|(_, l)| l.clone())
                .unwrap_or_default();
            json!({
                "node_id": node,
                "labels": labels,
                "loaded_core": x.loaded_core.as_ref().map(ToString::to_string),
                "core_generation": x.core_generation.to_string(),
                "platform": {
                    "card_slug": p.card_slug,
                    "part_number": p.part_number,
                    "psid": p.psid,
                    "firmware": p.firmware,
                    "bsp": p.bsp,
                    "doca": p.doca,
                    "kernel": p.kernel,
                    "execution_mode": p.execution_mode,
                    "bom_digest": format!("sha256:{}", hex(&p.bom_digest)),
                },
                "storage": Value::Null,
            })
        })
        .collect();
    let config_generations: Vec<Value> = got
        .iter()
        .flat_map(|(node, x)| {
            x.installed.iter().map(move |i| {
                json!({
                    "node_id": node,
                    "instance": i.instance,
                    "artifact_digest": i.artifact.to_string(),
                    "generation": i.generation.to_string(),
                    "state": i.state,
                })
            })
        })
        .collect();
    let faults: Vec<Value> = got
        .iter()
        .flat_map(|(node, x)| {
            x.faults.iter().map(move |f| {
                let definition = cap.faults.iter().find(|d| d.seq == f.seq.get()).map(|d| {
                    decimal_strings(json!({
                        "target": d.target,
                        "action": d.action,
                        "trigger": d.trigger,
                        "lifetime": d.lifetime,
                        "cleanup": d.cleanup,
                    }))
                });
                json!({
                    "node_id": node,
                    "seq": f.seq.get(),
                    "failpoint": f.failpoint,
                    "hits": f.hits.to_string(),
                    "definition": definition,
                })
            })
        })
        .collect();
    let artifacts: Vec<Value> = rec
        .artifact_digests
        .iter()
        .filter_map(|d| cap.artifacts.iter().find(|a| a.artifact_digest == *d))
        .map(|a| {
            json!({
                "artifact_digest": a.artifact_digest,
                "package": a.package,
                "source_digest": a.source_digest,
                "symbol_digest": a.symbol_digest,
                "target": a.target,
                "abi": a.abi,
                "build_seq": a.build_seq,
                "signature_status": "not_required_development",
                "provenance_status": "unverified",
            })
        })
        .collect();
    let development_epochs: Vec<Value> = cap
        .pins
        .iter()
        .map(|(node, e)| json!({"node_id": node, "development_epoch": e.get().to_string()}))
        .collect();
    // the seed of each armed fault with a seeded trigger: the card reports it armed, the console's record holds it
    let seeds: Vec<Value> = got
        .iter()
        .flat_map(|(node, x)| {
            x.faults.iter().filter_map(move |f| {
                cap.faults
                    .iter()
                    .find(|d| d.seq == f.seq.get())
                    .and_then(|d| match &d.trigger {
                        FaultTrigger::Probability(p) => Some(json!({
                            "node_id": node,
                            "fault_seq": f.seq.get(),
                            "seed": p.seed,
                        })),
                        _ => None,
                    })
            })
        })
        .collect();
    let workload = cap.inputs.workload.as_ref().map_or(
        Value::Null,
        |(order, seed)| json!({"order": order, "seed": seed.to_string()}),
    );
    let fixtures: Vec<Value> = cap
        .inputs
        .fixtures
        .iter()
        .map(|(name, digest)| json!({"name": name, "digest": digest}))
        .collect();
    json!({
        "schema": REPRO_BUNDLE_SCHEMA,
        "bundle_id": rec.seq,
        "session_id": rec.session,
        "cards": cards,
        "artifacts": artifacts,
        "config_generations": config_generations,
        "fixtures": fixtures,
        "workload": workload,
        "seeds": seeds,
        "signature_bypass": {
            "signature_status": "not_required_development",
            "provenance_status": "unverified",
        },
        "dev_limitations": bundle_limitations(rec.cards.len()),
        "restore": "unsupported_feature",
        "faults": faults,
        "development_epochs": development_epochs,
        "grants": [],
        "traces": [],
        "capture_classification": {
            "class": "dev-bundle-metadata",
            "contents": [],
            "may_contain_secrets": false,
        },
        "consistency": "crash_consistent",
        "outcome": Value::Null,
        "created_at": Rfc3339Millis::from_unix_millis(rec.created_unix_ms),
    })
}

/// The settled form of the `requested` bundle `rec` once its cards answered: `captured` with the document and its
/// digest, or `failed` with the first failing card's (or the console's) code, which is also the answer's.
fn settle_bundle(
    rec: DevBundle,
    cap: &BundleCapture,
    got: &[(String, wire::DevBundleContribution)],
    failure: Option<(String, ErrorCode)>,
) -> (DevBundle, Option<(String, ErrorCode)>) {
    let failed = |rec: DevBundle, node: String, code: ErrorCode| {
        (
            DevBundle {
                state: BundleState::Failed,
                detail_code: code.name().map(str::to_owned),
                ..rec
            },
            Some((node, code)),
        )
    };
    if let Some((node, code)) = failure {
        return failed(rec, node, code);
    }
    let all = rec.cards.join(",");
    let doc = bundle_document(&rec, cap, got);
    let Some(jcs) = serde_json::to_vec(&doc)
        .ok()
        .and_then(|b| nv_stx_mgmt_api::jcs::canonicalize(&b).ok())
        .and_then(|b| String::from_utf8(b).ok())
    else {
        tracing::warn!(f.dev_session_id = %rec.session, f.seq = rec.seq, "console: the bundle document has no JCS form");
        return failed(rec, all, err::ERR_INTERNAL);
    };
    // the CT-TEL-04 canary scan over the exact bytes that would be stored (the export's gate, run at the settle too):
    // a secret-shaped string settles the bundle `failed` with no document, so no stored document is ever unscanned
    if serde_json::from_str::<serde_json::Value>(&jcs)
        .map_or(true, |v| secret_in_document(&v, None))
    {
        // the value is never logged or answered: only that the gate refused
        tracing::warn!(
            f.dev_session_id = %rec.session,
            f.seq = rec.seq,
            "console: the bundle capture's canary scan found a secret-shaped string; no document stored"
        );
        return failed(rec, all, mgt::MGT_FIELD_INVALID);
    }
    if jcs.len() > MAX_BUNDLE_DOCUMENT {
        tracing::warn!(
            f.dev_session_id = %rec.session,
            f.seq = rec.seq,
            f.size = jcs.len(),
            "console: the bundle document is over its 48 KiB bound"
        );
        return failed(rec, all, err::ERR_LIMIT_EXCEEDED);
    }
    let captured = DevBundle {
        state: BundleState::Captured,
        bundle_digest: Some(format!(
            "sha256:{}",
            hex(digest(&SHA256, jcs.as_bytes()).as_ref())
        )),
        document: Some(jcs),
        captured_unix_ms: Some(now_ms()),
        ..rec.clone()
    };
    // the record carries the document as an escaped JSON string: it must still fit one journal frame
    if serde_json::to_vec(&captured).map_or(true, |b| b.len() > nv_stx_journal::frame::MAX_PAYLOAD)
    {
        return failed(rec, all, err::ERR_LIMIT_EXCEEDED);
    }
    (captured, None)
}

/// `POST /dev/v1/sessions/{ds}/bundles` (SEAM-17 §3.18.5-§3.18.6; S2.13 PR-4 slice 1).
///
/// 1. The body: a label, optional distinct cards (1..=16) and distinct canonical artifact digests (else
///    `ERR_MALFORMED_MESSAGE`), and the optional `workload` and `fixtures` the document carries (S2.13 EX-D1-10;
///    [`bundle_inputs`], else 422 `MGT_FIELD_INVALID` naming the member), all before anything is read or written.
/// 2. One batch, refused with nothing written: a live session (else the concealed 404), its `bundles` operation (else
///    `CON_ACTION_NOT_DELEGATED`), cards the session pinned (else `CON_TARGET_MISMATCH`; in an `active` session every
///    bundle card must carry its start's pin), recorded artifacts (else the concealed 404), room under
///    [`MAX_BUNDLES`] (else `ERR_LIMIT_EXCEEDED`); then the `requested` record and its `con.dev_session.operation`
///    record (op 6, audit code 68).
/// 3. A `created` session ends there: 201 `requested`, no card asked (XO OQ6).
/// 4. An `active` session asks every bundle card concurrently for `dev.bundles.capture` (a read: no body, no operation
///    key, no card audit; [`DEV_BUNDLE_TTL_MS`]) at its pinned epoch. All answer with a contribution at that epoch:
///    the document is built ([`bundle_document`]), JCS'd and digested, and the record settles `captured` (201 with the
///    document). Otherwise it settles `failed` with the first failing card's code, which is answered unchanged: the
///    card's refusal, no live channel `CON_CHANNEL_DISCONNECTED`, a lost answer `CON_REQUEST_EXPIRED` (safe: the card
///    op is a read, so no `unknown` state exists and a retry is a new bundle), an answer that does not decode or is
///    at another epoch `ERR_INTERNAL`, a document over [`MAX_BUNDLE_DOCUMENT`] `ERR_LIMIT_EXCEEDED`, a document the
///    CT-TEL-04 canary scan refuses ([`secret_in_document`], the export's gate) the export's 422 `MGT_FIELD_INVALID`
///    on `/document`, with no document stored.
/// 5. The settle is a second transaction, written only while the record is still `requested`, with its own
///    `con.dev_session.operation` record (op 6 bundle, audit code 145 `dev.sessions.bundles.capture`): the bundle's
///    seq, and its `bundle_digest` when it settled `captured`; a `failed` settle's record is outcome `Failed` with the
///    settle's code and no digest (never a digest of refused bytes).
///    Not `tel.capture.created` (0x000C0004): that kind's details are a card core-dump capture's (XO ruling (A),
///    20 November 2026).
#[allow(clippy::too_many_lines)]
pub(crate) async fn create_bundle(
    ds: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let malformed = || Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    let Some(req) = parse::<BundleRequest>(body) else {
        return malformed();
    };
    let cards = match &req.cards {
        None => None,
        Some(cs) => {
            let mut out = Vec::with_capacity(cs.len());
            for c in cs {
                let Ok(n) = NodeId::parse_text(c) else {
                    return malformed();
                };
                if out.contains(&n.to_text()) {
                    return malformed();
                }
                out.push(n.to_text());
            }
            Some(out)
        }
    };
    let mut digests = req.artifact_digests.clone();
    digests.sort_unstable();
    digests.dedup();
    if !valid_action(&req.label)
        || cards
            .as_ref()
            .is_some_and(|c| c.is_empty() || c.len() > MAX_CARDS)
        || digests.len() != req.artifact_digests.len()
        || req.artifact_digests.len() > MAX_ARTIFACTS
        || !req
            .artifact_digests
            .iter()
            .all(|d| canonical_artifact_digest(d))
    {
        return malformed();
    }
    let inputs = match bundle_inputs(&req) {
        Ok(x) => x,
        Err(refused) => return refused,
    };
    let (c, ds, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let who = audit::admin(session);
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| live(x, now)) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if !permits(x, OP_BUNDLES) {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            let cards = cards.unwrap_or_else(|| x.cards.clone());
            // target confinement: only the session's cards and its recorded artifacts
            if !cards.iter().all(|n| x.cards.contains(n)) {
                return Err(con::CON_TARGET_MISMATCH);
            }
            if !req.artifact_digests.iter().all(|d| {
                e.artifacts
                    .iter()
                    .any(|a| a.session == ds && a.artifact_digest == *d)
            }) {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            }
            // an active session captures: every bundle card carries the epoch its start pinned (a created one pins
            // none and captures nothing, XO OQ6)
            let capture = if x.state == DevSessionState::Active {
                let pins = cards
                    .iter()
                    .map(|n| pinned_epoch(x, n).map(|epoch| (n.clone(), epoch)))
                    .collect::<Option<Vec<_>>>()
                    .ok_or(con::CON_TARGET_MISMATCH)?;
                Some(BundleCapture {
                    pins,
                    artifacts: e
                        .artifacts
                        .iter()
                        .filter(|a| {
                            a.session == ds && req.artifact_digests.contains(&a.artifact_digest)
                        })
                        .cloned()
                        .collect(),
                    faults: e
                        .faults
                        .iter()
                        .filter(|f| f.session == ds)
                        .cloned()
                        .collect(),
                    labels: cards
                        .iter()
                        .map(|n| {
                            let labels = e.device(n).map(|d| d.labels.clone()).unwrap_or_default();
                            (n.clone(), labels)
                        })
                        .collect(),
                    inputs: inputs.clone(),
                })
            } else {
                None
            };
            let n = e.bundles.iter().filter(|b| b.session == ds).count();
            if n >= MAX_BUNDLES {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let rec = DevBundle {
                session: ds.clone(),
                seq: u32::try_from(n + 1).map_err(|_| err::ERR_LIMIT_EXCEEDED)?,
                label: req.label,
                cards,
                artifact_digests: req.artifact_digests,
                state: BundleState::Requested,
                bundle_digest: None,
                requested_by: by,
                created_unix_ms: now,
                document: None,
                detail_code: None,
                captured_unix_ms: None,
            };
            let record = op_record(e, &c, now, who, &ds, OP_BUNDLE, Some(rec.seq), None)?;
            Ok((vec![Rec::Bundle(rec.clone()), record], (rec, capture)))
        })
    })
    .await;
    let (rec, capture) = match done {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => return store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    };
    tracing::info!(
        f.dev_session_id = %rec.session,
        f.seq = rec.seq,
        f.principal_id = %session.principal_id.to_text(),
        "console: development bundle requested"
    );
    let Some(cap) = capture else {
        return json(201, &bundle_detail(&rec));
    };
    let Ok(id) = DevSessionId::parse_text(&rec.session) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    // every bundle card at once, each over its own live session; the answers are read in the bundle's card order
    let asks: Vec<_> = cap
        .pins
        .iter()
        .map(|(node, epoch)| {
            let (c, node) = (Arc::clone(console), node.clone());
            let call = super::channel::DevCall {
                op: DEV_BUNDLES_CAPTURE_OP,
                principal: session.principal_id,
                dev_session_id: id,
                development_epoch: *epoch,
                ttl_ms: DEV_BUNDLE_TTL_MS,
                body: None,
                operation_key: None,
            };
            tokio::spawn(async move { relay_fault(&c, &node, call).await })
        })
        .collect();
    let mut got = Vec::with_capacity(asks.len());
    let mut failure: Option<(String, ErrorCode)> = None;
    for ((node, epoch), ask) in cap.pins.iter().zip(asks) {
        let code = match ask.await {
            Ok(Relayed::Answer(b)) => match wire::DevBundleContribution::decode(&b) {
                Ok(x) if x.development_epoch == *epoch => {
                    got.push((node.clone(), x));
                    continue;
                }
                _ => {
                    tracing::warn!(
                        f.node_id = %node,
                        f.op = DEV_BUNDLES_CAPTURE_OP,
                        "console: the card's bundle contribution does not decode, or is at another epoch"
                    );
                    err::ERR_INTERNAL
                }
            },
            Ok(Relayed::Refused(code) | Relayed::Lost(code)) => code,
            Err(_) => err::ERR_INTERNAL,
        };
        failure.get_or_insert((node.clone(), code));
    }
    let (next, refusal) = settle_bundle(rec, &cap, &got, failure);
    let failed = refusal.as_ref().map(|(_, code)| *code);
    let c = Arc::clone(console);
    let stored = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            match e
                .bundles
                .iter()
                .find(|b| b.session == next.session && b.seq == next.seq)
            {
                Some(cur) if cur.state == BundleState::Requested => {
                    let v = bundle_detail(&next);
                    // the settle's audit: op 6 with the digest of a captured document only; a `failed` settle is
                    // outcome Failed with its code and no digest, never Succeeded
                    let record = match failed {
                        None => op_record(
                            e,
                            &c,
                            now_ms(),
                            who,
                            &next.session,
                            OP_BUNDLE_CAPTURE,
                            Some(next.seq),
                            next.bundle_digest.as_deref(),
                        )?,
                        Some(code) => {
                            let id = DevSessionId::parse_text(&next.session)
                                .map_err(|_| err::ERR_INTERNAL)?;
                            let (action, op) = OP_BUNDLE_CAPTURE;
                            audit::record_failed(
                                e,
                                c.store.console_id_bytes(),
                                now_ms(),
                                &audit::dev_operation(
                                    who,
                                    *id.as_bytes(),
                                    action,
                                    op,
                                    Some(next.seq),
                                    None,
                                ),
                                code,
                            )?
                        }
                    };
                    Ok((vec![Rec::Bundle(next), record], v))
                }
                Some(cur) => Ok((Vec::new(), bundle_detail(cur))),
                None => Err(err::ERR_CONCEALED_NOT_FOUND),
            }
        })
    })
    .await;
    match (stored, refusal) {
        (Ok(Ok(v)), None) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.node_id = %v.cards.join(","),
                f.bundle_digest = v.bundle_digest.as_deref().unwrap_or(""),
                f.principal_id = %session.principal_id.to_text(),
                "console: development bundle captured"
            );
            json(201, &v)
        }
        (Ok(Ok(v)), Some((node, code))) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.node_id = %node,
                f.code = code.get(),
                f.principal_id = %session.principal_id.to_text(),
                "console: development bundle failed, the code relayed"
            );
            // the settle's canary refusal is answered exactly as the export's (one gate, one 422)
            if code == mgt::MGT_FIELD_INVALID {
                return secret_refusal();
            }
            Answer::Problem(code, None)
        }
        (Ok(Err(e)), _) => store_answer(e, |code| Answer::Problem(code, None)),
        (Err(_), _) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/bundles` and `…/bundles/{seq}`.
pub(crate) fn bundles(ds: &str, one: Option<u32>, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let read = console.store.read(|e| {
        let of = e.bundles.iter().filter(|b| b.session == ds);
        match one {
            Some(n) => e
                .bundles
                .iter()
                .find(|b| b.session == ds && b.seq == n)
                .map(|b| json(200, &bundle_detail(b))),
            None => e.session(ds).map(|_| {
                json(
                    200,
                    &Items {
                        items: of.map(bundle_view).collect::<Vec<_>>(),
                    },
                )
            }),
        }
    });
    match read {
        Ok(Some(a)) => a,
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// The `D/bundles/{seq}/export` suffix.
const EXPORT_SUFFIX: &str = "/export";

/// Parses a `D/bundles/{seq}/export` target: `(ds, seq)`.
pub(crate) fn bundle_export_path(target: &str) -> Option<(&str, u32)> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (ds, rest) = rest.split_once("/bundles/")?;
    if ds.is_empty() || ds.contains('/') {
        return None;
    }
    rest.strip_suffix(EXPORT_SUFFIX)
        .and_then(seq)
        .map(|n| (ds, n))
}

/// `POST /dev/v1/sessions/{ds}/bundles/{seq}/export` (S2.13 WP-D1-13 task 4, EX-D1-15; SEAM-17 §3.18.5 `D/bundles`
/// export): the captured `nv-stx.repro-bundle.v1` document, exactly its stored RFC 8785 JCS bytes, so the SHA-256 of
/// the 200's body is the bundle's `bundle_digest`. It only answers the caller: nothing is uploaded, sent or written
/// anywhere, and no record changes (EX-D1-15 "no automatic upload").
///
/// The body is empty or an object with no members (else `ERR_MALFORMED_MESSAGE`). The router has already admitted the
/// session's creator (anyone else, or an unknown session, is the concealed 404). Then:
/// - no such bundle: the concealed 404;
/// - a bundle that is not `captured` (`requested` in a created session, or `failed`): `ERR_FAILED_PREREQUISITE`, the
///   code a fault removal answers while its arm is still in flight ([`remove_fault`]): the capture is the missing
///   prerequisite;
/// - a stored document whose digest is not its `bundle_digest`: `ERR_INTERNAL` (fail closed);
/// - the CT-TEL-04 canary scan ([`secret_in_document`]) finds a secret-shaped string: 422 `MGT_FIELD_INVALID` naming
///   `document` (SEAM-17's field-validation code; the problem names no value), with nothing exported.
pub(crate) fn export_bundle(ds: &str, n: u32, body: &[u8], console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    if !body.is_empty() && parse::<NoFields>(body).is_none() {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let read = console.store.read(|e| {
        e.bundles
            .iter()
            .find(|b| b.session == ds && b.seq == n)
            .cloned()
    });
    let rec = match read {
        Ok(Some(r)) => r,
        Ok(None) => return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    };
    let (BundleState::Captured, Some(text), Some(want)) = (
        rec.state,
        rec.document.as_deref(),
        rec.bundle_digest.as_deref(),
    ) else {
        return Answer::Problem(err::ERR_FAILED_PREREQUISITE, None);
    };
    let got = format!("sha256:{}", hex(digest(&SHA256, text.as_bytes()).as_ref()));
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(text) else {
        tracing::error!(f.dev_session_id = %ds, f.seq = n, "console: a captured bundle's document does not parse");
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    if got != want {
        tracing::error!(
            f.dev_session_id = %ds,
            f.seq = n,
            f.bundle_digest = want,
            "console: a captured bundle's document does not match its digest; not exported"
        );
        return Answer::Problem(err::ERR_INTERNAL, None);
    }
    if secret_in_document(&doc, None) {
        // the value is never logged or answered: only that the gate refused
        tracing::warn!(
            f.dev_session_id = %ds,
            f.seq = n,
            f.bundle_digest = want,
            "console: the bundle export's canary scan found a secret-shaped string; nothing exported"
        );
        return secret_refusal();
    }
    tracing::info!(
        f.dev_session_id = %ds,
        f.seq = n,
        f.bundle_digest = want,
        f.size = text.len(),
        "console: development bundle exported to the caller"
    );
    Answer::Json(200, text.as_bytes().to_vec())
}

/// Parses a `D/core-bootstraps` target: `(ds, None)` for the collection, `(ds, Some(seq))` for one record.
pub(crate) fn core_bootstrap_path(target: &str) -> Option<(&str, Option<u32>)> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (ds, rest) = rest.split_once("/core-bootstraps")?;
    if ds.is_empty() || ds.contains('/') {
        return None;
    }
    match rest {
        "" => Some((ds, None)),
        r => r.strip_prefix('/').and_then(seq).map(|n| (ds, Some(n))),
    }
}

/// A `core bootstrap` report. Only these fields: no SSH key, password, token or any other credential can reach the
/// store (`deny_unknown_fields`, SEAM-23 §3.20 "never stores SSH credentials").
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CoreBootstrapRequest {
    host_key_fingerprint: String,
    account: String,
    artifact_digest: String,
    verification: BootstrapVerification,
    #[serde(default)]
    trust_anchors: Vec<String>,
}

/// OpenSSH's SHA-256 host key fingerprint: `SHA256:` and 43 unpadded base64 characters.
fn valid_host_key_fingerprint(f: &str) -> bool {
    f.strip_prefix("SHA256:").is_some_and(|b| {
        b.len() == 43
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// A login name: 1-32 of `[a-z0-9_-]`, starting with a letter or `_` (no room for a credential).
fn valid_account(a: &str) -> bool {
    (1..=32).contains(&a.len())
        && a.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && a.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

impl CoreBootstrapRequest {
    /// The field rules: a canonical digest, a signed core names 1..=8 distinct trust anchors and a development core
    /// none.
    fn valid(&self) -> bool {
        let mut anchors = self.trust_anchors.clone();
        anchors.sort_unstable();
        anchors.dedup();
        let anchors_ok = match self.verification {
            BootstrapVerification::Verified => {
                (1..=MAX_TRUST_ANCHORS).contains(&self.trust_anchors.len())
                    && anchors.len() == self.trust_anchors.len()
                    && self.trust_anchors.iter().all(|k| valid_action(k))
            }
            BootstrapVerification::NotRequiredDevelopment => self.trust_anchors.is_empty(),
        };
        valid_host_key_fingerprint(&self.host_key_fingerprint)
            && valid_account(&self.account)
            && canonical_artifact_digest(&self.artifact_digest)
            && anchors_ok
    }
}

#[derive(Debug, Serialize)]
struct CoreBootstrapView {
    session_id: String,
    seq: u32,
    host_key_fingerprint: String,
    account: String,
    artifact_digest: String,
    verification: BootstrapVerification,
    trust_anchors: Vec<String>,
    actor: String,
    installed_at: Option<Rfc3339Millis>,
}

fn core_bootstrap_view(x: &CoreBootstrap) -> CoreBootstrapView {
    CoreBootstrapView {
        session_id: x.session.clone(),
        seq: x.seq,
        host_key_fingerprint: x.host_key_fingerprint.clone(),
        account: x.account.clone(),
        artifact_digest: x.artifact_digest.clone(),
        verification: x.verification,
        trust_anchors: x.trust_anchors.clone(),
        actor: x.actor.clone(),
        installed_at: Rfc3339Millis::from_unix_millis(x.installed_unix_ms),
    }
}

/// `POST /dev/v1/sessions/{ds}/core-bootstraps`.
pub(crate) async fn create_core_bootstrap(
    ds: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    // the bootstrap record stores no SSH credential (SEAM-23 §3.20): a body with any field besides the record's (a
    // key, a password, a token) is refused here, before the store is touched
    let Some(req) = parse::<CoreBootstrapRequest>(body).filter(CoreBootstrapRequest::valid) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let (c, ds, by, now) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let who = audit::admin(session);
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(x) = e.session(&ds).filter(|x| live(x, now)) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if !permits(x, OP_CORE_BOOTSTRAPS) {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            // the installed core is one of this session's recorded artifacts
            if !e
                .artifacts
                .iter()
                .any(|a| a.session == ds && a.artifact_digest == req.artifact_digest)
            {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            }
            let n = e.core_bootstraps.iter().filter(|b| b.session == ds).count();
            if n >= MAX_CORE_BOOTSTRAPS {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let rec = CoreBootstrap {
                session: ds.clone(),
                seq: u32::try_from(n + 1).map_err(|_| err::ERR_LIMIT_EXCEEDED)?,
                host_key_fingerprint: req.host_key_fingerprint,
                account: req.account,
                artifact_digest: req.artifact_digest,
                verification: req.verification,
                trust_anchors: req.trust_anchors,
                actor: by,
                installed_unix_ms: now,
            };
            let answer = core_bootstrap_view(&rec);
            let record = op_record(
                e,
                &c,
                now,
                who,
                &ds,
                OP_CORE_BOOTSTRAP,
                Some(rec.seq),
                Some(&rec.artifact_digest),
            )?;
            // the batch holds this record and its C1 record only: no binding, registered device or authorization is
            // written
            Ok((vec![Rec::CoreBootstrap(rec), record], answer))
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => {
            tracing::info!(
                f.dev_session_id = %v.session_id,
                f.seq = v.seq,
                f.principal_id = %session.principal_id.to_text(),
                "console: core bootstrap recorded"
            );
            json(201, &v)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /dev/v1/sessions/{ds}/core-bootstraps` and `…/core-bootstraps/{seq}`.
pub(crate) fn core_bootstraps(ds: &str, one: Option<u32>, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let read = console.store.read(|e| {
        let mut of = e.core_bootstraps.iter().filter(|b| b.session == ds);
        match one {
            Some(n) => of
                .find(|b| b.seq == n)
                .map(|b| json(200, &core_bootstrap_view(b))),
            None => e.session(ds).map(|_| {
                json(
                    200,
                    &Items {
                        items: of.map(core_bootstrap_view).collect::<Vec<_>>(),
                    },
                )
            }),
        }
    });
    match read {
        Ok(Some(a)) => a,
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// A `D/deployments` path under `/dev/v1/sessions/{ds}`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DeploymentPath<'a> {
    /// `…/deployments`.
    Collection(&'a str),
    /// `…/deployments/{deployment_id}`: one non-empty segment (the handler conceals a malformed `dj_…`).
    Item(&'a str, &'a str),
}

/// Parses a `D/deployments` target, or `None`.
pub(crate) fn deployment_path(target: &str) -> Option<DeploymentPath<'_>> {
    let rest = target.strip_prefix(DEV_SESSIONS_PATH)?.strip_prefix('/')?;
    let (ds, rest) = rest.split_once("/deployments")?;
    if ds.is_empty() || ds.contains('/') {
        return None;
    }
    match rest {
        "" => Some(DeploymentPath::Collection(ds)),
        r => r
            .strip_prefix('/')
            .filter(|dj| !dj.is_empty() && !dj.contains('/'))
            .map(|dj| DeploymentPath::Item(ds, dj)),
    }
}

/// `POST D/deployments`. Unknown members (a `mode` or a `development_epoch` among them) are refused: a deployment
/// never changes the card's mode or epoch (SEAM-23 INV-CON-29).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeploymentRequest {
    artifact_digest: String,
    artifact_kind: String,
    target: String,
    /// `core`: absent or `core_upgrade`. `plugin` and `provider` (S2.6 task 3): `install`, `update` or `set_state`,
    /// the `S/deployment-jobs` plugin-installation actions.
    #[serde(default)]
    action: Option<String>,
    /// `install` and `update`: the card's v1 `InstallationCreate`, as `S/deployment-jobs` takes it.
    #[serde(default)]
    create: Option<serde_json::Value>,
    /// `set_state`: the installation, its new desired state and the revision it is pinned to.
    #[serde(default)]
    installation_id: Option<String>,
    #[serde(default)]
    desired_state: Option<String>,
    #[serde(default)]
    expected_revision: Option<String>,
}

impl DeploymentRequest {
    /// Whether any plugin-installation member is present.
    fn installation_members(&self) -> bool {
        self.create.is_some()
            || self.installation_id.is_some()
            || self.desired_state.is_some()
            || self.expected_revision.is_some()
    }
}

/// The `S/deployment-jobs` create body a deployment runs, or why the request is refused with nothing recorded:
/// - `core` (SEAM-23 §3.19): the ordinary `core_upgrade` job of the artifact on the one target, one card at a time
///   (INV-CON-27), with the default drain; an `action` other than `core_upgrade`, or an installation member, is
///   `MGT_FIELD_INVALID` (the members of another action are refused, never ignored);
/// - `plugin` and `provider` (S2.6 task 3; SEAM-17 §3.18.5 "ordinary installation operations"): the job's `install`,
///   `update` or `set_state` action on the one target with the request's installation members, which
///   `S/deployment-jobs` checks as it checks its own (`jobs::plugin_spec`); no `action` is `MGT_FIELD_INVALID`, an
///   unserved one `ERR_UNSUPPORTED`;
/// - another kind: `ERR_UNSUPPORTED`.
fn job_body(r: &DeploymentRequest, kind: ArtifactKind) -> Result<Vec<u8>, ErrorCode> {
    let mut body = serde_json::json!({
        "artifact": r.artifact_digest,
        "targets": {"devices": [r.target]},
    });
    match kind {
        ArtifactKind::Core => {
            if r.action.as_deref().is_some_and(|a| a != "core_upgrade") || r.installation_members()
            {
                return Err(mgt::MGT_FIELD_INVALID);
            }
            body["action"] = "core_upgrade".into();
            body["rollout"] = serde_json::json!({"group_size": 1});
        }
        ArtifactKind::Plugin | ArtifactKind::Provider => {
            let action = r.action.as_deref().ok_or(mgt::MGT_FIELD_INVALID)?;
            if !["install", "update", "set_state"].contains(&action) {
                return Err(err::ERR_UNSUPPORTED);
            }
            body["action"] = action.into();
            if let Some(c) = &r.create {
                body["create"] = c.clone();
            }
            for (k, v) in [
                ("installation_id", &r.installation_id),
                ("desired_state", &r.desired_state),
                ("expected_revision", &r.expected_revision),
            ] {
                if let Some(v) = v {
                    body[k] = v.as_str().into();
                }
            }
        }
        _ => return Err(err::ERR_UNSUPPORTED),
    }
    Ok(body.to_string().into_bytes())
}

/// The job's `Idempotency-Key` for the client's `key` in the session `ds`: scoped to the session, so a key reused in
/// another session or on `S/deployment-jobs` never replays this session's job (the profile steps' derivation).
fn deployment_key(ds: &str, key: &str) -> String {
    let d = digest(
        &SHA256,
        format!("nv-stx/con/dev-deployment/v1\0{ds}\0{key}").as_bytes(),
    );
    format!("ik_{}", hex(d.as_ref().get(..20).unwrap_or_default()))
}

/// The session's own checks of a deployment to `target` (S2.6): a live session (else the concealed 404) that permits
/// `deployments` (`CON_ACTION_NOT_DELEGATED`) and pinned the card (target confinement, SEAM-23 §3.20.1:
/// `CON_TARGET_MISMATCH`), as `D/runs` checks its cards.
fn deployment_gate(e: &Enrollment, ds: &str, target: &str, now: u64) -> Result<(), ErrorCode> {
    let Some(x) = e.session(ds).filter(|x| live(x, now)) else {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    };
    if !permits(x, OP_DEPLOYMENTS) {
        return Err(con::CON_ACTION_NOT_DELEGATED);
    }
    if !x.cards.iter().any(|n| n == target) {
        return Err(con::CON_TARGET_MISMATCH);
    }
    Ok(())
}

/// `POST /dev/v1/sessions/{ds}/deployments` under `key` (S2.6, WP-D1-06 task 6 slice 1 and task 3; SEAM-17 §3.18.5
/// `D/deployments`): a `core`, `plugin` or `provider` artifact onto one of the session's cards through the ordinary
/// `S/deployment-jobs` job ([`job_body`]), the same rules and the same records ([`super::jobs::prepare`],
/// [`super::jobs::records`]); the job is linked to the session. A core activates only through that job's
/// `/v1/system/upgrades` plan and start on the card ([`super::rollout::upgrade`]), a plugin or provider only through
/// the card's own installation activation; nothing here changes a mode or an epoch, and an upload or a lost channel is
/// never activation. Order, each refusal with nothing recorded:
/// 1. the `pdk` role (else the concealed 404);
/// 2. the body: `artifact_digest` canonical, `target` a canonical `nd_…`, a SEAM-02 `artifact_kind`, only the
///    members of [`DeploymentRequest`] (`ERR_MALFORMED_MESSAGE`); then [`job_body`]'s kind and action rules
///    (`ERR_UNSUPPORTED` for a kind other than `core`, `plugin` and `provider` or an unserved action,
///    `MGT_FIELD_INVALID` for a missing plugin action or another action's member);
/// 3. [`deployment_gate`];
/// 4. the administrator's `console:jobs.run` ([`super::jobs::rights`]);
/// 5. the replay: the same key and body answer the same job, another body under the key is
///    `ERR_IDEMPOTENCY_KEY_REUSED` (SEAM-20 INV-ERR-14, as `S/deployment-jobs`);
/// 6. every `S/deployment-jobs` rule (a cached artifact of a kind the action does not take is `MGT_FIELD_INVALID`,
///    SEAM-23 INV-CON-31, SEAM-17 INV-MGT-16; the installation members checked by the card's own `InstallationCreate`
///    rules; the card's delegation of the job's channel groups; an unverified artifact is recorded `failed`), then a
///    cached artifact whose kind is not the request's `artifact_kind` (`MGT_FIELD_INVALID`);
/// 7. one batch under the store lock: [`deployment_gate`] again, the replay again, then the job, its rollout and its
///    C1 `con.job.created` record (audit code 61).
pub(crate) async fn create_deployment(
    ds: &str,
    key: String,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let Some(req) = parse::<DeploymentRequest>(body).filter(|r| {
        canonical_artifact_digest(&r.artifact_digest)
            && NodeId::parse_text(&r.target).is_ok_and(|n| n.to_text() == r.target)
    }) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let job = match req.artifact_kind.parse::<ArtifactKind>() {
        Ok(kind) => job_body(&req, kind),
        Err(DomainError::UnsupportedSchema) => Err(err::ERR_UNSUPPORTED),
        Err(_) => return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None),
    };
    let job = match job {
        Ok(j) => j,
        Err(code) => {
            tracing::info!(
                f.dev_session_id = %ds,
                f.artifact_kind = %req.artifact_kind,
                f.action = req.action.as_deref().unwrap_or(""),
                f.code = %code_name(code),
                "console: development deployment of a kind or action not served; nothing recorded"
            );
            return Answer::Problem(code, None);
        }
    };
    let (c, ds, principal, body) = (
        Arc::clone(console),
        ds.to_owned(),
        session.principal_id.to_text(),
        body.to_vec(),
    );
    let console_session = Some(*session.session_id.as_bytes());
    super::audit::blocking(move || {
        deployment_blocking(
            &c,
            &ds,
            &req,
            &job,
            &principal,
            console_session,
            &key,
            &body,
        )
    })
    .await
    .unwrap_or(Answer::Problem(err::ERR_INTERNAL, None))
}

/// [`create_deployment`] from step 3, blocking; `job` is the `S/deployment-jobs` body ([`job_body`]).
#[allow(clippy::too_many_arguments)] // the request, its job body and the caller's context
fn deployment_blocking(
    c: &Console,
    ds: &str,
    req: &DeploymentRequest,
    job: &[u8],
    principal: &str,
    console_session: Option<[u8; 16]>,
    key: &str,
    body: &[u8],
) -> Answer {
    let now = now_ms();
    match c.store.read(|e| deployment_gate(e, ds, &req.target, now)) {
        Ok(Ok(())) => {}
        Ok(Err(code)) => return Answer::Problem(code, None),
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
    if let Err(code) = jobs::rights(c, principal) {
        return Answer::Problem(code, None);
    }
    let job_key = deployment_key(ds, key);
    let request_sha = hex(digest(&SHA256, body).as_ref());
    match c
        .store
        .read(|e| jobs::replayed(e, principal, &job_key, &request_sha))
    {
        Ok(Ok(Some(dj))) => return jobs::answer_dev_job(201, c, ds, &dj),
        Ok(Err(code)) => return Answer::Problem(code, None),
        Ok(Ok(None)) => {}
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
    let mut p = match jobs::prepare(c, principal, &job_key, job) {
        Ok(p) => p,
        Err(r) => {
            tracing::info!(
                f.dev_session_id = %ds,
                f.artifact = %req.artifact_digest,
                f.node_id = %req.target,
                f.code = %code_name(r.code),
                "console: development deployment refused by the deployment-job rules; nothing recorded"
            );
            return r.answer();
        }
    };
    // a cached artifact's kind must be the one the request names (a plugin is never deployed as a provider, nor the
    // reverse; `core` is the job rules' own check); an uncached digest is recorded by the job rules (`set_state` needs
    // none, an install records it failed)
    if !p.job.artifact_kind.is_empty() && p.job.artifact_kind != req.artifact_kind {
        tracing::info!(
            f.dev_session_id = %ds,
            f.artifact = %req.artifact_digest,
            f.artifact_kind = %req.artifact_kind,
            f.cached_kind = %p.job.artifact_kind,
            "console: development deployment names another kind than the cached artifact's; nothing recorded"
        );
        return Answer::Problem(mgt::MGT_FIELD_INVALID, None);
    }
    // the replay compares this request's own bytes, and the job belongs to the session
    p.job.request_sha256 = request_sha;
    p.job.dev_session = Some(ds.to_owned());
    let written = c.store.transact(|e: &Enrollment| {
        // re-checked under the store lock: a session stopped or narrowed since the read records nothing
        deployment_gate(e, ds, &req.target, now)?;
        // a concurrent create under the same key won: answer its job
        if let Some(dj) = jobs::replayed(e, principal, &job_key, &p.job.request_sha256)? {
            return Ok((Vec::new(), dj));
        }
        // SEAM-18 INV-TEL-02: the job's con.job.created record rides the job's batch
        Ok((jobs::records(e, c, &p, console_session)?, p.job.id.clone()))
    });
    match written {
        Ok(dj) => {
            tracing::info!(
                f.dev_session_id = %ds,
                f.deployment_job_id = %dj,
                f.node_id = %req.target,
                f.artifact = %req.artifact_digest,
                f.state = %p.job.state,
                f.action = %p.job.action,
                "console: development deployment recorded"
            );
            jobs::answer_dev_job(201, c, ds, &dj)
        }
        Err(e) => store_answer(e, |code| Answer::Problem(code, None)),
    }
}

/// `GET /dev/v1/sessions/{ds}/deployments`: the session's deployments only.
pub(crate) fn deployments(ds: &str, console: &Console) -> Answer {
    if !pdk(console) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    jobs::dev_list(console, ds)
}

/// `GET /dev/v1/sessions/{ds}/deployments/{dj}`: a job the session created; anything else is the concealed 404.
pub(crate) fn deployment(ds: &str, dj: &str, console: &Console) -> Answer {
    if !pdk(console) || DeploymentJobId::parse_text(dj).is_err() {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    jobs::answer_dev_job(200, console, ds, dj)
}
