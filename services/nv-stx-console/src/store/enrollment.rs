//! The enrollment families of the console store (WP-D0-10 slice 2): `device_authorization` (SEAM-23 §3.4, §3.4.7)
//! and `registered_device` (§3.15.1). JSON payloads (serde, `deny_unknown_fields`); IDs, keys and digests as their
//! text or lowercase hex forms. The `device_code` is never stored, only its SHA-256 (§3.4.4); a registered device keeps
//! the public certificate chain of its management credential, never a private key (WP-D0-09 PR 3a). WP-D1-01 T1 adds the PDK
//! role's `dev_session` family (SEAM-23 §3.20.1, §3.24; shape SEAM-17 §3.18.5).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::auth_prune::AuthorizationPruning;
use super::budget::{self, BudgetCounter};
use super::cache_evict::CacheEviction;
use super::groups::{self, DeviceGroup};
use super::import_op::{self, ImportOperation};
use super::sources::{self, PackageSource};
use super::{
    REC_AUDIT, REC_AUTHORIZATION_PRUNED, REC_BUDGET_COUNTER, REC_CACHE_EVICTED, REC_CORE_BOOTSTRAP,
    REC_DEPLOYMENT_JOB, REC_DEV_ARTIFACT, REC_DEV_BUILD, REC_DEV_BUNDLE, REC_DEV_FAULT,
    REC_DEV_RUN, REC_DEV_SESSION, REC_DEVICE_AUTHORIZATION, REC_DEVICE_GROUP, REC_DEVICE_ROLLOUT,
    REC_ENROLLMENT_GRANT, REC_IMPORT_OPERATION, REC_OS_ACTION, REC_PACKAGE_CACHE,
    REC_PACKAGE_SOURCE, REC_PROFILE_DEPLOYMENT, REC_REGISTERED_DEVICE,
};

/// §3.4.7's states.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuthState {
    Pending,
    Approved,
    Denied,
    Expired,
    Cancelled,
    Redeemed,
}

/// One device authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeviceAuthorization {
    /// `dz_…`.
    pub(crate) id: String,
    /// `nd_…`.
    pub(crate) node_id: String,
    /// The card's `MK` SubjectPublicKeyInfo (P-256), hex.
    pub(crate) mk_spki_hex: String,
    /// The request nonce (32 B), hex.
    pub(crate) request_nonce_hex: String,
    /// The generation the console accepted: the card's `binding_floor` + 1 (§3.4.2).
    pub(crate) binding_generation: u64,
    /// `nvfp1:` display form, recomputed by the console.
    pub(crate) fingerprint: String,
    /// The card's ceiling.
    pub(crate) requested_actions: Vec<String>,
    /// `XXXX-XXXX`.
    pub(crate) user_code: String,
    /// SHA-256 of the `device_code`, hex.
    pub(crate) device_code_sha256_hex: String,
    /// Unix milliseconds (the console's system clock; no SEAM-06 trusted time yet).
    pub(crate) created_unix_ms: u64,
    /// Unix milliseconds.
    pub(crate) expires_unix_ms: u64,
    /// §3.4.7.
    pub(crate) state: AuthState,
    /// Set at approval.
    pub(crate) delegated_actions: Vec<String>,
    /// The approving administrator, `pr_…`.
    pub(crate) approved_by: Option<String>,
    /// Fingerprint mismatches at approval (three expire it, §3.4.6).
    pub(crate) failed_approvals: u32,
    /// The highest redeem `poll_seq` accepted.
    pub(crate) last_poll_seq: u64,
    /// When the last redeem with a valid proof arrived, Unix milliseconds; 0 before the first (and in a record written
    /// before slow_down existed).
    #[serde(default)]
    pub(crate) last_poll_unix_ms: u64,
    /// The `slow_down` answers so far: each adds 5 s to the interval and the third expires the authorization
    /// (SEAM-23 §3.4.6).
    #[serde(default)]
    pub(crate) slow_downs: u32,
    /// When it was redeemed, Unix milliseconds.
    pub(crate) redeemed_unix_ms: Option<u64>,
    /// The claim kind the console derived from the create's `prior_binding` (SEAM-23 §3.4.3): true for a
    /// `reauthorization` of this console's binding, whose `binding_generation` above is then the record's own, never a
    /// reservation; false for a `console_pairing`. Absent (false) in older records and left out of the JSON while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) reauthorization: bool,
    /// The create's `recovery` flag (§3.4.3 "Registered to this console, different `MK`" row; absent = false). Left out
    /// of the JSON while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) recovery: bool,
    /// The create's `key_epoch` (SEAM-13 `KeyEpoch`, §3.4.2). 0 in a record written before it was kept, and left out of
    /// the JSON while 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) key_epoch: u64,
    /// The §3.4.3 row approve decided for a re-authorization: true when it was the "different `MK`" recovery row, which
    /// approve checked against `console:devices.recover` with both fingerprints shown. Redeem refuses a row that differs
    /// from it (the record moved in between), so an approval never redeems under a row nobody approved. Left out of
    /// the JSON while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) approved_as_recovery: bool,
    /// The create's source key (SEAM-23 §3.4.6: `[4, IPv4]` or `[6, the IPv6 /64]`), lowercase hex (S5.16): what the
    /// node-scoped budgets and the per-node bound's victim choice key on. Absent in records written before it (one
    /// unknown source of their own).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) source_key_hex: Option<String>,
}

/// One registered device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegisteredDevice {
    /// `nd_…`.
    pub(crate) node_id: String,
    /// The card's `MK` SPKI, hex.
    pub(crate) mk_spki_hex: String,
    /// `nvfp1:…`.
    pub(crate) fingerprint: String,
    pub(crate) binding_generation: u64,
    pub(crate) credential_generation: u64,
    pub(crate) delegation_revision: u64,
    pub(crate) delegated_actions: Vec<String>,
    /// `registered` (the only state slice 2 writes).
    pub(crate) state: String,
    /// The authorization it was redeemed from, `dz_…`.
    pub(crate) device_authorization_id: String,
    /// Unix milliseconds.
    pub(crate) registered_unix_ms: u64,
    /// The management credential issued at the consuming redeem, `[leaf, device-management CA]` DER, hex (WP-D0-09
    /// slice 3, PR 3a): stored so a re-delivery is byte-identical (SEAM-23 INV-CON-06). Public certificates only.
    /// Empty in a record written before PR 3a, which is never re-delivered.
    #[serde(default)]
    pub(crate) credential_chain_der_hex: Vec<String>,
    /// The leaf's `notAfter`, Unix seconds (0 with an empty chain).
    #[serde(default)]
    pub(crate) credential_not_after_unix_s: u64,
    /// The card's `0x8021` `binding_id` (`cb_…`, the SEAM-23 registry's `binding_id` row), learned from the first HELLO the channel
    /// accepts for this binding generation, over the card's management credential (S1.9 C1b-1: the create request
    /// does not carry it). A redeem writes a new record without it, so a new binding is learned again. Absent from
    /// records written before C1b-1 and left out of the JSON while unknown, so those records encode unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) binding_id: Option<String>,
    /// The credential generation a channel renewal replaced (S1.9 C2b; SEAM-23 §3.6.2, owner rulings RN-4, RN-5/RN-6
    /// as amended 8 November 2026): admitted on the channel only while `now < overlap_until_unix_ms` (the previous
    /// leaf's own `notAfter`) and until the first session admitted with the current generation, which clears it.
    /// Absent outside that window and from records written before C2b, and left out of the JSON while absent, so those
    /// records encode unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) previous_credential_generation: Option<u64>,
    /// SHA-256 of the previous generation's leaf DER, lower-case hex (S1.9 C2d, owner ruling RN-9): while the previous
    /// generation is admissible, the leaf a card presents at admission may equal it instead of the current leaf.
    /// Cleared with the previous generation; absent from records written before C2d (whose previous leaf is then never
    /// admitted) and left out of the JSON while absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) previous_leaf_sha256_hex: Option<String>,
    /// The end of the previous generation's window, Unix milliseconds: the previous leaf's own `notAfter` × 1000, set
    /// at the renewal (RN-5/RN-6 as amended; the name is C2b's, kept so stored records decode unchanged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) overlap_until_unix_ms: Option<u64>,
    /// The `operation_key` of the last successful renewal (RN-5: a retry of it at the previous generation, inside its
    /// window, gets the stored chain again).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_renew_operation_key: Option<String>,
    /// Selection labels (SEAM-23 §3.15.1 `labels`, at most 32): scheduling and selection only, never authority
    /// (INV-CON-26). Absent from older records and left out of the JSON while empty, so those encode unchanged.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) labels: BTreeMap<String, String>,
    /// The device's groups, `gp_…` (§3.15.1 `groups`, at most 32, sorted): selection only, like `labels`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) groups: Vec<String>,
    /// The record's revision for `If-Match` (§3.15.1 `revision`, ETag `"r<n>"`): 0 in a record no PATCH has written,
    /// read as 1 ([`RegisteredDevice::revision`]); left out of the JSON while 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) revision: u64,
    /// The highest credential generation an administrator revoked (§3.6.2 "revokes every `credential_generation` up to
    /// the highest it issued"): a channel or renewal at or below it is refused. 0 (absent from the JSON) while none is.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) revoked_credential_floor: u64,
    /// A `con.delegation.update` the console sent or will send and whose answer it has not stored (WP-D1-01 T5b;
    /// SEAM-23 owner ruling R-C3-2): at most one. Absent from the JSON while none is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending_delegation: Option<PendingDelegation>,
    /// The administrator's desired state for the card (WP-D1-01 T5; SEAM-23 §3.15.2): absent until the first
    /// `PUT …/desired-state`, and left out of the JSON while absent, so older records encode unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) desired: Option<Box<DesiredState>>,
    /// The signed receipt of the desired state's revision (WP-D1-01 T5; SEAM-23 §3.15.3): what became of
    /// `con.desired_state.put` for that revision and binding generation. Absent until the first receipt is due, and
    /// left out of the JSON while absent, so older records encode unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) desired_receipt: Option<DesiredReceipt>,
    /// The card's last accepted desired-state revision, as its last admitted HELLO reported it (key 24,
    /// `desired_state_revision_seen`). Absent while no HELLO carried it, and left out of the JSON while absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) desired_state_revision_seen: Option<u64>,
    /// The roles the card's last admitted HELLO reported (key 20.3), the SEAM-11 `DeploymentRole` text forms it named
    /// that this console knows, deduplicated, in code order (WP-D3-29 t6b; SEAM-23 owner rulings RE-1, RE-5, RE-6 of
    /// 10 November 2026). Display and selection only, never authority (§3.7 DeviceObserved). Written when an accepted
    /// HELLO changes it; left out of the JSON while empty, so older records encode unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) observed_roles: Vec<String>,
    /// HELLO key 20.4 as last reported: whether the card has a role-assignment source (so that `observed_roles` is its
    /// assignment). Deployment-job role eligibility keys off this field only (RE-3). Left out of the JSON while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) role_assignment: bool,
    /// When the console last stored a change of `observed_roles` or `role_assignment`, Unix milliseconds. Absent while
    /// no HELLO reported a role fact, and left out of the JSON while absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) roles_as_of_unix_ms: Option<u64>,
    /// The `key_epoch` of the `MK` registered here (SEAM-13 `KeyEpoch`), from the create the registration or its last
    /// recovery re-authorization was redeemed from (SEAM-23 §3.4.3: a recovery needs a strictly greater one). 0 in a
    /// record written before it was kept, which no recovery re-authorizes (fail closed), and left out of the JSON while
    /// 0, so those records encode unchanged.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) key_epoch: u64,
}

/// What became of a desired-state receipt (WP-D1-01 T5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReceiptState {
    /// Signed or to be signed, and not yet answered: sent when the device's session next opens, or now.
    Pending,
    /// The card answered 200, or a later HELLO reported the revision (key 24).
    Delivered,
    /// The card refused it with `code`; it is not sent again for that revision and binding generation.
    Refused,
}

/// The receipt of desired-state `revision` for binding generation `binding_generation`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesiredReceipt {
    pub(crate) revision: u64,
    pub(crate) binding_generation: u64,
    pub(crate) state: ReceiptState,
    /// The card's refusal code (its registry name), only when `refused`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) code: Option<String>,
}

/// A registered card's desired state (SEAM-23 §3.15.2; OD-CON-10 default: the node-authority items only) at its own
/// `DesiredStateRevision` (at least 1). It is the console's record of intent: nothing in it executes by itself, and
/// every change still reaches the card as an ordinary authorized node operation (§3.12).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesiredState {
    pub(crate) revision: u64,
    /// `core`: the core artifact, `sha256:…`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) core: Option<String>,
    /// `staged`: artifacts to keep staged, `sha256:…`, sorted, without repeats.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) staged: Vec<String>,
    /// `installations`: system-scope plugin installations, one per `package_id`, sorted by it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) installations: Vec<DesiredInstallation>,
    /// `node_config`: the node configuration document to apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) node_config: Option<DesiredNodeConfig>,
}

/// One §3.15.2 `installations` entry (`config`, a `ConfigDocRef`, is not accepted until that type is defined).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesiredInstallation {
    pub(crate) package_id: String,
    pub(crate) artifact_digest: String,
    /// `enabled`, `disabled` or `absent`.
    pub(crate) desired_state: String,
}

/// The §3.15.2 `node_config` item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesiredNodeConfig {
    pub(crate) document_digest: String,
    pub(crate) revision: u64,
}

/// A delegation change awaiting the card's answer (R-C3-2, R-C3-3): the approved groups (names, in `ActionGroup`
/// order) and the proposed revision, exactly the stored revision + 1 (R-C3-4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingDelegation {
    pub(crate) approval: Vec<String>,
    pub(crate) proposed: u64,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
const fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl RegisteredDevice {
    /// The revision `If-Match` compares: at least 1.
    pub(crate) const fn revision(&self) -> u64 {
        if self.revision == 0 { 1 } else { self.revision }
    }

    /// Whether the console may use `group` on this device now: delegated, and kept by a pending change, which
    /// narrows the console's own sends at once (R-C3-3).
    pub(crate) fn delegates(&self, group: &str) -> bool {
        self.delegated_actions.iter().any(|a| a == group)
            && self
                .pending_delegation
                .as_ref()
                .is_none_or(|p| p.approval.iter().any(|a| a == group))
    }
}

/// SEAM-17 §3.18.5's session states.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DevSessionState {
    Created,
    Active,
    Stopping,
    Stopped,
    Invalidated,
}

/// One PDK development session: the pin of SEAM-17 §3.18.5 (exact cards, workspace, permitted operations, external
/// test endpoints). `development_epochs` is pinned at `start`, from the cards' HELLO (SEAM-23 §3.20.1), so a session
/// this slice creates holds none and stays `created`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DevSession {
    /// `ds_…`.
    pub(crate) id: String,
    /// The exact registered cards, `nd_…`.
    pub(crate) cards: Vec<String>,
    /// (`nd_…`, `development_epoch`), pinned at start.
    pub(crate) development_epochs: Vec<(String, u64)>,
    /// The disposable workspace's name.
    pub(crate) workspace: String,
    pub(crate) permitted_operations: Vec<String>,
    pub(crate) external_test_endpoints: Vec<String>,
    pub(crate) state: DevSessionState,
    /// The administrator who created it, `pr_…`.
    pub(crate) created_by: String,
    /// Unix milliseconds (the console's system clock).
    pub(crate) created_unix_ms: u64,
    /// Unix milliseconds.
    pub(crate) expires_unix_ms: u64,
    /// The last workspace replacement asked for (`D/reset` or `D/reseed`, WP-D1-04 task 5). `None` is the session's
    /// first workspace, generation 1. Left out of the JSON while `None`, so a session never reset encodes unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) workspace_reset: Option<WorkspaceReset>,
    /// SEAM-17 §3.18.5 `ssh_recovery` (WP-D1-12 task 1): the one card SSH/OS recovery may reach, its pinned SSH host
    /// key and account, and the actions allowed. `None` grants no SSH recovery. Left out of the JSON while `None`, so a
    /// record written before the field existed reads unchanged and a session without it encodes unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ssh_recovery: Option<SshRecoveryScope>,
}

/// A session's SSH recovery scope (SEAM-17 §3.18.5 `SshRecoveryScope`: card host identity pin, account, allowed
/// actions). It holds no credential: the tool brings its own key, and the console only pins whom it may reach.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SshRecoveryScope {
    /// The card, `nd_…`, one of the session's cards.
    pub(crate) card: String,
    /// The card's SSH host key fingerprint, as `ssh-keygen -l -E sha256` prints it (`SHA256:` and 43 base64).
    pub(crate) host_key_sha256: String,
    /// The login account on the card.
    pub(crate) account: String,
    /// The card's management-key fingerprint (`nvfp1:…`), copied from its registration when the session is created,
    /// never from the request: the tool refuses a card whose own supervision state names another (SEAM-19 §3.22).
    pub(crate) management_key_fingerprint: String,
    /// The allowed actions: a non-empty set, in the order given.
    pub(crate) actions: Vec<OsActionKind>,
}

impl DevSession {
    /// The workspace generation: 1, then one more per `D/reset` or `D/reseed`.
    pub(crate) fn workspace_generation(&self) -> u64 {
        self.workspace_reset.as_ref().map_or(1, |r| r.generation)
    }
}

/// Which replacement a `D/reset` or `D/reseed` asked for (PDE §2 L37: reset replaces the disposable workspace, and
/// reseed also reseeds its synthetic fixtures).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WorkspaceResetKind {
    Reset,
    Reseed,
}

/// A workspace replacement the console recorded, and what each card answered to its `dev.workspace.reset|reseed`
/// (WP-D1-04 task 5). A session card with no entry has not answered yet (no live channel, or the session was not
/// started): its replacement is pending.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkspaceReset {
    /// The new workspace generation, 2 or more.
    pub(crate) generation: u64,
    pub(crate) kind: WorkspaceResetKind,
    /// Unix milliseconds (the console's system clock).
    pub(crate) at_unix_ms: u64,
    /// The cards' answers, in the session's card order. Left out of the JSON while empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) cards: Vec<CardWorkspace>,
}

/// One card's answer to a workspace replacement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CardWorkspace {
    /// `nd_…`.
    pub(crate) node_id: String,
    pub(crate) outcome: CardWorkspaceOutcome,
    /// The card's refusal (`refused`), its registered name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) detail_code: Option<String>,
    /// What the card replaced (`applied`): the session's armed failpoints it dropped and the fixtures it reseeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) faults_cleared: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fixtures_reseeded: Option<u64>,
}

/// How a card answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CardWorkspaceOutcome {
    /// The card replaced the workspace at this generation.
    Applied,
    /// The card refused it; nothing was replaced.
    Refused,
    /// The request went out and no answer came back: the card may or may not have replaced it.
    Unknown,
}

/// The SSH/OS actions of SEAM-23 §3.20.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OsActionKind {
    Inspect,
    Restart,
}

/// One SSH/OS action the tooling reported in a session (SEAM-23 §3.20.4 `OsActionRecord {session, card, action,
/// unit discovered, at}`). `at` is the console's receipt time; `reconciled` turns true once it is matched with the
/// card's recovered host audit after reconnect (`dev.os_action.reconciled`, with the channel).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OsAction {
    /// `ds_…`.
    pub(crate) session: String,
    /// 1, 2, … within the session.
    pub(crate) seq: u32,
    /// `nd_…`, one of the session's cards.
    pub(crate) card: String,
    pub(crate) action: OsActionKind,
    /// The systemd unit the tooling discovered.
    pub(crate) unit: String,
    /// The administrator who reported it, `pr_…`.
    pub(crate) reported_by: String,
    /// Unix milliseconds (the console's system clock).
    pub(crate) at_unix_ms: u64,
    pub(crate) reconciled: bool,
}

/// A build's profile (`cargo xtask dist --profile`, SEAM-01 §3.21).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BuildProfile {
    Dev,
    Release,
}

/// A build's states. Slice T1 writes `requested` and `cancelled`; the off-card runner (WP-D1-05) moves the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BuildState {
    Requested,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

/// One `D/builds` record (SEAM-17 §3.18.5), keyed by (`session`, `seq`) because SEAM-23 names artifacts only by
/// digest and has no build ID kind; the produced artifact is `artifact_digest` (SEAM-19 `ArtifactDigest`, hex) once
/// the build has one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DevBuild {
    /// `ds_…`.
    pub(crate) session: String,
    /// 1, 2, … within the session.
    pub(crate) seq: u32,
    /// The package (`cargo xtask dist -p`).
    pub(crate) package: String,
    pub(crate) profile: BuildProfile,
    pub(crate) state: BuildState,
    /// The produced artifact's digest, `sha256:<64 lowercase hex>` (`ArtifactDigest`'s canonical text).
    pub(crate) artifact_digest: Option<String>,
    /// The administrator who requested it, `pr_…`.
    pub(crate) requested_by: String,
    /// Unix milliseconds (the console's system clock).
    pub(crate) created_unix_ms: u64,
    /// When it reached a terminal state.
    pub(crate) finished_unix_ms: Option<u64>,
}

/// A run's states. WP-D1-09's console slice writes `requested` and `cancelled`; the runner (`nv-stx-scenarios`, a
/// later slice) moves the others, and only it sets an outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RunState {
    Requested,
    Running,
    Finished,
    Cancelled,
}

/// SEAM-17 §3.18.5's `RunOutcome`, the five classes of SEAM-01 §3.20, in the run record's wire form
/// (`schemas/evidence/run-record.v1.schema.json`: `Pass`, `ProductFailure`, …).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RunOutcome {
    Pass,
    ProductFailure,
    HarnessFailure,
    Unsupported,
    NoData,
}

/// Who keeps a run alive (WP-D1-09 task 8): the `nv-stx-scenarios` driver on the fsp01 host, or the liveness of the
/// PDK session that owns the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HeartbeatSource {
    Driver,
    Session,
}

/// A run's heartbeat: its source and the timeout after which `card-guard` kills the workload (the run is then
/// `NoData`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunHeartbeat {
    pub(crate) source: HeartbeatSource,
    /// Seconds, 1-1800.
    pub(crate) timeout_s: u32,
}

/// One `D/runs` record (SEAM-17 §3.18.5), keyed by (`session`, `seq`) as builds are: the run definition it was
/// submitted with, its state and, once the runner sets it, its outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DevRun {
    /// `ds_…`.
    pub(crate) session: String,
    /// 1, 2, … within the session.
    pub(crate) seq: u32,
    /// `<code>/<scenario>`.
    pub(crate) scenario: String,
    pub(crate) seed: u64,
    /// `nd_…`, a subset of the session's cards (all of them when the submit named none).
    pub(crate) cards: Vec<String>,
    pub(crate) heartbeat: RunHeartbeat,
    /// The run cap, seconds, 1-1800.
    pub(crate) run_cap_s: u32,
    pub(crate) state: RunState,
    /// Absent until the runner reports one.
    #[serde(default)]
    pub(crate) outcome: Option<RunOutcome>,
    /// The administrator who submitted it, `pr_…`.
    pub(crate) requested_by: String,
    /// Unix milliseconds (the console's system clock).
    pub(crate) submitted_unix_ms: u64,
    /// When it reached a terminal state.
    pub(crate) finished_unix_ms: Option<u64>,
}

/// A fault's states (S2.13 WP-D1-13). The console only relays: `requested` is written before `dev.faults.arm` goes
/// out, then the card's answer decides `armed` (its 200), `refused` (its refusal, or nothing sent) or `unknown` (the
/// request went out and no answer came back). `removed` follows the card's `dev.faults.disarm` 200, or a remove of a
/// fault the card never armed (`refused`). A session stop disarms every fault not yet terminal: the card's 200 makes
/// it `removed`, and no disarm (the card unreachable, its refusal) makes it `unknown` with that code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FaultState {
    Requested,
    Armed,
    Refused,
    Unknown,
    Removed,
}

impl FaultState {
    /// Whether the card certainly holds no entry for the fault (the per-session bound evicts only these).
    pub(crate) const fn is_terminal(self) -> bool {
        matches!(self, Self::Refused | Self::Removed)
    }
}

/// A fault's `target` (SEAM-17 §3.18.6): a card the session pinned, one service on it and, optionally, one instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FaultTarget {
    /// `nd_…`.
    pub(crate) node_id: String,
    pub(crate) service: String,
    #[serde(default)]
    pub(crate) instance: Option<String>,
}

/// A storage fault's `selector` (S2.13 PR-3; the card's `dev.faults.arm` key 8): the write's namespace and bucket, by
/// SEAM-02 ID text (never a name: the console holds no name map), and its object key's prefix (1-1024 bytes, as
/// sent). Required for a `nv-stx-storage` target, refused for any other. `Debug` prints the prefix's length only:
/// the prefix is tenant object-key data and never reaches a log or an audit record (nv-stx3's SEAM-18 condition).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FaultSelector {
    /// `ns_…`.
    pub(crate) namespace_id: String,
    /// `bk_…`.
    pub(crate) bucket_id: String,
    pub(crate) key_prefix: String,
}

impl core::fmt::Debug for FaultSelector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FaultSelector")
            .field("namespace_id", &self.namespace_id)
            .field("bucket_id", &self.bucket_id)
            .field("key_prefix_len", &self.key_prefix.len())
            .finish()
    }
}

/// A `probability` trigger: `p` is the exact decimal text as sent, never a float; `seed` a u64 as a decimal string
/// (as a run's seed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FaultProbability {
    pub(crate) p: String,
    pub(crate) seed: String,
}

/// A fault's `action` (SEAM-17 §3.18.6), externally tagged: a unit variant is a plain string (`"crash"`), the others
/// one-key objects (`{"delay": {"ms": 5}}`). The bounds are the card's wire type's (`DevFaultArm::validate`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum FaultAction {
    Delay { ms: u64 },
    Error { code: String },
    KillProcess,
    DropConnection,
    ExhaustBudget { resource: String },
    WithholdDestination,
    Reorder { window: u64 },
    Crash,
}

/// A fault's `trigger` (SEAM-17 §3.18.6), externally tagged as [`FaultAction`] is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum FaultTrigger {
    Always,
    Nth { n: u64 },
    Probability(FaultProbability),
    After { ms: u64 },
}

/// A fault's `lifetime` (SEAM-17 §3.18.6, "bounded; ≤ 1 h"): both members required.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FaultLifetime {
    pub(crate) max_hits: u64,
    pub(crate) expires_ms: u64,
}

/// A fault's `cleanup` (SEAM-17 §3.18.6); `auto` when the create names none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FaultCleanup {
    #[default]
    Auto,
    OnSessionStop,
}

/// One `D/faults` record (`0xC018`; SEAM-17 §3.18.5, §3.18.6; S2.13 WP-D1-13), keyed by (`session`, `seq`): the fault
/// as it was relayed to the card and what the card answered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DevFault {
    /// `ds_…`.
    pub(crate) session: String,
    /// 1, 2, … within the session, never reused (an evicted record's included).
    pub(crate) seq: u32,
    /// `<domain>.<step>.<point>`.
    pub(crate) failpoint: String,
    pub(crate) target: FaultTarget,
    pub(crate) action: FaultAction,
    pub(crate) trigger: FaultTrigger,
    pub(crate) lifetime: FaultLifetime,
    pub(crate) cleanup: FaultCleanup,
    /// A storage fault's selector (S2.13 PR-3). Left out of the JSON when absent, so a record without one encodes as
    /// before and a record written before this key decodes with `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) selector: Option<FaultSelector>,
    pub(crate) state: FaultState,
    /// The administrator who created it, `pr_…`.
    pub(crate) requested_by: String,
    /// Unix milliseconds (the console's system clock).
    pub(crate) created_unix_ms: u64,
    /// The card's ID of the armed entry (an `armed` answer).
    #[serde(default)]
    pub(crate) armed_id: Option<u64>,
    /// The console's clock plus the card's `expires_in_ms` at its answer (an `armed` answer).
    #[serde(default)]
    pub(crate) expires_unix_ms: Option<u64>,
    /// The card's refusal code name (`refused`), or the reason an answer is `unknown`.
    #[serde(default)]
    pub(crate) detail_code: Option<String>,
    /// The card's hit count at the disarm.
    #[serde(default)]
    pub(crate) hits: Option<u64>,
    /// The card's disarm state: `disarmed`, `ended` or `absent`.
    #[serde(default)]
    pub(crate) card_disarm: Option<String>,
    /// When it was removed.
    #[serde(default)]
    pub(crate) removed_unix_ms: Option<u64>,
    /// The tombstone: removed by the per-session bound. Left out of the JSON while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) evicted: bool,
}

/// One `D/artifacts` record (SEAM-17 §3.18.5; WP-D1-05 task 4's inspection fields), keyed by (`session`,
/// `artifact_digest`): the package digest (SEAM-19 `ArtifactDigest`, hex), the source, target, ABI and symbol
/// identities. A development artifact is never signed or provenance-checked here (SEAM-23 §3.20.1 "Unsigned
/// artifacts": the card records `not_required_development` and `unverified`), so the record carries no trust claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DevArtifact {
    /// `ds_…`.
    pub(crate) session: String,
    /// The package (`.nvx`) digest, `sha256:<64 lowercase hex>` (`ArtifactDigest`'s canonical text).
    pub(crate) artifact_digest: String,
    /// The package name.
    pub(crate) package: String,
    /// The source tree's SHA-256, lowercase hex, when known.
    pub(crate) source_digest: Option<String>,
    /// The target triple.
    pub(crate) target: String,
    /// The ABI label.
    pub(crate) abi: String,
    /// The debug symbols' SHA-256 (the build-id `.debug` file), lowercase hex, when known.
    pub(crate) symbol_digest: Option<String>,
    /// The `D/builds` record that produced it, when one did.
    pub(crate) build_seq: Option<u32>,
    /// The administrator who recorded it, `pr_…`.
    pub(crate) recorded_by: String,
    /// Unix milliseconds (the console's system clock).
    pub(crate) created_unix_ms: u64,
}

/// A bundle's states. The create writes `requested`; in an active session the capture (`dev.bundles.capture` over the
/// channel, S2.13 PR-4) settles it `captured` or `failed`. `capturing` is not written yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BundleState {
    Requested,
    Capturing,
    Captured,
    Failed,
}

/// One `D/bundles` reproduction-bundle record (SEAM-17 §3.18.5-§3.18.6), keyed by (`session`, `seq`): the cards and
/// artifacts it covers, labelled `crash_consistent` (no real quiescing exists yet, so it never claims `consistent`),
/// and the bundle's own digest once captured.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DevBundle {
    /// `ds_…`.
    pub(crate) session: String,
    /// 1, 2, … within the session.
    pub(crate) seq: u32,
    pub(crate) label: String,
    /// `nd_…`, a subset of the session's cards.
    pub(crate) cards: Vec<String>,
    /// `sha256:…`, a subset of the session's artifacts.
    pub(crate) artifact_digests: Vec<String>,
    pub(crate) state: BundleState,
    /// The captured document's digest, `sha256:` and the lowercase hex SHA-256 of its RFC 8785 JCS text.
    pub(crate) bundle_digest: Option<String>,
    /// The administrator who requested it, `pr_…`.
    pub(crate) requested_by: String,
    /// Unix milliseconds (the console's system clock).
    pub(crate) created_unix_ms: u64,
    /// The captured `nv-stx.repro-bundle.v1` document, its RFC 8785 JCS text (at most 48 KiB, inside the journal's
    /// 64 KiB frame). Left out of the JSON when absent, so a record written before the capture decodes with `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) document: Option<String>,
    /// A `failed` bundle's code name (the card's refusal, or the console's reason).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) detail_code: Option<String>,
    /// When the bundle was settled `captured` (Unix milliseconds, the console's system clock).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) captured_unix_ms: Option<u64>,
}

/// How the bootstrapped core package was verified before it was installed (SEAM-23 §3.20 "Bootstrap record"
/// verification summary): a signed core checked against the trust anchors named beside it, or an unsigned development
/// core whose signature is not required (§3.20 "Unsigned artifacts", `not_required_development`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BootstrapVerification {
    Verified,
    NotRequiredDevelopment,
}

/// One `nv-stx-plugin core bootstrap` record (SEAM-23 §3.20 "Bootstrap record"), keyed by (`session`, `seq`): which
/// core package was installed over SSH, on which host, as which account, and how it was verified. It records SSH
/// activity in the session and nothing else: it never creates or changes a binding or a registered device, it is
/// never enrollment, and it holds no SSH credential (the account is a name; `deny_unknown_fields` keeps any other
/// field out of the store).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CoreBootstrap {
    /// `ds_…`.
    pub(crate) session: String,
    /// 1, 2, … within the session.
    pub(crate) seq: u32,
    /// The target's SSH host key fingerprint, OpenSSH's `SHA256:<43 base64>` form.
    pub(crate) host_key_fingerprint: String,
    /// The SSH account the tooling used (a login name only).
    pub(crate) account: String,
    /// The installed core package, `sha256:<64 lowercase hex>`: one of the session's recorded artifacts.
    pub(crate) artifact_digest: String,
    pub(crate) verification: BootstrapVerification,
    /// The trust anchors the signature was checked against (key IDs); empty for a development core.
    pub(crate) trust_anchors: Vec<String>,
    /// The administrator who reported it, `pr_…`.
    pub(crate) actor: String,
    /// Unix milliseconds: the console's receipt of the report (the console's system clock).
    pub(crate) installed_unix_ms: u64,
}

/// An enrollment grant's states: usable once while `active`, then `consumed` by the create it approved, or
/// `revoked` by an administrator. Expiry is read from `not_after_unix_ms`, never written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GrantState {
    Active,
    Consumed,
    Revoked,
}

/// One unattended enrollment grant this console minted (SEAM-23 §3.4.5; content SEAM-13 §3.6 rule 7), keyed by `eg`.
/// It keeps what the grant says and the SHA-256 of the signed COSE_Sign1 bytes the administrator received once; the
/// bytes themselves are never stored, so the journal holds no usable grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrollmentGrant {
    /// `eg_…`.
    pub(crate) id: String,
    /// The `NodeFingerprint` display forms it allows (never empty).
    pub(crate) allowed_fingerprints: Vec<String>,
    /// The action groups it approves, by name.
    pub(crate) delegated_actions: Vec<String>,
    /// The administrator who minted it, `pr_…`.
    pub(crate) issued_by: String,
    pub(crate) issued_unix_ms: u64,
    pub(crate) not_after_unix_ms: u64,
    pub(crate) state: GrantState,
    /// SHA-256 of the signed bytes, lowercase hex: how a create's grant is found.
    pub(crate) grant_sha256_hex: String,
    /// The device authorization it approved, `dz_…`.
    pub(crate) consumed_by: Option<String>,
    /// The administrator who revoked it, `pr_…`.
    pub(crate) revoked_by: Option<String>,
}

/// One interim `con.*` audit record (WP-D1-01 task 4; `0xC00C` payload v1). Legacy since C1a: nothing writes one, a
/// store that holds one (a development bed) reads it here, and it is never presented or counted as a C1 event. It
/// names IDs and outcomes only: never grant bytes, a device code or a credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuditRecord {
    /// The kind, `con.…`.
    pub(crate) kind: String,
    /// Unix milliseconds (the console's system clock).
    pub(crate) at_unix_ms: u64,
    /// The administrator who acted, `pr_…`, when one did.
    pub(crate) principal: Option<String>,
    /// The grant, `eg_…`.
    pub(crate) grant: Option<String>,
    /// The device authorization, `dz_…`.
    pub(crate) device_authorization: Option<String>,
    /// The card, `nd_…`.
    pub(crate) node_id: Option<String>,
    /// A short outcome word (`approved`, `pending`, a reason).
    pub(crate) outcome: String,
    /// The administrator acted on, `pr_…` (WP-D1-01 T3, `con.admin.role_changed`); absent from earlier records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target_principal: Option<String>,
    /// The shared audit action code (25 for `con.admin.role_changed`); absent from earlier records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) action: Option<u16>,
}

/// A record of an enrollment batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Rec {
    Authorization(DeviceAuthorization),
    Device(RegisteredDevice),
    Session(DevSession),
    OsAction(OsAction),
    Build(DevBuild),
    Artifact(DevArtifact),
    Bundle(DevBundle),
    CoreBootstrap(CoreBootstrap),
    Grant(EnrollmentGrant),
    Audit(AuditRecord),
    /// A device group (`0xC011`, [`groups`]).
    Group(DeviceGroup),
    /// A `D/runs` record (`0xC017`).
    Run(DevRun),
    /// A `D/faults` record (`0xC018`).
    Fault(DevFault),
    Cache(CacheEntry),
    /// A deployment job (`0xC00E`).
    Job(DeploymentJob),
    /// One card's rollout in a job (`0xC00F`).
    Rollout(DeviceRollout),
    C1(C1Record),
    CacheEvicted(CacheEviction),
    /// Interim, written ONLY for a `con.*` kind SEAM-18 has not registered on the C1 path yet (as `change_admin`
    /// writes its record): the legacy v1 `0xC00C` record, read back as [`Rec::Audit`]. It moves onto the C1 path, and
    /// this variant goes, when the kind is registered.
    InterimAudit(AuditRecord),
    /// A package source (`0xC012`, [`sources`]).
    Source(PackageSource),
    /// A package import operation (`0xC015`, [`import_op`]).
    ImportOp(ImportOperation),
    /// A profile deployment (`0xC01A`).
    Profile(ProfileDeployment),
    /// A pre-authentication budget counter (`0xC01B`, [`budget`]).
    Budget(BudgetCounter),
    /// A pruned terminal device authorization (`0xC01C`, [`super::auth_prune`]).
    AuthorizationPruned(AuthorizationPruning),
}

/// One C1 audit record (`0xC00C` payload v2; SEAM-18 §3.7 C1, nv-stx3's rulings of 8 November 2026): its index in
/// the console's C1 stream (from 1, assigned at write, strictly increasing, never reused), the SHA-256 of the previous
/// record's payload (zeros before the first: the records are hash-chained, unsigned until anchored, OD-TEL-22 (a)) and
/// one canonical SEAM-18 `AuditEvent` on stream C1. Payload: `index u64 BE ‖ prev [32] ‖ event`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct C1Record {
    pub(crate) index: u64,
    pub(crate) prev: [u8; 32],
    pub(crate) event: Vec<u8>,
}

impl C1Record {
    pub(crate) fn payload(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(40 + self.event.len());
        p.extend_from_slice(&self.index.to_be_bytes());
        p.extend_from_slice(&self.prev);
        p.extend_from_slice(&self.event);
        p
    }

    /// A v2 payload: an index from 1 and an event that decodes as a valid C1 event; anything else is `None`.
    fn from_payload(p: &[u8]) -> Option<Self> {
        let index = u64::from_be_bytes(p.get(..8)?.try_into().ok()?);
        let prev: [u8; 32] = p.get(8..40)?.try_into().ok()?;
        let event = p.get(40..)?.to_vec();
        let d = nv_stx_telemetry::audit::decode(&event).ok()?;
        let c1 = d.event().stream.as_ref().is_some_and(|s| {
            s.stream_kind == nv_stx_telemetry::audit::proto::StreamKind::C1 as i32
        });
        (index >= 1 && c1).then_some(Self { index, prev, event })
    }

    /// The chain link the next record carries: SHA-256 of this record's payload.
    pub(crate) fn digest(&self) -> [u8; 32] {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &self.payload());
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
}

/// `0xC00C`'s payload versions: v1 the legacy interim JSON, v2 a [`C1Record`]; every other family is v1.
pub(crate) const PAYLOAD_V1: u16 = 1;
pub(crate) const PAYLOAD_C1: u16 = 2;

impl Rec {
    /// The record type, payload version and payload.
    pub(crate) fn encode(&self) -> Option<(u16, u16, Vec<u8>)> {
        if let Self::C1(x) = self {
            return Some((REC_AUDIT, PAYLOAD_C1, x.payload()));
        }
        let (t, p) = self.encode_v1()?;
        Some((t, PAYLOAD_V1, p))
    }

    fn encode_v1(&self) -> Option<(u16, Vec<u8>)> {
        match self {
            Self::Authorization(a) => Some((REC_DEVICE_AUTHORIZATION, serde_json::to_vec(a).ok()?)),
            Self::Device(d) => Some((REC_REGISTERED_DEVICE, serde_json::to_vec(d).ok()?)),
            Self::Session(x) => Some((REC_DEV_SESSION, serde_json::to_vec(x).ok()?)),
            Self::OsAction(x) => Some((REC_OS_ACTION, serde_json::to_vec(x).ok()?)),
            Self::Build(x) => Some((REC_DEV_BUILD, serde_json::to_vec(x).ok()?)),
            Self::Artifact(x) => Some((REC_DEV_ARTIFACT, serde_json::to_vec(x).ok()?)),
            Self::Bundle(x) => Some((REC_DEV_BUNDLE, serde_json::to_vec(x).ok()?)),
            Self::CoreBootstrap(x) => Some((REC_CORE_BOOTSTRAP, serde_json::to_vec(x).ok()?)),
            Self::Grant(x) => Some((REC_ENROLLMENT_GRANT, serde_json::to_vec(x).ok()?)),
            Self::Group(x) => Some((REC_DEVICE_GROUP, serde_json::to_vec(x).ok()?)),
            Self::Run(x) => Some((REC_DEV_RUN, serde_json::to_vec(x).ok()?)),
            Self::Fault(x) => Some((REC_DEV_FAULT, serde_json::to_vec(x).ok()?)),
            Self::Cache(x) => Some((REC_PACKAGE_CACHE, serde_json::to_vec(x).ok()?)),
            Self::Job(x) => Some((REC_DEPLOYMENT_JOB, serde_json::to_vec(x).ok()?)),
            Self::Rollout(x) => Some((REC_DEVICE_ROLLOUT, serde_json::to_vec(x).ok()?)),
            Self::CacheEvicted(x) => Some((REC_CACHE_EVICTED, x.encode()?)),
            // never a way around C1: a kind SEAM-18 has registered refuses to encode, so its batch writes nothing
            Self::InterimAudit(x)
                if nv_stx_telemetry::audit::kinds::KINDS
                    .iter()
                    .any(|k| k.name == x.kind) =>
            {
                None
            }
            Self::InterimAudit(x) => Some((REC_AUDIT, serde_json::to_vec(x).ok()?)),
            // a legacy v1 audit record is read, never written again (nv-stx3's C1 ruling Q1, 8 November 2026)
            Self::Audit(_) | Self::C1(_) => None,
            Self::Source(x) => Some((REC_PACKAGE_SOURCE, serde_json::to_vec(x).ok()?)),
            Self::ImportOp(x) => Some((REC_IMPORT_OPERATION, serde_json::to_vec(x).ok()?)),
            Self::Profile(x) => Some((REC_PROFILE_DEPLOYMENT, serde_json::to_vec(x).ok()?)),
            Self::Budget(x) => Some((REC_BUDGET_COUNTER, serde_json::to_vec(x).ok()?)),
            Self::AuthorizationPruned(x) => Some((REC_AUTHORIZATION_PRUNED, x.encode()?)),
        }
    }

    /// The record of `record_type` at `version`: v2 only for `0xC00C` (a C1 record), v1 for every family (`0xC00C`
    /// v1 decodes as the legacy interim record).
    pub(crate) fn decode(record_type: u16, version: u16, payload: &[u8]) -> Option<Self> {
        match (record_type, version) {
            (REC_AUDIT, PAYLOAD_C1) => return C1Record::from_payload(payload).map(Self::C1),
            (_, PAYLOAD_V1) => {}
            _ => return None,
        }
        match record_type {
            REC_DEVICE_AUTHORIZATION => serde_json::from_slice(payload)
                .ok()
                .map(Self::Authorization),
            REC_REGISTERED_DEVICE => serde_json::from_slice(payload).ok().map(Self::Device),
            REC_DEV_SESSION => serde_json::from_slice(payload).ok().map(Self::Session),
            REC_OS_ACTION => serde_json::from_slice(payload).ok().map(Self::OsAction),
            REC_DEV_BUILD => serde_json::from_slice(payload).ok().map(Self::Build),
            REC_DEV_ARTIFACT => serde_json::from_slice(payload).ok().map(Self::Artifact),
            REC_DEV_BUNDLE => serde_json::from_slice(payload).ok().map(Self::Bundle),
            REC_CORE_BOOTSTRAP => serde_json::from_slice(payload)
                .ok()
                .map(Self::CoreBootstrap),
            REC_ENROLLMENT_GRANT => serde_json::from_slice(payload).ok().map(Self::Grant),
            REC_AUDIT => serde_json::from_slice(payload).ok().map(Self::Audit),
            REC_DEVICE_GROUP => serde_json::from_slice(payload).ok().map(Self::Group),
            REC_DEV_RUN => serde_json::from_slice(payload).ok().map(Self::Run),
            REC_DEV_FAULT => serde_json::from_slice(payload).ok().map(Self::Fault),
            REC_PACKAGE_CACHE => serde_json::from_slice(payload).ok().map(Self::Cache),
            REC_DEPLOYMENT_JOB => serde_json::from_slice(payload).ok().map(Self::Job),
            REC_DEVICE_ROLLOUT => serde_json::from_slice(payload).ok().map(Self::Rollout),
            REC_CACHE_EVICTED => CacheEviction::decode(payload).map(Self::CacheEvicted),
            REC_PACKAGE_SOURCE => serde_json::from_slice(payload).ok().map(Self::Source),
            // a record whose state and outcome disagree is damage, never an import to show
            REC_IMPORT_OPERATION => serde_json::from_slice::<ImportOperation>(payload)
                .ok()
                .filter(ImportOperation::valid)
                .map(Self::ImportOp),
            REC_PROFILE_DEPLOYMENT => serde_json::from_slice(payload).ok().map(Self::Profile),
            REC_BUDGET_COUNTER => serde_json::from_slice(payload).ok().map(Self::Budget),
            REC_AUTHORIZATION_PRUNED => {
                AuthorizationPruning::decode(payload).map(Self::AuthorizationPruned)
            }
            _ => None,
        }
    }
}

/// One SEAM-19 §3.15 step of a console precheck (SEAM-23 §3.16.3, nv-stx3's C-PRE-3): `pass`, `fail` with its code,
/// or `not_evaluated` (a target-dependent step the card decides; never shown as passed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CacheStep {
    pub(crate) step: u8,
    /// `pass` | `fail` | `not_evaluated`.
    pub(crate) result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) code: Option<String>,
}

/// §3.16.4's `precheck` fields and the per-step results.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CorePrecheck {
    pub(crate) signature_status: String,
    pub(crate) provenance_status: String,
    pub(crate) development_only: bool,
    pub(crate) trust_generation: u64,
    pub(crate) verified_at_unix_ms: u64,
    pub(crate) steps: Vec<CacheStep>,
}

/// A package-cache entry (SEAM-23 §3.16.4; `0xC00D`). `last_used_at_unix_ms` equals `imported_at_unix_ms` until a
/// transfer reads the entry (no eviction yet, OD-CON-17).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CacheEntry {
    /// `sha256:<hex>`, the `ArtifactDigest`.
    pub(crate) artifact: String,
    /// Lowercase hex SHA-256 of the cached byte stream.
    pub(crate) stream_sha256: String,
    pub(crate) size: u64,
    /// SEAM-19 `artifact_kind`.
    pub(crate) kind: String,
    pub(crate) package_id: String,
    pub(crate) release_id: String,
    pub(crate) version: String,
    pub(crate) precheck: CorePrecheck,
    /// `global_admitted` | `development` (PDK role only).
    pub(crate) visibility: String,
    /// The deployment jobs that pin it (`dj_…`); none until jobs exist.
    pub(crate) pinned_by: Vec<String>,
    /// `upload`.
    pub(crate) source: String,
    /// The administrator who uploaded it, `pr_…`.
    pub(crate) uploaded_by: String,
    pub(crate) imported_at_unix_ms: u64,
    pub(crate) last_used_at_unix_ms: u64,
}

/// A deployment job (SEAM-23 §3.18.1;`0xC00E`; WP-D1-02 slice 1): one frozen artifact digest, one card and the
/// action, created by one administrator under one `Idempotency-Key`. The per-card state is its [`DeviceRollout`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeploymentJob {
    /// `dj_…`.
    pub(crate) id: String,
    /// `sha256:<hex>`, the frozen `ArtifactDigest`.
    pub(crate) artifact: String,
    /// SEAM-19 `artifact_kind` of the cache entry at create (empty when the digest was not cached).
    pub(crate) artifact_kind: String,
    /// `stage`, `core_upgrade` (WP-D1-02 task 6: SEAM-23 §3.19 `JobAction::CoreUpgrade`), or `install`, `update`,
    /// `set_state` (task 5: `JobAction::Install`, `Update`, `SetState`).
    pub(crate) action: String,
    /// `core_upgrade` only: whether the plan requires a drain (`JobAction::CoreUpgrade { drain }`); absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) drain: Option<bool>,
    /// `install` and `update` (WP-D1-02 task 5): the hosted provider instance the card's `InstallationCreate` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target_instance: Option<String>,
    /// `install` and `update`: the installation generation `n` the card must hold now (`0` for an install, `≥ 1` for an
    /// update); the card's activation writes `n + 1`, which is the job's `desired_generation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expected_generation: Option<u64>,
    /// `set_state`: the card's installation, `in_…`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) installation_id: Option<String>,
    /// `set_state`: `enabled` or `disabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) desired_state: Option<String>,
    /// `set_state`: the installation revision the change is pinned to (the card's `If-Match`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expected_revision: Option<String>,
    /// The frozen targets, `nd_…` (exactly one in this slice).
    pub(crate) targets: Vec<String>,
    /// The desired generation written for each target (§3.18.1; 1 until desired-state receipts exist). An `install` or
    /// `update` job's is the installation generation the card's activation writes, `expected_generation + 1`.
    pub(crate) desired_generation: u64,
    /// §3.18.4: `created` | `running` | `completed` | `failed`.
    pub(crate) state: String,
    /// Bumped on every write.
    pub(crate) revision: u64,
    /// The creating administrator, `pr_…` (re-checked before every action, §3.18.1).
    pub(crate) created_by: String,
    /// Unix milliseconds.
    pub(crate) created_unix_ms: u64,
    /// The create's `Idempotency-Key` and the SHA-256 of its body (lowercase hex): a replay by the same
    /// administrator with the same body answers this job; another body is `ERR_IDEMPOTENCY_KEY_REUSED`.
    pub(crate) idempotency_key: String,
    pub(crate) request_sha256: String,
    /// The resolved targets the create excluded, each with its reason, in resolution order (SEAM-23 §3.18.1 "Target
    /// resolution at create", INV-CON-45; WP-D3-29 task 6). Frozen at create; left out of the JSON while empty, so a
    /// record written before the field decodes and re-encodes to the same bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) excluded: Vec<ExcludedTarget>,
    /// The offline-safety verdict recorded at create (SEAM-23 §3.18.3, INV-CON-27): `not_applicable` for a job whose
    /// action affects active roles (`core_upgrade`) on a console with no cluster association; absent for `stage` and
    /// for records written before the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) offline_safety: Option<String>,
    /// The eligible targets whose role eligibility the create could not check, each with its reason
    /// (`roles_unreported`: the card never reported a role-assignment source), in resolution order (WP-D3-29 t6b;
    /// SEAM-23 owner ruling RE-3, RE-7). Frozen at create; a card is never both here and in `excluded`. Not
    /// `warnings` (§3.18.1 reserves that for the plugin-change warning). Left out of the JSON while empty, so a record
    /// written before the field decodes and re-encodes to the same bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) target_warnings: Vec<TargetWarning>,
    /// How many resolved targets the create excluded, written only when that is more than `excluded` lists (the list
    /// keeps the first `MAX_LISTED_TARGETS` in resolution order, so the record stays inside one journal frame); 0,
    /// and left out, while the list is complete.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) excluded_total: u64,
    /// The same for `target_warnings`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) target_warnings_total: u64,
    /// The PDK development session (`ds_…`) whose `D/deployments` created the job (S2.6, WP-D1-06 task 6), or absent
    /// for a job created through `S/deployment-jobs` or a profile deployment. Only that session's `D/deployments` list
    /// and item show the job. Left out of the JSON while absent, so a record written before the field decodes and
    /// re-encodes to the same bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dev_session: Option<String>,
}

/// One eligible target a deployment job could not check for role eligibility at create, and why (RE-3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TargetWarning {
    /// `nd_…`.
    pub(crate) device: String,
    /// `roles_unreported`.
    pub(crate) reason: String,
}

/// One resolved target a deployment job excluded at create, and why (SEAM-23 INV-CON-45: listed, never dropped).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExcludedTarget {
    /// `nd_…`.
    pub(crate) device: String,
    /// `target_ineligible` (not registered, removed or revoked) | `action_not_delegated` (the artifact kind's channel
    /// group is not delegated) | `role_ineligible` (the card reported a role-assignment source and none of its roles
    /// may execute the artifact's kind, WP-D3-29 t6b RE-3).
    pub(crate) reason: String,
}

/// One card's rollout in a job (SEAM-23 §3.18.2; `0xC00F`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeviceRollout {
    /// `dj_…`.
    pub(crate) job: String,
    /// `nd_…`.
    pub(crate) node_id: String,
    /// The §3.18.2 `RolloutState` name (`desired`, `waiting`, `downloading`, `verifying`, `staged`, `failed`, …).
    pub(crate) state: String,
    /// The `WaitReason` name, only in `waiting`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) wait_reason: Option<String>,
    /// The registered code of a failure (in `failed`), or `ERR_OUTCOME_UNKNOWN` beside a `waiting` whose last call's
    /// outcome is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) error_code: Option<String>,
    /// The card's upload session, `pu_…` (canonical text only), once the card reserved one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) upload_id: Option<String>,
    /// From 1; a later retry (owed) adds 1 and derives new keys.
    pub(crate) attempt: u16,
    /// Bytes the card acknowledged in this attempt's session.
    pub(crate) verified_bytes: u64,
    /// Unix milliseconds.
    pub(crate) updated_unix_ms: u64,
    /// When the card staged the artifact (`verifying` → `staged`), Unix milliseconds: a later `waiting` of a
    /// `core_upgrade` job resumes at `installing`, never at `downloading` (SEAM-23 §3.18.2 "reason cleared
    /// (post-staging)").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) staged_unix_ms: Option<u64>,
    /// `core_upgrade`: the card's `CoreUpgrade` operation, `op_…` (canonical text only), once `POST S/upgrades`
    /// answered it (SEAM-17 §3.15, OD-MGT-18). `service_upgrade` (S1.10 slice 2): the card's `service_upgrade`
    /// operation, once `POST S/service-upgrades` answered it (SEAM-17 §3.12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) upgrade_id: Option<String>,
    /// `core_upgrade` (`service_upgrade` alike, on `S/service-upgrades`): whether the card accepted
    /// `POST S/upgrades/{id}/start`, or its answer was lost after it was sent (the card's record then decides; the
    /// start is replayed under the same key only while the record is `planned`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) upgrade_started: bool,
    /// `core_upgrade`: the loaded core digest the card reported after its restart (`sha256:…`), once read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) loaded_digest: Option<String>,
    /// `core_upgrade`: when the console last saw the card's channel go away after the start (the expected restart),
    /// Unix milliseconds; `core_upgrade.reconnect_timeout_s` runs from here. Cleared by a reconnect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) disconnected_unix_ms: Option<u64>,
    /// `install`, `update`, `set_state` (WP-D1-02 task 5): the card's installation, `in_…`, once its answer named it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) installation_id: Option<String>,
    /// `install`, `update`, `set_state`: the card's `plugin_installation` operation, `op_…`, read for the outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) operation_id: Option<String>,
    /// `install`, `update`: the installation generation the card reported active (`n + 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) effective_generation: Option<u64>,
    /// The warning codes the card's installation (or service-upgrade) answer carried (SEAM-23 INV-CON-50: copied, never
    /// acknowledged).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) warnings: Vec<String>,
}

/// A profile deployment (`0xC01A`; WP-D1-02 task 8, DEV-1 task 8): one card's pinned set of provider digests, ordered
/// dependencies first, installed one `install` job (`0xC00E`) at a time. Nothing is auto-installed: every dependency is
/// a member of the set. Created by one administrator under one `Idempotency-Key`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileDeployment {
    /// `dj_…`, minted for the profile (never a job's ID).
    pub(crate) id: String,
    /// The card, `nd_…`.
    pub(crate) device: String,
    /// The members in install order (dependencies first; ties keep the request order).
    pub(crate) steps: Vec<ProfileStep>,
    /// `running` | `completed` | `failed`.
    pub(crate) state: String,
    /// The step that failed and its job's code, in `failed` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) failed: Option<ProfileFailure>,
    /// The creating administrator, `pr_…` (each step's job is created in its name, its rights re-checked then).
    pub(crate) created_by: String,
    /// Unix milliseconds.
    pub(crate) created_unix_ms: u64,
    pub(crate) updated_unix_ms: u64,
    /// Bumped on every write.
    pub(crate) revision: u64,
    /// The create's `Idempotency-Key` and the SHA-256 of its body (lowercase hex), as a job's.
    pub(crate) idempotency_key: String,
    pub(crate) request_sha256: String,
}

/// One member of a profile deployment and its install job once created.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileStep {
    /// `sha256:<hex>`, the pinned `ArtifactDigest`.
    pub(crate) artifact: String,
    /// The hosted provider instance the step's `InstallationCreate` names; absent for a plugin step (the card's plugin
    /// form, S2.7 3e B1). A record written before plugin steps always carries one, and reads back the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target_instance: Option<String>,
    /// The step's install job, `dj_…`; absent until the step starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) job: Option<String>,
}

/// Why a profile deployment failed: the step's artifact and its job's (or its job create's) registered code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileFailure {
    pub(crate) artifact: String,
    pub(crate) code: String,
}

/// What the state keeps of an encoded C1 event: the console session it records the expiry of (`mgt.session.expired`),
/// or whether it is a refused sign-in record (`mgt.session.login_failed` or `_login_throttled`).
enum C1Fact {
    Expired([u8; 16]),
    RefusedSignIn,
    CeilingReached,
    Other,
}

fn c1_fact(event: &[u8]) -> C1Fact {
    use nv_stx_telemetry::audit::kinds::{
        MGT_SESSION_EXPIRED, MGT_SESSION_LOGIN_FAILED, MGT_SESSION_LOGIN_THROTTLED,
        TEL_AUDIT_REFUSAL_CEILING_REACHED,
    };
    let Ok(d) = nv_stx_telemetry::audit::decode(event) else {
        return C1Fact::Other;
    };
    let ev = d.event();
    match ev.kind_code {
        MGT_SESSION_EXPIRED => ev
            .target
            .as_ref()
            .and_then(|t| <[u8; 16]>::try_from(t.resource_id.as_slice()).ok())
            .map_or(C1Fact::Other, C1Fact::Expired),
        MGT_SESSION_LOGIN_FAILED | MGT_SESSION_LOGIN_THROTTLED => C1Fact::RefusedSignIn,
        TEL_AUDIT_REFUSAL_CEILING_REACHED => C1Fact::CeilingReached,
        _ => C1Fact::Other,
    }
}

/// The enrollment and session state the journal replays to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Enrollment {
    pub(crate) authorizations: Vec<DeviceAuthorization>,
    pub(crate) devices: Vec<RegisteredDevice>,
    pub(crate) sessions: Vec<DevSession>,
    pub(crate) os_actions: Vec<OsAction>,
    pub(crate) builds: Vec<DevBuild>,
    pub(crate) artifacts: Vec<DevArtifact>,
    pub(crate) bundles: Vec<DevBundle>,
    pub(crate) core_bootstraps: Vec<CoreBootstrap>,
    pub(crate) grants: Vec<EnrollmentGrant>,
    /// Legacy interim `0xC00C` v1 records (read, never written; never C1 events).
    pub(crate) audit: Vec<AuditRecord>,
    /// The device groups, tombstones included ([`groups`]).
    pub(crate) device_groups: Vec<DeviceGroup>,
    pub(crate) runs: Vec<DevRun>,
    /// The `D/faults` records, evicted ones removed.
    pub(crate) faults: Vec<DevFault>,
    /// Each session's highest fault `seq` ever written, an evicted record's included.
    pub(crate) fault_seqs: std::collections::BTreeMap<String, u32>,
    pub(crate) cache: Vec<CacheEntry>,
    /// The deployment jobs, in creation order.
    pub(crate) jobs: Vec<DeploymentJob>,
    /// Every job's per-card rollouts.
    pub(crate) rollouts: Vec<DeviceRollout>,
    /// The C1 audit records, in index order.
    pub(crate) c1: Vec<C1Record>,
    /// The console sessions (`CredentialId` bytes) a C1 `mgt.session.expired` record already names, rebuilt from C1 at
    /// open: an expiry is written once per session even across a crash between its record and the in-memory mark
    /// (nv-stx3's C1b condition, 8 November 2026).
    pub(crate) expired_sessions: std::collections::BTreeSet<[u8; 16]>,
    /// How many refused sign-in records C1 holds (counted at open and as written): the ceiling's measure.
    pub(crate) refused_sign_ins: u64,
    /// Whether C1 holds the `tel.audit.refusal_ceiling_reached` marker (written once).
    pub(crate) refusal_ceiling_reached: bool,
    /// The package sources, tombstones included ([`sources`]).
    pub(crate) package_sources: Vec<PackageSource>,
    /// The live import operations, at most 64 ([`import_op`]).
    pub(crate) import_operations: Vec<ImportOperation>,
    /// The profile deployments, in creation order.
    pub(crate) profiles: Vec<ProfileDeployment>,
    /// The live §3.4.6 pre-authentication budget counters ([`budget`]).
    pub(crate) budget: budget::Budgets,
}

impl Enrollment {
    /// The index and chain link of the next C1 record: the highest stored index + 1 (from 1) and the last record's
    /// digest (zeros before the first).
    pub(crate) fn c1_next(&self) -> (u64, [u8; 32]) {
        self.c1
            .last()
            .map_or((1, [0; 32]), |r| (r.index.saturating_add(1), r.digest()))
    }

    /// Whether the C1 records form one chain: indices strictly increasing from at least 1, each record linking the
    /// previous one's digest (the first links zeros).
    pub(crate) fn c1_chained(&self) -> bool {
        let mut link = (0u64, [0u8; 32]);
        self.c1.iter().all(|r| {
            let ok = r.index > link.0 && r.prev == link.1;
            link = (r.index, r.digest());
            ok
        })
    }

    /// Upserts `r` (authorizations and sessions by `id`, devices by `node_id`, OS actions, builds, runs and bundles by (`session`, `seq`), artifacts by (`session`, `artifact_digest`); core bootstraps are inserted by (`session`, `seq`) and never replaced).
    pub(crate) fn apply(&mut self, r: Rec) {
        match r {
            Rec::Authorization(a) => {
                if let Some(slot) = self.authorizations.iter_mut().find(|x| x.id == a.id) {
                    *slot = a;
                } else {
                    self.authorizations.push(a);
                }
            }
            Rec::Device(d) => {
                if let Some(slot) = self.devices.iter_mut().find(|x| x.node_id == d.node_id) {
                    *slot = d;
                } else {
                    self.devices.push(d);
                }
            }
            Rec::Session(x) => {
                if let Some(slot) = self.sessions.iter_mut().find(|y| y.id == x.id) {
                    *slot = x;
                } else {
                    self.sessions.push(x);
                }
            }
            Rec::OsAction(x) => {
                if let Some(slot) = self
                    .os_actions
                    .iter_mut()
                    .find(|y| y.session == x.session && y.seq == x.seq)
                {
                    *slot = x;
                } else {
                    self.os_actions.push(x);
                }
            }
            Rec::Build(x) => {
                if let Some(slot) = self
                    .builds
                    .iter_mut()
                    .find(|y| y.session == x.session && y.seq == x.seq)
                {
                    *slot = x;
                } else {
                    self.builds.push(x);
                }
            }
            Rec::Run(x) => {
                if let Some(slot) = self
                    .runs
                    .iter_mut()
                    .find(|y| y.session == x.session && y.seq == x.seq)
                {
                    *slot = x;
                } else {
                    self.runs.push(x);
                }
            }
            Rec::Fault(x) => {
                // the session's high-water seq survives the record's eviction, so a seq is never reused
                let hw = self.fault_seqs.entry(x.session.clone()).or_default();
                *hw = (*hw).max(x.seq);
                if x.evicted {
                    self.faults
                        .retain(|y| !(y.session == x.session && y.seq == x.seq));
                } else if let Some(slot) = self
                    .faults
                    .iter_mut()
                    .find(|y| y.session == x.session && y.seq == x.seq)
                {
                    *slot = x;
                } else {
                    self.faults.push(x);
                }
            }
            Rec::Artifact(x) => {
                if let Some(slot) = self
                    .artifacts
                    .iter_mut()
                    .find(|y| y.session == x.session && y.artifact_digest == x.artifact_digest)
                {
                    *slot = x;
                } else {
                    self.artifacts.push(x);
                }
            }
            Rec::Bundle(x) => {
                if let Some(slot) = self
                    .bundles
                    .iter_mut()
                    .find(|y| y.session == x.session && y.seq == x.seq)
                {
                    *slot = x;
                } else {
                    self.bundles.push(x);
                }
            }
            Rec::Grant(x) => {
                if let Some(slot) = self.grants.iter_mut().find(|y| y.id == x.id) {
                    *slot = x;
                } else {
                    self.grants.push(x);
                }
            }
            Rec::Audit(x) | Rec::InterimAudit(x) => self.audit.push(x),
            Rec::Group(x) => groups::apply(&mut self.device_groups, x),
            Rec::Cache(x) => {
                if let Some(slot) = self.cache.iter_mut().find(|y| y.artifact == x.artifact) {
                    *slot = x;
                } else {
                    self.cache.push(x);
                }
            }
            Rec::Job(x) => {
                if let Some(slot) = self.jobs.iter_mut().find(|y| y.id == x.id) {
                    *slot = x;
                } else {
                    self.jobs.push(x);
                }
            }
            Rec::Rollout(x) => {
                if let Some(slot) = self
                    .rollouts
                    .iter_mut()
                    .find(|y| y.job == x.job && y.node_id == x.node_id)
                {
                    *slot = x;
                } else {
                    self.rollouts.push(x);
                }
            }
            Rec::C1(x) => {
                match c1_fact(&x.event) {
                    C1Fact::Expired(s) => {
                        self.expired_sessions.insert(s);
                    }
                    C1Fact::RefusedSignIn => {
                        self.refused_sign_ins = self.refused_sign_ins.saturating_add(1);
                    }
                    C1Fact::CeilingReached => self.refusal_ceiling_reached = true,
                    C1Fact::Other => {}
                }
                self.c1.push(x);
            }
            Rec::CacheEvicted(x) => x.apply(&mut self.cache),
            Rec::Source(x) => sources::apply(&mut self.package_sources, x),
            Rec::ImportOp(x) => import_op::apply(&mut self.import_operations, x),
            Rec::Profile(x) => {
                if let Some(slot) = self.profiles.iter_mut().find(|y| y.id == x.id) {
                    *slot = x;
                } else {
                    self.profiles.push(x);
                }
            }
            Rec::Budget(x) => budget::apply(&mut self.budget, x),
            Rec::AuthorizationPruned(x) => x.apply(&mut self.authorizations),
            // insert only: a record, once written, is never replaced
            Rec::CoreBootstrap(x) => {
                if !self
                    .core_bootstraps
                    .iter()
                    .any(|y| y.session == x.session && y.seq == x.seq)
                {
                    self.core_bootstraps.push(x);
                }
            }
        }
    }

    /// The authorization `id`.
    pub(crate) fn authorization(&self, id: &str) -> Option<&DeviceAuthorization> {
        self.authorizations.iter().find(|a| a.id == id)
    }

    /// The session `id`.
    pub(crate) fn session(&self, id: &str) -> Option<&DevSession> {
        self.sessions.iter().find(|x| x.id == id)
    }

    /// The enrollment grant `eg_…`.
    pub(crate) fn grant(&self, id: &str) -> Option<&EnrollmentGrant> {
        self.grants.iter().find(|g| g.id == id)
    }

    /// The enrollment grant whose signed bytes have this SHA-256 (lowercase hex).
    pub(crate) fn grant_by_digest(&self, sha256_hex: &str) -> Option<&EnrollmentGrant> {
        self.grants
            .iter()
            .find(|g| g.grant_sha256_hex == sha256_hex)
    }

    /// The registered device `node_id`.
    pub(crate) fn device(&self, node_id: &str) -> Option<&RegisteredDevice> {
        self.devices.iter().find(|d| d.node_id == node_id)
    }
}

/// Why a [`super::ConsoleStore::transact`] failed.
#[derive(Debug)]
pub(crate) enum TxnError<E> {
    /// The transaction's own refusal; nothing written.
    Refused(E),
    /// The store's.
    Store(nv_stx_auth::local::StoreError),
}
