//! `POST /v1/system/plugin-installations` (`system.plugin_installations.create`, SEAM-17 §3.14.3; WP-D0-07 S1.7 PR-2):
//! the v1 request and its 202 answer.
//!
//! SEAM-17 owner ruling (10 November 2026; code first, the seam rows in the PR body): `InstallationCreate` v1 is
//! `{release: {artifact_digest}, target_instance, expected_generation, desired_state}`.
//! - `release.package_id` and `release.release_id` may be present and are then refused `unsupported_feature`: package
//!   registration is not served (API-B29 Planned). So is `resources`.
//! - `initial_config` (EX-D0-04 "configure", the storage half; the owner conditions of 24 November 2026, nv-stx
//!   (1)-(8), nv-stx3, nv-stx6 (a)-(f)) is a [`ConfigChanges`] list applied to `{}` and checked as the complete
//!   candidate against the staged release descriptor's `system` scope ([`crate::installation_config`]); a change of
//!   any other shape is `validation_failed` naming `initial_config`. The `PATCH`'s `config` is the same list applied
//!   to the stored settings. `{}` (no change) is a no-op in both.
//! - `desired_state` must be `"active"`; anything else is `unsupported_feature`.
//! - `expected_generation` is a canonical decimal string, the installation generation `n` the caller expects current.
//! - `target_instance` is checked here for its shape only; the agent admits only an entry of SEAM-19's closed
//!   `HOSTABLE_PROVIDERS` list. It is required exactly when the staged release is a `provider` (S2.7 3e B1, nv-stx3's
//!   SEAM-17 ruling of 15 November 2026): a `plugin` release names none, and the agent refuses one that does
//!   (`validation_failed` naming `target_instance`). A plugin create answers `201` with [`InstallationAccepted::state`]
//!   [`STATE_INSTALLED`].
//!
//! `POST …/{installation_id}/revoke` takes [`RevokeRequest`] (its `reason` checked by the `0x8032` key 25 rule of
//! `nv-stx-config`, this crate's L1 same-layer edge) and answers [`InstallationRevoked`].
//!
//! The answer is SEAM-17 §3.14.3's 202 operation: [`InstallationAccepted`] carries the installation ID, the
//! `plugin_installation` operation (poll `GET /v1/operations/{operation_id}`, also the `Location` header) and the
//! §3.9 plugin-change warning, byte-identical to MVP §20 L1456 (INV-MGT-21). Pure: no I/O.
//!
//! `PATCH …/{installation_id}` (S2.2 task 5b) takes [`InstallationPatch`] and answers the same 202 shape, with the
//! installation's new [`Revision`]; `GET …/{installation_id}` answers [`InstallationView`] with that revision as its
//! `ETag`. The PATCH records the desired state only: the effective `state` follows the provider unit (SEAM-16 owner
//! ruling; ADMIN §3 L103).

use serde::{Deserialize, Serialize};

use crate::auth::WarningView;
use crate::config::DesiredGeneration;
pub use crate::installation_config::ConfigChanges;
use crate::meta::Revision;
use crate::operation::Operation;
use crate::pcfg::settings::Change;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::InstallationId;

/// The collection path.
pub const INSTALLATIONS_PATH: &str = "/v1/system/plugin-installations";

/// SEAM-17 §3.9's warning code of every plugin or provider change.
pub const PLUGIN_CHANGE_WARNING_CODE: &str = "plugin_change_compatibility";

// SEAM-17 INV-MGT-21: the text is byte-identical to MVP §20 L1456 (a test reads that line as its oracle)
/// SEAM-17 §3.9's warning text, MVP §20 L1456 verbatim.
pub const PLUGIN_CHANGE_WARNING_TEXT: &str = "Changing, disabling or removing this plugin may make existing \
data, backups or plugin state unusable and may interrupt services. You are responsible for compatibility, \
migration and recovery. nv-stx does not preserve compatibility with the previous plugin or configuration.";

/// The one `desired_state` v1 accepts.
pub const DESIRED_ACTIVE: &str = "active";

/// The longest `target_instance` text.
pub const MAX_INSTANCE_BYTES: usize = 64;

/// `release`: the pinned artifact only ("no latest"); the registered-package members are refused in v1.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationRelease {
    /// The staged, verified artifact (`sha256:<64 lowercase hex>`).
    pub artifact_digest: ArtifactDigest,
    /// Refused when present (`unsupported_feature`): registration is not served.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_id: Option<serde_json::Value>,
    /// Refused when present (`unsupported_feature`): registration is not served.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_id: Option<serde_json::Value>,
}

/// The request body, v1.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationCreate {
    /// The release to install.
    pub release: InstallationRelease,
    /// The hosted provider instance, e.g. `cp-023`: required exactly when the release is a `provider` (S2.7 3e B1,
    /// nv-stx3's SEAM-17 ruling of 15 November 2026). A `plugin` release names none: present, it is `validation_failed`
    /// naming `target_instance` (the agent decides, from the staged release's kind; [`Self::check`] checks the shape
    /// when it is present). A JSON `null` is present, not absent: it does not read.
    #[serde(
        default,
        deserialize_with = "present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub target_instance: Option<String>,
    /// The installation generation `n` the caller expects current; the activation writes `n + 1`.
    pub expected_generation: DesiredGeneration,
    /// Must be [`DESIRED_ACTIVE`].
    pub desired_state: String,
    /// The `system`-scope settings to install with, as changes applied to `{}` (module doc); absent or `{}` is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_config: Option<ConfigChanges>,
    /// Refused when present (`unsupported_feature`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<serde_json::Value>,
}

/// A member that, when present, is a string: absent is `None` (the field's `default`), and `null` or any other type
/// does not read.
fn present_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

/// Why a well-formed body is refused, in the order [`InstallationCreate::check`] tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateRefusal {
    /// A member v1 does not serve is present, or `desired_state` is not `active`: `unsupported_feature`.
    Unsupported(&'static str),
    /// The member is malformed: `validation_failed` naming it.
    Field(&'static str),
}

impl InstallationCreate {
    /// The owner ruling's checks: first the members v1 does not serve, then `desired_state`, then the shapes of
    /// `target_instance` (1..=64 bytes of `[a-z0-9-]`, a letter first) and `expected_generation` (at most
    /// 2^53 - 2, so `n + 1` fits SEAM-19's helper bound).
    ///
    /// # Errors
    /// The first [`CreateRefusal`].
    pub fn check(&self) -> Result<(), CreateRefusal> {
        for (present, field) in [
            (self.release.package_id.is_some(), "release.package_id"),
            (self.release.release_id.is_some(), "release.release_id"),
            (self.resources.is_some(), "resources"),
        ] {
            if present {
                return Err(CreateRefusal::Unsupported(field));
            }
        }
        if self.desired_state != DESIRED_ACTIVE {
            return Err(CreateRefusal::Unsupported("desired_state"));
        }
        if self.initial_changes().is_none() {
            return Err(CreateRefusal::Field("initial_config"));
        }
        // S2.7 3e B1: absent is the plugin form; whether the release's kind allows absence is the agent's check
        if let Some(t) = self.target_instance.as_deref().map(str::as_bytes) {
            let shaped = t.len() <= MAX_INSTANCE_BYTES
                && t.first().is_some_and(u8::is_ascii_lowercase)
                && t.iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
            if !shaped {
                return Err(CreateRefusal::Field("target_instance"));
            }
        }
        if self.expected_generation.get() >= MAX_EXPECTED_GENERATION_EXCLUSIVE {
            return Err(CreateRefusal::Field("expected_generation"));
        }
        Ok(())
    }

    /// `initial_config`'s changes (none when it is absent); `None` when one is not a `set` or `unset` of the PCFG form.
    #[must_use]
    pub fn initial_changes(&self) -> Option<Vec<Change>> {
        self.initial_config
            .as_ref()
            .map_or(Some(Vec::new()), ConfigChanges::to_changes)
    }
}

/// `expected_generation` must be below this: SEAM-19's helper caps a generation at 2^53 - 1, so `n + 1` must fit.
pub const MAX_EXPECTED_GENERATION_EXCLUSIVE: u64 = (1 << 53) - 1;

/// [`InstallationPatch::desired_state`] that enables an installation (SEAM-17 §3.14.3 `DesiredState::Enabled`).
pub const DESIRED_ENABLED: &str = "enabled";
/// [`InstallationPatch::desired_state`] that disables an installation (`DesiredState::Disabled`).
pub const DESIRED_DISABLED: &str = "disabled";
/// SEAM-16's `DesiredInstallState::Removed`: the DELETE's, never this PATCH's (`unsupported_feature`); a removed
/// installation's view shows it (S2.2 task 5d-a).
pub const DESIRED_REMOVED: &str = "removed";

/// The path of installation `id` (`PATCH` target, and the `plugin_installation` operation's `target`).
#[must_use]
pub fn installation_path(id: &InstallationId) -> String {
    format!("{INSTALLATIONS_PATH}/{}", id.to_text())
}

/// `PATCH /v1/system/plugin-installations/{installation_id}` (`system.plugin_installations.update`, SEAM-17 §3.14.3;
/// S2.2 task 5b, code first): v1 changes the desired state only. `If-Match` is required (the installation's revision,
/// `"<n>"`).
/// - `desired_state` is required: [`DESIRED_ENABLED`] or [`DESIRED_DISABLED`]; [`DESIRED_REMOVED`] is
///   `unsupported_feature` (removal is the DELETE, not served); any other value is `validation_failed`.
/// - `release` may be present and is then `unsupported_feature`: a release change goes through a new `POST` at the next
///   generation (with its own `initial_config`).
/// - `config` (EX-D0-04 configure) is a [`ConfigChanges`] list applied to the stored `system`-scope settings
///   ([`crate::installation_config`]); a change of another shape is `validation_failed` naming `config`. One PATCH
///   changes the desired state or the settings, never both: both present is `unsupported_feature` naming `config` (each
///   is its own record). With `config`, `desired_state` may be absent.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationPatch {
    /// [`DESIRED_ENABLED`] or [`DESIRED_DISABLED`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_state: Option<String>,
    /// Refused when present (`unsupported_feature`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<serde_json::Value>,
    /// The settings changes; `{}` is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<ConfigChanges>,
}

/// A desired-state change a checked [`InstallationPatch`] asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesiredChange {
    /// `enabled`: the desired state becomes enabled, for the current pinned release at its current generation.
    Enable,
    /// `disabled`: the desired state becomes disabled, keeping the release and its generation.
    Disable,
}

/// What a checked [`InstallationPatch`] asks for.
#[derive(Clone, Debug, PartialEq)]
pub enum PatchChange {
    /// A desired-state change.
    Desired(DesiredChange),
    /// A settings change (possibly empty: the no-op).
    Config(Vec<Change>),
}

impl InstallationPatch {
    /// The v1 checks, in order: the members v1 does not serve, then `config` (its shape, and never beside
    /// `desired_state`), then `desired_state`.
    ///
    /// # Errors
    /// The first [`CreateRefusal`].
    pub fn check(&self) -> Result<PatchChange, CreateRefusal> {
        if self.release.is_some() {
            return Err(CreateRefusal::Unsupported("release"));
        }
        if let Some(c) = &self.config {
            if self.desired_state.is_some() {
                return Err(CreateRefusal::Unsupported("config"));
            }
            return c
                .to_changes()
                .map(PatchChange::Config)
                .ok_or(CreateRefusal::Field("config"));
        }
        match self.desired_state.as_deref() {
            Some(DESIRED_ENABLED) => Ok(PatchChange::Desired(DesiredChange::Enable)),
            Some(DESIRED_DISABLED) => Ok(PatchChange::Desired(DesiredChange::Disable)),
            Some(DESIRED_REMOVED) => Err(CreateRefusal::Unsupported("desired_state")),
            _ => Err(CreateRefusal::Field("desired_state")),
        }
    }
}

/// The 202 body: the installation, its operation and the §3.9 warning.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationAccepted {
    /// The installation this create minted (SEAM-02 0x0042; a replay names the same one).
    pub installation_id: InstallationId,
    /// The `plugin_installation` operation; its outcome is read from `GET /v1/operations/{operation_id}`.
    pub operation: Operation,
    /// `[plugin_change_compatibility]`, the text of MVP §20 L1456 (INV-MGT-21).
    pub warnings: Vec<WarningView>,
    /// The PATCH's only (S2.2 task 5b): the installation's revision once the answer's desired state is recorded, the
    /// next `If-Match` ([`Revision::etag`]). Absent on a create's answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<Revision>,
    /// A plugin create's only (S2.7 3e B1): [`STATE_INSTALLED`], the state its `201` answers with (the release staged,
    /// never activated). Absent on a provider create's `202` and on the PATCH's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

/// The effective state of a plugin installation whose release is staged and never activated (S2.7 3e B1; the `0x8032`
/// record's state 6): a plugin create answers `201` with it.
pub const STATE_INSTALLED: &str = "installed";

/// [`InstallationView::state_reason`] while the desired state is recorded and the effective state has not followed
/// it: the provider unit edge is not served yet (S2.2 task 5b records the desired state only; SEAM-16 owner ruling).
pub const STATE_REASON_PENDING_UNIT_EDGE: &str = "pending_unit_edge";

/// [`InstallationView::state_reason`] and [`InstallationRemoved::state_reason`] of a removed installation (S2.2 task
/// 5d-a): its release directory and active link are kept, their reclaim pending (a later slice reclaims them); the
/// `0x8032` removal record says the same (key 22).
pub const STATE_REASON_RELEASE_KEPT: &str = "release_kept_reclaim_pending";

/// [`InstallationView::state_reason`] of a plugin installation whose `installed` record is journalled while its
/// create's operation has not settled: the helper's `InstallRelease` has not answered yet (S2.7 3e B1; nv-stx3's
/// SEAM-17 ruling M1 of 16 November 2026: the write order stays, the view says the release is still pending). Absent
/// once the operation succeeded; a `failed` record supersedes the `installed` one.
pub const STATE_REASON_INSTALL_PENDING: &str = "install_pending";

/// The `?teardown=` query word of `DELETE …/{installation_id}` (SEAM-17 §3.14.3).
pub const TEARDOWN_PARAM: &str = "teardown";
/// `?teardown=drain`, the default.
pub const TEARDOWN_DRAIN: &str = "drain";
/// `?teardown=cancel`.
pub const TEARDOWN_CANCEL: &str = "cancel";

/// The answer of `DELETE /v1/system/plugin-installations/{installation_id}` (`system.plugin_installations.delete`,
/// SEAM-17 §3.14.3; S2.2 task 5d-a, code first): the installation removed. 200 with no operation when no provider was
/// running from it, or when its running provider is cancelled (nothing in the runtime waits; the release files are
/// kept, [`STATE_REASON_RELEASE_KEPT`]). 202 with `operation` (S2.2 task 5d-b-3, plan A4) when an active installation's
/// running provider is drained: the operation ends `succeeded` once the provider closed its session after `SHUTDOWN`
/// within the grace and was stopped, or `failed` with `EXT_PROVIDER_STOP_FORCED` when it was stopped without that (the
/// removal itself is committed either way).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationRemoved {
    /// The installation removed.
    pub installation_id: InstallationId,
    /// `removed`.
    pub state: String,
    /// The effective state read in the removing transaction (`failed`, `revoked`, `active`, or, for a plugin
    /// installation whose create has settled, `installed`; S2.7 3e removal).
    pub prior_state: String,
    /// [`TEARDOWN_DRAIN`] or [`TEARDOWN_CANCEL`], as asked for (default drain).
    pub teardown: String,
    /// [`STATE_REASON_RELEASE_KEPT`].
    pub state_reason: String,
    /// The installation's revision after the removal (the number of its journal records).
    pub revision: Revision,
    /// The drain's operation (S2.2 task 5d-b-3): present exactly when the answer is 202.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<Operation>,
    /// `[plugin_change_compatibility]`, the text of MVP §20 L1456 (INV-MGT-21).
    pub warnings: Vec<WarningView>,
}

/// The action segment of `POST /v1/system/plugin-installations/{installation_id}/revoke` (SEAM-17 §3.14.3).
pub const REVOKE_SUFFIX: &str = "/revoke";

/// The path of installation `id`'s revoke action.
#[must_use]
pub fn revoke_path(id: &InstallationId) -> String {
    format!("{}{REVOKE_SUFFIX}", installation_path(id))
}

/// The revoke's `mode` words: [`TEARDOWN_DRAIN`] (the default) and [`TEARDOWN_CANCEL`], exactly the words the removal's
/// `?teardown=` takes.
pub const REVOKE_MODES: [&str; 2] = [TEARDOWN_DRAIN, TEARDOWN_CANCEL];

/// The request body of `POST …/{installation_id}/revoke` (SEAM-17 §3.14.3 `RevokeRequest { reason, mode }`; code
/// first). Unknown members are refused, `deadline_s` among them (no stop path exists, so a drain deadline would be a
/// promise the node cannot keep), and so is a `mode` that is not a string (SEAM-17's `Drain { deadline_s }` object).
/// - `reason` is required: the `0x8032` key 25 rule ([`nv_stx_config::installation_record::reason_ok`]: 1..=256
///   bytes of UTF-8 without a Unicode Cc or Cf character), stored exactly as received, and never shaped like a token
///   or key ([`secret_shaped`]): otherwise `validation_failed` naming `reason`.
/// - `mode` is optional: `drain` (the default) or `cancel`, the removal's teardown words; anything else is
///   `validation_failed` naming `mode`. It is recorded (the audit details' `mode`) and has no other effect yet: the
///   agent has no stop path to the hosted supervisors.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    /// Why the installation is revoked: free operator text, kept in the record, never in the audit stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `drain` or `cancel`; absent is `drain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

/// A checked [`RevokeRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeAsked {
    /// The reason, exactly as received.
    pub reason: String,
    /// The mode asked for.
    pub mode: nv_stx_config::installation_record::Teardown,
}

impl RevokeRequest {
    /// The v1 checks, in order: `reason` (present, the key 25 rule, not secret-shaped), then `mode`.
    ///
    /// # Errors
    /// [`CreateRefusal::Field`] naming the first member refused.
    pub fn check(&self) -> Result<RevokeAsked, CreateRefusal> {
        use nv_stx_config::installation_record::{Teardown, reason_ok};
        let reason = match self.reason.as_deref() {
            Some(r) if reason_ok(r) && !secret_shaped(r) => r.to_owned(),
            _ => return Err(CreateRefusal::Field("reason")),
        };
        let mode = match self.mode.as_deref() {
            None | Some(TEARDOWN_DRAIN) => Teardown::Drain,
            Some(TEARDOWN_CANCEL) => Teardown::Cancel,
            Some(_) => return Err(CreateRefusal::Field("mode")),
        };
        Ok(RevokeAsked { reason, mode })
    }
}

/// Whether `text`, or any whitespace-separated word of it, is shaped like key or token material: nv-stxctl's rule for
/// a secret-looking argument (`tools/nv-stxctl/src/recovery.rs` `looks_secret`, the broader of the CLI's two; a binary
/// this crate cannot import), so a secret pasted as a reason is refused rather than journalled: a PEM armour line
/// (`-----BEGIN`), an nv-stx token prefix (`nvx1`, SEAM-17 §3.24.1's shape), or 43 or more bytes of base64 or
/// base64url alphabet only.
#[must_use]
pub fn secret_shaped(text: &str) -> bool {
    let word = |a: &str| {
        a.contains("-----BEGIN")
            || a.starts_with("nvx1")
            || (a.len() >= 43
                && a.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'_' | b'=')))
    };
    word(text) || text.split_whitespace().any(word)
}

/// The 202 of `POST /v1/system/plugin-installations/{installation_id}/revoke` (`system.plugin_installations.revoke`,
/// SEAM-17 §3.14.3 and §3.7; SEAM-16 §3.7.2 `Active -> Revoked`; code first): the installation is `revoked`, its
/// revocation floor recorded (SEAM-16 §3.3 `RevocationFloor`), and its `plugin_installation` operation, already
/// `succeeded` (the provider unit is not stopped by this slice). The request body is a [`RevokeRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationRevoked {
    /// The installation revoked.
    pub installation_id: InstallationId,
    /// `revoked`.
    pub state: String,
    /// The effective state read in the revoking transaction (`active`).
    pub prior_state: String,
    /// The revocation floor the `0x8032` record holds (key 7): a release of this scope installs again only at a
    /// manifest `security_version` at or above it. A canonical decimal string.
    pub revocation_floor: DesiredGeneration,
    /// The `plugin_installation` operation of the revoke.
    pub operation: Operation,
    /// The installation's revision after the revoke (the number of its journal records).
    pub revision: Revision,
    /// `[plugin_change_compatibility]`, the text of MVP §20 L1456 (INV-MGT-21).
    pub warnings: Vec<WarningView>,
}

/// `GET /v1/system/plugin-installations/{installation_id}` (`system.plugin_installations.get`; S2.2 task 5b, code
/// first): one installation. `ETag` is its revision ([`Revision::etag`]), the `If-Match` of its `PATCH`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationView {
    /// The installation.
    pub installation_id: InstallationId,
    /// The hosted provider instance, e.g. `cp-023`; absent for a plugin installation (S2.7 3e B1), which has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_instance: Option<String>,
    /// The installed release (`sha256:<64 lowercase hex>`).
    pub artifact_digest: ArtifactDigest,
    /// The installation generation, a canonical decimal string.
    pub generation: DesiredGeneration,
    /// The effective state: `activating`, `active`, `failed`, `removed`, `revoked` or (a plugin installation's)
    /// [`STATE_INSTALLED`] (SEAM-19 §3.17's record state; it follows the provider unit, never the desired state alone).
    pub state: String,
    /// The desired state the operator recorded: [`DESIRED_ENABLED`] or [`DESIRED_DISABLED`]; [`DESIRED_REMOVED`] once
    /// the installation is removed (S2.2 task 5d-a).
    pub desired_state: String,
    /// Whether this node's run set selects this installation for its instance (the SEAM-17 owner's view-only ruling,
    /// 16 November 2026): derived, never stored. It is the selection, not liveness: a selected installation whose
    /// provider is down is still current. `state` and `desired_state` keep the record's truth, so a replaced
    /// installation reads `active` and `current: false`.
    pub current: bool,
    /// The current installation of the same instance, present only when this one is not `current` and the selected
    /// installation is `active`; absent (never `null`) otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<InstallationId>,
    /// The revision: the number of the installation's journal records, at least 1.
    pub revision: Revision,
    /// `failed` only: the registered SEAM-20 code name that failed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dep_code: Option<String>,
    /// Why `state` does not yet reflect `desired_state` ([`STATE_REASON_PENDING_UNIT_EDGE`]), for a removed
    /// installation that its release files are kept ([`STATE_REASON_RELEASE_KEPT`]), or for an `installed` plugin
    /// installation that its create's `InstallRelease` has not settled ([`STATE_REASON_INSTALL_PENDING`]); absent
    /// otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_reason: Option<String>,
    /// A revoked installation's revocation floor (`0x8032` key 7, kept by its removal too); absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_floor: Option<DesiredGeneration>,
    /// A revoked installation's reason, as its revoke received it (`0x8032` key 25); absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The stored `system`-scope settings (`0x8032` version 6 key 26), present exactly when the installation's latest
    /// record carries settings; absent for a configless installation, whose view is unchanged (PRESERVE).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<serde_json::Value>,
    /// With `config`: `sha256:<64 lowercase hex>` over its canonical text (key 27).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_digest: Option<String>,
    /// With `config`: the release descriptor's `schema_digest` the settings were validated against (key 28).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_schema_digest: Option<String>,
    /// With `config`: always `false` in this slice (nv-stx's condition (7)): the settings are stored, and nothing
    /// delivers them to a running provider yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_applied: Option<bool>,
}

/// The view's `sha256:<hex>` text of a 32-byte digest.
#[must_use]
pub fn digest_text(d: &[u8; 32]) -> String {
    let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

/// `GET /v1/system/plugin-installations`'s operation name (SEAM-17 §3.14.3 "GET lists/reads").
pub const LIST_OPERATION: &str = "system.plugin_installations.list";

/// The domain string the list cursor's binding hashes first: the audit list's cursor form (`page_size` and `cursor`,
/// [`crate::audit::PARAMS`]) under this list's own domain, so another list's cursor never resolves here.
pub const LIST_CURSOR_DOMAIN: &[u8] = b"nv-stx.installations-cursor.v1";

/// One page of `GET /v1/system/plugin-installations` (`system.plugin_installations.list`, SEAM-17 §3.14.3 and §3.5):
/// the installations the caller may read, each the [`InstallationView`] its own `GET …/{installation_id}` answers,
/// ordered by `target_instance` (ascending bytes), then `generation` descending, then `installation_id` ascending.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationList {
    /// The page, in the list's order.
    pub items: Vec<InstallationView>,
    /// The cursor of the next page; `null` when nothing followed at the time of reading.
    pub next_cursor: Option<String>,
}

/// SEAM-17 §3.9's plugin-change warning (`code` and `text`; the `Warning` component carries no `change`/`subject`
/// yet).
#[must_use]
pub fn plugin_change_warning() -> WarningView {
    WarningView {
        code: PLUGIN_CHANGE_WARNING_CODE.to_owned(),
        text: PLUGIN_CHANGE_WARNING_TEXT.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )] // test module; SEAM-01 §3.11
    use super::*;

    const D: &str = "sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";

    fn body(extra: &str) -> String {
        format!(
            r#"{{"release":{{"artifact_digest":"{D}"{extra}}},"target_instance":"cp-023","expected_generation":"0","desired_state":"active"}}"#
        )
    }

    /// SEAM-17 INV-MGT-21: the text is MVP §20 L1456's quoted sentence, read from the architecture document itself.
    #[test]
    fn the_warning_text_is_mvp_l1456() {
        let mvp = include_str!("../../../PLANS/architecture/MVP-ARCHITECTURE.md");
        let line = mvp.lines().nth(1455).expect("MVP has a line 1456");
        assert!(
            line.contains(PLUGIN_CHANGE_WARNING_TEXT),
            "MVP L1456 does not quote the warning: {line}"
        );
    }

    /// ALLOW: the ruling's v1 body reads and passes. DENY: each member v1 does not serve is unsupported, a desired
    /// state other than active is unsupported, a malformed instance or generation names its field, and an unknown
    /// member or a JSON-number generation does not read.
    #[test]
    fn the_v1_body_and_its_refusals() {
        let ok: InstallationCreate = serde_json::from_str(&body("")).unwrap();
        assert_eq!(ok.check(), Ok(()));
        assert_eq!(ok.expected_generation.get(), 0);
        for (extra, field) in [
            (r#","package_id":"p""#, "release.package_id"),
            (r#","release_id":"r""#, "release.release_id"),
        ] {
            let r: InstallationCreate = serde_json::from_str(&body(extra)).unwrap();
            assert_eq!(r.check(), Err(CreateRefusal::Unsupported(field)));
        }
        let mut v: serde_json::Value = serde_json::from_str(&body("")).unwrap();
        v["resources"] = serde_json::json!({});
        let r: InstallationCreate = serde_json::from_value(v).unwrap();
        assert_eq!(r.check(), Err(CreateRefusal::Unsupported("resources")));
        // EX-D0-04 configure. ALLOW: initial_config `{}` and a set read and check; DENY: a change of another shape names
        // initial_config, and a non-object initial_config does not read
        for (cfg, changes) in [
            (serde_json::json!({}), 0),
            (
                serde_json::json!({"changes": [{"op": "set", "path": "/level", "value": 3}]}),
                1,
            ),
        ] {
            let mut v: serde_json::Value = serde_json::from_str(&body("")).unwrap();
            v["initial_config"] = cfg;
            let r: InstallationCreate = serde_json::from_value(v).unwrap();
            assert_eq!(r.check(), Ok(()));
            assert_eq!(r.initial_changes().map(|c| c.len()), Some(changes));
        }
        assert_eq!(ok.initial_changes(), Some(vec![]));
        let mut v: serde_json::Value = serde_json::from_str(&body("")).unwrap();
        v["initial_config"] = serde_json::json!({"changes": [{"op": "set", "path": "/level"}]});
        let r: InstallationCreate = serde_json::from_value(v).unwrap();
        assert_eq!(r.check(), Err(CreateRefusal::Field("initial_config")));
        let mut v: serde_json::Value = serde_json::from_str(&body("")).unwrap();
        v["initial_config"] = serde_json::json!("changes");
        assert!(serde_json::from_value::<InstallationCreate>(v).is_err());
        for state in ["enabled", "disabled", "Active", ""] {
            let mut r = ok.clone();
            r.desired_state = state.to_owned();
            assert_eq!(
                r.check(),
                Err(CreateRefusal::Unsupported("desired_state")),
                "{state}"
            );
        }
        // S2.7 3e B1. ALLOW: no target_instance is the plugin form; its shape is checked only when present
        let mut v: serde_json::Value = serde_json::from_str(&body("")).unwrap();
        v.as_object_mut().unwrap().remove("target_instance");
        let plugin: InstallationCreate = serde_json::from_value(v).unwrap();
        assert_eq!(plugin.target_instance, None);
        assert_eq!(plugin.check(), Ok(()));
        assert!(
            !serde_json::to_string(&plugin)
                .unwrap()
                .contains("target_instance")
        );
        // DENY: a null target_instance is present, never absence's second spelling: it does not read
        let mut v: serde_json::Value = serde_json::from_str(&body("")).unwrap();
        v["target_instance"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<InstallationCreate>(v).is_err());
        for inst in ["", "CP-023", "../x", "cp/023", "1cp", &"a".repeat(65)] {
            let mut r = ok.clone();
            r.target_instance = Some(inst.to_owned());
            assert_eq!(
                r.check(),
                Err(CreateRefusal::Field("target_instance")),
                "{inst}"
            );
        }
        let mut r = ok.clone();
        r.expected_generation = DesiredGeneration::new(MAX_EXPECTED_GENERATION_EXCLUSIVE);
        assert_eq!(r.check(), Err(CreateRefusal::Field("expected_generation")));
        r.expected_generation = DesiredGeneration::new(MAX_EXPECTED_GENERATION_EXCLUSIVE - 1);
        assert_eq!(r.check(), Ok(()));
        let mut v: serde_json::Value = serde_json::from_str(&body("")).unwrap();
        v["expected_generation"] = serde_json::json!(0);
        assert!(serde_json::from_value::<InstallationCreate>(v).is_err());
        let mut v: serde_json::Value = serde_json::from_str(&body("")).unwrap();
        v["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<InstallationCreate>(v).is_err());
    }

    /// The plugin form a bench kit sends to `system.plugin_installations.create`. S2.6 s26r run 13 sent the first DENY
    /// body below (a JSON-number generation and no `desired_state`) and got 422, which the agent answers for any body
    /// that does not read. ALLOW: the string generation with `desired_state` reads and checks. DENY: a JSON-number
    /// generation, a missing `desired_state`, or both, do not read.
    #[test]
    fn the_plugin_form_body_needs_a_string_generation_and_a_desired_state() {
        let read = |generation: &str, state: &str| {
            serde_json::from_str::<InstallationCreate>(&format!(
                r#"{{"release":{{"artifact_digest":"{D}"}},"expected_generation":{generation}{state}}}"#
            ))
        };
        let ok = read(r#""0""#, r#","desired_state":"active""#).unwrap();
        assert_eq!(ok.target_instance, None);
        assert_eq!(ok.check(), Ok(()));
        for (generation, state) in [
            ("0", ""),
            ("0", r#","desired_state":"active""#),
            (r#""0""#, ""),
        ] {
            assert!(read(generation, state).is_err(), "{generation}{state}");
        }
    }

    /// S2.2 task 5b. ALLOW: `enabled` and `disabled` read and check; (EX-D0-04 configure) `config` alone reads as its
    /// changes, `{}` as none. DENY: `removed` and `release` are unsupported, and so is `config` beside a desired state;
    /// a `config` change of another shape names `config`; a missing or unknown desired state names the field; an
    /// unknown member does not read.
    #[test]
    fn the_v1_patch_and_its_refusals() {
        let p = |s: &str| serde_json::from_str::<InstallationPatch>(s);
        assert_eq!(
            p(r#"{"desired_state":"enabled"}"#).unwrap().check(),
            Ok(PatchChange::Desired(DesiredChange::Enable))
        );
        assert_eq!(
            p(r#"{"desired_state":"disabled"}"#).unwrap().check(),
            Ok(PatchChange::Desired(DesiredChange::Disable))
        );
        assert_eq!(
            p(r#"{"config":{}}"#).unwrap().check(),
            Ok(PatchChange::Config(vec![]))
        );
        assert_eq!(
            p(r#"{"config":{"changes":[{"op":"unset","path":"/level"}]}}"#)
                .unwrap()
                .check(),
            Ok(PatchChange::Config(vec![Change::Unset {
                path: "/level".into()
            }]))
        );
        for (body, want) in [
            (
                r#"{"desired_state":"removed"}"#,
                CreateRefusal::Unsupported("desired_state"),
            ),
            (
                r#"{"desired_state":"enabled","release":{}}"#,
                CreateRefusal::Unsupported("release"),
            ),
            (
                r#"{"desired_state":"disabled","config":{}}"#,
                CreateRefusal::Unsupported("config"),
            ),
            (
                r#"{"config":{"changes":[{"op":"set","path":"/level"}]}}"#,
                CreateRefusal::Field("config"),
            ),
            (r"{}", CreateRefusal::Field("desired_state")),
            (
                r#"{"desired_state":"active"}"#,
                CreateRefusal::Field("desired_state"),
            ),
            (
                r#"{"desired_state":"Enabled"}"#,
                CreateRefusal::Field("desired_state"),
            ),
        ] {
            assert_eq!(p(body).unwrap().check(), Err(want), "{body}");
        }
        assert!(p(r#"{"desired_state":"enabled","extra":1}"#).is_err());
        assert!(p(r#"{"desired_state":1}"#).is_err());
        assert_eq!(REVOKE_MODES, [TEARDOWN_DRAIN, TEARDOWN_CANCEL]);
        let id = InstallationId::from_bytes([0x17; 16]).unwrap();
        assert_eq!(
            installation_path(&id),
            format!("{INSTALLATIONS_PATH}/{}", id.to_text())
        );
    }

    /// The revoke body: `reason` required (the key 25 rule, never secret-shaped), `mode` drain (default) or cancel,
    /// unknown members (`deadline_s`) and a non-string `mode` refused by the parse.
    #[test]
    fn the_v1_revoke_body_and_its_refusals() {
        use nv_stx_config::installation_record::Teardown;
        let p = |s: &str| serde_json::from_str::<RevokeRequest>(s);
        let ok = |s: &str| p(s).unwrap().check().unwrap();
        assert_eq!(
            ok(r#"{"reason":"credential leak"}"#),
            RevokeAsked {
                reason: "credential leak".into(),
                mode: Teardown::Drain
            }
        );
        assert_eq!(ok(r#"{"reason":"x","mode":"drain"}"#).mode, Teardown::Drain);
        assert_eq!(
            ok(r#"{"reason":"x","mode":"cancel"}"#).mode,
            Teardown::Cancel
        );
        // 256 bytes of prose-shaped text (a single 256-byte base64-alphabet word would be secret-shaped)
        let max = "r ".repeat(128);
        assert_eq!(ok(&format!(r#"{{"reason":"{max}"}}"#)).reason, max);
        assert_eq!(ok(r#"{"reason":"révoqué"}"#).reason, "révoqué");
        let long = "r".repeat(257);
        let cf_body = |c: u32| format!(r#"{{"reason":"a{}b"}}"#, char::from_u32(c).unwrap());
        for (body, field) in [
            ("{}", "reason"),
            (r#"{"mode":"drain"}"#, "reason"),
            (r#"{"reason":""}"#, "reason"),
            (&*format!(r#"{{"reason":"{long}"}}"#), "reason"),
            (r#"{"reason":"a\nb"}"#, "reason"),
            (r#"{"reason":"a\u0000b"}"#, "reason"),
            // U+202E and U+200B (Cf characters), built from their code points: a literal would hide them
            (&*cf_body(0x202e), "reason"),
            (&*cf_body(0x200b), "reason"),
            (r#"{"reason":"nvx1a_0123456789abcdef"}"#, "reason"),
            (r#"{"reason":"leaked nvx1r_abcdefghijklmnop"}"#, "reason"),
            (r#"{"reason":"-----BEGIN CERTIFICATE-----"}"#, "reason"),
            (
                r#"{"reason":"key AKIAabcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"}"#,
                "reason",
            ),
            (r#"{"reason":"x","mode":"bogus"}"#, "mode"),
            (r#"{"reason":"x","mode":"Drain"}"#, "mode"),
            (r#"{"reason":"x","mode":""}"#, "mode"),
        ] {
            assert_eq!(
                p(body).unwrap().check(),
                Err(CreateRefusal::Field(field)),
                "{body}"
            );
        }
        for body in [
            r#"{"reason":"x","deadline_s":30}"#,
            r#"{"reason":"x","mode":{"drain":{"deadline_s":30}}}"#,
            r#"{"reason":7}"#,
            r#"{"reason":"x","mode":2}"#,
            "",
        ] {
            assert!(p(body).is_err(), "{body}");
        }
        // PRESERVE: ordinary prose, a short hex fragment and a 42-byte word are not secret-shaped
        for text in [
            "credential leak in release 0.5.0",
            "CVE-2026-1234: see ticket OPS-77",
            &"a".repeat(42),
        ] {
            assert!(!secret_shaped(text), "{text}");
        }
        assert!(secret_shaped(&"a".repeat(43)));
    }

    /// The SEAM-17 owner's view-only ruling (16 November 2026), the wire form: `current` is required on every view;
    /// `superseded_by` is an installation ID when present and is left out (never `null`) when `None`.
    #[test]
    fn the_view_requires_current_and_omits_an_absent_successor() {
        let own = InstallationId::from_bytes([0x5a; 16]).unwrap().to_text();
        let succ = InstallationId::from_bytes([0x6b; 16]).unwrap().to_text();
        let succ = succ.as_str();
        let view = |extra: &str| {
            format!(
                r#"{{"installation_id":"{own}","target_instance":"cp-023","artifact_digest":"{D}","generation":"1","state":"active","desired_state":"enabled"{extra},"revision":"1"}}"#
            )
        };
        let p = |s: &str| serde_json::from_str::<InstallationView>(s);
        let current = p(&view(r#","current":true"#)).unwrap();
        assert!(current.current);
        assert_eq!(current.superseded_by, None);
        let out = serde_json::to_value(&current).unwrap();
        assert_eq!(out["current"], true);
        assert!(!out.as_object().unwrap().contains_key("superseded_by"));
        let replaced = p(&view(&format!(
            r#","current":false,"superseded_by":"{succ}""#
        )))
        .unwrap();
        assert_eq!(
            replaced.superseded_by.map(|i| i.to_text()).as_deref(),
            Some(succ)
        );
        assert_eq!(
            serde_json::to_value(&replaced).unwrap()["superseded_by"],
            succ
        );
        // DENY: no current, a successor that is not an installation ID
        for bad in [
            view(""),
            view(r#","current":"true""#),
            view(&format!(
                r#","current":false,"superseded_by":"{}""#,
                succ.replacen("in_", "ab_", 1)
            )),
            view(r#","current":false,"superseded_by":7"#),
        ] {
            assert!(p(&bad).is_err(), "{bad}");
        }
    }

    /// The list's wire form: exactly `items` (each an [`InstallationView`]) and `next_cursor`, which the server writes
    /// as `null` on the last page, never leaving it out. DENY: no `items`, an unknown member, an item that is not a
    /// view.
    #[test]
    fn the_list_carries_items_and_a_nullable_next_cursor() {
        let own = InstallationId::from_bytes([0x5a; 16]).unwrap().to_text();
        let item = format!(
            r#"{{"installation_id":"{own}","target_instance":"cp-023","artifact_digest":"{D}","generation":"1","state":"active","desired_state":"enabled","current":true,"revision":"1"}}"#
        );
        let p = |s: &str| serde_json::from_str::<InstallationList>(s);
        let last = p(&format!(r#"{{"items":[{item}],"next_cursor":null}}"#)).unwrap();
        assert_eq!(last.items.len(), 1);
        assert_eq!(last.next_cursor, None);
        let out = serde_json::to_value(&last).unwrap();
        assert_eq!(
            out.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["items", "next_cursor"]
        );
        assert!(out["next_cursor"].is_null());
        let more = p(r#"{"items":[],"next_cursor":"01ab"}"#).unwrap();
        assert_eq!(more.next_cursor.as_deref(), Some("01ab"));
        for bad in [
            r#"{"next_cursor":null}"#,
            r#"{"items":[],"next_cursor":null,"total":0}"#,
            r#"{"items":[{}],"next_cursor":null}"#,
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
        assert_ne!(LIST_CURSOR_DOMAIN, crate::audit::CURSOR_DOMAIN);
    }
}
