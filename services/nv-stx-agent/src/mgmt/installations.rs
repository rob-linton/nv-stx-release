//! `POST /v1/system/plugin-installations` (`system.plugin_installations.create`, SEAM-17 §3.14.3; WP-D0-07 S1.7 PR-2)
//! has two forms, chosen by the staged release's kind (S2.7 3e B1):
//!
//! - **The plugin form** (no `target_instance`; [`create_plugin`], [`accept_plugin`]): a staged `plugin` release is
//!   journalled `installed` and answered `201` with state `installed`; the worker queues the helper's `InstallRelease`
//!   only ([`run_plugin`]), never `ActivateGeneration` and never a provider unit. A plugin named with a
//!   `target_instance` is `MGT_FIELD_INVALID` on `target_instance`. A plugin is never activated at node level; it runs
//!   per bucket, through a tenant installation and a binding the storage resolver reads (Rule (SEAM-16 §3.7.3)).
//! - **The provider form** (a `target_instance`): SEAM-19 §3.17 steps 1-4 of a provider installation, through the
//!   helper's `InstallRelease` and `ActivateGeneration` verbs (S1.7 PR-1), then the provider's start (S2.2 task
//!   5d-b-1). The rest of this doc is the provider form's, unless it names the plugin form.
//!
//! The provider's start: after `active` is journalled, the agent queues the helper's `UnitControl Start` of `nv-stx-provider@<instance>.socket` with `journal_seq` = that `active` record, and
//! the run set (`super::providers`) adds the instance's supervisor, whose verified `nvpv/1` HELLO is the effective
//! state (`running` or `unavailable`). The run set is recomputed after every `0x8032` append (the `activating` record,
//! then the outcome). A Start (or its preset drop-in) the helper settled as `DEP_HELPER_REFUSED`, without its result's
//! `transient` mark, journals `failed{n + 1}` with that code and `ext.installation.failed` while the `active` record
//! still decides ([`fail_start`]; fsp01 21 November 2026: `service_user_missing` left an `active` installation whose
//! provider could never run); the operation stays `succeeded`. A Start the helper refused transiently, or that never
//! ran, is re-issued by the provider set while the instance's socket is missing ([`starter`]; `super::providers::ProviderSet::restart_missing`), bound to the deciding
//! active record and rate-limited. An instance whose current installation's latest record is desired disabled, failed,
//! removed or revoked and whose socket unit still listens gets the helper's `UnitControl Stop` the same way, bound to that record
//! ([`stopper`]; S2.2 task 5d-b, `super::providers::ProviderSet::stop_unwanted`). The deciding record is the current
//! installation's latest ([`current_installation`]; `nv_stx_config::provider_run::Fold::deciding`), never a replaced
//! installation's newer record. The run set is also recomputed after a desired-state change and a removal, at the
//! provider set ticker's next tick.
//!
//! - **Who.** An unrestricted `node.admin` session on `agent.mgmt` (SEAM-14 INV-AUZ-13); the cluster listener never
//!   reaches here (`session::route` answers it first).
//! - **Order.** `Idempotency-Key` from the head, then the strict v1 body and its checks
//!   ([`InstallationCreate::check`]); the instance must be an entry of SEAM-19's closed `HOSTABLE_PROVIDERS` list.
//!   Then, under one hold of the store, the development-mode read lock and the journal ([`PackageHost::install_txn`]):
//!   1. a key this principal already used on this route replays its first answer when the body names the same
//!      instance, artifact and generation, and is `ERR_IDEMPOTENCY_KEY_REUSED` otherwise. The key, the operation and
//!      the `0x8032` record are journalled, so a replay after a restart still returns the stored ID and mints nothing;
//!   2. no installation may be in flight on the node (an installation whose latest `0x8032` record is `activating`):
//!      `ERR_FAILED_PREREQUISITE`. The helper drains one request at a time;
//!      then (nv-stx6's SEAM-16 ruling on 5d-a) a release any `0x8032` record revoked, a `revoked` record or the
//!      version-3 removal of one, is `DEP_ARTIFACT_REVOKED` (403), with nothing journalled, on every instance, matched
//!      by the exact artifact digest (never the generation). Key 7 is the revoked release's manifest
//!      `security_version` + 1; the floor it sets on other releases of its scope is step 4b's;
//!   3. `expected_generation` must be the instance's current generation `n` (the newest `active` record's, else 0):
//!      otherwise `DEP_GENERATION_CONFLICT`, with nothing journalled;
//!   4. the artifact must be a served, eligible staged record (`ERR_CONCEALED_NOT_FOUND`, `DEP_DEV_ONLY_ARTIFACT`),
//!      of kind `provider`, refused before any journal or queue write otherwise ([`kind_refusal`]): `core` and the
//!      service kinds (`data-service`, `kms-service`, `management-service`, `native-dependency`,
//!      `third-party-runtime`, `profile`) are `validation_failed` (`MGT_FIELD_INVALID` on
//!      `release.artifact_digest`), since SEAM-17 §3.14.2 gives them to `/v1/system/upgrades` and
//!      `/v1/system/service-upgrades`; a `plugin` is `MGT_FIELD_INVALID` on `target_instance`, since a plugin
//!      release takes the plugin form (no `target_instance`, `201` `installed`, `InstallRelease` only; see above);
//!   5. the `InstallationId` (0x0042) and `OperationId` are drawn from the OS CSPRNG, and one batch journals the
//!      `0x8032` `activating{n + 1}` record, the `plugin_installation` operation (`running`) and the
//!      `ext.installation.activating` audit record. The 202 is answered only after that batch's `fdatasync`
//!      (SEAM-17 INV-MGT-07; SEAM-19 INV-DEP-09).
//! - **Then** (a worker thread): `InstallRelease` is queued and its result awaited; on `executed`,
//!   `ActivateGeneration{n}` is queued and awaited. One batch then journals `active{n + 1}` (or `failed{n + 1}` with
//!   the helper's code), the operation's terminal rev and its audit record. A result that never arrives leaves the
//!   `activating` record standing and the operation `awaiting_reconciliation`: the outcome is unknown until the
//!   restart reconciliation ([`reconcile`]; SEAM-19 §3.17 "Crash recovery") decides it from the journal and the disk:
//!   `active` when `ActivateGeneration`'s effect is on disk, else `failed`, never an activation. It runs at the next
//!   agent start, or without a restart (S4.22) for the one installation a `DELETE` names (see "The removal").
//! - **The staged tree** stays: the agent removes a served staged tree only when its record is not durable, so the
//!   tree the helper copies is in place until, and after, `active` is journalled.
//! - **The update** (S2.2 task 5b): `PATCH …/{installation_id}` with `{desired_state: enabled|disabled}`, its
//!   `Idempotency-Key` and one `If-Match` (428 without; the revision's ETag `"r<n>"`, `n` the number of the
//!   installation's `0x8032` records) records the desired state only, in one batch ([`accept_update`]). The record's
//!   `state` is the effective one: it follows the provider unit and never claims what the node does not have (ADMIN
//!   §3 L103; SEAM-16 owner ruling). The unit edge is the next slice.
//! - **The configure** (EX-D0-04 "configure", the storage half; owner conditions of 24 November 2026: nv-stx (1)-(8),
//!   nv-stx3 (SEAM-18), nv-stx6 (a)-(f)): `PATCH …/{installation_id}` with `config` (SEAM-17 `ConfigChanges`) and the
//!   create's `initial_config` ([`initial_settings`]). The release descriptor is read through `staged_view` outside
//!   the store transaction (it takes the store lock), then [`accept_config`] decides under one hold, `If-Match`
//!   included, so a racing PATCH is 412, never a lost update. `nv_stx_mgmt_api::installation_config::configure_system`
//!   checks the complete candidate against the release's `system` scope; a refusal is all or nothing (nothing
//!   journalled, the ETag unchanged) and its problem names the request's JSON Pointer through `Refusal::pointer`, never
//!   a value. An accepted change journals the `0x8032` version-6 record (the revision, and so the ETag, moves), its `succeeded` operation and `ext.installation.configured` (0x00080019, action 74; nv-stx3's grant)
//!   in one batch; a create's settings ride its own batch with `ext.installation.configured` (action 73) beside
//!   `ext.installation.installed`. `{}`, and a change that leaves the settings as they are, is an accepted no-op: no
//!   record, no audit, the same ETag, the 202 of the latest operation. The view reads `config`, `config_digest`,
//!   `config_schema_digest` and `config_applied: false` (stored, never delivered: no provider receives settings in this
//!   slice). A provider's release takes no settings (version 6 is a plugin record's only): cp-023's configless
//!   descriptor refuses any key, and settings another provider would accept are `unsupported_feature`. No log field
//!   carries a settings value or the request body; a refusal logs the path and code only.
//! - **The view** (S2.2 task 5b): `GET …/{installation_id}` ([`view`]) answers the installation, effective and desired
//!   state and its revision as the `ETag`. The SEAM-17 owner's view-only ruling (16 November 2026): `state` and
//!   `desired_state` keep the record's truth, and two derived fields say whether the run set selects it: `current`
//!   (the installation [`current_installation`] names for its instance, through
//!   `nv_stx_config::provider_run::selection`) and `superseded_by` (the current installation, only when this one is not
//!   current and the current one is `active`; for a console delegate, only when its own binding created the current
//!   one, by [`created_by`], else omitted: never an ID the delegate's own GET would conceal, SEAM-17 INV-MGT-09). An
//!   `active` installation with no active successor reads `current: false` with no `superseded_by` and is logged at
//!   `warn`, never refused.
//!   An installed plugin installation's `installed` record reads `state_reason` `install_pending` while its create's
//!   operation has not settled ([`install_pending`]; nv-stx3's ruling M1).
//! - **The list** (SEAM-17 §3.14.3 "GET lists/reads"; nv-stx3's SEAM-17 ruling): `GET …/plugin-installations`
//!   ([`list`]) answers [`InstallationList`], each item built by [`item_view`], the view's own serializer (`current`
//!   and `superseded_by` included). Order: `target_instance` ascending, then `generation` descending, then
//!   `installation_id` ascending. Paging is the audit list's: `page_size` 1..=500 (default 100) and `cursor`, parsed
//!   and issued by `super::audit_read::{parse_query_in, cursor_in}` under [`LIST_CURSOR_DOMAIN`]; the cursor's
//!   position is the journal seq of the installation the page ended with (its first `0x8032` record, which compaction
//!   never folds), and the next page starts after that installation. A cursor naming no installation the caller may
//!   read is `MGT_INVALID_CURSOR`, like every other bad cursor. A page also stops before its items pass
//!   [`LIST_PAGE_BYTES`] (at least one item), so a delegate's page fits one channel response. The node administrator
//!   lists every installation; a console delegate (group `observe`) only those its own binding created
//!   ([`created_ids`], the one rule of [`created_by`]), decided before any installation is read, with `superseded_by`
//!   named only when its binding created the successor (SEAM-17 INV-MGT-09). No query crosses the channel (SEAM-23
//!   §3.12 check 6), so a delegate reads the first page at the default size.
//! - **The console channel** (S2.2 task 5b): the create and the update are `channel_delegable` in group
//!   `installations`, the view in `observe`. `console::dispatch` calls [`serve`] and [`view`] as the binding's
//!   console delegate, after SEAM-23 §3.12 checks 6-7 put the group in the binding's effective set; the operation's
//!   `origin` is then `console_channel`. Request key 10 reaches the update as its `If-Match`. The delegate reads and
//!   updates only an installation its own binding created ([`created_by`], checked before the installation is read):
//!   any other is the concealed 404 (SEAM-17 INV-MGT-09).
//! - **The removal** (S2.2 task 5d-a; nv-stx6's SEAM-16 rulings 5d-a-1..4, nv-stx3's SEAM-17/18 rulings):
//!   `DELETE …/{installation_id}[?teardown=drain|cancel]` ([`remove`]) removes an installation, in group
//!   `installations` over the channel (where no query is delegable, so always `drain`). Order: the
//!   `Idempotency-Key` from the head, the body (none: read and ignored), the query (`teardown` at most once, `drain`
//!   or `cancel`, default `drain`; anything else is `MGT_FIELD_INVALID` on `teardown`), the ID (malformed is the
//!   concealed 404); then under one hold of the store and the journal: a replay of the key (journal-backed: the
//!   removal record holds the principal and the key), a key this principal used on another operation of the
//!   installation (its revoke included: #1909 review L3) `ERR_IDEMPOTENCY_KEY_REUSED`, ownership before the lookup,
//!   an unknown or already removed installation the concealed 404; then the removable check: a `failed` or `revoked`
//!   installation with no provider session up from its release on its instance (nv-stx6's SEAM-16 rulings), or an
//!   `active` one, desired enabled or disabled (S2.2 task 5d-b-3, plan A4), with nothing pending. Anything else
//!   (`activating` or an install pending, a failed or revoked installation's live provider) is `409`
//!   `EXT_INSTALLATION_ACTIVE`, with nothing journalled. **Unknown outcome** (S4.22; card row 43r8): before that
//!   check, an installation pending only because its create's operation is `awaiting_reconciliation` (its helper never
//!   answered; never one still `running`) is settled by the restart reconciliation scoped to it, without a restart
//!   ([`reconcile::reconcile_installation`], the same decision and batch), and the removal is then decided on the
//!   settled record: a `failed` one is removed, one still unanswered stays `409`. One batch: the `0x8032` version-3 `removed` record (the
//!   removal: principal, key, teardown, release files kept; no key 8, since `removed` implies the desired state: the
//!   view derives `desired_state: removed` from the removal and never reads a stored one), for `drain` of the current
//!   installation with a provider session up its `plugin_installation` operation (`running`), and
//!   `ext.installation.removed` (action 76). The 200 follows its `fdatasync`. The removal of an installation that is
//!   not current is journal-only (the SEAM-17 owner's view-only ruling, 16 November 2026): no operation and no
//!   teardown, even when its digest is the running release's. With the current installation's session up, the route
//!   then hands the teardown to the provider
//!   set (S2.2 task 5d-b-3, `ProviderSet::note_removal`): `drain` sends `SHUTDOWN` and waits up to the drain grace
//!   before the helper's Stop, and the operation ends `succeeded`, or `failed` `EXT_PROVIDER_STOP_FORCED` when the
//!   provider was stopped without closing its session in time (plan A4: the removal record and its audit are already
//!   journalled, so the forced stop is recorded in the operation only); `cancel` stops at once, with no operation.
//!   With no session up, the stop set alone decides (a live socket gets the Stop at once; nothing else). The release
//!   directory and active link stay (a later slice reclaims them; `state_reason` `release_kept_reclaim_pending` in the
//!   answer and the view), the artifact stays staged (the staged removal then succeeds), and earlier records are kept.
//!   A plugin installation (S2.7 3e removal; nv-stx6's SEAM-16 ruling, mirroring the provider removal) is removable
//!   from `installed` once its create's operation has settled, or from `failed`; while [`install_pending`] it is `409`
//!   `EXT_INSTALLATION_ACTIVE`, nothing journalled. Its batch is the version-3 record (key 2 `"plugin"`, key 24 `6` or
//!   `3`) and `ext.installation.removed` with the same prior state: a plugin has no provider session, so no drain
//!   and no handoff; the teardown word is recorded as given. Its `releases/<hex>/` stays (no release byte is deleted),
//!   its record no longer counts as installed, and the same release may be created again. **Withdrawal** (the SEAM-19
//!   ruling of 20 November 2026, nv-stx3, (i)-(iv) with amendments A-C; the SEAM-16 owner agrees): when the removal
//!   ends the last live plugin installation of its release (no other installation's latest record of that digest is
//!   a plugin record neither removed nor failed; `provider_run::plugin_live_after`, the helper's own rule), the batch
//!   also journals the removal's `plugin_installation` operation (`running`, between the record and the audit record,
//!   as a drain's), the answer carries it, and a worker then asks the helper's `WithdrawRelease` bound to the
//!   `removed` record's seq ([`run_withdrawal`]); its answer settles the operation (`succeeded`, `failed` with the
//!   helper's code, or `awaiting_reconciliation`, re-asked at the next start by [`reconcile`]: its record is
//!   `removed`, so no later `DELETE` names it and none reconciles it). The helper writes the
//!   marker `releases-withdrawn/<hex>`, and storage then refuses the release at tenant-installation create, binding
//!   create and every dispatch, retiring its workers (`nv-stx-storage` `releases`, `exec::resolver`). A removal that
//!   leaves another live installation of the release, or removes a failed one, stays journal-only (no operation, no
//!   helper request). A reinstall's `InstallRelease` removes the marker once the tree verifies. No new record type.
//! - **The revoke** (SEAM-16 §3.3 `RevocationFloor`, agreed by the SEAM-16 and SEAM-19 owners and the XO):
//!   `POST …/{installation_id}/revoke` ([`revoke`]) revokes an `active` installation (desired enabled or disabled), in
//!   group `installations` over the channel. Order: the head's `Idempotency-Key`, the JSON body
//!   ([`RevokeRequest::check`]: `reason` required, `mode` `drain` (default) or `cancel`; unknown members refused), the
//!   ID (malformed is the concealed 404); then under one hold: a journal-backed replay of the key (the revoke's
//!   operation, the `revoked` record it batched and that batch's audit details: the same installation, reason and
//!   mode replay, anything else is `ERR_IDEMPOTENCY_KEY_REUSED`), a delegate's ownership, an unknown or removed
//!   installation the concealed 404, and anything not `active` (activating, an install pending, already revoked,
//!   failed) `409` `EXT_INSTALLATION_ACTIVE`, with nothing journalled. The revoked release's kept manifest must
//!   read, with a `u32` `security_version`: otherwise the revoke is refused `DEP_MANIFEST_UNKNOWN_REQUIRED` and
//!   nothing is written (no floor is guessed). One batch: the `0x8032` version-4 `revoked` record (key 7 = the
//!   node-scope floor, key 25 = the reason; version 4 keeps no desired state), the `plugin_installation` operation
//!   (`succeeded`) and `ext.installation.revoked` (action 77, with the mode; never the reason: free operator text stays
//!   out of the audit stream); the 202 follows its `fdatasync`. The floor is the release's manifest `security_version`
//!   plus 1, raised to the highest floor already in its scope ([`scope_floor`]) and never lowered. After the commit
//!   the route hands the instance, the `revoked` record's seq and the mode to the provider set in process (S2.2 M3;
//!   the mode is in the audit details only, never on the record) and asks for a reconcile: while that record decides
//!   for the instance, `drain` sends `SHUTDOWN` and waits up to the drain grace before the helper's Stop, and `cancel`
//!   (or no mode in process, after a restart) stops at once. An instance the provider set does not supervise
//!   (authn-reference) gets its Stop bound to the `revoked` record's seq at once, through the agent-start request
//!   path (`unit_requests::route`, `run_bound`; [`stop_unsupervised`]; the mode does not apply). A revoked
//!   installation then takes no desired-state change (`DEP_ARTIFACT_REVOKED`): its version-4 record has no desired
//!   state to change.
//! - **The floor at create**: a release whose manifest `security_version` is below the highest floor in scope
//!   (floor-carrying records on the same instance, or whose staged package name equals the release's) is refused
//!   `DEP_ROLLBACK_REFUSED`; equal to the floor is admitted. The exact revoked digest stays `DEP_ARTIFACT_REVOKED`.
//! - **A failed write or `fdatasync`** of a route's batch (create in either form, provider or plugin; update, removal,
//!   revoke) may have left it durable: `ERR_OUTCOME_UNKNOWN` with `reconcile` `{kind: idempotency, id: <the key's
//!   fingerprint>}` (SEAM-20 INV-ERR-13; nv-stx's ruling (c)), never the key. Every one of these routes requires the
//!   key and journals it in the batch, so a replay with the same key answers the stored outcome and journals nothing,
//!   after a restart too. The view writes nothing, so it never raises it.

use std::collections::{BTreeSet, HashMap};
use std::num::NonZeroU64;
use std::str::FromStr;
use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use nv_stx_config::helper::{
    self, ActivationTarget, HelperAction, HelperRequest, HostedInstance, Outcome, UnitOp,
};
use nv_stx_config::installation_record::{
    self as irec, DesiredState, InstallationRecord, InstallationState, Instance, Removal, Settings,
    Teardown,
};
use nv_stx_config::provider_run;
use nv_stx_config::staged_artifact::StagedArtifactRecord;
use nv_stx_errors::map::problem::ProblemReconcile;
use nv_stx_errors::{ErrorCode, dep, err, ext, idempotency, mgt, registry};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::config::DesiredGeneration;
use nv_stx_mgmt_api::installation::{
    CreateRefusal, DESIRED_REMOVED, DesiredChange, INSTALLATIONS_PATH, InstallationAccepted,
    InstallationCreate, InstallationList, InstallationPatch, InstallationRemoved,
    InstallationRevoked, InstallationView, LIST_CURSOR_DOMAIN, PatchChange, REVOKE_SUFFIX,
    RevokeRequest, STATE_INSTALLED, STATE_REASON_INSTALL_PENDING, STATE_REASON_PENDING_UNIT_EDGE,
    STATE_REASON_RELEASE_KEPT, TEARDOWN_CANCEL, TEARDOWN_DRAIN, TEARDOWN_PARAM, digest_text,
    installation_path, plugin_change_warning,
};
use nv_stx_mgmt_api::installation_config::{ConfigRefusal, Configured, configure_system};
use nv_stx_mgmt_api::meta::Revision;
use nv_stx_mgmt_api::operation::{
    self as mop, Operation, OperationKind, OperationRecord, OperationState, Origin,
};
use nv_stx_mgmt_api::pcfg::settings::Change as ConfigChange;
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_details::Details,
    audit_outcome::Outcome as AuditOutcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{SCHEMA_VERSION, encode, kinds};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{AuditEventId, InstallationId, NodeId, OperationId, PrincipalId};
use nv_stx_types::{ArtifactDigest, ArtifactKind};
use tokio::io::AsyncRead;

use super::audit_read::{self, QueryError};
use super::listener::OsEntropy;
use super::local::{ClaimHost, MAX_BODY_BYTES, Refusal, problem_pointer};
use super::operations::{self as ops, Entry, OPERATIONS_PATH};
use super::package::{InstallTxn, PackageHost, eligible, idempotency_key};
use super::session::{Answer, Head, read_body};
use crate::journal::store::{AUDIT_RECORD, PersistPhase};

pub(crate) mod reconcile;
pub(crate) use reconcile::reconcile_at_start;

/// SEAM-17's MGT audit_code of `system.plugin_installations.create` (the registry row's `audit_code`): 73, moved from
/// 25, which the console's `administrators.role_change` already held (SEAM-17 owner ruling, 10 November 2026).
pub(crate) const ACTION_PLUGIN_INSTALLATION: u32 = 73;
/// SEAM-17's MGT audit_code of `system.plugin_installations.update` (S2.2 task 5b; the registry row's `audit_code`).
pub(crate) const ACTION_PLUGIN_INSTALLATION_UPDATE: u32 = 74;
/// SEAM-17's MGT audit_code of `system.plugin_installations.delete` (S2.2 task 5d-a; the registry row's `audit_code`).
pub(crate) const ACTION_PLUGIN_INSTALLATION_DELETE: u32 = 76;
/// SEAM-17's MGT audit_code of `system.plugin_installations.revoke` (the revoke writer; the registry row's
/// `audit_code`).
pub(crate) const ACTION_PLUGIN_INSTALLATION_REVOKE: u32 = 77;
/// The audit target's `resource_kind`.
const RESOURCE_KIND: &str = "plugin_installation";

/// The audit records' SEAM-18 §3.5 `origin_flags` for a request of `origin`: bit 1, recovery-role, for the recovery
/// surface (as the recovery login and resume mark theirs), else none.
fn origin_flags(origin: Origin) -> u32 {
    if origin == Origin::Recovery {
        crate::recovery::login::ORIGIN_RECOVERY_ROLE
    } else {
        0
    }
}

/// Whether `method` and `target` are the create (`POST` on the collection).
pub(crate) fn is_route(method: &str, target: &str) -> bool {
    method == "POST" && target == INSTALLATIONS_PATH
}

/// Whether `method` and `target` are the update (`PATCH` on one installation; S2.2 task 5b).
pub(crate) fn is_item_route(method: &str, target: &str) -> bool {
    method == "PATCH" && item_id(target).is_some()
}

/// Whether `method` and `target` are the removal (`DELETE` on one installation, with or without a query; S2.2 task
/// 5d-a).
pub(crate) fn is_delete_route(method: &str, target: &str) -> bool {
    method == "DELETE" && item_id(split_query(target).0).is_some()
}

/// Whether `method` and `target` are the revoke (`POST` on `…/{installation_id}/revoke`, no query).
pub(crate) fn is_revoke_route(method: &str, target: &str) -> bool {
    method == "POST" && revoke_id(target).is_some()
}

/// The `{installation_id}` segment of a revoke path, when the path is exactly `…/plugin-installations/<one
/// segment>/revoke`.
fn revoke_id(target: &str) -> Option<&str> {
    target
        .strip_prefix(INSTALLATIONS_PATH)?
        .strip_prefix('/')?
        .strip_suffix(REVOKE_SUFFIX)
        .filter(|id| !id.is_empty() && !id.contains(['/', '?']))
}

/// `target` split at its first `?`: the path and the query, if any.
fn split_query(target: &str) -> (&str, Option<&str>) {
    match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    }
}

/// The `{installation_id}` segment of the view (`GET` on one installation; S2.2 task 5b), when `method` and `target`
/// are it.
pub(crate) fn view_id<'t>(method: &str, target: &'t str) -> Option<&'t str> {
    if method == "GET" {
        item_id(target)
    } else {
        None
    }
}

/// The `{installation_id}` segment of an item path, when the path is exactly `…/plugin-installations/<one segment>`.
fn item_id(target: &str) -> Option<&str> {
    target
        .strip_prefix(INSTALLATIONS_PATH)?
        .strip_prefix('/')
        .filter(|id| !id.is_empty() && !id.contains(['/', '?']))
}

/// The routes on `agent.mgmt`: an unrestricted `node.admin` session (SEAM-14 INV-AUZ-13), then [`serve`].
pub(crate) async fn route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    session: &nv_stx_auth::session::VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    // SEAM-17 INV-MGT-34: no packages store is an error, never a silent success
    let Some(p) = host.packages.as_ref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    serve(s, head, session.principal_id, Origin::HttpNode, true, p).await
}

/// The create and the update for `owner`, once the caller is authorized: the local route's node.admin session
/// ([`route`], `admin`) or the console channel's delegate of a binding that delegates `installations` (SEAM-23 §3.12
/// checks 6-7, then step 10 in `console::dispatch`; never `admin`: it updates only an installation its own binding
/// created). One implementation for both: the same key, body, journal batch and audit; only the operation's `origin`
/// differs.
pub(crate) async fn serve<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    owner: PrincipalId,
    origin: Origin,
    admin: bool,
    p: &Arc<PackageHost>,
) -> Answer {
    // S2.2 task 5d-a: the removal
    if is_delete_route(&head.method, &head.target) {
        return remove_route(s, head, owner, origin, admin, p).await;
    }
    // the revoke writer
    if is_revoke_route(&head.method, &head.target) {
        return revoke_route(s, head, owner, origin, admin, p).await;
    }
    let update = is_item_route(&head.method, &head.target);
    if !update && !is_route(&head.method, &head.target) {
        return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    }
    // SEAM-17 INV-MGT-10: the key is read from the head, before the body, so a replay is decided on it
    let key = match idempotency_key(&head) {
        Ok(k) => k,
        Err(r) => return Answer::Refused(r),
    };
    // SEAM-17 INV-MGT-11: the update is revision-guarded: no If-Match is 428, never applied blind
    let if_match = if update {
        match head.headers.all("if-match").as_slice() {
            [] => return Answer::Refused(Refusal::problem(err::ERR_PRECONDITION_REQUIRED)),
            [one] => Some((*one).to_owned()),
            _ => return Answer::Refused(Refusal::problem(err::ERR_REVISION_CONFLICT)),
        }
    } else {
        None
    };
    let body = match read_body(s, &head, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(r) => return Answer::Refused(r),
    };
    match (if_match, item_id(&head.target)) {
        (Some(m), Some(id)) => {
            let ask = PatchAsk {
                owner,
                origin,
                admin,
                key: &key,
                if_match: &m,
                id,
            };
            update_installation(p, &ask, &body)
        }
        _ => create(p, owner, origin, ACTION_PLUGIN_INSTALLATION, &key, &body).await,
    }
}

/// What an accepted create hands its worker.
#[derive(Clone, Debug)]
struct Started {
    installation_id: InstallationId,
    operation_id: OperationId,
    owner: PrincipalId,
    node: NodeId,
    /// The record's key 2: a hosted provider instance, or a plugin installation's `"plugin"` (S2.7 3e B1), whose
    /// worker queues `InstallRelease` only ([`run_plugin`]).
    instance: Instance,
    artifact: ArtifactDigest,
    /// The generation the helper is asked to advance from (`n`); the record names `n + 1`.
    from: u64,
    epoch: DevelopmentEpoch,
    /// The `0x8032` `activating` record's seq: the helper requests' `journal_seq`.
    seq: u64,
    /// The audit records' `action`: the route's audit_code.
    action: u32,
    /// The audit records' SEAM-18 §3.5 `origin_flags`: bit 1 (recovery-role) for a create on `/v1/recovery/providers`,
    /// else 0.
    origin_flags: u32,
}

impl Started {
    /// What its helper requests are bound to, at `seq`.
    const fn bound(&self, seq: u64) -> Bound {
        Bound {
            installation_id: self.installation_id,
            node: self.node,
            epoch: self.epoch,
            seq,
        }
    }
}

/// What one helper request is bound to: the installation it serves (for the logs), the node, the persisted
/// development epoch and the `0x8032` record's seq.
#[derive(Clone, Copy, Debug)]
struct Bound {
    installation_id: InstallationId,
    node: NodeId,
    epoch: DevelopmentEpoch,
    seq: u64,
}

/// What the store step decided.
enum Accepted {
    New(Box<Started>, OperationRecord),
    Replay(OperationRecord),
}

/// `POST /v1/system/plugin-installations` for `owner`, once the caller is authorized (module doc); the operation
/// records `origin`, and its audit records carry `action`, the calling route's audit_code. `POST
/// /v1/recovery/providers` (WP-D1-18 slice 4) is the same create, for the recovery principal with origin
/// [`Origin::Recovery`] and its own audit_code; its audit records also carry the recovery-role `origin_flags` bit.
pub(crate) async fn create(
    p: &Arc<PackageHost>,
    owner: PrincipalId,
    origin: Origin,
    action: u32,
    key: &str,
    body: &[u8],
) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    // SEAM-20 INV-ERR-13: the key's fingerprint, the reconcile identity of an unknown outcome, taken at intake
    let Some(fp) = key_fingerprint(key) else {
        return refuse(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_INVALID));
    };
    let Ok(req) = serde_json::from_slice::<InstallationCreate>(body) else {
        return refuse(Refusal::problem(mgt::MGT_FIELD_INVALID));
    };
    match req.check() {
        Ok(()) => {}
        Err(CreateRefusal::Unsupported(field)) => return refuse(unsupported(field)),
        Err(CreateRefusal::Field(field)) => return refuse(Refusal::field(field)),
    }
    // EX-D0-04 configure: `{}` (no change) installs as before; `check` read the list, so it is there
    let initial = req.initial_changes().unwrap_or_default();
    // S2.7 3e B1 (nv-stx3's SEAM-17 ruling, 15 November 2026): target_instance is required exactly when the staged
    // release is a provider; a plugin's must be absent. The kind is the verified staged record's, never the request's
    let kind = p
        .install_txn(|t| Ok(t.staged.get(&req.release.artifact_digest.0).map(|r| r.kind)))
        .ok()
        .flatten();
    let Some(target) = req.target_instance.as_deref() else {
        // nv-stx3's SEAM-17 ruling: a provider names its instance, and the recovery route installs providers only
        if kind == Some(ArtifactKind::Provider) || origin == Origin::Recovery {
            return refuse(Refusal::field(TARGET_INSTANCE_FIELD));
        }
        // EX-D0-04 configure: a non-empty initial_config is checked as the complete candidate against the staged
        // release's system scope before anything is journalled; a refusal journals nothing and names the request's
        // pointer, never its value
        let initial = match initial_settings(p, &req.release.artifact_digest, &initial) {
            Ok(s) => s,
            Err(r) => return refuse(r),
        };
        let ask = PluginAsk {
            owner,
            origin,
            action,
            key,
            artifact: req.release.artifact_digest,
            expected: req.expected_generation.get(),
            initial: initial.as_ref(),
        };
        return create_plugin(p, &ask, kind, &fp);
    };
    // S2.7 3e B1: a plugin release takes no target_instance (it is never a hosted provider's)
    if kind == Some(ArtifactKind::Plugin) {
        return refuse(Refusal::field(TARGET_INSTANCE_FIELD));
    }
    // SEAM-19 INV-DEP-36: the instance is an entry of the compiled list, never the request's text
    let Ok(instance) = HostedInstance::from_str(target) else {
        return refuse(Refusal::field(TARGET_INSTANCE_FIELD));
    };
    // EX-D0-04 configure: a provider's release is checked the same way (cp-023 is configless: any key is
    // MGT_PATCH_PATH_INVALID naming it); settings it would accept are not stored, since the 0x8032 version-6 record is a
    // plugin's only (SEAM-19, part 1): unsupported_feature naming initial_config, nothing journalled
    match initial_settings(p, &req.release.artifact_digest, &initial) {
        Ok(None) => {}
        Ok(Some(_)) => return refuse(unsupported("initial_config")),
        Err(r) => return refuse(r),
    }
    // S2.2 M3 (the XO's fail-closed ruling), and S2.2 task 5d-b-3 for a removal's drain: a revoke or removal drain
    // pending on the instance stops its provider before this installation journals anything, while the revoked or
    // removed record still decides; otherwise the newer record would make the helper refuse that Stop as superseded and
    // leave the old binary running. A Stop that does not execute refuses the installation (EXT_REVOKE_STOP_PENDING
    // either way), nothing journalled; a cut-short removal drain's operation records the stop as forced. Off the async
    // runtime: the wait is bounded (PREEMPT_WAIT)
    let host = Arc::clone(p);
    let preempted = tokio::task::spawn_blocking(move || host.preempt_drain(instance.as_str()))
        .await
        .unwrap_or(false);
    if !preempted {
        // SEAM-16 INV-EXT-13: the revoked provider is fenced before anything else takes the instance
        return refuse(Refusal::problem(ext::EXT_REVOKE_STOP_PENDING));
    }
    let ask = Ask {
        owner,
        origin,
        action,
        key,
        instance,
        artifact: req.release.artifact_digest,
        expected: req.expected_generation.get(),
    };
    match p.install_txn(|t| accept(p, t, &ask)) {
        Ok(Accepted::Replay(first)) => match answer(&first) {
            Some((_, body, _)) => Answer::Replayed(202, body),
            None => refuse(Refusal::problem(err::ERR_INTERNAL)),
        },
        Ok(Accepted::New(started, op)) => {
            let Some((status, body, location)) = answer(&op) else {
                // durable already: the worker still runs, and the operation is readable
                spawn(p, *started);
                return refuse(Refusal::problem(err::ERR_INTERNAL));
            };
            spawn(p, *started);
            Answer::Located(status, body, location)
        }
        // the store step's only MGT_FIELD_INVALID is the release's kind (kind_refusal): name the member
        Err(code) if code == mgt::MGT_FIELD_INVALID => refuse(Refusal::field(kind_field(kind))),
        Err(code) => refuse(store_refusal(code, &fp)),
    }
}

/// The create body's member that names the release: a `validation_failed` refusal of the release's kind names it.
pub(crate) const RELEASE_DIGEST_FIELD: &str = "release.artifact_digest";

/// The create body's `target_instance`: required for a provider release, absent for a plugin release (S2.7 3e B1).
pub(crate) const TARGET_INSTANCE_FIELD: &str = "target_instance";

/// The member a kind refusal names: `target_instance` when the release is a provider or a plugin (the body's form
/// is the other kind's), else the release itself (the kind belongs to another route).
fn kind_field(kind: Option<ArtifactKind>) -> &'static str {
    match kind {
        Some(ArtifactKind::Provider | ArtifactKind::Plugin) => TARGET_INSTANCE_FIELD,
        _ => RELEASE_DIGEST_FIELD,
    }
}

/// Why a staged release of `kind` is not installed by the provider form of the create (a `target_instance`), or
/// `None` for a `provider` (module doc, step 4).
///
/// - `core` and the service kinds: SEAM-17 §3.14.2, "A reference from any other route fails with kind
///   `validation_failed`": `core` belongs to `/v1/system/upgrades` and the service kinds to
///   `/v1/system/service-upgrades` (SEAM-19 §3.19), so the request names the wrong release for this route.
///   `MGT_FIELD_INVALID`, which [`create`] answers on [`RELEASE_DIGEST_FIELD`] (as `upgrades.rs` answers a non-core
///   `staged_artifact_digest`).
/// - `plugin` (S2.7 3e B1): installed by the plugin form only, with no `target_instance` (`201` `installed`,
///   `InstallRelease` only; [`create_plugin`]); the provider form is `MGT_FIELD_INVALID` on [`TARGET_INSTANCE_FIELD`]
///   ([`kind_field`]). [`create`] refuses it before the store step from its own read of the staged kind; this arm is
///   the provider form's guard in the store step, reached only if the staged record's kind changed between that read
///   and [`accept`].
const fn kind_refusal(kind: ArtifactKind) -> Option<ErrorCode> {
    match kind {
        ArtifactKind::Provider => None,
        ArtifactKind::Plugin => Some(mgt::MGT_FIELD_INVALID),
        ArtifactKind::Core
        | ArtifactKind::DataService
        | ArtifactKind::KmsService
        | ArtifactKind::ManagementService
        | ArtifactKind::NativeDependency
        | ArtifactKind::ThirdPartyRuntime
        | ArtifactKind::Profile => Some(mgt::MGT_FIELD_INVALID),
    }
}

/// The 8-byte fingerprint of the request's `Idempotency-Key` (SEAM-20 §3.22 `ReconcileRef::Idempotency`), computed
/// once at intake with the shared helper. `None` for a key `idempotency::valid_key` refuses, which the route then
/// answers `ERR_IDEMPOTENCY_KEY_INVALID` before anything runs (never reached after `idempotency_key`'s own check).
fn key_fingerprint(key: &str) -> Option<[u8; 8]> {
    idempotency::key_fingerprint_input(key.as_bytes())
        .map(|input| idempotency::key_fingerprint(&nv_stx_package::sha256(&input)))
}

/// A store step's refusal. Rule (SEAM-20 INV-ERR-13): `ERR_OUTCOME_UNKNOWN` (the batch's write or `fdatasync` failed,
/// so it may be durable) carries the idempotency reference of the request's key `fp`, never the key itself; the client
/// reconciles by replaying the same key. Every other code is its plain problem.
fn store_refusal(code: ErrorCode, fp: &[u8; 8]) -> Refusal {
    if code == err::ERR_OUTCOME_UNKNOWN {
        tracing::warn!(
            idem_fp = %ProblemReconcile::idempotency(fp).id,
            "installations: the batch's outcome is unknown; reconcile by replaying the same key"
        );
        Refusal::outcome_unknown(ProblemReconcile::idempotency(fp))
    } else {
        Refusal::problem(code)
    }
}

/// `unsupported_feature` naming `field` (SEAM-17 owner ruling of 10 November 2026).
fn unsupported(field: &'static str) -> Refusal {
    Refusal::Problem {
        code: err::ERR_UNSUPPORTED,
        status: None,
        field: Some(field.into()),
        reconcile: None,
    }
}

/// A staged release's configuration descriptor, as the configure check takes it (EX-D0-04 configure).
struct ReleaseDescriptor {
    /// The packed descriptor, read and re-checked by [`PackageHost::staged_view`].
    value: serde_json::Value,
    /// Its serialized length (the lint's size bound).
    byte_len: usize,
    /// The release's package name (the descriptor's `package_id`).
    package: String,
}

/// The descriptor of staged release `artifact` (EX-D0-04 configure). Read through [`PackageHost::staged_view`], which
/// takes the store lock, so never inside [`PackageHost::install_txn`] (part 1's finding): the caller reads it first
/// and re-checks the installation's revision under the transaction. `missing` answers a release that is no longer
/// staged (the create's concealed 404; an update's `ERR_FAILED_PREREQUISITE`); a descriptor that fails its re-check is
/// `ERR_INTERNAL`, nothing journalled (fail closed).
fn release_descriptor(
    p: &PackageHost,
    artifact: &ArtifactDigest,
    missing: ErrorCode,
) -> Result<ReleaseDescriptor, Refusal> {
    let view = p.staged_view(&artifact.to_string()).map_err(|code| {
        if code == err::ERR_CONCEALED_NOT_FOUND {
            Refusal::problem(missing)
        } else {
            Refusal::problem(code)
        }
    })?;
    let byte_len = serde_json::to_vec(&view.config.descriptor)
        .map_err(|_| Refusal::problem(err::ERR_INTERNAL))?
        .len();
    Ok(ReleaseDescriptor {
        value: view.config.descriptor,
        byte_len,
        package: view.release.package_id,
    })
}

/// The pointer a configuration change names (never its value: `ConfigChange`'s `Debug` would print the value, so it
/// is never logged).
fn change_path(c: &ConfigChange) -> &str {
    match c {
        ConfigChange::Set { path, .. } | ConfigChange::Unset { path } => path,
    }
}

/// The problem of a refused configure (SEAM-17 §3.8, INV-MGT-13; the coordinator's field terms (a)-(d) of 24 November
/// 2026): its registered code, naming the refused field's pointer, or (a refusal of the whole candidate: a size, a
/// secret-bearing descriptor, a scope the descriptor lacks) the request's first path. Only a path the request sent or
/// the descriptor declares, through [`problem_pointer`]'s bound; never a value. nv-stx3: the refusal logs that path and
/// the code only.
fn config_refusal(r: &ConfigRefusal, changes: &[ConfigChange]) -> Refusal {
    let path = r
        .pointer
        .as_deref()
        .filter(|p| !p.is_empty())
        .or_else(|| changes.first().map(change_path))
        .unwrap_or_default();
    tracing::info!(
        f.path = %problem_pointer(path),
        f.code = r.code.name().unwrap_or("?"),
        "installations: configure refused"
    );
    Refusal::pointer(r.code, path)
}

/// An accepted configure's audit facts (`ext.installation.configured`; nv-stx3's SEAM-18 bounds): never a value.
#[derive(Debug)]
struct ConfigAudit {
    /// The installation's revision before (0 on a create).
    old_revision: u64,
    /// The settings digest before (`None`: no settings).
    old_digest: Option<[u8; 32]>,
    /// The settings stored (their `Debug` shows the digests and the length only).
    settings: Settings,
    /// The changed paths, sorted and de-duplicated, at most 32.
    changed_paths: Vec<String>,
    /// More than 32 paths changed.
    truncated: bool,
}

/// A create's `initial_config` (EX-D0-04 configure): `None` when it changes nothing (`{}`, or changes that leave `{}`);
/// otherwise the settings checked as the complete candidate against staged release `artifact`'s `system` scope
/// ([`configure_system`] on `{}`), read outside the store transaction ([`release_descriptor`]).
fn initial_settings(
    p: &PackageHost,
    artifact: &ArtifactDigest,
    changes: &[ConfigChange],
) -> Result<Option<ConfigAudit>, Refusal> {
    if changes.is_empty() {
        return Ok(None);
    }
    let d = release_descriptor(p, artifact, err::ERR_CONCEALED_NOT_FOUND)?;
    match configure_system(&d.value, d.byte_len, &d.package, None, changes) {
        Ok(Configured::NoOp) => Ok(None),
        Ok(Configured::Settings {
            settings,
            changed_paths,
            truncated,
        }) => Ok(Some(ConfigAudit {
            old_revision: 0,
            old_digest: None,
            settings,
            changed_paths,
            truncated,
        })),
        Err(r) => Err(config_refusal(&r, changes)),
    }
}

/// The checked request.
struct Ask<'a> {
    owner: PrincipalId,
    origin: Origin,
    /// The calling route's audit_code.
    action: u32,
    key: &'a str,
    instance: HostedInstance,
    artifact: ArtifactDigest,
    expected: u64,
}

/// The 202 of an operation at its first rev: status, body and `Location`.
fn answer(op: &OperationRecord) -> Option<(u16, Vec<u8>, String)> {
    let (_, bytes) = first_answer(op, None)?;
    Some((
        202,
        bytes,
        format!("{OPERATIONS_PATH}/{}", op.operation_id.to_text()),
    ))
}

/// The create's answer body for operation `op` at its first rev (`running`), with `state` (a plugin create's
/// [`STATE_INSTALLED`]; `None` for a provider's), and the installation it names.
fn first_answer(op: &OperationRecord, state: Option<&str>) -> Option<(InstallationId, Vec<u8>)> {
    let target = op
        .target
        .strip_prefix(INSTALLATIONS_PATH)?
        .strip_prefix('/')?;
    let installation_id = InstallationId::parse_text(target).ok()?;
    let first = OperationRecord {
        state: OperationState::Running,
        finished_unix_ms: None,
        error_detail_code: None,
        rev: 1,
        ..op.clone()
    };
    let body = InstallationAccepted {
        installation_id,
        operation: Operation::from_record(&first, true).ok()?,
        warnings: vec![plugin_change_warning()],
        revision: None,
        state: state.map(str::to_owned),
    };
    Some((installation_id, serde_json::to_vec(&body).ok()?))
}

/// The `0x8032` records in journal order, and apart those naming a provider this core does not host (read for the
/// revocation floors only: [`revoked_floor`], [`scope_floor`]); `Err` when one does not decode (fail closed: no
/// generation is known).
fn installation_records(frames: &[Frame]) -> Result<FloorRecords, ErrorCode> {
    let (known, unknown) = indexed_records_and_unknown(frames)?;
    Ok((
        known.into_iter().map(|(_, r)| r).collect(),
        unknown.into_iter().map(|(_, u)| u).collect(),
    ))
}

/// [`installation_records`]' answer: this core's records, and those naming a provider it does not host.
type FloorRecords = (Vec<InstallationRecord>, Vec<irec::UnknownInstanceRecord>);

/// The store step of an accepted or replayed create (module doc, steps 1-5).
fn accept(p: &PackageHost, t: InstallTxn<'_>, a: &Ask<'_>) -> Result<Accepted, ErrorCode> {
    // S6-R18b: an unreadable store is never appended to
    if t.ops.unreadable() {
        return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
    }
    let (records, unknown) = installation_records(t.journal.frames())?;
    // 1. SEAM-20 §3.17: the key is this principal's on this route; a replay never mints again
    let used = t
        .ops
        .newest()
        .into_iter()
        .find(|r| {
            r.kind == OperationKind::PluginInstallation
                && r.initiated_by == a.owner
                && r.idempotency_key.as_deref() == Some(a.key)
        })
        .cloned();
    if let Some(first) = used {
        let id = first
            .target
            .strip_prefix(INSTALLATIONS_PATH)
            .and_then(|t| t.strip_prefix('/'))
            .and_then(|t| InstallationId::parse_text(t).ok());
        let same = id.is_some_and(|id| {
            records.iter().any(|r| {
                r.installation_id == id
                    && r.state == InstallationState::Activating
                    && r.instance == Instance::Hosted(a.instance)
                    && r.artifact == a.artifact.0
                    && Some(r.generation) == a.expected.checked_add(1)
            })
        });
        return if same {
            Ok(Accepted::Replay(first))
        } else {
            Err(err::ERR_IDEMPOTENCY_KEY_REUSED)
        };
    }
    // 2. one installation at a time on the node
    if in_flight(&records, t.journal.frames()) {
        return Err(err::ERR_FAILED_PREREQUISITE);
    }
    // 2b. SEAM-16 owner ruling (5d-a opens the path): a revoked release never installs again, on any instance, whether
    // its revoked installation was removed (the v3 record keeps key 7) or not. This refusal is by the revoked record's
    // exact artifact digest, never by the instance generation; key 7 (the revoked release's security_version + 1) is
    // the floor step 4b applies to the other releases of its scope
    if let Some(floor) = revoked_floor(&records, &unknown, &a.artifact.0) {
        tracing::info!(
            f.instance = a.instance.as_str(),
            f.artifact = %a.artifact,
            f.package = t.staged.get(&a.artifact.0).map_or("", |r| r.name.as_str()),
            f.floor = floor,
            "installations: create refused, the release was revoked"
        );
        return Err(dep::DEP_ARTIFACT_REVOKED);
    }
    // 3. SEAM-19 §3.17: the caller's n is the instance's current generation (its current installation's, never a
    // desired-state record's copy of a replaced one's)
    let current =
        current_installation(&records, a.instance.as_str()).map_or(0, |(_, generation)| generation);
    if a.expected != current {
        return Err(dep::DEP_GENERATION_CONFLICT);
    }
    // 4. a served, eligible staged provider release
    let rec = t
        .staged
        .get(&a.artifact.0)
        .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
    // SEAM-19 INV-DEP-14: a development-verified artifact is never usable outside its development epoch
    if !eligible(rec.mode, rec.development_epoch, Some(t.mode)) {
        return Err(dep::DEP_DEV_ONLY_ARTIFACT);
    }
    // SEAM-16 INV-EXT-01: an installation is a provider process; every other kind is refused here, before any write
    if let Some(code) = kind_refusal(rec.kind) {
        return Err(code);
    }
    // 4b. SEAM-16 §3.3 RevocationFloor: a release below the highest floor in its node scope (the same instance, or the
    // same package name) never installs; equal to the floor is admitted. No floor in scope reads no version
    if let Some(floor) = scope_floor(&records, &unknown, t.staged, a.instance.into(), &rec.name) {
        let sv = p.release_security_version(&a.artifact);
        if sv.is_none_or(|v| u64::from(v) < floor) {
            tracing::info!(
                f.package = rec.name.as_str(),
                f.instance = a.instance.as_str(),
                f.security_version = sv.map(u64::from),
                f.floor = floor,
                "installations: create refused, the release is below the revocation floor"
            );
            return Err(dep::DEP_ROLLBACK_REFUSED);
        }
    }
    let generation = current
        .checked_add(1)
        .filter(|g| *g <= helper::MAX_GENERATION)
        .ok_or(dep::DEP_GENERATION_CONFLICT)?;
    let node = t
        .journal
        .node_id()
        .and_then(|n| NodeId::from_bytes(n).ok())
        .ok_or(err::ERR_INTERNAL)?;
    // 5. nv-stx ruling (10 November 2026): both IDs from the OS CSPRNG, inside the batch that journals them
    let mut rng = OsEntropy(SystemRandom::new());
    let installation_id = InstallationId::generate(&mut rng).map_err(|_| err::ERR_INTERNAL)?;
    let operation_id = OperationId::generate(&mut rng).map_err(|_| err::ERR_INTERNAL)?;
    let record = InstallationRecord {
        installation_id,
        instance: a.instance.into(),
        artifact: a.artifact.0,
        generation,
        state: InstallationState::Activating,
        dep_code: None,
        floor: None,
        desired: DesiredState::Enabled,
        removal: None,
        reason: None,
    };
    let op = OperationRecord {
        operation_id,
        kind: OperationKind::PluginInstallation,
        state: OperationState::Running,
        target: format!("{INSTALLATIONS_PATH}/{}", installation_id.to_text()),
        initiated_by: a.owner,
        origin: a.origin,
        idempotency_key: Some(a.key.to_owned()),
        development_epoch: t.mode.epoch,
        accepted_unix_ms: t.now_unix_ms,
        finished_unix_ms: None,
        error_detail_code: None,
        rev: 1,
    };
    let started = Started {
        installation_id,
        operation_id,
        owner: a.owner,
        node,
        instance: a.instance.into(),
        artifact: a.artifact,
        from: current,
        epoch: t.mode.epoch,
        seq: 0,
        action: a.action,
        origin_flags: origin_flags(a.origin),
    };
    let batch = vec![
        record_entry(&record)?,
        op_entry(&op)?,
        audit_entry(&started, t.now_unix_ms, Change::Activating)?,
    ];
    // SEAM-17 INV-MGT-07: the 202 is answered only after this batch's fdatasync
    // SEAM-19 INV-DEP-09: one change is one batch, so the record, the operation and the audit land together
    t.journal.append_batch(&batch).map_err(|e| {
        tracing::warn!(error = %e, "installations: the activating batch was not journalled");
        e.code(PersistPhase::Append)
    })?;
    let seq = t
        .journal
        .frames()
        .iter()
        .rev()
        .find(|f| f.record_type == irec::RECORD_TYPE)
        .map_or(0, |f| f.seq);
    t.ops.apply(op.clone());
    tracing::info!(
        f.installation_id = %installation_id.to_text(),
        f.operation_id = %operation_id.to_text(),
        f.instance = a.instance.as_str(),
        f.artifact = %a.artifact,
        f.generation = generation,
        f.journal_seq = seq,
        "plugin installation accepted: activating"
    );
    Ok(Accepted::New(Box::new(Started { seq, ..started }), op))
}

/// Whether an installation is in flight on the node: one whose latest `0x8032` record is `activating` (a provider's
/// create, until its outcome is journalled), or a plugin installation whose create operation has not settled (its
/// `InstallRelease` pending; S2.7 3e B1). The helper drains one request at a time, so a create waits for either.
fn in_flight(records: &[InstallationRecord], frames: &[Frame]) -> bool {
    let mut latest: Vec<&InstallationRecord> = Vec::new();
    for r in records {
        latest.retain(|l| l.installation_id != r.installation_id);
        latest.push(r);
    }
    latest
        .iter()
        .any(|r| r.state == InstallationState::Activating || install_pending(frames, r))
}

/// Whether `latest`, an installation's latest `0x8032` record, is a plugin's `installed` record whose create operation
/// has not settled (`running`, or `awaiting_reconciliation` until the restart reconciliation answers it, at the next
/// start or at a `DELETE` of that installation: S4.22): its
/// `InstallRelease` is still pending (S2.7 3e B1). A plugin installation takes no other operation while its create's is
/// pending (its desired-state PATCH and revoke are refused; a configure, EX-D0-04, is refused while the latest
/// operation is not terminal and journals its own `succeeded` operation only after; a withdrawing removal journals
/// one beside its `removed` record, after which the record is no longer `installed`), so while pending the newest
/// operation on its path is its create's. One rule for [`in_flight`], the view's
/// [`STATE_REASON_INSTALL_PENDING`] (nv-stx3's SEAM-17 ruling M1) and the removal's pending refusal.
fn install_pending(frames: &[Frame], latest: &InstallationRecord) -> bool {
    latest.instance.is_plugin()
        && latest.state == InstallationState::Installed
        && latest_op(frames, &installation_path(&latest.installation_id))
            .is_some_and(|o| !o.state.is_terminal())
}

/// Another installation of `artifact` than `except` whose latest record is [`install_pending`] (the SEAM-19 ruling of
/// 21 November 2026, (β): a plugin removal waits for it), if any.
fn pending_sibling(
    records: &[(usize, InstallationRecord)],
    frames: &[Frame],
    artifact: &[u8; 32],
    except: InstallationId,
) -> Option<InstallationId> {
    let mut latest: Vec<&InstallationRecord> = Vec::new();
    for (_, r) in records {
        latest.retain(|l| l.installation_id != r.installation_id);
        latest.push(r);
    }
    latest
        .into_iter()
        .find(|r| {
            r.installation_id != except && r.artifact == *artifact && install_pending(frames, r)
        })
        .map(|r| r.installation_id)
}

/// The generation of a plugin installation's record (key 4): a plugin is never activated, so it has no generation
/// chain; every plugin installation is generation 1, and its create expects 0 (S2.7 3e B1).
const PLUGIN_GENERATION: u64 = 1;

/// The checked plugin form of a create (no `target_instance`; S2.7 3e B1).
struct PluginAsk<'a> {
    owner: PrincipalId,
    origin: Origin,
    /// The calling route's audit_code.
    action: u32,
    key: &'a str,
    artifact: ArtifactDigest,
    expected: u64,
    /// EX-D0-04 configure: the settings a non-empty `initial_config` stores (checked before the transaction).
    initial: Option<&'a ConfigAudit>,
}

/// The plugin form of `POST /v1/system/plugin-installations` (S2.7 3e B1; nv-stx3's SEAM-17 and SEAM-19 rulings of
/// 15 November 2026): [`accept_plugin`] journals the `0x8032` version-5 `installed` record, the operation and its audit
/// record in one batch, and the answer is `201` with state `installed`, no `target_instance`, and the installation's
/// path as its `Location`. The worker then queues the helper's `InstallRelease` only ([`run_plugin`]): never
/// `ActivateGeneration`, never a provider unit. `kind` is the staged release's, read by [`create`] (`None` when not
/// staged: the store step answers that). `fp` is the key's fingerprint [`create`] took at intake: a failed write or
/// `fdatasync` of the batch answers [`store_refusal`]'s outcome-unknown problem with it (SEAM-20 INV-ERR-13).
fn create_plugin(
    p: &Arc<PackageHost>,
    a: &PluginAsk<'_>,
    kind: Option<ArtifactKind>,
    fp: &[u8; 8],
) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    match p.install_txn(|t| accept_plugin(p, t, a)) {
        Ok(Accepted::Replay(first)) => match first_answer(&first, Some(STATE_INSTALLED)) {
            Some((_, body)) => Answer::Replayed(201, body),
            None => refuse(Refusal::problem(err::ERR_INTERNAL)),
        },
        Ok(Accepted::New(started, op)) => {
            let body = first_answer(&op, Some(STATE_INSTALLED));
            // durable already: the worker runs whatever the answer, and the installation is readable
            spawn(p, *started);
            match body {
                Some((id, body)) => Answer::Located(201, body, installation_path(&id)),
                None => refuse(Refusal::problem(err::ERR_INTERNAL)),
            }
        }
        Err(code) if code == mgt::MGT_FIELD_INVALID => refuse(Refusal::field(kind_field(kind))),
        Err(code) => refuse(store_refusal(code, fp)),
    }
}

/// The store step of a plugin create (S2.7 3e B1), the provider form's steps in the same order:
/// 1. a key this principal already used on this route replays its first answer when its batch journalled a plugin
///    `installed` record of the same artifact and the body expects 0, and is `ERR_IDEMPOTENCY_KEY_REUSED` otherwise;
/// 2. nothing in flight on the node ([`in_flight`]): `ERR_FAILED_PREREQUISITE`;
/// 3. a revoked release (by its exact digest) is `DEP_ARTIFACT_REVOKED`;
/// 4. `expected_generation` must be 0 ([`PLUGIN_GENERATION`] − 1): `DEP_GENERATION_CONFLICT` otherwise;
/// 5. a served, eligible staged release of kind `plugin` (`ERR_CONCEALED_NOT_FOUND`, `DEP_DEV_ONLY_ARTIFACT`; a
///    provider is `MGT_FIELD_INVALID` on `target_instance`, any other kind on the release, [`kind_refusal`]);
/// 6. the revocation floor of its package name (a plugin has no instance scope): `DEP_ROLLBACK_REFUSED` below it;
/// 7. one batch: the version-5 `installed` record (generation 1, no key 8), the `plugin_installation` operation
///    (`running` until `InstallRelease` answers) and the create's `ext.installation.installed` audit record (the row's
///    `audit_code`; never the provider create's `activating`; SEAM-17 INV-MGT-07: the `201` only after its
///    `fdatasync`; SEAM-19 INV-DEP-09).
fn accept_plugin(
    p: &PackageHost,
    t: InstallTxn<'_>,
    a: &PluginAsk<'_>,
) -> Result<Accepted, ErrorCode> {
    // S6-R18b: an unreadable store is never appended to
    if t.ops.unreadable() {
        return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
    }
    let (records, unknown) = installation_records(t.journal.frames())?;
    // 1. SEAM-20 §3.17: the key is this principal's on this route; a replay never mints again
    let used = t
        .ops
        .newest()
        .into_iter()
        .find(|r| {
            r.kind == OperationKind::PluginInstallation
                && r.initiated_by == a.owner
                && r.idempotency_key.as_deref() == Some(a.key)
        })
        .cloned();
    if let Some(first) = used {
        let id = first
            .target
            .strip_prefix(INSTALLATIONS_PATH)
            .and_then(|t| t.strip_prefix('/'))
            .and_then(|t| InstallationId::parse_text(t).ok());
        // EX-D0-04 configure: the same initial_config too: the create batch's record holds the settings it stored
        let frames = t.journal.frames();
        let stored = first_frame(frames, &first.operation_id)
            .and_then(|at| batch_settings(frames, at))
            .map(|(_, s)| s.map(|s| s.digest()));
        let same = a.expected == PLUGIN_GENERATION - 1
            && stored == Some(a.initial.map(|c| c.settings.digest()))
            && id.is_some_and(|id| {
                records.iter().any(|r| {
                    r.installation_id == id
                        && r.state == InstallationState::Installed
                        && r.instance.is_plugin()
                        && r.artifact == a.artifact.0
                })
            });
        return if same {
            Ok(Accepted::Replay(first))
        } else {
            Err(err::ERR_IDEMPOTENCY_KEY_REUSED)
        };
    }
    // 2. one installation at a time on the node
    if in_flight(&records, t.journal.frames()) {
        return Err(err::ERR_FAILED_PREREQUISITE);
    }
    // 3. SEAM-16 owner ruling: a revoked release never installs again, as a plugin either
    if revoked_floor(&records, &unknown, &a.artifact.0).is_some() {
        tracing::info!(f.artifact = %a.artifact, "installations: plugin create refused, the release was revoked");
        return Err(dep::DEP_ARTIFACT_REVOKED);
    }
    // 4. a plugin is never activated: no generation chain, so the caller expects 0
    if a.expected != PLUGIN_GENERATION - 1 {
        return Err(dep::DEP_GENERATION_CONFLICT);
    }
    // 5. a served, eligible staged plugin release
    let rec = t
        .staged
        .get(&a.artifact.0)
        .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
    // SEAM-19 INV-DEP-14: a development-verified artifact is never usable outside its development epoch
    if !eligible(rec.mode, rec.development_epoch, Some(t.mode)) {
        return Err(dep::DEP_DEV_ONLY_ARTIFACT);
    }
    // nv-stx3's SEAM-17 ruling: only a plugin takes the plugin form; a provider names its instance
    if rec.kind != ArtifactKind::Plugin {
        return Err(kind_refusal(rec.kind).unwrap_or(mgt::MGT_FIELD_INVALID));
    }
    // 6. SEAM-16 §3.3 RevocationFloor: the package name's floor (a plugin record has no instance scope)
    if let Some(floor) = scope_floor(&records, &unknown, t.staged, Instance::Plugin, &rec.name) {
        let sv = p.release_security_version(&a.artifact);
        if sv.is_none_or(|v| u64::from(v) < floor) {
            tracing::info!(
                f.package = rec.name.as_str(),
                f.security_version = sv.map(u64::from),
                f.floor = floor,
                "installations: plugin create refused, the release is below the revocation floor"
            );
            return Err(dep::DEP_ROLLBACK_REFUSED);
        }
    }
    let node = t
        .journal
        .node_id()
        .and_then(|n| NodeId::from_bytes(n).ok())
        .ok_or(err::ERR_INTERNAL)?;
    // 7. nv-stx ruling (10 November 2026): both IDs from the OS CSPRNG, inside the batch that journals them
    let mut rng = OsEntropy(SystemRandom::new());
    let installation_id = InstallationId::generate(&mut rng).map_err(|_| err::ERR_INTERNAL)?;
    let operation_id = OperationId::generate(&mut rng).map_err(|_| err::ERR_INTERNAL)?;
    // nv-stx3's ruling: the version-5 record, key 2 "plugin", state 6 installed, no key 8
    let record = InstallationRecord {
        installation_id,
        instance: Instance::Plugin,
        artifact: a.artifact.0,
        generation: PLUGIN_GENERATION,
        state: InstallationState::Installed,
        dep_code: None,
        floor: None,
        desired: DesiredState::Enabled,
        removal: None,
        reason: None,
    };
    let op = OperationRecord {
        operation_id,
        kind: OperationKind::PluginInstallation,
        state: OperationState::Running,
        target: installation_path(&installation_id),
        initiated_by: a.owner,
        origin: a.origin,
        idempotency_key: Some(a.key.to_owned()),
        development_epoch: t.mode.epoch,
        accepted_unix_ms: t.now_unix_ms,
        finished_unix_ms: None,
        error_detail_code: None,
        rev: 1,
    };
    let started = Started {
        installation_id,
        operation_id,
        owner: a.owner,
        node,
        instance: Instance::Plugin,
        artifact: a.artifact,
        from: PLUGIN_GENERATION - 1,
        epoch: t.mode.epoch,
        seq: 0,
        action: a.action,
        origin_flags: origin_flags(a.origin),
    };
    // nv-stx3's SEAM-18 allocation (16 November 2026): the create row's audit_code with its own kind,
    // ext.installation.installed (a plugin is never activating), in this batch with the record it audits
    // EX-D0-04 configure: settings from initial_config make the record version 6, and nv-stx3's
    // ext.installation.configured (0x00080019) joins this batch beside ext.installation.installed (A1, J1)
    let mut batch = vec![
        record_entry_with(&record, a.initial.map(|c| &c.settings))?,
        op_entry(&op)?,
        audit_entry(&started, t.now_unix_ms, Change::Installed)?,
    ];
    if let Some(c) = a.initial {
        batch.push(audit_entry(&started, t.now_unix_ms, Change::Configured(c))?);
    }
    // SEAM-17 INV-MGT-07: the 201 is answered only after this batch's fdatasync
    // SEAM-19 INV-DEP-09: one change is one batch, so the record, the operation and the audit land together
    t.journal.append_batch(&batch).map_err(|e| {
        tracing::warn!(error = %e, "installations: the plugin installation batch was not journalled");
        e.code(PersistPhase::Append)
    })?;
    let seq = t
        .journal
        .frames()
        .iter()
        .rev()
        .find(|f| f.record_type == irec::RECORD_TYPE)
        .map_or(0, |f| f.seq);
    t.ops.apply(op.clone());
    tracing::info!(
        f.installation_id = %installation_id.to_text(),
        f.operation_id = %operation_id.to_text(),
        f.artifact = %a.artifact,
        f.package = rec.name.as_str(),
        f.journal_seq = seq,
        "plugin installation accepted: installed; its release is installed next, never activated"
    );
    Ok(Accepted::New(Box::new(Started { seq, ..started }), op))
}

/// The checked head of an update (S2.2 task 5b).
struct PatchAsk<'a> {
    owner: PrincipalId,
    origin: Origin,
    /// A node administrator (the local route) updates every installation; a console delegate only one its own
    /// binding created ([`created_by`]).
    admin: bool,
    key: &'a str,
    if_match: &'a str,
    id: &'a str,
}

/// What an update's store step answers.
enum Patched {
    /// Journalled now: the 202 body and the operation's `Location`.
    New(Vec<u8>, String),
    /// The same key and body again: the first answer's body.
    Replay(Vec<u8>),
    /// The desired state the installation already has: nothing journalled; the 202 of the operation that set it, with
    /// the current revision.
    Unchanged(Vec<u8>, String),
}

/// `PATCH …/{installation_id}` (S2.2 task 5b), once the key and `If-Match` are read (module doc, "The update"):
/// 1. the ID must parse (a malformed one is the concealed 404, as an unknown one), the strict v1 body must read and
///    pass [`InstallationPatch::check`];
/// 2. under one hold of the store and the journal ([`accept_update`]).
fn update_installation(p: &Arc<PackageHost>, a: &PatchAsk<'_>, body: &[u8]) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    // SEAM-20 INV-ERR-13: the key's fingerprint, the reconcile identity of an unknown outcome, taken at intake
    let Some(fp) = key_fingerprint(a.key) else {
        return refuse(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_INVALID));
    };
    // SEAM-17 INV-MGT-09: a malformed ID answers as an unknown one
    let Ok(id) = InstallationId::parse_text(a.id) else {
        return refuse(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    };
    let Ok(req) = serde_json::from_slice::<InstallationPatch>(body) else {
        return refuse(Refusal::problem(mgt::MGT_FIELD_INVALID));
    };
    let change = match req.check() {
        Ok(PatchChange::Desired(c)) => c,
        // EX-D0-04 configure: the settings change (module doc, "The configure")
        Ok(PatchChange::Config(changes)) => return configure_installation(p, a, id, &changes, &fp),
        Err(CreateRefusal::Unsupported(field)) => return refuse(unsupported(field)),
        Err(CreateRefusal::Field(field)) => return refuse(Refusal::field(field)),
    };
    let patched = p.install_txn(|t| accept_update(t, a, id, change));
    if matches!(patched, Ok(Patched::New(..))) {
        reconcile_after_append(p);
    }
    match patched {
        Ok(Patched::Replay(body)) => Answer::Replayed(202, body),
        Ok(Patched::New(body, location) | Patched::Unchanged(body, location)) => {
            Answer::Located(202, body, location)
        }
        // the enable of a failed installation: its retry edge is not served (SEAM-16 owner ruling)
        Err(code) if code == err::ERR_UNSUPPORTED => refuse(unsupported("desired_state")),
        Err(code) => refuse(store_refusal(code, &fp)),
    }
}

/// `PATCH …/{installation_id}` with `config` (EX-D0-04 configure; module doc, "The configure"), once the key, `If-Match`
/// and body are read. A non-empty change list first reads the installation's release ([`release_of`], under the
/// transaction, ownership first) and then its descriptor outside it ([`release_descriptor`]: `staged_view` takes the
/// store lock); [`accept_config`] then decides everything again under one hold, `If-Match` included, so a racing
/// PATCH is 412 and never a lost update. `{}` reads no descriptor.
fn configure_installation(
    p: &Arc<PackageHost>,
    a: &PatchAsk<'_>,
    id: InstallationId,
    changes: &[ConfigChange],
    fp: &[u8; 8],
) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    let descriptor = if changes.is_empty() {
        None
    } else {
        let artifact = match p.install_txn(|t| release_of(&t, a, id)) {
            Ok(artifact) => artifact,
            Err(code) => return refuse(store_refusal(code, fp)),
        };
        match release_descriptor(p, &artifact, err::ERR_FAILED_PREREQUISITE) {
            Ok(d) => Some(d),
            Err(r) => return refuse(r),
        }
    };
    let patched = p.install_txn(|t| accept_config(t, a, id, changes, descriptor.as_ref()));
    if matches!(patched, Ok(Ok(Patched::New(..)))) {
        reconcile_after_append(p);
    }
    match patched {
        Ok(Ok(Patched::Replay(body))) => Answer::Replayed(202, body),
        Ok(Ok(Patched::New(body, location) | Patched::Unchanged(body, location))) => {
            Answer::Located(202, body, location)
        }
        Ok(Err(r)) => refuse(config_refusal(&r, changes)),
        // settings a provider's release would accept: not stored (version 6 is a plugin record's only)
        Err(code) if code == err::ERR_UNSUPPORTED => refuse(unsupported("config")),
        Err(code) => refuse(store_refusal(code, fp)),
    }
}

/// The release of installation `id` for a configure (read only): a console delegate's ownership first, then the
/// installation's latest record (SEAM-17 INV-MGT-09: another binding's, an unknown and a removed-from-the-journal ID
/// are the same concealed 404).
fn release_of(
    t: &InstallTxn<'_>,
    a: &PatchAsk<'_>,
    id: InstallationId,
) -> Result<ArtifactDigest, ErrorCode> {
    if t.ops.unreadable() {
        return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
    }
    let frames = t.journal.frames();
    if !a.admin && !created_by(frames, a.owner, &id) {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    indexed_records(frames)?
        .into_iter()
        .rev()
        .find(|(_, r)| r.installation_id == id)
        .map(|(_, r)| ArtifactDigest(r.artifact))
        .ok_or(err::ERR_CONCEALED_NOT_FOUND)
}

/// The `0x8032` record the batch of the operation frame at `at` journalled, with the settings it carries: the frame
/// right before it ([`batch_record`]), decoded with its version-6 keys.
fn batch_settings(frames: &[Frame], at: usize) -> Option<(InstallationRecord, Option<Settings>)> {
    let first = frames.get(at)?;
    let prev = frames.get(at.checked_sub(1)?)?;
    if prev.record_type != irec::RECORD_TYPE || prev.seq.checked_add(1) != Some(first.seq) {
        return None;
    }
    irec::decode_with_settings(&prev.payload, prev.payload_version).ok()
}

/// The settings the record at frame index `i` carries (`None`: none, or the frame does not decode with them).
fn settings_at(frames: &[Frame], i: usize) -> Option<Settings> {
    let f = frames.get(i)?;
    irec::decode_with_settings(&f.payload, f.payload_version)
        .ok()
        .and_then(|(_, s)| s)
}

/// The store step of a configure (EX-D0-04 configure; module doc, "The configure"), in the update's order:
/// 1. a key this principal already used replays its first answer when that was a configure of the same installation
///    whose changes, applied to the settings before it, stored the same settings; otherwise `ERR_IDEMPOTENCY_KEY_REUSED`
///    (a desired-state or create key included). A replay is not re-checked against `If-Match`;
/// 2. a console delegate configures only an installation its own binding created ([`created_by`]), before it is read;
/// 3. an unknown installation is the concealed 404;
/// 4. `If-Match` must be its current revision's ETag (`ERR_REVISION_CONFLICT`): the descriptor was read outside this
///    hold, so this is the check that a racing change refuses rather than overwrites;
/// 5. `{}` (no change): an accepted no-op, nothing journalled, the 202 of the latest operation at the same revision;
/// 6. while an install of it is pending (`activating`, or its latest operation not terminal): `DEP_GENERATION_CONFLICT`;
///    a removed installation `ERR_FAILED_PREREQUISITE`, a revoked one `DEP_ARTIFACT_REVOKED`, a failed plugin
///    installation `ERR_FAILED_PREREQUISITE`;
/// 7. [`configure_system`] against the current settings: a refusal is the inner `Err` (all or nothing, nothing
///    journalled); a candidate equal to the stored settings is the no-op of step 5; settings a provider's release would
///    accept are `ERR_UNSUPPORTED` (version 6 is a plugin record's only);
/// 8. one batch: the `0x8032` version-6 record (the latest record with the new settings), the `plugin_installation`
///    operation already `succeeded` and `ext.installation.configured` (action 74, the old and new revision and settings
///    digest, the changed paths). The 202, with revision `n + 1`, follows its `fdatasync` (SEAM-17 INV-MGT-07).
fn accept_config(
    t: InstallTxn<'_>,
    a: &PatchAsk<'_>,
    id: InstallationId,
    changes: &[ConfigChange],
    descriptor: Option<&ReleaseDescriptor>,
) -> Result<Result<Patched, ConfigRefusal>, ErrorCode> {
    // S6-R18b: an unreadable store is never appended to
    if t.ops.unreadable() {
        return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
    }
    let records = indexed_records(t.journal.frames())?;
    let frames = t.journal.frames();
    let target = installation_path(&id);
    let configure = |current: Option<&Settings>| match descriptor {
        Some(d) => configure_system(&d.value, d.byte_len, &d.package, current, changes),
        None => Ok(Configured::NoOp),
    };
    // 1. SEAM-20 §3.17: the key is this principal's on these routes; a replay never applies again
    let used = t
        .ops
        .newest()
        .into_iter()
        .find(|r| {
            r.kind == OperationKind::PluginInstallation
                && r.initiated_by == a.owner
                && r.idempotency_key.as_deref() == Some(a.key)
        })
        .cloned();
    if let Some(first) = used {
        let at = first_frame(frames, &first.operation_id);
        let stored = at.and_then(|at| batch_settings(frames, at));
        let same = match (at, stored) {
            (Some(at), Some((rec, Some(s))))
                if first.target == target
                    && first.rev == 1
                    && first.state == OperationState::Succeeded
                    && rec.installation_id == id =>
            {
                // the settings before that batch's record: its installation's previous record
                let before = records
                    .iter()
                    .rev()
                    .find(|(i, r)| *i + 1 < at && r.installation_id == id)
                    .and_then(|(i, _)| settings_at(frames, *i));
                matches!(
                    configure(before.as_ref()),
                    Ok(Configured::Settings { settings, .. }) if settings.digest() == s.digest()
                )
            }
            _ => false,
        };
        if !same {
            return Err(err::ERR_IDEMPOTENCY_KEY_REUSED);
        }
        let at = at.ok_or(err::ERR_INTERNAL)?;
        return accepted_body(id, &first, revision_before(&records, &id, at))
            .map(|b| Ok(Patched::Replay(b)))
            .ok_or(err::ERR_INTERNAL);
    }
    // 2. SEAM-17 INV-MGT-09: the delegate's ownership is checked before the installation is read
    if !a.admin && !created_by(frames, a.owner, &id) {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    // 3. SEAM-17 INV-MGT-09: an unknown installation is the concealed 404
    let Some((latest_at, latest)) = records.iter().rev().find(|(_, r)| r.installation_id == id)
    else {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    };
    // 4. SEAM-17 INV-MGT-11: a stale revision is 412, with nothing journalled
    let revision = revision_before(&records, &id, frames.len());
    if etag(revision).as_deref() != Some(a.if_match) {
        return Err(err::ERR_REVISION_CONFLICT);
    }
    let last_op = latest_op(frames, &target);
    let unchanged =
        |op: Option<OperationRecord>| -> Result<Result<Patched, ConfigRefusal>, ErrorCode> {
            let op = op.ok_or(err::ERR_INTERNAL)?;
            let body = accepted_body(id, &op, revision).ok_or(err::ERR_INTERNAL)?;
            Ok(Ok(Patched::Unchanged(
                body,
                format!("{OPERATIONS_PATH}/{}", op.operation_id.to_text()),
            )))
        };
    // 5. the {} decision (XO, 24 November 2026): no change is an accepted no-op on every installation
    if changes.is_empty() {
        return unchanged(last_op);
    }
    // 6. no change while an install of it is pending, and none to a removed, revoked or failed installation
    if latest.state == InstallationState::Activating
        || last_op.as_ref().is_some_and(|o| !o.state.is_terminal())
    {
        return Err(dep::DEP_GENERATION_CONFLICT);
    }
    match latest.state {
        InstallationState::Removed => return Err(err::ERR_FAILED_PREREQUISITE),
        InstallationState::Revoked => return Err(dep::DEP_ARTIFACT_REVOKED),
        InstallationState::Failed if latest.instance.is_plugin() => {
            return Err(err::ERR_FAILED_PREREQUISITE);
        }
        _ => {}
    }
    // 7. the complete candidate against the release's system scope, on the current settings
    let current = settings_at(frames, *latest_at);
    let (settings, changed_paths, truncated) = match configure(current.as_ref()) {
        Err(r) => return Ok(Err(r)),
        Ok(Configured::NoOp) => return unchanged(last_op),
        Ok(Configured::Settings {
            settings,
            changed_paths,
            truncated,
        }) => (settings, changed_paths, truncated),
    };
    if !latest.instance.is_plugin() {
        return Err(err::ERR_UNSUPPORTED);
    }
    let node = t
        .journal
        .node_id()
        .and_then(|n| NodeId::from_bytes(n).ok())
        .ok_or(err::ERR_INTERNAL)?;
    let operation_id = OperationId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| err::ERR_INTERNAL)?;
    let op = OperationRecord {
        operation_id,
        kind: OperationKind::PluginInstallation,
        state: OperationState::Succeeded,
        target,
        initiated_by: a.owner,
        origin: a.origin,
        idempotency_key: Some(a.key.to_owned()),
        development_epoch: t.mode.epoch,
        accepted_unix_ms: t.now_unix_ms,
        finished_unix_ms: Some(t.now_unix_ms),
        error_detail_code: None,
        rev: 1,
    };
    let audited = Started {
        installation_id: id,
        operation_id,
        owner: a.owner,
        node,
        instance: latest.instance,
        artifact: ArtifactDigest(latest.artifact),
        // the audit's generation is `from + 1`: the record's own, kept
        from: latest.generation.saturating_sub(1),
        epoch: t.mode.epoch,
        seq: 0,
        action: ACTION_PLUGIN_INSTALLATION_UPDATE,
        origin_flags: origin_flags(a.origin),
    };
    let audit = ConfigAudit {
        old_revision: revision,
        old_digest: current.as_ref().map(Settings::digest),
        settings,
        changed_paths,
        truncated,
    };
    // SEAM-19 INV-DEP-09: the version-6 record, its operation and its audit record land in one batch, and the 202
    // follows its fdatasync (also SEAM-17 INV-MGT-07 and SEAM-18 INV-TEL-02)
    let batch = vec![
        record_entry_with(latest, Some(&audit.settings))?,
        op_entry(&op)?,
        audit_entry(&audited, t.now_unix_ms, Change::Configured(&audit))?,
    ];
    t.journal.append_batch(&batch).map_err(|e| {
        tracing::warn!(error = %e, "installations: the configure batch was not journalled");
        e.code(PersistPhase::Append)
    })?;
    t.ops.apply(op.clone());
    // nv-stx3: no settings value and no request body in a log field; the paths' count and the digests only
    tracing::info!(
        f.installation_id = %id.to_text(),
        f.operation_id = %operation_id.to_text(),
        f.revision = revision.saturating_add(1),
        f.changed = audit.changed_paths.len(),
        f.truncated = audit.truncated,
        f.settings_digest = %digest_text(&audit.settings.digest()),
        "plugin installation settings recorded (not delivered)"
    );
    let body = accepted_body(id, &op, revision.saturating_add(1)).ok_or(err::ERR_INTERNAL)?;
    Ok(Ok(Patched::New(
        body,
        format!("{OPERATIONS_PATH}/{}", operation_id.to_text()),
    )))
}

/// The 202 body of operation `op` on installation `id` at `revision`: the installation, the operation as it stands,
/// the warning and the revision (the next `If-Match`).
fn accepted_body(id: InstallationId, op: &OperationRecord, revision: u64) -> Option<Vec<u8>> {
    serde_json::to_vec(&InstallationAccepted {
        installation_id: id,
        operation: Operation::from_record(op, true).ok()?,
        warnings: vec![plugin_change_warning()],
        revision: Some(Revision::new(NonZeroU64::new(revision)?)),
        state: None,
    })
    .ok()
}

/// The `ETag` of revision `n` ([`Revision::etag`], `"r<n>"`), the value `If-Match` must carry.
fn etag(n: u64) -> Option<String> {
    NonZeroU64::new(n).map(|r| Revision::new(r).etag())
}

/// The decoded `0x0040` operation records of `frames`, with their frame index. A frame that does not decode is left
/// out here: the operations store refuses it when it opens (S6-R18).
fn op_frames(frames: &[Frame]) -> impl Iterator<Item = (usize, OperationRecord)> + '_ {
    frames
        .iter()
        .enumerate()
        .filter(|(_, f)| f.record_type == mop::RECORD_TYPE)
        .filter_map(|(i, f)| {
            mop::decode_operation_record(&f.payload, f.payload_version)
                .ok()
                .map(|r| (i, r))
        })
}

/// The `0x8032` record the batch of the operation frame at `at` journalled: the frame right before it, in the same
/// batch (a create and an update both write the record, then the operation, then the audit record).
fn batch_record(frames: &[Frame], at: usize) -> Option<InstallationRecord> {
    let first = frames.get(at)?;
    let prev = frames.get(at.checked_sub(1)?)?;
    if prev.record_type != irec::RECORD_TYPE || prev.seq.checked_add(1) != Some(first.seq) {
        return None;
    }
    irec::decode(&prev.payload, prev.payload_version).ok()
}

/// The frame index of operation `op`'s first record.
fn first_frame(frames: &[Frame], op: &OperationId) -> Option<usize> {
    op_frames(frames)
        .find(|(_, r)| r.operation_id == *op && r.rev == 1)
        .map(|(i, _)| i)
}

/// Whether `principal` created installation `id` (SEAM-17 INV-MGT-09; S2.2 task 5b ownership): one of its own
/// `plugin_installation` operations whose first record follows that installation's `activating` record in one batch
/// ([`accept`] step 5). Only `principal`'s own operation records are matched, before the installation itself is
/// read, so an installation another principal created and one nobody created answer alike. Read from the journal,
/// never the in-memory operations store, which drops old terminal operations.
pub(crate) fn created_by(frames: &[Frame], principal: PrincipalId, id: &InstallationId) -> bool {
    created_ids(frames, principal).any(|c| c == *id)
}

/// Every installation `principal` created, by [`created_by`]'s one rule: its own `plugin_installation` operation's
/// first record, batched right after that installation's `activating` record and targeting its path. The list reads a
/// delegate's whole set in one pass of the journal ([`list`]); the item routes ask for one ID ([`created_by`]).
pub(crate) fn created_ids(
    frames: &[Frame],
    principal: PrincipalId,
) -> impl Iterator<Item = InstallationId> + '_ {
    op_frames(frames).filter_map(move |(at, r)| {
        // a create's first rev is `running`; a configure's (EX-D0-04), batched after a plugin record that is still
        // `installed`, is written `succeeded` and creates nothing
        if r.initiated_by != principal
            || r.kind != OperationKind::PluginInstallation
            || r.rev != 1
            || r.state != OperationState::Running
        {
            return None;
        }
        let rec = batch_record(frames, at)?;
        (create_record(&rec) && r.target == installation_path(&rec.installation_id))
            .then_some(rec.installation_id)
    })
}

/// Whether `rec` is the record a create's batch journals: a provider's `activating`, or (S2.7 3e B1) a plugin's
/// `installed` (no update, removal or revoke writes either).
fn create_record(rec: &InstallationRecord) -> bool {
    rec.state == InstallationState::Activating
        || (rec.instance.is_plugin() && rec.state == InstallationState::Installed)
}

/// The highest revocation floor (key 7) of the `0x8032` records that revoked release `digest`: a `revoked` record, or
/// the version-3 removal of one (key 24 `revoked`, its key 7 kept), on any instance: one of this core's, or one in
/// `unknown` (a provider this core does not host). `None` when the release was never revoked.
fn revoked_floor(
    records: &[InstallationRecord],
    unknown: &[irec::UnknownInstanceRecord],
    digest: &[u8; 32],
) -> Option<u64> {
    let known = records
        .iter()
        .filter(|r| r.artifact == *digest && floor_carrying(r))
        // the codec guarantees key 7 in both; a missing one still refuses (fail closed)
        .map(|r| r.floor.unwrap_or_default());
    let other = unknown
        .iter()
        // SEAM-19 INV-DEP-62: a revoke recorded on a provider this core does not host still refuses its release here
        .filter(|u| u.artifact == *digest && unknown_floor_carrying(u))
        .map(|u| u.floor.unwrap_or_default());
    known.chain(other).max()
}

/// Whether `r` carries a revocation floor (SEAM-16 §3.3): a `revoked` record, or the version-3 removal of one (key 24
/// `revoked`, its key 7 kept), so the floor survives the removal.
fn floor_carrying(r: &InstallationRecord) -> bool {
    r.state == InstallationState::Revoked
        || r.removal
            .as_ref()
            .is_some_and(|m| m.prior == InstallationState::Revoked)
}

/// [`floor_carrying`] for a record naming a provider this core does not host.
fn unknown_floor_carrying(u: &irec::UnknownInstanceRecord) -> bool {
    u.state == InstallationState::Revoked || u.prior == Some(InstallationState::Revoked)
}

/// The highest revocation floor in the node scope of a release named `name` on `instance` (SEAM-16 §3.3, the agreed
/// fail-closed union): every floor-carrying record whose instance is `instance` (a hosted one: a plugin record has no
/// instance scope, S2.7 3e B1), or whose release's staged package name is `name` (a record whose release is no longer
/// staged counts by its instance only; one in `unknown`, naming a provider this core does not host, by its package
/// name only). `None` when no floor is in scope. A floor-carrying record without key 7 (the codec refuses one) counts
/// as `u64::MAX` (fail closed).
fn scope_floor(
    records: &[InstallationRecord],
    unknown: &[irec::UnknownInstanceRecord],
    staged: &HashMap<[u8; 32], StagedArtifactRecord>,
    instance: Instance,
    name: &str,
) -> Option<u64> {
    let known = records
        .iter()
        .filter(|r| floor_carrying(r))
        .filter(|r| {
            (!instance.is_plugin() && r.instance == instance)
                || staged.get(&r.artifact).is_some_and(|s| s.name == name)
        })
        .map(|r| r.floor.unwrap_or(u64::MAX));
    let other = unknown
        .iter()
        .filter(|u| unknown_floor_carrying(u))
        // SEAM-19 INV-DEP-62: a floor recorded on a provider this core does not host still binds its package name
        .filter(|u| staged.get(&u.artifact).is_some_and(|s| s.name == name))
        .map(|u| u.floor.unwrap_or(u64::MAX));
    known.chain(other).max()
}

/// Whether the batch of the operation frame at `at` is a revoke: its `0x8032` record is `revoked` and the record of
/// that installation before it is not (an update of a revoked installation keeps `revoked` in both).
fn revoke_batch(frames: &[Frame], at: usize) -> Option<InstallationRecord> {
    let rec = batch_record(frames, at)?;
    if rec.state != InstallationState::Revoked {
        return None;
    }
    let before = frames
        .get(..at.checked_sub(1)?)?
        .iter()
        .rev()
        .filter(|f| f.record_type == irec::RECORD_TYPE)
        .filter_map(|f| irec::decode(&f.payload, f.payload_version).ok())
        .find(|r| r.installation_id == rec.installation_id)?;
    (before.state != InstallationState::Revoked).then_some(rec)
}

/// The installation and desired state an update's batch journalled for operation `op`; `None` when `op` was not an
/// update (a create's batch starts with its `activating` record, which no update writes; a revoke's turns the
/// installation `revoked`, which no update does).
fn patched_desired(frames: &[Frame], op: &OperationId) -> Option<(InstallationId, DesiredState)> {
    let at = first_frame(frames, op)?;
    if revoke_batch(frames, at).is_some() {
        return None;
    }
    let r = batch_record(frames, at)?;
    (!create_record(&r)).then_some((r.installation_id, r.desired))
}

/// The newest operation record acting on `target` in the journal (the latest rev of the operation last written).
fn latest_op(frames: &[Frame], target: &str) -> Option<OperationRecord> {
    let mut last = None;
    for (_, r) in op_frames(frames) {
        if r.target == target {
            last = Some(r);
        }
    }
    last
}

/// The `0x8032` records in journal order with their frame index; `Err` when one does not decode (fail closed). A
/// record naming a provider this core does not host (well formed in every other rule: a newer core's, field row 43r3)
/// is left out, so it is never listed, viewed, reconciled or activated; [`indexed_records_and_unknown`] keeps it.
pub(crate) fn indexed_records(
    frames: &[Frame],
) -> Result<Vec<(usize, InstallationRecord)>, ErrorCode> {
    indexed_records_and_unknown(frames).map(|(known, _)| known)
}

/// [`indexed_records`], plus the records it leaves out because they name a provider this core does not host, with
/// their frame index: for a reader that must still see what they reference (a staged release they pin).
pub(crate) fn indexed_records_and_unknown(frames: &[Frame]) -> Result<IndexedRecords, ErrorCode> {
    let mut known = Vec::new();
    let mut unknown = Vec::new();
    for (i, f) in frames
        .iter()
        .enumerate()
        .filter(|(_, f)| f.record_type == irec::RECORD_TYPE)
    {
        match irec::decode_classified(&f.payload, f.payload_version) {
            Ok(irec::Decoded::Known(r)) => known.push((i, r)),
            // SEAM-19 INV-DEP-62: a provider this core does not host is kept unread, never hosted or activated
            Ok(irec::Decoded::UnknownInstance(u)) => {
                tracing::warn!(
                    f.seq = f.seq,
                    instance = %u.instance,
                    "installations: a 0x8032 record names a provider this core does not host; kept unread"
                );
                unknown.push((i, u));
            }
            Err(e) => {
                tracing::warn!(
                    f.seq = f.seq,
                    error = e.class(),
                    "installations: a 0x8032 record does not decode"
                );
                return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
            }
        }
    }
    Ok((known, unknown))
}

/// [`indexed_records_and_unknown`]'s answer: the records of this core's providers and plugins, and those naming a
/// provider it does not host, each with its frame index, in journal order.
pub(crate) type IndexedRecords = (
    Vec<(usize, InstallationRecord)>,
    Vec<(usize, irec::UnknownInstanceRecord)>,
);

/// The installation that holds `instance` now, with its generation (S2.2 task 5d-a): the one with the instance's
/// highest-generation `active` record (the later one on a tie); `None` when none was ever active. One implementation,
/// in `nv-stx-config`, so that the run set, the stop set (S2.2 task 5d-b) and `nv-stx-helper`'s `UnitControl` binding,
/// which reads the journal itself in its own binary, decide by the same rule as the routes here.
pub(crate) use nv_stx_config::provider_run::current_installation;

/// The `installed_count` of `GET /v1/readiness` and the node view (SEAM-17 §3.11 "installed count", ADMIN §1.1 L26:
/// "Installed plugin and provider count"): the hostable instances whose deciding `0x8032` record
/// (`provider_run::Fold::deciding`, the run set's and the stop set's own rule) is `active`, desired enabled or
/// disabled. SEAM-16 §3.7.2 separates staged, active, failed and removed (ADMIN §1.1 L36) and §3.31.3 counts
/// "installed but inactive" as installed (ADMIN §5 L158), so a disabled installation counts; `activating` (not yet installed),
/// `failed`, `removed` and `revoked` do not. An instance counts once: a replaced installation never counts beside its
/// successor. A plugin installation (S2.7 3e B1) counts while its latest record is `installed` (its release staged,
/// never activated: "installed but inactive"), so this is the plugin and provider count. One whose `InstallRelease` is
/// still pending (the view's `install_pending`) counts too: nv-stx3's ruling M1 keeps the record's write order and adds
/// the reason to the view only, so the count follows the record.
///
/// # Errors
/// A `0x8032` frame that does not decode (A1, SEAM-19 INV-DEP-62): no count, never an invented one.
pub(crate) fn installed_count(frames: &[Frame]) -> Result<u32, provider_run::FoldError> {
    let fold = provider_run::fold(frames.iter().map(|f| {
        (
            f.seq,
            f.record_type,
            f.payload_version,
            f.payload.as_slice(),
        )
    }))?;
    let providers = nv_stx_config::bootstrap::HOSTABLE_PROVIDERS
        .iter()
        .filter(|i| {
            fold.deciding(i)
                .is_some_and(|(_, r)| r.state == InstallationState::Active)
        })
        .count();
    // the fold decoded every frame, so this re-read cannot fail; its latest record per plugin installation decides
    let mut plugins: Vec<(InstallationId, InstallationState)> = Vec::new();
    for f in frames.iter().filter(|f| f.record_type == irec::RECORD_TYPE) {
        if let Ok(r) = irec::decode(&f.payload, f.payload_version)
            && r.instance.is_plugin()
        {
            plugins.retain(|(id, _)| *id != r.installation_id);
            plugins.push((r.installation_id, r.state));
        }
    }
    let n = providers.saturating_add(
        plugins
            .iter()
            .filter(|(_, s)| *s == InstallationState::Installed)
            .count(),
    );
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
}

// The XO's security ruling (a revoked installation never starts at boot) is the run set's rule since 5d-b-1:
// `provider_run::Fold::deciding` decides through the current installation's own latest record, so a revoked current
// installation neither runs nor falls back to node.toml, and is stopped (5d-b).

/// The revision of installation `id` over `records` before frame `end`: the number of its `0x8032` records.
fn revision_before(
    records: &[(usize, InstallationRecord)],
    id: &InstallationId,
    end: usize,
) -> u64 {
    let n = records
        .iter()
        .filter(|(i, r)| *i < end && r.installation_id == *id)
        .count();
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The store step of an update (S2.2 task 5b; the SEAM-16 owner's guards). It records the desired state only: the
/// record's `state` is the effective one, which follows the provider unit, and is never changed here (ADMIN §3 L103).
/// 1. a key this principal already used on these routes replays its first answer when it was an update of the same
///    installation to the same desired state, and is `ERR_IDEMPOTENCY_KEY_REUSED` otherwise (a create's key
///    included). A replay is not re-checked against `If-Match`: the revision it changed has moved on;
/// 2. a console delegate (not `admin`) updates only an installation its own binding created ([`created_by`]), checked
///    before the installation is read: another binding's is the concealed 404, as an unknown one;
/// 3. the installation must have a `0x8032` record: otherwise the concealed 404;
/// 4. `If-Match` must be its revision's ETag `"r<n>"`, `n` the number of its `0x8032` records (SEAM-17
///    INV-MGT-11): otherwise `ERR_REVISION_CONFLICT`;
/// 5. while an install of it is pending (its record `activating`, or its latest operation not terminal):
///    `DEP_GENERATION_CONFLICT` (409);
/// 6. an enable is refused on a revoked installation (`DEP_ARTIFACT_REVOKED`), on a failed one (`ERR_UNSUPPORTED`:
///    the retry edge is a later slice), on a removed one or one its instance has since replaced
///    (`ERR_FAILED_PREREQUISITE`). A disable is gated by nothing more, except on a revoked installation whose record
///    carries its reason (payload version 4 has no key 8 to record it in): `DEP_ARTIFACT_REVOKED`;
/// 7. the desired state it already has is a no-op: nothing journalled, the 202 of the operation that set it, with the
///    current revision;
/// 8. an enable needs its pinned release still a staged record (`ERR_FAILED_PREREQUISITE`) eligible under the node's
///    mode (SEAM-19 INV-DEP-14: `DEP_DEV_ONLY_ARTIFACT`); it keeps the release and its generation;
/// 9. one batch: the `0x8032` record with the new desired state (payload version 2 when disabled), the
///    `plugin_installation` operation already `succeeded`, and `ext.installation.disabled` or `.enabled` (action 74,
///    the old and new revision). The 202, with revision `n + 1`, follows its `fdatasync` (SEAM-17 INV-MGT-07).
///
/// The provider unit is not started or stopped here (the unit edge is the next slice).
fn accept_update(
    t: InstallTxn<'_>,
    a: &PatchAsk<'_>,
    id: InstallationId,
    change: DesiredChange,
) -> Result<Patched, ErrorCode> {
    // S6-R18b: an unreadable store is never appended to
    if t.ops.unreadable() {
        return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
    }
    let records = indexed_records(t.journal.frames())?;
    let frames = t.journal.frames();
    let target = installation_path(&id);
    let want = match change {
        DesiredChange::Enable => DesiredState::Enabled,
        DesiredChange::Disable => DesiredState::Disabled,
    };
    // 1. SEAM-20 §3.17: the key is this principal's on these routes; a replay never applies again
    let used = t
        .ops
        .newest()
        .into_iter()
        .find(|r| {
            r.kind == OperationKind::PluginInstallation
                && r.initiated_by == a.owner
                && r.idempotency_key.as_deref() == Some(a.key)
        })
        .cloned();
    if let Some(first) = used {
        let same = first.target == target
            && first.rev == 1
            && first.state == OperationState::Succeeded
            && patched_desired(frames, &first.operation_id) == Some((id, want));
        if !same {
            return Err(err::ERR_IDEMPOTENCY_KEY_REUSED);
        }
        let at = first_frame(frames, &first.operation_id).ok_or(err::ERR_INTERNAL)?;
        return accepted_body(id, &first, revision_before(&records, &id, at))
            .map(Patched::Replay)
            .ok_or(err::ERR_INTERNAL);
    }
    // 2. SEAM-17 INV-MGT-09: the delegate's ownership is checked before the installation is read
    if !a.admin && !created_by(frames, a.owner, &id) {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    // 3. SEAM-17 INV-MGT-09: an unknown installation is the concealed 404
    let Some((_, latest)) = records.iter().rev().find(|(_, r)| r.installation_id == id) else {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    };
    // S2.7 3e B1 (nv-stx3's ruling): a plugin installation keeps no desired state (version 5 has no key 8; enable and
    // disable live on the binding): unsupported_feature, nothing journalled
    if latest.instance.is_plugin() {
        return Err(err::ERR_UNSUPPORTED);
    }
    // 4. SEAM-17 INV-MGT-11: a stale revision is 412, with nothing journalled
    let revision = revision_before(&records, &id, frames.len());
    if etag(revision).as_deref() != Some(a.if_match) {
        return Err(err::ERR_REVISION_CONFLICT);
    }
    // 5. SEAM-16 owner ruling: no desired-state change while an install of it is pending
    let last_op = latest_op(frames, &target);
    if latest.state == InstallationState::Activating
        || last_op.as_ref().is_some_and(|o| !o.state.is_terminal())
    {
        return Err(dep::DEP_GENERATION_CONFLICT);
    }
    // S2.2 task 5d-a: a removed installation takes no desired-state change (its record is the removal's)
    if latest.state == InstallationState::Removed {
        return Err(err::ERR_FAILED_PREREQUISITE);
    }
    // the revoke writer: a revoked installation's version-4 record keeps no desired state (the SEAM-19 owner's
    // ruling: no key 8 beside key 25), so a disable has nothing to record and is refused like an enable, nothing
    // journalled. Only a version-1 revoked record (no reason; no writer emits one) still takes a disable
    if latest.state == InstallationState::Revoked && latest.reason.is_some() {
        return Err(dep::DEP_ARTIFACT_REVOKED);
    }
    // 6. SEAM-16 owner ruling: only an enable is gated by the effective state; a disable never is
    if change == DesiredChange::Enable {
        match latest.state {
            InstallationState::Revoked => return Err(dep::DEP_ARTIFACT_REVOKED),
            // a plugin's only state, refused above with every plugin installation
            InstallationState::Failed | InstallationState::Installed => {
                return Err(err::ERR_UNSUPPORTED);
            }
            InstallationState::Removed => return Err(err::ERR_FAILED_PREREQUISITE),
            InstallationState::Activating | InstallationState::Active => {}
        }
        let current =
            current_installation(records.iter().map(|(_, r)| r), latest.instance.as_str())
                .map(|(current, _)| current);
        if current != Some(id) {
            return Err(err::ERR_FAILED_PREREQUISITE);
        }
    }
    // 7. the desired state it already has: an idempotent no-op that journals nothing
    if latest.desired == want {
        let op = last_op.ok_or(err::ERR_INTERNAL)?;
        let body = accepted_body(id, &op, revision).ok_or(err::ERR_INTERNAL)?;
        return Ok(Patched::Unchanged(
            body,
            format!("{OPERATIONS_PATH}/{}", op.operation_id.to_text()),
        ));
    }
    // 8. SEAM-19 INV-DEP-14: an enable re-activates the pinned release only while it is staged and eligible
    if change == DesiredChange::Enable {
        let rec = t
            .staged
            .get(&latest.artifact)
            .ok_or(err::ERR_FAILED_PREREQUISITE)?;
        if !eligible(rec.mode, rec.development_epoch, Some(t.mode)) {
            return Err(dep::DEP_DEV_ONLY_ARTIFACT);
        }
    }
    let node = t
        .journal
        .node_id()
        .and_then(|n| NodeId::from_bytes(n).ok())
        .ok_or(err::ERR_INTERNAL)?;
    let operation_id = OperationId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| err::ERR_INTERNAL)?;
    let record = InstallationRecord {
        desired: want,
        ..latest.clone()
    };
    let op = OperationRecord {
        operation_id,
        kind: OperationKind::PluginInstallation,
        state: OperationState::Succeeded,
        target,
        initiated_by: a.owner,
        origin: a.origin,
        idempotency_key: Some(a.key.to_owned()),
        development_epoch: t.mode.epoch,
        accepted_unix_ms: t.now_unix_ms,
        finished_unix_ms: Some(t.now_unix_ms),
        error_detail_code: None,
        rev: 1,
    };
    let audited = Started {
        installation_id: id,
        operation_id,
        owner: a.owner,
        node,
        instance: latest.instance,
        artifact: ArtifactDigest(latest.artifact),
        // the audit's generation is `from + 1`: the record's own, kept
        from: latest.generation.saturating_sub(1),
        epoch: t.mode.epoch,
        seq: 0,
        action: ACTION_PLUGIN_INSTALLATION_UPDATE,
        origin_flags: origin_flags(a.origin),
    };
    let batch = vec![
        record_entry(&record)?,
        op_entry(&op)?,
        audit_entry(
            &audited,
            t.now_unix_ms,
            Change::Desired {
                desired: want,
                old_revision: revision,
            },
        )?,
    ];
    // SEAM-17 INV-MGT-07: the 202 is answered only after this batch's fdatasync
    // SEAM-19 INV-DEP-09: one change is one batch: the record, its operation and its audit record land together
    t.journal.append_batch(&batch).map_err(|e| {
        tracing::warn!(error = %e, "installations: the update batch was not journalled");
        e.code(PersistPhase::Append)
    })?;
    t.ops.apply(op.clone());
    tracing::info!(
        f.installation_id = %id.to_text(),
        f.operation_id = %operation_id.to_text(),
        f.instance = latest.instance.as_str(),
        f.generation = latest.generation,
        f.state = latest.state.name(),
        f.desired_from = latest.desired.name(),
        f.desired_to = want.name(),
        f.revision = revision.saturating_add(1),
        "plugin installation desired state recorded"
    );
    let body = accepted_body(id, &op, revision.saturating_add(1)).ok_or(err::ERR_INTERNAL)?;
    Ok(Patched::New(
        body,
        format!("{OPERATIONS_PATH}/{}", operation_id.to_text()),
    ))
}

/// `GET /v1/system/plugin-installations/{installation_id}` on `agent.mgmt` (S2.2 task 5b): an unrestricted
/// `node.admin` session (SEAM-14 INV-AUZ-13), then [`view`] over every installation.
pub(crate) fn get_route(
    params: &[(&str, &str)],
    session: &nv_stx_auth::session::VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    // SEAM-17 INV-MGT-34: no packages store is an error, never a silent success
    let Some(p) = host.packages.as_ref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    let id = match params {
        [("installation_id", t)] => Some(*t),
        _ => None,
    };
    view(p, session.principal_id, true, id)
}

/// The installation view for `principal`, the one body of the local route (`admin`: every installation) and of the
/// console channel's (S2.2 task 5b; never `admin`: only an installation its own binding's console delegate created).
/// 200 with the [`InstallationView`] and its revision as the `ETag`. The order is fixed (SEAM-17 INV-MGT-09): the ID
/// must parse, the store must read (a store-wide answer that names no ID), then the caller's ownership is checked
/// ([`created_by`]) before the installation is read, so another binding's, an unknown and a malformed ID all answer
/// the same concealed 404.
pub(crate) fn view(
    p: &PackageHost,
    principal: PrincipalId,
    admin: bool,
    id: Option<&str>,
) -> Answer {
    let Some(id) = id.and_then(|t| InstallationId::parse_text(t).ok()) else {
        return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    };
    let answer = p.install_txn(|t| {
        // S6-R18b: an unreadable store is the same answer for every ID
        if t.ops.unreadable() {
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        }
        let frames = t.journal.frames();
        let records = indexed_records(frames)?;
        // SEAM-17 INV-MGT-09: ownership before the installation is read
        if !admin && !created_by(frames, principal, &id) {
            return Err(err::ERR_CONCEALED_NOT_FOUND);
        }
        // SEAM-17 INV-MGT-09: a delegate is named only a successor its own binding created (the routes' check)
        let named = |by: &InstallationId| admin || created_by(frames, principal, by);
        let Some((view, revision)) = item_view(frames, &records, frames.len(), id, &named)? else {
            return Err(err::ERR_CONCEALED_NOT_FOUND);
        };
        let tag = etag(revision).ok_or(err::ERR_INTERNAL)?;
        let body = serde_json::to_vec(&view).map_err(|_| err::ERR_INTERNAL)?;
        Ok((body, tag))
    });
    match answer {
        Ok((body, tag)) => Answer::Tagged(200, body, tag),
        Err(code) => Answer::Refused(Refusal::problem(code)),
    }
}

/// The [`InstallationView`] of installation `id` and its revision, over `records` (the `0x8032` records with their
/// frame index, [`indexed_records`]) up to frame `end`: the one serializer of the item route ([`view`]) and the list
/// ([`list`]). `named` says whether the caller may be named installation `by` as the successor in `superseded_by`
/// (the node administrator: every one; a console delegate: only one its own binding created). `None` when `id` has no
/// record. The caller decides, before this, whether the caller may read `id` at all.
fn item_view(
    frames: &[Frame],
    records: &[(usize, InstallationRecord)],
    end: usize,
    id: InstallationId,
    named: &dyn Fn(&InstallationId) -> bool,
) -> Result<Option<(InstallationView, u64)>, ErrorCode> {
    let Some((latest_at, latest)) = records.iter().rev().find(|(_, r)| r.installation_id == id)
    else {
        return Ok(None);
    };
    let revision = revision_before(records, &id, end);
    // ADMIN §3 L103: the effective state never claims the desired one before the unit has followed it
    let pending =
        latest.desired == DesiredState::Disabled && latest.state == InstallationState::Active;
    // S2.2 task 5d-a (condition 1): a removed installation's release files are kept, their reclaim pending
    let removed = latest.removal.is_some();
    let state_reason = if removed {
        Some(STATE_REASON_RELEASE_KEPT.to_owned())
    } else if install_pending(frames, latest) {
        // nv-stx3's SEAM-17 ruling M1: the record, its audit and the 201 say installed before InstallRelease has
        // answered; the write order stays, and the view says so until the create's operation settles
        Some(STATE_REASON_INSTALL_PENDING.to_owned())
    } else {
        pending.then(|| STATE_REASON_PENDING_UNIT_EDGE.to_owned())
    };
    // the SEAM-17 owner's view-only ruling (16 November 2026): the run set's own selection, derived, never stored
    let selection =
        provider_run::selection(records.iter().map(|(_, r)| r), latest.instance.as_str(), id);
    let (current, superseded_by) = match selection {
        provider_run::Selection::Current => (true, None),
        // SEAM-17 INV-MGT-09: a delegate is named only a successor its own binding created (the routes' check),
        // never an ID its own GET would conceal; omitted otherwise, `current` unchanged
        provider_run::Selection::SupersededBy(by) => (false, named(&by).then_some(by)),
        provider_run::Selection::Unselected(selected) => {
            // an active installation no active one supersedes: told, never an error
            if latest.state == InstallationState::Active {
                tracing::warn!(
                    f.installation_id = %id.to_text(),
                    f.instance = latest.instance.as_str(),
                    f.selected_installation_id = selected.map(|s| s.to_text()).as_deref().unwrap_or("none"),
                    "installations: an active installation is not the selected one and no active installation supersedes it"
                );
            }
            (false, None)
        }
    };
    // EX-D0-04 configure: the latest record's version-6 settings, read back as stored (a configless installation's
    // view is unchanged: PRESERVE)
    let settings = settings_at(frames, *latest_at);
    let config = match &settings {
        Some(s) => Some(serde_json::from_str(s.json()).map_err(|_| err::ERR_INTERNAL)?),
        None => None,
    };
    let view = InstallationView {
        installation_id: id,
        // S2.7 3e B1: a plugin installation names no hosted instance
        target_instance: latest.instance.hosted().map(|h| h.as_str().to_owned()),
        artifact_digest: ArtifactDigest(latest.artifact),
        generation: DesiredGeneration::new(latest.generation),
        state: latest.state.name().to_owned(),
        // derived from the removal, never stored: a version-3 record has no key 8
        desired_state: if removed {
            DESIRED_REMOVED.to_owned()
        } else {
            latest.desired.name().to_owned()
        },
        current,
        superseded_by,
        revision: Revision::new(NonZeroU64::new(revision).ok_or(err::ERR_INTERNAL)?),
        dep_code: latest.dep_code.clone(),
        state_reason,
        // Rule (SEAM-16 §3.3 RevocationFloor): key 7 of a revoked record, or of the removal of one (kept)
        revocation_floor: latest.floor.map(DesiredGeneration::new),
        // key 25 of a version-4 revoked record, exactly as stored (a removal carries none)
        reason: latest.reason.clone(),
        config,
        config_digest: settings.as_ref().map(|s| digest_text(&s.digest())),
        config_schema_digest: settings.as_ref().map(|s| digest_text(&s.schema_digest())),
        // nv-stx's condition (7), the XO's scope (A): stored and validated, never delivered in this slice
        config_applied: settings.as_ref().map(|_| false),
    };
    Ok(Some((view, revision)))
}

/// The most bytes of serialized items one list page carries (at least one item, whatever its size): with the
/// `{"items":[…],"next_cursor":…}` wrapper it stays inside one console channel response's inline body
/// (`nv_stx_console_proto::envelope::MAX_INLINE_BODY`, 64 KiB), which a delegate's page must fit.
pub(crate) const LIST_PAGE_BYTES: usize = 60 * 1024;
// the bound leaves room for the wrapper and the cursor: a delegate's page always fits one inline body
const _: () = assert!(LIST_PAGE_BYTES + 4096 <= nv_stx_console_proto::envelope::MAX_INLINE_BODY);

/// Whether `method` and `target` are the list (`GET` on the collection, with or without a query).
pub(crate) fn is_list_route(method: &str, target: &str) -> bool {
    method == "GET" && split_query(target).0 == INSTALLATIONS_PATH
}

/// `GET /v1/system/plugin-installations` on `agent.mgmt`: an unrestricted `node.admin` session (SEAM-14
/// INV-AUZ-13), then [`list`] over every installation. `query` is the target's query string, without `?`.
pub(crate) fn list_route(
    query: Option<&str>,
    session: &nv_stx_auth::session::VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    // SEAM-17 INV-MGT-34: no packages store is an error, never a silent success or an empty list
    let Some(p) = host.packages.as_ref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    list(p, session.principal_id, true, query)
}

/// One installation in the list's order: the journal seq of its first `0x8032` record (the cursor's position), its
/// instance and generation (from its latest record), and its ID.
struct Listed {
    position: u64,
    instance: String,
    generation: u64,
    id: InstallationId,
}

/// The installations `readable` admits, in the list's order (module doc, "The list").
fn list_order(
    frames: &[Frame],
    records: &[(usize, InstallationRecord)],
    readable: &dyn Fn(&InstallationId) -> bool,
) -> Result<Vec<Listed>, ErrorCode> {
    let mut by_id: HashMap<InstallationId, Listed> = HashMap::new();
    for (at, r) in records {
        if !readable(&r.installation_id) {
            continue;
        }
        let seq = frames.get(*at).ok_or(err::ERR_INTERNAL)?.seq;
        let e = by_id.entry(r.installation_id).or_insert_with(|| Listed {
            position: seq,
            instance: String::new(),
            generation: 0,
            id: r.installation_id,
        });
        // the latest record decides the instance and the generation, as the item view's
        e.instance = r.instance.as_str().to_owned();
        e.generation = r.generation;
    }
    let mut order: Vec<Listed> = by_id.into_values().collect();
    order.sort_by(|a, b| {
        a.instance
            .as_bytes()
            .cmp(b.instance.as_bytes())
            .then(b.generation.cmp(&a.generation))
            .then(a.id.cmp(&b.id))
    });
    Ok(order)
}

/// One page of the installation list for `principal`, the one body of the local route (`admin`: every installation)
/// and of the console channel's (never `admin`: only the installations its own binding's console delegate created).
/// 200 with [`InstallationList`]; no `ETag`. Order of checks: the query (422 a bad word or size, 400
/// `MGT_INVALID_CURSOR` a cursor this node did not issue to `principal` for this list), the store (503, never an
/// empty list), the caller's readable set (SEAM-17 INV-MGT-09: decided before any installation is read), then the
/// cursor's installation, which must be in that set (else the same `MGT_INVALID_CURSOR`, so a delegate's forged
/// cursor tells a foreign installation from an absent one by nothing).
pub(crate) fn list(
    p: &PackageHost,
    principal: PrincipalId,
    admin: bool,
    query: Option<&str>,
) -> Answer {
    let answer = p.install_txn(|t| {
        let node = t.journal.node_id().unwrap_or_default();
        let q = match audit_read::parse_query_in(
            LIST_CURSOR_DOMAIN,
            query,
            principal.as_bytes(),
            &node,
        ) {
            Ok(q) => q,
            Err(e) => return Ok(Err(e)),
        };
        // S6-R18b: an unreadable store is one answer, never an empty list (SEAM-17 INV-MGT-04)
        if t.ops.unreadable() {
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        }
        let frames = t.journal.frames();
        let records = indexed_records(frames)?;
        // SEAM-17 INV-MGT-09: a delegate's set is its own binding's creations, by the item routes' own rule, decided
        // before any installation is read; the node administrator's is every installation
        let own: Option<BTreeSet<InstallationId>> =
            (!admin).then(|| created_ids(frames, principal).collect());
        let readable = |id: &InstallationId| own.as_ref().is_none_or(|s| s.contains(id));
        let order = list_order(frames, &records, &readable)?;
        let start = match q.after {
            None => 0,
            // the installation the previous page ended with, only among those the caller may read
            Some(pos) => match order.iter().position(|e| e.position == pos) {
                Some(i) => i.saturating_add(1),
                None => return Ok(Err(QueryError::Cursor)),
            },
        };
        let mut items = Vec::new();
        let mut bytes = 0usize;
        for e in order.iter().skip(start) {
            if items.len() >= q.page_size {
                break;
            }
            // the item route's own serializer; `readable` is also who may be named a successor
            let Some((view, _)) = item_view(frames, &records, frames.len(), e.id, &readable)?
            else {
                return Err(err::ERR_INTERNAL);
            };
            let n = serde_json::to_vec(&view)
                .map_err(|_| err::ERR_INTERNAL)?
                .len()
                .saturating_add(1);
            if !items.is_empty() && bytes.saturating_add(n) > LIST_PAGE_BYTES {
                break;
            }
            bytes = bytes.saturating_add(n);
            items.push(view);
        }
        let taken = start.saturating_add(items.len());
        let next_cursor = if taken < order.len() {
            order.get(taken.saturating_sub(1)).map(|e| {
                audit_read::cursor_in(LIST_CURSOR_DOMAIN, e.position, principal.as_bytes(), &node)
            })
        } else {
            None
        };
        let body = serde_json::to_vec(&InstallationList { items, next_cursor })
            .map_err(|_| err::ERR_INTERNAL)?;
        Ok(Ok(body))
    });
    match answer {
        Ok(Ok(body)) => Answer::Json(200, body),
        Ok(Err(QueryError::Field(f))) => Answer::Refused(Refusal::field(f)),
        // SEAM-17 INV-MGT-09: every bad cursor is the one refusal
        Ok(Err(QueryError::Cursor)) => Answer::Refused(Refusal::problem(mgt::MGT_INVALID_CURSOR)),
        Err(code) => Answer::Refused(Refusal::problem(code)),
    }
}

/// The audit details' code of an installation state (the `0x8032` key 5 table, one for one; state 6 `installed` is
/// SEAM-18's `InstallStateCode` 6 since nv-stx3's allocation of 16 November 2026). A plugin installation's removal
/// audits prior state 6 (or failed); its revoke stays refused before it reaches an audit record (a later slice wires
/// it). `None` is kept for a state with no code, so [`audit_entry`] fails closed.
const fn state_code(s: InstallationState) -> Option<proto::InstallStateCode> {
    match s {
        InstallationState::Activating => Some(proto::InstallStateCode::Activating),
        InstallationState::Active => Some(proto::InstallStateCode::Active),
        InstallationState::Failed => Some(proto::InstallStateCode::Failed),
        InstallationState::Removed => Some(proto::InstallStateCode::Removed),
        InstallationState::Revoked => Some(proto::InstallStateCode::Revoked),
        InstallationState::Installed => Some(proto::InstallStateCode::Installed),
    }
}

/// The `?teardown=` of the removal (module doc, "The removal"): absent or empty is `drain`; otherwise exactly one
/// `teardown=drain` or `teardown=cancel`. Any other word, a repeat or another value is refused, never ignored.
fn teardown_of(query: Option<&str>) -> Result<Teardown, Refusal> {
    let bad = || Refusal::field(TEARDOWN_PARAM);
    let mut mode = None;
    for seg in query
        .filter(|q| !q.is_empty())
        .into_iter()
        .flat_map(|q| q.split('&'))
    {
        let t = match seg.split_once('=') {
            Some((TEARDOWN_PARAM, TEARDOWN_DRAIN)) => Teardown::Drain,
            Some((TEARDOWN_PARAM, TEARDOWN_CANCEL)) => Teardown::Cancel,
            _ => return Err(bad()),
        };
        if mode.replace(t).is_some() {
            return Err(bad());
        }
    }
    Ok(mode.unwrap_or_default())
}

/// The checked request of a removal.
struct RemoveAsk<'a> {
    owner: PrincipalId,
    /// The drain operation's `origin` (S2.2 task 5d-b-3).
    origin: Origin,
    /// A node administrator removes any installation; a console delegate only one its own binding created.
    admin: bool,
    key: &'a str,
    id: InstallationId,
    teardown: Teardown,
}

/// What a committed removal hands the provider set (S2.2 task 5d-b-3): the instance, its `removed` record's seq, the
/// teardown and, for a drain, the operation the drain's end finishes.
struct RemovalHandoff {
    instance: HostedInstance,
    seq: u64,
    mode: Teardown,
    op: Option<OperationId>,
}

/// What a removal's store step answers.
struct Removed {
    /// The same key on the same installation and teardown again: nothing written.
    replay: bool,
    body: Vec<u8>,
    /// Journalled now, with a provider session up from the installation's release.
    handoff: Option<RemovalHandoff>,
    /// Journalled now, the last live plugin installation of its release: the withdrawal its worker asks.
    withdrawal: Option<Withdrawal>,
}

/// S4.22: whether installation `id`, which the caller may read (the node administrator, or the delegate whose binding
/// created it: SEAM-17 INV-MGT-09, before the installation is read), is pending only because its create's outcome is
/// unknown: its latest `0x8032` record is `activating` (a provider's) or a plugin's `installed`, and the latest
/// operation on its path is `awaiting_reconciliation`. A `running` operation (the helper may still be working) is
/// never this.
fn awaiting_reconciliation(
    frames: &[Frame],
    owner: PrincipalId,
    admin: bool,
    id: &InstallationId,
) -> Result<bool, ErrorCode> {
    if !admin && !created_by(frames, owner, id) {
        return Ok(false);
    }
    let records = indexed_records(frames)?;
    let Some((_, latest)) = records.iter().rev().find(|(_, r)| r.installation_id == *id) else {
        return Ok(false);
    };
    let create_pending = latest.state == InstallationState::Activating
        || (latest.instance.is_plugin() && latest.state == InstallationState::Installed);
    Ok(create_pending
        && latest_op(frames, &installation_path(id))
            .is_some_and(|o| o.state == OperationState::AwaitingReconciliation))
}

/// What a committed removal of the last live plugin installation of a release hands its worker (SEAM-19 ruling of
/// 20 November 2026, nv-stx3, (i)): the helper's `WithdrawRelease` of `artifact`, bound to the `removed` record's
/// seq, and the removal's operation, which its answer settles ([`run_withdrawal`]).
#[derive(Clone, Copy, Debug)]
struct Withdrawal {
    bound: Bound,
    operation_id: OperationId,
    artifact: ArtifactDigest,
}

/// `DELETE …/{installation_id}` once the caller is authorized: the head's key, the body (read and ignored), the
/// query, the ID, then [`remove`].
async fn remove_route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    owner: PrincipalId,
    origin: Origin,
    admin: bool,
    p: &Arc<PackageHost>,
) -> Answer {
    // SEAM-17 INV-MGT-10: the key is read from the head, before the body
    let key = match idempotency_key(&head) {
        Ok(k) => k,
        Err(r) => return Answer::Refused(r),
    };
    // SEAM-20 INV-ERR-13: the key's fingerprint, the reconcile identity of an unknown outcome, taken at intake
    let Some(fp) = key_fingerprint(&key) else {
        return Answer::Refused(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_INVALID));
    };
    // the row's body is none: one sent is read (so the connection stays framed) and ignored
    if let Err(r) = read_body(s, &head, MAX_BODY_BYTES).await {
        return Answer::Refused(r);
    }
    let (path, query) = split_query(&head.target);
    // nv-stx6's 5d-a-3: drain or cancel, recorded as given, default drain
    let teardown = match teardown_of(query) {
        Ok(t) => t,
        Err(r) => return Answer::Refused(r),
    };
    // SEAM-17 INV-MGT-09: a malformed ID answers as an unknown one
    let Some(id) = item_id(path).and_then(|t| InstallationId::parse_text(t).ok()) else {
        return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    };
    // S4.22 (card row 43r8): an installation pending only because its create's outcome is unknown is first settled by
    // the start-time reconciliation scoped to it ([`reconcile::reconcile_installation`]), on a blocking thread (it
    // waits for the helper and may join a supervisor); [`remove`] then applies its rules to the settled record. A
    // `running` create is never reconciled here: [`remove`] refuses it
    if p.install_txn(|t| awaiting_reconciliation(t.journal.frames(), owner, admin, &id))
        .unwrap_or(false)
    {
        let host = Arc::clone(p);
        let settled =
            tokio::task::spawn_blocking(move || reconcile::reconcile_installation(&host, id))
                .await
                .unwrap_or(false);
        tracing::warn!(
            f.installation_id = %id.to_text(),
            settled,
            "installations: the removal found the installation awaiting reconciliation; it was reconciled first"
        );
    }
    let ask = RemoveAsk {
        owner,
        origin,
        admin,
        key: &key,
        id,
        teardown,
    };
    match p.install_txn(|t| remove(p, t, &ask)) {
        Ok(Removed {
            replay: true, body, ..
        }) => Answer::Replayed(200, body),
        Ok(Removed {
            body,
            handoff,
            withdrawal,
            ..
        }) => {
            // S2.2 task 5d-b-3: the batch has committed; the teardown reaches the provider set in process (never the
            // record), with the drain's operation end, then the reconcile that drains and stops by it runs at the
            // ticker's next tick
            if let Some(h) = handoff {
                let on_end = h.op.map(|op| removal_end(p, op));
                p.note_removal(h.instance.as_str(), h.seq, h.mode, on_end);
            }
            // the SEAM-19 ruling of 20 November 2026: the batch has committed; the withdrawal runs on its own thread
            if let Some(w) = withdrawal {
                spawn_withdrawal(p, w);
            }
            reconcile_after_append(p);
            Answer::Json(200, body)
        }
        Err(code) => Answer::Refused(store_refusal(code, &fp)),
    }
}

/// The end of a removal's drain operation `op` (S2.2 task 5d-b-3, plan A4), told by the provider set once the
/// drain's Stop returned ([`finish_removal`]). It holds the store weakly (the store holds the set).
fn removal_end(p: &Arc<PackageHost>, op: OperationId) -> super::providers::OnTeardownEnd {
    let weak = Arc::downgrade(p);
    Box::new(move |end| {
        if let Some(p) = weak.upgrade() {
            finish_removal(&p, op, end);
        }
    })
}

/// Appends the next rev of removal drain operation `op` (S2.2 task 5d-b-3, plan A4), alone in its batch: `succeeded`
/// when the provider closed its session after `SHUTDOWN` within the grace (or had none) and the Stop executed; `failed`
/// with `EXT_PROVIDER_STOP_FORCED` when the Stop executed without that (the grace passed, the send failed, or a
/// re-install cut the drain short); `awaiting_reconciliation` when the Stop is not known to have executed. The removal
/// record and its `ext.installation.removed` audit were journalled before the drain and are never rewritten; the
/// forced stop is recorded only here. Blocking (the store's hold).
fn finish_removal(p: &PackageHost, op: OperationId, end: super::providers::TeardownEnd) {
    use super::providers::TeardownEnd;
    let (state, code) = match end {
        TeardownEnd::Stopped { forced: false } => (OperationState::Succeeded, None),
        TeardownEnd::Stopped { forced: true } => (
            OperationState::Failed,
            Some(name(ext::EXT_PROVIDER_STOP_FORCED)),
        ),
        TeardownEnd::NotStopped => (OperationState::AwaitingReconciliation, None),
    };
    let done = p.install_txn(|t| {
        let prev = t
            .ops
            .get(&op)
            .filter(|r| !r.state.is_terminal())
            .ok_or(err::ERR_FAILED_PREREQUISITE)?;
        let next = ops::next(prev, state, code.as_deref(), t.now_unix_ms);
        // SEAM-17 INV-MGT-07: the operation's terminal rev is durable before it is served
        t.journal
            .append_batch(&[op_entry(&next)?])
            .map_err(|e| e.code(PersistPhase::Append))?;
        t.ops.apply(next);
        Ok(())
    });
    match done {
        Ok(()) => tracing::info!(
            f.operation_id = %op.to_text(),
            f.state = ?state,
            f.error_detail_code = code.as_deref().unwrap_or(""),
            "installations: the removal's drain ended"
        ),
        Err(e) => tracing::warn!(
            f.operation_id = %op.to_text(),
            f.state = ?state,
            error = %name(e),
            "installations: the removal's drain ended, but its operation's next rev was not journalled"
        ),
    }
}

/// Runs the withdrawal `w` on its own thread ([`run_withdrawal`]). A thread that cannot start leaves the operation
/// `awaiting_reconciliation`, so the next agent start asks the withdrawal again ([`reconcile`]): never a refusal, which
/// would leave the release served.
fn spawn_withdrawal(p: &Arc<PackageHost>, w: Withdrawal) {
    let host = Arc::clone(p);
    let spawned = std::thread::Builder::new()
        .name("nv-stx-withdraw".to_owned())
        .spawn(move || run_withdrawal(&host, &w));
    if let Err(e) = spawned {
        tracing::error!(f.installation_id = %w.bound.installation_id.to_text(), error = %e,
            "installations: no withdrawal thread; the next agent start asks the withdrawal again");
        finish_withdrawal(p, &w, Step::Unknown);
    }
}

/// The helper step of a removal that ended the last live plugin installation of its release (SEAM-19 ruling of
/// 20 November 2026, nv-stx3, (i)): `WithdrawRelease` of the release, bound to the `removed` record's seq, then its
/// outcome journalled ([`finish_withdrawal`]). Storage refuses a withdrawn release at tenant-installation create,
/// binding create and every dispatch.
fn run_withdrawal(p: &PackageHost, w: &Withdrawal) {
    let step = ask(
        p,
        &w.bound,
        HelperAction::WithdrawRelease {
            artifact: w.artifact,
        },
    );
    finish_withdrawal(p, w, step);
}

/// Journals the outcome of a removal's `WithdrawRelease` as its operation's next rev, alone in its batch (the
/// removal record and its `ext.installation.removed` audit were journalled before it and are never rewritten; no new
/// record type, ruling (iv)): executed, `succeeded`; refused, `failed` with the helper's code; unknown,
/// `awaiting_reconciliation` (the next agent start asks again, [`reconcile`]). Returns whether it was journalled.
fn finish_withdrawal(p: &PackageHost, w: &Withdrawal, step: Step) -> bool {
    let (state, code) = match &step {
        Step::Executed => (OperationState::Succeeded, None),
        Step::Refused(code) => (OperationState::Failed, Some(code.clone())),
        Step::Unknown => (OperationState::AwaitingReconciliation, None),
    };
    let done = p.install_txn(|t| {
        let prev = t
            .ops
            .get(&w.operation_id)
            .filter(|r| !r.state.is_terminal())
            .ok_or(err::ERR_FAILED_PREREQUISITE)?;
        let next = ops::next(prev, state, code.as_deref(), t.now_unix_ms);
        // SEAM-17 INV-MGT-07: the operation's next rev is durable before it is served
        t.journal
            .append_batch(&[op_entry(&next)?])
            .map_err(|e| e.code(PersistPhase::Append))?;
        t.ops.apply(next);
        Ok(())
    });
    match (&done, &step) {
        (Ok(()), Step::Executed) => tracing::info!(
            f.installation_id = %w.bound.installation_id.to_text(),
            f.artifact = %w.artifact,
            f.journal_seq = w.bound.seq,
            "installations: the removed plugin release is withdrawn on this node"
        ),
        (Ok(()), _) => tracing::error!(
            f.installation_id = %w.bound.installation_id.to_text(),
            f.artifact = %w.artifact,
            f.journal_seq = w.bound.seq,
            outcome = ?step,
            "installations: the removed plugin release is not known to be withdrawn; storage may still serve it"
        ),
        (Err(e), _) => tracing::error!(
            f.installation_id = %w.bound.installation_id.to_text(),
            f.journal_seq = w.bound.seq,
            outcome = ?step,
            error = %name(*e),
            "installations: the withdrawal's outcome was not journalled; a restart asks again"
        ),
    }
    done.is_ok()
}

/// S2.2 task 5d-b-1 plan decision 1 (the run set and the stop set are recomputed after every `0x8032` append), for the
/// appends a route makes on the async runtime (a desired-state change, a removal): never inline, since reconcile takes
/// the journal's lock and may join a supervisor, so the provider set's ticker runs it at its next tick
/// (`super::providers::ProviderSet::request_reconcile`). A removed current installation's provider then leaves
/// supervision and gets its Stop (S2.2 task 5d-b), not only at the next install's append.
fn reconcile_after_append(p: &PackageHost) {
    p.request_provider_reconcile();
}

/// A committed revoke of an instance the provider set does not supervise (authn-reference today; XO ruling of
/// 11 November 2026, the fail-closed HIGH on S2.2 M3): its `UnitControl Stop` bound to the revoked record's `seq` is
/// sent now, never left to the next agent start. The request is the agent-start one: [`super::unit_requests::route`]
/// over the current journal, keeping only this instance's `Stop` bound to `seq`, sent by
/// [`super::unit_requests::run_bound`] on its own thread. No session, so no mode: it is a cancel, sent at once. A
/// supervised instance gets nothing here (`route` leaves it to the provider set), nor does one whose deciding record
/// is no longer `seq`. The request is sent under the helper queue's lock, the one `helper::submit` takes, so it never
/// sits beside another producer's request. A journal that cannot say which instances it decides, or a queue that does
/// not lock, sends nothing (fail closed; the next agent start's `route` stops it).
fn stop_unsupervised(p: &PackageHost, instance: HostedInstance, seq: u64) {
    let read = p.install_txn(|t| {
        let (_, bound) = super::unit_requests::route(Vec::new(), &*t.journal).map_err(|why| {
            tracing::error!(f.instance = instance.as_str(), f.journal_seq = seq, reason = %why,
                "installations: which providers the host journal decides is unknown; the revoked provider is not stopped now");
            err::ERR_DEPENDENCY_UNAVAILABLE
        })?;
        let node = t
            .journal
            .node_id()
            .and_then(|n| NodeId::from_bytes(n).ok())
            .ok_or(err::ERR_INTERNAL)?;
        // SEAM-16 INV-EXT-13: exactly this revoke's Stop, bound to the revoked record while it decides (A2)
        let bound: Vec<_> = bound
            .into_iter()
            .filter(|(row, op, _, s)| {
                row.instance == instance.as_str() && *op == UnitOp::Stop && *s == seq
            })
            .collect();
        Ok((bound, node, t.mode.epoch))
    });
    let (bound, node, epoch) = match read {
        Ok(r) => r,
        Err(code) => {
            tracing::warn!(f.instance = instance.as_str(), f.journal_seq = seq, f.dep_code = %name(code),
                "installations: the revoked provider's stop was not sent; the next agent start sends it");
            return;
        }
    };
    if bound.is_empty() {
        return;
    }
    let (queue, results, wait) = p.helper();
    let producer = super::unit_requests::Producer {
        queue: queue.to_owned(),
        results: results.to_owned(),
        node,
        wait,
        retry: super::unit_requests::RETRY_PAUSE,
        dropins: p.preset_dropins(),
    };
    let spawned = std::thread::Builder::new()
        .name("revoke-unit-stop".into())
        .spawn(move || {
            // the lock `helper::submit` holds: one request in the helper queue at a time, for every producer
            let lock = std::fs::File::open(&producer.queue).and_then(|f| f.lock().map(|()| f));
            let Ok(_lock) = lock else {
                tracing::error!(f.instance = instance.as_str(), f.journal_seq = seq,
                    "installations: the helper queue does not lock; the revoked provider's stop was not sent");
                return;
            };
            drop(super::unit_requests::run_bound(
                &producer,
                &bound,
                Some(epoch),
            ));
        });
    if let Err(e) = spawned {
        tracing::error!(f.instance = instance.as_str(), f.journal_seq = seq, error = %e,
            "installations: the revoked provider's stop thread did not start; the next agent start sends it");
    }
}

/// The 200 body of a removal: the record at frame `at` of `records` (the removal record), the state it removed
/// from (the installation's record before it), the revision it made and its drain operation, if any (S2.2 task
/// 5d-b-3).
fn removed_body(
    records: &[(usize, InstallationRecord)],
    at: usize,
    rec: &InstallationRecord,
    teardown: Teardown,
    op: Option<&OperationRecord>,
) -> Result<Vec<u8>, ErrorCode> {
    let prior = records
        .iter()
        .rev()
        .find(|(i, r)| *i < at && r.installation_id == rec.installation_id)
        .map(|(_, r)| r.state)
        .ok_or(err::ERR_INTERNAL)?;
    let revision = revision_before(records, &rec.installation_id, at.saturating_add(1));
    serde_json::to_vec(&InstallationRemoved {
        installation_id: rec.installation_id,
        state: InstallationState::Removed.name().to_owned(),
        prior_state: prior.name().to_owned(),
        teardown: teardown.name().to_owned(),
        state_reason: STATE_REASON_RELEASE_KEPT.to_owned(),
        revision: Revision::new(NonZeroU64::new(revision).ok_or(err::ERR_INTERNAL)?),
        operation: op
            .map(|o| Operation::from_record(o, true))
            .transpose()
            .map_err(|_| err::ERR_INTERNAL)?,
        warnings: vec![plugin_change_warning()],
    })
    .map_err(|_| err::ERR_INTERNAL)
}

/// The drain operation a removal batch journalled (S2.2 task 5d-b-3): the `0x0040` frame right after the removal
/// record at frame `at`, in the same batch, as the store holds it now (its latest rev).
fn removal_op<'o>(
    frames: &[Frame],
    at: usize,
    store: &'o ops::OperationStore,
) -> Option<&'o OperationRecord> {
    let rec = frames.get(at)?;
    let next = at.checked_add(1)?;
    let (_, op) = op_frames(frames).find(|(i, _)| *i == next)?;
    if frames.get(next)?.seq != rec.seq.checked_add(1)? {
        return None;
    }
    store.get(&op.operation_id)
}

/// The store step of a removal (module doc, "The removal"), under the store's and the journal's hold: `(replayed,
/// body)`.
/// 1. a key this principal already used on this route: the same installation and teardown replays the first answer
///    (recomputed from the journal, so after a restart too), anything else is `ERR_IDEMPOTENCY_KEY_REUSED`;
/// 2. SEAM-17 INV-MGT-09: a delegate's ownership before the lookup; an unknown or already removed installation is the
///    concealed 404;
/// 3. removable: `failed` or `revoked` with no provider session up from its release on its instance (nv-stx6's
///    5d-a-2 and the SEAM-16 owner's revoked ruling), or `active`, desired enabled or disabled (S2.2 task 5d-b-3, plan
///    A4: a provider session up from its release is drained or cancelled after the commit), or (S2.7 3e removal) a
///    plugin installation's `installed`, with nothing pending (for a plugin, its create's operation settled: never
///    [`install_pending`]); else `EXT_INSTALLATION_ACTIVE`. An installation pending only because its create is
///    `awaiting_reconciliation` reaches this step already reconciled by the route (S4.22, [`remove_route`]), so only
///    a `running` create, or one the helper still did not answer, is refused here as pending. A plugin has no provider
///    session: no drain operation and no handoff, its teardown recorded as given. A plugin installation while another
///    installation of its release is [`install_pending`] (running, or `awaiting_reconciliation` until a reconciliation
///    settles it: the next start's, or a `DELETE` of that other installation) is
///    `ERR_FAILED_PREREQUISITE`, retry once it settles, nothing journalled (the SEAM-19 ruling of 21 November 2026,
///    (β));
/// 4. one batch: the `0x8032` version-3 record (no key 8: removed implies the desired state; key 24 the prior state,
///    equal to the audit details'; a revoked installation's key 7 floor kept), for a drain of a running provider its
///    `plugin_installation` operation (`running`, no key: the removal's key is in its record), and
///    `ext.installation.removed` (SEAM-17 INV-MGT-07: the answer only after its `fdatasync`; SEAM-18 INV-TEL-02);
///    for the last live plugin installation of its release, its withdrawal's operation in the drain operation's place
///    (the SEAM-19 ruling of 20 November 2026, module doc).
///
/// No provider is stopped here, under the store's hold: with a session up, the route hands the teardown (and the
/// drain's operation) to the provider set after the commit ([`RemovalHandoff`]); a withdrawal is asked after the
/// commit too ([`Withdrawal`]).
fn remove(p: &PackageHost, t: InstallTxn<'_>, a: &RemoveAsk<'_>) -> Result<Removed, ErrorCode> {
    // S6-R18b: an unreadable store is never appended to
    if t.ops.unreadable() {
        return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
    }
    let records = indexed_records(t.journal.frames())?;
    // 1. SEAM-20 §3.17: the key is this principal's on this route; a replay never removes again
    if let Some((at, first)) = records.iter().find(|(_, r)| {
        r.removal
            .as_ref()
            .is_some_and(|m| m.by == a.owner && m.key == a.key)
    }) {
        let teardown = first.removal.as_ref().map(|m| m.teardown);
        if first.installation_id != a.id || teardown != Some(a.teardown) {
            return Err(err::ERR_IDEMPOTENCY_KEY_REUSED);
        }
        let op = removal_op(t.journal.frames(), *at, t.ops);
        return removed_body(&records, *at, first, a.teardown, op).map(|body| Removed {
            replay: true,
            body,
            handoff: None,
            withdrawal: None,
        });
    }
    let frames = t.journal.frames();
    let target = installation_path(&a.id);
    // 1b. #1909 review L3 (SEAM-20 §3.17): a key this principal already used on an operation of this installation (its
    // revoke, a desired-state change, its create) is never a removal's key: refused, nothing written
    if op_frames(frames).any(|(_, r)| {
        r.kind == OperationKind::PluginInstallation
            && r.initiated_by == a.owner
            && r.target == target
            && r.idempotency_key.as_deref() == Some(a.key)
    }) {
        return Err(err::ERR_IDEMPOTENCY_KEY_REUSED);
    }
    // 2. SEAM-17 INV-MGT-09: the delegate's ownership is checked before the installation is read
    if !a.admin && !created_by(frames, a.owner, &a.id) {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    let Some((_, latest)) = records
        .iter()
        .rev()
        .find(|(_, r)| r.installation_id == a.id)
    else {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    };
    if latest.state == InstallationState::Removed {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    // 3. nothing pending: an `activating` record, or a non-terminal latest operation on its path, which for a plugin's
    // `installed` record is its create's unsettled InstallRelease ([`install_pending`]; S2.7 3e removal, the ruling of
    // nv-stx6 as SEAM-16 owner: the provider path's "pending" code). A provider session up from its release on its
    // instance (the supervisor's state); a plugin installation has no provider session (INV-EXT-01), so none is up
    let pending = latest.state == InstallationState::Activating
        || latest_op(frames, &target).is_some_and(|o| !o.state.is_terminal());
    let up = latest
        .instance
        .hosted()
        .and_then(|h| p.running_release(h.as_str()));
    let running = up == Some(latest.artifact);
    let removable = match latest.state {
        // nv-stx6's 5d-a-2 and the SEAM-16 owner's revoked ruling: never with a provider session up from its release
        InstallationState::Failed | InstallationState::Revoked => !running,
        // S2.2 task 5d-b-3 (plan A4): desired enabled or disabled; a running provider is drained (or cancelled), then
        // stopped, after the commit
        InstallationState::Active => true,
        // S2.7 3e removal (nv-stx6's SEAM-16 ruling): a plugin's installed record, once its create settled (an
        // unsettled create is `pending`, refused below); the codec admits state 6 on a plugin record only
        InstallationState::Installed => latest.instance.is_plugin(),
        InstallationState::Activating | InstallationState::Removed => false,
    };
    // S2.2 task 5d-b-3: the provider to drain is the session up on the instance of an active installation that is its
    // instance's current one (the supervisor admits only the release the instance's active link names, the current
    // installation's). The SEAM-17 owner's view-only ruling (16 November 2026): the removal of an installation that is
    // not current is journal-only, with no drain operation and no teardown handed to the provider set, even when its
    // digest equals the running release's (a reinstall from the same release): that session is the current one's
    let current = provider_run::selection(
        records.iter().map(|(_, r)| r),
        latest.instance.as_str(),
        a.id,
    ) == provider_run::Selection::Current;
    let drains = latest.state == InstallationState::Active && current && up.is_some();
    // Rule (SEAM-19 ruling of 20 Nov 2026, nv-stx3, (i)): removing the last live plugin installation of a release
    // withdraws the release node-wide (the helper's WithdrawRelease, bound to the removed record); a removal that leaves
    // another live installation of it, or removes one that was not live, stays journal-only
    let withdraws = latest.instance.is_plugin()
        && !matches!(
            latest.state,
            InstallationState::Removed | InstallationState::Failed
        )
        && !provider_run::plugin_live_after(
            records
                .iter()
                .filter_map(|(i, r)| frames.get(*i).map(|f| (f.seq, r))),
            &latest.artifact,
            0,
            Some(a.id),
        );
    if pending || !removable {
        tracing::info!(
            f.installation_id = %a.id.to_text(),
            f.state = latest.state.name(),
            f.desired = latest.desired.name(),
            pending,
            running,
            "installations: removal refused, the installation is not removable"
        );
        return Err(ext::EXT_INSTALLATION_ACTIVE);
    }
    // Rule (SEAM-19 ruling of 21 Nov 2026, nv-stx3, (β)): no plugin removal while another installation of the same
    // release is install-pending, so every installation of the digest is settled when "last live" is counted (a
    // pending one's InstallRelease runs before the withdrawal and journals no record of its own, which the helper's
    // check could not see). After a restart awaiting_reconciliation is pending until the reconcile settles it. Retry
    // once it settles (ERR_FAILED_PREREQUISITE, retry after_change); nothing journalled, nothing queued
    if latest.instance.is_plugin()
        && let Some(sibling) = pending_sibling(&records, frames, &latest.artifact, a.id)
    {
        tracing::info!(
            f.installation_id = %a.id.to_text(),
            f.pending_installation_id = %sibling.to_text(),
            "installations: removal refused, another installation of the same release is install-pending; retry once \
             it settles"
        );
        return Err(err::ERR_FAILED_PREREQUISITE);
    }
    let node = t
        .journal
        .node_id()
        .and_then(|n| NodeId::from_bytes(n).ok())
        .ok_or(err::ERR_INTERNAL)?;
    // the SEAM-19 owner's ruling: key 24 is the effective state read here, inside the removing transaction, and the
    // one value both the record and the audit details' prior_state carry
    let prior = latest.state;
    let record = InstallationRecord {
        state: InstallationState::Removed,
        dep_code: None,
        // the SEAM-19 owner's ruling: a revoked installation's removal keeps its revocation floor (key 7), as written
        floor: if prior == InstallationState::Revoked {
            latest.floor
        } else {
            None
        },
        // the SEAM-19 owner's ruling: version 3 carries no key 8, removed implies the desired state (the view derives
        // `desired_state: removed` from the removal), so the record keeps none
        desired: DesiredState::Enabled,
        // the SEAM-19 owner's ruling: the version-3 removal is unchanged, so a revoked installation's reason (key 25)
        // is not carried into it (its key 7 is)
        reason: None,
        removal: Some(Removal {
            by: a.owner,
            key: a.key.to_owned(),
            teardown: a.teardown,
            prior,
        }),
        ..latest.clone()
    };
    let operation_id = OperationId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| err::ERR_INTERNAL)?;
    // S2.2 task 5d-b-3 (plan A4): a drain of a running provider is an operation, running until the drain's Stop
    // returns ([`finish_removal`]); a cancel, or no provider running, changes no runtime state the answer waits on.
    // The SEAM-19 ruling of 20 November 2026: a withdrawing plugin removal's helper step is one too, running until
    // its WithdrawRelease answers ([`finish_withdrawal`]); a plugin never drains, so the two never meet
    let drain_op =
        ((drains && a.teardown == Teardown::Drain) || withdraws).then(|| OperationRecord {
            operation_id,
            kind: OperationKind::PluginInstallation,
            state: OperationState::Running,
            target: target.clone(),
            initiated_by: a.owner,
            origin: a.origin,
            // the removal's key is in its record (key 1 of the removal); an operation key would read as a create's
            idempotency_key: None,
            development_epoch: t.mode.epoch,
            accepted_unix_ms: t.now_unix_ms,
            finished_unix_ms: None,
            error_detail_code: None,
            rev: 1,
        });
    let audited = Started {
        installation_id: a.id,
        // the audit event carries no operation (its details are unchanged by the drain, journalled before it)
        operation_id,
        owner: a.owner,
        node,
        instance: latest.instance,
        artifact: ArtifactDigest(latest.artifact),
        from: latest.generation.saturating_sub(1),
        epoch: t.mode.epoch,
        seq: 0,
        action: ACTION_PLUGIN_INSTALLATION_DELETE,
        origin_flags: origin_flags(a.origin),
    };
    let mut batch = vec![record_entry(&record)?];
    if let Some(op) = &drain_op {
        batch.push(op_entry(op)?);
    }
    batch.push(audit_entry(
        &audited,
        t.now_unix_ms,
        Change::Removed {
            prior,
            teardown: a.teardown,
        },
    )?);
    // SEAM-17 INV-MGT-07: the 200 is answered only after this batch's fdatasync
    // SEAM-19 INV-DEP-09: the record, its drain operation and its audit record land together
    t.journal.append_batch(&batch).map_err(|e| {
        tracing::warn!(error = %e, "installations: the removal batch was not journalled");
        e.code(PersistPhase::Append)
    })?;
    if let Some(op) = &drain_op {
        t.ops.apply(op.clone());
    }
    tracing::info!(
        f.installation_id = %a.id.to_text(),
        f.instance = latest.instance.as_str(),
        f.generation = latest.generation,
        f.prior_state = latest.state.name(),
        f.teardown = a.teardown.name(),
        current,
        drains,
        withdraws,
        "plugin installation removed; its release files are kept, reclaim pending"
    );
    let records = indexed_records(t.journal.frames())?;
    let (at, rec) = records.last().ok_or(err::ERR_INTERNAL)?;
    let body = removed_body(&records, *at, rec, a.teardown, drain_op.as_ref())?;
    // the batch's one 0x8032 frame, just committed: the removed record's seq the provider set binds the teardown to
    let seq = t.journal.frames().get(*at).map(|f| f.seq);
    // the SEAM-19 ruling of 20 November 2026: the withdrawal is bound to that same removed record
    let withdrawal = seq
        .filter(|_| withdraws)
        .zip(drain_op.as_ref())
        .map(|(seq, op)| Withdrawal {
            bound: Bound {
                installation_id: a.id,
                node,
                epoch: t.mode.epoch,
                seq,
            },
            operation_id: op.operation_id,
            artifact: ArtifactDigest(latest.artifact),
        });
    // S2.2 task 5d-b-3: only a running provider is handed over; otherwise the stop set alone decides (no drain)
    let handoff = seq
        .filter(|_| drains)
        .zip(latest.instance.hosted())
        .map(|(seq, instance)| RemovalHandoff {
            instance,
            seq,
            mode: a.teardown,
            op: drain_op.as_ref().map(|o| o.operation_id),
        });
    Ok(Removed {
        replay: false,
        body,
        handoff,
        withdrawal,
    })
}

/// The checked request of a revoke.
struct RevokeAsk<'a> {
    owner: PrincipalId,
    origin: Origin,
    /// A node administrator revokes any installation; a console delegate only one its own binding created.
    admin: bool,
    key: &'a str,
    id: InstallationId,
    /// The checked `reason` (key 25), exactly as received.
    reason: &'a str,
    /// The checked `mode`: recorded in the audit details only, and handed to the provider set in process (S2.2 M3).
    mode: Teardown,
}

/// What a committed revoke hands the provider set (S2.2 M3): the instance, its `revoked` record's seq and the mode.
struct RevokeHandoff {
    instance: HostedInstance,
    seq: u64,
    mode: Teardown,
}

/// What a revoke's store step answers.
enum Revoked {
    /// Journalled now: the 202 body, the operation's `Location` and the provider set's handoff.
    New(Vec<u8>, String, Option<RevokeHandoff>),
    /// The same key on the same installation again: the first answer's body, recomputed from the journal.
    Replay(Vec<u8>),
}

/// `POST …/{installation_id}/revoke` once the caller is authorized: the head's key, the JSON body and its checks
/// ([`RevokeRequest::check`]), the ID, then [`revoke`].
async fn revoke_route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    owner: PrincipalId,
    origin: Origin,
    admin: bool,
    p: &Arc<PackageHost>,
) -> Answer {
    // SEAM-17 INV-MGT-10: the key is read from the head, before the body
    let key = match idempotency_key(&head) {
        Ok(k) => k,
        Err(r) => return Answer::Refused(r),
    };
    // SEAM-20 INV-ERR-13: the key's fingerprint, the reconcile identity of an unknown outcome, taken at intake
    let Some(fp) = key_fingerprint(&key) else {
        return Answer::Refused(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_INVALID));
    };
    // the create's and the update's bounded body reader
    let body = match read_body(s, &head, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(r) => return Answer::Refused(r),
    };
    // Rule (SEAM-17 §3.14.3), RevokeRequest: the strict body (unknown members, deadline_s among them, refused),
    // then reason and mode, each refused naming its field, before anything is read from the store
    let Ok(req) = serde_json::from_slice::<RevokeRequest>(&body) else {
        return Answer::Refused(Refusal::problem(mgt::MGT_FIELD_INVALID));
    };
    let asked = match req.check() {
        Ok(a) => a,
        Err(CreateRefusal::Unsupported(field)) => return Answer::Refused(unsupported(field)),
        Err(CreateRefusal::Field(field)) => return Answer::Refused(Refusal::field(field)),
    };
    // SEAM-17 INV-MGT-09: a malformed ID answers as an unknown one
    let Some(id) = revoke_id(&head.target).and_then(|t| InstallationId::parse_text(t).ok()) else {
        return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    };
    let ask = RevokeAsk {
        owner,
        origin,
        admin,
        key: &key,
        id,
        reason: &asked.reason,
        mode: asked.mode,
    };
    match p.install_txn(|t| revoke(p, t, &ask)) {
        Ok(Revoked::New(body, location, h)) => {
            // S2.2 M3: the batch has committed; the mode reaches the provider set in process (never the record), then
            // the reconcile that stops the provider by it runs at the ticker's next tick
            if let Some(h) = h {
                p.note_revoke(h.instance.as_str(), h.seq, h.mode);
                stop_unsupervised(p, h.instance, h.seq);
            }
            reconcile_after_append(p);
            Answer::Located(202, body, location)
        }
        Ok(Revoked::Replay(body)) => Answer::Replayed(202, body),
        Err(code) => Answer::Refused(store_refusal(code, &fp)),
    }
}

/// The 202 body of a revoke: record `rec` (the `revoked` record), operation `op`, the revision it made.
fn revoked_body(
    rec: &InstallationRecord,
    op: &OperationRecord,
    revision: u64,
) -> Result<Vec<u8>, ErrorCode> {
    serde_json::to_vec(&InstallationRevoked {
        installation_id: rec.installation_id,
        state: InstallationState::Revoked.name().to_owned(),
        prior_state: InstallationState::Active.name().to_owned(),
        revocation_floor: DesiredGeneration::new(rec.floor.ok_or(err::ERR_INTERNAL)?),
        operation: Operation::from_record(op, true).map_err(|_| err::ERR_INTERNAL)?,
        revision: Revision::new(NonZeroU64::new(revision).ok_or(err::ERR_INTERNAL)?),
        warnings: vec![plugin_change_warning()],
    })
    .map_err(|_| err::ERR_INTERNAL)
}

/// The mode the audit record of the revoke batch whose operation frame is at `at` holds (the frame right after it,
/// in the same batch), so a replay compares its `mode` with the first request's.
fn revoke_mode(frames: &[Frame], at: usize) -> Option<Teardown> {
    let op = frames.get(at)?;
    let f = frames.get(at.checked_add(1)?)?;
    if f.record_type != AUDIT_RECORD || op.seq.checked_add(1) != Some(f.seq) {
        return None;
    }
    let decoded = nv_stx_telemetry::audit::decode(&f.payload).ok()?;
    match decoded.event().details.as_ref()?.details.as_ref()? {
        Details::ExtInstallationRevoked(r) => {
            match proto::ExtTeardownMode::try_from(r.mode).ok()? {
                proto::ExtTeardownMode::Drain => Some(Teardown::Drain),
                proto::ExtTeardownMode::Cancel => Some(Teardown::Cancel),
                proto::ExtTeardownMode::Unspecified => None,
            }
        }
        _ => None,
    }
}

/// The store step of a revoke (module doc, "The revoke"), under the store's and the journal's hold.
/// 1. a key this principal already used on these routes: when its operation is this installation's revoke (the
///    batch turned it `revoked`) with the same reason (the record's key 25) and mode (the batch's audit details), the
///    first answer is recomputed from the journal and nothing is written; any other use of the key (another reason
///    or mode, a create, an update, a removal, a revoke of another installation) is `ERR_IDEMPOTENCY_KEY_REUSED`;
/// 2. SEAM-17 INV-MGT-09: a delegate's ownership before the lookup; an unknown or removed installation is the
///    concealed 404;
/// 3. only `active` (desired enabled or disabled) with nothing pending is revocable; activating, pending, revoked and
///    failed are `EXT_INSTALLATION_ACTIVE` (409), nothing journalled;
/// 4. the floor: the release's manifest `security_version` + 1, raised to the highest floor already in its scope
///    ([`scope_floor`]): never lowered. A kept manifest that is missing, unreadable or holds no `u32`
///    `security_version` refuses the revoke `DEP_MANIFEST_UNKNOWN_REQUIRED`, nothing journalled: no floor is guessed;
/// 5. one batch: the `0x8032` version-4 `revoked` record (key 7 the floor, key 25 the reason, no desired state), the
///    operation (`succeeded`) and `ext.installation.revoked` with the mode (SEAM-17 INV-MGT-07: the 202 only after
///    its `fdatasync`).
///
/// No provider unit is stopped here, under the store's hold: the route hands the mode to the provider set after the
/// commit ([`RevokeHandoff`]; S2.2 M3).
fn revoke(p: &PackageHost, t: InstallTxn<'_>, a: &RevokeAsk<'_>) -> Result<Revoked, ErrorCode> {
    // S6-R18b: an unreadable store is never appended to
    if t.ops.unreadable() {
        return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
    }
    let (records, unknown) = indexed_records_and_unknown(t.journal.frames())?;
    let frames = t.journal.frames();
    let target = installation_path(&a.id);
    // 1. SEAM-20 §3.17: the key is this principal's on these routes; a replay never revokes again. Read from the
    // journal, never the in-memory operations store, so a replay after a restart still answers the first revoke
    let used = op_frames(frames)
        .filter(|(_, r)| {
            r.kind == OperationKind::PluginInstallation
                && r.initiated_by == a.owner
                && r.rev == 1
                && r.idempotency_key.as_deref() == Some(a.key)
        })
        .last();
    if let Some((at, first)) = used {
        // Rule (SEAM-20 §3.17): a replay carries the same body: the same installation, reason and mode
        let rec = revoke_batch(frames, at)
            .filter(|r| {
                first.target == target
                    && r.installation_id == a.id
                    && r.reason.as_deref() == Some(a.reason)
                    && revoke_mode(frames, at) == Some(a.mode)
            })
            .ok_or(err::ERR_IDEMPOTENCY_KEY_REUSED)?;
        let body = revoked_body(&rec, &first, revision_before(&records, &a.id, at))?;
        return Ok(Revoked::Replay(body));
    }
    // ... a removal keeps its key in its record, not in an operation
    if records.iter().any(|(_, r)| {
        r.removal
            .as_ref()
            .is_some_and(|m| m.by == a.owner && m.key == a.key)
    }) {
        return Err(err::ERR_IDEMPOTENCY_KEY_REUSED);
    }
    // 2. SEAM-17 INV-MGT-09: the delegate's ownership is checked before the installation is read
    if !a.admin && !created_by(frames, a.owner, &a.id) {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    let Some((_, latest)) = records
        .iter()
        .rev()
        .find(|(_, r)| r.installation_id == a.id)
    else {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    };
    if latest.state == InstallationState::Removed {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    // S2.7 3e B1: a plugin installation's revoke (the version-4 record from prior state 6) is a later slice (SEAM-18's
    // InstallStateCode 6 installed exists since nv-stx3's allocation of 16 November 2026; nothing writes a plugin's
    // revoked record yet): unsupported_feature, nothing journalled
    if latest.instance.is_plugin() {
        return Err(err::ERR_UNSUPPORTED);
    }
    // 3. only an active installation, with nothing pending, is revoked
    let pending = latest_op(frames, &target).is_some_and(|o| !o.state.is_terminal());
    if pending || latest.state != InstallationState::Active {
        tracing::info!(
            f.installation_id = %a.id.to_text(),
            f.state = latest.state.name(),
            f.desired = latest.desired.name(),
            pending,
            "installations: revoke refused, the installation is not active"
        );
        return Err(ext::EXT_INSTALLATION_ACTIVE);
    }
    // 4. SEAM-16 §3.3 RevocationFloor: security_version + 1, the max over the scope, never lowered. The XO's ruling:
    // an unreadable kept manifest refuses the revoke itself and writes nothing, never a guessed floor
    let Some(sv) = p.release_security_version(&ArtifactDigest(latest.artifact)) else {
        tracing::warn!(
            f.installation_id = %a.id.to_text(),
            f.instance = latest.instance.as_str(),
            f.artifact = %ArtifactDigest(latest.artifact),
            "installations: revoke refused, the release's kept manifest has no readable security_version; nothing journalled"
        );
        return Err(dep::DEP_MANIFEST_UNKNOWN_REQUIRED);
    };
    let own = u64::from(sv).saturating_add(1);
    let name = t
        .staged
        .get(&latest.artifact)
        .map_or("", |r| r.name.as_str());
    let plain: Vec<InstallationRecord> = records.iter().map(|(_, r)| r.clone()).collect();
    let unknown: Vec<irec::UnknownInstanceRecord> = unknown.into_iter().map(|(_, u)| u).collect();
    let floor =
        scope_floor(&plain, &unknown, t.staged, latest.instance, name).map_or(own, |f| f.max(own));
    let node = t
        .journal
        .node_id()
        .and_then(|n| NodeId::from_bytes(n).ok())
        .ok_or(err::ERR_INTERNAL)?;
    let operation_id = OperationId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| err::ERR_INTERNAL)?;
    // the SEAM-19 owner's ruling: every revoked record is version 4, with key 7 and key 25 and no desired state (key 8)
    let record = InstallationRecord {
        state: InstallationState::Revoked,
        dep_code: None,
        floor: Some(floor),
        desired: DesiredState::Enabled,
        reason: Some(a.reason.to_owned()),
        ..latest.clone()
    };
    let op = OperationRecord {
        operation_id,
        kind: OperationKind::PluginInstallation,
        state: OperationState::Succeeded,
        target,
        initiated_by: a.owner,
        origin: a.origin,
        idempotency_key: Some(a.key.to_owned()),
        development_epoch: t.mode.epoch,
        accepted_unix_ms: t.now_unix_ms,
        finished_unix_ms: Some(t.now_unix_ms),
        error_detail_code: None,
        rev: 1,
    };
    let audited = Started {
        installation_id: a.id,
        operation_id,
        owner: a.owner,
        node,
        instance: latest.instance,
        artifact: ArtifactDigest(latest.artifact),
        from: latest.generation.saturating_sub(1),
        epoch: t.mode.epoch,
        seq: 0,
        action: ACTION_PLUGIN_INSTALLATION_REVOKE,
        origin_flags: origin_flags(a.origin),
    };
    let batch = vec![
        record_entry(&record)?,
        op_entry(&op)?,
        audit_entry(
            &audited,
            t.now_unix_ms,
            Change::Revoked {
                prior: latest.state,
                floor,
                mode: a.mode,
            },
        )?,
    ];
    // SEAM-17 INV-MGT-07: the 202 is answered only after this batch's fdatasync
    // SEAM-19 INV-DEP-09: the record, its operation and its audit record land together
    t.journal.append_batch(&batch).map_err(|e| {
        tracing::warn!(error = %e, "installations: the revoke batch was not journalled");
        e.code(PersistPhase::Append)
    })?;
    t.ops.apply(op.clone());
    // the batch's one 0x8032 frame, just committed: the revoked record's seq the provider set binds the mode to (none
    // found cannot happen after a committed batch; it would leave no mode, so the stop is a cancel: fail closed)
    let seq = t
        .journal
        .frames()
        .iter()
        .rev()
        .find(|f| f.record_type == irec::RECORD_TYPE)
        .map(|f| f.seq);
    tracing::info!(
        f.installation_id = %a.id.to_text(),
        f.operation_id = %operation_id.to_text(),
        f.package = name,
        f.instance = latest.instance.as_str(),
        f.security_version = sv,
        f.floor = floor,
        f.mode = a.mode.name(),
        f.journal_seq = seq.unwrap_or(0),
        "plugin installation revoked; its provider is stopped by the mode while this record decides for the instance"
    );
    // the revision the batch made: the installation's records before it, plus this one
    let revision = revision_before(&records, &a.id, usize::MAX).saturating_add(1);
    let body = revoked_body(&record, &op, revision)?;
    Ok(Revoked::New(
        body,
        format!("{OPERATIONS_PATH}/{}", operation_id.to_text()),
        seq.zip(latest.instance.hosted())
            .map(|(seq, instance)| RevokeHandoff {
                instance,
                seq,
                mode: a.mode,
            }),
    ))
}

fn record_entry(r: &InstallationRecord) -> Result<Entry, ErrorCode> {
    let payload = irec::encode(r).map_err(|e| {
        tracing::warn!(error = e.class(), "installations: no 0x8032 record");
        err::ERR_INTERNAL
    })?;
    // S2.2 task 5b: desired disabled is payload version 2, desired enabled version 1
    Ok((irec::RECORD_TYPE, r.payload_version(), payload))
}

/// [`record_entry`] with `settings` (EX-D0-04 configure): version 6 when there are settings (a plugin's `installed` or
/// `failed` record only; anything else is refused by the codec and journals nothing), else [`record_entry`]'s.
fn record_entry_with(
    r: &InstallationRecord,
    settings: Option<&Settings>,
) -> Result<Entry, ErrorCode> {
    let (version, payload) = irec::encode_with_settings(r, settings).map_err(|e| {
        tracing::warn!(error = e.class(), "installations: no 0x8032 record");
        err::ERR_INTERNAL
    })?;
    Ok((irec::RECORD_TYPE, version, payload))
}

fn op_entry(op: &OperationRecord) -> Result<Entry, ErrorCode> {
    ops::entry(op).map_err(|e| {
        tracing::warn!(f.operation_id = %op.operation_id.to_text(), error = %e, "installations: no 0x0040 record");
        err::ERR_INTERNAL
    })
}

/// Which `ext.installation.*` event a batch carries.
#[derive(Clone, Copy, Debug)]
enum Change<'a> {
    Activating,
    Activated,
    /// S2.7 3e B1: a plugin create journalled the version-5 `installed` record (`ext.installation.installed`; a
    /// plugin is never `activating`).
    Installed,
    /// With its registered SEAM-20 code name.
    Failed(&'a str),
    /// S2.2 task 5b: the update recorded `desired` at revision `old_revision + 1` (`ext.installation.disabled` or
    /// `.enabled`; the effective state is not changed).
    Desired {
        desired: DesiredState,
        old_revision: u64,
    },
    /// S2.2 task 5d-a: removed from `prior` with `teardown` (`ext.installation.removed`).
    Removed {
        prior: InstallationState,
        teardown: Teardown,
    },
    /// The revoke writer: revoked from `prior` (active) with the record's key 7 `floor` and the `mode` asked for
    /// (`ext.installation.revoked`; never the reason).
    Revoked {
        prior: InstallationState,
        floor: u64,
        mode: Teardown,
    },
    /// EX-D0-04 configure: the batch's version-6 record stored new settings (`ext.installation.configured`, nv-stx3's
    /// grant: digests, revisions and paths, never a value).
    Configured(&'a ConfigAudit),
}

/// The J1 audit event of `s` reaching `c` (SEAM-18 `ext.installation.*`, node stream, A1): the installation is the
/// target; the details carry the instance, the artifact and the generation `n + 1`, and `code` when failed; a
/// desired-state record carries the old and new revision and the desired state instead (INV-TEL-43). `None` when a
/// prior state has no `InstallStateCode` ([`state_code`]): no record is written then (fail closed).
fn audit_event(
    event_id: [u8; 16],
    s: &Started,
    occurred_unix_ns: i64,
    c: Change<'_>,
) -> Option<AuditEvent> {
    let node = s.node.as_bytes().to_vec();
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.clone(),
        ..Default::default()
    };
    let change = |code: &str| proto::ExtInstallationChange {
        instance: s.instance.as_str().to_owned(),
        artifact: s.artifact.0.to_vec(),
        generation: s.from.saturating_add(1),
        code: code.to_owned(),
    };
    let (kind_code, outcome, details) = match c {
        Change::Activating => (
            kinds::EXT_INSTALLATION_ACTIVATING,
            AuditOutcome::Succeeded(proto::Succeeded {}),
            Details::ExtInstallationActivating(change("")),
        ),
        Change::Activated => (
            kinds::EXT_INSTALLATION_ACTIVATED,
            AuditOutcome::Succeeded(proto::Succeeded {}),
            Details::ExtInstallationActivated(change("")),
        ),
        Change::Installed => (
            kinds::EXT_INSTALLATION_INSTALLED,
            AuditOutcome::Succeeded(proto::Succeeded {}),
            Details::ExtInstallationInstalled(change("")),
        ),
        Change::Failed(code) => (
            kinds::EXT_INSTALLATION_FAILED,
            AuditOutcome::Failed(proto::Failed {
                error_code: code.to_owned(),
            }),
            Details::ExtInstallationFailed(change(code)),
        ),
        Change::Desired {
            desired,
            old_revision,
        } => {
            let d = proto::ExtInstallationDesired {
                instance: s.instance.as_str().to_owned(),
                artifact: s.artifact.0.to_vec(),
                generation: s.from.saturating_add(1),
                old_revision,
                new_revision: old_revision.saturating_add(1),
                desired_state: match desired {
                    DesiredState::Enabled => proto::ExtDesiredState::Enabled,
                    DesiredState::Disabled => proto::ExtDesiredState::Disabled,
                } as i32,
            };
            match desired {
                DesiredState::Disabled => (
                    kinds::EXT_INSTALLATION_DISABLED,
                    AuditOutcome::Succeeded(proto::Succeeded {}),
                    Details::ExtInstallationDisabled(d),
                ),
                DesiredState::Enabled => (
                    kinds::EXT_INSTALLATION_ENABLED,
                    AuditOutcome::Succeeded(proto::Succeeded {}),
                    Details::ExtInstallationEnabled(d),
                ),
            }
        }
        // nv-stx6's 5d-a-1: the installation, its artifact, the prior effective state and the teardown; nothing else
        Change::Removed { prior, teardown } => (
            kinds::EXT_INSTALLATION_REMOVED,
            AuditOutcome::Succeeded(proto::Succeeded {}),
            Details::ExtInstallationRemoved(proto::ExtInstallationRemoved {
                installation_id: s.installation_id.as_bytes().to_vec(),
                artifact_digest: s.artifact.0.to_vec(),
                prior_state: state_code(prior)? as i32,
                teardown: match teardown {
                    Teardown::Drain => proto::ExtTeardownMode::Drain,
                    Teardown::Cancel => proto::ExtTeardownMode::Cancel,
                } as i32,
            }),
        ),
        // the installation, its artifact, the prior effective state, the floor its record holds and the mode asked
        // for; nothing else (the reason is free operator text: it stays in the record, out of the audit stream)
        Change::Revoked { prior, floor, mode } => (
            kinds::EXT_INSTALLATION_REVOKED,
            AuditOutcome::Succeeded(proto::Succeeded {}),
            Details::ExtInstallationRevoked(proto::ExtInstallationRevoked {
                installation_id: s.installation_id.as_bytes().to_vec(),
                artifact_digest: s.artifact.0.to_vec(),
                prior_state: state_code(prior)? as i32,
                revocation_floor: floor,
                mode: match mode {
                    Teardown::Drain => proto::ExtTeardownMode::Drain,
                    Teardown::Cancel => proto::ExtTeardownMode::Cancel,
                } as i32,
            }),
        ),
        // nv-stx3's SEAM-18 bounds: the installation, its release and generation, the old and new revision and settings
        // digest, the schema digest, the changed paths (sorted, unique, at most 32, LF-packed) and the truncated flag;
        // never a value
        Change::Configured(c) => (
            kinds::EXT_INSTALLATION_CONFIGURED,
            AuditOutcome::Succeeded(proto::Succeeded {}),
            Details::ExtInstallationConfigured(proto::ExtInstallationConfigured {
                installation_id: s.installation_id.as_bytes().to_vec(),
                artifact: s.artifact.0.to_vec(),
                generation: s.from.saturating_add(1),
                old_revision: c.old_revision,
                new_revision: c.old_revision.saturating_add(1),
                old_settings_digest: c.old_digest.map(|d| d.to_vec()).unwrap_or_default(),
                new_settings_digest: c.settings.digest().to_vec(),
                schema_digest: c.settings.schema_digest().to_vec(),
                changed_paths: c.changed_paths.join("\n"),
                paths_truncated: c.truncated,
            }),
        ),
    };
    Some(AuditEvent {
        schema_version: SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::J1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node,
                service: "agent".into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: s.owner.as_bytes().to_vec(),
                realm: "local".into(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: RESOURCE_KIND.into(),
            resource_id: s.installation_id.as_bytes().to_vec(),
        }),
        action: s.action,
        origin_flags: s.origin_flags,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(outcome),
        }),
        details: Some(proto::AuditDetails {
            details: Some(details),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        ..Default::default()
    })
}

/// The `0x0100` record of [`audit_event`] under a fresh event ID (`[mint.kinds]` grants the agent 0x00A3).
fn audit_entry(s: &Started, now_unix_ms: u64, c: Change<'_>) -> Result<Entry, ErrorCode> {
    let at = super::claim_audit::unix_ns(now_unix_ms).ok_or(err::ERR_INTERNAL)?;
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| err::ERR_INTERNAL)?;
    let ev = audit_event(*id.as_bytes(), s, at, c).ok_or_else(|| {
        tracing::warn!(change = ?c, "installations: no audit code for the change's prior state; nothing journalled");
        err::ERR_INTERNAL
    })?;
    let bytes = encode(&ev).map_err(|e| {
        tracing::warn!(error = ?e, "installations: no audit record");
        err::ERR_INTERNAL
    })?;
    let version = u16::try_from(SCHEMA_VERSION).map_err(|_| err::ERR_INTERNAL)?;
    Ok((AUDIT_RECORD, version, bytes))
}

/// Runs the helper steps of `s` on their own thread: a provider's [`run`], a plugin's [`run_plugin`] (S2.7 3e B1). A
/// thread that cannot start fails the installation now.
fn spawn(p: &Arc<PackageHost>, s: Started) {
    let host = Arc::clone(p);
    let worker = s.clone();
    let plugin = s.instance.is_plugin();
    let spawned = std::thread::Builder::new()
        .name("nv-stx-install".to_owned())
        .spawn(move || {
            if plugin {
                run_plugin(&host, &worker);
            } else {
                run(&host, &worker);
            }
        });
    if spawned.is_err() {
        tracing::error!(f.installation_id = %s.installation_id.to_text(), "installations: no worker thread");
        let failed = Step::Refused(name(err::ERR_INTERNAL));
        if plugin {
            finish_plugin(p, &s, failed);
        } else {
            finish(p, &s, failed);
        }
    }
}

/// A plugin installation's helper step (S2.7 3e B1; nv-stx3's SEAM-17 ruling): `InstallRelease` of its release, bound
/// to its `installed` record's seq, and nothing else. SEAM-16 INV-EXT-01: a plugin is never a provider process, so it
/// never reaches `ActivateGeneration` (which refuses a plugin release anyway) and never gets a provider unit; the run
/// set does not read its record (`provider_run`). The release directory `releases/<hex>/` the helper writes is kept:
/// nothing removes a release's bytes. A removal of the last live installation withdraws it instead
/// ([`run_withdrawal`]), and this `InstallRelease` of a withdrawn release clears the withdrawal once its tree verifies.
fn run_plugin(p: &PackageHost, s: &Started) {
    let step = ask(
        p,
        &s.bound(s.seq),
        HelperAction::InstallRelease {
            artifact: s.artifact,
        },
    );
    finish_plugin(p, s, step);
}

/// Journals the outcome of a plugin installation's `InstallRelease` (S2.7 3e B1): executed, the operation's
/// `succeeded` rev alone (the record stays `installed`, which the create journalled); refused, one batch of the
/// version-5 `failed` record with the helper's code, the operation's `failed` rev and `ext.installation.failed`;
/// unknown, the operation's `awaiting_reconciliation` rev alone (the next agent start asks again, [`reconcile`]).
/// Returns whether the outcome was journalled.
fn finish_plugin(p: &PackageHost, s: &Started, step: Step) -> bool {
    let done = p.install_txn(|t| {
        let prev = t
            .ops
            .get(&s.operation_id)
            .filter(|r| !r.state.is_terminal())
            .ok_or(err::ERR_FAILED_PREREQUISITE)?;
        let (op, batch) = match &step {
            Step::Executed => {
                let op = ops::next(prev, OperationState::Succeeded, None, t.now_unix_ms);
                let batch = vec![op_entry(&op)?];
                (op, batch)
            }
            Step::Refused(code) => {
                let op = ops::next(
                    prev,
                    OperationState::Failed,
                    Some(code.as_str()),
                    t.now_unix_ms,
                );
                let record = InstallationRecord {
                    installation_id: s.installation_id,
                    instance: Instance::Plugin,
                    artifact: s.artifact.0,
                    generation: PLUGIN_GENERATION,
                    state: InstallationState::Failed,
                    dep_code: Some(code.clone()),
                    floor: None,
                    desired: DesiredState::Enabled,
                    removal: None,
                    reason: None,
                };
                // EX-D0-04 configure: the failed record keeps the settings its installation stored (version 6 takes
                // a failed plugin record), so the view never loses them
                let frames = t.journal.frames();
                let settings = indexed_records(frames)?
                    .iter()
                    .rev()
                    .find(|(_, r)| r.installation_id == s.installation_id)
                    .and_then(|(i, _)| settings_at(frames, *i));
                let batch = vec![
                    record_entry_with(&record, settings.as_ref())?,
                    op_entry(&op)?,
                    audit_entry(s, t.now_unix_ms, Change::Failed(code))?,
                ];
                (op, batch)
            }
            Step::Unknown => {
                let op = ops::next(
                    prev,
                    OperationState::AwaitingReconciliation,
                    None,
                    t.now_unix_ms,
                );
                let batch = vec![op_entry(&op)?];
                (op, batch)
            }
        };
        // SEAM-19 INV-DEP-09: the outcome and its operation rev land together or not at all
        t.journal
            .append_batch(&batch)
            .map_err(|e| e.code(PersistPhase::Append))?;
        t.ops.apply(op);
        Ok(())
    });
    match done {
        Ok(()) => {
            tracing::info!(
                f.installation_id = %s.installation_id.to_text(),
                f.artifact = %s.artifact,
                outcome = ?step,
                "plugin installation settled; its release is never activated"
            );
            true
        }
        Err(code) => {
            tracing::error!(
                f.installation_id = %s.installation_id.to_text(),
                f.code = code.name().unwrap_or("?"),
                outcome = ?step,
                "installations: the plugin outcome was not journalled; a restart asks again"
            );
            false
        }
    }
}

/// What one helper request came to.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Executed,
    /// Refused or failed, with the registered SEAM-20 code name to journal.
    Refused(String),
    /// No result within the wait: the outcome is unknown.
    Unknown,
}

fn name(code: ErrorCode) -> String {
    code.name().unwrap_or("ERR_INTERNAL").to_owned()
}

/// Steps 2-4 of SEAM-19 §3.17 for `s`, then the provider's start (module doc). A provider's only: a plugin's worker
/// is [`run_plugin`].
fn run(p: &PackageHost, s: &Started) {
    // SEAM-16 INV-EXT-01: only a hosted provider instance is activated or started
    let Some(instance) = s.instance.hosted() else {
        tracing::error!(f.installation_id = %s.installation_id.to_text(),
            "installations: a plugin installation never reaches ActivateGeneration; nothing queued");
        return;
    };
    // plan decision 1: the `activating` record was just appended; a first install's instance is not in the run set until
    // it is active, while an update leaves the current installation running until the new one is active
    p.reconcile_providers();
    let bound = s.bound(s.seq);
    let step = match ask(
        p,
        &bound,
        HelperAction::InstallRelease {
            artifact: s.artifact,
        },
    ) {
        Step::Executed => ask(
            p,
            &bound,
            HelperAction::ActivateGeneration {
                target: ActivationTarget::Installation(instance),
                artifact: s.artifact,
                generation: s.from,
            },
        ),
        other => other,
    };
    if let Some(active_seq) = finish(p, s, step) {
        start_or_fail(p, s, instance, active_seq);
    }
    p.reconcile_providers();
}

/// The provider's start after `active{g}` at `active_seq` was journalled for `s` ([`start_unit`]), then, when the
/// helper settled it with `DEP_HELPER_REFUSED` (not transient: fsp01 21 November 2026, `service_user_missing`, so no
/// drop-in and no `ExecStart=`), [`fail_start`]: the installation must not read `active` while its provider can never
/// run. A transient refusal, or no answer, leaves the record `active` for the provider set's re-issue ([`starter`]).
fn start_or_fail(p: &PackageHost, s: &Started, instance: HostedInstance, active_seq: u64) {
    if let (Step::Refused(code), true) = start_unit(p, &s.bound(active_seq), instance, s.artifact)
        && code == name(dep::DEP_HELPER_REFUSED)
    {
        fail_start(p, s, instance, active_seq, &code);
    }
}

/// Journals `failed{g}` for `s` with the helper's `code` and `ext.installation.failed`, in one batch, only while the
/// `active{g}` record at `active_seq` is still the instance's deciding record and runs (active, desired enabled): a
/// desired-state change, removal or newer installation since then decides instead, and nothing is written. The
/// record keeps `active{g}`'s generation, artifact and desired state (the link `ActivateGeneration` switched stays on
/// disk, so the next create still expects `g`); the operation keeps its terminal rev (the activation itself
/// succeeded). The run set then drops the instance. Returns whether the record was journalled.
fn fail_start(
    p: &PackageHost,
    s: &Started,
    instance: HostedInstance,
    active_seq: u64,
    code: &str,
) -> bool {
    let done = p.install_txn(|t| {
        let fold = provider_run::fold(t.journal.frames().iter().map(|f| {
            (
                f.seq,
                f.record_type,
                f.payload_version,
                f.payload.as_slice(),
            )
        }))
        .map_err(|_| err::ERR_DEPENDENCY_UNAVAILABLE)?;
        let active = fold
            .deciding(instance.as_str())
            .filter(|(seq, r)| {
                *seq == active_seq
                    && r.installation_id == s.installation_id
                    && provider_run::runs(r)
            })
            .map(|(_, r)| r.clone())
            .ok_or(err::ERR_FAILED_PREREQUISITE)?;
        // SEAM-19 INV-DEP-62: failed carries the registered code; nothing else of the record changes
        let failed = InstallationRecord {
            state: InstallationState::Failed,
            dep_code: Some(code.to_owned()),
            ..active
        };
        let batch = vec![
            record_entry(&failed)?,
            audit_entry(s, t.now_unix_ms, Change::Failed(code))?,
        ];
        // SEAM-19 INV-DEP-09: the record and its audit land together or not at all
        t.journal
            .append_batch(&batch)
            .map_err(|e| e.code(PersistPhase::Append))?;
        Ok(())
    });
    match done {
        Ok(()) => {
            tracing::warn!(
                f.installation_id = %s.installation_id.to_text(),
                f.instance = instance.as_str(),
                f.journal_seq = active_seq,
                f.dep_code = code,
                "installations: the helper settled the provider start as refused; the installation is failed"
            );
            true
        }
        Err(e) => {
            tracing::warn!(
                f.installation_id = %s.installation_id.to_text(),
                f.instance = instance.as_str(),
                f.journal_seq = active_seq,
                f.dep_code = code,
                f.code = e.name().unwrap_or("?"),
                "installations: the refused provider start was not journalled as failed"
            );
            false
        }
    }
}

/// The helper `UnitControl Start` of `instance`'s provider socket, authorized by the `active` record at `b.seq` (S2.2
/// task 5d-b-1). The helper reads that record itself; its answer is logged and returned, with whether a refusal is the
/// helper's settled one ([`ask_marked`]), and the effective state comes from the supervisor's HELLO, never from this
/// answer.
fn start_unit(
    p: &PackageHost,
    b: &Bound,
    instance: HostedInstance,
    artifact: ArtifactDigest,
) -> (Step, bool) {
    // S1.4 (a), SEAM-19 §3.5: the service's preset drop-in, when the admitted preset budgets it, is in place before
    // the socket can activate the service; a drop-in not installed starts nothing
    let service = format!("nv-stx-provider@{}.service", instance.as_str());
    if let Some(action) = super::unit_requests::install_unit_action(&p.preset_dropins(), &service) {
        let (step, settled) = ask_marked(p, b, action);
        if step != Step::Executed {
            tracing::warn!(f.installation_id = %b.installation_id.to_text(), f.instance = instance.as_str(),
                f.journal_seq = b.seq, outcome = ?step,
                "plugin installation: the preset drop-in was not installed; the provider socket is not started");
            return (step, settled);
        }
    }
    let unit = provider_run::provider_socket(instance);
    let Ok(unit) = unit.parse() else {
        tracing::error!(f.unit = %unit, "installations: the provider socket is not a unit name");
        return (Step::Refused(name(err::ERR_INTERNAL)), false);
    };
    let (step, settled) = ask_marked(
        p,
        b,
        HelperAction::UnitControl {
            unit,
            op: UnitOp::Start,
            expected_release: artifact,
            // SEAM-19 INV-DEP-34: a provider unit takes no instance token
            instance_token: None,
        },
    );
    match &step {
        Step::Executed => tracing::info!(
            f.installation_id = %b.installation_id.to_text(),
            f.instance = instance.as_str(),
            f.journal_seq = b.seq,
            "plugin installation: the provider socket started"
        ),
        other => tracing::warn!(
            f.installation_id = %b.installation_id.to_text(),
            f.instance = instance.as_str(),
            f.journal_seq = b.seq,
            outcome = ?other,
            "plugin installation: the provider socket did not start; the provider stays unavailable"
        ),
    }
    (step, settled)
}

/// The [`Starter`](super::providers::Starter) the provider set re-issues a missing socket's Start through (S2.2 task
/// 5d-b-1, fsp01 10 November 2026: a refused Start was never re-issued). It holds the store weakly (the store holds
/// the set).
pub(crate) fn starter(p: &Arc<PackageHost>) -> super::providers::Starter {
    let weak = Arc::downgrade(p);
    Arc::new(move |instance: HostedInstance, seq: u64| {
        weak.upgrade()
            .is_some_and(|p| restart_unit(&p, instance, seq) == Step::Executed)
    })
}

/// Re-issues `instance`'s `UnitControl Start` bound to the `0x8032` record at `seq`, only while that record is still
/// the instance's deciding record (`Fold::deciding`) and runs (active and enabled): its artifact is the `expected_release`, the persisted epoch
/// and the node ID are read now, under the store's hold. Anything else queues nothing. Blocking (the helper wait).
fn restart_unit(p: &PackageHost, instance: HostedInstance, seq: u64) -> Step {
    let read = p.install_txn(|t| {
        let fold = provider_run::fold(t.journal.frames().iter().map(|f| {
            (
                f.seq,
                f.record_type,
                f.payload_version,
                f.payload.as_slice(),
            )
        }))
        .map_err(|_| err::ERR_DEPENDENCY_UNAVAILABLE)?;
        // SEAM-19 INV-DEP-34: the Start is bound to the instance's deciding record (its current installation's latest,
        // the run set's rule), and only an active, enabled one
        let (installation_id, artifact) = fold
            .deciding(instance.as_str())
            .filter(|(s, r)| *s == seq && provider_run::runs(r))
            .map(|(_, r)| (r.installation_id, r.artifact))
            .ok_or(err::ERR_FAILED_PREREQUISITE)?;
        let node = t
            .journal
            .node_id()
            .and_then(|n| NodeId::from_bytes(n).ok())
            .ok_or(err::ERR_INTERNAL)?;
        Ok((
            Bound {
                installation_id,
                node,
                epoch: t.mode.epoch,
                seq,
            },
            ArtifactDigest(artifact),
        ))
    });
    match read {
        // the re-issue keeps asking (rate-limited): it holds no create's actor for the failed record's audit
        Ok((b, artifact)) => start_unit(p, &b, instance, artifact).0,
        Err(code) => {
            tracing::warn!(f.instance = instance.as_str(), f.journal_seq = seq, f.dep_code = %name(code),
                "installations: the provider start is no longer owed; nothing queued");
            Step::Refused(name(code))
        }
    }
}

/// The [`Stopper`](super::providers::Stopper) the provider set queues an owed Stop through (S2.2 task 5d-b: a revoked,
/// removed or failed installation's provider kept running). It holds the store weakly (the store holds the set).
pub(crate) fn stopper(p: &Arc<PackageHost>) -> super::providers::Stopper {
    let weak = Arc::downgrade(p);
    Arc::new(move |instance: HostedInstance, seq: u64| {
        weak.upgrade()
            .is_some_and(|p| stop_unit(&p, instance, seq) == Step::Executed)
    })
}

/// Queues `instance`'s `UnitControl Stop` bound to the `0x8032` record at `seq`, only while that record is still in
/// the journal's stop set (its current installation's latest record, desired disabled, failed, removed or revoked:
/// `Fold::stop_set`;
/// never a replaced installation's record), with its
/// artifact as `expected_release` and the persisted epoch and node ID read now, under the store's hold. The helper
/// stops the socket, then the service. Anything else queues nothing (an unreadable journal included: A1 mirror).
/// Blocking (the helper wait).
fn stop_unit(p: &PackageHost, instance: HostedInstance, seq: u64) -> Step {
    let read = p.install_txn(|t| {
        let fold = provider_run::fold(t.journal.frames().iter().map(|f| {
            (
                f.seq,
                f.record_type,
                f.payload_version,
                f.payload.as_slice(),
            )
        }))
        .map_err(|_| err::ERR_DEPENDENCY_UNAVAILABLE)?;
        // SEAM-19 INV-DEP-34: the Stop is bound to the instance's deciding record, and only one that does not run (A2)
        if fold.stop_set().get(instance.as_str()) != Some(&seq) {
            return Err(err::ERR_FAILED_PREREQUISITE);
        }
        let (installation_id, artifact) = fold
            .at(seq)
            .map(|r| (r.installation_id, r.artifact))
            .ok_or(err::ERR_FAILED_PREREQUISITE)?;
        let node = t
            .journal
            .node_id()
            .and_then(|n| NodeId::from_bytes(n).ok())
            .ok_or(err::ERR_INTERNAL)?;
        Ok((
            Bound {
                installation_id,
                node,
                epoch: t.mode.epoch,
                seq,
            },
            ArtifactDigest(artifact),
        ))
    });
    let (b, artifact) = match read {
        Ok(r) => r,
        Err(code) => {
            tracing::warn!(f.instance = instance.as_str(), f.journal_seq = seq, f.dep_code = %name(code),
                "installations: the provider stop is no longer owed; nothing queued");
            return Step::Refused(name(code));
        }
    };
    let unit = provider_run::provider_socket(instance);
    let Ok(unit) = unit.parse() else {
        tracing::error!(f.unit = %unit, "installations: the provider socket is not a unit name");
        return Step::Refused(name(err::ERR_INTERNAL));
    };
    let step = ask(
        p,
        &b,
        HelperAction::UnitControl {
            unit,
            op: UnitOp::Stop,
            expected_release: artifact,
            // SEAM-19 INV-DEP-34: a provider unit takes no instance token
            instance_token: None,
        },
    );
    match &step {
        Step::Executed => tracing::info!(
            f.installation_id = %b.installation_id.to_text(),
            f.instance = instance.as_str(),
            f.journal_seq = seq,
            "installations: the provider socket and service stopped"
        ),
        other => tracing::warn!(
            f.installation_id = %b.installation_id.to_text(),
            f.instance = instance.as_str(),
            f.journal_seq = seq,
            outcome = ?other,
            "installations: the provider stop did not execute; it is asked again after the stop interval"
        ),
    }
    step
}

/// Queues one helper request bound to `s` and waits for its result, through [`helper::submit`]: one request in the
/// helper queue at a time, for every producer that names the same queue directory. A failed submit is a refusal only
/// when the request provably never reached the helper; otherwise the outcome is unknown.
fn ask(p: &PackageHost, s: &Bound, action: HelperAction) -> Step {
    ask_marked(p, s, action).0
}

/// [`ask`], and whether a refusal is the helper's settled answer: a result it wrote without the `transient` mark
/// (`HelperResult::transient`), which asking again would only repeat. A refusal the agent decided (no request ID, a
/// request that never reached the helper, among them one whose helper start systemd refused: S4.22) or the helper
/// marked transient is not settled.
fn ask_marked(p: &PackageHost, s: &Bound, action: HelperAction) -> (Step, bool) {
    let (queue, results, wait) = p.helper();
    let Ok(request_id) = OperationId::generate(&mut OsEntropy(SystemRandom::new())) else {
        return (Step::Refused(name(err::ERR_INTERNAL)), false);
    };
    let req = HelperRequest {
        request_id,
        node_id: s.node,
        journal_seq: s.seq,
        expected_development_epoch: s.epoch,
        action,
    };
    let verb = req.action.verb();
    let watched =
        helper::submit_watched(queue, results, &req, wait, &mut || p.helper_start_refused());
    let step = match watched {
        Ok(helper::Waited::Answered(helper::Answer {
            outcome: Outcome::Executed,
            ..
        })) => Step::Executed,
        Ok(helper::Waited::Answered(helper::Answer {
            outcome: Outcome::Refused,
            code,
            transient,
            ..
        })) => {
            // the record carries a registered code only: the helper's, else its generic refusal
            let code = code
                .filter(|c| registry::lookup_name(c).is_some())
                .unwrap_or_else(|| name(dep::DEP_HELPER_REFUSED));
            tracing::warn!(f.installation_id = %s.installation_id.to_text(), f.verb = verb, f.dep_code = %code,
                f.transient = transient, "installations: the helper refused");
            return (Step::Refused(code), !transient);
        }
        // S4.22 (row 43r8c R3): systemd refused the helper's start and the request, never taken, was withdrawn: a
        // refusal at once (the agent's, so not settled), never an unknown outcome after the whole wait
        Ok(helper::Waited::StartRefused(reason)) => {
            tracing::error!(f.installation_id = %s.installation_id.to_text(), f.verb = verb, f.request_id = %request_id,
                reason = %reason, "installations: the helper's unit could not start; the request was withdrawn and is refused");
            Step::Refused(name(dep::DEP_HELPER_REFUSED))
        }
        Ok(helper::Waited::NoResult) => {
            tracing::warn!(f.installation_id = %s.installation_id.to_text(), f.verb = verb, f.request_id = %request_id, "installations: no helper result in time; the outcome is unknown");
            Step::Unknown
        }
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            tracing::error!(f.installation_id = %s.installation_id.to_text(), f.verb = verb, f.request_id = %request_id, "installations: the helper's result file is not a result; the outcome is unknown");
            Step::Unknown
        }
        Err(e) => {
            // SEAM-20 INV-ERR-13: a refusal only if the request is provably not with the helper (never queued, or
            // withdrawn now); a request the helper may have taken leaves the outcome unknown
            let not_with_helper = match std::fs::remove_file(queue.join(req.file_name())) {
                Ok(()) => true,
                Err(r) => r.kind() == std::io::ErrorKind::NotFound && !queued_ever(&e),
            };
            tracing::error!(f.installation_id = %s.installation_id.to_text(), f.verb = verb, error = %e, not_with_helper, "installations: the helper request failed");
            if not_with_helper {
                Step::Refused(name(dep::DEP_HELPER_REFUSED))
            } else {
                Step::Unknown
            }
        }
    };
    (step, false)
}

/// The helper's systemd unit (`packaging/core/systemd/nv-stx-helper.service`), started per request by its `.path` unit.
const HELPER_UNIT: &str = "nv-stx-helper.service";

/// S4.22 (row 43r8c R3: systemd logged `start-limit-hit` and never drained the queue): why the helper's unit could not
/// start, from `systemctl show`: `Some` when the unit is `failed` with a `Result` that says systemd never ran the
/// helper (`start-limit-hit`, or `resources`: its process could not be set up), naming it; `None` for anything else,
/// among them `failed` `exit-code` (the helper ran and exited 78 on a settled refusal, which the `.path` unit starts
/// again for the next request), or when systemd cannot be asked (the wait then runs to its end, as before).
/// [`helper::submit_watched`] asks it only while a request sits untaken past `START_GRACE`.
pub(crate) fn helper_start_refused(src: &dyn crate::footprint::FootprintSources) -> Option<String> {
    let out = src
        .systemctl_show(HELPER_UNIT, &["ActiveState", "Result"])
        .ok()?;
    let prop = |k: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
    };
    let result = prop("Result")?;
    (prop("ActiveState") == Some("failed") && matches!(result, "start-limit-hit" | "resources"))
        .then(|| format!("{HELPER_UNIT} could not start: ActiveState=failed Result={result}"))
}

/// Whether a failed [`helper::submit`] may have placed its request: only an error after the rename (the queue
/// directory's `fsync`, or reading the results) can have; opening or locking the queue and writing the `.json.tmp` fail
/// before anything is visible to the helper. Without a way to tell them apart from the error alone, any error but a
/// missing queue directory counts as possibly placed.
fn queued_ever(e: &std::io::Error) -> bool {
    e.kind() != std::io::ErrorKind::NotFound
}

/// Journals the outcome of `s` in one batch: the `0x8032` record, the operation's next rev and the audit record (an
/// unknown outcome writes only the operation's `awaiting_reconciliation` rev). Returns the seq of the `active` record
/// once it is durable, `None` for every other outcome.
fn finish(p: &PackageHost, s: &Started, step: Step) -> Option<u64> {
    let done = p.install_txn(|t| {
        let prev = t
            .ops
            .get(&s.operation_id)
            .filter(|r| !r.state.is_terminal())
            .ok_or(err::ERR_FAILED_PREREQUISITE)?;
        let record = |state: InstallationState, dep_code: Option<String>| InstallationRecord {
            installation_id: s.installation_id,
            instance: s.instance,
            artifact: s.artifact.0,
            generation: s.from.saturating_add(1),
            state,
            dep_code,
            floor: None,
            // a create is never in flight beside a desired-state change (the PATCH waits for it: 409)
            desired: DesiredState::Enabled,
            removal: None,
            reason: None,
        };
        let (op, batch) = match &step {
            Step::Executed => {
                let op = ops::next(prev, OperationState::Succeeded, None, t.now_unix_ms);
                let batch = vec![
                    record_entry(&record(InstallationState::Active, None))?,
                    op_entry(&op)?,
                    audit_entry(s, t.now_unix_ms, Change::Activated)?,
                ];
                (op, batch)
            }
            Step::Refused(code) => {
                let op = ops::next(
                    prev,
                    OperationState::Failed,
                    Some(code.as_str()),
                    t.now_unix_ms,
                );
                let batch = vec![
                    record_entry(&record(InstallationState::Failed, Some(code.clone())))?,
                    op_entry(&op)?,
                    audit_entry(s, t.now_unix_ms, Change::Failed(code))?,
                ];
                (op, batch)
            }
            Step::Unknown => {
                let op = ops::next(
                    prev,
                    OperationState::AwaitingReconciliation,
                    None,
                    t.now_unix_ms,
                );
                let batch = vec![op_entry(&op)?];
                (op, batch)
            }
        };
        // SEAM-19 INV-DEP-09: the outcome and its operation rev land together or not at all
        t.journal
            .append_batch(&batch)
            .map_err(|e| e.code(PersistPhase::Append))?;
        t.ops.apply(op);
        // the `active` record's seq: the start's journal_seq (the batch's only 0x8032 frame, now the newest)
        Ok((step == Step::Executed).then(|| {
            t.journal
                .frames()
                .iter()
                .rev()
                .find(|f| f.record_type == irec::RECORD_TYPE)
                .map(|f| f.seq)
        }))
    });
    match done {
        Ok(active_seq) => {
            tracing::info!(
                f.installation_id = %s.installation_id.to_text(),
                f.instance = s.instance.as_str(),
                f.generation = s.from.saturating_add(1),
                outcome = ?step,
                "plugin installation settled"
            );
            active_seq.flatten()
        }
        Err(code) => {
            tracing::error!(
                f.installation_id = %s.installation_id.to_text(),
                f.code = code.name().unwrap_or("?"),
                outcome = ?step,
                "installations: the outcome was not journalled; a restart leaves the operation awaiting reconciliation"
            );
            None
        }
    }
}
