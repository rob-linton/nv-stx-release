//! The `KmsAdmin` handler of op `0x0225` (SEAM-22 §3.19 op table; §3.7 transitions; §3.20 guards and completion).
//!
//! Flow (§3.19: approvers approve the exact request, then it executes and every guard runs again):
//! 1. `Request` with no intent runs `evaluate(Request)`. When guard 5 is the only failing guard, an
//!    `AwaitingApprovals` intent is written (the version stays `Retired`/`Revoked`) and the outcome is
//!    [`DestroyOutcome::ApprovalPending`]; any other refusal writes nothing.
//! 2. `Approve` by distinct key admins other than the requester, for that exact request. An approval expires after
//!    24 h ([`approvals`](crate::admin::approvals)); the same admin approving again refreshes it.
//! 3. `Request` again (same requester, reason and cooling) re-runs `evaluate(Request)` with the approvals that still
//!    count; on a pass the version is `DestroyPending`, the intent `Cooling` from the entry's trusted-time upper bound,
//!    and those approvals are frozen into it.
//! 4. `Complete` runs `evaluate(CoolingEnded)` and then `evaluate(ProviderDestroy)` immediately before the material
//!    write, then compacts the store and scans its file for the seal nonce of every write of the version's record
//!    ([`ErasureState`]). `Cancel` drops
//!    an intent awaiting approvals or returns a cooling version to its prior state.
//!
//! **The admitted nonce** (SEAM-14 owner decision, 9 Nov 2026, amended for WP-D3-14 task 6 slice 3b): the nonce of
//! every request that passed verification is persisted before anything is answered (state family 0x41). An admitted op
//! carries it in its own store transaction; a refused one (expired at the handler, or refused by the handler for any
//! reason) carries it in one separate write that is identical for every refusal, so an unknown key and another
//! namespace's key still write the same thing and give the same answer. When the nonce cannot be written the answer is
//! `AUZ_DEPENDENCY_UNAVAILABLE` ([`AdminRefusal::NonceUnavailable`]) and the op is not applied.

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_auth::assertion::AssertionRefusal;
use nv_stx_identity::signing::SignerRefusal;
use nv_stx_kms_proto::admin::{
    GetKeyAnswer, KeySummary, KeyVersionInfo, ListKeysAnswer, RegisterSecurityDomainResult,
};
use nv_stx_kms_proto::frame::FrameError;
use nv_stx_kms_proto::keyref::{KeyRef, KeyVersion};
use nv_stx_locks::{QualifiedNow, UnixMillis};
use nv_stx_types::id::{KeyId, KmsBackupId, PrincipalId};
use nv_stx_types::scope::NamespaceScope;

use crate::admin::approvals::{
    ApprovalFault, ApproverCheck, approval_counts, check_approver, counting, required_approvals,
    same_request,
};
use crate::destroy::{
    ClearanceAnswer, DestroyFacts, DestroyPhase, DestroyReason, DestroyRefusal, evaluate,
    evaluate_except_approvals,
};
use crate::policy::{KeyVersionState, LEASE_TTL_CEILING_MS, RevocationSeq};
use crate::state::records::{
    DestroyIntent, DestroyStage, KeyMaterialRef, KeyVersionRecord, RevocationReason,
};
use crate::state::store::{
    AdminDedup, AdmittedNonce, DEDUP_MISMATCH, DestroyRead, DestroyStep, FirstKeyMaterial,
    NonceWriteFailed, RUNTIME_ROOTS_REFUSAL, Registered, SecurityDomainRegistration, VersionCreate,
};
use crate::state::{EntryContext, Store, StoreError, destroy_commitment};

/// The §3.19 op code of `RequestKeyDestruction` / `CancelKeyDestruction`.
pub const OP_KEY_DESTRUCTION: u16 = 0x0225;

const DAY_MS: u64 = 86_400_000;

/// A SEAM-14 built-in role the `KmsAdmin` path reads (SEAM-14 §3.9; SEAM-22 §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AdminRole {
    /// `namespace.key-admin`: the only role op 0x0225 accepts (§3.19 op table).
    NamespaceKeyAdmin,
    /// `system.kms-admin`.
    SystemKmsAdmin,
    /// A read-only role.
    ReadOnly,
    /// `namespace.key-domain-registrar`: the CP-023 service principal under a namespace key-policy grant (SEAM-22
    /// §3.19 row 0x0201, OD-KMS-24 interim (a)). It authorizes op 0x0201 and nothing else.
    KeyDomainRegistrar,
}

impl AdminRole {
    /// The SEAM-14 role name.
    pub const fn name(self) -> &'static str {
        match self {
            AdminRole::NamespaceKeyAdmin => "namespace.key-admin",
            AdminRole::SystemKmsAdmin => "system.kms-admin",
            AdminRole::ReadOnly => "read-only",
            AdminRole::KeyDomainRegistrar => "namespace.key-domain-registrar",
        }
    }
}

/// The already-authenticated caller and the facts that come from outside the KMS.
///
/// The principal, roles and scope are the result of verifying the request's SEAM-14 `KmsAdminAssertion` (SEAM-22
/// §3.19; SEAM-13 §3.19.1 `authz-assertion` signer check), done by
/// [`verify_admin_request`](crate::admin::verify_admin_request) (slice 3a).
///
/// **Unforgeable outside this crate.** Every field is crate-private, the type has no public constructor and is not
/// `Clone` outside this crate's tests. Another crate (the `nv-stx-kms` binary, its SCC listener) only ever sees one
/// inside a [`VerifiedAdminRequest`] from a successful `verify_admin_request`, sealed to its op and expiry. This
/// crate's own unit tests build contexts directly to exercise the handler.
///
/// ```compile_fail,E0451
/// use nv_stx_kms_core::admin::AdminContext;
/// fn forge(c: AdminContext) -> AdminContext {
///     AdminContext { retention_strict: false, ..c }
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(Clone))]
pub struct AdminContext {
    /// The authenticated principal.
    pub(crate) principal: PrincipalId,
    /// The roles it holds in `scope` at decision time.
    pub(crate) roles: BTreeSet<AdminRole>,
    /// The namespace the request is scoped to (`KmsAdminRequest.scope.namespace`).
    pub(crate) scope: NamespaceScope,
    /// The entry the request applies in: its stamp, its K1 `AuditIndex` (the index the result reports; this slice
    /// writes no K1 record) and the leader's `QualifiedNow`.
    pub(crate) entry: EntryContext,
    /// Guard 2: the kernel's `KeyRetentionClearance` computed for this evaluation (SEAM-06 §3.18), `None` when it
    /// issued none.
    pub(crate) clearance: ClearanceAnswer,
    /// Guard 3: the number of SEAM-24 `BackupKeyDependency` entries naming the version. Stand-in: the KMS store has no
    /// such index, so the caller supplies the count.
    pub(crate) backup_key_dependencies: u32,
    /// Guard 3: retained KMS backups that must stay restorable and hold the version. Stand-in: the store has no
    /// backup family (0x50) yet.
    pub(crate) retained_kms_backups: u32,
    /// Guard 4: after a leader change, the new leader's election plus `max_ttl` (§3.10). Stand-in: consensus is not
    /// wired, so the caller supplies it; the handler takes the later of it and the store's lease bound.
    pub(crate) leader_change_lease_floor: Option<UnixMillis>,
    /// Guard 6: the namespace's SEAM-06 `retention-strict` profile restricts key destruction. Stand-in: the store
    /// holds no retention profile.
    pub(crate) retention_strict: bool,
}

impl AdminContext {
    /// The verified principal.
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }

    /// The verified roles this KMS knows (unknown role names are dropped).
    pub fn roles(&self) -> &BTreeSet<AdminRole> {
        &self.roles
    }

    /// The verified namespace scope.
    pub fn scope(&self) -> &NamespaceScope {
        &self.scope
    }
}

/// One verified op `0x0225` request: the caller's [`AdminContext`], the exact [`DestroyOp`] its assertion bound, and
/// the instant it expires. Made only by [`verify_admin_request`](crate::admin::verify_admin_request) (and this crate's
/// tests); [`handle_destroy`] consumes it by value, so a verified context can never be paired with another op, used
/// twice or kept past its expiry.
///
/// Its fields are private, it has no public constructor and it is neither `Clone` nor `Copy`:
///
/// ```compile_fail,E0451
/// use nv_stx_kms_core::admin::{AdminContext, DestroyOp, VerifiedAdminRequest, handle_destroy};
/// use nv_stx_kms_core::state::Store;
/// // a context and an op from anywhere cannot be sealed into a request outside this crate
/// fn forge(store: &mut Store, ctx: AdminContext, op: DestroyOp) {
///     let _ = handle_destroy(store, VerifiedAdminRequest { ctx, op, expires_ms: u64::MAX });
/// }
/// ```
///
/// ```compile_fail,E0382
/// use nv_stx_kms_core::admin::{VerifiedAdminRequest, handle_destroy};
/// use nv_stx_kms_core::state::Store;
/// // one verification, one handling: the request is moved into the first call
/// fn twice(store: &mut Store, v: VerifiedAdminRequest) {
///     let _ = handle_destroy(store, v);
///     let _ = handle_destroy(store, v);
/// }
/// ```
///
/// ```compile_fail,E0277
/// use nv_stx_kms_core::admin::VerifiedAdminRequest;
/// fn cloneable<T: Clone>() {}
/// fn check() {
///     cloneable::<VerifiedAdminRequest>();
/// }
/// ```
#[derive(Debug)]
pub struct VerifiedAdminRequest {
    ctx: AdminContext,
    op: AdminAction,
    expires_ms: u64,
    nonce: AdmittedNonce,
    dedup: Option<AdminDedup>,
}

impl VerifiedAdminRequest {
    /// Seals a context to its op, expiry and admitted nonce (crate-private: `verify_admin_request` and tests only).
    pub(crate) fn seal(
        ctx: AdminContext,
        op: impl Into<AdminAction>,
        expires_ms: u64,
        nonce: AdmittedNonce,
    ) -> Self {
        Self {
            ctx,
            op: op.into(),
            expires_ms,
            nonce,
            dedup: None,
        }
    }

    /// Binds the request's `request_id` and op-body digest (SEAM-22 §3.10 `RequestDedup`, family 0x22): a rotate or
    /// revoke retried with both answers what it committed and changes nothing (crate-private, like [`Self::seal`]).
    pub(crate) fn with_dedup(mut self, dedup: AdminDedup) -> Self {
        self.dedup = Some(dedup);
        self
    }

    /// The verified caller.
    pub fn ctx(&self) -> &AdminContext {
        &self.ctx
    }

    /// The op its assertion bound.
    pub fn op(&self) -> &AdminAction {
        &self.op
    }

    /// Unix milliseconds at which it expires: the assertion's `issued_at_ms + ttl_ms`, never later than the signer
    /// leaf's or its issuing CA's `notAfter`.
    pub fn expires_ms(&self) -> u64 {
        self.expires_ms
    }
}

/// A key version named by the route (`N/keys/{key_id}`), resolved only under the caller's namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyVersionTarget {
    /// The lineage.
    pub key_id: KeyId,
    /// The version.
    pub version: KeyVersion,
}

/// One op `0x0225` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestroyOp {
    /// `RequestKeyDestruction` (`POST N/keys/{key_id}/destroy`), first to collect approvals, then to execute.
    Request {
        /// The version.
        key: KeyVersionTarget,
        /// The stated reason (guard 8).
        reason: DestroyReason,
        /// The cooling period in days (guard 7).
        cooling_days: u32,
    },
    /// An approval of the exact request awaiting approvals (§3.19 `Approve`, for op 0x0225 only).
    Approve {
        /// The version.
        key: KeyVersionTarget,
        /// The request's reason.
        reason: DestroyReason,
        /// The request's cooling period.
        cooling_days: u32,
    },
    /// `CancelKeyDestruction` (`POST N/keys/{key_id}/cancel-destroy`).
    Cancel {
        /// The version.
        key: KeyVersionTarget,
    },
    /// Completion after the cooling period (software custody only).
    Complete {
        /// The version.
        key: KeyVersionTarget,
    },
}

impl DestroyOp {
    fn key(&self) -> KeyVersionTarget {
        match *self {
            DestroyOp::Request { key, .. }
            | DestroyOp::Approve { key, .. }
            | DestroyOp::Cancel { key }
            | DestroyOp::Complete { key } => key,
        }
    }
}

/// The §3.19 op code of `RevokeKey`.
pub const OP_REVOKE_KEY: u16 = 0x0222;

/// One op `0x0222` request (SEAM-22 §3.7 "Revoke": `Active`/`DecryptOnly` → `Revoked`, no approval, never delayed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokeOp {
    /// The version to revoke, resolved only under the caller's namespace.
    pub key: KeyVersionTarget,
    /// The §3.11 reason recorded in the `RevocationRecord`.
    pub reason: RevocationReason,
}

/// The §3.19 op code of `RetireKey` / `RecoverKey` / `ReinstateKey` (the retire step only).
pub const OP_RETIRE_KEY: u16 = 0x0223;

/// One op `0x0223` retire request (SEAM-22 §3.7 "Retire": `DecryptOnly` → `Retired`; one other key admin's approval
/// unless the rewrap campaign is complete). `census` is storage's census of the exact version, bound to the request
/// by the storage-signed assertion's `op_digest` (S4.3), present only when it found nothing outstanding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetireOp {
    /// The version to retire, resolved only under the caller's namespace.
    pub key: KeyVersionTarget,
    /// Storage's census that found no record whose current envelope is still under the version; `None` when there
    /// is none or it found one.
    pub census: Option<CompleteCensus>,
}

/// When storage's complete census was read (S4.3 C1; `RewrapCensus` fields 3 and 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompleteCensus {
    /// Storage's qualified time (lower bound, Unix ms) at the census snapshot.
    pub census_at_ms: u64,
    /// Creation time (Unix ms) of the oldest `StagingLease` open at that snapshot; `None` when none was.
    pub oldest_open_staging_ms: Option<u64>,
    /// The same instant's qualified upper bound (Unix ms).
    pub census_until_ms: u64,
}

pub use nv_stx_kms_proto::retire::{
    CLOCK_RATE_SLACK_MS, RETIRE_DRIFT_MARGIN_MS, RETIRE_QUIET_AFTER_MS, RETIRE_SNAPSHOT_HOLD_MS,
    TSO_TRUSTED_SKEW_MS,
};

/// A complete census proves the version can no longer be sealed under (S4.3 C1, SEAM-22 owner ruling of 16 Nov
/// 2026; SEAM-03 R-S43C1-c). Since `DecryptOnly` the KMS grants no write lease under it, but a lease granted while it
/// was `Active` lasts up to [`LEASE_TTL_CEILING_MS`], and a record sealed under it may still publish while storage's
/// publication guard allows (`nv_stx_kms_proto::retire`). So: the version has a recorded stop `s`; the census and the
/// KMS's own time are both at or after `s + RETIRE_QUIET_AFTER_MS`, and the census is not in the KMS's future; no
/// staging lease created before `s + ceiling` was still open at the census; and (R-S43C1-e) the KMS's own time is at
/// least `RETIRE_SNAPSHOT_HOLD_MS` + `TSO_TRUSTED_SKEW_MS` past the census's qualified UPPER bound, so no read
/// snapshot opened before the census is still alive. `TSO_TRUSTED_SKEW_MS` is an assumption: PD's TSO physical clock
/// within 1 s of trusted time (no SEAM-06 bound covers PD; MINOR-LOG 16 Nov 2026).
#[must_use]
pub fn issuance_stopped(
    decrypt_only_since_ms: Option<u64>,
    census: &CompleteCensus,
    now: &QualifiedNow,
) -> bool {
    let Some(since) = decrypt_only_since_ms else {
        return false;
    };
    let ceiling = u64::from(LEASE_TTL_CEILING_MS);
    let (Some(staging_floor), Some(quiet)) = (
        since.checked_add(ceiling),
        since.checked_add(RETIRE_QUIET_AFTER_MS),
    ) else {
        return false;
    };
    let (Ok(lower), Ok(upper)) = (
        u64::try_from(now.lower().as_millis()),
        u64::try_from(now.upper().as_millis()),
    ) else {
        return false;
    };
    // R-S43C1-e: every read snapshot opened before the census has ended
    let Some(snapshots_ended) = census
        .census_until_ms
        .checked_add(RETIRE_SNAPSHOT_HOLD_MS + TSO_TRUSTED_SKEW_MS)
    else {
        return false;
    };
    census.census_until_ms >= census.census_at_ms
        && census.census_at_ms >= quiet
        && lower >= quiet
        && lower >= snapshots_ended
        && census.census_at_ms <= upper
        && census
            .oldest_open_staging_ms
            .is_none_or(|created| created >= staging_floor)
}

/// The §3.19 op code of `GenerateKey` / `RotateKey` (the rotate step only).
pub const OP_ROTATE_KEY: u16 = 0x0220;

/// One op `0x0220` rotate request (SEAM-22 §3.7 "Generate / Rotate": the lineage's next version becomes `Active`, the
/// previous `Active` one `DecryptOnly`; no approval).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotateOp {
    /// The lineage, resolved only under the caller's namespace.
    pub key_id: KeyId,
}

/// The §3.19 op code of `ListKeys` / `GetKey`.
pub const OP_GET_KEY: u16 = 0x0228;

/// The most versions one `GetKey` answer lists (`nv_stx_kms_proto::admin::GET_KEY_MAX_VERSIONS`).
pub const GET_KEY_MAX_VERSIONS: usize = nv_stx_kms_proto::admin::GET_KEY_MAX_VERSIONS;

/// One op `0x0228` `GetKey` request (SEAM-22 §3.19: read-only, no state change).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetKeyOp {
    /// The lineage, resolved only under the caller's namespace.
    pub key_id: KeyId,
    /// List the versions above this one (0: from the first).
    pub after_version: u64,
}

/// What op `0x0228` `GetKey` answers: version numbers and states only, nothing of the material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyView {
    /// The lineage.
    pub key_id: KeyId,
    /// Its one `Active` version, if any.
    pub current_active: Option<KeyVersion>,
    /// The next version it will create.
    pub next_version: KeyVersion,
    /// Its versions above the asked one, ascending, at most [`GET_KEY_MAX_VERSIONS`], each with its state and the
    /// time it stopped issuing (`KeyVersionRecord::decrypt_only_since_ms`).
    pub versions: Vec<(KeyVersion, KeyVersionState, Option<u64>)>,
    /// Versions above the last one listed exist.
    pub more: bool,
}

impl KeyView {
    /// The wire answer (`KmsAdminResult.body` of op `0x0228`), with each state's §3.7 code.
    pub fn answer(&self) -> GetKeyAnswer {
        let state = |s: KeyVersionState| -> u32 {
            match s {
                KeyVersionState::Active => 1,
                KeyVersionState::DecryptOnly => 2,
                KeyVersionState::Retired => 3,
                KeyVersionState::Revoked => 4,
                KeyVersionState::DestroyPending => 5,
                KeyVersionState::Destroyed => 6,
            }
        };
        GetKeyAnswer {
            key_id: self.key_id.as_bytes().to_vec(),
            current_active: self.current_active.map_or(0, KeyVersion::get),
            next_version: self.next_version.get(),
            versions: self
                .versions
                .iter()
                .map(|(v, s, since)| KeyVersionInfo {
                    version: v.get(),
                    state: state(*s),
                    decrypt_only_since_ms: since.unwrap_or(0),
                })
                .collect(),
            more: self.more,
        }
    }
}

/// The most lineages one `ListKeys` answer lists (`nv_stx_kms_proto::admin::LIST_KEYS_MAX`).
pub const LIST_KEYS_MAX: usize = nv_stx_kms_proto::admin::LIST_KEYS_MAX;

/// One op `0x0228` `ListKeys` request (SEAM-22 §3.19: read-only, no state change).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListKeysOp {
    /// List the caller's namespace's lineages after this one in `KeyId` byte order (`None`: from the first).
    pub after: Option<KeyId>,
}

/// One lineage of a [`KeyList`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySummaryView {
    /// The lineage.
    pub key_id: KeyId,
    /// Its one `Active` version, if any.
    pub current_active: Option<KeyVersion>,
    /// The next version it will create.
    pub next_version: KeyVersion,
}

/// What op `0x0228` `ListKeys` answers: lineage IDs and version counters only, nothing of the material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyList {
    /// The caller's namespace's lineages after the cursor, in `KeyId` byte order, at most [`LIST_KEYS_MAX`].
    pub keys: Vec<KeySummaryView>,
    /// Lineages after the last one listed exist.
    pub more: bool,
}

impl KeyList {
    /// The wire answer (`KmsAdminResult.body` of op `0x0228` `ListKeys`).
    pub fn answer(&self) -> ListKeysAnswer {
        ListKeysAnswer {
            keys: self
                .keys
                .iter()
                .map(|k| KeySummary {
                    key_id: k.key_id.as_bytes().to_vec(),
                    current_active: k.current_active.map_or(0, KeyVersion::get),
                    next_version: k.next_version.get(),
                })
                .collect(),
            more: self.more,
        }
    }
}

/// The §3.19 op code of `EnsureKeyDomain` / `RegisterSecurityDomain`.
pub const OP_REGISTER_SECURITY_DOMAIN: u16 = 0x0201;

impl Registered {
    /// The wire answer (`KmsAdminResult.body` of op `0x0201`).
    pub fn answer(&self) -> RegisterSecurityDomainResult {
        RegisterSecurityDomainResult {
            domain_created: self.domain_created,
            security_domain_added: self.security_domain_added,
            bep_created: self.bep_created,
            default_recorded: self.default_recorded,
        }
    }
}

/// The op a verified request's assertion bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminAction {
    /// Op `0x0225`.
    Destroy(DestroyOp),
    /// Op `0x0222`.
    Revoke(RevokeOp),
    /// Op `0x0223` `RetireKey`.
    Retire(RetireOp),
    /// Op `0x0220`.
    Rotate(RotateOp),
    /// Op `0x0228` `GetKey`.
    GetKey(GetKeyOp),
    /// Op `0x0228` `ListKeys`.
    ListKeys(ListKeysOp),
    /// Op `0x0201`.
    RegisterSecurityDomain(SecurityDomainRegistration),
}

impl From<SecurityDomainRegistration> for AdminAction {
    fn from(op: SecurityDomainRegistration) -> Self {
        AdminAction::RegisterSecurityDomain(op)
    }
}

impl From<GetKeyOp> for AdminAction {
    fn from(op: GetKeyOp) -> Self {
        AdminAction::GetKey(op)
    }
}

impl From<ListKeysOp> for AdminAction {
    fn from(op: ListKeysOp) -> Self {
        AdminAction::ListKeys(op)
    }
}

impl From<DestroyOp> for AdminAction {
    fn from(op: DestroyOp) -> Self {
        AdminAction::Destroy(op)
    }
}

impl From<RevokeOp> for AdminAction {
    fn from(op: RevokeOp) -> Self {
        AdminAction::Revoke(op)
    }
}

impl From<RetireOp> for AdminAction {
    fn from(op: RetireOp) -> Self {
        AdminAction::Retire(op)
    }
}

impl From<RotateOp> for AdminAction {
    fn from(op: RotateOp) -> Self {
        AdminAction::Rotate(op)
    }
}

impl AdminAction {
    /// The §3.19 op code.
    pub const fn code(&self) -> u16 {
        match self {
            AdminAction::Destroy(_) => OP_KEY_DESTRUCTION,
            AdminAction::Revoke(_) => OP_REVOKE_KEY,
            AdminAction::Retire(_) => OP_RETIRE_KEY,
            AdminAction::Rotate(_) => OP_ROTATE_KEY,
            AdminAction::GetKey(_) | AdminAction::ListKeys(_) => OP_GET_KEY,
            AdminAction::RegisterSecurityDomain(_) => OP_REGISTER_SECURITY_DOMAIN,
        }
    }
}

/// What one handled `KmsAdmin` request did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminOutcome {
    /// Op `0x0225`'s step.
    Destroy(DestroyOutcome),
    /// Op `0x0222`: the version is `Revoked` and the `RevocationRecord` committed at this sequence.
    Revoked {
        /// The authority's `RevocationSeq` after this revocation.
        revocation_seq: RevocationSeq,
    },
    /// Op `0x0223`: the version is `Retired` (no lease or unwrap is granted under it any more).
    Retired,
    /// Op `0x0220`: `active` is the lineage's new `Active` version; `previous` is now `DecryptOnly`.
    Rotated {
        /// The new version.
        active: KeyRef,
        /// The version that was `Active` before.
        previous: KeyVersion,
    },
    /// Op `0x0228` `GetKey`: the lineage as read; no key state changed.
    Key(KeyView),
    /// Op `0x0228` `ListKeys`: one page of the namespace's lineages; no key state changed.
    Keys(KeyList),
    /// Op `0x0201`: what the registration changed (all false: an idempotent replay).
    Registered(Registered),
}

/// The member's custody rule for a rotation's next version: given the current `Active` version's record and the
/// successor's `KeyRef` (which fresh material binds into its wrap context), the [`VersionCreate`] of the successor,
/// or `None` when this member cannot make one for that material (the rotation is then refused `ERR_UNSUPPORTED` and
/// nothing is written). It never reuses the current version's key: a successor is fresh material, or, for a member
/// that releases no material, the same decision-only reference.
pub type RotationMaterial<'a> = &'a dyn Fn(&KeyVersionRecord, &KeyRef) -> Option<VersionCreate>;

/// How honestly erased a destroyed version is (SEAM-22 §3.20 `erasure_state`).
///
/// Precedence (never a state that claims more erasure than is true): `PendingCompaction` when the store file is not
/// proven free of every sealed copy of the material, whatever the backups; else `PendingBackupExpiry` when a KMS
/// backup is known to hold the version; else `LiveDestroyed`. Every pending state lists the backups known to hold the
/// version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErasureState {
    /// The live record is destroyed, the version's seal-nonce log is complete since the version was created, a raw
    /// scan of the compacted store file found none of its nonces, and no KMS backup is known to hold the version.
    LiveDestroyed,
    /// The store file is proven free of every sealed copy of the material, but KMS backups made before destruction
    /// still hold the escrowed version until they are deleted.
    PendingBackupExpiry {
        /// The backups known to hold it (the version's `backup_coverage`).
        kms_backup_ids: Vec<KmsBackupId>,
    },
    /// `pending_compaction` [PROPOSED] (an addition to the §3.20 `erasure_state` list): the version is `Destroyed`,
    /// but the store file may still hold a sealed copy of its material (a logged seal nonce is still in the file, the
    /// log is incomplete, or compaction or the scan failed), recoverable by whoever holds the SEK.
    PendingCompaction {
        /// The backups known to hold it as well (the version's `backup_coverage`).
        kms_backup_ids: Vec<KmsBackupId>,
    },
}

impl ErasureState {
    /// The state for a destroyed version whose store file is (`file_clean`) or is not proven free of the old sealed
    /// record, with `backups` known to hold it.
    pub fn of(file_clean: bool, backups: Vec<KmsBackupId>) -> Self {
        match (file_clean, backups.is_empty()) {
            (false, _) => ErasureState::PendingCompaction {
                kms_backup_ids: backups,
            },
            (true, false) => ErasureState::PendingBackupExpiry {
                kms_backup_ids: backups,
            },
            (true, true) => ErasureState::LiveDestroyed,
        }
    }
}

/// What a successful op did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestroyOutcome {
    /// Every guard but guard 5 passes; the request waits for approvals (nothing else changed).
    ApprovalPending {
        /// Distinct approvers counted.
        counted: u32,
        /// Approvals required.
        required: u8,
    },
    /// An approval was recorded or refreshed (`added`), or still counts already (`!added`, idempotent).
    Approved {
        /// Distinct approvers whose approvals count after this approval.
        counted: u32,
        /// Approvals required.
        required: u8,
        /// Whether this call recorded the approval (new, or the refresh of an expired one).
        added: bool,
    },
    /// The intent committed: the version is `DestroyPending`.
    DestroyPending {
        /// The trusted-time upper bound of the committing entry.
        requested_at: UnixMillis,
        /// When the cooling period ends (`requested_at + cooling_days`).
        cooling_ends: UnixMillis,
    },
    /// The destruction was cancelled; the version is in `state`.
    Cancelled {
        /// The version's state after the cancel.
        state: KeyVersionState,
    },
    /// The version is `Destroyed`.
    Destroyed {
        /// The commitment kept in place of the material.
        commitment: [u8; 32],
        /// What still holds the version.
        erasure: ErasureState,
    },
}

/// Why an op was refused. Nothing is written for any refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminRefusal {
    /// The key version does not resolve under the caller's namespace: an unknown version and another namespace's or
    /// tenant's version are this one refusal, byte for byte (`AUZ_NOT_FOUND`).
    NotFound,
    /// The caller does not hold `namespace.key-admin` (`AUZ_DENIED`).
    Denied,
    /// The approver is the requester (`KMS_APPROVAL_SELF`).
    ApprovalSelf,
    /// A §3.20 guard refused; its code is [`DestroyRefusal::as_str`].
    Guard(DestroyRefusal),
    /// The op does not fit the version's destruction state (`KMS_STATE_CONFLICT`).
    StateConflict(&'static str),
    /// The store refused or failed.
    Store(StoreError),
    /// Slice 3a: the request bytes are not a `KmsAdminRequest` this version carries (`ERR_MALFORMED_MESSAGE`; an
    /// op it does not carry is `ERR_UNSUPPORTED`). A missing assertion lands here.
    Request(FrameError),
    /// Slice 3a: the SEAM-13 §3.19.1 signer check refused; its code is [`SignerRefusal::code`].
    Signer(SignerRefusal),
    /// Slice 3a: a SEAM-14 §3.20.1 payload check refused; its code is [`AssertionRefusal::code`] (every refusal has
    /// one, SEAM-14 owner decision, 9 Nov 2026).
    Assertion(AssertionRefusal),
    /// Slice 3b: the admitted assertion's nonce could not be persisted (`AUZ_DEPENDENCY_UNAVAILABLE`); the op was not
    /// applied (fail closed: an unrecorded nonce could be replayed after a restart).
    NonceUnavailable,
    /// Op `0x0223` without a census proving the rewrap campaign complete (`KMS_APPROVAL_REQUIRED`): §3.7 then needs one
    /// other key admin's approval, a path this version does not carry, so the retire is refused.
    ApprovalRequired,
    /// This member cannot perform the op for that key (`ERR_UNSUPPORTED`): a rotation whose current material the
    /// member's [`RotationMaterial`] makes no successor for.
    Unsupported(&'static str),
    /// S4.14: the `request_id` of a committed rotate or revoke came back with another op body
    /// (`ERR_IDEMPOTENCY_KEY_REUSED`, SEAM-20 §3.16: a reused key with a changed request); nothing was written.
    IdempotencyReused,
}

impl From<StoreError> for AdminRefusal {
    fn from(e: StoreError) -> Self {
        AdminRefusal::Store(e)
    }
}

impl From<NonceWriteFailed> for AdminRefusal {
    fn from(_: NonceWriteFailed) -> Self {
        AdminRefusal::NonceUnavailable
    }
}

impl AdminRefusal {
    /// The SEAM-20 code name. `AUZ_*` are the SEAM-14 codes registered in `schemas/errors/auz.v1.toml` (ordinals 16
    /// and 17), spelled here as names because `nv-stx-kms-core` has no `nv-stx-errors` edge.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            AdminRefusal::NotFound => Some("AUZ_NOT_FOUND"),
            AdminRefusal::Denied => Some("AUZ_DENIED"),
            AdminRefusal::ApprovalSelf => Some("KMS_APPROVAL_SELF"),
            AdminRefusal::Guard(g) => Some(g.as_str()),
            AdminRefusal::StateConflict(_) => Some("KMS_STATE_CONFLICT"),
            AdminRefusal::ApprovalRequired => Some("KMS_APPROVAL_REQUIRED"),
            AdminRefusal::Store(e) => e.code(),
            AdminRefusal::Request(FrameError::Method(_)) => Some("ERR_UNSUPPORTED"),
            AdminRefusal::Request(_) => Some("ERR_MALFORMED_MESSAGE"),
            AdminRefusal::Signer(s) => s.code(),
            AdminRefusal::Assertion(a) => a.code(),
            AdminRefusal::NonceUnavailable => Some("AUZ_DEPENDENCY_UNAVAILABLE"),
            AdminRefusal::Unsupported(_) => Some("ERR_UNSUPPORTED"),
            AdminRefusal::IdempotencyReused => Some("ERR_IDEMPOTENCY_KEY_REUSED"),
        }
    }

    /// The caller-safe detail. `NotFound` has one fixed text whatever the cause.
    pub fn detail(&self) -> &'static str {
        match self {
            AdminRefusal::NotFound => "key version not found",
            AdminRefusal::Denied => "access denied",
            AdminRefusal::ApprovalSelf => "the requester cannot approve its own request",
            AdminRefusal::Guard(_) => "a destruction guard refused",
            AdminRefusal::ApprovalRequired => {
                "the rewrap campaign is not proven complete; retiring needs another key admin's approval"
            }
            AdminRefusal::StateConflict(d) => d,
            AdminRefusal::Store(_) => "state store refused",
            AdminRefusal::Request(_) => "malformed request",
            AdminRefusal::Signer(_) | AdminRefusal::Assertion(_) => {
                "the authorization assertion was refused"
            }
            AdminRefusal::NonceUnavailable => "replay state unavailable",
            AdminRefusal::Unsupported(d) => d,
            AdminRefusal::IdempotencyReused => DEDUP_MISMATCH,
        }
    }
}

/// Handles one verified request by the op its assertion bound: op `0x0225` by [`handle_destroy`], op `0x0222` by
/// [`handle_revoke`], op `0x0220` by [`handle_rotate`] with the member's `rotation` rule, op `0x0228` by
/// [`handle_get_key`], op `0x0201` by [`handle_register_security_domain`] with no first-key rule (so a new security
/// domain is refused `ERR_UNSUPPORTED`; [`handle_admin_with`] passes the member's rule).
///
/// # Errors
/// The handler's [`AdminRefusal`].
pub fn handle_admin(
    store: &mut Store,
    verified: VerifiedAdminRequest,
    rotation: RotationMaterial<'_>,
) -> Result<AdminOutcome, AdminRefusal> {
    handle_admin_with(store, verified, rotation, &|_, _| None)
}

/// [`handle_admin`] with the member's `first_key` rule for op `0x0201`'s new security domains (module
/// `state::store::security_domain`).
///
/// # Errors
/// The handler's [`AdminRefusal`].
pub fn handle_admin_with(
    store: &mut Store,
    verified: VerifiedAdminRequest,
    rotation: RotationMaterial<'_>,
    first_key: FirstKeyMaterial<'_>,
) -> Result<AdminOutcome, AdminRefusal> {
    match verified.op {
        AdminAction::Destroy(_) => handle_destroy(store, verified).map(AdminOutcome::Destroy),
        AdminAction::Revoke(_) => handle_revoke(store, verified)
            .map(|revocation_seq| AdminOutcome::Revoked { revocation_seq }),
        AdminAction::Retire(_) => handle_retire(store, verified).map(|()| AdminOutcome::Retired),
        AdminAction::Rotate(_) => handle_rotate(store, verified, rotation)
            .map(|(active, previous)| AdminOutcome::Rotated { active, previous }),
        AdminAction::GetKey(_) => handle_get_key(store, verified).map(AdminOutcome::Key),
        AdminAction::ListKeys(_) => handle_list_keys(store, verified).map(AdminOutcome::Keys),
        AdminAction::RegisterSecurityDomain(_) => {
            handle_register_security_domain(store, verified, first_key)
                .map(AdminOutcome::Registered)
        }
    }
}

/// Handles one verified op `0x0201` (`EnsureKeyDomain` / `RegisterSecurityDomain`, SEAM-22 §3.19 row 0x0201) in one
/// store transaction, consuming it: the namespace's existing key domain (never created at run time), the security
/// domain added if absent with its key policy and first key lineage (version 1 from `first_key`), its default suite
/// recorded, and with a BEP ID the BEP projection, with the admitted nonce
/// ([`Store::register_security_domain_admitted`]). A replay of the same (namespace, security domain, suite) writes
/// nothing but its nonce and answers all-false.
///
/// Order: expiry on trusted time, the role (SEAM-22 §3.19: the CP-023 service principal under a namespace key-policy
/// grant, `namespace.key-domain-registrar`, OD-KMS-24 interim (a); or `namespace.key-admin`), then the transaction,
/// only under the caller's namespace.
///
/// # Errors
/// `AUZ_TOKEN_EXPIRED`; [`AdminRefusal::Denied`] without either role; [`AdminRefusal::StateConflict`] for a security
/// domain registered at another suite, a BEP ID held by another profile (in any namespace), a key domain that is not
/// `Active`, or a namespace at its security-domain limit; [`AdminRefusal::Unsupported`] for a namespace without a key
/// domain, a new security domain `first_key` makes no version for, or one in a `strict` namespace. For each refusal
/// nothing of the op is written and only the admitted nonce is, or nothing with [`AdminRefusal::NonceUnavailable`].
pub fn handle_register_security_domain(
    store: &Store,
    verified: VerifiedAdminRequest,
    first_key: FirstKeyMaterial<'_>,
) -> Result<Registered, AdminRefusal> {
    let VerifiedAdminRequest {
        ctx,
        op,
        expires_ms,
        nonce,
        dedup: _,
    } = verified;
    // SEAM-14 OD-AUZ-27: a refused op's nonce is persisted in one separate write, the same for every refusal
    let refuse = |r: AdminRefusal| -> AdminRefusal {
        match store.record_admin_nonce(&ctx.entry, &nonce) {
            Ok(()) => r,
            Err(_) => AdminRefusal::NonceUnavailable,
        }
    };
    // SEAM-14 OD-AUZ-05: good only until the assertion expires, on trusted time, before any store access
    let upper = u64::try_from(ctx.entry.now.upper().as_millis()).ok();
    if upper.is_none_or(|u| u >= expires_ms) {
        return Err(refuse(AdminRefusal::Assertion(AssertionRefusal::Expired)));
    }
    let AdminAction::RegisterSecurityDomain(op) = op else {
        return Err(refuse(AdminRefusal::Request(FrameError::Method(
            u32::from(op.code()),
        ))));
    };
    // SEAM-22 INV-KMS-22: §3.19 row 0x0201 names the CP-023 service principal under the namespace key policy, or a key
    // admin; checked before any read, so it tells nothing about the namespace
    if !ctx.roles.contains(&AdminRole::KeyDomainRegistrar)
        && !ctx.roles.contains(&AdminRole::NamespaceKeyAdmin)
    {
        return Err(refuse(AdminRefusal::Denied));
    }
    // SEAM-14 INV-AUZ-15: every record read or written is under `ctx.scope`, the verified assertion's namespace
    match store.register_security_domain_admitted::<AdminRefusal>(
        &ctx.entry, &ctx.scope, &op, first_key, &nonce,
    ) {
        Ok(r) => Ok(r),
        Err(AdminRefusal::NonceUnavailable) => Err(AdminRefusal::NonceUnavailable),
        Err(AdminRefusal::Store(StoreError::Conflict(d))) => {
            Err(refuse(AdminRefusal::StateConflict(d)))
        }
        Err(AdminRefusal::Store(StoreError::Unsupported(RUNTIME_ROOTS_REFUSAL))) => Err(refuse(
            AdminRefusal::Unsupported("a run-time key domain with root material is not made here"),
        )),
        Err(AdminRefusal::Store(StoreError::Unsupported(d))) => {
            Err(refuse(AdminRefusal::Unsupported(d)))
        }
        Err(r) => Err(refuse(r)),
    }
}

/// Handles one verified op `0x0228` `ListKeys` (SEAM-22 §3.19: namespace scope, key-admin, read-only), consuming it:
/// at most [`LIST_KEYS_MAX`] of the caller's namespace's lineages after the cursor, as IDs and version counters. No
/// key state changes; the admitted nonce is written in the transaction that reads (SEAM-14 OD-AUZ-27).
///
/// Order: expiry on trusted time, the role, then the lineages, read only under the caller's namespace (SEAM-14
/// INV-AUZ-15: another namespace's or tenant's lineages are never listed, and a cursor naming one lists only the
/// caller's lineages after its bytes).
///
/// # Errors
/// `AUZ_TOKEN_EXPIRED`; [`AdminRefusal::Denied`] without `namespace.key-admin`. For each refusal only the admitted
/// nonce is written, or nothing with [`AdminRefusal::NonceUnavailable`].
pub fn handle_list_keys(
    store: &Store,
    verified: VerifiedAdminRequest,
) -> Result<KeyList, AdminRefusal> {
    let VerifiedAdminRequest {
        ctx,
        op,
        expires_ms,
        nonce,
        dedup: _,
    } = verified;
    // SEAM-14 OD-AUZ-27: a refused op's nonce is persisted in one separate write, the same for every refusal
    let refuse = |r: AdminRefusal| -> AdminRefusal {
        match store.record_admin_nonce(&ctx.entry, &nonce) {
            Ok(()) => r,
            Err(_) => AdminRefusal::NonceUnavailable,
        }
    };
    // SEAM-14 OD-AUZ-05: good only until the assertion expires, on trusted time, before any store access
    let upper = u64::try_from(ctx.entry.now.upper().as_millis()).ok();
    if upper.is_none_or(|u| u >= expires_ms) {
        return Err(refuse(AdminRefusal::Assertion(AssertionRefusal::Expired)));
    }
    let AdminAction::ListKeys(op) = op else {
        return Err(refuse(AdminRefusal::Request(FrameError::Method(
            u32::from(op.code()),
        ))));
    };
    // SEAM-22 INV-KMS-22: §3.19 names key-admin for op 0x0228; checked before any read
    if !ctx.roles.contains(&AdminRole::NamespaceKeyAdmin) {
        return Err(refuse(AdminRefusal::Denied));
    }
    // SEAM-14 INV-AUZ-15: the store ranges only over `ctx.scope`'s lineage prefix
    let read = match store.list_keys_admitted::<AdminRefusal>(
        &ctx.entry,
        &ctx.scope,
        op.after.as_ref(),
        LIST_KEYS_MAX,
        &nonce,
    ) {
        Ok(read) => read,
        Err(AdminRefusal::NonceUnavailable) => return Err(AdminRefusal::NonceUnavailable),
        Err(r) => return Err(refuse(r)),
    };
    Ok(KeyList {
        keys: read
            .lineages
            .iter()
            .map(|l| KeySummaryView {
                key_id: l.key_id,
                current_active: l.current_active,
                next_version: l.next_version,
            })
            .collect(),
        more: read.more,
    })
}

/// Handles one verified op `0x0228` `GetKey` (SEAM-22 §3.19: namespace scope, key-admin, read-only), consuming it:
/// the lineage and at most [`GET_KEY_MAX_VERSIONS`] of its versions above `after_version`, as version numbers and
/// states. No key state changes; the admitted nonce is written in the transaction that reads (SEAM-14 OD-AUZ-27).
///
/// Order: expiry on trusted time, the role, then the lineage, read only under the caller's namespace.
///
/// # Errors
/// `AUZ_TOKEN_EXPIRED`; [`AdminRefusal::Denied`] without `namespace.key-admin`; [`AdminRefusal::NotFound`] for an
/// unknown lineage and another namespace's or tenant's alike. For each refusal only the admitted nonce is written, or
/// nothing with [`AdminRefusal::NonceUnavailable`].
pub fn handle_get_key(
    store: &Store,
    verified: VerifiedAdminRequest,
) -> Result<KeyView, AdminRefusal> {
    let VerifiedAdminRequest {
        ctx,
        op,
        expires_ms,
        nonce,
        dedup: _,
    } = verified;
    // SEAM-14 OD-AUZ-27: a refused op's nonce is persisted in one separate write, the same for every refusal
    let refuse = |r: AdminRefusal| -> AdminRefusal {
        match store.record_admin_nonce(&ctx.entry, &nonce) {
            Ok(()) => r,
            Err(_) => AdminRefusal::NonceUnavailable,
        }
    };
    // SEAM-14 OD-AUZ-05: good only until the assertion expires, on trusted time, before any store access
    let upper = u64::try_from(ctx.entry.now.upper().as_millis()).ok();
    if upper.is_none_or(|u| u >= expires_ms) {
        return Err(refuse(AdminRefusal::Assertion(AssertionRefusal::Expired)));
    }
    let AdminAction::GetKey(op) = op else {
        return Err(refuse(AdminRefusal::Request(FrameError::Method(
            u32::from(op.code()),
        ))));
    };
    // SEAM-22 INV-KMS-22: §3.19 names key-admin for op 0x0228; checked before any read, so it tells nothing about the
    // key
    if !ctx.roles.contains(&AdminRole::NamespaceKeyAdmin) {
        return Err(refuse(AdminRefusal::Denied));
    }
    // SEAM-14 INV-AUZ-15: the lineage resolves only under the caller's namespace (the store reads only `ctx.scope`'s
    // keys), so another namespace's or tenant's lineage is the same `AUZ_NOT_FOUND` as an unknown one
    let read = match store.read_key_admitted::<AdminRefusal>(
        &ctx.entry,
        &ctx.scope,
        &op.key_id,
        op.after_version,
        GET_KEY_MAX_VERSIONS,
        &nonce,
    ) {
        Ok(read) => read,
        Err(AdminRefusal::NonceUnavailable) => return Err(AdminRefusal::NonceUnavailable),
        Err(AdminRefusal::Store(StoreError::NotFound(_))) => {
            return Err(refuse(AdminRefusal::NotFound));
        }
        Err(r) => return Err(refuse(r)),
    };
    Ok(KeyView {
        key_id: read.lineage.key_id,
        current_active: read.lineage.current_active,
        next_version: read.lineage.next_version,
        versions: read
            .versions
            .iter()
            .map(|r| (r.key.version(), r.state, r.decrypt_only_since_ms))
            .collect(),
        more: read.more,
    })
}

/// Handles one verified op `0x0220` rotate (SEAM-22 §3.7 "Generate / Rotate") in one store transaction, consuming it:
/// the lineage's next version is `Active` and the previous `Active` version `DecryptOnly` (INV-KMS-20: it stays
/// readable), with the admitted nonce. No approval (§3.7 transition table).
///
/// Order: expiry on trusted time, the role, then the lineage, read only under the caller's namespace, and its current
/// `Active` version, whose record `rotation` turns into the successor's [`VersionCreate`].
///
/// # Errors
/// `AUZ_TOKEN_EXPIRED`; [`AdminRefusal::Denied`] without `namespace.key-admin`; [`AdminRefusal::NotFound`] for an
/// unknown lineage and another namespace's or tenant's alike; [`AdminRefusal::StateConflict`] when the lineage has no
/// `Active` version; [`AdminRefusal::Unsupported`] when `rotation` makes no successor. For each refusal the versions
/// are unchanged and only the admitted nonce is written, or nothing with [`AdminRefusal::NonceUnavailable`].
pub fn handle_rotate(
    store: &Store,
    verified: VerifiedAdminRequest,
    rotation: RotationMaterial<'_>,
) -> Result<(KeyRef, KeyVersion), AdminRefusal> {
    let VerifiedAdminRequest {
        ctx,
        op,
        expires_ms,
        nonce,
        dedup,
    } = verified;
    // SEAM-14 OD-AUZ-27: a refused op's nonce is persisted in one separate write, the same for every refusal
    let refuse = |r: AdminRefusal| -> AdminRefusal {
        match store.record_admin_nonce(&ctx.entry, &nonce) {
            Ok(()) => r,
            Err(_) => AdminRefusal::NonceUnavailable,
        }
    };
    // SEAM-14 OD-AUZ-05: good only until the assertion expires, on trusted time, before any store access
    let upper = u64::try_from(ctx.entry.now.upper().as_millis()).ok();
    if upper.is_none_or(|u| u >= expires_ms) {
        return Err(refuse(AdminRefusal::Assertion(AssertionRefusal::Expired)));
    }
    let AdminAction::Rotate(op) = op else {
        return Err(refuse(AdminRefusal::Request(FrameError::Method(
            u32::from(op.code()),
        ))));
    };
    // SEAM-22 INV-KMS-22: key administration needs `namespace.key-admin` (§3.7 "Generate / Rotate"); checked before
    // any read, so it tells nothing about the key.
    if !ctx.roles.contains(&AdminRole::NamespaceKeyAdmin) {
        return Err(refuse(AdminRefusal::Denied));
    }
    // a successor this member cannot make: refused, nothing of the rotation written (the marker is never stored)
    const NO_SUCCESSOR: &str = "no rotation successor for this material";
    // SEAM-14 INV-AUZ-15: the lineage resolves only under the caller's namespace, so another namespace's or tenant's
    // lineage is the same `AUZ_NOT_FOUND` as an unknown one.
    match store.rotate_admitted::<AdminRefusal>(
        &ctx.entry,
        &ctx.scope,
        &op.key_id,
        &nonce,
        dedup.as_ref(),
        |cur, next| rotation(cur, next).ok_or(StoreError::Unsupported(NO_SUCCESSOR)),
    ) {
        Ok((key, previous)) => Ok((key, previous)),
        Err(AdminRefusal::NonceUnavailable) => Err(AdminRefusal::NonceUnavailable),
        Err(AdminRefusal::Store(StoreError::NotFound(_))) => Err(refuse(AdminRefusal::NotFound)),
        Err(AdminRefusal::Store(StoreError::Conflict(DEDUP_MISMATCH))) => {
            Err(refuse(AdminRefusal::IdempotencyReused))
        }
        Err(AdminRefusal::Store(StoreError::Conflict(_))) => Err(refuse(
            AdminRefusal::StateConflict("the lineage has no Active version"),
        )),
        Err(AdminRefusal::Store(StoreError::Unsupported(NO_SUCCESSOR))) => Err(refuse(
            AdminRefusal::Unsupported("this member makes no successor for the current material"),
        )),
        Err(r) => Err(refuse(r)),
    }
}

/// Handles one verified op `0x0222` (`RevokeKey`, SEAM-22 §3.7 "Revoke") in one store transaction, consuming it: the
/// version goes `Active`/`DecryptOnly` → `Revoked` and its `RevocationRecord` commits at `RevocationSeq + 1` with the
/// admitted nonce, so every lease decided after this entry is refused (SEAM-22 INV-KMS-06). No approval: revocation
/// is never delayed (§3.7 transition table).
///
/// Order: expiry on trusted time (as [`handle_destroy`]), the role, then the version, read only under the caller's
/// namespace.
///
/// # Errors
/// `AUZ_TOKEN_EXPIRED`; [`AdminRefusal::Denied`] without `namespace.key-admin`; [`AdminRefusal::NotFound`] for an
/// unknown version and another namespace's or tenant's alike; [`AdminRefusal::StateConflict`] for a version that is not
/// `Active` or `DecryptOnly`, or awaits destruction approvals. For each refusal the version records are unchanged and
/// only the admitted nonce is written (module docs), or nothing with [`AdminRefusal::NonceUnavailable`].
pub fn handle_revoke(
    store: &Store,
    verified: VerifiedAdminRequest,
) -> Result<RevocationSeq, AdminRefusal> {
    let VerifiedAdminRequest {
        ctx,
        op,
        expires_ms,
        nonce,
        dedup,
    } = verified;
    // SEAM-14 OD-AUZ-27: a refused op's nonce is persisted in one separate write, the same for every refusal
    let refuse = |r: AdminRefusal| -> AdminRefusal {
        match store.record_admin_nonce(&ctx.entry, &nonce) {
            Ok(()) => r,
            Err(_) => AdminRefusal::NonceUnavailable,
        }
    };
    // SEAM-14 OD-AUZ-05: good only until the assertion expires, on trusted time, before any store access
    let upper = u64::try_from(ctx.entry.now.upper().as_millis()).ok();
    if upper.is_none_or(|u| u >= expires_ms) {
        return Err(refuse(AdminRefusal::Assertion(AssertionRefusal::Expired)));
    }
    let AdminAction::Revoke(op) = op else {
        return Err(refuse(AdminRefusal::Request(FrameError::Method(
            u32::from(op.code()),
        ))));
    };
    // SEAM-22 INV-KMS-22: key administration needs `namespace.key-admin`. §3.7 "Revoke" also names `system.kms-admin`;
    // this slice carries the key-admin route only (the assertion binds one required role), and the kms-admin path is
    // owed. Checked before any read, so it tells nothing about the key.
    if !ctx.roles.contains(&AdminRole::NamespaceKeyAdmin) {
        return Err(refuse(AdminRefusal::Denied));
    }
    // SEAM-14 INV-AUZ-15: the version resolves only under the caller's namespace (the store reads only `ctx.scope`'s
    // keys), so another namespace's or tenant's version is the same `AUZ_NOT_FOUND` as an unknown one.
    // SEAM-22 INV-KMS-06: the revocation and its RevocationSeq + 1 commit in this entry; every later grant sees them.
    match store.revoke_admitted::<AdminRefusal>(
        &ctx.entry,
        &ctx.scope,
        &op.key.key_id,
        op.key.version,
        op.reason,
        &nonce,
        dedup.as_ref(),
    ) {
        Ok(seq) => Ok(seq),
        // the op's own transaction failed on its nonce: nothing committed, and nothing more is written
        Err(AdminRefusal::NonceUnavailable) => Err(AdminRefusal::NonceUnavailable),
        Err(AdminRefusal::Store(StoreError::NotFound(_))) => Err(refuse(AdminRefusal::NotFound)),
        Err(AdminRefusal::Store(StoreError::Conflict(DEDUP_MISMATCH))) => {
            Err(refuse(AdminRefusal::IdempotencyReused))
        }
        Err(AdminRefusal::Store(
            StoreError::IllegalTransition { .. } | StoreError::Conflict(_),
        )) => Err(refuse(AdminRefusal::StateConflict(
            "the version is not Active or DecryptOnly, or awaits destruction",
        ))),
        Err(r) => Err(refuse(r)),
    }
}

/// Handles one verified op `0x0223` (`RetireKey`, SEAM-22 §3.7 "Retire") in one store transaction, consuming it: the
/// version goes `DecryptOnly` → `Retired` with the admitted nonce, only when storage's census bound into the request
/// proves the rewrap campaign complete (S4.3: no record left whose current envelope is under the version, parity
/// escrow members included). Without that proof §3.7 needs another key admin's approval, which this version does not
/// carry: `KMS_APPROVAL_REQUIRED`, nothing retired. A retired version decides no lease or unwrap, so retiring one a
/// record still needs would leave that record unreadable.
///
/// Order: expiry on trusted time, the role, the census, then the version, read only under the caller's namespace.
///
/// # Errors
/// `AUZ_TOKEN_EXPIRED`; [`AdminRefusal::Denied`] without `namespace.key-admin`; [`AdminRefusal::ApprovalRequired`]
/// without a complete census; [`AdminRefusal::NotFound`] for an unknown version and another namespace's alike;
/// [`AdminRefusal::StateConflict`] for a version that is not `DecryptOnly`. For each refusal the version records are
/// unchanged and only the admitted nonce is written, or nothing with [`AdminRefusal::NonceUnavailable`].
pub fn handle_retire(store: &Store, verified: VerifiedAdminRequest) -> Result<(), AdminRefusal> {
    let VerifiedAdminRequest {
        ctx,
        op,
        expires_ms,
        nonce,
        dedup: _,
    } = verified;
    // SEAM-14 OD-AUZ-27: a refused op's nonce is persisted in one separate write, the same for every refusal
    let refuse = |r: AdminRefusal| -> AdminRefusal {
        match store.record_admin_nonce(&ctx.entry, &nonce) {
            Ok(()) => r,
            Err(_) => AdminRefusal::NonceUnavailable,
        }
    };
    // SEAM-14 OD-AUZ-05: good only until the assertion expires, on trusted time, before any store access
    let upper = u64::try_from(ctx.entry.now.upper().as_millis()).ok();
    if upper.is_none_or(|u| u >= expires_ms) {
        return Err(refuse(AdminRefusal::Assertion(AssertionRefusal::Expired)));
    }
    let AdminAction::Retire(op) = op else {
        return Err(refuse(AdminRefusal::Request(FrameError::Method(
            u32::from(op.code()),
        ))));
    };
    // SEAM-22 INV-KMS-22: key administration needs `namespace.key-admin`, checked before any read
    if !ctx.roles.contains(&AdminRole::NamespaceKeyAdmin) {
        return Err(refuse(AdminRefusal::Denied));
    }
    // No complete campaign, no retire (SEAM-22 §3.7; the approval path is not carried): checked before the version is
    // read, so it tells nothing about the key
    let Some(census) = op.census else {
        return Err(refuse(AdminRefusal::ApprovalRequired));
    };
    // S4.3 C1: a census read before the version could still be sealed under proves nothing; checked on the version
    // record inside the retiring transaction
    let now = ctx.entry.now;
    let quiet = move |since: Option<u64>| issuance_stopped(since, &census, &now);
    match store.retire_admitted::<AdminRefusal>(
        &ctx.entry,
        &ctx.scope,
        &op.key.key_id,
        op.key.version,
        &nonce,
        quiet,
        AdminRefusal::ApprovalRequired,
    ) {
        Ok(()) => Ok(()),
        Err(AdminRefusal::NonceUnavailable) => Err(AdminRefusal::NonceUnavailable),
        Err(AdminRefusal::Store(StoreError::NotFound(_))) => Err(refuse(AdminRefusal::NotFound)),
        Err(AdminRefusal::Store(
            StoreError::IllegalTransition { .. } | StoreError::Conflict(_),
        )) => Err(refuse(AdminRefusal::StateConflict(
            "the version is not DecryptOnly",
        ))),
        Err(r) => Err(refuse(r)),
    }
}

/// Handles one verified op `0x0225` request in one store transaction (see the module documentation for the flow),
/// consuming it. The store is taken `&mut` because a completion then compacts it, which needs no transaction open.
///
/// A request whose expiry has been reached at the entry's trusted time (its `QualifiedNow` upper bound, the latest
/// the present can be) is refused `AUZ_TOKEN_EXPIRED` before the store is read.
///
/// # Errors
/// [`AdminRefusal`]; for every refusal the key version records are unchanged and only the admitted nonce is written
/// (module docs "The admitted nonce"), or nothing at all with [`AdminRefusal::NonceUnavailable`].
pub fn handle_destroy(
    store: &mut Store,
    verified: VerifiedAdminRequest,
) -> Result<DestroyOutcome, AdminRefusal> {
    let VerifiedAdminRequest {
        ctx,
        op,
        expires_ms,
        nonce,
        dedup: _,
    } = verified;
    // SEAM-14 OD-AUZ-27: (owner decision, 9 Nov 2026, amended) a refused op's nonce is persisted in one separate write,
    // the same for every refusal (module docs "The admitted nonce"); if that write fails the answer is
    // AUZ_DEPENDENCY_UNAVAILABLE
    let refuse = |store: &Store, r: AdminRefusal| -> AdminRefusal {
        match store.record_admin_nonce(&ctx.entry, &nonce) {
            Ok(()) => r,
            Err(_) => AdminRefusal::NonceUnavailable,
        }
    };
    // SEAM-14 OD-AUZ-05: a verification is good only until its assertion expires, judged on trusted time before any
    // store access (an instant before the epoch is not a time this check accepts)
    let upper = u64::try_from(ctx.entry.now.upper().as_millis()).ok();
    if upper.is_none_or(|u| u >= expires_ms) {
        return Err(refuse(
            store,
            AdminRefusal::Assertion(AssertionRefusal::Expired),
        ));
    }
    // the assertion bound another op: this handler applies none of it ([`handle_admin`] routes by op)
    let AdminAction::Destroy(op) = op else {
        return Err(refuse(
            store,
            AdminRefusal::Request(FrameError::Method(u32::from(op.code()))),
        ));
    };
    let key = op.key();
    let authority = store.authority();
    let stepped = store.destroy_step(
        &ctx.entry,
        &ctx.scope,
        &key.key_id,
        key.version,
        &nonce,
        |read| decide(&ctx, &op, authority, read),
    );
    let outcome = match stepped {
        Ok(o) => o,
        // the op's own transaction failed on its nonce: nothing of it committed, and nothing more is written
        Err(AdminRefusal::NonceUnavailable) => return Err(AdminRefusal::NonceUnavailable),
        Err(r) => return Err(refuse(store, r)),
    };
    match outcome {
        DestroyOutcome::Destroyed {
            commitment,
            erasure,
        } => {
            // SEAM-22 INV-KMS-19: (§3.20 erasure_state) never report the material destroyed while any sealed copy of
            // it the store ever wrote may still be read from the store file: every logged seal nonce must be absent
            // after compaction, from a log complete since the version was created. The destruction has committed; an
            // incomplete log, a hit, a failed compaction or a failed scan is PendingCompaction, never a clean state.
            let file_clean = store
                .prove_erased(&ctx.scope, &key.key_id, key.version)
                .unwrap_or(false);
            let backups = match erasure {
                ErasureState::PendingCompaction { kms_backup_ids }
                | ErasureState::PendingBackupExpiry { kms_backup_ids } => kms_backup_ids,
                ErasureState::LiveDestroyed => Vec::new(),
            };
            Ok(DestroyOutcome::Destroyed {
                commitment,
                erasure: ErasureState::of(file_clean, backups),
            })
        }
        outcome => Ok(outcome),
    }
}

/// The decision inside the store transaction: resolve, authorise, evaluate, choose the step.
fn decide(
    ctx: &AdminContext,
    op: &DestroyOp,
    authority: nv_stx_types::id::KeyAuthorityId,
    read: Option<&DestroyRead>,
) -> Decision {
    // SEAM-14 INV-AUZ-15: (§3.20) the key ID resolves only under the caller's authorized namespace, else
    // AUZ_NOT_FOUND; SEAM-20 §3.9: a foreign-scope identifier renders exactly like an unknown one of the caller's own
    // scope. The store reads only `ctx.scope`'s keys (SEAM-22 §3.10 row 6 style), so another namespace's or tenant's
    // version takes this same path; the scope comparison below is a second check of the same rule.
    let Some(read) = read else {
        return Err(AdminRefusal::NotFound);
    };
    if *read.record.key.domain().scope() != ctx.scope || *read.record.key.authority() != authority {
        return Err(AdminRefusal::NotFound);
    }
    // SEAM-22 INV-KMS-22: op 0x0225 is `namespace.key-admin` only (§3.19); key administration stays separate.
    if !ctx.roles.contains(&AdminRole::NamespaceKeyAdmin) {
        return Err(AdminRefusal::Denied);
    }
    match *op {
        DestroyOp::Request {
            reason,
            cooling_days,
            ..
        } => request(ctx, read, reason, cooling_days),
        DestroyOp::Approve {
            reason,
            cooling_days,
            ..
        } => approve(ctx, read, reason, cooling_days),
        DestroyOp::Cancel { .. } => cancel(ctx, read),
        DestroyOp::Complete { .. } => complete(ctx, read),
    }
}

type Decision = Result<(Option<DestroyStep>, DestroyOutcome), AdminRefusal>;

/// The §3.20 facts of one evaluation: the stored version and policy, the store's lease bound and the caller's
/// external facts.
fn facts(
    ctx: &AdminContext,
    read: &DestroyRead,
    requester: PrincipalId,
    approvers: &BTreeSet<PrincipalId>,
    reason: DestroyReason,
    cooling_days: u32,
    requested_at: UnixMillis,
) -> DestroyFacts {
    let leases = match (
        read.leases_possibly_live_until,
        ctx.leader_change_lease_floor,
    ) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    DestroyFacts {
        key: read.record.key,
        state: read.record.state,
        clearance: ctx.clearance,
        data_backup_dependencies: ctx.backup_key_dependencies,
        retained_kms_backups: ctx.retained_kms_backups,
        // no source counts stored v2 stripe descriptors yet: a manifest-auth version is refused at guard 3
        tagged_descriptor_refs: None,
        leases_possibly_live_until: leases,
        requester,
        approvers: approvers.iter().copied().collect(),
        required_approvals: required_approvals(read.destroy_approvals),
        retention_strict: ctx.retention_strict,
        requested_at,
        cooling_days,
        now: Some(ctx.entry.now),
        reason,
    }
}

fn cooling_end(requested_at: UnixMillis, cooling_days: u32) -> Option<UnixMillis> {
    u64::from(cooling_days)
        .checked_mul(DAY_MS)
        .and_then(|ms| requested_at.checked_add_ms(ms))
}

/// Guard 5 is the only failing guard: the request may wait for approvals. Any other refusal is returned.
fn awaiting(f: &DestroyFacts, refusal: DestroyRefusal) -> Result<(u32, u8), AdminRefusal> {
    match refusal {
        DestroyRefusal::ApprovalRequired { counted, required } if required > 0 => {
            evaluate_except_approvals(DestroyPhase::Request, f).map_err(AdminRefusal::Guard)?;
            Ok((counted, required))
        }
        other => Err(AdminRefusal::Guard(other)),
    }
}

fn request(
    ctx: &AdminContext,
    read: &DestroyRead,
    reason: DestroyReason,
    cooling_days: u32,
) -> Decision {
    let rec = &read.record;
    let now_upper = ctx.entry.now.upper();
    match &rec.destroy {
        None => {
            let f = facts(
                ctx,
                read,
                ctx.principal,
                &BTreeSet::new(),
                reason,
                cooling_days,
                now_upper,
            );
            // SEAM-22 INV-KMS-19: every guard runs; with no approvals yet only guard 5 may fail for the request to
            // wait for them.
            let refusal = match evaluate(DestroyPhase::Request, &f) {
                Ok(()) => return Err(AdminRefusal::StateConflict("no approvals recorded")),
                Err(r) => r,
            };
            let (counted, required) = awaiting(&f, refusal)?;
            let DestroyReason::Stated(stated) = reason else {
                return Err(AdminRefusal::Guard(DestroyRefusal::ReasonRejected(reason)));
            };
            let intent = DestroyIntent {
                requester: ctx.principal,
                reason: stated,
                cooling_days,
                approvers: BTreeMap::new(),
                stage: DestroyStage::AwaitingApprovals,
            };
            Ok((
                Some(DestroyStep::Await(intent)),
                DestroyOutcome::ApprovalPending { counted, required },
            ))
        }
        Some(intent) if intent.stage == DestroyStage::AwaitingApprovals => {
            if intent.requester != ctx.principal || !same_request(intent, reason, cooling_days) {
                return Err(AdminRefusal::StateConflict(
                    "another destruction request is awaiting approvals",
                ));
            }
            // SEAM-22 INV-KMS-22: (§3.19 expires_at) only approvals that have not expired count toward guard 5.
            let counted = counting(intent, &ctx.entry.now);
            let f = facts(
                ctx,
                read,
                intent.requester,
                &counted,
                reason,
                cooling_days,
                now_upper,
            );
            // SEAM-22 INV-KMS-19: the request executes only when every guard passes with the counting approvals.
            match evaluate(DestroyPhase::Request, &f) {
                Ok(()) => {
                    let cooling_ends = cooling_end(now_upper, cooling_days)
                        .ok_or(AdminRefusal::Guard(DestroyRefusal::CoolingOverflow))?;
                    Ok((
                        Some(DestroyStep::Commit {
                            requested_at: now_upper,
                            counted,
                        }),
                        DestroyOutcome::DestroyPending {
                            requested_at: now_upper,
                            cooling_ends,
                        },
                    ))
                }
                Err(r) => {
                    let (counted, required) = awaiting(&f, r)?;
                    Ok((None, DestroyOutcome::ApprovalPending { counted, required }))
                }
            }
        }
        Some(intent) => {
            // Already committed: guard 1 refuses (the version is DestroyPending).
            let f = facts(
                ctx,
                read,
                intent.requester,
                &intent.approvers.keys().copied().collect::<BTreeSet<_>>(),
                reason,
                cooling_days,
                now_upper,
            );
            match evaluate(DestroyPhase::Request, &f) {
                Err(r) => Err(AdminRefusal::Guard(r)),
                Ok(()) => Err(AdminRefusal::StateConflict("destruction already committed")),
            }
        }
    }
}

fn approve(
    ctx: &AdminContext,
    read: &DestroyRead,
    reason: DestroyReason,
    cooling_days: u32,
) -> Decision {
    let required = required_approvals(read.destroy_approvals);
    let Some(intent) = read
        .record
        .destroy
        .as_ref()
        .filter(|i| i.stage == DestroyStage::AwaitingApprovals)
    else {
        return Err(AdminRefusal::StateConflict(
            "no destruction request awaiting approvals",
        ));
    };
    let now = &ctx.entry.now;
    let mut counted = counting(intent, now);
    let size = |s: &BTreeSet<PrincipalId>| u32::try_from(s.len()).unwrap_or(u32::MAX);
    match check_approver(intent, ctx.principal, reason, cooling_days, now) {
        Err(ApprovalFault::SelfApproval) => Err(AdminRefusal::ApprovalSelf),
        Err(ApprovalFault::OtherRequest) => Err(AdminRefusal::StateConflict(
            "the approval does not match the request awaiting approvals",
        )),
        Ok(ApproverCheck::Duplicate) => Ok((
            None,
            DestroyOutcome::Approved {
                counted: size(&counted),
                required,
                added: false,
            },
        )),
        Ok(ApproverCheck::Add | ApproverCheck::Refresh) => {
            // `approved_at` is the earliest the approval can have been: the entry's trusted-time lower bound.
            let approved_at = now.lower();
            if approval_counts(approved_at, now) {
                counted.insert(ctx.principal);
            }
            Ok((
                Some(DestroyStep::Approve {
                    approver: ctx.principal,
                    approved_at,
                }),
                DestroyOutcome::Approved {
                    counted: size(&counted),
                    required,
                    added: true,
                },
            ))
        }
    }
}

fn cancel(ctx: &AdminContext, read: &DestroyRead) -> Decision {
    let rec = &read.record;
    match rec.destroy.as_ref() {
        None => Err(AdminRefusal::StateConflict("no destruction to cancel")),
        Some(i) => match i.stage {
            DestroyStage::AwaitingApprovals => Ok((
                Some(DestroyStep::Cancel),
                DestroyOutcome::Cancelled { state: rec.state },
            )),
            DestroyStage::Cooling {
                prior,
                requested_at,
            } => {
                // SEAM-22 INV-KMS-19: (§3.7) cancellable within the cooling period; refused once trusted
                // time has certainly passed its end (an end that overflows never passes).
                if cooling_end(requested_at, i.cooling_days)
                    .is_some_and(|end| ctx.entry.now.definitely_reached(end))
                {
                    return Err(AdminRefusal::StateConflict("the cooling period has ended"));
                }
                Ok((
                    Some(DestroyStep::Cancel),
                    DestroyOutcome::Cancelled { state: prior },
                ))
            }
        },
    }
}

fn complete(ctx: &AdminContext, read: &DestroyRead) -> Decision {
    let rec = &read.record;
    let (intent, requested_at) = match rec.destroy.as_ref() {
        Some(i) => match i.stage {
            DestroyStage::Cooling { requested_at, .. } => (i, requested_at),
            // Not committed: guard 1 (the version is still Retired or Revoked).
            DestroyStage::AwaitingApprovals => {
                return Err(AdminRefusal::Guard(DestroyRefusal::VersionState(rec.state)));
            }
        },
        // No destruction in progress (never requested, cancelled or already destroyed): guard 1.
        None => return Err(AdminRefusal::Guard(DestroyRefusal::VersionState(rec.state))),
    };
    // SEAM-22 INV-KMS-19: (§3.19 expires_at, §3.20 guard 5) the approvals that counted at the commit were frozen into
    // the Cooling intent and count here without expiry: an approval expires after 24 h while the request awaits
    // approvals, but the cooling period lasts at least a day, so expiry applied here would make every completion
    // fail. Guard 5 still re-reads the policy's current `destroy_approvals`.
    let frozen: BTreeSet<PrincipalId> = intent.approvers.keys().copied().collect();
    let f = facts(
        ctx,
        read,
        intent.requester,
        &frozen,
        DestroyReason::Stated(intent.reason),
        intent.cooling_days,
        requested_at,
    );
    // SEAM-22 INV-KMS-19: the guards are re-evaluated when the cooling period ends and again in the provider destroy,
    // immediately before the material is replaced.
    evaluate(DestroyPhase::CoolingEnded, &f).map_err(AdminRefusal::Guard)?;
    let KeyMaterialRef::Software { blob } = &rec.material else {
        return Err(AdminRefusal::Store(StoreError::Unsupported(
            "provider-held material: ProviderOperation::Destroy (CP-022), a later slice",
        )));
    };
    evaluate(DestroyPhase::ProviderDestroy, &f).map_err(AdminRefusal::Guard)?;
    // Not proven yet: `handle_destroy` upgrades this only through `Store::prove_erased` (compaction, then a raw scan
    // of the store file for every logged seal nonce).
    let erasure = ErasureState::PendingCompaction {
        kms_backup_ids: rec.backup_coverage.into_iter().collect(),
    };
    Ok((
        Some(DestroyStep::Complete),
        DestroyOutcome::Destroyed {
            commitment: destroy_commitment(&rec.key, blob),
            erasure,
        },
    ))
}
