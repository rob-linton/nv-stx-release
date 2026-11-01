//! Lease decisions at apply time (SEAM-22 §3.10, 0.2): [`decide_lease`], the pure, deterministic check every KMS
//! member runs when it applies an `IssueLease` log entry.
//!
//! The leader proposes; each member decides at the entry's log position from the replicated state ([`StateView`])
//! and the proposal alone. Nothing here reads a clock, draws randomness or does I/O, so the same log yields the same
//! decisions on every member (CT-KMS-06), and a minority or deposed leader, which cannot commit, cannot grant
//! (SEAM-22 INV-KMS-05). Time enters only as the leader's `QualifiedNow` interval in the proposal, and is used only
//! on the side that denies or shortens.
//!
//! Rows decided here (in table order, first refusal returned): 1, 2 (expiry), 2a, 3, 4, 5, 6, 8, 9 and 12. Rows 2
//! (signature, audience, SPKI), 2b, 7, 10, 11 and 13 are decided at the session, by consensus or by the leader.
//! Kinds: [`LeaseKind::Acquire`] and [`LeaseKind::Renew`] (slice 1, SEAM-22 0.2), [`LeaseKind::DekBatch`] (slice 2,
//! 0.3) and [`LeaseKind::Unwrap`] (slice 3, 0.4: whole-entry rows, then per-item checks); `Rewrap` follows.

use std::collections::BTreeSet;

use aws_lc_rs::digest;
use nv_stx_kms_proto::envelope::{KEY_CONTEXT_LEN, KeyContext, WrappedDek, derive_wrap_context};
use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::{AuthorityStamp, KeySelector, KeyTransportReport};
use nv_stx_kms_proto::registry::{
    KeyOps, KeyPurpose, KeyStatus, KmsClientRole, ReleaseMode, TransportProfile, role_may_request,
};
use nv_stx_kms_proto::wrap_context::WrapContext;
use nv_stx_locks::{QualifiedNow, UnixMillis};
use nv_stx_types::canon::Cbe;
use nv_stx_types::generation::{InstanceGeneration, KeyPolicyGeneration};
use nv_stx_types::id::{
    AdmissionId, BucketEncryptionProfileId, InstanceId, KeyAuthorityId, KeyId, KeyRequestId,
    LeaseId, NodeId, RecordId, SecurityDomainId,
};
use nv_stx_types::profile::ProfileRef;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceRole;

/// Authority-wide revocation sequence (SEAM-22 §3.11; a KMS-private scalar, SEAM-02 §3.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RevocationSeq(pub u64);

/// Index of a K1 audit record (SEAM-22 §3.23; a KMS-private scalar, SEAM-02 §3.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuditIndex(pub u64);

/// Namespace key-domain state (SEAM-22 §3.8).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DomainState {
    /// Leases may be granted.
    Active = 1,
    /// Namespace suspended: no new leases.
    Suspended = 2,
    /// Namespace being deleted: no new leases.
    Deleting = 3,
    /// Restore in progress (see [`RestorePhase`]).
    Restoring = 4,
    /// Deleted; IDs never reused.
    Tombstoned = 5,
}

/// Phase of a `Restoring` domain (SEAM-22 §3.8).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RestorePhase {
    /// Only restore-scoped staging leases.
    Staging = 1,
    /// No leases at all.
    Promoting = 2,
}

/// Key-version state (SEAM-22 §3.7).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyVersionState {
    /// Every operation.
    Active = 1,
    /// Read-class operations only.
    DecryptOnly = 2,
    /// No lease.
    Retired = 3,
    /// No lease (`KEY_REVOKED`).
    Revoked = 4,
    /// No lease.
    DestroyPending = 5,
    /// Tombstone.
    Destroyed = 6,
}

/// The K1 audit family's reserve tier (SEAM-18 §3.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditReserveTier {
    /// More than 25 % free.
    Normal,
    /// At most 25 % free: admitted, alerted.
    Warn,
    /// At most 10 % free: new audited mutations refused.
    MutationFloor,
    /// At most 2 % free: only recovery actions.
    RecoveryFloor,
}

/// Lease bookkeeping state (SEAM-22 §3.10).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeaseState {
    /// Live.
    Active = 1,
    /// Released by the client.
    Released = 2,
    /// Revoked by the authority.
    Revoked = 3,
    /// Past its bound.
    Expired = 4,
}

/// Who a lease is for: the admitted identity of the session (SEAM-22 §3.10 `Recipient`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Recipient {
    /// The card.
    pub node_id: NodeId,
    /// The SEAM-02 role the admission decision binds.
    pub admitted_role: ServiceRole,
    /// The key role declared at HELLO (SEAM-15 §3.4).
    pub role: KmsClientRole,
    /// The service instance.
    pub instance_id: InstanceId,
    /// Its fencing generation.
    pub instance_generation: InstanceGeneration,
    /// The admission decision the session rests on.
    pub admission_id: AdmissionId,
    /// SHA-256 of the client certificate's SPKI.
    pub client_spki_sha256: [u8; 32],
}

/// Facts fixed at HELLO and re-verified on certificate or admission change (SEAM-22 §3.10 `SessionFacts`; the
/// row 2b fields `node_mode` and `development_epoch` are decided at the session and are not read here).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFacts {
    /// The admitted recipient.
    pub recipient: Recipient,
    /// SEAM-13 admission decision `not_after_ms`.
    pub admission_expires: UnixMillis,
    /// Earliest expiry of the evidence and collateral the admission rests on (row 9).
    pub evidence_expires: UnixMillis,
    /// Verifier feed generation at HELLO.
    pub admission_feed_generation: u64,
    /// The session's namespace scope (SEAM-15 OD-KEY-06 (a)).
    pub scope: NamespaceScope,
    /// The negotiated transport, as observed by this member (SEAM-15 §3.19).
    pub transport: KeyTransportReport,
}

/// What an `IssueLease` entry asks for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LeaseKind {
    /// A new lease with the proposal's `lease_id`.
    Acquire,
    /// Renewal of the lease `lease_id`.
    Renew,
    /// A pool batch (SEAM-22 §3.10 "Pool batches", 0.3): generated and wrapped by the leader before proposing, under
    /// the `Exact` version selected; the plaintext DEKs never enter the log.
    DekBatch {
        /// DEKs in the batch, `1..=min(256, pool.max_batch)`.
        count: u16,
        /// The bucket encryption profile the batch's wrap contexts bind (one BEP per pool).
        bep: BucketEncryptionProfileId,
        /// The record encryption suite code (`ReprTag.code`, SEAM-02 §3.11) the wrap contexts bind.
        suite_code: u16,
        /// SHA-256(`count` u16 ‖ for each item: length u16 ‖ `wrapped_dek_value`), computed by the leader.
        wrapped_digest: [u8; 32],
    },
    /// A remote unwrap (SEAM-22 §3.10 "Remote unwrap", 0.4; SEAM-15 `UnwrapDeks`): the items in request order. The
    /// proposal's `selector`, `requested_ttl_ms` and `lease_id` are not read for this kind.
    Unwrap {
        /// `1..=64` items (SEAM-15 §3.24).
        items: Vec<UnwrapItem>,
    },
}

/// One `UnwrapDeks` item as the client sent it (SEAM-15 §3.13). Nothing in it is trusted: every field is checked
/// against the KMS's own records before a grant (SEAM-22 §3.10 per-item checks). Its size is bounded by the frame
/// `max_body` and by the strict envelope decoders.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UnwrapItem {
    /// The bucket encryption profile the client names.
    pub bep: BucketEncryptionProfileId,
    /// The record's KEY_CONTEXT value (SEAM-15 §3.7.1).
    pub key_context: [u8; KEY_CONTEXT_LEN],
    /// The record's WRAPPED_DEK value (SEAM-15 §3.7.4).
    pub wrapped_dek_value: Vec<u8>,
    /// The record the DEK belongs to (carried for the K1 record).
    pub record_id: RecordId,
}

/// Projection of a `BucketEncryptionProfile` (SEAM-02 §3.10) that pool batches and unwraps are checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BepView {
    /// The security domain the profile is bound to.
    pub security_domain: SecurityDomainId,
    /// Its record encryption suite code (`ReprTag.code`).
    pub suite_code: u16,
    /// Its record encryption suite version (`ReprTag.version`), bound by `WrapContext v1` (SEAM-22 0.4).
    pub suite_version: u16,
}

/// The largest batch any policy may allow (SEAM-15 `IssueDekBatch`, count ≤ 256).
pub const MAX_DEK_BATCH: u16 = 256;

/// The most items one `UnwrapDeks` request may carry (SEAM-15 §3.24).
pub const MAX_UNWRAP_ITEMS: usize = 64;

/// Encryption suite code `none` (SEAM-02 §3.11): such a bucket never receives payload keys.
pub const SUITE_NONE: u16 = 0x0201;
/// Code 0x0000 is invalid in every representation family (SEAM-02 §3.11).
pub const SUITE_INVALID: u16 = 0x0000;

/// The `IssueLease` log-entry payload (SEAM-22 §3.10 `LeaseProposal`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseProposal {
    /// Client request identity.
    pub request_id: KeyRequestId,
    /// Digest of the request body; used by `RequestDedup`, not by [`decide_lease`].
    pub body_digest: [u8; 32],
    /// `Acquire`: a fresh ID drawn by the leader through the kernel route (SEAM-22 OD-KMS-27, closed: the
    /// nv-stx-kernel allocation API, SEAM-01 §3.5; this crate mints nothing); `Renew`: the lease renewed.
    pub lease_id: LeaseId,
    /// The session the request arrived on.
    pub session: SessionFacts,
    /// Acquire or renew.
    pub kind: LeaseKind,
    /// The key domain asked for.
    pub domain: KeyDomain,
    /// Which version.
    pub selector: KeySelector,
    /// Operations asked for.
    pub ops: KeyOps,
    /// Release mode asked for.
    pub mode: ReleaseMode,
    /// Requested lifetime.
    pub requested_ttl_ms: u32,
    /// The leader's qualified time at receipt (SEAM-06): only denies or shortens.
    pub leader_received_at: QualifiedNow,
}

/// Projection of a `NamespaceKeyDomainRecord` (SEAM-22 §3.8) that [`decide_lease`] reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainView {
    /// Domain state.
    pub state: DomainState,
    /// Restore phase, present only while `Restoring`.
    pub restore_phase: Option<RestorePhase>,
    /// The namespace's security domains.
    pub security_domains: BTreeSet<SecurityDomainId>,
    /// Transport profile the namespace requires.
    pub required_transport: ProfileRef,
}

/// Projection of a `KeyPolicyRecord` (SEAM-22 §3.9) that [`decide_lease`] reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyView {
    /// Policy generation.
    pub policy_generation: KeyPolicyGeneration,
    /// Client roles allowed, each with the operations it may request.
    pub allowed_roles: Vec<(KmsClientRole, KeyOps)>,
    /// Release modes allowed.
    pub modes: Vec<ReleaseMode>,
    /// Whether the working key may leave custody (mode 1).
    pub export_permitted: bool,
    /// Longest lease.
    pub max_ttl_ms: u32,
    /// Transport profile the policy requires.
    pub required_transport: ProfileRef,
    /// `pool.max_batch` (mode 2 only).
    pub pool_max_batch: u16,
}

/// Projection of a `KeyVersionRecord` (SEAM-22 §3.7) that [`decide_lease`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionView {
    /// The version's reference.
    pub key: KeyRef,
    /// Its state.
    pub state: KeyVersionState,
    /// Whether it may be leased as a working key.
    pub export_permitted: bool,
}

/// DEK-batch bookkeeping (SEAM-22 §3.10); `None` for the kinds of this slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolInfo {
    /// DEKs in the batch.
    pub count: u16,
    /// Digest of the wrapped DEKs.
    pub wrapped_digest: [u8; 32],
}

/// A granted lease (SEAM-22 §3.10 `LeaseRecord`, struct 0x2220).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRecord {
    /// Stable across renewals.
    pub lease_id: LeaseId,
    /// The key version leased.
    pub key: KeyRef,
    /// Operations granted.
    pub ops: KeyOps,
    /// Release mode.
    pub mode: ReleaseMode,
    /// Recipient evidence.
    pub recipient: Recipient,
    /// The request that produced it.
    pub request_id: KeyRequestId,
    /// The entry that granted (or last renewed) it.
    pub issued: AuthorityStamp,
    /// The leader's interval at that entry; bookkeeping only, never extends the lease.
    pub issued_at: QualifiedNow,
    /// Lifetime from `issued_at`.
    pub ttl_ms: u32,
    /// Renewals so far.
    pub renewals: u32,
    /// Bookkeeping state.
    pub state: LeaseState,
    /// Revocation sequence at issue.
    pub revocation_seq_at_issue: RevocationSeq,
    /// Key-policy generation at issue.
    pub policy_generation: KeyPolicyGeneration,
    /// SHA-256 of the `KeyTransportReport v1` bytes (SEAM-15 §3.19).
    pub transport_digest: [u8; 32],
    /// DEK-batch bookkeeping.
    pub pool: Option<PoolInfo>,
    /// The K1 audit record written by the same entry.
    pub audit: AuditIndex,
}

/// Read-only view of the applied state at the entry's log position (SEAM-22 §3.10 `StateView`).
pub trait StateView {
    /// This authority.
    fn authority_id(&self) -> KeyAuthorityId;
    /// The applying entry's stamp and its K1 audit index.
    fn applying(&self) -> (AuthorityStamp, AuditIndex);
    /// Current revocation sequence.
    fn revocation_seq(&self) -> RevocationSeq;
    /// K1 audit reserve tier.
    fn audit_tier(&self) -> AuditReserveTier;
    /// Whether the admission is in `AdmissionFloor` (family 0x31).
    fn admission_floored(&self, admission: AdmissionId) -> bool;
    /// Until when the verifier feed counts as fresh (last ingest + `max_feed_staleness`); `None` = stale.
    fn admission_feed_valid_until(&self) -> Option<UnixMillis>;
    /// The namespace's key domain.
    fn domain(&self, scope: &NamespaceScope) -> Option<DomainView>;
    /// The key policy of (namespace, security domain, purpose).
    fn policy(&self, domain: &KeyDomain) -> Option<PolicyView>;
    /// The current `Active` version of a key domain.
    fn current_version(&self, domain: &KeyDomain) -> Option<VersionView>;
    /// A key version, looked up **only within `scope`** (row 6: no cross-namespace disclosure).
    fn version(
        &self,
        scope: &NamespaceScope,
        key_id: KeyId,
        version: KeyVersion,
    ) -> Option<VersionView>;
    /// A lease of `scope`.
    fn lease(&self, scope: &NamespaceScope, lease_id: LeaseId) -> Option<LeaseRecord>;
    /// Whether the recipient's instance is assigned to the namespace (agent descriptor).
    fn instance_assigned(&self, scope: &NamespaceScope, recipient: &Recipient) -> bool;
    /// The LB's configured ingress purposes for the namespace (SEAM-15 §3.20).
    fn lb_configured(&self, scope: &NamespaceScope) -> Vec<KeyPurpose>;
    /// Whether the recipient is the admitted target of the namespace's restore (SEAM-24 V6).
    fn is_restore_target(&self, scope: &NamespaceScope, recipient: &Recipient) -> bool;
    /// A bucket encryption profile, looked up **only within `scope`** (row 5 for pool batches).
    fn bep(&self, scope: &NamespaceScope, bep: BucketEncryptionProfileId) -> Option<BepView>;
}

/// The step that refused (SEAM-22 §3.10 row numbers in the variant docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenyRow {
    /// Malformed proposal (before the rows).
    Proposal,
    /// Renewal of an unknown, foreign or possibly expired lease, or with changed fields.
    Renewal,
    /// Row 1: transport profile.
    Transport,
    /// Row 2: admission expired (re-checked at apply).
    AdmissionExpiry,
    /// Row 2a: admission floored or verifier feed stale.
    AdmissionFloor,
    /// Row 3: domain state.
    DomainState,
    /// Row 4: client role.
    Role,
    /// Row 5: security domain.
    Namespace,
    /// Row 6: key version.
    KeyVersion,
    /// Row 8: release mode.
    Mode,
    /// Row 9: the clamp left no lease time.
    Ttl,
    /// Row 12: K1 audit reserve.
    AuditReserve,
    /// Pool batch count outside `1..=min(256, pool.max_batch)`.
    PoolBatch,
}

/// Why a proposal was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DenyDetail {
    /// The step that refused.
    pub row: DenyRow,
    /// The SEAM-20 code carried in the `ErrorStatus`, where one applies (row 12).
    pub code: Option<&'static str>,
}

/// The apply-time result (SEAM-22 §3.10 `LeaseDecision`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseDecision {
    /// Granted: the record to commit and the client's renewal point.
    Granted {
        /// The lease record written by the entry (boxed: it is much larger than a refusal).
        record: Box<LeaseRecord>,
        /// Row 9 `renew_after`.
        renew_after_ms: u32,
    },
    /// Refused.
    Denied(KeyStatus, DenyDetail),
    /// A remote unwrap that passed every whole-entry check (SEAM-22 §3.10 "Remote unwrap", 0.4): one outcome per item,
    /// in request order. No lease record is written; one K1 record in the entry covers every item.
    Unwrapped {
        /// Per-item outcomes.
        items: Vec<Result<UnwrapGrant, UnwrapRefusal>>,
        /// The entry's authority stamp.
        issued: AuthorityStamp,
        /// The entry's K1 audit index.
        audit: AuditIndex,
    },
}

/// A granted unwrap item: the member answering the client unwraps the DEK under `key` with `wrap_context` as its
/// context after commit (row 13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwrapGrant {
    /// The wrapping version's reference, from the KMS's own version record (never the client's bytes).
    pub key: KeyRef,
    /// The context derived from KMS-held facts and the item's envelope.
    pub wrap_context: WrapContext,
    /// The item's record.
    pub record_id: RecordId,
}

/// The per-item check that refused (SEAM-22 §3.10 per-item checks (a)-(h)). For the K1 record and tests only: the
/// client receives only the [`KeyStatus`], so an outcome never says more than the status does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnwrapStep {
    /// (a) KEY_CONTEXT does not decode.
    KeyContext,
    /// (b) KEY_CONTEXT names another BEP than the item.
    Bep,
    /// (c) KEY_CONTEXT names another purpose than the request domain.
    Purpose,
    /// (d) KEY_CONTEXT names another key authority.
    Authority,
    /// (e) The BEP is missing in the namespace, bound to another security domain, or has a `none`/invalid suite.
    Profile,
    /// (f) WRAPPED_DEK does not decode.
    WrappedDek,
    /// (f) WRAPPED_DEK's release mode is not `prewrapped-pool`.
    ReleaseMode,
    /// (g) The wrapping version is missing in the namespace, foreign to the domain, or in a refusing state.
    KeyVersion,
    /// (h) `WrapContext v1` cannot be derived.
    WrapContext,
}

/// Why one unwrap item was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnwrapRefusal {
    /// The status the client receives for this item.
    pub status: KeyStatus,
    /// The check that refused.
    pub step: UnwrapStep,
}

type Refusal = (KeyStatus, DenyDetail);

const fn refuse(status: KeyStatus, row: DenyRow) -> Refusal {
    (status, DenyDetail { row, code: None })
}

/// Operations that need an `Active` version (SEAM-22 §3.7 table, first column).
const WRITE_CLASS: KeyOps = KeyOps::WRAP
    .union(KeyOps::SEAL)
    .union(KeyOps::MAC)
    .union(KeyOps::FINGERPRINT);

/// Decides an `IssueLease` entry at apply time (SEAM-22 §3.10). Pure: the same view and proposal give the same
/// decision on every member.
pub fn decide_lease<V: StateView + ?Sized>(view: &V, p: &LeaseProposal) -> LeaseDecision {
    match decide(view, p) {
        Ok(granted) => granted,
        Err((status, detail)) => LeaseDecision::Denied(status, detail),
    }
}

fn decide<V: StateView + ?Sized>(view: &V, p: &LeaseProposal) -> Result<LeaseDecision, Refusal> {
    let s = &p.session;
    let r = &s.recipient;
    let scope = s.scope;
    let purpose = p.domain.purpose();
    let t = &p.leader_received_at;

    // Malformed proposal (`requested_ttl_ms` is not read for a remote unwrap, which writes no lease).
    let unwrap = matches!(p.kind, LeaseKind::Unwrap { .. });
    if (!unwrap && p.requested_ttl_ms == 0) || p.ops.is_empty() || !purpose.ops().contains(p.ops) {
        return Err(refuse(KeyStatus::ProtocolViolation, DenyRow::Proposal));
    }
    if *p.domain.scope() != scope {
        // SEAM-22 INV-KMS-05: a session decides only for its own namespace scope.
        return Err(refuse(KeyStatus::NamespaceMismatch, DenyRow::Proposal));
    }
    if let LeaseKind::Unwrap { items } = &p.kind {
        // Remote unwrap shape (SEAM-22 §3.10 "Remote unwrap"): unwrap only, pool mode, 1..=64 items, and a purpose
        // bound to a security domain (BEP-bound envelopes); a namespace-wide purpose releases a working key instead.
        if p.ops != KeyOps::UNWRAP
            || p.mode != ReleaseMode::PrewrappedPool
            || items.is_empty()
            || items.len() > MAX_UNWRAP_ITEMS
            || purpose.is_namespace_wide()
        {
            return Err(refuse(KeyStatus::ProtocolViolation, DenyRow::Proposal));
        }
    }
    if let LeaseKind::DekBatch { count, .. } = &p.kind {
        let count = *count;
        // Pool batch shape (SEAM-22 §3.10 "Pool batches"): wrap only, pool mode, a version fixed by the leader.
        let exact = matches!(p.selector, KeySelector::Exact { .. });
        if p.ops != KeyOps::WRAP || p.mode != ReleaseMode::PrewrappedPool || !exact || count == 0 {
            return Err(refuse(KeyStatus::ProtocolViolation, DenyRow::Proposal));
        }
    }

    // Renewal resolution (SEAM-22 §3.10 "Renewal").
    let prior = match &p.kind {
        LeaseKind::Acquire | LeaseKind::DekBatch { .. } => {
            if view.lease(&scope, p.lease_id).is_some() {
                return Err(refuse(KeyStatus::ProtocolViolation, DenyRow::Proposal));
            }
            None
        }
        LeaseKind::Renew => Some(resolve_renewal(view, p)?),
        // A remote unwrap writes no lease, so its `lease_id` is not read.
        LeaseKind::Unwrap { .. } => None,
    };

    // Row 1: the session transport meets every profile the scope requires.
    let domain = view.domain(&scope);
    let policy = view.policy(&p.domain);
    let required = domain
        .iter()
        .map(|d| &d.required_transport)
        .chain(policy.iter().map(|pol| &pol.required_transport));
    for profile in required {
        // SEAM-22 INV-KMS-34: an unregistered required profile is refused before any key is issued.
        // SEAM-15 INV-KEY-15: a session below the required profile is refused.
        let tp = TransportProfile::parse(&format!("{}@{}", profile.id.as_str(), profile.version))
            .map_err(|_| refuse(KeyStatus::TransportProfileMismatch, DenyRow::Transport))?;
        s.transport
            .meets_profile(tp)
            .map_err(|_| refuse(KeyStatus::TransportProfileMismatch, DenyRow::Transport))?;
    }

    // Row 2: admission not expired at the leader's upper bound (uncertainty only denies).
    if t.possibly_reached(s.admission_expires) {
        return Err(refuse(KeyStatus::DeniedAdmission, DenyRow::AdmissionExpiry));
    }

    // Row 2a: a floored (revoked) admission or a stale feed stops every new grant.
    // SEAM-22 INV-KMS-06: a revocation committed earlier in the log denies every later grant.
    // SEAM-22 INV-KMS-39: nothing is issued to a recipient whose admission no longer stands.
    if view.admission_floored(r.admission_id) {
        return Err(refuse(KeyStatus::DeniedAdmission, DenyRow::AdmissionFloor));
    }
    match view.admission_feed_valid_until() {
        Some(until) if !t.possibly_reached(until) => {}
        _ => return Err(refuse(KeyStatus::DeniedAdmission, DenyRow::AdmissionFloor)),
    }

    // Row 3: domain Active, or a restore-scoped staging lease while Restoring/Staging.
    let domain = domain.ok_or(refuse(KeyStatus::NamespaceInactive, DenyRow::DomainState))?;
    let state_ok = match (domain.state, domain.restore_phase) {
        (DomainState::Active, _) => true,
        // A remote unwrap is a data-path grant, never a restore-staging lease (SEAM-22 §3.8).
        (DomainState::Restoring, Some(RestorePhase::Staging)) => {
            !unwrap
                && restore_staging_lease(r.role, purpose, p.ops)
                && view.is_restore_target(&scope, r)
        }
        _ => false,
    };
    if !state_ok {
        return Err(refuse(KeyStatus::NamespaceInactive, DenyRow::DomainState));
    }

    // Row 4: the declared role is permitted for the admitted role, by the SEAM-15 table and by the policy's
    // allowed_roles, and the instance is assigned to the namespace.
    // SEAM-15 INV-KEY-09: the LB never receives a storage purpose; the role table is enforced here authoritatively.
    let policy = policy.ok_or(refuse(KeyStatus::DeniedRole, DenyRow::Role))?;
    let role_ok = client_role_permitted(r.admitted_role, r.role)
        && role_may_request(r.role, purpose, p.ops, &view.lb_configured(&scope))
        && policy
            .allowed_roles
            .iter()
            .any(|(role, ops)| *role == r.role && ops.contains(p.ops))
        && view.instance_assigned(&scope, r);
    if !role_ok {
        return Err(refuse(KeyStatus::DeniedRole, DenyRow::Role));
    }

    // Row 5: the security domain belongs to the namespace (KeyDomain already ties None to namespace-wide purposes).
    if let Some(sd) = p.domain.security_domain()
        && !domain.security_domains.contains(&sd)
    {
        return Err(refuse(KeyStatus::NamespaceMismatch, DenyRow::Namespace));
    }
    // Row 5, pool batches: the BEP belongs to this namespace (another namespace's reads as missing) and to the domain.
    if let &LeaseKind::DekBatch {
        count,
        bep,
        suite_code,
        ..
    } = &p.kind
    {
        let profile = view
            .bep(&scope, bep)
            .ok_or(refuse(KeyStatus::NamespaceMismatch, DenyRow::Namespace))?;
        if Some(profile.security_domain) != p.domain.security_domain() {
            return Err(refuse(KeyStatus::NamespaceMismatch, DenyRow::Namespace));
        }
        // SEAM-15 INV-KEY-01: a `none` bucket (or an invalid suite) never receives payload keys, whatever the proposal
        // says (SEAM-02 INV-DM-13, INV-DM-14); checked before the suite comparison so a matching `none` is refused.
        if matches!(profile.suite_code, SUITE_NONE | SUITE_INVALID) {
            return Err(refuse(KeyStatus::EnvelopeInvalid, DenyRow::Namespace));
        }
        // SEAM-15 INV-KEY-14: every wrapped DEK binds the BEP and its suite; a batch for another suite is refused.
        if profile.suite_code != suite_code {
            return Err(refuse(KeyStatus::EnvelopeInvalid, DenyRow::Namespace));
        }
        if count > policy.pool_max_batch.min(MAX_DEK_BATCH) {
            return Err(refuse(KeyStatus::ProtocolViolation, DenyRow::PoolBatch));
        }
    }

    // A remote unwrap continues with rows 8, 9 (evidence term) and 12 for the entry, then rows 5-6 per item.
    if let LeaseKind::Unwrap { items } = &p.kind {
        return decide_unwrap(view, p, &policy, items);
    }

    // Row 6: the selected version, looked up only within this namespace (another namespace's key reads as missing).
    let version = match (&prior, p.selector) {
        (Some(lease), _) => view.version(&scope, *lease.key.key_id(), lease.key.version()),
        (None, KeySelector::CurrentForWrite) => view.current_version(&p.domain),
        (None, KeySelector::Exact { key_id, version }) => view.version(&scope, key_id, version),
    }
    .ok_or(refuse(KeyStatus::KeyUnavailable, DenyRow::KeyVersion))?;
    if *version.key.domain() != p.domain || *version.key.authority() != view.authority_id() {
        return Err(refuse(KeyStatus::NamespaceMismatch, DenyRow::KeyVersion));
    }
    let write = !p.ops.intersection(WRITE_CLASS).is_empty();
    match version.state {
        KeyVersionState::Active => {}
        KeyVersionState::DecryptOnly if !write => {}
        KeyVersionState::Revoked => {
            return Err(refuse(KeyStatus::KeyRevoked, DenyRow::KeyVersion));
        }
        _ => return Err(refuse(KeyStatus::KeyUnavailable, DenyRow::KeyVersion)),
    }

    // Row 8: the mode is allowed, and a working key leaves custody only when export is permitted.
    let export_ok = policy.export_permitted && version.export_permitted;
    if !policy.modes.contains(&p.mode) || (p.mode == ReleaseMode::LeasedWorkingKey && !export_ok) {
        return Err(refuse(KeyStatus::ModeNotPermitted, DenyRow::Mode));
    }

    // Row 9: the lease is clamped by admission, evidence and policy, measured from the upper bound.
    // SEAM-15 INV-KEY-29: a grant never outlives admission or policy.
    let upper = t.upper();
    let admission_left = upper.saturating_ms_until(s.admission_expires);
    let evidence_left = upper.saturating_ms_until(s.evidence_expires);
    if evidence_left == 0 {
        return Err(refuse(KeyStatus::DeniedAdmission, DenyRow::Ttl));
    }
    if policy.max_ttl_ms == 0 {
        return Err(refuse(KeyStatus::DeniedPolicy, DenyRow::Ttl));
    }
    let ttl_ms = [
        u64::from(p.requested_ttl_ms),
        u64::from(policy.max_ttl_ms),
        admission_left,
        evidence_left,
    ]
    .into_iter()
    .min()
    .and_then(|m| u32::try_from(m).ok())
    .unwrap_or(p.requested_ttl_ms);
    let renew_after_ms = renew_after(ttl_ms, r.node_id, p.lease_id);

    audit_reserve(view)?;

    // Grant.
    let renewals = match &prior {
        None => 0,
        Some(lease) => lease
            .renewals
            .checked_add(1)
            .ok_or(refuse(KeyStatus::ProtocolViolation, DenyRow::Renewal))?,
    };
    let (issued, audit) = view.applying();
    let mut transport_digest = [0u8; 32];
    transport_digest
        .copy_from_slice(digest::digest(&digest::SHA256, &s.transport.to_cbe_vec()).as_ref());
    Ok(LeaseDecision::Granted {
        record: Box::new(LeaseRecord {
            lease_id: p.lease_id,
            key: version.key,
            ops: p.ops,
            mode: p.mode,
            recipient: *r,
            request_id: p.request_id,
            issued,
            issued_at: *t,
            ttl_ms,
            renewals,
            state: LeaseState::Active,
            revocation_seq_at_issue: view.revocation_seq(),
            policy_generation: policy.policy_generation,
            transport_digest,
            pool: match &p.kind {
                &LeaseKind::DekBatch {
                    count,
                    wrapped_digest,
                    ..
                } => Some(PoolInfo {
                    count,
                    wrapped_digest,
                }),
                LeaseKind::Acquire | LeaseKind::Renew | LeaseKind::Unwrap { .. } => None,
            },
            audit,
        }),
        renew_after_ms,
    })
}

/// Row 12: the K1 record is written by this entry, so the audit reserve must admit a mutation.
fn audit_reserve<V: StateView + ?Sized>(view: &V) -> Result<(), Refusal> {
    if matches!(
        view.audit_tier(),
        AuditReserveTier::MutationFloor | AuditReserveTier::RecoveryFloor
    ) {
        return Err((
            KeyStatus::Unavailable,
            DenyDetail {
                row: DenyRow::AuditReserve,
                code: Some("TEL_AUDIT_RESERVE_FULL"),
            },
        ));
    }
    Ok(())
}

/// The rest of a remote unwrap after rows 1-5 (SEAM-22 §3.10 "Remote unwrap"): rows 8, 9 (evidence term only) and
/// 12 for the whole entry, then the per-item checks.
fn decide_unwrap<V: StateView + ?Sized>(
    view: &V,
    p: &LeaseProposal,
    policy: &PolicyView,
    items: &[UnwrapItem],
) -> Result<LeaseDecision, Refusal> {
    // Row 8: the policy admits pool mode (the shape already fixed the mode; no working key leaves custody).
    if !policy.modes.contains(&p.mode) {
        return Err(refuse(KeyStatus::ModeNotPermitted, DenyRow::Mode));
    }
    // Row 9: no lease to clamp, but no DEK is released on evidence possibly expired at the leader's upper bound.
    if p.leader_received_at
        .possibly_reached(p.session.evidence_expires)
    {
        return Err(refuse(KeyStatus::DeniedAdmission, DenyRow::Ttl));
    }
    audit_reserve(view)?;

    // SEAM-22 INV-KMS-05: every item is decided here, at apply, from the replicated state and the entry alone.
    let items = items
        .iter()
        .map(|item| decide_unwrap_item(view, p, item))
        .collect();
    let (issued, audit) = view.applying();
    Ok(LeaseDecision::Unwrapped {
        items,
        issued,
        audit,
    })
}

/// Per-item checks (a)-(h) of SEAM-22 §3.10 "Remote unwrap", in order.
fn decide_unwrap_item<V: StateView + ?Sized>(
    view: &V,
    p: &LeaseProposal,
    item: &UnwrapItem,
) -> Result<UnwrapGrant, UnwrapRefusal> {
    let deny = |status, step| UnwrapRefusal { status, step };
    let scope = p.session.scope;
    let authority = view.authority_id();

    // (a)-(d): the KEY_CONTEXT decodes and agrees with the item, the request domain and this authority.
    // SEAM-15 INV-KEY-10: a caller-supplied envelope is checked against namespace, domain and purpose before use.
    let kc = KeyContext::from_bytes(&item.key_context)
        .map_err(|_| deny(KeyStatus::EnvelopeInvalid, UnwrapStep::KeyContext))?;
    if kc.bep != item.bep {
        return Err(deny(KeyStatus::EnvelopeInvalid, UnwrapStep::Bep));
    }
    if kc.purpose != p.domain.purpose() {
        return Err(deny(KeyStatus::NamespaceMismatch, UnwrapStep::Purpose));
    }
    if kc.key_provider != authority {
        return Err(deny(KeyStatus::NamespaceMismatch, UnwrapStep::Authority));
    }

    // (e): the BEP, looked up only within this namespace (another namespace's reads as missing), in the request's
    // security domain, with a payload suite.
    let profile = view
        .bep(&scope, item.bep)
        .ok_or(deny(KeyStatus::NamespaceMismatch, UnwrapStep::Profile))?;
    if Some(profile.security_domain) != p.domain.security_domain() {
        return Err(deny(KeyStatus::NamespaceMismatch, UnwrapStep::Profile));
    }
    // SEAM-15 INV-KEY-01: a `none` bucket (or an invalid suite) never receives payload keys.
    if matches!(profile.suite_code, SUITE_NONE | SUITE_INVALID) {
        return Err(deny(KeyStatus::EnvelopeInvalid, UnwrapStep::Profile));
    }

    // (f): the WRAPPED_DEK decodes (unknown sub-TLVs refused, SEAM-15 §3.7.4) and needs the KMS (mode 2).
    let wd = WrappedDek::from_bytes(&item.wrapped_dek_value)
        .map_err(|_| deny(KeyStatus::EnvelopeInvalid, UnwrapStep::WrappedDek))?;
    if wd.release_mode != ReleaseMode::PrewrappedPool {
        return Err(deny(KeyStatus::ModeNotPermitted, UnwrapStep::ReleaseMode));
    }

    // (g): the wrapping version, looked up only within this namespace; the client's key ID is only a lookup handle.
    // SEAM-15 INV-KEY-10: another namespace's key is indistinguishable from a missing one (CT-KEY-09).
    let version = view
        .version(&scope, wd.key_id, wd.key_version)
        .ok_or(deny(KeyStatus::KeyUnavailable, UnwrapStep::KeyVersion))?;
    if *version.key.domain() != p.domain || *version.key.authority() != authority {
        return Err(deny(KeyStatus::NamespaceMismatch, UnwrapStep::KeyVersion));
    }
    match version.state {
        KeyVersionState::Active | KeyVersionState::DecryptOnly => {}
        KeyVersionState::Revoked => {
            return Err(deny(KeyStatus::KeyRevoked, UnwrapStep::KeyVersion));
        }
        _ => return Err(deny(KeyStatus::KeyUnavailable, UnwrapStep::KeyVersion)),
    }

    // (h): the context, from the KMS's own records (scope, the BEP's domain and suite) plus the checked envelope.
    // SEAM-15 INV-KEY-14: the suite and domain come from the BEP record, never from the client.
    let wrap_context = derive_wrap_context(
        scope,
        Some(profile.security_domain),
        profile.suite_code,
        profile.suite_version,
        &kc,
        &wd,
    )
    .map_err(|_| deny(KeyStatus::EnvelopeInvalid, UnwrapStep::WrapContext))?;
    Ok(UnwrapGrant {
        key: version.key,
        wrap_context,
        record_id: item.record_id,
    })
}

/// A renewal names an `Active` lease of this scope, held by this recipient, not possibly expired, for the same key,
/// ops and mode (SEAM-22 §3.10 "Renewal").
fn resolve_renewal<V: StateView + ?Sized>(
    view: &V,
    p: &LeaseProposal,
) -> Result<LeaseRecord, Refusal> {
    let r = &p.session.recipient;
    let lease = view
        .lease(&p.session.scope, p.lease_id)
        .filter(|l| l.state == LeaseState::Active)
        .filter(|l| {
            l.recipient.node_id == r.node_id
                && l.recipient.instance_id == r.instance_id
                && l.recipient.role == r.role
        })
        .ok_or(refuse(KeyStatus::LeaseUnknown, DenyRow::Renewal))?;
    // A pool lease is not renewed: its single-use DEKs end with it and a new batch replaces it (SEAM-22 §3.10).
    // SEAM-15 INV-KEY-13: each DEK is fresh and used once; extending a batch would stretch pre-drawn DEKs.
    if lease.pool.is_some() {
        return Err(refuse(KeyStatus::ProtocolViolation, DenyRow::Renewal));
    }
    // SEAM-15 INV-KEY-07: a timeout or uncertainty never extends a lease: possibly expired means refused.
    let earliest_end = lease
        .issued_at
        .lower()
        .checked_add_ms(u64::from(lease.ttl_ms));
    if earliest_end.is_some_and(|end| p.leader_received_at.possibly_reached(end)) {
        return Err(refuse(KeyStatus::LeaseUnknown, DenyRow::Renewal));
    }
    let same_key = *lease.key.domain() == p.domain
        && p.selector
            == KeySelector::Exact {
                key_id: *lease.key.key_id(),
                version: lease.key.version(),
            };
    if !same_key || lease.ops != p.ops || lease.mode != p.mode {
        return Err(refuse(KeyStatus::ProtocolViolation, DenyRow::Renewal));
    }
    Ok(lease)
}

/// SEAM-15 §3.4: the client roles each admitted SEAM-02 role may declare.
const fn client_role_permitted(admitted: ServiceRole, role: KmsClientRole) -> bool {
    matches!(
        (admitted, role),
        (
            ServiceRole::Storage,
            KmsClientRole::Storage | KmsClientRole::BackupWorker | KmsClientRole::AuditReader
        ) | (ServiceRole::Lb, KmsClientRole::Lb)
    )
}

/// SEAM-22 §3.8: the only leases a `Restoring`/`Staging` domain grants.
fn restore_staging_lease(role: KmsClientRole, purpose: KeyPurpose, ops: KeyOps) -> bool {
    match (role, purpose) {
        (KmsClientRole::BackupWorker, KeyPurpose::BackupWrap) => KeyOps::UNWRAP.contains(ops),
        (KmsClientRole::Storage, KeyPurpose::MetadataValue) => KeyOps::OPEN.contains(ops),
        _ => false,
    }
}

/// Row 9 jitter (SEAM-22 §3.10, 0.2): `x` = the first 8 bytes, big-endian, of
/// SHA-256(`"nvkms-renew-v1"` ‖ node_id ‖ lease_id); `renew_after = ⌊ttl × (5000 + ⌊2000·x / 2^64⌋) / 10000⌋`.
pub fn renew_after(ttl_ms: u32, node_id: NodeId, lease_id: LeaseId) -> u32 {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"nvkms-renew-v1");
    ctx.update(node_id.as_bytes());
    ctx.update(lease_id.as_bytes());
    let d = ctx.finish();
    let mut first = [0u8; 8];
    if let Some(prefix) = d.as_ref().get(..8) {
        first.copy_from_slice(prefix);
    }
    let x = u128::from(u64::from_be_bytes(first));
    // 2000 · x < 2^75 and ttl · 7000 < 2^45: no overflow in u128.
    let per_ten_thousand = 5000 + ((2000 * x) >> 64);
    let r = u128::from(ttl_ms) * per_ten_thousand / 10_000;
    u32::try_from(r).unwrap_or(ttl_ms)
}
