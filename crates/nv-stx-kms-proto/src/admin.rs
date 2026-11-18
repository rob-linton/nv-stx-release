//! `KmsAdmin` types relayed by the agent (SEAM-22 §3.1, §3.19, OD-KMS-01). Owned by SEAM-22; versioned separately
//! from this crate's SEAM-15 `SEAM_VERSION`.
//!
//! WP-D3-14 task 6 slice 3a: the §3.19 envelope ([`KmsAdminRequest`], [`KmsAdminResult`]) and the op `0x0225` body
//! ([`KeyDestructionBody`]), written by hand from `schemas/rpc/kms/v1/admin.proto` as `messages` is from session.proto.
//! WP-M0-20 task 4c slice 2c adds op `0x0201` ([`RegisterSecurityDomainBody`], [`RegisterSecurityDomainResult`]).
//! Every message implements [`Body`], so decoding is strict in the same way (`messages` module docs, steps 1-4): fields
//! in ascending order and singular, a body that re-encodes to the same bytes, then the field rules here in field order.
//! [`decode_request`] refuses a request above [`MAX_REQUEST`] bytes before it decodes anything.
//!
//! The agent relays these bytes and adds no authority (SEAM-17 §3.21.1). The `principal` field is the relay's
//! statement only: nv-stx-kms authorizes from `authorization_assertion` alone (§3.19; SEAM-14 §3.20.1), which
//! nv-stx-kms-core verifies (`admin::verify_admin_request`).
//!
//! **Code first, SEAM-22/SEAM-17 docs owed.** This module holds the smallest member-local unseal set of the SEAM-22
//! §3.14 officer ceremony (U2), the KMS role's end only: the agent relay, the SEAM-17 §3.21.1 service-control
//! channel (`schemas/rpc/mgmt/v1/service-control.proto`, its `Hello`/`HelloAck` launch proof and its
//! `KmsAdmin`/`KmsAdminResult` envelope) and the `nv-stx-runtime::supervisor` library do not exist yet. Until they
//! do, one [`KmsAdmin`] request and one [`UnsealProgress`] answer each travel as exactly one protobuf message per
//! `SOCK_SEQPACKET` packet of at most [`MAX_PACKET`] bytes, with no frame or header (SEAM-19 §3.7 packetization), on
//! the role's supervisor socket. Neither message is in a `.proto` schema yet, and the `KmsAdminAssertion` the KMS
//! must verify itself (SEAM-22 §3.16, INV-KMS-22) has no field here: the agent's `SO_PEERCRED` uid is the only
//! authentication of this stand-in.
//!
//! | Op | Code | Request | Answer |
//! |---|---|---|---|
//! | `GetMemberStatus` (the progress subset only) | `0x0120` | `KmsAdmin { op }` | [`UnsealProgress`] |
//! | `SubmitUnsealShare` | `0x0121` | `KmsAdmin { op, share }` | [`UnsealProgress`] |
//! | `AbortCeremony` | `0x0122` | `KmsAdmin { op }` | [`UnsealProgress`], `received = 0` |
//!
//! Bodies are checked and decoded as the `nvkms/1` bodies are ([`Body`]: field order, canonical re-encoding, field
//! rules). The share (`x ‖ y`) is wiped when the decoded message drops and never printed; an answer never echoes it.

use core::fmt;

use nv_stx_types::error::DomainError;
use nv_stx_types::id::{
    BucketEncryptionProfileId, ClusterId, CredentialId, KeyId, KmsApprovalId, KmsMemberId,
    NamespaceId, NodeId, PrincipalId, SecurityDomainId, TenantId,
};
use nv_stx_types::scope::NamespaceScope as DmNamespaceScope;
use zeroize::Zeroizing;

use crate::frame::FrameError;
use crate::keyref::KeyVersion;
pub use crate::messages::Body;
use crate::messages::NamespaceScope;

/// Version of `PLANS/architecture/seams/SEAM-22-kms-service.md` this module implements (SEAM-22 §5).
pub const ADMIN_SEAM_VERSION: &str = "1.0";

/// `KmsAdminRequest.admin_version` (§3.19: 1).
pub const ADMIN_VERSION: u32 = 1;
/// The op code of `RequestKeyDestruction` / `CancelKeyDestruction` (§3.19 op table).
pub const OP_KEY_DESTRUCTION: u32 = 0x0225;
/// The op code of `RevokeKey` (§3.19 op table; §3.7 "Revoke").
pub const OP_REVOKE_KEY: u32 = 0x0222;
/// The op code of `RetireKey` / `RecoverKey` / `ReinstateKey` (§3.19 op table; §3.7 "Retire"); this version carries the
/// retire step only ([`RETIRE_SUB_OP_RETIRE`]).
pub const OP_RETIRE_KEY: u32 = 0x0223;
/// The op code of `GenerateKey` / `RotateKey` (§3.19 op table; §3.7 "Generate / Rotate"); this version carries the
/// rotate step only ([`ROTATE_SUB_OP_ROTATE`]). With [`OP_KEY_DESTRUCTION`], [`OP_REVOKE_KEY`] and [`OP_GET_KEY`], the
/// ops this version carries.
pub const OP_ROTATE_KEY: u32 = 0x0220;
/// The op code of `EnsureKeyDomain` / `RegisterSecurityDomain` (§3.19 op table row 0x0201: namespace scope, the CP-023
/// service principal under a namespace key-policy grant or a key admin, OD-KMS-24 interim (a)); its body is
/// [`RegisterSecurityDomainBody`], its answer [`RegisterSecurityDomainResult`] (WP-M0-20 task 4c slice 2c).
pub const OP_REGISTER_SECURITY_DOMAIN: u32 = 0x0201;
/// The `ReprTag` code of the record encryption suite `none` (SEAM-02 §3.11): never a registered default.
pub const SUITE_NONE: u32 = 0x0201;
/// The op code of `ListKeys` / `GetKey` (§3.19 op table: namespace scope, key-admin, read-only, no state change), told
/// apart by `GetKeyBody.sub_op`: [`KEY_QUERY_GET`] (answered with [`GetKeyAnswer`]) or [`KEY_QUERY_LIST`] (answered
/// with [`ListKeysAnswer`]).
pub const OP_GET_KEY: u32 = 0x0228;
/// `GetKeyBody.sub_op` of `GetKey` (0, the field absent): one lineage and its versions.
pub const KEY_QUERY_GET: u32 = 0;
/// `GetKeyBody.sub_op` of `ListKeys`: the namespace's lineages after the cursor `key_id`.
pub const KEY_QUERY_LIST: u32 = 1;
/// The most lineages one [`ListKeysAnswer`] lists ([PROPOSED]): 64 entries of at most 42 bytes keep the answer below
/// [`MAX_OP_BODY`]; more are read in pages through `GetKeyBody.key_id` as the cursor.
pub const LIST_KEYS_MAX: usize = 64;
/// `RotateKeyBody.sub_op` of `RotateKey`: the lineage's next version becomes `Active`, the previous one `DecryptOnly`.
pub const ROTATE_SUB_OP_ROTATE: u32 = 1;
/// The most versions one [`GetKeyAnswer`] lists ([PROPOSED]): 128 entries of at most 15 bytes keep the answer far
/// below [`MAX_OP_BODY`]; a longer lineage is read in pages through `GetKeyBody.after_version`.
pub const GET_KEY_MAX_VERSIONS: usize = 128;
/// The largest request, refused before decoding ([PROPOSED]: the 8 KiB assertion cap, a 4 KiB body and the rest).
pub const MAX_REQUEST: usize = 16_384;
/// The largest `authorization_assertion` (SEAM-14 CDDL, [PROPOSED]).
pub const MAX_ASSERTION: usize = 8_192;
/// The largest `op_body`.
pub const MAX_OP_BODY: usize = 4_096;
/// The largest `trace_context`.
pub const MAX_TRACE_CONTEXT: usize = 256;
/// The most roles in `PrincipalContext`.
pub const MAX_ROLES: usize = 16;
/// The longest role name.
pub const MAX_ROLE_LEN: usize = 64;
/// The longest `KmsAdminResult.detail`.
pub const MAX_DETAIL: usize = 128;
/// `KeyDestructionBody.reason` for a billing reason (refused by guard 8, SEAM-22 INV-KMS-21).
pub const REASON_BILLING: u32 = 100;
/// `KeyDestructionBody.reason` for a licensing reason (refused by guard 8).
pub const REASON_LICENSING: u32 = 101;

const fn field(name: &'static str) -> FrameError {
    FrameError::Field(name)
}

fn ensure(ok: bool, name: &'static str) -> Result<(), FrameError> {
    if ok { Ok(()) } else { Err(field(name)) }
}

fn id16<T>(
    b: &[u8],
    parse: fn([u8; 16]) -> Result<T, DomainError>,
    name: &'static str,
) -> Result<T, FrameError> {
    let a: [u8; 16] = b.try_into().map_err(|_| field(name))?;
    parse(a).map_err(|_| field(name))
}

fn role_ok(r: &str) -> bool {
    (1..=MAX_ROLE_LEN).contains(&r.len())
        && r.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// `KmsAdminRequest` (§3.19).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct KmsAdminRequest {
    /// 1.
    #[prost(uint32, tag = "1")]
    pub admin_version: u32,
    /// 16 bytes, the idempotency key.
    #[prost(bytes = "vec", tag = "2")]
    pub request_id: Vec<u8>,
    /// The relay's statement of the principal (never an authorization).
    #[prost(message, optional, tag = "3")]
    pub principal: Option<PrincipalContext>,
    /// The SEAM-14 `KmsAdminAssertion` (COSE_Sign1).
    #[prost(bytes = "vec", tag = "4")]
    pub authorization_assertion: Vec<u8>,
    /// The scope.
    #[prost(oneof = "kms_admin_request::Scope", tags = "5, 6, 7")]
    pub scope: Option<kms_admin_request::Scope>,
    /// The §3.19 op code.
    #[prost(uint32, tag = "8")]
    pub op: u32,
    /// The op's body.
    #[prost(bytes = "vec", tag = "9")]
    pub op_body: Vec<u8>,
    /// 16 bytes when executing an approved request, else empty.
    #[prost(bytes = "vec", tag = "10")]
    pub approval_id: Vec<u8>,
    /// SEAM-18 trace context.
    #[prost(bytes = "vec", tag = "11")]
    pub trace_context: Vec<u8>,
}

/// `KmsAdminRequest.scope`.
pub mod kms_admin_request {
    /// The scope.
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum Scope {
        /// The fleet.
        #[prost(message, tag = "5")]
        Fleet(super::Fleet),
        /// One member: a 16-byte `KmsMemberId`.
        #[prost(bytes = "vec", tag = "6")]
        MemberId(Vec<u8>),
        /// One namespace.
        #[prost(message, tag = "7")]
        Namespace(crate::messages::NamespaceScope),
    }
}

/// `Fleet` (no fields).
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct Fleet {}

/// `PrincipalContext`: the relay's statement (admin.proto header).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PrincipalContext {
    /// 16-byte `PrincipalId`.
    #[prost(bytes = "vec", tag = "1")]
    pub principal_id: Vec<u8>,
    /// SEAM-14 role names.
    #[prost(string, repeated, tag = "2")]
    pub roles: Vec<String>,
    /// 16-byte session `CredentialId`.
    #[prost(bytes = "vec", tag = "3")]
    pub session_id: Vec<u8>,
    /// Node or cluster.
    #[prost(message, optional, tag = "4")]
    pub authority: Option<AuthorityScope>,
}

/// `AuthorityScope`: SEAM-02 §3.6 as `{kind, id}`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AuthorityScope {
    /// 1 node, 2 cluster.
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    /// 16-byte `NodeId` or `ClusterId`.
    #[prost(bytes = "vec", tag = "2")]
    pub id: Vec<u8>,
}

impl AuthorityScope {
    /// The SEAM-02 type.
    ///
    /// # Errors
    /// `Field("principal.authority")` for another kind (console included) or a bad ID.
    pub fn to_typed(&self) -> Result<nv_stx_types::principal::AuthorityScope, FrameError> {
        const N: &str = "principal.authority";
        match self.kind {
            1 => Ok(nv_stx_types::principal::AuthorityScope::Node(id16(
                &self.id,
                NodeId::from_bytes,
                N,
            )?)),
            2 => Ok(nv_stx_types::principal::AuthorityScope::Cluster(id16(
                &self.id,
                ClusterId::from_bytes,
                N,
            )?)),
            _ => Err(field(N)),
        }
    }
}

impl PrincipalContext {
    fn check(&self) -> Result<(), FrameError> {
        id16(
            &self.principal_id,
            PrincipalId::from_bytes,
            "principal.principal_id",
        )?;
        ensure(
            self.roles.len() <= MAX_ROLES && self.roles.iter().all(|r| role_ok(r)),
            "principal.roles",
        )?;
        id16(
            &self.session_id,
            CredentialId::from_bytes,
            "principal.session_id",
        )?;
        self.authority
            .as_ref()
            .ok_or(field("principal.authority"))?
            .to_typed()?;
        Ok(())
    }
}

/// What a request is scoped to, typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminScope {
    /// The fleet.
    Fleet,
    /// One member.
    Member(KmsMemberId),
    /// One namespace.
    Namespace(DmNamespaceScope),
}

impl KmsAdminRequest {
    /// The typed scope.
    ///
    /// # Errors
    /// `Field("scope")` when absent or holding a zero or wrong-length ID.
    pub fn scope_typed(&self) -> Result<AdminScope, FrameError> {
        use kms_admin_request::Scope;
        match &self.scope {
            None => Err(field("scope")),
            Some(Scope::Fleet(_)) => Ok(AdminScope::Fleet),
            Some(Scope::MemberId(m)) => Ok(AdminScope::Member(id16(
                m,
                KmsMemberId::from_bytes,
                "scope",
            )?)),
            Some(Scope::Namespace(ns)) => Ok(AdminScope::Namespace(DmNamespaceScope {
                tenant: id16(&ns.tenant_id, TenantId::from_bytes, "scope")?,
                namespace: id16(&ns.namespace_id, NamespaceId::from_bytes, "scope")?,
            })),
        }
    }

    /// The typed `approval_id`, `None` when absent.
    ///
    /// # Errors
    /// `Field("approval_id")` for a zero or wrong-length ID.
    pub fn approval_typed(&self) -> Result<Option<KmsApprovalId>, FrameError> {
        if self.approval_id.is_empty() {
            return Ok(None);
        }
        id16(&self.approval_id, KmsApprovalId::from_bytes, "approval_id").map(Some)
    }

    /// The op code as the 16-bit §3.19 value (the check refuses anything wider).
    pub fn op_code(&self) -> u16 {
        u16::try_from(self.op).unwrap_or(u16::MAX)
    }

    /// A namespace scope for the wire.
    pub fn namespace_scope(ns: &DmNamespaceScope) -> kms_admin_request::Scope {
        kms_admin_request::Scope::Namespace(NamespaceScope {
            tenant_id: ns.tenant.as_bytes().to_vec(),
            namespace_id: ns.namespace.as_bytes().to_vec(),
        })
    }
}

impl Body for KmsAdminRequest {
    fn check(&self) -> Result<(), FrameError> {
        // SEAM-22 INV-KMS-34: an unknown version, op or field is rejected before anything is issued
        ensure(self.admin_version == ADMIN_VERSION, "admin_version")?;
        id16(&self.request_id, Ok::<_, DomainError>, "request_id")?;
        ensure(self.request_id.iter().any(|b| *b != 0), "request_id")?;
        self.principal.as_ref().ok_or(field("principal"))?.check()?;
        ensure(
            (1..=MAX_ASSERTION).contains(&self.authorization_assertion.len()),
            "authorization_assertion",
        )?;
        self.scope_typed()?;
        if !matches!(
            self.op,
            OP_KEY_DESTRUCTION
                | OP_REVOKE_KEY
                | OP_RETIRE_KEY
                | OP_ROTATE_KEY
                | OP_GET_KEY
                | OP_REGISTER_SECURITY_DOMAIN
        ) {
            return Err(FrameError::Method(self.op));
        }
        ensure((1..=MAX_OP_BODY).contains(&self.op_body.len()), "op_body")?;
        self.approval_typed()?;
        ensure(
            self.trace_context.len() <= MAX_TRACE_CONTEXT,
            "trace_context",
        )?;
        Ok(())
    }
}

/// Decodes one request strictly, refusing one above [`MAX_REQUEST`] bytes before decoding.
///
/// # Errors
/// [`FrameError::Oversize`], then [`Body::decode_body`]'s refusals.
pub fn decode_request(b: &[u8]) -> Result<KmsAdminRequest, FrameError> {
    // SEAM-22 INV-KMS-34: a hard size bound before any allocation or parse
    if b.len() > MAX_REQUEST {
        return Err(FrameError::Oversize(
            u32::try_from(b.len()).unwrap_or(u32::MAX),
        ));
    }
    KmsAdminRequest::decode_body(b)
}

/// `KmsAdminResult` (§3.19).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct KmsAdminResult {
    /// 0 ok, 1 refused.
    #[prost(uint32, tag = "1")]
    pub status: u32,
    /// The op's outcome.
    #[prost(bytes = "vec", tag = "2")]
    pub body: Vec<u8>,
    /// The approval, if any.
    #[prost(bytes = "vec", tag = "3")]
    pub approval_id: Vec<u8>,
    /// The K1 audit index.
    #[prost(uint64, tag = "4")]
    pub audit_index: u64,
    /// The SEAM-20 code name on a refusal.
    #[prost(string, tag = "5")]
    pub detail: String,
}

/// `KmsAdminResult.status` on success.
pub const STATUS_OK: u32 = 0;
/// `KmsAdminResult.status` on a refusal.
pub const STATUS_REFUSED: u32 = 1;

impl Body for KmsAdminResult {
    fn check(&self) -> Result<(), FrameError> {
        ensure(matches!(self.status, STATUS_OK | STATUS_REFUSED), "status")?;
        ensure(self.body.len() <= MAX_OP_BODY, "body")?;
        if !self.approval_id.is_empty() {
            id16(&self.approval_id, KmsApprovalId::from_bytes, "approval_id")?;
        }
        ensure(self.detail.len() <= MAX_DETAIL, "detail")?;
        Ok(())
    }
}

/// The step of the op `0x0225` destruction walk (`KeyDestructionBody.sub_op`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestroySubOp {
    /// 1: `RequestKeyDestruction`.
    Request,
    /// 2: an approval of the exact request.
    Approve,
    /// 3: `CancelKeyDestruction`.
    Cancel,
    /// 4: completion after the cooling period.
    Complete,
}

impl DestroySubOp {
    /// The wire code.
    pub const fn code(self) -> u32 {
        match self {
            DestroySubOp::Request => 1,
            DestroySubOp::Approve => 2,
            DestroySubOp::Cancel => 3,
            DestroySubOp::Complete => 4,
        }
    }

    /// The step for a wire code.
    pub const fn from_code(c: u32) -> Option<Self> {
        match c {
            1 => Some(DestroySubOp::Request),
            2 => Some(DestroySubOp::Approve),
            3 => Some(DestroySubOp::Cancel),
            4 => Some(DestroySubOp::Complete),
            _ => None,
        }
    }
}

/// `GetMemberStatus` (SEAM-22 §3.16 op table); here it answers the unseal progress only.
pub const OP_GET_MEMBER_STATUS: u16 = 0x0120;
/// `SubmitUnsealShare` (SEAM-22 §3.16 op table).
pub const OP_SUBMIT_UNSEAL_SHARE: u16 = 0x0121;
/// `AbortCeremony` (SEAM-22 §3.16 op table).
pub const OP_ABORT_CEREMONY: u16 = 0x0122;

/// The largest supervisor-channel packet (SEAM-19 §3.7: ≤ 64 KiB).
pub const MAX_PACKET: usize = 64 * 1024;
/// The largest `share` field this codec accepts; the KMS checks the exact share length against its manifest.
pub const MAX_SHARE: usize = 64;
/// The largest Shamir threshold (SEAM-22 §3.14: `k ≤ n ≤ 16`).
pub const MAX_THRESHOLD: u32 = 16;

/// An op this module carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminOp {
    /// `0x0120`.
    GetMemberStatus,
    /// `0x0121`.
    SubmitUnsealShare,
    /// `0x0122`.
    AbortCeremony,
}

impl AdminOp {
    /// The SEAM-22 op code.
    pub const fn code(self) -> u16 {
        match self {
            AdminOp::GetMemberStatus => OP_GET_MEMBER_STATUS,
            AdminOp::SubmitUnsealShare => OP_SUBMIT_UNSEAL_SHARE,
            AdminOp::AbortCeremony => OP_ABORT_CEREMONY,
        }
    }

    /// The op of `code`, or `None` for one this module does not carry.
    pub fn from_code(code: u32) -> Option<AdminOp> {
        match u16::try_from(code).ok()? {
            OP_GET_MEMBER_STATUS => Some(AdminOp::GetMemberStatus),
            OP_SUBMIT_UNSEAL_SHARE => Some(AdminOp::SubmitUnsealShare),
            OP_ABORT_CEREMONY => Some(AdminOp::AbortCeremony),
            _ => None,
        }
    }
}

/// `KeyDestructionBody`: op `0x0225`'s `op_body`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct KeyDestructionBody {
    /// 16-byte `KeyId`.
    #[prost(bytes = "vec", tag = "1")]
    pub key_id: Vec<u8>,
    /// The version, non-zero.
    #[prost(uint64, tag = "2")]
    pub version: u64,
    /// [`DestroySubOp`] code.
    #[prost(uint32, tag = "3")]
    pub sub_op: u32,
    /// Request and Approve: a §3.11 reason code (1..7), [`REASON_BILLING`] or [`REASON_LICENSING`]; else 0.
    #[prost(uint32, tag = "4")]
    pub reason: u32,
    /// Request and Approve: the cooling period in days; else 0.
    #[prost(uint32, tag = "5")]
    pub cooling_days: u32,
}

impl KeyDestructionBody {
    /// The typed key.
    ///
    /// # Errors
    /// `Field("key_id")` or `Field("version")`.
    pub fn key(&self) -> Result<(KeyId, KeyVersion), FrameError> {
        Ok((
            id16(&self.key_id, KeyId::from_bytes, "key_id")?,
            KeyVersion::new(self.version).map_err(|_| field("version"))?,
        ))
    }

    /// The typed step.
    ///
    /// # Errors
    /// `Field("sub_op")`.
    pub fn sub_op_typed(&self) -> Result<DestroySubOp, FrameError> {
        DestroySubOp::from_code(self.sub_op).ok_or(field("sub_op"))
    }
}

impl Body for KeyDestructionBody {
    fn check(&self) -> Result<(), FrameError> {
        self.key()?;
        let step = self.sub_op_typed()?;
        let reason_known = (1..=7).contains(&self.reason)
            || matches!(self.reason, REASON_BILLING | REASON_LICENSING);
        match step {
            DestroySubOp::Request | DestroySubOp::Approve => ensure(reason_known, "reason"),
            // Cancel and Complete name only the version (SEAM-22 §3.19); a reason or a cooling period there is refused
            DestroySubOp::Cancel | DestroySubOp::Complete => {
                ensure(self.reason == 0, "reason")?;
                ensure(self.cooling_days == 0, "cooling_days")
            }
        }
    }
}

/// `RevokeKeyBody`: op `0x0222`'s `op_body` (SEAM-22 §3.7 "Revoke": `Active`/`DecryptOnly` → `Revoked`, no approval,
/// `RevocationSeq + 1`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RevokeKeyBody {
    /// 16-byte `KeyId`.
    #[prost(bytes = "vec", tag = "1")]
    pub key_id: Vec<u8>,
    /// The version, non-zero.
    #[prost(uint64, tag = "2")]
    pub version: u64,
    /// A §3.11 revocation reason code (1..7). Billing and licensing are no reason to revoke (SEAM-22 INV-KMS-21).
    #[prost(uint32, tag = "3")]
    pub reason: u32,
}

impl RevokeKeyBody {
    /// The typed key.
    ///
    /// # Errors
    /// `Field("key_id")` or `Field("version")`.
    pub fn key(&self) -> Result<(KeyId, KeyVersion), FrameError> {
        Ok((
            id16(&self.key_id, KeyId::from_bytes, "key_id")?,
            KeyVersion::new(self.version).map_err(|_| field("version"))?,
        ))
    }
}

impl Body for RevokeKeyBody {
    fn check(&self) -> Result<(), FrameError> {
        self.key()?;
        // SEAM-22 INV-KMS-21: billing or licence never revokes; only a §3.11 reason (1..7) is carried
        ensure((1..=7).contains(&self.reason), "reason")
    }
}

/// `RetireKeyBody.sub_op` of `RetireKey` (0, the field absent): the only step this version carries.
pub const RETIRE_SUB_OP_RETIRE: u32 = 0;

/// `RewrapCensus`: storage's census of one exact `KeyRef` (S4.3): how many records still have their current envelope
/// under the version, read in one MD snapshot.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RewrapCensus {
    /// Records whose current envelope (the newest `0x26` row, else the in-record `WRAPPED_DEK`) is under the version.
    #[prost(uint64, tag = "1")]
    pub outstanding: u64,
    /// The MD snapshot the census read, non-zero.
    #[prost(uint64, tag = "2")]
    pub snapshot_commit_ts: u64,
    /// Storage's qualified trusted time (Unix ms, the interval's lower bound) when it opened that snapshot, non-zero.
    #[prost(uint64, tag = "3")]
    pub census_at_ms: u64,
    /// The creation time (Unix ms) of the oldest `StagingLease` still open in the namespace at that snapshot; 0 when
    /// none was open. A PUT that took a DEK under the version before its lease ran out can still seal under it while
    /// its staging lease is open.
    #[prost(uint64, tag = "4")]
    pub oldest_open_staging_ms: u64,
    /// The same instant's qualified upper bound (Unix ms), at least `census_at_ms`: a read snapshot opened before the
    /// census may live until `MAX_SNAPSHOT_HOLD` after the census's latest possible time (S4.3 C2, R-S43C1-e).
    #[prost(uint64, tag = "5")]
    pub census_until_ms: u64,
}

/// `RetireKeyBody`: op `0x0223`'s `op_body` (SEAM-22 §3.7 "Retire": `DecryptOnly` → `Retired`; one other key admin's
/// approval unless the rewrap campaign is complete). Only [`RETIRE_SUB_OP_RETIRE`] is carried; `RecoverKey` and
/// `ReinstateKey` are refused. `census` absent means the campaign is not proven complete, never "nothing outstanding".
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RetireKeyBody {
    /// 16-byte `KeyId`.
    #[prost(bytes = "vec", tag = "1")]
    pub key_id: Vec<u8>,
    /// The version, non-zero.
    #[prost(uint64, tag = "2")]
    pub version: u64,
    /// [`RETIRE_SUB_OP_RETIRE`].
    #[prost(uint32, tag = "3")]
    pub sub_op: u32,
    /// Storage's census of `(key_id, version)`, bound to the request by the assertion's `op_digest`.
    #[prost(message, optional, tag = "4")]
    pub census: Option<RewrapCensus>,
}

impl RetireKeyBody {
    /// The typed key.
    ///
    /// # Errors
    /// `Field("key_id")` or `Field("version")`.
    pub fn key(&self) -> Result<(KeyId, KeyVersion), FrameError> {
        Ok((
            id16(&self.key_id, KeyId::from_bytes, "key_id")?,
            KeyVersion::new(self.version).map_err(|_| field("version"))?,
        ))
    }

    /// The census proves the campaign complete: present, read at a real snapshot and time, nothing outstanding.
    /// Whether it was read late enough after the version stopped issuing is the KMS's check
    /// ([`RewrapCensus::census_at_ms`], [`RewrapCensus::oldest_open_staging_ms`]).
    #[must_use]
    pub fn campaign_complete(&self) -> bool {
        self.census
            .as_ref()
            .is_some_and(|c| c.outstanding == 0 && census_timed(c))
    }
}

/// A census read at a real snapshot, at a real time, with an upper bound not below its lower one.
fn census_timed(c: &RewrapCensus) -> bool {
    c.snapshot_commit_ts != 0 && c.census_at_ms != 0 && c.census_until_ms >= c.census_at_ms
}

impl Body for RetireKeyBody {
    fn check(&self) -> Result<(), FrameError> {
        self.key()?;
        // SEAM-22 INV-KMS-34: an unknown step is refused before anything is issued
        ensure(self.sub_op == RETIRE_SUB_OP_RETIRE, "sub_op")?;
        // a census read at no snapshot or no time is malformed, not "incomplete"
        ensure(self.census.as_ref().is_none_or(census_timed), "census")
    }
}

/// `RotateKeyBody`: op `0x0220`'s `op_body` (SEAM-22 §3.7 "Generate / Rotate"; INV-KMS-20: the old version stays
/// readable as `DecryptOnly`). Only [`ROTATE_SUB_OP_ROTATE`] is carried; `GenerateKey` (a new lineage) is refused.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RotateKeyBody {
    /// 16-byte `KeyId` of the lineage.
    #[prost(bytes = "vec", tag = "1")]
    pub key_id: Vec<u8>,
    /// [`ROTATE_SUB_OP_ROTATE`].
    #[prost(uint32, tag = "2")]
    pub sub_op: u32,
}

impl RotateKeyBody {
    /// The typed lineage.
    ///
    /// # Errors
    /// `Field("key_id")`.
    pub fn key_id_typed(&self) -> Result<KeyId, FrameError> {
        id16(&self.key_id, KeyId::from_bytes, "key_id")
    }
}

impl Body for RotateKeyBody {
    fn check(&self) -> Result<(), FrameError> {
        self.key_id_typed()?;
        // SEAM-22 INV-KMS-34: an unknown step is refused before anything is issued
        ensure(self.sub_op == ROTATE_SUB_OP_ROTATE, "sub_op")
    }
}

/// `GetKeyBody`: op `0x0228`'s `op_body`.
///
/// - `GetKey` ([`KEY_QUERY_GET`]): one lineage of the request's namespace and its versions above `after_version`, at
///   most [`GET_KEY_MAX_VERSIONS`] of them.
/// - `ListKeys` ([`KEY_QUERY_LIST`]): the namespace's lineages in `KeyId` byte order after the cursor `key_id` (absent:
///   from the first), at most [`LIST_KEYS_MAX`] of them; `after_version` is absent.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetKeyBody {
    /// `GetKey`: the 16-byte `KeyId` of the lineage. `ListKeys`: the cursor, the last lineage of the previous page, or
    /// absent.
    #[prost(bytes = "vec", tag = "1")]
    pub key_id: Vec<u8>,
    /// `GetKey`: list the versions above this one (0 from the first, or the last version of the previous page).
    #[prost(uint64, tag = "2")]
    pub after_version: u64,
    /// [`KEY_QUERY_GET`] or [`KEY_QUERY_LIST`].
    #[prost(uint32, tag = "3")]
    pub sub_op: u32,
}

impl GetKeyBody {
    /// The typed lineage.
    ///
    /// # Errors
    /// `Field("key_id")`.
    pub fn key_id_typed(&self) -> Result<KeyId, FrameError> {
        id16(&self.key_id, KeyId::from_bytes, "key_id")
    }

    /// `ListKeys`' cursor: `None` from the first lineage.
    ///
    /// # Errors
    /// `Field("key_id")` for a present but zero or wrong-length ID.
    pub fn list_cursor(&self) -> Result<Option<KeyId>, FrameError> {
        if self.key_id.is_empty() {
            Ok(None)
        } else {
            self.key_id_typed().map(Some)
        }
    }
}

impl Body for GetKeyBody {
    fn check(&self) -> Result<(), FrameError> {
        match self.sub_op {
            KEY_QUERY_GET => self.key_id_typed().map(|_| ()),
            KEY_QUERY_LIST => {
                self.list_cursor()?;
                ensure(self.after_version == 0, "after_version")
            }
            // SEAM-22 INV-KMS-34: an unknown step is refused before anything is issued
            _ => Err(field("sub_op")),
        }
    }
}

/// One lineage in a [`ListKeysAnswer`]: its ID, its `Active` version and its next version, nothing of its material.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct KeySummary {
    /// 16-byte `KeyId`.
    #[prost(bytes = "vec", tag = "1")]
    pub key_id: Vec<u8>,
    /// The lineage's one `Active` version, 0 when it has none.
    #[prost(uint64, tag = "2")]
    pub current_active: u64,
    /// The next version the lineage will create.
    #[prost(uint64, tag = "3")]
    pub next_version: u64,
}

/// `ListKeysAnswer`: the `KmsAdminResult.body` of a successful op `0x0228` `ListKeys`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ListKeysAnswer {
    /// The lineages after the cursor, in `KeyId` byte order, at most [`LIST_KEYS_MAX`].
    #[prost(message, repeated, tag = "1")]
    pub keys: Vec<KeySummary>,
    /// More lineages follow the last one listed: ask again with it as the cursor.
    #[prost(bool, tag = "2")]
    pub more: bool,
}

impl Body for ListKeysAnswer {
    /// `keys` (field 1) is the one repeated field.
    const REPEATED: &'static [u32] = &[1];

    fn check(&self) -> Result<(), FrameError> {
        ensure(self.keys.len() <= LIST_KEYS_MAX, "keys")?;
        for k in &self.keys {
            id16(&k.key_id, KeyId::from_bytes, "keys")?;
            ensure(
                k.next_version >= 1 && k.current_active < k.next_version,
                "keys",
            )?;
        }
        let ascending = self
            .keys
            .iter()
            .zip(self.keys.iter().skip(1))
            .all(|(a, b)| a.key_id < b.key_id);
        ensure(ascending, "keys")
    }
}

/// One version in a [`GetKeyAnswer`]: its number and §3.7 state, nothing of its material.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct KeyVersionInfo {
    /// The version, non-zero.
    #[prost(uint64, tag = "1")]
    pub version: u64,
    /// The SEAM-22 §3.7 state code: 1 `Active`, 2 `DecryptOnly`, 3 `Retired`, 4 `Revoked`, 5 `DestroyPending`,
    /// 6 `Destroyed`.
    #[prost(uint32, tag = "2")]
    pub state: u32,
    /// When it stopped issuing (Unix ms, the KMS's qualified time of its `Active` → `DecryptOnly` transition); 0 when
    /// the KMS recorded none.
    #[prost(uint64, tag = "3")]
    pub decrypt_only_since_ms: u64,
}

/// `GetKeyAnswer`: the `KmsAdminResult.body` of a successful op `0x0228` `GetKey`. It carries version numbers and
/// states only: no material, wrap or provider reference.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetKeyAnswer {
    /// 16-byte `KeyId` of the lineage.
    #[prost(bytes = "vec", tag = "1")]
    pub key_id: Vec<u8>,
    /// The lineage's one `Active` version, 0 when it has none.
    #[prost(uint64, tag = "2")]
    pub current_active: u64,
    /// The next version the lineage will create (above every existing one).
    #[prost(uint64, tag = "3")]
    pub next_version: u64,
    /// The versions above the request's `after_version`, ascending, at most [`GET_KEY_MAX_VERSIONS`].
    #[prost(message, repeated, tag = "4")]
    pub versions: Vec<KeyVersionInfo>,
    /// More versions follow the last one listed: ask again with it as `after_version`.
    #[prost(bool, tag = "5")]
    pub more: bool,
}

impl Body for GetKeyAnswer {
    /// `versions` (field 4) is the one repeated field.
    const REPEATED: &'static [u32] = &[4];

    fn check(&self) -> Result<(), FrameError> {
        id16(&self.key_id, KeyId::from_bytes, "key_id")?;
        ensure(self.next_version >= 1, "next_version")?;
        ensure(self.current_active < self.next_version, "current_active")?;
        ensure(self.versions.len() <= GET_KEY_MAX_VERSIONS, "versions")?;
        let ascending = self
            .versions
            .iter()
            .zip(self.versions.iter().skip(1))
            .all(|(a, b)| a.version < b.version);
        ensure(
            ascending
                && self.versions.iter().all(|v| {
                    (1..self.next_version).contains(&v.version) && (1..=6).contains(&v.state)
                }),
            "versions",
        )
    }
}

/// `RegisterSecurityDomainBody`: op `0x0201`'s `op_body` (SEAM-22 §3.19 row 0x0201 `EnsureKeyDomain` /
/// `RegisterSecurityDomain`; WP-M0-20 task 4c slice 2c, XO rulings of 13 Nov 2026, option (B)).
///
/// One KMS state transaction: the namespace's key domain (idempotent), the security domain added to it if absent, the
/// suite recorded as that security domain's registered default, and, when `bep_id` is present, the BEP projection.
/// Without `bep_id` the KMS creates each bucket's BEP at its first lease, pinned to the registered default.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RegisterSecurityDomainBody {
    /// 16-byte SEAM-02 `SecurityDomainId`, non-zero, required.
    #[prost(bytes = "vec", tag = "1")]
    pub security_domain_id: Vec<u8>,
    /// 16-byte SEAM-02 `BucketEncryptionProfileId`, non-zero, or absent.
    #[prost(bytes = "vec", tag = "2")]
    pub bep_id: Vec<u8>,
    /// The record encryption suite (`ReprTag.code`): an encryption-family code, never `0x0000` or `none` (`0x0201`).
    #[prost(uint32, tag = "3")]
    pub suite_code: u32,
    /// The suite's version (`ReprTag.version`), at most `0xFFFF`.
    #[prost(uint32, tag = "4")]
    pub suite_version: u32,
}

impl RegisterSecurityDomainBody {
    /// The typed security domain.
    ///
    /// # Errors
    /// `Field("security_domain_id")` for an absent, zero or wrong-length ID.
    pub fn security_domain(&self) -> Result<SecurityDomainId, FrameError> {
        id16(
            &self.security_domain_id,
            SecurityDomainId::from_bytes,
            "security_domain_id",
        )
    }

    /// The typed BEP, `None` when absent.
    ///
    /// # Errors
    /// `Field("bep_id")` for a present but zero or wrong-length ID.
    pub fn bep(&self) -> Result<Option<BucketEncryptionProfileId>, FrameError> {
        if self.bep_id.is_empty() {
            return Ok(None);
        }
        id16(
            &self.bep_id,
            BucketEncryptionProfileId::from_bytes,
            "bep_id",
        )
        .map(Some)
    }

    /// The suite as `(code, version)`.
    ///
    /// # Errors
    /// `Field("suite_code")` for a code above `0xFFFF`, `0x0000`, `none` or outside the encryption family;
    /// `Field("suite_version")` for a version above `0xFFFF`.
    pub fn suite(&self) -> Result<(u16, u16), FrameError> {
        let code = u16::try_from(self.suite_code).map_err(|_| field("suite_code"))?;
        // SEAM-15 INV-KEY-01: `none` is never a registered default (a `none` bucket makes no key call); SEAM-02
        // INV-DM-14: 0x0000 is invalid in every family; a code of another family is no record encryption suite
        let encryption_family = code >> 8 == 0x02 && code != 0x0200;
        ensure(
            encryption_family && u32::from(code) != SUITE_NONE,
            "suite_code",
        )?;
        let version = u16::try_from(self.suite_version).map_err(|_| field("suite_version"))?;
        Ok((code, version))
    }
}

impl Body for RegisterSecurityDomainBody {
    fn check(&self) -> Result<(), FrameError> {
        self.security_domain()?;
        self.bep()?;
        self.suite().map(|_| ())
    }
}

/// `RegisterSecurityDomainResult`: the `KmsAdminResult.body` of a successful op `0x0201`. Every field false is an
/// idempotent replay: nothing changed.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct RegisterSecurityDomainResult {
    /// The namespace's key domain was created by this request.
    #[prost(bool, tag = "1")]
    pub domain_created: bool,
    /// The security domain was added to the key domain by this request.
    #[prost(bool, tag = "2")]
    pub security_domain_added: bool,
    /// The BEP projection was written by this request.
    #[prost(bool, tag = "3")]
    pub bep_created: bool,
    /// The security domain's default suite was recorded by this request.
    #[prost(bool, tag = "4")]
    pub default_recorded: bool,
}

impl Body for RegisterSecurityDomainResult {
    fn check(&self) -> Result<(), FrameError> {
        // four independent flags: every combination is a well-formed answer
        Ok(())
    }
}

/// The member's seal state. `Sealed` serves no key operation; a systemd `READY=1` never means `Unsealed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealState {
    /// No key operation is served (code 1).
    Sealed,
    /// The store is unsealed and open (code 2).
    Unsealed,
}

impl SealState {
    /// The wire code.
    pub const fn code(self) -> u32 {
        match self {
            SealState::Sealed => 1,
            SealState::Unsealed => 2,
        }
    }

    /// The state of `code`.
    pub fn from_code(code: u32) -> Option<SealState> {
        match code {
            1 => Some(SealState::Sealed),
            2 => Some(SealState::Unsealed),
            _ => None,
        }
    }
}

/// Why the last request was refused. Carries no share byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsealRefusal {
    /// Not refused (code 0).
    None,
    /// The share is not `x ‖ y` of the manifest's length with `x` in range (code 1); nothing was held.
    MalformedShare,
    /// The share's `x` belongs to no officer of the manifest (code 2); nothing was held.
    NotAnOfficer,
    /// A share with this `x` is already held in this ceremony (code 3); the count did not advance.
    AlreadySubmitted,
    /// The k shares do not reconstruct the committed ARR (code 4): every held share was zeroized.
    CommitmentMismatch,
    /// The member is already unsealed (code 5); the share was not held.
    AlreadyUnsealed,
    /// Unseal failed after a verified reconstruction, or memory could not be locked (code 6): every held share was
    /// zeroized and the member stays sealed.
    UnsealFailed,
}

impl UnsealRefusal {
    /// The wire code.
    pub const fn code(self) -> u32 {
        match self {
            UnsealRefusal::None => 0,
            UnsealRefusal::MalformedShare => 1,
            UnsealRefusal::NotAnOfficer => 2,
            UnsealRefusal::AlreadySubmitted => 3,
            UnsealRefusal::CommitmentMismatch => 4,
            UnsealRefusal::AlreadyUnsealed => 5,
            UnsealRefusal::UnsealFailed => 6,
        }
    }

    /// The refusal of `code`.
    pub fn from_code(code: u32) -> Option<UnsealRefusal> {
        Some(match code {
            0 => UnsealRefusal::None,
            1 => UnsealRefusal::MalformedShare,
            2 => UnsealRefusal::NotAnOfficer,
            3 => UnsealRefusal::AlreadySubmitted,
            4 => UnsealRefusal::CommitmentMismatch,
            5 => UnsealRefusal::AlreadyUnsealed,
            6 => UnsealRefusal::UnsealFailed,
            _ => return None,
        })
    }
}

/// The request packet: one op and, for `SubmitUnsealShare` only, one share. Not `Clone`; `Debug` never shows the
/// share; the share is wiped on drop.
#[derive(::prost::Message)]
#[prost(skip_debug)]
pub struct KmsAdmin {
    /// The SEAM-22 op code ([`AdminOp`]).
    #[prost(uint32, tag = "1")]
    pub op: u32,
    /// `SubmitUnsealShare` only: the officer share `x ‖ y`; empty for every other op.
    #[prost(bytes = "vec", tag = "2")]
    pub share: Vec<u8>,
}

impl Drop for KmsAdmin {
    fn drop(&mut self) {
        // SEAM-22 INV-KMS-13: every decoded copy of a share is wiped when it drops, refused bodies included
        zeroize::Zeroize::zeroize(&mut self.share);
    }
}

impl fmt::Debug for KmsAdmin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-22 INV-KMS-13: a share is never printed; its length only
        f.debug_struct("KmsAdmin")
            .field("op", &self.op)
            .field("share_len", &self.share.len())
            .finish()
    }
}

// SEAM-18 INV-TEL-07: carries an officer share (S5); Debug shows the op and the share's length only
impl nv_stx_telemetry::scope::NeverEmit for KmsAdmin {}

impl Body for KmsAdmin {
    fn check(&self) -> Result<(), FrameError> {
        let op = AdminOp::from_code(self.op).ok_or(field("op"))?;
        let ok = match op {
            AdminOp::SubmitUnsealShare => !self.share.is_empty() && self.share.len() <= MAX_SHARE,
            AdminOp::GetMemberStatus | AdminOp::AbortCeremony => self.share.is_empty(),
        };
        if ok { Ok(()) } else { Err(field("share")) }
    }
}

/// `SubmitUnsealShare { share }`. Not `Clone`; `Debug` never shows the share; wiped on drop.
pub struct SubmitUnsealShare {
    /// The officer share `x ‖ y`.
    pub share: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for SubmitUnsealShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubmitUnsealShare")
            .field("share", &"<redacted>")
            .finish()
    }
}

// SEAM-18 INV-TEL-07: holds an officer share (S5); Debug redacts it
impl nv_stx_telemetry::scope::NeverEmit for SubmitUnsealShare {}

/// A decoded request.
#[derive(Debug)]
pub enum AdminRequest {
    /// `GetMemberStatus` (`0x0120`): the unseal progress.
    Status,
    /// `SubmitUnsealShare` (`0x0121`).
    SubmitUnsealShare(SubmitUnsealShare),
    /// `AbortCeremony` (`0x0122`): every held share is zeroized.
    AbortCeremony,
}

// SEAM-18 INV-TEL-07: a `SubmitUnsealShare` request carries an officer share (S5); the derived Debug shows that
// variant's redacted form
impl nv_stx_telemetry::scope::NeverEmit for AdminRequest {}

impl AdminRequest {
    /// The request's op.
    pub fn op(&self) -> AdminOp {
        match self {
            AdminRequest::Status => AdminOp::GetMemberStatus,
            AdminRequest::SubmitUnsealShare(_) => AdminOp::SubmitUnsealShare,
            AdminRequest::AbortCeremony => AdminOp::AbortCeremony,
        }
    }

    /// The packet bytes, in a buffer wiped on drop.
    ///
    /// # Errors
    /// The first field rule broken (an empty or oversized share).
    pub fn encode_packet(&self) -> Result<Zeroizing<Vec<u8>>, FrameError> {
        let mut msg = KmsAdmin {
            op: u32::from(self.op().code()),
            share: Vec::new(),
        };
        if let AdminRequest::SubmitUnsealShare(s) = self {
            msg.share.extend_from_slice(s.share.as_slice());
        }
        msg.encode_body()
    }

    /// Decodes one packet strictly ([`Body::decode_body`]).
    ///
    /// # Errors
    /// [`FrameError::Oversize`] for a packet over [`MAX_PACKET`], else the first decode refusal.
    pub fn decode_packet(packet: &[u8]) -> Result<AdminRequest, FrameError> {
        if packet.len() > MAX_PACKET {
            return Err(FrameError::Oversize(
                u32::try_from(packet.len()).unwrap_or(u32::MAX),
            ));
        }
        let mut msg = KmsAdmin::decode_body(packet)?;
        Ok(match AdminOp::from_code(msg.op).ok_or(field("op"))? {
            AdminOp::GetMemberStatus => AdminRequest::Status,
            AdminOp::AbortCeremony => AdminRequest::AbortCeremony,
            AdminOp::SubmitUnsealShare => AdminRequest::SubmitUnsealShare(SubmitUnsealShare {
                share: Zeroizing::new(core::mem::take(&mut msg.share)),
            }),
        })
    }
}

/// `UnsealProgress`, the answer to every op: never a share byte.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct UnsealProgress {
    /// The op answered.
    #[prost(uint32, tag = "1")]
    pub op: u32,
    /// Distinct valid shares held now (0 when none is held, after an abort, an expiry, a refused set or unseal).
    #[prost(uint32, tag = "2")]
    pub received: u32,
    /// The manifest's threshold k.
    #[prost(uint32, tag = "3")]
    pub k: u32,
    /// [`SealState`] code.
    #[prost(uint32, tag = "4")]
    pub state: u32,
    /// [`UnsealRefusal`] code of this request (0: not refused).
    #[prost(uint32, tag = "5")]
    pub refusal: u32,
}

impl UnsealProgress {
    /// The progress of `op`.
    pub fn new(
        op: AdminOp,
        received: u8,
        k: u8,
        state: SealState,
        refusal: UnsealRefusal,
    ) -> UnsealProgress {
        UnsealProgress {
            op: u32::from(op.code()),
            received: u32::from(received),
            k: u32::from(k),
            state: state.code(),
            refusal: refusal.code(),
        }
    }

    /// The seal state (checked by [`Body::check`] on decode).
    pub fn seal_state(&self) -> Option<SealState> {
        SealState::from_code(self.state)
    }

    /// The refusal (checked by [`Body::check`] on decode).
    pub fn unseal_refusal(&self) -> Option<UnsealRefusal> {
        UnsealRefusal::from_code(self.refusal)
    }
}

impl Body for UnsealProgress {
    fn check(&self) -> Result<(), FrameError> {
        AdminOp::from_code(self.op).ok_or(field("op"))?;
        if self.k == 0 || self.k > MAX_THRESHOLD {
            return Err(field("k"));
        }
        if self.received > self.k {
            return Err(field("received"));
        }
        let state = SealState::from_code(self.state).ok_or(field("state"))?;
        if state == SealState::Unsealed && self.received != 0 {
            return Err(field("received"));
        }
        UnsealRefusal::from_code(self.refusal).ok_or(field("refusal"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod unseal_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    /// A share request round-trips, its Debug shows no share byte, and the wrong shapes are refused.
    #[test]
    fn requests_round_trip_and_wrong_shapes_are_refused() {
        let share: Vec<u8> = (1u8..=33).collect();
        let req = AdminRequest::SubmitUnsealShare(SubmitUnsealShare {
            share: Zeroizing::new(share.clone()),
        });
        let p = req.encode_packet().unwrap();
        // tag 1 varint 0x0121, tag 2 length 33, then the share
        assert_eq!(&p[..5], &[0x08, 0xA1, 0x02, 0x12, 33]);
        match AdminRequest::decode_packet(&p).unwrap() {
            AdminRequest::SubmitUnsealShare(s) => assert_eq!(s.share.as_slice(), &share[..]),
            other => panic!("{other:?}"),
        }
        let shown = format!("{:?}", KmsAdmin::decode_body(&p).unwrap());
        assert!(
            !shown.contains("33, 32") && shown.contains("share_len: 33"),
            "{shown}"
        );
        for (r, op) in [
            (AdminRequest::Status, OP_GET_MEMBER_STATUS),
            (AdminRequest::AbortCeremony, OP_ABORT_CEREMONY),
        ] {
            let p = r.encode_packet().unwrap();
            let back = AdminRequest::decode_packet(&p).unwrap();
            assert_eq!(back.op().code(), op);
        }
        // a share on a status request, an empty share, an unknown op, an oversized share, trailing junk
        let bad = |op: u32, share: Vec<u8>| KmsAdmin { op, share }.encode_body();
        assert_eq!(
            bad(u32::from(OP_GET_MEMBER_STATUS), vec![1]).unwrap_err(),
            FrameError::Field("share")
        );
        assert_eq!(
            bad(u32::from(OP_SUBMIT_UNSEAL_SHARE), Vec::new()).unwrap_err(),
            FrameError::Field("share")
        );
        assert_eq!(
            bad(0x0101, Vec::new()).unwrap_err(),
            FrameError::Field("op")
        );
        assert_eq!(
            bad(u32::from(OP_SUBMIT_UNSEAL_SHARE), vec![1; MAX_SHARE + 1]).unwrap_err(),
            FrameError::Field("share")
        );
        let mut junk = p.to_vec();
        junk.extend_from_slice(&[0x18, 0x01]);
        assert!(AdminRequest::decode_packet(&junk).is_err());
        assert!(matches!(
            AdminRequest::decode_packet(&vec![0u8; MAX_PACKET + 1]),
            Err(FrameError::Oversize(_))
        ));
    }

    /// SEAM-18 INV-TEL-07 (XO): the share-carrying types are `NeverEmit` (this fails to compile without each impl),
    /// and the Debug of each, holding a non-trivial share, names none of its bytes.
    #[test]
    fn share_types_are_never_emit_and_debug_names_no_share_byte() {
        use nv_stx_telemetry::scope::{NeverEmit, debug_names_none_of};
        fn never_emit<T: NeverEmit + ?Sized>() {}
        never_emit::<KmsAdmin>();
        never_emit::<SubmitUnsealShare>();
        never_emit::<AdminRequest>();
        let share: Vec<u8> = (0u8..33)
            .map(|i| 0xA5 ^ i.wrapping_mul(37).wrapping_add(11))
            .collect();
        assert!(share.iter().any(|b| *b != share[0]), "a non-trivial share");
        let req = AdminRequest::SubmitUnsealShare(SubmitUnsealShare {
            share: Zeroizing::new(share.clone()),
        });
        let wire = KmsAdmin::decode_body(&req.encode_packet().unwrap()).unwrap();
        assert_eq!(wire.share, share, "the decoded message holds the share");
        assert!(debug_names_none_of(&wire, &share), "{wire:?}");
        assert!(debug_names_none_of(&req, &share), "{req:?}");
        match &req {
            AdminRequest::SubmitUnsealShare(s) => {
                assert!(debug_names_none_of(s, &share), "{s:?}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// The progress answer round-trips and its rules hold.
    #[test]
    fn progress_round_trips_and_is_checked() {
        let p = UnsealProgress::new(
            AdminOp::SubmitUnsealShare,
            1,
            2,
            SealState::Sealed,
            UnsealRefusal::None,
        );
        let back = UnsealProgress::decode_body(&p.encode_body().unwrap()).unwrap();
        assert_eq!(back, p);
        assert_eq!(back.seal_state(), Some(SealState::Sealed));
        assert_eq!(back.unseal_refusal(), Some(UnsealRefusal::None));
        for bad in [
            UnsealProgress { k: 0, ..p.clone() },
            UnsealProgress {
                received: 3,
                ..p.clone()
            },
            UnsealProgress {
                state: 3,
                ..p.clone()
            },
            UnsealProgress {
                refusal: 7,
                ..p.clone()
            },
            UnsealProgress {
                state: SealState::Unsealed.code(),
                ..p.clone()
            },
        ] {
            assert!(bad.encode_body().is_err(), "{bad:?}");
        }
    }
}
