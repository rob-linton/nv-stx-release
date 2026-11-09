//! `KmsAdmin` types relayed by the agent (SEAM-22 §3.1, §3.19, OD-KMS-01). Owned by SEAM-22; versioned separately
//! from this crate's SEAM-15 `SEAM_VERSION`.
//!
//! WP-D3-14 task 6 slice 3a: the §3.19 envelope ([`KmsAdminRequest`], [`KmsAdminResult`]) and the op `0x0225` body
//! ([`KeyDestructionBody`]), written by hand from `schemas/rpc/kms/v1/admin.proto` as `messages` is from session.proto.
//! Every message implements [`Body`], so decoding is strict in the same way (`messages` module docs, steps 1-4): fields
//! in ascending order and singular, a body that re-encodes to the same bytes, then the field rules here in field order.
//! [`decode_request`] refuses a request above [`MAX_REQUEST`] bytes before it decodes anything.
//!
//! The agent relays these bytes and adds no authority (SEAM-17 §3.21.1). The `principal` field is the relay's
//! statement only: nv-stx-kms authorizes from `authorization_assertion` alone (§3.19; SEAM-14 §3.20.1), which
//! nv-stx-kms-core verifies (`admin::verify_admin_request`).

use nv_stx_types::error::DomainError;
use nv_stx_types::id::{
    ClusterId, CredentialId, KeyId, KmsApprovalId, KmsMemberId, NamespaceId, NodeId, PrincipalId,
    TenantId,
};
use nv_stx_types::scope::NamespaceScope as DmNamespaceScope;

use crate::frame::FrameError;
use crate::keyref::KeyVersion;
pub use crate::messages::Body;
use crate::messages::NamespaceScope;

/// Version of `PLANS/architecture/seams/SEAM-22-kms-service.md` this module implements (SEAM-22 §5).
pub const ADMIN_SEAM_VERSION: &str = "1.0";

/// `KmsAdminRequest.admin_version` (§3.19: 1).
pub const ADMIN_VERSION: u32 = 1;
/// The op code of `RequestKeyDestruction` / `CancelKeyDestruction` (§3.19 op table), the only op this version carries.
pub const OP_KEY_DESTRUCTION: u32 = 0x0225;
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
        if self.op != OP_KEY_DESTRUCTION {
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

#[cfg(test)]
mod tests;
