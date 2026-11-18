//! `verify_admin_request`: from the bytes of one `KmsAdminRequest` to a verified [`AdminContext`] and [`DestroyOp`]
//! (SEAM-22 §3.19 "Transport": the KMS verifies the SEAM-14 assertion itself and never accepts a role from the relay;
//! SEAM-14 §3.20.1; SEAM-13 §3.19.1, INV-ID-49; WP-D3-14 task 6 slice 3a).
//!
//! **This is the only way to a [`VerifiedAdminRequest`] outside this crate's tests, and `handle_destroy` takes nothing
//! else.** The SCC listener of slice 3b must call it on every request and pass its result, and only its result, to
//! [`handle_destroy`](crate::admin::handle_destroy): a request whose assertion did not verify yields no context, so
//! it cannot reach the handler. The result seals the context to the op its assertion bound and to its expiry
//! (`issued_at_ms + ttl_ms`, never past the signer leaf's or CA's `notAfter`), and the handler consumes it.
//!
//! Order (the first refusal wins, and nothing is returned for any refusal):
//! 1. strict decode of the request (`nv_stx_kms_proto::admin::decode_request`): size cap, canonical protobuf, every
//!    field rule, the op carried (0x0225, 0x0222, 0x0220 or 0x0228), a missing assertion refused here; every op must be
//!    namespace-scoped (§3.19 op table) ([`AdminRefusal::Request`]);
//! 2. the SEAM-13 §3.19.1 signer check for the authority the op needs (0x0225: cluster, so only a `storage` leaf;
//!    `nv_stx_identity::signing`) ([`AdminRefusal::Signer`]);
//! 3. the payload decode (`nv_stx_auth::assertion`), then INV-ID-49's lifetime rule (the assertion never outlives its
//!    leaf) ([`AdminRefusal::Assertion`], [`AdminRefusal::Signer`]);
//! 4. the SEAM-14 §3.20.1 payload checks against this request's op, `op_body`, authority, scope and approval, on
//!    trusted time, with the caller's replay cache ([`AdminRefusal::Assertion`]);
//! 5. the op body (`KeyDestructionBody` for 0x0225, `RevokeKeyBody` for 0x0222, `RotateKeyBody` for 0x0220,
//!    `GetKeyBody` for 0x0228, `RegisterSecurityDomainBody` for 0x0201), decoded only after the assertion that binds
//!    its bytes verified ([`AdminRefusal::Request`]). All five are cluster ops (CP-023's `N/keys` routes; 0x0201 is
//!    CP-023's internal namespace/bucket call), so step 2 is the same for each: a `storage` leaf. Step 4's role is
//!    `namespace.key-admin`, except that op 0x0201 also accepts [`KEY_DOMAIN_REGISTRAR_ROLE`] (the CP-023 service
//!    principal under a namespace key-policy grant, OD-KMS-24 interim (a)), and an assertion bound to another op is
//!    `AUZ_DENIED` for it ([`AdminRefusal::Denied`]).
//!
//! The context's principal, roles and namespace come from the verified assertion (its scope equals the request's,
//! step 4); the relay's `principal` field is never read for authorization. The destruction facts the store cannot yet
//! supply are slice 2's stand-ins ([`DestroyStandIns`]), carried through unchanged.

use std::collections::BTreeSet;

use nv_stx_auth::assertion::{
    AssertionRefusal, AssertionScope, Expected, ReplayCache, check_payload, decode_payload_value,
};
use nv_stx_identity::cert::CertificateDer;
use nv_stx_identity::signing::{
    LeafRevocation, SignerAuthority, SignerEnv, SignerRefusal, verify_authz_assertion,
};
use nv_stx_kms_proto::admin::{
    AdminScope, Body, DestroySubOp, GetKeyBody, KeyDestructionBody, RegisterSecurityDomainBody,
    RetireKeyBody, RevokeKeyBody, RotateKeyBody, decode_request,
};
use nv_stx_kms_proto::admin::{KEY_QUERY_GET, KEY_QUERY_LIST, REASON_BILLING, REASON_LICENSING};
use nv_stx_kms_proto::frame::FrameError;
use nv_stx_locks::{QualifiedNow, UnixMillis};
use nv_stx_types::id::{ClusterId, KeyAuthorityId, KmsMemberId, NodeId};
use nv_stx_types::principal::AuthorityScope;

use crate::admin::handlers::{
    AdminAction, AdminContext, AdminRefusal, AdminRole, CompleteCensus, DestroyOp, GetKeyOp,
    KeyVersionTarget, ListKeysOp, OP_GET_KEY, OP_KEY_DESTRUCTION, OP_REGISTER_SECURITY_DOMAIN,
    OP_RETIRE_KEY, OP_REVOKE_KEY, OP_ROTATE_KEY, RetireOp, RevokeOp, RotateOp,
    VerifiedAdminRequest,
};
use crate::destroy::{ClearanceAnswer, DestroyReason};
use crate::state::EntryContext;
use crate::state::codec::Code;
use crate::state::records::RevocationReason;
use crate::state::store::{AdminDedup, AdmittedNonce, SecurityDomainRegistration};

/// The SEAM-14 role op 0x0225 needs (§3.19 op table "key-admin"; §3.20.1 "Roles": `namespace.key-admin`).
pub const KEY_ADMIN_ROLE: &str = "namespace.key-admin";

/// The SEAM-14 role naming the CP-023 service principal under a namespace key-policy grant (SEAM-22 §3.19 row
/// 0x0201, OD-KMS-24 interim (a); [PROPOSED], WP-M0-20 task 4c slice 2c, for the SEAM-14 §3.9/§3.20.1 docs PR). It
/// authorizes op 0x0201 only: for every other op the assertion must still name [`KEY_ADMIN_ROLE`].
pub const KEY_DOMAIN_REGISTRAR_ROLE: &str = "namespace.key-domain-registrar";

/// Slice 2's stand-in facts (see [`AdminContext`]'s fields): what the store cannot supply yet, carried into the
/// context unchanged. The listener fills them; none of them is an authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestroyStandIns {
    /// The entry the request applies in.
    pub entry: EntryContext,
    /// Guard 2: the kernel's clearance, if it issued one.
    pub clearance: ClearanceAnswer,
    /// Guard 3: SEAM-24 backup-key dependencies naming the version.
    pub backup_key_dependencies: u32,
    /// Guard 3: retained KMS backups holding the version.
    pub retained_kms_backups: u32,
    /// Guard 4: the new leader's election plus `max_ttl`, after a leader change.
    pub leader_change_lease_floor: Option<UnixMillis>,
    /// Guard 6: the namespace's `retention-strict` profile restricts destruction.
    pub retention_strict: bool,
}

/// What the KMS knows when it verifies a request.
#[derive(Clone, Copy)]
pub struct VerifyEnv<'a> {
    /// This authority (the assertion's audience).
    pub authority_id: KeyAuthorityId,
    /// This KMS member (the assertion's key 13 `member` must name it; SEAM-14 owner decision, 9 Nov 2026).
    pub member: KmsMemberId,
    /// Trusted time (SEAM-06), `None` when unavailable; its upper bound decides every validity window.
    pub trusted_now: Option<QualifiedNow>,
    /// The `svc` issuing CAs of the current trust bundle.
    pub svc_issuing_cas: &'a [CertificateDer<'a>],
    /// This KMS's trust domain (`prod` in production).
    pub trust_domain: &'a str,
    /// This KMS's cluster.
    pub cluster: ClusterId,
    /// This KMS card's node.
    pub own_node: NodeId,
    /// The revocation feed held; `None` refuses every request (`ID_REVOCATION_FEED_STALE`).
    pub feed: Option<&'a dyn LeafRevocation>,
    /// `identity.feed.max_staleness_s`, in milliseconds.
    pub max_feed_staleness_ms: u64,
    /// Slice 2's stand-in destruction facts.
    pub facts: &'a DestroyStandIns,
}

impl core::fmt::Debug for VerifyEnv<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifyEnv")
            .field("authority_id", &self.authority_id)
            .field("member", &self.member)
            .field("trusted", &self.trusted_now.is_some())
            .field("svc_issuing_cas", &self.svc_issuing_cas.len())
            .field("feed", &self.feed.is_some())
            .finish_non_exhaustive()
    }
}

fn request(e: FrameError) -> AdminRefusal {
    AdminRefusal::Request(e)
}

fn reason(code: u32) -> Option<DestroyReason> {
    match code {
        REASON_BILLING => Some(DestroyReason::Billing),
        REASON_LICENSING => Some(DestroyReason::Licensing),
        c => u16::try_from(c)
            .ok()
            .and_then(RevocationReason::from_code)
            .map(DestroyReason::Stated),
    }
}

fn role(name: &str) -> Option<AdminRole> {
    [
        AdminRole::NamespaceKeyAdmin,
        AdminRole::SystemKmsAdmin,
        AdminRole::ReadOnly,
        AdminRole::KeyDomainRegistrar,
    ]
    .into_iter()
    .find(|r| r.name() == name)
}

/// Verifies one `KmsAdminRequest` (module docs, steps 1-5) and returns the sealed request `handle_destroy` consumes.
///
/// `replay` is the process's one replay cache (SEAM-14 §3.20.1 "`nonce` unseen within the TTL").
///
/// # Errors
/// The first [`AdminRefusal`] in step order; no context exists for a refused request.
pub fn verify_admin_request(
    bytes: &[u8],
    env: &VerifyEnv<'_>,
    replay: &mut ReplayCache,
) -> Result<VerifiedAdminRequest, AdminRefusal> {
    // Step 1. SEAM-22 INV-KMS-34: unknown versions, ops and fields are rejected before anything else
    let req = decode_request(bytes).map_err(request)?;
    let AdminScope::Namespace(ns) = req.scope_typed().map_err(request)? else {
        return Err(request(FrameError::Field("scope")));
    };
    let approval_id = req.approval_typed().map_err(request)?;
    // trusted time's upper bound (SEAM-06), so an expiry is judged on the latest the time may be (fail closed); an
    // instant before the epoch is not trusted time here
    let now_ms = env
        .trusted_now
        .and_then(|n| u64::try_from(n.upper().as_millis()).ok());
    // Step 2. SEAM-22 INV-KMS-22: the KMS verifies the assertion itself; op 0x0225 is a cluster op (CP-023's
    // `N/keys/{key_id}/destroy`), so only a storage leaf signs it (SEAM-13 INV-ID-49)
    let signer_env = SignerEnv {
        now_ms,
        svc_issuing_cas: env.svc_issuing_cas,
        trust_domain: env.trust_domain,
        cluster: env.cluster,
        own_node: env.own_node,
        feed: env.feed,
        max_feed_staleness_ms: env.max_feed_staleness_ms,
    };
    let verified = verify_authz_assertion(
        &req.authorization_assertion,
        &signer_env,
        SignerAuthority::Cluster,
    )
    .map_err(|e| match e {
        SignerRefusal::PayloadNotDcbor => {
            AdminRefusal::Assertion(AssertionRefusal::Malformed("not nvstx-dcbor-v1"))
        }
        e => AdminRefusal::Signer(e),
    })?;
    // Step 3
    let a = decode_payload_value(verified.payload()).map_err(AdminRefusal::Assertion)?;
    let expires = a
        .issued_at_ms
        .checked_add(a.ttl_ms)
        .ok_or(AdminRefusal::Assertion(AssertionRefusal::Malformed(
            "issued_at_ms",
        )))?;
    verified
        .check_lifetime(&signer_env, expires)
        .map_err(AdminRefusal::Signer)?;
    // Step 4. SEAM-22 INV-KMS-22: bound to this exact request (op, op_body, authority, scope, approval), unexpired,
    // unreplayed, and naming the op's role. `op_digest` is checked over `op_body` exactly as received, never over a
    // re-encoding of the decoded body: the protobuf `KeyDestructionBody` (not §3.19's "DM-CBE"; SEAM-22 owner
    // decision, 9 Nov 2026) is decoded only in step 5, after these bytes are bound
    // SEAM-22 INV-KMS-22: op 0x0201 is the one op the CP-023 service principal's grant role authorizes (§3.19 row
    // 0x0201, OD-KMS-24 interim (a)); a key admin may register too. Every other op needs `namespace.key-admin`.
    let register = req.op_code() == OP_REGISTER_SECURITY_DOMAIN;
    let required_role = if register && a.roles.contains(KEY_DOMAIN_REGISTRAR_ROLE) {
        KEY_DOMAIN_REGISTRAR_ROLE
    } else {
        KEY_ADMIN_ROLE
    };
    let expected = Expected {
        authority_id: &env.authority_id,
        member: env.member,
        op: req.op_code(),
        op_body: &req.op_body,
        authority: AuthorityScope::Cluster(env.cluster),
        scope: AssertionScope::Namespace(ns),
        approval_id,
        required_role,
    };
    check_payload(&a, &expected, now_ms, replay).map_err(|e| match e {
        // an assertion for another op authorizes no registration: the caller holds no grant for op 0x0201
        // (WP-M0-20 task 4c slice 2c interface: AUZ_DENIED); before the nonce step, so nothing is admitted
        AssertionRefusal::OpMismatch if register => AdminRefusal::Denied,
        e => AdminRefusal::Assertion(e),
    })?;
    // SEAM-14 OD-AUZ-27: (owner decision, 9 Nov 2026, amended) from here the nonce is admitted, and handle_destroy
    // persists it whatever it answers; a refusal below (step 5) writes nothing, but the cache already holds it
    let nonce = AdmittedNonce {
        nonce: a.nonce,
        expires_ms: expires,
        high_water_ms: replay.high_water_ms(),
    };
    let dedup = admin_dedup(&req.request_id, req.op_code(), &req.op_body)?;
    // Step 5: the body the assertion bound (the decoder carries ops 0x0225, 0x0222, 0x0223, 0x0220 and 0x0228 only)
    let op: AdminAction = match req.op_code() {
        OP_KEY_DESTRUCTION => destroy_op(&req.op_body)?.into(),
        OP_REVOKE_KEY => {
            let body = RevokeKeyBody::decode_body(&req.op_body).map_err(request)?;
            let (key_id, version) = body.key().map_err(request)?;
            RevokeOp {
                key: KeyVersionTarget { key_id, version },
                // SEAM-22 INV-KMS-21: the codec carries §3.11 reasons 1..7 only, never billing or licensing
                reason: u16::try_from(body.reason)
                    .ok()
                    .and_then(RevocationReason::from_code)
                    .ok_or(request(FrameError::Field("reason")))?,
            }
            .into()
        }
        OP_RETIRE_KEY => {
            let body = RetireKeyBody::decode_body(&req.op_body).map_err(request)?;
            let (key_id, version) = body.key().map_err(request)?;
            RetireOp {
                key: KeyVersionTarget { key_id, version },
                // S4.3: storage's census, bound by the storage-signed assertion's op_digest (absent: not complete)
                census: body.campaign_complete().then(|| {
                    let c = body.census.as_ref().map_or((0, 0, 0), |c| {
                        (c.census_at_ms, c.oldest_open_staging_ms, c.census_until_ms)
                    });
                    CompleteCensus {
                        census_at_ms: c.0,
                        oldest_open_staging_ms: (c.1 != 0).then_some(c.1),
                        census_until_ms: c.2,
                    }
                }),
            }
            .into()
        }
        OP_ROTATE_KEY => {
            let body = RotateKeyBody::decode_body(&req.op_body).map_err(request)?;
            RotateOp {
                key_id: body.key_id_typed().map_err(request)?,
            }
            .into()
        }
        OP_GET_KEY => {
            let body = GetKeyBody::decode_body(&req.op_body).map_err(request)?;
            match body.sub_op {
                KEY_QUERY_LIST => ListKeysOp {
                    after: body.list_cursor().map_err(request)?,
                }
                .into(),
                KEY_QUERY_GET => GetKeyOp {
                    key_id: body.key_id_typed().map_err(request)?,
                    after_version: body.after_version,
                }
                .into(),
                // the decoder refuses every other step
                _ => return Err(request(FrameError::Field("sub_op"))),
            }
        }
        OP_REGISTER_SECURITY_DOMAIN => {
            let body = RegisterSecurityDomainBody::decode_body(&req.op_body).map_err(request)?;
            let (suite_code, suite_version) = body.suite().map_err(request)?;
            SecurityDomainRegistration {
                security_domain: body.security_domain().map_err(request)?,
                bep: body.bep().map_err(request)?,
                suite_code,
                suite_version,
            }
            .into()
        }
        _ => return Err(request(FrameError::Method(req.op))),
    };
    let roles: BTreeSet<AdminRole> = a.roles.iter().filter_map(|r| role(r)).collect();
    let f = env.facts;
    let ctx = AdminContext {
        principal: a.principal_id,
        roles,
        scope: ns,
        entry: f.entry,
        clearance: f.clearance,
        backup_key_dependencies: f.backup_key_dependencies,
        retained_kms_backups: f.retained_kms_backups,
        leader_change_lease_floor: f.leader_change_lease_floor,
        retention_strict: f.retention_strict,
    };
    // SEAM-13 INV-ID-49: what the assertion authorizes ends with it, and never outlives its signer's leaf or CA
    // (check_lifetime above already refused an expiry past them; the minimum keeps the bound explicit)
    let expires_ms = expires.min(verified.not_after_ms());
    Ok(VerifiedAdminRequest::seal(ctx, op, expires_ms, nonce).with_dedup(dedup))
}

/// SEAM-22 §3.10 `RequestDedup` for the admin path: the request's `request_id` (16 bytes, never all zero: the decoder
/// refused anything else) and SHA-256(op u16 big-endian ‖ op_body exactly as received), so the same ID with another op
/// or body never matches.
pub(crate) fn admin_dedup(
    request_id: &[u8],
    op: u16,
    op_body: &[u8],
) -> Result<AdminDedup, AdminRefusal> {
    let request_id =
        <[u8; 16]>::try_from(request_id).map_err(|_| request(FrameError::Field("request_id")))?;
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    ctx.update(&op.to_be_bytes());
    ctx.update(op_body);
    let mut body_digest = [0u8; 32];
    body_digest.copy_from_slice(ctx.finish().as_ref());
    Ok(AdminDedup {
        request_id,
        body_digest,
    })
}

/// Op 0x0225's body, decoded after its bytes were bound (step 5).
fn destroy_op(op_body: &[u8]) -> Result<DestroyOp, AdminRefusal> {
    let body = KeyDestructionBody::decode_body(op_body).map_err(request)?;
    let (key_id, version) = body.key().map_err(request)?;
    let key = KeyVersionTarget { key_id, version };
    Ok(match body.sub_op_typed().map_err(request)? {
        DestroySubOp::Request => DestroyOp::Request {
            key,
            reason: reason(body.reason).ok_or(request(FrameError::Field("reason")))?,
            cooling_days: body.cooling_days,
        },
        DestroySubOp::Approve => DestroyOp::Approve {
            key,
            reason: reason(body.reason).ok_or(request(FrameError::Field("reason")))?,
            cooling_days: body.cooling_days,
        },
        DestroySubOp::Cancel => DestroyOp::Cancel { key },
        DestroySubOp::Complete => DestroyOp::Complete { key },
    })
}
