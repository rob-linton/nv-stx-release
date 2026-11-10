//! `KmsAdminAssertion` (SEAM-14 §3.1 `src/assertion.rs`, §3.20.1; OD-AUZ-27 (a)): the payload codec and the payload
//! checks nv-stx-kms runs after the SEAM-13 §3.19.1 signer check. Bytes: `schemas/rpc/auz/kms-admin-assertion.v1.cddl`.
//!
//! The assertion travels as `KmsAdminRequest.authorization_assertion` (SEAM-22 §3.19): an untagged COSE_Sign1 (ES256)
//! by the minter's `svc` leaf over the payload here. This crate holds neither the COSE envelope nor the signer check:
//! `nv-stx-auth` has no `nv-stx-identity` edge (SEAM-01 INV-WS-07), so the signer check is
//! `nv_stx_identity::signing` (SEAM-13 §3.2 `src/signing.rs`), which hands this module the payload only after the
//! signature verified. nv-stx-kms-core composes the two (`admin::verify_admin_request`).
//!
//! **Codec.** [`encode_payload`] writes the deterministic `nvstx-dcbor-v1` map; [`decode_payload`] (from bytes) and
//! [`decode_payload_value`] (from the item the COSE layer decoded) accept exactly the CDDL: integer keys 1-13, key 9
//! optional, nothing else; an unknown key, a wrong type, an out-of-range value, an unsorted or duplicate role, a zero
//! ID, console authority (wire value 3) or a payload above [`PAYLOAD_CAP`] is [`AssertionRefusal::Malformed`]. The
//! dcbor profile itself refuses duplicate map keys, unsorted keys and non-shortest heads.
//!
//! **Checks.** [`check_payload`] runs, in this order, and the first failure wins:
//! 1. `audience` is `kms:<this authority's KeyAuthorityId>` (§3.20.1), then `member` (key 13) is this KMS member's
//!    `KmsMemberId`: the audience is authority-wide, so the member binding is what refuses an assertion presented to a
//!    second member of the same authority (SEAM-14 owner decision, 9 Nov 2026, WP-D3-14 task 6 slice 3b XO gate);
//! 2. `op` is the request's op, then `op_digest` is SHA-256 of the request's `op_body` (§3.20.1);
//! 3. the binding to this exact request: `authority`, `scope` and `approval_id` equal the request's;
//! 4. trusted time: none is [`AssertionRefusal::TimeUntrusted`] (`AUZ_TIME_UNTRUSTED`, §3.20.1); then
//!    `issued_at_ms ≤ now` and `now < issued_at_ms + ttl_ms`, where `now` is the later of the caller's time and the
//!    replay cache's high-water time ([`ReplayCache::now_ms`]), so a step back in trusted time never reopens a window;
//! 5. the `nonce` is unseen within the assertion's lifetime ([`ReplayCache`], caller-held and bounded; a KMS seeds it
//!    from its persisted nonce set at start with [`ReplayCache::restore`], so a restart forgets no live nonce);
//! 6. `roles` include the op's required role (§3.20.1 "Roles"; SEAM-22 §3.19 op table).
//!
//! Step 3 is not in §3.20.1's verification row; it runs before the time and nonce steps so that an assertion
//! presented with another request never spends its nonce. Approval rules stay SEAM-22's (§3.20.1).
//!
//! **Codes.** Every refusal has a registered SEAM-14 code ([`AssertionRefusal::code`]): §3.20.1's own
//! `AUZ_TIME_UNTRUSTED`, and for the rest the [PROPOSED] mapping of the SEAM-14 owner decision, 9 Nov 2026.
//!
//! Assertion bytes are never logged (INV-AUZ-42): this module does no I/O and has no `tracing`.

use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_dcbor::{DValue, decode, encode};
use nv_stx_types::id::{
    ClusterId, CredentialId, KeyAuthorityId, KmsApprovalId, KmsMemberId, NamespaceId, NodeId,
    PrincipalId, TenantId,
};
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::scope::NamespaceScope;

/// The protected-header content type (§3.20.1 "Form"). `nv_stx_identity::signing` holds the same value for its
/// header check; nv-stx-kms-core's tests hold the two equal.
pub const CONTENT_TYPE: &str = "application/nvstx-kms-admin-assertion+cbor;v=1";
/// The largest payload, in bytes (CDDL header, [PROPOSED]).
pub const PAYLOAD_CAP: usize = 1024;
/// The longest lifetime (§3.20.1: `ttl_ms ≤ 60 000`).
pub const MAX_TTL_MS: u64 = 60_000;
/// The nonce length (§3.20.1).
pub const NONCE_LEN: usize = 16;
/// The most roles one assertion lists (CDDL, [PROPOSED]).
pub const MAX_ROLES: usize = 16;
/// The longest role name, in bytes (CDDL, [PROPOSED]).
pub const MAX_ROLE_LEN: usize = 64;
/// The audience's prefix (SEAM-17 §3.21.3 text form `kms:<authority_id>`).
pub const AUDIENCE_PREFIX: &str = "kms:";

const K_PRINCIPAL_ID: u64 = 1;
const K_ROLES: u64 = 2;
const K_SESSION_ID: u64 = 3;
const K_AUTHORITY: u64 = 4;
const K_AUDIENCE: u64 = 5;
const K_OP: u64 = 6;
const K_OP_DIGEST: u64 = 7;
const K_SCOPE: u64 = 8;
const K_APPROVAL_ID: u64 = 9;
const K_ISSUED_AT_MS: u64 = 10;
const K_TTL_MS: u64 = 11;
const K_NONCE: u64 = 12;
const K_MEMBER: u64 = 13;

const AUTHORITY_NODE: u64 = 1;
const AUTHORITY_CLUSTER: u64 = 2;
const SCOPE_FLEET: u64 = 1;
const SCOPE_MEMBER: u64 = 2;
const SCOPE_NAMESPACE: u64 = 3;

/// What an assertion (and its `KmsAdminRequest`) is scoped to: SEAM-22 §3.19's `scope` oneof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionScope {
    /// The whole KMS fleet.
    Fleet,
    /// One member.
    Member(KmsMemberId),
    /// One namespace.
    Namespace(NamespaceScope),
}

/// One `KmsAdminAssertion` payload (§3.20.1 "Payload"). Holding one proves nothing: only [`check_payload`] after the
/// SEAM-13 signer check does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmsAdminAssertion {
    /// Key 1: the principal the route authorized.
    pub principal_id: PrincipalId,
    /// Key 2: its SEAM-14 §3.9 role names (a set, so the encoding is sorted and has no duplicate).
    pub roles: BTreeSet<String>,
    /// Key 3: the session's `CredentialId` (SEAM-14 §3.7).
    pub session_id: CredentialId,
    /// Key 4: node or cluster authority (never console).
    pub authority: AuthorityScope,
    /// Key 5: `kms:<KeyAuthorityId text>`.
    pub audience: String,
    /// Key 6: the SEAM-22 §3.19 op code.
    pub op: u16,
    /// Key 7: SHA-256 of the request's `op_body`.
    pub op_digest: [u8; 32],
    /// Key 8: the request's scope.
    pub scope: AssertionScope,
    /// Key 9: the approval being executed, if any.
    pub approval_id: Option<KmsApprovalId>,
    /// Key 10: Unix milliseconds on the minter's trusted time.
    pub issued_at_ms: u64,
    /// Key 11: 1 to [`MAX_TTL_MS`].
    pub ttl_ms: u64,
    /// Key 12.
    pub nonce: [u8; NONCE_LEN],
    /// Key 13: the one KMS member the assertion is for (SEAM-14 owner decision, 9 Nov 2026).
    pub member: KmsMemberId,
}

/// Why an assertion payload was refused. Nothing is consumed for a refusal before step 5 (the nonce).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AssertionRefusal {
    /// The payload is not a v1 assertion; the detail names the rule (never a value).
    Malformed(&'static str),
    /// Step 1: the audience is not this authority's.
    AudienceMismatch,
    /// Step 1: `member` is not this KMS member (an assertion for another member of the same authority).
    MemberMismatch,
    /// Step 2: `op` is not the request's op.
    OpMismatch,
    /// Step 2: `op_digest` is not SHA-256 of the request's `op_body` (an assertion replayed onto another request).
    OpDigestMismatch,
    /// Step 3: `authority` is not the authority the request's op needs.
    AuthorityMismatch,
    /// Step 3: `scope` is not the request's.
    ScopeMismatch,
    /// Step 3: `approval_id` is not the request's.
    ApprovalMismatch,
    /// Step 4: no trusted time (`AUZ_TIME_UNTRUSTED`, §3.20.1).
    TimeUntrusted,
    /// Step 4: `issued_at_ms` is after now.
    NotYetValid,
    /// Step 4: now is at or after `issued_at_ms + ttl_ms`.
    Expired,
    /// Step 5: the nonce was seen within its lifetime.
    Replay,
    /// Step 5: the replay cache is full of live nonces; refused rather than forgetting one (fail closed).
    ReplayCacheFull,
    /// Step 6: `roles` lack the op's required role.
    RoleMissing,
}

impl AssertionRefusal {
    /// The SEAM-14 code of this refusal; every refusal has one, each registered in `schemas/errors/auz.v1.toml`.
    ///
    /// `AUZ_TIME_UNTRUSTED` is §3.20.1's own. The rest are [PROPOSED], SEAM-14 owner decision, 9 Nov 2026 (§3.20.1
    /// names no code for them; the seam text follows in the daily docs PR):
    /// - a malformed payload and every binding mismatch (audience, member, op, op_digest, authority, approval):
    ///   `AUZ_TOKEN_INVALID`;
    /// - not yet valid or expired: `AUZ_TOKEN_EXPIRED`;
    /// - a replayed nonce: `AUZ_REPLAY`;
    /// - a full replay cache: `AUZ_DEPENDENCY_UNAVAILABLE` (fail closed: a refusal, never an admit);
    /// - the op's role missing: `AUZ_DENIED`;
    /// - another scope: `AUZ_NAMESPACE_MISMATCH`.
    pub fn code(&self) -> Option<&'static str> {
        Some(match self {
            AssertionRefusal::Malformed(_)
            | AssertionRefusal::AudienceMismatch
            | AssertionRefusal::MemberMismatch
            | AssertionRefusal::OpMismatch
            | AssertionRefusal::OpDigestMismatch
            | AssertionRefusal::AuthorityMismatch
            | AssertionRefusal::ApprovalMismatch => "AUZ_TOKEN_INVALID",
            AssertionRefusal::TimeUntrusted => "AUZ_TIME_UNTRUSTED",
            AssertionRefusal::NotYetValid | AssertionRefusal::Expired => "AUZ_TOKEN_EXPIRED",
            AssertionRefusal::Replay => "AUZ_REPLAY",
            AssertionRefusal::ReplayCacheFull => "AUZ_DEPENDENCY_UNAVAILABLE",
            AssertionRefusal::RoleMissing => "AUZ_DENIED",
            AssertionRefusal::ScopeMismatch => "AUZ_NAMESPACE_MISMATCH",
        })
    }
}

impl core::fmt::Display for AssertionRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KmsAdminAssertion refused: {self:?}")
    }
}

impl std::error::Error for AssertionRefusal {}

/// The audience an assertion for `authority` carries: `kms:` and the `KeyAuthorityId` in SEAM-02 canonical text.
pub fn audience_for(authority: &KeyAuthorityId) -> String {
    format!("{AUDIENCE_PREFIX}{}", authority.to_text())
}

/// SHA-256 of `op_body`, the value key 7 binds.
pub fn op_digest(op_body: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, op_body).as_ref());
    out
}

fn bytes(b: &[u8]) -> DValue {
    DValue::Bytes(b.to_vec())
}

fn authority_value(a: &AuthorityScope) -> Result<DValue, AssertionRefusal> {
    match a {
        AuthorityScope::Node(n) => Ok(DValue::Array(vec![
            DValue::Uint(AUTHORITY_NODE),
            bytes(n.as_bytes()),
        ])),
        AuthorityScope::Cluster(c) => Ok(DValue::Array(vec![
            DValue::Uint(AUTHORITY_CLUSTER),
            bytes(c.as_bytes()),
        ])),
        // SEAM-14 OD-AUZ-27: no console authority mints a KMS assertion (§3.20.1 "Minted by")
        AuthorityScope::Console(_) => Err(AssertionRefusal::Malformed("authority")),
    }
}

fn scope_value(s: &AssertionScope) -> DValue {
    match s {
        AssertionScope::Fleet => DValue::Array(vec![DValue::Uint(SCOPE_FLEET)]),
        AssertionScope::Member(m) => {
            DValue::Array(vec![DValue::Uint(SCOPE_MEMBER), bytes(m.as_bytes())])
        }
        AssertionScope::Namespace(ns) => DValue::Array(vec![
            DValue::Uint(SCOPE_NAMESPACE),
            bytes(ns.tenant.as_bytes()),
            bytes(ns.namespace.as_bytes()),
        ]),
    }
}

fn role_ok(r: &str) -> bool {
    (1..=MAX_ROLE_LEN).contains(&r.len())
        && r.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// The payload as a `nvstx-dcbor-v1` item. Checks every field first, so it never builds what the decoder refuses.
///
/// # Errors
/// [`AssertionRefusal::Malformed`] for a field outside the CDDL (no role or more than [`MAX_ROLES`], a role name
/// outside its grammar, console authority, a `ttl_ms` of 0 or above [`MAX_TTL_MS`]).
pub fn payload_value(a: &KmsAdminAssertion) -> Result<DValue, AssertionRefusal> {
    if a.roles.is_empty() || a.roles.len() > MAX_ROLES || !a.roles.iter().all(|r| role_ok(r)) {
        return Err(AssertionRefusal::Malformed("roles"));
    }
    if a.ttl_ms == 0 || a.ttl_ms > MAX_TTL_MS {
        return Err(AssertionRefusal::Malformed("ttl_ms"));
    }
    let mut m = vec![
        (
            DValue::Uint(K_PRINCIPAL_ID),
            bytes(a.principal_id.as_bytes()),
        ),
        (
            DValue::Uint(K_ROLES),
            DValue::Array(a.roles.iter().map(|r| DValue::text(r)).collect()),
        ),
        (DValue::Uint(K_SESSION_ID), bytes(a.session_id.as_bytes())),
        (DValue::Uint(K_AUTHORITY), authority_value(&a.authority)?),
        (DValue::Uint(K_AUDIENCE), DValue::text(&a.audience)),
        (DValue::Uint(K_OP), DValue::Uint(u64::from(a.op))),
        (DValue::Uint(K_OP_DIGEST), bytes(&a.op_digest)),
        (DValue::Uint(K_SCOPE), scope_value(&a.scope)),
        (DValue::Uint(K_ISSUED_AT_MS), DValue::Uint(a.issued_at_ms)),
        (DValue::Uint(K_TTL_MS), DValue::Uint(a.ttl_ms)),
        (DValue::Uint(K_NONCE), bytes(&a.nonce)),
        (DValue::Uint(K_MEMBER), bytes(a.member.as_bytes())),
    ];
    if let Some(id) = &a.approval_id {
        m.push((DValue::Uint(K_APPROVAL_ID), bytes(id.as_bytes())));
    }
    Ok(DValue::Map(m))
}

/// The payload's deterministic bytes (what the minter signs as the COSE payload).
///
/// # Errors
/// As [`payload_value`], and [`AssertionRefusal::Malformed`] when the encoding exceeds [`PAYLOAD_CAP`].
pub fn encode_payload(a: &KmsAdminAssertion) -> Result<Vec<u8>, AssertionRefusal> {
    let out = encode(&payload_value(a)?).map_err(|_| AssertionRefusal::Malformed("encoding"))?;
    if out.len() > PAYLOAD_CAP {
        return Err(AssertionRefusal::Malformed("payload too large"));
    }
    Ok(out)
}

/// Decodes payload bytes strictly (module docs).
///
/// # Errors
/// [`AssertionRefusal::Malformed`].
pub fn decode_payload(b: &[u8]) -> Result<KmsAdminAssertion, AssertionRefusal> {
    // SEAM-14 OD-AUZ-27: the payload cap first, then the dcbor profile (no duplicate key, sorted keys, shortest
    // heads, no trailing bytes), then the CDDL
    if b.len() > PAYLOAD_CAP {
        return Err(AssertionRefusal::Malformed("payload too large"));
    }
    let v =
        decode(b, PAYLOAD_CAP).map_err(|_| AssertionRefusal::Malformed("not nvstx-dcbor-v1"))?;
    decode_payload_value(&v)
}

/// Decodes the payload item the COSE layer already decoded strictly (`nv_stx_identity::signing`).
///
/// # Errors
/// [`AssertionRefusal::Malformed`].
pub fn decode_payload_value(v: &DValue) -> Result<KmsAdminAssertion, AssertionRefusal> {
    // the item came from a decode under the larger COSE cap: its canonical re-encoding is its size
    let size = encode(v)
        .map_err(|_| AssertionRefusal::Malformed("not nvstx-dcbor-v1"))?
        .len();
    if size > PAYLOAD_CAP {
        return Err(AssertionRefusal::Malformed("payload too large"));
    }
    let DValue::Map(entries) = v else {
        return Err(AssertionRefusal::Malformed("payload is not a map"));
    };
    let mut fields: BTreeMap<u64, &DValue> = BTreeMap::new();
    for (k, val) in entries {
        let DValue::Uint(k) = k else {
            return Err(AssertionRefusal::Malformed("unknown key"));
        };
        // SEAM-14 OD-AUZ-27: an unknown key refuses the whole assertion, never skipped
        if !(K_PRINCIPAL_ID..=K_MEMBER).contains(k) {
            return Err(AssertionRefusal::Malformed("unknown key"));
        }
        if fields.insert(*k, val).is_some() {
            return Err(AssertionRefusal::Malformed("duplicate key"));
        }
    }
    let req = |k: u64, name: &'static str| -> Result<&DValue, AssertionRefusal> {
        fields
            .get(&k)
            .copied()
            .ok_or(AssertionRefusal::Malformed(name))
    };
    let principal_id = PrincipalId::from_bytes(
        id16(req(K_PRINCIPAL_ID, "principal_id")?)
            .ok_or(AssertionRefusal::Malformed("principal_id"))?,
    )
    .map_err(|_| AssertionRefusal::Malformed("principal_id"))?;
    let roles = decode_roles(req(K_ROLES, "roles")?)?;
    let session_id = CredentialId::from_bytes(
        id16(req(K_SESSION_ID, "session_id")?).ok_or(AssertionRefusal::Malformed("session_id"))?,
    )
    .map_err(|_| AssertionRefusal::Malformed("session_id"))?;
    let authority = decode_authority(req(K_AUTHORITY, "authority")?)?;
    let audience = match req(K_AUDIENCE, "audience")? {
        // `kms:` and a KeyAuthorityId in its one canonical text form, nothing else
        DValue::Text(t)
            if t.strip_prefix(AUDIENCE_PREFIX)
                .is_some_and(|id| KeyAuthorityId::parse_text(id).is_ok()) =>
        {
            t.clone()
        }
        _ => return Err(AssertionRefusal::Malformed("audience")),
    };
    let op = match req(K_OP, "op")? {
        DValue::Uint(o) => u16::try_from(*o).map_err(|_| AssertionRefusal::Malformed("op"))?,
        _ => return Err(AssertionRefusal::Malformed("op")),
    };
    let op_digest = match req(K_OP_DIGEST, "op_digest")? {
        DValue::Bytes(b) => <[u8; 32]>::try_from(b.as_slice())
            .map_err(|_| AssertionRefusal::Malformed("op_digest"))?,
        _ => return Err(AssertionRefusal::Malformed("op_digest")),
    };
    let scope = decode_scope(req(K_SCOPE, "scope")?)?;
    let approval_id = match fields.get(&K_APPROVAL_ID) {
        None => None,
        Some(v) => Some(
            KmsApprovalId::from_bytes(id16(v).ok_or(AssertionRefusal::Malformed("approval_id"))?)
                .map_err(|_| AssertionRefusal::Malformed("approval_id"))?,
        ),
    };
    let issued_at_ms = match req(K_ISSUED_AT_MS, "issued_at_ms")? {
        DValue::Uint(t) => *t,
        _ => return Err(AssertionRefusal::Malformed("issued_at_ms")),
    };
    let ttl_ms = match req(K_TTL_MS, "ttl_ms")? {
        // SEAM-14 OD-AUZ-27: §3.20.1 `ttl_ms ≤ 60 000`; a longer-lived assertion is refused at decode
        DValue::Uint(t) if (1..=MAX_TTL_MS).contains(t) => *t,
        _ => return Err(AssertionRefusal::Malformed("ttl_ms")),
    };
    let nonce = match req(K_NONCE, "nonce")? {
        DValue::Bytes(b) => <[u8; NONCE_LEN]>::try_from(b.as_slice())
            .map_err(|_| AssertionRefusal::Malformed("nonce"))?,
        _ => return Err(AssertionRefusal::Malformed("nonce")),
    };
    let member = KmsMemberId::from_bytes(
        id16(req(K_MEMBER, "member")?).ok_or(AssertionRefusal::Malformed("member"))?,
    )
    .map_err(|_| AssertionRefusal::Malformed("member"))?;
    Ok(KmsAdminAssertion {
        principal_id,
        roles,
        session_id,
        authority,
        audience,
        op,
        op_digest,
        scope,
        approval_id,
        issued_at_ms,
        ttl_ms,
        nonce,
        member,
    })
}

fn id16(v: &DValue) -> Option<[u8; 16]> {
    match v {
        DValue::Bytes(b) => <[u8; 16]>::try_from(b.as_slice()).ok(),
        _ => None,
    }
}

fn decode_roles(v: &DValue) -> Result<BTreeSet<String>, AssertionRefusal> {
    let DValue::Array(a) = v else {
        return Err(AssertionRefusal::Malformed("roles"));
    };
    if a.is_empty() || a.len() > MAX_ROLES {
        return Err(AssertionRefusal::Malformed("roles"));
    }
    let mut out = BTreeSet::new();
    let mut last: Option<&str> = None;
    for r in a {
        let DValue::Text(t) = r else {
            return Err(AssertionRefusal::Malformed("roles"));
        };
        // SEAM-14 OD-AUZ-27: one encoding per set: strictly ascending bytes, so no duplicate and no reordering
        if !role_ok(t) || last.is_some_and(|l| l.as_bytes() >= t.as_bytes()) {
            return Err(AssertionRefusal::Malformed("roles"));
        }
        last = Some(t);
        out.insert(t.clone());
    }
    Ok(out)
}

fn decode_authority(v: &DValue) -> Result<AuthorityScope, AssertionRefusal> {
    let bad = AssertionRefusal::Malformed("authority");
    match v {
        DValue::Array(a) => match a.as_slice() {
            [DValue::Uint(AUTHORITY_NODE), id] => Ok(AuthorityScope::Node(
                NodeId::from_bytes(id16(id).ok_or(bad)?).map_err(|_| bad)?,
            )),
            [DValue::Uint(AUTHORITY_CLUSTER), id] => Ok(AuthorityScope::Cluster(
                ClusterId::from_bytes(id16(id).ok_or(bad)?).map_err(|_| bad)?,
            )),
            _ => Err(bad),
        },
        _ => Err(bad),
    }
}

fn decode_scope(v: &DValue) -> Result<AssertionScope, AssertionRefusal> {
    let bad = AssertionRefusal::Malformed("scope");
    match v {
        DValue::Array(a) => match a.as_slice() {
            [DValue::Uint(SCOPE_FLEET)] => Ok(AssertionScope::Fleet),
            [DValue::Uint(SCOPE_MEMBER), m] => Ok(AssertionScope::Member(
                KmsMemberId::from_bytes(id16(m).ok_or(bad)?).map_err(|_| bad)?,
            )),
            [DValue::Uint(SCOPE_NAMESPACE), t, n] => {
                Ok(AssertionScope::Namespace(NamespaceScope {
                    tenant: TenantId::from_bytes(id16(t).ok_or(bad)?).map_err(|_| bad)?,
                    namespace: NamespaceId::from_bytes(id16(n).ok_or(bad)?).map_err(|_| bad)?,
                }))
            }
            _ => Err(bad),
        },
        _ => Err(bad),
    }
}

/// What the request (and this KMS) says the assertion must bind.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    /// This KMS authority (the audience).
    pub authority_id: &'a KeyAuthorityId,
    /// This KMS member (key 13 must name it).
    pub member: KmsMemberId,
    /// The request's op.
    pub op: u16,
    /// The request's `op_body`, exactly as carried.
    pub op_body: &'a [u8],
    /// The authority the op needs (SEAM-13 §3.19.1: cluster for cluster ops, this card's node for member-local ops).
    pub authority: AuthorityScope,
    /// The request's scope.
    pub scope: AssertionScope,
    /// The request's `approval_id`.
    pub approval_id: Option<KmsApprovalId>,
    /// The role the op needs (SEAM-22 §3.19 op table; §3.20.1 "Roles").
    pub required_role: &'a str,
}

/// A bounded set of nonces seen within their assertions' lifetimes (§3.20.1 "`nonce` unseen within the TTL"). The
/// caller holds one per KMS process and passes it to every check. An entry is forgotten only once its assertion has
/// expired, so a replay inside the lifetime is always caught; when the set is full of live nonces a new assertion is
/// refused ([`AssertionRefusal::ReplayCacheFull`]) rather than a live nonce forgotten.
///
/// The cache keeps a monotonic high-water time, the latest `now` it has been given. Pruning and every expiry judgement
/// use it, never a smaller caller `now`: once a nonce has been pruned as expired, a later call whose trusted time
/// stepped back (a new leader, a narrower interval) cannot find the nonce's assertion live again.
#[derive(Debug)]
pub struct ReplayCache {
    capacity: usize,
    seen: BTreeMap<[u8; NONCE_LEN], u64>,
    high_water_ms: u64,
}

impl ReplayCache {
    /// An empty cache holding at most `capacity` live nonces (at least 1).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            seen: BTreeMap::new(),
            high_water_ms: 0,
        }
    }

    /// The time this cache judges by at a caller's `now_ms`: the later of the two (it never moves back).
    pub fn now_ms(&self, now_ms: u64) -> u64 {
        now_ms.max(self.high_water_ms)
    }

    /// Live nonces held.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// The monotonic high-water time: the latest `now` this cache has judged at (0 before the first).
    pub fn high_water_ms(&self) -> u64 {
        self.high_water_ms
    }

    /// A cache rebuilt from a persisted nonce set (a KMS restart, SEAM-14 owner decision, 9 Nov 2026): the stored
    /// high-water time and every `(nonce, expires_at_ms)` still live at it. Entries whose lifetime ended at or before
    /// `high_water_ms` are dropped, exactly as [`ReplayCache::check_and_record`] prunes them.
    ///
    /// # Errors
    /// [`AssertionRefusal::ReplayCacheFull`] when more than `capacity` entries are live: the set is never truncated,
    /// so a live nonce is never forgotten (fail closed).
    pub fn restore(
        capacity: usize,
        high_water_ms: u64,
        live: impl IntoIterator<Item = ([u8; NONCE_LEN], u64)>,
    ) -> Result<Self, AssertionRefusal> {
        let mut c = Self::new(capacity);
        c.high_water_ms = high_water_ms;
        for (nonce, exp) in live {
            if exp <= high_water_ms {
                continue;
            }
            // SEAM-14 OD-AUZ-27: a live nonce is never dropped to fit
            if c.seen.len() >= c.capacity && !c.seen.contains_key(&nonce) {
                return Err(AssertionRefusal::ReplayCacheFull);
            }
            let e = c.seen.entry(nonce).or_insert(exp);
            *e = (*e).max(exp);
        }
        Ok(c)
    }

    /// Records `nonce`, live until `expires_at_ms`, at `now_ms` (raised to the high-water time first).
    ///
    /// # Errors
    /// [`AssertionRefusal::Expired`] when `expires_at_ms` is not after the high-water time;
    /// [`AssertionRefusal::Replay`] when the nonce is held and live; [`AssertionRefusal::ReplayCacheFull`] when the
    /// cache is full of live nonces.
    pub fn check_and_record(
        &mut self,
        nonce: [u8; NONCE_LEN],
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<(), AssertionRefusal> {
        // SEAM-14 OD-AUZ-27: the cache's clock never moves back, so a nonce pruned as expired stays unacceptable
        let now = self.now_ms(now_ms);
        self.high_water_ms = now;
        if expires_at_ms <= now {
            return Err(AssertionRefusal::Expired);
        }
        // an expired assertion is refused above, so its nonce can no longer be replayed
        self.seen.retain(|_, exp| *exp > now);
        // SEAM-14 OD-AUZ-27: a nonce is accepted once within its assertion's lifetime
        if self.seen.contains_key(&nonce) {
            return Err(AssertionRefusal::Replay);
        }
        if self.seen.len() >= self.capacity {
            return Err(AssertionRefusal::ReplayCacheFull);
        }
        self.seen.insert(nonce, expires_at_ms);
        Ok(())
    }
}

/// The §3.20.1 payload checks (module docs, steps 1-6), run only after the SEAM-13 §3.19.1 signer check passed.
/// `now_ms` is SEAM-06 `QualifiedNow.upper` (the latest the present can be, so expiry is early, never late), `None`
/// when trusted time is unavailable.
///
/// # Errors
/// The first [`AssertionRefusal`] in step order.
pub fn check_payload(
    a: &KmsAdminAssertion,
    exp: &Expected<'_>,
    now_ms: Option<u64>,
    replay: &mut ReplayCache,
) -> Result<(), AssertionRefusal> {
    // SEAM-14 OD-AUZ-27: step 1, an assertion minted for another KMS authority is refused
    if a.audience != audience_for(exp.authority_id) {
        return Err(AssertionRefusal::AudienceMismatch);
    }
    // SEAM-14 OD-AUZ-27: step 1, the member binding (owner decision, 9 Nov 2026): the audience names the whole
    // authority and members do not yet replicate the nonce set, so an assertion minted for one member is refused by
    // every other, in the same class as the audience
    if a.member != exp.member {
        return Err(AssertionRefusal::MemberMismatch);
    }
    // SEAM-14 OD-AUZ-27: step 2, bound to this op and these exact op bytes (as received, never a re-encoding), so it
    // cannot be replayed onto another request
    if a.op != exp.op {
        return Err(AssertionRefusal::OpMismatch);
    }
    if a.op_digest != op_digest(exp.op_body) {
        return Err(AssertionRefusal::OpDigestMismatch);
    }
    // step 3: the rest of the request binding
    if a.authority != exp.authority {
        return Err(AssertionRefusal::AuthorityMismatch);
    }
    if a.scope != exp.scope {
        return Err(AssertionRefusal::ScopeMismatch);
    }
    if a.approval_id != exp.approval_id {
        return Err(AssertionRefusal::ApprovalMismatch);
    }
    // SEAM-14 OD-AUZ-05: step 4, expiry needs trusted time, never the local wall clock
    // judged on the replay cache's high-water time when the caller's time stepped back (see [`ReplayCache`])
    let now = replay.now_ms(now_ms.ok_or(AssertionRefusal::TimeUntrusted)?);
    if a.issued_at_ms > now {
        return Err(AssertionRefusal::NotYetValid);
    }
    let expires = a
        .issued_at_ms
        .checked_add(a.ttl_ms)
        .ok_or(AssertionRefusal::Malformed("issued_at_ms"))?;
    if now >= expires {
        return Err(AssertionRefusal::Expired);
    }
    // step 5
    replay.check_and_record(a.nonce, expires, now)?;
    // SEAM-14 INV-AUZ-47: step 6, the op's role, never one implied by another (key and storage administration
    // stay separate)
    if !a.roles.contains(exp.required_role) {
        return Err(AssertionRefusal::RoleMissing);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
