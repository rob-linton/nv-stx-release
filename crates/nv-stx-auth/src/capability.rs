//! Scoped capabilities, token form (SEAM-14 §3.15, 0.12; D36 D4b): the MACed token one admitted kernel hands another
//! across a process boundary. `mint` builds it; `verify` runs the holder's checks 1-7 in the fixed §3.15 order and
//! stops at the first failure with no partial result.
//!
//! - **Token.** DM-CBE(`CapHeader`, struct code `0x1401`) ‖ DM-CBE(`CapBody`, `0x1402`) ‖ tag, where
//!   `tag = HMAC-SHA256(session_cap_key, "NXCAP1" ‖ header ‖ body)`; at most [`MAX_TOKEN_LEN`] (4,096) bytes at both
//!   ends.
//! - **Binding.** The body carries the SEAM-02 `CapabilityBinding` the issuing kernel built; the holder decodes a
//!   `CapabilityBindingClaim` and compares it, never converting it (SEAM-02 INV-DM-32).
//! - **Holder.** `InstanceRef` plus the [`device_context_digest`] over the holder's SEAM-13 service admission decision.
//! - **Not here.** The session key's derivation (§3.15.1) is the SEAM-08 session code's: this module takes the 32 bytes
//!   and the `cap_key_id`. Attenuation is not in this version (no S2b-2 use); a token with `parent` or the
//!   `attenuated` flag is refused. The step 3a audit event is the caller's ([`Refusal::security_event`]).

use std::collections::HashMap;

use aws_lc_rs::{digest, hmac};
use nv_stx_types::Cbe;
#[cfg(feature = "mint")]
use nv_stx_types::canon::Writer;
use nv_stx_types::canon::{Reader, StructCode};
#[cfg(feature = "mint")]
use nv_stx_types::context::CapabilityBinding;
use nv_stx_types::context::{
    AdmissionRef, CapabilityBindingClaim, ExtensionContext, OperationCode,
};
use nv_stx_types::error::DomainError;
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{
    AdmissionId, InternalGenerationId, NodeId, PrincipalId, ScopedCapabilityId,
};
use nv_stx_types::topology::InstanceRef;
use nv_stx_types::version::ObjectIdentity;
use zeroize::Zeroizing;

use crate::error::AuthError;

/// `CapHeader.version` of this format.
pub const CAPABILITY_VERSION: u8 = 1;
/// SEAM-14 §3.15: the encoded token's bound (SEAM-08 `Dispatch.capability`).
pub const MAX_TOKEN_LEN: usize = 4_096;
/// SEAM-14 §3.15: default lifetime.
pub const DEFAULT_TTL_MS: u32 = 30_000;
/// SEAM-14 §3.15: longest lifetime.
pub const MAX_TTL_MS: u32 = 300_000;
/// SEAM-14 §3.15 `io`: at most 1,024 bytes.
pub const MAX_IO_LEN: usize = 1_024;
/// DM-CBE struct codes (SEAM-02 §3.16a, SEAM-14 block).
pub const CAP_HEADER_CODE: u16 = 0x1401;
/// See [`CAP_HEADER_CODE`].
pub const CAP_BODY_CODE: u16 = 0x1402;

const MAC_DOMAIN: &[u8] = b"NXCAP1";
const DEVICE_LABEL: &[u8] = b"nvstx-cap-device-v1";
const TAG_LEN: usize = 32;

/// `CapKind` (SEAM-14 §3.15). The token form of this version carries kinds 1-5; the others are value forms or arrive
/// with their ops mapping, and are refused as tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CapKind {
    /// 1, lb kernel → storage worker.
    ObjectRead = 1,
    /// 2, single-shot PUT: `STAGE` and `PUBLISH` (publication still gated by the permit, SEAM-08 INV-RPC-06).
    ObjectStage = 2,
    /// 3.
    ObjectPublish = 3,
    /// 4.
    MetadataRead = 4,
    /// 5.
    ObjectDelete = 5,
}

impl CapKind {
    fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => Self::ObjectRead,
            2 => Self::ObjectStage,
            3 => Self::ObjectPublish,
            4 => Self::MetadataRead,
            5 => Self::ObjectDelete,
            _ => return None,
        })
    }

    /// The ops a token of this kind may carry (§3.15 `CapOps` table).
    pub const fn allowed_ops(self) -> CapOps {
        CapOps(match self {
            Self::ObjectRead => CapOps::READ.0 | CapOps::RECONSTRUCT.0 | CapOps::DECODE.0,
            Self::ObjectStage => CapOps::STAGE.0 | CapOps::PUBLISH.0,
            Self::ObjectPublish => CapOps::PUBLISH.0,
            Self::MetadataRead => CapOps::HEAD.0 | CapOps::LIST.0,
            Self::ObjectDelete => CapOps::DELETE.0,
        })
    }
}

/// `CapOps` (SEAM-14 §3.15, 0.12): a u32 bitset; bits are append-only and an unknown bit is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CapOps(u32);

impl CapOps {
    /// Bit 0.
    pub const READ: Self = Self(1 << 0);
    /// Bit 1.
    pub const STAGE: Self = Self(1 << 1);
    /// Bit 2.
    pub const PUBLISH: Self = Self(1 << 2);
    /// Bit 3.
    pub const RECONSTRUCT: Self = Self(1 << 3);
    /// Bit 4.
    pub const DECODE: Self = Self(1 << 4);
    /// Bit 5.
    pub const DELETE: Self = Self(1 << 5);
    /// Bit 6.
    pub const LIST: Self = Self(1 << 6);
    /// Bit 7.
    pub const HEAD: Self = Self(1 << 7);
    const KNOWN: u32 = 0xFF;

    /// The union of two sets.
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every op of `other` is in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The raw bits.
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// The SEAM-14 §3.15 (0.12) device context digest: SHA-256("nvstx-cap-device-v1" ‖ node_id ‖ the device decision's
/// `AdmissionId` ‖ `service_key_spki_sha256`), first 16 bytes, over the holder's SEAM-13 `ServiceAdmissionDecision`
/// (keys 7, 30 and 33).
pub fn device_context_digest(
    node_id: &NodeId,
    device_admission: &AdmissionId,
    service_key_spki_sha256: &[u8; 32],
) -> [u8; 16] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(DEVICE_LABEL);
    ctx.update(node_id.as_bytes());
    ctx.update(device_admission.as_bytes());
    ctx.update(service_key_spki_sha256);
    first16(ctx.finish().as_ref())
}

/// The SEAM-14 §3.12 `PolicyGuardSet` digest: the first 16 bytes of SHA-256 over the set's DM-CBE bytes.
pub fn guard_digest(set: &nv_stx_types::guard::PolicyGuardSet) -> [u8; 16] {
    first16(digest::digest(&digest::SHA256, &set.to_cbe_vec()).as_ref())
}

fn first16(d: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (o, b) in out.iter_mut().zip(d) {
        *o = *b;
    }
    out
}

/// One session's capability MAC key (SEAM-14 §3.15.1): 32 bytes and the session's `cap_key_id`. Never logged.
pub struct SessionCapKey {
    key_id: u32,
    key: Zeroizing<[u8; 32]>,
}

impl SessionCapKey {
    /// The key the session code derived after HELLO_ACK.
    pub fn new(key_id: u32, key: [u8; 32]) -> Self {
        Self {
            key_id,
            key: Zeroizing::new(key),
        }
    }

    #[cfg(feature = "mint")]
    fn tag(&self, header: &[u8], body: &[u8]) -> hmac::Tag {
        let k = hmac::Key::new(hmac::HMAC_SHA256, self.key.as_slice());
        let mut ctx = hmac::Context::with_key(&k);
        ctx.update(MAC_DOMAIN);
        ctx.update(header);
        ctx.update(body);
        ctx.sign()
    }

    fn verify_tag(&self, header: &[u8], body: &[u8], tag: &[u8]) -> bool {
        let k = hmac::Key::new(hmac::HMAC_SHA256, self.key.as_slice());
        let mut msg = Vec::with_capacity(MAC_DOMAIN.len() + header.len() + body.len());
        msg.extend_from_slice(MAC_DOMAIN);
        msg.extend_from_slice(header);
        msg.extend_from_slice(body);
        // SEAM-14 INV-AUZ-32: constant-time comparison (step 2)
        hmac::verify(&k, &msg, tag).is_ok()
    }
}

impl core::fmt::Debug for SessionCapKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-14 INV-AUZ-42: no key material in diagnostics
        f.debug_struct("SessionCapKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// The holder a token is for (SEAM-14 §3.15, 0.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HolderBinding {
    /// The holder's SEAM-11 instance and its generation.
    pub instance: InstanceRef,
    /// [`device_context_digest`] of the holder; never all zero.
    pub device_context_digest: [u8; 16],
}

/// What the issuing kernel puts in a token. The binding is the kernel-built SEAM-02 `CapabilityBinding`.
#[cfg(feature = "mint")]
#[derive(Debug)]
pub struct MintRequest<'a> {
    /// Token kind.
    pub kind: CapKind,
    /// Renewable flag (bit 1).
    pub renewable: bool,
    /// Fresh CSPRNG ID, minted by the kernel.
    pub capability_id: ScopedCapabilityId,
    /// The issuing kernel's instance.
    pub issuer: InstanceRef,
    /// The holder.
    pub holder: HolderBinding,
    /// Issuer trusted time, or 0 when untrusted (OD-AUZ-05).
    pub issued_at_ms: u64,
    /// Lifetime, 1..=300,000 ms.
    pub ttl_ms: u32,
    /// The DM fields the token binds.
    pub binding: &'a CapabilityBinding,
    /// The validated principal.
    pub principal: PrincipalId,
    /// [`guard_digest`] of the decision's guard set.
    pub guard_digest: [u8; 16],
    /// The holder's current admission.
    pub admission: AdmissionRef,
    /// Ops, non-empty and within the kind's set.
    pub ops: CapOps,
    /// SEAM-05 operation fields, at most 1,024 bytes.
    pub io: Option<&'a [u8]>,
}

fn invalid() -> AuthError {
    AuthError::CapabilityInvalid
}

fn header_code() -> Result<StructCode, AuthError> {
    StructCode::new(CAP_HEADER_CODE).map_err(|_| invalid())
}

fn body_code() -> Result<StructCode, AuthError> {
    StructCode::new(CAP_BODY_CODE).map_err(|_| invalid())
}

fn check_ops(kind: CapKind, ops: CapOps) -> Result<(), AuthError> {
    if ops.0 == 0 || ops.0 & !CapOps::KNOWN != 0 || !kind.allowed_ops().contains(ops) {
        return Err(invalid());
    }
    Ok(())
}

/// Builds a token under `key`.
///
/// # Errors
/// `AUZ_CAPABILITY_INVALID` when a field is out of its bounds (ttl, ops for the kind, an all-zero device digest, `io`
/// above 1,024 bytes, a key that is not the session's), or when the token would exceed 4,096 bytes: the issuer never
/// sends what a holder refuses.
// SEAM-14 INV-AUZ-34: only the kernel mints (feature `mint`, SEAM-01 [mint] "*/mint"); it alone builds the binding
#[cfg(feature = "mint")]
pub fn mint(req: &MintRequest<'_>, key: &SessionCapKey) -> Result<Vec<u8>, AuthError> {
    if req.ttl_ms == 0 || req.ttl_ms > MAX_TTL_MS {
        return Err(invalid());
    }
    check_ops(req.kind, req.ops)?;
    // SEAM-14 INV-AUZ-31: the holder's device context is bound; an empty one binds nothing
    if req.holder.device_context_digest == [0u8; 16] {
        return Err(invalid());
    }
    let mut h = Writer::new();
    h.struct_header(header_code()?, 1);
    h.u8(CAPABILITY_VERSION);
    h.u8(req.kind as u8);
    h.u16(if req.renewable { 0b10 } else { 0 });
    req.capability_id.encode(&mut h);
    h.option::<ScopedCapabilityId>(None);
    req.issuer.encode(&mut h);
    req.holder.instance.encode(&mut h);
    h.raw(&req.holder.device_context_digest);
    h.u32(key.key_id);
    h.u64(req.issued_at_ms);
    h.u32(req.ttl_ms);
    let header = h.into_bytes();

    let mut b = Writer::new();
    b.struct_header(body_code()?, 1);
    req.binding.encode_cbe(&mut b);
    req.principal.encode(&mut b);
    b.raw(&req.guard_digest);
    req.admission.encode(&mut b);
    b.u32(req.ops.0);
    match req.io {
        None => b.u8(0),
        Some(io) => {
            if io.len() > MAX_IO_LEN {
                return Err(invalid());
            }
            b.u8(1);
            b.bytes16(io).map_err(|_| invalid())?;
        }
    }
    ExtensionContext::empty().encode(&mut b);
    let body = b.into_bytes();

    let tag = key.tag(&header, &body);
    let mut out = Vec::with_capacity(header.len() + body.len() + TAG_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(&body);
    out.extend_from_slice(tag.as_ref());
    // SEAM-14 INV-AUZ-31: the issuer never sends what the holder refuses (step 1 bound)
    if out.len() > MAX_TOKEN_LEN {
        return Err(invalid());
    }
    Ok(out)
}

/// A decoded header (step 1), before the MAC is checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapHeader {
    /// Kind.
    pub kind: CapKind,
    /// Renewable flag.
    pub renewable: bool,
    /// Token ID.
    pub capability_id: ScopedCapabilityId,
    /// Issuer.
    pub issuer: InstanceRef,
    /// Holder.
    pub holder: HolderBinding,
    /// The carrying session's `cap_key_id`.
    pub session_key_id: u32,
    /// Issuer trusted time, or 0.
    pub issued_at_ms: u64,
    /// Lifetime.
    pub ttl_ms: u32,
}

/// A decoded body (step 1): the binding is a claim, compared and never converted (SEAM-02 INV-DM-32).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapBodyClaim {
    /// The binding as claimed by the token.
    pub binding: CapabilityBindingClaim,
    /// Principal.
    pub principal: PrincipalId,
    /// Guard set digest.
    pub guard_digest: [u8; 16],
    /// Holder admission.
    pub admission: AdmissionRef,
    /// Ops.
    pub ops: CapOps,
    /// SEAM-05 operation fields.
    pub io: Option<Vec<u8>>,
}

fn dm(e: DomainError) -> AuthError {
    let _ = e;
    invalid()
}

fn decode_header(r: &mut Reader<'_>) -> Result<CapHeader, AuthError> {
    if r.struct_header(header_code()?).map_err(dm)? != 1
        || r.u8().map_err(dm)? != CAPABILITY_VERSION
    {
        return Err(invalid());
    }
    let kind = CapKind::from_code(r.u8().map_err(dm)?).ok_or_else(invalid)?;
    let flags = r.u16().map_err(dm)?;
    // attenuation is not in this version: bit 0 and a parent are refused, like any unknown bit
    if flags & !0b10 != 0 {
        return Err(invalid());
    }
    let capability_id = ScopedCapabilityId::decode(r).map_err(dm)?;
    if r.option::<ScopedCapabilityId>().map_err(dm)?.is_some() {
        return Err(invalid());
    }
    let issuer = InstanceRef::decode(r).map_err(dm)?;
    let instance = InstanceRef::decode(r).map_err(dm)?;
    let device_context_digest = r.array::<16>().map_err(dm)?;
    if device_context_digest == [0u8; 16] {
        return Err(invalid());
    }
    let session_key_id = r.u32().map_err(dm)?;
    let issued_at_ms = r.u64().map_err(dm)?;
    let ttl_ms = r.u32().map_err(dm)?;
    if ttl_ms == 0 || ttl_ms > MAX_TTL_MS {
        return Err(invalid());
    }
    Ok(CapHeader {
        kind,
        renewable: flags & 0b10 != 0,
        capability_id,
        issuer,
        holder: HolderBinding {
            instance,
            device_context_digest,
        },
        session_key_id,
        issued_at_ms,
        ttl_ms,
    })
}

fn decode_body(r: &mut Reader<'_>, kind: CapKind) -> Result<CapBodyClaim, AuthError> {
    if r.struct_header(body_code()?).map_err(dm)? != 1 {
        return Err(invalid());
    }
    let binding = CapabilityBindingClaim::decode(r).map_err(dm)?;
    let principal = PrincipalId::decode(r).map_err(dm)?;
    let guard_digest = r.array::<16>().map_err(dm)?;
    let admission = AdmissionRef::decode(r).map_err(dm)?;
    let ops = CapOps(r.u32().map_err(dm)?);
    check_ops(kind, ops)?;
    let io = match r.u8().map_err(dm)? {
        0 => None,
        1 => {
            let b = r.bytes16().map_err(dm)?;
            if b.len() > MAX_IO_LEN {
                return Err(invalid());
            }
            Some(b.to_vec())
        }
        _ => return Err(invalid()),
    };
    // SEAM-02 INV-DM-10: an extension entry this version cannot carry is refused, never skipped
    ExtensionContext::decode(r).map_err(dm)?;
    Ok(CapBodyClaim {
        binding,
        principal,
        guard_digest,
        admission,
        ops,
        io,
    })
}

/// The holder's view of itself and its session (§3.15 steps 2-4).
#[derive(Debug)]
pub struct HolderContext<'a> {
    /// The receiving session's key.
    pub key: &'a SessionCapKey,
    /// This worker's instance and current generation (from its session HELLO).
    pub instance: InstanceRef,
    /// This worker's [`device_context_digest`].
    pub device_context_digest: [u8; 16],
    /// Now, on this worker's monotonic clock (ns).
    pub now_ns: u64,
    /// Trusted wall time (ms) when both sides have it.
    pub trusted_now_ms: Option<u64>,
}

/// The request the holder is about to execute (§3.15 step 5).
#[derive(Debug)]
pub struct RequestFacts<'a> {
    /// Tenant, namespace, bucket and exact key.
    pub object: &'a ObjectIdentity,
    /// The internal generation.
    pub generation: InternalGenerationId,
    /// The byte range the request touches.
    pub range: ByteRange,
    /// The operation.
    pub operation: OperationCode,
    /// The ops the request needs.
    pub ops: CapOps,
}

/// Step 6 and step 7 inputs the holder reads from current authority. An error is a failed read and refuses (fail
/// closed); only an explicit `Current` / `false` passes.
pub trait CurrencyCheck {
    /// Admission, policy generation and guard digest, and the writer fence where present, are current.
    ///
    /// # Errors
    /// A failed read of current authority.
    fn is_current(&self, header: &CapHeader, body: &CapBodyClaim) -> Result<bool, AuthError>;
    /// The token is on the session's revocation list.
    ///
    /// # Errors
    /// A failed read of the revocation list.
    fn is_revoked(&self, id: &ScopedCapabilityId) -> Result<bool, AuthError>;
}

/// A refusal, with the step 3a security-event marker the caller audits (SEAM-18).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The §6 code.
    pub error: AuthError,
    /// Step 3a: a token for another worker or device was presented; audit it and never present it again.
    pub security_event: bool,
}

impl From<AuthError> for Refusal {
    fn from(error: AuthError) -> Self {
        Self {
            error,
            security_event: false,
        }
    }
}

/// The per-session first-seen table of step 4. Bounded; an unexpired entry is never evicted, and a full table refuses
/// a new token (an evicted entry would restart a token's lifetime on re-presentation).
///
/// Residual, stated rather than hidden: an *expired* entry is reclaimed when room is needed, so a token re-presented
/// after its entry was reclaimed starts a new first-sight window. Only the session peer can present a token MACed
/// under the session key, and that peer is the issuer, which can mint a fresh one anyway; with trusted time on both
/// sides the `issued_at_ms + ttl_ms` check of step 4 still refuses it, and session teardown ends every token
/// (§3.15.1). So this widens nothing an issuer could not do; it is not a replay path for a third party.
#[derive(Debug)]
pub struct SeenTable {
    first_seen: HashMap<[u8; 16], (u64, u64)>,
    max: usize,
}

impl SeenTable {
    /// A table for at most `max` live tokens.
    pub fn new(max: usize) -> Self {
        Self {
            first_seen: HashMap::new(),
            max,
        }
    }

    /// Records the token at first sight and returns its first-seen time; expired entries are reclaimed.
    fn first_seen(
        &mut self,
        id: &ScopedCapabilityId,
        now_ns: u64,
        ttl_ms: u32,
    ) -> Result<u64, AuthError> {
        let key = *id.as_bytes();
        if let Some((first, _)) = self.first_seen.get(&key) {
            return Ok(*first);
        }
        self.first_seen.retain(|_, (_, expires)| *expires > now_ns);
        // SEAM-14 INV-AUZ-32: fail closed rather than evict a live entry
        if self.first_seen.len() >= self.max {
            return Err(invalid());
        }
        let expires = now_ns.saturating_add(u64::from(ttl_ms).saturating_mul(1_000_000));
        self.first_seen.insert(key, (now_ns, expires));
        Ok(now_ns)
    }

    /// Live entries.
    pub fn len(&self) -> usize {
        self.first_seen.len()
    }

    /// Whether no entry is held.
    pub fn is_empty(&self) -> bool {
        self.first_seen.is_empty()
    }
}

/// A token that passed every step. Built only by [`verify`]; not `Clone` (SEAM-14 §3.15 value rule).
#[derive(Debug)]
pub struct VerifiedCapability {
    header: CapHeader,
    body: CapBodyClaim,
}

impl VerifiedCapability {
    /// The verified header.
    pub fn header(&self) -> &CapHeader {
        &self.header
    }

    /// The verified body; its binding is a claim the holder already checked against the request.
    pub fn body(&self) -> &CapBodyClaim {
        &self.body
    }
}

/// SEAM-14 §3.15 verification at the holder, steps 1-7 in order; the first failure refuses with no partial result.
///
/// # Errors
/// Step 1, 2, 3a, 4, 5, 7: `AUZ_CAPABILITY_INVALID` (3a with `security_event`); step 3b, 6: `AUZ_STALE_GENERATION`;
/// a failed read in step 6 or 7 refuses with that error.
pub fn verify(
    token: &[u8],
    holder: &HolderContext<'_>,
    request: &RequestFacts<'_>,
    currency: &dyn CurrencyCheck,
    seen: &mut SeenTable,
) -> Result<VerifiedCapability, Refusal> {
    // step 1: bounded decode, before any parsing
    if token.len() > MAX_TOKEN_LEN || token.len() < TAG_LEN {
        return Err(invalid().into());
    }
    let mut r = Reader::new(token);
    let header = decode_header(&mut r)?;
    let header_end = token.len() - r.remaining();
    let body = decode_body(&mut r, header.kind)?;
    let body_end = token.len() - r.remaining();
    let tag = r.take(TAG_LEN).map_err(dm)?;
    r.finish().map_err(dm)?;
    // step 2: the MAC under this session's key, constant time
    let (h, rest) = token.split_at(header_end);
    let (b, _) = rest.split_at(body_end - header_end);
    if header.session_key_id != holder.key.key_id || !holder.key.verify_tag(h, b, tag) {
        return Err(invalid().into());
    }
    // step 3a: this worker and its device context; a mismatch is a security event
    if header.holder.instance.id != holder.instance.id
        || header.holder.device_context_digest != holder.device_context_digest
    {
        return Err(Refusal {
            error: invalid(),
            security_event: true,
        });
    }
    // step 3b: the holder's current instance generation
    if header.holder.instance.generation != holder.instance.generation {
        return Err(AuthError::StaleGeneration.into());
    }
    // step 4: lifetime from first sight on this worker's monotonic clock, and trusted time when both sides have it
    let first = seen.first_seen(&header.capability_id, holder.now_ns, header.ttl_ms)?;
    let ttl_ns = u64::from(header.ttl_ms).saturating_mul(1_000_000);
    if holder.now_ns.saturating_sub(first) > ttl_ns {
        return Err(invalid().into());
    }
    let trusted_expired = holder.trusted_now_ms.is_some_and(|now_ms| {
        header.issued_at_ms != 0
            && header.issued_at_ms.saturating_add(u64::from(header.ttl_ms)) < now_ms
    });
    if trusted_expired {
        return Err(invalid().into());
    }
    // step 5: the request lies within the token
    let claim = &body.binding;
    if claim.object != *request.object
        || claim.generation != request.generation
        || !within(request.range, claim.range)
        || claim.operation != request.operation
        || !body.ops.contains(request.ops)
        || request.ops.bits() == 0
    {
        return Err(invalid().into());
    }
    // step 6: admission, policy, guard digest and fence current; a failed read refuses
    if !currency.is_current(&header, &body)? {
        return Err(AuthError::StaleGeneration.into());
    }
    // step 7: not revoked; a failed read refuses
    if currency.is_revoked(&header.capability_id)? {
        return Err(invalid().into());
    }
    Ok(VerifiedCapability { header, body })
}

fn within(inner: ByteRange, outer: ByteRange) -> bool {
    outer.start() <= inner.start() && inner.end_exclusive() <= outer.end_exclusive()
}
