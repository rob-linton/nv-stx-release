//! Kind 7, `PeerFetch` (S4.32 slice S2f; SEAM-14 §3.15 table row "storage kernel → peer storage, encoded record
//! fetch"; the SEAM-08 owner nv-stx8's decision of 23 November 2026). The token one coordinator storage kernel hands one
//! peer storage holder over their C4 session, so the holder returns the stored encoded bytes of named records (SEAM-08
//! §3.23 `FetchSource`: no decode on the holder). Modeled on kind 6 ([`super::verify_replica_write`]): the header, the
//! MAC, the holder, the lifetime and the revocation steps are the object kinds' own (`session_steps`); the binding,
//! the not-renewable rule and step 5 differ.
//!
//! - **Binding** (struct `0x1406` v1, the next free code of SEAM-14's `0x1403-0x14FF` block after `0x1403`
//!   BucketAdmin, `0x1404` WriterLock and `0x1405` ReplicaWrite): the namespace, the holder node (role `Storage` only),
//!   the read generation (the SEAM-11 placement generation the coordinator's kernel resolved the holder under), the
//!   object generation (the SEAM-02 `InternalGenerationId` every named record was written under; nv-stx7's SEAM-14
//!   ruling of 23 November 2026 on DESIGN's v8 capability bullet), the purpose (Reconstruct, Repair or Read) and the record IDs (1..=[`MAX_FETCH_RECORDS`], strictly ascending, so the
//!   encoding is canonical).
//! - **Body**: the binding, the holder's admission, ops exactly [`CapOps::FETCH`] (never `READ`), no `io`, the empty
//!   extension context. No principal and no guard digest: a peer fetch carries no S3 key and returns stored bytes only.
//! - **Header**: never renewable; a renewable kind 7 header is refused at step 1.
//! - **Step 5**: the request's scope, holder, read generation, object generation and purpose equal the token's, and every record it
//!   fetches is one the token names. **Step 6**: the holder's admission and the read generation are current
//!   ([`PeerFetchCurrencyCheck`]); a stale one is `AUZ_STALE_GENERATION`.

use nv_stx_types::Cbe;
#[cfg(feature = "mint-peer-fetch")]
use nv_stx_types::canon::Writer;
use nv_stx_types::canon::{Reader, StructCode};
use nv_stx_types::context::{AdmissionRef, ExtensionContext};
use nv_stx_types::generation::PlacementGeneration;
use nv_stx_types::id::{InternalGenerationId, RecordId, ScopedCapabilityId};
use nv_stx_types::scope::NamespaceScope;
#[cfg(feature = "mint-peer-fetch")]
use nv_stx_types::topology::InstanceRef;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use super::{
    CapHeader, CapKind, CapOps, HolderContext, Refusal, SeenTable, TAG_LEN, body_code, check_ops,
    decode_header, dm, invalid, session_steps,
};
#[cfg(feature = "mint-peer-fetch")]
use super::{HolderBinding, MAX_TOKEN_LEN, MAX_TTL_MS, SessionCapKey, encode_header};
use crate::error::AuthError;

/// DM-CBE struct code of `PeerFetchBinding v1` (SEAM-14 block: `0x1401`/`0x1402` are the token's header and body,
/// `0x1403-0x1405` the BucketAdmin, WriterLock and ReplicaWrite bindings; this is the next free code of `0x1403-0x14FF`;
/// row owed in the docs PR).
pub const PEER_FETCH_BINDING_CODE: u16 = 0x1406;
/// Schema version of `PeerFetchBinding`.
pub const PEER_FETCH_BINDING_VERSION: u16 = 1;
/// The most record IDs one `PeerFetch` token binds: as `ReplicaWrite`, 128 × 16 bytes keeps the token well inside
/// 4,096 bytes.
pub const MAX_FETCH_RECORDS: usize = 128;

/// Why a peer fetches (SEAM-08 §3.23 `FetchSource.purpose`; codes as nv-stx8's v8 ruling: 0 unspecified, 1
/// ComputeOffload, 2 Reconstruct, 3 Repair, 4 Read, append-only). ComputeOffload is not bindable in this version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FetchPurpose {
    /// 2: rebuild a missing EC member from the fetched ones (S6e).
    Reconstruct = 2,
    /// 3: re-protection input (S6e, S6r).
    Repair = 3,
    /// 4: a client GET's remote member (S4f; S4.32 design §7 Q14).
    Read = 4,
}

impl FetchPurpose {
    /// The wire code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The purpose of `code`, or `None` (0, ComputeOffload, or unassigned).
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            2 => Some(Self::Reconstruct),
            3 => Some(Self::Repair),
            4 => Some(Self::Read),
            _ => None,
        }
    }
}

/// What a `PeerFetch` token binds (struct `0x1406` v1, the first field of its `CapBody`). Decoded at the holder as a
/// claim and compared field by field with the fetch ([`verify_peer_fetch`] step 5); it authorizes nothing by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerFetchBinding {
    /// Tenant and namespace.
    pub scope: NamespaceScope,
    /// The holder node; its role is always `Storage`.
    pub target: ServiceInstanceRef,
    /// The read generation: the placement generation the coordinator's kernel resolved this holder under (SEAM-11
    /// §3.20).
    pub read_generation: PlacementGeneration,
    /// The object generation: the publication (`InternalGenerationId`) every named record was written under. The
    /// holder also checks each record against its own record of that generation (SEAM-08 §3.23 holder rule).
    pub generation: InternalGenerationId,
    /// Why the coordinator fetches; the request's purpose must equal it.
    pub purpose: FetchPurpose,
    /// The records the coordinator may fetch from the holder: 1..=128, strictly ascending.
    pub record_ids: Vec<RecordId>,
}

fn binding_code() -> Result<StructCode, AuthError> {
    StructCode::new(PEER_FETCH_BINDING_CODE).map_err(|_| invalid())
}

/// The binding's shape: a `Storage` holder and 1..=128 strictly ascending record IDs (canonical, no duplicate).
fn check_shape(target: &ServiceInstanceRef, ids: &[RecordId]) -> Result<(), AuthError> {
    if target.role != ServiceRole::Storage || ids.is_empty() || ids.len() > MAX_FETCH_RECORDS {
        return Err(invalid());
    }
    if ids.windows(2).any(|w| match w {
        [a, b] => a.as_bytes() >= b.as_bytes(),
        _ => true,
    }) {
        return Err(invalid());
    }
    Ok(())
}

impl PeerFetchBinding {
    #[cfg(feature = "mint-peer-fetch")]
    fn encode(&self, w: &mut Writer) -> Result<(), AuthError> {
        check_shape(&self.target, &self.record_ids)?;
        w.struct_header(binding_code()?, PEER_FETCH_BINDING_VERSION);
        self.scope.encode(w);
        self.target.encode(w);
        self.read_generation.encode(w);
        self.generation.encode(w);
        w.u8(self.purpose.code());
        let n = u16::try_from(self.record_ids.len()).map_err(|_| invalid())?;
        w.u16(n);
        for id in &self.record_ids {
            id.encode(w);
        }
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, AuthError> {
        if r.struct_header(binding_code()?).map_err(dm)? != PEER_FETCH_BINDING_VERSION {
            return Err(invalid());
        }
        let scope = NamespaceScope::decode(r).map_err(dm)?;
        let target = ServiceInstanceRef::decode(r).map_err(dm)?;
        let read_generation = PlacementGeneration::decode(r).map_err(dm)?;
        let generation = InternalGenerationId::decode(r).map_err(dm)?;
        // an unknown or unbindable purpose is refused, never defaulted
        let purpose =
            FetchPurpose::from_code(u32::from(r.u8().map_err(dm)?)).ok_or_else(invalid)?;
        let n = usize::from(r.u16().map_err(dm)?);
        // bounded before any allocation: an over-long list is refused, never read
        if n == 0 || n > MAX_FETCH_RECORDS {
            return Err(invalid());
        }
        let mut record_ids = Vec::with_capacity(n);
        for _ in 0..n {
            record_ids.push(RecordId::decode(r).map_err(dm)?);
        }
        check_shape(&target, &record_ids)?;
        Ok(Self {
            scope,
            target,
            read_generation,
            generation,
            purpose,
            record_ids,
        })
    }
}

/// What the coordinator's kernel puts in a `PeerFetch` token; only the kernel enables `mint-peer-fetch`.
#[cfg(feature = "mint-peer-fetch")]
#[derive(Debug)]
pub struct PeerFetchMintRequest<'a> {
    /// Fresh CSPRNG ID, minted by the kernel.
    pub capability_id: ScopedCapabilityId,
    /// The issuing (coordinator) kernel's instance.
    pub issuer: InstanceRef,
    /// The holder: the peer storage instance and its device context.
    pub holder: HolderBinding,
    /// Issuer trusted time, or 0 when untrusted (OD-AUZ-05).
    pub issued_at_ms: u64,
    /// Lifetime, 1..=300,000 ms.
    pub ttl_ms: u32,
    /// What the token binds.
    pub binding: &'a PeerFetchBinding,
    /// The holder's current admission.
    pub admission: AdmissionRef,
}

/// Builds a `PeerFetch` (kind 7) token under `key`: ops exactly `FETCH`, no `io`, not renewable.
///
/// # Errors
/// `AUZ_CAPABILITY_INVALID` for a field out of its bounds (ttl, an all-zero device digest, a holder whose role is not
/// `Storage`, no record or more than 128, record IDs not strictly ascending) or a token above 4,096 bytes.
// SEAM-14 INV-AUZ-34: only the kernel mints (feature `mint-peer-fetch`, SEAM-01 [mint] "nv-stx-auth/mint-peer-fetch").
// The feature exposes this minter alone, never `mint`, `mint_bucket_admin`, `mint_writer_lock` or `mint_replica_write`:
// Cargo unifies it into storage's own nv-stx-auth edge, so storage code can mint kind 7 directly, bypassing the kernel
// issuer's R1-R4, but no other kind; such a token can only FETCH stored bytes of the namespace it names
#[cfg(feature = "mint-peer-fetch")]
pub fn mint_peer_fetch(
    req: &PeerFetchMintRequest<'_>,
    key: &SessionCapKey,
) -> Result<Vec<u8>, AuthError> {
    if req.ttl_ms == 0 || req.ttl_ms > MAX_TTL_MS {
        return Err(invalid());
    }
    let header = encode_header(
        CapKind::PeerFetch,
        false,
        &req.capability_id,
        &req.issuer,
        &req.holder,
        key,
        req.issued_at_ms,
        req.ttl_ms,
        CapOps::FETCH,
    )?;
    let mut b = Writer::new();
    b.struct_header(body_code()?, 1);
    req.binding.encode(&mut b)?;
    req.admission.encode(&mut b);
    b.u32(CapOps::FETCH.bits());
    b.u8(0);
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

/// A decoded `PeerFetch` body (step 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerFetchBodyClaim {
    /// The binding as claimed by the token.
    pub binding: PeerFetchBinding,
    /// Holder admission.
    pub admission: AdmissionRef,
    /// Ops (exactly `FETCH`).
    pub ops: CapOps,
}

fn decode_body(r: &mut Reader<'_>) -> Result<PeerFetchBodyClaim, AuthError> {
    if r.struct_header(body_code()?).map_err(dm)? != 1 {
        return Err(invalid());
    }
    let binding = PeerFetchBinding::decode(r)?;
    let admission = AdmissionRef::decode(r).map_err(dm)?;
    let ops = CapOps(r.u32().map_err(dm)?);
    check_ops(CapKind::PeerFetch, ops)?;
    // a peer fetch carries no SEAM-05 io fields
    if r.u8().map_err(dm)? != 0 {
        return Err(invalid());
    }
    // SEAM-02 INV-DM-10: an extension entry this version cannot carry is refused, never skipped
    ExtensionContext::decode(r).map_err(dm)?;
    Ok(PeerFetchBodyClaim {
        binding,
        admission,
        ops,
    })
}

/// The fetch the holder is about to serve (step 5). Every field comes from the holder's own reading of the request
/// and of itself, never from the token.
#[derive(Debug)]
pub struct PeerFetchRequestFacts<'a> {
    /// The envelope's tenant and namespace.
    pub scope: &'a NamespaceScope,
    /// This holder: its node (from its own identity) and role `Storage`.
    pub target: &'a ServiceInstanceRef,
    /// The read generation the request names.
    pub read_generation: PlacementGeneration,
    /// The object generation the request names.
    pub generation: &'a InternalGenerationId,
    /// The purpose the request names.
    pub purpose: FetchPurpose,
    /// The records the request fetches.
    pub record_ids: &'a [RecordId],
}

/// Steps 6 and 7 for a `PeerFetch` token; an error is a failed read and refuses (fail closed).
pub trait PeerFetchCurrencyCheck {
    /// The holder's admission and the binding's read generation are current on this holder.
    ///
    /// # Errors
    /// A failed read of current authority.
    fn is_current(&self, header: &CapHeader, body: &PeerFetchBodyClaim) -> Result<bool, AuthError>;
    /// The token is on the session's revocation list.
    ///
    /// # Errors
    /// A failed read of the revocation list.
    fn is_revoked(&self, id: &ScopedCapabilityId) -> Result<bool, AuthError>;
}

/// A `PeerFetch` token that passed every step. Built only by [`verify_peer_fetch`]; not `Clone`.
#[derive(Debug)]
pub struct VerifiedPeerFetch {
    header: CapHeader,
    body: PeerFetchBodyClaim,
}

impl VerifiedPeerFetch {
    /// The verified header.
    pub fn header(&self) -> &CapHeader {
        &self.header
    }

    /// The verified body.
    pub fn body(&self) -> &PeerFetchBodyClaim {
        &self.body
    }
}

/// SEAM-14 §3.15 verification of a `PeerFetch` (kind 7) token at the holder, steps 1-7 in the object kinds' order;
/// the first failure refuses with no partial result. Any other kind, and a renewable kind 7 header, is refused at
/// step 1.
///
/// # Errors
/// Step 1, 2, 3a, 4, 5, 7: `AUZ_CAPABILITY_INVALID` (3a with `security_event`); step 3b, 6: `AUZ_STALE_GENERATION`;
/// a failed read in step 6 or 7 refuses with that error.
pub fn verify_peer_fetch(
    token: &[u8],
    holder: &HolderContext<'_>,
    request: &PeerFetchRequestFacts<'_>,
    currency: &dyn PeerFetchCurrencyCheck,
    seen: &mut SeenTable,
) -> Result<VerifiedPeerFetch, Refusal> {
    // step 1: bounded decode, before any parsing
    if token.len() > super::MAX_TOKEN_LEN || token.len() < TAG_LEN {
        return Err(invalid().into());
    }
    let mut r = Reader::new(token);
    let header = decode_header(&mut r)?;
    // SEAM-14 INV-AUZ-32: only kind 7 fetches, and a fetch token is never renewable
    if header.kind != CapKind::PeerFetch || header.renewable {
        return Err(invalid().into());
    }
    let header_end = token.len() - r.remaining();
    let body = decode_body(&mut r)?;
    let body_end = token.len() - r.remaining();
    let tag = r.take(TAG_LEN).map_err(dm)?;
    r.finish().map_err(dm)?;
    // steps 2-4
    session_steps(
        token,
        header_end,
        body_end,
        tag,
        &header,
        holder,
        Some(seen),
    )?;
    // step 5: the fetch is the token's: same namespace, holder, read generation, object generation and purpose, and every record it reads
    // is one the token names (binary search over the canonical ascending list)
    let claim = &body.binding;
    // SEAM-14 INV-AUZ-31: a token for another namespace, node, read or object generation, purpose or record fetches
    // nothing
    if claim.scope != *request.scope
        || claim.target != *request.target
        || claim.read_generation != request.read_generation
        || claim.generation != *request.generation
        || claim.purpose != request.purpose
        || body.ops != CapOps::FETCH
        || request.record_ids.is_empty()
        || request.record_ids.iter().any(|id| {
            claim
                .record_ids
                .binary_search_by(|c| c.as_bytes().cmp(id.as_bytes()))
                .is_err()
        })
    {
        return Err(invalid().into());
    }
    // step 6: admission and read generation current; a failed read refuses
    if !currency.is_current(&header, &body)? {
        return Err(AuthError::StaleGeneration.into());
    }
    // step 7: not revoked; a failed read refuses
    if currency.is_revoked(&header.capability_id)? {
        return Err(invalid().into());
    }
    Ok(VerifiedPeerFetch { header, body })
}
