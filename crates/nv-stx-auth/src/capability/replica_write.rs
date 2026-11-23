//! Kind 6, `ReplicaWrite` (S4.32 slice S2; SEAM-14 §3.15 table row "storage kernel → peer storage, replica/fragment
//! write (no S3 key)"; SEAM-05 §3.22 binding `commit_id`, `record_ids`, `allocation`, `placement_generation`). The token
//! one coordinator storage kernel hands one peer storage target over their C4 session, so the target writes the records
//! of one commit into its OWN allocation (SEAM-08 §3.23 `StageProtected`). The header, the MAC, the holder, the lifetime
//! and the revocation steps are the object kinds' own (`session_steps`); only the binding and step 5 differ.
//!
//! - **Binding** (struct `0x1405` v1): the namespace, the commit, the target's allocation, the target node (role
//!   `Storage` only), the placement generation the coordinator validated the target under, and the record IDs the
//!   commit may stage there (1..=[`MAX_REPLICA_RECORDS`], strictly ascending, so the encoding is canonical).
//! - **Body**: the binding, the holder's admission, ops exactly `STAGE`, no `io`, the empty extension context. There is
//!   no principal and no guard digest: a peer stage carries no S3 key and authorizes no publication (publication is the
//!   coordinator's CP-019 transaction, SEAM-08 §3.23).
//! - **Step 5**: the request's scope, commit, allocation, target and placement generation equal the token's, and every
//!   record it stages is one the token names. **Step 6**: the holder's admission and the placement generation are
//!   current ([`ReplicaWriteCurrencyCheck`]); a stale one is `AUZ_STALE_GENERATION`.

use nv_stx_types::Cbe;
#[cfg(feature = "mint-replica-write")]
use nv_stx_types::canon::Writer;
use nv_stx_types::canon::{Reader, StructCode};
use nv_stx_types::context::{AdmissionRef, ExtensionContext};
use nv_stx_types::generation::PlacementGeneration;
use nv_stx_types::id::{AllocationId, CommitId, RecordId, ScopedCapabilityId};
use nv_stx_types::scope::NamespaceScope;
#[cfg(feature = "mint-replica-write")]
use nv_stx_types::topology::InstanceRef;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use super::{
    CapHeader, CapKind, CapOps, HolderContext, Refusal, SeenTable, TAG_LEN, body_code, check_ops,
    decode_header, dm, invalid, session_steps,
};
#[cfg(feature = "mint-replica-write")]
use super::{HolderBinding, MAX_TOKEN_LEN, MAX_TTL_MS, SessionCapKey, encode_header};
use crate::error::AuthError;

/// DM-CBE struct code of `ReplicaWriteBinding v1` (SEAM-14 block, the next free code of `0x1403-0x14FF`; row owed in
/// the docs PR).
pub const REPLICA_WRITE_BINDING_CODE: u16 = 0x1405;
/// Schema version of `ReplicaWriteBinding`.
pub const REPLICA_WRITE_BINDING_VERSION: u16 = 1;
/// The most record IDs one `ReplicaWrite` token binds: 128 × 16 bytes keeps the token well inside 4,096 bytes.
pub const MAX_REPLICA_RECORDS: usize = 128;

/// (S4.32 S5 part 3; the SEAM-08 co-owner nv-stx8's ruling (a); the encoding is the SEAM-14 owner's, nv-stx7) Where a
/// `ReplicaWrite` stage writes: an allocation the coordinator names, or the TARGET-CHOSEN marker, with which the target
/// picks its own current write allocation of the namespace (its write-scope path and its INV-TOP-12 placement verdict).
///
/// On the wire (the binding's 16 bytes and `StageProtected.allocation`) the marker is 16 zero bytes
/// ([`TARGET_CHOSEN_WIRE`]); a named allocation is its own non-zero bytes, unchanged from v1. `AllocationId` itself
/// still refuses all zero: the marker is read only here, on this one field. The two never compare equal: marker equals
/// marker, an allocation equals the same allocation, and neither is a wildcard for the other (step 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicaAllocation {
    /// The target chooses its own current write allocation of the namespace.
    TargetChosen,
    /// This allocation of the target's.
    Named(AllocationId),
}

/// The wire form of [`ReplicaAllocation::TargetChosen`]: 16 zero bytes (an `AllocationId` is never all zero).
pub const TARGET_CHOSEN_WIRE: [u8; 16] = [0u8; 16];

impl ReplicaAllocation {
    /// The field's 16 wire bytes: [`TARGET_CHOSEN_WIRE`] for the marker, else the allocation's own.
    pub const fn to_wire(&self) -> [u8; 16] {
        match self {
            Self::TargetChosen => TARGET_CHOSEN_WIRE,
            Self::Named(a) => *a.as_bytes(),
        }
    }

    /// The field read from its 16 wire bytes: exactly [`TARGET_CHOSEN_WIRE`] is the marker; anything else must be a
    /// named allocation, and bytes `AllocationId` refuses are refused here too (never read as the marker).
    ///
    /// # Errors
    /// `AllocationId::from_bytes`'s refusal of bytes that are not the marker.
    pub fn from_wire(b: [u8; 16]) -> Result<Self, nv_stx_types::DomainError> {
        // SEAM-14 INV-AUZ-32: the marker is the one explicit byte pattern, never the fallback of a failed decode
        if b == TARGET_CHOSEN_WIRE {
            return Ok(Self::TargetChosen);
        }
        AllocationId::from_bytes(b).map(Self::Named)
    }
}

/// What a `ReplicaWrite` token binds (struct `0x1405` v1, the first field of its `CapBody`). Decoded at the target as
/// a claim and compared field by field with the stage ([`verify_replica_write`] step 5); it authorizes nothing by
/// itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaWriteBinding {
    /// Tenant and namespace.
    pub scope: NamespaceScope,
    /// The commit whose records the target stages.
    pub commit_id: CommitId,
    /// The TARGET's allocation of the namespace, or (S4.32 S5 part 3) the target-chosen marker: the target writes into
    /// its own allocation only, never a reference to the coordinator's.
    pub allocation: ReplicaAllocation,
    /// The target node; its role is always `Storage`.
    pub target: ServiceInstanceRef,
    /// The placement generation the coordinator's kernel validated the target under (SEAM-11 §3.20).
    pub placement: PlacementGeneration,
    /// The records the commit may stage on the target: 1..=128, strictly ascending.
    pub record_ids: Vec<RecordId>,
}

fn binding_code() -> Result<StructCode, AuthError> {
    StructCode::new(REPLICA_WRITE_BINDING_CODE).map_err(|_| invalid())
}

/// The binding's shape: a `Storage` target and 1..=128 strictly ascending record IDs (canonical, no duplicate).
fn check_shape(target: &ServiceInstanceRef, ids: &[RecordId]) -> Result<(), AuthError> {
    if target.role != ServiceRole::Storage || ids.is_empty() || ids.len() > MAX_REPLICA_RECORDS {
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

impl ReplicaWriteBinding {
    #[cfg(feature = "mint-replica-write")]
    fn encode(&self, w: &mut Writer) -> Result<(), AuthError> {
        check_shape(&self.target, &self.record_ids)?;
        w.struct_header(binding_code()?, REPLICA_WRITE_BINDING_VERSION);
        self.scope.encode(w);
        self.commit_id.encode(w);
        // SEAM-14 INV-AUZ-32: the marker's 16 zero bytes, or the allocation's own (v1's bytes, unchanged)
        w.raw(&self.allocation.to_wire());
        self.target.encode(w);
        self.placement.encode(w);
        let n = u16::try_from(self.record_ids.len()).map_err(|_| invalid())?;
        w.u16(n);
        for id in &self.record_ids {
            id.encode(w);
        }
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, AuthError> {
        if r.struct_header(binding_code()?).map_err(dm)? != REPLICA_WRITE_BINDING_VERSION {
            return Err(invalid());
        }
        let scope = NamespaceScope::decode(r).map_err(dm)?;
        let commit_id = CommitId::decode(r).map_err(dm)?;
        let allocation = ReplicaAllocation::from_wire(r.array().map_err(dm)?).map_err(dm)?;
        let target = ServiceInstanceRef::decode(r).map_err(dm)?;
        let placement = PlacementGeneration::decode(r).map_err(dm)?;
        let n = usize::from(r.u16().map_err(dm)?);
        // bounded before any allocation: an over-long list is refused, never read
        if n == 0 || n > MAX_REPLICA_RECORDS {
            return Err(invalid());
        }
        let mut record_ids = Vec::with_capacity(n);
        for _ in 0..n {
            record_ids.push(RecordId::decode(r).map_err(dm)?);
        }
        check_shape(&target, &record_ids)?;
        Ok(Self {
            scope,
            commit_id,
            allocation,
            target,
            placement,
            record_ids,
        })
    }
}

/// What the coordinator's kernel puts in a `ReplicaWrite` token; only the kernel enables `mint-replica-write`.
#[cfg(feature = "mint-replica-write")]
#[derive(Debug)]
pub struct ReplicaWriteMintRequest<'a> {
    /// Fresh CSPRNG ID, minted by the kernel.
    pub capability_id: ScopedCapabilityId,
    /// The issuing (coordinator) kernel's instance.
    pub issuer: InstanceRef,
    /// The holder: the target storage instance and its device context.
    pub holder: HolderBinding,
    /// Issuer trusted time, or 0 when untrusted (OD-AUZ-05).
    pub issued_at_ms: u64,
    /// Lifetime, 1..=300,000 ms.
    pub ttl_ms: u32,
    /// What the token binds.
    pub binding: &'a ReplicaWriteBinding,
    /// The holder's current admission.
    pub admission: AdmissionRef,
}

/// Builds a `ReplicaWrite` (kind 6) token under `key`: ops exactly `STAGE`, no `io`, not renewable.
///
/// # Errors
/// `AUZ_CAPABILITY_INVALID` for a field out of its bounds (ttl, an all-zero device digest, a target whose role is not
/// `Storage`, no record or more than 128, record IDs not strictly ascending) or a token above 4,096 bytes.
// SEAM-14 INV-AUZ-34: only the kernel mints (feature `mint-replica-write`, SEAM-01 [mint]
// "nv-stx-auth/mint-replica-write"). The feature exposes this minter alone, never `mint`, `mint_bucket_admin` or
// `mint_writer_lock`: Cargo unifies it into storage's own nv-stx-auth edge, so storage code can mint kind 6 directly,
// bypassing the kernel issuer's R1-R4, but no other kind; such a token can stage only, and an unpublished stage is
// reclaimed
#[cfg(feature = "mint-replica-write")]
pub fn mint_replica_write(
    req: &ReplicaWriteMintRequest<'_>,
    key: &SessionCapKey,
) -> Result<Vec<u8>, AuthError> {
    if req.ttl_ms == 0 || req.ttl_ms > MAX_TTL_MS {
        return Err(invalid());
    }
    let header = encode_header(
        CapKind::ReplicaWrite,
        false,
        &req.capability_id,
        &req.issuer,
        &req.holder,
        key,
        req.issued_at_ms,
        req.ttl_ms,
        CapOps::STAGE,
    )?;
    let mut b = Writer::new();
    b.struct_header(body_code()?, 1);
    req.binding.encode(&mut b)?;
    req.admission.encode(&mut b);
    b.u32(CapOps::STAGE.bits());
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

/// A decoded `ReplicaWrite` body (step 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaWriteBodyClaim {
    /// The binding as claimed by the token.
    pub binding: ReplicaWriteBinding,
    /// Holder admission.
    pub admission: AdmissionRef,
    /// Ops (exactly `STAGE`).
    pub ops: CapOps,
}

fn decode_body(r: &mut Reader<'_>) -> Result<ReplicaWriteBodyClaim, AuthError> {
    if r.struct_header(body_code()?).map_err(dm)? != 1 {
        return Err(invalid());
    }
    let binding = ReplicaWriteBinding::decode(r)?;
    let admission = AdmissionRef::decode(r).map_err(dm)?;
    let ops = CapOps(r.u32().map_err(dm)?);
    check_ops(CapKind::ReplicaWrite, ops)?;
    // a peer stage carries no SEAM-05 io fields
    if r.u8().map_err(dm)? != 0 {
        return Err(invalid());
    }
    // SEAM-02 INV-DM-10: an extension entry this version cannot carry is refused, never skipped
    ExtensionContext::decode(r).map_err(dm)?;
    Ok(ReplicaWriteBodyClaim {
        binding,
        admission,
        ops,
    })
}

/// The stage the target is about to execute (step 5). Every field comes from the target's own reading of the request
/// and of itself, never from the token.
#[derive(Debug)]
pub struct ReplicaWriteRequestFacts<'a> {
    /// The envelope's tenant and namespace.
    pub scope: &'a NamespaceScope,
    /// The envelope's commit.
    pub commit_id: &'a CommitId,
    /// The allocation the stage names (`StageProtected.allocation`, read with [`ReplicaAllocation::from_wire`]): its
    /// own allocation of `scope`, or the target-chosen marker.
    pub allocation: &'a ReplicaAllocation,
    /// This target: its node (from its own identity) and role `Storage`.
    pub target: &'a ServiceInstanceRef,
    /// The placement generation the stage names.
    pub placement: PlacementGeneration,
    /// The records the stage writes.
    pub record_ids: &'a [RecordId],
}

/// Steps 6 and 7 for a `ReplicaWrite` token; an error is a failed read and refuses (fail closed).
pub trait ReplicaWriteCurrencyCheck {
    /// The holder's admission and the binding's placement generation are current on this target.
    ///
    /// # Errors
    /// A failed read of current authority.
    fn is_current(
        &self,
        header: &CapHeader,
        body: &ReplicaWriteBodyClaim,
    ) -> Result<bool, AuthError>;
    /// The token is on the session's revocation list.
    ///
    /// # Errors
    /// A failed read of the revocation list.
    fn is_revoked(&self, id: &ScopedCapabilityId) -> Result<bool, AuthError>;
}

/// A `ReplicaWrite` token that passed every step. Built only by [`verify_replica_write`]; not `Clone`.
#[derive(Debug)]
pub struct VerifiedReplicaWrite {
    header: CapHeader,
    body: ReplicaWriteBodyClaim,
}

impl VerifiedReplicaWrite {
    /// The verified header.
    pub fn header(&self) -> &CapHeader {
        &self.header
    }

    /// The verified body.
    pub fn body(&self) -> &ReplicaWriteBodyClaim {
        &self.body
    }
}

/// SEAM-14 §3.15 verification of a `ReplicaWrite` (kind 6) token at the target, steps 1-7 in the object kinds' order;
/// the first failure refuses with no partial result. Any other kind is refused at step 1.
///
/// # Errors
/// Step 1, 2, 3a, 4, 5, 7: `AUZ_CAPABILITY_INVALID` (3a with `security_event`); step 3b, 6: `AUZ_STALE_GENERATION`;
/// a failed read in step 6 or 7 refuses with that error.
pub fn verify_replica_write(
    token: &[u8],
    holder: &HolderContext<'_>,
    request: &ReplicaWriteRequestFacts<'_>,
    currency: &dyn ReplicaWriteCurrencyCheck,
    seen: &mut SeenTable,
) -> Result<VerifiedReplicaWrite, Refusal> {
    // step 1: bounded decode, before any parsing
    if token.len() > super::MAX_TOKEN_LEN || token.len() < TAG_LEN {
        return Err(invalid().into());
    }
    let mut r = Reader::new(token);
    let header = decode_header(&mut r)?;
    if header.kind != CapKind::ReplicaWrite {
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
    // step 5: the stage is the token's: same namespace, commit, allocation, target and placement generation, and every
    // record it writes is one the token names (binary search over the canonical ascending list)
    let claim = &body.binding;
    // SEAM-14 INV-AUZ-31: a token for another namespace, allocation, node or placement generation stages nothing
    // SEAM-14 INV-AUZ-32: (S4.32 S5 part 3) the allocation compares as it is, marker == marker and an allocation == the
    // same allocation; a marker against an allocation, either way round, is refused (never a wildcard)
    if claim.scope != *request.scope
        || claim.commit_id != *request.commit_id
        || claim.allocation != *request.allocation
        || claim.target != *request.target
        || claim.placement != request.placement
        || body.ops != CapOps::STAGE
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
    // step 6: admission and placement generation current; a failed read refuses
    if !currency.is_current(&header, &body)? {
        return Err(AuthError::StaleGeneration.into());
    }
    // step 7: not revoked; a failed read refuses
    if currency.is_revoked(&header.capability_id)? {
        return Err(invalid().into());
    }
    Ok(VerifiedReplicaWrite { header, body })
}

#[cfg(test)]
mod allocation_wire_tests {
    use super::{AllocationId, ReplicaAllocation, TARGET_CHOSEN_WIRE};

    /// S4.32 S5 part 3 (LOW-1): `from_wire` reads the marker only from exactly [`TARGET_CHOSEN_WIRE`]. ALLOW: the 16
    /// zero bytes are the marker and round-trip. DENY of a fallback: every pattern one byte away from the marker (each
    /// position set to 1 and to 0xFF) is a NAMED allocation of those very bytes, never the marker; `AllocationId` has no
    /// refusal other than all zero, so no non-marker bytes decode as anything but `Named`, and its own refusal of all zero
    /// is never what makes the marker.
    #[test]
    fn s432_s5_the_marker_is_read_only_from_its_exact_bytes() {
        assert_eq!(
            ReplicaAllocation::from_wire(TARGET_CHOSEN_WIRE),
            Ok(ReplicaAllocation::TargetChosen)
        );
        assert_eq!(
            ReplicaAllocation::TargetChosen.to_wire(),
            TARGET_CHOSEN_WIRE
        );
        assert!(AllocationId::from_bytes(TARGET_CHOSEN_WIRE).is_err());
        for i in 0..16 {
            for v in [1u8, 0xFF] {
                let mut b = TARGET_CHOSEN_WIRE;
                if let Some(x) = b.get_mut(i) {
                    *x = v;
                }
                let got = ReplicaAllocation::from_wire(b);
                assert!(
                    matches!(got, Ok(ReplicaAllocation::Named(a)) if *a.as_bytes() == b),
                    "byte {i} = {v:#x}: {got:?}"
                );
                assert_eq!(got.map(|a| a.to_wire()), Ok(b), "round trip");
            }
        }
    }
}
