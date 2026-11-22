//! S4.32 slice S2f: the coordinator storage kernel's `PeerFetch` (kind 7) issuer, behind the kernel feature
//! `peer-fetch-mint` (SEAM-01 `[kernel-features]`: nv-stx-storage alone; the SEAM-08 owner nv-stx8's decision of 23
//! November 2026: the coordinator's kernel mints the peer-fetch token, modeled on `ReplicaWrite`). xtask's grantee
//! check keeps the feature to nv-stx-storage. The feature enables `nv-stx-auth/mint-peer-fetch`, never
//! `nv-stx-auth/mint`, so the storage build has no generic minter. What remains, as for kind 6: Cargo unifies
//! `mint-peer-fetch` into storage's own direct nv-stx-auth dependency, so storage code can still call
//! `nv_stx_auth::capability::mint_peer_fetch` without this issuer's R1-R4. That is within storage's own kind: the
//! token can only `FETCH` stored bytes of the namespace it names (never decode, write, publish or delete).
//!
//! The rules, in order (each refusal is `AUZ_CAPABILITY_INVALID`, nothing minted, one `tracing::warn!` naming it):
//! - **R1** the context is kernel-minted and its access class fits the purpose: `Read` needs `AccessClass::Read` (a
//!   client GET's remote member); `Reconstruct` and `Repair` need `Read` or `Write` (a rebuild reads members to write a
//!   new piece; S6e mints that context). The namespace comes from that context, never a caller field;
//! - **R2** the holder is a storage worker whose admission names it, with a non-zero device context digest;
//! - **R3** 1..=128 record IDs (sorted and deduplicated here, so the binding is canonical);
//! - **R4** the lifetime is 1..=300,000 ms (default 30 s).
//!
//! The read generation is the coordinator's validated placement generation for the holder (SEAM-11 §3.20); this issuer
//! binds it as given and the holder checks it against its own (step 6). The object generation is, likewise, the
//! publication the coordinator resolved the records under (its ObjectVersion and RecordDirectory reads), bound as given;
//! the holder checks each record against its own RecordOwner `0x2B` row of that record, so a token naming another
//! generation fetches nothing (nv-stx7's SEAM-14 ruling of 23 November 2026).

use nv_stx_auth::capability::{
    DEFAULT_TTL_MS, FetchPurpose, HolderBinding, MAX_FETCH_RECORDS, MAX_TTL_MS, PeerFetchBinding,
    PeerFetchMintRequest, SessionCapKey, mint_peer_fetch,
};
use nv_stx_auth::error::AuthError;
use nv_stx_types::context::{AccessClass, AdmissionRef, RequestContext};
use nv_stx_types::generation::PlacementGeneration;
use nv_stx_types::id::{InternalGenerationId, RecordId, ScopedCapabilityId};
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};

/// The peer holder a `PeerFetch` token is for: from the holder's verified C4 HELLO_ACK and admission decision (never
/// the holder's self-report of anything else).
#[derive(Clone, Copy, Debug)]
pub struct FetchHolder {
    /// The holder's SEAM-11 instance and generation.
    pub instance: InstanceRef,
    /// Its service instance: its node, role `Storage`; must equal `admission.service`.
    pub service: ServiceInstanceRef,
    /// Its current admission.
    pub admission: AdmissionRef,
    /// `nv_stx_auth::capability::device_context_digest` over its verified decision; never all zero.
    pub device_context_digest: [u8; 16],
}

/// One `PeerFetch` issuance.
#[derive(Debug)]
pub struct PeerFetchIssue<'a> {
    /// The coordinator's kernel-minted context (the admitted GET, or the re-protector's rebuild).
    pub ctx: &'a RequestContext,
    /// Why the coordinator fetches.
    pub purpose: FetchPurpose,
    /// The placement generation the holder was resolved under.
    pub read_generation: PlacementGeneration,
    /// The object generation (`InternalGenerationId`) every record was written under.
    pub generation: InternalGenerationId,
    /// The records the holder may return.
    pub record_ids: &'a [RecordId],
    /// The holder.
    pub holder: FetchHolder,
    /// This coordinator kernel's SEAM-11 instance.
    pub issuer: InstanceRef,
    /// The caller's SEAM-06 trusted time, else 0 (OD-AUZ-05).
    pub issued_at_ms: u64,
    /// The lifetime; `None` is the default 30 s.
    pub ttl_ms: Option<u32>,
}

/// A minted `PeerFetch` token and its id. No accessor hands out the binding; `Debug` prints the id and the token length
/// only (SEAM-14 INV-AUZ-42).
pub struct IssuedPeerFetch {
    id: ScopedCapabilityId,
    token: Vec<u8>,
}

impl core::fmt::Debug for IssuedPeerFetch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-14 INV-AUZ-42: the token never reaches a diagnostic, only its length
        f.debug_struct("IssuedPeerFetch")
            .field("id", &self.id)
            .field("token_len", &self.token.len())
            .finish()
    }
}

impl IssuedPeerFetch {
    /// The token's id.
    pub fn id(&self) -> ScopedCapabilityId {
        self.id
    }

    /// The token bytes (SEAM-08 `FetchSource.capability`).
    pub fn token(&self) -> &[u8] {
        &self.token
    }
}

fn check(req: &PeerFetchIssue<'_>) -> Result<(u32, Vec<RecordId>), (&'static str, &'static str)> {
    let access = req.ctx.access();
    // SEAM-14 INV-AUZ-68: S6e tightening point: R1 lets any Read or Write context mint Reconstruct or Repair (nv-stx7's
    // interim ruling of 23 November 2026); S6e mints the re-protector's own context and narrows R1 to it (pinned by
    // storage's `s432_s2f_pin_a_read_context_minting_repair_succeeds_today`)
    let fits = match req.purpose {
        FetchPurpose::Read => access == AccessClass::Read,
        FetchPurpose::Reconstruct | FetchPurpose::Repair => {
            matches!(access, AccessClass::Read | AccessClass::Write)
        }
    };
    if !fits {
        return Err(("R1", "the context's access class does not fit the purpose"));
    }
    let t = &req.holder;
    // SEAM-14 INV-AUZ-34: the holder's admission is its own service's, and it is a storage worker
    if t.service != t.admission.service {
        return Err(("R2", "the holder's admission names another service"));
    }
    if t.service.role != ServiceRole::Storage {
        return Err(("R2", "the holder is not a storage worker"));
    }
    // SEAM-14 INV-AUZ-31: the holder's device context is bound; an empty one binds nothing
    if t.device_context_digest == [0u8; 16] {
        return Err(("R2", "the holder's device context digest is all zero"));
    }
    let mut ids = req.record_ids.to_vec();
    ids.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    ids.dedup();
    if ids.is_empty() || ids.len() > MAX_FETCH_RECORDS {
        return Err(("R3", "the record set is empty or above 128"));
    }
    let ttl = req.ttl_ms.unwrap_or(DEFAULT_TTL_MS);
    if ttl == 0 || ttl > MAX_TTL_MS {
        return Err(("R4", "the lifetime is outside 1..=300,000 ms"));
    }
    Ok((ttl, ids))
}

/// Issues one `PeerFetch` token (kind 7, ops exactly `FETCH`, not renewable) for one peer holder.
///
/// # Errors
/// `AUZ_CAPABILITY_INVALID`, with nothing minted, when a rule refuses or a field is outside `mint_peer_fetch`'s bounds.
// SEAM-14 INV-AUZ-68: a capability is issued only by the kernel, from a kernel-minted context
pub fn issue_peer_fetch(
    req: &PeerFetchIssue<'_>,
    capability_id: ScopedCapabilityId,
    key: &SessionCapKey,
) -> Result<IssuedPeerFetch, AuthError> {
    let (ttl_ms, record_ids) = match check(req) {
        Ok(t) => t,
        Err((rule, reason)) => {
            tracing::warn!(
                rule,
                reason,
                request_id = %req.ctx.request_id(),
                "SEAM-14 PeerFetch issuance refused"
            );
            return Err(AuthError::CapabilityInvalid);
        }
    };
    let binding = PeerFetchBinding {
        // SEAM-14 INV-AUZ-31: the namespace from the kernel-minted context, never a caller field
        scope: *req.ctx.scope(),
        target: req.holder.service,
        read_generation: req.read_generation,
        // SEAM-14 INV-AUZ-31: the token binds the internal generation the records were written under
        generation: req.generation,
        purpose: req.purpose,
        record_ids,
    };
    let minted = mint_peer_fetch(
        &PeerFetchMintRequest {
            capability_id,
            issuer: req.issuer,
            holder: HolderBinding {
                instance: req.holder.instance,
                device_context_digest: req.holder.device_context_digest,
            },
            issued_at_ms: req.issued_at_ms,
            ttl_ms,
            binding: &binding,
            admission: req.holder.admission,
        },
        key,
    );
    match minted {
        Ok(token) => Ok(IssuedPeerFetch {
            id: capability_id,
            token,
        }),
        Err(e) => {
            tracing::warn!(
                rule = "mint",
                reason = "a field is outside the token's bounds",
                request_id = %req.ctx.request_id(),
                "SEAM-14 PeerFetch issuance refused"
            );
            Err(e)
        }
    }
}
