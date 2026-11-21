//! S4.32 slice S2: the TARGET side of the storage-to-storage write path, SEAM-08 §3.23 C4 `PEER` (the coordinator, the
//! client side, is slice S4). A coordinator storage node sends `StageProtected` with the records of one commit and a
//! SEAM-14 `ReplicaWrite` (kind 6) token its kernel minted; this target:
//!
//! 1. serves PEER only on a session whose verified peer role is `Storage` ([`nv_stx_rpc::peer::session_allowed`]); an
//!    lb session's PEER request is `METHOD_UNSUPPORTED` before anything is parsed;
//! 2. checks the envelope's structure ([`nv_stx_rpc::peer::validate_peer_envelope`]);
//! 3. verifies the token at every step of SEAM-14 §3.15 against ITS OWN facts: the namespace of the envelope, the
//!    commit, the allocation the stage names, this node, the placement generation, and the records
//!    ([`nv_stx_auth::capability::verify_replica_write`]); step 6 compares the token's placement generation with this
//!    node's current one, so an expired generation stages nothing;
//! 4. resolves the allocation as this node's own WRITE scope of that namespace ([`StageHost::write_scope`]), never a
//!    reference to the coordinator's: the records are a COPY written into this node's allocation;
//! 5. checks each payload against the digest the coordinator sent, then writes the batch through the node's
//!    [`DynDriveIo`] (the same `EncodedStore::write_records` path, on the drive's own threads, as a local PUT's copy);
//! 6. answers `StageReceipt` only after `WriteDone` holds one SEAM-04 `DurabilityReceipt` per record, each issued after
//!    the `fdatasync` that covers it (INV-PF-11) and each naming THIS node; each carries the SHA-256 of the payload
//!    bytes the store wrote (the buffers `WriteDone` hands back, unchanged), so the coordinator can refuse a torn or
//!    wrong write (SEAM-04 owner nv-stx5's LOW-c). A write that fails (a failed `fdatasync` included) answers the
//!    store's error and no receipt, and the stage is `Abandoned`.
//!
//! `AbandonStage` and `StageStatus` act only on stages the same peer node opened. An abandoned stage's records are
//! orphans for the reclaimer under the coordinator's expired staging lease (SEAM-05 §3.25; the reclaimer's handling of
//! a foreign coordinator's lease is S4's test).
//!
//! Its first product caller is the acceptor's C4 arm (the Storage-role HELLO admission, a follow-up of S2); until then
//! only its tests reach it.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S2: the acceptor's C4 arm (the Storage-role HELLO admission, a follow-up) is the first product caller"
    )
)]

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use aws_lc_rs::digest;
use nv_stx_auth::capability::{
    CapHeader, HolderContext, Refusal, ReplicaWriteBodyClaim, ReplicaWriteCurrencyCheck,
    ReplicaWriteRequestFacts, SeenTable, SessionCapKey, verify_replica_write,
};
use nv_stx_auth::error::AuthError;
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{Representation, StoreScope, WriteIo};
use nv_stx_errors::{ErrorCode, NvStxError, auz, err, io};
use nv_stx_format::desc::MediaClass;
use nv_stx_format::locator::encode_locator;
use nv_stx_format::record::{RecordKind, Tlv};
use nv_stx_format::segment::LaneClass;
use nv_stx_object_io::pipeline::drive_io::{DriveId, DynDriveIo, OwnedRecord, WriteJob};
use nv_stx_rpc::exec::ExecError;
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::peer::{self, PeerRequest, state};
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::peer as pp;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::AdmissionRef;
use nv_stx_types::generation::PlacementGeneration;
use nv_stx_types::id::{
    AllocationId, CommitId, NamespaceId, NodeId, RecordId, ScopedCapabilityId, SecurityDomainId,
    StagingLeaseId, TenantId,
};
use nv_stx_types::repr::ReprTag;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};

/// The most stages one target remembers (Reserved, Durable or Abandoned); a full table first forgets its terminal
/// entries and then refuses a new stage (`DECLINED_OVERLOAD`), never a live one.
pub(crate) const MAX_STAGES: usize = 4096;
/// The per-session first-seen table of capability step 4.
const SEEN_PER_SESSION: usize = 1024;

/// What a peer stage needs of this node's data path.
pub(crate) trait StageHost: Send + Sync {
    /// This node's pool holding `allocation`, which must be an allocation of `scope`'s namespace that takes writes
    /// (its placement verdict valid), and its kernel WRITE store scope under `capability`; `None` otherwise.
    fn write_scope(
        &self,
        scope: &NamespaceScope,
        allocation: AllocationId,
        capability: ScopedCapabilityId,
    ) -> Option<(DriveId, StoreScope)>;
    /// This node's current placement generation (SEAM-11 §3.20); `None` when it cannot be read (fail closed).
    fn placement_generation(&self) -> Option<PlacementGeneration>;
    /// This node's drives.
    fn drives(&self) -> &dyn DynDriveIo;
}

/// One C4 session's state at the target: the verified peer, the session capability key, the first-seen and
/// revocation tables.
pub(crate) struct PeerSession {
    /// The peer's role from its verified admission decision (never a HELLO field).
    peer_role: ServiceRole,
    /// The peer's node from its verified admission decision.
    peer_node: NodeId,
    cap_key: SessionCapKey,
    negotiated: FeatureSet,
    seen: SeenTable,
    started: Instant,
}

impl PeerSession {
    /// A Ready session's state. `peer_role` and `peer_node` come from the peer's verified decision.
    pub(crate) fn new(
        peer_role: ServiceRole,
        peer_node: NodeId,
        cap_key: SessionCapKey,
        negotiated: FeatureSet,
    ) -> Self {
        Self {
            peer_role,
            peer_node,
            cap_key,
            negotiated,
            seen: SeenTable::new(SEEN_PER_SESSION),
            started: Instant::now(),
        }
    }

    fn now_ns(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StageEntry {
    /// The peer node that opened it.
    owner: NodeId,
    state: u32,
    /// Insertion order, to forget the oldest terminal entries first.
    seq: u64,
}

/// The stages this target holds, by (commit, stage).
#[derive(Default)]
struct Stages {
    map: HashMap<([u8; 16], [u8; 16]), StageEntry>,
    next: u64,
}

/// This node as a C4 target.
pub(crate) struct PeerTarget<H> {
    /// This node, from its own identity.
    node: NodeId,
    /// This storage instance and its current generation.
    instance: InstanceRef,
    /// `device_context_digest` over this node's own verified admission decision.
    device_context_digest: [u8; 16],
    /// This node's current admission (capability step 6).
    admission: AdmissionRef,
    host: H,
    stages: Mutex<Stages>,
}

/// A refusal: its status and code.
type Refused = (RpcStatus, ErrorCode);

fn answer(status: RpcStatus, code: ErrorCode) -> proto::ResponseEnvelope {
    let e = NvStxError::builder(code).build();
    proto::ResponseEnvelope {
        status: status.to_wire(),
        error: Some(e.to_status().into()),
        required: None,
        body: None,
    }
}

fn ok(body: proto::response_envelope::Body) -> proto::ResponseEnvelope {
    proto::ResponseEnvelope {
        status: RpcStatus::Ok.to_wire(),
        error: None,
        required: Some(FeatureSet::EMPTY.with(Feature::PEER_PROTECT_V1).into()),
        body: Some(body),
    }
}

/// An envelope refusal keeps its `ExecError` status (§3.28); the code says why.
fn envelope_refusal(e: ExecError) -> Refused {
    let status = e.status();
    let code = match status {
        RpcStatus::MethodUnsupported | RpcStatus::RequiredFeatureUnknown => err::ERR_UNSUPPORTED,
        _ => err::ERR_MALFORMED_MESSAGE,
    };
    (status, code)
}

/// SEAM-14 §3.15 refusals, as the exec admission maps them.
fn capability_refusal(r: Refusal) -> Refused {
    if r.security_event {
        // SEAM-14 INV-AUZ-32: step 3a, a token for another holder or device; the caller audits every refusal
        tracing::warn!(
            "SEAM-14 ReplicaWrite token presented to another holder or device (security event)"
        );
    }
    match r.error {
        AuthError::StaleGeneration => (RpcStatus::StaleGeneration, auz::AUZ_STALE_GENERATION),
        AuthError::DependencyUnavailable => (
            RpcStatus::AuthorityUnavailable,
            auz::AUZ_DEPENDENCY_UNAVAILABLE,
        ),
        _ => (RpcStatus::CapabilityInvalid, auz::AUZ_CAPABILITY_INVALID),
    }
}

fn id16(b: &[u8]) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(b).ok()
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn u16_of(v: u32) -> Option<u16> {
    u16::try_from(v).ok()
}

fn representation_of(r: &pp::Representation) -> Option<Representation> {
    Some(Representation {
        representation_version: u16_of(r.representation_version)?,
        chunking: ReprTag {
            code: u16_of(r.chunking_code)?,
            version: u16_of(r.chunking_version)?,
        },
        checksum_code: u16_of(r.checksum_code)?,
        compression: ReprTag {
            code: u16_of(r.compression_code)?,
            version: u16_of(r.compression_version)?,
        },
        encryption: ReprTag {
            code: u16_of(r.encryption_code)?,
            version: u16_of(r.encryption_version)?,
        },
    })
}

fn representation_wire(r: &Representation) -> pp::Representation {
    pp::Representation {
        representation_version: u32::from(r.representation_version),
        chunking_code: u32::from(r.chunking.code),
        chunking_version: u32::from(r.chunking.version),
        checksum_code: u32::from(r.checksum_code),
        compression_code: u32::from(r.compression.code),
        compression_version: u32::from(r.compression.version),
        encryption_code: u32::from(r.encryption.code),
        encryption_version: u32::from(r.encryption.version),
    }
}

fn kind_of(code: u32) -> Option<RecordKind> {
    match code {
        1 => Some(RecordKind::DataChunk),
        2 => Some(RecordKind::ManifestPage),
        3 => Some(RecordKind::EcFragment),
        _ => None,
    }
}

/// One staged record as the drive job's owned record (its payload moved, never copied).
fn owned_record(r: pp::StagedRecord) -> Option<OwnedRecord> {
    Some(OwnedRecord {
        record_id: RecordId::from_bytes(id16(&r.record_id)?).ok()?,
        kind: kind_of(r.kind)?,
        security_domain: SecurityDomainId::from_bytes(id16(&r.security_domain)?).ok()?,
        representation: representation_of(r.representation.as_ref()?)?,
        logical_length: r.logical_length,
        payload: r.payload,
        parts: Vec::new(),
        tlvs: r
            .tlvs
            .into_iter()
            .map(|t| {
                Some(Tlv {
                    typ: u16_of(t.typ)?,
                    flags: u16_of(t.flags)?,
                    value: t.value,
                })
            })
            .collect::<Option<Vec<_>>>()?,
        staging_lease: StagingLeaseId::from_bytes(id16(&r.staging_lease)?).ok()?,
    })
}

/// The SEAM-04 receipt's wire form, with the digest of the bytes written.
fn receipt_wire(d: &DurabilityReceipt, payload_sha256: [u8; 32]) -> Option<pp::DurabilityReceipt> {
    Some(pp::DurabilityReceipt {
        receipt_version: u32::from(d.receipt_version),
        record_id: d.record_id.as_bytes().to_vec(),
        tenant: d.tenant.as_bytes().to_vec(),
        namespace: d.namespace.as_bytes().to_vec(),
        security_domain: d.security_domain.as_bytes().to_vec(),
        node: d.node.as_bytes().to_vec(),
        locator: encode_locator(&d.locator).ok()?.to_vec(),
        allocation_generation: d.allocation_generation,
        logical_length: d.logical_length,
        stored_length: d.stored_length,
        prefix_crc32c: d.prefix_crc32c,
        payload_crc32c: d.payload_crc32c,
        representation: Some(representation_wire(&d.representation)),
        flush_profile: u32::from(d.flush_profile.code()),
        qualification: u32::from(d.qualification.code()),
        sync_seq: d.sync_seq,
        writer_epoch: d.writer_epoch,
        staging_lease_id: d.staging_lease_id.as_bytes().to_vec(),
        provider_digest: d.provider_digest.to_cbe().to_vec(),
        scope_capability: d.scope_capability.as_bytes().to_vec(),
        payload_sha256: payload_sha256.to_vec(),
    })
}

/// Capability steps 6 and 7 at this target: its own admission and placement generation; no per-capability revoke
/// crosses the wire yet (SEAM-08 owes `CapRevoke`), so the revocation list is empty and never fails.
struct TargetCurrency<'a> {
    admission: &'a AdmissionRef,
    placement: Option<PlacementGeneration>,
}

impl ReplicaWriteCurrencyCheck for TargetCurrency<'_> {
    fn is_current(&self, _: &CapHeader, body: &ReplicaWriteBodyClaim) -> Result<bool, AuthError> {
        // SEAM-14 INV-AUZ-31: the holder admission the token names is this node's current one, and the placement
        // generation the coordinator validated this target under is this node's current one; an unreadable
        // generation refuses (fail closed)
        let placement = self.placement.ok_or(AuthError::DependencyUnavailable)?;
        Ok(body.admission == *self.admission && body.binding.placement == placement)
    }

    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(false)
    }
}

impl<H: StageHost> PeerTarget<H> {
    /// This node as a C4 target: its node, instance, device digest and current admission come from its own identity.
    pub(crate) fn new(
        node: NodeId,
        instance: InstanceRef,
        device_context_digest: [u8; 16],
        admission: AdmissionRef,
        host: H,
    ) -> Self {
        Self {
            node,
            instance,
            device_context_digest,
            admission,
            host,
            stages: Mutex::new(Stages::default()),
        }
    }

    /// Answers one PEER `REQUEST` on `session`. Every refusal carries its SEAM-20 code and no body.
    pub(crate) async fn serve(
        &self,
        session: &mut PeerSession,
        env: &proto::Envelope,
    ) -> proto::ResponseEnvelope {
        match self.serve_inner(session, env).await {
            Ok(r) => r,
            Err((status, code)) => answer(status, code),
        }
    }

    async fn serve_inner(
        &self,
        session: &mut PeerSession,
        env: &proto::Envelope,
    ) -> Result<proto::ResponseEnvelope, Refused> {
        // SEAM-08 INV-RPC-05: an lb (or any non-storage) session never reaches the peer service, whatever it sends
        if !peer::session_allowed(ServiceRole::Storage, session.peer_role) {
            tracing::warn!(
                peer_role = ?session.peer_role,
                "C4 PEER request refused: the session's verified peer is not a storage instance"
            );
            return Err((RpcStatus::MethodUnsupported, err::ERR_UNSUPPORTED));
        }
        let req =
            peer::validate_peer_envelope(env, session.negotiated).map_err(envelope_refusal)?;
        let scope =
            scope_of(env).ok_or((RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE))?;
        match req {
            PeerRequest::StageProtected { commit_id, body } => {
                self.stage(session, &scope, commit_id, body).await
            }
            PeerRequest::AbandonStage {
                commit_id,
                stage_id,
            } => Ok(self.abandon(session, commit_id, stage_id)),
            PeerRequest::StageStatus { commit_id } => Ok(self.status(session, commit_id)),
        }
    }

    async fn stage(
        &self,
        session: &mut PeerSession,
        scope: &NamespaceScope,
        commit: [u8; 16],
        body: &pp::StageProtected,
    ) -> Result<proto::ResponseEnvelope, Refused> {
        let malformed = (RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        let stage_id = id16(&body.stage_id).ok_or(malformed)?;
        let commit_id = CommitId::from_bytes(commit).map_err(|_| malformed)?;
        let allocation = id16(&body.allocation)
            .and_then(|a| AllocationId::from_bytes(a).ok())
            .ok_or(malformed)?;
        let placement = PlacementGeneration::new(body.placement_generation).ok_or(malformed)?;
        let record_ids = body
            .records
            .iter()
            .map(|r| {
                id16(&r.record_id)
                    .and_then(|b| RecordId::from_bytes(b).ok())
                    .ok_or(malformed)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let me = ServiceInstanceRef {
            node: self.node,
            role: ServiceRole::Storage,
        };
        // steps 1-7 of SEAM-14 §3.15, against this target's own reading of the request and of itself
        let now_ns = session.now_ns();
        let holder = HolderContext {
            key: &session.cap_key,
            instance: self.instance,
            device_context_digest: self.device_context_digest,
            now_ns,
            trusted_now_ms: None,
        };
        let facts = ReplicaWriteRequestFacts {
            scope,
            commit_id: &commit_id,
            allocation: &allocation,
            target: &me,
            placement,
            record_ids: &record_ids,
        };
        let currency = TargetCurrency {
            admission: &self.admission,
            placement: self.host.placement_generation(),
        };
        // SEAM-14 INV-AUZ-32: verified at the target, in the fixed step order, before any byte is written
        let cap = verify_replica_write(
            &body.capability,
            &holder,
            &facts,
            &currency,
            &mut session.seen,
        )
        .map_err(capability_refusal)?;
        // SEAM-11 INV-TOP-12: the target's own allocation of the namespace, with a valid placement verdict; never a
        // reference to the coordinator's allocation
        let (pool, store_scope) = self
            .host
            .write_scope(scope, allocation, cap.header().capability_id)
            .ok_or((RpcStatus::Failed, io::IO_ADMISSION_REJECTED))?;
        // SEAM-05 INV-IO-12: a payload that does not match the coordinator's digest is never written
        for r in &body.records {
            if sha256(&r.payload).as_slice() != r.payload_sha256.as_slice() {
                return Err((RpcStatus::PayloadInvalid, io::IO_INTEGRITY_FAILURE));
            }
        }
        self.open_stage(commit, stage_id, session.peer_node)?;
        let records = body
            .records
            .iter()
            .cloned()
            .map(owned_record)
            .collect::<Option<Vec<_>>>();
        let Some(records) = records else {
            self.set_state(commit, stage_id, state::ABANDONED);
            return Err(malformed);
        };
        let n = records.len();
        let job = WriteJob {
            scope: store_scope,
            lane: LaneClass::LargeSequential,
            media: MediaClass::Nvme,
            records,
            stream: None,
            io: WriteIo::Pool,
        };
        let done = self.host.drives().write_job(pool, job).await;
        let receipts = match done.receipts {
            Ok(r) => r,
            Err(e) => {
                // SEAM-04 INV-PF-11: no fdatasync, no receipt: the stage fails with the store's own code
                self.set_state(commit, stage_id, state::ABANDONED);
                tracing::warn!(
                    code = e.code().get(),
                    "C4 stage write failed; no receipt is sent"
                );
                return Err((RpcStatus::Failed, e.code()));
            }
        };
        // SEAM-04 INV-PF-11: one receipt per record, in order, each this node's own and for this namespace
        let tenant: TenantId = scope.tenant;
        let namespace: NamespaceId = scope.namespace;
        let consistent = receipts.len() == n
            && done.payloads.len() == n
            && receipts.iter().zip(&record_ids).all(|(d, id)| {
                d.record_id == *id
                    && d.node == self.node
                    && d.tenant == tenant
                    && d.namespace == namespace
            });
        if !consistent {
            self.set_state(commit, stage_id, state::ABANDONED);
            tracing::error!(
                receipts = receipts.len(),
                records = n,
                "C4 stage: the store's receipts do not answer the staged records on this node; no receipt is sent"
            );
            return Err((RpcStatus::Failed, err::ERR_INTERNAL));
        }
        // the digest of the bytes the store wrote and synced: the buffers the drive job hands back, unchanged
        let wire = receipts
            .iter()
            .zip(&done.payloads)
            .map(|(d, p)| receipt_wire(d, sha256(p)))
            .collect::<Option<Vec<_>>>();
        let Some(wire) = wire else {
            self.set_state(commit, stage_id, state::ABANDONED);
            return Err((RpcStatus::Failed, err::ERR_INTERNAL));
        };
        self.set_state(commit, stage_id, state::DURABLE);
        Ok(ok(proto::response_envelope::Body::StageReceipt(
            pp::StageReceipt {
                stage_id: stage_id.to_vec(),
                target: Some(proto::InstanceRef {
                    instance_id: self.instance.id.as_bytes().to_vec(),
                    generation: self.instance.generation.get(),
                }),
                placement_generation: body.placement_generation,
                topology_generation: body.topology_generation,
                receipts: wire,
                target_node: self.node.as_bytes().to_vec(),
            },
        )))
    }

    /// Opens (commit, stage) for `owner`. A stage ID is used once: a stage in flight, durable, abandoned or of
    /// another node is never opened again (a coordinator retries under a fresh `StageNonce`).
    fn open_stage(&self, commit: [u8; 16], stage: [u8; 16], owner: NodeId) -> Result<(), Refused> {
        let mut s = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        if s.map.contains_key(&(commit, stage)) {
            return Err((RpcStatus::Conflict, io::IO_CANDIDATE_ABANDONED));
        }
        if s.map.len() >= MAX_STAGES {
            // forget the oldest terminal entry; never a Reserved one
            let oldest = s
                .map
                .iter()
                .filter(|(_, e)| e.state != state::RESERVED)
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| *k);
            match oldest {
                Some(k) => {
                    s.map.remove(&k);
                }
                None => return Err((RpcStatus::DeclinedOverload, err::ERR_RESERVE_EXHAUSTED)),
            }
        }
        let seq = s.next;
        s.next = s.next.wrapping_add(1);
        s.map.insert(
            (commit, stage),
            StageEntry {
                owner,
                state: state::RESERVED,
                seq,
            },
        );
        Ok(())
    }

    fn set_state(&self, commit: [u8; 16], stage: [u8; 16], to: u32) {
        let mut s = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(e) = s.map.get_mut(&(commit, stage)) {
            e.state = to;
        }
    }

    fn abandon(
        &self,
        session: &PeerSession,
        commit: [u8; 16],
        stage: Option<[u8; 16]>,
    ) -> proto::ResponseEnvelope {
        let mut s = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        let mut n = 0u32;
        for ((c, st), e) in &mut s.map {
            // only the stages this peer node opened: one coordinator never abandons another's
            if *c == commit
                && stage.is_none_or(|x| x == *st)
                && e.owner == session.peer_node
                && e.state != state::ABANDONED
            {
                e.state = state::ABANDONED;
                n = n.saturating_add(1);
            }
        }
        ok(proto::response_envelope::Body::StageAbandoned(
            pp::StageAbandoned { abandoned: n },
        ))
    }

    fn status(&self, session: &PeerSession, commit: [u8; 16]) -> proto::ResponseEnvelope {
        let s = self.stages.lock().unwrap_or_else(|p| p.into_inner());
        let mut stages: Vec<_> = s
            .map
            .iter()
            .filter(|((c, _), e)| *c == commit && e.owner == session.peer_node)
            .map(|((_, st), e)| pp::StageState {
                stage_id: st.to_vec(),
                state: e.state,
            })
            .collect();
        stages.sort_by(|a, b| a.stage_id.cmp(&b.stage_id));
        ok(proto::response_envelope::Body::StageStatusAnswer(
            pp::StageStatusAnswer { stages },
        ))
    }
}

/// The envelope's (tenant, namespace), after `validate_peer_envelope` checked it.
fn scope_of(env: &proto::Envelope) -> Option<NamespaceScope> {
    let s = env.scope.as_ref()?;
    Some(NamespaceScope {
        tenant: TenantId::from_bytes(id16(&s.tenant)?).ok()?,
        namespace: NamespaceId::from_bytes(id16(&s.namespace)?).ok()?,
    })
}
