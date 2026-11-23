//! `POST /v1/system/nodes/{node_id}/storage-pools/adopt` (`system.nodes.storage_pools.adopt`, q192 G5 PR2; SEAM-04
//! §3.2 adopt row, SEAM-17 §3.12 node routes): a node administrator asks the node's nv-stx-storage to adopt one
//! mounted XFS as a pool. The agent journals and relays; storage decides (`nv-stx-storage` `scc_adopt`).
//!
//! - **Gate.** One adoption at a time on this node ([`StoragePools`]'s gate, held from the idempotency lookup to the
//!   last append), so two concurrent requests for one mount are one adoption and one 409.
//! - **Idempotency** (SEAM-17 §3.6, SEAM-20 §3.16). The binding is the route's: node, actor, key, operation, the
//!   path and the body digest. A live `0x0042` of the same binding replays its 200; another digest under the key is
//!   409 `ERR_IDEMPOTENCY_KEY_REUSED`. A refusal is never recorded.
//! - **Intent first** (SEAM-17 §2 L150, nv-stx3's SEAM-17 condition 3). Before the relay the agent appends the
//!   `0x0046` `PoolAdoptIntent` {actor, key, binding digest, request ID} by itself (one `fdatasync`), unless one of
//!   this binding is already there. An intent is dead once its key's `0x0042` exists (live or expired).
//! - **Outcomes.** Storage's `Adopted` is 200 `{pool_id, fs_uuid, mount}`, recorded (`0x0042`) in one batch with the
//!   ok audit. `AlreadyAdopted` is the same 200 when this binding's intent was journalled by an earlier attempt (a
//!   crash retry: storage adopted for it), and otherwise 409 `PF_POOL_ALREADY_ADOPTED` with `params.pool_id`. A
//!   refusal is its registered code (422 for the `PF_ADOPT_*` checks). No answer is 503 `ERR_DEPENDENCY_UNAVAILABLE`
//!   when nothing left, `ERR_OUTCOME_UNKNOWN` (reconcile by request) once the request left.
//! - **Audit** (SEAM-18, `pf.pool.adopted` 0x000D0002, action 171, J1, A1). Written after the intent, on every
//!   outcome: `succeeded` with the pool ID, or `denied` with the code's name, the request's fs UUID, and on a 409 the
//!   existing pool's ID. Never the mount path.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use nv_stx_errors::map::problem::ParamValue;
use nv_stx_errors::{ErrorCode, err, mgt, pf};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::scc::AdoptAnswer;
use nv_stx_mgmt_api::storage_pools::{
    ADOPT_OPERATION, INTENT_PAYLOAD_VERSION, INTENT_RECORD_TYPE, PARAM_POOL_ID, PoolAdoptIntent,
    StoragePoolAdopt, StoragePoolAdopted, ValidAdopt, check_body, decode_intent, encode_intent,
    uuid_text,
};
use nv_stx_types::id::{PoolId, PrincipalId, RequestId};

use super::cluster_session::{SccFailure, StorageScc};
use super::idempotency::{self as idem, Prior};
use super::local::Refusal;
use super::session::Answer;
use crate::bootstrap_store::Journal;
use crate::journal::store::PersistPhase;

/// The route's SEAM-17 `audit_code` (the XO number register; `tools/xtask` `audit_codes.rs`).
pub(crate) const ACTION_STORAGE_POOLS_ADOPT: u32 = 171;

/// The node's pool adoptions (module doc).
pub(crate) struct StoragePools {
    journal: Arc<Mutex<dyn Journal>>,
    scc: Arc<dyn StorageScc>,
    retention: idem::Retention,
    decoded: idem::Decoded,
    gate: Mutex<()>,
    origin: Instant,
    wall_origin_ms: u64,
}

impl std::fmt::Debug for StoragePools {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoragePools").finish_non_exhaustive()
    }
}

/// What the journal says of this binding before the relay.
enum Before {
    /// A live record: its answer.
    Answered(Answer),
    /// No record; whether an intent of this binding was journalled by an earlier attempt.
    Fresh { intent: bool },
}

impl StoragePools {
    /// The adoptions over `journal`, relayed to storage on `scc`, records expiring on `retention`.
    pub(crate) fn new(
        journal: Arc<Mutex<dyn Journal>>,
        scc: Arc<dyn StorageScc>,
        retention: idem::Retention,
        wall_origin_ms: u64,
    ) -> Self {
        Self {
            journal,
            scc,
            retention,
            decoded: idem::Decoded::default(),
            gate: Mutex::new(()),
            origin: Instant::now(),
            wall_origin_ms,
        }
    }

    fn now_unix_ms(&self) -> u64 {
        self.wall_origin_ms
            .saturating_add(u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    /// The adopt after the route's head checks (node.admin, own node, key, no query, the body's bound): `path` is the
    /// request's target. Blocking (the relay waits for storage).
    pub(crate) fn adopt(
        &self,
        principal: PrincipalId,
        key: &str,
        path: &str,
        body: &[u8],
        request: &RequestId,
    ) -> Answer {
        let refuse = |c: ErrorCode| Answer::Refused(Refusal::problem(c));
        let Ok(parsed) = serde_json::from_slice::<StoragePoolAdopt>(body) else {
            return refuse(mgt::MGT_FIELD_INVALID);
        };
        let valid = match check_body(&parsed) {
            Ok(v) => v,
            Err(field) => return Answer::Refused(Refusal::field(field)),
        };
        // one adoption at a time: the lookup, the relay and the record of one request never interleave with another's
        let _one = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        let (binding, node, intent) = match self.before(principal, key, path, body) {
            Ok((b, node, Before::Fresh { intent })) => (b, node, intent),
            Ok((_, _, Before::Answered(a))) => return a,
            Err(a) => return a,
        };
        if !intent {
            // Per SEAM-17 §2 L150 (nv-stx3's condition 3), the intent is durable before storage is asked
            if let Err(a) = self.journal_intent(&binding, request) {
                return a;
            }
        }
        let (mount, fs_uuid) = (valid.mount.clone(), valid.fs_uuid);
        let answer = self.scc.storage_pool_adopt(&mount, fs_uuid);
        self.settle(&binding, node, intent, &valid, answer, request)
    }

    /// The binding, the journal's node and what the journal holds for it, under the journal lock.
    fn before(
        &self,
        principal: PrincipalId,
        key: &str,
        path: &str,
        body: &[u8],
    ) -> Result<(idem::Binding, [u8; 16], Before), Answer> {
        let refuse = |c: ErrorCode| Answer::Refused(Refusal::problem(c));
        // Per SEAM-20 §3.16, an idempotency store that cannot be read runs nothing
        let journal = self
            .journal
            .lock()
            .map_err(|_| refuse(err::ERR_IDEMPOTENCY_STORE_UNAVAILABLE))?;
        let node = journal.node_id().ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let binding = idem::Binding::new(
            node,
            principal,
            key,
            ADOPT_OPERATION,
            path,
            None,
            idem::body_digest(body),
        )
        .map_err(refuse)?;
        let frames = journal.frames();
        // SEAM-17 INV-MGT-10: the recorded 200 replays; a different body under the key is a conflict
        match idem::prior(
            &self.decoded,
            frames,
            &binding,
            &self.retention.at(Some(node)),
        ) {
            Ok(Prior::Fresh) => {}
            Ok(Prior::Replay(r)) => {
                let a = idem::replay(&r, frames, &idem::no_render);
                return Ok((binding, node, Before::Answered(a)));
            }
            Ok(Prior::Conflict) => return Err(refuse(err::ERR_IDEMPOTENCY_KEY_REUSED)),
            Err(c) => return Err(refuse(c)),
        }
        let intent = intent_of(frames, &binding).map_err(refuse)?;
        Ok((binding, node, Before::Fresh { intent }))
    }

    /// Appends this binding's intent by itself (one `fdatasync`), after checking the idempotency capacity holds the
    /// record its 200 would need.
    fn journal_intent(&self, b: &idem::Binding, request: &RequestId) -> Result<(), Answer> {
        let refuse = |c: ErrorCode| Answer::Refused(Refusal::problem(c));
        let payload = encode_intent(&PoolAdoptIntent {
            actor: b.actor,
            key: b.key.clone(),
            binding_digest: b.digest,
            request_id: *request.as_bytes(),
        })
        .map_err(|e| {
            tracing::warn!(error = %e, "storage pool adopt: the intent does not encode");
            refuse(err::ERR_INTERNAL)
        })?;
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| refuse(mgt::MGT_LOCAL_PERSIST_FAILED))?;
        // Per SEAM-20 §3.16, a node journal full of unexpired keys refuses a new mutation before anything is written
        if !idem::room(
            &self.decoded,
            journal.frames(),
            &self.retention.at(journal.node_id()),
            idem::MAX_RECORD_BYTES,
        ) {
            tracing::warn!("storage pool adopt: the idempotency capacity is full; refused");
            return Err(refuse(mgt::MGT_LOCAL_PERSIST_FAILED));
        }
        journal
            .append_batch(&[(INTENT_RECORD_TYPE, INTENT_PAYLOAD_VERSION, payload)])
            .map(|_| ())
            .map_err(|e| {
                tracing::warn!(error = %e, "storage pool adopt: the intent was not journalled");
                let code = e.code(PersistPhase::Append);
                // SEAM-20 INV-ERR-13: the intent may be durable; it holds this request's ID
                if code == err::ERR_OUTCOME_UNKNOWN {
                    return Answer::Refused(Refusal::outcome_unknown(
                        super::local::request_reconcile(request),
                    ));
                }
                refuse(code)
            })
    }

    /// Storage's answer (or its absence) to the request, audited and, for a 200, recorded.
    fn settle(
        &self,
        b: &idem::Binding,
        node: [u8; 16],
        intent: bool,
        valid: &ValidAdopt,
        answer: Result<AdoptAnswer, SccFailure>,
        request: &RequestId,
    ) -> Answer {
        let refused = |code: ErrorCode, pool: Option<[u8; 16]>| {
            self.refused(b, node, code, pool, valid, request)
        };
        match answer {
            Ok(AdoptAnswer::Adopted { pool_id, fs_uuid }) => {
                self.adopted(b, node, pool_id, fs_uuid, valid, request)
            }
            // a crash retry of this binding: storage adopted for its earlier attempt
            Ok(AdoptAnswer::AlreadyAdopted { pool_id, fs_uuid }) if intent => {
                tracing::info!(
                    "storage pool adopt: the mount holds the pool an earlier attempt of this key adopted"
                );
                self.adopted(b, node, pool_id, fs_uuid, valid, request)
            }
            Ok(AdoptAnswer::AlreadyAdopted { pool_id, .. }) => {
                refused(pf::PF_POOL_ALREADY_ADOPTED, Some(pool_id))
            }
            Ok(AdoptAnswer::Refused { code }) => {
                let code = nv_stx_errors::registry::lookup_name(&code).map_or_else(
                    || {
                        tracing::warn!(err.code = %code, "storage pool adopt: storage named an unregistered code");
                        err::ERR_INTERNAL
                    },
                    nv_stx_errors::registry::CodeEntry::code,
                );
                refused(code, None)
            }
            Err(SccFailure::Busy | SccFailure::NotSent) => {
                tracing::warn!("storage pool adopt: storage was not asked; answered 503");
                refused(err::ERR_DEPENDENCY_UNAVAILABLE, None)
            }
            Err(SccFailure::Unknown) => {
                tracing::warn!(
                    "storage pool adopt: no answer after the request left; the outcome is unknown"
                );
                refused(err::ERR_OUTCOME_UNKNOWN, None)
            }
        }
    }

    /// The 200: the ok audit and the `0x0042` record in one batch, then the body.
    fn adopted(
        &self,
        b: &idem::Binding,
        node: [u8; 16],
        pool_id: [u8; 16],
        fs_uuid: [u8; 16],
        valid: &ValidAdopt,
        request: &RequestId,
    ) -> Answer {
        let refuse = |c: ErrorCode| Answer::Refused(Refusal::problem(c));
        let Ok(pool) = PoolId::from_bytes(pool_id) else {
            return refuse(err::ERR_INTERNAL);
        };
        if fs_uuid != valid.fs_uuid {
            tracing::error!(
                "storage pool adopt: storage answered a pool of another filesystem; refused"
            );
            return refuse(err::ERR_INTERNAL);
        }
        let Ok(body) = serde_json::to_vec(&StoragePoolAdopted {
            pool_id: pool.to_text(),
            fs_uuid: uuid_text(&fs_uuid),
            mount: valid.mount.clone(),
        }) else {
            return refuse(err::ERR_INTERNAL);
        };
        let Some(at_ns) = super::claim_audit::unix_ns(self.now_unix_ms()) else {
            return refuse(err::ERR_INTERNAL);
        };
        let Ok(mut journal) = self.journal.lock() else {
            return refuse(mgt::MGT_LOCAL_PERSIST_FAILED);
        };
        let audit = match super::claim_audit::in_request(request, || {
            audit_record(node, at_ns, b.actor, Ok(pool_id), fs_uuid)
        }) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "storage pool adopt: no audit record");
                return refuse(err::ERR_INTERNAL);
            }
        };
        let Some(audit_ref) = idem::audit_ref(&audit) else {
            return refuse(err::ERR_INTERNAL);
        };
        let at = self.retention.at(journal.node_id());
        let link = b.operation;
        let outcome = idem::Outcome {
            status: 200,
            body: &body,
            link,
            etag: None,
            resource_id: Some(pool_id),
        };
        let record = match idem::record(b, &outcome, audit_ref, self.now_unix_ms(), at.boot) {
            Ok(r) => r,
            Err(c) => return refuse(c),
        };
        // Per SEAM-20 §3.16, under the append's lock, the key is still unrecorded and the capacity holds
        if let Err(e) = idem::admit(&self.decoded, journal.frames(), b, &at, record.2.len()) {
            return refuse(e.code());
        }
        // SEAM-17 INV-MGT-07: the 200's record and its audit event are one batch, durable before the answer
        if let Err(e) = journal.append_batch(&[audit, record]) {
            tracing::warn!(error = %e, "storage pool adopt: the adopted batch was not journalled");
            let code = e.code(PersistPhase::Append);
            if code == err::ERR_OUTCOME_UNKNOWN {
                return Answer::Refused(Refusal::outcome_unknown(super::local::request_reconcile(
                    request,
                )));
            }
            return refuse(code);
        }
        tracing::info!(
            operation = ADOPT_OPERATION,
            "storage pool adopt: adopted; answered 200"
        );
        Answer::Json(200, body)
    }

    /// A refusal: its audit (a batch of its own), then the problem; `pool` is the existing pool of a 409.
    fn refused(
        &self,
        b: &idem::Binding,
        node: [u8; 16],
        code: ErrorCode,
        pool: Option<[u8; 16]>,
        valid: &ValidAdopt,
        request: &RequestId,
    ) -> Answer {
        let audited = super::claim_audit::unix_ns(self.now_unix_ms()).and_then(|at_ns| {
            let r = super::claim_audit::in_request(request, || {
                audit_record(node, at_ns, b.actor, Err((code, pool)), valid.fs_uuid)
            });
            let r = r.map_err(
                |e| tracing::warn!(error = %e, "storage pool adopt: no refusal audit record"),
            );
            r.ok()
        });
        match (audited, self.journal.lock()) {
            (Some(audit), Ok(mut journal)) => {
                if let Err(e) = journal.append_batch(&[audit]) {
                    tracing::warn!(error = %e, "storage pool adopt: the refusal's audit record was not journalled");
                }
            }
            _ => tracing::warn!("storage pool adopt: the refusal is not audited"),
        }
        // SEAM-20 INV-ERR-13: the intent holds this request's ID, so an unknown outcome reconciles by request
        if code == err::ERR_OUTCOME_UNKNOWN {
            return Answer::Refused(Refusal::outcome_unknown(super::local::request_reconcile(
                request,
            )));
        }
        match pool.map(PoolId::from_bytes) {
            Some(Ok(id)) => Answer::RefusedWith(
                code,
                BTreeMap::from([(PARAM_POOL_ID.to_owned(), ParamValue::Text(id.to_text()))]),
            ),
            Some(Err(_)) => Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
            None => Answer::Refused(Refusal::problem(code)),
        }
    }
}

/// Whether `frames` hold a live intent of `b` (an earlier attempt journalled it and recorded no outcome).
///
/// # Errors
/// `ERR_IDEMPOTENCY_KEY_REUSED` for an intent of the actor and key under another digest, and
/// `ERR_IDEMPOTENCY_STORE_UNAVAILABLE` for an intent that does not decode.
fn intent_of(frames: &[Frame], b: &idem::Binding) -> Result<bool, ErrorCode> {
    // the grant's fold rule: an intent is dead once its key's 0x0042 exists (live or expired)
    let recorded = frames
        .iter()
        .filter(|f| f.record_type == nv_stx_mgmt_api::idempotency::RECORD_TYPE)
        .any(|f| {
            nv_stx_mgmt_api::idempotency::actor_key_of(&f.payload)
                .is_some_and(|(actor, key)| actor == b.actor && key == b.key)
        });
    if recorded {
        return Ok(false);
    }
    let mut found = false;
    for f in frames
        .iter()
        .filter(|f| f.record_type == INTENT_RECORD_TYPE)
    {
        let i = decode_intent(&f.payload, f.payload_version).map_err(|e| {
            tracing::error!(f.seq = f.seq, error = %e, "storage pool adopt: a 0x0046 intent does not decode");
            err::ERR_IDEMPOTENCY_STORE_UNAVAILABLE
        })?;
        if i.actor == b.actor && i.key == b.key {
            // Per SEAM-20 §3.16, one key binds one body
            if i.binding_digest != b.digest {
                return Err(err::ERR_IDEMPOTENCY_KEY_REUSED);
            }
            found = true;
        }
    }
    Ok(found)
}

/// The `pf.pool.adopted` event of `principal` on `node` at `occurred_unix_ns`: `Ok(pool)` succeeded, or
/// `Err((code, pool))` denied with the code's name (and the existing pool of a 409); unencoded.
pub(crate) fn adopted_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    outcome: Result<[u8; 16], (ErrorCode, Option<[u8; 16]>)>,
    fs_uuid: [u8; 16],
) -> nv_stx_telemetry::audit::proto::AuditEvent {
    use nv_stx_telemetry::audit::proto::{
        self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
        audit_source::Source, mode_stamp::Mode,
    };
    let scope = proto::TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let (outcome, pool_id, refusal_code) = match outcome {
        Ok(pool) => (Outcome::Succeeded(proto::Succeeded {}), pool.to_vec(), 0),
        Err((code, pool)) => (
            Outcome::Denied(proto::Denied {
                reason: code.name().unwrap_or("ERR_INTERNAL").to_owned(),
            }),
            pool.map_or_else(Vec::new, |p| p.to_vec()),
            code.get(),
        ),
    };
    proto::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: nv_stx_telemetry::audit::kinds::PF_POOL_ADOPTED,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::J1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.to_vec(),
                service: "agent".into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: principal.to_vec(),
                realm: "local".into(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: "storage_pool".into(),
            resource_id: vec![],
        }),
        action: ACTION_STORAGE_POOLS_ADOPT,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(outcome),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(Details::PfPoolAdopted(proto::PfPoolAdopted {
                pool_id,
                fs_uuid: fs_uuid.to_vec(),
                refusal_code,
            })),
        }),
        ..Default::default()
    }
}

/// The journal record (`0x0100`, schema version, the exact SEAM-18 bytes) of [`adopted_event`], under a fresh ID.
fn audit_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: PrincipalId,
    outcome: Result<[u8; 16], (ErrorCode, Option<[u8; 16]>)>,
    fs_uuid: [u8; 16],
) -> Result<(u16, u16, Vec<u8>), super::core_audit::CoreAuditError> {
    use super::core_audit::CoreAuditError;
    use nv_stx_telemetry::audit::{AuditCodecError, SCHEMA_VERSION, encode};
    let id = nv_stx_types::id::AuditEventId::generate(&mut super::listener::OsEntropy(
        aws_lc_rs::rand::SystemRandom::new(),
    ))
    .map_err(|_| CoreAuditError::Entropy)?;
    let mut ev = adopted_event(
        *id.as_bytes(),
        node,
        occurred_unix_ns,
        *principal.as_bytes(),
        outcome,
        fs_uuid,
    );
    super::claim_audit::stamp_request(&mut ev);
    let bytes = encode(&ev).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((crate::journal::store::AUDIT_RECORD, version, bytes))
}
