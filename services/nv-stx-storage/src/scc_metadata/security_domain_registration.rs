//! S4.10b2-1: storage's answer to CP-023's forwarded `metadata.security_domain_registration.record`, the metadata half
//! of one key-domain registration (`POST /v1/namespaces/{namespace_id}/keys/security-domains`; the route, the agent's
//! relay and CP-023's forward are b2-1b). CP-023 forwards only after the KMS answered `STATUS_OK` to op `0x0201`; the
//! forward's body is `RegistrationForward {op_body, assertion, kms_audit_index}`, and storage trusts none of it until
//! it has checked it (nv-stx7's SEAM-14/15 ruling Q2, 22 November 2026).
//!
//! Order (nothing below a refusal runs, and nothing is written before step 6):
//! 1. **Request.** The chain is `[tenant, namespace]`, fields 4, 9 and 14 are present, there is no `If-Match`, and the
//!    body is a canonical `RegistrationForward`. Anything else is `ERR_MALFORMED_MESSAGE`.
//! 2. **Sources.** This process's signing leaf and data-KMS client ([`RegistrationSource`]), its audit boot epoch and
//!    a trusted-time reading (qualified, or the test clock on a development node): any missing is
//!    `ERR_DEPENDENCY_UNAVAILABLE` (503).
//! 3. **Evidence** ([`verify_forward`], Q2 (a)): the assertion is signed by storage's OWN `svc` leaf; its op is
//!    `0x0201`; its `op_digest` is SHA-256 of the relayed op body; its scope is the chain's namespace; its principal is
//!    the dispatch's field 4; and it is neither expired nor not yet valid on that trusted time. Any failure is
//!    `AUZ_DENIED` (one code, the reason only in the log). The op body is then decoded strictly
//!    (`RegisterSecurityDomainBody`: a security domain, no BEP, a record-encryption suite).
//! 4. **Authority** (Q2 (b)): `key_authority` and `kms_member_id` come only from storage's own KMS client's current
//!    session; none is `ERR_DEPENDENCY_UNAVAILABLE`. The assertion's audience and member must name that authority and
//!    member (`AUZ_DENIED` otherwise).
//! 5. **Grant.** The kernel mints the namespace grant of operation `SecurityDomainRegister` over the live view (an
//!    unknown or another tenant's namespace is `ERR_CONCEALED_NOT_FOUND`); only that grant builds the purpose-59 scope.
//! 6. **Write** (`nv_stx_cp_019_tikv_metadata::security_domain_registration`): insert-if-absent of `0xC3` with ONE
//!    T1 audit row (`mgt.namespace.security_domain_registered`, the KMS K1 audit index in its details) in the same
//!    transaction. An identical stored registration is the idempotent 200 (nothing written); a different one is
//!    `KMS_STATE_CONFLICT` (409).
//!
//! The 200 answer is the JSON `{"security_domain_id","revision","inserted"}`, with the insert's T1 `AuditRef` (none for
//! the idempotent answer: nothing was written).

use nv_stx_auth::assertion::{self, AssertionScope, KmsAdminAssertion};
use nv_stx_auth::cluster_session::wire;
use nv_stx_errors::{ErrorCode, auz, kms};
use nv_stx_kms_proto::messages::Body as _;
use nv_stx_metadata::records::security_domain_registration::{
    RegistrationParts, SecurityDomainRegistration, decode_forward,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{KmsMemberId, PrincipalId, SecurityDomainId};
use nv_stx_types::profile::KeyAuthorityRef;
use prost::Message as _;

use super::{
    Caller, DispatchRequest, DispatchResponse, PROFILE_PARTITION, ProductHandler, boot_epoch_of,
    caller_of, chain_scope, dispatch, err, grant_for_op, namespace_scope, profile_stream,
};

/// The inner operation CP-023 may name (CP-019's allowlist).
pub(crate) const OP_SDR_RECORD: &str = "metadata.security_domain_registration.record";

/// The SEAM-22 §3.19 op the relayed assertion must authorize: `RegisterSecurityDomain`.
const OP_REGISTER: u16 = 0x0201;

/// The route's registry `audit_code` (`namespaces.keys.security_domains.register`, SEAM-17; the event's `action`). The
/// route and its registry row are b2-1b's (nv-stx3's SEAM-17/18 ruling, 22 November 2026).
const ACTION: u32 = 157;

/// What this process brings to a registration: its own signing leaf and its data-KMS client's current authority.
pub(crate) trait RegistrationSource: Send + Sync {
    /// Storage's own `svc` leaf (DER), the one that signs its `KmsAdminAssertion`s.
    fn own_leaf(&self) -> &[u8];
    /// (nv-stx7's SEAM-15 Q4) The `KeyAuthorityRef` and deciding `KmsMemberId` of `scope`'s current KMS session; `None`
    /// without a KMS client or a usable session, never a default.
    fn key_authority_ref(&self, scope: &NamespaceScope) -> Option<(KeyAuthorityRef, KmsMemberId)>;
}

/// Why a registration was refused before anything was written: the code answered and the reason logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Refusal {
    pub(super) code: ErrorCode,
    pub(super) reason: &'static str,
}

const fn refusal(code: ErrorCode, reason: &'static str) -> Refusal {
    Refusal { code, reason }
}

const fn denied(reason: &'static str) -> Refusal {
    refusal(auz::AUZ_DENIED, reason)
}

/// A registration's request, checked before anything is verified, granted, read or written.
#[derive(Debug)]
pub(super) struct RegistrationInput {
    pub(super) scope: NamespaceScope,
    pub(super) caller: Caller,
    pub(super) forward: nv_stx_metadata::records::security_domain_registration::RegistrationForward,
}

/// `request`'s [`RegistrationInput`] (module docs, step 1).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for anything else.
pub(super) fn registration_input(
    request: &DispatchRequest,
) -> Result<RegistrationInput, ErrorCode> {
    let malformed = err::ERR_MALFORMED_MESSAGE;
    let scope = chain_scope(&request.target_chain).ok_or(malformed)?;
    let caller = caller_of(request).ok_or(malformed)?;
    if request.if_match.is_some() {
        return Err(malformed);
    }
    let forward = decode_forward(&request.body).map_err(|_| malformed)?;
    Ok(RegistrationInput {
        scope,
        caller,
        forward,
    })
}

/// What the evidence proves: the registered security domain and suite, bound to the assertion storage signed.
#[derive(Debug)]
pub(super) struct Evidence {
    pub(super) security_domain: SecurityDomainId,
    pub(super) suite: nv_stx_types::ReprTag,
    pub(super) assertion: KmsAdminAssertion,
}

/// The trusted-time reading a registration is judged on: qualified, or the test clock on a development node (the
/// minter's rule, `kms_assertion::mint`); `None` otherwise.
pub(super) fn usable_time(
    now: Option<wire::ServedTime>,
    development: bool,
) -> Option<wire::ServedTime> {
    now.filter(|t| {
        t.lower_ms != 0
            && (t.quality == wire::QUALITY_QUALIFIED
                || (development && t.quality == wire::QUALITY_TEST_CLOCK))
    })
}

/// Module docs, step 3: the relayed assertion against storage's own leaf, the request and `now`; then the op body.
///
/// # Errors
/// `AUZ_DENIED` for any evidence failure; `ERR_MALFORMED_MESSAGE` for an op body that is not a registration.
pub(super) fn verify_forward(
    input: &RegistrationInput,
    own_leaf: &[u8],
    now: &wire::ServedTime,
) -> Result<Evidence, Refusal> {
    // SEAM-13 INV-ID-49: (nv-stx7's Q2 (a)) storage's own signature under its own svc leaf, never another signer's
    let payload =
        nv_stx_identity::signing::verify_own_authz_assertion(&input.forward.assertion, own_leaf)
            .map_err(|_| denied("assertion_signature"))?;
    let a = assertion::decode_payload_value(&payload).map_err(|_| denied("assertion_payload"))?;
    // SEAM-14 INV-AUZ-22: the assertion authorizes exactly the registration op over exactly these op bytes
    if a.op != OP_REGISTER {
        return Err(denied("assertion_op"));
    }
    if a.op_digest != assertion::op_digest(&input.forward.op_body) {
        return Err(denied("assertion_op_digest"));
    }
    // SEAM-03 INV-MD-02: the assertion's namespace is the one the grant will be minted for
    if a.scope != AssertionScope::Namespace(input.scope) {
        return Err(denied("assertion_scope"));
    }
    // SEAM-14 INV-AUZ-22: the principal storage evaluated is the dispatch's field 4
    if a.principal_id != input.caller.principal {
        return Err(denied("assertion_principal"));
    }
    // SEAM-14 OD-AUZ-05: judged on storage's trusted time, the latest the present may be (expiry early, never late)
    if a.issued_at_ms > now.upper_ms {
        return Err(denied("assertion_not_yet_valid"));
    }
    let expires = a
        .issued_at_ms
        .checked_add(a.ttl_ms)
        .ok_or(denied("assertion_payload"))?;
    if now.upper_ms >= expires {
        return Err(denied("assertion_expired"));
    }
    let malformed = |reason| refusal(err::ERR_MALFORMED_MESSAGE, reason);
    let body =
        nv_stx_kms_proto::admin::RegisterSecurityDomainBody::decode_body(&input.forward.op_body)
            .map_err(|_| malformed("op_body"))?;
    let security_domain = body
        .security_domain()
        .map_err(|_| malformed("op_body_security_domain"))?;
    // b2: the registration names no BEP; a BEP projection is S4.10b's binding (b2-2)
    if body.bep().map_err(|_| malformed("op_body_bep"))?.is_some() {
        return Err(malformed("op_body_bep"));
    }
    let (code, version) = body.suite().map_err(|_| malformed("op_body_suite"))?;
    if version == 0 {
        return Err(malformed("op_body_suite"));
    }
    Ok(Evidence {
        security_domain,
        suite: nv_stx_types::ReprTag { code, version },
        assertion: a,
    })
}

/// Module docs, step 4: the record of `ev`, with the key authority and member of storage's own KMS client (`source`)
/// and `registered_at_ms` from `now`'s lower bound (informational only).
///
/// # Errors
/// `ERR_DEPENDENCY_UNAVAILABLE` with no authority; `AUZ_DENIED` when the assertion names another authority or member.
pub(super) fn registration_of(
    ev: &Evidence,
    scope: &NamespaceScope,
    principal: PrincipalId,
    source: &dyn RegistrationSource,
    now: &wire::ServedTime,
) -> Result<SecurityDomainRegistration, Refusal> {
    // SEAM-15 INV-KEY-03: (nv-stx7's Q2 (b)) only storage's own client's current session, never the forward or a default
    let (key_authority, member) = source
        .key_authority_ref(scope)
        .ok_or(refusal(err::ERR_DEPENDENCY_UNAVAILABLE, "no_kms_authority"))?;
    // SEAM-14 OD-AUZ-27: the KMS that accepted the assertion is the authority recorded
    if ev.assertion.audience != assertion::audience_for(&key_authority.authority)
        || ev.assertion.member != member
    {
        return Err(denied("assertion_audience"));
    }
    // (nv-stx's SEAM-03 condition 2) informational only: storage's trusted-time lower bound, never the system clock
    Ok(SecurityDomainRegistration::new(&RegistrationParts {
        security_domain: ev.security_domain,
        suite: ev.suite,
        key_authority,
        kms_member: member,
        registered_by: principal,
        registered_at_ms: now.lower_ms,
    }))
}

/// The `mgt.namespace.security_domain_registered` event of one insert (SEAM-18 kind `0x00070024`).
pub(super) struct RegisteredEvent {
    pub(super) event_id: [u8; 16],
    pub(super) outbox_event_id: nv_stx_types::id::OutboxEventId,
    pub(super) commit: nv_stx_types::id::CommitId,
    pub(super) policy_generation: u64,
    pub(super) node: [u8; 16],
    pub(super) boot_epoch: u32,
    pub(super) scope: NamespaceScope,
    pub(super) actor: [u8; 16],
    pub(super) security_domain: SecurityDomainId,
    pub(super) kms_audit_index: u64,
    pub(super) request_id: [u8; 16],
    pub(super) occurred_unix_ns: i64,
    pub(super) idempotency_digest: Option<[u8; 32]>,
}

impl RegisteredEvent {
    pub(super) fn event(&self) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::MGT_NAMESPACE_SECURITY_DOMAIN_REGISTERED,
            stream: Some(profile_stream(self.scope)),
            occurred_unix_ns: self.occurred_unix_ns,
            clock: Some(proto::ClockQualityStamp {
                state: proto::ClockState::Unqualified as i32,
                uncertainty_ns: None,
                policy_generation: 0,
            }),
            source: Some(proto::AuditSource {
                source: Some(Source::Live(proto::LiveSource {
                    node_id: self.node.to_vec(),
                    service: "storage".into(),
                    boot_epoch: u64::from(self.boot_epoch),
                    console_id: Vec::new(),
                })),
            }),
            actor: Some(proto::Actor {
                actor: Some(ActorForm::Principal(proto::PrincipalActor {
                    principal_id: self.actor.to_vec(),
                    ..Default::default()
                })),
            }),
            target: Some(proto::AuditTarget {
                scope: Some(namespace_scope(self.scope)),
                resource_kind: "security_domain".into(),
                resource_id: self.security_domain.as_bytes().to_vec(),
            }),
            action: ACTION,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            // SEAM-18 INV-TEL-02: (nv-stx3's Q6) identifiers, the KMS K1 audit index and the revision only
            details: Some(proto::AuditDetails {
                details: Some(Details::MgtNamespaceSecurityDomainRegistered(
                    proto::MgtNamespaceSecurityDomainRegistered {
                        namespace_id: self.scope.namespace.as_bytes().to_vec(),
                        security_domain_id: self.security_domain.as_bytes().to_vec(),
                        kms_audit_index: self.kms_audit_index,
                        revision: 1,
                    },
                )),
            }),
            ..Default::default()
        }
    }

    /// The `audit.required` outbox draft (partition 0) carrying the encoded event, and the event's ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event: nothing commits without its audit row.
    pub(super) fn draft(
        self,
    ) -> Result<(nv_stx_metadata::authority::OutboxEventDraft, [u8; 16]), nv_stx_errors::NvStxError>
    {
        let data = nv_stx_telemetry::audit::encode(&self.event()).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC security domain registration: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            nv_stx_metadata::authority::OutboxEventDraft {
                event_id: self.outbox_event_id,
                class: nv_stx_metadata::outbox::EventClass::AuditRequired,
                partition: PROFILE_PARTITION,
                time_ns: self.occurred_unix_ns,
                commit_id: Some(self.commit),
                policy_generation: self.policy_generation,
                trace_id: None,
                data,
            },
            self.event_id,
        ))
    }
}

/// The answer JSON (module docs).
pub(super) fn answer_json(sd: &SecurityDomainId, revision: u64, inserted: bool) -> Vec<u8> {
    serde_json::json!({
        "security_domain_id": sd.to_text(),
        "revision": revision,
        "inserted": inserted,
    })
    .to_string()
    .into_bytes()
}

/// The encoded T1 `AuditRef` of the insert's audit row.
fn audit_ref(
    scope: NamespaceScope,
    audit: &nv_stx_cp_019_tikv_metadata::security_domain_registration::RegistrationAudit,
) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    AuditRef {
        stream: Some(profile_stream(scope)),
        event_id: audit.event_id.to_vec(),
        position: Some(Position::Outbox(OutboxPosition {
            partition: u32::from(audit.at.partition),
            commit_order: audit.at.commit_order,
        })),
    }
    .encode_to_vec()
}

/// The three IDs the write draws from the storage kernel: a commit, an audit event and an outbox event.
fn mint_ids() -> Option<(
    nv_stx_types::id::CommitId,
    nv_stx_types::id::AuditEventId,
    nv_stx_types::id::OutboxEventId,
)> {
    let mut entropy = crate::exec::entropy::OsEntropy::new();
    let ids = (
        nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::CommitKind>(
            &mut entropy,
        ),
        nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
            &mut entropy,
        ),
        nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::OutboxEventKind>(
            &mut entropy,
        ),
    );
    match ids {
        (Ok(c), Ok(a), Ok(o)) => Some((c, a, o)),
        _ => None,
    }
}

impl ProductHandler {
    /// One forwarded registration record (module docs).
    pub(super) fn record_security_domain(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        use nv_stx_cp_019_tikv_metadata::security_domain_registration::{
            RegistrationOutcome, record_registration,
        };
        let refuse = |code: ErrorCode| {
            dispatch::problem_response(code, id).unwrap_or_else(|| {
                tracing::error!(code = %code, "SCC security domain registration: a refusal rendered no problem document");
                DispatchResponse {
                    status: 500,
                    body: Vec::new(),
                    etag_revision: None,
                    audit_ref: Vec::new(),
                }
            })
        };
        let refused = |r: Refusal| {
            tracing::warn!(code = %r.code, reason = r.reason, "SCC security domain registration refused; nothing written");
            refuse(r.code)
        };
        // step 1
        let input = match registration_input(request) {
            Ok(i) => i,
            Err(code) => return refuse(code),
        };
        // step 2
        let Some(source) = self.kms_minter.as_deref() else {
            return refused(refusal(err::ERR_DEPENDENCY_UNAVAILABLE, "no_kms_client"));
        };
        let Some(boot_epoch) = boot_epoch_of(self.boot_epoch) else {
            return refused(refusal(
                err::ERR_DEPENDENCY_UNAVAILABLE,
                "no_audit_boot_epoch",
            ));
        };
        let development =
            crate::node_mode::at_start().mode == nv_stx_config::devmode::NodeMode::Development;
        let reading = self
            .time
            .now()
            .ok()
            .and_then(|(q, quality)| crate::scc_session::served_time(&q, quality));
        let Some(now) = usable_time(reading, development) else {
            return refused(refusal(err::ERR_DEPENDENCY_UNAVAILABLE, "time_unqualified"));
        };
        // steps 3 and 4
        let source: &dyn RegistrationSource = source;
        let record = match verify_forward(&input, source.own_leaf(), &now)
            .and_then(|ev| registration_of(&ev, &input.scope, input.caller.principal, source, &now))
        {
            Ok(r) => r,
            Err(r) => return refused(r),
        };
        let Ok(security_domain) = record.security_domain() else {
            return refuse(err::ERR_INTERNAL);
        };
        // step 5
        let Some((commit, audit_event, outbox_event)) = mint_ids() else {
            tracing::error!(
                "SCC security domain registration: no CommitId, AuditEventId or OutboxEventId drawn"
            );
            return refuse(err::ERR_INTERNAL);
        };
        let policy = std::cell::Cell::new(None);
        let grant = match grant_for_op(
            nv_stx_types::context::NamespaceAdminOp::SecurityDomainRegister,
            input.scope,
            request.deadline_unix_ms,
            nv_stx_kernel_clock::read(),
            |s| {
                let live = self.live(s)?;
                policy.set(live.namespace.as_ref().map(|n| n.policy_generation.get()));
                Ok(live)
            },
            &self.local,
        ) {
            Ok(g) => g,
            Err(code) => return refuse(code),
        };
        // SEAM-03 INV-MD-02: (nv-stx's condition 7) the grant carries SecurityDomainRegister, so only purpose 59 builds
        let md_scope =
            match nv_stx_metadata::authority::MetadataScope::for_security_domain_registration(
                grant,
                commit,
                input.caller.principal,
            ) {
                Ok(s) => s,
                Err(_) => return refuse(err::ERR_INTERNAL),
            };
        let Some(policy_generation) = policy.get() else {
            return refuse(err::ERR_INTERNAL);
        };
        // step 6
        let event = RegisteredEvent {
            event_id: *audit_event.as_bytes(),
            outbox_event_id: outbox_event,
            commit,
            policy_generation,
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            scope: input.scope,
            actor: *input.caller.principal.as_bytes(),
            security_domain,
            kms_audit_index: input.forward.kms_audit_index,
            request_id: *id,
            occurred_unix_ns: crate::exec::audit_s1::wall_ns(),
            idempotency_digest: input.caller.actor_key_digest,
        };
        let authority = self.authority.authority();
        match self.rt.block_on(record_registration(
            authority,
            &md_scope,
            &record,
            move || event.draft(),
        )) {
            Ok(RegistrationOutcome::Inserted(audit)) => {
                tracing::info!("SCC security domain registration recorded");
                DispatchResponse {
                    status: 200,
                    body: answer_json(&security_domain, 1, true),
                    etag_revision: None,
                    audit_ref: audit_ref(input.scope, &audit),
                }
            }
            Ok(RegistrationOutcome::Identical { revision }) => {
                tracing::info!(
                    revision,
                    "SCC security domain registration: already recorded (idempotent)"
                );
                DispatchResponse {
                    status: 200,
                    body: answer_json(&security_domain, revision, false),
                    etag_revision: None,
                    audit_ref: Vec::new(),
                }
            }
            Ok(RegistrationOutcome::Conflict { .. }) => refuse(kms::KMS_STATE_CONFLICT),
            Err(e) => {
                tracing::warn!(code = %e.code(), "SCC security domain registration refused by CP-019");
                refuse(e.code())
            }
        }
    }
}

#[cfg(test)]
mod tests;
