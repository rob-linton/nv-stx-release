//! S3.9 slice 5: storage's job request over CP-019's in-memory store and the backup-read world's source rows
//! (`seed_job_source`: namespace A's bucket owned by the root [`OWNER`], [`OTHER`] an Active member who may not read).
//! ALLOW: the root's request for a versioned and for the null version passes the kernel's acceptance, and its two
//! drafts carry the audit event and the decision's binding. DENY, each the one byte-identical concealed answer (A4): a
//! missing version, a delete marker, another namespace's bucket, a non-member, a member the owner-only policy denies;
//! at the call site, another principal's decision, a stale policy generation and another target. The switch off is
//! `ERR_FEATURE_DISABLED` before the request is read. The 403 rule needs this process's release and a covering grant.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::task::{Context, Poll, Waker};

use nv_stx_cp_019_tikv_metadata::test_doubles::MemPolicyStore;
use nv_stx_cp_019_tikv_metadata::test_doubles::backup_read::{
    BUCKET, BUCKET_B, JOB_GEN, JOB_KEY, JOB_MARKER, JOB_NULL, OTHER, OWNER, PSG, TENANT, fixture,
    ns_a, seed_job_source, store,
};
use nv_stx_metadata::records::destination_grant::{
    ACTION_DERIVED_CREATE, DestinationGrant, GrantState,
};
use nv_stx_metadata::records::plugin_binding::{
    DesiredState, EffectiveState, HookMode, PluginBinding, Subscription,
};
use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
use nv_stx_mgmt_api::scc::{HOST_METHOD_METADATA_DISPATCH, Origin};
use nv_stx_types::id::InternalGenerationId;
use nv_stx_types::version::VersionToken;

use super::super::allowed;
use super::*;

pub(super) const RID: [u8; 16] = [0x41; 16];
pub(super) const RELEASE: [u8; 32] = [0xD1; 32];

fn run<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read waited"),
    }
}

pub(super) fn bucket() -> BucketId {
    BucketId::from_bytes([BUCKET; 16]).unwrap()
}

pub(super) fn versioned(g: u8) -> String {
    PublicVersionId::Versioned(VersionToken::of(
        InternalGenerationId::from_bytes([g; 16]).unwrap(),
    ))
    .to_string()
}

pub(super) fn body(b: BucketId, key: &str, version: &str) -> Vec<u8> {
    serde_json::json!({"bucket_id": b.to_text(), "key": key, "version_id": version})
        .to_string()
        .into_bytes()
}

pub(super) fn request(who: u8, body: Vec<u8>) -> DispatchRequest {
    let s = ns_a();
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OP_JOB_CREATE.into(),
        target_chain: vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: s.tenant.as_bytes().to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: s.namespace.as_bytes().to_vec(),
            },
        ],
        principal: Some(dispatch::PrincipalContext {
            principal_id: vec![who; 16],
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: TENANT.to_vec(),
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: vec![0x0c; 16],
            }),
        }),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: vec![0xa1; 8],
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        body,
        deadline_unix_ms: 1_800_000_002_000,
        principal_state_generation: PSG,
        ..DispatchRequest::default()
    }
}

pub(super) fn on() -> JobsPort {
    JobsPort {
        requested_events: true,
        package: Some(RELEASE),
        grant: None,
    }
}

fn world(with_null: bool) -> MemPolicyStore {
    let mut m = store(vec![1], vec![2]);
    seed_job_source(&mut m, with_null);
    m
}

pub(super) fn key_text() -> &'static str {
    core::str::from_utf8(JOB_KEY).unwrap()
}

/// The whole of steps 1-3 for `who` asking `body` of the `with_null` world.
fn decide(who: u8, body: Vec<u8>, with_null: bool) -> Result<JobSourceView, ErrorCode> {
    let input = admit(&on(), &request(who, body))?;
    let fx = fixture(None, true);
    run(source(&world(with_null), &&fx, None, &input))
}

#[test]
fn s39_5_cp023_names_the_job_create_and_no_one_else_does() {
    let origin = |provider: &str| Origin::Provider {
        code: HOST_METHOD_METADATA_DISPATCH,
        provider: provider.into(),
        release_digest: [0xc2; 32],
    };
    assert!(allowed(&origin("cp-023"), OP_JOB_CREATE));
    assert!(!allowed(&origin("cp-005"), OP_JOB_CREATE));
    assert!(!allowed(&Origin::Host, OP_JOB_CREATE));
    assert_eq!((OPERATION, ACTION), ("namespaces.jobs.create", 124));
}

#[test]
fn s39_5_the_switch_off_refuses_before_the_request_is_read() {
    let off = JobsPort {
        requested_events: false,
        ..on()
    };
    // even a request that would not parse is refused by the switch first
    let e = admit(&off, &DispatchRequest::default()).unwrap_err();
    assert_eq!(e, err::ERR_FEATURE_DISABLED);
    let e = admit(
        &off,
        &request(OWNER, body(bucket(), key_text(), &versioned(JOB_GEN))),
    )
    .unwrap_err();
    assert_eq!(e, err::ERR_FEATURE_DISABLED);
}

#[test]
fn s39_5_a_body_outside_the_shape_is_field_invalid_and_bad_fields_malformed() {
    for b in [
        br#"{"bucket_id":"x","key":"a","version_id":"null"}"#.to_vec(),
        body(bucket(), "", "null"),
        body(bucket(), &"k".repeat(1025), "null"),
        body(bucket(), "a", "latest"),
        body(bucket(), "a", ""),
        br#"{"key":"a","version_id":"null"}"#.to_vec(),
        serde_json::json!({"bucket_id": bucket().to_text(), "key": "a", "version_id": "null", "x": 1})
            .to_string()
            .into_bytes(),
    ] {
        assert_eq!(
            admit(&on(), &request(OWNER, b)).unwrap_err(),
            mgt::MGT_FIELD_INVALID
        );
    }
    let mut r = request(OWNER, body(bucket(), "a", "null"));
    r.if_match = Some(1);
    assert_eq!(admit(&on(), &r).unwrap_err(), err::ERR_MALFORMED_MESSAGE);
    let mut r = request(OWNER, body(bucket(), "a", "null"));
    r.idempotency = None;
    assert_eq!(admit(&on(), &r).unwrap_err(), err::ERR_MALFORMED_MESSAGE);
    let mut r = request(OWNER, body(bucket(), "a", "null"));
    r.principal_state_generation = 0;
    assert_eq!(admit(&on(), &r).unwrap_err(), err::ERR_MALFORMED_MESSAGE);
}

#[test]
fn s39_5_allow_the_owner_with_read_passes_for_the_versioned_and_the_null_version() {
    let v = decide(
        OWNER,
        body(bucket(), key_text(), &versioned(JOB_GEN)),
        false,
    )
    .unwrap();
    assert_eq!(v.generation.as_bytes(), &[JOB_GEN; 16]);
    let n = decide(OWNER, body(bucket(), key_text(), "null"), true).unwrap();
    assert_eq!(n.generation.as_bytes(), &[JOB_NULL; 16]);
}

/// A4: a missing version and an unauthorized version answer the same bytes, as do every other hidden source.
#[test]
fn s39_5_deny_every_hidden_source_is_one_byte_identical_404() {
    let concealed = refuse(err::ERR_CONCEALED_NOT_FOUND, &RID);
    for (who, b, version, with_null, why) in [
        (OWNER, bucket(), versioned(0x70), false, "a missing version"),
        (
            OTHER,
            bucket(),
            versioned(JOB_GEN),
            false,
            "an unauthorized version",
        ),
        (
            OWNER,
            bucket(),
            versioned(JOB_MARKER),
            false,
            "a delete marker",
        ),
        (OWNER, bucket(), "null".to_owned(), false, "no null version"),
        (
            OWNER,
            bucket(),
            versioned(JOB_NULL),
            true,
            "a versioned ID of a null version",
        ),
        (
            OWNER,
            BucketId::from_bytes([BUCKET_B; 16]).unwrap(),
            versioned(JOB_GEN),
            false,
            "another namespace's bucket",
        ),
        (0x77, bucket(), versioned(JOB_GEN), false, "not a member"),
    ] {
        let code = decide(who, body(b, key_text(), &version), with_null).unwrap_err();
        assert_eq!(code, err::ERR_CONCEALED_NOT_FOUND, "{why}");
        assert_eq!(refuse(code, &RID), concealed, "{why}");
    }
}

/// 5b review M2 (XO MAJOR of 19 November 2026): a foreign namespace (namespace A's bytes under another tenant) and a
/// missing one answer the same bytes as a missing version: the one concealed 404, never a 503.
#[test]
fn s39_5b_deny_a_foreign_namespace_is_the_same_404_as_a_missing_one() {
    let concealed = refuse(err::ERR_CONCEALED_NOT_FOUND, &RID);
    let fx = fixture(None, true);
    let at = |tenant: [u8; 16], namespace: [u8; 16]| {
        let mut r = request(OWNER, body(bucket(), key_text(), &versioned(JOB_GEN)));
        r.target_chain = vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: tenant.to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: namespace.to_vec(),
            },
        ];
        let input = admit(&on(), &r)?;
        run(source(&world(false), &&fx, None, &input))
    };
    let a = *ns_a().namespace.as_bytes();
    for (tenant, namespace, why) in [
        ([0x12; 16], a, "another tenant's namespace"),
        (TENANT, [0x29; 16], "a missing namespace"),
    ] {
        let code = at(tenant, namespace).unwrap_err();
        assert_eq!(code, err::ERR_CONCEALED_NOT_FOUND, "{why}");
        assert_eq!(refuse(code, &RID), concealed, "{why}");
    }
    // PRESERVE: the visible namespace still passes
    assert!(at(TENANT, a).is_ok());
}

/// The kernel ruling's call-site set: the acceptance refuses another principal's decision, a stale policy generation
/// and a decision for another target, each concealed; the matching decision is accepted.
#[test]
fn s39_5_deny_the_acceptance_refuses_a_decision_that_is_not_this_requests() {
    let b = body(bucket(), key_text(), &versioned(JOB_GEN));
    let view = decide(OWNER, b.clone(), false).unwrap();
    let input = admit(&on(), &request(OWNER, b.clone())).unwrap();
    accept(&input, &view).unwrap();
    // another principal's decision
    let other = admit(&on(), &request(OTHER, b)).unwrap();
    assert_eq!(accept(&other, &view), Err(err::ERR_CONCEALED_NOT_FOUND));
    // a stale policy generation
    let mut stale = view.clone();
    stale.namespace.policy_generation =
        nv_stx_types::generation::PolicyGeneration::new(view.namespace.policy_generation.get() + 1)
            .unwrap();
    assert_eq!(accept(&input, &stale), Err(err::ERR_CONCEALED_NOT_FOUND));
    // another target (another key under the same bucket)
    let mut elsewhere = input.clone();
    elsewhere.key = ObjectKey::from_wire_bytes(b"src/b.txt").unwrap();
    assert_eq!(accept(&elsewhere, &view), Err(err::ERR_CONCEALED_NOT_FOUND));
}

fn event(input: &JobInput, view: &JobSourceView) -> JobEvent {
    JobEvent {
        event_id: [0xAE; 16],
        outbox_event_id: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
        commit: CommitId::from_bytes([0x77; 16]).unwrap(),
        policy_generation: view.namespace.policy_generation.get(),
        node: [0x0A; 16],
        boot_epoch: 2,
        scope: input.scope,
        actor: *input.principal.principal.as_bytes(),
        bucket: view.bucket.bucket,
        version: input.version,
        key_fingerprint: [0xa1; 8],
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xa7; 32]),
    }
}

/// The T1 row passes the SEAM-18 codec in this namespace's stream, and the job.requested data is the exact source,
/// the request's commit and the accepted decision's binding (B1), naming the audit event.
#[test]
fn s39_5_the_drafts_carry_the_audit_row_and_the_decisions_binding() {
    let b = body(bucket(), key_text(), &versioned(JOB_GEN));
    let view = decide(OWNER, b.clone(), false).unwrap();
    let input = admit(&on(), &request(OWNER, b)).unwrap();
    let e = event(&input, &view);
    let audit = e.draft().unwrap();
    assert_eq!(
        audit.class,
        nv_stx_metadata::outbox::EventClass::AuditRequired
    );
    assert_eq!(audit.partition, 0);
    let decoded = nv_stx_telemetry::audit::decode(&audit.data).unwrap();
    assert_eq!(
        decoded.event().kind_code,
        nv_stx_telemetry::audit::kinds::MGT_NAMESPACE_JOB_REQUESTED
    );
    assert_eq!(decoded.event().stream, Some(profile_stream(input.scope)));
    let grant = nv_stx_types::id::DestinationGrantId::from_bytes([0xD8; 16]).unwrap();
    let r = requested_draft(
        &input,
        &view,
        &e,
        OutboxEventId::from_bytes([0xE2; 16]).unwrap(),
        grant,
    )
    .unwrap();
    assert_eq!(r.class, nv_stx_metadata::outbox::EventClass::JobRequested);
    assert_eq!((r.partition, r.commit_id), (0, Some(e.commit)));
    let data = RequestedEvent::decode(&r.data).unwrap();
    assert_eq!(data.source.commit_id, e.commit);
    assert_eq!(data.source.generation, view.generation);
    assert_eq!(data.source.bucket, bucket());
    assert_eq!(data.binding.principal, input.principal.principal);
    assert_eq!(data.binding.policy_generation, e.policy_generation);
    assert_eq!(data.binding.action, ACTION_GET_OBJECT_VERSION);
    assert_eq!(data.binding.audit_event_id, e.event_id);
    assert_eq!(
        data.binding.target_digest,
        target_digest(&input.scope, bucket(), &input.key, view.generation)
    );
    // (B2, nv-stx7's ruling (a)) the POST's credential at the generation it carried, the session's verified state
    // generation, the decision's epoch, the exact (versioned) source and the covering grant
    assert_eq!(data.binding.credential_id, input.principal.credential.id);
    assert_eq!(
        data.binding.credential_generation,
        input.principal.credential.generation.get()
    );
    assert_eq!(
        data.binding.principal_state_generation,
        input.caller.principal_state_generation
    );
    assert_eq!(
        data.binding.namespace_epoch,
        view.namespace.namespace_epoch.get()
    );
    assert!(!data.binding.null_version);
    assert_eq!(data.binding.grant, grant);
}

pub(super) fn requested_binding(release: [u8; 32]) -> PluginBinding {
    PluginBinding {
        binding_id: vec![1; 16],
        generation: 1,
        bucket_id: bucket().as_bytes().to_vec(),
        installation_id: vec![0x55; 16],
        installation_generation: 1,
        release_digest: release.to_vec(),
        schema_digest: vec![0xCD; 32],
        desired_state: DesiredState::Enabled as i32,
        disable_mode: 0,
        effective_state: EffectiveState::Active as i32,
        reason: 0,
        subscriptions: vec![Subscription {
            hook: crate::exec::binding_gate::JOB_REQUESTED,
            mode: HookMode::Async as i32,
            required: false,
            deadline_ms: 0,
        }],
        order: 1,
        output: None,
        created_by: None,
        settings: None,
    }
}

pub(super) fn grant(bucket: BucketId, release: [u8; 32], state: GrantState) -> DestinationGrant {
    DestinationGrant {
        grant_id: vec![0xD8; 16],
        bucket: bucket.as_bytes().to_vec(),
        release_digest: release.to_vec(),
        actions: vec![ACTION_DERIVED_CREATE.into()],
        granted_by: vec![OWNER; 16],
        created_ms: 1,
        generation: 1,
        state: u32::from(state.code()),
        ..DestinationGrant::default()
    }
}

/// The 403 rule. ALLOW: an active job.requested binding of this release and an active grant of the bucket and
/// release. DENY: no release here, no binding, another release's grant, another bucket's grant, a revoked or expired
/// grant, no grant.
#[test]
fn s39_5_the_403_needs_this_release_and_a_covering_grant() {
    let rows = |b: Option<PluginBinding>, g: Option<DestinationGrant>| CapabilityRows {
        bindings: Some((b.into_iter().collect(), false)),
        grant: g,
    };
    let ok = rows(
        Some(requested_binding(RELEASE)),
        Some(grant(bucket(), RELEASE, GrantState::Active)),
    );
    assert!(covers(&on(), bucket(), &ok, 10));
    let none = JobsPort {
        package: None,
        ..on()
    };
    assert!(!covers(&none, bucket(), &ok, 10), "no release here");
    let expired = DestinationGrant {
        expires_at_ms: 5,
        ..grant(bucket(), RELEASE, GrantState::Active)
    };
    for (r, why) in [
        (
            rows(None, Some(grant(bucket(), RELEASE, GrantState::Active))),
            "no binding",
        ),
        (
            rows(
                Some(requested_binding(RELEASE)),
                Some(grant(bucket(), [0x07; 32], GrantState::Active)),
            ),
            "another release's grant",
        ),
        (
            rows(
                Some(requested_binding(RELEASE)),
                Some(grant(
                    BucketId::from_bytes([BUCKET_B; 16]).unwrap(),
                    RELEASE,
                    GrantState::Active,
                )),
            ),
            "another bucket's grant",
        ),
        (
            rows(
                Some(requested_binding(RELEASE)),
                Some(grant(bucket(), RELEASE, GrantState::Revoked)),
            ),
            "a revoked grant",
        ),
        (
            rows(Some(requested_binding(RELEASE)), Some(expired)),
            "an expired grant",
        ),
        (rows(Some(requested_binding(RELEASE)), None), "no grant"),
    ] {
        assert!(!covers(&on(), bucket(), &r, 10), "{why}");
    }
}
