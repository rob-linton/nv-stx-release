//! S3.9 slice 5b B2: the requested mint's facts and record. The kernel's refusal codes are SEAM-18's
//! `ExtJobMintRefusal` values (independent oracle: the generated proto enum); the record encodes through the SEAM-18
//! codec for a mint and for each refusal, naming the job and the POST's audit event by ID only; the facts read the job
//! row's naming of the event, the session, the principal and the grant's cover exactly as stored (DENY: another order,
//! another hook, an ended job, no extension release, an unknown principal kind).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_cp_019_tikv_metadata::job_mint::JobMintRows;
use nv_stx_metadata::records::cluster_session::{ClusterSessionRecord, PrincipalRecord};
use nv_stx_metadata::records::destination_grant::{
    ACTION_DERIVED_CREATE, DestinationGrant, GrantState,
};
use nv_stx_metadata::records::job::{JOB_KIND_HOOK_DELIVERY, Job};
use nv_stx_metadata::records::outbox::OutboxEvent;
use nv_stx_metadata::records::tenant_record::TenantRecord;
use nv_stx_object_io::pipeline::committed_event::Committed;
use nv_stx_telemetry::audit::proto::ExtJobMintRefusal as P;
use nv_stx_types::id::{CommitId, CredentialId, InternalGenerationId, NamespaceId, OutboxEventId};
use nv_stx_types::name::ObjectKey;

use super::super::super::requested_event::JobBinding;
use super::*;

const PSG: u64 = 7;
const RELEASE: [u8; 32] = [0xD7; 32];

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
    }
}
fn job() -> JobId {
    JobId::from_bytes([0x77; 16]).unwrap()
}
fn event_key() -> OutboxEventKey {
    OutboxEventKey {
        partition: 0,
        commit_order: 2,
        event: OutboxEventId::from_bytes([0xE2; 16]).unwrap(),
    }
}
fn request() -> RequestedEvent {
    RequestedEvent {
        source: Committed {
            bucket: BucketId::from_bytes([0xB0; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(b"src/a.bin").unwrap(),
            generation: InternalGenerationId::from_bytes([0x61; 16]).unwrap(),
            commit_id: CommitId::from_bytes([0x77; 16]).unwrap(),
            version_seq: 1,
            length: 9,
        },
        binding: JobBinding {
            principal: PrincipalId::from_bytes([0x5A; 16]).unwrap(),
            policy_generation: 4,
            target_digest: [0xBD; 32],
            action: "s3:GetObjectVersion".into(),
            audit_event_id: [0xAE; 16],
            credential_id: CredentialId::from_bytes([0x5E; 16]).unwrap(),
            credential_generation: 1,
            principal_state_generation: PSG,
            namespace_epoch: 2,
            null_version: false,
            grant: DestinationGrantId::from_bytes([0x44; 16]).unwrap(),
        },
    }
}
fn rows() -> JobMintRows {
    JobMintRows {
        event: Some(OutboxEvent::default()),
        job: Some(Job {
            job_id: vec![0x77; 16],
            kind: JOB_KIND_HOOK_DELIVERY,
            hook: "job.requested".into(),
            state: u32::from(JobState::Queued.code()),
            input_partition: 0,
            input_order: 2,
            input_commit_id: vec![0x77; 16],
            ..Job::default()
        }),
        principal: Some(PrincipalRecord {
            principal_id: vec![0x5A; 16],
            kind: 1,
            home_tenant_id: vec![1; 16],
            state: PRINCIPAL_ACTIVE,
            state_generation: PSG,
        }),
        tenant: Some(TenantRecord {
            state: TENANT_ACTIVE,
            ..TenantRecord::default()
        }),
        session: Some(ClusterSessionRecord {
            principal_id: vec![0x5A; 16],
            state: STATE_ACTIVE,
            principal_state_generation: PSG,
            ..ClusterSessionRecord::default()
        }),
        grant: Some(DestinationGrant {
            grant_id: vec![0x44; 16],
            bucket: vec![0xB0; 16],
            release_digest: RELEASE.to_vec(),
            actions: vec![ACTION_DERIVED_CREATE.to_owned()],
            granted_by: vec![0x5A; 16],
            created_ms: 1,
            generation: 1,
            state: u32::from(GrantState::Active.code()),
            ..DestinationGrant::default()
        }),
    }
}
fn facts(r: &JobMintRows, package: Option<[u8; 32]>) -> RequestedJobFacts {
    facts_of(scope(), job(), &event_key(), &request(), r, package, 10).expect("facts")
}

#[test]
fn s39b2_refusal_codes_are_the_seam18_enum() {
    use JobMintRefusal as R;
    for (r, p) in [
        (R::PrincipalInactive, P::PrincipalInactive),
        (R::ScopeSuspended, P::ScopeSuspended),
        (R::PolicyChanged, P::PolicyChanged),
        (R::EventTrimmed, P::EventTrimmed),
        (R::BindingMismatch, P::BindingMismatch),
        (R::CapabilityGone, P::CapabilityGone),
        (R::CredentialGone, P::CredentialGone),
        (R::CredentialChanged, P::CredentialChanged),
    ] {
        assert_eq!(i32::from(r.code()), p as i32, "{r:?}");
    }
    assert_eq!(job_code(R::EventTrimmed.code()), "MD_FEED_GAP");
    assert_eq!(
        job_code(R::CredentialChanged.code()),
        "EXT_CAPABILITY_DENIED"
    );
}

/// The record encodes through the SEAM-18 codec for a mint and for every refusal, kind 0x00080013, action 124, the job
/// as its target and the POST's audit event by ID; a refusal of 0 or outside the set is refused by the codec.
#[test]
fn s39b2_the_mint_record_encodes_for_a_mint_and_each_refusal() {
    let r = request();
    let at = |o| {
        audit_event(
            scope(),
            [8; 16],
            2,
            [0xAF; 16],
            job(),
            &r,
            o,
            1_800_000_000_000_000_000,
        )
    };
    for o in [JobMintRecorded::Minted]
        .into_iter()
        .chain((1..=8).map(JobMintRecorded::Refused))
    {
        let bytes = nv_stx_telemetry::audit::encode(&at(o))
            .unwrap_or_else(|e| panic!("{o:?}: {}", e.reason()));
        let d = nv_stx_telemetry::audit::decode(&bytes).unwrap();
        assert_eq!(
            d.event().kind_code,
            nv_stx_telemetry::audit::kinds::EXT_JOB_REQUESTED_MINTED
        );
    }
    let ev = at(JobMintRecorded::Refused(7));
    assert_eq!(ev.action, 124);
    assert_eq!(ev.target.as_ref().unwrap().resource_id, vec![0x77; 16]);
    for bad in [0, 9] {
        assert!(
            nv_stx_telemetry::audit::encode(&at(JobMintRecorded::Refused(bad))).is_err(),
            "{bad}"
        );
    }
}

/// The facts are the rows as stored. ALLOW: the matching rows. DENY: a job row of another order or hook, an ended job,
/// no extension release (no cover), an unknown principal kind (no principal), a session of another principal.
#[test]
fn s39b2_the_facts_read_the_rows_as_stored() {
    let f = facts(&rows(), Some(RELEASE));
    assert!(f.event_present);
    assert_eq!(
        f.job_row,
        Some(RequestedJobRow {
            names_event: true,
            open: true
        })
    );
    assert_eq!(f.tenant_active, Some(true));
    let p = f.principal.unwrap();
    assert!(p.active && p.state_generation == PSG && p.home == Some(scope().tenant));
    let s = f.session.unwrap();
    assert!(s.active && s.principal == request().binding.principal);
    assert!(f.grant.unwrap().covers);
    assert_eq!(f.binding.credential.id, request().binding.credential_id);
    for change in [
        (|j: &mut Job| j.input_order = 3) as fn(&mut Job),
        |j| j.hook = "object.committed".into(),
        |j| j.input_commit_id = vec![0x78; 16],
    ] {
        let mut r = rows();
        change(r.job.as_mut().unwrap());
        assert!(!facts(&r, Some(RELEASE)).job_row.unwrap().names_event);
    }
    let mut r = rows();
    r.job.as_mut().unwrap().state = u32::from(JobState::DeadLetter.code());
    assert!(!facts(&r, Some(RELEASE)).job_row.unwrap().open);
    assert!(
        !facts(&rows(), None).grant.unwrap().covers,
        "no extension release, no cover"
    );
    assert!(
        !facts(&rows(), Some([0xD8; 32])).grant.unwrap().covers,
        "another release"
    );
    let mut r = rows();
    r.principal.as_mut().unwrap().kind = 9;
    assert!(facts(&r, Some(RELEASE)).principal.is_none());
    let mut r = rows();
    r.session.as_mut().unwrap().principal_id = vec![0x5B; 16];
    assert_ne!(
        facts(&r, Some(RELEASE)).session.unwrap().principal,
        request().binding.principal
    );
    let mut r = rows();
    r.event = None;
    assert!(!facts(&r, Some(RELEASE)).event_present);
}
