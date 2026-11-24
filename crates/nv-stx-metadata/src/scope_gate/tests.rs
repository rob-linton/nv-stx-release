//! S6.25 (F) D3 (SEAM-14 ruling of 9 November 2026): the gate's table and its cursor rules. The expected allow-lists
//! are written out by hand here (family codes as literals), never derived from the gate's own table, so a wrong entry
//! in `family_admitted` fails this test (the independent oracle the ruling asks for).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::authority::{
    BucketRecordKey, JobKey, JobQueueIndexKey, ObjectHeadKey, ObjectVersionKey, OutboxEventKey,
    OutboxPartitionHeadKey,
};
use crate::records::job::{Job, JobQueueEntry};
use crate::records::outbox::{OutboxEvent, OutboxPartitionHead};
use crate::records::policy_state::BucketRecord;
use crate::records::publication::{ObjectHead, ObjectVersion, PublicationMarker};
use nv_stx_errors::Deadline;
use nv_stx_types::id::{
    BucketId, CommitId, InternalGenerationId, JobId, NamespaceId, OutboxEventId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use std::time::{Duration, Instant};

use FamilyOp::{Delete, Get, Put, Scan};

/// OutboxScan: OutboxEvent 0x70 get and range read, OutboxConsumer 0x72 get. Nothing else, no write.
const OUTBOX_SCAN_ALLOWS: &[(u8, FamilyOp)] = &[(0x70, Get), (0x70, Scan), (0x72, Get)];

/// FeedDelivery (ruling 2): the scan's reads, the own cursor's compare-and-set, Job 0x82, JobQueueIndex 0x83 (its row
/// moves with the job's state, so put and delete), JobIdempotencyIndex 0x86, and BucketRecord 0x03 and ObjectVersion
/// 0x11 read only, and PluginBinding 0x80 get and range read only (WP-D1-07 task 3 part 2: the event's bucket's binding
/// plan). PublicationMarker 0x16 is in no list: no typed get, put or delete (the commit's own marker is
/// `ScopeGate::marker`'s, tested below). (S3.7 task 4a; SEAM-03, SEAM-14 and SEAM-18 rulings of 18 November 2026)
/// OutboxEvent 0x70 put and OutboxPartitionHead 0x71 get and put, for the one `ext.job.finished` audit event of a job
/// step that ends its job: the family table admits them, and `ScopeGate::put` and `ScopeGate::marker` narrow them to
/// that event (`tests_feed_audit.rs`).
const FEED_DELIVERY_ALLOWS: &[(u8, FamilyOp)] = &[
    (0x03, Get),
    (0x11, Get),
    (0x70, Get),
    (0x70, Scan),
    (0x70, Put),
    (0x71, Get),
    (0x71, Put),
    (0x72, Get),
    (0x72, Put),
    (0x80, Get),
    (0x80, Scan),
    (0x82, Get),
    (0x82, Put),
    (0x83, Get),
    (0x83, Scan),
    (0x83, Put),
    (0x83, Delete),
    (0x86, Get),
    (0x86, Put),
];

/// MeteringReconcile (S4.2 task 8a; SEAM-03 §3.3, CT-MD-61): UsageCounterShard 0x61 and UsageReconciliation 0x63, get
/// and range read only. No write, and no ObjectVersion 0x11 or ObjectVersionOrder 0x19 read by key or range.
const METERING_RECONCILE_ALLOWS: &[(u8, FamilyOp)] =
    &[(0x61, Get), (0x61, Scan), (0x63, Get), (0x63, Scan)];
/// NamespaceProfileAdmin (KMS 2e, nv-stx5 condition 5): NamespaceSecurityProfile 0xC0 get, range read and put (the put
/// narrowed to insert-if-absent by `ScopeGate::put`); (ii-a2, XO ruling of 13 November 2026) Idempotency 0x0B get and
/// put (own actor, insert-if-absent), OutboxEvent 0x70 put (insert-if-absent) and OutboxPartitionHead 0x71 get and put
/// (compare-and-set), both partition 0 only; (S4.7) NamespaceRoleBinding 0x43 get and range read, never a write;
/// (S4.10b2-2) SecurityDomainRegistration 0xC3 get only (an exact key, pinned by `ScopeGate`). No delete, no other range
/// read, nothing else.
const NAMESPACE_PROFILE_ALLOWS: &[(u8, FamilyOp)] = &[
    (0x0B, Get),
    (0x0B, Put),
    (0x43, Get),
    (0x43, Scan),
    (0x70, Put),
    (0x71, Get),
    (0x71, Put),
    (0xC0, Get),
    (0xC0, Scan),
    (0xC0, Put),
    (0xC3, Get),
];
/// LbAdapter (S4.20 slice 1, nv-stx5's ruling Q2): PolicyStripe 0x05 get (stripe 0 only, pinned by `ScopeGate`),
/// Idempotency 0x0B get and put (own producer, insert-if-absent), OutboxEvent 0x70 put (insert-if-absent) and
/// OutboxPartitionHead 0x71 get and put (compare-and-set), partition 0 only. No scan, nothing else. (S4.21 task 5)
/// Idempotency 0x0B delete, narrowed by `ScopeGate::delete` to the retention bound's guarded point delete
/// (`tests_lb_meter.rs`); no other family's delete.
const LB_METER_ALLOWS: &[(u8, FamilyOp)] = &[
    (0x05, Get),
    (0x0B, Get),
    (0x0B, Put),
    (0x0B, Delete),
    (0x70, Put),
    (0x71, Get),
    (0x71, Put),
];
/// NamespaceProfileAdmin in the administrative domain (KMS 2e (ii-a2), nv-stx5's ruling B and the 0x04 read the owner
/// check needs): TenantRecord 0x01 and Principal 0x04 point gets only (each pinned to one exact key by `ScopeGate`).
const NAMESPACE_PROFILE_ADMIN_DOMAIN_ALLOWS: &[(u8, FamilyOp)] = &[(0x01, Get), (0x04, Get)];
/// BindingAdmin (S2.7 task 3, nv-stx5's ruling of 14 November 2026, conditions 1-4): PluginBinding 0x80 get, range
/// read, put and delete (narrowed to the grant bucket by `ScopeGate`), BucketRecord 0x03 get, Idempotency 0x0B get and
/// put (own actor, insert-if-absent), OutboxEvent 0x70 put and OutboxPartitionHead 0x71 get and put (partition 0), and
/// (S3.5 (b)) DestinationGrant 0x44 get (one grant of the namespace). No administrative family, nothing else.
const BINDING_ADMIN_ALLOWS: &[(u8, FamilyOp)] = &[
    (0x03, Get),
    (0x0B, Get),
    (0x0B, Put),
    (0x44, Get),
    (0x70, Put),
    (0x71, Get),
    (0x71, Put),
    (0x80, Get),
    (0x80, Scan),
    (0x80, Put),
    (0x80, Delete),
];
/// BindingAdmin in the administrative domain (nv-stx5's item 3): TenantInstallation 0x07 point get only (pinned to the
/// scope tenant's prefix and one install_id by `ScopeGate`).
const BINDING_ADMIN_ADMIN_DOMAIN_ALLOWS: &[(u8, FamilyOp)] = &[(0x07, Get)];
/// BindingState (S85, nv-stx5's SEAM-03 owner ruling of 19 November 2026, purpose 53): BindingState 0x85 get and put
/// (the put narrowed to insert-if-absent or compare-and-set by `ScopeGate::put`; keys pinned to the scope's binding),
/// PluginBinding 0x80 get and range read (the Active check, pinned to the scope's bucket and binding). No range read or
/// delete of 0x85, no administrative family, nothing else.
const BINDING_STATE_ALLOWS: &[(u8, FamilyOp)] =
    &[(0x80, Get), (0x80, Scan), (0x85, Get), (0x85, Put)];
/// RoleBindingAdmin (S4.7 slice 5, nv-stx5's ruling of 14 November 2026, purpose 26): NamespaceRoleBinding 0x43 get,
/// range read and put (narrowed by `ScopeGate::put` to insert-if-absent or Active -> Revoked), PolicyStripe 0x05 get
/// and put (the all-stripe NsPolicy bump, namespace stripes only), Idempotency 0x0B get and put, OutboxEvent 0x70 put
/// and OutboxPartitionHead 0x71 get and put. No 0xC0, no delete. Its administrative reads are the profile scope's.
const ROLE_BINDING_ALLOWS: &[(u8, FamilyOp)] = &[
    (0x05, Get),
    (0x05, Put),
    (0x0B, Get),
    (0x0B, Put),
    (0x43, Get),
    (0x43, Scan),
    (0x43, Put),
    (0x70, Put),
    (0x71, Get),
    (0x71, Put),
];

/// JobRequestAdmin (S3.9 slice 5, nv-stx5's SEAM-03 option (a) of 18 November 2026, purpose 43): Idempotency 0x0B get
/// and put, OutboxEvent 0x70 put and OutboxPartitionHead 0x71 get and put; nothing administrative, no delete.
const JOB_REQUEST_ALLOWS: &[(u8, FamilyOp)] = &[
    (0x0B, Get),
    (0x0B, Put),
    (0x70, Put),
    (0x71, Get),
    (0x71, Put),
    (0x80, Get),
    (0x80, Scan),
    (0x44, Get),
    // (5b review HIGH, nv-stx5's ruling of 19 November 2026) the action check's role bindings, read only
    (0x43, Get),
    (0x43, Scan),
];

/// BucketOwnershipAdmin (S4.19 T3, nv-stx5's conditions C1-C6 of 18 November 2026, purpose 40): BucketNameCatalog
/// 0x02 and BucketRecord 0x03 get and put (pinned to its one bucket, narrowed by `ScopeGate::put` to an owner
/// compare-and-set), PolicyStripe 0x05 get and put (its bucket's stripes; its target's mirror read only),
/// Idempotency 0x0B get and put, NamespaceRoleBinding 0x43 get and range read, OutboxEvent 0x70 put and
/// OutboxPartitionHead 0x71 get and put. No delete, no other family. Its administrative reads are the profile scope's.
/// (S4.19 PR-B) Plus, read only: BucketRecord 0x03 range read and UsageCounterShard 0x61 get (pinned to its bucket by
/// `ScopeGate`) and range read; no 0x61 write.
const BUCKET_OWNERSHIP_ALLOWS: &[(u8, FamilyOp)] = &[
    (0x02, Get),
    (0x02, Put),
    (0x03, Get),
    (0x03, Put),
    (0x03, Scan),
    (0x05, Get),
    (0x05, Put),
    (0x0B, Get),
    (0x0B, Put),
    (0x43, Get),
    (0x43, Scan),
    (0x61, Get),
    (0x61, Scan),
    (0x70, Put),
    (0x71, Get),
    (0x71, Put),
];

const DOMAINS: [DomainClass; 5] = [
    DomainClass::Infrastructure,
    DomainClass::Administrative,
    DomainClass::Namespace,
    DomainClass::NamespaceStaging,
    DomainClass::Deployment,
];
const OPS: [FamilyOp; 4] = [Get, Scan, Put, Delete];

/// Every purpose that existed before S6.25 (F) except MeteringReconcile (restricted since S4.2 task 8a) and LbAdapter
/// (restricted since S4.20 slice 1): none of them is restricted by the gate.
const UNRESTRICTED: [ScopePurpose; 9] = [
    ScopePurpose::BackupRead,
    ScopePurpose::BucketAdmin,
    ScopePurpose::Catalog,
    ScopePurpose::Export,
    ScopePurpose::GcPlanning,
    ScopePurpose::Management,
    ScopePurpose::ObjectIo,
    ScopePurpose::PrincipalAdmin,
    ScopePurpose::Restore,
];

const OWN: &str = "dev-gate/object.committed";
const OTHER: &str = "audit-sealer";

fn tenant() -> TenantId {
    TenantId::from_bytes([1; 16]).unwrap()
}
fn ns(n: u8) -> NamespaceId {
    NamespaceId::from_bytes([n; 16]).unwrap()
}
fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(30))
}
fn scope(purpose: ScopePurpose, n: u8) -> MetadataScope {
    // (S4.21) the namespace authorization read always names its one subject, as its product constructor does
    if purpose == ScopePurpose::NamespaceAuthzRead {
        return MetadataScope::for_test_namespace_authz_read(
            tenant(),
            ns(n),
            nv_stx_types::id::PrincipalId::from_bytes([0xA1; 16]).unwrap(),
            deadline(),
        );
    }
    // (S5.8 slice 1) the two system-level read scopes, as their product constructors build them
    if purpose == ScopePurpose::RoleBindingRead {
        return MetadataScope::for_test_role_binding_read(
            nv_stx_types::id::PrincipalId::from_bytes([0xA1; 16]).unwrap(),
            deadline(),
        );
    }
    if purpose == ScopePurpose::IngressGroups {
        return MetadataScope::for_test_ingress_groups(deadline());
    }
    // (B5-18 M1) the namespace audit sealer's scope always carries its paired operation, as `for_audit_seal` builds it
    if purpose == ScopePurpose::NamespaceAuditSeal {
        return MetadataScope::for_test_paired(
            purpose,
            Some(crate::authority::OP_AUDIT_SEAL),
            tenant(),
            ns(n),
            nv_stx_types::id::CommitId::from_bytes([0xC5; 16]).unwrap(),
            deadline(),
        );
    }
    // (S4.10 P2 (a)) the credential reset scope is one tenant's Administrative scope naming its target, self-marked
    if purpose == ScopePurpose::CredentialReset {
        return MetadataScope::for_test_credential_reset(
            Some(tenant()),
            nv_stx_types::id::PrincipalId::from_bytes([0xA1; 16]).unwrap(),
            deadline(),
            nv_stx_types::id::CommitId::from_bytes([0xC6; 16]).unwrap(),
        );
    }
    // (S4.10 P2 (b)) and the issue scope, naming its actor too
    if purpose == ScopePurpose::CredentialResetIssue {
        return MetadataScope::for_test_credential_reset_issue(
            tenant(),
            nv_stx_types::id::PrincipalId::from_bytes([0xA1; 16]).unwrap(),
            nv_stx_types::id::PrincipalId::from_bytes([0xAD; 16]).unwrap(),
            nv_stx_types::id::CommitId::from_bytes([0xC6; 16]).unwrap(),
            deadline(),
        );
    }
    // (S4.19 T1 slice 3) the tenant inventory read is one tenant's Administrative scope, as its product constructor
    // builds it
    if purpose == ScopePurpose::TenantInventoryRead {
        return MetadataScope::for_test_tenant_inventory_read(
            Some(tenant()),
            deadline(),
            nv_stx_types::id::PrincipalId::from_bytes([0xA1; 16]).unwrap(),
        );
    }
    // (S4.19 T1 slice 5, purpose 44) the system inventory read is the System's Administrative scope, no tenant, as its
    // product constructor builds it
    if purpose == ScopePurpose::SystemInventoryRead {
        return MetadataScope::for_test_system_inventory_read(None, deadline());
    }
    // (S5.8 slice 2) the write scope always carries its grant's facts, as its product constructor builds it
    if purpose == ScopePurpose::IngressGroupsWrite {
        return s58_writes::write_scope();
    }
    // (SEAM-06 §3.15.5) the time policy's change always carries its grant's facts, as its product constructor does;
    // harness: its binding is its own (0xB5), never the 0xB6 the other purposes' DENY cases name
    if purpose == ScopePurpose::TimePolicyWrite {
        return MetadataScope::for_test_time_policy_write(
            crate::authority::TimePolicyWriteFacts {
                principal: nv_stx_types::id::PrincipalId::from_bytes([0xA1; 16]).unwrap(),
                principal_state_generation: 3,
                binding: nv_stx_types::id::RoleBindingId::from_bytes([0xB5; 16]).unwrap(),
                binding_revision: 2,
            },
            deadline(),
        );
    }
    // (S4.2-C) the System grant's scope, as its product constructor builds it
    if purpose == ScopePurpose::SystemRoleBindingAdmin {
        return MetadataScope::for_test_system_role_binding_admin(
            nv_stx_types::id::PrincipalId::from_bytes([0xA1; 16]).unwrap(),
            nv_stx_types::id::PrincipalId::from_bytes([0xA2; 16]).unwrap(),
            nv_stx_types::id::CommitId::from_bytes([0xC2; 16]).unwrap(),
            deadline(),
        );
    }
    // (S4.19 T3) a transfer's scope always names its bucket and target, as its product constructor does
    if purpose == ScopePurpose::BucketOwnershipAdmin {
        return MetadataScope::for_test_bucket_ownership_admin(
            tenant(),
            ns(n),
            nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap(),
            deadline(),
            nv_stx_types::id::PrincipalId::from_bytes([0x5A; 16]).unwrap(),
            nv_stx_types::id::PrincipalId::from_bytes([0x5B; 16]).unwrap(),
            BucketId::from_bytes([0x3B; 16]).unwrap(),
        );
    }
    // (S3.6 slice 1a) the tenant create's scope, as its product constructor builds it
    if purpose == ScopePurpose::TenantCreate {
        return tenant_create::create_scope();
    }
    // (S85) the binding state scope always names its bucket and binding, as its product constructor builds it
    if purpose == ScopePurpose::BindingState {
        return MetadataScope::for_binding_state(
            tenant(),
            ns(n),
            BucketId::from_bytes([3; 16]).unwrap(),
            nv_stx_types::id::BindingId::from_bytes([0xB1; 16]).unwrap(),
            nv_stx_types::id::CommitId::from_bytes([0xC2; 16]).unwrap(),
            deadline(),
        );
    }
    // (S3.6 slice 1b) the namespace create's scope, as its product constructor builds it
    if purpose == ScopePurpose::NamespaceCreate {
        return namespace_create::create_scope(n);
    }
    // (S4.12b part (b)) the scrub's scope always carries a scrub operation, as `for_maintenance` builds it
    if purpose == ScopePurpose::ParityScrub {
        return MetadataScope::for_test_operation(
            purpose,
            Some(crate::authority::OP_PARITY_SCRUB),
            tenant(),
            ns(n),
            deadline(),
        );
    }
    // (S4.20 P1b-1) a provider's commit always names its consumer and its table row's families, as its product
    // constructor does
    if purpose == ScopePurpose::ProviderOwnedRecords {
        return MetadataScope::for_test_provider_owned_records(
            nv_stx_types::NamespaceScope {
                tenant: tenant(),
                namespace: ns(n),
            },
            CommitId::from_bytes([0x47; 16]).unwrap(),
            OWN,
            &[0x14, 0x15, 0x16, 0x1A],
            deadline(),
        )
        .unwrap();
    }
    // (S4.20 P1b-3a) a provider's read always names its (provider, origin) row's families, as its product constructor
    // does
    if purpose == ScopePurpose::ProviderOwnedRead {
        return MetadataScope::for_test_provider_owned_read(
            nv_stx_types::NamespaceScope {
                tenant: tenant(),
                namespace: ns(n),
            },
            &[0x14, 0x16],
            deadline(),
        )
        .unwrap();
    }
    // (S4.20 P1b-2a) a registration always names its pinned consumer, as its product constructor does
    if purpose == ScopePurpose::OutboxConsumerRegister {
        return MetadataScope::for_test_outbox_consumer_register(
            nv_stx_types::NamespaceScope {
                tenant: tenant(),
                namespace: ns(n),
            },
            CommitId::from_bytes([0x49; 16]).unwrap(),
            OWN,
            deadline(),
        )
        .unwrap();
    }
    // (S3.9 slice 5b B2) the mint's scope always carries its pins, as its product constructor builds it from a feed page
    if purpose == ScopePurpose::JobRequestedMint {
        let page = MetadataScope::for_grant_test(
            tenant(),
            ns(n),
            ScopePurpose::FeedDelivery,
            Some(OWN),
            deadline(),
        );
        return MetadataScope::for_job_requested_mint(
            &page,
            crate::authority::JobMintPins {
                event: OutboxEventKey {
                    partition: 0,
                    commit_order: 9,
                    event: OutboxEventId::from_bytes([0xE9; 16]).unwrap(),
                },
                job: job_id(),
                principal: nv_stx_types::id::PrincipalId::from_bytes([0x5A; 16]).unwrap(),
                session: nv_stx_types::id::CredentialId::from_bytes([0x5E; 16]).unwrap(),
                grant: nv_stx_types::id::DestinationGrantId::from_bytes([0x44; 16]).unwrap(),
            },
            nv_stx_types::id::CommitId::from_bytes([0x78; 16]).unwrap(),
        )
        .unwrap();
    }
    let consumer = (purpose == ScopePurpose::FeedDelivery).then_some(OWN);
    MetadataScope::for_grant_test(tenant(), ns(n), purpose, consumer, deadline())
}
fn scope_violation(r: Result<(), MdError>, what: &str) {
    let e = r.expect_err(what);
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION, "{what}");
}
fn cursor_key(consumer: &str, partition: u16) -> OutboxConsumerKey {
    OutboxConsumerKey {
        consumer_id: consumer.into(),
        partition,
    }
}
fn cursor(consumer: &str, acked: u64) -> OutboxConsumer {
    OutboxConsumer {
        consumer_id: consumer.into(),
        mandatory: false,
        class_filter: vec!["object.committed".into()],
        max_evidence_version: 0,
        acked_order: acked,
        consumer_fence: 1,
        updated_ns: 1,
        bytes_acked: None,
    }
}
fn job_id() -> JobId {
    JobId::from_bytes([7; 16]).unwrap()
}

/// D3: every family code (all 256, in each of the five domains) × {OutboxScan, FeedDelivery} × {get, scan, put,
/// delete} against the hand-written allow-lists; and every pre-existing purpose still admits all of them (PRESERVE).
#[test]
fn s625f_d3_every_family_code_by_purpose_and_op_matches_the_hand_written_allow_list() {
    let mut allowed = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                // listed by purpose name, one per entry
                for (purpose, allows) in [
                    (ScopePurpose::BucketOwnershipAdmin, BUCKET_OWNERSHIP_ALLOWS),
                    (ScopePurpose::FeedDelivery, FEED_DELIVERY_ALLOWS),
                    (ScopePurpose::JobRequestAdmin, JOB_REQUEST_ALLOWS),
                    (ScopePurpose::LbAdapter, LB_METER_ALLOWS),
                    (ScopePurpose::MeteringReconcile, METERING_RECONCILE_ALLOWS),
                    (
                        ScopePurpose::NamespaceProfileAdmin,
                        NAMESPACE_PROFILE_ALLOWS,
                    ),
                    (ScopePurpose::BindingAdmin, BINDING_ADMIN_ALLOWS),
                    (ScopePurpose::BindingState, BINDING_STATE_ALLOWS),
                    (ScopePurpose::OutboxScan, OUTBOX_SCAN_ALLOWS),
                    (ScopePurpose::RoleBindingAdmin, ROLE_BINDING_ALLOWS),
                ] {
                    let admin_reads = domain == DomainClass::Administrative
                        && match purpose {
                            // (5b review HIGH) a job request's owner check reads the same two rows
                            ScopePurpose::BucketOwnershipAdmin
                            | ScopePurpose::NamespaceProfileAdmin
                            | ScopePurpose::RoleBindingAdmin
                            | ScopePurpose::JobRequestAdmin => {
                                NAMESPACE_PROFILE_ADMIN_DOMAIN_ALLOWS.contains(&(family, op))
                            }
                            ScopePurpose::BindingAdmin => {
                                BINDING_ADMIN_ADMIN_DOMAIN_ALLOWS.contains(&(family, op))
                            }
                            _ => false,
                        };
                    let want = (domain == DomainClass::Namespace && allows.contains(&(family, op)))
                        || admin_reads;
                    assert_eq!(
                        family_admitted(purpose, domain, family, op),
                        want,
                        "{purpose:?} {domain:?} family {family:#04x} {op:?}"
                    );
                    allowed += usize::from(want);
                }
                // (S4.10b2-1, nv-stx's condition 6) the one exception: a SecurityDomainRegistration 0xC3 write,
                // delete or range read is purpose 59's alone; an unrestricted purpose keeps its point get
                let sdr_only = domain == DomainClass::Namespace
                    && family == FAMILY_SECURITY_DOMAIN_REGISTRATION
                    && op != Get;
                for purpose in UNRESTRICTED {
                    assert_eq!(
                        family_admitted(purpose, domain, family, op),
                        !sdr_only,
                        "PRESERVE {purpose:?} {domain:?} {family:#04x} {op:?}"
                    );
                }
            }
        }
    }
    // the two lists, exactly once each: nothing outside them was admitted
    assert_eq!(
        allowed,
        4 * NAMESPACE_PROFILE_ADMIN_DOMAIN_ALLOWS.len()
            + BUCKET_OWNERSHIP_ALLOWS.len()
            + FEED_DELIVERY_ALLOWS.len()
            + JOB_REQUEST_ALLOWS.len()
            + LB_METER_ALLOWS.len()
            + METERING_RECONCILE_ALLOWS.len()
            + NAMESPACE_PROFILE_ALLOWS.len()
            + BINDING_ADMIN_ALLOWS.len()
            + BINDING_ADMIN_ADMIN_DOMAIN_ALLOWS.len()
            + BINDING_STATE_ALLOWS.len()
            + OUTBOX_SCAN_ALLOWS.len()
            + ROLE_BINDING_ALLOWS.len()
    );
    // the same answers by registry name: every registered namespace family outside the lists is refused
    for f in crate::families::all()
        .iter()
        .filter(|f| f.domain == crate::families::Domain::Namespace)
    {
        for op in OPS {
            assert_eq!(
                family_admitted(
                    ScopePurpose::FeedDelivery,
                    DomainClass::Namespace,
                    f.tag,
                    op
                ),
                FEED_DELIVERY_ALLOWS.contains(&(f.tag, op)),
                "{} {op:?}",
                f.name
            );
        }
    }
}

/// DENY (a): an OutboxScan scope reading any non-outbox family through the gate's typed entry is
/// `MD_SCOPE_VIOLATION`: ObjectHead 0x10, BucketRecord 0x03, Job 0x82, OutboxPartitionHead 0x71, and the range reads
/// of heads, index definitions, the job queue and audit batches. PRESERVE: the outbox event and the cursor.
#[test]
fn s625f_a_outbox_scan_reads_only_the_outbox_and_its_cursors() {
    let s = scope(ScopePurpose::OutboxScan, 2);
    let g = ScopeGate::new(&s).unwrap();
    let head = ObjectHeadKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<ObjectHead>(&head), "ObjectHead");
    let bucket = BucketRecordKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<BucketRecord>(&bucket), "BucketRecord");
    let job = JobKey { job: job_id() }.encode(&s).unwrap();
    scope_violation(g.get::<Job>(&job), "Job");
    let ph = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    scope_violation(g.get::<OutboxPartitionHead>(&ph), "OutboxPartitionHead");
    for family in [0x10, 0x51, 0x83, 0x90] {
        scope_violation(g.scan(family), "range read");
    }
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
    // PRESERVE on the same scope
    let ev = OutboxEventKey {
        partition: 1,
        commit_order: 1,
        event: OutboxEventId::from_bytes([9; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.get::<OutboxEvent>(&ev).unwrap();
    g.scan(0x70).unwrap();
    g.get::<OutboxConsumer>(&cursor_key(OWN, 1).encode(&s).unwrap())
        .unwrap();
}

/// DENY (b): every write under OutboxScan is `MD_SCOPE_VIOLATION`, the cursor included (a compare-and-set after its
/// own read, forward), an outbox event, a job row, a delete, and the commit's marker.
#[test]
fn s625f_b_outbox_scan_writes_nothing_not_even_its_cursor() {
    let s = scope(ScopePurpose::OutboxScan, 2);
    let mut g = ScopeGate::new(&s).unwrap();
    let ck = cursor_key(OWN, 1).encode(&s).unwrap();
    g.get::<OutboxConsumer>(&ck).unwrap();
    let v = Versioned {
        record: cursor(OWN, 4),
        revision: 3,
    };
    g.read::<OutboxConsumer>(&ck, Some(&v));
    scope_violation(
        g.put(&ck, &cursor(OWN, 9), Some(Some(3))),
        "cursor CAS forward",
    );
    scope_violation(g.put(&ck, &cursor(OWN, 9), None), "cursor put");
    scope_violation(g.delete::<OutboxConsumer>(&ck), "cursor delete");
    let ev = OutboxEventKey {
        partition: 1,
        commit_order: 5,
        event: OutboxEventId::from_bytes([9; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&ev, &OutboxEvent::default(), Some(None)),
        "outbox put",
    );
    let job = JobKey { job: job_id() }.encode(&s).unwrap();
    scope_violation(g.put(&job, &Job::default(), Some(None)), "job put");
    scope_violation(g.marker(&standalone()), "commit marker");
}

/// DENY (g), and the FeedDelivery outbox rules: under FeedDelivery a cursor of another consumer (read or write), a job
/// row of another namespace (a key forged under another scope), a cursor written backwards or not forward, a plain put
/// or a CAS at another revision or without this transaction's read, and any outbox write or delete are each
/// `MD_SCOPE_VIOLATION`. PRESERVE on the same gate: the own cursor read then moved forward by CAS, a job row and its
/// queue row written, the queue row deleted, and the commit's marker.
#[test]
fn s625f_g_feed_delivery_writes_only_its_own_cursor_forward_and_its_own_namespace_jobs() {
    let s = scope(ScopePurpose::FeedDelivery, 2);
    let other_ns = scope(ScopePurpose::FeedDelivery, 3);
    let mut g = ScopeGate::new(&s).unwrap();
    // another consumer's cursor
    let theirs = cursor_key(OTHER, 1).encode(&s).unwrap();
    scope_violation(
        g.get::<OutboxConsumer>(&theirs),
        "another consumer's cursor read",
    );
    scope_violation(
        g.put(&theirs, &cursor(OTHER, 9), Some(None)),
        "another consumer's cursor write",
    );
    // another namespace's job row
    let job = JobKey { job: job_id() };
    scope_violation(
        g.put(&job.encode(&other_ns).unwrap(), &Job::default(), Some(None)),
        "another namespace's job row",
    );
    scope_violation(
        g.get::<Job>(&job.encode(&other_ns).unwrap()),
        "another namespace's job row read",
    );
    // the own cursor: unread, then read at acked 4 revision 3
    let ck = cursor_key(OWN, 1).encode(&s).unwrap();
    scope_violation(
        g.put(&ck, &cursor(OWN, 9), Some(None)),
        "a cursor write without this transaction's read",
    );
    g.get::<OutboxConsumer>(&ck).unwrap();
    g.read::<OutboxConsumer>(
        &ck,
        Some(&Versioned {
            record: cursor(OWN, 4),
            revision: 3,
        }),
    );
    scope_violation(g.put(&ck, &cursor(OWN, 2), Some(Some(3))), "backwards");
    scope_violation(g.put(&ck, &cursor(OWN, 4), Some(Some(3))), "not forward");
    scope_violation(g.put(&ck, &cursor(OWN, 9), None), "plain put");
    scope_violation(
        g.put(&ck, &cursor(OWN, 9), Some(Some(2))),
        "another revision",
    );
    scope_violation(g.delete::<OutboxConsumer>(&ck), "cursor delete");
    // any outbox write or delete
    let ev = OutboxEventKey {
        partition: 1,
        commit_order: 5,
        event: OutboxEventId::from_bytes([9; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&ev, &OutboxEvent::default(), Some(None)),
        "outbox put",
    );
    scope_violation(g.delete::<OutboxEvent>(&ev), "outbox delete");
    let ph = OutboxPartitionHeadKey { partition: 1 }.encode(&s).unwrap();
    scope_violation(
        g.put(&ph, &OutboxPartitionHead::default(), Some(None)),
        "outbox head put",
    );
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    // Q3(a): no marker before an admitted write (every write above was refused)
    scope_violation(g.marker(&standalone()), "a marker-only commit");
    // PRESERVE on the same gate
    g.put(&ck, &cursor(OWN, 9), Some(Some(3))).unwrap();
    g.put(&job.encode(&s).unwrap(), &Job::default(), Some(None))
        .unwrap();
    let q = JobQueueIndexKey {
        state: 1,
        due_ns: 1,
        job: job_id(),
    }
    .encode(&s)
    .unwrap();
    g.put(&q, &JobQueueEntry::default(), None).unwrap();
    g.delete::<JobQueueEntry>(&q).unwrap();
    // Q3(a): after an admitted write, the commit's own standalone marker only, never an object-grouped one
    scope_violation(g.marker(&object_marker()), "an object-grouped marker");
    g.marker(&standalone()).unwrap();
    // an absent cursor moves forward from 0, expected absent
    let mut g = ScopeGate::new(&s).unwrap();
    let ck2 = cursor_key(OWN, 2).encode(&s).unwrap();
    g.read::<OutboxConsumer>(&ck2, None);
    scope_violation(
        g.put(&ck2, &cursor(OWN, 1), Some(Some(1))),
        "absent read, CAS at a revision",
    );
    g.put(&ck2, &cursor(OWN, 1), Some(None)).unwrap();
}

/// PRESERVE: a gate of every pre-existing purpose admits what the grant purposes refuse (behaviour unchanged).
#[test]
fn s625f_other_purposes_are_not_restricted_by_the_gate() {
    let s =
        MetadataScope::for_grant_test(tenant(), ns(2), ScopePurpose::ObjectIo, None, deadline());
    let mut g = ScopeGate::new(&s).unwrap();
    // a marker-only commit and an object-grouped marker stay admitted outside the grant purposes
    g.marker(&standalone()).unwrap();
    g.marker(&object_marker()).unwrap();
    let head = ObjectHeadKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.get::<ObjectHead>(&head).unwrap();
    g.put(&head, &ObjectHead::default(), None).unwrap();
    g.delete::<ObjectHead>(&head).unwrap();
    g.scan(0x10).unwrap();
    g.unchecked().unwrap();
    refuse_grant_scope(&s).unwrap();
}

fn marker_body() -> PublicationMarker {
    PublicationMarker {
        commit_id: vec![0x44; 16],
        outcome: 1,
        bucket_id: vec![3; 16],
        key: b"k".to_vec(),
        generation: vec![0x45; 16],
        expires_after_ns: 0,
    }
}

fn standalone() -> MarkerPut {
    MarkerPut::standalone(marker_body()).unwrap()
}

fn object_marker() -> MarkerPut {
    MarkerPut::object(marker_body()).unwrap()
}

fn bucket_key() -> BucketRecordKey {
    BucketRecordKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
    }
}

fn version_key() -> ObjectVersionKey {
    ObjectVersionKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        generation: InternalGenerationId::from_bytes([0x45; 16]).unwrap(),
    }
}

/// DENY (i): under FeedDelivery a put or delete of BucketRecord 0x03 or ObjectVersion 0x11 (with or without a
/// revision), and the commit marker after only those refused writes, are `MD_SCOPE_VIOLATION`. PRESERVE: the same gate
/// reads both in its own namespace (the 0x11 key is grouped under its object, 0xE7).
#[test]
fn s625f_i_feed_delivery_reads_the_bucket_and_version_and_writes_neither() {
    let s = scope(ScopePurpose::FeedDelivery, 2);
    let mut g = ScopeGate::new(&s).unwrap();
    let bk = bucket_key().encode(&s).unwrap();
    let vk = version_key().encode(&s).unwrap();
    scope_violation(g.put(&bk, &BucketRecord::default(), None), "0x03 put");
    scope_violation(
        g.put(&bk, &BucketRecord::default(), Some(Some(1))),
        "0x03 CAS put",
    );
    scope_violation(g.delete::<BucketRecord>(&bk), "0x03 delete");
    scope_violation(g.put(&vk, &ObjectVersion::default(), None), "0x11 put");
    scope_violation(
        g.put(&vk, &ObjectVersion::default(), Some(None)),
        "0x11 CAS put",
    );
    scope_violation(g.delete::<ObjectVersion>(&vk), "0x11 delete");
    scope_violation(g.scan(0x03), "0x03 range read");
    scope_violation(g.scan(0x11), "0x11 range read");
    scope_violation(
        g.marker(&standalone()),
        "a marker after only refused writes",
    );
    // PRESERVE
    g.get::<BucketRecord>(&bk).unwrap();
    g.get::<ObjectVersion>(&vk).unwrap();
}

/// DENY (j): under FeedDelivery a read of another namespace's BucketRecord 0x03 or ObjectVersion 0x11 (keys built
/// under the other namespace's scope and handed to this gate), or a key of one family read as the other, is
/// `MD_SCOPE_VIOLATION` before the store is asked. PRESERVE: the own namespace's keys read. OutboxScan reads neither.
#[test]
fn s625f_j_feed_delivery_reads_no_other_namespaces_bucket_or_version() {
    let s = scope(ScopePurpose::FeedDelivery, 2);
    let other = scope(ScopePurpose::FeedDelivery, 3);
    let g = ScopeGate::new(&s).unwrap();
    let theirs_b = bucket_key().encode(&other).unwrap();
    let theirs_v = version_key().encode(&other).unwrap();
    scope_violation(g.get::<BucketRecord>(&theirs_b), "another namespace's 0x03");
    scope_violation(
        g.get::<ObjectVersion>(&theirs_v),
        "another namespace's 0x11",
    );
    let bk = bucket_key().encode(&s).unwrap();
    let vk = version_key().encode(&s).unwrap();
    scope_violation(g.get::<ObjectVersion>(&bk), "a 0x03 key read as 0x11");
    scope_violation(g.get::<BucketRecord>(&vk), "a 0x11 key read as 0x03");
    g.get::<BucketRecord>(&bk).unwrap();
    g.get::<ObjectVersion>(&vk).unwrap();
    let scan = scope(ScopePurpose::OutboxScan, 2);
    let gs = ScopeGate::new(&scan).unwrap();
    scope_violation(gs.get::<BucketRecord>(&bk), "0x03 under OutboxScan");
    scope_violation(gs.get::<ObjectVersion>(&vk), "0x11 under OutboxScan");
}

/// WP-D1-07 task 3 part 2 (SEAM-14 and SEAM-03 owner rulings, 10 November 2026), PluginBinding 0x80 under the grant
/// purposes. DENY: under FeedDelivery a put (with or without a revision) or delete of a binding row or of the head row,
/// a read of another namespace's head or row (keys built under its scope), and a 0x80 key read as BucketRecord 0x03;
/// under OutboxScan every 0x80 get and range read. PRESERVE: under FeedDelivery the own namespace's head and row get,
/// and the 0x80 range read.
#[test]
fn wp_d1_07_feed_delivery_reads_its_own_bindings_and_writes_none() {
    use crate::authority::PluginBindingKey;
    use crate::records::plugin_binding::{BindingSetHead, PluginBinding};
    use nv_stx_types::id::BindingId;
    let bucket = BucketId::from_bytes([3; 16]).unwrap();
    let row = |s: &MetadataScope| {
        PluginBindingKey::binding(bucket, BindingId::from_bytes([7; 16]).unwrap(), 1)
            .unwrap()
            .encode(s)
            .unwrap()
    };
    let head = |s: &MetadataScope| PluginBindingKey::head(bucket).encode(s).unwrap();
    let s = scope(ScopePurpose::FeedDelivery, 2);
    let other = scope(ScopePurpose::FeedDelivery, 3);
    let mut g = ScopeGate::new(&s).unwrap();
    let (hk, rk) = (head(&s), row(&s));
    scope_violation(g.put(&rk, &PluginBinding::default(), None), "0x80 row put");
    scope_violation(
        g.put(&rk, &PluginBinding::default(), Some(None)),
        "0x80 row CAS put",
    );
    scope_violation(
        g.put(&hk, &BindingSetHead::default(), None),
        "0x80 head put",
    );
    scope_violation(
        g.put(&hk, &BindingSetHead::default(), Some(Some(1))),
        "0x80 head CAS put",
    );
    scope_violation(g.delete::<PluginBinding>(&rk), "0x80 row delete");
    scope_violation(g.delete::<BindingSetHead>(&hk), "0x80 head delete");
    scope_violation(
        g.get::<BindingSetHead>(&head(&other)),
        "another namespace's 0x80 head",
    );
    scope_violation(
        g.get::<PluginBinding>(&row(&other)),
        "another namespace's 0x80 row",
    );
    scope_violation(g.get::<BucketRecord>(&rk), "a 0x80 key read as 0x03");
    // PRESERVE
    g.get::<BindingSetHead>(&hk).unwrap();
    g.get::<PluginBinding>(&rk).unwrap();
    g.scan(0x80).unwrap();
    let gs = ScopeGate::new(&scope(ScopePurpose::OutboxScan, 2)).unwrap();
    scope_violation(gs.get::<BindingSetHead>(&hk), "0x80 head under OutboxScan");
    scope_violation(gs.get::<PluginBinding>(&rk), "0x80 row under OutboxScan");
    scope_violation(gs.scan(0x80), "0x80 range read under OutboxScan");
}

/// (P9 9b-1; nv-stx5's SEAM-03 ruling Q1; 9b-3, nv-stx5's ruling of 13 November 2026) The ClusterBootstrap gate,
/// against a hand-written oracle: get and put of the administrative ClusterBootstrap `0x2B` latch and of T1's
/// TenantRecord `0x01`, TenantNameIndex `0x02`, Principal `0x04` and (9b-3b) ProductRealm `0x03` only (their headers
/// and insert-if-absent are the per-key checks, [`p9_9b3_bootstrap_tenant_rows_headers_and_inserts`]). DENY: every other family, domain and op; a
/// delete, scan, marker or unchecked op; the latch family under a tenant-scope administrative header; a tenant row
/// under the latch scope, which carries no tenant. ALLOW: get and put of `01 20 00 2B`.
#[test]
fn p9_cluster_bootstrap_gate_admits_only_the_latch() {
    use crate::authority::ClusterBootstrapKey;
    use crate::key::{AdminScope, KeyBuf};
    use crate::records::cluster_bootstrap::ClusterBootstrap;
    use nv_stx_types::generation::CredentialGeneration;
    use nv_stx_types::id::{ClusterId, CommitId, CredentialId, PrincipalId};
    use nv_stx_types::principal::{
        AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
    };

    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = domain == DomainClass::Administrative
                    && matches!(
                        family,
                        0x2B | 0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x25 | 0x2D
                    )
                    && matches!(op, Get | Put);
                assert_eq!(
                    family_admitted(ScopePurpose::ClusterBootstrap, domain, family, op),
                    want,
                    "{domain:?} family {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, 16);

    let principal = PrincipalContext {
        principal: PrincipalId::from_bytes([0x61; 16]).unwrap(),
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(tenant()),
        credential: CredentialRef {
            id: CredentialId::from_bytes([7; 16]).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
    };
    let s = MetadataScope::for_test_cluster_bootstrap(
        principal,
        deadline(),
        CommitId::from_bytes([0xC1; 16]).unwrap(),
    );
    let mut g = ScopeGate::new(&s).unwrap();
    let latch = ClusterBootstrapKey.encode(&s).unwrap();
    assert_eq!(latch, vec![0x01, 0x20, 0x00, 0x2B]);
    let row = ClusterBootstrap {
        statement_digest: vec![0xD5; 32],
        tenant_id: vec![0x0A; 16],
        namespace_id: vec![0x0B; 16],
        commit_id: vec![0xC1; 16],
    };
    g.get::<ClusterBootstrap>(&latch).unwrap();
    g.put(&latch, &row, Some(None)).unwrap();
    scope_violation(g.delete::<ClusterBootstrap>(&latch), "a latch delete");
    scope_violation(g.scan(0x2B), "a scan");
    scope_violation(g.marker(&standalone()), "a marker row");
    scope_violation(g.unchecked(), "an unchecked op");
    let tenant_form = KeyBuf::administrative(AdminScope::Tenant([1; 16]), 0x2B)
        .unwrap()
        .finish()
        .unwrap();
    scope_violation(
        g.get::<ClusterBootstrap>(&tenant_form),
        "the latch family under a tenant header",
    );
    scope_violation(refuse_grant_scope(&s), "a restricted purpose");
    // (9b-3) the latch scope carries no tenant: no tenant row is reachable, whatever header it is forged under
    let t01 = KeyBuf::administrative(AdminScope::Tenant([0x0A; 16]), 0x01)
        .unwrap()
        .finish()
        .unwrap();
    scope_violation(
        g.get::<crate::records::tenant_record::TenantRecord>(&t01),
        "a tenant 0x01 under the latch scope",
    );
    // (9b-3b) the realm row is written under a latched-tenant grant only; (S4.2-D) the latch scope, which the
    // system-root step runs under, reads it (the root's step requires it Active) and never writes it
    let r03 = crate::authority::ProductRealmKey {
        realm_id: [0xB4; 16],
    }
    .key_bytes()
    .unwrap();
    let realm = crate::records::local_account::ProductRealmBody {
        realm_id: vec![0xB4; 16],
        state: crate::records::local_account::REALM_ACTIVE,
    };
    g.get::<crate::records::local_account::ProductRealmBody>(&r03)
        .unwrap();
    for exp in [Some(None), None, Some(Some(1))] {
        scope_violation(
            g.put(&r03, &realm, exp),
            "a 0x03 write under the latch scope",
        );
    }
}

/// (P9 9b-3; nv-stx5's SEAM-03 ruling of 13 November 2026) The tenant-rows bootstrap scope (latched tenant `t`): its
/// key encoders take the tenant from the scope, and the gate pins each family to its one header and to
/// insert-if-absent. ALLOW: get and insert of `t`'s 0x01 and of a 0x04 homed `Tenant(t)` under `01 20 01 ‖ t`, of a
/// 0x02, (9b-3b) a 0x03 and (root login) a 0x05 under `01 20 00`, of a 0x25 under `01 20 01 ‖ t`, and the latch
/// re-read. DENY, per family: a forged header (another tenant, or the other scope), an overwrite or a compare-and-set
/// put, a delete; and the encoders refuse another tenant's key.
#[test]
fn p9_9b3_bootstrap_tenant_rows_headers_and_inserts() {
    use crate::authority::{
        ClusterBootstrapKey, LocalCredentialKey, LoginNameKey, PrincipalKey, ProductRealmKey,
        TenantNameIndexKey, TenantRecordKey,
    };
    use crate::key::{AdminScope, KeyBuf};
    use crate::records::cluster_bootstrap::ClusterBootstrap;
    use crate::records::cluster_session::PrincipalRecord;
    use crate::records::local_account::{
        CREDENTIAL_ACTIVE, LocalCredentialBody, LoginNameEntry, ProductRealmBody, REALM_ACTIVE,
    };
    use crate::records::tenant_name_index::TenantNameIndex;
    use crate::records::tenant_record::TenantRecord;
    use nv_stx_types::generation::CredentialGeneration;
    use nv_stx_types::id::{ClusterId, CommitId, CredentialId, PrincipalId, TenantId};
    use nv_stx_types::name::TenantName;
    use nv_stx_types::principal::{
        AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
    };

    let t = TenantId::from_bytes([0x0A; 16]).unwrap();
    let u = TenantId::from_bytes([0x0C; 16]).unwrap();
    let root = PrincipalId::from_bytes([0x61; 16]).unwrap();
    let principal = PrincipalContext {
        principal: root,
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(t),
        credential: CredentialRef {
            id: CredentialId::from_bytes([7; 16]).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
    };
    let s = MetadataScope::for_test_cluster_bootstrap_tenant(
        principal,
        deadline(),
        CommitId::from_bytes([0xC1; 16]).unwrap(),
        t,
    );
    let mut g = ScopeGate::new(&s).unwrap();
    let name = TenantName::parse("acme").unwrap();
    let k01 = TenantRecordKey { tenant: t }.encode(&s).unwrap();
    let k02 = TenantNameIndexKey { name: name.clone() }
        .encode(&s)
        .unwrap();
    let k04 = PrincipalKey {
        home: Some(t),
        principal: root,
    }
    .encode(&s)
    .unwrap();
    let mut want01 = vec![0x01, 0x20, 0x01];
    want01.extend([0x0A; 16]);
    want01.push(0x01);
    assert_eq!(k01, want01);
    assert!(k02.starts_with(&[0x01, 0x20, 0x00, 0x02]));
    let rec = TenantRecord {
        tenant_id: vec![0x0A; 16],
        root_principal: vec![0x61; 16],
        state: 1,
        state_generation: 1,
        name: "acme".into(),
    };
    let idx = TenantNameIndex {
        tenant_id: vec![0x0A; 16],
    };
    let pr = PrincipalRecord {
        principal_id: vec![0x61; 16],
        kind: 1,
        home_tenant_id: vec![0x0A; 16],
        state: 1,
        state_generation: 1,
    };
    // ALLOW
    g.get::<ClusterBootstrap>(&ClusterBootstrapKey.encode(&s).unwrap())
        .unwrap();
    g.get::<TenantRecord>(&k01).unwrap();
    g.get::<TenantNameIndex>(&k02).unwrap();
    g.get::<PrincipalRecord>(&k04).unwrap();
    g.put(&k01, &rec, Some(None)).unwrap();
    g.put(&k02, &idx, Some(None)).unwrap();
    g.put(&k04, &pr, Some(None)).unwrap();
    // DENY: overwrite, compare-and-set and delete, per family
    for exp in [None, Some(Some(3))] {
        scope_violation(g.put(&k01, &rec, exp), "a 0x01 overwrite");
        scope_violation(g.put(&k02, &idx, exp), "a 0x02 overwrite");
        scope_violation(g.put(&k04, &pr, exp), "a 0x04 overwrite");
    }
    scope_violation(g.delete::<TenantRecord>(&k01), "a 0x01 delete");
    scope_violation(g.delete::<TenantNameIndex>(&k02), "a 0x02 delete");
    scope_violation(g.delete::<PrincipalRecord>(&k04), "a 0x04 delete");
    // DENY: forged headers, per family
    let forged = |scope: AdminScope, family: u8, tail: &[u8]| {
        let mut k = KeyBuf::administrative(scope, family)
            .unwrap()
            .finish()
            .unwrap();
        k.extend_from_slice(tail);
        k
    };
    let k01u = forged(AdminScope::Tenant(*u.as_bytes()), 0x01, &[]);
    let k01s = forged(AdminScope::System, 0x01, &[]);
    let k04u = forged(AdminScope::Tenant(*u.as_bytes()), 0x04, &[0x61; 16]);
    let k04s = forged(AdminScope::System, 0x04, &[0x61; 16]);
    let k02t = {
        let mut k = KeyBuf::administrative(AdminScope::Tenant(*t.as_bytes()), 0x02).unwrap();
        k.esc(b"acme");
        k.finish().unwrap()
    };
    scope_violation(g.get::<TenantRecord>(&k01u), "0x01 under another tenant");
    scope_violation(
        g.put(&k01u, &rec, Some(None)),
        "0x01 put under another tenant",
    );
    scope_violation(g.get::<TenantRecord>(&k01s), "0x01 under the system header");
    scope_violation(g.get::<PrincipalRecord>(&k04u), "0x04 under another tenant");
    scope_violation(
        g.put(&k04s, &pr, Some(None)),
        "0x04 under the system header",
    );
    scope_violation(
        g.get::<TenantNameIndex>(&k02t),
        "0x02 under a tenant header",
    );
    scope_violation(
        g.put(&k02t, &idx, Some(None)),
        "0x02 put under a tenant header",
    );
    // (9b-3b) ProductRealm 0x03: ALLOW get and insert under `01 20 00 03 ‖ realm`; DENY overwrite, compare-and-set,
    // delete, and the realm under a tenant header
    let k03 = ProductRealmKey {
        realm_id: [0xB4; 16],
    }
    .encode(&s)
    .unwrap();
    let mut want03 = vec![0x01, 0x20, 0x00, 0x03];
    want03.extend([0xB4; 16]);
    assert_eq!(k03, want03);
    let realm = ProductRealmBody {
        realm_id: vec![0xB4; 16],
        state: REALM_ACTIVE,
    };
    g.get::<ProductRealmBody>(&k03).unwrap();
    g.put(&k03, &realm, Some(None)).unwrap();
    for exp in [None, Some(Some(3))] {
        scope_violation(g.put(&k03, &realm, exp), "a 0x03 overwrite");
    }
    scope_violation(g.delete::<ProductRealmBody>(&k03), "a 0x03 delete");
    let k03t = forged(AdminScope::Tenant(*t.as_bytes()), 0x03, &[0xB4; 16]);
    scope_violation(
        g.get::<ProductRealmBody>(&k03t),
        "0x03 under a tenant header",
    );
    scope_violation(
        g.put(&k03t, &realm, Some(None)),
        "0x03 put under a tenant header",
    );
    // (root login) PrincipalByLoginName 0x05 at System and LocalCredential 0x25 at the latched tenant: ALLOW get and
    // insert; DENY overwrite, compare-and-set, delete, and each under the other's header or another tenant's
    let k05 = LoginNameKey {
        realm_id: [0xB4; 16],
        login: b"acme-admin".to_vec(),
    }
    .encode(&s)
    .unwrap();
    assert!(k05.starts_with(&[0x01, 0x20, 0x00, 0x05]));
    let cred = CredentialId::from_bytes([0x77; 16]).unwrap();
    let k25 = LocalCredentialKey {
        home: Some(t),
        principal: root,
        credential: cred,
    }
    .encode(&s)
    .unwrap();
    let mut want25 = vec![0x01, 0x20, 0x01];
    want25.extend([0x0A; 16]);
    want25.push(0x25);
    assert!(k25.starts_with(&want25), "{k25:02x?}");
    let entry = LoginNameEntry {
        principal_id: vec![0x61; 16],
        credential_id: vec![0x77; 16],
        home_tenant_id: vec![0x0A; 16],
    };
    let lc = LocalCredentialBody {
        credential_id: vec![0x77; 16],
        principal_id: vec![0x61; 16],
        realm_id: vec![0xB4; 16],
        verifier: "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA".into(),
        generation: 1,
        must_change: false,
        state: CREDENTIAL_ACTIVE,
    };
    g.get::<LoginNameEntry>(&k05).unwrap();
    g.get::<LocalCredentialBody>(&k25).unwrap();
    g.put(&k05, &entry, Some(None)).unwrap();
    g.put(&k25, &lc, Some(None)).unwrap();
    for exp in [None, Some(Some(3))] {
        scope_violation(g.put(&k05, &entry, exp), "a 0x05 overwrite");
        scope_violation(g.put(&k25, &lc, exp), "a 0x25 overwrite");
    }
    scope_violation(g.delete::<LoginNameEntry>(&k05), "a 0x05 delete");
    scope_violation(g.delete::<LocalCredentialBody>(&k25), "a 0x25 delete");
    let tail05 = &k05[4..];
    let tail25 = &k25[want25.len()..];
    let k05t = forged(AdminScope::Tenant(*t.as_bytes()), 0x05, tail05);
    let k25s = forged(AdminScope::System, 0x25, tail25);
    let k25u = forged(AdminScope::Tenant(*u.as_bytes()), 0x25, tail25);
    scope_violation(
        g.put(&k05t, &entry, Some(None)),
        "0x05 under a tenant header",
    );
    scope_violation(
        g.get::<LoginNameEntry>(&k05t),
        "0x05 read under a tenant header",
    );
    scope_violation(
        g.put(&k25s, &lc, Some(None)),
        "0x25 under the system header",
    );
    scope_violation(
        g.get::<LocalCredentialBody>(&k25u),
        "0x25 under another tenant",
    );
    scope_violation(
        LocalCredentialKey {
            home: Some(u),
            principal: root,
            credential: cred,
        }
        .encode(&s)
        .map(|_| ()),
        "another tenant's 0x25 key",
    );
    // DENY: the encoders take the tenant from the scope, never from the key
    scope_violation(
        TenantRecordKey { tenant: u }.encode(&s).map(|_| ()),
        "another tenant's 0x01 key",
    );
    scope_violation(
        PrincipalKey {
            home: Some(u),
            principal: root,
        }
        .encode(&s)
        .map(|_| ()),
        "a 0x04 homed in another tenant",
    );
    scope_violation(
        PrincipalKey {
            home: None,
            principal: root,
        }
        .encode(&s)
        .map(|_| ()),
        "a System-homed 0x04",
    );
}

/// (WP-D3-19 task 2) The LimitsAdmin gate, against a hand-written oracle: get and put of the administrative
/// LimitsConfig `0x09` family, and (XO ruling R(1)) get and put of Idempotency `0x0B`, put of OutboxEvent `0x70` and
/// get and put of OutboxPartitionHead `0x71` in the namespace domain. ALLOW: a namespace target's scope reads its own
/// document and its tenant's, and compare-and-sets its own; its actor's `0x0B` record is read and inserted; a tenant
/// target's reads and compare-and-sets the tenant's. DENY: a plain put, a put of the parent (tenant) document under a
/// namespace target, another namespace's or tenant's document (the key codec refuses to build it, and a forged key
/// under another tenant's header is refused), another actor's `0x0B` record, an overwrite of the own one, a delete,
/// scan, marker or unchecked op; a tenant target reaches no `0x0B` row. (S4.19 slice (c)) ALLOW: BucketRecord `0x03`
/// by get and range read and UsageCounterShard `0x61` by get and (S4.19 PR-A) range read, for `/usage`; DENY: a put
/// or delete of either. (S4.19 PR-A owners[]) ALLOW: a Principal `0x04` row homed in the scope's own tenant; DENY: one
/// at the system home or under another tenant, a widened key.
#[test]
fn s419b_limits_admin_gate_admits_only_its_targets_documents() {
    use crate::authority::{IdempotencyRecordKey, LimitsConfigKey};
    use crate::key::{AdminScope, KeyBuf};
    use crate::records::idempotency::IdempotencyRecord;
    use crate::records::limits_config::LimitsConfigDocument;
    use nv_stx_types::id::{CommitId, PrincipalId};

    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = match domain {
                    // the owner check's TenantRecord 0x01 and Principal 0x04 by point get only; (S4.2-B) and, for a
                    // tenant target only (the per-key checks below), AdminIdempotency 0x0B get and put, the T2
                    // append's AuditEvent 0x20 put, AuditHead 0x21 get and put, AuditBatch 0x22 range read, and the
                    // role check's System RoleBinding 0x06 get and range read
                    DomainClass::Administrative => matches!(
                        (family, op),
                        (0x09, Get | Put)
                            | (0x01 | 0x04, Get)
                            | (0x0B, Get | Put)
                            | (0x20, Put)
                            | (0x21, Get | Put)
                            | (0x22, Scan)
                            | (0x06, Get | Scan)
                    ),
                    // (S4.19 slice (c)) the usage read: BucketRecord 0x03 by get and range read, UsageCounterShard
                    // 0x61 by get and (S4.19 PR-A) range read; DENY: any put of 0x03, any delete of either
                    // (S4.19 T3) and the grant install: GrantInstance 0x62 get and put, a 0x61 put (the key pins of
                    // `tests_budget_grant.rs` keep it to the scope's own 0x03 shards; a bucket shard put stays refused
                    // below); still no delete of either. (S4.19 T3 orchestration) the `/limits` read's range read of
                    // 0x62 (`scan_of` keeps it to a namespace target); (S4.19 metering-on follow-up) UsageDelta 0x64
                    // by range read only
                    DomainClass::Namespace => matches!(
                        (family, op),
                        (0x0B, Get | Put)
                            | (0x70, Put)
                            | (0x71, Get | Put)
                            | (0x03, Get | Scan)
                            | (0x61, Get | Put | Scan)
                            | (0x62, Get | Put | Scan)
                            | (0x64, Scan)
                    ),
                    _ => false,
                };
                assert_eq!(
                    family_admitted(ScopePurpose::LimitsAdmin, domain, family, op),
                    want,
                    "{domain:?} family {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    // 12 administrative + 14 namespace (S4.19 T3: + 0x61 put, 0x62 get/put/scan; S4.19 metering-on follow-up:
    // + UsageDelta 0x64 range read)
    assert_eq!(admitted, 26);
    let actor = PrincipalId::from_bytes([0x5A; 16]).unwrap();

    let commit = CommitId::from_bytes([0xC2; 16]).unwrap();
    let doc = |kind: u8, id: [u8; 16]| LimitsConfigDocument {
        scope_kind: u32::from(kind),
        scope_id: id.to_vec(),
        configured_generation: 1,
        entries: vec![],
        commit_id: vec![0xC2; 16],
    };
    // a namespace target
    let s = MetadataScope::for_test_limits_admin(
        tenant(),
        Some(ns(2)),
        commit,
        deadline(),
        Some(actor),
    );
    let mut g = ScopeGate::new(&s).unwrap();
    let idem = |a: u8, sc: &MetadataScope| {
        IdempotencyRecordKey {
            actor_id: [a; 16],
            idem_key: "a1b2c3d401020304".into(),
        }
        .encode(sc)
    };
    let rec = IdempotencyRecord::default();
    g.get::<IdempotencyRecord>(&idem(0x5A, &s).unwrap())
        .unwrap();
    g.put::<IdempotencyRecord>(&idem(0x5A, &s).unwrap(), &rec, Some(None))
        .unwrap();
    scope_violation(
        g.get::<IdempotencyRecord>(&idem(0x5B, &s).unwrap()),
        "another actor's 0x0B get",
    );
    scope_violation(
        g.put::<IdempotencyRecord>(&idem(0x5A, &s).unwrap(), &rec, Some(Some(3))),
        "0x0B overwrite",
    );
    let own = LimitsConfigKey::namespace(ns(2)).encode(&s).unwrap();
    let parent = LimitsConfigKey::tenant(tenant()).encode(&s).unwrap();
    let mut want = vec![0x01, 0x20, 0x01];
    want.extend_from_slice(tenant().as_bytes());
    want.extend_from_slice(&[0x09, 0x03]);
    want.extend_from_slice(ns(2).as_bytes());
    assert_eq!(own, want);
    g.get::<LimitsConfigDocument>(&own).unwrap();
    g.get::<LimitsConfigDocument>(&parent).unwrap();
    let nd = doc(0x03, *ns(2).as_bytes());
    g.put(&own, &nd, Some(None)).unwrap();
    g.put(&own, &nd, Some(Some(4))).unwrap();
    scope_violation(g.put(&own, &nd, None), "a plain put");
    let td = doc(0x02, *tenant().as_bytes());
    scope_violation(g.put(&parent, &td, Some(Some(1))), "the parent's document");
    scope_violation(
        LimitsConfigKey::namespace(ns(3)).encode(&s).map(drop),
        "another namespace's document",
    );
    scope_violation(
        LimitsConfigKey::tenant(TenantId::from_bytes([0x77; 16]).unwrap())
            .encode(&s)
            .map(drop),
        "another tenant's document",
    );
    let mut forged = KeyBuf::administrative(AdminScope::Tenant([0x77; 16]), 0x09).unwrap();
    forged.u8(0x03).id(ns(2).as_bytes()).unwrap();
    let forged = forged.finish().unwrap();
    scope_violation(
        g.get::<LimitsConfigDocument>(&forged),
        "a key under another tenant's header",
    );
    scope_violation(g.delete::<LimitsConfigDocument>(&own), "a delete");
    scope_violation(g.scan(0x09), "a scan");
    // (S4.19 slice (c)) the usage read through the per-key checks a real transaction runs: ALLOW the own namespace's
    // bucket record and counter by get, and its bucket records by range read; DENY another namespace's counter, a
    // counter put and a counter range read
    {
        use crate::authority::{BucketRecordKey, UsageCounterShardKey};
        use crate::records::policy_state::BucketRecord;
        use crate::records::quota::UsageCounterShard;
        use nv_stx_types::id::BucketId;
        let bucket = BucketId::from_bytes([0x30; 16]).unwrap();
        let counter = UsageCounterShardKey::bucket(bucket, 0x0004, 0);
        g.get::<UsageCounterShard>(&counter.encode(&s).unwrap())
            .unwrap();
        g.get::<BucketRecord>(&BucketRecordKey { bucket }.encode(&s).unwrap())
            .unwrap();
        g.scan(0x03).unwrap();
        let foreign = counter.encode(&scope(ScopePurpose::ObjectIo, 3)).unwrap();
        scope_violation(
            g.get::<UsageCounterShard>(&foreign),
            "another namespace's counter",
        );
        scope_violation(
            g.put(
                &counter.encode(&s).unwrap(),
                &UsageCounterShard::default(),
                Some(None),
            ),
            "a counter put",
        );
        // (S4.19 PR-A) every shard of a bucket by range read
        g.scan(0x61).unwrap();
        g.scan_of::<UsageCounterShard>().unwrap();
        // (S4.19 PR-A owners[]) ALLOW a bucket owner homed in the scope's own tenant; DENY the system home, another
        // tenant's row (the codec refuses to build both under this scope, and a forged key is refused), a widened key
        use crate::authority::PrincipalKey;
        use crate::records::cluster_session::PrincipalRecord;
        let owner = PrincipalId::from_bytes([0x61; 16]).unwrap();
        let own_owner = PrincipalKey {
            home: Some(tenant()),
            principal: owner,
        }
        .encode(&s)
        .unwrap();
        g.get::<PrincipalRecord>(&own_owner).unwrap();
        scope_violation(
            PrincipalKey {
                home: None,
                principal: owner,
            }
            .encode(&s)
            .map(drop),
            "a system-homed owner",
        );
        scope_violation(
            PrincipalKey {
                home: Some(TenantId::from_bytes([0x77; 16]).unwrap()),
                principal: owner,
            }
            .encode(&s)
            .map(drop),
            "another tenant's owner",
        );
        let mut forged = KeyBuf::administrative(AdminScope::Tenant([0x77; 16]), 0x04).unwrap();
        forged.id(owner.as_bytes()).unwrap();
        scope_violation(
            g.get::<PrincipalRecord>(&forged.finish().unwrap()),
            "a forged key under another tenant's header",
        );
        let mut widened = own_owner.clone();
        widened.push(0);
        scope_violation(g.get::<PrincipalRecord>(&widened), "a widened owner key");
        scope_violation(
            g.put(&own_owner, &PrincipalRecord::default(), Some(None)),
            "an owner row put",
        );
    }
    scope_violation(g.marker(&standalone()), "a marker row");
    scope_violation(g.unchecked(), "an unchecked op");
    scope_violation(refuse_grant_scope(&s), "a restricted purpose");

    // a tenant target: its own document only, and no 0x0B row (it has no namespace header to build one under)
    let s = MetadataScope::for_test_limits_admin(tenant(), None, commit, deadline(), Some(actor));
    let mut g = ScopeGate::new(&s).unwrap();
    let own = LimitsConfigKey::tenant(tenant()).encode(&s).unwrap();
    g.get::<LimitsConfigDocument>(&own).unwrap();
    g.put(&own, &td, Some(Some(1))).unwrap();
    scope_violation(idem(0x5A, &s).map(drop), "a 0x0B key under a tenant target");
    let ns_form = idem(0x5A, &scope(ScopePurpose::ObjectIo, 2)).unwrap();
    scope_violation(
        g.get::<IdempotencyRecord>(&ns_form),
        "a namespace 0x0B key under a tenant target",
    );
    scope_violation(
        LimitsConfigKey::namespace(ns(2)).encode(&s).map(drop),
        "a namespace document under a tenant target",
    );
    // another purpose never builds the key
    scope_violation(
        LimitsConfigKey::tenant(tenant())
            .encode(&scope(ScopePurpose::ObjectIo, 2))
            .map(drop),
        "an ObjectIo scope",
    );
}

/// DENY (k): the typed range read (`GuardedTxn::scan`) asks the gate by the record's own family, as the named range
/// reads do: under either grant purpose ObjectHead 0x10, ObjectVersion 0x11 and Job 0x82 (point reads only) are
/// `MD_SCOPE_VIOLATION`, and PluginBinding 0x80 under OutboxScan. PRESERVE: OutboxEvent 0x70 under both, JobQueueIndex
/// 0x83 and PluginBinding 0x80 (WP-D1-07 task 3 part 2) under FeedDelivery only, and every family under an ungated
/// purpose.
#[test]
fn s625f_k_the_typed_scan_is_gated_by_its_records_family() {
    use crate::records::plugin_binding::PluginBinding;
    for purpose in [ScopePurpose::OutboxScan, ScopePurpose::FeedDelivery] {
        let g = ScopeGate::new(&scope(purpose, 2)).unwrap();
        scope_violation(g.scan_of::<ObjectHead>(), "0x10 scan");
        scope_violation(g.scan_of::<ObjectVersion>(), "0x11 scan");
        scope_violation(g.scan_of::<Job>(), "0x82 scan");
        g.scan_of::<OutboxEvent>().unwrap();
    }
    let feed = ScopeGate::new(&scope(ScopePurpose::FeedDelivery, 2)).unwrap();
    feed.scan_of::<JobQueueEntry>().unwrap();
    feed.scan_of::<PluginBinding>().unwrap();
    let outbox = ScopeGate::new(&scope(ScopePurpose::OutboxScan, 2)).unwrap();
    scope_violation(
        outbox.scan_of::<JobQueueEntry>(),
        "0x83 scan under OutboxScan",
    );
    scope_violation(
        outbox.scan_of::<PluginBinding>(),
        "0x80 scan under OutboxScan",
    );
    let io = ScopeGate::new(&scope(ScopePurpose::ObjectIo, 2)).unwrap();
    io.scan_of::<ObjectHead>().unwrap();
    io.scan_of::<PluginBinding>().unwrap();
}

/// S4.2 task 8a (SEAM-03 §3.3, CT-MD-61), at the gate's typed entries.
/// DENY: a MeteringReconcile scope gets `MD_SCOPE_VIOLATION` for an ObjectHead 0x10 read, for range reads of
/// ObjectVersion 0x11, ObjectVersionOrder 0x19 and BucketRecord 0x03, for a put or delete of its own UsageCounterShard,
/// for another namespace's UsageCounterShard key, for the unchecked operations, for a commit marker, and for `resolve`
/// and read snapshots.
/// ALLOW: the same scope gets and range-reads UsageCounterShard 0x61 of its own namespace and range-reads
/// UsageReconciliation 0x63.
/// S4.19 metering-on follow-up: UsageDelta `0x64` at the gate's typed entries (tenancy DENY + ALLOW).
/// ALLOW: a namespace target's LimitsAdmin scope range-reads its own namespace's `0x64` rows (`/usage` sums shards and
/// deltas in one snapshot, C1); the publication's ObjectIo scope inserts one and the reclaimer's GcPlanning scope folds
/// (range-reads and deletes) them, both unrestricted purposes.
/// DENY: the usage read's get, insert and delete of a `0x64` row; another namespace's `0x64` key; every access under a
/// restricted purpose not listed for `0x64` (MeteringReconcile, OutboxScan, NamespaceAuthzRead, NamespaceProfileAdmin);
/// a scrub's insert or delete.
#[test]
fn s419_usage_delta_rows_are_range_read_only_under_the_usage_read() {
    use crate::authority::UsageDeltaKey;
    use crate::records::usage_delta::UsageDelta;
    use nv_stx_types::id::{CommitId, PrincipalId};
    // (S4.19 metering-on follow-up) a namespace target's LimitsAdmin scope, the `/usage` read
    let s = MetadataScope::for_test_limits_admin(
        tenant(),
        Some(ns(2)),
        CommitId::from_bytes([0xC2; 16]).unwrap(),
        deadline(),
        Some(PrincipalId::from_bytes([0x5A; 16]).unwrap()),
    );
    let mut g = ScopeGate::new(&s).unwrap();
    let key = UsageDeltaKey {
        bucket: BucketId::from_bytes([0x30; 16]).unwrap(),
        dimension: 0x0004,
        commit: CommitId::from_bytes([0x61; 16]).unwrap(),
    };
    let own = key.encode(&s).unwrap();
    let body = UsageDelta {
        scope_kind: 0x04,
        scope_id: vec![0x30; 16],
        dimension: 0x0004,
        commit_id: vec![0x61; 16],
        delta: 60,
    };
    // ALLOW: the bucket's deltas by range read, beside its shards, in the one usage snapshot (C1)
    g.scan(0x64).unwrap();
    g.scan_of::<UsageDelta>().unwrap();
    // DENY: nothing else of 0x64 under the usage read: no get, no insert, no delete
    scope_violation(g.get::<UsageDelta>(&own), "a 0x64 get");
    scope_violation(g.put(&own, &body, Some(None)), "a 0x64 insert");
    scope_violation(g.delete::<UsageDelta>(&own), "a 0x64 delete");
    // DENY: another namespace's row, though the family is admitted (the key is refused at its header)
    let foreign = key.encode(&scope(ScopePurpose::ObjectIo, 3)).unwrap();
    scope_violation(
        g.get::<UsageDelta>(&foreign),
        "another namespace's 0x64 row",
    );
    // DENY: a restricted purpose not listed for 0x64 reaches none of it, by range or by key
    for purpose in [
        ScopePurpose::MeteringReconcile,
        ScopePurpose::OutboxScan,
        ScopePurpose::NamespaceAuthzRead,
        ScopePurpose::NamespaceProfileAdmin,
    ] {
        let sc = scope(purpose, 2);
        let mut g = ScopeGate::new(&sc).unwrap();
        let k = key.encode(&sc).unwrap();
        scope_violation(g.scan(0x64), "a 0x64 range read");
        scope_violation(g.put(&k, &body, Some(None)), "a 0x64 insert");
        scope_violation(g.delete::<UsageDelta>(&k), "a 0x64 delete");
    }
    // DENY: the scrub reads every family but writes or deletes no delta (the fold is the reclaimer's, never a scrub's)
    let sc = scope(ScopePurpose::ParityScrub, 2);
    let mut g = ScopeGate::new(&sc).unwrap();
    let k = key.encode(&sc).unwrap();
    scope_violation(g.put(&k, &body, Some(None)), "a scrub's 0x64 insert");
    scope_violation(g.delete::<UsageDelta>(&k), "a scrub's 0x64 delete");
    // ALLOW pair: the publication's (ObjectIo) insert-if-absent and the reclaimer's (GcPlanning) fold, both unrestricted
    for purpose in [ScopePurpose::ObjectIo, ScopePurpose::GcPlanning] {
        let sc = scope(purpose, 2);
        let mut g = ScopeGate::new(&sc).unwrap();
        let k = key.encode(&sc).unwrap();
        g.put(&k, &body, Some(None)).unwrap();
        g.scan(0x64).unwrap();
        g.delete::<UsageDelta>(&k).unwrap();
    }
}

#[test]
fn s42_8a_metering_reconcile_reads_only_its_usage_families() {
    use crate::authority::UsageCounterShardKey;
    use crate::records::quota::UsageCounterShard;
    let s = scope(ScopePurpose::MeteringReconcile, 2);
    let mut g = ScopeGate::new(&s).unwrap();
    let shard = UsageCounterShardKey::bucket(BucketId::from_bytes([3; 16]).unwrap(), 1, 0);
    let own = shard.encode(&s).unwrap();
    // ALLOW
    g.get::<UsageCounterShard>(&own).unwrap();
    g.scan_of::<UsageCounterShard>().unwrap();
    g.scan(0x61).unwrap();
    g.scan(0x63).unwrap();
    // DENY: object metadata by key and by range
    let head = ObjectHeadKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<ObjectHead>(&head), "ObjectHead get");
    scope_violation(g.scan_of::<ObjectVersion>(), "0x11 scan");
    for family in [0x03, 0x10, 0x11, 0x19] {
        scope_violation(g.scan(family), "range read");
    }
    // DENY: no write, not even of its own usage families
    scope_violation(
        g.put::<UsageCounterShard>(&own, &UsageCounterShard::default(), None),
        "0x61 put",
    );
    scope_violation(g.delete::<UsageCounterShard>(&own), "0x61 delete");
    // DENY: another namespace's shard key, though the family is admitted
    let foreign = shard
        .encode(&scope(ScopePurpose::MeteringReconcile, 3))
        .unwrap();
    scope_violation(
        g.get::<UsageCounterShard>(&foreign),
        "another namespace's 0x61",
    );
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(g.marker(&standalone()), "commit marker");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
}

/// S6.23 MAJOR-B (nv-stx5's yes of 18 November 2026, item 2): the `HeldKeyMarker` scope (39) admits ONLY a put of its
/// own namespace's HeldKeyMarker `0x1D` rows. DENY: a get, a range read or a delete of `0x1D`; a put of ObjectHead
/// `0x10`, ObjectVersion `0x11` or NodeWindow `0x1B` (the families a fenced node must never write); another namespace's
/// `0x1D` key; a commit marker; the unchecked operations.
#[test]
fn s623_majb_the_held_key_marker_scope_puts_only_its_own_markers() {
    use crate::authority::{HeldKeyMarkerKey, NodeWindowKey, ObjectHeadKey, ObjectVersionKey};
    use crate::records::held_key_marker::HeldKeyMarker;
    use crate::records::node_window::NodeWindow;
    use crate::records::publication::{ObjectHead, ObjectVersion};
    use nv_stx_types::name::ObjectKey;
    let s = scope(ScopePurpose::HeldKeyMarker, 2);
    let mut g = ScopeGate::new(&s).unwrap();
    let bucket = BucketId::from_bytes([3; 16]).unwrap();
    let key = ObjectKey::from_wire_bytes(b"k").unwrap();
    let marker = HeldKeyMarker {
        bucket: bucket.as_bytes().to_vec(),
        key: b"k".to_vec(),
        node: vec![7; 16],
        instance: vec![8; 16],
        generation: 1,
        carrier: Vec::new(),
        at_tso: 1,
    };
    let own = HeldKeyMarkerKey {
        bucket,
        key: key.clone(),
    }
    .encode(&s)
    .unwrap();
    // ALLOW: the upsert (a plain put) and an insert-if-absent
    g.put::<HeldKeyMarker>(&own, &marker, None).unwrap();
    g.put::<HeldKeyMarker>(&own, &marker, Some(None)).unwrap();
    // DENY: no read, range read or delete of its own markers
    scope_violation(g.get::<HeldKeyMarker>(&own), "0x1D get");
    scope_violation(g.scan_of::<HeldKeyMarker>(), "0x1D scan");
    scope_violation(g.delete::<HeldKeyMarker>(&own), "0x1D delete");
    // DENY: the families a fenced node must never write
    let head = ObjectHeadKey {
        bucket,
        key: key.clone(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put::<ObjectHead>(&head, &ObjectHead::default(), None),
        "0x10 put",
    );
    let version = ObjectVersionKey {
        bucket,
        key: key.clone(),
        generation: nv_stx_types::id::InternalGenerationId::from_bytes([4; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put::<ObjectVersion>(&version, &ObjectVersion::default(), None),
        "0x11 put",
    );
    let window = NodeWindowKey {
        node: nv_stx_types::id::NodeId::from_bytes([7; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put::<NodeWindow>(&window, &NodeWindow::default(), None),
        "0x1B put",
    );
    // DENY: another namespace's marker key, though the family is admitted
    let foreign = HeldKeyMarkerKey { bucket, key }
        .encode(&scope(ScopePurpose::HeldKeyMarker, 3))
        .unwrap();
    scope_violation(
        g.put::<HeldKeyMarker>(&foreign, &marker, None),
        "another namespace's 0x1D",
    );
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(g.marker(&standalone()), "commit marker");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
}

/// Builds `EVERY_PURPOSE` and `listed` from one list. `listed`'s match has no wildcard, so a purpose missing from the
/// list is a compile error, and a purpose listed twice is an unreachable pattern (clippy `-D warnings`). The array's
/// length is the list's, never a hand-kept count.
macro_rules! every_purpose {
    ($($p:ident),+ $(,)?) => {
        /// Every purpose there is.
        const EVERY_PURPOSE: [ScopePurpose; [$(stringify!($p)),+].len()] = [$(ScopePurpose::$p),+];
        const fn listed(p: ScopePurpose) -> bool {
            match p {
                $(ScopePurpose::$p)|+ => true,
            }
        }
    };
}

// Listed by name, one per line.
every_purpose! {
    AdminAudit,
    AdminAuditSeal,
    BackupPolicyAdmin,
    BackupRead,
    BackupTicket,
    BindingAdmin,
    BindingState,
    BudgetGrantAdmin,
    BucketAdmin,
    BucketIntegrityAdmin,
    BucketOwnershipAdmin,
    Catalog,
    ClusterAccountLookup,
    ClusterBootstrap,
    ClusterSessionIssue,
    ClusterSessionRead,
    ClusterSessionRevoke,
    CredentialReset,
    CredentialResetIssue,
    Export,
    FeedDelivery,
    FolderSecurityAdmin,
    GcPlanning,
    HeldKeyMarker,
    IdentityAdmin,
    ImportAdmit,
    IngressGroups,
    IngressGroupsWrite,
    InstallationAdmin,
    JobRequestAdmin,
    JobRequestedMint,
    KeyRewrapAdmin,
    LbAdapter,
    LimitsAdmin,
    Management,
    MeteringReconcile,
    NamespaceAuditSeal,
    NamespaceAuthzRead,
    NamespaceProfileAdmin,
    ObjectIo,
    OutboxConsumerRegister,
    OutboxScan,
    ParityScrub,
    PrincipalAdmin,
    ProviderOwnedRead,
    ProviderOwnedRecords,
    Restore,
    RestoreAdmin,
    RestoreStage,
    RetireCensus,
    RoleBindingAdmin,
    RoleBindingRead,
    SystemInventoryRead,
    SystemRoleBindingAdmin,
    TenantCreate,
    TenantInventoryRead,
    TimePolicyWrite,
    NamespaceCreate,
    ProtectionCensus,
    ProtectionAudit,
    SecurityDomainRegistrationAdmin,
}

/// KMS 2e (ii-a1), nv-stx5's ask (a): CP-019's `TikvTxn::current_namespace_profile` (the one 0xC0 read, CreateBucket's
/// under BucketAdmin) moved from `gate.unchecked()` to `gate.scan(0xC0)`. For every purpose that existed before
/// NamespaceProfileAdmin the two answer alike, so no existing caller's profile read changes (BucketAdmin's, the
/// production caller, is admitted by both); NamespaceProfileAdmin is the one that differs: the range read is admitted
/// and `unchecked` stays refused.
#[test]
fn kms2e_scan_of_0xc0_answers_as_unchecked_did_for_every_existing_purpose() {
    let fam = crate::authority::FAMILY_NAMESPACE_SECURITY_PROFILE;
    let mut same = 0usize;
    for p in EVERY_PURPOSE {
        assert!(listed(p));
        let s = scope(p, 2);
        let g = ScopeGate::new(&s).unwrap();
        let (old, new) = (g.unchecked().is_ok(), g.scan(fam).is_ok());
        // (S4.12b M3) ParityScrub reads every family of its namespace by range, and refuses the unchecked operations
        if p == ScopePurpose::NamespaceProfileAdmin || p == ScopePurpose::ParityScrub {
            assert!(!old && new, "{p:?}: unchecked {old}, scan {new}");
        } else {
            assert_eq!(old, new, "{p:?}: unchecked {old}, scan {new}");
            same += 1;
        }
    }
    // harness: every purpose but the two above answers alike (derived from the list, never a hand-kept count), and the
    // BucketAdmin and OutboxScan checks below show both answers occur, so the comparison is not vacuous. (S4.18 T2-1b)
    // BackupTicket refuses both operations (0xC0 range read and the unchecked op), so it answers alike too.
    assert_eq!(same, EVERY_PURPOSE.len() - 2);
    let bucket_admin = ScopeGate::new(&scope(ScopePurpose::BucketAdmin, 2)).unwrap();
    assert!(bucket_admin.unchecked().is_ok() && bucket_admin.scan(fam).is_ok());
    let outbox = ScopeGate::new(&scope(ScopePurpose::OutboxScan, 2)).unwrap();
    scope_violation(outbox.unchecked(), "OutboxScan unchecked");
    scope_violation(outbox.scan(fam), "OutboxScan 0xC0 range read");
}

/// KMS 2e (ii-a1), nv-stx5's condition 5: a NamespaceProfileAdmin scope reads its own namespace's 0xC0 rows by key and
/// range and appends one only as insert-if-absent. DENY: an overwrite (plain put or compare-and-set on a revision),
/// a delete, another family read or written, another namespace's 0xC0, any marker and the unchecked operations.
#[test]
fn kms2e_namespace_profile_admin_appends_only_its_own_0xc0() {
    use crate::authority::NamespaceSecurityProfileKey;
    use crate::records::namespace_security_profile::NamespaceSecurityProfile;
    let s = scope(ScopePurpose::NamespaceProfileAdmin, 2);
    let mut g = ScopeGate::new(&s).unwrap();
    let key = NamespaceSecurityProfileKey { profile_version: 2 }
        .encode(&s)
        .unwrap();
    let row = NamespaceSecurityProfile::default();
    // ALLOW: point read, range read, and the v+1 insert expecting absent
    g.get::<NamespaceSecurityProfile>(&key).unwrap();
    g.scan_of::<NamespaceSecurityProfile>().unwrap();
    g.scan(0xC0).unwrap();
    g.put::<NamespaceSecurityProfile>(&key, &row, Some(None))
        .unwrap();
    // DENY: an overwrite of an existing version, as a plain put or a compare-and-set, and a delete
    scope_violation(
        g.put::<NamespaceSecurityProfile>(&key, &row, None),
        "plain put (overwrite)",
    );
    scope_violation(
        g.put::<NamespaceSecurityProfile>(&key, &row, Some(Some(7))),
        "compare-and-set overwrite",
    );
    scope_violation(g.delete::<NamespaceSecurityProfile>(&key), "0xC0 delete");
    // DENY: another family, read or written
    let bucket = bucket_key().encode(&s).unwrap();
    scope_violation(g.get::<BucketRecord>(&bucket), "BucketRecord get");
    scope_violation(
        g.put::<BucketRecord>(&bucket, &BucketRecord::default(), Some(None)),
        "BucketRecord insert",
    );
    for family in [0x03, 0x0B, 0x10, 0x11, 0x61, 0x70, 0x71] {
        scope_violation(g.scan(family), "range read of another family");
    }
    // DENY: another namespace's 0xC0, read or inserted
    let foreign = NamespaceSecurityProfileKey { profile_version: 2 }
        .encode(&scope(ScopePurpose::NamespaceProfileAdmin, 3))
        .unwrap();
    scope_violation(
        g.get::<NamespaceSecurityProfile>(&foreign),
        "another namespace's 0xC0 get",
    );
    scope_violation(
        g.put::<NamespaceSecurityProfile>(&foreign, &row, Some(None)),
        "another namespace's 0xC0 insert",
    );
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(
        g.marker(&standalone()),
        "commit marker (the commit is self-marked)",
    );
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
}

/// S4.7 (nv-stx5's SEAM-03 conditions of 14 November 2026): a NamespaceProfileAdmin scope reads its own namespace's
/// NamespaceRoleBinding 0x43 rows, by key and by range, for a member's `namespace.key-admin` grant. ALLOW: its own
/// namespace's point get and range read. DENY: another namespace's 0x43 key; any 0x43 write (insert, overwrite or
/// compare-and-set) or delete.
#[test]
fn s47_namespace_profile_admin_reads_only_its_own_0x43() {
    use crate::authority::NamespaceRoleBindingKey;
    use crate::records::role_binding::NamespaceRoleBinding;
    use nv_stx_types::id::RoleBindingId;
    let s = scope(ScopePurpose::NamespaceProfileAdmin, 2);
    let mut g = ScopeGate::new(&s).unwrap();
    let k = |scope: &MetadataScope| {
        NamespaceRoleBindingKey {
            binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
        }
        .encode(scope)
        .unwrap()
    };
    let own = k(&s);
    // ALLOW: its own namespace's 0x43, by key and by range
    g.get::<NamespaceRoleBinding>(&own).unwrap();
    g.scan_of::<NamespaceRoleBinding>().unwrap();
    g.scan(0x43).unwrap();
    // DENY: another namespace's 0x43
    let foreign = k(&scope(ScopePurpose::NamespaceProfileAdmin, 3));
    scope_violation(
        g.get::<NamespaceRoleBinding>(&foreign),
        "another namespace's 0x43 get",
    );
    // DENY: every write and delete, own namespace or not
    let row = NamespaceRoleBinding::default();
    for expected in [None, Some(None), Some(Some(7))] {
        scope_violation(
            g.put::<NamespaceRoleBinding>(&own, &row, expected),
            "0x43 write",
        );
    }
    scope_violation(g.delete::<NamespaceRoleBinding>(&own), "0x43 delete");
}

/// KMS 2e (ii-a2), XO ruling of 13 November 2026 (SEAM-17 §3.6 "Storage"): the profile scope also reaches the
/// mutation's own idempotency record and its outbox emit, nothing more. ALLOW: its actor's 0x0B get and insert;
/// partition 0's head get and compare-and-set (absent or at a revision) and an event insert there. DENY: another
/// actor's 0x0B, a 0x0B overwrite or delete, a scope with no actor reaching any 0x0B, another partition's head or
/// events, a plain head put, an event overwrite, an outbox consumer cursor, and another namespace's rows.
#[test]
fn kms2e_ii_a2_profile_scope_reaches_its_own_idempotency_record_and_outbox_partition_0_only() {
    use crate::authority::IdempotencyRecordKey;
    use crate::records::idempotency::IdempotencyRecord;
    use nv_stx_types::id::{CommitId, PrincipalId};
    let actor = PrincipalId::from_bytes([0x5A; 16]).unwrap();
    let commit = CommitId::from_bytes([0x77; 16]).unwrap();
    let s =
        MetadataScope::for_test_namespace_profile_as(tenant(), ns(2), commit, deadline(), actor);
    let mut g = ScopeGate::new(&s).unwrap();
    let idem = |a: u8, sc: &MetadataScope| {
        IdempotencyRecordKey {
            actor_id: [a; 16],
            idem_key: "a1b2c3d401020304".into(),
        }
        .encode(sc)
        .unwrap()
    };
    let rec = IdempotencyRecord::default();
    // ALLOW: the own actor's record, read and inserted
    g.get::<IdempotencyRecord>(&idem(0x5A, &s)).unwrap();
    g.put::<IdempotencyRecord>(&idem(0x5A, &s), &rec, Some(None))
        .unwrap();
    // DENY: another actor's record; an overwrite (plain or compare-and-set); a delete
    scope_violation(
        g.get::<IdempotencyRecord>(&idem(0x5B, &s)),
        "another actor's 0x0B get",
    );
    scope_violation(
        g.put::<IdempotencyRecord>(&idem(0x5B, &s), &rec, Some(None)),
        "another actor's 0x0B insert",
    );
    scope_violation(
        g.put::<IdempotencyRecord>(&idem(0x5A, &s), &rec, None),
        "0x0B plain put",
    );
    scope_violation(
        g.put::<IdempotencyRecord>(&idem(0x5A, &s), &rec, Some(Some(3))),
        "0x0B compare-and-set overwrite",
    );
    scope_violation(
        g.delete::<IdempotencyRecord>(&idem(0x5A, &s)),
        "0x0B delete",
    );
    // DENY: another namespace's record of the same actor
    let other_ns =
        MetadataScope::for_test_namespace_profile_as(tenant(), ns(3), commit, deadline(), actor);
    scope_violation(
        g.get::<IdempotencyRecord>(&idem(0x5A, &other_ns)),
        "another namespace's 0x0B",
    );
    // DENY: a profile scope that names no actor reaches no 0x0B row at all
    let no_actor = scope(ScopePurpose::NamespaceProfileAdmin, 2);
    let g0 = ScopeGate::new(&no_actor).unwrap();
    scope_violation(
        g0.get::<IdempotencyRecord>(&idem(0x5A, &s)),
        "0x0B with no actor",
    );

    // ALLOW: outbox partition 0, as `emit` writes it
    let head = |p: u16| OutboxPartitionHeadKey { partition: p }.encode(&s).unwrap();
    let event = |p: u16| {
        OutboxEventKey {
            partition: p,
            commit_order: 1,
            event: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
        }
        .encode(&s)
        .unwrap()
    };
    let h = OutboxPartitionHead::default();
    let ev = OutboxEvent::default();
    g.get::<OutboxPartitionHead>(&head(0)).unwrap();
    g.put::<OutboxPartitionHead>(&head(0), &h, Some(None))
        .unwrap();
    g.put::<OutboxPartitionHead>(&head(0), &h, Some(Some(4)))
        .unwrap();
    g.put::<OutboxEvent>(&event(0), &ev, Some(None)).unwrap();
    // DENY: a plain head put, an event overwrite, another partition, a read of events, a cursor
    scope_violation(
        g.put::<OutboxPartitionHead>(&head(0), &h, None),
        "plain head put",
    );
    scope_violation(
        g.put::<OutboxEvent>(&event(0), &ev, Some(Some(1))),
        "event overwrite",
    );
    scope_violation(g.get::<OutboxPartitionHead>(&head(1)), "partition 1 head");
    scope_violation(
        g.put::<OutboxPartitionHead>(&head(1), &h, Some(None)),
        "partition 1 head write",
    );
    scope_violation(
        g.put::<OutboxEvent>(&event(7), &ev, Some(None)),
        "partition 7 event",
    );
    scope_violation(g.get::<OutboxEvent>(&event(0)), "an outbox event read");
    scope_violation(g.delete::<OutboxEvent>(&event(0)), "an outbox event delete");
    let cur = cursor_key(OTHER, 0).encode(&s).unwrap();
    scope_violation(g.get::<OutboxConsumer>(&cur), "an outbox consumer cursor");
    // still: no marker, no unchecked operation
    scope_violation(g.marker(&standalone()), "commit marker");
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
}

/// S4.18 B4 (SEAM-03 owner nv-stx5): a BackupPolicyAdmin scope inserts its own namespace's BackupPolicy 0xB0 kind 0x01
/// and Destination 0x0E rows and reads them by key; its actor's 0x0B rows like NamespaceProfileAdmin. DENY: an
/// overwrite or delete of either, a range read of either, another 0xB0 kind (coverage 0x0C), the profile family 0xC0,
/// another namespace's rows, another actor's 0x0B, any marker and the unchecked operations.
#[test]
fn s418_backup_policy_admin_inserts_only_its_own_policy_and_destination() {
    use crate::authority::{
        BackupCoverageKey, BackupPolicyKey, DestinationKey, IdempotencyRecordKey,
        NamespaceSecurityProfileKey,
    };
    use crate::records::backup::BackupCoverage;
    use crate::records::backup_policy::BackupPolicy;
    use crate::records::destination::Destination;
    use crate::records::idempotency::IdempotencyRecord;
    use crate::records::namespace_security_profile::NamespaceSecurityProfile;
    use nv_stx_types::id::{BackupPolicyId, CommitId, PrincipalId};
    let actor = PrincipalId::from_bytes([0x5A; 16]).unwrap();
    let commit = CommitId::from_bytes([0x77; 16]).unwrap();
    let mk = |n: u8| {
        MetadataScope::for_test_backup_policy_as(tenant(), ns(n), commit, deadline(), actor)
    };
    let s = mk(2);
    assert_eq!(s.purpose(), ScopePurpose::BackupPolicyAdmin);
    let mut g = ScopeGate::new(&s).unwrap();
    let pol = |sc: &MetadataScope| {
        BackupPolicyKey {
            policy: BackupPolicyId::from_bytes([0xB1; 16]).unwrap(),
        }
        .encode(sc)
        .unwrap()
    };
    let dst = |sc: &MetadataScope| {
        DestinationKey {
            dest_id: [0xD5; 16],
        }
        .encode(sc)
        .unwrap()
    };
    let (p, d) = (BackupPolicy::default(), Destination::default());
    // ALLOW: point reads and inserts expecting absent
    g.get::<BackupPolicy>(&pol(&s)).unwrap();
    g.get::<Destination>(&dst(&s)).unwrap();
    g.put::<BackupPolicy>(&pol(&s), &p, Some(None)).unwrap();
    g.put::<Destination>(&dst(&s), &d, Some(None)).unwrap();
    let idem = |a: u8| {
        IdempotencyRecordKey {
            actor_id: [a; 16],
            idem_key: "a1b2c3d401020304".into(),
        }
        .encode(&s)
        .unwrap()
    };
    g.get::<IdempotencyRecord>(&idem(0x5A)).unwrap();
    // DENY: overwrites (plain or compare-and-set), deletes, range reads
    scope_violation(
        g.put::<BackupPolicy>(&pol(&s), &p, None),
        "policy overwrite",
    );
    scope_violation(
        g.put::<Destination>(&dst(&s), &d, Some(Some(3))),
        "destination compare-and-set",
    );
    scope_violation(g.delete::<BackupPolicy>(&pol(&s)), "policy delete");
    scope_violation(g.delete::<Destination>(&dst(&s)), "destination delete");
    scope_violation(g.scan_of::<BackupPolicy>(), "0xB0 range read");
    scope_violation(g.scan(0x0E), "0x0E range read");
    // DENY: another 0xB0 kind (the kernel's coverage row) and the profile family
    let cov = BackupCoverageKey { namespace: ns(2) }.encode(&s).unwrap();
    scope_violation(g.get::<BackupCoverage>(&cov), "coverage 0x0C read");
    scope_violation(
        g.put::<BackupCoverage>(&cov, &BackupCoverage::default(), Some(None)),
        "coverage 0x0C insert",
    );
    let prof = NamespaceSecurityProfileKey { profile_version: 2 }
        .encode(&s)
        .unwrap();
    scope_violation(g.get::<NamespaceSecurityProfile>(&prof), "0xC0 read");
    scope_violation(
        g.put::<NamespaceSecurityProfile>(&prof, &NamespaceSecurityProfile::default(), Some(None)),
        "0xC0 insert",
    );
    // DENY: another namespace's rows, another actor's 0x0B
    let other = mk(3);
    scope_violation(
        g.get::<BackupPolicy>(&pol(&other)),
        "another namespace's policy",
    );
    scope_violation(
        g.put::<Destination>(&dst(&other), &d, Some(None)),
        "another namespace's destination",
    );
    scope_violation(
        g.get::<IdempotencyRecord>(&idem(0x5B)),
        "another actor's 0x0B",
    );
    scope_violation(g.marker(&standalone()), "commit marker");
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
}

/// KMS 2e (ii-a2), nv-stx5's ruling B (and the Principal 0x04 read ruling C needs): a NamespaceProfileAdmin scope makes
/// exactly two administrative point gets, each built from the verified scope. ALLOW: its own tenant's TenantRecord
/// 0x01 and its own actor's Principal 0x04 under that tenant. DENY: another tenant's 0x01 (its key cannot even be built
/// under this scope, and a forged key of that tenant is refused by the gate), another principal's 0x04, the actor homed
/// at system scope, any other administrative family, a write to 0x01, and a scope without an actor reaching any 0x04.
#[test]
fn kms2e_ii_a2_profile_scope_gets_only_its_tenants_0x01_and_its_actors_0x04() {
    use crate::authority::{FAMILY_TENANT_RECORD, PrincipalKey, TenantRecordKey};
    use crate::key::{AdminScope, KeyBuf};
    use crate::records::cluster_session::PrincipalRecord;
    use crate::records::tenant_record::TenantRecord;
    use nv_stx_types::id::{CommitId, PrincipalId};
    let actor = PrincipalId::from_bytes([0x5A; 16]).unwrap();
    let commit = CommitId::from_bytes([0x77; 16]).unwrap();
    let s =
        MetadataScope::for_test_namespace_profile_as(tenant(), ns(2), commit, deadline(), actor);
    let mut g = ScopeGate::new(&s).unwrap();
    let own_tenant = TenantRecordKey { tenant: tenant() }.encode(&s).unwrap();
    let own_actor = PrincipalKey {
        home: Some(tenant()),
        principal: actor,
    }
    .encode(&s)
    .unwrap();
    // ALLOW
    g.get::<TenantRecord>(&own_tenant).unwrap();
    g.get::<PrincipalRecord>(&own_actor).unwrap();
    assert_eq!(own_tenant, {
        let mut k = vec![];
        k.extend(
            KeyBuf::administrative(AdminScope::Tenant([1; 16]), FAMILY_TENANT_RECORD)
                .unwrap()
                .finish()
                .unwrap(),
        );
        k
    });
    // DENY: another tenant's 0x01: not buildable under this scope, and its bytes are refused by the gate
    let other = TenantId::from_bytes([2; 16]).unwrap();
    scope_violation(
        TenantRecordKey { tenant: other }.encode(&s).map(|_| ()),
        "another tenant's 0x01 key",
    );
    let forged = KeyBuf::administrative(AdminScope::Tenant([2; 16]), FAMILY_TENANT_RECORD)
        .unwrap()
        .finish()
        .unwrap();
    scope_violation(
        g.get::<TenantRecord>(&forged),
        "another tenant's 0x01 bytes",
    );
    // DENY: another principal's 0x04 (not buildable, and refused by bytes); the actor at system home
    let other_p = PrincipalId::from_bytes([0x5B; 16]).unwrap();
    scope_violation(
        PrincipalKey {
            home: Some(tenant()),
            principal: other_p,
        }
        .encode(&s)
        .map(|_| ()),
        "another principal's 0x04 key",
    );
    let mut forged_p = KeyBuf::administrative(AdminScope::Tenant([1; 16]), 0x04).unwrap();
    forged_p.id(other_p.as_bytes()).unwrap();
    scope_violation(
        g.get::<PrincipalRecord>(&forged_p.finish().unwrap()),
        "another principal's 0x04 bytes",
    );
    scope_violation(
        PrincipalKey {
            home: None,
            principal: actor,
        }
        .encode(&s)
        .map(|_| ()),
        "the actor at system home",
    );
    // DENY: any other administrative family, and a write to 0x01 (also as a compare-and-set)
    for family in [0x02u8, 0x03, 0x05, 0x06, 0x28, 0x29] {
        assert!(
            !family_admitted(
                ScopePurpose::NamespaceProfileAdmin,
                DomainClass::Administrative,
                family,
                Get
            ),
            "{family:#04x}"
        );
    }
    let t = TenantRecord::default();
    scope_violation(
        g.put::<TenantRecord>(&own_tenant, &t, Some(None)),
        "0x01 insert",
    );
    scope_violation(g.put::<TenantRecord>(&own_tenant, &t, None), "0x01 put");
    scope_violation(g.delete::<TenantRecord>(&own_tenant), "0x01 delete");
    // DENY: a profile scope with no actor reaches no 0x04 row
    let no_actor = scope(ScopePurpose::NamespaceProfileAdmin, 2);
    let g0 = ScopeGate::new(&no_actor).unwrap();
    scope_violation(g0.get::<PrincipalRecord>(&own_actor), "0x04 with no actor");
    g0.get::<TenantRecord>(&own_tenant).unwrap();
}

// The per-purpose test modules, listed by module name.

// (S1.18 (C) slice 1) the AdminAudit and AdminAuditSeal tables, their exact-key and bounded-range rules
#[path = "tests_admin_audit.rs"]
mod admin_audit;

// (S2.7 task 3) the BindingAdmin bucket, actor, partition and deadline rules
#[path = "tests_binding_admin.rs"]
mod binding_admin;

// (S85) the BindingState (53) scope: its binding's 0x85 rows, its 0x80 Active check, its writes and its deadline
#[path = "tests_binding_state.rs"]
mod binding_state;

// (S1.18 issuer) the ClusterAccountLookup and ClusterSessionIssue tables and their exact-key rule
#[path = "tests_cluster_issue.rs"]
mod cluster_issue;

// (S4.21 cluster logout) the ClusterSessionRevoke table, its exact keys and its one compare-and-set
#[path = "tests_cluster_revoke.rs"]
mod cluster_revoke;

// (S1.18 verifier step 3) the ClusterSessionRead table and its exact-key rule
#[path = "tests_cluster_session.rs"]
mod cluster_session;

// (S4.18 T2-1b) the BackupTicket scope (purpose 35)
#[path = "tests_backup_ticket.rs"]
mod backup_ticket;

// (S4.18 T4-1b) the RestoreAdmin scope (purpose 55)
#[path = "tests_restore_admin.rs"]
mod restore_admin;

// (S4.18 T4-3a) the RestoreStage scope (purpose 60)
#[path = "tests_restore_stage.rs"]
mod restore_stage;

// (S4.18 T5-2) the ImportAdmit scope (purpose 56)
#[path = "tests_import_admit.rs"]
mod import_admit;

// (S2.7 task 3 slice 1) the InstallationAdmin table, its tenant, actor, insert-only and deadline rules
#[path = "tests_installation_admin.rs"]
mod installation_admin;

// (S4.3 PR-C C1) the RetireCensus scope (purpose 37) and its read snapshots
#[path = "tests_retire_census.rs"]
mod retire_census;

// (S4.32 S6r, purpose 57, nv-stx-6e's P1-P5) the ProtectionCensus scope and its read snapshots
#[path = "tests_protection_census.rs"]
mod protection_census;

// (S4.32 S6r PR C, purpose 58, XO ruling option 1) the ProtectionAudit scope's one audit event
#[path = "tests_protection_audit.rs"]
mod protection_audit;

// (S4.19 T1 slice 3, purpose 42, C1-C3) the TenantInventoryRead scope
#[path = "tests_inventory.rs"]
mod inventory;

// (S4.10 P2 (a), purpose 61) the CredentialReset scope
#[path = "tests_credential_reset.rs"]
mod credential_reset;

// (S4.19 T1 slice 5, purpose 44) the SystemInventoryRead scope
#[path = "tests_system_inventory.rs"]
mod system_inventory;

// (S4.19 T1 slice 2, C5 (a)) the LimitsAdmin family-generic range-read arm
#[path = "tests_limits_scan.rs"]
mod limits_scan;

// (S4.20 slice 1) the LbAdapter meter-append scope (purpose 2)
#[path = "tests_lb_meter.rs"]
mod lb_meter;

// (B5-18 M1) the NamespaceAuditSeal scope (purpose 33): its table, exact keys, bounded ranges and operation pairing
#[path = "tests_namespace_audit_seal.rs"]
mod namespace_audit_seal;

// (S3.7 task 4a) the FeedDelivery scope's one outbox write, the ext.job.finished audit event of a job-ending step
#[path = "tests_feed_audit.rs"]
mod feed_audit;

// (S4.21 evaluate) the NamespaceAuthzRead scope (purpose 28)
#[path = "tests_namespace_authz.rs"]
mod namespace_authz;

// (S3.9 slice 5) the JobRequestAdmin scope (purpose 43) and the job.requested producer rule
#[path = "tests_job_request.rs"]
mod job_request;

// (S3.9 slice 5b B2) the JobRequestedMint scope (purpose 45)
#[path = "tests_job_mint.rs"]
mod job_mint;

// (S4.7 slice 5) the RoleBindingAdmin scope (purpose 26)
#[path = "tests_role_binding.rs"]
mod role_binding;

// (S4.19 T3) the BucketOwnershipAdmin scope (purpose 40)
#[path = "tests_bucket_ownership.rs"]
mod bucket_ownership;

// (S4.3 slices (a)+(b)) the KeyRewrapAdmin scope (purpose 48)
#[path = "tests_key_rewrap.rs"]
mod key_rewrap;

// (S5.8 slice 1) the IngressGroups (32) and RoleBindingRead (25) scopes
#[path = "tests_s58_reads.rs"]
mod s58_reads;

// (q143 PR 3) the BucketIntegrityAdmin scope (purpose 36)
#[path = "tests_bucket_integrity.rs"]
mod bucket_integrity;
// (S4.10b2-1) the SecurityDomainRegistrationAdmin scope (purpose 59)
#[path = "tests_security_domain_registration.rs"]
mod security_domain_registration;
// (S5.8 slice 2) the IngressGroupsWrite (46) scope and the product AdminAudit scope of the system's stream
#[path = "tests_s58_writes.rs"]
pub(super) mod s58_writes;

// (S4.2-B) a tenant target's LimitsAdmin scope: its role check, its AdminIdempotency 0x0B and its T2 append
#[path = "tests_limits_tenant.rs"]
mod limits_tenant;

// (S4.2-C) the System grant's scope: its two system-home 0x04 rows, the System 0x06 rows, the first-grant marker, its
// AdminIdempotency 0x0B and the System T2 append
#[path = "tests_system_grant.rs"]
mod system_grant;

// (S4.20 P1b-1) the ProviderOwnedRecords scope (purpose 47): its families, write kinds, namespace and own cursor
#[path = "tests_provider_owned.rs"]
mod provider_owned;

// (S4.20 P1b-3a) the ProviderOwnedRead scope (purpose 50): point gets and lead-bounded range reads of its row's families
#[path = "tests_provider_owned_read.rs"]
mod provider_owned_read;

// (S4.20 P3 prerequisite) the tenant-scope Invoice 0x1C and system-scope BillingSystem 0x1F under purposes 47 and 50
#[path = "tests_provider_owned_p3.rs"]
mod provider_owned_p3;

// (S4.20 P4a) BillingDocument 0x1E, the ROUTE scope's own-row reads, and nv-stx5's L1/L2 on #4059
#[path = "tests_provider_owned_p4a.rs"]
mod provider_owned_p4a;

// (S4.20 P4b1) InvoiceInputPage 0x1D (ROUTE insert-only) and the per-invoice BillingDocument 0x1E key
#[path = "tests_provider_owned_p4b1.rs"]
mod provider_owned_p4b1;

// (S4.20 P1b-2a) the OutboxConsumerRegister scope (purpose 49): insert-if-absent of its own consumer's fresh rows only
#[path = "tests_consumer_register.rs"]
mod consumer_register;

// (S3.6 slice 1a) the tenant create's scope: its actor's system-home 0x04, the System 0x06 rows, the new tenant's 0x01
// and root 0x04, the system name index 0x02, its AdminIdempotency 0x0B and the System T2 append
#[path = "tests_tenant_create.rs"]
mod tenant_create;

// (S3.6 slice 1b) the namespace create's scope: its actor's system-home 0x04, the System 0x06 rows, the tenant's 0x01
// and NamespaceNameIndex 0x2E, the NamespaceOwnership 0x02, the new namespace's fence, profile and stripes, its
// AdminIdempotency 0x0B and the System T2 append
#[path = "tests_namespace_create.rs"]
mod namespace_create;

// (S4.2-D) the system-root step under the latch scope (no latched tenant): the system root's 0x04, 0x25, 0x05 and the
// SystemRoot 0x2D under the System header, the realm read only; and what the tenant-rows scope still cannot reach
#[path = "tests_system_root.rs"]
mod system_root;

// (S3.6 slice 2) the one PrincipalAdmin arm: the grant-built scope's exact 0x0F point get, the S3 context unchanged
#[path = "tests_tenant_user.rs"]
mod tenant_user;

// (S3.6 slice 3) the add-credential PrincipalAdmin arm: one locked mirror get, inserts of 0x08 + 0x45, no 0x08 scan
#[path = "tests_tenant_user_credential.rs"]
mod tenant_user_credential;

// (S3.6 slice 4) the revoke-credential PrincipalAdmin arm: three locked gets from the grant, one 0x08 compare-and-set
#[path = "tests_tenant_user_credential_revoke.rs"]
mod tenant_user_credential_revoke;

/// S4.12b part (b), nv-stx7's condition 1 and test (e): the ParityScrub purpose and the two scrub operations are paired
/// both ways at `ScopeGate::new`. ALLOW: ParityScrub with OP_PARITY_SCRUB or OP_SCRUB_OPEN opens (and still reads by
/// range). DENY: ParityScrub with no operation or any other operation; OP_PARITY_SCRUB or OP_SCRUB_OPEN under every
/// other purpose.
#[test]
fn s412b_parity_scrub_and_the_scrub_operations_are_paired_both_ways() {
    use crate::authority::{OP_PARITY_SCRUB, OP_SCRUB_OPEN};
    use nv_stx_types::context::OperationCode;
    // independent oracle: the pilot allocations written as literals
    assert_eq!(OP_PARITY_SCRUB, OperationCode(0x7F01));
    assert_eq!(OP_SCRUB_OPEN, OperationCode(0x7F03));
    let paired = |p, op| MetadataScope::for_test_operation(p, op, tenant(), ns(2), deadline());
    for op in [OP_PARITY_SCRUB, OP_SCRUB_OPEN] {
        let g = ScopeGate::new(&paired(ScopePurpose::ParityScrub, Some(op)))
            .unwrap_or_else(|e| panic!("ALLOW: ParityScrub with {op:?}: {e:?}"));
        assert!(g.scan(crate::authority::FAMILY_RECORD_DIRECTORY).is_ok());
    }
    for op in [
        None,
        Some(OperationCode(21)),
        Some(crate::authority::OP_CREATE_BUCKET),
    ] {
        assert!(
            ScopeGate::new(&paired(ScopePurpose::ParityScrub, op)).is_err(),
            "DENY: ParityScrub with {op:?}"
        );
    }
    let mut refused = 0usize;
    for p in EVERY_PURPOSE
        .into_iter()
        .filter(|p| *p != ScopePurpose::ParityScrub)
    {
        for op in [OP_PARITY_SCRUB, OP_SCRUB_OPEN] {
            let e = ScopeGate::new(&paired(p, Some(op)))
                .err()
                .unwrap_or_else(|| panic!("DENY: {p:?} with {op:?} opened"));
            assert_eq!(e.code(), md::MD_SCOPE_VIOLATION, "{p:?} with {op:?}");
            refused += 1;
        }
    }
    // harness: every other purpose was tried with both operations
    assert_eq!(refused, 2 * (EVERY_PURPOSE.len() - 1));
}

// S4.18 T5-1b: the export-read scope is read-only by enforcement (nv-stx's C1-C3)
#[path = "tests_export_read.rs"]
mod export_read;

// S4.19 T3: the BudgetGrantAdmin gate and the LimitsAdmin install (nv-stx5's C5)
#[path = "tests_budget_grant.rs"]
mod budget_grant;

// S4.19 T3 user grant: the kind-0x02 BudgetGrantAdmin pins, the TenantUser writer and the user install
#[path = "tests_user_grant.rs"]
mod user_grant;

// (S4.10a) BucketEncryptionProfile 0xC1: inserted by a CreateBucket scope only
#[path = "tests_bucket_encryption_profile.rs"]
mod bucket_encryption_profile;

/// (SEAM-06 §3.15.5; nv-stx5's condition 4) The `TimePolicyWrite` scope reaches nothing through the gate: every family
/// of every domain, by every operation, is refused, and so is its marker. Its writer is named only by its own purpose:
/// ALLOW the product-shaped scope's [`MetadataScope::time_policy_writer`]; DENY every other purpose's (`None`).
#[test]
fn ttp_the_time_policy_write_scope_reaches_nothing_through_the_gate_and_only_it_names_a_writer() {
    for domain in DOMAINS {
        for family in 0u8..=0xFF {
            for op in OPS {
                assert!(
                    !family_admitted(ScopePurpose::TimePolicyWrite, domain, family, op),
                    "{domain:?} {family:#04x} {op:?}"
                );
            }
        }
    }
    let s = scope(ScopePurpose::TimePolicyWrite, 1);
    assert_eq!(
        s.time_policy_writer().map(|p| *p.as_bytes()),
        Some([0xA1; 16])
    );
    let mut others = 0usize;
    for p in EVERY_PURPOSE
        .into_iter()
        .filter(|p| *p != ScopePurpose::TimePolicyWrite)
    {
        assert!(scope(p, 1).time_policy_writer().is_none(), "{p:?}");
        others += 1;
    }
    // harness: every other purpose was asked
    assert_eq!(others, EVERY_PURPOSE.len() - 1);
}

/// (SEAM-06 §3.15.5, XO ruling M1) The `TimePolicyWrite` scope's key encoders name exactly the two rows its change
/// transaction locks. ALLOW: the grant principal's system-home Principal `0x04` and the granting System RoleBinding
/// `0x06`, with the grant's facts (state generation, binding revision) carried by the scope. DENY: another principal, the
/// grant principal under a tenant home, and another binding; every other purpose carries no time-policy facts.
#[test]
fn ttp_m1_the_time_policy_write_scope_names_only_its_grant_principal_and_binding() {
    use crate::authority::{PrincipalKey, RecordKey as _, RoleBindingKey};
    use nv_stx_types::id::{PrincipalId, RoleBindingId};
    let s = scope(ScopePurpose::TimePolicyWrite, 1);
    let f = *s.time_policy_write().unwrap();
    assert_eq!((f.principal_state_generation, f.binding_revision), (3, 2));
    let me = PrincipalId::from_bytes([0xA1; 16]).unwrap();
    let mine = RoleBindingId::from_bytes([0xB5; 16]).unwrap();
    // ALLOW
    assert!(
        PrincipalKey {
            home: None,
            principal: me,
        }
        .encode(&s)
        .is_ok()
    );
    assert!(RoleBindingKey { binding: mine }.encode(&s).is_ok());
    // DENY
    let violation = nv_stx_errors::md::MD_SCOPE_VIOLATION;
    for p in [
        PrincipalKey {
            home: None,
            principal: PrincipalId::from_bytes([0xA2; 16]).unwrap(),
        },
        PrincipalKey {
            home: Some(TenantId::from_bytes([0x71; 16]).unwrap()),
            principal: me,
        },
    ] {
        assert_eq!(p.encode(&s).unwrap_err().code(), violation, "{p:?}");
    }
    assert_eq!(
        RoleBindingKey {
            binding: RoleBindingId::from_bytes([0xB6; 16]).unwrap(),
        }
        .encode(&s)
        .unwrap_err()
        .code(),
        violation
    );
    for p in EVERY_PURPOSE
        .into_iter()
        .filter(|p| *p != ScopePurpose::TimePolicyWrite)
    {
        assert!(scope(p, 1).time_policy_write().is_none(), "{p:?}");
    }
}
