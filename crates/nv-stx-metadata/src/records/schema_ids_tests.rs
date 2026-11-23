//! SEAM-03 §3.6: every record body's `schema_id` is unique across nv-stx-metadata (nv-stx's ask, 14 November 2026,
//! after 0x032F was handed out twice). [`BODIES`] is the central list; the completeness test reads this crate's own
//! source for every `impl Body for` and fails when a body is missing from the list, so a new body cannot skip the
//! uniqueness check. Pilot schema ids come in blocks from nv-stx (SEAM-03's owner); ask before taking one.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};

use super::publication::Body;
#[allow(clippy::wildcard_imports)]
use super::*;

/// `(path, SCHEMA_ID)` of each listed body; [`type_name`] gives the path's type name. One `path` fragment, never a
/// path pasted from two metavariables (SEAM-01 INV-WS-40).
macro_rules! bodies {
    ($($p:path),+ $(,)?) => {
        &[$((stringify!($p), <$p as Body>::SCHEMA_ID)),+]
    };
}

/// The type name at the end of a listed path (`stringify!` may space the `::`).
fn type_name(path: &str) -> &str {
    path.rsplit("::").next().unwrap_or(path).trim()
}

/// Every `Body` impl of this crate.
const BODIES: &[(&str, u16)] = bodies![
    admin_audit::AdminAuditHead,
    backup::BackupCoverage,
    backup::BackupKeyDependency,
    backup_import::ImportRecord,
    backup_policy::BackupPolicy,
    backup_state::BackupState,
    backup_state::Checkpoint,
    backup_state::ExportRecord,
    binding_state::BindingStateValue,
    bucket_limits::BucketLimitsDocument,
    budget_grant::BudgetGrant,
    budget_grant::GrantInstance,
    cluster_bootstrap::ClusterBootstrap,
    system_first_grant::SystemFirstGrant,
    system_root::SystemRoot,
    cluster_membership::ClusterMembership,
    cluster_session::ClusterSessionRecord,
    cluster_session::CredentialHashIndexRecord,
    cluster_session::PrincipalRecord,
    credential::S3CredentialBody,
    credential_reset::CredentialReset,
    delete_mark::DeleteMarkFloor,
    delete_mark::UnstampedDeleteMark,
    meta_roll_lease::MetaRollLease,
    deployment_gc::DeploymentDescriptor,
    deployment_gc::GcCoordinatorLease,
    deployment_gc::ProtectedTimestampLease,
    deployment_gc::RegistrationEpoch,
    deployment_gc::SafePoint,
    derived_artifact::DerivedArtifact,
    destination::Destination,
    destination_grant::DestinationGrant,
    folder_security::FolderSecurity,
    folder_security::SecurityDescriptorBody,
    held_key_marker::HeldKeyMarker,
    idempotency::IdempotencyRecord,
    identity_mapping::IdentityMapping,
    identity_mapping::SidLookup,
    index::IndexDefinition,
    index::IndexEntry,
    ingress_group::IngressGroup,
    job::Job,
    job::JobIdempotencyEntry,
    job::JobQueueEntry,
    limits_config::LimitsConfigDocument,
    local_account::LocalCredentialBody,
    local_account::LoginNameEntry,
    local_account::ProductRealmBody,
    member_lease::MemberLease,
    multipart::MultipartPart,
    multipart::MultipartUpload,
    namespace_create::NamespaceNameIndex,
    namespace_create::NamespaceOwnership,
    namespace_fence::NamespaceFence,
    namespace_security_profile::NamespaceSecurityProfile,
    security_domain_registration::SecurityDomainRegistration,
    node_md_capabilities::NodeMdCapabilities,
    node_window::NodeWindow,
    object_tags::ObjectTags,
    outbox::OutboxConsumer,
    outbox::OutboxEvent,
    outbox::OutboxPartitionHead,
    platform::OwnerCatalogEntry,
    platform::PlatformResourceOwnership,
    plugin_binding::BindingSetHead,
    plugin_binding::PluginBinding,
    policy_state::BucketNameEntry,
    policy_state::BucketRecord,
    policy_state::PolicyDocument,
    policy_state::S3CredentialById,
    role_binding::NamespaceRoleBinding,
    role_binding::RoleBinding,
    principal_mirror::PrincipalMirror,
    service_assignment::ServiceAssignment,
    telemetry_assignment::TelemetryAssignment,
    pool::PoolRecord,
    publication::ObjectHead,
    publication::ObjectVersion,
    publication::ObjectVersionOrder,
    publication::PolicyStripe,
    publication::PublicationMarker,
    publication::VersionReleaseRow,
    quota::QuotaReservation,
    quota::UsageCounterShard,
    usage_delta::UsageDelta,
    record_directory::RecordDirectoryEntry,
    record_directory::RecordOwner,
    record_directory::RecordPin,
    fingerprint_index::FingerprintIndexEntry,
    record_directory::SupersedingEnvelope,
    restore::RestoreHead,
    restore::RestoreRecord,
    tenant_installation::TenantInstallation,
    tenant_name_index::TenantNameIndex,
    tenant_record::TenantRecord,
    time_state::NodeTimeStatus,
    time_state::TimeFrontier,
    time_state::TimePolicy,
    writer_lock::WriterLock,
    writer_lock::WriterLockStateIndexEntry,
];

/// The type names of every `impl Body for <T>` (or `impl <path>::Body for <T>`) in `dir`, recursively.
fn body_impls(dir: &std::path::Path, out: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            body_impls(&path, out);
            continue;
        }
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        for line in std::fs::read_to_string(&path).unwrap().lines() {
            let line = line.trim_start();
            if !line.starts_with("impl") {
                continue;
            }
            let Some(at) = line.find("Body for ") else {
                continue;
            };
            // `Body` itself, not `TimeStateBody` or `DeploymentBody`
            if !matches!(line.as_bytes().get(at.wrapping_sub(1)), Some(b' ' | b':')) {
                continue;
            }
            let rest = line
                .get(at.saturating_add("Body for ".len())..)
                .unwrap_or_default();
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            out.insert(name);
        }
    }
}

#[test]
fn every_body_is_in_the_central_list() {
    let mut found = BTreeSet::new();
    body_impls(
        std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src")),
        &mut found,
    );
    let listed: BTreeSet<String> = BODIES
        .iter()
        .map(|(n, _)| type_name(n).to_owned())
        .collect();
    assert_eq!(listed.len(), BODIES.len(), "a body is listed twice");
    let missing: Vec<_> = found.difference(&listed).collect();
    assert!(
        missing.is_empty(),
        "add these bodies to BODIES (and check their schema_id): {missing:?}"
    );
    // non-vacuity: the scan sees the bodies it is meant to see, the newest included
    assert!(
        found.contains("TenantRecord")
            && found.contains("ObjectHead")
            && found.contains("LocalCredentialBody")
    );
    assert_eq!(
        found.len(),
        BODIES.len(),
        "a listed body has no impl: {listed:?}"
    );
}

#[test]
fn every_schema_id_is_unique() {
    let mut by_id: BTreeMap<u16, Vec<&str>> = BTreeMap::new();
    for (name, id) in BODIES {
        by_id.entry(*id).or_default().push(type_name(name));
    }
    let shared: Vec<_> = by_id
        .iter()
        .filter(|(_, names)| names.len() > 1)
        .map(|(id, names)| format!("{id:#06x}: {names:?}"))
        .collect();
    assert!(
        shared.is_empty(),
        "schema_id shared by several bodies: {shared:?}"
    );
    // nv-stx's SEAM-03 ruling (14 November 2026): 0x0332 is TenantRecord
    assert_eq!(by_id.get(&0x0332), Some(&vec!["TenantRecord"]));
    // nv-stx's SEAM-03 grant (13 November 2026): 0x0336-0x0338 are the S1.18 local account bodies
    assert_eq!(by_id.get(&0x0336), Some(&vec!["LoginNameEntry"]));
    assert_eq!(by_id.get(&0x0337), Some(&vec!["LocalCredentialBody"]));
    assert_eq!(by_id.get(&0x0338), Some(&vec!["ProductRealmBody"]));
    // nv-stx5's SEAM-03 ruling (15 November 2026, item 1): 0x0340 is the infrastructure IngressGroup 0x0B body
    assert_eq!(by_id.get(&0x0340), Some(&vec!["IngressGroup"]));
    // S6.23 (the SEAM-03 owner's md.cleared_at gate; 0x0341-0x0345 claimed by open branches): 0x0346 is the
    // infrastructure NodeMdCapabilities 0x23 body
    assert_eq!(by_id.get(&0x0346), Some(&vec!["NodeMdCapabilities"]));
    // S6.23 (b2) (0x0347 claimed by an open branch): 0x0348 the namespace UnstampedDeleteMark 0x1C body, 0x0349 the
    // infrastructure DeleteMarkFloor 0x24 body
    assert_eq!(by_id.get(&0x0348), Some(&vec!["UnstampedDeleteMark"]));
    assert_eq!(by_id.get(&0x0349), Some(&vec!["DeleteMarkFloor"]));
    // S6.23 MAJOR-B (nv-stx5's yes of 18 November 2026, H2 ruled (A)): 0x034A is the namespace HeldKeyMarker 0x1D body
    assert_eq!(by_id.get(&0x034A), Some(&vec!["HeldKeyMarker"]));
    // S85 (nv-stx5's SEAM-03 ruling of 19 November 2026; 0x034A is HeldKeyMarker's): 0x034B is the namespace
    // BindingState 0x85 value body
    assert_eq!(by_id.get(&0x034B), Some(&vec!["BindingStateValue"]));
    // OQ-D0-17 (B) slice 3, pilot HIGH-2 (0x034A-0x034D claimed by open branches): 0x034E is the infrastructure
    // MetaRollLease 0x25 body
    assert_eq!(by_id.get(&0x034E), Some(&vec!["MetaRollLease"]));
    // S4.18 T4-1b (nv-stx5's SEAM-24/SEAM-03 ruling R4 of 21 November 2026; checked free against main and every open
    // branch): 0x034F the 0xB0 kind 0x06 RestoreRecord body, 0x0350 the 0xB0 kind 0x0D RestoreHead body
    assert_eq!(by_id.get(&0x034F), Some(&vec!["RestoreRecord"]));
    assert_eq!(by_id.get(&0x0350), Some(&vec!["RestoreHead"]));
    // S4.18 T5-2 (nv-stx's SEAM-03 S4.18 table, 21 November 2026; 0x034F/0x0350 are nv-stx5's restore rows): 0x0351
    // is the namespace BackupRecord 0xB0 kind 0x08 ImportRecord body
    assert_eq!(by_id.get(&0x0351), Some(&vec!["ImportRecord"]));
}
