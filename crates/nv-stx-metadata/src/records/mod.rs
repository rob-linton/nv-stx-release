//! Record body schemas (SEAM-03 §3.6). Bodies are proto3 messages hand-written from `schemas/records/md/*.proto` and
//! held to them by golden fixtures; every decode applies the §3.6.11 rules before a body is used.

// The six bodies one simple publication writes (SEAM-03 0.9 §3.6.11).
pub mod publication;
// RecordDirectory 0x22 and the inline ManifestPage 0x20 body (SEAM-03 0.13 §3.6.11, R9-R12).
pub mod record_directory;
// S4.9 slice 1: the CP-009 FingerprintIndex 0x21 value (pilot schema 0x0354): candidate records of one keyed fingerprint.
pub mod fingerprint_index;
// The ReadPolicyState read set: BucketNameCatalog 0x02, BucketRecord 0x03, PolicyDocument 0x06 and S3CredentialById
// 0x45 (SEAM-03 0.16 §3.6.11, R13-R16).
pub mod policy_state;
// The S3Credential 0x08 body (SEAM-03 0.21 §3.6.11, R17).
pub mod credential;
// The BucketEncryptionProfile 0xC1 body, SEAM-02's DM-CBE bytes (S4.10a).
pub mod bucket_encryption_profile;
// The multipart pilot bodies: MultipartUpload 0x30 and MultipartPart 0x31 (SEAM-03 §3.6.4).
pub mod multipart;
// The ObjectTags 0x15 body: one version's S3 tag set (S4.6, WP-D3-06; pilot schema 0x0320).
pub mod object_tags;
// The NamespaceFence 0x0F body, SEAM-06 §3.17 `namespace-fence.v1` (WP-D0-13 task 5).
pub mod namespace_fence;
// The WriterLock 0x12 body (SEAM-06 §3.6 `writer-lock.v1`, 0x0602) and its 0x18 state-index entry (0x0322), S4.6.
pub mod writer_lock;
// The outbox bodies: OutboxEvent 0x70 and OutboxPartitionHead 0x71 (SEAM-03 §3.6.6, §3.6.11; WP-D0-11 (e)).
pub mod outbox;
// The AuditBatch 0x90 body, SEAM-18's batch stored verbatim (WP-D0-11 (e) slice 2c).
pub mod audit_batch;
// The T2 administrative audit bodies: AuditEvent 0x20 (verbatim), AuditHead 0x21 and AuditBatch 0x22 (verbatim), S1.18
// (C) slice 1 (SEAM-18 schemas 0x1202, 0x1203 and 0x1201).
pub mod admin_audit;
// The principal mirror, PolicyStripe 0x05 scope_kind 0x03 (OD-MD-24 (a); S1.14 task 3).
pub mod principal_mirror;
// PluginBinding 0x80: one binding generation and the bucket's binding-set head row (§3.6.11 R22, R23; WP-D1-07 task 3).
pub mod plugin_binding;
// TenantInstallation 0x07 body v1, administrative tenant scope (S2.7 task 3; pilot schema 0x033C).
pub mod tenant_installation;
#[cfg(test)]
mod tenant_installation_tests;
// A binding's settings values, PluginBinding field 32, and capability `md.binding-settings` (WP-D1-08 task 2, C2).
pub mod binding_settings;
// The MVCC GC coordination records: SafePoint 0x02, RegistrationEpoch 0x03, GcCoordinatorLease 0x04 and
// ProtectedTimestampLease 0x05 of the Deployment domain (SEAM-03 §3.6.9, §3.14; WP-D3-02 task 3).
pub mod deployment_gc;
// The infrastructure family 0x10 bodies: PlatformResourceOwnership 0x1A01 and OwnerCatalogEntry 0x1A02 (SEAM-26 §3.6;
// WP-M0-04 task 7, CT-NVP-01).
pub mod platform;
// The typed-index bodies: IndexEntry 0x50 and IndexDefinition 0x51 (SEAM-03 §3.6.5, §3.11; S4.2 slice (d)).
pub mod index;
// The SEAM-16 §3.18 job substrate: Job 0x82 and its JobQueueIndex 0x83 entry (WP-D2-04 task 2).
pub mod job;
// S85: one plugin binding's private state key, BindingState 0x85 (SEAM-16 §3.12.4; pilot schema 0x034B, the SEAM-03
// owner nv-stx5's ruling of 19 November 2026).
pub mod binding_state;
// The SEAM-14 §3.16 derived-output grant: DestinationGrant 0x44 (WP-D2-05 task 2; pilot schema 0x0321).
pub mod destination_grant;
// An outbound connector destination, Destination 0x0E (SEAM-16 §3.8, §3.24; S4.18 B3a; pilot schema 0x033E).
pub mod destination;
// A namespace's backup policy, BackupRecord 0xB0 kind 0x01 (SEAM-24 §3.5.1; S4.18 B4; pilot schema 0x033F).
// An operator-directed import into this namespace, BackupRecord 0xB0 kind 0x08 (SEAM-24 §3.3, §3.16; S4.18 T5-2;
// pilot schema 0x0351).
pub mod backup_import;
pub mod backup_policy;
// BackupRecord 0xB0 kinds 0x03 BackupState and 0x04 Checkpoint (SEAM-24 §3.3; S4.18 T2-1b; pilot 0x0341/0x0342).
pub mod backup_state;
// BackupRecord 0xB0 kinds 0x06 RestoreRecord and 0x0D RestoreHead (SEAM-24 §3.14.2; S4.18 T4-1b; pilot 0x034F/0x0350).
pub mod restore;
// S3.5 slice 2 (SEAM-16 §3.17): a derived output's lineage record, DerivedArtifact 0x17 (pilot schema 0x0335).
pub mod derived_artifact;
// KMS slice 2e: a namespace's default bucket encryption, NamespaceSecurityProfile 0xC0 (partial v1; pilot schema
// 0x032D).
pub mod namespace_security_profile;
// S4.10b2-1: one (namespace, security domain) key-domain registration, SecurityDomainRegistration 0xC3 (pilot schema
// 0x0353), and its forwarded dispatch body.
pub mod security_domain_registration;
// KMS slice 2e (ii-a2): a cluster-authority management mutation's idempotency record, Idempotency 0x0B (pilot schema
// 0x032E), written in the mutation's own transaction (SEAM-17 §3.6).
pub mod idempotency;
// S1.18 sub-item (the agent.mgmt.cluster session verifier): the cluster Session 0x28, CredentialHashIndex 0x29 and a
// minimal Principal 0x04 body (pilot schemas 0x032F-0x0331), read only; the issuer is a later slice.
pub mod cluster_session;
// KMS 2e (ii-a2): SEAM-14 §3.3 TenantRecord 0x01 (minimal subset; pilot schema 0x0332), read only by the namespace
// security-profile update's owner check; no bed or product writer yet (owed).
pub mod tenant_record;
// P9 9b-3: SEAM-03 §3.4.6 TenantNameIndex 0x02 (pilot schema 0x0339), the system-scope tenant-name uniqueness row,
// written with TenantRecord 0x01 in one transaction.
pub mod tenant_name_index;
// P9 9b-3: the shared pure builder of a new tenant's 0x01, 0x02 and root 0x04 rows (bootstrap T1 and S1.18).
pub mod tenant_create;
// S3.6 slice 1b: the NamespaceOwnership infrastructure 0x02 and NamespaceNameIndex administrative 0x2E bodies (schemas
// 0x034C, 0x034D, SEAM-03 owner nv-stx5) a super administrator's namespace create writes, and its inner dispatch body.
pub mod namespace_create;
// S1.18 cluster-session issuer (codecs slice): the product realm's local account rows, PrincipalByLoginName 0x05,
// LocalCredential 0x25 and ProductRealm 0x03 (pilot schemas 0x0336-0x0338); P9 9b-3 writes the root's, a later S1.18
// slice reads them.
pub mod local_account;
// Every body's schema_id is unique, SEAM-03 §3.6 (the central list and its completeness check).
#[cfg(test)]
#[path = "schema_ids_tests.rs"]
mod schema_ids_tests;
// Slice 1 of SEAM-21: a bucket's configured limits, BucketConfigDocument 0x0A config_kind 0x0100 (pilot schema 0x1501).
pub mod bucket_limits;
// WP-D3-19 task 2: a tenant's or namespace's configured limits, LimitsConfig admin 0x09 (pilot schema 0x1504).
pub mod limits_config;
// Slice 2 of SEAM-21: QuotaReservation 0x60 and UsageCounterShard 0x61 (pilot schemas 0x1502, 0x1503).
pub mod quota;
// S4.19 (WP-D3-19 task 3): BudgetGrant infrastructure 0x0A and GrantInstance 0x62 (pilot schemas 0x1505, 0x1506).
pub mod budget_grant;
// S4.19 T3 follow-up (SEAM-21 §3.8.3): the `limits.changed` outbox event data (`limits-changed.v1.proto`).
pub mod limits_changed;
// S4.19 T3 user grant: the one SEAM-21 §3.3 `scope_kind` code table every limits and quota key, body and event reads.
pub mod scope_kind;
// S4.19 metering-on follow-up: UsageDelta 0x64, one metered growth of an unlimited bucket (pilot schema 0x1507).
pub mod usage_delta;
// The SEAM-14 §3.14 namespace SID realm: IdentityMapping 0x07 subject and SID lookup rows (S4.7; pilot 0x0328/0x0329).
pub mod identity_mapping;
// The SEAM-14 §3.14 namespace folder security: FolderSecurity 0x40 and SecurityDescriptor 0x41 (S4.7; pilot
// 0x032A/0x032B).
pub mod folder_security;
// The infrastructure time state: TimePolicy 0x0F (0x0603), TimeFrontier 0x16 (0x0604) and NodeTimeStatus 0x18
// (0x0605), SEAM-06 §3.15.2 (TrustedTime T2b; CP-019-internal access only, nv-stx's SEAM-03 ruling (b)).
pub mod time_state;
// BackupRecord 0xB0 kinds 0x0C BackupCoverage and 0x0B BackupKeyDependency (SEAM-24 §3.12.1; pilot 0x0325/0x0326).
pub mod backup;
// NodeWindow 0x1B: one node's pending one-sync buckets and settled mark (q90 Q1; pilot schema 0x0327).
pub mod node_window;
// HeldKeyMarker 0x1D: one key a returning storage node still holds unpublished, so no reader answers it not found
// (S6.23 MAJOR-B, H2 ruled (A); pilot schema 0x034A).
pub mod held_key_marker;
// MemberLease infrastructure 0x21: one storage node's writer lease and membership heartbeat (S6.23 slice C1; pilot
// schema 0x033A; CP-019 bed-only access).
pub mod member_lease;
// S4.21 5a: the infrastructure assignment records behind AppendMeterCheckpoint's acceptance rule, ServiceAssignment
// 0x0E (pilot schema 0x0343) and TelemetryAssignment 0x11 with the SEAM-18 producer mapping (pilot schema 0x0344);
// CP-019 access only (`infra_assign`, `assign_cache`).
pub mod service_assignment;
pub mod telemetry_assignment;
// q192 G5 PR3 (part A): the infrastructure Pool 0x08 record, one XFS pool's registration beside the signed catalog's
// pools[] rows (pilot schema 0x0355); CP-019 access only (`pool_record` writes it, `infra_registry` reads it).
pub mod pool;
// NodeMdCapabilities infrastructure 0x23: the metadata capabilities one storage node's binary supports, written with
// its MemberLease acquire or rejoin (S6.23, the md.cleared_at gate; pilot schema 0x0346; CP-019 access only).
pub mod node_md_capabilities;
// S6.23 (b2): UnstampedDeleteMark namespace 0x1C (a bucket's latest head-clearing write with no order stamp; pilot
// schema 0x0348) and DeleteMarkFloor infrastructure 0x24 (the S6.23 floor singleton; pilot schema 0x0349).
pub mod delete_mark;
// OQ-D0-17 (B) slice 3, pilot HIGH-2: MetaRollLease infrastructure 0x25, the cluster's one metadata-member roll lease
// (pilot schema 0x034E; CP-019 access only, for the agent's MetaRoll role).
pub mod meta_roll_lease;
// Infrastructure AuditEvent 0x12 and AuditHead 0x13, the infrastructure T2 audit stream (S6.23 M6b-1; the
// Administrative bodies 0x1202/0x1203 reused; CP-019 bed-only access).
pub mod infra_audit;
// ClusterMembership infrastructure 0x22: the cluster's one authoritative member set and the own-entry write rule (S6.23
// membership slice M2/M8; pilot schema 0x033B; CP-019 bed-only access).
pub mod cluster_membership;
// P9 9b-1: the administrative system-scope first-tenant bootstrap latch, ClusterBootstrap 0x2B (pilot schema 0x0324).
pub mod cluster_bootstrap;
// S4.2-C: the administrative system-scope single-use first-grant marker, SystemFirstGrant 0x2C (pilot schema 0x0345).
pub mod system_first_grant;
// S4.2-D: the administrative system-scope system-home root record, SystemRoot 0x2D (pilot schema 0x0347).
pub mod system_root;
// S4.10 P2 (a): SEAM-14 §3.4's single-use, expiring administrative reset, CredentialReset 0x27 (pilot schema 0x0356).
pub mod credential_reset;
// S4.7 S1 (WP-D3-07): SEAM-14 §3.9 role bindings, administrative RoleBinding 0x06 and NamespaceRoleBinding 0x43
// (schemas 0x0E02/0x0E01, the SEAM-03 owner's ruling of 14 November 2026).
pub mod role_binding;
// S5.8 slice 1: the infrastructure IngressGroup 0x0B body, SEAM-12 §3.9 `IngressGroupNet` schema 1 plus SEAM-11's
// revision (schema 0x0340, the SEAM-03 owner nv-stx5's ruling of 15 November 2026), read only under IngressGroups.
pub mod ingress_group;
// S4.20 P1b-1: the generic provider-owned administrative row (key and body), written only under ProviderOwnedRecords
// (purpose 47, the SEAM-03 owner nv-stx5's ruling B1-B4 of 18 November 2026).
pub mod provider_owned;
