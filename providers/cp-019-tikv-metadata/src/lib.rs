//! `nv-stx-cp-019-tikv-metadata`: CP-019 provider (static); implements SEAM-03.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! WP-M0-11 task 1 adds `client`: the pinned, vendored TiKV client's configuration (meta-plane mTLS only) and the
//! process crypto-provider precondition. The broker arrives with WP-M0-11 task 3.
//! D36 WP-D0-14 S2-min-a adds `authority`: `TikvAuthority`, the SEAM-03 0.11 §3.7a `MetadataAuthority`/`GuardedTxn`
//! subset over that client.
//! D36 D12 part 2a adds `lb_adapter`: the nv-stx-lb metadata adapter server (SEAM-03 §3.16), `LookupCredential` first.
//! S1.23 P3b-2: storage's exec reads (`lb_adapter::exec_reads`) and its crash-replay reads (`TikvAuthority`'s
//! `head_generations`, `bucket_versioning`, `current_ts` and `sweep_locks`) are in every build, no longer bed only.
//! Bucket ops PR2b adds `bucket_admin`: CreateBucket and DeleteBucket metadata (SEAM-03 0.32 §3.6.1).
//! The XO's Q1 (b) ruling (SEAM-03 0.21, OD-MD-29) adds `bed_source`, the bed-only metadata source, behind the
//! `bed-config-source` feature. C1's in-language proof: in a build without the feature the module does not exist, so
//! this snippet must fail to compile; with the feature it must compile (each build checks its own half).
//!
#![cfg_attr(not(feature = "bed-config-source"), doc = "```compile_fail")]
#![cfg_attr(feature = "bed-config-source", doc = "```")]
//! use nv_stx_cp_019_tikv_metadata::bed_source::BedConfigSource;
//! let _ = BedConfigSource::marker_len();
//! ```
#![forbid(unsafe_code)]

/// S1.18 (C) slice 1: the T2 administrative audit append in the caller's transaction, with the SEAM-18 §3.9 head-lag
/// bound.
pub mod audit_t2;
pub mod authority;
/// SEAM-24 §3.12.1 BackupCoverage: the positive "no backup can depend on a key" record, its commit check and its read.
pub mod backup_coverage;
/// The bed's T1 audit read of one namespace partition (WP-D0-11 (e) slice 2c-2): only with `bed-config-source`.
#[cfg(feature = "bed-config-source")]
pub mod bed_audit;
/// The bed-only metadata source (SEAM-03 OD-MD-29; the XO's Q1 (b) ruling): only with the `bed-config-source` feature.
#[cfg(feature = "bed-config-source")]
pub mod bed_source;
/// S5.8 slice 1 part J: the bed's IngressGroup `0x0B` and System RoleBinding `0x06` seeds, with the system principal's
/// login rows (`0x05`, `0x25`), and (S2.9) a second tenant's rows with its root's login: only with `bed-config-source`.
#[cfg(feature = "bed-config-source")]
pub mod bed_system_seed;
/// S85: one plugin binding's private state, BindingState `0x85` (SEAM-16 §3.12.4), under the BindingState scope.
pub mod binding_state;
/// CreateBucket and DeleteBucket metadata, the two `BucketAdmin` transactions (SEAM-03 §3.6.1, 0.32).
pub mod bucket_admin;
/// A bucket's limits document, GetBucketLimits and PutBucketLimits (SEAM-21 slice 1; SEAM-03 `0x0A` / `0x0100`).
pub mod bucket_limits;
/// (S4.19 T3) A bucket's ownership transfer within its namespace, owner-only (purpose 40).
pub mod bucket_ownership;
/// S4.19 T3: a namespace limits PUT's enforced-first BudgetGrant issue, install and accept (SEAM-21 §3.8.2-§3.8.3).
pub mod budget_grant;
/// S4.19 T3: a namespace BudgetGrant's `adm.budget_grant.issued` record on the infrastructure T2 stream.
pub mod budget_grant_audit;
/// (S1.23 P6) The metadata catalog: the one parser of the v1 stand-in document, and its root-signed product door.
pub mod catalog;
pub mod client;
/// S1.18 cluster session issuer: the account lookup (`0x03` → `0x05` → `0x04` + `0x25`, one snapshot) and the session
/// issue (`0x25` and `0x04` for update, then the `0x28` and `0x29` inserts, one transaction).
pub mod cluster_issue;
/// S1.18 cluster session verifier, step 3: the read-only `0x29` → `0x28` → `0x04` lookup of one access-token hash and
/// its conversion to nv-stx-auth's cluster types.
pub mod cluster_session;
/// S4.2 task 8b: `count_bucket_versions`, the metering baseline count under a namespace snapshot lease (SEAM-03 §3.7,
/// OD-MD-26).
pub mod count_versions;
/// S4.10 P2 (a): SEAM-14 §3.4's administrative credential reset, the CredentialReset `0x27` issue and redeem (purpose
/// 61).
pub mod credential_reset;
/// S6.23 M6b-2: the withdraw-only write set a released process may still commit through its membership fence (the
/// SEAM-05 owner's four conditions).
pub mod fence_exemption;
/// P9 9b-1: the first-tenant bootstrap's system-scope ClusterBootstrap `0x2B` latch.
pub mod first_tenant;
/// MVCC GC coordination: the broker instance lease and the one fenced safe-point coordinator (SEAM-03 §3.14).
pub mod gc_safepoint;
/// S6.23 MAJOR-B (H2 ruled (A)): the HeldKeyMarker `0x1D` write set a returning process commits before its rejoin, and
/// the answer of a not-found read from the key's marker.
pub mod held_marker;
/// S4.7 (WP-D3-07 task 2): the namespace SID realm, IdentityMapping `0x07`, owner-only (XO ruling (d)).
pub mod identity_admin;
/// S6.23 M6b-1 / M9-1: the infrastructure T2 stream read a released member's rejoin takes its FINAL record over (every
/// build; the bed-only `bed_audit` re-exports it).
pub mod infra_audit_read;
/// S5.8 slice 1: one infrastructure IngressGroup `0x0B` row by exact point get, under the `IngressGroups` grant scope.
pub mod ingress_groups;
/// S6.23 M6b-1: a membership release's PROVISIONAL `top.membership.changed` record on the infrastructure T2 stream,
/// appended in the release's transaction.
pub mod membership_audit;
/// P9 9b-3: the shared tenant-create write, a new tenant's 0x01, 0x02 and root 0x04 in the caller's transaction.
pub mod tenant_create;

/// S4.21 5a: `RecordAcceptance`, the meter acceptance facts and service assignments read from those records (a
/// bounded, age-limited snapshot that fails closed).
pub mod assign_cache;
/// S4.18 T2-1b-3: a checkpoint's ACCEPT transaction (the kernel decides; CP-019 reads and writes in one commit).
pub mod backup_accept;
/// S4.18 T5-1: a namespace export opened (Export lease, ExportRecord `0xB0` kind `0x07`), read as logical objects at
/// its snapshot, and closed.
pub mod backup_export;
/// S4.18 B4: a namespace's BackupPolicy `0xB0` kind `0x01` and its Destination `0x0E`, under the kernel-minted grant
/// scope.
pub mod backup_policy;
/// S4.18 T2-1b: a checkpoint's snapshot page and recount at its barrier timestamp.
pub mod backup_snapshot;
/// S4.18 T2-1b: a checkpoint ticket opened (BackupReader lease, barrier, BackupState and Checkpoint `0xB0`) and
/// abandoned.
pub mod backup_ticket;
/// S4.7 (WP-D3-07): a bucket's FolderSecurity `0x40` and SecurityDescriptor `0x41` records, owner-only.
pub mod folder_admin;
/// S4.18 T5-2: a namespace import's admission (ImportRecord `0xB0` kind `0x08`, `ImportAdmission` I1-I5) in one
/// transaction under the destination's `ImportAdmit` scope.
pub mod import_admit;
/// S4.21 5a: the writers of the infrastructure ServiceAssignment `0x0E` and TelemetryAssignment `0x11` records
/// (revision and generation compare-and-set, one transaction each) and the store port they run over.
pub mod infra_assign;
/// q192 G5 PR3 (part A): the record-backed registration source: every record of a list of infrastructure families,
/// read in one snapshot and handed to consumers as checked, typed rows (Pool `0x08` first).
pub mod infra_registry;
/// S3.9 slice 5b B2: one `job.requested` job's source-context mint transaction (purpose 45): its pinned reads, its
/// T1 audit row and its dedupe marker.
pub mod job_mint;
/// S3.9 slice 5: one job request's idempotency record, T1 audit row and `job.requested` event (purpose 43).
pub mod jobs_admin;
/// S4.3 slices (a)+(b): one key-rewrap step's decision, admit (idempotency record and T1 audit row) and finish, under
/// the kernel-minted `KeyRewrapAdmin` grant scope (purpose 48).
pub mod key_rewrap;
/// D37 key layout K-1: the deployment's metadata layout, checked before a broker serves and inside the bed seeds.
pub mod layout;
pub mod lb_adapter;
/// OQ-D0-17 (B) slice 1: the broker's meta-health read, PD's view of the metadata cluster over CP-019's own link.
pub mod meta_health;
/// OQ-D0-17 (B) slice 3, pilot HIGH-2: the cluster's one metadata-member roll lease (MetaRollLease `0x25`).
pub mod meta_roll_lease;
/// S4.20 slice 1: the LB adapter's one write, `AppendMeterCheckpoint`, under its sealed `LbAdapter` scope.
pub mod meter_append;
/// S3.6 slice 1b: a new namespace in a tenant, created by a super administrator under the kernel-minted NamespaceCreate
/// grant scope, with its T2 audit event; and the namespace-authority lookup's NamespaceOwnership read.
pub mod namespace_admin;
/// S4.21 `internal.auz.evaluate`: one subject's bindings, NsPolicy stripe 0 and `0x04` row in one namespace, read-only.
pub mod namespace_authz;
/// S4.19 task 1 slice 2: a namespace's own BucketRecord `0x03` rows, get and list, read for its tenant's Active root
/// under the kernel-minted LimitsAdmin grant scope of a namespace target, in one transaction that writes nothing.
pub mod namespace_buckets;
/// KMS slice 2e (ii-a1): a namespace's next NamespaceSecurityProfile `0xC0` version, under the kernel-minted grant scope.
pub mod namespace_profile;
/// S4.21 5b-2: the record half of C2 `OwnMeterProducer`, an lb's own `LbRelay` producer found in or added to the
/// TelemetryAssignment `0x11` family (IDs minted by the caller's issuer port).
pub mod own_producer;
/// S4.19 PR-B: a bucket ownership transfer's usage checks and its `AttributionTransfer` evidence, in its transaction.
pub mod owner_transfer;
/// S2.7 task 3 slice 1: a bucket's new PluginBinding `0x80`, under the kernel-minted BindingAdmin grant scope.
pub mod plugin_binding;
/// q192 G5 PR3 (part A): the infrastructure Pool `0x08` record's writer (insert-if-absent, own node, storage only) and
/// its store port; [`pool_record::PoolFamily`] is the registration source's Pool family.
pub mod pool_record;
/// CreatePrincipal metadata: a principal mirror row and its first S3 credential in one transaction (S1.14 task 3).
pub mod principal_admin;
/// S6 B1 (q40 B): storage's version-head cache with lease invalidation; every writer revokes in its commit.
pub mod read_lease;
/// The read-only snapshot of one read, `MetadataAuthority::read_snapshot` (SEAM-03 §3.7b, 0.24; D36 X5-c2).
pub mod read_snapshot;
/// A record's owner-stamped stored value, for writes outside `TikvTxn` (SEAM-03 0.21).
pub mod record_value;
/// S4.18 T4-1b: a namespace's restore created (RestoreRecord `0xB0` kind `0x06` Planned or Failed, RestoreHead kind
/// `0x0D`) and aborted, each in one transaction under the kernel-minted RestoreAdmin grant scope; T4-2 adds validate
/// (Planned to Validated or Failed), start (to Staging at the next stage generation) and the stage-fence check.
pub mod restore;
/// S4.18 T4-3e (V7): a restore's kind-12 namespace quota reservation, taken at start, trued up at verify, released with
/// the restore's terminal state (and by the start backstop), inside the restore's own transactions.
pub mod restore_quota;
/// S4.18 T4-3a: a restore's staging writes into the NamespaceStaging `0x31` domain under the RestoreStage scope (stage
/// a batch at the fence, complete to Staged, fail) and the bounded, resumable discard of an aborted or failed restore.
pub mod restore_stage;
/// S4.18 T4-3b: a staged restore verified, `Staged → Verified` in one transaction under the RestoreStage scope (the
/// bounded snapshot scan of its `0x31` rows, the per-bucket restored levels, the T4-3e true-up hook), or failed.
pub mod restore_verify;
/// S4.7 slice 5: a namespace's NamespaceRoleBinding `0x43` rows created and revoked by its tenant's root.
pub mod role_binding_admin;
/// WP-D3-19 task 2: a tenant's or namespace's configured limits document, LimitsConfig `0x09`, under the grant scope.
pub mod scope_limits;
/// S4.19 slice (c): a namespace's `/usage` (SEAM-21 §3.20, owner ruling (B)).
pub mod scope_usage;
/// S4.10b2-1: one verified key-domain registration's SecurityDomainRegistration `0xC3` row and its T1 audit row, under
/// the kernel-minted `SecurityDomainRegistrationAdmin` grant scope (purpose 59).
pub mod security_domain_registration;
/// S5.8 slice 1 (SEAM-14 part I): a `[System]` evaluate's subject `0x04` and System `0x06` rows, one snapshot, read-only.
pub mod system_authz;
/// S4.19 T1 slice 6: a tenant's namespaces and one namespace for a system-role caller storage already authorized, from
/// the verified catalog stand-in (OD-MD-36) after one exact TenantRecord `0x01` get under the read-only
/// SystemInventoryRead grant scope (purpose 44), in one transaction that writes nothing.
pub mod system_namespaces;
/// S4.2-C: one System-scope `system.super-admin` binding, by a super administrator or the system root's single-use first
/// grant, with its T2 audit event.
pub mod system_role_binding;
/// S4.19 T1 slice 5: every tenant's TenantRecord `0x01`, get and list in TenantNameIndex `0x02` order, for a system-role
/// caller storage already authorized, under the kernel-minted read-only SystemInventoryRead grant scope (purpose 44), in
/// one transaction that writes nothing.
pub mod system_tenants;
/// S3.6 slice 1a: a new tenant and its root, created by a super administrator under the kernel-minted TenantCreate
/// grant scope, with its T2 audit event.
pub mod tenant_admin;
/// S2.7 task 3 slice 1: a tenant's new TenantInstallation `0x07` with its T2 audit event, under the kernel-minted
/// InstallationAdmin grant scope.
pub mod tenant_installation;
/// S4.19 T1 slice 4: a tenant's namespaces, get and list, from the verified catalog stand-in (OD-MD-36) after the
/// owner check, read for its Active root under the kernel-minted LimitsAdmin grant scope, in one transaction that writes
/// nothing.
pub mod tenant_namespaces;
/// S4.19 T1 slice 3: one tenant's tenant-homed Principal `0x04` rows, get and list, read for its Active root under the
/// kernel-minted read-only TenantInventoryRead grant scope (purpose 42), in one transaction that writes nothing.
pub mod tenant_users;
/// S4.19 task 1: one tenant's TenantRecord `0x01`, read for its Active root under the kernel-minted LimitsAdmin grant
/// scope of a tenant target, in one transaction that writes nothing.
pub mod tenants;
/// The LB adapter's skeleton fixture: `cfg(test)` or the sealed `test-doubles` feature only (SEAM-01 INV-WS-40).
#[cfg(any(test, feature = "test-doubles"))]
pub mod test_doubles;
/// SEAM-06 §3.15 infrastructure time state, TimePolicy and TimeFrontier: one-snapshot read and frontier CAS
/// (TrustedTime T2b-2; nv-stx's SEAM-03 ruling (b), CP-019-internal, called only by nv-stx-storage).
pub mod time_state;
/// Ruling (b) condition 1: only nv-stx-storage and CP-019 name the time-state methods.
#[cfg(test)]
mod time_state_guard;
/// The scoped-token envelope's sealing and opening (SEAM-03 §3.10, 0.19; D36 D12 part 4a).
pub mod token_seal;
/// S4.19 T3 user grant: a tenant user's per-namespace grants (SEAM-21 PrincipalNamespaceGrant 0x02 under its
/// PrincipalEnvelope 0x04), `/v1/tenants/{tenant_id}/users/{user_id}/limits`.
pub mod user_limits;
/// S4.15 MV-c: metadata-value sealing of a namespace that selected it (SEAM-03 §3.22; OD-KEY-14 interim construction).
pub mod value_seal;

/// S6.28 step 2: where ObjectHead rows are stored (in their object group under metadata layout 4).
pub mod head_place;

/// Vendored tikv-client patch 0007: no product code calls `cleanup_locks` (GC semantics) outside the GC or bed-only
/// code.
#[cfg(test)]
mod cleanup_locks_guard;

/// C1 of the XO's Q1 (b) ruling, the manifest half: `bed-config-source` is in neither `default` nor `generic`, and no
/// other feature of this crate turns it on, so only a build that names it gets the bed source. Runs in every build.
#[cfg(test)]
mod bed_source_feature_is_bed_only {
    const MANIFEST: &str = include_str!("../Cargo.toml");

    /// `(name, value)` of every entry of `[features]`, values joined across continuation lines.
    fn features() -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        let mut inside = false;
        for line in MANIFEST.lines() {
            let t = line.trim();
            if t.starts_with('[') && !t.starts_with("[\"") {
                inside = t == "[features]";
                continue;
            }
            if !inside || t.is_empty() || t.starts_with('#') {
                continue;
            }
            match t.split_once('=') {
                Some((k, v)) if !k.trim().starts_with('"') => {
                    out.push((k.trim().to_string(), v.trim().to_string()));
                }
                _ => {
                    if let Some(last) = out.last_mut() {
                        last.1.push_str(t);
                    }
                }
            }
        }
        out
    }

    #[test]
    fn only_its_own_entry_names_the_bed_feature() {
        let f = features();
        assert!(
            f.iter().any(|(k, _)| k == "bed-config-source"),
            "harness: the feature is not declared: {f:?}"
        );
        // DENY: no other entry (default and generic included) enables it
        for (k, v) in &f {
            if k != "bed-config-source" {
                assert!(!v.contains("bed-config-source"), "{k} = {v}");
            }
        }
        assert!(
            !f.iter().any(|(k, _)| k == "default"),
            "CP-019 has no default feature set"
        );
        // PRESERVE pair: the parser does see the entries that exist
        assert!(f.iter().any(|(k, v)| k == "generic" && v == "[]"));
    }

    /// `(table, name, required-features)` of every `[[example]]` and `[[test]]` target, the value as written (`None`
    /// when the key is absent).
    fn targets() -> Vec<(String, String, Option<String>)> {
        let mut out: Vec<(String, String, Option<String>)> = Vec::new();
        let mut table: Option<String> = None;
        for line in MANIFEST.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                table = match t {
                    "[[example]]" | "[[test]]" => {
                        out.push((t.to_string(), String::new(), None));
                        Some(t.to_string())
                    }
                    _ => None,
                };
                continue;
            }
            let (Some(_), Some(last)) = (&table, out.last_mut()) else {
                continue;
            };
            match t.split_once('=') {
                Some((k, v)) if k.trim() == "name" => {
                    last.1 = v.trim().trim_matches('"').to_string()
                }
                Some((k, v)) if k.trim() == "required-features" => {
                    last.2 = Some(v.trim().to_string());
                }
                _ => {}
            }
        }
        out
    }

    /// T4 of D36 P5-3d Q9 PR-1: every bed seed target builds only with exactly `bed-config-source`, so no default,
    /// generic or release build ever compiles one (SEAM-01 INV-WS-50).
    #[test]
    fn every_bed_seed_target_requires_exactly_the_bed_feature() {
        let t = targets();
        for (table, name) in [
            ("[[example]]", "bed-seed-credential"),
            ("[[example]]", "bed-seed-bucket"),
            ("[[example]]", "bed-seed-binding"),
            ("[[example]]", "bed-seed-time-policy"),
            // S5.8 slice 1 part J: the system seed tool, its login rows included (nv-stx7's condition 1)
            ("[[example]]", "bed-seed-system"),
            ("[[test]]", "bed_seed_system_tool"),
            ("[[test]]", "bed_seed"),
            ("[[test]]", "bed_seed_bucket"),
            ("[[test]]", "bed_seed_binding"),
            ("[[test]]", "bed_seed_binding_tool"),
            ("[[test]]", "bed_seed_time_policy_tool"),
        ] {
            let found: Vec<_> = t
                .iter()
                .filter(|(tb, n, _)| tb == table && n == name)
                .collect();
            assert_eq!(found.len(), 1, "{table} {name}: {t:?}");
            assert_eq!(
                found[0].2.as_deref(),
                Some(r#"["bed-config-source"]"#),
                "{table} {name}"
            );
        }
        // PRESERVE pair: the parser sees a target without the key as such (the fit probe builds in every build)
        assert!(
            t.iter()
                .any(|(tb, n, rf)| tb == "[[example]]" && n == "tikv-pd-fit" && rf.is_none()),
            "{t:?}"
        );
    }

    /// The `(attribute, declaration)` pair of each `pub mod` in `lib`: the nearest line above the declaration that is
    /// not a doc comment.
    fn module_attributes(lib: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut attr = String::new();
        for line in lib.lines().map(str::trim) {
            if line.starts_with("pub mod ") {
                out.push((attr.clone(), line.to_string()));
            }
            if !line.starts_with("///") {
                attr = line.to_string();
            }
        }
        out
    }

    /// S5.8 slice 1 part J (nv-stx7's SEAM-14 condition 1): the bed modules, the system seed with its login rows
    /// (`bed_system_seed`) among them, are declared only under `#[cfg(feature = "bed-config-source")]`, so a build
    /// without the feature compiles none of them. Runs in every build, the product's feature set included.
    #[test]
    fn the_bed_modules_compile_only_under_the_bed_feature() {
        const CFG: &str = "#[cfg(feature = \"bed-config-source\")]";
        let mods = module_attributes(include_str!("lib.rs"));
        for m in ["bed_audit", "bed_source", "bed_system_seed"] {
            let decl = format!("pub mod {m};");
            let found: Vec<_> = mods.iter().filter(|(_, d)| *d == decl).collect();
            assert_eq!(found.len(), 1, "{m}: {mods:?}");
            assert_eq!(found.first().map(|(a, _)| a.as_str()), Some(CFG), "{m}");
        }
        // PRESERVE pair: the reader sees a product module as declared without the cfg
        assert!(
            mods.iter()
                .any(|(a, d)| d == "pub mod cluster_issue;" && a != CFG),
            "{mods:?}"
        );
    }
}
