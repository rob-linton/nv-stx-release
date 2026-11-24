//! SEAM-17 §3.2 "MGT operation codes" (0.16), checked: one `audit_code` names one operation, wherever it is assigned.
//!
//! A code reaches an audit record from two places: a row of `schemas/openapi/route-registry.v1.json` (`audit_code`),
//! and an action constant in a service (`ACTION_<OP>` or `AUDIT_<OP>_ACTION`, u16 or u32) (console routes, non-route agent actions). Two pending PRs once took
//! code 91 for different operations, one as a registry row and one as console constants; neither side's checks could
//! see the other. [`CODES`] is the one list of assigned codes: each appears once, with its operation's name. A new code
//! is a row here, so two PRs that take the same code for different operations conflict here, and this crate's test
//! refuses the train's union (`cargo test -p xtask`). Audit KINDS are already unique: the `audit-kinds` generator refuses
//! a duplicate code or name (`audit_kinds.rs`).
//!
//! The rules ([`problems`]):
//! - every code and every operation name in [`CODES`] appears once;
//! - every registry row's `audit_code` is in [`CODES`] under that row's operation, except the rows of an intended
//!   family ([`ROUTE_FAMILIES`]): several routes of one audited operation sharing its code;
//! - every action constant under `services/*/src` and `crates/*/src` is a code in [`CODES`].

use anyhow::{Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Every assigned code and its operation (SEAM-17 §3.2 0.16 table, the registry and the services' constants as of
/// 14 November 2026). Append-only: a retired code keeps its row. 91-94 are reserved by the owner's ruling of
/// 13 November 2026 for PRs not yet on main.
pub const CODES: &[(u32, &str)] = &[
    (1, "unrouted"),
    (2, "local.node.claim"),
    (3, "local.node.claim_info"),
    (4, "package.upload"),
    (5, "local.development.enable"),
    (6, "local.development.disable"),
    (7, "retired"),
    (8, "auth.sessions.create"),
    (9, "auth.sessions.delete_current"),
    (10, "system.console_bindings.create"),
    (11, "system.trust.update"),
    (12, "local.trust.reprovision"),
    (13, "system.console_bindings.revoke"),
    (14, "system.console_bindings.delete"),
    (15, "console.enrollment_grants.create"),
    (16, "console.enrollment_grants.revoke"),
    (17, "console.enrollment_grants.redeem"),
    (18, "system.console_bindings.update_delegation"),
    (19, "auth.sessions.expire"),
    (20, "me.login_credentials.change"),
    (21, "system.registered_devices.desired_state.update"),
    (22, "core.enable"),
    (23, "dev.sessions.start"),
    (24, "dev.sessions.invalidate"),
    (25, "console.administrators.role_change"),
    (28, "console.trust.update"),
    (29, "console.device_groups.change"),
    (34, "console.package_sources.change"),
    (36, "console.package_cache.evict"),
    (37, "console.package.import"),
    (38, "local.recovery.policy.update"),
    (39, "system.accounts.create"),
    (40, "system.accounts.disable"),
    (55, "recovery.sessions.create"),
    (56, "system.device_authorizations.create"),
    (57, "system.device_authorizations.approve"),
    (58, "system.device_authorizations.deny"),
    (59, "system.device_authorizations.redeem"),
    (60, "system.registered_devices.update"),
    (61, "system.deployment_jobs.create"),
    (62, "dev.sessions.create"),
    (63, "dev.sessions.stop"),
    (64, "dev.sessions.os_actions.create"),
    (65, "dev.sessions.builds.create"),
    (66, "dev.sessions.builds.cancel"),
    (67, "dev.sessions.artifacts.create"),
    (68, "dev.sessions.bundles.create"),
    (69, "dev.sessions.core_bootstraps.create"),
    (70, "console.store.recover"),
    (71, "dev.sessions.runs.create"),
    (72, "dev.sessions.runs.cancel"),
    (73, "system.plugin_installations.create"),
    (74, "system.plugin_installations.update"),
    (75, "system.plugin_packages.staged.delete"),
    (76, "system.plugin_installations.delete"),
    (77, "system.plugin_installations.revoke"),
    (78, "system.upgrades.start"),
    (79, "local.core.update"),
    (81, "system.observability.config.update"),
    (82, "system.upgrades.create"),
    (83, "recovery.resume"),
    (84, "recovery.providers.create"),
    (85, "system.service_upgrades.create"),
    (86, "system.service_upgrades.start"),
    (87, "recovery.bundles.create"),
    (88, "recovery.journal.rebuild"),
    (89, "dev.sessions.reset"),
    (90, "dev.sessions.reseed"),
    (91, "dev.sessions.faults.create"),
    (92, "dev.sessions.faults.remove"),
    (93, "namespaces.security_profile.update"),
    (94, "dev.faults.disarm_all_at_start"),
    (95, "namespaces.role_bindings.create"),
    (96, "namespaces.role_bindings.revoke"),
    // S1.6 part 3 (nv-stx3, SEAM-17 owner): POST /v1/system/config/apply
    (97, "system.config.apply"),
    (98, "namespaces.backup_policies.create"),
    (99, "namespaces.backup_policies.verify"),
    // WP-D3-19 task 2 (S4.19 slice (b)): the tenant and namespace /limits PATCH routes
    (100, "tenants.limits.update"),
    (101, "namespaces.limits.update"),
    // S4.21 takes 102
    (102, "namespaces.observability.racks.read"),
    // S5.5 slice 2: the XO's number register, 15 November 2026
    (103, "local.identity.rotate_mk"),
    // S5.5 slice 2, the console renew (the XO's number, 15 November 2026)
    (104, "system.console_bindings.credentials_renew"),
    // S5.5 (WP-D4-05): the XO's number register, 15 November 2026 (102 went to S4.21)
    (105, "local.development.requalify"),
    // S2.7 task 3 slice 1 (106 free on main and every open PR head on 15 November 2026; 105 is nv-stx7's
    // local.development.requalify, so the binding create takes 107 per nv-stx3's allocation)
    (106, "tenants.plugin_installations.create"),
    (107, "namespaces.buckets.plugin_bindings.create"),
    // S2.7 task 3 slice 3: the binding enable and disable (nv-stx3's SEAM-17/18 allocation of 15 November 2026)
    (108, "namespaces.buckets.plugin_bindings.enable"),
    (109, "namespaces.buckets.plugin_bindings.disable"),
    // 106-109 are on open PR branches or plugin-binding routes; S2.12 takes 110 (XO 15 Nov 22:1x):
    // POST /local/v1/audit/external-evidence on agent.admin.local, not a registry row
    (110, "local.audit.external_evidence.create"),
    // 111-117 are on open PR branches (membership 111-115, the KMS unseal share 116, the binding config 117); q143 PR 3
    // takes 125 (the SEAM-18 owner's ledger ruling: 118 stays with namespaces.backups.create, #2803)
    (125, "namespaces.buckets.integrity.update"),
    // S6.23 M6b-1 (the XO's register, 16 November 2026): a storage member released by another member, the action of
    // its top.membership.changed record (CP-019, the release transaction). 106-110 are held by other lanes.
    (111, "membership.release"),
    // S6.23 M6b-2 (the XO's register, 16 November 2026): a released member's return, the action of its FINAL
    // top.membership.changed record and of the io.object.withdrawn records of its start's reconcile.
    (112, "membership.reconcile"),
    // S6.23 M9-2 (granted by the XO, 16 November 2026): a cluster administrator's declare of a member, the action of
    // its DECLARED top.membership.changed record and of the registry row system.membership.members.declare
    (113, "membership.declare"),
    // S6.23 M9-2b (granted by the XO, 16 November 2026): a cluster administrator's drain and remove of a member, the
    // actions of their DRAINING and REMOVED top.membership.changed records and of the registry rows
    // system.membership.members.drain and .remove
    (114, "membership.drain"),
    (115, "membership.remove"),
    // 116-117 are on open PR branches; S4.18 T2-1d takes 118 (its plan, 17 November 2026)
    (118, "namespaces.backups.create"),
    // WP-D3-14 task 5 (S4.14): POST /v1/system/kms/unseal-shares; 106-115 are taken on main or open PR branches
    // (16 November 2026)
    (116, "system.kms.unseal_shares.create"),
    // S2.7 task 3 slice 4: the binding config PATCH (the SEAM-17/18 owner nv-stx3's ruling R27, 16 November 2026;
    // 117 is the XO's allocation of 16 November 2026, as 110 is S2.12's and 111-116 are other lanes')
    (117, "namespaces.buckets.plugin_bindings.config.update"),
    // S4.2-C: POST /v1/system/role-bindings (the System super-admin grant). 116-118 are held on open PR branches
    // (system.kms.unseal_shares.create, plugin binding config, backups/bucket integrity), so this takes 119; owed to
    // the XO's number register
    (119, "system.role_bindings.create"),
    // S4.19 T3 (the code nv-stx3 assigned as SEAM-17/18 owner, 18 November 2026): the owner-only bucket
    // ownership transfer, POST /v1/namespaces/{namespace_id}/buckets/{bucket_id}/ownership
    (120, "namespaces.buckets.ownership.transfer"),
    // S2.11 slice 2b (nv-stx3 as SEAM-18 owner, 18 November 2026; 116-120 are held by other lanes): the card op
    // dev.dumps.capture over the console channel, the action of its tel.capture.created record (not a registry row)
    (121, "dev.dumps.capture"),
    // S4.19 T3 (nv-stx3 and the XO, 18 November 2026): the issue of a namespace's BudgetGrant, the action of its
    // adm.budget_grant.issued record (CP-019 `ACTION_BUDGET_GRANT_ISSUE`, a non-route sub-step of
    // metadata.namespace_limits.update); no route. 117-121, 123-132 and 135 are on open PR branches (18 November 2026)
    (122, "budget_grant.issue"),
    // S2.11 slice 3 (nv-stx3 as SEAM-18 owner, 18 November 2026): the card op
    // dev.profiles.start over the console channel, the action of its tel.profile.created record (not a registry row)
    (123, "dev.profiles.start"),
    // S3.9 slice 5 (the XO's number, 18 November 2026): POST /v1/namespaces/{namespace_id}/jobs, the action of its
    // mgt.namespace.job_requested record. 116-123 are held by other lanes.
    (124, "namespaces.jobs.create"),
    // S4.19 T3 user grant (nv-stx3's SEAM-17 ledger, 18 November 2026): PATCH /v1/tenants/{tenant_id}/users/{user_id}/
    // limits, its T2 mgt.tenant.limits_updated event's action. 116-125 are held by other lanes.
    (126, "tenants.users.limits.update"),
    // S4.19 T1 slice 5 (nv-stx3 as SEAM-18 owner, 18 November 2026, the audit ledger; 120-126 are held by other lanes):
    // a system-role caller's tenant get and list, audited on the agent's node stream (auz.system_read.*); the GET rows
    // carry the code as the racks read's 102 does
    (127, "tenants.get"),
    (128, "tenants.list"),
    // S4.19 T1 slice 6 (nv-stx3 as SEAM-18 owner, the audit ledger, 18 November 2026): a system-role caller's namespace
    // list of one tenant and namespace get, audited as the tenant reads (auz.system_read.*)
    (129, "tenants.namespaces.list"),
    (130, "namespaces.get"),
    // S3.7 (WP-D2-07 task 4a; nv-stx3's SEAM-18 ruling R41, 18 November 2026): the action of storage's
    // ext.job.finished audit record (services/nv-stx-storage/src/exec/jobs/audit.rs `ACTION`); no route
    (131, "ext.job.finished"),
    // S3.7 (WP-D2-07 task 4b; nv-stx3's SEAM-18 ruling, 18 November 2026): the action of the kernel S1 writer's
    // ext.hook.denied record (crates/nv-stx-kernel/src/resources/audit/writer.rs `HOOK_DENIED_ACTION`); no route
    (132, "ext.hook.denied"),
    // S3.7 (nv-stx3's SEAM-18 ruling R45, 18 November 2026): the action of storage's ext.job.replayed record
    // (services/nv-stx-storage/src/exec/jobs/audit.rs `REPLAYED_ACTION`); no route
    (135, "ext.job.replayed"),
    // S5.8 slice 2 (WP-D4-08; nv-stx3's SEAM-17 ruling, "audit_code 111, re-check at push time"): PUT
    // /v1/system/ingress-groups/{ingress_group_id}. 111 is main's membership.release; 117-135 are taken on main or
    // open PR branches (lane nv-stx8's re-check, 18 November 2026)
    (136, "system.ingress_groups.update"),
    // S4.3 slices (a)+(b): the key-rewrap step (the XO's number register)
    (139, "namespaces.keys.rewrap"),
    // S3.6 slice 1a (EN-D2-07; nv-stx3's SEAM-18 ledger row 141, 19 November 2026): POST /v1/tenants. 137-140 are the
    // ledger's rows on main or open PR branches
    (141, "tenants.create"),
    // S3.6 slice 1b (EN-D2-07; nv-stx3's SEAM-18 ledger row 142, 20 November 2026): POST
    // /v1/tenants/{tenant_id}/namespaces
    (142, "tenants.namespaces.create"),
    // Test-clock slice (c) (owner ruling "(C)" and the XO, 19 November 2026, ledger row 143): the console's PUT
    // /dev/v1/sessions/{ds}/cards/{nd}/test-clock, the action of the card agent's mgt.devmode.test_clock_script_set
    // record. 137-139 are on open PR branches (lane nv-stx8's re-check, 20 November 2026)
    (143, "dev.sessions.cards.test_clock.set"),
    // (SEAM-06 §3.15.5; nv-stx3's SEAM-18 ruling of 20 November 2026, ledger row 144) PATCH /v1/system/time-policy, the
    // action of CP-019's lk.time_policy.updated record
    (144, "system.time_policy.update"),
    (145, "dev.sessions.bundles.capture"),
    // S3.6 slice 2 (EN-D2-07; nv-stx3's SEAM-18 allocation of 20 November 2026): POST /v1/tenants/{tenant_id}/users.
    // 137-145 are taken on main or open PR branches (re-scan of 20 November 2026)
    (146, "tenants.users.create"),
    // S3.6 slice 3: POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials, the next free code (none on main or
    // open PR branches above 146, re-scan of 20 November 2026)
    (147, "tenants.users.s3_credentials.create"),
    // S2.7 task 3 lend: the tenant installation enable and disable (nv-stx3 as SEAM-18 owner, 19 Nov 2026, code first
    // under pilot; 117-136 are held by other lanes)
    (137, "tenants.plugin_installations.enable"),
    (138, "tenants.plugin_installations.disable"),
    // S3.6 slice 4: POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials/{credential_id}/revoke, the next free
    // code (none on main above 146 at the re-scan of 20 November 2026; 147 is slice 3's)
    (148, "tenants.users.s3_credentials.revoke"),
    // S4.18 T4 (nv-stx3's SEAM-17/18 ruling R7 of 21 November 2026; 148 is nv-stx3's #3413): POST
    // /v1/namespaces/{namespace_id}/restores and POST .../restores/{restore_id}/abort (the routes land in T4-1c)
    (149, "namespaces.restores.create"),
    (150, "namespaces.restores.abort"),
    // S4.18 T5-1 (nv-stx3's SEAM-18 allocation, 21 November 2026): POST
    // /v1/namespaces/{namespace_id}/backups/{checkpoint_id}/export, the action of CP-019's bak.export.started record.
    // 148-150 are taken on open PR branches
    (151, "namespaces.backups.export"),
    // S4.18 T5-2 (SEAM-24 §3.16; nv-stx3's SEAM-18 allocation of 21 November 2026): POST
    // /v1/namespaces/{namespace_id}/imports. 148-150 are taken on open PR branches (restore 149/150)
    (152, "namespaces.imports.create"),
    // S4.14 (#3081): POST /v1/namespaces/{namespace_id}/keys/{key_id}/rotate and /revoke; 148 (s36 revoke), 149/150
    // (restores, landed) and 151/152 (S4.18 T5 export/import branches) are taken, so 153/154 (scan of 22 November 2026)
    (153, "namespaces.keys.rotate"),
    (154, "namespaces.keys.revoke"),
    // S4.32 S6r PR C (nv-stx3's SEAM-18 allocation of 22 November 2026): the actions of storage's
    // top.protection.rows_lost record (services/nv-stx-storage/src/exec/lost_rows/audit.rs `ACTION_ROWS_LOST_RAISED`,
    // `ACTION_ROWS_LOST_CLEARED`); no route
    (155, "protection.rows_lost.raised"),
    (156, "protection.rows_lost.cleared"),
    // S4.10 (nv-stx3's SEAM-17/18 allocation of 22 November 2026): the action of storage's SecurityDomainRegistration
    // record (services/nv-stx-storage/src/scc_metadata/security_domain_registration.rs `ACTION`) and of the route
    // POST /v1/namespaces/{namespace_id}/keys/security-domains, whose registry row is b2-1b's
    (157, "namespaces.keys.security_domains.register"),
    // S4.18 T4-2 (the SEAM-24 owner's ruling R-g of 22 November 2026): POST
    // /v1/namespaces/{namespace_id}/restores/{restore_id}/validate and .../start, the actions of CP-019's
    // bak.restore.validated and bak.restore.started records; 158 and 159 are free on main and every open PR branch (scan
    // of 23 November 2026)
    (158, "namespaces.restores.validate"),
    (159, "namespaces.restores.start"),
    // q134 (XO register, 23 November 2026): the action of the agent's dep.upgrade.settled record (0x000A000D), the
    // agent settling a core upgrade's 0x8041 record by itself after the unsafe boundary; no route
    (160, "agent.upgrade.settle"),
    // S4.18 T4-3a: the action of CP-019's bak.restore.staged record (providers/cp-019-tikv-metadata/src/restore_stage.rs
    // `ACTION_RESTORES_STAGE`), the staging writer's completion; its route is T4-3d's, no route yet. 161 (the XO's
    // register: 160 is #3905's `agent.upgrade.settle`)
    (161, "namespaces.restores.stage"),
    // CP-001 / S4.23 T2 (b) P1 (XO number register, 23 November 2026; 161 is nv-stx5's #3939): PUT
    // /v1/system/config/webhook-files/{webhook_file_name}, the action of the agent's dep.storage.webhook_file_installed
    // record (0x000A000E)
    (162, "system.config.webhook_files.put"),
    // CP-001 / S4.23 T2 (b) P2 (XO number register, 23 November 2026): the action of the agent's dep.storage.relaunched
    // record (0x000A000F), the agent relaunching storage after an applied configuration changed its values; no route
    (163, "agent.storage.relaunch"),
    // S4.20 P3 (SEAM-25 §3.25): POST /v1/tenants/{tenant_id}/billing/invoices and POST
    // .../billing/invoices/{invoice_id}/finalize, the actions of CP-023's bil.invoice.drafted and bil.invoice.finalized
    // records; the next free codes (none above 163 on main or the 600 most recent PR branches, re-scan of 23 November
    // 2026)
    (164, "tenants.billing.invoices.create"),
    (165, "tenants.billing.invoices.finalize"),
    // S4.20 P4a (SEAM-25 §3.25): POST /v1/tenants/{tenant_id}/billing/credit-notes and POST
    // .../billing/payment-records, the actions of CP-023's bil.credit_note.issued and bil.payment.recorded records;
    // final codes granted by the XO (S4.20 P4a, 23 November 2026)
    (166, "tenants.billing.credit_notes.create"),
    (167, "tenants.billing.payment_records.create"),
    // S4.20 P4b2 (SEAM-25 §3.13, §3.18, §3.25): POST /v1/tenants/{tenant_id}/billing/adjustments, POST
    // .../billing/reconciliations and POST .../reconciliations/{reconciliation_id}/accept, the actions of CP-023's
    // bil.adjustment.created, bil.reconciliation.created and bil.reconciliation.accepted records (XO ruling, 24 November
    // 2026)
    (168, "tenants.billing.adjustments.create"),
    (169, "tenants.billing.reconciliations.create"),
    (170, "tenants.billing.reconciliations.accept"),
    // S4.20 P4b1 (SEAM-25 §3.17, §3.25): POST /v1/tenants/{tenant_id}/billing/invoices/{invoice_id}/discard, the action
    // of CP-023's bil.invoice.discarded record; code granted by the XO's number register (24 November 2026)
    (172, "tenants.billing.invoices.discard"),
    // S4.10 P2 (b): POST /v1/tenants/{tenant_id}/users/{user_id}/credential-resets, the action of CP-019's
    // auz.credential_reset.issued T2 record; code 173 granted by the XO in the number register (24 November 2026: 166 is
    // S4.20 P4a's, 167-172 are taken)
    (173, "tenants.users.credential_resets.create"),
    // S4.10 P2 (c): POST /v1/auth/credential-resets/redeem, the action of CP-019's auz.credential_reset.redeemed T2
    // record; code 176 granted by the XO in the number register (24 November 2026: 174-175 are nv-stx3's S4.20 P5b)
    (176, "auth.credential_resets.redeem"),
];

/// Intended shared codes: the registry rows of one audited operation (owner rulings, 14 November 2026).
/// - 4 `package.upload`: the upload session's four routes are one audited action (SEAM-17 §3.2 table row 4).
/// - 8 `auth.sessions.create`: completing a login challenge creates the session, the same audited action.
/// - 102 `namespaces.observability.racks.read`: the racks snapshot, its SSE stream and its fast-session ticket are one
///   read of one view under one action (S4.21; the ticket's audit code, XO ruling of 15 November 2026 21:4x).
/// - 113 `membership.declare` (S6.23 M9-2, XO OK, 16 November 2026): the route of CP-019's declare action.
/// - 114 `membership.drain`, 115 `membership.remove` (S6.23 M9-2b, XO, 16 November 2026): the routes of CP-019's drain
///   and remove actions.
pub const ROUTE_FAMILIES: &[(u32, &[&str])] = &[
    (
        4,
        &[
            "system.plugin_packages.uploads.create",
            "system.plugin_packages.uploads.chunks.update",
            "system.plugin_packages.uploads.complete",
            "system.plugin_packages.uploads.delete",
        ],
    ),
    (8, &["auth.sessions.create", "auth.challenges.complete"]),
    (
        102,
        &[
            "namespaces.observability.racks.read",
            "namespaces.observability.racks.stream",
            "namespaces.observability.racks.sessions.create",
        ],
    ),
    (113, &["system.membership.members.declare"]),
    (114, &["system.membership.members.drain"]),
    (115, &["system.membership.members.remove"]),
];

/// Every rule `codes`, `families`, the registry's `(audit_code, operation)` rows and the constants'
/// `(code, "<name> in <file>")` break.
pub fn problems(
    codes: &[(u32, &str)],
    families: &[(u32, &[&str])],
    rows: &[(u32, String)],
    consts: &[(u32, String)],
) -> Vec<String> {
    let mut e = vec![];
    let mut by_code = BTreeMap::new();
    let mut names = BTreeSet::new();
    for &(c, n) in codes {
        if by_code.insert(c, n).is_some() {
            e.push(format!("audit_code {c} is assigned twice"));
        }
        if !names.insert(n) {
            e.push(format!("operation `{n}` has two audit_codes"));
        }
    }
    for (c, op) in rows {
        let family = families
            .iter()
            .find(|(fc, _)| fc == c)
            .is_some_and(|(_, ops)| ops.contains(&op.as_str()));
        match by_code.get(c) {
            None => e.push(format!(
                "registry row `{op}`: audit_code {c} is not in audit_codes::CODES"
            )),
            Some(n) if *n != op && !family => e.push(format!(
                "registry row `{op}`: audit_code {c} is `{n}`'s (a shared code needs a ROUTE_FAMILIES entry)"
            )),
            Some(_) => {}
        }
    }
    for (c, what) in consts {
        if !by_code.contains_key(c) {
            e.push(format!(
                "{what}: audit_code {c} is not in audit_codes::CODES"
            ));
        }
    }
    e
}

/// The registry's `(audit_code, operation)` rows under `root`.
pub fn registry_rows(root: &Path) -> Result<Vec<(u32, String)>> {
    let p = root.join("schemas/openapi/route-registry.v1.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&p)?)?;
    let Some(routes) = v["routes"].as_array() else {
        bail!("{}: no `routes` array", p.display());
    };
    Ok(routes
        .iter()
        .filter_map(|r| {
            let c = r["audit_code"].as_u64()?;
            Some((u32::try_from(c).ok()?, r["operation"].as_str()?.to_owned()))
        })
        .collect())
}

/// Every action constant (`ACTION_<OP>` or `AUDIT_<OP>_ACTION`, u16 or u32) under `services/*/src` and `crates/*/src` of `root`.
pub fn action_consts(root: &Path) -> Result<Vec<(u32, String)>> {
    // Both naming styles on main: `ACTION_<OP>` (agent, console) and `AUDIT_<OP>_ACTION` (console), u16 or u32.
    let re = regex::Regex::new(
        r"const ((?:AUDIT_[A-Z0-9_]+_)?ACTION(?:_[A-Z0-9_]+)?): *u(?:16|32) *= *(\d+)",
    )?;
    let mut out = vec![];
    let mut stack: Vec<_> = ["services", "crates"]
        .iter()
        .filter_map(|d| std::fs::read_dir(root.join(d)).ok())
        .flatten()
        .flatten()
        .map(|e| e.path().join("src"))
        .collect();
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let t = std::fs::read_to_string(&p)?;
                for m in re.captures_iter(&t) {
                    let rel = p.strip_prefix(root).unwrap_or(&p).display().to_string();
                    out.push((m[2].parse()?, format!("{} in {rel}", &m[1])));
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// ALLOW: the shipped registry and every service constant agree with [`CODES`]; the two intended families pass.
    #[test]
    fn the_shipped_codes_are_unique_and_registered() -> Result<()> {
        let r = root();
        let rows = registry_rows(&r)?;
        let consts = action_consts(&r)?;
        assert!(
            rows.len() > 20 && consts.len() > 50,
            "{} rows, {} consts",
            rows.len(),
            consts.len()
        );
        let e = problems(CODES, ROUTE_FAMILIES, &rows, &consts);
        assert!(e.is_empty(), "{e:#?}");
        Ok(())
    }

    /// DENY: the collision this check exists for (one code, two operations, one side a registry row and the other a
    /// constant), a code assigned twice in the table, an operation with two codes, a registry code or a constant not in
    /// the table, and a shared code outside its family are each refused.
    #[test]
    fn a_code_with_two_operations_or_an_unlisted_code_is_refused() {
        let codes: &[(u32, &str)] = &[(4, "package.upload"), (91, "dev.sessions.faults.create")];
        let fam: &[(u32, &[&str])] = &[(4, &["a.create", "a.delete"])];
        let ok = problems(
            codes,
            fam,
            &[(4, "a.create".into()), (4, "a.delete".into())],
            &[(91, "ACTION_DEV_FAULTS_CREATE in x.rs".into())],
        );
        assert!(ok.is_empty(), "{ok:?}");
        type Case<'a> = (
            &'a [(u32, &'a str)],
            Vec<(u32, String)>,
            Vec<(u32, String)>,
            &'a str,
        );
        let cases: Vec<Case<'_>> = vec![
            (
                codes,
                vec![(91, "namespaces.security_profile.update".into())],
                vec![],
                "is `dev.sessions.faults.create`'s",
            ),
            (&[(91, "x"), (91, "y")], vec![], vec![], "assigned twice"),
            (&[(91, "x"), (92, "x")], vec![], vec![], "two audit_codes"),
            (
                codes,
                vec![(93, "y.update".into())],
                vec![],
                "not in audit_codes::CODES",
            ),
            (
                codes,
                vec![],
                vec![(94, "ACTION_Z in y.rs".into())],
                "not in audit_codes::CODES",
            ),
            (
                codes,
                vec![(4, "a.update".into())],
                vec![],
                "ROUTE_FAMILIES",
            ),
        ];
        for (i, (c, rows, consts, want)) in cases.into_iter().enumerate() {
            let e = problems(c, fam, &rows, &consts);
            assert!(e.iter().any(|s| s.contains(want)), "case {i}: {e:?}");
        }
    }
}
