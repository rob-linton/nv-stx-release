//! S4.7 S1 (WP-D3-07; SEAM-17 ruling (e) of 14 November 2026): the hand-written catalogues
//! `schemas/records/auz/actions.v1.json` and `roles-builtin.v1.json` load, `nv_stx_auth::catalogue` equals them row for
//! row, and the namespace security-profile route's action ID is found in both (the route's action is `mgmt:` + its
//! SEAM-17 operation name, spelled here from the operation name, not copied from the catalogue).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_auth::action::ActionId;
use nv_stx_auth::catalogue::{self, ROLE_NAMESPACE_KEY_ADMIN};
use nv_stx_types::id::RoleId;
use serde_json::Value;

fn load(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/auz")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// The SEAM-17 operation name of the route `PATCH /v1/namespaces/{namespace_id}/security-profile`.
const ROUTE_OPERATION: &str = "namespaces.security_profile.update";

#[test]
fn the_catalogue_loads_and_finds_the_routes_action_id() {
    let actions = load("actions.v1.json");
    assert_eq!(actions["x-nv-stx-seam"], "SEAM-14");
    let rows = actions["actions"].as_array().unwrap();
    let want = format!("mgmt:{ROUTE_OPERATION}");
    let row = rows
        .iter()
        .find(|r| r["id"] == want.as_str())
        .expect("the route's action id is in actions.v1.json");
    // the ID is a well-formed ActionId of the mgmt plane, and the Rust catalogue knows it with the same fields
    let id: ActionId = want.parse().unwrap();
    assert_eq!(id.plane(), "mgmt");
    let rust = catalogue::action(&want).expect("the Rust catalogue has the route's action");
    assert_eq!(row["plane"], "mgmt");
    assert_eq!(row["scope_kind"], rust.scope_kind.as_str());
    assert_eq!(row["system_only"], rust.system_only);
    assert_eq!(row["requires_reason"], rust.requires_reason);
    assert_eq!(row["min_assurance"], u64::from(rust.min_assurance));
    assert_eq!(row["separation_of_duties"], rust.separation_of_duties);
    assert_eq!(row["data_access"], rust.data_access);
    // every row of each side is on the other; IDs are unique and well-formed
    assert_eq!(rows.len(), catalogue::ACTIONS.len());
    let mut seen = std::collections::BTreeSet::new();
    for r in rows {
        let id = r["id"].as_str().unwrap();
        assert!(id.parse::<ActionId>().is_ok(), "{id}");
        assert!(seen.insert(id), "duplicate {id}");
        assert!(catalogue::action(id).is_some(), "{id} missing in Rust");
    }
    // DENY: an action the catalogue does not hold is not found
    assert!(catalogue::action("mgmt:namespaces.key_policies.update").is_none());
}

#[test]
fn the_builtin_roles_equal_the_json_and_key_admin_holds_only_the_route() {
    let roles = load("roles-builtin.v1.json");
    let rows = roles["roles"].as_array().unwrap();
    assert_eq!(rows.len(), catalogue::BUILTIN_ROLES.len());
    for r in rows {
        let hex = r["id"].as_str().unwrap();
        let bytes: Vec<u8> = (0..32)
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let id = RoleId::from_bytes(bytes.as_slice().try_into().unwrap()).unwrap();
        let rust = catalogue::builtin_role(&id).expect("a JSON role is in the Rust catalogue");
        assert_eq!(r["name"], rust.name);
        assert_eq!(r["scope_kind"], rust.scope_kind.as_str());
        assert_eq!(r["system_only"], rust.system_only);
        let acts: Vec<&str> = r["actions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        assert_eq!(acts, rust.actions);
        // a built-in role's actions are all in the action catalogue
        for a in &acts {
            assert!(catalogue::action(a).is_some(), "{a}");
        }
        // reserved: fourteen leading zero bytes
        assert!(bytes[..14].iter().all(|b| *b == 0), "{hex}");
    }
    let key_admin = catalogue::builtin_role(&RoleId::from_bytes(ROLE_NAMESPACE_KEY_ADMIN).unwrap())
        .expect("namespace.key-admin");
    assert_eq!(key_admin.name, "namespace.key-admin");
    // the security-profile route, (S4.14) the namespace key list and item, rotation and revocation, (S4.10)
    // security-domain registration and (S4.3 slices (a)+(b)) the key-rewrap step, nothing else
    assert_eq!(
        key_admin.actions,
        &[
            format!("mgmt:{ROUTE_OPERATION}").as_str(),
            "mgmt:namespaces.keys.list",
            "mgmt:namespaces.keys.get",
            "mgmt:namespaces.keys.rotate",
            "mgmt:namespaces.keys.revoke",
            "mgmt:namespaces.keys.security_domains.register",
            "mgmt:namespaces.keys.rewrap"
        ]
    );
    assert!(!key_admin.system_only);
    // never combined with namespace.admin (SEAM-14 §3.9; MVP §18 L1321)
    assert_eq!(key_admin.never_combined_with, &["namespace.admin"]);
    let json_key_admin = rows
        .iter()
        .find(|r| r["name"] == "namespace.key-admin")
        .unwrap();
    assert_eq!(json_key_admin["never_combined_with"][0], "namespace.admin");
}

/// (S4.3 slices (a)+(b); nv-stx7's SEAM-14 owner condition 1) the key-rewrap step: its row as ruled (namespace scope, not
/// system-only, no reason or SoD, assurance 1, `data_access` false), in both files; held by `namespace.key-admin` alone
/// (ALLOW), never by `namespace.admin` or any other built-in role (DENY).
#[test]
fn s43_the_rewrap_row_is_as_ruled_and_only_key_admin_holds_it() {
    const REWRAP: &str = "mgmt:namespaces.keys.rewrap";
    assert_eq!(catalogue::ACTION_NAMESPACE_KEYS_REWRAP, REWRAP);
    let actions = load("actions.v1.json");
    let row = actions["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == REWRAP)
        .expect("the rewrap step is in actions.v1.json");
    assert_eq!(row["plane"], "mgmt");
    assert_eq!(row["scope_kind"], "namespace");
    assert_eq!(row["system_only"], false);
    assert_eq!(row["requires_reason"], false);
    assert_eq!(row["min_assurance"], 1);
    assert_eq!(row["separation_of_duties"], false);
    assert_eq!(row["data_access"], false);
    let rust = catalogue::action(REWRAP).unwrap();
    assert_eq!(rust.scope_kind.as_str(), "namespace");
    assert!(
        !rust.system_only
            && !rust.requires_reason
            && !rust.separation_of_duties
            && !rust.data_access
    );
    let holders: Vec<&str> = catalogue::BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(REWRAP))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["namespace.key-admin"]);
    let roles = load("roles-builtin.v1.json");
    let json_holders: Vec<&str> = roles["roles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["actions"].as_array().unwrap().iter().any(|a| a == REWRAP))
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(json_holders, ["namespace.key-admin"]);
}

/// (S4.21; nv-stx7's SEAM-14 owner ruling of 15 November 2026) the racks snapshot read: its row as ruled, in both
/// files; held by `namespace.admin` alone (ALLOW), never by `namespace.key-admin` or any other built-in role (DENY).
#[test]
fn the_racks_read_row_is_as_ruled_and_only_namespace_admin_holds_it() {
    const RACKS: &str = "mgmt:namespaces.observability.racks.read";
    let actions = load("actions.v1.json");
    let row = actions["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == RACKS)
        .expect("the racks read is in actions.v1.json");
    assert_eq!(row["plane"], "mgmt");
    assert_eq!(row["scope_kind"], "namespace");
    assert_eq!(row["system_only"], false);
    assert_eq!(row["requires_reason"], false);
    assert_eq!(row["min_assurance"], 1);
    assert_eq!(row["separation_of_duties"], false);
    assert_eq!(row["data_access"], false);
    let rust = catalogue::action(RACKS).unwrap();
    assert_eq!(rust.id, catalogue::ACTION_NAMESPACE_RACKS_READ);
    assert_eq!(rust.scope_kind.as_str(), "namespace");
    assert!(
        !rust.system_only
            && !rust.requires_reason
            && !rust.separation_of_duties
            && !rust.data_access
    );
    assert_eq!(rust.min_assurance, 1);
    let holders: Vec<&str> = catalogue::BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(RACKS))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["namespace.admin"]);
    let roles = load("roles-builtin.v1.json");
    let json_holders: Vec<&str> = roles["roles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["actions"].as_array().unwrap().iter().any(|a| a == RACKS))
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(json_holders, ["namespace.admin"]);
}

/// (S4.14 keys-list e2e) the namespace key list: its row in both files; held by `namespace.key-admin` alone (ALLOW),
/// never by `namespace.admin` (DENY: storage and key administrators stay separate, INV-AUZ-47).
#[test]
fn the_keys_list_row_is_held_by_key_admin_only() {
    const KEYS: &str = "mgmt:namespaces.keys.list";
    let actions = load("actions.v1.json");
    let row = actions["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == KEYS)
        .expect("the keys list is in actions.v1.json");
    assert_eq!(row["plane"], "mgmt");
    assert_eq!(row["scope_kind"], "namespace");
    assert_eq!(row["min_assurance"], 1);
    let rust = catalogue::action(KEYS).unwrap();
    assert_eq!(rust.id, catalogue::ACTION_NAMESPACE_KEYS_LIST);
    let holders: Vec<&str> = catalogue::BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(KEYS))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["namespace.key-admin"]);
    let roles = load("roles-builtin.v1.json");
    let json_holders: Vec<&str> = roles["roles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["actions"].as_array().unwrap().iter().any(|a| a == KEYS))
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(json_holders, ["namespace.key-admin"]);
}

/// (S4.14) the namespace key item: its row in both files; held by `namespace.key-admin` alone (ALLOW),
/// never by `namespace.admin` (DENY: storage and key administrators stay separate, INV-AUZ-47).
#[test]
fn the_keys_get_row_is_held_by_key_admin_only() {
    const KEYS: &str = "mgmt:namespaces.keys.get";
    let actions = load("actions.v1.json");
    let row = actions["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == KEYS)
        .expect("the keys get is in actions.v1.json");
    assert_eq!(row["plane"], "mgmt");
    assert_eq!(row["scope_kind"], "namespace");
    assert_eq!(row["min_assurance"], 1);
    let rust = catalogue::action(KEYS).unwrap();
    assert_eq!(rust.id, catalogue::ACTION_NAMESPACE_KEYS_GET);
    let holders: Vec<&str> = catalogue::BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(KEYS))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["namespace.key-admin"]);
    let roles = load("roles-builtin.v1.json");
    let json_holders: Vec<&str> = roles["roles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["actions"].as_array().unwrap().iter().any(|a| a == KEYS))
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(json_holders, ["namespace.key-admin"]);
}

/// (S4.14) key rotation and revocation, (S4.10) security-domain registration: each row in both files, namespace scope,
/// assurance 1, no reason; held by `namespace.key-admin` alone (ALLOW), never by `namespace.admin` or any system role
/// (DENY, INV-AUZ-47).
#[test]
fn the_keys_rotate_and_revoke_rows_are_held_by_key_admin_only() {
    let actions = load("actions.v1.json");
    let roles = load("roles-builtin.v1.json");
    for (id, rust_id) in [
        (
            "mgmt:namespaces.keys.rotate",
            catalogue::ACTION_NAMESPACE_KEYS_ROTATE,
        ),
        (
            "mgmt:namespaces.keys.revoke",
            catalogue::ACTION_NAMESPACE_KEYS_REVOKE,
        ),
        (
            "mgmt:namespaces.keys.security_domains.register",
            catalogue::ACTION_NAMESPACE_KEYS_SECURITY_DOMAINS_REGISTER,
        ),
    ] {
        let row = actions["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap_or_else(|| panic!("{id} is in actions.v1.json"));
        assert_eq!(row["plane"], "mgmt", "{id}");
        assert_eq!(row["scope_kind"], "namespace", "{id}");
        assert_eq!(row["min_assurance"], 1, "{id}");
        assert_eq!(row["requires_reason"], false, "{id}");
        let rust = catalogue::action(id).unwrap();
        assert_eq!(rust.id, rust_id);
        let holders: Vec<&str> = catalogue::BUILTIN_ROLES
            .iter()
            .filter(|r| r.allows(id))
            .map(|r| r.name)
            .collect();
        assert_eq!(holders, ["namespace.key-admin"], "{id}");
        let json_holders: Vec<&str> = roles["roles"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["actions"].as_array().unwrap().iter().any(|a| a == id))
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        assert_eq!(json_holders, ["namespace.key-admin"], "{id}");
    }
}

/// (S4.2-B, nv-stx7's SEAM-14 ruling C) `system.super-admin` is row 1 of the §3.9 built-in role table, ID `0x…0101`, in
/// the JSON and the Rust catalogue alike: System scope, system only, exactly the catalogue action
/// `mgmt:tenants.limits.update` and no wildcard. The action: System scope, system only, no reason, assurance 1, held by
/// that role alone (never by `system.infrastructure-admin`). (S5.8 slice 3) Row 1 also holds every
/// `system.infrastructure-admin` action.
#[test]
fn s42b_system_super_admin_is_row_1_with_the_tenant_limits_action_only() {
    const LIMITS: &str = "mgmt:tenants.limits.update";
    assert_eq!(catalogue::ACTION_TENANT_LIMITS_UPDATE, LIMITS);
    let mut id = [0u8; 16];
    id[14] = 0x01;
    id[15] = 0x01;
    assert_eq!(catalogue::ROLE_SYSTEM_SUPER_ADMIN, id);
    // (S4.2-C, nv-stx7's ruling item 1) row 1 also holds the System super-admin grant; (S4.19 T1 slice 5, SEAM-14
    // §3.22, nv-stx7's yes of 18 November 2026) and the two tenant reads of `catalogue::SYSTEM_TENANT_READ_ACTIONS`;
    // (S4.19 T1 slice 6, condition 5) plus the two namespace reads; (S3.6 slice 2, nv-stx7's ruling of 20 November
    // 2026) and the tenant user's create; (S5.8 slice 3, nv-stx7 SEAM-14 ruling 19 Nov: super-admin ⊇ infra-admin for
    // §3.9-row areas) and the ingress-group read and (XO ruling 19 Nov, standing rule (a)) write; (SEAM-06 §3.15.5,
    // nv-stx7's ruling of 20 November 2026) and the time policy's read and change; (S3.6 slice 3, nv-stx7's ruling Q2)
    // and a tenant user's added S3 key; (S3.6 slice 4, nv-stx7's ruling Q2) and its revoke; (S4.20 P3, SEAM-25 §3.25)
    // and a namespace's invoice draft, read and finalize; (S4.20 P4a) and a finalized invoice's credit note and payment
    // record, issue and read; (S4.20 P4b1) and a draft invoice's discard; (S3.6 slice 1a, nv-stx7's ruling of 19
    // November 2026, condition 1) and the tenant create; and (S3.6 slice 1b, the XO's ruling of 19 November 2026,
    // option (b)) the namespace create in a tenant; (S4.10 P2 (b)) and a tenant user's credential reset: exactly
    // these
    const GRANT: &str = "mgmt:system.role_bindings.create";
    const GET: &str = "mgmt:tenants.get";
    const LIST: &str = "mgmt:tenants.list";
    const NS_LIST: &str = "mgmt:tenants.namespaces.list";
    const NS_GET: &str = "mgmt:namespaces.get";
    const USERS: &str = "mgmt:tenants.users.create";
    const KEYS: &str = "mgmt:tenants.users.s3_credentials.create";
    const REVOKE: &str = "mgmt:tenants.users.s3_credentials.revoke";
    const RESETS: &str = "mgmt:tenants.users.credential_resets.create";
    const INVOICE_CREATE: &str = "mgmt:tenants.billing.invoices.create";
    const INVOICE_GET: &str = "mgmt:tenants.billing.invoices.get";
    const INVOICE_FINALIZE: &str = "mgmt:tenants.billing.invoices.finalize";
    const CREDIT_CREATE: &str = "mgmt:tenants.billing.credit_notes.create";
    const CREDIT_GET: &str = "mgmt:tenants.billing.credit_notes.get";
    const PAYMENT_CREATE: &str = "mgmt:tenants.billing.payment_records.create";
    const PAYMENT_GET: &str = "mgmt:tenants.billing.payment_records.get";
    const INVOICE_DISCARD: &str = "mgmt:tenants.billing.invoices.discard";
    // (S4.20 P4b2) the adjustments and the usage reconciliations, super-admin's alone
    const ADJUSTMENT_CREATE: &str = "mgmt:tenants.billing.adjustments.create";
    const ADJUSTMENT_GET: &str = "mgmt:tenants.billing.adjustments.get";
    const RECONCILIATION_CREATE: &str = "mgmt:tenants.billing.reconciliations.create";
    const RECONCILIATION_GET: &str = "mgmt:tenants.billing.reconciliations.get";
    const RECONCILIATION_ACCEPT: &str = "mgmt:tenants.billing.reconciliations.accept";
    const INGRESS_READ: &str = "mgmt:system.ingress_groups.read";
    const INGRESS_WRITE: &str = "mgmt:system.ingress_groups.write";
    const TENANTS_CREATE: &str = "mgmt:tenants.create";
    const NAMESPACES_CREATE: &str = "mgmt:tenants.namespaces.create";
    const TP_READ: &str = "mgmt:system.time_policy.read";
    const TP_UPDATE: &str = "mgmt:system.time_policy.update";
    let rust = catalogue::builtin_role(&RoleId::from_bytes(id).unwrap()).unwrap();
    assert_eq!(rust.name, "system.super-admin");
    assert_eq!(rust.scope_kind.as_str(), "system");
    assert!(rust.system_only);
    assert_eq!(
        rust.actions,
        [
            LIMITS,
            GRANT,
            GET,
            LIST,
            NS_LIST,
            NS_GET,
            USERS,
            KEYS,
            REVOKE,
            RESETS,
            INVOICE_CREATE,
            INVOICE_GET,
            INVOICE_FINALIZE,
            CREDIT_CREATE,
            CREDIT_GET,
            PAYMENT_CREATE,
            PAYMENT_GET,
            INVOICE_DISCARD,
            ADJUSTMENT_CREATE,
            ADJUSTMENT_GET,
            RECONCILIATION_CREATE,
            RECONCILIATION_GET,
            RECONCILIATION_ACCEPT,
            INGRESS_READ,
            INGRESS_WRITE,
            TP_READ,
            TP_UPDATE,
            TENANTS_CREATE,
            NAMESPACES_CREATE
        ]
    );
    let roles = load("roles-builtin.v1.json");
    let row = roles["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "system.super-admin")
        .unwrap();
    assert_eq!(row["id"], "00000000000000000000000000000101");
    assert_eq!(row["scope_kind"], "system");
    assert_eq!(row["system_only"], true);
    assert_eq!(
        row["actions"],
        serde_json::json!([
            LIMITS,
            GRANT,
            GET,
            LIST,
            NS_LIST,
            NS_GET,
            USERS,
            KEYS,
            REVOKE,
            RESETS,
            INVOICE_CREATE,
            INVOICE_GET,
            INVOICE_FINALIZE,
            CREDIT_CREATE,
            CREDIT_GET,
            PAYMENT_CREATE,
            PAYMENT_GET,
            INVOICE_DISCARD,
            ADJUSTMENT_CREATE,
            ADJUSTMENT_GET,
            RECONCILIATION_CREATE,
            RECONCILIATION_GET,
            RECONCILIATION_ACCEPT,
            INGRESS_READ,
            INGRESS_WRITE,
            TP_READ,
            TP_UPDATE,
            TENANTS_CREATE,
            NAMESPACES_CREATE
        ])
    );
    // every system.infrastructure-admin action is super-admin's too, so may_grant rule 6 lets a super administrator
    // grant that role (in both files)
    let infra = catalogue::builtin_role(
        &RoleId::from_bytes(catalogue::ROLE_SYSTEM_INFRASTRUCTURE_ADMIN).unwrap(),
    )
    .unwrap();
    assert!(infra.actions.iter().all(|a| rust.allows(a)));
    let json_infra = roles["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "system.infrastructure-admin")
        .unwrap();
    for a in json_infra["actions"].as_array().unwrap() {
        assert!(row["actions"].as_array().unwrap().contains(a), "{a}");
    }
    assert!(
        !row["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a.as_str().unwrap().contains('*')),
        "no wildcard"
    );
    let action = catalogue::action(LIMITS).unwrap();
    assert_eq!(action.scope_kind.as_str(), "system");
    assert!(action.system_only && !action.requires_reason && !action.data_access);
    assert_eq!(action.min_assurance, 1);
    let holders: Vec<&str> = catalogue::BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(LIMITS))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["system.super-admin"]);
}

/// (S4.19 T3 user grant; nv-stx7's SEAM-14 owner ruling of 18 November 2026) `mgmt:tenants.users.limits.update`: its
/// row as ruled in both files (scope Tenant, not system-only, no data access); held by the built-in `tenant.admin` (row 7,
/// `0x0107`) ALONE: `namespace.admin`, `namespace.key-admin` and the system roles never hold it (DENY). Custom roles only
/// narrow: a delegable `tenant.admin` binding at the tenant lets its holder grant a custom role holding exactly the
/// action (ALLOW) but never one that adds an action `tenant.admin` lacks (DENY, `ActionsNotCovered`), and a
/// `namespace.admin` holder can grant no role holding it.
#[test]
fn s419_t3_only_tenant_admin_holds_the_user_limits_action_and_custom_roles_only_narrow() {
    use nv_stx_auth::rbac::{
        Escalation, PolicySnapshot, ResourceScope, Role, RoleBinding, RoleBindingSpec, Subject,
        may_grant,
    };
    use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};
    use nv_stx_types::principal::PrincipalHome;

    const USERS_LIMITS: &str = "mgmt:tenants.users.limits.update";
    assert_eq!(catalogue::ACTION_TENANT_USERS_LIMITS_UPDATE, USERS_LIMITS);
    let mut id = [0u8; 16];
    id[14] = 0x01;
    id[15] = 0x07;
    assert_eq!(catalogue::ROLE_TENANT_ADMIN, id);
    let rust = catalogue::builtin_role(&RoleId::from_bytes(id).unwrap()).unwrap();
    assert_eq!(
        (rust.name, rust.scope_kind.as_str(), rust.system_only),
        ("tenant.admin", "tenant", false)
    );
    assert_eq!(rust.actions, [USERS_LIMITS]);
    let roles = load("roles-builtin.v1.json");
    let row = roles["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "tenant.admin")
        .unwrap();
    assert_eq!(row["id"], "00000000000000000000000000000107");
    assert_eq!(row["actions"], serde_json::json!([USERS_LIMITS]));
    let action = catalogue::action(USERS_LIMITS).unwrap();
    assert_eq!(action.scope_kind.as_str(), "tenant");
    assert!(!action.system_only && !action.requires_reason && !action.data_access);
    // exactly one holder
    let holders: Vec<&str> = catalogue::BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(USERS_LIMITS))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["tenant.admin"]);
    let ns_admin =
        catalogue::builtin_role(&RoleId::from_bytes(catalogue::ROLE_NAMESPACE_ADMIN).unwrap())
            .unwrap();
    assert!(
        !ns_admin.allows(USERS_LIMITS),
        "namespace.admin must not hold it"
    );

    // custom roles only narrow (§3.9 delegation rule 6)
    let t = TenantId::from_bytes([1; 16]).unwrap();
    let n = NamespaceId::from_bytes([2; 16]).unwrap();
    let granter = PrincipalId::from_bytes([0x5A; 16]).unwrap();
    let subject = PrincipalId::from_bytes([0x77; 16]).unwrap();
    let role_of = |actions: &[&str]| Role {
        actions: actions.iter().map(|a| a.parse().unwrap()).collect(),
    };
    let tenant_admin = RoleId::from_bytes(catalogue::ROLE_TENANT_ADMIN).unwrap();
    let namespace_admin = RoleId::from_bytes(catalogue::ROLE_NAMESPACE_ADMIN).unwrap();
    let narrow = RoleId::from_bytes([0xC1; 16]).unwrap();
    let wider = RoleId::from_bytes([0xC2; 16]).unwrap();
    let snap = |held: RoleId, at: ResourceScope| {
        let mut s = PolicySnapshot::default();
        s.roles.insert(tenant_admin, role_of(rust.actions));
        s.roles.insert(namespace_admin, role_of(ns_admin.actions));
        s.roles.insert(narrow, role_of(&[USERS_LIMITS]));
        s.roles.insert(
            wider,
            role_of(&[USERS_LIMITS, catalogue::ACTION_TENANT_LIMITS_UPDATE]),
        );
        s.principal_homes.insert(granter, PrincipalHome::Tenant(t));
        s.principal_homes.insert(subject, PrincipalHome::Tenant(t));
        s.namespace_tenant.insert(n, t);
        s.bindings.push(RoleBinding {
            subject: Subject::Principal(granter),
            role: held,
            scope: at,
            conditions: Vec::new(),
            delegable: true,
            active: true,
        });
        s
    };
    let spec = |role| RoleBindingSpec {
        subject: Subject::Principal(subject),
        role,
        scope: ResourceScope::Tenant(t),
        conditions: Vec::new(),
        delegable: false,
    };
    let held = snap(tenant_admin, ResourceScope::Tenant(t));
    assert_eq!(may_grant(granter, &spec(narrow), &held), Ok(()));
    assert_eq!(
        may_grant(granter, &spec(wider), &held),
        Err(Escalation::ActionsNotCovered)
    );
    let ns_held = snap(namespace_admin, ResourceScope::Namespace(t, n));
    assert!(may_grant(granter, &spec(narrow), &ns_held).is_err());
}

/// (S4.2-C, nv-stx7's SEAM-14 owner ruling of 18 November 2026, item 1) `mgmt:system.role_bindings.create` is `mgmt:` +
/// the operation name SEAM-17's route registry gives `POST /v1/system/role-bindings` (read from the registry file, the
/// codegen's own source, never copied from the catalogue), in both catalogue files with the ruled fields; row 1
/// (`system.super-admin`) holds it and no other built-in role does, `system.infrastructure-admin` included. (S4.2-D)
/// The system root holds it through its closed implicit set, never through a role.
#[test]
fn s42c_the_system_grant_action_is_the_registry_operation_and_only_super_admin_holds_it() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/openapi/route-registry.v1.json");
    let registry: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let row = registry["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["method"] == "POST" && r["path_template"] == "/v1/system/role-bindings")
        .expect("the route is in the registry");
    let want = format!("mgmt:{}", row["operation"].as_str().unwrap());
    assert_eq!(catalogue::ACTION_SYSTEM_ROLE_BINDINGS_CREATE, want);
    assert_eq!(row["action"]["fixed"], want.as_str());
    let rust = catalogue::action(&want).expect("in the Rust catalogue");
    assert_eq!(rust.scope_kind.as_str(), "system");
    assert!(rust.system_only && !rust.requires_reason && !rust.data_access);
    assert!(!rust.separation_of_duties);
    assert_eq!(rust.min_assurance, 1);
    let json = load("actions.v1.json");
    let j = json["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == want.as_str())
        .expect("in actions.v1.json");
    assert_eq!(j["scope_kind"], "system");
    assert_eq!(j["system_only"], true);
    assert_eq!(j["requires_reason"], false);
    assert_eq!(j["min_assurance"], 1);
    let holders: Vec<&str> = catalogue::BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(&want))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["system.super-admin"]);
    let infra = catalogue::builtin_role(
        &RoleId::from_bytes(catalogue::ROLE_SYSTEM_INFRASTRUCTURE_ADMIN).unwrap(),
    )
    .unwrap();
    assert!(
        !infra.allows(&want),
        "system.infrastructure-admin never holds it"
    );
}

/// (S3.6 slice 1a, EN-D2-07; nv-stx7's SEAM-14 owner ruling of 19 November 2026, condition 1) `mgmt:tenants.create` is
/// `mgmt:` + the operation name SEAM-17's route registry gives `POST /v1/tenants` (read from the registry file), in both
/// catalogue files as System scope, system-only, no reason, assurance 1. ALLOW: row 1 (`system.super-admin`) holds it.
/// DENY: no other built-in role does, `system.infrastructure-admin` (the root's implicit role) and every tenant or
/// namespace role included.
#[test]
fn s36_the_tenant_create_action_is_the_registry_operation_and_only_super_admin_holds_it() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/openapi/route-registry.v1.json");
    let registry: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let row = registry["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["method"] == "POST" && r["path_template"] == "/v1/tenants")
        .expect("the route is in the registry");
    let want = format!("mgmt:{}", row["operation"].as_str().unwrap());
    assert_eq!(catalogue::ACTION_TENANTS_CREATE, want);
    assert_eq!(row["action"]["fixed"], want.as_str());
    let rust = catalogue::action(&want).expect("in the Rust catalogue");
    assert_eq!(rust.scope_kind.as_str(), "system");
    assert!(rust.system_only && !rust.requires_reason && !rust.data_access);
    assert!(!rust.separation_of_duties);
    assert_eq!(rust.min_assurance, 1);
    let json = load("actions.v1.json");
    let j = json["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == want.as_str())
        .expect("in actions.v1.json");
    assert_eq!(j["scope_kind"], "system");
    assert_eq!(j["system_only"], true);
    assert_eq!(j["requires_reason"], false);
    assert_eq!(j["min_assurance"], 1);
    let holders: Vec<&str> = catalogue::BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(&want))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["system.super-admin"]);
}

/// (S3.6 slice 1b, EN-D2-07; XO ruling under the pilot of 19 November 2026, option (b))
/// `mgmt:tenants.namespaces.create` is `mgmt:` + the operation name SEAM-17's route registry gives `POST
/// /v1/tenants/{tenant_id}/namespaces` (read from the registry file), in both catalogue files as System scope,
/// system-only, no reason, assurance 1. ALLOW: row 1 (`system.super-admin`) holds it. DENY: no other built-in role does,
/// `system.infrastructure-admin` (the root's implicit role) and every tenant or namespace role included.
#[test]
fn s36_the_namespace_create_action_is_the_registry_operation_and_only_super_admin_holds_it() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/openapi/route-registry.v1.json");
    let registry: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let row = registry["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| {
            r["method"] == "POST" && r["path_template"] == "/v1/tenants/{tenant_id}/namespaces"
        })
        .expect("the route is in the registry");
    let want = format!("mgmt:{}", row["operation"].as_str().unwrap());
    assert_eq!(catalogue::ACTION_TENANTS_NAMESPACES_CREATE, want);
    assert_eq!(row["action"]["fixed"], want.as_str());
    let rust = catalogue::action(&want).expect("in the Rust catalogue");
    assert_eq!(rust.scope_kind.as_str(), "system");
    assert!(rust.system_only && !rust.requires_reason && !rust.data_access);
    assert!(!rust.separation_of_duties);
    assert_eq!(rust.min_assurance, 1);
    let json = load("actions.v1.json");
    let j = json["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == want.as_str())
        .expect("in actions.v1.json");
    assert_eq!(j["scope_kind"], "system");
    assert_eq!(j["system_only"], true);
    assert_eq!(j["requires_reason"], false);
    assert_eq!(j["min_assurance"], 1);
    let holders: Vec<&str> = catalogue::BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(&want))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["system.super-admin"]);
}

/// (S3.6 slice 2, EN-D2-07; nv-stx7's SEAM-14 owner ruling of 20 November 2026) `mgmt:tenants.users.create` is `mgmt:` +
/// the operation name SEAM-17's route registry gives `POST /v1/tenants/{tenant_id}/users` (read from the registry file,
/// never copied from the catalogue), in both catalogue files with the limits update's fields (System, system-only, no
/// reason, assurance 1). ALLOW: `system.super-admin` holds it. DENY: no other built-in role does,
/// `system.infrastructure-admin` and every tenant and namespace role included (the tenant administrator grant is
/// deferred, SEAM-14 line 3043), and the system root's closed implicit set does not name it.
#[test]
fn s36u_the_tenant_user_action_is_the_registry_operation_and_only_super_admin_holds_it() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/openapi/route-registry.v1.json");
    let registry: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let row = registry["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["method"] == "POST" && r["path_template"] == "/v1/tenants/{tenant_id}/users")
        .expect("the route is in the registry");
    let want = format!("mgmt:{}", row["operation"].as_str().unwrap());
    assert_eq!(catalogue::ACTION_TENANTS_USERS_CREATE, want);
    assert_eq!(row["action"]["fixed"], want.as_str());
    let rust = catalogue::action(&want).expect("in the Rust catalogue");
    let limits = catalogue::action(catalogue::ACTION_TENANT_LIMITS_UPDATE).unwrap();
    assert_eq!(
        (
            rust.scope_kind,
            rust.system_only,
            rust.requires_reason,
            rust.min_assurance,
            rust.separation_of_duties,
            rust.data_access
        ),
        (
            limits.scope_kind,
            limits.system_only,
            limits.requires_reason,
            limits.min_assurance,
            limits.separation_of_duties,
            limits.data_access
        )
    );
    assert_eq!(rust.scope_kind.as_str(), "system");
    assert!(rust.system_only);
    let json = load("actions.v1.json");
    let rows = json["actions"].as_array().unwrap();
    let mut j = rows
        .iter()
        .find(|r| r["id"] == want.as_str())
        .expect("in actions.v1.json")
        .clone();
    let mut l = rows
        .iter()
        .find(|r| r["id"] == catalogue::ACTION_TENANT_LIMITS_UPDATE)
        .unwrap()
        .clone();
    j.as_object_mut().unwrap().remove("id");
    l.as_object_mut().unwrap().remove("id");
    assert_eq!(j, l, "every field but the id is the limits update's");
    let holders: Vec<&str> = catalogue::BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(&want))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["system.super-admin"]);
    let roles = load("roles-builtin.v1.json");
    let json_holders: Vec<&str> = roles["roles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| {
            r["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a == want.as_str())
        })
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(json_holders, ["system.super-admin"]);
    assert!(
        !nv_stx_auth::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS.contains(&want.as_str()),
        "the system root's implicit set does not hold it"
    );
}

/// (S3.6 slice 3; nv-stx7's SEAM-14 owner ruling Q2 of 20 November 2026) `mgmt:tenants.users.s3_credentials.create` is
/// `mgmt:` + the operation name SEAM-17's route registry gives `POST
/// /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials` (read from the registry file, never copied from the
/// catalogue), in both catalogue files with the user create's fields (System, system-only, no reason, assurance 1).
/// ALLOW: `system.super-admin` holds it. DENY: no other built-in role does (the tenant administrator's, namespace.admin's
/// and the user's own grants are deferred, SEAM-14:3047), and the system root's closed implicit set does not name it.
#[test]
fn s36c_the_s3_credential_action_is_the_registry_operation_and_only_super_admin_holds_it() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/openapi/route-registry.v1.json");
    let registry: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let row = registry["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| {
            r["method"] == "POST"
                && r["path_template"] == "/v1/tenants/{tenant_id}/users/{user_id}/s3-credentials"
        })
        .expect("the route is in the registry");
    let want = format!("mgmt:{}", row["operation"].as_str().unwrap());
    assert_eq!(catalogue::ACTION_TENANTS_USERS_S3_CREDENTIALS_CREATE, want);
    assert_eq!(row["action"]["fixed"], want.as_str());
    let rust = catalogue::action(&want).expect("in the Rust catalogue");
    let users = catalogue::action(catalogue::ACTION_TENANTS_USERS_CREATE).unwrap();
    assert_eq!(
        (
            rust.scope_kind,
            rust.system_only,
            rust.requires_reason,
            rust.min_assurance,
            rust.separation_of_duties,
            rust.data_access
        ),
        (
            users.scope_kind,
            users.system_only,
            users.requires_reason,
            users.min_assurance,
            users.separation_of_duties,
            users.data_access
        )
    );
    assert_eq!(rust.scope_kind.as_str(), "system");
    assert!(rust.system_only);
    let json = load("actions.v1.json");
    let rows = json["actions"].as_array().unwrap();
    let mut j = rows
        .iter()
        .find(|r| r["id"] == want.as_str())
        .expect("in actions.v1.json")
        .clone();
    let mut u = rows
        .iter()
        .find(|r| r["id"] == catalogue::ACTION_TENANTS_USERS_CREATE)
        .unwrap()
        .clone();
    j.as_object_mut().unwrap().remove("id");
    u.as_object_mut().unwrap().remove("id");
    assert_eq!(j, u, "every field but the id is the user create's");
    let holders: Vec<&str> = catalogue::BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(&want))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["system.super-admin"]);
    let roles = load("roles-builtin.v1.json");
    let json_holders: Vec<&str> = roles["roles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| {
            r["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a == want.as_str())
        })
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(json_holders, ["system.super-admin"]);
    assert!(
        !nv_stx_auth::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS.contains(&want.as_str()),
        "the system root's implicit set does not hold it"
    );
}

/// (S3.6 slice 4; nv-stx7's SEAM-14 owner ruling Q2 of 20 November 2026, R3) `mgmt:tenants.users.s3_credentials.revoke`
/// is `mgmt:` + the operation name SEAM-17's route registry gives `POST
/// /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials/{credential_id}/revoke` (read from the registry file, never
/// copied from the catalogue), in both catalogue files with the add-credential's fields. ALLOW: `system.super-admin`
/// holds it. DENY: no other built-in role does (SEAM-14:3047's grants deferred), and the system root's closed implicit
/// set does not name it.
#[test]
fn s36r_the_revoke_action_is_the_registry_operation_and_only_super_admin_holds_it() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/openapi/route-registry.v1.json");
    let registry: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let row = registry["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| {
            r["method"] == "POST"
                && r["path_template"]
                    == "/v1/tenants/{tenant_id}/users/{user_id}/s3-credentials/{credential_id}/revoke"
        })
        .expect("the route is in the registry");
    let want = format!("mgmt:{}", row["operation"].as_str().unwrap());
    assert_eq!(catalogue::ACTION_TENANTS_USERS_S3_CREDENTIALS_REVOKE, want);
    assert_eq!(row["action"]["fixed"], want.as_str());
    let rust = catalogue::action(&want).expect("in the Rust catalogue");
    let add = catalogue::action(catalogue::ACTION_TENANTS_USERS_S3_CREDENTIALS_CREATE).unwrap();
    assert_eq!(
        (
            rust.scope_kind,
            rust.system_only,
            rust.requires_reason,
            rust.min_assurance,
            rust.separation_of_duties,
            rust.data_access
        ),
        (
            add.scope_kind,
            add.system_only,
            add.requires_reason,
            add.min_assurance,
            add.separation_of_duties,
            add.data_access
        )
    );
    assert_eq!(rust.scope_kind.as_str(), "system");
    assert!(rust.system_only);
    let json = load("actions.v1.json");
    let rows = json["actions"].as_array().unwrap();
    let mut j = rows
        .iter()
        .find(|r| r["id"] == want.as_str())
        .expect("in actions.v1.json")
        .clone();
    let mut a = rows
        .iter()
        .find(|r| r["id"] == catalogue::ACTION_TENANTS_USERS_S3_CREDENTIALS_CREATE)
        .unwrap()
        .clone();
    j.as_object_mut().unwrap().remove("id");
    a.as_object_mut().unwrap().remove("id");
    assert_eq!(j, a, "every field but the id is the add-credential's");
    let holders: Vec<&str> = catalogue::BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(&want))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["system.super-admin"]);
    let roles = load("roles-builtin.v1.json");
    let json_holders: Vec<&str> = roles["roles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| {
            r["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x == want.as_str())
        })
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(json_holders, ["system.super-admin"]);
    assert!(
        !nv_stx_auth::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS.contains(&want.as_str()),
        "the system root's implicit set does not hold it"
    );
}

/// (S4.20 P3; SEAM-25 §3.17 and §3.25) The three invoice actions, `mgmt:tenants.billing.invoices.{create,get,finalize}`,
/// are `mgmt:` + the operation names SEAM-17's route registry gives `POST /v1/tenants/{tenant_id}/billing/invoices`, `GET
/// .../billing/invoices/{invoice_id}` and `POST .../billing/invoices/{invoice_id}/finalize` (read from the registry file,
/// never copied from the catalogue), in both catalogue files with the S3 key revoke's fields, held by
/// `system.super-admin` alone and outside the system root's implicit set. ALLOW: a system-home principal with an Active
/// System-scope `system.super-admin` binding is allowed each through `rbac::system_permission`, on that binding. DENY:
/// the same principal with a `system.read-only` or `system.infrastructure-admin` binding, or with none (the system root
/// included), is `NotPermitted`; a tenant-home principal (its tenant's root) holding the super-admin binding is
/// `SystemOnly` (INV-AUZ-17).
#[test]
fn s420p3_the_invoice_actions_are_the_registry_operations_and_only_super_admin_holds_them() {
    use nv_stx_auth::rbac::{
        Denied, Grounds, HeldBinding, Permission, ResourceScope, system_permission,
    };
    use nv_stx_types::id::{PrincipalId, RoleBindingId, TenantId};
    use nv_stx_types::principal::PrincipalHome;
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/openapi/route-registry.v1.json");
    let registry: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let routes = registry["routes"].as_array().unwrap();
    let actions = load("actions.v1.json");
    let rows = actions["actions"].as_array().unwrap();
    let roles = load("roles-builtin.v1.json");
    let mut revoke = rows
        .iter()
        .find(|r| r["id"] == catalogue::ACTION_TENANTS_USERS_S3_CREDENTIALS_REVOKE)
        .unwrap()
        .clone();
    revoke.as_object_mut().unwrap().remove("id");
    let revoke_rust =
        catalogue::action(catalogue::ACTION_TENANTS_USERS_S3_CREDENTIALS_REVOKE).unwrap();
    let principal = PrincipalId::from_bytes([0x5C; 16]).unwrap();
    let tenant = TenantId::from_bytes([0x62; 16]).unwrap();
    let bind = |n: u8, role: [u8; 16]| HeldBinding {
        binding: RoleBindingId::from_bytes([n; 16]).unwrap(),
        principal,
        role: RoleId::from_bytes(role).unwrap(),
        scope: ResourceScope::System,
        conditions: Vec::new(),
        active: true,
        not_after_ns: None,
    };
    let super_admin = bind(0x71, catalogue::ROLE_SYSTEM_SUPER_ADMIN);
    let read_only = bind(0x72, catalogue::ROLE_SYSTEM_READ_ONLY);
    let infra = bind(0x73, catalogue::ROLE_SYSTEM_INFRASTRUCTURE_ADMIN);
    for (method, path, constant) in [
        (
            "POST",
            "/v1/tenants/{tenant_id}/billing/invoices",
            catalogue::ACTION_TENANTS_BILLING_INVOICES_CREATE,
        ),
        (
            "GET",
            "/v1/tenants/{tenant_id}/billing/invoices/{invoice_id}",
            catalogue::ACTION_TENANTS_BILLING_INVOICES_GET,
        ),
        (
            "POST",
            "/v1/tenants/{tenant_id}/billing/invoices/{invoice_id}/finalize",
            catalogue::ACTION_TENANTS_BILLING_INVOICES_FINALIZE,
        ),
        // (S4.20 P4b1) the discard of a draft, as the finalize
        (
            "POST",
            "/v1/tenants/{tenant_id}/billing/invoices/{invoice_id}/discard",
            catalogue::ACTION_TENANTS_BILLING_INVOICES_DISCARD,
        ),
        // (S4.20 P4b2) the adjustments and the usage reconciliations, as the discard
        (
            "POST",
            "/v1/tenants/{tenant_id}/billing/adjustments",
            catalogue::ACTION_TENANTS_BILLING_ADJUSTMENTS_CREATE,
        ),
        (
            "GET",
            "/v1/tenants/{tenant_id}/billing/adjustments/{adjustment_id}",
            catalogue::ACTION_TENANTS_BILLING_ADJUSTMENTS_GET,
        ),
        (
            "POST",
            "/v1/tenants/{tenant_id}/billing/reconciliations",
            catalogue::ACTION_TENANTS_BILLING_RECONCILIATIONS_CREATE,
        ),
        (
            "GET",
            "/v1/tenants/{tenant_id}/billing/reconciliations/{reconciliation_id}",
            catalogue::ACTION_TENANTS_BILLING_RECONCILIATIONS_GET,
        ),
        (
            "POST",
            "/v1/tenants/{tenant_id}/billing/reconciliations/{reconciliation_id}/accept",
            catalogue::ACTION_TENANTS_BILLING_RECONCILIATIONS_ACCEPT,
        ),
    ] {
        let row = routes
            .iter()
            .find(|r| r["method"] == method && r["path_template"] == path)
            .expect("the route is in the registry");
        let want = format!("mgmt:{}", row["operation"].as_str().unwrap());
        assert_eq!(constant, want);
        assert_eq!(row["action"]["fixed"], want.as_str());
        let rust = catalogue::action(&want).expect("in the Rust catalogue");
        assert_eq!(
            (
                rust.scope_kind,
                rust.system_only,
                rust.requires_reason,
                rust.min_assurance,
                rust.separation_of_duties,
                rust.data_access
            ),
            (
                revoke_rust.scope_kind,
                revoke_rust.system_only,
                revoke_rust.requires_reason,
                revoke_rust.min_assurance,
                revoke_rust.separation_of_duties,
                revoke_rust.data_access
            ),
            "{want}"
        );
        let mut j = rows
            .iter()
            .find(|r| r["id"] == want.as_str())
            .expect("in actions.v1.json")
            .clone();
        j.as_object_mut().unwrap().remove("id");
        assert_eq!(j, revoke, "{want}: every field but the id is the revoke's");
        let holders: Vec<&str> = catalogue::BUILTIN_ROLES
            .iter()
            .filter(|r| r.allows(&want))
            .map(|r| r.name)
            .collect();
        assert_eq!(holders, ["system.super-admin"], "{want}");
        let json_holders: Vec<&str> = roles["roles"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| {
                r["actions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|x| x == want.as_str())
            })
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        assert_eq!(json_holders, ["system.super-admin"], "{want}");
        assert!(
            !nv_stx_auth::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS.contains(&want.as_str()),
            "{want}: the system root's implicit set does not hold it"
        );
        let action: ActionId = want.parse().unwrap();
        // ALLOW: the super administrator, on its binding
        assert_eq!(
            system_permission(
                principal,
                PrincipalHome::System,
                false,
                &action,
                std::slice::from_ref(&super_admin),
                0
            ),
            Permission::Allow(Grounds::Binding(super_admin.binding)),
            "{want}: super-admin is allowed"
        );
        // DENY: system.read-only, system.infrastructure-admin, no binding (the system root included)
        for (label, held) in [
            ("system.read-only", vec![read_only.clone()]),
            ("system.infrastructure-admin", vec![infra.clone()]),
            ("no binding", Vec::new()),
        ] {
            for system_root in [false, true] {
                assert_eq!(
                    system_permission(
                        principal,
                        PrincipalHome::System,
                        system_root,
                        &action,
                        &held,
                        0
                    ),
                    Permission::Deny(Denied::NotPermitted),
                    "{want}: {label} is refused (root {system_root})"
                );
            }
        }
        // DENY: a tenant-home principal, its tenant's root, even holding the super-admin binding
        assert_eq!(
            system_permission(
                principal,
                PrincipalHome::Tenant(tenant),
                true,
                &action,
                std::slice::from_ref(&super_admin),
                0
            ),
            Permission::Deny(Denied::SystemOnly),
            "{want}: a tenant-home principal is refused"
        );
    }
}

/// (S4.20 P4a; SEAM-25 §3.17 and §3.25) The four credit-note and payment-record actions,
/// `mgmt:tenants.billing.{credit_notes,payment_records}.{create,get}`, are `mgmt:` + the operation names SEAM-17's
/// route registry gives `POST /v1/tenants/{tenant_id}/billing/credit-notes`, `GET .../credit-notes/{credit_note_id}`,
/// `POST .../billing/payment-records` and `GET .../payment-records/{payment_record_id}` (read from the registry file,
/// never copied from the catalogue), in both catalogue files with the S3 key revoke's fields, held by
/// `system.super-admin` alone and outside the system root's implicit set. ALLOW: a system-home principal with an Active
/// System-scope `system.super-admin` binding is allowed each through `rbac::system_permission`, on that binding. DENY:
/// the same principal with a `system.read-only` or `system.infrastructure-admin` binding, or with none (the system root
/// included), is `NotPermitted`; a tenant-home principal (its tenant's root) holding the super-admin binding is
/// `SystemOnly` (INV-AUZ-17).
#[test]
fn s420p4a_credit_note_and_payment_actions_are_registry_operations_held_by_super_admin_only() {
    use nv_stx_auth::rbac::{
        Denied, Grounds, HeldBinding, Permission, ResourceScope, system_permission,
    };
    use nv_stx_types::id::{PrincipalId, RoleBindingId, TenantId};
    use nv_stx_types::principal::PrincipalHome;
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/openapi/route-registry.v1.json");
    let registry: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let routes = registry["routes"].as_array().unwrap();
    let actions = load("actions.v1.json");
    let rows = actions["actions"].as_array().unwrap();
    let roles = load("roles-builtin.v1.json");
    let mut revoke = rows
        .iter()
        .find(|r| r["id"] == catalogue::ACTION_TENANTS_USERS_S3_CREDENTIALS_REVOKE)
        .unwrap()
        .clone();
    revoke.as_object_mut().unwrap().remove("id");
    let revoke_rust =
        catalogue::action(catalogue::ACTION_TENANTS_USERS_S3_CREDENTIALS_REVOKE).unwrap();
    let principal = PrincipalId::from_bytes([0x5D; 16]).unwrap();
    let tenant = TenantId::from_bytes([0x63; 16]).unwrap();
    let bind = |n: u8, role: [u8; 16]| HeldBinding {
        binding: RoleBindingId::from_bytes([n; 16]).unwrap(),
        principal,
        role: RoleId::from_bytes(role).unwrap(),
        scope: ResourceScope::System,
        conditions: Vec::new(),
        active: true,
        not_after_ns: None,
    };
    let super_admin = bind(0x74, catalogue::ROLE_SYSTEM_SUPER_ADMIN);
    let read_only = bind(0x75, catalogue::ROLE_SYSTEM_READ_ONLY);
    let infra = bind(0x76, catalogue::ROLE_SYSTEM_INFRASTRUCTURE_ADMIN);
    for (method, path, constant) in [
        (
            "POST",
            "/v1/tenants/{tenant_id}/billing/credit-notes",
            catalogue::ACTION_TENANTS_BILLING_CREDIT_NOTES_CREATE,
        ),
        (
            "GET",
            "/v1/tenants/{tenant_id}/billing/credit-notes/{credit_note_id}",
            catalogue::ACTION_TENANTS_BILLING_CREDIT_NOTES_GET,
        ),
        (
            "POST",
            "/v1/tenants/{tenant_id}/billing/payment-records",
            catalogue::ACTION_TENANTS_BILLING_PAYMENT_RECORDS_CREATE,
        ),
        (
            "GET",
            "/v1/tenants/{tenant_id}/billing/payment-records/{payment_record_id}",
            catalogue::ACTION_TENANTS_BILLING_PAYMENT_RECORDS_GET,
        ),
    ] {
        let row = routes
            .iter()
            .find(|r| r["method"] == method && r["path_template"] == path)
            .expect("the route is in the registry");
        let want = format!("mgmt:{}", row["operation"].as_str().unwrap());
        assert_eq!(constant, want);
        assert_eq!(row["action"]["fixed"], want.as_str());
        assert_eq!(row["authorities"], serde_json::json!(["cluster"]), "{want}");
        assert_eq!(row["roles"], serde_json::json!([]), "{want}");
        assert_eq!(row["feature"], "API-B25", "{want}");
        let rust = catalogue::action(&want).expect("in the Rust catalogue");
        assert_eq!(
            (
                rust.scope_kind,
                rust.system_only,
                rust.requires_reason,
                rust.min_assurance,
                rust.separation_of_duties,
                rust.data_access
            ),
            (
                revoke_rust.scope_kind,
                revoke_rust.system_only,
                revoke_rust.requires_reason,
                revoke_rust.min_assurance,
                revoke_rust.separation_of_duties,
                revoke_rust.data_access
            ),
            "{want}"
        );
        let mut j = rows
            .iter()
            .find(|r| r["id"] == want.as_str())
            .expect("in actions.v1.json")
            .clone();
        j.as_object_mut().unwrap().remove("id");
        assert_eq!(j, revoke, "{want}: every field but the id is the revoke's");
        let holders: Vec<&str> = catalogue::BUILTIN_ROLES
            .iter()
            .filter(|r| r.allows(&want))
            .map(|r| r.name)
            .collect();
        assert_eq!(holders, ["system.super-admin"], "{want}");
        let json_holders: Vec<&str> = roles["roles"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| {
                r["actions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|x| x == want.as_str())
            })
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        assert_eq!(json_holders, ["system.super-admin"], "{want}");
        assert!(
            !nv_stx_auth::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS.contains(&want.as_str()),
            "{want}: the system root's implicit set does not hold it"
        );
        let action: ActionId = want.parse().unwrap();
        // ALLOW: the super administrator, on its binding
        assert_eq!(
            system_permission(
                principal,
                PrincipalHome::System,
                false,
                &action,
                std::slice::from_ref(&super_admin),
                0
            ),
            Permission::Allow(Grounds::Binding(super_admin.binding)),
            "{want}: super-admin is allowed"
        );
        // DENY: system.read-only, system.infrastructure-admin, no binding (the system root included)
        for (label, held) in [
            ("system.read-only", vec![read_only.clone()]),
            ("system.infrastructure-admin", vec![infra.clone()]),
            ("no binding", Vec::new()),
        ] {
            for system_root in [false, true] {
                assert_eq!(
                    system_permission(
                        principal,
                        PrincipalHome::System,
                        system_root,
                        &action,
                        &held,
                        0
                    ),
                    Permission::Deny(Denied::NotPermitted),
                    "{want}: {label} is refused (root {system_root})"
                );
            }
        }
        // DENY: a tenant-home principal, its tenant's root, even holding the super-admin binding
        assert_eq!(
            system_permission(
                principal,
                PrincipalHome::Tenant(tenant),
                true,
                &action,
                std::slice::from_ref(&super_admin),
                0
            ),
            Permission::Deny(Denied::SystemOnly),
            "{want}: a tenant-home principal is refused"
        );
    }
}

/// (S4.22 task 2 slices 2-3) the namespace metrics read, `mgmt:` + the SEAM-17 operation of `GET
/// /v1/namespaces/{namespace_id}/observability/metrics` (spelled here from the operation name): the racks read's row
/// fields in both files; held by `namespace.admin` alone (ALLOW), never by `namespace.key-admin` or a system role (DENY).
#[test]
fn the_namespace_metrics_row_is_the_racks_reads_twin_and_only_namespace_admin_holds_it() {
    const RACKS: &str = "mgmt:namespaces.observability.racks.read";
    let metrics = format!("mgmt:{}", "namespaces.observability.metrics.get");
    let actions = load("actions.v1.json");
    let rows = actions["actions"].as_array().unwrap();
    let row_of = |id: &str| rows.iter().find(|r| r["id"] == id).unwrap().clone();
    let mut row = row_of(&metrics);
    let mut racks = row_of(RACKS);
    row.as_object_mut().unwrap().remove("id");
    racks.as_object_mut().unwrap().remove("id");
    assert_eq!(row, racks, "every field but the id is the racks read's");
    let rust = catalogue::action(&metrics).unwrap();
    assert_eq!(rust.id, catalogue::ACTION_NAMESPACE_METRICS_GET);
    let racks_rust = catalogue::action(RACKS).unwrap();
    assert_eq!(
        (
            rust.scope_kind,
            rust.system_only,
            rust.requires_reason,
            rust.min_assurance,
            rust.separation_of_duties,
            rust.data_access
        ),
        (
            racks_rust.scope_kind,
            racks_rust.system_only,
            racks_rust.requires_reason,
            racks_rust.min_assurance,
            racks_rust.separation_of_duties,
            racks_rust.data_access
        )
    );
    let id: ActionId = metrics.parse().unwrap();
    assert_eq!(id.plane(), "mgmt");
    let holders: Vec<&str> = catalogue::BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(&metrics))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["namespace.admin"]);
    let roles = load("roles-builtin.v1.json");
    let json_holders: Vec<&str> = roles["roles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| {
            r["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a == metrics.as_str())
        })
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(json_holders, ["namespace.admin"]);
}

/// S3.6 task 1 (SEAM-14 owner nv-stx7's condition 2). ALLOW: the two tenant installation reads, spelled here from their
/// SEAM-17 operation names, are Tenant-scope, non-system-only rows of both catalogues and the tenant root holds each
/// implicitly. DENY: the set is closed and matched exactly (the create's action, the system root's read, an unknown
/// action, a prefix and a case variant are not held), and no built-in role, in Rust or JSON, holds either.
#[test]
fn s36_the_tenant_root_holds_exactly_the_installation_reads_and_no_role_does() {
    let reads = [
        format!("mgmt:{}", "tenants.plugin_installations.get"),
        format!("mgmt:{}", "tenants.plugin_installations.list"),
    ];
    let actions = load("actions.v1.json");
    let roles = load("roles-builtin.v1.json");
    for id in &reads {
        let row = actions["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id.as_str())
            .expect("the read is in actions.v1.json");
        assert_eq!(row["scope_kind"], "tenant", "{id}");
        assert_eq!(row["system_only"], false, "{id}");
        let rust = catalogue::action(id).expect("the read is in the Rust catalogue");
        assert_eq!(rust.scope_kind, catalogue::ScopeKind::Tenant);
        assert!(!rust.system_only && !rust.data_access && !rust.requires_reason);
        assert!(catalogue::tenant_root_holds(id), "{id}");
        assert!(
            catalogue::BUILTIN_ROLES.iter().all(|r| !r.allows(id)),
            "{id} is held by no role"
        );
        assert!(
            roles["roles"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["actions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|a| a != id.as_str())),
            "{id} is held by no JSON role"
        );
    }
    // (S4.19 task 1) the set is these two, the tenant reads, (slice 2) the namespace bucket reads, (slice 3) the
    // tenant user reads and (slice 4) the namespace reads, exactly (pinned by name in the S4.19 tests below)
    assert_eq!(catalogue::TENANT_ROOT_IMPLICIT_ACTIONS.len(), 10);
    for not in [
        "mgmt:tenants.plugin_installations.create",
        "mgmt:system.ingress_groups.read",
        "mgmt:namespaces.security_profile.update",
        "mgmt:tenants.plugin_installations",
        "mgmt:tenants.plugin_installations.get.x",
        "mgmt:Tenants.plugin_installations.get",
        "",
    ] {
        assert!(!catalogue::tenant_root_holds(not), "{not}");
    }
}

/// S4.19 task 1 (SEAM-14 owner nv-stx7's conditions 2 and 5). ALLOW: the two tenant reads, spelled here from their
/// SEAM-17 operation names, are Tenant-scope, non-system-only rows of both catalogues, and the tenant root holds each
/// implicitly; its closed set is exactly the S3.6 reads and these. DENY: neighbours (`tenants.limits.get`, a prefix, a
/// case variant, a create) are not held; and no system principal holds them without a binding, the system root
/// included. (S4.19 T1 slice 5, SEAM-14 §3.22, nv-stx7's yes of 18 November 2026: a deliberate change of this test's
/// role half, not a weakening) exactly two built-in roles, in Rust and in JSON, hold each: `system.super-admin` and
/// `system.read-only`; no other role does.
#[test]
fn s419_t1_the_tenant_root_holds_exactly_the_tenant_reads_and_only_two_system_roles_do() {
    use nv_stx_auth::rbac::{Permission, system_permission};
    use nv_stx_types::id::PrincipalId;
    use nv_stx_types::principal::PrincipalHome;
    let reads = [
        format!("mgmt:{}", "tenants.get"),
        format!("mgmt:{}", "tenants.list"),
    ];
    let actions = load("actions.v1.json");
    let roles = load("roles-builtin.v1.json");
    for id in &reads {
        let row = actions["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id.as_str())
            .expect("the read is in actions.v1.json");
        assert_eq!(row["scope_kind"], "tenant", "{id}");
        assert_eq!(row["system_only"], false, "{id}");
        let rust = catalogue::action(id).expect("the read is in the Rust catalogue");
        assert_eq!(rust.scope_kind, catalogue::ScopeKind::Tenant);
        assert!(!rust.system_only && !rust.data_access && !rust.requires_reason);
        assert!(catalogue::tenant_root_holds(id), "{id}");
        let mut holders: Vec<&str> = catalogue::BUILTIN_ROLES
            .iter()
            .filter(|r| r.allows(id))
            .map(|r| r.name)
            .collect();
        holders.sort_unstable();
        assert_eq!(
            holders,
            ["system.read-only", "system.super-admin"],
            "{id}: exactly the two system roles"
        );
        let mut json_holders: Vec<&str> = roles["roles"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| {
                r["actions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|a| a == id.as_str())
            })
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        json_holders.sort_unstable();
        assert_eq!(json_holders, holders, "{id}: the JSON roles agree");
        let action: ActionId = id.parse().unwrap();
        let root = PrincipalId::from_bytes([0x5A; 16]).unwrap();
        for system_root in [true, false] {
            assert!(
                matches!(
                    system_permission(root, PrincipalHome::System, system_root, &action, &[], 0),
                    Permission::Deny(_)
                ),
                "{id}: no system principal holds it (root {system_root})"
            );
        }
    }
    let mut set: Vec<&str> = catalogue::TENANT_ROOT_IMPLICIT_ACTIONS.to_vec();
    set.sort_unstable();
    // (S4.19 task 1 slice 2) plus the namespace bucket reads, (slice 3) the tenant user reads and (slice 4) the
    // namespace reads
    assert_eq!(
        set,
        [
            "mgmt:namespaces.buckets.get",
            "mgmt:namespaces.buckets.list",
            "mgmt:namespaces.get",
            "mgmt:tenants.get",
            "mgmt:tenants.list",
            "mgmt:tenants.namespaces.list",
            "mgmt:tenants.plugin_installations.get",
            "mgmt:tenants.plugin_installations.list",
            "mgmt:tenants.users.get",
            "mgmt:tenants.users.list",
        ]
    );
    for not in [
        "mgmt:tenants.limits.get",
        "mgmt:tenants.create",
        "mgmt:tenants",
        "mgmt:tenants.get.x",
        "mgmt:Tenants.get",
        "mgmt:tenants.LIST",
    ] {
        assert!(!catalogue::tenant_root_holds(not), "{not}");
    }
}

/// S4.19 task 1 slice 2 (SEAM-14 owner nv-stx7's conditions 2 and 5, one level down). ALLOW: the two namespace bucket
/// reads, spelled here from their SEAM-17 operation names, are Tenant-scope, non-system-only, non-data-access rows of
/// both catalogues, and the tenant root holds each implicitly; its closed set is exactly six reads (S3.6's two, the
/// tenant reads and these). DENY: no built-in role, in Rust or JSON, holds either; neighbours (the namespace usage
/// read, a bucket create, a prefix, a case variant) are not held; and no system principal holds them today, the system
/// root included, so a system caller's evaluate is the system deny.
#[test]
fn s419_t1b_the_tenant_root_holds_exactly_six_reads_and_no_role_or_system_caller_holds_the_bucket_reads()
 {
    use nv_stx_auth::rbac::{Permission, system_permission};
    use nv_stx_types::id::PrincipalId;
    use nv_stx_types::principal::PrincipalHome;
    let reads = [
        format!("mgmt:{}", "namespaces.buckets.get"),
        format!("mgmt:{}", "namespaces.buckets.list"),
    ];
    let actions = load("actions.v1.json");
    let roles = load("roles-builtin.v1.json");
    for id in &reads {
        let row = actions["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id.as_str())
            .expect("the read is in actions.v1.json");
        assert_eq!(row["scope_kind"], "tenant", "{id}");
        assert_eq!(row["system_only"], false, "{id}");
        assert_eq!(row["data_access"], false, "{id}");
        let rust = catalogue::action(id).expect("the read is in the Rust catalogue");
        assert_eq!(rust.scope_kind, catalogue::ScopeKind::Tenant);
        assert!(!rust.system_only && !rust.data_access && !rust.requires_reason);
        assert!(catalogue::tenant_root_holds(id), "{id}");
        assert!(
            catalogue::BUILTIN_ROLES.iter().all(|r| !r.allows(id)),
            "{id} is held by no role"
        );
        assert!(
            roles["roles"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["actions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|a| a != id.as_str())),
            "{id} is held by no JSON role"
        );
        let action: ActionId = id.parse().unwrap();
        let root = PrincipalId::from_bytes([0x5A; 16]).unwrap();
        for system_root in [true, false] {
            assert!(
                matches!(
                    system_permission(root, PrincipalHome::System, system_root, &action, &[], 0),
                    Permission::Deny(_)
                ),
                "{id}: no system principal holds it (root {system_root})"
            );
        }
    }
    // (S4.19 task 1 slice 3) eight since the tenant user reads, and (slice 4) ten since the namespace reads (pinned by
    // name in the slice 3 and 4 tests below)
    assert_eq!(catalogue::TENANT_ROOT_IMPLICIT_ACTIONS.len(), 10);
    for held in [
        "mgmt:tenants.plugin_installations.get",
        "mgmt:tenants.plugin_installations.list",
        "mgmt:tenants.get",
        "mgmt:tenants.list",
        "mgmt:namespaces.buckets.get",
        "mgmt:namespaces.buckets.list",
    ] {
        assert!(catalogue::tenant_root_holds(held), "{held}");
    }
    for not in [
        "mgmt:namespaces.usage.get",
        "mgmt:namespaces.buckets.create",
        "mgmt:namespaces.buckets",
        "mgmt:namespaces.buckets.get.x",
        "mgmt:Namespaces.buckets.get",
        "mgmt:namespaces.buckets.LIST",
    ] {
        assert!(!catalogue::tenant_root_holds(not), "{not}");
    }
}

/// S4.19 task 1 slice 3 (SEAM-14 owner nv-stx7's yes of 18 November 2026). ALLOW: the two tenant user reads, spelled here
/// from their SEAM-17 operation names, are Tenant-scope, non-system-only, non-data-access rows of both catalogues, and
/// the tenant root holds each implicitly; its closed set is exactly the eight reads, named here. DENY: no built-in role,
/// in Rust or JSON, holds either; neighbours (a user create, the credentials and sessions sub-resources, a prefix, a
/// case variant) are not held; and no system principal holds them today, the system root included.
#[test]
fn s419_t1c_the_tenant_root_holds_exactly_eight_reads_and_no_role_or_system_caller_holds_the_user_reads()
 {
    use nv_stx_auth::rbac::{Permission, system_permission};
    use nv_stx_types::id::PrincipalId;
    use nv_stx_types::principal::PrincipalHome;
    let reads = [
        format!("mgmt:{}", "tenants.users.get"),
        format!("mgmt:{}", "tenants.users.list"),
    ];
    let actions = load("actions.v1.json");
    let roles = load("roles-builtin.v1.json");
    for id in &reads {
        let row = actions["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id.as_str())
            .expect("the read is in actions.v1.json");
        assert_eq!(row["scope_kind"], "tenant", "{id}");
        assert_eq!(row["system_only"], false, "{id}");
        assert_eq!(row["data_access"], false, "{id}");
        let rust = catalogue::action(id).expect("the read is in the Rust catalogue");
        assert_eq!(rust.scope_kind, catalogue::ScopeKind::Tenant);
        assert!(!rust.system_only && !rust.data_access && !rust.requires_reason);
        assert!(catalogue::tenant_root_holds(id), "{id}");
        assert!(
            catalogue::BUILTIN_ROLES.iter().all(|r| !r.allows(id)),
            "{id} is held by no role"
        );
        assert!(
            roles["roles"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["actions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|a| a != id.as_str())),
            "{id} is held by no JSON role"
        );
        let action: ActionId = id.parse().unwrap();
        let root = PrincipalId::from_bytes([0x5A; 16]).unwrap();
        for system_root in [true, false] {
            assert!(
                matches!(
                    system_permission(root, PrincipalHome::System, system_root, &action, &[], 0),
                    Permission::Deny(_)
                ),
                "{id}: no system principal holds it (root {system_root})"
            );
        }
    }
    let mut set: Vec<&str> = catalogue::TENANT_ROOT_IMPLICIT_ACTIONS.to_vec();
    set.sort_unstable();
    // (S4.19 task 1 slice 4) ten since the namespace reads
    assert_eq!(
        set,
        [
            "mgmt:namespaces.buckets.get",
            "mgmt:namespaces.buckets.list",
            "mgmt:namespaces.get",
            "mgmt:tenants.get",
            "mgmt:tenants.list",
            "mgmt:tenants.namespaces.list",
            "mgmt:tenants.plugin_installations.get",
            "mgmt:tenants.plugin_installations.list",
            "mgmt:tenants.users.get",
            "mgmt:tenants.users.list",
        ]
    );
    for not in [
        "mgmt:tenants.users.create",
        "mgmt:tenants.users.credentials.list",
        "mgmt:tenants.users.sessions.list",
        "mgmt:tenants.users",
        "mgmt:tenants.users.get.x",
        "mgmt:Tenants.users.get",
        "mgmt:tenants.users.LIST",
    ] {
        assert!(!catalogue::tenant_root_holds(not), "{not}");
    }
}

/// S4.19 task 1 slice 4 (SEAM-14 owner nv-stx7's yes of 18 November 2026, conditions 3, 5 and 6). ALLOW: the two
/// namespace reads, spelled here from their SEAM-17 operation names, are Tenant-scope, non-system-only, non-data-access
/// rows of both catalogues, and the tenant root holds each implicitly; its closed set is exactly ten reads, named here.
/// DENY: (S4.19 T1 slice 6, condition 5) no built-in role but `system.super-admin` and `system.read-only`, in Rust or
/// JSON, holds either; neighbours (a namespace create, its config, limits and usage,
/// a prefix, a case variant) are not held; no system principal holds them without a binding, the system root included; and
/// (condition 3) a non-root of the tenant holding a binding to EVERY built-in role, at the tenant and at the
/// namespace, is still refused either action by `effective_permission` (custom roles only narrow the built-in sets, so
/// no role can name them).
#[test]
fn s419_t1d_the_tenant_root_holds_exactly_ten_reads_and_no_role_binding_or_system_caller_holds_the_namespace_reads()
 {
    use nv_stx_auth::rbac::{
        AuthzTarget, Denied, HeldBinding, Permission, PrincipalView, ResourceScope,
        effective_permission, system_permission,
    };
    use nv_stx_types::id::{NamespaceId, PrincipalId, RoleBindingId, TenantId};
    use nv_stx_types::principal::PrincipalHome;
    let reads = [
        format!("mgmt:{}", "tenants.namespaces.list"),
        format!("mgmt:{}", "namespaces.get"),
    ];
    let actions = load("actions.v1.json");
    let roles = load("roles-builtin.v1.json");
    let tenant = TenantId::from_bytes([0x61; 16]).unwrap();
    let namespace = NamespaceId::from_bytes([0x81; 16]).unwrap();
    let member = PrincipalId::from_bytes([0x50; 16]).unwrap();
    // one binding per built-in role, at the tenant and at the namespace, every one the member's own and Active
    let bindings: Vec<HeldBinding> = catalogue::BUILTIN_ROLES
        .iter()
        .enumerate()
        .flat_map(|(i, r)| {
            [
                ResourceScope::Tenant(tenant),
                ResourceScope::Namespace(tenant, namespace),
            ]
            .into_iter()
            .enumerate()
            .map(move |(j, scope)| HeldBinding {
                binding: RoleBindingId::from_bytes([u8::try_from(i * 2 + j + 1).unwrap(); 16])
                    .unwrap(),
                principal: member,
                role: RoleId::from_bytes(r.id).unwrap(),
                scope,
                conditions: Vec::new(),
                active: true,
                not_after_ns: None,
            })
        })
        .collect();
    assert_eq!(bindings.len(), catalogue::BUILTIN_ROLES.len() * 2);
    for id in &reads {
        let row = actions["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id.as_str())
            .expect("the read is in actions.v1.json");
        assert_eq!(row["scope_kind"], "tenant", "{id}");
        assert_eq!(row["system_only"], false, "{id}");
        assert_eq!(row["data_access"], false, "{id}");
        let rust = catalogue::action(id).expect("the read is in the Rust catalogue");
        assert_eq!(rust.scope_kind, catalogue::ScopeKind::Tenant);
        assert!(!rust.system_only && !rust.data_access && !rust.requires_reason);
        assert!(catalogue::tenant_root_holds(id), "{id}");
        // (S4.19 T1 slice 6, SEAM-14 §3.22, nv-stx7's yes of 18 November 2026, condition 5: a deliberate change of this
        // test's role half, not a weakening) exactly the two System roles hold each, in Rust and in JSON; no other role
        let mut holders: Vec<&str> = catalogue::BUILTIN_ROLES
            .iter()
            .filter(|r| r.allows(id))
            .map(|r| r.name)
            .collect();
        holders.sort_unstable();
        assert_eq!(
            holders,
            ["system.read-only", "system.super-admin"],
            "{id}: exactly the two system roles"
        );
        let mut json_holders: Vec<&str> = roles["roles"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| {
                r["actions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|a| a == id.as_str())
            })
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        json_holders.sort_unstable();
        assert_eq!(json_holders, holders, "{id}: the JSON roles agree");
        let action: ActionId = id.parse().unwrap();
        let root = PrincipalId::from_bytes([0x5A; 16]).unwrap();
        for system_root in [true, false] {
            assert!(
                matches!(
                    system_permission(root, PrincipalHome::System, system_root, &action, &[], 0),
                    Permission::Deny(_)
                ),
                "{id}: no system principal holds it (root {system_root})"
            );
        }
        // condition 3: every role, bound at the tenant and the namespace, still grants a non-root nothing here
        let view = PrincipalView {
            id: member,
            home: PrincipalHome::Tenant(tenant),
            active: true,
            assurance: 3,
            active_tenant_root_of: None,
        };
        let target = AuthzTarget {
            action,
            tenant,
            namespace,
            reason_given: true,
        };
        assert_eq!(
            effective_permission(&view, &target, &bindings, 1),
            Permission::Deny(Denied::NotPermitted),
            "{id}: a binding to any role grants a non-root nothing"
        );
    }
    let mut set: Vec<&str> = catalogue::TENANT_ROOT_IMPLICIT_ACTIONS.to_vec();
    set.sort_unstable();
    assert_eq!(
        set,
        [
            "mgmt:namespaces.buckets.get",
            "mgmt:namespaces.buckets.list",
            "mgmt:namespaces.get",
            "mgmt:tenants.get",
            "mgmt:tenants.list",
            "mgmt:tenants.namespaces.list",
            "mgmt:tenants.plugin_installations.get",
            "mgmt:tenants.plugin_installations.list",
            "mgmt:tenants.users.get",
            "mgmt:tenants.users.list",
        ]
    );
    for not in [
        "mgmt:tenants.namespaces.create",
        "mgmt:namespaces.create",
        "mgmt:namespaces.config.get",
        "mgmt:namespaces.limits.get",
        "mgmt:namespaces.usage.get",
        "mgmt:tenants.namespaces",
        "mgmt:namespaces",
        "mgmt:namespaces.get.x",
        "mgmt:Namespaces.get",
        "mgmt:tenants.namespaces.LIST",
    ] {
        assert!(!catalogue::tenant_root_holds(not), "{not}");
    }
}

/// (S4.10 P2 (b)) `mgmt:tenants.users.credential_resets.create` is `mgmt:` + the operation SEAM-17's route registry gives
/// `POST /v1/tenants/{tenant_id}/users/{user_id}/credential-resets` (read from the registry file), in both catalogue
/// files with the user create's fields. ALLOW: `system.super-admin` holds it. DENY: no other built-in role does, in
/// either file, and the system root's closed implicit set does not name it.
#[test]
fn p2b_the_credential_reset_action_is_the_registry_operation_and_only_super_admin_holds_it() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/openapi/route-registry.v1.json");
    let registry: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let row = registry["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| {
            r["method"] == "POST"
                && r["path_template"] == "/v1/tenants/{tenant_id}/users/{user_id}/credential-resets"
        })
        .expect("the route is in the registry");
    let want = format!("mgmt:{}", row["operation"].as_str().unwrap());
    assert_eq!(
        catalogue::ACTION_TENANTS_USERS_CREDENTIAL_RESETS_CREATE,
        want
    );
    assert_eq!(row["action"]["fixed"], want.as_str());
    let json = load("actions.v1.json");
    let rows = json["actions"].as_array().unwrap();
    let field = |id: &str| {
        let mut r = rows.iter().find(|r| r["id"] == id).expect(id).clone();
        r.as_object_mut().unwrap().remove("id");
        r
    };
    assert_eq!(field(&want), field(catalogue::ACTION_TENANTS_USERS_CREATE));
    let holders: Vec<&str> = catalogue::BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(&want))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["system.super-admin"]);
    let roles = load("roles-builtin.v1.json");
    let json_holders: Vec<&str> = roles["roles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| {
            r["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a == want.as_str())
        })
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(json_holders, ["system.super-admin"]);
    assert!(!nv_stx_auth::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS.contains(&want.as_str()));
}
