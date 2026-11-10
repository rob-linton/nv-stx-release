//! Node-local accounts (S0.7 WP-M0-07 task 7; SEAM-14 §3.19 node roles): `GET /v1/system/accounts`,
//! `POST /v1/system/accounts` and `POST /v1/system/accounts/{principal_id}/disable`, all node.admin's. A node
//! administrator grants only `node.operator` and `node.read-only`. A view never carries a verifier or a password.

use serde::{Deserialize, Serialize};

use crate::auth::Secret;

/// `GET` (`system.accounts.list`) and `POST` (`system.accounts.create`).
pub const ACCOUNTS_PATH: &str = "/v1/system/accounts";

/// `POST /v1/system/accounts/{principal_id}/disable` (`system.accounts.disable`).
pub fn disable_path(principal_id: &str) -> String {
    format!("{ACCOUNTS_PATH}/{principal_id}/disable")
}

/// `POST /v1/system/accounts` body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountCreateRequest {
    /// The login (SEAM-14 §3.3 grammar).
    pub login: String,
    /// The initial password (the new-password rule, §3.4); travels only in the body and is never printed.
    pub password: Secret,
    /// One or both of `node.operator` and `node.read-only`.
    pub roles: Vec<String>,
}

/// One account as the API shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountView {
    /// SEAM-02 `PrincipalId` text form (`pr_...`).
    pub principal_id: String,
    /// The login.
    pub login: String,
    /// Its node roles, ascending.
    pub roles: Vec<String>,
    /// `active`, `disabled` or `revoked`.
    pub state: String,
    /// Its credential generation, decimal text.
    pub credential_generation: String,
}

/// `GET /v1/system/accounts` body: every account of the node realm, by login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountList {
    /// The accounts.
    pub accounts: Vec<AccountView>,
}
