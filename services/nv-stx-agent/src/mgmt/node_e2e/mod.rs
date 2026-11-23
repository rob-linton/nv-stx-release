//! S2.19 slice 8: the node real stack. The shipping `nv-stxctl` runs against `agent.mgmt` served in process over real
//! TLS ([`stack_tests::NodeStack`], once per test binary), for the 12 system and 9 node verbs (plan
//! `PLANS/implementation/notes/S2.19-agent-cli.md` §1.3, §3 "Node authority", D9: one test binary).
//!
//! - **Cases are rows** ([`SYSTEM`], [`NODE`]): the verb's argv, who runs it, and ALLOW or DENY with the error kind. A
//!   later slice adds rows, not functions.
//! - **ALLOW**: exit 0, and the envelope's `result` equals the body the test's own pinned client gets for the same
//!   request ([`stack::NodeStack::ask`]; method and path from the operation's registry row, never the CLI's builders),
//!   `operation` names the row's operation, and `http_status` is the oracle's. Some ALLOWs cannot ask the same request
//!   after the CLI's ([`Oracle`]): the declarative `system observability apply` ([`run_declarative`]) and `plugins
//!   uploads delete` ([`run_gone`]) (plan slice 15 part (i)), and the staging `plugins upload` and `plugins import-dir`
//!   ([`staging_allow`], part (ii)).
//! - **DENY**: the exit code `schemas/errors/cli-exit-codes.v1.toml` gives the kind ([`stack::exit_for`]), `error.kind`
//!   is that kind, and `error.problem` is the problem the oracle gets for the same request with the same credential
//!   (request ID aside).
//! - **Which denies** ([`every_verb_has_the_cases_its_route_spec_requires`], from `RouteSpec`): every `agent.mgmt` row
//!   but the login needs a session (SEAM-17 OD-MGT-27), so every verb has an unauthenticated case (a token the node
//!   never issued, 401, exit 3); a row with `roles` also has a permission case (403, exit 4) for a caller holding none
//!   of them. None of the 21 operations is unauthenticated, so no verb lacks a protected case. `local.node.claim` is
//!   `LocalOnly` with no roles: its gate is the socket peer's uid, driven over the local socket
//!   ([`node_claim_allow_and_deny_over_the_local_socket`]).
//! - **S2.19 plan slice 15** (the backfill) adds the [`ACCOUNTS`], [`OBSERVABILITY`], [`DIAGNOSTICS`] and [`UPLOADS`]
//!   tables and the other `agent.mgmt.local` verbs ([`local_verbs_allow_and_deny_over_the_local_socket`]). An operation
//!   whose ALLOW needs a state this stack cannot reach has its DENY rows only and an [`OWED_ALLOW`] entry naming why.
//!   The local-socket verbs are [`LOCAL_VERBS`] (`agent.mgmt.local`, `agent.recovery.local` and `agent.admin.local`,
//!   driven by the socket tests), each with its ALLOW driven or owed; a verb with no row at all (the S3-served
//!   destination grants, identity mappings and folder security) is an [`OWED_VERBS`] entry: why it is owed, or (the
//!   nine S3-served verbs, XO ruling (D) of 22 November 2026) the tier-B scenario that holds its rows and that
//!   scenario's counted run ([`Owed::Elsewhere`]): its PLANNED register row until the run lands, then its passing run
//!   record under `evidence/runs/`, each checked against the tree.
//!   [`every_backfill_verb_has_rows_or_an_owed_entry`] holds all of it to the shipping CLI's own command table
//!   (`nv-stxctl schema`): a typed verb of these families with neither rows nor an owed entry fails it.
//! - **Part (ii)** adds signed generic-host packages built at test time with ephemeral keys ([`nvx_fixture`]), which
//!   the stack's trust policy lists: the ALLOW rows of `plugins upload`, `plugins staged show` and `plugins import-dir`
//!   ([`UPLOADS`]; the staging ones [`Oracle::Staging`], oracle [`staging_allow`]), and their DENY: a package signed by
//!   an unlisted key, by another key under the listed key ID, or changed after signing is refused through the same CLI
//!   and route, and nothing is staged ([`untrusted_or_tampered_packages_are_refused_through_the_real_stack`]).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

// a `*_tests.rs` file: the EX-D0-07 exec-site scanner skips test files, and this one runs cargo and nv-stxctl
mod stack_tests;
use stack_tests as stack;
// S2.19 plan slice 15 part (ii): the signed generic-host packages, built at test time with ephemeral keys
mod nvx_fixture;

use std::sync::Arc;

use nv_stx_mgmt_api::route::{ROUTES, RouteClass, RouteSpec};
use serde_json::{Value, json};

pub(crate) use stack::build_bin;
use stack::{NodeStack, PW, TRUST_GENERATION, Who, exit_for};

/// The `Idempotency-Key` every `trust update` row sends (the oracle replays it: the stored answer is the oracle body).
const TRUST_KEY: &str = "ik_nodee2etrustupdate000001";
/// The `--if-match` of `trust update`: the generation in force when the stack starts.
const TRUST_IF_MATCH: &str = "5";

/// S2.19 plan slice 15: `accounts create`'s key (the oracle replays it with the same body: the stored answer is the
/// oracle body) and the login it creates.
const ACCOUNT_KEY: &str = "ik_nodee2eaccountcreate0001";
const ACCOUNT_LOGIN: &str = "backfill1";
/// `accounts disable`'s key (the oracle's identical request finds the account already disabled: its unchanged view).
const DISABLE_KEY: &str = "ik_nodee2eaccountdisable001";
/// `system observability apply`'s key (its rows are DENY rows: nothing is stored under it).
const SINKS_KEY: &str = "ik_nodee2eobservability0001";
/// The key the oracle's reservation carries on the `plugins upload` DENY rows (refused before it is read).
const UPLOAD_KEY: &str = "ik_nodee2euploaddeny0000001";
/// A well-formed artifact digest nothing staged (`sha256:` + SHA-256 of `x`).
const STAGED_DIGEST: &str =
    "sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";

/// How an ALLOW row's oracle is asked (S2.19 plan slice 15 part (i) adds the two that are not the same request).
#[derive(Clone, Copy, Debug)]
enum Oracle {
    /// The same request, after the CLI's: `result` is its body ([`run_case`]).
    Same,
    /// A declarative write: read, the CLI's write, the identical write replayed, read back, and a re-apply that
    /// changes nothing ([`run_declarative`]).
    Declarative,
    /// A delete: a fresh session the oracle sees before, gone after, a twin session the oracle deletes itself for the
    /// status and body, and the shared session untouched ([`run_gone`]).
    Gone,
    /// A staging command (`plugins upload`, `plugins import-dir`; part (ii)): each package's session, found by
    /// replaying its reservation, is production-verified and its digest staged ([`staging_allow`]).
    Staging,
}

/// What a row expects.
#[derive(Clone, Copy, Debug)]
enum Expect {
    /// Exit 0, and `result` as the oracle says.
    Allow(Oracle),
    /// Refused with this error kind.
    Deny(&'static str),
}

/// One row: `argv` after the profile flags, run as `who`. `{op}` is the stack's operation ID, `{policy}` the next
/// trust policy's file.
#[derive(Clone, Copy, Debug)]
struct Case {
    op: &'static str,
    argv: &'static [&'static str],
    who: Who,
    expect: Expect,
}

const fn allow(op: &'static str, argv: &'static [&'static str]) -> Case {
    allow_by(op, argv, Oracle::Same)
}

/// An ALLOW row run as `who` (a row whose roles admit more than `node.admin`).
const fn allow_as(op: &'static str, argv: &'static [&'static str], who: Who) -> Case {
    Case {
        op,
        argv,
        who,
        expect: Expect::Allow(Oracle::Same),
    }
}

/// An ALLOW row of `node.admin` whose oracle is `oracle`.
const fn allow_by(op: &'static str, argv: &'static [&'static str], oracle: Oracle) -> Case {
    Case {
        op,
        argv,
        who: Who::Admin,
        expect: Expect::Allow(oracle),
    }
}

const fn deny(
    op: &'static str,
    argv: &'static [&'static str],
    who: Who,
    kind: &'static str,
) -> Case {
    Case {
        op,
        argv,
        who,
        expect: Expect::Deny(kind),
    }
}

const UNAUTH: &str = "unauthenticated";
const DENIED: &str = "permission_denied";

const HEALTH: &[&str] = &["health", "show"];
const CAPS: &[&str] = &["capabilities", "show"];
const READY: &[&str] = &["readiness", "show"];
const MATRIX: &[&str] = &["api", "matrix"];
const SYS_HEALTH: &[&str] = &["system", "health", "show"];
const FOOTPRINT: &[&str] = &["node", "footprint"];
const CONFIG_SHOW: &[&str] = &["config", "show"];
const CONFIG_EXPORT: &[&str] = &["config", "export"];
const TRUST_SHOW: &[&str] = &["trust", "show"];
/// S2.19 slice 13: the declarative read, the same request as `trust show`.
const TRUST_GET: &[&str] = &["trust", "get"];
const TRUST_UPDATE: &[&str] = &[
    "trust",
    "update",
    "--file",
    "{policy}",
    "--if-match",
    TRUST_IF_MATCH,
    "--idempotency-key",
    TRUST_KEY,
];
const OPS_LIST: &[&str] = &["operations", "list"];
const OPS_SHOW: &[&str] = &["operations", "show", "{op}"];

/// The 12 system verbs (`trust get` is `system.trust.get` again, the declarative read of S2.19 slice 13). Order matters
/// only for `trust`: the `trust show` and `trust get` rows run before the `trust update` ALLOW.
#[rustfmt::skip]
const SYSTEM: &[Case] = &[
    allow("discovery.health.get", HEALTH),
    deny("discovery.health.get", HEALTH, Who::Unknown, UNAUTH),
    allow("discovery.capabilities.get", CAPS),
    deny("discovery.capabilities.get", CAPS, Who::Unknown, UNAUTH),
    allow("discovery.readiness.get", READY),
    deny("discovery.readiness.get", READY, Who::Unknown, UNAUTH),
    allow("discovery.openapi.get", MATRIX),
    deny("discovery.openapi.get", MATRIX, Who::Unknown, UNAUTH),
    allow("discovery.system_health.get", SYS_HEALTH),
    deny("discovery.system_health.get", SYS_HEALTH, Who::Unknown, UNAUTH),
    allow("system.footprint.get", FOOTPRINT),
    deny("system.footprint.get", FOOTPRINT, Who::Unknown, UNAUTH),
    deny("system.footprint.get", FOOTPRINT, Who::Restricted, DENIED),
    deny("system.footprint.get", FOOTPRINT, Who::ReadOnly, DENIED),
    allow("system.config.get", CONFIG_SHOW),
    deny("system.config.get", CONFIG_SHOW, Who::Unknown, UNAUTH),
    deny("system.config.get", CONFIG_SHOW, Who::Restricted, DENIED),
    deny("system.config.get", CONFIG_SHOW, Who::Operator, DENIED),
    allow("system.config.export", CONFIG_EXPORT),
    deny("system.config.export", CONFIG_EXPORT, Who::Unknown, UNAUTH),
    deny("system.config.export", CONFIG_EXPORT, Who::Restricted, DENIED),
    deny("system.config.export", CONFIG_EXPORT, Who::Operator, DENIED),
    allow("system.trust.get", TRUST_SHOW),
    deny("system.trust.get", TRUST_SHOW, Who::Unknown, UNAUTH),
    deny("system.trust.get", TRUST_SHOW, Who::Restricted, DENIED),
    deny("system.trust.get", TRUST_SHOW, Who::Operator, DENIED),
    allow("system.trust.get", TRUST_GET),
    deny("system.trust.get", TRUST_GET, Who::Unknown, UNAUTH),
    deny("system.trust.get", TRUST_GET, Who::Restricted, DENIED),
    deny("system.trust.get", TRUST_GET, Who::Operator, DENIED),
    deny("system.trust.update", TRUST_UPDATE, Who::Unknown, UNAUTH),
    deny("system.trust.update", TRUST_UPDATE, Who::Restricted, DENIED),
    deny("system.trust.update", TRUST_UPDATE, Who::Operator, DENIED),
    allow("system.trust.update", TRUST_UPDATE),
    allow("operations.list", OPS_LIST),
    deny("operations.list", OPS_LIST, Who::Unknown, UNAUTH),
    allow("operations.get", OPS_SHOW),
    deny("operations.get", OPS_SHOW, Who::Unknown, UNAUTH),
    // S6-R15: another principal's operation is the concealed 404, never its record
    deny("operations.get", OPS_SHOW, Who::ReadOnly, "not_found"),
];

const NODE_SHOW: &[&str] = &["node", "show"];
const NODE_ROLES: &[&str] = &["node", "roles"];
const NODE_SERVICES: &[&str] = &["node", "services"];
const NODE_OWNERSHIP: &[&str] = &["node", "ownership", "list"];
const NODE_TOPOLOGY: &[&str] = &["node", "topology", "show"];
const NODE_POLICY: &[&str] = &["node", "resource-policy", "get"];
const NODE_RESERVATIONS: &[&str] = &["node", "reservations", "show"];
const NODE_INVENTORY: &[&str] = &["node", "inventory", "show"];

/// The 8 node verbs on `agent.mgmt` (the ninth, `node claim`, is on the local socket). Rows of node.admin alone are
/// refused to a `node.operator`. No account `system.accounts.create` can make lacks all of node.admin, node.operator and
/// node.read-only (it grants only node.operator and node.read-only), so on those rows the caller holding none is the
/// claim's restricted host-maintenance session.
#[rustfmt::skip]
const NODE: &[Case] = &[
    allow("system.nodes.get", NODE_SHOW),
    deny("system.nodes.get", NODE_SHOW, Who::Unknown, UNAUTH),
    deny("system.nodes.get", NODE_SHOW, Who::Restricted, DENIED),
    allow("system.nodes.roles.list", NODE_ROLES),
    deny("system.nodes.roles.list", NODE_ROLES, Who::Unknown, UNAUTH),
    deny("system.nodes.roles.list", NODE_ROLES, Who::Restricted, DENIED),
    allow("system.nodes.services.list", NODE_SERVICES),
    deny("system.nodes.services.list", NODE_SERVICES, Who::Unknown, UNAUTH),
    deny("system.nodes.services.list", NODE_SERVICES, Who::Restricted, DENIED),
    allow("system.nodes.resource_ownership.get", NODE_OWNERSHIP),
    deny("system.nodes.resource_ownership.get", NODE_OWNERSHIP, Who::Unknown, UNAUTH),
    deny("system.nodes.resource_ownership.get", NODE_OWNERSHIP, Who::Restricted, DENIED),
    allow("system.nodes.topology.get", NODE_TOPOLOGY),
    deny("system.nodes.topology.get", NODE_TOPOLOGY, Who::Unknown, UNAUTH),
    deny("system.nodes.topology.get", NODE_TOPOLOGY, Who::Restricted, DENIED),
    allow("system.nodes.resource_policy.get", NODE_POLICY),
    deny("system.nodes.resource_policy.get", NODE_POLICY, Who::Unknown, UNAUTH),
    deny("system.nodes.resource_policy.get", NODE_POLICY, Who::Restricted, DENIED),
    allow("system.nodes.reservations.get", NODE_RESERVATIONS),
    deny("system.nodes.reservations.get", NODE_RESERVATIONS, Who::Unknown, UNAUTH),
    deny("system.nodes.reservations.get", NODE_RESERVATIONS, Who::Restricted, DENIED),
    deny("system.nodes.reservations.get", NODE_RESERVATIONS, Who::Operator, DENIED),
    allow("system.nodes.inventory.get", NODE_INVENTORY),
    deny("system.nodes.inventory.get", NODE_INVENTORY, Who::Unknown, UNAUTH),
    deny("system.nodes.inventory.get", NODE_INVENTORY, Who::Restricted, DENIED),
    deny("system.nodes.inventory.get", NODE_INVENTORY, Who::Operator, DENIED),
];

const ACCOUNTS_LIST: &[&str] = &["accounts", "list"];
const ACCOUNTS_CREATE: &[&str] = &[
    "accounts",
    "create",
    "--login",
    ACCOUNT_LOGIN,
    "--roles",
    "node.read-only",
    "--password-file",
    "{pwfile}",
    "--idempotency-key",
    ACCOUNT_KEY,
];
const ACCOUNTS_DISABLE: &[&str] = &[
    "accounts",
    "disable",
    "{spare}",
    "--idempotency-key",
    DISABLE_KEY,
];

/// S2.19 plan slice 15: the three `accounts` verbs (node.admin only). The DENY rows of `create` and `disable` run
/// before their ALLOW; the ALLOW of `disable` disables the stack's spare account, which no caller uses.
#[rustfmt::skip]
const ACCOUNTS: &[Case] = &[
    allow("system.accounts.list", ACCOUNTS_LIST),
    deny("system.accounts.list", ACCOUNTS_LIST, Who::Unknown, UNAUTH),
    deny("system.accounts.list", ACCOUNTS_LIST, Who::Restricted, DENIED),
    deny("system.accounts.list", ACCOUNTS_LIST, Who::Operator, DENIED),
    deny("system.accounts.create", ACCOUNTS_CREATE, Who::Unknown, UNAUTH),
    deny("system.accounts.create", ACCOUNTS_CREATE, Who::Restricted, DENIED),
    deny("system.accounts.create", ACCOUNTS_CREATE, Who::Operator, DENIED),
    allow("system.accounts.create", ACCOUNTS_CREATE),
    deny("system.accounts.disable", ACCOUNTS_DISABLE, Who::Unknown, UNAUTH),
    deny("system.accounts.disable", ACCOUNTS_DISABLE, Who::Restricted, DENIED),
    deny("system.accounts.disable", ACCOUNTS_DISABLE, Who::Operator, DENIED),
    allow("system.accounts.disable", ACCOUNTS_DISABLE),
];

const OBS_SHOW: &[&str] = &["system", "observability", "show"];
const OBS_GET: &[&str] = &["system", "observability", "get"];
const OBS_ALERTS: &[&str] = &["system", "observability", "alerts"];
const OBS_VALIDATE: &[&str] = &["system", "observability", "validate", "--file", "{sinks}"];
const OBS_APPLY: &[&str] = &[
    "system",
    "observability",
    "apply",
    "--file",
    "{sinks}",
    "--idempotency-key",
    SINKS_KEY,
];

/// S2.19 plan slice 15: the five `system observability` verbs (node.admin only). `show` and `get` are the same read;
/// `apply` reads first and is refused there, so its DENY rows are the refusal the write route gives the same caller.
/// Its ALLOW (part (i)) is declarative ([`run_declarative`]) and runs last: it stores the configuration the reads
/// before it found absent.
#[rustfmt::skip]
const OBSERVABILITY: &[Case] = &[
    allow("system.observability.config.get", OBS_SHOW),
    deny("system.observability.config.get", OBS_SHOW, Who::Unknown, UNAUTH),
    deny("system.observability.config.get", OBS_SHOW, Who::Restricted, DENIED),
    deny("system.observability.config.get", OBS_SHOW, Who::Operator, DENIED),
    allow("system.observability.config.get", OBS_GET),
    deny("system.observability.config.get", OBS_GET, Who::Unknown, UNAUTH),
    deny("system.observability.config.get", OBS_GET, Who::Restricted, DENIED),
    deny("system.observability.config.get", OBS_GET, Who::Operator, DENIED),
    allow("system.observability.alerts.list", OBS_ALERTS),
    deny("system.observability.alerts.list", OBS_ALERTS, Who::Unknown, UNAUTH),
    deny("system.observability.alerts.list", OBS_ALERTS, Who::Restricted, DENIED),
    deny("system.observability.alerts.list", OBS_ALERTS, Who::Operator, DENIED),
    allow("system.observability.config.validate", OBS_VALIDATE),
    deny("system.observability.config.validate", OBS_VALIDATE, Who::Unknown, UNAUTH),
    deny("system.observability.config.validate", OBS_VALIDATE, Who::Restricted, DENIED),
    deny("system.observability.config.validate", OBS_VALIDATE, Who::Operator, DENIED),
    deny("system.observability.config.update", OBS_APPLY, Who::Unknown, UNAUTH),
    deny("system.observability.config.update", OBS_APPLY, Who::Restricted, DENIED),
    deny("system.observability.config.update", OBS_APPLY, Who::Operator, DENIED),
    allow_by("system.observability.config.update", OBS_APPLY, Oracle::Declarative),
];

const DIAG_SHOW: &[&str] = &["system", "diagnostics", "show"];

/// S2.19 plan slice 15: `system diagnostics show`, for node.admin and node.operator.
#[rustfmt::skip]
const DIAGNOSTICS: &[Case] = &[
    allow("system.diagnostics.get", DIAG_SHOW),
    allow_as("system.diagnostics.get", DIAG_SHOW, Who::Operator),
    deny("system.diagnostics.get", DIAG_SHOW, Who::Unknown, UNAUTH),
    deny("system.diagnostics.get", DIAG_SHOW, Who::Restricted, DENIED),
    deny("system.diagnostics.get", DIAG_SHOW, Who::ReadOnly, DENIED),
];

const UPLOAD: &[&str] = &["plugins", "upload", "{nvx}"];
const UPLOAD_SHOW: &[&str] = &["plugins", "uploads", "show", "{upload}"];
const UPLOAD_DELETE: &[&str] = &["plugins", "uploads", "delete", "{upload}"];
/// The ALLOW of `uploads delete`: `{fresh}` is a session [`run_gone`] reserves for this row alone.
const UPLOAD_DELETE_FRESH: &[&str] = &["plugins", "uploads", "delete", "{fresh}"];
/// `{staged}` is the digest of the stack's signed core package, which the `plugins upload` ALLOW stages (part (ii)),
/// not [`STAGED_DIGEST`] (a digest nothing staged): the `staged show` ALLOW reads a staged entry.
const STAGED_SHOW: &[&str] = &["plugins", "staged", "show", "{staged}"];
const IMPORT_DIR: &[&str] = &["plugins", "import-dir", "{bundle}"];

/// S2.19 plan slice 15: `plugins upload`, `plugins import-dir` and the upload-session and staged reads (node.admin
/// only). `plugins upload` and `plugins import-dir` are refused at their first reservation, so their DENY rows are the
/// reservation's refusal; the `uploads delete` DENY rows run before `uploads show` reads the same session. The
/// `uploads delete` ALLOW (part (i)) deletes a session of its own ([`run_gone`]), never the shared one. Part (ii): the
/// ALLOW of `plugins upload` stages the stack's signed core package, which the `staged show` ALLOW then reads, and the
/// ALLOW of `plugins import-dir` stages the signed profile bundle ([`Oracle::Staging`], [`staging_allow`]).
#[rustfmt::skip]
const UPLOADS: &[Case] = &[
    deny("system.plugin_packages.uploads.create", UPLOAD, Who::Unknown, UNAUTH),
    deny("system.plugin_packages.uploads.create", UPLOAD, Who::Restricted, DENIED),
    deny("system.plugin_packages.uploads.create", UPLOAD, Who::Operator, DENIED),
    allow_by("system.plugin_packages.uploads.create", UPLOAD, Oracle::Staging),
    deny("system.plugin_packages.staged.get", STAGED_SHOW, Who::Unknown, UNAUTH),
    deny("system.plugin_packages.staged.get", STAGED_SHOW, Who::Restricted, DENIED),
    deny("system.plugin_packages.staged.get", STAGED_SHOW, Who::Operator, DENIED),
    allow("system.plugin_packages.staged.get", STAGED_SHOW),
    deny("system.plugin_packages.uploads.create", IMPORT_DIR, Who::Unknown, UNAUTH),
    deny("system.plugin_packages.uploads.create", IMPORT_DIR, Who::Restricted, DENIED),
    deny("system.plugin_packages.uploads.create", IMPORT_DIR, Who::Operator, DENIED),
    allow_by("system.plugin_packages.uploads.create", IMPORT_DIR, Oracle::Staging),
    deny("system.plugin_packages.uploads.delete", UPLOAD_DELETE, Who::Unknown, UNAUTH),
    deny("system.plugin_packages.uploads.delete", UPLOAD_DELETE, Who::Restricted, DENIED),
    deny("system.plugin_packages.uploads.delete", UPLOAD_DELETE, Who::Operator, DENIED),
    allow_by("system.plugin_packages.uploads.delete", UPLOAD_DELETE_FRESH, Oracle::Gone),
    allow("system.plugin_packages.uploads.get", UPLOAD_SHOW),
    deny("system.plugin_packages.uploads.get", UPLOAD_SHOW, Who::Unknown, UNAUTH),
    deny("system.plugin_packages.uploads.get", UPLOAD_SHOW, Who::Restricted, DENIED),
    deny("system.plugin_packages.uploads.get", UPLOAD_SHOW, Who::Operator, DENIED),
];

/// The operation a multi-request staging command's envelope names: nv-stxctl names a command's last operation
/// (`agent.rs`, `ops.last()`), and `plugins upload` and `plugins import-dir` end on the session read.
const STAGING_ENVELOPE_OP: &str = "system.plugin_packages.uploads.get";

/// Serializes the tests that complete uploads: the package store verifies one completing session at a time and refuses
/// another with `ERR_RESERVE_EXHAUSTED` (package.rs `complete`).
static STAGING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Every table [`every_verb_has_the_cases_its_route_spec_requires`] holds to the registry.
const TABLES: &[&[Case]] = &[SYSTEM, NODE, ACCOUNTS, OBSERVABILITY, DIAGNOSTICS, UPLOADS];

/// S2.19 plan slice 15: the operations whose rows are DENY rows only, and why their ALLOW is owed (a later slice).
/// None is owed since part (i) (observability apply, uploads delete) and part (ii) (plugins upload, staged show).
const OWED_ALLOW: &[(&str, &str)] = &[];

/// The local-socket verbs the socket tests drive (S2.19 plan slice 15): the command ID, the test that drives it (its
/// socket), and `None` when its ALLOW is driven, else why the ALLOW is owed (each has its DENY row).
const LOCAL_VERBS: &[(&str, &str, Option<&str>)] = &[
    ("node.claim", "claim", None),
    ("recovery.policy.show", "mgmt", None),
    (
        "recovery.policy.set",
        "mgmt",
        Some(
            "the CLI mints its Idempotency-Key (no flag passes one), so the oracle cannot replay the request",
        ),
    ),
    (
        "development.status",
        "mgmt",
        Some(
            "this stack's claim host has no development-mode state machine (local.rs:1626-1629 answers 503)",
        ),
    ),
    (
        "node.claim-info",
        "mgmt",
        Some("each call mints a new claim secret: no replayable oracle body"),
    ),
    (
        "console.unregister",
        "mgmt",
        Some("needs a console binding (the console fixture)"),
    ),
    (
        "console.renew",
        "mgmt",
        Some("needs a console binding (the console fixture)"),
    ),
    (
        "console.revoke",
        "mgmt",
        Some(
            "needs a console binding (the console fixture: console::tests::revoke drives its ALLOW over the same socket \
             handler)",
        ),
    ),
    (
        "recovery.login",
        "recovery",
        Some(
            "needs a recovery policy naming the key, and each login mints a new token: the recovery fixture",
        ),
    ),
    ("recovery.status", "recovery", Some(RECOVERY_SESSION)),
    ("recovery.evidence", "recovery", Some(RECOVERY_SESSION)),
    ("recovery.resume", "recovery", Some(RECOVERY_SESSION)),
    (
        "recovery.providers.install",
        "recovery",
        Some(RECOVERY_SESSION),
    ),
    (
        "recovery.bundles.import",
        "recovery",
        Some(RECOVERY_SESSION),
    ),
    (
        "recovery.journal.rebuild",
        "recovery",
        Some(RECOVERY_SESSION),
    ),
    (
        "recovery.control-state.create",
        "recovery",
        Some(
            "its planned 501 (exit 9) needs a recovery session: socket.rs:325-331 verifies the session before the \
             stage check at :337-340 (the recovery fixture)",
        ),
    ),
    (
        "development.enable",
        "admin",
        Some(
            "needs a uid-0 peer on agent.admin.local and a disposable data area (the admin fixture)",
        ),
    ),
    (
        "development.disable",
        "admin",
        Some(
            "needs a uid-0 peer on agent.admin.local and a node in development (the admin fixture)",
        ),
    ),
    (
        "development.rotate-mk",
        "admin",
        Some(
            "needs a uid-0 peer on agent.admin.local and a production-ineligible node (the admin fixture)",
        ),
    ),
    (
        "development.requalify",
        "admin",
        Some(
            "needs a uid-0 peer on agent.admin.local and a node whose requirements are met (the admin fixture)",
        ),
    ),
    (
        "core.update",
        "admin",
        Some("needs a uid-0 peer on agent.admin.local and a staged core (the admin fixture)"),
    ),
    (
        "trust.reprovision",
        "admin",
        Some(
            "needs a uid-0 peer on agent.admin.local in the initial pid namespace (the admin fixture)",
        ),
    ),
];

/// Where a backfill verb with no row in this harness stands (S2.19 plan slice 15).
#[derive(Debug, Clone, Copy)]
enum Owed {
    /// No row anywhere yet, and why.
    #[expect(
        dead_code,
        reason = "no backfill verb is owed with no row since part (ii) gave `plugins import-dir` its rows; the next \
                  such verb uses it"
    )]
    Why(&'static str),
    /// Rows elsewhere (XO ruling (D) of 22 November 2026): the tier-B `scenario` (a repo path) that drives the verb's
    /// ALLOW and DENY rows, and where its counted run's evidence is ([`owed_elsewhere_refusal`] checks both against
    /// the tree).
    Elsewhere {
        scenario: &'static str,
        evidence: Evidence,
    },
}

/// The counted run of an [`Owed::Elsewhere`] scenario.
#[derive(Debug, Clone, Copy)]
enum Evidence {
    /// Not landed yet: the PLANNED row of `tests/benchmarks/m0/APPROVAL-REGISTER.md` (its `(row **<id>**` text) that
    /// runs it. Never evidence: it says only that the run is planned in the register.
    Pending { register_row: &'static str },
    /// `evidence/runs/<dir>`, holding the scenario's own `run-record.json` (its `run_id` begins `<code>.<name>.` of
    /// the scenario's header) with outcome `Pass` and every assertion passed.
    Run(&'static str),
}

/// The verbs of the backfill's families with no row in this harness, and why or where their rows are.
const OWED_VERBS: &[(&str, Owed)] = &[
    ("grant.create", S3_ROWS),
    ("grant.revoke", S3_ROWS),
    ("s3.identity-mappings.set", S3_ROWS),
    ("s3.identity-mappings.show", S3_ROWS),
    ("s3.identity-mappings.delete", S3_ROWS),
    ("s3.identity-mappings.list", S3_ROWS),
    ("s3.folder-security.put", S3_ROWS),
    ("s3.folder-security.get", S3_ROWS),
    ("s3.folder-security.delete", S3_ROWS),
];
/// Why a recovery session verb's ALLOW is owed: the stack has no recovery policy, so no session can be issued.
const RECOVERY_SESSION: &str = "needs a recovery session (the recovery fixture)";
/// The S3-served verbs (nv-stx-lb, SigV4; not agent.mgmt): their rows are the tier-B scenario's, run on a real bed
/// (tools/bench/s219s15/) under the register row s219s15. Once the counted run lands, the records PR sets `evidence`
/// to `Evidence::Run("evidence/runs/<dir>")`.
const S3_ROWS: Owed = Owed::Elsewhere {
    scenario: "tests/scenarios/s3/ctl-s3-verbs/scenario.toml",
    evidence: Evidence::Pending {
        register_row: "s219s15",
    },
};

/// The approval register a [`Evidence::Pending`] entry names its row in.
const REGISTER: &str = "tests/benchmarks/m0/APPROVAL-REGISTER.md";

/// Why an [`Owed::Elsewhere`] entry is refused, or `None`. Its scenario must be a `scenario.toml` under
/// `tests/scenarios/` in the tree (under `root`, the repository; relative, no empty or `..` segment). A pending entry
/// must name a register row whose line says PLANNED. A run must be a directory under `evidence/runs/` holding a
/// `run-record.json` of this scenario (`run_id` beginning `<code>.<name>.`, read from the scenario's header, not
/// from the entry) with outcome `Pass` and at least one assertion, every one passed.
fn owed_elsewhere_refusal(
    root: &std::path::Path,
    scenario: &str,
    evidence: Evidence,
) -> Option<String> {
    let in_tree = |p: &str| {
        !p.is_empty()
            && !p.starts_with('/')
            && !p.split('/').any(|s| s.is_empty() || s == "..")
            && root.join(p).exists()
    };
    let text = (scenario.starts_with("tests/scenarios/")
        && scenario.ends_with("/scenario.toml")
        && in_tree(scenario))
    .then(|| std::fs::read_to_string(root.join(scenario)).ok())
    .flatten();
    let Some(text) = text else {
        return Some(format!(
            "scenario `{scenario}` is not a scenario.toml under tests/scenarios/ in the tree"
        ));
    };
    // the header's `code` and `name`: the top-level keys before the first table
    let header = |key: &str| {
        text.lines()
            .take_while(|l| !l.trim_start().starts_with('['))
            .find_map(|l| {
                let (k, v) = l.split_once('=')?;
                (k.trim() == key).then(|| v.trim().trim_matches('"').to_owned())
            })
    };
    let (Some(code), Some(name)) = (header("code"), header("name")) else {
        return Some(format!("scenario `{scenario}` has no header code and name"));
    };
    match evidence {
        Evidence::Pending { register_row } => {
            let planned = !register_row.is_empty()
                && std::fs::read_to_string(root.join(REGISTER)).is_ok_and(|r| {
                    r.lines().any(|l| {
                        l.contains(&format!("(row **{register_row}**")) && l.contains("PLANNED")
                    })
                });
            (!planned).then(|| {
                format!(
                    "pending evidence names no PLANNED register row `{register_row}` in {REGISTER}"
                )
            })
        }
        Evidence::Run(dir) => {
            if !(dir.starts_with("evidence/runs/") && in_tree(dir) && root.join(dir).is_dir()) {
                return Some(format!(
                    "evidence `{dir}` is no directory under evidence/runs/ in the tree"
                ));
            }
            let record = std::fs::read_to_string(root.join(dir).join("run-record.json"))
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok());
            let Some(record) = record else {
                return Some(format!(
                    "evidence `{dir}` holds no readable run-record.json"
                ));
            };
            let prefix = format!("{code}.{name}.");
            if !record["run_id"]
                .as_str()
                .is_some_and(|id| id.starts_with(&prefix))
            {
                return Some(format!(
                    "evidence `{dir}`'s run record is not a run of {prefix}* ({})",
                    record["run_id"]
                ));
            }
            if record["outcome"] != "Pass" {
                return Some(format!(
                    "evidence `{dir}`'s run outcome is {}, not Pass",
                    record["outcome"]
                ));
            }
            let assertions = record["assertions"].as_array();
            if !assertions.is_some_and(|a| !a.is_empty() && a.iter().all(|x| x["passed"] == true)) {
                return Some(format!(
                    "evidence `{dir}`'s run record has no assertions, or one did not pass"
                ));
            }
            None
        }
    }
}

/// The command-ID prefixes of the backfill's families (plan slice 15: accounts, plugins upload, observability,
/// diagnostics, recovery, grants, identity mappings, folder security); every `local` command is one too.
const BACKFILL_FAMILIES: &[&str] = &[
    "accounts.",
    "plugins.upload",
    "plugins.import-dir",
    "plugins.staged.show",
    "system.observability.",
    "system.diagnostics.",
    "recovery.",
    "grant.",
    "s3.identity-mappings.",
    "s3.folder-security.",
];

/// The registry row of `op`.
fn spec(op: &str) -> &'static RouteSpec {
    ROUTES
        .iter()
        .find(|r| r.operation.0 == op)
        .unwrap_or_else(|| panic!("no registry row {op}"))
}

/// The IDs of `who`'s operations once none is in flight (queued, running or cancelling), read by the oracle client.
/// The tables share one [`NodeStack`] and run beside each other, so another table's upload can be accepted between the
/// CLI's `operations list` and the oracle's (aarch64 top leg c71831bc312e, 22 Nov 2026: an `upload_complete` accepted
/// 2 s after the CLI's read was in the oracle's body alone).
fn settled_operations(s: &NodeStack, who: Who) -> Result<Vec<String>, String> {
    let path = spec("operations.list").path_template;
    let mut last = String::new();
    for _ in 0..240 {
        let r = s.ask("GET", path, Some(who), &[], b"");
        if r.status != 200 {
            return Err(format!(
                "the settle read was refused: {} {}",
                r.status, r.body
            ));
        }
        let ops = r.json()["operations"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let busy: Vec<&Value> = ops
            .iter()
            .filter(|o| {
                matches!(
                    o["state"].as_str(),
                    Some("queued" | "running" | "cancelling")
                )
            })
            .collect();
        if busy.is_empty() {
            return Ok(ops
                .iter()
                .filter_map(|o| o["id"].as_str().map(str::to_owned))
                .collect());
        }
        last = format!("{busy:?}");
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Err(format!("operations still in flight after 60 s: {last}"))
}

/// `result` with its `operations` cut to `ids` (the operations that existed, all settled, before either read): their
/// records, compared whole, cannot change between the two reads. Every one of `ids` must be in `result`.
fn only_operations(mut result: Value, ids: &[String]) -> Result<Value, String> {
    let ops = result["operations"]
        .as_array_mut()
        .ok_or("no operations array")?;
    for id in ids {
        if !ops.iter().any(|o| o["id"] == json!(id)) {
            return Err(format!("settled operation {id} is missing"));
        }
    }
    ops.retain(|o| o["id"].as_str().is_some_and(|i| ids.iter().any(|x| x == i)));
    Ok(result)
}

/// `v` with every `as_of` and `observed_unix_ms` (the wall time of the answer, a millisecond apart between two requests)
/// and the top-level `request_id` removed.
fn masked(mut v: Value) -> Value {
    fn walk(v: &mut Value) {
        match v {
            Value::Object(m) => {
                m.remove("as_of");
                m.remove("observed_unix_ms");
                m.values_mut().for_each(walk);
            }
            Value::Array(a) => a.iter_mut().for_each(walk),
            _ => {}
        }
    }
    if let Some(m) = v.as_object_mut() {
        m.remove("request_id");
    }
    walk(&mut v);
    v
}

/// The headers and body of the oracle's request for operation `op`: the CLI's own where the answer depends on them (a
/// replayed key and body), else none.
fn oracle_request(s: &NodeStack, op: &str) -> (Vec<(&'static str, String)>, Vec<u8>) {
    let json = ("content-type", "application/json".to_owned());
    let key = |k: &str| ("idempotency-key", k.to_owned());
    match op {
        // `trust update` sends its If-Match, key and policy bytes: the identical request replays the stored answer
        "system.trust.update" => (
            vec![
                ("if-match", format!("\"{TRUST_IF_MATCH}\"")),
                key(TRUST_KEY),
            ],
            std::fs::read(&s.next_policy).unwrap(),
        ),
        "system.accounts.create" => (
            vec![json, key(ACCOUNT_KEY)],
            json!({"login": ACCOUNT_LOGIN, "password": PW, "roles": ["node.read-only"]})
                .to_string()
                .into_bytes(),
        ),
        "system.accounts.disable" => (vec![key(DISABLE_KEY)], Vec::new()),
        "system.observability.config.validate" => {
            (vec![json], std::fs::read(&s.sinks_file).unwrap())
        }
        "system.observability.config.update" => (
            vec![json, key(SINKS_KEY)],
            std::fs::read(&s.sinks_file).unwrap(),
        ),
        "system.plugin_packages.uploads.create" => (vec![json, key(UPLOAD_KEY)], Vec::new()),
        _ => (Vec::new(), Vec::new()),
    }
}

/// Runs one row against the stack: `Err` names what differs.
fn run_case(s: &NodeStack, c: &Case) -> Result<(), String> {
    match c.expect {
        Expect::Allow(Oracle::Declarative) => return run_declarative(s, c),
        Expect::Allow(Oracle::Gone) => return run_gone(s, c),
        Expect::Allow(Oracle::Same | Oracle::Staging) | Expect::Deny(_) => {}
    }
    // `operations list` ALLOW: both reads compared over the operations settled before either ([`settled_operations`])
    let settled = if c.op == "operations.list" && matches!(c.expect, Expect::Allow(_)) {
        Some(settled_operations(s, c.who)?)
    } else {
        None
    };
    let (ran, env) = run_cli(s, c, None)?;
    let import_dir = c.argv.starts_with(IMPORT_DIR);
    if matches!(c.expect, Expect::Allow(Oracle::Staging)) {
        let members: Vec<&nvx_fixture::Nvx> = if import_dir {
            s.nvx.bundle_order().to_vec()
        } else {
            vec![&s.nvx.core]
        };
        return staging_allow(s, &ran, &env, &members, import_dir);
    }
    let staged = s.nvx.core.digest.to_string();
    // the oracle: the same request from this test's own pinned client, method and path from the registry row
    let row = spec(c.op);
    let target = row
        .path_template
        .replace("{node_id}", &s.node_id)
        .replace("{operation_id}", &s.op_id)
        .replace("{principal_id}", &s.spare_id)
        .replace("{upload_id}", &s.upload_id)
        .replace("{artifact_digest}", &staged);
    let (extra, body) = oracle_request(s, c.op);
    let extra: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let oracle = s.ask(row.method.as_str(), &target, Some(c.who), &extra, &body);
    let ctx = || {
        format!(
            "exit {}, envelope {env}, oracle {} {}",
            ran.code, oracle.status, oracle.body
        )
    };
    if env["http_status"] != json!(oracle.status) {
        return Err(format!("http_status differs from the oracle's: {}", ctx()));
    }
    match c.expect {
        Expect::Allow(_) => {
            allowed(&ran, &env, c.op).map_err(|e| format!("{e}: {}", ctx()))?;
            if !(200..300).contains(&oracle.status) {
                return Err(format!("the oracle was refused: {}", ctx()));
            }
            let (mine, theirs) = match &settled {
                Some(ids) => (
                    only_operations(env["result"].clone(), ids)
                        .map_err(|e| format!("CLI result: {e}: {}", ctx()))?,
                    only_operations(oracle.json(), ids)
                        .map_err(|e| format!("oracle body: {e}: {}", ctx()))?,
                ),
                None => (env["result"].clone(), oracle.json()),
            };
            if masked(mine) != masked(theirs) {
                return Err(format!("result differs from the oracle body: {}", ctx()));
            }
        }
        Expect::Deny(kind) => {
            if ran.code != exit_for(kind) || env["ok"] != json!(false) {
                return Err(format!(
                    "DENY {kind}: exit {} not {}: {}",
                    ran.code,
                    exit_for(kind),
                    ctx()
                ));
            }
            if env["error"]["kind"] != json!(kind) {
                return Err(format!("error.kind is not {kind}: {}", ctx()));
            }
            // `plugins import-dir` prints its summary, which carries the refused reservation's problem under the first
            // artifact (import_dir.rs `outcome`)
            let problem = if import_dir {
                env["result"]["artifacts"][0]["problem"].clone()
            } else {
                env["error"]["problem"].clone()
            };
            if masked(problem) != masked(oracle.json()) {
                return Err(format!(
                    "error.problem differs from the oracle's problem: {}",
                    ctx()
                ));
            }
        }
    }
    Ok(())
}

/// The upload session the reservation of `m` names, as the oracle reads it: the reservation replayed with the key
/// `nv-stx-mgmt-api` derives from these bytes and the same body (SEAM-17 INV-MGT-10: the same key and body replay the
/// session the first reservation opened), then `GET` of that session. Its ID and the read.
fn session_of(s: &NodeStack, m: &nvx_fixture::Nvx) -> Result<(String, stack::Reply), String> {
    use nv_stx_mgmt_api::package::UPLOADS_PATH;
    let key = m.reserve_key();
    let r = s.ask(
        "POST",
        UPLOADS_PATH,
        Some(Who::Admin),
        &[
            ("content-type", "application/json"),
            ("idempotency-key", &key),
        ],
        &m.reserve_body(),
    );
    if !(200..300).contains(&r.status) {
        return Err(format!(
            "{}: the oracle's replay of the reservation was refused: {} {}",
            m.path.display(),
            r.status,
            r.body
        ));
    }
    let id = r.json()["upload_id"]
        .as_str()
        .ok_or_else(|| format!("the replayed reservation names no session: {}", r.body))?
        .to_owned();
    let session = s.ask(
        "GET",
        &format!("{UPLOADS_PATH}/{id}"),
        Some(Who::Admin),
        &[],
        b"",
    );
    Ok((id, session))
}

/// The ALLOW oracle of `plugins upload` and `plugins import-dir` (S2.19 plan slice 15 part (ii)): exit 0, and for each
/// package (`members`, in the order the command stages them) the session its reservation names ([`session_of`]) is
/// `verified` for its digest with signature and provenance `verified` (production verification under the stack's
/// trust policy), and `GET` of its staged entry answers 200. `plugins upload`: `result` is that session's body and
/// `http_status` its read's. `plugins import-dir`: the summary names each package in order, staged, under that
/// session's ID, the profile last, nothing installed and the trust envelope not applied.
fn staging_allow(
    s: &NodeStack,
    ran: &stack::Ran,
    env: &Value,
    members: &[&nvx_fixture::Nvx],
    import_dir: bool,
) -> Result<(), String> {
    use nv_stx_mgmt_api::package::STAGED_PATH;
    let ctx = || format!("exit {}, envelope {env}, stderr {:?}", ran.code, ran.stderr);
    if ran.code != 0 || env["ok"] != json!(true) {
        return Err(format!("ALLOW refused: {}", ctx()));
    }
    if env["operation"] != json!(STAGING_ENVELOPE_OP) {
        return Err(format!("operation is not {STAGING_ENVELOPE_OP}: {}", ctx()));
    }
    let mut last = None;
    for (i, m) in members.iter().enumerate() {
        let (id, session) = session_of(s, m)?;
        let v = session.json();
        let digest = json!(m.digest.to_string());
        if session.status != 200
            || v["state"] != json!("verified")
            || v["verification"]["artifact_digest"] != digest
            || v["verification"]["signature_status"] != json!("verified")
            || v["verification"]["provenance_status"] != json!("verified")
        {
            return Err(format!(
                "{}: the oracle's session is not a production-verified one: {} {}",
                m.path.display(),
                session.status,
                session.body
            ));
        }
        let staged = s.ask(
            "GET",
            &format!("{STAGED_PATH}/{}", m.digest),
            Some(Who::Admin),
            &[],
            b"",
        );
        if staged.status != 200 {
            return Err(format!(
                "{}: not staged: {} {}",
                m.path.display(),
                staged.status,
                staged.body
            ));
        }
        if import_dir {
            let a = &env["result"]["artifacts"][i];
            if a["digest"] != digest || a["state"] != json!("staged") || a["upload_id"] != json!(id)
            {
                return Err(format!(
                    "summary artifact {i} is not {} staged under {id}: {}",
                    m.digest,
                    ctx()
                ));
            }
        }
        last = Some((session.status, v));
    }
    let Some((status, body)) = last else {
        return Err("no package".to_owned());
    };
    if env["http_status"] != json!(status) {
        return Err(format!(
            "http_status differs from the oracle's session read: {}",
            ctx()
        ));
    }
    if import_dir {
        let r = &env["result"];
        let profile = members.last().map(|m| m.digest.to_string());
        if r["artifacts"].as_array().map(Vec::len) != Some(members.len())
            || r["profile"]["digest"] != json!(profile)
            || r["installed"] != json!(0)
            || r["trust"]["applied"] != json!(false)
        {
            return Err(format!("the import-dir summary: {}", ctx()));
        }
    } else if masked(env["result"].clone()) != masked(body) {
        return Err(format!(
            "result differs from the oracle's session: {}",
            ctx()
        ));
    }
    Ok(())
}

/// One refused package through the real stack (S2.19 plan slice 15 part (ii)): `plugins upload` exits with the code
/// SEAM-20 §3.26 gives the refusal's kind, its result is the failed session naming the golden's code and step, that
/// session is the one the oracle's replayed reservation names (byte for byte, request IDs aside), and the digest is not
/// staged (SEAM-19 INV-DEP-13).
fn refused_upload(s: &NodeStack, r: &nvx_fixture::Refused) -> Result<(), String> {
    use nv_stx_mgmt_api::package::STAGED_PATH;
    let ran = s.run_ctl(&["plugins", "upload", r.nvx.path.to_str().unwrap()]);
    let env: Value = serde_json::from_str(&ran.stdout).map_err(|e| {
        format!(
            "no envelope ({e}): exit {} stdout {:?} stderr {:?}",
            ran.code, ran.stdout, ran.stderr
        )
    })?;
    let ctx = || format!("exit {}, envelope {env}", ran.code);
    let kind = nv_stx_errors::registry::lookup_name(r.code)
        .map(|e| e.kind().public_code())
        .ok_or_else(|| format!("{} is not a registered code", r.code))?;
    if ran.code != exit_for(kind) || env["ok"] != json!(false) {
        return Err(format!(
            "exit {} not {} ({kind}): {}",
            ran.code,
            exit_for(kind),
            ctx()
        ));
    }
    let res = &env["result"];
    if res["state"] != json!("failed")
        || res["failure"]["code"] != json!(r.code)
        || res["failure"]["step"] != json!(r.step)
    {
        return Err(format!(
            "the result is not the session failed {} at step {}: {}",
            r.code,
            r.step,
            ctx()
        ));
    }
    let (id, session) = session_of(s, &r.nvx)?;
    if res["upload_id"] != json!(id) || masked(res.clone()) != masked(session.json()) {
        return Err(format!(
            "the result is not the oracle's session {id} ({} {}): {}",
            session.status,
            session.body,
            ctx()
        ));
    }
    let staged = s.ask(
        "GET",
        &format!("{STAGED_PATH}/{}", r.nvx.digest),
        Some(Who::Admin),
        &[],
        b"",
    );
    if staged.status != 404 {
        return Err(format!(
            "{} answers {} after a refused upload: {}",
            r.nvx.digest, staged.status, staged.body
        ));
    }
    Ok(())
}

/// An ALLOW's envelope: exit 0, `ok`, and `operation` the row's.
fn allowed(ran: &stack::Ran, env: &Value, op: &str) -> Result<(), String> {
    if ran.code != 0 || env["ok"] != json!(true) {
        return Err("ALLOW refused".to_owned());
    }
    if env["operation"] != json!(op) {
        return Err(format!("operation is not {op}"));
    }
    Ok(())
}

/// Runs row `c`'s argv with its placeholders filled (`{fresh}` is `fresh`, a session of the row's own) as `c.who`: the
/// run and its envelope. `{nvx}` is the stack's signed core package, `{bundle}` its signed profile-bundle directory
/// and `{staged}` the core package's digest (part (ii)).
fn run_cli(s: &NodeStack, c: &Case, fresh: Option<&str>) -> Result<(stack::Ran, Value), String> {
    let policy = s.next_policy.to_str().unwrap().to_owned();
    let pwfile = s.password_file.to_str().unwrap().to_owned();
    let sinks = s.sinks_file.to_str().unwrap().to_owned();
    let nvx = s.nvx.core.path.to_str().unwrap().to_owned();
    let bundle = s.nvx.bundle.to_str().unwrap().to_owned();
    let staged = s.nvx.core.digest.to_string();
    let argv: Vec<&str> = c
        .argv
        .iter()
        .map(|a| match *a {
            "{op}" => s.op_id.as_str(),
            "{policy}" => policy.as_str(),
            "{pwfile}" => pwfile.as_str(),
            "{sinks}" => sinks.as_str(),
            "{nvx}" => nvx.as_str(),
            "{bundle}" => bundle.as_str(),
            "{staged}" => staged.as_str(),
            "{spare}" => s.spare_id.as_str(),
            "{upload}" => s.upload_id.as_str(),
            "{fresh}" => fresh.expect("a {fresh} row is run by run_gone"),
            other => other,
        })
        .collect();
    let ran = s.run_ctl_as(c.who, &argv);
    let env: Value = serde_json::from_str(&ran.stdout).map_err(|e| {
        format!(
            "no envelope ({e}): exit {} stdout {:?} stderr {:?}",
            ran.code, ran.stdout, ran.stderr
        )
    })?;
    Ok((ran, env))
}

/// The member paths `system observability apply` reports `unverifiable` for the stack's `sinks_file`: its one sink's
/// `endpoint`, which the read never serves (SEAM-18 §3.2 class S3), so the CLI never proves the document stored.
const SINKS_UNVERIFIABLE: &[&str] = &["/sinks/0/endpoint"];

/// The ALLOW of `system observability apply` (`system.observability.config.update`, S2.19 plan slice 15 part (i)), a
/// declarative write (`nv-stxctl` `remote/declarative.rs`: read, compare, `PUT` under `If-Match` = the generation
/// read). Its `result` is the CLI's line (`changed`, `if_match`, `unverifiable`, `response`), not one body, so:
/// - **Before.** The oracle reads the configuration (`system.observability.config.get`'s row): generation `g`.
/// - **The write.** Exit 0, `operation` the row's, the key sent is [`SINKS_KEY`], and `result` is
///   `{"changed":true,"if_match":"g","unverifiable":[..],"response":B}` where `B` and `http_status` are the oracle's
///   identical `PUT` (the row's method and path, If-Match `"g"`, the key and the file's bytes), which the node answers
///   by replaying the stored answer (SEAM-17 INV-MGT-10). `B` names generation `g + 1`.
/// - **Took effect.** The oracle's read now says generation `g + 1` and each sink's `name`, `kind`, `planes` and
///   `audit_ack` are the file's.
/// - **Re-apply.** The same command again reads `g + 1` and writes again (the endpoint is unverifiable, so the CLI
///   never skips: `changed` stays true), now under If-Match `"g + 1"`; the node replays the first answer byte for byte
///   and stores nothing: the oracle's identical request answers the same `B`, and the read still says `g + 1`.
fn run_declarative(s: &NodeStack, c: &Case) -> Result<(), String> {
    let get = spec("system.observability.config.get");
    let read = || -> Result<Value, String> {
        let r = s.ask(
            get.method.as_str(),
            get.path_template,
            Some(Who::Admin),
            &[],
            b"",
        );
        if r.status == 200 {
            Ok(r.json())
        } else {
            Err(format!(
                "the oracle's read was refused: {} {}",
                r.status, r.body
            ))
        }
    };
    let generation = |v: &Value| -> Result<u64, String> {
        v["generation"]
            .as_str()
            .and_then(|g| g.parse::<u64>().ok())
            .ok_or_else(|| format!("no decimal generation: {v}"))
    };
    let g = generation(&read()?)?;
    let stored = g + 1;
    let file: Value = serde_json::from_slice(&std::fs::read(&s.sinks_file).unwrap()).unwrap();
    let wanted: Vec<Value> = file["sinks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| json!({"name": x["name"], "kind": x["kind"], "planes": x["planes"], "audit_ack": x["audit_ack"]}))
        .collect();
    let row = spec(c.op);
    let mut first: Option<Value> = None;
    for (pass, if_match) in [("apply", g), ("re-apply", stored)] {
        let (ran, env) = run_cli(s, c, None)?;
        // the oracle: the CLI's own write, with the If-Match it read
        let (mut extra, body) = oracle_request(s, c.op);
        extra.push(("if-match", format!("\"{if_match}\"")));
        let extra: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let oracle = s.ask(
            row.method.as_str(),
            row.path_template,
            Some(c.who),
            &extra,
            &body,
        );
        let ctx = || {
            format!(
                "{pass}: exit {}, envelope {env}, oracle {} {}",
                ran.code, oracle.status, oracle.body
            )
        };
        allowed(&ran, &env, c.op).map_err(|e| format!("{e}: {}", ctx()))?;
        if env["http_status"] != json!(oracle.status) {
            return Err(format!("http_status differs from the oracle's: {}", ctx()));
        }
        if oracle.status != 200 {
            return Err(format!("the oracle was refused: {}", ctx()));
        }
        if env["idempotency_key"] != json!(SINKS_KEY) {
            return Err(format!("the key sent is not {SINKS_KEY}: {}", ctx()));
        }
        let b = oracle.json();
        if b["generation"] != json!(stored.to_string()) {
            return Err(format!(
                "the answer does not name generation {stored}: {}",
                ctx()
            ));
        }
        let expected = json!({
            "changed": true,
            "if_match": if_match.to_string(),
            "unverifiable": SINKS_UNVERIFIABLE,
            "response": b,
        });
        if masked(env["result"].clone()) != masked(expected) {
            return Err(format!(
                "result is not the write's line over the oracle body: {}",
                ctx()
            ));
        }
        // the re-apply stored nothing: the node answered the first write's answer again
        match &first {
            None => first = Some(b),
            Some(f) if *f == b => {}
            Some(f) => {
                return Err(format!(
                    "the re-apply's answer is not the first {f}: {}",
                    ctx()
                ));
            }
        }
        let after = read()?;
        if generation(&after)? != stored {
            return Err(format!(
                "{pass}: the read after is not generation {stored}: {after}"
            ));
        }
        let sinks: Vec<Value> = after["sinks"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|x| json!({"name": x["name"], "kind": x["kind"], "planes": x["planes"], "audit_ack": x["audit_ack"]}))
                    .collect()
            })
            .unwrap_or_default();
        if sinks != wanted {
            return Err(format!(
                "{pass}: the stored sinks are not the file's {wanted:?}: {after}"
            ));
        }
    }
    Ok(())
}

/// The reservation keys of [`run_gone`]'s two sessions.
const GONE_KEY: &str = "ik_nodee2euploaddelete00001";
const TWIN_KEY: &str = "ik_nodee2euploaddelete00002";
/// A well-formed upload ID no session has (the concealed answer's reference).
const NO_UPLOAD: &str = "pu_00000000000000000000000001";

/// The ALLOW of `plugins uploads delete` (`system.plugin_packages.uploads.delete`, S2.19 plan slice 15 part (i)). The
/// DELETE carries no Idempotency-Key, so the identical request after the CLI's finds nothing: a before/after oracle,
/// on sessions of the row's own (the shared [`NodeStack::upload_id`] other rows read is never deleted).
/// - **Twin.** The oracle reserves a session and deletes it with the row's method and path: the status and body the
///   same request answers.
/// - **Before.** The oracle reserves the row's session and reads it (`system.plugin_packages.uploads.get`'s row): 200,
///   `open`.
/// - **The delete.** Exit 0, `operation` the row's, `http_status` the twin's, and `result` the twin's body (`null` for
///   none).
/// - **After.** The oracle's read and its identical DELETE are both 404 `not_found`, the problem a never-issued ID gets
///   (SEAM-17 INV-MGT-09: deleted and absent look the same); the shared session still reads 200.
fn run_gone(s: &NodeStack, c: &Case) -> Result<(), String> {
    let row = spec(c.op);
    let get = spec("system.plugin_packages.uploads.get");
    let at = |path: &str, id: &str| path.replace("{upload_id}", id);
    let twin_id = s.reserve_upload(TWIN_KEY);
    let twin = s.ask(
        row.method.as_str(),
        &at(row.path_template, &twin_id),
        Some(c.who),
        &[],
        b"",
    );
    if !(200..300).contains(&twin.status) {
        return Err(format!(
            "the oracle's own delete was refused: {} {}",
            twin.status, twin.body
        ));
    }
    let twin_result = if twin.body.trim().is_empty() {
        Value::Null
    } else {
        twin.json()
    };
    let id = s.reserve_upload(GONE_KEY);
    let before = s.ask(
        get.method.as_str(),
        &at(get.path_template, &id),
        Some(c.who),
        &[],
        b"",
    );
    if before.status != 200 || before.json()["state"] != json!("open") {
        return Err(format!(
            "before: the session is not open: {} {}",
            before.status, before.body
        ));
    }
    let (ran, env) = run_cli(s, c, Some(&id))?;
    let ctx = || {
        format!(
            "exit {}, envelope {env}, twin {} {:?}",
            ran.code, twin.status, twin.body
        )
    };
    allowed(&ran, &env, c.op).map_err(|e| format!("{e}: {}", ctx()))?;
    if env["http_status"] != json!(twin.status) {
        return Err(format!("http_status differs from the oracle's: {}", ctx()));
    }
    if masked(env["result"].clone()) != masked(twin_result) {
        return Err(format!("result differs from the oracle's: {}", ctx()));
    }
    let absent = s.ask(
        get.method.as_str(),
        &at(get.path_template, NO_UPLOAD),
        Some(c.who),
        &[],
        b"",
    );
    if absent.status != 404 || absent.json()["code"] != json!("not_found") {
        return Err(format!(
            "a never-issued ID is not the concealed 404: {} {}",
            absent.status, absent.body
        ));
    }
    for (what, r) in [
        (
            "read",
            s.ask(
                get.method.as_str(),
                &at(get.path_template, &id),
                Some(c.who),
                &[],
                b"",
            ),
        ),
        (
            "delete",
            s.ask(
                row.method.as_str(),
                &at(row.path_template, &id),
                Some(c.who),
                &[],
                b"",
            ),
        ),
    ] {
        if r.status != absent.status || masked(r.json()) != masked(absent.json()) {
            return Err(format!(
                "after: the oracle's {what} is not the concealed {} {}: {} {}",
                absent.status, absent.body, r.status, r.body
            ));
        }
    }
    let shared = s.ask(
        get.method.as_str(),
        &at(get.path_template, &s.upload_id),
        Some(Who::Admin),
        &[],
        b"",
    );
    if shared.status != 200 {
        return Err(format!(
            "the shared session is gone: {} {}",
            shared.status, shared.body
        ));
    }
    Ok(())
}

/// Runs every row of `table` in order; panics naming each failed row.
fn run_table(table: &[Case]) {
    let s = NodeStack::get();
    let started = std::time::Instant::now();
    let failed: Vec<String> = table
        .iter()
        .filter_map(|c| {
            run_case(s, c)
                .err()
                .map(|e| format!("[{} {} as {:?}] {e}", c.op, c.argv.join(" "), c.who))
        })
        .collect();
    tracing::info!(
        rows = table.len(),
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "node e2e: table run"
    );
    assert!(
        failed.is_empty(),
        "{} of {} rows failed:\n{}",
        failed.len(),
        table.len(),
        failed.join("\n")
    );
}

/// The harness itself: the in-process listener answers this test's pinned client, and the built nv-stxctl reaches it
/// over TLS pinned by the node's MK file (the envelope names the endpoint and the node ID it verified). DENY: with
/// another node's MK file as the anchor the handshake is refused (a transport failure, nothing done).
#[test]
fn harness_health_check() {
    let s = NodeStack::get();
    let r = s.ask("GET", "/v1/health", Some(Who::Admin), &[], b"");
    assert_eq!(
        (r.status, r.json()),
        (200, json!({"status": "pass"})),
        "{}",
        r.head
    );
    let ran = s.run_ctl(&["health", "show"]);
    let env = ran.envelope();
    assert_eq!(ran.code, 0, "{env}");
    assert_eq!(
        env["endpoint"],
        json!(format!("https://{}", s.addr())),
        "{env}"
    );
    assert_eq!(env["node_id"], json!(s.node_id), "{env}");
    assert_eq!(env["result"], json!({"status": "pass"}), "{env}");

    let other = stack::tmp_dir("foreign");
    let foreign = stack::node_identity(&other.join("node"));
    let ca = foreign.ca_file.to_str().unwrap().to_owned();
    let ran = s.run_ctl(&["--ca-file", &ca, "health", "show"]);
    let env = ran.envelope();
    assert_eq!(ran.code, exit_for("transport_failure"), "{env}");
    assert_eq!(env["error"]["kind"], json!("transport_failure"), "{env}");
    drop(foreign);
    let _ = std::fs::remove_dir_all(&other);
}

/// The 12 system verbs through the real stack, ALLOW and DENY per [`SYSTEM`].
#[test]
fn system_verbs_allow_and_deny_through_the_real_stack() {
    run_table(SYSTEM);
    // the trust update took effect: the generation after it is the one it sent
    let r = NodeStack::get().ask("GET", "/v1/system/trust", Some(Who::Admin), &[], b"");
    assert_eq!(
        r.json()["generation"],
        json!((TRUST_GENERATION + 1).to_string()),
        "{}",
        r.body
    );
}

/// The 8 node verbs of `agent.mgmt` through the real stack, ALLOW and DENY per [`NODE`].
#[test]
fn node_verbs_allow_and_deny_through_the_real_stack() {
    run_table(NODE);
}

/// S2.19 plan slice 15: the `accounts` verbs through the real stack, per [`ACCOUNTS`]; then the oracle's own list
/// names the created account and the spare account disabled.
#[test]
fn accounts_verbs_allow_and_deny_through_the_real_stack() {
    run_table(ACCOUNTS);
    let s = NodeStack::get();
    let r = s.ask(
        "GET",
        nv_stx_mgmt_api::accounts::ACCOUNTS_PATH,
        Some(Who::Admin),
        &[],
        b"",
    );
    let list = r.json();
    let find = |k: &str, v: &str| {
        list["accounts"]
            .as_array()
            .and_then(|a| a.iter().find(|x| x[k] == json!(v)).cloned())
            .unwrap_or_else(|| panic!("no account with {k} {v}: {list}"))
    };
    assert_eq!(
        find("login", ACCOUNT_LOGIN)["roles"],
        json!(["node.read-only"]),
        "{list}"
    );
    assert_eq!(
        find("principal_id", &s.spare_id)["state"],
        json!("disabled"),
        "{list}"
    );
}

/// S2.19 plan slice 15: the `system observability` verbs through the real stack, per [`OBSERVABILITY`].
#[test]
fn observability_verbs_allow_and_deny_through_the_real_stack() {
    run_table(OBSERVABILITY);
}

/// S2.19 plan slice 15: `system diagnostics show` through the real stack, per [`DIAGNOSTICS`].
#[test]
fn diagnostics_verbs_allow_and_deny_through_the_real_stack() {
    run_table(DIAGNOSTICS);
}

/// S2.19 plan slice 15: `plugins upload`, `plugins import-dir` and the upload-session and staged reads through the
/// real stack, per [`UPLOADS`]; then the session the refused deletes named is still there.
#[test]
fn upload_verbs_allow_and_deny_through_the_real_stack() {
    let s = NodeStack::get();
    let staging = STAGING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    run_table(UPLOADS);
    drop(staging);
    let target = format!("{}/{}", nv_stx_mgmt_api::package::UPLOADS_PATH, s.upload_id);
    let r = s.ask("GET", &target, Some(Who::Admin), &[], b"");
    assert_eq!(r.status, 200, "{}", r.body);
}

/// S2.19 plan slice 15 part (ii), the DENY of the signed packages: each [`nvx_fixture::Fixtures::refused`] package (a
/// release signed by a key the policy does not list, by another key under the listed key ID, and a payload byte changed
/// after signing) is refused through the same CLI verb and route the ALLOW row of `plugins upload` stages through
/// ([`refused_upload`]). The ALLOW half is that row.
#[test]
fn untrusted_or_tampered_packages_are_refused_through_the_real_stack() {
    let s = NodeStack::get();
    let staging = STAGING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let failed: Vec<String> = s
        .nvx
        .refused
        .iter()
        .filter_map(|r| {
            refused_upload(s, r)
                .err()
                .map(|e| format!("[{}] {e}", r.what))
        })
        .collect();
    drop(staging);
    assert!(
        failed.is_empty(),
        "{} of {} refused packages:\n{}",
        failed.len(),
        s.nvx.refused.len(),
        failed.join("\n")
    );
}

/// The tables against the registry (no stack needed): each `agent.mgmt` operation of the tables (slice 8's 20 and plan
/// slice 15's) is a Builtin row served at node authority with an ALLOW row (unless [`OWED_ALLOW`] names it, then
/// none) and an unauthenticated DENY row, and a permission DENY row exactly when its `RouteSpec::roles` is not empty
/// (a row with no role is gated by the session alone; none of these is unauthenticated). Every [`OWED_ALLOW`] entry
/// is an operation of the tables. `local.node.claim` is LocalOnly with no role: the peer uid is its gate, driven by
/// [`node_claim_allow_and_deny_over_the_local_socket`].
#[test]
fn every_verb_has_the_cases_its_route_spec_requires() {
    let all = || TABLES.iter().flat_map(|t| t.iter());
    let slice8: std::collections::BTreeSet<&str> =
        SYSTEM.iter().chain(NODE).map(|c| c.op).collect();
    assert_eq!(
        slice8.len(),
        20,
        "12 system verbs and 8 node verbs on agent.mgmt: {slice8:?}"
    );
    let ops: std::collections::BTreeSet<&str> = all().map(|c| c.op).collect();
    for (op, why) in OWED_ALLOW {
        assert!(
            ops.contains(op),
            "OWED_ALLOW names {op}, no table row ({why})"
        );
    }
    for op in ops {
        let row = spec(op);
        assert!(
            row.authorities.node && row.class == RouteClass::Builtin,
            "{op}"
        );
        let rows: Vec<&Case> = all().filter(|c| c.op == op).collect();
        let has = |k: Option<&str>| {
            rows.iter().any(|c| match (c.expect, k) {
                (Expect::Allow(_), None) => true,
                (Expect::Deny(x), Some(y)) => x == y,
                _ => false,
            })
        };
        let owed = OWED_ALLOW.iter().find(|(o, _)| *o == op);
        assert_eq!(
            has(None),
            owed.is_none(),
            "{op}: an ALLOW row exactly when no OWED_ALLOW entry names it ({owed:?})"
        );
        assert!(has(Some(UNAUTH)), "{op}: no unauthenticated row");
        assert_eq!(
            has(Some(DENIED)),
            !row.roles.is_empty(),
            "{op}: roles {:?}",
            row.roles
        );
    }
    let claim = spec("local.node.claim");
    assert!(claim.class == RouteClass::LocalOnly && claim.roles.is_empty());
}

/// `node claim` (`local.node.claim`) over a real Unix socket, the shipping CLI with the password on its stdin
/// (`--password-fd 0`).
/// - DENY (non-root peer): the real accept loop (`local::serve`) reads the peer's uid from `SO_PEERCRED`; this test's
///   uid is not 0, so it is 403 `MGT_LOCAL_ONLY_OPERATION`, exit 4, the oracle's problem, and the claim stays open.
/// - ALLOW: needs a uid-0 peer. Run as root it is the real accept loop; otherwise the socket is served by the tests'
///   door (`local::respond` with uid 0: only the kernel's `SO_PEERCRED` read is replaced). Exit 0, `result.account_id`
///   is the principal `/v1/me` names after a login with the claimed password.
/// - DENY (claimed): a second claim is the closed bootstrap (`AUZ_BOOTSTRAP_CLOSED`, not_found, exit 5), the problem
///   the oracle's own request on the same socket gets.
#[test]
fn node_claim_allow_and_deny_over_the_local_socket() {
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let cli = |d: &Path, sock: &Path| {
        let argv = [
            "node",
            "claim",
            "--admin",
            "admin",
            "--password-fd",
            "0",
            "--socket",
        ];
        let argv = [&argv[..], &[sock.to_str().unwrap()]].concat();
        let ran = stack::run(stack::ctl_bin(), d, &argv, Some(&format!("{PW}\n")));
        (ran.code, ran.envelope())
    };
    // the oracle: this test's own claim request on the same socket
    let oracle = |sock: &Path, key: &str| -> (u16, Value) {
        let mut u = std::os::unix::net::UnixStream::connect(sock).unwrap();
        u.write_all(&stack::claim_request(key)).unwrap();
        let mut out = String::new();
        u.read_to_string(&mut out).unwrap();
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        (
            head[9..12].parse().unwrap(),
            serde_json::from_str(body).unwrap(),
        )
    };
    let denied = |(rc, env): (i32, Value),
                  (st, problem): (u16, Value),
                  kind: &str,
                  status: u16,
                  code: &str| {
        assert_eq!((rc, st), (exit_for(kind), status), "{env}");
        assert_eq!(
            (&env["error"]["kind"], &problem["detail_code"]),
            (&json!(kind), &json!(code))
        );
        assert_eq!(
            masked(env["error"]["problem"].clone()),
            masked(problem),
            "{env}"
        );
    };
    let new_host = |tag: &str| {
        let d = stack::tmp_dir(tag);
        let id = stack::node_identity(&d.join("node"));
        let host = Arc::new(stack::bare_host(&id));
        let bound = rt.block_on(async { crate::mgmt::local::bind(&d.join("run")) });
        let (l, sock) = bound.unwrap();
        (d, id, host, l, sock)
    };
    let probe = stack::tmp_dir("uid");
    let root = std::fs::metadata(&probe).unwrap().uid() == 0;
    let _ = std::fs::remove_dir(&probe);

    if root {
        tracing::warn!(
            "node e2e: run as root, the non-root DENY of node claim has no peer (NOT_AVAILABLE)"
        );
    } else {
        let (d, id, host, l, sock) = new_host("claim-deny");
        rt.spawn(crate::mgmt::local::serve(l, Arc::clone(&host)));
        let ran = cli(&d, &sock);
        let o = oracle(&sock, "ik_nodee2eclaimdeny0000001");
        denied(ran, o, DENIED, 403, "MGT_LOCAL_ONLY_OPERATION");
        // nothing was consumed: the claim is still open to uid 0
        let again = stack::claim_request("ik_nodee2eclaimafter000001");
        assert_eq!(rt.block_on(stack::ask_local(&host, 0, &again)).0, 201);
        drop(id);
        let _ = std::fs::remove_dir_all(&d);
    }

    let (d, id, host, l, sock) = new_host("claim-allow");
    if root {
        rt.spawn(crate::mgmt::local::serve(l, Arc::clone(&host)));
    } else {
        let h = Arc::clone(&host);
        rt.spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let h = Arc::clone(&h);
                tokio::spawn(async move { crate::mgmt::local::respond(&mut s, 0, &h).await });
            }
        });
    }
    let (rc, env) = cli(&d, &sock);
    assert_eq!(
        (rc, &env["operation"]),
        (0, &json!("local.node.claim")),
        "{env}"
    );
    assert_eq!(
        env["result"]["session"]["restricted_host_maintenance"],
        json!(true),
        "{env}"
    );
    // the oracle: a login with the claimed password, then /v1/me, names the account the CLI printed
    let login = stack::login_body("admin");
    let login = format!(
        "POST /v1/auth/sessions HTTP/1.1\r\ncontent-length: {}\r\n\r\n{login}",
        login.len()
    );
    let (st, body) = rt.block_on(stack::ask_mgmt(&host, login.as_bytes()));
    assert_eq!(st, 201, "{body}");
    let token = serde_json::from_str::<Value>(&body).unwrap()["access_token"].clone();
    let me = format!(
        "GET /v1/me HTTP/1.1\r\nauthorization: Bearer {}\r\n\r\n",
        token.as_str().unwrap()
    );
    let (st, body) = rt.block_on(stack::ask_mgmt(&host, me.as_bytes()));
    let me: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (st, &env["result"]["account_id"]),
        (200, &me["principal_id"]),
        "{me}"
    );
    assert!(
        me["roles"]
            .as_array()
            .unwrap()
            .contains(&json!("node.admin")),
        "{me}"
    );

    // DENY: the claim is single-use
    let ran = cli(&d, &sock);
    let o = oracle(&sock, "ik_nodee2eclaimtwice000001");
    denied(ran, o, "not_found", 404, "AUZ_BOOTSTRAP_CLOSED");
    drop(rt);
    drop(id);
    let _ = std::fs::remove_dir_all(&d);
}

/// An Ed25519 SubjectPublicKeyInfo PEM (the public key bytes 1..=32), `recovery policy set --public-key-file`.
const RECOVERY_PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\n-----END PUBLIC KEY-----\n";
/// A well-formed console binding ID no binding has.
const CB: &str = "cb_00000000000000000000000001";

/// S2.19 plan slice 15: the other `agent.mgmt.local` verbs over a real Unix socket, the shipping CLI with `--socket`.
/// Every `/local/v1` route and LocalOnly row there is node-root only (SEAM-17 OD-MGT-13).
/// - DENY (non-root peer, the real accept loop `local::serve`): `recovery policy show|set`, `development status`,
///   `node claim-info`, `console unregister` and `console renew` are each 403 `MGT_LOCAL_ONLY_OPERATION`, exit 4, the
///   problem the oracle's own request on the same socket gets; `claim-info` writes no secret file.
/// - ALLOW (a uid-0 peer: the real accept loop when run as root, else the tests' door `local::respond` with uid 0):
///   `recovery policy show` exits 0 with `result` the oracle's body.
/// - Owed ALLOWs (a later slice): `development status` needs the development-mode state machine (the bare host
///   answers 503); `node claim-info` mints a new secret each call (no replayable oracle body); `recovery policy set`
///   sends a key the CLI mints (no `--idempotency-key`), so the oracle cannot replay it; `console unregister|renew`
///   need a console binding.
#[test]
fn local_verbs_allow_and_deny_over_the_local_socket() {
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    for op in [
        "local.recovery.policy.get",
        "local.recovery.policy.update",
        "system.console_bindings.delete",
        "system.console_bindings.credentials_renew",
        "system.console_bindings.revoke",
    ] {
        let row = spec(op);
        assert!(
            row.class == RouteClass::LocalOnly && row.roles.is_empty(),
            "{op}"
        );
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let d = stack::tmp_dir("local-verbs");
    let key_file = d.join("recovery.pub");
    std::fs::write(&key_file, RECOVERY_PUB_PEM).unwrap();
    let key_file = key_file.to_str().unwrap().to_owned();
    let secret_out = d.join("claim-secret");
    let secret_path = secret_out.to_str().unwrap().to_owned();
    let cli = |sock: &Path, argv: &[&str]| {
        let argv = [argv, &["--socket", sock.to_str().unwrap()]].concat();
        let ran = stack::run(stack::ctl_bin(), &d, &argv, None);
        let env: Value = serde_json::from_str(&ran.stdout).unwrap_or_else(
            |e| json!({"no_envelope": e.to_string(), "stdout": ran.stdout, "stderr": ran.stderr}),
        );
        (ran.code, env)
    };
    // the oracle: this test's own request on the same socket
    let oracle = |sock: &Path, req: &str| -> (u16, Value) {
        let mut u = std::os::unix::net::UnixStream::connect(sock).unwrap();
        u.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        u.read_to_string(&mut out).unwrap();
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        (
            head[9..12].parse().unwrap(),
            serde_json::from_str(body).unwrap_or(Value::Null),
        )
    };
    let policy_path = spec("local.recovery.policy.get").path_template;
    let get = |path: &str| format!("GET {path} HTTP/1.1\r\nhost: localhost\r\n\r\n");
    let post = |path: &str, body: &str| {
        format!(
            "POST {path} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
             idempotency-key: ik_nodee2elocalverbs000001\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let unregister = spec("system.console_bindings.delete")
        .path_template
        .replace("{binding_id}", CB);
    let renew = spec("system.console_bindings.credentials_renew")
        .path_template
        .replace("{binding_id}", CB);
    let revoke = spec("system.console_bindings.revoke")
        .path_template
        .replace("{binding_id}", CB);
    let new_host = |tag: &str| {
        let id = stack::node_identity(&d.join(tag));
        let host = Arc::new(stack::bare_host(&id));
        let bound = rt.block_on(async { crate::mgmt::local::bind(&d.join(tag).join("run")) });
        let (l, sock) = bound.unwrap();
        (id, host, l, sock)
    };
    let probe = stack::tmp_dir("uid");
    let root = std::fs::metadata(&probe).unwrap().uid() == 0;
    let _ = std::fs::remove_dir(&probe);

    let mut failed: Vec<String> = Vec::new();
    if root {
        tracing::warn!(
            "node e2e: run as root, the non-root DENY of the local verbs has no peer (NOT_AVAILABLE)"
        );
    } else {
        let (id, host, l, sock) = new_host("deny");
        rt.spawn(crate::mgmt::local::serve(l, Arc::clone(&host)));
        let rows: [(&str, Vec<&str>, String); 7] = [
            (
                "recovery.policy.show",
                vec!["recovery", "policy", "show"],
                get(policy_path),
            ),
            (
                "recovery.policy.set",
                vec!["recovery", "policy", "set", "--public-key-file", &key_file],
                post(policy_path, r#"{"keys":[]}"#),
            ),
            (
                "development.status",
                vec!["development", "status"],
                get("/local/v1/development"),
            ),
            (
                "node.claim-info",
                vec!["node", "claim-info", "--secret-out", &secret_path],
                post(nv_stx_mgmt_api::auth::LOCAL_CLAIM_INFO_PATH, ""),
            ),
            (
                "console.unregister",
                vec!["console", "unregister", CB],
                format!("DELETE {unregister} HTTP/1.1\r\nhost: localhost\r\n\r\n"),
            ),
            (
                "console.renew",
                vec!["console", "renew", CB],
                post(&renew, "{}"),
            ),
            (
                "console.revoke",
                vec!["console", "revoke", CB],
                format!("POST {revoke} HTTP/1.1\r\nhost: localhost\r\ncontent-length: 0\r\n\r\n"),
            ),
        ];
        // every agent.mgmt.local verb of LOCAL_VERBS has its DENY row here
        let ids: std::collections::BTreeSet<&str> = rows.iter().map(|r| r.0).collect();
        assert_eq!(ids, local_verbs_of("mgmt"));
        for (_, argv, req) in rows {
            let (rc, env) = cli(&sock, &argv);
            let (st, problem) = oracle(&sock, &req);
            let ok = rc == exit_for(DENIED)
                && st == 403
                && env["ok"] == json!(false)
                && env["error"]["kind"] == json!(DENIED)
                && problem["detail_code"] == json!("MGT_LOCAL_ONLY_OPERATION")
                && masked(env["error"]["problem"].clone()) == masked(problem.clone());
            if !ok {
                failed.push(format!(
                    "[DENY {}] exit {rc} (want {}), envelope {env}, oracle {st} {problem}",
                    argv.join(" "),
                    exit_for(DENIED)
                ));
            }
        }
        if secret_out.exists() {
            failed.push("[DENY node claim-info] a secret file was written".to_owned());
        }
        drop(id);
    }

    let (id, host, l, sock) = new_host("allow");
    if root {
        rt.spawn(crate::mgmt::local::serve(l, Arc::clone(&host)));
    } else {
        let h = Arc::clone(&host);
        rt.spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let h = Arc::clone(&h);
                tokio::spawn(async move { crate::mgmt::local::respond(&mut s, 0, &h).await });
            }
        });
    }
    // the agent.mgmt.local verbs whose ALLOW LOCAL_VERBS says is driven: this one
    let driven: std::collections::BTreeSet<&str> = LOCAL_VERBS
        .iter()
        .filter(|v| v.1 == "mgmt" && v.2.is_none())
        .map(|v| v.0)
        .collect();
    assert_eq!(driven, ["recovery.policy.show"].into_iter().collect());
    let (rc, env) = cli(&sock, &["recovery", "policy", "show"]);
    let (st, body) = oracle(&sock, &get(policy_path));
    if !(rc == 0
        && st == 200
        && env["ok"] == json!(true)
        && env["operation"] == json!("local.recovery.policy.get")
        && masked(env["result"].clone()) == masked(body.clone()))
    {
        failed.push(format!(
            "[ALLOW recovery policy show] exit {rc}, envelope {env}, oracle {st} {body}"
        ));
    }
    drop(rt);
    drop(id);
    assert!(
        failed.is_empty(),
        "{} local-verb cases failed:\n{}",
        failed.len(),
        failed.join("\n")
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// The command IDs [`LOCAL_VERBS`] gives the socket test `socket`.
fn local_verbs_of(socket: &str) -> std::collections::BTreeSet<&'static str> {
    LOCAL_VERBS
        .iter()
        .filter(|v| v.1 == socket)
        .map(|v| v.0)
        .collect()
}

/// One request on Unix socket `sock`, this test's own bytes: the status and the JSON body (`null` when none).
fn unix_ask(sock: &std::path::Path, req: &[u8]) -> (u16, Value) {
    use std::io::{Read, Write};
    let mut u = std::os::unix::net::UnixStream::connect(sock).unwrap();
    u.write_all(req).unwrap();
    let mut out = String::new();
    let _ = u.read_to_string(&mut out);
    let (head, body) = out
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("oracle: no HTTP answer on {}: {out:?}", sock.display()));
    (
        head[9..12].parse().unwrap(),
        serde_json::from_str(body).unwrap_or(Value::Null),
    )
}

/// One local-socket DENY row: the CLI's exit and envelope against the oracle's status and problem; `Err` names what
/// differs.
fn local_deny(
    id: &str,
    (rc, env): (i32, &Value),
    (st, problem): (u16, &Value),
    kind: &str,
    status: u16,
) -> Result<(), String> {
    let ok = rc == exit_for(kind)
        && st == status
        && env["ok"] == json!(false)
        && env["error"]["kind"] == json!(kind)
        && masked(env["error"]["problem"].clone()) == masked(problem.clone());
    if ok {
        Ok(())
    } else {
        Err(format!(
            "[DENY {id}] exit {rc} (want {} for {kind}), envelope {env}, oracle {st} (want {status}) {problem}",
            exit_for(kind)
        ))
    }
}

/// S2.19 plan slice 15: the `agent.recovery.local` and `agent.admin.local` verbs over their real sockets (bound by
/// `recovery::socket::bind` and `admin::bind` under a runtime directory, served by their own accept loops on the
/// stack's claim host and a development-mode state machine opened as `lifecycle/serve.rs` opens it), the shipping CLI
/// with `--socket`.
/// - DENY (`agent.recovery.local`, any peer): `recovery status` with a recovery token the node never issued is 401
///   (exit 3), the problem the oracle's own request with the same token gets (the session is verified first,
///   socket.rs:325-331). So do `recovery evidence|resume|providers install|bundles import|journal rebuild|
///   control-state create`, each against the oracle's request on its own registry row, and every envelope carries the
///   problem's `detail_code` (the CLI prints a refusal on stdout, S2.19 §8). `recovery login` with a key no recovery policy names is 401 `AUZ_LOGIN_FAILED`, the problem the oracle's own challenge and
///   signed session with the same key get, and no token file is written.
/// - DENY (`agent.admin.local`, a non-root peer): `development enable|disable|rotate-mk|requalify`, `core update` and
///   `trust reprovision` are 403 `MGT_LOCAL_ONLY_OPERATION` (exit 4), the oracle's problem.
/// - Every ALLOW here is owed ([`LOCAL_VERBS`] and [`OWED_VERBS`] name why).
#[test]
fn recovery_and_admin_verbs_deny_over_their_sockets() {
    use aws_lc_rs::signature::KeyPair as _;
    use nv_stx_mgmt_api::recovery as rp;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let d = stack::tmp_dir("recovery-admin");
    let id = stack::node_identity(&d.join("node"));
    let host = Arc::new(stack::bare_host(&id));
    let run = d.join("run");
    std::fs::create_dir_all(run.join("agent")).unwrap();
    for p in [&run, &run.join("agent")] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let gid = std::fs::metadata(&run).unwrap().gid();
    let rl = crate::recovery::socket::bind(&run, gid).unwrap();
    let recovery_sock = rl.path().to_path_buf();
    let (h, handle) = (Arc::clone(&host), rt.handle().clone());
    std::thread::Builder::new()
        .name("node-e2e-recovery".to_owned())
        .spawn(move || crate::recovery::socket::serve(&rl, &h, &handle))
        .unwrap();
    host.recovery.login.set_bound();
    let al = crate::mgmt::admin::bind(&run).unwrap();
    let admin_sock = al.path().to_path_buf();
    let dev = stack::dev_mode(&id, &d);
    std::thread::Builder::new()
        .name("node-e2e-admin".to_owned())
        .spawn(move || crate::mgmt::admin::serve(&al, &dev, None))
        .unwrap();

    // the files the verbs read: a recovery token the node never issued, a fresh Ed25519 key, a policy file
    const UNKNOWN: &str = "nvx1v_unknown";
    let token = d.join("recovery.token");
    stack::write_secret(&token, &format!("{UNKNOWN}\n"));
    let token = token.to_str().unwrap().to_owned();
    let login_token = d.join("login.token");
    let login_path = login_token.to_str().unwrap().to_owned();
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pair = aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let key_file = d.join("recovery.key");
    std::io::Write::write_all(
        &mut std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_file)
            .unwrap(),
        pkcs8.as_ref(),
    )
    .unwrap();
    let key_file = key_file.to_str().unwrap().to_owned();
    let policy = d.join("policy.json");
    std::fs::write(&policy, br#"{"generation":1}"#).unwrap();
    let policy = policy.to_str().unwrap().to_owned();

    let cli = |sock: &Path, argv: &[&str]| {
        let argv = [argv, &["--socket", sock.to_str().unwrap()]].concat();
        let ran = stack::run(stack::ctl_bin(), &d, &argv, None);
        let env: Value = serde_json::from_str(&ran.stdout).unwrap_or_else(
            |e| json!({"no_envelope": e.to_string(), "stdout": ran.stdout, "stderr": ran.stderr}),
        );
        (ran.code, env)
    };
    let mut failed: Vec<String> = Vec::new();

    // agent.recovery.local: the oracle's request is the registry row's method and path with the same unknown token
    let recovery_req = |op: &str, body: &str, extra: &str| {
        let row = spec(op);
        format!(
            "{} {} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {UNKNOWN}\r\ncontent-type: \
             application/json\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n{body}",
            row.method.as_str(),
            row.path_template,
            body.len()
        )
    };
    let tf = ["--token-file", token.as_str()];
    // the session is verified before the body is read (socket.rs:325-331), so each oracle sends its row's method and
    // path with the CLI's headers and a body of the same shape
    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const IK: &str = "ik_node_e2e_recovery_0001";
    let install_body =
        json!({"instance": "cp-023", "release_digest": DIGEST, "expected_generation": 1})
            .to_string();
    let bundle_body = json!({ "staged_artifact_digest": DIGEST }).to_string();
    let ik_header = format!("idempotency-key: {IK}\r\n");
    let recovery_rows: [(&str, Vec<&str>, String); 7] = [
        (
            "recovery.status",
            [&["recovery", "status"][..], &tf].concat(),
            recovery_req("recovery.get", "", ""),
        ),
        (
            "recovery.evidence",
            [&["recovery", "evidence"][..], &tf].concat(),
            recovery_req("recovery.evidence.get", "", ""),
        ),
        (
            "recovery.resume",
            [&["recovery", "resume"][..], &tf].concat(),
            recovery_req("recovery.resume", "", ""),
        ),
        (
            "recovery.providers.install",
            [
                &[
                    "recovery",
                    "providers",
                    "install",
                    "--instance",
                    "cp-023",
                    "--release-digest",
                    DIGEST,
                    "--expected-generation",
                    "1",
                    "--idempotency-key",
                    IK,
                ][..],
                &tf,
            ]
            .concat(),
            recovery_req("recovery.providers.create", &install_body, &ik_header),
        ),
        (
            "recovery.bundles.import",
            [&["recovery", "bundles", "import", DIGEST][..], &tf].concat(),
            recovery_req("recovery.bundles.create", &bundle_body, ""),
        ),
        (
            "recovery.journal.rebuild",
            [&["recovery", "journal", "rebuild"][..], &tf].concat(),
            recovery_req("recovery.journal.rebuild", r#"{"apply":false}"#, ""),
        ),
        (
            "recovery.control-state.create",
            [&["recovery", "control-state", "create"][..], &tf].concat(),
            recovery_req("recovery.control_state.create", "", ""),
        ),
    ];
    let mut driven: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for (vid, argv, req) in &recovery_rows {
        driven.insert(*vid);
        let (rc, env) = cli(&recovery_sock, argv);
        let (st, problem) = unix_ask(&recovery_sock, req.as_bytes());
        if let Err(e) = local_deny(vid, (rc, &env), (st, &problem), UNAUTH, 401) {
            failed.push(e);
        } else if env["error"]["detail_code"].is_null()
            || env["error"]["detail_code"] != problem["detail_code"]
        {
            // the S2.19 §8 envelope: a refusal's registered code reaches the agent, not only its exit
            failed.push(format!(
                "[DENY {vid}] envelope detail_code {} is not the oracle's {}",
                env["error"]["detail_code"], problem["detail_code"]
            ));
        }
    }
    // recovery login: a key no policy names; the oracle runs the same challenge and signed session with that key
    driven.insert("recovery.login");
    let (rc, env) = cli(
        &recovery_sock,
        &[
            "recovery",
            "login",
            "--key-file",
            &key_file,
            "--token-file",
            &login_path,
        ],
    );
    let digest = nv_stx_package::sha256(pair.public_key().as_ref());
    let key_id = rp::key_id(&digest);
    let post = |path: &str, body: &str| {
        format!(
            "POST {path} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let challenge = json!({"key_id": key_id}).to_string();
    let (st, ch) = unix_ask(
        &recovery_sock,
        post(spec("recovery.challenges.create").path_template, &challenge).as_bytes(),
    );
    assert_eq!(st, 201, "oracle: recovery challenge: {ch}");
    let nonce: [u8; rp::NONCE_LEN] = rp::b64url_decode(ch["challenge"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let signature = pair.sign(&rp::login_message(
        ch["audience"].as_str().unwrap(),
        &nonce,
        &digest,
    ));
    let session = json!({
        "key_id": key_id,
        "challenge": ch["challenge"],
        "signature": rp::b64url_encode(signature.as_ref()),
    })
    .to_string();
    let (st, problem) = unix_ask(
        &recovery_sock,
        post(spec("recovery.sessions.create").path_template, &session).as_bytes(),
    );
    if let Err(e) = local_deny("recovery.login", (rc, &env), (st, &problem), UNAUTH, 401) {
        failed.push(e);
    } else if problem["detail_code"] != json!("AUZ_LOGIN_FAILED") {
        failed.push(format!(
            "[DENY recovery.login] not AUZ_LOGIN_FAILED: {problem}"
        ));
    }
    if login_token.exists() {
        failed.push("[DENY recovery.login] a token file was written".to_owned());
    }
    assert_eq!(driven, local_verbs_of("recovery"));

    // agent.admin.local: refused to a non-root peer before its body is read
    let probe = stack::tmp_dir("uid");
    let root = std::fs::metadata(&probe).unwrap().uid() == 0;
    let _ = std::fs::remove_dir(&probe);
    if root {
        tracing::warn!(
            "node e2e: run as root, the non-root DENY of the agent.admin.local verbs has no peer (NOT_AVAILABLE)"
        );
    } else {
        let admin_req = |path: &str, body: &str| {
            format!(
                "POST {path} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
                 idempotency-key: ik_nodee2eadminlocal0000001\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let reason = r#"{"reason":"node e2e"}"#;
        let admin_rows: [(&str, Vec<&str>, String); 6] = [
            (
                "development.enable",
                vec![
                    "development",
                    "enable",
                    "--data-area",
                    "node-e2e/area",
                    "--reason",
                    "node e2e",
                ],
                admin_req(
                    "/local/v1/development/enable",
                    r#"{"disposable_data_area":"node-e2e/area","reason":"node e2e"}"#,
                ),
            ),
            (
                "development.disable",
                vec!["development", "disable", "--reason", "node e2e"],
                admin_req("/local/v1/development/disable", reason),
            ),
            (
                "development.rotate-mk",
                vec!["development", "rotate-mk", "--reason", "node e2e"],
                admin_req("/local/v1/identity/rotate-mk", reason),
            ),
            (
                "development.requalify",
                vec!["development", "requalify", "--reason", "node e2e"],
                admin_req("/local/v1/development/requalify", reason),
            ),
            (
                "core.update",
                vec!["core", "update", "--artifact", STAGED_DIGEST],
                admin_req(
                    "/local/v1/core/update",
                    &json!({"artifact": STAGED_DIGEST}).to_string(),
                ),
            ),
            (
                "trust.reprovision",
                vec!["trust", "reprovision", "--file", &policy],
                admin_req("/local/v1/trust/reprovision", r#"{"generation":1}"#),
            ),
        ];
        let ids: std::collections::BTreeSet<&str> = admin_rows.iter().map(|r| r.0).collect();
        assert_eq!(ids, local_verbs_of("admin"));
        for (vid, argv, req) in &admin_rows {
            let (rc, env) = cli(&admin_sock, argv);
            let (st, problem) = unix_ask(&admin_sock, req.as_bytes());
            match local_deny(vid, (rc, &env), (st, &problem), DENIED, 403) {
                Err(e) => failed.push(e),
                Ok(()) if problem["detail_code"] != json!("MGT_LOCAL_ONLY_OPERATION") => {
                    failed.push(format!(
                        "[DENY {vid}] not MGT_LOCAL_ONLY_OPERATION: {problem}"
                    ));
                }
                Ok(()) => {}
            }
        }
    }
    drop(rt);
    assert!(
        failed.is_empty(),
        "{} recovery/admin cases failed:\n{}",
        failed.len(),
        failed.join("\n")
    );
    drop(id);
    let _ = std::fs::remove_dir_all(&d);
}

/// S2.19 plan slice 15, against the shipping CLI's own command table (`nv-stxctl schema`, an oracle independent of
/// these tables): every command of the backfill's families ([`BACKFILL_FAMILIES`], and every `local` command) has
/// table rows (a row's argv starts with its words) or a [`LOCAL_VERBS`] entry, or else an [`OWED_VERBS`] entry, never
/// both; every [`LOCAL_VERBS`] and [`OWED_VERBS`] entry names such a command.
#[test]
fn every_backfill_verb_has_rows_or_an_owed_entry() {
    let d = stack::tmp_dir("schema");
    let ran = stack::run(stack::ctl_bin(), &d, &["schema"], None);
    assert_eq!(ran.code, 0, "nv-stxctl schema: {}", ran.stderr);
    let doc: Value = serde_json::from_str(&ran.stdout).unwrap();
    let mut family: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let mut missing: Vec<String> = Vec::new();
    // under the default `--output agent` the document is the envelope's result
    let commands = doc["commands"]
        .as_array()
        .or_else(|| doc["result"]["commands"].as_array())
        .unwrap_or_else(|| panic!("nv-stxctl schema printed no commands array"));
    for c in commands {
        let id = c["id"].as_str().unwrap();
        if !(c["transport"] == json!("local")
            || BACKFILL_FAMILIES.iter().any(|p| id.starts_with(p)))
        {
            continue;
        }
        family.insert(id);
        let words: Vec<&str> = c["words"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap())
            .collect();
        let rows = TABLES
            .iter()
            .flat_map(|t| t.iter())
            .any(|r| r.argv.len() >= words.len() && r.argv[..words.len()] == words[..])
            || LOCAL_VERBS.iter().any(|v| v.0 == id);
        let owed = OWED_VERBS.iter().any(|v| v.0 == id);
        match (rows, owed) {
            (false, false) => missing.push(format!("{id}: no rows and no OWED_VERBS entry")),
            (true, true) => missing.push(format!("{id}: rows and an OWED_VERBS entry")),
            _ => {}
        }
    }
    for v in LOCAL_VERBS
        .iter()
        .map(|v| v.0)
        .chain(OWED_VERBS.iter().map(|v| v.0))
    {
        if !family.contains(v) {
            missing.push(format!(
                "{v}: named here, not a backfill-family command of nv-stxctl schema"
            ));
        }
    }
    let _ = std::fs::remove_dir_all(&d);
    assert!(
        missing.is_empty(),
        "{} backfill verbs ({} in the families):\n{}",
        missing.len(),
        family.len(),
        missing.join("\n")
    );
}

/// The repository root (this crate is `services/nv-stx-agent`).
fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// S2.19 slice 15 (iii), XO ruling (D), ALLOW: every [`Owed::Elsewhere`] entry names a `scenario.toml` under
/// `tests/scenarios/` in the tree and evidence [`owed_elsewhere_refusal`] accepts (a PLANNED register row, or the
/// scenario's own passing run record under `evidence/runs/`), and its scenario has a `ctl` step of the verb's own
/// words (the command ID's dot-separated words, as `nv-stxctl schema` names them); the nine S3-served verbs are such
/// entries; every other entry says why it is owed.
#[test]
fn owed_elsewhere_entries_name_a_scenario_and_evidence_in_the_tree() {
    let root = repo_root();
    let mut elsewhere = 0;
    for (id, owed) in OWED_VERBS {
        let (scenario, evidence) = match owed {
            Owed::Why(why) => {
                assert!(!why.is_empty(), "{id}: an owed verb says why");
                continue;
            }
            Owed::Elsewhere { scenario, evidence } => (scenario, *evidence),
        };
        elsewhere += 1;
        assert_eq!(
            owed_elsewhere_refusal(&root, scenario, evidence),
            None,
            "{id}"
        );
        let text = std::fs::read_to_string(root.join(scenario)).unwrap();
        let words = id
            .split('.')
            .map(|w| format!("\"{w}\""))
            .collect::<Vec<_>>()
            .join(", ");
        assert!(
            text.lines().any(|l| {
                l.trim_start().starts_with("ctl ")
                    && (l.contains(&format!("[{words},")) || l.contains(&format!("[{words}]")))
            }),
            "{id}: {scenario} has no ctl step `{words}`"
        );
    }
    assert_eq!(
        elsewhere, 9,
        "the nine S3-served verbs have their rows elsewhere"
    );
}

/// S2.19 slice 15 (iii) DENY: an [`Owed::Elsewhere`] entry is refused when its scenario is not a `scenario.toml`
/// under `tests/scenarios/` in the tree; when it is pending on a register row that is absent or not PLANNED; or when
/// its run is not a directory under `evidence/runs/` (empty, absolute, `..`, elsewhere in the tree, absent), holds no
/// readable `run-record.json`, or holds another scenario's run, a run whose outcome is not `Pass`, or one with no or a
/// failed assertion. PRESERVE: the planned row and the scenario's own passing run in the same fixture tree, and
/// `owed_elsewhere_entries_name_a_scenario_and_evidence_in_the_tree` on the real one.
#[test]
fn owed_elsewhere_entry_without_evidence_in_the_tree_is_refused() {
    let root = stack::tmp_dir("owed");
    let put = |p: &str, text: &str| {
        let f = root.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, text).unwrap();
    };
    let sc = "tests/scenarios/s3/v/scenario.toml";
    put(
        sc,
        "schema = \"nv-stx.scenario.v1\"\ncode    = \"s3\"\nname    = \"v\"\n\n[[actor]]\nname = \"a\"\n",
    );
    put("tests/scenarios/s3/w/scenario.toml", "schema = \"x\"\n");
    put(
        REGISTER,
        "| 2026 (row **planned-1**, PLANNED; append-only) | a | b | c | d | e |\n\
         | 2026 (row **done-1**, OUTCOME) | a | b | c | d | e |\n",
    );
    let record = |run_id: &str, outcome: &str, passed: &[bool]| {
        let a: Vec<Value> = passed
            .iter()
            .map(|p| json!({"id": "x", "passed": p}))
            .collect();
        json!({"run_id": run_id, "outcome": outcome, "assertions": a}).to_string()
    };
    put(
        "evidence/runs/good/run-record.json",
        &record("s3.v.20261123T000000Z", "Pass", &[true, true]),
    );
    put(
        "evidence/runs/failed-run/run-record.json",
        &record("s3.v.20261123T000000Z", "ProductFailure", &[true, false]),
    );
    put(
        "evidence/runs/no-data/run-record.json",
        &record("s3.v.20261123T000000Z", "NoData", &[]),
    );
    put(
        "evidence/runs/other-scenario/run-record.json",
        &record("s3.vv.20261123T000000Z", "Pass", &[true]),
    );
    put(
        "evidence/runs/no-assertions/run-record.json",
        &record("s3.v.20261123T000000Z", "Pass", &[]),
    );
    put(
        "evidence/runs/one-failed/run-record.json",
        &record("s3.v.20261123T000000Z", "Pass", &[true, false]),
    );
    put("evidence/runs/garbled/run-record.json", "not json");
    std::fs::create_dir_all(root.join("evidence/runs/empty")).unwrap();
    put(
        "tests/elsewhere/run/run-record.json",
        &record("s3.v.20261123T000000Z", "Pass", &[true]),
    );
    let pending = |register_row| Evidence::Pending { register_row };
    for (scenario, evidence, why) in [
        (
            "tests/scenarios/s3/none/scenario.toml",
            Evidence::Run("evidence/runs/good"),
            "is not a scenario.toml under tests/scenarios/",
        ),
        (
            REGISTER,
            Evidence::Run("evidence/runs/good"),
            "is not a scenario.toml under tests/scenarios/",
        ),
        (
            "tests/scenarios/s3/w/scenario.toml",
            Evidence::Run("evidence/runs/good"),
            "has no header code and name",
        ),
        (sc, pending(""), "names no PLANNED register row ``"),
        (
            sc,
            pending("absent-1"),
            "no PLANNED register row `absent-1`",
        ),
        (sc, pending("done-1"), "no PLANNED register row `done-1`"),
        (
            sc,
            Evidence::Run(""),
            "is no directory under evidence/runs/",
        ),
        (
            sc,
            Evidence::Run("/etc"),
            "is no directory under evidence/runs/",
        ),
        (
            sc,
            Evidence::Run("evidence/runs/../runs/good"),
            "is no directory under evidence/runs/",
        ),
        (
            sc,
            Evidence::Run("evidence/runs/never-ran"),
            "is no directory under evidence/runs/",
        ),
        (
            sc,
            Evidence::Run("evidence/runs/good/run-record.json"),
            "is no directory under evidence/runs/",
        ),
        (
            sc,
            Evidence::Run("tests/elsewhere/run"),
            "is no directory under evidence/runs/",
        ),
        (
            sc,
            Evidence::Run("evidence/runs/empty"),
            "holds no readable run-record.json",
        ),
        (
            sc,
            Evidence::Run("evidence/runs/garbled"),
            "holds no readable run-record.json",
        ),
        (
            sc,
            Evidence::Run("evidence/runs/other-scenario"),
            "is not a run of s3.v.*",
        ),
        (
            sc,
            Evidence::Run("evidence/runs/failed-run"),
            "outcome is \"ProductFailure\", not Pass",
        ),
        (
            sc,
            Evidence::Run("evidence/runs/no-data"),
            "outcome is \"NoData\", not Pass",
        ),
        (
            sc,
            Evidence::Run("evidence/runs/no-assertions"),
            "has no assertions, or one did not pass",
        ),
        (
            sc,
            Evidence::Run("evidence/runs/one-failed"),
            "has no assertions, or one did not pass",
        ),
    ] {
        let e = owed_elsewhere_refusal(&root, scenario, evidence)
            .unwrap_or_else(|| panic!("{scenario} / {evidence:?} was accepted"));
        assert!(e.contains(why), "{scenario} / {evidence:?}: {e}");
    }
    // PRESERVE: the planned row, and the scenario's own passing run
    assert_eq!(
        owed_elsewhere_refusal(&root, sc, pending("planned-1")),
        None
    );
    assert_eq!(
        owed_elsewhere_refusal(&root, sc, Evidence::Run("evidence/runs/good")),
        None
    );
    std::fs::remove_dir_all(&root).unwrap();
}
