//! Generator `route-registry` (SEAM-17 §3.2, §3.25; SEAM-01 §3.17): `schemas/openapi/route-registry.v1.json` plus the
//! document frame `schemas/openapi/components.v1.json` → `crates/nv-stx-mgmt-api/src/generated/routes.rs` (`ROUTES`,
//! `REGISTRY_VERSION`) and `schemas/openapi/nv-stx-management.v1.openapi.json`.
//!
//! The registry is validated before anything is rendered. A duplicate `(method, path)` (parameters compared by
//! position, not name) or operation, an operation name that breaks §3.2's spelling rule, an action other than
//! `mgmt:<operation>`, a schema name that is not a key of the frame's `components.schemas`, and a path template whose
//! parameter is not `{snake_case}` (or has no `path_params` schema) all fail `cargo xtask codegen` and `--check`.
//!
//! The OpenAPI document lives outside this generator's `out_dir`, so it is registered as an extra output
//! ([`EXTRA_OUTPUTS`]): `--check` reads it from disk and compares it byte for byte with what this generator renders now.
//! It carries no `@generated` header (JSON has no comments); its description names the generator instead.

use crate::codegen::header_for;
use crate::util::read;
use anyhow::{Result, bail};
use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

/// Generator name in the header.
pub const NAME: &str = "route-registry";
/// Generator version in the header.
pub const VERSION: &str = "1";
/// Output directory of the Rust table.
pub const OUT_DIR: &str = "crates/nv-stx-mgmt-api/src/generated";
/// Source registry.
pub const SOURCE: &str = "schemas/openapi/route-registry.v1.json";
/// The document frame: `info`, `servers` and `components`.
pub const COMPONENTS: &str = "schemas/openapi/components.v1.json";
/// The generated OpenAPI document.
pub const OPENAPI: &str = "schemas/openapi/nv-stx-management.v1.openapi.json";
/// Outputs outside [`OUT_DIR`] that `--check` compares too.
pub const EXTRA_OUTPUTS: &[&str] = &[OPENAPI];

/// The `page_size` default of SEAM-17 §3.5 (a row's `page_bounds` override the bounds; the default is moved inside them).
const PAGE_SIZE_DEFAULT: u32 = 100;

/// The one route served without a session (SEAM-17 OD-MGT-27): its OpenAPI `security` is empty.
const AUTH_ENTRY: (&str, &str) = ("POST", "/v1/auth/sessions");
/// The routes a service caller reaches by its `svc` leaf over mutual TLS, never with a session (SEAM-13 §3.13.1; SEAM-17
/// §3.21.3 the KMS relay hop): their OpenAPI `security` is `serviceClient`.
const SERVICE_CLIENT: [(&str, &str); 1] = [("POST", "/v1/system/kms/admin-requests")];
/// Rows whose action is another row's (operation, the operation whose `mgmt:` action it takes): one permission for two
/// views of the same data. S4.21: the racks SSE stream (#2551, SEAM-18 §3.21) and the racks fast-session ticket (tasks
/// 3-4, SEAM-18 §3.22) are authorized by the snapshot's read action, so a role that may read the snapshot may follow it
/// and open the fast view, and no second grant can split them. Mirrored in `nv-stx-mgmt-api`'s `route` test.
/// ProductDispatch POSTs that issue an ephemeral credential and change no product state: audited, never keyed
/// (idempotency `not_applicable`), the same class as the builtin [`AUTH_ENTRY`]. A retry issues a fresh credential;
/// storing one to replay it would be new state. S4.21's racks fast-session ticket (SEAM-18 §3.22; XO ruling, 15 November
/// 2026 21:4x). Every other ProductDispatch mutation keeps the method rule.
pub(crate) const CREDENTIAL_ISSUE: [(&str, &str); 1] = [(
    "POST",
    "/v1/namespaces/{namespace_id}/observability/racks/sessions",
)];
pub(crate) const SHARED_ACTIONS: [(&str, &str); 2] = [
    (
        "namespaces.observability.racks.stream",
        "namespaces.observability.racks.read",
    ),
    (
        "namespaces.observability.racks.sessions.create",
        "namespaces.observability.racks.read",
    ),
];
/// The recovery family (SEAM-17 §3.19): exactly the `recovery` class's paths.
const RECOVERY_PREFIX: &str = "/v1/recovery";
/// The recovery socket's two pre-authentication `POST`s.
const RECOVERY_PRE_AUTH: [&str; 2] = ["/v1/recovery/challenges", "/v1/recovery/sessions"];
/// The classes the network document leaves out: served on a local socket only.
pub(crate) const OFF_NETWORK: [&str; 2] = ["local_only", "recovery"];
/// The node roles a row may require (WP-M0-07 task 7; SEAM-14 node roles the host enforces today): `node.admin`, and
/// the two a node administrator grants to node-local accounts (`system.accounts.create`).
const NODE_ROLES: [&str; 3] = ["node.admin", "node.operator", "node.read-only"];
/// `node.kms-officer` (SEAM-14 §3.19): granted only on a KMS card, from the unseal manifest, so only a KMS card's own
/// rows (operations under [`KMS_OFFICER_OPERATIONS`]) may require it (the SEAM-17 owner's ruling on #2723, 16 November
/// 2026: the officer unseal-share route).
const KMS_OFFICER_ROLE: &str = "node.kms-officer";
/// The operation prefix of the rows that may require [`KMS_OFFICER_ROLE`].
const KMS_OFFICER_OPERATIONS: &str = "system.kms.";
/// SEAM-17 §3.2 `ProviderRole`: (wire name, `nv_stx_mgmt_api::discovery::ProviderRole` variant), in §3.2 order. A
/// `product_dispatch` row names one of these; the test `provider_roles_match_the_mgmt_api_enum` reads the enum's
/// `as_str` arms from its source, so this table cannot drift from it.
const PROVIDER_ROLES: [(&str, &str); 9] = [
    ("product_admin", "ProductAdmin"),
    ("authorization", "Authorization"),
    ("metadata", "Metadata"),
    ("rack_telemetry", "RackTelemetry"),
    ("telemetry_export", "TelemetryExport"),
    ("s3_adapter", "S3Adapter"),
    ("backup", "Backup"),
    ("kms_admin", "KmsAdmin"),
    ("service_operation", "ServiceOperation"),
];
/// SEAM-17 §3.2 "Reserved prefixes" (INV-MGT-05): `Builtin`, `LocalOnly` or `Recovery` only, never `ProductDispatch`.
const RESERVED_PREFIXES: [&str; 14] = [
    "/v1/auth/",
    "/v1/me",
    "/v1/recovery",
    "/v1/openapi.json",
    "/v1/capabilities",
    "/v1/health",
    "/v1/readiness",
    "/v1/operations",
    "/v1/system/plugin-packages",
    "/v1/system/plugin-installations",
    "/v1/system/upgrades",
    "/v1/system/enrollment-claims",
    "/v1/system/console-bindings",
    "/local/v1/",
];
/// SEAM-17 §3.25 `x-nv-stx-channel-group` names, in code order 1..=8.
const CHANNEL_GROUPS: [(&str, &str); 8] = [
    ("observe", "Observe"),
    ("packages", "Packages"),
    ("installations", "Installations"),
    ("core_upgrade", "CoreUpgrade"),
    ("node_config", "NodeConfig"),
    ("service_ops", "ServiceOps"),
    ("dev", "Dev"),
    ("transfer", "Transfer"),
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    #[serde(rename = "x-nv-stx-seam")]
    seam: String,
    #[serde(rename = "x-nv-stx-seam-version")]
    seam_version: String,
    schema: String,
    registry_version: u16,
    description: String,
    path_params: BTreeMap<String, Value>,
    routes: Vec<Row>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    operation: String,
    method: String,
    path_template: String,
    authorities: Vec<String>,
    class: Class,
    action: Action,
    roles: Vec<String>,
    body: Body,
    idempotency: String,
    revision: String,
    async_kind: Option<String>,
    feature: String,
    channel_delegable: bool,
    channel_group: Option<String>,
    page_bounds: Option<Bounds>,
    dev_only: bool,
    audit_code: Option<u16>,
    /// (S4.18 B3a; SEAM-17 owner nv-stx's ruling (a), 16 November 2026) A `POST` that changes nothing: no key, no
    /// 201/202, no `Location`, no operation, no If-Match, and a `Cache-Control: no-store` success header. Absent is
    /// `false`.
    #[serde(default)]
    non_mutating: bool,
    #[serde(default)]
    request_schema: Option<String>,
    #[serde(default)]
    response_schema: Option<String>,
    openapi: Doc,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Class {
    kind: String,
    #[serde(default)]
    stage: Option<String>,
    /// `product_dispatch` only: the SEAM-17 §3.2 `ProviderRole` wire name of the handler that serves the row.
    #[serde(default)]
    role: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    fixed: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    kind: String,
    #[serde(default)]
    max_bytes: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bounds {
    min: u32,
    max: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Doc {
    summary: String,
    success: Success,
    problems: Vec<ProblemStatus>,
    #[serde(default)]
    headers: Vec<Header>,
    /// The row's own query words (beyond a paged row's `page_size` and `cursor`), emitted after them.
    #[serde(default)]
    query: Vec<Header>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Success {
    status: u16,
    description: String,
    /// Response headers of the success answer (S6-R19), each emitted with the schema `{type: string}`.
    #[serde(default)]
    headers: Vec<ResponseHeader>,
}

/// One documented header of a success response.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseHeader {
    name: String,
    description: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ProblemStatus {
    Plain(u16),
    Described { status: u16, description: String },
}

impl ProblemStatus {
    fn status(&self) -> u16 {
        match self {
            Self::Plain(s) | Self::Described { status: s, .. } => *s,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    name: String,
    required: bool,
    schema: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    #[serde(rename = "x-nv-stx-seam")]
    seam: String,
    #[serde(rename = "x-nv-stx-seam-version")]
    seam_version: String,
    description: String,
    info: Value,
    servers: Value,
    components: Value,
}

/// A pattern of this file; one that fails to compile matches nothing, so a validation built on it fails closed.
struct Re(Option<Regex>);

impl Re {
    fn is_match(&self, s: &str) -> bool {
        self.0.as_ref().is_some_and(|r| r.is_match(s))
    }
    fn captures<'s>(&self, s: &'s str) -> Option<regex::Captures<'s>> {
        self.0.as_ref().and_then(|r| r.captures(s))
    }
}

fn re(p: &str) -> Re {
    Re(Regex::new(p).ok())
}

/// The template's parameter names, or the reason it is malformed.
fn template_params(t: &str) -> Result<Vec<String>, String> {
    let Some(rest) = t.strip_prefix('/') else {
        return Err("does not start with /".into());
    };
    let (lit, param) = (
        re(r"^[a-z0-9][a-z0-9._-]*$"),
        re(r"^\{([a-z][a-z0-9_]*)\}$"),
    );
    let mut names = vec![];
    for s in rest.split('/') {
        if let Some(c) = param.captures(s) {
            let n = c[1].to_owned();
            if names.contains(&n) {
                return Err(format!("parameter {{{n}}} appears twice"));
            }
            names.push(n);
        } else if s.contains('{') || s.contains('}') {
            return Err(format!("segment `{s}` is not a {{snake_case}} parameter"));
        } else if !lit.is_match(s) || s == "." || s == ".." {
            return Err(format!("segment `{s}` is empty or not a lowercase literal"));
        }
    }
    Ok(names)
}

/// Whether `path` lies under the §3.2 reserved `prefix`: one ending in `/` covers what follows it, any other covers
/// itself and its sub-paths (`/v1/me` covers `/v1/me/x` but not `/v1/metrics`).
fn under_prefix(path: &str, prefix: &str) -> bool {
    if prefix.ends_with('/') {
        path.starts_with(prefix)
    } else {
        path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Every rule violation, each prefixed `SEAM-17 §3.2:`; empty when the registry and frame are valid.
/// Whether the console channel may carry `row` (SEAM-23 §3.12 check 6, INV-CON-14): node authority only (no cluster
/// authority), not a `local_only` or `recovery` class, and not under `/local/` or `/v1/recovery`.
fn channel_carriable(row: &Row) -> bool {
    let path = row.path_template.as_str();
    row.authorities.iter().all(|a| a == "node")
        && !row.authorities.is_empty()
        && !["local_only", "recovery"].contains(&row.class.kind.as_str())
        && !path.starts_with("/local/")
        && path != "/v1/recovery"
        && !path.starts_with("/v1/recovery/")
}

fn validate(r: &Registry, frame: &Frame) -> Vec<String> {
    let mut e = vec![];
    let mut err = |s: String| e.push(format!("SEAM-17 §3.2: {SOURCE}: {s}"));
    if r.seam != "SEAM-17" || frame.seam != "SEAM-17" {
        err(format!(
            "x-nv-stx-seam is {} / {} ({COMPONENTS}), not SEAM-17",
            r.seam, frame.seam
        ));
    }
    if r.schema != "nv-stx.route-registry.v1" {
        err(format!(
            "schema is {}, not nv-stx.route-registry.v1",
            r.schema
        ));
    }
    if r.registry_version == 0 {
        err("registry_version must be at least 1".into());
    }
    let schemas: BTreeSet<&str> = frame.components["schemas"]
        .as_object()
        .map(|m| m.keys().map(String::as_str).collect())
        .unwrap_or_default();
    if schemas.is_empty() {
        err(format!(
            "{COMPONENTS}: components.schemas is missing or empty"
        ));
    }
    let name_re = re(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$");
    let (stage_re, feature_re, kind_re) = (
        re(r"^[A-Z][A-Z0-9-]*$"),
        re(r"^API-[A-Z][0-9]{2}$"),
        re(r"^[a-z][a-z0-9_]*$"),
    );
    let mut ops = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut used_params = BTreeSet::new();
    for row in &r.routes {
        let op = row.operation.as_str();
        let mut err = |s: String| err(format!("{op}: {s}"));
        if !ops.insert(op) {
            err("duplicate operation".into());
        }
        if !name_re.is_match(op) {
            err("operation name breaks the §3.2 spelling rule (lowercase dot-separated segments, `_` for `-`, at least two segments)".into());
        }
        if !["GET", "POST", "PUT", "PATCH", "DELETE"].contains(&row.method.as_str()) {
            err(format!("unknown method {}", row.method));
        }
        match template_params(&row.path_template) {
            Ok(names) => {
                for n in &names {
                    used_params.insert(n.clone());
                    if !r.path_params.contains_key(n) {
                        err(format!(
                            "{}: parameter {{{n}}} has no path_params schema",
                            row.path_template
                        ));
                    }
                    if op.split('.').any(|s| s == n) {
                        err(format!("operation name contains the path parameter {n}"));
                    }
                }
            }
            Err(why) => err(format!("bad path template {}: {why}", row.path_template)),
        }
        let normalized: Vec<&str> = row
            .path_template
            .split('/')
            .map(|s| if s.starts_with('{') { "{}" } else { s })
            .collect();
        if !keys.insert((row.method.clone(), normalized.join("/"))) {
            err(format!(
                "duplicate route {} {}",
                row.method, row.path_template
            ));
        }
        let mut seen = BTreeSet::new();
        if row.authorities.is_empty()
            || row
                .authorities
                .iter()
                .any(|a| !["node", "cluster"].contains(&a.as_str()) || !seen.insert(a))
        {
            err(format!(
                "authorities {:?} must be a non-empty set of node, cluster",
                row.authorities
            ));
        }
        match (row.class.kind.as_str(), &row.class.stage, &row.class.role) {
            ("builtin" | "local_only" | "recovery", None, None) => {}
            ("reserved" | "recovery", Some(s), None) if stage_re.is_match(s) => {}
            ("product_dispatch", None, Some(role))
                if PROVIDER_ROLES.iter().any(|(w, _)| w == role) => {}
            (k, s, role) => err(format!(
                "class {k} with stage {s:?} and role {role:?}: builtin and local_only take neither, reserved needs a \
                 stage, recovery may have one, product_dispatch needs a ProviderRole wire name ({:?}) and no stage",
                PROVIDER_ROLES.map(|(w, _)| w)
            )),
        }
        // SEAM-17 INV-MGT-05: a reserved host prefix is Builtin, LocalOnly or Recovery, never ProductDispatch
        if row.class.kind == "product_dispatch"
            && let Some(p) = RESERVED_PREFIXES
                .iter()
                .find(|p| under_prefix(&row.path_template, p))
        {
            err(format!(
                "{}: product_dispatch under the reserved host prefix {p}",
                row.path_template
            ));
        }
        // SEAM-14 INV-AUZ-12: the /v1/recovery family is the Recovery class and nothing else, so no builtin or product
        // row can be served there, and a Recovery row cannot leave the family
        let under_recovery = row.path_template == RECOVERY_PREFIX
            || row
                .path_template
                .starts_with(&format!("{RECOVERY_PREFIX}/"));
        if under_recovery != (row.class.kind == "recovery") {
            err(format!(
                "{}: a {RECOVERY_PREFIX} path is class recovery, and a recovery row is under {RECOVERY_PREFIX}",
                row.path_template
            ));
        }
        let action_op = SHARED_ACTIONS
            .iter()
            .find(|(o, _)| *o == op)
            .map_or(op, |(_, shared)| *shared);
        if row.action.fixed != format!("mgmt:{action_op}") {
            err(format!(
                "action {} is not mgmt:{action_op}",
                row.action.fixed
            ));
        }
        // WP-M0-07 task 7: the role column names only roles the host knows, each once
        for (i, r) in row.roles.iter().enumerate() {
            let officer = r == KMS_OFFICER_ROLE && op.starts_with(KMS_OFFICER_OPERATIONS);
            if !NODE_ROLES.contains(&r.as_str()) && !officer {
                err(format!(
                    "role {r:?} is not a node role ({NODE_ROLES:?}, or {KMS_OFFICER_ROLE} on a \
                     {KMS_OFFICER_OPERATIONS}* row)"
                ));
            }
            if row.roles[..i].contains(r) {
                err(format!("role {r:?} is listed twice"));
            }
        }
        // SEAM-17 INV-MGT-03: node and cluster authority stay apart; the roles column names node roles, which never
        // bind a cluster session, so any row served at cluster authority (cluster-only, or node and cluster) with roles
        // is refused here (nv-stx's rulings, 13 and 14 November 2026), and the agent's cluster_route also refuses it
        // at runtime (AUZ_DENIED, defence in depth)
        if row.authorities.iter().any(|a| a == "cluster") && !row.roles.is_empty() {
            err(format!(
                "roles {:?} on a row with cluster authority: the roles column names node roles, which never bind a \
                 cluster session; a row with cluster authority takes no roles",
                row.roles
            ));
        }
        match (
            row.body.kind.as_str(),
            row.body.max_bytes,
            &row.request_schema,
        ) {
            ("none", None, None) | ("chunk", Some(1..), None) | ("json", Some(1..), Some(_)) => {}
            (k, m, s) => err(format!(
                "body {k} with max_bytes {m:?} and request_schema {s:?}: none takes neither, chunk a max_bytes, json both"
            )),
        }
        for s in [&row.request_schema, &row.response_schema]
            .into_iter()
            .flatten()
        {
            if !schemas.contains(s.as_str()) {
                err(format!(
                    "schema {s} is not in {COMPONENTS} components.schemas"
                ));
            }
        }
        if !["required", "optional", "not_applicable"].contains(&row.idempotency.as_str()) {
            err(format!("unknown idempotency {}", row.idempotency));
        }
        if !["if_match_required", "none", "create"].contains(&row.revision.as_str()) {
            err(format!("unknown revision {}", row.revision));
        }
        // (S2.7 task 3; SEAM-17 owners nv-stx3 and nv-stx, 14 November 2026) a create makes a new resource, so it has
        // no revision to match: a POST to a collection (last segment a literal), with a required Idempotency-Key, so a
        // retry returns the first result, and an audit code
        if row.revision == "create" {
            let collection = row
                .path_template
                .rsplit('/')
                .next()
                .is_some_and(|s| !s.is_empty() && !s.starts_with('{'));
            if row.method != "POST"
                || !collection
                || row.idempotency != "required"
                || row.audit_code.is_none()
            {
                err(
                    "revision create needs method POST, a collection path, idempotency required and an audit_code"
                        .into(),
                );
            }
        }
        if row
            .async_kind
            .as_ref()
            .is_some_and(|k| !kind_re.is_match(k))
        {
            err(format!("async_kind {:?} is not snake_case", row.async_kind));
        }
        if !feature_re.is_match(&row.feature) {
            err(format!(
                "feature {} is not API-<letter><two digits>",
                row.feature
            ));
        }
        match &row.channel_group {
            None if !row.channel_delegable => {}
            Some(g) if row.channel_delegable && CHANNEL_GROUPS.iter().any(|(n, _)| n == g) => {}
            g => err(format!(
                "channel_group {g:?} must be a §3.25 group exactly when channel_delegable"
            )),
        }
        // SEAM-23 INV-CON-14: the console channel carries node-authority routes only, never a local-only, recovery or
        // cluster route
        if row.channel_delegable && !channel_carriable(row) {
            err(
                "channel_delegable needs node authority only, outside local_only/recovery classes and the /local/ \
                 and /v1/recovery paths"
                    .into(),
            );
        }
        if row
            .page_bounds
            .as_ref()
            .is_some_and(|b| b.min == 0 || b.min > b.max)
        {
            err("page_bounds need 1 <= min <= max".into());
        }
        if row.audit_code == Some(0) {
            err("audit_code 0 is not a code".into());
        }
        // SEAM-17 INV-MGT-12: (WP-D3-19 task 2; rulings of nv-stx8 and nv-stx, 14 November 2026, made method-based by
        // the XO's ruling of 15 November 2026 for S4.21's audited racks read) a ProductDispatch row's method decides
        // it: a POST, PUT, PATCH or DELETE is a mutation, which the agent's cluster relay keys and whose 2xx must carry
        // an audit_ref, so it needs idempotency required and an audit_code; a GET is a read, never keyed
        // (idempotency not_applicable), and may carry an audit_code (a read audit). The one exemption list is
        // [`CREDENTIAL_ISSUE`] (XO ruling, 15 November 2026 21:4x): a credential-issuing POST is audited but never
        // keyed; other route classes keep their declared idempotency (SEAM-17 §3.6)
        // (S4.18 B3a; SEAM-17 owner nv-stx's ruling (a), 16 November 2026) a non_mutating row is a POST that changes
        // nothing: never keyed, never 201/202, no Location and no operation link, no If-Match, and its success
        // answer documents Cache-Control: no-store. Only a POST may say it
        if row.non_mutating {
            let nm = format!("non_mutating {} {}", row.method, row.path_template);
            if row.method != "POST" {
                err(format!("{nm}: only a POST row may be non_mutating"));
            }
            if row.idempotency != "not_applicable" {
                err(format!(
                    "{nm} with idempotency {}: a non_mutating row needs idempotency not_applicable",
                    row.idempotency
                ));
            }
            if matches!(row.openapi.success.status, 201 | 202) {
                err(format!(
                    "{nm} with success status {}: a non_mutating row never answers 201 or 202",
                    row.openapi.success.status
                ));
            }
            if row.async_kind.is_some() {
                err(format!(
                    "{nm} with async_kind {:?}: a non_mutating row links no operation",
                    row.async_kind
                ));
            }
            if row.revision != "none" {
                err(format!(
                    "{nm} with revision {}: a non_mutating row reads no If-Match",
                    row.revision
                ));
            }
            let headers = &row.openapi.success.headers;
            if headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("location"))
            {
                err(format!(
                    "{nm}: a non_mutating row's success answer carries no Location"
                ));
            }
            if !headers.iter().any(|h| {
                h.name.eq_ignore_ascii_case("cache-control") && h.description.contains("no-store")
            }) {
                err(format!(
                    "{nm}: a non_mutating row's success answer needs a Cache-Control header saying no-store"
                ));
            }
        }
        if row.class.kind == "product_dispatch" {
            // a non_mutating POST's key is judged above (not_applicable, never required or optional)
            let non_mutating_post = row.non_mutating && row.method == "POST";
            let issue =
                CREDENTIAL_ISSUE.contains(&(row.method.as_str(), row.path_template.as_str()));
            let mutating = row.method != "GET" && !non_mutating_post;
            let want = if mutating && !issue {
                "required"
            } else {
                "not_applicable"
            };
            if row.idempotency != want && !non_mutating_post {
                err(format!(
                    "product_dispatch: {} {} with idempotency {}: a POST, PUT, PATCH or DELETE row needs \
                     idempotency required and a GET row not_applicable",
                    row.method, row.path_template, row.idempotency
                ));
            }
            if mutating && row.audit_code.is_none() {
                err(format!(
                    "product_dispatch: {} {} with no audit_code: a POST, PUT, PATCH or DELETE row needs an \
                     audit_code",
                    row.method, row.path_template
                ));
            }
        }
        if !(200..300).contains(&row.openapi.success.status) {
            err(format!(
                "success status {} is not 2xx",
                row.openapi.success.status
            ));
        }
        let mut statuses = BTreeSet::new();
        for p in &row.openapi.problems {
            if !(400..600).contains(&p.status()) || !statuses.insert(p.status()) {
                err(format!(
                    "problem status {} is not a unique 4xx/5xx",
                    p.status()
                ));
            }
        }
        for h in &row.openapi.headers {
            let n = h.name.to_ascii_lowercase();
            if n == "idempotency-key" || n == "if-match" || !re(r"^[a-z0-9-]+$").is_match(&n) {
                err(format!(
                    "header {}: not a lowercase token, or generated from idempotency/revision",
                    h.name
                ));
            }
        }
        let mut words = BTreeSet::new();
        for q in &row.openapi.query {
            let paging =
                row.page_bounds.is_some() && ["page_size", "cursor"].contains(&q.name.as_str());
            if !kind_re.is_match(&q.name) || paging || !words.insert(q.name.as_str()) {
                err(format!(
                    "query {}: not a unique snake_case word, or generated from page_bounds",
                    q.name
                ));
            }
        }
    }
    for n in r.path_params.keys() {
        if !used_params.contains(n) {
            err(format!("path_params {n} is used by no template"));
        }
    }
    e
}

fn rust_row(b: &mut String, row: &Row) -> std::fmt::Result {
    let p = "crate::route::";
    writeln!(b, "    {p}RouteSpec {{")?;
    writeln!(
        b,
        "        operation: {p}OperationName({:?}),",
        row.operation
    )?;
    let m = match row.method.as_str() {
        "GET" => "Get",
        "POST" => "Post",
        "PUT" => "Put",
        "PATCH" => "Patch",
        _ => "Delete",
    };
    writeln!(b, "        method: {p}Method::{m},")?;
    writeln!(b, "        path_template: {:?},", row.path_template)?;
    let has = |a: &str| row.authorities.iter().any(|x| x == a);
    writeln!(
        b,
        "        authorities: {p}AuthoritySet {{ node: {}, cluster: {} }},",
        has("node"),
        has("cluster")
    )?;
    match (row.class.kind.as_str(), &row.class.stage) {
        ("local_only", _) => writeln!(b, "        class: {p}RouteClass::LocalOnly,")?,
        ("reserved", Some(s)) => writeln!(
            b,
            "        class: {p}RouteClass::Reserved {{ stage: {s:?} }},"
        )?,
        ("recovery", Some(s)) => writeln!(
            b,
            "        class: {p}RouteClass::Recovery {{ stage: Some({s:?}) }},"
        )?,
        ("recovery", None) => writeln!(
            b,
            "        class: {p}RouteClass::Recovery {{ stage: None }},"
        )?,
        // validated: the role is a PROVIDER_ROLES wire name (an unknown one would render a variant that does not
        // compile, never a silent default)
        ("product_dispatch", _) => {
            let variant = PROVIDER_ROLES
                .iter()
                .find(|(w, _)| Some(*w) == row.class.role.as_deref())
                .map_or("UnknownProviderRole", |(_, v)| v);
            writeln!(
                b,
                "        class: {p}RouteClass::ProductDispatch {{ role: crate::discovery::ProviderRole::{variant} }},"
            )?
        }
        _ => writeln!(b, "        class: {p}RouteClass::Builtin,")?,
    }
    writeln!(
        b,
        "        action: {p}ActionSelector::Fixed({p}ActionName({:?})),",
        row.action.fixed
    )?;
    writeln!(b, "        roles: &{:?},", row.roles)?;
    match (row.body.kind.as_str(), row.body.max_bytes) {
        ("json", Some(n)) => writeln!(b, "        body: {p}BodyKind::Json {{ max_bytes: {n} }},")?,
        ("chunk", Some(n)) => {
            writeln!(b, "        body: {p}BodyKind::Chunk {{ max_bytes: {n} }},")?
        }
        _ => writeln!(b, "        body: {p}BodyKind::None,")?,
    }
    let idem = match row.idempotency.as_str() {
        "required" => "Required",
        "optional" => "Optional",
        _ => "NotApplicable",
    };
    writeln!(b, "        idempotency: {p}IdempotencyRule::{idem},")?;
    let rev = match row.revision.as_str() {
        "if_match_required" => "IfMatchRequired",
        "create" => "Create",
        _ => "None",
    };
    writeln!(b, "        revision: {p}RevisionRule::{rev},")?;
    match &row.async_kind {
        Some(k) => writeln!(b, "        async_kind: Some({k:?}),")?,
        None => writeln!(b, "        async_kind: None,")?,
    }
    writeln!(b, "        feature: {:?},", row.feature)?;
    writeln!(b, "        channel_delegable: {},", row.channel_delegable)?;
    match CHANNEL_GROUPS
        .iter()
        .find(|(n, _)| Some(*n) == row.channel_group.as_deref())
    {
        Some((_, v)) => writeln!(b, "        channel_group: Some({p}ChannelGroup::{v}),")?,
        None => writeln!(b, "        channel_group: None,")?,
    }
    match &row.page_bounds {
        Some(pb) => writeln!(
            b,
            "        page_bounds: Some({p}PageBounds {{ min: {}, max: {} }}),",
            pb.min, pb.max
        )?,
        None => writeln!(b, "        page_bounds: None,")?,
    }
    writeln!(b, "        dev_only: {},", row.dev_only)?;
    match row.audit_code {
        Some(c) => writeln!(b, "        audit_code: Some({c}),")?,
        None => writeln!(b, "        audit_code: None,")?,
    }
    writeln!(b, "    }},")
}

fn render_rust(r: &Registry) -> Result<String> {
    let mut b = String::new();
    writeln!(
        b,
        "// The compiled management route registry of SEAM-17 §3.2, generated from {SOURCE}."
    )?;
    writeln!(
        b,
        "// Declared as `crate::generated::routes`; read through `crate::route`."
    )?;
    writeln!(b)?;
    writeln!(b, "/// `registry_version` of {SOURCE} (SEAM-17 §5).")?;
    writeln!(
        b,
        "pub const REGISTRY_VERSION: u16 = {};",
        r.registry_version
    )?;
    writeln!(b)?;
    writeln!(b, "/// Every compiled route, in registry order.")?;
    writeln!(b, "pub static ROUTES: &[crate::route::RouteSpec] = &[")?;
    for row in &r.routes {
        rust_row(&mut b, row)?;
    }
    writeln!(b, "];")?;
    let h = header_for(NAME, VERSION, SOURCE);
    Ok(format!("{h}\n{b}"))
}

fn openapi_operation(row: &Row) -> Value {
    let mut op = Map::new();
    op.insert("operationId".into(), json!(row.operation));
    op.insert("summary".into(), json!(row.openapi.summary));
    op.insert("x-nv-stx-authority".into(), json!(row.authorities));
    let (class, listener) = match row.class.kind.as_str() {
        "local_only" => ("LocalOnly", "agent.mgmt.local"),
        "reserved" => ("Reserved", "agent.mgmt"),
        "recovery" => ("Recovery", "agent.recovery.local"),
        // a network row: on agent.mgmt.cluster when it is served at cluster authority only (SEAM-17 OD-MGT-01)
        "product_dispatch" if !row.authorities.iter().any(|a| a == "node") => {
            ("ProductDispatch", "agent.mgmt.cluster")
        }
        "product_dispatch" => ("ProductDispatch", "agent.mgmt"),
        // (S4.22 task 2 slices 2-3) a builtin row served at cluster authority only is agent.mgmt.cluster's too, as a
        // ProductDispatch one is (agent.mgmt answers it 421)
        _ if !row.authorities.iter().any(|a| a == "node") => ("Builtin", "agent.mgmt.cluster"),
        _ => ("Builtin", "agent.mgmt"),
    };
    op.insert("x-nv-stx-listener".into(), json!(listener));
    op.insert("x-nv-stx-route-class".into(), json!(class));
    if let Some(s) = &row.class.stage {
        op.insert("x-nv-stx-stage".into(), json!(s));
    }
    op.insert("x-nv-stx-action".into(), json!(row.action.fixed));
    op.insert("x-nv-stx-roles".into(), json!(row.roles));
    op.insert("x-nv-stx-feature".into(), json!(row.feature));
    op.insert("x-nv-stx-idempotency".into(), json!(row.idempotency));
    if let Some(k) = &row.async_kind {
        op.insert("x-nv-stx-async".into(), json!(k));
    }
    op.insert(
        "x-nv-stx-channel-delegable".into(),
        json!(row.channel_delegable),
    );
    if let Some(g) = &row.channel_group {
        let code = CHANNEL_GROUPS
            .iter()
            .position(|(n, _)| n == g)
            .map_or(0, |i| i + 1);
        op.insert(
            "x-nv-stx-channel-group".into(),
            json!({ "name": g, "code": code }),
        );
    }
    op.insert("x-nv-stx-dev-only".into(), json!(row.dev_only));
    // S0.7 WP-M0-07 task 7 (the API's limit schema): the request-body bound the host enforces (413 above it), on every
    // row that takes a body; a bodiless row has none
    if let Some(n) = row.body.max_bytes {
        op.insert("x-nv-stx-max-body-bytes".into(), json!(n));
    }
    let security = if row.class.kind == "local_only" {
        json!([{ "localRoot": [] }])
    } else if row.class.kind == "recovery" {
        // the two login routes are the recovery socket's only routes without a session
        if row.method == "POST" && RECOVERY_PRE_AUTH.contains(&row.path_template.as_str()) {
            json!([])
        } else {
            json!([{ "recoverySession": [] }])
        }
    } else if (row.method.as_str(), row.path_template.as_str()) == AUTH_ENTRY {
        json!([])
    } else if SERVICE_CLIENT.contains(&(row.method.as_str(), row.path_template.as_str())) {
        json!([{ "serviceClient": [] }])
    } else {
        json!([{ "session": [] }])
    };
    op.insert("security".into(), security);
    let mut params = vec![];
    if row.idempotency != "not_applicable" {
        params.push(json!({ "name": "Idempotency-Key", "in": "header",
            "required": row.idempotency == "required", "schema": { "type": "string" } }));
    }
    if row.revision == "if_match_required" {
        params.push(json!({ "name": "If-Match", "in": "header", "required": true, "schema": { "type": "string" } }));
    }
    for h in &row.openapi.headers {
        params.push(
            json!({ "name": h.name, "in": "header", "required": h.required, "schema": h.schema }),
        );
    }
    // a paged row's query words (SEAM-17 §3.5): `page_size` with the row's bounds and the §3.5 default moved inside
    // them, and the opaque `cursor`
    if let Some(b) = &row.page_bounds {
        let default = if PAGE_SIZE_DEFAULT < b.min {
            b.min
        } else if PAGE_SIZE_DEFAULT > b.max {
            b.max
        } else {
            PAGE_SIZE_DEFAULT
        };
        params.push(
            json!({ "name": "page_size", "in": "query", "required": false, "schema": {
            "type": "integer", "minimum": b.min, "maximum": b.max, "default": default } }),
        );
        params.push(json!({ "name": "cursor", "in": "query", "required": false,
            "schema": { "type": "string" } }));
    }
    for q in &row.openapi.query {
        params.push(
            json!({ "name": q.name, "in": "query", "required": q.required, "schema": q.schema }),
        );
    }
    if !params.is_empty() {
        op.insert("parameters".into(), Value::Array(params));
    }
    match (row.body.kind.as_str(), &row.request_schema) {
        ("json", Some(s)) => {
            op.insert(
                "requestBody".into(),
                json!({ "required": true, "content": { "application/json": {
                "schema": { "$ref": format!("#/components/schemas/{s}") } } } }),
            );
        }
        ("chunk", _) => {
            op.insert("requestBody".into(), json!({ "required": true, "content": { "application/octet-stream": {
                "schema": { "type": "string", "contentEncoding": "binary", "maxLength": row.body.max_bytes } } } }));
        }
        _ => {}
    }
    let mut responses = Map::new();
    let mut ok = Map::new();
    ok.insert("description".into(), json!(row.openapi.success.description));
    if !row.openapi.success.headers.is_empty() {
        let headers: Map<String, Value> = row
            .openapi
            .success
            .headers
            .iter()
            .map(|h| {
                (
                    h.name.clone(),
                    json!({ "description": h.description, "schema": { "type": "string" } }),
                )
            })
            .collect();
        ok.insert("headers".into(), Value::Object(headers));
    }
    if let Some(s) = &row.response_schema {
        ok.insert(
            "content".into(),
            json!({ "application/json": {
            "schema": { "$ref": format!("#/components/schemas/{s}") } } }),
        );
    }
    responses.insert(row.openapi.success.status.to_string(), Value::Object(ok));
    for p in &row.openapi.problems {
        let v = match p {
            ProblemStatus::Plain(_) => json!({ "$ref": "#/components/responses/Problem" }),
            ProblemStatus::Described { description, .. } => json!({ "description": description,
                "content": { "application/problem+json": { "schema": { "$ref": "#/components/schemas/Problem" } } } }),
        };
        responses.insert(p.status().to_string(), v);
    }
    op.insert("responses".into(), Value::Object(responses));
    Value::Object(op)
}

/// The network management document `agent.mgmt` serves at `/v1/openapi.json`. A `local_only` row is served only on
/// `agent.mgmt.local` and a `recovery` row only on `agent.recovery.local`, so neither has a path here; the route
/// registry and the coverage manifest keep them.
fn render_openapi(r: &Registry, frame: &Frame) -> Result<String> {
    let mut paths: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    for row in r
        .routes
        .iter()
        .filter(|row| !OFF_NETWORK.contains(&row.class.kind.as_str()))
    {
        let item = paths.entry(row.path_template.clone()).or_default();
        if !item.contains_key("parameters") {
            let names = template_params(&row.path_template).map_err(anyhow::Error::msg)?;
            if !names.is_empty() {
                let ps: Vec<Value> = names
                    .iter()
                    .map(|n| {
                        let schema = r.path_params.get(n).cloned().unwrap_or(Value::Null);
                        json!({ "name": n, "in": "path", "required": true, "schema": schema })
                    })
                    .collect();
                item.insert("parameters".into(), Value::Array(ps));
            }
        }
        item.insert(row.method.to_ascii_lowercase(), openapi_operation(row));
    }
    let doc = json!({
        "openapi": "3.1.0",
        "x-nv-stx-seam": r.seam,
        "x-nv-stx-seam-version": r.seam_version,
        "info": frame.info,
        "servers": frame.servers,
        "components": frame.components,
        "paths": paths,
    });
    let mut out = String::new();
    pretty(&doc, 0, &mut out)?;
    out.push('\n');
    Ok(out)
}

/// Keys written before the sorted rest: the schema header must sit in a JSON file's first 15 lines
/// (`schemas/workspace/seam-derived.toml` `max-line`), or `seam-stamp` cannot rewrite it.
const FIRST_KEYS: [&str; 3] = ["openapi", "x-nv-stx-seam", "x-nv-stx-seam-version"];

/// An object's members in output order: [`FIRST_KEYS`] first, then the rest sorted.
fn ordered(m: &Map<String, Value>) -> Vec<(&String, &Value)> {
    let mut v: Vec<(&String, &Value)> = m.iter().collect();
    v.sort_by_key(|(k, _)| {
        let rank = FIRST_KEYS
            .iter()
            .position(|f| f == k)
            .unwrap_or(FIRST_KEYS.len());
        (rank, (*k).clone())
    });
    v
}

/// One line, object keys ordered, `": "` and `", "` separators.
fn compact(v: &Value, out: &mut String) -> Result<()> {
    match v {
        Value::Object(m) if !m.is_empty() => {
            let sorted = ordered(m);
            out.push_str("{ ");
            for (i, (k, x)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write!(out, "{}: ", serde_json::to_string(k)?)?;
                compact(x, out)?;
            }
            out.push_str(" }");
        }
        Value::Array(a) if !a.is_empty() => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                compact(x, out)?;
            }
            out.push(']');
        }
        _ => out.push_str(&serde_json::to_string(v)?),
    }
    Ok(())
}

/// Deterministic pretty printer: two-space indent, object keys [`ordered`] whatever map type serde_json was built with, and
/// a container whose one-line form fits in 80 columns past the indent kept on one line.
fn pretty(v: &Value, indent: usize, out: &mut String) -> Result<()> {
    let pad = " ".repeat(indent + 2);
    let mut one = String::new();
    compact(v, &mut one)?;
    if one.len() <= 80 {
        out.push_str(&one);
        return Ok(());
    }
    match v {
        Value::Object(m) if !m.is_empty() => {
            let sorted = ordered(m);
            out.push_str("{\n");
            for (i, (k, x)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                write!(out, "{pad}{}: ", serde_json::to_string(k)?)?;
                pretty(x, indent + 2, out)?;
            }
            write!(out, "\n{}}}", " ".repeat(indent))?;
        }
        Value::Array(a) if !a.is_empty() => {
            out.push_str("[\n");
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                out.push_str(&pad);
                pretty(x, indent + 2, out)?;
            }
            write!(out, "\n{}]", " ".repeat(indent))?;
        }
        _ => out.push_str(&serde_json::to_string(v)?),
    }
    Ok(())
}

/// Validates the registry and frame texts and renders both outputs.
///
/// # Errors
/// A parse failure or any rule violation (all of them, one per line).
pub fn generate_from(registry: &str, components: &str) -> Result<Vec<(String, String)>> {
    let r: Registry = serde_json::from_str(registry)?;
    let frame: Frame = serde_json::from_str(components)?;
    let e = validate(&r, &frame);
    if !e.is_empty() {
        bail!("{}", e.join("\n"));
    }
    let _ = (&r.description, &frame.description, &frame.seam_version);
    Ok(vec![
        (format!("{OUT_DIR}/routes.rs"), render_rust(&r)?),
        (OPENAPI.to_owned(), render_openapi(&r, &frame)?),
    ])
}

/// Reads the sources from the workspace and renders the outputs.
///
/// # Errors
/// As [`generate_from`], plus a read failure.
pub fn generate(root: &Path) -> Result<Vec<(String, String)>> {
    generate_from(&read(&root.join(SOURCE))?, &read(&root.join(COMPONENTS))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRAME: &str = r#"{"x-nv-stx-seam":"SEAM-17","x-nv-stx-seam-version":"1.0","description":"t",
        "info":{"title":"t"},"servers":[],"components":{"schemas":{"MeView":{"type":"object"}}}}"#;

    fn row(op: &str, method: &str, path: &str) -> String {
        format!(
            r#"{{"operation":"{op}","method":"{method}","path_template":"{path}","authorities":["node"],
            "class":{{"kind":"builtin"}},"action":{{"fixed":"mgmt:{op}"}},"roles":["node.admin"],"body":{{"kind":"none"}},
            "idempotency":"not_applicable","revision":"none","async_kind":null,"feature":"API-B03",
            "channel_delegable":false,"channel_group":null,"page_bounds":null,"dev_only":false,"audit_code":null,
            "response_schema":"MeView","openapi":{{"summary":"s","success":{{"status":200,"description":"d"}},
            "problems":[401,{{"status":404,"description":"gone"}}]}}}}"#
        )
    }

    fn reg(rows: &[String]) -> String {
        format!(
            r#"{{"x-nv-stx-seam":"SEAM-17","x-nv-stx-seam-version":"1.0","schema":"nv-stx.route-registry.v1",
            "registry_version":1,"description":"t","path_params":{{"item_id":{{"type":"string"}}}},"routes":[{}]}}"#,
            rows.join(",")
        )
    }

    fn errs(rows: &[String]) -> String {
        match generate_from(&reg(rows), FRAME) {
            Ok(_) => String::new(),
            Err(e) => format!("{e:#}"),
        }
    }

    fn good() -> Vec<String> {
        vec![
            row("me.get", "GET", "/v1/me"),
            row("things.get", "GET", "/v1/things/{item_id}"),
        ]
    }

    /// PRESERVE: a valid registry renders both outputs, and the OpenAPI carries the row's facts.
    #[test]
    fn valid_registry_renders_rust_and_openapi() {
        let out = generate_from(&reg(&good()), FRAME).unwrap();
        assert_eq!(out[0].0, "crates/nv-stx-mgmt-api/src/generated/routes.rs");
        assert!(out[0].1.starts_with(
            "// @generated by route-registry 1; source: schemas/openapi/route-registry.v1.json"
        ));
        assert!(
            out[0]
                .1
                .contains("operation: crate::route::OperationName(\"things.get\"),")
        );
        assert!(out[0].1.contains("pub const REGISTRY_VERSION: u16 = 1;"));
        assert_eq!(out[1].0, OPENAPI);
        let doc: Value = serde_json::from_str(&out[1].1).unwrap();
        let op = &doc["paths"]["/v1/things/{item_id}"]["get"];
        assert_eq!(op["operationId"], "things.get");
        assert_eq!(op["x-nv-stx-action"], "mgmt:things.get");
        assert_eq!(op["x-nv-stx-roles"], json!(["node.admin"]));
        assert!(out[0].1.contains("roles: &[\"node.admin\"],"));
        // a bodiless row publishes no body bound
        assert!(op.get("x-nv-stx-max-body-bytes").is_none(), "{op}");
        assert_eq!(op["security"], json!([{ "session": [] }]));
        assert_eq!(op["responses"]["404"]["description"], "gone");
        assert_eq!(
            op["responses"]["401"]["$ref"],
            "#/components/responses/Problem"
        );
        assert_eq!(
            doc["paths"]["/v1/things/{item_id}"]["parameters"][0]["name"],
            "item_id"
        );
        // the schema header sits where seam-stamp looks for it (seam-derived.toml max-line 15)
        assert!(out[1].1.lines().take(15).any(|l| {
            l.trim_start()
                .starts_with("\"x-nv-stx-seam-version\": \"1.0\"")
        }));
        // the same input renders the same bytes
        assert_eq!(generate_from(&reg(&good()), FRAME).unwrap(), out);
    }

    /// S6-R19: a success description's `headers` are emitted as OpenAPI `headers` under the success response, each
    /// with its description and the schema `{type: string}`; a row without them emits no `headers` key.
    #[test]
    fn success_headers_are_emitted() {
        let with = row("me.get", "GET", "/v1/me").replace(
            r#""description":"d"}"#,
            r#""description":"d","headers":[{"name":"Location","description":"the URL"}]}"#,
        );
        let out = generate_from(
            &reg(&[with, row("things.get", "GET", "/v1/things/{item_id}")]),
            FRAME,
        )
        .unwrap();
        let doc: Value = serde_json::from_str(&out[1].1).unwrap();
        assert_eq!(
            doc["paths"]["/v1/me"]["get"]["responses"]["200"]["headers"],
            json!({ "Location": { "description": "the URL", "schema": { "type": "string" } } })
        );
        assert!(
            doc["paths"]["/v1/things/{item_id}"]["get"]["responses"]["200"]
                .get("headers")
                .is_none()
        );
    }

    /// #1310 MED-2: a row with `page_bounds` declares its query words, `page_size` (an integer with the row's bounds
    /// and SEAM-17 §3.5's default of 100, moved inside them) and `cursor` (a string), both optional, after the header
    /// parameters; a row without bounds declares no query parameter.
    #[test]
    fn page_bounds_rows_declare_their_query_parameters() {
        let paged = |min: u32, max: u32| {
            row("me.get", "GET", "/v1/me").replace(
                r#""page_bounds":null"#,
                &format!(r#""page_bounds":{{"min":{min},"max":{max}}}"#),
            )
        };
        let query = |doc: &Value, path: &str| -> Vec<Value> {
            doc["paths"][path]["get"]["parameters"]
                .as_array()
                .map(|ps| ps.iter().filter(|p| p["in"] == "query").cloned().collect())
                .unwrap_or_default()
        };
        for ((min, max), default) in [((1, 500), 100), ((2, 50), 50), ((200, 1000), 200)] {
            let with = paged(min, max);
            assert_ne!(with, row("me.get", "GET", "/v1/me"), "the fixture moved");
            let out = generate_from(
                &reg(&[with, row("things.get", "GET", "/v1/things/{item_id}")]),
                FRAME,
            )
            .unwrap();
            let doc: Value = serde_json::from_str(&out[1].1).unwrap();
            assert_eq!(
                query(&doc, "/v1/me"),
                vec![
                    json!({ "name": "page_size", "in": "query", "required": false, "schema": {
                        "type": "integer", "minimum": min, "maximum": max, "default": default } }),
                    json!({ "name": "cursor", "in": "query", "required": false,
                        "schema": { "type": "string" } }),
                ],
                "{min}..={max}"
            );
            assert!(query(&doc, "/v1/things/{item_id}").is_empty());
        }
    }

    /// S4.2 g: a row's `openapi.query` words are declared as query parameters with their `required` and schema;
    /// DENY: a word twice, a word that is not snake_case, and `page_size`/`cursor` beside `page_bounds`.
    #[test]
    fn query_words_are_declared_and_checked() {
        let with = |words: &str| {
            row("things.get", "GET", "/v1/things/{item_id}").replace(
                r#""problems":["#,
                &format!(r#""query":[{words}],"problems":["#),
            )
        };
        let tenant = r#"{"name":"tenant_id","required":true,"schema":{"type":"string"}}"#;
        let out =
            generate_from(&reg(&[row("me.get", "GET", "/v1/me"), with(tenant)]), FRAME).unwrap();
        let doc: Value = serde_json::from_str(&out[1].1).unwrap();
        assert_eq!(
            doc["paths"]["/v1/things/{item_id}"]["get"]["parameters"],
            json!([{ "name": "tenant_id", "in": "query", "required": true, "schema": { "type": "string" } }])
        );
        assert!(doc["paths"]["/v1/me"]["get"].get("parameters").is_none());
        let twice = format!("{tenant},{tenant}");
        let camel = r#"{"name":"tenantId","required":true,"schema":{"type":"string"}}"#;
        for bad in [twice.as_str(), camel] {
            let e = errs(&[row("me.get", "GET", "/v1/me"), with(bad)]);
            assert!(e.contains("query"), "{bad}: {e}");
        }
        let paged = with(r#"{"name":"cursor","required":false,"schema":{"type":"string"}}"#)
            .replace(
                r#""page_bounds":null"#,
                r#""page_bounds":{"min":1,"max":10}"#,
            );
        assert!(errs(&[row("me.get", "GET", "/v1/me"), paged]).contains("query cursor"));
    }

    /// A row's own `query` words are emitted as optional or required query parameters with their schema, after the
    /// header parameters; a row without them declares none.
    #[test]
    fn a_rows_query_words_are_declared_as_query_parameters() {
        let with = row("me.get", "GET", "/v1/me").replace(
            r#""problems":"#,
            r#""query":[{"name":"teardown","required":false,"schema":{"type":"string","enum":["drain","cancel"],"default":"drain"}}],"problems":"#,
        );
        assert_ne!(with, row("me.get", "GET", "/v1/me"), "the fixture moved");
        let out = generate_from(
            &reg(&[with, row("things.get", "GET", "/v1/things/{item_id}")]),
            FRAME,
        )
        .unwrap();
        let doc: Value = serde_json::from_str(&out[1].1).unwrap();
        let query = |path: &str| -> Vec<Value> {
            doc["paths"][path]["get"]["parameters"]
                .as_array()
                .map(|ps| ps.iter().filter(|p| p["in"] == "query").cloned().collect())
                .unwrap_or_default()
        };
        assert_eq!(
            query("/v1/me"),
            vec![
                json!({ "name": "teardown", "in": "query", "required": false, "schema": {
                "type": "string", "enum": ["drain", "cancel"], "default": "drain" } })
            ]
        );
        assert!(query("/v1/things/{item_id}").is_empty());
    }

    /// DENY: a duplicate operation, and a duplicate (method, path) even under another parameter name.
    /// S2.7 task 3 (SEAM-17 owners, 14 November 2026): `revision: "create"` renders `RevisionRule::Create` on a POST
    /// to a collection with a required key and an audit code (ALLOW), and is refused at load anywhere else (DENY).
    #[test]
    fn a_create_row_is_a_keyed_audited_post_to_a_collection() {
        let create = |method: &str, path: &str| {
            row("things.create", method, path)
                .replace(
                    "\"idempotency\":\"not_applicable\",\"revision\":\"none\"",
                    "\"idempotency\":\"required\",\"revision\":\"create\"",
                )
                .replace("\"audit_code\":null", "\"audit_code\":7")
        };
        let mut rows = good();
        rows.push(create("POST", "/v1/things"));
        let out = generate_from(&reg(&rows), FRAME).unwrap();
        assert!(
            out[0]
                .1
                .contains("revision: crate::route::RevisionRule::Create,")
        );
        for (bad, what) in [
            (create("GET", "/v1/things"), "a GET"),
            (create("PUT", "/v1/things"), "a PUT"),
            (create("POST", "/v1/things/{item_id}"), "an item path"),
            (
                create("POST", "/v1/things").replace("\"audit_code\":7", "\"audit_code\":null"),
                "no audit code",
            ),
            (
                create("POST", "/v1/things").replace("\"required\"", "\"optional\""),
                "an optional key",
            ),
        ] {
            assert!(
                errs(&[bad]).contains("revision create needs"),
                "{what} is refused"
            );
        }
    }

    #[test]
    fn duplicates_are_refused() {
        let mut rows = good();
        rows.push(row("me.get", "POST", "/v1/me"));
        assert!(
            errs(&rows).contains("me.get: duplicate operation"),
            "{}",
            errs(&rows)
        );
        let mut rows = good();
        rows.push(row("me.other", "GET", "/v1/me"));
        assert!(errs(&rows).contains("duplicate route GET /v1/me"));
        let r = reg(&[
            row("things.get", "GET", "/v1/things/{item_id}"),
            row("things.again", "GET", "/v1/things/{other_id}"),
        ])
        .replace(
            r#""item_id":{"type":"string"}"#,
            r#""item_id":{"type":"string"},"other_id":{"type":"string"}"#,
        );
        let e = generate_from(&r, FRAME).unwrap_err().to_string();
        assert!(
            e.contains("duplicate route GET /v1/things/{other_id}"),
            "{e}"
        );
    }

    /// DENY: names that break the §3.2 spelling rule.
    #[test]
    fn bad_names_are_refused() {
        for bad in [
            "Me.get",
            "me",
            "system.plugin-packages.get",
            "me..get",
            "me.get.",
            "1me.get",
        ] {
            let e = errs(&[row(bad, "GET", "/v1/me")]);
            assert!(e.contains("spelling rule"), "{bad}: {e}");
        }
        let e = errs(&[row("things.item_id.get", "GET", "/v1/things/{item_id}")]);
        assert!(e.contains("contains the path parameter item_id"), "{e}");
    }

    /// DENY: a schema name the frame does not define, and an action that is not mgmt:<operation>.
    #[test]
    fn unknown_schema_and_wrong_action_are_refused() {
        let e = errs(&[row("me.get", "GET", "/v1/me").replace("\"MeView\"", "\"NoSuchView\"")]);
        assert!(e.contains("schema NoSuchView is not in"), "{e}");
        let e = errs(&[row("me.get", "GET", "/v1/me").replace("mgmt:me.get", "mgmt:me.put")]);
        assert!(e.contains("action mgmt:me.put is not mgmt:me.get"), "{e}");
    }

    /// S4.21 DENY: a shared-action row must take exactly the listed operation's action, never its own or a third.
    /// ALLOW: the listed one. Every row of the table: the racks stream (#2551) and the racks fast-session ticket.
    #[test]
    fn a_shared_action_row_takes_only_the_listed_action() {
        let ops: Vec<&str> = SHARED_ACTIONS.iter().map(|(o, _)| *o).collect();
        assert_eq!(
            ops,
            [
                "namespaces.observability.racks.stream",
                "namespaces.observability.racks.sessions.create"
            ]
        );
        for (op, shared) in SHARED_ACTIONS {
            let base = row("me.get", "GET", "/v1/me").replace("me.get", op);
            let e = errs(std::slice::from_ref(&base));
            assert!(
                e.contains(&format!("action mgmt:{op} is not mgmt:{shared}")),
                "{e}"
            );
            let e = errs(&[base.replace(&format!("mgmt:{op}"), "mgmt:me.put")]);
            assert!(e.contains(&format!("is not mgmt:{shared}")), "{e}");
            let e = errs(&[base.replace(&format!("mgmt:{op}"), &format!("mgmt:{shared}"))]);
            assert!(!e.contains("action mgmt:"), "{e}");
        }
    }

    /// WP-M0-07 task 7. DENY: a role the host does not know, and a role listed twice. PRESERVE: no role at all.
    #[test]
    fn unknown_and_repeated_roles_are_refused() {
        let me = row("me.get", "GET", "/v1/me");
        let e = errs(&[me.replace("[\"node.admin\"]", "[\"node.superuser\"]")]);
        assert!(
            e.contains("role \"node.superuser\" is not a node role"),
            "{e}"
        );
        let e = errs(&[me.replace("[\"node.admin\"]", "[\"node.admin\",\"node.admin\"]")]);
        assert!(e.contains("role \"node.admin\" is listed twice"), "{e}");
        // node.kms-officer is granted only on a KMS card (SEAM-14 §3.19): refused on any row but a system.kms.* one
        let e = errs(&[me.replace("[\"node.admin\"]", "[\"node.kms-officer\"]")]);
        assert!(
            e.contains("role \"node.kms-officer\" is not a node role"),
            "{e}"
        );
        // ALLOW: a KMS card's row may require it (the officer unseal-share route)
        let kms = row(
            "system.kms.unseal_shares.create",
            "POST",
            "/v1/system/kms/unseal-shares",
        );
        let e = errs(&[kms.replace("[\"node.admin\"]", "[\"node.kms-officer\"]")]);
        assert!(!e.contains("not a node role"), "{e}");
        assert_eq!(
            e,
            errs(&[kms]),
            "the officer role adds no finding on a KMS row"
        );
        let mut rows = good();
        rows[0] = rows[0].replace(
            "[\"node.admin\"]",
            "[\"node.admin\",\"node.operator\",\"node.read-only\"]",
        );
        let out = generate_from(&reg(&rows), FRAME).unwrap();
        assert!(
            out[0]
                .1
                .contains("roles: &[\"node.admin\", \"node.operator\", \"node.read-only\"],"),
            "{}",
            out[0].1
        );
        let mut rows = good();
        rows[0] = rows[0].replace("[\"node.admin\"]", "[]");
        let out = generate_from(&reg(&rows), FRAME).unwrap();
        assert!(out[0].1.contains("roles: &[],"), "{}", out[0].1);
        assert!(out[0].1.contains("roles: &[\"node.admin\"],"));
    }

    /// S0.7 WP-M0-07 task 7: a JSON or chunk row publishes its request-body bound as `x-nv-stx-max-body-bytes`, the
    /// registry's `max_bytes` exactly; a bodiless row publishes none (checked in the generation test).
    #[test]
    fn a_body_row_publishes_its_body_bound() {
        let json_row = row("things.create", "POST", "/v1/things")
            .replace(
                r#""body":{"kind":"none"}"#,
                r#""body":{"kind":"json","max_bytes":4096}"#,
            )
            .replace(
                r#""response_schema":"MeView""#,
                r#""request_schema":"MeView","response_schema":"MeView""#,
            );
        let mut rows = good();
        rows.push(json_row);
        let out = generate_from(&reg(&rows), FRAME).unwrap();
        let doc: Value = serde_json::from_str(&out[1].1).unwrap();
        assert_eq!(
            doc["paths"]["/v1/things"]["post"]["x-nv-stx-max-body-bytes"],
            json!(4096)
        );
    }

    /// DENY: templates whose parameter is not {snake_case}, has no schema, repeats, or whose literal is malformed.
    #[test]
    fn bad_templates_are_refused() {
        for bad in [
            "/v1/things/{ItemId}",
            "/v1/things/{item-id}",
            "/v1/things/x{item_id}",
            "/v1/things//x",
            "v1/things",
            "/v1/Things",
            "/v1/things/{item_id}/{item_id}",
        ] {
            let e = errs(&[row("things.get", "GET", bad)]);
            assert!(e.contains("bad path template"), "{bad}: {e}");
        }
        let e = errs(&[row("things.get", "GET", "/v1/things/{thing_id}")]);
        assert!(
            e.contains("parameter {thing_id} has no path_params schema"),
            "{e}"
        );
    }

    /// SEAM-23 INV-CON-14: a node-authority builtin row may be channel-delegable; a cluster, local-only or recovery
    /// row, or a row under `/local/` or `/v1/recovery`, may not.
    #[test]
    fn only_a_node_authority_row_off_local_and_recovery_may_be_channel_delegable() {
        let delegable = |r: String| {
            r.replacen(
                r#""channel_delegable":false,"channel_group":null"#,
                r#""channel_delegable":true,"channel_group":"observe""#,
                1,
            )
        };
        let as_class = |r: String, k: &str| {
            r.replacen(
                r#""class":{"kind":"builtin"}"#,
                &format!(r#""class":{{"kind":"{k}"}}"#),
                1,
            )
        };
        let refusal = "channel_delegable needs node authority only";
        // ALLOW: a node-authority builtin row
        let ok = delegable(row("me.get", "GET", "/v1/me"));
        assert!(ok.contains(r#""channel_delegable":true"#), "{ok}");
        let mut rows = good();
        rows[0] = ok;
        assert_eq!(errs(&rows), "", "a node builtin row may be delegable");
        // DENY: each carriage the channel never has
        let deny = [
            (
                "cluster authority",
                delegable(row("me.get", "GET", "/v1/me")).replacen(
                    r#""authorities":["node"]"#,
                    r#""authorities":["node","cluster"]"#,
                    1,
                ),
            ),
            (
                "local_only class",
                as_class(delegable(row("me.get", "GET", "/v1/me")), "local_only"),
            ),
            (
                "/local/ path",
                delegable(row("local.node.claim", "POST", "/local/v1/node/claim")),
            ),
            (
                "/v1/recovery path",
                delegable(row("recovery.get", "GET", "/v1/recovery")),
            ),
            (
                "/v1/recovery/ subpath",
                delegable(row("recovery.evidence.get", "GET", "/v1/recovery/evidence")),
            ),
        ];
        for (what, r) in deny {
            assert!(r.contains(r#""channel_delegable":true"#), "{what}: {r}");
            let mut rows = good();
            rows.push(r);
            let e = errs(&rows);
            assert!(e.contains(refusal), "{what}: {e}");
        }
    }

    /// A `local_only` row is served only on `agent.mgmt.local`: the network document has no path for it, while a
    /// builtin row beside it keeps its path. The Rust registry still compiles the local row.
    #[test]
    fn a_local_only_row_has_no_path_in_the_network_document() {
        let builtin = row("me.get", "GET", "/v1/me");
        let local = row("local.node.claim", "POST", "/local/v1/node/claim").replacen(
            r#""class":{"kind":"builtin"}"#,
            r#""class":{"kind":"local_only"}"#,
            1,
        );
        assert!(local.contains(r#""kind":"local_only""#), "{local}");
        // the test registry declares path parameter item_id, which some row must use
        let item = row("things.get", "GET", "/v1/things/{item_id}");
        let out = generate_from(&reg(&[builtin, item, local]), FRAME).unwrap();
        let doc: Value = serde_json::from_str(&out[1].1).unwrap();
        let paths = doc["paths"].as_object().unwrap();
        assert_eq!(doc["paths"]["/v1/me"]["get"]["operationId"], "me.get");
        assert_eq!(
            doc["paths"]["/v1/things/{item_id}"]["get"]["operationId"],
            "things.get"
        );
        assert!(
            paths.get("/local/v1/node/claim").is_none(),
            "{:?}",
            paths.keys()
        );
        assert!(!out[1].1.contains("local.node.claim"), "{}", out[1].1);
        assert_eq!(paths.len(), 2, "{:?}", paths.keys());
        assert!(
            out[0]
                .1
                .contains("operation: crate::route::OperationName(\"local.node.claim\"),")
        );
        assert!(out[0].1.contains("RouteClass::LocalOnly,"));
    }

    /// DENY: a builtin row under `/v1/recovery/x`, and a recovery row outside `/v1/recovery`, are refused (SEAM-14
    /// INV-AUZ-12: no other class reaches the recovery family). ALLOW: recovery rows under it, served or reserved,
    /// compile to `RouteClass::Recovery`, carry `agent.recovery.local`, and are absent from the network document.
    #[test]
    fn the_recovery_family_is_exactly_the_recovery_class() {
        let recovery = |op: &str, method: &str, path: &str, stage: &str| {
            row(op, method, path).replacen(
                r#""class":{"kind":"builtin"}"#,
                &format!(r#""class":{{"kind":"recovery"{stage}}}"#),
                1,
            )
        };
        let mut rows = good();
        rows.push(row("recovery.x", "GET", "/v1/recovery/x"));
        let e = errs(&rows);
        assert!(
            e.contains("/v1/recovery/x: a /v1/recovery path is class recovery"),
            "{e}"
        );
        let mut rows = good();
        rows.push(recovery("recovery.y", "GET", "/v1/things", ""));
        let e = errs(&rows);
        assert!(
            e.contains("/v1/things: a /v1/recovery path is class recovery"),
            "{e}"
        );
        let mut rows = good();
        rows.push(recovery("recovery.get", "GET", "/v1/recovery", ""));
        rows.push(recovery(
            "recovery.evidence.get",
            "GET",
            "/v1/recovery/evidence",
            r#","stage":"D1""#,
        ));
        let out = generate_from(&reg(&rows), FRAME).unwrap();
        assert!(
            out[0].1.contains("RouteClass::Recovery { stage: None },"),
            "{}",
            out[0].1
        );
        assert!(
            out[0]
                .1
                .contains("RouteClass::Recovery { stage: Some(\"D1\") },"),
            "{}",
            out[0].1
        );
        let doc: Value = serde_json::from_str(&out[1].1).unwrap();
        let paths = doc["paths"].as_object().unwrap();
        assert!(
            paths.keys().all(|p| !p.starts_with("/v1/recovery")),
            "{:?}",
            paths.keys()
        );
        assert_eq!(paths.len(), 2, "{:?}", paths.keys());
        let ro = &rows[2];
        assert!(ro.contains(r#""kind":"recovery""#));
        let v: Value = serde_json::from_str(ro).unwrap();
        let r: Row = serde_json::from_value(v).unwrap();
        let op = openapi_operation(&r);
        assert_eq!(op["x-nv-stx-listener"], "agent.recovery.local");
        assert_eq!(op["security"], json!([{ "recoverySession": [] }]));
    }

    /// A `product_dispatch` row at cluster authority only, with class `{"kind":"product_dispatch","role":role}` and no
    /// roles (a cluster-only row takes none).
    /// A `product_dispatch` row as [`dispatch_row_raw`], made consistent with the method rules: a mutating method
    /// carries an audit_code and a required key, a GET neither.
    fn dispatch_row(op: &str, method: &str, path: &str, role: &str) -> String {
        let r = dispatch_row_raw(op, method, path, role);
        if method == "GET" {
            return r;
        }
        r.replacen(r#""audit_code":null"#, r#""audit_code":7"#, 1)
            .replacen(
                r#""idempotency":"not_applicable""#,
                r#""idempotency":"required""#,
                1,
            )
    }

    /// A `product_dispatch` row built from [`row`] with its audit_code and idempotency left as `row` sets them
    /// (none, `not_applicable`), for the tests of the method and audit rules themselves.
    fn dispatch_row_raw(op: &str, method: &str, path: &str, role: &str) -> String {
        row(op, method, path)
            .replacen(
                r#""class":{"kind":"builtin"}"#,
                &format!(r#""class":{{"kind":"product_dispatch"{role}}}"#),
                1,
            )
            .replacen(
                r#""authorities":["node"]"#,
                r#""authorities":["cluster"]"#,
                1,
            )
            .replacen(r#""roles":["node.admin"]"#, r#""roles":[]"#, 1)
    }

    /// SEAM-17 rulings (nv-stx, 13 and 14 November 2026). DENY: a row with cluster authority and a non-empty roles
    /// column is refused with a message naming the row and its roles: a cluster-only `product_dispatch` row, a
    /// cluster-only `builtin` row, and a node-and-cluster `builtin` row. ALLOW: the same rows with no roles generate,
    /// and a node-only row keeps its roles (the `good` rows). The committed registry has no such row:
    /// `committed_registry_generates` runs the same validation over it.
    #[test]
    fn a_row_with_cluster_authority_and_roles_is_refused() {
        let refusal = "roles [\"node.admin\"] on a row with cluster authority: the roles column names node roles, \
                       which never bind a cluster session";
        let dispatch = dispatch_row(
            "namespaces.security_profile.update",
            "PATCH",
            "/v1/namespaces/{item_id}/security-profile",
            r#","role":"product_admin""#,
        );
        let builtin = row("system.cluster.get", "GET", "/v1/system/cluster").replacen(
            r#""authorities":["node"]"#,
            r#""authorities":["cluster"]"#,
            1,
        );
        assert!(builtin.contains(r#""roles":["node.admin"]"#), "{builtin}");
        let both = row("system.both.get", "GET", "/v1/system/both").replacen(
            r#""authorities":["node"]"#,
            r#""authorities":["node","cluster"]"#,
            1,
        );
        assert!(both.contains(r#""roles":["node.admin"]"#), "{both}");
        for (op, with_roles) in [
            (
                "namespaces.security_profile.update",
                dispatch.replacen(r#""roles":[]"#, r#""roles":["node.admin"]"#, 1),
            ),
            ("system.cluster.get", builtin.clone()),
            ("system.both.get", both.clone()),
        ] {
            let mut rows = good();
            rows.push(with_roles);
            let e = errs(&rows);
            assert!(e.contains(&format!("{op}: {refusal}")), "{op}: {e}");
            // one refusal, for that row only
            assert_eq!(e.matches(refusal).count(), 1, "{op}: {e}");
        }
        // ALLOW: no roles
        for ok in [
            dispatch,
            builtin.replacen(r#""roles":["node.admin"]"#, r#""roles":[]"#, 1),
            both.replacen(r#""roles":["node.admin"]"#, r#""roles":[]"#, 1),
        ] {
            let mut rows = good();
            rows.push(ok);
            assert_eq!(errs(&rows), "");
        }
    }

    /// WP-D3-19 task 2 (rulings of nv-stx8 and nv-stx, 14 November 2026; the XO's method-based ruling of 15 November
    /// 2026): a `product_dispatch` row's method decides its idempotency, and a mutation needs an audit_code.
    /// DENY: an audited POST, PUT, PATCH or DELETE with idempotency not_applicable or optional; a mutating row with a
    /// required key and no audit_code; a GET with idempotency required, audited or not. Each refusal names the row's
    /// method and path. ALLOW: an audited PATCH with its required key; S4.21's audited racks GET (audit_code, no key);
    /// an unaudited GET.
    #[test]
    fn s419b_a_product_dispatch_rows_method_decides_its_key_and_its_audit_code() {
        let idem_rule = "a POST, PUT, PATCH or DELETE row needs idempotency required and a GET row not_applicable";
        let audit_rule = "a POST, PUT, PATCH or DELETE row needs an audit_code";
        let pd = |method: &str, path: &str, audit: &str, idem: &str| {
            dispatch_row_raw("ns.a.op", method, path, r#","role":"product_admin""#)
                .replacen(
                    r#""audit_code":null"#,
                    &format!(r#""audit_code":{audit}"#),
                    1,
                )
                .replacen(
                    r#""idempotency":"not_applicable""#,
                    &format!(r#""idempotency":"{idem}""#),
                    1,
                )
        };
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            for idem in ["not_applicable", "optional"] {
                let mut rows = good();
                rows.push(pd(method, "/v1/a", "7", idem));
                let e = errs(&rows);
                assert!(e.contains(idem_rule), "{method} {idem}: {e}");
                assert!(
                    e.contains(&format!("{method} /v1/a")),
                    "{method} {idem}: {e}"
                );
            }
            let mut rows = good();
            rows.push(pd(method, "/v1/a", "null", "required"));
            let e = errs(&rows);
            assert!(
                e.contains(audit_rule) && !e.contains(idem_rule),
                "{method}: {e}"
            );
        }
        // nv-stx5: a GET is never keyed, audited or not
        for audit in ["7", "null"] {
            let mut rows = good();
            rows.push(pd("GET", "/v1/a", audit, "required"));
            let e = errs(&rows);
            assert!(
                e.contains(idem_rule) && e.contains("GET /v1/a"),
                "{audit}: {e}"
            );
        }
        // ALLOW
        let racks = dispatch_row_raw(
            "namespaces.observability.racks.read",
            "GET",
            "/v1/racks/{item_id}/snapshot",
            r#","role":"rack_telemetry""#,
        )
        .replacen(r#""audit_code":null"#, r#""audit_code":102"#, 1);
        for ok in [
            pd("PATCH", "/v1/a", "7", "required"),
            racks,
            pd("GET", "/v1/a", "null", "not_applicable"),
        ] {
            let mut rows = good();
            rows.push(ok.clone());
            assert_eq!(errs(&rows), "", "{ok}");
        }
    }

    /// The XO ruling of 15 November 2026 21:4x: a [`CREDENTIAL_ISSUE`] POST (S4.21's racks fast-session ticket) is
    /// audited and never keyed. ALLOW: that POST with an audit_code and idempotency not_applicable. DENY: the same path
    /// keyed, or with no audit_code; the same path under another method; any other ProductDispatch POST without a key.
    #[test]
    fn s421_a_credential_issue_post_is_audited_and_never_keyed() {
        let idem_rule = "a POST, PUT, PATCH or DELETE row needs idempotency required and a GET row not_applicable";
        let audit_rule = "a POST, PUT, PATCH or DELETE row needs an audit_code";
        let (_, sessions) = CREDENTIAL_ISSUE[0];
        // the real row: the shared racks read action (SHARED_ACTIONS) and a registry that declares {namespace_id}
        let errs = |rows: &[String]| {
            let doc = reg(rows).replacen(
                r#""path_params":{"item_id":{"type":"string"}}"#,
                r#""path_params":{"item_id":{"type":"string"},"namespace_id":{"type":"string"}}"#,
                1,
            );
            match generate_from(&doc, FRAME) {
                Ok(_) => String::new(),
                Err(e) => format!("{e:#}"),
            }
        };
        let pd = |method: &str, path: &str, audit: &str, idem: &str| {
            dispatch_row_raw(
                "namespaces.observability.racks.sessions.create",
                method,
                path,
                r#","role":"rack_telemetry""#,
            )
            .replacen(
                r#""fixed":"mgmt:namespaces.observability.racks.sessions.create""#,
                r#""fixed":"mgmt:namespaces.observability.racks.read""#,
                1,
            )
            .replacen(
                r#""audit_code":null"#,
                &format!(r#""audit_code":{audit}"#),
                1,
            )
            .replacen(
                r#""idempotency":"not_applicable""#,
                &format!(r#""idempotency":"{idem}""#),
                1,
            )
        };
        // ALLOW
        let mut rows = good();
        rows.push(pd("POST", sessions, "102", "not_applicable"));
        assert_eq!(errs(&rows), "");
        // DENY: keyed, or unaudited
        let mut rows = good();
        rows.push(pd("POST", sessions, "102", "required"));
        assert!(errs(&rows).contains(idem_rule), "{}", errs(&rows));
        let mut rows = good();
        rows.push(pd("POST", sessions, "null", "not_applicable"));
        let e = errs(&rows);
        assert!(e.contains(audit_rule) && !e.contains(idem_rule), "{e}");
        // DENY: the exemption is the (method, path) pair, never the path alone or the class
        for (method, path) in [
            ("PUT", sessions),
            (
                "POST",
                "/v1/namespaces/{namespace_id}/observability/racks/other",
            ),
        ] {
            let mut rows = good();
            rows.push(pd(method, path, "102", "not_applicable"));
            let e = errs(&rows);
            assert!(
                e.contains(idem_rule) && e.contains(&format!("{method} {path}")),
                "{e}"
            );
        }
    }

    /// S4.18 B3a (SEAM-17 owner nv-stx's ruling (a), 16 November 2026, condition 3). DENY: a non_mutating POST keyed
    /// (required or optional); one answering 202 (or 201); one with a Location header, an async_kind or an If-Match
    /// rule; one without the no-store Cache-Control header; a non_mutating PUT; a POST with idempotency not_applicable
    /// and no non_mutating (the method rule stays). Each refusal names the row. ALLOW: the non_mutating POST as the
    /// verify row declares it, and the committed registry's verify row, which generates.
    #[test]
    fn s418_b3a_a_non_mutating_post_is_unkeyed_synchronous_and_no_store() {
        let nm_rule = "non_mutating POST /v1/a";
        let idem_rule = "a POST, PUT, PATCH or DELETE row needs idempotency required and a GET row not_applicable";
        let nm = |method: &str, idem: &str| {
            dispatch_row_raw("ns.a.verify", method, "/v1/a", r#","role":"backup""#)
                .replacen(r#""audit_code":null"#, r#""audit_code":7,"non_mutating":true"#, 1)
                .replacen(
                    r#""idempotency":"not_applicable""#,
                    &format!(r#""idempotency":"{idem}""#),
                    1,
                )
                .replacen(
                    r#""success":{"status":200,"description":"d"}"#,
                    r#""success":{"status":200,"description":"d","headers":[{"name":"Cache-Control","description":"no-store"}]}"#,
                    1,
                )
        };
        let ok = nm("POST", "not_applicable");
        let deny = |why: &str, r: String, want: &str| {
            let mut rows = good();
            rows.push(r);
            let e = errs(&rows);
            assert!(e.contains(want), "{why}: {e}");
        };
        for idem in ["required", "optional"] {
            deny(
                idem,
                nm("POST", idem),
                "a non_mutating row needs idempotency not_applicable",
            );
            deny(idem, nm("POST", idem), nm_rule);
        }
        for status in ["201", "202"] {
            deny(
                status,
                ok.replacen(r#""status":200"#, &format!(r#""status":{status}"#), 1),
                "a non_mutating row never answers 201 or 202",
            );
        }
        deny(
            "location",
            ok.replacen(
                r#""headers":[{"name":"Cache-Control""#,
                r#""headers":[{"name":"Location","description":"l"},{"name":"Cache-Control""#,
                1,
            ),
            "carries no Location",
        );
        deny(
            "async",
            ok.replacen(r#""async_kind":null"#, r#""async_kind":"verify""#, 1),
            "links no operation",
        );
        deny(
            "if-match",
            ok.replacen(
                r#""revision":"none""#,
                r#""revision":"if_match_required""#,
                1,
            ),
            "reads no If-Match",
        );
        deny(
            "no-store missing",
            ok.replacen(
                r#""description":"no-store""#,
                r#""description":"private""#,
                1,
            ),
            "needs a Cache-Control header saying no-store",
        );
        deny(
            "put",
            nm("PUT", "required"),
            "only a POST row may be non_mutating",
        );
        // main's rule stays: a POST not_applicable without non_mutating
        deny(
            "plain post",
            ok.replacen(r#","non_mutating":true"#, "", 1),
            idem_rule,
        );
        // ALLOW
        let mut rows = good();
        rows.push(ok.clone());
        assert_eq!(errs(&rows), "", "{ok}");
        let registry: Value =
            serde_json::from_str(&std::fs::read_to_string(crate::root().join(SOURCE)).unwrap())
                .unwrap();
        let verify = registry["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["operation"] == "namespaces.backup_policies.verify")
            .unwrap();
        assert_eq!(
            (
                &verify["method"],
                &verify["idempotency"],
                &verify["non_mutating"]
            ),
            (&json!("POST"), &json!("not_applicable"), &json!(true))
        );
        generate(&crate::root()).unwrap();
    }

    /// PRESERVE (SEAM-17 owner nv-stx, 15 November 2026): the method rule binds `product_dispatch` rows only. Builtin,
    /// local-only and recovery non-GETs keep their declared idempotency (SEAM-17 §3.6: keys are for create, action
    /// and job POSTs): an audited builtin `POST /v1/auth/sessions` with idempotency not_applicable validates, and the
    /// committed registry's own login row is exactly that and generates.
    #[test]
    fn s419b_a_builtin_post_keeps_its_declared_idempotency() {
        let mut rows = good();
        rows.push(
            row("auth.sessions.create", "POST", "/v1/auth/sessions").replacen(
                r#""audit_code":null"#,
                r#""audit_code":8"#,
                1,
            ),
        );
        rows.push(row("a.b", "PATCH", "/v1/b"));
        assert_eq!(errs(&rows), "");
        let registry: Value = serde_json::from_str(
            &std::fs::read_to_string(crate::root().join("schemas/openapi/route-registry.v1.json"))
                .unwrap(),
        )
        .unwrap();
        let login = registry["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["operation"] == "auth.sessions.create")
            .unwrap();
        assert_eq!(
            (
                &login["method"],
                &login["class"]["kind"],
                &login["idempotency"]
            ),
            (&json!("POST"), &json!("builtin"), &json!("not_applicable"))
        );
        generate(&crate::root()).unwrap();
    }

    /// KMS 2e (ii-a2) ALLOW: a `product_dispatch` row with a `ProviderRole` wire name compiles to
    /// `RouteClass::ProductDispatch` with that role, and is a network row: the document carries it under its path, as
    /// route class `ProductDispatch` on `agent.mgmt.cluster` (cluster authority only) with a session.
    #[test]
    fn a_product_dispatch_row_compiles_to_its_role_on_the_network_document() {
        let mut rows = good();
        rows.push(dispatch_row(
            "namespaces.security_profile.update",
            "PATCH",
            "/v1/namespaces/{item_id}/security-profile",
            r#","role":"product_admin""#,
        ));
        let out = generate_from(&reg(&rows), FRAME).unwrap();
        assert!(
            out[0].1.contains(
                "class: crate::route::RouteClass::ProductDispatch { role: crate::discovery::ProviderRole::ProductAdmin },"
            ),
            "{}",
            out[0].1
        );
        assert!(
            out[0].1.contains(
                "authorities: crate::route::AuthoritySet { node: false, cluster: true },"
            )
        );
        let doc: Value = serde_json::from_str(&out[1].1).unwrap();
        let op = &doc["paths"]["/v1/namespaces/{item_id}/security-profile"]["patch"];
        assert_eq!(op["operationId"], "namespaces.security_profile.update");
        assert_eq!(op["x-nv-stx-route-class"], "ProductDispatch");
        assert_eq!(op["x-nv-stx-listener"], "agent.mgmt.cluster");
        assert_eq!(op["x-nv-stx-authority"], json!(["cluster"]));
        assert_eq!(op["security"], json!([{ "session": [] }]));
        // one more network path than the two good rows
        assert_eq!(doc["paths"].as_object().unwrap().len(), 3);
        // every role of the table renders its own variant
        for (wire, variant) in PROVIDER_ROLES {
            let mut rows = good();
            rows.push(dispatch_row(
                "namespaces.x.update",
                "PATCH",
                "/v1/namespaces/x",
                &format!(r#","role":"{wire}""#),
            ));
            let out = generate_from(&reg(&rows), FRAME).unwrap();
            assert!(
                out[0].1.contains(&format!("ProviderRole::{variant} }},")),
                "{wire}"
            );
        }
    }

    /// S4.22 task 2 slices 2-3: a builtin row served at cluster authority only is documented on `agent.mgmt.cluster`
    /// (the namespace metrics row: the agent serves it itself, at cluster authority). PRESERVE: a builtin row with node
    /// authority, alone or with cluster, stays on `agent.mgmt`.
    #[test]
    fn a_cluster_only_builtin_row_is_documented_on_the_cluster_listener() {
        let at = |authorities: &str| {
            let raw = row("namespaces.x.get", "GET", "/v1/namespaces/{item_id}/x")
                .replacen(r#""authorities":["node"]"#, authorities, 1)
                .replacen(r#""roles":["node.admin"]"#, r#""roles":[]"#, 1);
            let r: Row = serde_json::from_value(serde_json::from_str(&raw).unwrap()).unwrap();
            let op = openapi_operation(&r);
            (
                op["x-nv-stx-route-class"].clone(),
                op["x-nv-stx-listener"].clone(),
            )
        };
        assert_eq!(
            at(r#""authorities":["cluster"]"#),
            (json!("Builtin"), json!("agent.mgmt.cluster"))
        );
        assert_eq!(
            at(r#""authorities":["node"]"#),
            (json!("Builtin"), json!("agent.mgmt"))
        );
        assert_eq!(
            at(r#""authorities":["node","cluster"]"#),
            (json!("Builtin"), json!("agent.mgmt"))
        );
    }

    /// KMS 2e (ii-a2) DENY: a `product_dispatch` row with an unknown role, with no role, or with a stage is refused; a
    /// role on any other class is refused; and a `product_dispatch` row under a §3.2 reserved host prefix is refused
    /// (INV-MGT-05), while a path that only shares its first letters (`/v1/metering` against `/v1/me`) is not.
    #[test]
    fn a_product_dispatch_row_needs_a_known_role_and_no_reserved_prefix() {
        let refused = |extra: String, want: &str| {
            let mut rows = good();
            rows.push(extra);
            let e = errs(&rows);
            assert!(e.contains(want), "{e}");
        };
        let class_err = "product_dispatch needs a ProviderRole wire name";
        refused(
            dispatch_row("ns.a.update", "PATCH", "/v1/a", r#","role":"cp_023""#),
            class_err,
        );
        refused(
            dispatch_row("ns.a.update", "PATCH", "/v1/a", r#","role":"ProductAdmin""#),
            class_err,
        );
        refused(dispatch_row("ns.a.update", "PATCH", "/v1/a", ""), class_err);
        refused(
            dispatch_row(
                "ns.a.update",
                "PATCH",
                "/v1/a",
                r#","role":"product_admin","stage":"M1""#,
            ),
            class_err,
        );
        refused(
            row("ns.a.update", "PATCH", "/v1/a").replacen(
                r#""class":{"kind":"builtin"}"#,
                r#""class":{"kind":"builtin","role":"product_admin"}"#,
                1,
            ),
            class_err,
        );
        for path in [
            "/v1/system/plugin-installations/x",
            "/v1/auth/x",
            "/v1/me",
            "/v1/me/x",
            "/v1/operations",
        ] {
            refused(
                dispatch_row("ns.a.update", "PATCH", path, r#","role":"product_admin""#),
                "under the reserved host prefix",
            );
        }
        let mut rows = good();
        rows.push(dispatch_row(
            "metering.update",
            "PATCH",
            "/v1/metering",
            r#","role":"product_admin""#,
        ));
        assert_eq!(errs(&rows), "");
    }

    /// [`PROVIDER_ROLES`] is the `ProviderRole` of `nv-stx-mgmt-api` (independent side: the enum's `as_str` arms, read
    /// from its source): the same wire names for the same variants, in the same order.
    #[test]
    fn provider_roles_match_the_mgmt_api_enum() {
        let src =
            std::fs::read_to_string(crate::root().join("crates/nv-stx-mgmt-api/src/discovery.rs"))
                .unwrap();
        let start = src.find("impl ProviderRole {").expect("impl ProviderRole");
        let body = &src[start..];
        let body = &body[..body.find("\n}\n").expect("end of impl ProviderRole")];
        let arm = Regex::new(r#"Self::([A-Za-z0-9]+) => "([a-z0-9_]+)""#).unwrap();
        let arms: Vec<(String, String)> = arm
            .captures_iter(body)
            .map(|c| (c[2].to_owned(), c[1].to_owned()))
            .collect();
        let table: Vec<(String, String)> = PROVIDER_ROLES
            .iter()
            .map(|(w, v)| ((*w).to_owned(), (*v).to_owned()))
            .collect();
        assert_eq!(arms, table);
    }

    /// The committed network document has no `/local/v1` path (LocalOnly rows live on `agent.mgmt.local` only), and
    /// what codegen renders from the committed registry agrees.
    #[test]
    fn the_committed_network_document_has_no_local_path() {
        let committed: Value =
            serde_json::from_str(&std::fs::read_to_string(crate::root().join(OPENAPI)).unwrap())
                .unwrap();
        let rendered: Value =
            serde_json::from_str(&generate(&crate::root()).unwrap()[1].1).unwrap();
        for doc in [&committed, &rendered] {
            let paths = doc["paths"].as_object().unwrap();
            assert!(!paths.is_empty());
            let local: Vec<&String> = paths.keys().filter(|p| p.starts_with("/local/")).collect();
            assert!(local.is_empty(), "{local:?}");
            assert!(
                paths.keys().all(|p| p.starts_with("/v1/")),
                "{:?}",
                paths.keys()
            );
        }
    }

    /// The committed registry validates and renders (the drift itself is `codegen --check`'s).
    #[test]
    fn committed_registry_generates() {
        let out = generate(&crate::root()).unwrap();
        let doc: Value = serde_json::from_str(&out[1].1).unwrap();
        let ops = crate::coverage::operations(&doc);
        // one documented operation per committed row (the count comes from the registry, not a constant each new row
        // would have to edit: train-20261107T153727Z refused #1201 on the old literal 18)
        let registry: Value = serde_json::from_str(
            &std::fs::read_to_string(crate::root().join("schemas/openapi/route-registry.v1.json"))
                .unwrap(),
        )
        .unwrap();
        let rows = registry["routes"].as_array().unwrap();
        assert!(rows.len() >= 19, "the registry lost rows: {}", rows.len());
        // a LocalOnly row is served on agent.mgmt.local only and has no operation in the network document
        let network = rows
            .iter()
            .filter(|r| {
                !OFF_NETWORK
                    .iter()
                    .any(|k| r["class"]["kind"].as_str() == Some(k))
            })
            .count();
        assert!(network < rows.len(), "the registry has a LocalOnly row");
        // a Recovery row is served on agent.recovery.local only: no /v1/recovery path in the network document
        assert!(
            rows.iter().any(|r| r["class"]["kind"] == "recovery"),
            "the registry has Recovery rows"
        );
        assert!(
            doc["paths"]
                .as_object()
                .unwrap()
                .keys()
                .all(|p| !p.starts_with(RECOVERY_PREFIX)),
            "{:?}",
            doc["paths"].as_object().unwrap().keys()
        );
        assert_eq!(ops.len(), network, "{ops:?}");
        assert_eq!(
            doc["paths"]["/v1/system/upgrades"]["get"]["x-nv-stx-stage"], "M1",
            "a Reserved row keeps its stage"
        );
        // The KMS relay hop is a service caller's route, never a session's (SEAM-13 §3.13.1, SEAM-17 §3.21.3); every
        // other network row keeps its session or empty security
        for (method, path) in SERVICE_CLIENT {
            let op = &doc["paths"][path][method.to_lowercase()];
            assert_eq!(op["security"], json!([{ "serviceClient": [] }]), "{path}");
            assert!(
                doc["components"]["securitySchemes"]["serviceClient"].is_object(),
                "the scheme is declared"
            );
        }
        assert_eq!(
            doc["paths"]["/v1/search"]["post"]["security"],
            json!([{ "session": [] }])
        );
    }
}
