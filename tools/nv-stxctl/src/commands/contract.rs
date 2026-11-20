//! The coverage contract (S2.19 plan §3): every operation the sources define has a command in [`COMMANDS`] or an
//! [`ALLOWLIST`] entry with a reason, and never both. The sources are read from the files the servers are built from,
//! never from a hand list:
//!
//! - the route registry, `schemas/openapi/route-registry.v1.json` (its `routes[].operation`);
//! - the dev OpenAPI, `schemas/openapi/nv-stx-dev.v1.openapi.json` (every `operationId`);
//! - the agent's local paths (D7): each `"/local/v1/…"` string constant the agent and `nv-stx-mgmt-api` compile, less
//!   the paths a registry row already names;
//! - nv-stx-lb's `SERVED` array (`services/nv-stx-lb/src/pipeline/mod.rs`): its `S3OperationId` entries, the parsed
//!   count held to the array's declared length. The lb's own test holds `SERVED` to CP-021's oracle.
//!
//! Console routes (D6 (b)) are a hand list: they live in [`COMMANDS`] as `Op::Console` and are proven against a real
//! console in slice 14. Data for the tests only.

use std::collections::BTreeSet;

#[cfg(doc)]
use super::COMMANDS;
use super::{Command, Op, Transport};

/// The route registry.
pub(super) const REGISTRY: &str =
    include_str!("../../../../schemas/openapi/route-registry.v1.json");
/// The dev OpenAPI document.
pub(super) const DEV_OPENAPI: &str =
    include_str!("../../../../schemas/openapi/nv-stx-dev.v1.openapi.json");
/// nv-stx-lb's op gate, holding `SERVED`.
pub(super) const LB_PIPELINE: &str =
    include_str!("../../../../services/nv-stx-lb/src/pipeline/mod.rs");
/// The files that define the agent's local paths: `agent.admin.local`'s routes, `agent.mgmt.local`'s, and the claim and
/// recovery-policy paths of `nv-stx-mgmt-api`.
pub(super) const LOCAL_SOURCES: [&str; 4] = [
    include_str!("../../../../services/nv-stx-agent/src/mgmt/admin.rs"),
    include_str!("../../../../services/nv-stx-agent/src/mgmt/local.rs"),
    include_str!("../../../../crates/nv-stx-mgmt-api/src/auth.rs"),
    include_str!("../../../../crates/nv-stx-mgmt-api/src/recovery.rs"),
];

/// Which source an operation belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Source {
    /// The route registry.
    Registry,
    /// The dev OpenAPI.
    Dev,
    /// A local path outside the registry.
    Local,
    /// nv-stx-lb's `SERVED`.
    S3,
}

impl Source {
    /// The source of a command's operation; `None` for a console route (the hand list).
    fn of(op: Op) -> Option<Self> {
        match op {
            Op::Registry(_) => Some(Self::Registry),
            Op::Dev(_) => Some(Self::Dev),
            Op::Local(_) => Some(Self::Local),
            Op::S3(_) => Some(Self::S3),
            Op::Console(_) => None,
        }
    }
}

/// Why an operation has no command (the plan's closed set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reason {
    /// Served only to a service (a provider process), never an operator verb.
    ServiceOnly,
    /// A reserved or planned row: the server answers 501 until its stage.
    ReservedPlanned,
    /// Reachable only through the generic `api call` (a cluster-authority row with `--authority cluster`, S4.21, which
    /// retired the plan's `cluster_not_served`: no row is refused for its authority alone any more).
    ApiCallOnly,
    /// The S3 data plane: any S3 client calls it (permanent).
    S3DataPlane,
    /// A later slice adds the command (`until` names it).
    PendingSlice,
}

/// One operation with no command, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Allow {
    /// The source.
    pub(super) source: Source,
    /// The operation (a registry or dev operation, a local path or an `S3OperationId`).
    pub(super) op: &'static str,
    /// The reason class.
    pub(super) reason: Reason,
    /// The slice that removes the entry, if one does.
    pub(super) until: Option<&'static str>,
    /// The reason in words; never empty.
    pub(super) why: &'static str,
}

const fn allow(
    source: Source,
    op: &'static str,
    reason: Reason,
    until: Option<&'static str>,
    why: &'static str,
) -> Allow {
    Allow {
        source,
        op,
        reason,
        until,
        why,
    }
}

const fn s3_admin(op: &'static str, slice: &'static str) -> Allow {
    allow(
        Source::S3,
        op,
        Reason::PendingSlice,
        Some(slice),
        "an S3-served admin operation with no nv-stxctl command yet; any SigV4 client reaches it (plan §1.3)",
    )
}

const fn s3_data(op: &'static str) -> Allow {
    allow(
        Source::S3,
        op,
        Reason::S3DataPlane,
        None,
        "S3 data plane: any S3 client calls it; out of nv-stxctl's scope",
    )
}

const fn dev(op: &'static str, slice: &'static str) -> Allow {
    allow(
        Source::Dev,
        op,
        Reason::PendingSlice,
        Some(slice),
        "a /dev/v1 operation with no console dev verb yet; `api call` cannot reach /dev/v1",
    )
}

use Reason::{ApiCallOnly, ReservedPlanned, ServiceOnly};
use Source::Registry;

/// The operations with no command, each with its reason. A later slice that adds a command removes its entry: the
/// contract fails while both exist.
pub(super) const ALLOWLIST: &[Allow] = &[
    // the route registry: 34
    allow(
        Registry,
        "system.plugin_packages.staged.delete",
        ApiCallOnly,
        Some("slice 9"),
        "reachable through `api call` only; `plugins staged delete` comes with slice 9",
    ),
    allow(
        Registry,
        "system.plugin_installations.list",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (S2.7 3e's installation list, #2657, landed after slice 1)",
    ),
    allow(
        Registry,
        "system.plugin_installations.update",
        ApiCallOnly,
        Some("slice 9"),
        "reachable through `api call` only; `plugins installations set-state` comes with slice 9",
    ),
    allow(
        Registry,
        "system.plugin_installations.get",
        ApiCallOnly,
        Some("slice 9"),
        "reachable through `api call` only; `plugins installations show` comes with slice 9",
    ),
    allow(
        Registry,
        "system.plugin_installations.delete",
        ApiCallOnly,
        Some("slice 9"),
        "reachable through `api call` only; `plugins installations remove` comes with slice 9",
    ),
    allow(
        Registry,
        "system.plugin_installations.revoke",
        ApiCallOnly,
        Some("slice 9"),
        "reachable through `api call` only; `plugins installations revoke` comes with slice 9",
    ),
    allow(
        Registry,
        "system.upgrades.list",
        ReservedPlanned,
        Some("slice 10"),
        "a reserved row (stage M1): the node answers 501; `api call` reaches it; `upgrades list` comes with slice 10",
    ),
    allow(
        Registry,
        "system.service_upgrades.list",
        ReservedPlanned,
        Some("slice 10"),
        "a reserved row (stage D1): the node answers 501; `service-upgrades list` comes with slice 10",
    ),
    allow(
        Registry,
        "system.service_upgrades.cancel",
        ReservedPlanned,
        Some("slice 10"),
        "a reserved row (stage D1): the node answers 501; `service-upgrades cancel` comes with slice 10",
    ),
    allow(
        Registry,
        "recovery.control_state.create",
        ReservedPlanned,
        Some("slice 12"),
        "a reserved recovery row (stage D1) on agent.recovery.local; `recovery control-state create` comes with \
         slice 12",
    ),
    allow(
        Registry,
        "system.kms.admin_requests.create",
        ServiceOnly,
        None,
        "a chunk body served only to CP-023's provider process (KmsAdmin, OD-MGT-08); never an operator verb",
    ),
    allow(
        Registry,
        "namespaces.security_profile.update",
        ApiCallOnly,
        Some("slice 11"),
        "cluster authority only, reachable through `api call --authority cluster` only; its nv-stxctl command comes in \
         slice 11",
    ),
    allow(
        Registry,
        "namespaces.role_bindings.create",
        ApiCallOnly,
        Some("slice 11"),
        "cluster authority only, reachable through `api call --authority cluster` only; its nv-stxctl command comes in \
         slice 11",
    ),
    allow(
        Registry,
        "namespaces.role_bindings.revoke",
        ApiCallOnly,
        Some("slice 11"),
        "cluster authority only, reachable through `api call --authority cluster` only; its nv-stxctl command comes in \
         slice 11",
    ),
    // S6.23 M9-2/M9-2b: the S/membership rows are cluster authority only (421 on agent.mgmt, INV-MGT-03), reachable
    // through `api call --authority cluster` (#2591/#2764) until S2.19 slice 11 adds their verbs
    allow(
        Registry,
        "system.membership.get",
        ApiCallOnly,
        Some("slice 11"),
        "cluster authority only, reachable through `api call --authority cluster` only; its nv-stxctl command comes in \
         slice 11",
    ),
    allow(
        Registry,
        "system.membership.members.declare",
        ApiCallOnly,
        Some("slice 11"),
        "cluster authority only, reachable through `api call --authority cluster` only; its nv-stxctl command comes in \
         slice 11",
    ),
    allow(
        Registry,
        "system.membership.members.drain",
        ApiCallOnly,
        Some("slice 11"),
        "cluster authority only, reachable through `api call --authority cluster` only; its nv-stxctl command comes in \
         slice 11",
    ),
    allow(
        Registry,
        "system.membership.members.remove",
        ApiCallOnly,
        Some("slice 11"),
        "cluster authority only, reachable through `api call --authority cluster` only; its nv-stxctl command comes in \
         slice 11",
    ),
    allow(
        Registry,
        "namespaces.limits.get",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (main added the route after \
         slice 1)",
    ),
    allow(
        Registry,
        "namespaces.limits.update",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (main added the route after \
         slice 1)",
    ),
    allow(
        Registry,
        "namespaces.keys.list",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (S4.14 added the route after \
         slice 1)",
    ),
    allow(
        Registry,
        "namespaces.keys.get",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (S4.14 added the route after \
         slice 1)",
    ),
    allow(
        Registry,
        "namespaces.observability.racks.sessions.create",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice",
    ),
    allow(
        Registry,
        "namespaces.usage.get",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (main added the route after \
         slice 1)",
    ),
    allow(
        Registry,
        "tenants.limits.get",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (main added the route after \
         slice 1)",
    ),
    allow(
        Registry,
        "tenants.limits.update",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (main added the route after \
         slice 1)",
    ),
    // S4.2-C: the System super-admin grant, cluster authority only (421 on agent.mgmt), reachable through `api call
    // --authority cluster` until S2.19 slice 11 adds its verb
    allow(
        Registry,
        "system.role_bindings.create",
        ApiCallOnly,
        Some("slice 11"),
        "cluster authority only, reachable through `api call --authority cluster` only; its nv-stxctl command comes in \
         slice 11",
    ),
    // S3.6 slice 2: the tenant user's create, cluster authority only (421 on agent.mgmt), reachable through `api call
    // --authority cluster` until a later slice adds its verb (the secret is read from the answer, never an argument)
    allow(
        Registry,
        "tenants.users.create",
        ApiCallOnly,
        Some("a later slice"),
        "cluster authority only, reachable through `api call --authority cluster` only; its nv-stxctl command comes in \
         a later slice",
    ),
    allow(
        Registry,
        "tenants.usage.get",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (main added the route after \
         slice 1)",
    ),
    allow(
        Registry,
        "tenants.users.limits.get",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (S4.19 T3 user grant)",
    ),
    allow(
        Registry,
        "tenants.users.limits.update",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (S4.19 T3 user grant)",
    ),
    allow(
        Registry,
        "system.ingress_groups.get",
        ApiCallOnly,
        Some("slice 11"),
        "cluster authority only, reachable through `api call --authority cluster` only; its nv-stxctl command comes in \
         slice 11",
    ),
    allow(
        Registry,
        "system.ingress_groups.frontend_config",
        ApiCallOnly,
        Some("slice 11"),
        "cluster authority only, reachable through `api call --authority cluster` only; its nv-stxctl command comes in \
         slice 11",
    ),
    allow(
        Registry,
        "system.ingress_groups.update",
        ApiCallOnly,
        Some("slice 11"),
        "cluster authority only, reachable through `api call --authority cluster` only; its nv-stxctl command comes in \
         slice 11",
    ),
    allow(
        Registry,
        "system.time_policy.get",
        ApiCallOnly,
        Some("a later slice"),
        "cluster authority only, reachable through `api call --authority cluster` only; its nv-stxctl command comes in \
         a later slice",
    ),
    allow(
        Registry,
        "system.time_policy.update",
        ApiCallOnly,
        Some("a later slice"),
        "cluster authority only, reachable through `api call --authority cluster` only; its nv-stxctl command comes in \
         a later slice",
    ),
    allow(
        Registry,
        "namespaces.backup_policies.create",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (main added the route after \
         slice 1)",
    ),
    allow(
        Registry,
        "namespaces.backup_policies.verify",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (main added the route after \
         slice 1)",
    ),
    allow(
        Registry,
        "namespaces.backup_policies.get",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (main added the route after \
         slice 1)",
    ),
    allow(
        Registry,
        "namespaces.buckets.plugin_bindings.create",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (S2.7's binding create, #2394, \
         landed after slice 1)",
    ),
    allow(
        Registry,
        "namespaces.buckets.plugin_bindings.enable",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (S2.7's binding enable, \
         #2685, landed after slice 1)",
    ),
    allow(
        Registry,
        "namespaces.buckets.plugin_bindings.disable",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (S2.7's binding disable, \
         #2685, landed after slice 1)",
    ),
    allow(
        Registry,
        "namespaces.buckets.plugin_bindings.config.get",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (S2.7's binding config \
         read, #2711, landed after slice 1)",
    ),
    allow(
        Registry,
        "namespaces.buckets.plugin_bindings.config.update",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (S2.7's binding config \
         PATCH, #2711, landed after slice 1)",
    ),
    allow(
        Registry,
        "namespaces.buckets.plugin_bindings.get",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (S2.7's binding read, \
         ADMIN §5 L167, landed after #2685)",
    ),
    allow(
        Registry,
        "tenants.plugin_installations.create",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (S2.7's tenant installation \
         create, #2394, landed after slice 1)",
    ),
    allow(
        Registry,
        "tenants.plugin_installations.get",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (S3.6 task 1's tenant \
         installation reads landed after slice 1)",
    ),
    allow(
        Registry,
        "tenants.plugin_installations.list",
        ApiCallOnly,
        Some("a later slice"),
        "reachable through `api call` only; its nv-stxctl command comes in a later slice (S3.6 task 1's tenant \
         installation reads landed after slice 1)",
    ),
    // /dev/v1: 13
    // Test-clock slice (c) of SEAM-06: the card's development test-clock script; its console verb is a later slice
    dev("dev.sessions.cards.test_clock.get", "a later slice"),
    dev("dev.sessions.cards.test_clock.set", "a later slice"),
    dev("dev.sessions.checkpoints.create", "slice 7"),
    dev("dev.sessions.checkpoints.list", "slice 7"),
    dev("dev.sessions.checkpoints.get", "slice 7"),
    dev("dev.sessions.checkpoints.restore", "slice 7"),
    dev("dev.sessions.checkpoints.export", "slice 7"),
    dev("dev.sessions.bundles.restore", "slice 7"),
    dev("dev.sessions.requests.explanation.get", "slice 7"),
    dev("dev.sessions.jobs.explanation.get", "slice 7"),
    dev("dev.sessions.traces.query", "slice 7"),
    dev("dev.sessions.logs.query", "slice 7"),
    dev("dev.sessions.events.query", "slice 7"),
    // the agent's local paths: 1
    allow(
        Source::Local,
        "/local/v1/readiness",
        ServiceOnly,
        None,
        "the supervision profile's readiness probe (SEAM-19 §3.7 core.readiness), read by supervision tooling as root; \
         an operator reads readiness with `readiness show`",
    ),
    // S3-served admin and configuration: 22
    s3_admin("ListBuckets", "slice 4"),
    s3_admin("CreateBucket", "slice 4"),
    s3_admin("DeleteBucket", "slice 4"),
    s3_admin("PutBucketPolicy", "slice 4"),
    s3_admin("GetBucketPolicy", "slice 4"),
    s3_admin("DeleteBucketPolicy", "slice 4"),
    s3_admin("GetBucketVersioning", "slice 4"),
    s3_admin("PutBucketVersioning", "slice 4"),
    s3_admin("PutObjectLockConfiguration", "slice 4"),
    s3_admin("GetObjectLockConfiguration", "slice 4"),
    s3_admin("GetBucketLimits", "slice 4"),
    s3_admin("PutBucketLimits", "slice 4"),
    s3_admin("CreateTenantPrincipal", "slice 5"),
    s3_admin("WriterLockAcquire", "slice 5"),
    s3_admin("WriterLockHeartbeat", "slice 5"),
    s3_admin("WriterLockRelease", "slice 5"),
    s3_admin("WriterLockReconcile", "slice 5"),
    s3_admin("WriterLockBreak", "slice 5"),
    s3_admin("PutObjectLegalHold", "slice 5"),
    s3_admin("GetObjectLegalHold", "slice 5"),
    s3_admin("PutObjectRetention", "slice 5"),
    s3_admin("GetObjectRetention", "slice 5"),
    // the S3 data plane: 21
    s3_data("GetObject"),
    s3_data("HeadObject"),
    s3_data("GetObjectTagging"),
    s3_data("PutObjectTagging"),
    s3_data("DeleteObjectTagging"),
    s3_data("PutObject"),
    s3_data("DeleteObject"),
    s3_data("ListObjectsV2"),
    s3_data("ListObjects"),
    s3_data("HeadBucket"),
    s3_data("GetBucketLocation"),
    s3_data("DeleteObjects"),
    s3_data("CreateMultipartUpload"),
    s3_data("UploadPart"),
    s3_data("CompleteMultipartUpload"),
    s3_data("AbortMultipartUpload"),
    s3_data("ListMultipartUploads"),
    s3_data("ListParts"),
    s3_data("CopyObject"),
    s3_data("UploadPartCopy"),
    s3_data("ListObjectVersions"),
];

/// What the sources define.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Served {
    /// The registry's operations.
    pub(super) registry: BTreeSet<String>,
    /// The dev OpenAPI's operations.
    pub(super) dev: BTreeSet<String>,
    /// The local paths no registry row names.
    pub(super) local: BTreeSet<String>,
    /// `SERVED`'s operations.
    pub(super) s3: BTreeSet<String>,
}

impl Served {
    fn of(&self, s: Source) -> &BTreeSet<String> {
        match s {
            Source::Registry => &self.registry,
            Source::Dev => &self.dev,
            Source::Local => &self.local,
            Source::S3 => &self.s3,
        }
    }

    /// The sources as built: the files above.
    ///
    /// # Errors
    /// A source that does not read as expected.
    pub(super) fn real() -> Result<Self, String> {
        Self::from_sources(REGISTRY, DEV_OPENAPI, &LOCAL_SOURCES, LB_PIPELINE)
    }

    /// The sources from their texts.
    ///
    /// # Errors
    /// A source that does not read as expected.
    pub(super) fn from_sources(
        registry: &str,
        dev_openapi: &str,
        local_sources: &[&str],
        lb_pipeline: &str,
    ) -> Result<Self, String> {
        let (ops, paths) = registry_rows(registry)?;
        let local = local_paths(local_sources)
            .into_iter()
            .filter(|p| !paths.contains(p))
            .collect();
        Ok(Self {
            registry: ops,
            dev: dev_operations(dev_openapi)?,
            local,
            s3: served_s3(lb_pipeline)?,
        })
    }
}

/// The registry's operations and path templates.
fn registry_rows(json: &str) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    let doc: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("route registry: {e}"))?;
    let routes = doc["routes"]
        .as_array()
        .ok_or("route registry: no routes array")?;
    let (mut ops, mut paths) = (BTreeSet::new(), BTreeSet::new());
    for r in routes {
        let op = r["operation"]
            .as_str()
            .ok_or("route registry: a row with no operation")?;
        if !ops.insert(op.to_owned()) {
            return Err(format!("route registry: {op} twice"));
        }
        if let Some(p) = r["path_template"].as_str() {
            paths.insert(p.to_owned());
        }
    }
    Ok((ops, paths))
}

/// Every `operationId` of an OpenAPI document.
fn dev_operations(json: &str) -> Result<BTreeSet<String>, String> {
    let doc: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("dev OpenAPI: {e}"))?;
    let paths = doc["paths"]
        .as_object()
        .ok_or("dev OpenAPI: no paths object")?;
    let mut ops = BTreeSet::new();
    for item in paths.values() {
        for o in item.as_object().into_iter().flat_map(|m| m.values()) {
            if let Some(id) = o.get("operationId").and_then(serde_json::Value::as_str)
                && !ops.insert(id.to_owned())
            {
                return Err(format!("dev OpenAPI: {id} twice"));
            }
        }
    }
    Ok(ops)
}

/// Every `const …: &str = "/local/v1/…";` in the source texts.
fn local_paths(sources: &[&str]) -> BTreeSet<String> {
    sources
        .iter()
        .flat_map(|s| s.lines())
        .filter(|l| l.contains("const ") && l.contains(": &str = \"/local/v1/"))
        .filter_map(|l| {
            let start = l.find("\"/local/v1/")?.checked_add(1)?;
            let rest = l.get(start..)?;
            rest.find('"')
                .and_then(|end| rest.get(..end))
                .map(str::to_owned)
        })
        .collect()
}

/// `SERVED`'s `S3OperationId` names, their count held to the array's declared length.
fn served_s3(source: &str) -> Result<BTreeSet<String>, String> {
    const HEAD: &str = "pub(crate) const SERVED: [S3OperationId; ";
    let at = source.find(HEAD).ok_or("lb: no SERVED array")?;
    let rest = source.get(at.saturating_add(HEAD.len())..).unwrap_or("");
    let (len, rest) = rest.split_once("] = [").ok_or("lb: SERVED has no body")?;
    let declared: usize = len
        .trim()
        .parse()
        .map_err(|_| format!("lb: SERVED's length {len:?} is not a number"))?;
    let (body, _) = rest.split_once("];").ok_or("lb: SERVED is not closed")?;
    let names: Vec<&str> = body
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|t| t.strip_prefix("S3OperationId::").unwrap_or(t))
        .collect();
    let set: BTreeSet<String> = names.iter().map(|n| (*n).to_owned()).collect();
    if names.len() != declared || set.len() != declared {
        return Err(format!(
            "lb: SERVED declares {declared} entries but {} parse ({} distinct)",
            names.len(),
            set.len()
        ));
    }
    if let Some(bad) = names
        .iter()
        .find(|n| n.is_empty() || !n.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return Err(format!("lb: SERVED entry {bad:?} is not an S3OperationId"));
    }
    Ok(set)
}

/// Every breach of the contract; empty when it holds.
pub(super) fn check(served: &Served, commands: &[Command], allowlist: &[Allow]) -> Vec<String> {
    let mut found = Vec::new();
    let typed: BTreeSet<(Source, &str)> = commands
        .iter()
        .flat_map(|c| c.ops.iter())
        .filter_map(|o| Source::of(*o).map(|s| (s, o.id())))
        .collect();
    let mut listed = BTreeSet::new();
    for a in allowlist {
        if !listed.insert((a.source, a.op)) {
            found.push(format!(
                "allowlist: {:?} {} is listed twice",
                a.source, a.op
            ));
        }
        if a.why.trim().is_empty() {
            found.push(format!("allowlist: {:?} {} has no reason", a.source, a.op));
        }
        if a.reason == Reason::PendingSlice && a.until.is_none_or(|u| u.trim().is_empty()) {
            found.push(format!(
                "allowlist: {:?} {} is pending_slice but names no slice",
                a.source, a.op
            ));
        }
        if !served.of(a.source).contains(a.op) {
            found.push(format!(
                "allowlist: {:?} {} is not an operation of its source",
                a.source, a.op
            ));
        }
        if typed.contains(&(a.source, a.op)) {
            found.push(format!(
                "allowlist: {:?} {} has a command now: remove its entry",
                a.source, a.op
            ));
        }
    }
    for source in [Source::Registry, Source::Dev, Source::Local, Source::S3] {
        for op in served.of(source) {
            let key = (source, op.as_str());
            if !typed.contains(&key) && !listed.contains(&key) {
                found.push(format!(
                    "uncovered: {source:?} {op} has no command and no allowlist entry"
                ));
            }
        }
    }
    for c in commands {
        for o in c.ops {
            if let Some(s) = Source::of(*o).filter(|s| !served.of(*s).contains(o.id())) {
                found.push(format!(
                    "command {}: {s:?} {} is not an operation of its source",
                    c.id,
                    o.id()
                ));
            }
            let fits = matches!(
                (o, c.transport),
                (Op::Registry(_), Transport::Mgmt | Transport::Local(_))
                    | (Op::Local(_), Transport::Local(_))
                    | (Op::Dev(_) | Op::Console(_), Transport::Console)
                    | (Op::S3(_), Transport::S3)
            );
            if !fits {
                found.push(format!(
                    "command {}: a {} operation over transport {}",
                    c.id,
                    o.source(),
                    c.transport.name()
                ));
            }
        }
        if matches!(c.transport, Transport::Local(_)) && c.ops.is_empty() {
            found.push(format!("command {}: a local command names no route", c.id));
        }
    }
    found
}
