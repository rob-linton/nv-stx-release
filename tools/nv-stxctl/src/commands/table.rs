//! The command table (S2.19 slice 1a, D8): every verb nv-stxctl serves, with what it calls and what it takes. Data
//! only; `commands/tests.rs` holds it to the parsers and the usage texts, `commands/contract.rs` to the route registry,
//! the dev OpenAPI, the agent's local paths and nv-stx-lb's `SERVED`.

use super::Op::{Console as C, Dev as D, Local as L, Registry as R, S3 as S};
use super::{Arg, Authority, Command, Op, Socket, Transport, Value};

/// A node command over `agent.mgmt`.
const fn node(
    id: &'static str,
    words: &'static [&'static str],
    ops: &'static [Op],
    args: &'static [Arg],
    summary: &'static str,
) -> Command {
    with(
        id,
        words,
        Authority::Node,
        Transport::Mgmt,
        ops,
        args,
        summary,
    )
}

/// A cluster-authority command (S4.21): the node transport to `agent.mgmt.cluster`, with `--authority cluster`.
const fn cluster(
    id: &'static str,
    words: &'static [&'static str],
    ops: &'static [Op],
    args: &'static [Arg],
    summary: &'static str,
) -> Command {
    with(
        id,
        words,
        Authority::Cluster,
        Transport::Mgmt,
        ops,
        args,
        summary,
    )
}

/// A console command.
const fn console(
    id: &'static str,
    words: &'static [&'static str],
    ops: &'static [Op],
    args: &'static [Arg],
    summary: &'static str,
) -> Command {
    with(
        id,
        words,
        Authority::Console,
        Transport::Console,
        ops,
        args,
        summary,
    )
}

/// A node command over a local socket.
const fn local(
    socket: Socket,
    id: &'static str,
    words: &'static [&'static str],
    ops: &'static [Op],
    args: &'static [Arg],
    summary: &'static str,
) -> Command {
    with(
        id,
        words,
        Authority::Node,
        Transport::Local(socket),
        ops,
        args,
        summary,
    )
}

/// An S3 command.
const fn s3(
    id: &'static str,
    words: &'static [&'static str],
    ops: &'static [Op],
    args: &'static [Arg],
    summary: &'static str,
) -> Command {
    with(id, words, Authority::S3, Transport::S3, ops, args, summary)
}

/// A command with no connection.
const fn offline(
    id: &'static str,
    words: &'static [&'static str],
    args: &'static [Arg],
    summary: &'static str,
) -> Command {
    with(
        id,
        words,
        Authority::None,
        Transport::None,
        &[],
        args,
        summary,
    )
}

const fn with(
    id: &'static str,
    words: &'static [&'static str],
    authority: Authority,
    transport: Transport,
    ops: &'static [Op],
    args: &'static [Arg],
    summary: &'static str,
) -> Command {
    Command {
        id,
        words,
        authority,
        transport,
        ops,
        args,
        summary,
        examples: &[],
        exits: &[],
    }
}

impl Command {
    /// The same command with explicit examples, printed instead of the synthesized one.
    const fn ex(self, examples: &'static [&'static [&'static str]]) -> Self {
        Self { examples, ..self }
    }
    /// The same command with its own exits (S2.19 slice 3).
    const fn exits(self, exits: &'static [(u8, &'static str)]) -> Self {
        Self { exits, ..self }
    }
}

use Socket::{Admin as AdminLocal, Mgmt as MgmtLocal, Recovery as RecoveryLocal};

const KEY: Arg = Arg::opt("--idempotency-key", "idempotency_key");
/// A cluster command's authority: the flag, or a cluster profile (which the flag may only confirm).
const CLUSTER: Arg = Arg::req("--authority", "authority_cluster");
const NODE_OPT: Arg = Arg::opt("--node", "node_id");
const SOCKET: Arg = Arg::opt("--socket", "socket_path");
const TOKEN: Arg = Arg::opt("--token-file", "secret_file");
const OUTPUT: Arg = Arg::opt("--output", "output");
const S3_OUTPUT: Arg = Arg::opt("--output", "output_json");
const S3_ENDPOINT: Arg = Arg::req("--endpoint", "s3_endpoint");
const S3_SNI: Arg = Arg::req("--sni", "sni");
const S3_CA: Arg = Arg::req("--ca", "path");
/// S2.19 slice 2: the S3 credentials from a 0600 file or the operator host's SSM helper, exactly one ([`s3_ex`]).
const S3_CREDENTIALS: Arg = Arg::opt("--credentials", "secret_file").cond();
const S3_CREDENTIALS_SSM: Arg = Arg::opt("--credentials-ssm", "ssm_parameter").cond();
const READINESS: Op = R("discovery.readiness.get");
/// S2.19 slice 9: `--wait[=<seconds>]` on an installation verb whose 2xx names its `plugin_installation` operation.
const OP_WAIT: Arg = Arg::attached("--wait", "wait_seconds");
/// The exits of an installation verb's `--wait` (S2.19 slice 9): `operations show --wait`'s, after the verb's 2xx.
const OP_WAIT_EXITS: &[(u8, &str)] = &[
    (0, "done; with --wait, its operation succeeded"),
    (2, "--wait above 3600 s or below 1 s"),
    (13, "--wait: its operation was cancelled"),
    (
        17,
        "--wait: its operation still not terminal at the limit, or a poll got no answer; result is the last view",
    ),
];
/// `login --username`'s three password sources, one example each (S2.19 slice 2: no default source).
const LOGIN_EXAMPLES: &[&[&str]] = &[
    &[
        "login",
        "--username",
        "admin",
        "--password-file",
        "/var/tmp/nv-stxctl-example.secret",
    ],
    &[
        "login",
        "--username",
        "admin",
        "--password-ssm",
        "/nottracked/example/password",
    ],
    &["login", "--username", "admin", "--password-prompt"],
];
const UPLOAD_OPS: &[Op] = &[
    R("system.plugin_packages.uploads.create"),
    R("system.plugin_packages.uploads.chunks.update"),
    R("system.plugin_packages.uploads.complete"),
    R("system.plugin_packages.uploads.get"),
];
const DS: Arg = Arg::pos("session_id");

/// An S3 command's examples (S2.19 slice 2): its words and required arguments, then the connection options, with the
/// credentials once from a 0600 file and once from the operator host's SSM helper. The two-list form gives each
/// example its own words and arguments (a lock token from a file, then from SSM).
macro_rules! s3_ex {
    ([$($f:literal),+ $(,)?], [$($s:literal),+ $(,)?]) => {
        &[
            &[
                $($f,)+
                "--endpoint",
                "s3.example:9443",
                "--sni",
                "s3.example",
                "--ca",
                "/var/tmp/nv-stxctl-example",
                "--credentials",
                "/var/tmp/nv-stxctl-example.secret",
            ],
            &[
                $($s,)+
                "--endpoint",
                "s3.example:9443",
                "--sni",
                "s3.example",
                "--ca",
                "/var/tmp/nv-stxctl-example",
                "--credentials-ssm",
                "/nottracked/example/s3-credentials",
            ],
        ]
    };
    ($($w:literal),+ $(,)?) => {
        s3_ex!([$($w),+], [$($w),+])
    };
}
const SEQ: Arg = Arg::pos("seq");
/// `s3 bucket object-lock put`: no default retention, then each period with a mode (S2.19 slice 4).
const OBJECT_LOCK_EXAMPLES: &[&[&str]] = &[
    &[
        "s3",
        "bucket",
        "object-lock",
        "put",
        "photos",
        "--endpoint",
        "s3.example:9443",
        "--sni",
        "s3.example",
        "--ca",
        "/var/tmp/nv-stxctl-example",
        "--credentials",
        "/var/tmp/nv-stxctl-example.secret",
    ],
    &[
        "s3",
        "bucket",
        "object-lock",
        "put",
        "photos",
        "--mode",
        "GOVERNANCE",
        "--days",
        "30",
        "--endpoint",
        "s3.example:9443",
        "--sni",
        "s3.example",
        "--ca",
        "/var/tmp/nv-stxctl-example",
        "--credentials",
        "/var/tmp/nv-stxctl-example.secret",
    ],
    &[
        "s3",
        "bucket",
        "object-lock",
        "put",
        "photos",
        "--mode",
        "COMPLIANCE",
        "--years",
        "1",
        "--endpoint",
        "s3.example:9443",
        "--sni",
        "s3.example",
        "--ca",
        "/var/tmp/nv-stxctl-example",
        "--credentials",
        "/var/tmp/nv-stxctl-example.secret",
    ], // S2.19 slice 2: the credentials from the operator host's SSM helper
    &[
        "s3",
        "bucket",
        "object-lock",
        "put",
        "photos",
        "--endpoint",
        "s3.example:9443",
        "--sni",
        "s3.example",
        "--ca",
        "/var/tmp/nv-stxctl-example",
        "--credentials-ssm",
        "/nottracked/example/s3-credentials",
    ],
];

/// Every command. Order is free: `schema` prints them by `id`.
pub(crate) const COMMANDS: &[Command] = &[
    offline(
        "schema",
        &["schema"],
        // S2.19 slice 3: the skill's command index instead of the document
        &[Arg::opt("--format", "schema_format")],
        "Print this document: every command, its arguments, transport and operations (no endpoint, no network); \
         --format skill-index prints the nv-stxctl skill's markdown command index instead.",
    ),
    // --- the node's agent.mgmt (SEAM-17 §3.24.1) ---
    node(
        "health.show",
        &["health", "show"],
        &[R("discovery.health.get")],
        &[],
        "The node's health.",
    ),
    node(
        "capabilities.show",
        &["capabilities", "show"],
        &[R("discovery.capabilities.get")],
        &[],
        "The node's capabilities and feature states.",
    ),
    node(
        "backup.status",
        &["backup", "status"],
        &[R("discovery.capabilities.get")],
        &[],
        "The backup family's feature state (exit 9 until installed).",
    ),
    node(
        "billing.status",
        &["billing", "status"],
        &[R("discovery.capabilities.get")],
        &[],
        "The billing family's feature state (exit 9 until installed).",
    ),
    node(
        "platform.status",
        &["platform", "status"],
        &[R("discovery.capabilities.get")],
        &[],
        "The NVIDIA platform family's feature state (exit 9 until installed).",
    ),
    node(
        "readiness.show",
        &["readiness", "show"],
        &[READINESS],
        &[],
        "The node's readiness.",
    ),
    node(
        "api.get",
        &["api", "get"],
        &[],
        &[Arg::pos("api_path")],
        "One GET of any /v1/ path of the node (the operation is the path's registry row).",
    ),
    node(
        "api.matrix",
        &["api", "matrix"],
        &[R("discovery.openapi.get")],
        &[],
        "The node's action and role matrix, from its OpenAPI document.",
    ),
    node(
        "api.call",
        &["api", "call"],
        &[],
        &[
            Arg::pos("operation"),
            Arg::rest("path_param").cond(),
            Arg::opt("--file", "secret_file").cond(),
            Arg::opt("--if-match", "generation").cond(),
            KEY.cond(),
        ],
        "One call of any network route of the compiled registry, by operation; method, path, body, If-Match and key \
         rules are the row's, and so is the authority (a cluster row with --authority cluster).",
    )
    .ex(&[
        &["api", "call", "system.upgrades.list"],
        &[
            "api",
            "call",
            "system.plugin_installations.update",
            "in_00000000000000000000000001",
            "--file",
            "/var/tmp/nv-stxctl-example.secret",
            "--if-match",
            "1",
            "--idempotency-key",
            "ik_0123456789ABCDEFGHJKMNPQRS",
        ],
    ]),
    node(
        "node.footprint",
        &["node", "footprint"],
        &[R("system.footprint.get")],
        &[],
        "The node's core footprint report.",
    ),
    node(
        "node.show",
        &["node", "show"],
        &[READINESS, R("system.nodes.get")],
        &[Arg::opt_pos("node_id")],
        "One node (this node when no ID is given, read from readiness).",
    ),
    node(
        "node.roles",
        &["node", "roles"],
        &[READINESS, R("system.nodes.roles.list")],
        &[Arg::opt_pos("node_id")],
        "A node's roles.",
    ),
    node(
        "node.services",
        &["node", "services"],
        &[READINESS, R("system.nodes.services.list")],
        &[Arg::opt_pos("node_id")],
        "A node's services.",
    ),
    node(
        "node.capabilities",
        &["node", "capabilities"],
        &[READINESS, R("system.nodes.capabilities.get")],
        &[Arg::opt_pos("node_id")],
        "A node's capabilities.",
    ),
    node(
        "node.ownership.list",
        &["node", "ownership", "list"],
        &[READINESS, R("system.nodes.resource_ownership.get")],
        &[NODE_OPT],
        "A node's resource ownership.",
    ),
    node(
        "node.topology.show",
        &["node", "topology", "show"],
        &[READINESS, R("system.nodes.topology.get")],
        &[NODE_OPT],
        "A node's topology.",
    ),
    node(
        "node.resource-policy.get",
        &["node", "resource-policy", "get"],
        &[READINESS, R("system.nodes.resource_policy.get")],
        &[NODE_OPT],
        "A node's resource policy.",
    ),
    node(
        "node.reservations.show",
        &["node", "reservations", "show"],
        &[READINESS, R("system.nodes.reservations.get")],
        &[NODE_OPT],
        "A node's staging budget and what upload sessions hold of it.",
    ),
    node(
        "node.inventory.show",
        &["node", "inventory", "show"],
        &[READINESS, R("system.nodes.inventory.get")],
        &[NODE_OPT],
        "A node's inventory report.",
    ),
    node(
        "node.accelerators.show",
        &["node", "accelerators", "show"],
        &[READINESS, R("system.nodes.accelerators.get")],
        &[NODE_OPT],
        "A node's accelerator capability facts (absent, never 0, without a report).",
    ),
    node(
        "node.storage-discoveries.show",
        &["node", "storage-discoveries", "show"],
        &[READINESS, R("system.nodes.storage_discoveries.get")],
        &[NODE_OPT],
        "What storage's read-only discovery pass found on a node.",
    ),
    node(
        "platform.baseline.show",
        &["platform", "baseline", "show"],
        &[READINESS, R("system.nodes.platform_baseline.get")],
        &[NODE_OPT],
        "The admitted preset's platform baseline on a node.",
    ),
    node(
        "system.health.show",
        &["system", "health", "show"],
        &[R("discovery.system_health.get")],
        &[],
        "The node-authority health inventory.",
    ),
    node(
        "system.diagnostics.show",
        &["system", "diagnostics", "show"],
        &[R("system.diagnostics.get")],
        &[],
        "The node's diagnostics: services, roles, health, providers and the storage SCC in one list.",
    ),
    node(
        "system.support-bundle.create",
        &["system", "support-bundle", "create"],
        &[R("system.support_bundles.create")],
        &[Arg::opt("--output-file", "new_file")],
        "A support bundle, to stdout or a new 0600 file.",
    ),
    node(
        "system.audit.list",
        &["system", "audit", "list"],
        &[R("system.audit.list")],
        &[
            Arg::opt("--page-size", "page_size"),
            Arg::opt("--cursor", "cursor"),
        ],
        "The node's audit events, one page.",
    ),
    node(
        "system.logs.list",
        &["system", "logs", "list"],
        &[R("system.logs.list")],
        &[
            Arg::opt("--page-size", "page_size"),
            Arg::opt("--cursor", "cursor"),
            Arg::opt("--min-level", "log_level"),
        ],
        "The agent's own log records, one page.",
    ),
    node(
        "events.watch",
        &["events", "watch"],
        &[R("events.subscribe")],
        &[
            Arg::opt("--last-event-id", "count"),
            Arg::opt("--max-seconds", "stream_seconds"),
        ],
        "The node's event stream, one line per event, for at most --max-seconds.",
    ),
    node(
        "system.metrics",
        &["system", "metrics"],
        &[R("system.metrics.get")],
        &[],
        "The node's system-scope metrics (Prometheus text).",
    ),
    node(
        "system.observability.validate",
        &["system", "observability", "validate"],
        &[R("system.observability.config.validate")],
        &[Arg::req("--file", "path")],
        "Validates a candidate export-sink document (no side effects).",
    ),
    node(
        "system.observability.apply",
        &["system", "observability", "apply"],
        &[
            R("system.observability.config.get"),
            R("system.observability.config.validate"),
            R("system.observability.config.update"),
        ],
        &[
            Arg::req("--file", "path"),
            Arg::switch("--dry-run"),
            Arg::opt("--if-match", "generation"),
            KEY,
        ],
        "Stores the export-sink document declaratively: reads it first; nothing is sent when it is unchanged \
         (result.changed false); else a PUT with If-Match = the generation read (an explicit --if-match wins) and an \
         Idempotency-Key (the caller's or generated, echoed). A sink endpoint is never served, so a document with any \
         sink is always written: re-applying an unchanged one is a write (new generation), not a no-op, and \
         result.unverifiable lists the endpoint paths, never their values. --dry-run: no write; the RFC 6902 \
         diff and the node's validation \
         (validated_by server, or none when the route gave no answer). --output json|table without --dry-run: the \
         single PUT, as before.",
    )
    .exits(&[
        (0, "written, or unchanged with nothing sent (result.changed); a dry run's diff"),
        (2, "the node refused the document (validation_failed), or the file is unreadable or too large"),
        (6, "the generation read (or --if-match) is stale (412): re-run apply, which reads again"),
        (12, "the write's answer was lost: replay with the same key (error.replay)"),
        (13, "no connection, or the read got no answer: nothing was written"),
    ]),
    node(
        "system.observability.show",
        &["system", "observability", "show"],
        &[R("system.observability.config.get")],
        &[],
        "The stored export-sink configuration and its provider's state.",
    ),
    node(
        "system.observability.get",
        &["system", "observability", "get"],
        &[R("system.observability.config.get")],
        &[],
        "The declarative read: the stored export-sink configuration with its generation (the If-Match apply sends).",
    ),
    node(
        "system.observability.alerts",
        &["system", "observability", "alerts"],
        &[R("system.observability.alerts.list")],
        &[],
        "The built-in alerts and their state.",
    ),
    node(
        "config.show",
        &["config", "show"],
        &[R("system.config.get")],
        &[],
        "The node's configuration state.",
    ),
    node(
        "config.export",
        &["config", "export"],
        &[R("system.config.export")],
        &[],
        "The node's redacted desired configuration document.",
    ),
    node(
        "config.apply",
        &["config", "apply"],
        &[R("system.config.apply")],
        &[
            Arg::opt("--file", "path").cond(),
            Arg::opt("--if-match", "generation").cond(),
            Arg::opt("--merge", "path").cond(),
            KEY,
        ],
        "Applies the node's desired configuration document: --file with --if-match (0 before the first apply), or \
         --merge, which reads the applied document, merges the file into it (services by name) and applies it under \
         the generation read.",
    )
    .ex(&[
        &[
            "config",
            "apply",
            "--file",
            "/var/tmp/nv-stxctl-example",
            "--if-match",
            "1",
        ],
        &["config", "apply", "--merge", "/var/tmp/nv-stxctl-example"],
    ]),
    node(
        "config.validate",
        &["config", "validate"],
        &[R("system.config.validate")],
        &[Arg::req("--file", "path")],
        "Validates a candidate desired configuration document (no side effects).",
    ),
    // CP-001 / S4.23 T2 (b) P1: the storage service's webhook files, the content never printed
    node(
        "config.webhook-file.put",
        &["config", "webhook-file", "put"],
        &[R("system.config.webhook_files.put")],
        &[
            Arg::pos("webhook_file_name"),
            Arg::req("--kind", "webhook_file_kind"),
            Arg::req("--file", "path"),
            KEY,
        ],
        "Delivers one storage webhook file, a destination's signing key (from a 0600 file the caller owns) or its \
         trust anchors, written 0600 for the storage service; prints the path, the SHA-256 and the length, never the \
         content.",
    ),
    node(
        "accounts.list",
        &["accounts", "list"],
        &[R("system.accounts.list")],
        &[],
        "The node's local accounts.",
    ),
    node(
        "accounts.create",
        &["accounts", "create"],
        &[R("system.accounts.create")],
        &[
            Arg::req("--login", "login"),
            Arg::req("--roles", "node_roles"),
            Arg::opt("--password-file", "secret_file").cond(),
            Arg::opt("--password-ssm", "ssm_parameter").cond(),
            KEY,
        ],
        "Creates a local account; the password only from a 0600 file or the operator host's SSM helper (one of the \
         two is required).",
    )
    .ex(&[
        &[
            "accounts",
            "create",
            "--login",
            "operator",
            "--roles",
            "node.read-only",
            "--password-file",
            "/var/tmp/nv-stxctl-example.secret",
        ],
        &[
            "accounts",
            "create",
            "--login",
            "operator",
            "--roles",
            "node.read-only",
            "--password-ssm",
            "/nottracked/example/password",
        ],
    ]),
    node(
        "accounts.disable",
        &["accounts", "disable"],
        &[R("system.accounts.disable")],
        &[Arg::pos("principal_id"), KEY],
        "Disables a local account.",
    ),
    // WP-D3-14 task 5 (SEAM-22 §3.14 U2): the share only from a descriptor, never an argument (SEAM-17 INV-MGT-37)
    node(
        "keys.unseal-share.submit",
        &["keys", "unseal-share", "submit"],
        &[R("system.kms.unseal_shares.create")],
        &[Arg::req("--share-fd", "secret_fd")],
        "Submits one officer unseal share to the card's sealed KMS; its raw bytes only from an inherited descriptor.",
    ),
    // WP-D3-14 task 5 (the SEAM-17 owner's ruling of 16 November 2026): the unseal progress, counts and seal state only
    node(
        "keys.unseal-share.status",
        &["keys", "unseal-share", "status"],
        &[R("system.kms.status.get")],
        &[],
        "The card's KMS unseal progress: its seal state, threshold and held share count.",
    ),
    node(
        "me.show",
        &["me", "show"],
        &[R("me.get")],
        &[],
        "The caller's own principal, roles and session.",
    ),
    // S4.2 (XO ruling A, 17 November 2026): the CP-019 broker verbs, cluster authority only
    cluster(
        "search",
        &["search"],
        &[R("search.query")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket", "bucket_name"),
            Arg::opt("--prefix", "key_prefix"),
            Arg::opt("--content-type", "content_type"),
            Arg::opt("--size-min", "bytes"),
            Arg::opt("--size-max", "bytes"),
            Arg::opt("--page-size", "page_size"),
            Arg::opt("--cursor", "cursor"),
            Arg::switch("--count"),
            Arg::many("--facet", "facet"),
        ],
        "A typed metadata search of one bucket (--content-type or a size range, not both).",
    ),
    cluster(
        "index.list",
        &["index", "list"],
        &[R("namespaces.buckets.metadata_indexes.list")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket-id", "bucket_id"),
        ],
        "A bucket's metadata indexes.",
    ),
    cluster(
        "bucket.versions",
        &["bucket", "versions"],
        &[R("namespaces.buckets.version_counts.get")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket-id", "bucket_id"),
        ],
        "A bucket's version counts.",
    ),
    // S4.19 task 1 (WP-D3-19): the read-only inventories, cluster authority only
    cluster(
        "tenant.show",
        &["tenant", "show"],
        &[R("tenants.get")],
        &[CLUSTER, Arg::req("--tenant", "tenant_id")],
        "One tenant.",
    ),
    cluster(
        "tenant.list",
        &["tenant", "list"],
        &[R("tenants.list")],
        &[CLUSTER],
        "The tenants the caller may read.",
    ),
    cluster(
        "namespace.show",
        &["namespace", "show"],
        &[R("namespaces.get")],
        &[CLUSTER, Arg::req("--namespace", "namespace_id")],
        "One namespace of the caller's tenant.",
    ),
    cluster(
        "namespace.list",
        &["namespace", "list"],
        &[R("tenants.namespaces.list")],
        &[CLUSTER, Arg::req("--tenant", "tenant_id")],
        "A tenant's namespaces.",
    ),
    cluster(
        "bucket.show",
        &["bucket", "show"],
        &[R("namespaces.buckets.get")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket-id", "bucket_id"),
        ],
        "One bucket of a namespace of the caller's tenant.",
    ),
    cluster(
        "bucket.list",
        &["bucket", "list"],
        &[R("namespaces.buckets.list")],
        &[CLUSTER, Arg::req("--namespace", "namespace_id")],
        "A namespace's buckets.",
    ),
    cluster(
        "user.show",
        &["user", "show"],
        &[R("tenants.users.get")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::req("--user", "principal_id"),
        ],
        "One user of a tenant.",
    ),
    cluster(
        "user.list",
        &["user", "list"],
        &[R("tenants.users.list")],
        &[CLUSTER, Arg::req("--tenant", "tenant_id")],
        "A tenant's users.",
    ),
    // S3.9 slice 5 (API-P04): one job.requested job of one exact version; the tenant is the session's
    cluster(
        "job.reprocess",
        &["job", "reprocess"],
        &[R("namespaces.jobs.create")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket-id", "bucket_id"),
            Arg::req("--object-key", "object_key"),
            Arg::req("--version-id", "version_id"),
            KEY,
        ],
        "Queues one job.requested job that reprocesses the exact object version (null: the null version, never the \
         latest); a version you cannot read answers as missing.",
    ),
    // S2.19 slice C18: the tenant user's create and the namespace's key reads, cluster authority only
    cluster(
        "user.create",
        &["user", "create"],
        &[R("tenants.users.create")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--secret-out", "new_file"),
            KEY,
        ],
        "Creates a tenant user with its first S3 credential in a namespace of the tenant (a system super \
         administrator only); the secret goes only to --secret-out, a new 0600 file in the s3 --credentials form, and \
         is never printed.",
    ),
    cluster(
        "namespace.keys.list",
        &["namespace", "keys", "list"],
        &[R("namespaces.keys.list")],
        &[CLUSTER, Arg::req("--namespace", "namespace_id")],
        "The namespace's key lineages with their Active and next versions (metadata only; namespace.key-admin).",
    ),
    cluster(
        "namespace.keys.show",
        &["namespace", "keys", "show"],
        &[R("namespaces.keys.get")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::pos("key_id"),
        ],
        "One key lineage of the namespace and its versions' states (metadata only; namespace.key-admin).",
    ),
    // S2.19: the namespace key changes, cluster authority only, each under the caller's own key (never generated)
    cluster(
        "namespace.keys.rotate",
        &["namespace", "keys", "rotate"],
        &[R("namespaces.keys.rotate")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::pos("key_id"),
            Arg::req("--idempotency-key", "idempotency_key_required"),
        ],
        "Rotates one key lineage of the namespace: its next version becomes Active and the previous one DecryptOnly \
         (namespace.key-admin; the key is required, so a rerun replays the first rotation).",
    ),
    cluster(
        "namespace.keys.revoke",
        &["namespace", "keys", "revoke"],
        &[R("namespaces.keys.revoke")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::pos("key_id"),
            Arg::req("--key-version", "key_version"),
            Arg::req("--reason", "key_revocation_reason"),
            Arg::req("--idempotency-key", "idempotency_key_required"),
        ],
        "Revokes one version of a key lineage of the namespace; every later lease of it is refused \
         (namespace.key-admin; the key is required, so a rerun replays the first revocation).",
    ),
    // S2.19 slice C19: the tenant create, the namespace's restores and a binding field's option query, cluster
    // authority only
    cluster(
        "tenant.create",
        &["tenant", "create"],
        &[R("tenants.create")],
        &[CLUSTER, Arg::pos("tenant_name"), KEY],
        "Creates a tenant and its root principal (a system super administrator only); the IDs are the storage \
         kernel's, and the root has no credential or login yet.",
    ),
    cluster(
        "namespace.restores.create",
        &["namespace", "restores", "create"],
        &[R("namespaces.restores.create")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::pos("backup_policy_id"),
            Arg::req("--target-mode", "restore_target_mode"),
            Arg::req("--trust-anchor", "spki_base64"),
            Arg::opt("--seq", "checkpoint_seq"),
            KEY,
        ],
        "Plans a restore of a backup policy's latest accepted checkpoint, or of checkpoint --seq, into the same \
         namespace, verified against the operator's trust anchor (the tenant root only).",
    ),
    cluster(
        "namespace.restores.show",
        &["namespace", "restores", "show"],
        &[R("namespaces.restores.get")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::pos("restore_id"),
        ],
        "One restore's state, source, mode, plan digest, failure and dependencies; the trust anchor only as its \
         fingerprint.",
    ),
    cluster(
        "namespace.restores.abort",
        &["namespace", "restores", "abort"],
        &[R("namespaces.restores.abort")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::pos("restore_id"),
            KEY,
        ],
        "Aborts a planned restore and frees the namespace's restore slot (the tenant root only).",
    ),
    cluster(
        "bucket.plugin-bindings.config.options",
        &["bucket", "plugin-bindings", "config", "options"],
        &[R("namespaces.buckets.plugin_bindings.config_options.query")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket-id", "bucket_id"),
            Arg::pos("plugin_binding_id"),
            Arg::req("--field", "config_field_id"),
            Arg::opt("--search", "options_search"),
            Arg::opt("--cursor", "options_cursor"),
            Arg::opt("--page-size", "options_page_size"),
        ],
        "One page of a plugin binding field's dynamic choices from the pinned release's options callback \
         (non-mutating; the bucket owner only).",
    ),
    node(
        "trust.show",
        &["trust", "show"],
        &[R("system.trust.get")],
        &[],
        "The package trust policy the node verifies under.",
    ),
    node(
        "trust.get",
        &["trust", "get"],
        &[R("system.trust.get")],
        &[],
        "The declarative read: the trust policy view with its generation (the If-Match `trust apply` sends).",
    ),
    node(
        "trust.apply",
        &["trust", "apply"],
        &[R("system.trust.get"), R("system.trust.update")],
        &[
            Arg::req("--file", "path"),
            Arg::switch("--dry-run"),
            KEY,
            Arg::opt("--timestamp", "path"),
        ],
        "Replaces the trust policy declaratively: reads it first and compares the canonical policy (keys by their \
         proven fingerprints); nothing is sent when it is unchanged (result.changed false); else a PUT of the file's \
         exact bytes with If-Match = the generation read and an Idempotency-Key (the caller's or generated, echoed). \
         --dry-run: no write; the RFC 6902 diff with validated_by none (the node has no trust validate route). \
         --timestamp: the root-signed envelope a changed freshness needs.",
    )
    .exits(&[
        (0, "written, or unchanged with nothing sent (result.changed); a dry run's diff"),
        (2, "the node refused the policy, or a file is unreadable or too large"),
        (4, "the session may not read or replace the trust policy"),
        (6, "the generation read is stale (412): re-run apply, which reads again; or the node has no policy to replace"),
        (12, "the write's answer was lost: replay with the same key (error.replay)"),
        (13, "no connection, or the read got no answer: nothing was written"),
    ]),
    node(
        "trust.update",
        &["trust", "update"],
        &[R("system.trust.update")],
        &[
            Arg::req("--file", "path"),
            Arg::req("--if-match", "generation"),
            KEY,
            Arg::switch("--retry"),
            Arg::opt("--timestamp", "path"),
        ],
        "Replaces the trust policy (--retry: up to 3 attempts, same key and body).",
    ),
    node(
        "operations.list",
        &["operations", "list"],
        &[R("operations.list")],
        &[],
        "The node's operations.",
    ),
    node(
        "operations.show",
        &["operations", "show"],
        &[R("operations.get")],
        &[Arg::pos("op_id"), Arg::attached("--wait", "wait_seconds")],
        "One operation; --wait polls until it is terminal (a limit reached first exits 17).",
    )
    .exits(&[
        (0, "read; with --wait, succeeded"),
        (2, "--wait above 3600 s or below 1 s"),
        (13, "--wait: cancelled"),
        (
            17,
            "--wait: still not terminal at the limit (awaiting_reconciliation included); result is the last view \
             and error.state its state",
        ),
    ]),
    node(
        "plugins.upload",
        &["plugins", "upload"],
        UPLOAD_OPS,
        &[Arg::pos("path"), Arg::opt("--resume", "upload_id")],
        "Uploads a .nvx package: reserve, chunks, complete, then wait for the verification.",
    ),
    node(
        "plugins.import-dir",
        &["plugins", "import-dir"],
        UPLOAD_OPS,
        &[Arg::pos("path")],
        "Stages a profile bundle directory: its pinned .nvx files (core, role or plugin releases), then the profile; installs nothing.",
    ),
    node(
        "plugins.uploads.show",
        &["plugins", "uploads", "show"],
        &[R("system.plugin_packages.uploads.get")],
        &[Arg::pos("upload_id")],
        "One upload session.",
    ),
    node(
        "plugins.uploads.delete",
        &["plugins", "uploads", "delete"],
        &[R("system.plugin_packages.uploads.delete")],
        &[Arg::pos("upload_id")],
        "Deletes an upload session.",
    ),
    node(
        "plugins.staged.show",
        &["plugins", "staged", "show"],
        &[R("system.plugin_packages.staged.get")],
        &[Arg::pos("digest")],
        "A staged artifact's identity and configuration descriptor.",
    ),
    node(
        "plugins.staged.delete",
        &["plugins", "staged", "delete"],
        &[R("system.plugin_packages.staged.delete")],
        &[Arg::pos("digest"), KEY],
        "Deletes a staged artifact no installation references.",
    ),
    node(
        "plugins.installations.list",
        &["plugins", "installations", "list"],
        &[R("system.plugin_installations.list")],
        &[
            Arg::opt("--page-size", "page_size"),
            Arg::opt("--cursor", "cursor"),
        ],
        "The node's plugin and provider installations, one page.",
    ),
    node(
        "plugins.installations.show",
        &["plugins", "installations", "show"],
        &[R("system.plugin_installations.get")],
        &[Arg::pos("installation_id")],
        "One plugin or provider installation, with its revision as the ETag.",
    ),
    node(
        "plugins.installations.set-state",
        &["plugins", "installations", "set-state"],
        // S2.19 slice 9: operations.get (--wait's poll) first, so the result is the verb's own answer
        &[
            R("operations.get"),
            R("system.plugin_installations.update"),
        ],
        &[
            Arg::pos("installation_id"),
            Arg::req("--desired", "desired_state"),
            Arg::req("--if-match", "installation_revision"),
            KEY,
            OP_WAIT,
        ],
        "Records an installation's desired state, enabled or disabled, at the revision installations show reports; \
         --wait polls its operation until terminal (a limit reached first exits 17).",
    )
    .exits(OP_WAIT_EXITS),
    node(
        "plugins.installations.remove",
        &["plugins", "installations", "remove"],
        &[R("system.plugin_installations.delete")],
        &[
            Arg::pos("installation_id"),
            Arg::opt("--teardown", "teardown"),
            KEY,
        ],
        "Removes an installation; its running provider drains (the default) or is cancelled.",
    ),
    node(
        "plugins.installations.revoke",
        &["plugins", "installations", "revoke"],
        &[
            R("operations.get"),
            R("system.plugin_installations.revoke"),
        ],
        &[
            Arg::pos("installation_id"),
            Arg::req("--reason", "text"),
            Arg::opt("--mode", "teardown"),
            KEY,
            OP_WAIT,
        ],
        "Revokes an installation with a reason; its running provider drains (the default) or is cancelled; --wait \
         polls its operation until terminal (a limit reached first exits 17).",
    )
    .exits(OP_WAIT_EXITS),
    node(
        "plugins.install",
        &["plugins", "install"],
        &[
            R("operations.get"),
            R("system.plugin_installations.create"),
        ],
        &[
            Arg::pos("digest"),
            Arg::opt("--instance", "instance"),
            Arg::opt("--expected-generation", "generation"),
            KEY,
            OP_WAIT,
        ],
        "Installs a staged release: a provider as the --instance named, a plugin with no --instance (an operation \
         to follow with operations show --wait, or --wait here, which polls it until terminal; a limit reached first \
         exits 17).",
    )
    .exits(OP_WAIT_EXITS),
    node(
        "service-upgrades.plan",
        &["service-upgrades", "plan"],
        &[R("system.service_upgrades.create")],
        &[
            Arg::pos("digest"),
            Arg::opt("--kind", "service_upgrade_kind"),
            KEY,
        ],
        "Plans the upgrade to a staged native dependency or (--kind data-service) data service; stage it first with \
         plugins upload.",
    ),
    node(
        "service-upgrades.start",
        &["service-upgrades", "start"],
        &[
            R("system.service_upgrades.start"),
            R("system.service_upgrades.get"),
        ],
        &[
            Arg::pos("upgrade_id"),
            Arg::switch("--wait"),
            Arg::opt("--wait-timeout-s", "wait_timeout_seconds").cond(),
            KEY,
        ],
        "Starts a planned service upgrade; --wait reads it every 2 s until activated or installed (a limit reached \
         first exits 17).",
    )
    .ex(&[
        &["service-upgrades", "start", "op_00000000000000000000000001"],
        &[
            "service-upgrades",
            "start",
            "op_00000000000000000000000001",
            "--wait",
            "--wait-timeout-s",
            "600",
        ],
    ])
    .exits(&[
        (0, "started; with --wait, activated (data-service) or installed (native-dependency)"),
        (2, "--wait-timeout-s above 3600 s or below 1 s, or without --wait"),
        (
            17,
            "--wait: still planned or installing at the limit; the upgrade continues on the node and result is the \
             last view",
        ),
    ]),
    node(
        "service-upgrades.list",
        &["service-upgrades", "list"],
        &[R("system.service_upgrades.list")],
        &[],
        "Lists the node's service upgrades (a reserved row, stage D1: the node answers 501).",
    )
    .exits(&[(9, "the reserved row: 501 ERR_FEATURE_PLANNED")]),
    node(
        "service-upgrades.show",
        &["service-upgrades", "show"],
        &[R("system.service_upgrades.get")],
        &[Arg::pos("upgrade_id")],
        "One service upgrade's view: its state and, once failed, its failure.",
    ),
    node(
        "service-upgrades.cancel",
        &["service-upgrades", "cancel"],
        &[R("system.service_upgrades.cancel")],
        &[Arg::pos("upgrade_id"), KEY],
        "Cancels a service upgrade (a reserved row, stage D1: the node answers 501).",
    )
    .exits(&[(9, "the reserved row: 501 ERR_FEATURE_PLANNED")]),
    node(
        "upgrades.list",
        &["upgrades", "list"],
        &[R("system.upgrades.list")],
        &[],
        "Lists the node's core upgrades (a reserved row, stage M1: the node answers 501).",
    )
    .exits(&[(9, "the reserved row: 501 ERR_FEATURE_PLANNED")]),
    node(
        "upgrades.plan",
        &["upgrades", "plan"],
        &[R("system.upgrades.create")],
        &[
            Arg::pos("digest"),
            Arg::req("--expected-core-generation", "generation"),
            Arg::req("--expected-config-generation", "generation"),
            Arg::req("--expected-development-epoch", "generation"),
            Arg::opt("--drain-deadline", "seconds"),
            KEY,
        ],
        "Plans the core upgrade to a staged core (the expected values are the node's now).",
    ),
    node(
        "upgrades.start",
        &["upgrades", "start"],
        &[R("system.upgrades.start")],
        &[Arg::pos("upgrade_id"), KEY],
        "Starts a planned core upgrade.",
    ),
    node(
        "upgrades.show",
        &["upgrades", "show"],
        &[R("system.upgrades.get")],
        &[
            Arg::pos("upgrade_id"),
            Arg::switch("--wait"),
            Arg::opt("--wait-timeout-s", "wait_timeout_seconds").cond(),
        ],
        "One core upgrade; --wait reads it every 2 s until completed, cancelled, reverted or failed (a limit reached \
         first exits 17).",
    )
    .ex(&[
        &["upgrades", "show", "op_00000000000000000000000001"],
        &[
            "upgrades",
            "show",
            "op_00000000000000000000000001",
            "--wait",
            "--wait-timeout-s",
            "600",
        ],
    ])
    .exits(&[
        (0, "the view; with --wait, completed"),
        (2, "--wait-timeout-s above 3600 s or below 1 s, or without --wait"),
        (
            13,
            "--wait: cancelled, reverted_uncommitted or superseded_by_loaded (the upgrade did not complete), or no view \
             read by the \
             limit",
        ),
        (
            17,
            "--wait: still in progress at the limit; the upgrade continues on the node and result is the last view",
        ),
    ]),
    node(
        "console.bindings.show",
        &["console", "bindings", "show"],
        &[R("system.console_bindings.get")],
        &[Arg::pos("binding_id")],
        "The card's console binding.",
    ),
    node(
        "console.register",
        &["console", "register"],
        &[R("system.console_bindings.create")],
        &[
            Arg::req("--url", "https_url"),
            Arg::req("--ca-sha256", "hex64"),
            Arg::opt("--spki-sha256", "hex64"),
            Arg::opt("--groups", "channel_groups"),
            KEY,
        ],
        "Registers the card with a console; the 202 names the user code, the card's fingerprint and its request nonce \
         digest (request_nonce_sha256), the approval's inputs.",
    ),
    node(
        "login",
        &["login"],
        &[R("auth.sessions.create")],
        &[
            Arg::req("--username", "login"),
            Arg::opt("--password-file", "secret_file").cond(),
            Arg::opt("--password-ssm", "ssm_parameter").cond(),
            Arg::switch("--password-prompt").cond(),
        ],
        "A local-account session; the access token goes to the token file (0600). The password comes from exactly \
         one of a 0600 file, the operator host's SSM helper or, only when asked for, a terminal prompt.",
    )
    .ex(LOGIN_EXAMPLES),
    node(
        "login.keypair",
        &["login"],
        &[R("auth.challenges.create"), R("auth.challenges.complete")],
        &[
            Arg::req("--subject", "subject"),
            Arg::opt("--key-file", "secret_file").cond(),
            Arg::opt("--key-ssm", "ssm_parameter").cond(),
        ],
        "A ref-keypair session: the challenge signed with the Ed25519 key (PEM PKCS#8) from a 0600 file or the \
         operator host's SSM helper (exactly one of the two).",
    )
    .ex(&[
        &[
            "login",
            "--subject",
            "alice",
            "--key-file",
            "/var/tmp/nv-stxctl-example.secret",
        ],
        &[
            "login",
            "--subject",
            "alice",
            "--key-ssm",
            "/nottracked/example/login-key",
        ],
    ]),
    cluster(
        "login.cluster",
        &["login"],
        &[R("auth.sessions.create")],
        &[
            CLUSTER,
            Arg::req("--username", "login"),
            Arg::opt("--password-file", "secret_file").cond(),
            Arg::opt("--password-ssm", "ssm_parameter").cond(),
            Arg::switch("--password-prompt").cond(),
        ],
        "A cluster-realm session on agent.mgmt.cluster; the access token goes to the token file (0600). The \
         password comes from exactly one source, as for the node login (S2.19 slice 2: no default source).",
    )
    .ex(&[
        &[
            "login",
            "--authority",
            "cluster",
            "--username",
            "admin",
            "--password-file",
            "/var/tmp/nv-stxctl-example.secret",
        ],
        &[
            "login",
            "--authority",
            "cluster",
            "--username",
            "admin",
            "--password-ssm",
            "/nottracked/example/password",
        ],
        &[
            "login",
            "--authority",
            "cluster",
            "--username",
            "admin",
            "--password-prompt",
        ],
    ]),
    // S4.21: the cluster session's logout (SEAM-17 L1113: node and cluster authority)
    cluster(
        "logout.cluster",
        &["logout"],
        &[R("auth.sessions.delete_current")],
        &[CLUSTER],
        "Ends the cluster session on agent.mgmt.cluster; the token file is removed whatever the answer.",
    ),
    // S4.21: the namespace's reliable rack view, cluster authority only (SEAM-18 L1705)
    cluster(
        "racks.snapshot",
        &["racks", "snapshot"],
        &[R("namespaces.observability.racks.read")],
        &[CLUSTER, Arg::req("--namespace", "namespace_id")],
        "A namespace's reliable rack view: baseline age and the fast channel apart, each edge's own rate.",
    ),
    cluster(
        "racks.watch",
        &["racks", "watch"],
        &[R("namespaces.observability.racks.stream")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::opt("--count", "event_count"),
            Arg::opt("--duration", "stream_seconds"),
        ],
        "A namespace's 1 Hz rack stream, one line per event, until --count baseline events or --duration.",
    ),
    // S2.19 slice C18: the 30 Hz fast-session ticket, cluster authority only
    cluster(
        "racks.sessions.create",
        &["racks", "sessions", "create"],
        &[R("namespaces.observability.racks.sessions.create")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--ticket-out", "new_file"),
            Arg::opt("--publisher", "publisher_id"),
        ],
        "A signed 30 Hz fast-session ticket for a native client; the ticket goes only to --ticket-out, a new 0600 \
         file, and its expiry, WebTransport URL and endpoint digest are printed.",
    ),
    // S4.22 task 2 slices 2-3: one namespace's metrics, cluster authority only, as the racks snapshot
    cluster(
        "metrics",
        &["metrics"],
        &[R("namespaces.observability.metrics.get")],
        &[CLUSTER, Arg::req("--namespace", "namespace_id")],
        "A namespace's metrics (Prometheus text), or `not recorded (recorder cap)`.",
    ),
    // S4.20 P1b-3c1: one namespace's metered usage, cluster authority only (SEAM-25 §3.25)
    cluster(
        "usage.metered",
        &["usage", "metered"],
        &[R("tenants.billing.usage.get")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--from", "epoch_ms"),
            Arg::req("--to", "epoch_ms"),
            Arg::opt("--meter", "meter_id"),
            Arg::opt("--after", "usage_cursor"),
            Arg::opt("--limit", "usage_limit"),
        ],
        "A namespace's metered usage: one line per row with its interval state, then its gaps and the watermark; the next cursor on stderr.",
    ),
    // S2.19 slice 11: the namespace's security profile and role bindings, cluster authority only (CP-023 judges each)
    cluster(
        "namespace.security-profile.set",
        &["namespace", "security-profile", "set"],
        &[R("namespaces.security_profile.update")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--file", "path"),
            Arg::req("--if-match", "profile_revision"),
            KEY,
        ],
        "Replaces a namespace's encryption and compression defaults with the file's document, at the profile's revision.",
    ),
    cluster(
        "namespace.role-bindings.grant",
        &["namespace", "role-bindings", "grant"],
        &[R("namespaces.role_bindings.create")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--principal", "principal_id"),
            Arg::req("--role", "namespace_role"),
            KEY,
        ],
        "Grants a principal a built-in namespace role (the tenant root only).",
    ),
    cluster(
        "namespace.role-bindings.revoke",
        &["namespace", "role-bindings", "revoke"],
        &[R("namespaces.role_bindings.revoke")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::pos("role_binding_id"),
            KEY,
        ],
        "Revokes one of a namespace's role bindings (the tenant root only).",
    ),
    // S2.19 slice 15: a bucket's plugin bindings, cluster authority only (CP-023 then CP-019 judge each; the bucket
    // owner only)
    cluster(
        "bucket.plugin-bindings.create",
        &["bucket", "plugin-bindings", "create"],
        &[R("namespaces.buckets.plugin_bindings.create")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket-id", "bucket_id"),
            Arg::req("--file", "path"),
            KEY,
        ],
        "Binds a tenant installation to a bucket with the file's PluginBindingCreate document (no If-Match: a create has \
         no revision).",
    ),
    cluster(
        "bucket.plugin-bindings.show",
        &["bucket", "plugin-bindings", "show"],
        &[R("namespaces.buckets.plugin_bindings.get")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket-id", "bucket_id"),
            Arg::pos("plugin_binding_id"),
        ],
        "One plugin binding of a bucket: its desired and effective state at its generation.",
    ),
    cluster(
        "bucket.plugin-bindings.enable",
        &["bucket", "plugin-bindings", "enable"],
        &[R("namespaces.buckets.plugin_bindings.enable")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket-id", "bucket_id"),
            Arg::pos("plugin_binding_id"),
            KEY,
        ],
        "Enables a plugin binding of a bucket.",
    ),
    cluster(
        "bucket.plugin-bindings.disable",
        &["bucket", "plugin-bindings", "disable"],
        &[R("namespaces.buckets.plugin_bindings.disable")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket-id", "bucket_id"),
            Arg::pos("plugin_binding_id"),
            Arg::opt("--teardown", "teardown"),
            KEY,
        ],
        "Disables a plugin binding of a bucket; the body names the teardown, drain (the default) or cancel.",
    ),
    cluster(
        "bucket.plugin-bindings.config.show",
        &["bucket", "plugin-bindings", "config", "show"],
        &[R("namespaces.buckets.plugin_bindings.config.get")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket-id", "bucket_id"),
            Arg::pos("plugin_binding_id"),
        ],
        "A plugin binding's configuration: its values, revision and schema digest.",
    ),
    cluster(
        "bucket.plugin-bindings.config.set",
        &["bucket", "plugin-bindings", "config", "set"],
        &[R("namespaces.buckets.plugin_bindings.config.update")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket-id", "bucket_id"),
            Arg::pos("plugin_binding_id"),
            Arg::req("--file", "path"),
            Arg::req("--if-match", "binding_config_revision"),
            KEY,
        ],
        "Changes a plugin binding's configuration with the file's PluginBindingConfigPatch document, at the revision \
         config show reports.",
    ),
    // S2.19 slice 13: the cluster's membership, system role bindings and ingress groups, cluster authority only
    cluster(
        "system.membership.show",
        &["system", "membership", "show"],
        &[R("system.membership.get")],
        &[CLUSTER],
        "The cluster's storage membership: its epoch, protocol floor, members and the record's ETag (r0 before the \
         first declare).",
    ),
    cluster(
        "system.membership.declare",
        &["system", "membership", "declare"],
        &[R("system.membership.members.declare")],
        &[
            CLUSTER,
            Arg::pos("node_id"),
            Arg::req("--if-match", "membership_revision"),
            KEY,
        ],
        "Declares a storage node a member of the cluster, at the membership record's revision (0 creates the record).",
    ),
    cluster(
        "system.membership.drain",
        &["system", "membership", "drain"],
        &[R("system.membership.members.drain")],
        &[
            CLUSTER,
            Arg::pos("node_id"),
            Arg::req("--if-match", "membership_revision"),
            KEY,
        ],
        "Drains an active or joining storage member, at the membership record's revision.",
    ),
    cluster(
        "system.membership.remove",
        &["system", "membership", "remove"],
        &[R("system.membership.members.remove")],
        &[
            CLUSTER,
            Arg::pos("node_id"),
            Arg::req("--if-match", "membership_revision"),
            KEY,
        ],
        "Removes a drained, fenced or declared storage member for good (a tombstone), at the membership record's \
         revision.",
    ),
    cluster(
        "system.role-bindings.grant",
        &["system", "role-bindings", "grant"],
        &[R("system.role_bindings.create")],
        &[
            CLUSTER,
            Arg::req("--principal", "principal_id"),
            Arg::req("--role", "system_role"),
            Arg::opt("--not-after", "rfc3339_millis"),
            KEY,
        ],
        "Grants a system-home principal a built-in system role at System scope (a super administrator, or the system \
         root's first grant).",
    ),
    cluster(
        "system.ingress-groups.show",
        &["system", "ingress-groups", "show"],
        &[R("system.ingress_groups.get")],
        &[CLUSTER, Arg::pos("ingress_group_id")],
        "One ingress group's network desired state and its record's ETag.",
    ),
    cluster(
        "system.ingress-groups.frontend-config",
        &["system", "ingress-groups", "frontend-config"],
        &[R("system.ingress_groups.frontend_config")],
        &[
            CLUSTER,
            Arg::pos("ingress_group_id"),
            Arg::req("--frontend", "frontend_token"),
        ],
        "The rendered HAProxy configuration of one customer-managed frontend of an ingress group, with its digest.",
    ),
    cluster(
        "system.ingress-groups.apply",
        &["system", "ingress-groups", "apply"],
        &[R("system.ingress_groups.update")],
        &[
            CLUSTER,
            Arg::pos("ingress_group_id"),
            Arg::req("--file", "path"),
            Arg::req("--if-match", "ingress_revision"),
            KEY,
        ],
        "Creates or replaces an ingress group's network desired state with the file's document, at the record's \
         revision (0 creates only).",
    ),
    // S2.19 slice 14: tenant, namespace and user limits, cluster authority only (CP-023 judges the caller, CP-019 the
    // body)
    cluster(
        "tenant.limits.show",
        &["tenant", "limits", "show"],
        &[R("tenants.limits.get")],
        &[CLUSTER, Arg::req("--tenant", "tenant_id")],
        "A tenant's configured limits; its etag \"r<n>\" gives `tenant limits set` its --if-match n.",
    ),
    cluster(
        "tenant.limits.set",
        &["tenant", "limits", "set"],
        &[R("tenants.limits.update")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::req("--file", "path"),
            Arg::req("--if-match", "limits_revision"),
            KEY,
        ],
        "Changes a tenant's configured limits with the file's LimitsPatch (a super administrator only).",
    ),
    cluster(
        "namespace.limits.show",
        &["namespace", "limits", "show"],
        &[R("namespaces.limits.get")],
        &[CLUSTER, Arg::req("--namespace", "namespace_id")],
        "A namespace's configured limits; its etag \"r<n>\" gives `namespace limits set` its --if-match n.",
    ),
    cluster(
        "namespace.limits.set",
        &["namespace", "limits", "set"],
        &[R("namespaces.limits.update")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--file", "path"),
            Arg::req("--if-match", "limits_revision"),
            KEY,
        ],
        "Changes a namespace's configured limits with the file's LimitsPatch.",
    ),
    cluster(
        "user.limits.show",
        &["user", "limits", "show"],
        &[R("tenants.users.limits.get")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::req("--user", "principal_id"),
        ],
        "A tenant user's per-namespace grants, each with its grant_generation.",
    ),
    cluster(
        "user.limits.set",
        &["user", "limits", "set"],
        &[R("tenants.users.limits.update")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::req("--user", "principal_id"),
            Arg::req("--file", "path"),
            Arg::req("--if-match", "grant_revision"),
            KEY,
        ],
        "Changes a tenant user's grants in 1 to 64 namespaces with the file's UserLimitsPatch (the tenant root only).",
    ),
    // S2.19: a tenant's and a namespace's usage, cluster authority only (CP-023 judges the caller, CP-019 counts)
    cluster(
        "tenant.usage.show",
        &["tenant", "usage", "show"],
        &[R("tenants.usage.get")],
        &[CLUSTER, Arg::req("--tenant", "tenant_id")],
        "A tenant's usage, the sum of its namespaces' (coverage partial: the sums are a lower bound); no ETag.",
    ),
    cluster(
        "namespace.usage.show",
        &["namespace", "usage", "show"],
        &[R("namespaces.usage.get")],
        &[CLUSTER, Arg::req("--namespace", "namespace_id")],
        "A namespace's usage per dimension and per bucket owner (coverage partial: the sums are a lower bound); no \
         ETag.",
    ),
    // S2.19 slice 16: the cluster's trusted-time policy, a bucket's integrity setting and a namespace's backup
    // policies, cluster authority only (CP-023, CP-005 and storage judge each)
    cluster(
        "system.time-policy.show",
        &["system", "time-policy", "show"],
        &[R("system.time_policy.get")],
        &[CLUSTER],
        "The cluster's trusted-time policy; its ETag \"r<generation>\" names the generation `set --if-match` takes.",
    ),
    cluster(
        "system.time-policy.set",
        &["system", "time-policy", "set"],
        &[R("system.time_policy.update")],
        &[
            CLUSTER,
            Arg::req("--file", "path"),
            Arg::req("--if-match", "time_policy_generation"),
            KEY,
        ],
        "Replaces the cluster's trusted-time policy with the file's document (system.super-admin only).",
    ),
    cluster(
        "bucket.integrity.show",
        &["bucket", "integrity", "show"],
        &[R("namespaces.buckets.integrity.get")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket-id", "bucket_id"),
        ],
        "One bucket's \"requires whole SHA-256\" setting and its revision (the tenant root only).",
    ),
    cluster(
        "bucket.integrity.set",
        &["bucket", "integrity", "set"],
        &[R("namespaces.buckets.integrity.update")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket-id", "bucket_id"),
            Arg::req("--file", "path"),
            Arg::req("--if-match", "integrity_revision"),
            KEY,
        ],
        "Sets or clears one bucket's \"requires whole SHA-256\" setting from the file's document, at its revision.",
    ),
    // S2.19 (S4.19 gap, XO 21 November): a bucket's owner transfer within its namespace, cluster authority only
    cluster(
        "bucket.ownership.transfer",
        &["bucket", "ownership", "transfer"],
        &[R("namespaces.buckets.ownership.transfer")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--bucket-id", "bucket_id"),
            Arg::req("--new-owner", "principal_id"),
            Arg::req("--if-match", "bucket_policy_generation"),
            KEY,
        ],
        "Transfers one bucket to another principal of its namespace at the bucket's policy generation (the bucket's \
         owner or a namespace.admin; the owner level and usage move with it).",
    ),
    cluster(
        "namespace.backup-policies.create",
        &["namespace", "backup-policies", "create"],
        &[R("namespaces.backup_policies.create")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--file", "path"),
            KEY,
        ],
        "Creates a namespace's backup policy and its destination from the file's document.",
    ),
    cluster(
        "namespace.backup-policies.show",
        &["namespace", "backup-policies", "show"],
        &[R("namespaces.backup_policies.get")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::pos("backup_policy_id"),
        ],
        "One backup policy's public fields.",
    ),
    cluster(
        "namespace.backup-policies.verify",
        &["namespace", "backup-policies", "verify"],
        &[R("namespaces.backup_policies.verify")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::pos("backup_policy_id"),
            Arg::req("--seq", "checkpoint_seq"),
            Arg::req("--trust-anchor", "spki_base64"),
        ],
        "Verifies one checkpoint of a backup policy's repository against the trust anchor (non-mutating); exits 0 only when it verified, 14 (integrity failure) when it did not.",
    ),
    // S2.19 slice C17: the on-demand backup and the tenant plugin installations, cluster authority only
    cluster(
        "namespace.backups.create",
        &["namespace", "backups", "create"],
        &[R("namespaces.backups.create")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--policy", "backup_policy_id"),
            KEY,
        ],
        "Opens the next Full checkpoint of one of the namespace's backup policies and starts its build.",
    ),
    cluster(
        "namespace.backups.show",
        &["namespace", "backups", "show"],
        &[R("namespaces.backups.get")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::pos("checkpoint_id"),
        ],
        "One backup checkpoint's state, sequence, kind and barrier.",
    ),
    // S2.19: the namespace export and its state, cluster authority only
    cluster(
        "namespace.backups.export",
        &["namespace", "backups", "export"],
        &[R("namespaces.backups.export")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::pos("checkpoint_id"),
            KEY,
        ],
        "Exports the namespace's current objects as a signed logical package under the accepted checkpoint's policy \
         destination (the tenant root only); the answer names the export, which `namespace backups exports show` \
         follows.",
    ),
    cluster(
        "namespace.backups.exports.show",
        &["namespace", "backups", "exports", "show"],
        &[R("namespaces.backups.exports.get")],
        &[
            CLUSTER,
            Arg::req("--namespace", "namespace_id"),
            Arg::pos("checkpoint_id"),
            Arg::pos("export_id"),
        ],
        "One export's state (open, completed or failed), package root and, once completed, its manifest digest and \
         counts (the tenant root only).",
    ),
    cluster(
        "tenant.plugin-installations.create",
        &["tenant", "plugin-installations", "create"],
        &[R("tenants.plugin_installations.create")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::pos("digest"),
            Arg::req("--hooks", "hook_names"),
            KEY,
        ],
        "Installs an admitted release for the tenant, with the hooks its bindings may subscribe (the tenant root only).",
    ),
    cluster(
        "tenant.plugin-installations.list",
        &["tenant", "plugin-installations", "list"],
        &[R("tenants.plugin_installations.list")],
        &[CLUSTER, Arg::req("--tenant", "tenant_id")],
        "Every plugin installation of the tenant (the tenant root only).",
    ),
    cluster(
        "tenant.plugin-installations.show",
        &["tenant", "plugin-installations", "show"],
        &[R("tenants.plugin_installations.get")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::pos("installation_id"),
        ],
        "One plugin installation of the tenant, with its generation as the ETag (the tenant root only).",
    ),
    // S2.19 tenant verbs: five operations that were reachable through `api call` only, cluster authority only
    cluster(
        "tenant.plugin-installations.enable",
        &["tenant", "plugin-installations", "enable"],
        &[R("tenants.plugin_installations.enable")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::pos("installation_id"),
            KEY,
        ],
        "Enables one plugin installation of the tenant; its generation after the change (the tenant root only).",
    ),
    cluster(
        "tenant.plugin-installations.disable",
        &["tenant", "plugin-installations", "disable"],
        &[R("tenants.plugin_installations.disable")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::pos("installation_id"),
            KEY,
        ],
        "Disables one plugin installation of the tenant; its generation after the change (the tenant root only).",
    ),
    cluster(
        "namespace.create",
        &["namespace", "create"],
        &[R("tenants.namespaces.create")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::pos("namespace_name"),
            KEY,
        ],
        "Creates a namespace in the tenant (a system super administrator only); the namespace ID is the storage \
         kernel's.",
    ),
    cluster(
        "user.s3-credentials.create",
        &["user", "s3-credentials", "create"],
        &[R("tenants.users.s3_credentials.create")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::req("--user", "principal_id"),
            Arg::req("--namespace", "namespace_id"),
            Arg::req("--secret-out", "new_file"),
            KEY,
        ],
        "Adds an S3 credential for a tenant user in a namespace of the tenant (a system super administrator only); \
         the secret goes only to --secret-out, a new 0600 file in the s3 --credentials form, and is never printed.",
    ),
    cluster(
        "user.s3-credentials.revoke",
        &["user", "s3-credentials", "revoke"],
        &[R("tenants.users.s3_credentials.revoke")],
        &[
            CLUSTER,
            Arg::req("--tenant", "tenant_id"),
            Arg::req("--user", "principal_id"),
            Arg::req("--namespace", "namespace_id"),
            Arg::pos("credential_id"),
            KEY,
        ],
        "Revokes one S3 credential of a tenant user (a system super administrator only); the same answer for a \
         credential already revoked.",
    ),
    node(
        "logout",
        &["logout"],
        &[R("auth.sessions.delete_current")],
        &[],
        "Ends the session; the token file is removed whatever the answer.",
    ),
    offline(
        "profile.list",
        &["profile", "list"],
        &[OUTPUT],
        "The profiles in $XDG_CONFIG_HOME/nv-stxctl/config.toml.",
    ),
    offline(
        "profile.show",
        &["profile", "show"],
        &[Arg::opt_pos("profile"), OUTPUT],
        "One profile (the default profile when no name is given).",
    )
    .ex(&[&["profile", "show", "lab"]]),
    // --- the node's local sockets and offline verbs (D7) ---
    local(
        MgmtLocal,
        "node.claim",
        &["node", "claim"],
        &[R("local.node.claim")],
        &[
            Arg::req("--admin", "login"),
            Arg::opt("--password-fd", "secret_fd").cond(),
            Arg::switch("--password-prompt").cond(),
            SOCKET,
        ],
        "Claims an unclaimed node and creates its first administrator (root on the card); the password from \
         --password-fd, or typed twice on the terminal only with --password-prompt.",
    )
    .ex(&[
        &["node", "claim", "--admin", "admin", "--password-fd", "3"],
        &["node", "claim", "--admin", "admin", "--password-prompt"],
    ]),
    local(
        MgmtLocal,
        "node.claim-info",
        &["node", "claim-info"],
        &[L("/local/v1/node/claim-info")],
        &[Arg::opt("--secret-out", "new_file"), SOCKET],
        "Renews the node's claim secret (root on the card); the secret goes only to --secret-out, a new 0600 file, \
         which every output but table requires.",
    ),
    local(
        MgmtLocal,
        "console.unregister",
        &["console", "unregister"],
        &[R("system.console_bindings.delete")],
        &[Arg::pos("binding_id"), SOCKET],
        "Removes the card's console binding (root on the card).",
    ),
    local(
        MgmtLocal,
        "console.renew",
        &["console", "renew"],
        &[R("system.console_bindings.credentials_renew")],
        &[Arg::pos("binding_id"), Arg::switch("--recovery"), SOCKET],
        "Renews the card's console credential with a fresh device authorization; --recovery after an MK recovery \
         rotation (root on the card).",
    ),
    local(
        MgmtLocal,
        "console.revoke",
        &["console", "revoke"],
        &[R("system.console_bindings.revoke")],
        &[Arg::pos("binding_id"), SOCKET],
        "Revokes the card's console credential, with the console offline too; the card stops dialling it until \
         console renew re-authorizes the binding (root on the card).",
    ),
    local(
        AdminLocal,
        "development.enable",
        &["development", "enable"],
        &[L("/local/v1/development/enable")],
        &[
            Arg::req("--data-area", "data_area"),
            Arg::req("--reason", "text"),
            SOCKET,
        ],
        "Enters development mode (uid 0 on agent.admin.local only).",
    ),
    local(
        AdminLocal,
        "development.disable",
        &["development", "disable"],
        &[L("/local/v1/development/disable")],
        &[Arg::req("--reason", "text"), SOCKET],
        "Leaves development mode (uid 0 on agent.admin.local only).",
    ),
    local(
        AdminLocal,
        "development.rotate-mk",
        &["development", "rotate-mk"],
        &[L("/local/v1/identity/rotate-mk")],
        &[Arg::req("--reason", "text"), SOCKET],
        "Rotates a production-ineligible node's MK after a recovery and prints the new fingerprint to approve at the \
         verifier (uid 0 on agent.admin.local only).",
    ),
    local(
        AdminLocal,
        "development.requalify",
        &["development", "requalify"],
        &[L("/local/v1/development/requalify")],
        &[Arg::req("--reason", "text"), SOCKET],
        "Returns the node to production once every requirement is met (uid 0 on agent.admin.local only).",
    ),
    local(
        MgmtLocal,
        "development.status",
        &["development", "status"],
        &[L("/local/v1/development")],
        &[SOCKET],
        "The node's development mode state.",
    ),
    offline(
        "development.explain",
        &["development", "explain"],
        &[
            Arg::opt("--request", "request_id").cond(),
            Arg::opt("--job", "processing_job_id").cond(),
            Arg::req("--mount", "path"),
        ],
        "A request's causal explanation (--request), or a processing job's attempts and origin request (--job), \
         read from the local span spools (no route).",
    )
    .ex(&[
        &[
            "development",
            "explain",
            "--request",
            "rq_0123456789abcdefghijklmnop",
            "--mount",
            "/var/tmp/nv-stxctl-example",
        ],
        &[
            "development",
            "explain",
            "--job",
            "jb_00000000000000000000000001",
            "--mount",
            "/var/tmp/nv-stxctl-example",
        ],
    ]),
    offline(
        "development.traces",
        &["development", "traces"],
        &[
            Arg::req("--mount", "path"),
            Arg::opt("--request", "request_id"),
            Arg::opt("--limit", "count"),
            Arg::opt("--after", "count"),
        ],
        "One bounded page (at most 10,000) of the local span spools' lines, optionally of one request (no route).",
    ),
    local(
        AdminLocal,
        "core.update",
        &["core", "update"],
        &[L("/local/v1/core/update")],
        &[Arg::req("--artifact", "digest"), SOCKET],
        "Plans and queues a core upgrade to a staged core (root on the card).",
    ),
    local(
        AdminLocal,
        "trust.reprovision",
        &["trust", "reprovision"],
        &[L("/local/v1/trust/reprovision")],
        &[
            Arg::req("--file", "path"),
            Arg::opt("--over-unreadable", "count"),
            SOCKET,
        ],
        "Reprovisions the trust policy from a file (root on the card).",
    ),
    offline(
        "core.enable",
        &["core", "enable"],
        &[],
        "Enables the core's units (root on the card; no route).",
    ),
    offline(
        "core.disable",
        &["core", "disable"],
        &[],
        "Disables the core's units (root on the card; no route).",
    ),
    // S5.3 (WP-D4-03 task 2): SEAM-19 §3.15's target-independent steps over one .nvx, the console precheck path
    offline(
        "package.verify",
        &["package", "verify"],
        &[
            Arg::pos("path"),
            Arg::req("--trust-policy", "path"),
            Arg::opt("--trust-timestamp", "path"),
            OUTPUT,
        ],
        "Verifies a signed .nvx against a trust policy, offline (no node, no route): the signature, provenance, \
         freshness and anti-rollback steps in production mode; steps 5-8 need a target and are left to the card.",
    ),
    local(
        MgmtLocal,
        "recovery.policy.set",
        &["recovery", "policy", "set"],
        &[R("local.recovery.policy.update")],
        &[
            Arg::req_many("--public-key-file", "path"),
            Arg::opt("--if-match", "generation"),
            SOCKET,
        ],
        "Sets the node's recovery public keys (root on the card).",
    ),
    local(
        MgmtLocal,
        "recovery.policy.show",
        &["recovery", "policy", "show"],
        &[R("local.recovery.policy.get")],
        &[OUTPUT, SOCKET],
        "The node's recovery public keys.",
    ),
    local(
        RecoveryLocal,
        "recovery.login",
        &["recovery", "login"],
        &[
            R("recovery.challenges.create"),
            R("recovery.sessions.create"),
        ],
        &[Arg::req("--key-file", "secret_file"), TOKEN, SOCKET],
        "A recovery session from the recovery private key; the token goes to the token file (0600).",
    ),
    local(
        RecoveryLocal,
        "recovery.status",
        &["recovery", "status"],
        &[R("recovery.get")],
        &[TOKEN, OUTPUT, SOCKET],
        "The node's recovery status.",
    ),
    local(
        RecoveryLocal,
        "recovery.evidence",
        &["recovery", "evidence"],
        &[R("recovery.evidence.get")],
        &[TOKEN, OUTPUT, SOCKET],
        "The node's recovery evidence.",
    ),
    local(
        RecoveryLocal,
        "recovery.resume",
        &["recovery", "resume"],
        &[R("recovery.resume")],
        &[TOKEN, OUTPUT, SOCKET],
        "Asks the node to reconcile and resume.",
    ),
    local(
        RecoveryLocal,
        "recovery.providers.install",
        &["recovery", "providers", "install"],
        &[R("recovery.providers.create")],
        &[
            Arg::req("--instance", "instance"),
            Arg::req("--release-digest", "digest"),
            Arg::req("--expected-generation", "generation"),
            KEY,
            TOKEN,
            OUTPUT,
            SOCKET,
        ],
        "Installs a staged release in recovery.",
    ),
    local(
        RecoveryLocal,
        "recovery.bundles.import",
        &["recovery", "bundles", "import"],
        &[R("recovery.bundles.create")],
        &[Arg::pos("digest"), TOKEN, OUTPUT, SOCKET],
        "Imports a staged recovery bundle (exit 0 only when importable).",
    ),
    local(
        RecoveryLocal,
        "recovery.journal.rebuild",
        &["recovery", "journal", "rebuild"],
        &[R("recovery.journal.rebuild")],
        &[Arg::switch("--apply"), TOKEN, OUTPUT, SOCKET],
        "Plans, or with --apply runs, the in-place host-journal rebuild.",
    ),
    local(
        RecoveryLocal,
        "recovery.control-state.create",
        &["recovery", "control-state", "create"],
        &[R("recovery.control_state.create")],
        &[TOKEN, SOCKET],
        "Creates the recovery control state (a reserved row, stage D1: the node answers 501).",
    )
    .exits(&[(9, "the reserved row: 501 ERR_FEATURE_PLANNED")]),
    // --- S3-served admin operations (SigV4 to the lb) ---
    s3(
        "grant.create",
        &["grant", "create"],
        &[S("CreateDestinationGrant")],
        &[
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            Arg::req("--bucket", "bucket_name"),
            Arg::req("--release", "hex64"),
            Arg::opt("--source-bucket", "bucket_name"),
            Arg::opt("--grantee", "principal_id"),
            Arg::switch("--allow-delete"),
            S3_OUTPUT,
        ],
        "Creates a destination grant on a bucket (its owner only); --source-bucket names the one bucket of the namespace \
         whose jobs it serves, and needs --grantee (pr_…) when that is another bucket; --allow-delete also lets the \
         release's jobs delete.",
    )
    .ex(s3_ex!(
        ["grant", "create", "--bucket", "photos", "--release", "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"],
        ["grant", "create", "--bucket", "thumbs", "--release", "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100", "--source-bucket", "photos", "--grantee", "pr_0123456789abcdefghjkmnpqrs"]
    )),
    s3(
        "grant.revoke",
        &["grant", "revoke"],
        &[S("RevokeDestinationGrant")],
        &[
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            Arg::req("--bucket", "bucket_name"),
            Arg::req("--grant", "destination_grant_id"),
        ],
        "Revokes a destination grant.",
    )
    .ex(s3_ex!("grant", "revoke", "--bucket", "photos", "--grant", "gt_0123456789abcdefghjkmnpqrs")),
    // S2.19 slice 5: tenant principals, writer locks and object Object Lock state over S3
    s3(
        "s3.principal.create",
        &["s3", "principal", "create"],
        &[S("CreateTenantPrincipal")],
        &[
            Arg::req("--secret-out", "new_file"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Creates a tenant principal with one S3 credential (the namespace owner only); the credential goes only to \
         --secret-out, a new 0600 file in the --credentials form, and is never printed.",
    )
    .ex(s3_ex!("s3", "principal", "create", "--secret-out", "/var/tmp/nv-stxctl-example.out")),
    s3(
        "s3.lock.acquire",
        &["s3", "lock", "acquire"],
        &[S("WriterLockAcquire")],
        &[
            Arg::pos("bucket_name"),
            Arg::pos("object_key"),
            Arg::opt("--lock-token-out", "new_file"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Acquires a key's writer lock; prints the lock and its token, or writes the token only to --lock-token-out.",
    )
    .ex(s3_ex!("s3", "lock", "acquire", "photos", "docs/report.pdf")),
    s3(
        "s3.lock.heartbeat",
        &["s3", "lock", "heartbeat"],
        &[S("WriterLockHeartbeat")],
        &[
            Arg::pos("bucket_name"),
            Arg::pos("object_key"),
            Arg::opt("--lock-token-file", "secret_file").cond(),
            Arg::opt("--lock-token-ssm", "ssm_parameter").cond(),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Renews a held writer lock with its token.",
    )
    .ex(s3_ex!(["s3", "lock", "heartbeat", "photos", "docs/report.pdf", "--lock-token-file", "/var/tmp/nv-stxctl-example.secret"], ["s3", "lock", "heartbeat", "photos", "docs/report.pdf", "--lock-token-ssm", "/nottracked/example/lock-token"])),
    s3(
        "s3.lock.release",
        &["s3", "lock", "release"],
        &[S("WriterLockRelease")],
        &[
            Arg::pos("bucket_name"),
            Arg::pos("object_key"),
            Arg::opt("--lock-token-file", "secret_file").cond(),
            Arg::opt("--lock-token-ssm", "ssm_parameter").cond(),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Releases a held writer lock with its token.",
    )
    .ex(s3_ex!(["s3", "lock", "release", "photos", "docs/report.pdf", "--lock-token-file", "/var/tmp/nv-stxctl-example.secret"], ["s3", "lock", "release", "photos", "docs/report.pdf", "--lock-token-ssm", "/nottracked/example/lock-token"])),
    s3(
        "s3.lock.reconcile",
        &["s3", "lock", "reconcile"],
        &[S("WriterLockReconcile")],
        &[
            Arg::pos("bucket_name"),
            Arg::pos("object_key"),
            Arg::opt("--lock-token-file", "secret_file").cond(),
            Arg::opt("--lock-token-ssm", "ssm_parameter").cond(),
            Arg::opt("--lock-token-out", "new_file"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Reconciles a writer lock from its old token; prints the lock and its new token, or writes it only to \
         --lock-token-out.",
    )
    .ex(s3_ex!(["s3", "lock", "reconcile", "photos", "docs/report.pdf", "--lock-token-file", "/var/tmp/nv-stxctl-example.secret"], ["s3", "lock", "reconcile", "photos", "docs/report.pdf", "--lock-token-ssm", "/nottracked/example/lock-token"])),
    s3(
        "s3.lock.break",
        &["s3", "lock", "break"],
        &[S("WriterLockBreak")],
        &[
            Arg::pos("bucket_name"),
            Arg::pos("object_key"),
            Arg::req("--expected-counter", "fencing_counter"),
            Arg::req("--reason", "lock_reason"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Breaks the writer lock at the given fencing counter, with a reason (a selected evaluator's right, never the \
         owner-only one's).",
    )
    .ex(s3_ex!("s3", "lock", "break", "photos", "docs/report.pdf", "--expected-counter", "7", "--reason", "holder lost")),
    s3(
        "s3.object.legal-hold.get",
        &["s3", "object", "legal-hold", "get"],
        &[S("GetObjectLegalHold")],
        &[
            Arg::pos("bucket_name"),
            Arg::pos("object_key"),
            Arg::opt("--version-id", "version_id"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "An object version's legal hold: ON or OFF.",
    )
    .ex(s3_ex!("s3", "object", "legal-hold", "get", "photos", "docs/report.pdf")),
    s3(
        "s3.object.legal-hold.put",
        &["s3", "object", "legal-hold", "put"],
        &[S("PutObjectLegalHold")],
        &[
            Arg::pos("bucket_name"),
            Arg::pos("object_key"),
            Arg::req("--status", "legal_hold_status"),
            Arg::opt("--version-id", "version_id"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Sets or clears an object version's legal hold.",
    )
    .ex(s3_ex!("s3", "object", "legal-hold", "put", "photos", "docs/report.pdf", "--status", "ON")),
    s3(
        "s3.object.retention.get",
        &["s3", "object", "retention", "get"],
        &[S("GetObjectRetention")],
        &[
            Arg::pos("bucket_name"),
            Arg::pos("object_key"),
            Arg::opt("--version-id", "version_id"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "An object version's retention: its mode and retain-until date.",
    )
    .ex(s3_ex!("s3", "object", "retention", "get", "photos", "docs/report.pdf")),
    s3(
        "s3.object.retention.put",
        &["s3", "object", "retention", "put"],
        &[S("PutObjectRetention")],
        &[
            Arg::pos("bucket_name"),
            Arg::pos("object_key"),
            Arg::opt("--mode", "object_retention_mode").cond(),
            Arg::opt("--until", "retain_until").cond(),
            Arg::switch("--clear").cond(),
            Arg::switch("--bypass-governance"),
            Arg::opt("--version-id", "version_id"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Sets or changes an object version's retention (--mode with --until), or clears it (--clear, a GOVERNANCE \
         weakening); --bypass-governance asks for the GOVERNANCE bypass.",
    )
    .ex(RETENTION_PUT_EXAMPLES),
    s3(
        "s3.identity-mappings.set",
        &["s3", "identity-mappings", "set"],
        &[S("PutIdentityMapping")],
        &[
            Arg::req("--subject", "mapping_subject"),
            Arg::req("--sid", "sid"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Maps a principal or group to a Windows SID (the namespace owner only).",
    )
    .ex(s3_ex!("s3", "identity-mappings", "set", "--subject", "group:gr_0123456789abcdefghjkmnpqrs", "--sid", "S-1-5-21-1-2-3-1013")),
    s3(
        "s3.identity-mappings.show",
        &["s3", "identity-mappings", "show"],
        &[S("GetIdentityMapping")],
        &[
            Arg::req("--subject", "mapping_subject"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "One identity mapping.",
    )
    .ex(s3_ex!("s3", "identity-mappings", "show", "--subject", "group:gr_0123456789abcdefghjkmnpqrs")),
    s3(
        "s3.identity-mappings.delete",
        &["s3", "identity-mappings", "delete"],
        &[S("DeleteIdentityMapping")],
        &[
            Arg::req("--subject", "mapping_subject"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Deletes an identity mapping.",
    )
    .ex(s3_ex!("s3", "identity-mappings", "delete", "--subject", "group:gr_0123456789abcdefghjkmnpqrs")),
    s3(
        "s3.identity-mappings.list",
        &["s3", "identity-mappings", "list"],
        &[S("ListIdentityMappings")],
        &[
            Arg::opt("--max-keys", "max_keys"),
            Arg::opt("--start-after", "mapping_subject"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "The namespace's identity mappings, one page.",
    )
    .ex(s3_ex!("s3", "identity-mappings", "list")),
    s3(
        "s3.folder-security.put",
        &["s3", "folder-security", "put"],
        &[S("PutFolderSecurity")],
        &[
            Arg::req("--bucket", "bucket_name"),
            Arg::req("--prefix", "key_prefix"),
            Arg::req("--descriptor", "path"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Sets a folder's security descriptor (the namespace owner only).",
    )
    .ex(s3_ex!("s3", "folder-security", "put", "--bucket", "photos", "--prefix", "docs/", "--descriptor", "/var/tmp/nv-stxctl-example")),
    s3(
        "s3.folder-security.get",
        &["s3", "folder-security", "get"],
        &[S("GetFolderSecurity")],
        &[
            Arg::req("--bucket", "bucket_name"),
            Arg::req("--prefix", "key_prefix"),
            Arg::req("--out", "new_file"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "A folder's security descriptor, into a new file.",
    )
    .ex(s3_ex!("s3", "folder-security", "get", "--bucket", "photos", "--prefix", "docs/", "--out", "/var/tmp/nv-stxctl-example.out")),
    s3(
        "s3.folder-security.delete",
        &["s3", "folder-security", "delete"],
        &[S("DeleteFolderSecurity")],
        &[
            Arg::req("--bucket", "bucket_name"),
            Arg::req("--prefix", "key_prefix"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Deletes a folder's security descriptor.",
    )
    .ex(s3_ex!("s3", "folder-security", "delete", "--bucket", "photos", "--prefix", "docs/")),
    // S2.19 slice 4: the bucket operations over S3 (not the cluster authority's `bucket list|show`)
    s3(
        "s3.bucket.list",
        &["s3", "bucket", "list"],
        &[S("ListBuckets")],
        &[
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "The caller's buckets of the endpoint's namespace (S3 ListBuckets).",
    )
    .ex(s3_ex!("s3", "bucket", "list")),
    s3(
        "s3.bucket.create",
        &["s3", "bucket", "create"],
        &[S("CreateBucket")],
        &[
            Arg::pos("bucket_name"),
            Arg::switch("--object-lock"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Creates a bucket, lock-enabled and versioned with --object-lock (the namespace owner only).",
    )
    .ex(s3_ex!("s3", "bucket", "create", "photos")),
    s3(
        "s3.bucket.delete",
        &["s3", "bucket", "delete"],
        &[S("DeleteBucket")],
        &[
            Arg::pos("bucket_name"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Deletes a bucket.",
    )
    .ex(s3_ex!("s3", "bucket", "delete", "photos")),
    s3(
        "s3.bucket.policy.get",
        &["s3", "bucket", "policy", "get"],
        &[S("GetBucketPolicy")],
        &[
            Arg::pos("bucket_name"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "A bucket's policy document, as stored.",
    )
    .ex(s3_ex!("s3", "bucket", "policy", "get", "photos")),
    s3(
        "s3.bucket.policy.put",
        &["s3", "bucket", "policy", "put"],
        &[S("PutBucketPolicy")],
        &[
            Arg::pos("bucket_name"),
            Arg::req("--file", "path"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Sets a bucket's policy from a JSON file of at most 20 KiB.",
    )
    .ex(s3_ex!("s3", "bucket", "policy", "put", "photos", "--file", "/var/tmp/nv-stxctl-example")),
    s3(
        "s3.bucket.policy.delete",
        &["s3", "bucket", "policy", "delete"],
        &[S("DeleteBucketPolicy")],
        &[
            Arg::pos("bucket_name"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Deletes a bucket's policy.",
    )
    .ex(s3_ex!("s3", "bucket", "policy", "delete", "photos")),
    s3(
        "s3.bucket.versioning.get",
        &["s3", "bucket", "versioning", "get"],
        &[S("GetBucketVersioning")],
        &[
            Arg::pos("bucket_name"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "A bucket's versioning state: Enabled, Suspended or Unversioned.",
    )
    .ex(s3_ex!("s3", "bucket", "versioning", "get", "photos")),
    s3(
        "s3.bucket.versioning.put",
        &["s3", "bucket", "versioning", "put"],
        &[S("PutBucketVersioning")],
        &[
            Arg::pos("bucket_name"),
            Arg::req("--status", "versioning_status"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Sets a bucket's versioning to Enabled or Suspended.",
    )
    .ex(s3_ex!("s3", "bucket", "versioning", "put", "photos", "--status", "Enabled")),
    s3(
        "s3.bucket.object-lock.get",
        &["s3", "bucket", "object-lock", "get"],
        &[S("GetObjectLockConfiguration")],
        &[
            Arg::pos("bucket_name"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "A lock-enabled bucket's Object Lock configuration and default retention.",
    )
    .ex(s3_ex!("s3", "bucket", "object-lock", "get", "photos")),
    s3(
        "s3.bucket.object-lock.put",
        &["s3", "bucket", "object-lock", "put"],
        &[S("PutObjectLockConfiguration")],
        &[
            Arg::pos("bucket_name"),
            Arg::opt("--mode", "retention_mode").cond(),
            Arg::opt("--days", "retention_days").cond(),
            Arg::opt("--years", "retention_years").cond(),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Sets a lock-enabled bucket's default retention (--mode with --days or --years), or clears it (none).",
    )
    .ex(OBJECT_LOCK_EXAMPLES),
    s3(
        "s3.bucket.limits.get",
        &["s3", "bucket", "limits", "get"],
        &[S("GetBucketLimits")],
        &[
            Arg::pos("bucket_name"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "A bucket's limits view and its document generation (the owner only).",
    )
    .ex(s3_ex!("s3", "bucket", "limits", "get", "photos")),
    s3(
        "s3.bucket.limits.put",
        &["s3", "bucket", "limits", "put"],
        &[S("PutBucketLimits")],
        &[
            Arg::pos("bucket_name"),
            Arg::req("--file", "path"),
            Arg::req("--if-match", "limits_generation"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Changes a bucket's limits from a JSON file of at most 4 KiB, conditional on the generation.",
    )
    .ex(s3_ex!("s3", "bucket", "limits", "put", "photos", "--file", "/var/tmp/nv-stxctl-example", "--if-match", "0")),
    s3(
        "s3.bucket.limits.apply",
        &["s3", "bucket", "limits", "apply"],
        &[S("GetBucketLimits"), S("PutBucketLimits")],
        &[
            Arg::pos("bucket_name"),
            Arg::req("--file", "path"),
            Arg::switch("--dry-run"),
            S3_ENDPOINT,
            S3_SNI,
            S3_CA,
            S3_CREDENTIALS,
            S3_CREDENTIALS_SSM,
            S3_OUTPUT,
        ],
        "Changes a bucket's limits declaratively: reads them first; nothing is sent when the file's change would leave \
         the configured terms as they are (result.changed false); else one PUT of the file with If-Match = the \
         generation read. --dry-run: no write; the RFC 6902 diff of the configured terms with validated_by none \
         (CP-021 has no validate operation). No Idempotency-Key (CP-021 reads none).",
    )
    .ex(s3_ex!("s3", "bucket", "limits", "apply", "photos", "--file", "/var/tmp/nv-stxctl-example"))
    .exits(&[
        (0, "written, or unchanged with nothing sent (result.changed); a dry run's diff"),
        (2, "the file is not one JSON object of 1 to 4096 bytes, or CP-021 refused the change"),
        (4, "the caller is not the bucket's owner"),
        (6, "the generation read is stale (412): re-run apply, which reads again"),
        (12, "the write's answer was lost or outside its form: re-run apply, which reads first"),
        (13, "no connection, or the read got no answer: nothing was written"),
    ]),
    // --- the console authority (SEAM-23 §3.23) ---
    console(
        "login.console",
        &["login"],
        &[C("POST /v1/auth/sessions")],
        &[
            Arg::req("--username", "login"),
            Arg::opt("--password-file", "secret_file").cond(),
            Arg::opt("--password-ssm", "ssm_parameter").cond(),
            Arg::switch("--password-prompt").cond(),
        ],
        "A console administrator's session; the access token goes to the token file (0600). The password comes from \
         exactly one of a 0600 file, the operator host's SSM helper or, only when asked for, a terminal prompt.",
    )
    .ex(LOGIN_EXAMPLES),
    console(
        "logout.console",
        &["logout"],
        &[C("DELETE /v1/auth/sessions/current")],
        &[],
        "Ends the console session; the token file is removed whatever the answer.",
    ),
    console(
        "console.devices.list",
        &["console", "devices", "list"],
        &[C("GET /v1/system/registered-devices")],
        &[
            Arg::many("--label", "label_filter"),
            Arg::many("--group", "group_id"),
        ],
        "The console's registered cards, filtered by label and group (ANDed).",
    ),
    console(
        "console.devices.show",
        &["console", "devices", "show"],
        &[C("GET /v1/system/registered-devices/{node_id}")],
        &[Arg::pos("node_id")],
        "One registered card.",
    ),
    console(
        "console.devices.set",
        &["console", "devices", "set"],
        &[C("PATCH /v1/system/registered-devices/{node_id}")],
        &[
            Arg::pos("node_id"),
            Arg::req("--if-match", "revision"),
            Arg::many("--label", "label"),
            Arg::switch("--no-labels"),
            Arg::many("--group", "group_id"),
            Arg::switch("--no-groups"),
            Arg::opt("--actions", "action_groups"),
        ],
        "Replaces a card's labels, groups or delegated actions (each given set whole; at least one).",
    )
    .ex(&[&[
        "console",
        "devices",
        "set",
        "nd_00000000000000000000000001",
        "--if-match",
        "3",
        "--actions",
        "observe",
    ]]),
    console(
        "console.devices.desired-state.get",
        &["console", "devices", "desired-state", "get"],
        &[C("GET /v1/system/registered-devices/{node_id}/desired-state")],
        &[Arg::pos("node_id")],
        "A card's desired state and its ETag.",
    ),
    console(
        "console.devices.desired-state.put",
        &["console", "devices", "desired-state", "put"],
        &[C("PUT /v1/system/registered-devices/{node_id}/desired-state")],
        &[
            Arg::pos("node_id"),
            Arg::req("--if-match", "revision"),
            Arg::req("--file", "path"),
        ],
        "Replaces a card's whole desired state.",
    ),
    console(
        "console.devices.desired-state.apply",
        &["console", "devices", "desired-state", "apply"],
        &[
            C("GET /v1/system/registered-devices/{node_id}/desired-state"),
            C("PUT /v1/system/registered-devices/{node_id}/desired-state"),
        ],
        &[
            Arg::pos("node_id"),
            Arg::req("--file", "path"),
            Arg::switch("--dry-run"),
            Arg::opt("--idempotency-key", "idempotency_key"),
        ],
        "Replaces a card's desired state declaratively: reads it first and compares the canonical documents; nothing \
         is sent when they are equal (result.changed false); else one PUT with If-Match = the revision read and an \
         Idempotency-Key (the caller's or generated, echoed). --dry-run: no write; the RFC 6902 diff with \
         validated_by none (the console has no validate route).",
    )
    .exits(&[
        (0, "written, or unchanged with nothing sent (result.changed); a dry run's diff"),
        (2, "the console refused the document, or the file is not one JSON object of at most 64 KiB"),
        (4, "the session may not read or replace the card's desired state"),
        (5, "no such registered card"),
        (6, "the revision read is stale (412): re-run apply, which reads again"),
        (12, "the write's answer was lost: re-run apply, which reads first"),
        (13, "no connection, or the read got no answer: nothing was written"),
    ]),
    console(
        "console.devices.revoke",
        &["console", "devices", "revoke"],
        &[C(
            "POST /v1/system/registered-devices/{node_id}/credentials/revoke",
        )],
        &[Arg::pos("node_id"), Arg::opt("--reason", "text")],
        "Revokes a card's console credentials.",
    ),
    console(
        "console.devices.remove",
        &["console", "devices", "remove"],
        &[C("DELETE /v1/system/registered-devices/{node_id}")],
        &[Arg::pos("node_id")],
        "Removes a card from the console's registry.",
    ),
    console(
        "console.authorizations.list",
        &["console", "authorizations", "list"],
        &[C("GET /v1/system/device-authorizations")],
        &[Arg::opt("--user-code", "user_code")],
        "Pending device authorizations, or the one under a user code.",
    ),
    console(
        "console.authorizations.approve",
        &["console", "authorizations", "approve"],
        &[
            C("GET /v1/system/device-authorizations"),
            C("POST /v1/system/device-authorizations/{authorization_id}/approve"),
        ],
        &[
            Arg::pos("user_code"),
            Arg::req("--fingerprint", "fingerprint"),
            Arg::req("--request-nonce-sha256", "hex64"),
            Arg::opt("--actions", "action_names"),
            Arg::opt("--reason", "text"),
        ],
        "Approves the pending authorization under a user code, for the card with that fingerprint and request nonce \
         digest (both from the card's `console register` answer).",
    ),
    console(
        "console.authorizations.deny",
        &["console", "authorizations", "deny"],
        &[
            C("GET /v1/system/device-authorizations"),
            C("POST /v1/system/device-authorizations/{authorization_id}/deny"),
        ],
        &[Arg::pos("user_code"), Arg::opt("--reason", "text")],
        "Denies the pending authorization under a user code.",
    ),
    // S2.19 plan slice 14: the console routes the D6 (b) hand list lacked
    console(
        "console.authorizations.show",
        &["console", "authorizations", "show"],
        &[C(
            "GET /v1/system/device-authorizations/{authorization_id}",
        )],
        &[Arg::pos("authorization_id")],
        "One device authorization by its ID, pending or decided.",
    ),
    console(
        "console.trust.show",
        &["console", "trust", "show"],
        &[C("GET /v1/system/trust")],
        &[],
        "The console's package trust policy.",
    ),
    console(
        "console.trust.set",
        &["console", "trust", "set"],
        &[C("PUT /v1/system/trust")],
        &[
            Arg::req("--file", "path"),
            Arg::req("--if-match", "generation"),
            Arg::opt("--timestamp", "path"),
        ],
        "Replaces the console's package trust policy.",
    ),
    console(
        "console.grants.list",
        &["console", "grants", "list"],
        &[C("GET /v1/system/enrollment-grants")],
        &[],
        "The unattended enrollment grants' metadata.",
    ),
    console(
        "console.grants.show",
        &["console", "grants", "show"],
        &[C("GET /v1/system/enrollment-grants/{grant_id}")],
        &[Arg::pos("grant_id")],
        "One enrollment grant's metadata.",
    ),
    console(
        "console.grants.create",
        &["console", "grants", "create"],
        &[C("POST /v1/system/enrollment-grants")],
        &[
            Arg::req_many("--fingerprint", "fingerprint"),
            Arg::opt("--actions", "action_names"),
            Arg::req("--ttl", "seconds"),
            Arg::req("--out", "new_file"),
        ],
        "Mints an unattended enrollment grant; its signed bytes go only to a new 0600 file.",
    ),
    console(
        "console.grants.revoke",
        &["console", "grants", "revoke"],
        &[C("POST /v1/system/enrollment-grants/{grant_id}/revoke")],
        &[Arg::pos("grant_id"), Arg::opt("--reason", "text")],
        "Revokes an enrollment grant.",
    ),
    console(
        "console.groups.list",
        &["console", "groups", "list"],
        &[C("GET /v1/system/device-groups")],
        &[],
        "The console's device groups.",
    ),
    console(
        "console.groups.show",
        &["console", "groups", "show"],
        &[C("GET /v1/system/device-groups/{group_id}")],
        &[Arg::pos("group_id")],
        "One device group.",
    ),
    console(
        "console.groups.create",
        &["console", "groups", "create"],
        &[C("POST /v1/system/device-groups")],
        &[Arg::pos("group_name")],
        "Creates a device group.",
    ),
    console(
        "console.groups.rename",
        &["console", "groups", "rename"],
        &[C("PATCH /v1/system/device-groups/{group_id}")],
        &[
            Arg::pos("group_id"),
            Arg::pos("group_name"),
            Arg::req("--if-match", "revision"),
        ],
        "Renames a device group.",
    ),
    console(
        "console.groups.delete",
        &["console", "groups", "delete"],
        &[C("DELETE /v1/system/device-groups/{group_id}")],
        &[Arg::pos("group_id"), Arg::req("--if-match", "revision")],
        "Deletes a device group.",
    ),
    console(
        "console.administrators.create",
        &["console", "administrators", "create"],
        &[C("POST /v1/system/console-administrators")],
        &[
            Arg::pos("login"),
            Arg::req("--role", "console_role"),
            Arg::opt("--password-file", "secret_file").cond(),
            Arg::opt("--password-ssm", "ssm_parameter").cond(),
        ],
        "Creates a console administrator; the password only from a 0600 file or the operator host's SSM helper (one \
         of the two is required).",
    )
    .ex(&[
        &[
            "console",
            "administrators",
            "create",
            "ops-2",
            "--role",
            "console.read-only",
            "--password-file",
            "/var/tmp/nv-stxctl-example.secret",
        ],
        &[
            "console",
            "administrators",
            "create",
            "ops-2",
            "--role",
            "console.read-only",
            "--password-ssm",
            "/nottracked/example/password",
        ],
    ]),
    console(
        "console.administrators.set-role",
        &["console", "administrators", "set-role"],
        &[C("PATCH /v1/system/console-administrators/{principal_id}")],
        &[Arg::pos("principal_id"), Arg::pos("console_role")],
        "Changes a console administrator's role.",
    ),
    console(
        "console.packages.upload",
        &["console", "packages", "upload"],
        &[
            C("POST /v1/system/plugin-packages/uploads"),
            C("PUT /v1/system/plugin-packages/uploads/{upload_id}/chunks/{offset}"),
            C("POST /v1/system/plugin-packages/uploads/{upload_id}/complete"),
            C("GET /v1/system/plugin-packages/uploads/{upload_id}"),
        ],
        &[Arg::pos("path"), Arg::opt("--resume", "upload_id")],
        "Uploads a .nvx package into the console's package cache.",
    ),
    console(
        "console.packages.import-dir",
        &["console", "packages", "import-dir"],
        &[
            C("POST /v1/system/plugin-packages/uploads"),
            C("PUT /v1/system/plugin-packages/uploads/{upload_id}/chunks/{offset}"),
            C("POST /v1/system/plugin-packages/uploads/{upload_id}/complete"),
            C("GET /v1/system/plugin-packages/uploads/{upload_id}"),
        ],
        &[Arg::pos("path")],
        "Stages a profile bundle directory into the console's package cache: its pinned .nvx files, then the profile; \
         installs nothing.",
    ),
    console(
        "console.packages.cache",
        &["console", "packages", "cache"],
        &[C("GET /v1/system/package-cache")],
        &[],
        "The console's package cache.",
    ),
    console(
        "console.packages.cache.evict",
        &["console", "packages", "cache", "evict"],
        &[C("DELETE /v1/system/package-cache/{artifact_digest}")],
        &[Arg::pos("digest")],
        "Evicts one cached package.",
    ),
    console(
        "console.packages.uploads.delete",
        &["console", "packages", "uploads", "delete"],
        &[C("DELETE /v1/system/plugin-packages/uploads/{upload_id}")],
        &[Arg::pos("upload_id")],
        "Aborts one of the caller's open package uploads; its received bytes are discarded.",
    ),
    console(
        "console.packages.import",
        &["console", "packages", "import"],
        &[
            C("POST /v1/system/plugin-packages"),
            C("GET /v1/operations/{op_id}"),
        ],
        &[
            Arg::req("--source", "source_id"),
            Arg::req("--reference", "package_reference"),
            Arg::req("--digest", "digest"),
            Arg::opt("--size", "bytes"),
            Arg::opt("--timeout", "import_timeout"),
        ],
        "Imports a package by reference from a registered source and waits until it is cached.",
    ),
    console(
        "console.operations.show",
        &["console", "operations", "show"],
        &[C("GET /v1/operations/{op_id}")],
        &[Arg::pos("op_id")],
        "One of the caller's console operations.",
    ),
    console(
        "console.sources.list",
        &["console", "sources", "list"],
        &[C("GET /v1/system/package-sources")],
        &[],
        "The console's package sources.",
    ),
    console(
        "console.sources.show",
        &["console", "sources", "show"],
        &[C("GET /v1/system/package-sources/{source_id}")],
        &[Arg::pos("source_id")],
        "One package source.",
    ),
    console(
        "console.sources.create",
        &["console", "sources", "create"],
        &[C("POST /v1/system/package-sources")],
        &[Arg::req("--file", "path")],
        "Registers a package source from a JSON document.",
    ),
    console(
        "console.sources.update",
        &["console", "sources", "update"],
        &[C("PATCH /v1/system/package-sources/{source_id}")],
        &[
            Arg::pos("source_id"),
            Arg::req("--file", "path"),
            Arg::req("--if-match", "revision"),
        ],
        "Changes a package source.",
    ),
    console(
        "console.sources.delete",
        &["console", "sources", "delete"],
        &[C("DELETE /v1/system/package-sources/{source_id}")],
        &[Arg::pos("source_id"), Arg::req("--if-match", "revision")],
        "Deletes a package source.",
    ),
    console(
        "console.deploy",
        &["console", "deploy"],
        &[
            C("POST /v1/system/deployment-jobs"),
            C("GET /v1/system/deployment-jobs/{job_id}"),
        ],
        &[
            Arg::pos("digest"),
            Arg::req("--targets", "node_id"),
            Arg::opt("--action", "deploy_action"),
            Arg::opt("--instance", "instance").cond(),
            Arg::opt("--expected-generation", "generation").cond(),
            Arg::opt("--installation", "installation_id").cond(),
            Arg::opt("--desired", "desired_state").cond(),
            Arg::opt("--if-match", "revision").cond(),
            KEY,
            Arg::attached("--wait", "wait_seconds"),
        ],
        "A deployment job on one card: stage, core_upgrade, service_upgrade, or a plugin install, update or \
         set_state.",
    )
    .ex(&[
        &[
            "console",
            "deploy",
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "--targets",
            "nd_00000000000000000000000001",
        ],
        &[
            "console",
            "deploy",
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "--targets",
            "nd_00000000000000000000000001",
            "--action",
            "install",
            "--instance",
            "cp-023",
        ],
        &[
            "console",
            "deploy",
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "--targets",
            "nd_00000000000000000000000001",
            "--action",
            "update",
            "--instance",
            "cp-023",
            "--expected-generation",
            "1",
        ],
        &[
            "console",
            "deploy",
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "--targets",
            "nd_00000000000000000000000001",
            "--action",
            "set_state",
            "--installation",
            "in_00000000000000000000000001",
            "--desired",
            "enabled",
            "--if-match",
            "3",
        ],
    ]),
    console(
        "console.jobs.list",
        &["console", "jobs", "list"],
        &[C("GET /v1/system/deployment-jobs")],
        &[],
        "The console's deployment jobs.",
    ),
    console(
        "console.jobs.show",
        &["console", "jobs", "show"],
        &[C("GET /v1/system/deployment-jobs/{job_id}")],
        &[Arg::pos("job_id")],
        "One deployment job.",
    ),
    console(
        "console.jobs.devices",
        &["console", "jobs", "devices"],
        &[C("GET /v1/system/deployment-jobs/{job_id}/devices")],
        &[Arg::pos("job_id")],
        "A deployment job's per-card rollout states.",
    ),
    console(
        "console.profile.deploy",
        &["console", "profile", "deploy"],
        &[C("POST /v1/system/profile-deployments")],
        &[
            Arg::req("--device", "node_id"),
            Arg::req_many("--install", "profile_install"),
            KEY,
        ],
        "A profile deployment: pinned provider digests installed on one card in dependency order.",
    ),
    console(
        "console.profile.show",
        &["console", "profile", "show"],
        &[C("GET /v1/system/profile-deployments/{job_id}")],
        &[Arg::pos("job_id")],
        "One profile deployment.",
    ),
    console(
        "console.profile.list",
        &["console", "profile", "list"],
        &[C("GET /v1/system/profile-deployments")],
        &[],
        "The console's profile deployments.",
    ),
    console(
        "console.me.show",
        &["console", "me", "show"],
        &[C("GET /v1/me")],
        &[],
        "The console administrator the token belongs to: principal, login, role and session.",
    ),
    console(
        "console.me.login-credentials.set",
        &["console", "me", "login-credentials", "set"],
        &[C("POST /v1/me/login-credentials")],
        &[
            Arg::opt("--current-password-file", "secret_file").cond(),
            Arg::opt("--current-password-ssm", "ssm_parameter").cond(),
            Arg::opt("--new-password-file", "secret_file").cond(),
            Arg::opt("--new-password-ssm", "ssm_parameter").cond(),
        ],
        "Changes the caller's own console password, each password only from a 0600 file or the operator host's SSM \
         helper (one source each); the console then ends every session of this administrator.",
    )
    .ex(&[
        &[
            "console",
            "me",
            "login-credentials",
            "set",
            "--current-password-file",
            "/var/tmp/nv-stxctl-example.current",
            "--new-password-file",
            "/var/tmp/nv-stxctl-example.new",
        ],
        &[
            "console",
            "me",
            "login-credentials",
            "set",
            "--current-password-ssm",
            "/nottracked/example/current",
            "--new-password-ssm",
            "/nottracked/example/new",
        ],
    ]),
    console(
        "console.audit.lookup",
        &["console", "audit", "lookup"],
        &[C("GET /v1/system/audit")],
        &[Arg::pos("request_id")],
        "Whether the console's audit holds a record of one request, and that record's kind, time and index.",
    ),
    console(
        "console.metrics",
        &["console", "metrics"],
        &[C("GET /v1/system/metrics")],
        &[],
        "The console's system-scope metrics (Prometheus text).",
    ),
    // --- the PDK console's /dev/v1 ---
    console(
        "console.dev.sessions.create",
        &["console", "dev", "sessions", "create"],
        &[D("dev.sessions.create")],
        &[
            Arg::req_many("--card", "node_id"),
            Arg::req("--workspace", "workspace"),
            Arg::req("--operations", "dev_operations"),
            Arg::many("--endpoint-allow", "test_endpoint"),
            Arg::opt("--ttl", "seconds"),
            Arg::opt("--ssh-recovery-card", "node_id").cond(),
            Arg::opt("--ssh-recovery-host-key", "host_key").cond(),
            Arg::opt("--ssh-recovery-account", "account").cond(),
            Arg::opt("--ssh-recovery-actions", "os_actions").cond(),
        ],
        "Creates a development session over the given cards (the --ssh-recovery-* options go together: host key, \
         account and actions, and an optional card).",
    )
    .ex(&[
        &[
            "console",
            "dev",
            "sessions",
            "create",
            "--card",
            "nd_00000000000000000000000001",
            "--workspace",
            "ws-lab-1",
            "--operations",
            "builds",
        ],
        &[
            "console",
            "dev",
            "sessions",
            "create",
            "--card",
            "nd_00000000000000000000000001",
            "--workspace",
            "ws-lab-1",
            "--operations",
            "builds",
            "--ssh-recovery-card",
            "nd_00000000000000000000000001",
            "--ssh-recovery-host-key",
            "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJ+/01234",
            "--ssh-recovery-account",
            "ubuntu",
            "--ssh-recovery-actions",
            "inspect,restart",
        ],
    ]),
    console(
        "console.dev.sessions.list",
        &["console", "dev", "sessions", "list"],
        &[D("dev.sessions.list")],
        &[],
        "The caller's development sessions.",
    ),
    console(
        "console.dev.sessions.show",
        &["console", "dev", "sessions", "show"],
        &[D("dev.sessions.get")],
        &[DS],
        "One development session.",
    ),
    console(
        "console.dev.sessions.readiness",
        &["console", "dev", "sessions", "readiness"],
        &[D("dev.sessions.readiness.get")],
        &[DS],
        "A development session's per-card readiness.",
    ),
    console(
        "console.dev.sessions.capabilities",
        &["console", "dev", "sessions", "capabilities"],
        &[D("dev.sessions.cards.capabilities.get")],
        &[DS, Arg::pos("node_id")],
        "A session card's development capabilities, relayed from the card.",
    ),
    console(
        "console.dev.sessions.state",
        &["console", "dev", "sessions", "state"],
        &[D("dev.sessions.cards.state.get")],
        &[DS, Arg::pos("node_id")],
        "A session card's development state snapshot, relayed from the card.",
    ),
    console(
        "console.dev.sessions.dumps.capture",
        &["console", "dev", "sessions", "dumps", "capture"],
        &[D("dev.sessions.cards.dumps.create")],
        &[
            DS,
            Arg::pos("node_id"),
            Arg::req("--installation", "installation_id"),
        ],
        "Captures a controlled core dump of an installation's provider process on a session card.",
    ),
    console(
        "console.dev.sessions.profiles.start",
        &["console", "dev", "sessions", "profiles", "start"],
        &[D("dev.sessions.cards.profiles.create")],
        &[
            DS,
            Arg::pos("node_id"),
            Arg::req("--installation", "installation_id"),
            Arg::req("--seconds", "profile_seconds"),
            Arg::opt("--hz", "hz"),
        ],
        "Takes a CPU profile (perf.data) of an installation's provider process on a session card; fetch it with dumps fetch.",
    ),
    console(
        "console.dev.sessions.dumps.fetch",
        &["console", "dev", "sessions", "dumps", "fetch"],
        &[D("dev.sessions.cards.dumps.core.get")],
        &[
            DS,
            Arg::pos("node_id"),
            Arg::pos("capture_id"),
            Arg::req("--out", "new_file"),
        ],
        "Fetches a controlled dump's core file into a new 0600 file, checked against the card's recorded SHA-256.",
    ),
    console(
        "console.dev.sessions.dumps.list",
        &["console", "dev", "sessions", "dumps", "list"],
        &[D("dev.sessions.cards.dumps.list")],
        &[DS, Arg::pos("node_id")],
        "A session card's controlled dumps, relayed from the card.",
    ),
    console(
        "console.dev.sessions.processes",
        &["console", "dev", "sessions", "processes"],
        &[D("dev.sessions.cards.processes.get")],
        &[DS, Arg::pos("node_id")],
        "A session card's hosted provider processes (providers only in this build), relayed from the card.",
    ),
    // test-clock slice (c) of SEAM-06: the card's development test-clock script
    console(
        "console.dev.sessions.test-clock.get",
        &["console", "dev", "sessions", "test-clock", "get"],
        &[D("dev.sessions.cards.test_clock.get")],
        &[DS, Arg::pos("node_id")],
        "A session card's development test-clock script, relayed from the card.",
    ),
    console(
        "console.dev.sessions.test-clock.set",
        &["console", "dev", "sessions", "test-clock", "set"],
        &[D("dev.sessions.cards.test_clock.set")],
        &[DS, Arg::pos("node_id"), Arg::req("--file", "path")],
        "Sets a session card's development test-clock script from a JSON file ({offset_ms, uncertainty_ms, steps}; \
         64-bit members as decimal strings), relayed to the card, which checks its bounds.",
    )
    .exits(&[
        (0, "the card installed the script; its answer is printed"),
        (
            2,
            "the file is unreadable, over 64 KiB or not the script form (nothing sent), or the card refused its bounds \
             (MGT_FIELD_INVALID)",
        ),
        (
            5,
            "the concealed 404: no active session of the caller's pins that card",
        ),
        (
            12,
            "the answer was lost: read the script back with test-clock get before setting it again",
        ),
        (13, "no connection: nothing was sent"),
    ]),
    console(
        "console.dev.sessions.start",
        &["console", "dev", "sessions", "start"],
        &[D("dev.sessions.start")],
        &[DS],
        "Starts a development session (pins each card's development epoch).",
    ),
    console(
        "console.dev.sessions.stop",
        &["console", "dev", "sessions", "stop"],
        &[D("dev.sessions.stop")],
        &[DS],
        "Stops a development session.",
    ),
    console(
        "console.dev.sessions.reset",
        &["console", "dev", "sessions", "reset"],
        &[D("dev.sessions.reset")],
        &[DS],
        "Resets a development session's workspace.",
    ),
    console(
        "console.dev.sessions.reseed",
        &["console", "dev", "sessions", "reseed"],
        &[D("dev.sessions.reseed")],
        &[DS],
        "Reseeds a development session's workspace.",
    ),
    console(
        "console.dev.os-actions.report",
        &["console", "dev", "os-actions", "report"],
        &[D("dev.sessions.os_actions.create")],
        &[
            DS,
            Arg::req("--card", "node_id"),
            Arg::req("--action", "os_action"),
            Arg::req("--unit", "unit"),
        ],
        "Records an OS action taken on a session card.",
    ),
    console(
        "console.dev.os-actions.list",
        &["console", "dev", "os-actions", "list"],
        &[D("dev.sessions.os_actions.list")],
        &[DS],
        "A session's OS-action records.",
    ),
    console(
        "console.dev.artifacts.record",
        &["console", "dev", "artifacts", "record"],
        &[D("dev.sessions.artifacts.create")],
        &[
            DS,
            Arg::req("--artifact-digest", "digest"),
            Arg::req("--package", "package"),
            Arg::req("--artifact-target", "target_triple"),
            Arg::req("--abi", "abi"),
            Arg::opt("--source-digest", "hex64"),
            Arg::opt("--symbol-digest", "hex64"),
            Arg::opt("--build-seq", "seq"),
        ],
        "Records a development artifact.",
    ),
    console(
        "console.dev.artifacts.list",
        &["console", "dev", "artifacts", "list"],
        &[D("dev.sessions.artifacts.list")],
        &[DS],
        "A session's artifact records.",
    ),
    console(
        "console.dev.artifacts.show",
        &["console", "dev", "artifacts", "show"],
        &[D("dev.sessions.artifacts.get")],
        &[DS, Arg::pos("digest")],
        "One artifact record.",
    ),
    console(
        "console.dev.bundles.create",
        &["console", "dev", "bundles", "create"],
        &[D("dev.sessions.bundles.create")],
        &[
            DS,
            Arg::req("--bundle-label", "bundle_label"),
            Arg::many("--bundle-card", "node_id"),
            Arg::many("--bundle-artifact", "digest"),
        ],
        "Requests a reproduction bundle.",
    ),
    console(
        "console.dev.bundles.list",
        &["console", "dev", "bundles", "list"],
        &[D("dev.sessions.bundles.list")],
        &[DS],
        "A session's reproduction bundles.",
    ),
    console(
        "console.dev.bundles.show",
        &["console", "dev", "bundles", "show"],
        &[D("dev.sessions.bundles.get")],
        &[DS, SEQ],
        "One reproduction bundle.",
    ),
    console(
        "console.dev.bundles.export",
        &["console", "dev", "bundles", "export"],
        &[D("dev.sessions.bundles.export")],
        &[DS, SEQ],
        "A captured bundle's document, after the console's canary scan.",
    ),
    // S2.19 plan slice 7: the PDK console's planned `/dev/v1` rows (`x-nv-stx-stage: DEV-1`); each answers its
    // session's owner `unsupported_feature` (exit 9) until a slice serves it
    console(
        "console.dev.bundles.restore",
        &["console", "dev", "bundles", "restore"],
        &[D("dev.sessions.bundles.restore")],
        &[DS, SEQ],
        "Restore a bundle (planned: unsupported_feature, exit 9).",
    ),
    console(
        "console.dev.checkpoints.create",
        &["console", "dev", "checkpoints", "create"],
        &[D("dev.sessions.checkpoints.create")],
        &[DS],
        "Checkpoint a session (planned: unsupported_feature, exit 9).",
    ),
    console(
        "console.dev.checkpoints.list",
        &["console", "dev", "checkpoints", "list"],
        &[D("dev.sessions.checkpoints.list")],
        &[DS],
        "A session's checkpoints (planned: unsupported_feature, exit 9).",
    ),
    console(
        "console.dev.checkpoints.show",
        &["console", "dev", "checkpoints", "show"],
        &[D("dev.sessions.checkpoints.get")],
        &[DS, Arg::pos("dev_checkpoint_id")],
        "One checkpoint (planned: unsupported_feature, exit 9).",
    ),
    console(
        "console.dev.checkpoints.restore",
        &["console", "dev", "checkpoints", "restore"],
        &[D("dev.sessions.checkpoints.restore")],
        &[DS, Arg::pos("dev_checkpoint_id")],
        "Restore a checkpoint (planned: unsupported_feature, exit 9).",
    ),
    console(
        "console.dev.checkpoints.export",
        &["console", "dev", "checkpoints", "export"],
        &[D("dev.sessions.checkpoints.export")],
        &[DS, Arg::pos("dev_checkpoint_id")],
        "Export a checkpoint (planned: unsupported_feature, exit 9).",
    ),
    console(
        "console.dev.explain.request",
        &["console", "dev", "explain", "request"],
        &[D("dev.sessions.requests.explanation.get")],
        &[DS, Arg::pos("request_id")],
        "Explain one request of a session (planned: unsupported_feature, exit 9).",
    ),
    console(
        "console.dev.explain.job",
        &["console", "dev", "explain", "job"],
        &[D("dev.sessions.jobs.explanation.get")],
        &[DS, Arg::pos("dev_job_id")],
        "Explain one job of a session (planned: unsupported_feature, exit 9).",
    ),
    console(
        "console.dev.traces.query",
        &["console", "dev", "traces", "query"],
        &[D("dev.sessions.traces.query")],
        &[DS],
        "A session's traces (planned: unsupported_feature, exit 9).",
    ),
    console(
        "console.dev.logs.query",
        &["console", "dev", "logs", "query"],
        &[D("dev.sessions.logs.query")],
        &[DS],
        "A session's logs (planned: unsupported_feature, exit 9).",
    ),
    console(
        "console.dev.events.query",
        &["console", "dev", "events", "query"],
        &[D("dev.sessions.events.query")],
        &[DS],
        "A session's events (planned: unsupported_feature, exit 9).",
    ),
    console(
        "console.dev.core-bootstraps.record",
        &["console", "dev", "core-bootstraps", "record"],
        &[D("dev.sessions.core_bootstraps.create")],
        &[
            DS,
            Arg::req("--host-key", "host_key"),
            Arg::req("--bootstrap-account", "account"),
            Arg::req("--bootstrap-artifact", "digest"),
            Arg::req("--verification", "verification"),
            Arg::many("--trust-anchor", "trust_anchor").cond(),
        ],
        "Records an nv-stx-plugin core bootstrap (--trust-anchor with --verification verified only).",
    )
    .ex(&[
        &[
            "console",
            "dev",
            "core-bootstraps",
            "record",
            "ds_00000000000000000000000001",
            "--host-key",
            "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJ+/01234",
            "--bootstrap-account",
            "ubuntu",
            "--bootstrap-artifact",
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "--verification",
            "not_required_development",
        ],
        &[
            "console",
            "dev",
            "core-bootstraps",
            "record",
            "ds_00000000000000000000000001",
            "--host-key",
            "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJ+/01234",
            "--bootstrap-account",
            "ubuntu",
            "--bootstrap-artifact",
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "--verification",
            "verified",
            "--trust-anchor",
            "nv-stx-dev-root",
        ],
    ]),
    console(
        "console.dev.core-bootstraps.list",
        &["console", "dev", "core-bootstraps", "list"],
        &[D("dev.sessions.core_bootstraps.list")],
        &[DS],
        "A session's core-bootstrap records.",
    ),
    console(
        "console.dev.core-bootstraps.show",
        &["console", "dev", "core-bootstraps", "show"],
        &[D("dev.sessions.core_bootstraps.get")],
        &[DS, SEQ],
        "One core-bootstrap record.",
    ),
    console(
        "console.dev.deployments.create",
        &["console", "dev", "deployments", "create"],
        &[D("dev.sessions.deployments.create")],
        &[
            DS,
            Arg::pos("digest"),
            Arg::req("--target", "node_id"),
            Arg::opt("--kind", "deployment_kind"),
            Arg::opt("--instance", "instance").cond(),
            KEY,
        ],
        "Deploys a core (a core_upgrade deployment job), or installs a plugin or a provider (--instance, provider \
         only), on one of the session's cards.",
    )
    .ex(&[
        &[
            "console",
            "dev",
            "deployments",
            "create",
            "ds_00000000000000000000000001",
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "--target",
            "nd_00000000000000000000000001",
        ],
        &[
            "console",
            "dev",
            "deployments",
            "create",
            "ds_00000000000000000000000001",
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "--target",
            "nd_00000000000000000000000001",
            "--kind",
            "provider",
            "--instance",
            "cp-023",
        ],
    ]),
    console(
        "console.dev.deployments.list",
        &["console", "dev", "deployments", "list"],
        &[D("dev.sessions.deployments.list")],
        &[DS],
        "A session's deployments.",
    ),
    console(
        "console.dev.deployments.show",
        &["console", "dev", "deployments", "show"],
        &[D("dev.sessions.deployments.get")],
        &[DS, Arg::pos("job_id")],
        "One deployment of a session.",
    ),
    console(
        "console.dev.builds.request",
        &["console", "dev", "builds", "request"],
        &[D("dev.sessions.builds.create")],
        &[
            DS,
            Arg::req("--build-package", "package"),
            Arg::req("--build-profile", "build_profile"),
        ],
        "Requests an off-card build.",
    ),
    console(
        "console.dev.builds.list",
        &["console", "dev", "builds", "list"],
        &[D("dev.sessions.builds.list")],
        &[DS],
        "A session's builds.",
    ),
    console(
        "console.dev.builds.show",
        &["console", "dev", "builds", "show"],
        &[D("dev.sessions.builds.get")],
        &[DS, SEQ],
        "One build.",
    ),
    console(
        "console.dev.builds.cancel",
        &["console", "dev", "builds", "cancel"],
        &[D("dev.sessions.builds.cancel")],
        &[DS, SEQ],
        "Cancels a build.",
    ),
    console(
        "console.dev.runs.submit",
        &["console", "dev", "runs", "submit"],
        &[D("dev.sessions.runs.create")],
        &[
            DS,
            Arg::req("--scenario", "scenario"),
            Arg::req("--seed", "count"),
            Arg::many("--run-card", "node_id"),
            Arg::opt("--heartbeat", "heartbeat"),
            Arg::opt("--heartbeat-timeout", "run_seconds"),
            Arg::opt("--run-cap", "run_seconds"),
        ],
        "Submits a scenario run.",
    ),
    console(
        "console.dev.runs.list",
        &["console", "dev", "runs", "list"],
        &[D("dev.sessions.runs.list")],
        &[DS],
        "A session's scenario runs.",
    ),
    console(
        "console.dev.runs.show",
        &["console", "dev", "runs", "show"],
        &[D("dev.sessions.runs.get")],
        &[DS, SEQ],
        "One scenario run.",
    ),
    console(
        "console.dev.runs.cancel",
        &["console", "dev", "runs", "cancel"],
        &[D("dev.sessions.runs.cancel")],
        &[DS, SEQ],
        "Cancels a scenario run.",
    ),
    console(
        "console.dev.faults.create",
        &["console", "dev", "faults", "create"],
        &[D("dev.sessions.faults.create")],
        &[
            DS,
            Arg::req("--failpoint", "failpoint"),
            Arg::req("--fault-card", "node_id"),
            Arg::req("--fault-service", "service"),
            Arg::opt("--fault-instance", "fault_instance"),
            Arg::req("--fault-action", "fault_action"),
            Arg::req("--fault-trigger", "fault_trigger"),
            Arg::req("--fault-max-hits", "count"),
            Arg::req("--fault-expires", "milliseconds"),
            Arg::opt("--fault-cleanup", "fault_cleanup"),
            Arg::opt("--fault-selector-namespace", "namespace_id").cond(),
            Arg::opt("--fault-selector-bucket", "bucket_id").cond(),
            Arg::opt("--fault-selector-key-prefix", "key_prefix").cond(),
        ],
        "Arms a failpoint on a session card; a nv-stx-storage fault takes all three --fault-selector-* options, and \
         no other service's does.",
    )
    .ex(&[
        &[
            "console",
            "dev",
            "faults",
            "create",
            "ds_00000000000000000000000001",
            "--failpoint",
            "io.put.before_publish",
            "--fault-card",
            "nd_00000000000000000000000001",
            "--fault-service",
            "nv-stx-agent",
            "--fault-action",
            "crash",
            "--fault-trigger",
            "always",
            "--fault-max-hits",
            "1",
            "--fault-expires",
            "60000",
        ],
        &[
            "console",
            "dev",
            "faults",
            "create",
            "ds_00000000000000000000000001",
            "--failpoint",
            "io.w6.before_commit",
            "--fault-card",
            "nd_00000000000000000000000001",
            "--fault-service",
            "nv-stx-storage",
            "--fault-action",
            "error:IO_COMMIT_AMBIGUOUS",
            "--fault-trigger",
            "always",
            "--fault-max-hits",
            "1",
            "--fault-expires",
            "60000",
            "--fault-selector-namespace",
            "ns_00000000000000000000000001",
            "--fault-selector-bucket",
            "bk_00000000000000000000000001",
            "--fault-selector-key-prefix",
            "docs/",
        ],
    ]),
    console(
        "console.dev.faults.list",
        &["console", "dev", "faults", "list"],
        &[D("dev.sessions.faults.list")],
        &[DS],
        "A session's fault records.",
    ),
    console(
        "console.dev.faults.show",
        &["console", "dev", "faults", "show"],
        &[D("dev.sessions.faults.get")],
        &[DS, SEQ],
        "One fault record.",
    ),
    console(
        "console.dev.faults.remove",
        &["console", "dev", "faults", "remove"],
        &[D("dev.sessions.faults.remove")],
        &[DS, SEQ],
        "Disarms and removes a fault.",
    ),
];

/// `s3 object retention put`: a retention set, then one cleared under the GOVERNANCE bypass (S2.19 slice 5).
const RETENTION_PUT_EXAMPLES: &[&[&str]] = &[
    &[
        "s3",
        "object",
        "retention",
        "put",
        "photos",
        "docs/report.pdf",
        "--mode",
        "GOVERNANCE",
        "--until",
        "2027-01-31T00:00:00Z",
        "--endpoint",
        "s3.example:9443",
        "--sni",
        "s3.example",
        "--ca",
        "/var/tmp/nv-stxctl-example",
        "--credentials",
        "/var/tmp/nv-stxctl-example.secret",
    ],
    &[
        "s3",
        "object",
        "retention",
        "put",
        "photos",
        "docs/report.pdf",
        "--clear",
        "--bypass-governance",
        "--endpoint",
        "s3.example:9443",
        "--sni",
        "s3.example",
        "--ca",
        "/var/tmp/nv-stxctl-example",
        "--credentials",
        "/var/tmp/nv-stxctl-example.secret",
    ], // S2.19 slice 2: the credentials from the operator host's SSM helper
    &[
        "s3",
        "object",
        "retention",
        "put",
        "photos",
        "docs/report.pdf",
        "--clear",
        "--endpoint",
        "s3.example:9443",
        "--sni",
        "s3.example",
        "--ca",
        "/var/tmp/nv-stxctl-example",
        "--credentials-ssm",
        "/nottracked/example/s3-credentials",
    ],
];

/// Every value form an argument takes, with an example its parser accepts.
pub(crate) const VALUES: &[Value] = &[
    v("abi", "a plugin ABI name", "nvx-abi-1"),
    v("account", "an account name on the card's host", "ubuntu"),
    v(
        "action_groups",
        "a comma-separated list of 1-8 channel action-group names",
        "observe",
    ),
    v(
        "action_names",
        "a comma-separated list of action names, each 1-64 of [a-z0-9._-]",
        "observe",
    ),
    v(
        "api_path",
        "a /v1/ path with an optional query, at most 2048 bytes",
        "/v1/openapi.json",
    ),
    v("authority_cluster", "cluster", "cluster"),
    v("authority_console", "console", "console"),
    v("authority_node", "node", "node"),
    v(
        "authorization_id",
        "a device authorization ID (dz_…)",
        "dz_00000000000000000000000001",
    ),
    v(
        "backup_policy_id",
        "a backup policy ID (bp_…)",
        "bp_00000000000000000000000001",
    ),
    v(
        "binding_config_revision",
        "a plugin binding config's revision (config show's revision, the ETag r<n> without the r), a decimal, at least 1",
        "3",
    ),
    v(
        "binding_id",
        "a console-binding ID (cb_…)",
        "cb_00000000000000000000000001",
    ),
    v(
        "bucket_id",
        "a bucket ID (bk_…)",
        "bk_00000000000000000000000001",
    ),
    v("bucket_name", "a bucket name", "photos"),
    v(
        "bucket_policy_generation",
        "a bucket's policy generation (bucket integrity show's revision, its ETag r<n> without the r), a decimal, at \
         least 1",
        "1",
    ),
    v("build_profile", "dev or release", "dev"),
    v("bundle_label", "a bundle label", "repro-1"),
    v("bytes", "a size in bytes, a decimal", "1024"),
    v(
        "capture_id",
        "a development capture ID (cp_…)",
        "cp_00000000000000000000000001",
    ),
    v(
        "channel_groups",
        "a comma-separated list of 1-16 unique channel group names",
        "observe",
    ),
    v(
        "checkpoint_id",
        "a backup checkpoint ID (ck_…)",
        "ck_00000000000000000000000001",
    ),
    v(
        "checkpoint_seq",
        "a backup checkpoint's sequence, a decimal u64",
        "7",
    ),
    v(
        "config_field_id",
        "a plugin binding config field ID, 1-128 of [A-Za-z0-9._-] starting with a letter or digit",
        "mode",
    ),
    v(
        "console_role",
        "console.admin or console.read-only",
        "console.read-only",
    ),
    v("content_type", "a media type", "text/plain"),
    v("count", "a non-negative decimal", "1"),
    v(
        "credential_id",
        "an S3 credential ID (cr_…)",
        "cr_00000000000000000000000001",
    ),
    v(
        "cursor",
        "a cursor the previous page printed, at most 256 of [A-Za-z0-9_-]",
        "abc",
    ),
    v(
        "data_area",
        "the data area reference development mode may write",
        "lab",
    ),
    v(
        "deploy_action",
        "stage, core_upgrade, service_upgrade, install, update or set_state",
        "stage",
    ),
    v(
        "deployment_kind",
        "core (the default), plugin or provider",
        "plugin",
    ),
    v("desired_state", "enabled or disabled", "enabled"),
    v(
        "destination_grant_id",
        "a destination grant ID (gt_…)",
        "gt_0123456789abcdefghjkmnpqrs",
    ),
    v(
        "dev_checkpoint_id",
        "a development session's checkpoint ID (1-64 of [0-9a-z_]; planned row)",
        "dc_00000000000000000000000001",
    ),
    v(
        "dev_job_id",
        "a development session's job ID (1-64 of [0-9a-z_]; planned row)",
        "dj_00000000000000000000000001",
    ),
    v(
        "dev_operations",
        "a comma-separated list of permitted development operations",
        "builds",
    ),
    v(
        "digest",
        "an artifact digest, sha256: and 64 lowercase hex digits",
        "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    ),
    v("epoch_ms", "epoch milliseconds, a decimal", "1790812800000"),
    v("event_count", "baseline events, 1..=1000 (default 10)", "5"),
    v(
        "export_id",
        "a namespace export ID (xp_…)",
        "xp_00000000000000000000000001",
    ),
    v("facet", "a search facet field", "content_type"),
    v(
        "failpoint",
        "a failpoint name, dotted",
        "io.put.before_publish",
    ),
    v(
        "fault_action",
        "delay:<1-60000>, error:<CODE>, exhaust_budget:<resource>, reorder:<1-1024>, kill_process, \
         drop_connection, withhold_destination or crash",
        "crash",
    ),
    v("fault_cleanup", "auto or on_session_stop", "auto"),
    v(
        "fault_instance",
        "a service instance, 1-64 bytes",
        "storage-1",
    ),
    v(
        "fault_trigger",
        "always, nth:<1-1000000>, probability:<p>:<seed> or after:<1-3600000>",
        "always",
    ),
    v(
        "fencing_counter",
        "a writer lock's fencing counter, a decimal of at least 1",
        "7",
    ),
    v(
        "fingerprint",
        "a card fingerprint in its display form (nvfp1:…)",
        "nvfp1:0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000",
    ),
    v("generation", "a generation, a decimal", "1"),
    v(
        "grant_id",
        "an enrollment grant ID (eg_…)",
        "eg_00000000000000000000000001",
    ),
    v(
        "grant_revision",
        "a user's grant revision: every changing entry's grant_generation + 1 (1 for no grant yet), a decimal, at \
         least 1; sent as the ETag r<n>",
        "1",
    ),
    v(
        "group_id",
        "a device group ID (gp_…)",
        "gp_00000000000000000000000001",
    ),
    v(
        "group_name",
        "a device group name, ^[a-z0-9][a-z0-9._-]{0,62}$",
        "lab-cards",
    ),
    v("heartbeat", "driver or session", "driver"),
    v(
        "hook_names",
        "1-26 distinct hook names, comma-separated, each lowercase words joined by dots",
        "put.admit,object.committed",
    ),
    v("hz", "samples per second, 1..=999 (default 99)", "99"),
    v(
        "frontend_token",
        "a frontend name, a SEAM-12 token: 1-32 of [a-z0-9_-], starting with a letter",
        "public",
    ),
    v(
        "hex64",
        "64 lowercase hex digits",
        "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
    ),
    v(
        "host_key",
        "an SSH host key fingerprint, SHA256:…",
        "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJ+/01234",
    ),
    v(
        "https_endpoint",
        "https://<host>[:<port>]",
        "https://node.example:8443",
    ),
    v(
        "https_url",
        "an https:// URL with a host and no userinfo",
        "https://console.example:8443",
    ),
    v(
        "idempotency_key",
        "an Idempotency-Key, 16-128 of [A-Za-z0-9._~-]; one is generated when absent",
        "ik_0123456789ABCDEFGHJKMNPQRS",
    ),
    v(
        "idempotency_key_required",
        "an Idempotency-Key, 16-128 of [A-Za-z0-9._~-]; required and never generated, so a rerun with the same key \
         replays the first answer",
        "ik_0123456789ABCDEFGHJKMNPQRS",
    ),
    v(
        "import_timeout",
        "the import's wait in whole seconds, 1..=86400 (default 1800)",
        "60",
    ),
    v(
        "ingress_group_id",
        "an ingress group ID (ig_…)",
        "ig_00000000000000000000000001",
    ),
    v(
        "ingress_revision",
        "an ingress group record's revision (the ETag show reports, r<n> without the r), a decimal; 0 creates the \
         group only if it is absent",
        "1",
    ),
    v(
        "installation_id",
        "a plugin installation ID (in_…)",
        "in_00000000000000000000000001",
    ),
    v(
        "installation_revision",
        "an installation's revision, the ETag installations show reports, a decimal",
        "2",
    ),
    v(
        "integrity_revision",
        "a bucket's integrity revision (its ETag r<n> without the r, bucket integrity show's revision), a decimal, \
         at least 1",
        "1",
    ),
    v("instance", "a provider instance name (cp-NNN)", "cp-023"),
    v(
        "job_id",
        "a deployment job ID (dj_…)",
        "dj_00000000000000000000000001",
    ),
    v(
        "key_id",
        "a namespace key lineage ID (ky_…)",
        "ky_00000000000000000000000001",
    ),
    v("key_prefix", "an object key prefix", "docs/"),
    v(
        "key_revocation_reason",
        "a key revocation reason: security_incident, key_compromised, admission_revoked, namespace_suspended, \
         member_removed, policy_change or operator_request",
        "operator_request",
    ),
    v(
        "key_version",
        "a key lineage's version (namespace keys show's version), a decimal, at least 1",
        "1",
    ),
    v("label", "a label key=value", "site=lab1"),
    v("label_filter", "a label filter key:value", "site:lab1"),
    v("legal_hold_status", "ON or OFF", "ON"),
    v(
        "limits_generation",
        "a bucket limits document's generation, the N of its ETag \"lim-N\" (0: no document yet), a decimal",
        "0",
    ),
    v(
        "limits_revision",
        "a tenant's or namespace's limits revision: n of the show's etag r<n> (configured_generation + 1; 1 before \
         any document), a decimal, at least 1; sent as the ETag r<n>",
        "2",
    ),
    v(
        "lock_reason",
        "a lock break's reason: 1-1024 printable ASCII bytes, no leading, trailing or doubled space",
        "holder lost",
    ),
    v("log_level", "error, warn or info", "warn"),
    v("login", "a login name", "admin"),
    v(
        "mapping_subject",
        "principal:pr_… or group:gr_…",
        "group:gr_0123456789abcdefghjkmnpqrs",
    ),
    v("max_keys", "1..=256", "10"),
    v(
        "membership_revision",
        "the membership record's revision (the ETag show reports, r<n> without the r), a decimal; 0 only on a \
         declare before the record exists, otherwise at least 1",
        "1",
    ),
    v(
        "meter_id",
        "a meter ID of the base catalogue",
        "requests.read",
    ),
    v(
        "milliseconds",
        "a duration in milliseconds, a decimal",
        "60000",
    ),
    v(
        "namespace_id",
        "a namespace ID (ns_…)",
        "ns_00000000000000000000000001",
    ),
    v(
        "namespace_name",
        "a namespace name, 1-63 of [a-z0-9-] starting and ending with a letter or digit",
        "photos-prod",
    ),
    v(
        "namespace_role",
        "a built-in namespace role: namespace.admin or namespace.key-admin",
        "namespace.admin",
    ),
    v(
        "new_file",
        "a path that does not exist yet; the file is created with mode 0600",
        "/var/tmp/nv-stxctl-example.out",
    ),
    v(
        "node_id",
        "a node ID (nd_…)",
        "nd_00000000000000000000000001",
    ),
    v(
        "node_roles",
        "a comma-separated list of node roles",
        "node.read-only",
    ),
    v(
        "object_key",
        "an object key, 1-1024 bytes of UTF-8, sent byte-exactly",
        "docs/report.pdf",
    ),
    v(
        "object_retention_mode",
        "an object version's retention mode: GOVERNANCE or COMPLIANCE",
        "GOVERNANCE",
    ),
    v(
        "op_id",
        "an operation ID (op_…)",
        "op_00000000000000000000000001",
    ),
    v(
        "operation",
        "a registry operation name, as `api matrix` prints it",
        "system.upgrades.list",
    ),
    v(
        "options_cursor",
        "the next_cursor an earlier options page answered, 1-512 printable ASCII bytes",
        "c1",
    ),
    v(
        "options_page_size",
        "a decimal, 1..=200 (default 100)",
        "50",
    ),
    v(
        "options_search",
        "search text, at most 128 characters, no control character",
        "eu",
    ),
    v("os_action", "inspect or restart", "restart"),
    v(
        "os_actions",
        "a comma-separated list of inspect and restart",
        "inspect,restart",
    ),
    v(
        "output",
        "agent (the default: one nv-stxctl.v1 envelope), table, json (the body as received) or raw",
        "json",
    ),
    v("output_json", "json", "json"),
    v("package", "a package name", "hello-plugin"),
    v(
        "package_reference",
        "one file name, ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$, no ..",
        "core.nvx",
    ),
    v("page_size", "a decimal; the server owns the range", "10"),
    v(
        "path",
        "a file or directory path",
        "/var/tmp/nv-stxctl-example",
    ),
    v(
        "path_param",
        "a path parameter of the row's template, in template order, 1-128 of [A-Za-z0-9._~-]",
        "in_00000000000000000000000001",
    ),
    v(
        "pin",
        "sha256: and 64 lowercase hex digits: the SHA-256 of the console's TLS anchor certificate DER",
        "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    ),
    v(
        "plugin_binding_id",
        "a plugin binding ID (bd_…)",
        "bd_00000000000000000000000001",
    ),
    v(
        "principal_id",
        "a principal ID (pr_…)",
        "pr_0000000000000000000000000z",
    ),
    v(
        "processing_job_id",
        "a processing job ID (jb_ and 26 of [0-9a-z]): a hook delivery job",
        "jb_00000000000000000000000001",
    ),
    v("profile", "a profile name", "lab"),
    v("profile_seconds", "whole seconds, 1..=5", "2"),
    v(
        "profile_install",
        "<sha256:…>[=<instance>]: a pinned release and, for a provider, its instance (a plugin names none)",
        "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff=cp-024",
    ),
    v(
        "profile_revision",
        "a namespace security profile's revision (its ETag r<n> without the r), a decimal, at least 1",
        "2",
    ),
    v(
        "publisher_id",
        "a racks publisher ID, 32 lowercase hex digits (the snapshot's)",
        "0123456789abcdef0123456789abcdef",
    ),
    v(
        "rfc3339_millis",
        "an RFC 3339 UTC time with milliseconds, YYYY-MM-DDTHH:MM:SS.mmmZ",
        "2026-12-31T00:00:00.000Z",
    ),
    v(
        "request_id",
        "a request ID (rq_ and 26 of [0-9a-z])",
        // canonical SEAM-02 text (no i, l, o or u), which `console audit lookup` requires
        "rq_0123456789abcdefghjkmnpqrs",
    ),
    v(
        "restore_id",
        "a restore ID (rd_…)",
        "rd_00000000000000000000000001",
    ),
    v("restore_target_mode", "replace or rollback", "replace"),
    v(
        "retain_until",
        "an RFC 3339 UTC time, YYYY-MM-DDTHH:MM:SS[.fraction]Z",
        "2027-01-31T00:00:00Z",
    ),
    v("retention_days", "1..=36500 days", "30"),
    v("retention_mode", "GOVERNANCE or COMPLIANCE", "GOVERNANCE"),
    v("retention_years", "1..=100 years", "1"),
    v("revision", "a console revision, 3 or r3", "3"),
    v(
        "role_binding_id",
        "a role binding ID (rb_…)",
        "rb_00000000000000000000000001",
    ),
    v("run_seconds", "whole seconds, 1..=1800", "15"),
    v("s3_endpoint", "<host>:<port>", "s3.example:9443"),
    v("scenario", "a scenario code/name", "mgt/login"),
    v(
        "schema_format",
        "schema's output: skill-index, the nv-stxctl skill's markdown command index (without --format, the JSON \
         document)",
        "skill-index",
    ),
    v("seconds", "whole seconds, at least 1", "600"),
    s(
        "secret_fd",
        "an open file descriptor the secret is read from",
        "3",
    ),
    s(
        "secret_file",
        "a regular file of mode 0600 or stricter that the caller owns, never a link; it holds a secret, which is \
         never an argument",
        "/var/tmp/nv-stxctl-example.secret",
    ),
    v("seq", "a record's sequence number, a decimal", "1"),
    v("service", "a service name", "nv-stx-storage"),
    v(
        "service_upgrade_kind",
        "native-dependency (the default) or data-service",
        "data-service",
    ),
    v(
        "spki_base64",
        "a P-256 public key's DER SubjectPublicKeyInfo in base64, 124 characters ending == (public, never a private key)",
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q==",
    ),
    v(
        "session_id",
        "a development session ID (ds_…)",
        "ds_00000000000000000000000001",
    ),
    v("sid", "a Windows SID, S-1-…", "S-1-5-21-1-2-3-1013"),
    s(
        "ssm_parameter",
        "an AWS SSM parameter name (1-2048 of [A-Za-z0-9_.-/], not starting with -; not a secret): the operator \
         host's SSM helper (the profile's ssm_helper; for an S3 command the default profile's) reads the secret over \
         a pipe; refused on the card",
        "/nottracked/example/password",
    ),
    v(
        "sni",
        "the endpoint's DNS name, sent as SNI and verified",
        "s3.example",
    ),
    v(
        "socket_path",
        "the local socket's path (the production path when absent)",
        "/run/nv-stx/agent/mgmt.sock",
    ),
    v(
        "source_id",
        "a package source ID (po_…)",
        "po_00000000000000000000000001",
    ),
    v(
        "stream_seconds",
        "whole seconds, 1..=300 (default 300)",
        "30",
    ),
    v("subject", "a ref-keypair subject", "alice"),
    v(
        "system_role",
        "a built-in system role: system.super-admin or system.infrastructure-admin",
        "system.infrastructure-admin",
    ),
    v(
        "target_triple",
        "a target triple",
        "aarch64-unknown-linux-gnu",
    ),
    v(
        "tenant_id",
        "a tenant ID (tn_…)",
        "tn_00000000000000000000000001",
    ),
    v(
        "tenant_name",
        "a tenant name, 1-63 of [a-z0-9-] starting and ending with a letter or digit",
        "acme",
    ),
    v("teardown", "drain (the default) or cancel", "cancel"),
    v(
        "test_endpoint",
        "an external test endpoint a session may reach (a URL or host:port)",
        "10.0.0.1:443",
    ),
    v("text", "free text, at most 256 bytes", "maintenance"),
    v(
        "time_policy_generation",
        "the time policy's generation (its ETag r<n> without the r), a decimal; 0 when no policy is stored yet",
        "3",
    ),
    v("trust_anchor", "a trust anchor name", "nv-stx-dev-root"),
    v("unit", "a systemd unit", "nv-stx-agent.service"),
    v(
        "usage_cursor",
        "the lowercase-hex cursor the previous page printed",
        "0a1b",
    ),
    v("usage_limit", "rows per page, 1..=256 (default 100)", "10"),
    v(
        "upgrade_id",
        "an upgrade's operation ID (op_…)",
        "op_00000000000000000000000001",
    ),
    v(
        "upload_id",
        "an upload session ID (pu_…)",
        "pu_00000000000000000000000001",
    ),
    v(
        "user_code",
        "the user code a card displays, 1-16 of [A-Za-z0-9-]",
        "ABCD-EFGH",
    ),
    v(
        "verification",
        "verified or not_required_development",
        "not_required_development",
    ),
    v("versioning_status", "Enabled or Suspended", "Enabled"),
    v(
        "version_id",
        "an object version ID: null, or 1 and 26 base32 digits",
        "100000000000000000000000001",
    ),
    v(
        "wait_seconds",
        "the wait's limit in whole seconds, 1..=3600 (default 300); --wait alone takes the default",
        "30",
    ),
    v(
        "wait_timeout_seconds",
        "the wait's limit in whole seconds, 1..=3600 (default 600)",
        "600",
    ),
    v(
        "webhook_file_kind",
        "a storage webhook file's kind: key (a destination's signing key, 24-64 bytes) or trust-anchor (PEM \
         certificates, at most 65536 bytes)",
        "key",
    ),
    v(
        "webhook_file_name",
        "a storage webhook destination name, [a-z0-9][a-z0-9._-]{0,63}",
        "hooks",
    ),
    v("workspace", "a workspace name", "ws-lab-1"),
];

/// Each registry row's `response_schema` (`commands/tests.rs` holds this list equal to
/// `schemas/openapi/route-registry.v1.json`, row for row): a command's `result_schema` is its last registry operation's.
pub(crate) const RESULT_SCHEMAS: &[(&str, &str)] = &[
    ("auth.sessions.create", "LoginResponse"),
    ("auth.challenges.create", "ChallengeResponse"),
    ("auth.challenges.complete", "LoginResponse"),
    ("me.get", "MeView"),
    ("discovery.health.get", "HealthView"),
    ("system.footprint.get", "FootprintReport"),
    ("system.diagnostics.get", "NodeDiagnostics"),
    ("system.config.get", "NodeConfigView"),
    ("system.config.export", "NodeConfigExport"),
    ("system.config.apply", "NodeConfigApplied"),
    ("system.config.validate", "NodeConfigValidation"),
    ("system.config.webhook_files.put", "WebhookFileDelivered"),
    ("system.nodes.get", "NodeView"),
    ("system.nodes.roles.list", "NodeRoles"),
    ("system.nodes.services.list", "NodeServices"),
    ("system.nodes.capabilities.get", "NodeCapabilities"),
    (
        "system.nodes.resource_ownership.get",
        "NodeResourceOwnership",
    ),
    ("system.nodes.topology.get", "NodeTopology"),
    ("system.nodes.resource_policy.get", "NodeResourcePolicy"),
    ("system.nodes.reservations.get", "NodeReservations"),
    ("system.nodes.inventory.get", "NodeInventory"),
    ("system.nodes.accelerators.get", "NodeAccelerators"),
    (
        "system.nodes.storage_discoveries.get",
        "NodeStorageDiscoveries",
    ),
    ("system.nodes.platform_baseline.get", "NodePlatformBaseline"),
    ("system.audit.list", "AuditEventList"),
    ("system.logs.list", "LogRecordList"),
    ("system.support_bundles.create", "SupportBundle"),
    (
        "system.observability.config.validate",
        "TelemetrySinksValidation",
    ),
    ("system.observability.config.get", "ObservabilityConfigView"),
    (
        "system.observability.config.update",
        "ObservabilityConfigView",
    ),
    (
        "system.observability.alerts.list",
        "ObservabilityAlertsView",
    ),
    ("discovery.system_health.get", "SystemHealth"),
    ("system.trust.get", "TrustView"),
    ("system.trust.update", "TrustView"),
    ("local.node.claim", "ClaimResponse"),
    ("local.recovery.policy.update", "RecoveryPolicyView"),
    ("local.recovery.policy.get", "RecoveryPolicyView"),
    ("recovery.challenges.create", "RecoveryChallenge"),
    ("recovery.sessions.create", "RecoverySessionResponse"),
    ("recovery.get", "RecoveryStatus"),
    ("recovery.evidence.get", "RecoveryEvidence"),
    ("recovery.bundles.create", "RecoveryBundleImported"),
    ("recovery.providers.create", "InstallationAccepted"),
    ("recovery.journal.rebuild", "RecoveryJournalRebuildReport"),
    ("recovery.resume", "RecoveryResumed"),
    ("system.accounts.list", "AccountList"),
    ("system.accounts.create", "AccountView"),
    ("system.accounts.disable", "AccountView"),
    ("system.kms.unseal_shares.create", "UnsealProgressView"),
    ("system.kms.status.get", "KmsStatusView"),
    ("system.console_bindings.create", "RegisterConsoleAccepted"),
    ("system.console_bindings.get", "ConsoleBindingView"),
    (
        "system.console_bindings.credentials_renew",
        "RegisterConsoleAccepted",
    ),
    ("system.console_bindings.revoke", "ConsoleBindingView"),
    ("system.plugin_packages.uploads.create", "UploadSession"),
    ("system.plugin_packages.uploads.get", "UploadSession"),
    (
        "system.plugin_packages.uploads.chunks.update",
        "UploadSession",
    ),
    ("system.plugin_packages.uploads.complete", "UploadSession"),
    ("system.plugin_packages.staged.get", "StagedPackageView"),
    ("system.upgrades.create", "UpgradeView"),
    ("system.upgrades.get", "UpgradeView"),
    ("system.upgrades.start", "UpgradeView"),
    ("system.service_upgrades.create", "ServiceUpgradeView"),
    ("system.service_upgrades.get", "ServiceUpgradeView"),
    ("system.service_upgrades.start", "ServiceUpgradeView"),
    ("system.plugin_installations.list", "InstallationList"),
    ("system.plugin_installations.create", "InstallationAccepted"),
    ("system.plugin_installations.update", "InstallationAccepted"),
    ("system.plugin_installations.get", "InstallationView"),
    ("system.plugin_installations.delete", "InstallationRemoved"),
    ("system.plugin_installations.revoke", "InstallationRevoked"),
    ("operations.list", "OperationList"),
    ("operations.get", "Operation"),
    ("search.query", "SearchPage"),
    ("namespaces.buckets.metadata_indexes.list", "IndexList"),
    (
        "namespaces.buckets.plugin_bindings.create",
        "PluginBindingCreated",
    ),
    (
        "namespaces.buckets.plugin_bindings.enable",
        "PluginBindingChanged",
    ),
    (
        "namespaces.buckets.plugin_bindings.disable",
        "PluginBindingChanged",
    ),
    (
        "namespaces.buckets.plugin_bindings.config.get",
        "PluginBindingConfig",
    ),
    (
        "namespaces.buckets.plugin_bindings.config.update",
        "PluginBindingConfig",
    ),
    (
        "namespaces.buckets.plugin_bindings.config_options.query",
        "PluginBindingConfigOptionsPage",
    ),
    (
        "namespaces.buckets.plugin_bindings.get",
        "PluginBindingView",
    ),
    ("namespaces.buckets.version_counts.get", "VersionCounts"),
    (
        "namespaces.security_profile.update",
        "NamespaceSecurityProfileView",
    ),
    ("namespaces.role_bindings.create", "RoleBindingView"),
    ("namespaces.role_bindings.revoke", "RoleBindingView"),
    ("namespaces.jobs.create", "JobView"),
    ("namespaces.keys.rewrap", "KeyRewrapStepResult"),
    ("namespaces.backup_policies.create", "BackupPolicyCreated"),
    (
        "namespaces.backup_policies.verify",
        "BackupPolicyVerifyResult",
    ),
    ("namespaces.backup_policies.get", "BackupPolicyView"),
    ("namespaces.backups.create", "BackupCheckpointView"),
    ("namespaces.backups.get", "BackupCheckpointView"),
    ("namespaces.restores.create", "RestoreCreated"),
    ("namespaces.restores.get", "RestoreView"),
    ("namespaces.restores.abort", "RestoreView"),
    ("namespaces.restores.validate", "RestoreView"),
    ("namespaces.restores.start", "RestoreView"),
    ("namespaces.backups.export", "BackupExportOpened"),
    ("namespaces.backups.exports.get", "BackupExportView"),
    ("namespaces.imports.create", "ImportView"),
    ("namespaces.imports.get", "ImportView"),
    ("namespaces.limits.get", "LimitsView"),
    ("namespaces.limits.update", "LimitsWritten"),
    ("namespaces.buckets.integrity.get", "BucketIntegrityView"),
    ("namespaces.buckets.integrity.update", "BucketIntegrityView"),
    (
        "namespaces.buckets.ownership.transfer",
        "BucketOwnershipTransferred",
    ),
    ("namespaces.observability.racks.read", "RacksSnapshot"),
    ("namespaces.keys.list", "KeyList"),
    ("namespaces.keys.get", "KeyDetail"),
    ("namespaces.keys.rotate", "KeyChanged"),
    ("namespaces.keys.revoke", "KeyChanged"),
    (
        "namespaces.keys.security_domains.register",
        "SecurityDomainRegistered",
    ),
    (
        "namespaces.observability.racks.sessions.create",
        "RacksSessionTicket",
    ),
    ("namespaces.usage.get", "UsageView"),
    ("tenants.limits.get", "LimitsView"),
    ("tenants.limits.update", "LimitsWritten"),
    (
        "tenants.plugin_installations.create",
        "TenantInstallationCreated",
    ),
    (
        "tenants.plugin_installations.enable",
        "TenantInstallationChanged",
    ),
    (
        "tenants.plugin_installations.disable",
        "TenantInstallationChanged",
    ),
    ("tenants.plugin_installations.get", "TenantInstallationView"),
    (
        "tenants.plugin_installations.list",
        "TenantInstallationList",
    ),
    ("tenants.usage.get", "UsageView"),
    ("tenants.billing.usage.get", "BillingUsageView"),
    ("tenants.billing.invoices.create", "BillingInvoiceView"),
    ("tenants.billing.invoices.get", "BillingInvoiceView"),
    ("tenants.billing.invoices.finalize", "BillingInvoiceView"),
    ("tenants.billing.invoices.discard", "BillingInvoiceView"),
    (
        "tenants.billing.credit_notes.create",
        "BillingCreditNoteView",
    ),
    ("tenants.billing.credit_notes.get", "BillingCreditNoteView"),
    (
        "tenants.billing.payment_records.create",
        "BillingPaymentRecordView",
    ),
    (
        "tenants.billing.payment_records.get",
        "BillingPaymentRecordView",
    ),
    // (S4.20 P4b2)
    (
        "tenants.billing.adjustments.create",
        "BillingAdjustmentView",
    ),
    ("tenants.billing.adjustments.get", "BillingAdjustmentView"),
    (
        "tenants.billing.reconciliations.create",
        "BillingReconciliationView",
    ),
    (
        "tenants.billing.reconciliations.get",
        "BillingReconciliationView",
    ),
    (
        "tenants.billing.reconciliations.accept",
        "BillingReconciliationView",
    ),
    ("tenants.get", "TenantView"),
    ("tenants.list", "TenantList"),
    ("namespaces.buckets.get", "BucketView"),
    ("namespaces.buckets.list", "BucketList"),
    ("tenants.users.get", "UserView"),
    ("tenants.users.list", "UserList"),
    ("tenants.namespaces.list", "NamespaceList"),
    ("namespaces.get", "NamespaceView"),
    ("tenants.users.create", "TenantUserCreated"),
    ("tenants.users.limits.get", "UserLimitsView"),
    ("tenants.users.limits.update", "UserLimitsWritten"),
    (
        "tenants.users.s3_credentials.create",
        "TenantUserS3CredentialCreated",
    ),
    (
        "tenants.users.s3_credentials.revoke",
        "TenantUserS3CredentialRevoked",
    ),
    (
        "tenants.users.credential_resets.create",
        "TenantUserCredentialResetIssued",
    ),
    ("system.ingress_groups.get", "IngressGroupView"),
    (
        "system.ingress_groups.frontend_config",
        "FrontendConfigView",
    ),
    ("system.ingress_groups.update", "IngressGroupView"),
    ("system.time_policy.get", "TimePolicyView"),
    ("system.time_policy.update", "TimePolicyView"),
    ("system.membership.get", "MembershipView"),
    ("system.membership.members.declare", "MembershipDeclared"),
    ("system.membership.members.drain", "MembershipMemberChanged"),
    (
        "system.membership.members.remove",
        "MembershipMemberChanged",
    ),
    ("system.role_bindings.create", "RoleBindingView"),
    // S3.6 slice 1a
    ("tenants.create", "TenantCreated"),
    // S3.6 slice 1b
    ("tenants.namespaces.create", "TenantNamespaceCreated"),
];

/// A value form.
const fn v(name: &'static str, description: &'static str, example: &'static str) -> Value {
    Value {
        name,
        description,
        example,
        secret_source: false,
    }
}

/// A value form that names where a secret comes from.
const fn s(name: &'static str, description: &'static str, example: &'static str) -> Value {
    Value {
        name,
        description,
        example,
        secret_source: true,
    }
}
