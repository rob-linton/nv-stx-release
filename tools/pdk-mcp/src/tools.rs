//! The MCP tools, each mirroring one `nv-stxctl` verb one to one (per SEAM-17 §3.24.1; WP-D1-15 task 2).
//!
//! Exactly fifteen tools write, all on the PDK console's `/dev/v1` (per SEAM-17 §3.18.5 and SEAM-23 §3.20):
//! `dev_sessions_create`, `dev_sessions_start` and `dev_sessions_stop` create, start and stop a development session
//! (start pins each card's development epoch from its live channel and sends the cards nothing);
//! `dev_os_actions_report`, `dev_artifacts_record`, `dev_bundles_create`, `dev_core_bootstraps_record`, `dev_builds_request` and
//! `dev_runs_submit` add a record to a session; `dev_builds_cancel` and `dev_runs_cancel` mark a build or run record
//! cancelled. Those records only state what the tooling already did, or what it asks the off-card runner to do: the
//! console never reaches a card for them, and none builds, captures, bootstraps, runs or performs anything on a card.
//! The one exception is `dev_bundles_create` in an active session: the console then reads each bundle card's
//! `dev.bundles.capture` (a read; nothing on the card changes) to capture the bundle.
//! Four reach a card. `dev_faults_create` and `dev_faults_remove`: the console relays them to the card's
//! `dev.faults.arm` and `dev.faults.disarm` (SEAM-17 §3.18.5 `D/faults`), arming or disarming a failpoint fault there.
//! `dev_sessions_reset` and `dev_sessions_reseed`: the console records the session's next workspace generation and,
//! for an active session, relays `dev.workspace.reset|reseed` to each card the session pinned, which replaces the
//! session's disposable workspace there and drops every fault the session armed.
//! `dev_core_bootstraps_record` takes no credential: no key, password or token argument exists. Every other tool is
//! read-only; `dev_cards_capabilities_show`, `dev_cards_state_show` and `dev_cards_dumps_list` read one card of the
//! caller's active session, which the console asks over its channel (`dev.capabilities.get`, `dev.state.snapshot`,
//! `dev.dumps.list`). `dev_cards_dumps_list` answers capture metadata only (IDs, sizes, epoch): no tool captures or
//! fetches a dump, so no core byte reaches the model (S2.11, WP-D1-11 task 7: MCP gets redacted metadata). No tool may log in, log out, change mode, deliver or reach anything over SSH.
//! Arguments are validated against the tool's schema before anything runs, and the child's argv is built only from
//! validated, typed fields: an argument can never become an option or a second word of the command line, and no value
//! the adapter passes can start with `-`.

use serde_json::{Map, Value, json};

/// The longest wait `operations show --wait=<n>` takes (the CLI's own bound, 1..=3600 s).
pub(crate) const MAX_WAIT_S: u64 = 3600;
/// `console dev sessions create`'s bounds (the CLI's, which are the console's own).
const MAX_CARDS: usize = 16;
const MAX_OPERATIONS: usize = 64;
const MAX_ENDPOINTS: usize = 16;
const MAX_NAME_LEN: usize = 64;
const MAX_ENDPOINT_LEN: usize = 256;
const MIN_TTL_S: u64 = 60;
const MAX_TTL_S: u64 = 86_400;

/// The SEAM-02 canonical ID text pattern after the prefix: 26 lowercase Crockford base32 digits, the first `0`-`7`.
const ID_DIGITS_PATTERN: &str = "[0-7][0-9a-hjkmnp-tv-z]{25}$";
/// A workspace or operation name: the CLI's 1-64 of `[a-z0-9._-]`, never starting with `-`.
const NAME_PATTERN: &str = "^[a-z0-9._][a-z0-9._-]{0,63}$";
/// An external test endpoint: the CLI's 1-256 graphic ASCII bytes, never starting with `-` (0x2D).
const ENDPOINT_PATTERN: &str = "^[!-,.-~][!-~]{0,255}$";
/// `console dev os-actions report`'s unit bound (the CLI's and the console's `MAX_UNIT_LEN`).
const MAX_UNIT_LEN: usize = 256;
/// A systemd unit: 1-256 of ASCII letters, digits and `:` `_` `.` `@` `\` `-` (the console's `valid_unit`), never
/// starting with `-`. In the regex text `\\` is the one literal backslash, and the `-` last in a class is literal.
const UNIT_PATTERN: &str = r"^[A-Za-z0-9:_.@\\][A-Za-z0-9:_.@\\-]{0,255}$";
/// The OS actions `console dev os-actions report` records (the console's `OsActionKind` names).
const OS_ACTIONS: [&str; 2] = ["inspect", "restart"];
/// The largest record sequence number (bundles, core bootstraps, builds): the console's `seq` is a `u32` numbered
/// from 1, and the CLI's text form is 1-10 digits without a leading zero, at most `u32::MAX`.
const MAX_SEQ: u32 = u32::MAX;
/// The one canonical `ArtifactDigest` text form (its `FromStr`): `sha256:` and 64 lowercase hex.
const DIGEST_PATTERN: &str = "^sha256:[0-9a-f]{64}$";
/// A source or symbol digest (the console's `valid_digest`): 64 lowercase hex.
const HEX64_PATTERN: &str = "^[0-9a-f]{64}$";
/// A Cargo package (the console's and the CLI's `valid_package`): 1-64 of `[A-Za-z0-9_-]`, a letter first.
const PACKAGE_PATTERN: &str = "^[A-Za-z][A-Za-z0-9_-]{0,63}$";
const MAX_PACKAGE_LEN: usize = 64;
/// An OpenSSH SHA-256 host key fingerprint (the console's `valid_host_key_fingerprint`): `SHA256:` and 43 unpadded
/// base64 characters.
const HOST_KEY_PATTERN: &str = "^SHA256:[A-Za-z0-9+/]{43}$";
const HOST_KEY_B64_LEN: usize = 43;
/// A login name (the console's `valid_account`): 1-32 of `[a-z0-9_-]`, a lowercase letter or `_` first.
const ACCOUNT_PATTERN: &str = "^[a-z_][a-z0-9_-]{0,31}$";
const MAX_ACCOUNT_LEN: usize = 32;
/// The console's `BootstrapVerification` names; a `verified` core names 1-8 trust anchors, a development core none.
const VERIFIED: &str = "verified";
const VERIFICATIONS: [&str; 2] = [VERIFIED, "not_required_development"];
const MAX_TRUST_ANCHORS: usize = 8;
/// The console's `BuildProfile` names.
const BUILD_PROFILES: [&str; 2] = ["dev", "release"];
/// `console dev bundles create`'s bounds: cards and artifacts per bundle, and the console's 16 KiB request body, which
/// about 220 digests fill, so it binds before the 256.
const MAX_BUNDLE_CARDS: usize = 16;
const MAX_BUNDLE_ARTIFACTS: usize = 256;
const MAX_CONSOLE_BODY: usize = 16 * 1024;
/// `console dev runs submit`'s bounds (the CLI's and the console's `valid_scenario` and `RunRequest`): a scenario path
/// `<code>/<name>` of 1-128 bytes of `[a-z0-9._/-]` with exactly one `/`, neither part empty nor starting with `.` or
/// `-`; 1-16 cards; a heartbeat timeout and a run cap of 1-1800 s each.
const MAX_SCENARIO_LEN: usize = 128;
const SCENARIO_PATTERN: &str = "^[a-z0-9_][a-z0-9._-]*/[a-z0-9_][a-z0-9._-]*$";
const MAX_RUN_CARDS: usize = 16;
const MAX_RUN_SECONDS: u64 = 1800;
/// The console's `HeartbeatSource` names.
const HEARTBEATS: [&str; 2] = ["driver", "session"];
/// `console dev faults create`'s bounds (the CLI's, which are the console's `nv-stx-console-proto` `envelope.rs`
/// `MAX_FAILPOINT_LEN`, `MAX_FAILPOINT_PART_LEN`, `MAX_FAULT_NAME_LEN`, `MAX_P_FRACTION_DIGITS` and `FAULT_*`).
const MAX_FAILPOINT_LEN: usize = 128;
const MAX_FAILPOINT_PART_LEN: usize = 64;
const MAX_FAULT_NAME_LEN: usize = 64;
const MAX_P_FRACTION_DIGITS: usize = 6;
const FAULT_DELAY_MS: std::ops::RangeInclusive<u32> = 1..=60_000;
const FAULT_REORDER_WINDOW: std::ops::RangeInclusive<u32> = 1..=1024;
const FAULT_NTH: std::ops::RangeInclusive<u32> = 1..=1_000_000;
const FAULT_AFTER_MS: std::ops::RangeInclusive<u32> = 1..=3_600_000;
const FAULT_MAX_HITS: std::ops::RangeInclusive<u32> = 1..=1_000_000;
const FAULT_EXPIRES_MS: std::ops::RangeInclusive<u32> = 1..=3_600_000;
/// A failpoint: three dot-separated parts of 1-64 `[a-z0-9_]`, each a letter first (and 1-128 bytes in all).
const FAILPOINT_PATTERN: &str =
    r"^[a-z][a-z0-9_]{0,63}\.[a-z][a-z0-9_]{0,63}\.[a-z][a-z0-9_]{0,63}$";
/// A fault's target service: 1-64 of `[a-z0-9._@-]`, a letter first.
const SERVICE_PATTERN: &str = "^[a-z][a-z0-9._@-]{0,63}$";
/// A fault's target instance: the console's 1-64 of `[a-z0-9._-]`, narrowed so it never starts with `-`.
const INSTANCE_PATTERN: &str = "^[a-z0-9._][a-z0-9._-]{0,63}$";
/// The CLI's `--fault-action` word (the numeric ranges are checked as well).
const ACTION_PATTERN: &str = "^(delay:[1-9][0-9]{0,4}|error:[A-Z][A-Z0-9_]{0,63}|exhaust_budget:[a-z0-9._-]{1,64}|\
                              reorder:[1-9][0-9]{0,3}|kill_process|drop_connection|withhold_destination|crash)$";
/// The CLI's `--fault-trigger` word (the numeric ranges, `p` above 0 and the seed within `u64`, are checked as well).
const TRIGGER_PATTERN: &str = r"^(always|nth:[1-9][0-9]{0,6}|probability:(0\.[0-9]{1,6}|1(\.0{1,6})?):(0|[1-9][0-9]{0,19})|after:[1-9][0-9]{0,6})$";
/// The console's `FaultCleanup` names.
const CLEANUPS: [&str; 2] = ["auto", "on_session_stop"];

/// The arguments a tool takes besides `profile`, and how they become argv.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Args {
    /// None.
    Bare,
    /// `op_id` (required) and `wait_s` (optional): `operations show <op_id> [--wait=<n>]`.
    Operation,
    /// `session_id` (required): `console dev sessions show|stop <ds>` and `console dev
    /// os-actions|artifacts|bundles|core-bootstraps|builds|runs|faults list <ds>`.
    Session,
    /// `session_id` and `seq` (required): `console dev bundles|core-bootstraps|builds|runs|faults show <ds> <seq>`,
    /// `console dev builds|runs cancel <ds> <seq>` and `console dev faults remove <ds> <seq>`.
    SessionSeq,
    /// `session_id` and `artifact_digest` (required): `console dev artifacts show <ds> <digest>`.
    SessionDigest,
    /// `console dev artifacts record <ds> --artifact-digest … --package … --artifact-target … --abi …
    /// [--source-digest …] [--symbol-digest …] [--build-seq …]`.
    ArtifactRecord,
    /// `console dev bundles create <ds> --bundle-label … [--bundle-card …]… [--bundle-artifact …]…`.
    BundleCreate,
    /// `console dev core-bootstraps record <ds> --host-key … --bootstrap-account … --bootstrap-artifact …
    /// --verification … [--trust-anchor …]…`.
    CoreBootstrapRecord,
    /// `console dev builds request <ds> --build-package … --build-profile …`.
    BuildRequest,
    /// `console dev runs submit <ds> --scenario … --seed … [--run-card …]… [--heartbeat …] [--heartbeat-timeout …]
    /// [--run-cap …]`.
    RunSubmit,
    /// `console dev faults create <ds> --failpoint … --fault-card … --fault-service … [--fault-instance …]
    /// --fault-action … --fault-trigger … --fault-max-hits … --fault-expires … [--fault-cleanup …]`.
    FaultCreate,
    /// `cards`, `workspace`, `operations` (required), `endpoints` and `ttl_s` (optional): `console dev sessions create
    /// --card … --workspace … --operations a,b [--endpoint-allow …]… [--ttl …]`.
    Create,
    /// `session_id`, `card`, `action` and `unit` (all required): `console dev os-actions report <ds> --card <nd>
    /// --action <a> --unit <u>`.
    OsReport,
    /// `session_id` and `card` (required): `console dev sessions capabilities|state <ds> <nd>`.
    SessionCard,
}

impl Args {
    /// The properties this kind takes, `profile` first.
    fn allowed(self) -> &'static [&'static str] {
        match self {
            Self::Bare => &["profile"],
            Self::Operation => &["profile", "op_id", "wait_s"],
            Self::Session => &["profile", "session_id"],
            Self::Create => &[
                "profile",
                "cards",
                "workspace",
                "operations",
                "endpoints",
                "ttl_s",
            ],
            Self::OsReport => &["profile", "session_id", "card", "action", "unit"],
            Self::SessionCard => &["profile", "session_id", "card"],
            Self::SessionSeq => &["profile", "session_id", "seq"],
            Self::SessionDigest => &["profile", "session_id", "artifact_digest"],
            Self::ArtifactRecord => &[
                "profile",
                "session_id",
                "artifact_digest",
                "package",
                "target",
                "abi",
                "source_digest",
                "symbol_digest",
                "build_seq",
            ],
            Self::BundleCreate => &[
                "profile",
                "session_id",
                "label",
                "cards",
                "artifact_digests",
            ],
            Self::CoreBootstrapRecord => &[
                "profile",
                "session_id",
                "host_key_fingerprint",
                "account",
                "artifact_digest",
                "verification",
                "trust_anchors",
            ],
            Self::BuildRequest => &["profile", "session_id", "package", "build_profile"],
            Self::RunSubmit => &[
                "profile",
                "session_id",
                "scenario",
                "seed",
                "cards",
                "heartbeat",
                "heartbeat_timeout_s",
                "run_cap_s",
            ],
            Self::FaultCreate => &[
                "profile",
                "session_id",
                "failpoint",
                "card",
                "service",
                "instance",
                "action",
                "trigger",
                "max_hits",
                "expires_ms",
                "cleanup",
            ],
        }
    }
}

/// What a tool does to the card or console, for the MCP annotations.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Effect {
    /// Reads only.
    Read,
    /// Creates something; a repeat creates another.
    Create,
    /// Ends something; a repeat answers it unchanged.
    Stop,
    /// Appends a record and changes nothing else; a repeat appends another.
    Record,
    /// Adds a record keyed by its value and changes nothing else; a repeat answers the first record and writes nothing
    /// (`dev_artifacts_record`: the console answers a digest the session already holds with its first record).
    RecordOnce,
    /// Arms a fault on a card through the console, which then fails, delays or kills what passes its failpoint; a
    /// repeat arms another (`dev_faults_create`).
    Arm,
    /// Replaces the session's workspace on each card it pinned, through the console, dropping every fault the session
    /// armed there; a repeat replaces it again at the next generation (`dev_sessions_reset`, `dev_sessions_reseed`).
    Replace,
    /// Activates something and destroys nothing; a repeat answers it unchanged (`dev_sessions_start`: the console pins
    /// each card's development epoch and sends the cards nothing).
    Activate,
}

/// One tool: its MCP name, its fixed description, the `nv-stxctl` words it runs and the arguments it takes.
pub(crate) struct ToolSpec {
    pub(crate) name: &'static str,
    description: &'static str,
    words: &'static [&'static str],
    args: Args,
    effect: Effect,
}

/// Exactly the tools `tools/list` serves.
pub(crate) const TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "capabilities_show",
        description: "Runs `nv-stxctl capabilities show --output json` (GET /v1/capabilities): the node's feature \
                      states. Read-only.",
        words: &["capabilities", "show"],
        args: Args::Bare,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "operations_show",
        description: "Runs `nv-stxctl operations show <op_id> [--wait=<wait_s>] --output json` (GET \
                      /v1/operations/{op_id}): one operation's state; with wait_s, polls until it is terminal (exit \
                      17 when the wait ends first). Read-only.",
        words: &["operations", "show"],
        args: Args::Operation,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "backup_status",
        description: "Runs `nv-stxctl backup status --output json`: the backup family's feature state (exit 9 \
                      until installed). Read-only.",
        words: &["backup", "status"],
        args: Args::Bare,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "billing_status",
        description: "Runs `nv-stxctl billing status --output json`: the billing family's feature state (exit 9 \
                      until installed). Read-only.",
        words: &["billing", "status"],
        args: Args::Bare,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "platform_status",
        description: "Runs `nv-stxctl platform status --output json`: the NVIDIA platform family's feature state \
                      (exit 9 until installed). Read-only.",
        words: &["platform", "status"],
        args: Args::Bare,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_sessions_list",
        description: "Runs `nv-stxctl console dev sessions list --output json` (GET /dev/v1/sessions on the PDK \
                      console): the caller's own development sessions. Needs a console-authority profile. Read-only.",
        words: &["console", "dev", "sessions", "list"],
        args: Args::Bare,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_sessions_show",
        description: "Runs `nv-stxctl console dev sessions show <session_id> --output json` (GET \
                      /dev/v1/sessions/{session_id} on the PDK console): one of the caller's development sessions; \
                      another administrator's session, or none, is not_found (exit 5). Needs a console-authority \
                      profile. Read-only.",
        words: &["console", "dev", "sessions", "show"],
        args: Args::Session,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_sessions_create",
        description: "WRITES. Runs `nv-stxctl console dev sessions create --card <nd_…>… --workspace <workspace> \
                      --operations <a,b,…> [--endpoint-allow <e>]… [--ttl <ttl_s>] --output json` (POST \
                      /dev/v1/sessions on the PDK console): creates a development session on the given cards. Needs \
                      a console-authority profile. A lost answer is an error with kind outcome_unknown (exit 12): \
                      the session may exist, so run dev_sessions_list before creating another.",
        words: &["console", "dev", "sessions", "create"],
        args: Args::Create,
        effect: Effect::Create,
    },
    ToolSpec {
        name: "dev_sessions_stop",
        description: "WRITES. Runs `nv-stxctl console dev sessions stop <session_id> --output json` (POST \
                      /dev/v1/sessions/{session_id}/stop on the PDK console): stops a development session the caller \
                      created; a repeat answers the stopped session unchanged. Needs a console-authority profile. A \
                      lost answer is an error with kind outcome_unknown (exit 12): run dev_sessions_show to see.",
        words: &["console", "dev", "sessions", "stop"],
        args: Args::Session,
        effect: Effect::Stop,
    },
    ToolSpec {
        name: "dev_os_actions_list",
        description: "Runs `nv-stxctl console dev os-actions list <session_id> --output json` (GET \
                      /dev/v1/sessions/{session_id}/os-actions on the PDK console): the OS-action records of one of \
                      the caller's development sessions, in order; another administrator's session, or none, is \
                      not_found (exit 5). Needs a console-authority profile. Read-only.",
        words: &["console", "dev", "os-actions", "list"],
        args: Args::Session,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_os_actions_report",
        description: "WRITES. Runs `nv-stxctl console dev os-actions report <session_id> --card <nd_…> --action \
                      inspect|restart --unit <unit> --output json` (POST /dev/v1/sessions/{session_id}/os-actions on \
                      the PDK console): RECORDS, among the session's OS-action records, an SSH/OS action the tooling has \
                      already performed on a card the session pinned. It performs nothing on the card: the console \
                      never reaches the card for it, and each call appends another record. Needs a console-authority \
                      profile. A card the session did not pin is permission_denied (exit 4); a session that is not \
                      the caller's, stopped or expired is not_found (exit 5). A lost answer is an error with kind \
                      outcome_unknown (exit 12): the action may have been recorded, so run dev_os_actions_list \
                      before reporting it again.",
        words: &["console", "dev", "os-actions", "report"],
        args: Args::OsReport,
        effect: Effect::Record,
    },
    ToolSpec {
        name: "dev_artifacts_record",
        description: "WRITES. Runs `nv-stxctl console dev artifacts record <session_id> --artifact-digest <sha256:…> \
                      --package <package> --artifact-target <target> --abi <abi> [--source-digest <hex>] \
                      [--symbol-digest <hex>] [--build-seq <build_seq>] --output json` (POST \
                      /dev/v1/sessions/{session_id}/artifacts on the PDK console): RECORDS, in one of the caller's \
                      development sessions, an artifact the off-card tooling already built. It builds, uploads and \
                      delivers nothing and touches no card. A digest the session already holds answers its first \
                      record and writes nothing, so a repeat is safe. Needs a console-authority profile. A session \
                      not permitted artifacts is permission_denied (exit 4); a session that is not the caller's, \
                      stopped or expired, or a build_seq naming no build of it, is not_found (exit 5); a build_seq \
                      whose build already carries another digest is a conflict (exit 6). A lost answer is an error \
                      with kind outcome_unknown (exit 12): run dev_artifacts_show to see.",
        words: &["console", "dev", "artifacts", "record"],
        args: Args::ArtifactRecord,
        effect: Effect::RecordOnce,
    },
    ToolSpec {
        name: "dev_artifacts_list",
        description: "Runs `nv-stxctl console dev artifacts list <session_id> --output json` (GET \
                      /dev/v1/sessions/{session_id}/artifacts on the PDK console): the artifact records of one of \
                      the caller's development sessions; another administrator's session, or none, is not_found \
                      (exit 5). Needs a console-authority profile. Read-only.",
        words: &["console", "dev", "artifacts", "list"],
        args: Args::Session,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_artifacts_show",
        description: "Runs `nv-stxctl console dev artifacts show <session_id> <artifact_digest> --output json` (GET \
                      /dev/v1/sessions/{session_id}/artifacts/{artifact_digest} on the PDK console): one artifact \
                      record of one of the caller's development sessions; another administrator's session, or none, \
                      is not_found (exit 5). Needs a console-authority profile. Read-only.",
        words: &["console", "dev", "artifacts", "show"],
        args: Args::SessionDigest,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_bundles_create",
        description: "WRITES. Runs `nv-stxctl console dev bundles create <session_id> --bundle-label <label> \
                      [--bundle-card <nd_…>]… [--bundle-artifact <sha256:…>]… --output json` (POST \
                      /dev/v1/sessions/{session_id}/bundles on the PDK console): RECORDS a reproduction-bundle \
                      request in one of the caller's development sessions. In a session not yet started the bundle \
                      stays requested and the tool touches no card. In an active session the console then READS each \
                      bundle card over its channel (dev.bundles.capture; nothing on the card changes) and answers the \
                      captured bundle with its nv-stx.repro-bundle.v1 document and bundle_digest; a card that does \
                      not contribute leaves the bundle failed and its code is the error (a card refusal unchanged, \
                      CON_CHANNEL_DISCONNECTED or CON_REQUEST_EXPIRED). Without cards it names every card of the session. \
                      Each call records another bundle. Needs a console-authority profile. A card the session did not \
                      pin, or a session not permitted bundles, is permission_denied (exit 4); a session that is not \
                      the caller's, stopped or expired, or an artifact digest the session has not recorded, is \
                      not_found (exit 5). A lost answer is an error with kind outcome_unknown (exit 12): the bundle \
                      may have been recorded, so run dev_bundles_list before creating another.",
        words: &["console", "dev", "bundles", "create"],
        args: Args::BundleCreate,
        effect: Effect::Record,
    },
    ToolSpec {
        name: "dev_bundles_list",
        description: "Runs `nv-stxctl console dev bundles list <session_id> --output json` (GET \
                      /dev/v1/sessions/{session_id}/bundles on the PDK console): the reproduction-bundle records of \
                      one of the caller's development sessions; another administrator's session, or none, is \
                      not_found (exit 5). Needs a console-authority profile. Read-only.",
        words: &["console", "dev", "bundles", "list"],
        args: Args::Session,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_bundles_show",
        description: "Runs `nv-stxctl console dev bundles show <session_id> <seq> --output json` (GET \
                      /dev/v1/sessions/{session_id}/bundles/{seq} on the PDK console): one reproduction-bundle \
                      record; another administrator's session, or a seq naming no bundle, is not_found (exit 5). \
                      Needs a console-authority profile. Read-only.",
        words: &["console", "dev", "bundles", "show"],
        args: Args::SessionSeq,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_core_bootstraps_record",
        description: "WRITES. Runs `nv-stxctl console dev core-bootstraps record <session_id> --host-key \
                      <host_key_fingerprint> --bootstrap-account <account> --bootstrap-artifact <sha256:…> \
                      --verification verified|not_required_development [--trust-anchor <t>]… --output json` (POST \
                      /dev/v1/sessions/{session_id}/core-bootstraps on the PDK console): RECORDS, in one of the \
                      caller's development sessions, what an SSH core bootstrap already did: the card's host key \
                      fingerprint, the login account, the core artifact and how it was verified. It performs no \
                      bootstrap, touches no card, creates no binding and is not enrollment. It takes no credential: \
                      no key, password or token argument exists. verified needs 1-8 trust_anchors; \
                      not_required_development takes none. Each call records another bootstrap. Needs a \
                      console-authority profile. A session not permitted core_bootstraps is permission_denied (exit \
                      4); a session that is not the caller's, stopped or expired, or an artifact digest the session \
                      has not recorded, is not_found (exit 5). A lost answer is an error with kind outcome_unknown \
                      (exit 12): run dev_core_bootstraps_list before recording it again.",
        words: &["console", "dev", "core-bootstraps", "record"],
        args: Args::CoreBootstrapRecord,
        effect: Effect::Record,
    },
    ToolSpec {
        name: "dev_core_bootstraps_list",
        description: "Runs `nv-stxctl console dev core-bootstraps list <session_id> --output json` (GET \
                      /dev/v1/sessions/{session_id}/core-bootstraps on the PDK console): the core-bootstrap records \
                      of one of the caller's development sessions; another administrator's session, or none, is \
                      not_found (exit 5). Needs a console-authority profile. Read-only.",
        words: &["console", "dev", "core-bootstraps", "list"],
        args: Args::Session,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_core_bootstraps_show",
        description: "Runs `nv-stxctl console dev core-bootstraps show <session_id> <seq> --output json` (GET \
                      /dev/v1/sessions/{session_id}/core-bootstraps/{seq} on the PDK console): one core-bootstrap \
                      record; another administrator's session, or a seq naming no record, is not_found (exit 5). \
                      Needs a console-authority profile. Read-only.",
        words: &["console", "dev", "core-bootstraps", "show"],
        args: Args::SessionSeq,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_builds_request",
        description: "WRITES. Runs `nv-stxctl console dev builds request <session_id> --build-package <package> \
                      --build-profile dev|release --output json` (POST /dev/v1/sessions/{session_id}/builds on the \
                      PDK console): RECORDS a build request (state requested) in one of the caller's development \
                      sessions, for the off-card runner to move on. This tool builds nothing, produces no artifact \
                      and touches no card. Each call records another build. Needs a console-authority profile. A \
                      session not permitted builds is permission_denied (exit 4); a session that is not the \
                      caller's, stopped or expired, is not_found (exit 5). A lost answer is an error with kind \
                      outcome_unknown (exit 12): the build may have been requested, so run dev_builds_list before \
                      requesting it again.",
        words: &["console", "dev", "builds", "request"],
        args: Args::BuildRequest,
        effect: Effect::Record,
    },
    ToolSpec {
        name: "dev_builds_list",
        description: "Runs `nv-stxctl console dev builds list <session_id> --output json` (GET \
                      /dev/v1/sessions/{session_id}/builds on the PDK console): the build records of one of the \
                      caller's development sessions; another administrator's session, or none, is not_found (exit \
                      5). Needs a console-authority profile. Read-only.",
        words: &["console", "dev", "builds", "list"],
        args: Args::Session,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_builds_show",
        description: "Runs `nv-stxctl console dev builds show <session_id> <seq> --output json` (GET \
                      /dev/v1/sessions/{session_id}/builds/{seq} on the PDK console): one build record; another \
                      administrator's session, or a seq naming no build, is not_found (exit 5). Needs a \
                      console-authority profile. Read-only.",
        words: &["console", "dev", "builds", "show"],
        args: Args::SessionSeq,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_builds_cancel",
        description: "WRITES. Runs `nv-stxctl console dev builds cancel <session_id> <seq> --output json` (POST \
                      /dev/v1/sessions/{session_id}/builds/{seq}/cancel on the PDK console): marks a requested or \
                      running build record cancelled; a repeat answers the cancelled record unchanged. It stops no \
                      process and touches no card. A succeeded or failed build is a conflict (exit 6); a session \
                      that is not the caller's, stopped or expired, or a seq naming no build, is not_found (exit 5). \
                      Needs a console-authority profile. A lost answer is an error with kind outcome_unknown (exit \
                      12): run dev_builds_show to see.",
        words: &["console", "dev", "builds", "cancel"],
        args: Args::SessionSeq,
        effect: Effect::Stop,
    },
    ToolSpec {
        name: "dev_runs_submit",
        description: "WRITES. Runs `nv-stxctl console dev runs submit <session_id> --scenario <code/name> --seed \
                      <seed> [--run-card <nd_…>]… [--heartbeat driver|session] [--heartbeat-timeout \
                      <heartbeat_timeout_s>] [--run-cap <run_cap_s>] --output json` (POST \
                      /dev/v1/sessions/{session_id}/runs on the PDK console): RECORDS a run request (state \
                      requested) in one of the caller's development sessions, for the off-card runner to move on. \
                      This tool runs nothing and touches no card. Each call records another run. Needs a \
                      console-authority profile. A session not permitted runs, or a card the session did not pin, is \
                      permission_denied (exit 4); a session that is not the caller's, stopped or expired, is \
                      not_found (exit 5). A lost answer is an error with kind outcome_unknown (exit 12): the run may \
                      have been recorded, so run dev_runs_list before submitting it again.",
        words: &["console", "dev", "runs", "submit"],
        args: Args::RunSubmit,
        effect: Effect::Record,
    },
    ToolSpec {
        name: "dev_runs_list",
        description: "Runs `nv-stxctl console dev runs list <session_id> --output json` (GET \
                      /dev/v1/sessions/{session_id}/runs on the PDK console): the run records of one of the caller's \
                      development sessions; another administrator's session, or none, is not_found (exit 5). Needs a \
                      console-authority profile. Read-only.",
        words: &["console", "dev", "runs", "list"],
        args: Args::Session,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_runs_show",
        description: "Runs `nv-stxctl console dev runs show <session_id> <seq> --output json` (GET \
                      /dev/v1/sessions/{session_id}/runs/{seq} on the PDK console): one run record; another \
                      administrator's session, or a seq naming no run, is not_found (exit 5). Needs a \
                      console-authority profile. Read-only.",
        words: &["console", "dev", "runs", "show"],
        args: Args::SessionSeq,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_runs_cancel",
        description: "WRITES. Runs `nv-stxctl console dev runs cancel <session_id> <seq> --output json` (POST \
                      /dev/v1/sessions/{session_id}/runs/{seq}/cancel on the PDK console): marks a requested or \
                      running run record cancelled; a repeat answers the cancelled record unchanged. It stops no \
                      process and touches no card. A finished run is a conflict (exit 6); a session that is not the \
                      caller's, stopped or expired, or a seq naming no run, is not_found (exit 5). Needs a \
                      console-authority profile. A lost answer is an error with kind outcome_unknown (exit 12): run \
                      dev_runs_show to see.",
        words: &["console", "dev", "runs", "cancel"],
        args: Args::SessionSeq,
        effect: Effect::Stop,
    },
    ToolSpec {
        name: "dev_faults_create",
        description: "WRITES. Runs `nv-stxctl console dev faults create <session_id> --failpoint <a.b.c> --fault-card \
                      <nd_…> --fault-service <svc> [--fault-instance <inst>] --fault-action <action> --fault-trigger \
                      <trigger> --fault-max-hits <max_hits> --fault-expires <expires_ms> [--fault-cleanup \
                      auto|on_session_stop] --output json` (POST /dev/v1/sessions/{session_id}/faults on the PDK \
                      console): ARMS a fault on a card. The console relays it to the card's dev.faults.arm, and the \
                      armed failpoint then delays, fails, kills, drops, withholds, reorders or crashes what passes it \
                      until max_hits or expires_ms ends it. Each call arms another fault. Needs a console-authority \
                      profile. A session not permitted faults, or a card the session did not pin, is \
                      permission_denied (exit 4); a session that is not the caller's, stopped or expired, is not_found \
                      (exit 5); the session's 256-fault cap is ERR_LIMIT_EXCEEDED (exit 2). A lost answer is an error \
                      with kind outcome_unknown (exit 12): the fault may have been armed, so run dev_faults_list \
                      before creating it again.",
        words: &["console", "dev", "faults", "create"],
        args: Args::FaultCreate,
        effect: Effect::Arm,
    },
    ToolSpec {
        name: "dev_faults_list",
        description: "Runs `nv-stxctl console dev faults list <session_id> --output json` (GET \
                      /dev/v1/sessions/{session_id}/faults on the PDK console): the faults of one of the caller's \
                      development sessions; another administrator's session, or none, is not_found (exit 5). Needs a \
                      console-authority profile. Read-only.",
        words: &["console", "dev", "faults", "list"],
        args: Args::Session,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_faults_show",
        description: "Runs `nv-stxctl console dev faults show <session_id> <seq> --output json` (GET \
                      /dev/v1/sessions/{session_id}/faults/{seq} on the PDK console): one fault; another \
                      administrator's session, or a seq naming no fault, is not_found (exit 5). Needs a \
                      console-authority profile. Read-only.",
        words: &["console", "dev", "faults", "show"],
        args: Args::SessionSeq,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_faults_remove",
        description: "WRITES. Runs `nv-stxctl console dev faults remove <session_id> <seq> --output json` (DELETE \
                      /dev/v1/sessions/{session_id}/faults/{seq} on the PDK console): DISARMS a fault. The console \
                      relays it to the card's dev.faults.disarm and answers the removed fault; a repeat answers the \
                      same record. A fault whose arm is still in flight is ERR_FAILED_PREREQUISITE (exit 9); a \
                      session that is not \
                      the caller's, stopped or expired, or a seq naming no fault, is not_found (exit 5). Needs a \
                      console-authority profile. A lost answer is an error with kind outcome_unknown (exit 12): run \
                      dev_faults_show to see.",
        words: &["console", "dev", "faults", "remove"],
        args: Args::SessionSeq,
        effect: Effect::Stop,
    },
    // S2.15 parity: served last, so every earlier tool keeps its `tools/list` position
    ToolSpec {
        name: "dev_sessions_readiness",
        description: "Runs `nv-stxctl console dev sessions readiness <session_id> --output json` (GET \
                      /dev/v1/sessions/{session_id}/readiness on the PDK console): each of the session's cards' five \
                      readiness states (core installed, card registered, development enabled, development channel \
                      authenticated, data stack ready), as the console sees them now; another administrator's \
                      session, or none, is not_found (exit 5). Needs a console-authority profile. Read-only.",
        words: &["console", "dev", "sessions", "readiness"],
        args: Args::Session,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_sessions_reset",
        description: "WRITES. REACHES THE CARDS. Runs `nv-stxctl console dev sessions reset <session_id> --output \
                      json` (POST /dev/v1/sessions/{session_id}/reset on the PDK console): the console records the \
                      session's next workspace generation and, for an active session, relays dev.workspace.reset to \
                      each card the session pinned, which RESETS the session's disposable workspace there and DROPS \
                      every fault the session armed. The answer gives each card's outcome (applied, refused, unknown; \
                      pending for a created session or a card with no live channel). Each call is another \
                      generation; a created or active session of the caller's only (another administrator's, or none, \
                      is not_found, exit 5). Needs a console-authority profile. A lost answer is an error with kind \
                      outcome_unknown (exit 12): the cards may have been reset, so run dev_sessions_show and read \
                      workspace_generation before resetting again.",
        words: &["console", "dev", "sessions", "reset"],
        args: Args::Session,
        effect: Effect::Replace,
    },
    ToolSpec {
        name: "dev_sessions_reseed",
        description: "WRITES. REACHES THE CARDS. Runs `nv-stxctl console dev sessions reseed <session_id> --output \
                      json` (POST /dev/v1/sessions/{session_id}/reseed on the PDK console): the console records the \
                      session's next workspace generation and, for an active session, relays dev.workspace.reseed to \
                      each card the session pinned, which RESEEDS the session's disposable workspace there and DROPS \
                      every fault the session armed. The answer gives each card's outcome (applied, refused, unknown; \
                      pending for a created session or a card with no live channel). Each call is another \
                      generation; a created or active session of the caller's only (another administrator's, or none, \
                      is not_found, exit 5). Needs a console-authority profile. A lost answer is an error with kind \
                      outcome_unknown (exit 12): the cards may have been reseeded, so run dev_sessions_show and read \
                      workspace_generation before reseeding again.",
        words: &["console", "dev", "sessions", "reseed"],
        args: Args::Session,
        effect: Effect::Replace,
    },
    ToolSpec {
        name: "dev_sessions_start",
        description: "WRITES. Runs `nv-stxctl console dev sessions start <session_id> --output json` (POST \
                      /dev/v1/sessions/{session_id}/start on the PDK console): makes a created development session of \
                      the caller's active, pinning each of its cards' development epoch from the card's live channel; \
                      nothing is sent to the cards. Every card must be connected, in development mode and delegate \
                      dev, or the whole start is refused (channel disconnected, mode epoch stale, action not \
                      delegated). A repeat on an active session answers it unchanged; another administrator's \
                      session, or none, is not_found (exit 5). Needs a console-authority profile. A lost answer is an \
                      error with kind outcome_unknown (exit 12): run dev_sessions_show to see.",
        words: &["console", "dev", "sessions", "start"],
        args: Args::Session,
        effect: Effect::Activate,
    },
    ToolSpec {
        name: "dev_cards_capabilities_show",
        description: "Runs `nv-stxctl console dev sessions capabilities <session_id> <card> --output json` (GET \
                      /dev/v1/sessions/{session_id}/cards/{card}/capabilities on the PDK console): the console asks \
                      the card, over its channel, for its development capabilities (dev.capabilities.get) and answers \
                      the card's ops, debug levels and fault points. The session must be the caller's, active, and \
                      pin the card, else not_found (exit 5); a card refusal passes through with the card's code, and \
                      a card that does not answer in time is CON_REQUEST_EXPIRED. Needs a console-authority profile. \
                      Read-only.",
        words: &["console", "dev", "sessions", "capabilities"],
        args: Args::SessionCard,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_cards_state_show",
        description: "Runs `nv-stxctl console dev sessions state <session_id> <card> --output json` (GET \
                      /dev/v1/sessions/{session_id}/cards/{card}/state on the PDK console): the console asks the \
                      card, over its channel, for its state snapshot (dev.state.snapshot) and answers its binding, \
                      credential and delegation generations, key epoch, mode, development epoch, journal high \
                      sequence and loaded core (each number a decimal string). The session must be the caller's, \
                      active, and pin the card, else not_found (exit 5); a card refusal passes through with the \
                      card's code, and a card that does not answer in time is CON_REQUEST_EXPIRED. Needs a \
                      console-authority profile. Read-only.",
        words: &["console", "dev", "sessions", "state"],
        args: Args::SessionCard,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_cards_dumps_list",
        description: "Runs `nv-stxctl console dev sessions dumps list <session_id> <card> --output json` (GET \
                      /dev/v1/sessions/{session_id}/cards/{card}/dumps on the PDK console): the console asks the card, \
                      over its channel, for the controlled development dumps it holds (dev.dumps.list) and answers \
                      their metadata only: capture ID, installation ID, provider instance, core size, truncated bytes, \
                      unreadable segments and development epoch (each number a decimal string), and how many the \
                      card's bound left out. No core byte is returned: capturing and fetching a dump are not MCP tools. \
                      The session must be the caller's, active, and pin the card, else not_found (exit 5); a card \
                      refusal passes through with the card's code, and a card that does not answer in time is \
                      CON_REQUEST_EXPIRED. Needs a console-authority profile. Read-only.",
        words: &["console", "dev", "sessions", "dumps", "list"],
        args: Args::SessionCard,
        effect: Effect::Read,
    },
];

/// The `profile` property every tool takes: an `nv-stxctl` profile name.
const PROFILE_DESCRIPTION: &str = "The nv-stxctl profile (from $XDG_CONFIG_HOME/nv-stxctl/config.toml) to run under; \
                                   absent means the file's default_profile. Every dev_* tool needs a profile of \
                                   authority console.";

/// The tool named `name`, if one is served.
pub(crate) fn find(name: &str) -> Option<&'static ToolSpec> {
    TOOLS.iter().find(|t| t.name == name)
}

/// The schema of a SEAM-02 ID in its canonical text form, `prefix` ending in `_`.
fn id_schema(prefix: &str, what: &str) -> Value {
    json!({
        "type": "string",
        "pattern": format!("^{prefix}{ID_DIGITS_PATTERN}"),
        "description": format!(
            "The {what} in its canonical SEAM-02 text form ({prefix} and 26 lowercase Crockford base32 digits)."
        ),
    })
}

/// The schema of a string matching `pattern`.
fn pattern_schema(pattern: &str, description: &str) -> Value {
    json!({"type": "string", "pattern": pattern, "description": description})
}

/// The schema of a record sequence number, 1 to `u32::MAX`.
fn seq_schema(description: &str) -> Value {
    json!({"type": "integer", "minimum": 1, "maximum": MAX_SEQ, "description": description})
}

/// The schema of an artifact digest in its one canonical text form.
fn digest_schema(description: &str) -> Value {
    pattern_schema(
        DIGEST_PATTERN,
        &format!("{description}: sha256: and 64 lowercase hex digits."),
    )
}

impl ToolSpec {
    /// Whether the tool writes (creates or ends something), so a run that ends without an answer may have written.
    pub(crate) fn writes(&self) -> bool {
        self.effect != Effect::Read
    }

    /// The `tools/list` entry: name, description, a closed JSON Schema (`additionalProperties: false`) and the
    /// annotations of what the tool does.
    pub(crate) fn listing(&self) -> Value {
        let mut props = Map::new();
        props.insert(
            "profile".to_owned(),
            json!({
                "type": "string",
                "pattern": "^[a-z0-9][a-z0-9_-]{0,31}$",
                "description": PROFILE_DESCRIPTION,
            }),
        );
        let required: &[&str] = match self.args {
            Args::Bare => &[],
            Args::Operation => {
                props.insert("op_id".to_owned(), id_schema("op_", "operation ID"));
                props.insert(
                    "wait_s".to_owned(),
                    json!({
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_WAIT_S,
                        "description": "Poll until the operation is terminal, for at most this many seconds \
                                        (--wait=<wait_s>).",
                    }),
                );
                &["op_id"]
            }
            Args::Session => {
                props.insert(
                    "session_id".to_owned(),
                    id_schema("ds_", "development session ID"),
                );
                &["session_id"]
            }
            Args::Create => {
                props.insert(
                    "cards".to_owned(),
                    json!({
                        "type": "array",
                        "items": id_schema("nd_", "card's node ID"),
                        "minItems": 1,
                        "maxItems": MAX_CARDS,
                        "uniqueItems": true,
                        "description": "The cards, 1 to 16 distinct node IDs (one --card each, in this order).",
                    }),
                );
                props.insert(
                    "workspace".to_owned(),
                    json!({
                        "type": "string",
                        "pattern": NAME_PATTERN,
                        "description": "The disposable workspace: 1-64 of [a-z0-9._-], not starting with -.",
                    }),
                );
                props.insert(
                    "operations".to_owned(),
                    json!({
                        "type": "array",
                        "items": {"type": "string", "pattern": NAME_PATTERN},
                        "minItems": 1,
                        "maxItems": MAX_OPERATIONS,
                        "description": "The permitted operations, 1 to 64 names of 1-64 [a-z0-9._-], none starting \
                                        with - (one --operations a,b,…).",
                    }),
                );
                props.insert(
                    "endpoints".to_owned(),
                    json!({
                        "type": "array",
                        "items": {"type": "string", "pattern": ENDPOINT_PATTERN},
                        "maxItems": MAX_ENDPOINTS,
                        "description": "External test endpoints the session may reach, at most 16, each 1-256 \
                                        graphic ASCII characters not starting with - (one --endpoint-allow each).",
                    }),
                );
                props.insert(
                    "ttl_s".to_owned(),
                    json!({
                        "type": "integer",
                        "minimum": MIN_TTL_S,
                        "maximum": MAX_TTL_S,
                        "description": "The session's lifetime in seconds (--ttl); absent leaves the console's \
                                        default.",
                    }),
                );
                &["cards", "workspace", "operations"]
            }
            Args::OsReport => {
                props.insert(
                    "session_id".to_owned(),
                    id_schema("ds_", "development session ID"),
                );
                props.insert(
                    "card".to_owned(),
                    id_schema("nd_", "node ID of a card the session pinned (--card),"),
                );
                props.insert(
                    "action".to_owned(),
                    json!({
                        "type": "string",
                        "enum": OS_ACTIONS,
                        "description": "The OS action the tooling performed: inspect or restart (--action).",
                    }),
                );
                props.insert(
                    "unit".to_owned(),
                    json!({
                        "type": "string",
                        "pattern": UNIT_PATTERN,
                        "description": "The systemd unit it acted on (--unit): 1-256 of ASCII letters, digits and \
                                        : _ . @ \\ -, not starting with -.",
                    }),
                );
                &["session_id", "card", "action", "unit"]
            }
            Args::SessionCard => {
                props.insert(
                    "session_id".to_owned(),
                    id_schema("ds_", "development session ID"),
                );
                props.insert(
                    "card".to_owned(),
                    id_schema("nd_", "node ID of a card the session pinned"),
                );
                &["session_id", "card"]
            }
            Args::SessionSeq => {
                props.insert(
                    "session_id".to_owned(),
                    id_schema("ds_", "development session ID"),
                );
                props.insert(
                    "seq".to_owned(),
                    seq_schema("The record's sequence number in the session, from 1."),
                );
                &["session_id", "seq"]
            }
            Args::SessionDigest => {
                props.insert(
                    "session_id".to_owned(),
                    id_schema("ds_", "development session ID"),
                );
                props.insert(
                    "artifact_digest".to_owned(),
                    digest_schema("The artifact's digest"),
                );
                &["session_id", "artifact_digest"]
            }
            Args::ArtifactRecord => {
                props.insert(
                    "session_id".to_owned(),
                    id_schema("ds_", "development session ID"),
                );
                props.insert(
                    "artifact_digest".to_owned(),
                    digest_schema("The artifact's digest (--artifact-digest)"),
                );
                props.insert(
                    "package".to_owned(),
                    pattern_schema(
                        PACKAGE_PATTERN,
                        "The Cargo package it was built from (--package): 1-64 of [A-Za-z0-9_-], a letter first.",
                    ),
                );
                props.insert(
                    "target".to_owned(),
                    pattern_schema(
                        NAME_PATTERN,
                        "The target triple (--artifact-target): 1-64 of [a-z0-9._-], not starting with -.",
                    ),
                );
                props.insert(
                    "abi".to_owned(),
                    pattern_schema(
                        NAME_PATTERN,
                        "The ABI (--abi): 1-64 of [a-z0-9._-], not starting with -.",
                    ),
                );
                props.insert(
                    "source_digest".to_owned(),
                    pattern_schema(
                        HEX64_PATTERN,
                        "The source tree's SHA-256 (--source-digest): 64 lowercase hex digits.",
                    ),
                );
                props.insert(
                    "symbol_digest".to_owned(),
                    pattern_schema(
                        HEX64_PATTERN,
                        "The symbol file's SHA-256 (--symbol-digest): 64 lowercase hex digits.",
                    ),
                );
                props.insert(
                    "build_seq".to_owned(),
                    seq_schema(
                        "The session's build this artifact came from (--build-seq), from 1.",
                    ),
                );
                &["session_id", "artifact_digest", "package", "target", "abi"]
            }
            Args::BundleCreate => {
                props.insert(
                    "session_id".to_owned(),
                    id_schema("ds_", "development session ID"),
                );
                props.insert(
                    "label".to_owned(),
                    pattern_schema(
                        NAME_PATTERN,
                        "The bundle's label (--bundle-label): 1-64 of [a-z0-9._-], not starting with -.",
                    ),
                );
                props.insert(
                    "cards".to_owned(),
                    json!({
                        "type": "array",
                        "items": id_schema("nd_", "node ID of a card the session pinned,"),
                        "minItems": 1,
                        "maxItems": MAX_BUNDLE_CARDS,
                        "uniqueItems": true,
                        "description": "The cards, 1 to 16 distinct node IDs the session pinned (one --bundle-card \
                                        each, in this order); absent means every card of the session.",
                    }),
                );
                props.insert(
                    "artifact_digests".to_owned(),
                    json!({
                        "type": "array",
                        "items": digest_schema("An artifact digest the session recorded"),
                        "maxItems": MAX_BUNDLE_ARTIFACTS,
                        "uniqueItems": true,
                        "description": "The artifacts, at most 256 distinct digests the session recorded (one \
                                        --bundle-artifact each, in this order), and fewer when the console's 16 KiB \
                                        request body binds first (about 220).",
                    }),
                );
                &["session_id", "label"]
            }
            Args::CoreBootstrapRecord => {
                props.insert(
                    "session_id".to_owned(),
                    id_schema("ds_", "development session ID"),
                );
                props.insert(
                    "host_key_fingerprint".to_owned(),
                    pattern_schema(
                        HOST_KEY_PATTERN,
                        "The card's OpenSSH SHA-256 host key fingerprint (--host-key): SHA256: and 43 unpadded \
                         base64 characters. A fingerprint, never a key.",
                    ),
                );
                props.insert(
                    "account".to_owned(),
                    pattern_schema(
                        ACCOUNT_PATTERN,
                        "The login account the bootstrap used (--bootstrap-account): 1-32 of [a-z0-9_-], a \
                         lowercase letter or _ first.",
                    ),
                );
                props.insert(
                    "artifact_digest".to_owned(),
                    digest_schema("The installed core package, an artifact the session recorded (--bootstrap-artifact)"),
                );
                props.insert(
                    "verification".to_owned(),
                    json!({
                        "type": "string",
                        "enum": VERIFICATIONS,
                        "description": "How the core was verified (--verification): verified (then 1-8 \
                                        trust_anchors) or not_required_development (then none).",
                    }),
                );
                props.insert(
                    "trust_anchors".to_owned(),
                    json!({
                        "type": "array",
                        "items": {"type": "string", "pattern": NAME_PATTERN},
                        "maxItems": MAX_TRUST_ANCHORS,
                        "uniqueItems": true,
                        "description": "The trust anchors a verified core was checked against, 1-8 distinct names \
                                        of 1-64 [a-z0-9._-], none starting with - (one --trust-anchor each); none \
                                        for not_required_development.",
                    }),
                );
                &[
                    "session_id",
                    "host_key_fingerprint",
                    "account",
                    "artifact_digest",
                    "verification",
                ]
            }
            Args::BuildRequest => {
                props.insert(
                    "session_id".to_owned(),
                    id_schema("ds_", "development session ID"),
                );
                props.insert(
                    "package".to_owned(),
                    pattern_schema(
                        PACKAGE_PATTERN,
                        "The Cargo package to build (--build-package): 1-64 of [A-Za-z0-9_-], a letter first.",
                    ),
                );
                props.insert(
                    "build_profile".to_owned(),
                    json!({
                        "type": "string",
                        "enum": BUILD_PROFILES,
                        "description": "The Cargo build profile (--build-profile): dev or release. Not the \
                                        nv-stxctl profile, which is profile.",
                    }),
                );
                &["session_id", "package", "build_profile"]
            }
            Args::RunSubmit => {
                props.insert(
                    "session_id".to_owned(),
                    id_schema("ds_", "development session ID"),
                );
                props.insert(
                    "scenario".to_owned(),
                    json!({
                        "type": "string",
                        "pattern": SCENARIO_PATTERN,
                        "maxLength": MAX_SCENARIO_LEN,
                        "description": "The scenario path (--scenario), <code>/<name>: 1-128 of [a-z0-9._/-] with \
                                        exactly one /, neither part empty nor starting with . or -.",
                    }),
                );
                props.insert(
                    "seed".to_owned(),
                    json!({
                        "type": "integer",
                        "minimum": 0,
                        "maximum": u64::MAX,
                        "description": "The run's seed (--seed): an integer from 0 to 18446744073709551615.",
                    }),
                );
                props.insert(
                    "cards".to_owned(),
                    json!({
                        "type": "array",
                        "items": id_schema("nd_", "node ID of a card the session pinned,"),
                        "minItems": 1,
                        "maxItems": MAX_RUN_CARDS,
                        "uniqueItems": true,
                        "description": "The cards, 1 to 16 distinct node IDs the session pinned (one --run-card \
                                        each, in this order); absent means every card of the session.",
                    }),
                );
                props.insert(
                    "heartbeat".to_owned(),
                    json!({
                        "type": "string",
                        "enum": HEARTBEATS,
                        "description": "The heartbeat source (--heartbeat): driver or session; absent means driver.",
                    }),
                );
                props.insert(
                    "heartbeat_timeout_s".to_owned(),
                    json!({
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_RUN_SECONDS,
                        "description": "The heartbeat timeout in seconds (--heartbeat-timeout), 1 to 1800; absent \
                                        leaves the console's default.",
                    }),
                );
                props.insert(
                    "run_cap_s".to_owned(),
                    json!({
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_RUN_SECONDS,
                        "description": "The run's cap in seconds (--run-cap), 1 to 1800; absent leaves the console's \
                                        default.",
                    }),
                );
                &["session_id", "scenario", "seed"]
            }
            Args::FaultCreate => {
                props.insert(
                    "session_id".to_owned(),
                    id_schema("ds_", "development session ID"),
                );
                props.insert(
                    "failpoint".to_owned(),
                    json!({
                        "type": "string",
                        "pattern": FAILPOINT_PATTERN,
                        "maxLength": MAX_FAILPOINT_LEN,
                        "description": "The failpoint (--failpoint), <domain>.<step>.<point>: three parts of 1-64 \
                                        [a-z0-9_], each starting with a letter, 1-128 bytes in all.",
                    }),
                );
                props.insert(
                    "card".to_owned(),
                    id_schema(
                        "nd_",
                        "node ID of a card the session pinned (--fault-card),",
                    ),
                );
                props.insert(
                    "service".to_owned(),
                    pattern_schema(
                        SERVICE_PATTERN,
                        "The target service on the card (--fault-service): 1-64 of [a-z0-9._@-], starting with a \
                         letter.",
                    ),
                );
                props.insert(
                    "instance".to_owned(),
                    pattern_schema(
                        INSTANCE_PATTERN,
                        "The target instance (--fault-instance): 1-64 of [a-z0-9._-], not starting with -; absent \
                         targets the service as a whole.",
                    ),
                );
                props.insert(
                    "action".to_owned(),
                    pattern_schema(
                        ACTION_PATTERN,
                        "What the fault does (--fault-action), one word: delay:<ms> (1-60000), error:<CODE> \
                         ([A-Z][A-Z0-9_]{0,63}), exhaust_budget:<resource> (1-64 of [a-z0-9._-]), reorder:<window> \
                         (1-1024), kill_process, drop_connection, withhold_destination or crash.",
                    ),
                );
                props.insert(
                    "trigger".to_owned(),
                    pattern_schema(
                        TRIGGER_PATTERN,
                        "When it fires (--fault-trigger), one word: always, nth:<n> (1-1000000), \
                         probability:<p>:<seed> (p a decimal above 0 and at most 1 with up to 6 fraction digits, seed \
                         a decimal from 0 to 18446744073709551615) or after:<ms> (1-3600000).",
                    ),
                );
                props.insert(
                    "max_hits".to_owned(),
                    json!({
                        "type": "integer",
                        "minimum": FAULT_MAX_HITS.start(),
                        "maximum": FAULT_MAX_HITS.end(),
                        "description": "The fault ends after this many hits (--fault-max-hits), 1 to 1000000.",
                    }),
                );
                props.insert(
                    "expires_ms".to_owned(),
                    json!({
                        "type": "integer",
                        "minimum": FAULT_EXPIRES_MS.start(),
                        "maximum": FAULT_EXPIRES_MS.end(),
                        "description": "The fault ends this many milliseconds after it is armed (--fault-expires), 1 \
                                        to 3600000.",
                    }),
                );
                props.insert(
                    "cleanup".to_owned(),
                    json!({
                        "type": "string",
                        "enum": CLEANUPS,
                        "description": "When the console disarms it (--fault-cleanup): auto or on_session_stop; absent \
                                        leaves the console's default, auto.",
                    }),
                );
                &[
                    "session_id",
                    "failpoint",
                    "card",
                    "service",
                    "action",
                    "trigger",
                    "max_hits",
                    "expires_ms",
                ]
            }
        };
        let (read_only, destructive, idempotent) = match self.effect {
            Effect::Read => (true, false, true),
            Effect::Create | Effect::Record => (false, false, false),
            Effect::RecordOnce | Effect::Activate => (false, false, true),
            Effect::Stop => (false, true, true),
            Effect::Arm | Effect::Replace => (false, true, false),
        };
        json!({
            "name": self.name,
            "description": self.description,
            "inputSchema": {
                "type": "object",
                "properties": props,
                "required": required,
                "additionalProperties": false,
            },
            "annotations": {
                "readOnlyHint": read_only,
                "destructiveHint": destructive,
                "idempotentHint": idempotent,
                "openWorldHint": false,
            },
        })
    }

    /// Validates `args` against this tool's schema and builds the child's argv; `wait_s` comes back too, so the
    /// caller can extend the child's deadline by it.
    ///
    /// # Errors
    /// A fixed message (never echoing a value) for a bad argument; nothing runs.
    pub(crate) fn argv(
        &self,
        args: Option<&Value>,
    ) -> Result<(Vec<String>, Option<u64>), &'static str> {
        let empty = Map::new();
        let args = match args {
            None | Some(Value::Null) => &empty,
            Some(Value::Object(m)) => m,
            Some(_) => return Err("arguments must be an object"),
        };
        let allowed = self.args.allowed();
        if args.keys().any(|k| !allowed.contains(&k.as_str())) {
            return Err(
                "unknown argument: this tool takes only the properties its inputSchema lists",
            );
        }
        let profile = match args.get("profile") {
            None => None,
            Some(Value::String(p)) if valid_profile(p) => Some(p.clone()),
            Some(_) => return Err("profile must match ^[a-z0-9][a-z0-9_-]{0,31}$"),
        };
        // `--output json` and `--profile` go before the verb's words, as nv-stxctl's profile layer reads them
        let mut argv = vec!["--output".to_owned(), "json".to_owned()];
        if let Some(p) = profile {
            argv.push("--profile".to_owned());
            argv.push(p);
        }
        argv.extend(self.words.iter().map(|w| (*w).to_owned()));
        let mut wait = None;
        match self.args {
            Args::Bare => {}
            Args::Operation => {
                match args.get("op_id") {
                    Some(Value::String(id)) if valid_id("op_", id) => argv.push(id.clone()),
                    Some(_) => {
                        return Err(
                            "op_id must be the canonical op_ text form (op_ and 26 base32 digits)",
                        );
                    }
                    None => return Err("op_id is required"),
                }
                match args.get("wait_s") {
                    None => {}
                    Some(v) => match v.as_u64() {
                        Some(n) if (1..=MAX_WAIT_S).contains(&n) => {
                            // one token, last, so the CLI's option reader never takes another word as its value
                            argv.push(format!("--wait={n}"));
                            wait = Some(n);
                        }
                        _ => return Err("wait_s must be an integer from 1 to 3600"),
                    },
                }
            }
            Args::Session => argv.push(session_arg(args)?.to_owned()),
            Args::SessionSeq => {
                let ds = session_arg(args)?;
                let seq = seq_arg(args.get("seq"))
                    .ok_or("seq must be an integer from 1 to 4294967295")?
                    .ok_or("seq is required")?;
                // decimal digits without a leading zero: the CLI's `seq` text form, never an option
                argv.extend([ds.to_owned(), seq.to_string()]);
            }
            Args::SessionDigest => {
                let ds = session_arg(args)?;
                let d = string_arg(
                    args,
                    "artifact_digest",
                    valid_digest,
                    "artifact_digest must be sha256: and 64 lowercase hex digits",
                )?
                .ok_or("artifact_digest is required")?;
                argv.extend([ds.to_owned(), d.to_owned()]);
            }
            Args::Create => create_argv(args, &mut argv)?,
            Args::OsReport => os_report_argv(args, &mut argv)?,
            Args::SessionCard => {
                let ds = session_arg(args)?;
                let card = card_arg(args)?;
                argv.extend([ds.to_owned(), card.to_owned()]);
            }
            Args::ArtifactRecord => artifact_record_argv(args, &mut argv)?,
            Args::BundleCreate => bundle_create_argv(args, &mut argv)?,
            Args::CoreBootstrapRecord => core_bootstrap_record_argv(args, &mut argv)?,
            Args::BuildRequest => build_request_argv(args, &mut argv)?,
            Args::RunSubmit => run_submit_argv(args, &mut argv)?,
            Args::FaultCreate => fault_create_argv(args, &mut argv)?,
        }
        Ok((argv, wait))
    }
}

/// The `session_id` every session tool takes: the canonical `ds_` text form. It has no `/`, `.` or `-`, so it can
/// neither reshape `/dev/v1/sessions/{ds}/…` nor be an option.
fn session_arg(args: &Map<String, Value>) -> Result<&str, &'static str> {
    string_arg(
        args,
        "session_id",
        |s| valid_id("ds_", s),
        "session_id must be the canonical ds_ text form (ds_ and 26 base32 digits)",
    )?
    .ok_or("session_id is required")
}

/// The string at `key`: `None` when absent, the fixed `bad` message when it is not a string passing `ok`.
fn string_arg<'a>(
    args: &'a Map<String, Value>,
    key: &str,
    ok: fn(&str) -> bool,
    bad: &'static str,
) -> Result<Option<&'a str>, &'static str> {
    match args.get(key) {
        None => Ok(None),
        Some(Value::String(s)) if ok(s) => Ok(Some(s.as_str())),
        Some(_) => Err(bad),
    }
}

/// A record sequence number: `Some(None)` when absent, `None` when it is not an integer from 1 to `u32::MAX` (so a
/// float, a string, 0 or a negative number never passes).
fn seq_arg(v: Option<&Value>) -> Option<Option<u32>> {
    match v {
        None => Some(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n >= 1)
            .map(Some),
    }
}

/// The one canonical `ArtifactDigest` text form: `sha256:` and 64 lowercase hex.
fn valid_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(valid_hex64)
}

/// 64 lowercase hex digits (a SHA-256).
fn valid_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A Cargo package (the console's `valid_package`): 1-64 of `[A-Za-z0-9_-]`, a letter first, so never `-` first.
fn valid_package(s: &str) -> bool {
    (1..=MAX_PACKAGE_LEN).contains(&s.len())
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// An OpenSSH SHA-256 host key fingerprint (the console's `valid_host_key_fingerprint`).
fn valid_host_key(s: &str) -> bool {
    s.strip_prefix("SHA256:").is_some_and(|b| {
        b.len() == HOST_KEY_B64_LEN
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// A login name (the console's `valid_account`): 1-32 of `[a-z0-9_-]`, a lowercase letter or `_` first.
fn valid_account(s: &str) -> bool {
    (1..=MAX_ACCOUNT_LEN).contains(&s.len())
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Whether `items` holds a repeat (the console refuses a repeated card, digest or trust anchor).
fn has_repeat(items: &[&str]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(i, x)| items[..i].contains(x))
}

/// Checks `console dev artifacts record`'s arguments to the CLI's forms (the target and ABI narrowed so they never
/// start with `-`) and appends `<ds> --artifact-digest <d> --package <p> --artifact-target <t> --abi <a>
/// [--source-digest <hex>] [--symbol-digest <hex>] [--build-seq <n>]`, each option's value as the one word after it.
fn artifact_record_argv(
    args: &Map<String, Value>,
    argv: &mut Vec<String>,
) -> Result<(), &'static str> {
    let ds = session_arg(args)?;
    let digest = string_arg(
        args,
        "artifact_digest",
        valid_digest,
        "artifact_digest must be sha256: and 64 lowercase hex digits",
    )?
    .ok_or("artifact_digest is required")?;
    let package = string_arg(
        args,
        "package",
        valid_package,
        "package must be 1-64 of [A-Za-z0-9_-], a letter first",
    )?
    .ok_or("package is required")?;
    let target = string_arg(
        args,
        "target",
        valid_name,
        "target must be 1-64 of [a-z0-9._-], not starting with -",
    )?
    .ok_or("target is required")?;
    let abi = string_arg(
        args,
        "abi",
        valid_name,
        "abi must be 1-64 of [a-z0-9._-], not starting with -",
    )?
    .ok_or("abi is required")?;
    let source = string_arg(
        args,
        "source_digest",
        valid_hex64,
        "source_digest must be 64 lowercase hex digits",
    )?;
    let symbol = string_arg(
        args,
        "symbol_digest",
        valid_hex64,
        "symbol_digest must be 64 lowercase hex digits",
    )?;
    let build_seq = seq_arg(args.get("build_seq"))
        .ok_or("build_seq must be an integer from 1 to 4294967295")?;
    argv.push(ds.to_owned());
    argv.extend(["--artifact-digest".to_owned(), digest.to_owned()]);
    argv.extend(["--package".to_owned(), package.to_owned()]);
    argv.extend(["--artifact-target".to_owned(), target.to_owned()]);
    argv.extend(["--abi".to_owned(), abi.to_owned()]);
    if let Some(s) = source {
        argv.extend(["--source-digest".to_owned(), s.to_owned()]);
    }
    if let Some(s) = symbol {
        argv.extend(["--symbol-digest".to_owned(), s.to_owned()]);
    }
    if let Some(n) = build_seq {
        argv.extend(["--build-seq".to_owned(), n.to_string()]);
    }
    Ok(())
}

/// Checks `console dev bundles create`'s arguments to the CLI's bounds (the label narrowed so it never starts with `-`)
/// and appends `<ds> --bundle-label <l> [--bundle-card <nd>]… [--bundle-artifact <d>]…`.
fn bundle_create_argv(
    args: &Map<String, Value>,
    argv: &mut Vec<String>,
) -> Result<(), &'static str> {
    let ds = session_arg(args)?;
    let label = string_arg(
        args,
        "label",
        valid_name,
        "label must be 1-64 of [a-z0-9._-], not starting with -",
    )?
    .ok_or("label is required")?;
    // absent leaves the console's default, every card of the session; present names 1 to 16
    let cards = match args.get("cards") {
        None => None,
        v => Some(
            strings(v, 1, MAX_BUNDLE_CARDS, |s| valid_id("nd_", s)).ok_or(
                "cards must be an array of 1 to 16 node IDs in the canonical nd_ text form",
            )?,
        ),
    };
    if cards.as_deref().is_some_and(has_repeat) {
        return Err("cards must be distinct");
    }
    let digests = match args.get("artifact_digests") {
        None => Vec::new(),
        v => strings(v, 0, MAX_BUNDLE_ARTIFACTS, valid_digest).ok_or(
            "artifact_digests must be an array of at most 256 digests, each sha256: and 64 lowercase hex digits",
        )?,
    };
    if has_repeat(&digests) {
        return Err("artifact_digests must be distinct");
    }
    // the CLI's own body check: the body it would send must fit the console's 16 KiB request bound
    let mut body = Map::new();
    body.insert("label".to_owned(), json!(label));
    if let Some(c) = &cards {
        body.insert("cards".to_owned(), json!(c));
    }
    body.insert("artifact_digests".to_owned(), json!(digests));
    if Value::Object(body).to_string().len() > MAX_CONSOLE_BODY {
        return Err(
            "the request body would exceed the console's 16 KiB bound: name fewer artifact_digests",
        );
    }
    argv.push(ds.to_owned());
    argv.extend(["--bundle-label".to_owned(), label.to_owned()]);
    for c in cards.unwrap_or_default() {
        argv.extend(["--bundle-card".to_owned(), c.to_owned()]);
    }
    for d in digests {
        argv.extend(["--bundle-artifact".to_owned(), d.to_owned()]);
    }
    Ok(())
}

/// Checks `console dev core-bootstraps record`'s arguments to the CLI's forms (the trust anchors narrowed so they never
/// start with `-`) and appends `<ds> --host-key <fp> --bootstrap-account <a> --bootstrap-artifact <d> --verification
/// <v> [--trust-anchor <t>]…`. No argument is a credential: the record never holds one.
fn core_bootstrap_record_argv(
    args: &Map<String, Value>,
    argv: &mut Vec<String>,
) -> Result<(), &'static str> {
    let ds = session_arg(args)?;
    let host_key = string_arg(
        args,
        "host_key_fingerprint",
        valid_host_key,
        "host_key_fingerprint must be SHA256: and 43 unpadded base64 characters",
    )?
    .ok_or("host_key_fingerprint is required")?;
    let account = string_arg(
        args,
        "account",
        valid_account,
        "account must be 1-32 of [a-z0-9_-], a lowercase letter or _ first",
    )?
    .ok_or("account is required")?;
    let digest = string_arg(
        args,
        "artifact_digest",
        valid_digest,
        "artifact_digest must be sha256: and 64 lowercase hex digits",
    )?
    .ok_or("artifact_digest is required")?;
    let verification = match args.get("verification") {
        Some(Value::String(v)) => VERIFICATIONS
            .into_iter()
            .find(|k| *k == v.as_str())
            .ok_or("verification must be verified or not_required_development")?,
        Some(_) => return Err("verification must be verified or not_required_development"),
        None => return Err("verification is required"),
    };
    let anchors = match args.get("trust_anchors") {
        None => Vec::new(),
        v => strings(v, 0, MAX_TRUST_ANCHORS, valid_name).ok_or(
            "trust_anchors must be an array of at most 8 names, each 1-64 of [a-z0-9._-], not starting with -",
        )?,
    };
    if has_repeat(&anchors) {
        return Err("trust_anchors must be distinct");
    }
    // a signed core names the trust anchors it was verified against, a development core none
    if verification == VERIFIED && anchors.is_empty() {
        return Err("verification verified needs 1 to 8 trust_anchors");
    }
    if verification != VERIFIED && !anchors.is_empty() {
        return Err("verification not_required_development takes no trust_anchors");
    }
    argv.push(ds.to_owned());
    argv.extend(["--host-key".to_owned(), host_key.to_owned()]);
    argv.extend(["--bootstrap-account".to_owned(), account.to_owned()]);
    argv.extend(["--bootstrap-artifact".to_owned(), digest.to_owned()]);
    argv.extend(["--verification".to_owned(), verification.to_owned()]);
    for t in anchors {
        argv.extend(["--trust-anchor".to_owned(), t.to_owned()]);
    }
    Ok(())
}

/// Checks `console dev builds request`'s arguments to the CLI's forms and appends `<ds> --build-package <p>
/// --build-profile <dev|release>`.
fn build_request_argv(
    args: &Map<String, Value>,
    argv: &mut Vec<String>,
) -> Result<(), &'static str> {
    let ds = session_arg(args)?;
    let package = string_arg(
        args,
        "package",
        valid_package,
        "package must be 1-64 of [A-Za-z0-9_-], a letter first",
    )?
    .ok_or("package is required")?;
    let profile = match args.get("build_profile") {
        Some(Value::String(p)) => BUILD_PROFILES
            .into_iter()
            .find(|k| *k == p.as_str())
            .ok_or("build_profile must be dev or release")?,
        Some(_) => return Err("build_profile must be dev or release"),
        None => return Err("build_profile is required"),
    };
    argv.push(ds.to_owned());
    argv.extend(["--build-package".to_owned(), package.to_owned()]);
    argv.extend(["--build-profile".to_owned(), profile.to_owned()]);
    Ok(())
}

/// Checks `console dev runs submit`'s arguments to the CLI's forms and appends `<ds> --scenario <s> --seed <n>
/// [--run-card <nd>]… [--heartbeat <h>] [--heartbeat-timeout <n>] [--run-cap <n>]`, each option's value as the one word
/// after it. The seed is a JSON integer, never a float or a string, and goes out as plain decimal digits.
fn run_submit_argv(args: &Map<String, Value>, argv: &mut Vec<String>) -> Result<(), &'static str> {
    let ds = session_arg(args)?;
    let scenario = string_arg(
        args,
        "scenario",
        valid_scenario,
        "scenario must be <code>/<name>: 1-128 of [a-z0-9._/-] with exactly one /, neither part empty nor starting \
         with . or -",
    )?
    .ok_or("scenario is required")?;
    let seed = match args.get("seed") {
        Some(v) => v
            .as_u64()
            .ok_or("seed must be an integer from 0 to 18446744073709551615")?,
        None => return Err("seed is required"),
    };
    // absent leaves the console's default, every card of the session; present names 1 to 16
    let cards = match args.get("cards") {
        None => Vec::new(),
        v => strings(v, 1, MAX_RUN_CARDS, |s| valid_id("nd_", s))
            .ok_or("cards must be an array of 1 to 16 node IDs in the canonical nd_ text form")?,
    };
    if has_repeat(&cards) {
        return Err("cards must be distinct");
    }
    let heartbeat = match args.get("heartbeat") {
        None => None,
        Some(Value::String(h)) => Some(
            HEARTBEATS
                .into_iter()
                .find(|k| *k == h.as_str())
                .ok_or("heartbeat must be driver or session")?,
        ),
        Some(_) => return Err("heartbeat must be driver or session"),
    };
    let timeout = run_seconds(
        args.get("heartbeat_timeout_s"),
        "heartbeat_timeout_s must be an integer from 1 to 1800",
    )?;
    let cap = run_seconds(
        args.get("run_cap_s"),
        "run_cap_s must be an integer from 1 to 1800",
    )?;
    argv.push(ds.to_owned());
    argv.extend(["--scenario".to_owned(), scenario.to_owned()]);
    argv.extend(["--seed".to_owned(), seed.to_string()]);
    for c in cards {
        argv.extend(["--run-card".to_owned(), c.to_owned()]);
    }
    if let Some(h) = heartbeat {
        argv.extend(["--heartbeat".to_owned(), h.to_owned()]);
    }
    if let Some(n) = timeout {
        argv.extend(["--heartbeat-timeout".to_owned(), n.to_string()]);
    }
    if let Some(n) = cap {
        argv.extend(["--run-cap".to_owned(), n.to_string()]);
    }
    Ok(())
}

/// An optional run duration: `None` when absent, the fixed `bad` message unless it is an integer from 1 to 1800.
fn run_seconds(v: Option<&Value>, bad: &'static str) -> Result<Option<u64>, &'static str> {
    match v {
        None => Ok(None),
        Some(v) => v
            .as_u64()
            .filter(|n| (1..=MAX_RUN_SECONDS).contains(n))
            .map(Some)
            .ok_or(bad),
    }
}

/// A scenario path (the console's and the CLI's `valid_scenario`): `<code>/<name>`, 1-128 bytes of `[a-z0-9._/-]` with
/// exactly one `/`, neither part empty nor starting with `-` or `.`, so the path never starts with `-`.
fn valid_scenario(s: &str) -> bool {
    let part = |p: &str| {
        p.bytes().next().is_some_and(|b| !matches!(b, b'-' | b'.'))
            && p.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
    };
    (1..=MAX_SCENARIO_LEN).contains(&s.len())
        && s.split_once('/')
            .is_some_and(|(code, name)| part(code) && part(name))
}

/// Checks `console dev faults create`'s arguments to the CLI's forms (its `create`, which applies the console's
/// `valid_failpoint`, `valid_service`, `valid_instance`, `valid_error_code`, `valid_probability` and `FAULT_*` bounds)
/// and appends `<ds> --failpoint <f> --fault-card <nd> --fault-service <s> [--fault-instance <i>] --fault-action <a>
/// --fault-trigger <t> --fault-max-hits <n> --fault-expires <ms> [--fault-cleanup <c>]`, each option's value as the one
/// word after it. The CLI builds the same `FaultRequest` body from them; the integers are JSON integers, never floats
/// or strings, and go out as plain decimal digits.
fn fault_create_argv(
    args: &Map<String, Value>,
    argv: &mut Vec<String>,
) -> Result<(), &'static str> {
    let ds = session_arg(args)?;
    let failpoint = string_arg(
        args,
        "failpoint",
        valid_failpoint,
        "failpoint must be <domain>.<step>.<point>: three parts of 1-64 [a-z0-9_], each starting with a letter, \
         1-128 bytes in all",
    )?
    .ok_or("failpoint is required")?;
    let card = string_arg(
        args,
        "card",
        |s| valid_id("nd_", s),
        "card must be the canonical nd_ text form (nd_ and 26 base32 digits)",
    )?
    .ok_or("card is required")?;
    let service = string_arg(
        args,
        "service",
        valid_service,
        "service must be 1-64 of [a-z0-9._@-], starting with a letter",
    )?
    .ok_or("service is required")?;
    let instance = string_arg(
        args,
        "instance",
        |s| !s.starts_with('-') && valid_instance(s),
        "instance must be 1-64 of [a-z0-9._-], not starting with -",
    )?;
    let action = string_arg(
        args,
        "action",
        valid_action,
        "action must be delay:<1-60000>, error:<CODE>, exhaust_budget:<resource>, reorder:<1-1024>, kill_process, \
         drop_connection, withhold_destination or crash",
    )?
    .ok_or("action is required")?;
    let trigger = string_arg(
        args,
        "trigger",
        valid_trigger,
        "trigger must be always, nth:<1-1000000>, probability:<p>:<seed> (p above 0 and at most 1 with up to 6 \
         fraction digits, seed a decimal u64) or after:<1-3600000>",
    )?
    .ok_or("trigger is required")?;
    let max_hits = fault_u32(
        args.get("max_hits"),
        &FAULT_MAX_HITS,
        "max_hits must be an integer from 1 to 1000000",
    )?
    .ok_or("max_hits is required")?;
    let expires = fault_u32(
        args.get("expires_ms"),
        &FAULT_EXPIRES_MS,
        "expires_ms must be an integer from 1 to 3600000",
    )?
    .ok_or("expires_ms is required")?;
    let cleanup = match args.get("cleanup") {
        None => None,
        Some(Value::String(c)) => Some(
            CLEANUPS
                .into_iter()
                .find(|k| *k == c.as_str())
                .ok_or("cleanup must be auto or on_session_stop")?,
        ),
        Some(_) => return Err("cleanup must be auto or on_session_stop"),
    };
    argv.push(ds.to_owned());
    argv.extend(["--failpoint".to_owned(), failpoint.to_owned()]);
    argv.extend(["--fault-card".to_owned(), card.to_owned()]);
    argv.extend(["--fault-service".to_owned(), service.to_owned()]);
    if let Some(i) = instance {
        argv.extend(["--fault-instance".to_owned(), i.to_owned()]);
    }
    argv.extend(["--fault-action".to_owned(), action.to_owned()]);
    argv.extend(["--fault-trigger".to_owned(), trigger.to_owned()]);
    argv.extend(["--fault-max-hits".to_owned(), max_hits.to_string()]);
    argv.extend(["--fault-expires".to_owned(), expires.to_string()]);
    if let Some(c) = cleanup {
        argv.extend(["--fault-cleanup".to_owned(), c.to_owned()]);
    }
    Ok(())
}

/// An integer fault bound: `None` when absent, the fixed `bad` message unless it is a JSON integer within `range`.
fn fault_u32(
    v: Option<&Value>,
    range: &std::ops::RangeInclusive<u32>,
    bad: &'static str,
) -> Result<Option<u32>, &'static str> {
    match v {
        None => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| range.contains(n))
            .map(Some)
            .ok_or(bad),
    }
}

/// The console's and the CLI's `valid_failpoint`: three dot-separated parts, each 1-64 bytes of `[a-z0-9_]` starting
/// with a letter, 1-128 bytes in all.
fn valid_failpoint(s: &str) -> bool {
    let part = |p: &str| {
        (1..=MAX_FAILPOINT_PART_LEN).contains(&p.len())
            && p.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    let mut parts = s.split('.');
    (1..=MAX_FAILPOINT_LEN).contains(&s.len())
        && matches!(
            (parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), Some(c), None) if part(a) && part(b) && part(c)
        )
}

/// The console's `fault_name`: 1-64 bytes, the first passing `first` and every byte `rest`.
fn fault_name(s: &str, first: impl Fn(u8) -> bool, rest: impl Fn(u8) -> bool) -> bool {
    (1..=MAX_FAULT_NAME_LEN).contains(&s.len())
        && s.bytes().next().is_some_and(first)
        && s.bytes().all(rest)
}

/// `[a-z0-9._-]`.
fn fault_name_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
}

/// The console's `valid_service`: 1-64 bytes of `[a-z0-9._@-]` starting with a letter.
fn valid_service(s: &str) -> bool {
    fault_name(
        s,
        |b| b.is_ascii_lowercase(),
        |b| fault_name_byte(b) || b == b'@',
    )
}

/// The console's `valid_instance` (also an `exhaust_budget` resource): 1-64 bytes of `[a-z0-9._-]`.
fn valid_instance(s: &str) -> bool {
    fault_name(s, fault_name_byte, fault_name_byte)
}

/// The console's `valid_error_code`: `[A-Z][A-Z0-9_]{0,63}`.
fn valid_error_code(s: &str) -> bool {
    fault_name(
        s,
        |b| b.is_ascii_uppercase(),
        |b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_',
    )
}

/// The console's `valid_probability`: `^(0(\.[0-9]{1,6})?|1(\.0{1,6})?)$` and strictly above 0.
fn valid_probability(p: &str) -> bool {
    let (int, frac) = match p.split_once('.') {
        None => (p, None),
        Some((i, f)) => (i, Some(f)),
    };
    let digits = |f: &str| {
        (1..=MAX_P_FRACTION_DIGITS).contains(&f.len()) && f.bytes().all(|b| b.is_ascii_digit())
    };
    match (int, frac) {
        ("0", Some(f)) => digits(f) && f.bytes().any(|b| b != b'0'),
        ("1", None) => true,
        ("1", Some(f)) => digits(f) && f.bytes().all(|b| b == b'0'),
        _ => false,
    }
}

/// A canonical decimal: digits only, no sign, no leading zero unless it is `0` itself.
fn canonical_decimal(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

/// A canonical decimal `u32` within `range` (the CLI's `bounded`).
fn bounded(s: &str, range: &std::ops::RangeInclusive<u32>) -> bool {
    canonical_decimal(s) && s.parse::<u32>().is_ok_and(|n| range.contains(&n))
}

/// The CLI's `--fault-action` word: `delay:<ms>`, `error:<CODE>`, `exhaust_budget:<resource>`, `reorder:<window>` or a
/// bare `kill_process`, `drop_connection`, `withhold_destination` or `crash`. None starts with `-`.
fn valid_action(w: &str) -> bool {
    match w.split_once(':') {
        None => matches!(
            w,
            "kill_process" | "drop_connection" | "withhold_destination" | "crash"
        ),
        Some(("delay", ms)) => bounded(ms, &FAULT_DELAY_MS),
        Some(("error", code)) => valid_error_code(code),
        Some(("exhaust_budget", r)) => valid_instance(r),
        Some(("reorder", window)) => bounded(window, &FAULT_REORDER_WINDOW),
        Some(_) => false,
    }
}

/// The CLI's `--fault-trigger` word: `always`, `nth:<n>`, `probability:<p>:<seed>` (the seed a canonical decimal `u64`)
/// or `after:<ms>`. None starts with `-`.
fn valid_trigger(w: &str) -> bool {
    match w.split_once(':') {
        None => w == "always",
        Some(("nth", n)) => bounded(n, &FAULT_NTH),
        Some(("probability", rest)) => rest.split_once(':').is_some_and(|(p, seed)| {
            valid_probability(p) && canonical_decimal(seed) && seed.parse::<u64>().is_ok()
        }),
        Some(("after", ms)) => bounded(ms, &FAULT_AFTER_MS),
        Some(_) => false,
    }
}

/// The required `card`: the canonical `nd_` text form, which can neither reshape a path nor be an option.
fn card_arg(args: &Map<String, Value>) -> Result<&str, &'static str> {
    match args.get("card") {
        Some(Value::String(id)) if valid_id("nd_", id) => Ok(id.as_str()),
        Some(_) => Err("card must be the canonical nd_ text form (nd_ and 26 base32 digits)"),
        None => Err("card is required"),
    }
}

/// Checks `console dev os-actions report`'s arguments to the CLI's forms (the unit narrowed so it never starts with
/// `-`) and appends `<ds> --card <nd> --action <a> --unit <u>`, each option's value as the one word after it.
fn os_report_argv(args: &Map<String, Value>, argv: &mut Vec<String>) -> Result<(), &'static str> {
    let ds = session_arg(args)?;
    let card = card_arg(args)?;
    let action = match args.get("action") {
        Some(Value::String(a)) => OS_ACTIONS
            .into_iter()
            .find(|k| *k == a.as_str())
            .ok_or("action must be inspect or restart")?,
        Some(_) => return Err("action must be inspect or restart"),
        None => return Err("action is required"),
    };
    let unit = match args.get("unit") {
        Some(Value::String(u)) if valid_unit(u) => u.as_str(),
        Some(_) => {
            return Err(
                "unit must be 1-256 of ASCII letters, digits and : _ . @ \\ -, not starting with -",
            );
        }
        None => return Err("unit is required"),
    };
    argv.push(ds.to_owned());
    argv.extend(["--card".to_owned(), card.to_owned()]);
    argv.extend(["--action".to_owned(), action.to_owned()]);
    argv.extend(["--unit".to_owned(), unit.to_owned()]);
    Ok(())
}

/// A systemd unit: the console's and the CLI's `valid_unit` (1-256 bytes of ASCII letters, digits and `:` `_` `.` `@`
/// `\` `-`, the `\` for systemd's `\x2d` escapes), narrowed so it never starts with `-`.
fn valid_unit(s: &str) -> bool {
    (1..=MAX_UNIT_LEN).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'\\' | b'-')
        })
}

/// The strings of an array argument of `min..=max` items, each passing `ok`.
fn strings(v: Option<&Value>, min: usize, max: usize, ok: fn(&str) -> bool) -> Option<Vec<&str>> {
    let Some(Value::Array(a)) = v else {
        return None;
    };
    if !(min..=max).contains(&a.len()) {
        return None;
    }
    a.iter()
        .map(|x| x.as_str().filter(|s| ok(s)))
        .collect::<Option<Vec<&str>>>()
}

/// Checks `console dev sessions create`'s arguments to the CLI's bounds and appends its options, each option's value
/// as the one word after it (the form nv-stxctl's option scan reads).
fn create_argv(args: &Map<String, Value>, argv: &mut Vec<String>) -> Result<(), &'static str> {
    let cards = strings(args.get("cards"), 1, MAX_CARDS, |s| valid_id("nd_", s))
        .ok_or("cards must be an array of 1 to 16 node IDs in the canonical nd_ text form")?;
    // the canonical text form is unique per ID, so equal text is the same card
    if has_repeat(&cards) {
        return Err("cards must be distinct");
    }
    let workspace = match args.get("workspace") {
        Some(Value::String(w)) if valid_name(w) => w.as_str(),
        _ => return Err("workspace must be 1-64 of [a-z0-9._-], not starting with -"),
    };
    let operations = strings(args.get("operations"), 1, MAX_OPERATIONS, valid_name).ok_or(
        "operations must be an array of 1 to 64 names, each 1-64 of [a-z0-9._-], not starting with -",
    )?;
    let endpoints = match args.get("endpoints") {
        None => Vec::new(),
        v => strings(v, 0, MAX_ENDPOINTS, valid_endpoint).ok_or(
            "endpoints must be an array of at most 16 strings, each 1-256 graphic ASCII characters, not starting \
             with -",
        )?,
    };
    let ttl = match args.get("ttl_s") {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .filter(|n| (MIN_TTL_S..=MAX_TTL_S).contains(n))
                .ok_or("ttl_s must be an integer from 60 to 86400")?,
        ),
    };
    for c in cards {
        argv.extend(["--card".to_owned(), c.to_owned()]);
    }
    argv.extend(["--workspace".to_owned(), workspace.to_owned()]);
    // no name holds a comma, so the CLI's split on `,` gives back exactly these names
    argv.extend(["--operations".to_owned(), operations.join(",")]);
    for e in endpoints {
        argv.extend(["--endpoint-allow".to_owned(), e.to_owned()]);
    }
    if let Some(t) = ttl {
        argv.extend(["--ttl".to_owned(), t.to_string()]);
    }
    Ok(())
}

/// An `nv-stxctl` profile name: 1-32 bytes of `a-z`, `0-9`, and `_` or `-` after the first.
fn valid_profile(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes().enumerate().all(|(i, c)| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || (i > 0 && (c == b'_' || c == b'-'))
        })
}

/// A workspace or operation name: the CLI's 1-64 bytes of `[a-z0-9._-]`, narrowed so it never starts with `-`.
fn valid_name(s: &str) -> bool {
    (1..=MAX_NAME_LEN).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// An external test endpoint: the CLI's 1-256 bytes of graphic ASCII (no space or control), narrowed so it never
/// starts with `-`.
fn valid_endpoint(s: &str) -> bool {
    (1..=MAX_ENDPOINT_LEN).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_graphic())
}

/// The canonical text form of a SEAM-02 ID (per SEAM-02 §3.2): `prefix` (the kind's prefix and `_`), then 26 lowercase
/// Crockford base32 digits whose first is `0`-`7`, not all zero. The CLI parses it again; this check only keeps the
/// argv typed.
fn valid_id(prefix: &str, s: &str) -> bool {
    const ALPHABET: &[u8] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let Some(rest) = s.strip_prefix(prefix) else {
        return false;
    };
    let b = rest.as_bytes();
    b.len() == 26
        && b.iter().all(|c| ALPHABET.contains(c))
        && matches!(b[0], b'0'..=b'7')
        && b.iter().any(|c| *c != b'0')
}

#[cfg(test)]
mod tests;
