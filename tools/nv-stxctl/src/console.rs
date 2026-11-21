//! The console authority (WP-D1-14 slice 1; SEAM-17 §3.24.1 `--authority` and nv-stx3's S7-R8/R9 rulings of
//! 8 November 2026; SEAM-23 §3.23 and OD-CON-12 (a)): the workstation CLI against the console API.
//!
//! `nv-stxctl [--profile <name>] [--authority console] [--endpoint https://<host>[:<port>]] [--pin sha256:<hex>]
//! [--token-file <path>] [--output table|json] <command>`
//!
//! - `console devices list [--label <key>:<value>]... [--group gp_…]...`: `GET /v1/system/registered-devices`, the
//!   console's registry, per SEAM-23 §3.22 (filters `label` and `group`). Each `--label` is
//!   `label=<key>:<value>` and each `--group` is `group=gp_…` in the query, in argv order; the console ANDs them. Each
//!   filter is checked by the console's own rules before any connection (exit 2, nothing sent), and with no filter
//!   the request is the bare path.
//! - `console devices show <node_id>` (slice 3): `GET /v1/system/registered-devices/{node_id}`, one registered card; an
//!   unknown card is the console's concealed 404, exit 5.
//! - `console devices set <node_id> --if-match <rev> [--label k=v]... [--no-labels] [--group gp_…]... [--no-groups]
//!   [--actions a,b,…]`: `PATCH /v1/system/registered-devices/{node_id}`; each member given replaces that set whole
//!   ([`devices_set`]).
//! - `console devices desired-state get <node_id>` and `console devices desired-state put <node_id> --if-match <rev>
//!   --file <json>` (S2.1 task 5; SEAM-23 §3.15.2): `GET` and `PUT /v1/system/registered-devices/{node_id}/desired-state`,
//!   the card's desired state and its ETag `"r<revision>"`; the `PUT` replaces the whole document under `If-Match`
//!   ([`devices_desired`]). `console devices desired-state apply <node_id> --file <json> [--dry-run]
//!   [--idempotency-key <key>]` (S2.19 slice 13) is the declarative form: it reads first, sends nothing when the
//!   canonical documents are equal (`changed:false`), else one `PUT` under `If-Match` = the revision read and an
//!   `Idempotency-Key` (the caller's or generated, echoed); `--dry-run` prints the RFC 6902 diff with
//!   `"validated_by":"none"` (the console has no validate route) and writes nothing.
//! - `console devices revoke <node_id> [--reason <text>]` (slice 5; SEAM-23 §3.6.2, §3.23):
//!   `POST /v1/system/registered-devices/{node_id}/credentials/revoke` `{reason}`, and
//!   `console devices remove <node_id>` (§3.7.3): `DELETE /v1/system/registered-devices/{node_id}` with no body. Each
//!   ends the console's management of the card (a card is never unclaimed or reset by either, INV-CON-10, -11); a
//!   repeat answers the same device with nothing written. An unknown card is the concealed 404 (5); a lost answer is
//!   12.
//! - `console authorizations list [--user-code <code>]` (WP-D1-14 slice 2; SEAM-23 §3.4.3, §3.23):
//!   `GET /v1/system/device-authorizations?state=pending`, the cards waiting for approval, or `?user_code=<code>`, the
//!   one pending authorization a card displays.
//! - `console authorizations approve <user_code> --fingerprint nvfp1:… --request-nonce-sha256 <64 hex>
//!   [--actions <a,b,…>] [--reason <text>]` (SEAM-23 §3.23): finds the one pending authorization under the user code,
//!   then `POST /v1/system/device-authorizations/{dz}/approve` `{expected_fingerprint, expected_request_nonce_sha256,
//!   delegated_actions, reason}`. The console approves only when the fingerprint is the card's and the digest is the
//!   SHA-256 of the card's request nonce (§3.4.3; nv-stx3's ruling, 21 November 2026), both as the card's `console
//!   register` answer printed them (`fingerprint`, `request_nonce_sha256`), so a user code alone claims nothing
//!   (INV-CON-04). `--request-nonce-sha256` is required: without it, or with anything but 64 hex characters (sent
//!   lowercased), the command exits 2 with nothing sent. Without `--actions` the approval delegates the seam's default
//!   set for an enrolled card (§3.5.3, the PDK role's default: `standard` groups 1-6 plus `dev`, never `transfer`)
//!   narrowed to what the card requested, since the console takes only `delegated_actions ⊆ requested_actions`; the set
//!   sent is printed on stderr. A card that requested none of them is refused locally (exit 2, nothing approved): name
//!   the actions with `--actions`. With `--actions` exactly that list is sent. Every console is a PDK console until
//!   WP-D3-29 adds the production role, whose default omits `dev`.
//!   No pending authorization under the code is exit 5 (`not_found`) with nothing sent; a refusal (a
//!   read-only administrator's `AUZ_DENIED`, a wrong fingerprint or nonce digest, both `CON_FINGERPRINT_MISMATCH`)
//!   exits by its problem; a lost answer to the approve is 12 (`outcome_unknown`).
//! - `console authorizations deny <user_code> [--reason <text>]` (slice 4; SEAM-23 §3.4.3, §3.23): the same lookup, then
//!   `POST /v1/system/device-authorizations/{dz}/deny` `{reason}`; the card's redeem then fails
//!   (`CON_AUTHORIZATION_DENIED`). The same exits as approve: no pending authorization is 5 with nothing sent, a lost
//!   answer to the deny is 12.
//! - `console trust show` and `console trust set --file <policy.json> --if-match <generation> [--timestamp
//!   <envelope.dsse.json>]` (WP-D3-29 task 4, [`trust`]): `GET` and `PUT /v1/system/trust`, the console's package trust
//!   policy; `--timestamp` sends the trust-root-signed timestamp a changed `freshness` block needs.
//! - `console grants list` and `console grants show <eg_id>` (WP-D1-14; SEAM-23 §3.4.5):
//!   `GET /v1/system/enrollment-grants[/{eg}]`, the unattended enrollment grants' metadata (state, expiry, the allowed
//!   fingerprints and delegated actions; never the signed grant or its digest). Read-only; an unknown grant is the
//!   console's concealed 404, exit 5. The ID is checked as an `EnrollmentGrantId` before any connection.
//! - `console dev sessions create|list|show|readiness|capabilities|state|dumps list|dumps capture|processes|profiles start|
//!   start|stop|reset|reseed` (WP-D1-04, S2.11, [`dev_sessions`]): the PDK console's `/dev/v1/sessions`.
//! - `console groups …` (WP-D3-29 task 5): the console's device groups ([`groups`]).
//! - `console administrators create <login> --role <role> --password-file <path>|--password-ssm <name>` and
//!   `console administrators set-role <principal_id> <role>` (WP-D1-14, S2.14): the console's administrators
//!   ([`admins`]). The password comes only from a 0600 file the caller owns, read like the token file, or (S2.19 slice
//!   C19) from the profile's `ssm_helper` over a pipe; it is never on argv and never printed. A role is `console.admin` or `console.read-only`, checked before any connection; a lost
//!   answer to either write is 12.
//! - `console grants create --fingerprint nvfp1:… [--fingerprint …] [--actions <a,b,…>] --ttl <seconds> --out <path>`
//!   and `console grants revoke <eg_id> [--reason <text>]` (per SEAM-23 §3.4.5; [`grant_writes`]): mint an unattended
//!   enrollment grant, whose signed bytes go only to a new 0600 `--out` file, or revoke one.
//! - `console deploy <sha256:…> --targets <nd_…> [--action stage|core_upgrade|service_upgrade] [--idempotency-key
//!   <key>]` (`service_upgrade`: S1.10 slice 2, a cached native dependency through the card's S/service-upgrades), its
//!   plugin-installation actions `--action install [--instance <name>]` (no instance: a plugin, the card's plugin form),
//!   `--action update --instance <name>
//!   --expected-generation <n>` and `--action set_state --installation <in_…> --desired enabled|disabled --if-match
//!   <rev>` (WP-D1-14, S2.14), and `console jobs list|show <dj_…>|devices <dj_…>` (WP-D1-02 slice 1 and task 6; SEAM-23
//!   §3.18, §3.19, §3.23): a deployment job that stages one cached package on one card over its channel, upgrades its
//!   core, or installs, updates, enables or disables a plugin installation through the card's own routes, and its
//!   per-card rollout states ([`jobs`]).
//! - `console profile deploy --device <nd_…> --install <sha256:…>[=<instance>] [--install …] [--idempotency-key <key>]`
//!   and `console profile show <dj_…>` (WP-D1-02 task 8): a profile deployment, a pinned set of provider digests the
//!   console installs on one card in dependency order, one install job at a time, nothing auto-installed
//!   ([`profiles`]); `console profile list` reads them all.
//! - S2.19 plan slice 14 (the console routes the D6 (b) hand list lacked): `console me show` (`GET /v1/me`) and
//!   `console me login-credentials set --current-password-file <path> --new-password-file <path>`
//!   (`POST /v1/me/login-credentials`; both passwords only from 0600 files, or (S2.19 slice C19) their
//!   `--current-password-ssm` / `--new-password-ssm` twins, held in zeroizing buffers, [`me`]);
//!   `console audit lookup <rq_…>` (`GET /v1/system/audit?request_id=…`) and `console metrics`
//!   (`GET /v1/system/metrics`, the exposition byte for byte) ([`system`]); `console authorizations show <dz_…>`
//!   (`GET /v1/system/device-authorizations/{dz}`, one authorization by ID, `console:devices.approve`: an unknown one
//!   is the concealed 404, 5); `console packages uploads delete <pu_…>` (`DELETE
//!   /v1/system/plugin-packages/uploads/{pu}`, the caller's own open upload aborted; a lost answer is 12).
//! - `--pin` (or a console profile's `pin`) is `sha256:` and 64 lowercase hex digits: the SHA-256 of the console's
//!   TLS anchor certificate DER, the `ca_sha256` that `nv-stx-console pin` prints and a card registers (SEAM-23
//!   §3.4.1), never an SPKI hash. The connection is verified only by SEAM-13's `console_client_config`: TLS 1.3, the
//!   pinned anchor the only root (no OS trust store, no disabled verification), the leaf chaining to it, valid now and
//!   for the endpoint's host. A wrong pin fails the handshake before any request byte is written.
//! - The authority is fixed before any connection ([`crate::profile::parse`]): a console verb runs only at console
//!   authority and a node verb only at node authority; `--ca-file` (a node's `MK`) is refused here. With no profile,
//!   `--authority console --endpoint … --pin …` works on flags alone; without a pin there is no console connection.
//! - Tokens follow S7-R3: `--token-file`, else the profile's `<name>.token` in the state directory, read by
//!   [`crate::remote::load_bearer`] (a regular 0600 file the caller owns, never a link). An explicit `--endpoint` or
//!   `--pin` retargets, so the profile's token is not sent unless `--token-file` names one. A token is never on argv and
//!   never printed. `--token-ssm <name>` (S2.19 slice 2, [`crate::secrets`]) reads the token through the profile's
//!   `ssm_helper` instead, on the operator host only; it is refused with `--token-file` and at `login` and `logout`.
//! - `login --username <name> --password-file <path>|--password-ssm <name>|--password-prompt` and `logout` (WP-D1-14
//!   task 2; S2.19 slice 2 the sources): the node verbs' rules, run by
//!   [`crate::remote::login`] over this console's pinned connection ([`ConsoleWire`]): `POST /v1/auth/sessions` writes
//!   the access token to the token file (0600, atomic), and `DELETE /v1/auth/sessions/current` ends the session, after
//!   which the token file is removed whatever the answer. A password is never an argument.
//! - Output and exit codes are the node grammar's (SEAM-20 §3.26): 0 for a 2xx, a problem by its kind and effect, 13
//!   when no verified connection was made, 2 for usage.
//! - `console dev os-actions report|list <ds>` (WP-D1-04, [`dev_os_actions`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/os-actions` records.
//! - `console dev artifacts record|list|show <ds> …` (WP-D1-04, [`dev_artifacts`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/artifacts` records.
//! - `console dev bundles create|list|show|export|restore <ds> …` (WP-D1-04, S2.13, S2.19 slice 7; [`dev_bundles`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/bundles` reproduction-bundle records.
//! - `console dev checkpoints create|list|show|restore|export <ds> …`, `console dev explain request|job <ds> <id>` and
//!   `console dev traces|logs|events query <ds>` (S2.19 plan slice 7, [`dev_planned`]): the PDK console's planned
//!   `/dev/v1` rows, which it answers `unsupported_feature` (exit 9) until a slice serves them.
//! - `console dev core-bootstraps record|list|show <ds> …` (WP-D1-04, [`dev_core_bootstraps`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/core-bootstraps` records of `nv-stx-plugin core bootstrap`.
//! - `console dev deployments create|list|show <ds> …` (S2.6, [`dev_deployments`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/deployments`, a core upgrade or a plugin or provider install on one of the session's
//!   cards.
//! - `console dev builds request|list|show|cancel <ds> …` (WP-D1-04, [`dev_builds`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/builds` records, which the off-card runner moves on.
//! - `console dev runs submit|list|show|cancel <ds> …` (WP-D1-04, [`dev_runs`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/runs` scenario-run records, which the runner moves on.
//! - `console dev faults create|list|show|remove <ds> …` (S2.13, [`dev_faults`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/faults` records, which the console relays to the card's `dev.faults.arm` and `disarm`.

use std::io::Write;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_identity::node::NodeFingerprint;
use nv_stx_identity::tls::console::{ConsolePin, console_client_config};
use nv_stx_mgmt_api::health::get_request;
use nv_stx_mgmt_api::package::UploadClient;
use nv_stx_types::id::{DeviceAuthorizationId, DeviceGroupId, EnrollmentGrantId, PackageUploadId};

use crate::remote::login::{self, Wire};
use crate::remote::upload::{Link, run_over};
use crate::remote::{
    EXIT_INTERNAL, EXIT_USAGE, Failure, Output, OwnerCheck, exchange_over, output, parse_endpoint,
    problem_exit, transport_exit,
};

/// The console registry (SEAM-23 §3.13).
const REGISTERED_DEVICES_PATH: &str = "/v1/system/registered-devices";
/// The device authorizations (SEAM-23 §3.4.3).
const DEVICE_AUTHORIZATIONS_PATH: &str = "/v1/system/device-authorizations";
/// The unattended enrollment grants (SEAM-23 §3.4.5).
const ENROLLMENT_GRANTS_PATH: &str = "/v1/system/enrollment-grants";
/// The seam's default delegation for an enrolled card (SEAM-23 §3.5.3, the PDK-role default column): `standard` (groups
/// 1-6) plus `dev`, in code order; group 8 `transfer` is never in a default (OD-CON-14).
const DEFAULT_ACTIONS: [&str; 7] = [
    "observe",
    "packages",
    "installations",
    "core_upgrade",
    "node_config",
    "service_ops",
    "dev",
];
/// The approve `reason` when `--reason` is absent.
const DEFAULT_REASON: &str = "approved with nv-stxctl";
/// The revoke `reason` when `--reason` is absent.
const DEFAULT_REVOKE_REASON: &str = "revoked with nv-stxctl";
/// The deny `reason` when `--reason` is absent.
const DEFAULT_DENY_REASON: &str = "denied with nv-stxctl";
/// The console's package cache (SEAM-23 §3.16.4, §3.22).
const PACKAGE_CACHE_PATH: &str = "/v1/system/package-cache";
/// The `User-Agent`.
const USER_AGENT: &str = concat!("nv-stxctl/", env!("CARGO_PKG_VERSION"));
/// The refusal of a password given on argv to `console me login-credentials set` (the value is never shown).
const ME_PASSWORD_ARGUMENT: &str = "a password is never an argument (SEAM-17 §3.24.1): give \
     --current-password-file <path> and --new-password-file <path>, each a regular 0600 file you own (one line; one \
     trailing newline is stripped)";
/// The console's package upload sessions (SEAM-23 §3.22, SEAM-17 §3.14.2).
const UPLOADS_PATH: &str = nv_stx_mgmt_api::package::UPLOADS_PATH;

/// A console-authority command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConsoleCommand {
    /// `console devices list [--label k:v]... [--group gp_…]...`: `GET /v1/system/registered-devices[?…]`.
    DevicesList {
        /// The query items (`label=<key>:<value>`, `group=gp_…`), checked, in argv order; empty for no query.
        filters: Vec<String>,
    },
    /// `console devices show <node_id>`: `GET /v1/system/registered-devices/{node_id}`.
    DevicesShow(String),
    /// `console devices set <node_id> --if-match <rev> …` ([`devices_set`]).
    DevicesSet(devices_set::SetCommand),
    /// `console devices desired-state get|put …` ([`devices_desired`]).
    DevicesDesired(devices_desired::DesiredCommand),
    /// `console devices revoke <node_id> [--reason …]`: `POST …/{node_id}/credentials/revoke`.
    DevicesRevoke {
        /// The card's `nd_…` ID.
        node_id: String,
        /// The revocation's reason.
        reason: String,
    },
    /// `console devices remove <node_id>`: `DELETE …/{node_id}`.
    DevicesRemove(String),
    /// `console authorizations list [--user-code <code>]`.
    AuthorizationsList {
        /// The user code a card displays; `None` lists every pending authorization.
        user_code: Option<String>,
    },
    /// `console authorizations deny <user_code> [--reason …]`.
    AuthorizationsDeny {
        /// The user code the card displays.
        user_code: String,
        /// The denial's reason.
        reason: String,
    },
    /// `console packages upload <file.nvx> [--resume <upload_id>]`: the SEAM-17 §3.14.2 upload contract against the
    /// console's `S/plugin-packages/uploads` (SEAM-23 §3.22), the same flow as a node's `plugins upload`.
    PackagesUpload {
        /// The `.nvx` artifact.
        file: PathBuf,
        /// A session to resume (`pu_…`).
        resume: Option<String>,
    },
    /// `console packages import-dir <dir>` (WP-D3-26 task 2): an offline profile bundle staged into the console's
    /// package cache, its pins then the profile, each through `console packages upload`'s flow (`plugins import-dir`'s
    /// run).
    PackagesImportDir {
        /// The bundle directory.
        dir: PathBuf,
    },
    /// `console packages cache`: `GET /v1/system/package-cache`.
    PackagesCache,
    /// `console packages cache evict <sha256:hex>`: `DELETE /v1/system/package-cache/{digest}` ([`cache`]).
    PackagesCacheEvict(String),
    /// `console authorizations approve <user_code> --fingerprint nvfp1:… --request-nonce-sha256 <hex> [--actions …]
    /// [--reason …]`.
    AuthorizationsApprove {
        /// The user code the card displays.
        user_code: String,
        /// The card's fingerprint in its canonical display form.
        fingerprint: String,
        /// The SHA-256 of the card's request nonce, 64 lowercase hex characters (the card's `request_nonce_sha256`).
        request_nonce_sha256: String,
        /// The delegated actions, in the order given; `None` for the seam's default set ([`DEFAULT_ACTIONS`]).
        actions: Option<Vec<String>>,
        /// The approval's reason.
        reason: String,
    },
    /// `console dev os-actions …` (WP-D1-04; [`dev_os_actions`]).
    DevOsActions(dev_os_actions::DevOsActionsCommand),
    /// `console dev artifacts …` (WP-D1-04; [`dev_artifacts`]).
    DevArtifacts(dev_artifacts::DevArtifactsCommand),
    /// `console dev bundles …` (WP-D1-04; [`dev_bundles`]).
    DevBundles(dev_bundles::DevBundlesCommand),
    /// `console dev checkpoints|explain|traces|logs|events …`, the planned rows (S2.19 plan slice 7; [`dev_planned`]).
    DevPlanned(dev_planned::DevPlannedCommand),
    /// `console dev core-bootstraps …` (WP-D1-04; [`dev_core_bootstraps`]).
    DevCoreBootstraps(dev_core_bootstraps::DevCoreBootstrapsCommand),
    /// `console dev deployments …` (S2.6; [`dev_deployments`]).
    DevDeployments(dev_deployments::DevDeploymentsCommand),
    /// `console dev builds …` (WP-D1-04; [`dev_builds`]).
    DevBuilds(dev_builds::DevBuildsCommand),
    /// `console dev runs …` (WP-D1-04; [`dev_runs`]).
    DevRuns(dev_runs::DevRunsCommand),
    /// `console dev faults …` (WP-D1-04; [`dev_faults`]).
    DevFaults(dev_faults::DevFaultsCommand),
    /// `console groups …` (WP-D3-29 task 5; [`groups`]).
    Groups(groups::GroupsCommand),
    /// `console trust show|set` (WP-D3-29 task 4, [`trust`]).
    Trust(trust::TrustCommand),
    /// `console grants list`: `GET /v1/system/enrollment-grants`.
    GrantsList,
    /// `console grants show <eg_id>`: `GET /v1/system/enrollment-grants/{eg}`.
    GrantsShow(String),
    /// `console dev sessions …` (WP-D1-04; [`dev_sessions`]).
    DevSessions(dev_sessions::DevSessionsCommand),
    /// `login --username <name> --password-file <path>|--password-ssm <name>|--password-prompt` (WP-D1-14 task 2;
    /// S2.19 slice 2 the sources): `POST /v1/auth/sessions`; the access token goes to the token file.
    Login {
        /// The console administrator's login name.
        username: String,
        /// Where the password comes from; the prompt only when asked for (D2).
        password: login::PasswordSource,
    },
    /// `logout` (WP-D1-14 task 2): `DELETE /v1/auth/sessions/current`, then the token file is removed.
    Logout,
    /// `console administrators create|set-role …` (WP-D1-14; [`admins`]).
    Administrators(admins::AdministratorsCommand),
    /// `console grants create|revoke …` ([`grant_writes`]).
    Grants(grant_writes::GrantsCommand),
    /// `console deploy …` and `console jobs …` (WP-D1-02; [`jobs`]).
    Jobs(jobs::JobsCommand),
    /// `console profile deploy|show …` (WP-D1-02 task 8; [`profiles`]).
    Profile(profiles::ProfileCommand),
    /// `console sources …` (WP-D3-29 task 2; [`sources`]).
    Sources(sources::SourcesCommand),
    /// `console packages import …` (WP-D3-29 task 2 slice 2; [`import`]).
    PackagesImport(import::ImportCommand),
    /// `console operations show <op>` (WP-D3-29 task 2 slice 3a; [`operations`]).
    OperationsShow(String),
    /// `console me show|login-credentials set …` (S2.19 plan slice 14; [`me`]).
    Me(me::MeCommand),
    /// `console audit lookup <rq_…>` and `console metrics` (S2.19 plan slice 14; [`system`]).
    System(system::SystemCommand),
    /// `console authorizations show <dz_…>` (S2.19 plan slice 14): `GET /v1/system/device-authorizations/{dz}`.
    AuthorizationsShow(String),
    /// `console packages uploads delete <pu_…>` (S2.19 plan slice 14): `DELETE
    /// /v1/system/plugin-packages/uploads/{pu}`, an abandoned upload aborted (SEAM-23 INV-CON-22).
    PackagesUploadsDelete(String),
}

impl ConsoleCommand {
    /// Whether the command changes the console (a lost answer is then `outcome_unknown`, never "nothing done").
    fn mutation(&self) -> bool {
        matches!(
            self,
            Self::AuthorizationsApprove { .. }
                | Self::AuthorizationsDeny { .. }
                | Self::Trust(trust::TrustCommand::Set { .. })
                | Self::DevicesSet(_)
                | Self::DevicesDesired(devices_desired::DesiredCommand::Put { .. })
                | Self::DevicesDesired(devices_desired::DesiredCommand::Apply {
                    dry_run: false,
                    ..
                })
                | Self::DevicesRevoke { .. }
                | Self::DevicesRemove(_)
                | Self::PackagesUpload { .. }
                | Self::PackagesImportDir { .. }
                | Self::Jobs(jobs::JobsCommand::Deploy { .. })
                | Self::Profile(profiles::ProfileCommand::Deploy { .. })
                | Self::PackagesCacheEvict(_)
                | Self::PackagesUploadsDelete(_)
                | Self::Me(me::MeCommand::LoginCredentialsSet { .. })
        )
    }
}

/// A node ID argument: the canonical SEAM-02 `nd_…` text only, so it can never reshape the path.
fn node_id(s: &str) -> Result<String, String> {
    nv_stx_types::id::NodeId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a node ID (nd_…)"))
}

/// A user code: 1-16 of `[A-Za-z0-9-]` (the console normalises case and `-`, SEAM-23 §3.4.3), so it can never reshape
/// the query.
fn user_code(s: &str) -> Result<String, String> {
    ((1..=16).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .then(|| s.to_owned())
        .ok_or_else(|| "the user code is 1-16 letters, digits and `-`".to_owned())
}

/// `--request-nonce-sha256 <hex>`: exactly 64 hex digits, returned lowercase (the form the console compares).
fn nonce_digest(s: &str) -> Result<String, String> {
    (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| s.to_ascii_lowercase())
        .ok_or_else(|| {
            "--request-nonce-sha256 is the card's request_nonce_sha256: 64 hex characters"
                .to_owned()
        })
}

/// `--actions a,b,…`: each 1-64 of `[a-z0-9._-]`, the console's own rule (SEAM-23 §3.5.3 action names).
fn actions(s: &str) -> Result<Vec<String>, String> {
    s.split(',')
        .map(|a| {
            ((1..=64).contains(&a.len())
                && a.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                }))
            .then(|| a.to_owned())
            .ok_or_else(|| {
                "--actions is a comma-separated list of action names ([a-z0-9._-])".to_owned()
            })
        })
        .collect()
}

/// One `devices list` filter as its query item: `--label <key>:<value>` is `label=<key>:<value>` and `--group gp_…` is
/// `group=gp_…`, per SEAM-23 §3.22 (the registry's `label` and `group` filters) and §3.15.1 (`labels`, `groups`).
///
/// Each is held to the console's own rules (`services/nv-stx-console/src/api/enroll.rs` `devices`): a key is 1-63 of
/// `[a-z0-9._/-]`, a value 0-63 of `[A-Za-z0-9._-]`, and a group is a canonical `DeviceGroupId`. Those sets also make
/// query injection impossible: no `&`, `=`, `%`, `?`, `#`, `+`, space, control byte or other separator survives them
/// (the one `:` is the split the console itself makes), so an item can never reshape the query or the request line.
fn filter(flag: &str, v: &str) -> Result<String, String> {
    if flag == "--group" {
        return DeviceGroupId::parse_text(v)
            .map(|_| format!("group={v}"))
            .map_err(|_| "--group is a device group ID (gp_…)".to_owned());
    }
    let ok = v.split_once(':').is_some_and(|(k, val)| {
        (1..=63).contains(&k.len())
            && k.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'.' | b'_' | b'/' | b'-')
            })
            && val.len() <= 63
            && val
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    });
    ok.then(|| format!("label={v}")).ok_or_else(|| {
        "--label is <key>:<value>: a key of 1-63 [a-z0-9._/-] and a value of 0-63 [A-Za-z0-9._-]"
            .to_owned()
    })
}

/// One console-authority invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConsoleRemote {
    /// The endpoint host (a name or an IP literal, without brackets); also the identity the leaf must be valid for.
    pub(crate) host: String,
    /// The endpoint port.
    pub(crate) port: u16,
    /// SHA-256 of the console's TLS anchor certificate.
    pub(crate) anchor: [u8; 32],
    /// The console session's access token, in a 0600 file.
    pub(crate) token_file: Option<PathBuf>,
    /// `--token-ssm <name>` (S2.19 slice 2): the session's access token through the profile's `ssm_helper`, instead of
    /// a token file (`token_file` is then `None`).
    pub(crate) token_ssm: Option<crate::secrets::SsmRef>,
    /// The command.
    pub(crate) command: ConsoleCommand,
    /// `--output`.
    pub(crate) output: Output,
}

/// What a console profile supplies (S7-R2): each value is used only when its flag is absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ConsoleFallback {
    /// The profile's `endpoint`.
    pub(crate) endpoint: Option<String>,
    /// The profile's `pin`.
    pub(crate) pin: Option<[u8; 32]>,
    /// The profile's token file (S7-R3), absent when the invocation retargets.
    pub(crate) token_file: Option<PathBuf>,
    /// The profile's `output`.
    pub(crate) output: Option<Output>,
    /// The profile's `ssm_helper` (S2.19 slice 2): `login --password-ssm` and `--token-ssm` are refused without it.
    pub(crate) ssm_helper: Option<PathBuf>,
}

/// A pin: exactly `sha256:` and 64 lowercase hex digits (S7-R8); `None` for anything else.
pub(crate) fn parse_pin(s: &str) -> Option<[u8; 32]> {
    let hex = s.strip_prefix("sha256:")?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// A pin as `sha256:<hex>`.
pub(crate) fn pin_text(pin: &[u8; 32]) -> String {
    let hex: String = pin.iter().map(|x| format!("{x:02x}")).collect();
    format!("sha256:{hex}")
}

/// Parses argv (without the program name, `--profile` and `--authority`, which [`crate::profile::parse`] took),
/// taking each value a flag does not give from `fb`.
///
/// # Errors
/// A usage message, naming a key and never a pin or token value.
pub(crate) fn parse_argv_with(
    argv: &[&str],
    fb: &ConsoleFallback,
) -> Result<ConsoleRemote, String> {
    let (mut endpoint, mut pin, mut token_file, mut output_flag) = (None, None, None, None);
    // S2.19 slice 2: the session token's SSM source, instead of `--token-file`
    let mut token_ssm = None;
    // slice 2: the authorization verbs' own options
    let (mut code_flag, mut actions_flag, mut reason) = (None, None, None);
    // `authorizations approve`'s request nonce digest (SEAM-23 §3.4.3; nv-stx3's ruling, 21 November 2026)
    let mut nonce_flag = None;
    // slice 7: `packages upload`'s own option
    let mut resume = None;
    // `--if-match` serves `console groups rename|delete`, `console devices set` and `console trust set`
    let mut if_match = None;
    // WP-D3-29 task 4 and task 2, S2.1 task 5: `--file`, the document file of `console trust set`, of `console sources
    // create|update` and of `console devices desired-state put`; one slot, because a second `"--file"` match arm
    // would never be reached
    let mut file_flag = None;
    // F3 of #2150: `console trust set`'s trust timestamp envelope file
    let mut timestamp_flag = None;
    // `devices set`'s repeated flags and switches, in argv order; `--label` and `--group` are also `devices list`'s
    // filters, taken from here by that verb (#1581)
    let mut set_flags = Vec::new();
    let mut dev_flags = Vec::new();
    // WP-D1-14 task 2: `login`'s own options; `--password-file` is also `administrators create`'s, and `--role` is
    // that verb's alone. The password itself never comes from argv
    let (mut username, mut password_file, mut role_flag) = (None, None, None);
    // S2.19 slice 2: `login`'s other two password sources
    let (mut password_ssm, mut password_prompt) = (None, false);
    // S2.19 plan slice 14: `me login-credentials set`'s two password files (the passwords themselves never on argv)
    let (mut current_password_file, mut new_password_file) = (None, None);
    // S2.19 slice C19: their `-ssm` twins, each the operator host's SSM helper (the parameter name, never a value)
    let (mut current_password_ssm, mut new_password_ssm) = (None, None);
    // `--fingerprint` repeats for `grants create`; `--ttl` and `--out` are its own
    let (mut fingerprints, mut ttl, mut out_file) = (Vec::new(), None, None);
    // WP-D1-02: `console deploy`'s own options
    let (mut targets, mut action, mut idempotency_key) = (None, None, None);
    // WP-D1-14 (S2.14): its plugin-installation actions' options (`set_state` also takes `--if-match`)
    let (mut instance, mut expected_generation, mut installation, mut desired) =
        (None, None, None, None);
    // slice 2 (WP-D3-29): `console packages import`'s own options
    let (mut source_flag, mut reference_flag, mut digest_flag, mut size_flag) =
        (None, None, None, None);
    // slice 3a: the import's poll bound
    let mut timeout_flag = None;
    // WP-D1-14 task 3: `console deploy --wait[=<seconds>]`, one token (the node verbs' flag, [`remote::is_wait_flag`])
    let mut wait_flag = None;
    // WP-D1-02 task 8: `console profile deploy`'s card and its repeated `--install`, in argv order
    let (mut device_flag, mut install_flags) = (None, Vec::new());
    // S2.19 slice 13: `console devices desired-state apply`'s `--dry-run`
    let mut dry_run = false;
    let mut it = argv.iter();
    let mut words = Vec::new();
    while let Some(&a) = it.next() {
        if devices_set::SWITCHES.contains(&a) {
            set_flags.push((a, None));
            continue;
        }
        if devices_set::REPEATED.contains(&a) {
            let v = it
                .next()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{a} needs a value"))?;
            set_flags.push((a, Some(*v)));
            continue;
        }
        if crate::remote::is_wait_flag(a) {
            if wait_flag.replace(a).is_some() {
                return Err("--wait given twice".to_owned());
            }
            continue;
        }
        // S2.19 slice 13: `console devices desired-state apply`'s `--dry-run`, a bare flag
        if a == "--dry-run" {
            if dry_run {
                return Err("--dry-run given twice".to_owned());
            }
            dry_run = true;
            continue;
        }
        // S2.19 slice 2 (D2): `login`'s opt-in prompt, a bare flag
        if a == "--password-prompt" {
            if password_prompt {
                return Err("--password-prompt given twice".to_owned());
            }
            password_prompt = true;
            continue;
        }
        if a == "--fingerprint" {
            let v = it.next().filter(|v| !v.is_empty());
            fingerprints.push(*v.ok_or("--fingerprint needs a value")?);
            continue;
        }
        if a == "--install" {
            let v = it.next().filter(|v| !v.is_empty());
            install_flags.push(*v.ok_or("--install needs a value")?);
            continue;
        }
        let slot = match a {
            "--username" => &mut username,
            "--password-file" => &mut password_file,
            "--password-ssm" => &mut password_ssm,
            "--current-password-file" => &mut current_password_file,
            "--new-password-file" => &mut new_password_file,
            "--current-password-ssm" => &mut current_password_ssm,
            "--new-password-ssm" => &mut new_password_ssm,
            // SEAM-17 INV-MGT-37: no flag carries a secret, and a refused option never echoes its value
            "--password" => return Err(login::PASSWORD_ARGUMENT.to_owned()),
            "--current-password" | "--new-password" => {
                return Err(ME_PASSWORD_ARGUMENT.to_owned());
            }
            _ if a.starts_with("--password=") || a.starts_with("--password-file=") => {
                return Err(login::PASSWORD_ARGUMENT.to_owned());
            }
            _ if a.starts_with("--") && a.contains('=') => {
                return Err(format!(
                    "{}=…: an option and its value are two arguments (the value is not shown)",
                    a.split('=').next().unwrap_or("--")
                ));
            }
            "--endpoint" => &mut endpoint,
            "--pin" => &mut pin,
            "--token-file" => &mut token_file,
            "--token-ssm" => &mut token_ssm,
            "--output" => &mut output_flag,
            "--user-code" => &mut code_flag,
            "--request-nonce-sha256" => &mut nonce_flag,
            "--actions" => &mut actions_flag,
            "--ttl" => &mut ttl,
            "--out" => &mut out_file,
            "--reason" => &mut reason,
            "--resume" => &mut resume,
            "--if-match" => &mut if_match,
            "--file" => &mut file_flag,
            "--timestamp" => &mut timestamp_flag,
            "--role" => &mut role_flag,
            "--targets" => &mut targets,
            "--device" => &mut device_flag,
            "--action" => &mut action,
            "--idempotency-key" => &mut idempotency_key,
            "--instance" => &mut instance,
            "--expected-generation" => &mut expected_generation,
            "--installation" => &mut installation,
            "--desired" => &mut desired,
            "--source" => &mut source_flag,
            "--reference" => &mut reference_flag,
            "--digest" => &mut digest_flag,
            "--size" => &mut size_flag,
            "--timeout" => &mut timeout_flag,
            "--ca-file" => {
                return Err(
                    "--ca-file pins a node's MK: the console is pinned by --pin sha256:<anchor>"
                        .to_owned(),
                );
            }
            // the `console dev` verbs' options, in the order given, in ONE list (`--card` belongs to both
            // `dev sessions create` and `dev os-actions report`): each verb's parser takes its own and refuses the rest
            _ if dev_sessions::FLAGS.contains(&a)
                || dev_os_actions::FLAGS.contains(&a)
                || dev_artifacts::FLAGS.contains(&a)
                || dev_bundles::FLAGS.contains(&a)
                || dev_core_bootstraps::FLAGS.contains(&a)
                || dev_deployments::FLAGS.contains(&a)
                || dev_builds::FLAGS.contains(&a)
                || dev_runs::FLAGS.contains(&a)
                || dev_faults::FLAGS.contains(&a)
                || dev_sessions::PROFILE_FLAGS.contains(&a) =>
            {
                let v = it.next().filter(|v| !v.is_empty());
                dev_flags.push((a, *v.ok_or_else(|| format!("{a} needs a value"))?));
                continue;
            }
            _ if a.starts_with("--") => {
                return Err(format!("{a} does not apply at console authority"));
            }
            _ => {
                words.push(a);
                continue;
            }
        };
        let v = it
            .next()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{a} needs a value"))?;
        if slot.replace(*v).is_some() {
            return Err(format!("{a} given twice"));
        }
    }
    let command = match words.as_slice() {
        // per SEAM-17 §3.24.1, a token-shaped argument is refused and never echoed
        ["login" | "logout"] if argv.iter().any(|a| login::looks_secret(a)) => {
            return Err("an argument looks like a token: a secret is never an argument".to_owned());
        }
        ["login"] => {
            let Some(u) = username else {
                return Err(format!(
                    "login needs --username <name> and one password source; {}",
                    login::PASSWORD_ARGUMENT
                ));
            };
            // S2.19 slice 2 (D2): no default source, so a missing password is exit 2 and never a prompt
            ConsoleCommand::Login {
                username: login::username(u)?,
                password: login::password_source(
                    "login",
                    password_file.take(),
                    password_ssm.take(),
                    std::mem::take(&mut password_prompt),
                    true,
                    fb.ssm_helper.as_deref(),
                )?,
            }
        }
        ["logout"] => ConsoleCommand::Logout,
        // `--label` and `--group` are filters here (#1581), collected with `devices set`'s flags in argv order; that
        // verb's switches are not
        ["console", "devices", "list"] => ConsoleCommand::DevicesList {
            filters: std::mem::take(&mut set_flags)
                .into_iter()
                .map(|(flag, v)| {
                    v.ok_or_else(|| format!("{flag} belongs to `console devices set` only"))
                        .and_then(|v| filter(flag, v))
                })
                .collect::<Result<_, _>>()?,
        },
        ["console", "devices", "set", id] => ConsoleCommand::DevicesSet(devices_set::parse(
            id,
            if_match.take(),
            actions_flag.take(),
            &std::mem::take(&mut set_flags),
        )?),
        // S2.19 slice 13: `--idempotency-key` is also `deploy`'s flag and the scan above filed it there; `apply`
        // takes it here, with `--dry-run`
        ["console", "devices", "desired-state", rest @ ..] => {
            ConsoleCommand::DevicesDesired(devices_desired::parse(
                rest,
                if_match.take(),
                file_flag.take(),
                (idempotency_key.take(), std::mem::take(&mut dry_run)),
            )?)
        }
        ["console", "groups", rest @ ..] => {
            ConsoleCommand::Groups(groups::parse(rest, if_match.take())?)
        }
        ["console", "dev", "sessions", rest @ ..] => {
            // `--ttl` is also `grants create`'s flag and the scan above filed it there; `create` takes it here
            if let Some(t) = ttl.take() {
                dev_flags.push(("--ttl", t));
            }
            // `--installation` is also `deploy`'s flag and the scan above filed it there; `dumps capture` and
            // `profiles start` take it here
            if let Some(i) = installation.take() {
                dev_flags.push(("--installation", i));
            }
            // `--out` is also `audit export`'s flag and the scan above filed it there; `dumps fetch` takes it here
            if let Some(o) = out_file.take() {
                dev_flags.push(("--out", o));
            }
            ConsoleCommand::DevSessions(dev_sessions::parse(rest, &dev_flags)?)
        }
        ["console", "dev", "os-actions", rest @ ..] => {
            // `--action` is also `deploy`'s flag and the scan above filed it there; `report` takes it here
            if let Some(a) = action.take() {
                dev_flags.push(("--action", a));
            }
            ConsoleCommand::DevOsActions(dev_os_actions::parse(rest, &dev_flags)?)
        }
        ["console", "dev", "artifacts", rest @ ..] => {
            ConsoleCommand::DevArtifacts(dev_artifacts::parse(rest, &dev_flags)?)
        }
        ["console", "dev", "bundles", rest @ ..] => {
            ConsoleCommand::DevBundles(dev_bundles::parse(rest, &dev_flags)?)
        }
        ["console", "dev", rest @ ..]
            if matches!(
                rest.first(),
                Some(&("checkpoints" | "explain" | "traces" | "logs" | "events"))
            ) =>
        {
            ConsoleCommand::DevPlanned(dev_planned::parse(rest)?)
        }
        ["console", "dev", "core-bootstraps", rest @ ..] => {
            ConsoleCommand::DevCoreBootstraps(dev_core_bootstraps::parse(rest, &dev_flags)?)
        }
        // `--idempotency-key` and `--instance` are also `deploy`'s flags and the scan above filed them there; `create`
        // takes them here
        ["console", "dev", "deployments", rest @ ..] => {
            if let Some(i) = instance.take() {
                dev_flags.push(("--instance", i));
            }
            ConsoleCommand::DevDeployments(dev_deployments::parse(
                rest,
                &dev_flags,
                idempotency_key.take(),
            )?)
        }
        ["console", "dev", "builds", rest @ ..] => {
            ConsoleCommand::DevBuilds(dev_builds::parse(rest, &dev_flags)?)
        }
        ["console", "dev", "runs", rest @ ..] => {
            ConsoleCommand::DevRuns(dev_runs::parse(rest, &dev_flags)?)
        }
        ["console", "dev", "faults", rest @ ..] => {
            ConsoleCommand::DevFaults(dev_faults::parse(rest, &dev_flags)?)
        }
        ["console", "devices", "show", id] => ConsoleCommand::DevicesShow(node_id(id)?),
        ["console", "devices", "revoke", id] => {
            let reason = reason.unwrap_or(DEFAULT_REVOKE_REASON);
            if reason.len() > 256 {
                return Err("--reason is at most 256 bytes".to_owned());
            }
            ConsoleCommand::DevicesRevoke {
                node_id: node_id(id)?,
                reason: reason.to_owned(),
            }
        }
        ["console", "devices", "remove", id] => ConsoleCommand::DevicesRemove(node_id(id)?),
        ["console", "packages", "upload", f] => ConsoleCommand::PackagesUpload {
            file: PathBuf::from(f),
            resume: resume.map(str::to_owned),
        },
        ["console", "packages", "import-dir", d] => ConsoleCommand::PackagesImportDir {
            dir: PathBuf::from(d),
        },
        ["console", "packages", "cache"] => ConsoleCommand::PackagesCache,
        ["console", "packages", "cache", "evict", d] => {
            ConsoleCommand::PackagesCacheEvict(cache::digest(d)?)
        }
        ["console", "administrators", rest @ ..] => ConsoleCommand::Administrators(admins::parse(
            rest,
            role_flag.take(),
            password_file.take(),
            password_ssm.take(),
            fb.ssm_helper.as_deref(),
        )?),
        ["console", "sources", rest @ ..] => {
            ConsoleCommand::Sources(sources::parse(rest, if_match.take(), file_flag.take())?)
        }
        ["console", "packages", "import"] => ConsoleCommand::PackagesImport(import::parse(
            source_flag.take(),
            reference_flag.take(),
            digest_flag.take(),
            size_flag.take(),
            timeout_flag.take(),
        )?),
        ["console", "operations", "show", op] => {
            ConsoleCommand::OperationsShow(operations::parse(op)?)
        }
        ["console", "authorizations", "list"] => ConsoleCommand::AuthorizationsList {
            user_code: code_flag.map(user_code).transpose()?,
        },
        ["console", "authorizations", "show", dz] => ConsoleCommand::AuthorizationsShow(
            DeviceAuthorizationId::parse_text(dz)
                .map(|_| (*dz).to_owned())
                .map_err(|_| format!("{dz} is not a device authorization ID (dz_…)"))?,
        ),
        // per SEAM-17 §3.24.1, a token-shaped argument is refused and never echoed
        ["console", "me", ..] if argv.iter().any(|a| login::looks_secret(a)) => {
            return Err("an argument looks like a token: a secret is never an argument".to_owned());
        }
        ["console", "me", rest @ ..] => ConsoleCommand::Me(me::parse(
            rest,
            me::Sources {
                current_file: current_password_file.take(),
                current_ssm: current_password_ssm.take(),
                new_file: new_password_file.take(),
                new_ssm: new_password_ssm.take(),
            },
            fb.ssm_helper.as_deref(),
        )?),
        ["console", "audit", "lookup", rq] => {
            ConsoleCommand::System(system::SystemCommand::AuditLookup(system::request_id(rq)?))
        }
        ["console", "metrics"] => ConsoleCommand::System(system::SystemCommand::Metrics),
        ["console", "packages", "uploads", "delete", pu] => ConsoleCommand::PackagesUploadsDelete(
            PackageUploadId::parse_text(pu)
                .map(|_| (*pu).to_owned())
                .map_err(|_| format!("{pu} is not an upload session ID (pu_…)"))?,
        ),
        ["console", "authorizations", "approve", code] => {
            let fp = match fingerprints.as_slice() {
                [fp] => *fp,
                [] => return Err("authorizations approve needs --fingerprint nvfp1:…".to_owned()),
                _ => return Err("--fingerprint given twice".to_owned()),
            };
            // the canonical display form, so the console compares like with like
            let fingerprint = NodeFingerprint::parse_display(fp)
                .map_err(|_| "--fingerprint is not a card fingerprint (nvfp1:…)".to_owned())?
                .display();
            // the digest is required, so an approval always names the card's request as well as its key (SEAM-23
            // §3.4.3; nv-stx3's ruling, 21 November 2026)
            let request_nonce_sha256 = nonce_digest(nonce_flag.take().ok_or(
                "authorizations approve needs --request-nonce-sha256 <64 hex> (the card's request_nonce_sha256)",
            )?)?;
            let reason = reason.unwrap_or(DEFAULT_REASON);
            if reason.len() > 256 {
                return Err("--reason is at most 256 bytes".to_owned());
            }
            ConsoleCommand::AuthorizationsApprove {
                user_code: user_code(code)?,
                fingerprint,
                request_nonce_sha256,
                actions: actions_flag.map(actions).transpose()?,
                reason: reason.to_owned(),
            }
        }
        ["console", "authorizations", "deny", code] => {
            let reason = reason.unwrap_or(DEFAULT_DENY_REASON);
            if reason.len() > 256 {
                return Err("--reason is at most 256 bytes".to_owned());
            }
            ConsoleCommand::AuthorizationsDeny {
                user_code: user_code(code)?,
                reason: reason.to_owned(),
            }
        }
        ["console", "trust", rest @ ..] => ConsoleCommand::Trust(trust::parse(
            rest,
            file_flag.take(),
            if_match.take(),
            timestamp_flag.take(),
        )?),
        ["console", "grants", "list"] => ConsoleCommand::GrantsList,
        ["console", "grants", "show", id] => ConsoleCommand::GrantsShow(
            EnrollmentGrantId::parse_text(id)
                .map(|_| (*id).to_owned())
                .map_err(|_| format!("{id} is not an enrollment grant ID (eg_…)"))?,
        ),
        // after `grants list` and `grants show`: every other `grants` verb is `create` or `revoke` (#1576)
        ["console", "grants", rest @ ..] => {
            let flags = grant_writes::GrantFlags {
                fingerprints: std::mem::take(&mut fingerprints),
                actions: actions_flag.take(),
                ttl: ttl.take(),
                out: out_file.take(),
                reason: reason.take(),
            };
            ConsoleCommand::Grants(grant_writes::parse(rest, flags)?)
        }
        ["console", "deploy", digest] => ConsoleCommand::Jobs(jobs::parse_deploy(
            digest,
            &jobs::DeployFlags {
                targets: targets.take(),
                action: action.take(),
                key: idempotency_key.take(),
                instance: instance.take(),
                expected_generation: expected_generation.take(),
                installation: installation.take(),
                desired: desired.take(),
                if_match: if_match.take(),
                wait: wait_flag.take(),
            },
        )?),
        ["console", "jobs", rest @ ..] => ConsoleCommand::Jobs(jobs::parse(rest)?),
        ["console", "profile", rest @ ..] => ConsoleCommand::Profile(profiles::parse(
            rest,
            device_flag.take(),
            &std::mem::take(&mut install_flags),
            idempotency_key.take(),
        )?),
        _ => {
            return Err(
                "console authority serves `console devices list [--label <key>:<value>]... [--group gp_…]...`, \
                 `console devices show|remove <node_id>`, `console devices set <node_id> \
                 --if-match <rev> [--label k=v]... [--no-labels] [--group gp_…]... [--no-groups] [--actions a,b]`, \
                 `console devices desired-state get <node_id>`, `console devices desired-state put <node_id> \
                 --if-match <rev> --file <json>`, `console devices desired-state apply <node_id> --file <json> \
                 [--dry-run] [--idempotency-key <key>]`, `console devices revoke <node_id> [--reason <text>]`, `console groups …`, `console packages upload \
                 <file.nvx> [--resume <upload_id>]`, `console packages import-dir <dir>`, `console packages cache`, `console packages cache evict \
                 <sha256:hex>`, `console authorizations list \
                 [--user-code <code>]`, `console authorizations approve <user_code> --fingerprint nvfp1:… \
                 --request-nonce-sha256 <64 hex> [--actions <a,b>] [--reason <text>]`, `console authorizations deny \
                 <user_code> [--reason \
                 <text>]`, `console grants list|show <eg_id>`, `console grants create|revoke …`, `console \
                 administrators create|set-role …`, `console deploy <sha256:…> --targets <nd_…> [--action \
                 stage|core_upgrade|service_upgrade|install|update|set_state] [--instance <name>] \
                 [--expected-generation <n>] \
                 [--installation <in_…> --desired enabled|disabled --if-match <rev>] [--idempotency-key <key>]`, \
                 `console jobs list|show <dj_…>|devices <dj_…>`, `console profile deploy --device <nd_…> \
                 --install <sha256:…>[=<instance>] [--install …] [--idempotency-key <key>]`, `console profile show \
                 <dj_…>`, `console profile list`, `console authorizations show <dz_…>`, `console me show`, `console \
                 me login-credentials set --current-password-file <path>|--current-password-ssm <parameter> \
                 --new-password-file <path>|--new-password-ssm <parameter>`, `console audit \
                 lookup <rq_…>`, `console metrics`, `console packages uploads delete <pu_…>`, \
                 `console trust show|set --file <policy.json> --if-match <generation> [--timestamp \
                 <envelope.dsse.json>]`, `console dev sessions \
                 create|list|show|readiness|capabilities|state|dumps list|dumps capture|processes|profiles start|start|stop|reset|reseed`, `console dev os-actions report|list`, `console dev artifacts \
                 record|list|show`, `console dev bundles create|list|show|export|restore`, `console dev checkpoints \
                 create|list|show|restore|export`, `console dev explain request|job`, `console dev \
                 traces|logs|events query`, `console dev core-bootstraps \
                 record|list|show`, `console dev deployments create|list|show`, `console dev builds \
                 request|list|show|cancel`, `console dev runs \
                 submit|list|show|cancel`, `console dev faults create|list|show|remove`, `login --username \
                 <name> [--password-file <path>]` and `logout`; node verbs need node authority"
                    .to_owned(),
            );
        }
    };
    // `console deploy` took its own: what is left was given to another verb
    if wait_flag.is_some() {
        return Err("--wait belongs to `console deploy` among the console verbs".to_owned());
    }
    // `devices_desired::parse` takes the switch; one still here was given to another verb
    if dry_run {
        return Err(
            "--dry-run belongs to `console devices desired-state apply` among the console verbs"
                .to_owned(),
        );
    }
    if targets.is_some() || action.is_some() || idempotency_key.is_some() {
        return Err(
            "--targets and --action belong to `console deploy` only, --idempotency-key to it, `console profile \
             deploy`, `console dev deployments create` and `console devices desired-state apply`"
                .to_owned(),
        );
    }
    // `console profile` took its own: what is left was given to another verb
    if device_flag.is_some() || !install_flags.is_empty() {
        return Err("--device and --install belong to `console profile deploy` only".to_owned());
    }
    if instance.is_some()
        || expected_generation.is_some()
        || installation.is_some()
        || desired.is_some()
    {
        return Err(
            "--instance, --expected-generation, --installation and --desired belong to `console deploy` only"
                .to_owned(),
        );
    }
    let approve = matches!(command, ConsoleCommand::AuthorizationsApprove { .. });
    if let (Some((f, _)), false) = (
        dev_flags.first(),
        matches!(
            command,
            ConsoleCommand::DevSessions(_)
                | ConsoleCommand::DevOsActions(_)
                | ConsoleCommand::DevArtifacts(_)
                | ConsoleCommand::DevBundles(_)
                | ConsoleCommand::DevCoreBootstraps(_)
                | ConsoleCommand::DevDeployments(_)
                | ConsoleCommand::DevBuilds(_)
                | ConsoleCommand::DevRuns(_)
                | ConsoleCommand::DevFaults(_)
        ),
    ) {
        return Err(format!(
            "{f} belongs to `console dev sessions create`, `console dev os-actions report`, `console dev \
             artifacts record`, `console dev bundles create`, `console dev core-bootstraps record`, `console dev \
             deployments create`, `console dev builds request`, `console dev runs submit` or `console dev faults \
             create` only"
        ));
    }
    if username.is_some() && !matches!(command, ConsoleCommand::Login { .. }) {
        return Err("--username belongs to `login` only".to_owned());
    }
    // S2.19 slice 2: `login` took both (S2.19 slice C19: `administrators create` takes --password-ssm too); one left
    // was given to another verb
    if password_ssm.is_some() || password_prompt {
        return Err(
            "--password-ssm belongs to `login` and `console administrators create` only, --password-prompt to \
             `login` only"
                .to_owned(),
        );
    }
    // `me login-credentials set` took all four; one left was given to another verb
    if current_password_file.is_some()
        || new_password_file.is_some()
        || current_password_ssm.is_some()
        || new_password_ssm.is_some()
    {
        return Err(
            "--current-password-file and --new-password-file (and their -ssm twins) belong to `console me \
             login-credentials set` only"
                .to_owned(),
        );
    }
    // `groups::parse`, `devices_set::parse` and `trust::parse` take the flag; one still here belongs to none of them
    if if_match.is_some() {
        return Err(
            "--if-match belongs to `console groups rename|delete`, `console sources update|delete`, `console devices \
             set`, `console devices desired-state put`, `console trust set` and `console deploy --action set_state` \
             only"
                .to_owned(),
        );
    }
    // `devices list` and `devices set` took theirs: what is left was given to another verb
    if !set_flags.is_empty() {
        return Err(
            "--label and --group belong to `console devices list` only as filters, and to `console devices set` as \
             its sets; --no-labels and --no-groups to `console devices set` only"
                .to_owned(),
        );
    }
    // `login` and `administrators create` took theirs: what is left was given to another verb
    if role_flag.is_some() || password_file.is_some() {
        return Err(
            "--role belongs to `console administrators create` only, --password-file to it and `login`"
                .to_owned(),
        );
    }
    if timestamp_flag.is_some() {
        return Err("--timestamp belongs to `console trust set` only".to_owned());
    }
    if file_flag.is_some() {
        return Err(
            "--file belongs to `console trust set`, `console sources create|update` and `console devices \
             desired-state put|apply` only"
                .to_owned(),
        );
    }
    if source_flag.is_some()
        || reference_flag.is_some()
        || digest_flag.is_some()
        || size_flag.is_some()
        || timeout_flag.is_some()
    {
        return Err(
            "--source, --reference, --digest, --size and --timeout belong to `console packages import` only"
                .to_owned(),
        );
    }
    if code_flag.is_some() && !matches!(command, ConsoleCommand::AuthorizationsList { .. }) {
        return Err("--user-code belongs to `console authorizations list` only".to_owned());
    }
    let deny = matches!(command, ConsoleCommand::AuthorizationsDeny { .. });
    if ttl.is_some() || out_file.is_some() {
        return Err("--ttl and --out belong to `console grants create` only".to_owned());
    }
    // `authorizations approve` took its digest: one still here was given to another verb
    if nonce_flag.is_some() {
        return Err(
            "--request-nonce-sha256 belongs to `console authorizations approve` only".to_owned(),
        );
    }
    if !approve && (!fingerprints.is_empty() || actions_flag.is_some()) {
        return Err(
            "--fingerprint belongs to `console authorizations approve` only, --actions to it and `console \
             devices set`"
                .to_owned(),
        );
    }
    let revoke = matches!(command, ConsoleCommand::DevicesRevoke { .. });
    if resume.is_some() && !matches!(command, ConsoleCommand::PackagesUpload { .. }) {
        return Err("--resume belongs to `console packages upload` only".to_owned());
    }
    if !approve && !deny && !revoke && reason.is_some() {
        return Err(
            "--reason belongs to `console authorizations approve|deny` and `console devices revoke` only"
                .to_owned(),
        );
    }
    // S2.19 slice 2: the session token from a 0600 file or the operator host's SSM helper, exactly one; `login` writes
    // the token file and `logout` removes it, so neither takes the SSM source
    let token_ssm = match crate::secrets::source(
        "--token-file",
        token_file,
        "--token-ssm",
        token_ssm,
        fb.ssm_helper.as_deref(),
    )? {
        Some(crate::secrets::SecretSource::Ssm(r)) => {
            if matches!(
                command,
                ConsoleCommand::Login { .. } | ConsoleCommand::Logout
            ) {
                return Err(
                    "--token-ssm does not apply to `login` or `logout`: they write and remove the token file"
                        .to_owned(),
                );
            }
            Some(r)
        }
        _ => None,
    };
    let endpoint = endpoint
        .or(fb.endpoint.as_deref())
        .ok_or("--endpoint is required")?;
    let (host, port) = parse_endpoint(endpoint)
        .ok_or_else(|| format!("--endpoint {endpoint} is not https://host[:port]"))?;
    // S7-R8: no pin, no console connection (never a fallback to system roots)
    let anchor = match pin {
        Some(p) => parse_pin(p).ok_or("--pin must be sha256:<64 lowercase hex digits>")?,
        None => fb
            .pin
            .ok_or("--pin is required at console authority (sha256:<ca_sha256>)")?,
    };
    let output = match output_flag.map(output).transpose()? {
        Some(o) => o,
        None => fb.output.unwrap_or_default(),
    };
    Ok(ConsoleRemote {
        host,
        port,
        anchor,
        // S7-R2: an explicit --token-ssm overrides the profile's token file as --token-file does
        token_file: if token_ssm.is_some() {
            None
        } else {
            token_file
                .map(PathBuf::from)
                .or_else(|| fb.token_file.clone())
        },
        token_ssm,
        command,
        output,
    })
}

/// The `method` head for `path`: [`get_request`]'s head (its host and token checks, its header order) with the method
/// and, for a JSON body of `json_len` bytes, the body headers. `None` if that head is not the shape this expects.
fn head_for(
    method: &str,
    path: &str,
    host: &str,
    token: Option<&str>,
    json_len: Option<usize>,
) -> Option<String> {
    let head = get_request(path, host, token, USER_AGENT).ok()?;
    let rest = head.strip_prefix("GET ")?;
    let rest = rest.strip_suffix("Connection: close\r\n\r\n")?;
    let body = json_len.map_or_else(String::new, |len| {
        format!("Content-Type: application/json\r\nContent-Length: {len}\r\n")
    });
    Some(format!("{method} {rest}{body}Connection: close\r\n\r\n"))
}

/// One request to the console over a new connection verified by the pinned anchor (SEAM-23 INV-CON-13): the console is
/// authenticated only by `anchor` and the endpoint's name, and the handshake completes before any request byte.
fn send(c: &ConsoleRemote, parts: &[&[u8]]) -> Result<(u16, Vec<u8>), Failure> {
    let pin = ConsolePin {
        anchor_sha256: c.anchor,
        spki_sha256: None,
        identity: c.host.clone(),
    };
    let cfg = console_client_config(pin).map_err(|e| Failure {
        msg: e.to_string(),
        sent: false,
    })?;
    exchange_over(&c.host, c.port, cfg, parts)
}

/// Prints a response (the verified identity on stderr, the body on stdout) and returns its exit code.
fn answer(
    c: &ConsoleRemote,
    host: &str,
    status: u16,
    body: &[u8],
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let _ = writeln!(
        err,
        "console {host} (verified: console-tls-v1, anchor {})",
        pin_text(&c.anchor)
    );
    if !body.is_empty() {
        let _ = out.write_all(body);
        if c.output == Output::Table {
            let _ = writeln!(out);
        }
    }
    if (200..300).contains(&status) {
        0
    } else {
        let _ = writeln!(err, "HTTP {status}");
        problem_exit(body)
    }
}

/// The console as an upload's [`Link`]: each request on its own connection verified by the pinned anchor.
struct ConsoleLink<'a> {
    c: &'a ConsoleRemote,
    host: &'a str,
}

impl Link for ConsoleLink<'_> {
    fn send(&self, parts: &[&[u8]]) -> Result<(u16, Vec<u8>), Failure> {
        send(self.c, parts)
    }
    fn failed(&self, f: &Failure, err: &mut dyn Write) {
        let what = if f.sent {
            "no response"
        } else {
            "no verified connection"
        };
        let _ = writeln!(err, "nv-stxctl: {}: {what}: {}", self.host, f.msg);
    }
    fn identify(&self, err: &mut dyn Write) {
        let _ = writeln!(
            err,
            "console {} (verified: console-tls-v1, anchor {})",
            self.host,
            pin_text(&self.c.anchor)
        );
    }
    fn body(&self, body: &[u8], out: &mut dyn Write) {
        if !body.is_empty() {
            let _ = out.write_all(body);
            if self.c.output == Output::Table {
                let _ = writeln!(out);
            }
        }
    }
}

/// Reports a request that got no answer; `mutation` when it could have changed the console.
fn failed(host: &str, f: &Failure, mutation: bool, err: &mut impl Write) -> u8 {
    let what = if f.sent {
        "no response"
    } else {
        "no verified connection"
    };
    let _ = writeln!(err, "nv-stxctl: {host}: {what}: {}", f.msg);
    transport_exit(f, mutation)
}

/// What `approve` or `deny` sends once the lookup named the authorization.
enum Decision<'a> {
    Approve {
        fingerprint: &'a str,
        request_nonce_sha256: &'a str,
        explicit: &'a Option<Vec<String>>,
        reason: &'a str,
    },
    Deny {
        reason: &'a str,
    },
}

/// The single pending authorization a `?user_code=` answer lists: its `device_authorization_id` and its
/// `requested_actions`. `Ok(None)` for none, `Err` for a body that is not the list or lists more than one.
fn single_pending(body: &[u8]) -> Result<Option<(String, Vec<String>)>, ()> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| ())?;
    match v.get("items").and_then(|i| i.as_array()).map(Vec::as_slice) {
        Some([]) => Ok(None),
        Some([one]) => {
            let dz = one
                .get("device_authorization_id")
                .and_then(|d| d.as_str())
                .filter(|d| DeviceAuthorizationId::parse_text(d).is_ok())
                .ok_or(())?;
            let requested = one
                .get("requested_actions")
                .and_then(|r| r.as_array())
                .ok_or(())?
                .iter()
                .map(|a| a.as_str().map(str::to_owned).ok_or(()))
                .collect::<Result<Vec<_>, ()>>()?;
            Ok(Some((dz.to_owned(), requested)))
        }
        _ => Err(()),
    }
}

/// The default delegation for a card that requested `requested`: [`DEFAULT_ACTIONS`] it requested, in code order.
fn default_actions(requested: &[String]) -> Vec<String> {
    DEFAULT_ACTIONS
        .iter()
        .filter(|a| requested.iter().any(|r| r == *a))
        .map(|a| (*a).to_owned())
        .collect()
}

/// The console's `host:port` as the `Host` header and the messages name it.
fn host_port(c: &ConsoleRemote) -> String {
    if c.host.contains(':') {
        format!("[{}]:{}", c.host, c.port)
    } else {
        format!("{}:{}", c.host, c.port)
    }
}

/// The console's pinned connection for `login` and `logout` ([`login::Wire`]).
struct ConsoleWire<'a>(&'a ConsoleRemote);

impl Wire for ConsoleWire<'_> {
    fn host_header(&self) -> String {
        host_port(self.0)
    }
    fn token_file(&self) -> Option<&Path> {
        self.0.token_file.as_deref()
    }
    fn output(&self) -> Output {
        self.0.output
    }
    fn peer(&self) -> &'static str {
        "console"
    }
    fn send(&self, parts: &[&[u8]]) -> Result<(u16, Vec<u8>), Failure> {
        send(self.0, parts)
    }
    fn identity(&self, err: &mut dyn Write) {
        let _ = writeln!(
            err,
            "console {} (verified: console-tls-v1, anchor {})",
            host_port(self.0),
            pin_text(&self.0.anchor)
        );
    }
    fn failure(&self, f: &Failure, err: &mut dyn Write) {
        let what = if f.sent {
            "no response"
        } else {
            "no verified connection"
        };
        let _ = writeln!(err, "nv-stxctl: {}: {what}: {}", host_port(self.0), f.msg);
    }
}

/// Runs `c`, the token file's owner checked by `owned`.
pub(crate) fn run(
    c: &ConsoleRemote,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    // WP-D1-14 task 2: login writes the token file and logout removes it, so neither reads it as a bearer here
    match &c.command {
        ConsoleCommand::Login { username, password } => {
            // WP-D1-14 (15): with --password-prompt the password is typed on stdin, which must be a terminal
            let stdin = std::io::stdin();
            return login::run_login(
                &ConsoleWire(c),
                username,
                password,
                stdin.as_fd(),
                owned,
                out,
                err,
            );
        }
        ConsoleCommand::Logout => return login::run_logout(&ConsoleWire(c), owned, out, err),
        _ => {}
    }
    // S2.19 slice 2: `--token-ssm`'s token, else the token file's
    let token = match crate::remote::bearer(c.token_ssm.as_ref(), c.token_file.as_deref(), owned) {
        Ok(t) => t,
        Err((code, e)) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return code;
        }
    };
    let host = if c.host.contains(':') {
        format!("[{}]:{}", c.host, c.port)
    } else {
        format!("{}:{}", c.host, c.port)
    };
    // slice 7: an upload is the node's flow (reserve, chunks, complete, poll) over this console's verified connections
    if let ConsoleCommand::PackagesUpload { file, resume } = &c.command {
        let client = UploadClient {
            host_header: &host,
            bearer: token.as_deref(),
            user_agent: USER_AGENT,
        };
        let link = ConsoleLink { c, host: &host };
        return run_over(&link, &client, file, resume.as_deref(), out, err);
    }
    // WP-D3-26 task 2: an offline bundle is `plugins import-dir`'s run over this console's verified connections
    if let ConsoleCommand::PackagesImportDir { dir } = &c.command {
        let client = UploadClient {
            host_header: &host,
            bearer: token.as_deref(),
            user_agent: USER_AGENT,
        };
        let link = ConsoleLink { c, host: &host };
        return crate::remote::import_dir::run_over(&link, &client, dir, out, err);
    }
    // slice 5: the device mutations are one request each
    let mutation = match &c.command {
        ConsoleCommand::DevicesRevoke { node_id, reason } => Some((
            "POST",
            format!("{REGISTERED_DEVICES_PATH}/{node_id}/credentials/revoke"),
            serde_json::json!({ "reason": reason })
                .to_string()
                .into_bytes(),
        )),
        ConsoleCommand::DevicesRemove(node_id) => Some((
            "DELETE",
            format!("{REGISTERED_DEVICES_PATH}/{node_id}"),
            Vec::new(),
        )),
        ConsoleCommand::PackagesCacheEvict(d) => Some(("DELETE", cache::evict_path(d), Vec::new())),
        ConsoleCommand::PackagesUploadsDelete(pu) => {
            Some(("DELETE", format!("{UPLOADS_PATH}/{pu}"), Vec::new()))
        }
        _ => None,
    };
    if let Some((method, path, payload)) = mutation {
        let json_len = (!payload.is_empty()).then_some(payload.len());
        let Some(head) = head_for(method, &path, &host, token.as_deref(), json_len) else {
            let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
            return EXIT_USAGE;
        };
        return match send(c, &[head.as_bytes(), &payload]) {
            Ok((status, body)) => answer(c, &host, status, &body, out, err),
            Err(f) => failed(&host, &f, true, err),
        };
    }
    let get = |target: &str| get_request(target, &host, token.as_deref(), USER_AGENT);
    let (target, approve) = match &c.command {
        ConsoleCommand::DevicesList { filters } if filters.is_empty() => {
            (REGISTERED_DEVICES_PATH.to_owned(), None)
        }
        // each item was checked by `filter`, so joining them cannot reshape the query
        ConsoleCommand::DevicesList { filters } => (
            format!("{REGISTERED_DEVICES_PATH}?{}", filters.join("&")),
            None,
        ),
        ConsoleCommand::DevicesShow(id) => (format!("{REGISTERED_DEVICES_PATH}/{id}"), None),
        ConsoleCommand::GrantsList => (ENROLLMENT_GRANTS_PATH.to_owned(), None),
        ConsoleCommand::GrantsShow(id) => (format!("{ENROLLMENT_GRANTS_PATH}/{id}"), None),
        ConsoleCommand::PackagesCache => (PACKAGE_CACHE_PATH.to_owned(), None),
        // the ID was checked as a DeviceAuthorizationId, so it cannot reshape the path
        ConsoleCommand::AuthorizationsShow(dz) => {
            (format!("{DEVICE_AUTHORIZATIONS_PATH}/{dz}"), None)
        }
        // answered above
        ConsoleCommand::DevicesRevoke { .. }
        | ConsoleCommand::DevicesRemove(_)
        | ConsoleCommand::PackagesUpload { .. }
        | ConsoleCommand::PackagesImportDir { .. }
        | ConsoleCommand::PackagesCacheEvict(_)
        | ConsoleCommand::PackagesUploadsDelete(_) => {
            return EXIT_INTERNAL;
        }
        ConsoleCommand::Me(m) => return me::run(c, m, &host, token.as_deref(), owned, out, err),
        ConsoleCommand::System(s) => {
            return system::run(c, s, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::AuthorizationsList { user_code: None } => {
            (format!("{DEVICE_AUTHORIZATIONS_PATH}?state=pending"), None)
        }
        ConsoleCommand::AuthorizationsList { user_code: Some(u) } => {
            (format!("{DEVICE_AUTHORIZATIONS_PATH}?user_code={u}"), None)
        }
        ConsoleCommand::AuthorizationsApprove {
            user_code,
            fingerprint,
            request_nonce_sha256,
            actions,
            reason,
        } => (
            format!("{DEVICE_AUTHORIZATIONS_PATH}?user_code={user_code}"),
            Some(Decision::Approve {
                fingerprint,
                request_nonce_sha256,
                explicit: actions,
                reason,
            }),
        ),
        ConsoleCommand::AuthorizationsDeny { user_code, reason } => (
            format!("{DEVICE_AUTHORIZATIONS_PATH}?user_code={user_code}"),
            Some(Decision::Deny { reason }),
        ),
        ConsoleCommand::DevOsActions(d) => {
            return dev_os_actions::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevArtifacts(d) => {
            return dev_artifacts::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevBundles(d) => {
            return dev_bundles::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevPlanned(d) => {
            return dev_planned::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevCoreBootstraps(d) => {
            return dev_core_bootstraps::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevDeployments(d) => {
            return dev_deployments::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevBuilds(d) => {
            return dev_builds::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevRuns(d) => {
            return dev_runs::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevFaults(d) => {
            return dev_faults::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::Groups(g) => return groups::run(c, g, &host, token.as_deref(), out, err),
        ConsoleCommand::Trust(t) => return trust::run(c, t, &host, token.as_deref(), out, err),
        ConsoleCommand::DevicesSet(s) => {
            return devices_set::run(c, s, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevicesDesired(d) => {
            return devices_desired::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevSessions(d) => {
            return dev_sessions::run(c, d, &host, token.as_deref(), out, err);
        }
        // run above, before the token was read
        ConsoleCommand::Login { .. } | ConsoleCommand::Logout => return EXIT_INTERNAL,
        ConsoleCommand::Administrators(a) => {
            return admins::run(c, a, &host, token.as_deref(), owned, out, err);
        }
        ConsoleCommand::Grants(g) => {
            return grant_writes::run(c, g, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::Jobs(j) => return jobs::run(c, j, &host, token.as_deref(), out, err),
        ConsoleCommand::Profile(p) => {
            return profiles::run(c, p, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::Sources(s) => return sources::run(c, s, &host, token.as_deref(), out, err),
        ConsoleCommand::PackagesImport(i) => {
            return import::run(c, i, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::OperationsShow(op) => {
            return operations::show(c, op, &host, token.as_deref(), out, err);
        }
    };
    let Ok(req) = get(&target) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let (status, body) = match send(c, &[req.as_bytes()]) {
        Ok(r) => r,
        // a read: nothing changed whether or not it arrived
        Err(f) => return failed(&host, &f, false, err),
    };
    let Some(decision) = approve else {
        return answer(c, &host, status, &body, out, err);
    };
    let nothing = match decision {
        Decision::Approve { .. } => "nothing approved",
        Decision::Deny { .. } => "nothing denied",
    };
    // approve and deny: the lookup's refusal is the answer; a lookup that names no single pending authorization sends nothing
    if !(200..300).contains(&status) {
        return answer(c, &host, status, &body, out, err);
    }
    let (dz, requested) = match single_pending(&body) {
        Ok(Some(found)) => found,
        Ok(None) => {
            let _ = writeln!(
                err,
                "nv-stxctl: no pending authorization under that user code (expired, used or never created); {nothing}"
            );
            return exit_code(ErrorKind::NotFound, Effect::None).unwrap_or(EXIT_INTERNAL);
        }
        Err(()) => {
            let _ = writeln!(
                err,
                "nv-stxctl: HTTP {status}: the lookup answer is not one pending authorization"
            );
            return EXIT_INTERNAL;
        }
    };
    let (path, payload) = match decision {
        Decision::Deny { reason } => (
            format!("{DEVICE_AUTHORIZATIONS_PATH}/{dz}/deny"),
            serde_json::json!({ "reason": reason }).to_string(),
        ),
        Decision::Approve {
            fingerprint,
            request_nonce_sha256,
            explicit,
            reason,
        } => {
            // the actions given, else the seam's default narrowed to the card's request (never an empty delegation)
            let actions = match explicit {
                Some(a) => a.clone(),
                None => {
                    let d = default_actions(&requested);
                    if d.is_empty() {
                        let _ = writeln!(
                            err,
                            "nv-stxctl: the card requested none of the default actions ({}); name them with \
                             --actions; nothing approved",
                            DEFAULT_ACTIONS.join(",")
                        );
                        return EXIT_USAGE;
                    }
                    let _ = writeln!(err, "delegating the default actions: {}", d.join(","));
                    d
                }
            };
            (
                format!("{DEVICE_AUTHORIZATIONS_PATH}/{dz}/approve"),
                serde_json::json!({
                    "expected_fingerprint": fingerprint,
                    "expected_request_nonce_sha256": request_nonce_sha256,
                    "delegated_actions": actions,
                    "reason": reason,
                })
                .to_string(),
            )
        }
    };
    let Some(head) = head_for("POST", &path, &host, token.as_deref(), Some(payload.len())) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    match send(c, &[head.as_bytes(), payload.as_bytes()]) {
        Ok((status, body)) => answer(c, &host, status, &body, out, err),
        Err(f) => failed(&host, &f, c.command.mutation(), err),
    }
}

mod admins;
mod cache;
mod dev_artifacts;
mod dev_builds;
mod dev_bundles;
mod dev_core_bootstraps;
mod dev_deployments;
mod dev_faults;
mod dev_os_actions;
mod dev_planned;
mod dev_runs;
mod dev_sessions;
mod devices_desired;
mod devices_set;
mod grant_writes;
mod groups;
mod import;
pub(crate) mod jobs;
mod me;
mod operations;
mod profiles;
mod sources;
mod system;
mod trust;

/// The console options that take no value (`console devices set`'s switches), which [`crate::profile::parse`] must not
/// pair with the next argument.
pub(crate) use devices_set::SWITCHES as VALUELESS_SWITCHES;

/// The console sub-commands' usage texts (`<prefix> serves `<verb> …`, …`), which `crate::commands`'s tests hold to
/// the command table (S2.19 slice 1a).
#[cfg(test)]
pub(crate) const SUB_USAGES: [&str; 19] = [
    admins::USAGE,
    me::USAGE,
    system::USAGE,
    dev_artifacts::USAGE,
    dev_builds::USAGE,
    dev_bundles::USAGE,
    dev_core_bootstraps::USAGE,
    dev_deployments::USAGE,
    dev_faults::USAGE,
    dev_os_actions::USAGE,
    dev_planned::USAGE,
    dev_runs::USAGE,
    dev_sessions::USAGE,
    devices_desired::USAGE,
    grant_writes::USAGE,
    groups::USAGE,
    jobs::USAGE,
    profiles::USAGE,
    sources::USAGE,
];

#[cfg(test)]
pub(crate) mod tests;
