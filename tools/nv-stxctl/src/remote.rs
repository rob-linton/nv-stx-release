//! The remote management client (WP-D0-05 PR-1; SEAM-17 §3.24.1 grammar, SEAM-13 §3.13 `mgmt-tls-v1`).
//!
//! `nv-stxctl --endpoint https://<host>[:<port>] --ca-file <mk.pem> [--token-file <path>] [--output agent|table|json|raw]
//! <command>`, commands:
//!
//! - `health show`;
//! - `capabilities show` and `readiness show` (S1.6 S6-R5): `GET /v1/capabilities` and `GET /v1/readiness`;
//! - `api get <path>` (S6-R5): a `GET` of one `/v1/` path, for example `/v1/openapi.json`, checked by `api_path`;
//! - `api call <operation> [<param>...] [--file <body.json>] [--if-match <generation>] [--idempotency-key <key>]` (S2.14,
//!   WP-D1-14 generated verbs, [`call`]): one call of any network route of the compiled registry, named by the
//!   OPERATION `api matrix` prints; method, path, body, `If-Match` and key rules are the registry row's, and so is the
//!   authority: a cluster-authority row is called at `--authority cluster` (S4.21), a node row at node authority;
//! - `api matrix` (S0.7 WP-M0-07 task 7): the node's action/role matrix, read from `GET /v1/openapi.json`: one row per
//!   operation with OPERATION, METHOD, PATH, ACTION (`x-nv-stx-action`) and ROLES (`x-nv-stx-roles`, `-` for none);
//! - `node footprint` (EX-D0-11): the node's core footprint report, `GET /v1/system/footprint`;
//! - `system metrics` (S4.22 step 2): the node's system-scope metrics, `GET /v1/system/metrics` (node administrators
//!   only); the answer is the Prometheus text exposition, not JSON, and a 2xx body goes to stdout byte for byte in
//!   both output modes, with no newline added;
//! - `node show [<node_id>]` (S1.6 S6-R8): `GET /v1/system/nodes/{node_id}`; without an ID it first reads `node_id`
//!   from `GET /v1/readiness` (one extra request, same session);
//! - `node roles [<node_id>]` and `node services [<node_id>]` (S1.6 S6-R12): `GET /v1/system/nodes/{node_id}/roles`
//!   and `.../services`, the ID taken from readiness as for `node show`;
//! - `node capabilities [<node_id>]` (ruling R24): `GET /v1/system/nodes/{node_id}/capabilities`, the development mode,
//!   production re-entry requirements and integrations, the ID taken from readiness as for `node show`;
//! - `system health show` (S6-R12): the node-authority health inventory, `GET /v1/system/health`;
//! - `system diagnostics show` (S1.6 task 5): the node's diagnostics, one bounded list of what the services, roles and
//!   health routes report plus the provider and storage SCC states, `GET /v1/system/diagnostics`;
//! - `node reservations show [--node <node_id>]` (G1-R2): the staging budget the agent enforces and what upload sessions
//!   hold of it, `GET /v1/system/nodes/{node_id}/reservations`, the ID taken from readiness when absent;
//! - `node inventory show [--node <node_id>]` (G2-R1): the node's inventory report,
//!   `GET /v1/system/nodes/{node_id}/inventory`, the ID taken from readiness when absent;
//! - `node accelerators show [--node <node_id>]` (S4.13 slice 1): the node's accelerator capability facts,
//!   `GET /v1/system/nodes/{node_id}/accelerators`, the ID taken from readiness when absent;
//! - `node storage-discoveries show [--node <node_id>]` (S1.6 task 5): what storage's read-only discovery pass found,
//!   `GET /v1/system/nodes/{node_id}/storage-discoveries`, the ID taken from readiness when absent;
//! - `node storage-pools adopt --mount <path> --fs-uuid <uuid> [--node <node_id>] [--idempotency-key <key>]` (q192 G5
//!   PR2): adopts a mounted XFS filesystem as a storage pool, `POST /v1/system/nodes/{node_id}/storage-pools/adopt` of
//!   `{"mount","fs_uuid"}` (the mount as given, the server applies the path rules; the fs UUID checked here as a
//!   canonical 8-4-4-4-12 UUID and sent lowercase), the ID taken from readiness when absent, under the caller's key or
//!   one [`idem::generate`] makes; a replayed answer (`Idempotent-Replayed: true`) is the same success;
//! - `platform baseline show [--node <node_id>]` (S1.6 task 5; SEAM-26 §3.10): the admitted preset's platform
//!   baseline, `GET /v1/system/nodes/{node_id}/platform-baseline`, the ID taken from readiness when absent;
//! - `system support-bundle create [--output-file <path>]` (G2-R4): `POST /v1/system/support-bundles`; the bundle goes
//!   to stdout, or with `--output-file` into a new file of mode 0600 (an existing path is refused before anything is
//!   sent, and the file is written only after a 2xx). `--output` already names the table|json rendering, so the
//!   file takes its own flag;
//! - `system logs list [--page-size <n>] [--cursor <cursor>] [--min-level error|warn|info]` (G1-R4): the agent's own
//!   log records, `GET /v1/system/logs`; the table is TIME SEV SVC MESSAGE, `--output json` the body; the next cursor
//!   and a non-zero `skipped` go to stderr;
//! - `events watch [--last-event-id <n>] [--max-seconds <s>]` (G1-R6, G1-R7): `GET /v1/events`, one line per event
//!   (`<id> <event> <data>`, `-` for no ID) as it arrives; exit 0 when the node ends the stream or after `<s>` seconds
//!   (1..=300, default 300), 13 when the connection fails or stays silent for twice the heartbeat interval;
//! - `racks snapshot --namespace <ns_…>` and `racks watch --namespace <ns_…> [--count <n>] [--duration <s>]` (S4.21,
//!   [`racks`]): the namespace's reliable rack view and its 1 Hz event stream, served only at cluster authority
//!   (`--authority cluster` or a cluster profile, the `agent.mgmt.cluster` endpoint; [`crate::profile`] refuses them
//!   at node authority before any connection);
//! - `metrics --namespace <ns_…>` (S4.22 task 2 slices 2-3): one namespace's metrics,
//!   `GET /v1/namespaces/{namespace_id}/observability/metrics`, at cluster authority only, as `racks snapshot` (the
//!   namespace is the only path parameter, checked `ns_…` text; the scope's tenant is the caller's own). A 2xx body
//!   goes to stdout byte for byte in both output modes, as `system metrics`': the exposition, or the one line
//!   `not recorded (recorder cap)` when the lb recorder could not admit every namespace. A namespace with no series is
//!   the server's 404, an error exit, never an empty exposition;
//! - `system observability validate --file <sinks.json>` (WP-D3-22 task 3): `POST
//!   /v1/system/observability/config/validate` of the file's exact bytes, a candidate `nv-stx.telemetry-sinks.v1`
//!   export-sink document (node administrators only; no side effects). The file holds no secret (SEAM-18 S5 forbids
//!   credentials in an endpoint), so any readable regular file of at most 65536 bytes is sent; the answer prints as
//!   any JSON body, and a refusal exits by its problem;
//! - `system observability apply --file <sinks.json> [--if-match <generation>] [--idempotency-key <key>]` (S4.22 S1):
//!   `PUT /v1/system/observability/config` of the file's exact bytes (at most 61440), under the key given (checked by
//!   the §3.14 validator) or one the OS CSPRNG makes, and `If-Match: "<generation>"` when given (the node needs it
//!   once a configuration is stored: take the generation from `show`); a failed apply names its key on stderr. That is
//!   `--output json|table`; under `--output agent` (the default) and with `--dry-run [--output …]` it is declarative
//!   (S2.19 slice 3, [`declarative`]): read, compare, `changed:false` with nothing sent when equal, else the `PUT` with
//!   `If-Match` set to the generation read; `--dry-run` sends no write, only the validate route, and prints the RFC
//!   6902 diff;
//! - `system observability get` (S2.19 slice 3): the same read as `show`, the stored configuration and its generation;
//! - `system observability alerts` (S4.22 S6): `GET /v1/system/observability/alerts`, the three built-in alerts with
//!   their state (`firing`, `ok` or `not_evaluated`), since and detail, printed as the JSON body;
//! - `system observability show` (S4.22 S1): `GET /v1/system/observability/config`, the stored generation and sinks
//!   (never an endpoint), and (S4.22 S2a) `provider`, the CP-006 process's instance and state as `/services` reports it;
//! - `config show` (S5c-R5): the node's configuration state, `GET /v1/system/config` (node administrators only); the
//!   table is NODE, GENERATION, DESIRED, DEVELOPMENT and VERIFICATION, then the footprint as `node footprint` prints it;
//! - `config export`: the redacted desired document, `POST /v1/system/config/export` with no body (node administrators
//!   only); it prints the JSON body;
//! - `config apply --file <desired.json> --if-match <generation> [--idempotency-key <key>]` (S1.6 part 3): `POST
//!   /v1/system/config/apply` of the file's exact bytes (at most 61440), under `If-Match: "<generation>"` (always: the
//!   generation `config show` reports, `0` before the first apply) and the key given (checked by the §3.14 validator)
//!   or one the OS CSPRNG makes; the answer prints as any JSON body, and a failed apply names its key on stderr;
//! - `config apply --merge <partial.json> [--idempotency-key <key>]` (CP-001 / S4.23 T2 (b) P1,
//!   [`declarative::config_merge`]): `GET /v1/system/config`, the file merged into the applied document (`services`
//!   entries matched by name, values deep-merged), then one `POST /v1/system/config/apply` under `If-Match` = the
//!   generation read; a 412 exits 6 and is never retried;
//! - `config webhook-file put <name> --kind key|trust-anchor --file <path> [--idempotency-key <key>]` (CP-001 / S4.23
//!   T2 (b) P1): `PUT /v1/system/config/webhook-files/{name}` of `{"kind","content_b64"}`, the file's bytes in padded
//!   standard base64 (a key from a 0600 file the caller owns); the answer (the path, the SHA-256 and the length) prints
//!   as any JSON body; the content is never printed;
//! - `config validate --file <desired.json>` (S1.6 task 5): `POST /v1/system/config/validate` of the file's exact bytes
//!   (at most 61440; node administrators only; no side effects, so no `If-Match` and no `Idempotency-Key`); the answer
//!   (the current generation and the redacted diff against the applied document) prints as any JSON body, and a
//!   refused document exits by its problem;
//! - `me show` (S0.7 WP-M0-07 task 7): the caller's own row of the role matrix, `GET /v1/me`; the table is key/value
//!   rows PRINCIPAL, LOGIN, AUDIENCE, ROLES (comma-joined, `-` for none), RESTRICTED, SESSION and EXPIRES (the access token's);
//! - `trust show` (S1.6 S6-R21): the package trust policy the node verifies under, `GET /v1/system/trust`
//!   (node administrators only; key IDs, algorithms and fingerprints, never the public key bytes); `trust get` (S2.19
//!   slice 13) is the same read, the declarative one: the policy and its generation;
//! - `trust apply --file <policy.json> [--dry-run] [--idempotency-key <key>] [--timestamp <envelope.dsse.json>]` (S2.19
//!   slice 13, [`declarative::trust`]): reads first, compares the canonical policy (each key by its proven
//!   fingerprint), and prints `changed:false` with nothing sent when they are equal; else `PUT /v1/system/trust` of the
//!   file's exact bytes under `If-Match` = the generation read and the caller's or a generated key, echoed. A stale
//!   generation exits 6. `--dry-run` sends nothing after the read (the node has no trust validate route): the RFC 6902
//!   diff and `"validated_by":"none"`;
//! - `operations list` and `operations show <op_id> [--wait[=<seconds>]]` (S1.6 S6-R17; WP-D1-14): `GET
//!   /v1/operations` and `GET /v1/operations/{op_id}`, the ID checked as SEAM-02 `op_…` text. With `--wait` (only on
//!   `operations show`; 300 s by default, 1..=3600) the read repeats with backoff until the state is terminal
//!   ([`wait_operation`]): succeeded exits 0, failed by its `error.detail_code`'s kind, cancelled 13, and a limit
//!   reached first 17 (accepted, never complete; per SEAM-17 §3.24.1 and SEAM-20 §3.26);
//! - `plugins upload <file.nvx> [--resume <upload_id>]` (S1.7 PR-3, [`upload`]): reserve, send the missing chunks,
//!   complete, then wait for the verification;
//! - `plugins uploads show <upload_id>` and `plugins uploads delete <upload_id>`;
//! - `plugins staged show <sha256:…>` (EX-D0-04): the staged artifact's configuration descriptor, before configure;
//! - `accounts list`, `accounts create --login <l> --roles <r>[,<r>] --password-file <f> [--idempotency-key <k>]` and
//!   `accounts disable <principal_id> [--idempotency-key <k>]` (S0.7 WP-M0-07 task 7): the node's local accounts
//!   (node administrators only); the password is read only from a 0600 file the caller owns, never argv. Without
//!   `--idempotency-key` a key is generated (WP-D1-14 task 3), and a failure ends with the key and its replay command;
//! - `console bindings show <binding_id>` (S1.9 slice 3): the card's console binding,
//!   `GET /v1/system/console-bindings/{binding_id}` (SEAM-17 §3.17.2's interim view; node administrators only);
//! - `console register --url https://<console>[:<port>] --ca-sha256 <64 hex> [--spki-sha256 <64 hex>]
//!   [--groups <g>[,<g>]...] [--idempotency-key <key>]` (WP-D1-16 task 1, `/nv-dev-core` step 4): registers the card
//!   with a console, `POST /v1/system/console-bindings` (node administrators only; SEAM-17 §3.17.2, SEAM-23 §3.5.1).
//!   The body is checked by the node's own validator ([`nv_stx_mgmt_api::console::RegisterConsoleRequest::validate`])
//!   before any connection, so a refused member (an `http://` URL, a missing or malformed anchor hash, a bad group
//!   list) is exit 2 with nothing sent. The 202 view (binding ID, user code, the card's fingerprint and
//!   `request_nonce_sha256`, the SHA-256 of the attempt's request nonce) goes to stdout as the card wrote it; the
//!   console administrator approves only the request whose fingerprint and nonce digest match the ones read from the
//!   card (CT-ID-17; SEAM-23 §3.4.3, nv-stx3's ruling of 21 November 2026). Without `--idempotency-key` a key is
//!   generated, and a failure ends with its replay command;
//! - `login --username <name> --password-file <path>|--password-ssm <name>|--password-prompt` and `logout` (WP-D1-14
//!   task 2, [`login`]): the password from the file, the operator host's SSM helper (S2.19 slice 2), or, only with
//!   `--password-prompt` (S2.19 D2), typed at a prompt on stdin with echo off when stdin is a terminal; `POST
//!   /v1/auth/sessions` writes the access token to the token file (0600, atomic), and `DELETE
//!   /v1/auth/sessions/current` ends the session, after which the token file is removed whatever the answer;
//! - `login --subject <subject> --key-file <path>` (S4.7, WP-D3-07 task 4, `login::keypair`): the `ref-keypair`
//!   provider login, the challenge signed with the Ed25519 key in the file (0600, owned), the token written as above;
//!   `--key-ssm <name>` (S2.19 slice 2) reads the same PEM text through the profile's `ssm_helper` instead.
//!
//! - A profile (S1.6 task 7, [`crate::profile`]) supplies `--endpoint`, `--ca-file`, `--output` and the token file;
//!   each explicit flag overrides the profile's value ([`parse_argv_with`]'s [`Fallback`]).
//! - `--token-file` holds a session's access token (`nvx1a_...`), the one line a login printed. A token is a secret,
//!   so it is read only from a regular file of mode 0600 or stricter that the caller owns (SEAM-17 §3.24.1,
//!   INV-MGT-37; S7-R3), and never from argv. Without it, and without a profile, the request carries no
//!   `Authorization` and gets the §3.8 401 (`GET /v1/health` needs a session, OD-MGT-27 (b)). `--token-ssm <name>`
//!   (S2.19 slice 2, [`crate::secrets`]) reads the token through the profile's `ssm_helper` instead, on the operator
//!   host only; it overrides the profile's token file, is refused with `--token-file` and at `login` and `logout`.
//!
//! - `--ca-file` is the node's `MK` certificate, the file the agent writes as `mgmt-ca.pem`. It names the
//!   `(NodeId, fingerprint)` pin (`MgmtPin::from_mk_certificate`), and the connection is verified only by SEAM-13's
//!   `mgmt_client_config(pin)`: chain shape, the pinned `MK`, the leaf under it. No OS trust store, no host name, no
//!   disabled verification.
//! - The node's identity is printed to stderr once the response arrived over the verified connection; the response
//!   body goes to stdout (a `204` prints nothing). `--output` (S6-R9, SEAM-17 §3.24.1) applies to every remote verb:
//!   `table` is the body followed by a newline (or the verb's table); `json` and `raw` are the body bytes exactly as
//!   received. `agent`, the default (S2.19 slice 2, D1), runs the verb as `json` and prints `crate::agent`'s envelope.
//!   `yaml` is refused as a usage error until a slice needs it.
//! - Each request goes on its own verified connection (`Connection: close`).
//! - Exit codes (SEAM-20 §3.26): 0 for a 2xx; a problem document exits by its kind and effect (`unauthenticated` is
//!   3); a refused handshake or a failed connection is 13 (`transport_failure`, nothing done), but a mutation whose
//!   request was sent and whose answer never came is 12 (`outcome_unknown`); usage and an unreadable CA file are 2; an
//!   unrecognisable response is 1.
//! - `plugins install <sha256:…> [--instance <cp-NNN>] [--expected-generation <n>] [--idempotency-key <key>]` (WP-D0-07
//!   S1.7 PR-2): `POST /v1/system/plugin-installations` with the v1 `InstallationCreate` body (desired state
//!   `active`; `--expected-generation` defaults to 0, the SEAM-17 owner ruling). The instance, when given (the provider
//!   form), must be a SEAM-19 `HOSTABLE_PROVIDERS` entry; without it (the plugin form, S4.23 T2 P4) the body names no
//!   `target_instance` and the agent decides by the staged release's kind. As for `trust update` (SEAM-17 §3.24.1), the key is the one given, else one from the
//!   OS CSPRNG ([`idem`]); every failure after the request was built ends with one stderr line naming the key and the
//!   replay command. The 202 names the operation to follow with `operations show <op_id> --wait`.
//! - `--wait[=<seconds>]` on `plugins install`, `plugins installations set-state` and `plugins installations revoke`
//!   (S2.19 slice 9): each verb's 2xx (`InstallationAccepted`, `InstallationAccepted` and `InstallationRevoked`) names
//!   its `plugin_installation` operation; the verb's request is sent exactly as without the flag, once, and then
//!   [`wait_operation`] follows `operation.id` as `operations show <op_id> --wait[=<seconds>]` does, with the same
//!   limits and exits. A poll that gets no answer after the verb's 2xx exits 17 (accepted, outcome unread), never 13.
//!   The 2xx body is not printed under `--wait`, so each of its §3.9 `warnings` (INV-MGT-21's plugin-change warning)
//!   goes to stderr first, one `warning <code>: <text>` line each.
//! - `service-upgrades plan <sha256:…> [--kind native-dependency|data-service] [--idempotency-key <key>]` and
//!   `service-upgrades start <upgrade_id> [--wait [--wait-timeout-s <s>]] [--idempotency-key <key>]` (S2.2 task 7b;
//!   the data-service kind and `--wait`: the storage role's admission by nv-stxctl alone): `POST
//!   /v1/system/service-upgrades` with the body `{"artifact_kind":<kind>,"staged_artifact_digest":…}` (`--kind`
//!   defaults to `native-dependency`; any other value is a usage error), and `POST
//!   /v1/system/service-upgrades/{upgrade_id}/start` with no body. The artifact is staged first with `plugins upload
//!   <file.nvx>`, which stages any kind. The key is handled as for `plugins install`. Without `--wait` the upgrade's
//!   state is read with `api get /v1/system/service-upgrades/<upgrade_id>`; with it ([`wait_service_upgrade`]) the
//!   start is sent once and `GET /v1/system/service-upgrades/{upgrade_id}` follows every 2 s until the view (read with
//!   `nv-stx-mgmt-api`'s `ServiceUpgradeView` and its `check`) is `activated` or `installed` (0), `failed` (its
//!   failure's exit), or the limit is reached (17: the upgrade continues on the node).
//! - `upgrades plan <sha256:…> --expected-core-generation <n> --expected-config-generation <n>
//!   --expected-development-epoch <n> [--drain-deadline <s>] [--idempotency-key <key>]`, `upgrades start <upgrade_id>
//!   [--idempotency-key <key>]` and `upgrades show <upgrade_id>` (S2.3, WP-D1-03 G9): the core upgrade, `POST
//!   /v1/system/upgrades` with a strict `UpgradePlanRequest` (`artifact_kind` `core`; drain `not_required`, or
//!   `required` with the deadline given), `POST /v1/system/upgrades/{upgrade_id}/start` with no body, and `GET
//!   /v1/system/upgrades/{upgrade_id}`. The three expected values are the node's now (SEAM-17 §3.15: a mismatch is
//!   `ERR_REVISION_CONFLICT`, never guessed by the CLI); keys as for `service-upgrades`.
//! - `trust update --file <policy.json> --if-match <generation> [--idempotency-key <key>]` (S6-R26; WP-D1-14):
//!   `PUT /v1/system/trust`. Per SEAM-17 §3.24.1 it sends the key given (checked by the §3.14 validator), else one the
//!   CLI generates from the OS CSPRNG ([`idem`]; a failed source exits 1 with nothing sent). Per SEAM-20 §3.26, every
//!   failure after the request was built (a non-2xx answer, a lost answer at 12, no connection at 13) ends with one
//!   stderr line naming the key and the replay command; a success prints nothing more, so stdout stays the body.
//! - `trust update ... --timestamp <envelope.dsse.json>` (finding F3 of #2150): the trust-root-signed timestamp
//!   envelope the policy's `freshness` block came from, its exact bytes as unpadded base64url in
//!   `X-Nv-Stx-Trust-Timestamp` (read once, a regular file whose encoding fits the 16 KiB header bound). The node needs
//!   it whenever `freshness` changes and binds the key to it, so a replay names it too.
//! - `trust update ... --retry` (WP-D1-14; a bare flag, only on `trust update`): per SEAM-20 §3.10 (management mutation
//!   lost response) and §3.12 profile `cli.mutation`, at most 3 attempts, each on its own verified connection with the
//!   SAME key and the SAME body (the file is read once). It retries a transport failure (sent or not), a problem whose
//!   `retry.class` is `backoff` or `reconcile` or whose `effect` is `unknown`, and a 429 or 503 without a problem; it
//!   never retries a 2xx, an `effect` of `committed` or `partial`, or any other answer ([`idem::retry_reason`]).
//!   The pause before attempt n+1 is full jitter in [0, min(5 s, 200 ms × 2^(n-1))], raised to the problem's
//!   `retry.after_ms` and capped at 30 s; one stderr line announces it. The last attempt prints and exits as without
//!   `--retry`, and when the attempts ran out the key line ends with " after 3 attempts".

pub(crate) mod declarative;
pub(crate) mod idem;
pub(crate) mod import_dir;
pub(crate) mod upload;

pub(crate) mod login;

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_errors::map::cli::{EXIT_ACCEPTED, exit_code};
use nv_stx_errors::map::problem::Problem;
use nv_stx_errors::{Effect, ErrorKind, registry};
use nv_stx_identity::cert::pem_certificates;
use nv_stx_identity::tls::mgmt::{MgmtPin, mgmt_client_config};
use nv_stx_mgmt_api::audit::{
    AUDIT_PATH, AuditItemView, AuditListView, PARAM_CURSOR, PARAM_PAGE_SIZE,
};
use nv_stx_mgmt_api::auth::{ME_PATH, MeView};
use nv_stx_mgmt_api::config::{
    CONFIG_PATH, NodeConfigView, VerificationPolicyView, export_request,
};
use nv_stx_mgmt_api::console::{CONSOLE_BINDINGS_PATH, ExpectedTrust, RegisterConsoleRequest};
use nv_stx_mgmt_api::discovery::{
    CAPABILITIES_PATH, Capabilities, OPENAPI_PATH, READINESS_PATH, SYSTEM_HEALTH_PATH,
};
use nv_stx_mgmt_api::events::{HEARTBEAT_SECONDS, MAX_STREAM_SECONDS, SseParser, events_request};
use nv_stx_mgmt_api::footprint::FOOTPRINT_PATH;
use nv_stx_mgmt_api::health::{HEALTH_PATH, RequestError, get_request};
use nv_stx_mgmt_api::installation::{
    DESIRED_DISABLED, DESIRED_ENABLED, INSTALLATIONS_PATH, InstallationPatch, REVOKE_SUFFIX,
    RevokeRequest, TEARDOWN_DRAIN, TEARDOWN_PARAM,
};
use nv_stx_mgmt_api::logs::{LOGS_PATH, LogListView, MinLevel, PARAM_MIN_LEVEL};
use nv_stx_mgmt_api::metrics::METRICS_PATH;
use nv_stx_mgmt_api::node::{NODES_PATH, capabilities_path, roles_path, services_path};
use nv_stx_mgmt_api::operation::OperationState;
use nv_stx_mgmt_api::ownership::{NodeOwnershipView, resource_ownership_path};
use nv_stx_mgmt_api::package::UploadClient;
use nv_stx_mgmt_api::reservations::{NodeReservationsView, reservations_path};
use nv_stx_mgmt_api::resource_policy::{NodeResourcePolicyView, resource_policy_path};
use nv_stx_mgmt_api::service_upgrade::{
    SERVICE_UPGRADES_PATH, ServiceUpgradeState, ServiceUpgradeView,
};
use nv_stx_mgmt_api::topology::{NodeTopologyView, topology_path};
use nv_stx_mgmt_api::trust::TRUST_PATH;
use nv_stx_types::ArtifactKind;
use nv_stx_types::id::{
    BackupPolicyId, BindingId, BucketId, CheckpointId, ConsoleBindingId, IngressGroupId,
    InstallationId, NamespaceId, NodeId, OperationId, PackageUploadId, PrincipalId, RoleBindingId,
    TenantId,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};

use crate::commands::lex;
use crate::secrets::{SecretSource, SsmRef};

mod call;
mod family;
// WP-D3-14 task 5: `keys unseal-share submit --share-fd N` and the `keys unseal-share status` table
mod unseal;
// S4.21: `racks snapshot` and `racks watch`, the commands this build serves at cluster authority
pub(crate) mod racks;
// S4.20 P1b-3c1: `usage metered`, one namespace's metered usage at cluster authority
pub(crate) mod usage;

/// The usage line.
pub(crate) const USAGE: &str = "usage: nv-stxctl [--profile <name>] [--authority node|console|cluster] --endpoint https://<host>[:<port>] --ca-file <path> [--token-file <path> | --token-ssm <parameter>] [--output agent|table|json|raw] <command>\n       \
     (a profile in $XDG_CONFIG_HOME/nv-stxctl/config.toml supplies --endpoint, --ca-file, --output and the token file; a flag overrides it; --token-ssm reads the session token through the profile's ssm_helper on the operator host, for every verb but login and logout)\n\
     commands: health show\n          \
     capabilities show\n          \
     backup status | billing status | platform status   (the family's feature state; exit 9 until installed)\n          \
     readiness show\n          \
     api get <path>\n          \
     api matrix\n          \
     api call <operation> [<param>...] [--file <body.json>] [--if-match <generation>] [--idempotency-key <key>]   (at the row's authority: a cluster row with --authority cluster)\n          \
     node footprint\n          \
     node show [<node_id>]\n          \
     node roles [<node_id>]\n          \
     node services [<node_id>]\n          \
     node capabilities [<node_id>]\n          \
     node ownership list [--node <node_id>]\n          \
     node topology show [--node <node_id>]\n          \
     node resource-policy get [--node <node_id>]\n          \
     node reservations show [--node <node_id>]\n          \
     node inventory show [--node <node_id>]\n          \
     node accelerators show [--node <node_id>]\n          \
     node storage-discoveries show [--node <node_id>]\n          \
     node storage-pools adopt --mount <path> --fs-uuid <fs_uuid> [--node <node_id>] [--idempotency-key <key>]   (key generated when absent; the fs UUID sent lowercase)\n          \
     platform baseline show [--node <node_id>]   (the admitted preset's platform baseline)\n          \
     system health show\n          \
     system diagnostics show   (services, roles, health, providers and the storage SCC in one list)\n          \
     system support-bundle create [--output-file <path>]   (stdout, or a new 0600 file; an existing path is refused)\n          \
     system audit list [--page-size <n>] [--cursor <cursor>]\n          \
     system logs list [--page-size <n>] [--cursor <cursor>] [--min-level error|warn|info]\n          \
     events watch [--last-event-id <n>] [--max-seconds <s>]   (one line per event; 1..=300 s, default 300)\n          \
     system metrics\n          \
     system observability validate --file <sinks.json>\n          \
     system observability apply --file <sinks.json> [--dry-run] [--if-match <generation>] [--idempotency-key <key>]   (agent output: reads first, writes only a change under If-Match = the generation read; --dry-run: diff and server validation, no write)\n          \
     system observability show\n          \
     system observability get\n          \
     system observability alerts\n          \
     config show\n          \
     config export\n          \
     config apply --file <desired.json> --if-match <generation> [--idempotency-key <key>]   (--if-match 0 before the first apply)\n          \
     config apply --merge <partial.json> [--idempotency-key <key>]   (reads, merges services by name, applies under the generation read)\n          \
     config validate --file <desired.json>   (no side effects)\n          \
     config webhook-file put <name> --kind key|trust-anchor --file <path> [--idempotency-key <key>]   (a key from a 0600 file the caller owns; the content is never printed)\n          \
     accounts list\n          \
     accounts create --login <login> --roles <role>[,<role>] --password-file <file> [--idempotency-key <key>]   (key generated when absent; or --password-ssm <parameter> for the file, through the profile's ssm_helper)\n          \
     accounts disable <principal_id> [--idempotency-key <key>]   (key generated when absent)\n          \
     keys unseal-share submit --share-fd <n>   (one officer share, its raw bytes on an inherited descriptor, never an argument; a KMS card, node.admin)\n          \
     keys unseal-share status   (the KMS's seal state, threshold and held share count; a KMS card, any node role)\n          \
     me show\n          \
     search --tenant <tenant_id> --namespace <namespace_id> --bucket <name> [--prefix <p>] [--content-type <t> | [--size-min <bytes>] [--size-max <bytes>]] [--page-size <n>] [--cursor <cursor>] [--count] [--facet <field>]...   (--authority cluster: the agent.mgmt.cluster endpoint)\n          \
     index list --tenant <tenant_id> --namespace <namespace_id> --bucket-id <bucket_id>   (--authority cluster)\n          \
     bucket versions --tenant <tenant_id> --namespace <namespace_id> --bucket-id <bucket_id>   (--authority cluster)\n          \
     job reprocess --namespace <namespace_id> --bucket-id <bucket_id> --object-key <key> --version-id <version_id|null> [--idempotency-key <key>]   (--authority cluster; queues one job.requested job of that exact version; null is the null version, never the latest)\n          \
     tenant show --tenant <tenant_id>   (--authority cluster)\n          \
     tenant list   (--authority cluster)\n          \
     namespace show --namespace <namespace_id>   (--authority cluster; the tenant is the caller's own)\n          \
     namespace list --tenant <tenant_id>   (--authority cluster)\n          \
     bucket show --namespace <namespace_id> --bucket-id <bucket_id>   (--authority cluster; the tenant is the caller's own)\n          \
     bucket list --namespace <namespace_id>   (--authority cluster; the tenant is the caller's own)\n          \
     user show --tenant <tenant_id> --user <principal_id>   (--authority cluster)\n          \
     user list --tenant <tenant_id>   (--authority cluster)\n          \
     user create --tenant <tenant_id> --namespace <namespace_id> --secret-out <new file> [--idempotency-key <key>]   (--authority cluster, a system super administrator; the user and its first S3 credential in a namespace of the tenant, body {\"namespace_id\":…,\"initial_s3_credential\":true}; the secret goes only to --secret-out, a new 0600 file in the s3 --credentials form, and is never printed; a replay of a committed create answers its IDs with no secret; key generated when absent)\n          \
     namespace keys list --namespace <namespace_id>   (--authority cluster, namespace.key-admin; the key lineages, metadata only: Active and next version)\n          \
     namespace keys show --namespace <namespace_id> <key_id>   (--authority cluster, namespace.key-admin; one lineage and its versions' states, metadata only)\n          \
     namespace keys rotate --namespace <namespace_id> <key_id> --idempotency-key <key>   (--authority cluster, namespace.key-admin; no body; the next version becomes Active; the key is required, never generated: rerun with the same key and the KMS answers the first rotation instead of rotating again)\n          \
     namespace keys revoke --namespace <namespace_id> <key_id> --key-version <n> --reason <reason> --idempotency-key <key>   (--authority cluster, namespace.key-admin; body {\"version\":\"<n>\",\"reason\":…}; the reason is security_incident, key_compromised, admission_revoked, namespace_suspended, member_removed, policy_change or operator_request; the key is required, never generated)\n          \
     tenant create <tenant_name> [--idempotency-key <key>]   (--authority cluster, a system super administrator; body {\"name\":…}, a SEAM-02 tenant name; the 201 names the tenant and its root principal, which has no credential yet; key generated when absent)\n          \
     namespace restores create --namespace <namespace_id> <policy_id> --target-mode replace|rollback --trust-anchor <spki_base64> [--seq <n>] [--idempotency-key <key>]   (--authority cluster, the tenant root; plans a restore of the policy's latest accepted checkpoint, or of checkpoint n, into the same namespace, scope namespace; the anchor is the 124-character base64 DER SubjectPublicKeyInfo of a P-256 public key; key generated when absent)\n          \
     namespace restores show --namespace <namespace_id> <restore_id>   (--authority cluster, the tenant root; the anchor only as its fingerprint)\n          \
     namespace restores abort --namespace <namespace_id> <restore_id> [--idempotency-key <key>]   (--authority cluster, the tenant root; a planned restore; no body; key generated when absent)\n          \
     bucket plugin-bindings config options --namespace <namespace_id> --bucket-id <bucket_id> <plugin_binding_id> --field <field_id> [--search <text>] [--cursor <cursor>] [--page-size <n>]   (--authority cluster, the bucket owner; one page of the field's dynamic choices; non-mutating, no key; page size 1..=200, the cursor a next_cursor an earlier page answered)\n          \
     racks snapshot --namespace <namespace_id>   (--authority cluster: the agent.mgmt.cluster endpoint, pinned by the node's MK file)\n          \
     racks watch --namespace <namespace_id> [--count <n>] [--duration <s>]   (--authority cluster; stops after n baseline events, 1..=1000, default 10, or s seconds, 1..=300, default 300)\n          \
     racks sessions create --namespace <namespace_id> --ticket-out <new file> [--publisher <publisher_id>]   (--authority cluster; a 30 Hz fast-session ticket for a native client, no key: it changes no state; the ticket is a credential and goes only to --ticket-out, a new 0600 file; its expiry, URL and endpoint digest are printed)\n          \
     metrics --namespace <namespace_id>   (--authority cluster; the namespace's Prometheus text, or `not recorded (recorder cap)`)\n          \
     usage metered --tenant <tenant_id> --namespace <namespace_id> --from <epoch_ms> --to <epoch_ms> [--meter <meter_id>] [--after <cursor>] [--limit <n>]   (--authority cluster; provisional, at most 24 ledger intervals; the next cursor on stderr)\n          \
     namespace security-profile set --namespace <namespace_id> --file <profile.json> --if-match <revision> [--idempotency-key <key>]   (--authority cluster; the file's exact bytes, at most 4096; key generated when absent)\n          \
     namespace role-bindings grant --namespace <namespace_id> --principal <principal_id> --role namespace.admin|namespace.key-admin [--idempotency-key <key>]   (--authority cluster; key generated when absent)\n          \
     namespace role-bindings revoke --namespace <namespace_id> <role_binding_id> [--idempotency-key <key>]   (--authority cluster; key generated when absent)\n          \
     bucket plugin-bindings create --namespace <namespace_id> --bucket-id <bucket_id> --file <binding.json> [--idempotency-key <key>]   (--authority cluster; the file's exact bytes, at most 8192; no If-Match: a create has no revision; key generated when absent)\n          \
     bucket plugin-bindings show --namespace <namespace_id> --bucket-id <bucket_id> <plugin_binding_id>   (--authority cluster; the binding's desired and effective state at its generation)\n          \
     bucket plugin-bindings enable --namespace <namespace_id> --bucket-id <bucket_id> <plugin_binding_id> [--idempotency-key <key>]   (--authority cluster; no body; key generated when absent)\n          \
     bucket plugin-bindings disable --namespace <namespace_id> --bucket-id <bucket_id> <plugin_binding_id> [--teardown drain|cancel] [--idempotency-key <key>]   (--authority cluster; body {\"teardown\":…}, drain by default; key generated when absent)\n          \
     bucket plugin-bindings config show --namespace <namespace_id> --bucket-id <bucket_id> <plugin_binding_id>   (--authority cluster; values, revision and schema_digest)\n          \
     bucket plugin-bindings config set --namespace <namespace_id> --bucket-id <bucket_id> <plugin_binding_id> --file <config.json> --if-match <revision> [--idempotency-key <key>]   (--authority cluster; the file's exact bytes, at most 32768; <revision> is config show's revision, sent as \"r<revision>\"; key generated when absent)\n          \
     system membership show   (--authority cluster; the cluster's storage members and the record's ETag)\n          \
     system membership declare <node_id> --if-match <revision> [--idempotency-key <key>]   (--authority cluster; --if-match 0 before the first declare; key generated when absent)\n          \
     system membership drain <node_id> --if-match <revision> [--idempotency-key <key>]   (--authority cluster; key generated when absent)\n          \
     system membership remove <node_id> --if-match <revision> [--idempotency-key <key>]   (--authority cluster; key generated when absent)\n          \
     system role-bindings grant --principal <principal_id> --role system.super-admin|system.infrastructure-admin [--not-after <rfc3339>] [--idempotency-key <key>]   (--authority cluster; --not-after as 2026-12-31T00:00:00.000Z; key generated when absent)\n          \
     system ingress-groups show <ingress_group_id>   (--authority cluster)\n          \
     system ingress-groups frontend-config <ingress_group_id> --frontend <token>   (--authority cluster; the frontend's rendered HAProxy configuration)\n          \
     system ingress-groups apply <ingress_group_id> --file <group.json> --if-match <revision> [--idempotency-key <key>]   (--authority cluster; the file's exact bytes, at most 16384; --if-match 0 creates only; key generated when absent)\n          \
     tenant limits show --tenant <tenant_id>   (--authority cluster; the ETag and the body's etag are \"r<n>\": n is the revision `tenant limits set` takes)\n          \
     tenant limits set --tenant <tenant_id> --file <limits.json> --if-match <revision> [--idempotency-key <key>]   (--authority cluster, a super administrator; --if-match n of show's etag \"r<n>\", configured_generation + 1, 1 before any document; the file's exact bytes, at most 16384; key generated when absent)\n          \
     namespace limits show --namespace <namespace_id>   (--authority cluster; the ETag and the body's etag are \"r<n>\": n is the revision `namespace limits set` takes)\n          \
     namespace limits set --namespace <namespace_id> --file <limits.json> --if-match <revision> [--idempotency-key <key>]   (--authority cluster; --if-match n of show's etag \"r<n>\", configured_generation + 1, 1 before any document; the file's exact bytes, at most 16384; key generated when absent)\n          \
     user limits show --tenant <tenant_id> --user <principal_id>   (--authority cluster; no ETag: each namespace's grant_generation)\n          \
     user limits set --tenant <tenant_id> --user <principal_id> --file <limits.json> --if-match <revision> [--idempotency-key <key>]   (--authority cluster, the tenant root; --if-match is every changing entry's grant_generation + 1, 1 for no grant yet; the file's exact bytes, at most 16384; key generated when absent)\n          \
     tenant usage show --tenant <tenant_id>   (--authority cluster; the sum of the tenant's namespaces', a lower bound when coverage is partial; no ETag)\n          \
     namespace usage show --namespace <namespace_id>   (--authority cluster; per dimension and bucket owner, a lower bound when coverage is partial; no ETag)\n          \
     system time-policy show   (--authority cluster; the cluster's trusted-time policy, its ETag \"r<generation>\")\n          \
     system time-policy set --file <policy.json> --if-match <generation> [--idempotency-key <key>]   (--authority cluster; the file's exact bytes, at most 16384; --if-match 0 expects no policy, n the generation `time-policy show` answered; key generated when absent)\n          \
     bucket integrity show --namespace <namespace_id> --bucket-id <bucket_id>   (--authority cluster; its ETag \"r<bucket_policy_generation>\")\n          \
     bucket integrity set --namespace <namespace_id> --bucket-id <bucket_id> --file <integrity.json> --if-match <revision> [--idempotency-key <key>]   (--authority cluster; the file's exact bytes, at most 4096; --if-match the revision `bucket integrity show` answered; key generated when absent)\n          \
     bucket ownership transfer --namespace <namespace_id> --bucket-id <bucket_id> --new-owner <principal_id> --if-match <generation> [--idempotency-key <key>]   (--authority cluster; body {\"new_owner_principal_id\":…}; --if-match the bucket's policy generation, the revision `bucket integrity show` answered; key generated when absent)\n          \
     namespace backup-policies create --namespace <namespace_id> --file <policy.json> [--idempotency-key <key>]   (--authority cluster; the file's exact bytes, at most 4096; key generated when absent)\n          \
     namespace backup-policies show --namespace <namespace_id> <policy_id>   (--authority cluster)\n          \
     namespace backup-policies verify --namespace <namespace_id> <policy_id> --seq <n> --trust-anchor <spki_base64>   (--authority cluster; non-mutating, no key; the anchor is the 124-character base64 DER SubjectPublicKeyInfo of a P-256 public key; exits 0 only when the answer says \"verified\": true, 14 (integrity failure) when it does not, and the usual HTTP and transport codes otherwise)\n          \
     namespace backups create --namespace <namespace_id> --policy <policy_id> [--idempotency-key <key>]   (--authority cluster; opens the policy's next Full checkpoint, body {\"policy_id\":…}; key generated when absent)\n          \
     namespace backups show --namespace <namespace_id> <checkpoint_id>   (--authority cluster; the checkpoint's state, sequence, kind and barrier)\n          \
     namespace backups export --namespace <namespace_id> <checkpoint_id> [--idempotency-key <key>]   (--authority cluster, the tenant root; exports the namespace's current objects, the accepted checkpoint as provenance; no body; the 202 names the export, followed with `namespace backups exports show`; key generated when absent)\n          \
     namespace backups exports show --namespace <namespace_id> <checkpoint_id> <export_id>   (--authority cluster, the tenant root; the export's state open, completed or failed, its package root and, once completed, its manifest digest and counts)\n          \
     tenant plugin-installations create --tenant <tenant_id> <sha256:…> --hooks <hook>[,<hook>]... [--idempotency-key <key>]   (--authority cluster, the tenant root; the release staged on the storage node and the 1-26 distinct hooks its bindings may subscribe; no If-Match: a create has no revision; key generated when absent)\n          \
     tenant plugin-installations list --tenant <tenant_id>   (--authority cluster, the tenant root; every installation, never paged)\n          \
     tenant plugin-installations show --tenant <tenant_id> <installation_id>   (--authority cluster, the tenant root; its ETag \"r<generation>\")\n          \
     tenant plugin-installations enable --tenant <tenant_id> <installation_id> [--idempotency-key <key>]   (--authority cluster, the tenant root; no body, no If-Match; the generation after the change; key generated when absent)\n          \
     tenant plugin-installations disable --tenant <tenant_id> <installation_id> [--idempotency-key <key>]   (--authority cluster, the tenant root; no body, no If-Match; the generation after the change; key generated when absent)\n          \
     namespace create --tenant <tenant_id> <namespace_name> [--idempotency-key <key>]   (--authority cluster, a system super administrator; body {\"name\":…}, a SEAM-02 namespace name; the namespace ID is the storage kernel's; key generated when absent)\n          \
     user s3-credentials create --tenant <tenant_id> --user <principal_id> --namespace <namespace_id> --secret-out <new file> [--idempotency-key <key>]   (--authority cluster, a system super administrator; body {\"namespace_id\":…}; the secret goes only to --secret-out, a new 0600 file in the s3 --credentials form, and is never printed; a replay answers the IDs with no secret; key generated when absent)\n          \
     user s3-credentials revoke --tenant <tenant_id> --user <principal_id> --namespace <namespace_id> <credential_id> [--idempotency-key <key>]   (--authority cluster, a system super administrator; body {\"namespace_id\":…}; the same answer for a credential already revoked; key generated when absent)\n          \
     trust show\n          \
     trust get\n          \
     trust apply --file <policy.json> [--dry-run] [--idempotency-key <key>] [--timestamp <envelope.dsse.json>]   (reads first, writes only a change under If-Match = the generation read; --dry-run: the RFC 6902 diff, no write, validated_by none: the node has no trust validate route)\n          \
     trust update --file <policy.json> --if-match <generation> [--idempotency-key <key>] [--retry] [--timestamp <envelope.dsse.json>]   (key generated when absent; --retry: up to 3 attempts, same key; a changed freshness needs its root-signed timestamp)\n          \
     trust reprovision --file <policy.json> [--over-unreadable <n>]   (local: sudo, agent.admin.local; no --endpoint)\n          \
     operations list\n          \
     operations show <op_id> [--wait[=<seconds>]]   (poll until terminal; default 300 s, 1..=3600; a timeout exits 17)\n          \
     plugins upload <file.nvx> [--resume <upload_id>]\n          \
     plugins import-dir <dir>   (stages a profile bundle: its pinned *.nvx, then the profile; installs nothing)\n          \
     plugins uploads show <upload_id>\n          \
     plugins uploads delete <upload_id>\n          \
     plugins staged show <sha256:…>   (a staged artifact's identity and configuration descriptor)\n          \
     plugins install <sha256:…> [--instance <cp-NNN>] [--expected-generation <n>] [--idempotency-key <key>] [--wait[=<seconds>]]   (--instance for a provider release, none for a plugin; default generation 0; key generated when absent; --wait polls the answer's operation as operations show --wait does)\n          \
     plugins staged delete <sha256:…> [--idempotency-key <key>]   (a staged artifact no installation references; key generated when absent)\n          \
     plugins installations list [--page-size <n>] [--cursor <cursor>]   (one page; the next cursor goes to stderr)\n          \
     plugins installations show <installation_id>\n          \
     plugins installations set-state <installation_id> --desired enabled|disabled --if-match <revision> [--idempotency-key <key>] [--wait[=<seconds>]]   (the revision show reports; key generated when absent; --wait as for plugins install)\n          \
     plugins installations remove <installation_id> [--teardown drain|cancel] [--idempotency-key <key>]   (default drain; key generated when absent)\n          \
     plugins installations revoke <installation_id> --reason <text> [--mode drain|cancel] [--idempotency-key <key>] [--wait[=<seconds>]]   (default drain; key generated when absent; --wait as for plugins install)\n          \
     service-upgrades plan <sha256:…> [--kind native-dependency|data-service] [--idempotency-key <key>]   (an artifact staged by plugins upload; default kind native-dependency; key generated when absent)\n          \
     service-upgrades start <upgrade_id> [--wait] [--wait-timeout-s <s>] [--idempotency-key <key>]   (key generated when absent; --wait polls every 2 s until activated or installed, 1..=3600 s, default 600; a timeout exits 17)\n          \
     upgrades plan <sha256:…> --expected-core-generation <n> --expected-config-generation <n> --expected-development-epoch <n> [--drain-deadline <s>] [--idempotency-key <key>]   (a staged core; config 0 = none applied; drain not required unless a deadline is given)\n          \
     upgrades start <upgrade_id> [--idempotency-key <key>]   (key generated when absent)\n          \
     upgrades show <upgrade_id> [--wait] [--wait-timeout-s <s>]   (--wait polls every 2 s until completed, cancelled, reverted or failed, 1..=3600 s, default 600; a timeout exits 17)\n          \
     upgrades list   (a reserved row (stage M1): the node answers 501, exit 9)\n          \
     service-upgrades list   (a reserved row (stage D1): the node answers 501, exit 9)\n          \
     service-upgrades show <upgrade_id>\n          \
     service-upgrades cancel <upgrade_id> [--idempotency-key <key>]   (a reserved row (stage D1): the node answers 501, exit 9; key generated when absent)\n          \
     console bindings show <binding_id>\n          \
     console register --url https://<console>[:<port>] --ca-sha256 <64 hex> [--spki-sha256 <64 hex>] [--groups <g>[,<g>]...] [--idempotency-key <key>]   (key generated when absent)\n          \
     console devices list   (--authority console, pinned by --pin sha256:<console ca_sha256>, not --ca-file)\n          \
     console devices show <node_id>   (--authority console)\n          \
     console devices set <node_id> --if-match <rev> [--label k=v]... [--no-labels] [--group gp_...]... [--no-groups] [--actions <a,b>]   (--authority console; each given set is replaced whole)\n          \
     console devices desired-state get <node_id>   (--authority console; stderr names the ETag \"r<revision>\")\n          \
     console devices desired-state put <node_id> --if-match <rev> --file <json>   (--authority console; the file replaces the whole desired state; a stale revision is 412)\n          \
     console devices desired-state apply <node_id> --file <json> [--dry-run] [--idempotency-key <key>]   (--authority console; reads first, writes only a change under If-Match = the revision read; --dry-run: the RFC 6902 diff, no write, validated_by none)\n          \
     console devices revoke <node_id> [--reason <text>]   (--authority console)\n          \
     console devices remove <node_id>   (--authority console)\n          \
     console authorizations list [--user-code <code>]   (--authority console)\n          \
     console authorizations approve <user_code> --fingerprint nvfp1:... --request-nonce-sha256 <64 hex> [--actions <a,b>] [--reason <text>]   (--authority console; both from the card's console register answer)\n          \
     console authorizations deny <user_code> [--reason <text>]   (--authority console)\n          \
     console trust show   (--authority console)\n          \
     console trust set --file <policy.json> --if-match <generation> [--timestamp <envelope.dsse.json>]   (--authority console; a changed freshness needs its root-signed timestamp)\n          \
     console grants list   (--authority console)\n          \
     console grants show <eg_id>   (--authority console)\n          \
     console authorizations show <authorization_id>   (--authority console; one device authorization by its dz_ ID)\n          \
     console me show   (--authority console; the administrator the token belongs to)\n          \
     console me login-credentials set --current-password-file <path> --new-password-file <path>   (--authority console; each a 0600 file you own, or instead --current-password-ssm <parameter> and --new-password-ssm <parameter>, each through the profile's ssm_helper, one source per password; the console then ends every session of this administrator)\n          \
     console audit lookup <request_id>   (--authority console; whether the console's audit holds a record of that request)\n          \
     console metrics   (--authority console; console.admin only; the Prometheus text, byte for byte)\n          \
     console profile list   (--authority console)\n          \
     console packages uploads delete <upload_id>   (--authority console; aborts the caller's own open upload)\n          \
     login --username <name> --password-file <path> | --password-ssm <parameter> | --password-prompt   (one source: a 0600 file you own, the profile's ssm_helper on the operator host, or a terminal prompt with echo off only when asked for; no --password; node, console or cluster authority)\n          \
     login --subject <subject> --key-file <path> | --key-ssm <parameter>   (ref-keypair: a 0600 file you own holding a PEM PKCS#8 Ed25519 key, or that PEM text through the profile's ssm_helper on the operator host; node authority)\n          \
     logout   (node, console or cluster authority)\n          \
     profile list\n          \
     profile show [<name>]\n          \
     schema   (every command, its arguments, transport and operations as one JSON document; no endpoint)";
/// The operations collection (SEAM-17 §3.4; S6-R17).
const OPERATIONS_PATH: &str = "/v1/operations";
/// The longest `api get` path, query included (S6-R5).
const MAX_API_PATH: usize = 2048;

// coverage:cli-calls:begin
/// Every operation a remote command reaches, as `(command, operation)` rows. `cargo xtask coverage-check` rule 2
/// (SEAM-17 §3.26) reads these rows between the markers and requires each operation in the OpenAPI document and the
/// route registry; `cli_calls_resolve_to_their_operations` proves each row against the request the command really
/// builds (resolved through `nv_stx_mgmt_api::route::resolve`). `api get` reaches whatever registry row its path
/// names, so only its documented example is a row. (Data for the check and the test; the binary never reads it.)
#[cfg(test)]
pub(crate) const CLI_CALLS: &[(&str, &str)] = &[
    ("health show", "discovery.health.get"),
    ("capabilities show", "discovery.capabilities.get"),
    ("readiness show", "discovery.readiness.get"),
    ("api get /v1/openapi.json", "discovery.openapi.get"),
    ("api matrix", "discovery.openapi.get"),
    ("api call system.upgrades.list", "system.upgrades.list"),
    ("node footprint", "system.footprint.get"),
    ("node show", "discovery.readiness.get"),
    ("node show", "system.nodes.get"),
    ("node roles", "discovery.readiness.get"),
    ("node roles", "system.nodes.roles.list"),
    ("node services", "discovery.readiness.get"),
    ("node services", "system.nodes.services.list"),
    ("node capabilities", "discovery.readiness.get"),
    ("node capabilities", "system.nodes.capabilities.get"),
    ("node ownership list", "discovery.readiness.get"),
    ("node ownership list", "system.nodes.resource_ownership.get"),
    ("node topology show", "discovery.readiness.get"),
    ("node topology show", "system.nodes.topology.get"),
    ("node resource-policy get", "discovery.readiness.get"),
    (
        "node resource-policy get",
        "system.nodes.resource_policy.get",
    ),
    ("node reservations show", "discovery.readiness.get"),
    ("node reservations show", "system.nodes.reservations.get"),
    ("node inventory show", "discovery.readiness.get"),
    ("node inventory show", "system.nodes.inventory.get"),
    ("node accelerators show", "discovery.readiness.get"),
    ("node accelerators show", "system.nodes.accelerators.get"),
    ("node storage-discoveries show", "discovery.readiness.get"),
    (
        "node storage-discoveries show",
        "system.nodes.storage_discoveries.get",
    ),
    // q192 G5 PR2: without --node, readiness first, then the adopt POST
    ("node storage-pools adopt", "discovery.readiness.get"),
    (
        "node storage-pools adopt",
        "system.nodes.storage_pools.adopt",
    ),
    ("platform baseline show", "discovery.readiness.get"),
    (
        "platform baseline show",
        "system.nodes.platform_baseline.get",
    ),
    ("system health show", "discovery.system_health.get"),
    ("system diagnostics show", "system.diagnostics.get"),
    (
        "system support-bundle create",
        "system.support_bundles.create",
    ),
    ("system audit list", "system.audit.list"),
    ("system logs list", "system.logs.list"),
    ("events watch", "events.subscribe"),
    ("system metrics", "system.metrics.get"),
    (
        "system observability validate",
        "system.observability.config.validate",
    ),
    // S2.19 slice 3: the declarative apply reads first, and its dry run validates
    (
        "system observability apply",
        "system.observability.config.get",
    ),
    (
        "system observability apply",
        "system.observability.config.validate",
    ),
    (
        "system observability apply",
        "system.observability.config.update",
    ),
    (
        "system observability show",
        "system.observability.config.get",
    ),
    (
        "system observability get",
        "system.observability.config.get",
    ),
    (
        "system observability alerts",
        "system.observability.alerts.list",
    ),
    ("config show", "system.config.get"),
    ("config export", "system.config.export"),
    ("config apply", "system.config.apply"),
    ("config validate", "system.config.validate"),
    ("config webhook-file put", "system.config.webhook_files.put"),
    ("accounts list", "system.accounts.list"),
    ("accounts create", "system.accounts.create"),
    ("accounts disable", "system.accounts.disable"),
    (
        "keys unseal-share submit",
        "system.kms.unseal_shares.create",
    ),
    ("keys unseal-share status", "system.kms.status.get"),
    ("me show", "me.get"),
    ("search", "search.query"),
    ("index list", "namespaces.buckets.metadata_indexes.list"),
    ("bucket versions", "namespaces.buckets.version_counts.get"),
    ("job reprocess", "namespaces.jobs.create"),
    ("tenant show", "tenants.get"),
    ("tenant list", "tenants.list"),
    ("namespace show", "namespaces.get"),
    ("namespace list", "tenants.namespaces.list"),
    ("bucket show", "namespaces.buckets.get"),
    ("bucket list", "namespaces.buckets.list"),
    ("user show", "tenants.users.get"),
    ("user list", "tenants.users.list"),
    // S2.19 slice C18: the tenant user's create and the namespace's key reads (cluster authority)
    ("user create", "tenants.users.create"),
    ("namespace keys list", "namespaces.keys.list"),
    ("namespace keys show", "namespaces.keys.get"),
    // S2.19: the namespace key rotate and revoke (cluster authority, the caller's key required)
    ("namespace keys rotate", "namespaces.keys.rotate"),
    ("namespace keys revoke", "namespaces.keys.revoke"),
    // S2.19 slice C19: the tenant create, the namespace's restores and a binding field's option query (cluster
    // authority)
    ("tenant create", "tenants.create"),
    ("namespace restores create", "namespaces.restores.create"),
    ("namespace restores show", "namespaces.restores.get"),
    ("namespace restores abort", "namespaces.restores.abort"),
    (
        "bucket plugin-bindings config options",
        "namespaces.buckets.plugin_bindings.config_options.query",
    ),
    ("racks snapshot", "namespaces.observability.racks.read"),
    ("racks watch", "namespaces.observability.racks.stream"),
    (
        "racks sessions create",
        "namespaces.observability.racks.sessions.create",
    ),
    ("metrics", "namespaces.observability.metrics.get"),
    ("usage metered", "tenants.billing.usage.get"),
    (
        "namespace security-profile set",
        "namespaces.security_profile.update",
    ),
    (
        "namespace role-bindings grant",
        "namespaces.role_bindings.create",
    ),
    (
        "namespace role-bindings revoke",
        "namespaces.role_bindings.revoke",
    ),
    (
        "bucket plugin-bindings create",
        "namespaces.buckets.plugin_bindings.create",
    ),
    (
        "bucket plugin-bindings show",
        "namespaces.buckets.plugin_bindings.get",
    ),
    (
        "bucket plugin-bindings enable",
        "namespaces.buckets.plugin_bindings.enable",
    ),
    (
        "bucket plugin-bindings disable",
        "namespaces.buckets.plugin_bindings.disable",
    ),
    (
        "bucket plugin-bindings config show",
        "namespaces.buckets.plugin_bindings.config.get",
    ),
    (
        "bucket plugin-bindings config set",
        "namespaces.buckets.plugin_bindings.config.update",
    ),
    // S2.19 slice 13: the cluster's membership, system role bindings and ingress groups
    ("system membership show", "system.membership.get"),
    (
        "system membership declare",
        "system.membership.members.declare",
    ),
    ("system membership drain", "system.membership.members.drain"),
    (
        "system membership remove",
        "system.membership.members.remove",
    ),
    ("system role-bindings grant", "system.role_bindings.create"),
    ("system ingress-groups show", "system.ingress_groups.get"),
    (
        "system ingress-groups frontend-config",
        "system.ingress_groups.frontend_config",
    ),
    (
        "system ingress-groups apply",
        "system.ingress_groups.update",
    ),
    ("tenant limits show", "tenants.limits.get"),
    ("tenant limits set", "tenants.limits.update"),
    ("namespace limits show", "namespaces.limits.get"),
    ("namespace limits set", "namespaces.limits.update"),
    ("user limits show", "tenants.users.limits.get"),
    ("user limits set", "tenants.users.limits.update"),
    ("tenant usage show", "tenants.usage.get"),
    ("namespace usage show", "namespaces.usage.get"),
    ("system time-policy show", "system.time_policy.get"),
    ("system time-policy set", "system.time_policy.update"),
    ("bucket integrity show", "namespaces.buckets.integrity.get"),
    (
        "bucket integrity set",
        "namespaces.buckets.integrity.update",
    ),
    (
        "bucket ownership transfer",
        "namespaces.buckets.ownership.transfer",
    ),
    (
        "namespace backup-policies create",
        "namespaces.backup_policies.create",
    ),
    (
        "namespace backup-policies show",
        "namespaces.backup_policies.get",
    ),
    (
        "namespace backup-policies verify",
        "namespaces.backup_policies.verify",
    ),
    // S2.19 slice C17: the on-demand backup and the tenant plugin installations (cluster authority)
    ("namespace backups create", "namespaces.backups.create"),
    ("namespace backups show", "namespaces.backups.get"),
    // S2.19: the namespace export and its state (cluster authority)
    ("namespace backups export", "namespaces.backups.export"),
    (
        "namespace backups exports show",
        "namespaces.backups.exports.get",
    ),
    (
        "tenant plugin-installations create",
        "tenants.plugin_installations.create",
    ),
    (
        "tenant plugin-installations list",
        "tenants.plugin_installations.list",
    ),
    (
        "tenant plugin-installations show",
        "tenants.plugin_installations.get",
    ),
    // S2.19 tenant verbs: the installation enable and disable, the namespace create and a tenant user's S3 key add
    // and revoke (cluster authority)
    (
        "tenant plugin-installations enable",
        "tenants.plugin_installations.enable",
    ),
    (
        "tenant plugin-installations disable",
        "tenants.plugin_installations.disable",
    ),
    ("namespace create", "tenants.namespaces.create"),
    (
        "user s3-credentials create",
        "tenants.users.s3_credentials.create",
    ),
    (
        "user s3-credentials revoke",
        "tenants.users.s3_credentials.revoke",
    ),
    ("trust show", "system.trust.get"),
    // S2.19 slice 13: the declarative read, and the apply that reads first and writes only a change
    ("trust get", "system.trust.get"),
    ("trust apply", "system.trust.get"),
    ("trust apply", "system.trust.update"),
    ("trust update", "system.trust.update"),
    ("operations list", "operations.list"),
    ("operations show", "operations.get"),
    ("plugins upload", "system.plugin_packages.uploads.create"),
    (
        "plugins upload",
        "system.plugin_packages.uploads.chunks.update",
    ),
    ("plugins upload", "system.plugin_packages.uploads.complete"),
    ("plugins upload", "system.plugin_packages.uploads.get"),
    (
        "plugins import-dir",
        "system.plugin_packages.uploads.create",
    ),
    (
        "plugins import-dir",
        "system.plugin_packages.uploads.chunks.update",
    ),
    (
        "plugins import-dir",
        "system.plugin_packages.uploads.complete",
    ),
    ("plugins import-dir", "system.plugin_packages.uploads.get"),
    ("plugins uploads show", "system.plugin_packages.uploads.get"),
    ("plugins staged show", "system.plugin_packages.staged.get"),
    (
        "plugins uploads delete",
        "system.plugin_packages.uploads.delete",
    ),
    ("plugins install", "system.plugin_installations.create"),
    // S2.19 slice 9: --wait polls the 2xx's operation
    ("plugins install", "operations.get"),
    (
        "plugins staged delete",
        "system.plugin_packages.staged.delete",
    ),
    (
        "plugins installations list",
        "system.plugin_installations.list",
    ),
    (
        "plugins installations show",
        "system.plugin_installations.get",
    ),
    (
        "plugins installations set-state",
        "system.plugin_installations.update",
    ),
    ("plugins installations set-state", "operations.get"),
    (
        "plugins installations remove",
        "system.plugin_installations.delete",
    ),
    (
        "plugins installations revoke",
        "system.plugin_installations.revoke",
    ),
    ("plugins installations revoke", "operations.get"),
    ("service-upgrades plan", "system.service_upgrades.create"),
    ("service-upgrades start", "system.service_upgrades.start"),
    ("service-upgrades start", "system.service_upgrades.get"),
    ("upgrades plan", "system.upgrades.create"),
    ("upgrades start", "system.upgrades.start"),
    ("upgrades show", "system.upgrades.get"),
    ("upgrades list", "system.upgrades.list"),
    ("service-upgrades list", "system.service_upgrades.list"),
    ("service-upgrades show", "system.service_upgrades.get"),
    ("service-upgrades cancel", "system.service_upgrades.cancel"),
    ("console bindings show", "system.console_bindings.get"),
    ("console register", "system.console_bindings.create"),
    ("login", "auth.sessions.create"),
    ("logout", "auth.sessions.delete_current"),
];
// coverage:cli-calls:end
/// Exit 2: usage or request invalid.
pub(crate) const EXIT_USAGE: u8 = 2;
/// Exit 1: internal or unexpected.
pub(crate) const EXIT_INTERNAL: u8 = 1;
/// Exit 13: transport failure with nothing done.
const EXIT_TRANSPORT: u8 = 13;
/// Exit 14: integrity failure (`cli-exit-codes.v1.toml`); `namespace backup-policies verify`'s answer when the
/// checkpoint did not verify.
pub(crate) const EXIT_INTEGRITY: u8 = 14;

/// `namespace backup-policies verify`'s 2xx answer passed only if it holds `"verified": true` (fail closed: false,
/// absent, not a bool or not JSON is a failed verification).
fn verify_passed(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("verified").and_then(serde_json::Value::as_bool))
        == Some(true)
}
/// Connect, read and write deadline.
const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// The response byte cap: a 1 MiB body (the support bundle's bound, G2-R5) plus its head.
const MAX_RESPONSE: usize = (1 << 20) + (16 << 10);
/// The `User-Agent`.
const USER_AGENT: &str = concat!("nv-stxctl/", env!("CARGO_PKG_VERSION"));

/// What a remote invocation does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    /// `health show`.
    HealthShow,
    /// `api call <operation> [<param>...]` (S2.14): one registry route, [`call`].
    Call(call::Call),
    /// `node footprint`.
    NodeFootprint,
    /// `plugins upload <file> [--resume <upload_id>]`.
    Upload {
        file: PathBuf,
        resume: Option<String>,
    },
    /// `plugins import-dir <dir>` (WP-D3-29 task 3, [`import_dir`]): the bundle's pinned artifacts, then its profile,
    /// each uploaded as `plugins upload` does; nothing installed.
    ImportDir { dir: PathBuf },
    /// `plugins uploads show <upload_id>`.
    UploadShow(String),
    /// `plugins uploads delete <upload_id>`.
    UploadDelete(String),
    /// `plugins staged show <sha256:…>` (EX-D0-04): a staged artifact's identity and configuration descriptor.
    StagedShow(String),
    /// `plugins staged delete <sha256:…> [--idempotency-key <key>]` (S2.19 slice 9): `DELETE
    /// /v1/system/plugin-packages/staged/{artifact_digest}`, no body.
    StagedDelete {
        /// The staged artifact, canonical `sha256:<hex>` text.
        artifact: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `plugins installations list [--page-size <n>] [--cursor <cursor>]` (S2.19 slice C17): `GET
    /// /v1/system/plugin-installations` with the query words given; the next page's cursor goes to stderr.
    InstallationList {
        /// `page_size`, decimal digits as given (the server refuses a value outside `1..=500`).
        page_size: Option<String>,
        /// `cursor`, the opaque `next_cursor` of an earlier page.
        cursor: Option<String>,
    },
    /// `plugins installations show <installation_id>` (S2.19 slice 9): `GET
    /// /v1/system/plugin-installations/{installation_id}`.
    InstallationShow(String),
    /// `plugins installations set-state <installation_id> --desired enabled|disabled --if-match <revision>
    /// [--idempotency-key <key>]` (S2.19 slice 9): `PATCH …/{installation_id}` with the v1 `InstallationPatch` body
    /// (`desired_state` only) and `If-Match: "<revision>"`.
    InstallationSetState {
        /// The canonical `in_…` text.
        installation: String,
        /// `enabled` or `disabled`.
        desired: &'static str,
        /// The revision the caller read (`show`'s), sent as `If-Match`.
        if_match: u64,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `plugins installations remove <installation_id> [--teardown drain|cancel] [--idempotency-key <key>]` (S2.19
    /// slice 9): `DELETE …/{installation_id}?teardown=<word>`, no body.
    InstallationRemove {
        /// The canonical `in_…` text.
        installation: String,
        /// `drain` (the default) or `cancel`.
        teardown: &'static str,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `plugins installations revoke <installation_id> --reason <text> [--mode drain|cancel] [--idempotency-key <key>]`
    /// (S2.19 slice 9): `POST …/{installation_id}/revoke` with the v1 `RevokeRequest` body.
    InstallationRevoke {
        /// The canonical `in_…` text.
        installation: String,
        /// Why: operator text the node checks (the `0x8032` key 25 rule) and stores; never a secret.
        reason: String,
        /// `drain` (the default) or `cancel`.
        mode: &'static str,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `plugins install <sha256:…> [--instance <cp-NNN>] [--expected-generation <n>] [--idempotency-key <key>]` (S1.7
    /// PR-2; the plugin form without `--instance`, S4.23 T2 P4): `POST /v1/system/plugin-installations`.
    Install {
        /// The staged artifact, canonical `sha256:<hex>` text.
        artifact: String,
        /// A `HOSTABLE_PROVIDERS` entry (the provider form); `None` is the plugin form, whose body names no
        /// `target_instance` (the agent decides by the staged release's kind).
        instance: Option<String>,
        /// The generation the caller expects current (default 0).
        expected_generation: u64,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `service-upgrades plan <sha256:…> [--kind native-dependency|data-service] [--idempotency-key <key>]` (S2.2 task
    /// 7b): `POST /v1/system/service-upgrades` for a staged native dependency or data service.
    ServiceUpgradePlan {
        /// The staged artifact, canonical `sha256:<hex>` text.
        artifact: String,
        /// `--kind`: `NativeDependency` (the default) or `DataService`, the kinds the route serves.
        kind: ArtifactKind,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `service-upgrades start <upgrade_id> [--wait [--wait-timeout-s <s>]] [--idempotency-key <key>]` (S2.2 task 7b):
    /// `POST /v1/system/service-upgrades/{upgrade_id}/start`, no body; `--wait`'s limit is [`Remote::wait`].
    ServiceUpgradeStart {
        /// The canonical `op_…` text.
        upgrade_id: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `upgrades plan <sha256:…> --expected-core-generation <n> --expected-config-generation <n>
    /// --expected-development-epoch <n> [--drain-deadline <s>] [--idempotency-key <key>]` (S2.3 G9): `POST
    /// /v1/system/upgrades` for a staged core.
    CoreUpgradePlan {
        /// The staged core, canonical `sha256:<hex>` text.
        artifact: String,
        expected_core_generation: u64,
        /// `0`: the node has applied no desired config.
        expected_config_generation: u64,
        expected_development_epoch: u64,
        /// `Some(s)`: drain `required` within `s` seconds (at least 1); `None`: `not_required`.
        drain_deadline: Option<u32>,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `upgrades start <upgrade_id> [--idempotency-key <key>]` (S2.3 G9): `POST /v1/system/upgrades/{upgrade_id}/start`,
    /// no body.
    CoreUpgradeStart {
        /// The canonical `op_…` text.
        upgrade_id: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `upgrades show <upgrade_id> [--wait [--wait-timeout-s <s>]]` (S2.3 G9; --wait S2.19 slice 10b): `GET
    /// /v1/system/upgrades/{upgrade_id}`; with --wait, [`wait_core_upgrade`].
    CoreUpgradeShow(String),
    /// `upgrades list` (S2.19 slice 10): `GET /v1/system/upgrades`, a reserved row (stage M1) the node answers 501.
    CoreUpgradeList,
    /// `service-upgrades list` (S2.19 slice 10): `GET /v1/system/service-upgrades`, a reserved row (stage D1).
    ServiceUpgradeList,
    /// `service-upgrades show <upgrade_id>` (S2.19 slice 10): `GET /v1/system/service-upgrades/{upgrade_id}`.
    ServiceUpgradeShow(String),
    /// `service-upgrades cancel <upgrade_id> [--idempotency-key <key>]` (S2.19 slice 10): `POST
    /// /v1/system/service-upgrades/{upgrade_id}/cancel`, no body; a reserved row (stage D1) the node answers 501.
    ServiceUpgradeCancel {
        /// The canonical `op_…` text.
        upgrade_id: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `console bindings show <binding_id>` (S1.9 slice 3): `GET /v1/system/console-bindings/{binding_id}`.
    BindingShow(String),
    /// `console register --url … --ca-sha256 … [--spki-sha256 …] [--groups …] [--idempotency-key <key>]` (WP-D1-16
    /// task 1): `POST /v1/system/console-bindings`.
    ConsoleRegister {
        /// The body, already checked by [`RegisterConsoleRequest::validate`].
        body: RegisterConsoleRequest,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `capabilities show` (S6-R5): `GET /v1/capabilities`.
    CapabilitiesShow,
    /// `backup|billing|platform status` (WP-D1-14 task 4, [`family`]): the family's row of `GET /v1/capabilities`.
    FamilyStatus(&'static family::Family),
    /// `readiness show` (S6-R5): `GET /v1/readiness`.
    ReadinessShow,
    /// `api get <path>` (S6-R5): a `GET` of one checked `/v1/` path ([`api_path`]).
    ApiGet(String),
    /// `api matrix` (S0.7 WP-M0-07 task 7): `GET /v1/openapi.json`, printed as the action/role matrix table.
    ApiMatrix,
    /// `node show [<node_id>]` (S6-R8): `GET /v1/system/nodes/{node_id}`; `None` reads the ID from `/v1/readiness`.
    NodeShow(Option<String>),
    /// `node roles [<node_id>]` (S6-R12): `GET /v1/system/nodes/{node_id}/roles`; `None` reads the ID from readiness.
    NodeRoles(Option<String>),
    /// `node services [<node_id>]` (S6-R12): `GET /v1/system/nodes/{node_id}/services`; `None` reads the ID from
    /// readiness.
    NodeServices(Option<String>),
    /// `node capabilities [<node_id>]` (ruling R24): `GET /v1/system/nodes/{node_id}/capabilities`; `None` reads the ID
    /// from readiness.
    NodeCapabilities(Option<String>),
    /// `node ownership list [--node <node_id>]` (SEAM-26 §3.26): `GET /v1/system/nodes/{node_id}/resource-ownership`;
    /// `None` reads the ID from readiness. The table has KIND, RESOURCE, STATE, OWNER, GEN and DELEGATIONS.
    NodeOwnership(Option<String>),
    /// `node topology show [--node <node_id>]` (SEAM-11 §3.6): `GET /v1/system/nodes/{node_id}/topology`; `None` reads
    /// the ID from readiness. The table is key/value rows: NODE, INSTANCE-LABEL, PROFILE, the four tags, TAG-STATUS and
    /// SOURCE.
    NodeTopology(Option<String>),
    /// `node resource-policy get [--node <node_id>]` (SEAM-19 §3.10): `GET /v1/system/nodes/{node_id}/resource-policy`;
    /// `None` reads the ID from readiness. The table is key/value rows: NODE, SOURCE, REVISION, PRESET, STATE-BUDGET
    /// and STAGING-BUDGET.
    NodeResourcePolicy(Option<String>),
    /// `node reservations show [--node <node_id>]` (G1-R2): `GET /v1/system/nodes/{node_id}/reservations`; `None` reads
    /// the ID from readiness. The table is key/value rows NODE, BUDGET, RESERVED and SESSIONS.
    NodeReservations(Option<String>),
    /// `node inventory show [--node <node_id>]` (G2-R1): `GET /v1/system/nodes/{node_id}/inventory`; `None` reads the
    /// ID from readiness. The table is [`inventory_table`]'s key/value rows.
    NodeInventory(Option<String>),
    /// `node accelerators show [--node <node_id>]` (S4.13 slice 1): `GET /v1/system/nodes/{node_id}/accelerators`;
    /// `None` reads the ID from readiness. The table is [`accelerators_table`]'s key/value rows.
    NodeAccelerators(Option<String>),
    /// `node storage-discoveries show [--node <node_id>]` (S1.6 task 5):
    /// `GET /v1/system/nodes/{node_id}/storage-discoveries`; `None` reads the ID from readiness. The table is
    /// [`storage_discoveries_table`]'s rows.
    NodeStorageDiscoveries(Option<String>),
    /// `node storage-pools adopt --mount <path> --fs-uuid <uuid> [--node <node_id>] [--idempotency-key <key>]` (q192
    /// G5 PR2): `POST /v1/system/nodes/{node_id}/storage-pools/adopt` of [`storage_pool_adopt_body`]; `node: None`
    /// reads the ID from readiness. The table is [`storage_pool_adopted_table`]'s key/value rows.
    NodeStoragePoolAdopt {
        /// The node, a canonical `nd_…`; `None` until readiness names it.
        node: Option<String>,
        /// The mount path, as given (the node applies the path rules).
        mount: String,
        /// The filesystem UUID, already canonical and lowercase ([`canonical_fs_uuid`]).
        fs_uuid: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `platform baseline show [--node <node_id>]` (S1.6 task 5; SEAM-26 §3.10):
    /// `GET /v1/system/nodes/{node_id}/platform-baseline`; `None` reads the ID from readiness. The table is
    /// [`platform_baseline_table`]'s key/value rows.
    PlatformBaseline(Option<String>),
    /// `system support-bundle create [--output-file <path>]` (G2-R4): `POST /v1/system/support-bundles` with an empty
    /// body; the bundle to stdout, or into the new 0600 file `output_file`.
    SupportBundleCreate {
        /// The file to create; `None` prints the bundle.
        output_file: Option<PathBuf>,
    },
    /// `system logs list [--page-size <n>] [--cursor <cursor>] [--min-level <level>]` (G1-R4): `GET /v1/system/logs`
    /// with the query words given. The table is TIME SEV SVC MESSAGE; the next cursor goes to stderr.
    SystemLogsList {
        /// `page_size`, decimal digits as given (the server refuses a value outside `1..=500`).
        page_size: Option<String>,
        /// `cursor`, the opaque `next_cursor` of an earlier page.
        cursor: Option<String>,
        /// `min_level`.
        min_level: Option<MinLevel>,
    },
    /// `events watch [--last-event-id <n>] [--max-seconds <s>]` (G1-R6, G1-R7): `GET /v1/events`, printed as it arrives.
    EventsWatch {
        /// `Last-Event-ID`, decimal digits as given (the node resets on a position it does not hold).
        last_event_id: Option<String>,
        /// How long the watch runs at most, `1..=`[`MAX_STREAM_SECONDS`].
        max_seconds: u64,
    },
    /// `racks snapshot --namespace <ns_…>` (S4.21, [`racks`]): `GET
    /// /v1/namespaces/{namespace_id}/observability/racks/snapshot`, at cluster authority.
    RacksSnapshot {
        /// The canonical `ns_…` text.
        namespace: String,
    },
    /// `racks watch --namespace <ns_…> [--count <n>] [--duration <s>]` (S4.21, [`racks`]): `GET
    /// /v1/namespaces/{namespace_id}/observability/racks/stream`, at cluster authority, printed as it arrives.
    RacksWatch {
        /// The canonical `ns_…` text.
        namespace: String,
        /// `baseline` events to print, `1..=`[`racks::MAX_COUNT`].
        count: u32,
        /// How long the watch runs at most, `1..=`[`racks::MAX_DURATION_S`] seconds.
        duration_s: u64,
    },
    /// `racks sessions create --namespace <ns_…> --ticket-out <new file> [--publisher <32 hex>]` (S2.19 slice C18):
    /// `POST /v1/namespaces/{namespace_id}/observability/racks/sessions` with the `RacksSessionCreate` body
    /// ([`racks_session_body`]: `client_kind` native, the publisher when given, no shards), no key and no `If-Match`
    /// (the row reads neither), at cluster authority only. The answer's ticket is a credential (SEAM-18 S5): it goes
    /// only to `ticket_out` ([`deliver_secret`]), never to stdout.
    RacksSessionCreate {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The publisher asked for, 32 lowercase hex, if given.
        publisher: Option<String>,
        /// The new 0600 file the ticket goes to, reserved before anything is sent.
        ticket_out: PathBuf,
    },
    /// `user create --tenant <tn_…> --namespace <ns_…> --secret-out <new file> [--idempotency-key <key>]` (S2.19 slice
    /// C18): `POST /v1/tenants/{tenant_id}/users` with the `TenantUserCreate` body ([`user_create_body`]), under the
    /// caller's key or a generated one, no `If-Match` (the row has no revision rule), at cluster authority only. The
    /// request carries no secret; the answer's S3 secret goes only to `secret_out` ([`deliver_secret`]), never to
    /// stdout.
    UserCreate {
        /// The canonical `tn_…` text.
        tenant: String,
        /// The canonical `ns_…` text: the namespace of the tenant the user joins.
        namespace: String,
        /// The new 0600 file the credential goes to, reserved before anything is sent.
        secret_out: PathBuf,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `namespace keys list --namespace <ns_…>` (S2.19 slice C18): `GET /v1/namespaces/{namespace_id}/keys`, at cluster
    /// authority only. Key metadata only (`KeyList`: each lineage's ID, Active and next version).
    KeyList {
        /// The canonical `ns_…` text.
        namespace: String,
    },
    /// `namespace keys show --namespace <ns_…> <ky_…>` (S2.19 slice C18): `GET
    /// /v1/namespaces/{namespace_id}/keys/{key_id}`, at cluster authority only. Key metadata only (`KeyDetail`: the
    /// lineage's versions and their states).
    KeyShow {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `ky_…` text.
        key_id: String,
    },
    /// `namespace keys rotate --namespace <ns_…> <ky_…> --idempotency-key <key>` (S2.19): `POST
    /// /v1/namespaces/{namespace_id}/keys/{key_id}/rotate` with no body (the row's is `none`), no `If-Match`, at cluster
    /// authority only. The caller's key is required and never generated: the agent derives the KMS request ID from it,
    /// so the same command rerun after a lost answer replays the first rotation instead of rotating again.
    KeyRotate {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `ky_…` text.
        key_id: String,
        /// The caller's key, already validated; always `Some` from the parser (rotate refuses to run without one).
        key: Option<String>,
    },
    /// `namespace keys revoke --namespace <ns_…> <ky_…> --key-version <n> --reason <reason> --idempotency-key <key>`
    /// (S2.19): `POST /v1/namespaces/{namespace_id}/keys/{key_id}/revoke` with the `KeyRevoke` body `{"version",
    /// "reason"}` ([`key_revoke_body`]), no `If-Match`, at cluster authority only. The version is always the caller's
    /// (no default, no "current"), and the key is required as for rotate.
    KeyRevoke {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `ky_…` text.
        key_id: String,
        /// The version to revoke, at least 1.
        version: u64,
        /// One of [`KEY_REVOCATION_REASONS`].
        reason: &'static str,
        /// The caller's key, already validated; always `Some` from the parser (revoke refuses to run without one).
        key: Option<String>,
    },
    /// `tenant create <tenant_name> [--idempotency-key <key>]` (S2.19 slice C19): `POST /v1/tenants` with the
    /// `TenantCreate` body `{"name"}` ([`tenant_create_body`]), keyed, no `If-Match` (the row has no revision rule), at
    /// cluster authority only. The tenant and root IDs are the storage kernel's; the answer carries no secret (the root
    /// has no credential yet), so it is printed as received.
    TenantCreate {
        /// The SEAM-02 tenant name, checked at parse ([`nv_stx_types::name::TenantName`], never folded).
        name: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `namespace restores create --namespace <ns_…> <bp_…> --target-mode replace|rollback --trust-anchor
    /// <spki_base64> [--seq <n>] [--idempotency-key <key>]` (S2.19 slice C19): `POST
    /// /v1/namespaces/{namespace_id}/restores` with the `RestoreCreate` body ([`restore_create_body`]), keyed, no
    /// `If-Match`, at cluster authority only. The anchor is a public key; nothing secret travels.
    RestoreCreate {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `bp_…` text.
        policy: String,
        /// The checkpoint sequence (at least 1), or `None` for the latest accepted checkpoint.
        seq: Option<u64>,
        /// `replace` or `rollback`, the schema's two words.
        target_mode: &'static str,
        /// The base64 DER SubjectPublicKeyInfo, checked against [`TRUST_ANCHOR_LEN`]'s form.
        trust_anchor: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `namespace restores show --namespace <ns_…> <rd_…>` (S2.19 slice C19): `GET
    /// /v1/namespaces/{namespace_id}/restores/{restore_id}`, at cluster authority only.
    RestoreShow {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `rd_…` text.
        restore: String,
    },
    /// `namespace restores abort --namespace <ns_…> <rd_…> [--idempotency-key <key>]` (S2.19 slice C19): `POST
    /// /v1/namespaces/{namespace_id}/restores/{restore_id}/abort` with no body (the row's is `none`), keyed, no
    /// `If-Match`, at cluster authority only.
    RestoreAbort {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `rd_…` text.
        restore: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `bucket plugin-bindings config options --namespace <ns_…> --bucket-id <bk_…> <bd_…> --field <field_id>
    /// [--search <text>] [--cursor <cursor>] [--page-size <n>]` (S2.19 slice C19): `POST
    /// …/plugin-bindings/{plugin_binding_id}/config-options/{field_id}/queries` with the
    /// `PluginBindingConfigOptionsQuery` body ([`config_options_body`]), at cluster authority only. Non-mutating: the
    /// row reads no `Idempotency-Key` and no `If-Match`, so none is sent.
    PluginBindingConfigOptions {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `bk_…` text.
        bucket_id: String,
        /// The canonical `bd_…` text.
        binding: String,
        /// The field, of [`field_id_arg`]'s path-safe form.
        field: String,
        /// The search text, at most [`OPTIONS_SEARCH_MAX_CHARS`] characters with no control character.
        search: Option<String>,
        /// A `next_cursor` an earlier page answered, 1-512 printable ASCII bytes.
        cursor: Option<String>,
        /// The page size, `1..=`[`OPTIONS_PAGE_MAX`].
        page_size: Option<u16>,
    },
    /// `metrics --namespace <ns_…>` (S4.22 task 2 slices 2-3): `GET
    /// /v1/namespaces/{namespace_id}/observability/metrics`, at cluster authority. A 2xx body is written to stdout
    /// exactly as received in table and json mode alike, as [`Command::SystemMetrics`]'.
    NsMetrics {
        /// The canonical `ns_…` text.
        namespace: String,
    },
    /// `usage metered --tenant <tn_…> --namespace <ns_…> --from <ms> --to <ms> [--meter <id>] [--after <cursor>]
    /// [--limit <n>]` (S4.20 P1b-3c1; SEAM-25 §3.25): `GET /v1/tenants/{tenant_id}/billing/usage?namespace_id=…`, at
    /// cluster authority ([`usage`]). The table is one line per usage row, then the gaps; the next cursor goes to
    /// stderr.
    UsageMetered(usage::Metered),
    /// `namespace security-profile set --namespace <ns_…> --file <profile.json> --if-match <revision>
    /// [--idempotency-key <key>]` (S2.19 slice 11): `PATCH /v1/namespaces/{namespace_id}/security-profile` of the file's
    /// exact bytes under `If-Match: "r<revision>"`, at cluster authority only (CP-023 judges the body).
    NsSecurityProfileSet {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The profile document, sent as it is.
        file: PathBuf,
        /// The profile's revision the caller read, sent as its ETag `"r<revision>"`.
        if_match: u64,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `namespace role-bindings grant --namespace <ns_…> --principal <pr_…> --role namespace.admin|namespace.key-admin
    /// [--idempotency-key <key>]` (S2.19 slice 11): `POST /v1/namespaces/{namespace_id}/role-bindings` with
    /// `{"principal_id", "role"}`, at cluster authority only.
    NsRoleBindingGrant {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `pr_…` text of the subject.
        principal: String,
        /// One of [`NS_ROLES`].
        role: &'static str,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `namespace role-bindings revoke --namespace <ns_…> <rb_…> [--idempotency-key <key>]` (S2.19 slice 11): `POST
    /// /v1/namespaces/{namespace_id}/role-binding-revocations` with `{"role_binding_id"}`, at cluster authority only.
    NsRoleBindingRevoke {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `rb_…` text.
        binding: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `bucket plugin-bindings create --namespace <ns_…> --bucket-id <bk_…> --file <binding.json>
    /// [--idempotency-key <key>]` (S2.19 slice 15): `POST /v1/namespaces/{namespace_id}/buckets/{bucket_id}/plugin-bindings`
    /// of the file's exact bytes (a `PluginBindingCreate`), keyed and with no `If-Match` (the row's revision rule is
    /// `create`: the agent answers a sent tag 412), at cluster authority only (CP-023, then CP-019, judge the body).
    PluginBindingCreate {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `bk_…` text.
        bucket_id: String,
        /// The `PluginBindingCreate` document, sent as it is.
        file: PathBuf,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `bucket plugin-bindings show --namespace <ns_…> --bucket-id <bk_…> <bd_…>` (S2.19 slice 15): `GET
    /// …/plugin-bindings/{plugin_binding_id}`, the binding's desired and effective state (ETag `"r<generation>"`), at
    /// cluster authority only.
    PluginBindingShow {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `bk_…` text.
        bucket_id: String,
        /// The canonical `bd_…` text.
        binding: String,
    },
    /// `bucket plugin-bindings enable --namespace <ns_…> --bucket-id <bk_…> <bd_…> [--idempotency-key <key>]` (S2.19
    /// slice 15): `POST …/plugin-bindings/{plugin_binding_id}/enable` with no body and no `If-Match`, keyed, at cluster
    /// authority only.
    PluginBindingEnable {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `bk_…` text.
        bucket_id: String,
        /// The canonical `bd_…` text.
        binding: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `bucket plugin-bindings disable --namespace <ns_…> --bucket-id <bk_…> <bd_…> [--teardown drain|cancel]
    /// [--idempotency-key <key>]` (S2.19 slice 15): `POST …/plugin-bindings/{plugin_binding_id}/disable` with the
    /// `PluginBindingDisable` body `{"teardown": <word>}` (drain when absent), no `If-Match`, keyed, at cluster authority
    /// only.
    PluginBindingDisable {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `bk_…` text.
        bucket_id: String,
        /// The canonical `bd_…` text.
        binding: String,
        /// `drain` or `cancel`, the schema's two words.
        teardown: &'static str,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `bucket plugin-bindings config show --namespace <ns_…> --bucket-id <bk_…> <bd_…>` (S2.19 slice 15): `GET
    /// …/plugin-bindings/{plugin_binding_id}/config`, the binding's values, revision and schema digest, at cluster
    /// authority only.
    PluginBindingConfigShow {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `bk_…` text.
        bucket_id: String,
        /// The canonical `bd_…` text.
        binding: String,
    },
    /// `bucket plugin-bindings config set --namespace <ns_…> --bucket-id <bk_…> <bd_…> --file <config.json> --if-match
    /// <revision> [--idempotency-key <key>]` (S2.19 slice 15): `PATCH …/plugin-bindings/{plugin_binding_id}/config` of
    /// the file's exact bytes (a `PluginBindingConfigPatch`) under `If-Match: "r<revision>"`, keyed, at cluster
    /// authority only.
    PluginBindingConfigSet {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `bk_…` text.
        bucket_id: String,
        /// The canonical `bd_…` text.
        binding: String,
        /// The patch document, sent as it is.
        file: PathBuf,
        /// The config's revision the caller read (`config show`'s `revision`), sent as its ETag `"r<revision>"`.
        if_match: u64,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `system membership show` (S2.19 slice 13): `GET /v1/system/membership`, at cluster authority only.
    MembershipShow,
    /// `system membership declare <nd_…> --if-match <revision> [--idempotency-key <key>]` (S2.19 slice 13): `PUT
    /// /v1/system/membership/members/{node_id}` with the body `{}` under `If-Match: "r<revision>"` (`"r0"` names no
    /// record: the first declare creates it), at cluster authority only.
    MembershipDeclare {
        /// The canonical `nd_…` text.
        node: String,
        /// The membership record's revision the caller read, 0 before the record exists.
        if_match: u64,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `system membership drain <nd_…> --if-match <revision> [--idempotency-key <key>]` (S2.19 slice 13): `POST
    /// /v1/system/membership/members/{node_id}/drain` with the body `{}` under `If-Match: "r<revision>"`, at cluster
    /// authority only.
    MembershipDrain {
        /// The canonical `nd_…` text.
        node: String,
        /// The membership record's revision the caller read, at least 1.
        if_match: u64,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `system membership remove <nd_…> --if-match <revision> [--idempotency-key <key>]` (S2.19 slice 13): `DELETE
    /// /v1/system/membership/members/{node_id}` with no body under `If-Match: "r<revision>"`, at cluster authority only.
    MembershipRemove {
        /// The canonical `nd_…` text.
        node: String,
        /// The membership record's revision the caller read, at least 1.
        if_match: u64,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `system role-bindings grant --principal <pr_…> --role system.super-admin|system.infrastructure-admin
    /// [--not-after <rfc3339>] [--idempotency-key <key>]` (S2.19 slice 13): `POST /v1/system/role-bindings` with
    /// `{"principal_id", "role"[, "not_after"]}`, at cluster authority only.
    SystemRoleBindingGrant {
        /// The canonical `pr_…` text of the subject.
        principal: String,
        /// One of [`SYSTEM_ROLES`].
        role: &'static str,
        /// The binding's expiry, SEAM-17 §3.4's RFC 3339 UTC form with milliseconds, already validated.
        not_after: Option<String>,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `system ingress-groups show <ig_…>` (S2.19 slice 13): `GET /v1/system/ingress-groups/{ingress_group_id}`, at
    /// cluster authority only.
    IngressGroupShow {
        /// The canonical `ig_…` text.
        group: String,
    },
    /// `system ingress-groups frontend-config <ig_…> --frontend <token>` (S2.19 slice 13): `GET
    /// /v1/system/ingress-groups/{ingress_group_id}/frontend-config?frontend=<token>`, at cluster authority only.
    IngressGroupFrontendConfig {
        /// The canonical `ig_…` text.
        group: String,
        /// A SEAM-12 Token, already validated ([`frontend_token`]).
        frontend: String,
    },
    /// `system ingress-groups apply <ig_…> --file <group.json> --if-match <revision> [--idempotency-key <key>]` (S2.19
    /// slice 13): `PUT /v1/system/ingress-groups/{ingress_group_id}` of the file's exact bytes under `If-Match:
    /// "r<revision>"` (`"r0"` creates the group only if it is absent), at cluster authority only (CP-019 judges the
    /// body).
    IngressGroupApply {
        /// The canonical `ig_…` text.
        group: String,
        /// The group document, sent as it is.
        file: PathBuf,
        /// The group record's revision the caller read, 0 to create.
        if_match: u64,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `tenant limits set --tenant <tn_…>`, `namespace limits set --namespace <ns_…>` and `user limits set --tenant
    /// <tn_…> --user <pr_…>`, each with `--file <limits.json> --if-match <revision> [--idempotency-key <key>]` (S2.19
    /// slice 14): `PATCH` of the scope's `/limits` path (`tenants.limits.update`, `namespaces.limits.update`,
    /// `tenants.users.limits.update`) of the file's exact bytes under `If-Match: "r<revision>"`, at cluster authority
    /// only (CP-023 judges the caller, CP-019 the body).
    LimitsSet {
        /// Whose limits.
        scope: LimitsScope,
        /// The `LimitsPatch` (tenant, namespace) or `UserLimitsPatch` (user) document, sent as it is.
        file: PathBuf,
        /// The revision, sent as its ETag `"r<revision>"`: the configured generation + 1 (tenant, namespace; the
        /// show's ETag), or every changing entry's grant generation + 1 (user); 1 names no document or grant yet.
        if_match: u64,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `system time-policy show` (S2.19 slice 16): `GET /v1/system/time-policy`, at cluster authority only. The answer's
    /// ETag is `"r<generation>"`, the generation `system time-policy set --if-match` takes.
    TimePolicyShow,
    /// `system time-policy set --file <policy.json> --if-match <generation> [--idempotency-key <key>]` (S2.19 slice 16):
    /// `PATCH /v1/system/time-policy` of the file's exact bytes under `If-Match: "r<generation>"` (`"r0"` expects no
    /// policy, which the agent accepts on this row only), at cluster authority only (CP-023 and storage judge the body).
    TimePolicySet {
        /// The whole policy without `generation`, sent as it is.
        file: PathBuf,
        /// The policy's generation the caller read, or 0 for "no policy yet"; sent as `"r<generation>"`.
        if_match: u64,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `bucket integrity show --namespace <ns_…> --bucket-id <bk_…>` (S2.19 slice 16): `GET
    /// /v1/namespaces/{namespace_id}/buckets/{bucket_id}/integrity`, at cluster authority only. The answer's `revision`
    /// (its ETag `"r<revision>"`) is the bucket's policy generation, what `bucket integrity set --if-match` takes.
    BucketIntegrityShow {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `bk_…` text.
        bucket_id: String,
    },
    /// `bucket integrity set --namespace <ns_…> --bucket-id <bk_…> --file <integrity.json> --if-match <revision>
    /// [--idempotency-key <key>]` (S2.19 slice 16): `PUT /v1/namespaces/{namespace_id}/buckets/{bucket_id}/integrity`
    /// of the file's exact bytes under `If-Match: "r<revision>"`, at cluster authority only.
    BucketIntegritySet {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `bk_…` text.
        bucket_id: String,
        /// The `{"require_whole_sha256": <bool>}` document, sent as it is.
        file: PathBuf,
        /// The bucket's revision the caller read, sent as its ETag `"r<revision>"`.
        if_match: u64,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `bucket ownership transfer --namespace <ns_…> --bucket-id <bk_…> --new-owner <pr_…> --if-match <generation>
    /// [--idempotency-key <key>]` (S2.19, the S4.19 gap): `POST /v1/namespaces/{namespace_id}/buckets/{bucket_id}/ownership`
    /// with the `BucketOwnershipTransfer` body `{"new_owner_principal_id"}` ([`ownership_transfer_body`]) under
    /// `If-Match: "r<generation>"` (the bucket's policy generation, `bucket integrity show`'s revision), keyed, at cluster
    /// authority only. The agent judges who may transfer (the owner or a namespace.admin) and whom to.
    BucketOwnershipTransfer {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `bk_…` text.
        bucket_id: String,
        /// The canonical `pr_…` text of the principal that becomes the owner.
        new_owner: String,
        /// The bucket's policy generation the caller read, sent as its ETag `"r<generation>"`.
        if_match: u64,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `namespace backup-policies create --namespace <ns_…> --file <policy.json> [--idempotency-key <key>]` (S2.19 slice
    /// 16): `POST /v1/namespaces/{namespace_id}/backup-policies` of the file's exact bytes, no `If-Match` (the row has
    /// no revision rule), at cluster authority only (CP-005 and storage judge the body).
    BackupPolicyCreate {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The `BackupPolicyCreate` document, sent as it is.
        file: PathBuf,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `namespace backup-policies show --namespace <ns_…> <bp_…>` (S2.19 slice 16): `GET
    /// /v1/namespaces/{namespace_id}/backup-policies/{policy_id}`, at cluster authority only.
    BackupPolicyShow {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `bp_…` text.
        policy: String,
    },
    /// `namespace backup-policies verify --namespace <ns_…> <bp_…> --seq <n> --trust-anchor <spki_base64>` (S2.19
    /// slice 16): `POST /v1/namespaces/{namespace_id}/backup-policies/{policy_id}/verify` with `{"seq",
    /// "trust_anchor"}`, at cluster authority only. Non-mutating: the row reads no `Idempotency-Key` and no `If-Match`,
    /// so none is sent.
    BackupPolicyVerify {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `bp_…` text.
        policy: String,
        /// The checkpoint sequence, sent as its decimal string.
        seq: u64,
        /// The base64 DER SubjectPublicKeyInfo, checked against [`TRUST_ANCHOR_LEN`]'s form.
        trust_anchor: String,
    },
    /// `namespace backups create --namespace <ns_…> --policy <bp_…> [--idempotency-key <key>]` (S2.19 slice C17): `POST
    /// /v1/namespaces/{namespace_id}/backups` with the `BackupCreate` body `{"policy_id"}`, no `If-Match` (the row has
    /// no revision rule), at cluster authority only. It opens the policy's next Full checkpoint (a 202).
    BackupCreate {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `bp_…` text.
        policy: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `namespace backups show --namespace <ns_…> <ck_…>` (S2.19 slice C17): `GET
    /// /v1/namespaces/{namespace_id}/backups/{checkpoint_id}`, at cluster authority only.
    BackupShow {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `ck_…` text.
        checkpoint: String,
    },
    /// `namespace backups export --namespace <ns_…> <ck_…> [--idempotency-key <key>]` (S2.19): `POST
    /// /v1/namespaces/{namespace_id}/backups/{checkpoint_id}/export` with no body (the row's is `none`), keyed, no
    /// `If-Match`, at cluster authority only. The 202 `BackupExportOpened` names the export; it is no operation, so the
    /// export is followed with `namespace backups exports show`.
    BackupExport {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `ck_…` text: the export's provenance checkpoint.
        checkpoint: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `namespace backups exports show --namespace <ns_…> <ck_…> <xp_…>` (S2.19): `GET
    /// /v1/namespaces/{namespace_id}/backups/{checkpoint_id}/exports/{export_id}`, at cluster authority only.
    BackupExportShow {
        /// The canonical `ns_…` text.
        namespace: String,
        /// The canonical `ck_…` text.
        checkpoint: String,
        /// The canonical `xp_…` text.
        export: String,
    },
    /// `tenant plugin-installations create --tenant <tn_…> <sha256:…> --hooks <hook>[,<hook>]...
    /// [--idempotency-key <key>]` (S2.19 slice C17): `POST /v1/tenants/{tenant_id}/plugin-installations` with the
    /// `TenantInstallationCreate` body ([`tenant_install_body`]). No `If-Match`: the row's revision rule is `create`,
    /// whose agent answers any tag 412. At cluster authority only.
    TenantInstallationCreate {
        /// The canonical `tn_…` text.
        tenant: String,
        /// The admitted release, canonical `sha256:<hex>` text.
        artifact: String,
        /// The hooks its bindings may subscribe: 1-26 distinct names of the schema's form, in the order given.
        hooks: Vec<String>,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `tenant plugin-installations list --tenant <tn_…>` (S2.19 slice C17): `GET
    /// /v1/tenants/{tenant_id}/plugin-installations`, at cluster authority only (no query: the row takes none).
    TenantInstallationList {
        /// The canonical `tn_…` text.
        tenant: String,
    },
    /// `tenant plugin-installations show --tenant <tn_…> <in_…>` (S2.19 slice C17): `GET
    /// /v1/tenants/{tenant_id}/plugin-installations/{installation_id}`, at cluster authority only.
    TenantInstallationShow {
        /// The canonical `tn_…` text.
        tenant: String,
        /// The canonical `in_…` text.
        installation: String,
    },
    /// `tenant plugin-installations enable --tenant <tn_…> <in_…> [--idempotency-key <key>]` (S2.19 tenant verbs):
    /// `POST /v1/tenants/{tenant_id}/plugin-installations/{installation_id}/enable`, no body and no `If-Match` (the
    /// row's body is `none` and it has no revision rule), keyed, at cluster authority only (the tenant root).
    TenantInstallationEnable {
        /// The canonical `tn_…` text.
        tenant: String,
        /// The canonical `in_…` text.
        installation: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `tenant plugin-installations disable --tenant <tn_…> <in_…> [--idempotency-key <key>]` (S2.19 tenant verbs):
    /// `POST /v1/tenants/{tenant_id}/plugin-installations/{installation_id}/disable`, as the enable.
    TenantInstallationDisable {
        /// The canonical `tn_…` text.
        tenant: String,
        /// The canonical `in_…` text.
        installation: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `namespace create --tenant <tn_…> <namespace_name> [--idempotency-key <key>]` (S2.19 tenant verbs): `POST
    /// /v1/tenants/{tenant_id}/namespaces` with the `TenantNamespaceCreate` body `{"name"}`
    /// ([`namespace_create_body`]), keyed, no `If-Match`, at cluster authority only (a system super administrator). The
    /// namespace ID is the storage kernel's; the tenant is the path's only.
    NamespaceCreate {
        /// The canonical `tn_…` text.
        tenant: String,
        /// The SEAM-02 namespace name, checked at parse (never folded).
        name: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `user s3-credentials create --tenant <tn_…> --user <pr_…> --namespace <ns_…> --secret-out <new file>
    /// [--idempotency-key <key>]` (S2.19 tenant verbs): `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials`
    /// with the `TenantUserS3CredentialCreate` body `{"namespace_id"}` ([`credential_body`]), keyed, no `If-Match`, at
    /// cluster authority only. The request carries no secret; the answer's S3 secret goes only to `secret_out`
    /// ([`deliver_secret`]), never to stdout.
    UserCredentialCreate {
        /// The canonical `tn_…` text.
        tenant: String,
        /// The canonical `pr_…` text of the tenant user.
        user: String,
        /// The canonical `ns_…` text: the namespace of the tenant the key is for.
        namespace: String,
        /// The new 0600 file the credential goes to, reserved before anything is sent.
        secret_out: PathBuf,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `user s3-credentials revoke --tenant <tn_…> --user <pr_…> --namespace <ns_…> <cr_…> [--idempotency-key <key>]`
    /// (S2.19 tenant verbs): `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials/{credential_id}/revoke` with
    /// the `TenantUserS3CredentialRevoke` body `{"namespace_id"}` ([`credential_body`]), keyed, no `If-Match`, at
    /// cluster authority only. Nothing secret travels either way.
    UserCredentialRevoke {
        /// The canonical `tn_…` text.
        tenant: String,
        /// The canonical `pr_…` text of the tenant user.
        user: String,
        /// The canonical `ns_…` text: the namespace of the tenant the key is for.
        namespace: String,
        /// The canonical `cr_…` text.
        credential: String,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `system health show` (S6-R12): `GET /v1/system/health`.
    SystemHealthShow,
    /// `system diagnostics show` (S1.6 task 5): `GET /v1/system/diagnostics`. The table is [`diagnostics_table`]'s
    /// rows.
    SystemDiagnosticsShow,
    /// `system audit list [--page-size <n>] [--cursor <cursor>]` (S6m-R8): `GET /v1/system/audit` with the query words
    /// given. The table is POSITION OCCURRED KIND ACTION OUTCOME ACTOR; the next cursor goes to stderr.
    SystemAuditList {
        /// `page_size`, decimal digits as given (the server refuses a value outside `1..=500`).
        page_size: Option<String>,
        /// `cursor`, the opaque `next_cursor` of an earlier page.
        cursor: Option<String>,
    },
    /// `system metrics` (S4.22 step 2): `GET /v1/system/metrics`. A 2xx body is the text exposition, written to stdout
    /// exactly as received in table and json mode alike.
    SystemMetrics,
    /// `system observability validate --file <sinks.json>` (WP-D3-22 task 3): `POST
    /// /v1/system/observability/config/validate` of the file's exact bytes.
    ObservabilityValidate {
        /// The candidate `nv-stx.telemetry-sinks.v1` document.
        file: PathBuf,
    },
    /// `system observability apply --file <sinks.json> [--if-match <generation>] [--idempotency-key <key>]` (S4.22 S1):
    /// `PUT /v1/system/observability/config` of the file's exact bytes.
    ObservabilityApply {
        /// The `nv-stx.telemetry-sinks.v1` document to store.
        file: PathBuf,
        /// `If-Match: "<generation>"`, or none (accepted by the node only while no configuration is stored).
        if_match: Option<u64>,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
        /// `--dry-run` (S2.19 slice 3): no write, the validate route and the diff ([`declarative`]).
        dry_run: bool,
    },
    /// `system observability show` (S4.22 S1) and `get` (S2.19 slice 3): `GET /v1/system/observability/config`.
    ObservabilityShow,
    /// `system observability alerts` (S4.22 S6): `GET /v1/system/observability/alerts`.
    ObservabilityAlerts,
    /// `config show` (S5c-R5): `GET /v1/system/config`. The table is key/value rows NODE, GENERATION, DESIRED,
    /// DEVELOPMENT and VERIFICATION, then the footprint.
    ConfigShow,
    /// `config export`: `POST /v1/system/config/export` with no body; the JSON body is printed.
    ConfigExport,
    /// `config apply --file <desired.json> --if-match <generation> [--idempotency-key <key>]` (S1.6 part 3): `POST
    /// /v1/system/config/apply` of the file's exact bytes.
    ConfigApply {
        /// The desired-config document to apply.
        file: PathBuf,
        /// `If-Match: "<generation>"`, always sent: the current desired generation, 0 before the first apply.
        if_match: u64,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `config apply --merge <file> [--idempotency-key <key>]` (CP-001 / S4.23 T2 (b) P1): `GET /v1/system/config`,
    /// the file merged into the applied document (`declarative::config_merge`), then one `POST
    /// /v1/system/config/apply` under the generation read.
    ConfigApplyMerge {
        /// The partial desired-config document to merge.
        file: PathBuf,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `config validate --file <desired.json>` (S1.6 task 5): `POST /v1/system/config/validate` of the file's exact
    /// bytes; no `If-Match`, no `Idempotency-Key`.
    ConfigValidate {
        /// The candidate desired-config document.
        file: PathBuf,
    },
    /// `config webhook-file put <name> --kind key|trust-anchor --file <path> [--idempotency-key <key>]` (CP-001 /
    /// S4.23 T2 (b) P1): `PUT /v1/system/config/webhook-files/{name}` of `{"kind", "content_b64"}`, the file's bytes in
    /// padded standard base64. The content is never printed; the answer names the path and the SHA-256.
    WebhookFilePut {
        /// The destination name, already within the grammar.
        name: String,
        /// The file's kind.
        kind: nv_stx_mgmt_api::webhook_files::WebhookFileKind,
        /// The caller's file of the content (a regular 0600 file the caller owns).
        file: PathBuf,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// `accounts list` (S0.7 WP-M0-07 task 7): `GET /v1/system/accounts`; the table is LOGIN PRINCIPAL ROLES STATE
    /// GENERATION.
    AccountsList,
    /// `accounts create` (S0.7 WP-M0-07 task 7): `POST /v1/system/accounts`, the password read from its 0600 file (the
    /// caller's) or, S2.19 slice 2, the operator host's SSM helper when the request is built, never from argv.
    AccountCreate {
        login: String,
        roles: Vec<String>,
        password: login::PasswordSource,
        /// The caller's `--idempotency-key`, else one generated when the request is built (WP-D1-14 task 3).
        key: Option<String>,
    },
    /// `accounts disable <principal_id>` (S0.7 WP-M0-07 task 7): `POST /v1/system/accounts/{principal_id}/disable`.
    AccountDisable {
        principal: String,
        /// The caller's `--idempotency-key`, else one generated when the request is built (WP-D1-14 task 3).
        key: Option<String>,
    },
    /// `keys unseal-share submit --share-fd <n>` (WP-D3-14 task 5, [`unseal`]): `POST /v1/system/kms/unseal-shares` with
    /// the officer share read from descriptor `share_fd` when the request is built, never from argv.
    UnsealShareSubmit { share_fd: u32 },
    /// `keys unseal-share status` (WP-D3-14 task 5): `GET /v1/system/kms/status`, the KMS's unseal progress. The table is
    /// key/value rows STATE, HELD and THRESHOLD.
    UnsealStatus,
    /// `me show` (S0.7 WP-M0-07 task 7): `GET /v1/me`. The table is key/value rows PRINCIPAL, LOGIN, AUDIENCE, ROLES,
    /// RESTRICTED, SESSION and EXPIRES.
    MeShow,
    /// `search --tenant <id> --namespace <id> --bucket <name> [--prefix <p>] [--content-type <t>] [--page-size <n>]
    /// [--cursor <cursor>] [--count] [--facet <field>]...` (S4.2 c, f; `--content-type` S4.2 (d), through the
    /// bucket's Ready content-type index; `--size-min`/`--size-max` S4.2 (h), inclusive byte bounds through the Ready
    /// size index, hits in (size, key) order, never with `--content-type`): `POST /v1/search` with this JSON body. The table is KEY SIZE ETAG
    /// LAST-MODIFIED-MS, then the count and each facet's VALUE COUNT rows when asked; the next cursor goes to stderr.
    /// Cluster authority only (S4.2, XO ruling A, 17 November 2026), as `index list` and `bucket versions`.
    Search(nv_stx_mgmt_api::search::SearchRequest),
    /// `index list --tenant <id> --namespace <id> --bucket-id <id>` (S4.2 g; ADMIN `GET B/metadata-indexes`):
    /// `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}/metadata-indexes?tenant_id=<id>`, each a checked SEAM-02
    /// ID text, so no argument can reshape the target. The table is FIELD STATE GENERATION REQUIRED WATERMARK-TS
    /// FRONTIER.
    IndexList {
        tenant: String,
        namespace: String,
        bucket_id: String,
    },
    /// `bucket versions --tenant <id> --namespace <id> --bucket-id <id>` (S4.2 C2; SEAM-03 §3.7
    /// `count_bucket_versions`): `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}/version-counts?tenant_id=<id>`,
    /// each a checked SEAM-02 ID text. The table is BUCKET SNAPSHOT-TS VERSIONS DELETE-MARKERS.
    BucketVersions {
        tenant: String,
        namespace: String,
        bucket_id: String,
    },
    /// `job reprocess --namespace <id> --bucket-id <id> --object-key <key> --version-id <id|null> [--idempotency-key
    /// <key>]` (S3.9 slice 5, API-P04): `POST /v1/namespaces/{namespace_id}/jobs` with a [`JobCreate`] body, at cluster
    /// authority (the tenant is the session's). The namespace and bucket are checked SEAM-02 ID texts, the object key
    /// 1-1,024 bytes (refused, never truncated), the version a public version ID or `null` (the null version, never the
    /// latest).
    ///
    /// [`JobCreate`]: nv_stx_mgmt_api::jobs::JobCreate
    JobReprocess {
        namespace: String,
        body: nv_stx_mgmt_api::jobs::JobCreate,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
    },
    /// S4.19 task 1 (WP-D3-19): the read-only inventories, `tenant|namespace|bucket|user show|list` (and S2.19 slice
    /// 14's `tenant|namespace|user limits show`), cluster authority only, as `bucket versions`. One `GET` of the
    /// registry row's path; the JSON body is printed.
    Inventory(Inventory),
    /// `trust show` (S6-R21) and `get` (S2.19 slice 13): `GET /v1/system/trust`.
    TrustShow,
    /// `trust apply --file <policy.json> [--dry-run] [--idempotency-key <key>] [--timestamp <envelope.dsse.json>]`
    /// (S2.19 slice 13, [`declarative::trust`]): read, compare, and `PUT /v1/system/trust` only a change, under the
    /// generation read.
    TrustApply {
        file: PathBuf,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes.
        key: Option<String>,
        /// `--dry-run`: no write, the diff with `validated_by` `none`.
        dry_run: bool,
        /// `--timestamp <envelope.dsse.json>`: the trust timestamp envelope a changed `freshness` block needs.
        timestamp: Option<PathBuf>,
    },
    /// `trust update --file <policy.json> --if-match <generation> [--idempotency-key <key>]` (S6-R26): `PUT
    /// /v1/system/trust` of the file's exact bytes under `If-Match: "<generation>"`.
    TrustUpdate {
        file: PathBuf,
        if_match: u64,
        /// The caller's key, already validated; `None` sends one [`idem::generate`] makes (WP-D1-14).
        key: Option<String>,
        /// `--retry` (WP-D1-14): replay a retryable failure under the same key, [`idem::CLI_MUTATION`]'s attempts.
        retry: bool,
        /// `--timestamp <envelope.dsse.json>` (F3 of #2150): the trust timestamp envelope sent in
        /// `X-Nv-Stx-Trust-Timestamp`, which a changed `freshness` block needs.
        timestamp: Option<PathBuf>,
    },
    /// `operations list` (S6-R17): `GET /v1/operations`.
    OperationsList,
    /// `operations show <op_id>` (S6-R17): `GET /v1/operations/{op_id}`.
    OperationShow(String),
    /// `login --username <name> --password-file <path>|--password-ssm <name>|--password-prompt` (WP-D1-14 task 2,
    /// [`login`]; S2.19 slice 2 the sources): `POST /v1/auth/sessions`; the access token goes to the token file. With
    /// `--password-prompt` the password is typed on stdin, a terminal, with echo off (WP-D1-14 (15); opt-in, D2).
    Login {
        username: String,
        password: login::PasswordSource,
    },
    /// `login --subject <subject> --key-file <path>` (S4.7, WP-D3-07 task 4, `login::keypair`): the `ref-keypair`
    /// provider login, `POST /v1/auth/challenges` then `.../complete`, signed with the Ed25519 key in the file; the
    /// access token goes to the token file.
    KeyLogin { subject: String, key: SecretSource },
    /// `logout` (WP-D1-14 task 2, [`login`]): `DELETE /v1/auth/sessions/current`, then the token file is removed.
    Logout,
}

impl Command {
    /// A node verb without an ID (S6-R8, S6-R12): the same verb on `id`, which readiness named; `None` for any other.
    fn on_node(&self, id: String) -> Option<Command> {
        match self {
            Command::NodeShow(None) => Some(Command::NodeShow(Some(id))),
            Command::NodeRoles(None) => Some(Command::NodeRoles(Some(id))),
            Command::NodeServices(None) => Some(Command::NodeServices(Some(id))),
            Command::NodeCapabilities(None) => Some(Command::NodeCapabilities(Some(id))),
            Command::NodeOwnership(None) => Some(Command::NodeOwnership(Some(id))),
            Command::NodeTopology(None) => Some(Command::NodeTopology(Some(id))),
            Command::NodeResourcePolicy(None) => Some(Command::NodeResourcePolicy(Some(id))),
            Command::NodeReservations(None) => Some(Command::NodeReservations(Some(id))),
            Command::NodeInventory(None) => Some(Command::NodeInventory(Some(id))),
            Command::NodeAccelerators(None) => Some(Command::NodeAccelerators(Some(id))),
            Command::NodeStorageDiscoveries(None) => {
                Some(Command::NodeStorageDiscoveries(Some(id)))
            }
            Command::NodeStoragePoolAdopt {
                node: None,
                mount,
                fs_uuid,
                key,
            } => Some(Command::NodeStoragePoolAdopt {
                node: Some(id),
                mount: mount.clone(),
                fs_uuid: fs_uuid.clone(),
                key: key.clone(),
            }),
            Command::PlatformBaseline(None) => Some(Command::PlatformBaseline(Some(id))),
            _ => None,
        }
    }
}

/// `--output` (S6-R9; SEAM-17 §3.24.1; S2.19 slice 2, D1): how a command's answer is printed.
///
/// `Agent` is always the default, with no TTY or pipe sniffing: `main` runs the command as `Json` and prints the
/// versioned envelope ([`crate::agent`]). `Raw` is `Json` for every verb (the body, or `system metrics`' exposition,
/// byte for byte). The command code itself only ever sees `Table` or `Json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Output {
    /// S2.19 D1: one `nv-stxctl.v1` JSON envelope on stdout ([`crate::agent`]).
    #[default]
    Agent,
    /// The human rendering: tables, or the body then a newline.
    Table,
    /// The response body bytes unchanged (SEAM-17 §3.24.1: exact numeric tokens preserved).
    Json,
    /// Today's bytes exactly, as `Json`.
    Raw,
}

impl Output {
    /// The value as the flag and the profile file spell it.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Table => "table",
            Self::Json => "json",
            Self::Raw => "raw",
        }
    }
}

/// An `--output` value: `agent`, `table`, `json` or `raw`; `yaml` is refused until a slice needs it (S6-R9).
pub(crate) fn output(s: &str) -> Result<Output, String> {
    match s {
        "agent" => Ok(Output::Agent),
        "table" => Ok(Output::Table),
        "json" => Ok(Output::Json),
        "raw" => Ok(Output::Raw),
        "yaml" => {
            Err("--output yaml is not supported yet: use agent, table, json or raw".to_owned())
        }
        _ => Err(format!("--output {s}: use agent, table, json or raw")),
    }
}

/// Prints a response body on `out` as `--output` says; an empty body prints nothing.
pub(crate) fn print_body(r: &Remote, body: &[u8], out: &mut impl Write) {
    if body.is_empty() {
        return;
    }
    let _ = out.write_all(body);
    if r.output == Output::Table {
        let _ = writeln!(out);
    }
}

/// The `capabilities show` table (SEAM-17 §3.11; S1.6 task 4, S4-R7): FEATURE, STATE, STAGE, CODE and MISSING
/// (`provider_role=<role>` or `dependency=<dependency>`, comma-joined), `-` for an empty cell; `None` when the body
/// does not decode as `Capabilities` (strictly, so an inconsistent feature status is refused), and the raw body is
/// printed instead.
pub(crate) fn capabilities_table(body: &[u8]) -> Option<String> {
    let c: Capabilities = serde_json::from_slice(body).ok()?;
    let dash = |s: String| if s.is_empty() { "-".to_owned() } else { s };
    let mut rows = vec![["FEATURE", "STATE", "STAGE", "CODE", "MISSING"].map(str::to_owned)];
    for f in &c.features {
        let missing: Vec<String> = f.missing.iter().map(|m| m.text()).collect();
        rows.push([
            f.feature_id.clone(),
            f.state.as_str().to_owned(),
            dash(f.stage.clone()),
            f.code
                .map_or_else(|| "-".to_owned(), |k| k.as_str().to_owned()),
            dash(missing.join(",")),
        ]);
    }
    let mut widths = [0_usize; 5];
    for row in &rows {
        for (w, c) in widths.iter_mut().zip(row) {
            *w = (*w).max(c.len());
        }
    }
    let mut s = String::new();
    for row in &rows {
        let cells: Vec<String> = row
            .iter()
            .zip(widths)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        s.push_str(cells.join("  ").trim_end());
        s.push('\n');
    }
    Some(s)
}

/// The `node ownership list` table (SEAM-26 §3.26 view v1): KIND, RESOURCE, STATE, OWNER (its name, else its id),
/// GEN (the record generation) and DELEGATIONS (`<delegate>:<rights>`, `(inactive)` appended to an inactive one, `-`
/// for none); `None` when the body is not the view, and the raw body is printed instead.
pub(crate) fn ownership_table(body: &[u8]) -> Option<String> {
    let v: NodeOwnershipView = serde_json::from_slice(body).ok()?;
    let name = |id: &str| {
        v.owners
            .iter()
            .find(|o| o.owner_id == id)
            .and_then(|o| o.name.clone())
            .unwrap_or_else(|| id.to_owned())
    };
    let mut rows =
        vec![["KIND", "RESOURCE", "STATE", "OWNER", "GEN", "DELEGATIONS"].map(str::to_owned)];
    for r in &v.records {
        let d: Vec<String> = r
            .delegations
            .iter()
            .map(|d| {
                let inactive = if d.active { "" } else { "(inactive)" };
                format!("{}:{}{inactive}", name(&d.delegate_id), d.rights)
            })
            .collect();
        rows.push([
            r.kind.clone(),
            r.resource.clone(),
            r.state.clone(),
            name(&r.owner_id),
            r.generation.clone(),
            if d.is_empty() {
                "-".to_owned()
            } else {
                d.join(",")
            },
        ]);
    }
    let mut widths = [0_usize; 6];
    for row in &rows {
        for (w, c) in widths.iter_mut().zip(row) {
            *w = (*w).max(c.len());
        }
    }
    let mut s = String::new();
    for row in &rows {
        let cells: Vec<String> = row
            .iter()
            .zip(widths)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        s.push_str(cells.join("  ").trim_end());
        s.push('\n');
    }
    Some(s)
}

/// The `node topology show` table (SEAM-11 §3.6 view v1): key/value rows NODE, INSTANCE-LABEL, PROFILE, SITE, RACK,
/// SERVER, POWER-DOMAIN (`-` for a null tag), TAG-STATUS (the state, then `: ` and the unset fields when it lists any),
/// SOURCE, RACK-POOL (`<site>/<rack>`, `-` for a null key) and RACK-POOL-STATE (the state word); both rack-pool rows
/// are `-` for an older agent's body without `rack_pool`. `None` when the body is not the view, and the raw body is
/// printed instead.
pub(crate) fn topology_table(body: &[u8]) -> Option<String> {
    let v: NodeTopologyView = serde_json::from_slice(body).ok()?;
    let tag = |t: &Option<String>| t.clone().unwrap_or_else(|| "-".to_owned());
    let status = match &v.tag_status.fields {
        Some(f) if !f.is_empty() => format!("{}: {}", v.tag_status.state, f.join(", ")),
        _ => v.tag_status.state.clone(),
    };
    let rows = [
        ("NODE", v.node_id.clone()),
        ("INSTANCE-LABEL", v.instance_label.clone()),
        ("PROFILE", v.deployment_profile.clone()),
        ("SITE", tag(&v.tags.site)),
        ("RACK", tag(&v.tags.rack)),
        ("SERVER", tag(&v.tags.server)),
        ("POWER-DOMAIN", tag(&v.tags.power_domain)),
        ("TAG-STATUS", status),
        ("SOURCE", v.tag_source.clone()),
        (
            "RACK-POOL",
            v.rack_pool
                .as_ref()
                .and_then(|p| p.key.as_ref())
                .map_or_else(|| "-".to_owned(), |k| format!("{}/{}", k.site, k.rack)),
        ),
        (
            "RACK-POOL-STATE",
            v.rack_pool
                .as_ref()
                .map_or_else(|| "-".to_owned(), |p| p.state.clone()),
        ),
    ];
    let w = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    let mut s = String::new();
    for (k, val) in rows {
        s.push_str(format!("{k:<w$}  {val}").trim_end());
        s.push('\n');
    }
    Some(s)
}

/// The `system audit list` table (S6m-R8, view v1): columns POSITION OCCURRED KIND ACTION OUTCOME ACTOR, one row per
/// item in the body's order; `-` for null; an unreadable record shows `UNREADABLE` in the KIND column. OUTCOME is the
/// result, with the code after a colon when there is one; ACTOR is the form, with the principal's ID after a colon
/// when there is one. Members the view does not know are ignored; `None` when the body is not the view, and the raw
/// body is printed instead.
pub(crate) fn audit_table(body: &[u8]) -> Option<String> {
    let v: AuditListView = serde_json::from_slice(body).ok()?;
    let dash = |s: Option<String>| s.unwrap_or_else(|| "-".to_owned());
    let mut rows = vec![[
        "POSITION".to_owned(),
        "OCCURRED".to_owned(),
        "KIND".to_owned(),
        "ACTION".to_owned(),
        "OUTCOME".to_owned(),
        "ACTOR".to_owned(),
    ]];
    for item in v.items {
        rows.push(match item {
            AuditItemView::Event(e) => [
                e.position,
                dash(e.occurred_at),
                dash(e.kind),
                e.action.to_string(),
                match e.outcome.code {
                    Some(c) => format!("{}:{c}", e.outcome.result),
                    None => e.outcome.result,
                },
                match e.actor.principal_id {
                    Some(p) => format!("{}:{p}", e.actor.form),
                    None => e.actor.form,
                },
            ],
            AuditItemView::Unreadable(u) => [
                u.position,
                "-".to_owned(),
                "UNREADABLE".to_owned(),
                "-".to_owned(),
                "-".to_owned(),
                "-".to_owned(),
            ],
        });
    }
    let mut w = [0usize; 6];
    for r in &rows {
        for (wi, c) in w.iter_mut().zip(r) {
            *wi = (*wi).max(c.chars().count());
        }
    }
    let mut s = String::new();
    for r in rows {
        let line: Vec<String> = r.iter().zip(w).map(|(c, wi)| format!("{c:<wi$}")).collect();
        s.push_str(line.join("  ").trim_end());
        s.push('\n');
    }
    Some(s)
}

/// The `node resource-policy get` table (SEAM-19 §3.10 view v1): key/value rows NODE, SOURCE, REVISION (`-` while
/// null), PRESET, STATE-BUDGET and STAGING-BUDGET (declared), ENFORCED-STAGING and ENFORCED-STATE (what the agent
/// applies, `-` for null = not enforced), the budgets as the exact byte integers the body carries, never a rounded unit. Members the view does not know are ignored; `None` when the body is not the view, and the raw body is
/// printed instead.
pub(crate) fn resource_policy_table(body: &[u8]) -> Option<String> {
    let v: NodeResourcePolicyView = serde_json::from_slice(body).ok()?;
    let rows = [
        ("NODE", v.node_id),
        ("SOURCE", v.source),
        (
            "REVISION",
            v.policy_revision.unwrap_or_else(|| "-".to_owned()),
        ),
        ("PRESET", v.preset),
        ("STATE-BUDGET", v.state_budget_bytes),
        ("STAGING-BUDGET", v.staging_budget_bytes),
        ("ENFORCED-STAGING", v.enforced.staging_budget_bytes),
        (
            "ENFORCED-STATE",
            v.enforced
                .state_budget_bytes
                .unwrap_or_else(|| "-".to_owned()),
        ),
    ];
    let w = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    let mut s = String::new();
    for (k, val) in rows {
        s.push_str(format!("{k:<w$}  {val}").trim_end());
        s.push('\n');
    }
    Some(s)
}

/// The `node accelerators show` table (S4.13 slice 1, view v1): key/value rows NODE, STATE, ENGINES (one
/// `device/kind observed effective` per engine, comma-joined, or `absent`; never 0) and COUNTERS; a control character
/// is shown as `?`. `None` when the body is not the view, and the raw body is printed instead.
pub(crate) fn accelerators_table(body: &[u8]) -> Option<String> {
    use nv_stx_mgmt_api::accelerators::{AcceleratorState, Engines, NodeAccelerators};
    let v: NodeAccelerators = serde_json::from_slice(body).ok()?;
    let clean = |s: &str| -> String {
        s.chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect()
    };
    let engines = match &v.engines {
        Engines::Absent(_) => "absent".to_owned(),
        Engines::Observed(rows) if rows.is_empty() => "none".to_owned(),
        Engines::Observed(rows) => rows
            .iter()
            .map(|e| {
                clean(&format!(
                    "{}/{} {} {}",
                    e.device, e.kind, e.observed, e.effective
                ))
            })
            .collect::<Vec<_>>()
            .join(", "),
    };
    let state = match v.state {
        AcceleratorState::Observed => "observed",
        AcceleratorState::Absent => "absent",
    };
    Some(format!(
        "NODE      {}\nSTATE     {state}\nENGINES   {engines}\nCOUNTERS  absent\n",
        clean(&v.node_id)
    ))
}

/// The `node inventory show` table (owner ruling G2-R2, view v1): key/value rows NODE, SCHEMA, REPORT-SEQ, AGENT-BUILD,
/// OS, KERNEL, BSP, CPU, MACHINE, MEMORY (the exact byte integer), DPU (`<part number> <class> <mode> <firmware>`, `-`
/// on a generic host), HOST-CLASS (`-` on a card), NICS (`name:kind`, comma-joined) and DIGEST; an empty value is `-`
/// and a control character is shown as `?`, so a value cannot add a row. Members the view does not know are ignored;
/// `None` when the body is not the view, and the raw body is printed instead.
pub(crate) fn inventory_table(body: &[u8]) -> Option<String> {
    let v: nv_stx_mgmt_api::inventory::NodeInventoryView = serde_json::from_slice(body).ok()?;
    let dpu = v.dpu.map_or_else(
        || "-".to_owned(),
        |d| {
            format!(
                "{} {} {} {}",
                d.part_number, d.dpu_class, d.execution_mode, d.firmware
            )
        },
    );
    let nics: Vec<String> = v
        .nics
        .iter()
        .map(|n| format!("{}:{}", n.name, n.kind))
        .collect();
    let rows = [
        ("NODE", v.node_id),
        ("SCHEMA", v.schema),
        ("REPORT-SEQ", v.report_seq),
        ("AGENT-BUILD", v.agent_build),
        ("OS", v.host.os),
        ("KERNEL", v.host.kernel),
        ("BSP", v.host.bsp_release),
        ("CPU", v.host.cpu),
        ("MACHINE", v.host.machine),
        ("MEMORY", v.host.memory_bytes),
        ("DPU", dpu),
        (
            "HOST-CLASS",
            v.host_class.map(|c| c.value).unwrap_or_default(),
        ),
        ("NICS", nics.join(",")),
        ("DIGEST", v.content_digest),
    ];
    let w = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    let mut s = String::new();
    for (k, val) in rows {
        let val: String = if val.is_empty() {
            "-".to_owned()
        } else {
            val.chars()
                .map(|c| if c.is_control() { '?' } else { c })
                .collect()
        };
        s.push_str(format!("{k:<w$}  {val}").trim_end());
        s.push('\n');
    }
    Some(s)
}

/// The `node storage-discoveries show` table (S1.6 task 5, view v1): a header row MOUNT, ATTACHMENT, QUALIFICATION,
/// MEDIA, DESCRIPTOR, OCCUPIED, EXCLUDED, SIZE, FREE (the exact byte integers the body carries) and FS-UUID, then one row
/// per discovery in the body's order; the attachment carries its transport (`host-exported/rdma`), a null or empty
/// value is `-`, a control character or a space is shown as `?`, so a value cannot add a row or a column, and a
/// truncated report ends with a `(truncated)` line. Members the view does not know are ignored; `None` when the body
/// is not the view, and the raw body is printed instead.
pub(crate) fn storage_discoveries_table(body: &[u8]) -> Option<String> {
    let v: nv_stx_mgmt_api::storage_discoveries::NodeStorageDiscoveriesView =
        serde_json::from_slice(body).ok()?;
    let cell = |s: &str| -> String {
        if s.is_empty() {
            "-".to_owned()
        } else {
            s.chars()
                .map(|c| {
                    if c.is_control() || c.is_whitespace() {
                        '?'
                    } else {
                        c
                    }
                })
                .collect()
        }
    };
    let opt = |s: &Option<String>| cell(s.as_deref().unwrap_or_default());
    let mut rows: Vec<Vec<String>> = vec![
        [
            "MOUNT",
            "ATTACHMENT",
            "QUALIFICATION",
            "MEDIA",
            "DESCRIPTOR",
            "OCCUPIED",
            "EXCLUDED",
            "SIZE",
            "FREE",
            "FS-UUID",
        ]
        .map(str::to_owned)
        .to_vec(),
    ];
    for d in &v.discoveries {
        let attachment = match &d.transport {
            Some(t) => format!("{}/{t}", d.attachment),
            None => d.attachment.clone(),
        };
        rows.push(vec![
            cell(&d.mount_ref),
            cell(&attachment),
            cell(&d.qualification),
            cell(&d.media_class),
            cell(&d.descriptor),
            if d.occupied { "yes" } else { "no" }.to_owned(),
            opt(&d.excluded),
            cell(&d.size_bytes),
            cell(&d.free_bytes),
            opt(&d.fs_uuid),
        ]);
    }
    let mut w = [0usize; 10];
    for r in &rows {
        for (wi, c) in w.iter_mut().zip(r) {
            *wi = (*wi).max(c.chars().count());
        }
    }
    let mut s = String::new();
    for r in rows {
        let line: Vec<String> = r.iter().zip(w).map(|(c, wi)| format!("{c:<wi$}")).collect();
        s.push_str(line.join("  ").trim_end());
        s.push('\n');
    }
    if v.truncated {
        s.push_str("(truncated)\n");
    }
    Some(s)
}

/// `--fs-uuid`'s value as the adopt body carries it (q192 G5 PR2): the node's own UUID rule
/// ([`nv_stx_mgmt_api::storage_pools::parse_uuid`]: a canonical 8-4-4-4-12 UUID in either case), as its lowercase text
/// ([`nv_stx_mgmt_api::storage_pools::uuid_text`]); `None` for anything else (braces, a `urn:uuid:` prefix, a missing or
/// misplaced hyphen, a non-hex digit or another length).
pub(crate) fn canonical_fs_uuid(s: &str) -> Option<String> {
    nv_stx_mgmt_api::storage_pools::parse_uuid(s)
        .map(|u| nv_stx_mgmt_api::storage_pools::uuid_text(&u))
}

/// The adopt request's body (q192 G5 PR2): the route's [`nv_stx_mgmt_api::storage_pools::StoragePoolAdopt`],
/// `{"mount":<mount>,"fs_uuid":<fs_uuid>}`, the mount exactly as given (the node applies the path rules) and the UUID as
/// [`canonical_fs_uuid`] made it; `None` only if serialisation fails.
pub(crate) fn storage_pool_adopt_body(mount: &str, fs_uuid: &str) -> Option<Vec<u8>> {
    serde_json::to_vec(&nv_stx_mgmt_api::storage_pools::StoragePoolAdopt {
        mount: mount.to_owned(),
        fs_uuid: fs_uuid.to_owned(),
    })
    .ok()
}

/// The adopt request's head (q192 G5 PR2): `POST /v1/system/nodes/{node_id}/storage-pools/adopt`
/// ([`nv_stx_mgmt_api::storage_pools::adopt_path`]; `node_id` a canonical `nd_…`, checked at parse or named by
/// readiness, so it can never reshape the path) under `Idempotency-Key: <key>` with a JSON body of `len` bytes; no
/// `If-Match` (the route has none).
///
/// # Errors
/// [`RequestError::IdempotencyKey`] for a key the SEAM-20 §3.14 validator refuses; a [`RequestError`] when the host or
/// the bearer cannot be put in a request head.
pub(crate) fn storage_pool_adopt_head(
    client: &UploadClient<'_>,
    node_id: &str,
    key: &str,
    len: usize,
) -> Result<String, RequestError> {
    client.route_head(
        nv_stx_mgmt_api::route::Method::Post,
        &nv_stx_mgmt_api::storage_pools::adopt_path(node_id),
        None,
        Some(key),
        Some(len),
    )
}

/// The `node storage-pools adopt` table (q192 G5 PR2): key/value rows POOL, FS-UUID and MOUNT from the 200 answer's
/// `pool_id`, `fs_uuid` and `mount` (a replay's answer alike); a control character prints as `?`, so a value cannot add
/// a row. `None` when the body is not the route's [`nv_stx_mgmt_api::storage_pools::StoragePoolAdopted`] (a member
/// missing, or one it does not know), and the raw body is printed instead.
pub(crate) fn storage_pool_adopted_table(body: &[u8]) -> Option<String> {
    let v: nv_stx_mgmt_api::storage_pools::StoragePoolAdopted =
        serde_json::from_slice(body).ok()?;
    let clean = |s: String| -> String {
        s.chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect()
    };
    Some(kv_rows(&[
        ("POOL", clean(v.pool_id)),
        ("FS-UUID", clean(v.fs_uuid)),
        ("MOUNT", clean(v.mount)),
    ]))
}

/// The `system diagnostics show` table (S1.6 task 5, view v1): a header row KIND, NAME, STATE, DETAIL, then one row per
/// component in the body's order (sorted by kind, then name); an absent detail is `-`, a control character is shown as
/// `?` (and a space as `?` outside DETAIL, the last column), so a value cannot add a row or a column, and a truncated
/// view ends with a `(truncated)` line. Members the view does not know are ignored; `None` when the body is not the
/// view, and the raw body is printed instead.
pub(crate) fn diagnostics_table(body: &[u8]) -> Option<String> {
    let v: nv_stx_mgmt_api::diagnostics::NodeDiagnosticsView = serde_json::from_slice(body).ok()?;
    let cell = |s: &str, space_ok: bool| -> String {
        if s.is_empty() {
            "-".to_owned()
        } else {
            s.chars()
                .map(|c| {
                    if c.is_control() || (!space_ok && c.is_whitespace()) {
                        '?'
                    } else {
                        c
                    }
                })
                .collect()
        }
    };
    let mut rows: Vec<[String; 4]> = vec![["KIND", "NAME", "STATE", "DETAIL"].map(str::to_owned)];
    for c in &v.components {
        rows.push([
            cell(&c.kind, false),
            cell(&c.name, false),
            cell(&c.state, false),
            cell(c.detail.as_deref().unwrap_or_default(), true),
        ]);
    }
    let mut w = [0usize; 4];
    for r in &rows {
        for (wi, c) in w.iter_mut().zip(r) {
            *wi = (*wi).max(c.chars().count());
        }
    }
    let mut s = String::new();
    for r in rows {
        let line: Vec<String> = r.iter().zip(w).map(|(c, wi)| format!("{c:<wi$}")).collect();
        s.push_str(line.join("  ").trim_end());
        s.push('\n');
    }
    if v.truncated {
        s.push_str("(truncated)\n");
    }
    Some(s)
}

/// The `platform baseline show` table (S1.6 task 5; SEAM-26 §3.10, view v1): key/value rows NODE, SOURCE, PRESET (the
/// admitted preset's `<name>@<revision>`), then the preset baseline's MEMORY (the exact byte integer the body carries),
/// RESERVED-CPUS, SERVICES (comma-separated), IDLE-MILLICORES, METHOD and EVIDENCE (the measurement's reference), then
/// DECLARATION and COEXISTENCE-REPORT (`-` for null, as v1 always has them). An absent or null value is `-`; a control
/// character is shown as `?`, so a value cannot add a row. Members the view does not know are ignored; `None` when the
/// body is not the view, and the raw body is printed instead.
pub(crate) fn platform_baseline_table(body: &[u8]) -> Option<String> {
    let v: nv_stx_mgmt_api::platform_baseline::NodePlatformBaselineView =
        serde_json::from_slice(body).ok()?;
    let cell = |s: &str| -> String {
        if s.is_empty() {
            "-".to_owned()
        } else {
            s.chars()
                .map(|c| if c.is_control() { '?' } else { c })
                .collect()
        }
    };
    let set = |o: &Option<serde_json::Value>| {
        if o.as_ref().is_some_and(|v| !v.is_null()) {
            "(set)".to_owned()
        } else {
            "-".to_owned()
        }
    };
    let b = &v.preset_baseline;
    let m = b.measurement.as_ref();
    let rows = [
        ("NODE", cell(&v.node_id)),
        ("SOURCE", cell(&v.source)),
        ("PRESET", cell(&v.preset_id)),
        ("MEMORY", cell(&b.memory_bytes)),
        (
            "RESERVED-CPUS",
            cell(b.reserved_cpus.as_deref().unwrap_or_default()),
        ),
        ("SERVICES", cell(&b.services.join(","))),
        (
            "IDLE-MILLICORES",
            m.map_or_else(|| "-".to_owned(), |m| m.cpu_millicores_idle.to_string()),
        ),
        ("METHOD", cell(m.map_or("", |m| m.method.as_str()))),
        ("EVIDENCE", cell(m.map_or("", |m| m.evidence.as_str()))),
        ("DECLARATION", set(&v.declaration)),
        ("COEXISTENCE-REPORT", set(&v.coexistence_report)),
    ];
    let w = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    let mut s = String::new();
    for (k, val) in rows {
        s.push_str(format!("{k:<w$}  {val}").trim_end());
        s.push('\n');
    }
    Some(s)
}

/// The `node reservations show` table (G1-R2, view v1): key/value rows NODE, BUDGET (the staging budget the agent
/// enforces), RESERVED (what open upload sessions hold of it) and SESSIONS, the byte counts as the exact integers the
/// body carries. Members the view does not know are ignored; `None` when the body is not the view, and the raw body is
/// printed instead.
pub(crate) fn reservations_table(body: &[u8]) -> Option<String> {
    let v: NodeReservationsView = serde_json::from_slice(body).ok()?;
    let rows = [
        ("NODE", v.node_id),
        ("BUDGET", v.staging.budget_bytes),
        ("RESERVED", v.staging.reserved_bytes),
        ("SESSIONS", v.staging.sessions.to_string()),
    ];
    let w = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    let mut s = String::new();
    for (k, val) in rows {
        s.push_str(format!("{k:<w$}  {val}").trim_end());
        s.push('\n');
    }
    Some(s)
}

/// The `system logs list` table (G1-R5): columns TIME SEV SVC MESSAGE, one row per record in the body's order (oldest
/// first), from each record's `ts`, `sev`, `svc` and `msg`; `-` for a member a record lacks. MESSAGE ends the line and
/// is not padded; a control character in any cell (a newline, an escape sequence) prints as `?`, so a record can
/// neither add a row nor drive the terminal. `None` when the body is not the list, and the raw body is printed instead
/// (`--output json` always prints the records as stored).
pub(crate) fn logs_table(body: &[u8]) -> Option<String> {
    let v: LogListView = serde_json::from_slice(body).ok()?;
    let field = |r: &serde_json::Value, k: &str| {
        r[k].as_str()
            .unwrap_or("-")
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect::<String>()
    };
    let mut rows = vec![[
        "TIME".to_owned(),
        "SEV".to_owned(),
        "SVC".to_owned(),
        "MESSAGE".to_owned(),
    ]];
    for r in &v.items {
        rows.push([
            field(r, "ts"),
            field(r, "sev"),
            field(r, "svc"),
            field(r, "msg"),
        ]);
    }
    let mut w = [0usize; 3];
    for r in &rows {
        for (wi, c) in w.iter_mut().zip(r) {
            *wi = (*wi).max(c.chars().count());
        }
    }
    let mut s = String::new();
    for [t, sev, svc, msg] in rows {
        let line = format!(
            "{t:<w0$}  {sev:<w1$}  {svc:<w2$}  {msg}",
            w0 = w[0],
            w1 = w[1],
            w2 = w[2]
        );
        s.push_str(line.trim_end());
        s.push('\n');
    }
    Some(s)
}

/// The `accounts list` table (S0.7 WP-M0-07 task 7): LOGIN, PRINCIPAL, ROLES (comma-joined, `-` for none), STATE and
/// GENERATION, one row per account in the node's order (by login); `None` when the body is not an `AccountList`, and
/// the raw body is printed instead.
pub(crate) fn accounts_table(body: &[u8]) -> Option<String> {
    let v: nv_stx_mgmt_api::accounts::AccountList = serde_json::from_slice(body).ok()?;
    let mut rows = vec![["LOGIN", "PRINCIPAL", "ROLES", "STATE", "GENERATION"].map(str::to_owned)];
    for a in v.accounts {
        let roles = if a.roles.is_empty() {
            "-".to_owned()
        } else {
            a.roles.join(",")
        };
        rows.push([
            a.login,
            a.principal_id,
            roles,
            a.state,
            a.credential_generation,
        ]);
    }
    let mut widths = [0_usize; 5];
    for row in &rows {
        for (w, c) in widths.iter_mut().zip(row) {
            *w = (*w).max(c.chars().count());
        }
    }
    let mut s = String::new();
    for row in &rows {
        let cells: Vec<String> = row
            .iter()
            .zip(widths)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        s.push_str(cells.join("  ").trim_end());
        s.push('\n');
    }
    Some(s)
}

/// The `me show` table (S0.7 WP-M0-07 task 7; SEAM-17 §3.10.2): the caller's own row of the role matrix, as key/value
/// rows PRINCIPAL, LOGIN, AUDIENCE, ROLES (comma-joined, `-` when the principal holds no node role), RESTRICTED
/// (`host_maintenance` for the claim's restricted session, else `-`), SESSION and EXPIRES (the access token's expiry). `None` when the body is not a `MeView`, and the raw body is printed instead.
pub(crate) fn me_table(body: &[u8]) -> Option<String> {
    let v: MeView = serde_json::from_slice(body).ok()?;
    let rows = [
        ("PRINCIPAL", v.principal_id),
        ("LOGIN", v.login),
        ("AUDIENCE", v.audience),
        (
            "ROLES",
            if v.roles.is_empty() {
                "-".to_owned()
            } else {
                v.roles.join(",")
            },
        ),
        // the claim's session acts only on the restricted set, whatever its roles (S4-14 of SEAM-14 §3.19)
        (
            "RESTRICTED",
            if v.session.restricted_host_maintenance {
                "host_maintenance".to_owned()
            } else {
                "-".to_owned()
            },
        ),
        ("SESSION", v.session.session_id),
        ("EXPIRES", v.session.access_expires_at.as_str().to_owned()),
    ];
    let w = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    let mut s = String::new();
    for (k, val) in rows {
        s.push_str(format!("{k:<w$}  {val}").trim_end());
        s.push('\n');
    }
    Some(s)
}

/// The `bucket ownership transfer` table (S2.19, the S4.19 gap): key/value rows BUCKET, OWNER and ETAG from a
/// `BucketOwnershipTransferred`; `None` when the body lacks one of the three, and the raw body is printed instead.
/// Members the schema adds later are ignored, as the other tables do.
pub(crate) fn bucket_ownership_table(body: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Transferred {
        bucket_id: String,
        owner_principal_id: String,
        etag: String,
    }
    let v: Transferred = serde_json::from_slice(body).ok()?;
    let rows = [
        ("BUCKET", v.bucket_id),
        ("OWNER", v.owner_principal_id),
        ("ETAG", v.etag),
    ];
    let w = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    let mut s = String::new();
    for (k, val) in rows {
        s.push_str(format!("{k:<w$}  {val}").trim_end());
        s.push('\n');
    }
    Some(s)
}

/// Key/value rows, the keys padded to the longest, each line trimmed at its end.
fn kv_rows(rows: &[(&str, String)]) -> String {
    let w = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    let mut s = String::new();
    for (k, val) in rows {
        s.push_str(format!("{k:<w$}  {val}").trim_end());
        s.push('\n');
    }
    s
}

/// The S2.19 tenant verbs' tables, each from its answer's schema: `namespace create`'s NAMESPACE, TENANT and NAME (a
/// `TenantNamespaceCreated`), `user s3-credentials revoke`'s CREDENTIAL, ACCESS KEY and STATE (a
/// `TenantUserS3CredentialRevoked`), and `tenant plugin-installations enable|disable`'s INSTALLATION and GENERATION (a
/// `TenantInstallationChanged`). `None` when the body lacks a member, and the raw body is printed instead; members
/// the schema adds later are ignored, as the other tables do.
pub(crate) fn tenant_verb_table(command: &Command, body: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct NamespaceCreated {
        namespace_id: String,
        tenant_id: String,
        name: String,
    }
    #[derive(serde::Deserialize)]
    struct CredentialRevoked {
        credential_id: String,
        access_key_id: String,
        state: String,
    }
    #[derive(serde::Deserialize)]
    struct InstallationChanged {
        installation_id: String,
        generation: String,
    }
    Some(match command {
        Command::NamespaceCreate { .. } => {
            let v: NamespaceCreated = serde_json::from_slice(body).ok()?;
            kv_rows(&[
                ("NAMESPACE", v.namespace_id),
                ("TENANT", v.tenant_id),
                ("NAME", v.name),
            ])
        }
        Command::UserCredentialRevoke { .. } => {
            let v: CredentialRevoked = serde_json::from_slice(body).ok()?;
            kv_rows(&[
                ("CREDENTIAL", v.credential_id),
                ("ACCESS KEY", v.access_key_id),
                ("STATE", v.state),
            ])
        }
        Command::TenantInstallationEnable { .. } | Command::TenantInstallationDisable { .. } => {
            let v: InstallationChanged = serde_json::from_slice(body).ok()?;
            kv_rows(&[
                ("INSTALLATION", v.installation_id),
                ("GENERATION", v.generation),
            ])
        }
        _ => return None,
    })
}

/// The `namespace keys rotate|revoke` table (S2.19): key/value rows KEY, CHANGE and AUDIT INDEX from a `KeyChanged`;
/// `None` when the body lacks one of the three, and the raw body is printed instead. Members the schema adds later are
/// ignored, as the other tables do.
pub(crate) fn key_changed_table(body: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Changed {
        key_id: String,
        change: String,
        audit_index: String,
    }
    let v: Changed = serde_json::from_slice(body).ok()?;
    Some(kv_rows(&[
        ("KEY", v.key_id),
        ("CHANGE", v.change),
        ("AUDIT INDEX", v.audit_index),
    ]))
}

/// The `namespace backups export` and `namespace backups exports show` table (S2.19): key/value rows EXPORT,
/// CHECKPOINT, SNAPSHOT and STATE from a `BackupExportOpened` or `BackupExportView`, then ROOT, MANIFEST, OBJECTS,
/// BYTES and CODE where the answer has them; `None` when one of the first four is missing, and the raw body is printed
/// instead. Members the schema adds later are ignored.
pub(crate) fn backup_export_table(body: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Export {
        export_id: String,
        checkpoint_id: String,
        snapshot_ts: String,
        state: String,
        export_root: Option<String>,
        manifest_digest: Option<String>,
        objects: Option<String>,
        bytes: Option<String>,
        code: Option<String>,
    }
    let v: Export = serde_json::from_slice(body).ok()?;
    let mut rows = vec![
        ("EXPORT", v.export_id),
        ("CHECKPOINT", v.checkpoint_id),
        ("SNAPSHOT", v.snapshot_ts),
        ("STATE", v.state),
    ];
    for (k, val) in [
        ("ROOT", v.export_root),
        ("MANIFEST", v.manifest_digest),
        ("OBJECTS", v.objects),
        ("BYTES", v.bytes),
        ("CODE", v.code),
    ] {
        if let Some(val) = val {
            rows.push((k, val));
        }
    }
    Some(kv_rows(&rows))
}

/// The `tenant usage show` and `namespace usage show` table (S2.19), from a `UsageView`: SCOPE, then one row per
/// dimension (DIMENSION UNIT COMMITTED RESERVED COVERAGE UNCOUNTED-BUCKETS UNREADABLE-NAMESPACES, `-` where the scope
/// has no such count), then, when any dimension lists bucket owners (a namespace's view), one row per owner (OWNER
/// DIMENSION BUCKETS COMMITTED RESERVED COUNTED). The numbers are the server's decimal strings, as received. `None` when
/// the body is not a `UsageView`, and the raw body is printed instead; members the schema adds later are ignored.
pub(crate) fn scope_usage_table(body: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct View {
        scope: String,
        dimensions: Vec<Dimension>,
    }
    #[derive(serde::Deserialize)]
    struct Dimension {
        dimension: String,
        unit: String,
        usage: Usage,
        #[serde(default)]
        owners: Vec<Owner>,
    }
    #[derive(serde::Deserialize)]
    struct Usage {
        committed: String,
        reserved: String,
        coverage: String,
        uncounted_buckets: String,
        unreadable_namespaces: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct Owner {
        principal_id: String,
        buckets: String,
        committed: String,
        reserved: String,
        counted: bool,
    }
    let v: View = serde_json::from_slice(body).ok()?;
    let mut s = kv_rows(&[("SCOPE", v.scope)]);
    s.push_str(&columns(
        [
            "DIMENSION",
            "UNIT",
            "COMMITTED",
            "RESERVED",
            "COVERAGE",
            "UNCOUNTED-BUCKETS",
            "UNREADABLE-NAMESPACES",
        ]
        .map(str::to_owned),
        v.dimensions.iter().map(|d| {
            [
                d.dimension.clone(),
                d.unit.clone(),
                d.usage.committed.clone(),
                d.usage.reserved.clone(),
                d.usage.coverage.clone(),
                d.usage.uncounted_buckets.clone(),
                d.usage
                    .unreadable_namespaces
                    .clone()
                    .unwrap_or_else(|| "-".to_owned()),
            ]
        }),
    ));
    if v.dimensions.iter().any(|d| !d.owners.is_empty()) {
        s.push_str(&columns(
            [
                "OWNER",
                "DIMENSION",
                "BUCKETS",
                "COMMITTED",
                "RESERVED",
                "COUNTED",
            ]
            .map(str::to_owned),
            v.dimensions.iter().flat_map(|d| {
                d.owners.iter().map(|o| {
                    [
                        o.principal_id.clone(),
                        d.dimension.clone(),
                        o.buckets.clone(),
                        o.committed.clone(),
                        o.reserved.clone(),
                        if o.counted { "yes" } else { "no" }.to_owned(),
                    ]
                })
            }),
        ));
    }
    Some(s)
}

/// The `config show` table (S5c-R5, view v1): key/value rows NODE, GENERATION, DESIRED (`none` while no document is
/// applied, else `services: <roles>`), DEVELOPMENT (`<mode> (epoch <n>)`) and VERIFICATION (the policy's mode), then the footprint as
/// `node footprint` prints it (the JSON object and a newline). The view is decoded strictly: `None` when the body is
/// not exactly the v1 view, and the raw body is printed instead.
pub(crate) fn config_table(body: &[u8]) -> Option<String> {
    let v: NodeConfigView = serde_json::from_slice(body).ok()?;
    let footprint = serde_json::to_string(&v.footprint).ok()?;
    let rows = [
        ("NODE", v.node_id),
        ("GENERATION", String::from(v.generation)),
        // S1.6 part 3: the applied document's roles (`services: kms, lb`), or `none` while nothing is applied
        (
            "DESIRED",
            v.desired.as_ref().map_or_else(
                || "none".to_owned(),
                |d| {
                    let roles: Vec<&str> = d.services.iter().map(|s| s.service.as_str()).collect();
                    format!("services: {}", roles.join(", "))
                },
            ),
        ),
        (
            "DEVELOPMENT",
            format!(
                "{} (epoch {})",
                v.development.mode, v.development.development_epoch
            ),
        ),
        (
            "VERIFICATION",
            match v.verification_policy {
                VerificationPolicyView::ProductionSigned {} => "production_signed",
                VerificationPolicyView::DevelopmentUnsignedAllowed { .. } => {
                    "development_unsigned_allowed"
                }
            }
            .to_owned(),
        ),
    ];
    let w = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    let mut s = String::new();
    for (k, val) in rows {
        s.push_str(format!("{k:<w$}  {val}").trim_end());
        s.push('\n');
    }
    s.push_str(&footprint);
    s.push('\n');
    Some(s)
}

/// The `api matrix` table (S0.7 WP-M0-07 task 7; ADMIN §8 L245): OPERATION, METHOD, PATH, ACTION and ROLES, one row
/// per operation of the OpenAPI document, sorted by path then method. ACTION is the operation's `x-nv-stx-action`,
/// ROLES its `x-nv-stx-roles` comma-joined (`-` when the row needs no node role). `None` when the body is not an
/// OpenAPI document whose every operation carries both extensions, and the raw body is printed instead.
pub(crate) fn matrix_table(body: &[u8]) -> Option<String> {
    let doc: serde_json::Value = serde_json::from_slice(body).ok()?;
    let mut rows = Vec::new();
    for (path, item) in doc.get("paths")?.as_object()? {
        for (method, op) in item.as_object()? {
            // a path item also holds `parameters`; only HTTP methods are operations
            if !["get", "put", "post", "delete", "patch"].contains(&method.as_str()) {
                continue;
            }
            let roles: Vec<&str> = op
                .get("x-nv-stx-roles")?
                .as_array()?
                .iter()
                .map(serde_json::Value::as_str)
                .collect::<Option<_>>()?;
            rows.push([
                op.get("operationId")?.as_str()?.to_owned(),
                method.to_ascii_uppercase(),
                path.clone(),
                op.get("x-nv-stx-action")?.as_str()?.to_owned(),
                if roles.is_empty() {
                    "-".to_owned()
                } else {
                    roles.join(",")
                },
            ]);
        }
    }
    rows.sort_by(|a, b| (&a[2], &a[1]).cmp(&(&b[2], &b[1])));
    rows.insert(
        0,
        ["OPERATION", "METHOD", "PATH", "ACTION", "ROLES"].map(str::to_owned),
    );
    let mut widths = [0_usize; 5];
    for row in &rows {
        for (w, c) in widths.iter_mut().zip(row) {
            *w = (*w).max(c.len());
        }
    }
    let mut s = String::new();
    for row in &rows {
        let cells: Vec<String> = row
            .iter()
            .zip(widths)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        s.push_str(cells.join("  ").trim_end());
        s.push('\n');
    }
    Some(s)
}

/// An `api get` path (S6-R5): it starts with `/v1/`, has no `..` segment and no fragment, is at most 2048 bytes with
/// its query, and is visible ASCII only, so it can neither leave `/v1` nor reshape the request line.
fn api_path(s: &str) -> Result<String, String> {
    let path = s.split_once('?').map_or(s, |(p, _)| p);
    if !s.starts_with("/v1/")
        || s.len() > MAX_API_PATH
        || s.contains('#')
        || !s.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || path.split('/').any(|seg| seg == "..")
    {
        return Err(format!(
            "{s} is not an API path: /v1/..., no `..` segment, no fragment, at most {MAX_API_PATH} bytes"
        ));
    }
    Ok(s.to_owned())
}

/// `path`, then the query words that have a value, in the order given (`path` alone when none has).
fn with_query(path: &str, words: &[(&str, Option<&str>)]) -> String {
    let q: Vec<String> = words
        .iter()
        .filter_map(|(k, v)| v.map(|v| format!("{k}={v}")))
        .collect();
    if q.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", q.join("&"))
    }
}

/// One read-only inventory verb (S4.19 task 1, WP-D3-19), each ID a checked SEAM-02 text so no value can reshape the
/// target. The namespace and bucket rows take no tenant: the agent fills the caller's home tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Inventory {
    /// `tenant show --tenant <id>`: `GET /v1/tenants/{tenant_id}` (`tenants.get`).
    TenantShow { tenant: String },
    /// `tenant list`: `GET /v1/tenants` (`tenants.list`).
    TenantList,
    /// `namespace show --namespace <id>`: `GET /v1/namespaces/{namespace_id}` (`namespaces.get`).
    NamespaceShow { namespace: String },
    /// `namespace list --tenant <id>`: `GET /v1/tenants/{tenant_id}/namespaces` (`tenants.namespaces.list`).
    NamespaceList { tenant: String },
    /// `bucket show --namespace <id> --bucket-id <id>`: `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}`
    /// (`namespaces.buckets.get`).
    BucketShow {
        namespace: String,
        bucket_id: String,
    },
    /// `bucket list --namespace <id>`: `GET /v1/namespaces/{namespace_id}/buckets` (`namespaces.buckets.list`).
    BucketList { namespace: String },
    /// `user show --tenant <id> --user <id>`: `GET /v1/tenants/{tenant_id}/users/{user_id}` (`tenants.users.get`).
    UserShow { tenant: String, user: String },
    /// `user list --tenant <id>`: `GET /v1/tenants/{tenant_id}/users` (`tenants.users.list`).
    UserList { tenant: String },
    /// `tenant|namespace|user limits show` (S2.19 slice 14): `GET` of the scope's `/limits` path (`tenants.limits.get`,
    /// `namespaces.limits.get`, `tenants.users.limits.get`).
    Limits(LimitsScope),
    /// `tenant usage show --tenant <id>` (S2.19): `GET /v1/tenants/{tenant_id}/usage` (`tenants.usage.get`).
    TenantUsage { tenant: String },
    /// `namespace usage show --namespace <id>` (S2.19): `GET /v1/namespaces/{namespace_id}/usage`
    /// (`namespaces.usage.get`).
    NamespaceUsage { namespace: String },
}

/// Whose limits a `limits show|set` verb names (S2.19 slice 14), each ID a checked SEAM-02 text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LimitsScope {
    /// `tenant limits … --tenant <id>`: `/v1/tenants/{tenant_id}/limits`.
    Tenant { tenant: String },
    /// `namespace limits … --namespace <id>`: `/v1/namespaces/{namespace_id}/limits`.
    Namespace { namespace: String },
    /// `user limits … --tenant <id> --user <id>`: `/v1/tenants/{tenant_id}/users/{user_id}/limits`.
    User { tenant: String, user: String },
}

impl LimitsScope {
    /// The registry rows' path (the `GET` and the `PATCH` share it).
    pub(crate) fn path(&self) -> String {
        match self {
            Self::Tenant { tenant } => format!("/v1/tenants/{tenant}/limits"),
            Self::Namespace { namespace } => format!("/v1/namespaces/{namespace}/limits"),
            Self::User { tenant, user } => format!("/v1/tenants/{tenant}/users/{user}/limits"),
        }
    }

    /// The verb's noun and ID options as typed, for a replay line.
    fn words(&self) -> String {
        match self {
            Self::Tenant { tenant } => format!("tenant limits set --tenant {tenant}"),
            Self::Namespace { namespace } => {
                format!("namespace limits set --namespace {namespace}")
            }
            Self::User { tenant, user } => {
                format!("user limits set --tenant {tenant} --user {user}")
            }
        }
    }
}

impl Inventory {
    /// `<noun> <verb>` with the ID options given: an option the verb does not take, a missing one or an ID of the
    /// wrong kind is a usage error.
    fn parse(
        noun: &str,
        verb: &str,
        tenant: Option<&str>,
        namespace: Option<&str>,
        bucket_id: Option<&str>,
        user: Option<&str>,
    ) -> Result<Self, String> {
        // S2.19 slice 14: the `limits show|set` verbs name their scope with the same options
        // S2.19: so do the `usage show` verbs
        let takes: &[&str] = match (noun, verb) {
            ("tenant", "show" | "limits show" | "limits set" | "usage show")
            | ("namespace", "list")
            | ("user", "list") => &["--tenant"],
            ("tenant", "list") => &[],
            ("namespace", "show" | "limits show" | "limits set" | "usage show")
            | ("bucket", "list") => &["--namespace"],
            ("bucket", "show") => &["--namespace", "--bucket-id"],
            ("user", "show" | "limits show" | "limits set") => &["--tenant", "--user"],
            _ => return Err(format!("`{noun} {verb}` is not an inventory verb")),
        };
        let given = [
            ("--tenant", tenant),
            ("--namespace", namespace),
            ("--bucket-id", bucket_id),
            ("--user", user),
        ];
        if let Some((flag, _)) = given
            .iter()
            .find(|(f, v)| v.is_some() && !takes.contains(f))
        {
            return Err(format!("{flag} does not belong to `{noun} {verb}`"));
        }
        // each value goes into the request target: only checked text, never percent-encoded
        let id = |flag: &str, v: Option<&str>| -> Result<String, String> {
            let v = v.ok_or_else(|| format!("`{noun} {verb}` needs {}", takes.join(" and ")))?;
            let (ok, kind) = match flag {
                "--tenant" => (TenantId::parse_text(v).is_ok(), "a tenant ID (tn_…)"),
                "--namespace" => (NamespaceId::parse_text(v).is_ok(), "a namespace ID (ns_…)"),
                "--bucket-id" => (BucketId::parse_text(v).is_ok(), "a bucket ID (bk_…)"),
                _ => (PrincipalId::parse_text(v).is_ok(), "a principal ID (pr_…)"),
            };
            ok.then(|| v.to_owned())
                .ok_or_else(|| format!("{flag} {v} is not {kind}"))
        };
        Ok(match (noun, verb) {
            ("tenant", "limits show" | "limits set") => Self::Limits(LimitsScope::Tenant {
                tenant: id("--tenant", tenant)?,
            }),
            ("namespace", "limits show" | "limits set") => Self::Limits(LimitsScope::Namespace {
                namespace: id("--namespace", namespace)?,
            }),
            ("user", "limits show" | "limits set") => Self::Limits(LimitsScope::User {
                tenant: id("--tenant", tenant)?,
                user: id("--user", user)?,
            }),
            ("tenant", "usage show") => Self::TenantUsage {
                tenant: id("--tenant", tenant)?,
            },
            ("namespace", "usage show") => Self::NamespaceUsage {
                namespace: id("--namespace", namespace)?,
            },
            ("tenant", "show") => Self::TenantShow {
                tenant: id("--tenant", tenant)?,
            },
            ("tenant", _) => Self::TenantList,
            ("namespace", "show") => Self::NamespaceShow {
                namespace: id("--namespace", namespace)?,
            },
            ("namespace", _) => Self::NamespaceList {
                tenant: id("--tenant", tenant)?,
            },
            ("bucket", "show") => Self::BucketShow {
                namespace: id("--namespace", namespace)?,
                bucket_id: id("--bucket-id", bucket_id)?,
            },
            ("bucket", _) => Self::BucketList {
                namespace: id("--namespace", namespace)?,
            },
            ("user", "show") => Self::UserShow {
                tenant: id("--tenant", tenant)?,
                user: id("--user", user)?,
            },
            _ => Self::UserList {
                tenant: id("--tenant", tenant)?,
            },
        })
    }

    /// The `GET` target: the registry row's path template with the checked IDs.
    fn target(&self) -> String {
        match self {
            Self::TenantShow { tenant } => format!("/v1/tenants/{tenant}"),
            Self::TenantList => "/v1/tenants".to_owned(),
            Self::NamespaceShow { namespace } => format!("/v1/namespaces/{namespace}"),
            Self::NamespaceList { tenant } => format!("/v1/tenants/{tenant}/namespaces"),
            Self::BucketShow {
                namespace,
                bucket_id,
            } => format!("/v1/namespaces/{namespace}/buckets/{bucket_id}"),
            Self::BucketList { namespace } => format!("/v1/namespaces/{namespace}/buckets"),
            Self::UserShow { tenant, user } => format!("/v1/tenants/{tenant}/users/{user}"),
            Self::UserList { tenant } => format!("/v1/tenants/{tenant}/users"),
            Self::Limits(scope) => scope.path(),
            Self::TenantUsage { tenant } => format!("/v1/tenants/{tenant}/usage"),
            Self::NamespaceUsage { namespace } => format!("/v1/namespaces/{namespace}/usage"),
        }
    }
}

/// The target of a single-`GET` command; `None` for the commands that build their own requests.
pub(crate) fn get_target(c: &Command) -> Option<String> {
    match c {
        Command::HealthShow => Some(HEALTH_PATH.to_owned()),
        Command::NodeFootprint => Some(FOOTPRINT_PATH.to_owned()),
        Command::CapabilitiesShow => Some(CAPABILITIES_PATH.to_owned()),
        Command::ReadinessShow => Some(READINESS_PATH.to_owned()),
        Command::ApiGet(p) => Some(p.clone()),
        Command::ApiMatrix => Some(OPENAPI_PATH.to_owned()),
        Command::BindingShow(id) => Some(format!("{CONSOLE_BINDINGS_PATH}/{id}")),
        Command::CoreUpgradeShow(id) => {
            Some(format!("{}/{id}", nv_stx_mgmt_api::upgrade::UPGRADES_PATH))
        }
        Command::CoreUpgradeList => Some(nv_stx_mgmt_api::upgrade::UPGRADES_PATH.to_owned()),
        Command::ServiceUpgradeList => Some(SERVICE_UPGRADES_PATH.to_owned()),
        Command::ServiceUpgradeShow(id) => Some(service_upgrade_target(id)),
        Command::RacksSnapshot { namespace } => Some(racks::snapshot_path(namespace)),
        // S2.19 slice C18: the IDs were checked at parse (canonical `ns_…`, `ky_…`), never percent-encoded
        Command::KeyList { namespace } => Some(keys_path(namespace)),
        Command::KeyShow { namespace, key_id } => {
            Some(format!("{}/{key_id}", keys_path(namespace)))
        }
        // S2.19 slice C19: the IDs were checked at parse (canonical `ns_…`, `rd_…`), never percent-encoded
        Command::RestoreShow { namespace, restore } => {
            Some(format!("{}/{restore}", restores_path(namespace)))
        }
        Command::NsMetrics { namespace } => {
            Some(nv_stx_mgmt_api::metrics::ns_metrics_path(namespace))
        }
        Command::UsageMetered(m) => Some(usage::target(m)),
        // S2.19 slice 13: the IDs and the token were checked at parse, so none can reshape the target
        Command::MembershipShow => Some(MEMBERSHIP_PATH.to_owned()),
        Command::IngressGroupShow { group } => Some(format!("{INGRESS_GROUPS_PATH}/{group}")),
        Command::IngressGroupFrontendConfig { group, frontend } => Some(format!(
            "{INGRESS_GROUPS_PATH}/{group}/frontend-config?frontend={frontend}"
        )),
        Command::NodeShow(Some(id)) => Some(format!("{NODES_PATH}/{id}")),
        Command::NodeRoles(Some(id)) => Some(roles_path(id)),
        Command::NodeServices(Some(id)) => Some(services_path(id)),
        Command::NodeCapabilities(Some(id)) => Some(capabilities_path(id)),
        Command::NodeOwnership(Some(id)) => Some(resource_ownership_path(id)),
        Command::NodeTopology(Some(id)) => Some(topology_path(id)),
        Command::NodeResourcePolicy(Some(id)) => Some(resource_policy_path(id)),
        Command::SystemHealthShow => Some(SYSTEM_HEALTH_PATH.to_owned()),
        Command::SystemDiagnosticsShow => {
            Some(nv_stx_mgmt_api::diagnostics::DIAGNOSTICS_PATH.to_owned())
        }
        Command::NodeReservations(Some(id)) => Some(reservations_path(id)),
        Command::NodeInventory(Some(id)) => Some(nv_stx_mgmt_api::inventory::inventory_path(id)),
        Command::NodeAccelerators(Some(id)) => {
            Some(nv_stx_mgmt_api::accelerators::accelerators_path(id))
        }
        Command::NodeStorageDiscoveries(Some(id)) => {
            Some(nv_stx_mgmt_api::storage_discoveries::storage_discoveries_path(id))
        }
        Command::PlatformBaseline(Some(id)) => Some(
            nv_stx_mgmt_api::platform_baseline::platform_baseline_path(id),
        ),
        Command::SystemAuditList { page_size, cursor } => Some(with_query(
            AUDIT_PATH,
            &[
                (PARAM_PAGE_SIZE, page_size.as_deref()),
                (PARAM_CURSOR, cursor.as_deref()),
            ],
        )),
        Command::SystemLogsList {
            page_size,
            cursor,
            min_level,
        } => Some(with_query(
            LOGS_PATH,
            &[
                (PARAM_PAGE_SIZE, page_size.as_deref()),
                (PARAM_CURSOR, cursor.as_deref()),
                (PARAM_MIN_LEVEL, min_level.map(MinLevel::as_str)),
            ],
        )),
        Command::SystemMetrics => Some(METRICS_PATH.to_owned()),
        Command::ObservabilityShow => Some(nv_stx_mgmt_api::observability::CONFIG_PATH.to_owned()),
        Command::ObservabilityAlerts => {
            Some(nv_stx_mgmt_api::observability::ALERTS_PATH.to_owned())
        }
        Command::TrustShow => Some(TRUST_PATH.to_owned()),
        Command::ConfigShow => Some(CONFIG_PATH.to_owned()),
        Command::AccountsList => Some(nv_stx_mgmt_api::accounts::ACCOUNTS_PATH.to_owned()),
        Command::MeShow => Some(ME_PATH.to_owned()),
        Command::UnsealStatus => Some(nv_stx_mgmt_api::kms::STATUS_PATH.to_owned()),
        Command::OperationsList => Some(OPERATIONS_PATH.to_owned()),
        Command::OperationShow(id) => Some(format!("{OPERATIONS_PATH}/{id}")),
        Command::StagedShow(digest) => Some(format!(
            "{}/{digest}",
            nv_stx_mgmt_api::package::STAGED_PATH
        )),
        Command::InstallationShow(id) => Some(format!("{INSTALLATIONS_PATH}/{id}")),
        Command::IndexList {
            tenant,
            namespace,
            bucket_id,
        } => Some(nv_stx_mgmt_api::indexes::indexes_target(
            namespace, bucket_id, tenant,
        )),
        Command::BucketVersions {
            tenant,
            namespace,
            bucket_id,
        } => Some(nv_stx_mgmt_api::version_counts::version_counts_target(
            namespace, bucket_id, tenant,
        )),
        Command::Inventory(i) => Some(i.target()),
        // S2.19 slice 15: each ID checked at parse, so the path is the row's template filled with canonical texts
        Command::PluginBindingShow {
            namespace,
            bucket_id,
            binding,
        } => Some(plugin_binding_path(namespace, bucket_id, binding)),
        Command::PluginBindingConfigShow {
            namespace,
            bucket_id,
            binding,
        } => Some(format!(
            "{}/config",
            plugin_binding_path(namespace, bucket_id, binding)
        )),
        // S2.19 slice 16: the IDs were checked at parse (canonical `ns_…`, `bk_…`, `bp_…`), never percent-encoded
        Command::TimePolicyShow => Some(TIME_POLICY_PATH.to_owned()),
        Command::BucketIntegrityShow {
            namespace,
            bucket_id,
        } => Some(bucket_integrity_path(namespace, bucket_id)),
        Command::BackupPolicyShow { namespace, policy } => {
            Some(format!("{}/{policy}", backup_policies_path(namespace)))
        }
        // S2.19 slice C17: the IDs were checked at parse (canonical `ns_…`, `ck_…`, `tn_…`, `in_…`), never
        // percent-encoded; the page size and cursor are checked words
        Command::BackupShow {
            namespace,
            checkpoint,
        } => Some(format!("{}/{checkpoint}", backups_path(namespace))),
        // S2.19: the IDs were checked at parse (canonical `ns_…`, `ck_…`, `xp_…`), never percent-encoded
        Command::BackupExportShow {
            namespace,
            checkpoint,
            export,
        } => Some(format!(
            "{}/{checkpoint}/exports/{export}",
            backups_path(namespace)
        )),
        Command::TenantInstallationList { tenant } => Some(tenant_installations_path(tenant)),
        Command::TenantInstallationShow {
            tenant,
            installation,
        } => Some(format!(
            "{}/{installation}",
            tenant_installations_path(tenant)
        )),
        Command::InstallationList { page_size, cursor } => Some(with_query(
            INSTALLATIONS_PATH,
            &[
                (PARAM_PAGE_SIZE, page_size.as_deref()),
                (PARAM_CURSOR, cursor.as_deref()),
            ],
        )),
        Command::NodeShow(None)
        | Command::NodeRoles(None)
        | Command::NodeServices(None)
        | Command::NodeCapabilities(None)
        | Command::NodeOwnership(None)
        | Command::NodeTopology(None)
        | Command::NodeResourcePolicy(None)
        | Command::NodeReservations(None)
        | Command::NodeInventory(None)
        | Command::NodeAccelerators(None)
        | Command::NodeStorageDiscoveries(None)
        | Command::PlatformBaseline(None)
        | Command::SupportBundleCreate { .. }
        | Command::EventsWatch { .. }
        | Command::RacksWatch { .. }
        | Command::RacksSessionCreate { .. }
        | Command::UserCreate { .. }
        | Command::TenantCreate { .. }
        | Command::RestoreCreate { .. }
        | Command::RestoreAbort { .. }
        | Command::PluginBindingConfigOptions { .. }
        | Command::FamilyStatus(_)
        | Command::Upload { .. }
        | Command::ImportDir { .. }
        | Command::UploadShow(_)
        | Command::UploadDelete(_)
        | Command::StagedDelete { .. }
        | Command::InstallationSetState { .. }
        | Command::InstallationRemove { .. }
        | Command::InstallationRevoke { .. }
        | Command::NsSecurityProfileSet { .. }
        | Command::NsRoleBindingGrant { .. }
        | Command::NsRoleBindingRevoke { .. }
        | Command::PluginBindingCreate { .. }
        | Command::PluginBindingEnable { .. }
        | Command::PluginBindingDisable { .. }
        | Command::PluginBindingConfigSet { .. }
        | Command::MembershipDeclare { .. }
        | Command::MembershipDrain { .. }
        | Command::MembershipRemove { .. }
        | Command::SystemRoleBindingGrant { .. }
        | Command::IngressGroupApply { .. }
        | Command::LimitsSet { .. }
        | Command::TimePolicySet { .. }
        | Command::BucketIntegritySet { .. }
        | Command::BucketOwnershipTransfer { .. }
        | Command::BackupPolicyCreate { .. }
        | Command::BackupPolicyVerify { .. }
        | Command::BackupCreate { .. }
        | Command::KeyRotate { .. }
        | Command::KeyRevoke { .. }
        | Command::BackupExport { .. }
        | Command::TenantInstallationCreate { .. }
        | Command::TenantInstallationEnable { .. }
        | Command::TenantInstallationDisable { .. }
        | Command::NamespaceCreate { .. }
        | Command::UserCredentialCreate { .. }
        | Command::UserCredentialRevoke { .. }
        | Command::Install { .. }
        | Command::ServiceUpgradePlan { .. }
        | Command::ServiceUpgradeStart { .. }
        | Command::ServiceUpgradeCancel { .. }
        | Command::ConsoleRegister { .. }
        | Command::CoreUpgradePlan { .. }
        | Command::CoreUpgradeStart { .. }
        | Command::Search(_)
        | Command::JobReprocess { .. }
        | Command::ConfigExport
        | Command::ConfigApply { .. }
        | Command::ConfigApplyMerge { .. }
        | Command::ConfigValidate { .. }
        | Command::WebhookFilePut { .. }
        | Command::NodeStoragePoolAdopt { .. }
        | Command::ObservabilityValidate { .. }
        | Command::ObservabilityApply { .. }
        | Command::Login { .. }
        | Command::KeyLogin { .. }
        | Command::Logout
        | Command::TrustUpdate { .. }
        | Command::TrustApply { .. }
        | Command::AccountCreate { .. }
        | Command::AccountDisable { .. }
        | Command::UnsealShareSubmit { .. }
        | Command::Call(_) => None,
    }
}

/// The `search` table: KEY SIZE ETAG LAST-MODIFIED-MS, one row per hit in key order; then, when the page carries
/// them (S4.2 f), a `COUNT` line and, per facet, a `FACET <field>` line with its VALUE COUNT rows. An inexact count
/// or facet says `(at least: the search budget ended early)` or `(top 100)`. `None` when the body is not a page, and
/// the raw body is printed instead.
pub(crate) fn search_table(body: &[u8]) -> Option<String> {
    let v: nv_stx_mgmt_api::search::SearchPageView = serde_json::from_slice(body).ok()?;
    let mut s = columns(
        [
            "KEY".to_owned(),
            "SIZE".to_owned(),
            "ETAG".to_owned(),
            "LAST-MODIFIED-MS".to_owned(),
        ],
        v.hits
            .into_iter()
            .map(|h| [h.key, h.size_bytes, h.etag, h.last_modified_ms.to_string()]),
    );
    if let Some(c) = v.count {
        let note = if c.exact {
            ""
        } else {
            " (at least: the search budget ended early)"
        };
        s.push_str(&format!("COUNT {}{note}\n", c.value));
    }
    for f in v.facets {
        let note = if f.exact {
            ""
        } else {
            " (inexact: the budget ended early or top 100 shown)"
        };
        s.push_str(&format!("FACET {}{note}\n", f.field));
        s.push_str(&columns(
            ["VALUE".to_owned(), "COUNT".to_owned()],
            f.values.into_iter().map(|x| [x.value, x.count.to_string()]),
        ));
    }
    Some(s)
}

/// Rows under a header, each column as wide as its widest cell, two spaces apart.
fn columns<const N: usize>(header: [String; N], rows: impl Iterator<Item = [String; N]>) -> String {
    let rows: Vec<[String; N]> = core::iter::once(header).chain(rows).collect();
    let mut w = [0usize; N];
    for r in &rows {
        for (wi, c) in w.iter_mut().zip(r) {
            *wi = (*wi).max(c.chars().count());
        }
    }
    let mut s = String::new();
    for r in rows {
        let line: Vec<String> = r.iter().zip(w).map(|(c, wi)| format!("{c:<wi$}")).collect();
        s.push_str(line.join("  ").trim_end());
        s.push('\n');
    }
    s
}

/// The `bucket versions` table: BUCKET SNAPSHOT-TS VERSIONS DELETE-MARKERS, one row; `None` when the body is not a
/// version count, and the raw body is printed instead.
pub(crate) fn versions_table(body: &[u8]) -> Option<String> {
    let v: nv_stx_mgmt_api::version_counts::VersionCountsView =
        serde_json::from_slice(body).ok()?;
    let rows = [
        [
            "BUCKET".to_owned(),
            "SNAPSHOT-TS".to_owned(),
            "VERSIONS".to_owned(),
            "DELETE-MARKERS".to_owned(),
        ],
        [v.bucket_id, v.snapshot_ts, v.versions, v.delete_markers],
    ];
    let mut w = [0usize; 4];
    for r in &rows {
        for (wi, c) in w.iter_mut().zip(r) {
            *wi = (*wi).max(c.chars().count());
        }
    }
    let mut s = String::new();
    for r in rows {
        let line: Vec<String> = r.iter().zip(w).map(|(c, wi)| format!("{c:<wi$}")).collect();
        s.push_str(line.join("  ").trim_end());
        s.push('\n');
    }
    Some(s)
}

/// The `index list` table: FIELD STATE GENERATION REQUIRED WATERMARK-TS FRONTIER, one row per index (`-` for no
/// watermark); `None` when the body is not an index list, and the raw body is printed instead.
pub(crate) fn index_table(body: &[u8]) -> Option<String> {
    let v: nv_stx_mgmt_api::indexes::IndexListView = serde_json::from_slice(body).ok()?;
    let mut rows = vec![[
        "FIELD".to_owned(),
        "STATE".to_owned(),
        "GENERATION".to_owned(),
        "REQUIRED".to_owned(),
        "WATERMARK-TS".to_owned(),
        "FRONTIER".to_owned(),
    ]];
    for i in v.indexes {
        let (ts, frontier) = i.watermark.map_or_else(
            || ("-".to_owned(), "-".to_owned()),
            |w| (w.snapshot_ts, w.frontier.join(",")),
        );
        rows.push([
            i.field,
            i.state.as_str().to_owned(),
            i.definition_generation,
            i.required.to_string(),
            ts,
            frontier,
        ]);
    }
    let mut w = [0usize; 6];
    for r in &rows {
        for (wi, c) in w.iter_mut().zip(r) {
            *wi = (*wi).max(c.chars().count());
        }
    }
    let mut s = String::new();
    for r in rows {
        let line: Vec<String> = r.iter().zip(w).map(|(c, wi)| format!("{c:<wi$}")).collect();
        s.push_str(line.join("  ").trim_end());
        s.push('\n');
    }
    Some(s)
}

/// One remote command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Remote {
    /// The endpoint host (a name or an IP literal, without brackets).
    pub(crate) host: String,
    /// The endpoint port.
    pub(crate) port: u16,
    /// The node's `MK` certificate.
    pub(crate) ca_file: PathBuf,
    /// The session's access token, in a 0600 file.
    pub(crate) token_file: Option<PathBuf>,
    /// `--token-ssm <name>` (S2.19 slice 2): the session's access token through the profile's `ssm_helper`, instead of
    /// a token file (`token_file` is then `None`).
    pub(crate) token_ssm: Option<SsmRef>,
    /// The command.
    pub(crate) command: Command,
    /// `--output` (S6-R9).
    pub(crate) output: Output,
    /// `--wait[=<seconds>]` (WP-D1-14), `operations show` (the console's `console deploy` takes it too): how long
    /// [`wait_operation`] polls for a terminal state (also after `plugins install`, `plugins installations set-state`
    /// and `plugins installations revoke`, S2.19 slice 9); and `service-upgrades start --wait [--wait-timeout-s <s>]`'s
    /// limit for [`wait_service_upgrade`], and `upgrades show --wait`'s for [`wait_core_upgrade`].
    pub(crate) wait: Option<Duration>,
}

/// `--wait`'s limit when no value is given: the same as `plugins upload`'s wait for a verification.
pub(crate) const WAIT_DEFAULT: Duration = upload::POLL_CAP;
/// The largest `--wait=<seconds>`.
pub(crate) const WAIT_MAX_S: u64 = 3600;

/// Whether `a` is the `--wait` flag, `--wait` or `--wait=<seconds>`: one token that takes no separate value.
pub(crate) fn is_wait_flag(a: &str) -> bool {
    a == "--wait" || a.starts_with("--wait=")
}

/// The limit a `--wait` token names: [`WAIT_DEFAULT`] for the bare flag, else whole decimal seconds in
/// `1..=`[`WAIT_MAX_S`].
///
/// # Errors
/// A usage message.
pub(crate) fn wait_limit(a: &str) -> Result<Duration, String> {
    let Some(n) = a.strip_prefix("--wait=") else {
        return Ok(WAIT_DEFAULT);
    };
    // digits only: `u64::from_str` would also take `+5`
    n.parse::<u64>()
        .ok()
        .filter(|s| n.bytes().all(|b| b.is_ascii_digit()) && (1..=WAIT_MAX_S).contains(s))
        .map(Duration::from_secs)
        .ok_or_else(|| format!("--wait={n}: the limit is whole seconds, 1..={WAIT_MAX_S}"))
}

/// Whether `command` is one of the verbs whose 2xx names a `plugin_installation` operation that `--wait[=<seconds>]`
/// follows with [`wait_operation`] (S2.19 slice 9): `plugins install` (`InstallationAccepted`, 201 or 202),
/// `plugins installations set-state` (`InstallationAccepted`, 202) and `plugins installations revoke`
/// (`InstallationRevoked`, 202). `plugins installations remove` is not one: its 200 names no operation.
pub(crate) const fn accepted_operation_verb(command: &Command) -> bool {
    matches!(
        command,
        Command::Install { .. }
            | Command::InstallationSetState { .. }
            | Command::InstallationRevoke { .. }
    )
}

/// The members of an installation verb's 2xx that `--wait` reads (S2.19 slice 9); unknown members are tolerated, as
/// in [`OperationPoll`].
#[derive(serde::Deserialize)]
struct AcceptedPoll {
    /// The installation the verb acted on.
    #[serde(default)]
    installation_id: Option<String>,
    /// The verb's `plugin_installation` operation.
    operation: AcceptedOperation,
    /// The §3.9 warnings (INV-MGT-21's `plugin_change_compatibility`): under `--wait` the 2xx body is not printed, so
    /// each goes to stderr before the poll ([`warning_lines`]).
    #[serde(default)]
    warnings: Vec<AcceptedWarning>,
}

/// One §3.9 warning of an installation verb's 2xx (its `code` and `text`; other members are tolerated).
#[derive(serde::Deserialize)]
struct AcceptedWarning {
    code: String,
    text: String,
}

/// The stderr lines of `body`'s warnings, one per warning, `warning <code>: <text>` (the form `recovery providers
/// install` prints): the 2xx body is not printed under `--wait`, so without them the plugin-change warning (SEAM-17
/// INV-MGT-21, MVP §20 L1452-1456) would be lost. A control character in the server's text is escaped, never written.
fn warning_lines(body: &[u8]) -> Vec<String> {
    let shown = |s: &str| -> String {
        s.chars()
            .flat_map(|c| {
                let e: Vec<char> = if c.is_control() {
                    c.escape_default().collect()
                } else {
                    vec![c]
                };
                e
            })
            .collect()
    };
    serde_json::from_slice::<AcceptedPoll>(body)
        .map(|a| {
            a.warnings
                .iter()
                .map(|w| format!("warning {}: {}", shown(&w.code), shown(&w.text)))
                .collect()
        })
        .unwrap_or_default()
}

/// `operation` of an installation verb's 2xx.
#[derive(serde::Deserialize)]
struct AcceptedOperation {
    /// `op_…`.
    id: String,
}

/// The canonical `op_…` text and the installation an installation verb's 2xx names; `None` when the body names no
/// valid operation.
fn accepted_operation(body: &[u8]) -> Option<(String, Option<String>)> {
    let a = serde_json::from_slice::<AcceptedPoll>(body).ok()?;
    let id = op_id(&a.operation.id).ok()?;
    let installation = a
        .installation_id
        .filter(|i| InstallationId::parse_text(i).is_ok());
    Some((id, installation))
}

/// `service-upgrades start --wait`'s limit when `--wait-timeout-s` is absent.
pub(crate) const SERVICE_UPGRADE_WAIT_DEFAULT: Duration = Duration::from_secs(600);
/// The pause between two `GET`s of `service-upgrades start --wait` (never longer than the pace's cap, so the tests'
/// pacing stays fast).
pub(crate) const SERVICE_UPGRADE_POLL: Duration = Duration::from_secs(2);

/// `service-upgrades plan`'s `--kind`: `native-dependency` when absent, else one of the two kinds the route serves.
///
/// # Errors
/// A usage message.
fn service_upgrade_kind(k: Option<&str>) -> Result<ArtifactKind, String> {
    match k {
        None => Ok(ArtifactKind::NativeDependency),
        Some(k) => ArtifactKind::from_str(k)
            .ok()
            .filter(|k| {
                matches!(
                    k,
                    ArtifactKind::NativeDependency | ArtifactKind::DataService
                )
            })
            .ok_or_else(|| {
                format!(
                    "--kind {k}: service-upgrades plan takes native-dependency or data-service (a core is \
                     `upgrades plan`, a plugin or provider `plugins install`)"
                )
            }),
    }
}

/// `service-upgrades start --wait`'s limit: the bare flag only (`--wait=<s>` is `operations show`'s form), with
/// `--wait-timeout-s <s>` in whole decimal seconds `1..=`[`WAIT_MAX_S`], else [`SERVICE_UPGRADE_WAIT_DEFAULT`].
///
/// # Errors
/// A usage message.
fn service_upgrade_wait(flag: &str, timeout_s: Option<&str>) -> Result<Duration, String> {
    if flag != "--wait" {
        return Err(format!(
            "{flag}: service-upgrades start takes --wait alone, its limit as --wait-timeout-s <s>"
        ));
    }
    let Some(n) = timeout_s else {
        return Ok(SERVICE_UPGRADE_WAIT_DEFAULT);
    };
    n.parse::<u64>()
        .ok()
        .filter(|s| n.bytes().all(|b| b.is_ascii_digit()) && (1..=WAIT_MAX_S).contains(s))
        .map(Duration::from_secs)
        .ok_or_else(|| {
            format!("--wait-timeout-s {n}: the limit is whole seconds, 1..={WAIT_MAX_S}")
        })
}

/// A list's `--page-size`: decimal digits only, at most 10. The server owns the `1..=500` range (it refuses, never
/// clamps); the CLI checks only the characters, so the value cannot reshape the query.
///
/// # Errors
/// A usage message.
fn page_size_word(n: &str) -> Result<String, String> {
    (n.len() <= 10 && n.bytes().all(|b| b.is_ascii_digit()))
        .then(|| n.to_owned())
        .ok_or_else(|| format!("--page-size {n} is not a decimal"))
}

/// A list's `--cursor`: at most 256 of `[A-Za-z0-9_-]`, so the value cannot reshape the query.
///
/// # Errors
/// A usage message.
fn cursor_word(c: &str) -> Result<String, String> {
    (c.len() <= 256
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    .then(|| c.to_owned())
    .ok_or_else(|| "--cursor is not a cursor this command printed".to_owned())
}

/// `https://host[:port][/]` into host and port (443 when absent). IPv6 literals are bracketed.
pub(crate) fn parse_endpoint(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("https://")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return None;
    }
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        let port = match after {
            "" => 443,
            p => p.strip_prefix(':')?.parse().ok()?,
        };
        (h, port)
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (rest, 443),
        }
    };
    (!host.is_empty() && port != 0).then(|| (host.to_owned(), port))
}

/// A console-binding ID argument: the canonical SEAM-02 `cb_…` text only, so it can never reshape the path.
fn binding_id(s: &str) -> Result<String, String> {
    ConsoleBindingId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a console-binding ID (cb_…)"))
}

/// A node ID argument: the canonical SEAM-02 `nd_…` text only, so it can never reshape the path.
fn node_id(s: &str) -> Result<String, String> {
    NodeId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a node ID (nd_…)"))
}

/// An operation ID argument (S6-R17): the canonical SEAM-02 `op_…` text only, so it can never reshape the path.
fn op_id(s: &str) -> Result<String, String> {
    OperationId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not an operation ID (op_…)"))
}

/// A principal ID argument: the canonical SEAM-02 `pr_…` text only, so it can never reshape the path.
fn principal_id(s: &str) -> Result<String, String> {
    PrincipalId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a principal ID (pr_…)"))
}

/// An installation ID argument (S2.19 slice 9): the canonical SEAM-02 `in_…` text only, so it can never reshape the
/// path.
fn installation_id(s: &str) -> Result<String, String> {
    InstallationId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not an installation ID (in_…)"))
}

/// An `--if-match` revision (S2.19 slices 9 and 11): at least 1, in SEAM-02's text form (decimal, no leading zero); sent
/// as its ETag `"r<n>"`.
fn revision_arg(g: &str) -> Result<u64, String> {
    g.parse::<u64>()
        .ok()
        .filter(|n| *n >= 1 && g.bytes().all(|b| b.is_ascii_digit()) && !g.starts_with('0'))
        .ok_or_else(|| format!("--if-match {g} is not a revision (a decimal, at least 1)"))
}

/// A cluster namespace verb's `--namespace` (S2.19 slice 11): required, the canonical `ns_…` text only.
fn ns_arg(verb: &str, v: Option<&str>) -> Result<String, String> {
    let n = v.ok_or_else(|| format!("namespace {verb} needs --namespace <namespace_id>"))?;
    NamespaceId::parse_text(n)
        .map(|_| n.to_owned())
        .map_err(|_| format!("--namespace {n} is not a namespace ID (ns_…)"))
}

/// A `bucket plugin-bindings` verb's `--namespace` and `--bucket-id` (S2.19 slice 15): both required, each the
/// canonical SEAM-02 text only (each goes into the request target as it is, never percent-encoded).
fn pb_scope(
    verb: &str,
    namespace: Option<&str>,
    bucket_id: Option<&str>,
) -> Result<(String, String), String> {
    let (Some(n), Some(b)) = (namespace, bucket_id) else {
        return Err(format!(
            "bucket plugin-bindings {verb} needs --namespace <namespace_id> and --bucket-id <bucket_id>"
        ));
    };
    NamespaceId::parse_text(n)
        .map_err(|_| format!("--namespace {n} is not a namespace ID (ns_…)"))?;
    BucketId::parse_text(b).map_err(|_| format!("--bucket-id {b} is not a bucket ID (bk_…)"))?;
    Ok((n.to_owned(), b.to_owned()))
}

/// A plugin binding ID argument (S2.19 slice 15): the canonical SEAM-02 `bd_…` text only ([`BindingId`]).
fn plugin_binding_id(s: &str) -> Result<String, String> {
    BindingId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a plugin binding ID (bd_…)"))
}

/// The `namespaces.buckets.plugin_bindings.get` path of checked IDs (S2.19 slice 15); the other binding rows extend it.
fn plugin_binding_path(namespace: &str, bucket_id: &str, binding: &str) -> String {
    format!("/v1/namespaces/{namespace}/buckets/{bucket_id}/plugin-bindings/{binding}")
}

/// The built-in namespace roles `namespace role-bindings grant` may name (SEAM-14 §3.9; CP-023's create body).
pub(crate) const NS_ROLES: [&str; 2] = ["namespace.admin", "namespace.key-admin"];

/// The cluster's storage membership (S2.19 slice 13; the `system.membership.*` rows' base path).
const MEMBERSHIP_PATH: &str = "/v1/system/membership";
/// The cluster's ingress groups (S2.19 slice 13; the `system.ingress_groups.*` rows' base path).
const INGRESS_GROUPS_PATH: &str = "/v1/system/ingress-groups";
/// The system role bindings (S2.19 slice 13; `system.role_bindings.create`).
const SYSTEM_ROLE_BINDINGS_PATH: &str = "/v1/system/role-bindings";

/// The built-in system roles `system role-bindings grant` may name (SEAM-14 §3.9 rows 1 and 3; the
/// `SystemRoleBindingCreate` schema's `role` enum, which CP-023 reads).
pub(crate) const SYSTEM_ROLES: [&str; 2] = ["system.super-admin", "system.infrastructure-admin"];

/// An `--if-match` revision that may be 0 (S2.19 slice 13: a membership declare before the record exists, an ingress
/// group apply that creates): `0`, or a [`revision_arg`]. Sent by [`etag_or_r0`].
fn revision_or_zero_arg(g: &str) -> Result<u64, String> {
    if g == "0" {
        return Ok(0);
    }
    revision_arg(g)
        .map_err(|_| format!("--if-match {g} is not a revision (0, or a decimal of at least 1)"))
}

/// The entity tag a [`revision_or_zero_arg`] is sent as: `"r0"` for 0 (the agent's create form on the declare and the
/// ingress group rows), otherwise the revision's ETag `"r<n>"`.
fn etag_or_r0(n: u64) -> String {
    std::num::NonZeroU64::new(n).map_or_else(
        || "\"r0\"".to_owned(),
        |n| nv_stx_mgmt_api::meta::Revision::new(n).etag(),
    )
}

/// An ingress group ID argument (S2.19 slice 13): the canonical SEAM-02 `ig_…` text only, so it can never reshape the
/// path.
fn ingress_group_id(s: &str) -> Result<String, String> {
    IngressGroupId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not an ingress group ID (ig_…)"))
}

/// `--frontend` (S2.19 slice 13): a SEAM-12 Token, 1-32 bytes of `[a-z0-9_-]` starting with a letter (the
/// `frontend` query's pattern `^[a-z][a-z0-9_-]{0,31}$`), so it goes into the query as it is.
fn frontend_token(t: &str) -> Result<String, String> {
    let ok = (1..=32).contains(&t.len())
        && t.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && t.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    ok.then(|| t.to_owned()).ok_or_else(|| {
        format!(
            "--frontend {t} is not a frontend token (1-32 of [a-z0-9_-], starting with a letter)"
        )
    })
}

/// `--not-after` (S2.19 slice 13): SEAM-17 §3.4's RFC 3339 UTC form with milliseconds, as CP-023 reads it
/// (`Rfc3339Millis::parse`, then Unix nanoseconds in a u64: not before 1970, and not past what that holds).
fn not_after_arg(t: &str) -> Result<String, String> {
    nv_stx_mgmt_api::meta::Rfc3339Millis::parse(t)
        .ok()
        .and_then(|v| v.to_unix_millis())
        .and_then(|ms| ms.checked_mul(1_000_000))
        .map(|_| t.to_owned())
        .ok_or_else(|| {
            format!("--not-after {t} is not an RFC 3339 UTC time with milliseconds (2026-12-31T00:00:00.000Z)")
        })
}

/// `system.time_policy.get` and `.update`'s path (S2.19 slice 16).
pub(crate) const TIME_POLICY_PATH: &str = "/v1/system/time-policy";

/// `namespaces.buckets.integrity.get` and `.update`'s path (S2.19 slice 16), for checked `ns_…` and `bk_…` texts.
fn bucket_integrity_path(namespace: &str, bucket_id: &str) -> String {
    format!("/v1/namespaces/{namespace}/buckets/{bucket_id}/integrity")
}

/// `namespaces.buckets.ownership.transfer`'s path (S2.19, the S4.19 gap), for checked `ns_…` and `bk_…` texts.
fn bucket_ownership_path(namespace: &str, bucket_id: &str) -> String {
    format!("/v1/namespaces/{namespace}/buckets/{bucket_id}/ownership")
}

/// `namespaces.backup_policies.create`'s path (S2.19 slice 16), the prefix of the get and verify paths, for a checked
/// `ns_…` text.
fn backup_policies_path(namespace: &str) -> String {
    format!("/v1/namespaces/{namespace}/backup-policies")
}

/// `namespaces.backups.create`'s path (S2.19 slice C17), the prefix of the get path, for a checked `ns_…` text.
fn backups_path(namespace: &str) -> String {
    format!("/v1/namespaces/{namespace}/backups")
}

/// `tenants.plugin_installations.create` and `.list`'s path (S2.19 slice C17), the prefix of the get path, for a
/// checked `tn_…` text.
fn tenant_installations_path(tenant: &str) -> String {
    format!("/v1/tenants/{tenant}/plugin-installations")
}

/// A `ck_…` argument (S2.19 slice C17): the canonical SEAM-02 text only, so no value can reshape the path.
fn checkpoint_id(s: &str) -> Result<String, String> {
    CheckpointId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a backup checkpoint ID (ck_…)"))
}

/// A `tenant plugin-installations` verb's `--tenant` (S2.19 slice C17): required, the canonical `tn_…` text only.
fn tenant_arg(verb: &str, v: Option<&str>) -> Result<String, String> {
    let t =
        v.ok_or_else(|| format!("tenant plugin-installations {verb} needs --tenant <tenant_id>"))?;
    TenantId::parse_text(t)
        .map(|_| t.to_owned())
        .map_err(|_| format!("--tenant {t} is not a tenant ID (tn_…)"))
}

/// The most hooks `TenantInstallationCreate.allowed_hooks` takes (its schema's `maxItems`).
pub(crate) const MAX_ALLOWED_HOOKS: usize = 26;

/// `--hooks` (S2.19 slice C17): `TenantInstallationCreate.allowed_hooks`, a comma-separated list of 1 to
/// [`MAX_ALLOWED_HOOKS`] distinct names, each of the schema's form `^[a-z]+(\.[a-z-]+)+$`; which hooks are
/// subscribable is the server's to judge.
fn hooks_arg(v: &str) -> Result<Vec<String>, String> {
    let well_formed = |h: &str| {
        let mut parts = h.split('.');
        let head = parts.next().unwrap_or("");
        let rest: Vec<&str> = parts.collect();
        !head.is_empty()
            && head.bytes().all(|b| b.is_ascii_lowercase())
            && !rest.is_empty()
            && rest
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
    };
    let hooks: Vec<String> = v.split(',').map(str::to_owned).collect();
    if let Some(bad) = hooks.iter().find(|h| !well_formed(h)) {
        return Err(format!(
            "--hooks: {bad:?} is not a hook name (lowercase words joined by dots, as put.admit)"
        ));
    }
    if hooks.len() > MAX_ALLOWED_HOOKS {
        return Err(format!(
            "--hooks names {} hooks; at most {MAX_ALLOWED_HOOKS}",
            hooks.len()
        ));
    }
    let distinct: std::collections::BTreeSet<&str> = hooks.iter().map(String::as_str).collect();
    if distinct.len() != hooks.len() {
        return Err("--hooks names a hook twice".to_owned());
    }
    Ok(hooks)
}

/// The time policy's `--if-match` (S2.19 slice 16): `0` (no policy yet: the agent's `is_system_write_row` takes `"r0"`
/// on this row) or a generation in SEAM-02's text form; sent as `"r<n>"`.
fn time_policy_generation(g: &str) -> Result<u64, String> {
    if g == "0" {
        return Ok(0);
    }
    revision_arg(g).map_err(|_| {
        format!("--if-match {g} is not a time policy generation (0 for no policy, or a decimal, at least 1)")
    })
}

/// `bucket integrity show|set`'s and `bucket ownership transfer`'s `--namespace` and `--bucket-id` (S2.19 slice 16):
/// both required, each the canonical SEAM-02 text only.
fn integrity_ids(
    verb: &str,
    namespace: Option<&str>,
    bucket_id: Option<&str>,
) -> Result<(String, String), String> {
    let (Some(n), Some(b)) = (namespace, bucket_id) else {
        return Err(format!(
            "bucket {verb} needs --namespace <namespace_id> and --bucket-id <bucket_id>"
        ));
    };
    NamespaceId::parse_text(n)
        .map_err(|_| format!("--namespace {n} is not a namespace ID (ns_…)"))?;
    BucketId::parse_text(b).map_err(|_| format!("--bucket-id {b} is not a bucket ID (bk_…)"))?;
    Ok((n.to_owned(), b.to_owned()))
}

/// A `bp_…` argument (S2.19 slice 16): the canonical SEAM-02 text only, so no value can reshape the path.
fn backup_policy_id(s: &str) -> Result<String, String> {
    BackupPolicyId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a backup policy ID (bp_…)"))
}

/// `namespaces.keys.list`'s path (S2.19 slice C18), the prefix of the get path, for a checked `ns_…` text.
fn keys_path(namespace: &str) -> String {
    format!("/v1/namespaces/{namespace}/keys")
}

/// `tenants.users.create`'s path (S2.19 slice C18) for a checked `tn_…` text.
fn users_path(tenant: &str) -> String {
    format!("/v1/tenants/{tenant}/users")
}

/// `namespaces.observability.racks.sessions.create`'s path (S2.19 slice C18) for a checked `ns_…` text.
fn racks_sessions_path(namespace: &str) -> String {
    format!("/v1/namespaces/{namespace}/observability/racks/sessions")
}

/// A `ky_…` argument (S2.19 slice C18): the canonical SEAM-02 `KeyId` text only, so no value can reshape the path.
fn key_id_arg(s: &str) -> Result<String, String> {
    nv_stx_types::id::KeyId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a key ID (ky_…)"))
}

/// `KeyRevoke.reason`'s seven words (S2.19; the schema's enum, SEAM-22 §3.11 codes 1..7). Billing and licensing are no
/// reason to revoke (INV-KMS-21) and have no word here.
pub(crate) const KEY_REVOCATION_REASONS: [&str; 7] = [
    "security_incident",
    "key_compromised",
    "admission_revoked",
    "namespace_suspended",
    "member_removed",
    "policy_change",
    "operator_request",
];

/// `namespace keys revoke`'s `--reason` (S2.19): required, one of [`KEY_REVOCATION_REASONS`].
fn key_revocation_reason(v: Option<&str>) -> Result<&'static str, String> {
    let r = v.ok_or("namespace keys revoke needs --reason <reason>")?;
    KEY_REVOCATION_REASONS
        .iter()
        .copied()
        .find(|w| *w == r)
        .ok_or_else(|| {
            format!(
                "--reason {r} is not a key revocation reason (one of {})",
                KEY_REVOCATION_REASONS.join(", ")
            )
        })
}

/// `namespace keys revoke`'s `--key-version` (S2.19): required, a decimal u64 of at least 1 with no leading zero (the
/// schema's pattern), so the revoked version is always the one the caller named.
fn key_version_arg(v: Option<&str>) -> Result<u64, String> {
    let n = v.ok_or("namespace keys revoke needs --key-version <n>: the version to revoke")?;
    n.parse::<u64>()
        .ok()
        .filter(|x| *x >= 1 && n.bytes().all(|b| b.is_ascii_digit()) && !n.starts_with('0'))
        .ok_or_else(|| format!("--key-version {n} is not a key version (a decimal, at least 1)"))
}

/// `namespace keys rotate|revoke`'s `--idempotency-key` (S2.19): required, never generated. The agent derives the KMS
/// request ID from it, so only the caller's own key lets a rerun after a lost answer replay the first change instead
/// of making a second one.
fn key_change_key<'k>(verb: &str, key: Option<&'k str>) -> Result<&'k str, String> {
    key.ok_or_else(|| {
        format!(
            "namespace keys {verb} needs --idempotency-key <key>: the key is never generated for a key change, so \
             a rerun with the same key replays the first answer instead of changing the key again"
        )
    })
}

/// An `xp_…` argument (S2.19): the canonical SEAM-02 `ExportId` text only, so no value can reshape the path.
fn export_id_arg(s: &str) -> Result<String, String> {
    nv_stx_types::id::ExportId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not an export ID (xp_…)"))
}

/// `--publisher` (S2.19 slice C18): `RacksSessionCreate.publisher_id`, 32 lowercase hex (the schema's pattern).
fn publisher_arg(p: &str) -> Result<String, String> {
    (p.len() == 32 && p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| p.to_owned())
        .ok_or_else(|| format!("--publisher {p} is not a publisher ID (32 lowercase hex digits)"))
}

/// The largest `TenantUserCreate` the user create takes (S2.19 slice C18; held equal to its row).
pub(crate) const USER_CREATE_MAX_BYTES: usize = 1024;
/// The largest `RacksSessionCreate` the racks session create takes (S2.19 slice C18; held equal to its row).
pub(crate) const RACKS_SESSION_MAX_BYTES: usize = 1024;

/// The `user create` body (S2.19 slice C18): `TenantUserCreate`, the namespace the user joins and
/// `initial_s3_credential` true (the only value the route takes). No secret travels in it. `None` when it does not
/// encode or is over [`USER_CREATE_MAX_BYTES`] (a canonical `ns_…` text always fits).
pub(crate) fn user_create_body(namespace: &str) -> Option<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({
        "namespace_id": namespace,
        "initial_s3_credential": true,
    }))
    .ok()
    .filter(|b| b.len() <= USER_CREATE_MAX_BYTES)
}

/// The `racks sessions create` body (S2.19 slice C18): `RacksSessionCreate` with `client_kind` native (browser is the
/// route's 501 until an origin allowlist exists), the publisher when given, and no shards (non-empty is 501). `None`
/// when it does not encode or is over [`RACKS_SESSION_MAX_BYTES`].
pub(crate) fn racks_session_body(publisher: Option<&str>) -> Option<Vec<u8>> {
    let mut m = serde_json::Map::new();
    m.insert("client_kind".to_owned(), "native".into());
    if let Some(p) = publisher {
        m.insert("publisher_id".to_owned(), p.into());
    }
    serde_json::to_vec(&serde_json::Value::Object(m))
        .ok()
        .filter(|b| b.len() <= RACKS_SESSION_MAX_BYTES)
}

/// Reserves `path` for the secret an answer will carry (S2.19 slice C18), before the request is sent
/// ([`crate::secrets::SecretOut`]: a new 0600 file, `O_CREAT|O_EXCL`, removed again unless written).
fn reserve_secret_out(flag: &str, path: &Path) -> Result<crate::secrets::SecretOut, String> {
    crate::secrets::SecretOut::create(path).map_err(|_| {
        format!(
            "{flag} {}: cannot create a new file (an existing path is refused); nothing was sent",
            path.display()
        )
    })
}

/// `tenants.create`'s path (S2.19 slice C19).
pub(crate) const TENANTS_PATH: &str = "/v1/tenants";

/// `namespaces.restores.create`'s path (S2.19 slice C19), the prefix of the get and abort paths, for a checked `ns_…`
/// text.
fn restores_path(namespace: &str) -> String {
    format!("/v1/namespaces/{namespace}/restores")
}

/// A `rd_…` argument (S2.19 slice C19): the canonical SEAM-02 `RestoreId` text only, so no value can reshape the path.
fn restore_id_arg(s: &str) -> Result<String, String> {
    nv_stx_types::id::RestoreId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a restore ID (rd_…)"))
}

/// `tenant create`'s name (S2.19 slice C19): a SEAM-02 §3.3 tenant name exactly as given (lowercase, never folded:
/// an uppercase name is refused, as CP-023 refuses it).
fn tenant_name_arg(s: &str) -> Result<String, String> {
    nv_stx_types::name::TenantName::parse(s)
        .ok()
        .filter(|n| n.as_str() == s)
        .map(|_| s.to_owned())
        .ok_or_else(|| {
            format!(
                "{s:?} is not a tenant name (1-63 of [a-z0-9-], starting and ending with a letter or digit)"
            )
        })
}

/// `RestoreCreate.target_mode`'s two words (S2.19 slice C19; the schema's enum).
pub(crate) const RESTORE_TARGET_MODES: [&str; 2] = ["replace", "rollback"];

/// `namespace restores create`'s `--target-mode` (S2.19 slice C19): required, one of [`RESTORE_TARGET_MODES`].
fn target_mode_arg(v: Option<&str>) -> Result<&'static str, String> {
    let m = v.ok_or("namespace restores create needs --target-mode replace|rollback")?;
    RESTORE_TARGET_MODES
        .into_iter()
        .find(|w| *w == m)
        .ok_or_else(|| format!("--target-mode {m} is not replace or rollback"))
}

/// `namespace restores create`'s `--seq` (S2.19 slice C19): the selector's checkpoint sequence, a decimal u64 of at
/// least 1 with no leading zero (the schema's `^[1-9][0-9]{0,19}$`).
fn restore_seq_arg(v: &str) -> Result<u64, String> {
    seq_arg(v).and_then(|n| {
        (n >= 1)
            .then_some(n)
            .ok_or_else(|| format!("--seq {v}: a restored checkpoint's sequence is at least 1"))
    })
}

/// The longest field ID the options query takes (SEAM-17 §3.16.7, `nv_stx_extension`'s `MAX_FIELD_ID_BYTES`).
pub(crate) const FIELD_ID_MAX_BYTES: usize = 128;
/// The longest `PluginBindingConfigOptionsQuery.search`, in characters (its schema's `maxLength`).
pub(crate) const OPTIONS_SEARCH_MAX_CHARS: usize = 128;
/// The longest `PluginBindingConfigOptionsQuery.cursor`, in bytes (its schema's `maxLength`).
pub(crate) const OPTIONS_CURSOR_MAX_BYTES: usize = 512;
/// The largest `PluginBindingConfigOptionsQuery.page_size` (its schema's `maximum`).
pub(crate) const OPTIONS_PAGE_MAX: u16 = 200;

/// `--field` (S2.19 slice C19): the `{field_id}` path segment, 1 to [`FIELD_ID_MAX_BYTES`] of `[A-Za-z0-9._-]`
/// starting with a letter or digit, so it is never percent-encoded and cannot reshape the path (`.`, `..`, `/`, `?`
/// and `%` never reach it). The descriptor profile's field IDs (`^[a-z][a-z0-9_.]{0,63}$`) all fit; whether the field
/// has an options callback is the server's to judge.
fn field_id_arg(v: &str) -> Result<String, String> {
    let ok = (1..=FIELD_ID_MAX_BYTES).contains(&v.len())
        && v.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    ok.then(|| v.to_owned()).ok_or_else(|| {
        format!(
            "--field {v:?} is not a field ID (1-{FIELD_ID_MAX_BYTES} of [A-Za-z0-9._-], starting with a letter or \
             digit)"
        )
    })
}

/// `--search` (S2.19 slice C19): at most [`OPTIONS_SEARCH_MAX_CHARS`] characters, no control character.
fn options_search_arg(v: &str) -> Result<String, String> {
    (v.chars().count() <= OPTIONS_SEARCH_MAX_CHARS && !v.chars().any(char::is_control))
        .then(|| v.to_owned())
        .ok_or_else(|| {
            format!(
                "--search is longer than {OPTIONS_SEARCH_MAX_CHARS} characters or holds a control character"
            )
        })
}

/// The options query's `--cursor` (S2.19 slice C19): the schema's 1 to [`OPTIONS_CURSOR_MAX_BYTES`] printable ASCII
/// bytes, sent inside the JSON body (never in the target).
fn options_cursor_arg(v: &str) -> Result<String, String> {
    ((1..=OPTIONS_CURSOR_MAX_BYTES).contains(&v.len())
        && v.bytes().all(|b| (b' '..=b'~').contains(&b)))
    .then(|| v.to_owned())
    .ok_or_else(|| "--cursor is not a next_cursor an options page answered".to_owned())
}

/// The options query's `--page-size` (S2.19 slice C19): a decimal `1..=`[`OPTIONS_PAGE_MAX`], sent as a JSON integer.
fn options_page_size_arg(v: &str) -> Result<u16, String> {
    v.parse::<u16>()
        .ok()
        .filter(|n| v.bytes().all(|b| b.is_ascii_digit()) && (1..=OPTIONS_PAGE_MAX).contains(n))
        .ok_or_else(|| format!("--page-size {v} is not a decimal in 1..={OPTIONS_PAGE_MAX}"))
}

/// The largest `TenantCreate` the tenant create takes (S2.19 slice C19; held equal to its row).
pub(crate) const TENANT_CREATE_MAX_BYTES: usize = 1024;
/// The largest `RestoreCreate` the restore create takes (S2.19 slice C19; held equal to its row).
pub(crate) const RESTORE_CREATE_MAX_BYTES: usize = 1024;
/// The largest `PluginBindingConfigOptionsQuery` the options query takes (S2.19 slice C19; held equal to its row).
pub(crate) const CONFIG_OPTIONS_MAX_BYTES: usize = 32768;

/// The `tenant create` body (S2.19 slice C19): `TenantCreate`, `{"name": "<tenant name>"}` and nothing else (the IDs
/// are the storage kernel's, never the client's). `None` when it does not encode or is over
/// [`TENANT_CREATE_MAX_BYTES`] (a 63-byte name always fits).
pub(crate) fn tenant_create_body(name: &str) -> Option<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({ "name": name }))
        .ok()
        .filter(|b| b.len() <= TENANT_CREATE_MAX_BYTES)
}

/// The largest `TenantNamespaceCreate` the namespace create takes (S2.19 tenant verbs; held equal to its row).
pub(crate) const NAMESPACE_CREATE_MAX_BYTES: usize = 1024;
/// The largest `TenantUserS3CredentialCreate` or `TenantUserS3CredentialRevoke` a tenant user's key add or revoke
/// takes (S2.19 tenant verbs; held equal to both rows).
pub(crate) const CREDENTIAL_MAX_BYTES: usize = 1024;

/// The `namespace create` body (S2.19 tenant verbs): `TenantNamespaceCreate`, `{"name": "<namespace name>"}` and
/// nothing else (CP-023 refuses a tenant in the body, even the path's, and the ID is the storage kernel's). `None` when
/// it does not encode or is over [`NAMESPACE_CREATE_MAX_BYTES`] (a 63-byte name always fits).
pub(crate) fn namespace_create_body(name: &str) -> Option<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({ "name": name }))
        .ok()
        .filter(|b| b.len() <= NAMESPACE_CREATE_MAX_BYTES)
}

/// The `user s3-credentials create|revoke` body (S2.19 tenant verbs): `TenantUserS3CredentialCreate` and
/// `TenantUserS3CredentialRevoke` are both `{"namespace_id": "<ns_…>"}` and nothing else (CP-023 answers any other
/// field 400). No secret travels in it. `None` when it does not encode or is over [`CREDENTIAL_MAX_BYTES`].
pub(crate) fn credential_body(namespace: &str) -> Option<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({ "namespace_id": namespace }))
        .ok()
        .filter(|b| b.len() <= CREDENTIAL_MAX_BYTES)
}

/// `tenants.namespaces.create`'s path (S2.19 tenant verbs), for a checked `tn_…` text.
fn tenant_namespaces_path(tenant: &str) -> String {
    format!("/v1/tenants/{tenant}/namespaces")
}

/// `tenants.users.s3_credentials.create`'s path (S2.19 tenant verbs), the prefix of the revoke's, for checked `tn_…`
/// and `pr_…` texts.
fn user_credentials_path(tenant: &str, user: &str) -> String {
    format!("{}/{user}/s3-credentials", users_path(tenant))
}

/// `namespace create`'s name (S2.19 tenant verbs): a SEAM-02 §3.3 namespace name exactly as given (lowercase, never
/// folded: an uppercase name is refused, as CP-023 refuses it).
fn namespace_name_arg(s: &str) -> Result<String, String> {
    nv_stx_types::name::NamespaceName::parse(s)
        .ok()
        .filter(|n| n.as_str() == s)
        .map(|_| s.to_owned())
        .ok_or_else(|| {
            format!(
                "{s:?} is not a namespace name (1-63 of [a-z0-9-], starting and ending with a letter or digit)"
            )
        })
}

/// A `cr_…` argument (S2.19 tenant verbs): the canonical SEAM-02 `CredentialId` text only, so no value can reshape the
/// path.
fn credential_id_arg(s: &str) -> Result<String, String> {
    nv_stx_types::id::CredentialId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a credential ID (cr_…)"))
}

/// `user s3-credentials create|revoke`'s `--tenant`, `--user` and `--namespace` (S2.19 tenant verbs): all three
/// required, each the canonical SEAM-02 text only.
fn credential_scope(
    verb: &str,
    tenant: Option<&str>,
    user: Option<&str>,
    namespace: Option<&str>,
) -> Result<(String, String, String), String> {
    let (Some(t), Some(u), Some(n)) = (tenant, user, namespace) else {
        return Err(format!(
            "user s3-credentials {verb} needs --tenant <tenant_id>, --user <principal_id> and --namespace \
             <namespace_id>"
        ));
    };
    TenantId::parse_text(t).map_err(|_| format!("--tenant {t} is not a tenant ID (tn_…)"))?;
    let u = principal_id(u).map_err(|e| format!("--user {e}"))?;
    NamespaceId::parse_text(n)
        .map_err(|_| format!("--namespace {n} is not a namespace ID (ns_…)"))?;
    Ok((t.to_owned(), u, n.to_owned()))
}

/// The `namespace restores create` body (S2.19 slice C19): `RestoreCreate` with the policy, the selector (`{"latest":
/// {}}` without `--seq`, `{"seq": "<n>"}` with it), the target mode, scope `namespace` (the only scope served) and the
/// trust anchor; `allow_unsealed` is never sent (true is not served). `None` when it does not encode or is over
/// [`RESTORE_CREATE_MAX_BYTES`].
pub(crate) fn restore_create_body(
    policy: &str,
    seq: Option<u64>,
    target_mode: &str,
    trust_anchor: &str,
) -> Option<Vec<u8>> {
    let selector = match seq {
        Some(n) => serde_json::json!({ "seq": n.to_string() }),
        None => serde_json::json!({ "latest": {} }),
    };
    serde_json::to_vec(&serde_json::json!({
        "policy_id": policy,
        "selector": selector,
        "target_mode": target_mode,
        "scope": "namespace",
        "trust_anchor": trust_anchor,
    }))
    .ok()
    .filter(|b| b.len() <= RESTORE_CREATE_MAX_BYTES)
}

/// The `bucket plugin-bindings config options` body (S2.19 slice C19): `PluginBindingConfigOptionsQuery` with only the
/// members given (`{}` when none); no `draft` (the admitted descriptor profile declares no callback dependency, so the
/// server sends none on). `None` when it does not encode or is over [`CONFIG_OPTIONS_MAX_BYTES`].
pub(crate) fn config_options_body(
    search: Option<&str>,
    cursor: Option<&str>,
    page_size: Option<u16>,
) -> Option<Vec<u8>> {
    let mut m = serde_json::Map::new();
    if let Some(s) = search {
        m.insert("search".to_owned(), s.into());
    }
    if let Some(c) = cursor {
        m.insert("cursor".to_owned(), c.into());
    }
    if let Some(n) = page_size {
        m.insert("page_size".to_owned(), n.into());
    }
    serde_json::to_vec(&serde_json::Value::Object(m))
        .ok()
        .filter(|b| b.len() <= CONFIG_OPTIONS_MAX_BYTES)
}

/// The length of `BackupPolicyVerify.trust_anchor`: the base64 of a P-256 SubjectPublicKeyInfo's 91 DER bytes.
pub(crate) const TRUST_ANCHOR_LEN: usize = 124;

/// `--trust-anchor` (S2.19 slice 16): `BackupPolicyVerify.trust_anchor`'s form, `^[A-Za-z0-9+/]{122}==$`; the server
/// judges the key itself.
fn trust_anchor_arg(a: &str) -> Result<String, String> {
    let ok = a.len() == TRUST_ANCHOR_LEN
        && a.ends_with("==")
        && a.bytes()
            .take(TRUST_ANCHOR_LEN - 2)
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    ok.then(|| a.to_owned()).ok_or_else(|| {
        "--trust-anchor is not a P-256 public key's base64 DER SubjectPublicKeyInfo (124 characters of \
         [A-Za-z0-9+/], ending ==)"
            .to_owned()
    })
}

/// `--seq` (S2.19 slice 16): `BackupPolicyVerify.seq`, a u64 in decimal with no leading zero (`0` itself allowed).
fn seq_arg(v: &str) -> Result<u64, String> {
    v.parse::<u64>()
        .ok()
        .filter(|_| v.bytes().all(|b| b.is_ascii_digit()) && (v == "0" || !v.starts_with('0')))
        .ok_or_else(|| format!("--seq {v} is not a checkpoint sequence (a decimal u64)"))
}

/// A removal's `--teardown` or a revoke's `--mode` (S2.19 slice 9): `drain` (the default when absent) or `cancel`,
/// the node's own words ([`nv_stx_mgmt_api::installation::REVOKE_MODES`]); anything else is refused before sending.
fn teardown_word(flag: &str, v: Option<&str>) -> Result<&'static str, String> {
    match v {
        None => Ok(TEARDOWN_DRAIN),
        Some(w) => nv_stx_mgmt_api::installation::REVOKE_MODES
            .into_iter()
            .find(|m| *m == w)
            .ok_or_else(|| format!("{flag} {w} is not drain or cancel")),
    }
}

/// An upload ID argument: the canonical SEAM-02 `pu_…` text only.
fn upload_id(s: &str) -> Result<String, String> {
    PackageUploadId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not an upload ID (pu_…)"))
}

/// What a selected profile supplies (S7-R2): each value is used only when its flag is absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Fallback {
    /// The profile's `endpoint`.
    pub(crate) endpoint: Option<String>,
    /// The profile's `ca_file`.
    pub(crate) ca_file: Option<PathBuf>,
    /// The profile's token file in the state directory (S7-R3).
    pub(crate) token_file: Option<PathBuf>,
    /// The profile's `output`.
    pub(crate) output: Option<Output>,
    /// The profile's `ssm_helper` (S2.19 slice 2): every `--<secret>-ssm` is refused without it.
    pub(crate) ssm_helper: Option<PathBuf>,
}

/// The connection options every remote verb takes besides its row's own (S2.19 slice 1b): a profile gives each of
/// them when the flag does not.
const CONNECTION_OPTIONS: &[(&str, lex::Shape)] = &[
    ("--endpoint", lex::Shape::Value { repeat: false }),
    ("--ca-file", lex::Shape::Value { repeat: false }),
    ("--token-file", lex::Shape::Value { repeat: false }),
    // S2.19 slice 2: the session token's SSM source
    ("--token-ssm", lex::Shape::Value { repeat: false }),
    ("--output", lex::Shape::Value { repeat: false }),
];

/// The refusal of an argument that would put a secret on the command line, checked before any grammar lookup.
fn refused_option(a: &str) -> Option<String> {
    // SEAM-17 INV-MGT-37: no flag carries a secret, and a refused option never echoes its value
    if a == "--password" || a.starts_with("--password=") || a.starts_with("--password-file=") {
        return Some(login::PASSWORD_ARGUMENT.to_owned());
    }
    // SEAM-17 INV-MGT-37: an officer share only ever comes from a descriptor (per SEAM-22 INV-KMS-13)
    if matches!(a, "--share" | "--share-file")
        || a.starts_with("--share=")
        || a.starts_with("--share-file=")
    {
        return Some(unseal::SHARE_ARGUMENT.to_owned());
    }
    if matches!(a, "--key" | "--private-key")
        || a.starts_with("--key=")
        || a.starts_with("--private-key=")
        || a.starts_with("--key-file=")
    {
        return Some(login::KEY_FILE_ARGUMENT.to_owned());
    }
    None
}

/// Parses argv (without the program name) with no profile: explicit flags only.
///
/// # Errors
/// A usage message.
#[cfg(test)]
pub(crate) fn parse_argv(argv: &[&str]) -> Result<Remote, String> {
    parse_argv_with(argv, &Fallback::default())
}

/// Parses argv (without the program name, `--profile` and `--authority`), taking each value a flag does not give from
/// `fb`.
///
/// # Errors
/// A usage message.
pub(crate) fn parse_argv_with(argv: &[&str], fb: &Fallback) -> Result<Remote, String> {
    // S2.19 slice 1b: the node grammar is the command table's (`commands::lex`), plus the connection options and
    // the secret-bearing spellings refused before any lookup
    let lx = lex::lex(argv, lex::Grammar::node(CONNECTION_OPTIONS), refused_option)?;
    let words = lx.words.clone();
    let endpoint = lx.one("--endpoint");
    let ca_file = lx.one("--ca-file");
    let token_file = lx.one("--token-file");
    let resume = lx.one("--resume");
    let username = lx.one("--username");
    let password_file = lx.one("--password-file");
    let mut password_ssm = lx.one("--password-ssm");
    let subject = lx.one("--subject");
    let mut key_file = lx.one("--key-file");
    // S2.19 slice 2: the key's SSM source, and the session token's instead of `--token-file`
    let mut key_ssm = lx.one("--key-ssm");
    let token_ssm = lx.one("--token-ssm");
    let output_flag = lx.one("--output");
    let file = lx.one("--file");
    // CP-001 / S4.23 T2 (b) P1: `config apply --merge <file>` (the table row declares it for that verb only)
    let merge = lx.one("--merge");
    let if_match = lx.one("--if-match");
    let key = lx.one("--idempotency-key");
    let timestamp = lx.one("--timestamp");
    let node_flag = lx.one("--node");
    // q192 G5 PR2: `node storage-pools adopt`'s mount and filesystem UUID (its table row declares both)
    let adopt_mount = lx.one("--mount");
    let adopt_fs_uuid = lx.one("--fs-uuid");
    let mut page_size = lx.one("--page-size");
    let mut cursor = lx.one("--cursor");
    let min_level = lx.one("--min-level");
    let last_event_id = lx.one("--last-event-id");
    let max_seconds = lx.one("--max-seconds");
    let duration = lx.one("--duration");
    let tenant = lx.one("--tenant");
    let namespace = lx.one("--namespace");
    let bucket = lx.one("--bucket");
    let bucket_id = lx.one("--bucket-id");
    // S3.9 slice 5: `job reprocess`'s object key and version (with --namespace, --bucket-id and --idempotency-key)
    let object_key = lx.one("--object-key");
    let version_id = lx.one("--version-id");
    let user = lx.one("--user");
    let prefix = lx.one("--prefix");
    let login = lx.one("--login");
    let roles = lx.one("--roles");
    let secret_out = lx.one("--secret-out");
    let ticket_out = lx.one("--ticket-out");
    let publisher = lx.one("--publisher");
    let content_type = lx.one("--content-type");
    let size_min = lx.one("--size-min");
    let size_max = lx.one("--size-max");
    let output_file = lx.one("--output-file");
    let instance = lx.one("--instance");
    let expected_generation = lx.one("--expected-generation");
    let url = lx.one("--url");
    let ca_sha256 = lx.one("--ca-sha256");
    let spki_sha256 = lx.one("--spki-sha256");
    let groups = lx.one("--groups");
    let expected_core = lx.one("--expected-core-generation");
    let expected_config = lx.one("--expected-config-generation");
    let expected_epoch = lx.one("--expected-development-epoch");
    let drain_deadline = lx.one("--drain-deadline");
    let share_fd_flag = lx.one("--share-fd");
    let mut su_kind = lx.one("--kind");
    let wait_timeout_s = lx.one("--wait-timeout-s");
    // S4.20 P1b-3c1: `usage metered`'s own options (with --tenant and --namespace)
    let usage_from = lx.one("--from");
    let usage_to = lx.one("--to");
    let usage_meter = lx.one("--meter");
    let usage_after = lx.one("--after");
    let usage_limit = lx.one("--limit");
    let desired = lx.one("--desired");
    let teardown = lx.one("--teardown");
    let reason = lx.one("--reason");
    let revoke_mode = lx.one("--mode");
    let ns_principal = lx.one("--principal");
    let ns_role = lx.one("--role");
    let not_after = lx.one("--not-after");
    let frontend = lx.one("--frontend");
    let verify_seq = lx.one("--seq");
    let trust_anchor = lx.one("--trust-anchor");
    let hooks_flag = lx.one("--hooks");
    let backup_policy = lx.one("--policy");
    // S2.19 (the S4.19 gap): `bucket ownership transfer`'s new owner
    let new_owner = lx.one("--new-owner");
    // S2.19: `namespace keys revoke`'s version (its --reason is the shared option above)
    let key_version = lx.one("--key-version");
    // S2.19 slice C19: `namespace restores create`'s target mode, `bucket plugin-bindings config options`' field and
    // search text
    let target_mode = lx.one("--target-mode");
    let field = lx.one("--field");
    let search = lx.one("--search");
    let facets = lx
        .all("--facet")
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let count_value = lx.one("--count");
    let count = lx.on("--count");
    let wait_flag = lx.one("--wait");
    let password_prompt = lx.on("--password-prompt");
    let retry = lx.on("--retry");
    let dry_run = lx.on("--dry-run");
    let installing = matches!(words.as_slice(), ["plugins", "install", _]);
    if !installing && (instance, expected_generation) != (None, None) {
        return Err(
            "--instance and --expected-generation belong to `plugins install` only".to_owned(),
        );
    }
    // S2.19 slice 9: each installation verb's own options belong to it only
    let set_state = matches!(
        words.as_slice(),
        ["plugins", "installations", "set-state", _]
    );
    if !set_state && desired.is_some() {
        return Err("--desired belongs to `plugins installations set-state` only".to_owned());
    }
    // q192 G5 PR2: the adopt verb's own options belong to it only
    let pool_adopt = matches!(words.as_slice(), ["node", "storage-pools", "adopt"]);
    if !pool_adopt && (adopt_mount, adopt_fs_uuid) != (None, None) {
        return Err("--mount and --fs-uuid belong to `node storage-pools adopt` only (among the remote verbs; \
                    `development explain|traces` take their own --mount)"
            .to_owned());
    }
    // S2.19 slice 15: `bucket plugin-bindings disable` takes --teardown too (the PluginBindingDisable body's word)
    let pb_disable = matches!(
        words.as_slice(),
        ["bucket", "plugin-bindings", "disable", _]
    );
    if teardown.is_some()
        && !pb_disable
        && !matches!(words.as_slice(), ["plugins", "installations", "remove", _])
    {
        return Err(
            "--teardown belongs to `plugins installations remove` and `bucket plugin-bindings disable` only"
                .to_owned(),
        );
    }
    // S2.19: the key rotate and revoke take the caller's key; revoke takes --key-version and --reason too
    let key_rotate = matches!(words.as_slice(), ["namespace", "keys", "rotate", _]);
    let key_revoke = matches!(words.as_slice(), ["namespace", "keys", "revoke", _]);
    let plugin_revoke = matches!(words.as_slice(), ["plugins", "installations", "revoke", _]);
    if (reason.is_some() && !plugin_revoke && !key_revoke)
        || (revoke_mode.is_some() && !plugin_revoke)
    {
        return Err(
            "--reason belongs to `plugins installations revoke` and `namespace keys revoke` only, --mode to \
             `plugins installations revoke` only"
                .to_owned(),
        );
    }
    if key_version.is_some() && !key_revoke {
        return Err("--key-version belongs to `namespace keys revoke` only".to_owned());
    }
    // S2.19 slice 11: the cluster namespace verbs' own options belong to them only
    let ns_profile_set = matches!(words.as_slice(), ["namespace", "security-profile", "set"]);
    let ns_grant = matches!(words.as_slice(), ["namespace", "role-bindings", "grant"]);
    let ns_keyed = ns_profile_set
        || ns_grant
        || matches!(
            words.as_slice(),
            ["namespace", "role-bindings", "revoke", _]
        );
    // S2.19 slice 13: the cluster system verbs' own options belong to them only
    let sys_grant = matches!(words.as_slice(), ["system", "role-bindings", "grant"]);
    let ig_apply = matches!(words.as_slice(), ["system", "ingress-groups", "apply", _]);
    let membership_write = matches!(
        words.as_slice(),
        ["system", "membership", "declare" | "drain" | "remove", _]
    );
    let sys_keyed = sys_grant || ig_apply || membership_write;
    if (ns_principal, ns_role) != (None, None) && !ns_grant && !sys_grant {
        return Err(
            "--principal and --role belong to `namespace role-bindings grant` and `system role-bindings grant` only"
                .to_owned(),
        );
    }
    if not_after.is_some() && !sys_grant {
        return Err("--not-after belongs to `system role-bindings grant` only".to_owned());
    }
    if frontend.is_some()
        && !matches!(
            words.as_slice(),
            ["system", "ingress-groups", "frontend-config", _]
        )
    {
        return Err(
            "--frontend belongs to `system ingress-groups frontend-config` only".to_owned(),
        );
    }
    // S2.19 slice 15: the plugin binding writes; create and config set take --file, config set --if-match
    let pb_create = matches!(words.as_slice(), ["bucket", "plugin-bindings", "create"]);
    let pb_config_set = matches!(
        words.as_slice(),
        ["bucket", "plugin-bindings", "config", "set", _]
    );
    let pb_keyed = pb_create
        || pb_config_set
        || pb_disable
        || matches!(words.as_slice(), ["bucket", "plugin-bindings", "enable", _]);
    // S2.19 slice 14: `tenant|namespace|user limits set` take --file, --if-match and the key
    let limits_set = matches!(
        words.as_slice(),
        ["tenant" | "namespace" | "user", "limits", "set"]
    );
    // S2.19 slice 16: the time policy, bucket integrity and backup policy writes; the two revisioned ones take
    // --if-match, all three take --file and the key; verify alone takes --seq and --trust-anchor
    let revisioned_set = matches!(
        words.as_slice(),
        ["system", "time-policy", "set"] | ["bucket", "integrity", "set"]
    );
    let s16_file =
        revisioned_set || matches!(words.as_slice(), ["namespace", "backup-policies", "create"]);
    let s16_verify = matches!(
        words.as_slice(),
        ["namespace", "backup-policies", "verify", _]
    );
    // S2.19 slice C19: the restore create takes them too (its selector's sequence and the operator's anchor)
    let restore_create = matches!(words.as_slice(), ["namespace", "restores", "create", _]);
    if (verify_seq, trust_anchor) != (None, None) && !s16_verify && !restore_create {
        return Err(
            "--seq and --trust-anchor belong to `namespace backup-policies verify` and `namespace restores create` \
             only"
                .to_owned(),
        );
    }
    // S2.19 slice C17: the two creates take the key; each takes its own option, which no other verb takes
    let tenant_install = matches!(
        words.as_slice(),
        ["tenant", "plugin-installations", "create", _]
    );
    let backup_create = matches!(words.as_slice(), ["namespace", "backups", "create"]);
    // S2.19: the namespace export takes the key
    let backup_export = matches!(words.as_slice(), ["namespace", "backups", "export", _]);
    if hooks_flag.is_some() && !tenant_install {
        return Err("--hooks belongs to `tenant plugin-installations create` only".to_owned());
    }
    if backup_policy.is_some() && !backup_create {
        return Err("--policy belongs to `namespace backups create` only".to_owned());
    }
    // S2.19 (the S4.19 gap): the owner transfer takes --new-owner, --if-match and the key
    let ownership_transfer = matches!(words.as_slice(), ["bucket", "ownership", "transfer"]);
    if new_owner.is_some() && !ownership_transfer {
        return Err("--new-owner belongs to `bucket ownership transfer` only".to_owned());
    }
    let registering = matches!(words.as_slice(), ["console", "register"]);
    if !registering && (url, ca_sha256, spki_sha256, groups) != (None, None, None, None) {
        return Err(
            "--url, --ca-sha256, --spki-sha256 and --groups belong to `console register` only"
                .to_owned(),
        );
    }
    if share_fd_flag.is_some() && !matches!(words.as_slice(), ["keys", "unseal-share", "submit"]) {
        return Err("--share-fd belongs to `keys unseal-share submit` only".to_owned());
    }
    // S2.19 slice C18: the two verbs whose answer carries a secret own their output file's option
    // S2.19 tenant verbs: a tenant user's added S3 key is the third
    let credential_create = matches!(words.as_slice(), ["user", "s3-credentials", "create"]);
    if secret_out.is_some() && !matches!(words.as_slice(), ["user", "create"]) && !credential_create
    {
        return Err(
            "--secret-out belongs to `user create` and `user s3-credentials create` only (among the remote verbs; \
             `node claim-info` takes its own)"
                .to_owned(),
        );
    }
    if (ticket_out, publisher) != (None, None)
        && !matches!(words.as_slice(), ["racks", "sessions", "create"])
    {
        return Err(
            "--ticket-out and --publisher belong to `racks sessions create` only".to_owned(),
        );
    }
    // S2.19 slice C19: the restore create and the options query own their options
    if target_mode.is_some() && !restore_create {
        return Err("--target-mode belongs to `namespace restores create` only".to_owned());
    }
    if (field, search) != (None, None)
        && !matches!(
            words.as_slice(),
            ["bucket", "plugin-bindings", "config", "options", _]
        )
    {
        return Err(
            "--field and --search belong to `bucket plugin-bindings config options` only"
                .to_owned(),
        );
    }
    let core_planning = matches!(words.as_slice(), ["upgrades", "plan", _]);
    if !core_planning
        && (
            expected_core,
            expected_config,
            expected_epoch,
            drain_deadline,
        ) != (None, None, None, None)
    {
        return Err("--expected-core-generation, --expected-config-generation, --expected-development-epoch and \
                    --drain-deadline belong to `upgrades plan` only"
            .to_owned());
    }
    let update = (file, if_match, key);
    // WP-D3-22 task 3: `system observability validate` takes --file; S1.7 PR-2's `plugins install` and the S0.7
    // account verbs take the key
    // S1.6 task 5: `config validate` takes --file only, too
    let validate = matches!(
        words.as_slice(),
        ["system", "observability", "validate"] | ["config", "validate"]
    );
    // S4.22 S1: `system observability apply` takes all three
    // S1.6 part 3: `config apply` takes all three too
    let apply = matches!(
        words.as_slice(),
        ["system", "observability", "apply"] | ["config", "apply"]
    );
    // S2.19 slice 13: the declarative `trust apply` takes --file, the key, --dry-run and --timestamp; never --if-match
    // (it sends the generation it reads)
    let trust_apply = matches!(words.as_slice(), ["trust", "apply"]);
    // CP-001 / S4.23 T2 (b) P1: the webhook-file put takes --file (the content), --kind and the key
    let webhook_put = matches!(words.as_slice(), ["config", "webhook-file", "put", _]);
    // S2.2 task 7b: both service-upgrade verbs take the key
    let keyed_verb = installing
        || registering
        || trust_apply
        || webhook_put
        // q192 G5 PR2: the pool adoption takes the key
        || pool_adopt
        || matches!(
            words.as_slice(),
            ["accounts", "create"]
                | ["user", "create"]
                | ["tenant", "create", _]
                | ["namespace", "restores", "abort", _]
                | ["accounts", "disable", _]
                | ["service-upgrades", "plan" | "start" | "cancel", _]
                | ["upgrades", "plan" | "start", _]
                | ["job", "reprocess"]
                | ["plugins", "staged", "delete", _]
                | [
                    "plugins",
                    "installations",
                    "set-state" | "remove" | "revoke",
                    _
                ]
        )
        || restore_create
        || ns_keyed
        || pb_keyed
        || s16_file
        || sys_keyed
        || limits_set
        || tenant_install
        || backup_create
        || ownership_transfer
        || key_rotate
        || key_revoke
        || backup_export
        // S2.19 tenant verbs: each of the five is keyed
        || credential_create
        || matches!(
            words.as_slice(),
            ["tenant", "plugin-installations", "enable" | "disable", _]
                | ["namespace", "create", _]
                | ["user", "s3-credentials", "revoke", _]
        );
    // S2.14: `api call` takes the three options its registry row reads (call::parse checks each against the row)
    let calling = matches!(words.as_slice(), ["api", "call", ..]);
    if !matches!(words.as_slice(), ["trust", "update"])
        && !apply
        && !calling
        && ((file.is_some()
            && !validate
            && !ns_profile_set
            && !pb_create
            && !pb_config_set
            && !s16_file
            && !ig_apply
            && !limits_set
            && !trust_apply
            && !webhook_put)
            || (if_match.is_some()
                && !set_state
                && !ns_profile_set
                && !pb_config_set
                && !revisioned_set
                && !ig_apply
                && !membership_write
                && !limits_set
                && !ownership_transfer)
            || (key.is_some() && !keyed_verb))
    {
        return Err(
            "--if-match belongs to `trust update`, `system observability apply`, `config apply`, `plugins \
             installations set-state`, `namespace security-profile set`, `bucket plugin-bindings config set`, `system time-policy set`, `bucket \
             integrity set`, `bucket ownership transfer`, `system membership declare|drain|remove`, `system ingress-groups apply` and `tenant|namespace|user limits set` only, --file to `trust update|apply`, `system observability apply`, `config apply`, `system observability validate`, `config validate`, `namespace security-profile set`, `bucket plugin-bindings create|config set`, `system time-policy set`, `bucket integrity set`, \
             `namespace backup-policies create`, `config webhook-file put`, `system ingress-groups apply` and `tenant|namespace|user limits set`, and --idempotency-key to `trust update|apply`, `system \
             observability apply`, `config apply`, `config webhook-file put`, `node storage-pools adopt`, `plugins install`, `service-upgrades plan|start|cancel`, \
             `console register`, `upgrades plan|start`, `accounts create`, `accounts disable`, `user create`, \
             `tenant create`, `namespace restores create|abort`, \
             `plugins staged delete`, `plugins installations set-state|remove|revoke`, `job reprocess`, `namespace security-profile set|role-bindings grant|role-bindings revoke`, \
             `bucket plugin-bindings create|enable|disable|config set`, `system time-policy set`, \
             `bucket integrity set`, `bucket ownership transfer`, `namespace backup-policies create`, `namespace backups create|export`, \
             `namespace keys rotate|revoke`, \
             `tenant plugin-installations create|enable|disable`, `namespace create`, `user s3-credentials create|revoke`, \
             `system membership declare|drain|remove`, `system role-bindings grant`, `system ingress-groups apply` and `tenant|namespace|user limits set`"
                .to_owned(),
        );
    }
    // the SEAM-20 §3.14 validator, for `trust update` and `system observability apply` alike
    let valid_key = |k: Option<&str>| {
        k.map(|k| {
            nv_stx_mgmt_api::package::idempotency(k)
                .map(str::to_owned)
                .map_err(|_| {
                    "--idempotency-key is not a valid Idempotency-Key (16-128 of [A-Za-z0-9._~-])"
                        .to_owned()
                })
        })
        .transpose()
    };
    if !matches!(words.as_slice(), ["accounts", "create"]) && (login, roles) != (None, None) {
        return Err("--login and --roles belong to `accounts create` only".to_owned());
    }
    if retry && !matches!(words.as_slice(), ["trust", "update"]) {
        return Err("--retry belongs to `trust update` only".to_owned());
    }
    if timestamp.is_some() && !matches!(words.as_slice(), ["trust", "update" | "apply"]) {
        return Err("--timestamp belongs to `trust update` and `trust apply` only".to_owned());
    }
    // only the verbs that honour it take --dry-run: `config apply` is in `apply` above but has no dry run, so a
    // `config apply --dry-run` would write; it is refused here, before any connection
    if dry_run && !matches!(words.as_slice(), ["system", "observability", "apply"]) && !trust_apply
    {
        return Err(
            "--dry-run belongs to `system observability apply` and `trust apply` only (and, at their own \
             authorities, `console devices desired-state apply` and `s3 bucket limits apply`); `config apply` has no \
             dry run: `config validate --file` checks a document without writing"
                .to_owned(),
        );
    }
    let command = match (words.as_slice(), resume) {
        // WP-D3-22 task 3: the candidate sink document is sent as the file's exact bytes
        (["system", "observability", "validate"], None) => {
            let Some(file) = file else {
                return Err("system observability validate needs --file <sinks.json>".to_owned());
            };
            Command::ObservabilityValidate {
                file: PathBuf::from(file),
            }
        }
        // S4.22 S1: the document is sent as the file's exact bytes; --if-match is the generation `show` reports
        (["system", "observability", "apply"], None) => {
            let (Some(file), g, key) = update else {
                return Err("system observability apply needs --file <sinks.json>".to_owned());
            };
            let if_match = g
                .map(|g| {
                    g.parse::<u64>()
                        .ok()
                        .filter(|_| g.bytes().all(|b| b.is_ascii_digit()))
                        .ok_or_else(|| format!("--if-match {g} is not a decimal generation"))
                })
                .transpose()?;
            Command::ObservabilityApply {
                file: PathBuf::from(file),
                if_match,
                key: valid_key(key)?,
                dry_run,
            }
        }
        // S2.19 slice 3: `get` is the declarative read, the same request as `show`
        (["system", "observability", "show" | "get"], None) => Command::ObservabilityShow,
        (["system", "observability", "alerts"], None) => Command::ObservabilityAlerts,
        // S1.6 part 3: the document is sent as the file's exact bytes; --if-match is always required (the generation
        // `config show` reports, 0 before the first apply), a decimal u64
        // CP-001 / S4.23 T2 (b) P1: --merge reads the applied document and its generation itself, so it takes neither
        // --file nor --if-match
        (["config", "apply"], None) if merge.is_some() => {
            let (None, None, key) = update else {
                return Err(
                    "config apply --merge <file> takes neither --file nor --if-match (it applies under the \
                     generation it reads)"
                        .to_owned(),
                );
            };
            Command::ConfigApplyMerge {
                file: PathBuf::from(merge.unwrap_or_default()),
                key: valid_key(key)?,
            }
        }
        (["config", "apply"], None) => {
            let (Some(file), Some(g), key) = update else {
                return Err(
                    "config apply needs --file <desired.json> and --if-match <generation> (0 before the first apply)"
                        .to_owned(),
                );
            };
            let if_match = g
                .parse::<u64>()
                .ok()
                .filter(|_| g.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| format!("--if-match {g} is not a decimal generation"))?;
            Command::ConfigApply {
                file: PathBuf::from(file),
                if_match,
                key: valid_key(key)?,
            }
        }
        // S1.6 task 5: the candidate is sent as the file's exact bytes, with no If-Match and no Idempotency-Key
        (["config", "validate"], None) => {
            let Some(file) = file else {
                return Err("config validate needs --file <desired.json>".to_owned());
            };
            Command::ConfigValidate {
                file: PathBuf::from(file),
            }
        }
        // CP-001 / S4.23 T2 (b) P1: the name is checked here (the node checks it again), the kind is one of two words;
        // the content is read only when the request is built, and never from argv
        (["config", "webhook-file", "put", name], None) => {
            if !nv_stx_mgmt_api::webhook_files::name_ok(name) {
                return Err(format!(
                    "{name:?} is not a webhook destination name ([a-z0-9][a-z0-9._-]{{0,63}})"
                ));
            }
            let kind = match su_kind.take() {
                Some("key") => nv_stx_mgmt_api::webhook_files::WebhookFileKind::Key,
                Some("trust-anchor") => {
                    nv_stx_mgmt_api::webhook_files::WebhookFileKind::TrustAnchor
                }
                Some(k) => {
                    return Err(format!(
                        "--kind {k}: config webhook-file put takes key or trust-anchor"
                    ));
                }
                None => {
                    return Err(
                        "config webhook-file put needs --kind key|trust-anchor and --file <path>"
                            .to_owned(),
                    );
                }
            };
            let Some(file) = file else {
                return Err(
                    "config webhook-file put needs --kind key|trust-anchor and --file <path>"
                        .to_owned(),
                );
            };
            Command::WebhookFilePut {
                name: (*name).to_owned(),
                kind,
                file: PathBuf::from(file),
                key: valid_key(key)?,
            }
        }
        // S2.19 slice 13: declarative; the If-Match is the generation the run reads (--if-match was refused above)
        (["trust", "apply"], None) => {
            let (Some(file), _, key) = update else {
                return Err("trust apply needs --file <policy.json>".to_owned());
            };
            Command::TrustApply {
                file: PathBuf::from(file),
                key: valid_key(key)?,
                dry_run,
                timestamp: timestamp.map(PathBuf::from),
            }
        }
        (["trust", "update"], None) => {
            // WP-D1-14: per SEAM-17 §3.24.1 the key is optional; run_with generates one when it is absent
            let (Some(file), Some(g), key) = update else {
                return Err("trust update needs --file and --if-match".to_owned());
            };
            // S6-R26: the If-Match generation is a decimal u64; the key passes the SEAM-20 §3.14 validator
            let if_match = g
                .parse::<u64>()
                .ok()
                .filter(|_| g.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| format!("--if-match {g} is not a decimal generation"))?;
            let key = valid_key(key)?;
            Command::TrustUpdate {
                file: PathBuf::from(file),
                if_match,
                key,
                retry,
                timestamp: timestamp.map(PathBuf::from),
            }
        }
        (["health", "show"], None) => Command::HealthShow,
        (["node", "footprint"], None) => Command::NodeFootprint,
        (["node", "show"], None) => Command::NodeShow(None),
        (["node", "show", id], None) => Command::NodeShow(Some(node_id(id)?)),
        (["node", "roles"], None) => Command::NodeRoles(None),
        (["node", "roles", id], None) => Command::NodeRoles(Some(node_id(id)?)),
        (["node", "services"], None) => Command::NodeServices(None),
        (["node", "services", id], None) => Command::NodeServices(Some(node_id(id)?)),
        (["node", "capabilities"], None) => Command::NodeCapabilities(None),
        (["node", "capabilities", id], None) => Command::NodeCapabilities(Some(node_id(id)?)),
        (["node", "ownership", "list"], None) => {
            Command::NodeOwnership(node_flag.map(node_id).transpose()?)
        }
        (["node", "topology", "show"], None) => {
            Command::NodeTopology(node_flag.map(node_id).transpose()?)
        }
        (["node", "resource-policy", "get"], None) => {
            Command::NodeResourcePolicy(node_flag.map(node_id).transpose()?)
        }
        (["node", "reservations", "show"], None) => {
            Command::NodeReservations(node_flag.map(node_id).transpose()?)
        }
        (["node", "inventory", "show"], None) => {
            Command::NodeInventory(node_flag.map(node_id).transpose()?)
        }
        (["node", "accelerators", "show"], None) => {
            Command::NodeAccelerators(node_flag.map(node_id).transpose()?)
        }
        (["node", "storage-discoveries", "show"], None) => {
            Command::NodeStorageDiscoveries(node_flag.map(node_id).transpose()?)
        }
        // q192 G5 PR2: both options are required; the UUID is checked here and sent lowercase, the mount goes as given
        // (the node applies the path rules), and nothing is sent for a refused one
        (["node", "storage-pools", "adopt"], None) => {
            let (Some(mount), Some(fs_uuid)) = (adopt_mount, adopt_fs_uuid) else {
                return Err(
                    "node storage-pools adopt needs --mount <path> and --fs-uuid <fs_uuid>"
                        .to_owned(),
                );
            };
            let Some(canonical) = canonical_fs_uuid(fs_uuid) else {
                return Err(format!(
                    "--fs-uuid {fs_uuid:?} is not a filesystem UUID (8-4-4-4-12 hex digits)"
                ));
            };
            Command::NodeStoragePoolAdopt {
                node: node_flag.map(node_id).transpose()?,
                mount: mount.to_owned(),
                fs_uuid: canonical,
                key: valid_key(key)?,
            }
        }
        (["platform", "baseline", "show"], None) => {
            Command::PlatformBaseline(node_flag.map(node_id).transpose()?)
        }
        (["system", "health", "show"], None) => Command::SystemHealthShow,
        (["system", "diagnostics", "show"], None) => Command::SystemDiagnosticsShow,
        (["system", "support-bundle", "create"], None) => Command::SupportBundleCreate {
            output_file: output_file.map(PathBuf::from),
        },
        (["system", "audit", "list"], None) => Command::SystemAuditList {
            page_size: page_size.map(page_size_word).transpose()?,
            cursor: cursor.map(cursor_word).transpose()?,
        },
        (["system", "logs", "list"], None) => Command::SystemLogsList {
            page_size: page_size.map(page_size_word).transpose()?,
            cursor: cursor.map(cursor_word).transpose()?,
            min_level: min_level
                .map(|l| {
                    MinLevel::parse(l)
                        .ok_or_else(|| format!("--min-level {l} is not error, warn or info"))
                })
                .transpose()?,
        },
        (["events", "watch"], None) => Command::EventsWatch {
            // the node resets on a position it does not hold; here only the characters, so the value cannot reshape
            // the header
            last_event_id: last_event_id
                .map(|n| {
                    (n.len() <= 20 && n.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| n.to_owned())
                        .ok_or_else(|| format!("--last-event-id {n} is not a decimal event ID"))
                })
                .transpose()?,
            max_seconds: max_seconds
                .map(|s| {
                    s.parse::<u64>()
                        .ok()
                        .filter(|v| {
                            s.bytes().all(|b| b.is_ascii_digit())
                                && (1..=MAX_STREAM_SECONDS).contains(v)
                        })
                        .ok_or_else(|| {
                            format!("--max-seconds {s}: whole seconds, 1..={MAX_STREAM_SECONDS}")
                        })
                })
                .transpose()?
                .unwrap_or(MAX_STREAM_SECONDS),
        },
        // S4.21: the namespace is the only path parameter, checked text; the scope's tenant is the caller's home
        (["racks", "snapshot"], None) => Command::RacksSnapshot {
            namespace: racks::namespace("snapshot", namespace)?,
        },
        (["racks", "watch"], None) => {
            if count {
                return Err(format!(
                    "racks watch --count needs a whole number of baseline events, 1..={}",
                    racks::MAX_COUNT
                ));
            }
            Command::RacksWatch {
                namespace: racks::namespace("watch", namespace)?,
                count: racks::count(count_value)?,
                duration_s: racks::duration(duration)?,
            }
        }
        // S2.19 slice C18: the fast-session ticket; the namespace is the only path parameter, checked text, and the
        // ticket file is required (a credential is never printed)
        (["racks", "sessions", "create"], None) => {
            let namespace = racks::namespace("sessions create", namespace)?;
            let Some(t) = ticket_out else {
                return Err(
                    "racks sessions create needs --ticket-out <new file>: the ticket is a credential, written only to \
                     a new 0600 file"
                        .to_owned(),
                );
            };
            Command::RacksSessionCreate {
                namespace,
                publisher: publisher.map(publisher_arg).transpose()?,
                ticket_out: PathBuf::from(t),
            }
        }
        // S2.19 slice C18: the tenant user's create; each ID checked before any path or body is built, the secret
        // file required (the answer's secret is never printed)
        (["user", "create"], None) => {
            let t = tenant.ok_or("user create needs --tenant <tenant_id>")?;
            TenantId::parse_text(t)
                .map_err(|_| format!("--tenant {t} is not a tenant ID (tn_…)"))?;
            let n = namespace.ok_or("user create needs --namespace <namespace_id>")?;
            NamespaceId::parse_text(n)
                .map_err(|_| format!("--namespace {n} is not a namespace ID (ns_…)"))?;
            let Some(s) = secret_out else {
                return Err(
                    "user create needs --secret-out <new file>: the new credential's secret is written only to a new \
                     0600 file"
                        .to_owned(),
                );
            };
            Command::UserCreate {
                tenant: t.to_owned(),
                namespace: n.to_owned(),
                secret_out: PathBuf::from(s),
                key: valid_key(key)?,
            }
        }
        // S2.19 slice C18: the namespace's key lineages, metadata only
        (["namespace", "keys", "list"], None) => Command::KeyList {
            namespace: ns_arg("keys list", namespace)?,
        },
        (["namespace", "keys", "show", id], None) => Command::KeyShow {
            namespace: ns_arg("keys show", namespace)?,
            key_id: key_id_arg(id)?,
        },
        // S2.19: the key changes; the IDs, the version and the reason checked before any path or body is built, and
        // the caller's key required (never generated)
        (["namespace", "keys", "rotate", id], None) => Command::KeyRotate {
            namespace: ns_arg("keys rotate", namespace)?,
            key_id: key_id_arg(id)?,
            key: valid_key(Some(key_change_key("rotate", key)?))?,
        },
        (["namespace", "keys", "revoke", id], None) => Command::KeyRevoke {
            namespace: ns_arg("keys revoke", namespace)?,
            key_id: key_id_arg(id)?,
            version: key_version_arg(key_version)?,
            reason: key_revocation_reason(reason)?,
            key: valid_key(Some(key_change_key("revoke", key)?))?,
        },
        // S2.19 slice C19: the super administrator's tenant create; the name checked before any body is built
        (["tenant", "create", name], None) => Command::TenantCreate {
            name: tenant_name_arg(name)?,
            key: valid_key(key)?,
        },
        // S2.19 slice C19: the namespace's restores; each ID checked before any path or body is built
        (["namespace", "restores", "create", id], None) => {
            let namespace = ns_arg("restores create", namespace)?;
            let policy = backup_policy_id(id)?;
            let target_mode = target_mode_arg(target_mode)?;
            let Some(a) = trust_anchor else {
                return Err(
                    "namespace restores create needs --trust-anchor <spki_base64>: the operator's anchor, never \
                     trust on first use"
                        .to_owned(),
                );
            };
            Command::RestoreCreate {
                namespace,
                policy,
                seq: verify_seq.map(restore_seq_arg).transpose()?,
                target_mode,
                trust_anchor: trust_anchor_arg(a)?,
                key: valid_key(key)?,
            }
        }
        (["namespace", "restores", "show", id], None) => Command::RestoreShow {
            namespace: ns_arg("restores show", namespace)?,
            restore: restore_id_arg(id)?,
        },
        (["namespace", "restores", "abort", id], None) => Command::RestoreAbort {
            namespace: ns_arg("restores abort", namespace)?,
            restore: restore_id_arg(id)?,
            key: valid_key(key)?,
        },
        // S2.19 slice C19: a binding field's dynamic choices, non-mutating. Its --page-size and --cursor are the body's
        // (taken here, so the list verbs' ownership check below sees none), checked against the body schema's bounds
        (["bucket", "plugin-bindings", "config", "options", id], None) => {
            let (namespace, bucket_id) = pb_scope("config options", namespace, bucket_id)?;
            let binding = plugin_binding_id(id)?;
            let Some(f) = field else {
                return Err(
                    "bucket plugin-bindings config options needs --field <field_id>".to_owned(),
                );
            };
            Command::PluginBindingConfigOptions {
                namespace,
                bucket_id,
                binding,
                field: field_id_arg(f)?,
                search: search.map(options_search_arg).transpose()?,
                cursor: cursor.take().map(options_cursor_arg).transpose()?,
                page_size: page_size.take().map(options_page_size_arg).transpose()?,
            }
        }
        (["search"], None) => {
            let (Some(t), Some(n), Some(b)) = (tenant, namespace, bucket) else {
                return Err("search needs --tenant, --namespace and --bucket".to_owned());
            };
            // the server owns every range (it refuses, never clamps); here only the page size's characters
            let page_size = page_size
                .map(|p| {
                    p.parse::<u16>()
                        .ok()
                        .filter(|_| p.bytes().all(|c| c.is_ascii_digit()))
                        .ok_or_else(|| format!("--page-size {p} is not a decimal"))
                })
                .transpose()?;
            // S4.2 h: each bound a canonical decimal u64 (the server refuses min above max)
            let bound = |flag: &str, v: Option<&str>| {
                v.map(|t| {
                    nv_stx_mgmt_api::search::size_bound(t)
                        .map(|_| t.to_owned())
                        .ok_or_else(|| format!("{flag} {t} is not a decimal byte count"))
                })
                .transpose()
            };
            let (min, max) = (
                bound("--size-min", size_min)?,
                bound("--size-max", size_max)?,
            );
            let size = (min.is_some() || max.is_some())
                .then_some(nv_stx_mgmt_api::search::SizeFilter { min, max });
            Command::Search(nv_stx_mgmt_api::search::SearchRequest {
                tenant_id: t.to_owned(),
                namespace_id: n.to_owned(),
                bucket: b.to_owned(),
                key_prefix: prefix.unwrap_or_default().to_owned(),
                page_size,
                cursor: cursor.map(str::to_owned),
                content_type: content_type.map(str::to_owned),
                want_count: count,
                facets: facets.clone(),
                size,
            })
        }
        (["index", "list"], None) => {
            // no route lists a namespace's buckets yet, so the bucket is named by its ID, never resolved here
            let (Some(t), Some(n), Some(b)) = (tenant, namespace, bucket_id) else {
                return Err("index list needs --tenant, --namespace and --bucket-id".to_owned());
            };
            // each value goes into the request target: only checked text, never percent-encoded
            TenantId::parse_text(t)
                .map_err(|_| format!("--tenant {t} is not a tenant ID (tn_…)"))?;
            NamespaceId::parse_text(n)
                .map_err(|_| format!("--namespace {n} is not a namespace ID (ns_…)"))?;
            BucketId::parse_text(b)
                .map_err(|_| format!("--bucket-id {b} is not a bucket ID (bk_…)"))?;
            Command::IndexList {
                tenant: t.to_owned(),
                namespace: n.to_owned(),
                bucket_id: b.to_owned(),
            }
        }
        (["bucket", "versions"], None) => {
            // as `index list`: the bucket by its ID, never resolved here
            let (Some(t), Some(n), Some(b)) = (tenant, namespace, bucket_id) else {
                return Err(
                    "bucket versions needs --tenant, --namespace and --bucket-id".to_owned(),
                );
            };
            // each value goes into the request target: only checked text, never percent-encoded
            TenantId::parse_text(t)
                .map_err(|_| format!("--tenant {t} is not a tenant ID (tn_…)"))?;
            NamespaceId::parse_text(n)
                .map_err(|_| format!("--namespace {n} is not a namespace ID (ns_…)"))?;
            BucketId::parse_text(b)
                .map_err(|_| format!("--bucket-id {b} is not a bucket ID (bk_…)"))?;
            Command::BucketVersions {
                tenant: t.to_owned(),
                namespace: n.to_owned(),
                bucket_id: b.to_owned(),
            }
        }
        // S3.9 slice 5: the tenant is the session's, so there is no --tenant
        (["job", "reprocess"], None) => {
            let (Some(n), Some(b), Some(k), Some(v)) =
                (namespace, bucket_id, object_key, version_id)
            else {
                return Err(
                    "job reprocess needs --namespace, --bucket-id, --object-key and --version-id"
                        .to_owned(),
                );
            };
            // the namespace goes into the request target: only checked text, never percent-encoded
            NamespaceId::parse_text(n)
                .map_err(|_| format!("--namespace {n} is not a namespace ID (ns_…)"))?;
            BucketId::parse_text(b)
                .map_err(|_| format!("--bucket-id {b} is not a bucket ID (bk_…)"))?;
            // SEAM-02 INV-DM-05: 1-1,024 bytes, refused rather than truncated (the key's value is not echoed)
            nv_stx_types::name::ObjectKey::from_wire_bytes(k.as_bytes())
                .map_err(|_| "--object-key is not an object key (1 to 1024 bytes)".to_owned())?;
            // `null` is the null version, never the latest
            v.parse::<nv_stx_types::version::PublicVersionId>()
                .map_err(|_| format!("--version-id {v} is not a version ID (or null)"))?;
            Command::JobReprocess {
                namespace: n.to_owned(),
                body: nv_stx_mgmt_api::jobs::JobCreate {
                    bucket_id: b.to_owned(),
                    key: k.to_owned(),
                    version_id: v.to_owned(),
                },
                key: valid_key(key)?,
            }
        }
        (
            [
                noun @ ("tenant" | "namespace" | "bucket" | "user"),
                verb @ ("show" | "list"),
            ],
            None,
        ) => Command::Inventory(Inventory::parse(
            noun, verb, tenant, namespace, bucket_id, user,
        )?),
        // S2.19 slice 14: a scope's limits, read and changed (cluster authority only, profile.rs); the IDs are checked
        // as the inventory verbs check theirs
        ([noun @ ("tenant" | "namespace" | "user"), "limits", "show"], None) => Command::Inventory(
            Inventory::parse(noun, "limits show", tenant, namespace, bucket_id, user)?,
        ),
        // S2.19: a tenant's or a namespace's usage (cluster authority only, profile.rs), its ID checked the same way
        ([noun @ ("tenant" | "namespace"), "usage", "show"], None) => Command::Inventory(
            Inventory::parse(noun, "usage show", tenant, namespace, bucket_id, user)?,
        ),
        ([noun @ ("tenant" | "namespace" | "user"), "limits", "set"], None) => {
            let Inventory::Limits(scope) =
                Inventory::parse(noun, "limits set", tenant, namespace, bucket_id, user)?
            else {
                return Err(format!("`{noun} limits set` names no limits scope"));
            };
            let (Some(file), Some(g)) = (file, if_match) else {
                return Err(format!(
                    "{noun} limits set needs --file <limits.json> and --if-match <revision>"
                ));
            };
            Command::LimitsSet {
                scope,
                file: PathBuf::from(file),
                if_match: revision_arg(g)?,
                key: valid_key(key)?,
            }
        }
        (["system", "metrics"], None) => Command::SystemMetrics,
        // S4.20 P1b-3c1: every value checked text (`usage::parse`); the server owns the ranges
        (["usage", "metered"], None) => Command::UsageMetered(usage::parse(
            tenant,
            namespace,
            usage_from,
            usage_to,
            usage_meter,
            usage_after,
            usage_limit,
        )?),
        // S4.22 task 2 slices 2-3: as `racks snapshot`, the namespace is the only path parameter, checked text
        (["metrics"], None) => {
            let n = namespace.ok_or("metrics needs --namespace <namespace_id>")?;
            nv_stx_types::id::NamespaceId::parse_text(n)
                .map_err(|_| format!("--namespace {n} is not a namespace ID (ns_…)"))?;
            Command::NsMetrics {
                namespace: n.to_owned(),
            }
        }
        // S2.19 slice 13: `get` is the declarative read, the same request as `show`
        (["trust", "show" | "get"], None) => Command::TrustShow,
        (["config", "show"], None) => Command::ConfigShow,
        (["config", "export"], None) => Command::ConfigExport,
        (["accounts", "list"], None) => Command::AccountsList,
        // WP-D3-14 task 5: the descriptor is checked here, its share read only when the request is built
        (["keys", "unseal-share", "submit"], None) => {
            let Some(fd) = share_fd_flag else {
                return Err("keys unseal-share submit needs --share-fd <n>".to_owned());
            };
            Command::UnsealShareSubmit {
                share_fd: unseal::share_fd(fd)?,
            }
        }
        (["keys", "unseal-share", "status"], None) => Command::UnsealStatus,
        (["accounts", "create"], None) => {
            let (Some(l), Some(r)) = (login, roles) else {
                return Err(
                    "accounts create needs --login, --roles and --password-file or --password-ssm"
                        .to_owned(),
                );
            };
            // S2.19 slice 2: a 0600 file or the operator host's SSM helper; never a prompt
            let password = login::password_source(
                "accounts create",
                password_file,
                password_ssm.take(),
                password_prompt,
                false,
                fb.ssm_helper.as_deref(),
            )?;
            // the node decides which roles are grantable; the CLI only splits the list
            let roles: Vec<String> = r.split(',').map(str::to_owned).collect();
            if roles.iter().any(String::is_empty) {
                return Err(format!("--roles {r} is not a comma-separated role list"));
            }
            Command::AccountCreate {
                login: l.to_owned(),
                roles,
                password,
                key: valid_key(key)?,
            }
        }
        (["accounts", "disable", id], None) => Command::AccountDisable {
            principal: principal_id(id)?,
            key: valid_key(key)?,
        },
        (["me", "show"], None) => Command::MeShow,
        (["operations", "list"], None) => Command::OperationsList,
        (["operations", "show", id], None) => Command::OperationShow(op_id(id)?),
        (["plugins", "upload", file], resume) => Command::Upload {
            file: PathBuf::from(file),
            resume: resume.map(upload_id).transpose()?,
        },
        (["plugins", "import-dir", dir], None) => Command::ImportDir {
            dir: PathBuf::from(dir),
        },
        (["plugins", "uploads", "show", id], None) => Command::UploadShow(upload_id(id)?),
        (["plugins", "uploads", "delete", id], None) => Command::UploadDelete(upload_id(id)?),
        (["plugins", "staged", "show", artifact], None) => Command::StagedShow(
            nv_stx_types::ArtifactDigest::from_str(artifact)
                .map_err(|_| {
                    format!("{artifact} is not a sha256:<64 lowercase hex> artifact digest")
                })?
                .to_string(),
        ),
        // S2.19 slice 9: the staged delete, and the installation's show, set-state, remove and revoke
        (["plugins", "staged", "delete", artifact], None) => Command::StagedDelete {
            artifact: nv_stx_types::ArtifactDigest::from_str(artifact)
                .map_err(|_| {
                    format!("{artifact} is not a sha256:<64 lowercase hex> artifact digest")
                })?
                .to_string(),
            key: valid_key(key)?,
        },
        (["plugins", "installations", "list"], None) => Command::InstallationList {
            page_size: page_size.map(page_size_word).transpose()?,
            cursor: cursor.map(cursor_word).transpose()?,
        },
        (["plugins", "installations", "show", id], None) => {
            Command::InstallationShow(installation_id(id)?)
        }
        (["plugins", "installations", "set-state", id], None) => {
            let desired = match desired {
                Some(d) if d == DESIRED_ENABLED => DESIRED_ENABLED,
                Some(d) if d == DESIRED_DISABLED => DESIRED_DISABLED,
                Some(d) => return Err(format!("--desired {d} is not enabled or disabled")),
                None => {
                    return Err(
                        "plugins installations set-state needs --desired enabled|disabled"
                            .to_owned(),
                    );
                }
            };
            let Some(g) = if_match else {
                return Err(
                    "plugins installations set-state needs --if-match <revision> (the revision show reports)"
                        .to_owned(),
                );
            };
            let if_match = revision_arg(g)?;
            Command::InstallationSetState {
                installation: installation_id(id)?,
                desired,
                if_match,
                key: valid_key(key)?,
            }
        }
        (["plugins", "installations", "remove", id], None) => Command::InstallationRemove {
            installation: installation_id(id)?,
            teardown: teardown_word("--teardown", teardown)?,
            key: valid_key(key)?,
        },
        (["plugins", "installations", "revoke", id], None) => {
            let Some(reason) = reason.filter(|r| !r.is_empty()) else {
                return Err("plugins installations revoke needs --reason <text>".to_owned());
            };
            Command::InstallationRevoke {
                installation: installation_id(id)?,
                reason: reason.to_owned(),
                mode: teardown_word("--mode", revoke_mode)?,
                key: valid_key(key)?,
            }
        }
        // S2.19 slice 11: the three cluster namespace writes (cluster authority only, profile.rs)
        (["namespace", "security-profile", "set"], None) => {
            let (Some(file), Some(g)) = (file, if_match) else {
                return Err(
                    "namespace security-profile set needs --file <profile.json> and --if-match <revision>"
                        .to_owned(),
                );
            };
            Command::NsSecurityProfileSet {
                namespace: ns_arg("security-profile set", namespace)?,
                file: PathBuf::from(file),
                if_match: revision_arg(g)?,
                key: valid_key(key)?,
            }
        }
        (["namespace", "role-bindings", "grant"], None) => {
            let (Some(p), Some(r)) = (ns_principal, ns_role) else {
                return Err(
                    "namespace role-bindings grant needs --principal <principal_id> and --role namespace.admin|namespace.key-admin"
                        .to_owned(),
                );
            };
            Command::NsRoleBindingGrant {
                namespace: ns_arg("role-bindings grant", namespace)?,
                principal: principal_id(p)?,
                role: NS_ROLES.into_iter().find(|w| *w == r).ok_or_else(|| {
                    format!("--role {r} is not namespace.admin or namespace.key-admin")
                })?,
                key: valid_key(key)?,
            }
        }
        (["namespace", "role-bindings", "revoke", id], None) => Command::NsRoleBindingRevoke {
            namespace: ns_arg("role-bindings revoke", namespace)?,
            binding: RoleBindingId::parse_text(id)
                .map(|_| (*id).to_owned())
                .map_err(|_| format!("{id} is not a role binding ID (rb_…)"))?,
            key: valid_key(key)?,
        },
        // S2.19 slice 15: a bucket's plugin bindings (cluster authority only, profile.rs)
        (["bucket", "plugin-bindings", "create"], None) => {
            let Some(file) = file else {
                return Err("bucket plugin-bindings create needs --file <binding.json>".to_owned());
            };
            let (namespace, bucket_id) = pb_scope("create", namespace, bucket_id)?;
            Command::PluginBindingCreate {
                namespace,
                bucket_id,
                file: PathBuf::from(file),
                key: valid_key(key)?,
            }
        }
        (
            [
                "bucket",
                "plugin-bindings",
                verb @ ("show" | "enable" | "disable"),
                id,
            ],
            None,
        ) => {
            let (namespace, bucket_id) = pb_scope(verb, namespace, bucket_id)?;
            let binding = plugin_binding_id(id)?;
            match *verb {
                "show" => Command::PluginBindingShow {
                    namespace,
                    bucket_id,
                    binding,
                },
                "enable" => Command::PluginBindingEnable {
                    namespace,
                    bucket_id,
                    binding,
                    key: valid_key(key)?,
                },
                _ => Command::PluginBindingDisable {
                    namespace,
                    bucket_id,
                    binding,
                    teardown: teardown_word("--teardown", teardown)?,
                    key: valid_key(key)?,
                },
            }
        }
        (["bucket", "plugin-bindings", "config", "show", id], None) => {
            let (namespace, bucket_id) = pb_scope("config show", namespace, bucket_id)?;
            Command::PluginBindingConfigShow {
                namespace,
                bucket_id,
                binding: plugin_binding_id(id)?,
            }
        }
        (["bucket", "plugin-bindings", "config", "set", id], None) => {
            let (Some(file), Some(g)) = (file, if_match) else {
                return Err(
                    "bucket plugin-bindings config set needs --file <config.json> and --if-match <revision>"
                        .to_owned(),
                );
            };
            let (namespace, bucket_id) = pb_scope("config set", namespace, bucket_id)?;
            Command::PluginBindingConfigSet {
                namespace,
                bucket_id,
                binding: plugin_binding_id(id)?,
                file: PathBuf::from(file),
                if_match: revision_arg(g)?,
                key: valid_key(key)?,
            }
        }
        // S2.19 slice 13: the cluster's membership, system role bindings and ingress groups (cluster authority only,
        // profile.rs)
        (["system", "membership", "show"], None) => Command::MembershipShow,
        (
            [
                "system",
                "membership",
                verb @ ("declare" | "drain" | "remove"),
                id,
            ],
            None,
        ) => {
            let Some(g) = if_match else {
                return Err(format!(
                    "system membership {verb} needs --if-match <revision>"
                ));
            };
            let node = node_id(id)?;
            let key = valid_key(key)?;
            match *verb {
                // (R19 as amended) "r0" names no record: the first declare creates it
                "declare" => Command::MembershipDeclare {
                    node,
                    if_match: revision_or_zero_arg(g)?,
                    key,
                },
                // (R28) a drain or remove needs an existing record: its revisions start at 1
                "drain" => Command::MembershipDrain {
                    node,
                    if_match: revision_arg(g)?,
                    key,
                },
                _ => Command::MembershipRemove {
                    node,
                    if_match: revision_arg(g)?,
                    key,
                },
            }
        }
        (["system", "role-bindings", "grant"], None) => {
            let (Some(p), Some(r)) = (ns_principal, ns_role) else {
                return Err(
                    "system role-bindings grant needs --principal <principal_id> and --role system.super-admin|system.infrastructure-admin"
                        .to_owned(),
                );
            };
            Command::SystemRoleBindingGrant {
                principal: principal_id(p)?,
                role: SYSTEM_ROLES.into_iter().find(|w| *w == r).ok_or_else(|| {
                    format!("--role {r} is not system.super-admin or system.infrastructure-admin")
                })?,
                not_after: not_after.map(not_after_arg).transpose()?,
                key: valid_key(key)?,
            }
        }
        (["system", "ingress-groups", "show", id], None) => Command::IngressGroupShow {
            group: ingress_group_id(id)?,
        },
        (["system", "ingress-groups", "frontend-config", id], None) => {
            let Some(f) = frontend else {
                return Err(
                    "system ingress-groups frontend-config needs --frontend <token>".to_owned(),
                );
            };
            Command::IngressGroupFrontendConfig {
                group: ingress_group_id(id)?,
                frontend: frontend_token(f)?,
            }
        }
        (["system", "ingress-groups", "apply", id], None) => {
            let (Some(file), Some(g)) = (file, if_match) else {
                return Err(
                    "system ingress-groups apply needs --file <group.json> and --if-match <revision>"
                        .to_owned(),
                );
            };
            Command::IngressGroupApply {
                group: ingress_group_id(id)?,
                file: PathBuf::from(file),
                if_match: revision_or_zero_arg(g)?,
                key: valid_key(key)?,
            }
        }
        // S2.19 slice 16: the time policy, bucket integrity and backup policy verbs (cluster authority only, profile.rs)
        (["system", "time-policy", "show"], None) => Command::TimePolicyShow,
        (["system", "time-policy", "set"], None) => {
            let (Some(file), Some(g)) = (file, if_match) else {
                return Err(
                    "system time-policy set needs --file <policy.json> and --if-match <generation>"
                        .to_owned(),
                );
            };
            Command::TimePolicySet {
                file: PathBuf::from(file),
                if_match: time_policy_generation(g)?,
                key: valid_key(key)?,
            }
        }
        (["bucket", "integrity", "show"], None) => {
            let (namespace, bucket_id) = integrity_ids("integrity show", namespace, bucket_id)?;
            Command::BucketIntegrityShow {
                namespace,
                bucket_id,
            }
        }
        (["bucket", "integrity", "set"], None) => {
            let (namespace, bucket_id) = integrity_ids("integrity set", namespace, bucket_id)?;
            let (Some(file), Some(g)) = (file, if_match) else {
                return Err(
                    "bucket integrity set needs --file <integrity.json> and --if-match <revision>"
                        .to_owned(),
                );
            };
            Command::BucketIntegritySet {
                namespace,
                bucket_id,
                file: PathBuf::from(file),
                if_match: revision_arg(g)?,
                key: valid_key(key)?,
            }
        }
        // S2.19 (the S4.19 gap): the IDs and the new owner checked before any path or body is built
        (["bucket", "ownership", "transfer"], None) => {
            let (namespace, bucket_id) = integrity_ids("ownership transfer", namespace, bucket_id)?;
            let (Some(o), Some(g)) = (new_owner, if_match) else {
                return Err(
                    "bucket ownership transfer needs --new-owner <principal_id> and --if-match <generation>"
                        .to_owned(),
                );
            };
            Command::BucketOwnershipTransfer {
                namespace,
                bucket_id,
                new_owner: principal_id(o).map_err(|e| format!("--new-owner {e}"))?,
                if_match: revision_arg(g)?,
                key: valid_key(key)?,
            }
        }
        (["namespace", "backup-policies", "create"], None) => {
            let Some(file) = file else {
                return Err(
                    "namespace backup-policies create needs --file <policy.json>".to_owned(),
                );
            };
            Command::BackupPolicyCreate {
                namespace: ns_arg("backup-policies create", namespace)?,
                file: PathBuf::from(file),
                key: valid_key(key)?,
            }
        }
        (["namespace", "backup-policies", "show", id], None) => Command::BackupPolicyShow {
            namespace: ns_arg("backup-policies show", namespace)?,
            policy: backup_policy_id(id)?,
        },
        (["namespace", "backup-policies", "verify", id], None) => {
            let (Some(n), Some(a)) = (verify_seq, trust_anchor) else {
                return Err(
                    "namespace backup-policies verify needs --seq <n> and --trust-anchor <spki_base64>"
                        .to_owned(),
                );
            };
            Command::BackupPolicyVerify {
                namespace: ns_arg("backup-policies verify", namespace)?,
                policy: backup_policy_id(id)?,
                seq: seq_arg(n)?,
                trust_anchor: trust_anchor_arg(a)?,
            }
        }
        // S2.19 slice C17: the on-demand backup and its checkpoint; each ID checked before any path is built
        (["namespace", "backups", "create"], None) => {
            let namespace = ns_arg("backups create", namespace)?;
            let Some(p) = backup_policy else {
                return Err("namespace backups create needs --policy <policy_id>".to_owned());
            };
            Command::BackupCreate {
                namespace,
                policy: backup_policy_id(p)?,
                key: valid_key(key)?,
            }
        }
        (["namespace", "backups", "show", id], None) => Command::BackupShow {
            namespace: ns_arg("backups show", namespace)?,
            checkpoint: checkpoint_id(id)?,
        },
        // S2.19: the namespace export and its state; each ID checked before any path is built
        (["namespace", "backups", "export", id], None) => Command::BackupExport {
            namespace: ns_arg("backups export", namespace)?,
            checkpoint: checkpoint_id(id)?,
            key: valid_key(key)?,
        },
        (["namespace", "backups", "exports", "show", ck, xp], None) => Command::BackupExportShow {
            namespace: ns_arg("backups exports show", namespace)?,
            checkpoint: checkpoint_id(ck)?,
            export: export_id_arg(xp)?,
        },
        // S2.19 slice C17: a tenant's plugin installations; the release by digest only (never a name)
        (["tenant", "plugin-installations", "create", artifact], None) => {
            let tenant = tenant_arg("create", tenant)?;
            let artifact = nv_stx_types::ArtifactDigest::from_str(artifact)
                .map_err(|_| {
                    format!("{artifact} is not a sha256:<64 lowercase hex> artifact digest")
                })?
                .to_string();
            let Some(h) = hooks_flag else {
                return Err(
                    "tenant plugin-installations create needs --hooks <hook>[,<hook>]..."
                        .to_owned(),
                );
            };
            Command::TenantInstallationCreate {
                tenant,
                artifact,
                hooks: hooks_arg(h)?,
                key: valid_key(key)?,
            }
        }
        (["tenant", "plugin-installations", "list"], None) => Command::TenantInstallationList {
            tenant: tenant_arg("list", tenant)?,
        },
        (["tenant", "plugin-installations", "show", id], None) => Command::TenantInstallationShow {
            tenant: tenant_arg("show", tenant)?,
            installation: installation_id(id)?,
        },
        // S2.19 tenant verbs: the installation's enable and disable, the namespace create and a tenant user's S3 key
        // add and revoke; each ID and the name checked before any path or body is built
        (["tenant", "plugin-installations", "enable", id], None) => {
            Command::TenantInstallationEnable {
                tenant: tenant_arg("enable", tenant)?,
                installation: installation_id(id)?,
                key: valid_key(key)?,
            }
        }
        (["tenant", "plugin-installations", "disable", id], None) => {
            Command::TenantInstallationDisable {
                tenant: tenant_arg("disable", tenant)?,
                installation: installation_id(id)?,
                key: valid_key(key)?,
            }
        }
        (["namespace", "create", name], None) => {
            let t = tenant.ok_or("namespace create needs --tenant <tenant_id>")?;
            TenantId::parse_text(t)
                .map_err(|_| format!("--tenant {t} is not a tenant ID (tn_…)"))?;
            Command::NamespaceCreate {
                tenant: t.to_owned(),
                name: namespace_name_arg(name)?,
                key: valid_key(key)?,
            }
        }
        (["user", "s3-credentials", "create"], None) => {
            let (tenant, user, namespace) = credential_scope("create", tenant, user, namespace)?;
            // the secret file is required: the new key's secret is never printed
            let Some(s) = secret_out else {
                return Err(
                    "user s3-credentials create needs --secret-out <new file>: the new credential's secret is \
                     written only to a new 0600 file"
                        .to_owned(),
                );
            };
            Command::UserCredentialCreate {
                tenant,
                user,
                namespace,
                secret_out: PathBuf::from(s),
                key: valid_key(key)?,
            }
        }
        (["user", "s3-credentials", "revoke", id], None) => {
            let (tenant, user, namespace) = credential_scope("revoke", tenant, user, namespace)?;
            Command::UserCredentialRevoke {
                tenant,
                user,
                namespace,
                credential: credential_id_arg(id)?,
                key: valid_key(key)?,
            }
        }
        (["plugins", "install", artifact], None) => {
            let artifact = nv_stx_types::ArtifactDigest::from_str(artifact)
                .map_err(|_| {
                    format!("{artifact} is not a sha256:<64 lowercase hex> artifact digest")
                })?
                .to_string();
            // S4.23 T2 P4: without --instance, the plugin form (no `target_instance`; the agent's kind check decides,
            // installations.rs); SEAM-19 INV-DEP-36: with it, only an entry of the closed list is ever sent
            let instance = instance
                .map(|i| {
                    nv_stx_config::helper::HostedInstance::from_str(i)
                        .map(|h| h.as_str().to_owned())
                        .map_err(|_| format!("--instance {i} is not a hosted provider instance"))
                })
                .transpose()?;
            // the SEAM-17 owner's ruling of 10 November 2026: absent is 0; a canonical decimal otherwise
            let expected_generation = match expected_generation {
                None => 0,
                Some(g) => g
                    .parse::<u64>()
                    .ok()
                    .filter(|_| {
                        g.bytes().all(|b| b.is_ascii_digit()) && (g == "0" || !g.starts_with('0'))
                    })
                    .ok_or_else(|| {
                        format!("--expected-generation {g} is not a decimal generation")
                    })?,
            };
            let key = update
                .2
                .map(|k| {
                    nv_stx_mgmt_api::package::idempotency(k)
                        .map(str::to_owned)
                        .map_err(|_| {
                            "--idempotency-key is not a valid Idempotency-Key (16-128 of [A-Za-z0-9._~-])"
                                .to_owned()
                        })
                })
                .transpose()?;
            Command::Install {
                artifact,
                instance,
                expected_generation,
                key,
            }
        }
        // S2.2 task 7b: the native-dependency service upgrade; `--kind data-service`: the storage role's admission
        (["service-upgrades", "plan", artifact], None) => Command::ServiceUpgradePlan {
            artifact: nv_stx_types::ArtifactDigest::from_str(artifact)
                .map_err(|_| {
                    format!("{artifact} is not a sha256:<64 lowercase hex> artifact digest")
                })?
                .to_string(),
            kind: service_upgrade_kind(su_kind.take())?,
            key: valid_key(key)?,
        },
        (["service-upgrades", "start", id], None) => Command::ServiceUpgradeStart {
            upgrade_id: op_id(id)?,
            key: valid_key(key)?,
        },
        // S2.3 G9: the core upgrade
        (["upgrades", "plan", artifact], None) => {
            let decimal = |name: &str, v: Option<&str>| -> Result<u64, String> {
                v.ok_or_else(|| {
                    format!("upgrades plan needs {name} <n> (the node's current value)")
                })?
                .parse::<u64>()
                .map_err(|_| format!("{name} takes a decimal number"))
            };
            Command::CoreUpgradePlan {
                artifact: nv_stx_types::ArtifactDigest::from_str(artifact)
                    .map_err(|_| {
                        format!("{artifact} is not a sha256:<64 lowercase hex> artifact digest")
                    })?
                    .to_string(),
                expected_core_generation: decimal("--expected-core-generation", expected_core)?,
                expected_config_generation: decimal(
                    "--expected-config-generation",
                    expected_config,
                )?,
                expected_development_epoch: decimal(
                    "--expected-development-epoch",
                    expected_epoch,
                )?,
                drain_deadline: drain_deadline
                    .map(|v| {
                        v.parse::<u32>().ok().filter(|s| *s >= 1).ok_or_else(|| {
                            "--drain-deadline takes whole seconds, at least 1".to_owned()
                        })
                    })
                    .transpose()?,
                key: valid_key(key)?,
            }
        }
        (["upgrades", "start", id], None) => Command::CoreUpgradeStart {
            upgrade_id: op_id(id)?,
            key: valid_key(key)?,
        },
        (["upgrades", "show", id], None) => Command::CoreUpgradeShow(op_id(id)?),
        // S2.19 slice 10: the core lifecycle's lists, the service upgrade's view and its cancel
        (["upgrades", "list"], None) => Command::CoreUpgradeList,
        (["service-upgrades", "list"], None) => Command::ServiceUpgradeList,
        (["service-upgrades", "show", id], None) => Command::ServiceUpgradeShow(op_id(id)?),
        (["service-upgrades", "cancel", id], None) => Command::ServiceUpgradeCancel {
            upgrade_id: op_id(id)?,
            key: valid_key(key)?,
        },
        (["console", "bindings", "show", id], None) => Command::BindingShow(binding_id(id)?),
        // WP-D1-16 task 1: the body is checked by the node's own validator before any connection; a refusal names
        // the member, never its value (SEAM-17 §3.10.5)
        (["console", "register"], None) => {
            let (Some(u), Some(ca)) = (url, ca_sha256) else {
                return Err(
                    "console register needs --url https://<console>[:<port>] and --ca-sha256 <64 hex>"
                        .to_owned(),
                );
            };
            let body = RegisterConsoleRequest {
                console_url: u.to_owned(),
                expected_trust: ExpectedTrust {
                    ca_sha256: Some(ca.to_owned()),
                    spki_sha256: spki_sha256.map(str::to_owned),
                },
                requested_groups: groups.map(|g| g.split(',').map(str::to_owned).collect()),
                channel_enabled: None,
            };
            if let Err(e) = body.validate() {
                let flag = match e.0 {
                    "console_url" => "--url (an https:// URL with a host, no userinfo)",
                    "requested_groups" => "--groups (1-16 unique names, each 1-64 bytes)",
                    _ => "--ca-sha256/--spki-sha256 (64 lowercase hex each)",
                };
                return Err(format!("console register: {} is refused: {flag}", e.0));
            }
            Command::ConsoleRegister {
                body,
                key: valid_key(key)?,
            }
        }
        // per SEAM-17 §3.24.1, a token-shaped argument is refused and never echoed
        (["login" | "logout"], None) if argv.iter().any(|a| login::looks_secret(a)) => {
            return Err("an argument looks like a token: a secret is never an argument".to_owned());
        }
        (["login"], None) if subject.is_some() || key_file.is_some() || key_ssm.is_some() => {
            // S4.7: the ref-keypair login; a password is not part of it
            if username.is_some() || password_file.is_some() {
                return Err(
                    "login takes --username [--password-file] or --subject --key-file, not both"
                        .to_owned(),
                );
            }
            // S2.19 slice 2: the key from a 0600 file or the operator host's SSM helper, exactly one
            let key = crate::secrets::source(
                "--key-file",
                key_file.take(),
                "--key-ssm",
                key_ssm.take(),
                fb.ssm_helper.as_deref(),
            )?;
            let (Some(s), Some(key)) = (subject, key) else {
                return Err(format!(
                    "login --subject <subject> needs --key-file <path> or --key-ssm <parameter>, and each needs \
                     --subject; {}",
                    login::KEY_FILE_ARGUMENT
                ));
            };
            Command::KeyLogin {
                subject: login::subject(s)?,
                key,
            }
        }
        (["login"], None) => {
            let Some(u) = username else {
                return Err(format!(
                    "login needs --username <name> and one password source; {}",
                    login::PASSWORD_ARGUMENT
                ));
            };
            // S2.19 slice 2 (D2): no default source, so a missing password is exit 2 and never a prompt
            Command::Login {
                username: login::username(u)?,
                password: login::password_source(
                    "login",
                    password_file,
                    password_ssm.take(),
                    password_prompt,
                    true,
                    fb.ssm_helper.as_deref(),
                )?,
            }
        }
        (["logout"], None) => Command::Logout,
        (["capabilities", "show"], None) => Command::CapabilitiesShow,
        ([word, "status"], None) => Command::FamilyStatus(family::family(word)?),
        (["readiness", "show"], None) => Command::ReadinessShow,
        (["api", "get", path], None) => Command::ApiGet(api_path(path)?),
        (["api", "call", operation, params @ ..], None) => Command::Call(call::parse(
            operation,
            params,
            file,
            if_match,
            valid_key(key)?,
        )?),
        (["api", "matrix"], None) => Command::ApiMatrix,
        (_, Some(_)) => return Err("--resume belongs to `plugins upload` only".to_owned()),
        _ => {
            return Err(
                "the commands are `health show`, `capabilities show`, `readiness show`, `api get <path>`, `api matrix`, `api call <operation> [<param>...]`, \
                 `node footprint`, `node show|roles|services [<node_id>]`, `node ownership list [--node <node_id>]`, \
                 `node topology show [--node <node_id>]`, `node resource-policy get [--node <node_id>]`, \
                 `node reservations show [--node <node_id>]`, `node inventory show [--node <node_id>]`, \
                 `node accelerators show [--node <node_id>]`, \
                 `node storage-discoveries show [--node <node_id>]`, \
                 `node storage-pools adopt --mount <path> --fs-uuid <fs_uuid> [--node <node_id>] [--idempotency-key <key>]`, \
                 `platform baseline show [--node <node_id>]`, \
                 `system health show`, `system diagnostics show`, `system support-bundle create [--output-file <path>]`, `system audit list [--page-size <n>] [--cursor <cursor>]`, \
                 `system logs list [--page-size <n>] [--cursor <cursor>] [--min-level <level>]`, \
                 `events watch [--last-event-id <n>] [--max-seconds <s>]`, `system metrics`, \
                 `system observability validate --file <sinks.json>`, \
                 `system observability apply --file <sinks.json> [--if-match <generation>]`, \
                 `system observability show`, `system observability alerts`, `config show`, `config export`, \
                 `config validate --file <desired.json>`, `me show`, \
                 `accounts list|create|disable`, \
                 `search --tenant <id> --namespace <id> --bucket <name> [--prefix <p>] [--size-min <bytes>] [--size-max <bytes>] [--count] [--facet <field>]`, \
                 `index list --tenant <id> --namespace <id> --bucket-id <id>`, \
                 `bucket versions --tenant <id> --namespace <id> --bucket-id <id>`, \
                 `job reprocess --namespace <id> --bucket-id <id> --object-key <key> --version-id <id|null>`, \
                 `tenant show --tenant <id>`, `tenant list`, `namespace show --namespace <id>`, \
                 `namespace list --tenant <id>`, `bucket show --namespace <id> --bucket-id <id>`, \
                 `bucket list --namespace <id>`, `user show --tenant <id> --user <id>`, `user list --tenant <id>`, \
                 `trust show`, `trust get`, `trust apply --file <policy.json> [--dry-run]`, \
                 `operations list`, `operations show <op_id>`, \
                 `plugins upload <file.nvx> [--resume <upload_id>]`, `plugins import-dir <dir>`, \
                 `plugins uploads show|delete <upload_id>`, \
                 `plugins install <sha256:…> --instance <cp-NNN> [--expected-generation <n>]`, \
                 `service-upgrades plan <sha256:…> [--kind <kind>]`, `service-upgrades start <upgrade_id> [--wait]`, \
                 `upgrades plan <sha256:…> --expected-core-generation <n> --expected-config-generation <n> --expected-development-epoch <n>`, \
                 `upgrades start|show <upgrade_id>` and `console bindings show <binding_id>`"
                    .to_owned(),
            );
        }
    };
    if (page_size.is_some() || cursor.is_some())
        && !matches!(
            command,
            Command::SystemAuditList { .. }
                | Command::SystemLogsList { .. }
                | Command::Search(_)
                | Command::InstallationList { .. }
        )
    {
        return Err(
            "--page-size and --cursor belong to `system audit list`, `system logs list`, `search` and `plugins \
             installations list` only"
                .to_owned(),
        );
    }
    if min_level.is_some() && !matches!(command, Command::SystemLogsList { .. }) {
        return Err("--min-level belongs to `system logs list` only".to_owned());
    }
    if (last_event_id.is_some() || max_seconds.is_some())
        && !matches!(command, Command::EventsWatch { .. })
    {
        return Err("--last-event-id and --max-seconds belong to `events watch` only".to_owned());
    }
    let racks_verb = matches!(
        command,
        Command::RacksSnapshot { .. }
            | Command::RacksWatch { .. }
            | Command::NsMetrics { .. }
            | Command::JobReprocess { .. }
            | Command::RacksSessionCreate { .. }
            | Command::KeyList { .. }
            | Command::KeyShow { .. }
            | Command::RestoreCreate { .. }
            | Command::RestoreShow { .. }
            | Command::RestoreAbort { .. }
            | Command::NsSecurityProfileSet { .. }
            | Command::NsRoleBindingGrant { .. }
            | Command::NsRoleBindingRevoke { .. }
            | Command::BucketIntegrityShow { .. }
            | Command::BucketIntegritySet { .. }
            | Command::BackupPolicyCreate { .. }
            | Command::BackupPolicyShow { .. }
            | Command::BackupPolicyVerify { .. }
            | Command::BackupCreate { .. }
            | Command::BackupShow { .. }
            | Command::BucketOwnershipTransfer { .. }
            | Command::KeyRotate { .. }
            | Command::KeyRevoke { .. }
            | Command::BackupExport { .. }
            | Command::BackupExportShow { .. }
    );
    // S2.19 slice 15: the plugin binding verbs take --namespace and --bucket-id (the tenant is the caller's own)
    let pb_verb = matches!(
        command,
        Command::PluginBindingCreate { .. }
            | Command::PluginBindingShow { .. }
            | Command::PluginBindingEnable { .. }
            | Command::PluginBindingDisable { .. }
            | Command::PluginBindingConfigShow { .. }
            | Command::PluginBindingConfigSet { .. }
            | Command::PluginBindingConfigOptions { .. }
    );
    if (tenant.is_some() || (namespace.is_some() && !racks_verb && !pb_verb))
        && !matches!(
            command,
            Command::Search(_)
                | Command::UserCreate { .. }
                | Command::IndexList { .. }
                | Command::BucketVersions { .. }
                | Command::UsageMetered(_)
                | Command::Inventory(_)
                | Command::LimitsSet { .. }
                // S2.19 tenant verbs: a tenant user's S3 key takes --tenant and --namespace
                | Command::UserCredentialCreate { .. }
                | Command::UserCredentialRevoke { .. }
        )
        // S2.19 slice C17: the `tenant plugin-installations` verbs take --tenant, never --namespace; so does the S2.19
        // tenant verbs' `namespace create`
        && !(namespace.is_none()
            && matches!(
                command,
                Command::TenantInstallationCreate { .. }
                    | Command::TenantInstallationList { .. }
                    | Command::TenantInstallationShow { .. }
                    | Command::TenantInstallationEnable { .. }
                    | Command::TenantInstallationDisable { .. }
                    | Command::NamespaceCreate { .. }
            ))
    {
        return Err(
            "--tenant and --namespace belong to `search`, `index list`, `bucket versions`, `usage metered`, the `tenant`, \
             `namespace`, `bucket` and `user` show and list verbs, `user s3-credentials create|revoke`, the `tenant`, `namespace` and `user` limits verbs and the `tenant` and `namespace` usage show verbs only (--tenant also to the `tenant plugin-installations` verbs and `namespace create`; --namespace also to `racks snapshot`, `racks watch`, `metrics`, `job reprocess`, \
             `bucket integrity show|set`, the `namespace` verbs and the `bucket plugin-bindings` verbs, whose tenant is the caller's own)"
                .to_owned(),
        );
    }
    if (usage_from, usage_to, usage_meter, usage_after, usage_limit)
        != (None, None, None, None, None)
        && !matches!(command, Command::UsageMetered(_))
    {
        return Err(
            "--from, --to, --meter, --after and --limit belong to `usage metered` only".to_owned(),
        );
    }
    // S2.19 slice 14: the limits verbs took their own ID options (Inventory::parse refused any other)
    if user.is_some()
        && !matches!(
            command,
            Command::Inventory(Inventory::UserShow { .. } | Inventory::Limits(_))
                | Command::LimitsSet { .. }
                | Command::UserCredentialCreate { .. }
                | Command::UserCredentialRevoke { .. }
        )
    {
        return Err(
            "--user belongs to `user show`, `user limits show|set` and `user s3-credentials create|revoke` only"
                .to_owned(),
        );
    }
    if (count_value.is_some() || duration.is_some())
        && !matches!(command, Command::RacksWatch { .. })
    {
        return Err("--count <n> and --duration belong to `racks watch` only".to_owned());
    }
    if (bucket.is_some()
        || prefix.is_some()
        || content_type.is_some()
        || size_min.is_some()
        || size_max.is_some()
        || count
        || !facets.is_empty())
        && !matches!(command, Command::Search(_))
    {
        return Err(
            "--bucket, --prefix, --content-type, --size-min, --size-max, --count and --facet belong to `search` only"
                .to_owned(),
        );
    }
    if bucket_id.is_some()
        && !pb_verb
        && !matches!(
            command,
            Command::IndexList { .. }
                | Command::BucketVersions { .. }
                | Command::JobReprocess { .. }
                | Command::Inventory(Inventory::BucketShow { .. })
                | Command::BucketIntegrityShow { .. }
                | Command::BucketIntegritySet { .. }
                | Command::BucketOwnershipTransfer { .. }
        )
    {
        return Err(
            "--bucket-id belongs to `index list`, `bucket versions`, `bucket show`, `bucket integrity show|set`, `bucket \
             ownership transfer` and the `bucket plugin-bindings` verbs only (and `job reprocess`)"
                .to_owned(),
        );
    }
    if (object_key.is_some() || version_id.is_some())
        && !matches!(command, Command::JobReprocess { .. })
    {
        return Err("--object-key and --version-id belong to `job reprocess` only".to_owned());
    }
    // S2.19 slice 2: the `login --username` and `accounts create` arms took --password-ssm; one left was given elsewhere
    if password_ssm.is_some() {
        return Err(
            "--password-ssm belongs to `login --username` and `accounts create` only".to_owned(),
        );
    }
    if password_prompt && !matches!(command, Command::Login { .. }) {
        return Err("--password-prompt belongs to `login --username` only".to_owned());
    }
    if (subject.is_some() || key_file.is_some() || key_ssm.is_some())
        && !matches!(command, Command::KeyLogin { .. })
    {
        return Err("--subject, --key-file and --key-ssm belong to `login` only".to_owned());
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
        Some(SecretSource::Ssm(r)) => {
            if matches!(
                command,
                Command::Login { .. } | Command::KeyLogin { .. } | Command::Logout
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
    if (username.is_some() || password_file.is_some())
        && !matches!(command, Command::Login { .. })
        && !(username.is_none() && matches!(command, Command::AccountCreate { .. }))
    {
        return Err(
            "--username and --password-file belong to `login` only (--password-file also to `accounts create`)"
                .to_owned(),
        );
    }
    if node_flag.is_some()
        && !matches!(
            command,
            Command::NodeOwnership(_)
                | Command::NodeTopology(_)
                | Command::NodeResourcePolicy(_)
                | Command::NodeReservations(_)
                | Command::NodeInventory(_)
                | Command::NodeAccelerators(_)
                | Command::NodeStorageDiscoveries(_)
                | Command::NodeStoragePoolAdopt { .. }
                | Command::PlatformBaseline(_)
        )
    {
        return Err(
            "--node belongs to `node ownership list`, `node topology show`, \
                    `node resource-policy get`, `node reservations show`, `node inventory show`, \
                    `node accelerators show`, `node storage-discoveries show`, `node storage-pools adopt` and \
                    `platform baseline show` only"
                .to_owned(),
        );
    }
    if output_file.is_some() && !matches!(command, Command::SupportBundleCreate { .. }) {
        return Err("--output-file belongs to `system support-bundle create` only".to_owned());
    }
    if su_kind.is_some() {
        return Err(
            "--kind belongs to `service-upgrades plan` and `config webhook-file put` only"
                .to_owned(),
        );
    }
    // S2.19 slice 10b: `upgrades show --wait` takes the service upgrade's wait form (--wait alone, --wait-timeout-s)
    let su_start = matches!(
        command,
        Command::ServiceUpgradeStart { .. } | Command::CoreUpgradeShow(_)
    );
    if wait_timeout_s.is_some() && !(su_start && wait_flag.is_some()) {
        return Err(
            "--wait-timeout-s belongs to `service-upgrades start <upgrade_id> --wait` and `upgrades show \
             <upgrade_id> --wait` only"
                .to_owned(),
        );
    }
    // S2.19 slice 9: the three installation verbs whose 2xx names an operation take `operations show`'s form
    if wait_flag.is_some()
        && !matches!(command, Command::OperationShow(_))
        && !accepted_operation_verb(&command)
        && !su_start
    {
        return Err(
            "--wait belongs to `operations show <op_id>`, `plugins install`, `plugins installations set-state`, \
             `plugins installations revoke`, `service-upgrades start <upgrade_id>` and `upgrades show \
             <upgrade_id>` only"
                .to_owned(),
        );
    }
    let wait = if su_start {
        wait_flag
            .map(|w| service_upgrade_wait(w, wait_timeout_s))
            .transpose()?
    } else {
        wait_flag.map(wait_limit).transpose()?
    };
    // S7-R2: an explicit flag overrides the profile's value, one by one
    let output = match output_flag.map(output).transpose()? {
        Some(o) => o,
        None => fb.output.unwrap_or_default(),
    };
    let endpoint = endpoint
        .or(fb.endpoint.as_deref())
        .ok_or("--endpoint is required")?;
    let (host, port) = parse_endpoint(endpoint)
        .ok_or_else(|| format!("--endpoint {endpoint} is not https://host[:port]"))?;
    let ca_file = ca_file
        .map(PathBuf::from)
        .or_else(|| fb.ca_file.clone())
        .ok_or("--ca-file is required")?;
    Ok(Remote {
        host,
        port,
        ca_file,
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
        wait,
    })
}

/// The pin the CA file names.
///
/// # Errors
/// A message naming the file.
pub(crate) fn load_pin(r: &Remote) -> Result<MgmtPin, String> {
    let shown = r.ca_file.display();
    let pem = std::fs::read(&r.ca_file).map_err(|e| format!("cannot read {shown}: {e}"))?;
    let certs =
        pem_certificates(&pem).map_err(|_| format!("{shown} is not a PEM certificate file"))?;
    let [mk] = certs.as_slice() else {
        return Err(format!(
            "{shown} must hold exactly one certificate, the node's MK"
        ));
    };
    MgmtPin::from_mk_certificate(mk)
        .map_err(|_| format!("{shown} is not a node MK certificate (CN mk.<node_id>)"))
}

/// Whether a file's owner is the caller (S7-R3): injected so tests can stand in another owner.
pub(crate) type OwnerCheck = dyn Fn(&std::fs::Metadata) -> bool;

/// Whether this process owns the file `meta` describes, by SEAM-13's one fail-closed rule (INV-ID-58): the effective
/// uid, refused when it cannot be read or is the overflow uid of an unmapped namespace.
pub(crate) fn process_owns(meta: &std::fs::Metadata) -> bool {
    nv_stx_identity::keystore::check_owned_by_process(meta).is_ok()
}

/// The access token in `path`: the file must be a regular file (never a link) of mode 0600 or stricter that `owned`
/// accepts, holding one token line.
///
/// # Errors
/// A message naming the file, never its content.
pub(crate) fn load_token(path: &Path, owned: &OwnerCheck) -> Result<String, String> {
    let shown = path.display();
    let text = read_secret_file(path, owned)?;
    token_line(&text)
        .map(str::to_owned)
        .ok_or_else(|| format!("{shown} must hold exactly one token line"))
}

/// The token `text` holds: one line of visible ASCII, one trailing newline allowed, so nothing in it can end the
/// `Authorization` header.
fn token_line(text: &str) -> Option<&str> {
    let token = text.strip_suffix('\n').unwrap_or(text);
    (!token.is_empty() && token.bytes().all(|b| (0x21..=0x7e).contains(&b))).then_some(token)
}

/// The bearer token `--token-ssm` names (S2.19 slice 2): the profile's `ssm_helper` reads it over a pipe
/// ([`crate::secrets::fetch`]), held to [`load_token`]'s content rule. Every refusal is a usage error (2), before
/// anything is sent.
///
/// # Errors
/// The exit code and a message naming the parameter, never a value.
pub(crate) fn ssm_bearer(r: &SsmRef) -> Result<String, (u8, String)> {
    let value = crate::secrets::fetch(r).map_err(|e| (EXIT_USAGE, e))?;
    std::str::from_utf8(&value.0)
        .ok()
        .and_then(token_line)
        .map(str::to_owned)
        .ok_or_else(|| {
            (
                EXIT_USAGE,
                format!(
                    "SSM parameter {} must hold exactly one token line; nothing was sent",
                    r.name
                ),
            )
        })
}

/// The bearer of a verb: `--token-ssm`'s ([`ssm_bearer`]), else the token file's ([`load_bearer`]), else none.
///
/// # Errors
/// The exit code and a message, never a token.
pub(crate) fn bearer(
    ssm: Option<&SsmRef>,
    file: Option<&Path>,
    owned: &OwnerCheck,
) -> Result<Option<String>, (u8, String)> {
    match (ssm, file) {
        (Some(r), _) => ssm_bearer(r).map(Some),
        (None, Some(p)) => load_bearer(p, owned).map(Some),
        (None, None) => Ok(None),
    }
}

/// The bearer token in `path` by [`load_token`]'s rules, with the exit a refusal takes (SEAM-20 §3.26).
///
/// A token file that does not exist means no session: `unauthenticated`, exit 3, so a caller can tell "log in first"
/// from a broken file. Every other refusal (a link, a wider mode, another owner, bad content, an unreadable path) is
/// a usage error, exit 2.
///
/// # Errors
/// The exit code and a message naming the file, never its content.
pub(crate) fn load_bearer(path: &Path, owned: &OwnerCheck) -> Result<String, (u8, String)> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err((
            exit_code(ErrorKind::Unauthenticated, Effect::None).unwrap_or(EXIT_USAGE),
            format!(
                "{}: no session: the token file does not exist (run `nv-stxctl login`)",
                path.display()
            ),
        )),
        // a file that vanished after this check is refused below as unreadable (2), never read
        _ => load_token(path, owned).map_err(|e| (EXIT_USAGE, e)),
    }
}

/// The whole content of the secret file `path` (a token, a password), read by the token file's rules: a regular file,
/// never a link, of mode 0600 or stricter, that `owned` accepts.
///
/// # Errors
/// A message naming the file, never its content.
pub(crate) fn read_secret_file(path: &Path, owned: &OwnerCheck) -> Result<String, String> {
    let shown = path.display();
    let mut file = open_secret_file(path, owned)?;
    let mut text = String::new();
    // a read error's text is the OS's, never the file's bytes; invalid UTF-8 is reported without them
    file.read_to_string(&mut text)
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    Ok(text)
}

/// The secret file `path` opened by [`read_secret_file`]'s rules (a regular file, never a link, of mode 0600 or
/// stricter, that `owned` accepts), nothing read yet: for a caller that reads it into a buffer of its own.
///
/// # Errors
/// A message naming the file, never its content.
pub(crate) fn open_secret_file(path: &Path, owned: &OwnerCheck) -> Result<std::fs::File, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let shown = path.display();
    let named = std::fs::symlink_metadata(path).map_err(|e| format!("cannot read {shown}: {e}"))?;
    if !named.is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    // std only, no per-architecture O_NOFOLLOW (as core.rs's lock): the opened file must be the very file the path
    // named, so a link swapped in after the check above is refused
    let file = std::fs::File::open(path).map_err(|e| format!("cannot read {shown}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    if !meta.is_file() || meta.dev() != named.dev() || meta.ino() != named.ino() {
        return Err(format!("{shown} is not a regular file"));
    }
    // SEAM-17 INV-MGT-37: a secret comes from a TTY, a descriptor or a 0600 file, never one others can read
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{shown} must have mode 0600 (no group or other access)"
        ));
    }
    // SEAM-17 INV-MGT-37: the caller's own file only (S7-R3), never one another user could have placed
    if !owned(&meta) {
        return Err(format!("{shown} is not owned by the caller"));
    }
    Ok(file)
}

/// A new account's password (S0.7 WP-M0-07 task 7) from `path`, under [`load_token`]'s file rules (a regular file of
/// mode 0600 or stricter that `owned` accepts): one line, its trailing newline dropped. Spaces are kept (a passphrase);
/// the node checks the password rule.
///
/// # Errors
/// A message naming the file, never its content.
pub(crate) fn load_password(path: &Path, owned: &OwnerCheck) -> Result<String, String> {
    let shown = path.display();
    let text = read_secret_file(path, owned)?;
    let password = text.strip_suffix('\n').unwrap_or(&text);
    if password.is_empty() || password.contains(['\n', '\r']) {
        return Err(format!("{shown} must hold exactly one password line"));
    }
    Ok(password.to_owned())
}

/// The `Host` header for the endpoint.
fn host_header(r: &Remote) -> String {
    if r.host.contains(':') {
        format!("[{}]:{}", r.host, r.port)
    } else {
        format!("{}:{}", r.host, r.port)
    }
}

/// Why a request was not built.
fn request_error(e: RequestError, host_header: &str) -> String {
    match e {
        RequestError::Token => "the token file holds a byte that is not visible ASCII".to_owned(),
        RequestError::Host => format!("{host_header}: not a valid Host header"),
        RequestError::UploadId => "not an upload ID (pu_…)".to_owned(),
        RequestError::IdempotencyKey => "not a valid Idempotency-Key".to_owned(),
    }
}

/// A request that got no answer; `sent` once a request byte may have reached the node (after the verified handshake).
#[derive(Debug)]
pub(crate) struct Failure {
    pub(crate) msg: String,
    pub(crate) sent: bool,
}

/// The exit of `f`: a mutation that may have reached the node is `outcome_unknown` (12), everything else is
/// `transport_failure` with nothing done (13).
pub(crate) fn transport_exit(f: &Failure, mutation: bool) -> u8 {
    // SEAM-20 INV-ERR-14: a missing response to a mutation is never success and never "nothing done"
    if mutation && f.sent {
        exit_code(ErrorKind::OutcomeUnknown, Effect::Unknown).unwrap_or(EXIT_INTERNAL)
    } else {
        EXIT_TRANSPORT
    }
}

/// Reports `f` on `err`.
fn report_failure(r: &Remote, f: &Failure, err: &mut impl Write) {
    let what = if f.sent {
        "no response"
    } else {
        "no verified connection"
    };
    let _ = writeln!(err, "nv-stxctl: {}:{}: {what}: {}", r.host, r.port, f.msg);
}

/// The node's identity line, once a response came over the verified connection.
fn print_identity(r: &Remote, pin: MgmtPin, err: &mut impl Write) {
    crate::agent::seen_node(pin.node_id.to_text());
    let _ = writeln!(
        err,
        "node {} fingerprint {} (verified: mgmt-tls-v1, pinned by {})",
        pin.node_id.to_text(),
        pin.fingerprint.display(),
        r.ca_file.display()
    );
}

/// Sends the request `parts` (written in order) over a new pinned connection; returns the status and body.
fn exchange(r: &Remote, pin: MgmtPin, parts: &[&[u8]]) -> Result<(u16, Vec<u8>), Failure> {
    let mut cfg = mgmt_client_config(pin).map_err(|e| Failure {
        msg: e.to_string(),
        sent: false,
    })?;
    // the agent serves HTTP/1.1 only so far
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    exchange_over(&r.host, r.port, cfg, parts)
}

/// [`exchange`] over any verified client configuration `cfg` (the node's `mgmt-tls-v1` pin, or the console's
/// `console-tls-v1` anchor pin, [`crate::console`]): one connection to `host:port`, the handshake completed before any
/// request byte is written.
pub(crate) fn exchange_over(
    host: &str,
    port: u16,
    cfg: rustls::ClientConfig,
    parts: &[&[u8]],
) -> Result<(u16, Vec<u8>), Failure> {
    let lost = |msg: String| Failure { msg, sent: true };
    // S2.19 slice 2: the envelope's endpoint and key (recorded only while an envelope is being built)
    crate::agent::seen_request(|| format!("https://{host}:{port}"), parts.first().copied());
    let mut tls = connect_over(host, port, cfg)?;
    for part in parts {
        tls.write_all(part).map_err(|e| lost(e.to_string()))?;
    }
    tls.flush().map_err(|e| lost(e.to_string()))?;
    let mut resp = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(chunk.get(..n).unwrap_or_default());
                if resp.len() > MAX_RESPONSE {
                    return Err(lost("response larger than 1 MiB".to_owned()));
                }
            }
            // a peer that closes without close_notify after a complete Connection: close response
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !resp.is_empty() => break,
            Err(e) => return Err(lost(e.to_string())),
        }
    }
    let (status, at) =
        response_head(&resp)?.ok_or_else(|| lost("no complete HTTP response".to_owned()))?;
    crate::agent::seen_response(status, resp.get(..at).unwrap_or_default());
    Ok((status, resp.get(at..).unwrap_or_default().to_vec()))
}

/// The status of a response that starts `resp`, and where its body starts; `None` while the head is incomplete.
///
/// # Errors
/// A head that is not an HTTP/1 status line in UTF-8.
fn response_head(resp: &[u8]) -> Result<Option<(u16, usize)>, Failure> {
    let lost = |msg: &str| Failure {
        msg: msg.to_owned(),
        sent: true,
    };
    let Some(at) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = std::str::from_utf8(resp.get(..at).unwrap_or_default())
        .map_err(|_| lost("response head is not UTF-8"))?;
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|_| head.starts_with("HTTP/1."))
        .ok_or_else(|| lost("no HTTP status line"))?;
    Ok(Some((status, at.saturating_add(4))))
}

/// One verified connection to `host:port` under `cfg`, its handshake completed before any request byte is written,
/// with [`IO_TIMEOUT`] on reads and writes.
///
/// # Errors
/// A [`Failure`] with nothing sent.
fn connect_over(
    host: &str,
    port: u16,
    cfg: rustls::ClientConfig,
) -> Result<StreamOwned<ClientConnection, TcpStream>, Failure> {
    let unsent = |msg: String| Failure { msg, sent: false };
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| unsent(format!("{host}: {e}")))?
        .next()
        .ok_or_else(|| unsent(format!("{host}: no address")))?;
    let tcp = TcpStream::connect_timeout(&addr, IO_TIMEOUT)
        .map_err(|e| unsent(format!("{addr}: {e}")))?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| unsent(e.to_string()))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| unsent(e.to_string()))?;
    let name = ServerName::try_from(host.to_owned()).map_err(|e| unsent(format!("{host}: {e}")))?;
    let conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| unsent(e.to_string()))?;
    let mut tls = StreamOwned::new(conn, tcp);
    // the handshake first, so a refused pin is told apart from a request that may have reached the node
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| unsent(e.to_string()))?;
    }
    Ok(tls)
}

/// `events watch` (G1-R6, G1-R7): `GET /v1/events` with `Last-Event-ID` when given, over one verified connection. A
/// 200 prints each event as it arrives, one line `<id> <event> <data>` (`-` for no ID; a control character prints as
/// `?`), and exits 0 when the node ends the stream or when `max` has passed. Any other status prints its body and exits
/// by its problem, as every verb does. A read that sees no byte (event or heartbeat) for twice the node's heartbeat
/// interval, or a connection that fails, is a transport failure (13); nothing was changed, so never "outcome unknown".
#[allow(clippy::too_many_arguments)]
fn events_watch(
    r: &Remote,
    pin: MgmtPin,
    host: &str,
    token: Option<&str>,
    last_event_id: Option<&str>,
    max: Duration,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let req = match events_request(host, token, USER_AGENT, last_event_id) {
        Ok(q) => q,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}", request_error(e, host));
            return EXIT_USAGE;
        }
    };
    let mut cfg = match mgmt_client_config(pin) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_TRANSPORT;
        }
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let deadline = Instant::now() + max;
    // the node writes at least a heartbeat every HEARTBEAT_SECONDS while the stream is open
    let silence = Duration::from_secs(HEARTBEAT_SECONDS.saturating_mul(2));
    let mut tls = match connect_over(&r.host, r.port, cfg) {
        Ok(t) => t,
        Err(f) => return fail(r, f, err),
    };
    if let Err(e) = tls.write_all(req.as_bytes()).and_then(|()| tls.flush()) {
        return fail(
            r,
            Failure {
                msg: e.to_string(),
                sent: true,
            },
            err,
        );
    }
    let mut resp = Vec::new();
    let mut head: Option<(u16, usize)> = None;
    let mut parser = SseParser::default();
    let mut chunk = [0u8; 8192];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        if let Err(e) = tls.sock.set_read_timeout(Some(left.min(silence))) {
            return fail(
                r,
                Failure {
                    msg: e.to_string(),
                    sent: true,
                },
                err,
            );
        }
        let n = match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && head.is_some() => break,
            // the watch's own bound passed while the node was quiet: a clean end
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && Instant::now() >= deadline =>
            {
                break;
            }
            Err(e) => {
                return fail(
                    r,
                    Failure {
                        msg: e.to_string(),
                        sent: true,
                    },
                    err,
                );
            }
        };
        let bytes = chunk.get(..n).unwrap_or_default();
        match head {
            Some((200, _)) => print_events(&mut parser, bytes, out),
            Some(_) => {
                resp.extend_from_slice(bytes);
                if resp.len() > MAX_RESPONSE {
                    return fail(
                        r,
                        Failure {
                            msg: "response larger than 1 MiB".to_owned(),
                            sent: true,
                        },
                        err,
                    );
                }
            }
            None => {
                resp.extend_from_slice(bytes);
                match response_head(&resp) {
                    Ok(Some((status, at))) => {
                        head = Some((status, at));
                        print_identity(r, pin, err);
                        if status == 200 {
                            let rest = resp.split_off(at);
                            print_events(&mut parser, &rest, out);
                        }
                    }
                    Ok(None) if resp.len() > MAX_RESPONSE => {
                        return fail(
                            r,
                            Failure {
                                msg: "no complete HTTP response".to_owned(),
                                sent: true,
                            },
                            err,
                        );
                    }
                    Ok(None) => {}
                    Err(f) => return fail(r, f, err),
                }
            }
        }
    }
    match head {
        Some((200, _)) => 0,
        Some((status, at)) => {
            print_body(r, resp.get(at..).unwrap_or_default(), out);
            let _ = writeln!(err, "HTTP {status}");
            problem_exit(resp.get(at..).unwrap_or_default())
        }
        None => fail(
            r,
            Failure {
                msg: "no complete HTTP response".to_owned(),
                sent: true,
            },
            err,
        ),
    }
}

/// Reports a failed watch: a watch changes nothing, so every failure is a transport failure, never "outcome unknown".
fn fail(r: &Remote, f: Failure, err: &mut impl Write) -> u8 {
    report_failure(r, &f, err);
    EXIT_TRANSPORT
}

/// Feeds `bytes` of an event stream to `parser` and prints each complete event as one line.
fn print_events(parser: &mut SseParser, bytes: &[u8], out: &mut impl Write) {
    let clean = |s: &str| -> String {
        s.chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect()
    };
    for e in parser.push(bytes) {
        let id = e.id.as_deref().map_or_else(|| "-".to_owned(), clean);
        let _ = writeln!(out, "{id} {} {}", clean(&e.event), clean(&e.data));
    }
    let _ = out.flush();
}

/// The exit code of a non-2xx response: its problem's kind and effect, else 1.
pub(crate) fn problem_exit(body: &[u8]) -> u8 {
    let Ok(p) = serde_json::from_slice::<Problem>(body) else {
        return EXIT_INTERNAL;
    };
    problem_exit_of(&p)
}

/// The exit of the problem `p`: its kind and effect, else 1.
fn problem_exit_of(p: &Problem) -> u8 {
    (0u16..=255)
        .filter_map(ErrorKind::from_wire)
        .find(|k| k.public_code() == p.code)
        .and_then(|k| exit_code(k, p.effect))
        .unwrap_or(EXIT_INTERNAL)
}

/// The exit of a registered code `name` whose effect is none (nothing was installed or done), else 1.
pub(crate) fn code_exit(name: &str) -> u8 {
    registry::lookup_name(name)
        .and_then(|e| exit_code(e.kind(), Effect::None))
        .unwrap_or(EXIT_INTERNAL)
}

/// The pacing of `operations show --wait` (WP-D1-14): the first pause, doubled after each poll up to `cap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pace {
    /// The pause after the first poll.
    pub(crate) first: Duration,
    /// The longest pause.
    pub(crate) cap: Duration,
}

impl Pace {
    /// The CLI's pacing: 250 ms, doubling, at most 5 s.
    pub(crate) const REAL: Pace = Pace {
        first: Duration::from_millis(250),
        cap: Duration::from_secs(5),
    };
}

/// The members of an `Operation` the wait reads; a view tolerates the members it does not know (XO ruling,
/// 8 November 2026), so there is no `deny_unknown_fields`.
#[derive(serde::Deserialize)]
struct OperationPoll {
    /// The snake_case state.
    state: String,
    /// Present on a failed operation.
    #[serde(default)]
    error: Option<OperationPollError>,
}

/// `error` of a failed operation.
#[derive(serde::Deserialize)]
struct OperationPollError {
    /// The registered SEAM-20 code.
    #[serde(default)]
    detail_code: Option<String>,
}

/// `operations show <id> --wait` (WP-D1-14): per SEAM-17 §3.24.1, `GET /v1/operations/{id}` repeated, each on its own
/// verified connection, with `pace`'s backoff, until the state is terminal or `limit` (counted from the first request)
/// is reached. One stderr line per state change; stdout is the last body, printed once.
///
/// Exits (SEAM-20 §3.26): succeeded 0; failed by its `error.detail_code` (1 without one); cancelled 13; still not
/// terminal at the limit 17; a refusal by its problem; a transport failure 13; a body without a known state 1.
///
/// `accepted` (S2.19 slice 9): the operation is an installation verb's, whose 2xx already arrived on a verified
/// connection. The identity line is then not printed again, and a poll that gets no answer exits 17 (SEAM-20
/// INV-ERR-26: accepted, outcome unread), never 13, which would say nothing was done.
#[allow(clippy::too_many_arguments)]
fn wait_operation(
    r: &Remote,
    pin: MgmtPin,
    host: &str,
    token: Option<&str>,
    id: &str,
    limit: Duration,
    pace: Pace,
    accepted: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let target = format!("{OPERATIONS_PATH}/{id}");
    let start = Instant::now();
    let deadline = start.checked_add(limit).unwrap_or(start);
    let mut pause = pace.first;
    let mut shown: Option<String> = None;
    let mut identified = accepted;
    loop {
        let req = match get_request(&target, host, token, USER_AGENT) {
            Ok(q) => q,
            Err(e) => {
                let _ = writeln!(err, "nv-stxctl: {}", request_error(e, host));
                return EXIT_USAGE;
            }
        };
        let (status, body) = match exchange(r, pin, &[req.as_bytes()]) {
            Ok(a) => a,
            Err(f) => {
                report_failure(r, &f, err);
                if accepted {
                    let _ = writeln!(
                        err,
                        "operation {id}: accepted, outcome not read; `operations show {id}` reads it"
                    );
                    return EXIT_ACCEPTED;
                }
                // a GET is not a mutation: nothing was done
                return transport_exit(&f, false);
            }
        };
        if !identified {
            print_identity(r, pin, err);
            identified = true;
        }
        if !(200..300).contains(&status) {
            print_body(r, &body, out);
            let _ = writeln!(err, "HTTP {status}");
            return problem_exit(&body);
        }
        let poll = serde_json::from_slice::<OperationPoll>(&body)
            .ok()
            .and_then(|p| {
                let s = serde_json::from_value::<OperationState>(serde_json::Value::String(
                    p.state.clone(),
                ))
                .ok()?;
                Some((s, p))
            });
        let Some((state, poll)) = poll else {
            print_body(r, &body, out);
            let _ = writeln!(
                err,
                "nv-stxctl: HTTP {status} without an operation in a known state"
            );
            return EXIT_INTERNAL;
        };
        if shown.as_deref() != Some(poll.state.as_str()) {
            let _ = writeln!(err, "operation {id}: {}", poll.state);
            shown = Some(poll.state.clone());
        }
        match state {
            OperationState::Succeeded => {
                print_body(r, &body, out);
                return 0;
            }
            OperationState::Failed => {
                print_body(r, &body, out);
                let code = poll.error.and_then(|e| e.detail_code);
                return match code {
                    Some(c) => {
                        let _ = writeln!(err, "operation {id}: failed: {c}");
                        code_exit(&c)
                    }
                    None => EXIT_INTERNAL,
                };
            }
            OperationState::Cancelled => {
                print_body(r, &body, out);
                return exit_code(ErrorKind::Cancelled, Effect::None).unwrap_or(EXIT_INTERNAL);
            }
            OperationState::Queued
            | OperationState::Running
            | OperationState::Cancelling
            | OperationState::AwaitingReconciliation => {}
        }
        let now = Instant::now();
        if now >= deadline {
            print_body(r, &body, out);
            let _ = writeln!(
                err,
                "operation {id}: still {} after {} s; `operations show {id}` reads the outcome",
                poll.state,
                limit.as_secs()
            );
            // SEAM-20 INV-ERR-26: an accepted operation is never reported as complete
            return EXIT_ACCEPTED;
        }
        // never past the deadline: the last poll lands on it
        std::thread::sleep(pause.min(deadline.saturating_duration_since(now)));
        pause = pause.saturating_mul(2).min(pace.cap);
    }
}

/// `service-upgrades start <id> --wait` (storage admission by nv-stxctl): the start's own 2xx answer is the first view;
/// then `GET /v1/system/service-upgrades/{id}` every [`SERVICE_UPGRADE_POLL`] (at most `pace.cap`), each on its own
/// verified connection, until the state is terminal or `limit` (counted from the start's answer) is reached. Every
/// view is read with `nv-stx-mgmt-api`'s `ServiceUpgradeView` and held to its `check`, so the states and their rules
/// are the route's own. One stderr line per state change; stdout is the last view, printed once.
///
/// A `GET` that got no answer, or a 5xx or 429 answer, is retried within the limit (a node restart mid-admission is
/// normal; one stderr line per distinct failure); any other refusal ends the wait by its problem. The start is never
/// sent again.
///
/// Exits: `activated` (data-service) or `installed` (native-dependency) 0; `failed` by its `failure` problem's kind and
/// effect, never 0; still `planned` or `installing` at the limit 17 (SEAM-20 INV-ERR-26: accepted, not complete; the
/// upgrade continues on the node); an answer that is not this upgrade's valid view 1; a refusal by its problem.
#[allow(clippy::too_many_arguments)]
fn wait_service_upgrade(
    r: &Remote,
    pin: MgmtPin,
    host: &str,
    token: Option<&str>,
    id: &str,
    started: &[u8],
    limit: Duration,
    pace: Pace,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let target = service_upgrade_target(id);
    let start = Instant::now();
    let deadline = start.checked_add(limit).unwrap_or(start);
    let interval = SERVICE_UPGRADE_POLL.min(pace.cap);
    let mut shown: Option<ServiceUpgradeState> = None;
    let mut last_view: Vec<u8> = Vec::new();
    let mut retrying: Option<String> = None;
    let mut fresh = Some(started.to_vec());
    loop {
        if let Some(body) = fresh.take() {
            let view = serde_json::from_slice::<ServiceUpgradeView>(&body)
                .ok()
                .filter(|v| v.check().is_ok() && v.upgrade_id.to_string() == id);
            let Some(view) = view else {
                print_body(r, &body, out);
                let _ = writeln!(
                    err,
                    "nv-stxctl: service upgrade {id}: the answer is not this upgrade's valid service-upgrade view"
                );
                return EXIT_INTERNAL;
            };
            retrying = None;
            if shown != Some(view.state) {
                let _ = writeln!(err, "service upgrade {id}: {}", view.state.as_str());
                shown = Some(view.state);
            }
            match view.state {
                ServiceUpgradeState::Activated | ServiceUpgradeState::Installed => {
                    print_body(r, &body, out);
                    return 0;
                }
                ServiceUpgradeState::Failed => {
                    print_body(r, &body, out);
                    // `check` holds `failure` present exactly in `failed`
                    let Some(p) = view.failure else {
                        return EXIT_INTERNAL;
                    };
                    let _ = writeln!(
                        err,
                        "service upgrade {id}: failed: {}: {}",
                        p.detail_code.as_deref().unwrap_or(p.code.as_str()),
                        p.detail
                    );
                    return problem_exit_of(&p).max(EXIT_INTERNAL);
                }
                ServiceUpgradeState::Planned | ServiceUpgradeState::Installing => {}
            }
            last_view = body;
        }
        let now = Instant::now();
        if now >= deadline {
            if !last_view.is_empty() {
                print_body(r, &last_view, out);
            }
            let state = shown.map_or("unknown", ServiceUpgradeState::as_str);
            let _ = writeln!(
                err,
                "service upgrade {id}: still {state} after {} s; the upgrade continues on the node (`api get {target}` \
                 reads it)",
                limit.as_secs()
            );
            // SEAM-20 INV-ERR-26: an accepted upgrade is never reported as complete
            return EXIT_ACCEPTED;
        }
        // never past the deadline: the last look lands on it
        std::thread::sleep(interval.min(deadline.saturating_duration_since(now)));
        let req = match get_request(&target, host, token, USER_AGENT) {
            Ok(q) => q,
            Err(e) => {
                let _ = writeln!(err, "nv-stxctl: {}", request_error(e, host));
                return EXIT_USAGE;
            }
        };
        let failed = match exchange(r, pin, &[req.as_bytes()]) {
            Ok((status, body)) if (200..300).contains(&status) => {
                fresh = Some(body);
                None
            }
            Ok((status, _)) if status >= 500 || status == 429 => Some(format!("HTTP {status}")),
            Ok((status, body)) => {
                print_body(r, &body, out);
                let _ = writeln!(err, "HTTP {status}");
                return problem_exit(&body);
            }
            Err(f) => Some(format!("{}:{}: {}", r.host, r.port, f.msg)),
        };
        if let Some(why) = failed
            && retrying.as_deref() != Some(why.as_str())
        {
            let _ = writeln!(
                err,
                "service upgrade {id}: GET failed ({why}); retrying until the limit"
            );
            retrying = Some(why);
        }
    }
}

/// `upgrades show <id> --wait` (S2.19 slice 10b): `GET /v1/system/upgrades/{id}` every 2 s (at most `pace.cap`), each
/// on its own verified connection, until the state ends the wait or `limit` (counted from the first request) is
/// reached. Every view is read with `nv-stx-mgmt-api`'s `UpgradeView` and held to its `check`, so the states and their
/// rules are the route's own. One stderr line per state change; stdout is the last view, printed once.
///
/// A `GET` that got no answer, or a 5xx or 429 answer, is retried within the limit (the agent restarts during a core
/// upgrade; one stderr line per distinct failure); any other refusal ends the wait by its problem.
///
/// Exits: `completed` 0; `cancelled`, `reverted_uncommitted` or `superseded_by_loaded` 13 (the upgrade did not complete;
/// q134's `superseded_by_loaded` settles on the loaded core because `from`'s artifact is gone); a failed or
/// uncertain state (`failed_before_boundary`, `failed_after_boundary`, `activation_uncertain`, which need an operator)
/// by its `failure` problem's kind and effect, never 0; still in progress at the limit 17 (SEAM-20 INV-ERR-26: the
/// upgrade continues on the node); no view read at all by the limit 13; an answer that is not this upgrade's valid view
/// 1.
#[allow(clippy::too_many_arguments)]
fn wait_core_upgrade(
    r: &Remote,
    pin: MgmtPin,
    host: &str,
    token: Option<&str>,
    id: &str,
    limit: Duration,
    pace: Pace,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    use nv_stx_mgmt_api::upgrade::{CoreUpgradeState as S, UpgradeView};
    let target = format!("{}/{id}", nv_stx_mgmt_api::upgrade::UPGRADES_PATH);
    let start = Instant::now();
    let deadline = start.checked_add(limit).unwrap_or(start);
    let interval = SERVICE_UPGRADE_POLL.min(pace.cap);
    let mut shown: Option<S> = None;
    let mut last_view: Vec<u8> = Vec::new();
    let mut retrying: Option<String> = None;
    loop {
        let req = match get_request(&target, host, token, USER_AGENT) {
            Ok(q) => q,
            Err(e) => {
                let _ = writeln!(err, "nv-stxctl: {}", request_error(e, host));
                return EXIT_USAGE;
            }
        };
        let failed = match exchange(r, pin, &[req.as_bytes()]) {
            Ok((status, body)) if (200..300).contains(&status) => {
                let view = serde_json::from_slice::<UpgradeView>(&body)
                    .ok()
                    .filter(|v| v.check().is_ok() && v.upgrade_id.to_string() == id);
                let Some(view) = view else {
                    print_body(r, &body, out);
                    let _ = writeln!(
                        err,
                        "nv-stxctl: core upgrade {id}: the answer is not this upgrade's valid upgrade view"
                    );
                    return EXIT_INTERNAL;
                };
                retrying = None;
                if shown != Some(view.state) {
                    let _ = writeln!(err, "core upgrade {id}: {}", view.state.as_str());
                    shown = Some(view.state);
                }
                match view.state {
                    S::Completed => {
                        print_body(r, &body, out);
                        return 0;
                    }
                    S::Cancelled | S::RevertedUncommitted | S::SupersededByLoaded => {
                        print_body(r, &body, out);
                        return exit_code(ErrorKind::Cancelled, Effect::None)
                            .unwrap_or(EXIT_INTERNAL);
                    }
                    S::FailedBeforeBoundary | S::FailedAfterBoundary | S::ActivationUncertain => {
                        print_body(r, &body, out);
                        // `check` holds `failure` present exactly in these three states
                        let Some(p) = view.failure else {
                            return EXIT_INTERNAL;
                        };
                        let _ = writeln!(
                            err,
                            "core upgrade {id}: {}: {}: {}",
                            view.state.as_str(),
                            p.detail_code.as_deref().unwrap_or(p.code.as_str()),
                            p.detail
                        );
                        return problem_exit_of(&p).max(EXIT_INTERNAL);
                    }
                    S::Planned
                    | S::Started
                    | S::Draining
                    | S::Installing
                    | S::Restarting
                    | S::Committing => {}
                }
                last_view = body;
                None
            }
            Ok((status, _)) if status >= 500 || status == 429 => Some(format!("HTTP {status}")),
            Ok((status, body)) => {
                print_body(r, &body, out);
                let _ = writeln!(err, "HTTP {status}");
                return problem_exit(&body);
            }
            Err(f) => Some(format!("{}:{}: {}", r.host, r.port, f.msg)),
        };
        if let Some(why) = failed
            && retrying.as_deref() != Some(why.as_str())
        {
            let _ = writeln!(
                err,
                "core upgrade {id}: GET failed ({why}); retrying until the limit"
            );
            retrying = Some(why);
        }
        let now = Instant::now();
        if now >= deadline {
            if last_view.is_empty() {
                let _ = writeln!(
                    err,
                    "core upgrade {id}: no view read within {} s",
                    limit.as_secs()
                );
                return exit_code(ErrorKind::TransportFailure, Effect::None)
                    .unwrap_or(EXIT_INTERNAL);
            }
            print_body(r, &last_view, out);
            let state = shown.map_or("unknown", S::as_str);
            let _ = writeln!(
                err,
                "core upgrade {id}: still {state} after {} s; the upgrade continues on the node (`upgrades show \
                 {id}` reads it)",
                limit.as_secs()
            );
            // SEAM-20 INV-ERR-26: an accepted upgrade is never reported as complete
            return EXIT_ACCEPTED;
        }
        // never past the deadline: the last look lands on it
        std::thread::sleep(interval.min(deadline.saturating_duration_since(now)));
    }
}

/// `node show` without an ID (S6-R8): `GET /v1/readiness` with the same token, and the `node_id` it names. A refusal
/// is printed and exits as any response does; an answer without a valid `nd_…` ID is 1, and nothing more is sent.
fn readiness_node(
    r: &Remote,
    pin: MgmtPin,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<String, u8> {
    let req = get_request(READINESS_PATH, host, token, USER_AGENT).map_err(|e| {
        let _ = writeln!(err, "nv-stxctl: {}", request_error(e, host));
        EXIT_USAGE
    })?;
    let (status, body) = exchange(r, pin, &[req.as_bytes()]).map_err(|f| {
        report_failure(r, &f, err);
        transport_exit(&f, false)
    })?;
    if !(200..300).contains(&status) {
        print_identity(r, pin, err);
        print_body(r, &body, out);
        let _ = writeln!(err, "HTTP {status}");
        return Err(problem_exit(&body));
    }
    serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("node_id").and_then(|n| n.as_str()).map(str::to_owned))
        .filter(|id| NodeId::parse_text(id).is_ok())
        .ok_or_else(|| {
            let _ = writeln!(
                err,
                "nv-stxctl: HTTP {status}: the readiness answer names no node ID (nd_…)"
            );
            EXIT_INTERNAL
        })
}

/// Runs `r`, the token file's owner checked by [`process_owns`].
#[cfg(test)]
pub(crate) fn run(r: &Remote, out: &mut impl Write, err: &mut impl Write) -> u8 {
    run_with(r, &process_owns, out, err)
}

/// Runs `r`, the token file's owner checked by `owned`.
pub(crate) fn run_with(
    r: &Remote,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    run_paced(r, owned, Pace::REAL, out, err)
}

/// [`run_with`], `operations show --wait` paced by `pace` (tests pass a few milliseconds).
pub(crate) fn run_paced(
    r: &Remote,
    owned: &OwnerCheck,
    pace: Pace,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let pin = match load_pin(r) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    // WP-D1-14 task 2: login writes the token file and logout removes it, so neither reads it as a bearer here
    match &r.command {
        Command::Login { username, password } => {
            // WP-D1-14 (15): with --password-prompt the password is typed on stdin, which must be a terminal
            let stdin = io::stdin();
            let w = login::NodeWire { r, pin };
            return login::run_login(&w, username, password, stdin.as_fd(), owned, out, err);
        }
        Command::KeyLogin { subject, key } => {
            // the audience the node pins into the login, from the MK pin (never from the answer)
            let audience = format!("{}{}", login::NODE_AUDIENCE_PREFIX, pin.node_id.to_text());
            let w = login::NodeWire { r, pin };
            return login::run_key_login(&w, &audience, subject, key, owned, out, err);
        }
        Command::Logout => return login::run_logout(&login::NodeWire { r, pin }, owned, out, err),
        _ => {}
    }
    // S2.19 slice 2: `--token-ssm`'s token, else the token file's
    let token = match bearer(r.token_ssm.as_ref(), r.token_file.as_deref(), owned) {
        Ok(t) => t,
        Err((code, e)) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return code;
        }
    };
    let host = host_header(r);
    // WP-D1-14: without --wait the verb is the single GET below, unchanged
    if let (Command::OperationShow(id), Some(limit)) = (&r.command, r.wait) {
        return wait_operation(
            r,
            pin,
            &host,
            token.as_deref(),
            id,
            limit,
            pace,
            false,
            out,
            err,
        );
    }
    if let (Command::CoreUpgradeShow(id), Some(limit)) = (&r.command, r.wait) {
        return wait_core_upgrade(r, pin, &host, token.as_deref(), id, limit, pace, out, err);
    }
    let client = UploadClient {
        host_header: &host,
        bearer: token.as_deref(),
        user_agent: USER_AGENT,
    };
    // S6-R8, S6-R12: a node verb without an ID takes this node's ID from /v1/readiness first, on the same session
    let command = match &r.command {
        Command::NodeShow(None)
        | Command::NodeRoles(None)
        | Command::NodeServices(None)
        | Command::NodeCapabilities(None)
        | Command::NodeOwnership(None)
        | Command::NodeTopology(None)
        | Command::NodeResourcePolicy(None)
        | Command::NodeReservations(None)
        | Command::NodeInventory(None)
        | Command::NodeAccelerators(None)
        | Command::NodeStorageDiscoveries(None)
        | Command::NodeStoragePoolAdopt { node: None, .. }
        | Command::PlatformBaseline(None) => {
            match readiness_node(r, pin, &host, token.as_deref(), out, err) {
                Ok(id) => match r.command.on_node(id) {
                    Some(c) => c,
                    None => return EXIT_INTERNAL,
                },
                Err(code) => return code,
            }
        }
        c => c.clone(),
    };
    // S6-R26: the body sent after the head; the policy file's exact bytes for `trust update`, else nothing
    let mut payload = Vec::new();
    // WP-D1-14: the line a failed `trust update` ends with, naming its key and the replay
    let mut replay = None;
    // S2.19 slice C18: the new 0600 file a secret in the answer goes to, reserved before anything is sent (dropped,
    // and so removed, on every path that does not fill it)
    let mut reserved: Option<crate::secrets::SecretOut> = None;
    let (built, mutation) = match &command {
        // S2.19 slice 13 (plan §2 rule 9): declarative in every output mode (a new verb: no earlier bytes to keep)
        // CP-001 / S4.23 T2 (b) P1: read, merge, apply, in every output mode (a new form: no earlier bytes to keep)
        Command::ConfigApplyMerge { file, key } => {
            return declarative::config_merge::apply(
                (r, pin, &client),
                &host,
                token.as_deref(),
                (file, key.as_deref()),
                out,
                err,
            );
        }
        Command::TrustApply {
            file,
            key,
            dry_run,
            timestamp,
        } => {
            return declarative::trust::apply(
                r,
                pin,
                &client,
                &host,
                token.as_deref(),
                (file, key.as_deref(), *dry_run, timestamp.as_deref()),
                out,
                err,
            );
        }
        Command::TrustUpdate {
            file,
            if_match,
            key,
            retry,
            timestamp,
        } => {
            payload = match std::fs::read(file) {
                Ok(b) => b,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: cannot read {}: {e}", file.display());
                    return EXIT_USAGE;
                }
            };
            // F3 of #2150: the envelope's exact bytes as unpadded base64url, read once for every attempt
            let ts = match timestamp.as_deref().map(read_trust_timestamp).transpose() {
                Ok(t) => t,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_USAGE;
                }
            };
            // per SEAM-17 §3.24.1: the caller's key, else one from the OS CSPRNG; a failed source sends nothing
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            // WP-D1-14: `--retry` replays a retryable failure under this same key; without it, the one exchange below
            if *retry {
                return match client.trust_update_head(*if_match, &key, ts.as_deref(), payload.len())
                {
                    Ok(req) => trust_update_retrying(
                        r,
                        pin,
                        &req,
                        &payload,
                        *if_match,
                        &key,
                        ts.is_some(),
                        out,
                        err,
                    ),
                    Err(e) => {
                        let _ = writeln!(err, "nv-stxctl: {}", request_error(e, &host));
                        EXIT_USAGE
                    }
                };
            }
            replay = Some(replay_line(&key, *if_match, ts.is_some()));
            (
                client.trust_update_head(*if_match, &key, ts.as_deref(), payload.len()),
                true,
            )
        }
        // WP-D3-22 task 3: the candidate document's exact bytes; no secret, so no mode check, but the route's bound
        Command::ObservabilityValidate { file } => {
            payload = match std::fs::read(file) {
                Ok(b) => b,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: cannot read {}: {e}", file.display());
                    return EXIT_USAGE;
                }
            };
            if payload.len() > nv_stx_mgmt_api::observability::MAX_BODY_BYTES {
                let _ = writeln!(
                    err,
                    "nv-stxctl: {} is larger than {} bytes",
                    file.display(),
                    nv_stx_mgmt_api::observability::MAX_BODY_BYTES
                );
                return EXIT_USAGE;
            }
            (client.observability_validate_head(payload.len()), false)
        }
        // S4.22 S1: the document's exact bytes, within the record's ceiling, under one key for the whole run
        Command::ObservabilityApply {
            file,
            if_match,
            key,
            dry_run,
        } => {
            // S2.19 slice 3 (plan §2 rule 9): declarative under `agent` output and for every dry run; `json` and
            // `table` keep the single PUT below, byte for byte
            if *dry_run || crate::agent::local_output() == Output::Agent {
                return declarative::observability_apply(
                    r,
                    pin,
                    &client,
                    &host,
                    token.as_deref(),
                    (file, *if_match, key.as_deref(), *dry_run),
                    out,
                    err,
                );
            }
            payload = match std::fs::read(file) {
                Ok(b) => b,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: cannot read {}: {e}", file.display());
                    return EXIT_USAGE;
                }
            };
            let bound = nv_stx_mgmt_api::observability::MAX_CONFIG_BYTES;
            if payload.len() > bound {
                let _ = writeln!(
                    err,
                    "nv-stxctl: {} is larger than {bound} bytes",
                    file.display()
                );
                return EXIT_USAGE;
            }
            // per SEAM-17 §3.24.1: the caller's key, else one from the OS CSPRNG; a failed source sends nothing
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            replay = Some(apply_replay_line(&key, *if_match));
            (
                client.observability_apply_head(*if_match, &key, payload.len()),
                true,
            )
        }
        // S1.6 part 3: the document's exact bytes, within the journal record's ceiling, under one key for the run
        Command::ConfigApply {
            file,
            if_match,
            key,
        } => {
            payload = match std::fs::read(file) {
                Ok(b) => b,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: cannot read {}: {e}", file.display());
                    return EXIT_USAGE;
                }
            };
            let bound = nv_stx_mgmt_api::config::MAX_APPLY_BYTES;
            if payload.len() > bound {
                let _ = writeln!(
                    err,
                    "nv-stxctl: {} is larger than {bound} bytes",
                    file.display()
                );
                return EXIT_USAGE;
            }
            // per SEAM-17 §3.24.1: the caller's key, else one from the OS CSPRNG; a failed source sends nothing
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            replay = Some(format!(
                "idempotency key: {key} (replay: nv-stxctl ... config apply --file <same desired.json> --if-match \
                 {if_match} --idempotency-key {key})"
            ));
            (
                client.config_apply_head(*if_match, &key, payload.len()),
                true,
            )
        }
        // S1.6 task 5: the candidate's exact bytes within apply's bound; no secret travels (the node refuses one), so no
        // mode check
        Command::ConfigValidate { file } => {
            payload = match std::fs::read(file) {
                Ok(b) => b,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: cannot read {}: {e}", file.display());
                    return EXIT_USAGE;
                }
            };
            let bound = nv_stx_mgmt_api::config::MAX_APPLY_BYTES;
            if payload.len() > bound {
                let _ = writeln!(
                    err,
                    "nv-stxctl: {} is larger than {bound} bytes",
                    file.display()
                );
                return EXIT_USAGE;
            }
            (client.config_validate_head(payload.len()), false)
        }
        // CP-001 / S4.23 T2 (b) P1: the content travels only base64 in the body; it is never printed. A key comes from a
        // secret file (regular, never a link, 0600 or stricter, the caller's: SEAM-17 INV-MGT-37); anchors are public
        Command::WebhookFilePut {
            name,
            kind,
            file,
            key,
        } => {
            let content = match webhook_file_content(file, *kind, owned) {
                Ok(c) => c,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_USAGE;
                }
            };
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            let mut put = nv_stx_mgmt_api::webhook_files::WebhookFilePut {
                kind: *kind,
                content_b64: nv_stx_mgmt_api::webhook_files::b64_std_encode(&content),
            };
            let body = serde_json::to_vec(&put);
            zeroize::Zeroize::zeroize(&mut put.content_b64);
            payload = match body {
                Ok(b) => b,
                Err(_) => return EXIT_INTERNAL,
            };
            replay = Some(format!(
                "idempotency key: {key} (replay: nv-stxctl ... config webhook-file put {name} --kind {} --file <same \
                 file> --idempotency-key {key})",
                webhook_kind_word(*kind)
            ));
            (client.webhook_file_put_head(name, &key, payload.len()), true)
        }
        // q192 G5 PR2: the node named (by --node or readiness above), under the caller's key or one from the OS CSPRNG
        // (per SEAM-17 §3.24.1); a failed source sends nothing. A replay under the same key answers the same 200
        Command::NodeStoragePoolAdopt {
            node: Some(node),
            mount,
            fs_uuid,
            key,
        } => {
            payload = match storage_pool_adopt_body(mount, fs_uuid) {
                Some(b) => b,
                None => return EXIT_INTERNAL,
            };
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            replay = Some(format!(
                "idempotency key: {key} (replay: nv-stxctl ... node storage-pools adopt --node {node} --mount <same \
                 path> --fs-uuid {fs_uuid} --idempotency-key {key})"
            ));
            (
                storage_pool_adopt_head(&client, node, &key, payload.len()),
                true,
            )
        }
        // S0.7 WP-M0-07 task 7: the password comes from its 0600 file, read here, and travels only in the body
        Command::AccountCreate {
            login,
            roles,
            password,
            key,
        } => {
            // WP-D1-14 task 3: the caller's key, else one from the OS CSPRNG; a failed source sends nothing
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            // S2.19 slice 2: the 0600 file, or the operator host's SSM helper (the parser allows no prompt here)
            let read = match password {
                login::PasswordSource::File(path) => load_password(path, owned),
                login::PasswordSource::Ssm(s) => crate::secrets::fetch(s).and_then(|w| {
                    std::str::from_utf8(&w.0)
                        .ok()
                        .filter(|p| !p.contains(['\n', '\r']))
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            format!(
                                "SSM parameter {} must hold exactly one password line",
                                s.name
                            )
                        })
                }),
                login::PasswordSource::Prompt => {
                    Err(login::no_password_source("accounts create", false))
                }
            };
            let password = match read {
                Ok(p) => p,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_USAGE;
                }
            };
            payload = match serde_json::to_vec(&nv_stx_mgmt_api::accounts::AccountCreateRequest {
                login: login.clone(),
                password: nv_stx_mgmt_api::auth::Secret::new(password),
                roles: roles.clone(),
            }) {
                Ok(b) => b,
                Err(_) => return EXIT_INTERNAL,
            };
            replay = Some(account_create_replay_line(&key, login, roles));
            (client.account_create_head(&key, payload.len()), true)
        }
        // S3.9 slice 5: the job request's JSON body under the caller's key, or one from the OS CSPRNG
        Command::JobReprocess {
            namespace,
            body,
            key,
        } => {
            payload = match serde_json::to_vec(body) {
                Ok(b) => b,
                Err(_) => return EXIT_INTERNAL,
            };
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            // the object key is the caller's own text, so the replay line names the flags, never the key's value
            replay = Some(format!(
                "idempotency key: {key} (replay: nv-stxctl ... job reprocess with the same flags --idempotency-key {key})"
            ));
            (client.job_create_head(namespace, &key, payload.len()), true)
        }
        Command::AccountDisable { principal, key } => {
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            replay = Some(format!(
                "idempotency key: {key} (replay: nv-stxctl ... accounts disable {principal} --idempotency-key {key})"
            ));
            (client.account_disable(principal, &key), true)
        }
        // S4.2 c: the search body is the request's JSON
        Command::Search(q) => {
            payload = match serde_json::to_vec(q) {
                Ok(b) => b,
                Err(_) => return EXIT_INTERNAL,
            };
            (client.search_head(payload.len()), false)
        }
        // S2.14: one registry row; the body from its 0600 file, the key the caller's or one from the OS CSPRNG
        Command::Call(c) => {
            let len = match &c.body {
                Some((file, bound)) => {
                    payload = match read_secret_file(file, owned) {
                        Ok(t) => t.into_bytes(),
                        Err(e) => {
                            let _ = writeln!(err, "nv-stxctl: {e}");
                            return EXIT_USAGE;
                        }
                    };
                    if payload.len() > *bound {
                        let _ = writeln!(
                            err,
                            "nv-stxctl: {} is larger than {bound} bytes",
                            file.display()
                        );
                        return EXIT_USAGE;
                    }
                    Some(payload.len())
                }
                None => None,
            };
            let key = if c.keyed {
                match c.key.clone().map_or_else(idem::generate, Ok) {
                    Ok(k) => Some(k),
                    Err(e) => {
                        let _ = writeln!(err, "nv-stxctl: {e}");
                        return EXIT_INTERNAL;
                    }
                }
            } else {
                None
            };
            if let Some(k) = &key {
                replay = Some(call::replay_line(c, k));
            }
            (
                // SEAM-17 INV-MGT-11: the row's own entity-tag form (a cluster row's "r<n>")
                client.route_head_tagged(
                    c.method,
                    &c.path,
                    c.if_match_tag().as_deref(),
                    key.as_deref(),
                    len,
                ),
                c.method != nv_stx_mgmt_api::route::Method::Get,
            )
        }
        // no body, no side effect: the export is a read
        Command::ConfigExport => (export_request(&host, token.as_deref(), USER_AGENT), false),
        // G2-R4: an empty body and no Idempotency-Key (the bundle changes no state); an existing output path is
        // refused before anything is sent
        Command::SupportBundleCreate { output_file } => {
            if let Some(p) = output_file
                && std::fs::symlink_metadata(p).is_ok()
            {
                let _ = writeln!(
                    err,
                    "nv-stxctl: {} exists: the bundle is written only to a new file",
                    p.display()
                );
                return EXIT_USAGE;
            }
            (client.support_bundle_head(), false)
        }
        Command::UploadShow(id) => (client.session(id), false),
        Command::UploadDelete(id) => (client.delete(id), true),
        // S2.19 slice 9: each keyed verb under the caller's key or one from the OS CSPRNG, with its replay line
        Command::StagedDelete { key, .. }
        | Command::InstallationSetState { key, .. }
        | Command::InstallationRemove { key, .. }
        | Command::InstallationRevoke { key, .. }
        | Command::NsSecurityProfileSet { key, .. }
        | Command::NsRoleBindingGrant { key, .. }
        | Command::NsRoleBindingRevoke { key, .. }
        // S2.19 slice C19: the typed tenant and restore creates and the bodiless abort
        | Command::TenantCreate { key, .. }
        | Command::RestoreCreate { key, .. }
        | Command::RestoreAbort { key, .. }
        | Command::PluginBindingCreate { key, .. }
        | Command::PluginBindingEnable { key, .. }
        | Command::PluginBindingDisable { key, .. }
        | Command::PluginBindingConfigSet { key, .. }
        | Command::MembershipDeclare { key, .. }
        | Command::MembershipDrain { key, .. }
        | Command::MembershipRemove { key, .. }
        | Command::SystemRoleBindingGrant { key, .. }
        | Command::IngressGroupApply { key, .. }
        | Command::LimitsSet { key, .. }
        | Command::TimePolicySet { key, .. }
        | Command::BucketIntegritySet { key, .. }
        | Command::BucketOwnershipTransfer { key, .. }
        | Command::BackupPolicyCreate { key, .. }
        | Command::BackupCreate { key, .. }
        | Command::KeyRotate { key, .. }
        | Command::KeyRevoke { key, .. }
        | Command::BackupExport { key, .. }
        | Command::TenantInstallationCreate { key, .. }
        // S2.19 tenant verbs: the bodiless enable and disable, and the typed namespace create and key revoke
        | Command::TenantInstallationEnable { key, .. }
        | Command::TenantInstallationDisable { key, .. }
        | Command::NamespaceCreate { key, .. }
        | Command::UserCredentialRevoke { key, .. } => {
            // S2.19: a key change runs under the caller's key only (the parser requires it); never one generated here
            if key.is_none() && matches!(command, Command::KeyRotate { .. } | Command::KeyRevoke { .. }) {
                let _ = writeln!(
                    err,
                    "nv-stxctl: a key change needs the caller's --idempotency-key; nothing sent"
                );
                return EXIT_USAGE;
            }
            // S2.19 slices 11, 13, 14, 15 and 16: the profile, ingress group, limits, binding create or config, time
            // policy, bucket integrity or backup policy file's exact bytes, read (and held to the row's bound) before
            // anything is sent
            let read = match &command {
                Command::NsSecurityProfileSet { file, .. } => Some(read_profile(file)),
                Command::PluginBindingCreate { file, .. } => Some(read_bounded(
                    file,
                    PB_CREATE_MAX_BYTES,
                    "the plugin binding create route",
                )),
                Command::PluginBindingConfigSet { file, .. } => Some(read_bounded(
                    file,
                    PB_CONFIG_MAX_BYTES,
                    "the plugin binding config route",
                )),
                Command::IngressGroupApply { file, .. } => Some(read_ingress_group(file)),
                Command::LimitsSet { file, .. } => {
                    Some(read_bounded(file, LIMITS_MAX_BYTES, "the limits route"))
                }
                Command::TimePolicySet { file, .. } => Some(read_bounded(
                    file,
                    TIME_POLICY_MAX_BYTES,
                    "the time policy route",
                )),
                Command::BucketIntegritySet { file, .. } => Some(read_bounded(
                    file,
                    BUCKET_INTEGRITY_MAX_BYTES,
                    "the bucket integrity route",
                )),
                Command::BackupPolicyCreate { file, .. } => Some(read_bounded(
                    file,
                    BACKUP_POLICY_MAX_BYTES,
                    "the backup policy create route",
                )),
                _ => None,
            };
            let file_body = match read.transpose() {
                Ok(b) => b,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_USAGE;
                }
            };
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            let Some((method, path, if_match, body, verb)) = installation_request(&command) else {
                return EXIT_INTERNAL;
            };
            replay = Some(format!(
                "idempotency key: {key} (replay: nv-stxctl ... {verb} --idempotency-key {key})"
            ));
            let body = file_body.or(body);
            let len = body.as_ref().map(Vec::len);
            payload = body.unwrap_or_default();
            (
                client.route_head_tagged(method, &path, if_match.as_deref(), Some(&key), len),
                true,
            )
        }
        // S2.19 slice C18 (plan §2 rule 6): the two verbs whose answer carries a secret; its file is reserved first,
        // so an existing path is refused with nothing sent and a secret the server returned is never lost to a failed
        // create. The user create is keyed; the session create is not (its row reads no key)
        // S2.19 tenant verbs: a tenant user's added S3 key, handled as the user create's
        Command::UserCreate {
            secret_out, key, ..
        }
        | Command::UserCredentialCreate {
            secret_out, key, ..
        } => {
            reserved = match reserve_secret_out("--secret-out", secret_out) {
                Ok(s) => Some(s),
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_USAGE;
                }
            };
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            let Some((method, path, _, body, verb)) = installation_request(&command) else {
                return EXIT_INTERNAL;
            };
            replay = Some(format!(
                "idempotency key: {key} (replay: nv-stxctl ... {verb} --idempotency-key {key}; a replay of a \
                 committed create answers its IDs, never the secret again)"
            ));
            let len = body.as_ref().map(Vec::len);
            payload = body.unwrap_or_default();
            (
                client.route_head_tagged(method, &path, None, Some(&key), len),
                true,
            )
        }
        Command::RacksSessionCreate { ticket_out, .. } => {
            reserved = match reserve_secret_out("--ticket-out", ticket_out) {
                Ok(s) => Some(s),
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_USAGE;
                }
            };
            let Some((method, path, _, body, _)) = installation_request(&command) else {
                return EXIT_INTERNAL;
            };
            let len = body.as_ref().map(Vec::len);
            payload = body.unwrap_or_default();
            // it changes no product state, but a lost answer may have issued a ticket (and its audit row): unknown
            (
                client.route_head_tagged(method, &path, None, None, len),
                true,
            )
        }
        // S2.19 slice 16: the non-mutating verify, its typed body and no key or If-Match (the row reads neither); S2.19
        // slice C19: the options query likewise
        Command::BackupPolicyVerify { .. } | Command::PluginBindingConfigOptions { .. } => {
            let Some((method, path, _, body, _)) = installation_request(&command) else {
                return EXIT_INTERNAL;
            };
            let len = body.as_ref().map(Vec::len);
            payload = body.unwrap_or_default();
            // non-mutating (the row's `non_mutating`): a lost answer did nothing
            (
                client.route_head_tagged(method, &path, None, None, len),
                false,
            )
        }
        // S1.7 PR-2: the v1 InstallationCreate body, under the caller's key or one from the OS CSPRNG
        Command::Install {
            artifact,
            instance,
            expected_generation,
            key,
        } => {
            payload = match install_body(artifact, instance.as_deref(), *expected_generation) {
                Some(b) => b,
                None => return EXIT_INTERNAL,
            };
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            replay = Some(install_replay_line(
                &key,
                artifact,
                instance.as_deref(),
                *expected_generation,
            ));
            (client.install_head(&key, payload.len()), true)
        }
        // S2.2 task 7b: the plan's body names the kind (`--kind`, native-dependency by default); the start has none
        Command::ServiceUpgradePlan {
            artifact,
            kind,
            key,
        } => {
            payload = match service_upgrade_plan_body(artifact, *kind) {
                Some(b) => b,
                None => return EXIT_INTERNAL,
            };
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            // the default kind's line is unchanged; another kind is named so the replay sends the same body
            let kind_flag = match kind {
                ArtifactKind::NativeDependency => String::new(),
                k => format!(" --kind {}", k.as_str()),
            };
            replay = Some(format!(
                "idempotency key: {key} (replay: nv-stxctl ... service-upgrades plan {artifact}{kind_flag} --idempotency-key {key})"
            ));
            (client.service_upgrade_plan_head(&key, payload.len()), true)
        }
        Command::ServiceUpgradeStart { upgrade_id, key } => {
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            replay = Some(format!(
                "idempotency key: {key} (replay: nv-stxctl ... service-upgrades start {upgrade_id} --idempotency-key {key})"
            ));
            (client.service_upgrade_start(upgrade_id, &key), true)
        }
        // S2.19 slice 10: no body, under the caller's key or one from the OS CSPRNG
        Command::ServiceUpgradeCancel { upgrade_id, key } => {
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            replay = Some(format!(
                "idempotency key: {key} (replay: nv-stxctl ... service-upgrades cancel {upgrade_id} --idempotency-key {key})"
            ));
            (
                client.route_head(
                    nv_stx_mgmt_api::route::Method::Post,
                    &service_upgrade_cancel_path(upgrade_id),
                    None,
                    Some(&key),
                    None,
                ),
                true,
            )
        }
        // WP-D1-16 task 1: the checked RegisterConsoleRequest, under the caller's key or a generated one
        Command::ConsoleRegister { body, key } => {
            payload = match serde_json::to_vec(body) {
                Ok(b) => b,
                Err(_) => return EXIT_INTERNAL,
            };
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            replay = Some(console_register_replay_line(&key, body));
            (client.console_register_head(&key, payload.len()), true)
        }
        // S2.3 G9: the core upgrade's plan carries its strict request; the start has none
        Command::CoreUpgradePlan {
            artifact,
            expected_core_generation,
            expected_config_generation,
            expected_development_epoch,
            drain_deadline,
            key,
        } => {
            payload = match core_upgrade_plan_body(
                artifact,
                *expected_core_generation,
                *expected_config_generation,
                *expected_development_epoch,
                *drain_deadline,
            ) {
                Some(b) => b,
                None => return EXIT_INTERNAL,
            };
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            let drain =
                drain_deadline.map_or_else(String::new, |s| format!(" --drain-deadline {s}"));
            replay = Some(format!(
                "idempotency key: {key} (replay: nv-stxctl ... upgrades plan {artifact} --expected-core-generation \
                 {expected_core_generation} --expected-config-generation {expected_config_generation} \
                 --expected-development-epoch {expected_development_epoch}{drain} --idempotency-key {key})"
            ));
            (client.core_upgrade_plan_head(&key, payload.len()), true)
        }
        Command::CoreUpgradeStart { upgrade_id, key } => {
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            replay = Some(format!(
                "idempotency key: {key} (replay: nv-stxctl ... upgrades start {upgrade_id} --idempotency-key {key})"
            ));
            (client.core_upgrade_start(upgrade_id, &key), true)
        }
        Command::Upload { file, resume } => {
            return upload::run(r, pin, &client, file, resume.as_deref(), out, err);
        }
        // WP-D3-14 task 5: the share stays in its own zeroizing buffer, never in `payload`
        Command::UnsealShareSubmit { share_fd } => {
            return unseal::run(r, pin, &client, *share_fd, out, err);
        }
        Command::FamilyStatus(f) => {
            return family::run(r, pin, &host, token.as_deref(), f, out, err);
        }
        Command::EventsWatch {
            last_event_id,
            max_seconds,
        } => {
            let max = Duration::from_secs(*max_seconds);
            return events_watch(
                r,
                pin,
                &host,
                token.as_deref(),
                last_event_id.as_deref(),
                max,
                out,
                err,
            );
        }
        Command::RacksWatch {
            namespace,
            count,
            duration_s,
        } => {
            return racks::watch(
                r,
                pin,
                &host,
                token.as_deref(),
                namespace,
                *count,
                *duration_s,
                out,
                err,
            );
        }
        // `--resume` never reaches here (parse refuses it): a rerun resumes through the digest-derived keys
        Command::ImportDir { dir } => {
            return import_dir::run(r, pin, &client, dir, out, err);
        }
        c => match get_target(c) {
            Some(target) => (
                get_request(&target, &host, token.as_deref(), USER_AGENT),
                false,
            ),
            None => return EXIT_INTERNAL,
        },
    };
    let req = match built {
        Ok(q) => q,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}", request_error(e, &host));
            return EXIT_USAGE;
        }
    };
    match exchange(r, pin, &[req.as_bytes(), &payload]) {
        Ok((status, body)) => {
            print_identity(r, pin, err);
            // S2.19 slice C18: a 2xx answer that carries a secret: the secret to its reserved file, the rest to stdout
            if (200..300).contains(&status)
                && let Some(slot) = reserved.take()
            {
                return deliver_secret(r, &command, body, slot, out, err);
            }
            // an accepted `service-upgrades start --wait` follows the upgrade by GET; the start is never sent again
            if let (Command::ServiceUpgradeStart { upgrade_id, .. }, Some(limit)) =
                (&command, r.wait)
                && (200..300).contains(&status)
            {
                return wait_service_upgrade(
                    r,
                    pin,
                    &host,
                    token.as_deref(),
                    upgrade_id,
                    &body,
                    limit,
                    pace,
                    out,
                    err,
                );
            }
            // S2.19 slice 9: an installation verb's 2xx names its operation, followed as `operations show --wait`
            // does; the verb is never sent again
            if let Some(limit) = r.wait
                && accepted_operation_verb(&command)
                && (200..300).contains(&status)
            {
                let Some((op, installation)) = accepted_operation(&body) else {
                    print_body(r, &body, out);
                    let _ = writeln!(
                        err,
                        "nv-stxctl: HTTP {status} without an operation to wait for"
                    );
                    return EXIT_INTERNAL;
                };
                let _ = match installation {
                    Some(i) => writeln!(err, "installation {i}: operation {op}"),
                    None => writeln!(err, "operation {op}"),
                };
                // INV-MGT-21: the verb's own warnings, before the poll, since its body is not printed under --wait
                for w in warning_lines(&body) {
                    let _ = writeln!(err, "{w}");
                }
                return wait_operation(
                    r,
                    pin,
                    &host,
                    token.as_deref(),
                    &op,
                    limit,
                    pace,
                    true,
                    out,
                    err,
                );
            }
            let table = (r.output == Output::Table && (200..300).contains(&status))
                .then(|| match command {
                    Command::CapabilitiesShow => capabilities_table(&body),
                    Command::ApiMatrix => matrix_table(&body),
                    Command::NodeOwnership(_) => ownership_table(&body),
                    Command::NodeTopology(_) => topology_table(&body),
                    Command::NodeResourcePolicy(_) => resource_policy_table(&body),
                    Command::SystemAuditList { .. } => audit_table(&body),
                    Command::NodeReservations(_) => reservations_table(&body),
                    Command::NodeInventory(_) => inventory_table(&body),
                    Command::NodeAccelerators(_) => accelerators_table(&body),
                    Command::NodeStorageDiscoveries(_) => storage_discoveries_table(&body),
                    Command::NodeStoragePoolAdopt { .. } => storage_pool_adopted_table(&body),
                    Command::PlatformBaseline(_) => platform_baseline_table(&body),
                    Command::SystemDiagnosticsShow => diagnostics_table(&body),
                    Command::SystemLogsList { .. } => logs_table(&body),
                    Command::ConfigShow => config_table(&body),
                    Command::AccountsList => accounts_table(&body),
                    Command::MeShow => me_table(&body),
                    Command::BucketOwnershipTransfer { .. } => bucket_ownership_table(&body),
                    Command::KeyRotate { .. } | Command::KeyRevoke { .. } => {
                        key_changed_table(&body)
                    }
                    Command::BackupExport { .. } | Command::BackupExportShow { .. } => {
                        backup_export_table(&body)
                    }
                    Command::Inventory(
                        Inventory::TenantUsage { .. } | Inventory::NamespaceUsage { .. },
                    ) => scope_usage_table(&body),
                    // S2.19 tenant verbs (the key add's table is deliver_secret's, without the secret)
                    Command::NamespaceCreate { .. }
                    | Command::UserCredentialRevoke { .. }
                    | Command::TenantInstallationEnable { .. }
                    | Command::TenantInstallationDisable { .. } => {
                        tenant_verb_table(&command, &body)
                    }
                    Command::UnsealStatus => unseal::status_table(&body),
                    Command::Search(_) => search_table(&body),
                    Command::IndexList { .. } => index_table(&body),
                    Command::BucketVersions { .. } => versions_table(&body),
                    Command::UsageMetered(_) => usage::table(&body),
                    Command::RacksSnapshot { .. } => {
                        racks::snapshot_table(&body, racks::wall_now_ms())
                    }
                    _ => None,
                })
                .flatten();
            // S4.20 P1b-3c1: as the search, the next page's cursor goes to stderr
            if matches!(command, Command::UsageMetered(_))
                && (200..300).contains(&status)
                && let Some(c) = usage::next_cursor(&body)
            {
                let _ = writeln!(err, "next cursor: {c}");
            }
            // S4.2 c: as the audit list, the next page's cursor goes to stderr
            if matches!(command, Command::Search(_))
                && (200..300).contains(&status)
                && let Some(c) =
                    serde_json::from_slice::<nv_stx_mgmt_api::search::SearchPageView>(&body)
                        .ok()
                        .and_then(|v| v.next_cursor)
            {
                let _ = writeln!(err, "next cursor: {c}");
            }
            // S6m-R8: the next page's cursor goes to stderr, so stdout stays the table or the body
            if matches!(command, Command::SystemAuditList { .. })
                && (200..300).contains(&status)
                && let Some(c) = serde_json::from_slice::<AuditListView>(&body)
                    .ok()
                    .and_then(|v| v.next_cursor)
            {
                let _ = writeln!(err, "next cursor: {c}");
            }
            // S2.19 slice C17: as the audit list, the installation list's next cursor goes to stderr
            if matches!(command, Command::InstallationList { .. })
                && (200..300).contains(&status)
                && let Some(c) =
                    serde_json::from_slice::<nv_stx_mgmt_api::installation::InstallationList>(&body)
                        .ok()
                        .and_then(|v| v.next_cursor)
            {
                let _ = writeln!(err, "next cursor: {c}");
            }
            // G1-R5: as the audit list, the cursor and a count of unreadable lines go to stderr
            if matches!(command, Command::SystemLogsList { .. })
                && (200..300).contains(&status)
                && let Ok(v) = serde_json::from_slice::<LogListView>(&body)
            {
                if v.skipped > 0 {
                    let _ = writeln!(err, "skipped: {} unreadable line(s)", v.skipped);
                }
                if let Some(c) = v.next_cursor {
                    let _ = writeln!(err, "next cursor: {c}");
                }
            }
            // G2-R4: a 2xx bundle with --output-file goes into a new 0600 file, never over an existing one
            if let Command::SupportBundleCreate {
                output_file: Some(p),
            } = &command
                && (200..300).contains(&status)
            {
                return match write_new_private(p, &body) {
                    Ok(()) => 0,
                    Err(e) => {
                        let _ = writeln!(err, "nv-stxctl: cannot write {}: {e}", p.display());
                        EXIT_INTERNAL
                    }
                };
            }
            // S4.22 step 2: the exposition is not JSON; its bytes go out exactly, in either mode, with no newline added
            // S4.22 task 2 slices 2-3: so is the namespace exposition, and its `not recorded (recorder cap)` line
            if matches!(command, Command::SystemMetrics | Command::NsMetrics { .. })
                && (200..300).contains(&status)
            {
                let _ = out.write_all(&body);
                return 0;
            }
            match table {
                Some(t) => {
                    let _ = out.write_all(t.as_bytes());
                }
                None => print_body(r, &body, out),
            }
            if (200..300).contains(&status) {
                // S2.19 C16 (XO ruling, MAJOR): a backup verification that did not verify never reads as success to
                // a script. Only `"verified": true` exits 0; false, absent or not a bool is the integrity exit.
                if matches!(command, Command::BackupPolicyVerify { .. }) && !verify_passed(&body) {
                    let _ = writeln!(
                        err,
                        "nv-stxctl: backup verification failed (the answer's `verified` is not true)"
                    );
                    return EXIT_INTEGRITY;
                }
                0
            } else {
                let _ = writeln!(err, "HTTP {status}");
                if let Some(line) = &replay {
                    let _ = writeln!(err, "{line}");
                }
                problem_exit(&body)
            }
        }
        Err(f) => {
            report_failure(r, &f, err);
            // SEAM-20 INV-ERR-14: a lost answer to a mutation names the key that replays it, never a new one
            if let Some(line) = &replay {
                let _ = writeln!(err, "{line}");
            }
            transport_exit(&f, mutation)
        }
    }
}

/// The `TenantUserCreated` members `user create` prints (S2.19 slice C18): every one but `secret`.
pub(crate) const USER_CREATED_PUBLIC: [&str; 4] =
    ["user_id", "credential_id", "access_key_id", "secret_status"];
/// The `TenantUserS3CredentialCreated` members `user s3-credentials create` prints (S2.19 tenant verbs): every one but
/// `secret`.
pub(crate) const CREDENTIAL_CREATED_PUBLIC: [&str; 3] =
    ["credential_id", "access_key_id", "secret_status"];
/// The `RacksSessionTicket` members `racks sessions create` prints (S2.19 slice C18): every one but `ticket`.
pub(crate) const TICKET_PUBLIC: [&str; 7] = [
    "expires",
    "not_before",
    "lifetime_s",
    "url",
    "endpoint_digest",
    "publisher_id",
    "fast_source",
];
/// The length of a fresh `TenantUserCreated.secret` (its schema's `minLength` and `maxLength`).
const USER_SECRET_LEN: usize = 40;

/// A value that may go into a secret file's line: printable ASCII with no space, so no answer can add a line.
fn secret_line_safe(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic())
}

/// S2.19 slice C18 (plan §2 rule 6; SEAM-17 INV-MGT-37, SEAM-14 INV-AUZ-42, SEAM-18 S5): a 2xx answer that carries a
/// secret, `user create`'s or (S2.19 tenant verbs) `user s3-credentials create`'s S3 secret or `racks sessions
/// create`'s ticket. The secret goes only to `slot`, the new
/// 0600 file reserved before the request was sent (the user's credential in the s3 `--credentials` form,
/// `access_key_id=…` then `secret_access_key=…`; the ticket's text). Stdout gets only the answer's listed non-secret
/// members ([`USER_CREATED_PUBLIC`], [`CREDENTIAL_CREATED_PUBLIC`], [`TICKET_PUBLIC`]) and the file's path
/// (`secret_out` or `ticket_out`): one JSON
/// object, or under `--output table` one `name<TAB>value` row each. The body is wiped once parsed and the secret held
/// in a buffer wiped on drop. A user create replay (`"secret": null` with `secret_status` `already_delivered`) writes
/// nothing, removes the reserved file and says so on stderr (exit 0). An answer of any other shape prints nothing of
/// itself: exit 1, and the user create's message says the user may exist while its secret was not saved.
fn deliver_secret(
    r: &Remote,
    command: &Command,
    mut body: Vec<u8>,
    slot: crate::secrets::SecretOut,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    use serde_json::Value;
    use zeroize::{Zeroize, Zeroizing};
    let parsed = serde_json::from_slice::<Value>(&body);
    body.zeroize();
    // S2.19 tenant verbs: `user s3-credentials create`'s answer is the user create's without `user_id`
    let user_create = matches!(command, Command::UserCreate { .. });
    let key_add = matches!(command, Command::UserCredentialCreate { .. });
    let user = user_create || key_add;
    let (secret_member, out_member, verb, public): (&str, &str, &str, &[&str]) = if user_create {
        (
            "secret",
            "secret_out",
            "user create",
            &USER_CREATED_PUBLIC[..],
        )
    } else if key_add {
        (
            "secret",
            "secret_out",
            "user s3-credentials create",
            &CREDENTIAL_CREATED_PUBLIC[..],
        )
    } else {
        (
            "ticket",
            "ticket_out",
            "racks sessions create",
            &TICKET_PUBLIC[..],
        )
    };
    let unrecognised = |err: &mut dyn Write| {
        let lost = if user_create {
            "; the user and its credential may have been created, but the secret was not saved and cannot be \
             shown again"
        } else if key_add {
            "; the credential may have been created, but the secret was not saved and cannot be shown again"
        } else {
            "; ask for a new ticket"
        };
        let _ = writeln!(
            err,
            "nv-stxctl: {verb}: the answer is not the expected document (nothing of it is printed){lost}"
        );
        EXIT_INTERNAL
    };
    let Ok(Value::Object(mut m)) = parsed else {
        return unrecognised(err);
    };
    // the secret leaves the parsed document into a buffer wiped on drop; any other form of it is dropped unprinted
    let secret = match m.remove(secret_member) {
        Some(Value::String(s)) => Some(Zeroizing::new(s)),
        Some(Value::Null) if user => None,
        _ => return unrecognised(err),
    };
    let text = |k: &str| m.get(k).and_then(Value::as_str);
    let status = text("secret_status");
    let replayed = secret.is_none() && status == Some("already_delivered");
    let well_formed = if user {
        let key_ok = text("access_key_id").is_some_and(|a| {
            a.len() == 20
                && a.starts_with("NX")
                && a.bytes()
                    .skip(2)
                    .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
        });
        // the key add's answer names no user (the path does)
        let ids_ok = (text("user_id").is_some() || key_add) && text("credential_id").is_some();
        let secret_ok = match &secret {
            Some(s) => {
                s.len() == USER_SECRET_LEN && secret_line_safe(s.as_str()) && status.is_none()
            }
            None => replayed,
        };
        key_ok && ids_ok && secret_ok
    } else {
        secret
            .as_ref()
            .is_some_and(|t| secret_line_safe(t.as_str()))
    };
    if !well_formed {
        return unrecognised(err);
    }
    let saved = slot.path().to_owned();
    match &secret {
        Some(s) => {
            let content = if user {
                Zeroizing::new(format!(
                    "access_key_id={}\nsecret_access_key={}",
                    text("access_key_id").unwrap_or_default(),
                    s.as_str()
                ))
            } else {
                Zeroizing::new(s.as_str().to_owned())
            };
            if let Err(e) = slot.write(content.as_bytes()) {
                let lost = if user_create {
                    "the user was created but its secret was not saved; it cannot be shown again"
                } else if key_add {
                    "the credential was created but its secret was not saved; it cannot be shown again"
                } else {
                    "the ticket was issued but not saved; ask for a new one"
                };
                let _ = writeln!(err, "nv-stxctl: {verb}: {e}: {lost}");
                return EXIT_INTERNAL;
            }
        }
        None => {
            // the replay: nothing to save, so the reserved file is removed (SecretOut's drop)
            drop(slot);
            let _ = writeln!(
                err,
                "nv-stxctl: {verb}: a replay: the secret was delivered once, by the first call, and is never shown \
                 again; nothing was written to {}",
                saved.display()
            );
        }
    }
    let mut shown = serde_json::Map::new();
    for k in public {
        if let Some(v) = m.get(*k) {
            shown.insert((*k).to_owned(), v.clone());
        }
    }
    if secret.is_some() {
        shown.insert(out_member.to_owned(), saved.display().to_string().into());
    }
    if r.output == Output::Table {
        for (k, v) in &shown {
            let cell = v.as_str().map_or_else(|| v.to_string(), str::to_owned);
            let _ = writeln!(out, "{k}\t{cell}");
        }
    } else {
        let _ = writeln!(out, "{}", Value::Object(shown));
    }
    0
}

/// Writes `bytes` to the new file `path`, mode 0600 from its creation (`O_CREAT | O_EXCL`, so an existing path,
/// a symlink included, is refused and never followed or truncated), then syncs it. A failed write removes the file.
pub(crate) fn write_new_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

/// The largest security profile document the route takes (its registry row's `BodyKind::Json { max_bytes }`; a test
/// holds the two equal).
pub(crate) const NS_PROFILE_MAX_BYTES: usize = 4096;

/// The largest `PluginBindingCreate` document the binding create route takes (its registry row's
/// `BodyKind::Json { max_bytes }`; a test holds the two equal).
pub(crate) const PB_CREATE_MAX_BYTES: usize = 8192;

/// The largest `PluginBindingConfigPatch` document the binding config route takes (its registry row's
/// `BodyKind::Json { max_bytes }`; a test holds the two equal).
pub(crate) const PB_CONFIG_MAX_BYTES: usize = 32768;

/// `namespace security-profile set`'s file (S2.19 slice 11): its exact bytes, refused when unreadable or over
/// [`NS_PROFILE_MAX_BYTES`] (the node would answer 413) so that nothing is sent.
fn read_profile(file: &Path) -> Result<Vec<u8>, String> {
    read_bounded(file, NS_PROFILE_MAX_BYTES, "the security profile route")
}

/// The largest ingress group document `PUT /v1/system/ingress-groups/{ingress_group_id}` takes (its registry row's
/// `BodyKind::Json { max_bytes }`; a test holds the two equal).
pub(crate) const INGRESS_GROUP_MAX_BYTES: usize = 16384;

/// `system ingress-groups apply`'s file (S2.19 slice 13): its exact bytes, refused when unreadable or over
/// [`INGRESS_GROUP_MAX_BYTES`] (the node would answer 413) so that nothing is sent.
fn read_ingress_group(file: &Path) -> Result<Vec<u8>, String> {
    read_bounded(file, INGRESS_GROUP_MAX_BYTES, "the ingress group route")
}

/// The largest limits document the three `/limits` `PATCH` routes take (S2.19 slice 14; each registry row's
/// `BodyKind::Json { max_bytes }`; a test holds them equal).
pub(crate) const LIMITS_MAX_BYTES: usize = 16384;
/// The largest time policy document `PATCH /v1/system/time-policy` takes (S2.19 slice 16; its registry row's
/// `max_bytes`, a test holds the two equal).
pub(crate) const TIME_POLICY_MAX_BYTES: usize = 16384;
/// The largest `BucketIntegrityUpdate` the bucket integrity `PUT` takes (S2.19 slice 16; held equal to its row).
pub(crate) const BUCKET_INTEGRITY_MAX_BYTES: usize = 4096;
/// The largest `BackupPolicyCreate` the backup policy create takes (S2.19 slice 16; held equal to its row).
pub(crate) const BACKUP_POLICY_MAX_BYTES: usize = 4096;
/// The largest `BackupPolicyVerify` the verify takes (S2.19 slice 16; held equal to its row): the typed body nv-stxctl
/// builds is at most 172 bytes, a test holds it under this.
pub(crate) const BACKUP_VERIFY_MAX_BYTES: usize = 512;

/// A request body file (S2.19 slices 11, 13 and 16): its exact bytes, refused when unreadable or over `max` (the node would
/// answer 413) so that nothing is sent. At most `max + 1` bytes are ever read, so an endless file costs no memory.
fn read_bounded(file: &Path, max: usize, route: &str) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let cannot = |e: io::Error| format!("cannot read {}: {e}", file.display());
    let f = std::fs::File::open(file).map_err(cannot)?;
    let mut b = Vec::new();
    f.take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut b)
        .map_err(cannot)?;
    if b.len() > max {
        return Err(format!(
            "{} is over {max} bytes; {route} takes at most {max}",
            file.display()
        ));
    }
    Ok(b)
}

/// One S2.19 slice 9 verb's request (the key aside): its method, path, If-Match value (the revision's ETag `"r<n>"`,
/// quotes included), body and the replay command
/// (the verb as typed, less the key). `None` for every other command, or when the body does not encode.
pub(crate) type InstallationRequest = (
    nv_stx_mgmt_api::route::Method,
    String,
    Option<String>,
    Option<Vec<u8>>,
    String,
);

/// The request of `plugins staged delete` and `plugins installations set-state|remove|revoke` (S2.19 slice 9). The
/// IDs and words were checked at parse (the canonical `in_…` and `sha256:` texts, the closed word lists), so the path
/// is built from them as they are.
pub(crate) fn installation_request(command: &Command) -> Option<InstallationRequest> {
    use nv_stx_mgmt_api::route::Method;
    Some(match command {
        // S2.19 slice C18: the typed bodies, each held to its row's bound; no If-Match (neither row has a revision
        // rule). The replay names the secret file's flag, never a path that a failed run removed
        Command::UserCreate {
            tenant, namespace, ..
        } => (
            Method::Post,
            users_path(tenant),
            None,
            Some(user_create_body(namespace)?),
            format!(
                "user create --tenant {tenant} --namespace {namespace} --secret-out <a new file>"
            ),
        ),
        Command::RacksSessionCreate {
            namespace,
            publisher,
            ..
        } => (
            Method::Post,
            racks_sessions_path(namespace),
            None,
            Some(racks_session_body(publisher.as_deref())?),
            format!("racks sessions create --namespace {namespace} --ticket-out <a new file>"),
        ),
        // S2.19 slice C19: the typed bodies, each held to its row's bound, and the abort's none; no If-Match (no row
        // has a revision rule). The replay line names every input, so the replay sends the same body
        Command::TenantCreate { name, .. } => (
            Method::Post,
            TENANTS_PATH.to_owned(),
            None,
            Some(tenant_create_body(name)?),
            format!("tenant create {name}"),
        ),
        Command::RestoreCreate {
            namespace,
            policy,
            seq,
            target_mode,
            trust_anchor,
            ..
        } => (
            Method::Post,
            restores_path(namespace),
            None,
            Some(restore_create_body(
                policy,
                *seq,
                target_mode,
                trust_anchor,
            )?),
            format!(
                "namespace restores create --namespace {namespace} {policy} --target-mode {target_mode} \
                 --trust-anchor {trust_anchor}{}",
                seq.map(|n| format!(" --seq {n}")).unwrap_or_default()
            ),
        ),
        Command::RestoreAbort {
            namespace, restore, ..
        } => (
            Method::Post,
            format!("{}/{restore}/abort", restores_path(namespace)),
            None,
            // the row's body is `none`
            None,
            format!("namespace restores abort --namespace {namespace} {restore}"),
        ),
        Command::PluginBindingConfigOptions {
            namespace,
            bucket_id,
            binding,
            field,
            search,
            cursor,
            page_size,
        } => (
            Method::Post,
            format!(
                "{}/config-options/{field}/queries",
                plugin_binding_path(namespace, bucket_id, binding)
            ),
            None,
            Some(config_options_body(
                search.as_deref(),
                cursor.as_deref(),
                *page_size,
            )?),
            format!(
                "bucket plugin-bindings config options --namespace {namespace} --bucket-id {bucket_id} {binding} \
                 --field {field}"
            ),
        ),
        Command::StagedDelete { artifact, .. } => (
            Method::Delete,
            format!("{}/{artifact}", nv_stx_mgmt_api::package::STAGED_PATH),
            None,
            None,
            format!("plugins staged delete {artifact}"),
        ),
        Command::InstallationSetState {
            installation,
            desired,
            if_match,
            ..
        } => (
            Method::Patch,
            format!("{INSTALLATIONS_PATH}/{installation}"),
            // SEAM-17 INV-MGT-11: the agent compares If-Match with the revision's ETag exactly
            Some(
                nv_stx_mgmt_api::meta::Revision::new(std::num::NonZeroU64::new(*if_match)?).etag(),
            ),
            Some(
                serde_json::to_vec(&InstallationPatch {
                    desired_state: Some((*desired).to_owned()),
                    release: None,
                    config: None,
                })
                .ok()?,
            ),
            format!(
                "plugins installations set-state {installation} --desired {desired} --if-match {if_match}"
            ),
        ),
        Command::InstallationRemove {
            installation,
            teardown,
            ..
        } => (
            Method::Delete,
            format!("{INSTALLATIONS_PATH}/{installation}?{TEARDOWN_PARAM}={teardown}"),
            None,
            None,
            format!("plugins installations remove {installation} --teardown {teardown}"),
        ),
        Command::InstallationRevoke {
            installation,
            reason,
            mode,
            ..
        } => (
            Method::Post,
            format!("{INSTALLATIONS_PATH}/{installation}{REVOKE_SUFFIX}"),
            None,
            Some(
                serde_json::to_vec(&RevokeRequest {
                    reason: Some(reason.clone()),
                    mode: Some((*mode).to_owned()),
                })
                .ok()?,
            ),
            // the reason is operator text: the replay line names its flag, never repeats it
            format!(
                "plugins installations revoke {installation} --reason <retype the same reason> --mode {mode}"
            ),
        ),
        // S2.19 slice 11: the IDs were checked at parse (canonical `ns_…`, `pr_…`, `rb_…`), the role is one of NS_ROLES
        Command::NsSecurityProfileSet {
            namespace,
            file,
            if_match,
            ..
        } => (
            Method::Patch,
            format!("/v1/namespaces/{namespace}/security-profile"),
            // SEAM-17 INV-MGT-11: the agent compares If-Match with the revision's ETag exactly
            Some(
                nv_stx_mgmt_api::meta::Revision::new(std::num::NonZeroU64::new(*if_match)?).etag(),
            ),
            // the file's bytes, which the caller reads (read_profile)
            None,
            format!(
                "namespace security-profile set --namespace {namespace} --file {} --if-match {if_match}",
                file.display()
            ),
        ),
        Command::NsRoleBindingGrant {
            namespace,
            principal,
            role,
            ..
        } => (
            Method::Post,
            format!("/v1/namespaces/{namespace}/role-bindings"),
            None,
            Some(
                serde_json::to_vec(&serde_json::json!({"principal_id": principal, "role": role}))
                    .ok()?,
            ),
            format!(
                "namespace role-bindings grant --namespace {namespace} --principal {principal} --role {role}"
            ),
        ),
        Command::NsRoleBindingRevoke {
            namespace, binding, ..
        } => (
            Method::Post,
            format!("/v1/namespaces/{namespace}/role-binding-revocations"),
            None,
            Some(serde_json::to_vec(&serde_json::json!({"role_binding_id": binding})).ok()?),
            format!("namespace role-bindings revoke --namespace {namespace} {binding}"),
        ),
        // S2.19 slice 15: the IDs were checked at parse (canonical `ns_…`, `bk_…`, `bd_…`), the teardown is one of the
        // schema's two words. Only the config PATCH carries an If-Match (its row is `if_match_required`); the create's
        // row is `create`, whose agent answers any tag 412 (`cluster_dispatch.rs` `outer_request_acting`)
        Command::PluginBindingCreate {
            namespace,
            bucket_id,
            file,
            ..
        } => (
            Method::Post,
            format!("/v1/namespaces/{namespace}/buckets/{bucket_id}/plugin-bindings"),
            None,
            // the file's bytes, which the caller reads (read_bounded)
            None,
            format!(
                "bucket plugin-bindings create --namespace {namespace} --bucket-id {bucket_id} --file {}",
                file.display()
            ),
        ),
        Command::PluginBindingEnable {
            namespace,
            bucket_id,
            binding,
            ..
        } => (
            Method::Post,
            format!(
                "{}/enable",
                plugin_binding_path(namespace, bucket_id, binding)
            ),
            None,
            // the row's body is `none`
            None,
            format!(
                "bucket plugin-bindings enable --namespace {namespace} --bucket-id {bucket_id} {binding}"
            ),
        ),
        Command::PluginBindingDisable {
            namespace,
            bucket_id,
            binding,
            teardown,
            ..
        } => (
            Method::Post,
            format!(
                "{}/disable",
                plugin_binding_path(namespace, bucket_id, binding)
            ),
            None,
            Some(serde_json::to_vec(&serde_json::json!({"teardown": teardown})).ok()?),
            format!(
                "bucket plugin-bindings disable --namespace {namespace} --bucket-id {bucket_id} {binding} --teardown {teardown}"
            ),
        ),
        Command::PluginBindingConfigSet {
            namespace,
            bucket_id,
            binding,
            file,
            if_match,
            ..
        } => (
            Method::Patch,
            format!(
                "{}/config",
                plugin_binding_path(namespace, bucket_id, binding)
            ),
            // SEAM-17 INV-MGT-11: the agent reads only the ETag form `"r<n>"` (`cluster_dispatch.rs` `revision_of`)
            Some(
                nv_stx_mgmt_api::meta::Revision::new(std::num::NonZeroU64::new(*if_match)?).etag(),
            ),
            // the file's bytes, which the caller reads (read_bounded)
            None,
            format!(
                "bucket plugin-bindings config set --namespace {namespace} --bucket-id {bucket_id} {binding} --file {} --if-match {if_match}",
                file.display()
            ),
        ),
        // S2.19 slice 13: the IDs were checked at parse (canonical `nd_…`, `pr_…`, `ig_…`), the role is one of
        // SYSTEM_ROLES and the expiry SEAM-17 §3.4's form; SEAM-17 INV-MGT-11: the agent compares If-Match exactly
        Command::MembershipDeclare { node, if_match, .. } => (
            Method::Put,
            format!("{MEMBERSHIP_PATH}/members/{node}"),
            Some(etag_or_r0(*if_match)),
            // the body is exactly the empty object
            Some(b"{}".to_vec()),
            format!("system membership declare {node} --if-match {if_match}"),
        ),
        Command::MembershipDrain { node, if_match, .. } => (
            Method::Post,
            format!("{MEMBERSHIP_PATH}/members/{node}/drain"),
            Some(
                nv_stx_mgmt_api::meta::Revision::new(std::num::NonZeroU64::new(*if_match)?).etag(),
            ),
            Some(b"{}".to_vec()),
            format!("system membership drain {node} --if-match {if_match}"),
        ),
        Command::MembershipRemove { node, if_match, .. } => (
            Method::Delete,
            format!("{MEMBERSHIP_PATH}/members/{node}"),
            Some(
                nv_stx_mgmt_api::meta::Revision::new(std::num::NonZeroU64::new(*if_match)?).etag(),
            ),
            None,
            format!("system membership remove {node} --if-match {if_match}"),
        ),
        Command::SystemRoleBindingGrant {
            principal,
            role,
            not_after,
            ..
        } => {
            let body = match not_after {
                Some(t) => {
                    serde_json::json!({"principal_id": principal, "role": role, "not_after": t})
                }
                None => serde_json::json!({"principal_id": principal, "role": role}),
            };
            let expiry = not_after
                .as_ref()
                .map_or_else(String::new, |t| format!(" --not-after {t}"));
            (
                Method::Post,
                SYSTEM_ROLE_BINDINGS_PATH.to_owned(),
                None,
                Some(serde_json::to_vec(&body).ok()?),
                format!("system role-bindings grant --principal {principal} --role {role}{expiry}"),
            )
        }
        Command::IngressGroupApply {
            group,
            file,
            if_match,
            ..
        } => (
            Method::Put,
            format!("{INGRESS_GROUPS_PATH}/{group}"),
            Some(etag_or_r0(*if_match)),
            // the file's bytes, which the caller reads (read_ingress_group)
            None,
            format!(
                "system ingress-groups apply {group} --file {} --if-match {if_match}",
                file.display()
            ),
        ),
        // S2.19 slice 14: the IDs were checked at parse; the agent reads only `"r<n>"` (`cluster_dispatch.rs`
        // `revision_of`), and CP-023 takes n as the configured or grant generation + 1
        Command::LimitsSet {
            scope,
            file,
            if_match,
            ..
        } => (
            Method::Patch,
            scope.path(),
            Some(
                nv_stx_mgmt_api::meta::Revision::new(std::num::NonZeroU64::new(*if_match)?).etag(),
            ),
            // the file's bytes, which the caller reads (read_bounded)
            None,
            format!(
                "{} --file {} --if-match {if_match}",
                scope.words(),
                file.display()
            ),
        ),
        // S2.19 slice 16: the IDs were checked at parse (canonical `ns_…`, `bk_…`, `bp_…`); a file's bytes are the
        // caller's (read_bounded), so the body here is `None`
        Command::TimePolicySet { file, if_match, .. } => (
            Method::Patch,
            TIME_POLICY_PATH.to_owned(),
            // the agent's revision_of takes "r<n>" (n at least 1), and on this row "r0" for no policy yet
            Some(format!("\"r{if_match}\"")),
            None,
            format!(
                "system time-policy set --file {} --if-match {if_match}",
                file.display()
            ),
        ),
        Command::BucketIntegritySet {
            namespace,
            bucket_id,
            file,
            if_match,
            ..
        } => (
            Method::Put,
            bucket_integrity_path(namespace, bucket_id),
            // SEAM-17 INV-MGT-11: the agent compares If-Match with the revision's ETag exactly
            Some(
                nv_stx_mgmt_api::meta::Revision::new(std::num::NonZeroU64::new(*if_match)?).etag(),
            ),
            None,
            format!(
                "bucket integrity set --namespace {namespace} --bucket-id {bucket_id} --file {} --if-match {if_match}",
                file.display()
            ),
        ),
        // S2.19 (the S4.19 gap): the typed body, held to its row's bound, under the bucket's policy generation
        Command::BucketOwnershipTransfer {
            namespace,
            bucket_id,
            new_owner,
            if_match,
            ..
        } => (
            Method::Post,
            bucket_ownership_path(namespace, bucket_id),
            // SEAM-17 INV-MGT-11: the agent compares If-Match with the policy generation's ETag exactly
            Some(
                nv_stx_mgmt_api::meta::Revision::new(std::num::NonZeroU64::new(*if_match)?).etag(),
            ),
            Some(ownership_transfer_body(new_owner)?),
            format!(
                "bucket ownership transfer --namespace {namespace} --bucket-id {bucket_id} --new-owner {new_owner} \
                 --if-match {if_match}"
            ),
        ),
        Command::BackupPolicyCreate {
            namespace, file, ..
        } => (
            Method::Post,
            backup_policies_path(namespace),
            None,
            None,
            format!(
                "namespace backup-policies create --namespace {namespace} --file {}",
                file.display()
            ),
        ),
        // S2.19 slice C17: the typed bodies, each held to its row's bound; no If-Match (the backup row has no revision
        // rule, the tenant installation row's `create` rule answers any tag 412)
        Command::BackupCreate {
            namespace, policy, ..
        } => (
            Method::Post,
            backups_path(namespace),
            None,
            Some(backup_create_body(policy)?),
            format!("namespace backups create --namespace {namespace} --policy {policy}"),
        ),
        // S2.19: the key changes and the export; no If-Match (no row has a revision rule). The rotate and the export
        // send no body (their rows' is `none`); the revoke's typed body is held to its row's bound
        Command::KeyRotate {
            namespace, key_id, ..
        } => (
            Method::Post,
            format!("{}/{key_id}/rotate", keys_path(namespace)),
            None,
            None,
            format!("namespace keys rotate --namespace {namespace} {key_id}"),
        ),
        Command::KeyRevoke {
            namespace,
            key_id,
            version,
            reason,
            ..
        } => (
            Method::Post,
            format!("{}/{key_id}/revoke", keys_path(namespace)),
            None,
            Some(key_revoke_body(*version, reason)?),
            format!(
                "namespace keys revoke --namespace {namespace} {key_id} --key-version {version} --reason {reason}"
            ),
        ),
        Command::BackupExport {
            namespace,
            checkpoint,
            ..
        } => (
            Method::Post,
            format!("{}/{checkpoint}/export", backups_path(namespace)),
            None,
            None,
            format!("namespace backups export --namespace {namespace} {checkpoint}"),
        ),
        Command::TenantInstallationCreate {
            tenant,
            artifact,
            hooks,
            ..
        } => (
            Method::Post,
            tenant_installations_path(tenant),
            None,
            Some(tenant_install_body(artifact, hooks)?),
            format!(
                "tenant plugin-installations create --tenant {tenant} {artifact} --hooks {}",
                hooks.join(",")
            ),
        ),
        // S2.19 tenant verbs: the enable and disable bodiless (their rows' body is `none`), the namespace create and
        // the key add and revoke typed and held to their rows' bound; no If-Match (no row has a revision rule). The
        // key add's replay names the secret file's flag, never a path that a failed run removed
        Command::TenantInstallationEnable {
            tenant,
            installation,
            ..
        } => (
            Method::Post,
            format!(
                "{}/{installation}/enable",
                tenant_installations_path(tenant)
            ),
            None,
            None,
            format!("tenant plugin-installations enable --tenant {tenant} {installation}"),
        ),
        Command::TenantInstallationDisable {
            tenant,
            installation,
            ..
        } => (
            Method::Post,
            format!(
                "{}/{installation}/disable",
                tenant_installations_path(tenant)
            ),
            None,
            None,
            format!("tenant plugin-installations disable --tenant {tenant} {installation}"),
        ),
        Command::NamespaceCreate { tenant, name, .. } => (
            Method::Post,
            tenant_namespaces_path(tenant),
            None,
            Some(namespace_create_body(name)?),
            format!("namespace create --tenant {tenant} {name}"),
        ),
        Command::UserCredentialCreate {
            tenant,
            user,
            namespace,
            ..
        } => (
            Method::Post,
            user_credentials_path(tenant, user),
            None,
            Some(credential_body(namespace)?),
            format!(
                "user s3-credentials create --tenant {tenant} --user {user} --namespace {namespace} --secret-out \
                 <a new file>"
            ),
        ),
        Command::UserCredentialRevoke {
            tenant,
            user,
            namespace,
            credential,
            ..
        } => (
            Method::Post,
            format!(
                "{}/{credential}/revoke",
                user_credentials_path(tenant, user)
            ),
            None,
            Some(credential_body(namespace)?),
            format!(
                "user s3-credentials revoke --tenant {tenant} --user {user} --namespace {namespace} {credential}"
            ),
        ),
        Command::BackupPolicyVerify {
            namespace,
            policy,
            seq,
            trust_anchor,
        } => (
            Method::Post,
            format!("{}/{policy}/verify", backup_policies_path(namespace)),
            None,
            // held to the row's bound (it always fits: at most 172 bytes)
            Some(
                serde_json::to_vec(
                    &serde_json::json!({"seq": seq.to_string(), "trust_anchor": trust_anchor}),
                )
                .ok()
                .filter(|b| b.len() <= BACKUP_VERIFY_MAX_BYTES)?,
            ),
            format!(
                "namespace backup-policies verify --namespace {namespace} {policy} --seq {seq} --trust-anchor <the same anchor>"
            ),
        ),
        _ => return None,
    })
}

/// The `plugins install` body (S1.7 PR-2): SEAM-17's v1 `InstallationCreate`, desired state `active`. `instance`
/// `None` is the plugin form (S4.23 T2 P4): no `target_instance` member at all, never an empty or `null` one
/// (`InstallationCreate::target_instance`: required exactly for a provider release).
pub(crate) fn install_body(
    artifact: &str,
    instance: Option<&str>,
    expected_generation: u64,
) -> Option<Vec<u8>> {
    let mut body = serde_json::json!({
        "release": {"artifact_digest": artifact},
        "expected_generation": expected_generation.to_string(),
        "desired_state": nv_stx_mgmt_api::installation::DESIRED_ACTIVE,
    });
    if let Some(i) = instance {
        body.as_object_mut()?
            .insert("target_instance".into(), i.into());
    }
    serde_json::to_vec(&body).ok()
}

/// The largest `TenantInstallationCreate` the tenant installation create takes (S2.19 slice C17; held equal to its row).
pub(crate) const TENANT_INSTALL_MAX_BYTES: usize = 4096;
/// The largest `BackupCreate` the on-demand backup takes (S2.19 slice C17; held equal to its row).
pub(crate) const BACKUP_CREATE_MAX_BYTES: usize = 512;

/// The `tenant plugin-installations create` body (S2.19 slice C17): SEAM-16's `TenantInstallationCreate`, the release
/// by digest and the hooks its bindings may subscribe (`automatic_bucket_activation` absent: never true). `None` when it
/// does not encode or is over [`TENANT_INSTALL_MAX_BYTES`] (26 hooks of the schema's form always fit).
pub(crate) fn tenant_install_body(artifact: &str, hooks: &[String]) -> Option<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({
        "release_digest": artifact,
        "allowed_hooks": hooks,
    }))
    .ok()
    .filter(|b| b.len() <= TENANT_INSTALL_MAX_BYTES)
}

/// The `namespace backups create` body (S2.19 slice C17): `BackupCreate`, `{"policy_id": "<bp_…>"}`. `None` when it
/// does not encode or is over [`BACKUP_CREATE_MAX_BYTES`] (a canonical `bp_…` text always fits).
pub(crate) fn backup_create_body(policy: &str) -> Option<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({ "policy_id": policy }))
        .ok()
        .filter(|b| b.len() <= BACKUP_CREATE_MAX_BYTES)
}

/// The largest `KeyRevoke` the key revoke takes (S2.19; held equal to its row).
pub(crate) const KEY_REVOKE_MAX_BYTES: usize = 256;

/// The `namespace keys revoke` body (S2.19): `KeyRevoke`, `{"version": "<n>", "reason": "<word>"}`, the version a
/// decimal string as the schema has it. `None` when it does not encode or is over [`KEY_REVOKE_MAX_BYTES`] (a u64 and
/// a reason word always fit).
pub(crate) fn key_revoke_body(version: u64, reason: &str) -> Option<Vec<u8>> {
    // a struct, so the members keep this order whatever serde_json's features
    #[derive(serde::Serialize)]
    struct KeyRevoke<'a> {
        version: String,
        reason: &'a str,
    }
    serde_json::to_vec(&KeyRevoke {
        version: version.to_string(),
        reason,
    })
    .ok()
    .filter(|b| b.len() <= KEY_REVOKE_MAX_BYTES)
}

/// The largest `BucketOwnershipTransfer` the owner transfer takes (S2.19, the S4.19 gap; held equal to its row).
pub(crate) const BUCKET_OWNERSHIP_MAX_BYTES: usize = 1024;

/// The `bucket ownership transfer` body (S2.19, the S4.19 gap): `BucketOwnershipTransfer`,
/// `{"new_owner_principal_id": "<pr_…>"}`. `None` when it does not encode or is over [`BUCKET_OWNERSHIP_MAX_BYTES`]
/// (a canonical `pr_…` text always fits).
pub(crate) fn ownership_transfer_body(new_owner: &str) -> Option<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({ "new_owner_principal_id": new_owner }))
        .ok()
        .filter(|b| b.len() <= BUCKET_OWNERSHIP_MAX_BYTES)
}

/// The `service-upgrades plan` body (S2.2 task 7b): a `ServiceUpgradePlanRequest` for a staged native dependency or
/// (`--kind data-service`) data service.
pub(crate) fn service_upgrade_plan_body(artifact: &str, kind: ArtifactKind) -> Option<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({
        "artifact_kind": kind.as_str(),
        "staged_artifact_digest": artifact,
    }))
    .ok()
}

/// `POST /v1/system/service-upgrades/{upgrade_id}/cancel`'s path (S2.19 slice 10; the ID already checked as `op_…`
/// text).
pub(crate) fn service_upgrade_cancel_path(upgrade_id: &str) -> String {
    format!("{SERVICE_UPGRADES_PATH}/{upgrade_id}/cancel")
}

/// `GET /v1/system/service-upgrades/{upgrade_id}`'s target (the ID already checked as `op_…` text).
pub(crate) fn service_upgrade_target(upgrade_id: &str) -> String {
    format!("{SERVICE_UPGRADES_PATH}/{upgrade_id}")
}

/// The `upgrades plan` body (S2.3 G9): a SEAM-17 §3.15 `UpgradePlanRequest` for a staged core, its generations as
/// canonical decimal strings (the tests read it with the server's strict type). `None` only if it does not serialize.
pub(crate) fn core_upgrade_plan_body(
    artifact: &str,
    expected_core_generation: u64,
    expected_config_generation: u64,
    expected_development_epoch: u64,
    drain_deadline: Option<u32>,
) -> Option<Vec<u8>> {
    let drain = match drain_deadline {
        Some(deadline_s) => serde_json::json!({"mode": "required", "deadline_s": deadline_s}),
        None => serde_json::json!({"mode": "not_required"}),
    };
    serde_json::to_vec(&serde_json::json!({
        "artifact_kind": "core",
        "staged_artifact_digest": artifact,
        "expected_core_generation": expected_core_generation.to_string(),
        "expected_config_generation": expected_config_generation.to_string(),
        "expected_development_epoch": expected_development_epoch.to_string(),
        "drain": drain,
    }))
    .ok()
}

/// The stderr line a failed `plugins install` ends with: the key and the command that replays it (SEAM-20 §3.26).
pub(crate) fn install_replay_line(
    key: &str,
    artifact: &str,
    instance: Option<&str>,
    expected_generation: u64,
) -> String {
    let instance = instance.map_or_else(String::new, |i| format!(" --instance {i}"));
    format!(
        "idempotency key: {key} (replay: nv-stxctl ... plugins install {artifact}{instance} \
         --expected-generation {expected_generation} --idempotency-key {key})"
    )
}

/// The stderr line a failed `console register` ends with (WP-D1-16 task 1): the key and the command that replays it.
/// Every member is public (a URL, two certificate hashes, group names); none is a secret.
pub(crate) fn console_register_replay_line(key: &str, body: &RegisterConsoleRequest) -> String {
    let mut words = vec![
        format!("idempotency key: {key} (replay: nv-stxctl ... console register --url"),
        body.console_url.clone(),
    ];
    let options = [
        ("--ca-sha256", body.expected_trust.ca_sha256.clone()),
        ("--spki-sha256", body.expected_trust.spki_sha256.clone()),
        (
            "--groups",
            body.requested_groups.as_ref().map(|g| g.join(",")),
        ),
    ];
    for (flag, value) in options {
        if let Some(v) = value {
            words.push(flag.to_owned());
            words.push(v);
        }
    }
    words.push(format!("--idempotency-key {key})"));
    words.join(" ")
}

/// `config webhook-file put`'s `--kind` word for `kind` (the wire word is `trust_anchor`).
pub(crate) const fn webhook_kind_word(
    kind: nv_stx_mgmt_api::webhook_files::WebhookFileKind,
) -> &'static str {
    match kind {
        nv_stx_mgmt_api::webhook_files::WebhookFileKind::Key => "key",
        nv_stx_mgmt_api::webhook_files::WebhookFileKind::TrustAnchor => "trust-anchor",
    }
}

/// The content of `config webhook-file put --file <path>` (CP-001 / S4.23 T2 (b) P1): a key from a secret file
/// ([`open_secret_file`]'s rules: regular, never a link, 0600 or stricter, the caller's), trust anchors from any regular
/// file; within the node's bounds for the kind (a key 24 to 64 bytes, anchors 1 to 65 536), read into one buffer that
/// is zeroed when dropped.
///
/// # Errors
/// A message naming the file and its length, never its content.
pub(crate) fn webhook_file_content(
    path: &Path,
    kind: nv_stx_mgmt_api::webhook_files::WebhookFileKind,
    owned: &OwnerCheck,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use nv_stx_mgmt_api::webhook_files::{KEY_MAX, KEY_MIN, MAX_ANCHOR_BYTES, WebhookFileKind};
    use std::io::Read as _;
    let shown = path.display();
    let (file, lo, hi) = match kind {
        WebhookFileKind::Key => (open_secret_file(path, owned)?, KEY_MIN, KEY_MAX),
        WebhookFileKind::TrustAnchor => {
            let named =
                std::fs::symlink_metadata(path).map_err(|e| format!("cannot read {shown}: {e}"))?;
            if !named.is_file() {
                return Err(format!("{shown} is not a regular file"));
            }
            let f = std::fs::File::open(path).map_err(|e| format!("cannot read {shown}: {e}"))?;
            (f, 1, MAX_ANCHOR_BYTES)
        }
    };
    // one allocation, never grown (a grown buffer would leave a copy behind): one byte past the bound shows an excess
    let cap = hi.saturating_add(1);
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(cap));
    file.take(u64::try_from(cap).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    if !(lo..=hi).contains(&buf.len()) {
        let len = if buf.len() > hi {
            format!("more than {hi}")
        } else {
            buf.len().to_string()
        };
        return Err(format!(
            "{shown} holds {len} bytes: a webhook {} file is {lo} to {hi} bytes",
            webhook_kind_word(kind)
        ));
    }
    Ok(buf)
}

/// The stderr line a failed `accounts create` ends with (WP-D1-14 task 3): the key and the command that replays it. A
/// fixed form: the password file's path is never echoed, and the password never leaves its file.
pub(crate) fn account_create_replay_line(key: &str, login: &str, roles: &[String]) -> String {
    format!(
        "idempotency key: {key} (replay: nv-stxctl ... accounts create --login {login} --roles {} \
         --password-file <same file> --idempotency-key {key})",
        roles.join(",")
    )
}

/// `trust update --timestamp <path>` (F3 of #2150): the regular file's exact bytes (the trust timestamp envelope, as
/// `tools/signing/nvx-sign.py` writes it) as the unpadded base64url `X-Nv-Stx-Trust-Timestamp` value, at most
/// [`nv_stx_mgmt_api::trust::MAX_TRUST_TIMESTAMP_HEADER_BYTES`] long. The CLI checks no more: the node verifies it.
///
/// # Errors
/// A usage message.
pub(crate) fn read_trust_timestamp(p: &Path) -> Result<String, String> {
    use nv_stx_mgmt_api::trust::MAX_TRUST_TIMESTAMP_HEADER_BYTES as MAX;
    // the largest raw envelope whose base64url form fits the header bound
    let raw_max = u64::try_from(MAX / 4 * 3).unwrap_or(u64::MAX);
    let f = std::fs::File::open(p).map_err(|e| format!("--timestamp: {}", e.kind()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("--timestamp: {}", e.kind()))?;
    if !meta.is_file() {
        return Err("--timestamp is not a regular file".to_owned());
    }
    let mut bytes = Vec::new();
    f.take(raw_max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("--timestamp: {}", e.kind()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > raw_max {
        return Err(format!("--timestamp is over {raw_max} bytes"));
    }
    Ok(nv_stx_mgmt_api::recovery::b64url_encode(&bytes))
}

/// The stderr line a failed `trust update` ends with (WP-D1-14): per SEAM-20 §3.26, how to reconcile, by replaying the
/// same file and generation (and timestamp, when one was sent) under the same `key`. A fixed form: the files' paths
/// and bytes are never echoed.
pub(crate) fn replay_line(key: &str, if_match: u64, timestamp: bool) -> String {
    // F3 of #2150: the key binds the timestamp envelope too, so a replay names it
    let ts = if timestamp {
        " --timestamp <same envelope.dsse.json>"
    } else {
        ""
    };
    format!(
        "idempotency key: {key} (replay: nv-stxctl ... trust update --file <same policy.json> --if-match {if_match}\
         {ts} --idempotency-key {key})"
    )
}

/// The stderr line a failed `system observability apply` ends with (S4.22 S1): per SEAM-20 §3.26, how to reconcile,
/// by replaying the same file and generation under the same `key`. A fixed form: the file's path and bytes are never
/// echoed.
pub(crate) fn apply_replay_line(key: &str, if_match: Option<u64>) -> String {
    let tag = if_match.map_or_else(String::new, |g| format!(" --if-match {g}"));
    format!(
        "idempotency key: {key} (replay: nv-stxctl ... system observability apply --file <same sinks.json>{tag} \
         --idempotency-key {key})"
    )
}

/// `trust update --retry` (WP-D1-14): the request `head` and `payload`, sent up to [`idem::CLI_MUTATION`]'s attempts,
/// each on its own verified connection, every one with the same head (so the same `key`) and the same body.
///
/// Per SEAM-20 §3.10, a lost answer to a management mutation is replayed by the CLI with the same idempotency key,
/// and the node's idempotency record resolves it. Before each retry one stderr line names the attempt, the pause, the
/// reason and the key. The attempt that ends the loop prints and exits exactly as a run without `--retry` does; when
/// the attempts ran out, its key line ends with " after 3 attempts".
#[allow(clippy::too_many_arguments)]
fn trust_update_retrying(
    r: &Remote,
    pin: MgmtPin,
    head: &str,
    payload: &[u8],
    if_match: u64,
    key: &str,
    timestamp: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let profile = idem::CLI_MUTATION;
    let mut attempts = 1u32;
    // SEAM-20 INV-ERR-14: once any attempt's request may have reached the node unanswered, the run's outcome is
    // unknown until an answer settles it, whatever the later attempts did (a failed handshake is not "nothing done")
    let mut lost_earlier = false;
    loop {
        let outcome = exchange(r, pin, &[head.as_bytes(), payload]);
        let again = idem::retry_reason(&outcome);
        let exhausted = again.is_some() && attempts >= profile.max_attempts;
        if let Some(again) = again.filter(|_| attempts < profile.max_attempts) {
            let delay = idem::retry_delay(&profile, attempts, again.hint_ms, idem::draw());
            let _ = writeln!(
                err,
                "attempt {}/{} in {} ms ({}), idempotency key {key}",
                attempts.saturating_add(1),
                profile.max_attempts,
                delay.as_millis(),
                again.why
            );
            if matches!(&outcome, Err(f) if f.sent) {
                lost_earlier = true;
            }
            retry_sleep(delay);
            attempts = attempts.saturating_add(1);
            continue;
        }
        let unknown =
            exit_code(ErrorKind::OutcomeUnknown, Effect::Unknown).unwrap_or(EXIT_INTERNAL);
        let mut line = replay_line(key, if_match, timestamp);
        if exhausted {
            line.push_str(&format!(" after {attempts} attempts"));
        }
        return match outcome {
            Ok((status, body)) => {
                print_identity(r, pin, err);
                print_body(r, &body, out);
                if (200..300).contains(&status) {
                    0
                } else {
                    let _ = writeln!(err, "HTTP {status}");
                    let _ = writeln!(err, "{line}");
                    // a retryable refusal on the last attempt does not settle an earlier lost answer
                    if lost_earlier && exhausted {
                        let _ = writeln!(
                            err,
                            "nv-stxctl: an earlier attempt's answer was lost; it may have been applied (outcome unknown)"
                        );
                        unknown
                    } else {
                        problem_exit(&body)
                    }
                }
            }
            Err(f) => {
                report_failure(r, &f, err);
                // SEAM-20 INV-ERR-14: a lost answer to a mutation is never success, and names the key that replays it
                let _ = writeln!(err, "{line}");
                if lost_earlier {
                    let _ = writeln!(
                        err,
                        "nv-stxctl: an earlier attempt's answer was lost; it may have been applied (outcome unknown)"
                    );
                    unknown
                } else {
                    transport_exit(&f, true)
                }
            }
        };
    }
}

/// The pause before a retry; a test records it instead of sleeping (`tests::record_sleep`).
fn retry_sleep(d: Duration) {
    #[cfg(test)]
    if tests::record_sleep(d) {
        return;
    }
    std::thread::sleep(d);
}

#[cfg(test)]
pub(crate) mod tests;
